/* SPDX-License-Identifier: Apache-2.0
 * dijun_parking_core.c - Offline Underground Parking Memory Core Implementation
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_parking_core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ============================================================================
 * Independent WGS-84 <-> GCJ-02 (Krassovsky 1940) + Haversine
 * ============================================================================ */

static const double kEarthRadiusM = 6378137.0;
static const double kKrassA       = 6378245.0;
static const double kKrassEE      = 0.00669342162296594323;

static bool coord_in_china_box_margin(double lat, double lon, double margin_deg) {
    /* Mainland China + Hainan polygon-aligned box set (excludes Singapore, SE Asia,
     * Taiwan, Korea, Japan, Mongolia so overseas coordinates stay pure WGS-84). */
    if (!isfinite(lat) || !isfinite(lon)) return false;
    if (lon < 73.4 - margin_deg || lon > 135.1 + margin_deg ||
        lat < 15.5 - margin_deg || lat > 53.6 + margin_deg) return false;
    /* Between 15.5N and 18.1N, only include Xisha / Sansha South China Sea box */
    if (lat < 18.1 - margin_deg &&
        (lon < 111.0 - margin_deg || lon > 113.5 + margin_deg)) return false;
    /* Exclude Taiwan main island */
    if (lat >= 21.8 + margin_deg && lat <= 25.4 - margin_deg &&
        lon >= 119.8 + margin_deg && lon <= 122.2 - margin_deg) return false;
    /* Exclude Korean peninsula / Sea of Japan east of Liaodong/Shandong */
    if (lon > 124.4 + margin_deg && lat < 39.8 - margin_deg) return false;
    /* Exclude southern Indochina / Gulf of Tonkin west of Hainan & Yunnan Mengla */
    if (lat < 20.8 - margin_deg && lon < 107.8 - margin_deg) return false;
    /* Exclude northern India / Nepal / Bhutan southwest wedge */
    if (lat < 27.5 - margin_deg && lon < 97.4 - margin_deg) return false;
    /* Exclude Mongolia northern cutout (piecewise polyline preserving Alashan, Erenhot & Xilingol;
     * zero vertical seam leak at lon=105.0 / 112.0 even under margin expansion). */
    if (lon > 96.0 + margin_deg && lon < 119.5 - margin_deg) {
        double max_lat = (lon < 105.0 - margin_deg) ? 42.6
                       : (lon < 112.0 - margin_deg) ? 44.2
                       : 45.2;
        if (lon >= 105.0 - margin_deg && lon <= 105.0 + margin_deg) max_lat = 44.2;
        if (lon >= 112.0 - margin_deg && lon <= 112.0 + margin_deg) max_lat = 45.2;
        if (lat > max_lat + margin_deg) return false;
    }
    return true;
}

bool dijun_coord_in_china_box(double lat, double lon) {
    return coord_in_china_box_margin(lat, lon, 0.0);
}

static double transform_lat(double x, double y) {
    double ret = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y +
                 0.2 * sqrt(fabs(x));
    ret += (20.0 * sin(6.0 * x * M_PI) + 20.0 * sin(2.0 * x * M_PI)) * 2.0 / 3.0;
    ret += (20.0 * sin(y * M_PI) + 40.0 * sin(y / 3.0 * M_PI)) * 2.0 / 3.0;
    ret += (160.0 * sin(y / 12.0 * M_PI) + 320.0 * sin(y * M_PI / 30.0)) * 2.0 / 3.0;
    return ret;
}

static double transform_lon(double x, double y) {
    double ret = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y +
                 0.1 * sqrt(fabs(x));
    ret += (20.0 * sin(6.0 * x * M_PI) + 20.0 * sin(2.0 * x * M_PI)) * 2.0 / 3.0;
    ret += (20.0 * sin(x * M_PI) + 40.0 * sin(x / 3.0 * M_PI)) * 2.0 / 3.0;
    ret += (150.0 * sin(x / 12.0 * M_PI) + 300.0 * sin(x / 30.0 * M_PI)) * 2.0 / 3.0;
    return ret;
}

static void coord_wgs84_to_gcj02_core(double wgs_lat, double wgs_lon,
                                      double *gcj_lat, double *gcj_lon) {
    double dlat = transform_lat(wgs_lon - 105.0, wgs_lat - 35.0);
    double dlon = transform_lon(wgs_lon - 105.0, wgs_lat - 35.0);
    double rad_lat = wgs_lat / 180.0 * M_PI;
    double magic = sin(rad_lat);
    magic = 1.0 - kKrassEE * magic * magic;
    double sqrt_magic = sqrt(magic);
    dlat = (dlat * 180.0) / ((kKrassA * (1.0 - kKrassEE)) / (magic * sqrt_magic) * M_PI);
    dlon = (dlon * 180.0) / (kKrassA / sqrt_magic * cos(rad_lat) * M_PI);
    *gcj_lat = wgs_lat + dlat;
    *gcj_lon = wgs_lon + dlon;
}

static void coord_gcj02_to_wgs84_core(double gcj_lat, double gcj_lon,
                                      double *wgs_lat, double *wgs_lon) {
    double lat = gcj_lat;
    double lon = gcj_lon;
    for (int i = 0; i < 12; ++i) {
        double tmp_lat = 0.0, tmp_lon = 0.0;
        coord_wgs84_to_gcj02_core(lat, lon, &tmp_lat, &tmp_lon);
        double dlat = tmp_lat - gcj_lat;
        double dlon = tmp_lon - gcj_lon;
        lat -= dlat;
        lon -= dlon;
        if (fabs(dlat) < 1e-12 && fabs(dlon) < 1e-12) break;
    }
    *wgs_lat = lat;
    *wgs_lon = lon;
}

void dijun_coord_wgs84_to_gcj02(double wgs_lat, double wgs_lon,
                                double *gcj_lat, double *gcj_lon) {
    if (!gcj_lat || !gcj_lon) return;
    if (!isfinite(wgs_lat) || !isfinite(wgs_lon) ||
        !dijun_coord_in_china_box(wgs_lat, wgs_lon)) {
        *gcj_lat = wgs_lat;
        *gcj_lon = wgs_lon;
        return;
    }
    coord_wgs84_to_gcj02_core(wgs_lat, wgs_lon, gcj_lat, gcj_lon);
}

void dijun_coord_gcj02_to_wgs84(double gcj_lat, double gcj_lon,
                                double *wgs_lat, double *wgs_lon) {
    if (!wgs_lat || !wgs_lon) return;
    if (!isfinite(gcj_lat) || !isfinite(gcj_lon)) {
        *wgs_lat = gcj_lat;
        *wgs_lon = gcj_lon;
        return;
    }
    if (!dijun_coord_in_china_box(gcj_lat, gcj_lon)) {
        /* 0.015 deg (~1.5 km) border buffer handles China WGS points shifted across the box edge. */
        if (!coord_in_china_box_margin(gcj_lat, gcj_lon, 0.015)) {
            *wgs_lat = gcj_lat;
            *wgs_lon = gcj_lon;
            return;
        }
        double lat = gcj_lat, lon = gcj_lon;
        coord_gcj02_to_wgs84_core(gcj_lat, gcj_lon, &lat, &lon);
        /* 1e-6 deg (~0.11m) absorbs IEEE-754 convergence noise on exact box edges
         * (e.g. lat=27.5, lon=96.0) while keeping overseas points untouched. */
        if (coord_in_china_box_margin(lat, lon, 1e-6)) {
            *wgs_lat = lat;
            *wgs_lon = lon;
            return;
        }
        *wgs_lat = gcj_lat;
        *wgs_lon = gcj_lon;
        return;
    }
    coord_gcj02_to_wgs84_core(gcj_lat, gcj_lon, wgs_lat, wgs_lon);
}

double dijun_coord_haversine_m(double lat1, double lon1, double lat2, double lon2) {
    if (!isfinite(lat1) || !isfinite(lon1) || !isfinite(lat2) || !isfinite(lon2)) {
        return 0.0;
    }
    double r1 = lat1 * M_PI / 180.0;
    double r2 = lat2 * M_PI / 180.0;
    double dlat = (lat2 - lat1) * M_PI / 180.0;
    double dlon = (lon2 - lon1) * M_PI / 180.0;
    double a = sin(dlat * 0.5) * sin(dlat * 0.5) +
               cos(r1) * cos(r2) * sin(dlon * 0.5) * sin(dlon * 0.5);
    if (a < 0.0) a = 0.0;
    if (a > 1.0) a = 1.0;
    return 2.0 * kEarthRadiusM * asin(sqrt(a));
}

/* ============================================================================
 * Barometer altitude delta & floor classifier
 * ============================================================================ */

float dijun_park_baro_delta_m(float ref_hpa, float cur_hpa) {
    if (!isfinite(ref_hpa) || !isfinite(cur_hpa) ||
        ref_hpa < 300.0f || ref_hpa > 1100.0f ||
        cur_hpa < 300.0f || cur_hpa > 1100.0f) {
        return 0.0f;
    }
    /* Standard barometric formula: higher pressure = lower altitude (underground) */
    double ratio = (double)cur_hpa / (double)ref_hpa;
    double dh = 44330.0 * (1.0 - pow(ratio, 0.190294957));
    return (float)dh;
}

int32_t dijun_park_height_to_floor(float delta_m, float floor_height_m,
                                   char *label_out, size_t label_cap) {
    if (!isfinite(delta_m)) delta_m = 0.0f;
    if (!isfinite(floor_height_m) || floor_height_m < 2.2f || floor_height_m > 6.0f) {
        floor_height_m = DIJUN_PARK_DEFAULT_FLOOR_M;
    }
    int32_t idx = 0;
    /* Dead-zone +/- 1.8m treated as Ground (G) to avoid weather micro-drift */
    if (delta_m <= -1.8f) {
        float depth = -delta_m;
        idx = -(int32_t)floorf((depth + floor_height_m * 0.45f) / floor_height_m);
        if (idx >= 0) idx = -1;
        if (idx < -8) idx = -8;
    } else if (delta_m >= 2.2f) {
        /* Above ground parking deck: +1 floor up = F2 (Chinese convention: G/F1 = 0) */
        int32_t up = (int32_t)floorf((delta_m + floor_height_m * 0.45f) / floor_height_m);
        if (up < 1) up = 1;
        if (up > 20) up = 20;
        idx = up + 1; /* +2 -> F2, +3 -> F3 */
    } else {
        idx = 0;
    }
    if (label_out && label_cap > 0U) {
        if (idx < 0) {
            snprintf(label_out, label_cap, "B%d", -idx);
        } else if (idx == 0) {
            snprintf(label_out, label_cap, "G");
        } else {
            snprintf(label_out, label_cap, "F%d", idx);
        }
    }
    return idx;
}

/* ============================================================================
 * Helpers & Defaults
 * ============================================================================ */

static void copy_str_clean(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0' && oi + 1U < cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20U || c == 0x7FU) continue;
        dst[oi++] = (char)c;
    }
    dst[oi] = '\0';
}

void dijun_park_sanitize_id(const char *in, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    if (!in) {
        out[0] = '\0';
        return;
    }
    size_t oi = 0U;
    for (size_t i = 0U; in[i] != '\0' && oi + 1U < cap; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (isalnum(c) || c == ':' || c == '-' || c == '_') {
            out[oi++] = (char)toupper(c);
        }
    }
    out[oi] = '\0';
}

const char *dijun_park_state_name(dijun_park_state_t st) {
    switch (st) {
        case DIJUN_PARK_STATE_IDLE:              return "IDLE";
        case DIJUN_PARK_STATE_DRIVING:           return "DRIVING";
        case DIJUN_PARK_STATE_GARAGE_ENTRY:      return "GARAGE_ENTRY";
        case DIJUN_PARK_STATE_LEAVE_CAR_PENDING: return "LEAVE_CAR_PENDING";
        case DIJUN_PARK_STATE_PARKED:            return "PARKED";
        default:                                 return "UNKNOWN";
    }
}

const char *dijun_park_source_name(dijun_park_source_t src) {
    switch (src) {
        case DIJUN_PARK_SRC_BT_DISCONN: return "bt_disconnect";
        case DIJUN_PARK_SRC_IMU_WALK:   return "imu_walk";
        case DIJUN_PARK_SRC_MANUAL:     return "manual";
        default:                        return "none";
    }
}

void dijun_park_config_defaults(dijun_park_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->floor_height_m      = DIJUN_PARK_DEFAULT_FLOOR_M;
    cfg->driving_speed_mps   = 7.5f;
    cfg->leave_max_speed_mps = 4.5f;
    cfg->walk_steps_trigger  = 12;
    cfg->driving_confirm_ms  = 10000LL;
    cfg->gnss_dropout_ms     = 8000LL;
    cfg->leave_window_ms     = DIJUN_PARK_LEAVE_WINDOW_MS;
    snprintf(cfg->state_path, sizeof(cfg->state_path),
             "/data/vendor/dijun/parking_spot.json");
}

static void update_sensor_gate(dijun_park_engine_t *eng) {
    if (!eng) return;
    eng->sensors_requested = (eng->state == DIJUN_PARK_STATE_DRIVING ||
                              eng->state == DIJUN_PARK_STATE_GARAGE_ENTRY ||
                              eng->state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING);
}

void dijun_park_engine_init(dijun_park_engine_t *eng, const dijun_park_config_t *cfg) {
    if (!eng) return;
    memset(eng, 0, sizeof(*eng));
    if (cfg) {
        eng->cfg = *cfg;
    } else {
        dijun_park_config_defaults(&eng->cfg);
    }
    if (eng->cfg.floor_height_m < 2.2f || eng->cfg.floor_height_m > 6.0f) {
        eng->cfg.floor_height_m = DIJUN_PARK_DEFAULT_FLOOR_M;
    }
    if (eng->cfg.leave_window_ms <= 0 || eng->cfg.leave_window_ms > 600000LL) {
        eng->cfg.leave_window_ms = DIJUN_PARK_LEAVE_WINDOW_MS;
    }
    eng->state = DIJUN_PARK_STATE_IDLE;
    update_sensor_gate(eng);
}

static float compute_median_f(const float *arr, uint32_t n) {
    if (!arr || n == 0U) return 0.0f;
    float tmp[DIJUN_PARK_BARO_WIN];
    if (n > DIJUN_PARK_BARO_WIN) n = DIJUN_PARK_BARO_WIN;
    memcpy(tmp, arr, n * sizeof(float));
    /* Insertion sort (n <= 16) */
    for (uint32_t i = 1U; i < n; ++i) {
        float key = tmp[i];
        uint32_t j = i;
        while (j > 0U && tmp[j - 1U] > key) {
            tmp[j] = tmp[j - 1U];
            --j;
        }
        tmp[j] = key;
    }
    if ((n & 1U) != 0U) return tmp[n / 2U];
    return 0.5f * (tmp[n / 2U - 1U] + tmp[n / 2U]);
}

static void push_history(dijun_park_engine_t *eng, const dijun_park_spot_t *old_spot) {
    if (!eng || !old_spot || !old_spot->active) return;
    uint32_t limit = eng->history_count;
    if (limit >= DIJUN_PARK_MAX_HISTORY) limit = DIJUN_PARK_MAX_HISTORY - 1U;
    for (uint32_t i = limit; i > 0U; --i) {
        eng->history[i] = eng->history[i - 1U];
    }
    eng->history[0] = *old_spot;
    if (eng->history_count < DIJUN_PARK_MAX_HISTORY) eng->history_count++;
}

static void recompute_floor(dijun_park_engine_t *eng) {
    if (!eng || !eng->spot.active) return;
    dijun_park_spot_t *sp = &eng->spot;

    float ref_p = 0.0f;
    float conf  = 0.35f;
    if (sp->exit_pressure_hpa >= 300.0f && sp->park_pressure_hpa >= 300.0f) {
        /* Ground exit pressure eliminates driving-duration atmospheric drift */
        ref_p = sp->exit_pressure_hpa;
        conf  = 0.92f;
    } else if (sp->ref_pressure_hpa >= 300.0f && sp->park_pressure_hpa >= 300.0f) {
        ref_p = sp->ref_pressure_hpa;
        conf  = 0.78f;
    } else {
        sp->delta_height_m = 0.0f;
        sp->floor_index = 0;
        snprintf(sp->floor_label, sizeof(sp->floor_label), "G");
        sp->floor_confidence = 0.25f;
        sp->is_underground = false;
        return;
    }

    float dh = dijun_park_baro_delta_m(ref_p, sp->park_pressure_hpa);
    sp->delta_height_m = dh;
    sp->floor_index = dijun_park_height_to_floor(dh, eng->cfg.floor_height_m,
                                                 sp->floor_label, sizeof(sp->floor_label));
    sp->is_underground = (sp->floor_index < 0);
    if (sp->ap_count >= 3U && conf < 0.95f) conf += 0.05f;
    sp->floor_confidence = conf;
}

static void begin_leave_car(dijun_park_engine_t *eng, dijun_park_source_t src, int64_t ts_ms) {
    if (!eng) return;
    if (eng->spot.active) {
        push_history(eng, &eng->spot);
    }
    memset(&eng->spot, 0, sizeof(eng->spot));
    eng->spot.active = true;
    eng->spot.source = src;
    eng->spot.parked_ts_ms = ts_ms;
    eng->spot.updated_ts_ms = ts_ms;

    /* Prefer fresh surface anchor (last valid GNSS before entering garage) */
    const dijun_park_gnss_t *anchor = NULL;
    if (eng->last_gnss.valid && eng->last_gnss.h_acc_m <= 30.0f &&
        (ts_ms - eng->last_gnss.ts_ms) <= 15000LL) {
        anchor = &eng->last_gnss;
    } else if (eng->surface_anchor.valid) {
        anchor = &eng->surface_anchor;
    } else if (eng->last_gnss.valid) {
        anchor = &eng->last_gnss;
    }

    if (anchor) {
        eng->spot.lat_wgs84 = anchor->lat_wgs84;
        eng->spot.lon_wgs84 = anchor->lon_wgs84;
        dijun_coord_wgs84_to_gcj02(anchor->lat_wgs84, anchor->lon_wgs84,
                                   &eng->spot.lat_gcj02, &eng->spot.lon_gcj02);
        eng->spot.alt_m = anchor->alt_m;
        eng->spot.anchor_acc_m = anchor->h_acc_m;
    }

    if (eng->has_surface_pressure) {
        eng->spot.ref_pressure_hpa = eng->surface_pressure_hpa;
    }
    if (eng->last_pressure_hpa >= 300.0f) {
        eng->spot.park_pressure_hpa = eng->last_pressure_hpa;
    }
    copy_str_clean(eng->spot.car_id, sizeof(eng->spot.car_id), eng->active_car_id);
    copy_str_clean(eng->spot.car_name, sizeof(eng->spot.car_name), eng->active_car_name);

    /* Snapshot latest RF fingerprint if fresh (<= 30s) */
    if (eng->latest_ap_count > 0U && (ts_ms - eng->latest_ap_ts_ms) <= 30000LL) {
        eng->spot.ap_count = eng->latest_ap_count;
        memcpy(eng->spot.aps, eng->latest_aps, eng->latest_ap_count * sizeof(dijun_park_ap_t));
    }

    eng->pending_baro_count = 0U;
    eng->park_baro_locked = false;
    eng->park_baro_locked_hpa = eng->spot.park_pressure_hpa;
    eng->exit_baro_candidate_hpa = 0.0f;
    eng->exit_baro_stable_since_ms = 0;
    eng->leave_started_ms = ts_ms;

    recompute_floor(eng);
    eng->state = DIJUN_PARK_STATE_LEAVE_CAR_PENDING;
    update_sensor_gate(eng);
}

static void finalize_parked(dijun_park_engine_t *eng, int64_t ts_ms) {
    if (!eng) return;
    eng->spot.updated_ts_ms = ts_ms;
    recompute_floor(eng);
    eng->state = DIJUN_PARK_STATE_PARKED;
    eng->walk_steps_acc = 0;
    eng->walk_window_start_ms = 0;
    eng->high_speed_since_ms = 0;
    eng->low_speed_since_ms = 0;
    update_sensor_gate(eng);
}

/* ============================================================================
 * Car Bluetooth Profile Management
 * ============================================================================ */

int dijun_park_add_car(dijun_park_engine_t *eng, const char *car_id, const char *car_name) {
    if (!eng || !car_id || car_id[0] == '\0') return -EINVAL;
    char norm[DIJUN_PARK_BSSID_LEN];
    dijun_park_sanitize_id(car_id, norm, sizeof(norm));
    if (norm[0] == '\0') return -EINVAL;

    for (uint32_t i = 0U; i < eng->car_count; ++i) {
        if (strcmp(eng->cars[i].id, norm) == 0) {
            copy_str_clean(eng->cars[i].name, sizeof(eng->cars[i].name),
                           car_name ? car_name : "Car");
            return 0;
        }
    }
    if (eng->car_count >= DIJUN_PARK_MAX_CARS) return -ENOSPC;
    snprintf(eng->cars[eng->car_count].id, sizeof(eng->cars[eng->car_count].id), "%s", norm);
    copy_str_clean(eng->cars[eng->car_count].name, sizeof(eng->cars[eng->car_count].name),
                   car_name ? car_name : "Car");
    eng->car_count++;
    return 0;
}

int dijun_park_remove_car(dijun_park_engine_t *eng, const char *car_id) {
    if (!eng || !car_id) return -EINVAL;
    char norm[DIJUN_PARK_BSSID_LEN];
    dijun_park_sanitize_id(car_id, norm, sizeof(norm));
    for (uint32_t i = 0U; i < eng->car_count; ++i) {
        if (strcmp(eng->cars[i].id, norm) == 0) {
            for (uint32_t j = i + 1U; j < eng->car_count; ++j) {
                eng->cars[j - 1U] = eng->cars[j];
            }
            eng->car_count--;
            return 0;
        }
    }
    return -ENOENT;
}

bool dijun_park_is_known_car(const dijun_park_engine_t *eng, const char *car_id,
                             char *name_out, size_t name_cap) {
    if (!eng || !car_id || car_id[0] == '\0') return false;
    char norm[DIJUN_PARK_BSSID_LEN];
    dijun_park_sanitize_id(car_id, norm, sizeof(norm));
    for (uint32_t i = 0U; i < eng->car_count; ++i) {
        if (strcmp(eng->cars[i].id, norm) == 0) {
            if (name_out && name_cap > 0U) {
                snprintf(name_out, name_cap, "%s", eng->cars[i].name);
            }
            return true;
        }
    }
    return false;
}

/* ============================================================================
 * Event Feeds
 * ============================================================================ */

void dijun_park_on_gnss(dijun_park_engine_t *eng, const dijun_park_gnss_t *fix) {
    if (!eng || !fix || !fix->valid) return;
    if (!isfinite(fix->lat_wgs84) || !isfinite(fix->lon_wgs84) ||
        fix->lat_wgs84 < -90.0 || fix->lat_wgs84 > 90.0 ||
        fix->lon_wgs84 < -180.0 || fix->lon_wgs84 > 180.0) {
        return;
    }

    eng->last_gnss = *fix;
    if (fix->h_acc_m <= 25.0f) {
        eng->surface_anchor = *fix;
    }

    /* Check auto-clear when user has returned to car and started driving away */
    if (eng->state == DIJUN_PARK_STATE_PARKED && eng->spot.active) {
        if (fix->speed_mps >= 5.0f && fix->h_acc_m <= 25.0f) {
            if (eng->reboard_high_speed_since_ms == 0) {
                eng->reboard_high_speed_since_ms = fix->ts_ms;
            } else if ((fix->ts_ms - eng->reboard_high_speed_since_ms) >= 10000LL) {
                /* Driven away -> enter DRIVING and archive previous spot */
                push_history(eng, &eng->spot);
                memset(&eng->spot, 0, sizeof(eng->spot));
                eng->state = DIJUN_PARK_STATE_DRIVING;
                eng->reboard_high_speed_since_ms = 0;
                update_sensor_gate(eng);
                return;
            }
        } else {
            eng->reboard_high_speed_since_ms = 0;
        }
    }

    /* Detect driving onset from IDLE without Car BT */
    if (eng->state == DIJUN_PARK_STATE_IDLE) {
        if (fix->speed_mps >= eng->cfg.driving_speed_mps && fix->h_acc_m <= 25.0f) {
            if (eng->high_speed_since_ms == 0) {
                eng->high_speed_since_ms = fix->ts_ms;
            } else if ((fix->ts_ms - eng->high_speed_since_ms) >= eng->cfg.driving_confirm_ms) {
                eng->state = DIJUN_PARK_STATE_DRIVING;
                eng->low_speed_since_ms = 0;
                update_sensor_gate(eng);
            }
        } else {
            eng->high_speed_since_ms = 0;
        }
        return;
    }

    /* While DRIVING, detect low-speed arrival or garage ramp entry */
    if (eng->state == DIJUN_PARK_STATE_DRIVING) {
        if (fix->speed_mps < 1.5f) {
            if (eng->low_speed_since_ms == 0) {
                eng->low_speed_since_ms = fix->ts_ms;
            }
        } else {
            eng->low_speed_since_ms = 0;
            eng->walk_steps_acc = 0;
        }
        return;
    }

    /* If GNSS returns with high outdoor accuracy during LEAVE_CAR_PENDING,
     * user has walked back out to surface -> lock current barometer as ground exit! */
    if (eng->state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING && fix->h_acc_m <= 15.0f) {
        if (eng->last_pressure_hpa >= 300.0f &&
            (fix->ts_ms - eng->last_pressure_ts_ms) <= 10000LL) {
            /* Only treat as elevator ground exit if pressure dropped meaningfully
             * relative to park_pressure (i.e. climbed up >= 1.8m) */
            float climb_m = dijun_park_baro_delta_m(eng->last_pressure_hpa,
                                                    eng->spot.park_pressure_hpa);
            if (climb_m <= -1.8f) {
                eng->spot.exit_pressure_hpa = eng->last_pressure_hpa;
                recompute_floor(eng);
                finalize_parked(eng, fix->ts_ms);
            }
        }
    }
}

void dijun_park_on_barometer(dijun_park_engine_t *eng, float pressure_hpa, int64_t ts_ms) {
    if (!eng || !isfinite(pressure_hpa) || pressure_hpa < 300.0f || pressure_hpa > 1100.0f) {
        return;
    }
    eng->last_pressure_hpa = pressure_hpa;
    eng->last_pressure_ts_ms = ts_ms;

    if (eng->state == DIJUN_PARK_STATE_IDLE || eng->state == DIJUN_PARK_STATE_DRIVING) {
        /* Keep surface pressure reference calibrated while outdoor GNSS is fresh & accurate */
        bool outdoor = (eng->last_gnss.valid && eng->last_gnss.h_acc_m <= 20.0f &&
                        (ts_ms - eng->last_gnss.ts_ms) <= 6000LL);
        if (outdoor || !eng->has_surface_pressure) {
            if (!eng->has_surface_pressure) {
                eng->surface_pressure_hpa = pressure_hpa;
                eng->has_surface_pressure = true;
            } else {
                /* Exponential moving average rejects wind gusts */
                eng->surface_pressure_hpa = 0.8f * eng->surface_pressure_hpa + 0.2f * pressure_hpa;
            }
        } else if (eng->state == DIJUN_PARK_STATE_DRIVING && eng->has_surface_pressure) {
            /* GNSS stale + pressure rising >= +0.18 hPa (~1.5m downward ramp) -> GARAGE_ENTRY */
            if ((pressure_hpa - eng->surface_pressure_hpa) >= 0.18f) {
                eng->state = DIJUN_PARK_STATE_GARAGE_ENTRY;
                update_sensor_gate(eng);
            }
        }
        return;
    }

    if (eng->state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING) {
        /* First 5 seconds: collect stationary barometer median right at the car */
        if (!eng->park_baro_locked) {
            if (eng->pending_baro_count < DIJUN_PARK_BARO_WIN) {
                eng->pending_baro[eng->pending_baro_count++] = pressure_hpa;
            }
            if ((ts_ms - eng->leave_started_ms) >= 5000LL ||
                eng->pending_baro_count >= 5U) {
                eng->park_baro_locked_hpa = compute_median_f(eng->pending_baro,
                                                             eng->pending_baro_count);
                eng->park_baro_locked = true;
                eng->spot.park_pressure_hpa = eng->park_baro_locked_hpa;
                recompute_floor(eng);
            }
        } else {
            /* Track elevator climb to ground level: pressure drops >= 0.20 hPa then stabilizes */
            if (eng->park_baro_locked_hpa - pressure_hpa >= 0.20f) {
                if (eng->exit_baro_candidate_hpa < 300.0f ||
                    fabsf(pressure_hpa - eng->exit_baro_candidate_hpa) > 0.08f) {
                    eng->exit_baro_candidate_hpa = pressure_hpa;
                    eng->exit_baro_stable_since_ms = ts_ms;
                } else if ((ts_ms - eng->exit_baro_stable_since_ms) >= 8000LL) {
                    /* Elevator stopped at upper/ground floor; update exit pressure */
                    eng->spot.exit_pressure_hpa = pressure_hpa;
                    recompute_floor(eng);
                }
            }
        }
    }
}

void dijun_park_on_steps(dijun_park_engine_t *eng, int32_t delta_steps, int64_t ts_ms) {
    if (!eng || delta_steps <= 0) return;
    if (eng->state != DIJUN_PARK_STATE_DRIVING &&
        eng->state != DIJUN_PARK_STATE_GARAGE_ENTRY) {
        return;
    }

    /* High-speed guard: ignore pocket-shake steps while car is still moving fast */
    if (eng->last_gnss.valid && (ts_ms - eng->last_gnss.ts_ms) <= 10000LL &&
        eng->last_gnss.speed_mps > eng->cfg.leave_max_speed_mps) {
        eng->walk_steps_acc = 0;
        eng->walk_window_start_ms = 0;
        return;
    }

    if (eng->walk_window_start_ms == 0 || (ts_ms - eng->walk_window_start_ms) > 45000LL) {
        eng->walk_window_start_ms = ts_ms;
        eng->walk_steps_acc = 0;
    }
    eng->walk_steps_acc += delta_steps;

    /* If no known car BT is connected, driving/garage -> sustained walking triggers parking */
    if (!eng->car_bt_connected && eng->walk_steps_acc >= eng->cfg.walk_steps_trigger) {
        begin_leave_car(eng, DIJUN_PARK_SRC_IMU_WALK, ts_ms);
    }
}

void dijun_park_on_bt_event(dijun_park_engine_t *eng, bool connected,
                            const char *bt_id, const char *bt_name, int64_t ts_ms) {
    if (!eng || !bt_id || bt_id[0] == '\0') return;
    char norm[DIJUN_PARK_BSSID_LEN];
    dijun_park_sanitize_id(bt_id, norm, sizeof(norm));
    char known_name[DIJUN_PARK_NAME_LEN];
    if (!dijun_park_is_known_car(eng, norm, known_name, sizeof(known_name))) {
        return;
    }

    if (connected) {
        eng->car_bt_connected = true;
        snprintf(eng->active_car_id, sizeof(eng->active_car_id), "%s", norm);
        copy_str_clean(eng->active_car_name, sizeof(eng->active_car_name),
                       (bt_name && bt_name[0]) ? bt_name : known_name);
        if (eng->state == DIJUN_PARK_STATE_IDLE) {
            eng->state = DIJUN_PARK_STATE_DRIVING;
            update_sensor_gate(eng);
        }
        return;
    }

    /* Disconnected from known car BT */
    eng->car_bt_connected = false;
    if (eng->state != DIJUN_PARK_STATE_DRIVING &&
        eng->state != DIJUN_PARK_STATE_GARAGE_ENTRY) {
        return;
    }
    /* Anti-false-positive speed gate (like Higeo: ignore leave-car if moving fast) */
    if (eng->last_gnss.valid && (ts_ms - eng->last_gnss.ts_ms) <= 10000LL &&
        eng->last_gnss.speed_mps > eng->cfg.leave_max_speed_mps) {
        return;
    }
    begin_leave_car(eng, DIJUN_PARK_SRC_BT_DISCONN, ts_ms);
}

static void store_sorted_aps(dijun_park_ap_t *dst, uint32_t *dst_cnt,
                             const dijun_park_ap_t *src, uint32_t src_cnt) {
    dijun_park_ap_t tmp[DIJUN_PARK_MAX_APS];
    uint32_t n = 0U;
    for (uint32_t i = 0U; i < src_cnt; ++i) {
        char norm[DIJUN_PARK_BSSID_LEN];
        dijun_park_sanitize_id(src[i].bssid, norm, sizeof(norm));
        if (norm[0] == '\0') continue;
        if (src[i].rssi_dbm < -110 || src[i].rssi_dbm > 0) continue;

        /* Deduplicate BSSID keeping stronger RSSI */
        bool dup = false;
        for (uint32_t k = 0U; k < n; ++k) {
            if (strcmp(tmp[k].bssid, norm) == 0) {
                if (src[i].rssi_dbm > tmp[k].rssi_dbm) {
                    tmp[k].rssi_dbm = src[i].rssi_dbm;
                    tmp[k].freq_mhz = src[i].freq_mhz;
                }
                dup = true;
                break;
            }
        }
        if (dup) continue;

        if (n < DIJUN_PARK_MAX_APS) {
            snprintf(tmp[n].bssid, sizeof(tmp[n].bssid), "%s", norm);
            tmp[n].rssi_dbm = src[i].rssi_dbm;
            tmp[n].freq_mhz = src[i].freq_mhz;
            n++;
        } else {
            /* Replace weakest if new AP is stronger */
            uint32_t min_idx = 0U;
            for (uint32_t k = 1U; k < n; ++k) {
                if (tmp[k].rssi_dbm < tmp[min_idx].rssi_dbm) min_idx = k;
            }
            if (src[i].rssi_dbm > tmp[min_idx].rssi_dbm) {
                snprintf(tmp[min_idx].bssid, sizeof(tmp[min_idx].bssid), "%s", norm);
                tmp[min_idx].rssi_dbm = src[i].rssi_dbm;
                tmp[min_idx].freq_mhz = src[i].freq_mhz;
            }
        }
    }
    /* Sort descending by RSSI */
    for (uint32_t i = 1U; i < n; ++i) {
        dijun_park_ap_t key = tmp[i];
        uint32_t j = i;
        while (j > 0U && tmp[j - 1U].rssi_dbm < key.rssi_dbm) {
            tmp[j] = tmp[j - 1U];
            --j;
        }
        tmp[j] = key;
    }
    memcpy(dst, tmp, n * sizeof(dijun_park_ap_t));
    *dst_cnt = n;
}

void dijun_park_on_wifi_scan(dijun_park_engine_t *eng, const dijun_park_ap_t *aps,
                             uint32_t count, int64_t ts_ms) {
    if (!eng || !aps || count == 0U) return;
    store_sorted_aps(eng->latest_aps, &eng->latest_ap_count, aps, count);
    eng->latest_ap_ts_ms = ts_ms;

    /* Capture initial garage AP snapshot right at the car during first 15s of leave-car */
    if (eng->state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING &&
        (ts_ms - eng->leave_started_ms) <= 15000LL &&
        eng->latest_ap_count > eng->spot.ap_count) {
        eng->spot.ap_count = eng->latest_ap_count;
        memcpy(eng->spot.aps, eng->latest_aps, eng->latest_ap_count * sizeof(dijun_park_ap_t));
        recompute_floor(eng);
    }
}

void dijun_park_on_tick(dijun_park_engine_t *eng, int64_t now_ms) {
    if (!eng) return;
    if (eng->state == DIJUN_PARK_STATE_DRIVING && eng->last_gnss.valid) {
        if ((now_ms - eng->last_gnss.ts_ms) >= eng->cfg.gnss_dropout_ms &&
            eng->last_gnss.speed_mps < 12.0f) {
            eng->state = DIJUN_PARK_STATE_GARAGE_ENTRY;
            update_sensor_gate(eng);
        }
    } else if (eng->state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING) {
        if ((now_ms - eng->leave_started_ms) >= eng->cfg.leave_window_ms) {
            finalize_parked(eng, now_ms);
        }
    }
}

/* ============================================================================
 * Manual Pin / Note / Clear
 * ============================================================================ */

int dijun_park_manual_pin(dijun_park_engine_t *eng, double lat_wgs84, double lon_wgs84,
                          int32_t floor_index, const char *pillar_note, int64_t ts_ms) {
    if (!eng) return -EINVAL;
    if (!isfinite(lat_wgs84) || !isfinite(lon_wgs84) ||
        lat_wgs84 < -90.0 || lat_wgs84 > 90.0 ||
        lon_wgs84 < -180.0 || lon_wgs84 > 180.0) {
        return -EINVAL;
    }
    if (floor_index < -8 || floor_index > 20) return -EINVAL;
    if (eng->spot.active) push_history(eng, &eng->spot);

    memset(&eng->spot, 0, sizeof(eng->spot));
    eng->spot.active = true;
    eng->spot.source = DIJUN_PARK_SRC_MANUAL;
    eng->spot.parked_ts_ms = ts_ms;
    eng->spot.updated_ts_ms = ts_ms;
    eng->spot.lat_wgs84 = lat_wgs84;
    eng->spot.lon_wgs84 = lon_wgs84;
    dijun_coord_wgs84_to_gcj02(lat_wgs84, lon_wgs84,
                               &eng->spot.lat_gcj02, &eng->spot.lon_gcj02);
    eng->spot.anchor_acc_m = eng->last_gnss.valid ? eng->last_gnss.h_acc_m : 15.0f;
    eng->spot.floor_index = floor_index;
    eng->spot.is_underground = (floor_index < 0);
    if (floor_index < 0) {
        snprintf(eng->spot.floor_label, sizeof(eng->spot.floor_label), "B%d", -floor_index);
    } else if (floor_index == 0) {
        snprintf(eng->spot.floor_label, sizeof(eng->spot.floor_label), "G");
    } else {
        snprintf(eng->spot.floor_label, sizeof(eng->spot.floor_label), "F%d", floor_index);
    }
    eng->spot.floor_confidence = 1.0f;
    if (eng->last_pressure_hpa >= 300.0f) {
        eng->spot.park_pressure_hpa = eng->last_pressure_hpa;
    }
    copy_str_clean(eng->spot.pillar_note, sizeof(eng->spot.pillar_note), pillar_note);
    if (eng->latest_ap_count > 0U && (ts_ms - eng->latest_ap_ts_ms) <= 60000LL) {
        eng->spot.ap_count = eng->latest_ap_count;
        memcpy(eng->spot.aps, eng->latest_aps, eng->latest_ap_count * sizeof(dijun_park_ap_t));
    }

    eng->state = DIJUN_PARK_STATE_PARKED;
    update_sensor_gate(eng);
    return 0;
}

int dijun_park_update_note(dijun_park_engine_t *eng, const char *pillar_note, int64_t ts_ms) {
    if (!eng || !eng->spot.active) return -ENOENT;
    copy_str_clean(eng->spot.pillar_note, sizeof(eng->spot.pillar_note), pillar_note);
    eng->spot.updated_ts_ms = ts_ms;
    return 0;
}

void dijun_park_clear(dijun_park_engine_t *eng, int64_t ts_ms) {
    if (!eng) return;
    (void)ts_ms;
    if (eng->spot.active) push_history(eng, &eng->spot);
    memset(&eng->spot, 0, sizeof(eng->spot));
    eng->state = DIJUN_PARK_STATE_IDLE;
    eng->reboard_high_speed_since_ms = 0;
    update_sensor_gate(eng);
}

/* ============================================================================
 * Return-to-Car Underground Garage Matcher
 * ============================================================================ */

int dijun_park_match_current(const dijun_park_engine_t *eng,
                             const dijun_park_ap_t *cur_aps, uint32_t cur_count,
                             float cur_pressure_hpa, bool has_pressure,
                             dijun_park_match_t *out) {
    if (!eng || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (!eng->spot.active) return -ENOENT;

    /* 1. RF fingerprint weighted similarity */
    dijun_park_ap_t norm_cur[DIJUN_PARK_MAX_APS];
    uint32_t norm_cnt = 0U;
    if (cur_aps && cur_count > 0U) {
        store_sorted_aps(norm_cur, &norm_cnt, cur_aps, cur_count);
    }

    int32_t matched = 0;
    double rssi_sim_sum = 0.0;
    for (uint32_t i = 0U; i < eng->spot.ap_count; ++i) {
        for (uint32_t j = 0U; j < norm_cnt; ++j) {
            if (strcmp(eng->spot.aps[i].bssid, norm_cur[j].bssid) == 0) {
                matched++;
                double diff = (double)(eng->spot.aps[i].rssi_dbm - norm_cur[j].rssi_dbm);
                /* Gaussian similarity with sigma = 10 dBm */
                rssi_sim_sum += exp(-(diff * diff) / 200.0);
                break;
            }
        }
    }
    uint32_t union_cnt = eng->spot.ap_count + norm_cnt - (uint32_t)matched;
    float rf_score = 0.0f;
    if (union_cnt > 0U && matched > 0) {
        float jaccard = (float)matched / (float)union_cnt;
        float rssi_avg = (float)(rssi_sim_sum / (double)matched);
        rf_score = 0.55f * jaccard + 0.45f * rssi_avg;
    }

    /* 2. Barometer floor difference relative to car's locked pressure */
    int32_t floor_delta = 0;
    float baro_bonus = 0.0f;
    if (has_pressure && eng->spot.park_pressure_hpa >= 300.0f &&
        cur_pressure_hpa >= 300.0f && cur_pressure_hpa <= 1100.0f) {
        /* Positive dh means user is HIGHER than car */
        float dh_rel_car = dijun_park_baro_delta_m(eng->spot.park_pressure_hpa, cur_pressure_hpa);
        float fh = eng->cfg.floor_height_m;
        if (dh_rel_car >= 1.8f) {
            floor_delta = (int32_t)floorf((dh_rel_car + fh * 0.45f) / fh);
        } else if (dh_rel_car <= -1.8f) {
            floor_delta = -(int32_t)floorf((-dh_rel_car + fh * 0.45f) / fh);
        } else {
            floor_delta = 0;
            baro_bonus = 0.25f;
        }
        int32_t est_cur_floor = eng->spot.floor_index + floor_delta;
        if (est_cur_floor < 0) {
            snprintf(out->current_floor, sizeof(out->current_floor), "B%d", -est_cur_floor);
        } else if (est_cur_floor == 0) {
            snprintf(out->current_floor, sizeof(out->current_floor), "G");
        } else {
            snprintf(out->current_floor, sizeof(out->current_floor), "F%d", est_cur_floor);
        }
    } else {
        snprintf(out->current_floor, sizeof(out->current_floor), "UNKNOWN");
    }

    out->matched_aps = matched;
    out->rf_score = rf_score;
    out->floor_delta = floor_delta;
    float combined = rf_score * 0.75f + baro_bonus;
    if (combined > 1.0f) combined = 1.0f;
    if (floor_delta != 0) combined *= 0.4f;
    out->match_score = combined;

    if (floor_delta > 0) {
        snprintf(out->guidance, sizeof(out->guidance),
                 "GO_DOWN_%d_FLOORS_TO_%s", floor_delta, eng->spot.floor_label);
    } else if (floor_delta < 0) {
        snprintf(out->guidance, sizeof(out->guidance),
                 "GO_UP_%d_FLOORS_TO_%s", -floor_delta, eng->spot.floor_label);
    } else if (rf_score >= 0.60f) {
        snprintf(out->guidance, sizeof(out->guidance),
                 "NEAR_CAR_SAME_FLOOR_%s", eng->spot.floor_label);
    } else {
        snprintf(out->guidance, sizeof(out->guidance),
                 "SAME_FLOOR_%s_WALK_TO_ANCHOR", eng->spot.floor_label);
    }
    return 0;
}

/* ============================================================================
 * JSON Serialization & Atomic 0600 Persistence (ZERO chmod/fchmod)
 * ============================================================================ */

static void json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0U) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t oi = 0U;
    for (size_t i = 0U; src[i] != '\0' && oi + 2U < cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[oi++] = '\\';
            dst[oi++] = (char)c;
        } else if (c >= 0x20U && c != 0x7FU) {
            dst[oi++] = (char)c;
        }
    }
    dst[oi] = '\0';
}

int dijun_park_format_nav_uris(const dijun_park_spot_t *spot, char *json_out, size_t cap) {
    if (!spot || !json_out || cap < 128U) return -EINVAL;
    if (!spot->active) return -ENOENT;
    char note_esc[DIJUN_PARK_NOTE_LEN * 2U];
    json_escape(spot->pillar_note, note_esc, sizeof(note_esc));
    int n = snprintf(json_out, cap,
        "{\"geo_wgs84\":\"geo:%.6f,%.6f?q=%.6f,%.6f(Car_%s)\","
        "\"amap_gcj02\":\"androidamap://route/plan/?dlat=%.6f&dlon=%.6f&dname=Car_%s&dev=0&t=2\","
        "\"petal_gcj02\":\"maps://navigation?daddr=%.6f,%.6f&type=walk\","
        "\"floor\":\"%s\",\"note\":\"%s\"}",
        spot->lat_wgs84, spot->lon_wgs84, spot->lat_wgs84, spot->lon_wgs84, spot->floor_label,
        spot->lat_gcj02, spot->lon_gcj02, spot->floor_label,
        spot->lat_gcj02, spot->lon_gcj02,
        spot->floor_label, note_esc);
    if (n < 0 || (size_t)n >= cap) return -ENOSPC;
    return n;
}

int dijun_park_status_to_json(const dijun_park_engine_t *eng, int64_t now_ms,
                              char *out, size_t cap) {
    if (!eng || !out || cap < 256U) return -EINVAL;
    const dijun_park_spot_t *sp = &eng->spot;
    char car_esc[DIJUN_PARK_NAME_LEN * 2U];
    char note_esc[DIJUN_PARK_NOTE_LEN * 2U];
    json_escape(sp->car_name, car_esc, sizeof(car_esc));
    json_escape(sp->pillar_note, note_esc, sizeof(note_esc));

    int64_t elapsed_s = (sp->active && now_ms >= sp->parked_ts_ms)
                        ? (now_ms - sp->parked_ts_ms) / 1000LL : 0LL;

    int n = snprintf(out, cap,
        "{\"state\":\"%s\",\"sensors_requested\":%s,\"active\":%s,"
        "\"source\":\"%s\",\"parked_ts_ms\":%lld,\"elapsed_s\":%lld,"
        "\"lat_wgs84\":%.6f,\"lon_wgs84\":%.6f,"
        "\"lat_gcj02\":%.6f,\"lon_gcj02\":%.6f,"
        "\"alt_m\":%.2f,\"anchor_acc_m\":%.1f,"
        "\"is_underground\":%s,\"floor_index\":%d,\"floor_label\":\"%s\","
        "\"floor_confidence\":%.2f,\"delta_height_m\":%.2f,"
        "\"ref_hpa\":%.2f,\"park_hpa\":%.2f,\"exit_hpa\":%.2f,"
        "\"car_name\":\"%s\",\"pillar_note\":\"%s\","
        "\"ap_count\":%u,\"known_cars\":%u,\"history_count\":%u}",
        dijun_park_state_name(eng->state),
        eng->sensors_requested ? "true" : "false",
        sp->active ? "true" : "false",
        dijun_park_source_name(sp->source),
        (long long)sp->parked_ts_ms,
        (long long)elapsed_s,
        sp->lat_wgs84, sp->lon_wgs84,
        sp->lat_gcj02, sp->lon_gcj02,
        sp->alt_m, (double)sp->anchor_acc_m,
        sp->is_underground ? "true" : "false",
        sp->floor_index,
        sp->floor_label[0] ? sp->floor_label : "G",
        (double)sp->floor_confidence,
        (double)sp->delta_height_m,
        (double)sp->ref_pressure_hpa,
        (double)sp->park_pressure_hpa,
        (double)sp->exit_pressure_hpa,
        car_esc, note_esc,
        sp->ap_count, eng->car_count, eng->history_count);
    if (n < 0 || (size_t)n >= cap) return -ENOSPC;
    return n;
}

/* Full persistence format includes APs & car IDs (stored ONLY locally in 0600 file) */
static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        off += (size_t)w;
    }
    return 0;
}

int dijun_park_save_atomic(const dijun_park_engine_t *eng) {
    if (!eng || eng->cfg.state_path[0] == '\0') return -EINVAL;

    char buf[8192];
    size_t off = 0U;
    const dijun_park_spot_t *sp = &eng->spot;
    char car_name_esc[DIJUN_PARK_NAME_LEN * 2U];
    char note_esc[DIJUN_PARK_NOTE_LEN * 2U];
    json_escape(sp->car_name, car_name_esc, sizeof(car_name_esc));
    json_escape(sp->pillar_note, note_esc, sizeof(note_esc));

    int n = snprintf(buf + off, sizeof(buf) - off,
        "{\n"
        "  \"version\": 1,\n"
        "  \"active\": %d,\n"
        "  \"source\": %d,\n"
        "  \"parked_ts_ms\": %lld,\n"
        "  \"updated_ts_ms\": %lld,\n"
        "  \"lat_wgs84\": %.7f,\n"
        "  \"lon_wgs84\": %.7f,\n"
        "  \"alt_m\": %.2f,\n"
        "  \"anchor_acc_m\": %.2f,\n"
        "  \"ref_hpa\": %.3f,\n"
        "  \"park_hpa\": %.3f,\n"
        "  \"exit_hpa\": %.3f,\n"
        "  \"floor_index\": %d,\n"
        "  \"floor_confidence\": %.3f,\n"
        "  \"car_id\": \"%s\",\n"
        "  \"car_name\": \"%s\",\n"
        "  \"pillar_note\": \"%s\",\n"
        "  \"aps\": [",
        sp->active ? 1 : 0, (int)sp->source,
        (long long)sp->parked_ts_ms, (long long)sp->updated_ts_ms,
        sp->lat_wgs84, sp->lon_wgs84, sp->alt_m, (double)sp->anchor_acc_m,
        (double)sp->ref_pressure_hpa, (double)sp->park_pressure_hpa,
        (double)sp->exit_pressure_hpa, sp->floor_index, (double)sp->floor_confidence,
        sp->car_id, car_name_esc, note_esc);
    if (n < 0 || (size_t)n >= sizeof(buf) - off) return -ENOSPC;
    off += (size_t)n;

    for (uint32_t i = 0U; i < sp->ap_count && i < DIJUN_PARK_MAX_APS; ++i) {
        n = snprintf(buf + off, sizeof(buf) - off,
                     "%s{\"b\":\"%s\",\"r\":%d,\"f\":%d}",
                     (i > 0U) ? "," : "",
                     sp->aps[i].bssid, sp->aps[i].rssi_dbm, sp->aps[i].freq_mhz);
        if (n < 0 || (size_t)n >= sizeof(buf) - off) return -ENOSPC;
        off += (size_t)n;
    }

    n = snprintf(buf + off, sizeof(buf) - off, "],\n  \"cars\": [");
    if (n < 0 || (size_t)n >= sizeof(buf) - off) return -ENOSPC;
    off += (size_t)n;

    for (uint32_t i = 0U; i < eng->car_count && i < DIJUN_PARK_MAX_CARS; ++i) {
        char cn[DIJUN_PARK_NAME_LEN * 2U];
        json_escape(eng->cars[i].name, cn, sizeof(cn));
        n = snprintf(buf + off, sizeof(buf) - off,
                     "%s{\"id\":\"%s\",\"n\":\"%s\"}",
                     (i > 0U) ? "," : "", eng->cars[i].id, cn);
        if (n < 0 || (size_t)n >= sizeof(buf) - off) return -ENOSPC;
        off += (size_t)n;
    }

    n = snprintf(buf + off, sizeof(buf) - off, "]\n}\n");
    if (n < 0 || (size_t)n >= sizeof(buf) - off) return -ENOSPC;
    off += (size_t)n;

    /* Atomic 0600 write via umask + O_CREAT|O_EXCL|O_NOFOLLOW + fsync + rename (ZERO chmod/fchmod) */
    char tmp_path[300];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld",
             eng->cfg.state_path, (long)getpid());
    (void)unlink(tmp_path);

    mode_t old_mask = umask(0077);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    umask(old_mask);
    if (fd < 0) return -errno;

    int rc = write_all_fd(fd, buf, off);
    if (rc == 0 && fsync(fd) < 0) rc = -errno;
    close(fd);
    if (rc != 0) {
        (void)unlink(tmp_path);
        return rc;
    }
    if (rename(tmp_path, eng->cfg.state_path) < 0) {
        int e = -errno;
        (void)unlink(tmp_path);
        return e;
    }

    /* Best-effort directory fsync */
    char dir_path[256];
    snprintf(dir_path, sizeof(dir_path), "%s", eng->cfg.state_path);
    char *slash = strrchr(dir_path, '/');
    if (slash) {
        *slash = '\0';
        int dfd = open(dir_path[0] ? dir_path : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            (void)fsync(dfd);
            close(dfd);
        }
    }
    return 0;
}

/* Minimal strict JSON field extractors for self-written state file */
static bool extract_json_num(const char *json, const char *key, double *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p || !isfinite(v)) return false;
    *out = v;
    return true;
}

static bool extract_json_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return false;
    p++;
    size_t oi = 0U;
    while (*p && *p != '"' && oi + 1U < cap) {
        if (*p == '\\' && p[1] != '\0') p++;
        out[oi++] = *p++;
    }
    out[oi] = '\0';
    return true;
}

int dijun_park_load_state(dijun_park_engine_t *eng) {
    if (!eng || eng->cfg.state_path[0] == '\0') return -EINVAL;
    int fd = open(eng->cfg.state_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;

    char buf[8192];
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return (r < 0) ? -errno : -EINVAL;
    buf[r] = '\0';

    double v = 0.0;
    if (extract_json_num(buf, "active", &v) && v >= 0.5) {
        dijun_park_spot_t sp;
        memset(&sp, 0, sizeof(sp));
        sp.active = true;
        if (extract_json_num(buf, "source", &v)) sp.source = (dijun_park_source_t)(int)v;
        if (extract_json_num(buf, "parked_ts_ms", &v)) sp.parked_ts_ms = (int64_t)v;
        if (extract_json_num(buf, "updated_ts_ms", &v)) sp.updated_ts_ms = (int64_t)v;
        if (extract_json_num(buf, "lat_wgs84", &v)) sp.lat_wgs84 = v;
        if (extract_json_num(buf, "lon_wgs84", &v)) sp.lon_wgs84 = v;
        dijun_coord_wgs84_to_gcj02(sp.lat_wgs84, sp.lon_wgs84, &sp.lat_gcj02, &sp.lon_gcj02);
        if (extract_json_num(buf, "alt_m", &v)) sp.alt_m = v;
        if (extract_json_num(buf, "anchor_acc_m", &v)) sp.anchor_acc_m = (float)v;
        if (extract_json_num(buf, "ref_hpa", &v)) sp.ref_pressure_hpa = (float)v;
        if (extract_json_num(buf, "park_hpa", &v)) sp.park_pressure_hpa = (float)v;
        if (extract_json_num(buf, "exit_hpa", &v)) sp.exit_pressure_hpa = (float)v;
        if (extract_json_num(buf, "floor_index", &v)) sp.floor_index = (int32_t)v;
        if (extract_json_num(buf, "floor_confidence", &v)) sp.floor_confidence = (float)v;
        sp.is_underground = (sp.floor_index < 0);
        if (sp.floor_index < 0) {
            snprintf(sp.floor_label, sizeof(sp.floor_label), "B%d", -sp.floor_index);
        } else if (sp.floor_index == 0) {
            snprintf(sp.floor_label, sizeof(sp.floor_label), "G");
        } else {
            snprintf(sp.floor_label, sizeof(sp.floor_label), "F%d", sp.floor_index);
        }
        (void)extract_json_str(buf, "car_id", sp.car_id, sizeof(sp.car_id));
        (void)extract_json_str(buf, "car_name", sp.car_name, sizeof(sp.car_name));
        (void)extract_json_str(buf, "pillar_note", sp.pillar_note, sizeof(sp.pillar_note));

        /* Parse saved APs array */
        const char *aps_p = strstr(buf, "\"aps\":");
        const char *cars_p = strstr(buf, "\"cars\":");
        if (aps_p) {
            const char *cur = aps_p;
            const char *end_lim = cars_p ? cars_p : (buf + r);
            while (sp.ap_count < DIJUN_PARK_MAX_APS) {
                const char *obj = strstr(cur, "{\"b\":\"");
                if (!obj || obj >= end_lim) break;
                const char *obj_end = strchr(obj, '}');
                if (!obj_end || obj_end >= end_lim) break;
                char slice[128];
                size_t slen = (size_t)(obj_end - obj + 1);
                if (slen >= sizeof(slice)) { cur = obj_end + 1; continue; }
                memcpy(slice, obj, slen);
                slice[slen] = '\0';
                dijun_park_ap_t ap;
                memset(&ap, 0, sizeof(ap));
                double rv = 0.0, fv = 0.0;
                if (extract_json_str(slice, "b", ap.bssid, sizeof(ap.bssid)) &&
                    extract_json_num(slice, "r", &rv)) {
                    ap.rssi_dbm = (int32_t)rv;
                    if (extract_json_num(slice, "f", &fv)) ap.freq_mhz = (int32_t)fv;
                    sp.aps[sp.ap_count++] = ap;
                }
                cur = obj_end + 1;
            }
        }
        eng->spot = sp;
        eng->state = DIJUN_PARK_STATE_PARKED;
        update_sensor_gate(eng);
    }

    /* Parse saved known cars */
    const char *cars_p = strstr(buf, "\"cars\":");
    if (cars_p) {
        const char *cur = cars_p;
        while (eng->car_count < DIJUN_PARK_MAX_CARS) {
            const char *obj = strstr(cur, "{\"id\":\"");
            if (!obj) break;
            const char *obj_end = strchr(obj, '}');
            if (!obj_end) break;
            char slice[160];
            size_t slen = (size_t)(obj_end - obj + 1);
            if (slen >= sizeof(slice)) { cur = obj_end + 1; continue; }
            memcpy(slice, obj, slen);
            slice[slen] = '\0';
            char cid[DIJUN_PARK_BSSID_LEN], cname[DIJUN_PARK_NAME_LEN];
            cid[0] = '\0'; cname[0] = '\0';
            if (extract_json_str(slice, "id", cid, sizeof(cid))) {
                (void)extract_json_str(slice, "n", cname, sizeof(cname));
                (void)dijun_park_add_car(eng, cid, cname[0] ? cname : "Car");
            }
            cur = obj_end + 1;
        }
    }
    return 0;
}
