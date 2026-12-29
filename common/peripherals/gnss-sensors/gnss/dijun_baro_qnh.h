/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_BARO_QNH_H
#define DIJUN_BARO_QNH_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default runtime file paths (HarmonyOS host vs Sidecar bind-mount). */
#define DIJUN_BARO_QNH_DEFAULT_PATH         "/data/vendor/gnss/baro_qnh.json"
#define DIJUN_BARO_ALT_DEFAULT_SIDECAR_PATH "/data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt"
#define DIJUN_BARO_ALT_DEFAULT_VENDOR_PATH  "/data/vendor/gnss/baro_alt_m.txt"

/* Standard atmosphere constants (ISA, spec chapter 5.2). */
#define DIJUN_BARO_ISA_HPA        1013.25
#define DIJUN_BARO_SCALE_M        44330.769
#define DIJUN_BARO_ALPHA          5.255877
#define DIJUN_BARO_INV_ALPHA      0.1902632

/* Time decay & accuracy tiers. */
#define DIJUN_BARO_QNH_HALF_LIFE_H     24.0
#define DIJUN_BARO_QNH_FRESH_MAX_S     (6LL * 3600LL)
#define DIJUN_BARO_QNH_REINIT_AGE_S    (12LL * 3600LL)
#define DIJUN_BARO_QNH_EXPIRE_MAX_S    (72LL * 3600LL)
#define DIJUN_BARO_QNH_VACC_FRESH_M    5.0
#define DIJUN_BARO_QNH_VACC_DECAY_M    15.0
#define DIJUN_BARO_QNH_VACC_ISA_M      35.0

/* 6-level anti-poisoning gate thresholds (spec chapter 5.2). */
#define DIJUN_BARO_QNH_MIN_SV_USED          6U
#define DIJUN_BARO_QNH_MAX_VACC_M           15.0
#define DIJUN_BARO_QNH_MAX_HACC_M           15.0
#define DIJUN_BARO_QNH_MIN_REF_MSL_M        (-300.0)
#define DIJUN_BARO_QNH_MAX_REF_MSL_M        6000.0
#define DIJUN_BARO_QNH_MIN_GEOID_SEP_M      (-120.0)
#define DIJUN_BARO_QNH_MAX_GEOID_SEP_M      120.0
#define DIJUN_BARO_QNH_GGA_MSL_MAX_AGE_MS   3000ULL
#define DIJUN_BARO_QNH_GEOID_MAX_AGE_MS     30000ULL
#define DIJUN_BARO_QNH_MAX_SPEED_MPS        15.0
#define DIJUN_BARO_QNH_MAX_BARO_AGE_S       10LL
#define DIJUN_BARO_QNH_MIN_HPA              300.0
#define DIJUN_BARO_QNH_MAX_HPA              1100.0
#define DIJUN_BARO_QNH_SLOPE_MIN_SPAN_S     2LL
#define DIJUN_BARO_QNH_SLOPE_MAX_GAP_S      60LL
#define DIJUN_BARO_QNH_SLOPE_MAX_DPDT       0.08
#define DIJUN_BARO_QNH_MIN_QNH_HPA          950.0
#define DIJUN_BARO_QNH_MAX_QNH_HPA          1065.0
#define DIJUN_BARO_QNH_HUBER_CLAMP_HPA      3.0
#define DIJUN_BARO_QNH_EMA_ALPHA            0.15
#define DIJUN_BARO_QNH_JUMP_THRESH_HPA      18.0
#define DIJUN_BARO_QNH_PERSIST_MIN_S        30LL
#define DIJUN_BARO_QNH_PERSIST_MIN_DELTA    0.25
#define DIJUN_BARO_QNH_ENGINE_BARO_AGE_S    180LL

#define DIJUN_BARO_QNH_MAX_JSON_BYTES       4096U
#define DIJUN_BARO_ALT_MAX_FILE_BYTES       512U
#define DIJUN_BARO_QNH_PATH_CAP             256U

/* Accuracy / fallback tier identifiers. */
enum {
    DIJUN_BARO_QNH_TIER_ISA      = 0,
    DIJUN_BARO_QNH_TIER_DECAYING = 1,
    DIJUN_BARO_QNH_TIER_FRESH    = 2
};

/* Reference altitude anchor source used for calibration. */
enum {
    DIJUN_BARO_ANCHOR_NONE              = 0,
    DIJUN_BARO_ANCHOR_GGA_MSL           = 1,
    DIJUN_BARO_ANCHOR_ELLIP_MINUS_GEOID = 2
};

/* Return status from dijun_baro_qnh_update(). */
typedef enum {
    DIJUN_BARO_QNH_OK_UPDATED          = 0,
    DIJUN_BARO_QNH_OK_INITIALIZED      = 1,
    DIJUN_BARO_QNH_OK_JUMP_ACCEPTED    = 2,
    DIJUN_BARO_QNH_PENDING_INIT        = 3,
    DIJUN_BARO_QNH_PENDING_JUMP        = 4,
    DIJUN_BARO_QNH_PENDING_SLOPE       = 5,
    DIJUN_BARO_QNH_REJECT_INVALID_ARG  = -1,
    DIJUN_BARO_QNH_REJECT_NOT_HW_FIX   = -2,
    DIJUN_BARO_QNH_REJECT_LOW_SV       = -3,
    DIJUN_BARO_QNH_REJECT_HIGH_ACC     = -4,
    DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR = -5,
    DIJUN_BARO_QNH_REJECT_ALT_RANGE    = -6,
    DIJUN_BARO_QNH_REJECT_HIGH_SPEED   = -7,
    DIJUN_BARO_QNH_REJECT_BARO_INVALID = -8,
    DIJUN_BARO_QNH_REJECT_BARO_STALE   = -9,
    DIJUN_BARO_QNH_REJECT_BARO_SLOPE   = -10,
    DIJUN_BARO_QNH_REJECT_QNH_RANGE    = -11
} DijunBaroQnhStatus;

/* Parsed barometer snapshot from baro_alt_m.txt ("hpa,isa_alt_m,mono_s"). */
typedef struct {
    double hpa;
    double isa_alt_m;
    int64_t mono_s;
    int valid;
} DijunBaroSnapshot;

/* Persisted QNH record stored in baro_qnh.json (read-only shared format). */
typedef struct {
    double qnh_hpa;
    double ref_msl_m;
    double ref_hpa;
    int64_t utc_s;
    double v_acc_m;
    uint32_t sv_used;
    uint32_t samples;
    int valid;
} DijunBaroQnhRecord;

/* Calibration input sample from a GNSS fix plus contemporaneous barometer reading. */
typedef struct {
    int is_hw_fix;              /* 1 = real hardware EVT_LOCATION, 0 = NLP/other */
    uint32_t sv_used;
    double h_acc_m;
    double v_acc_m;
    int has_speed;
    double speed_mps;
    int has_gga_msl;            /* $GNGGA f[9] MSL orthometric height */
    double gga_msl_alt_m;
    uint64_t gga_msl_age_ms;
    int has_ellip_alt;          /* cmd=103 WGS-84 ellipsoidal height */
    double ellip_alt_m;
    int has_geoid_sep;          /* $GNGGA f[11] geoid separation N */
    double geoid_sep_m;
    uint64_t geoid_age_ms;
    double baro_hpa;
    int64_t baro_mono_s;
    int64_t now_mono_s;
    int64_t now_utc_s;
} DijunBaroQnhFix;

/* Diagnostic details returned optionally from dijun_baro_qnh_update(). */
typedef struct {
    DijunBaroQnhStatus status;
    int anchor_source;
    double ref_msl_m;
    double qnh_raw_hpa;
    double qnh_hpa;
    double delta_hpa;
    double slope_dpdt_hpas;
    int slope_count;
    int init_count;
    int jump_count;
    int persist_attempted;
    int persisted;
    int persist_rc;
} DijunBaroQnhUpdateInfo;

/* Result of evaluating MSL altitude from baro pressure + QNH record. */
typedef struct {
    double alt_msl_m;
    double vert_acc_m;
    double qnh_eff_hpa;
    double hpa;
    int64_t baro_mono_s;
    int tier;                   /* DIJUN_BARO_QNH_TIER_* */
} DijunBaroAltEval;

/* Internal 3-point sliding-window barometer point. */
typedef struct {
    double hpa;
    int64_t mono_s;
} DijunBaroSlopePoint;

/* Thread-safe stateful QNH calibrator context (zero heap, zero global mutable state). */
typedef struct {
    pthread_mutex_t lock;
    int initialized;
    char persist_path[DIJUN_BARO_QNH_PATH_CAP];
    DijunBaroQnhRecord rec;
    /* 3-point baro slope window. */
    DijunBaroSlopePoint slope_pts[3];
    int slope_count;
    /* 3-frame cold/re-init median accumulator. */
    double init_buf[3];
    int init_count;
    int64_t init_last_utc_s;
    /* 3-frame consecutive same-direction large-jump accumulator. */
    double jump_buf[3];
    int jump_count;
    int jump_dir;
    int64_t jump_last_utc_s;
    /* Persistence throttle tracking. */
    int has_persisted;
    double last_persist_qnh_hpa;
    int64_t last_persist_utc_s;
    int64_t last_persist_mono_s;
} DijunBaroQnhCtx;

/* Pure standard-atmosphere math helpers (return NAN on invalid/out-of-range inputs). */
double dijun_baro_qnh_calc_raw(double hpa, double ref_msl_m);
double dijun_baro_pressure_to_alt_m(double hpa, double qnh_hpa);

/* Compute time-decayed effective QNH and vertical accuracy tier.
 * Always succeeds when out_qnh_eff_hpa / out_vert_acc_m / out_tier are non-NULL;
 * invalid, future-dated, or >72h expired records fall back cleanly to ISA (35.0 m). */
void dijun_baro_qnh_effective(const DijunBaroQnhRecord *rec,
                              int64_t now_utc_s,
                              double *out_qnh_eff_hpa,
                              double *out_vert_acc_m,
                              int *out_tier);

/* Resolve reference MSL altitude from a fix (f[9] direct <=3s, else h_ellip - N with N valid <=30s). */
DijunBaroQnhStatus dijun_baro_qnh_resolve_msl(const DijunBaroQnhFix *fix,
                                              double *out_ref_msl_m,
                                              int *out_anchor_source);

/* Initialize / destroy QNH calibrator context (persist_path may be NULL to disable writes). */
int dijun_baro_qnh_ctx_init(DijunBaroQnhCtx *ctx, const char *persist_path);
void dijun_baro_qnh_ctx_destroy(DijunBaroQnhCtx *ctx);

/* Feed a valid persisted record into an initialized context (e.g., on daemon startup). */
int dijun_baro_qnh_ctx_seed(DijunBaroQnhCtx *ctx, const DijunBaroQnhRecord *rec);

/* Copy the current QNH record snapshot out of the context (thread-safe). */
int dijun_baro_qnh_ctx_get_record(DijunBaroQnhCtx *ctx, DijunBaroQnhRecord *out);

/* Push a raw baro observation into the 3-point slope window and check |dP/dt| <= 0.08 hPa/s. */
DijunBaroQnhStatus dijun_baro_qnh_push_baro(DijunBaroQnhCtx *ctx,
                                            double hpa,
                                            int64_t baro_mono_s,
                                            double *out_slope_dpdt);

/* Evaluate all 6 gates, update QNH state, and atomically persist when throttle allows. */
DijunBaroQnhStatus dijun_baro_qnh_update(DijunBaroQnhCtx *ctx,
                                         const DijunBaroQnhFix *fix,
                                         DijunBaroQnhUpdateInfo *out_info);

/* Serialize / parse / atomic save / read-only load of baro_qnh.json. */
int dijun_baro_qnh_format_json(const DijunBaroQnhRecord *rec, char *out, size_t cap);
int dijun_baro_qnh_parse_json(const char *buf, size_t len, DijunBaroQnhRecord *out);
int dijun_baro_qnh_save(const char *path, const DijunBaroQnhRecord *rec);
int dijun_baro_qnh_load(const char *path, DijunBaroQnhRecord *out);

/* Parse and read-only load baro_alt_m.txt ("hpa,isa_alt_m,mono_s"). */
int dijun_baro_parse_alt_snapshot(const char *buf, size_t len, DijunBaroSnapshot *out);
int dijun_baro_read_alt_file(const char *path,
                             int64_t now_mono_s,
                             int64_t max_age_s,
                             DijunBaroSnapshot *out);

/* Combined read-only altitude evaluation for location engine / bridge.
 * Returns 0 on fresh baro snapshot (falls back to ISA automatically if QNH file is
 * missing, corrupt, or expired >72h); returns negative -errno if baro snapshot is
 * missing, invalid, or older than max_baro_age_s. */
int dijun_baro_eval_altitude(const char *baro_alt_path,
                             const char *qnh_json_path,
                             int64_t now_mono_s,
                             int64_t now_utc_s,
                             int64_t max_baro_age_s,
                             DijunBaroAltEval *out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BARO_QNH_H */
