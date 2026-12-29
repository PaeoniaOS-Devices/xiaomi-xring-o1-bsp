/* SPDX-License-Identifier: Apache-2.0
 * dijun_gnss_proto.h - Dual-Band L1+L5 GNSS VDI & Bridge Wire Contract
 *
 * Byte-exact .115 libgnss_interface_service_2.0.z.so <-> vendorGnssAdapter.so ABI
 * plus AGPS injection commands (0x10..0x14) and MTK abstract UDP wire helpers.
 */
#ifndef DIJUN_GNSS_PROTO_H
#define DIJUN_GNSS_PROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_GNSS_DEFAULT_INNER_SOCK   "/dev/unix/socket/dijun.gnss"
#define DIJUN_GNSS_DEFAULT_SIDECAR_SOCK "/dev/unix/socket/dijun/gnss.v1"
#define DIJUN_GNSS_DEFAULT_DNSPROXYD_SOCK "/dev/unix/socket/dijun/bionic_dnsproxyd"
#define DIJUN_GNSS_PRIMARY_CCI_DEV      "/dev/wwanD0GCCI0"
#define DIJUN_GNSS_SECONDARY_GNSS_DEV   "/dev/wwanD0GNSS"
#define DIJUN_GNSS_FALLBACK_SCP_DEV     "/dev/gps2scp"
#define DIJUN_GNSS_DEFAULT_STPGPS_DEV   "/dev/stpgps"

#define DIJUN_UID_SYSTEM        1000U
#define DIJUN_UID_GPS           1021U
#define DIJUN_UID_LOCATION_HOST 1022U

/* Dual-Band GNSS carrier frequencies (Hz) */
#define DIJUN_GNSS_FREQ_GPS_L1_HZ  1575420000.0f
#define DIJUN_GNSS_FREQ_GPS_L5_HZ  1176450000.0f
#define DIJUN_GNSS_FREQ_BDS_B1I_HZ 1561098000.0f
#define DIJUN_GNSS_FREQ_BDS_B1C_HZ 1575420000.0f
#define DIJUN_GNSS_FREQ_BDS_B2A_HZ 1176450000.0f
#define DIJUN_GNSS_FREQ_GAL_E1_HZ  1575420000.0f
#define DIJUN_GNSS_FREQ_GAL_E5A_HZ 1176450000.0f
#define DIJUN_GNSS_FREQ_GLO_G1_HZ  1602000000.0f

/* OpenHarmony GnssWorkingStatus */
#define OHOS_GNSS_STATUS_NONE          0U
#define OHOS_GNSS_STATUS_SESSION_BEGIN 1U
#define OHOS_GNSS_STATUS_SESSION_END   2U
#define OHOS_GNSS_STATUS_ENGINE_ON     3U
#define OHOS_GNSS_STATUS_ENGINE_OFF    4U

/* OpenHarmony ConstellationCategory */
#define OHOS_GNSS_CONSTELLATION_UNKNOWN 0U
#define OHOS_GNSS_CONSTELLATION_GPS     1U
#define OHOS_GNSS_CONSTELLATION_SBAS    2U
#define OHOS_GNSS_CONSTELLATION_GLONASS 3U
#define OHOS_GNSS_CONSTELLATION_QZSS    4U
#define OHOS_GNSS_CONSTELLATION_BEIDOU  5U
#define OHOS_GNSS_CONSTELLATION_GALILEO 6U
#define OHOS_GNSS_CONSTELLATION_IRNSS   7U

/* SatelliteAdditionalInfo bitmask */
#define OHOS_SV_INFO_EPHEMERIS_EXIST    (1U << 0)
#define OHOS_SV_INFO_ALMANAC_EXIST      (1U << 1)
#define OHOS_SV_INFO_USED_IN_FIX        (1U << 2)
#define OHOS_SV_INFO_CARRIER_FREQ_EXIST (1U << 3)

/* GnssLocationValidity bitmask */
#define OHOS_LOC_LAT_LON_VALID  (1U << 0)
#define OHOS_LOC_ALTITUDE_VALID (1U << 1)
#define OHOS_LOC_SPEED_VALID    (1U << 2)
#define OHOS_LOC_BEARING_VALID  (1U << 3)
#define OHOS_LOC_H_ACC_VALID    (1U << 4)
#define OHOS_LOC_V_ACC_VALID    (1U << 5)
#define OHOS_LOC_S_ACC_VALID    (1U << 6)
#define OHOS_LOC_B_ACC_VALID    (1U << 7)

/* OpenHarmony GnssMeasurementValidity bitmask (location_vendor_lib.h / .130) */
#define OHOS_GNSS_MEAS_VALID_SNR                 (1U << 0)
#define OHOS_GNSS_MEAS_VALID_CARRIER_FREQ        (1U << 1)
#define OHOS_GNSS_MEAS_VALID_CARRIER_CYCLES      (1U << 2)
#define OHOS_GNSS_MEAS_VALID_CARRIER_PHASE       (1U << 3)
#define OHOS_GNSS_MEAS_VALID_CARRIER_PHASE_UNC   (1U << 4)
#define OHOS_GNSS_MEAS_VALID_AGC                 (1U << 5)
#define OHOS_GNSS_MEAS_VALID_IONO_CORRECT        (1U << 6)
#define OHOS_GNSS_MEAS_VALID_TROP_CORRECT        (1U << 7)
#define OHOS_GNSS_MEAS_VALID_SV_CLOCK_BIAS       (1U << 8)
#define OHOS_GNSS_MEAS_VALID_SV_CLOCK_DRIFT_BIAS (1U << 9)

/* OpenHarmony GnssClockValidity bitmask (location_vendor_lib.h / .130) */
#define OHOS_GNSS_CLK_VALID_LEAP_SECOND   (1U << 0)
#define OHOS_GNSS_CLK_VALID_TIME_UNC      (1U << 1)
#define OHOS_GNSS_CLK_VALID_FULL_BIAS     (1U << 2)
#define OHOS_GNSS_CLK_VALID_BIAS          (1U << 3)
#define OHOS_GNSS_CLK_VALID_BIAS_UNC      (1U << 4)
#define OHOS_GNSS_CLK_VALID_DRIFT         (1U << 5)
#define OHOS_GNSS_CLK_VALID_DRIFT_UNC     (1U << 6)
#define OHOS_GNSS_CLK_VALID_CLOCK_JUMP    (1U << 7)
#define OHOS_GNSS_CLK_VALID_HW_FRE_BIAS   (1U << 8)
#define OHOS_GNSS_CLK_VALID_HW_FRE_DRIFT  (1U << 9)
#define OHOS_GNSS_CLK_VALID_MTK_MASK      0x7Fu

/* OpenHarmony GnssMeasurementTrackedCodeCategory (GnssTypes.idl / .130) */
#define OHOS_GNSS_CODE_CAT_UNKNOWN 0U
#define OHOS_GNSS_CODE_CAT_A       1U
#define OHOS_GNSS_CODE_CAT_B       2U
#define OHOS_GNSS_CODE_CAT_C       3U
#define OHOS_GNSS_CODE_CAT_I       4U
#define OHOS_GNSS_CODE_CAT_L       5U
#define OHOS_GNSS_CODE_CAT_M       6U
#define OHOS_GNSS_CODE_CAT_N       7U
#define OHOS_GNSS_CODE_CAT_P       8U
#define OHOS_GNSS_CODE_CAT_Q       9U
#define OHOS_GNSS_CODE_CAT_S       10U
#define OHOS_GNSS_CODE_CAT_W       11U
#define OHOS_GNSS_CODE_CAT_X       12U
#define OHOS_GNSS_CODE_CAT_Y       13U
#define OHOS_GNSS_CODE_CAT_Z       14U

/* OpenHarmony SatelliteSyncState / ADR flag masks */
#define OHOS_GNSS_SYNC_STATE_MASK  0x1FFFFu
#define OHOS_GNSS_ADR_FLAG_MASK    0x0Fu

/* OpenHarmony GnssMultipathFlag */
#define OHOS_GNSS_MULTIPATH_UNKNOWN     0U
#define OHOS_GNSS_MULTIPATH_PRESENT     1U
#define OHOS_GNSS_MULTIPATH_NOT_PRESENT 2U

/* Module interface IDs verified from .115 libgnss_interface_service_2.0.z.so */
#define OHOS_GNSS_MOD_AGNSS       1
#define OHOS_GNSS_MOD_GEOFENCING  2
#define OHOS_GNSS_MOD_NI          3
#define OHOS_GNSS_MOD_MEASUREMENT 4

/* Reference info types for injectsReferenceInformation */
#define OHOS_GNSS_REF_TIME        1
#define OHOS_GNSS_REF_LOCATION    2
#define OHOS_GNSS_REF_BEST_LOC    3

#define OHOS_GNSS_MAX_SVS          128U
#define OHOS_GNSS_MAX_MEASUREMENTS 128U

typedef struct {
    size_t   size;               /* +0x00 = 0x58 */
    uint32_t fieldFlags;         /* +0x08 */
    uint32_t _pad0;              /* +0x0c */
    double   latitude;           /* +0x10 */
    double   longitude;          /* +0x18 */
    double   altitude;           /* +0x20 */
    float    speed;              /* +0x28 (.130 LocationInfo +0x20, m/s) */
    float    bearing;            /* +0x2c (.130 LocationInfo +0x24, deg) */
    float    horizontalAccuracy; /* +0x30 (.130 LocationInfo +0x28, m) */
    float    verticalAccuracy;   /* +0x34 (.130 LocationInfo +0x2c, m) */
    float    speedAccuracy;      /* +0x38 (.130 LocationInfo +0x30, m/s) */
    float    bearingAccuracy;    /* +0x3c (.130 LocationInfo +0x34, deg) */
    int64_t  timeForFix;         /* +0x40 (.130 LocationInfo +0x38) */
    int64_t  timeSinceBoot;      /* +0x48 (.130 LocationInfo +0x40) */
    uint64_t timeUncertainty;    /* +0x50 (.130 LocationInfo +0x48) */
} OhosGnssLocation;

typedef struct {
    size_t   size;              /* +0x00 = 0x20 */
    int16_t  satelliteId;       /* +0x08 */
    uint8_t  constellationType; /* +0x0a */
    uint8_t  _pad0;             /* +0x0b */
    float    cn0;               /* +0x0c */
    float    elevation;         /* +0x10 */
    float    azimuth;           /* +0x14 */
    float    carrierFrequency;  /* +0x18 */
    uint32_t additionalInfo;    /* +0x1c */
} OhosGnssSatelliteInfo;

typedef struct {
    size_t                size;
    uint32_t              satellitesNum;
    uint32_t              _pad0;
    OhosGnssSatelliteInfo list[OHOS_GNSS_MAX_SVS];
} OhosGnssSatelliteStatus;

typedef struct {
    size_t   size;                     /* +0x00 (Info +0x08) = 0x60 */
    uint16_t fieldValidFlags;          /* +0x08 (Info +0x10) */
    int16_t  leapSecond;               /* +0x0a (Info +0x12) */
    uint32_t _pad0;                    /* +0x0c (Info +0x14) */
    int64_t  receiverClockTime;        /* +0x10 (Info +0x18) */
    double   timeUncertainty;          /* +0x18 (Info +0x20) */
    int64_t  rcvClockFullBias;         /* +0x20 (Info +0x28) */
    double   rcvClockSubBias;          /* +0x28 (Info +0x30) */
    double   biasUncertainty;          /* +0x30 (Info +0x38) */
    double   clockDrift;               /* +0x38 (Info +0x40) */
    double   clockDriftUncertainty;    /* +0x40 (Info +0x48) */
    uint32_t clockInterruptCnt;        /* +0x48 (Info +0x50) */
    uint32_t _pad1;                    /* +0x4c (Info +0x54) */
    double   clockJumpThreshold;       /* +0x50 (Info +0x58) */
    uint32_t clockHWFreBiasIndicator;  /* +0x58 (Info +0x60) */
    uint32_t clockHWFreDriftIndicator; /* +0x5c (Info +0x64) */
} OhosGnssClock;

typedef struct {
    size_t   size;                             /* +0x00 = 0xb8 */
    uint32_t fieldValidflags;                  /* +0x08 */
    int16_t  satelliteId;                      /* +0x0c */
    int16_t  constellationCategory;            /* +0x0e */
    double   timeOffset;                       /* +0x10 */
    uint32_t syncState;                        /* +0x18 */
    uint32_t _pad0;                            /* +0x1c */
    int64_t  receivedSatelliteTime;            /* +0x20 */
    int64_t  receivedSatelliteTimeUncertainty; /* +0x28 */
    double   cn0;                              /* +0x30 */
    double   pseudorangeRate;                  /* +0x38 */
    double   pseudorangeRateUncertainty;       /* +0x40 */
    uint32_t accumulatedDeltaRangeFlag;        /* +0x48 */
    uint32_t _pad1;                            /* +0x4c */
    double   accumulatedDeltaRange;            /* +0x50 */
    double   accumulatedDeltaRangeUncertainty; /* +0x58 */
    float    carrierFrequency;                 /* +0x60 */
    uint32_t _pad2;                            /* +0x64 */
    int64_t  carrierCyclesCount;               /* +0x68 */
    double   carrierPhase;                     /* +0x70 */
    double   carrierPhaseUncertainty;          /* +0x78 */
    uint32_t multipathFlag;                    /* +0x80 */
    uint32_t _pad3;                            /* +0x84 */
    double   agcGain;                          /* +0x88 */
    uint32_t codeCategory;                     /* +0x90 */
    uint32_t _pad4;                            /* +0x94 */
    double   ionoCorrect;                      /* +0x98 */
    double   tropCorrect;                      /* +0xa0 */
    double   satelliteClockBias;               /* +0xa8 */
    double   satelliteClockDriftBias;          /* +0xb0 */
} OhosGnssMeasurement;

typedef struct {
    size_t              size;                                       /* +0x00 = 0x5c80 */
    OhosGnssClock       gnssClock;                                  /* +0x08..+0x67 */
    uint64_t            elapsedRealtime;                            /* +0x68 */
    uint64_t            uncertainty;                                /* +0x70 */
    size_t              measurementCount;                           /* +0x78 */
    OhosGnssMeasurement measurements[OHOS_GNSS_MAX_MEASUREMENTS];   /* +0x80..+0x5c7f */
} OhosGnssMeasurementInfo;

typedef struct {
    size_t size;
    void  *reserved0;
    void (*locationUpdate)(OhosGnssLocation *location);
    void (*gnssWorkingStatusUpdate)(uint16_t *status);
    void (*svStatusCallback)(OhosGnssSatelliteStatus *svInfo);
    void (*nmeaCallback)(int64_t timestamp, const char *nmea, int length);
    void (*gnssCapabilitiesUpdate)(uint32_t capabilities);
    void (*requestRefInfo)(int type);
    void (*requestPredictGnssData)(void);
    void  *reserved1;
    void (*cachedLocationUpdate)(const OhosGnssLocation **locations, size_t length);
} OhosGnssCallbackStruct;

typedef struct {
    size_t size;
    void (*gnssMeasurementUpdate)(OhosGnssMeasurementInfo *data);
} OhosGnssMeasurementCallbackIfaces;

/* Byte-exact .130/.115 libgnss_interface_service_2.0.z.so (0x7a4c..0x7c5c):
 * SetGnssReferenceInfo calls injectsReferenceInformation(type, &refInfo) with 2 args ONLY
 * (x2 length is uninitialized). Outer struct size is 0x68 (104B); union starts at +0x10.
 * NOTE (0x7b04..0x7b48 raw disasm): C struct OhosGnssRefTime is 0x20 (32B) on LP64 due to
 * 4B trailing alignment padding at +0x1c, while .130 explicitly writes literal 0x18 (24)
 * into u.time.size (mov w10, #0x18; str x10, [sp, #0x10]). */
#define OHOS_GNSS_REF_TIME_HDR_SIZE 0x18u

typedef struct {
    size_t   size;               /* +0x00: .130 writes 0x18 (24); sizeof == 0x20 (32) */
    int64_t  timeMs;             /* +0x08 */
    int64_t  timeRefMs;          /* +0x10 */
    int32_t  uncertaintyMs;      /* +0x18 */
    uint32_t _pad0;              /* +0x1c (LP64 tail padding) */
} OhosGnssRefTime;

typedef struct {
    size_t   size;               /* +0x00 = 0x68 (104) */
    uint32_t type;               /* +0x08 = OHOS_GNSS_REF_TIME(1) | LOCATION(2) | BEST_LOC(3) */
    uint32_t _pad0;              /* +0x0c */
    union {
        OhosGnssRefTime  time;   /* +0x10, sizeof = 0x20 (32B), header size = 0x18 (24) */
        OhosGnssLocation loc;    /* +0x10, sizeof = 0x58 (88B) */
    } u;
} OhosGnssRefInfo;

typedef struct {
    size_t size;
    int  (*init)(OhosGnssMeasurementCallbackIfaces *callbacks);
    void (*close)(void);
} OhosGnssMeasurementInterface;

typedef struct {
    size_t size;
    int  (*setAgnssCallback)(void *callbacks);
    int  (*setRefLocation)(const void *refLoc);
    int  (*setSetid)(uint16_t type, const char *setid, size_t len);
    int  (*setAgnssServer)(uint16_t type, const char *server, size_t len, int32_t port);
    void  *reserved[3];
} OhosAgnssModuleInterface;

/* Verified from .115 libgnss_interface_service_2.0.z.so:
 *   EnableGnss (0x6ba0..0x6bd0) -> GetModuleInterface(3) [OHOS_GNSS_MOD_NI]
 *   SendNiUserResponse (0x82d4..0x82f8) -> +0x10
 *   SendNetworkInitiatedMsg (0x84cc..0x84f0) -> +0x18 */
typedef struct {
    size_t size; /* +0x00 = 0x10 */
    void (*niNotifyCb)(void *notification); /* +0x08 */
} OhosGnssNiCallbackIfaces;

typedef struct {
    size_t size; /* +0x00 = 0x20 */
    void (*init)(OhosGnssNiCallbackIfaces *callbacks); /* +0x08 */
    void (*sendNiUserResponse)(int32_t gnssNiNotificationId, int32_t userResponse); /* +0x10 */
    void (*sendNetworkInitiatedMsg)(uint8_t *msg, size_t length); /* +0x18 */
} OhosGnssNiModuleInterface;

typedef struct {
    size_t size;
    void (*init)(void *callbacks);
    int  (*addGnssGeofence)(int32_t fenceIndex, double lat, double lon, double radius,
                            int32_t monitorTransitions);
    int  (*deleteGnssGeofence)(int32_t fenceIndex);
} OhosGnssGeofencingModuleInterface;

typedef struct {
    size_t size;
    int  (*enableGnss)(OhosGnssCallbackStruct *callbacks);
    int  (*disableGnss)(void);
    int  (*startGnss)(uint32_t type);
    int  (*stopGnss)(uint32_t type);
    int  (*injectsReferenceInformation)(int type, void *data, int length);
    int  (*setGnssConfigPara)(void *para);
    void (*removeAuxiliaryData)(uint16_t flags);
    void  *reserved[3];
    const void *(*getGnssModuleIface)(int iface);
} OhosGnssVendorDevice;

typedef struct {
    size_t size;
    const OhosGnssVendorDevice *(*getGnssInterface)(void);
} OhosGnssVendorInterface;

#ifdef __cplusplus
#define DIJUN_GNSS_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DIJUN_GNSS_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#if defined(__LP64__)
DIJUN_GNSS_STATIC_ASSERT(sizeof(OhosGnssLocation) == 0x58, "OhosGnssLocation must be 0x58B");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, size) == 0x00, "OhosGnssLocation.size offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, fieldFlags) == 0x08, "OhosGnssLocation.fieldFlags offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, latitude) == 0x10, "OhosGnssLocation.latitude offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, longitude) == 0x18, "OhosGnssLocation.longitude offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, altitude) == 0x20, "OhosGnssLocation.altitude offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, speed) == 0x28, "OhosGnssLocation.speed must be +0x28");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, bearing) == 0x2c, "OhosGnssLocation.bearing must be +0x2c");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, horizontalAccuracy) == 0x30, "OhosGnssLocation.horizontalAccuracy must be +0x30");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, verticalAccuracy) == 0x34, "OhosGnssLocation.verticalAccuracy must be +0x34");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, speedAccuracy) == 0x38, "OhosGnssLocation.speedAccuracy must be +0x38");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, bearingAccuracy) == 0x3c, "OhosGnssLocation.bearingAccuracy must be +0x3c");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, timeForFix) == 0x40, "OhosGnssLocation.timeForFix must be +0x40");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, timeSinceBoot) == 0x48, "OhosGnssLocation.timeSinceBoot must be +0x48");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssLocation, timeUncertainty) == 0x50, "OhosGnssLocation.timeUncertainty must be +0x50");
DIJUN_GNSS_STATIC_ASSERT(sizeof(OhosGnssRefInfo) == 0x68, "OhosGnssRefInfo must be 0x68B");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssRefInfo, u) + __builtin_offsetof(OhosGnssLocation, speed) == 0x38, "OhosGnssRefInfo.u.loc.speed offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssRefInfo, u) + __builtin_offsetof(OhosGnssLocation, bearing) == 0x3c, "OhosGnssRefInfo.u.loc.bearing offset");
DIJUN_GNSS_STATIC_ASSERT(__builtin_offsetof(OhosGnssRefInfo, u) + __builtin_offsetof(OhosGnssLocation, horizontalAccuracy) == 0x40, "OhosGnssRefInfo.u.loc.horizontalAccuracy offset");
#endif

#if defined(__LP64__) && !defined(__cplusplus)
_Static_assert(sizeof(OhosGnssRefTime) == 0x20, "OhosGnssRefTime LP64 struct must be 0x20B (hdr=0x18)");
_Static_assert(__builtin_offsetof(OhosGnssRefTime, timeMs) == 0x08, "OhosGnssRefTime.timeMs offset");
_Static_assert(__builtin_offsetof(OhosGnssRefTime, timeRefMs) == 0x10, "OhosGnssRefTime.timeRefMs offset");
_Static_assert(__builtin_offsetof(OhosGnssRefTime, uncertaintyMs) == 0x18, "OhosGnssRefTime.uncertaintyMs offset");
_Static_assert(sizeof(OhosGnssRefInfo) == 0x68, "OhosGnssRefInfo must be 0x68B");
_Static_assert(__builtin_offsetof(OhosGnssRefInfo, type) == 0x08, "OhosGnssRefInfo.type offset");
_Static_assert(__builtin_offsetof(OhosGnssRefInfo, u) == 0x10, "OhosGnssRefInfo.u offset");
_Static_assert(sizeof(OhosGnssSatelliteInfo) == 0x20, "OhosGnssSatelliteInfo must be 0x20B");
_Static_assert(sizeof(OhosGnssClock) == 0x60, "OhosGnssClock must be 0x60B");
_Static_assert(__builtin_offsetof(OhosGnssClock, fieldValidFlags) == 0x08, "OhosGnssClock.fieldValidFlags");
_Static_assert(__builtin_offsetof(OhosGnssClock, clockInterruptCnt) == 0x48, "OhosGnssClock.clockInterruptCnt");
_Static_assert(__builtin_offsetof(OhosGnssClock, clockJumpThreshold) == 0x50, "OhosGnssClock.clockJumpThreshold (Info+0x58)");
_Static_assert(__builtin_offsetof(OhosGnssClock, clockHWFreBiasIndicator) == 0x58, "OhosGnssClock.clockHWFreBiasIndicator (Info+0x60)");
_Static_assert(__builtin_offsetof(OhosGnssClock, clockHWFreDriftIndicator) == 0x5c, "OhosGnssClock.clockHWFreDriftIndicator (Info+0x64)");
_Static_assert(sizeof(OhosGnssMeasurement) == 0xb8, "OhosGnssMeasurement must be 0xb8B");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, fieldValidflags) == 0x08, "OhosGnssMeasurement.fieldValidflags");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, cn0) == 0x30, "OhosGnssMeasurement.cn0");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, carrierFrequency) == 0x60, "OhosGnssMeasurement.carrierFrequency");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, multipathFlag) == 0x80, "OhosGnssMeasurement.multipathFlag");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, agcGain) == 0x88, "OhosGnssMeasurement.agcGain");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, codeCategory) == 0x90, "OhosGnssMeasurement.codeCategory");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, ionoCorrect) == 0x98, "OhosGnssMeasurement.ionoCorrect");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, tropCorrect) == 0xa0, "OhosGnssMeasurement.tropCorrect");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, satelliteClockBias) == 0xa8, "OhosGnssMeasurement.satelliteClockBias");
_Static_assert(__builtin_offsetof(OhosGnssMeasurement, satelliteClockDriftBias) == 0xb0, "OhosGnssMeasurement.satelliteClockDriftBias");
_Static_assert(sizeof(OhosGnssMeasurementInfo) == 0x5c80, "OhosGnssMeasurementInfo must be 0x5c80B");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, gnssClock) == 0x08, "Info.gnssClock @ +0x08");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, gnssClock) + __builtin_offsetof(OhosGnssClock, clockJumpThreshold) == 0x58, "Info.clockJumpThreshold @ +0x58");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, gnssClock) + __builtin_offsetof(OhosGnssClock, clockHWFreBiasIndicator) == 0x60, "Info.clockHWFreBiasIndicator @ +0x60");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, gnssClock) + __builtin_offsetof(OhosGnssClock, clockHWFreDriftIndicator) == 0x64, "Info.clockHWFreDriftIndicator @ +0x64");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, elapsedRealtime) == 0x68, "Info.elapsedRealtime @ +0x68");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, uncertainty) == 0x70, "Info.uncertainty @ +0x70");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, measurementCount) == 0x78, "Info.measurementCount @ +0x78");
_Static_assert(__builtin_offsetof(OhosGnssMeasurementInfo, measurements) == 0x80, "Info.measurements @ +0x80");
_Static_assert(sizeof(OhosGnssCallbackStruct) == 0x58, "OhosGnssCallbackStruct must be 0x58B");
_Static_assert(sizeof(OhosGnssVendorDevice) == 0x60, "OhosGnssVendorDevice must be 0x60B");
_Static_assert(sizeof(OhosAgnssModuleInterface) == 0x40, "OhosAgnssModuleInterface must be 0x40B");
_Static_assert(sizeof(OhosGnssNiCallbackIfaces) == 0x10, "OhosGnssNiCallbackIfaces must be 0x10B");
_Static_assert(sizeof(OhosGnssNiModuleInterface) == 0x20, "OhosGnssNiModuleInterface must be 0x20B");
#endif

/* ============================================================================
 * Dijun GNSS Unix Socket Bridge Wire Protocol (v1 + W38 AGPS Extensions)
 * ============================================================================ */
#define DIJUN_GNSS_WIRE_MAGIC   0x53534E47U /* "GNSS" */
#define DIJUN_GNSS_WIRE_VERSION 1U
#define DIJUN_GNSS_MAX_PAYLOAD  32768U

typedef enum {
    DIJUN_GNSS_CMD_ENABLE           = 0x01,
    DIJUN_GNSS_CMD_DISABLE          = 0x02,
    DIJUN_GNSS_CMD_START            = 0x03,
    DIJUN_GNSS_CMD_STOP             = 0x04,
    DIJUN_GNSS_CMD_MEAS_ENABLE      = 0x05,
    DIJUN_GNSS_CMD_MEAS_DISABLE     = 0x06,
    /* W38 AGPS injection extensions + R3.1-H1 S1 control-plane extensions */
    DIJUN_GNSS_CMD_INJECT_TIME      = 0x10,
    DIJUN_GNSS_CMD_INJECT_LOCATION  = 0x11,
    DIJUN_GNSS_CMD_SET_AGNSS_SERVER = 0x12,
    DIJUN_GNSS_CMD_SET_REF_LOCATION = 0x13,
    DIJUN_GNSS_CMD_DELETE_AIDING    = 0x14,
    DIJUN_GNSS_CMD_SET_SET_ID       = 0x15,
    DIJUN_GNSS_CMD_SET_PRIVACY_MODE = 0x16,
    DIJUN_GNSS_CMD_UPDATE_NET_STATE = 0x17,

    DIJUN_GNSS_EVT_STATUS           = 0x81,
    DIJUN_GNSS_EVT_LOCATION         = 0x82,
    DIJUN_GNSS_EVT_NMEA             = 0x83,
    DIJUN_GNSS_EVT_SV_STATUS        = 0x84,
    DIJUN_GNSS_EVT_MEASUREMENT      = 0x85,
    DIJUN_GNSS_EVT_AGPS_ACK         = 0x86,
    DIJUN_GNSS_EVT_SIDECAR_DIAG     = 0x87,
} DijunGnssWireMsgType;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t msg_type;
    uint32_t payload_len;
    uint32_t reserved;
} DijunGnssFrameHdr;

typedef struct __attribute__((packed)) {
    uint16_t status;
    uint16_t reserved;
} DijunGnssWireStatus;

typedef struct __attribute__((packed)) {
    uint32_t field_flags;
    uint32_t reserved;
    double   latitude;
    double   longitude;
    double   altitude;
    float    horizontal_accuracy;
    float    speed;
    float    bearing;
    float    vertical_accuracy;
    float    speed_accuracy;
    float    bearing_accuracy;
    int64_t  time_for_fix;
    int64_t  time_since_boot;
    uint64_t time_uncertainty;
} DijunGnssWireLocation;

typedef struct __attribute__((packed)) {
    int16_t  satellite_id;
    uint8_t  constellation_type;
    uint8_t  reserved;
    float    cn0;
    float    elevation;
    float    azimuth;
    float    carrier_frequency;
    uint32_t additional_info;
} DijunGnssWireSvItem;

typedef struct __attribute__((packed)) {
    uint32_t count;
    uint32_t reserved;
} DijunGnssWireSvHdr;

typedef struct __attribute__((packed)) {
    int64_t  timestamp_ms;
    uint32_t length;
    uint32_t reserved;
} DijunGnssWireNmeaHdr;

typedef struct __attribute__((packed)) {
    int64_t  time_ms;
    int64_t  time_ref_ms;
    int32_t  uncertainty_ms;
    uint32_t reserved;
} DijunGnssWireAgpsTime;

typedef struct __attribute__((packed)) {
    double latitude;
    double longitude;
    float  accuracy_m;
    uint32_t reserved;
} DijunGnssWireAgpsLoc;

typedef struct __attribute__((packed)) {
    uint16_t agnss_type;
    uint16_t reserved;
    int32_t  port;
    char     host[128];
} DijunGnssWireAgnssServer;

typedef struct __attribute__((packed)) {
    uint32_t cell_type;
    uint32_t mcc;
    uint32_t mnc;
    uint32_t lac;
    uint64_t cid;
} DijunGnssWireRefLoc;

typedef struct __attribute__((packed)) {
    uint16_t flags;
    uint16_t reserved;
} DijunGnssWireDeleteAiding;

typedef struct __attribute__((packed)) {
    uint16_t cmd_opcode;
    int16_t  status;
    uint32_t injected_count;
} DijunGnssWireAgpsAck;

typedef struct __attribute__((packed)) {
    uint16_t setid_type;
    uint16_t reserved;
    char     setid[64];
} DijunGnssWireSetId;

typedef struct __attribute__((packed)) {
    uint8_t offline_privacy_mode;
    uint8_t reserved[3];
} DijunGnssWirePrivacyMode;

typedef struct __attribute__((packed)) {
    uint64_t network_handle;
    uint8_t  is_connected;
    uint8_t  available;
    uint16_t capabilities;
    char     apn[64];
} DijunGnssWireNetState;

typedef struct __attribute__((packed)) {
    uint32_t mnl2hal_301_utc_req_cnt;
    uint32_t mnl2hal_1_reboot_cnt;
    uint32_t hal2mnl_501_502_cnt;
    uint32_t last_pos_mode;
} DijunGnssWireSidecarDiag;

/* Backward-compatible v2 extension for DIJUN_GNSS_EVT_SIDECAR_DIAG (first 16B identical to v1). */
typedef struct __attribute__((packed)) {
    DijunGnssWireSidecarDiag base;
    uint32_t sap_ready;
    uint32_t gnss_zombie_restarts;
} DijunGnssWireSidecarDiagV2;

#define DIJUN_GNSS_SAP_READY_MARKER_NAME  "gnss_sap.ready"
#define DIJUN_GNSS_SAP_READY_DEFAULT_PATH "/data/dijun-sidecar/data_vendor/gnss/gnss_sap.ready"
#define DIJUN_GNSS_SAP_READY_SIDECAR_PATH "/data/vendor/gnss/gnss_sap.ready"

#if defined(__LP64__) && !defined(__cplusplus)
_Static_assert(sizeof(DijunGnssWireSidecarDiag) == 16U, "DijunGnssWireSidecarDiag must remain 16B");
_Static_assert(sizeof(DijunGnssWireSidecarDiagV2) == 24U, "DijunGnssWireSidecarDiagV2 must be 24B");
#endif

/* MTK T800 HAL <-> gnss_daemon abstract UDP command IDs
 * Byte-verified against OS4.0.5.0 vendor/lib64/hw/gps.default.so and vendor/bin/gnss_daemon. */
#define MTK_MNL_HAL2MNL_SOCK_DEFAULT      "mtk_hal2mnl"
#define MTK_MNL_MNL2HAL_SOCK_DEFAULT      "mtk_mnl2hal"
#define MTK_MNL_WIRE_VERSION              1
#define MTK_MNL_GPS_START_VER_FLOAT       1.4f
#define MTK_MNL_MAX_SVS                   195U

/* GnssPositionMode for hal2mnl 108 (gps.default.so @ 0xc8c8) */
#define MTK_GPS_POSITION_MODE_STANDALONE  0
#define MTK_GPS_POSITION_MODE_MS_BASED    1
#define MTK_GPS_POSITION_MODE_MS_ASSISTED 2

/* IAGnssRil::NetworkCapability bitmask for hal2mnl 501 (gps.default.so @ 0xd718) */
#define MTK_NET_CAP_NOT_METERED           0x0001u
#define MTK_NET_CAP_NOT_ROAMING           0x0002u

#define MTK_HAL2MNL_HAL_REBOOT            0
#define MTK_HAL2MNL_GPS_INIT              101
#define MTK_HAL2MNL_GPS_START             102
#define MTK_HAL2MNL_GPS_STOP              103
#define MTK_HAL2MNL_GPS_CLEANUP           104
#define MTK_HAL2MNL_INJECT_TIME           105
#define MTK_HAL2MNL_INJECT_LOCATION       106
#define MTK_HAL2MNL_DELETE_AIDING         107
#define MTK_HAL2MNL_GPS_SET_POSITION_MODE 108
#define MTK_HAL2MNL_AGPS_SET_SERVER       301
#define MTK_HAL2MNL_SET_REF_LOCATION      302
#define MTK_HAL2MNL_SET_ID                303
#define MTK_HAL2MNL_UPDATE_NETWORK_STATE  501
#define MTK_HAL2MNL_UPDATE_NETWORK_AVAIL  502
#define MTK_HAL2MNL_SET_GPS_MEASUREMENT   601

#define MTK_MNL2HAL_MNLD_REBOOT           1
#define MTK_MNL2HAL_LOCATION              101
#define MTK_MNL2HAL_GPS_STATUS            102
#define MTK_MNL2HAL_GPS_SV                103
#define MTK_MNL2HAL_NMEA                  104
#define MTK_MNL2HAL_GPS_CAPABILITIES      105
#define MTK_MNL2HAL_GPS_MEASUREMENT       106
#define MTK_MNL2HAL_GNSS_MEASUREMENT      108
#define MTK_MNL2HAL_REQUEST_UTC_TIME      301

#define MTK_MNL_MAX_MEAS                  179U
#define MTK_MNL_MAX_GPS_MEAS              32U
#define MTK_MNL_GNSS_MEAS_CN0_BIAS_DB     5.0

/* MTK/AOSP GnssMeasurement flags (NEVER pass through raw to OHOS fieldValidflags) */
#define MTK_GNSS_MEAS_FLAG_HAS_SNR               (1U << 0)
#define MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ      (1U << 9)
#define MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES    (1U << 10)
#define MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE     (1U << 11)
#define MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC (1U << 12)
#define MTK_GNSS_MEAS_FLAG_HAS_AGC               (1U << 13)

typedef struct {
    uint32_t flags;
    uint32_t _pad0;
    double   lat;
    double   lng;
    double   alt;
    float    speed;
    float    bearing;
    float    h_accuracy;
    float    v_accuracy;
    float    s_accuracy;
    float    b_accuracy;
    int64_t  timestamp;
    uint16_t elapsed_realtime_flags;
    uint8_t  _pad1[6];
    uint64_t elapsed_realtime_ns;
    uint64_t elapsed_realtime_unc_ns;
} MtkGpsLocationWire;

typedef struct {
    int16_t  svid;
    uint8_t  constellation;
    uint8_t  _pad0;
    float    c_n0_dbhz;
    float    elevation;
    float    azimuth;
    uint8_t  flags;
    uint8_t  _pad1[3];
    float    carrier_frequency;
    double   baseband_cn0_dbhz;
} MtkGnssSvItemWire;

typedef struct {
    int32_t           num_svs;
    uint32_t          _pad0;
    MtkGnssSvItemWire sv_list[MTK_MNL_MAX_SVS];
} MtkGnssSvInfoWire;

/* OS4.0.5.0 gps.default.so cmd=108 GnssData wire layout (0x8718 = 34584 B)
 * Byte-exact against gps.default.so @ 0xf40c, 0x12c10..0x12efc. */
typedef struct {
    uint32_t flags;                               /* +0x00 */
    int16_t  svid;                                /* +0x04 */
    uint8_t  constellation;                       /* +0x06 */
    uint8_t  _pad0;                               /* +0x07 */
    double   time_offset_ns;                      /* +0x08 */
    uint32_t state;                               /* +0x10 */
    uint32_t _pad1;                               /* +0x14 */
    int64_t  received_sv_time_in_ns;              /* +0x18 */
    int64_t  received_sv_time_uncertainty_in_ns;  /* +0x20 */
    double   c_n0_dbhz;                           /* +0x28 */
    double   pseudorange_rate_mps;                /* +0x30 */
    double   pseudorange_rate_uncertainty_mps;    /* +0x38 */
    uint16_t accumulated_delta_range_state;       /* +0x40 */
    uint8_t  _pad2[6];                            /* +0x42 */
    double   accumulated_delta_range_m;           /* +0x48 */
    double   accumulated_delta_range_uncertainty_m; /* +0x50 */
    float    carrier_frequency_hz;                /* +0x58 */
    uint32_t _pad3;                               /* +0x5c */
    int64_t  carrier_cycles;                      /* +0x60 */
    double   carrier_phase;                       /* +0x68 */
    double   carrier_phase_uncertainty;           /* +0x70 */
    uint8_t  multipath_indicator;                 /* +0x78 */
    uint8_t  _pad4[7];                            /* +0x79 */
    double   snr_db;                              /* +0x80 */
    double   full_inter_signal_bias_ns;           /* +0x88 */
    double   full_inter_signal_bias_uncertainty_ns; /* +0x90 */
    double   satellite_inter_signal_bias_ns;      /* +0x98 */
    double   satellite_inter_signal_bias_uncertainty_ns; /* +0xa0 */
    double   agc_level_db;                        /* +0xa8 */
    double   baseband_cn0_dbhz;                   /* +0xb0 */
    char     code_type[8];                        /* +0xb8 */
} MnlGnssMeasurementWire;

typedef struct {
    uint16_t flags;                        /* +0x00 */
    int16_t  leap_second;                  /* +0x02 */
    uint32_t _pad0;                        /* +0x04 */
    int64_t  time_ns;                      /* +0x08 */
    double   time_uncertainty_ns;          /* +0x10 */
    int64_t  full_bias_ns;                 /* +0x18 */
    double   bias_ns;                      /* +0x20 */
    double   bias_uncertainty_ns;          /* +0x28 */
    double   drift_nsps;                   /* +0x30 */
    double   drift_uncertainty_nsps;       /* +0x38 */
    uint32_t hw_clock_discontinuity_count; /* +0x40 */
    uint32_t _pad1;                        /* +0x44 */
} MnlGnssClockWire;

typedef struct {
    int32_t constellation;   /* +0x00 */
    int32_t carrier_freq_hz; /* +0x04 */
    double  agc_db;          /* +0x08 */
} MnlGnssAgcWire;

typedef struct {
    size_t                 measurement_count;              /* +0x00 */
    MnlGnssMeasurementWire measurements[MTK_MNL_MAX_MEAS]; /* +0x08..+0x8647 */
    MnlGnssClockWire       clock;                          /* +0x8648..+0x868f */
    uint8_t                ref_sig_constellation;          /* +0x8690 */
    uint8_t                _pad_ref[7];                    /* +0x8691 */
    double                 ref_sig_carrier_freq_hz;        /* +0x8698 */
    char                   ref_sig_code_type[8];           /* +0x86a0 */
    int64_t                elapsed_realtime_ns;            /* +0x86a8 */
    double                 elapsed_realtime_unc_ns;        /* +0x86b0 */
    /* Verified gps.default.so @ 0x12e68..0x12efc: 5 x 16B entries (0x86b8..0x8707)
     * plus 2 x int32_t tail fields at 0x8708..0x870f before is_full_tracking at 0x8710. */
    MnlGnssAgcWire         agcs[5];                        /* +0x86b8..+0x8707 */
    int32_t                agc_tail_constellation;         /* +0x8708 */
    int32_t                agc_tail_freq_hz;               /* +0x870c */
    uint8_t                is_full_tracking;               /* +0x8710 */
    uint8_t                _pad_end[7];                    /* +0x8711..+0x8717 */
} MnlGnssDataWire;

/* OS4.0.5.0 gps.default.so legacy cmd=106 GpsData wire layout (0x1e48 = 7752 B)
 * Byte-exact against gps.default.so @ 0xf470, 0x12848..0x12980. */
typedef struct {
    uint32_t flags;                                /* +0x00 */
    int8_t   prn;                                  /* +0x04 */
    uint8_t  _pad0[3];                             /* +0x05 */
    double   time_offset_ns;                       /* +0x08 */
    uint16_t state;                                /* +0x10 */
    uint8_t  _pad1[6];                             /* +0x12 */
    int64_t  received_gps_tow_ns;                  /* +0x18 */
    int64_t  received_gps_tow_uncertainty_ns;      /* +0x20 */
    double   c_n0_dbhz;                            /* +0x28 */
    double   pseudorange_rate_mps;                 /* +0x30 */
    double   pseudorange_rate_uncertainty_mps;     /* +0x38 */
    uint16_t accumulated_delta_range_state;        /* +0x40 */
    uint8_t  _pad2[6];                             /* +0x42 */
    double   accumulated_delta_range_m;            /* +0x48 */
    double   accumulated_delta_range_uncertainty_m; /* +0x50 */
    double   pseudorange_m;                        /* +0x58 */
    double   pseudorange_uncertainty_m;            /* +0x60 */
    double   code_phase_chips;                     /* +0x68 */
    double   code_phase_uncertainty_chips;         /* +0x70 */
    float    carrier_frequency_hz;                 /* +0x78 */
    uint32_t _pad3;                                /* +0x7c */
    int64_t  carrier_cycles;                       /* +0x80 */
    double   carrier_phase;                        /* +0x88 */
    double   carrier_phase_uncertainty;            /* +0x90 */
    uint8_t  loss_of_lock;                         /* +0x98 */
    uint8_t  _pad4[3];                             /* +0x99 */
    int32_t  bit_number;                           /* +0x9c */
    int16_t  time_from_last_bit_ms;                /* +0xa0 */
    uint8_t  _pad5[6];                             /* +0xa2 */
    double   doppler_shift_hz;                     /* +0xa8 */
    double   doppler_shift_uncertainty_hz;         /* +0xb0 */
    uint8_t  multipath_indicator;                  /* +0xb8 */
    uint8_t  _pad6[7];                             /* +0xb9 */
    double   snr_db;                               /* +0xc0 */
    double   elevation_deg;                        /* +0xc8 */
    double   elevation_uncertainty_deg;            /* +0xd0 */
    double   azimuth_deg;                          /* +0xd8 */
    double   azimuth_uncertainty_deg;              /* +0xe0 */
    uint8_t  used_in_fix;                          /* +0xe8 */
    uint8_t  _pad7[7];                             /* +0xe9 */
} MnlGpsMeasurementWire;

typedef struct {
    uint16_t flags;                  /* +0x00 */
    int16_t  leap_second;            /* +0x02 */
    uint8_t  type;                   /* +0x04 */
    uint8_t  _pad0[3];               /* +0x05 */
    int64_t  time_ns;                /* +0x08 */
    double   time_uncertainty_ns;    /* +0x10 */
    int64_t  full_bias_ns;           /* +0x18 */
    double   bias_ns;                /* +0x20 */
    double   bias_uncertainty_ns;    /* +0x28 */
    double   drift_nsps;             /* +0x30 */
    double   drift_uncertainty_nsps; /* +0x38 */
} MnlGpsClockWire;

typedef struct {
    size_t                measurement_count;                  /* +0x00 */
    MnlGpsMeasurementWire measurements[MTK_MNL_MAX_GPS_MEAS]; /* +0x08..+0x1e07 */
    MnlGpsClockWire       clock;                              /* +0x1e08..+0x1e47 */
} MnlGpsDataWire;

/* RTC validity bounds (2025-01-01T00:00:00Z .. 2100-01-01T00:00:00Z),
 * online/offline INJECT_TIME uncertainty bounds (ms), and persisted real
 * hardware 3D coarse-fix cache contract (aiding ONLY; never spoofed to apps). */
#define DIJUN_GNSS_MIN_VALID_UTC_MS     1735689600000LL
#define DIJUN_GNSS_MAX_VALID_UTC_MS     4102444800000LL
#define DIJUN_GNSS_ONLINE_TIME_UNC_MS   500
#define DIJUN_GNSS_OFFLINE_TIME_UNC_MS  10000
#define DIJUN_GNSS_LAST_FIX_DEFAULT_PATH "/data/vendor/dijun/gnss_last_fix.bin"
#define DIJUN_GNSS_LAST_FIX_MAGIC       0x474C4658U /* "GLFX" */
#define DIJUN_GNSS_LAST_FIX_VERSION     1U
#define DIJUN_GNSS_LAST_FIX_MAX_AGE_MS  (7LL * 24LL * 3600LL * 1000LL)
#define DIJUN_GNSS_LAST_FIX_FLAG_3D_ALT 0x00000001U

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t version;
    uint32_t flags;
    uint32_t reserved;
    int64_t  utc_ms;
    double   latitude;
    double   longitude;
    double   altitude_m;
    float    accuracy_m;
    uint32_t sv_used;
    uint32_t crc32;
} DijunGnssLastFixRec;

_Static_assert(sizeof(DijunGnssLastFixRec) == 60u, "DijunGnssLastFixRec must be 60 bytes");

static inline int dijun_gnss_utc_time_is_valid(int64_t utc_ms)
{
    return (utc_ms >= DIJUN_GNSS_MIN_VALID_UTC_MS &&
            utc_ms < DIJUN_GNSS_MAX_VALID_UTC_MS) ? 1 : 0;
}

static inline uint32_t dijun_gnss_crc32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0u; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GNSS_PROTO_H */
