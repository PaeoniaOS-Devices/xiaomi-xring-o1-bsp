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
    float    horizontalAccuracy; /* +0x28 */
    float    speed;              /* +0x2c */
    float    bearing;            /* +0x30 */
    float    verticalAccuracy;   /* +0x34 */
    float    speedAccuracy;      /* +0x38 */
    float    bearingAccuracy;    /* +0x3c */
    int64_t  timeForFix;         /* +0x40 */
    int64_t  timeSinceBoot;      /* +0x48 */
    uint64_t timeUncertainty;    /* +0x50 */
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
    size_t   size;
    uint16_t flags;
    int16_t  leapSecond;
    uint32_t _pad0;
    int64_t  timeNs;
    double   timeUncertaintyNs;
    int64_t  fullBiasNs;
    double   biasNs;
    double   biasUncertaintyNs;
    double   driftNsPerSec;
    double   driftUncertaintyNsPerSec;
    uint32_t hwClockDiscontinuityCount;
    uint32_t _pad1;
    uint64_t _reserved[2];
} OhosGnssClock;

typedef struct {
    size_t   size;
    uint32_t flags;
    int16_t  svid;
    int16_t  constellation;
    double   timeOffsetNs;
    uint32_t state;
    uint32_t _pad0;
    int64_t  receivedSvTimeInNs;
    int64_t  receivedSvTimeUncertaintyInNs;
    double   cn0DbHz;
    double   pseudorangeRateMetersPerSec;
    double   pseudorangeRateUncertaintyMetersPerSec;
    uint32_t accumulatedDeltaRangeState;
    uint32_t _pad1;
    double   accumulatedDeltaRangeMeters;
    double   accumulatedDeltaRangeUncertaintyMeters;
    float    carrierFrequencyHz;
    uint32_t _pad2;
    int64_t  carrierCycles;
    double   carrierPhase;
    double   carrierPhaseUncertainty;
    uint32_t multipathIndicator;
    uint32_t _pad3;
    double   snrInDb;
    uint32_t agcLevelDb;
    uint32_t _pad4;
    uint64_t _tail[4];
} OhosGnssMeasurement;

typedef struct {
    size_t              size;
    OhosGnssClock       clock;
    uint64_t            elapsedRealtimeFlagsAndNs[2];
    size_t              measurementCount;
    OhosGnssMeasurement measurements[OHOS_GNSS_MAX_MEASUREMENTS];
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

#if defined(__LP64__) && !defined(__cplusplus)
_Static_assert(sizeof(OhosGnssLocation) == 0x58, "OhosGnssLocation must be 0x58B");
_Static_assert(sizeof(OhosGnssSatelliteInfo) == 0x20, "OhosGnssSatelliteInfo must be 0x20B");
_Static_assert(sizeof(OhosGnssMeasurementInfo) == 0x5c80, "OhosGnssMeasurementInfo must be 0x5c80B");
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
#define MTK_MNL2HAL_REQUEST_UTC_TIME      301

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

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GNSS_PROTO_H */
