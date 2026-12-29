/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_sensor_wire.h — Cross-runtime SOCK_SEQPACKET wire protocol between:
 *   - OHOS musl Sensor VDI plugin (/vendor/lib64/libhdi_sensor_impl.z.so in sensor_host)
 *   - Bionic [vendor] sidecar bridge (/vendor/bin/dijun_sensor_bridge -> xr_sensor_hal.so / sim)
 *
 * (2026-11-20):
 *   - Fixed ID 260/261 collision: PEDOMETER_DETECTION=265, PEDOMETER=266,
 *     MAGNETIC_FIELD_UNCALIBRATED=261, AMBIENT_TEMPERATURE=260 (verified against
 *     .115 libsensor_service.z.so:0x1ecc8..0x1f024).
 *   - Expanded catalog capacity from 9 -> 22 active sensors (max wire capacity 32).
 *   - Preserved exact 24B dijun_sc_hdr24, 176B dijun_sensor_meta_wire, 96B dijun_sensor_event_wire.
 */
#ifndef DIJUN_SENSOR_WIRE_H
#define DIJUN_SENSOR_WIRE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SC_WIRE_MAGIC         0x444A5343u /* "DJSC" little-endian */
#define DIJUN_SC_WIRE_VERSION       0x0001u
#define DIJUN_SC_SUBSYS_SENSOR      7u

#define DIJUN_SC_FLAG_REQ           0x0000u
#define DIJUN_SC_FLAG_RSP           0x0001u
#define DIJUN_SC_FLAG_ASYNC         0x0002u
#define DIJUN_SC_FLAG_EVENT         0x0004u

#define DIJUN_SENSOR_SOCK_DEFAULT   "/dev/unix/socket/dijun/sensor.v1"
#define DIJUN_SENSOR_MAX_PAYLOAD    8192u       /* >= 32 * 176B (5632B) */
#define DIJUN_SENSOR_MAX_CATALOG    32u
#define DIJUN_SENSOR_CATALOG_COUNT  21u
#define DIJUN_SENSOR_MAX_VALUES     16u

/* Standard 24-byte cross-runtime frame header */
struct dijun_sc_hdr24 {
    uint32_t magic;       /* +0x00: DIJUN_SC_WIRE_MAGIC */
    uint16_t version;     /* +0x04: DIJUN_SC_WIRE_VERSION */
    uint8_t  subsys;      /* +0x06: DIJUN_SC_SUBSYS_SENSOR (7) */
    uint8_t  fd_count;    /* +0x07: SCM_RIGHTS fd count (0 for sensor) */
    uint16_t opcode;      /* +0x08: dijun_sensor_opcode_t */
    uint16_t flags;       /* +0x0A: DIJUN_SC_FLAG_* */
    uint32_t seq_id;      /* +0x0C: monotonic request sequence ID */
    int32_t  status;      /* +0x10: 0 on OK, negative errno / HDF status on error */
    uint32_t payload_len; /* +0x14: bytes following this 24-byte header */
};

#ifdef __cplusplus
static_assert(sizeof(struct dijun_sc_hdr24) == 24, "dijun_sc_hdr24 must be 24 bytes");
#else
_Static_assert(sizeof(struct dijun_sc_hdr24) == 24, "dijun_sc_hdr24 must be 24 bytes");
#endif

/* Sensor wire opcodes */
enum dijun_sensor_opcode {
    DIJUN_SENSOR_OP_HELLO        = 0x0001u,
    DIJUN_SENSOR_OP_GET_SENSORS  = 0x0002u,
    DIJUN_SENSOR_OP_SET_BATCH    = 0x0003u,
    DIJUN_SENSOR_OP_ENABLE       = 0x0004u,
    DIJUN_SENSOR_OP_SET_MODE     = 0x0005u,
    DIJUN_SENSOR_OP_SET_OPTION   = 0x0006u,
    DIJUN_SENSOR_OP_SUBSCRIBE        = 0x0007u,
    DIJUN_SENSOR_OP_INJECT_EVENT     = 0x0008u,
    DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP = 0x0009u,
    DIJUN_SENSOR_OP_EVENT            = 0x0080u,
    DIJUN_SENSOR_OP_PICKUP_EVENT     = 0x0081u,
};

/* Flags in dijun_pickup_event_wire.flags (0x0081 cross-track SHUB HW pickup contract) */
#define DIJUN_PICKUP_FLAG_HW_SHUB_WAKEUP       (1u << 0)
#define DIJUN_PICKUP_FLAG_SCREEN_OFF_CONFIRMED (1u << 1)
#define DIJUN_PICKUP_FLAG_PROX_CLEAR_CONFIRMED (1u << 2)

/*
 * OpenHarmony SensorTypeTag IDs — verified verbatim from disassembly of
 * HMOS .115 libsensor_service.z.so:0x1ecc8..0x1f024.
 */
enum dijun_ohos_sensor_type {
    DIJUN_OHOS_SENSOR_ACCELEROMETER               = 1,   /* 0x001 */
    DIJUN_OHOS_SENSOR_GYROSCOPE                   = 2,   /* 0x002 */
    DIJUN_OHOS_SENSOR_AMBIENT_LIGHT               = 5,   /* 0x005 */
    DIJUN_OHOS_SENSOR_MAGNETIC_FIELD              = 6,   /* 0x006 */
    DIJUN_OHOS_SENSOR_BAROMETER                   = 8,   /* 0x008 */
    DIJUN_OHOS_SENSOR_HALL                        = 10,  /* 0x00a (removed from dijun catalog in R4-A3: no Hall HW) */
    DIJUN_OHOS_SENSOR_PROXIMITY                   = 12,  /* 0x00c */
    DIJUN_OHOS_SENSOR_COLOR                       = 14,  /* 0x00e */
    DIJUN_OHOS_SENSOR_SAR                         = 15,  /* 0x00f */
    DIJUN_OHOS_SENSOR_ORIENTATION                 = 256, /* 0x100 */
    DIJUN_OHOS_SENSOR_GRAVITY                     = 257, /* 0x101 */
    DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION         = 258, /* 0x102 */
    DIJUN_OHOS_SENSOR_ROTATION_VECTOR             = 259, /* 0x103 */
    DIJUN_OHOS_SENSOR_AMBIENT_TEMPERATURE         = 260, /* 0x104 (reserved; NOT step detector!) */
    DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED = 261, /* 0x105 (NOT step counter!) */
    DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR        = 262, /* 0x106 */
    DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED      = 263, /* 0x107 */
    DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION          = 264, /* 0x108 */
    DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION         = 265, /* 0x109 */
    DIJUN_OHOS_SENSOR_PEDOMETER                   = 266, /* 0x10a */
    DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR = 277, /* 0x115 */
    DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION          = 279, /* 0x117 */
    DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED  = 281, /* 0x119 */
};

/* Sensor reporting modes */
enum dijun_ohos_sensor_mode {
    DIJUN_SENSOR_MODE_DEFAULT   = 0,
    DIJUN_SENSOR_MODE_REALTIME  = 1,
    DIJUN_SENSOR_MODE_ON_CHANGE = 2,
    DIJUN_SENSOR_MODE_ONE_SHOT  = 3,
};

/* Backend mode reported in HELLO */
enum dijun_sensor_backend_kind {
    DIJUN_SENSOR_BACKEND_SIM    = 1,
    DIJUN_SENSOR_BACKEND_SUBHAL = 2,
};

struct dijun_sensor_hello_rsp {
    uint32_t backend_kind;
    uint32_t sensor_count;
    char     build_tag[56];
};

struct dijun_sensor_meta_wire {
    char     sensor_name[48];
    char     vendor_name[32];
    char     firmware_ver[24];
    char     hardware_ver[24];
    int32_t  sensor_type_id;
    int32_t  sensor_id;
    float    max_range;
    float    accuracy;
    float    power;
    uint32_t pad0;
    int64_t  min_delay_ns;
    int64_t  max_delay_ns;
    uint32_t fifo_max_events;
    uint32_t is_mock;
};

#ifdef __cplusplus
static_assert(sizeof(struct dijun_sensor_meta_wire) == 176, "dijun_sensor_meta_wire size");
static_assert(DIJUN_SENSOR_MAX_CATALOG * sizeof(struct dijun_sensor_meta_wire) <= DIJUN_SENSOR_MAX_PAYLOAD,
              "DIJUN_SENSOR_MAX_PAYLOAD must fit DIJUN_SENSOR_MAX_CATALOG entries");
#else
_Static_assert(sizeof(struct dijun_sensor_meta_wire) == 176, "dijun_sensor_meta_wire size");
_Static_assert(DIJUN_SENSOR_MAX_CATALOG * sizeof(struct dijun_sensor_meta_wire) <= DIJUN_SENSOR_MAX_PAYLOAD,
               "DIJUN_SENSOR_MAX_PAYLOAD must fit DIJUN_SENSOR_MAX_CATALOG entries");
#endif

struct dijun_sensor_batch_req {
    int32_t sensor_id;
    int32_t is_sa;
    int64_t sampling_ns;
    int64_t report_ns;
};

struct dijun_sensor_enable_req {
    int32_t sensor_id;
    int32_t enable; /* 1 = Enable, 0 = Disable */
};

struct dijun_sensor_mode_req {
    int32_t sensor_id;
    int32_t mode;
};

struct dijun_sensor_option_req {
    int32_t  sensor_id;
    uint32_t option;
};

struct dijun_sensor_subscribe_req {
    int32_t subscribe; /* 1 = start event stream on this connection, 0 = stop */
    int32_t group_id;  /* 0 = TRADITIONAL_SENSOR_TYPE, 1 = MEDICAL_SENSOR_TYPE */
};

struct dijun_sensor_event_wire {
    int32_t  sensor_id;
    int32_t  version;
    int64_t  timestamp_ns; /* CLOCK_BOOTTIME nanoseconds */
    uint32_t option;
    int32_t  mode;
    uint32_t data_len;     /* byte length inside values[] (e.g. 12 for 3 floats, 24 for 6 floats) */
    uint32_t reserved;
    float    values[DIJUN_SENSOR_MAX_VALUES];
};

#ifdef __cplusplus
static_assert(sizeof(struct dijun_sensor_event_wire) == 96, "dijun_sensor_event_wire size");
#else
_Static_assert(sizeof(struct dijun_sensor_event_wire) == 96, "dijun_sensor_event_wire size");
#endif

/* Cross-track SHUB hardware Wakeup pickup prewarm/wake subscription & event payloads */
struct dijun_pickup_subscribe_req {
    uint32_t enable; /* 1 = subscribe, 0 = unsubscribe */
};

struct dijun_pickup_subscribe_rsp {
    uint32_t hw_pickup_available; /* 1 = matched real SHUB HW Wakeup pickup, 0 = unavailable */
};

struct dijun_pickup_event_wire {
    uint64_t monotonic_ns; /* +0x00: CLOCK_MONOTONIC */
    uint32_t flags;        /* +0x08: bit0=hw_shub_wakeup, bit1=screen_off_confirmed, bit2=prox_clear_confirmed */
    uint32_t source_atype; /* +0x0C: triggering SHUB Android/Xiaomi sensor type */
    uint32_t cooldown_ms;  /* +0x10: 0 or remaining cooldown ms */
    uint32_t reserved;     /* +0x14: 0 */
};

#ifdef __cplusplus
static_assert(sizeof(struct dijun_pickup_subscribe_req) == 4, "dijun_pickup_subscribe_req size");
static_assert(sizeof(struct dijun_pickup_subscribe_rsp) == 4, "dijun_pickup_subscribe_rsp size");
static_assert(sizeof(struct dijun_pickup_event_wire) == 24, "dijun_pickup_event_wire size");
static_assert(offsetof(struct dijun_pickup_event_wire, monotonic_ns) == 0x00, "monotonic_ns offset");
static_assert(offsetof(struct dijun_pickup_event_wire, flags) == 0x08, "flags offset");
static_assert(offsetof(struct dijun_pickup_event_wire, source_atype) == 0x0C, "source_atype offset");
static_assert(offsetof(struct dijun_pickup_event_wire, cooldown_ms) == 0x10, "cooldown_ms offset");
static_assert(offsetof(struct dijun_pickup_event_wire, reserved) == 0x14, "reserved offset");
#else
_Static_assert(sizeof(struct dijun_pickup_subscribe_req) == 4, "dijun_pickup_subscribe_req size");
_Static_assert(sizeof(struct dijun_pickup_subscribe_rsp) == 4, "dijun_pickup_subscribe_rsp size");
_Static_assert(sizeof(struct dijun_pickup_event_wire) == 24, "dijun_pickup_event_wire size");
_Static_assert(offsetof(struct dijun_pickup_event_wire, monotonic_ns) == 0x00, "monotonic_ns offset");
_Static_assert(offsetof(struct dijun_pickup_event_wire, flags) == 0x08, "flags offset");
_Static_assert(offsetof(struct dijun_pickup_event_wire, source_atype) == 0x0C, "source_atype offset");
_Static_assert(offsetof(struct dijun_pickup_event_wire, cooldown_ms) == 0x10, "cooldown_ms offset");
_Static_assert(offsetof(struct dijun_pickup_event_wire, reserved) == 0x14, "reserved offset");
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SENSOR_WIRE_H */
