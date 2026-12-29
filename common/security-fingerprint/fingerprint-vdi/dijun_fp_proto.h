/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_proto.h - Goodix Ultrasonic Fingerprint (xiaomi,xiaomi-fp)
 * Musl VDI <-> Bionic Sidecar 24-byte SOCK_SEQPACKET Wire Contract (fp.v1)
 *
 * Security & Hardware Invariants:
 *   - ZERO software/constant HMAC sample self-matching: ONLY real hardware biometric
 *     verification (OS4 mfp-daemon AIDL V4 ISession or fingerprint.goodix_us.so HMI
 *     backed by libgf_hal.so + MiTEE TA a734ee00-d6a1-4244-aa507c99719e7b7f) may emit
 *     OnResult(0) with a non-zero 69-byte HardwareAuthToken.
 *   - finger_sample_id == 0ULL (DIJUN_FP_SAMPLE_TOUCH_ONLY) is a pure spatial touch
 *     trigger and MUST NEVER be accepted as a biometric sample or unlock credential.
 *   - Fail-Closed when real hardware HAL/TA session is unavailable.
 *   - ZERO /dev/rpmb0 opens/writes and ZERO rpmb_program_key ioctl calls.
 *   - Goodix ultrasonic acoustic sensor: oled_hbm_spot is ALWAYS 0.
 *   - Long-press >= 400ms triggers DIJUN_FP_EVT_LONG_PRESS shortcut wheel hook.
 */
#ifndef DIJUN_FP_PROTO_H
#define DIJUN_FP_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__cplusplus)
#define DIJUN_FP_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define DIJUN_FP_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define DIJUN_FP_STATIC_ASSERT(cond, msg)
#endif

/* Canonical 24-byte Bionic Sidecar Frame Header */
#define DIJUN_SC_MAGIC        0x444A5343u /* "DJSC" */
#define DIJUN_SC_VERSION      0x0001u
#define DIJUN_SC_MAX_PAYLOAD  65536u
#define DIJUN_SC_SOCK_DIR     "/dev/unix/socket/dijun"
#define DIJUN_FP_SOCK_NAME    "fp.v1"

/* Production .115 UID allowlist */
#define DIJUN_UID_ROOT           0u
#define DIJUN_UID_USERIAM        1088u
#define DIJUN_UID_USER_AUTH_HOST 1112u
#define DIJUN_UID_PIN_AUTH_HOST  1113u
#define DIJUN_UID_FP_AUTH_HOST   1115u
#define DIJUN_UID_HUKS_SERVICE   3510u

#define DIJUN_SUBSYS_FP          3u

/* Pure spatial touch indicator: NEVER valid as a biometric ridge template or match key */
#define DIJUN_FP_SAMPLE_TOUCH_ONLY 0ULL

#ifndef DIJUN_SEC_FP_PROTO_H
/* Frame message types */
#define DIJUN_MSG_REQ            1u
#define DIJUN_MSG_RESP           2u
#define DIJUN_MSG_ASYNC_EVT      3u
#define DIJUN_MSG_CANCEL         4u
#define DIJUN_MSG_PING_PONG      5u

struct dijun_sc_hdr {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_sc_hdr) == 24, "dijun_sc_hdr must be 24 bytes");

/* Standard 69-byte HardwareAuthToken aligned with SA 931 / KeyMint */
struct dijun_hw_auth_token {
    uint8_t  version;            /* 0 = valid HW token, 0xFE = explicit non-unlock fail marker */
    uint64_t challenge;
    uint64_t user_id;
    uint64_t authenticator_id;
    uint32_t authenticator_type; /* 4 = OHOS FINGERPRINT (or BE 0x02000000 from Android TA) */
    uint64_t timestamp_ms;
    uint8_t  hmac[32];           /* Non-zero 32B HMAC-SHA256 */
} __attribute__((packed));

DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_hw_auth_token) == 69, "dijun_hw_auth_token must be 69 bytes");

/* Goodix Ultrasonic Fingerprint Opcodes */
enum dijun_fp_opcode {
    DIJUN_FP_OP_GET_EXECUTOR_INFO = 0x0301,
    DIJUN_FP_OP_ENROLL_START      = 0x0302,
    DIJUN_FP_OP_AUTHENTICATE      = 0x0303,
    DIJUN_FP_OP_IDENTIFY          = 0x0304,
    DIJUN_FP_OP_CANCEL            = 0x0305,
    DIJUN_FP_OP_DELETE            = 0x0306,
    DIJUN_FP_OP_GET_PROPERTY      = 0x0307,
    DIJUN_FP_OP_SCREEN_COMMAND    = 0x0308,
    DIJUN_FP_OP_SET_CACHED_TMPLS  = 0x0309,
    DIJUN_FP_OP_TOUCH_EVENT       = 0x030A, /* spatial finger down/up + long-press >=400ms */
    DIJUN_FP_OP_GET_HW_STATUS     = 0x030B, /* real HAL / mi_fp / wheel telemetry */
};

enum dijun_fp_async_evt_kind {
    DIJUN_FP_EVT_TIP        = 1, /* OnTip: step progress / acquire info */
    DIJUN_FP_EVT_RESULT     = 2, /* OnResult: enroll / auth / cancel completion */
    DIJUN_FP_EVT_LONG_PRESS = 3, /* Long-press >= 400ms shortcut wheel event */
};

enum dijun_fp_screen_cmd_id {
    DIJUN_FP_CMD_LOCK_TEMPLATE     = 1,
    DIJUN_FP_CMD_UNLOCK_TEMPLATE   = 2,
    DIJUN_FP_CMD_INIT_ALGORITHM    = 3,
    DIJUN_FP_CMD_SCREEN_ON         = 100,
    DIJUN_FP_CMD_SCREEN_OFF        = 101,
    DIJUN_FP_CMD_SIM_FINGER_SAMPLE = 200, /* W43+: permanently disabled / Fail-Closed */
    DIJUN_FP_CMD_TOUCH_DOWN        = 201,
    DIJUN_FP_CMD_TOUCH_UP          = 202,
    DIJUN_FP_CMD_BLIND_MODE_ON     = 203, /* Enable screen-off blind unlock (SOC >= 15%) */
    DIJUN_FP_CMD_BLIND_MODE_OFF    = 204, /* Power-save mode: screen-on unlock only */
};
#endif /* !DIJUN_SEC_FP_PROTO_H */

/* Real hardware backend readiness flags reported in dijun_fp_hw_status_resp.mfp_aidl_ready */
#define DIJUN_FP_HW_READY_NONE        0u
#define DIJUN_FP_HW_READY_MFP_AIDL    (1u << 0) /* mfp-daemon IFingerprint V4 ISession active */
#define DIJUN_FP_HW_READY_GOODIX_HMI  (1u << 1) /* fingerprint.goodix_us.so HMI + MiTEE TA active */

#define DIJUN_FP_LONG_PRESS_DEFAULT_MS       400u
#define DIJUN_FP_TIP_FINGER_DOWN             1001
#define DIJUN_FP_TIP_FINGER_UP               1002
#define DIJUN_FP_TIP_LONG_PRESS_WHEEL        2001
#define DIJUN_FP_SA_CMD_SHORTCUT_WHEEL       2001

/* Stock HarmonyOS 7.0 / SceneBoard FingerprintAcquireCode & AcquireResultCode contract */
#define DIJUN_FP_TIP_OHOS_FINGER_DOWN         6
#define DIJUN_FP_TIP_OHOS_FINGER_UP           7
#define DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT 10001
#define DIJUN_FP_TIP_OHOS_SAME_FINGER_AREA    10002
#define DIJUN_FP_TIP_OHOS_ALREADY_ENROLLED    10003
#define DIJUN_FP_TIP_OHOS_TOO_WET             10004
#define DIJUN_FP_TIP_OHOS_ENROLL_PROGRESS     10005 /* 0x2715: a11y %, enroll vibrator, RefreshActivity */
#define DIJUN_FP_ACQ_RES_SUCCESS              0u
#define DIJUN_FP_ACQ_RES_FAIL                 1u
#define DIJUN_FP_ACQ_RES_LOCKED               9u

/* Verified OS4.0.5.0 android.hardware.biometrics.fingerprint-V4-ndk.so descriptors & tx codes */
#define OS4_FP_AIDL_IFINGERPRINT_DESC      "android.hardware.biometrics.fingerprint.IFingerprint"
#define OS4_FP_AIDL_ISESSION_DESC          "android.hardware.biometrics.fingerprint.ISession"
#define OS4_FP_AIDL_ISESSION_CB_DESC       "android.hardware.biometrics.fingerprint.ISessionCallback"
#define OS4_FP_AIDL_ICANCEL_DESC           "android.hardware.biometrics.common.ICancellationSignal"
#define OS4_FP_AIDL_TX_GET_PROPS           1u
#define OS4_FP_AIDL_TX_CREATE_SESSION      2u
#define OS4_FP_SESS_TX_GEN_CHALLENGE       1u
#define OS4_FP_SESS_TX_REV_CHALLENGE       2u
#define OS4_FP_SESS_TX_ENROLL              3u
#define OS4_FP_SESS_TX_AUTHENTICATE        4u
#define OS4_FP_SESS_TX_DETECT_INTERACT     5u
#define OS4_FP_SESS_TX_ENUMERATE           6u
#define OS4_FP_SESS_TX_REMOVE              7u
#define OS4_FP_SESS_TX_GET_AUTH_ID         8u
#define OS4_FP_SESS_TX_INV_AUTH_ID         9u
#define OS4_FP_SESS_TX_RESET_LOCKOUT       10u
#define OS4_FP_SESS_TX_CLOSE               11u
#define OS4_FP_SESS_TX_POINTER_DOWN        12u
#define OS4_FP_SESS_TX_POINTER_UP          13u
#define OS4_FP_SESS_TX_UI_READY            14u

#define OS4_FP_CB_TX_CHALLENGE_GEN         1u
#define OS4_FP_CB_TX_CHALLENGE_REV         2u
#define OS4_FP_CB_TX_ACQUIRED              3u
#define OS4_FP_CB_TX_ERROR                 4u
#define OS4_FP_CB_TX_ENROLL_PROGRESS       5u
#define OS4_FP_CB_TX_AUTH_SUCCEEDED        6u
#define OS4_FP_CB_TX_AUTH_FAILED           7u
#define OS4_FP_CB_TX_LOCKOUT_TIMED         8u
#define OS4_FP_CB_TX_LOCKOUT_PERMANENT     9u
/* Verified against OS4.0.5.0 android.hardware.biometrics.fingerprint-V4-ndk.so
 * BpSessionCallback transaction codes (tx=10 is onLockoutCleared; prior map
 * skipped tx=10, shifting onEnrollmentsEnumerated(12) onto REMOVED(12)!). */
#define OS4_FP_CB_TX_LOCKOUT_CLEARED       10u
#define OS4_FP_CB_TX_INTERACTION_DETECTED  11u
#define OS4_FP_CB_TX_ENROLLMENTS_ENUM      12u
#define OS4_FP_CB_TX_ENROLLMENTS_REMOVED   13u
#define OS4_FP_CB_TX_AUTH_ID_RETRIEVED     14u
#define OS4_FP_CB_TX_AUTH_ID_INVALIDATED   15u
#define OS4_FP_CB_TX_SESSION_CLOSED        16u

/* Verified OS4.0.5.0 vendor.xiaomi.hardware.fingerprintextension-V1-ndk.so (0x4bcc) &
 * mfp-daemon FodEngineCore::checkFodTouchStatus (0x1cc78):
 *   extCmd(cmd=1, param=1/0) -> active biometric FP session flag ([+0xd5])
 *   extCmd(cmd=2, param=0)   -> gxzwAnim status ([+0xd4], 0 = ready for ultrasonic capture)
 *   extCmd(cmd=4, param=3/1) -> powermode ([+0xd8], (1 << mode) & 0x2a != 0 -> 3=ON, 1=AOD)
 */
#define OS4_XMFX_AIDL_DESC                 "vendor.xiaomi.hardware.fingerprintextension.IXiaomiFingerprint"
#define OS4_XMFX_AIDL_INSTANCE             "vendor.xiaomi.hardware.fingerprintextension.IXiaomiFingerprint/default"
#define OS4_XMFX_TX_EXT_CMD                1u
#define OS4_XMFX_CMD_FOD_ACTIVE_FP         1
#define OS4_XMFX_CMD_GXZW_ANIM             2
#define OS4_XMFX_CMD_POWER_MODE            4

/* Verified mi_fp.ko ioctl magic and netlink protocol */
#define DIJUN_MI_FP_NETLINK_PROTO      29
#define DIJUN_MI_FP_IOC_MAGIC          'g'

/* Pixel-Exact Goodix 3D Ultrasonic Calibration (2026-11-28):
 * Verified against stock /odm/etc/build.prop on Xiaomi 15S Pro (dijun, 1440x3200):
 *   persist.vendor.sys.fp.us.location.X_Y = 628,2410
 *   persist.vendor.sys.fp.us.size.width_height = 184,184
 *   persist.vendor.sys.fp.fod.us.target = 616,2388,824,2616
 * True physical transducer center = (628 + 92, 2410 + 92) = (720, 2502), radius = 92 px.
 * In thousandths of 1440x3200: X = 500, Y = round(2502 * 1000 / 3200) = 782.
 * Fixes the 346 px misalignment caused by the earlier 890 permil (Y=2848) workaround.
 */
#define DIJUN_FP_PHYS_SENSOR_CX_PX       720
#define DIJUN_FP_PHYS_SENSOR_CY_PX       2502
#define DIJUN_FP_PHYS_SENSOR_RADIUS_PX   92
#define DIJUN_FP_US_TARGET_LEFT_PX       616
#define DIJUN_FP_US_TARGET_TOP_PX        2388
#define DIJUN_FP_US_TARGET_RIGHT_PX      824
#define DIJUN_FP_US_TARGET_BOTTOM_PX     2616
#define DIJUN_FP_SENSOR_CENTER_X_PERMIL  500
#define DIJUN_FP_SENSOR_CENTER_Y_PERMIL  782

/* Dual-mode screen-off blind unlock / power-save configuration */
#define DIJUN_FP_MODE_CONF_DEFAULT       "/data/vendor/dijun/fp_mode.conf"
#define DIJUN_FP_BAT_CAPACITY_DEFAULT    "/sys/class/power_supply/battery/capacity"
#define DIJUN_FP_LOW_BAT_CUTOFF_PCT           0
#define DIJUN_FP_HAPTIC_DEFAULT_MS            12
#define DIJUN_FP_HAPTIC_ON_ENROLL_DEFAULT     0
#define DIJUN_FP_FINGERDOWN_DELAY_DEFAULT_MS       20
#define DIJUN_FP_FINGERDOWN_DELAY_MAX_MS           200
#define DIJUN_FP_WAKEUP_FALLBACK_DELAY_DEFAULT_MS  600
#define DIJUN_FP_WAKEUP_FALLBACK_DELAY_MAX_MS      2000
#define DIJUN_FP_ENROLL_ACTIVE_FILE_NAME      "fp_enroll_active"
#define DIJUN_FP_ENROLL_ACTIVE_TIMEOUT_MS     120000ULL

#ifndef DIJUN_FP_SENSOR_INFO_JSON
#define DIJUN_FP_SENSOR_INFO_JSON \
    "{\"sensorType\":\"UNDER_SCREEN_SENSOR\",\"udSensorCenterXInThousandth\":500," \
    "\"udSensorCenterYInThousandth\":782,\"udSensorRadiusInPx\":92," \
    "\"udSensorInTouchLocation\":\"underScreenSensorHigh\"}"
#endif

#ifndef DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON
#define DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON \
    "{\"enrollPercentage\":0,\"remainingSamples\":0}"
#endif

#ifndef DIJUN_SEC_FP_PROTO_H
struct dijun_fp_info_resp {
    uint16_t sensor_id;
    uint16_t ultrasonic_flag;
    uint32_t executor_matcher;
    uint32_t max_template_acl;
    int32_t  executor_role;
    int32_t  auth_type;
    int32_t  esl;
    uint8_t  public_key[32];
    char     sensor_info[256];
} __attribute__((packed));

DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_fp_info_resp) == 312, "dijun_fp_info_resp must be 312 bytes");

struct dijun_fp_enroll_req {
    uint64_t schedule_id;
    uint32_t user_id;
    uint32_t total_steps;
    uint64_t challenge;
    uint64_t finger_sample_id; /* MUST be 0ULL; non-zero synthetic sample IDs are rejected */
} __attribute__((packed));

struct dijun_fp_auth_req {
    uint64_t schedule_id;
    uint32_t template_count;
    uint32_t end_after_first_fail;
    uint64_t template_ids[8];
    uint64_t challenge;
    uint64_t finger_sample_id; /* MUST be 0ULL; non-zero synthetic sample IDs are rejected */
} __attribute__((packed));

struct dijun_fp_cancel_req {
    uint64_t schedule_id;
} __attribute__((packed));

struct dijun_fp_delete_req {
    uint32_t template_count;
    uint32_t pad;
    uint64_t template_ids[8];
} __attribute__((packed));

struct dijun_fp_screen_cmd_req {
    int32_t  command_id;
    uint32_t flags;
    uint64_t finger_sample_id;
} __attribute__((packed));

struct dijun_fp_screen_cmd_resp {
    int32_t  screen_state;
    uint32_t oled_hbm_spot_requested; /* ALWAYS 0 */
    uint32_t templates_locked;
    uint32_t netlink_forwarded;
} __attribute__((packed));

struct dijun_fp_prop_req {
    uint32_t template_count;
    uint32_t pad;
    uint64_t template_ids[8];
} __attribute__((packed));

struct dijun_fp_prop_resp {
    uint64_t auth_sub_type;
    int32_t  lockout_duration_ms;
    int32_t  remain_attempts;
    char     enrollment_progress[96];
    char     sensor_info[256];
} __attribute__((packed));

DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_fp_prop_resp) == 368, "dijun_fp_prop_resp must be 368 bytes");
#endif /* !DIJUN_SEC_FP_PROTO_H */

/* Spatial ultrasonic touch press/release event (carries ZERO biometric ridge data) */
#define DIJUN_FP_TOUCH_FLAG_FROM_LPWG  (1u << 0) /* Hardware Synaptics LPWG slot 9 (TOUCH_FOD_ID=9) */

struct dijun_fp_touch_req {
    uint32_t is_down;            /* 1 = finger down, 0 = finger up */
    uint32_t reserved;           /* bitfield: DIJUN_FP_TOUCH_FLAG_* (0 = legacy / non-LPWG) */
    uint64_t event_mono_ms;      /* 0 = bridge uses CLOCK_MONOTONIC */
    uint64_t finger_sample_id;   /* ALWAYS 0ULL (DIJUN_FP_SAMPLE_TOUCH_ONLY); never used as key */
    int32_t  pos_x;
    int32_t  pos_y;
    uint32_t minor_axis;
    uint32_t major_axis;
} __attribute__((packed));

DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_fp_touch_req) == 40, "dijun_fp_touch_req must be 40 bytes");

struct dijun_fp_touch_resp {
    uint32_t finger_is_down;
    uint32_t long_press_triggered; /* 1 if duration >= threshold_ms */
    uint32_t press_duration_ms;
    uint32_t oled_hbm_spot;        /* ALWAYS 0 */
    uint64_t matched_template_id;
    uint32_t wheel_trigger_count;
    uint32_t active_op_completed;
} __attribute__((packed));

#define DIJUN_FP_FW_FLAG_ACTIVE_OP   (1U << 16)
#define DIJUN_FP_FW_FLAG_ENROLL_OP   (1U << 17)

struct dijun_fp_hw_status_resp {
    uint32_t mfp_aidl_ready;       /* Bitmask: bit0=mfp-daemon AIDL V4, bit1=goodix_us HMI */
    uint32_t mi_fp_dev_ready;
    uint32_t netlink_ready;
    uint32_t fingerdown_sysfs_ready;
    uint32_t enrolled_count;
    uint32_t netlink_irq_count;
    uint32_t long_press_threshold_ms;
    uint32_t long_press_trigger_count;
    uint32_t oled_hbm_spot_requested; /* ALWAYS 0 */
    uint32_t fw_info_byte;
    char     build_tag[40];
} __attribute__((packed));

#ifndef DIJUN_SEC_FP_PROTO_H
struct dijun_fp_async_evt {
    uint32_t evt_kind;           /* enum dijun_fp_async_evt_kind */
    int32_t  result_or_tip_code; /* 0=SUCCESS/TIP_GOOD, 1=FAIL, 2=CANCELED, 3=LOCKED */
    uint64_t schedule_id;
    uint64_t template_id;
    uint32_t remaining_pct;      /* Enroll progress remaining pct, or press_duration_ms on LONG_PRESS */
    uint32_t remaining_samples;  /* Remaining enroll sample touches */
    int32_t  remain_attempts;
    int32_t  lockout_duration_ms;
    uint32_t oled_hbm_spot;      /* ALWAYS 0 */
    struct dijun_hw_auth_token auth_token;
} __attribute__((packed));

DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_fp_async_evt) == 113, "dijun_fp_async_evt must be 113 bytes");
#endif /* !DIJUN_SEC_FP_PROTO_H */

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FP_PROTO_H */
