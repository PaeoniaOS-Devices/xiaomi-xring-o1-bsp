/* SPDX-License-Identifier: Apache-2.0
 * goodix_us_hal_client.h - Real OS4 Goodix Ultrasonic Fingerprint Hardware Client (W44)
 *
 * Dual-engine real hardware integration for Xiaomi 15S Pro (dijun, XRING O1):
 *   1. OS4 mfp-daemon AIDL V4 (android.hardware.biometrics.fingerprint.IFingerprint/default
 *      -> ISession + BnSessionCallback via libbinder_ndk.so) [Primary: matches Goodix TA
 *      a734ee00-d6a1-4244-aa507c99719e7b7f TEE_EXT_AddCallerCAUser("/vendor/bin/hw/mfp-daemon")]
 *   2. Direct OS4 HAL module (/odm/lib64/hw/fingerprint.goodix_us.so HMI -> libgf_hal.so)
 *      [Skipped whenever mfp-daemon PID > 1 so bridge never contends for /dev/xiaomi-fp IRQ]
 *
 * Strictly enforces:
 *   - ZERO forbidden block/char device opens, ZERO OLED HBM spot
 *   - ZERO fchmod(), ZERO abort(), ZERO __thread/emutls
 */
#ifndef DIJUN_GOODIX_US_HAL_CLIENT_H
#define DIJUN_GOODIX_US_HAL_CLIENT_H

#include "dijun_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Internal Sidecar Binder broker hosted by dijun_sec_fp_bridge for zero-ENROLL
 * hardware MiTEE Gatekeeper HAT minting (replaces legacy uid=990199 direct ENROLL). */
#define DIJUN_GK_HAT_BROKER_DESC     "dijun.internal.IGkHatBroker"
#define DIJUN_GK_HAT_BROKER_INSTANCE "dijun.internal.IGkHatBroker/default"
#define DIJUN_GK_HAT_BROKER_TX_MINT  1u

enum dijun_goodix_hal_evt_type {
    DIJUN_GHAL_EVT_ACQUIRED          = 1,
    DIJUN_GHAL_EVT_ENROLL_PROGRESS   = 2,
    DIJUN_GHAL_EVT_AUTH_SUCCEEDED    = 3, /* hw_fid != 0 + non-zero 69B MiTEE HAT */
    DIJUN_GHAL_EVT_AUTH_FAILED       = 4, /* sensor captured wrong/unknown finger (fid == 0) */
    DIJUN_GHAL_EVT_ERROR             = 5, /* hardware error / canceled / lockout */
    DIJUN_GHAL_EVT_REMOVED           = 6,
    DIJUN_GHAL_EVT_ENUMERATED        = 7,
    DIJUN_GHAL_EVT_LOCKOUT_TIMED     = 8,
    DIJUN_GHAL_EVT_LOCKOUT_PERMANENT = 9,
};

struct dijun_goodix_hal_evt {
    enum dijun_goodix_hal_evt_type type;
    uint32_t hw_fid;
    uint32_t remaining;
    int32_t  code;
    uint32_t enum_fids[8];
    uint32_t enum_count;
    uint8_t  raw_hat[69];
    bool     has_hat;
};

typedef void (*dijun_goodix_hal_evt_cb)(void *user_ctx, const struct dijun_goodix_hal_evt *evt);
typedef void (*dijun_goodix_hal_diag_cb)(void *user_ctx, const char *msg);

/* Optional vtable allowing deterministic host ASan/TSan simulation of the exact
 * Goodix AIDL/HMI + MiTEE TA asynchronous callback state machine without any software
 * sample-hash path in dijun_fp_sidecar_bridge.c. NULL in production. */
struct dijun_goodix_hal_test_ops {
    void *driver_ctx;
    uint32_t simulated_ready_mask; /* 0 = default DIJUN_FP_HW_READY_GOODIX_HMI; may set MFP_AIDL */
    int32_t  simulated_mfp_pid;
    int (*open_hal)(void *driver_ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx);
    void (*close_hal)(void *driver_ctx);
    int (*set_active_group)(void *driver_ctx, uint32_t gid, const char *store_path);
    int (*enroll)(void *driver_ctx, const uint8_t hat69[69], uint32_t gid, uint32_t timeout_sec);
    int (*authenticate)(void *driver_ctx, uint64_t operation_id, uint32_t gid);
    int (*cancel)(void *driver_ctx);
    int (*enumerate)(void *driver_ctx);
    int (*remove)(void *driver_ctx, const uint32_t *fids, uint32_t count);
    int (*reset_lockout)(void *driver_ctx, const uint8_t hat69[69]);
    int (*pointer_down)(void *driver_ctx, int32_t x, int32_t y, uint32_t minor, uint32_t major);
    int (*pointer_up)(void *driver_ctx);
    bool (*is_alive)(void *driver_ctx); /* Optional liveness probe for <50ms crash fallback test */
    uint64_t (*generate_challenge)(void *driver_ctx);
    int (*revoke_challenge)(void *driver_ctx, uint64_t challenge);
    int (*mint_gatekeeper_hat)(void *driver_ctx, uint64_t ta_challenge, uint8_t out_hat69[69]);
    int (*reset_session)(void *driver_ctx);
};

struct dijun_goodix_hal_cfg {
    const char *goodix_so_path;
    const char *gf_hal_so_path;
    const char *store_dir;
    const struct dijun_goodix_hal_test_ops *test_ops;
};

struct dijun_goodix_hal;

struct dijun_goodix_hal *dijun_goodix_hal_open(const struct dijun_goodix_hal_cfg *cfg,
                                               dijun_goodix_hal_evt_cb cb,
                                               void *cb_ctx);
void        dijun_goodix_hal_close(struct dijun_goodix_hal *h);
void        dijun_goodix_hal_set_diag_cb(struct dijun_goodix_hal *h,
                                         dijun_goodix_hal_diag_cb cb,
                                         void *ctx);
uint32_t    dijun_goodix_hal_ready_mask(const struct dijun_goodix_hal *h);
int32_t     dijun_goodix_hal_mfp_pid(const struct dijun_goodix_hal *h);
bool        dijun_goodix_hal_ifp_online(const struct dijun_goodix_hal *h);
bool        dijun_goodix_hal_hw_gatekeeper_online(const struct dijun_goodix_hal *h);
bool        dijun_goodix_hal_is_locally_ready(const struct dijun_goodix_hal *h);
bool        dijun_goodix_hal_is_alive(const struct dijun_goodix_hal *h);
const char *dijun_goodix_hal_probe_diag(const struct dijun_goodix_hal *h);

/* One-shot Sidecar Bionic check used by dijun_fp_mfp_ctl (--check-mfp-aidl) */
int dijun_goodix_hal_check_mfp_service_once(int32_t *out_sensor_id,
                                            int32_t *out_mfp_pid,
                                            char *diag,
                                            size_t diag_cap);

#ifdef DIJUN_HOST_TEST_BUILD
struct AIBinder;
struct AIBinder_Class;
struct AParcel;
struct AStatus;

struct dijun_binder_ndk_test_ops {
    struct AIBinder *(*checkService)(const char *instance);
    void (*startThreadPool)(void);
    struct AIBinder_Class *(*Class_define)(
        const char *interfaceDescriptor,
        void *(*onCreate)(void *args),
        void (*onDestroy)(void *userData),
        int32_t (*onTransact)(struct AIBinder *binder, uint32_t code,
                              const struct AParcel *in, struct AParcel *out));
    bool (*associateClass)(struct AIBinder *binder, const struct AIBinder_Class *clazz);
    void (*markVintfStability)(struct AIBinder *binder);
    struct AIBinder *(*AIBinder_new)(const struct AIBinder_Class *clazz, void *args);
    void (*decStrong)(struct AIBinder *binder);
    int32_t (*prepareTransaction)(struct AIBinder *binder, struct AParcel **in);
    int32_t (*transact)(struct AIBinder *binder, uint32_t code,
                        struct AParcel **in, struct AParcel **out, uint32_t flags);
    void (*AParcel_delete)(struct AParcel *parcel);
    int32_t (*readStatusHeader)(const struct AParcel *parcel, struct AStatus **status_out);
    int32_t (*writeStatusHeader)(struct AParcel *parcel, const struct AStatus *status_in);
    struct AStatus *(*AStatus_newOk)(void);
    bool (*AStatus_isOk)(const struct AStatus *status);
    int32_t (*AStatus_getStatus)(const struct AStatus *status);
    int32_t (*AStatus_getExceptionCode)(const struct AStatus *status);
    int32_t (*AStatus_getServiceSpecificError)(const struct AStatus *status);
    void (*AStatus_delete)(struct AStatus *status);
    int32_t (*writeInt32)(struct AParcel *p, int32_t v);
    int32_t (*writeInt64)(struct AParcel *p, int64_t v);
    int32_t (*writeFloat)(struct AParcel *p, float v);
    int32_t (*writeByte)(struct AParcel *p, int8_t v);
    int32_t (*writeByteArray)(struct AParcel *p, const int8_t *data, int32_t length);
    int32_t (*writeStrongBinder)(struct AParcel *p, struct AIBinder *binder);
    int32_t (*readInt32)(const struct AParcel *p, int32_t *v);
    int32_t (*readInt64)(const struct AParcel *p, int64_t *v);
    int32_t (*readByte)(const struct AParcel *p, int8_t *v);
    int32_t (*readByteArray)(const struct AParcel *p, void *arrayData,
                             bool (*allocator)(void *arrayData, int32_t length, int8_t **outBuffer));
    int32_t (*readStrongBinder)(const struct AParcel *p, struct AIBinder **binder);
    int32_t (*getDataPosition)(const struct AParcel *p);
    int32_t (*setDataPosition)(const struct AParcel *p, int32_t pos);
    bool (*isAlive)(const struct AIBinder *binder);
};

void dijun_goodix_hal_set_test_binder_ndk(const struct dijun_binder_ndk_test_ops *ops,
                                          int32_t simulated_mfp_pid);
void dijun_goodix_hal_set_test_binder_inc_strong(void (*inc_fn)(struct AIBinder *binder));
uint32_t dijun_goodix_hal_test_wedged_workers(void);
#endif

uint32_t dijun_goodix_normalize_aidl_fid(int32_t raw_id);

int dijun_goodix_hal_set_group(struct dijun_goodix_hal *h, uint32_t uid);
int dijun_goodix_hal_enroll(struct dijun_goodix_hal *h, uint32_t uid, uint64_t challenge,
                            const uint8_t bridge_key[32]);
int dijun_goodix_hal_revoke_challenge(struct dijun_goodix_hal *h);
int dijun_goodix_hal_authenticate(struct dijun_goodix_hal *h, uint32_t uid, uint64_t operation_id);
int dijun_goodix_hal_authenticate_ex(struct dijun_goodix_hal *h, uint32_t uid, uint64_t operation_id,
                                     bool from_lpwg);
int dijun_goodix_hal_cancel(struct dijun_goodix_hal *h);
int dijun_goodix_hal_enumerate(struct dijun_goodix_hal *h);
int dijun_goodix_hal_remove(struct dijun_goodix_hal *h, const uint32_t *fids, uint32_t count);
int dijun_goodix_hal_reset_lockout(struct dijun_goodix_hal *h, uint32_t uid,
                                   const uint8_t bridge_key[32]);
int dijun_goodix_hal_pointer_down(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                  uint32_t minor, uint32_t major);
int dijun_goodix_hal_pointer_down_ex(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                     uint32_t minor, uint32_t major, bool from_lpwg);
int dijun_goodix_hal_pointer_down_restart(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                          uint32_t minor, uint32_t major,
                                          bool from_lpwg, bool force_restart_capture);
int dijun_goodix_hal_pointer_up(struct dijun_goodix_hal *h);
void dijun_goodix_hal_notify_screen_state(struct dijun_goodix_hal *h, bool screen_on);

/* OS4 /dev/xiaomi-touch SET_LONG_VALUE (cmd=7, mode=0x20, len=5, [0x80/0x81, cx, cy, minor, major])
 * packet builder & serialized hardware trigger verified against xiaomi_touch_dijun.ko::xiaomi_touch_mode
 * & synaptics_tcm2.ko::syna_tcm_set_fod_value. */
int dijun_goodix_build_fod_press_pkt(bool down, int32_t x, int32_t y,
                                     uint32_t minor, uint32_t major,
                                     void *out_pkt_1032, size_t out_cap);
int dijun_goodix_sync_fod_press(bool down, int32_t x, int32_t y,
                                uint32_t minor, uint32_t major);
int dijun_goodix_hal_last_fod_press_rc(struct dijun_goodix_hal *h);
int dijun_goodix_hal_copy_auth_diag(struct dijun_goodix_hal *h, char *out, size_t cap);
int dijun_goodix_hal_copy_ptr_diag(struct dijun_goodix_hal *h, char *out, size_t cap);
int dijun_goodix_hal_disarm_fod_idle(struct dijun_goodix_hal *h, bool release_fod_press);
int dijun_goodix_hal_rearm_fod_ext(struct dijun_goodix_hal *h);
int dijun_goodix_hal_reset_session(struct dijun_goodix_hal *h);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GOODIX_US_HAL_CLIENT_H */
