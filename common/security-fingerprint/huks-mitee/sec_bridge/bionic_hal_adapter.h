/* SPDX-License-Identifier: Apache-2.0
 * bionic_hal_adapter.h — Bionic [vendor] HAL Prober + Gatekeeper & Goodix Ultrasonic
 * Fingerprint State Machine (Zero /dev/rpmb0 writes, Zero OLED illumination spot).
 */
#ifndef DIJUN_BIONIC_HAL_ADAPTER_H
#define DIJUN_BIONIC_HAL_ADAPTER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include "dijun_sec_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

struct gk1_hw_auth_token;

/* Internal Sidecar Binder broker hosted by dijun_sec_fp_bridge for zero-ENROLL
 * hardware MiTEE Gatekeeper HAT minting on behalf of exact allowlisted Sidecar
 * clients: {dijun_fp_sidecar_bridge, dijun_misa_probe}.
 * Byte-order contract (verified via gatekeeper-service.mitee 0x488c/0x4890 and
 * libmiface.so 0x335e4): AIDL Parcel fields are host little-endian integers. */
#define DIJUN_GK_HAT_BROKER_DESC     "dijun.internal.IGkHatBroker"
#define DIJUN_GK_HAT_BROKER_INSTANCE "dijun.internal.IGkHatBroker/default"
#define DIJUN_GK_HAT_BROKER_TX_MINT  1u

struct dijun_hal_probe_state {
    bool binder_ndk_loaded;
    bool hw_keymint_declared;
    bool hw_gatekeeper_declared;
    bool hw_fingerprint_declared;
    bool xiaomi_fp_dev_present;
};

int  dijun_hal_global_init(const char *state_dir, struct dijun_hal_probe_state *out_state);
void dijun_hal_global_cleanup(void);

uint32_t dijun_fp_reap_client_ops(int client_fd);
uint32_t dijun_fp_active_op_count(void);

int32_t dijun_gk_dispatch(uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req, uint32_t req_len,
                          uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len);

/* Controlled hardware MiTEE Gatekeeper HAT minting for fingerprint enroll / resetLockout.
 * Strictly uses gk1_verify() on the existing enrolled PIN slot within an active verified
 * PIN session; NEVER calls gk1_enroll() or gk1_delete_user() and NEVER mutates bio_state.bin. */
int32_t dijun_gk_mint_fp_hat(uint32_t user_id,
                             uint64_t ta_challenge,
                             struct gk1_hw_auth_token *out_hat);

/* Callback used by FP engine to push DIJUN_MSG_ASYNC_EVT frames to client_fd */
typedef int (*dijun_send_evt_fn)(int client_fd, uint8_t subsys, uint16_t opcode,
                                 const void *payload, uint32_t len);

int32_t dijun_fp_dispatch(int client_fd,
                          uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req, uint32_t req_len,
                          uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len,
                          dijun_send_evt_fn send_evt);

#ifdef DIJUN_HOST_TEST_BUILD
struct AIBinder;
struct AIBinder_Class;
struct AParcel;
struct AStatus;

struct dijun_gk_broker_test_binder_api {
    struct AIBinder_Class *(*classDefine)(
        const char *desc,
        void *(*onCreate)(void *),
        void (*onDestroy)(void *),
        int32_t (*onTransact)(struct AIBinder *, uint32_t, const struct AParcel *, struct AParcel *));
    struct AIBinder *(*binderNew)(const struct AIBinder_Class *clazz, void *args);
    void (*markVintfStability)(struct AIBinder *binder);
    void (*decStrong)(struct AIBinder *binder);
    int32_t (*addService)(struct AIBinder *binder, const char *instance);
    bool (*setMaxThreads)(uint32_t numThreads);
    void (*startThreadPool)(void);
    uid_t (*getCallingUid)(void);
    pid_t (*getCallingPid)(void);
    int32_t (*readInt32)(const struct AParcel *p, int32_t *v);
    int32_t (*readInt64)(const struct AParcel *p, int64_t *v);
    int32_t (*writeInt32)(struct AParcel *p, int32_t v);
    int32_t (*writeInt64)(struct AParcel *p, int64_t v);
    int32_t (*writeByteArray)(struct AParcel *p, const int8_t *data, int32_t length);
    int32_t (*writeStatusHeader)(struct AParcel *p, const struct AStatus *status);
    struct AStatus *(*statusNewOk)(void);
    struct AStatus *(*statusFromServiceSpecific)(int32_t err);
    void (*statusDelete)(struct AStatus *status);
};

void     dijun_hal_test_advance_clock_ms(uint64_t delta_ms);
void     dijun_hal_test_reset_clock(void);
uint64_t dijun_hal_test_get_bio_state_gen(void);
void     dijun_hal_test_corrupt_pin_handle_len(uint32_t bad_len);
void     dijun_gk_hat_broker_set_test_binder_api(const struct dijun_gk_broker_test_binder_api *api);
void     dijun_gk_hat_broker_set_test_proc_root(const char *proc_root);
void     dijun_gk_hat_broker_set_test_read_fn(ssize_t (*fn)(int fd, void *buf, size_t n));
int32_t  dijun_gk_hat_broker_test_mint(uint32_t caller_uid,
                                       int32_t caller_pid,
                                       bool enforce_caller_auth,
                                       uint32_t user_id,
                                       uint64_t ta_challenge,
                                       struct gk1_hw_auth_token *out_hat);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BIONIC_HAL_ADAPTER_H */
