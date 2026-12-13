/* SPDX-License-Identifier: Apache-2.0
 * bionic_hal_adapter.h — Bionic [vendor] HAL Prober + Gatekeeper & Goodix Ultrasonic
 * Fingerprint State Machine (Zero /dev/rpmb0 writes, Zero OLED illumination spot).
 */
#ifndef DIJUN_BIONIC_HAL_ADAPTER_H
#define DIJUN_BIONIC_HAL_ADAPTER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "dijun_sec_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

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
void dijun_hal_test_advance_clock_ms(uint64_t delta_ms);
void dijun_hal_test_reset_clock(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BIONIC_HAL_ADAPTER_H */
