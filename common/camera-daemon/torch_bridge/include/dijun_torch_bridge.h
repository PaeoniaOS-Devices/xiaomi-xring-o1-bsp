/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_TORCH_BRIDGE_H
#define DIJUN_TORCH_BRIDGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Kernel xrisp_flash_core.c:224-228 mirrors xrisp_flash_torch_curr to BOTH LED1 & LED2,
 * so single-channel current MUST stay strictly within [6u, 250u] (total 12..500 mA).
 * NEVER write 500u single-channel (causes 1000 mA overcurrent) or clamp <=42% to 45u! */
#define DIJUN_TORCH_MAX_MA              250u
#define DIJUN_TORCH_MAX_TOTAL_MA        500u
#define DIJUN_TORCH_MIN_SAFE_MA         6u
#define DIJUN_TORCH_DEFAULT_MA          59u
#define DIJUN_TORCH_GEAR_COUNT          5u
#define DIJUN_TORCH_MIN_TIMEOUT_MS      10u
#define DIJUN_TORCH_DEFAULT_TIMEOUT_MS  300000u
#define DIJUN_TORCH_BUILD_TAG           "b000029-t4-torch6-250"

/* Matches OHOS Camera::V1_0::FlashlightStatus */
#define DIJUN_TORCH_EVT_OFF             0
#define DIJUN_TORCH_EVT_ON              1
#define DIJUN_TORCH_EVT_UNAVAILABLE     2

struct dijun_torch_status {
    uint32_t initialized;
    uint32_t enabled;
    uint32_t powered;
    uint32_t current_ma;
    uint32_t clamped_ma;
    uint32_t camera_busy;
    uint32_t sysfs_ok;
    uint32_t watchdog_timeout_ms;
    uint64_t power_up_writes;
    uint64_t power_down_writes;
    uint64_t watchdog_shutoffs;
    uint64_t last_enable_mono_ms;
    char sysfs_dir[160];
    char build_tag[32];
    char last_reason[32];
};

typedef void (*dijun_torch_evt_cb)(int status_evt, const char *reason, void *user_ctx);

int dijun_torch_init(void);
void dijun_torch_shutdown(void);
int dijun_torch_set(int enable, uint32_t req_ma);
int dijun_torch_set_dual(uint32_t led1_ma, uint32_t led2_ma);
int dijun_torch_set_level(float level, uint32_t *out_ma);
int dijun_torch_set_camera_busy(int busy);
int dijun_torch_set_watchdog_ms(uint32_t timeout_ms);
int dijun_torch_set_callback(dijun_torch_evt_cb cb, void *user_ctx);
int dijun_torch_get_status(struct dijun_torch_status *out);
const char *dijun_torch_build_tag(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_TORCH_BRIDGE_H */
