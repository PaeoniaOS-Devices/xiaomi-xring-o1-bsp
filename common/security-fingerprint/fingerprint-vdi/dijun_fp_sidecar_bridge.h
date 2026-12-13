/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_sidecar_bridge.h - Goodix Ultrasonic Fingerprint Sidecar Bridge
 *
 * Security & Hardware Invariants:
 *   - ZERO software/constant HMAC sample derivation or self-matching.
 *   - Fail-Closed when real hardware HAL/TA (mfp-daemon AIDL V4 or goodix_us HMI) is offline.
 *   - Legacy v1 fake-template fp_state.bin is automatically quarantined/upgraded to v2
 *     without touching /data/chipset/el1/userauth/userauth_db.bin or bio_state.bin.
 *   - W44 netlink & IRQ safety:
 *       1) Unicast netlink 29 uses nl_groups = 0u (fixes W43 nl_groups = 1u -EPERM).
 *       2) When Engine 1 (DIJUN_FP_HW_READY_MFP_AIDL) or mfp-daemon PID > 1 is online,
 *          bridge skips opening netlink 29 and /dev/xiaomi-fp so it never steals the
 *          unicast pid (fp_netlink.c:68) or frees IRQ on close (fp_driver.c:1054).
 */
#ifndef DIJUN_FP_SIDECAR_BRIDGE_H
#define DIJUN_FP_SIDECAR_BRIDGE_H

#include "dijun_fp_proto.h"
#include "goodix_us_hal_client.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_FP_BRIDGE_BUILD_TAG "r2-track3-fp-mfp-pid-hmi-guard-20261205"

struct dijun_fp_mode_state {
    int32_t configured_blind_unlock; /* 1 = screen-off blind unlock, 0 = power-save screen-on only */
    int32_t low_bat_cutoff_pct;      /* default 15% */
    int32_t haptic_ms;               /* default 12ms CS40L26A micro-click */
    int32_t battery_soc_pct;         /* -1 if battery node unavailable */
    bool    effective_blind_unlock;  /* true iff configured == 1 && (soc < 0 || soc >= cutoff) */
};

struct dijun_fp_bridge_cfg {
    const char *sock_dir;
    const char *sock_name;
    const char *state_dir;
    const char *xiaomi_fp_dev;
    const char *fingerdown_sysfs;
    const char *goodix_so_path;
    const char *gf_hal_so_path;
    const char *goodix_store_dir;
    const char *fp_mode_conf_path;
    const char *battery_cap_path;
    uint32_t    long_press_ms;
    int32_t     low_bat_cutoff_pct;      /* 0 = default DIJUN_FP_LOW_BAT_CUTOFF_PCT (15) */
    int32_t     sensor_y_permil_override;/* 0 = default DIJUN_FP_SENSOR_CENTER_Y_PERMIL (782) */
    bool        allow_self_uid;
    bool        enable_long_press_wheel; /* Default false (ROADMAP v2.1 5.2 Suspended Pool 5) */
    const struct dijun_goodix_hal_test_ops *test_hal_ops;
};

struct dijun_fp_bridge;

struct dijun_fp_bridge *dijun_fp_bridge_create(const struct dijun_fp_bridge_cfg *cfg);
int  dijun_fp_bridge_start(struct dijun_fp_bridge *b);
void dijun_fp_bridge_stop(struct dijun_fp_bridge *b);
void dijun_fp_bridge_destroy(struct dijun_fp_bridge *b);

void dijun_fp_bridge_get_hat_key(struct dijun_fp_bridge *b, uint8_t out32[32]);

/* Exported protocol/arbitration/mode helpers for deterministic ASan/TSan unit testing: */
void dijun_fp_init_unicast_nl_addr(uint32_t pid, uint32_t *out_family,
                                   uint32_t *out_pid, uint32_t *out_groups);
bool dijun_fp_should_open_direct_hw_nodes(uint32_t hal_ready_mask,
                                          int32_t mfp_pid,
                                          bool has_test_ops);
int  dijun_fp_bridge_get_nl_fd_for_test(const struct dijun_fp_bridge *b);
int  dijun_fp_eval_mode_conf(const char *conf_path,
                             const char *bat_cap_path,
                             int32_t default_cutoff_pct,
                             struct dijun_fp_mode_state *out_state);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FP_SIDECAR_BRIDGE_H */
