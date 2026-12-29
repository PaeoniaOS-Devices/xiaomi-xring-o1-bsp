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

#define DIJUN_FP_BRIDGE_BUILD_TAG "r8r8-fp-20261217"
/* Stage S4-W1: Single kernel boot_id pseudofile path (proc_boot_id:file ALLOW; zero /proc PID scan). */
#define DIJUN_MPAY_PROC_BOOT_ID_PATH "/proc/sys/kernel/random/boot_id"

struct dijun_fp_mode_state {
    int32_t configured_blind_unlock; /* 1 = screen-off blind unlock, 0 = power-save screen-on only */
    int32_t low_bat_cutoff_pct;      /* default 0 (disabled; 1..80 opt-in) */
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
    int32_t     low_bat_cutoff_pct;      /* 0 = disabled (default DIJUN_FP_LOW_BAT_CUTOFF_PCT=0); 1..80 opt-in */
    int32_t     sensor_y_permil_override;/* 0 = default DIJUN_FP_SENSOR_CENTER_Y_PERMIL (782) */
    bool        allow_self_uid;
    bool        enable_long_press_wheel; /* Default false (ROADMAP v2.1 5.2 Suspended Pool 5) */
    const struct dijun_goodix_hal_test_ops *test_hal_ops;
    uint32_t    post_enroll_settle_ms;    /* 0 = default 220ms after finger lift before revokeChallenge */
    uint32_t    post_enroll_max_wait_ms;  /* 0 = default 800ms max wait if ptr_up lost after enroll */
    uint32_t    auth_workmode_watchdog_ms;/* 0 = default 600ms (1000ms first auth post-enroll) for code=1021 */
    /* Stage S4-W1: MiTEE payment preemption & PIN-unlock state paths (NULL -> canonical defaults) */
    const char *mpay_state_dir;
    const char *mpay_pin_state_dir;
    const char *mpay_host_ctl_sock;
    const char *mpay_proc_boot_id_path;  /* NULL -> DIJUN_MPAY_PROC_BOOT_ID_PATH (for deterministic unit tests) */
    bool        allow_soter_zero_op_fallback;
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

/* Stage S4-W1 [Blocker-1]: 4-scenario exact preemption split helper:
 * returns true iff this AUTHENTICATE (never 1:N IDENTIFY) belongs to an active container payment
 * lease (must NOT emit HOST_PREEMPT_NOTIFY and must NOT set host_fp_busy=1). */
bool dijun_fp_is_container_payment_session(bool host_unlocked,
                                           int32_t screen_state,
                                           bool anco_fg_active,
                                           bool lease_active);
bool dijun_fp_read_prox_occluded(const char *smart_aod_state_path);
bool dijun_fp_should_publish_speculative_early_preon(uint32_t enrolled_cnt,
                                                     bool active_op,
                                                     uint16_t op_kind,
                                                     bool locked_out,
                                                     int32_t screen_state,
                                                     bool blind_unlock_effective,
                                                     bool prox_occluded);

#ifdef DIJUN_HOST_TEST_BUILD
/* Test-only atomic clock offset (ms) for deterministic 30s lockout expiry & coldboot tests. */
void dijun_fp_bridge_test_set_clock_offset_ms(uint64_t offset_ms);
typedef void (*dijun_fp_state_io_hook_fn)(const char *phase, uint64_t gen, bool is_async, void *ctx);
void dijun_fp_bridge_test_set_state_io_hook(dijun_fp_state_io_hook_fn fn, void *ctx);
void dijun_fp_bridge_test_get_state_save_stats(struct dijun_fp_bridge *b,
                                               uint64_t *out_writes,
                                               uint64_t *out_skips_clean,
                                               uint64_t *out_async_writes);
bool dijun_fp_bridge_test_get_hal_ptr_down_sent(struct dijun_fp_bridge *b);
uint64_t dijun_fp_bridge_test_get_op_gen(struct dijun_fp_bridge *b);
void dijun_fp_bridge_test_inject_pending_q_cancel(struct dijun_fp_bridge *b,
                                                  uint64_t op_gen,
                                                  bool ptr_up,
                                                  bool trigger_cleanup);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FP_SIDECAR_BRIDGE_H */
