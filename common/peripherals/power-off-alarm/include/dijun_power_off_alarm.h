/* SPDX-License-Identifier: Apache-2.0
 * dijun_power_off_alarm.h - Pure OHOS musl zero-polling hardware RTC power-off alarm bridge.
 *
 * Aligns with:
 *   1. XRING O1 dw_apb_rtc + PMIC SPMI RTC (/dev/rtc0: RTC_RD_TIME, RTC_WKALM_SET,
 *      RTC_WKALM_RD, RTC_AIE_OFF), matching stock vendor.xring.hardware.alarm-impl.so.
 *   2. HarmonyOS kernel patch 0005-time-support-hmos-clock-poweroff-alarm-12.patch
 *      (optional CLOCK_POWEROFF_ALARM=12 timerfd dual-hook when requested).
 *   3. Zero resident daemon / zero background polling: one-shot CLI triggered only on
 *      alarm parameter update or shutdown hook.
 */
#ifndef DIJUN_POWER_OFF_ALARM_H
#define DIJUN_POWER_OFF_ALARM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_POA_OK                0
#define DIJUN_POA_ERR_ARG          (-22)  /* -EINVAL */
#define DIJUN_POA_ERR_PAST         (-62)  /* -ETIME: target in past or < min_lead_sec */
#define DIJUN_POA_ERR_RANGE        (-34)  /* -ERANGE: exceeds 32-bit PMIC RTC or horizon */
#define DIJUN_POA_ERR_IO           (-5)   /* -EIO */
#define DIJUN_POA_ERR_BUSY         (-16)  /* -EBUSY: /dev/rtc0 busy after retries */
#define DIJUN_POA_ERR_NODEV        (-19)  /* -ENODEV */
#define DIJUN_POA_ERR_VERIFY       (-71)  /* -EPROTO: hardware readback mismatch */
#define DIJUN_POA_ERR_UNSUP        (-95)  /* -EOPNOTSUPP: resident timerfd12 host required */

#define DIJUN_POA_DEFAULT_RTC_PATH      "/dev/rtc0"
#define DIJUN_POA_DEFAULT_STATE_REL     "/data/vendor/dijun/power_off_alarm.state"
#define DIJUN_POA_DEFAULT_MIN_LEAD_SEC  60LL
#define DIJUN_POA_SHUTDOWN_MIN_LEAD_SEC 10LL
#define DIJUN_POA_MAX_BOOT_LEAD_SEC     600LL
#define DIJUN_POA_DEFAULT_HORIZON_SEC   (366LL * 86400LL)
#define DIJUN_POA_HW_MAX_EPOCH          0xFFFFFFFFLL /* 32-bit PMIC TOP_REG_SW_ALARM_T_CFG2_0 */
#define DIJUN_POA_HMOS_CLOCK_ID         12           /* HMOS CLOCK_POWEROFF_ALARM */
#define DIJUN_POA_PATH_MAX              256U

typedef struct {
    int64_t epoch_sec;
    bool    enabled;
    bool    pending;
} dijun_poa_hw_alarm_t;

typedef struct {
    int  (*read_rtc_time)(void *user, int64_t *out_rtc_sec);
    int  (*read_wkalrm)(void *user, dijun_poa_hw_alarm_t *out_alarm);
    int  (*set_wkalrm)(void *user, int64_t wake_epoch_sec, bool enabled);
    int  (*aie_off)(void *user);
    /* Optional CLOCK_POWEROFF_ALARM(12) hook: ONLY valid when provided by a resident
     * process holding the timerfd open across sleep/shutdown (closing a short-lived
     * timerfd immediately cancels the kernel alarmtimer in timerfd_release). */
    int  (*timerfd12_arm)(void *user, int64_t wake_epoch_sec);
    void *user;
} dijun_poa_ops_t;

typedef struct {
    char            sysroot[DIJUN_POA_PATH_MAX];
    char            rtc_dev[DIJUN_POA_PATH_MAX];
    char            state_rel[DIJUN_POA_PATH_MAX];
    int64_t         min_lead_sec;
    int64_t         boot_lead_sec;
    int64_t         max_horizon_sec;
    bool            use_timerfd12;
    dijun_poa_ops_t ops;
} dijun_poa_config_t;

typedef struct {
    bool    armed;
    int64_t target_epoch_sec;
    int64_t wake_epoch_sec;
    int64_t boot_lead_sec;
    int64_t updated_rtc_sec;
} dijun_poa_state_t;

typedef struct {
    int64_t           rtc_now_sec;
    dijun_poa_hw_alarm_t hw_alarm;
    dijun_poa_state_t state;
    bool              hw_readable;
    bool              state_present;
} dijun_poa_status_t;

void dijun_poa_config_init_default(dijun_poa_config_t *cfg);
bool dijun_poa_parse_epoch_strict(const char *str, int64_t *out_epoch);

int  dijun_poa_validate_target(int64_t rtc_now_sec, int64_t target_epoch_sec,
                               int64_t boot_lead_sec, int64_t min_lead_sec,
                               int64_t max_horizon_sec, int64_t *out_wake_sec);

int  dijun_poa_read_rtc_time(const dijun_poa_config_t *cfg, int64_t *out_rtc_sec);
int  dijun_poa_set(const dijun_poa_config_t *cfg, int64_t target_epoch_sec,
                   dijun_poa_state_t *out_state);
int  dijun_poa_clear(const dijun_poa_config_t *cfg);
int  dijun_poa_get_status(const dijun_poa_config_t *cfg, dijun_poa_status_t *out_status);
int  dijun_poa_apply_param(const dijun_poa_config_t *cfg, const char *param_val,
                           dijun_poa_state_t *out_state);
int  dijun_poa_sync_shutdown(const dijun_poa_config_t *cfg, bool *out_armed,
                             int64_t *out_wake_sec);

int  dijun_poa_load_state(const dijun_poa_config_t *cfg, dijun_poa_state_t *out_state);
int  dijun_poa_save_state(const dijun_poa_config_t *cfg, const dijun_poa_state_t *state);

const char *dijun_poa_strerror(int rc);

#ifdef DIJUN_HOST_TEST
typedef struct {
    int  (*open_fn)(const char *path, int flags);
    int  (*ioctl_fn)(int fd, unsigned long req, void *arg);
    int  (*close_fn)(int fd);
    void (*sleep_ns_fn)(long ns);
} dijun_poa_test_fd_hooks_t;

void dijun_poa_set_test_fd_hooks(const dijun_poa_test_fd_hooks_t *hooks);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_POWER_OFF_ALARM_H */
