/* SPDX-License-Identifier: Apache-2.0
 * dijun_wifi_regdom.h - Standard Linux nl80211 Regulatory Domain & Cold-Boot
 * Readiness Helper for Xiaomi 15S Pro (dijun / XRING O1 / MediaTek MT6639 Wi-Fi 7).
 *
 * Root Causes Closed (DEF-12 + Track 4 + Track 4):
 *   1. Stock OHOS libwifi_hal_hw.z.so implements wifi_set_country_code() via
 *      Google/Broadcom vendor NL80211_CMD_VENDOR (OUI 0x001A11, subcmd 0x100E),
 *      which MediaTek MT6639 wlan_drv_gen4m rejects with -EOPNOTSUPP.
 *      We replace slot 15 (+0x78) with standard Linux NL80211_CMD_GET_REG
 *      (wiphy-scoped + global idempotent check) + NL80211_CMD_REQ_SET_REG while
 *      preserving 6GHz 320MHz (Sta6gBw 6 / 5764.8 Mbps) zero-downgrade capability.
 *   2. MediaTek MT6639 registers wiphy0 with REGULATORY_WIPHY_SELF_MANAGED;
 *      unscoped NL80211_CMD_GET_REG returns kernel global "00" even when wiphy0
 *      is already operating on "US" with 5GHz + 6GHz channels active, and non-root
 *      REQ_SET_REG can return -EPERM/-EACCES. We query wiphy-specific alpha2 first
 *      (NL80211_ATTR_WIPHY=0) and, on -EPERM/-EACCES, strictly verify via
 *      NL80211_CMD_GET_WIPHY that both 5GHz and 6GHz bands have enabled channels
 *      before returning DIJUN_WIFI_SUCCESS (Fail-Closed if bands are disabled).
 *   3. On cold boot, /dev/wmtWifi and /sys/class/net/wlan0 arrive at ~+6.3s,
 *      causing early StartChipHdi / wifi_initialize() to fail immediately.
 *      dijun_wifi_wait_hw_ready_ext() performs bounded exponential backoff
 *      (25ms -> 50ms -> 100ms -> 200ms -> 400ms -> 500ms, up to 8000ms) for
 *      /dev/wmtWifi and /sys/class/net/wlan0 before delegating to stock HAL.
 *
 * Strict invariants:
 *   - Pure C11, zero abort(), zero fchmod(), zero __thread (emutls=0).
 *   - Never weakens 6GHz 320MHz (Sta6gBw 6) or modifies txpowerctrl.cfg / wlan_drv_gen4m.ko.
 */
#ifndef DIJUN_WIFI_REGDOM_H
#define DIJUN_WIFI_REGDOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standard OpenHarmony / Android wifi_hal wifi_error codes */
#define DIJUN_WIFI_SUCCESS               0
#define DIJUN_WIFI_ERROR_UNKNOWN        (-1)
#define DIJUN_WIFI_ERROR_UNINITIALIZED  (-2)
#define DIJUN_WIFI_ERROR_NOT_SUPPORTED  (-3)
#define DIJUN_WIFI_ERROR_INVALID_ARGS   (-4)
#define DIJUN_WIFI_ERROR_INVALID_REQ_ID (-5)
#define DIJUN_WIFI_ERROR_TIMED_OUT      (-6)
#define DIJUN_WIFI_ERROR_TOO_MANY_REQS  (-7)
#define DIJUN_WIFI_ERROR_OUT_OF_MEMORY  (-8)
#define DIJUN_WIFI_ERROR_BUSY           (-9)
#define DIJUN_WIFI_ERROR_NOT_AVAILABLE  (-10)

/* Cold-boot / toggle readiness exponential backoff bounds */
#define DIJUN_WIFI_WAIT_DEFAULT_MAX_MS  8000U
#define DIJUN_WIFI_WAIT_HARD_MAX_MS     15000U
#define DIJUN_WIFI_WAIT_INITIAL_STEP_MS 25U
#define DIJUN_WIFI_WAIT_MAX_STEP_MS     500U

typedef enum {
    DIJUN_REG_ACTION_INVALID = 0,
    DIJUN_REG_ACTION_IDEMPOTENT_OK = 1,
    DIJUN_REG_ACTION_NL80211_SET_REG = 2,
    DIJUN_REG_ACTION_SELF_MANAGED_OK = 3,
    DIJUN_REG_ACTION_VENDOR_SET_REG = 4,
} dijun_regdom_action_t;

typedef struct {
    int (*get_reg_alpha2)(void *user_ctx, char out_alpha2[3]);
    int (*req_set_reg)(void *user_ctx, const char alpha2[3]);
    int (*verify_hw_bands_ready)(void *user_ctx, uint32_t *out_5g_ch, uint32_t *out_6g_ch);
    void *user_ctx;
    /* Optional MT6639 NL80211_CMD_VENDOR SET_COUNTRY_CODE primary path (OUI 0x001a11, subcmd 6, attr 8) */
    int (*vendor_set_country_code)(void *user_ctx, const char alpha2[3]);
} dijun_regdom_ops_t;

/* Build exact MT6639 WIFI_ATTRIBUTE_COUNTRY_CODE inner nlattr (nla_len=7, NUL-terminated + 1B pad). */
int dijun_wifi_build_mtk_vendor_reg_payload(const char alpha2[3], uint8_t out_vdata[8],
                                            uint16_t *out_nla_len);

typedef struct {
    dijun_regdom_action_t action;
    int      wifi_rc;
    int      nl_errno;
    uint32_t verified_5g_channels;
    uint32_t verified_6g_channels;
    char     requested[3];
    char     observed_before[3];
    int      vendor_errno;
    int      family_errno;
    uint32_t ifindex;
    char     ifname[16];
} dijun_regdom_result_t;

typedef struct {
    int (*check_node)(void *user_ctx, const char *path);
    int (*power_on_wmt)(void *user_ctx, const char *wmt_path);
    void (*sleep_ms)(void *user_ctx, uint32_t ms);
    const char *wmt_path;
    const char *wlan_sysfs_path;
    uint32_t max_wait_ms;
    void *user_ctx;
} dijun_wifi_hw_wait_ops_t;

typedef struct {
    bool     wmt_ready;
    bool     wlan_ready;
    bool     wmt_power_written;
    uint32_t waited_ms;
    uint32_t attempts;
    int      wifi_rc;
} dijun_wifi_hw_wait_result_t;

/* Strictly validate and normalize 2-letter ASCII country code (e.g. "us" -> "US").
 * Rejects NULL, len != 2, non-ASCII letters, or "00" world wildcard as set target. */
bool dijun_wifi_validate_alpha2(const char *code, char out[3]);

/* Pure state-machine decision helper (idempotent match vs NL80211_CMD_REQ_SET_REG). */
dijun_regdom_action_t dijun_wifi_regdom_decide(const char *target_alpha2,
                                               const char *current_alpha2);

/* Execute compliant country code alignment targeting preferred interface (ifname may be NULL). */
int dijun_wifi_set_country_code_for_iface(const char *ifname,
                                          const char *country_code,
                                          const dijun_regdom_ops_t *ops,
                                          dijun_regdom_result_t *out_res);

/* Execute compliant country code alignment using provided ops (or real Linux nl80211 if ops==NULL). */
int dijun_wifi_set_country_code_ext(const char *country_code,
                                    const dijun_regdom_ops_t *ops,
                                    dijun_regdom_result_t *out_res);

/* Wait with exponential backoff (up to 8s default) for /dev/wmtWifi and /sys/class/net/wlan0. */
int dijun_wifi_wait_hw_ready_ext(const dijun_wifi_hw_wait_ops_t *ops,
                                 dijun_wifi_hw_wait_result_t *out_res);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_WIFI_REGDOM_H */
