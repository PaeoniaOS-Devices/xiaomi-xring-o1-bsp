/* SPDX-License-Identifier: Apache-2.0
 * dijun_wifi_regdom.h - Standard Linux nl80211 Regulatory Domain Helper for
 * Xiaomi 15S Pro (dijun / XRING O1 / MediaTek MT6639 Wi-Fi 7).
 *
 * Root Cause (baseline DEF-12):
 *   Stock OHOS libwifi_hal_hw.z.so implements wifi_set_country_code() via
 *   Google/Broadcom vendor NL80211_CMD_VENDOR (OUI 0x001A11, subcmd 0x100E),
 *   which MediaTek MT6639 wlan_drv_gen4m rejects with -EOPNOTSUPP, causing
 *   ChipIface::SetCountryCode_("US") to return -1 and abort SoftAP bringup.
 *
 * Compliant Zero-Compromise Fix:
 *   1. Validate ISO-3166 alpha-2 country code strictly ([A-Za-z]{2}).
 *   2. Query active kernel cfg80211 regulatory domain via NL80211_CMD_GET_REG.
 *   3. If kernel regdom already matches target (e.g. "US" for 6GHz 320MHz),
 *      succeed idempotently (WIFI_SUCCESS=0) without disturbing Sta6gBw 6 /
 *      active STA or SoftAP interfaces.
 *   4. Otherwise issue standard NL80211_CMD_REQ_SET_REG (NL80211_ATTR_REG_ALPHA2).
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

typedef enum {
    DIJUN_REG_ACTION_INVALID = 0,
    DIJUN_REG_ACTION_IDEMPOTENT_OK = 1,
    DIJUN_REG_ACTION_NL80211_SET_REG = 2,
} dijun_regdom_action_t;

typedef struct {
    int (*get_reg_alpha2)(void *user_ctx, char out_alpha2[3]);
    int (*req_set_reg)(void *user_ctx, const char alpha2[3]);
    void *user_ctx;
} dijun_regdom_ops_t;

typedef struct {
    dijun_regdom_action_t action;
    int  wifi_rc;
    int  nl_errno;
    char requested[3];
    char observed_before[3];
} dijun_regdom_result_t;

/* Strictly validate and normalize 2-letter ASCII country code (e.g. "us" -> "US").
 * Rejects NULL, len != 2, non-ASCII letters, or "00" world wildcard as set target. */
bool dijun_wifi_validate_alpha2(const char *code, char out[3]);

/* Pure state-machine decision helper (idempotent match vs NL80211_CMD_REQ_SET_REG). */
dijun_regdom_action_t dijun_wifi_regdom_decide(const char *target_alpha2,
                                               const char *current_alpha2);

/* Execute compliant country code alignment using provided ops (or real Linux nl80211 if ops==NULL). */
int dijun_wifi_set_country_code_ext(const char *country_code,
                                    const dijun_regdom_ops_t *ops,
                                    dijun_regdom_result_t *out_res);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_WIFI_REGDOM_H */
