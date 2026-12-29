/* SPDX-License-Identifier: Apache-2.0
 * dijun_dp_ws_v2.h - Wave L1 Plan 1A (R3 hardened) Type-C DP-1 hardware companion guard.
 *
 * Strictly retains ONLY the 3 hardware companion capabilities plus real runtime
 * consumption of the 4 runtime-mutable keys in /data/vendor/dijun/dp_pc_mode.conf
 * (managed by dijun_ctrl_agent WRITE_CONF; boot-time const.* keys stay strictly in
 * static dp-alt-1a-layer .para files):
 *   1. EDID 1.3/1.4 + CTA-861 (VIC 97/107/118 4K60 + HDR10 ST2084) parser &
 *      per-monitor config memory (bounded 11-col TSV with last_seen_ms LRU, max 16).
 *   2. 80% bypass charging linkage with dijun_smart_chg_daemon via
 *      /data/vendor/dijun_smart_chg.mode ("dp" on plug-in, restored on unplug).
 *   3. Single Type-C wireless debug escape hatch liveness alert (wlan0 + TCP
 *      listen 5555/8710/22/8022/18088) -- alert & state recording ONLY.
 *   4. Real runtime consumer of /data/vendor/dijun/dp_pc_mode.conf
 *      (enabled, expand_enabled, auto_pc_mode, external_default_mode) via real
 *      dlopen("libbegetutil.z.so") SetParameter with honest rc==0/fail accounting.
 *
 * Guarantees:
 *   - ZERO /dev/dri/card0 open/close; ZERO backlight/BRI=0 writes; ZERO sovereign.sock.
 *   - ZERO dead dp_pc_effective.para file; ZERO boot-only const.* pseudo-switches.
 *   - active_watchdog_poll_ms (750) + max_unplug_grace_ms (1500) = 2250 ms <= 2500 ms < 3000 ms.
 *   - Launched strictly on-demand (init disabled=1, once=1, param:dijun.dp.hpd_connected=1).
 */
#ifndef DIJUN_DP_WS_V2_H
#define DIJUN_DP_WS_V2_H

#include "w41r5_common.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP2_DEFAULT_EXT_WIDTH         3840U
#define DP2_DEFAULT_EXT_HEIGHT        2160U
#define DP2_DEFAULT_ESCAPE_TIMEOUT_MS 30000ULL
#define DP2_ACTIVE_WATCHDOG_POLL_MS   750
#define DP2_DEFAULT_UNPLUG_GRACE_MS   1000ULL
#define DP2_MAX_UNPLUG_GRACE_MS       1500ULL
#define DP2_MAX_MONITOR_PROFILES      16U

_Static_assert((uint64_t)DP2_ACTIVE_WATCHDOG_POLL_MS + DP2_MAX_UNPLUG_GRACE_MS <= 2500ULL,
               "active poll + max unplug grace must stay strictly <= 2500 ms");

typedef enum {
    DP2_ESC_STANDBY           = 0,
    DP2_ESC_WIRELESS_ALIVE    = 1,
    DP2_ESC_ALERT_NO_WIRELESS = 2,
    DP2_ESC_ALERT_TIMEOUT     = 3
} dp2_escape_state_t;

typedef enum {
    DP2_MON_MODE_MIRROR = 0,
    DP2_MON_MODE_EXTEND = 1,
    DP2_MON_MODE_PC     = 2
} dp2_monitor_mode_t;

typedef int (*dp2_param_apply_fn)(const char *key, const char *val, void *ctx);

typedef struct {
    bool               loaded;
    bool               enabled;
    bool               expand_enabled;
    bool               auto_pc_mode;
    dp2_monitor_mode_t external_default_mode;
    char               source_path[W41R5_PATH_MAX];
} dp2_pc_mode_policy_t;

typedef struct {
    bool     valid_header;
    bool     checksum_ok;
    bool     ext_checksum_ok;
    char     vendor_pnp[4];
    uint16_t product_code;
    uint32_t serial_num;
    char     monitor_name[32];
    uint32_t pref_width;
    uint32_t pref_height;
    uint32_t pref_vrefresh_hz;
    bool     supports_4k60;
    bool     supports_hdr10_pq;
    uint32_t raw_bytes;
} dp2_edid_info_t;

typedef struct {
    char               vendor_pnp[4];
    uint16_t           product_code;
    uint32_t           serial_num;
    char               monitor_name[32];
    uint32_t           pref_width;
    uint32_t           pref_height;
    uint32_t           pref_vrefresh_hz;
    bool               supports_4k60;
    bool               supports_hdr10_pq;
    dp2_monitor_mode_t preferred_mode;
    uint64_t           last_seen_ms;
} dp2_monitor_profile_t;

typedef struct {
    pthread_mutex_t       lock;
    char                  sysroot[W41R5_PATH_MAX];
    char                  dp_status_path[W41R5_PATH_MAX];
    char                  dp_edid_path[W41R5_PATH_MAX];
    char                  dp_modes_path[W41R5_PATH_MAX];
    char                  smart_chg_mode_path[W41R5_PATH_MAX];
    char                  wlan_oper_path[W41R5_PATH_MAX];
    char                  proc_tcp_path[W41R5_PATH_MAX];
    char                  proc_tcp6_path[W41R5_PATH_MAX];
    char                  escape_override_path[W41R5_PATH_MAX];
    char                  pc_mode_conf_path[W41R5_PATH_MAX];
    char                  pc_mode_default_path[W41R5_PATH_MAX];
    char                  monitor_db_path[W41R5_PATH_MAX];
    char                  state_json_path[W41R5_PATH_MAX];

    dp2_param_apply_fn    param_apply_fn;
    void                 *param_apply_ctx;
    dp2_pc_mode_policy_t  pc_policy;
    uint64_t              pc_param_sync_count;
    uint64_t              pc_param_sync_fail_count;

    bool                  dp_connected;
    bool                  bypass80_active;
    bool                  idle_resident;
    bool                  wireless_escape_alive;
    bool                  wireless_escape_alert;
    dp2_escape_state_t    escape_state;
    uint64_t              escape_timeout_ms;
    uint64_t              escape_lost_since_ms;
    uint64_t              escape_alert_count;
    bool                  last_alert_logged;

    char                  saved_smart_chg_mode[32];
    dp2_edid_info_t       edid;
    uint32_t              ext_width;
    uint32_t              ext_height;
    uint32_t              ext_refresh_hz;
    dp2_monitor_mode_t    active_monitor_mode;

    dp2_monitor_profile_t profiles[DP2_MAX_MONITOR_PROFILES];
    size_t                profile_count;

    uint64_t              hotplug_connect_count;
    uint64_t              hotplug_disconnect_count;
    uint32_t              card0_fd_violations;
    char                  last_persisted_json[2048];
} dp2_workstation_t;

int dp2_parse_edid_bytes(const uint8_t *raw, size_t len, dp2_edid_info_t *out_info);
uint32_t dp2_audit_self_card0_fds(void);
const char *dp2_monitor_mode_name(dp2_monitor_mode_t mode);

int dp2_workstation_init(dp2_workstation_t *ws, const char *sysroot,
                         uint64_t escape_timeout_ms);
void dp2_workstation_set_param_hook(dp2_workstation_t *ws,
                                    dp2_param_apply_fn fn, void *ctx);
#ifndef __OHOS__
void dp2_reset_rtld_param_cache_for_test(void);
#endif
int dp2_workstation_reload_pc_mode_conf(dp2_workstation_t *ws);
void dp2_workstation_set_idle_resident(dp2_workstation_t *ws, bool resident);
void dp2_workstation_destroy(dp2_workstation_t *ws);

bool dp2_check_wireless_escape_hatch(dp2_workstation_t *ws);
int dp2_workstation_poll_hotplug(dp2_workstation_t *ws, uint64_t now_ms);
int dp2_workstation_watchdog_tick(dp2_workstation_t *ws, uint64_t now_ms);
int dp2_workstation_set_connected(dp2_workstation_t *ws, bool connected,
                                  uint32_t ext_w, uint32_t ext_h, uint64_t now_ms);
int dp2_workstation_set_monitor_mode(dp2_workstation_t *ws, dp2_monitor_mode_t mode,
                                     uint64_t now_ms);

int dp2_workstation_handle_ipc_line(dp2_workstation_t *ws, const char *cmd_line,
                                    uint64_t now_ms, char *reply, size_t reply_cap,
                                    bool *out_request_exit);
int dp2_workstation_format_status(dp2_workstation_t *ws, char *out_json, size_t cap);
int dp2_workstation_format_monitors(dp2_workstation_t *ws, char *out_json, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_DP_WS_V2_H */
