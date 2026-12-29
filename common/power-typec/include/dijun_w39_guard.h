/* SPDX-License-Identifier: Apache-2.0
 * dijun_w39_guard.h - Chapter 7 Guardrail #3 & #5 C11 Safety Suite:
 *   1. dijun_typec_escape_hatch:
 *      - Gate 1: Cold-boot first 15s (15,000 ms) hard-locks USB peripheral (ttyACM0 online)
 *                & latches maintenance shell hold if interrupted;
 *      - Gate 2: Mandatory wlan0 + encrypted LAN listener + fresh authenticated heartbeat
 *                verification before permitting DRP / Host OTG / 90W PD / DP Alt-Mode switch.
 *   2. dijun_pd_jeita_guard:
 *      - Gate 3: Watchdog auto-fallback fuse (>20s wireless escape loss OR >=43.0C / 45.0C
 *                overtemp OR JEITA cold/hot/OVP out-of-bounds OR nu1652 FOD foreign object
 *                OR 80% DP bypass stop-charge interlock) -> immediately cuts sc8585 high-current
 *                vote back to 5V/500mA and switches DWC3 role back to peripheral!
 *
 * Strict invariants:
 *   - Zero open/close on /dev/dri/card0 (only read-only /sys/class/drm/card0-DP-1/status);
 *   - Voter names strictly "dijun_escape" / "dijun_pd_guard" (NEVER "shell" or "mtbf");
 *   - Zero abort(), zero fchmod(), zero __thread/_Thread_local (emutls=0), pure C11.
 */
#ifndef DIJUN_W39_GUARD_H
#define DIJUN_W39_GUARD_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W39_PATH_MAX                     512
#define W39_GOLDEN_WINDOW_MS             15000ULL
#define W39_DEFAULT_HB_MAX_AGE_MS        5000ULL
#define W39_DEFAULT_WATCHDOG_TIMEOUT_MS  20000ULL

#define W39_SAFE_FALLBACK_MA             500
#define W39_SAFE_FALLBACK_UA             500000
#define W39_MAX_FASTCHG_MA               16200
#define W39_MAX_FASTCHG_UA               16200000
#define W39_WIRED_CURR_UNLIMITED_UA      22000000 /* Aligned with stock vendor thermald-devices.conf (never write 0) */
#define W39_CTRL_LIMIT_FLOOR_500MA       15
#define W39_CTRL_LIMIT_UNTHROTTLED       0

/* Extreme disaster-level userspace fail-safe bounds aligned with Xiaomi OS4.0.5.0 kernel MCA */
#define W39_TEMP_JEITA_COLD_DC           (-100) /* -10.0 C (leave -9..10 C buck charge to stock kernel) */
#define W39_TEMP_JEITA_COLD_RESUME_DC    (-70)  /*  -7.0 C */
#define W39_TEMP_THROTTLE_500MA_DC       450    /*  45.0 C (wired skin 500mA tier & revchg overtemp cap) */
#define W39_TEMP_THROTTLE_RESUME_DC      440    /*  44.0 C */
#define W39_TEMP_SPIKE_45C_DC            450    /*  45.0 C */
#define W39_TEMP_REVCHG_HOT_DC           450    /*  45.0 C reverse charge skin/cell ceiling */
#define W39_TEMP_JEITA_HOT_CUTOFF_DC     550    /*  55.0 C (cell btemp_dc only) */
#define W39_TEMP_JEITA_HOT_RESUME_DC     520    /*  52.0 C */
#define W39_TEMP_CONN_ANTIBURN_DC        650    /*  65.0 C USB connector anti-burn */
#define W39_TEMP_CONN_RESUME_DC          550    /*  55.0 C */
#define W39_TEMP_CHARGER_THERM_HOT_DC    600    /*  60.0 C extreme CP hotspot fallback */
#define W39_TEMP_CHARGER_THERM_RESUME_DC 550    /*  55.0 C */
#define W39_TEMP_BACKOFF_GUARD_DC        420    /*  42.0 C: snap back to fast polling above this */
#define W39_TEMP_COLD_BACKOFF_GUARD_DC   50     /*   5.0 C: snap back to fast polling near cold JEITA */
#define W39_POLL_STANDBY_UNPLUGGED_MS    30000  /*  30s screen-off unplugged cool steady backoff */
#define W39_POLL_STANDBY_STEADY_MS       15000  /*  15s screen-off full/bypassed cool steady backoff */

#define W39_VBAT_OVP_ALARM_MV            4650   /* sc8585 bat-ovp-alarm-threshold (headroom above 4580mV FFC) */
#define W39_VBAT_OVP_RESUME_MV           4550

#define W39_DAILY_DEFAULT_CAP_PCT        100    /* Daily interactive mode: stock 100% full charge */
#define W39_UNATTENDED_CAP_PCT           80     /* Unattended / DP desktop mode: 80% bypass */
#define W39_DEFAULT_CAP_PCT              W39_DAILY_DEFAULT_CAP_PCT
#define W39_BYPASS_STOP_SOC              80
#define W39_BYPASS_RESUME_SOC            75
#define W39_THERMAL_BYPASS_ENTER_SOC     25    /* R4P10-W5 plugged gaming bypass enter SoC */
#define W39_THERMAL_BYPASS_EXIT_SOC      20    /* R4P10-W5 plugged gaming bypass exit SoC */
#define W39_THERMAL_BYPASS_STALE_MS      15000ULL /* 15s stale fail-safe for thermal_scene/game_bridge */
#define W39_THERMAL_BYPASS_QUIET_ON_DC   375   /* 37.5 C quiet_therm enter */
#define W39_THERMAL_BYPASS_QUIET_OFF_DC  355   /* 35.5 C quiet_therm release */
#define W39_THERMAL_BYPASS_BATT_ON_DC    385   /* 38.5 C battery enter */
#define W39_THERMAL_BYPASS_BATT_OFF_DC   365   /* 36.5 C battery release */
#define W39_TEMP_JEITA_BYPASS_BATT_DC    480   /* 48.0 C JEITA hard battery ceiling */
#define W39_REVCHG_MIN_SOC               25
#define W39_USB_NOT_CHARGING_MIN_SOC     15    /* <=15% low-SOC failsafe clears stopsink */
#define W39_SMART_FV_MAX_MV              200   /* Bounded anti-aging vterm decrement [0..200mV] */
#define W39_REVCHG_IDLE_TIMEOUT_MS       30000ULL
#define W39_CONN_UEVENT_TTL_MS           60000ULL
#define W39_LPD_UEVENT_TTL_MS            60000ULL
#define W39_REVCHG_UEVENT_TTL_MS         60000ULL
#define W39_REVCHG_FOD_COOLDOWN_MS       5000ULL

/* Generic 3rd-party PPS (65W/100W/140W) DIV_4 safe unlock redlines */
#define W39_PPS_DIV4_MAX_SKIN_DC         430   /* 43.0 C ceiling */
#define W39_PPS_DIV4_STRICT_SKIN_DC      400   /* 40.0 C ceiling when charge_temp_limit=1 */
#define W39_PPS_DIV4_MIN_BATT_DC         150   /* 15.0 C min cell temp (DTS 15-48C fastchg band) */
#define W39_PPS_DIV4_MAX_BATT_DC         450   /* 45.0 C safety margin below 48C */
#define W39_PPS_DIV4_MAX_VBAT_MV         4520  /* Headroom below 4580mV FFC / 4650mV OVP */
#define W39_PPS_DIV4_MAX_FCC_MA          15600 /* o2s_phone_overlay.dts:17436 DIV_4 max */
#define W39_PPS_DIV4_OCP_MARGIN_MA       800   /* -800mA OCP guard for 3.0A..4.1A adapters */
#define W39_XIAOMI_PD_SVID               0x2717U

/* OHOS Settings.hap WirelessReverseChargeSwitchController wireless_tx_status codes */
#define W39_WLS_TX_STATUS_OFF            0
#define W39_WLS_TX_STATUS_STANDBY        1
#define W39_WLS_TX_STATUS_TRANSFERRING   2
#define W39_WLS_TX_STATUS_TIMEOUT_CLOSED 19

/* Kernel mca_wireless_revchg.h reverse_chg_state enum */
#define W39_MCA_REV_STATE_OPEN           0
#define W39_MCA_REV_STATE_TIMEOUT        1
#define W39_MCA_REV_STATE_ENDTRANS       2
#define W39_MCA_REV_STATE_FORWARD        3
#define W39_MCA_REV_STATE_TRANSFER       4
#define W39_MCA_REV_STATE_WAITPING       5

/* Charge Rate Tiers (mA battery-side equiv) & Auto-Bypass Scene Bitmask */
#define W39_TIER_30W_MA                  6000
#define W39_TIER_45W_MA                  9000
#define W39_TIER_67W_MA                  13400
#define W39_TIER_90W_MA                  16200

#define W39_BYPASS_SCENE_CAP_REACHED     (1U << 0)
#define W39_BYPASS_SCENE_DP_CONNECTED    (1U << 1)
#define W39_BYPASS_SCENE_USB_DATA_NCM    (1U << 2)
#define W39_BYPASS_SCENE_GAMING_LOAD     (1U << 3)
#define W39_BYPASS_SCENE_DEFAULT_ALL     (W39_BYPASS_SCENE_CAP_REACHED | W39_BYPASS_SCENE_DP_CONNECTED | W39_BYPASS_SCENE_USB_DATA_NCM | W39_BYPASS_SCENE_GAMING_LOAD)

/* mca_smart_charge.h SMART_CHG_HEADER bit layout:
 *   bit 0     : enable (1 = active, 0 = disable)
 *   bit 4     : endurance_pro (0x0010)
 *   bits 23:16: soc_limit (0x50 = 80%) */
#define W39_SMART_CHG_MAKE_ENDURANCE_ON(soc)  ((((uint32_t)(soc) & 0xFFU) << 16) | 0x0011U)
#define W39_SMART_CHG_MAKE_ENDURANCE_OFF(soc) ((((uint32_t)(soc) & 0xFFU) << 16) | 0x0010U)
#define W39_SMART_CHG_BYPASS80_ON        0x00500011U
#define W39_SMART_CHG_BYPASS80_OFF       0x00500010U
#define W39_SMART_CHG_REFRESH_MS         60000ULL

#define W39_VOTER_GUARD                  "dijun_pd_guard"
#define W39_VOTER_ESCAPE                 "dijun_escape"
#define W39_UDC_NAME                     "e1ac0000.dwc3"
#define W39_XR_USB_FORCE_ROLE_PRIMARY    "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role"
#define W39_XR_USB_FORCE_ROLE_FALLBACK   "/sys/devices/platform/soc/e1890000.xr_usb/force_role"
#define W39_GADGET_BASE_REL              "/config/usb_gadget/dijun"

/* Single-writer AF_UNIX SOCK_STREAM control plane (/dev/unix/socket/dijun/pd_jeita.v1)
 * UIDs verified against .130 system_b.img:/system/etc/passwd & vendor_b.img init cfg files */
#define W39_PD_JEITA_SOCK_REL            "/dev/unix/socket/dijun/pd_jeita.v1"
#define W39_UID_ROOT                     0U
#define W39_UID_SYSTEM                   1000U
#define W39_UID_POWER_HOST               3025U
#define W39_UID_BATTERY_EXTRA_HOST       5001U
/* Real .130 bms_host_40 process UID block [6253..6265] (bms_event..usb_port) */
#define W39_UID_BMS_EVENT                6253U
#define W39_UID_BMS_AUTH                 6254U
#define W39_UID_BMS_ALARM                6255U
#define W39_UID_BMS_BEHAVIOR             6256U
#define W39_UID_BMS_FW                   6257U
#define W39_UID_BMS_HEATING              6258U
#define W39_UID_BMS_LOGCAT               6259U
#define W39_UID_BMS_PROTOCOL             6260U
#define W39_UID_BMS_SOC                  6261U
#define W39_UID_BMS_THERMAL              6262U
#define W39_UID_BSOH                     6263U
#define W39_UID_POWERCT                  6264U
#define W39_UID_USB_PORT                 6265U
#define W39_PD_JEITA_IPC_MAX_LINE        256U
#define W39_PD_JEITA_IPC_IO_TIMEOUT_MS   200

enum {
    W39_OK                     = 0,
    W39_ERR_ARG                = -22,
    W39_ERR_IO                 = -5,
    W39_ERR_NOENT              = -2,
    W39_ERR_NAMETOOLONG        = -36,
    W39_ERR_UDC_CONFIGURED     = 3,
    W39_ERR_KILLSWITCH_ACTIVE  = 10,
};

typedef enum {
    W39_PORT_PERIPHERAL = 0, /* xr_usb force_role = 2 ("device"), ttyACM0 + hdc locked */
    W39_PORT_DRP        = 1, /* xr_usb force_role = 0 ("none"), dual-role PD negotiation */
    W39_PORT_HOST_OTG   = 2, /* xr_usb force_role = 1 ("host"), USB 3.2 Gen2 10Gbps OTG */
    W39_PORT_PD_FASTCHG = 3, /* xr_usb force_role = 0 ("none"), 90W MIPPS/PPS CP unlocked */
    W39_PORT_DP_ALTMODE = 4, /* xr_usb force_role = 0 ("none"), Type-C DP-1 4K60 active */
} w39_port_mode_t;

typedef enum {
    W39_DECISION_ALLOW_PERIPHERAL          = 0,
    W39_DECISION_ALLOW_SWITCH              = 1,
    W39_DECISION_DENY_KILLSWITCH           = 2,
    W39_DECISION_DENY_GATE1_15S_WINDOW     = 3,
    W39_DECISION_DENY_RESCUE_HOLD          = 4,
    W39_DECISION_DENY_GATE2_WIRELESS_DOWN  = 5,
    W39_DECISION_DENY_GATE2_NO_ENC_PORT    = 6,
    W39_DECISION_DENY_GATE2_HB_STALE_BAD   = 7,
    W39_DECISION_DENY_THERMAL_JEITA        = 8,
} w39_gate_decision_t;

typedef enum {
    W39_FUSE_NONE                         = 0,
    W39_FUSE_ESCAPE_TIMEOUT_20S           = (1U << 0),
    W39_FUSE_TEMP_43C_THROTTLE_500MA      = (1U << 1),
    W39_FUSE_JEITA_CRITICAL_CUTOFF        = (1U << 2),
    W39_FUSE_WIRELESS_FOD_EMERG_STOP      = (1U << 3),
    W39_FUSE_BYPASS80_STOP_CHARGE         = (1U << 4),
    W39_FUSE_REVCHG_INTERLOCK_BLOCKED     = (1U << 5),
    W39_FUSE_RESCUE_WINDOW_PERIPHERAL     = (1U << 6),
    W39_FUSE_AUTO_BYPASS_SCENE            = (1U << 7),
    W39_FUSE_USB_NOT_CHARGING             = (1U << 8),
    W39_FUSE_TYPEC_LPD_MOISTURE           = (1U << 9),
    W39_FUSE_CONN_ANTIBURN_ALARM          = (1U << 10),
    W39_FUSE_CHARGE_TEMP_LIMIT            = (1U << 11),
    W39_FUSE_PPS_DIV4_UNLOCKED            = (1U << 12),
} w39_fuse_bits_t;

typedef enum {
    W39_CHG_POLICY_AUTO      = 0,
    W39_CHG_POLICY_NORMAL    = 1,
    W39_CHG_POLICY_FAST90W   = 2,
    W39_CHG_POLICY_DP_DESK   = 3,
    W39_CHG_POLICY_BYPASS80  = 4,
    W39_CHG_POLICY_DRP_DAILY = 5,
} w39_chg_policy_t;

typedef enum {
    W39_DRP_WLOSS_SAFE_500MA      = 0, /* Graceful degradation: keep DRP force_role=0, clamp 5V/500mA */
    W39_DRP_WLOSS_LOCK_PERIPHERAL = 1, /* Strict fallback: lock xr_usb force_role=2 + 5V/500mA */
} w39_drp_wloss_action_t;

typedef enum {
    W39_OTG_DRP_AUTO   = 0, /* Screen-on Try.SNK DRP enabled, screen-off idle -> 0 (deep sleep zero drain) */
    W39_OTG_DRP_ALWAYS = 1, /* Keep cc_toggle=1 whenever no charger/PC is attached */
    W39_OTG_DRP_OFF    = 2, /* Never auto-enable cc_toggle (stock CID-only behavior) */
} w39_otg_drp_mode_t;

typedef enum {
    W39_TRI_UNKNOWN = 0,
    W39_TRI_NORMAL  = 1,
    W39_TRI_FAULT   = 2,
} w39_tri_state_t;

typedef enum {
    W39_ONLINE_UNKNOWN = -1,
    W39_ONLINE_OFFLINE = 0,
    W39_ONLINE_ONLINE  = 1,
} w39_online_state_t;

typedef enum {
    W39_PPS_TXN_IDLE      = 0,
    W39_PPS_TXN_CAP_ARMED = 1,
    W39_PPS_TXN_PROMOTED  = 2,
    W39_PPS_TXN_DEMOTING  = 3,
} w39_pps_txn_state_t;

typedef struct {
    bool wlan_up;
    bool wlan_has_ip;
    bool encrypted_port_listening;
    bool hb_present;
    bool hb_mac_valid;
    bool hb_fresh;
    bool escape_online;
    uint16_t matched_port;
    uint64_t hb_mono_ms;
    uint64_t hb_age_ms;
    char cipher[32];
    char lan_ip[64];
} w39_escape_liveness_t;

typedef struct {
    w39_gate_decision_t decision;
    w39_port_mode_t effective_mode;
    int xr_force_role_written; /* 0=none, 1=host, 2=device */
    bool udc_bound;
    bool tty_acm_present;
    bool rescue_hold_latched;
    uint64_t boot_uptime_ms;
    w39_escape_liveness_t liveness;
    int batt_temp_dc;
    int vbat_mv;
} w39_escape_result_t;

typedef struct {
    char sysroot[W39_PATH_MAX];
    char watchdog_path[W39_PATH_MAX];
    w39_chg_policy_t policy;
    int requested_max_ma;
    int revchg_request; /* -1 = file/auto, 0 = off, 1 = request 10W TX */
    uint64_t hb_max_age_ms;
    uint64_t escape_watchdog_timeout_ms;
    bool magic_close_on_shutdown;
    bool enable_escape_watchdog; /* false by default in drp-daily; opt-in via --enable-escape-watchdog */
    w39_drp_wloss_action_t drp_wireless_loss_action;
    /* Post-PPS unlock (smart_fv=0), custom cap 50..100, UI 100% normalize, auto-bypass scenes */
    int custom_cap_pct;        /* 0 -> default 100%, or 50..100 */
    int ui_normalize_cap;      /* -1/0 = auto(1 when custom_cap<100), 1 = force on, 2 = force off */
    int auto_bypass_master;    /* 0 = default ON, 1 = ON, -1 = OFF */
    uint32_t auto_bypass_scenes; /* 0 -> W39_BYPASS_SCENE_DEFAULT_ALL */
    int unlock_smart_fv_zero;  /* 0 = default ON (write smart_fv=0), -1 = leave untouched */
    int power_tier_w;          /* 0 = requested_max_ma, or 30 / 45 / 67 / 90 */
    int pps_full_unlock;       /* 0 = conf/off, 1 = enable safe 3rd-party PPS DIV_4, -1 = force off */
    int charge_temp_limit;     /* 0 = conf/off, 1 = strict skin thermal limit, -1 = force off */
    bool enable_legacy_pps_path_a; /* Default false (R4P10 P0-03): Path A kmod retired */
} w39_guard_config_t;

typedef struct {
    uint32_t active_fuses;
    w39_port_mode_t port_mode;
    int xr_force_role; /* 0=none, 1=host, 2=device */
    int eff_iin_ma;
    int eff_ichg_ma;
    int eff_wired_chg_ua;
    int eff_wired_ctrl_lvl;
    int eff_wls_ctrl_lvl;
    int eff_charge_enable;
    int eff_input_suspend;
    int eff_revchg_mode;
    int eff_wls_rx_sleep;
    uint32_t eff_smart_chg_hex;
    int eff_cap_pct;
    int eff_smart_fv_mv;
    int eff_power_tier_w;
    bool eff_ui_normalize;
    bool eff_bypass_armed;
    bool eff_auto_bypass_active;
    uint32_t active_bypass_scenes;

    int capacity_pct;
    int batt_temp_dc;
    int board_temp_dc;
    int conn_temp_dc;
    int eff_temp_dc;
    int vbat_mv;
    int usb_online;
    int wls_online;
    int dp_connected;
    int fod_detected;

    bool wireless_escape_online;
    uint64_t escape_lost_ms;
    uint64_t fallback_trip_count;
    uint64_t fod_trip_count;
    uint64_t jeita_trip_count;
    uint64_t overtemp_43c_trip_count;
    uint64_t watchdog_pet_count;
    uint32_t card0_fd_violations;
    int adapter_max_w;
    int adapter_vmax_mv;
    int adapter_imax_ma;
    int quick_charge_type;
    int pd_verified;
    int fg_authentic;
    char real_type[32];
    int skin_temp_dc;
    int charger_therm_dc;
    int screen_on;
    int unattended_mode;
    /* R3P3-B Type-C OTG / USB Audio / Analog Accessory DRP (cc_toggle) telemetry */
    int cc_toggle_mode;
    int cc_toggle_cur;
    int cc_toggle_host_active;
    int cc_toggle_audio_acc;
    int cc_toggle_usb_audio;
    uint64_t cc_toggle_writes;
    /* R4P10-W1 control plane, PPS unlock & Type-C LPD/antiburn telemetry */
    int wireless_tx_status;    /* 0=off, 1=standby, 2=transferring, 19=timeout_closed */
    bool reverse10w_available; /* Wave P1 B-1: true iff hw node present & no active interlock */
    char reverse10w_reason[32];/* Wave P1 B-1: "none" or deterministic block/unavailable reason */
    bool usb_not_charging_active;
    bool charge_temp_limit_active;
    bool bypass_ctrl_active;
    bool pps_div4_unlock_active;
    int pps_ocp_cap_ua;
    bool typec_lpd_active;
    int typec_lpd_status;
    bool typec_antiburn_active;
    int typec_ntc_alarm;
    int typec_reset_vsafe0v;
    int typec_sbu1;
    int typec_sbu2;
    int typec_cc1;
    int typec_cc2;
    uint64_t typec_alert_seq;
    int soc_ctrl_strategy;
    int soc_ctrl_min_soc;
    int soc_ctrl_max_soc;
    int soc_ctrl_enable;
    /* R4P10-W5 P1 thermal_scene.state v2 & game_bridge.state bypass decoupling telemetry */
    bool thermal_game_bypass_active;
    bool thermal_scene_valid;
    bool game_bridge_valid;
    int thermal_bypass_soc_min;
    /* R4P10 Stage 2 hardening telemetry */
    w39_pps_txn_state_t pps_txn_state;
    bool pps_path_a_disabled;
    bool normal_bypass_active;
    w39_tri_state_t lpd_tri_state;
    w39_tri_state_t antiburn_tri_state;
    w39_tri_state_t jeita_tri_state;
    w39_tri_state_t ovp_tri_state;
    bool revchg_disable_write_failed;
    /* R4P10-r2 P0-04/05 strict tri-state online & PPS demotion failure telemetry */
    w39_online_state_t usb_online_tri_state;
    w39_online_state_t wls_online_tri_state;
    bool pps_demote_failed;
    /* R4P10-r4 P0-04 shutdown hardware clamp write/readback failure telemetry */
    bool shutdown_clamp_write_failed;
} w39_guard_snapshot_t;

typedef struct {
    pthread_mutex_t lock;
    w39_guard_config_t cfg;
    bool initialized;
    bool thermal_43c_latched;
    bool jeita_cutoff_latched;
    bool jeita_cold_latched;
    bool jeita_hot_latched;
    bool conn_antiburn_latched;
    bool vbat_ovp_latched;
    bool charger_therm_hot_latched;
    bool fod_fault_latched;
    bool bypass80_paused;
    bool escape_loss_tracking;
    bool escape_wdt_tripped;
    uint64_t escape_lost_since_ms;
    int wired_skin_tier;
    int wired_screen_tier;
    int wls_off_tier;
    int wls_on_tier;
    bool iin_written_once;
    int last_iin_vote_ma;
    bool ichg_written_once;
    int last_ichg_vote_ma;
    bool chg_en_written_once;
    int last_chg_en;
    bool inp_susp_written_once;
    int last_inp_susp;
    bool wired_ua_written_once;
    int last_wired_ua;
    bool wired_lvl_written_once;
    int last_wired_lvl;
    bool wls_lvl_written_once;
    int last_wls_lvl;
    bool revchg_written_once;
    int last_revchg;
    bool wls_rx_sleep_written_once;
    int last_wls_rx_sleep;
    bool smart_chg_written_once;
    uint32_t last_smart_chg_hex;
    uint64_t last_smart_chg_write_ms;
    bool smart_fv_written_once;
    int last_smart_fv_val;
    uint64_t smart_fv_write_count;
    int cached_adapter_max_w;
    int cached_adapter_src;
    int cached_adapter_vmax_mv;
    int cached_adapter_imax_ma;
    /* Single-writer pd_jeita.v1 IPC state (guarded by lock) */
    bool has_ipc_revchg_req;
    int ipc_revchg_req;
    bool ipc_allow_extra_uid;
    uint32_t ipc_extra_uid;
    uint64_t ipc_req_count;
    uint64_t ipc_denied_count;
    uint64_t ipc_revchg_busy_count;
    uint64_t policy_write_seq;
    bool cc_toggle_write_tracked;
    int last_cc_toggle_written;
    uint64_t last_cc_toggle_write_ms;
    char last_cccv_ratio[128];
    /* R4P10-W1 volatile usb_not_charging (RAM-only, NEVER persisted to disk conf) */
    int prev_usb_online;
    bool usb_not_charging_stopsink;
    uint64_t usb_not_charging_unplug_clear_count;
    uint64_t usb_not_charging_low_soc_clear_count;
    /* R4P10-W1 wireless reverse TX state machine */
    uint64_t revchg_enabled_since_ms;
    bool revchg_transfer_seen;
    bool revchg_timeout_latched;
    /* R4P10-W1 single-writer IPC controls (pd_jeita.v1) */
    bool has_ipc_charge_temp_limit;
    int ipc_charge_temp_limit;
    bool has_ipc_bypass_ctrl;
    int ipc_bypass_ctrl;
    bool has_ipc_soc_ctrl;
    int ipc_soc_ctrl_strategy;
    int ipc_soc_ctrl_min_soc;
    int ipc_soc_ctrl_max_soc;
    int ipc_soc_ctrl_enable;
    bool has_ipc_smart_fv;
    int ipc_smart_fv_mv;
    bool has_ipc_chrg_disable;
    bool ipc_chrg_disable;
    int ipc_iin_limit_ma;
    int ipc_ichg_limit_ma;
    bool has_ipc_turbo_charge;
    int ipc_turbo_charge_en;
    bool has_ipc_pps_unlock;
    int ipc_pps_unlock_req;
    bool pps_kmod_written_once;
    int last_pps_kmod_en;
    bool pps_userspace_promoted;
    /* R4P10-W1 Type-C LPD & connector anti-burn event-driven state */
    bool lpd_active_latched;
    bool uev_ntc_alarm_hint;
    bool uev_reset_vsafe0v_hint;
    int uev_conn_temp_dc_hint;
    bool uev_has_conn_temp_hint;
    bool uev_lpd_hint;
    uint64_t typec_alert_seq;
    bool last_typec_alert_active;
    int last_typec_alert_reason_code;
    bool last_typec_alert_cutoff_confirmed;
    bool typec_alert_written_once;
    bool thermal_game_bypass_latched;
    /* R4P10 Stage 2 boot_id, PPS transactional FSM, tri-state TTL & retry tracking */
    char current_boot_id[37];
    w39_pps_txn_state_t pps_txn_state;
    unsigned int pps_promoted_svid;
    int pps_promoted_cap_ua;
    bool adapter_vmax_measured;
    bool adapter_imax_measured;
    int raw_adapter_vmax_mv;
    int raw_adapter_imax_ma;
    uint64_t uev_conn_temp_ts_ms;
    uint64_t uev_ntc_ts_ms;
    bool uev_ntc_seen;
    uint64_t uev_vsafe_ts_ms;
    bool uev_vsafe_seen;
    uint64_t uev_lpd_ts_ms;
    bool uev_lpd_seen;
    /* Wave H1-B: event-driven wireless reverse TX & FOD uevent state */
    bool uev_rev_fod_hint;
    bool uev_rev_fod_seen;
    uint64_t uev_rev_fod_ts_ms;
    int uev_rev_state_hint;
    bool uev_rev_state_seen;
    uint64_t uev_rev_state_ts_ms;
    int uev_rev_mode_hint;
    bool uev_rev_mode_seen;
    uint64_t uev_rev_mode_ts_ms;
    bool lpd_charging_written_once;
    int last_lpd_charging;
    bool rev_fod_latched;
    uint64_t rev_fod_ts_ms;
    bool rev_fod_clear_pending;
    bool rev_fod_allow_rearm;
    bool rev_rearm_pending;
    bool revchg_enable_write_failed;
    bool typec_alert_retry_pending;
    bool revchg_disable_retry_pending;
    bool revchg_timeout_blocks_non_ipc;
    bool pps_demote_failed;
    uint64_t pps_demote_fail_count;
    bool shutdown_clamp_write_failed;
    w39_guard_snapshot_t snap;
} w39_guard_ctx_t;

/* Common safe I/O & audit utilities */
bool w39_rel_exists(const char *sysroot, const char *rel);
const char *w39_resolve_xr_force_role_relpath(const char *sysroot);
int w39_read_xr_force_role(const char *sysroot, int *out_role);
int w39_write_xr_force_role(const char *sysroot, int role);
void w39_gadget_probe_links(const char *sysroot, bool *out_has_acm, bool *out_has_ffs);
void w39_gadget_ensure_acm_link(const char *sysroot);
bool w39_is_killswitch_present(const char *sysroot);
bool w39_is_rescue_hold_present(const char *sysroot);
uint64_t w39_now_mono_ms(void);
int w39_read_boot_uptime_ms(const char *sysroot, int64_t override_ms, uint64_t *out_ms);
int w39_join_root(char *out, size_t out_sz, const char *sysroot, const char *rel);
int w39_read_text(const char *path, char *buf, size_t buf_sz, size_t *out_len);
int w39_write_text_direct(const char *path, const char *data, size_t len);
int w39_write_text_atomic(const char *path, const char *data, size_t len);
int w39_read_int_rel(const char *sysroot, const char *rel, int *out_val);
int w39_write_rel_fmt(const char *sysroot, const char *rel, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
uint64_t w39_compute_hb_mac64(const char *boot_nonce, uint64_t hb_mono_ms,
                              const char *cipher, const char *lan_ip);
void w39_json_escape(const char *src, char *dst, size_t dst_sz);
uint32_t w39_count_open_fds(void);
uint32_t w39_audit_card0_fds(void);
const char *w39_port_mode_name(w39_port_mode_t m);
w39_port_mode_t w39_parse_port_mode(const char *s);
const char *w39_decision_name(w39_gate_decision_t d);

/* Component 1: dijun_typec_escape_hatch APIs */
int w39_escape_early_preload_gate(const char *sysroot, int64_t override_uptime_ms,
                                  w39_escape_result_t *out_res);
int w39_escape_enforce_peripheral_lock(const char *sysroot, const char *voter,
                                       bool latch_rescue_hold);
int w39_escape_emit_heartbeat(const char *sysroot, const char *boot_nonce,
                              uint64_t hb_mono_ms, const char *cipher, const char *lan_ip);
int w39_escape_probe_liveness(const char *sysroot, uint64_t now_mono_ms,
                              uint64_t max_hb_age_ms, w39_escape_liveness_t *out_live);
int w39_escape_request_switch(const char *sysroot, w39_port_mode_t target_mode,
                              int64_t override_uptime_ms, uint64_t now_mono_ms,
                              uint64_t max_hb_age_ms, w39_escape_result_t *out_res);

/* Component 2: dijun_pd_jeita_guard APIs */
static inline bool w39_capacity_is_valid(int read_rc, int raw_cap)
{
    return (read_rc == W39_OK) && (raw_cap >= 0) && (raw_cap <= 100);
}
int w39_guard_init(w39_guard_ctx_t *ctx, const w39_guard_config_t *cfg);
void w39_guard_destroy(w39_guard_ctx_t *ctx);
int w39_guard_step(w39_guard_ctx_t *ctx, int64_t override_uptime_ms, uint64_t now_mono_ms,
                   w39_guard_snapshot_t *out_snap);
int w39_guard_get_snapshot(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap);
int w39_guard_shutdown(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap);
/* #10B adaptive screen-off poll interval (30s unplugged / 15s steady full-bypass / base_ms active or >=42C) */
int w39_guard_compute_poll_interval_ms(const w39_guard_ctx_t *ctx,
                                       const w39_guard_snapshot_t *snap,
                                       int base_interval_ms);
/* R4P10-W1 netlink uevent ingestion for Type-C LPD, connector anti-burn & wireless revchg */
bool w39_guard_ingest_uevent(w39_guard_ctx_t *ctx, const char *buf, size_t len,
                             uint64_t now_mono_ms);
const char *w39_typec_safety_reason_name(bool lpd_active, bool antiburn_active);
const char *w39_typec_safety_alert_token(bool lpd_active, bool antiburn_active);
const char *w39_typec_safety_action_name(bool lpd_active, bool antiburn_active);
const char *w39_wls_tx_status_name(int status);

/* Component 2b: pd_jeita.v1 single-writer AF_UNIX control plane (SO_PEERCRED gated) */
bool w39_pd_jeita_path_is_safe(const char *path);
bool w39_pd_jeita_peer_uid_allowed(uint32_t uid, bool allow_extra, uint32_t extra_uid);
bool w39_pd_jeita_check_peer_cred_raw(int gs_rc, size_t clen, size_t expected_len,
                                      int64_t pid, uint32_t uid,
                                      bool allow_extra, uint32_t extra_uid);
bool w39_pd_jeita_validate_cccv_ratio(const char *val, bool *out_all_100);
int w39_pd_jeita_ipc_listen_open(const char *sock_path);
int w39_pd_jeita_ipc_handle_line(w39_guard_ctx_t *ctx, int64_t override_uptime_ms,
                                 uint64_t now_mono_ms, const char *req_line,
                                 char *resp_buf, size_t resp_cap);
int w39_pd_jeita_ipc_handle_client_fd(w39_guard_ctx_t *ctx, int client_fd,
                                      int64_t override_uptime_ms, uint64_t now_mono_ms);
int w39_pd_jeita_ipc_accept_pending(w39_guard_ctx_t *ctx, int listen_fd,
                                    int64_t override_uptime_ms, uint64_t now_mono_ms,
                                    int max_clients);
#ifdef DIJUN_HOST_TEST
void w39_guard_set_test_peer_uid(w39_guard_ctx_t *ctx, bool enable, uint32_t uid);
void w39_guard_set_test_accept4_err(int err_num);
uint64_t w39_guard_get_test_accept4_calls(void);
void w39_guard_reset_test_accept4_calls(void);
uint64_t w39_guard_get_test_is_pd_reads(void);
void w39_guard_reset_test_is_pd_reads(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_W39_GUARD_H */
