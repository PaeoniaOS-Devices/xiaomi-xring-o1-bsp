/* SPDX-License-Identifier: MIT */
/*
 * Strictly Read-Only Battery Telemetry Reader for Xiaomi 15S Pro (dijun / XRING O1).
 * S6-Perf invariant: ZERO sysfs writes, ZERO O_WRONLY/O_RDWR, ZERO charger control paths.
 */

#ifndef DIJUN_BATTERY_RO_H
#define DIJUN_BATTERY_RO_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BATT_BUILD_TAG "vdi-build: dijun-battery-hdi-2.0-w49f-t5-ro"
#define DIJUN_BATT_RATED_UAH 6100000
#define DIJUN_BATT_VALID_VOLT_MIN_UV 3300000
#define DIJUN_BATT_LOW_SOC_VOLT_MAX_UV 3700000

typedef struct DijunBatteryRoSnapshot {
    int32_t capacity;            /* 0..100 % (UI normalized when custom cap + normalize active) */
    int32_t raw_capacity;        /* 0..100 % physical kernel capacity */
    int32_t charge_limit_pct;    /* 50..100 % user custom cap (default 100) */
    int8_t  ui_normalized;       /* 1 when UI 100% linear normalization applied */
    int8_t  bypass_active;       /* 1 when zero-current bypass supply is active */
    int8_t  wireless_revchg_active; /* 1 when 10W wireless reverse charging is active */
    int32_t wireless_tx_status;  /* 0=off, 1=standby, 2=transferring, 19=timeout_closed */
    int8_t  usb_not_charging_active; /* 1 when volatile STOP_SINK is active */
    int8_t  charge_temp_limit_active; /* 1 when strict skin thermal limit is enabled */
    int8_t  bypass_ctrl_active;  /* 1 when thermal bypass_ctrl pause is active */
    int8_t  typec_lpd_active;    /* 1 when Type-C liquid presence alarm is active */
    int8_t  typec_antiburn_active; /* 1 when Type-C connector anti-burn alarm is active */
    uint64_t typec_alert_seq;    /* monotonic Type-C safety transition counter */
    int8_t  fg_unready;          /* 1 when fuelgauge published unready low-capacity transient */
    int32_t battery_health_pct;  /* 1..100 % real health (aligned with Xiaomi BMS ui_soh/soh) */
    int32_t cycle_count;         /* >=0 charge cycles from battery/bms/fg_master */
    int32_t charge_full_mah;     /* real full capacity in mAh */
    int32_t charge_design_mah;   /* rated design capacity in mAh (6100) */
    int32_t charged_mah;         /* current charged capacity in mAh */
    int32_t voltage_uv;          /* uV */
    int32_t temperature_tenth_c; /* 0.1 C */
    int32_t health_state;        /* BatteryHealthState 0..6 */
    int32_t plugged_type;        /* BatteryPluggedType 0..3 */
    int32_t plugged_max_curr_ua; /* uA */
    int32_t plugged_max_volt_uv; /* uV */
    int32_t charge_state;        /* BatteryChargeState 0..3 */
    int32_t charge_counter_uah;  /* uAh */
    int32_t total_energy_uah;    /* uAh */
    int32_t current_avg_ua;      /* uA */
    int32_t current_now_ua;      /* uA */
    int32_t remain_energy_uah;   /* uAh */
    int8_t  present;             /* 0 or 1 */
    int32_t charge_type;         /* ChargeType 0..6 */
    int32_t display_power_mw;    /* display wattage in mW */
    int32_t icon_type;           /* UI_ICON_TYPE 0..5 */
    int32_t soc_decimal;         /* 0..10000 scaled (0.00%..100.00% for OHOS supercharge UI) */
    int8_t  is_turbo;            /* 0 or 1 */
    char    technology[32];      /* e.g. "Li-poly" */
    char    uevent_hint[160];    /* cleared by default; normal updates emit empty uevent */
} DijunBatteryRoSnapshot;

void dijun_battery_ro_set_sysroot(const char *root_dir);
const char *dijun_battery_ro_get_sysroot(void);
void dijun_battery_ro_set_battery_dir(const char *rel_or_abs_dir);
int dijun_battery_ro_is_unready_low_transient(int32_t raw_cap, int32_t voltage_uv,
                                              int8_t present, int cap_ok, int volt_ok);
int dijun_battery_ro_sample(DijunBatteryRoSnapshot *out);
void dijun_battery_ro_invalidate_telem_cache(int full_plug_reset);

#ifdef DIJUN_HOST_TEST
typedef void (*DijunBatteryRoOpenHook)(const char *path, void *user);
void dijun_battery_ro_test_set_mono_ms(int enable, int64_t mono_ms);
void dijun_battery_ro_test_set_open_hook(DijunBatteryRoOpenHook hook, void *user);
int dijun_battery_ro_test_parse_bool_str(const char *s, int *out_val);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BATTERY_RO_H */
