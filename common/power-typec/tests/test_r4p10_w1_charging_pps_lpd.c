/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w1_charging_pps_lpd.c - R4P10-W1 Host Verification Suite:
 *   1. usb_not_charging (stopsink/startsink) 5 mandatory anti-lockout safety guardrails
 *   2. wireless_tx_status (0/1/2/19) state machine + 30s idle timeout + revchg interlocks
 *   3. charge_temp_limit strict curve vs stock JEITA hard ceilings + #10B deep-sleep preservation
 *   4. soc_control unified priority with charging_policy.conf + smart_fv + BMS IPC limits
 *   5. Generic 3rd-party PPS (65W/100W/140W) Path A (kmod) & Path B (sysfs) + safety redlines
 *   6. Type-C LPD (mca_lpd_detect/fsa4480) & Connector Anti-Burn event-driven uevent/sysfs alerts
 *
 * Pure offline (offline). Uses DIJUN_TEST_TMPDIR / TMPDIR (zero /tmp writes). fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            g_pass++;                                                                  \
        } else {                                                                       \
            g_fail++;                                                                  \
            fprintf(stderr, "[R4P10_W1_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                              \
    } while (0)

static int remove_tree_rec(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return unlink(path);
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[W39_PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        (void)remove_tree_rec(child);
    }
    closedir(d);
    return rmdir(path);
}

static int read_rel_str(const char *sr, const char *rel, char *buf, size_t cap)
{
    char p[W39_PATH_MAX];
    if (w39_join_root(p, sizeof(p), sr, rel) != W39_OK) return -1;
    return w39_read_text(p, buf, cap, NULL);
}

static int setup_r4p10_sysroot(char *out_dir, size_t out_sz)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[W39_PATH_MAX];
    int n = snprintf(tmpl, sizeof(tmpl), "%s/r4p10_w1_XXXXXX", base);
    if (n <= 0 || (size_t)n >= sizeof(tmpl)) return -1;
    char *d = mkdtemp(tmpl);
    if (!d) return -1;
    snprintf(out_dir, out_sz, "%s", d);

    (void)w39_write_rel_fmt(out_dir, "/proc/uptime", "60.00 120.00\n");
    (void)w39_write_rel_fmt(out_dir, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role", "none\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/capacity", "65\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/temp", "300\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/backlight/panel0-backlight/brightness", "0\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone0/type", "charger_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone0/temp", "31000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone2/type", "conn_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone2/temp", "29000\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/iin_limit", "dijun_pd_guard buck 0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/ichg_limit", "dijun_pd_guard buck 0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/charge_enable", "dijun_pd_guard buck 1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/input_suspend", "dijun_pd_guard buck 0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "22000000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/smart_charge/smart_chg", "5242896\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/smart_charge/smart_fv", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/lpd/sbu1", "100\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/lpd/sbu2", "100\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/lpd/cc1", "100\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/lpd/cc2", "100\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "290\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2", "295\n");
    (void)w39_write_rel_fmt(out_dir, "/data/vendor/dijun/unattended_mode", "0\n");
    return 0;
}

static void init_daily_cfg(w39_guard_config_t *cfg, const char *sr)
{
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->sysroot, sizeof(cfg->sysroot), "%s", sr);
    cfg->policy = W39_CHG_POLICY_DRP_DAILY;
    cfg->requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg->revchg_request = -1;
    cfg->enable_escape_watchdog = false;
}

/* 1. usb_not_charging 5 Mandatory Anti-Lockout Safety Guardrails */
static void test_usb_not_charging_5_guardrails(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[512];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "usb_not_charging sysroot");
    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "usb_not_charging init");

    /* Guardrail #3: fresh init defaults to START_SINK (0) */
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK, "init step");
    TCHECK(!sn.usb_not_charging_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0,
           "Guardrail #3: daemon init defaults usb_not_charging=START_SINK");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 60000LL, 60100ULL, "GET usb_not_charging", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK START_SINK", 13) == 0, "GET usb_not_charging == START_SINK");

    /* Activate stopsink while usb_online==1 and capacity==65% */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 60000LL, 60200ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK STOP_SINK", 12) == 0, "SET stopsink OK when USB online & SOC=65%");
    TCHECK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           sn.usb_not_charging_active && sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1 &&
           (sn.active_fuses & W39_FUSE_USB_NOT_CHARGING) != 0U,
           "stopsink asserts charge_enable=0, input_suspend=1 & fuse bit");

    /* Guardrail #1: Pure RAM volatile, NEVER persisted to charging_policy.conf */
    TCHECK(!w39_rel_exists(sr, "/data/vendor/dijun/charging_policy.conf"),
           "Guardrail #1: stopsink NEVER creates or writes charging_policy.conf");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/charge_policy.state", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "usb_not_charging=STOP_SINK") != NULL,
           "charge_policy.state publishes usb_not_charging=STOP_SINK");

    /* Guardrail #2: usb_online 1->0 unplug auto-clears stopsink; replug stays START_SINK */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    TCHECK(w39_guard_step(&ctx, 61000LL, 61000ULL, &sn) == W39_OK &&
           !sn.usb_not_charging_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0 &&
           ctx.usb_not_charging_unplug_clear_count == 1ULL,
           "Guardrail #2: usb_online 1->0 auto-clears stopsink");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 61000LL, 61100ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == -EBUSY &&
           strncmp(resp, "ERR BUSY", 8) == 0,
           "Guardrail #2: stopsink rejected with ERR BUSY while unplugged");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK &&
           !sn.usb_not_charging_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0,
           "Guardrail #2: replugging USB stays START_SINK");

    /* Guardrail #4: capacity <= 15% forces stopsink clear & rejects new stopsink */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "16\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 63000LL, 63000ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK STOP_SINK", 12) == 0, "SOC=16% still allows stopsink");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "15\n");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK &&
           !sn.usb_not_charging_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0 &&
           ctx.usb_not_charging_low_soc_clear_count == 1ULL,
           "Guardrail #4: SOC<=15% forces stopsink clear & resumes charging");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 64000LL, 64100ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == -EBUSY,
           "Guardrail #4: SET stopsink rejected at SOC==15%");

    /* Guardrail #3b: Simulated daemon restart with charging_policy.conf present still boots START_SINK */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "65\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 65000LL, 65000ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK,
           "re-arm stopsink before simulated restart");
    w39_guard_destroy(&ctx);
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "re-init after restart");
    TCHECK(w39_guard_step(&ctx, 66000LL, 66000ULL, &sn) == W39_OK &&
           !sn.usb_not_charging_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0,
           "Guardrail #3: daemon restart always resets usb_not_charging to START_SINK");

    /* Guardrail #5: startsink NEVER bypasses JEITA hot (55.5C) or VBAT OVP (4660mV) cutoffs */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 67000LL, 67000ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK,
           "stopsink before JEITA fault");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "555\n");
    TCHECK(w39_guard_step(&ctx, 68000LL, 68000ULL, &sn) == W39_OK &&
           (sn.active_fuses & W39_FUSE_JEITA_CRITICAL_CUTOFF) != 0U && sn.eff_charge_enable == 0,
           "JEITA 55.5C cutoff latched");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 69000LL, 69000ULL, "SET usb_not_charging startsink", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK START_SINK", 13) == 0, "startsink clears volatile stopsink");
    TCHECK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           !sn.usb_not_charging_active && sn.eff_charge_enable == 0 &&
           (sn.active_fuses & W39_FUSE_JEITA_CRITICAL_CUTOFF) != 0U,
           "Guardrail #5: startsink NEVER overrides JEITA cutoff (charge_enable stays 0)");

    /* Even with OVP=4660mV, startsink keeps input_suspend=1 & charge_enable=0 */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "300\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4660000\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 70000LL, 70000ULL, "SET usb_not_charging startsink", resp, sizeof(resp)) == W39_OK,
           "startsink under OVP");
    TCHECK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1,
           "Guardrail #5: startsink NEVER overrides VBAT OVP cutoff");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-W1 Test 1: usb_not_charging 5 anti-lockout safety guardrails\n");
}

/* 2. wireless_tx_status (0/1/2/19) & revchg executor */
static void test_wireless_tx_status_lifecycle(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[64];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "wls_tx sysroot");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");

    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "wls_tx init");
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK && sn.wireless_tx_status == 0,
           "initial wireless_tx_status == 0 (off)");

    /* Enable reverse TX -> standby (1) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 60000LL, 61000ULL, "SET wireless_tx 1", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 1", 4) == 0, "SET wireless_tx 1 OK");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 60000LL, 61100ULL, "GET wireless_tx_status", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 1", 4) == 0, "WAITPING -> wireless_tx_status == 1 (standby)");

    /* Active transfer (4) -> transferring (2) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "4\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK && sn.wireless_tx_status == 2,
           "REVERSE_STATE_TRANSFER(4) -> wireless_tx_status == 2");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 62000LL, 62100ULL, "GET wireless_tx_status", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 2", 4) == 0, "GET wireless_tx_status == 2");

    /* Kernel timeout (1) -> auto-close + status 19 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "1\n");
    TCHECK(w39_guard_step(&ctx, 63000LL, 63000ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 0 && sn.wireless_tx_status == 19,
           "REVERSE_STATE_TIMEOUT(1) auto-closes revchg & reports wireless_tx_status == 19");
    TCHECK(read_rel_str(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "reverse_chg_mode sysfs written 0 on timeout");

    /* 30s local no-load idle timeout -> auto-close + status 19 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 64000LL, 70000ULL, "SET wireless_tx 1", resp, sizeof(resp)) == W39_OK,
           "re-enable wireless_tx for 30s idle timeout test");
    TCHECK(w39_guard_step(&ctx, 99000LL, 99000ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 1 && sn.wireless_tx_status == 1,
           "29s standby still waiting (status 1)");
    TCHECK(w39_guard_step(&ctx, 100500LL, 100500ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 0 && sn.wireless_tx_status == 19,
           ">=30s no-load idle auto-closes revchg & reports status 19");

    /* Explicit SET wireless_tx 0 clears latched 19 back to 0 */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 101000LL, 101000ULL, "SET wireless_tx 0", resp, sizeof(resp)) == W39_OK,
           "SET wireless_tx 0 resets timeout latch");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 101000LL, 101100ULL, "GET wireless_tx_status", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 0", 4) == 0, "GET wireless_tx_status == 0 after off");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-W1 Test 2: wireless_tx_status (0/1/2/19) & timeout auto-close\n");
}

/* 3. charge_temp_limit + bypass_ctrl + soc_control priority + smart_fv */
static void test_temp_limit_soc_control_smart_fv(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[64];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "temp_soc sysroot");
    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "temp_soc init");

    /* charge_temp_limit=0 vs 1 at skin=38.5C */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "38500\n");
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK &&
           sn.eff_wired_chg_ua == 8000000 && !sn.charge_temp_limit_active,
           "stock skin 38.5C -> 8.0A");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 60000LL, 61000ULL, "SET charge_temp_limit 1", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 1", 4) == 0, "SET charge_temp_limit 1 OK");
    TCHECK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           sn.charge_temp_limit_active && sn.eff_wired_chg_ua == 4200000 &&
           (sn.active_fuses & W39_FUSE_CHARGE_TEMP_LIMIT) != 0U,
           "strict charge_temp_limit=1 tightens 38.5C from 8.0A -> 4.2A");

    /* Verify #10B deep-sleep poll backoff stays 30s when unplugged & cool even with charge_temp_limit=1 */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK, "unplugged cool with temp_limit=1");
    TCHECK(w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == W39_POLL_STANDBY_UNPLUGGED_MS,
           "#10B: charge_temp_limit=1 preserves 30s unplugged deep-sleep poll backoff");

    /* Disabling charge_temp_limit NEVER loosens stock JEITA 45C skin (500mA) / 55.5C cell cutoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 63000LL, 63000ULL, "SET charge_temp_limit 0", resp, sizeof(resp)) == W39_OK,
           "SET charge_temp_limit 0 OK");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "45000\n");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK && sn.eff_wired_chg_ua == 500000,
           "charge_temp_limit=0 keeps stock 45.0C 500mA ceiling intact");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");

    /* bypass_ctrl 1 pauses charge (VBUS stays on), 0 resumes */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 65000LL, 65000ULL, "SET bypass_ctrl 1", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 1", 4) == 0, "SET bypass_ctrl 1 OK");
    TCHECK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           sn.bypass_ctrl_active && sn.eff_charge_enable == 0 && sn.eff_input_suspend == 0,
           "bypass_ctrl=1 pauses charging without suspending VBUS");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 66000LL, 66000ULL, "SET bypass_ctrl 0", resp, sizeof(resp)) == W39_OK &&
           w39_guard_get_snapshot(&ctx, &sn) == W39_OK && sn.eff_charge_enable == 1,
           "bypass_ctrl=0 resumes charging");

    /* soc_control unified priority: beats policy_source=seed, yields to policy_source=user */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "82\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/charging_policy.conf",
                            "policy_source=seed\ncharge_limit_pct=100\nbypass_80_enabled=0\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 67000LL, 67000ULL, "SET soc_control 1 75 80 1", resp, sizeof(resp)) == W39_OK &&
           strstr(resp, "cap=80") != NULL,
           "IPC soc_control 1 75 80 1 overrides factory seed -> 80% cap");
    TCHECK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           sn.eff_cap_pct == 80 && sn.eff_charge_enable == 0 &&
           sn.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON,
           "IPC soc_control arms 80% bypass (0x00500011) as single writer");

    /* User explicit charging_policy.conf wins over IPC soc_control */
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/charging_policy.conf",
                            "policy_source=user\ncharge_limit_pct=90\nbypass_80_enabled=1\n");
    TCHECK(w39_guard_step(&ctx, 68000LL, 68000ULL, &sn) == W39_OK &&
           sn.eff_cap_pct == 90 && sn.eff_charge_enable == 1 &&
           sn.eff_smart_chg_hex == W39_SMART_CHG_MAKE_ENDURANCE_ON(90),
           "policy_source=user charging_policy.conf wins unified priority over IPC soc_control");

    /* smart_fv single-writer control (clamped 0..200 mV, not clobbered back to 0) */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 69000LL, 69000ULL, "SET smart_fv 250", resp, sizeof(resp)) == -EINVAL,
           "smart_fv > 200mV rejected with ERR INVAL");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 69000LL, 69100ULL, "SET smart_fv 60", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 60", 5) == 0, "SET smart_fv 60 OK");
    TCHECK(read_rel_str(sr, "/sys/class/xm_power/charger/smart_charge/smart_fv", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "60") == 0, "smart_fv sysfs written 60");
    TCHECK(w39_guard_step(&ctx, 70000LL, 70000ULL, &sn) == W39_OK && sn.eff_smart_fv_mv == 60,
           "subsequent guard_step preserves requested smart_fv=60");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 71000LL, 71000ULL, "SET smart_fv 0", resp, sizeof(resp)) == W39_OK &&
           read_rel_str(sr, "/sys/class/xm_power/charger/smart_charge/smart_fv", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "SET smart_fv 0 restores 0");

    /* BMS IPC iin_limit / ichg_limit / turbo_charge_status / chrg_enable bounded controls */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 72000LL, 72000ULL, "SET ichg_limit 3000", resp, sizeof(resp)) == W39_OK &&
           w39_guard_get_snapshot(&ctx, &sn) == W39_OK && sn.eff_ichg_ma == 3000 && sn.eff_wired_chg_ua == 3000000,
           "IPC ichg_limit 3000 clamps wired_chg_curr to 3.0A");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 73000LL, 73000ULL, "SET ichg_limit 0", resp, sizeof(resp)) == W39_OK &&
           w39_guard_get_snapshot(&ctx, &sn) == W39_OK && sn.eff_ichg_ma == 0,
           "IPC ichg_limit 0 releases cap");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 74000LL, 74000ULL, "SET chrg_enable 0", resp, sizeof(resp)) == W39_OK &&
           w39_guard_get_snapshot(&ctx, &sn) == W39_OK && sn.eff_charge_enable == 0,
           "IPC chrg_enable 0 pauses charge");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 75000LL, 75000ULL, "SET chrg_enable 1", resp, sizeof(resp)) == W39_OK &&
           w39_guard_get_snapshot(&ctx, &sn) == W39_OK && sn.eff_charge_enable == 1,
           "IPC chrg_enable 1 resumes charge");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-W1 Test 3: charge_temp_limit, bypass_ctrl, soc_control & smart_fv\n");
}

/* 4. Generic 3rd-Party PPS (65W/100W/140W) Path A & Path B Safe Unlock + Redlines */
static void test_pps_safe_unlock_path_a_and_b(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[64];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "pps sysroot");

    /* --- Path A (R4P10 P0-03): legacy companion kmod Path A retired by default --- */
    (void)w39_write_rel_fmt(sr, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD_PPS\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "100\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "5000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");

    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "pps pathA init");

    /* Default pps_full_unlock=0 forces legacy kmod enable_pps_div4 -> 0 and stays inactive */
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active && sn.pps_path_a_disabled,
           "P0-03: Path A disabled by default and forces kmod enable_pps_div4=0");
    TCHECK(read_rel_str(sr, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "P0-03: legacy kmod enable_pps_div4 pinned to 0");
    /* Enabling pps_full_unlock=1 under safe conditions routes ONLY through transactional Path B
     * and NEVER re-enables retired kmod Path A! */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 61000LL, 61000ULL, "SET pps_full_unlock 1", resp, sizeof(resp)) == W39_OK &&
           strstr(resp, "active=1") != NULL, "P0-03/04: safe 100W PPS unlocks via transactional Path B");
    TCHECK(read_rel_str(sr, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "P0-03: retired Path A enable_pps_div4 stays 0 even when Path B is active");

    /* Negative redlines MUST immediately revoke Path B (verified=0) and keep Path A == 0:
     *   (a) fg_authentic=0, (b) cell temp <15C, (c) skin >=43.0C, (d) vbat >=4520mV, (e) LPD=1 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "0\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK && !sn.pps_div4_unlock_active &&
           read_rel_str(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "PPS redline: fg_authentic==0 revokes DIV_4");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "140\n");
    TCHECK(w39_guard_step(&ctx, 63000LL, 63000ULL, &sn) == W39_OK && !sn.pps_div4_unlock_active,
           "PPS redline: cell temp 14.0C (<15C) blocks DIV_4");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "300\n");

    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "43000\n");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK && !sn.pps_div4_unlock_active,
           "PPS redline: skin temp 43.0C blocks DIV_4");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4530000\n");
    TCHECK(w39_guard_step(&ctx, 65000LL, 65000ULL, &sn) == W39_OK && !sn.pps_div4_unlock_active,
           "PPS redline: vbat >= 4520mV blocks DIV_4");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4100000\n");

    w39_guard_destroy(&ctx);

    /* --- Path B: pure-userspace sysfs fallback (remove kmod param) --- */
    char kp[W39_PATH_MAX];
    (void)w39_join_root(kp, sizeof(kp), sr, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4");
    (void)unlink(kp);
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "65\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "3250000\n");

    cfg.pps_full_unlock = 1;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "pps pathB init");

    /* B1: verify_process == 1 -> MUST defer without writing verified */
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK && !sn.pps_div4_unlock_active &&
           read_rel_str(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "Path B defers while verify_process==1 (no VDM collision)");

    /* B2: verify_process == 0 + Xiaomi SVID 0x2717 -> MUST stay isolated! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
    TCHECK(w39_guard_step(&ctx, 61000LL, 61000ULL, &sn) == W39_OK && !sn.pps_div4_unlock_active &&
           read_rel_str(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0, "Path B strictly isolates Xiaomi SVID 0x2717 (pure hex %04x)");

    /* B3: 65W 3.25A generic 3rd-party PPS (SVID 1234) -> OCP cap (3250*4 - 800) = 12200mA + verified=1 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK &&
           sn.pps_div4_unlock_active && sn.eff_wired_chg_ua == 12200000 && sn.pd_verified == 1 &&
           read_rel_str(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "1") == 0,
           "Path B 65W 3.25A 3rd-party PPS applies 12.2A OCP cap (-800mA) & promotes verified=1");

    /* B4: 100W 5A generic PPS -> capped strictly at 15.6A cell max (15600000 uA) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "100\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "5000000\n");
    TCHECK(w39_guard_step(&ctx, 63000LL, 63000ULL, &sn) == W39_OK &&
           sn.pps_div4_unlock_active && sn.eff_wired_chg_ua == 15600000,
           "Path B 100W 5A 3rd-party PPS strictly capped at 15.6A cell rating");

    /* B5: Safety trip (skin 43.0C) revokes verified=0 cleanly */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "43000\n");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active && sn.eff_wired_chg_ua == 2600000 &&
           read_rel_str(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0,
           "Path B thermal redline revokes verified=0 & clamps current");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-W1 Test 4: Generic PPS Path A & Path B safe unlock + redlines\n");
}

/* 5. Type-C LPD & Connector Anti-Burn Event-Driven Uevent/Sysfs Monitor + Auto-Clear */
static void test_typec_lpd_and_antiburn_monitor(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[640];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "lpd sysroot");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");

    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "lpd init");
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK &&
           !sn.typec_lpd_active && !sn.typec_antiburn_active && sn.typec_alert_seq == 0ULL,
           "dry cool baseline has zero Type-C safety alerts");
    TCHECK(w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == W39_POLL_STANDBY_UNPLUGGED_MS,
           "#10B: dry cool unplugged stays at 30s deep-sleep backoff");

    /* Test uevent ingestion filter: unrelated input uevent MUST NOT wake guard */
    static const char kIrrelevantUev[] = "ACTION=change\0SUBSYSTEM=input\0DEVPATH=/devices/input0\0";
    TCHECK(!w39_guard_ingest_uevent(&ctx, kIrrelevantUev, sizeof(kIrrelevantUev), 60500ULL),
           "unrelated input uevent ignored (zero spurious wakeups)");

    /* Test xm_power MCA LPD uevent wakes immediately */
    static const char kLpdUev[] = "ACTION=change\0SUBSYSTEM=xm_power\0DEVNAME=mca_event\0MCA_LOG_FULL_EVENT=1\0";
    TCHECK(w39_guard_ingest_uevent(&ctx, kLpdUev, sizeof(kLpdUev), 61000ULL),
           "SUBSYSTEM=xm_power MCA_LOG_FULL_EVENT wakes guard immediately");

    /* Trigger LPD via sysfs (fsa4480 -> mca_lpd_detect lpd_status=1 + pin impedance drop) */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/sbu1", "12\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/cc1", "8\n");
    TCHECK(w39_guard_step(&ctx, 61000LL, 61000ULL, &sn) == W39_OK &&
           sn.typec_lpd_active && !sn.typec_antiburn_active &&
           (sn.active_fuses & W39_FUSE_TYPEC_LPD_MOISTURE) != 0U &&
           sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1 && sn.eff_iin_ma == 500 &&
           sn.typec_alert_seq == 1ULL,
           "LPD liquid detection latches fuse, cuts charge+VBUS & raises alert_seq=1");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/typec_safety_alert.state", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "alert_active=1") != NULL && strstr(buf, "reason=lpd_liquid") != NULL &&
           strstr(buf, "sbu1=12") != NULL,
           "typec_safety_alert.state records lpd_liquid + pin diagnostics");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/typec_safety_alert.json", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "\"alert_active\":true") != NULL && strstr(buf, "\"reason\":\"lpd_liquid\"") != NULL,
           "typec_safety_alert.json records structured alert");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 61000LL, 61100ULL, "GET typec_safety", resp, sizeof(resp)) == W39_OK &&
           strstr(resp, "active=1 reason=lpd_liquid lpd=1") != NULL,
           "GET typec_safety reports lpd_liquid");
    /* Reverse wireless TX MUST be blocked while LPD is active */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 61200LL, 61200ULL, "SET wireless_tx 1", resp, sizeof(resp)) == -EBUSY,
           "LPD active blocks wireless reverse TX");

    /* Combine with Connector Anti-Burn (ntc_alarm=1 + connector_temp_1=665) -> lpd_and_antiburn */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "665\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK &&
           sn.typec_lpd_active && sn.typec_antiburn_active &&
           (sn.active_fuses & W39_FUSE_CONN_ANTIBURN_ALARM) != 0U &&
           sn.typec_alert_seq == 2ULL,
           "combined LPD + connector anti-burn transitions reason & bumps alert_seq=2");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 62000LL, 62100ULL, "GET typec_safety", resp, sizeof(resp)) == W39_OK &&
           strstr(resp, "reason=lpd_and_antiburn") != NULL, "GET typec_safety reports lpd_and_antiburn");

    /* Dry LPD -> transitions to connector_antiburn only (seq=3) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    TCHECK(w39_guard_step(&ctx, 63000LL, 63000ULL, &sn) == W39_OK &&
           !sn.typec_lpd_active && sn.typec_antiburn_active && sn.typec_alert_seq == 3ULL,
           "LPD cleared while anti-burn holds -> connector_antiburn (seq=3)");

    /* Cool connector temp to 58.0C (>55.0C hysteresis) -> still latched */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "580\n");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK && sn.typec_antiburn_active,
           "connector 58.0C holds anti-burn hysteresis above 55.0C");

    /* Cool connector temp to 54.0C -> automatic full recovery & clear-alert (seq=4) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "540\n");
    TCHECK(w39_guard_step(&ctx, 65000LL, 65000ULL, &sn) == W39_OK &&
           !sn.typec_lpd_active && !sn.typec_antiburn_active &&
           sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0 && sn.typec_alert_seq == 4ULL,
           "connector <=55C & dry auto-clears alert (seq=4) & restores charging");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/typec_safety_alert.state", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "alert_active=0") != NULL && strstr(buf, "reason=none") != NULL,
           "typec_safety_alert.state auto-cleared to alert_active=0");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "300\n");
    TCHECK(w39_guard_step(&ctx, 66000LL, 66000ULL, &sn) == W39_OK &&
           w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == W39_POLL_STANDBY_UNPLUGGED_MS,
           "#10B: auto-clear restores 30s unplugged deep-sleep poll backoff");

    /* Pure uevent-only anti-burn (when sysfs connector/ntc_alarm absent) */
    char np[W39_PATH_MAX];
    (void)w39_join_root(np, sizeof(np), sr, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm");
    (void)unlink(np);
    static const char kNtcOnUev[] =
        "ACTION=change\0SUBSYSTEM=xm_power\0POWER_SUPPLY_NTC_ALARM=1\0POWER_SUPPLY_CONNECTOR_TEMP=670\0";
    TCHECK(w39_guard_ingest_uevent(&ctx, kNtcOnUev, sizeof(kNtcOnUev), 67000ULL),
           "POWER_SUPPLY_NTC_ALARM=1 uevent parsed & wakes guard");
    TCHECK(w39_guard_step(&ctx, 67000LL, 67000ULL, &sn) == W39_OK &&
           sn.typec_antiburn_active && sn.eff_input_suspend == 1 && sn.typec_alert_seq == 5ULL,
           "uevent-only NTC_ALARM triggers connector anti-burn cutoff");
    static const char kNtcOffUev[] =
        "ACTION=change\0SUBSYSTEM=xm_power\0POWER_SUPPLY_NTC_ALARM=0\0POWER_SUPPLY_CONNECTOR_TEMP=320\0";
    TCHECK(w39_guard_ingest_uevent(&ctx, kNtcOffUev, sizeof(kNtcOffUev), 68000ULL),
           "POWER_SUPPLY_NTC_ALARM=0 uevent parsed");
    TCHECK(w39_guard_step(&ctx, 68000LL, 68000ULL, &sn) == W39_OK &&
           !sn.typec_antiburn_active && sn.eff_input_suspend == 0 && sn.typec_alert_seq == 6ULL,
           "uevent-only NTC_ALARM=0 auto-clears anti-burn");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-W1 Test 5: Type-C LPD & connector anti-burn uevent/sysfs monitor\n");
}

static void test_r4p10_r2_p0_04_05_tristate_and_demote_failclosed(void)
{
    char sr[W39_PATH_MAX];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "create P0-04/05 sysroot");

    /* Remove legacy Path A kmod node so Path B transactional FSM governs */
    char kp[W39_PATH_MAX];
    TCHECK(w39_join_root(kp, sizeof(kp), sr,
                         "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4") == W39_OK,
           "join legacy kmod param");
    (void)unlink(kp);

    /* Configure clean 65W 3.25A 3rd-party PPS (SVID 1234) preconditions */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD_PPS\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "280\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "65\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "3250000\n");

    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    cfg.pps_full_unlock = 1;
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "init P0-04/05 guard ctx");

    /* 1. Promote to PPS PROMOTED under clean ONLINE state (65W 3.25A -> 12200000 uA cap) */
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_ONLINE &&
           sn.pps_txn_state == W39_PPS_TXN_PROMOTED &&
           sn.pps_div4_unlock_active &&
           sn.eff_wired_chg_ua == 12200000,
           "P0-04/05: clean ONLINE promotes PPS to PROMOTED with 12.2A cap");

    /* 2. Make usb/online unreadable (unlink) + make verified read-only -> UNKNOWN MUST NOT confirm demote or relax current! */
    char usb_on_p[W39_PATH_MAX], pd_ver_p[W39_PATH_MAX];
    TCHECK(w39_join_root(usb_on_p, sizeof(usb_on_p), sr, "/sys/class/power_supply/usb/online") == W39_OK &&
           w39_join_root(pd_ver_p, sizeof(pd_ver_p), sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified") == W39_OK,
           "join usb/online and verified paths");
    TCHECK(unlink(usb_on_p) == 0, "remove usb/online to simulate sysfs read failure (UNKNOWN)");
    TCHECK(chmod(pd_ver_p, 0444) == 0, "chmod 0444 verified to simulate demote write failure");

    TCHECK(w39_guard_step(&ctx, 61000LL, 61000ULL, &sn) == W39_OK, "step under UNKNOWN online + demote write fail");
    TCHECK(sn.usb_online_tri_state == W39_ONLINE_UNKNOWN,
           "P0-04: unreadable usb/online maps to W39_ONLINE_UNKNOWN (never OFFLINE)");
    TCHECK(sn.pps_txn_state == W39_PPS_TXN_DEMOTING && sn.pps_demote_failed,
           "P0-05: failed PPS demote write stays in DEMOTING and flags pps_demote_failed");
    TCHECK(sn.eff_wired_chg_ua <= 12200000,
           "P0-05: failed PPS demote keeps safe wired_chg_curr clamp (never relaxes current)");
    TCHECK(w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == 1000,
           "P0-04/05: UNKNOWN online / failed demote keeps fast poll cadence (never 30s backoff)");

    /* 3. Latch usb_not_charging_stopsink while usb/online is UNKNOWN -> MUST NOT clear stopsink! */
    ctx.usb_not_charging_stopsink = true;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "80\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_UNKNOWN &&
           ctx.usb_not_charging_stopsink &&
           sn.usb_not_charging_active,
           "P0-04: UNKNOWN usb/online MUST NOT clear latched stopsink");

    /* 4. Unreadable verified (0000) -> w39_guard_shutdown MUST return W39_ERR_IO & stay DEMOTING! */
    TCHECK(chmod(pd_ver_p, 0644) == 0, "restore verified 0644");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n");
    TCHECK(chmod(pd_ver_p, 0000) == 0, "chmod 0000 verified to fail readback");
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_ERR_IO,
           "P0-05: w39_guard_shutdown returns W39_ERR_IO when write/readback fails");
    TCHECK(ctx.pps_txn_state == W39_PPS_TXN_DEMOTING && ctx.pps_demote_failed,
           "P0-05: w39_guard_shutdown stays DEMOTING when write/readback fails");

    /* 5. Restore verified writable + usb/online=0 (confirmed OFFLINE) -> demote completes cleanly & clears stopsink! */
    TCHECK(chmod(pd_ver_p, 0644) == 0, "restore verified 0644");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    TCHECK(w39_guard_step(&ctx, 63000LL, 63000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_OFFLINE &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE &&
           !sn.pps_demote_failed &&
           !ctx.usb_not_charging_stopsink &&
           !sn.usb_not_charging_active,
           "P0-04/05: confirmed OFFLINE + verified readback=0 finishes demotion and clears stopsink");

    /* 6. Unlatched UNKNOWN usb/online MUST NOT promote PPS from IDLE */
    TCHECK(unlink(usb_on_p) == 0, "remove usb/online while PPS is IDLE");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_UNKNOWN &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE &&
           !sn.pps_div4_unlock_active,
           "P0-04: UNKNOWN usb/online NEVER penetrates PPS promotion gate");

    /* 7. Unreadable wireless/online MUST NOT clear latched wireless FOD */
    char wls_on_p[W39_PATH_MAX];
    TCHECK(w39_join_root(wls_on_p, sizeof(wls_on_p), sr, "/sys/class/power_supply/wireless/online") == W39_OK,
           "join wireless/online");
    TCHECK(unlink(wls_on_p) == 0, "remove wireless/online");
    ctx.fod_fault_latched = true;
    TCHECK(w39_guard_step(&ctx, 65000LL, 65000ULL, &sn) == W39_OK &&
           sn.wls_online_tri_state == W39_ONLINE_UNKNOWN &&
           ctx.fod_fault_latched,
           "P0-04: UNKNOWN wireless/online MUST NOT clear latched FOD");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-r2 Test 6: P0-04/05 tri-state online & PPS demote Fail-Closed\n");
}

/* 7. R4P10-r3 P0-04/05: Immunity to stock mca_pd_auth.ko fake-success, UNKNOWN online hard-deny,
 *    IPC stopsink read-failure preservation, safety-fault no-relax, and shutdown error propagation */
static void test_r4p10_r3_p0_04_05_fake_success_and_ipc_shutdown(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[2048];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "R3 P0-04/05 sysroot");

    char kp[W39_PATH_MAX], usb_p[W39_PATH_MAX], cap_p[W39_PATH_MAX], cs_p[W39_PATH_MAX], pr_p[W39_PATH_MAX];
    TCHECK(w39_join_root(kp, sizeof(kp), sr, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4") == W39_OK &&
           w39_join_root(usb_p, sizeof(usb_p), sr, "/sys/class/power_supply/usb/online") == W39_OK &&
           w39_join_root(cap_p, sizeof(cap_p), sr, "/sys/class/power_supply/battery/capacity") == W39_OK &&
           w39_join_root(cs_p, sizeof(cs_p), sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state") == W39_OK &&
           w39_join_root(pr_p, sizeof(pr_p), sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr") == W39_OK,
           "R3 join sysfs paths");
    (void)unlink(kp);

    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD_PPS\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "280\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "65\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "3250000\n");

    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    cfg.pps_full_unlock = 1;
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "R3 init");

    /* 7a. Promote cleanly to 12.2A */
    TCHECK(w39_guard_step(&ctx, 60000LL, 60000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_PROMOTED && sn.eff_wired_chg_ua == 12200000,
           "R3 7a: clean promotion to 12.2A");

    /* 7b. Simulate stock mca_pd_auth.ko fake-success while ONLINE:
     *     verified is writable (write OK, readback == "0\n"), BUT current_state == ""!
     *     Trigger demote via SVID swap -> MUST reject demote & hold 12.2A clamp! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "5678\n");
    TCHECK(w39_guard_step(&ctx, 61000LL, 61000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_ONLINE &&
           sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
           sn.pps_demote_failed &&
           sn.eff_wired_chg_ua <= 12200000 &&
           w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == 1000,
           "R3 7b: stock mca_pd_auth fake-success (current_state='') rejected while ONLINE; cap held");

    /* 7c. Fake-success with current_state live BUT current_pr == "none" -> STILL rejected! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "none\n");
    TCHECK(w39_guard_step(&ctx, 62000LL, 62000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
           sn.pps_demote_failed &&
           sn.eff_wired_chg_ua <= 12200000,
           "R3 7c: current_pr=='none' rejected while ONLINE; cap held");

    /* 7d. UNKNOWN usb/online HARD-FORBIDS demote even when write(verified,"0")==OK,
     *     verified=="0", AND PD stack nodes look alive! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    TCHECK(unlink(usb_p) == 0, "R3 7d: unlink usb/online -> UNKNOWN");
    TCHECK(w39_guard_step(&ctx, 63000LL, 63000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_UNKNOWN &&
           sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
           sn.pps_demote_failed &&
           sn.eff_wired_chg_ua <= 12200000,
           "R3 7d: UNKNOWN usb/online hard-forbids demote even with verified=0 & live PD");

    /* 7e. Confirmed OFFLINE (usb/online==0) + verified==0 exempts online PD liveness check */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "none\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    TCHECK(w39_guard_step(&ctx, 64000LL, 64000ULL, &sn) == W39_OK &&
           sn.usb_online_tri_state == W39_ONLINE_OFFLINE &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE &&
           !sn.pps_demote_failed,
           "R3 7e: confirmed OFFLINE + verified==0 completes demote despite dead PD stack");

    /* 7f. Safety fault (VBAT OVP) active during confirmed demote NEVER relaxes current! */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    TCHECK(w39_guard_step(&ctx, 65000LL, 65000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_PROMOTED && sn.eff_wired_chg_ua == 12200000,
           "R3 7f: re-promote before OVP fault");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4660000\n");
    TCHECK(w39_guard_step(&ctx, 66000LL, 66000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE &&
           sn.eff_wired_chg_ua == W39_SAFE_FALLBACK_UA &&
           sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1,
           "R3 7f: OVP safety fault demotes verified=0 and NEVER relaxes current above 500mA");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    TCHECK(w39_guard_step(&ctx, 67000LL, 67000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_PROMOTED,
           "R3 7f: OVP cleared & re-promoted");

    /* 7g. IPC SET usb_not_charging stopsink: read failures return ERR read_failed (W39_ERR_IO)
     *     and NEVER clear existing stopsink protection or relax current limits! */
    cfg.pps_full_unlock = 0;
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 68000LL, 68000ULL, "SET pps_full_unlock 0", resp, sizeof(resp)) == W39_OK,
           "R3 7g: disable pps_full_unlock before stopsink test");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 68500LL, 68500ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK STOP_SINK", 12) == 0 && ctx.usb_not_charging_stopsink,
           "R3 7g: arm stopsink cleanly");
    /* Unlink usb/online -> duplicate stopsink MUST return ERR read_failed & preserve stopsink! */
    TCHECK(unlink(usb_p) == 0, "R3 7g: unlink usb/online");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 68600LL, 68600ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_ERR_IO &&
           strncmp(resp, "ERR read_failed", 15) == 0 &&
           ctx.usb_not_charging_stopsink &&
           ctx.snap.usb_not_charging_active &&
           ctx.snap.eff_charge_enable == 0 && ctx.snap.eff_input_suspend == 1,
           "R3 7g: IPC stopsink usb/online read failure returns ERR read_failed and preserves stopsink");
    /* Out-of-range usb/online=2 -> ERR read_failed & preserve stopsink */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "2\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 68700LL, 68700ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_ERR_IO &&
           strncmp(resp, "ERR read_failed", 15) == 0 && ctx.usb_not_charging_stopsink,
           "R3 7g: IPC stopsink invalid usb/online=2 returns ERR read_failed and preserves stopsink");
    /* Restore usb/online=1, unlink battery/capacity -> ERR read_failed & preserve stopsink */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    TCHECK(unlink(cap_p) == 0, "R3 7g: unlink battery/capacity");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 68800LL, 68800ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_ERR_IO &&
           strncmp(resp, "ERR read_failed", 15) == 0 && ctx.usb_not_charging_stopsink,
           "R3 7g: IPC stopsink battery/capacity read failure returns ERR read_failed and preserves stopsink");
    /* Out-of-range battery/capacity=150 -> ERR read_failed & preserve stopsink */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "150\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 68900LL, 68900ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_ERR_IO &&
           strncmp(resp, "ERR read_failed", 15) == 0 && ctx.usb_not_charging_stopsink,
           "R3 7g: IPC stopsink out-of-range capacity=150 returns ERR read_failed and preserves stopsink");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 69000LL, 69000ULL, "SET usb_not_charging startsink", resp, sizeof(resp)) == W39_OK,
           "R3 7g: clear stopsink");

    /* 7h. w39_guard_shutdown() anti-fake-success + UNKNOWN + non-zero return + persisted DEMOTING */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 70000LL, 70000ULL, "SET pps_full_unlock 1", resp, sizeof(resp)) == W39_OK &&
           ctx.pps_txn_state == W39_PPS_TXN_PROMOTED,
           "R3 7h: promote PPS before shutdown tests");
    /* Case 1: ONLINE fake-success (current_state=="") -> w39_guard_shutdown MUST return W39_ERR_IO! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "\n");
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_ERR_IO &&
           sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
           sn.pps_demote_failed &&
           sn.eff_wired_chg_ua == W39_SAFE_FALLBACK_UA,
           "R3 7h-1: shutdown rejects fake-success (current_state=''), returns W39_ERR_IO & clamps 500mA");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "\"pps_txn_state\":3") != NULL &&
           strstr(buf, "\"pps_demote_failed\":1") != NULL,
           "R3 7h-1: pd_jeita_guard.status persists DEMOTING (3) + pps_demote_failed=1");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/charge_policy.state", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "pps_txn_state=3\n") != NULL &&
           strstr(buf, "pps_demote_failed=1\n") != NULL,
           "R3 7h-1: charge_policy.state persists pps_txn_state=3 + pps_demote_failed=1");

    /* Case 2: UNKNOWN usb/online -> shutdown MUST ALSO return W39_ERR_IO even with live PD! */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    TCHECK(unlink(usb_p) == 0, "R3 7h-2: unlink usb/online");
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_ERR_IO &&
           sn.usb_online_tri_state == W39_ONLINE_UNKNOWN &&
           sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
           sn.pps_demote_failed,
           "R3 7h-2: shutdown rejects UNKNOWN usb/online & returns W39_ERR_IO");

    /* Case 3: ONLINE + live PD stack -> shutdown confirms demote & returns W39_OK */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE &&
           !sn.pps_demote_failed,
           "R3 7h-3: shutdown succeeds (W39_OK) once ONLINE + live PD stack confirms verified=0");

    (void)cs_p;
    (void)pr_p;
    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-r3 Test 7: stock mca_pd_auth fake-success immunity, IPC stopsink & shutdown rc\n");
}

/* 8. R4P10-r4 Codex R3 Counterexamples:
 *    - P0-05: Unified w39_capacity_is_valid() across periodic sampling & IPC stopsink
 *      (capacity=-1 / 101 rejected by IPC AND never clamped to 0/100 to clear stopsink or unlock TX)
 *    - P0-04a: Case-insensitive rejection of UNKNOWN / Unknown / NONE / ERROR / etc. PD states
 *    - P0-04b: Shutdown 500mA clamp & escape_hatch write failures propagate W39_ERR_IO + flag */
static void test_r4p10_r4_p0_04_05_counterexamples(void)
{
    char sr[W39_PATH_MAX], resp[256], buf[2048];
    TCHECK(setup_r4p10_sysroot(sr, sizeof(sr)) == 0, "R4 counterexample sysroot");

    /* Verify unified helper bounds directly */
    TCHECK(!w39_capacity_is_valid(W39_OK, -1) &&
           w39_capacity_is_valid(W39_OK, 0) &&
           w39_capacity_is_valid(W39_OK, 50) &&
           w39_capacity_is_valid(W39_OK, 100) &&
           !w39_capacity_is_valid(W39_OK, 101) &&
           !w39_capacity_is_valid(W39_ERR_IO, 50),
           "R4 P0-05: w39_capacity_is_valid enforces [0,100] and W39_OK");

    char kp[W39_PATH_MAX], wired_p[W39_PATH_MAX], iin_p[W39_PATH_MAX];
    TCHECK(w39_join_root(kp, sizeof(kp), sr, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4") == W39_OK &&
           w39_join_root(wired_p, sizeof(wired_p), sr, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == W39_OK &&
           w39_join_root(iin_p, sizeof(iin_p), sr, "/sys/class/xm_power/charger/charge_interface/iin_limit") == W39_OK,
           "R4 join sysfs paths");
    (void)unlink(kp);

    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD_PPS\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "280\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "65\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "3250000\n");

    w39_guard_config_t cfg;
    init_daily_cfg(&cfg, sr);
    cfg.pps_full_unlock = 0;
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "R4 init guard ctx");

    /* 8a. P0-05 exact Codex counterexample: arm stopsink at capacity=60, then capacity=-1 & 101:
     *     IPC MUST reject AND consecutive periodic w39_guard_step() MUST keep stopsink=1! */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 80000LL, 80000ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK STOP_SINK", 12) == 0 && ctx.usb_not_charging_stopsink,
           "R4 8a: arm stopsink cleanly at capacity=60");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "-1\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 80500LL, 80500ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_ERR_IO &&
           strncmp(resp, "ERR read_failed", 15) == 0 && ctx.usb_not_charging_stopsink,
           "R4 8a: IPC rejects capacity=-1 and preserves stopsink=1");
    for (int step_i = 0; step_i < 3; step_i++) {
        int64_t ts = 81000LL + (int64_t)step_i * 1000LL;
        TCHECK(w39_guard_step(&ctx, ts, (uint64_t)ts, &sn) == W39_OK &&
               ctx.usb_not_charging_stopsink &&
               sn.usb_not_charging_active &&
               sn.eff_charge_enable == 0 &&
               sn.eff_input_suspend == 1,
               "R4 8a: periodic w39_guard_step NEVER clears stopsink on capacity=-1");
    }
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "101\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 84500LL, 84500ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_ERR_IO &&
           strncmp(resp, "ERR read_failed", 15) == 0 && ctx.usb_not_charging_stopsink,
           "R4 8a: IPC rejects capacity=101 and preserves stopsink=1");
    TCHECK(w39_guard_step(&ctx, 85000LL, 85000ULL, &sn) == W39_OK &&
           ctx.usb_not_charging_stopsink && sn.usb_not_charging_active,
           "R4 8a: periodic w39_guard_step preserves stopsink on capacity=101");
    /* Verify capacity=101 (unplugged) does NOT clamp to 100 and permit reverse wireless TX */
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 85500LL, 85500ULL, "SET usb_not_charging startsink", resp, sizeof(resp)) == W39_OK,
           "R4 8a: clear stopsink");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    TCHECK(w39_guard_step(&ctx, 86000LL, 86000ULL, &sn) == W39_OK, "R4 8a: step unplugged capacity=101");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 86500LL, 86500ULL, "SET wireless_tx 1", resp, sizeof(resp)) != W39_OK,
           "R4 8a: invalid capacity=101 never clamped to 100 to unlock wireless reverse TX");
    /* Confirm valid low capacity=15 STILL triggers intended low-battery stopsink safety release */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 87000LL, 87000ULL, "SET usb_not_charging stopsink", resp, sizeof(resp)) == W39_OK &&
           ctx.usb_not_charging_stopsink, "R4 8a: re-arm stopsink at 60%");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "15\n");
    TCHECK(w39_guard_step(&ctx, 88000LL, 88000ULL, &sn) == W39_OK &&
           !ctx.usb_not_charging_stopsink && !sn.usb_not_charging_active,
           "R4 8a: genuine valid capacity=15 still releases stopsink cleanly");

    /* 8b. P0-04 exact Codex counterexample: ONLINE + verified=0 + current_pr="sink" with
     *     uppercase/mixed-case invalid PD states ("UNKNOWN", "Unknown", "NONE", "ERROR", etc.)
     *     MUST strictly refuse demote confirmation! */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    TCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 89000LL, 89000ULL, "SET pps_full_unlock 1", resp, sizeof(resp)) == W39_OK &&
           ctx.pps_txn_state == W39_PPS_TXN_PROMOTED && ctx.snap.eff_wired_chg_ua == 12200000,
           "R4 8b: promote PPS to 12.2A");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "5678\n");
    static const char *const kInvalidStates[] = {
        "UNKNOWN", "Unknown", "unknown", "NONE", "None", "ERROR", "Error",
        "INVALID", "OFFLINE", "DETACHED", "DISABLED", "NULL", "N/A", "n/a", ""
    };
    for (size_t i = 0U; i < sizeof(kInvalidStates) / sizeof(kInvalidStates[0]); i++) {
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "%s\n", kInvalidStates[i]);
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
        int64_t ts = 90000LL + (int64_t)i * 500LL;
        TCHECK(w39_guard_step(&ctx, ts, (uint64_t)ts, &sn) == W39_OK &&
               sn.usb_online_tri_state == W39_ONLINE_ONLINE &&
               sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
               sn.pps_demote_failed &&
               sn.eff_wired_chg_ua <= 12200000,
               "R4 8b: case-insensitive invalid current_state rejected while ONLINE");
    }
    /* Invalid current_pr while current_state looks live -> STILL rejected */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "UNKNOWN\n");
    TCHECK(w39_guard_step(&ctx, 99000LL, 99000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_DEMOTING && sn.pps_demote_failed,
           "R4 8b: invalid current_pr='UNKNOWN' rejected while ONLINE");
    /* Restore valid PD stack -> demote confirms cleanly */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    TCHECK(w39_guard_step(&ctx, 100000LL, 100000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE && !sn.pps_demote_failed,
           "R4 8b: valid PE_SNK_READY + sink confirms demotion cleanly");

    /* 8c. P0-04 exact Codex counterexample: shutdown clamp write failure (wired_chg_curr & iin_limit
     *     read-only 0444) MUST fail closed with W39_ERR_IO & persist shutdown_clamp_write_failed=1! */
    TCHECK(chmod(wired_p, 0444) == 0, "R4 8c: chmod 0444 wired_chg_curr");
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_ERR_IO &&
           sn.shutdown_clamp_write_failed,
           "R4 8c: shutdown returns W39_ERR_IO and flags shutdown_clamp_write_failed on wired_chg_curr write fail");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "\"shutdown_clamp_write_failed\":1") != NULL,
           "R4 8c: pd_jeita_guard.status persists shutdown_clamp_write_failed=1");
    TCHECK(read_rel_str(sr, "/data/vendor/dijun/charge_policy.state", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "shutdown_clamp_write_failed=1\n") != NULL,
           "R4 8c: charge_policy.state persists shutdown_clamp_write_failed=1");
    TCHECK(chmod(wired_p, 0644) == 0, "R4 8c: restore wired_chg_curr 0644");

    /* Also verify typec_escape_hatch_core.c iin_limit write failure propagates W39_ERR_IO */
    TCHECK(chmod(iin_p, 0444) == 0, "R4 8c: chmod 0444 iin_limit");
    TCHECK(w39_escape_enforce_peripheral_lock(sr, "dijun_pd_guard", false) == W39_ERR_IO,
           "R4 8c: w39_escape_enforce_peripheral_lock returns W39_ERR_IO on iin_limit write fail");
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_ERR_IO &&
           sn.shutdown_clamp_write_failed,
           "R4 8c: shutdown propagates escape_hatch iin_limit write fail as W39_ERR_IO");
    TCHECK(chmod(iin_p, 0644) == 0, "R4 8c: restore iin_limit 0644");

    /* Clean writable shutdown succeeds and clears shutdown_clamp_write_failed */
    TCHECK(w39_guard_shutdown(&ctx, &sn) == W39_OK &&
           !sn.shutdown_clamp_write_failed,
           "R4 8c: writable shutdown succeeds (W39_OK) with shutdown_clamp_write_failed=0");

    w39_guard_destroy(&ctx);
    (void)remove_tree_rec(sr);
    printf("[PASS] R4P10-r4 Test 8: Codex R3 P0-04/05 counterexamples (cap validity, UNKNOWN PD, shutdown clamp IO)\n");
}

int main(void)
{
    uint32_t fd0 = w39_count_open_fds();
    test_usb_not_charging_5_guardrails();
    test_wireless_tx_status_lifecycle();
    test_temp_limit_soc_control_smart_fv();
    test_pps_safe_unlock_path_a_and_b();
    test_typec_lpd_and_antiburn_monitor();
    test_r4p10_r2_p0_04_05_tristate_and_demote_failclosed();
    test_r4p10_r3_p0_04_05_fake_success_and_ipc_shutdown();
    test_r4p10_r4_p0_04_05_counterexamples();
    uint32_t fd1 = w39_count_open_fds();
    TCHECK(fd0 == fd1, "Global fd_delta == 0");
    printf("R4P10_W1_CHARGING_PPS_LPD_SUMMARY pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, (int)fd1 - (int)fd0);
    return (g_fail == 0) ? 0 : 1;
}
