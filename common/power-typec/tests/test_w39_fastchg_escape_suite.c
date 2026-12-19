/* SPDX-License-Identifier: Apache-2.0
 * test_w39_fastchg_escape_suite.c - 10-Scenario Fault Injection Unit & Concurrency Suite
 * for dijun_typec_escape_hatch + dijun_pd_jeita_guard (runs under ASan+UBSan+LSan & TSan).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK_OK(cond, msg)                                                           \
    do {                                                                              \
        if (!(cond)) {                                                                \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));         \
            return 1;                                                                 \
        }                                                                             \
    } while (0)

static int remove_tree_recursive(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return 0;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }
    DIR *d = opendir(path);
    if (!d) {
        return -1;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        char child[W39_PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        (void)remove_tree_recursive(child);
    }
    closedir(d);
    return rmdir(path);
}

static int setup_mock_sysroot(char *out_dir, size_t out_sz)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[W39_PATH_MAX];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s/w39_sysroot_XXXXXX", base);
    if (tn <= 0 || (size_t)tn >= sizeof(tmpl)) {
        return -1;
    }
    char *d = mkdtemp(tmpl);
    if (!d) {
        return -1;
    }
    snprintf(out_dir, out_sz, "%s", d);

    /* Populate baseline XRING O1 + Xiaomi MCA sysfs, ConfigFS & /proc nodes */
    (void)w39_write_rel_fmt(out_dir, "/proc/uptime", "5.00 10.00\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/devices/platform/soc/e1890000.xr_usb/force_role", "2\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role", "device\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/typec/port0/data_role", "device\n");
    (void)w39_write_rel_fmt(out_dir, "/config/usb_gadget/dijun/UDC", "e1ac0000.dwc3\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/udc/e1ac0000.dwc3/state", "not attached\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/tty/ttyGS0/dev", "243:0\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/capacity", "65\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/temp", "310\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/battery/voltage_now", "4150000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/power_supply/wireless/online", "0\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone0/type", "charger_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone0/temp", "32000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone1/temp", "31500\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone2/type", "conn_therm\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/thermal/thermal_zone2/temp", "29000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/backlight/panel0-backlight/brightness", "0\n");

    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                            "charge_guard buck 500\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                            "charge_guard buck 500\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                            "charge_guard buck 1\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                            "charge_guard buck 0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                            "500000\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                            "15\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit",
                            "15\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/charger/smart_charge/smart_chg",
                            "5242896\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/wireless/wireless_master/fod_status",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V",
                            "0\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/net/wlan0/operstate", "down\n");
    (void)w39_write_rel_fmt(out_dir, "/sys/class/net/wlan0/carrier", "0\n");
    (void)w39_write_rel_fmt(out_dir, "/proc/net/tcp",
                            "  sl  local_address rem_address   st tx_queue rx_queue\n");
    return 0;
}

static void bring_up_encrypted_wifi_escape(const char *sr, uint64_t now_ms)
{
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "up\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/carrier", "1\n");
    /* 0.0.0.0:22 (00000000:0016) LISTEN (" 0A ") */
    (void)w39_write_rel_fmt(
        sr, "/proc/net/tcp",
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000\n");
    /* RFC 5737 TEST-NET-1 documentation address (zero real LAN PII) */
    (void)w39_escape_emit_heartbeat(sr, "boot-nonce-w39", now_ms, "ssh-ed25519", "192.0.2.88");
}

static int read_rel_str(const char *sr, const char *rel, char *buf, size_t sz)
{
    char p[W39_PATH_MAX];
    if (w39_join_root(p, sizeof(p), sr, rel) != W39_OK) return -1;
    return w39_read_text(p, buf, sz, NULL);
}

/* Scenario 1: 15s Golden Rescue Window hard-locks peripheral & latches maintenance hold */
static int test_s01_golden_15s_window_intercept(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s01");
    bring_up_encrypted_wifi_escape(sr, 10000ULL);

    w39_escape_result_t res;
    /* At 3.2s and 14.999s, even with Wi-Fi escape UP, switching out of peripheral MUST fail! */
    int rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 3200, 10000ULL, 5000ULL, &res);
    CHECK_OK(rc == -EBUSY, "3.2s host switch must return -EBUSY");
    CHECK_OK(res.decision == W39_DECISION_DENY_GATE1_15S_WINDOW, "3.2s decision Gate1");
    CHECK_OK(res.xr_force_role_written == 2, "3.2s force_role locked to 2 (device)");

    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 14999, 10200ULL, 5000ULL, &res);
    CHECK_OK(rc == -EBUSY && res.decision == W39_DECISION_DENY_GATE1_15S_WINDOW, "14.999s still locked");

    /* Operator presses maintenance shell hold during 15s window -> stays locked even at 30s! */
    (void)w39_write_rel_fmt(sr, "/data/local/tmp/.typec_rescue_hold", "1\n");
    rc = w39_escape_request_switch(sr, W39_PORT_DRP, 30000, 11000ULL, 5000ULL, &res);
    CHECK_OK(rc == -EBUSY && res.decision == W39_DECISION_DENY_RESCUE_HOLD, "rescue hold blocks switch at 30s");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S01_GOLDEN_15S_WINDOW_INTERCEPT\n");
    return 0;
}

/* Scenario 2: Gate 2 pre-switch encrypted Wi-Fi escape hatch validation (reject & allow) */
static int test_s02_pre_switch_wifi_escape_gate(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s02");

    w39_escape_result_t res;
    /* 1) wlan0 down -> reject */
    int rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ENETUNREACH && res.decision == W39_DECISION_DENY_GATE2_WIRELESS_DOWN, "wlan0 down rejected");

    /* 2) wlan0 up + IP, but loopback-only listener -> reject */
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "up\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/carrier", "1\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wlan0.addr", "192.0.2.88\n");
    (void)w39_write_rel_fmt(
        sr, "/proc/net/tcp",
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000\n");
    rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ENETUNREACH && res.decision == W39_DECISION_DENY_GATE2_NO_ENC_PORT, "loopback ssh rejected");

    /* 3) LAN SSH port listening, but stale heartbeat (age = 9000ms > 5000ms) -> reject */
    bring_up_encrypted_wifi_escape(sr, 11000ULL);
    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ETIMEDOUT && res.decision == W39_DECISION_DENY_GATE2_HB_STALE_BAD, "stale hb rejected");

    /* 4) Tampered heartbeat MAC -> reject */
    (void)w39_write_rel_fmt(
        sr, "/data/vendor/dijun/escape_hatch/heartbeat.json",
        "{\"encrypted\":1,\"hb_mono_ms\":19800,\"cipher\":\"ssh-ed25519\","
        "\"lan_ip\":\"192.0.2.88\",\"mac_hex\":\"deadbeefcafebabe\"}\n");
    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == -ETIMEDOUT && !res.liveness.hb_mac_valid, "forged mac rejected");

    /* 5) Fresh authenticated encrypted heartbeat -> ALLOW switch to 90W PD fastchg & OTG host! */
    bring_up_encrypted_wifi_escape(sr, 19800ULL);
    rc = w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 18000, 20000ULL, 5000ULL, &res);
    CHECK_OK(rc == W39_OK && res.decision == W39_DECISION_ALLOW_SWITCH, "fresh escape allows pd_fastchg");
    CHECK_OK(res.xr_force_role_written == 0, "pd_fastchg sets force_role=0 (DRP)");

    rc = w39_escape_request_switch(sr, W39_PORT_HOST_OTG, 18500, 20200ULL, 5000ULL, &res);
    CHECK_OK(rc == W39_OK && res.xr_force_role_written == 1, "host OTG sets force_role=1 (host)");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S02_PRE_SWITCH_WIFI_ESCAPE_REJECT_AND_ALLOW\n");
    return 0;
}

/* Scenario 3: Wireless escape loss > 20s triggers 500mA cutoff + DWC3 peripheral fallback */
static int test_s03_escape_loss_20s_auto_fallback(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s03");
    bring_up_encrypted_wifi_escape(sr, 30000ULL);
    (void)w39_write_rel_fmt(sr, "/config/usb_gadget/dijun/UDC", "\n");

    w39_escape_result_t eres;
    CHECK_OK(w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 25000, 30000ULL, 5000ULL, &eres) == W39_OK,
             "enter pd_fastchg");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_FAST90W;
    cfg.requested_max_ma = 16200;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = 5000ULL;
    cfg.escape_watchdog_timeout_ms = 20000ULL;
    cfg.enable_escape_watchdog = true;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "guard init");

    w39_guard_snapshot_t snap;
    CHECK_OK(w39_guard_step(&ctx, 26000, 31000ULL, &snap) == W39_OK, "step online");
    CHECK_OK(snap.eff_ichg_ma == 0 && snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA &&
             snap.xr_force_role == 0, "90W active while escape online");

    /* Drop Wi-Fi link at t=32,000ms */
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 32000ULL, &snap) == W39_OK, "step loss start t=32s");
    CHECK_OK(snap.xr_force_role == 0, "grace period start");

    /* At t=51,500ms (lost 19.5s <= 20.0s), still inside 20s grace */
    CHECK_OK(w39_guard_step(&ctx, 46500, 51500ULL, &snap) == W39_OK, "step lost 19.5s");
    CHECK_OK((snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) == 0, "not tripped at 19.5s");

    /* At t=52,100ms (lost 20.1s > 20.0s), Gate 3 watchdog trips! */
    CHECK_OK(w39_guard_step(&ctx, 47100, 52100ULL, &snap) == W39_OK, "step lost 20.1s");
    CHECK_OK((snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) != 0, "20s escape fuse tripped");
    CHECK_OK(snap.eff_iin_ma == 500 && snap.eff_ichg_ma == 500 && snap.eff_wired_chg_ua == 500000,
             "sc8585 throttled to 5V/500mA");
    CHECK_OK(snap.xr_force_role == 2 && snap.port_mode == W39_PORT_PERIPHERAL,
             "DWC3 switched back to peripheral");

    char udc_buf[64] = {0};
    CHECK_OK(read_rel_str(sr, "/config/usb_gadget/dijun/UDC", udc_buf, sizeof(udc_buf)) == W39_OK &&
             strcmp(udc_buf, "e1ac0000.dwc3") == 0, "ConfigFS UDC rebound for ttyACM0/hdc");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S03_ESCAPE_LOSS_20S_AUTO_FALLBACK\n");
    return 0;
}

/* Scenario 4: Smooth 45C skin tier + extreme charger_therm >=60C fallback NEVER kicks USB role */
static int test_s04_overtemp_45c_instant_500ma(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s04");
    bring_up_encrypted_wifi_escape(sr, 40000ULL);
    (void)w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 25000, 40000ULL, 5000ULL, NULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_FAST90W;
    cfg.requested_max_ma = 16200;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s04");

    w39_guard_snapshot_t snap;
    CHECK_OK(w39_guard_step(&ctx, 26000, 40500ULL, &snap) == W39_OK &&
             snap.eff_ichg_ma == 0 && snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA,
             "90W baseline");

    /* 45.0C skin temp enters smooth 500000 uA tier with wired_ctrl_limit=0 and keeps USB role=0 */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "450\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 41000ULL, &snap) == W39_OK, "step 45C");
    CHECK_OK(snap.eff_wired_chg_ua == 500000 && snap.eff_wired_ctrl_lvl == 0 &&
             snap.eff_iin_ma == 0 && snap.eff_ichg_ma == 0, "smooth 500mA tier on 45C");
    CHECK_OK(snap.xr_force_role == 0 && snap.port_mode == W39_PORT_PD_FASTCHG,
             "45C thermal MUST NOT kick USB role");

    /* Extreme board hotspot charger_therm=60.5C triggers 500mA safe fallback, still NEVER kicks USB */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "320\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/temp", "60500\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 41500ULL, &snap) == W39_OK, "step charger_therm 60.5C");
    CHECK_OK((snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) != 0, "60C board fuse active");
    CHECK_OK(snap.eff_iin_ma == 500 && snap.eff_ichg_ma == 500 && snap.eff_wired_chg_ua == 500000 &&
             snap.eff_wired_ctrl_lvl == 15 && snap.xr_force_role == 0,
             "60C board fallback clamps 500mA without kicking USB role");

    char iin_buf[64] = {0};
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", iin_buf, sizeof(iin_buf)) == W39_OK &&
             strcmp(iin_buf, "dijun_pd_guard buck 500") == 0, "voter string verified (no shell/mtbf)");

    /* Hysteresis check: at 57.0C still throttled; at 55.0C clears latch & restores 22000000 uA */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/temp", "57000\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 42000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) != 0, "57C holds board hysteresis");

    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/temp", "55000\n");
    CHECK_OK(w39_guard_step(&ctx, 30000, 42500ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_TEMP_43C_THROTTLE_500MA) == 0 &&
             snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA && snap.eff_iin_ma == 0,
             "55C clears board latch & releases buck voter to 0");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S04_OVERTEMP_SMOOTH_AND_BOARD_60C_NO_USB_KICK\n");
    return 0;
}

/* Scenario 5: JEITA disaster hot (>=55C), cold (<=-10C), and OVP (>=4650mV) independent cutoffs */
static int test_s05_jeita_extreme_cutoff_and_recovery(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s05");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 2000;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s05");
    w39_guard_snapshot_t snap;

    /* 1) 55.5C JEITA cell hot cutoff (charge_enable=0, input_suspend=0) */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "555\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 50000ULL, &snap) == W39_OK, "step 55.5C");
    CHECK_OK((snap.active_fuses & W39_FUSE_JEITA_CRITICAL_CUTOFF) != 0, "JEITA hot fuse");
    CHECK_OK(snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0, "cell hot pauses charge without input_suspend");

    /* Recover at 52.0C */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "520\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 51000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1, "recover 52C");

    /* 2) -5.0C does NOT trip cold cutoff; -10.5C trips & -7.0C recovers */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-50\n");
    CHECK_OK(w39_guard_step(&ctx, 26500, 51500ULL, &snap) == W39_OK && snap.eff_charge_enable == 1, "-5C allowed");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-105\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 52000ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0, "-10.5C cutoff");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-70\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 53000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1, "-7C recover");

    /* 3) Battery OVP alarm 4660mV cutoff (charge_enable=0, input_suspend=1) */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4660000\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 54000ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 1, "4660mV OVP cutoff + input_suspend=1");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S05_JEITA_EXTREME_COLD_HOT_OVP_CUTOFF\n");
    return 0;
}

/* Scenario 6: Wireless FOD fault-injection emergency stop (stale fod_status ignored) */
static int test_s06_wireless_fod_emergency_stop(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s06");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "70\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 2000;
    cfg.revchg_request = 1; /* Request 10W wireless reverse TX */

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s06");
    w39_guard_snapshot_t snap;

    /* R4P10 P1-02: CLI revchg MUST respect wireless RX mutual exclusion (wireless/online==1 blocks TX) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/wireless/wireless_master/fod_status", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 59500ULL, &snap) == W39_OK, "revchg blocked while wireless RX online");
    CHECK_OK(snap.eff_revchg_mode == 0 && (snap.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) != 0 &&
             snap.fod_detected == 0,
             "P1-02: CLI revchg blocked when wireless RX online & stale fod_status ignored");

    /* Remove wireless RX pad -> 10W revchg starts cleanly */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 60000ULL, &snap) == W39_OK, "revchg normal start");
    CHECK_OK(snap.eff_revchg_mode == 1 && snap.eff_wls_rx_sleep == 0 && snap.fod_detected == 0,
             "10W revchg enabled cleanly when wireless RX offline & stale fod_status ignored");

    /* Inject FOD via escape_hatch test hook while wireless RX pad appears */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 61000ULL, &snap) == W39_OK, "step FOD fault");
    CHECK_OK((snap.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) != 0, "FOD fuse tripped");
    CHECK_OK(snap.eff_revchg_mode == 0 && snap.eff_wls_rx_sleep == 1 && snap.eff_wls_ctrl_lvl == 15,
             "instant reverse TX shutoff + RX sleep + wls_ctrl_limit=15");

    /* FOD stays latched while pad/coil still reports online=1 even if hook momentarily clears */
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 62000ULL, &snap) == W39_OK && snap.eff_revchg_mode == 0,
             "FOD stays latched while wireless pad still present");

    /* Pad/foreign object physically removed (wireless/online = 0) -> FOD latch clears */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 63000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) == 0 && snap.eff_revchg_mode == 1,
             "FOD clears after pad removal");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S06_WIRELESS_FOD_EMERGENCY_STOP_REVCHG_AND_RX\n");
    return 0;
}

/* Scenario 7: 10W Wireless Reverse Charge safety interlocks (SOC < 25%, USB online, temp >= 43C) */
static int test_s07_revchg_interlocks(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s07");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 1000;
    cfg.revchg_request = 1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s07");
    w39_guard_snapshot_t snap;

    /* 1) USB online == 1 -> reverse charge blocked */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "80\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 70000ULL, &snap) == W39_OK &&
             snap.eff_revchg_mode == 0 && (snap.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) != 0,
             "revchg blocked when USB online");

    /* 2) USB unplugged, but SOC = 22% (< 25%) -> reverse charge blocked */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "22\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 71000ULL, &snap) == W39_OK && snap.eff_revchg_mode == 0,
             "revchg blocked when SOC < 25%");

    /* 3) SOC = 60%, USB = 0, charger_therm = 47C hotspot (skin 31.5C) -> reverse charge allowed */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/temp", "47000\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 72000ULL, &snap) == W39_OK && snap.eff_revchg_mode == 1,
             "revchg allowed when SOC=60%, USB=0 & charger_therm=47C");

    /* 4) Skin/cell temp >= 45.0C -> reverse charge blocked with 0x20 fuse */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "450\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 73000ULL, &snap) == W39_OK &&
             snap.eff_revchg_mode == 0 && (snap.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) != 0,
             "revchg blocked when skin/cell >= 45.0C");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S07_REVCHG_LOW_SOC_AND_USB_INTERLOCKS\n");
    return 0;
}

/* Scenario 8: DP-1 4K60 80% Bypass Stop-Charge Interlock (75%..80% hysteresis, VBUS stays active) */
static int test_s08_bypass80_dp_interlock(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s08");
    bring_up_encrypted_wifi_escape(sr, 80000ULL);
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "connected\n");
    (void)w39_escape_request_switch(sr, W39_PORT_DP_ALTMODE, 25000, 80000ULL, 5000ULL, NULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_AUTO;
    cfg.requested_max_ma = 3000;
    cfg.revchg_request = 0;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s08");
    w39_guard_snapshot_t snap;

    /* At SOC=78%, still charging toward 80% */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "78\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 81000ULL, &snap) == W39_OK &&
             snap.dp_connected == 1 && snap.eff_charge_enable == 1 &&
             snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON, "78% charging with smart_chg armed");

    /* Reach SOC=80% -> stop cell charging (charge_enable=0), keep VBUS board power (input_suspend=0)! */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "80\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 82000ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0 &&
             (snap.active_fuses & W39_FUSE_BYPASS80_STOP_CHARGE) != 0,
             "80% bypass pauses cell charge while keeping VBUS active");

    /* At SOC=76% (inside 75..79% hysteresis band) -> stays paused */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "76\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 83000ULL, &snap) == W39_OK && snap.eff_charge_enable == 0,
             "76% holds bypass pause");

    /* At SOC=74% (<75%) -> resumes charging */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "74\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 84000ULL, &snap) == W39_OK && snap.eff_charge_enable == 1,
             "74% resumes charging");

    CHECK_OK(snap.card0_fd_violations == 0, "zero /dev/dri/card0 FDs opened");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S08_BYPASS_80_PERCENT_STOP_CHARGE_DP_INTERLOCK\n");
    return 0;
}

/* Scenario 9: Early initramfs preload UDC=="configured" refusal & kill-switch bypass */
static int test_s09_early_preload_udc_and_killswitch(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s09");

    /* 1) Clean pre-Gadget initramfs (UDC="not attached") -> allowed & locks peripheral */
    w39_escape_result_t res;
    int rc = w39_escape_early_preload_gate(sr, 1200, &res);
    CHECK_OK(rc == W39_OK && res.xr_force_role_written == 2, "pre-Gadget early gate PASS");

    /* 2) UDC already "configured" -> MUST refuse with W39_ERR_UDC_CONFIGURED (3) */
    (void)w39_write_rel_fmt(sr, "/sys/class/udc/e1ac0000.dwc3/state", "configured\n");
    rc = w39_escape_early_preload_gate(sr, 35000, &res);
    CHECK_OK(rc == W39_ERR_UDC_CONFIGURED, "late PD preload refused when UDC configured");

    /* 3) Kill-switch present -> returns W39_ERR_KILLSWITCH_ACTIVE (10) & locks peripheral */
    (void)w39_write_rel_fmt(sr, "/data/vendor/disable_w39_fastchg_otg", "1\n");
    rc = w39_escape_early_preload_gate(sr, 1500, &res);
    CHECK_OK(rc == W39_ERR_KILLSWITCH_ACTIVE && res.decision == W39_DECISION_DENY_KILLSWITCH,
             "kill-switch safely bypasses preload");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S09_EARLY_PRELOAD_UDC_CONFIGURED_AND_KILLSWITCH\n");
    return 0;
}

/* Scenario 10: 4-thread TSan concurrency storm + hardware watchdog keepalive + Magic Close + FD leak check */
typedef struct {
    w39_guard_ctx_t *ctx;
    const char *sr;
    int loops;
} tsan_arg_t;

static void *tsan_worker_guard_steps(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        w39_guard_snapshot_t s;
        (void)w39_guard_step(a->ctx, 25000 + i * 100, 100000ULL + (uint64_t)i * 250ULL, &s);
    }
    return NULL;
}

static void *tsan_worker_sensor_mutations(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        int temp = (i % 5 == 0) ? 455 : 325;
        int cap = 72 + (i % 12);
        (void)w39_write_rel_fmt(a->sr, "/sys/class/power_supply/battery/temp", "%d\n", temp);
        (void)w39_write_rel_fmt(a->sr, "/sys/class/power_supply/battery/capacity", "%d\n", cap);
    }
    return NULL;
}

static void *tsan_worker_escape_heartbeats(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        uint64_t t = 100000ULL + (uint64_t)i * 250ULL;
        (void)w39_escape_emit_heartbeat(a->sr, "tsan-nonce", t, "chacha20-poly1305", "192.0.2.99");
        w39_escape_result_t r;
        (void)w39_escape_request_switch(a->sr, (i % 2 == 0) ? W39_PORT_PD_FASTCHG : W39_PORT_DRP,
                                        25000 + i * 100, t, 5000ULL, &r);
    }
    return NULL;
}

static void *tsan_worker_snapshot_readers(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < a->loops; ++i) {
        w39_guard_snapshot_t s;
        (void)w39_guard_get_snapshot(a->ctx, &s);
    }
    return NULL;
}

static int test_s10_concurrent_tsan_storm_and_watchdog(void)
{
    uint32_t fds_before = w39_count_open_fds();
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s10");
    bring_up_encrypted_wifi_escape(sr, 100000ULL);

    char wdt_file[W39_PATH_MAX];
    snprintf(wdt_file, sizeof(wdt_file), "%s/dev/watchdog0", sr);
    (void)w39_write_text_direct(wdt_file, "0", 1);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    snprintf(cfg.watchdog_path, sizeof(cfg.watchdog_path), "%s", wdt_file);
    cfg.policy = W39_CHG_POLICY_FAST90W;
    cfg.requested_max_ma = 12000;
    cfg.revchg_request = 0;
    cfg.magic_close_on_shutdown = true;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s10");

    tsan_arg_t arg = { .ctx = &ctx, .sr = sr, .loops = 60 };
    pthread_t th[4];
    CHECK_OK(pthread_create(&th[0], NULL, tsan_worker_guard_steps, &arg) == 0, "th0");
    CHECK_OK(pthread_create(&th[1], NULL, tsan_worker_sensor_mutations, &arg) == 0, "th1");
    CHECK_OK(pthread_create(&th[2], NULL, tsan_worker_escape_heartbeats, &arg) == 0, "th2");
    CHECK_OK(pthread_create(&th[3], NULL, tsan_worker_snapshot_readers, &arg) == 0, "th3");

    for (int i = 0; i < 4; ++i) {
        CHECK_OK(pthread_join(th[i], NULL) == 0, "join");
    }

    w39_guard_snapshot_t final_snap;
    CHECK_OK(w39_guard_shutdown(&ctx, &final_snap) == W39_OK, "graceful shutdown");
    CHECK_OK(final_snap.watchdog_pet_count >= 60, "watchdog petted on every step");
    CHECK_OK(final_snap.xr_force_role == 2 && final_snap.eff_ichg_ma == 500,
             "shutdown restored 5V/500mA + peripheral");
    CHECK_OK(final_snap.card0_fd_violations == 0 && w39_audit_card0_fds() == 0, "card0_fds == 0");

    char wdt_val[16] = {0};
    CHECK_OK(w39_read_text(wdt_file, wdt_val, sizeof(wdt_val), NULL) == W39_OK &&
             strcmp(wdt_val, "V") == 0, "watchdog Magic Close 'V' written on clean shutdown");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);

    uint32_t fds_after = w39_count_open_fds();
    CHECK_OK(fds_before == fds_after, "zero FD leaks across 4-thread storm");
    printf("  [PASS] S10_CONCURRENT_TSAN_STORM_AND_WATCHDOG_FAILSAFE (fds=%u->%u, fd_delta=0, card0_fds=0)\n",
           fds_before, fds_after);
    return 0;
}

static int assert_voter_clean(const char *sr, const char *rel)
{
    char p[W39_PATH_MAX];
    char buf[128] = {0};
    CHECK_OK(w39_join_root(p, sizeof(p), sr, rel) == W39_OK, "join voter rel");
    CHECK_OK(w39_read_text(p, buf, sizeof(buf), NULL) == W39_OK, "read voter rel");
    CHECK_OK(strstr(buf, "shell") == NULL && strstr(buf, "mtbf") == NULL && strstr(buf, "MTBF") == NULL,
             "voter must never contain shell/mtbf");
    CHECK_OK(strncmp(buf, "dijun_pd_guard ", 15) == 0 || strncmp(buf, "dijun_escape ", 13) == 0,
             "voter must strictly be dijun_pd_guard or dijun_escape");
    return 0;
}

/* Scenario 11: Dual-path e1ac0000.xr_usb preference + e1890000 fallback + ConfigFS acm.usb0/ffs.dijunhdc & f1/f2 */
static int test_s11_xr_usb_dual_probe_and_gadget_links(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s11");
    bring_up_encrypted_wifi_escape(sr, 50000ULL);

    /* 1) Both e1ac0000 and e1890000 present -> MUST write ONLY e1ac0000 and leave e1890000 untouched */
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "2\n");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_FALLBACK, "9\n");

    char p_fn_acm[W39_PATH_MAX], p_fn_ffs[W39_PATH_MAX], p_cfg[W39_PATH_MAX];
    char p_ln_acm[W39_PATH_MAX], p_ln_ffs[W39_PATH_MAX];
    (void)w39_join_root(p_fn_acm, sizeof(p_fn_acm), sr, "/config/usb_gadget/dijun/functions/acm.usb0/port_num");
    (void)w39_join_root(p_fn_ffs, sizeof(p_fn_ffs), sr, "/config/usb_gadget/dijun/functions/ffs.dijunhdc/ready");
    (void)w39_write_text_atomic(p_fn_acm, "0\n", 2);
    (void)w39_write_text_atomic(p_fn_ffs, "1\n", 2);
    (void)w39_join_root(p_cfg, sizeof(p_cfg), sr, "/config/usb_gadget/dijun/configs/b.1/MaxPower");
    (void)w39_write_text_atomic(p_cfg, "500\n", 4);

    /* Case A: empty configs/b.1 -> enforce_peripheral_lock auto-links acm.usb0 and updates e1ac0000 */
    CHECK_OK(w39_escape_enforce_peripheral_lock(sr, W39_VOTER_ESCAPE, false) == W39_OK, "lock with primary path");
    bool has_acm = false, has_ffs = false;
    w39_gadget_probe_links(sr, &has_acm, &has_ffs);
    CHECK_OK(has_acm && !has_ffs, "auto-created acm.usb0 symlink when missing");

    /* Link ffs.dijunhdc as on live device */
    (void)w39_join_root(p_fn_ffs, sizeof(p_fn_ffs), sr, "/config/usb_gadget/dijun/functions/ffs.dijunhdc");
    (void)w39_join_root(p_ln_ffs, sizeof(p_ln_ffs), sr, "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc");
    CHECK_OK(symlink(p_fn_ffs, p_ln_ffs) == 0, "symlink ffs.dijunhdc");
    w39_gadget_probe_links(sr, &has_acm, &has_ffs);
    CHECK_OK(has_acm && has_ffs, "detected live acm.usb0 + ffs.dijunhdc");

    w39_escape_result_t eres;
    CHECK_OK(w39_escape_request_switch(sr, W39_PORT_PD_FASTCHG, 20000, 50000ULL, 5000ULL, &eres) == W39_OK,
             "switch fastchg on e1ac0000");

    char p_pri[W39_PATH_MAX], p_fb[W39_PATH_MAX], v_pri[32] = {0}, v_fb[32] = {0};
    (void)w39_join_root(p_pri, sizeof(p_pri), sr, W39_XR_USB_FORCE_ROLE_PRIMARY);
    (void)w39_join_root(p_fb, sizeof(p_fb), sr, W39_XR_USB_FORCE_ROLE_FALLBACK);
    CHECK_OK(w39_read_text(p_pri, v_pri, sizeof(v_pri), NULL) == W39_OK && strcmp(v_pri, "0") == 0,
             "e1ac0000.xr_usb/force_role written 0");
    CHECK_OK(w39_read_text(p_fb, v_fb, sizeof(v_fb), NULL) == W39_OK && strcmp(v_fb, "9") == 0,
             "e1890000.xr_usb/force_role untouched when e1ac0000 exists");

    /* Case B: legacy f1 + f2 links -> preserved without creating duplicate acm.usb0 */
    (void)w39_join_root(p_ln_acm, sizeof(p_ln_acm), sr, "/config/usb_gadget/dijun/configs/b.1/acm.usb0");
    (void)unlink(p_ln_acm);
    (void)unlink(p_ln_ffs);
    char p_f1[W39_PATH_MAX], p_f2[W39_PATH_MAX];
    (void)w39_join_root(p_fn_acm, sizeof(p_fn_acm), sr, "/config/usb_gadget/dijun/functions/acm.usb0");
    (void)w39_join_root(p_f1, sizeof(p_f1), sr, "/config/usb_gadget/dijun/configs/b.1/f1");
    (void)w39_join_root(p_f2, sizeof(p_f2), sr, "/config/usb_gadget/dijun/configs/b.1/f2");
    CHECK_OK(symlink(p_fn_acm, p_f1) == 0 && symlink(p_fn_ffs, p_f2) == 0, "symlink f1+f2");
    CHECK_OK(w39_escape_enforce_peripheral_lock(sr, W39_VOTER_ESCAPE, false) == W39_OK, "lock with f1+f2");
    w39_gadget_probe_links(sr, &has_acm, &has_ffs);
    CHECK_OK(has_acm && has_ffs && !w39_rel_exists(sr, "/config/usb_gadget/dijun/configs/b.1/acm.usb0"),
             "f1+f2 honored without duplicate acm.usb0");

    /* 2) Remove e1ac0000 -> fallback cleanly reads/writes e1890000 */
    (void)unlink(p_pri);
    CHECK_OK(w39_escape_enforce_peripheral_lock(sr, W39_VOTER_ESCAPE, false) == W39_OK, "lock fallback");
    CHECK_OK(w39_read_text(p_fb, v_fb, sizeof(v_fb), NULL) == W39_OK && strcmp(v_fb, "2") == 0,
             "fallback e1890000 written 2 when e1ac0000 missing");

    (void)remove_tree_recursive(sr);
    printf("  [PASS] S11_XR_USB_E1AC0000_DUAL_PROBE_AND_GADGET_LINKS\n");
    return 0;
}

/* Scenario 12: --mode drp-daily full lifecycle, faults, graceful wireless-loss & strict option */
static int test_s12_drp_daily_lifecycle_and_safety(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s12");
    /* Use ONLY live e1ac0000 path to ensure zero dependency on e1890000 */
    char p_fb[W39_PATH_MAX];
    (void)w39_join_root(p_fb, sizeof(p_fb), sr, W39_XR_USB_FORCE_ROLE_FALLBACK);
    (void)unlink(p_fb);
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "2\n");
    bring_up_encrypted_wifi_escape(sr, 100000ULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = 12000;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = 5000ULL;
    cfg.escape_watchdog_timeout_ms = 20000ULL;
    cfg.drp_wireless_loss_action = W39_DRP_WLOSS_SAFE_500MA;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init drp-daily");
    w39_guard_snapshot_t snap;

    /* 1) Inside 15s golden window -> force_role=2 + 500mA */
    CHECK_OK(w39_guard_step(&ctx, 10000, 100000ULL, &snap) == W39_OK, "drp-daily 10s");
    CHECK_OK(snap.xr_force_role == 2 && snap.eff_ichg_ma == 500 &&
             (snap.active_fuses & W39_FUSE_RESCUE_WINDOW_PERIPHERAL) != 0,
             "drp-daily <15s locks force_role=2 & 500mA");

    /* 2) Past 15s + killswitch present -> stays force_role=2 & 500mA */
    (void)w39_write_rel_fmt(sr, "/data/vendor/disable_w39_fastchg_otg", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 20000, 100500ULL, &snap) == W39_OK, "drp-daily killswitch");
    CHECK_OK(snap.xr_force_role == 2 && snap.eff_ichg_ma == 500, "killswitch blocks drp release");
    char p_ks[W39_PATH_MAX];
    (void)w39_join_root(p_ks, sizeof(p_ks), sr, "/data/vendor/disable_w39_fastchg_otg");
    (void)unlink(p_ks);

    /* 3) Past 15s + clean + no killswitch -> auto-releases e1ac0000 force_role=0 DRP & buck voter 0 */
    CHECK_OK(w39_guard_step(&ctx, 21000, 101000ULL, &snap) == W39_OK, "drp-daily release");
    int hw_role = -1;
    CHECK_OK(snap.xr_force_role == 0 && snap.port_mode == W39_PORT_DRP &&
             snap.eff_ichg_ma == 0 && snap.eff_iin_ma == 0 &&
             snap.eff_wired_chg_ua == 12000000 &&
             w39_read_xr_force_role(sr, &hw_role) == W39_OK && hw_role == 0,
             "drp-daily releases force_role=0 on e1ac0000");
    CHECK_OK(assert_voter_clean(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit") == 0, "voter iin");
    CHECK_OK(assert_voter_clean(sr, "/sys/class/xm_power/charger/charge_interface/ichg_limit") == 0, "voter ichg");

    /* 4) 43.0C smooth skin curve (2.6A, wired_ctrl_limit=0) NEVER kicks USB role */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "430\n");
    CHECK_OK(w39_guard_step(&ctx, 22000, 101500ULL, &snap) == W39_OK &&
             snap.eff_wired_chg_ua == 2600000 && snap.eff_wired_ctrl_lvl == 0 &&
             snap.xr_force_role == 0 && snap.eff_ichg_ma == 0,
             "drp-daily 43.0C smooth 2.6A without kicking USB");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "320\n");
    CHECK_OK(w39_guard_step(&ctx, 23000, 102000ULL, &snap) == W39_OK &&
             snap.xr_force_role == 0 && snap.eff_wired_chg_ua == 12000000,
             "drp-daily thermal recovery restores requested max");

    /* 5) Connector anti-burn 65.5C cutoff sets input_suspend=1 WITHOUT kicking USB role */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "65500\n");
    CHECK_OK(w39_guard_step(&ctx, 24000, 102500ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 1 && snap.xr_force_role == 0,
             "drp-daily conn 65.5C cutoff keeps USB role intact");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "32000\n");
    CHECK_OK(w39_guard_step(&ctx, 25000, 103000ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 1 && snap.eff_input_suspend == 0,
             "drp-daily conn recovery");

    /* 6) Wireless FOD fault-injection emergency stop */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 103500ULL, &snap) == W39_OK &&
             snap.eff_wls_rx_sleep == 1 && snap.eff_wls_ctrl_lvl == 15 &&
             (snap.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) != 0,
             "drp-daily FOD emergency stop");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 27000, 104000ULL, &snap) == W39_OK, "clear FOD");

    /* 7) DP-1 80% bypass stop-charge */
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "connected\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "82\n");
    CHECK_OK(w39_guard_step(&ctx, 28000, 104500ULL, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0 &&
             snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON,
             "drp-daily DP-1 80% bypass stop-charge");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "65\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    w39_guard_destroy(&ctx);

    /* 8) Opt-in enable_escape_watchdog: graceful safe500 keeps force_role=0 + 500mA */
    cfg.enable_escape_watchdog = true;
    cfg.drp_wireless_loss_action = W39_DRP_WLOSS_SAFE_500MA;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init drp-daily opt-in wdt");
    CHECK_OK(w39_guard_step(&ctx, 28500, 104800ULL, &snap) == W39_OK, "opt-in wdt online");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 29000, 105000ULL, &snap) == W39_OK && snap.eff_ichg_ma == 0,
             "drp-daily wireless loss grace start");
    CHECK_OK(w39_guard_step(&ctx, 50000, 126000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) != 0 &&
             snap.eff_ichg_ma == 500 && snap.eff_wired_ctrl_lvl == 15 && snap.xr_force_role == 0,
             "drp-daily safe500 clamps 500mA while preserving DRP");
    /* Recover wireless escape -> restores buck voter 0 & requested max */
    bring_up_encrypted_wifi_escape(sr, 126500ULL);
    CHECK_OK(w39_guard_step(&ctx, 51000, 127000ULL, &snap) == W39_OK &&
             snap.eff_ichg_ma == 0 && snap.eff_wired_chg_ua == 12000000 && snap.xr_force_role == 0,
             "drp-daily wireless return restores full rate");
    w39_guard_destroy(&ctx);

    /* 9) Strict option W39_DRP_WLOSS_LOCK_PERIPHERAL + opt-in wdt -> locks force_role=2 + 500mA */
    cfg.drp_wireless_loss_action = W39_DRP_WLOSS_LOCK_PERIPHERAL;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init drp-daily strict");
    CHECK_OK(w39_guard_step(&ctx, 52000, 127500ULL, &snap) == W39_OK && snap.xr_force_role == 0,
             "strict drp-daily releases DRP");
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 53000, 128000ULL, &snap) == W39_OK, "strict loss start");
    CHECK_OK(w39_guard_step(&ctx, 74000, 149000ULL, &snap) == W39_OK &&
             snap.xr_force_role == 2 && snap.eff_ichg_ma == 500,
             "strict drp-daily locks force_role=2 + 500mA after 20s");
    CHECK_OK(snap.card0_fd_violations == 0 && w39_audit_card0_fds() == 0, "card0_fds == 0");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S12_DRP_DAILY_LIFECYCLE_AND_SAFETY\n");
    return 0;
}

/* Scenario 13 (Case #1): Daily drp-daily without heartbeat for 30s+ stays full 90W + dedup writes */
static int test_s13_daily_drp_no_hb_30s_full_90w(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s13");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "2\n");
    /* Ensure wlan0 is down and NO heartbeat exists */
    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "60\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "300\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "31000\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA; /* 16200 */
    cfg.revchg_request = -1;
    cfg.enable_escape_watchdog = false;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s13");
    w39_guard_snapshot_t snap;

    for (int step = 0; step <= 16; ++step) {
        int64_t up_ms = 20000 + step * 2000;
        uint64_t now_ms = 20000ULL + (uint64_t)step * 2000ULL; /* spans 32s (>30s) */
        CHECK_OK(w39_guard_step(&ctx, up_ms, now_ms, &snap) == W39_OK, "step s13");
        CHECK_OK(snap.active_fuses == 0U, "no fuses active during 30s+ daily without hb");
        CHECK_OK(snap.xr_force_role == 0 && snap.port_mode == W39_PORT_DRP, "DRP active");
        CHECK_OK(snap.eff_iin_ma == 0 && snap.eff_ichg_ma == 0, "buck voters released to 0");
        CHECK_OK(snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA, "wired_chg_curr == 22000000");
        CHECK_OK(snap.eff_wired_ctrl_lvl == 0 && snap.eff_wls_ctrl_lvl == 0, "ctrl limits == 0");
        CHECK_OK(snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_OFF, "smart_chg == 0x00500010");
        CHECK_OK(snap.eff_charge_enable == 1 && snap.eff_input_suspend == 0, "charging enabled");
    }

    char buf[128] = {0};
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "dijun_pd_guard buck 0") == 0, "sysfs iin_limit == dijun_pd_guard buck 0");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charge_interface/ichg_limit", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "dijun_pd_guard buck 0") == 0, "sysfs ichg_limit == dijun_pd_guard buck 0");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "22000000") == 0, "sysfs wired_chg_curr == 22000000");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "0") == 0, "sysfs wired_ctrl_limit == 0");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "0") == 0, "sysfs wireless_ctrl_limit == 0");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/smart_charge/smart_chg", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "5242896") == 0, "sysfs smart_chg == 0x00500010 (5242896)");

    /* Verify deduplicated sysfs write: overwrite mock with sentinel; steady step MUST NOT rewrite */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", "SENTINEL\n");
    CHECK_OK(w39_guard_step(&ctx, 56000, 56000ULL, &snap) == W39_OK, "steady step dedup");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "SENTINEL") == 0, "steady-state iin_limit write deduplicated");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S13_DAILY_DRP_NO_HB_30S_FULL_90W_AND_DEDUP\n");
    return 0;
}

/* Scenario 14 (Case #2): Dual-mode switch (unattended_mode 0 <-> 1 + charging_policy.conf priority) */
static int test_s14_dual_mode_unattended_and_priority(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s14");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "85\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s14");
    w39_guard_snapshot_t snap;

    /* 1) Default (unattended_mode absent) at SOC=85% -> stock 100% full charge */
    CHECK_OK(w39_guard_step(&ctx, 20000, 20000ULL, &snap) == W39_OK, "s14 daily default");
    CHECK_OK(snap.eff_cap_pct == 100 && !snap.eff_bypass_armed && !snap.eff_auto_bypass_active &&
             snap.eff_charge_enable == 1 && snap.eff_input_suspend == 0 &&
             snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_OFF,
             "default daily at 85% charges to 100% (0x00500010)");

    /* 2) unattended_mode=1 at SOC=85% -> automatic 80% bypass (0x00500011, VBUS stays on) */
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/unattended_mode", "1\n");
    CHECK_OK(w39_guard_step(&ctx, 22000, 22000ULL, &snap) == W39_OK, "s14 unattended=1");
    CHECK_OK(snap.unattended_mode == 1 && snap.eff_cap_pct == 80 && snap.eff_bypass_armed &&
             snap.eff_auto_bypass_active && snap.eff_charge_enable == 0 &&
             snap.eff_input_suspend == 0 && snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_ON,
             "unattended_mode=1 arms 80% bypass (0x00500011) without dropping VBUS");

    /* 3) Switch unattended_mode=0 -> immediately restores 100% full charge */
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/unattended_mode", "0\n");
    CHECK_OK(w39_guard_step(&ctx, 24000, 24000ULL, &snap) == W39_OK, "s14 unattended=0");
    CHECK_OK(snap.unattended_mode == 0 && snap.eff_cap_pct == 100 && !snap.eff_bypass_armed &&
             !snap.eff_auto_bypass_active && snap.eff_charge_enable == 1 &&
             snap.eff_input_suspend == 0 && snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_OFF,
             "unattended_mode=0 restores 100% (0x00500010)");

    /* 4) Priority check: charging_policy.conf explicit override beats unattended_mode=1 */
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/unattended_mode", "1\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/charging_policy.conf",
                            "charge_limit_pct=100\nbypass_80_enabled=0\n");
    CHECK_OK(w39_guard_step(&ctx, 26000, 26000ULL, &snap) == W39_OK, "s14 user override");
    CHECK_OK(snap.eff_cap_pct == 100 && !snap.eff_bypass_armed && snap.eff_charge_enable == 1 &&
             snap.eff_smart_chg_hex == W39_SMART_CHG_BYPASS80_OFF,
             "charging_policy.conf explicit override beats unattended_mode=1");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S14_DUAL_MODE_UNATTENDED_AND_POLICY_PRIORITY\n");
    return 0;
}

/* Scenario 15 (Case #3): charger_therm=47C hotspot isolation + 9-tier wired + hysteresis +
 *                        screen-ON [MONITOR-BAT] + wireless [MONITOR-WIRELESS] off/on + zero USB kick */
static int test_s15_hotspot_isolation_and_stock_thermal_curves(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s15");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "310\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "31500\n");
    /* Inject 47.0C charge-pump hotspot on charger_therm -> MUST be completely isolated! */
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/temp", "47000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/backlight/panel0-backlight/brightness", "0\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s15");
    w39_guard_snapshot_t snap;
    uint64_t t = 20000ULL;

    /* 1) charger_therm = 47.0C MUST NOT throttle or kick USB */
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK, "s15 hotspot");
    CHECK_OK(snap.charger_therm_dc == 470 && snap.skin_temp_dc == 315 &&
             snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA &&
             snap.eff_wired_ctrl_lvl == 0 && snap.eff_wls_ctrl_lvl == 0 &&
             snap.active_fuses == 0U && snap.xr_force_role == 0,
             "charger_therm=47.0C isolated: full 22A, zero fuse, zero USB kick");

    /* 2) Wired screen-OFF 9-tier ramp-up (skin driven by quiet_therm) */
    static const struct { int temp_mc; int exp_ua; } kWiredUp[] = {
        { 33000, 22000000 },
        { 35000, 12000000 },
        { 38500,  8000000 },
        { 40500,  6000000 },
        { 41500,  4200000 },
        { 43000,  2600000 },
        { 44500,  1000000 },
        { 45000,   500000 },
        { 46000,   300000 },
    };
    for (size_t i = 0; i < sizeof(kWiredUp) / sizeof(kWiredUp[0]); ++i) {
        t += 2000ULL;
        (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "%d\n", kWiredUp[i].temp_mc);
        CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK, "wired up step");
        CHECK_OK(snap.eff_wired_chg_ua == kWiredUp[i].exp_ua &&
                 snap.eff_wired_ctrl_lvl == 0 &&
                 snap.eff_iin_ma == 0 && snap.eff_ichg_ma == 0 &&
                 snap.xr_force_role == 0,
                 "wired screen-off 9-tier curve & zero USB kick");
    }

    /* 3) 1.0C hysteresis checks on cooldown */
    static const struct { int temp_mc; int exp_ua; } kWiredDown[] = {
        { 45500,   300000 }, /* inside 46.0 - 1.0C hysteresis -> hold 300k */
        { 45000,   500000 }, /* <= 45.0C -> drop to 500k */
        { 44500,   500000 }, /* inside 45.0 - 1.0C -> hold 500k */
        { 44000,  1000000 }, /* <= 44.0C -> drop to 1M */
        { 42500,  2600000 }, /* <= 43.5C -> drop to 2.6M (hold above 42.0C) */
        { 42000,  4200000 }, /* <= 42.0C -> drop to 4.2M */
        { 34000, 12000000 }, /* hold 12M above 33.4C */
        { 33400, 22000000 }, /* < 33.5C -> restore 22000000 */
    };
    for (size_t i = 0; i < sizeof(kWiredDown) / sizeof(kWiredDown[0]); ++i) {
        t += 2000ULL;
        (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "%d\n", kWiredDown[i].temp_mc);
        CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK, "wired down step");
        CHECK_OK(snap.eff_wired_chg_ua == kWiredDown[i].exp_ua &&
                 snap.eff_wired_ctrl_lvl == 0 && snap.xr_force_role == 0,
                 "wired 1.0C hysteresis cooldown");
    }

    /* 4) Wireless screen-OFF 12-tier curve [MONITOR-WIRELESS] */
    static const struct { int temp_mc; int exp_lvl; } kWlsOff[] = {
        { 37000,  0 }, { 37800,  1 }, { 38800,  2 }, { 39600,  3 },
        { 40200,  4 }, { 40600,  6 }, { 41200,  8 }, { 41800, 10 },
        { 42300, 11 }, { 42800, 12 }, { 43800, 14 }, { 44500, 15 },
    };
    for (size_t i = 0; i < sizeof(kWlsOff) / sizeof(kWlsOff[0]); ++i) {
        t += 2000ULL;
        (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "%d\n", kWlsOff[i].temp_mc);
        CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK, "wls off step");
        CHECK_OK(snap.eff_wls_ctrl_lvl == kWlsOff[i].exp_lvl && snap.xr_force_role == 0,
                 "wireless screen-off 12-tier curve");
    }

    /* 5) Screen ON (brightness > 0): [MONITOR-BAT] 7-tier OLED overlay + [MONITOR-WIRELESS] 11-tier */
    (void)w39_write_rel_fmt(sr, "/sys/class/backlight/panel0-backlight/brightness", "1024\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "32000\n");
    t += 2000ULL;
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.screen_on == 1 && snap.eff_wired_ctrl_lvl == 0 && snap.eff_wls_ctrl_lvl == 0,
             "screen-on cool baseline");

    static const struct { int temp_mc; int exp_wired_lvl; } kBatOn[] = {
        { 33900,  0 }, { 34000,  5 }, { 36000,  7 }, { 37500, 11 },
        { 38500, 12 }, { 40500, 14 }, { 44000, 15 },
    };
    for (size_t i = 0; i < sizeof(kBatOn) / sizeof(kBatOn[0]); ++i) {
        t += 2000ULL;
        (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "%d\n", kBatOn[i].temp_mc);
        CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK, "bat screen-on step");
        CHECK_OK(snap.eff_wired_ctrl_lvl == kBatOn[i].exp_wired_lvl && snap.xr_force_role == 0,
                 "wired screen-on [MONITOR-BAT] OLED overlay");
    }
    /* Screen-ON 1.0C hysteresis on wired_ctrl_limit */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "43500\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_wired_ctrl_lvl == 15,
             "screen-on 43.5C holds lvl 15");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "43000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_wired_ctrl_lvl == 14,
             "screen-on 43.0C drops to lvl 14");

    /* Reset cool then test wireless screen-ON 11-tier curve */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "32000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_wls_ctrl_lvl == 0,
             "wls screen-on reset");
    static const struct { int temp_mc; int exp_lvl; } kWlsOn[] = {
        { 37000,  0 }, { 37800,  5 }, { 38800,  6 }, { 39600,  7 },
        { 40200,  8 }, { 41200,  9 }, { 41800, 10 }, { 42300, 12 },
        { 42800, 13 }, { 43200, 14 }, { 44500, 15 },
    };
    for (size_t i = 0; i < sizeof(kWlsOn) / sizeof(kWlsOn[0]); ++i) {
        t += 2000ULL;
        (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "%d\n", kWlsOn[i].temp_mc);
        CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK, "wls on step");
        CHECK_OK(snap.eff_wls_ctrl_lvl == kWlsOn[i].exp_lvl && snap.xr_force_role == 0,
                 "wireless screen-on 11-tier curve");
    }

    /* 6) User power_tier_w cap takes min(thermal_ua, tier_cap_ua) */
    (void)w39_write_rel_fmt(sr, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "31000\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/charging_policy.conf", "power_cap_w=45\n");
    t += 2000ULL;
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_wired_chg_ua == 9000000, "power_cap_w=45 caps cool wired_chg_curr to 9000000 uA");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "41500\n");
    t += 2000ULL;
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_wired_chg_ua == 4200000, "thermal 4.2A takes min with 45W cap");

    CHECK_OK(snap.card0_fd_violations == 0 && w39_audit_card0_fds() == 0, "zero /dev/dri/card0 opens");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S15_HOTSPOT_ISOLATION_AND_STOCK_THERMAL_CURVES\n");
    return 0;
}

/* Scenario 16 (Case #4): wired_chg_curr cooldown from 500000 writes 22000000 (NEVER 0) */
static int test_s16_wired_curr_recovery_writes_22m_never_zero(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s16");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s16");
    w39_guard_snapshot_t snap;
    char buf[64] = {0};

    /* Heat skin to 45.0C -> wired_chg_curr == 500000 */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "450\n");
    CHECK_OK(w39_guard_step(&ctx, 20000, 20000ULL, &snap) == W39_OK, "s16 45C");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "500000") == 0, "45.0C writes 500000");

    /* Cool down below 33.5C (32.0C) -> MUST write 22000000 (NEVER 0!) */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "320\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "32000\n");
    CHECK_OK(w39_guard_step(&ctx, 22000, 22000ULL, &snap) == W39_OK, "s16 cool");
    CHECK_OK(snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA, "snapshot wired_chg_ua == 22000000");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "22000000") == 0 && strcmp(buf, "0") != 0,
             "sysfs wired_chg_curr recovers to 22000000, never 0");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S16_WIRED_CURR_RECOVERY_WRITES_22000000_NEVER_ZERO\n");
    return 0;
}

/* Scenario 17 (Case #5): Disaster bounds (-5C ok, -10.5C/55.5C cutoff, 4580mV ok, 4660mV->4540mV @42C
 *                        independent unlock, conn=65.5C cutoff) all without kicking USB role */
static int test_s17_disaster_bounds_and_independent_recovery(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s17");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s17");
    w39_guard_snapshot_t snap;
    uint64_t t = 20000ULL;

    /* 1) -5.0C does NOT interrupt stock low-temp buck charging */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-50\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "-5000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_charge_enable == 1 && snap.eff_input_suspend == 0 &&
             snap.active_fuses == 0U && snap.xr_force_role == 0,
             "-5.0C does not trip cold cutoff");

    /* 2) -10.5C triggers cold cutoff (input_suspend=0, USB intact), -8.0C holds, -7.0C recovers */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-105\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_JEITA_CRITICAL_CUTOFF) != 0 &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0 && snap.xr_force_role == 0,
             "-10.5C cold cutoff keeps USB & VBUS");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-80\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_charge_enable == 0,
             "-8.0C holds cold latch");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "-70\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_charge_enable == 1,
             "-7.0C recovers cold latch");

    /* 3) 55.5C cell hot cutoff (input_suspend=0, USB intact), 53.0C holds, 52.0C recovers */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "555\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 0 && snap.xr_force_role == 0,
             "55.5C cell hot cutoff keeps USB & VBUS");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "530\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_charge_enable == 0,
             "53.0C holds cell hot latch");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "520\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_charge_enable == 1,
             "52.0C recovers cell hot latch");

    /* 4) 4580mV FFC headroom does NOT false-trip OVP */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "420\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "42000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4580000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_charge_enable == 1 && snap.eff_input_suspend == 0 && snap.xr_force_role == 0,
             "4580mV does not false-trip OVP");

    /* 5) 4660mV trips OVP (charge_enable=0, input_suspend=1, USB intact); 4540mV at 42.0C unlocks independently! */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4660000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 1 && snap.xr_force_role == 0,
             "4660mV trips OVP with input_suspend=1 & zero USB kick");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4540000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.batt_temp_dc == 420 && snap.eff_charge_enable == 1 &&
             snap.eff_input_suspend == 0 && snap.xr_force_role == 0,
             "4540mV unlocks OVP independently even while cell temp is 42.0C");

    /* 6) conn=65.5C triggers anti-burn (charge_enable=0, input_suspend=1, USB intact); 55.0C recovers */
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "65500\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_charge_enable == 0 && snap.eff_input_suspend == 1 && snap.xr_force_role == 0,
             "conn=65.5C triggers input_suspend=1 without kicking USB");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "58000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK && snap.eff_input_suspend == 1,
             "conn=58.0C holds latch");
    t += 2000ULL;
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "55000\n");
    CHECK_OK(w39_guard_step(&ctx, (int64_t)t, t, &snap) == W39_OK &&
             snap.eff_charge_enable == 1 && snap.eff_input_suspend == 0 && snap.xr_force_role == 0,
             "conn=55.0C recovers cleanly");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S17_DISASTER_BOUNDS_AND_INDEPENDENT_RECOVERY\n");
    return 0;
}

/* Scenario 18 (Case #6): Explicit --enable-escape-watchdog preserves 20s loss -> safe500 contract */
static int test_s18_optin_escape_watchdog_safe500_contract(void)
{
    char sr[W39_PATH_MAX];
    CHECK_OK(setup_mock_sysroot(sr, sizeof(sr)) == 0, "mkdtemp s18");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    bring_up_encrypted_wifi_escape(sr, 20000ULL);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;
    cfg.hb_max_age_ms = 5000ULL;
    cfg.escape_watchdog_timeout_ms = 20000ULL;
    cfg.enable_escape_watchdog = true;
    cfg.drp_wireless_loss_action = W39_DRP_WLOSS_SAFE_500MA;

    w39_guard_ctx_t ctx;
    CHECK_OK(w39_guard_init(&ctx, &cfg) == W39_OK, "init s18");
    w39_guard_snapshot_t snap;
    char buf[128] = {0};

    CHECK_OK(w39_guard_step(&ctx, 20000, 20000ULL, &snap) == W39_OK &&
             snap.active_fuses == 0U && snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA,
             "opt-in watchdog online full 90W");

    (void)w39_write_rel_fmt(sr, "/sys/class/net/wlan0/operstate", "down\n");
    CHECK_OK(w39_guard_step(&ctx, 22000, 22000ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) == 0, "loss starts at t=22s");
    CHECK_OK(w39_guard_step(&ctx, 41500, 41500ULL, &snap) == W39_OK &&
             (snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) == 0, "19.5s still inside grace");
    CHECK_OK(w39_guard_step(&ctx, 42500, 42500ULL, &snap) == W39_OK, "20.5s trips watchdog");
    CHECK_OK((snap.active_fuses & W39_FUSE_ESCAPE_TIMEOUT_20S) != 0 &&
             snap.eff_iin_ma == 500 && snap.eff_ichg_ma == 500 &&
             snap.eff_wired_chg_ua == 500000 && snap.eff_wired_ctrl_lvl == 15 &&
             snap.xr_force_role == 0, "20s loss drops to safe500 while preserving DRP");
    CHECK_OK(read_rel_str(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", buf, sizeof(buf)) == W39_OK &&
             strcmp(buf, "dijun_pd_guard buck 500") == 0, "safe500 writes buck 500");

    /* Escape returns -> restores buck 0 + 22000000 */
    bring_up_encrypted_wifi_escape(sr, 44000ULL);
    CHECK_OK(w39_guard_step(&ctx, 44500, 44500ULL, &snap) == W39_OK &&
             snap.active_fuses == 0U && snap.eff_iin_ma == 0 && snap.eff_ichg_ma == 0 &&
             snap.eff_wired_chg_ua == W39_WIRED_CURR_UNLIMITED_UA && snap.eff_wired_ctrl_lvl == 0,
             "escape recovery restores buck 0 + 22000000");

    w39_guard_destroy(&ctx);
    (void)remove_tree_recursive(sr);
    printf("  [PASS] S18_OPTIN_ESCAPE_WATCHDOG_SAFE500_CONTRACT\n");
    return 0;
}

int main(void)
{
    printf("=== Running + Stock OS4.0.5.0 Chg Align 18-Scenario Suite ===\n");
    if (test_s01_golden_15s_window_intercept() != 0) return 1;
    if (test_s02_pre_switch_wifi_escape_gate() != 0) return 1;
    if (test_s03_escape_loss_20s_auto_fallback() != 0) return 1;
    if (test_s04_overtemp_45c_instant_500ma() != 0) return 1;
    if (test_s05_jeita_extreme_cutoff_and_recovery() != 0) return 1;
    if (test_s06_wireless_fod_emergency_stop() != 0) return 1;
    if (test_s07_revchg_interlocks() != 0) return 1;
    if (test_s08_bypass80_dp_interlock() != 0) return 1;
    if (test_s09_early_preload_udc_and_killswitch() != 0) return 1;
    if (test_s10_concurrent_tsan_storm_and_watchdog() != 0) return 1;
    if (test_s11_xr_usb_dual_probe_and_gadget_links() != 0) return 1;
    if (test_s12_drp_daily_lifecycle_and_safety() != 0) return 1;
    if (test_s13_daily_drp_no_hb_30s_full_90w() != 0) return 1;
    if (test_s14_dual_mode_unattended_and_priority() != 0) return 1;
    if (test_s15_hotspot_isolation_and_stock_thermal_curves() != 0) return 1;
    if (test_s16_wired_curr_recovery_writes_22m_never_zero() != 0) return 1;
    if (test_s17_disaster_bounds_and_independent_recovery() != 0) return 1;
    if (test_s18_optin_escape_watchdog_safe500_contract() != 0) return 1;
    printf("W44_W39_ALL_12_FAULT_INJECTION_SCENARIOS_PASS\n");
    printf("MOD03_R2_W39_STOCK_CHG_ALIGN_ALL_18_SCENARIOS_PASS\n");
    return 0;
}
