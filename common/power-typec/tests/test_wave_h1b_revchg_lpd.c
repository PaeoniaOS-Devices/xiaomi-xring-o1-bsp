/* SPDX-License-Identifier: Apache-2.0
 * test_wave_h1b_revchg_lpd.c - Wave H1-B 3-mode host sanitizer verification suite for:
 *   1. HMOS native wireless reverse charging (Settings.hap wireless_tx_status <-> bms_hidl
 *      <-> pd_jeita.v1 <-> mca_wireless_revchg): low SOC (<25%), overtemp (>=45C),
 *      wired USB mutual exclusion, wireless RX mutual exclusion, FOD sysfs & uevent
 *      emergency stop + recovery, kernel async ENDTRANS/FORWARD/mode=0 sync.
 *   2. USB-C LPD & Connector Anti-Burn: event-driven uevent cutoff (charge_enable=0,
 *      input_suspend=1, revchg=0, lpd_charging=1), recovery hysteresis (dry / <=55C),
 *      and #10B screen-off zero-periodic-polling preservation.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define HCHECK(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { atomic_fetch_add(&g_fail, 1); fprintf(stderr, "[H1B_CHG_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

typedef int (*fn_get_state_t)(const char *, char *);
typedef int (*fn_set_state_t)(const char *, const char *);

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

static void rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[W39_PATH_MAX];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        rm_tree(c);
    }
    closedir(d);
    (void)rmdir(path);
}

static int read_rel(const char *sr, const char *rel, char *buf, size_t cap)
{
    char p[W39_PATH_MAX];
    if (w39_join_root(p, sizeof(p), sr, rel) != W39_OK) return -1;
    return w39_read_text(p, buf, cap, NULL);
}

static void populate_sysroot(const char *sr)
{
    (void)w39_write_rel_fmt(sr, "/proc/uptime", "120.00 240.00\n");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "68\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "310\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4150000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/present", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/status", "Discharging\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/type", "charger_therm\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone0/temp", "30000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/type", "conn_therm\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/thermal/thermal_zone2/temp", "29000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", "dijun_pd_guard buck 0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/ichg_limit", "dijun_pd_guard buck 0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/charge_enable", "dijun_pd_guard buck 1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/input_suspend", "dijun_pd_guard buck 0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "22000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/smart_charge/smart_chg", "5242896\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/smart_charge/smart_fv", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_charging", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "290\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2", "295\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/unattended_mode", "0\n");
}

struct srv_ctx {
    w39_guard_ctx_t *gctx;
    int lfd;
    atomic_bool stop;
};

static void *srv_loop(void *arg)
{
    struct srv_ctx *s = (struct srv_ctx *)arg;
    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN) != 0) {
            (void)w39_pd_jeita_ipc_accept_pending(s->gctx, s->lfd, 145000LL, 145000ULL, 16);
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    const char *bms_so = (argc >= 2) ? argv[1] : NULL;
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/h1b_chg_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    HCHECK(sr != NULL, "mkdtemp sysroot");
    if (!sr) return 1;

    int fd0 = count_fds();
    populate_sysroot(sr);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    char resp[256], buf[256];
    HCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "guard init");
    HCHECK(w39_guard_step(&ctx, 120000LL, 120000ULL, &sn) == W39_OK, "initial step");

    /* 1. Wireless reverse charging safety interlocks: low SOC (<20% / <25%), overtemp (>=45C),
     *    wired USB mutual exclusion, wireless RX mutual exclusion, FOD sysfs & uevent */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "19\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 120000LL, 121000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == -EBUSY,
           "reject wireless_tx_status=1 at SOC=19% (<20% low battery protection)");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "68\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "455\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 120000LL, 122000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == -EBUSY,
           "reject wireless_tx_status=1 at batt temp 45.5C (overtemp protection)");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "310\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 120000LL, 123000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == -EBUSY,
           "reject wireless_tx_status=1 while wired USB charging online (mutual exclusion)");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 120000LL, 124000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == -EBUSY,
           "reject wireless_tx_status=1 while wireless RX pad online");

    /* 2. Normal enable via wireless_tx_status=1 -> standby(1) -> transfer(2) -> kernel async ENDTRANS(2) syncs OFF(0)
     *    Wave H1-B R2 [P1-2]: SET wireless_tx_status 1 stays strictly RAM-only (never persists reverse_10w_enabled=1). */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 120000LL, 125000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 1", 4) == 0, "SET wireless_tx_status 1 OK when safe");
    HCHECK(!w39_rel_exists(sr, "/data/vendor/dijun/charging_policy.conf"),
           "P1-2: SET wireless_tx_status 1 is RAM-only (never creates charging_policy.conf)");
    HCHECK(read_rel(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "1") == 0, "reverse_chg_mode == 1");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "4\n");
    HCHECK(w39_guard_step(&ctx, 126000LL, 126000ULL, &sn) == W39_OK && sn.wireless_tx_status == 2,
           "TRANSFER(4) -> wireless_tx_status == 2");

    /* Kernel asynchronously terminates TX with POWER_SUPPLY_REVERSE_CHG_STATE=2 (ENDTRANS) */
    static const char kEndtransUev[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_CHG_STATE=2\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kEndtransUev, sizeof(kEndtransUev), 127000ULL),
           "ingest POWER_SUPPLY_REVERSE_CHG_STATE=2 uevent");
    HCHECK(w39_guard_step(&ctx, 127000LL, 127000ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 0 && sn.wireless_tx_status == 0,
           "kernel async ENDTRANS immediately syncs eff_revchg_mode=0 & wireless_tx_status=0");

    /* 3. Realistic Reverse-TX FOD lifecycle (kernel reverse_fod is read-only 0444 and cleared
     *    ONLY when userspace writes 0 or 1 to reverse_chg_mode):
     *    a) RTX_INT_FOD stops TX, persists reverse_10w_enabled=0, NEVER asserts set_rx_sleep=1
     *       (preserves 50W forward wireless RX charging), and enforces 5s FOD cooldown;
     *    b) After 5s cooldown, #10B screen-off unplugged poll recovers to 30s (no 1s drain loop);
     *    c) Explicit SET wireless_tx_status 0 MUST actually write "0" to reverse_chg_mode even when
     *       last_revchg was already 0 (so kernel clears reverse_fod);
     *    d) Real Settings.hap flow (NO SET 0 after FOD) can re-enable TX after >=5s cooldown
     *       while kernel reverse_fod is still "1", writing "1" to reverse_chg_mode;
     *    e) Forward/lab RX FOD hook (wls_fod_fault=1) STILL asserts set_rx_sleep=1 and blocks TX. */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 128000LL, 128000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == W39_OK,
           "re-enable wireless_tx_status before FOD test");
    /* Simulate kernel RTX_INT_FOD: reverse_chg_mode=0 (use "00" marker to prove write happens on SET 0) & reverse_fod=1 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "00\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "1\n");
    static const char kFodUev[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_FOD=1\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kFodUev, sizeof(kFodUev), 129000ULL),
           "ingest POWER_SUPPLY_REVERSE_FOD=1 uevent");
    HCHECK(w39_guard_step(&ctx, 129000LL, 129000ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 0 && (sn.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) != 0U,
           "FOD uevent immediately kills reverse TX & raises W39_FUSE_WIRELESS_FOD_EMERG_STOP");
    HCHECK(!w39_rel_exists(sr, "/data/vendor/dijun/charging_policy.conf"),
           "P1-2: FOD stop keeps RAM-only policy absent when no conf existed (no reboot resurrection)");
    HCHECK(read_rel(sr, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0,
           "Reverse-TX FOD MUST NOT assert set_rx_sleep=1 (preserves 50W forward wireless RX)");

    /* Within 5s cooldown (130s < 129s + 5s): reverse_fod=1 blocks re-enable */
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 130000LL, 130000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == -EBUSY,
           "reverse_fod=1 blocks wireless_tx_status=1 during 5s FOD cooldown");

    /* After 5s cooldown (134.5s >= 129s + 5s) with screen off & unplugged: #10B 30s backoff preserved */
    HCHECK(w39_guard_step(&ctx, 134500LL, 134500ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 0 && sn.fod_detected == 0,
           "post-cooldown reverse_fod clears active cooldown flag without re-arming TX");
    HCHECK(w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == W39_POLL_STANDBY_UNPLUGGED_MS,
           "post-cooldown reverse_fod preserves #10B 30s deep-sleep backoff (no permanent 1s wake loop)");

    /* Real Settings.hap recovery WITHOUT SET 0: user toggles ON after >=5s while kernel reverse_fod is still 1 */
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 135000LL, 135000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == W39_OK &&
           strncmp(resp, "OK 1", 4) == 0,
           "Settings.hap post-cooldown SET wireless_tx_status 1 recovers while kernel reverse_fod==1");
    HCHECK(read_rel(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "1") == 0,
           "post-cooldown recovery actually writes reverse_chg_mode=1 so kernel clears reverse_fod");
    /* Simulate kernel mca_wireless_rev_enable_reverse_charge(true) clearing reverse_fod=0 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "0\n");

    /* Second FOD event: verify explicit SET wireless_tx_status 0 forces a sysfs write "0" even when mode reads 0 */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "00\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "1\n");
    HCHECK(w39_guard_ingest_uevent(&ctx, kFodUev, sizeof(kFodUev), 136000ULL), "ingest 2nd FOD uevent");
    HCHECK(w39_guard_step(&ctx, 136000LL, 136000ULL, &sn) == W39_OK && sn.eff_revchg_mode == 0,
           "2nd FOD stops TX cleanly");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 136500LL, 136500ULL, "SET wireless_tx_status 0", resp, sizeof(resp)) == W39_OK,
           "explicit SET wireless_tx_status 0 succeeds during FOD");
    HCHECK(read_rel(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0,
           "explicit SET wireless_tx_status 0 overwrote '00' with '0' to clear kernel reverse_fod");
    /* Simulate kernel clearing reverse_fod=0 upon receiving reverse_chg_mode=0 write */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "0\n");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 137000LL, 137000ULL, "SET wireless_tx_status 1", resp, sizeof(resp)) == W39_OK,
           "clean re-enable after explicit off + kernel reverse_fod clear");
    HCHECK(w39_pd_jeita_ipc_handle_line(&ctx, 137500LL, 137500ULL, "SET wireless_tx_status 0", resp, sizeof(resp)) == W39_OK,
           "turn off reverse TX cleanly");

    /* Forward/lab RX FOD hook (wls_fod_fault=1) MUST still assert set_rx_sleep=1 and block TX */
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "1\n");
    HCHECK(w39_guard_step(&ctx, 137600LL, 137600ULL, &sn) == W39_OK &&
           (sn.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) != 0U && sn.eff_revchg_mode == 0,
           "wls_fod_fault=1 raises RX FOD fuse");
    HCHECK(read_rel(sr, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "1") == 0,
           "wls_fod_fault=1 asserts set_rx_sleep=1");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "0\n");
    HCHECK(w39_guard_step(&ctx, 137700LL, 137700ULL, &sn) == W39_OK &&
           (sn.active_fuses & W39_FUSE_WIRELESS_FOD_EMERG_STOP) == 0U,
           "clearing wls_fod_fault while wireless offline releases RX FOD latch");
    HCHECK(read_rel(sr, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "0") == 0,
           "set_rx_sleep restored to 0 after RX FOD clear");

    /* 4. USB-C LPD uevent cutoff + lpd_charging=1 lockstep + dry recovery */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "1\n");
    static const char kLpdWetUev[] = "SUBSYSTEM=xm_power\0LPD_STATUS=1\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kLpdWetUev, sizeof(kLpdWetUev), 138000ULL), "ingest LPD_STATUS=1");
    HCHECK(w39_guard_step(&ctx, 138000LL, 138000ULL, &sn) == W39_OK &&
           sn.typec_lpd_active && sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1 &&
           sn.eff_revchg_mode == 0 && (sn.active_fuses & W39_FUSE_TYPEC_LPD_MOISTURE) != 0U,
           "LPD liquid fault cuts charging, suspends input, and blocks revchg");
    HCHECK(read_rel(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_charging", buf, sizeof(buf)) == W39_OK &&
           strcmp(buf, "1") == 0, "LPD lockstep asserts kernel lpd_charging=1");
    {
        char abuf[1024];
        HCHECK(read_rel(sr, "/data/vendor/dijun/typec_safety_alert.json", abuf, sizeof(abuf)) == W39_OK &&
               strstr(abuf, "\"alert_token\":\"LPD\"") != NULL &&
               strstr(abuf, "\"popup_event\":\"TYPEC_SAFETY_ALERT=LPD$sendcommonevent\"") != NULL &&
               strstr(abuf, "\"cutoff_confirmed\":true") != NULL &&
               strstr(abuf, "\"revchg_blocked\":true") != NULL &&
               strstr(abuf, "\"action\":\"unplug_and_dry\"") != NULL &&
               strstr(abuf, "\"dismiss\":false") != NULL,
               "B-2 LPD alert JSON publishes cutoff_confirmed, revchg_blocked, token, popup_event & action");
    }

    /* Dry recovery clears LPD cleanly */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    static const char kLpdDryUev[] = "SUBSYSTEM=xm_power\0LPD_STATUS=0\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kLpdDryUev, sizeof(kLpdDryUev), 139000ULL), "ingest LPD_STATUS=0");
    HCHECK(w39_guard_step(&ctx, 139000LL, 139000ULL, &sn) == W39_OK &&
           !sn.typec_lpd_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0,
           "LPD dry recovery restores normal charging");

    /* 5. Connector anti-burn 65C/ntc_alarm cutoff & <=55C hysteresis recovery + #10B deep-sleep backoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "660\n");
    static const char kAntiburnUev[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_NTC_ALARM=1\0POWER_SUPPLY_CONNECTOR_TEMP=660\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kAntiburnUev, sizeof(kAntiburnUev), 140000ULL), "ingest antiburn uevent");
    HCHECK(w39_guard_step(&ctx, 140000LL, 140000ULL, &sn) == W39_OK &&
           sn.typec_antiburn_active && sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1,
           "connector antiburn cuts charging & suspends input");
    /* 58C inside hysteresis band MUST hold cutoff */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "580\n");
    static const char kAbCoolMid[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_NTC_ALARM=0\0POWER_SUPPLY_CONNECTOR_TEMP=580\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kAbCoolMid, sizeof(kAbCoolMid), 141000ULL), "ingest 58C hysteresis uevent");
    HCHECK(w39_guard_step(&ctx, 141000LL, 141000ULL, &sn) == W39_OK &&
           sn.typec_antiburn_active && sn.eff_charge_enable == 0,
           "58C stays latched inside antiburn hysteresis band");
    /* <=55C releases antiburn cleanly EVEN WITHOUT a new POWER_SUPPLY_CONNECTOR_TEMP uevent (no 60s stale stall) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "540\n");
    static const char kAbClearNoTemp[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_NTC_ALARM=0\0POWER_SUPPLY_ADAPTER_RESET_VSAFE0V=0\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kAbClearNoTemp, sizeof(kAbClearNoTemp), 142000ULL),
           "ingest recovery uevent without CONNECTOR_TEMP");
    HCHECK(w39_guard_step(&ctx, 142000LL, 142000ULL, &sn) == W39_OK &&
           !sn.typec_antiburn_active && sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0,
           "<=55C sysfs immediately clears antiburn without 60s stale uevent stall");
    HCHECK(read_rel(sr, "/data/vendor/dijun/typec_safety_alert.json", buf, sizeof(buf)) == W39_OK &&
           strstr(buf, "\"dismiss\":true") != NULL &&
           strstr(buf, "\"alert_token\":\"CLEAR\"") != NULL &&
           strstr(buf, "\"popup_event\":\"TYPEC_SAFETY_ALERT=CLEAR$sendcommonevent\"") != NULL,
           "B-2 recovery emits structured dismiss=true & CLEAR popup_event");

    /* Verify #10B unplugged screen-off backoff stays 30s (zero extra periodic wakeups) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "290\n");
    static const char kConnCool[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_CONNECTOR_TEMP=290\0";
    HCHECK(w39_guard_ingest_uevent(&ctx, kConnCool, sizeof(kConnCool), 143000ULL), "ingest cool 29C connector uevent");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    HCHECK(w39_guard_step(&ctx, 143000LL, 143000ULL, &sn) == W39_OK, "unplugged screen-off step");
    HCHECK(w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == W39_POLL_STANDBY_UNPLUGGED_MS,
           "#10B screen-off unplugged poll stays 30s (zero periodic wakeup regression)");

    /* 6. Optional end-to-end BMS HIDL wireless_tx_status + typec_safety UDS roundtrip */
    if (bms_so != NULL && bms_so[0] != '\0') {
        void *dl = dlopen(bms_so, RTLD_NOW | RTLD_LOCAL);
        HCHECK(dl != NULL, "dlopen libbms_hidl_interface.so");
        if (dl) {
            fn_get_state_t get_fn = (fn_get_state_t)dlsym(dl, "PowerHidlGetState");
            fn_set_state_t set_fn = (fn_set_state_t)dlsym(dl, "PowerHidlSetState");
            HCHECK(get_fn && set_fn, "resolve bms_hidl get/set");
            HCHECK(set_fn("__dijun_test_sysroot", sr) == 0, "bms set sysroot");
            /* Fail-closed without guard socket */
            HCHECK(set_fn("wireless_tx_status", "1") == 1, "bms wireless_tx_status fails closed without socket");
            HCHECK(set_fn("wireless_tx_status", "2") == 1, "bms wireless_tx_status rejects invalid value 2");

            char sock_p[108];
            int sn_len = snprintf(sock_p, sizeof(sock_p), "%s%s", sr, W39_PD_JEITA_SOCK_REL);
            HCHECK(sn_len > 0 && (size_t)sn_len < sizeof(sock_p), "AF_UNIX sun_path fits 108B");
            w39_guard_set_test_peer_uid(&ctx, true, (uint32_t)getuid());
            int lfd = w39_pd_jeita_ipc_listen_open(sock_p);
            HCHECK(lfd >= 0, "guard ipc listen open");
            struct srv_ctx sctx = { .gctx = &ctx, .lfd = lfd, .stop = false };
            pthread_t tid;
            HCHECK(pthread_create(&tid, NULL, srv_loop, &sctx) == 0, "spawn guard srv");

            char out[256] = {0};
            HCHECK(set_fn("wireless_tx_status", "1") == 0, "bms SET wireless_tx_status 1 via pd_jeita.v1");
            HCHECK(get_fn("wireless_tx_status", out) == 0 && strcmp(out, "1") == 0, "bms GET wireless_tx_status == 1");
            HCHECK(get_fn("wireless_tx", out) == 0 && strcmp(out, "1") == 0, "bms GET wireless_tx alias == 1");
            HCHECK(set_fn("wireless_tx_status", "0") == 0, "bms SET wireless_tx_status 0 via pd_jeita.v1");
            HCHECK(get_fn("wireless_tx_status", out) == 0 && strcmp(out, "0") == 0, "bms GET wireless_tx_status == 0");
            HCHECK(get_fn("typec_safety", out) == 0 && strcmp(out, "none") == 0, "bms GET typec_safety == none");
            HCHECK(get_fn("lpd_status", out) == 0 && strcmp(out, "0") == 0, "bms GET lpd_status == 0");
            HCHECK(get_fn("antiburn_status", out) == 0 && strcmp(out, "0") == 0, "bms GET antiburn_status == 0");

            atomic_store_explicit(&sctx.stop, true, memory_order_release);
            pthread_join(tid, NULL);
            close(lfd);
            dlclose(dl);
        }
    }

    w39_guard_destroy(&ctx);

    /* 7. [P1-2] Session-only RAM revchg, startup scrubbing & all 5 auto-stop paths with has_ipc_revchg_req==false */
    {
        char sr2_tmpl[256];
        snprintf(sr2_tmpl, sizeof(sr2_tmpl), "%s/h1b_p12_XXXXXX", base);
        char *sr2 = mkdtemp(sr2_tmpl);
        HCHECK(sr2 != NULL, "P1-2 mkdtemp");
        if (sr2) {
            populate_sysroot(sr2);
            w39_guard_config_t cfg2;
            memset(&cfg2, 0, sizeof(cfg2));
            snprintf(cfg2.sysroot, sizeof(cfg2.sysroot), "%s", sr2);
            cfg2.policy = W39_CHG_POLICY_DRP_DAILY;
            cfg2.requested_max_ma = W39_MAX_FASTCHG_MA;
            cfg2.revchg_request = -1;

            /* 7a. Enable via IPC -> never writes disk -> simulated reboot boots OFF */
            w39_guard_ctx_t c2;
            HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, "P1-2 7a init");
            HCHECK(w39_pd_jeita_ipc_handle_line(&c2, 120000LL, 120000ULL, "SET wireless_tx_status 1",
                                                resp, sizeof(resp)) == W39_OK, "P1-2 7a SET 1");
            HCHECK(!w39_rel_exists(sr2, "/data/vendor/dijun/charging_policy.conf"),
                   "P1-2 7a SET 1 leaves charging_policy.conf uncreated");
            w39_guard_destroy(&c2);

            (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
            HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, "P1-2 7a reboot init");
            HCHECK(w39_guard_step(&c2, 121000LL, 121000ULL, &sn) == W39_OK &&
                   sn.eff_revchg_mode == 0 && sn.wireless_tx_status == 0,
                   "P1-2 7a reboot after SET 1 defaults OFF (no resurrection)");
            w39_guard_destroy(&c2);

            /* 7b. Startup scrubs historical reverse_10w_enabled=1 & revchg=1 back to 0 while keeping user keys */
            (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun/charging_policy.conf",
                                    "charge_limit_pct=85\nreverse_10w_enabled=1\npolicy_source=user\n");
            (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun/charge_policy.cfg",
                                    "cap_pct=85\nrevchg = 1\n");
            HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, "P1-2 7b legacy boot init");
            HCHECK(read_rel(sr2, "/data/vendor/dijun/charging_policy.conf", buf, sizeof(buf)) == W39_OK &&
                   strstr(buf, "reverse_10w_enabled=0") != NULL &&
                   strstr(buf, "reverse_10w_enabled=1") == NULL &&
                   strstr(buf, "charge_limit_pct=85") != NULL &&
                   strstr(buf, "policy_source=user") != NULL,
                   "P1-2 7b startup scrubs legacy charging_policy.conf=1 -> 0 preserving other keys");
            HCHECK(read_rel(sr2, "/data/vendor/dijun/charge_policy.cfg", buf, sizeof(buf)) == W39_OK &&
                   strstr(buf, "revchg=0") != NULL &&
                   strstr(buf, "revchg = 1") == NULL &&
                   strstr(buf, "cap_pct=85") != NULL,
                   "P1-2 7b startup scrubs legacy charge_policy.cfg revchg=1 -> 0 preserving other keys");
            HCHECK(w39_guard_step(&c2, 122000LL, 122000ULL, &sn) == W39_OK &&
                   sn.eff_revchg_mode == 0 && sn.wireless_tx_status == 0,
                   "P1-2 7b legacy boot stays OFF");
            w39_guard_destroy(&c2);

            /* 7c. All 5 auto-stop paths with has_ipc_revchg_req==false + runtime disk reverse_10w_enabled=1
             *     MUST unconditionally scrub disk back to 0 and NEVER resurrect on subsequent reboot. */
            const char *path_names[5] = {
                "RX_FOD", "TX_FOD", "KERNEL_TIMEOUT", "KERNEL_ASYNC_CLOSE", "IDLE_30S_TIMEOUT"
            };
            for (int mode = 0; mode < 5; ++mode) {
                populate_sysroot(sr2);
                char cp[W39_PATH_MAX];
                (void)w39_join_root(cp, sizeof(cp), sr2, "/data/vendor/dijun/charging_policy.conf");
                (void)unlink(cp);
                (void)w39_join_root(cp, sizeof(cp), sr2, "/data/vendor/dijun/charge_policy.cfg");
                (void)unlink(cp);

                HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, path_names[mode]);
                HCHECK(!c2.has_ipc_revchg_req, "P1-2 7c has_ipc_revchg_req == false");
                /* Write disk reverse_10w_enabled=1 AFTER init (non-IPC source) & arm revchg */
                (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun/charging_policy.conf",
                                        "charge_limit_pct=100\nreverse_10w_enabled=1\n");
                (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
                HCHECK(w39_guard_step(&c2, 125000LL, 125000ULL, &sn) == W39_OK &&
                       sn.eff_revchg_mode == 1, "P1-2 7c non-IPC revchg armed before auto-stop");

                uint64_t t_stop = 126000ULL;
                if (mode == 0) {
                    (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "1\n");
                } else if (mode == 1) {
                    (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "1\n");
                } else if (mode == 2) {
                    (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "1\n");
                } else if (mode == 3) {
                    (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "2\n");
                } else {
                    t_stop = 156000ULL; /* +31s idle timeout */
                }
                HCHECK(w39_guard_step(&c2, (int64_t)t_stop, t_stop, &sn) == W39_OK &&
                       sn.eff_revchg_mode == 0, path_names[mode]);
                HCHECK(read_rel(sr2, "/data/vendor/dijun/charging_policy.conf", buf, sizeof(buf)) == W39_OK &&
                       strstr(buf, "reverse_10w_enabled=0") != NULL &&
                       strstr(buf, "reverse_10w_enabled=1") == NULL,
                       "P1-2 7c auto-stop unconditionally scrubbed disk reverse_10w_enabled=1 -> 0");
                w39_guard_destroy(&c2);

                /* Simulated reboot after clearing fault: MUST stay OFF */
                populate_sysroot(sr2);
                (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun/escape_hatch/wls_fod_fault", "0\n");
                HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, "P1-2 7c post-stop reboot init");
                HCHECK(w39_guard_step(&c2, 160000LL, 160000ULL, &sn) == W39_OK &&
                       sn.eff_revchg_mode == 0 && sn.wireless_tx_status == 0,
                       "P1-2 7c post-stop reboot stays OFF (no resurrection)");
                w39_guard_destroy(&c2);
            }

            /* 7d. Read-only charging_policy.conf with reverse_10w_enabled=1 still fails closed at boot */
            if (geteuid() != 0) {
                populate_sysroot(sr2);
                (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun/charging_policy.conf",
                                        "reverse_10w_enabled=1\n");
                char ddir[W39_PATH_MAX];
                (void)w39_join_root(ddir, sizeof(ddir), sr2, "/data/vendor/dijun");
                HCHECK(chmod(ddir, 0555) == 0, "P1-2 7d chmod dir 0555");
                HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, "P1-2 7d ro-dir boot init");
                HCHECK(w39_guard_step(&c2, 170000LL, 170000ULL, &sn) == W39_OK &&
                       sn.eff_revchg_mode == 0,
                       "P1-2 7d unwritable disk=1 still boots OFF (fail-closed)");
                w39_guard_destroy(&c2);
                (void)chmod(ddir, 0755);
            }

            /* 7e. Legacy 3rd policy file /data/vendor/dijun_smart_chg.mode & leading-\r key scrubbed cleanly */
            {
                populate_sysroot(sr2);
                char cp[W39_PATH_MAX];
                (void)w39_join_root(cp, sizeof(cp), sr2, "/data/vendor/dijun/charging_policy.conf");
                (void)unlink(cp);
                (void)w39_join_root(cp, sizeof(cp), sr2, "/data/vendor/dijun/charge_policy.cfg");
                (void)unlink(cp);
                (void)w39_write_rel_fmt(sr2, "/data/vendor/dijun_smart_chg.mode",
                                        "mode=drp-daily\n\rrevchg=1\n");
                HCHECK(w39_guard_init(&c2, &cfg2) == W39_OK, "P1-2 7e legacy smart_chg.mode boot init");
                HCHECK(read_rel(sr2, "/data/vendor/dijun_smart_chg.mode", buf, sizeof(buf)) == W39_OK &&
                       strstr(buf, "revchg=0") != NULL &&
                       strstr(buf, "revchg=1") == NULL &&
                       strstr(buf, "mode=drp-daily") != NULL,
                       "P1-2 7e boot scrubs legacy /data/vendor/dijun_smart_chg.mode incl. leading-CR key");
                HCHECK(w39_guard_step(&c2, 180000LL, 180000ULL, &sn) == W39_OK &&
                       sn.eff_revchg_mode == 0,
                       "P1-2 7e legacy smart_chg.mode revchg=1 stays OFF after boot");
                w39_guard_destroy(&c2);
                (void)w39_join_root(cp, sizeof(cp), sr2, "/data/vendor/dijun_smart_chg.mode");
                (void)unlink(cp);
            }
            rm_tree(sr2);
        }
    }

    /* 8. [P2-2] Real .130 bms_host_40 UID allowlist regression ([6253..6265] + core system UIDs) */
    {
        static const uint32_t kAllowedUids[] = {
            W39_UID_ROOT, W39_UID_SYSTEM, W39_UID_POWER_HOST, W39_UID_BATTERY_EXTRA_HOST,
            W39_UID_BMS_EVENT, W39_UID_BMS_AUTH, W39_UID_BMS_ALARM, W39_UID_BMS_BEHAVIOR,
            W39_UID_BMS_FW, W39_UID_BMS_HEATING, W39_UID_BMS_LOGCAT, W39_UID_BMS_PROTOCOL,
            W39_UID_BMS_SOC, W39_UID_BMS_THERMAL, W39_UID_BSOH, W39_UID_POWERCT, W39_UID_USB_PORT,
        };
        static const uint32_t kDeniedUids[] = {
            1U, 1001U, 2000U, 3024U, 3026U, 5000U, 5002U,
            6252U, 6266U, 6267U, 6268U, 10000U, 65534U, 0xFFFFFFFFU,
        };
        for (size_t i = 0; i < sizeof(kAllowedUids) / sizeof(kAllowedUids[0]); ++i) {
            HCHECK(w39_pd_jeita_peer_uid_allowed(kAllowedUids[i], false, 0U),
                   "P2-2 allow core + real .130 bms_host_40 UID");
        }
        for (size_t i = 0; i < sizeof(kDeniedUids) / sizeof(kDeniedUids[0]); ++i) {
            HCHECK(!w39_pd_jeita_peer_uid_allowed(kDeniedUids[i], false, 0U),
                   "P2-2 deny non-allowlisted boundary UID");
        }
    }

    /* 9. [Wave P1 B-1 & B-2 R1] Standardized reverse10w contract, full 0/1/2/19 FSM,
     *    post-TIMEOUT re-enable, cutoff_confirmed alert gating & retry, and LPD_ANTIBURN combo */
    {
        char sr3_tmpl[256];
        snprintf(sr3_tmpl, sizeof(sr3_tmpl), "%s/p1_b1_XXXXXX", base);
        char *sr3 = mkdtemp(sr3_tmpl);
        HCHECK(sr3 != NULL, "P1 B-1 mkdtemp");
        if (sr3) {
            populate_sysroot(sr3);
            w39_guard_config_t cfg3;
            memset(&cfg3, 0, sizeof(cfg3));
            snprintf(cfg3.sysroot, sizeof(cfg3.sysroot), "%s", sr3);
            cfg3.policy = W39_CHG_POLICY_DRP_DAILY;
            cfg3.requested_max_ma = W39_MAX_FASTCHG_MA;
            cfg3.revchg_request = -1;
            w39_guard_ctx_t c3;
            char pbuf[1536];
            HCHECK(w39_guard_init(&c3, &cfg3) == W39_OK, "P1 B-1 init");
            HCHECK(w39_guard_step(&c3, 200000LL, 200000ULL, &sn) == W39_OK &&
                   sn.wireless_tx_status == 0 && sn.reverse10w_available &&
                   strcmp(sn.reverse10w_reason, "none") == 0,
                   "P1 B-1 cool unplugged baseline reports reverse10w_available=1 reason=none");
            HCHECK(w39_pd_jeita_ipc_handle_line(&c3, 200000LL, 200500ULL, "GET reverse10w", resp, sizeof(resp)) == W39_OK &&
                   strstr(resp, "OK 0 status=0 state=off available=1 reason=none") != NULL,
                   "P1 B-1 GET reverse10w baseline");
            HCHECK(read_rel(sr3, "/data/vendor/dijun/charge_policy.state", pbuf, sizeof(pbuf)) == W39_OK &&
                   strstr(pbuf, "reverse10w=0") != NULL &&
                   strstr(pbuf, "reverse10w_state=off") != NULL &&
                   strstr(pbuf, "reverse10w_available=1") != NULL &&
                   strstr(pbuf, "reverse10w_reason=none") != NULL,
                   "P1 B-1 charge_policy.state emits standardized reverse10w keys");
            HCHECK(read_rel(sr3, "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status", pbuf, sizeof(pbuf)) == W39_OK &&
                   strstr(pbuf, "\"reverse10w\":false") != NULL &&
                   strstr(pbuf, "\"reverse10w_state\":\"off\"") != NULL &&
                   strstr(pbuf, "\"reverse10w_available\":true") != NULL &&
                   strstr(pbuf, "\"reverse10w_reason\":\"none\"") != NULL &&
                   (size_t)(strstr(pbuf, "\"reverse10w_reason\":\"none\"") - pbuf) < 1024U &&
                   strstr(pbuf, "\"smart_chg_hex\":") != NULL &&
                   (size_t)(strstr(pbuf, "\"smart_chg_hex\":") - pbuf) < 1024U &&
                   strstr(pbuf, "\"capacity\":") != NULL &&
                   (size_t)(strstr(pbuf, "\"capacity\":") - pbuf) < 1024U,
                   "P1 B-1 pd_jeita_guard.status emits reverse10w & control_bridge fields inside first 1024B");

            /* Enable via SET reverse10w 1 -> standby(1) -> uevent TRANSFER(4) -> transferring(2) -> TIMEOUT(1)->19 */
            HCHECK(w39_pd_jeita_ipc_handle_line(&c3, 201000LL, 201000ULL, "SET reverse10w 1", resp, sizeof(resp)) == W39_OK &&
                   strncmp(resp, "OK 1", 4) == 0,
                   "P1 B-1 SET reverse10w 1 -> standby");
            static const char kXferUev[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_CHG_STATE=4\0";
            HCHECK(w39_guard_ingest_uevent(&c3, kXferUev, sizeof(kXferUev), 202000ULL),
                   "P1 B-1 ingest TRANSFER(4) uevent");
            HCHECK(w39_guard_step(&c3, 202000LL, 202000ULL, &sn) == W39_OK &&
                   sn.wireless_tx_status == 2,
                   "P1 B-1 pure uevent TRANSFER(4) promotes standby(1) -> transferring(2)");
            HCHECK(w39_pd_jeita_ipc_handle_line(&c3, 202000LL, 202100ULL, "GET reverse10w", resp, sizeof(resp)) == W39_OK &&
                   strstr(resp, "OK 1 status=2 state=transferring available=1 reason=none") != NULL,
                   "P1 B-1 GET reverse10w transferring");

            /* Simulate kernel REVERSE_STATE_TIMEOUT(1) in sysfs */
            (void)w39_write_rel_fmt(sr3, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "1\n");
            (void)w39_write_rel_fmt(sr3, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
            HCHECK(w39_guard_step(&c3, 203000LL, 203000ULL, &sn) == W39_OK &&
                   sn.wireless_tx_status == 19 && sn.eff_revchg_mode == 0 &&
                   strcmp(sn.reverse10w_reason, "timeout") == 0,
                   "P1 B-1 kernel TIMEOUT(1) -> wireless_tx_status=19 reason=timeout");

            /* Critical regression: re-enable via SET reverse10w 1 WHILE sysfs still reads stale TIMEOUT(1)! */
            HCHECK(w39_pd_jeita_ipc_handle_line(&c3, 204000LL, 204000ULL, "SET reverse10w 1", resp, sizeof(resp)) == W39_OK &&
                   strncmp(resp, "OK 1", 4) == 0,
                   "P1 B-1 re-enable succeeds despite stale kernel reverse_chg_state=1 (TIMEOUT)");
            HCHECK(read_rel(sr3, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", buf, sizeof(buf)) == W39_OK &&
                   strcmp(buf, "1") == 0,
                   "P1 B-1 re-enable wrote reverse_chg_mode=1 to kernel");

            /* R1 P1-4: kernel 20s ping timeout now emits POWER_SUPPLY_REVERSE_CHG_STATE=1 (TIMEOUT) -> 19 */
            static const char kPingToUev[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_CHG_STATE=1\0";
            HCHECK(w39_guard_ingest_uevent(&c3, kPingToUev, sizeof(kPingToUev), 204200ULL),
                   "R1 P1-4 ingest ping timeout POWER_SUPPLY_REVERSE_CHG_STATE=1");
            HCHECK(w39_guard_step(&c3, 204200LL, 204200ULL, &sn) == W39_OK &&
                   sn.wireless_tx_status == 19 && sn.eff_revchg_mode == 0 &&
                   strcmp(sn.reverse10w_reason, "timeout") == 0,
                   "R1 P1-4 ping timeout uevent(1) maps to wireless_tx_status=19 (timeout_closed)");

            /* Verify honest reason reporting across low_soc, usb_online, and hw_missing */
            HCHECK(w39_pd_jeita_ipc_handle_line(&c3, 204500LL, 204500ULL, "SET reverse10w 0", resp, sizeof(resp)) == W39_OK,
                   "P1 B-1 SET reverse10w 0 OK");
            (void)w39_write_rel_fmt(sr3, "/sys/class/power_supply/battery/capacity", "18\n");
            HCHECK(w39_guard_step(&c3, 205000LL, 205000ULL, &sn) == W39_OK &&
                   !sn.reverse10w_available && strcmp(sn.reverse10w_reason, "low_soc") == 0,
                   "P1 B-1 low_soc reason");
            (void)w39_write_rel_fmt(sr3, "/sys/class/power_supply/battery/capacity", "70\n");
            (void)w39_write_rel_fmt(sr3, "/sys/class/power_supply/usb/online", "1\n");
            HCHECK(w39_guard_step(&c3, 206000LL, 206000ULL, &sn) == W39_OK &&
                   !sn.reverse10w_available && strcmp(sn.reverse10w_reason, "usb_online") == 0,
                   "P1 B-1 usb_online reason");
            (void)w39_write_rel_fmt(sr3, "/sys/class/power_supply/usb/online", "0\n");
            char mp[W39_PATH_MAX];
            (void)w39_join_root(mp, sizeof(mp), sr3, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode");
            (void)unlink(mp);
            HCHECK(w39_guard_step(&c3, 207000LL, 207000ULL, &sn) == W39_OK &&
                   !sn.reverse10w_available && strcmp(sn.reverse10w_reason, "hw_missing") == 0,
                   "P1 B-1 hw_missing fail-closed reason");
            HCHECK(w39_pd_jeita_ipc_handle_line(&c3, 207500LL, 207500ULL, "SET reverse10w 1", resp, sizeof(resp)) == -EBUSY,
                   "P1 B-1 SET reverse10w 1 fails closed when hw_missing");
            w39_guard_destroy(&c3);

            /* R1 P0-2a: Cutoff write failure (charge_enable=0 fails, then input_suspend=1 fails)
             * MUST gate alert_active=1 and charge_policy.state typec_lpd_active=1 and NOT bump alert_seq
             * until cutoff_confirmed == true; retry after writable publishes alert & bumps seq once! */
            if (geteuid() != 0) {
                char sr4_tmpl[256];
                snprintf(sr4_tmpl, sizeof(sr4_tmpl), "%s/p1_b2_r1_XXXXXX", base);
                char *sr4 = mkdtemp(sr4_tmpl);
                HCHECK(sr4 != NULL, "R1 P0-2 mkdtemp");
                if (sr4) {
                    populate_sysroot(sr4);
                    w39_guard_config_t cfg4;
                    memset(&cfg4, 0, sizeof(cfg4));
                    snprintf(cfg4.sysroot, sizeof(cfg4.sysroot), "%s", sr4);
                    cfg4.policy = W39_CHG_POLICY_DRP_DAILY;
                    cfg4.requested_max_ma = W39_MAX_FASTCHG_MA;
                    cfg4.revchg_request = -1;
                    w39_guard_ctx_t c4;
                    char ce_path[W39_PATH_MAX], is_path[W39_PATH_MAX], abuf[1536];
                    (void)w39_join_root(ce_path, sizeof(ce_path), sr4,
                                        "/sys/class/xm_power/charger/charge_interface/charge_enable");
                    (void)w39_join_root(is_path, sizeof(is_path), sr4,
                                        "/sys/class/xm_power/charger/charge_interface/input_suspend");
                    HCHECK(w39_guard_init(&c4, &cfg4) == W39_OK, "R1 P0-2 init");
                    HCHECK(w39_guard_step(&c4, 210000LL, 210000ULL, &sn) == W39_OK &&
                           sn.typec_alert_seq == 0ULL, "R1 P0-2 baseline step");

                    /* Fail BOTH charge_enable and input_suspend writes first */
                    HCHECK(chmod(ce_path, 0444) == 0 && chmod(is_path, 0444) == 0,
                           "R1 P0-2 chmod charge_enable & input_suspend 0444");
                    (void)w39_write_rel_fmt(sr4, "/sys/class/power_supply/usb/online", "1\n");
                    (void)w39_write_rel_fmt(sr4, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "1\n");
                    HCHECK(w39_guard_step(&c4, 211000LL, 211000ULL, &sn) == W39_OK &&
                           sn.typec_lpd_active && sn.typec_alert_seq == 0ULL &&
                           (sn.active_fuses & W39_FUSE_TYPEC_LPD_MOISTURE) != 0U,
                           "R1 P0-2 both cutoff writes fail keeps fault latch & holds alert_seq=0");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/typec_safety_alert.state", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "alert_active=0") != NULL,
                           "R1 P0-2 alert.state stays alert_active=0 while both cutoff writes fail");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/charge_policy.state", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "typec_lpd_active=0") != NULL &&
                           strstr(abuf, "typec_antiburn_active=0") != NULL &&
                           strstr(abuf, "typec_alert_seq=0") != NULL,
                           "R1 P0-2 charge_policy.state gates typec_lpd_active=0 while cutoff unconfirmed");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "\"typec_cutoff_confirmed\":0") != NULL,
                           "R1 P0-2 guard.status reports typec_cutoff_confirmed=0");

                    /* Restore charge_enable only -> input_suspend still fails (partial cutoff MUST stay gated) */
                    HCHECK(chmod(ce_path, 0644) == 0, "R1 P0-2 restore charge_enable only");
                    HCHECK(w39_guard_step(&c4, 212000LL, 212000ULL, &sn) == W39_OK &&
                           sn.typec_lpd_active && sn.typec_alert_seq == 0ULL,
                           "R1 P0-2 input_suspend fail still gates alert_seq=0");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/charge_policy.state", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "typec_lpd_active=0") != NULL,
                           "R1 P0-2 charge_policy.state still gates typec_lpd_active=0 on partial cutoff");

                    /* Restore input_suspend -> retry succeeds -> cutoff_confirmed=1 -> publish LPD & seq=1 */
                    HCHECK(chmod(is_path, 0644) == 0, "R1 P0-2 restore input_suspend 0644");
                    HCHECK(w39_guard_step(&c4, 213000LL, 213000ULL, &sn) == W39_OK &&
                           sn.typec_lpd_active && sn.typec_alert_seq == 1ULL,
                           "R1 P0-2 cutoff retry succeeds & bumps alert_seq=1");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/typec_safety_alert.json", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "\"alert_active\":true") != NULL &&
                           strstr(abuf, "\"cutoff_confirmed\":true") != NULL &&
                           strstr(abuf, "\"alert_token\":\"LPD\"") != NULL &&
                           strstr(abuf, "\"alert_seq\":1") != NULL,
                           "R1 P0-2 alert.json publishes LPD after cutoff confirmed");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/charge_policy.state", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "typec_lpd_active=1") != NULL &&
                           strstr(abuf, "typec_alert_seq=1") != NULL,
                           "R1 P0-2 charge_policy.state publishes typec_lpd_active=1 after cutoff confirmed");
                    HCHECK(read_rel(sr4, "/sys/class/xm_power/charger/charge_interface/charge_enable", buf, sizeof(buf)) == W39_OK &&
                           strstr(buf, "0") != NULL &&
                           read_rel(sr4, "/sys/class/xm_power/charger/charge_interface/input_suspend", buf, sizeof(buf)) == W39_OK &&
                           strstr(buf, "1") != NULL,
                           "R1 P0-2 both sysfs cutoff writes committed on retry");

                    /* R1 P0-2b: Combined LPD_ANTIBURN popup token/event/action & recovery clear */
                    (void)w39_write_rel_fmt(sr4, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "1\n");
                    (void)w39_write_rel_fmt(sr4, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "670\n");
                    HCHECK(w39_guard_step(&c4, 214000LL, 214000ULL, &sn) == W39_OK &&
                           sn.typec_lpd_active && sn.typec_antiburn_active && sn.typec_alert_seq == 2ULL,
                           "R1 P0-2 LPD+ANTIBURN combo bumps alert_seq=2");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/typec_safety_alert.json", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "\"alert_token\":\"LPD_ANTIBURN\"") != NULL &&
                           strstr(abuf, "\"popup_event\":\"TYPEC_SAFETY_ALERT=LPD_ANTIBURN$sendcommonevent\"") != NULL &&
                           strstr(abuf, "\"action\":\"unplug_dry_and_cool\"") != NULL &&
                           strstr(abuf, "\"cutoff_confirmed\":true") != NULL &&
                           strstr(abuf, "\"dismiss\":false") != NULL,
                           "R1 P0-2 LPD_ANTIBURN alert.json carries exact token, popup_event & action");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/charge_policy.state", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "typec_lpd_active=1") != NULL &&
                           strstr(abuf, "typec_antiburn_active=1") != NULL,
                           "R1 P0-2 charge_policy.state publishes both lpd=1 & antiburn=1");

                    (void)w39_write_rel_fmt(sr4, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
                    (void)w39_write_rel_fmt(sr4, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
                    (void)w39_write_rel_fmt(sr4, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "450\n");
                    HCHECK(w39_guard_step(&c4, 215000LL, 215000ULL, &sn) == W39_OK &&
                           !sn.typec_lpd_active && !sn.typec_antiburn_active && sn.typec_alert_seq == 3ULL,
                           "R1 P0-2 LPD_ANTIBURN full recovery clears both faults (seq=3)");
                    HCHECK(read_rel(sr4, "/data/vendor/dijun/typec_safety_alert.json", abuf, sizeof(abuf)) == W39_OK &&
                           strstr(abuf, "\"alert_active\":false") != NULL &&
                           strstr(abuf, "\"alert_token\":\"CLEAR\"") != NULL &&
                           strstr(abuf, "\"dismiss\":true") != NULL,
                           "R1 P0-2 LPD_ANTIBURN recovery emits dismiss=true & CLEAR");
                    w39_guard_destroy(&c4);
                    rm_tree(sr4);
                }
            }
            rm_tree(sr3);
        }
    }

    int fd1 = count_fds();
    HCHECK(fd1 == fd0, "zero FD leak");
    rm_tree(sr);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("WAVE_H1B_REVCHG_LPD_SUMMARY pass=%d fail=%d fd=%d->%d\n", p, f, fd0, fd1);
    return f == 0 ? 0 : 1;
}
