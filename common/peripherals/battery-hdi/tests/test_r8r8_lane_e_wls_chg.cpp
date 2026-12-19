/* SPDX-License-Identifier: Apache-2.0
 * test_r8r8_lane_e_wls_chg.cpp - R8-r8 Lane E regression suite for:
 *   - dijun_battery_ro: wireless-only stale wired policy isolation, subpmic-battery fallback,
 *     in_settle wls_vi_valid=0 retry, honest super_quick fallback (30W vs 50W), no stale 20V hint
 *   - pd_jeita_guard: cached_adapter_src reset on direct wired<->wireless swap, real_type=WIRELESS,
 *     subpmic-battery fallback, 5-arg SET soc_control strict parser
 *   - ClassifyUeventPacket: POWER_SUPPLY_{QUICK_CHARGE_TYPE,TX_ADAPTER,WLS_MAX_POWER} force_refresh
 */
#define DIJUN_HOST_TEST 1

#include "dijun_battery_ro.h"
#include "dijun_w39_guard.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define ECHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; std::fprintf(stderr, "[LANE_E_BSP_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

#include "classify_uevent.inc"

static void rm_tree(const char *path)
{
    struct stat st{};
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
        char child[W39_PATH_MAX];
        std::snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        rm_tree(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static void wnode(const char *sr, const char *rel, const char *val)
{
    (void)w39_write_rel_fmt(sr, rel, "%s", val);
}

static void unode(const char *sr, const char *rel)
{
    char p[W39_PATH_MAX];
    if (w39_join_root(p, sizeof(p), sr, rel) == W39_OK)
        (void)unlink(p);
}

int main()
{
    const char *base = std::getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = std::getenv("TMPDIR");
    if (!base || !base[0]) base = ".";

    char tmpl[256];
    std::snprintf(tmpl, sizeof(tmpl), "%s/le_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    ECHECK(sr != nullptr, "mkdtemp lane_e bsp");
    if (!sr) return 1;

    wnode(sr, "/proc/uptime", "60.00 120.00\n");
    wnode(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    wnode(sr, "/sys/class/power_supply/battery/capacity", "65\n");
    wnode(sr, "/sys/class/power_supply/battery/temp", "310\n");
    wnode(sr, "/sys/class/power_supply/battery/voltage_now", "4150000\n");
    wnode(sr, "/sys/class/power_supply/battery/present", "1\n");
    wnode(sr, "/sys/class/power_supply/battery/status", "Charging\n");
    wnode(sr, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    wnode(sr, "/data/vendor/dijun/unattended_mode", "0\n");

    /* 1. dijun_battery_ro: wired 90W -> wireless-only with stale USB_PD charge_policy.state */
    wnode(sr, "/sys/class/power_supply/usb/online", "1\n");
    wnode(sr, "/sys/class/power_supply/wireless/online", "0\n");
    wnode(sr, "/sys/class/power_supply/usb/type", "USB_PD\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/power_max", "90\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "4\n");
    wnode(sr, "/data/vendor/dijun/charge_policy.state",
          "adapter_max_w=90\nadapter_vmax_mv=20000\nadapter_imax_ma=4500\n"
          "quick_charge_type=4\npd_verified=1\nreal_type=USB_PD\n"
          "usb_online_state=1\nwls_online_state=0\n");
    dijun_battery_ro_set_sysroot(sr);
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    DijunBatteryRoSnapshot snap{};
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 90000, "wired baseline 90W");

    /* Direct swap to wireless-only (no 0/0 sample) while charge_policy.state is still stale */
    wnode(sr, "/sys/class/power_supply/usb/online", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/online", "1\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/power_max", "0\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "0\n");
    wnode(sr, "/sys/class/subpmic-battery/power_max", "15\n");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "1\n");
    wnode(sr, "/sys/class/power_supply/wireless/voltage_max", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/current_max", "0\n");
    dijun_battery_ro_test_set_mono_ms(1, 10100);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.plugged_type == 3 &&
           snap.display_power_mw == 15000 && snap.charge_type == 5 &&
           snap.plugged_max_volt_uv != 20000000,
           "wireless swap rejects stale 90W/20V USB_PD policy and uses subpmic 15W");

    /* Stale policy with real_type=none but usb_online_state=1, wls_online_state=0 */
    wnode(sr, "/data/vendor/dijun/charge_policy.state",
          "adapter_max_w=90\nadapter_vmax_mv=20000\nreal_type=none\n"
          "usb_online_state=1\nwls_online_state=0\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 15000,
           "wireless swap rejects stale real_type=none wired policy via online_state");

    /* in_settle wls_vi_valid=0 retry on same timestamp */
    wnode(sr, "/sys/class/subpmic-battery/power_max", "0\n");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/voltage_max", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/current_max", "0\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 5000,
           "wireless 0/0 V/I during settle -> 5W BPP initially");
    wnode(sr, "/sys/class/power_supply/wireless/voltage_max", "12000000\n");
    wnode(sr, "/sys/class/power_supply/wireless/current_max", "1250000\n");
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 15000 && snap.charge_type == 5,
           "wireless in_settle re-reads V/I at same timestamp -> 15W");

    /* subpmic quick_charge_type fallback when power_max=0 and V/I=0 */
    wnode(sr, "/sys/class/power_supply/wireless/voltage_max", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/current_max", "0\n");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "3\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 30000 && snap.charge_type == 6,
           "wireless qt=3 fallback -> 30W (not 50W)");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "4\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 50000 && snap.charge_type == 6,
           "wireless qt=4 fallback -> 50W");

    /* Updated WIRELESS policy accepted */
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "0\n");
    wnode(sr, "/data/vendor/dijun/charge_policy.state",
          "adapter_max_w=50\nadapter_vmax_mv=20000\nadapter_imax_ma=2500\n"
          "quick_charge_type=4\npd_verified=0\nreal_type=WIRELESS\n"
          "usb_online_state=0\nwls_online_state=1\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 50000 && snap.is_turbo == 1,
           "wireless accepts updated WIRELESS 50W policy");

    /* Legacy WIRELESS policy without online_state keys still accepted */
    wnode(sr, "/data/vendor/dijun/charge_policy.state",
          "adapter_max_w=30\nquick_charge_type=4\nreal_type=WIRELESS\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 30000,
           "wireless accepts legacy WIRELESS 30W policy");
    unode(sr, "/data/vendor/dijun/charge_policy.state");

    /* 2. pd_jeita_guard: cached_adapter_src reset + real_type=WIRELESS + subpmic fallback + 5-arg soc_control */
    w39_guard_config_t cfg{};
    std::snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;
    w39_guard_ctx_t gctx{};
    ECHECK(w39_guard_init(&gctx, &cfg) == W39_OK, "w39_guard_init");
    wnode(sr, "/sys/class/power_supply/usb/online", "1\n");
    wnode(sr, "/sys/class/power_supply/wireless/online", "0\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/power_max", "90\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "4\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD\n");
    wnode(sr, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    wnode(sr, "/sys/class/power_supply/usb/current_max", "4500000\n");
    w39_guard_snapshot_t gs{};
    ECHECK(w39_guard_step(&gctx, 60000LL, 20000ULL, &gs) == W39_OK && gs.adapter_max_w == 90,
           "guard wired step 90W");

    /* Direct swap to wireless without 0/0 step; charger_common still stale real_type=USB_PD, power_max=0 */
    wnode(sr, "/sys/class/power_supply/usb/online", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/online", "1\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/power_max", "0\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "0\n");
    wnode(sr, "/sys/class/subpmic-battery/power_max", "10\n");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "1\n");
    wnode(sr, "/sys/class/power_supply/wireless/voltage_max", "9000000\n");
    wnode(sr, "/sys/class/power_supply/wireless/current_max", "1100000\n");
    ECHECK(w39_guard_step(&gctx, 60500LL, 20500ULL, &gs) == W39_OK &&
           gs.adapter_max_w == 10 && gs.quick_charge_type == 1 &&
           std::strcmp(gs.real_type, "WIRELESS") == 0,
           "guard direct swap resets cached 90W, reads subpmic 10W, sets real_type=WIRELESS");

    char resp[128]{};
    ECHECK(w39_pd_jeita_ipc_handle_line(&gctx, 61000LL, 21000ULL, "SET soc_control 1 95 100 1 1", resp, sizeof(resp)) == W39_OK &&
           std::strncmp(resp, "OK ", 3) == 0, "guard IPC 5-arg soc_control 1 95 100 1 1 OK");
    ECHECK(w39_pd_jeita_ipc_handle_line(&gctx, 61000LL, 21000ULL, "SET soc_control 1 95 100 1 1 1", resp, sizeof(resp)) == -EINVAL,
           "guard IPC 6-arg soc_control rejected");
    ECHECK(w39_pd_jeita_ipc_handle_line(&gctx, 61000LL, 21000ULL, "SET soc_control 1 95 100 1 x", resp, sizeof(resp)) == -EINVAL,
           "guard IPC trailing alpha soc_control rejected");
    ECHECK(w39_pd_jeita_ipc_handle_line(&gctx, 61000LL, 21000ULL, "SET soc_control 1 95 100 1 16", resp, sizeof(resp)) == -EINVAL,
           "guard IPC aux=16 soc_control rejected");
    ECHECK(w39_pd_jeita_ipc_handle_line(&gctx, 61000LL, 21000ULL, "SET soc_control 1 95 100 1 -1", resp, sizeof(resp)) == -EINVAL,
           "guard IPC aux=-1 soc_control rejected");
    w39_guard_destroy(&gctx);

    /* 3. ClassifyUeventPacket */
    bool pwr = false, prst = false, fref = false;
    const char u1[] = "ACTION=change\0SUBSYSTEM=xm_power\0POWER_SUPPLY_QUICK_CHARGE_TYPE=4";
    ClassifyUeventPacket(u1, sizeof(u1), false, pwr, prst, fref);
    ECHECK(pwr && !prst && fref, "uevent QUICK_CHARGE_TYPE triggers force_refresh");
    const char u2[] = "ACTION=change\0SUBSYSTEM=xm_power\0POWER_SUPPLY_TX_ADAPTER=8";
    ClassifyUeventPacket(u2, sizeof(u2), false, pwr, prst, fref);
    ECHECK(pwr && !prst && fref, "uevent TX_ADAPTER triggers force_refresh");
    const char u3[] = "ACTION=change\0SUBSYSTEM=xm_power\0POWER_SUPPLY_WLS_MAX_POWER=50";
    ClassifyUeventPacket(u3, sizeof(u3), false, pwr, prst, fref);
    ECHECK(pwr && !prst && fref, "uevent WLS_MAX_POWER triggers force_refresh");
    const char u4[] = "ACTION=change\0SUBSYSTEM=xm_power\0MCA_LOG_FULL_EVENT=1\0POWER_SUPPLY_WLS_MAX_POWER=50";
    ClassifyUeventPacket(u4, sizeof(u4), false, pwr, prst, fref);
    ECHECK(pwr && !prst && fref, "uevent MCA_LOG_FULL_EVENT preserves co-located WLS_MAX_POWER");
    const char u4b[] = "ACTION=change\0SUBSYSTEM=xm_power\0MCA_LOG_FULL_EVENT=1";
    ClassifyUeventPacket(u4b, sizeof(u4b), false, pwr, prst, fref);
    ECHECK(!pwr && !fref, "uevent pure MCA_LOG_FULL_EVENT remains filtered");
    const char u4c[] = "ACTION=change\0SUBSYSTEM=xm_power\0MCA_LOG_FULL_EVENT=1\0POWER_SUPPLY_TX_ADAPTER=14";
    ClassifyUeventPacket(u4c, sizeof(u4c), false, pwr, prst, fref);
    ECHECK(pwr && !prst && fref, "uevent MCA_LOG_FULL_EVENT preserves co-located TX_ADAPTER");
    const char u4d[] = "ACTION=change\0SUBSYSTEM=xm_power\0MCA_LOG_FULL_EVENT=1\0POWER_SUPPLY_QUICK_CHARGE_TYPE=4";
    ClassifyUeventPacket(u4d, sizeof(u4d), false, pwr, prst, fref);
    ECHECK(pwr && !prst && fref, "uevent MCA_LOG_FULL_EVENT preserves co-located QUICK_CHARGE_TYPE");
    const char u5[] = "ACTION=change\0SUBSYSTEM=xm_power\0MCA_LOG_FULL_EVENT=1\0LPD_STATUS=1";
    ClassifyUeventPacket(u5, sizeof(u5), false, pwr, prst, fref);
    ECHECK(pwr && fref, "uevent LPD_STATUS still bypasses MCA_LOG_FULL_EVENT");
    const char u6[] = "ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=1";
    ClassifyUeventPacket(u6, sizeof(u6), false, pwr, prst, fref);
    ECHECK(pwr && !prst && !fref, "uevent ONLINE=1 does not set force_refresh");
    const char u7[] = "ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=0";
    ClassifyUeventPacket(u7, sizeof(u7), false, pwr, prst, fref);
    ECHECK(pwr && prst, "uevent ONLINE=0 sets plug_reset");

    /* 4. Wireless 50W protocol reporting at 100% FULL (nominal 20V*2.5A, no 5251 tear) */
    unode(sr, "/data/vendor/dijun/charge_policy.state");
    wnode(sr, "/sys/class/power_supply/battery/capacity", "100\n");
    wnode(sr, "/sys/class/power_supply/battery/status", "Full\n");
    wnode(sr, "/sys/class/power_supply/usb/online", "0\n");
    wnode(sr, "/sys/class/power_supply/wireless/online", "1\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/power_max", "50\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "4\n");
    wnode(sr, "/sys/class/subpmic-battery/power_max", "50\n");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "4\n");
    wnode(sr, "/sys/class/power_supply/wireless/voltage_max", "20000000\n");
    wnode(sr, "/sys/class/power_supply/wireless/current_max", "2500000\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.plugged_type == 3 &&
           snap.capacity == 100 && snap.charge_state == 3 &&
           snap.display_power_mw == 50000 && snap.charge_type == 6,
           "wireless 100% FULL reports 50000 mW super wireless (not 5251 mW)");
    /* Even with charger_common/subpmic power_max=0, nominal 20V*2.5A yields 50000 mW */
    wnode(sr, "/sys/class/xm_power/charger/charger_common/power_max", "0\n");
    wnode(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "0\n");
    wnode(sr, "/sys/class/subpmic-battery/power_max", "0\n");
    wnode(sr, "/sys/class/subpmic-battery/quick_charge_type", "0\n");
    dijun_battery_ro_invalidate_telem_cache(1);
    ECHECK(dijun_battery_ro_sample(&snap) == 0 && snap.display_power_mw == 50000,
           "wireless 100% FULL V*I fallback 20V*2.5A == 50000 mW");

    dijun_battery_ro_test_set_mono_ms(0, 0);
    dijun_battery_ro_set_sysroot("/");
    rm_tree(sr);

    std::printf("R8R8_LANE_E_BSP_SUMMARY pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
