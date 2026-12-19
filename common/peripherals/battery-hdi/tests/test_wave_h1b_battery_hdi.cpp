/* SPDX-License-Identifier: Apache-2.0
 * test_wave_h1b_battery_hdi.cpp - Dedicated Wave H1-B 3-mode host verification for
 * HMOS Settings.hap native `wireless_tx_status` <-> BatteryInterfaceImpl <-> pd_jeita.v1
 * and uevent-driven `WIRELESS_TX_STATUS=<n>$sendcommonevent` push (zero periodic polling).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "battery/v2_0/ibattery_interface.h"
#include "dijun_w39_guard.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace OHOS;
using namespace OHOS::HDI::Battery::V2_0;

namespace {

std::atomic<int> g_pass{0};
std::atomic<int> g_fail{0};

void Check(bool cond, const char* msg)
{
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        std::fprintf(stderr, "[H1B_BAT_HDI_FAIL] %s\n", msg);
    }
}

int CountOpenFds()
{
    DIR* d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent* de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

void RemoveTree(const std::string& p)
{
    struct stat st{};
    if (lstat(p.c_str(), &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(p.c_str());
        return;
    }
    DIR* d = opendir(p.c_str());
    if (!d) return;
    struct dirent* de;
    while ((de = readdir(d)) != nullptr) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
        RemoveTree(p + "/" + de->d_name);
    }
    closedir(d);
    (void)rmdir(p.c_str());
}

void WriteRel(const std::string& root, const char* rel, const char* val)
{
    (void)w39_write_rel_fmt(root.c_str(), rel, "%s", val);
}

class UeventCaptureCb : public IBatteryCallback {
public:
    int32_t Update(const BatteryInfo& ev) override
    {
        std::lock_guard<std::mutex> lk(mtx_);
        uevents_.push_back(ev.uevent);
        cv_.notify_all();
        return HDF_SUCCESS;
    }

    bool WaitForUevent(const std::string& needle, int timeout_ms)
    {
        std::unique_lock<std::mutex> lk(mtx_);
        return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
            for (const auto& u : uevents_) {
                if (u == needle) return true;
            }
            return false;
        });
    }

private:
    std::mutex mtx_;
    std::condition_variable cv_;
    std::vector<std::string> uevents_;
};

void SetupRoot(const std::string& r)
{
    WriteRel(r, "/proc/uptime", "100.00 200.00\n");
    WriteRel(r, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    WriteRel(r, "/sys/class/power_supply/battery/capacity", "72\n");
    WriteRel(r, "/sys/class/power_supply/battery/temp", "300\n");
    WriteRel(r, "/sys/class/power_supply/battery/voltage_now", "4180000\n");
    WriteRel(r, "/sys/class/power_supply/battery/current_now", "-250000\n");
    WriteRel(r, "/sys/class/power_supply/battery/current_avg", "-250000\n");
    WriteRel(r, "/sys/class/power_supply/battery/present", "1\n");
    WriteRel(r, "/sys/class/power_supply/battery/status", "Discharging\n");
    WriteRel(r, "/sys/class/power_supply/battery/health", "Good\n");
    WriteRel(r, "/sys/class/power_supply/battery/technology", "Li-poly\n");
    WriteRel(r, "/sys/class/power_supply/battery/charge_full_design", "6100000\n");
    WriteRel(r, "/sys/class/power_supply/battery/charge_full", "6050000\n");
    WriteRel(r, "/sys/class/power_supply/battery/charge_counter", "4400000\n");
    WriteRel(r, "/sys/class/power_supply/usb/online", "0\n");
    WriteRel(r, "/sys/class/power_supply/ac/online", "0\n");
    WriteRel(r, "/sys/class/power_supply/wireless/online", "0\n");
    WriteRel(r, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    WriteRel(r, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    WriteRel(r, "/sys/class/thermal/thermal_zone0/type", "charger_therm\n");
    WriteRel(r, "/sys/class/thermal/thermal_zone0/temp", "30000\n");
    WriteRel(r, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    WriteRel(r, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    WriteRel(r, "/sys/class/thermal/thermal_zone2/type", "conn_therm\n");
    WriteRel(r, "/sys/class/thermal/thermal_zone2/temp", "29000\n");
    WriteRel(r, "/sys/class/xm_power/charger/charge_interface/iin_limit", "dijun_pd_guard buck 0\n");
    WriteRel(r, "/sys/class/xm_power/charger/charge_interface/ichg_limit", "dijun_pd_guard buck 0\n");
    WriteRel(r, "/sys/class/xm_power/charger/charge_interface/charge_enable", "dijun_pd_guard buck 1\n");
    WriteRel(r, "/sys/class/xm_power/charger/charge_interface/input_suspend", "dijun_pd_guard buck 0\n");
    WriteRel(r, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "22000000\n");
    WriteRel(r, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit", "0\n");
    WriteRel(r, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit", "0\n");
    WriteRel(r, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
    WriteRel(r, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "0\n");
    WriteRel(r, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod", "0\n");
    WriteRel(r, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", "0\n");
    WriteRel(r, "/sys/class/xm_power/charger/smart_charge/smart_chg", "5242896\n");
    WriteRel(r, "/sys/class/xm_power/charger/smart_charge/smart_fv", "0\n");
    WriteRel(r, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    WriteRel(r, "/sys/class/xm_power/hw_monitor/lpd/lpd_charging", "0\n");
    WriteRel(r, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    WriteRel(r, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V", "0\n");
    WriteRel(r, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "290\n");
    WriteRel(r, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2", "295\n");
    WriteRel(r, "/data/vendor/dijun/unattended_mode", "0\n");
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <libbattery_interface_service_2.0.z.so>\n", argv[0]);
        return 2;
    }
    const char* base = std::getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = std::getenv("TMPDIR");
    if (!base || !base[0]) return 2;

    std::string tmpl = std::string(base) + "/hb_XXXXXX";
    std::vector<char> tbuf(tmpl.begin(), tmpl.end());
    tbuf.push_back('\0');
    char* mdir = mkdtemp(tbuf.data());
    if (!mdir) return 2;
    std::string root(mdir);
    std::string sock_path = root + W39_PD_JEITA_SOCK_REL;
    Check(sock_path.size() < 107U, "AF_UNIX sun_path < 107B");

    int fd0 = CountOpenFds();
    SetupRoot(root);

    void* dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    Check(dl != nullptr, "dlopen libbattery_interface_service_2.0.z.so");
    if (!dl) {
        RemoveTree(root);
        return 1;
    }
    using GetImplFn = IBatteryInterface* (*)();
    auto get_impl = reinterpret_cast<GetImplFn>(dlsym(dl, "BatteryInterfaceImplGetInstance"));
    Check(get_impl != nullptr, "dlsym BatteryInterfaceImplGetInstance");

    {
        sptr<IBatteryInterface> svc(get_impl());
        Check(svc != nullptr, "create BatteryInterfaceImpl");
        Check(svc->SetBatteryConfig("__dijun_test_sysroot", root) == HDF_SUCCESS, "set test sysroot");

        bool sup = false;
        Check(svc->IsBatteryConfigSupported("wireless_tx_status", sup) == HDF_SUCCESS && sup,
              "IsBatteryConfigSupported(wireless_tx_status) == true");
        Check(svc->SetBatteryConfig("wireless_tx_status", "2") == HDF_ERR_INVALID_PARAM,
              "reject invalid wireless_tx_status='2'");
        Check(svc->SetBatteryConfig("wireless_tx_status", "") == HDF_ERR_INVALID_PARAM,
              "reject empty wireless_tx_status");
        std::string nul_v("1\0bad", 5);
        Check(svc->SetBatteryConfig("wireless_tx_status", nul_v) == HDF_ERR_INVALID_PARAM,
              "reject embedded NUL wireless_tx_status");
        Check(svc->SetBatteryConfig("wireless_tx_status", "1") == HDF_FAILURE,
              "fail-closed without pd_jeita.v1 socket");

        w39_guard_config_t cfg{};
        std::snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", root.c_str());
        cfg.policy = W39_CHG_POLICY_DRP_DAILY;
        cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
        cfg.revchg_request = -1;
        w39_guard_ctx_t gctx{};
        Check(w39_guard_init(&gctx, &cfg) == W39_OK, "guard init");
        w39_guard_set_test_peer_uid(&gctx, true, static_cast<uint32_t>(getuid()));
        int lfd = w39_pd_jeita_ipc_listen_open(sock_path.c_str());
        Check(lfd >= 0, "guard ipc listen open");

        std::atomic<bool> stop{false};
        std::atomic<uint64_t> mono_ms{100000ULL};
        std::thread srv([&]() {
            while (!stop.load(std::memory_order_acquire)) {
                struct pollfd pfd{lfd, POLLIN, 0};
                if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
                    uint64_t now = mono_ms.fetch_add(100ULL, std::memory_order_acq_rel);
                    (void)w39_pd_jeita_ipc_accept_pending(&gctx, lfd, static_cast<int64_t>(now), now, 16);
                }
            }
        });

        /* Inject a real SOCK_DGRAM socketpair for MonitorLoop uevent wakeups */
        int sp[2] = {-1, -1};
        Check(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sp) == 0, "socketpair uevent");
        (void)fcntl(sp[0], F_SETFL, O_NONBLOCK);
        Check(svc->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(sp[0])) == HDF_SUCCESS,
              "install test uevent fd");
        close(sp[0]);
        sp[0] = -1;
        sptr<UeventCaptureCb> cb(new UeventCaptureCb());
        Check(svc->Register(cb) == HDF_SUCCESS, "register IBatteryCallback");

        /* Give monitor loop initial sample time */
        usleep(80000);

        std::string val;
        /* Low battery (<20%) interlock returns HDF_ERR_DEVICE_BUSY */
        WriteRel(root, "/sys/class/power_supply/battery/capacity", "18\n");
        Check(svc->SetBatteryConfig("wireless_tx_status", "1") == HDF_ERR_DEVICE_BUSY,
              "SOC=18% returns HDF_ERR_DEVICE_BUSY");
        WriteRel(root, "/sys/class/power_supply/battery/capacity", "72\n");

        /* Enable wireless_tx_status=1 -> standby (1) -> uevent triggers WIRELESS_TX_STATUS=1$sendcommonevent */
        Check(svc->SetBatteryConfig("wireless_tx_status", "1") == HDF_SUCCESS,
              "SetBatteryConfig(wireless_tx_status, 1) succeeds");
        WriteRel(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
        static const char kUevOn[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_CHG_MODE=1\0";
        Check(send(sp[1], kUevOn, sizeof(kUevOn), 0) == static_cast<ssize_t>(sizeof(kUevOn)),
              "send REVERSE_CHG_MODE=1 uevent");
        Check(cb->WaitForUevent("WIRELESS_TX_STATUS=1$sendcommonevent", 1500),
              "callback receives WIRELESS_TX_STATUS=1$sendcommonevent");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "1",
              "GetBatteryConfig(wireless_tx_status) == 1");

        /* Transition to active transfer (state=4): guard ingests kernel uevent & publishes charge_policy.state,
         * BatteryInterfaceImpl wakes on same uevent and pushes WIRELESS_TX_STATUS=2$sendcommonevent */
        WriteRel(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "4\n");
        static const char kUevXfer[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_CHG_STATE=4\0";
        uint64_t t_xfer = mono_ms.fetch_add(100ULL, std::memory_order_acq_rel);
        Check(w39_guard_ingest_uevent(&gctx, kUevXfer, sizeof(kUevXfer), t_xfer),
              "guard ingests REVERSE_CHG_STATE=4");
        Check(w39_guard_step(&gctx, static_cast<int64_t>(t_xfer), t_xfer, nullptr) == W39_OK,
              "guard publishes wireless_tx_status=2");
        Check(send(sp[1], kUevXfer, sizeof(kUevXfer), 0) == static_cast<ssize_t>(sizeof(kUevXfer)),
              "send REVERSE_CHG_STATE=4 uevent");
        Check(cb->WaitForUevent("WIRELESS_TX_STATUS=2$sendcommonevent", 1500),
              "callback receives WIRELESS_TX_STATUS=2$sendcommonevent");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "2",
              "GetBatteryConfig(wireless_tx_status) == 2");

        /* Disable wireless_tx_status=0 -> WIRELESS_TX_STATUS=0$sendcommonevent */
        Check(svc->SetBatteryConfig("wireless_tx_status", "0") == HDF_SUCCESS,
              "SetBatteryConfig(wireless_tx_status, 0) succeeds");
        WriteRel(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "2\n");
        static const char kUevOff[] = "SUBSYSTEM=xm_power\0POWER_SUPPLY_REVERSE_CHG_STATE=2\0POWER_SUPPLY_REVERSE_FOD=0\0";
        Check(send(sp[1], kUevOff, sizeof(kUevOff), 0) == static_cast<ssize_t>(sizeof(kUevOff)),
              "send REVERSE_CHG_STATE=2 uevent");
        Check(cb->WaitForUevent("WIRELESS_TX_STATUS=0$sendcommonevent", 1500),
              "callback receives WIRELESS_TX_STATUS=0$sendcommonevent");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "0",
              "GetBatteryConfig(wireless_tx_status) == 0");

        /* LPD liquid fault uevent -> guard publishes lpd_active -> BatteryHDI pushes TYPEC_SAFETY_ALERT=LPD */
        WriteRel(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "1\n");
        static const char kUevLpd[] = "SUBSYSTEM=xm_power\0LPD_STATUS=1\0";
        uint64_t t_lpd = mono_ms.fetch_add(100ULL, std::memory_order_acq_rel);
        Check(w39_guard_ingest_uevent(&gctx, kUevLpd, sizeof(kUevLpd), t_lpd), "guard ingests LPD_STATUS=1");
        Check(w39_guard_step(&gctx, static_cast<int64_t>(t_lpd), t_lpd, nullptr) == W39_OK,
              "guard publishes LPD alert");
        Check(send(sp[1], kUevLpd, sizeof(kUevLpd), 0) == static_cast<ssize_t>(sizeof(kUevLpd)),
              "send LPD_STATUS=1 uevent");
        Check(cb->WaitForUevent("TYPEC_SAFETY_ALERT=LPD$sendcommonevent", 1500),
              "callback receives TYPEC_SAFETY_ALERT=LPD$sendcommonevent");

        /* LPD dry recovery uevent -> guard clears lpd_active -> BatteryHDI pushes TYPEC_SAFETY_ALERT=CLEAR */
        WriteRel(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
        static const char kUevLpdDry[] = "SUBSYSTEM=xm_power\0LPD_STATUS=0\0";
        uint64_t t_dry = mono_ms.fetch_add(100ULL, std::memory_order_acq_rel);
        Check(w39_guard_ingest_uevent(&gctx, kUevLpdDry, sizeof(kUevLpdDry), t_dry), "guard ingests LPD_STATUS=0");
        Check(w39_guard_step(&gctx, static_cast<int64_t>(t_dry), t_dry, nullptr) == W39_OK,
              "guard publishes LPD clear");
        Check(send(sp[1], kUevLpdDry, sizeof(kUevLpdDry), 0) == static_cast<ssize_t>(sizeof(kUevLpdDry)),
              "send LPD_STATUS=0 uevent");
        Check(cb->WaitForUevent("TYPEC_SAFETY_ALERT=CLEAR$sendcommonevent", 1500),
              "callback receives TYPEC_SAFETY_ALERT=CLEAR$sendcommonevent");

        Check(svc->UnRegister() == HDF_SUCCESS, "unregister callback");

        /* Initial non-zero wireless_tx_status push on fresh service instance (before any had_prev transition) */
        Check(svc->SetBatteryConfig("wireless_tx_status", "1") == HDF_SUCCESS,
              "arm wireless_tx_status=1 before fresh instance check");
        {
            sptr<IBatteryInterface> svc2(get_impl());
            Check(svc2 != nullptr, "create second BatteryInterfaceImpl");
            Check(svc2->SetBatteryConfig("__dijun_test_sysroot", root) == HDF_SUCCESS, "set sysroot on svc2");
            sptr<UeventCaptureCb> cb2(new UeventCaptureCb());
            Check(svc2->Register(cb2) == HDF_SUCCESS, "register cb2 on fresh svc2");
            Check(cb2->WaitForUevent("WIRELESS_TX_STATUS=1$sendcommonevent", 1500),
                  "fresh instance emits initial non-zero WIRELESS_TX_STATUS=1$sendcommonevent");
            Check(svc2->UnRegister() == HDF_SUCCESS, "unregister cb2");
        }
        Check(svc->SetBatteryConfig("wireless_tx_status", "0") == HDF_SUCCESS,
              "cleanup wireless_tx_status=0");
        close(sp[1]);
        stop.store(true, std::memory_order_release);
        srv.join();
        close(lfd);
        w39_guard_destroy(&gctx);
    }

    dlclose(dl);
    int fd1 = CountOpenFds();
    Check(fd1 == fd0, "zero FD leak");
    RemoveTree(root);

    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("WAVE_H1B_BATTERY_HDI_SUMMARY pass=%d fail=%d fd=%d->%d\n", p, f, fd0, fd1);
    return f == 0 ? 0 : 1;
}
