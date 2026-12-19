/* SPDX-License-Identifier: Apache-2.0
 * test_mod10_b1_battery_ipc.cpp - End-to-end host test for BatteryInterfaceImpl
 * wireless_tx delegation over /dev/unix/socket/dijun/pd_jeita.v1 (zero /sys writes,
 * SO_PEERCRED auth, 0x20 interlock HDF_ERR_DEVICE_BUSY, rollback, Fail-Closed, TSan).
 */
#include <atomic>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "battery/v2_0/ibattery_callback.h"
#include "battery/v2_0/ibattery_interface.h"
#include "dijun_w39_guard.h"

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
        fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

int CountOpenFds()
{
    DIR* d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent* de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

int64_t NowMs()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

void MkdirP(const std::string& path)
{
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    (void)mkdir(path.c_str(), 0755);
}

void RemoveTree(const std::string& path)
{
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path.c_str());
        return;
    }
    DIR* d = opendir(path.c_str());
    if (!d) return;
    struct dirent* de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        RemoveTree(path + "/" + de->d_name);
    }
    closedir(d);
    (void)rmdir(path.c_str());
}

void WriteNode(const std::string& root, const std::string& rel, const std::string& val)
{
    std::string full = root + rel;
    size_t sl = full.find_last_of('/');
    if (sl != std::string::npos) {
        MkdirP(full.substr(0, sl));
    }
    int fd = open(full.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)write(fd, val.data(), val.size());
        close(fd);
    }
}

void SetupMockRoot(const std::string& root)
{
    const char* dirs[] = {
        "/sys/class/power_supply/battery",
        "/sys/class/power_supply/usb",
        "/sys/class/power_supply/wireless",
        "/sys/class/drm/card0-DP-1",
        "/sys/class/xm_power/charger/charge_interface",
        "/sys/class/xm_power/charger/charger_thermal",
        "/sys/class/xm_power/charger/wls_rev_charge",
        "/sys/class/xm_power/charger/wls_basic_charge",
        "/sys/class/xm_power/charger/smart_charge",
        "/sys/class/xm_power/charger/charger_common",
        "/sys/class/usb_role/e1ac0000.dwc3-role-switch",
        "/sys/devices/platform/soc/e1ac0000.xr_usb",
        "/data/vendor/dijun/escape_hatch",
        "/dev/unix/socket/dijun",
    };
    for (const char* d : dirs) MkdirP(root + d);

    WriteNode(root, "/sys/class/power_supply/battery/capacity", "65\n");
    WriteNode(root, "/sys/class/power_supply/battery/temp", "290\n");
    WriteNode(root, "/sys/class/power_supply/battery/voltage_now", "4050000\n");
    WriteNode(root, "/sys/class/power_supply/battery/present", "1\n");
    WriteNode(root, "/sys/class/power_supply/usb/online", "0\n");
    WriteNode(root, "/sys/class/power_supply/wireless/online", "0\n");
    WriteNode(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    WriteNode(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
    WriteNode(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "0\n");
    WriteNode(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    WriteNode(root, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    WriteNode(root, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V", "0\n");
    WriteNode(root, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "290\n");
    WriteNode(root, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2", "290\n");
    WriteNode(root, "/sys/class/xm_power/charger/wls_basic_charge/fod_status", "0\n");
    WriteNode(root, "/sys/class/xm_power/charger/smart_charge/smart_fv", "0\n");
    WriteNode(root, "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "0\n");
    WriteNode(root, "/data/vendor/dijun/unattended_mode", "0\n");
    WriteNode(root, "/data/vendor/dijun/skin_temp_dc", "290\n");
    WriteNode(root, "/data/vendor/dijun/charger_therm_dc", "290\n");
    WriteNode(root, "/data/vendor/dijun/screen_on", "1\n");
}

int BindCustomUds(const std::string& path)
{
    (void)unlink(path.c_str());
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    if (path.size() >= sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(sa.sun_path, path.c_str(), path.size() + 1);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <libbattery_interface_service_2.0.z.so>\n", argv[0]);
        return 2;
    }
    const char* tmp_base = getenv("DIJUN_TEST_TMPDIR");
    if (!tmp_base || !tmp_base[0]) tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0]) {
        fprintf(stderr, "DIJUN_TEST_TMPDIR or TMPDIR must be set\n");
        return 2;
    }
    MkdirP(tmp_base);
    /* Keep root short so <root>/dev/unix/socket/dijun/pd_jeita.v1 fits UNIX_PATH_MAX (108B) */
    std::string tmpl = std::string(tmp_base) + "/b_XXXXXX";
    std::vector<char> tbuf(tmpl.begin(), tmpl.end());
    tbuf.push_back('\0');
    char* mdir = mkdtemp(tbuf.data());
    if (!mdir) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 2;
    }
    std::string root(mdir);
    std::string sock_path = root + W39_PD_JEITA_SOCK_REL;
    if (sock_path.size() >= 107) {
        fprintf(stderr, "sock_path too long (%zu): %s\n", sock_path.size(), sock_path.c_str());
        RemoveTree(root);
        return 2;
    }

    int fd_start = CountOpenFds();
    SetupMockRoot(root);

    void* dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    Check(dl != nullptr, "dlopen battery_hdi host so");
    if (!dl) {
        fprintf(stderr, "dlerror: %s\n", dlerror());
        RemoveTree(root);
        return 1;
    }
    using GetImplFn = IBatteryInterface* (*)();
    auto get_impl = reinterpret_cast<GetImplFn>(dlsym(dl, "BatteryInterfaceImplGetInstance"));
    Check(get_impl != nullptr, "dlsym BatteryInterfaceImplGetInstance");

    {
        sptr<IBatteryInterface> svc(get_impl());
        Check(svc != nullptr, "create BatteryInterfaceImpl instance");
        Check(svc->SetBatteryConfig("__dijun_test_sysroot", root) == HDF_SUCCESS, "set test sysroot");

        bool sup = false;
        Check(svc->IsBatteryConfigSupported("wireless_tx", sup) == HDF_SUCCESS && sup,
              "wireless_tx supported == true");

        /* Invalid values and embedded NUL bytes rejected before touching socket */
        Check(svc->SetBatteryConfig("wireless_tx", "") == HDF_ERR_INVALID_PARAM, "reject empty");
        Check(svc->SetBatteryConfig("wireless_tx", "2") == HDF_ERR_INVALID_PARAM, "reject '2'");
        Check(svc->SetBatteryConfig("wireless_tx", "1\n") == HDF_ERR_INVALID_PARAM, "reject '1\\n'");
        Check(svc->SetBatteryConfig("wireless_tx", "true") == HDF_ERR_INVALID_PARAM, "reject 'true'");
        std::string nul_scene("wireless_tx\0evil", 16);
        std::string nul_val("1\0x", 3);
        std::string out_nul;
        bool sup_nul = true;
        Check(svc->SetBatteryConfig(nul_scene, "1") == HDF_ERR_INVALID_PARAM,
              "reject embedded NUL sceneName in SetBatteryConfig");
        Check(svc->SetBatteryConfig("wireless_tx", nul_val) == HDF_ERR_INVALID_PARAM,
              "reject embedded NUL value in SetBatteryConfig");
        Check(svc->GetBatteryConfig(nul_scene, out_nul) == HDF_ERR_INVALID_PARAM,
              "reject embedded NUL sceneName in GetBatteryConfig");
        Check(svc->IsBatteryConfigSupported(nul_scene, sup_nul) == HDF_ERR_INVALID_PARAM && !sup_nul,
              "reject embedded NUL sceneName in IsBatteryConfigSupported");

        /* Missing socket -> Fail-Closed HDF_FAILURE */
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_FAILURE, "missing sock Fail-Closed");

        /* Symlink & FIFO at socket path -> Fail-Closed without blocking */
        std::string dummy = root + "/dummy";
        WriteNode(root, "/dummy", "x");
        Check(symlink(dummy.c_str(), sock_path.c_str()) == 0, "create sock symlink");
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_FAILURE, "symlink sock rejected");
        unlink(sock_path.c_str());

        Check(mkfifo(sock_path.c_str(), 0600) == 0, "create sock fifo");
        int64_t t0 = NowMs();
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_FAILURE, "fifo sock rejected");
        Check((NowMs() - t0) < 200, "fifo sock did not block");
        unlink(sock_path.c_str());

        /* Real pd_jeita_guard UDS backend */
        w39_guard_config_t cfg{};
        snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", root.c_str());
        cfg.policy = W39_CHG_POLICY_DRP_DAILY;
        cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
        cfg.revchg_request = -1;
        w39_guard_ctx_t gctx{};
        Check(w39_guard_init(&gctx, &cfg) == W39_OK, "w39_guard_init");

        int lfd = w39_pd_jeita_ipc_listen_open(sock_path.c_str());
        Check(lfd >= 0, "pd_jeita.v1 listen open");

        std::atomic<bool> stop_srv{false};
        std::thread srv([&]() {
            while (!stop_srv.load(std::memory_order_acquire)) {
                struct pollfd pfd{lfd, POLLIN, 0};
                if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
                    (void)w39_pd_jeita_ipc_accept_pending(&gctx, lfd, 60000LL,
                                                          static_cast<uint64_t>(NowMs()), 16);
                }
            }
        });

        uid_t my_uid = getuid();
        if (my_uid != 0U && my_uid != 1000U && my_uid != 3025U && my_uid != 5001U) {
            Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_FAILURE,
                  "unauth UID Fail-Closed HDF_FAILURE");
        }
        w39_guard_set_test_peer_uid(&gctx, true, static_cast<uint32_t>(my_uid));

        std::string val;
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_SUCCESS, "delegate wireless_tx=1 ok");
        Check(svc->GetBatteryConfig("wireless_tx", val) == HDF_SUCCESS && val == "1",
              "GetBatteryConfig wireless_tx == 1");
        Check(svc->SetBatteryConfig("wireless_tx", "0") == HDF_SUCCESS, "delegate wireless_tx=0 ok");
        Check(svc->GetBatteryConfig("wireless_tx", val) == HDF_SUCCESS && val == "0",
              "GetBatteryConfig wireless_tx == 0");

        /* 0x20 interlock: usb/online=1 -> HDF_ERR_DEVICE_BUSY (-16) + rollback */
        WriteNode(root, "/sys/class/power_supply/usb/online", "1\n");
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_ERR_DEVICE_BUSY,
              "usb online returns HDF_ERR_DEVICE_BUSY (-16)");
        Check(svc->GetBatteryConfig("wireless_tx", val) == HDF_SUCCESS && val == "0",
              "wireless_tx rolled back to 0");
        WriteNode(root, "/sys/class/power_supply/usb/online", "0\n");
        w39_guard_snapshot_t sn{};
        Check(w39_guard_step(&gctx, 70000LL, static_cast<uint64_t>(NowMs()), &sn) == W39_OK &&
              sn.eff_revchg_mode == 0, "post-unplug stays 0 (no stealth revchg)");

        /* 0x20 interlock: wireless RX online=1 -> HDF_ERR_DEVICE_BUSY (-16) */
        WriteNode(root, "/sys/class/power_supply/wireless/online", "1\n");
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_ERR_DEVICE_BUSY,
              "wireless RX online returns HDF_ERR_DEVICE_BUSY");
        WriteNode(root, "/sys/class/power_supply/wireless/online", "0\n");

        /* R4P10-W1: IsBatteryConfigSupported for new Settings/thermal/safety keys */
        for (const char* k : {"usb_not_charging", "wireless_tx_status", "bypass_ctrl",
                              "charge_temp_limit", "typec_safety"}) {
            bool s_ok = false;
            Check(svc->IsBatteryConfigSupported(k, s_ok) == HDF_SUCCESS && s_ok, k);
        }

        /* R4P10-W1: usb_not_charging (stopsink/startsink + STOP_SINK/START_SINK + unplug auto-clear) */
        Check(svc->SetBatteryConfig("usb_not_charging", "badval") == HDF_ERR_INVALID_PARAM,
              "usb_not_charging rejects invalid value");
        Check(svc->SetBatteryConfig("usb_not_charging", "stopsink") == HDF_ERR_DEVICE_BUSY,
              "usb_not_charging stopsink rejected when usb_online==0");
        WriteNode(root, "/sys/class/power_supply/usb/online", "1\n");
        Check(svc->SetBatteryConfig("usb_not_charging", "stopsink") == HDF_SUCCESS,
              "usb_not_charging stopsink succeeds when USB online & SOC=65%");
        Check(svc->GetBatteryConfig("usb_not_charging", val) == HDF_SUCCESS && val == "STOP_SINK",
              "GetBatteryConfig usb_not_charging == STOP_SINK");
        WriteNode(root, "/sys/class/power_supply/usb/online", "0\n");
        Check(w39_guard_step(&gctx, 72000LL, static_cast<uint64_t>(NowMs()), &sn) == W39_OK &&
              !sn.usb_not_charging_active, "unplug auto-clears usb_not_charging");
        Check(svc->SetBatteryConfig("usb_not_charging", "startsink") == HDF_SUCCESS,
              "usb_not_charging startsink succeeds");
        Check(svc->GetBatteryConfig("usb_not_charging", val) == HDF_SUCCESS && val == "START_SINK",
              "GetBatteryConfig usb_not_charging == START_SINK");

        /* R4P10-W1: wireless_tx_status (0 -> 1 -> 2 -> 19 -> 0) */
        WriteNode(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_SUCCESS, "wls_tx=1 for status check");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "1",
              "wireless_tx_status == 1 (standby)");
        WriteNode(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "4\n");
        Check(w39_guard_step(&gctx, 73000LL, static_cast<uint64_t>(NowMs()), &sn) == W39_OK, "step transfer");
        Check(svc->ChangePath("battery") == HDF_SUCCESS, "refresh cache for transfer");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "2",
              "wireless_tx_status == 2 (transferring)");
        WriteNode(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "1\n");
        Check(w39_guard_step(&gctx, 74000LL, static_cast<uint64_t>(NowMs()), &sn) == W39_OK, "step timeout");
        Check(svc->ChangePath("battery") == HDF_SUCCESS, "refresh cache for timeout");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "19",
              "wireless_tx_status == 19 (timeout_closed)");
        Check(svc->SetBatteryConfig("wireless_tx", "0") == HDF_SUCCESS, "wls_tx=0 clear 19");
        Check(svc->GetBatteryConfig("wireless_tx_status", val) == HDF_SUCCESS && val == "0",
              "wireless_tx_status == 0 (off)");

        /* R4P10-W1: bypass_ctrl & charge_temp_limit delegation */
        Check(svc->SetBatteryConfig("bypass_ctrl", "1") == HDF_SUCCESS &&
              svc->GetBatteryConfig("bypass_ctrl", val) == HDF_SUCCESS && val == "1",
              "bypass_ctrl 1 delegated & read back");
        Check(svc->SetBatteryConfig("bypass_ctrl", "0") == HDF_SUCCESS &&
              svc->GetBatteryConfig("bypass_ctrl", val) == HDF_SUCCESS && val == "0",
              "bypass_ctrl 0 delegated & read back");
        Check(svc->SetBatteryConfig("charge_temp_limit", "1") == HDF_SUCCESS &&
              svc->GetBatteryConfig("charge_temp_limit", val) == HDF_SUCCESS && val == "1",
              "charge_temp_limit 1 delegated & read back");
        Check(svc->SetBatteryConfig("charge_temp_limit", "0") == HDF_SUCCESS &&
              svc->GetBatteryConfig("charge_temp_limit", val) == HDF_SUCCESS && val == "0",
              "charge_temp_limit 0 delegated & read back");

        /* R4P10-W1: Type-C LPD safety alert uevent + auto-clear callback verification */
        struct SafetyCb : public IBatteryCallback {
            std::atomic<int> lpd_ev{0};
            std::atomic<int> clear_ev{0};
            int32_t Update(const BatteryInfo& ev) override
            {
                if (ev.uevent == "TYPEC_SAFETY_ALERT=LPD$sendcommonevent") {
                    lpd_ev.fetch_add(1, std::memory_order_relaxed);
                } else if (ev.uevent == "TYPEC_SAFETY_ALERT=CLEAR$sendcommonevent") {
                    clear_ev.fetch_add(1, std::memory_order_relaxed);
                }
                return HDF_SUCCESS;
            }
        };
        sptr<SafetyCb> scb(new SafetyCb());
        Check(svc->Register(scb) == HDF_SUCCESS, "register SafetyCb");
        usleep(80000);
        WriteNode(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "1\n");
        Check(w39_guard_step(&gctx, 75000LL, static_cast<uint64_t>(NowMs()), &sn) == W39_OK, "guard step LPD=1");
        for (int w = 0; w < 40 && scb->lpd_ev.load() == 0; ++w) usleep(20000);
        Check(scb->lpd_ev.load() >= 1, "MonitorLoop emitted TYPEC_SAFETY_ALERT=LPD$sendcommonevent");
        Check(svc->GetBatteryConfig("typec_safety", val) == HDF_SUCCESS && val == "lpd_liquid",
              "GetBatteryConfig typec_safety == lpd_liquid");

        WriteNode(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
        Check(w39_guard_step(&gctx, 76000LL, static_cast<uint64_t>(NowMs()), &sn) == W39_OK, "guard step LPD=0");
        for (int w = 0; w < 40 && scb->clear_ev.load() == 0; ++w) usleep(20000);
        Check(scb->clear_ev.load() >= 1, "MonitorLoop emitted TYPEC_SAFETY_ALERT=CLEAR$sendcommonevent");
        Check(svc->GetBatteryConfig("typec_safety", val) == HDF_SUCCESS && val == "none",
              "GetBatteryConfig typec_safety == none after recovery");
        Check(svc->UnRegister() == HDF_SUCCESS, "unregister SafetyCb");

        /* 4-thread TSan concurrency */
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                for (int i = 0; i < 20; ++i) {
                    const char* v = ((t + i) & 1) ? "1" : "0";
                    int32_t rc = svc->SetBatteryConfig("wireless_tx", v);
                    Check(rc == HDF_SUCCESS || rc == HDF_ERR_DEVICE_BUSY, "concurrent set rc valid");
                    std::string gv;
                    Check(svc->GetBatteryConfig("wireless_tx", gv) == HDF_SUCCESS &&
                          (gv == "0" || gv == "1"), "concurrent get rc valid");
                }
            });
        }
        for (auto& w : workers) w.join();

        stop_srv.store(true, std::memory_order_release);
        srv.join();
        close(lfd);
        unlink(sock_path.c_str());
        w39_guard_destroy(&gctx);

        /* Adversarial malformed / spoofed-prefix / truncated / slow server replies */
        const char* bad_replies[] = { "OKX 1\n", "OK 0\n", "", "ERR UNKNOWN\n" };
        for (const char* br : bad_replies) {
            int bfd = BindCustomUds(sock_path);
            Check(bfd >= 0, "bind bad-reply server");
            std::thread bs([&, bfd, br]() {
                struct pollfd pfd{bfd, POLLIN, 0};
                if (poll(&pfd, 1, 1000) > 0) {
                    int cfd = accept(bfd, nullptr, nullptr);
                    if (cfd >= 0) {
                        char drain[128];
                        (void)recv(cfd, drain, sizeof(drain), 0);
                        if (br[0] != '\0') {
                            (void)send(cfd, br, strlen(br), MSG_NOSIGNAL);
                        }
                        close(cfd);
                    }
                }
            });
            Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_FAILURE,
                  "bad/mismatched server reply Fail-Closed");
            bs.join();
            close(bfd);
            unlink(sock_path.c_str());
        }

        /* Slow hanging server -> times out cleanly (~500ms) with HDF_FAILURE */
        int sfd = BindCustomUds(sock_path);
        Check(sfd >= 0, "bind slow server");
        std::atomic<bool> release_slow{false};
        std::thread ss([&]() {
            struct pollfd pfd{sfd, POLLIN, 0};
            if (poll(&pfd, 1, 1000) > 0) {
                int cfd = accept(sfd, nullptr, nullptr);
                if (cfd >= 0) {
                    while (!release_slow.load(std::memory_order_acquire)) usleep(10000);
                    close(cfd);
                }
            }
        });
        t0 = NowMs();
        Check(svc->SetBatteryConfig("wireless_tx", "1") == HDF_FAILURE, "slow server Fail-Closed");
        int64_t dt = NowMs() - t0;
        Check(dt >= 350 && dt < 2000, "slow server timeout bounded");
        release_slow.store(true, std::memory_order_release);
        ss.join();
        close(sfd);
        unlink(sock_path.c_str());
    }

    dlclose(dl);
    RemoveTree(root);
    int fd_end = CountOpenFds();
    Check(fd_start == fd_end, "battery_ipc fd_delta == 0");

    printf("MOD10_B1_BATT_IPC_SUMMARY pass=%d fail=%d fd=%d->%d\n",
           g_pass.load(), g_fail.load(), fd_start, fd_end);
    return (g_fail.load() == 0 && fd_start == fd_end) ? 0 : 1;
}
