/* SPDX-License-Identifier: MIT */
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <mutex>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "battery/v2_0/ibattery_interface.h"

using namespace OHOS;
using namespace OHOS::HDI::Battery::V2_0;

static int g_pass = 0;
static int g_fail = 0;

static void check_true(bool cond, const char* msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL: %s\n", msg);
    }
}

static void check_eq_i64(int64_t a, int64_t b, const char* msg)
{
    if (a == b) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL: %s (got=%lld expected=%lld)\n", msg, (long long)a, (long long)b);
    }
}

static int count_dir_entries(const char* path)
{
    DIR* d = opendir(path);
    if (!d) return -1;
    int cnt = 0;
    struct dirent* de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.')
            cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_mock(const std::string& dir)
{
    std::string cur;
    for (size_t i = 0; i < dir.size(); i++) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    (void)mkdir(dir.c_str(), 0755);
}

static void write_node(const std::string& root, const std::string& rel, const std::string& val, mode_t mode = 0644)
{
    std::string full = root + "/" + rel;
    size_t slash = full.find_last_of('/');
    if (slash != std::string::npos) {
        mkdir_p_mock(full.substr(0, slash));
    }
    (void)chmod(full.c_str(), 0644);
    int fd = open(full.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    std::string out = val + "\n";
    assert(write(fd, out.data(), out.size()) == static_cast<ssize_t>(out.size()));
    close(fd);
    (void)chmod(full.c_str(), mode);
}

static std::string read_node(const std::string& root, const std::string& rel)
{
    std::string full = root + "/" + rel;
    int fd = open(full.c_str(), O_RDONLY);
    assert(fd >= 0);
    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    assert(n >= 0);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    return std::string(buf);
}

static int unlink_cb(const char* fpath, const struct stat* sb, int typeflag, struct FTW* ftwbuf)
{
    (void)sb;
    (void)typeflag;
    (void)ftwbuf;
    return remove(fpath);
}

class MockBatteryCallback : public IBatteryCallback {
public:
    int32_t Update(const BatteryInfo& event) override
    {
        std::lock_guard<std::mutex> lk(mtx_);
        events_.push_back(event);
        cv_.notify_all();
        return HDF_SUCCESS;
    }

    bool WaitForCount(size_t target, int timeout_ms)
    {
        std::unique_lock<std::mutex> lk(mtx_);
        return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
            return events_.size() >= target;
        });
    }

    size_t Count()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        return events_.size();
    }

    BatteryInfo SnapshotLast()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        return events_.back();
    }

    std::vector<std::string> TakeUevents()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        std::vector<std::string> out;
        for (const auto& e : events_) {
            out.push_back(e.uevent);
        }
        return out;
    }

    bool WaitForUeventPrefix(const std::string& prefix, int timeout_ms)
    {
        std::unique_lock<std::mutex> lk(mtx_);
        return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
            for (const auto& e : events_) {
                if (e.uevent.rfind(prefix, 0) == 0)
                    return true;
            }
            return false;
        });
    }

private:
    std::mutex mtx_;
    std::condition_variable cv_;
    std::vector<BatteryInfo> events_;
};

int main(int argc, char** argv)
{
    assert(argc >= 2);
    const char* so_path = argv[1];

    int fd_before = count_dir_entries("/proc/self/fd");
    int tasks_before = count_dir_entries("/proc/self/task");

    const char* tmp_base = getenv("DIJUN_TEST_TMPDIR");
    std::string tmpl_str = (tmp_base && tmp_base[0] != '\0')
        ? (std::string(tmp_base) + "/dijun_batt_ro_XXXXXX")
        : std::string("/tmp/dijun_batt_ro_XXXXXX");
    std::vector<char> tmpl_buf(tmpl_str.begin(), tmpl_str.end());
    tmpl_buf.push_back('\0');
    char* mroot_c = mkdtemp(tmpl_buf.data());
    assert(mroot_c != nullptr);
    std::string mock_root(mroot_c);

    /* Case 1: Reproduce exact raw anomalies cleanly (all nodes chmod 0444 read-only!) */
    write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "4454000", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/temp", "285", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/health", "Good", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444); /* bug in wave 3.5 */
    write_node(mock_root, "sys/class/power_supply/battery/present", "1", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/technology", "Li-poly", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "5506000", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/charge_full_design", "6100000", 0444);
    write_node(mock_root, "sys/class/power_supply/battery/current_now", "-177000", 0444); /* uA */
    write_node(mock_root, "sys/class/power_supply/battery/current_avg", "-175", 0444);    /* mA unit mismatch! */
    write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
    write_node(mock_root, "sys/class/power_supply/usb/type", "USB", 0444);
    write_node(mock_root, "sys/class/power_supply/usb/current_max", "0", 0444);          /* 0 -> fallback 500000 */
    write_node(mock_root, "sys/class/power_supply/usb/voltage_max", "4980", 0444);       /* mV -> 4980000 uV */
    write_node(mock_root, "sys/class/xm_power/charger/sentinel", "UNMODIFIED", 0444);

    void* handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    assert(handle != nullptr);
    using GetInstFn = IBatteryInterface* (*)(void);
    auto get_inst = reinterpret_cast<GetInstFn>(dlsym(handle, "BatteryInterfaceImplGetInstance"));
    assert(get_inst != nullptr);

    {
        sptr<IBatteryInterface> batt(get_inst());
        assert(batt != nullptr);
        check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Set mock sysroot");

        std::string cfg_val;
        check_eq_i64(batt->GetBatteryConfig("build_tag", cfg_val), HDF_SUCCESS, "GetBatteryConfig(build_tag)");
        check_true(cfg_val == "vdi-build: dijun-battery-hdi-2.0-w49f-t5-ro", "Identity tag matches");
        check_eq_i64(batt->GetBatteryConfig("mode", cfg_val), HDF_SUCCESS, "GetBatteryConfig(mode)");
        check_true(cfg_val == "read_only", "Mode is read_only");
        bool sup = false;
        check_eq_i64(batt->IsBatteryConfigSupported("display_max_power", sup), HDF_SUCCESS, "IsBatteryConfigSupported(display_max_power)");
        check_true(sup, "display_max_power supported");
        check_eq_i64(batt->IsBatteryConfigSupported("charger_type", sup), HDF_SUCCESS, "IsBatteryConfigSupported(charger_type)");
        check_true(sup, "charger_type supported");

        BatteryInfo info{};
        check_eq_i64(batt->GetBatteryInfo(info), HDF_SUCCESS, "GetBatteryInfo(Case 1)");
        check_eq_i64(info.capacity, 100, "capacity == 100");
        check_eq_i64(info.voltage, 4454000, "voltage == 4454000 uV");
        check_eq_i64(info.temperature, 285, "temperature == 285 (28.5C)");
        check_eq_i64(info.healthState, BATTERY_HEALTH_GOOD, "health == GOOD");
        check_eq_i64(info.pluggedType, PLUGGED_TYPE_USB, "pluggedType == USB");
        check_eq_i64(info.pluggedMaxCurrent, 500000, "pluggedMaxCurrent fixed from 0 -> 500000 uA (5V/500mA)");
        check_eq_i64(info.pluggedMaxVoltage, 4980000, "pluggedMaxVoltage fixed from 4980 mV -> 4980000 uV");
        check_eq_i64(info.chargeState, CHARGE_STATE_FULL, "chargeState promoted to FULL at 100% + low curNow");
        check_eq_i64(info.curNow, -177000, "curNow == -177000 uA");
        check_eq_i64(info.curAverage, -175000, "curAverage normalized from -175 mA -> -175000 uA");
        check_eq_i64(info.totalEnergy, 6100000, "totalEnergy == 6100000 uAh");
        check_eq_i64(info.chargeCounter, 5506000, "chargeCounter == 5506000 uAh");
        check_eq_i64(info.remainEnergy, 5506000, "remainEnergy == 5506000 uAh");
        check_true(info.present == 1, "present == 1");
        check_true(info.technology == "Li-poly", "technology == Li-poly");

        /* Strict read-only: SetChargingLimit & SetBatteryConfig must succeed without writing any sysfs */
        std::vector<ChargingLimit> lims = { { TYPE_CURRENT, "usb", 1200 }, { TYPE_VOLTAGE, "usb", 9000 } };
        check_eq_i64(batt->SetChargingLimit(lims), HDF_SUCCESS, "SetChargingLimit safe memory no-op");
        check_eq_i64(batt->SetBatteryConfig("soc_control", "1 75 80"), HDF_SUCCESS, "SetBatteryConfig safe memory no-op");
        check_eq_i64(batt->GetBatteryConfig("soc_control", cfg_val), HDF_SUCCESS, "GetBatteryConfig readback memory");
        check_true(cfg_val == "1 75 80", "In-memory config mirror intact");
        check_true(read_node(mock_root, "sys/class/xm_power/charger/sentinel") == "UNMODIFIED", "Zero writes to charger");

        /* Case 2: Individual getter methods & active USB charging */
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "68", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/current_now", "485000", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/current_avg", "0", 0444); /* triggers curNow fallback */
        check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Invalidate cache for Case 2");
        int32_t cap = 0, cavg = 0, cnow = 0, tot = 0, rem = 0, volt = 0, temp = 0;
        BatteryChargeState cstate = CHARGE_STATE_NONE;
        ChargeType ctype = CHARGE_TYPE_NONE;
        check_eq_i64(batt->GetCapacity(cap), HDF_SUCCESS, "GetCapacity");
        check_eq_i64(cap, 68, "cap == 68");
        check_eq_i64(batt->GetCurrentNow(cnow), HDF_SUCCESS, "GetCurrentNow");
        check_eq_i64(cnow, 485000, "cnow == 485000");
        check_eq_i64(batt->GetCurrentAverage(cavg), HDF_SUCCESS, "GetCurrentAverage");
        check_eq_i64(cavg, 485000, "curAverage falls back to curNow when 0");
        check_eq_i64(batt->GetChargeState(cstate), HDF_SUCCESS, "GetChargeState");
        check_eq_i64(cstate, CHARGE_STATE_ENABLE, "68% active USB chargeState == ENABLE");
        check_eq_i64(batt->GetTotalEnergy(tot), HDF_SUCCESS, "GetTotalEnergy");
        check_eq_i64(rem = 0, 0, "init");
        check_eq_i64(batt->GetRemainEnergy(rem), HDF_SUCCESS, "GetRemainEnergy");
        check_eq_i64(tot, 6100000, "total == 6100000");
        check_eq_i64(rem, 5506000, "remain == 5506000");
        check_eq_i64(batt->GetVoltage(volt), HDF_SUCCESS, "GetVoltage");
        check_eq_i64(volt, 4454000, "volt == 4454000");
        check_eq_i64(batt->GetTemperature(temp), HDF_SUCCESS, "GetTemperature");
        check_eq_i64(temp, 285, "temp == 285");
        check_eq_i64(batt->GetChargeType(ctype), HDF_SUCCESS, "GetChargeType");
        check_eq_i64(ctype, CHARGE_TYPE_WIRED_NORMAL, "SDP normal wired charge type");

        /* Case 3: Multi-path fallback to BMS when battery/ files missing, plus unplugged state */
        unlink((mock_root + "/sys/class/power_supply/battery/capacity").c_str());
        unlink((mock_root + "/sys/class/power_supply/battery/current_now").c_str());
        write_node(mock_root, "sys/class/power_supply/bms/capacity", "42", 0444);
        write_node(mock_root, "sys/class/power_supply/bms/current_now", "-310000", 0444);
        write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
        check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Invalidate cache for Case 3");
        check_eq_i64(batt->GetBatteryInfo(info), HDF_SUCCESS, "GetBatteryInfo(BMS fallback)");
        check_eq_i64(info.capacity, 42, "BMS capacity fallback == 42");
        check_eq_i64(info.pluggedType, PLUGGED_TYPE_NONE, "unplugged when usb/online=0");
        check_eq_i64(info.pluggedMaxCurrent, 0, "unplugged pluggedMaxCurrent == 0");
        check_eq_i64(info.pluggedMaxVoltage, 0, "unplugged pluggedMaxVoltage == 0");
        check_eq_i64(info.chargeState, CHARGE_STATE_DISABLE, "Discharging state == DISABLE");
        check_true(info.uevent.empty(), "Normal GetBatteryInfo uevent is empty");

        /* Case 3b: Sticky status=Full + sticky subpmic-battery=PD_PPS while usb/online=0 MUST force DISABLE & NONE */
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Full", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/real_type", "PD_PPS", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/power_max", "90", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/quick_charge_type", "4", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/authentic", "1", 0444);
        write_node(mock_root, "sys/class/subpmic-battery/pd_verifed", "1", 0444);
        check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Invalidate cache for Case 3b");
        check_eq_i64(batt->GetBatteryInfo(info), HDF_SUCCESS, "GetBatteryInfo(sticky unplug)");
        check_eq_i64(info.pluggedType, PLUGGED_TYPE_NONE, "sticky real_type ignored when usb/online=0");
        check_eq_i64(info.chargeState, CHARGE_STATE_DISABLE, "sticky Full forced to CHARGE_STATE_DISABLE on unplug");
        check_eq_i64(batt->GetChargeType(ctype), HDF_SUCCESS, "GetChargeType(sticky unplug)");
        check_eq_i64(ctype, CHARGE_TYPE_NONE, "unplugged chargeType == NONE");
        check_eq_i64(batt->GetBatteryConfig("display_max_power", cfg_val), HDF_SUCCESS, "GetBatteryConfig(display_max_power unplug)");
        check_true(cfg_val == "0", "unplugged display_max_power == 0");

        /* Case 4: Callback registration, empty normal uevent + secondary fast-charge $sendcommonevent, and clean unplug clear */
        sptr<MockBatteryCallback> cb(new MockBatteryCallback());
        check_eq_i64(batt->Register(cb), HDF_SUCCESS, "Register callback");
        check_true(cb->WaitForCount(1, 500), "Initial callback received");
        check_true(cb->SnapshotLast().uevent.empty(), "Initial unplug update has empty uevent");

        size_t before_cap = cb->Count();
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "95", 0444);
        write_node(mock_root, "sys/class/power_supply/bms/capacity", "95", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
        check_true(cb->WaitForCount(before_cap + 1, 500), "Callback triggered on capacity change");
        check_eq_i64(cb->SnapshotLast().capacity, 95, "Callback payload capacity == 95");
        check_true(cb->SnapshotLast().uevent.empty(), "Normal capacity update has empty uevent");

        /* Case 5: 90W PD_PPS plug-in triggers empty standard update + UI_ICON_TYPE=3 + UI_MAX_POWER=90000 + TURBO */
        write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
        check_true(cb->WaitForUeventPrefix("UI_MAX_POWER=90000$sendcommonevent", 800), "90W UI_MAX_POWER event emitted");
        check_true(cb->WaitForUeventPrefix("UI_ICON_TYPE=3$sendcommonevent", 800), "90W UI_ICON_TYPE=3 event emitted");
        check_true(cb->WaitForUeventPrefix("BMS_EVT=TURBO_CHARGE$sendcommonevent", 800), "90W TURBO_CHARGE event emitted");
        BatteryPluggedType ptype = PLUGGED_TYPE_NONE;
        check_eq_i64(batt->GetPluggedType(ptype), HDF_SUCCESS, "GetPluggedType(90W PD_PPS)");
        check_eq_i64(ptype, PLUGGED_TYPE_AC, "90W PD_PPS pluggedType == AC");
        check_eq_i64(batt->GetChargeType(ctype), HDF_SUCCESS, "GetChargeType(90W PD_PPS)");
        check_eq_i64(ctype, CHARGE_TYPE_WIRED_SUPER_QUICK, "90W PD_PPS chargeType == WIRED_SUPER_QUICK");
        check_eq_i64(batt->GetBatteryConfig("display_max_power", cfg_val), HDF_SUCCESS, "display_max_power(90W)");
        check_true(cfg_val == "90000", "display_max_power == 90000");

        /* Case 6: Unplug resets charging UI icon & wattage back to 0 even if status briefly sticks to Full */
        size_t before_unplug = cb->Count();
        write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
        write_node(mock_root, "sys/class/power_supply/battery/status", "Full", 0444);
        check_true(cb->WaitForCount(before_unplug + 3, 800), "Unplug delivers standard + reset UI events");
        auto uevs = cb->TakeUevents();
        bool saw_empty_unplug = false, saw_icon0 = false, saw_pwr0 = false;
        for (size_t i = before_unplug; i < uevs.size(); ++i) {
            if (uevs[i].empty()) saw_empty_unplug = true;
            if (uevs[i] == "UI_ICON_TYPE=0$sendcommonevent") saw_icon0 = true;
            if (uevs[i] == "UI_MAX_POWER=0$sendcommonevent") saw_pwr0 = true;
        }
        check_true(saw_empty_unplug && saw_icon0 && saw_pwr0, "Unplug emitted standard + UI_ICON_TYPE=0 + UI_MAX_POWER=0");

        check_eq_i64(batt->UnRegister(), HDF_SUCCESS, "UnRegister cleanly");
        size_t frozen_cnt = cb->Count();
        write_node(mock_root, "sys/class/power_supply/bms/capacity", "44", 0444);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        check_eq_i64(cb->Count(), static_cast<int64_t>(frozen_cnt), "Zero callbacks after UnRegister");

        /* Case 7: Cache hit + single-flight anti-thundering-herd concurrency stress (8 threads x 500 iters) */
        {
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "83", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "83", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "4280000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/real_type", "PD_PPS", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/power_max", "90", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/quick_charge_type", "4", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 7 sysroot reset");
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "Case 7 stats reset");
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sample_delay_ms", "25"), HDF_SUCCESS, "Case 7 set 25ms I2C delay");

            constexpr int kThreads = 8;
            constexpr int kIters = 500;
            std::mutex start_mtx;
            std::condition_variable start_cv;
            int ready_cnt = 0;
            bool go = false;
            std::atomic<int> err_cnt{0};

            std::vector<std::thread> workers;
            workers.reserve(kThreads);
            for (int t = 0; t < kThreads; ++t) {
                workers.emplace_back([&]() {
                    {
                        std::unique_lock<std::mutex> lk(start_mtx);
                        ready_cnt++;
                        start_cv.notify_all();
                        start_cv.wait(lk, [&]() { return go; });
                    }
                    for (int i = 0; i < kIters; ++i) {
                        int32_t c = -1;
                        BatteryPluggedType pt = PLUGGED_TYPE_NONE;
                        BatteryChargeState cs = CHARGE_STATE_NONE;
                        BatteryInfo bi{};
                        if (batt->GetCapacity(c) != HDF_SUCCESS || c != 83) {
                            err_cnt.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (batt->GetPluggedType(pt) != HDF_SUCCESS || pt != PLUGGED_TYPE_AC) {
                            err_cnt.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (batt->GetChargeState(cs) != HDF_SUCCESS || cs != CHARGE_STATE_ENABLE) {
                            err_cnt.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (batt->GetBatteryInfo(bi) != HDF_SUCCESS ||
                            bi.capacity != 83 ||
                            bi.pluggedType != PLUGGED_TYPE_AC ||
                            bi.chargeState != CHARGE_STATE_ENABLE ||
                            !bi.uevent.empty()) {
                            err_cnt.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }

            {
                std::unique_lock<std::mutex> lk(start_mtx);
                start_cv.wait(lk, [&]() { return ready_cnt == kThreads; });
                go = true;
                start_cv.notify_all();
            }
            for (auto& th : workers) {
                th.join();
            }

            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sample_delay_ms", "0"), HDF_SUCCESS, "Case 7 clear delay");
            check_eq_i64(err_cnt.load(), 0, "Case 7 8-thread x 500 concurrent queries zero errors/inconsistency");

            std::string sc_str, ch_str;
            check_eq_i64(batt->GetBatteryConfig("__dijun_test_sample_count", sc_str), HDF_SUCCESS, "Case 7 read sample_count");
            check_eq_i64(batt->GetBatteryConfig("__dijun_test_cache_hits", ch_str), HDF_SUCCESS, "Case 7 read cache_hits");
            long long sample_cnt = strtoll(sc_str.c_str(), nullptr, 10);
            long long cache_hits = strtoll(ch_str.c_str(), nullptr, 10);
            printf("CASE7_SINGLEFLIGHT_STATS threads=%d iters=%d total_calls=%d samples=%lld cache_hits=%lld\n",
                   kThreads, kIters, kThreads * kIters * 4, sample_cnt, cache_hits);
            check_true(sample_cnt >= 1 && sample_cnt <= 2, "Case 7 single-flight collapses 8-thread thundering herd to <=2 samples");
            check_true(cache_hits >= (kThreads * kIters * 4 - 2), "Case 7 cache hit ratio >= 99.98%");

            /* Case 7b: Background MonitorLoop slow I2C must NOT block foreground GetCapacity/GetBatteryInfo */
            sptr<MockBatteryCallback> cb_nb(new MockBatteryCallback());
            check_eq_i64(batt->Register(cb_nb), HDF_SUCCESS, "Case 7b Register monitor");
            check_true(cb_nb->WaitForCount(1, 500), "Case 7b initial monitor sample cached");
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sample_delay_ms", "120"), HDF_SUCCESS, "Case 7b set 120ms bg I2C delay");
            std::this_thread::sleep_for(std::chrono::milliseconds(55));
            auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < 10; ++i) {
                int32_t c = -1;
                BatteryInfo bi{};
                check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 7b non-blocking GetCapacity");
                check_eq_i64(c, 83, "Case 7b cached cap == 83");
                check_eq_i64(batt->GetBatteryInfo(bi), HDF_SUCCESS, "Case 7b non-blocking GetBatteryInfo");
                check_eq_i64(bi.capacity, 83, "Case 7b cached info.capacity == 83");
            }
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            printf("CASE7B_NONBLOCKING_LATENCY calls=20 elapsed_ms=%lld (bg_delay_ms=120)\n",
                   (long long)elapsed_ms);
            check_true(elapsed_ms < 50, "Case 7b foreground queries stay non-blocking (<50ms) during 120ms bg sample");
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sample_delay_ms", "0"), HDF_SUCCESS, "Case 7b clear bg delay");
            check_eq_i64(batt->UnRegister(), HDF_SUCCESS, "Case 7b UnRegister");
        }

        /* Case 8: Cache TTL expiry, sysroot invalidation, and MonitorLoop refresh visibility */
        {
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "76", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "76", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 8 sysroot invalidate");
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "Case 8 stats reset");

            int32_t c = -1;
            BatteryChargeState cs = CHARGE_STATE_NONE;
            check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 8 initial GetCapacity");
            check_eq_i64(c, 76, "Case 8 initial cap == 76");

            /* Modify sysfs within 500ms TTL while MonitorLoop stopped -> served from cache without re-sampling */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "61", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "61", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
            check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 8 cached GetCapacity within TTL");
            check_eq_i64(c, 76, "Case 8 still sees cached cap == 76 before 500ms expiry");
            check_eq_i64(batt->GetChargeState(cs), HDF_SUCCESS, "Case 8 cached GetChargeState within TTL");
            check_eq_i64(cs, CHARGE_STATE_DISABLE, "Case 8 still sees cached DISABLE before 500ms expiry");
            std::string sc_str;
            check_eq_i64(batt->GetBatteryConfig("__dijun_test_sample_count", sc_str), HDF_SUCCESS, "Case 8 sample_count before TTL");
            check_eq_i64(strtoll(sc_str.c_str(), nullptr, 10), 1, "Case 8 exact 1 sample before TTL expiry");

            /* After 500ms TTL expiry -> automatic single-flight refresh exposes new capacity & charge state */
            std::this_thread::sleep_for(std::chrono::milliseconds(540));
            check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 8 post-TTL GetCapacity");
            check_eq_i64(c, 61, "Case 8 sees updated cap == 61 after 500ms TTL");
            check_eq_i64(batt->GetChargeState(cs), HDF_SUCCESS, "Case 8 post-TTL GetChargeState");
            check_eq_i64(cs, CHARGE_STATE_ENABLE, "Case 8 sees updated CHARGE_STATE_ENABLE after 500ms TTL");
            check_eq_i64(batt->GetBatteryConfig("__dijun_test_sample_count", sc_str), HDF_SUCCESS, "Case 8 sample_count after TTL");
            check_eq_i64(strtoll(sc_str.c_str(), nullptr, 10), 2, "Case 8 exact 2 samples after TTL expiry");

            /* Immediate invalidation via __dijun_test_sysroot exposes new mock state without waiting 500ms */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "53", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "53", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 8 immediate sysroot invalidate");
            check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 8 immediate GetCapacity after sysroot");
            check_eq_i64(c, 53, "Case 8 immediately sees cap == 53");
            check_eq_i64(batt->GetChargeState(cs), HDF_SUCCESS, "Case 8 immediate GetChargeState after sysroot");
            check_eq_i64(cs, CHARGE_STATE_DISABLE, "Case 8 immediately sees CHARGE_STATE_DISABLE");

            /* MonitorLoop refresh visibility: once MonitorLoop pushes edge update, cached getters match immediately */
            sptr<MockBatteryCallback> cb_vis(new MockBatteryCallback());
            check_eq_i64(batt->Register(cb_vis), HDF_SUCCESS, "Case 8 Register visibility monitor");
            check_true(cb_vis->WaitForCount(1, 500), "Case 8 initial visibility push");
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "88", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "88", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
            check_true(cb_vis->WaitForUeventPrefix("UI_MAX_POWER=90000$sendcommonevent", 800), "Case 8 MonitorLoop pushed 90W edge");
            check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 8 post-edge GetCapacity");
            check_eq_i64(c, 88, "Case 8 post-edge cached cap == 88 immediately visible");
            check_eq_i64(batt->GetChargeState(cs), HDF_SUCCESS, "Case 8 post-edge GetChargeState");
            check_eq_i64(cs, CHARGE_STATE_ENABLE, "Case 8 post-edge cached chargeState == ENABLE");
            BatteryInfo bi{};
            check_eq_i64(batt->GetBatteryInfo(bi), HDF_SUCCESS, "Case 8 post-edge GetBatteryInfo");
            check_eq_i64(bi.capacity, 88, "Case 8 post-edge BatteryInfo capacity == 88");
            check_eq_i64(bi.chargeState, CHARGE_STATE_ENABLE, "Case 8 post-edge BatteryInfo chargeState == ENABLE");
            check_true(bi.uevent.empty(), "Case 8 post-edge BatteryInfo uevent empty");
            std::string pwr;
            check_eq_i64(batt->GetBatteryConfig("display_max_power", pwr), HDF_SUCCESS, "Case 8 post-edge display_max_power");
            check_true(pwr == "90000", "Case 8 post-edge display_max_power == 90000");

            /* ChangePath invalidates cached snapshot safely */
            check_eq_i64(batt->ChangePath("/sys/class/power_supply/battery"), HDF_SUCCESS, "Case 8 ChangePath succeeds");
            check_eq_i64(batt->GetCapacity(c), HDF_SUCCESS, "Case 8 GetCapacity after ChangePath");
            check_eq_i64(c, 88, "Case 8 cap == 88 after ChangePath");

            check_eq_i64(batt->UnRegister(), HDF_SUCCESS, "Case 8 UnRegister");
        }

        /* Case 9: #02.7 Broadcast storm suppression at steady 100% charge + fast <200ms real edge delivery */
        {
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "100", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Full", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "4450000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/current_now", "-100000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/current_avg", "-100000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/temp", "285", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/type", "USB", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/voltage_max", "9000", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/current_max", "3000", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/real_type", "PD_PPS", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/power_max", "90", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/quick_charge_type", "4", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/authentic", "1", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/pd_verifed", "1", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 9 sysroot reset");

            sptr<MockBatteryCallback> cb9(new MockBatteryCallback());
            check_eq_i64(batt->Register(cb9), HDF_SUCCESS, "Case 9 Register");
            check_true(cb9->WaitForUeventPrefix("UI_MAX_POWER=90000$sendcommonevent", 500), "Case 9 initial 90W push");
            /* Wait one poll cycle for initial burst to settle */
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            const size_t steady_base_cnt = cb9->Count();

            /* Repeatedly jitter voltage (+/-40mV), current (+/-300mA), temp (+/-0.2C), and non-zero max V/I */
            struct JitterStep {
                const char* volt;
                const char* curr;
                const char* temp;
                const char* vmax;
                const char* imax;
            };
            const JitterStep steps[] = {
                { "4490000", "-400000", "287", "11000", "2000" },
                { "4410000",  "200000", "283",  "9000", "3000" },
                { "4485000", "-350000", "286", "10500", "2500" },
                { "4415000",  "180000", "284",  "9500", "2800" },
                { "4475000", "-320000", "287", "11000", "2200" },
                { "4420000",  "150000", "285",  "9000", "3000" },
            };
            for (const auto& st : steps) {
                write_node(mock_root, "sys/class/power_supply/battery/voltage_now", st.volt, 0444);
                write_node(mock_root, "sys/class/power_supply/battery/current_now", st.curr, 0444);
                write_node(mock_root, "sys/class/power_supply/battery/current_avg", st.curr, 0444);
                write_node(mock_root, "sys/class/power_supply/battery/temp", st.temp, 0444);
                write_node(mock_root, "sys/class/power_supply/usb/voltage_max", st.vmax, 0444);
                write_node(mock_root, "sys/class/power_supply/usb/current_max", st.imax, 0444);
                std::this_thread::sleep_for(std::chrono::milliseconds(55));
            }
            const size_t after_jitter_cnt = cb9->Count();
            printf("CASE9_JITTER_SUPPRESSION base_cnt=%zu after_jitter_cnt=%zu delta=%zu\n",
                   steady_base_cnt, after_jitter_cnt, after_jitter_cnt - steady_base_cnt);
            check_eq_i64(static_cast<int64_t>(after_jitter_cnt), static_cast<int64_t>(steady_base_cnt),
                         "Case 9 zero redundant callbacks under +/-40mV, +/-300mA, +/-0.2C steady jitter");

            /* Pull getters must still reflect latest sampled voltage/current from cached_snap_ (zero degradation) */
            int32_t latest_v = 0, latest_i = 0;
            check_eq_i64(batt->GetVoltage(latest_v), HDF_SUCCESS, "Case 9 pull GetVoltage");
            check_eq_i64(latest_v, 4420000, "Case 9 pull GetVoltage reflects latest jittered 4420000 uV");
            check_eq_i64(batt->GetCurrentNow(latest_i), HDF_SUCCESS, "Case 9 pull GetCurrentNow");
            check_eq_i64(latest_i, 150000, "Case 9 pull GetCurrentNow reflects latest jittered 150000 uA");

            /* Temp hysteresis >= 1.0C (285 -> 296, diff=11 >= 10) triggers promptly (<200ms) */
            size_t before_temp_edge = cb9->Count();
            auto t_temp0 = std::chrono::steady_clock::now();
            write_node(mock_root, "sys/class/power_supply/battery/temp", "296", 0444);
            check_true(cb9->WaitForCount(before_temp_edge + 1, 200), "Case 9 >=1.0C temp jump triggers <200ms");
            auto temp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_temp0).count();
            check_eq_i64(cb9->SnapshotLast().temperature, 296, "Case 9 temp callback payload == 296");
            check_true(temp_ms < 200, "Case 9 temp edge latency < 200ms");

            /* Capacity % edge triggers immediately (<200ms) */
            size_t before_cap_edge = cb9->Count();
            auto t_cap0 = std::chrono::steady_clock::now();
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "99", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "99", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
            check_true(cb9->WaitForCount(before_cap_edge + 1, 200), "Case 9 capacity edge triggers <200ms");
            auto cap_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_cap0).count();
            check_eq_i64(cb9->SnapshotLast().capacity, 99, "Case 9 capacity callback payload == 99");
            check_true(cap_ms < 200, "Case 9 capacity edge latency < 200ms");

            /* Unplug edge triggers immediately (<200ms) */
            size_t before_unplug9 = cb9->Count();
            auto t_unplug0 = std::chrono::steady_clock::now();
            write_node(mock_root, "sys/class/power_supply/usb/online", "0", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Discharging", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/real_type", "USB", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/power_max", "0", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/quick_charge_type", "0", 0444);
            check_true(cb9->WaitForCount(before_unplug9 + 3, 200), "Case 9 unplug edge triggers <200ms");
            auto unplug_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_unplug0).count();
            check_true(unplug_ms < 200, "Case 9 unplug edge latency < 200ms");

            /* Plug-in + 90W PD_PPS handshake (display_power_mw change) triggers immediately (<200ms) */
            size_t before_plug9 = cb9->Count();
            write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/status", "Charging", 0444);
            check_true(cb9->WaitForCount(before_plug9 + 3, 200), "Case 9 SDP plug-in triggers <200ms");

            size_t before_pps9 = cb9->Count();
            auto t_pps0 = std::chrono::steady_clock::now();
            write_node(mock_root, "sys/class/subpmic-battery/real_type", "PD_PPS", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/power_max", "90", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/quick_charge_type", "4", 0444);
            check_true(cb9->WaitForCount(before_pps9 + 4, 200), "Case 9 90W PD_PPS handshake triggers <200ms");
            auto pps_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_pps0).count();
            auto uevs9 = cb9->TakeUevents();
            bool saw_90w = false;
            for (size_t i = before_pps9; i < uevs9.size(); ++i) {
                if (uevs9[i] == "UI_MAX_POWER=90000$sendcommonevent") saw_90w = true;
            }
            printf("CASE9_EDGE_LATENCY temp_ms=%lld cap_ms=%lld unplug_ms=%lld pps90w_ms=%lld\n",
                   (long long)temp_ms, (long long)cap_ms, (long long)unplug_ms, (long long)pps_ms);
            check_true(saw_90w && pps_ms < 200, "Case 9 90W display_power_mw handshake delivered <200ms");

            check_eq_i64(batt->UnRegister(), HDF_SUCCESS, "Case 9 UnRegister");
        }

        /* Case 10 (R3.5.5-F2 6b): soc_decimal 0..10000 OHOS supercharge UI contract,
         * real charge_full denominator (not design), monotonic anchoring to UI capacity,
         * hardware soc_decimal/capacity_raw parsing, ui_norm scaling, and missing sysfs fallback. */
        {
            std::string dec_val;
            auto sample_soc_dec = [&]() -> int64_t {
                check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS,
                             "Case 10 invalidate singleflight cache");
                dec_val.clear();
                check_eq_i64(batt->GetBatteryConfig("soc_decimal", dec_val), HDF_SUCCESS,
                             "Case 10 GetBatteryConfig(soc_decimal)");
                return std::stoll(dec_val);
            };
            const std::string socdec_p = mock_root + "/sys/class/power_supply/battery/soc_decimal";
            const std::string capraw_p = mock_root + "/sys/class/power_supply/battery/capacity_raw";
            const std::string cnt_p = mock_root + "/sys/class/power_supply/battery/charge_counter";
            const std::string bms_cnt_p = mock_root + "/sys/class/power_supply/bms/charge_counter";
            const std::string pol_p = mock_root + "/data/vendor/dijun/charge_policy.state";
            (void)unlink(socdec_p.c_str());
            (void)unlink(capraw_p.c_str());
            (void)unlink(pol_p.c_str());

            /* 10.1 Real-silicon 90W bug repro: capacity=100, charge_full=5440mAh, design=6100mAh,
             * charge_counter=5374000 uAh => MUST output 10000 (100.00%), NEVER 881 (8.81%) or 8810! */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "100", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "100", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_full", "5440000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_full_design", "6100000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "5374000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "4450000", 0444);
            write_node(mock_root, "sys/class/power_supply/usb/online", "1", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/real_type", "PD_PPS", 0444);
            write_node(mock_root, "sys/class/subpmic-battery/power_max", "90", 0444);
            check_eq_i64(sample_soc_dec(), 10000, "Case 10.1 100% 90W real-silicon repro == 10000 (100.00%)");

            /* 10.2 0% boundary (depleted voltage so fg_unready does not substitute last_valid) */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "0", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "0", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "3400000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "0", 0444);
            check_eq_i64(sample_soc_dec(), 0, "Case 10.2 0% == 0 (0.00%)");

            /* 10.3 1% boundary with fractional charge_counter (1.40% of 5440mAh = 76160 uAh) */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "1", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "1", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "3550000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "76160", 0444);
            check_eq_i64(sample_soc_dec(), 140, "Case 10.3 1.40% == 140");

            /* 10.4 50.25% using real charge_full (5440000 * 5025 / 10000 = 2733600 uAh) */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "50", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "50", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "3950000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "2733600", 0444);
            check_eq_i64(sample_soc_dec(), 5025, "Case 10.4 50.25% via charge_full == 5025");

            /* 10.5 88.10% using real charge_full (5440000 * 8810 / 10000 = 4792640 uAh) */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "88", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "88", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/voltage_now", "4280000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "4792640", 0444);
            check_eq_i64(sample_soc_dec(), 8810, "Case 10.5 88.10% via charge_full == 8810");

            /* 10.6 99.99% upper clamp when charge_counter >= charge_full while capacity==99 */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "99", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "99", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_counter", "5440000", 0444);
            check_eq_i64(sample_soc_dec(), 9999, "Case 10.6 capacity=99 clamps to 9999 (99.99%)");

            /* 10.7 Hardware soc_decimal (0..99 fractional part) and capacity_raw (0..10000) */
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "73", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "73", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/soc_decimal", "42", 0444);
            check_eq_i64(sample_soc_dec(), 7342, "Case 10.7a hw soc_decimal=42 -> 7342 (73.42%)");
            (void)unlink(socdec_p.c_str());
            write_node(mock_root, "sys/class/power_supply/battery/capacity_raw", "7389", 0444);
            check_eq_i64(sample_soc_dec(), 7389, "Case 10.7b hw capacity_raw=7389 -> 7389 (73.89%)");
            /* 10.7c Out-of-window soc_decimal falls through cleanly to valid capacity_raw */
            write_node(mock_root, "sys/class/power_supply/battery/soc_decimal", "9999", 0444);
            check_eq_i64(sample_soc_dec(), 7389, "Case 10.7c stale out-of-window soc_decimal falls back to capacity_raw");
            (void)unlink(socdec_p.c_str());
            (void)unlink(capraw_p.c_str());

            /* 10.8 Missing charge_counter fallback -> exact capacity * 100 (no design/full skew) */
            (void)unlink(cnt_p.c_str());
            (void)unlink(bms_cnt_p.c_str());
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "64", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "64", 0444);
            check_eq_i64(sample_soc_dec(), 6400, "Case 10.8 missing charge_counter fallback == 6400");

            /* 10.9 ui_norm=1 with 80% cap: raw 80% -> 10000; raw 40.2% -> 5025 (ui_cap=50) */
            write_node(mock_root, "data/vendor/dijun/charge_policy.state",
                       "cap_pct=80\nui_normalize=1\nbypass=0\nrevchg=0\n", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "80", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "80", 0444);
            check_eq_i64(sample_soc_dec(), 10000, "Case 10.9a ui_norm raw=80/cap=80 -> 10000");
            write_node(mock_root, "sys/class/power_supply/battery/capacity", "40", 0444);
            write_node(mock_root, "sys/class/power_supply/bms/capacity", "40", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/soc_decimal", "20", 0444);
            check_eq_i64(sample_soc_dec(), 5025, "Case 10.9b ui_norm raw=40.20%/cap=80 -> 5025 (50.25%)");
            (void)unlink(socdec_p.c_str());
            (void)unlink(pol_p.c_str());
        }

        /* Case 11 (P1-2 SOH & Xiaomi BMS parity): fg_master ui_soh (+10% raw soh guardrail),
         * soh_new ignored, fg_master cycle_count & charge_full_design fallbacks. */
        {
            const std::string bat_cyc_p = mock_root + "/sys/class/power_supply/battery/cycle_count";
            const std::string bms_cyc_p = mock_root + "/sys/class/power_supply/bms/cycle_count";
            const std::string bat_des_p = mock_root + "/sys/class/power_supply/battery/charge_full_design";
            const std::string bms_des_p = mock_root + "/sys/class/power_supply/bms/charge_full_design";
            const std::string fg_ui_p   = mock_root + "/sys/class/xm_power/fg_master/ui_soh";
            const std::string fg_soh_p  = mock_root + "/sys/class/xm_power/fg_master/soh";
            const std::string fg_new_p  = mock_root + "/sys/class/xm_power/fg_master/soh_new";
            const std::string fg_cyc_p  = mock_root + "/sys/class/xm_power/fg_master/cycle_count";
            const std::string fg_des_p  = mock_root + "/sys/class/xm_power/fg_master/charge_full_design";

            (void)unlink(bat_cyc_p.c_str());
            (void)unlink(bms_cyc_p.c_str());
            (void)unlink(bat_des_p.c_str());
            (void)unlink(bms_des_p.c_str());
            (void)unlink(fg_ui_p.c_str());
            (void)unlink(fg_soh_p.c_str());
            write_node(mock_root, "sys/class/xm_power/fg_master/cycle_count", "137", 0444);
            write_node(mock_root, "sys/class/xm_power/fg_master/charge_full_design", "6100000", 0444);
            write_node(mock_root, "sys/class/power_supply/battery/charge_full", "5421000", 0444);
            write_node(mock_root, "sys/class/xm_power/fg_master/soh_new", "100", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 11.1 reset");

            bool sup = false;
            std::string cv;
            check_eq_i64(batt->IsBatteryConfigSupported("cycle_count", sup), HDF_SUCCESS, "Case 11 cycle_count supported");
            check_true(sup, "Case 11 cycle_count == true");
            check_eq_i64(batt->IsBatteryConfigSupported("batt_cycle", sup), HDF_SUCCESS, "Case 11 batt_cycle supported");
            check_true(sup, "Case 11 batt_cycle == true");
            check_eq_i64(batt->GetBatteryConfig("cycle_count", cv), HDF_SUCCESS, "Case 11.1 get cycle_count");
            check_true(cv == "137", "Case 11.1 fg_master cycle_count == 137");
            check_eq_i64(batt->GetBatteryConfig("charge_design_mah", cv), HDF_SUCCESS, "Case 11.1 get design");
            check_true(cv == "6100", "Case 11.1 fg_master design == 6100");
            check_eq_i64(batt->GetBatteryConfig("battery_health_pct", cv), HDF_SUCCESS, "Case 11.1 get health");
            check_true(cv == "89", "Case 11.1 soh_new ignored -> fallback 89%");
            check_eq_i64(batt->GetBatteryConfig("charge_full_mah", cv), HDF_SUCCESS, "Case 11.1 get full");
            check_true(cv == "5421", "Case 11.1 fallback full == 5421");

            write_node(mock_root, "sys/class/xm_power/fg_master/ui_soh", "95 252 1 4 95", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 11.2 reset");
            check_eq_i64(batt->GetBatteryConfig("battery_health_pct", cv), HDF_SUCCESS, "Case 11.2 ui_soh health");
            check_true(cv == "95", "Case 11.2 ui_soh[0] == 95");
            check_eq_i64(batt->GetBatteryConfig("charge_full_mah", cv), HDF_SUCCESS, "Case 11.2 aligned fcc");
            check_true(cv == "5795", "Case 11.2 aligned full == round(6100*95/100)=5795");

            write_node(mock_root, "sys/class/xm_power/fg_master/soh", "84", 0444);
            check_eq_i64(batt->SetBatteryConfig("__dijun_test_sysroot", mock_root), HDF_SUCCESS, "Case 11.3 reset");
            check_eq_i64(batt->GetBatteryConfig("battery_health_pct", cv), HDF_SUCCESS, "Case 11.3 guardrail health");
            check_true(cv == "94", "Case 11.3 ui_soh 95 clamped to raw_soh 84 + 10 == 94");
            check_eq_i64(batt->GetBatteryConfig("charge_full_mah", cv), HDF_SUCCESS, "Case 11.3 guardrail fcc");
            check_true(cv == "5734", "Case 11.3 clamped full == round(6100*94/100)=5734");

            (void)unlink(fg_ui_p.c_str());
            (void)unlink(fg_soh_p.c_str());
            (void)unlink(fg_new_p.c_str());
            (void)unlink(fg_cyc_p.c_str());
            (void)unlink(fg_des_p.c_str());
            write_node(mock_root, "sys/class/power_supply/battery/charge_full_design", "6100000", 0444);
        }
    }

#if defined(__has_feature)
#  if __has_feature(thread_sanitizer)
#    define DIJUN_UNDER_TSAN 1
#  endif
#endif
#if !defined(DIJUN_UNDER_TSAN) && defined(__SANITIZE_THREAD__)
#  define DIJUN_UNDER_TSAN 1
#endif

    int fd_after = count_dir_entries("/proc/self/fd");
    int tasks_after = count_dir_entries("/proc/self/task");
    check_eq_i64(fd_after, fd_before, "Zero FD leak");
#ifdef DIJUN_UNDER_TSAN
    /* ThreadSanitizer keeps 1 internal background runtime thread after first pthread_create */
    check_true(tasks_after <= tasks_before + 1, "Zero background thread leak under TSan");
#else
    check_eq_i64(tasks_after, tasks_before, "Zero background thread leak");
#endif

    dlclose(handle);
    (void)nftw(mock_root.c_str(), unlink_cb, 16, FTW_DEPTH | FTW_PHYS);
    printf("BATTERY_RO_TEST_SUMMARY pass=%d fail=%d fd=%d->%d tasks=%d->%d\n",
           g_pass, g_fail, fd_before, fd_after, tasks_before, tasks_after);
    return (g_fail == 0) ? 0 : 1;
}
