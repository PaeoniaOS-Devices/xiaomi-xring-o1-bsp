/* SPDX-License-Identifier: MIT */
/*
 * Comprehensive adversarial & regression host test suite for R3-N
 * (FIX-R3-N-BATTERY-HDI-T5169-SC6601A-POLL):
 *   T1: Hidden Bug 1 (is_pd_adapter "true"/"false"/"TRUE\r\n"/"1"/"0"/garbage/NUL + plug-edge gate)
 *   T2: 60s steady-state adapter telemetry cache + 30s settle (5s step) + plug/policy invalidation
 *   T3: Hidden Bug 2 (ADC_VAC usb/voltage_max & ADC_IBUS usb/current_now skip + 60s fallback cache)
 *   T4: battery/status deduplication (unplug DISABLE, 100%/bypass <=800mA FULL, >800mA/active read)
 *   T5: Zero-AVC screen-state detection (perf_daemon.status + pd_jeita_guard.status + Fail-Safe)
 *   T6: 5-tier poll cadence + dynamic cache window (eff_fresh/eff_stale) + IPC zero-penetration
 *   T7: Uevent hardening via real socketpair (MCA_LOG_FULL_EVENT filter, 256 cap, <150ms wake, POLLHUP)
 *   T8: Optional --wrap=recv ENOBUFS/POLLERR/ECONNRESET deterministic fault injection
 *   T9: Multi-threaded concurrency stress (6 threads x 200 iters, TSan 5x clean, fd_delta=0)
 *   T10: R2 adversarial regression (clock rewind, 4096..8192 truncation, ABA, 30000mV/20000mA policy, uevent reset)
 *   T11: R3 adversarial regression (bus_w /1e12, refresh_mode==1, pure wireless isolation, strict policy & RFC8259 JSON,
 *        0-byte SOCK_DGRAM, MSG_TRUNC cache refresh, debounce efd+nlfd race, zero-timestamp sentinels, reentry UnRegister)
 *
 * Pure offline (offline). Never writes to /tmp when DIJUN_TEST_TMPDIR or TMPDIR is set.
 */
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <map>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "battery/v2_0/ibattery_interface.h"
#include "battery_interface_impl.h"
#include "dijun_battery_ro.h"

using namespace OHOS;
using namespace OHOS::HDI::Battery::V2_0;

extern "C" IBatteryInterface* BatteryInterfaceImplGetInstance(void);

#ifdef DIJUN_TEST_WRAP_RECV
extern "C" {
ssize_t __real_recv(int sockfd, void* buf, size_t len, int flags);
static std::atomic<int> g_wrap_target_fd{-1};
static std::atomic<int> g_wrap_enobufs_left{0};
static std::atomic<int> g_wrap_eintr_left{0};
static std::atomic<int> g_wrap_fatal_errno{0};
static std::atomic<int> g_wrap_recv_calls{0};

ssize_t __wrap_recv(int sockfd, void* buf, size_t len, int flags)
{
    int tf = g_wrap_target_fd.load(std::memory_order_acquire);
    if (tf >= 0 && sockfd != tf) {
        return __real_recv(sockfd, buf, len, flags);
    }
    if (tf == -2) {
        /* Intercept any non-blocking recv while T8 is active */
        g_wrap_recv_calls.fetch_add(1, std::memory_order_relaxed);
        int ei = g_wrap_eintr_left.load(std::memory_order_acquire);
        if (ei > 0 && g_wrap_eintr_left.compare_exchange_strong(ei, ei - 1)) {
            errno = EINTR;
            return -1;
        }
        int eb = g_wrap_enobufs_left.load(std::memory_order_acquire);
        if (eb > 0 && g_wrap_enobufs_left.compare_exchange_strong(eb, eb - 1)) {
            errno = ENOBUFS;
            return -1;
        }
        int fe = g_wrap_fatal_errno.exchange(0, std::memory_order_acq_rel);
        if (fe != 0) {
            errno = fe;
            return -1;
        }
    }
    return __real_recv(sockfd, buf, len, flags);
}
}
#endif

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

void CheckEq(int64_t got, int64_t exp, const char* msg)
{
    if (got == exp) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        fprintf(stderr, "[FAIL] %s (got=%lld exp=%lld)\n",
                msg, static_cast<long long>(got), static_cast<long long>(exp));
    }
}

int CountDirEntries(const char* path)
{
    DIR* d = opendir(path);
    if (!d)
        return -1;
    int cnt = 0;
    struct dirent* de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.')
            cnt++;
    }
    closedir(d);
    return cnt;
}

int UnlinkCb(const char* fpath, const struct stat* sb, int typeflag, struct FTW* ftwbuf)
{
    (void)sb;
    (void)typeflag;
    (void)ftwbuf;
    (void)chmod(fpath, 0700);
    return remove(fpath);
}

void RemoveTree(const std::string& path)
{
    (void)nftw(path.c_str(), UnlinkCb, 16, FTW_DEPTH | FTW_PHYS);
}

void MkdirP(const std::string& dir)
{
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    (void)mkdir(dir.c_str(), 0755);
}

void WriteRaw(const std::string& root, const std::string& rel, const char* data, size_t len, mode_t mode = 0644)
{
    std::string full = root + "/" + rel;
    size_t sl = full.find_last_of('/');
    if (sl != std::string::npos)
        MkdirP(full.substr(0, sl));
    (void)chmod(full.c_str(), 0644);
    int fd = open(full.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        fprintf(stderr, "WriteRaw failed on %s: %s\n", full.c_str(), strerror(errno));
        abort();
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            close(fd);
            abort();
        }
        off += static_cast<size_t>(w);
    }
    close(fd);
    (void)chmod(full.c_str(), mode);
}

void WriteStr(const std::string& root, const std::string& rel, const std::string& text, mode_t mode = 0644)
{
    WriteRaw(root, rel, text.data(), text.size(), mode);
}

void WriteAtomic(const std::string& root, const std::string& rel, const std::string& text, int seq)
{
    std::string full = root + "/" + rel;
    std::string tmp = full + ".tmp." + std::to_string(seq);
    size_t sl = full.find_last_of('/');
    if (sl != std::string::npos)
        MkdirP(full.substr(0, sl));
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return;
    ssize_t w = write(fd, text.data(), text.size());
    close(fd);
    if (w == static_cast<ssize_t>(text.size()))
        (void)rename(tmp.c_str(), full.c_str());
    else
        (void)unlink(tmp.c_str());
}

void RmNode(const std::string& root, const std::string& rel)
{
    (void)unlink((root + "/" + rel).c_str());
}

void SetMtimeOffsetSec(const std::string& root, const std::string& rel, int64_t offset_sec)
{
    struct timespec now{};
    clock_gettime(CLOCK_REALTIME, &now);
    struct timespec ts[2]{};
    ts[0].tv_sec = now.tv_sec + static_cast<time_t>(offset_sec);
    ts[0].tv_nsec = 123456789L;
    ts[1] = ts[0];
    std::string full = root + "/" + rel;
    int rc = utimensat(AT_FDCWD, full.c_str(), ts, AT_SYMLINK_NOFOLLOW);
    Check(rc == 0, "utimensat mtime offset");
}

struct OpenTracker {
    std::mutex mtx;
    std::map<std::string, uint64_t> counts;
    uint64_t backlight_touches = 0;

    void Reset()
    {
        std::lock_guard<std::mutex> lk(mtx);
        counts.clear();
    }

    uint64_t Get(const std::string& rel)
    {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = counts.find(rel);
        return (it != counts.end()) ? it->second : 0;
    }

    uint64_t GetBacklightTouches()
    {
        std::lock_guard<std::mutex> lk(mtx);
        return backlight_touches;
    }

    static void Hook(const char* path, void* user)
    {
        auto* self = static_cast<OpenTracker*>(user);
        if (!self || !path)
            return;
        std::lock_guard<std::mutex> lk(self->mtx);
        self->counts[std::string(path)]++;
        if (strstr(path, "backlight") != nullptr || strstr(path, "actual_brightness") != nullptr)
            self->backlight_touches++;
    }
};

std::string MakeTempRoot(const char* tag)
{
    const char* base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0])
        base = getenv("TMPDIR");
    if (!base || !base[0]) {
        fprintf(stderr, "DIJUN_TEST_TMPDIR or TMPDIR must be set\n");
        exit(2);
    }
    MkdirP(base);
    std::string tmpl = std::string(base) + "/" + tag + "_XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* res = mkdtemp(buf.data());
    if (!res) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        exit(2);
    }
    return std::string(res);
}

void SeedBaseBattery(const std::string& root, int cap = 80, int volt_uv = 4200000,
                     int cnow_ua = 500000, const char* status = "Charging")
{
    WriteStr(root, "sys/class/power_supply/battery/capacity", std::to_string(cap) + "\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/voltage_now", std::to_string(volt_uv) + "\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/temp", "300\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/health", "Good\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", std::string(status) + "\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/present", "1\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/technology", "Li-poly\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/charge_full_design", "6100000\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/charge_full", "6050000\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/charge_counter", "4800000\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/current_now", std::to_string(cnow_ua) + "\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/current_avg", std::to_string(cnow_ua) + "\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/ac/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
}

class TestCallback : public IBatteryCallback {
public:
    int32_t Update(const BatteryInfo& ev) override
    {
        std::lock_guard<std::mutex> lk(mtx_);
        events_.push_back(ev);
        cv_.notify_all();
        return HDF_SUCCESS;
    }

    bool WaitCount(size_t target, int timeout_ms)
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

    BatteryInfo Last()
    {
        std::lock_guard<std::mutex> lk(mtx_);
        return events_.back();
    }

private:
    std::mutex mtx_;
    std::condition_variable cv_;
    std::vector<BatteryInfo> events_;
};

int64_t GetCfgI64(const sptr<IBatteryInterface>& batt, const char* key)
{
    std::string v;
    CheckEq(batt->GetBatteryConfig(key, v), HDF_SUCCESS, key);
    return strtoll(v.c_str(), nullptr, 10);
}

struct UevStats {
    unsigned long long wakes = 0;
    unsigned long long drained = 0;
    unsigned long long filtered = 0;
    unsigned long long enobufs = 0;
    unsigned long long closed = 0;
};

UevStats GetUevStats(const sptr<IBatteryInterface>& batt)
{
    std::string v;
    CheckEq(batt->GetBatteryConfig("__dijun_test_uevent_stats", v), HDF_SUCCESS, "read uevent stats");
    UevStats s{};
    int n = sscanf(v.c_str(), "wakes=%llu drained=%llu filtered=%llu enobufs=%llu closed=%llu",
                   &s.wakes, &s.drained, &s.filtered, &s.enobufs, &s.closed);
    CheckEq(n, 5, "parse uevent stats");
    return s;
}

bool WaitForPollTier(const sptr<IBatteryInterface>& batt, int64_t expected_poll_ms, int timeout_ms)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        std::string v;
        if (batt->GetBatteryConfig("__dijun_test_eff_poll_ms", v) == HDF_SUCCESS &&
            strtoll(v.c_str(), nullptr, 10) == expected_poll_ms) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

bool WaitForUevDrained(const sptr<IBatteryInterface>& batt, unsigned long long min_drained, int timeout_ms)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        std::string v;
        if (batt->GetBatteryConfig("__dijun_test_uevent_stats", v) == HDF_SUCCESS) {
            UevStats s{};
            if (sscanf(v.c_str(), "wakes=%llu drained=%llu filtered=%llu enobufs=%llu closed=%llu",
                       &s.wakes, &s.drained, &s.filtered, &s.enobufs, &s.closed) == 5 &&
                s.drained >= min_drained) {
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

bool WaitForUevClosed(const sptr<IBatteryInterface>& batt, unsigned long long min_closed, int timeout_ms)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        std::string v;
        if (batt->GetBatteryConfig("__dijun_test_uevent_stats", v) == HDF_SUCCESS) {
            UevStats s{};
            if (sscanf(v.c_str(), "wakes=%llu drained=%llu filtered=%llu enobufs=%llu closed=%llu",
                       &s.wakes, &s.drained, &s.filtered, &s.enobufs, &s.closed) == 5 &&
                s.closed >= min_closed) {
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

bool WaitForSampleCount(const sptr<IBatteryInterface>& batt, int64_t min_samples, int timeout_ms)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        std::string v;
        if (batt->GetBatteryConfig("__dijun_test_sample_count", v) == HDF_SUCCESS &&
            strtoll(v.c_str(), nullptr, 10) >= min_samples) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
}

const std::string kRelIsPd = "class/xm_power/typec/strategy_pd_auth/is_pd_adapter";
const std::string kRelApdo = "class/xm_power/typec/apdo_max";
const std::string kRelPwrMax = "class/xm_power/charger/charger_common/power_max";
const std::string kRelVerified = "class/xm_power/typec/strategy_pd_auth/verified";
const std::string kRelUsbVmax = "class/power_supply/usb/voltage_max";
const std::string kRelUsbVnow = "class/power_supply/usb/voltage_now";
const std::string kRelUsbImax = "class/power_supply/usb/current_max";
const std::string kRelUsbInow = "class/power_supply/usb/current_now";
const std::string kRelBattStat = "class/power_supply/battery/status";
const std::string kRelBmsStat = "class/power_supply/bms/status";

/* ---------------- T1: Hidden Bug 1 (is_pd_adapter) ---------------- */
void TestT1IsPdAdapter(OpenTracker& tr)
{
    /* Direct parse_bool_str matrix */
    const char* true_vals[] = {
        "true", "TRUE", "True", "tRuE", "true\n", "TRUE\r\n", "  true \t\r\n", "1", " 1\r\n", "\t1\v\f"
    };
    for (const char* s : true_vals) {
        int v = -1;
        CheckEq(dijun_battery_ro_test_parse_bool_str(s, &v), 0, "parse_bool_str true ok");
        CheckEq(v, 1, "parse_bool_str true == 1");
    }
    const char* false_vals[] = {
        "false", "FALSE", "False", "fAlSe", "false\n", "FALSE\r\n", "  false \t\r\n", "0", " 0\r\n"
    };
    for (const char* s : false_vals) {
        int v = -1;
        CheckEq(dijun_battery_ro_test_parse_bool_str(s, &v), 0, "parse_bool_str false ok");
        CheckEq(v, 0, "parse_bool_str false == 0");
    }
    const char* bad_vals[] = {
        "", "   \r\n", "yes", "no", "on", "off", "2", "-1", "10", "01",
        "true1", "false0", "true false", "0x1", "nan", "garbage", "tru", "fals"
    };
    for (const char* s : bad_vals) {
        int v = 99;
        CheckEq(dijun_battery_ro_test_parse_bool_str(s, &v), -EINVAL, "parse_bool_str reject garbage");
    }
    int v_null = 99;
    CheckEq(dijun_battery_ro_test_parse_bool_str(nullptr, &v_null), -EINVAL, "parse_bool_str null str");
    CheckEq(dijun_battery_ro_test_parse_bool_str("true", nullptr), -EINVAL, "parse_bool_str null out");

    std::string root = MakeTempRoot("r3n_t1");
    SeedBaseBattery(root, 60, 4050000, 1200000, "Charging");
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    dijun_battery_ro_set_sysroot(root.c_str());

    struct Case {
        const char* label;
        const char* raw;
        size_t raw_len;
        int32_t exp_plugged;
        int32_t exp_chg_type;
        int32_t exp_mw;
    };
    static const char kEmbeddedNul[] = "true\0evil";
    const Case cases[] = {
        { "true_lf",      "true\n",      5, 1, 2, 18000 },
        { "TRUE_crlf",    "TRUE\r\n",    6, 1, 2, 18000 },
        { "mixed_spaces", "  tRuE \t\r\n", 10, 1, 2, 18000 },
        { "one_lf",       "1\n",         2, 1, 2, 18000 },
        { "false_lf",     "false\n",     6, 2, 1, 2500  },
        { "FALSE_crlf",   "FALSE\r\n",   7, 2, 1, 2500  },
        { "zero_lf",      "0\n",         2, 2, 1, 2500  },
        { "garbage",      "garbage\n",   8, 2, 1, 2500  },
        { "empty",        "\n",          1, 2, 1, 2500  },
        { "two",          "2\n",         2, 2, 1, 2500  },
        { "embed_nul",    kEmbeddedNul,  9, 2, 1, 2500  },
    };

    int64_t t = 10000;
    for (const auto& c : cases) {
        /* Unplug first */
        WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
        RmNode(root, "sys/class/power_supply/usb/type");
        RmNode(root, "sys/class/xm_power/charger/charger_common/real_type");
        RmNode(root, "sys/class/xm_power/typec/apdo_max");
        RmNode(root, "data/vendor/dijun/charge_policy.state");
        DijunBatteryRoSnapshot off{};
        dijun_battery_ro_test_set_mono_ms(1, t);
        CheckEq(dijun_battery_ro_sample(&off), 0, c.label);
        CheckEq(off.plugged_type, 0, "t1 unplugged");

        /* Plug edge with all higher-priority type fields empty (Unknown/none) */
        t += 1000;
        dijun_battery_ro_test_set_mono_ms(1, t);
        WriteStr(root, "sys/class/power_supply/usb/type", "Unknown\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "none\n", 0444);
        WriteRaw(root, "sys/" + kRelIsPd, c.raw, c.raw_len, 0444);
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        tr.Reset();

        DijunBatteryRoSnapshot snap{};
        CheckEq(dijun_battery_ro_sample(&snap), 0, c.label);
        CheckEq(static_cast<int64_t>(tr.Get(kRelIsPd)), 1, "t1 is_pd_adapter opened once on plug edge");
        CheckEq(snap.plugged_type, c.exp_plugged, c.label);
        CheckEq(snap.charge_type, c.exp_chg_type, c.label);
        CheckEq(snap.display_power_mw, c.exp_mw, c.label);

        /* Subsequent samples (within settle, at 5s settle refresh, and at 95s steady refresh)
         * MUST NOT re-open is_pd_adapter while still plugged in! */
        tr.Reset();
        for (int64_t dt : { 1000LL, 5000LL, 35000LL, 96000LL }) {
            dijun_battery_ro_test_set_mono_ms(1, t + dt);
            DijunBatteryRoSnapshot again{};
            CheckEq(dijun_battery_ro_sample(&again), 0, "t1 cached sample");
            CheckEq(again.plugged_type, c.exp_plugged, "t1 preserves plug-edge PD state");
            CheckEq(again.charge_type, c.exp_chg_type, "t1 preserves charge_type");
        }
        CheckEq(static_cast<int64_t>(tr.Get(kRelIsPd)), 0, "t1 zero re-opens of is_pd_adapter after plug edge");
        t += 100000;
    }

    /* FIFO at is_pd_adapter must not block */
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    DijunBatteryRoSnapshot tmp_snap{};
    dijun_battery_ro_sample(&tmp_snap);
    RmNode(root, "sys/" + kRelIsPd);
    CheckEq(mkfifo((root + "/sys/" + kRelIsPd).c_str(), 0600), 0, "t1 mkfifo is_pd_adapter");
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    auto ft0 = std::chrono::steady_clock::now();
    CheckEq(dijun_battery_ro_sample(&tmp_snap), 0, "t1 fifo sample returns 0");
    auto fdt = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - ft0).count();
    Check(fdt < 200, "t1 fifo is_pd_adapter non-blocking");
    CheckEq(tmp_snap.plugged_type, 2, "t1 fifo fallback USB");
    RmNode(root, "sys/" + kRelIsPd);

    /* Inference skips is_pd_adapter completely (0 opens) */
    WriteStr(root, "sys/" + kRelIsPd, "true\n", 0444);
    struct InferCase {
        const char* label;
        const char* usb_type;
        const char* pol_type;
        const char* apdo;
        int wls_only;
        int32_t exp_plugged;
        int32_t exp_mw;
    };
    const InferCase icases[] = {
        { "infer_usb_pd",     "USB_PD",  "",   "0",  0, 1, 18000 },
        { "infer_pd_pps",     "PD_PPS",  "",   "0",  0, 1, 18000 },
        { "infer_pol_pd",     "",        "PD", "0",  0, 1, 18000 },
        { "infer_apdo_65",    "",        "",   "65", 0, 1, 65000 },
        { "infer_apdo_18",    "",        "",   "18", 0, 1, 18000 },
        { "skip_nonpd_usb",   "USB",     "",   "0",  0, 2, 2500  },
        { "skip_nonpd_dcp",   "USB_DCP", "",   "0",  0, 1, 10000 },
        { "skip_nonpd_hvdcp", "HVDCP_3", "",   "0",  0, 1, 10000 },
        { "skip_wireless",    "",        "",   "0",  1, 3, 5000  },
    };
    for (const auto& ic : icases) {
        dijun_battery_ro_set_sysroot(root.c_str());
        RmNode(root, "sys/class/power_supply/usb/type");
        RmNode(root, "sys/class/xm_power/charger/charger_common/real_type");
        RmNode(root, "sys/class/xm_power/typec/apdo_max");
        RmNode(root, "data/vendor/dijun/charge_policy.state");
        if (ic.usb_type[0])
            WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", std::string(ic.usb_type) + "\n", 0444);
        if (ic.pol_type[0])
            WriteStr(root, "data/vendor/dijun/charge_policy.state", std::string("cap_pct=100\nreal_type=") + ic.pol_type + "\n", 0644);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", std::string(ic.apdo) + "\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/online", ic.wls_only ? "0\n" : "1\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/online", ic.wls_only ? "1\n" : "0\n", 0444);
        tr.Reset();
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, ic.label);
        CheckEq(static_cast<int64_t>(tr.Get(kRelIsPd)), 0, ic.label);
        CheckEq(s.plugged_type, ic.exp_plugged, ic.label);
        CheckEq(s.display_power_mw, ic.exp_mw, ic.label);
    }

    dijun_battery_ro_test_set_mono_ms(0, 0);
    dijun_battery_ro_set_sysroot("/");
    RemoveTree(root);
}

/* ---------------- T2: 60s cache + 30s settle + invalidation ---------------- */
void TestT2AdapterTelemetryCache(OpenTracker& tr)
{
    std::string root = MakeTempRoot("r3n_t2");
    SeedBaseBattery(root, 70, 4150000, 1500000, "Charging");
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "65\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n", 0444);

    /* Case 2a: No charge_policy.state -> 1s fast-settle (0..15s), 5s settle (15..30s), then 60s steady TTL */
    dijun_battery_ro_test_set_mono_ms(1, 100000);
    dijun_battery_ro_set_sysroot(root.c_str());
    tr.Reset();
    DijunBatteryRoSnapshot s{};
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a plug edge");
    CheckEq(s.display_power_mw, 65000, "t2a initial 65W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2a apdo read on plug edge");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 1, "t2a power_max read on plug edge");
    CheckEq(static_cast<int64_t>(tr.Get(kRelVerified)), 1, "t2a verified read on plug edge");

    /* Bump apdo_max -> 90W at t+500ms and t+999ms: must stay cached 65W (no sub-1s busy-poll) */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 100500);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a t+0.5s");
    CheckEq(s.display_power_mw, 65000, "t2a t+0.5s cached 65W");
    dijun_battery_ro_test_set_mono_ms(1, 100999);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a t+0.999s");
    CheckEq(s.display_power_mw, 65000, "t2a t+0.999s cached 65W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t2a zero apdo reads inside 1s fast-settle step");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 0, "t2a zero power_max inside 1s fast-settle step");
    CheckEq(static_cast<int64_t>(tr.Get(kRelVerified)), 0, "t2a zero verified inside 1s fast-settle step");

    /* t+1000ms (inside 15s fast-settle window): refreshes at 1s and picks up 90W PPS auth! */
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 101000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a t+1s");
    CheckEq(s.display_power_mw, 90000, "t2a t+1s refreshed 90W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2a apdo read at t+1s");

    /* Step through remaining fast-settle ticks up to 15s */
    tr.Reset();
    for (int64_t off : { 5000LL, 10000LL, 15000LL }) {
        dijun_battery_ro_test_set_mono_ms(1, 100000 + off);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t2a fast-settle tick");
    }
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 3, "t2a 3 fast-settle refreshes (5/10/15s)");

    /* Past 15s fast-settle -> falls back to 5s settle step until 30s (t+16s..19.999s cached) */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "77\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 116000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a t+16s");
    CheckEq(s.display_power_mw, 90000, "t2a t+16s cached 90W (5s step)");
    dijun_battery_ro_test_set_mono_ms(1, 119999);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a t+19.999s");
    CheckEq(s.display_power_mw, 90000, "t2a t+19.999s cached 90W (5s step)");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t2a zero apdo reads inside 5s step after 15s");

    /* Step through remaining 15..30s settle ticks: 20s, 25s, 30s */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
    tr.Reset();
    for (int64_t off : { 20000LL, 25000LL, 30000LL }) {
        dijun_battery_ro_test_set_mono_ms(1, 100000 + off);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t2a 5s settle tick");
    }
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 3, "t2a 3 settle refreshes (20/25/30s)");

    /* Now past 30s settle -> 60s steady-state cache (last refresh at t+30s -> expires at t+90s) */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "33\n", 0444);
    tr.Reset();
    for (int64_t off : { 35000LL, 45000LL, 60000LL, 89999LL }) {
        dijun_battery_ro_test_set_mono_ms(1, 100000 + off);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t2a steady hit");
        CheckEq(s.display_power_mw, 90000, "t2a steady holds cached 90W");
    }
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t2a zero apdo reads over 59.999s steady");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 0, "t2a zero power_max over 59.999s steady");
    CheckEq(static_cast<int64_t>(tr.Get(kRelVerified)), 0, "t2a zero verified over 59.999s steady");

    /* t+90000ms (age == 60000ms): refreshes once */
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 190000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a t+90s expiry");
    CheckEq(s.display_power_mw, 33000, "t2a t+90s refreshed 33W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2a exactly 1 apdo read at 60s TTL");

    /* Unplug -> replug immediately invalidates cache & restarts settle */
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    dijun_battery_ro_test_set_mono_ms(1, 191000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a unplug");
    CheckEq(s.display_power_mw, 0, "t2a unplug 0W");
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "55\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 192000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a replug");
    CheckEq(s.display_power_mw, 55000, "t2a replug immediate 55W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2a replug refreshes apdo");

    /* Direct wired -> wireless swap without 0/0 frame triggers plug edge */
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/online", "1\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "20000\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/current_max", "2500\n", 0444);
    dijun_battery_ro_test_set_mono_ms(1, 193000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a wired->wireless");
    CheckEq(s.plugged_type, 3, "t2a switched to wireless");
    CheckEq(s.display_power_mw, 50000, "t2a wireless 50W");

    /* Backward monotonic clock jump must not wrap unsigned and stall cache */
    WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "45\n", 0444);
    dijun_battery_ro_test_set_mono_ms(1, 500000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a pre-rewind");
    CheckEq(s.display_power_mw, 45000, "t2a pre-rewind 45W");
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "67\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 1000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2a post-rewind");
    CheckEq(s.display_power_mw, 67000, "t2a rewind refreshes 67W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2a rewind read apdo");

    /* Case 2b: Steady state with real R2 charge_policy.state reuses pol.* with 0 apdo/power_max/verified reads */
    const std::string pol_18 =
        "cap_pct=100\nui_normalize=0\nbypass_active=0\nrevchg_active=0\n"
        "batt_temp_dc=351\nvbat_mv=4505\n"
        "adapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\n"
        "quick_charge_type=1\npd_verified=0\nfg_authentic=1\nreal_type=PD\n";
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state", pol_18, 0644);
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    dijun_battery_ro_set_sysroot(root.c_str());
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2b initial r2 policy");
    CheckEq(s.display_power_mw, 18000, "t2b 18W PD");
    CheckEq(s.plugged_max_volt_uv, 9000000, "t2b 9V");
    CheckEq(s.plugged_max_curr_ua, 2000000, "t2b 2A");

    /* Advance past 30s settle and across 3 full 60s windows + volatile vbat_mv jitter */
    tr.Reset();
    for (int step = 0; step < 5; ++step) {
        std::string jitter_pol =
            "cap_pct=100\nui_normalize=0\nbypass_active=0\nrevchg_active=0\n"
            "batt_temp_dc=" + std::to_string(351 + step) + "\n"
            "vbat_mv=" + std::to_string(4505 + step) + "\n"
            "adapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\n"
            "quick_charge_type=1\npd_verified=0\nfg_authentic=1\nreal_type=PD\n";
        WriteStr(root, "data/vendor/dijun/charge_policy.state", jitter_pol, 0644);
        dijun_battery_ro_test_set_mono_ms(1, 50000 + step * 65000LL);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t2b steady reuse pol");
        CheckEq(s.display_power_mw, 18000, "t2b stays 18W");
    }
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t2b steady 0 apdo opens");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 0, "t2b steady 0 power_max opens");
    CheckEq(static_cast<int64_t>(tr.Get(kRelVerified)), 0, "t2b steady 0 verified opens");
    CheckEq(static_cast<int64_t>(tr.Get(kRelIsPd)), 0, "t2b steady 0 is_pd_adapter opens");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax)), 0, "t2b steady 0 usb/voltage_max opens");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbInow)), 0, "t2b steady 0 usb/current_now opens");

    /* Real policy adapter upgrade 18W PD -> 90W PD_PPS takes effect immediately with 0 sysfs adapter opens */
    const std::string pol_90 =
        "cap_pct=100\nui_normalize=0\nbypass_active=0\nrevchg_active=0\n"
        "adapter_max_w=90\nadapter_vmax_mv=20000\nadapter_imax_ma=4500\n"
        "quick_charge_type=4\npd_verified=1\nfg_authentic=1\nreal_type=PD_PPS\n";
    WriteStr(root, "data/vendor/dijun/charge_policy.state", pol_90, 0644);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 311000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2b pol upgrade 90W");
    CheckEq(s.display_power_mw, 90000, "t2b immediate 90W");
    CheckEq(s.charge_type, 3, "t2b SUPER_QUICK");
    CheckEq(s.is_turbo, 1, "t2b turbo=1");
    CheckEq(s.plugged_max_volt_uv, 20000000, "t2b 20V");
    CheckEq(s.plugged_max_curr_ua, 4500000, "t2b 4.5A");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t2b upgrade 0 apdo opens");

    /* Real policy downgrade 90W -> 18W takes effect immediately */
    WriteStr(root, "data/vendor/dijun/charge_policy.state", pol_18, 0644);
    dijun_battery_ro_test_set_mono_ms(1, 312000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2b pol downgrade 18W");
    CheckEq(s.display_power_mw, 18000, "t2b immediate 18W downgrade");
    CheckEq(s.charge_type, 2, "t2b WIRED_QUICK");
    CheckEq(s.is_turbo, 0, "t2b turbo=0");

    /* Bypass-only toggle does NOT clobber higher same-session sysfs wattage */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state", pol_18, 0644);
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    dijun_battery_ro_set_sysroot(root.c_str());
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2b higher sysfs 90W");
    CheckEq(s.display_power_mw, 90000, "t2b picks max(90, 18) = 90W");
    const std::string pol_18_bypass =
        "cap_pct=80\nui_normalize=0\nbypass_active=1\nrevchg_active=0\n"
        "adapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\n"
        "quick_charge_type=1\npd_verified=0\nfg_authentic=1\nreal_type=PD\n";
    WriteStr(root, "data/vendor/dijun/charge_policy.state", pol_18_bypass, 0644);
    dijun_battery_ro_test_set_mono_ms(1, 50000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2b bypass flip preserves 90W");
    CheckEq(s.display_power_mw, 90000, "t2b bypass-only flip keeps 90W");
    CheckEq(s.bypass_active, 1, "t2b bypass_active=1");

    /* Case 2c: Partial charge_policy.state (no adapter_max_w) - mtime touch & cap_pct & unlink bust cache,
     * while volatile vbat_mv jitter does NOT bust cache */
    WriteStr(root, "data/vendor/dijun/charge_policy.state", "cap_pct=100\nvbat_mv=4200\n", 0644);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "65\n", 0444);
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    dijun_battery_ro_set_sysroot(root.c_str());
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2c init");
    CheckEq(s.display_power_mw, 65000, "t2c 65W");
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state", "cap_pct=100\nvbat_mv=4201\n", 0644);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 50000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2c vbat jitter");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t2c vbat jitter does not bust cache");
    CheckEq(s.display_power_mw, 65000, "t2c still cached 65W");
    /* Explicit touch (mtime change, identical content) busts cache immediately */
    SetMtimeOffsetSec(root, "data/vendor/dijun/charge_policy.state", -5);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 51000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2c mtime touch");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2c mtime touch refreshes apdo");
    CheckEq(s.display_power_mw, 90000, "t2c touch sees 90W");
    /* Deleting charge_policy.state busts cache immediately */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "33\n", 0444);
    RmNode(root, "data/vendor/dijun/charge_policy.state");
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 52000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t2c unlink policy");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t2c unlink refreshes apdo");
    CheckEq(s.display_power_mw, 33000, "t2c unlink sees 33W");

    dijun_battery_ro_test_set_mono_ms(0, 0);
    dijun_battery_ro_set_sysroot("/");
    RemoveTree(root);
}

/* ---------------- T3: Hidden Bug 2 (ADC_VAC / ADC_IBUS skip & fallback cache) ---------------- */
void TestT3AdcSkipAndFallback(OpenTracker& tr)
{
    std::string root = MakeTempRoot("r3n_t3");
    SeedBaseBattery(root, 84, 4300000, 0, "Full");
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/voltage_max", "4950\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/current_max", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/current_now", "525\n", 0444);

    /* Case 3a: pol supplies adapter_max_w & adapter_vmax_mv -> 0 ADC opens */
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=100\nadapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\nreal_type=PD\n", 0644);
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    dijun_battery_ro_set_sysroot(root.c_str());
    tr.Reset();
    DijunBatteryRoSnapshot s{};
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3a pol 18W");
    CheckEq(s.plugged_max_volt_uv, 9000000, "t3a 9V");
    CheckEq(s.plugged_max_curr_ua, 2000000, "t3a 2A");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax)), 0, "t3a 0 usb/voltage_max");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVnow)), 0, "t3a 0 usb/voltage_now");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbImax)), 0, "t3a 0 usb/current_max");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbInow)), 0, "t3a 0 usb/current_now");

    /* Derived current when adapter_imax_ma=0 */
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=100\nadapter_max_w=90\nadapter_vmax_mv=20000\nadapter_imax_ma=0\nreal_type=PD_PPS\n", 0644);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 11000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3a derived 90W");
    CheckEq(s.plugged_max_volt_uv, 20000000, "t3a 20V");
    CheckEq(s.plugged_max_curr_ua, 4500000, "t3a 4.5A derived");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax) + tr.Get(kRelUsbInow)), 0, "t3a 0 ADC opens");

    /* DEF-16 bypass clamp (5V/500mA reported while adapter_max_w=18) -> decoupled to 9V/2A with 0 ADC */
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=80\nbypass_active=1\nadapter_max_w=18\nadapter_vmax_mv=5000\nadapter_imax_ma=500\nreal_type=PD\n", 0644);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 12000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3a bypass clamp decoupled");
    CheckEq(s.plugged_max_volt_uv, 9000000, "t3a decoupled 9V");
    CheckEq(s.plugged_max_curr_ua, 2000000, "t3a decoupled 2A");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax) + tr.Get(kRelUsbInow)), 0, "t3a decouple 0 ADC");

    /* Case 3b: pol absent, display_power_mw >= 15000 -> nominal V/I, 0 ADC opens */
    RmNode(root, "data/vendor/dijun/charge_policy.state");
    struct NomCase { int w; const char* rt; int32_t v; int32_t i; };
    const NomCase ncases[] = {
        { 18, "USB_PD",  9000000, 2000000 },
        { 33, "PD_PPS", 11000000, 3000000 },
        { 65, "PD_PPS", 20000000, 3250000 },
        { 90, "PD_PPS", 20000000, 4500000 },
    };
    for (const auto& nc : ncases) {
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", std::string(nc.rt) + "\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", std::to_string(nc.w) + "\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        tr.Reset();
        CheckEq(dijun_battery_ro_sample(&s), 0, "t3b nom");
        CheckEq(s.plugged_max_volt_uv, nc.v, "t3b nom volt");
        CheckEq(s.plugged_max_curr_ua, nc.i, "t3b nom curr");
        CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax) + tr.Get(kRelUsbInow)), 0, "t3b 0 ADC opens");
    }

    /* Case 3c: pol absent AND display_power_mw < 15000 (5V SDP) -> fallback read once + 60s cache */
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/voltage_max", "4980\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/current_max", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/current_now", "480\n", 0444);
    dijun_battery_ro_test_set_mono_ms(1, 10000);
    dijun_battery_ro_set_sysroot(root.c_str());
    tr.Reset();
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3c fallback initial");
    CheckEq(s.plugged_max_volt_uv, 4980000, "t3c 4.98V");
    CheckEq(s.plugged_max_curr_ua, 480000, "t3c 480mA");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax)), 1, "t3c voltage_max read ONCE (Site B reused Site A)");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbImax)), 1, "t3c current_max read ONCE");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbInow)), 1, "t3c current_now read ONCE");

    /* Step inside steady state: 0 ADC opens until 60s expires */
    dijun_battery_ro_test_set_mono_ms(1, 40000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3c t+30s settle end");
    WriteStr(root, "sys/class/power_supply/usb/voltage_max", "5120\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/current_now", "510\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 55000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3c steady cached 1");
    dijun_battery_ro_test_set_mono_ms(1, 99999);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3c steady cached 2");
    CheckEq(s.plugged_max_volt_uv, 4980000, "t3c still cached 4.98V");
    CheckEq(s.plugged_max_curr_ua, 480000, "t3c still cached 480mA");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax) + tr.Get(kRelUsbInow)), 0, "t3c 0 ADC in 60s steady");

    /* Expire 60s TTL -> refreshes to 5.12V / 510mA */
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 100000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3c steady 60s expiry");
    CheckEq(s.plugged_max_volt_uv, 5120000, "t3c refreshed 5.12V");
    CheckEq(s.plugged_max_curr_ua, 510000, "t3c refreshed 510mA");
    CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax)), 1, "t3c refreshed voltage_max 1x");

    /* Wireless huge V/I overflow guard (UBSan clean) */
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/online", "1\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "2147483647\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/current_max", "2147483647\n", 0444);
    dijun_battery_ro_test_set_mono_ms(1, 101000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t3 wireless huge V/I no UB");
    Check(s.display_power_mw <= 300000, "t3 wireless power clamped <= 300W");

    dijun_battery_ro_test_set_mono_ms(0, 0);
    dijun_battery_ro_set_sysroot("/");
    RemoveTree(root);
}

/* ---------------- T4: battery/status deduplication ---------------- */
void TestT4BatteryStatusDedup(OpenTracker& tr)
{
    std::string root = MakeTempRoot("r3n_t4");
    SeedBaseBattery(root, 100, 4450000, -177000, "Charging");
    dijun_battery_ro_set_sysroot(root.c_str());

    DijunBatteryRoSnapshot s{};
    /* Unplugged -> DISABLE(2), 0 status reads */
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Full\n", 0444);
    tr.Reset();
    CheckEq(dijun_battery_ro_sample(&s), 0, "t4 unplugged");
    CheckEq(s.charge_state, 2, "t4 unplugged DISABLE");
    CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat) + tr.Get(kRelBmsStat)), 0, "t4 unplugged 0 status opens");

    /* Plugged, cap=100, |cnow| <= 800mA -> FULL(3), 0 status reads */
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
    for (int cnow : { 0, -177000, 800000, -800000 }) {
        WriteStr(root, "sys/class/power_supply/battery/current_now", std::to_string(cnow) + "\n", 0444);
        tr.Reset();
        CheckEq(dijun_battery_ro_sample(&s), 0, "t4 full low curr");
        CheckEq(s.charge_state, 3, "t4 full low curr == FULL");
        CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat) + tr.Get(kRelBmsStat)), 0, "t4 full <=800mA 0 status opens");
    }

    /* Plugged, cap=100, |cnow| > 800mA (800001 / -800001 / INT64_MIN) -> reads status */
    for (const char* cnow_s : { "800001", "-800001", "-9223372036854775808" }) {
        WriteStr(root, "sys/class/power_supply/battery/current_now", std::string(cnow_s) + "\n", 0444);
        WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
        tr.Reset();
        CheckEq(dijun_battery_ro_sample(&s), 0, "t4 full high curr");
        CheckEq(s.charge_state, 1, "t4 full >800mA Charging == ENABLE");
        CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat)), 1, "t4 full >800mA reads battery/status");
    }

    /* Bypass steady at raw_cap=80 == cap_pct=80 (ui_normalize=0, so cap=80 < 100!) & cnow=0 -> FULL(3), 0 status reads */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "80\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/current_now", "0\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=80\nui_normalize=0\nbypass_active=1\nadapter_max_w=18\nadapter_vmax_mv=9000\nreal_type=PD\n", 0644);
    tr.Reset();
    CheckEq(dijun_battery_ro_sample(&s), 0, "t4 bypass steady");
    CheckEq(s.capacity, 80, "t4 raw 80");
    CheckEq(s.charge_state, 3, "t4 bypass steady FULL");
    CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat) + tr.Get(kRelBmsStat)), 0, "t4 bypass steady 0 status opens");

    /* Bypass active below cap (raw_cap=75 < cap_pct=80) -> reads status */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "75\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Not charging\n", 0444);
    tr.Reset();
    CheckEq(dijun_battery_ro_sample(&s), 0, "t4 scene bypass below cap");
    CheckEq(s.charge_state, 2, "t4 scene bypass Not charging -> DISABLE");
    CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat)), 1, "t4 scene bypass reads status");

    /* Active charging (<100 && !bypass) -> reads status (JEITA pause accuracy) */
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=100\nui_normalize=0\nbypass_active=0\nadapter_max_w=90\nadapter_vmax_mv=20000\nreal_type=PD_PPS\n", 0644);
    WriteStr(root, "sys/class/power_supply/battery/capacity", "65\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
    tr.Reset();
    CheckEq(dijun_battery_ro_sample(&s), 0, "t4 active charging");
    CheckEq(s.charge_state, 1, "t4 active charging ENABLE");
    CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat)), 1, "t4 active charging reads status");
    WriteStr(root, "sys/class/power_supply/battery/status", "Not charging\n", 0444);
    tr.Reset();
    CheckEq(dijun_battery_ro_sample(&s), 0, "t4 jeita pause");
    CheckEq(s.charge_state, 2, "t4 jeita pause DISABLE");
    CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat)), 1, "t4 jeita pause reads status");

    dijun_battery_ro_set_sysroot("/");
    RemoveTree(root);
}

/* ---------------- T5: Zero-AVC screen-state detector ---------------- */
void TestT5ScreenStateRo()
{
    std::string root = MakeTempRoot("r3n_t5");
    SeedBaseBattery(root, 50, 3950000, -250000, "Discharging");
    sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
    Check(batt != nullptr, "t5 create impl");
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t5 sysroot");

    auto get_scr = [&]() -> int64_t {
        return GetCfgI64(batt, "__dijun_test_screen_on");
    };

    /* Missing files -> Fail-Safe 1 */
    CheckEq(get_scr(), 1, "t5 missing files fail-safe screen_on=1");

    /* Real R2 perf_daemon.status STANDBY -> 0 */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status",
             "version=2.8.0-w49f-t1\nstate=STANDBY\nscreen_on=0\ndsi_disabled=1\naod_doze_active=0\n");
    CheckEq(get_scr(), 0, "t5 STANDBY screen_on=0");

    /* Real #259 hardware AOD_DOZE (screen_on=1, aod_doze_active=1) -> 0 */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status",
             "state=AOD_DOZE\nscreen_on=1\ndsi_disabled=0\naod_doze_active=1\n");
    CheckEq(get_scr(), 0, "t5 AOD_DOZE treated as low-power off");

    /* Active states -> 1 */
    for (const char* st : { "IDLE", "INTERACTION", "THERMAL_GUARD" }) {
        WriteStr(root, "data/vendor/dijun/perf_daemon.status",
                 std::string("state=") + st + "\nscreen_on=1\naod_doze_active=0\n");
        CheckEq(get_scr(), 1, st);
    }

    /* UTF-8 BOM + CRLF */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "\xEF\xBB\xBFscreen_on=0\r\n");
    CheckEq(get_scr(), 0, "t5 utf8 BOM + CRLF screen_on=0");

    /* Commented / malformed / contradictory / duplicate / NUL / oversize -> Fail-Safe 1 */
    const std::string bad_perf[] = {
        "# screen_on=0\n",
        "screen_on=01\n",
        "my_screen_on=0\n",
        "screen_on=false\n",
        "version=2.8.0\n",
        "state=INTERACTION\nscreen_on=0\n",
        "screen_on=1\nscreen_on=0\n",
    };
    for (const auto& body : bad_perf) {
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", body);
        CheckEq(get_scr(), 1, "t5 bad/contradictory perf_daemon.status fail-safe 1");
    }
    WriteRaw(root, "data/vendor/dijun/perf_daemon.status", "screen_on=0\0x", 13);
    CheckEq(get_scr(), 1, "t5 embedded NUL fail-safe 1");
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "");
    CheckEq(get_scr(), 1, "t5 empty fail-safe 1");
    std::string huge = "screen_on=0\n" + std::string(9000, 'x');
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", huge);
    CheckEq(get_scr(), 1, "t5 oversize (>8192) fail-safe 1");

    /* Symlink & FIFO rejected */
    WriteStr(root, "fake_perf", "state=STANDBY\nscreen_on=0\n");
    RmNode(root, "data/vendor/dijun/perf_daemon.status");
    CheckEq(symlink((root + "/fake_perf").c_str(),
                    (root + "/data/vendor/dijun/perf_daemon.status").c_str()), 0, "t5 symlink perf");
    CheckEq(get_scr(), 1, "t5 symlink perf fail-safe 1");
    RmNode(root, "data/vendor/dijun/perf_daemon.status");
    CheckEq(mkfifo((root + "/data/vendor/dijun/perf_daemon.status").c_str(), 0600), 0, "t5 fifo perf");
    auto t0 = std::chrono::steady_clock::now();
    CheckEq(get_scr(), 1, "t5 fifo perf fail-safe 1");
    Check(std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now() - t0).count() < 200, "t5 fifo perf non-blocking");
    RmNode(root, "data/vendor/dijun/perf_daemon.status");

    /* Freshness bounds: 650s fresh (covers 300s STANDBY_HEARTBEAT_MS), 700s stale, +5s ok, +120s rejected */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
    SetMtimeOffsetSec(root, "data/vendor/dijun/perf_daemon.status", -650);
    CheckEq(get_scr(), 0, "t5 mtime -650s still fresh");
    SetMtimeOffsetSec(root, "data/vendor/dijun/perf_daemon.status", -700);
    CheckEq(get_scr(), 1, "t5 mtime -700s stale fail-safe 1");
    SetMtimeOffsetSec(root, "data/vendor/dijun/perf_daemon.status", 5);
    CheckEq(get_scr(), 0, "t5 mtime +5s minor NTP skew accepted");
    SetMtimeOffsetSec(root, "data/vendor/dijun/perf_daemon.status", 120);
    CheckEq(get_scr(), 1, "t5 mtime +120s large future skew rejected");

    /* Fallback to escape_hatch/pd_jeita_guard.status JSON when perf_daemon.status is missing/stale */
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"ok\":true,\"screen_on\":0,\"unattended_mode\":1}\n");
    CheckEq(get_scr(), 0, "t5 stale perf falls back to fresh guard json screen_on=0");
    RmNode(root, "data/vendor/dijun/perf_daemon.status");
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"ok\":true, \"screen_on\" : 0 , \"vbat_mv\":4400}\n");
    CheckEq(get_scr(), 0, "t5 missing perf whitespace guard json screen_on=0");
    /* Spoofed string value & nested object must NOT falsely match screen_on:0 */
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"note\":\"\\\"screen_on\\\":0\",\"nested\":{\"screen_on\":0},\"screen_on\":1}\n");
    CheckEq(get_scr(), 1, "t5 guard json ignores escaped/nested screen_on:0");
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"nested\":{\"screen_on\":0}}\n");
    CheckEq(get_scr(), 1, "t5 guard json nested-only fail-safe 1");
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"ok\":true,\"screen_on\":0,\"screen_on\":1}\n");
    CheckEq(get_scr(), 1, "t5 guard json conflicting dup key fail-safe 1");
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"ok\":true,\"screen_on\":0}\n");
    SetMtimeOffsetSec(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", -240);
    CheckEq(get_scr(), 1, "t5 stale guard json (-240s) fail-safe 1");

    /* Fresh primary perf_daemon.status screen_on=1 wins over fresh guard json screen_on=0 */
    WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
             "{\"ok\":true,\"screen_on\":0}\n");
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=IDLE\nscreen_on=1\n");
    CheckEq(get_scr(), 1, "t5 primary perf_daemon screen_on=1 overrides fallback json");

    /* Ensure actual_brightness=571 is completely ignored (never consulted) */
    WriteStr(root, "sys/class/backlight/panel0-backlight/actual_brightness", "571\n", 0444);
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
    CheckEq(get_scr(), 0, "t5 residual actual_brightness=571 ignored");

    batt->SetBatteryConfig("__dijun_test_sysroot", "/");
    RemoveTree(root);
}

/* ---------------- T6: 5-tier poll cadence & dynamic cache windows + zero IPC penetration ---------------- */
void TestT6TiersAndDynamicCache()
{
    std::string root = MakeTempRoot("r3n_t6");
    SeedBaseBattery(root, 65, 4100000, 1500000, "Charging");
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=100\nui_normalize=0\nbypass_active=0\n"
             "adapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\nreal_type=PD\n");

    sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
    sptr<TestCallback> cb(new TestCallback());
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t6 sysroot");

    /* Stopped monitor -> default 500 / 1500 */
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 0, "t6 stopped poll=0");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 500, "t6 stopped fresh=500");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 1500, "t6 stopped stale=1500");

    /* Start unplugged with screen ON -> 5000 / 2500 / 5500 */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=IDLE\nscreen_on=1\n");
    CheckEq(batt->Register(cb), HDF_SUCCESS, "t6 register");
    Check(WaitForPollTier(batt, 5000, 1000), "t6 screen-on unplugged = 5000ms");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 2500, "t6 5000 fresh=2500");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 5500, "t6 5000 stale=5500");

    /* Screen OFF unplugged standby (#10B) -> 60000 / 30000 / 60500 */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
    Check(WaitForPollTier(batt, 60000, 1000), "t6 screen-off unplugged = 60000ms");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 30000, "t6 60000 fresh=30000");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 60500, "t6 60000 stale=60500");

    /* Stale perf_daemon.status -> Fail-Safe back to bright 5000ms */
    SetMtimeOffsetSec(root, "data/vendor/dijun/perf_daemon.status", -700);
    Check(WaitForPollTier(batt, 5000, 1000), "t6 stale status fail-safe 5000ms");

    /* Plug-in edge triggers rapid 200ms (20 ticks x 20ms host-scaled = ~400ms) then settles to 2000ms */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=IDLE\nscreen_on=1\n");
    WriteStr(root, "sys/class/power_supply/battery/capacity", "65\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    Check(WaitForPollTier(batt, 200, 500), "t6 plug edge rapid = 200ms");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 500, "t6 rapid fresh floor=500");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 1500, "t6 rapid stale floor=1500");
    Check(WaitForPollTier(batt, 2000, 1500), "t6 screen-on charging 65% = 2000ms");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 1000, "t6 2000 fresh=1000");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 2500, "t6 2000 stale=2500");

    /* Screen ON 99% active charging -> still 2000ms */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "99\n", 0444);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 2000, "t6 screen-on 99% charging = 2000ms");

    /* Screen ON 100% full -> 5000ms */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "100\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/current_now", "-100000\n", 0444);
    Check(WaitForPollTier(batt, 5000, 1000), "t6 screen-on 100% full = 5000ms");

    /* Screen OFF 97% charging -> 10000 / 5000 / 10500 */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
    WriteStr(root, "sys/class/power_supply/battery/capacity", "97\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/current_now", "1200000\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
    Check(WaitForPollTier(batt, 10000, 1000), "t6 screen-off 97% charging = 10000ms");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 5000, "t6 10000 fresh=5000");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 10500, "t6 10000 stale=10500");

    /* Screen OFF 98% boundary -> 30000 / 15000 / 30500 */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "98\n", 0444);
    Check(WaitForPollTier(batt, 30000, 1000), "t6 screen-off 98% trickle/full = 30000ms");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 15000, "t6 30000 fresh=15000");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_stale_ms"), 30500, "t6 30000 stale=30500");

    /* Screen OFF 80% active (!bypass) -> 10000ms, then enable bypass_active=1 (unattended_mode=1) -> 30000ms */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "80\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/current_now", "1200000\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
    Check(WaitForPollTier(batt, 10000, 1000), "t6 screen-off 80% !bypass = 10000ms");
    WriteStr(root, "data/vendor/dijun/unattended_mode", "1\n");
    WriteStr(root, "sys/class/power_supply/battery/current_now", "0\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=80\nui_normalize=0\nbypass_active=1\n"
             "adapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\nreal_type=PD\n");
    Check(WaitForPollTier(batt, 30000, 1000), "t6 screen-off 80% bypass (unattended=1) = 30000ms");

    /* Screen ON 80% bypass -> 5000ms */
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=IDLE\nscreen_on=1\n");
    Check(WaitForPollTier(batt, 5000, 1000), "t6 screen-on 80% bypass = 5000ms");

    /* fg_unready (cap=0, volt=4100mV healthy cell) -> rapid 200ms */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/battery/voltage_now", "4100000\n", 0444);
    Check(WaitForPollTier(batt, 200, 1000), "t6 fg_unready rapid = 200ms");
    CheckEq(batt->UnRegister(), HDF_SUCCESS, "t6 unregister 1");

    /* UnRegister resets eff_poll_ms to 0 (default 500/1500) */
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 0, "t6 post-unregister poll=0");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_fresh_ms"), 500, "t6 post-unregister fresh=500");

    /* Deterministic fake-clock IPC zero-penetration test at 60,000 ms standby tier */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "72\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
    CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "1000000"), HDF_SUCCESS, "t6 set fake clock");
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t6 reset sysroot");
    CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t6 reset stats");

    sptr<TestCallback> cb_fc(new TestCallback());
    CheckEq(batt->Register(cb_fc), HDF_SUCCESS, "t6 register fake clock");
    Check(WaitForSampleCount(batt, 1, 1000), "t6 initial sample completed");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 60000, "t6 fake clock standby 60000ms");

    /* Modify capacity on disk while inside 30,000ms fresh window: 40 IPC queries -> 0 samples, 0 wakes */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "71\n", 0444);
    for (int64_t age : { 0LL, 1000LL, 15000LL, 29999LL }) {
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", std::to_string(1000000 + age)),
                HDF_SUCCESS, "t6 advance fake clock inside fresh window");
        for (int k = 0; k < 10; ++k) {
            int32_t c = -1;
            CheckEq(batt->GetCapacity(c), HDF_SUCCESS, "t6 cached GetCapacity");
            CheckEq(c, 72, "t6 served from dynamic fresh cache");
        }
    }
    CheckEq(GetCfgI64(batt, "__dijun_test_sample_count"), 1, "t6 ZERO IPC penetration before 30s fresh expiry");
    CheckEq(GetCfgI64(batt, "__dijun_test_async_wakes"), 0, "t6 ZERO async wakes before 30s fresh expiry");
    CheckEq(GetCfgI64(batt, "__dijun_test_cache_hits"), 40, "t6 all 40 IPC calls hit cache");

    /* At age = 30,000 ms (inside [30000, 60500) stale grace): non-blocking cache hit + 1 async wake */
    CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "1030000"), HDF_SUCCESS, "t6 age=30s");
    int32_t c_grace = -1;
    CheckEq(batt->GetCapacity(c_grace), HDF_SUCCESS, "t6 stale-grace GetCapacity");
    CheckEq(c_grace, 72, "t6 stale-grace returns cached 72 immediately without sync block");
    CheckEq(GetCfgI64(batt, "__dijun_test_async_wakes"), 1, "t6 issued 1 async wake");
    Check(WaitForSampleCount(batt, 2, 1000), "t6 monitor refreshed asynchronously to 2 samples");
    int32_t c_after = -1;
    CheckEq(batt->GetCapacity(c_after), HDF_SUCCESS, "t6 post-async GetCapacity");
    CheckEq(c_after, 71, "t6 post-async sees 71");

    /* SetBatteryConfig immediately invalidates cached snapshot even at age=1000ms */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "69\n", 0444);
    CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "1031000"), HDF_SUCCESS, "t6 age=1s");
    CheckEq(batt->SetBatteryConfig("user_scene_hint", "gaming"), HDF_SUCCESS, "t6 SetBatteryConfig");
    int32_t c_inv = -1;
    CheckEq(batt->GetCapacity(c_inv), HDF_SUCCESS, "t6 post-SetBatteryConfig GetCapacity");
    CheckEq(c_inv, 69, "t6 SetBatteryConfig immediately invalidated cache -> sees 69");

    CheckEq(batt->UnRegister(), HDF_SUCCESS, "t6 unregister fake clock");
    CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "off"), HDF_SUCCESS, "t6 fake clock off");
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", "/"), HDF_SUCCESS, "t6 sysroot reset");
    RemoveTree(root);
}

/* ---------------- T7: Uevent hardening via real socketpair ---------------- */
void TestT7UeventHardening()
{
    std::string root = MakeTempRoot("r3n_t7");
    SeedBaseBattery(root, 60, 4050000, -200000, "Discharging");
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");

    int sv[2] = { -1, -1 };
    CheckEq(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv), 0, "t7 socketpair dgram");
    int bigbuf = 1024 * 1024;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bigbuf, sizeof(bigbuf));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bigbuf, sizeof(bigbuf));

    sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
    sptr<TestCallback> cb(new TestCallback());
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t7 sysroot");
    CheckEq(batt->SetBatteryConfig("__dijun_test_real_cadence", "1"), HDF_SUCCESS, "t7 real cadence=1");
    CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t7 reset stats");
    CheckEq(batt->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(sv[0])), HDF_SUCCESS, "t7 inject uevent fd");
    close(sv[0]);
    sv[0] = -1;

    CheckEq(batt->Register(cb), HDF_SUCCESS, "t7 register");
    Check(cb->WaitCount(1, 1000), "t7 initial callback");
    CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 60000, "t7 sleeping in 60s standby");
    const int64_t base_samples = GetCfgI64(batt, "__dijun_test_sample_count");

    /* Send MCA_LOG_FULL_EVENT variants (before & after SUBSYSTEM=power_supply) + unrelated uevents */
    auto send_pkt = [&](const char* data, size_t len) {
        ssize_t w = send(sv[1], data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
        return w == static_cast<ssize_t>(len);
    };
    const char p_bare[] = "MCA_LOG_FULL_EVENT";
    const char p_after[] = "change@/devices/psy\0ACTION=change\0SUBSYSTEM=power_supply\0MCA_LOG_FULL_EVENT";
    const char p_before[] = "MCA_LOG_FULL_EVENT\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=1";
    const char p_kv[] = "POWER_SUPPLY_ONLINE=1\0EVENT=MCA_LOG_FULL_EVENT";
    const char p_devfreq[] = "change@/devices/devfreq\0SUBSYSTEM=devfreq";
    const char p_bl[] = "change@/devices/bl\0SUBSYSTEM=backlight";
    const char p_fake[] = "change@/devices/fake\0SUBSYSTEM=power_supply_fake";

    Check(send_pkt(p_bare, sizeof(p_bare)), "t7 send bare MCA_LOG_FULL_EVENT");
    Check(send_pkt(p_after, sizeof(p_after)), "t7 send power_supply + MCA_LOG_FULL_EVENT");
    Check(send_pkt(p_before, sizeof(p_before)), "t7 send MCA_LOG_FULL_EVENT + power_supply");
    Check(send_pkt(p_kv, sizeof(p_kv)), "t7 send POWER_SUPPLY + EVENT=MCA_LOG_FULL_EVENT");
    Check(send_pkt(p_devfreq, sizeof(p_devfreq)), "t7 send devfreq");
    Check(send_pkt(p_bl, sizeof(p_bl)), "t7 send backlight");
    Check(send_pkt(p_fake, sizeof(p_fake)), "t7 send power_supply_fake");

    Check(WaitForUevDrained(batt, 7, 1000), "t7 drained 7 filtered uevents");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    UevStats us = GetUevStats(batt);
    CheckEq(static_cast<int64_t>(us.wakes), 0, "t7 zero wakes on MCA_LOG_FULL_EVENT & noise");
    CheckEq(static_cast<int64_t>(us.filtered), 7, "t7 all 7 packets filtered");
    CheckEq(GetCfgI64(batt, "__dijun_test_sample_count"), base_samples, "t7 zero extra samples on noise");

    /* Bounded drain burst (>256 packets): flood 300 MCA_LOG_FULL_EVENT packets */
    unsigned sent_flood = 0;
    for (unsigned i = 0; i < 300; ++i) {
        if (send_pkt(p_after, sizeof(p_after)))
            sent_flood++;
        else
            break;
    }
    Check(sent_flood >= 64, "t7 flood sent packets into dgram queue");
    Check(WaitForUevDrained(batt, 7 + sent_flood, 2000), "t7 bounded drain cleared full flood across batches");
    us = GetUevStats(batt);
    CheckEq(static_cast<int64_t>(us.wakes), 0, "t7 zero wakes across flood");
    CheckEq(static_cast<int64_t>(us.closed), 0, "t7 socket stays open across flood");

    /* Real power_supply uevent wakes MonitorLoop in <300ms (out of 60,000ms sleep!) & invalidates cache */
    WriteStr(root, "sys/class/power_supply/battery/capacity", "77\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "18\n", 0444);
    const size_t before_wake_cb = cb->Count();
    const char p_real[] = "change@/devices/psy\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=1";
    auto wt0 = std::chrono::steady_clock::now();
    Check(send_pkt(p_real, sizeof(p_real)), "t7 send real power_supply uevent");
    Check(cb->WaitCount(before_wake_cb + 1, 500), "t7 real uevent woke 60s standby monitor promptly");
    auto wdt = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - wt0).count();
    Check(wdt < 350, "t7 uevent wake latency < 350ms (vs 60000ms poll)");
    int32_t cap_now = -1;
    CheckEq(batt->GetCapacity(cap_now), HDF_SUCCESS, "t7 post-uevent GetCapacity");
    CheckEq(cap_now, 77, "t7 post-uevent capacity == 77");
    us = GetUevStats(batt);
    Check(us.wakes >= 1, "t7 uevent wake counter >= 1");

    close(sv[1]);
    sv[1] = -1;
    CheckEq(batt->UnRegister(), HDF_SUCCESS, "t7 unregister 1");

    /* POLLHUP / EOF test with SOCK_SEQPACKET socketpair (guaranteed POLLHUP on peer close) */
    int sp[2] = { -1, -1 };
    CheckEq(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp), 0, "t7 seqpacket pair");
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t7 reset stats 2");
    CheckEq(batt->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(sp[0])), HDF_SUCCESS, "t7 inject seqpacket");
    close(sp[0]);
    sp[0] = -1;
    sptr<TestCallback> cb_hup(new TestCallback());
    CheckEq(batt->Register(cb_hup), HDF_SUCCESS, "t7 register hup");
    Check(cb_hup->WaitCount(1, 1000), "t7 initial hup cb");
    const int64_t samples_pre_hup = GetCfgI64(batt, "__dijun_test_sample_count");
    close(sp[1]);
    sp[1] = -1;
    Check(WaitForUevClosed(batt, 1, 1000), "t7 POLLHUP/EOF closes uevent_fd cleanly");
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    CheckEq(GetCfgI64(batt, "__dijun_test_sample_count"), samples_pre_hup, "t7 zero busy-spin after POLLHUP");
    CheckEq(batt->UnRegister(), HDF_SUCCESS, "t7 unregister hup");

    /* Invalid fd rejection for __dijun_test_uevent_fd (regular file is not S_ISSOCK) */
    int rfd = open((root + "/data/vendor/dijun/perf_daemon.status").c_str(), O_RDONLY | O_CLOEXEC);
    Check(rfd >= 0, "t7 open reg file");
    CheckEq(batt->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(rfd)),
            HDF_ERR_INVALID_PARAM, "t7 reject non-socket fd");
    close(rfd);

    batt->SetBatteryConfig("__dijun_test_real_cadence", "0");
    batt->SetBatteryConfig("__dijun_test_sysroot", "/");
    RemoveTree(root);
}

#ifdef DIJUN_TEST_WRAP_RECV
/* ---------------- T8: Deterministic --wrap=recv ENOBUFS / EINTR / ECONNRESET ---------------- */
void TestT8RecvFaultInjection()
{
    std::string root = MakeTempRoot("r3n_t8");
    SeedBaseBattery(root, 55, 4000000, -180000, "Discharging");
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");

    int sv[2] = { -1, -1 };
    CheckEq(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv), 0, "t8 socketpair");

    sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
    sptr<TestCallback> cb(new TestCallback());
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t8 sysroot");
    CheckEq(batt->SetBatteryConfig("__dijun_test_real_cadence", "1"), HDF_SUCCESS, "t8 real cadence");
    CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t8 reset stats");
    CheckEq(batt->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(sv[0])), HDF_SUCCESS, "t8 inject fd");
    close(sv[0]);
    sv[0] = -1;

    g_wrap_eintr_left.store(0, std::memory_order_release);
    g_wrap_enobufs_left.store(0, std::memory_order_release);
    g_wrap_fatal_errno.store(0, std::memory_order_release);
    g_wrap_recv_calls.store(0, std::memory_order_release);
    g_wrap_target_fd.store(-2, std::memory_order_release);

    CheckEq(batt->Register(cb), HDF_SUCCESS, "t8 register");
    Check(cb->WaitCount(1, 1000), "t8 initial cb");

    /* 1) Transient EINTR + ENOBUFS -> socket MUST stay open, triggers coalesced wake */
    std::this_thread::sleep_for(std::chrono::milliseconds(170));
    g_wrap_eintr_left.store(2, std::memory_order_release);
    g_wrap_enobufs_left.store(1, std::memory_order_release);
    const char trig[] = "change@/devices/devfreq\0SUBSYSTEM=devfreq";
    Check(send(sv[1], trig, sizeof(trig), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t8 send trig 1");
    Check(WaitForSampleCount(batt, 2, 1000), "t8 ENOBUFS triggered coalesced resample");
    UevStats us = GetUevStats(batt);
    Check(us.enobufs >= 1, "t8 recorded ENOBUFS");
    CheckEq(static_cast<int64_t>(us.closed), 0, "t8 transient ENOBUFS kept socket OPEN");
    Check(us.wakes >= 1, "t8 ENOBUFS incremented wakes");

    /* 2) Continuous ENOBUFS storm (20) -> bounded per drain call (<=8), socket stays open */
    std::this_thread::sleep_for(std::chrono::milliseconds(170));
    g_wrap_enobufs_left.store(20, std::memory_order_release);
    g_wrap_recv_calls.store(0, std::memory_order_release);
    Check(send(sv[1], trig, sizeof(trig), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t8 send trig 2");
    Check(WaitForSampleCount(batt, 3, 1000), "t8 ENOBUFS storm bounded & resampled");
    us = GetUevStats(batt);
    Check(us.enobufs >= 9, "t8 recorded bounded ENOBUFS batch (8+)");
    CheckEq(static_cast<int64_t>(us.closed), 0, "t8 ENOBUFS storm kept socket OPEN");
    g_wrap_enobufs_left.store(0, std::memory_order_release);

    /* Wait for debounce & pending trig datagram to finish draining, then inject fatal ECONNRESET */
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const int64_t pre_err_samples = GetCfgI64(batt, "__dijun_test_sample_count");
    g_wrap_fatal_errno.store(ECONNRESET, std::memory_order_release);
    Check(send(sv[1], trig, sizeof(trig), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t8 send trig 3");
    Check(WaitForUevClosed(batt, 1, 1000), "t8 ECONNRESET closed uevent_fd");
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    CheckEq(GetCfgI64(batt, "__dijun_test_sample_count"), pre_err_samples, "t8 zero spin after ECONNRESET");

    g_wrap_target_fd.store(-1, std::memory_order_release);
    close(sv[1]);
    CheckEq(batt->UnRegister(), HDF_SUCCESS, "t8 unregister");
    batt->SetBatteryConfig("__dijun_test_real_cadence", "0");
    batt->SetBatteryConfig("__dijun_test_sysroot", "/");
    RemoveTree(root);
}
#endif

/* ---------------- T9: Multi-threaded TSan concurrency stress ---------------- */
void TestT9ConcurrencyStress()
{
    std::string root = MakeTempRoot("r3n_t9");
    SeedBaseBattery(root, 85, 4280000, 300000, "Charging");
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=100\nadapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\nreal_type=PD\n");

    sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
    sptr<TestCallback> cb(new TestCallback());
    CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t9 sysroot");
    CheckEq(batt->Register(cb), HDF_SUCCESS, "t9 register");
    Check(cb->WaitCount(1, 1000), "t9 initial cb");

    std::atomic<bool> stop{false};
    std::atomic<int> errs{0};
    std::vector<std::thread> threads;

    /* 4 concurrent IPC reader threads */
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < 200; ++i) {
                int32_t c = -1;
                BatteryInfo bi{};
                BatteryPluggedType pt = PLUGGED_TYPE_NONE;
                BatteryChargeState cs = CHARGE_STATE_NONE;
                if (batt->GetCapacity(c) != HDF_SUCCESS || c < 0 || c > 100)
                    errs.fetch_add(1, std::memory_order_relaxed);
                if (batt->GetBatteryInfo(bi) != HDF_SUCCESS || !bi.uevent.empty())
                    errs.fetch_add(1, std::memory_order_relaxed);
                if (batt->GetPluggedType(pt) != HDF_SUCCESS)
                    errs.fetch_add(1, std::memory_order_relaxed);
                if (batt->GetChargeState(cs) != HDF_SUCCESS)
                    errs.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    /* 1 direct dijun_battery_ro_sample() concurrent reader thread */
    threads.emplace_back([&]() {
        for (int i = 0; i < 200; ++i) {
            DijunBatteryRoSnapshot s{};
            if (dijun_battery_ro_sample(&s) != 0 || s.capacity < 0 || s.capacity > 100)
                errs.fetch_add(1, std::memory_order_relaxed);
        }
    });

    /* 1 state-file atomic flipper + SetBatteryConfig thread */
    threads.emplace_back([&]() {
        for (int i = 0; i < 60 && !stop.load(std::memory_order_acquire); ++i) {
            WriteAtomic(root, "data/vendor/dijun/perf_daemon.status",
                        (i & 1) ? "state=STANDBY\nscreen_on=0\n" : "state=IDLE\nscreen_on=1\n", i);
            WriteAtomic(root, "data/vendor/dijun/charge_policy.state",
                        (i & 1)
                            ? "cap_pct=100\nadapter_max_w=90\nadapter_vmax_mv=20000\nadapter_imax_ma=4500\nreal_type=PD_PPS\n"
                            : "cap_pct=100\nadapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\nreal_type=PD\n",
                        i + 1000);
            if ((i % 10) == 0)
                (void)batt->SetBatteryConfig("stress_key", std::to_string(i));
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });

    for (auto& th : threads)
        th.join();
    stop.store(true, std::memory_order_release);

    CheckEq(errs.load(), 0, "t9 zero concurrent errors");
    CheckEq(batt->UnRegister(), HDF_SUCCESS, "t9 unregister");
    batt->SetBatteryConfig("__dijun_test_sysroot", "/");
    RemoveTree(root);
}

/* ---------------- T10: Independent R2 adversarial regression suite ---------------- */
struct PauseHookState {
    std::mutex mu;
    std::condition_variable cv;
    bool armed = false;
    bool hit = false;
    bool release = false;
    std::thread::id target_tid{};
    OpenTracker* forward = nullptr;

    static void Hook(const char* path, void* user)
    {
        auto* st = static_cast<PauseHookState*>(user);
        if (!st || !path)
            return;
        if (st->forward)
            OpenTracker::Hook(path, st->forward);
        if (strcmp(path, "class/xm_power/typec/apdo_max") == 0) {
            std::unique_lock<std::mutex> lk(st->mu);
            if (st->armed && !st->hit && std::this_thread::get_id() == st->target_tid) {
                st->hit = true;
                st->cv.notify_all();
                st->cv.wait_for(lk, std::chrono::seconds(2), [&]() { return st->release; });
            }
        }
    }
};

void TestT10AdversarialR2(OpenTracker& tr)
{
    /* R2-1: BatteryInterfaceImpl::GetCachedSnapshot & MonitorLoop clock rewind + INT64 wide span */
    {
        std::string root = MakeTempRoot("r3n_t10_clk");
        SeedBaseBattery(root, 80, 4150000, -150000, "Discharging");
        WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");

        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        sptr<TestCallback> cb(new TestCallback());
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "500000"), HDF_SUCCESS, "t10 r2-1 fake 500s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t10 r2-1 sysroot");
        CheckEq(batt->Register(cb), HDF_SUCCESS, "t10 r2-1 register");
        Check(cb->WaitCount(1, 1000), "t10 r2-1 initial cb");
        CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 60000, "t10 r2-1 standby 60s");

        /* Update disk to 42 and rewind fake monotonic clock 500000 -> 1000 */
        WriteStr(root, "sys/class/power_supply/battery/capacity", "42\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "1000"), HDF_SUCCESS, "t10 r2-1 rewind 1s");
        int32_t cap = -1;
        CheckEq(batt->GetCapacity(cap), HDF_SUCCESS, "t10 r2-1 GetCapacity after rewind");
        CheckEq(cap, 42, "t10 r2-1 rewind MUST NOT freeze stale cached_snap (80 -> 42)");
        Check(cb->WaitCount(2, 1000), "t10 r2-1 MonitorLoop wakes on fake clock rewind");

        /* Extreme negative -> INT64_MAX clock span must not trigger signed overflow UB */
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "65\n", 0444);
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t10 r2-1 unreg");
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "-100"), HDF_SUCCESS, "t10 r2-1 fake -100");
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t10 r2-1 reset -100");
        DijunBatteryRoSnapshot rs{};
        CheckEq(dijun_battery_ro_sample(&rs), 0, "t10 r2-1 sample at -100");
        CheckEq(rs.display_power_mw, 65000, "t10 r2-1 65W at -100");
        CheckEq(batt->GetCapacity(cap), HDF_SUCCESS, "t10 r2-1 GetCapacity at -100");

        WriteStr(root, "sys/class/power_supply/battery/capacity", "77\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "9223372036854775807"),
                HDF_SUCCESS, "t10 r2-1 fake INT64_MAX");
        CheckEq(dijun_battery_ro_sample(&rs), 0, "t10 r2-1 sample at INT64_MAX no UB");
        CheckEq(rs.display_power_mw, 90000, "t10 r2-1 90W refreshed across INT64 span");
        CheckEq(batt->GetCapacity(cap), HDF_SUCCESS, "t10 r2-1 GetCapacity at INT64_MAX no UB");
        CheckEq(cap, 77, "t10 r2-1 capacity 77 refreshed across INT64 span");

        batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "off");
        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R2-2, R2-3, R2-4: ReadScreenStateRo 4096..8192 truncation, negative mtime, malformed parsers */
    {
        std::string root = MakeTempRoot("r3n_t10_scr");
        SeedBaseBattery(root, 50, 3950000, -150000, "Discharging");
        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t10 scr sysroot");
        auto get_scr = [&]() -> int64_t {
            return GetCfgI64(batt, "__dijun_test_screen_on");
        };

        /* R2-2a: "screen_on=01\n" straddling byte 4095 (would truncate to "screen_on=0" with buf[4096]!) */
        std::string pad_line = "#" + std::string(98, 'p') + "\n"; /* 100 bytes */
        std::string body_a;
        while (body_a.size() < 4000)
            body_a += pad_line;
        body_a += "#" + std::string(4084 - body_a.size() - 2, 'q') + "\n"; /* exact 4084 bytes */
        body_a += "screen_on=01\n"; /* byte 4094='0', byte 4095='1' */
        CheckEq(static_cast<int64_t>(body_a.size()), 4097, "t10 r2-2a exact 4097 B size");
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", body_a);
        CheckEq(get_scr(), 1, "t10 r2-2a 4097B straddling screen_on=01 MUST fail-safe 1");

        /* R2-2b: screen_on=0 early + contradictory screen_on=1 past byte 4095 */
        std::string body_b = "screen_on=0\n";
        while (body_b.size() < 4200)
            body_b += pad_line;
        body_b += "screen_on=1\n";
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", body_b);
        CheckEq(get_scr(), 1, "t10 r2-2b contradictory screen_on=1 past 4095B MUST fail-safe 1");

        /* R2-2c: Valid 6000B perf_daemon.status with STANDBY/screen_on=0 at tail */
        std::string body_c;
        while (body_c.size() < 5900)
            body_c += pad_line;
        body_c += "state=STANDBY\nscreen_on=0\n";
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", body_c);
        CheckEq(get_scr(), 0, "t10 r2-2c valid 5926B perf_daemon.status -> 0");

        /* R2-2d: Exact 8192B valid -> 0, 8193B -> Fail-Safe 1 */
        const std::string tail_off = "state=STANDBY\nscreen_on=0\n";
        std::string body_8192 = "#" + std::string(8192 - tail_off.size() - 2, 'z') + "\n" + tail_off;
        CheckEq(static_cast<int64_t>(body_8192.size()), 8192, "t10 r2-2d exact 8192B");
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", body_8192);
        CheckEq(get_scr(), 0, "t10 r2-2d exact 8192B valid -> 0");
        std::string body_8193 = "#" + std::string(8193 - tail_off.size() - 2, 'z') + "\n" + tail_off;
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", body_8193);
        CheckEq(get_scr(), 1, "t10 r2-2d 8193B oversize -> fail-safe 1");

        /* R2-2e: Exact 4096B pd_jeita_guard.status conflicting duplicate key at tail */
        RmNode(root, "data/vendor/dijun/perf_daemon.status");
        const std::string jhead = "{\"screen_on\":0,\"pad\":\"";
        const std::string jtail = "\",\"screen_on\":1}";
        std::string j4096 = jhead + std::string(4096 - jhead.size() - jtail.size(), 'a') + jtail;
        CheckEq(static_cast<int64_t>(j4096.size()), 4096, "t10 r2-2e exact 4096B json");
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", j4096);
        CheckEq(get_scr(), 1, "t10 r2-2e 4096B json duplicate conflict at tail -> fail-safe 1");

        const std::string jtail_ok = "\"}";
        std::string j4096_ok = jhead + std::string(4096 - jhead.size() - jtail_ok.size(), 'a') + jtail_ok;
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", j4096_ok);
        CheckEq(get_scr(), 0, "t10 r2-2e exact 4096B valid json -> 0");
        std::string j4097 = jhead + std::string(4097 - jhead.size() - jtail_ok.size(), 'a') + jtail_ok;
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", j4097);
        CheckEq(get_scr(), 1, "t10 r2-2e 4097B oversize json -> fail-safe 1");

        /* R2-3: Pre-1970 negative mtime rejected without signed overflow */
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");
        RmNode(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status");
        struct timespec neg_ts[2]{};
        neg_ts[0].tv_sec = -100;
        neg_ts[0].tv_nsec = 0;
        neg_ts[1] = neg_ts[0];
        if (utimensat(AT_FDCWD, (root + "/data/vendor/dijun/perf_daemon.status").c_str(),
                      neg_ts, AT_SYMLINK_NOFOLLOW) == 0) {
            CheckEq(get_scr(), 1, "t10 r2-3 negative pre-1970 mtime fail-safe 1");
        }

        /* R2-4a: Contradictory aod_doze_active=0 + aod_doze_active=1 with screen_on=1 -> fail-safe 1 */
        WriteStr(root, "data/vendor/dijun/perf_daemon.status",
                 "screen_on=1\naod_doze_active=0\naod_doze_active=1\n");
        CheckEq(get_scr(), 1, "t10 r2-4a contradictory aod_doze_active=0/1 fail-safe 1");

        /* R2-4b: Malformed / truncated / concatenated / array-spoofed / duplicate-bad JSON */
        RmNode(root, "data/vendor/dijun/perf_daemon.status");
        const char* bad_jsons[] = {
            "{\"ok\":true,\"screen_on\":0, \"trunc",
            "{\"ok\":true}{\"screen_on\":0}",
            "{\"screen_on\":0}trailing",
            "{\"screen_on\":0,\"screen_on\":2}",
            "{\"screen_on\":0,\"screen_on\":true}",
            "{\"arr\":[\"a\",\"screen_on\":0]}",
            "{\"arr\":[1,2]],\"screen_on\":0}",
        };
        for (const char* bj : bad_jsons) {
            WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", bj);
            CheckEq(get_scr(), 1, "t10 r2-4b malformed guard json fail-safe 1");
        }
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
                 "{\"arr\":[1,2,{\"screen_on\":1}],\"screen_on\":0}\n");
        CheckEq(get_scr(), 0, "t10 r2-4b valid json with array before top-level screen_on=0 -> 0");

        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R2-5a: Concurrent unplug vs slow sample MUST NOT resurrect stale g_telem_cache */
    {
        std::string root = MakeTempRoot("r3n_t10_aba");
        SeedBaseBattery(root, 65, 4100000, 1500000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 200000);
        dijun_battery_ro_set_sysroot(root.c_str());

        PauseHookState ph{};
        ph.forward = &tr;
        dijun_battery_ro_test_set_open_hook(&PauseHookState::Hook, &ph);

        DijunBatteryRoSnapshot snap_a{};
        std::atomic<bool> ready_go{false};
        std::thread th_a([&]() {
            while (!ready_go.load(std::memory_order_acquire))
                std::this_thread::yield();
            (void)dijun_battery_ro_sample(&snap_a);
        });
        {
            std::lock_guard<std::mutex> lk(ph.mu);
            ph.target_tid = th_a.get_id();
            ph.armed = true;
        }
        ready_go.store(true, std::memory_order_release);

        {
            std::unique_lock<std::mutex> lk(ph.mu);
            Check(ph.cv.wait_for(lk, std::chrono::seconds(2), [&]() { return ph.hit; }),
                  "t10 r2-5a thread A paused mid-sample");
        }

        /* Unplug happens on main thread while thread A is blocked in sysfs I/O */
        WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 200100);
        DijunBatteryRoSnapshot snap_unplug{};
        CheckEq(dijun_battery_ro_sample(&snap_unplug), 0, "t10 r2-5a unplug sample");
        CheckEq(snap_unplug.plugged_type, 0, "t10 r2-5a unplugged");

        /* Release thread A (finishes with stale 90W) */
        {
            std::lock_guard<std::mutex> lk(ph.mu);
            ph.release = true;
            ph.cv.notify_all();
        }
        th_a.join();
        dijun_battery_ro_test_set_open_hook(&OpenTracker::Hook, &tr);

        /* Replug DIFFERENT 18W PD_PPS adapter (same real_type!) 100ms later (inside 5s settle step!) */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "18\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 200200);
        DijunBatteryRoSnapshot snap_new{};
        CheckEq(dijun_battery_ro_sample(&snap_new), 0, "t10 r2-5a replug sample");
        CheckEq(snap_new.display_power_mw, 18000,
                "t10 r2-5a new 18W adapter MUST NOT see resurrected stale 90W cache");

        dijun_battery_ro_test_set_mono_ms(0, 0);
        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R2-5b & R2-6: Direct wired->wireless->SDP leak, 30000mV/20000mA boundary, Site B ADC dedup,
     * high-current bypass status skip, equal-wattage sysfs_pd_verified preservation, oversize policy/bool */
    {
        std::string root = MakeTempRoot("r3n_t10_ro");
        SeedBaseBattery(root, 70, 4150000, 1200000, "Charging");
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());

        /* R2-5b: wired 90W -> direct wireless 50W -> direct wired 5V/500mA SDP (sub_power_w=0) */
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-5b wired 90W");
        CheckEq(s.display_power_mw, 90000, "t10 r2-5b 90W");

        WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "20000\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/current_max", "2500\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 11000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-5b wireless 50W");
        CheckEq(s.plugged_type, 3, "t10 r2-5b wireless type");

        WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "5000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "500\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 12000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-5b direct wired SDP");
        CheckEq(s.plugged_type, 2, "t10 r2-5b SDP plugged_type=USB");
        CheckEq(s.display_power_mw, 2500, "t10 r2-5b SDP MUST NOT inherit stale 90W from pre-wireless session");

        /* R2-6a: Exact boundary adapter_vmax_mv=30000 & adapter_imax_ma=20000 in charge_policy.state */
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=100\nadapter_max_w=240\nadapter_vmax_mv=30000\nadapter_imax_ma=8000\nreal_type=PD_PPS\n");
        dijun_battery_ro_test_set_mono_ms(1, 13000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6a 30000mV policy");
        CheckEq(s.plugged_max_volt_uv, 30000000, "t10 r2-6a 30000mV -> 30000000uV (not 30000uV)");
        CheckEq(s.plugged_max_curr_ua, 8000000, "t10 r2-6a 8000mA -> 8000000uA");

        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=100\nadapter_max_w=100\nadapter_vmax_mv=5000\nadapter_imax_ma=20000\nreal_type=PD_PPS\n");
        dijun_battery_ro_test_set_mono_ms(1, 14000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6a 20000mA policy");
        CheckEq(s.plugged_max_volt_uv, 5000000, "t10 r2-6a 5000mV -> 5000000uV");
        CheckEq(s.plugged_max_curr_ua, 20000000, "t10 r2-6a 20000mA -> 20000000uA (not 20000uA)");

        /* R2-6b: Site B must NOT re-open usb/voltage_max & usb/voltage_now when Site A saw 0 */
        RmNode(root, "data/vendor/dijun/charge_policy.state");
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_now", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/battery/voltage_max_design", "4450000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_now", "450\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        tr.Reset();
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6b site B zero-volt fallback");
        CheckEq(s.plugged_max_volt_uv, 4450000, "t10 r2-6b fell back to voltage_max_design");
        CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax)), 1, "t10 r2-6b usb/voltage_max opened ONCE (not 2x)");
        CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVnow)), 1, "t10 r2-6b usb/voltage_now opened ONCE (not 2x)");

        /* R2-6c: High-current bypass at cap_pct skips dead battery/status read */
        WriteStr(root, "sys/class/power_supply/battery/capacity", "80\n", 0444);
        WriteStr(root, "sys/class/power_supply/battery/current_now", "-1200000\n", 0444);
        WriteStr(root, "sys/class/power_supply/battery/status", "Charging\n", 0444);
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=80\nui_normalize=0\nbypass_active=1\nadapter_max_w=18\nadapter_vmax_mv=9000\nreal_type=PD\n");
        tr.Reset();
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6c high-curr bypass");
        CheckEq(s.charge_state, 3, "t10 r2-6c high-curr bypass == FULL");
        CheckEq(static_cast<int64_t>(tr.Get(kRelBattStat) + tr.Get(kRelBmsStat)), 0,
                "t10 r2-6c high-curr bypass skips dead battery/status read");

        /* R2-6d: Equal-wattage (25W == 25W) sysfs_pd_verified preserved on 60s steady TTL refresh */
        WriteStr(root, "sys/class/power_supply/battery/capacity", "60\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "25\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/quick_charge_type", "3\n", 0444);
        WriteStr(root, "sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=100\nui_normalize=0\nbypass_active=0\n"
                 "adapter_max_w=25\nadapter_vmax_mv=9000\nadapter_imax_ma=2770\n"
                 "quick_charge_type=1\npd_verified=0\nfg_authentic=1\nreal_type=PD\n");
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6d initial 25W verified");
        CheckEq(s.charge_type, 3, "t10 r2-6d initial SUPER_QUICK");
        CheckEq(s.is_turbo, 1, "t10 r2-6d initial turbo=1");
        dijun_battery_ro_test_set_mono_ms(1, 110000); /* past 30s settle + 60s TTL */
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6d steady TTL 25W");
        CheckEq(s.charge_type, 3, "t10 r2-6d preserves SUPER_QUICK on equal-W unchanged policy");
        CheckEq(s.is_turbo, 1, "t10 r2-6d preserves turbo=1 on equal-W unchanged policy");

        /* R2-6e: Oversize charge_policy.state (>=2048B) rejected Fail-Safe + oversize is_pd_adapter rejected */
        std::string huge_pol = "cap_pct=60\nbypass_active=1\n" + std::string(2100, 'x') + "\n";
        WriteStr(root, "data/vendor/dijun/charge_policy.state", huge_pol);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6e oversize policy returns 0");
        CheckEq(s.charge_limit_pct, 100, "t10 r2-6e oversize policy defaults cap_pct=100");
        CheckEq(s.bypass_active, 0, "t10 r2-6e oversize policy defaults bypass=0");

        RmNode(root, "data/vendor/dijun/charge_policy.state");
        RmNode(root, "sys/class/xm_power/charger/charger_common/real_type");
        RmNode(root, "sys/class/xm_power/typec/apdo_max");
        RmNode(root, "sys/class/xm_power/charger/charger_common/quick_charge_type");
        RmNode(root, "sys/class/xm_power/typec/strategy_pd_auth/verified");
        WriteStr(root, "sys/class/power_supply/usb/type", "Unknown\n", 0444);
        std::string padded_pd = std::string("true") + std::string(70, ' ') + "evil\n";
        WriteStr(root, "sys/" + kRelIsPd, padded_pd, 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t10 r2-6e padded oversize is_pd_adapter");
        CheckEq(s.plugged_type, 2, "t10 r2-6e padded oversize is_pd_adapter rejected -> USB");
        int bv = 99;
        for (const char* yn : { "YES", "Yes\r\n", "NO\n", "y", "n", "ON", "OFF" }) {
            CheckEq(dijun_battery_ro_test_parse_bool_str(yn, &bv), -EINVAL, "t10 strict reject YES/NO/ON/OFF");
        }

        dijun_battery_ro_test_set_mono_ms(0, 0);
        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R2-7: Fast unplug+replug uevent (ONLINE=0 then ONLINE=1) & SUBSYSTEM=typec & MSG_TRUNC >4095B */
    {
        std::string root = MakeTempRoot("r3n_t10_uev");
        SeedBaseBattery(root, 70, 4150000, 1500000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");

        int sv[2] = { -1, -1 };
        CheckEq(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv), 0, "t10 uev pair");
        int bigbuf = 256 * 1024;
        (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bigbuf, sizeof(bigbuf));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bigbuf, sizeof(bigbuf));

        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        sptr<TestCallback> cb(new TestCallback());
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "100000"), HDF_SUCCESS, "t10 uev t=100s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t10 uev sysroot");
        CheckEq(batt->SetBatteryConfig("__dijun_test_real_cadence", "1"), HDF_SUCCESS, "t10 uev real_cadence");
        CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t10 uev reset");
        CheckEq(batt->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(sv[0])), HDF_SUCCESS, "t10 uev fd");
        close(sv[0]);

        CheckEq(batt->Register(cb), HDF_SUCCESS, "t10 uev reg");
        Check(WaitForSampleCount(batt, 1, 1000), "t10 uev initial sample");
        CheckEq(GetCfgI64(batt, "display_max_power"), 90000, "t10 uev initial 90W");

        /* Advance past 30s settle (t=135s) and trigger one refresh so we enter 60s steady cache */
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "135000"), HDF_SUCCESS, "t10 uev t=135s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_wake", "1"), HDF_SUCCESS, "t10 uev wake settle end");
        Check(WaitForSampleCount(batt, 2, 1000), "t10 uev settle sample");

        /* Normal battery capacity uevent inside 60s steady cache MUST NOT bust 60s adapter TTL */
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        WriteStr(root, "sys/class/power_supply/battery/capacity", "71\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "33\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "140000"), HDF_SUCCESS, "t10 uev t=140s");
        const char p_cap[] = "change@/devices/psy\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_CAPACITY=71";
        Check(send(sv[1], p_cap, sizeof(p_cap), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t10 send cap uevent");
        Check(WaitForSampleCount(batt, 3, 1000), "t10 cap uevent resampled");
        CheckEq(GetCfgI64(batt, "display_max_power"), 90000, "t10 cap uevent keeps 60s cached 90W");

        /* Fast unplug+replug back-to-back (ONLINE=0 then ONLINE=1) while usb/online stays 1 -> busts cache! */
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        const char p_off[] = "change@/devices/usb\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=0";
        const char p_on[]  = "change@/devices/usb\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=1";
        Check(send(sv[1], p_off, sizeof(p_off), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t10 send online=0");
        Check(send(sv[1], p_on, sizeof(p_on), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t10 send online=1");
        Check(WaitForSampleCount(batt, 4, 1000), "t10 online=0+1 resampled");
        CheckEq(GetCfgI64(batt, "display_max_power"), 33000,
                "t10 r2-7 fast unplug+replug uevent refreshes 90W -> 33W immediately");

        /* Advance back past 30s settle (t=180s), then send SUBSYSTEM=typec -> busts cache to 65W */
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "180000"), HDF_SUCCESS, "t10 uev t=180s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_wake", "1"), HDF_SUCCESS, "t10 uev wake 180s");
        Check(WaitForSampleCount(batt, 5, 1000), "t10 typec pre-sample");
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "65\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "185000"), HDF_SUCCESS, "t10 uev t=185s");
        const char p_tc[] = "change@/devices/typec\0ACTION=change\0SUBSYSTEM=typec";
        Check(send(sv[1], p_tc, sizeof(p_tc), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t10 send typec");
        Check(WaitForSampleCount(batt, 6, 1000), "t10 typec resampled");
        CheckEq(GetCfgI64(batt, "display_max_power"), 65000,
                "t10 r2-7 SUBSYSTEM=typec refreshes 33W -> 65W immediately");

        /* Oversized >4095B uevents (MSG_TRUNC) */
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        UevStats u_pre = GetUevStats(batt);
        const int64_t s_pre = GetCfgI64(batt, "__dijun_test_sample_count");
        std::string big_devfreq("change@/devices/df\0SUBSYSTEM=devfreq\0PAD=", 41);
        big_devfreq.append(4950, 'x');
        std::string big_mca("change@/devices/psy\0MCA_LOG_FULL_EVENT\0PAD=", 43);
        big_mca.append(4950, 'y');
        Check(send(sv[1], big_devfreq.data(), big_devfreq.size(), MSG_DONTWAIT | MSG_NOSIGNAL) ==
                  static_cast<ssize_t>(big_devfreq.size()), "t10 send 5KB devfreq");
        Check(send(sv[1], big_mca.data(), big_mca.size(), MSG_DONTWAIT | MSG_NOSIGNAL) ==
                  static_cast<ssize_t>(big_mca.size()), "t10 send 5KB mca");
        Check(WaitForUevDrained(batt, u_pre.drained + 2, 1000), "t10 drained 2 oversized noise pkts");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        CheckEq(GetCfgI64(batt, "__dijun_test_sample_count"), s_pre, "t10 oversized noise did not wake");

        /* Oversized >4095B packet where SUBSYSTEM=power_supply sits past byte 4095 (truncated!) */
        std::string big_unk("change@/devices/psy\0PAD=", 24);
        big_unk.append(4500, 'z');
        big_unk.append("\0SUBSYSTEM=power_supply", 23);
        Check(send(sv[1], big_unk.data(), big_unk.size(), MSG_DONTWAIT | MSG_NOSIGNAL) ==
                  static_cast<ssize_t>(big_unk.size()), "t10 send 4.5KB truncated power uevent");
        Check(WaitForSampleCount(batt, s_pre + 1, 1000),
              "t10 r2-7 MSG_TRUNC truncated uevent without non-power SUBSYSTEM fails safe to wake");

        close(sv[1]);
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t10 uev unreg");
        batt->SetBatteryConfig("__dijun_test_real_cadence", "0");
        batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "off");
        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R2-8: AbsDiffI32 INT32_MIN overflow must NOT hide SnapshotChanged temperature jump */
    {
        std::string root = MakeTempRoot("r3n_t10_abs");
        SeedBaseBattery(root, 60, 4050000, -150000, "Discharging");
        WriteStr(root, "sys/class/power_supply/battery/temp", "-2147483648\n", 0444);
        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        sptr<TestCallback> cb(new TestCallback());
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t10 abs sysroot");
        CheckEq(batt->Register(cb), HDF_SUCCESS, "t10 abs reg");
        Check(cb->WaitCount(1, 1000), "t10 abs initial cb");
        WriteStr(root, "sys/class/power_supply/battery/temp", "250\n", 0444);
        Check(cb->WaitCount(2, 1000), "t10 r2-8 INT32_MIN -> 250 temp jump triggers SnapshotChanged");
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t10 abs unreg");
        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R2-9: Concurrent Register / UnRegister serialization (no double pthread_join, no stranded cb) */
    {
        std::string root = MakeTempRoot("r3n_t10_reg");
        SeedBaseBattery(root, 55, 4000000, -100000, "Discharging");
        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t10 reg sysroot");
        std::atomic<int> errs{0};
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&]() {
                sptr<TestCallback> local_cb(new TestCallback());
                for (int i = 0; i < 15; ++i) {
                    if (batt->Register(local_cb) != HDF_SUCCESS)
                        errs.fetch_add(1, std::memory_order_relaxed);
                    int32_t c = -1;
                    if (batt->GetCapacity(c) != HDF_SUCCESS)
                        errs.fetch_add(1, std::memory_order_relaxed);
                    if (batt->UnRegister() != HDF_SUCCESS)
                        errs.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto& th : threads)
            th.join();
        CheckEq(errs.load(), 0, "t10 r2-9 zero concurrent Register/UnRegister errors");
        sptr<TestCallback> final_cb(new TestCallback());
        CheckEq(batt->Register(final_cb), HDF_SUCCESS, "t10 r2-9 final register");
        Check(final_cb->WaitCount(1, 1000), "t10 r2-9 final callback not stranded");
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t10 r2-9 final unregister");
        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }
}

class ReentryUnregCallback : public IBatteryCallback {
public:
    ReentryUnregCallback(IBatteryInterface* target, bool reregister_self, const sptr<IBatteryCallback>& next_cb)
        : target_(target), reregister_self_(reregister_self), next_cb_(next_cb) {}

    int32_t Update(const BatteryInfo&) override
    {
        int prev = calls_.fetch_add(1, std::memory_order_acq_rel);
        if (prev == 0 && target_ != nullptr) {
            unreg_rc_.store(target_->UnRegister(), std::memory_order_release);
            if (reregister_self_ && next_cb_ != nullptr) {
                rereg_rc_.store(target_->Register(next_cb_), std::memory_order_release);
            }
            done_.store(true, std::memory_order_release);
        }
        return HDF_SUCCESS;
    }

    bool WaitDone(int timeout_ms) const
    {
        auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < dl) {
            if (done_.load(std::memory_order_acquire))
                return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return done_.load(std::memory_order_acquire);
    }

    int32_t UnregRc() const { return unreg_rc_.load(std::memory_order_acquire); }
    int32_t ReregRc() const { return rereg_rc_.load(std::memory_order_acquire); }

private:
    IBatteryInterface* target_;
    bool reregister_self_;
    sptr<IBatteryCallback> next_cb_;
    std::atomic<int> calls_{0};
    std::atomic<bool> done_{false};
    std::atomic<int32_t> unreg_rc_{-999};
    std::atomic<int32_t> rereg_rc_{-999};
};

void TestT11AdversarialR3(OpenTracker& tr)
{
    /* R3-1: bus_w unit fix (uV * uA / 1e12 = W, not / 1e9 = mW dead branch) */
    {
        std::string root = MakeTempRoot("r3n_t11_busw");
        SeedBaseBattery(root, 60, 4050000, 1200000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB_DCP\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "9000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "2000\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());

        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-1 9V/2A DCP sample");
        CheckEq(s.display_power_mw, 18000, "t11 r3-1 9V/2A DCP derives 18W (not dead /1e9 -> 10W)");
        CheckEq(s.charge_type, 2, "t11 r3-1 9V/2A DCP promoted to WIRED_QUICK");

        /* 5V / 1.5A USB_CDP (7.5W -> rounded 8W) */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB_CDP\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "5000000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "1500000\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-1 5V/1.5A USB_CDP sample");
        CheckEq(s.display_power_mw, 8000, "t11 r3-1 5V/1.5A USB_CDP derives 8W (not 2.5W)");

        /* Plain USB SDP must NOT promote stale 9V/3A (27W) bus V/I into SUPER_QUICK turbo */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "9000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "3000\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-1 plain USB SDP sample");
        CheckEq(s.display_power_mw, 2500, "t11 r3-1 plain USB SDP ignores stale 9V/3A -> 2.5W");
        CheckEq(s.is_turbo, 0, "t11 r3-1 plain USB SDP turbo=0");

        /* Site A zero-volt dedup also verified for non-SDP (USB_DCP) */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB_DCP\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_now", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/battery/voltage_max_design", "4450000\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        tr.Reset();
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-1 DCP zero-volt dedup");
        CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVmax)), 1, "t11 r3-1 DCP voltage_max opened ONCE");
        CheckEq(static_cast<int64_t>(tr.Get(kRelUsbVnow)), 1, "t11 r3-1 DCP voltage_now opened ONCE");

        /* 20V / 3.25A PD_PPS without power_max/apdo_max -> 65W SUPER_QUICK turbo=1 */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "20000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "3250\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-1 20V/3.25A PPS sample");
        CheckEq(s.display_power_mw, 65000, "t11 r3-1 20V/3.25A PPS derives 65W");
        CheckEq(s.charge_type, 3, "t11 r3-1 65W PPS SUPER_QUICK");
        CheckEq(s.is_turbo, 1, "t11 r3-1 65W PPS turbo=1");

        /* Extreme INT32_MAX uV * INT32_MAX uA -> no UBSan overflow, rejected >240W */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB_CDP\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "2147483647\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "2147483647\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-1 huge bus V/I no UB");
        CheckEq(s.display_power_mw, 2500, "t11 r3-1 huge bus V/I >240W falls back to 2500mW");

        dijun_battery_ro_test_set_mono_ms(0, 0);
        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R3-2: refresh_mode==1 with unchanged policy spec preserves sysfs authentic/quick_type/verified/type */
    {
        std::string root = MakeTempRoot("r3n_t11_ref1");
        SeedBaseBattery(root, 60, 4050000, 1200000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);

        /* 2A: fg_authentic=0 in policy, authentic=1 in sysfs, equal 25W & equal pd_verified=1 */
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "25\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/quick_charge_type", "3\n", 0444);
        WriteStr(root, "sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=100\nadapter_max_w=25\nadapter_vmax_mv=9000\nadapter_imax_ma=2770\n"
                 "quick_charge_type=1\npd_verified=1\nfg_authentic=0\nreal_type=PD_PPS\n");
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-2a init");
        CheckEq(s.charge_type, 3, "t11 r3-2a init SUPER_QUICK");
        CheckEq(s.is_turbo, 1, "t11 r3-2a init turbo=1");
        tr.Reset();
        dijun_battery_ro_test_set_mono_ms(1, 110000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-2a 60s TTL");
        CheckEq(s.charge_type, 3, "t11 r3-2a preserves SUPER_QUICK (authentic=1) after 60s TTL");
        CheckEq(s.is_turbo, 1, "t11 r3-2a preserves turbo=1 (authentic=1) after 60s TTL");
        CheckEq(static_cast<int64_t>(tr.Get(kRelApdo) + tr.Get(kRelVerified)), 0, "t11 r3-2a 0 sysfs reads");

        /* 2B: sysfs_power_w (0) < pol.adapter_max_w (33), but sysfs verified=1 & authentic=1 */
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=100\nadapter_max_w=33\nadapter_vmax_mv=11000\nadapter_imax_ma=3000\n"
                 "quick_charge_type=3\npd_verified=0\nfg_authentic=1\nreal_type=PD_PPS\n");
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-2b init");
        CheckEq(s.is_turbo, 1, "t11 r3-2b init turbo=1");
        dijun_battery_ro_test_set_mono_ms(1, 110000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-2b 60s TTL");
        CheckEq(s.is_turbo, 1, "t11 r3-2b preserves turbo=1 when sysfs_power_w < pol.adapter_max_w");

        /* 2C: pol real_type=USB_DCP quick=1, sysfs real_type=PD_PPS apdo=27 quick=3 -> stay SUPER_QUICK */
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "27\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n", 0444);
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=100\nadapter_max_w=27\nadapter_vmax_mv=9000\nadapter_imax_ma=3000\n"
                 "quick_charge_type=1\npd_verified=0\nfg_authentic=0\nreal_type=USB_DCP\n");
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-2c init");
        CheckEq(s.charge_type, 3, "t11 r3-2c init SUPER_QUICK");
        dijun_battery_ro_test_set_mono_ms(1, 110000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-2c 60s TTL");
        CheckEq(s.charge_type, 3, "t11 r3-2c preserves PD_PPS SUPER_QUICK after 60s TTL");
        CheckEq(s.icon_type, 3, "t11 r3-2c preserves icon_type=3 after 60s TTL");

        dijun_battery_ro_test_set_mono_ms(0, 0);
        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R3-3: Pure wireless (!wired_online) skips USB/PD sysfs & ignores stale typec/apdo_max */
    {
        std::string root = MakeTempRoot("r3n_t11_wls");
        SeedBaseBattery(root, 65, 4100000, 800000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "5000\n", 0444);
        WriteStr(root, "sys/class/power_supply/wireless/current_max", "1000\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());
        tr.Reset();
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-3 wls plug edge");
        CheckEq(s.plugged_type, 3, "t11 r3-3 plugged wireless");
        CheckEq(s.display_power_mw, 5000, "t11 r3-3 stale typec/apdo_max=90 must NOT pollute 5W wireless");
        CheckEq(s.charge_type, 4, "t11 r3-3 wireless normal (not SUPER_QUICK)");
        CheckEq(s.is_turbo, 0, "t11 r3-3 wireless 5W turbo=0");
        /* Repeat inside 30s settle window without policy real_type */
        dijun_battery_ro_test_set_mono_ms(1, 11000);
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-3 wls settle sample");
        const uint64_t usb_pd_opens =
            tr.Get("class/xm_power/charger/charger_common/real_type") +
            tr.Get("class/subpmic-battery/real_type") +
            tr.Get("class/power_supply/usb/real_type") +
            tr.Get("class/power_supply/usb/type") +
            tr.Get(kRelApdo) +
            tr.Get(kRelVerified) +
            tr.Get(kRelIsPd);
        CheckEq(static_cast<int64_t>(usb_pd_opens), 0, "t11 r3-3 pure wireless makes 0 USB/PD sysfs opens");

        dijun_battery_ro_test_set_mono_ms(0, 0);
        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R3-4: Exact sysfs 30000 mV and 20000 mA scaling boundaries (parity with w39 guard) */
    {
        std::string root = MakeTempRoot("r3n_t11_scale");
        SeedBaseBattery(root, 60, 4050000, 500000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "30000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "500\n", 0444);
        dijun_battery_ro_test_set_mono_ms(1, 10000);
        dijun_battery_ro_set_sysroot(root.c_str());
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-4 sysfs 30000mV");
        CheckEq(s.plugged_max_volt_uv, 30000000, "t11 r3-4 sysfs 30000 mV -> 30000000 uV");

        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "1000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "20000\n", 0444);
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-4 sysfs 20000mA");
        CheckEq(s.plugged_max_curr_ua, 20000000, "t11 r3-4 sysfs 20000 mA -> 20000000 uA");

        dijun_battery_ro_test_set_mono_ms(0, 0);
        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R3-5: charge_policy.state strict per-line integer parsing (no cross-line eat, no trailing junk) */
    {
        std::string root = MakeTempRoot("r3n_t11_pol");
        SeedBaseBattery(root, 60, 4050000, 500000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=\n60\nbypass_active=\n1\nui_normalize=\n1\nrevchg_active=\n1\n"
                 "adapter_max_w=\n90\n");
        dijun_battery_ro_set_sysroot(root.c_str());
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-5 cross-line empty values");
        CheckEq(s.charge_limit_pct, 100, "t11 r3-5 cap_pct=\\n60 must NOT eat next line");
        CheckEq(s.bypass_active, 0, "t11 r3-5 bypass_active=\\n1 must NOT eat next line");
        CheckEq(s.ui_normalized, 0, "t11 r3-5 ui_normalize=\\n1 must NOT eat next line");
        CheckEq(s.wireless_revchg_active, 0, "t11 r3-5 revchg_active=\\n1 must NOT eat next line");
        CheckEq(s.display_power_mw, 2500, "t11 r3-5 adapter_max_w=\\n90 must NOT eat next line");

        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct=60evil\nbypass_active=99999999999999999999999\n"
                 "ui_normalize=1abc\nrevchg_active=1xyz\nadapter_max_w=90W\n"
                 "adapter_vmax_mv=20000mV\nadapter_imax_ma=4500mA\n"
                 "quick_charge_type=4q\npd_verified=1!\nfg_authentic=1#\n");
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-5 trailing junk / overflow");
        CheckEq(s.charge_limit_pct, 100, "t11 r3-5 cap_pct=60evil rejected");
        CheckEq(s.bypass_active, 0, "t11 r3-5 bypass_active overflow rejected");
        CheckEq(s.ui_normalized, 0, "t11 r3-5 ui_normalize=1abc rejected");
        CheckEq(s.wireless_revchg_active, 0, "t11 r3-5 revchg_active=1xyz rejected");
        CheckEq(s.display_power_mw, 2500, "t11 r3-5 adapter_max_w=90W rejected");

        /* Valid whitespace + CRLF still accepted */
        WriteStr(root, "data/vendor/dijun/charge_policy.state",
                 "cap_pct= 80 \r\nbypass_active=1 \r\nui_normalize=1\r\n");
        dijun_battery_ro_set_sysroot(root.c_str());
        CheckEq(dijun_battery_ro_sample(&s), 0, "t11 r3-5 valid padded CRLF");
        CheckEq(s.charge_limit_pct, 80, "t11 r3-5 valid cap_pct=80");
        CheckEq(s.bypass_active, 1, "t11 r3-5 valid bypass_active=1");
        CheckEq(s.ui_normalized, 1, "t11 r3-5 valid ui_normalize=1");

        dijun_battery_ro_set_sysroot("/");
        RemoveTree(root);
    }

    /* R3-6: Strict ParsePerfDaemonScreenState (bad dup key / unknown state / conflict) + RFC 8259 JSON */
    {
        std::string root = MakeTempRoot("r3n_t11_scr");
        SeedBaseBattery(root, 50, 3950000, -150000, "Discharging");
        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t11 scr sysroot");
        auto get_scr = [&]() -> int64_t {
            return GetCfgI64(batt, "__dijun_test_screen_on");
        };

        const char* bad_perfs[] = {
            "screen_on=0\nscreen_on=2\n",
            "screen_on=0\nscreen_on=yes\n",
            "screen_on=1\naod_doze_active=1\naod_doze_active=2\n",
            "screen_on=0\nstate=UNKNOWN_BOOST\n",
            "state=AOD_DOZE\naod_doze_active=0\n",
            "state=STANDBY\nstate=AOD_DOZE\n",
            "state=STANDBY\nscreen_on=1\naod_doze_active=1\n",
        };
        for (const char* bp : bad_perfs) {
            WriteStr(root, "data/vendor/dijun/perf_daemon.status", bp);
            CheckEq(get_scr(), 1, "t11 r3-6a malformed/conflicting perf_daemon.status -> fail-safe 1");
        }

        RmNode(root, "data/vendor/dijun/perf_daemon.status");
        const char* bad_jsons[] = {
            "{,\"screen_on\":0}",
            "{\"screen_on\":0,}",
            "{\"screen_on\":0 garbage}",
            "{garbage,\"screen_on\":0}",
            "{\"a\":[{]},\"screen_on\":0}",
            "{\"screen_on\":0,\"bad\"}",
            "{\"a\":\"line1\nline2\",\"screen_on\":0}",
            "{\"a\":01,\"screen_on\":0}",
            "{\"a\":\"\\x41\",\"screen_on\":0}",
            "{\"screen_on\":0,\"screen_\\u006fn\":1}",
            "{\"screen_on\":0.0}",
            "{\"screen_on\":-0}",
        };
        for (const char* bj : bad_jsons) {
            WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", bj);
            CheckEq(get_scr(), 1, "t11 r3-6b malformed guard json -> fail-safe 1");
        }
        /* Excessive nesting (>32) safely rejected without stack overflow */
        std::string deep_json = "{\"a\":";
        deep_json.append(40, '[');
        deep_json += "1";
        deep_json.append(40, ']');
        deep_json += ",\"screen_on\":0}";
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status", deep_json);
        CheckEq(get_scr(), 1, "t11 r3-6b nesting >32 rejected fail-safe 1");

        /* Valid complex RFC 8259 JSON + real R2 680B guard status format -> 0 */
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
                 "{\"ok\":true,\"neg\":-12.5e+2,\"arr\":[null,false,{\"screen_on\":1}],"
                 "\"esc\":\"\\u0041\\\\\\\"\",\"screen_on\":0}\n");
        CheckEq(get_scr(), 0, "t11 r3-6b valid complex RFC 8259 json -> 0");
        WriteStr(root, "data/vendor/dijun/escape_hatch/pd_jeita_guard.status",
                 "{\"ok\":true,\"active_fuses\":0,\"port_mode\":\"drp\",\"xr_force_role\":0,"
                 "\"screen_on\":0,\"wireless_escape_online\":false,\"card0_fd_violations\":0}\n");
        CheckEq(get_scr(), 0, "t11 r3-6b real R2 guard json format -> 0");

        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R3-7: Zero-byte SOCK_DGRAM keeps socket open; MSG_TRUNC refreshes telem cache; debounce efd+nlfd race */
    {
        std::string root = MakeTempRoot("r3n_t11_uev");
        SeedBaseBattery(root, 70, 4150000, 1500000, "Charging");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");

        int sv[2] = { -1, -1 };
        CheckEq(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv), 0, "t11 uev pair");
        int bigbuf = 256 * 1024;
        (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bigbuf, sizeof(bigbuf));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bigbuf, sizeof(bigbuf));

        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        sptr<TestCallback> cb(new TestCallback());
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "100000"), HDF_SUCCESS, "t11 uev t=100s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t11 uev sysroot");
        CheckEq(batt->SetBatteryConfig("__dijun_test_real_cadence", "1"), HDF_SUCCESS, "t11 uev real_cadence");
        CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t11 uev reset");
        CheckEq(batt->SetBatteryConfig("__dijun_test_uevent_fd", std::to_string(sv[0])), HDF_SUCCESS, "t11 uev fd");
        close(sv[0]);

        CheckEq(batt->Register(cb), HDF_SUCCESS, "t11 uev reg");
        Check(WaitForSampleCount(batt, 1, 1000), "t11 uev initial sample");
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "135000"), HDF_SUCCESS, "t11 uev t=135s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_wake", "1"), HDF_SUCCESS, "t11 uev settle end");
        Check(WaitForSampleCount(batt, 2, 1000), "t11 uev settle sample");

        /* 7b: >4095B MSG_TRUNC SUBSYSTEM=power_supply with ONLINE=0 truncated past byte 4095 -> refresh 90->33W */
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "33\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "140000"), HDF_SUCCESS, "t11 uev t=140s");
        std::string trunc_pwr("change@/devices/usb\0SUBSYSTEM=power_supply\0PAD=", 47);
        trunc_pwr.append(4200, 'a');
        trunc_pwr.append("\0POWER_SUPPLY_ONLINE=0", 22);
        const int64_t sc_b = GetCfgI64(batt, "__dijun_test_sample_count");
        Check(send(sv[1], trunc_pwr.data(), trunc_pwr.size(), MSG_DONTWAIT | MSG_NOSIGNAL) ==
                  static_cast<ssize_t>(trunc_pwr.size()), "t11 r3-7b send truncated power_supply");
        Check(WaitForSampleCount(batt, sc_b + 1, 1000), "t11 r3-7b resampled");
        CheckEq(GetCfgI64(batt, "display_max_power"), 33000,
                "t11 r3-7b MSG_TRUNC power_supply refreshes telem cache 90W -> 33W");

        /* 7c: >4095B MSG_TRUNC with SUBSYSTEM=typec straddling byte 4095 -> refresh 33->65W */
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "65\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "145000"), HDF_SUCCESS, "t11 uev t=145s");
        std::string trunc_tc("change@/devices/tc\0PAD=", 23);
        trunc_tc.append(4095 - 23 - 14, 'b'); /* next field starts at 4081 */
        trunc_tc.append("\0SUBSYSTEM=typec\0ACTION=change", 30); /* byte 4094='p', 4095='e' */
        const int64_t sc_c = GetCfgI64(batt, "__dijun_test_sample_count");
        Check(send(sv[1], trunc_tc.data(), trunc_tc.size(), MSG_DONTWAIT | MSG_NOSIGNAL) ==
                  static_cast<ssize_t>(trunc_tc.size()), "t11 r3-7c send straddling typec");
        Check(WaitForSampleCount(batt, sc_c + 1, 1000), "t11 r3-7c resampled");
        CheckEq(GetCfgI64(batt, "display_max_power"), 65000,
                "t11 r3-7c straddling SUBSYSTEM=typec refreshes telem cache 33W -> 65W");

        /* 7d: Inside 150ms debounce loop, simultaneous ONLINE=0+1 on nlfd & wake on efd */
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "200000"), HDF_SUCCESS, "t11 uev t=200s");
        const int64_t sc_d0 = GetCfgI64(batt, "__dijun_test_sample_count");
        CheckEq(batt->SetBatteryConfig("__dijun_test_wake", "1"), HDF_SUCCESS, "t11 uev settle 200s");
        Check(WaitForSampleCount(batt, sc_d0 + 1, 1000), "t11 r3-7d settled at 65W");
        /* Immediately send CAPACITY uevent (<150ms since sample) to enter debounce loop */
        const int64_t sc_d1 = GetCfgI64(batt, "__dijun_test_sample_count");
        const char p_cap[] = "change@/devices/psy\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_CAPACITY=72";
        Check(send(sv[1], p_cap, sizeof(p_cap), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t11 r3-7d enter debounce");
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "18\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "201000"), HDF_SUCCESS, "t11 uev t=201s");
        const char p_off[] = "change@/devices/usb\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=0";
        const char p_on[]  = "change@/devices/usb\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_ONLINE=1";
        /* Queue ONLINE=0+1 and wake efd back-to-back while inside debounce */
        Check(send(sv[1], p_off, sizeof(p_off), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t11 r3-7d send online=0");
        Check(send(sv[1], p_on, sizeof(p_on), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t11 r3-7d send online=1");
        CheckEq(batt->SetBatteryConfig("__dijun_test_wake", "1"), HDF_SUCCESS, "t11 r3-7d wake efd");
        Check(WaitForSampleCount(batt, sc_d1 + 1, 1000), "t11 r3-7d debounce broke & sampled");
        CheckEq(GetCfgI64(batt, "display_max_power"), 18000,
                "t11 r3-7d debounce efd+nlfd simultaneous ready MUST flush ONLINE=0 -> 18W");

        /* 7a: Zero-byte SOCK_DGRAM datagram must NOT be treated as EOF or close uevent_fd */
        std::this_thread::sleep_for(std::chrono::milliseconds(170));
        UevStats u0 = GetUevStats(batt);
        CheckEq(send(sv[1], "", 0, MSG_DONTWAIT | MSG_NOSIGNAL), 0, "t11 r3-7a send 0-byte dgram");
        Check(WaitForUevDrained(batt, u0.drained + 1, 500), "t11 r3-7a 0-byte SOCK_DGRAM counted as drained");
        UevStats u1 = GetUevStats(batt);
        CheckEq(static_cast<int64_t>(u1.closed), 0, "t11 r3-7a 0-byte SOCK_DGRAM must NOT close uevent_fd");
        /* Confirm socket still wakes on a subsequent real power_supply uevent */
        WriteStr(root, "sys/class/power_supply/battery/capacity", "73\n", 0444);
        const int64_t sc_a = GetCfgI64(batt, "__dijun_test_sample_count");
        const char p_after0[] = "change@/devices/psy\0ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_CAPACITY=73";
        Check(send(sv[1], p_after0, sizeof(p_after0), MSG_DONTWAIT | MSG_NOSIGNAL) > 0, "t11 r3-7a post-0byte send");
        Check(WaitForSampleCount(batt, sc_a + 1, 1000), "t11 r3-7a socket still alive after 0-byte dgram");

        close(sv[1]);
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t11 uev unreg");
        batt->SetBatteryConfig("__dijun_test_real_cadence", "0");
        batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "off");
        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R3-8: Zero/negative monotonic timestamp sentinel bugs (async wake throttle & low-freq volt push) */
    {
        std::string root = MakeTempRoot("r3n_t11_zero");
        SeedBaseBattery(root, 70, 4000000, -150000, "Discharging");
        WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
        WriteStr(root, "data/vendor/dijun/perf_daemon.status", "state=STANDBY\nscreen_on=0\n");

        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        sptr<TestCallback> cb(new TestCallback());
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "-30000"), HDF_SUCCESS, "t11 r3-8 t=-30s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t11 r3-8 sysroot");
        CheckEq(batt->SetBatteryConfig("__dijun_test_reset_stats", "1"), HDF_SUCCESS, "t11 r3-8 reset");
        CheckEq(batt->Register(cb), HDF_SUCCESS, "t11 r3-8 reg");
        Check(cb->WaitCount(1, 1000), "t11 r3-8 initial cb at t=-30s");
        CheckEq(GetCfgI64(batt, "__dijun_test_eff_poll_ms"), 60000, "t11 r3-8 60s standby");

        /* Advance fake clock to EXACTLY 0 (age=30000ms in stale grace): 10 calls must throttle to 1 wake */
        CheckEq(batt->SetBatteryConfig("__dijun_test_sample_delay_ms", "120"), HDF_SUCCESS, "t11 r3-8 delay");
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "0"), HDF_SUCCESS, "t11 r3-8 t=0");
        for (int k = 0; k < 10; ++k) {
            int32_t c = -1;
            CheckEq(batt->GetCapacity(c), HDF_SUCCESS, "t11 r3-8 GetCapacity at t=0");
        }
        CheckEq(GetCfgI64(batt, "__dijun_test_async_wakes"), 1,
                "t11 r3-8 async wake throttled to 1 at exact now_ms==0");
        CheckEq(batt->SetBatteryConfig("__dijun_test_sample_delay_ms", "0"), HDF_SUCCESS, "t11 r3-8 delay 0");
        Check(WaitForSampleCount(batt, 2, 1000), "t11 r3-8 async sample done");

        /* Low-freq voltage push when previous push occurred at last_push_mono_ms_ == -30000 <= 0 */
        WriteStr(root, "sys/class/power_supply/battery/voltage_now", "4200000\n", 0444);
        CheckEq(batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "5000"), HDF_SUCCESS, "t11 r3-8 t=+5s");
        CheckEq(batt->SetBatteryConfig("__dijun_test_wake", "1"), HDF_SUCCESS, "t11 r3-8 wake volt");
        Check(cb->WaitCount(2, 1000), "t11 r3-8 low-freq volt push works when last_push_ms <= 0");

        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t11 r3-8 unreg");
        batt->SetBatteryConfig("__dijun_test_fake_mono_ms", "off");
        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }

    /* R3-9: Re-entrant UnRegister() (and UnRegister+Register) from inside cb->Update() without deadlock */
    {
        std::string root = MakeTempRoot("r3n_t11_reent");
        SeedBaseBattery(root, 60, 4050000, -100000, "Discharging");
        sptr<IBatteryInterface> batt(BatteryInterfaceImplGetInstance());
        CheckEq(batt->SetBatteryConfig("__dijun_test_sysroot", root), HDF_SUCCESS, "t11 r3-9 sysroot");

        sptr<ReentryUnregCallback> rcb(new ReentryUnregCallback(batt.GetRefPtr(), false, nullptr));
        CheckEq(batt->Register(rcb), HDF_SUCCESS, "t11 r3-9 reg reentry unreg");
        Check(rcb->WaitDone(1000), "t11 r3-9 re-entrant UnRegister returned without deadlock");
        CheckEq(rcb->UnregRc(), HDF_SUCCESS, "t11 r3-9 re-entrant UnRegister HDF_SUCCESS");

        /* Give worker thread a moment to exit, then Register a new callback externally */
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        sptr<TestCallback> cb2(new TestCallback());
        CheckEq(batt->Register(cb2), HDF_SUCCESS, "t11 r3-9 external Register after self-UnRegister");
        Check(cb2->WaitCount(1, 1000), "t11 r3-9 cb2 receives initial push (not stranded)");
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t11 r3-9 unreg cb2");

        /* Self UnRegister + self Register(cb3) inside same Update() */
        sptr<TestCallback> cb3(new TestCallback());
        sptr<ReentryUnregCallback> rcb2(new ReentryUnregCallback(batt.GetRefPtr(), true, cb3));
        CheckEq(batt->Register(rcb2), HDF_SUCCESS, "t11 r3-9 reg reentry swap");
        Check(rcb2->WaitDone(1000), "t11 r3-9 reentry swap returned without deadlock");
        CheckEq(rcb2->UnregRc(), HDF_SUCCESS, "t11 r3-9 swap unreg ok");
        CheckEq(rcb2->ReregRc(), HDF_SUCCESS, "t11 r3-9 swap rereg ok");
        Check(cb3->WaitCount(1, 1000), "t11 r3-9 cb3 receives push after self swap");
        CheckEq(batt->UnRegister(), HDF_SUCCESS, "t11 r3-9 final unreg");

        /* Concurrent external UnRegister() racing against re-entrant UnRegister() inside Update() */
        for (int iter = 0; iter < 5; ++iter) {
            sptr<ReentryUnregCallback> rcb_race(new ReentryUnregCallback(batt.GetRefPtr(), false, nullptr));
            CheckEq(batt->Register(rcb_race), HDF_SUCCESS, "t11 r3-9 race reg");
            std::thread ext_unreg([&]() { (void)batt->UnRegister(); });
            ext_unreg.join();
            CheckEq(batt->UnRegister(), HDF_SUCCESS, "t11 r3-9 race post unreg");
        }

        batt->SetBatteryConfig("__dijun_test_sysroot", "/");
        RemoveTree(root);
    }
}

/* ---------------- T12: R8-r5 15s/1s fast-settle (non-empty pol.real_type & wireless) ---------------- */
void TestT12R8R5FastSettlePolicyAndWireless(OpenTracker& tr)
{
    std::string root = MakeTempRoot("r8r5_t12");
    SeedBaseBattery(root, 60, 4100000, 1200000, "Charging");
    WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "18\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n", 0444);
    const std::string pol_pd =
        "cap_pct=100\nui_normalize=0\nbypass_active=0\nrevchg_active=0\n"
        "batt_temp_dc=320\nvbat_mv=4100\n"
        "adapter_max_w=18\nadapter_vmax_mv=9000\nadapter_imax_ma=2000\n"
        "quick_charge_type=1\npd_verified=0\nfg_authentic=1\nreal_type=PD\n";
    WriteStr(root, "data/vendor/dijun/charge_policy.state", pol_pd, 0644);

    dijun_battery_ro_test_set_mono_ms(1, 200000);
    dijun_battery_ro_set_sysroot(root.c_str());
    tr.Reset();
    DijunBatteryRoSnapshot s{};
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wired plug edge");
    CheckEq(s.display_power_mw, 18000, "t12 initial 18W PD");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t12 initial apdo open");

    /* Upgrade sysfs to PD_PPS 90W while charge_policy.state stays unchanged (pol.real_type=PD) */
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);

    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 200500);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+0.5s");
    CheckEq(s.display_power_mw, 18000, "t12 t+0.5s cached 18W");
    dijun_battery_ro_test_set_mono_ms(1, 200999);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+0.999s");
    CheckEq(s.display_power_mw, 18000, "t12 t+0.999s cached 18W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t12 no sub-1s apdo read");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 0, "t12 no sub-1s power_max read");
    CheckEq(static_cast<int64_t>(tr.Get(kRelVerified)), 0, "t12 no sub-1s verified read");

    /* At t+1s, must re-sample sysfs even though pol.real_type is non-empty */
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 201000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+1s");
    CheckEq(s.display_power_mw, 90000, "t12 t+1s upgraded 90W PD_PPS");
    CheckEq(s.is_turbo, 1, "t12 t+1s turbo=1");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 1, "t12 t+1s refreshed apdo");
    CheckEq(static_cast<int64_t>(tr.Get(kRelVerified)), 1, "t12 t+1s refreshed verified");

    /* Refresh at t+15s, then verify fallback to 5s step at t+16s..19.999s and refresh at t+20s */
    dijun_battery_ro_test_set_mono_ms(1, 215000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+15s");
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "67\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 216000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+16s");
    CheckEq(s.display_power_mw, 90000, "t12 t+16s cached (5s cadence)");
    dijun_battery_ro_test_set_mono_ms(1, 219999);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+19.999s");
    CheckEq(s.display_power_mw, 90000, "t12 t+19.999s cached (5s cadence)");
    CheckEq(static_cast<int64_t>(tr.Get(kRelApdo)), 0, "t12 zero apdo opens in 16..19.999s");
    dijun_battery_ro_test_set_mono_ms(1, 220000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 t+20s");
    CheckEq(s.display_power_mw, 67000, "t12 t+20s refreshed 67W");

    /* Wireless plug-in: 1s fast-settle picks up 10W -> 50W ramp (power_max & V*I) within 1s, then 5s after 15s */
    WriteStr(root, "sys/class/power_supply/usb/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/online", "1\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "10\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "10000\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/current_max", "1000\n", 0444);
    WriteStr(root, "data/vendor/dijun/charge_policy.state",
             "cap_pct=100\nui_normalize=0\nbypass_active=0\nrevchg_active=0\n"
             "batt_temp_dc=320\nvbat_mv=4100\nadapter_max_w=10\nreal_type=WLS\n", 0644);
    dijun_battery_ro_test_set_mono_ms(1, 300000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wls plug edge");
    CheckEq(s.plugged_type, 3, "t12 wls plugged_type=3");
    CheckEq(s.display_power_mw, 10000, "t12 wls initial 10W");

    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "50\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "20000\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/current_max", "2500\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 300999);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wls t+0.999s");
    CheckEq(s.display_power_mw, 10000, "t12 wls t+0.999s cached 10W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 0, "t12 wls no sub-1s power_max read");

    dijun_battery_ro_test_set_mono_ms(1, 301000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wls t+1s");
    CheckEq(s.display_power_mw, 50000, "t12 wls t+1s ramped 50W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 1, "t12 wls t+1s read power_max once");

    dijun_battery_ro_test_set_mono_ms(1, 315000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wls t+15s");
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "30\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/voltage_max", "15000\n", 0444);
    WriteStr(root, "sys/class/power_supply/wireless/current_max", "2000\n", 0444);
    tr.Reset();
    dijun_battery_ro_test_set_mono_ms(1, 316000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wls t+16s");
    CheckEq(s.display_power_mw, 50000, "t12 wls t+16s cached (5s cadence)");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 0, "t12 wls t+16s zero power_max read");
    dijun_battery_ro_test_set_mono_ms(1, 320000);
    CheckEq(dijun_battery_ro_sample(&s), 0, "t12 wls t+20s");
    CheckEq(s.display_power_mw, 30000, "t12 wls t+20s refreshed 30W");
    CheckEq(static_cast<int64_t>(tr.Get(kRelPwrMax)), 1, "t12 wls t+20s read power_max once");

    RemoveTree(root);
}

/* ---------------- T13: R8-r6 5V PC USB-C (USB_PD) must NOT report 18000 mW ---------------- */
void TestT13R8R6Low5vPcUsbPd(OpenTracker& tr)
{
    std::string root = MakeTempRoot("r8r6_t13");
    SeedBaseBattery(root, 60, 4100000, 500000, "Charging");
    WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n", 0444);

    auto run_case = [&](const char* label, const char* vmax, const char* imax,
                        int bypass, int32_t exp_plugged, int32_t exp_chg, int32_t exp_mw) {
        dijun_battery_ro_test_set_mono_ms(1, 500000);
        dijun_battery_ro_set_sysroot(root.c_str());
        RmNode(root, "data/vendor/dijun/charge_policy.state");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "USB_PD\n", 0444);
        if (vmax) WriteStr(root, "sys/class/power_supply/usb/voltage_max", std::string(vmax) + "\n", 0444);
        else RmNode(root, "sys/class/power_supply/usb/voltage_max");
        if (imax) WriteStr(root, "sys/class/power_supply/usb/current_max", std::string(imax) + "\n", 0444);
        else RmNode(root, "sys/class/power_supply/usb/current_max");
        if (bypass) {
            WriteStr(root, "data/vendor/dijun/charge_policy.state",
                     "cap_pct=80\nui_normalize=0\nbypass_active=1\nrevchg_active=0\n"
                     "adapter_max_w=0\nadapter_vmax_mv=5000\nadapter_imax_ma=500\nreal_type=USB_PD\n",
                     0644);
        }
        tr.Reset();
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, label);
        CheckEq(s.plugged_type, exp_plugged, label);
        CheckEq(s.charge_type, exp_chg, label);
        CheckEq(s.display_power_mw, exp_mw, label);
    };

    run_case("t13 5V/0mA USB_PD", "4785000", "0", 0, 2, 1, 2500);
    run_case("t13 5V/500mA USB_PD", "5000000", "500000", 0, 2, 1, 2500);
    run_case("t13 5V/500mA bypass USB_PD", "5000000", "500000", 1, 2, 1, 2500);
    run_case("t13 9V/2A USB_PD -> 18W", "9000000", "2000000", 0, 1, 2, 18000);
    run_case("t13 9V/0mA USB_PD -> 18W", "9000000", "0", 0, 1, 2, 18000);

    /* Real 90W PPS unaffected */
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/voltage_max", "5000000\n", 0444);
    WriteStr(root, "sys/class/power_supply/usb/current_max", "500000\n", 0444);
    dijun_battery_ro_set_sysroot(root.c_str());
    DijunBatteryRoSnapshot s90{};
    CheckEq(dijun_battery_ro_sample(&s90), 0, "t13 90W PPS sample");
    CheckEq(s90.display_power_mw, 90000, "t13 90W PPS keeps 90000 mW");
    CheckEq(s90.charge_type, 3, "t13 90W PPS keeps super quick");

    dijun_battery_ro_test_set_mono_ms(0, 0);
    dijun_battery_ro_set_sysroot("/");
    RemoveTree(root);
}

/* ---------------- T14: R8-r6 chg-r2 P1-G2 bypass / DCP / imax fallback / USB_PD_DRP ---------------- */
void TestT14R8R6ChgR2P1G2(OpenTracker& tr)
{
    std::string root = MakeTempRoot("r8r6_t14");
    SeedBaseBattery(root, 85, 4200000, 0, "Charging");
    WriteStr(root, "sys/class/power_supply/wireless/online", "0\n", 0444);
    WriteStr(root, "sys/class/power_supply/ac/online", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/charger/charger_common/power_max", "0\n", 0444);
    WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n", 0444);

    auto run_case = [&](const char* label, const char* rtype, const char* vmax, const char* imax,
                        int has_pol, int bypass, int pol_vmax_mv, int pol_imax_ma,
                        int32_t exp_plugged, int32_t exp_chg, int32_t exp_mw) {
        dijun_battery_ro_test_set_mono_ms(1, 600000);
        dijun_battery_ro_set_sysroot(root.c_str());
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", std::string(rtype) + "\n", 0444);
        if (vmax) WriteStr(root, "sys/class/power_supply/usb/voltage_max", std::string(vmax) + "\n", 0444);
        else RmNode(root, "sys/class/power_supply/usb/voltage_max");
        if (imax) WriteStr(root, "sys/class/power_supply/usb/current_max", std::string(imax) + "\n", 0444);
        else RmNode(root, "sys/class/power_supply/usb/current_max");
        if (has_pol) {
            std::string p = "cap_pct=80\nui_normalize=0\nbypass_active=" + std::to_string(bypass) +
                            "\nrevchg_active=0\nadapter_max_w=0\nadapter_vmax_mv=" +
                            std::to_string(pol_vmax_mv) + "\nadapter_imax_ma=" +
                            std::to_string(pol_imax_ma) + "\nreal_type=" + std::string(rtype) + "\n";
            WriteStr(root, "data/vendor/dijun/charge_policy.state", p, 0644);
        } else {
            RmNode(root, "data/vendor/dijun/charge_policy.state");
        }
        tr.Reset();
        DijunBatteryRoSnapshot s{};
        CheckEq(dijun_battery_ro_sample(&s), 0, label);
        CheckEq(s.plugged_type, exp_plugged, label);
        CheckEq(s.charge_type, exp_chg, label);
        CheckEq(s.display_power_mw, exp_mw, label);
    };

    /* USB_DCP / DCP low or zero current transients must NEVER downgrade to PLUGGED_TYPE_USB */
    run_case("t14 USB_DCP 5V/0mA", "USB_DCP", "5000000", "0", 0, 0, 0, 0, 1, 1, 10000);
    run_case("t14 USB_DCP 5V/500mA", "USB_DCP", "5000000", "500000", 0, 0, 0, 0, 1, 1, 10000);
    run_case("t14 DCP 5V/600mA", "DCP", "5000000", "600000", 0, 0, 0, 0, 1, 1, 10000);
    run_case("t14 USB_DCP 5V/2A", "USB_DCP", "5000000", "2000000", 0, 0, 0, 0, 1, 1, 10000);

    /* Bypass fresh plug-in / restart: 15W PD & 10W DCP stay AC; PC USB (<7.5W) stays USB */
    run_case("t14 bypass 5V/3A 15W PD", "USB_PD", "5000000", "3000000", 1, 1, 5000, 3000, 1, 2, 15000);
    run_case("t14 non-bypass 5V/3A 15W PD", "USB_PD", "5000000", "3000000", 0, 0, 0, 0, 1, 2, 15000);
    run_case("t14 bypass 5V/2A 10W PD", "USB_PD", "5000000", "2000000", 1, 1, 5000, 2000, 1, 2, 10000);
    run_case("t14 bypass 5V/1.5A PD boundary", "USB_PD", "5000000", "1500000", 1, 1, 5000, 1500, 1, 2, 7500);
    run_case("t14 bypass 5V/900mA PC USB_PD", "USB_PD", "5000000", "900000", 1, 1, 5000, 900, 2, 1, 4500);
    run_case("t14 bypass 5V/500mA PC USB_PD", "USB_PD", "5000000", "500000", 1, 1, 5000, 500, 2, 1, 2500);
    run_case("t14 bypass 5V/2A 10W DCP", "USB_DCP", "5000000", "2000000", 1, 1, 5000, 2000, 1, 1, 10000);
    run_case("t14 bypass 5V/0mA DCP", "DCP", "5000000", "0", 1, 1, 5000, 0, 1, 1, 10000);

    /* bus_vi_valid=1 && bus_volt_uv>0 && eff_bi_ua==0 falls back to pol.adapter_imax_ma */
    run_case("t14 imax=0 fallback pol 3000mA", "USB_PD", "5000000", "0", 1, 0, 5000, 3000, 1, 2, 15000);
    run_case("t14 imax=0 fallback pol 500mA", "USB_PD", "5000000", "0", 1, 0, 5000, 500, 2, 1, 2500);
    run_case("t14 imax=0 fallback pol 0mA", "USB_PD", "5000000", "0", 1, 0, 5000, 0, 2, 1, 2500);

    /* USB_PD_DRP parity */
    run_case("t14 USB_PD_DRP 9V/2A", "USB_PD_DRP", "9000000", "2000000", 0, 0, 0, 0, 1, 2, 18000);
    run_case("t14 USB_PD_DRP 5V/500mA", "USB_PD_DRP", "5000000", "500000", 0, 0, 0, 0, 2, 1, 2500);

    /* Delayed 90W PD/PPS upgrade (1-3s) after initial 5V/500mA USB_PD / USB_SDP */
    const char* init_types[] = { "USB_PD", "USB_SDP" };
    for (int i = 0; i < 2; ++i) {
        dijun_battery_ro_test_set_mono_ms(1, 700000 + i * 100000);
        dijun_battery_ro_set_sysroot(root.c_str());
        RmNode(root, "data/vendor/dijun/charge_policy.state");
        WriteStr(root, "sys/class/power_supply/usb/online", "1\n", 0444);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", std::string(init_types[i]) + "\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "0\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/voltage_max", "5000000\n", 0444);
        WriteStr(root, "sys/class/power_supply/usb/current_max", "500000\n", 0444);
        DijunBatteryRoSnapshot s0{};
        CheckEq(dijun_battery_ro_sample(&s0), 0, "t14 delayed 90W t0");
        CheckEq(s0.plugged_type, 2, "t14 delayed 90W t0 stays USB 2.5W");
        CheckEq(s0.display_power_mw, 2500, "t14 delayed 90W t0 2500mW");

        dijun_battery_ro_test_set_mono_ms(1, 702000 + i * 100000);
        WriteStr(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/apdo_max", "90\n", 0444);
        WriteStr(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n", 0444);
        DijunBatteryRoSnapshot s2{};
        CheckEq(dijun_battery_ro_sample(&s2), 0, "t14 delayed 90W t+2s");
        CheckEq(s2.plugged_type, 1, "t14 delayed 90W t+2s AC");
        CheckEq(s2.charge_type, 3, "t14 delayed 90W t+2s SUPER_QUICK");
        CheckEq(s2.display_power_mw, 90000, "t14 delayed 90W t+2s 90000mW");
        CheckEq(s2.is_turbo, 1, "t14 delayed 90W t+2s turbo");
    }

    dijun_battery_ro_test_set_mono_ms(0, 0);
    dijun_battery_ro_set_sysroot("/");
    RemoveTree(root);
}

} // namespace

int main()
{
    const int fd_before = CountDirEntries("/proc/self/fd");
    const int tasks_before = CountDirEntries("/proc/self/task");

    OpenTracker tracker;
    dijun_battery_ro_test_set_open_hook(&OpenTracker::Hook, &tracker);

    TestT1IsPdAdapter(tracker);
    TestT2AdapterTelemetryCache(tracker);
    TestT3AdcSkipAndFallback(tracker);
    TestT4BatteryStatusDedup(tracker);
    TestT5ScreenStateRo();
    TestT6TiersAndDynamicCache();
    TestT7UeventHardening();
#ifdef DIJUN_TEST_WRAP_RECV
    TestT8RecvFaultInjection();
#endif
    TestT9ConcurrencyStress();
    TestT10AdversarialR2(tracker);
    TestT11AdversarialR3(tracker);
    TestT12R8R5FastSettlePolicyAndWireless(tracker);
    TestT13R8R6Low5vPcUsbPd(tracker);
    TestT14R8R6ChgR2P1G2(tracker);

    CheckEq(static_cast<int64_t>(tracker.GetBacklightTouches()), 0,
            "GLOBAL: zero touches to backlight / actual_brightness sysfs");
    dijun_battery_ro_test_set_open_hook(nullptr, nullptr);
    dijun_battery_ro_test_set_mono_ms(0, 0);

    const int fd_after = CountDirEntries("/proc/self/fd");
    const int tasks_after = CountDirEntries("/proc/self/task");
    CheckEq(fd_after, fd_before, "GLOBAL: fd_delta == 0");

#if defined(__has_feature)
#  if __has_feature(thread_sanitizer)
#    define R3N_UNDER_TSAN 1
#  endif
#endif
#if !defined(R3N_UNDER_TSAN) && defined(__SANITIZE_THREAD__)
#  define R3N_UNDER_TSAN 1
#endif
#ifdef R3N_UNDER_TSAN
    Check(tasks_after <= tasks_before + 1, "GLOBAL: zero thread leak under TSan");
#else
    CheckEq(tasks_after, tasks_before, "GLOBAL: tasks_delta == 0");
#endif

    printf("R3N_BATTERY_HDI_TEST_SUMMARY pass=%d fail=%d fd=%d->%d tasks=%d->%d backlight=%llu\n",
           g_pass.load(), g_fail.load(), fd_before, fd_after, tasks_before, tasks_after,
           static_cast<unsigned long long>(tracker.GetBacklightTouches()));
    return (g_fail.load() == 0 && fd_after == fd_before) ? 0 : 1;
}
