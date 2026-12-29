/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode regression test for b000028 Track 5 P1-5 compass altitude fix:
 *   1. Screen-on background barometer one-shot refresh triggers even with ZERO
 *      external barometer subscribers (baro->enabled == false).
 *   2. Warm-up 0.0 hPa sentinel is ignored without clearing baro_bg_active or
 *      writing baro_alt_m.txt.
 *   3. Valid 1005.20 hPa sample atomically writes 0644 baro_alt_m.txt with ISA
 *      altitude (~67.4 m), returns false (zero unsolicited client frame leak),
 *      clears baro_bg_active, and sets baro_bg_need_deact.
 *   4. Follow-up SyncBaroBgSnapshot() deactivates hardware barometer (0 Hz idle).
 *   5. Screen-off cancels an active snapshot and deactivates barometer (0 Hz #10B),
 *      and never starts a new snapshot while screen is off.
 *   6. External client enabling barometer takes ownership without spurious off.
 *   7. fd_delta == 0.
 */
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define DIJUN_HOST_TEST 1
#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *msg)
{
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[T5_BARO_FAIL] %s\n", msg);
    }
}

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int sfd = ::dirfd(d);
    int n = 0;
    while (struct dirent *e = ::readdir(d)) {
        if (e->d_name[0] != '.' && std::atoi(e->d_name) != sfd) ++n;
    }
    ::closedir(d);
    return n;
}

bool WriteFile(const std::string &p, const std::string &s)
{
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, s.data(), s.size());
    return ::close(fd) == 0 && w == static_cast<ssize_t>(s.size());
}

std::string ReadFile(const std::string &p)
{
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[256] {};
    ssize_t r = ::read(fd, buf, sizeof(buf) - 1U);
    ::close(fd);
    return (r > 0) ? std::string(buf, static_cast<size_t>(r)) : "";
}

struct FakeCall {
    char kind;
    int32_t handle;
    bool enabled;
    int64_t sampling_ns;
};

struct FakeSubHalObj {
    void **vtable;
};

std::vector<FakeCall> g_calls;

HidlReturnResult FakeActivate(void * /*self*/, int32_t handle, bool enabled)
{
    g_calls.push_back({'A', handle, enabled, 0LL});
    return HidlReturnResult();
}

HidlReturnResult FakeBatch(void * /*self*/, int32_t handle, int64_t sampling_ns, int64_t /*report_ns*/)
{
    g_calls.push_back({'B', handle, false, sampling_ns});
    return HidlReturnResult();
}

HidlReturnResult FakeFlush(void * /*self*/, int32_t handle)
{
    g_calls.push_back({'F', handle, false, 0LL});
    return HidlReturnResult();
}

bool HasCall(char kind, int32_t handle, bool en, bool check_en)
{
    for (const auto &c : g_calls) {
        if (c.kind == kind && c.handle == handle && (!check_en || c.enabled == en)) {
            return true;
        }
    }
    return false;
}

} // namespace

int main()
{
    const char *env_tmp = ::getenv("DIJUN_TEST_TMPDIR");
    const char *env_home = ::getenv("HOME");
    std::string base;
    if (env_tmp && env_tmp[0] != '\0') {
        base = std::string(env_tmp) + "/t5baro_" + std::to_string(static_cast<long long>(::getpid()));
        (void)::mkdir(base.c_str(), 0755);
    } else if (env_home && env_home[0] != '\0') {
        std::string tmpl = std::string(env_home) + "/.cache/paeonia-tmp/t5baroXXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char *mk = ::mkdtemp(buf.data());
        Check(mk != nullptr, "mkdtemp fallback");
        if (!mk) return 1;
        base = mk;
    } else {
        std::fprintf(stderr, "[T5_BARO_FAIL] missing DIJUN_TEST_TMPDIR and HOME\n");
        return 1;
    }

    const std::string scr_path = base + "/screen_enabled";
    const std::string dpms_path = base + "/screen_dpms";
    const std::string baro_path = base + "/baro_alt_m.txt";
    const std::string sock_path = base + "/sb.sock";
    Check(WriteFile(scr_path, "enabled\n"), "write screen enabled");
    Check(WriteFile(dpms_path, "On\n"), "write dpms On");
    ::setenv("DIJUN_SCREEN_STATE_PATH", scr_path.c_str(), 1);
    ::setenv("DIJUN_SCREEN_DPMS_PATH", dpms_path.c_str(), 1);
    ::setenv("DIJUN_GNSS_BARO_ALT_PATH", baro_path.c_str(), 1);

    const int fds_before = CountOpenFds();

    static void *kFakeVt[32] {};
    kFakeVt[SensorBridgeServer::kSlotActivate] = reinterpret_cast<void *>(&FakeActivate);
    kFakeVt[SensorBridgeServer::kSlotBatch] = reinterpret_cast<void *>(&FakeBatch);
    kFakeVt[SensorBridgeServer::kSlotFlush] = reinterpret_cast<void *>(&FakeFlush);
    FakeSubHalObj fake_obj { kFakeVt };

    BridgeConfig cfg {};
    cfg.sock_path = sock_path.c_str();
    cfg.requested_backend = 2;
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    srv.subhal_iface_ = &fake_obj;
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    srv.TestSetBaroSubHal(true, 77);
    srv.TestResetBaroState();
    srv.TestResetBackTapConfigCache();

    /* 1. Screen-on with zero external subscribers starts one-shot snapshot */
    g_calls.clear();
    srv.TestSyncBaroBgSnapshot();
    Check(srv.TestBaroBgActive(), "screen-on starts baro bg snapshot");
    Check(HasCall('B', 77, false, false), "baro batch called");
    Check(HasCall('A', 77, true, true), "baro activated");
    Check(HasCall('F', 77, false, false), "baro flushed");

    /* 2. Warm-up 0.0 hPa sentinel ignored */
    struct dijun_sensor_event_wire out {};
    const int64_t t0 = NowNs(CLOCK_MONOTONIC);
    Check(!srv.TestPackBaroSample(0.0f, 25.0f, t0, &out), "0.0 hPa sentinel dropped");
    Check(srv.TestBaroBgActive(), "0.0 hPa keeps baro_bg_active");
    struct stat st {};
    Check(::stat(baro_path.c_str(), &st) != 0, "0.0 hPa does not write baro_alt_m.txt");

    /* 3. Valid 1005.20 hPa sample writes 0644 baro_alt_m.txt and suppresses unsolicited frame */
    Check(!srv.TestPackBaroSample(1005.20f, 26.5f, t0 + 100000000LL, &out),
          "bg sample does not leak unsolicited frame when disabled");
    Check(!srv.TestBaroBgActive(), "valid sample clears baro_bg_active");
    Check(srv.TestBaroBgNeedDeact(), "valid sample sets baro_bg_need_deact");
    Check(::stat(baro_path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
          "baro_alt_m.txt is regular 0644");
    const std::string line = ReadFile(baro_path);
    double hpa = 0.0, alt_m = 0.0;
    long long ts_s = 0;
    Check(std::sscanf(line.c_str(), "%lf,%lf,%lld", &hpa, &alt_m, &ts_s) == 3,
          "baro_alt_m.txt parses as hpa,alt_m,ts");
    Check(std::fabs(hpa - 1005.20) < 0.05 && std::fabs(alt_m - 67.4) < 1.5,
          "baro_alt_m.txt ISA altitude matches ~67.4m");

    /* 4. Follow-up SyncBaroBgSnapshot deactivates hardware barometer (0 Hz idle) */
    g_calls.clear();
    srv.TestSyncBaroBgSnapshot();
    Check(!srv.TestBaroBgNeedDeact(), "baro_bg_need_deact cleared");
    Check(HasCall('A', 77, false, true), "baro deactivated after one-shot snapshot");

    /* 5. Screen-off cancels active snapshot and suppresses new polls */
    srv.TestResetBaroState();
    srv.TestResetBackTapConfigCache();
    g_calls.clear();
    srv.TestSyncBaroBgSnapshot();
    Check(srv.TestBaroBgActive(), "re-armed snapshot active while screen on");
    Check(WriteFile(scr_path, "disabled\n") && WriteFile(dpms_path, "Off\n"), "set screen off");
    srv.TestResetBackTapConfigCache();
    g_calls.clear();
    srv.TestSyncBaroBgSnapshot();
    Check(!srv.TestBaroBgActive(), "screen-off cancels active snapshot");
    Check(HasCall('A', 77, false, true), "screen-off deactivates baro");
    srv.TestResetBaroState();
    srv.TestResetBackTapConfigCache();
    g_calls.clear();
    srv.TestSyncBaroBgSnapshot();
    Check(!srv.TestBaroBgActive() && g_calls.empty(), "screen-off never starts baro poll");

    /* 6. External client ownership */
    Check(WriteFile(scr_path, "enabled\n") && WriteFile(dpms_path, "On\n"), "restore screen on");
    srv.TestResetBaroState();
    srv.TestResetBackTapConfigCache();
    srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_BAROMETER, true);
    g_calls.clear();
    srv.TestSyncBaroBgSnapshot();
    Check(!srv.TestBaroBgActive() && g_calls.empty(), "external enabled baro skips bg snapshot");
    Check(srv.TestPackBaroSample(1001.50f, 25.0f, t0 + 6000000000LL, &out),
          "external enabled baro emits sample to client");

    /* Avoid TeardownSubHal calling fake vtable slot 0 */
    srv.subhal_iface_ = nullptr;
    (void)::unlink(baro_path.c_str());
    (void)::unlink(scr_path.c_str());
    (void)::unlink(dpms_path.c_str());
    (void)::rmdir(base.c_str());

    const int fds_after = CountOpenFds();
    Check(fds_before >= 0 && fds_after == fds_before, "fd_delta == 0");

    std::printf("[T5_BARO_SNAPSHOT] pass=%d fail=%d fd_before=%d fd_after=%d\n",
                g_pass, g_fail, fds_before, fds_after);
    return (g_fail == 0) ? 0 : 1;
}
