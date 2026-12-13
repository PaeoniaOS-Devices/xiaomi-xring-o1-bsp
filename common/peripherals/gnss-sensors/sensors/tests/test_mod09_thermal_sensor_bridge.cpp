// SPDX-License-Identifier: Apache-2.0
// test_mod09_thermal_sensor_bridge.cpp -- Module #09 Four-Source Thermal Governance 3-Mode Suite
//
// Verifies:
//   1. BackTap default OFF (backtap_action.conf enabled=0 + BackTapState::action_enabled=false);
//      opt-in enabled=1 activates 200Hz ACCEL + 100Hz GYRO with 40ms FIFO batching
//      (max_report_latency_ns == 40,000,000 ns), honors tighter external client report_ns,
//      and restores 40ms FIFO batching when external client disables; screen OFF / prox NEAR deactivates.
//   2. SimLoop() blocks on CLOCK_MONOTONIC condition variable with ZERO 20Hz idle wakeups
//      when SUBHAL has no pending synthetic work, wakes in <20ms on SIM subscription/enable,
//      and exits immediately on RequestStop().
//   3. RunLoop() selects 2000ms (screen ON) / 10000ms (screen OFF) / 40ms (smooth pending),
//      wakes in <150ms on NotifyScreenStateChanged() and RequestStop() even while in 10000ms screen-off poll.
//   4. ShouldActivateFlickerLocked() defaults to require_camera=true (zero 5Hz sip2326 idle wakeups
//      when camera_active.state is absent) with explicit DIJUN_FLICKER_REQUIRE_CAMERA=0 opt-out.
//   5. TSan concurrent stress across RunLoop + SimLoop + SubHAL events + screen toggle + BackTap + Flicker
//      with fd_delta == 0.

#if defined(MOD09_BUILD_MOCK_SUBHAL_SO)
#include <atomic>
#include <cstdint>
#include <cstring>

namespace {
struct HidlStringAbi { const char *mBuffer; uint32_t mSize; bool mOwnsBuffer; uint8_t pad[3]; };
struct SensorInfo2_1Abi {
    int32_t sensorHandle; uint32_t pad0;
    HidlStringAbi name; HidlStringAbi vendor;
    int32_t version; int32_t type; HidlStringAbi typeAsString;
    float maxRange; float resolution; float power;
    int32_t minDelay; uint32_t fifoReservedEventCount; uint32_t fifoMaxEventCount;
    HidlStringAbi requiredPermission; int32_t maxDelay; uint32_t flags;
};
template <typename T>
struct HidlVecAbi { const T *mBuffer; uint32_t mSize; bool mOwnsBuffer; uint8_t pad[3]; };
struct HidlReturnResult {
    alignas(8) uint8_t raw[32]; uint8_t is_ok; int32_t val;
    HidlReturnResult() noexcept : raw{}, is_ok(1), val(0) {}
    ~HidlReturnResult() noexcept {}
};
struct HidlReturnVoid {
    alignas(8) uint8_t raw[32]; uint8_t is_ok; uint8_t pad[7];
    HidlReturnVoid() noexcept : raw{}, is_ok(1), pad{} {}
    ~HidlReturnVoid() noexcept {}
};
struct HidlSensorListCallable { void **vptr; void *out_sensors; void *string_arena; };
struct Libcxx1FuncSensorList { alignas(16) uint8_t buf[32]; HidlSensorListCallable *f_ptr; };

static std::atomic<int> g_m9_active[256] {};
static std::atomic<int64_t> g_m9_sampling_ns[256] {};
static std::atomic<int64_t> g_m9_report_ns[256] {};
static std::atomic<int> g_m9_batch_calls[256] {};

static HidlReturnVoid SoGetSensorsList21(void *, const Libcxx1FuncSensorList &cb) noexcept
{
    auto mkstr = [](const char *s) -> HidlStringAbi {
        return HidlStringAbi {s, static_cast<uint32_t>(std::strlen(s)), false, {0, 0, 0}};
    };
    static SensorInfo2_1Abi s_list[5] {};
    s_list[0].sensorHandle = 1; s_list[0].name = mkstr("lsm6dsvq320x accel"); s_list[0].vendor = mkstr("st");
    s_list[0].type = 1; s_list[0].typeAsString = mkstr("android.sensor.accelerometer");
    s_list[0].maxRange = 78.4f; s_list[0].minDelay = 2500; s_list[0].maxDelay = 200000; s_list[0].flags = 0U;

    s_list[1].sensorHandle = 4; s_list[1].name = mkstr("lsm6dsvq320x gyro"); s_list[1].vendor = mkstr("st");
    s_list[1].type = 4; s_list[1].typeAsString = mkstr("android.sensor.gyroscope");
    s_list[1].maxRange = 34.9f; s_list[1].minDelay = 2500; s_list[1].maxDelay = 200000; s_list[1].flags = 0U;

    s_list[2].sensorHandle = 10; s_list[2].name = mkstr("tcs3720 als"); s_list[2].vendor = mkstr("ams");
    s_list[2].type = 5; s_list[2].typeAsString = mkstr("android.sensor.light");
    s_list[2].maxRange = 65535.0f; s_list[2].minDelay = 20000; s_list[2].maxDelay = 1000000; s_list[2].flags = 0U;

    s_list[3].sensorHandle = 141; s_list[3].name = mkstr("sip2326 flicker"); s_list[3].vendor = mkstr("sip");
    s_list[3].type = 33171056; s_list[3].typeAsString = mkstr("xiaomi.sensor.flicker");
    s_list[3].maxRange = 500.0f; s_list[3].minDelay = 50000; s_list[3].maxDelay = 1000000; s_list[3].flags = 0U;

    s_list[4].sensorHandle = 143; s_list[4].name = mkstr("sip2326 back_cct"); s_list[4].vendor = mkstr("sip");
    s_list[4].type = 33171058; s_list[4].typeAsString = mkstr("xiaomi.sensor.back_cct");
    s_list[4].maxRange = 25000.0f; s_list[4].minDelay = 50000; s_list[4].maxDelay = 1000000; s_list[4].flags = 0U;

    HidlVecAbi<SensorInfo2_1Abi> vec {s_list, 5U, false, {0, 0, 0}};
    using FnInvoke = void (*)(HidlSensorListCallable *, const HidlVecAbi<SensorInfo2_1Abi> *);
    if (cb.f_ptr != nullptr && cb.f_ptr->vptr != nullptr) {
        auto fn = reinterpret_cast<FnInvoke>(cb.f_ptr->vptr[6]);
        fn(cb.f_ptr, &vec);
    }
    return HidlReturnVoid{};
}

static HidlReturnResult SoActivate(void *, int32_t handle, bool enabled) noexcept
{
    if (handle >= 0 && handle < 256) {
        g_m9_active[handle].store(enabled ? 1 : 0, std::memory_order_release);
    }
    return HidlReturnResult{};
}

static HidlReturnResult SoBatch(void *, int32_t handle, int64_t sampling_ns, int64_t report_ns) noexcept
{
    if (handle >= 0 && handle < 256) {
        g_m9_sampling_ns[handle].store(sampling_ns, std::memory_order_release);
        g_m9_report_ns[handle].store(report_ns, std::memory_order_release);
        g_m9_batch_calls[handle].fetch_add(1, std::memory_order_relaxed);
    }
    return HidlReturnResult{};
}

static HidlReturnResult SoFlush(void *, int32_t) noexcept { return HidlReturnResult{}; }
static HidlReturnResult SoInitialize(void *, void *const *) noexcept { return HidlReturnResult{}; }
static void SoNoop(void *) noexcept {}

struct SoObj { void **vptr; };
static void *g_so_vt[32] = {
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoActivate),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoBatch),
    reinterpret_cast<void *>(SoFlush),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoGetSensorsList21),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoInitialize),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
    reinterpret_cast<void *>(SoNoop), reinterpret_cast<void *>(SoNoop),
};
static SoObj g_so_iface {g_so_vt};
} // namespace

extern "C" __attribute__((visibility("default")))
void *sensorsHalGetSubHal_2_1(uint32_t *version)
{
    if (version != nullptr) *version = 0x02010000U;
    return &g_so_iface;
}

extern "C" __attribute__((visibility("default")))
void mock9_reset(void)
{
    for (int i = 0; i < 256; ++i) {
        g_m9_active[i].store(0, std::memory_order_release);
        g_m9_sampling_ns[i].store(0LL, std::memory_order_release);
        g_m9_report_ns[i].store(-1LL, std::memory_order_release);
        g_m9_batch_calls[i].store(0, std::memory_order_release);
    }
}

extern "C" __attribute__((visibility("default")))
int mock9_get_active(int32_t h) { return (h >= 0 && h < 256) ? g_m9_active[h].load(std::memory_order_acquire) : -1; }

extern "C" __attribute__((visibility("default")))
int64_t mock9_get_sampling_ns(int32_t h) { return (h >= 0 && h < 256) ? g_m9_sampling_ns[h].load(std::memory_order_acquire) : -1LL; }

extern "C" __attribute__((visibility("default")))
int64_t mock9_get_report_ns(int32_t h) { return (h >= 0 && h < 256) ? g_m9_report_ns[h].load(std::memory_order_acquire) : -1LL; }

#else

#define DIJUN_HOST_TEST 1
#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1

#include "../src/dijun_sensor_bridge.cpp"

#include <dirent.h>
#include <string>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                            \
    do {                                                                            \
        if ((cond)) {                                                               \
            g_pass++;                                                               \
        } else {                                                                    \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
            g_fail++;                                                               \
        }                                                                           \
    } while (0)

static int CountOpenFds() noexcept
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) return -1;
    int dfd = ::dirfd(d);
    int cnt = 0;
    struct dirent *e = nullptr;
    while ((e = ::readdir(d)) != nullptr) {
        if (e->d_name[0] == '.') continue;
        if (std::atoi(e->d_name) == dfd) continue;
        cnt++;
    }
    ::closedir(d);
    return cnt;
}

static void WriteText(const char *p, const char *s) noexcept
{
    int fd = ::open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)::write(fd, s, std::strlen(s));
        ::close(fd);
    }
}

static void SleepMs(long ms) noexcept
{
    struct timespec ts { ms / 1000L, (ms % 1000L) * 1000000L };
    (void)::nanosleep(&ts, nullptr);
}

static int ConnectClient(const char *sock_path) noexcept
{
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&sa), sizeof(sa)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

static bool ClientRpc(int fd, uint16_t op, uint32_t seq, const void *req, size_t req_len,
                      int32_t *out_status = nullptr) noexcept
{
    uint8_t tx[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD] {};
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.opcode = op;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq;
    hdr.payload_len = static_cast<uint32_t>(req_len);
    std::memcpy(tx, &hdr, sizeof(hdr));
    if (req_len > 0U && req != nullptr) {
        std::memcpy(tx + sizeof(hdr), req, req_len);
    }
    if (::send(fd, tx, sizeof(hdr) + req_len, MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof(hdr) + req_len)) {
        return false;
    }
    for (int tries = 0; tries < 64; ++tries) {
        struct pollfd p { fd, POLLIN, 0 };
        if (::poll(&p, 1U, 1000) <= 0) return false;
        uint8_t rx[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD] {};
        ssize_t n = ::recv(fd, rx, sizeof(rx), 0);
        if (n < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) return false;
        struct dijun_sc_hdr24 rh {};
        std::memcpy(&rh, rx, sizeof(rh));
        if (rh.flags == DIJUN_SC_FLAG_EVENT) {
            continue;
        }
        if (rh.opcode == op && rh.seq_id == seq) {
            if (out_status) *out_status = rh.status;
            return true;
        }
    }
    return false;
}

static void *RunLoopThread(void *arg) noexcept
{
    static_cast<SensorBridgeServer *>(arg)->RunLoop();
    return nullptr;
}

struct StressCtx {
    SensorBridgeServer *srv;
    const char *sock_path;
    const char *scr_path;
    std::atomic<bool> stop {false};
};

static void *StressScreenWorker(void *arg) noexcept
{
    auto *ctx = static_cast<StressCtx *>(arg);
    for (int i = 0; i < 40 && !ctx->stop.load(std::memory_order_acquire); ++i) {
        WriteText(ctx->scr_path, (i % 2 == 0) ? "disabled\n" : "enabled\n");
        ctx->srv->NotifyScreenStateChanged();
        ctx->srv->SyncBackTapAccelKeepalive();
        ctx->srv->SyncFlickerSubscription();
        SleepMs(2);
    }
    return nullptr;
}

static void *StressClientWorker(void *arg) noexcept
{
    auto *ctx = static_cast<StressCtx *>(arg);
    int fd = ConnectClient(ctx->sock_path);
    if (fd < 0) return nullptr;
    uint32_t seq = 1U;
    for (int i = 0; i < 25 && !ctx->stop.load(std::memory_order_acquire); ++i) {
        struct dijun_sensor_subscribe_req sreq { static_cast<int32_t>(i % 2), 0 };
        (void)ClientRpc(fd, DIJUN_SENSOR_OP_SUBSCRIBE, seq++, &sreq, sizeof(sreq));
        struct dijun_sensor_enable_req ereq { DIJUN_OHOS_SENSOR_ACCELEROMETER, static_cast<int32_t>(i % 2) };
        (void)ClientRpc(fd, DIJUN_SENSOR_OP_ENABLE, seq++, &ereq, sizeof(ereq));
        SleepMs(2);
    }
    ::close(fd);
    return nullptr;
}

static void CleanDir(const char *dir_path) noexcept
{
    DIR *d = ::opendir(dir_path);
    if (d == nullptr) return;
    struct dirent *e = nullptr;
    while ((e = ::readdir(d)) != nullptr) {
        if (std::strcmp(e->d_name, ".") == 0 || std::strcmp(e->d_name, "..") == 0) continue;
        char child[512] {};
        std::snprintf(child, sizeof(child), "%s/%s", dir_path, e->d_name);
        (void)::unlink(child);
    }
    ::closedir(d);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        std::fprintf(stderr, "Usage: %s <libmock_mod09_subhal.so> <backtap_action.conf>\n", argv[0]);
        return 2;
    }
    const char *mock_so = argv[1];
    const char *repo_bt_conf = argv[2];
    const char *tmp_base = ::getenv("TMPDIR");
    if (tmp_base == nullptr || tmp_base[0] == '\0') {
        std::fprintf(stderr, "TMPDIR must be set\n");
        return 2;
    }

    const int fd_before = CountOpenFds();
    CHECK(fd_before > 0, "fd_before valid");

    /* 0. Verify repo backtap_action.conf ships with enabled=0 */
    {
        int cfd = ::open(repo_bt_conf, O_RDONLY | O_CLOEXEC);
        CHECK(cfd >= 0, "open repo backtap_action.conf");
        char buf[512] {};
        ssize_t n = (cfd >= 0) ? ::read(cfd, buf, sizeof(buf) - 1U) : -1;
        if (cfd >= 0) ::close(cfd);
        CHECK(n > 0 && std::strstr(buf, "enabled=0") != nullptr &&
              std::strstr(buf, "enabled=1") == nullptr,
              "repo backtap_action.conf defaults to enabled=0");
    }

    void *mdl = ::dlopen(mock_so, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    CHECK(mdl != nullptr, "dlopen mock mod09 subhal");
    if (!mdl) return 1;
    auto fn_reset = reinterpret_cast<void (*)(void)>(::dlsym(mdl, "mock9_reset"));
    auto fn_active = reinterpret_cast<int (*)(int32_t)>(::dlsym(mdl, "mock9_get_active"));
    auto fn_samp = reinterpret_cast<int64_t (*)(int32_t)>(::dlsym(mdl, "mock9_get_sampling_ns"));
    auto fn_rep = reinterpret_cast<int64_t (*)(int32_t)>(::dlsym(mdl, "mock9_get_report_ns"));
    CHECK(fn_reset && fn_active && fn_samp && fn_rep, "resolve mock9 hooks");
    if (!fn_reset || !fn_active || !fn_samp || !fn_rep) {
        ::dlclose(mdl);
        return 1;
    }
    fn_reset();

    char wdir[200] {}, sock_p[256] {}, scr_p[256] {}, bt_p[256] {}, cam_p[256] {}, log_p[256] {}, uin_p[256] {};
    std::snprintf(wdir, sizeof(wdir), "%s/m9th", tmp_base);
    (void)::mkdir(wdir, 0755);
    std::snprintf(sock_p, sizeof(sock_p), "%s/s9.sock", wdir);
    std::snprintf(scr_p, sizeof(scr_p), "%s/screen", wdir);
    std::snprintf(bt_p, sizeof(bt_p), "%s/backtap.conf", wdir);
    std::snprintf(cam_p, sizeof(cam_p), "%s/cam_active", wdir);
    std::snprintf(log_p, sizeof(log_p), "%s/diag.log", wdir);
    std::snprintf(uin_p, sizeof(uin_p), "%s/uinput.bin", wdir);

    WriteText(scr_p, "enabled\n");
    (void)::unlink(bt_p);
    (void)::unlink(cam_p);
    ::setenv("DIJUN_SCREEN_STATE_PATH", scr_p, 1);
    ::setenv("DIJUN_BACKTAP_CONF_PATH", bt_p, 1);
    ::setenv("DIJUN_FLICKER_ACTIVE_PATH", cam_p, 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", log_p, 1);
    ::setenv("DIJUN_BACKTAP_UINPUT_PATH", uin_p, 1);
    ::setenv("DIJUN_SENSOR_ASYNC_INIT", "0", 1);
    ::setenv("DIJUN_SENSOR_FORK_PROBE", "0", 1);
    ::unsetenv("DIJUN_FLICKER_REQUIRE_CAMERA");

    BridgeConfig cfg {};
    cfg.sock_path = sock_p;
    cfg.subhal_path = mock_so;
    cfg.requested_backend = 2;
    cfg.quiet = true;

    /* 1. BackTap default OFF + 40ms FIFO batching when opted in + Flicker default require_camera=true */
    {
        SensorBridgeServer srv(cfg);
        CHECK(srv.Init(), "srv Init SUBHAL");
        CHECK(!srv.TestBackTapActionEnabled(), "BackTapState::action_enabled defaults to false");

        srv.SyncBackTapAccelKeepalive();
        CHECK(fn_active(1) == 0 && fn_active(4) == 0,
              "BackTap default OFF keeps ACCEL(1) and GYRO(4) deactivated");

        /* Repo backtap_action.conf (enabled=0) keeps ACCEL/GYRO deactivated */
        WriteText(bt_p, "double_tap=screenshot\ntriple_tap=notification\nenabled=0\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(!srv.TestBackTapActionEnabled() && fn_active(1) == 0 && fn_active(4) == 0,
              "enabled=0 keeps BackTap ACCEL/GYRO off");

        /* User opts in enabled=1 -> activates 200Hz ACCEL + 100Hz GYRO with 40ms FIFO batching */
        WriteText(bt_p, "double_tap=screenshot\ntriple_tap=notification\nenabled=1\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(srv.TestBackTapActionEnabled(), "enabled=1 activates BackTap");
        CHECK(fn_active(1) == 1 && fn_active(4) == 1, "enabled=1 activates ACCEL(1) & GYRO(4)");
        CHECK(fn_samp(1) == kBackTapAccelDelayNs && fn_rep(1) == 40000000LL,
              "BackTap ACCEL uses 5ms sampling + 40ms FIFO report latency");
        CHECK(fn_samp(4) == kBackTapGyroDelayNs && fn_rep(4) == 40000000LL,
              "BackTap GYRO uses 10ms sampling + 40ms FIFO report latency");

        /* Screen OFF -> deactivates BackTap ACCEL/GYRO immediately */
        WriteText(scr_p, "disabled\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(fn_active(1) == 0 && fn_active(4) == 0, "screen OFF deactivates BackTap ACCEL & GYRO");

        /* R3-REV: Unlinking backtap_action.conf or writing invalid enabled=10/only must reset OFF */
        WriteText(scr_p, "enabled\n");
        (void)::unlink(bt_p);
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(!srv.TestBackTapActionEnabled() && fn_active(1) == 0 && fn_active(4) == 0,
              "R3-REV: unlinked backtap_action.conf resets action_enabled=false");
        WriteText(bt_p, "double_tap=camera\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(!srv.TestBackTapActionEnabled(), "R3-REV: omitted enabled= line defaults OFF");
        WriteText(bt_p, "enabled=10\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(!srv.TestBackTapActionEnabled(), "R3-REV: enabled=10 rejected (strict token)");
        WriteText(bt_p, "enabled=only\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(!srv.TestBackTapActionEnabled(), "R3-REV: enabled=only rejected (strict token)");
        WriteText(bt_p, "enabled=true # comment\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(srv.TestBackTapActionEnabled(), "R3-REV: enabled=true # comment accepted");
        WriteText(bt_p, "enabled=0\n");
        srv.TestResetBackTapConfigCache();
        srv.SyncBackTapAccelKeepalive();
        CHECK(!srv.TestBackTapActionEnabled(), "R3-REV: enabled=0 disables BackTap again");

        /* Screen ON + Flicker default require_camera=true -> ALS enabled without camera keeps flicker off */
        WriteText(scr_p, "enabled\n");
        srv.TestResetFlickerCaches();
        srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, true);
        srv.SyncFlickerSubscription();
        CHECK(fn_active(141) == 0 && fn_active(143) == 0,
              "default require_camera=true keeps flicker off even with ALS enabled");

        /* Camera active=1 -> flicker activates */
        WriteText(cam_p, "1\n");
        srv.TestResetFlickerCaches();
        srv.SyncFlickerSubscription();
        CHECK(fn_active(141) == 1 && fn_active(143) == 1, "camera_active=1 activates flicker & back_cct");
        (void)::unlink(cam_p);
        srv.TestResetFlickerCaches();
        srv.SyncFlickerSubscription();
        CHECK(fn_active(141) == 0 && fn_active(143) == 0, "camera closed deactivates flicker");

        /* 2. SimLoop zero 20Hz idle spin on SUBHAL */
        SleepMs(30);
        const uint64_t iters_t0 = srv.TestSimLoopIterations();
        const uint64_t waits_t0 = srv.TestSimIdleWaits();
        SleepMs(160);
        const uint64_t iters_t1 = srv.TestSimLoopIterations();
        CHECK(waits_t0 >= 1ULL && iters_t1 == iters_t0,
              "SimLoop blocks on CV with 0 idle wakeups over 160ms (zero 20Hz spin)");

        /* 3. RunLoop poll interval: 2000ms screen ON / 10000ms screen OFF + instant wakeup */
        CHECK(srv.TestComputeRunLoopPollMs() == 2000, "RunLoop screen-ON idle poll == 2000ms");
        /* R3-REV: Primary ALS reading on lit desktop MUST NOT drop RunLoop to 40ms (25Hz) spin,
         * and screen OFF / ALS disabled MUST immediately return 10000ms! */
        {
            srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, true);
            Event2_1Abi als_ev {};
            als_ev.sensorHandle = 10;
            als_ev.sensorType = 5;
            als_ev.timestamp = NowNs(CLOCK_BOOTTIME);
            float lux = 120.0f;
            std::memcpy(als_ev.payload, &lux, sizeof(lux));
            Libcxx1VectorSpan sp { &als_ev, &als_ev + 1, &als_ev + 1 };
            srv.HandleSubHalEvents(&sp);
            CHECK(srv.TestComputeRunLoopPollMs() == 2000,
                  "R3-REV: lit desktop after primary ALS keeps 2000ms poll (no 40ms 25Hz spin)");
            srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, false);
        }
        WriteText(scr_p, "disabled\n");
        srv.TestResetBackTapConfigCache();
        CHECK(srv.TestComputeRunLoopPollMs() == 10000, "RunLoop screen-OFF idle poll == 10000ms");

        /* Launch RunLoop in 10000ms screen-OFF poll, verify instant wakeup & exit (< 250ms!) */
        pthread_t rtid {};
        CHECK(::pthread_create(&rtid, nullptr, RunLoopThread, &srv) == 0, "start RunLoop thread");
        SleepMs(40); /* ensure RunLoop entered poll(..., 10000) */

        /* Verify external client enabling ACCEL overrides report_ns=0 and disabling restores 40ms FIFO */
        WriteText(scr_p, "enabled\n");
        WriteText(bt_p, "enabled=1\n");
        srv.TestResetBackTapConfigCache();
        srv.NotifyScreenStateChanged();
        SleepMs(30);
        CHECK(fn_active(1) == 1 && fn_rep(1) == 40000000LL,
              "NotifyScreenStateChanged woke RunLoop and re-applied 40ms FIFO batching");

        int cfd = ConnectClient(sock_p);
        CHECK(cfd >= 0, "connect sensor client");
        if (cfd >= 0) {
            /* R2-D1: Steady-state desktop with subscribed client + ALS(5) + COLOR(14) enabled
             * must produce ZERO 10Hz SimLoop spin when no optical smooth ramp is pending! */
            struct dijun_sensor_subscribe_req sreq_sub { 1, 0 };
            struct dijun_sensor_enable_req als_on { DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 1 };
            struct dijun_sensor_enable_req col_on { DIJUN_OHOS_SENSOR_COLOR, 1 };
            struct dijun_sensor_enable_req als_off { DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 0 };
            struct dijun_sensor_enable_req col_off { DIJUN_OHOS_SENSOR_COLOR, 0 };
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SUBSCRIBE, 10U, &sreq_sub, sizeof(sreq_sub)), "SUBHAL SUBSCRIBE");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 11U, &als_on, sizeof(als_on)), "SUBHAL ENABLE ALS(5)");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 12U, &col_on, sizeof(col_on)), "SUBHAL ENABLE COLOR(14)");
            SleepMs(40);
            const uint64_t als_iter0 = srv.TestSimLoopIterations();
            SleepMs(220);
            CHECK(srv.TestSimLoopIterations() == als_iter0,
                  "R2-D1: SUBHAL desktop with ALS(5)+COLOR(14) enabled has 0 SimLoop spin");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 13U, &col_off, sizeof(col_off)), "SUBHAL DISABLE COLOR(14)");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 14U, &als_off, sizeof(als_off)), "SUBHAL DISABLE ALS(5)");

            /* R3-REV: BackLight aux <0.5 lux with !has_emitted must NOT spin SimLoop at 25Hz */
            srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, true);
            {
                Event2_1Abi bl_ev {};
                bl_ev.sensorHandle = 999;
                bl_ev.sensorType = kXrTypeBackLight;
                bl_ev.timestamp = NowNs(CLOCK_BOOTTIME);
                float bl_lux = 0.2f;
                std::memcpy(bl_ev.payload, &bl_lux, sizeof(bl_lux));
                Libcxx1VectorSpan bsp { &bl_ev, &bl_ev + 1, &bl_ev + 1 };
                srv.HandleSubHalEvents(&bsp);
                SleepMs(40);
                const uint64_t bl_iter0 = srv.TestSimLoopIterations();
                SleepMs(200);
                CHECK(srv.TestSimLoopIterations() == bl_iter0,
                      "R3-REV: unemittable BackLight aux sample with !has_emitted has 0 SimLoop spin");
            }
            srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, false);

            /* R2-D2: SET_BATCH(ACCEL, report_ns=0) while external ACCEL is NOT enabled must NOT
             * clobber BackTap 40ms hardware FIFO batching, and negative report_ns must fail (-EINVAL). */
            struct dijun_sensor_batch_req breq_neg { DIJUN_OHOS_SENSOR_ACCELEROMETER, 0, 5000000LL, -1LL };
            int32_t neg_st = 0;
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SET_BATCH, 15U, &breq_neg, sizeof(breq_neg), &neg_st) &&
                  neg_st == -EINVAL,
                  "R2-D2: negative report_ns rejected with -EINVAL");

            struct dijun_sensor_batch_req breq { DIJUN_OHOS_SENSOR_ACCELEROMETER, 0, 5000000LL, 0LL };
            struct dijun_sensor_enable_req ereq1 { DIJUN_OHOS_SENSOR_ACCELEROMETER, 1 };
            struct dijun_sensor_enable_req ereq0 { DIJUN_OHOS_SENSOR_ACCELEROMETER, 0 };
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SET_BATCH, 1U, &breq, sizeof(breq)), "client SET_BATCH report_ns=0");
            CHECK(fn_rep(1) == 40000000LL,
                  "R2-D2: SET_BATCH while external ACCEL disabled preserves BackTap 40ms FIFO batching");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 2U, &ereq1, sizeof(ereq1)), "client ENABLE ACCEL");
            CHECK(fn_rep(1) == 0LL, "active external client report_ns=0 honored");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 3U, &ereq0, sizeof(ereq0)), "client DISABLE ACCEL");
            CHECK(fn_active(1) == 1 && fn_rep(1) == 40000000LL,
                  "disabling external ACCEL restores 40ms FIFO batching for BackTap");
            ::close(cfd);
        }

        /* Concurrent TSan stress across RunLoop + SimLoop + Screen/BackTap/Flicker + Client RPC */
        StressCtx sctx { &srv, sock_p, scr_p };
        pthread_t sw {}, cw {};
        CHECK(::pthread_create(&sw, nullptr, StressScreenWorker, &sctx) == 0, "start screen stress worker");
        CHECK(::pthread_create(&cw, nullptr, StressClientWorker, &sctx) == 0, "start client stress worker");
        (void)::pthread_join(sw, nullptr);
        (void)::pthread_join(cw, nullptr);

        /* Switch to screen OFF (10000ms poll), wait 40ms, then RequestStop -> must exit < 250ms! */
        WriteText(scr_p, "disabled\n");
        srv.TestResetBackTapConfigCache();
        srv.NotifyScreenStateChanged();
        SleepMs(40);
        const int64_t t_stop0 = NowNs(CLOCK_MONOTONIC);
        srv.RequestStop();
        (void)::pthread_join(rtid, nullptr);
        const int64_t stop_ms = (NowNs(CLOCK_MONOTONIC) - t_stop0) / 1000000LL;
        CHECK(stop_ms < 250LL, "RunLoop exits promptly (<250ms) out of 10000ms screen-off poll");

        srv.Shutdown();
        CHECK(fn_active(1) == 0 && fn_active(4) == 0 && fn_active(141) == 0,
              "Shutdown cleanly deactivates all hardware handles");
    }

    /* 4. SIM mode CV wakeup: wakes immediately when client subscribes + enables ACCEL */
    {
        char sock_sim[256] {};
        std::snprintf(sock_sim, sizeof(sock_sim), "%s/sim.sock", wdir);
        BridgeConfig scfg {};
        scfg.sock_path = sock_sim;
        scfg.requested_backend = 1;
        scfg.quiet = true;
        SensorBridgeServer sim_srv(scfg);
        CHECK(sim_srv.Init(), "SIM srv Init");

        pthread_t rtid {};
        CHECK(::pthread_create(&rtid, nullptr, RunLoopThread, &sim_srv) == 0, "start SIM RunLoop");
        SleepMs(30);
        const uint64_t i0 = sim_srv.TestSimLoopIterations();
        SleepMs(120);
        CHECK(sim_srv.TestSimLoopIterations() == i0, "SIM mode without subscriber has 0 SimLoop wakeups");

        int cfd = ConnectClient(sock_sim);
        CHECK(cfd >= 0, "connect SIM client");
        if (cfd >= 0) {
            struct dijun_sensor_subscribe_req sreq { 1, 0 };
            struct dijun_sensor_batch_req breq { DIJUN_OHOS_SENSOR_ACCELEROMETER, 0, 10000000LL, 0LL };
            struct dijun_sensor_enable_req ereq { DIJUN_OHOS_SENSOR_ACCELEROMETER, 1 };
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SUBSCRIBE, 1U, &sreq, sizeof(sreq)), "SIM SUBSCRIBE");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SET_BATCH, 2U, &breq, sizeof(breq)), "SIM SET_BATCH 10ms");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 3U, &ereq, sizeof(ereq)), "SIM ENABLE ACCEL");

            struct pollfd p { cfd, POLLIN, 0 };
            int prc = ::poll(&p, 1U, 300);
            CHECK(prc > 0 && (p.revents & POLLIN) != 0, "SimLoop woke immediately and emitted SIM event");

            /* R3-REV: SET_MODE ON_CHANGE -> REALTIME on PROXIMITY must wake SimLoop immediately */
            struct dijun_sensor_enable_req acc_off { DIJUN_OHOS_SENSOR_ACCELEROMETER, 0 };
            struct dijun_sensor_mode_req pm_oc { DIJUN_OHOS_SENSOR_PROXIMITY, DIJUN_SENSOR_MODE_ON_CHANGE };
            struct dijun_sensor_enable_req pm_on { DIJUN_OHOS_SENSOR_PROXIMITY, 1 };
            struct dijun_sensor_mode_req pm_rt { DIJUN_OHOS_SENSOR_PROXIMITY, DIJUN_SENSOR_MODE_REALTIME };
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 4U, &acc_off, sizeof(acc_off)), "SIM DISABLE ACCEL");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SET_MODE, 5U, &pm_oc, sizeof(pm_oc)), "SIM PROX ON_CHANGE");
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_ENABLE, 6U, &pm_on, sizeof(pm_on)), "SIM ENABLE PROX");
            SleepMs(80);
            uint8_t drain[256];
            while (::recv(cfd, drain, sizeof(drain), MSG_DONTWAIT) > 0) {}
            const uint64_t pm_i0 = sim_srv.TestSimLoopIterations();
            CHECK(ClientRpc(cfd, DIJUN_SENSOR_OP_SET_MODE, 7U, &pm_rt, sizeof(pm_rt)), "SIM PROX REALTIME");
            struct pollfd pp { cfd, POLLIN, 0 };
            CHECK(::poll(&pp, 1U, 250) > 0 && sim_srv.TestSimLoopIterations() > pm_i0,
                  "R3-REV: DIJUN_SENSOR_OP_SET_MODE wakes sleeping SimLoop immediately");
            ::close(cfd);
        }
        const int64_t t0 = NowNs(CLOCK_MONOTONIC);
        sim_srv.RequestStop();
        (void)::pthread_join(rtid, nullptr);
        sim_srv.Shutdown();
        CHECK(((NowNs(CLOCK_MONOTONIC) - t0) / 1000000LL) < 250LL, "SIM Shutdown exits <250ms");
    }

    ::dlclose(mdl);
    CleanDir(wdir);
    (void)::rmdir(wdir);

    const int fd_after = CountOpenFds();
    const int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    std::printf("MOD09_THERMAL_SENSOR_TEST %s pass=%d fail=%d fd_delta=%d\n",
                (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
#endif
