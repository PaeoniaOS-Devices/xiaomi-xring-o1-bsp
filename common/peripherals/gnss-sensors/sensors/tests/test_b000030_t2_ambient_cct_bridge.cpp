// SPDX-License-Identifier: Apache-2.0
// test_b000030_t2_ambient_cct_bridge.cpp - 3-Mode Host Suite (Normal / ASan+UBSan+LSan / TSan)
// for b000030 Track-2 Sidecar ambient CCT publisher in dijun_sensor_bridge.cpp.

#if defined(B30_BUILD_MOCK_SUBHAL_SO)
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

static std::atomic<int> g_act_calls[256] {};
static std::atomic<int> g_active[256] {};
static std::atomic<int> g_omit_front_cct {0};

static HidlReturnVoid SoGetSensorsList21(void *, const Libcxx1FuncSensorList &cb) noexcept
{
    auto mkstr = [](const char *s) -> HidlStringAbi {
        return HidlStringAbi {s, static_cast<uint32_t>(std::strlen(s)), false, {0, 0, 0}};
    };
    static SensorInfo2_1Abi s_list[3] {};
    uint32_t cnt = 0U;

    s_list[cnt] = SensorInfo2_1Abi {};
    s_list[cnt].sensorHandle = 10; s_list[cnt].name = mkstr("tcs3720 als"); s_list[cnt].vendor = mkstr("ams");
    s_list[cnt].type = 5; s_list[cnt].typeAsString = mkstr("android.sensor.light");
    s_list[cnt].maxRange = 65535.0f; s_list[cnt].minDelay = 20000; s_list[cnt].maxDelay = 1000000; s_list[cnt].flags = 0U;
    cnt++;

    if (g_omit_front_cct.load(std::memory_order_acquire) == 0) {
        s_list[cnt] = SensorInfo2_1Abi {};
        s_list[cnt].sensorHandle = 150; s_list[cnt].name = mkstr("tcs3720 cct"); s_list[cnt].vendor = mkstr("ams");
        s_list[cnt].type = 33171088; s_list[cnt].typeAsString = mkstr("xiaomi.sensor.cct");
        s_list[cnt].maxRange = 25000.0f; s_list[cnt].minDelay = 50000; s_list[cnt].maxDelay = 1000000; s_list[cnt].flags = 0U;
        cnt++;
    }

    s_list[cnt] = SensorInfo2_1Abi {};
    s_list[cnt].sensorHandle = 151; s_list[cnt].name = mkstr("sip2326 back_cct"); s_list[cnt].vendor = mkstr("sip");
    s_list[cnt].type = 33171058; s_list[cnt].typeAsString = mkstr("xiaomi.sensor.back_cct");
    s_list[cnt].maxRange = 25000.0f; s_list[cnt].minDelay = 50000; s_list[cnt].maxDelay = 1000000; s_list[cnt].flags = 0U;
    cnt++;

    HidlVecAbi<SensorInfo2_1Abi> vec {s_list, cnt, false, {0, 0, 0}};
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
        g_act_calls[handle].fetch_add(1, std::memory_order_relaxed);
        g_active[handle].store(enabled ? 1 : 0, std::memory_order_release);
    }
    return HidlReturnResult{};
}

static HidlReturnResult SoBatch(void *, int32_t, int64_t, int64_t) noexcept { return HidlReturnResult{}; }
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
void mock_cct_subhal_reset(int omit_front)
{
    for (int i = 0; i < 256; ++i) {
        g_act_calls[i].store(0, std::memory_order_relaxed);
        g_active[i].store(0, std::memory_order_release);
    }
    g_omit_front_cct.store(omit_front, std::memory_order_release);
}

extern "C" __attribute__((visibility("default")))
int mock_cct_subhal_is_active(int32_t h)
{
    return (h >= 0 && h < 256) ? g_active[h].load(std::memory_order_acquire) : 0;
}

extern "C" __attribute__((visibility("default")))
int mock_cct_subhal_act_calls(int32_t h)
{
    return (h >= 0 && h < 256) ? g_act_calls[h].load(std::memory_order_relaxed) : 0;
}

#else

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define DIJUN_HOST_TEST 1
#include "../src/dijun_sensor_bridge.cpp"

#include <cmath>
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <string>

static int g_pass = 0;
static int g_fail = 0;

static void Check(bool cond, const char *desc)
{
    if (cond) {
        g_pass++;
        std::printf("[PASS] %s\n", desc);
    } else {
        g_fail++;
        std::printf("[FAIL] %s\n", desc);
    }
}

static int CountOpenFds()
{
    DIR *dp = ::opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    while (::readdir(dp) != nullptr) cnt++;
    ::closedir(dp);
    return cnt - 3;
}

static void WriteFile(const std::string &path, const std::string &content)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)::write(fd, content.data(), content.size());
        ::close(fd);
    }
}

static std::string ReadFile(const std::string &path)
{
    std::string out;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return out;
    char buf[512];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) out.append(buf, static_cast<size_t>(n));
    ::close(fd);
    return out;
}

static bool DirHasTmp(const std::string &dir)
{
    DIR *dp = ::opendir(dir.c_str());
    if (!dp) return false;
    bool found = false;
    struct dirent *de;
    while ((de = ::readdir(dp)) != nullptr) {
        if (std::strstr(de->d_name, ".tmp.") != nullptr) {
            found = true;
            break;
        }
    }
    ::closedir(dp);
    return found;
}

struct BridgeStressArg {
    SensorBridgeServer *srv;
    int tid;
};

static void *StressWorker(void *arg)
{
    auto *a = static_cast<BridgeStressArg *>(arg);
    for (int i = 0; i < 20; ++i) {
        Event2_1Abi ev {};
        ev.timestamp = static_cast<int64_t>(1000000000LL + (a->tid * 100 + i) * 10000000LL);
        ev.sensorHandle = 150;
        ev.sensorType = kXrTypeCct;
        float vals[2] = { 3200.0f + static_cast<float>((i * 250) % 4500), 100.0f };
        std::memcpy(ev.payload, vals, sizeof(vals));
        a->srv->TestFeedSubHalEvent(ev);
        a->srv->TestSyncAmbientCctSubscription();
    }
    return nullptr;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <mock_subhal.so>\n", argv[0]);
        return 2;
    }
    const char *mock_so_path = argv[1];
    int fd_before = CountOpenFds();

    char tmpl[] = "/tmp/b30_t2_cct_bridge_XXXXXX";
    char *root_c = ::mkdtemp(tmpl);
    Check(root_c != nullptr, "Setup: mkdtemp");
    if (!root_c) return 1;
    std::string root(root_c);
    std::string bl_path = root + "/brightness";
    std::string pol_path = root + "/mi_disp_policy.conf";
    std::string state_path = root + "/ambient_cct.state";
    std::string sock_path = root + "/sensor.sock";
    WriteFile(bl_path, "2400\n");

    /* 1. Pure value clamp & smooth + atomic writer safety */
    {
        Check(ClampAndSmoothAmbientCctK(NAN, false, 0U) == 0U &&
              ClampAndSmoothAmbientCctK(INFINITY, false, 0U) == 0U &&
              ClampAndSmoothAmbientCctK(0.0f, false, 0U) == 0U &&
              ClampAndSmoothAmbientCctK(500.0f, false, 0U) == 0U &&
              ClampAndSmoothAmbientCctK(30000.0f, false, 0U) == 0U,
              "C1: invalid/NaN/OOB raw CCT rejected fail-closed");
        Check(ClampAndSmoothAmbientCctK(1800.0f, false, 0U) == 2500U &&
              ClampAndSmoothAmbientCctK(10000.0f, false, 0U) == 8500U &&
              ClampAndSmoothAmbientCctK(4800.0f, false, 0U) == 4800U,
              "C2: raw CCT clamped accurately to [2500..8500] K");
        Check(ClampAndSmoothAmbientCctK(4810.0f, true, 4800U) == 4800U &&
              ClampAndSmoothAmbientCctK(8000.0f, true, 4800U) == 5050U &&
              ClampAndSmoothAmbientCctK(2500.0f, true, 4800U) == 4550U,
              "C3: smoothing enforces 25K deadzone and <=250K per-step clamp");

        char payload[kAmbientCctMaxPayloadBytes] {};
        size_t n = FormatAmbientCctStatePayload(5120U, 240U, 999999ULL, payload);
        Check(n > 0U && std::strstr(payload, "valid=1\ncct_kelvin=5120\nlux=240\ntimestamp_ns=999999\n") != nullptr,
              "C4: FormatAmbientCctStatePayload emits exact key=value contract");

        Check(AtomicWriteAmbientCctFile(state_path.c_str(), payload, n, 1U),
              "C5: AtomicWriteAmbientCctFile succeeds");
        struct stat st {};
        Check(::stat(state_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0644 && !DirHasTmp(root),
              "C6: ambient_cct.state mode=0644 and zero leftover .tmp files");

        std::string victim = root + "/victim.txt";
        WriteFile(victim, "SAFE");
        ::unlink(state_path.c_str());
        (void)::symlink(victim.c_str(), state_path.c_str());
        Check(!AtomicWriteAmbientCctFile(state_path.c_str(), payload, n, 2U) &&
              ReadFile(victim) == "SAFE",
              "C7: AtomicWriteAmbientCctFile refuses symlink target");
        ::unlink(state_path.c_str());
        ::unlink(victim.c_str());
    }

    /* 2. Full SensorBridgeServer + dlopen mock SubHAL V2.1 lifecycle */
    void *dl = ::dlopen(mock_so_path, RTLD_NOW | RTLD_GLOBAL);
    Check(dl != nullptr, "Setup: dlopen mock subhal");
    using FnReset = void (*)(int);
    using FnIntH = int (*)(int32_t);
    auto fn_reset = reinterpret_cast<FnReset>(::dlsym(dl, "mock_cct_subhal_reset"));
    auto fn_active = reinterpret_cast<FnIntH>(::dlsym(dl, "mock_cct_subhal_is_active"));
    Check(fn_reset != nullptr && fn_active != nullptr, "Setup: resolve mock subhal symbols");

    ::setenv("DIJUN_SCREEN_STATE_PATH", bl_path.c_str(), 1);
    ::setenv("DIJUN_MI_DISP_POLICY_PATH", pol_path.c_str(), 1);
    ::setenv("DIJUN_AMBIENT_CCT_STATE_PATH", state_path.c_str(), 1);

    /* Case A: Front kXrTypeCct (150) present */
    if (fn_reset && fn_active) {
        fn_reset(0);
        WriteFile(pol_path, "truetone_enable=0\n");

        BridgeConfig cfg {};
        cfg.sock_path = sock_path.c_str();
        cfg.subhal_path = mock_so_path;
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        Check(srv.Init(), "B1: SensorBridgeServer Init with mock SubHAL");

        srv.TestResetAmbientCctPolicyCache();
        srv.TestSyncAmbientCctSubscription();
        Check(!srv.TestAmbientCctFrontActivated() && fn_active(150) == 0 && !srv.TestAmbientCctHasCommittedWrite(),
              "B2: truetone_enable=0 keeps front CCT deactivated (zero SensorHub wakeups)");

        /* Enable truetone_enable=1 + screen ON -> activates front CCT handle 150 */
        WriteFile(pol_path, "truetone_enable=1\n");
        srv.TestResetAmbientCctPolicyCache();
        srv.TestSyncAmbientCctSubscription();
        Check(srv.TestAmbientCctFrontActivated() && fn_active(150) == 1 && srv.TestIsHandleStillNeeded(150),
              "B3: truetone_enable=1 + screen ON activates front kXrTypeCct(150)");

        /* Feed real warm 3400K sample -> writes ambient_cct.state atomically */
        Event2_1Abi ev1 {};
        ev1.timestamp = 1000000000LL;
        ev1.sensorHandle = 150;
        ev1.sensorType = kXrTypeCct;
        float v1[2] = { 3400.0f, 180.0f };
        std::memcpy(ev1.payload, v1, sizeof(v1));
        srv.TestFeedSubHalEvent(ev1);
        std::string txt1 = ReadFile(state_path);
        Check(srv.TestAmbientCctHasCommittedWrite() &&
              srv.TestAmbientCctLastWrittenK() == 3400U &&
              txt1.find("valid=1\n") != std::string::npos &&
              txt1.find("cct_kelvin=3400\n") != std::string::npos,
              "B4: front CCT 3400K sample atomically committed to ambient_cct.state");

        /* Step toward 7000K after min write interval -> smoothly moves +250K to 3650K */
        srv.TestRewindAmbientCctWriteNs(500000000LL);
        Event2_1Abi ev2 {};
        ev2.timestamp = 2000000000LL;
        ev2.sensorHandle = 150;
        ev2.sensorType = kXrTypeCct;
        float v2[2] = { 7000.0f, 400.0f };
        std::memcpy(ev2.payload, v2, sizeof(v2));
        srv.TestFeedSubHalEvent(ev2);
        Check(srv.TestAmbientCctLastWrittenK() == 3650U,
              "B5: 3400K -> 7000K smoothly clamps +250K to 3650K");

        /* Proximity near -> deactivates CCT hardware */
        srv.TestSetProxNear(true);
        srv.TestSyncAmbientCctSubscription();
        Check(!srv.TestAmbientCctFrontActivated() && fn_active(150) == 0,
              "B6: prox_near=1 deactivates front CCT hardware");
        srv.TestSetProxNear(false);
        srv.TestResetAmbientCctPolicyCache();
        srv.TestSyncAmbientCctSubscription();
        Check(srv.TestAmbientCctFrontActivated() && fn_active(150) == 1,
              "B7: prox_near=0 re-activates front CCT hardware");

        /* Screen OFF -> deactivates CCT hardware */
        WriteFile(bl_path, "0\n");
        srv.TestResetAmbientCctPolicyCache();
        srv.TestSyncAmbientCctSubscription();
        Check(!srv.TestAmbientCctFrontActivated() && fn_active(150) == 0,
              "B8: screen OFF deactivates front CCT hardware (zero deep-sleep leak)");

        /* Restore screen ON and run TSan multi-threaded stress */
        WriteFile(bl_path, "2400\n");
        srv.TestResetAmbientCctPolicyCache();
        srv.TestSyncAmbientCctSubscription();
        pthread_t thrs[3];
        BridgeStressArg args[3];
        for (int i = 0; i < 3; ++i) {
            args[i] = { &srv, i };
            ::pthread_create(&thrs[i], nullptr, StressWorker, &args[i]);
        }
        for (int i = 0; i < 3; ++i) ::pthread_join(thrs[i], nullptr);
        Check(!DirHasTmp(root), "B9: TSan multi-thread CCT stress leaves zero .tmp files");

        srv.Shutdown();
        Check(fn_active(150) == 0, "B10: Shutdown deactivates front CCT cleanly");
    }

    /* Case B: Front CCT absent -> falls back cleanly to back_cct (151) */
    if (fn_reset && fn_active) {
        ::unlink(state_path.c_str());
        fn_reset(1);
        WriteFile(pol_path, "truetone_enable=1\n");
        WriteFile(bl_path, "2400\n");

        BridgeConfig cfg {};
        cfg.sock_path = sock_path.c_str();
        cfg.subhal_path = mock_so_path;
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        Check(srv.Init(), "B11: SensorBridgeServer Init without front CCT");
        srv.TestResetAmbientCctPolicyCache();
        srv.TestSyncAmbientCctSubscription();
        Check(!srv.TestAmbientCctFrontActivated() &&
              srv.TestAmbientCctBackActivated() && fn_active(151) == 1,
              "B12: missing front CCT falls back to back_cct(151)");

        Event2_1Abi bev {};
        bev.timestamp = 3000000000LL;
        bev.sensorHandle = 151;
        bev.sensorType = kXrTypeBackCct;
        float bv[2] = { 5600.0f, 0.0f };
        std::memcpy(bev.payload, bv, sizeof(bv));
        srv.TestFeedSubHalEvent(bev);
        Check(srv.TestAmbientCctLastWrittenK() == 5600U &&
              ReadFile(state_path).find("cct_kelvin=5600\n") != std::string::npos,
              "B13: back_cct fallback commits 5600K to ambient_cct.state");
        srv.Shutdown();
        Check(fn_active(151) == 0, "B14: Shutdown deactivates back_cct fallback cleanly");
    }

    if (dl) ::dlclose(dl);
    ::unlink(bl_path.c_str());
    ::unlink(pol_path.c_str());
    ::unlink(state_path.c_str());
    ::unlink(sock_path.c_str());
    ::rmdir(root.c_str());

    int fd_after = CountOpenFds();
    Check(fd_before == fd_after, "Cleanup: zero fd leak (fd_delta == 0)");
    std::printf("B000030_T2_AMBIENT_CCT_BRIDGE: pass=%d fail=%d fd_delta=%d\n",
                g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
#endif
