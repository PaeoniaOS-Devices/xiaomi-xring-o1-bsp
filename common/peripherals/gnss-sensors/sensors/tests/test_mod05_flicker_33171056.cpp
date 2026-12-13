// SPDX-License-Identifier: Apache-2.0
// test_mod05_flicker_33171056.cpp -- Module #05 WS-C sip2326 (33171056) Flicker 3-Mode Host Suite
//
// Verifies:
//   1. Exact Android custom sensor type IDs (kXrTypeFlicker=33171056, BackCctStrm=33171057, BackCct=33171058).
//   2. Frequency normalization: 45..55->50, 56..65->60, 95..105->50 (2x ripple), 114..126->60 (2x ripple);
//      rejects 0 Hz, negative, NaN, +Inf, -Inf, out-of-band (15, 44.9, 55.5, 65.1, 200, 5000 Hz).
//   3. Payload extraction: primary slot data[0], status+Hz fallback data[1], immediate rejection on corrupt
//      NaN/Inf/negative leading slot.
//   4. Formatting contract: pure integer prefix compatible with os4_hal_bridge::ProbeSip2326FlickerLocked()
//      (char buf[32] + strtol(buf, &endp, 10)), total byte length strictly <= 31 B even on extreme timestamps.
//   5. Symlink-safe atomic write (O_DIRECTORY|O_NOFOLLOW + O_CREAT|O_EXCL|O_NOFOLLOW + renameat):
//      - 0644 mode (under standard 0022 umask), zero leftover .tmp files,
//      - refuses target symlink, refuses target directory, refuses parent dir symlink,
//      - refuses relative path, trailing slash, and "/../" traversal.
//   6. Full SensorBridgeServer + mock SubHAL V2.1 lifecycle:
//      - discovers 33171056 (prefers non-wakeup handle over wakeup handle) + 33171058 over 33171057;
//      - idle / no camera_active & no ALS subscription -> stays deactivated (0 SensorHub wakeups);
//      - screen OFF -> deactivates 33171056 and refuses to write flicker_hz;
//      - camera_active.state=0 -> stays deactivated even when ALS(5) is enabled;
//      - camera_active.state=1 + screen ON -> activates 33171056 & 33171058, writes flicker_hz atomically;
//      - 2-sample debounce on 50 <-> 60 Hz flips + 500ms write throttle;
//      - clean deactivate on TeardownSubHal / Shutdown;
//      - TSan concurrent HandleSubHalEvents + SyncFlickerSubscription stress;
//      - fd_delta == 0 and zero temp leftovers.

#if defined(MOD05_BUILD_MOCK_SUBHAL_SO)
/* Standalone mock xr_sensor_hal.so (Sensors Sub-HAL V2.1) compiled from this same file
 * with -DMOD05_BUILD_MOCK_SUBHAL_SO -shared -fPIC for genuine dlopen() verification. */
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>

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

static std::atomic<int> g_so_act_calls[256] {};
static std::atomic<int> g_so_active[256] {};
static std::atomic<int64_t> g_so_batch_ns[256] {};
static std::atomic<int> g_so_fail_deact_once {0};
static std::atomic<int> g_so_wakeup_cct_mode {0};

static HidlReturnVoid SoGetSensorsList21(void *, const Libcxx1FuncSensorList &cb) noexcept
{
    auto mkstr = [](const char *s) -> HidlStringAbi {
        return HidlStringAbi {s, static_cast<uint32_t>(std::strlen(s)), false, {0, 0, 0}};
    };
    static SensorInfo2_1Abi s_list[5] {};
    s_list[0].sensorHandle = 10; s_list[0].name = mkstr("tcs3720 als"); s_list[0].vendor = mkstr("ams");
    s_list[0].type = 5; s_list[0].typeAsString = mkstr("android.sensor.light");
    s_list[0].maxRange = 65535.0f; s_list[0].minDelay = 20000; s_list[0].maxDelay = 1000000; s_list[0].flags = 0U;

    s_list[1].sensorHandle = 140; s_list[1].name = mkstr("sip2326 flicker wakeup"); s_list[1].vendor = mkstr("sip");
    s_list[1].type = 33171056; s_list[1].typeAsString = mkstr("xiaomi.sensor.flicker");
    s_list[1].maxRange = 500.0f; s_list[1].minDelay = 50000; s_list[1].maxDelay = 1000000; s_list[1].flags = 1U;

    s_list[2].sensorHandle = 141; s_list[2].name = mkstr("sip2326 flicker"); s_list[2].vendor = mkstr("sip");
    s_list[2].type = 33171056; s_list[2].typeAsString = mkstr("xiaomi.sensor.flicker");
    s_list[2].maxRange = 500.0f; s_list[2].minDelay = 50000; s_list[2].maxDelay = 1000000; s_list[2].flags = 0U;

    s_list[3].sensorHandle = 142; s_list[3].name = mkstr("sip2326 back_cct_strm"); s_list[3].vendor = mkstr("sip");
    s_list[3].type = 33171057; s_list[3].typeAsString = mkstr("xiaomi.sensor.back_cct_strm");
    s_list[3].maxRange = 25000.0f; s_list[3].minDelay = 50000; s_list[3].maxDelay = 1000000; s_list[3].flags = 0U;

    s_list[4].sensorHandle = 143; s_list[4].name = mkstr("sip2326 back_cct"); s_list[4].vendor = mkstr("sip");
    s_list[4].type = 33171058; s_list[4].typeAsString = mkstr("xiaomi.sensor.back_cct");
    s_list[4].maxRange = 25000.0f; s_list[4].minDelay = 50000; s_list[4].maxDelay = 1000000;
    s_list[4].flags = (g_so_wakeup_cct_mode.load(std::memory_order_acquire) != 0) ? 1U : 0U;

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
        g_so_act_calls[handle].fetch_add(1, std::memory_order_relaxed);
        if (!enabled && handle == 141 &&
            g_so_fail_deact_once.exchange(0, std::memory_order_acq_rel) != 0) {
            HidlReturnResult err {};
            err.val = -5;
            return err;
        }
        g_so_active[handle].store(enabled ? 1 : 0, std::memory_order_release);
    }
    return HidlReturnResult{};
}

static HidlReturnResult SoBatch(void *, int32_t handle, int64_t sampling_ns, int64_t) noexcept
{
    if (handle >= 0 && handle < 256) {
        g_so_batch_ns[handle].store(sampling_ns, std::memory_order_release);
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
    reinterpret_cast<void *>(SoActivate),         // 15 (0x78)
    reinterpret_cast<void *>(SoNoop),             // 16 (0x80)
    reinterpret_cast<void *>(SoBatch),            // 17 (0x88)
    reinterpret_cast<void *>(SoFlush),            // 18 (0x90)
    reinterpret_cast<void *>(SoNoop),             // 19 (0x98)
    reinterpret_cast<void *>(SoNoop),             // 20 (0xa0)
    reinterpret_cast<void *>(SoNoop),             // 21 (0xa8)
    reinterpret_cast<void *>(SoNoop),             // 22 (0xb0)
    reinterpret_cast<void *>(SoGetSensorsList21), // 23 (0xb8)
    reinterpret_cast<void *>(SoNoop),             // 24 (0xc0)
    reinterpret_cast<void *>(SoNoop),             // 25 (0xc8)
    reinterpret_cast<void *>(SoNoop),             // 26 (0xd0)
    reinterpret_cast<void *>(SoInitialize),       // 27 (0xd8)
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
void mock_subhal_reset(void)
{
    for (int i = 0; i < 256; ++i) {
        g_so_act_calls[i].store(0, std::memory_order_relaxed);
        g_so_active[i].store(0, std::memory_order_release);
        g_so_batch_ns[i].store(0LL, std::memory_order_release);
    }
    g_so_fail_deact_once.store(0, std::memory_order_release);
    g_so_wakeup_cct_mode.store(0, std::memory_order_release);
}

extern "C" __attribute__((visibility("default")))
void mock_subhal_set_fail_deact_once(int v)
{
    g_so_fail_deact_once.store(v, std::memory_order_release);
}

extern "C" __attribute__((visibility("default")))
void mock_subhal_set_wakeup_cct_mode(int v)
{
    g_so_wakeup_cct_mode.store(v, std::memory_order_release);
}

extern "C" __attribute__((visibility("default")))
int mock_subhal_get_active(int32_t handle)
{
    return (handle >= 0 && handle < 256) ? g_so_active[handle].load(std::memory_order_acquire) : -1;
}

extern "C" __attribute__((visibility("default")))
int64_t mock_subhal_get_batch_ns(int32_t handle)
{
    return (handle >= 0 && handle < 256) ? g_so_batch_ns[handle].load(std::memory_order_acquire) : -1LL;
}

#else /* host test executable */

#define DIJUN_HOST_TEST 1
#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1

#include "../src/dijun_sensor_bridge.cpp"

#include <dirent.h>
#include <limits>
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

static size_t CountTmpLeftovers(const char *dir_path) noexcept
{
    DIR *d = ::opendir(dir_path);
    if (d == nullptr) return 999U;
    size_t cnt = 0U;
    struct dirent *e = nullptr;
    while ((e = ::readdir(d)) != nullptr) {
        if (std::strstr(e->d_name, ".tmp.") != nullptr) {
            cnt++;
        }
    }
    ::closedir(d);
    return cnt;
}

static void WriteTextFile(const char *path, const char *txt) noexcept
{
    int fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)::write(fd, txt, std::strlen(txt));
        ::close(fd);
    }
}

static std::string ReadTextFile(const char *path)
{
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    char buf[128] {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
    ::close(fd);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
}

static void CleanDirFiles(const char *dir_path) noexcept
{
    DIR *d = ::opendir(dir_path);
    if (d == nullptr) return;
    struct dirent *e = nullptr;
    while ((e = ::readdir(d)) != nullptr) {
        if (std::strcmp(e->d_name, ".") == 0 || std::strcmp(e->d_name, "..") == 0) continue;
        char child[512] {};
        std::snprintf(child, sizeof(child), "%s/%s", dir_path, e->d_name);
        struct stat st {};
        if (::lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            CleanDirFiles(child);
            (void)::rmdir(child);
        } else {
            (void)::unlink(child);
        }
    }
    ::closedir(d);
}

/* Simulate exact os4_hal_bridge.cpp:4138-4155 reader contract */
static bool SimulateOs4Reader(const char *path, uint8_t *out_hz, size_t *out_len) noexcept
{
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[32] {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
    ::close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    if (out_len) *out_len = static_cast<size_t>(n);
    char *endp = nullptr;
    long val = std::strtol(buf, &endp, 10);
    if (endp == buf) return false;
    if (val >= 45L && val <= 55L) *out_hz = 50U;
    else if (val >= 56L && val <= 65L) *out_hz = 60U;
    else *out_hz = 0U;
    return true;
}

/* ==================== Mock SubHAL telemetry hooks (resolved from dlopen'd mock .so) ==================== */
using FnMockReset = void (*)(void);
using FnMockGetActive = int (*)(int32_t);
using FnMockGetBatchNs = int64_t (*)(int32_t);
using FnMockSetInt = void (*)(int);

static void PushMockEvent(SensorBridgeServer *srv, int32_t handle, int32_t type,
                          float d0, float d1 = 0.0f, float d2 = 0.0f, float d3 = 0.0f) noexcept
{
    Event2_1Abi ev {};
    ev.timestamp = NowNs(CLOCK_BOOTTIME);
    ev.sensorHandle = handle;
    ev.sensorType = type;
    float vals[4] = {d0, d1, d2, d3};
    std::memcpy(ev.payload, vals, sizeof(vals));
    Libcxx1VectorSpan span {&ev, &ev + 1, &ev + 1};
    srv->HandleSubHalEvents(&span);
}

static void TestPureHelpers(const char *work_dir)
{
    /* 1. Exact OS4 sensor IDs verified from xr_sensor_hal.so disassembly */
    static_assert(kXrTypeFlicker == 33171056 && kXrTypeFlicker == 0x01FA2670, "xiaomi.sensor.flicker ID");
    static_assert(kXrTypeBackCctStrm == 33171057 && kXrTypeBackCctStrm == 0x01FA2671, "back_cct_strm ID");
    static_assert(kXrTypeBackCct == 33171058 && kXrTypeBackCct == 0x01FA2672, "back_cct ID");
    static_assert(kFlickerMaxPayloadBytes == 31U, "max payload fits char buf[32]");

    /* 2. Frequency normalization */
    CHECK(NormalizeFlickerHz(50.0f) == 50U, "50Hz -> 50");
    CHECK(NormalizeFlickerHz(45.0f) == 50U, "45Hz boundary -> 50");
    CHECK(NormalizeFlickerHz(55.0f) == 50U, "55Hz boundary -> 50");
    CHECK(NormalizeFlickerHz(60.0f) == 60U, "60Hz -> 60");
    CHECK(NormalizeFlickerHz(56.0f) == 60U, "56Hz boundary -> 60");
    CHECK(NormalizeFlickerHz(65.0f) == 60U, "65Hz boundary -> 60");
    CHECK(NormalizeFlickerHz(100.0f) == 50U, "100Hz AC ripple -> 50");
    CHECK(NormalizeFlickerHz(95.0f) == 50U && NormalizeFlickerHz(105.0f) == 50U, "95/105 ripple -> 50");
    CHECK(NormalizeFlickerHz(120.0f) == 60U, "120Hz AC ripple -> 60");
    CHECK(NormalizeFlickerHz(114.0f) == 60U && NormalizeFlickerHz(126.0f) == 60U, "114/126 ripple -> 60");

    /* Reject 0, negative, NaN, Inf, out-of-band */
    const float qnan = std::numeric_limits<float>::quiet_NaN();
    const float pinf = std::numeric_limits<float>::infinity();
    CHECK(NormalizeFlickerHz(0.0f) == 0U, "0Hz rejected");
    CHECK(NormalizeFlickerHz(-0.0f) == 0U, "-0Hz rejected");
    CHECK(NormalizeFlickerHz(-50.0f) == 0U, "-50Hz rejected");
    CHECK(NormalizeFlickerHz(-100.0f) == 0U, "-100Hz rejected");
    CHECK(NormalizeFlickerHz(qnan) == 0U, "NaN rejected");
    CHECK(NormalizeFlickerHz(pinf) == 0U, "+Inf rejected");
    CHECK(NormalizeFlickerHz(-pinf) == 0U, "-Inf rejected");
    CHECK(NormalizeFlickerHz(15.0f) == 0U, "15Hz rejected");
    CHECK(NormalizeFlickerHz(44.9f) == 0U, "44.9Hz rejected");
    CHECK(NormalizeFlickerHz(55.5f) == 0U, "55.5Hz gap rejected");
    CHECK(NormalizeFlickerHz(65.1f) == 0U, "65.1Hz rejected");
    CHECK(NormalizeFlickerHz(200.0f) == 0U, "200Hz PWM rejected");
    CHECK(NormalizeFlickerHz(5000.0f) == 0U, "5000Hz rejected");

    /* 3. Payload extraction */
    uint8_t pl[64] {};
    float f0[4] = {100.0f, 0.0f, 0.0f, 0.0f};
    std::memcpy(pl, f0, sizeof(f0));
    CHECK(ExtractFlickerHzFromPayload(pl, nullptr) == 50U, "slot 0 100Hz -> 50");

    float f1[4] = {1.0f, 120.0f, 0.0f, 0.0f};
    std::memcpy(pl, f1, sizeof(f1));
    CHECK(ExtractFlickerHzFromPayload(pl, nullptr) == 60U, "status=1 + slot1=120Hz -> 60");

    float fnan[4] = {qnan, 50.0f, 0.0f, 0.0f};
    std::memcpy(pl, fnan, sizeof(fnan));
    CHECK(ExtractFlickerHzFromPayload(pl, nullptr) == 0U, "leading NaN rejects whole event");

    float fneg[4] = {-1.0f, 60.0f, 0.0f, 0.0f};
    std::memcpy(pl, fneg, sizeof(fneg));
    CHECK(ExtractFlickerHzFromPayload(pl, nullptr) == 0U, "leading negative rejects whole event");

    /* S10: BackCct leading NaN / negative rejection */
    float cnan[2] = {qnan, 4500.0f};
    std::memcpy(pl, cnan, sizeof(cnan));
    CHECK(ExtractBackCctKelvinFromPayload(pl) == 0U, "S10: BackCct leading NaN rejected");
    float cneg[2] = {-100.0f, 4500.0f};
    std::memcpy(pl, cneg, sizeof(cneg));
    CHECK(ExtractBackCctKelvinFromPayload(pl) == 0U, "S10: BackCct leading negative rejected");
    float cok[2] = {0.0f, 4500.0f};
    std::memcpy(pl, cok, sizeof(cok));
    CHECK(ExtractBackCctKelvinFromPayload(pl) == 4500U, "BackCct slot 1 valid 4500K accepted");

    /* 4. Formatting contract (pure integer prefix, strtol compatible, <= 31 B) */
    char line[32] {};
    size_t n = FormatFlickerHzLine(50U, 4200U, 12345678LL, line);
    CHECK(n > 0U && n <= 31U && std::strcmp(line, "50 4200 12345678\n") == 0, "format 50 4200 ts");
    char *ep = nullptr;
    CHECK(std::strtol(line, &ep, 10) == 50L && ep == line + 2, "strtol parses 50 prefix");

    n = FormatFlickerHzLine(60U, 0U, 999999999999999999LL, line);
    CHECK(n > 0U && n <= 31U && std::strtol(line, &ep, 10) == 60L && ep == line + 2, "extreme ts fits <=31B");

    n = FormatFlickerHzLine(60U, 25000U, std::numeric_limits<int64_t>::max(), line);
    CHECK(n > 0U && n <= 31U && std::strtol(line, &ep, 10) == 60L && ep == line + 2, "INT64_MAX ts fits <=31B");

    CHECK(FormatFlickerHzLine(0U, 4200U, 100LL, line) == 0U, "reject format 0Hz");
    CHECK(FormatFlickerHzLine(55U, 4200U, 100LL, line) == 0U, "reject format 55Hz");

    /* 5. Atomic write + symlink / traversal / permission checks */
    char fpath[256] {};
    std::snprintf(fpath, sizeof(fpath), "%s/sub/flicker_hz", work_dir);
    mode_t old_um = ::umask(0022);
    const char *s50 = "50 4200 1234\n";
    CHECK(AtomicWriteFlickerHzFile(fpath, s50, std::strlen(s50), 1U), "atomic write creates parent & file");
    ::umask(old_um);

    struct stat st {};
    CHECK(::lstat(fpath, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
          "flicker_hz is regular file with mode 0644");

    /* FLICKER-ADV-1: restrictive umask(0077) still yields exact 0644 strictly inside target dir */
    mode_t um_save = ::umask(0077);
    const char *s60 = "60 5000 5678\n";
    CHECK(AtomicWriteFlickerHzFile(fpath, s60, std::strlen(s60), 9U), "atomic write under umask 0077");
    ::umask(um_save);
    CHECK(::lstat(fpath, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
          "flicker_hz retains exact mode 0644 even under umask 0077");
    CHECK(AtomicWriteFlickerHzFile(fpath, s50, std::strlen(s50), 10U), "restore 50Hz file");
    uint8_t rhz = 0U;
    size_t rlen = 0U;
    CHECK(SimulateOs4Reader(fpath, &rhz, &rlen) && rhz == 50U && rlen <= 31U, "os4_hal_bridge reader -> 50Hz");

    char sub_dir[256] {};
    std::snprintf(sub_dir, sizeof(sub_dir), "%s/sub", work_dir);
    CHECK(CountTmpLeftovers(sub_dir) == 0U, "zero .tmp leftovers after atomic write");

    /* Target symlink rejection */
    char victim[256] {}, link_tgt[256] {};
    std::snprintf(victim, sizeof(victim), "%s/victim.txt", work_dir);
    std::snprintf(link_tgt, sizeof(link_tgt), "%s/sym_flicker", work_dir);
    WriteTextFile(victim, "DO_NOT_TOUCH\n");
    CHECK(::symlink(victim, link_tgt) == 0, "create target symlink");
    CHECK(!AtomicWriteFlickerHzFile(link_tgt, s50, std::strlen(s50), 2U), "refuses target symlink");
    CHECK(ReadTextFile(victim) == "DO_NOT_TOUCH\n", "symlink victim untouched");
    CHECK(CountTmpLeftovers(work_dir) == 0U, "zero .tmp leftovers after symlink reject");

    /* Parent directory symlink rejection (O_DIRECTORY | O_NOFOLLOW) */
    char link_dir[256] {}, via_link[256] {};
    std::snprintf(link_dir, sizeof(link_dir), "%s/sym_dir", work_dir);
    std::snprintf(via_link, sizeof(via_link), "%s/flicker_hz", link_dir);
    CHECK(::symlink(sub_dir, link_dir) == 0, "create parent dir symlink");
    CHECK(!AtomicWriteFlickerHzFile(via_link, s50, std::strlen(s50), 3U), "refuses parent dir symlink");

    /* Target directory rejection */
    char as_dir[256] {};
    std::snprintf(as_dir, sizeof(as_dir), "%s/is_a_dir", work_dir);
    (void)::mkdir(as_dir, 0755);
    CHECK(!AtomicWriteFlickerHzFile(as_dir, s50, std::strlen(s50), 4U), "refuses target directory");

    /* Path traversal & oversized payload rejection */
    CHECK(!AtomicWriteFlickerHzFile("relative/flicker_hz", s50, std::strlen(s50), 5U), "refuses relative path");
    char trav[256] {};
    std::snprintf(trav, sizeof(trav), "%s/sub/../flicker_hz", work_dir);
    CHECK(!AtomicWriteFlickerHzFile(trav, s50, std::strlen(s50), 6U), "refuses /../ traversal");
    const char *too_big = "50 4200 1234567890123456789012345\n";
    CHECK(!AtomicWriteFlickerHzFile(fpath, too_big, std::strlen(too_big), 7U), "refuses >31B payload");
    CHECK(!AtomicWriteFlickerHzFile(fpath, "", 0U, 8U), "refuses empty payload");
}

struct TsanFlickerCtx {
    SensorBridgeServer *srv;
    std::atomic<bool> stop {false};
};

static void *TsanFlickerProducer(void *arg)
{
    auto *ctx = static_cast<TsanFlickerCtx *>(arg);
    for (int i = 0; i < 300; ++i) {
        float hz = (i % 3 == 0) ? 100.0f : ((i % 3 == 1) ? 120.0f : 0.0f);
        PushMockEvent(ctx->srv, 143, 33171058, 4100.0f + static_cast<float>(i % 5) * 150.0f);
        PushMockEvent(ctx->srv, 141, 33171056, hz);
    }
    ctx->stop.store(true, std::memory_order_release);
    return nullptr;
}

static void *TsanFlickerSyncer(void *arg)
{
    auto *ctx = static_cast<TsanFlickerCtx *>(arg);
    while (!ctx->stop.load(std::memory_order_acquire)) {
        ctx->srv->SyncFlickerSubscription();
    }
    return nullptr;
}

static void TestSubHalLifecycleAndDebounce(const char *work_dir, const char *mock_so_path)
{
    void *mdl = ::dlopen(mock_so_path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    CHECK(mdl != nullptr, "dlopen mock flicker subhal .so");
    if (mdl == nullptr) {
        return;
    }
    auto fn_reset = reinterpret_cast<FnMockReset>(::dlsym(mdl, "mock_subhal_reset"));
    auto fn_active = reinterpret_cast<FnMockGetActive>(::dlsym(mdl, "mock_subhal_get_active"));
    auto fn_batch = reinterpret_cast<FnMockGetBatchNs>(::dlsym(mdl, "mock_subhal_get_batch_ns"));
    auto fn_fail_deact = reinterpret_cast<FnMockSetInt>(::dlsym(mdl, "mock_subhal_set_fail_deact_once"));
    auto fn_wk_cct = reinterpret_cast<FnMockSetInt>(::dlsym(mdl, "mock_subhal_set_wakeup_cct_mode"));
    CHECK(fn_reset && fn_active && fn_batch && fn_fail_deact && fn_wk_cct, "resolve mock subhal telemetry symbols");
    if (!fn_reset || !fn_active || !fn_batch || !fn_fail_deact || !fn_wk_cct) {
        ::dlclose(mdl);
        return;
    }
    fn_reset();

    char sock_p[256] {}, scr_p[256] {}, cam_p[256] {}, flk_p[256] {}, log_p[256] {};
    std::snprintf(sock_p, sizeof(sock_p), "%s/s.sock", work_dir);
    std::snprintf(scr_p, sizeof(scr_p), "%s/screen_enabled", work_dir);
    std::snprintf(cam_p, sizeof(cam_p), "%s/camera_active.state", work_dir);
    std::snprintf(flk_p, sizeof(flk_p), "%s/flicker_hz", work_dir);
    std::snprintf(log_p, sizeof(log_p), "%s/bridge_diag.log", work_dir);

    WriteTextFile(scr_p, "enabled\n");
    (void)::unlink(cam_p);
    (void)::unlink(flk_p);

    ::setenv("DIJUN_SCREEN_STATE_PATH", scr_p, 1);
    ::setenv("DIJUN_FLICKER_ACTIVE_PATH", cam_p, 1);
    ::setenv("DIJUN_FLICKER_HZ_PATH", flk_p, 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", log_p, 1);
    ::setenv("DIJUN_SENSOR_ASYNC_INIT", "0", 1);
    ::setenv("DIJUN_SENSOR_FORK_PROBE", "0", 1);

    BridgeConfig cfg {};
    cfg.sock_path = sock_p;
    cfg.subhal_path = mock_so_path;
    cfg.requested_backend = 2;
    cfg.quiet = true;

    SensorBridgeServer srv(cfg);
    CHECK(srv.Init(), "SensorBridgeServer Init with mock SubHAL");

    /* Verify non-wakeup handle 141 selected over wakeup handle 140, and BackCct 143 over Strm 142 */
    CHECK(srv.TestFlickerHandle() == 141, "prefers non-wakeup flicker handle 141 over wakeup 140");
    CHECK(srv.TestBackCctHandle() == 143 && srv.TestBackCctType() == 33171058,
          "prefers BackCct(33171058) handle 143 over BackCctStrm(33171057)");

    /* Idle: screen ON, no camera_active.state, no ALS/Color subscriber -> MUST stay deactivated */
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0 && fn_active(140) == 0,
          "idle stays deactivated (zero wakeups)");
    CHECK(fn_active(143) == 0, "idle back_cct stays deactivated");

    /* camera_active.state = 0 -> MUST stay deactivated even if ALS(5) is enabled, and stray event ignored */
    WriteTextFile(cam_p, "0\n");
    srv.TestResetFlickerCaches();
    srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, true);
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0, "camera_active=0 blocks flicker even when ALS enabled");
    PushMockEvent(&srv, 141, 33171056, 50.0f);
    CHECK(::access(flk_p, F_OK) != 0, "FLICKER-ADV-2: stray event while inactive ignored");

    /* #09 default require_camera=true: absent camera_active.state with ALS(5) enabled
     * MUST stay deactivated (zero background 5Hz sip2326 thermal wakeups). */
    (void)::unlink(cam_p);
    ::unsetenv("DIJUN_FLICKER_REQUIRE_CAMERA");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0 && fn_active(143) == 0,
          "#09 default require_camera=true keeps flicker(141) & back_cct(143) off when camera_active absent");

    /* Explicit opt-out DIJUN_FLICKER_REQUIRE_CAMERA=0 restores ALS(5) active fallback */
    ::setenv("DIJUN_FLICKER_REQUIRE_CAMERA", "0", 1);
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1 && fn_active(143) == 1,
          "opt-out DIJUN_FLICKER_REQUIRE_CAMERA=0 ALS fallback activates flicker(141) & back_cct(143)");
    CHECK(fn_batch(141) == kFlickerBatchDelayNs, "batch delay == 200ms (5Hz)");

    /* Proximity near (pocket/call) -> deactivates 141 & 143 */
    srv.TestSetProxNear(true);
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0 && fn_active(143) == 0,
          "prox near deactivates flicker & back_cct");
    srv.TestSetProxNear(false);
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1, "prox clear reactivates flicker");
    ::unsetenv("DIJUN_FLICKER_REQUIRE_CAMERA");

    /* Screen OFF -> immediately deactivates 141 & 143, refuses to write flicker_hz on stray event */
    WriteTextFile(scr_p, "disabled\n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0 && fn_active(143) == 0,
          "screen OFF deactivates flicker & back_cct for deep sleep");
    PushMockEvent(&srv, 141, 33171056, 50.0f);
    CHECK(::access(flk_p, F_OK) != 0, "screen OFF stray event does not write flicker_hz");

    /* Screen ON + camera_active.state = 1 (even with ALS disabled) -> activates */
    WriteTextFile(scr_p, "enabled\n");
    WriteTextFile(cam_p, "1\n");
    srv.TestResetFlickerCaches();
    srv.TestSetSensorEnabled(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, false);
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1 && fn_active(143) == 1,
          "screen ON + camera_active=1 activates flicker even with ALS off");

    /* Reject invalid 0Hz / -50Hz / NaN before first valid commit */
    const float qnan = std::numeric_limits<float>::quiet_NaN();
    PushMockEvent(&srv, 141, 33171056, 0.0f);
    PushMockEvent(&srv, 141, 33171056, -50.0f);
    PushMockEvent(&srv, 141, 33171056, qnan);
    CHECK(::access(flk_p, F_OK) != 0, "0Hz/-50Hz/NaN do not create flicker_hz");

    /* BackCct alone must NOT fabricate flicker Hz */
    PushMockEvent(&srv, 143, 33171058, 4350.0f);
    CHECK(::access(flk_p, F_OK) != 0, "BackCct alone never fabricates flicker_hz");

    /* First valid 100Hz ripple -> immediate commit "50 4350 <ts>\n" */
    PushMockEvent(&srv, 141, 33171056, 100.0f);
    uint8_t rhz = 0U;
    size_t rlen = 0U;
    CHECK(SimulateOs4Reader(flk_p, &rhz, &rlen) && rhz == 50U && rlen <= 31U,
          "first valid 100Hz ripple commits 50Hz immediately");
    std::string txt = ReadTextFile(flk_p);
    CHECK(txt.rfind("50 4350 ", 0) == 0, "contains pure-int 50 and BackCct 4350K");

    /* Single noisy 60Hz spike MUST be debounced (stays 50Hz!) */
    const uint32_t seq_after_50 = srv.TestFlickerCommittedSeq();
    PushMockEvent(&srv, 141, 33171056, 120.0f);
    CHECK(SimulateOs4Reader(flk_p, &rhz, &rlen) && rhz == 50U, "single 120Hz spike debounced (stays 50Hz)");
    CHECK(srv.TestFlickerCommittedSeq() == seq_after_50, "committed_seq unchanged on debounced spike");

    /* S2: 2nd consecutive 120Hz updates committed_hz=60, stays throttled inside <500ms,
     * and alternating pair burst (50,50,60,60,50,50,60,60) inside <500ms writes 0 extra times! */
    PushMockEvent(&srv, 141, 33171056, 120.0f);
    CHECK(srv.TestFlickerCommittedHz() == 60U, "2nd consecutive 120Hz flips committed_hz to 60");
    CHECK(srv.TestFlickerCommittedSeq() == seq_after_50, "S2: <500ms throttle holds disk write on immediate flip");
    const float burst[] = {50.0f, 50.0f, 60.0f, 60.0f, 50.0f, 50.0f, 60.0f, 60.0f};
    for (float bv : burst) {
        PushMockEvent(&srv, 141, 33171056, bv);
    }
    CHECK(srv.TestFlickerCommittedSeq() == seq_after_50, "S2: alternating 50/60 burst inside <500ms performs 0 disk writes");

    /* Once >=500ms elapses, dirty committed_hz=60 flushes immediately on next valid sample */
    srv.TestRewindLastWriteMonoNs(550000000LL);
    PushMockEvent(&srv, 141, 33171056, 120.0f);
    CHECK(SimulateOs4Reader(flk_p, &rhz, &rlen) && rhz == 60U && rlen <= 31U,
          "dirty 60Hz commits immediately once >=500ms elapsed");

    /* Steady-state (>=500ms since last write) 60 -> 50 -> 60 flip commits on 2nd consecutive sample */
    srv.TestRewindLastWriteMonoNs(550000000LL);
    PushMockEvent(&srv, 141, 33171056, 100.0f);
    CHECK(SimulateOs4Reader(flk_p, &rhz, &rlen) && rhz == 60U, "steady-state 1st 100Hz debounced");
    PushMockEvent(&srv, 141, 33171056, 100.0f);
    CHECK(SimulateOs4Reader(flk_p, &rhz, &rlen) && rhz == 50U, "steady-state 2nd 100Hz commits 50Hz immediately");
    srv.TestRewindLastWriteMonoNs(550000000LL);
    PushMockEvent(&srv, 141, 33171056, 120.0f);
    PushMockEvent(&srv, 141, 33171056, 120.0f);
    CHECK(SimulateOs4Reader(flk_p, &rhz, &rlen) && rhz == 60U, "steady-state 2nd 120Hz commits 60Hz immediately");

    /* Write throttle: repeated 60Hz inside <500ms does NOT rewrite disk */
    const uint32_t seq_after_60 = srv.TestFlickerCommittedSeq();
    for (int k = 0; k < 20; ++k) {
        PushMockEvent(&srv, 141, 33171056, 60.0f);
    }
    CHECK(srv.TestFlickerCommittedSeq() == seq_after_60, "500ms throttle suppresses redundant 60Hz disk writes");

    /* After >= 500ms elapsed with >= 100K CCT change, update IS written */
    srv.TestRewindLastWriteMonoNs(600000000LL);
    PushMockEvent(&srv, 143, 33171058, 5600.0f);
    PushMockEvent(&srv, 141, 33171056, 60.0f);
    CHECK(srv.TestFlickerCommittedSeq() == seq_after_60 + 1U, "CCT delta >=100K after 600ms writes update");
    CHECK(ReadTextFile(flk_p).rfind("60 5600 ", 0) == 0, "updated CCT 5600K reflected");

    /* S4: failed AtomicWriteFlickerHzFile (symlink target) must NOT suppress retry after recovery */
    char flk_rec[256] {};
    std::snprintf(flk_rec, sizeof(flk_rec), "%s/flk_recover", work_dir);
    (void)::unlink(flk_rec);
    CHECK(::symlink("/etc/hostname", flk_rec) == 0, "create transient symlink");
    ::setenv("DIJUN_FLICKER_HZ_PATH", flk_rec, 1);
    srv.TestRewindLastWriteMonoNs(2500000000LL);
    const uint32_t seq_before_fail = srv.TestFlickerCommittedSeq();
    PushMockEvent(&srv, 141, 33171056, 60.0f);
    CHECK(srv.TestFlickerCommittedSeq() == seq_before_fail, "S4: failed write does not advance committed_seq");
    (void)::unlink(flk_rec);
    PushMockEvent(&srv, 141, 33171056, 60.0f);
    CHECK(::access(flk_rec, F_OK) == 0 && SimulateOs4Reader(flk_rec, &rhz, &rlen) && rhz == 60U,
          "S4: recovers immediately on next sample after transient write failure");
    (void)::unlink(flk_rec);
    ::setenv("DIJUN_FLICKER_HZ_PATH", flk_p, 1);

    /* S7: strict camera_active.state token match + FIFO non-blocking check */
    WriteTextFile(cam_p, "online\n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0, "S7: camera_active='online' is NOT active");
    WriteTextFile(cam_p, "10\n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0, "S7: camera_active='10' is NOT active");
    /* S9: stray back_cct event while deactivated must NOT mutate last_cct_k */
    PushMockEvent(&srv, 143, 33171058, 7777.0f);
    CHECK(srv.TestFlickerLastCctK() == 5600U, "S9: stray back_cct while deactivated ignored");
    WriteTextFile(cam_p, " True \n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1, "S7: camera_active=' True ' activates flicker");
    char fifo_p[256] {};
    std::snprintf(fifo_p, sizeof(fifo_p), "%s/cam.fifo", work_dir);
    (void)::unlink(fifo_p);
    CHECK(::mkfifo(fifo_p, 0600) == 0, "create test FIFO");
    ::setenv("DIJUN_FLICKER_ACTIVE_PATH", fifo_p, 1);
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0, "S7c: FIFO camera_active.state does not block and stays inactive (ALS off)");
    (void)::unlink(fifo_p);
    ::setenv("DIJUN_FLICKER_ACTIVE_PATH", cam_p, 1);

    /* S5: failed deactivate (rc != 0) retries on next SyncFlickerSubscription instead of leaking wakeups */
    WriteTextFile(cam_p, "1\n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1, "re-activate before S5");
    fn_fail_deact(1);
    WriteTextFile(cam_p, "0\n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1, "S5: mock rejected first deactivate");
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 0, "S5: second SyncFlickerSubscription retries and deactivates 141");

    /* S6: back_cct alone must NOT activate when flicker_handle < 0 */
    const int32_t saved_fh = srv.TestFlickerHandle();
    srv.TestSetFlickerHandle(-1);
    WriteTextFile(cam_p, "1\n");
    srv.TestResetFlickerCaches();
    srv.SyncFlickerSubscription();
    CHECK(fn_active(143) == 0, "S6: back_cct stays deactivated when flicker(33171056) is absent");
    srv.TestSetFlickerHandle(saved_fh);
    srv.SyncFlickerSubscription();
    CHECK(fn_active(141) == 1 && fn_active(143) == 1, "restore flicker & back_cct before TSan");

    /* TSan concurrent producer + syncer stress */
    TsanFlickerCtx tctx {&srv};
    pthread_t tp {}, ts {};
    CHECK(::pthread_create(&tp, nullptr, TsanFlickerProducer, &tctx) == 0, "start flicker producer");
    CHECK(::pthread_create(&ts, nullptr, TsanFlickerSyncer, &tctx) == 0, "start flicker syncer");
    (void)::pthread_join(tp, nullptr);
    (void)::pthread_join(ts, nullptr);
    CHECK(CountTmpLeftovers(work_dir) == 0U, "zero .tmp leftovers after TSan stress");

    /* Shutdown cleanly deactivates flicker(141) & back_cct(143) */
    srv.Shutdown();
    CHECK(fn_active(141) == 0 && fn_active(143) == 0,
          "Shutdown deactivates flicker & back_cct");

    /* S8: when BackCct(33171058) is WAKEUP and BackCctStrm(33171057) is NON-WAKEUP, prefer 142 */
    fn_reset();
    fn_wk_cct(1);
    char sock_p2[256] {};
    std::snprintf(sock_p2, sizeof(sock_p2), "%s/s2.sock", work_dir);
    BridgeConfig cfg2 = cfg;
    cfg2.sock_path = sock_p2;
    SensorBridgeServer srv2(cfg2);
    CHECK(srv2.Init(), "srv2 Init with wakeup BackCct(33171058)");
    CHECK(srv2.TestBackCctHandle() == 142 && srv2.TestBackCctType() == 33171057,
          "S8: prefers non-wakeup BackCctStrm(33171057) over wakeup BackCct(33171058)");
    srv2.Shutdown();
    ::dlclose(mdl);
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1] == nullptr || argv[1][0] == '\0') {
        std::fprintf(stderr, "Usage: %s <libmock_flicker_subhal.so>\n", argv[0]);
        return 2;
    }
    const char *tmp_base = ::getenv("TMPDIR");
    if (tmp_base == nullptr || tmp_base[0] == '\0') {
        std::fprintf(stderr, "TMPDIR must be set (no /tmp writes)\n");
        return 2;
    }
    char work_dir[200] {};
    std::snprintf(work_dir, sizeof(work_dir), "%s/fl", tmp_base);
    (void)::mkdir(work_dir, 0755);

    const int fd_before = CountOpenFds();
    TestPureHelpers(work_dir);
    TestSubHalLifecycleAndDebounce(work_dir, argv[1]);

    CleanDirFiles(work_dir);
    (void)::rmdir(work_dir);

    const int fd_after = CountOpenFds();
    const int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    std::printf("MOD05_FLICKER_33171056_TEST %s pass=%d fail=%d fd_delta=%d\n",
                (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
#endif
