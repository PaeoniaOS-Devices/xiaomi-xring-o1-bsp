// SPDX-License-Identifier: Apache-2.0
// mock_xring_subhal_w49f.cpp -- Host mock of OS4.0.5.0 xr_sensor_hal.so (Sensors Sub-HAL V2.1)
// Exposes Xiaomi 15S Pro (dijun) primary ALS (h=56, type=5), LightStrm (h=88, type=33171007),
// LightBoled (h=200, type=33171111), TCS3720ALSPRX Cct (h=168, type=33171088),
// SIP2326 BackLight (h=120, type=33171055), and TMD2755 Proximity (h=72, type=8).

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <unistd.h>

namespace {

struct HidlStringAbi {
    const char *mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    uint8_t pad[3];
};

struct SensorInfo2_1Abi {
    int32_t sensorHandle;
    uint32_t pad0;
    HidlStringAbi name;
    HidlStringAbi vendor;
    int32_t version;
    int32_t type;
    HidlStringAbi typeAsString;
    float maxRange;
    float resolution;
    float power;
    int32_t minDelay;
    uint32_t fifoReservedEventCount;
    uint32_t fifoMaxEventCount;
    HidlStringAbi requiredPermission;
    int32_t maxDelay;
    uint32_t flags;
};

template <typename T>
struct HidlVecAbi {
    const T *mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    uint8_t pad[3];
};

struct Event2_1Abi {
    int64_t timestamp;
    int32_t sensorHandle;
    int32_t sensorType;
    alignas(8) uint8_t payload[64];
};

struct Libcxx1VectorSpan {
    const Event2_1Abi *begin;
    const Event2_1Abi *end;
    const Event2_1Abi *end_cap;
};

struct HidlReturnResult {
    alignas(8) uint8_t raw[32];
    uint8_t is_ok;
    int32_t val;
    HidlReturnResult() noexcept : raw{}, is_ok(1), val(0) {}
    ~HidlReturnResult() noexcept {}
};

struct HidlReturnVoid {
    alignas(8) uint8_t raw[32];
    uint8_t is_ok;
    uint8_t pad[7];
    HidlReturnVoid() noexcept : raw{}, is_ok(1), pad{} {}
    ~HidlReturnVoid() noexcept {}
};

struct ScopedWakelockAbi {
    void *vptr;
    void *ref_counter;
    int64_t token;
    uint8_t locked;
    uint8_t pad[7];
};

struct HidlSensorListCallable {
    void **vptr;
    void *out_sensors;
    void *string_arena;
};

struct Libcxx1FuncSensorList {
    alignas(16) uint8_t buf[32];
    HidlSensorListCallable *f_ptr;
    uint8_t pad[8];
};

using FnCallableInvoke = void (*)(HidlSensorListCallable *, const HidlVecAbi<SensorInfo2_1Abi> *);
using FnCbPostEvents = void (*)(void *, const Libcxx1VectorSpan *, ScopedWakelockAbi *);

HidlStringAbi MakeHStr(const char *s) noexcept
{
    HidlStringAbi h {};
    h.mBuffer = s;
    h.mSize = static_cast<uint32_t>(std::strlen(s));
    h.mOwnsBuffer = false;
    return h;
}

void AppendLogLine(const char *env_key, const char *line) noexcept
{
    const char *p = std::getenv(env_key);
    if (!p || !p[0]) return;
    int fd = ::open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t wr = ::write(fd, line, std::strlen(line));
        (void)wr;
        ::close(fd);
    }
}

bool ReadAsciiFile(const char *path, char *out, size_t cap) noexcept
{
    if (!path || !path[0] || cap < 2) return false;
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = ::read(fd, out, cap - 1);
    ::close(fd);
    if (n <= 0) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    return true;
}

struct MockSubHalState {
    void **vptr;
    std::mutex mu;
    void *cb_obj = nullptr;
    pthread_t worker_tid {};
    std::atomic<bool> worker_running{false};
    std::atomic<bool> stop_worker{false};
    uint32_t last_cmd_seq = 0;
};

MockSubHalState *g_subhal = nullptr;

int64_t BootNowNs() noexcept
{
    struct timespec ts {};
    ::clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

void PostRawEvent(void *cb_obj, int32_t handle, int32_t atype, const void *pay, size_t plen) noexcept
{
    if (!cb_obj) return;
    void **cb_vt = *reinterpret_cast<void ***>(cb_obj);
    if (!cb_vt || !cb_vt[16]) return;
    auto post_fn = reinterpret_cast<FnCbPostEvents>(cb_vt[16]);

    Event2_1Abi ev {};
    ev.timestamp = BootNowNs();
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    if (pay && plen > 0 && plen <= sizeof(ev.payload)) {
        std::memcpy(ev.payload, pay, plen);
    }

    Libcxx1VectorSpan span {&ev, &ev + 1, &ev + 1};
    ScopedWakelockAbi wl {};
    post_fn(cb_obj, &span, &wl);
}

void *FeederLoop(void *arg) noexcept
{
    auto *st = static_cast<MockSubHalState *>(arg);
    const char *cmd_path = std::getenv("DIJUN_MOCK_SHUB_CMD_FILE");
    while (!st->stop_worker.load(std::memory_order_acquire)) {
        if (cmd_path && cmd_path[0]) {
            char buf[256] {};
            if (ReadAsciiFile(cmd_path, buf, sizeof(buf))) {
                unsigned int seq = 0;
                char kind[32] {};
                float a = 0.0f, b = 0.0f, c = 0.0f;
                int nscan = std::sscanf(buf, "%u %31s %f %f %f", &seq, kind, &a, &b, &c);
                if (nscan >= 3) {
                    void *cb = nullptr;
                    {
                        std::lock_guard<std::mutex> lk(st->mu);
                        if (seq != st->last_cmd_seq) {
                            st->last_cmd_seq = seq;
                            cb = st->cb_obj;
                        }
                    }
                    if (cb) {
                        if (std::strcmp(kind, "ALS_PRIM") == 0) {
                            float vals[4] = {a, 5000.0f, 0.0f, 0.0f};
                            PostRawEvent(cb, 56, 5, vals, sizeof(vals));
                        } else if (std::strcmp(kind, "STRM") == 0) {
                            float vals[4] = {a, 0.0f, 0.0f, 0.0f};
                            PostRawEvent(cb, 88, 33171007, vals, sizeof(vals));
                        } else if (std::strcmp(kind, "BOLED") == 0) {
                            float vals[4] = {a, 0.0f, 0.0f, 0.0f};
                            PostRawEvent(cb, 200, 33171111, vals, sizeof(vals));
                        } else if (std::strcmp(kind, "CCT_KELVIN") == 0) {
                            /* Real Xiaomi 15S Pro TCS3720ALSPRX Cct Sensor puts Kelvin in vals[0], clear count in vals[1]! */
                            float vals[4] = {a, (nscan >= 4 ? b : 3000.0f), 0.0f, 0.0f};
                            PostRawEvent(cb, 168, 33171088, vals, sizeof(vals));
                        } else if (std::strcmp(kind, "BACK") == 0) {
                            float vals[4] = {a, 0.0f, 0.0f, 0.0f};
                            PostRawEvent(cb, 120, 33171055, vals, sizeof(vals));
                        } else if (std::strcmp(kind, "PROX") == 0) {
                            float vals[4] = {a, 0.0f, 0.0f, 0.0f};
                            PostRawEvent(cb, 72, 8, vals, sizeof(vals));
                        }
                        AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", "POSTED_OK\n");
                    }
                }
            }
        }
        ::usleep(10000);
    }
    return nullptr;
}

void StopFeederCleanly() noexcept
{
    if (!g_subhal) return;
    if (g_subhal->worker_running.exchange(false, std::memory_order_acq_rel)) {
        g_subhal->stop_worker.store(true, std::memory_order_release);
        ::pthread_join(g_subhal->worker_tid, nullptr);
    }
}

void UnusedSlot() noexcept {}

HidlReturnResult SubHalActivate(void *, int32_t handle, bool enabled) noexcept
{
    char ln[96];
    std::snprintf(ln, sizeof(ln), "ACTIVATE:%d:%d\n", handle, enabled ? 1 : 0);
    AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", ln);
    return HidlReturnResult{};
}

HidlReturnResult SubHalBatch(void *, int32_t handle, int64_t sampling_ns, int64_t report_ns) noexcept
{
    char ln[128];
    std::snprintf(ln, sizeof(ln), "BATCH:%d:%lld:%lld\n",
                  handle, static_cast<long long>(sampling_ns), static_cast<long long>(report_ns));
    AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", ln);
    return HidlReturnResult{};
}

HidlReturnResult SubHalFlush(void *, int32_t) noexcept
{
    return HidlReturnResult{};
}

HidlReturnVoid SubHalGetSensorsList(void *, const Libcxx1FuncSensorList &cb) noexcept
{
    SensorInfo2_1Abi list[6] {};
    auto fill_info = [](SensorInfo2_1Abi &dst, int32_t h, const char *nm, const char *vn,
                        int32_t tp, const char *ts, float mr, uint32_t flg) {
        dst.sensorHandle = h;
        dst.name = MakeHStr(nm);
        dst.vendor = MakeHStr(vn);
        dst.version = 2;
        dst.type = tp;
        dst.typeAsString = MakeHStr(ts);
        dst.maxRange = mr;
        dst.resolution = 0.01f;
        dst.power = 0.15f;
        dst.minDelay = 5000;
        dst.requiredPermission = MakeHStr("");
        dst.maxDelay = 200000;
        dst.flags = flg;
    };

    fill_info(list[0], 56,  "TCS3720ALSPRX Ambient Light Sensor", "ams-OSRAM", 5,        "android.sensor.light",      65535.0f, 2U);
    fill_info(list[1], 72,  "TMD2755 Proximity Wakeup",           "ams-OSRAM", 8,        "android.sensor.proximity",  5.0f,     3U);
    fill_info(list[2], 88,  "TCS3720ALSPRX LightStrm",            "ams-OSRAM", 33171007, "xiaomi.sensor.light_strm",  65535.0f, 0U);
    fill_info(list[3], 120, "SIP2326 Back Light Sensor",          "SIP",       33171055, "xiaomi.sensor.back_light",  65535.0f, 0U);
    fill_info(list[4], 168, "TCS3720ALSPRX Cct Sensor",           "ams-OSRAM", 33171088, "xiaomi.sensor.cct",         10000.0f, 0U);
    fill_info(list[5], 200, "TCS3720ALSPRX LightBoled",           "ams-OSRAM", 33171111, "xiaomi.sensor.light_boled", 70000.0f, 0U);

    HidlVecAbi<SensorInfo2_1Abi> vec {list, 6U, false, {}};
    if (cb.f_ptr && cb.f_ptr->vptr && cb.f_ptr->vptr[6]) {
        reinterpret_cast<FnCallableInvoke>(cb.f_ptr->vptr[6])(cb.f_ptr, &vec);
    }
    return HidlReturnVoid{};
}

HidlReturnResult SubHalInitialize(void *self, void *const *sp_callback) noexcept
{
    auto *st = static_cast<MockSubHalState *>(self);
    {
        std::lock_guard<std::mutex> lk(st->mu);
        st->cb_obj = sp_callback ? *sp_callback : nullptr;
    }
    if (!st->worker_running.load(std::memory_order_acquire)) {
        st->stop_worker.store(false, std::memory_order_release);
        if (::pthread_create(&st->worker_tid, nullptr, &FeederLoop, st) == 0) {
            st->worker_running.store(true, std::memory_order_release);
        }
    }
    return HidlReturnResult{};
}

void *g_subhal_vt[32] = {
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&SubHalActivate),        // slot 15 (0x78)
    reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&SubHalBatch),           // slot 17 (0x88)
    reinterpret_cast<void *>(&SubHalFlush),           // slot 18 (0x90)
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&SubHalGetSensorsList),  // slot 23 (0xb8)
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&SubHalInitialize),      // slot 27 (0xd8)
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
    reinterpret_cast<void *>(&UnusedSlot), reinterpret_cast<void *>(&UnusedSlot),
};

__attribute__((destructor)) void OnUnloadMockSubHal()
{
    StopFeederCleanly();
}

} // namespace

extern "C" __attribute__((visibility("default"))) void *sensorsHalGetSubHal_2_1(uint32_t *version)
{
    if (version) {
        *version = 0x02010000U;
    }
    if (!g_subhal) {
        g_subhal = new MockSubHalState{};
        g_subhal->vptr = g_subhal_vt;
        std::atexit(&StopFeederCleanly);
    }
    return g_subhal;
}
