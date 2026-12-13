// SPDX-License-Identifier: Apache-2.0
// mock_xring_subhal_w49g.cpp -- Track 1 Host Mock of OS4 xr_sensor_hal.so (Sensors Sub-HAL V2.1)
// Simulates physical-only sensor exposure (Accel=1, Gyro=2, ALS=5, Mag=6, Prox=8) WITHOUT native
// virtual fusion sensors (256/257/258/259/262/277) or uncalibrated sensors (261/263/281), plus
// configurable slow enumeration (DIJUN_MOCK_SHUB_INIT_SLEEP_MS) to verify non-blocking async init
// and 9-DoF/6-DoF Mahony quaternion fusion in dijun_sensor_bridge.

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <time.h>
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

void PostVec3Event(void *cb_obj, int32_t handle, int32_t atype,
                   float x, float y, float z, int8_t status) noexcept
{
    if (!cb_obj) return;
    void **cb_vt = *reinterpret_cast<void ***>(cb_obj);
    if (!cb_vt || !cb_vt[16]) return;
    auto post_fn = reinterpret_cast<FnCbPostEvents>(cb_vt[16]);

    Event2_1Abi ev {};
    ev.timestamp = BootNowNs();
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    float v[3] = {x, y, z};
    std::memcpy(ev.payload, v, sizeof(v));
    std::memcpy(ev.payload + 12U, &status, sizeof(status));

    Libcxx1VectorSpan span {&ev, &ev + 1, &ev + 1};
    ScopedWakelockAbi wl {};
    post_fn(cb_obj, &span, &wl);
}

void PostScalar4Event(void *cb_obj, int32_t handle, int32_t atype,
                      float a, float b, float c, float d) noexcept
{
    if (!cb_obj) return;
    void **cb_vt = *reinterpret_cast<void ***>(cb_obj);
    if (!cb_vt || !cb_vt[16]) return;
    auto post_fn = reinterpret_cast<FnCbPostEvents>(cb_vt[16]);

    Event2_1Abi ev {};
    ev.timestamp = BootNowNs();
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    float v[4] = {a, b, c, d};
    std::memcpy(ev.payload, v, sizeof(v));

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
            char buf[512] {};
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
                        if (std::strcmp(kind, "ACCEL") == 0 && nscan >= 5) {
                            PostVec3Event(cb, 8, 1, a, b, c, 3);
                        } else if (std::strcmp(kind, "GYRO") == 0 && nscan >= 5) {
                            PostVec3Event(cb, 16, 4, a, b, c, 3);
                        } else if (std::strcmp(kind, "MAG") == 0 && nscan >= 5) {
                            PostVec3Event(cb, 40, 2, a, b, c, 3);
                        } else if (std::strcmp(kind, "IMU9_STEP") == 0 && nscan >= 5) {
                            /* Burst 12 frames of Accel=[0,0,9.80665], Mag=[a,b,c], Gyro=[0.01,-0.02,0.03] at 10ms intervals */
                            for (int k = 0; k < 12; ++k) {
                                PostVec3Event(cb, 8, 1, 0.0f, 0.0f, 9.80665f, 3);
                                PostVec3Event(cb, 40, 2, a, b, c, 3);
                                PostVec3Event(cb, 16, 4, 0.01f, -0.02f, 0.03f, 3);
                                ::usleep(8000);
                            }
                        } else if (std::strcmp(kind, "ALS_PRIM") == 0) {
                            PostScalar4Event(cb, 56, 5, a, 5000.0f, 0.0f, 0.0f);
                            PostScalar4Event(cb, 88, 33171007, a, 0.0f, 0.0f, 0.0f);
                        } else if (std::strcmp(kind, "PROX") == 0) {
                            PostScalar4Event(cb, 72, 8, a, 0.0f, 0.0f, 0.0f);
                        }
                        AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", "POSTED_OK\n");
                    }
                }
            }
        }
        ::usleep(6000);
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
    const char *slp = std::getenv("DIJUN_MOCK_SHUB_INIT_SLEEP_MS");
    if (slp && slp[0]) {
        int ms = std::atoi(slp);
        if (ms > 0 && ms <= 5000) {
            ::usleep(static_cast<useconds_t>(ms) * 1000U);
        }
    }

    /* Deliberately expose ONLY physical sensors (Android types: Accel=1, Mag=2, Gyro=4, Light=5, Prox=8, LightStrm=33171007).
     * NO native Orientation(3), Gravity(9), LinearAccel(10), RotationVector(11), MagUncal(14), GameRotV(15), GyroUncal(16)! */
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
        dst.resolution = 0.001f;
        dst.power = 0.25f;
        dst.minDelay = 2500;
        dst.requiredPermission = MakeHStr("");
        dst.maxDelay = 200000;
        dst.flags = flg;
    };

    fill_info(list[0], 8,  "LSM6DSV16BX Accelerometer",           "STMicro",   1,        "android.sensor.accelerometer",  78.4532f, 0U);
    fill_info(list[1], 16, "LSM6DSV16BX Gyroscope",               "STMicro",   4,        "android.sensor.gyroscope",      34.9066f, 0U);
    fill_info(list[2], 40, "AK09919C Magnetometer",               "AKM",       2,        "android.sensor.magnetic_field", 4912.0f,  0U);
    fill_info(list[3], 56, "TCS3720ALSPRX Ambient Light Sensor",  "ams-OSRAM", 5,        "android.sensor.light",          65535.0f, 2U);
    fill_info(list[4], 72, "TMD2755 Proximity Wakeup",            "ams-OSRAM", 8,        "android.sensor.proximity",      5.0f,     3U);
    fill_info(list[5], 88, "TCS3720ALSPRX LightStrm",             "ams-OSRAM", 33171007, "xiaomi.sensor.light_strm",      65535.0f, 0U);

    HidlVecAbi<SensorInfo2_1Abi> vec {list, 6U, false, {}};
    if (cb.f_ptr && cb.f_ptr->vptr && cb.f_ptr->vptr[6]) {
        reinterpret_cast<FnCallableInvoke>(cb.f_ptr->vptr[6])(cb.f_ptr, &vec);
    }
    AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", "SUBHAL_LIST_DONE\n");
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
    AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", "SUBHAL_INIT_READY\n");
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
    AppendLogLine("DIJUN_MOCK_SHUB_ACTIVATE_LOG", "DTOR_CALLED\n");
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
