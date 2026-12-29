// SPDX-License-Identifier: Apache-2.0
// MOD07 Closure B4 unit test suite:
//   - Zero sign negation on ACCEL(1)/GYRO(2)/MAG(6)/GRAVITY(257)/ROTV(259)
//   - DEVICE_ORIENTATION(279) Schmitt-trigger flat deadzone (enter |z|>8.5 or norm>1&&|z|/norm>0.866
//     for >=120ms; first-frame passthrough; hysteresis band [7.8, 8.5]; exit |z|<7.8 + stable >=250ms;
//     on-change single-event flush via MaybeFlushPendingDevOrientExitLocked)
//   - Gravity freshness TTL (<=1000ms fresh, >1000ms Fail-Open expiration)
//   - GRAVITY(257) priority over ACCEL(1) and ACCEL(1) fallback when native 257 absent/expired
//   - 200ms companion activation in SyncDerivedOrientationDeps (with ACCEL(1) fallback + 20ms upgrade),
//     IsHandleStillNeededLocked, and TeardownSubHal cleanup
//   - Hot-config /data/vendor/dijun/sensor_rotation.conf (flat_grav_hold=0 default, 1 soft-holds 257
//     while flat and releases immediately when |z|<7.8; rejects comments/invalid/symlinks)
//   - Strict fd_delta == 0 and sanitizer clean (Normal / ASan+UBSan+LSan / TSan)

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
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
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

bool Near(float a, float b, float eps = 1e-4f)
{
    return std::fabs(a - b) <= eps;
}

int CountOpenFds()
{
    DIR *dp = ::opendir("/proc/self/fd");
    if (dp == nullptr) {
        return -1;
    }
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            ++n;
        }
    }
    ::closedir(dp);
    return n;
}

Event2_1Abi MakeVec3Ev(int32_t handle, int32_t atype, int64_t ts_ns,
                       float x, float y, float z, int8_t status = 3)
{
    Event2_1Abi ev {};
    ev.timestamp = ts_ns;
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    float v[3] {x, y, z};
    std::memcpy(ev.payload, v, sizeof(v));
    std::memcpy(ev.payload + 12U, &status, sizeof(status));
    return ev;
}

Event2_1Abi MakeQuatEv(int32_t handle, int32_t atype, int64_t ts_ns,
                       float x, float y, float z, float w)
{
    Event2_1Abi ev {};
    ev.timestamp = ts_ns;
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    float q[4] {x, y, z, w};
    std::memcpy(ev.payload, q, sizeof(q));
    return ev;
}

Event2_1Abi MakeScalarEv(int32_t handle, int32_t atype, int64_t ts_ns, float val)
{
    Event2_1Abi ev {};
    ev.timestamp = ts_ns;
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    std::memcpy(ev.payload, &val, sizeof(val));
    return ev;
}

struct FakeSubHalCall {
    bool is_batch = false;
    int32_t handle = -1;
    int64_t period_ns = 0LL;
    bool enable = false;
};

struct FakeSubHal {
    void **vptr = nullptr;
    void *vt[32] {};
    std::mutex mu;
    std::vector<FakeSubHalCall> calls;

    static HidlReturnResult ActivateFn(void *self, int32_t handle, bool en) noexcept
    {
        auto *f = static_cast<FakeSubHal *>(self);
        std::lock_guard<std::mutex> lk(f->mu);
        f->calls.push_back({false, handle, 0LL, en});
        return HidlReturnResult {};
    }

    static HidlReturnResult BatchFn(void *self, int32_t handle, int64_t period_ns, int64_t) noexcept
    {
        auto *f = static_cast<FakeSubHal *>(self);
        std::lock_guard<std::mutex> lk(f->mu);
        f->calls.push_back({true, handle, period_ns, false});
        return HidlReturnResult {};
    }

    static HidlReturnResult FlushFn(void *, int32_t) noexcept
    {
        return HidlReturnResult {};
    }

    static HidlReturnResult InitFn(void *, void *const *) noexcept
    {
        return HidlReturnResult {};
    }

    FakeSubHal()
    {
        std::memset(vt, 0, sizeof(vt));
        vt[SensorBridgeServer::kSlotActivate] = reinterpret_cast<void *>(&ActivateFn);
        vt[SensorBridgeServer::kSlotBatch] = reinterpret_cast<void *>(&BatchFn);
        vt[SensorBridgeServer::kSlotFlush] = reinterpret_cast<void *>(&FlushFn);
        vt[SensorBridgeServer::kSlotInitialize] = reinterpret_cast<void *>(&InitFn);
        vptr = vt;
    }

    void Clear()
    {
        std::lock_guard<std::mutex> lk(mu);
        calls.clear();
    }
};

bool WriteFile(const std::string &path, const std::string &content)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return false;
    }
    ssize_t w = ::write(fd, content.data(), content.size());
    ::close(fd);
    return w == static_cast<ssize_t>(content.size());
}

void BumpMtime(const std::string &path, time_t sec, long nsec)
{
    struct timespec ts[2] {};
    ts[0].tv_sec = sec;
    ts[0].tv_nsec = nsec;
    ts[1].tv_sec = sec;
    ts[1].tv_nsec = nsec;
    (void)::utimensat(AT_FDCWD, path.c_str(), ts, AT_SYMLINK_NOFOLLOW);
}

constexpr int64_t kMs = 1000000LL;

} // namespace

int main(int argc, char **argv)
{
    const std::string work = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : ".build_tmp/ut_orient279";
    (void)::mkdir(work.c_str(), 0755);
    const std::string conf_path = work + "/sensor_rotation.conf";
    const std::string conf_link = work + "/sensor_rotation_link.conf";
    ::unlink(conf_path.c_str());
    ::unlink(conf_link.c_str());
    ::setenv("DIJUN_SENSOR_ROTATION_CONF", conf_path.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", (work + "/bridge_diag.log").c_str(), 1);

    const int fd_init = CountOpenFds();

    /* Helper to construct a clean server with InitCatalog() populated */
    auto make_srv = []() -> SensorBridgeServer * {
        BridgeConfig cfg {};
        cfg.quiet = true;
        cfg.requested_backend = 2; /* subhal */
        auto *srv = new SensorBridgeServer(cfg);
        return srv;
    };

    /* T1: Zero blind sign negation on ACCEL(1)/GYRO(2)/MAG(6)/GRAVITY(257)/ROTV(259) */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        const int64_t t0 = 1000LL * kMs;
        struct dijun_sensor_event_wire w {};

        RuntimeSensor *acc = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
        RuntimeSensor *gyr = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE);
        RuntimeSensor *mag = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD);
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *rv  = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
        Check(acc && gyr && mag && grv && rv, "T1 catalog contains 1/2/6/257/259");

        Check(srv->PackSubHalEventLocked(acc, MakeVec3Ev(1, 1, t0, -1.25f, 3.50f, 9.10f), t0, t0, &w) &&
              Near(w.values[0], -1.25f) && Near(w.values[1], 3.50f) && Near(w.values[2], 9.10f),
              "T1 ACCEL(1) zero sign flip");
        Check(srv->PackSubHalEventLocked(gyr, MakeVec3Ev(2, 4, t0, 0.42f, -0.77f, 1.33f), t0, t0, &w) &&
              Near(w.values[0], 0.42f) && Near(w.values[1], -0.77f) && Near(w.values[2], 1.33f),
              "T1 GYRO(2) zero sign flip");
        Check(srv->PackSubHalEventLocked(mag, MakeVec3Ev(6, 2, t0, -18.5f, 24.2f, -41.7f), t0, t0, &w) &&
              Near(w.values[0], -18.5f) && Near(w.values[1], 24.2f) && Near(w.values[2], -41.7f),
              "T1 MAG(6) zero sign flip");
        Check(srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0, -0.16f, -0.007f, 9.805f), t0, t0, &w) &&
              Near(w.values[0], -0.16f) && Near(w.values[1], -0.007f) && Near(w.values[2], 9.805f),
              "T1 GRAVITY(257) zero sign flip");
        const float qw = std::sqrt(1.0f - (0.1f * 0.1f + 0.2f * 0.2f + 0.3f * 0.3f));
        Check(srv->PackSubHalEventLocked(rv, MakeQuatEv(259, 11, t0, 0.1f, -0.2f, 0.3f, qw), t0, t0, &w) &&
              Near(w.values[0], 0.1f) && Near(w.values[1], -0.2f) &&
              Near(w.values[2], 0.3f) && Near(w.values[3], qw),
              "T1 ROTV(259) zero sign flip");
        delete srv;
    }

    /* T2: Flat entry >= 120ms dwell, |z|>8.5, face-down z<-8.5, cosine ratio, small-norm & [0,0,0] guard */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *dor = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        struct dijun_sensor_event_wire w {};

        const int64_t t0 = 1000LL * kMs;
        Check(srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0, 0.0f, 0.0f, 9.8f), t0, t0, &w),
              "T2a flat gravity start");
        Check(!srv->flat_latched_, "T2a not latched at 0ms");

        /* First 279 frame passes at +50ms; another passes at +80ms (<120ms dwell).
         * Default OHOS mapping swaps 1<->3 (SubHAL 1 -> OHOS 3), preserving raw 1.0 in latch. */
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 50 * kMs, 0.0f), t0 + 50 * kMs, t0 + 50 * kMs, &w) &&
              Near(w.values[0], 0.0f),
              "T2a first 279 frame passes");
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 80 * kMs, 1.0f), t0 + 80 * kMs, t0 + 80 * kMs, &w) &&
              Near(w.values[0], 3.0f),
              "T2a <120ms dwell allows transition (SubHAL 1 -> OHOS 3)");

        /* [0, 0, 0] warmup sample must not reset flat_enter_since or clobber cached gravity */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 100 * kMs, 0.0f, 0.0f, 0.0f),
                                   t0 + 100 * kMs, t0 + 100 * kMs, &w);
        Check(Near(srv->last_grav_z_, 9.8f), "T2a zero warmup sample ignored");

        /* At +120ms -> latches flat! */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 120 * kMs, 0.0f, 0.0f, 9.8f),
                                   t0 + 120 * kMs, t0 + 120 * kMs, &w);
        Check(srv->flat_latched_, "T2a latched at exactly 120ms");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 150 * kMs, 2.0f),
                                          t0 + 150 * kMs, t0 + 150 * kMs, &w),
              "T2a jump 1->2 suppressed when flat latched");
        Check(Near(srv->last_valid_dev_orient_, 1.0f), "T2a latched orient remains 1.0");

        /* Fresh session while ALREADY flat: very first frame MUST pass, second jump suppressed */
        srv->ResetDevOrientDeadzoneLocked(false);
        Check(srv->flat_latched_, "T2b flat remains latched across 279 re-enable");
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 200 * kMs, 2.0f),
                                         t0 + 200 * kMs, t0 + 200 * kMs, &w) &&
              Near(w.values[0], 2.0f),
              "T2b first frame in already-flat session passes through");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 220 * kMs, 3.0f),
                                          t0 + 220 * kMs, t0 + 220 * kMs, &w),
              "T2b subsequent jump suppressed after first frame");

        /* Face-down z = -9.2 latches after 120ms */
        srv->ResetDevOrientDeadzoneLocked(true);
        const int64_t t2 = 5000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t2, 0.1f, 0.0f, -9.2f), t2, t2, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t2 + 125 * kMs, 0.1f, 0.0f, -9.2f),
                                   t2 + 125 * kMs, t2 + 125 * kMs, &w);
        Check(srv->flat_latched_, "T2c face-down z=-9.2 latches flat");

        /* Cosine ratio criterion: norm=5.0 (>1.0), z=4.4 (<=8.5, |z|/norm=0.88 > 0.866) */
        srv->ResetDevOrientDeadzoneLocked(true);
        const int64_t t3 = 8000LL * kMs;
        const float xy = std::sqrt(5.0f * 5.0f - 4.4f * 4.4f);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t3, xy, 0.0f, 4.4f), t3, t3, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t3 + 130 * kMs, xy, 0.0f, 4.4f),
                                   t3 + 130 * kMs, t3 + 130 * kMs, &w);
        Check(srv->flat_latched_, "T2d cosine ratio norm=5.0 z=4.4 (>0.866) latches flat");

        /* Small-norm guard: norm=0.5 (<=1.0), z=0.49 -> must NOT latch */
        srv->ResetDevOrientDeadzoneLocked(true);
        const int64_t t4 = 12000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t4, 0.09f, 0.0f, 0.49f), t4, t4, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t4 + 200 * kMs, 0.09f, 0.0f, 0.49f),
                                   t4 + 200 * kMs, t4 + 200 * kMs, &w);
        Check(!srv->flat_latched_, "T2e small norm <=1.0 does not latch flat");
        delete srv;
    }

    /* T3: Schmitt hysteresis [7.8, 8.5], exit |z|<7.8 + >=250ms debounce, bounce, re-flat, on-change flush */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *dor = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        dor->enabled = true;
        struct dijun_sensor_event_wire w {};

        const int64_t t0 = 20000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0, 0.0f, 0.0f, 9.8f), t0, t0, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 150 * kMs, 0.0f, 0.0f, 9.8f),
                                   t0 + 150 * kMs, t0 + 150 * kMs, &w);
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 160 * kMs, 0.0f),
                                         t0 + 160 * kMs, t0 + 160 * kMs, &w),
              "T3 initial frame 0");

        /* In hysteresis band z=8.1 (7.8 <= 8.1 <= 8.5, |z|/norm = 0.826 < 0.866): must STAY latched */
        const float hx = std::sqrt(9.8f * 9.8f - 8.1f * 8.1f);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 300 * kMs, hx, 0.0f, 8.1f),
                                   t0 + 300 * kMs, t0 + 300 * kMs, &w);
        Check(srv->flat_latched_, "T3 stays latched inside [7.8, 8.5] hysteresis band");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 350 * kMs, 1.0f),
                                          t0 + 350 * kMs, t0 + 350 * kMs, &w),
              "T3 suppresses jump inside hysteresis band @350ms");
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 800 * kMs, hx, 0.0f, 8.1f),
                                   t0 + 800 * kMs, t0 + 800 * kMs, &w);
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 850 * kMs, 1.0f),
                                          t0 + 850 * kMs, t0 + 850 * kMs, &w),
              "T3 suppresses jump inside hysteresis band @850ms (>250ms)");

        /* Exit below 7.8: z=7.7 -> start debounce at +1000ms */
        const float ex = std::sqrt(9.8f * 9.8f - 7.7f * 7.7f);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 1000 * kMs, ex, 0.0f, 7.7f),
                                   t0 + 1000 * kMs, t0 + 1000 * kMs, &w);
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1000 * kMs, 1.0f),
                                          t0 + 1000 * kMs, t0 + 1000 * kMs, &w),
              "T3 exit start @1000ms waits 250ms");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1249 * kMs, 1.0f),
                                          t0 + 1249 * kMs, t0 + 1249 * kMs, &w),
              "T3 exit @1249ms (249ms < 250ms) still suppressed");
        /* Bounce to 2.0 resets 250ms timer */
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1200 * kMs, 2.0f),
                                          t0 + 1200 * kMs, t0 + 1200 * kMs, &w),
              "T3 bounce 1->2 resets timer");
        /* Brief dip back to z=8.0 cancels pending exit */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 1350 * kMs, hx, 0.0f, 8.0f),
                                   t0 + 1350 * kMs, t0 + 1350 * kMs, &w);
        Check(!srv->flat_exit_pending_valid_, "T3 return to z>=7.8 cancels pending exit");

        /* Restart upright z=3.0 and hold 2.0 for full 250ms */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 1500 * kMs, 9.3f, 0.0f, 3.0f),
                                   t0 + 1500 * kMs, t0 + 1500 * kMs, &w);
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1500 * kMs, 2.0f),
                                          t0 + 1500 * kMs, t0 + 1500 * kMs, &w),
              "T3 fresh exit start @1500ms");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1749 * kMs, 2.0f),
                                          t0 + 1749 * kMs, t0 + 1749 * kMs, &w),
              "T3 still suppressed at 249ms");
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1750 * kMs, 2.0f),
                                         t0 + 1750 * kMs, t0 + 1750 * kMs, &w) &&
              Near(w.values[0], 2.0f) && !srv->flat_latched_,
              "T3 exited cleanly at exact 250ms emitting 2.0");

        /* On-change single-event flush via companion gravity heartbeat */
        const int64_t t5 = 30000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t5, 0.0f, 0.0f, 9.8f), t5, t5, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t5 + 150 * kMs, 0.0f, 0.0f, 9.8f),
                                   t5 + 150 * kMs, t5 + 150 * kMs, &w);
        Check(srv->flat_latched_, "T3b re-latched flat");
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t5 + 200 * kMs, 9.5f, 0.0f, 2.0f),
                                   t5 + 200 * kMs, t5 + 200 * kMs, &w);
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t5 + 200 * kMs, 3.0f),
                                          t5 + 200 * kMs, t5 + 200 * kMs, &w),
              "T3b single on-change 3.0 queued");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.5f, 0.0f, 2.0f,
                                                t5 + 400 * kMs);
        Check(!srv->MaybeFlushPendingDevOrientExitLocked(t5 + 400 * kMs, t5 + 400 * kMs, &w),
              "T3b no premature flush at +200ms");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.5f, 0.0f, 2.0f,
                                                t5 + 460 * kMs);
        Check(srv->MaybeFlushPendingDevOrientExitLocked(t5 + 460 * kMs, t5 + 460 * kMs, &w) &&
              w.sensor_id == DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION &&
              Near(w.values[0], 1.0f) && !srv->flat_latched_,
              "T3b on-change single event flushed at +260ms (SubHAL 3 -> OHOS 1)");

        /* T3c: Rotate while flat (on-change single event 3->1 suppressed while |z|=9.8),
         *      then lift upright (|z|=1.0) with NO second 279 event -> must flush 1.0 after >=250ms! */
        const int64_t t6 = 35000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t6, 0.0f, 0.0f, 9.8f), t6, t6, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t6 + 150 * kMs, 0.0f, 0.0f, 9.8f),
                                   t6 + 150 * kMs, t6 + 150 * kMs, &w);
        Check(srv->flat_latched_, "T3c latched flat");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t6 + 200 * kMs, 1.0f),
                                          t6 + 200 * kMs, t6 + 200 * kMs, &w),
              "T3c on-change 1.0 suppressed while flat");
        /* Lift upright at t6+400ms; no new 279 event arrives */
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.7f, 0.0f, 1.0f,
                                                t6 + 400 * kMs);
        Check(!srv->MaybeFlushPendingDevOrientExitLocked(t6 + 400 * kMs, t6 + 400 * kMs, &w),
              "T3c no immediate flush at lift +0ms");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.7f, 0.0f, 1.0f,
                                                t6 + 600 * kMs);
        Check(!srv->MaybeFlushPendingDevOrientExitLocked(t6 + 600 * kMs, t6 + 600 * kMs, &w),
              "T3c no premature flush at lift +200ms (<250ms)");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.7f, 0.0f, 1.0f,
                                                t6 + 660 * kMs);
        Check(srv->MaybeFlushPendingDevOrientExitLocked(t6 + 660 * kMs, t6 + 660 * kMs, &w) &&
              Near(w.values[0], 3.0f) && !srv->flat_latched_,
              "T3c rotate-while-flat on-change 1.0 flushed after 260ms upright (SubHAL 1 -> OHOS 3)");

        /* T3d: Jitter 1->2->1 while flat, then lift upright -> NO spurious 2.0, unlatches after >=250ms */
        const int64_t t7 = 40000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t7, 0.0f, 0.0f, 9.8f), t7, t7, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t7 + 150 * kMs, 0.0f, 0.0f, 9.8f),
                                   t7 + 150 * kMs, t7 + 150 * kMs, &w);
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t7 + 200 * kMs, 2.0f),
                                          t7 + 200 * kMs, t7 + 200 * kMs, &w),
              "T3d jitter 1->2 suppressed while flat");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t7 + 230 * kMs, 1.0f),
                                          t7 + 230 * kMs, t7 + 230 * kMs, &w),
              "T3d jitter 2->1 returns to latched orient");
        /* Brief <250ms upright dip back to z=8.0 stays latched (hysteresis intact) */
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 0.0f, 9.7f, 1.0f,
                                                t7 + 300 * kMs);
        Check(!srv->MaybeFlushPendingDevOrientExitLocked(t7 + 300 * kMs, t7 + 300 * kMs, &w),
              "T3d zero spurious flush on lift");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, hx, 0.0f, 8.0f,
                                                t7 + 450 * kMs);
        Check(srv->flat_latched_, "T3d brief 150ms upright returning to z=8.0 stays latched");
        /* Sustained >=250ms upright keeping orient=1 clears flat_latched_ cleanly */
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 0.0f, 9.7f, 1.0f,
                                                t7 + 500 * kMs);
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 0.0f, 9.7f, 1.0f,
                                                t7 + 760 * kMs);
        Check(!srv->flat_latched_, "T3d sustained >=250ms upright keeping same orient unlatches");
        Check(!srv->MaybeFlushPendingDevOrientExitLocked(t7 + 760 * kMs, t7 + 760 * kMs, &w),
              "T3d still zero spurious 2.0 after unlatch");
        /* Slight tilt to z=8.0 after unlatch must NOT immediately re-lock without crossing 8.5 */
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, hx, 0.0f, 8.0f,
                                                t7 + 900 * kMs);
        Check(!srv->flat_latched_, "T3d tilt to z=8.0 after unlatch does NOT bypass 8.5 threshold");
        delete srv;
    }

    /* T4: Gravity expiration > 1000ms Fail-Open */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *dor = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        struct dijun_sensor_event_wire w {};

        const int64_t t0 = 50000LL * kMs;
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0, 0.0f, 0.0f, 9.8f), t0, t0, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 150 * kMs, 0.0f, 0.0f, 9.8f),
                                   t0 + 150 * kMs, t0 + 150 * kMs, &w);
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 160 * kMs, 0.0f),
                                         t0 + 160 * kMs, t0 + 160 * kMs, &w),
              "T4 initial 0");
        /* Last grav at t0 + 150ms -> at t0 + 1150ms (delta==1000ms) STILL fresh */
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1150 * kMs, 1.0f),
                                          t0 + 1150 * kMs, t0 + 1150 * kMs, &w),
              "T4 delta==1000ms still fresh and suppressed");
        /* At t0 + 1151ms (delta==1001ms > 1000ms) EXPIRED -> Fail-Open passthrough (SubHAL 1 -> OHOS 3) */
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 1151 * kMs, 1.0f),
                                         t0 + 1151 * kMs, t0 + 1151 * kMs, &w) &&
              Near(w.values[0], 3.0f) && !srv->flat_latched_,
              "T4 delta==1001ms expired -> Fail-Open unlatched (SubHAL 1 -> OHOS 3)");
        delete srv;
    }

    /* T5: ACCEL(1) fallback when native GRAVITY(257) absent/expired, and native 257 priority */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *acc = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        struct dijun_sensor_event_wire w {};

        const int64_t t0 = 60000LL * kMs;
        srv->PackSubHalEventLocked(acc, MakeVec3Ev(1, 1, t0, 0.0f, 0.0f, 9.8f), t0, t0, &w);
        srv->PackSubHalEventLocked(acc, MakeVec3Ev(1, 1, t0 + 130 * kMs, 0.0f, 0.0f, 9.8f),
                                   t0 + 130 * kMs, t0 + 130 * kMs, &w);
        Check(srv->flat_latched_, "T5 ACCEL(1) fallback latches flat without 257");

        /* Native 257 arrives flat -> upright ACCEL(1) linear shake must NOT overwrite fresh 257 */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 200 * kMs, 0.0f, 0.0f, 9.8f),
                                   t0 + 200 * kMs, t0 + 200 * kMs, &w);
        srv->PackSubHalEventLocked(acc, MakeVec3Ev(1, 1, t0 + 300 * kMs, 9.5f, 0.0f, 1.0f),
                                   t0 + 300 * kMs, t0 + 300 * kMs, &w);
        Check(Near(srv->last_grav_z_, 9.8f), "T5 fresh native 257 prioritized over ACCEL(1)");

        /* After 257 expires (>1000ms), ACCEL(1) resumes updating cache */
        srv->PackSubHalEventLocked(acc, MakeVec3Ev(1, 1, t0 + 1250 * kMs, 9.5f, 0.0f, 1.2f),
                                   t0 + 1250 * kMs, t0 + 1250 * kMs, &w);
        Check(Near(srv->last_grav_z_, 1.2f), "T5 ACCEL(1) takes over once 257 expires");
        delete srv;
    }

    /* T6: 200ms companion activation (GRAVITY 257 & ACCEL 1 fallback + 20ms upgrade),
     *     IsHandleStillNeededLocked & TeardownSubHal */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        FakeSubHal fake;
        srv->subhal_iface_ = &fake;
        srv->active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);

        RuntimeSensor *dor = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *acc = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
        RuntimeSensor *gyr = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE);
        RuntimeSensor *mag = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD);
        RuntimeSensor *ori = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);

        grv->has_subhal = true; grv->subhal_handle = 257;
        acc->has_subhal = true; acc->subhal_handle = 101;
        gyr->has_subhal = true; gyr->subhal_handle = 102;
        mag->has_subhal = true; mag->subhal_handle = 106;
        dor->has_subhal = true; dor->subhal_handle = 279;

        /* Case A: native GRAVITY(257) available -> activated at 200ms */
        dor->enabled = true;
        srv->SyncDerivedOrientationDeps();
        Check(srv->fusion_.internal_grav_active, "T6a internal_grav_active=true");
        Check(!srv->fusion_.internal_acc_active, "T6a does not pull ACCEL when 257 exists");
        Check(srv->IsHandleStillNeededLocked(257), "T6a IsHandleStillNeededLocked(257)=true");
        bool saw_grav_batch_200 = false;
        bool saw_grav_act_on = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 257 && c.period_ns == 200000000LL) saw_grav_batch_200 = true;
            if (!c.is_batch && c.handle == 257 && c.enable) saw_grav_act_on = true;
        }
        Check(saw_grav_batch_200 && saw_grav_act_on, "T6a batched 257 @200ms and activated");

        fake.Clear();
        dor->enabled = false;
        srv->SyncDerivedOrientationDeps();
        Check(!srv->fusion_.internal_grav_active, "T6a internal_grav_active=false on disable");
        Check(!srv->IsHandleStillNeededLocked(257), "T6a IsHandleStillNeededLocked(257)=false");
        bool saw_grav_act_off = false;
        for (const auto &c : fake.calls) {
            if (!c.is_batch && c.handle == 257 && !c.enable) saw_grav_act_off = true;
        }
        Check(saw_grav_act_off, "T6a deactivated 257 when 279 disabled");

        /* Case B: TeardownSubHal cleans up internal_grav_active & deactivates handle 257 */
        dor->enabled = true;
        srv->SyncDerivedOrientationDeps();
        fake.Clear();
        srv->TeardownSubHal();
        Check(!srv->fusion_.internal_grav_active, "T6b TeardownSubHal resets internal_grav_active");
        bool saw_td_257 = false;
        for (const auto &c : fake.calls) {
            if (!c.is_batch && c.handle == 257 && !c.enable) saw_td_257 = true;
        }
        Check(saw_td_257, "T6b TeardownSubHal deactivated companion handle 257");

        /* Case C: GRAVITY(257) absent -> fallback to ACCEL(1) @200ms + upgrade to 20ms when 6-DoF active */
        srv->subhal_iface_ = &fake;
        fake.Clear();
        grv->has_subhal = false; grv->subhal_handle = -1;
        dor->enabled = true;
        ori->has_subhal = false; ori->enabled = false;
        srv->SyncDerivedOrientationDeps();
        Check(!srv->fusion_.internal_grav_active && srv->fusion_.internal_acc_active,
              "T6c fallback activates ACCEL(1)");
        bool saw_acc_200 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 101 && c.period_ns == 200000000LL) saw_acc_200 = true;
        }
        Check(saw_acc_200, "T6c ACCEL(1) fallback batched at 200ms");

        fake.Clear();
        ori->enabled = true; ori->sampling_ns = 20000000LL;
        srv->SyncDerivedOrientationDeps();
        bool saw_acc_20 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 101 && c.period_ns == 20000000LL) saw_acc_20 = true;
        }
        Check(saw_acc_20, "T6c ACCEL(1) upgraded 200ms -> 20ms for 6-DoF orientation");

        fake.Clear();
        ori->enabled = false;
        srv->SyncDerivedOrientationDeps();
        bool saw_acc_relax_200 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 101 && c.period_ns == 200000000LL) saw_acc_relax_200 = true;
        }
        Check(saw_acc_relax_200 && srv->fusion_.internal_acc_active,
              "T6c ACCEL(1) relaxed 20ms -> 200ms when only 279 remains");

        fake.Clear();
        dor->enabled = false;
        srv->SyncDerivedOrientationDeps();
        Check(!srv->fusion_.internal_acc_active && !srv->IsHandleStillNeededLocked(101),
              "T6c ACCEL(1) deactivated after 279 disabled");

        /* Case D: GRAVITY(257) external client upgrade/relax + slow SetBatch(2000ms) clamp + restore */
        grv->has_subhal = true; grv->subhal_handle = 257;
        grv->meta.min_delay_ns = 5000000LL;
        grv->meta.max_delay_ns = 5000000000LL;
        grv->enabled = false; grv->sampling_ns = 20000000LL;
        dor->enabled = true;
        fake.Clear();
        srv->SyncDerivedOrientationDeps();
        Check(srv->fusion_.internal_grav_active && srv->fusion_.internal_grav_delay_ns == 200000000LL,
              "T6d companion 257 starts at 200ms");

        /* External client enables 257 directly (no SetBatch) with sampling_ns=20ms -> upgrades! */
        fake.Clear();
        grv->enabled = true;
        srv->SyncDerivedOrientationDeps();
        bool saw_g_up20 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 257 && c.period_ns == 20000000LL) saw_g_up20 = true;
        }
        Check(saw_g_up20, "T6d companion 257 auto-upgraded 200ms -> 20ms for external client");

        /* External client disables 257 while 279 still active -> relaxes back to 200ms! */
        fake.Clear();
        grv->enabled = false;
        srv->SyncDerivedOrientationDeps();
        bool saw_g_rel200 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 257 && c.period_ns == 200000000LL) saw_g_rel200 = true;
        }
        Check(saw_g_rel200 && srv->fusion_.internal_grav_active,
              "T6d companion 257 auto-relaxed 20ms -> 200ms on external disable");

        /* Slow external client calls SetBatch(257, 2000ms) while 279 active -> clamped to 200ms! */
        grv->enabled = true;
        fake.Clear();
        {
            struct dijun_sc_hdr24 hdr {};
            hdr.opcode = DIJUN_SENSOR_OP_SET_BATCH;
            struct dijun_sensor_batch_req breq {};
            breq.sensor_id = DIJUN_OHOS_SENSOR_GRAVITY;
            breq.sampling_ns = 2000000000LL;
            srv->ProcessCommand(-1, hdr, reinterpret_cast<const uint8_t *>(&breq), sizeof(breq));
        }
        bool any_g_over_200 = false;
        bool saw_g_clamped_200 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 257) {
                if (c.period_ns > 200000000LL) any_g_over_200 = true;
                if (c.period_ns == 200000000LL) saw_g_clamped_200 = true;
            }
        }
        Check(saw_g_clamped_200 && !any_g_over_200 && grv->sampling_ns == 2000000000LL,
              "T6d slow SetBatch(257, 2000ms) clamped to 200ms without starving 1000ms TTL");

        /* Disabling 279 while slow external 257 stays enabled restores HW batch to 2000ms */
        fake.Clear();
        dor->enabled = false;
        srv->SyncDerivedOrientationDeps();
        bool saw_g_restore_2000 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 257 && c.period_ns == 2000000000LL) saw_g_restore_2000 = true;
        }
        Check(saw_g_restore_2000 && !srv->fusion_.internal_grav_active,
              "T6d disabling 279 restores slow external 257 batch to 2000ms");
        grv->enabled = false;

        /* Case E: Slow SetBatch(ACCEL=1, 2000ms) clamped to 200ms under 279 fallback */
        grv->has_subhal = false; grv->subhal_handle = -1;
        acc->meta.max_delay_ns = 5000000000LL;
        dor->enabled = true; ori->enabled = false;
        srv->SyncDerivedOrientationDeps();
        acc->enabled = true;
        fake.Clear();
        {
            struct dijun_sc_hdr24 hdr {};
            hdr.opcode = DIJUN_SENSOR_OP_SET_BATCH;
            struct dijun_sensor_batch_req breq {};
            breq.sensor_id = DIJUN_OHOS_SENSOR_ACCELEROMETER;
            breq.sampling_ns = 2000000000LL;
            srv->ProcessCommand(-1, hdr, reinterpret_cast<const uint8_t *>(&breq), sizeof(breq));
        }
        bool any_a_over_200 = false;
        for (const auto &c : fake.calls) {
            if (c.is_batch && c.handle == 101 && c.period_ns > 200000000LL) any_a_over_200 = true;
        }
        Check(!any_a_over_200 && srv->fusion_.internal_acc_delay_ns == 200000000LL,
              "T6e slow SetBatch(ACCEL, 2000ms) clamped to 200ms under 279 fallback");
        dor->enabled = false; acc->enabled = false;
        srv->SyncDerivedOrientationDeps();

        srv->subhal_iface_ = nullptr;
        delete srv;
    }

    /* T7: sensor_rotation.conf hot-config (flat_grav_hold=0 default, 1 soft-holds 257 only while flat) */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *acc = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
        struct dijun_sensor_event_wire w {};

        const int64_t t0 = 100000LL * kMs;
        /* Missing file -> flat_grav_hold=0 */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0, -0.10f, 0.05f, 9.80f), t0, t0, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 150 * kMs, -0.12f, 0.04f, 9.80f),
                                   t0 + 150 * kMs, t0 + 150 * kMs, &w);
        Check(srv->flat_latched_ && !srv->flat_grav_hold_enabled_, "T7a default flat_grav_hold=0");
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 200 * kMs, 0.30f, -0.25f, 9.79f),
                                   t0 + 200 * kMs, t0 + 200 * kMs, &w);
        Check(Near(w.values[0], 0.30f) && Near(w.values[1], -0.25f),
              "T7a default passes live GRAVITY(257) while flat");

        /* Enable flat_grav_hold=1 (+600ms exceeds 500ms poll interval) */
        Check(WriteFile(conf_path, "# hot config\nflat_grav_hold=1\n"), "T7b write conf=1");
        BumpMtime(conf_path, 1765000001, 1000);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 800 * kMs, 0.55f, -0.44f, 9.75f),
                                   t0 + 800 * kMs, t0 + 800 * kMs, &w);
        Check(srv->flat_grav_hold_enabled_, "T7b flat_grav_hold=1 loaded");
        Check(Near(w.values[0], -0.12f) && Near(w.values[1], 0.04f) && Near(w.values[2], 9.80f),
              "T7b GRAVITY(257) soft-locked to latched vector while flat");
        /* ACCEL(1) remains completely unheld! */
        srv->PackSubHalEventLocked(acc, MakeVec3Ev(1, 1, t0 + 820 * kMs, 0.88f, -0.66f, 9.71f),
                                   t0 + 820 * kMs, t0 + 820 * kMs, &w);
        Check(Near(w.values[0], 0.88f) && Near(w.values[1], -0.66f),
              "T7b ACCEL(1) NOT soft-locked by flat_grav_hold");
        /* Tilting upright (|z|<7.8) releases 257 hold IMMEDIATELY */
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0 + 900 * kMs, 8.40f, 0.0f, 5.00f),
                                   t0 + 900 * kMs, t0 + 900 * kMs, &w);
        Check(Near(w.values[0], 8.40f) && Near(w.values[2], 5.00f),
              "T7b GRAVITY(257) releases immediately on |z|<7.8");

        /* Commented / invalid / symlink conf rejected -> false */
        Check(!SensorBridgeServer::ParseFlatGravHoldConf("# flat_grav_hold=1\n"), "T7c comment ignored");
        Check(!SensorBridgeServer::ParseFlatGravHoldConf("flat_grav_hold=10\n"), "T7c invalid 10 ignored");
        Check(!SensorBridgeServer::ParseFlatGravHoldConf("flat_grav_hold=0\n"), "T7c explicit 0");
        Check(SensorBridgeServer::ParseFlatGravHoldConf("  flat_grav_hold = 1 # ok\n"), "T7c spaced 1");

        Check(::symlink(conf_path.c_str(), conf_link.c_str()) == 0, "T7d create symlink conf");
        ::setenv("DIJUN_SENSOR_ROTATION_CONF", conf_link.c_str(), 1);
        srv->RefreshSensorRotationConfLocked(t0 + 2000 * kMs);
        Check(!srv->flat_grav_hold_enabled_, "T7d symlink conf rejected (O_NOFOLLOW)");
        ::setenv("DIJUN_SENSOR_ROTATION_CONF", conf_path.c_str(), 1);

        /* T7e: Config with >300 bytes of leading comments is NOT truncated at 255 bytes */
        std::string long_conf;
        for (int i = 0; i < 8; ++i) {
            long_conf += "# leading comment padding line 0123456789abcdef0123456789\n";
        }
        long_conf += "flat_grav_hold=1\n";
        Check(long_conf.size() > 350U && WriteFile(conf_path, long_conf), "T7e write >350B conf");
        BumpMtime(conf_path, 1765000002, 2000);
        srv->RefreshSensorRotationConfLocked(t0 + 2600 * kMs);
        Check(srv->flat_grav_hold_enabled_, "T7e long conf (>350B) parsed without truncation");

        ::unlink(conf_link.c_str());
        ::unlink(conf_path.c_str());
        delete srv;
    }

    /* T8: Non-finite / extreme float values & TSan mutex safety */
    {
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *dor = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        struct dijun_sensor_event_wire w {};
        const float nan_v = std::numeric_limits<float>::quiet_NaN();
        const float inf_v = std::numeric_limits<float>::infinity();
        const int64_t t0 = 200000LL * kMs;
        Check(srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t0, nan_v, inf_v, -inf_v), t0, t0, &w) &&
              Near(w.values[0], 0.0f) && Near(w.values[1], 0.0f) && Near(w.values[2], 0.0f),
              "T8 NaN/Inf gravity sanitized without poisoning cache");
        Check(srv->last_grav_mono_ns_ == 0LL, "T8 cache untouched by NaN/Inf");
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0, 1e20f), t0, t0, &w) &&
              Near(w.values[0], 0.0f),
              "T8 extreme initial 279 clamped cleanly without UB");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t0 + 10 * kMs, nan_v),
                                          t0 + 10 * kMs, t0 + 10 * kMs, &w),
              "T8 subsequent NaN 279 dropped");

        /* Multi-threaded TSan check locking mu_ */
        std::atomic<bool> ok {true};
        std::thread th1([&]() {
            for (int i = 0; i < 200; ++i) {
                std::lock_guard<std::mutex> lk(srv->mu_);
                struct dijun_sensor_event_wire tw {};
                int64_t ts = t0 + (100 + i * 5) * kMs;
                srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, ts, 0.0f, 0.0f, 9.8f), ts, ts, &tw);
            }
        });
        std::thread th2([&]() {
            for (int i = 0; i < 200; ++i) {
                std::lock_guard<std::mutex> lk(srv->mu_);
                struct dijun_sensor_event_wire tw {};
                int64_t ts = t0 + (100 + i * 5) * kMs;
                (void)srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, ts, static_cast<float>(i % 4)), ts, ts, &tw);
            }
        });
        th1.join();
        th2.join();
        Check(ok.load(), "T8 concurrent TSan stress clean");
        delete srv;
    }

    /* T9: b000041 P0-3 DEVICE_ORIENTATION(279) 1<->3 OHOS polarity calibration,
     *     invalid displayOrientation=4 clamp/drop, hot-config A/B override,
     *     and audio L/R channel non-inversion check. */
    {
        ::unlink(conf_path.c_str());
        ::unlink(conf_link.c_str());
        const std::string dead_audio_sock = work + "/no_such_audio.v1";
        ::setenv("DIJUN_SENSOR_ROTATION_CONF", conf_path.c_str(), 1);
        ::setenv("DIJUN_AUDIO_SOCK_PATH", dead_audio_sock.c_str(), 1);
        auto *srv = make_srv();
        srv->InitCatalog();
        RuntimeSensor *grv = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_GRAVITY);
        RuntimeSensor *dor = srv->FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
        dor->enabled = true;
        struct dijun_sensor_event_wire w {};
        const int64_t t0 = 300000LL * kMs;

        /* T9a: Default swap enabled: 0->0, 1->3, 2->2, 3->1 + audio keeps raw 90/270 */
        Check(srv->dev_orient_swap_90_270_, "T9a default dev_orient_swap_90_270_=true");
        Check(MapDevOrientCodeForOhos(0, true) == 0 &&
              MapDevOrientCodeForOhos(1, true) == 3 &&
              MapDevOrientCodeForOhos(2, true) == 2 &&
              MapDevOrientCodeForOhos(3, true) == 1 &&
              MapDevOrientCodeForOhos(4, true) == 0 &&
              MapDevOrientCodeForOhos(-1, true) == 0,
              "T9a pure MapDevOrientCodeForOhos swap + invalid clamp");
        Check(MapDevOrientCodeForOhos(0, false) == 0 &&
              MapDevOrientCodeForOhos(1, false) == 1 &&
              MapDevOrientCodeForOhos(2, false) == 2 &&
              MapDevOrientCodeForOhos(3, false) == 3 &&
              MapDevOrientCodeForOhos(4, false) == 0,
              "T9a pure MapDevOrientCodeForOhos bypass + invalid clamp");
        Check(MapDevOrientValToAudioDeg(0.0f) == 0 &&
              MapDevOrientValToAudioDeg(1.0f) == 90 &&
              MapDevOrientValToAudioDeg(2.0f) == 180 &&
              MapDevOrientValToAudioDeg(3.0f) == 270,
              "T9a MapDevOrientValToAudioDeg unchanged (1->90, 3->270)");

        const float raw_seq[4] = { 0.0f, 1.0f, 2.0f, 3.0f };
        const float exp_ohos[4] = { 0.0f, 3.0f, 2.0f, 1.0f };
        const int32_t exp_audio[4] = { 0, 90, 180, 270 };
        auto read_audio_deg = [&srv]() -> int32_t {
            ::pthread_mutex_lock(&srv->audio_rot_mu_);
            const int32_t d = srv->audio_rot_last_deg_;
            ::pthread_mutex_unlock(&srv->audio_rot_mu_);
            return d;
        };
        for (int i = 0; i < 4; ++i) {
            int64_t ts = t0 + (i * 100) * kMs;
            srv->SetScreenOnForTest(true, ts);
            Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, ts, raw_seq[i]), ts, ts, &w) &&
                  Near(w.values[0], exp_ohos[i]) &&
                  Near(srv->last_valid_dev_orient_, raw_seq[i]),
                  "T9a full-quadrant SubHAL 0/1/2/3 -> OHOS 0/3/2/1 preserving raw latch");
            Check(read_audio_deg() == exp_audio[i],
                  "T9a audio rotation keeps physical 0/90/180/270 without inversion");
        }

        /* T9b: Invalid sentinel 4 / -1 / 5 dropped after valid latch; initial 4 clamped to 0 */
        const int64_t t_inv = t0 + 1000 * kMs;
        const uint64_t prev_inv = srv->dev_orient_invalid_cnt_;
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_inv, 4.0f), t_inv, t_inv, &w),
              "T9b invalid displayOrientation=4 dropped");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_inv + 10 * kMs, -1.0f),
                                          t_inv + 10 * kMs, t_inv + 10 * kMs, &w),
              "T9b invalid displayOrientation=-1 dropped");
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_inv + 20 * kMs, 5.0f),
                                          t_inv + 20 * kMs, t_inv + 20 * kMs, &w),
              "T9b invalid displayOrientation=5 dropped");
        Check(srv->dev_orient_invalid_cnt_ == prev_inv + 3ULL &&
              Near(srv->last_valid_dev_orient_, 3.0f),
              "T9b invalid codes counted without poisoning latch");

        srv->ResetDevOrientDeadzoneLocked(true);
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_inv + 100 * kMs, 4.0f),
                                         t_inv + 100 * kMs, t_inv + 100 * kMs, &w) &&
              Near(w.values[0], 0.0f) && Near(srv->last_valid_dev_orient_, 0.0f),
              "T9b initial displayOrientation=4 safely clamped to 0");

        /* T9c: Hot-config A/B override dev_orient_swap_90_270=0 / comment / invalid / symlink */
        Check(!SensorBridgeServer::ParseDevOrientSwapConf("dev_orient_swap_90_270=0\n"), "T9c parse 0");
        Check(SensorBridgeServer::ParseDevOrientSwapConf("dev_orient_swap_90_270=1\n"), "T9c parse 1");
        Check(SensorBridgeServer::ParseDevOrientSwapConf("# dev_orient_swap_90_270=0\n"), "T9c comment ignored");
        Check(SensorBridgeServer::ParseDevOrientSwapConf("dev_orient_swap_90_270=2\n"), "T9c invalid 2 ignored");
        Check(SensorBridgeServer::ParseDevOrientSwapConf("dev_orient_swap_90_270=0\ndev_orient_swap_90_270=1\n"),
              "T9c last valid wins");

        Check(WriteFile(conf_path, "dev_orient_swap_90_270=0\n"), "T9c write swap=0");
        BumpMtime(conf_path, 1765000010, 1000);
        const int64_t t_cfg = t0 + 3000 * kMs;
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_cfg, 1.0f), t_cfg, t_cfg, &w) &&
              !srv->dev_orient_swap_90_270_ && Near(w.values[0], 1.0f),
              "T9c A/B swap=0 passes SubHAL 1 -> OHOS 1");
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_cfg + 50 * kMs, 3.0f),
                                         t_cfg + 50 * kMs, t_cfg + 50 * kMs, &w) &&
              Near(w.values[0], 3.0f),
              "T9c A/B swap=0 passes SubHAL 3 -> OHOS 3");

        /* Symlink config rejected -> Fail-Safe back to swap=true (1->3) */
        Check(::symlink(conf_path.c_str(), conf_link.c_str()) == 0, "T9c create symlink");
        ::setenv("DIJUN_SENSOR_ROTATION_CONF", conf_link.c_str(), 1);
        const int64_t t_sym = t_cfg + 700 * kMs;
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_sym, 1.0f), t_sym, t_sym, &w) &&
              srv->dev_orient_swap_90_270_ && Near(w.values[0], 3.0f),
              "T9c symlink rejected -> Fail-Safe swap=true (1->3)");
        ::setenv("DIJUN_SENSOR_ROTATION_CONF", conf_path.c_str(), 1);
        ::unlink(conf_link.c_str());
        ::unlink(conf_path.c_str());

        /* T9d: Delayed exit flush preserves swap=true & raw audio mapping */
        const int64_t t_fl = t0 + 6000 * kMs;
        srv->ResetDevOrientDeadzoneLocked(true);
        srv->SetScreenOnForTest(true, t_fl);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t_fl, 0.0f, 0.0f, 9.8f), t_fl, t_fl, &w);
        srv->PackSubHalEventLocked(grv, MakeVec3Ev(257, 9, t_fl + 150 * kMs, 0.0f, 0.0f, 9.8f),
                                   t_fl + 150 * kMs, t_fl + 150 * kMs, &w);
        Check(srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_fl + 160 * kMs, 0.0f),
                                         t_fl + 160 * kMs, t_fl + 160 * kMs, &w) &&
              Near(w.values[0], 0.0f),
              "T9d latch initial portrait 0");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.5f, 0.0f, 2.0f,
                                                t_fl + 200 * kMs);
        Check(!srv->PackSubHalEventLocked(dor, MakeScalarEv(279, 27, t_fl + 200 * kMs, 1.0f),
                                          t_fl + 200 * kMs, t_fl + 200 * kMs, &w),
              "T9d queued on-change 1.0");
        srv->RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 9.5f, 0.0f, 2.0f,
                                                t_fl + 500 * kMs);
        srv->SetScreenOnForTest(true, t_fl + 500 * kMs);
        Check(srv->MaybeFlushPendingDevOrientExitLocked(t_fl + 500 * kMs, t_fl + 500 * kMs, &w) &&
              Near(w.values[0], 3.0f) && read_audio_deg() == 90,
              "T9d delayed exit flush emits OHOS 3 while audio stays 90");

        /* Stop audio rotation worker thread cleanly before deleting srv */
        srv->Shutdown();
        delete srv;
    }

    const int fd_end = CountOpenFds();
    const int fd_delta = fd_end - fd_init;
    Check(fd_delta == 0, "Strict fd_delta == 0");

    std::printf("MOD07_ORIENT279_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
                g_pass, g_fail, fd_init, fd_end, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
