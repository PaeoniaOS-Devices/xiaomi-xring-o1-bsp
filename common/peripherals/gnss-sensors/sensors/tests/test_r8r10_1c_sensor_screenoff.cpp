/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode unit test for R8-r10 Stage 1C sensor bridge screen-off idle fixes:
 *   1. SyncDerivedOrientationDeps() deactivates internal fusion/orientation SubHAL
 *      dependencies on screen-off and resumes them cleanly on screen-on.
 *   2. SyncScreenOffNonWakeupSubHal() suspends continuous non-wakeup IMU/orientation
 *      handles (e.g. leaked map/compass clients) on screen-off and replays Batch +
 *      Activate + Flush on screen-on while NEVER suspending wake-up or exempt sensors
 *      (PROXIMITY, PEDOMETER, AMBIENT_LIGHT, BAROMETER, or SENSOR_FLAG_WAKE_UP).
 *   3. Screen-off DIJUN_SENSOR_OP_ENABLE(1) / SET_BATCH defer hardware SubHAL calls
 *      while recording latest sampling_ns for screen-on replay; ENABLE(0) during
 *      screen-off prevents unwanted resume on subsequent screen-on.
 *   4. ActivateMappedSubHalSubscriptions() defers non-wakeup IMU handles when SubHAL
 *      finishes loading during screen-off while still activating exempt sensors.
 *   5. DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF=1 opt-out preserves continuous IMU across
 *      screen-off when explicitly requested.
 *   6. ComputeSubHalReprobeDelayNs() enforces 10000ms screen-off floor unless
 *      DIJUN_SENSOR_REPROBE_INTERVAL_MS is explicitly set.
 *   7. fd_delta == 0.
 */
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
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
        std::fprintf(stderr, "FAIL: %s\n", msg);
    }
}

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (struct dirent *e = ::readdir(d)) {
        if (e->d_name[0] != '.') ++n;
    }
    ::closedir(d);
    return n;
}

bool WriteFile(const std::string &p, const std::string &s)
{
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, s.data(), s.size());
    ::close(fd);
    return w == static_cast<ssize_t>(s.size());
}

struct FakeSubHalCall {
    char kind; /* 'A'=activate, 'B'=batch, 'F'=flush */
    int32_t handle;
    bool enabled;
    int64_t sampling_ns;
    int64_t report_ns;
};

struct FakeSubHalObj {
    void **vtable;
};

std::vector<FakeSubHalCall> g_calls;

HidlReturnResult FakeActivate(void * /*self*/, int32_t handle, bool enabled)
{
    g_calls.push_back({'A', handle, enabled, 0LL, 0LL});
    return HidlReturnResult();
}

HidlReturnResult FakeBatch(void * /*self*/, int32_t handle, int64_t sampling_ns, int64_t report_ns)
{
    g_calls.push_back({'B', handle, false, sampling_ns, report_ns});
    return HidlReturnResult();
}

HidlReturnResult FakeFlush(void * /*self*/, int32_t handle)
{
    g_calls.push_back({'F', handle, false, 0LL, 0LL});
    return HidlReturnResult();
}

bool HasCall(char kind, int32_t handle, bool enabled = false, bool check_en = false)
{
    for (const auto &c : g_calls) {
        if (c.kind == kind && c.handle == handle && (!check_en || c.enabled == enabled)) {
            return true;
        }
    }
    return false;
}

int64_t LastBatchNs(int32_t handle)
{
    int64_t res = -1LL;
    for (const auto &c : g_calls) {
        if (c.kind == 'B' && c.handle == handle) {
            res = c.sampling_ns;
        }
    }
    return res;
}

void SetupSubHalSensor(SensorBridgeServer &srv, int32_t sid, int32_t handle, uint32_t flags = 0U)
{
    RuntimeSensor *s = srv.FindSensorLocked(sid);
    if (s != nullptr) {
        s->has_subhal = true;
        s->subhal_handle = handle;
        s->subhal_flags = flags;
        s->enabled = false;
        s->screen_off_suspended = false;
        s->sampling_ns = 20000000LL;
        s->report_ns = 0LL;
    }
}

void SendCmdAndDrainRsp(SensorBridgeServer &srv, int client_fd, int server_fd,
                        uint16_t opcode, const void *payload, size_t plen)
{
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = 1U;
    hdr.payload_len = static_cast<uint32_t>(plen);
    srv.ProcessCommand(server_fd, hdr, reinterpret_cast<const uint8_t *>(payload), plen);
    uint8_t rsp[256];
    (void)::recv(client_fd, rsp, sizeof(rsp), MSG_DONTWAIT);
}

} // namespace

int main()
{
    const int fd0 = CountOpenFds();
    const char *tmp = ::getenv("TMPDIR");
    const std::string dir = std::string(tmp ? tmp : ".") + "/r8r10_1c_sns_" + std::to_string(::getpid());
    (void)::mkdir(dir.c_str(), 0755);
    const std::string scr = dir + "/enabled";
    const std::string dpms = dir + "/dpms";
    const std::string btconf = dir + "/backtap.conf";
    const std::string logp = dir + "/bridge.log";
    const std::string sock = dir + "/sns.sock";

    ::setenv("DIJUN_SCREEN_STATE_PATH", scr.c_str(), 1);
    ::setenv("DIJUN_SCREEN_DPMS_PATH", dpms.c_str(), 1);
    ::setenv("DIJUN_BACKTAP_CONF_PATH", btconf.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", logp.c_str(), 1);
    ::unsetenv("DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF");
    ::unsetenv("DIJUN_SENSOR_REPROBE_INTERVAL_MS");
    (void)WriteFile(btconf, "enabled=0\n");

    void *fake_vt[32] {};
    fake_vt[SensorBridgeServer::kSlotActivate] = reinterpret_cast<void *>(&FakeActivate);
    fake_vt[SensorBridgeServer::kSlotBatch] = reinterpret_cast<void *>(&FakeBatch);
    fake_vt[SensorBridgeServer::kSlotFlush] = reinterpret_cast<void *>(&FakeFlush);
    FakeSubHalObj fake_obj { fake_vt };

    BridgeConfig cfg {};
    cfg.sock_path = sock.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    srv.subhal_iface_ = &fake_obj;

    constexpr int32_t kHAcc = 101;
    constexpr int32_t kHGyr = 102;
    constexpr int32_t kHMag = 103;
    constexpr int32_t kHRotv = 104;
    constexpr int32_t kHGrav = 105;
    constexpr int32_t kHProx = 106;
    constexpr int32_t kHAls = 107;
    constexpr int32_t kHPedo = 108;
    constexpr int32_t kHWakeAcc = 109;

    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_ACCELEROMETER, kHAcc, 0U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_GYROSCOPE, kHGyr, 0U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_MAGNETIC_FIELD, kHMag, 0U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_ROTATION_VECTOR, kHRotv, 0U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_GRAVITY, kHGrav, 0U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_PROXIMITY, kHProx, 1U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, kHAls, 0U);
    SetupSubHalSensor(srv, DIJUN_OHOS_SENSOR_PEDOMETER, kHPedo, 0U);

    /* T1: Screen-ON derived orientation deps activate internal sensors; Screen-OFF deactivates them */
    Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "On\n"), "T1: set screen ON");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    RuntimeSensor *ori = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_ORIENTATION);
    RuntimeSensor *devo = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION);
    Check(ori != nullptr && devo != nullptr, "T1: orientation & device_orientation present");
    ori->has_subhal = false;
    ori->derived_from_rotv = true;
    ori->enabled = true;
    devo->enabled = true;
    g_calls.clear();
    srv.SyncDerivedOrientationDeps();
    Check(srv.fusion_.internal_rotv_active && srv.fusion_.internal_grav_active && srv.fusion_.internal_mag_active,
          "T1a: screen-ON SyncDerivedOrientationDeps activates internal rotv/grav/mag");
    Check(HasCall('A', kHRotv, true, true) && HasCall('A', kHGrav, true, true) && HasCall('A', kHMag, true, true),
          "T1b: screen-ON SubHAL Activate(true) called for rotv/grav/mag");

    Check(WriteFile(scr, "disabled\n") && WriteFile(dpms, "Off\n"), "T1: set screen OFF");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    g_calls.clear();
    srv.SyncDerivedOrientationDeps();
    Check(!srv.fusion_.internal_rotv_active && !srv.fusion_.internal_grav_active &&
              !srv.fusion_.internal_mag_active && !srv.fusion_.internal_acc_active &&
              !srv.fusion_.internal_gyro_active,
          "T1c: screen-OFF SyncDerivedOrientationDeps clears all internal flags");
    Check(HasCall('A', kHRotv, false, true) && HasCall('A', kHGrav, false, true) && HasCall('A', kHMag, false, true),
          "T1d: screen-OFF SubHAL Activate(false) called for rotv/grav/mag");

    Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "On\n"), "T1: restore screen ON");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    g_calls.clear();
    srv.SyncDerivedOrientationDeps();
    Check(srv.fusion_.internal_rotv_active && srv.fusion_.internal_grav_active && srv.fusion_.internal_mag_active,
          "T1e: screen-ON restores internal orientation deps");
    ori->enabled = false;
    devo->enabled = false;
    srv.SyncDerivedOrientationDeps();

    /* T2: Screen-OFF suspends leaked external non-wakeup IMU handles while preserving PROX/ALS/PEDO/WAKE_UP */
    RuntimeSensor *acc = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
    RuntimeSensor *gyr = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_GYROSCOPE);
    RuntimeSensor *prox = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
    RuntimeSensor *als = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
    RuntimeSensor *pedo = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_PEDOMETER);
    RuntimeSensor *mag = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_MAGNETIC_FIELD);
    acc->enabled = true; acc->sampling_ns = 5000000LL;
    gyr->enabled = true; gyr->sampling_ns = 10000000LL;
    mag->enabled = true; mag->subhal_flags = 1U; /* simulated hardware wake-up bit must NOT suspend */
    prox->enabled = true;
    als->enabled = true;
    pedo->enabled = true;

    Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "Off\n"), "T2: DOZE_SUSPEND (enabled + dpms Off)");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    g_calls.clear();
    srv.SyncScreenOffNonWakeupSubHal();
    Check(acc->screen_off_suspended && gyr->screen_off_suspended,
          "T2a: non-wakeup Accel & Gyro marked screen_off_suspended");
    Check(HasCall('A', kHAcc, false, true) && HasCall('A', kHGyr, false, true),
          "T2b: SubHAL Activate(false) called for non-wakeup Accel & Gyro");
    Check(!prox->screen_off_suspended && !als->screen_off_suspended &&
              !pedo->screen_off_suspended && !mag->screen_off_suspended,
          "T2c: PROX, ALS, PEDO, and WAKE_UP-flagged Mag are NEVER suspended");
    Check(!HasCall('A', kHProx, false, true) && !HasCall('A', kHAls, false, true) &&
              !HasCall('A', kHPedo, false, true) && !HasCall('A', kHMag, false, true),
          "T2d: SubHAL Activate(false) NOT called for exempt sensors");

    /* T3: Screen-OFF ENABLE(1) & SET_BATCH defer SubHAL; ENABLE(0) cancels deferred resume */
    int sp[2] {-1, -1};
    Check(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0, "T3: socketpair");
    if (sp[0] >= 0 && sp[1] >= 0) {
        g_calls.clear();
        struct dijun_sensor_batch_req breq {};
        breq.sensor_id = DIJUN_OHOS_SENSOR_ACCELEROMETER;
        breq.sampling_ns = 8000000LL;
        breq.report_ns = 0LL;
        SendCmdAndDrainRsp(srv, sp[0], sp[1], DIJUN_SENSOR_OP_SET_BATCH, &breq, sizeof(breq));
        Check(g_calls.empty() && acc->sampling_ns == 8000000LL,
              "T3a: SET_BATCH during screen-off updates sampling_ns without waking SubHAL");

        struct dijun_sensor_batch_req breq_rv {};
        breq_rv.sensor_id = DIJUN_OHOS_SENSOR_ROTATION_VECTOR;
        breq_rv.sampling_ns = 12000000LL;
        breq_rv.report_ns = 0LL;
        SendCmdAndDrainRsp(srv, sp[0], sp[1], DIJUN_SENSOR_OP_SET_BATCH, &breq_rv, sizeof(breq_rv));
        RuntimeSensor *rv = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
        Check(g_calls.empty() && rv->sampling_ns == 12000000LL,
              "T3b0: SET_BATCH before ENABLE(1) on disabled non-wakeup ROTV during screen-off defers SubHAL");

        struct dijun_sensor_enable_req ereq_on { DIJUN_OHOS_SENSOR_ROTATION_VECTOR, 1 };
        SendCmdAndDrainRsp(srv, sp[0], sp[1], DIJUN_SENSOR_OP_ENABLE, &ereq_on, sizeof(ereq_on));
        Check(rv->enabled && rv->screen_off_suspended && !HasCall('A', kHRotv, true, true),
              "T3b: ENABLE(1) for non-wakeup ROTV during screen-off defers SubHAL activation");

        struct dijun_sensor_enable_req ereq_off { DIJUN_OHOS_SENSOR_GYROSCOPE, 0 };
        SendCmdAndDrainRsp(srv, sp[0], sp[1], DIJUN_SENSOR_OP_ENABLE, &ereq_off, sizeof(ereq_off));
        Check(!gyr->enabled && !gyr->screen_off_suspended,
              "T3c: ENABLE(0) during screen-off clears both enabled & screen_off_suspended");

        ::close(sp[0]);
        ::close(sp[1]);
    }

    /* T4: Screen-ON replays Batch(latest_ns) + Activate(true) + Flush for Accel & ROTV, NOT disabled Gyro */
    Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "On\n"), "T4: screen back ON");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    g_calls.clear();
    srv.SyncScreenOffNonWakeupSubHal();
    RuntimeSensor *rv = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_ROTATION_VECTOR);
    Check(!acc->screen_off_suspended && !rv->screen_off_suspended,
          "T4a: screen-ON clears screen_off_suspended on Accel & ROTV");
    Check(LastBatchNs(kHAcc) == 8000000LL && HasCall('A', kHAcc, true, true) && HasCall('F', kHAcc),
          "T4b: Accel resumed with updated 8ms Batch + Activate(true) + Flush");
    Check(LastBatchNs(kHRotv) == 12000000LL && HasCall('A', kHRotv, true, true) && HasCall('F', kHRotv),
          "T4c: deferred ROTV replayed 12ms Batch + Activate(true) + Flush on screen-ON");
    Check(!HasCall('A', kHGyr, true, true),
          "T4d: Gyro disabled during screen-off is NOT resumed on screen-ON");

    /* T5: Opt-out DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF=1 keeps IMU active during screen-off */
    ::setenv("DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF", "1", 1);
    Check(WriteFile(scr, "disabled\n") && WriteFile(dpms, "Off\n"), "T5: screen OFF with opt-out");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    g_calls.clear();
    srv.SyncScreenOffNonWakeupSubHal();
    Check(!acc->screen_off_suspended && g_calls.empty(),
          "T5: DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF=1 skips screen-off IMU suspension");
    ::unsetenv("DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF");

    /* T6: ActivateMappedSubHalSubscriptions during screen-off defers IMU but activates PROX */
    acc->screen_off_suspended = false;
    rv->screen_off_suspended = false;
    prox->enabled = true;
    als->enabled = false;
    pedo->enabled = false;
    mag->enabled = false;
    srv.backtap_.screen_cache_mono_ns = 0LL;
    g_calls.clear();
    srv.ActivateMappedSubHalSubscriptions();
    Check(acc->screen_off_suspended && rv->screen_off_suspended &&
              !HasCall('A', kHAcc, true, true) && !HasCall('A', kHRotv, true, true),
          "T6a: hot-replay during screen-off defers non-wakeup Accel & ROTV");
    Check(HasCall('A', kHProx, true, true),
          "T6b: hot-replay during screen-off still activates PROXIMITY");

    /* T7: Screen-off SubHAL reprobe delay floor == 10000ms unless env override set */
    srv.subhal_preflight_timeout_streak_.store(0U, std::memory_order_relaxed);
    srv.subhal_reprobe_attempts_.store(0U, std::memory_order_relaxed);
    srv.screen_on_hint_.store(false, std::memory_order_release);
    Check(srv.ComputeSubHalReprobeDelayNs() == static_cast<int64_t>(kRunLoopPollScreenOffMs) * 1000000LL,
          "T7a: screen-off reprobe delay floored to 10000ms (no 1..5s polling)");
    srv.screen_on_hint_.store(true, std::memory_order_release);
    Check(srv.ComputeSubHalReprobeDelayNs() == 1000000000LL,
          "T7b: screen-on initial reprobe delay stays 1000ms");
    ::setenv("DIJUN_SENSOR_REPROBE_INTERVAL_MS", "250", 1);
    srv.screen_on_hint_.store(false, std::memory_order_release);
    Check(srv.ComputeSubHalReprobeDelayNs() == 250000000LL,
          "T7c: explicit DIJUN_SENSOR_REPROBE_INTERVAL_MS override still honored");
    ::unsetenv("DIJUN_SENSOR_REPROBE_INTERVAL_MS");

    /* T7d: Screen-ON transition clamps a 10s screen-off reprobe deadline down to <= screen-on delay */
    srv.subhal_reprobe_pending_.store(true, std::memory_order_release);
    srv.screen_on_hint_.store(false, std::memory_order_release);
    const int64_t t_base = 100000000000LL;
    srv.ScheduleNextSubHalReprobe(t_base);
    const int64_t off_due = srv.next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire);
    Check(off_due >= t_base + 10000000000LL, "T7d0: screen-off scheduled >= 10s ahead");
    srv.screen_on_hint_.store(true, std::memory_order_release);
    srv.subhal_reprobe_attempts_.store(0U, std::memory_order_relaxed);
    srv.ClampReprobeDeadlineForScreenOn(t_base + 1000000000LL);
    const int64_t clamped_due = srv.next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire);
    Check(clamped_due == t_base + 2000000000LL && clamped_due < off_due,
          "T7d1: screen-ON clamps 10s screen-off reprobe deadline down to screen-on delay");
    srv.subhal_reprobe_pending_.store(false, std::memory_order_release);

    /* T8: P0-1 regression - BackTap enabled + external Accel/Gyro across screen-off/on via
     * ProcessCommand(ENABLE AMBIENT_LIGHT), RunLoop bottom sync, and !want_active cross-transitions */
    {
        Check(WriteFile(btconf, "enabled=1\ndouble_tap=screenshot\ntriple_tap=notification\n"),
              "T8: write backtap enabled=1 fixture");
        srv.backtap_.conf_cache_mono_ns = 0LL;
        srv.als_aux_.prox_near = false;
        acc->enabled = true; acc->screen_off_suspended = false; acc->sampling_ns = 5000000LL; acc->report_ns = 0LL;
        gyr->enabled = true; gyr->screen_off_suspended = false; gyr->sampling_ns = 10000000LL; gyr->report_ns = 0LL;
        rv->enabled = false; rv->screen_off_suspended = false;
        als->enabled = false;
        prox->enabled = false;

        Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "On\n"), "T8a: initial screen ON");
        srv.backtap_.screen_cache_mono_ns = 0LL;
        g_calls.clear();
        srv.SyncScreenStateDependentSubHal(srv.QueryEffectiveScreenOn());
        Check(srv.backtap_.action_enabled && srv.backtap_.internal_accel_active && srv.backtap_.internal_gyro_active,
              "T8a: BackTap active with external Accel+Gyro on screen-ON");

        /* Screen OFF: must tear down BackTap keepalive and suspend external Accel+Gyro */
        Check(WriteFile(scr, "disabled\n") && WriteFile(dpms, "Off\n"), "T8b: screen OFF");
        srv.backtap_.screen_cache_mono_ns = 0LL;
        g_calls.clear();
        srv.SyncScreenStateDependentSubHal(srv.QueryEffectiveScreenOn());
        Check(!srv.backtap_.internal_accel_active && !srv.backtap_.internal_gyro_active &&
                  acc->screen_off_suspended && gyr->screen_off_suspended,
              "T8b0: screen-OFF clears BackTap keepalive and marks Accel+Gyro suspended");
        Check(HasCall('A', kHAcc, false, true) && HasCall('A', kHGyr, false, true),
              "T8b1: screen-OFF calls SubHAL Activate(false) for Accel+Gyro");

        /* Screen ON + immediate ProcessCommand(ENABLE AMBIENT_LIGHT): must Activate(true) + Flush Accel & Gyro */
        Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "On\n"), "T8c: screen ON before ENABLE ALS");
        int sp8[2] {-1, -1};
        Check(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp8) == 0, "T8c: socketpair");
        if (sp8[0] >= 0 && sp8[1] >= 0) {
            g_calls.clear();
            struct dijun_sensor_enable_req als_on { DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 1 };
            SendCmdAndDrainRsp(srv, sp8[0], sp8[1], DIJUN_SENSOR_OP_ENABLE, &als_on, sizeof(als_on));
            Check(!acc->screen_off_suspended && !gyr->screen_off_suspended &&
                      srv.backtap_.internal_accel_active && srv.backtap_.internal_gyro_active,
                  "T8c0: ENABLE ALS on screen-ON clears suspended flags and restores BackTap keepalive");
            Check(HasCall('A', kHAcc, true, true) && HasCall('A', kHGyr, true, true) &&
                      HasCall('F', kHAcc) && HasCall('F', kHGyr),
                  "T8c1: ENABLE ALS on screen-ON MUST call SubHAL Activate(true)+Flush for Accel & Gyro");
            ::close(sp8[0]);
            ::close(sp8[1]);
        }

        /* Screen OFF again -> Screen ON via RunLoop bottom SyncScreenStateDependentSubHal path */
        Check(WriteFile(scr, "disabled\n") && WriteFile(dpms, "Off\n"), "T8d: second screen OFF");
        srv.backtap_.screen_cache_mono_ns = 0LL;
        srv.SyncScreenStateDependentSubHal(srv.QueryEffectiveScreenOn());
        Check(acc->screen_off_suspended && gyr->screen_off_suspended &&
                  !srv.backtap_.internal_accel_active && !srv.backtap_.internal_gyro_active,
              "T8d0: second screen-OFF suspended cleanly");

        Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "On\n"), "T8d: second screen ON");
        srv.backtap_.screen_cache_mono_ns = 0LL;
        g_calls.clear();
        srv.SyncScreenStateDependentSubHal(srv.QueryEffectiveScreenOn());
        Check(HasCall('A', kHAcc, true, true) && HasCall('A', kHGyr, true, true) &&
                  HasCall('F', kHAcc) && HasCall('F', kHGyr),
              "T8d1: RunLoop bottom unified sync MUST call SubHAL Activate(true)+Flush for Accel & Gyro");

        /* Direct out-of-order defense: calling SyncBackTapAccelKeepalive alone while external suspended still activates */
        acc->screen_off_suspended = true;
        gyr->screen_off_suspended = true;
        srv.backtap_.internal_accel_active = false;
        srv.backtap_.internal_gyro_active = false;
        g_calls.clear();
        srv.SyncBackTapAccelKeepalive();
        Check(HasCall('A', kHAcc, true, true) && HasCall('A', kHGyr, true, true),
              "T8e0: SyncBackTapAccelKeepalive uses was_needed (not raw enabled) so hardware activates");
        /* !want_active while external is screen_off_suspended MUST deactivate hardware (not treat as active ext) */
        srv.als_aux_.prox_near = true;
        g_calls.clear();
        srv.SyncBackTapAccelKeepalive();
        Check(HasCall('A', kHAcc, false, true) && HasCall('A', kHGyr, false, true) &&
                  !HasCall('B', kHAcc) && !HasCall('B', kHGyr),
              "T8e1: !want_active with suspended external deactivates hardware without stale ext Batch");

        /* !want_active while external is live (screen_off_suspended==false) keeps hardware active & restores ext Batch */
        srv.als_aux_.prox_near = false;
        acc->screen_off_suspended = false;
        gyr->screen_off_suspended = false;
        acc->sampling_ns = 20000000LL;
        gyr->sampling_ns = 20000000LL;
        srv.SyncBackTapAccelKeepalive();
        srv.als_aux_.prox_near = true;
        g_calls.clear();
        srv.SyncBackTapAccelKeepalive();
        Check(!HasCall('A', kHAcc, false, true) && !HasCall('A', kHGyr, false, true) &&
                  LastBatchNs(kHAcc) == 20000000LL && LastBatchNs(kHGyr) == 20000000LL,
              "T8e2: !want_active with live external keeps SubHAL active and restores external Batch rate");

        srv.als_aux_.prox_near = false;
        acc->enabled = false;
        gyr->enabled = false;
        als->enabled = false;
        (void)WriteFile(btconf, "enabled=0\n");
        srv.backtap_.conf_cache_mono_ns = 0LL;
        srv.SyncBackTapAccelKeepalive();
    }

    /* T9: P2-4 regression - concurrent atomic CAS min in ClampReprobeDeadlineForScreenOn */
    {
        srv.subhal_reprobe_pending_.store(true, std::memory_order_release);
        srv.screen_on_hint_.store(true, std::memory_order_release);
        srv.subhal_preflight_timeout_streak_.store(0U, std::memory_order_relaxed);
        srv.subhal_reprobe_attempts_.store(0U, std::memory_order_relaxed);
        const int64_t base = 500000000000LL;
        srv.next_subhal_reprobe_mono_ns_.store(base + 50000000000LL, std::memory_order_release);
        std::thread t1([&]() { srv.ClampReprobeDeadlineForScreenOn(base + 5000000000LL); });
        std::thread t2([&]() { srv.ClampReprobeDeadlineForScreenOn(base + 1000000000LL); });
        std::thread t3([&]() { srv.ClampReprobeDeadlineForScreenOn(base + 3000000000LL); });
        t1.join();
        t2.join();
        t3.join();
        Check(srv.next_subhal_reprobe_mono_ns_.load(std::memory_order_acquire) == base + 2000000000LL,
              "T9: concurrent ClampReprobeDeadlineForScreenOn CAS converges to exact minimum deadline");
        srv.subhal_reprobe_pending_.store(false, std::memory_order_release);
    }

    (void)kHWakeAcc;
    srv.subhal_iface_ = nullptr;
    ::unsetenv("DIJUN_BACKTAP_CONF_PATH");
    (void)::unlink(scr.c_str());
    (void)::unlink(dpms.c_str());
    (void)::unlink(btconf.c_str());
    (void)::unlink(logp.c_str());
    (void)::unlink(sock.c_str());
    (void)::rmdir(dir.c_str());
    Check(CountOpenFds() == fd0, "FINAL: fd_delta == 0");
    std::printf("TEST_R8R10_1C_SENSOR_SCREENOFF pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
