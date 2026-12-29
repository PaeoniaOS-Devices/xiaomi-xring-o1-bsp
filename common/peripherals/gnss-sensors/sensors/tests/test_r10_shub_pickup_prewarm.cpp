/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan / TSan) unit test for R10 Track 3:
 *   XRING O1 SHUB 97-sensor priority matching + micro-amp HW Wakeup PICK_UP +
 *   cross-track 0x0009 / 0x0081 wire protocol + pocket/screen-on/1500ms guards +
 *   EAGAIN/disconnect non-blocking cleanup + screen-off LSM6DSV320X suspend preservation.
 */
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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

bool WriteTextFile(const std::string &p, const std::string &s)
{
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, s.data(), s.size());
    ::close(fd);
    return w == static_cast<ssize_t>(s.size());
}

std::string ReadTextFile(const std::string &p)
{
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t r = ::read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        out.append(buf, static_cast<size_t>(r));
    }
    ::close(fd);
    return out;
}

struct FakeSubHalCall {
    char kind;
    int32_t handle;
    bool enabled;
    int64_t sampling_ns;
    int64_t report_ns;
    pthread_t tid;
};

struct FakeSubHalObj {
    void **vtable;
};

std::mutex g_calls_mu;
std::vector<FakeSubHalCall> g_calls;

HidlReturnResult FakeActivate(void *, int32_t handle, bool enabled)
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    g_calls.push_back({'A', handle, enabled, 0LL, 0LL, ::pthread_self()});
    return HidlReturnResult();
}

HidlReturnResult FakeBatch(void *, int32_t handle, int64_t sampling_ns, int64_t report_ns)
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    g_calls.push_back({'B', handle, false, sampling_ns, report_ns, ::pthread_self()});
    return HidlReturnResult();
}

HidlReturnResult FakeFlush(void *, int32_t handle)
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    g_calls.push_back({'F', handle, false, 0LL, 0LL, ::pthread_self()});
    return HidlReturnResult();
}

void ClearCalls()
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    g_calls.clear();
}

bool HasCall(char kind, int32_t handle, bool enabled = false, bool check_en = false)
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    for (const auto &c : g_calls) {
        if (c.kind == kind && c.handle == handle && (!check_en || c.enabled == enabled)) {
            return true;
        }
    }
    return false;
}

bool HasActivateOnThread(pthread_t tid)
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    for (const auto &c : g_calls) {
        if (c.kind == 'A' && ::pthread_equal(c.tid, tid)) {
            return true;
        }
    }
    return false;
}

int64_t FindBatchSamplingNs(int32_t handle)
{
    std::lock_guard<std::mutex> lk(g_calls_mu);
    for (const auto &c : g_calls) {
        if (c.kind == 'B' && c.handle == handle) {
            return c.sampling_ns;
        }
    }
    return -1LL;
}

int ConnectSeqpacket(const std::string &sock_path)
{
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(sa.sun_path)) {
        ::close(fd);
        return -1;
    }
    std::memcpy(sa.sun_path, sock_path.c_str(), sock_path.size() + 1U);
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool RpcSendRecv(int fd, uint16_t opcode, uint32_t seq_id,
                 const void *req_pl, uint32_t req_len,
                 struct dijun_sc_hdr24 *out_hdr,
                 uint8_t *out_pl, size_t out_cap, int timeout_ms = 1000)
{
    uint8_t tx[256] {};
    if (sizeof(struct dijun_sc_hdr24) + req_len > sizeof(tx)) return false;
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_id;
    hdr.payload_len = req_len;
    std::memcpy(tx, &hdr, sizeof(hdr));
    if (req_pl && req_len > 0U) {
        std::memcpy(tx + sizeof(hdr), req_pl, req_len);
    }
    if (::send(fd, tx, sizeof(hdr) + req_len, MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof(hdr) + req_len)) {
        return false;
    }
    struct pollfd pfd { fd, POLLIN, 0 };
    if (::poll(&pfd, 1, timeout_ms) <= 0) return false;
    uint8_t rx[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD] {};
    ssize_t n = ::recv(fd, rx, sizeof(rx), 0);
    if (n < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) return false;
    std::memcpy(out_hdr, rx, sizeof(*out_hdr));
    size_t plen = static_cast<size_t>(n) - sizeof(*out_hdr);
    if (out_pl && out_cap > 0U && plen > 0U) {
        size_t cpy = plen < out_cap ? plen : out_cap;
        std::memcpy(out_pl, rx + sizeof(*out_hdr), cpy);
    }
    return true;
}

bool WaitRecvPickupEvent(int fd, struct dijun_sc_hdr24 *out_hdr,
                         struct dijun_pickup_event_wire *out_pev, int timeout_ms)
{
    struct pollfd pfd { fd, POLLIN, 0 };
    if (::poll(&pfd, 1, timeout_ms) <= 0) return false;
    uint8_t rx[256] {};
    ssize_t n = ::recv(fd, rx, sizeof(rx), 0);
    if (n != static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24) + sizeof(struct dijun_pickup_event_wire))) {
        return false;
    }
    std::memcpy(out_hdr, rx, sizeof(*out_hdr));
    std::memcpy(out_pev, rx + sizeof(*out_hdr), sizeof(*out_pev));
    return true;
}

void FeedPickupSubHalEvent(SensorBridgeServer &srv, int32_t handle, int32_t atype, float val)
{
    Event2_1Abi ev {};
    ev.timestamp = NowNs(CLOCK_BOOTTIME);
    ev.sensorHandle = handle;
    ev.sensorType = atype;
    std::memcpy(ev.payload, &val, sizeof(val));
    Event2_1Abi arr[1] { ev };
    Libcxx1VectorSpan span { arr, arr + 1, arr + 1 };
    srv.HandleSubHalEvents(&span);
}

void FeedProxSubHalEvent(SensorBridgeServer &srv, int32_t handle, float dist_cm)
{
    Event2_1Abi ev {};
    ev.timestamp = NowNs(CLOCK_BOOTTIME);
    ev.sensorHandle = handle;
    ev.sensorType = 8; /* Android TYPE_PROXIMITY */
    std::memcpy(ev.payload, &dist_cm, sizeof(dist_cm));
    Event2_1Abi arr[1] { ev };
    Libcxx1VectorSpan span { arr, arr + 1, arr + 1 };
    srv.HandleSubHalEvents(&span);
}

bool WaitRecvRawFrame(int fd, struct dijun_sc_hdr24 *out_hdr,
                      uint8_t *out_pl, size_t out_cap, ssize_t *out_n, int timeout_ms)
{
    struct pollfd pfd { fd, POLLIN, 0 };
    if (::poll(&pfd, 1, timeout_ms) <= 0) return false;
    uint8_t rx[256] {};
    ssize_t n = ::recv(fd, rx, sizeof(rx), 0);
    if (out_n) *out_n = n;
    if (n < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) return false;
    std::memcpy(out_hdr, rx, sizeof(*out_hdr));
    size_t plen = static_cast<size_t>(n) - sizeof(*out_hdr);
    if (out_pl && out_cap > 0U && plen > 0U) {
        size_t cpy = plen < out_cap ? plen : out_cap;
        std::memcpy(out_pl, rx + sizeof(*out_hdr), cpy);
    }
    return true;
}

void FeedPickupAndProxBatch(SensorBridgeServer &srv, int32_t pk_h, int32_t pk_atype, float pk_val,
                            int32_t prox_h, float prox_cm)
{
    Event2_1Abi arr[2] {};
    const int64_t ts = NowNs(CLOCK_BOOTTIME);
    arr[0].timestamp = ts;
    arr[0].sensorHandle = pk_h;
    arr[0].sensorType = pk_atype;
    std::memcpy(arr[0].payload, &pk_val, sizeof(pk_val));
    arr[1].timestamp = ts + 1000LL;
    arr[1].sensorHandle = prox_h;
    arr[1].sensorType = 8;
    std::memcpy(arr[1].payload, &prox_cm, sizeof(prox_cm));
    Libcxx1VectorSpan span { arr, arr + 2, arr + 2 };
    srv.HandleSubHalEvents(&span);
}

void PushCatalogEntry(std::vector<SensorInfo2_1Abi> &list, std::vector<char> &arena,
                      int32_t handle, int32_t atype, uint32_t flags,
                      const char *ts, const char *name, const char *vendor = "xiaomi",
                      float max_range = 1.0f, int32_t min_delay_us = 0)
{
    auto add_str = [&](const char *s) -> const char * {
        size_t off = arena.size();
        size_t len = std::strlen(s);
        arena.insert(arena.end(), s, s + len + 1U);
        return reinterpret_cast<const char *>(static_cast<uintptr_t>(off));
    };
    SensorInfo2_1Abi si {};
    si.sensorHandle = handle;
    si.name.mBuffer = add_str(name);
    si.name.mSize = static_cast<uint32_t>(std::strlen(name));
    si.vendor.mBuffer = add_str(vendor);
    si.vendor.mSize = static_cast<uint32_t>(std::strlen(vendor));
    si.type = atype;
    si.maxRange = max_range;
    si.resolution = 1.0f;
    si.power = 0.05f;
    si.minDelay = min_delay_us;
    si.maxDelay = 0;
    si.typeAsString.mBuffer = add_str(ts);
    si.typeAsString.mSize = static_cast<uint32_t>(std::strlen(ts));
    si.flags = flags;
    list.push_back(si);
}

void RunAllTests(const char *base_tmp)
{
    const int fd_start = CountOpenFds();

    /* 1. SHUB 97-sensor priority matching & trigger value tests */
    Check(ScoreShubPickupCandidate(33171036, "xiaomi.sensor.pickup", "pickup Wakeup", 1U) == 300,
          "xiaomi.sensor.pickup (33171036) Wakeup=1 gets highest priority 300");
    Check(ScoreShubPickupCandidate(33171036, "xiaomi.sensor.pickup", "pickup Non-wakeup", 0U) == 0,
          "Non-wakeup (flags=0) pickup NEVER matches");
    Check(ScoreShubPickupCandidate(25, "android.sensor.pick_up_gesture", "Pick Up Gesture Wakeup", 5U) == 200,
          "Android TYPE_PICK_UP_GESTURE (25) Wakeup=1 gets priority 200");
    Check(ScoreShubPickupCandidate(25, "android.sensor.pick_up_gesture", "Pick Up Gesture", 0U) == 0,
          "Android TYPE_PICK_UP_GESTURE without Wakeup bit rejected");
    Check(ScoreShubPickupCandidate(33179999, "vendor.sensor.custom_pickup", "Custom PickUp Wakeup", 1U) == 100,
          "Generic Wakeup pickup name/type gets fallback priority 100");
    Check(ScoreShubPickupCandidate(33179998, "vendor.sensor.putdown", "PutDown Wakeup", 1U) == 0,
          "Putdown sensor never mis-selected as pickup");
    Check(ScoreShubPickupCandidate(22, "android.sensor.tilt_detector", "Tilt Detector Wakeup", 1U) == 0,
          "TiltDetector (22) excluded from HW pickup match (prevents walking false wakes)");
    Check(ScoreShubPickupCandidate(17, "android.sensor.significant_motion", "smd Wakeup", 5U) == 0,
          "SignificantMotion (17) excluded from HW pickup match");
    Check(ScoreShubPickupCandidate(33171095, "xiaomi.sensor.pocket_mode", "pocket_mode Wakeup", 1U) == 0,
          "PocketMode (33171095) excluded from HW pickup match");

    /* Trigger value semantics for xiaomi.sensor.pickup (1.0=pickup, 2.0=putdown, 0.0=idle) */
    Check(IsShubPickupTriggerValue(33171036, 1.0f), "33171036 value=1.0 triggers pickup");
    Check(!IsShubPickupTriggerValue(33171036, 2.0f), "33171036 value=2.0 (putdown) ignored");
    Check(!IsShubPickupTriggerValue(33171036, 0.0f), "33171036 value=0.0 (idle) ignored");
    Check(!IsShubPickupTriggerValue(33171036, NAN), "33171036 NaN ignored");
    Check(IsShubPickupTriggerValue(25, 1.0f), "Android type=25 value=1.0 triggers pickup");

    /* UID allowlist includes face_auth_host (1114) and motion_host (3065) */
    Check(IsAllowedPeerUid(1114U), "face_auth_host UID 1114 allowed on sensor.v1");
    Check(IsAllowedPeerUid(3065U), "motion_host UID 3065 allowed on sensor.v1");
    Check(IsAllowedPeerUid(3033U), "sensor_host UID 3033 still allowed");
    Check(!IsAllowedPeerUid(99999U), "Unauthorized UID 99999 rejected");

    /* Wire ABI exact assertions */
    Check(DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP == 0x0009u, "OP_SUBSCRIBE_PICKUP == 0x0009");
    Check(DIJUN_SENSOR_OP_PICKUP_EVENT == 0x0081u, "OP_PICKUP_EVENT == 0x0081");
    Check(sizeof(struct dijun_pickup_event_wire) == 24U, "dijun_pickup_event_wire == 24B");
    Check(DIJUN_SENSOR_CATALOG_COUNT == 21U, "Backward compat: sensor catalog count remains 21");

    /* Setup isolated temp dir, screen state files, and diag log */
    std::string tmpl_str = std::string(base_tmp) + "/r10_pk_XXXXXX";
    std::vector<char> tmpl_buf(tmpl_str.begin(), tmpl_str.end());
    tmpl_buf.push_back('\0');
    char *tdir = ::mkdtemp(tmpl_buf.data());
    Check(tdir != nullptr, "mkdtemp succeeded");
    if (!tdir) return;

    const std::string dir(tdir);
    const std::string sock_path = dir + "/sensor.v1";
    const std::string enabled_path = dir + "/drm_enabled";
    const std::string dpms_path = dir + "/drm_dpms";
    const std::string diag_log = dir + "/diag.log";

    WriteTextFile(enabled_path, "disabled\n");
    WriteTextFile(dpms_path, "Off\n");
    ::setenv("DIJUN_SCREEN_STATE_PATH", enabled_path.c_str(), 1);
    ::setenv("DIJUN_SCREEN_DPMS_PATH", dpms_path.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", diag_log.c_str(), 1);
    ::unsetenv("DIJUN_SENSOR_KEEP_IMU_SCREEN_OFF");

    /* Fake SubHAL vtable */
    void *vt[32] {};
    vt[SensorBridgeServer::kSlotActivate] = reinterpret_cast<void *>(&FakeActivate);
    vt[SensorBridgeServer::kSlotBatch] = reinterpret_cast<void *>(&FakeBatch);
    vt[SensorBridgeServer::kSlotFlush] = reinterpret_cast<void *>(&FakeFlush);
    FakeSubHalObj fake_hal { vt };

    BridgeConfig cfg {};
    cfg.sock_path = sock_path.c_str();
    cfg.requested_backend = 1; /* Start in sim mode, then inject fake SubHAL directly */
    cfg.quiet = true;

    {
        SensorBridgeServer srv(cfg);
        Check(srv.Init(), "SensorBridgeServer::Init succeeded");

        /* 1b. Exercise real ApplyEnumeratedSubHalListLocked() on a 97-sensor XRING O1 catalog! */
        {
            std::vector<SensorInfo2_1Abi> listed97;
            std::vector<char> arena97;
            PushCatalogEntry(listed97, arena97, 4, 1, 0U, "android.sensor.accelerometer", "lsm6dsv320x Accelerometer Non-wakeup", "ST", 156.9f, 2000);
            PushCatalogEntry(listed97, arena97, 16, 4, 0U, "android.sensor.gyroscope", "lsm6dsv320x Gyroscope Non-wakeup", "ST", 34.9f, 2000);
            PushCatalogEntry(listed97, arena97, 29, 8, 1U, "android.sensor.proximity", "sip2326 Proximity Wakeup", "SensorTek", 5.0f, 1000);
            PushCatalogEntry(listed97, arena97, 57, 17, 5U, "android.sensor.significant_motion", "smd Wakeup", "xiaomi", 1.0f, -1);
            PushCatalogEntry(listed97, arena97, 181, 22, 1U, "android.sensor.tilt_detector", "tilt_detector Wakeup", "xiaomi", 1.0f, 0);
            PushCatalogEntry(listed97, arena97, 304, 33171036, 0U, "xiaomi.sensor.pickup", "pickup Non-wakeup", "xiaomi", 2.0f, 0);
            PushCatalogEntry(listed97, arena97, 305, 33171036, 1U, "xiaomi.sensor.pickup", "pickup Wakeup", "xiaomi", 2.0f, 0);
            PushCatalogEntry(listed97, arena97, 309, 33171095, 1U, "xiaomi.sensor.pocket_mode", "pocket_mode Wakeup", "xiaomi", 1.0f, 0);
            PushCatalogEntry(listed97, arena97, 313, 33171027, 1U, "xiaomi.sensor.nonui", "nonui Wakeup", "xiaomi", 1.0f, 0);
            PushCatalogEntry(listed97, arena97, 317, 33171037, 1U, "xiaomi.sensor.screen_down", "screen_down Wakeup", "xiaomi", 1.0f, 0);
            /* Pad to exact 97 sensors mimicking XRING O1 total_listed=97 */
            for (int i = 0; i < 87; ++i) {
                PushCatalogEntry(listed97, arena97, 400 + i, 33179000 + i, (i & 1) ? 1U : 0U,
                                 "xiaomi.sensor.aux_dummy", "aux_dummy", "xiaomi", 1.0f, 0);
            }
            Check(listed97.size() == 97U, "Built realistic 97-sensor XRING O1 catalog");
            {
                std::lock_guard<std::mutex> lk(srv.mu_);
                size_t mapped = srv.ApplyEnumeratedSubHalListLocked(listed97, arena97);
                Check(mapped >= 4U, "97-sensor catalog mapped core sensors");
                Check(srv.pickup_.available && srv.pickup_.handle == 305 &&
                      srv.pickup_.android_type == 33171036 && srv.pickup_.priority == 300,
                      "97-sensor catalog selected xiaomi.sensor.pickup (33171036) Wakeup h=305 over NW h=304 & tilt=22");
            }
            /* Also test fallback catalog with ONLY Android TYPE_PICK_UP_GESTURE=25 (Wakeup=1) */
            {
                std::vector<SensorInfo2_1Abi> list25;
                std::vector<char> arena25;
                PushCatalogEntry(list25, arena25, 4, 1, 0U, "android.sensor.accelerometer", "accel", "ST", 156.9f, 2000);
                PushCatalogEntry(list25, arena25, 225, 25, 5U, "android.sensor.pick_up_gesture", "Pick Up Gesture Wakeup", "AOSP", 1.0f, -1);
                std::lock_guard<std::mutex> lk(srv.mu_);
                (void)srv.ApplyEnumeratedSubHalListLocked(list25, arena25);
                Check(srv.pickup_.available && srv.pickup_.handle == 225 &&
                      srv.pickup_.android_type == 25 && srv.pickup_.priority == 200,
                      "Fallback catalog selects Android TYPE_PICK_UP_GESTURE (25) Wakeup h=225");
                /* Restore full 97-sensor catalog for live tests */
                (void)srv.ApplyEnumeratedSubHalListLocked(listed97, arena97);
                srv.subhal_iface_ = &fake_hal;
                srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
                srv.backtap_.screen_cache_mono_ns = 0LL;
            }
        }

        std::thread loop_th([&]() { (void)srv.RunLoop(); });

        /* Connect client A (e.g. face_auth_host) & client B (e.g. motion_host) */
        int cfd_a = ConnectSeqpacket(sock_path);
        int cfd_b = ConnectSeqpacket(sock_path);
        Check(cfd_a >= 0 && cfd_b >= 0, "Connected 2 SEQPACKET clients");

        /* Backward compatibility: GET_SENSORS still returns exactly 21 sensors */
        {
            struct dijun_sc_hdr24 rh {};
            std::vector<uint8_t> pl(DIJUN_SENSOR_MAX_PAYLOAD);
            Check(RpcSendRecv(cfd_a, DIJUN_SENSOR_OP_GET_SENSORS, 1U, nullptr, 0U, &rh, pl.data(), pl.size()),
                  "GET_SENSORS RPC succeeded");
            Check(rh.status == 0 && rh.payload_len == 21U * sizeof(struct dijun_sensor_meta_wire),
                  "GET_SENSORS returns exact 21 * 176B catalog (100% backward compatible)");
        }

        /* Enable ACC(1) + GYRO(2) while screen is OFF -> verify screen-off-imu-suspend STILL suspends LSM6DSV320X! */
        ClearCalls();
        {
            struct dijun_sensor_enable_req er_acc { DIJUN_OHOS_SENSOR_ACCELEROMETER, 1 };
            struct dijun_sensor_enable_req er_gyr { DIJUN_OHOS_SENSOR_GYROSCOPE, 1 };
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_b, DIJUN_SENSOR_OP_ENABLE, 2U, &er_acc, sizeof(er_acc), &rh, nullptr, 0U) && rh.status == 0,
                  "ENABLE ACC(1) during screen-off accepted");
            Check(RpcSendRecv(cfd_b, DIJUN_SENSOR_OP_ENABLE, 3U, &er_gyr, sizeof(er_gyr), &rh, nullptr, 0U) && rh.status == 0,
                  "ENABLE GYRO(2) during screen-off accepted");
            Check(!HasCall('A', 4, true, true) && !HasCall('A', 16, true, true),
                  "Screen-off LSM6DSV320X ACC(h=4) & GYRO(h=16) remain suspended (zero power regression)");
        }

        /* Subscribe HW pickup via 0x0009 (enable=1) from client A */
        ClearCalls();
        {
            struct dijun_pickup_subscribe_req req { 1U };
            struct dijun_pickup_subscribe_rsp rsp {};
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_a, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 10U,
                              &req, sizeof(req), &rh,
                              reinterpret_cast<uint8_t *>(&rsp), sizeof(rsp)),
                  "0x0009 SUBSCRIBE_PICKUP(1) RPC succeeded");
            Check(rh.opcode == DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP &&
                  rh.flags == DIJUN_SC_FLAG_RSP &&
                  rh.status == 0 &&
                  rh.payload_len == 4U &&
                  rsp.hw_pickup_available == 1U,
                  "0x0009 reply header & hw_pickup_available==1 exact match");
            /* Server intentionally sends 0x0009 RSP strictly BEFORE activating SHUB pickup
             * (prevents 0x0081 racing ahead of 0x0009 RSP); wait briefly for server sync. */
            for (int w = 0; w < 50 && !HasCall('A', 305, true, true); ++w) {
                ::usleep(5000);
            }
            Check(HasCall('A', 305, true, true), "SHUB HW Wakeup pickup (h=305) activated on screen-off");
            Check(HasCall('A', 29, true, true), "Low-power Wakeup proximity (h=29) activated for pocket guard");
            Check(FindBatchSamplingNs(29) == 200000000LL,
                  "Wakeup proximity (h=29, min_us=1000) batched at low-power 200ms (never 1ms/1000Hz)");
            Check(!HasCall('A', 4, true, true) && !HasCall('A', 16, true, true),
                  "Activating HW pickup NEVER wakes AP-side LSM6DSV320X ACC/GYRO");
        }

        /* Pocket guard: prox NEAR (0.0f) -> SHUB pickup MUST be suppressed */
        FeedProxSubHalEvent(srv, 29, 0.0f);
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(!WaitRecvPickupEvent(cfd_a, &eh, &pev, 60),
                  "Pocket guard: prox_near=1 suppresses 0x0081 pickup event");
            std::lock_guard<std::mutex> lk(srv.mu_);
            Check(srv.pickup_.suppressed_prox_cnt == 1ULL, "suppressed_prox_cnt == 1");
        }

        /* Clear pocket (5.0f), test put-down (2.0f) and idle (0.0f) ignored */
        FeedProxSubHalEvent(srv, 29, 5.0f);
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 2.0f);
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 0.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(!WaitRecvPickupEvent(cfd_a, &eh, &pev, 40),
                  "Xiaomi putdown (2.0f) and idle (0.0f) emit zero 0x0081 events");
        }

        /* Real screen-off + !prox_near SHUB pickup -> EXACT 24B 0x0081 frame */
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(WaitRecvPickupEvent(cfd_a, &eh, &pev, 300),
                  "Screen-off + !prox_near emits 0x0081 pickup event to subscribed client A");
            Check(eh.magic == DIJUN_SC_WIRE_MAGIC &&
                  eh.version == DIJUN_SC_WIRE_VERSION &&
                  eh.subsys == DIJUN_SC_SUBSYS_SENSOR &&
                  eh.opcode == DIJUN_SENSOR_OP_PICKUP_EVENT &&
                  eh.flags == DIJUN_SC_FLAG_EVENT &&
                  eh.status == 0 &&
                  eh.payload_len == 24U,
                  "0x0081 header exact wire contract match");
            Check(pev.monotonic_ns > 0ULL &&
                  pev.flags == 0x7U &&
                  pev.source_atype == static_cast<uint32_t>(kXrTypePickup) &&
                  pev.cooldown_ms == 0U &&
                  pev.reserved == 0U,
                  "0x0081 24B payload exact field contract match");
            /* Unsubscribed client B must NOT receive 0x0081 */
            struct dijun_sc_hdr24 eh_b {};
            struct dijun_pickup_event_wire pev_b {};
            Check(!WaitRecvPickupEvent(cfd_b, &eh_b, &pev_b, 30),
                  "Unsubscribed client B receives zero 0x0081 events");
        }

        /* 1500ms server-side anti-storm throttle (exact boundary: 0ms blocked, 1499ms blocked, >=1500ms emitted) */
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(!WaitRecvPickupEvent(cfd_a, &eh, &pev, 50),
                  "Anti-storm throttle: second pickup within <1500ms blocked");
            std::lock_guard<std::mutex> lk(srv.mu_);
            Check(srv.pickup_.suppressed_throttle_cnt == 1ULL, "suppressed_throttle_cnt == 1");
            /* Rewind to 1400ms elapsed (< 1500ms boundary): MUST STILL BE BLOCKED! */
            srv.pickup_.last_emit_mono_ns = NowNs(CLOCK_MONOTONIC) - 1400000000LL;
        }
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(!WaitRecvPickupEvent(cfd_a, &eh, &pev, 50),
                  "Anti-storm throttle: pickup at 1400ms (<1500ms boundary) still blocked");
            std::lock_guard<std::mutex> lk(srv.mu_);
            Check(srv.pickup_.suppressed_throttle_cnt == 2ULL, "suppressed_throttle_cnt == 2 at 1400ms");
            /* Rewind to 1550ms elapsed (>= 1500ms boundary): MUST EMIT! */
            srv.pickup_.last_emit_mono_ns = NowNs(CLOCK_MONOTONIC) - 1550000000LL;
        }
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(WaitRecvPickupEvent(cfd_a, &eh, &pev, 300),
                  "After >=1500ms cooldown, next SHUB pickup emits cleanly");
        }

        /* Stale 500ms screen-cache test: flip screen ON WITHOUT NotifyScreenStateChanged() while
         * screen_cache_mono_ns is fresh (<50ms old) -> live sysfs read MUST still suppress 0x0081
         * AND wake RunLoop to deactivate h=305! */
        ClearCalls();
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.backtap_.cached_screen_on = false;
            srv.backtap_.screen_cache_mono_ns = NowNs(CLOCK_MONOTONIC);
            srv.pickup_.last_emit_mono_ns -= 2000000000LL;
        }
        WriteTextFile(enabled_path, "enabled\n");
        WriteTextFile(dpms_path, "On\n");
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        {
            struct dijun_sc_hdr24 eh {};
            struct dijun_pickup_event_wire pev {};
            Check(!WaitRecvPickupEvent(cfd_a, &eh, &pev, 50),
                  "Live screen-state check defeats stale 500ms cache and suppresses 0x0081");
            std::lock_guard<std::mutex> lk(srv.mu_);
            Check(srv.pickup_.suppressed_screen_on_cnt >= 1ULL, "suppressed_screen_on_cnt >= 1");
        }
        for (int w = 0; w < 80 && !HasCall('A', 305, false, true); ++w) {
            ::usleep(10000);
        }
        Check(HasCall('A', 305, false, true), "Live screen-on detection wakes RunLoop to deactivate SHUB pickup (h=305)");

        /* Back to Screen-OFF -> pickup re-activates; test within-batch [pickup, prox=5.0] ordering
         * AND internal h=29 prox forwarding to dual-subscribed motion_host ONLY! */
        WriteTextFile(enabled_path, "disabled\n");
        WriteTextFile(dpms_path, "Off\n");
        srv.NotifyScreenStateChanged();
        for (int w = 0; w < 50; ++w) {
            bool act = false;
            {
                std::lock_guard<std::mutex> lk(srv.mu_);
                act = srv.pickup_.activated;
            }
            if (act) break;
            ::usleep(10000);
        }

        /* Subscribe client B to BOTH 0x0007 (motion_host) AND 0x0009, plus sensor_host-like client D (0x0007 only) */
        int cfd_sens = ConnectSeqpacket(sock_path);
        Check(cfd_sens >= 0, "Connected sensor_host-like client D");
        {
            struct dijun_sensor_subscribe_req sreq { 1, 0 };
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_b, DIJUN_SENSOR_OP_SUBSCRIBE, 100U, &sreq, sizeof(sreq), &rh, nullptr, 0U) && rh.status == 0,
                  "Client B (motion_host) subscribed to 0x0007");
            Check(RpcSendRecv(cfd_sens, DIJUN_SENSOR_OP_SUBSCRIBE, 101U, &sreq, sizeof(sreq), &rh, nullptr, 0U) && rh.status == 0,
                  "Client D (sensor_host) subscribed to 0x0007 only");
            struct dijun_pickup_subscribe_req req { 1U };
            struct dijun_pickup_subscribe_rsp rsp {};
            Check(RpcSendRecv(cfd_b, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 11U,
                              &req, sizeof(req), &rh,
                              reinterpret_cast<uint8_t *>(&rsp), sizeof(rsp)) && rsp.hw_pickup_available == 1U,
                  "Client B subscribed to pickup");
        }
        /* Pocket enters NEAR (0.0f) while PROX(12) rt->enabled==false -> ONLY motion_host (cfd_b) gets 0x0080 PROX=0.0 */
        FeedProxSubHalEvent(srv, 29, 0.0f);
        {
            struct dijun_sc_hdr24 h {};
            struct dijun_sensor_event_wire ew {};
            ssize_t rn = 0;
            Check(WaitRecvRawFrame(cfd_b, &h, reinterpret_cast<uint8_t *>(&ew), sizeof(ew), &rn, 200) &&
                  h.opcode == DIJUN_SENSOR_OP_EVENT &&
                  ew.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY &&
                  ew.values[0] < 1.0f,
                  "Internal h=29 prox NEAR synced to dual-subscribed motion_host");
            Check(!WaitRecvRawFrame(cfd_a, &h, nullptr, 0U, &rn, 30),
                  "Pure 0x0009 face_auth_host receives ZERO 0x0080 internal prox frames");
            Check(!WaitRecvRawFrame(cfd_sens, &h, nullptr, 0U, &rn, 30),
                  "sensor_host (0x0007 only, PROX disabled) receives ZERO 0x0080 internal prox frames");
        }
        /* Same SubHAL batch delivers [pickup=1.0, prox=5.0] in reverse order -> prox=5.0 MUST be processed
         * first so pickup is NOT falsely suppressed, and motion_host gets PROX=5.0 BEFORE 0x0081! */
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.pickup_.last_emit_mono_ns -= 2000000000LL;
        }
        FeedPickupAndProxBatch(srv, 305, kXrTypePickup, 1.0f, 29, 5.0f);
        {
            struct dijun_sc_hdr24 h1 {}, h2 {}, ha {};
            struct dijun_sensor_event_wire ew {};
            struct dijun_pickup_event_wire pev_b {}, pev_a {};
            ssize_t rn = 0;
            Check(WaitRecvRawFrame(cfd_b, &h1, reinterpret_cast<uint8_t *>(&ew), sizeof(ew), &rn, 200) &&
                  h1.opcode == DIJUN_SENSOR_OP_EVENT &&
                  ew.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY &&
                  ew.values[0] >= 4.0f,
                  "Within-batch [pickup, prox=5.0]: motion_host gets PROX=5.0 FIRST");
            Check(WaitRecvPickupEvent(cfd_b, &h2, &pev_b, 200) &&
                  h2.opcode == DIJUN_SENSOR_OP_PICKUP_EVENT,
                  "Within-batch [pickup, prox=5.0]: motion_host gets 0x0081 SECOND (not falsely suppressed)");
            Check(WaitRecvPickupEvent(cfd_a, &ha, &pev_a, 200) &&
                  ha.opcode == DIJUN_SENSOR_OP_PICKUP_EVENT,
                  "Within-batch [pickup, prox=5.0]: face_auth_host gets ONLY 0x0081");
            Check(!WaitRecvRawFrame(cfd_sens, &h1, nullptr, 0U, &rn, 30),
                  "Within-batch [pickup, prox=5.0]: sensor_host still gets ZERO unwanted frames");
        }
        ::close(cfd_sens);

        /* ONE_SHOT mode (flags=5, e.g. Android TYPE_PICK_UP_GESTURE=25): firing while prox_near=1
         * auto-disarms in xr_sensor_hal.so -> bridge MUST re-arm off-callback via RunLoop! */
        ClearCalls();
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.pickup_.flags = 5U; /* ONE_SHOT | WAKEUP */
            srv.als_aux_.prox_near = true;
            srv.pickup_.last_emit_mono_ns -= 2000000000LL;
        }
        const pthread_t cb_tid = ::pthread_self();
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        Check(!HasActivateOnThread(cb_tid),
              "ONE_SHOT re-arm NEVER calls CallSubHalActivate synchronously on SubHAL callback thread");
        for (int w = 0; w < 80 && !HasCall('A', 305, true, true); ++w) {
            ::usleep(10000);
        }
        Check(HasCall('A', 305, true, true),
              "ONE_SHOT pickup auto-rearmed off-callback on RunLoop after suppressed trigger");
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.pickup_.flags = 1U;
            srv.als_aux_.prox_near = false;
        }

        /* Create a slow/full-buffer client C to trigger EAGAIN */
        int cfd_slow = ConnectSeqpacket(sock_path);
        Check(cfd_slow >= 0, "Connected slow client C");
        {
            int tiny_rcv = 2048;
            (void)::setsockopt(cfd_slow, SOL_SOCKET, SO_RCVBUF, &tiny_rcv, sizeof(tiny_rcv));
            struct dijun_pickup_subscribe_req req { 1U };
            struct dijun_pickup_subscribe_rsp rsp {};
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_slow, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 12U,
                              &req, sizeof(req), &rh,
                              reinterpret_cast<uint8_t *>(&rsp), sizeof(rsp)),
                  "Slow client C subscribed to pickup");
            /* Shrink server-side SNDBUF for cfd_slow and pre-fill until EAGAIN is guaranteed */
            std::lock_guard<std::mutex> lk(srv.mu_);
            int sfd_slow = -1;
            for (const auto &c : srv.clients_) {
                if (c.pickup_subscribed) sfd_slow = c.fd; /* newest client is at back */
            }
            if (sfd_slow >= 0) {
                int tiny_snd = 2048;
                (void)::setsockopt(sfd_slow, SOL_SOCKET, SO_SNDBUF, &tiny_snd, sizeof(tiny_snd));
                uint8_t filler[1024] {};
                for (int k = 0; k < 512; ++k) {
                    ssize_t w = ::send(sfd_slow, filler, sizeof(filler), MSG_NOSIGNAL | MSG_DONTWAIT);
                    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                }
            }
            srv.pickup_.last_emit_mono_ns -= 2000000000LL;
        }
        ClearCalls();
        const int64_t t0_ns = NowNs(CLOCK_MONOTONIC);
        FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
        const int64_t dt_ms = (NowNs(CLOCK_MONOTONIC) - t0_ns) / 1000000LL;
        Check(dt_ms < 50LL, "BroadcastPickupEvent with full-buffer EAGAIN client completes non-blocking (<50ms)");
        Check(!HasActivateOnThread(::pthread_self()),
              "BroadcastPickupEvent EAGAIN drop NEVER invokes CallSubHalActivate on SubHAL callback thread");
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            Check(srv.pickup_.dropped_sub_cnt >= 1ULL, "Full-buffer EAGAIN client subscription slot cleared immediately");
        }
        {
            struct dijun_sc_hdr24 eh_a {}, eh_b {};
            struct dijun_pickup_event_wire pev_a {}, pev_b {};
            Check(WaitRecvPickupEvent(cfd_a, &eh_a, &pev_a, 300) &&
                  WaitRecvPickupEvent(cfd_b, &eh_b, &pev_b, 300),
                  "Healthy subscribers A & B still receive 0x0081 cleanly despite slow client C EAGAIN");
        }
        ::close(cfd_slow);

        /* Unsubscribe client A via 0x0009(0), then disconnect client B -> pickup deactivates cleanly */
        {
            struct dijun_pickup_subscribe_req req { 0U };
            struct dijun_pickup_subscribe_rsp rsp {};
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_a, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 13U,
                              &req, sizeof(req), &rh,
                              reinterpret_cast<uint8_t *>(&rsp), sizeof(rsp)) && rh.status == 0,
                  "0x0009(0) unsubscribe succeeded");
        }
        ClearCalls();
        ::close(cfd_b);
        for (int w = 0; w < 80 && (!HasCall('A', 305, false, true) || !HasCall('A', 29, false, true)); ++w) {
            ::usleep(10000);
        }
        Check(HasCall('A', 305, false, true), "Last pickup subscriber disconnect deactivates SHUB pickup");
        Check(HasCall('A', 29, false, true), "Last pickup subscriber disconnect releases internal wakeup prox");

        /* Sole subscriber hits EAGAIN during BroadcastPickupEvent -> MUST NOT call FakeActivate on
         * callback thread (prevents HubManager deadlock), AND RunLoop MUST deactivate h=305 + h=29! */
        {
            int cfd_sole = ConnectSeqpacket(sock_path);
            Check(cfd_sole >= 0, "Connected sole EAGAIN subscriber");
            int tiny_rcv = 2048;
            (void)::setsockopt(cfd_sole, SOL_SOCKET, SO_RCVBUF, &tiny_rcv, sizeof(tiny_rcv));
            struct dijun_pickup_subscribe_req req { 1U };
            struct dijun_pickup_subscribe_rsp rsp {};
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_sole, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 16U,
                              &req, sizeof(req), &rh,
                              reinterpret_cast<uint8_t *>(&rsp), sizeof(rsp)) && rsp.hw_pickup_available == 1U,
                  "Sole EAGAIN subscriber subscribed");
            for (int w = 0; w < 50; ++w) {
                bool act = false;
                {
                    std::lock_guard<std::mutex> lk(srv.mu_);
                    act = srv.pickup_.activated;
                }
                if (act) break;
                ::usleep(5000);
            }
            {
                std::lock_guard<std::mutex> lk(srv.mu_);
                int sfd_sole = -1;
                for (const auto &c : srv.clients_) {
                    if (c.pickup_subscribed) sfd_sole = c.fd;
                }
                if (sfd_sole >= 0) {
                    int tiny_snd = 2048;
                    (void)::setsockopt(sfd_sole, SOL_SOCKET, SO_SNDBUF, &tiny_snd, sizeof(tiny_snd));
                    uint8_t filler[1024] {};
                    for (int k = 0; k < 512; ++k) {
                        ssize_t w = ::send(sfd_sole, filler, sizeof(filler), MSG_NOSIGNAL | MSG_DONTWAIT);
                        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    }
                }
                srv.pickup_.last_emit_mono_ns -= 2000000000LL;
            }
            ClearCalls();
            FeedPickupSubHalEvent(srv, 305, kXrTypePickup, 1.0f);
            Check(!HasActivateOnThread(::pthread_self()),
                  "Sole-subscriber EAGAIN drop NEVER calls CallSubHalActivate on SubHAL callback thread (anti-deadlock)");
            for (int w = 0; w < 80 && (!HasCall('A', 305, false, true) || !HasCall('A', 29, false, true)); ++w) {
                ::usleep(10000);
            }
            Check(HasCall('A', 305, false, true) && HasCall('A', 29, false, true),
                  "RunLoop wakes and deactivates h=305 & h=29 off-callback after sole subscriber EAGAIN drop");
            ::close(cfd_sole);
        }

        /* Unavailable HW pickup -> 0x0009 returns hw_pickup_available=0 silently */
        ClearCalls();
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.pickup_.available = false;
            srv.pickup_.handle = -1;
        }
        {
            struct dijun_pickup_subscribe_req req { 1U };
            struct dijun_pickup_subscribe_rsp rsp { 99U };
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_a, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 14U,
                              &req, sizeof(req), &rh,
                              reinterpret_cast<uint8_t *>(&rsp), sizeof(rsp)),
                  "0x0009 when HW pickup unavailable replies cleanly");
            Check(rh.status == 0 && rsp.hw_pickup_available == 0U,
                  "hw_pickup_available == 0 when no SHUB HW Wakeup pickup matched");
            Check(!HasCall('A', 305, true, true), "Zero SubHAL activation when HW pickup unavailable");
        }

        /* Invalid payload_len on 0x0009 -> -EINVAL */
        {
            uint8_t bad_pl[2] { 1, 0 };
            struct dijun_sc_hdr24 rh {};
            Check(RpcSendRecv(cfd_a, DIJUN_SENSOR_OP_SUBSCRIBE_PICKUP, 15U,
                              bad_pl, sizeof(bad_pl), &rh, nullptr, 0U) && rh.status == -EINVAL,
                  "0x0009 with bad payload_len returns -EINVAL");
        }

        ::close(cfd_a);
        /* Avoid fake SubHAL init_fn(null_cb) inside TeardownSubHal */
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.subhal_iface_ = nullptr;
        }
        srv.RequestStop();
        loop_th.join();
        srv.Shutdown();
    }

    /* Check diag log captured shub-pickup-catalog & runtime markers */
    const std::string dlog = ReadTextFile(diag_log);
    Check(dlog.find("shub-pickup-catalog atype=33171036 h=305 wakeup=1 flags=0x1 score=300") != std::string::npos &&
          dlog.find("shub-pickup-catalog selected=1 atype=33171036 h=305 wakeup=1 flags=0x1 score=300") != std::string::npos &&
          dlog.find("shub-pickup-emit") != std::string::npos &&
          dlog.find("shub-pickup-suppress reason=prox_near") != std::string::npos &&
          dlog.find("shub-pickup-suppress reason=cooldown") != std::string::npos &&
          dlog.find("shub-pickup-suppress reason=screen_on") != std::string::npos &&
          dlog.find("shub-pickup-drop-sub") != std::string::npos,
          "Diag log recorded shub-pickup-catalog, emit, prox_near, cooldown, screen_on, and drop-sub markers");

    ::unlink(sock_path.c_str());
    ::unlink(enabled_path.c_str());
    ::unlink(dpms_path.c_str());
    ::unlink(diag_log.c_str());
    ::rmdir(dir.c_str());

    const int fd_end = CountOpenFds();
    Check(fd_start >= 0 && fd_end == fd_start, "fd_delta == 0");
    std::printf("R10_SHUB_PICKUP_TEST_SUMMARY pass=%d fail=%d fd_delta=%d\n",
                g_pass, g_fail, fd_end - fd_start);
}

} // namespace

int main(int argc, char **argv)
{
    const char *base_tmp = "/tmp";
    const char *env_tmp = ::getenv("TMPDIR");
    if (argc > 1 && argv[1][0] != '\0' && std::strlen(argv[1]) < 70U) {
        base_tmp = argv[1];
    } else if (env_tmp != nullptr && env_tmp[0] != '\0' && std::strlen(env_tmp) < 70U) {
        base_tmp = env_tmp;
    }
    RunAllTests(base_tmp);
    return (g_fail == 0) ? 0 : 1;
}
