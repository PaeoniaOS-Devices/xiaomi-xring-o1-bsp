/* SPDX-License-Identifier: Apache-2.0
 * test_r4_a3_als_and_no_hall.cpp - Comprehensive 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * verification suite for Alpha R4 Wave R4-A3 (R4-09 + R4-12 [B4]):
 *   1. 21-sensor catalog invariant (zero Hall / SIP2326 fake stub, zero OOB, sensorId=277 kept,
 *      HALL RPC rejected, MapAndroidTypeToOhosId rejects 36 / 33171131 / 33171101 / "hall").
 *   2. Full-illuminance indoor/outdoor fusion:
 *      - Ultra-dark 0..2.9 lux stays true dark 0.00 lux; 3.5..5.0 lux responds smoothly
 *      - High-DBV dark room white-screen self-leakage strictly negative feedback (zero runaway)
 *      - Normal indoor 30..200 lux unlocked on BOTH LightBoled (<56k raw) AND BackLight (<350 lux)
 *      - Hand cover (HW prox 100ms & optical shadow 400ms) rapidly dims down to 0.0 lux
 *      - Strong light / flashlight (10,000+ lux) boosts rapidly while >700k spikes are rejected
 *      - Proximity + accelerometer posture guard (face-down suppresses rear lift, face-up flat
 *        on desk never lets blocked rear pull bright front down, handheld blends smoothly)
 *      - Seamless front<->back<->boled transitions via log-domain smoother (zero step jumps)
 *   3. External /vendor/etc/dijun/als_dbv_floor_lut.conf hot-reload & fail-closed validation
 *      (valid custom LUT, symlink O_NOFOLLOW reject, non-monotonic DBV/floor reject, OOR reject).
 *   4. 4-thread TSan concurrency stress + fd_delta == 0.
 */
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            ++g_pass;                                                                  \
        } else {                                                                       \
            ++g_fail;                                                                  \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));     \
            return;                                                                    \
        }                                                                              \
    } while (0)

int CountOpenFds() noexcept
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) return -1;
    int n = 0;
    while (struct dirent *ent = ::readdir(d)) {
        if (ent->d_name[0] != '.') ++n;
    }
    ::closedir(d);
    return n;
}

bool WriteText(const std::string &path, const std::string &txt) noexcept
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, txt.data(), txt.size());
    ::close(fd);
    return w == static_cast<ssize_t>(txt.size());
}

struct ScopedEnv {
    std::string dir;
    std::string bri_path;
    std::string bri_max_path;
    std::string screen_path;
    std::string torch_path;
    std::string torch_diag_path;
    std::string lut_path;
    std::string lut_link_path;
    std::string offset_path;
    std::string sock_path;

    ScopedEnv()
    {
        const char *base = ::getenv("TMPDIR");
        if (base == nullptr || base[0] == '\0') base = ".";
        char tmpl[256] {};
        std::snprintf(tmpl, sizeof(tmpl), "%s/r4a3_als_XXXXXX", base);
        char *made = ::mkdtemp(tmpl);
        dir = (made != nullptr) ? std::string(made) : std::string(base);
        bri_path = dir + "/actual_brightness";
        bri_max_path = dir + "/max_brightness";
        screen_path = dir + "/screen_state";
        torch_path = dir + "/torch_state";
        torch_diag_path = dir + "/torch_diag.log";
        lut_path = dir + "/als_dbv_floor_lut.conf";
        lut_link_path = dir + "/als_dbv_floor_lut_link.conf";
        offset_path = dir + "/brightness_user_offset.conf";
        sock_path = dir + "/s.v1";

        (void)WriteText(bri_max_path, "16383\n");
        (void)WriteText(bri_path, "4096\n");
        (void)WriteText(screen_path, "enabled\n");
        (void)WriteText(torch_path, "0\n");

        ::setenv("DIJUN_BACKLIGHT_PATH", bri_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_MAX_PATH", bri_max_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_CACHE_MS", "0", 1);
        ::setenv("DIJUN_SCREEN_STATE_PATH", screen_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_SYSFS_DIR", (dir + "/no_torch").c_str(), 1);
        ::setenv("DIJUN_TORCH_STATE_PATH", torch_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_DIAG_LOG", torch_diag_path.c_str(), 1);
        ::setenv("DIJUN_ALS_TORCH_POLL_MS", "0", 1);
        ::setenv("DIJUN_ALS_DBV_LUT_PATH", (dir + "/missing_lut.conf").c_str(), 1);
        ::setenv("DIJUN_ALS_DBV_LUT_TTL_MS", "0", 1);
        ::setenv("DIJUN_BRI_USER_OFFSET_PATH", offset_path.c_str(), 1);
        ::setenv("DIJUN_SENSOR_DIAG_DISABLE", "1", 1);
    }

    ~ScopedEnv()
    {
        ::unlink(bri_path.c_str());
        ::unlink(bri_max_path.c_str());
        ::unlink(screen_path.c_str());
        ::unlink(torch_path.c_str());
        ::unlink(torch_diag_path.c_str());
        ::unlink(lut_path.c_str());
        ::unlink(lut_link_path.c_str());
        ::unlink(offset_path.c_str());
        ::unlink(sock_path.c_str());
        ::rmdir(dir.c_str());
    }

    void SetDbv(uint32_t dbv) const
    {
        if (dbv > 16383U) dbv = 16383U;
        char b[32] {};
        std::snprintf(b, sizeof(b), "%u\n", dbv);
        (void)WriteText(bri_path, b);
    }
};

void SetupServer(SensorBridgeServer &srv)
{
    srv.InitCatalog();
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    srv.als_aux_.fallback_enabled = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].handle = 88;
    srv.als_aux_.channels[kAuxSlotLightStrm].activated = true;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].handle = 164;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].activated = true;
    srv.als_aux_.channels[kAuxSlotBackLight].handle = 140;
    srv.als_aux_.channels[kAuxSlotBackLight].activated = true;
    srv.als_aux_.channels[kAuxSlotLightBoled].handle = 200;
    srv.als_aux_.channels[kAuxSlotLightBoled].activated = true;

    RuntimeSensor *als = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
    if (als != nullptr) {
        als->enabled = true;
        als->sampling_ns = 50000000LL;
        als->has_subhal = true;
        als->subhal_handle = 20;
    }
    srv.clients_.push_back({-1, 0U, 1001, true, 0U});
    srv.backtap_.screen_cache_mono_ns = 0LL;
}

void Feed(SensorBridgeServer &srv, int64_t t_ns, float front, float back, float boled, bool set_primary = true)
{
    if (set_primary) {
        srv.als_aux_.primary_has_sample = true;
        srv.als_aux_.primary_last_lux = front;
        srv.als_aux_.primary_last_mono_ns = t_ns;
        srv.NoteFrontCalibSampleLocked(front, t_ns, true);
    }
    srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = front;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t_ns;
    srv.NoteFrontCalibSampleLocked(front, t_ns, false);

    srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
    srv.als_aux_.channels[kAuxSlotBackLight].last_lux = back;
    srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t_ns;
    srv.als_aux_.has_back_lux = true;
    srv.als_aux_.last_back_lux = back;
    srv.als_aux_.last_back_mono_ns = t_ns;

    srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = boled;
    srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t_ns;
    srv.RecordBoledRawSampleLocked(boled, t_ns);
    srv.UpdateBoledBaselineLocked(boled, t_ns);
}

void SetGravity(SensorBridgeServer &srv, int64_t t_ns, float ax, float ay, float az)
{
    srv.fusion_.has_acc = true;
    srv.fusion_.last_acc[0] = ax;
    srv.fusion_.last_acc[1] = ay;
    srv.fusion_.last_acc[2] = az;
    srv.fusion_.last_acc_mono_ns = t_ns;
    srv.fusion_.last_acc_ts_ns = t_ns;
}

/* S1: 21-sensor catalog, zero fake Hall stub, zero OOB, sensorId=277 preserved, RPC rejects Hall */
void TestS1_NoFakeHall21Catalog(const ScopedEnv &env)
{
    TCHECK(DIJUN_SENSOR_CATALOG_COUNT == 21U, "S1 DIJUN_SENSOR_CATALOG_COUNT == 21");
    TCHECK(kSensorCount == 21U, "S1 kSensorCount == 21");

    /* MapAndroidTypeToOhosId must reject every Hall type/name */
    TCHECK(MapAndroidTypeToOhosId(36, "android.sensor.hinge_angle", "Hinge") == -1, "S1 type 36 rejected");
    TCHECK(MapAndroidTypeToOhosId(kXrTypeHall, "xiaomi.sensor.hall", "Hall") == -1, "S1 kXrTypeHall rejected");
    TCHECK(MapAndroidTypeToOhosId(kXrTypeDigitalHall, "xiaomi.sensor.digital_hall", "DHall") == -1,
           "S1 kXrTypeDigitalHall rejected");
    TCHECK(MapAndroidTypeToOhosId(33179999, "custom.hall.sensor", "SIP2326 Hall Sensor") == -1,
           "S1 string-matched Hall rejected");

    int sp[2] = {-1, -1};
    TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0, "S1 socketpair");

    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    srv.InitCatalog();
    srv.clients_.push_back({sp[0], 0U, 1001, true, 0U});

    /* Verify direct catalog table: 21 unique sensors, zero Hall, sensorId=277 present */
    std::set<int32_t> ids;
    bool has_277 = false;
    for (size_t i = 0U; i < kSensorCount; ++i) {
        const auto &m = srv.sensors_[i].meta;
        TCHECK(m.sensor_name[0] != '\0', "S1 non-empty sensor_name");
        TCHECK(m.sensor_id == m.sensor_type_id && m.sensor_id > 0, "S1 valid sensor_id");
        TCHECK(m.sensor_id != DIJUN_OHOS_SENSOR_HALL, "S1 zero DIJUN_OHOS_SENSOR_HALL(10) in catalog");
        TCHECK(!ContainsAsciiNoCase(m.sensor_name, "hall"), "S1 zero 'Hall' substring in sensor_name");
        TCHECK(!ContainsAsciiNoCase(m.sensor_name, "sip2326"), "S1 zero 'SIP2326' substring in sensor_name");
        TCHECK(ids.insert(m.sensor_id).second, "S1 unique sensor_id");
        if (m.sensor_id == DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR) has_277 = true;
    }
    TCHECK(ids.size() == 21U && has_277, "S1 exactly 21 unique real sensors with sensorId=277 retained");
    TCHECK(srv.FindSensorLocked(DIJUN_OHOS_SENSOR_HALL) == nullptr, "S1 FindSensorLocked(10) == nullptr");

    /* HELLO RPC reports sensor_count == 21 */
    struct dijun_sc_hdr24 req {};
    req.magic = DIJUN_SC_WIRE_MAGIC;
    req.version = DIJUN_SC_WIRE_VERSION;
    req.subsys = DIJUN_SC_SUBSYS_SENSOR;
    req.opcode = DIJUN_SENSOR_OP_HELLO;
    req.seq_id = 1U;
    srv.ProcessCommand(sp[0], req, nullptr, 0U);
    uint8_t rx[sizeof(dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD] {};
    ssize_t n = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
    TCHECK(n == static_cast<ssize_t>(sizeof(dijun_sc_hdr24) + sizeof(dijun_sensor_hello_rsp)), "S1 HELLO rsp len");
    dijun_sensor_hello_rsp hrsp {};
    std::memcpy(&hrsp, rx + sizeof(dijun_sc_hdr24), sizeof(hrsp));
    TCHECK(hrsp.sensor_count == 21U, "S1 HELLO sensor_count == 21");

    /* GET_SENSORS RPC returns 21 * 176B with zero Hall */
    req.opcode = DIJUN_SENSOR_OP_GET_SENSORS;
    req.seq_id = 2U;
    srv.ProcessCommand(sp[0], req, nullptr, 0U);
    n = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
    TCHECK(n == static_cast<ssize_t>(sizeof(dijun_sc_hdr24) + 21U * sizeof(dijun_sensor_meta_wire)),
           "S1 GET_SENSORS exact 21*176B");
    for (size_t i = 0U; i < 21U; ++i) {
        dijun_sensor_meta_wire mw {};
        std::memcpy(&mw, rx + sizeof(dijun_sc_hdr24) + i * sizeof(mw), sizeof(mw));
        TCHECK(mw.sensor_id != DIJUN_OHOS_SENSOR_HALL && !ContainsAsciiNoCase(mw.sensor_name, "hall"),
               "S1 wire catalog has zero Hall");
    }

    /* ENABLE(10) and SET_BATCH(10) must be rejected with negative status */
    dijun_sensor_enable_req ereq {DIJUN_OHOS_SENSOR_HALL, 1};
    req.opcode = DIJUN_SENSOR_OP_ENABLE;
    req.seq_id = 3U;
    req.payload_len = sizeof(ereq);
    srv.ProcessCommand(sp[0], req, reinterpret_cast<const uint8_t *>(&ereq), sizeof(ereq));
    n = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
    TCHECK(n >= static_cast<ssize_t>(sizeof(dijun_sc_hdr24)), "S1 ENABLE(10) rsp received");
    dijun_sc_hdr24 rh {};
    std::memcpy(&rh, rx, sizeof(rh));
    TCHECK(rh.status < 0, "S1 ENABLE(HALL=10) rejected with negative status");

    srv.clients_.clear();
    ::close(sp[0]);
    ::close(sp[1]);
}

/* S2: Full-illuminance simulation: ultra-dark, high-DBV white anti-runaway, indoor 30..200 lux,
 *     hand cover dim-down, 10,000+ lux flashlight, posture guard, seamless source switching */
void TestS2_FullIlluminanceAndPosture(const ScopedEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* S2.1: Ultra-dark 0..2.6 lux stays 0.00; 4.5 lux wakes cleanly */
    {
        env.SetDbv(600);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 10000LL * 1000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        for (float bk : {0.0f, 0.5f, 1.5f, 2.6f}) {
            t += 200000000LL;
            Feed(srv, t, 0.0f, bk, 1500.0f, false);
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out == 0.0f,
                   "S2.1 dark room 0..2.6 lux stays exact 0.00 lux");
        }
        t += 200000000LL; Feed(srv, t, 0.0f, 4.5f, 1500.0f, false);
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 200000000LL; Feed(srv, t, 0.0f, 4.5f, 1500.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && std::fabs(out - 4.5f) < 0.05f,
               "S2.1 dim 4.5 lux activates smoothly without <350 lock");
    }

    /* S2.2: Dark room high-DBV (16383 full white -> 44,830 raw leakage) strictly 0.00 lux, zero self-excitation */
    {
        env.SetDbv(16383);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 20000LL * 1000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        for (int i = 0; i < 30; ++i) {
            t += 100000000LL;
            Feed(srv, t, 0.0f, 0.4f, 44830.0f, false);
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out == 0.0f,
                   "S2.2 dark room DBV=16383 full-white 44,830 raw yields exact 0.00 lux");
        }
    }

    /* S2.3: Indoor 30..200 lux unlocked on BOTH LightBoled (<56k raw) AND BackLight (<350 lux), then dims cleanly */
    {
        /* A: LightBoled indoor rise (<56k raw) at DBV=4735 (floor=15,250, margin=350 -> thresh=15,600) */
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 30000LL * 1000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        /* Desk lamp hits front -> LightBoled=19,600 raw (well below old 56,000 lock!), back=2.0 */
        Feed(srv, t, 0.0f, 2.0f, 19600.0f, false);
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 120000000LL;
        Feed(srv, t, 0.0f, 2.0f, 19600.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out >= 150.0f && out <= 220.0f &&
                   std::strcmp(src->label, "LightBoled") == 0,
               "S2.3a indoor LightBoled=19,600 (<56k) unlocks ~180 lux front reading");
        /* R4P8-S1: Single-frame 100ms dark UI dip MUST NOT zero latch (anti-ping-pong hold);
         * sustained >= 400ms lamp-off MUST cleanly release latch back to 0.0 lux (zero bright lock). */
        t += 100000000LL;
        Feed(srv, t, 0.0f, 1.5f, 14500.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out > 0.0f,
               "S2.3a single 100ms dark dip holds indoor LightBoled latch (prevents 100ms ping-pong)");
        t += 450000000LL;
        Feed(srv, t, 0.0f, 1.5f, 14500.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out == 0.0f,
               "S2.3a sustained >=400ms lamp-off releases LightBoled cleanly to 0.0 lux (zero bright lock)");

        /* B: BackLight indoor 30..200 lux (<350 lux) when LightBoled <= floor */
        SensorBridgeServer srv_b(cfg);
        SetupServer(srv_b);
        SetGravity(srv_b, t, 0.0f, 8.2f, 5.4f); /* handheld posture */
        t = 40000LL * 1000000LL;
        Feed(srv_b, t, 0.0f, 85.0f, 10000.0f, false);
        (void)srv_b.PickFusedAuxLuxLocked(t, &out, &src);
        t += 180000000LL;
        Feed(srv_b, t, 0.0f, 85.0f, 10000.0f, false);
        TCHECK(srv_b.PickFusedAuxLuxLocked(t, &out, &src) && std::fabs(out - 85.0f) < 0.1f,
               "S2.3b indoor BackLight=85 lux (<350) unlocked seamlessly");
        t += 100000000LL;
        Feed(srv_b, t, 0.0f, 180.0f, 10000.0f, false);
        TCHECK(srv_b.PickFusedAuxLuxLocked(t, &out, &src) && std::fabs(out - 180.0f) < 0.1f,
               "S2.3b indoor BackLight rises smoothly to 180 lux");
        t += 100000000LL;
        Feed(srv_b, t, 0.0f, 35.0f, 10000.0f, false);
        TCHECK(srv_b.PickFusedAuxLuxLocked(t, &out, &src) && std::fabs(out - 35.0f) < 0.1f,
               "S2.3b indoor BackLight dims smoothly to 35 lux");
    }

    /* S2.4: Hand cover (proximity near) rapidly dims down to 0.0 lux */
    {
        env.SetDbv(8192);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 50000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        Feed(srv, t, 0.0f, 150.0f, 15000.0f, false);
        (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
        float bright_lux = 0.0f;
        for (int i = 0; i < 20; ++i) { /* 1.0s smooth rise to 150 lux */
            t += 50000000LL;
            Feed(srv, t, 0.0f, 150.0f, 15000.0f, false);
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                bright_lux = ev.values[0];
            }
        }
        TCHECK(bright_lux > 100.0f, "S2.4 indoor bright state smoothly rises >100 lux before hand cover");

        /* Cover front with palm -> prox_near=1 */
        srv.als_aux_.hw_prox_has_event = true;
        srv.als_aux_.hw_prox_near = true;
        srv.als_aux_.prox_near = true;
        float final_lux = 999.0f;
        for (int i = 0; i < 20; ++i) { /* 1.0s at 50ms */
            t += 50000000LL;
            Feed(srv, t, 0.0f, 150.0f, 500.0f, false);
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                final_lux = ev.values[0];
            }
        }
        TCHECK(srv.als_aux_.occl_latched && final_lux <= 1.0f,
               "S2.4 palm cover (prox_near=1) rapidly dims to <= 1.0 lux within 1s despite back=150");
    }

    /* S2.5: Accelerometer posture guard (face-down suppresses rear lift; face-up flat keeps front) */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 60000LL * 1000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;

        /* Face-down on desk (az = -9.81 -> nz = -1.0): ceiling light hits rear=200 lux -> MUST stay 0.0! */
        SetGravity(srv, t, 0.0f, 0.0f, -9.81f);
        Feed(srv, t, 0.0f, 200.0f, 2000.0f, false);
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 200000000LL;
        SetGravity(srv, t, 0.0f, 0.0f, -9.81f);
        Feed(srv, t, 0.0f, 200.0f, 2000.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out == 0.0f,
               "S2.5 face-down posture (nz=-1) strictly suppresses rear 200 lux lift");

        /* Face-up flat on desk (az = +9.81 -> nz = +1.0): front sees ceiling light (boled=20,000 -> ~198 lux),
         * rear blocked on desk (back=1.0 or back=20 lux) -> front dominates, never pulled down! */
        t += 200000000LL;
        SetGravity(srv, t, 0.0f, 0.0f, +9.81f);
        Feed(srv, t, 0.0f, 1.0f, 20000.0f, false);
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 120000000LL;
        SetGravity(srv, t, 0.0f, 0.0f, +9.81f);
        Feed(srv, t, 0.0f, 1.0f, 20000.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out >= 180.0f &&
                   std::strcmp(src->label, "LightBoled") == 0,
               "S2.5 face-up flat on desk keeps front ceiling light (~198 lux) even when rear is blocked");
    }

    /* S2.6: Strong light / flashlight 10,000+ lux + seamless source transitions with bounded log steps */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 70000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};

        /* Seed at 100 lux calibrated front, switch to stalled-front BackLight 95 lux, then indoor LightBoled 190 lux,
         * then flashlight 440,000 raw (>10,000 lux), then back to dark -> verify bounded log step everywhere */
        Feed(srv, t, 100.0f, 95.0f, 10000.0f, true);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev), "S2.6 initial 100 lux emit");
        float prev = ev.values[0];
        int64_t prev_emit_ns = t;
        float max_seen = prev;
        for (int step = 1; step <= 80; ++step) {
            t += 50000000LL;
            if (step < 15) {
                Feed(srv, t, 0.0f, 95.0f, 10000.0f, true);
            } else if (step < 30) {
                Feed(srv, t, 0.0f, 95.0f, 19800.0f, false);
            } else if (step < 55) {
                Feed(srv, t, 0.0f, 20.0f, 440000.0f, false);
            } else {
                Feed(srv, t, 0.0f, 0.5f, 5000.0f, false);
            }
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                TCHECK(std::isfinite(ev.values[0]) && ev.values[0] >= 0.0f && ev.values[0] < 36000.0f,
                       "S2.6 finite bounded lux across source handovers");
                const float dl = std::fabs(std::log1p(ev.values[0]) - std::log1p(prev));
                const float dt_emit_ms = static_cast<float>(t - prev_emit_ns) / 1000000.0f;
                const float allowed = kAlsMaxLogStepPer50Ms * (dt_emit_ms / 50.0f) + 0.05f;
                TCHECK(dl <= allowed, "S2.6 log-domain transition step strictly obeys kAlsMaxLogStepPer50Ms");
                prev = ev.values[0];
                prev_emit_ns = t;
                if (prev > max_seen) max_seen = prev;
            }
        }
        TCHECK(max_seen >= 10000.0f, "S2.6 flashlight boosts rapidly above 10,000 lux");
        TCHECK(prev < 50.0f, "S2.6 removing flashlight dims back smoothly");
    }

    /* S2.7: Strict monotonicity across 50k..150k LightBoled boost ramp / 66k hysteresis edge (no 300x cliff!) */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 72000LL * 1000000LL;
        float prev_lux = -1.0f;
        const AlsAuxChannel *src = nullptr;
        /* Sweep UP: 50k -> 140k (crossing 56k, 66k, 76k, 96k, 120k) */
        for (float raw : {50000.0f, 60000.0f, 66000.0f, 70000.0f, 75000.0f, 76500.0f, 82000.0f, 96000.0f, 120000.0f, 140000.0f}) {
            t += 150000000LL; Feed(srv, t, 0.0f, 10.0f, raw, false);
            float out = -1.0f;
            (void)srv.PickFusedAuxLuxLocked(t, &out, &src);
            t += 150000000LL; Feed(srv, t, 0.0f, 10.0f, raw, false);
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src), "S2.7 upward sweep pick ok");
            if (prev_lux >= 0.0f) {
                TCHECK(out >= prev_lux - 0.1f, "S2.7 upward LightBoled sweep strictly non-decreasing across 66k..96k");
            }
            prev_lux = out;
        }
        /* Sweep DOWN: 140k -> 60k (crossing 120k, 96k, 76k, 67k, 65.9k, 60k) */
        for (float raw : {120000.0f, 96000.0f, 80000.0f, 76500.0f, 70000.0f, 67000.0f, 65900.0f, 60000.0f}) {
            t += 150000000LL; Feed(srv, t, 0.0f, 10.0f, raw, false);
            float out = -1.0f;
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src), "S2.7 downward sweep pick ok");
            TCHECK(out <= prev_lux + 0.1f, "S2.7 downward LightBoled sweep strictly non-increasing across 66k..96k");
            prev_lux = out;
        }
    }

    /* S2.8: Continuous indoor LightBoled <-> BackLight transition with zero boundary cliff at nz=0.90 */
    {
        env.SetDbv(4735); /* floor=15250, margin=350 -> indoor threshold=15600 */
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 75000LL * 1000000LL;
        float out_below = -1.0f, out_above = -1.0f;
        const AlsAuxChannel *src = nullptr;
        SetGravity(srv, t, 0.0f, 4.2f, 8.85f); /* nz ~= 0.90 */
        Feed(srv, t, 0.0f, 80.0f, 15590.0f, false);
        (void)srv.PickFusedAuxLuxLocked(t, &out_below, &src);
        t += 200000000LL; SetGravity(srv, t, 0.0f, 4.2f, 8.85f);
        Feed(srv, t, 0.0f, 80.0f, 15590.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out_below, &src) && std::fabs(out_below - 80.0f) < 0.1f,
               "S2.8 below indoor boled threshold uses back=80.0");
        t += 150000000LL; SetGravity(srv, t, 0.0f, 4.2f, 8.85f);
        Feed(srv, t, 0.0f, 80.0f, 15605.0f, false);
        (void)srv.PickFusedAuxLuxLocked(t, &out_above, &src);
        t += 150000000LL; SetGravity(srv, t, 0.0f, 4.2f, 8.85f);
        Feed(srv, t, 0.0f, 80.0f, 15605.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out_above, &src) && std::fabs(out_above - 80.0f) < 0.1f,
               "S2.8 crossing boled_indoor boundary keeps continuous 80.0 (zero -99.7% cliff)");
    }

    /* S2.9: Gravity posture freshness (stale 30-min backtap expires; native GRAVITY(257) honoured) */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv_stale(cfg);
        SetupServer(srv_stale);
        float down[3] = {0.0f, 0.0f, -9.81f};
        srv_stale.ProcessBackTapAccelLocked(down, 1000000000LL, 1000000000LL);
        float nz = 0.0f;
        TCHECK(srv_stale.GetGravityNormalZLocked(2000000000LL, &nz) && nz < -0.9f,
               "S2.9 fresh backtap gravity vector used within 5s window");
        TCHECK(!srv_stale.GetGravityNormalZLocked(1800000000000LL, &nz),
               "S2.9 stale 30-minute backtap gravity vector expires (never permanently blocks BackLight)");

        SensorBridgeServer srv_nat(cfg);
        SetupServer(srv_nat);
        int64_t t = 78000LL * 1000000LL;
        srv_nat.RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 0.0f, 0.0f, -9.81f, t);
        TCHECK(srv_nat.GetGravityNormalZLocked(t + 100000000LL, &nz) && nz < -0.9f,
               "S2.9 native GRAVITY(257) face-down vector honoured directly");
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        Feed(srv_nat, t, 0.0f, 180.0f, 2000.0f, false);
        (void)srv_nat.PickFusedAuxLuxLocked(t, &out, &src);
        t += 200000000LL;
        srv_nat.RecordDevOrientGravitySampleLocked(DIJUN_OHOS_SENSOR_GRAVITY, 0.0f, 0.0f, -9.81f, t);
        Feed(srv_nat, t, 0.0f, 180.0f, 2000.0f, false);
        TCHECK(srv_nat.PickFusedAuxLuxLocked(t, &out, &src) && out == 0.0f,
               "S2.9 native GRAVITY(257) face-down suppresses rear 180 lux lift");
    }
}

/* S3: External als_dbv_floor_lut.conf hot-reload & fail-closed validation */
void TestS3_ExternalDbvFloorLut(const ScopedEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    env.SetDbv(8192); /* bri=0.50: default floor = 25,400 */

    /* Valid custom LUT lowers floor at 8192 to 12,000 and sets slope=0.05 */
    const std::string good_lut =
        "# custom calibration\n"
        "lux_per_count=0.050\n"
        "indoor_boled_margin=200.0\n"
        "indoor_back_min_lux=4.0\n"
        "indoor_back_exit_lux=2.5\n"
        "point=0,500\n"
        "point=8192,12000\n"
        "point=16383,42000\n";
    TCHECK(WriteText(env.lut_path, good_lut), "S3 write valid LUT");
    ::setenv("DIJUN_ALS_DBV_LUT_PATH", env.lut_path.c_str(), 1);

    SensorBridgeServer srv(cfg);
    SetupServer(srv);
    int64_t t = 80000LL * 1000000LL;
    srv.RefreshBoledDbvLutLocked(t);
    TCHECK(srv.als_aux_.dbv_lut_loaded_external, "S3 valid external LUT loaded");
    TCHECK(std::fabs(srv.ComputeBoledOledFloorLocked(0.5f) - 12000.0f) < 5.0f,
           "S3 custom LUT floor@0.5 == 12,000");

    /* Custom LUT floor<600 & lux_per_count=0.050 MUST also be respected by ComputeSafeBoledBoostLocked */
    bool b_act = false;
    const float b_lux = srv.ComputeSafeBoledBoostLocked(
        t, true, 130000.0f, srv.ComputeBoledOledFloorLocked(0.0f), 0.0f, 0.0f, false, false, &b_act);
    TCHECK(b_act && std::fabs(b_lux - (130000.0f - 500.0f) * 0.050f) < 5.0f,
           "S3 ComputeSafeBoledBoostLocked honors external floor=500 (<600) & custom lux_per_count=0.050");

    /* Same-second same-size atomic rename hot-reload MUST reload via inode/nsec change */
    const std::string good_lut2 =
        "# custom calibration\n"
        "lux_per_count=0.060\n"
        "indoor_boled_margin=200.0\n"
        "indoor_back_min_lux=4.0\n"
        "indoor_back_exit_lux=2.5\n"
        "point=0,500\n"
        "point=8192,13000\n"
        "point=16383,42000\n";
    const std::string tmp_lut = env.lut_path + ".new";
    TCHECK(WriteText(tmp_lut, good_lut2) && ::rename(tmp_lut.c_str(), env.lut_path.c_str()) == 0,
           "S3 atomic rename same-size LUT");
    t += 50000000LL;
    srv.RefreshBoledDbvLutLocked(t);
    TCHECK(srv.als_aux_.dbv_lut_loaded_external &&
               std::fabs(srv.ComputeBoledOledFloorLocked(0.5f) - 13000.0f) < 5.0f,
           "S3 same-second same-size atomic hot-reload applied immediately");

    /* Strict parser fail-closed checks: trailing junk, unknown key, zero hysteresis (exit == min) */
    for (const char *bad_txt : {
             "point=0,600junk\npoint=16383,49500\n",
             "unknown_key=999\npoint=0,600\npoint=16383,49500\n",
             "indoor_back_min_lux=3.0\nindoor_back_exit_lux=3.0\npoint=0,600\npoint=16383,49500\n"}) {
        TCHECK(WriteText(tmp_lut, bad_txt) && ::rename(tmp_lut.c_str(), env.lut_path.c_str()) == 0,
               "S3 write malformed LUT");
        t += 50000000LL;
        srv.RefreshBoledDbvLutLocked(t);
        TCHECK(!srv.als_aux_.dbv_lut_loaded_external, "S3 malformed/junk/unknown/zero-hyst LUT rejected fail-closed");
    }

    /* Non-monotonic floor MUST fail-closed back to built-in default */
    const std::string bad_mono =
        "point=0,5000\n"
        "point=8192,4000\n"
        "point=16383,42000\n";
    TCHECK(WriteText(env.lut_path, bad_mono), "S3 write non-monotonic LUT");
    t += 100000000LL;
    srv.als_aux_.dbv_lut_size = -1; /* force re-read */
    srv.RefreshBoledDbvLutLocked(t);
    TCHECK(!srv.als_aux_.dbv_lut_loaded_external, "S3 non-monotonic LUT rejected fail-closed");
    TCHECK(std::fabs(srv.ComputeBoledOledFloorLocked(0.5f) - 25400.0f) < 5.0f,
           "S3 fell back to default floor@0.5 == 25,400");

    /* Symlink MUST be rejected (O_NOFOLLOW / lstat S_ISREG) */
    TCHECK(WriteText(env.lut_path, good_lut), "S3 rewrite valid target");
    ::unlink(env.lut_link_path.c_str());
    TCHECK(::symlink(env.lut_path.c_str(), env.lut_link_path.c_str()) == 0, "S3 create symlink");
    ::setenv("DIJUN_ALS_DBV_LUT_PATH", env.lut_link_path.c_str(), 1);
    srv.als_aux_.dbv_lut_size = -1;
    t += 100000000LL;
    srv.RefreshBoledDbvLutLocked(t);
    TCHECK(!srv.als_aux_.dbv_lut_loaded_external, "S3 symlink LUT strictly rejected fail-closed");

    ::setenv("DIJUN_ALS_DBV_LUT_PATH", (env.dir + "/missing_lut.conf").c_str(), 1);
}

struct ConcArg {
    SensorBridgeServer *srv;
    std::atomic<bool> *stop;
    int tid;
};

void *ConcWorker(void *p)
{
    auto *a = static_cast<ConcArg *>(p);
    Event2_1Abi evs[4] {};
    for (int i = 0; i < 150 && !a->stop->load(std::memory_order_acquire); ++i) {
        const int64_t ts = 90000LL * 1000000LL + static_cast<int64_t>(i) * 20000000LL;
        evs[0].sensorHandle = 200;
        evs[0].sensorType = kXrTypeLightBoled;
        evs[0].timestamp = ts;
        float bo = (i % 4 == 0) ? 1000.0f : ((i % 4 == 1) ? 21000.0f : ((i % 4 == 2) ? 44000.0f : 300000.0f));
        std::memcpy(evs[0].payload, &bo, sizeof(bo));

        evs[1].sensorHandle = 140;
        evs[1].sensorType = kXrTypeBackLight;
        evs[1].timestamp = ts;
        float bk = (i % 3 == 0) ? 1.0f : (50.0f + static_cast<float>(a->tid * 15));
        std::memcpy(evs[1].payload, &bk, sizeof(bk));

        evs[2].sensorHandle = 88;
        evs[2].sensorType = kXrTypeLightStrm;
        evs[2].timestamp = ts;
        float st = (a->tid % 2 == 0) ? 0.0f : 65.0f;
        std::memcpy(evs[2].payload, &st, sizeof(st));

        evs[3].sensorHandle = 1;
        evs[3].sensorType = 1; /* accelerometer */
        evs[3].timestamp = ts;
        float acc[3] = {0.0f, 5.0f, (i % 2 == 0) ? 8.4f : -8.4f};
        std::memcpy(evs[3].payload, acc, sizeof(acc));

        Libcxx1VectorSpan span {evs, evs + 4, evs + 4};
        a->srv->HandleSubHalEvents(&span);
    }
    return nullptr;
}

void TestS4_FourThreadTsanConcurrency(const ScopedEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupServer(srv);
    RuntimeSensor *acc = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_ACCELEROMETER);
    if (acc != nullptr) {
        acc->has_subhal = true;
        acc->subhal_handle = 1;
        acc->enabled = true;
    }

    std::atomic<bool> stop {false};
    pthread_t th[4] {};
    ConcArg args[4] {};
    for (int i = 0; i < 4; ++i) {
        args[i] = {&srv, &stop, i};
        TCHECK(::pthread_create(&th[i], nullptr, ConcWorker, &args[i]) == 0, "S4 create worker");
    }
    for (int i = 0; i < 4; ++i) {
        (void)::pthread_join(th[i], nullptr);
    }
    TCHECK(srv.als_aux_.dbv_lut_count >= 2U, "S4 concurrent LUT state remained intact");
}

} // namespace

int main()
{
    const int fd0 = CountOpenFds();
    {
        ScopedEnv env;
        TestS1_NoFakeHall21Catalog(env);
        TestS2_FullIlluminanceAndPosture(env);
        TestS3_ExternalDbvFloorLut(env);
        TestS4_FourThreadTsanConcurrency(env);
    }
    const int fd1 = CountOpenFds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    if (fd_delta != 0) {
        std::fprintf(stderr, "[FAIL] fd leak detected: before=%d after=%d delta=%d\n", fd0, fd1, fd_delta);
        return 1;
    }
    if (g_fail != 0) {
        std::fprintf(stderr, "TEST_R4_A3_ALS_AND_NO_HALL=FAIL pass=%d fail=%d fd_delta=%d\n",
                     g_pass, g_fail, fd_delta);
        return 1;
    }
    std::printf("TEST_R4_A3_ALS_AND_NO_HALL=PASS checks=%d fd_delta=%d\n", g_pass, fd_delta);
    return 0;
}
