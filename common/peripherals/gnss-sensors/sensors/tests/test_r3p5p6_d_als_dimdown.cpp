/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Unit & integration verification suite for R3.5.6 Station D (P1-3 / 1a):
 *   Auto-brightness dim-down root-cause fixes in dijun_sensor_bridge.cpp:
 *   1. Controlled steady-state ALS heartbeat (500ms default) when screen is ON
 *      with an active subscriber so OHOS DisplayPowerBrightness darkenDebounceTime
 *      (3000ms) never starves (lifting the old aux_emit_count < 2U cutoff),
 *      with ZERO extra wakeups when screen is OFF or no subscriber exists.
 *   2. Rear-ALS strong-backlight gate raised to back >= 350.0 lux &&
 *      back / max(front, 1.0) >= 4.0 with [250..350] / [3.0..4.0] Schmitt
 *      hysteresis and 200ms entry debounce, eliminating #511 indoor scatter
 *      (back=9..41 lux) upward lux hijacks while preserving true strong
 *      backlight compensation (back=800 / front=50).
 *   3. Fast confirmed bright-to-dark step-down (21,453.98 -> 2.0 lux in ~1s)
 *      with 120ms single-frame dark-glitch immunity so bright-to-dark auto
 *      dimming completes smoothly within 4..5s.
 */

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg)                                                           \
    do {                                                                            \
        if (cond) {                                                                 \
            ++g_pass;                                                               \
        } else {                                                                    \
            ++g_fail;                                                               \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
            return;                                                                 \
        }                                                                           \
    } while (0)

#define TCHECK_CONT(cond, msg)                                                      \
    do {                                                                            \
        if (cond) {                                                                 \
            ++g_pass;                                                               \
        } else {                                                                    \
            ++g_fail;                                                               \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                           \
    } while (0)

int CountOpenFds() noexcept
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) {
        return -1;
    }
    int count = 0;
    while (struct dirent *ent = ::readdir(d)) {
        if (ent->d_name[0] != '.') {
            ++count;
        }
    }
    ::closedir(d);
    return count;
}

bool WriteTextFile(const std::string &path, const std::string &text) noexcept
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    const char *p = text.data();
    size_t rem = text.size();
    while (rem > 0U) {
        ssize_t n = ::write(fd, p, rem);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        p += n;
        rem -= static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}

struct ScopedTestEnv {
    std::string dir;
    std::string bri_path;
    std::string bri_max_path;
    std::string screen_path;
    std::string torch_state_path;
    std::string torch_diag_path;
    std::string user_offset_path;
    std::string sock_path;

    ScopedTestEnv()
    {
        char tmpl[128] {};
        std::snprintf(tmpl, sizeof(tmpl), "/tmp/dijun_r3p5p6_d_XXXXXX");
        char *made = ::mkdtemp(tmpl);
        dir = (made != nullptr) ? std::string(made) : std::string("/tmp");
        bri_path = dir + "/brightness";
        bri_max_path = dir + "/max_brightness";
        screen_path = dir + "/screen_state";
        torch_state_path = dir + "/torch_state";
        torch_diag_path = dir + "/torch_diag.log";
        user_offset_path = dir + "/brightness_user_offset.conf";
        sock_path = dir + "/sensor.v1";

        (void)WriteTextFile(bri_max_path, "16383\n");
        (void)WriteTextFile(bri_path, "3276\n");
        (void)WriteTextFile(screen_path, "enabled\n");
        (void)WriteTextFile(torch_state_path, "0\n");

        ::setenv("DIJUN_BACKLIGHT_PATH", bri_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_MAX_PATH", bri_max_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_CACHE_MS", "0", 1);
        ::setenv("DIJUN_SCREEN_STATE_PATH", screen_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_SYSFS_DIR", (dir + "/no_torch_sysfs").c_str(), 1);
        ::setenv("DIJUN_TORCH_STATE_PATH", torch_state_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_DIAG_LOG", torch_diag_path.c_str(), 1);
        ::setenv("DIJUN_ALS_TORCH_POLL_MS", "0", 1);
        ::setenv("DIJUN_BRI_USER_OFFSET_PATH", user_offset_path.c_str(), 1);
        ::setenv("DIJUN_SENSOR_DIAG_DISABLE", "1", 1);
        ::unsetenv("DIJUN_ALS_HEARTBEAT_MS");
    }

    ~ScopedTestEnv()
    {
        ::unlink(bri_path.c_str());
        ::unlink(bri_max_path.c_str());
        ::unlink(screen_path.c_str());
        ::unlink(torch_state_path.c_str());
        ::unlink(torch_diag_path.c_str());
        ::unlink(user_offset_path.c_str());
        ::unlink(sock_path.c_str());
        ::rmdir(dir.c_str());
    }

    void SetBriNorm(float norm) const
    {
        if (norm < 0.0f) norm = 0.0f;
        if (norm > 1.0f) norm = 1.0f;
        char buf[32] {};
        std::snprintf(buf, sizeof(buf), "%u\n", static_cast<unsigned>(norm * 16383.0f + 0.5f));
        (void)WriteTextFile(bri_path, buf);
    }

    void SetScreenOn(bool on) const
    {
        (void)WriteTextFile(screen_path, on ? "enabled\n" : "disabled\n");
    }

    void SetTorchOn(bool on) const
    {
        (void)WriteTextFile(torch_state_path, on ? "1\n" : "0\n");
    }
};

void SetupAuxBridge(SensorBridgeServer &srv, bool enable_color = true, bool add_subscribed_client = true)
{
    srv.InitCatalog();
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    srv.als_aux_.fallback_enabled = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].handle = 88;
    srv.als_aux_.channels[kAuxSlotLightStrm].activated = true;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].handle = 89;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].activated = true;
    srv.als_aux_.channels[kAuxSlotBackLight].handle = 90;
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
    RuntimeSensor *col = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR);
    if (col != nullptr) {
        col->enabled = enable_color;
        col->sampling_ns = 200000000LL;
    }
    if (add_subscribed_client) {
        srv.clients_.push_back({-1, 0U, 1001, true, 0U});
    }
    /* Force screen cache reload on next check */
    srv.backtap_.screen_cache_mono_ns = 0LL;
}

void FeedOptical(SensorBridgeServer &srv, int64_t t_ns,
                 float front_raw, float back_lux, float boled_raw,
                 bool feed_primary = true)
{
    if (feed_primary) {
        srv.als_aux_.primary_has_sample = true;
        srv.als_aux_.primary_last_lux = front_raw;
        srv.als_aux_.primary_last_mono_ns = t_ns;
        srv.NoteFrontCalibSampleLocked(front_raw, t_ns, true);
    }
    srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = front_raw;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t_ns;
    srv.NoteFrontCalibSampleLocked(front_raw, t_ns, false);

    srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
    srv.als_aux_.channels[kAuxSlotBackLight].last_lux = back_lux;
    srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t_ns;
    srv.als_aux_.has_back_lux = true;
    srv.als_aux_.last_back_lux = back_lux;
    srv.als_aux_.last_back_mono_ns = t_ns;

    srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = boled_raw;
    srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t_ns;
    srv.RecordBoledRawSampleLocked(boled_raw, t_ns);
    srv.UpdateBoledBaselineLocked(boled_raw, t_ns);
}

/* Event-driven model of OHOS DisplayPowerBrightness darkenDebounceTime=3000ms */
struct OhosDimDebounceModel {
    float current_ref_lux = 0.0f;
    bool darkened = false;
    int64_t darken_since_ns = 0LL;
    int64_t darkened_at_ns = 0LL;
    int64_t debounce_ns = 3000000000LL; /* 3000ms */
    int reset_count = 0;

    explicit OhosDimDebounceModel(float init_lux) : current_ref_lux(init_lux) {}

    void OnAlsEvent(int64_t ts_ns, float lux)
    {
        if (darkened) {
            return;
        }
        /* Darken candidate: lux <= 40% of reference lux */
        if (lux <= current_ref_lux * 0.40f) {
            if (darken_since_ns <= 0LL) {
                darken_since_ns = ts_ns;
            } else if ((ts_ns - darken_since_ns) >= debounce_ns) {
                darkened = true;
                darkened_at_ns = ts_ns;
                darken_since_ns = 0LL;
                current_ref_lux = lux;
            }
        } else {
            if (darken_since_ns > 0LL) {
                ++reset_count;
            }
            darken_since_ns = 0LL;
        }
    }
};

/* T1: Replay #511 sensor_bridge_diag.log:939..953 real dark-room scatter sequence */
void TestT1_Replay511DarkRoomScatter(ScopedTestEnv &env)
{
    env.SetScreenOn(true);
    env.SetBriNorm(0.25f);

    struct DiagFrame {
        int64_t t_ms;
        float back_lux;
        float boled_raw;
    };
    /* Exact rear-ALS scatter readings captured in #511 sensor_bridge_diag.log:939..953 */
    static constexpr DiagFrame kSeq[] = {
        {1060951, 10.80f, 1850.0f},
        {1061500,  3.60f, 1820.0f},
        {1062100,  9.30f, 1860.0f},
        {1062800,  0.60f, 1790.0f},
        {1063600,  9.00f, 1840.0f},
        {1064400,  2.90f, 1810.0f},
        {1065500,  9.00f, 1850.0f},
        {1066800,  0.00f, 1780.0f},
        {1068200, 41.20f, 1910.0f},
        {1069500, 14.50f, 1840.0f},
        {1071180,  9.00f, 1830.0f},
    };

    /* Track A: calibrated front = 1.64 lux raw (~2.86 cal) + indoor back scatter 9..41.2 lux */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        const float exp_cal = CalibrateFrontUnderDisplayLux(1.64f);
        int dual_count = 0;
        float max_out = 0.0f;
        float max_color_back = 0.0f;
        for (const auto &f : kSeq) {
            const int64_t t_ns = f.t_ms * 1000000LL;
            FeedOptical(srv, t_ns, 1.64f, f.back_lux, f.boled_raw);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool is_dual = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &is_dual),
                   "T1a PickFusedAuxLuxLocked succeeds on #511 frame");
            if (is_dual) ++dual_count;
            if (out > max_out) max_out = out;
            float cback = srv.ResolveBackLuxForColorLocked(t_ns, out);
            if (cback > max_color_back) max_color_back = cback;
        }
        TCHECK(dual_count == 0, "T1a #511 dark-room back=9..41.2 lux causes ZERO false dual-ALS lifts");
        TCHECK(std::fabs(max_out - exp_cal) < 0.05f,
               "T1a fused lux strictly tracks true calibrated front (never jumps to 21.77 / 7.91)");
        TCHECK(std::fabs(max_color_back - exp_cal) < 0.05f,
               "T1a COLOR(14) values[10] strictly tracks front without indoor scatter leak");
    }

    /* Track B: stalled-zero front (0.0 lux, no CWB) + exact #511 back scatter 9..41.2 lux */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        float max_out = 0.0f;
        int emit_cnt = 0;
        OhosDimDebounceModel dim(120.0f);

        /* Start from a previously bright reading so OHOS darkenDebounceTime is armed */
        int64_t t_pre = 1059000LL * 1000000LL;
        FeedOptical(srv, t_pre, 120.0f, 12.0f, 3000.0f);
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t_pre, t_pre, t_pre, &ev), "T1b initial bright emit");
        /* Simulate front dropping to 0.0 + continuous #511 sequence at 500ms cadence */
        int64_t t_start = 1060951LL * 1000000LL;
        for (size_t step = 0U; step < 22U; ++step) {
            const int64_t t_ns = t_start + static_cast<int64_t>(step) * 500000000LL;
            const auto &f = kSeq[step % (sizeof(kSeq) / sizeof(kSeq[0]))];
            FeedOptical(srv, t_ns, 0.0f, f.back_lux, f.boled_raw);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool is_dual = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &is_dual),
                   "T1b stalled-zero PickFusedAuxLuxLocked ok");
            (void)is_dual;
            if (out > max_out) max_out = out;
            if (srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev)) {
                ++emit_cnt;
                dim.OnAlsEvent(ev.timestamp_ns, ev.values[0]);
            }
        }
        /* R4-A3: When calibrated front drops 120 -> 0.0, unlocked indoor BackLight seamlessly
         * tracks 0..41.2 lux (<40% of 120 lux) without deadzone stall AND OHOS darkenDebounceTime
         * still converges cleanly! */
        TCHECK(max_out <= 42.0f,
               "T1b stalled-zero front tracks real indoor rear ambient <= 42 lux without runaway");
        TCHECK(emit_cnt >= 16, "T1b continuous steady heartbeats emitted across >10s window");
        TCHECK(dim.darkened && dim.reset_count == 0,
               "T1b OHOS 3000ms darkenDebounceTime converges cleanly with zero scatter resets");
    }
}

/* T2: Bright-to-dark 21,453.98 -> 2.0 lux step-down + single-frame glitch immunity + #511 flashlight off */
void TestT2_BrightToDarkStepAndGlitchGuard(ScopedTestEnv &env)
{
    env.SetScreenOn(true);
    env.SetBriNorm(0.85f);

    /* T2a: Single 40ms dark glitch must NOT trigger fast-drop cliff */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        int64_t t_ns = 20000LL * 1000000LL;
        FeedOptical(srv, t_ns, 21453.98f, 30.0f, 35000.0f);
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev) &&
                   std::fabs(ev.values[0] - 21453.98f) < 1.0f,
               "T2a initial 21453.98 lux emitted");

        /* Single 40ms dark glitch frame */
        t_ns += 50000000LL;
        FeedOptical(srv, t_ns, 1.15f, 15.0f, 2000.0f);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev), "T2a glitch frame processed");
        TCHECK(ev.values[0] > 12000.0f,
               "T2a single-frame dark glitch does NOT cliff-drop (>12000 lux held during 120ms guard)");

        /* Immediate recovery to bright light cancels fast-drop candidate */
        t_ns += 50000000LL;
        FeedOptical(srv, t_ns, 21453.98f, 30.0f, 35000.0f);
        (void)srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev);
        TCHECK(srv.als_aux_.fast_drop_since_mono_ns == 0LL,
               "T2a recovery cancels fast_drop_since_mono_ns cleanly");
    }

    /* T2b: Sustained 21,453.98 lux -> 2.0 lux step converges in <= 1.5s and dims within 4..5s */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        int64_t t0 = 30000LL * 1000000LL;
        FeedOptical(srv, t0, 21453.98f, 30.0f, 35000.0f);
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t0, t0, t0, &ev), "T2b seed 21453.98 lux");
        OhosDimDebounceModel dim(ev.values[0]);

        float prev = ev.values[0];
        int64_t reached_under_3p5_ms = -1;
        int64_t reached_2p0_ms = -1;
        /* CalibrateFrontUnderDisplayLux(1.14714) ~= 2.000 lux */
        const float raw_for_2lux = 1.14714f;
        const float target_cal = CalibrateFrontUnderDisplayLux(raw_for_2lux);
        int64_t t_step_start = t0 + 50000000LL;

        for (int i = 0; i <= 120; ++i) { /* 6.0s at 50ms tick */
            const int64_t t_ns = t_step_start + static_cast<int64_t>(i) * 50000000LL;
            FeedOptical(srv, t_ns, raw_for_2lux, 18.0f, 1800.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev)) {
                TCHECK(ev.values[0] <= prev + 0.01f && ev.values[0] >= target_cal - 0.05f,
                       "T2b bright->dark ramp strictly monotonic without undershoot");
                prev = ev.values[0];
                const int64_t rel_ms = (t_ns - t_step_start) / 1000000LL;
                if (reached_under_3p5_ms < 0 && ev.values[0] < 3.5f) {
                    reached_under_3p5_ms = rel_ms;
                }
                if (reached_2p0_ms < 0 && std::fabs(ev.values[0] - target_cal) < 0.15f) {
                    reached_2p0_ms = rel_ms;
                }
                dim.OnAlsEvent(ev.timestamp_ns, ev.values[0]);
            }
        }
        TCHECK(reached_under_3p5_ms >= 300 && reached_under_3p5_ms <= 1200,
               "T2b 21453.98->2.0 lux drops below 3.5 lux smoothly within 0.3..1.2s");
        TCHECK(reached_2p0_ms >= 400 && reached_2p0_ms <= 1500,
               "T2b 21453.98->2.0 lux settles at 2.0 lux within 1.5s");
        TCHECK(dim.darkened && dim.reset_count == 0,
               "T2b OHOS darkenDebounceTime=3000ms completes auto dim-down");
        const int64_t dim_elapsed_ms = (dim.darkened_at_ns - t_step_start) / 1000000LL;
        TCHECK(dim_elapsed_ms >= 3000 && dim_elapsed_ms <= 4600,
               "T2b end-to-end bright->dark dim-down finishes within 3.0..4.6s");
    }

    /* T2c: Exact #511 flashlight removal (boled=113966.8 -> 4992.0, back=97.8 -> 9.0, front=0.0) */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);
        env.SetBriNorm(0.95f);

        int64_t t_ns = 40000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        /* Ramp up under direct flashlight boled=113966.8 -> 250000 */
        for (int i = 0; i < 15; ++i) {
            t_ns += 50000000LL;
            FeedOptical(srv, t_ns, 0.0f, 97.80f, 250000.0f);
            (void)srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev);
        }
        TCHECK(srv.als_aux_.smooth_lux > 5000.0f, "T2c flashlight boosted smooth_lux > 5000");

        /* Remove flashlight: boled=4992.0, back=97.80 (must NOT handover!), front=0.0 */
        OhosDimDebounceModel dim(srv.als_aux_.smooth_lux);
        const int64_t t_off = t_ns + 50000000LL;
        int64_t reached_room_ms = -1;
        for (int i = 0; i <= 100; ++i) {
            t_ns = t_off + static_cast<int64_t>(i) * 50000000LL;
            const float bk = (i < 20) ? 97.80f : ((i % 2 == 0) ? 41.20f : 9.00f);
            FeedOptical(srv, t_ns, 0.0f, bk, 4992.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev)) {
                const int64_t rel_ms = (t_ns - t_off) / 1000000LL;
                if (reached_room_ms < 0 && ev.values[0] <= 105.0f) {
                    reached_room_ms = rel_ms;
                }
                dim.OnAlsEvent(ev.timestamp_ns, ev.values[0]);
            }
        }
        TCHECK(reached_room_ms >= 200 && reached_room_ms <= 1500,
               "T2c flashlight removal drops smoothly from >5000 to indoor ambient <=105 lux within 1.5s");
        TCHECK(dim.darkened && ((dim.darkened_at_ns - t_off) / 1000000LL) <= 4600,
               "T2c #511 flashlight removal completes OHOS 3000ms auto dim-down <= 4.6s");
    }
}

/* T3: Continuous >5000ms periodic steady-state ALS reporting (both active dark stream & >2.5s HW silence) */
void TestT3_SteadyStateHeartbeatOver5000ms(ScopedTestEnv &env)
{
    env.SetScreenOn(true);
    env.SetBriNorm(0.30f);

    /* T3a: Constant 10Hz dark samples over 6500ms -> continuous 500ms heartbeats (breaks aux_emit_count<2U) */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        int64_t t0 = 50000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        std::vector<int64_t> emit_ts;
        for (int i = 0; i <= 65; ++i) { /* 6500ms @ 100ms */
            const int64_t t_ns = t0 + static_cast<int64_t>(i) * 100000000LL;
            FeedOptical(srv, t_ns, 1.64f, 12.0f, 1800.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev)) {
                emit_ts.push_back(ev.timestamp_ns);
            }
        }
        TCHECK(emit_ts.size() >= 12U,
               "T3a steady dark stream emits >=12 periodic heartbeats across 6500ms (no stall after 2)");
        int64_t max_gap_ms = 0;
        for (size_t i = 1U; i < emit_ts.size(); ++i) {
            TCHECK(emit_ts[i] > emit_ts[i - 1U], "T3a heartbeat timestamps strictly increasing");
            int64_t gap_ms = (emit_ts[i] - emit_ts[i - 1U]) / 1000000LL;
            if (gap_ms > max_gap_ms) max_gap_ms = gap_ms;
        }
        TCHECK(max_gap_ms <= 600, "T3a max inter-event heartbeat gap <= 600ms (default 500ms)");
    }

    /* T3b: Hardware goes completely silent >2.5s (PickFusedAuxLuxLocked returns false) over 6500ms */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        int64_t t0 = 60000LL * 1000000LL;
        FeedOptical(srv, t0, 1.0f, 5.0f, 1600.0f);
        struct dijun_sensor_event_wire ev {};
        struct dijun_sensor_event_wire cev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t0, t0, t0, &ev), "T3b initial real hardware emit");
        const int64_t orig_persist_mono = srv.als_aux_.persistent_front_mono_ns;
        const float orig_lux = ev.values[0];
        TCHECK(srv.MaybeBuildCompanionColorLocked(t0, t0, t0, &cev), "T3b initial COLOR(14) emit");

        std::vector<int64_t> emit_ts;
        emit_ts.push_back(ev.timestamp_ns);
        int color_hb_cnt = 0;
        /* Stop feeding hardware samples entirely -> after 2.5s all channels expire, yet heartbeat continues */
        for (int i = 1; i <= 65; ++i) { /* 6500ms */
            const int64_t t_ns = t0 + static_cast<int64_t>(i) * 100000000LL;
            if (srv.MaybeBuildAuxFusedAlsLocked(0LL, t_ns, t_ns, &ev)) {
                TCHECK(std::fabs(ev.values[0] - orig_lux) < 0.01f,
                       "T3b quiet-HW heartbeat preserves true converged lux");
                emit_ts.push_back(ev.timestamp_ns);
            }
            if (srv.MaybeBuildCompanionColorLocked(0LL, t_ns, t_ns, &cev)) {
                ++color_hb_cnt;
            }
        }
        TCHECK(emit_ts.size() >= 12U,
               "T3b >2.5s silent-HW dark room sustains >=12 heartbeats over 6500ms");
        int64_t max_gap_ms = 0;
        for (size_t i = 1U; i < emit_ts.size(); ++i) {
            TCHECK(emit_ts[i] > emit_ts[i - 1U], "T3b silent-HW heartbeat timestamps strictly monotonic");
            int64_t gap_ms = (emit_ts[i] - emit_ts[i - 1U]) / 1000000LL;
            if (gap_ms > max_gap_ms) max_gap_ms = gap_ms;
        }
        TCHECK(max_gap_ms <= 600, "T3b silent-HW heartbeat gap <= 600ms");
        TCHECK(srv.als_aux_.persistent_front_mono_ns == orig_persist_mono,
               "T3b silent-HW heartbeat does NOT fabricate fresh persistent_front_mono_ns");
        TCHECK(color_hb_cnt >= 10, "T3b companion COLOR(14) receives matching periodic heartbeats");
    }

    /* T3b-2: True hw_quiet fallback path when PickFusedAuxLuxLocked returns false (persistent_front_valid=false) */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);

        int64_t t0 = 65000LL * 1000000LL;
        FeedOptical(srv, t0, 1.0f, 5.0f, 1600.0f);
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t0, t0, t0, &ev), "T3b-2 initial real hardware emit");
        const float orig_lux = ev.values[0];
        /* Simulate channel expiry with no persistent front cache + stale pending flags */
        srv.als_aux_.persistent_front_valid = false;
        srv.als_aux_.smooth_pending = true;
        srv.als_aux_.fast_drop_since_mono_ns = t0;

        const int64_t t_expired = t0 + 3000LL * 1000000LL; /* >2.5s -> all optical channels expired */
        float probe_lux = -1.0f;
        const AlsAuxChannel *probe_src = nullptr;
        TCHECK(!srv.PickFusedAuxLuxLocked(t_expired, &probe_lux, &probe_src),
               "T3b-2 PickFusedAuxLuxLocked strictly returns false when channels expired & no persistent cache");

        std::vector<int64_t> quiet_ts;
        for (int i = 0; i <= 60; ++i) { /* 6000ms past expiry */
            const int64_t t_ns = t_expired + static_cast<int64_t>(i) * 100000000LL;
            if (srv.MaybeBuildAuxFusedAlsLocked(0LL, t_ns, t_ns, &ev)) {
                TCHECK(std::fabs(ev.values[0] - orig_lux) < 0.01f,
                       "T3b-2 hw_quiet branch emits true converged smooth_lux");
                quiet_ts.push_back(ev.timestamp_ns);
            }
        }
        TCHECK(!srv.als_aux_.smooth_pending && srv.als_aux_.fast_drop_since_mono_ns == 0LL,
               "T3b-2 hw_quiet clears stale smooth_pending and fast_drop_since_mono_ns");
        TCHECK(quiet_ts.size() >= 12U,
               "T3b-2 true hw_quiet branch delivers >=12 steady heartbeats over 6000ms");
        for (size_t i = 1U; i < quiet_ts.size(); ++i) {
            TCHECK(quiet_ts[i] > quiet_ts[i - 1U] &&
                       ((quiet_ts[i] - quiet_ts[i - 1U]) / 1000000LL) <= 600,
                   "T3b-2 hw_quiet timestamps strictly monotonic with <=600ms gap");
        }
    }

    /* T3c: Live SimLoop thread + Unix SEQPACKET client receives real periodic heartbeats */
    {
        ::setenv("DIJUN_ALS_HEARTBEAT_MS", "120", 1);
        int sp[2] = {-1, -1};
        TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
               "T3c socketpair");
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.requested_backend = 2; /* subhal */
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv, false, false);
        srv.clients_.push_back({sp[0], 0U, 2002, true, 0U});

        const int64_t now_m = NowNs(CLOCK_MONOTONIC);
        const int64_t now_b = NowNs(CLOCK_BOOTTIME);
        FeedOptical(srv, now_m, 1.5f, 8.0f, 1700.0f);
        struct dijun_sensor_event_wire init_ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(now_b, now_b, now_m, &init_ev), "T3c seed emit");

        TCHECK(::pthread_create(&srv.sim_tid_, nullptr, SensorBridgeServer::SimThreadEntry, &srv) == 0,
               "T3c spawn live SimLoop");
        srv.sim_running_ = true;

        std::vector<int64_t> rx_ts;
        const int64_t deadline = NowNs(CLOCK_MONOTONIC) + 900000000LL; /* 900ms */
        while (NowNs(CLOCK_MONOTONIC) < deadline && rx_ts.size() < 5U) {
            struct pollfd pfd {sp[1], POLLIN, 0};
            if (::poll(&pfd, 1, 100) > 0 && (pfd.revents & POLLIN) != 0) {
                uint8_t buf[sizeof(struct dijun_sc_hdr24) + sizeof(struct dijun_sensor_event_wire)] {};
                ssize_t n = ::recv(sp[1], buf, sizeof(buf), MSG_DONTWAIT);
                if (n == static_cast<ssize_t>(sizeof(buf))) {
                    struct dijun_sensor_event_wire rx {};
                    std::memcpy(&rx, buf + sizeof(struct dijun_sc_hdr24), sizeof(rx));
                    if (rx.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                        rx_ts.push_back(rx.timestamp_ns);
                    }
                }
            }
        }
        srv.RequestStop();
        (void)::pthread_join(srv.sim_tid_, nullptr);
        srv.sim_running_ = false;
        ::close(sp[1]);
        ::unsetenv("DIJUN_ALS_HEARTBEAT_MS");

        TCHECK(rx_ts.size() >= 5U, "T3c live SimLoop delivered >=5 periodic heartbeats over SEQPACKET");
        for (size_t i = 1U; i < rx_ts.size(); ++i) {
            TCHECK(rx_ts[i] > rx_ts[i - 1U], "T3c live SEQPACKET heartbeat timestamps strictly increasing");
        }
    }
}

/* T4: True strong backlight back=800/front=50 + [250..350] hysteresis + 200ms debounce + indoor rejection */
void TestT4_StrongBacklightContractAndHysteresis(ScopedTestEnv &env)
{
    env.SetScreenOn(true);
    env.SetBriNorm(0.40f);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* T4a: Indoor scatter (<350 or ratio <4.0) rejected; back=800/front=50 debounced 200ms then lifts */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);
        int64_t t = 70000LL * 1000000LL;
        float out = -1.0f;
        const AlsAuxChannel *src = nullptr;
        bool is_dual = false;

        /* front_raw=50.0 -> CalibrateFrontUnderDisplayLux(50) = 55.705 lux */
        const float f50 = CalibrateFrontUnderDisplayLux(50.0f);

        /* Below 350 lux -> strictly rejected */
        FeedOptical(srv, t, 50.0f, 349.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   !is_dual && std::fabs(out - f50) < 0.05f,
               "T4a back=349 lux (<350) rejected");

        /* Above 350 lux but ratio < 4.0x (front_cal=150 -> need >=600, feed 500) -> rejected */
        t += 300000000LL;
        FeedOptical(srv, t, 150.0f, 500.0f, 4000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   !is_dual && std::fabs(out - 150.0f) < 0.05f,
               "T4a back=500 / front=150 (ratio 3.33 < 4.0) rejected");

        /* True strong backlight: back=800 / front_raw=50 (front_cal=55.7, ratio=14.4x >= 4.0) */
        t += 100000000LL;
        FeedOptical(srv, t, 50.0f, 800.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   !is_dual && std::fabs(out - f50) < 0.05f,
               "T4a back=800/front=50 held at t=0ms during 200ms entry debounce");
        TCHECK(srv.HasPendingAlsDebounceLocked(t), "T4a pending strong-backlight debounce schedules wakeup");
        /* COLOR(14) values[10] must also respect 200ms debounce! */
        TCHECK(std::fabs(srv.ResolveBackLuxForColorLocked(t, f50) - f50) < 0.05f,
               "T4a COLOR(14) values[10] respects 200ms strong-backlight entry debounce");

        t += 150000000LL; /* 150ms < 200ms */
        FeedOptical(srv, t, 50.0f, 800.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) && !is_dual,
               "T4a back=800/front=50 still held at 150ms (<200ms)");

        t += 60000000LL; /* 210ms >= 200ms -> latches! */
        FeedOptical(srv, t, 50.0f, 800.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   is_dual && out > 150.0f,
               "T4a back=800/front=50 activates strong-backlight lift (>150 lux) after 200ms");
        TCHECK(srv.ResolveBackLuxForColorLocked(t, f50) > 150.0f,
               "T4a COLOR(14) values[10] lifts consistently once strong-backlight latched");

        /* Schmitt hysteresis hold inside [250..350]: 340 <-> 280 stays latched without ping-pong */
        t += 100000000LL;
        FeedOptical(srv, t, 50.0f, 340.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   is_dual && srv.als_aux_.strong_backlight_latched && out > f50,
               "T4a back=340 stays smoothly latched inside [250..350] hysteresis");

        t += 100000000LL;
        FeedOptical(srv, t, 50.0f, 280.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   is_dual && srv.als_aux_.strong_backlight_latched,
               "T4a back=280 stays latched inside [250..350] hysteresis");

        /* Drop below exit floor 250 -> cleanly exits */
        t += 100000000LL;
        FeedOptical(srv, t, 50.0f, 240.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   !is_dual && !srv.als_aux_.strong_backlight_latched && std::fabs(out - f50) < 0.05f,
               "T4a back=240 (<250) cleanly exits strong-backlight hysteresis to true front");

        /* Torch mutual exclusion suppresses back=800 */
        env.SetTorchOn(true);
        t += 100000000LL;
        FeedOptical(srv, t, 50.0f, 800.0f, 3000.0f);
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual);
        t += 250000000LL;
        FeedOptical(srv, t, 50.0f, 800.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   !is_dual && std::fabs(out - f50) < 0.05f,
               "T4a torch ON strictly suppresses back=800 strong-backlight lift");
        env.SetTorchOn(false);
    }

    /* T4b: Transient <200ms back=800 spike does NOT latch */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv);
        int64_t t = 80000LL * 1000000LL;
        float out = -1.0f;
        const AlsAuxChannel *src = nullptr;
        bool is_dual = false;
        const float f50 = CalibrateFrontUnderDisplayLux(50.0f);

        FeedOptical(srv, t, 50.0f, 800.0f, 3000.0f);
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual);
        t += 100000000LL;
        FeedOptical(srv, t, 50.0f, 20.0f, 3000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, nullptr, &is_dual) &&
                   !is_dual && srv.als_aux_.strong_backlight_cand_mono_ns == 0LL &&
                   std::fabs(out - f50) < 0.05f,
               "T4b transient 100ms back=800 flash cancels candidate cleanly with zero lift");
    }

    /* T4c: R2 P1-1 / P2-2 / P2-3 regression: stale last_back_lux across DISABLE/ENABLE & >2.5s expiry,
     * COLOR(14) unlatched 200ms gate, and !have_front boled_boost early-return candidate cleanup */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv, false, true);
        int64_t t = 90000LL * 1000000LL;
        FeedOptical(srv, t, 50.0f, 1500.0f, 3000.0f);
        TCHECK(srv.als_aux_.has_back_lux && srv.als_aux_.last_back_lux == 1500.0f,
               "T4c outdoor strong rear sample recorded");

        /* Outdoor -> lock screen DISABLE(5) -> dark room ENABLE(5) via ProcessCommand */
        {
            struct dijun_sc_hdr24 hdr {};
            hdr.opcode = DIJUN_SENSOR_OP_ENABLE;
            struct dijun_sensor_enable_req ereq {};
            ereq.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
            ereq.enable = 0;
            srv.ProcessCommand(-1, hdr, reinterpret_cast<const uint8_t *>(&ereq), sizeof(ereq));
            TCHECK(!srv.als_aux_.has_back_lux && srv.als_aux_.last_back_lux == 0.0f &&
                       srv.als_aux_.last_back_mono_ns == 0LL,
                   "T4c DISABLE(5) clears has_back_lux/last_back_lux/last_back_mono_ns together");
            ereq.enable = 1;
            srv.ProcessCommand(-1, hdr, reinterpret_cast<const uint8_t *>(&ereq), sizeof(ereq));
        }
        const int64_t t_dark = t + 3600000LL * 1000000LL; /* 1 hour later in dark room */
        TCHECK(std::fabs(srv.ResolveBackLuxForColorLocked(t_dark, 1.64f) - 1.64f) < 0.01f,
               "T4c dark-room wakeup after outdoor DISABLE/ENABLE never resurrects stale 1500 lux");

        /* Fail-Closed expiry: last_back_mono_ns == 0LL OR age > 2.5s must NEVER resurrect last_back_lux */
        srv.als_aux_.has_back_lux = true;
        srv.als_aux_.last_back_lux = 1500.0f;
        srv.als_aux_.last_back_mono_ns = 0LL;
        TCHECK(std::fabs(srv.ResolveBackLuxForColorLocked(t_dark, 1.64f) - 1.64f) < 0.01f,
               "T4c last_back_mono_ns==0LL strictly Fail-Closed (no stale back resurrection)");
        srv.als_aux_.last_back_mono_ns = t_dark - 3000000000LL; /* 3.0s > 2.5s */
        TCHECK(std::fabs(srv.ResolveBackLuxForColorLocked(t_dark, 1.64f) - 1.64f) < 0.01f,
               "T4c last_back_mono_ns older than 2.5s strictly expired");

        /* P2-3: Unlatched live session (has_emitted=true, cand_mono_ns==0) blocks un-debounced COLOR(14) lift */
        srv.als_aux_.has_emitted = true;
        srv.als_aux_.strong_backlight_latched = false;
        srv.als_aux_.back_handover_latched = false;
        srv.als_aux_.strong_backlight_cand_mono_ns = 0LL;
        srv.als_aux_.back_handover_cand_mono_ns = 0LL;
        srv.als_aux_.last_back_mono_ns = t_dark;
        TCHECK(std::fabs(srv.ResolveBackLuxForColorLocked(t_dark, 1.64f) - 1.64f) < 0.01f,
               "T4c unlatched live session blocks single-frame back=1500 leak into COLOR(14) values[10]");

        /* P2-2: !have_front boled_boost early return clears pending back_handover_cand_mono_ns */
        SensorBridgeServer srv2(cfg);
        SetupAuxBridge(srv2, false, true);
        int64_t t2 = 95000LL * 1000000LL;
        srv2.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_lux = 450.0f;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t2;
        srv2.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_lux = 2000.0f;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t2;
        float out2 = 0.0f;
        const AlsAuxChannel *src2 = nullptr;
        (void)srv2.PickFusedAuxLuxLocked(t2, &out2, &src2);
        TCHECK(srv2.als_aux_.back_handover_cand_mono_ns > 0LL, "T4c pending back_handover candidate armed");
        /* Now direct flashlight triggers boled_boost_active early return under !have_front */
        t2 += 50000000LL;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t2;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_lux = 200000.0f;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t2;
        srv2.RecordBoledRawSampleLocked(200000.0f, t2);
        TCHECK(srv2.PickFusedAuxLuxLocked(t2, &out2, &src2) &&
                   srv2.als_aux_.back_handover_cand_mono_ns == 0LL &&
                   !srv2.HasPendingAlsDebounceLocked(t2),
               "T4c !have_front boled_boost early return clears back_handover_cand_mono_ns (no 40ms spin)");
    }
}

/* T5: Low-power zero-wakeup gates (screen OFF / no subscriber / ALS disabled / cold-start Fail-Closed) */
void TestT5_LowPowerZeroWakeupGates(ScopedTestEnv &env)
{
    ::setenv("DIJUN_ALS_HEARTBEAT_MS", "100", 1);

    /* T5a: Screen OFF -> live SimLoop MUST stay parked on CV (zero extra wakeups) */
    {
        env.SetScreenOn(false);
        int sp[2] = {-1, -1};
        TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
               "T5a socketpair");
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.requested_backend = 2;
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv, false, false);
        srv.clients_.push_back({sp[0], 0U, 3001, true, 0U});

        const int64_t now_m = NowNs(CLOCK_MONOTONIC);
        const int64_t now_b = NowNs(CLOCK_BOOTTIME);
        FeedOptical(srv, now_m, 1.5f, 8.0f, 1700.0f);
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(now_b, now_b, now_m, &ev), "T5a initial emit");
        srv.als_aux_.aux_emit_count = 3U; /* Past initial 2-frame fill */

        TCHECK(!srv.ShouldEmitSteadyAlsHeartbeatLocked(now_m),
               "T5a screen OFF disables steady ALS heartbeat");
        bool is_sim = false;
        TCHECK(!srv.SimHasActiveSynthWorkLocked(now_m, &is_sim),
               "T5a screen OFF reports SimHasActiveSynthWorkLocked == false");

        TCHECK(::pthread_create(&srv.sim_tid_, nullptr, SensorBridgeServer::SimThreadEntry, &srv) == 0,
               "T5a spawn SimLoop");
        srv.sim_running_ = true;
        ::usleep(600000); /* 600ms = 6x heartbeat interval */
        const uint64_t iters_screen_off = srv.sim_loop_iters_.load(std::memory_order_relaxed);
        const uint64_t waits_screen_off = srv.sim_idle_waits_.load(std::memory_order_relaxed);

        /* Verify ZERO events were sent over socket during screen OFF */
        uint8_t rx_buf[128] {};
        ssize_t rn = ::recv(sp[1], rx_buf, sizeof(rx_buf), MSG_DONTWAIT);

        /* Now turn screen ON and wake SimLoop -> heartbeats resume immediately! */
        env.SetScreenOn(true);
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.backtap_.screen_cache_mono_ns = 0LL;
        }
        srv.WakeSim();
        struct pollfd pfd {sp[1], POLLIN, 0};
        int prc = ::poll(&pfd, 1, 500);
        uint64_t iters_after_on = srv.sim_loop_iters_.load(std::memory_order_relaxed);

        srv.RequestStop();
        (void)::pthread_join(srv.sim_tid_, nullptr);
        srv.sim_running_ = false;
        ::close(sp[1]);

        TCHECK(iters_screen_off == 0ULL && waits_screen_off >= 1ULL && rn < 0,
               "T5a screen OFF guarantees ZERO SimLoop wakeups and ZERO heartbeat packets");
        TCHECK(prc > 0 && iters_after_on >= 1ULL,
               "T5a turning screen ON immediately resumes steady ALS heartbeat");
    }

    /* T5b: Screen ON but NO subscribed client -> ZERO SimLoop wakeups */
    {
        env.SetScreenOn(true);
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.requested_backend = 2;
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv, false, false); /* zero clients */

        const int64_t now_m = NowNs(CLOCK_MONOTONIC);
        const int64_t now_b = NowNs(CLOCK_BOOTTIME);
        FeedOptical(srv, now_m, 1.5f, 8.0f, 1700.0f);
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(now_b, now_b, now_m, &ev), "T5b seed emit");
        srv.als_aux_.aux_emit_count = 3U;

        TCHECK(!srv.ShouldEmitSteadyAlsHeartbeatLocked(now_m),
               "T5b no subscribed client disables steady ALS heartbeat");
        bool is_sim = false;
        TCHECK(!srv.SimHasActiveSynthWorkLocked(now_m, &is_sim),
               "T5b no subscribed client reports SimHasActiveSynthWorkLocked == false");

        TCHECK(::pthread_create(&srv.sim_tid_, nullptr, SensorBridgeServer::SimThreadEntry, &srv) == 0,
               "T5b spawn SimLoop");
        srv.sim_running_ = true;
        ::usleep(500000); /* 500ms = 5x heartbeat interval */
        const uint64_t iters = srv.sim_loop_iters_.load(std::memory_order_relaxed);
        srv.RequestStop();
        (void)::pthread_join(srv.sim_tid_, nullptr);
        srv.sim_running_ = false;

        TCHECK(iters == 0ULL, "T5b no subscriber guarantees ZERO SimLoop wakeups");
    }

    /* T5c: Cold start with has_emitted==false -> Fail-Closed zero fake heartbeat */
    {
        env.SetScreenOn(true);
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.requested_backend = 2;
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxBridge(srv, false, true);

        const int64_t now_m = NowNs(CLOCK_MONOTONIC);
        TCHECK(!srv.ShouldEmitSteadyAlsHeartbeatLocked(now_m),
               "T5c cold-start before any real sample refuses steady heartbeat");
        struct dijun_sensor_event_wire ev {};
        TCHECK(!srv.MaybeBuildAuxFusedAlsLocked(0LL, now_m, now_m, &ev),
               "T5c cold-start emits ZERO fake ALS events");
    }

    ::unsetenv("DIJUN_ALS_HEARTBEAT_MS");
}

/* T6: 4-thread TSan concurrency stress across dark-room replay, step-down, strong backlight & screen flips */
struct StressArg {
    SensorBridgeServer *srv;
    ScopedTestEnv *env;
    int id;
};

void *StressWorker(void *p) noexcept
{
    auto *a = static_cast<StressArg *>(p);
    int64_t t = 100000LL * 1000000LL + static_cast<int64_t>(a->id) * 1000000LL;
    for (int i = 0; i < 160; ++i) {
        t += 50000000LL;
        if (a->id == 0) {
            /* #511 dark-room scatter & bright->dark step */
            const float f_lux = (i < 40) ? 21453.98f : 1.64f;
            const float b_lux = (i % 2 == 0) ? 41.2f : 9.0f;
            std::lock_guard<std::mutex> lk(a->srv->mu_);
            FeedOptical(*a->srv, t, f_lux, b_lux, (i < 40) ? 35000.0f : 1800.0f);
            struct dijun_sensor_event_wire ev {};
            (void)a->srv->MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
        } else if (a->id == 1) {
            /* Strong backlight entry/exit + COLOR companion */
            const float b_lux = ((i / 20) % 2 == 0) ? 800.0f : 200.0f;
            std::lock_guard<std::mutex> lk(a->srv->mu_);
            FeedOptical(*a->srv, t, 50.0f, b_lux, 3000.0f);
            struct dijun_sensor_event_wire ev {};
            struct dijun_sensor_event_wire cev {};
            (void)a->srv->MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
            (void)a->srv->MaybeBuildCompanionColorLocked(t, t, t, &cev);
        } else if (a->id == 2) {
            /* Screen on/off + SimHasActiveSynthWorkLocked + RunLoop poll cadence */
            a->env->SetScreenOn((i % 3) != 0);
            std::lock_guard<std::mutex> lk(a->srv->mu_);
            a->srv->backtap_.screen_cache_mono_ns = 0LL;
            bool is_sim = false;
            int64_t wait_ns = 0LL;
            (void)a->srv->SimHasActiveSynthWorkLocked(t, &is_sim, &wait_ns);
            (void)a->srv->ComputeRunLoopPollMsLocked(t);
        } else {
            /* Concurrent HandleSubHalEvents real-callback path */
            Event2_1Abi hev {};
            hev.sensorHandle = 90;
            hev.sensorType = kXrTypeBackLight;
            hev.timestamp = t;
            const float bv = (i % 4 == 0) ? 41.2f : 12.0f;
            std::memcpy(hev.payload, &bv, sizeof(bv));
            Libcxx1VectorSpan span {&hev, &hev + 1, &hev + 1};
            a->srv->HandleSubHalEvents(&span);
        }
    }
    return nullptr;
}

void TestT6_TsanConcurrencyStress(ScopedTestEnv &env)
{
    env.SetScreenOn(true);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.requested_backend = 2;
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupAuxBridge(srv);

    pthread_t th[4] {};
    StressArg args[4] {};
    for (int i = 0; i < 4; ++i) {
        args[i] = {&srv, &env, i};
        TCHECK(::pthread_create(&th[i], nullptr, StressWorker, &args[i]) == 0, "T6 spawn stress thread");
    }
    for (int i = 0; i < 4; ++i) {
        (void)::pthread_join(th[i], nullptr);
    }
    TCHECK(std::isfinite(srv.als_aux_.smooth_lux) && srv.als_aux_.smooth_lux >= 0.0f,
           "T6 concurrent stress keeps smooth_lux finite and non-negative");
    TCHECK(std::isfinite(srv.als_aux_.last_emitted_lux) && srv.als_aux_.last_emitted_lux >= 0.0f,
           "T6 concurrent stress keeps last_emitted_lux finite and non-negative");
}

} // namespace

int main()
{
    const int fd_start = CountOpenFds();
    {
        ScopedTestEnv env;
        TestT1_Replay511DarkRoomScatter(env);
        TestT2_BrightToDarkStepAndGlitchGuard(env);
        TestT3_SteadyStateHeartbeatOver5000ms(env);
        TestT4_StrongBacklightContractAndHysteresis(env);
        TestT5_LowPowerZeroWakeupGates(env);
        TestT6_TsanConcurrencyStress(env);
    }
    const int fd_end = CountOpenFds();
    const int fd_delta = fd_end - fd_start;
    TCHECK_CONT(fd_delta == 0, "FD hygiene: zero leaked file descriptors across entire suite");

    if (g_fail == 0) {
        std::printf("TEST_R3P5P6_D_ALS_DIMDOWN=PASS checks=%d fd_delta=%d\n", g_pass, fd_delta);
        return 0;
    }
    std::fprintf(stderr, "TEST_R3P5P6_D_ALS_DIMDOWN=FAIL pass=%d fail=%d fd_delta=%d\n",
                 g_pass, g_fail, fd_delta);
    return 1;
}
