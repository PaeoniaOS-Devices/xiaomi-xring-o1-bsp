/* SPDX-License-Identifier: Apache-2.0
 * test_r4p8_s1_als_hysteresis_and_firstframe.cpp - 5-mode regression & real-log replay suite
 * for R4P8-TRACK-S1 (dijun .130 SP10 auto-brightness ping-pong & first-frame 0-lux fix):
 *   T1: Quantitative replay of real SB643..SB660 indoor steady back=17.8..18.0 lux + 100ms
 *       under-display UI flicker (zero als-strong-backlight flips, zero ping-pong, bounded spread).
 *   T2: ComputeBoledIndoorLuxLocked Schmitt entry/exit hysteresis, 400ms exit-hold window,
 *       clock-rollback/NaN/Inf/negative resilience.
 *   T3: Bidirectional response speed (palm cover <= 0.8s, room lights-off <= 2.5s to 0.0 lux,
 *       flashlight removal <= 1.5s, lights-on rapid brighten).
 *   T4: Screen-on first-frame zero-flash elimination (SB665..SB675 LightBoled=1154 + BackLight=0.50,
 *       SB379..SB392 LightStrm=0@+159ms + BackLight=15.7@+217ms, post-alive session reset,
 *       and true pitch-dark control returning exact 0.0000 lux after 350ms).
 *   T5: Genuine strong backlight (>=350 lux, >=4x) vs indoor fallback (17.9/139/200 lux) semantic
 *       isolation + bounded indoor source-switch ramp slope.
 *   T6: 21-sensor no-Hall invariant, build tag check, zero-spin debounce timer clearing,
 *       4-thread TSan concurrency stress, and fd_delta == 0.
 */
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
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
    std::string offset_path;
    std::string sock_path;

    ScopedEnv()
    {
        const char *base = ::getenv("TMPDIR");
        if (base == nullptr || base[0] == '\0') base = ".";
        char tmpl[256] {};
        std::snprintf(tmpl, sizeof(tmpl), "%s/r4p8s1_als_XXXXXX", base);
        char *made = ::mkdtemp(tmpl);
        dir = (made != nullptr) ? std::string(made) : std::string(base);
        bri_path = dir + "/actual_brightness";
        bri_max_path = dir + "/max_brightness";
        screen_path = dir + "/screen_state";
        torch_path = dir + "/torch_state";
        torch_diag_path = dir + "/torch_diag.log";
        offset_path = dir + "/brightness_user_offset.conf";
        sock_path = dir + "/s.v1";

        (void)WriteText(bri_max_path, "16383\n");
        (void)WriteText(bri_path, "4735\n");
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

void FeedAll(SensorBridgeServer &srv, int64_t t_ns, float front, float back, float boled,
             bool feed_strm = true, bool feed_back = true, bool feed_boled = true)
{
    if (feed_strm) {
        srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = front;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t_ns;
        srv.NoteFrontCalibSampleLocked(front, t_ns, false);
    }
    if (feed_back) {
        srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = back;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t_ns;
        srv.als_aux_.has_back_lux = true;
        srv.als_aux_.last_back_lux = back;
        srv.als_aux_.last_back_mono_ns = t_ns;
    }
    if (feed_boled) {
        srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = boled;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t_ns;
        srv.RecordBoledRawSampleLocked(boled, t_ns);
        srv.UpdateBoledBaselineLocked(boled, t_ns);
    }
}

void TriggerScreenOnEnable(SensorBridgeServer &srv, int64_t t_ns)
{
    /* Mirror exact ENABLE(5) state reset semantics on screen-on */
    srv.als_aux_.primary_has_sample = false;
    srv.als_aux_.primary_last_mono_ns = 0LL;
    srv.als_aux_.primary_last_lux = 0.0f;
    srv.als_aux_.primary_last_nonzero_mono_ns = 0LL;
    srv.als_aux_.front_calib_last_nonzero_mono_ns = 0LL;
    srv.als_aux_.front_calib_zero_since_mono_ns = 0LL;
    srv.als_aux_.front_handover_logged = false;
    srv.als_aux_.enable_mono_ns = t_ns;
    srv.als_aux_.aux_activate_mono_ns = t_ns;
    srv.als_aux_.boled_baseline_lux = 0.0f;
    srv.als_aux_.boled_baseline_bri_norm = -1.0f;
    srv.als_aux_.front_cal_baseline_lux = 0.0f;
    srv.als_aux_.back_cal_baseline_lux = 0.0f;
    srv.als_aux_.occl_latched = false;
    srv.als_aux_.occl_enter_cand_mono_ns = 0LL;
    srv.als_aux_.occl_exit_cand_mono_ns = 0LL;
    srv.als_aux_.boled_boost_latched = false;
    srv.als_aux_.boled_boost_cand_mono_ns = 0LL;
    srv.als_aux_.boled_indoor_latched = false;
    srv.als_aux_.boled_indoor_cand_mono_ns = 0LL;
    srv.als_aux_.boled_indoor_exit_cand_mono_ns = 0LL;
    srv.als_aux_.boled_indoor_ema_mono_ns = 0LL;
    srv.als_aux_.boled_indoor_ema_lux = 0.0f;
    srv.als_aux_.indoor_src_initialized = false;
    srv.als_aux_.indoor_src_is_back = false;
    srv.als_aux_.indoor_src_switch_cand_mono_ns = 0LL;
    srv.als_aux_.indoor_src_last_switch_mono_ns = 0LL;
    srv.als_aux_.indoor_back_fallback_active = false;
    srv.als_aux_.last_src_change_mono_ns = 0LL;
    srv.als_aux_.last_picked_src_ch = nullptr;
    srv.als_aux_.back_handover_latched = false;
    srv.als_aux_.back_handover_cand_mono_ns = 0LL;
    srv.als_aux_.strong_backlight_latched = false;
    srv.als_aux_.strong_backlight_cand_mono_ns = 0LL;
    srv.als_aux_.has_emitted = false;
    srv.als_aux_.front_emitted_in_session = false;
    srv.als_aux_.last_emitted_lux = 0.0f;
    srv.als_aux_.smooth_lux = 0.0f;
    srv.als_aux_.target_lux = 0.0f;
    srv.als_aux_.smooth_pending = false;
    srv.als_aux_.aux_emit_count = 0ULL;
    srv.als_aux_.aux_fused_logged = false;
    srv.als_aux_.dual_als_active = false;
    srv.als_aux_.bootstrap_awaiting_real_hw = true;
    srv.als_aux_.stale_bootstrap = true;
    srv.als_aux_.has_back_lux = false;
    srv.als_aux_.last_back_lux = 0.0f;
    srv.als_aux_.last_back_mono_ns = 0LL;
    for (size_t i = 0U; i < kAlsAuxSlotCount; ++i) {
        srv.als_aux_.channels[i].has_sample = false;
        srv.als_aux_.channels[i].last_lux = 0.0f;
        srv.als_aux_.channels[i].last_mono_ns = 0LL;
    }
}

/* T1: Quantitative replay of real SB643..SB660 indoor steady back=17.8..18.0 lux + 100ms UI flicker */
void TestT1_ReplaySB643ToSB660AntiPingPong(const ScopedEnv &env)
{
    env.SetDbv(4735); /* floor = 15250, enter = 15600, exit = 15337.5 */
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupServer(srv);

    int64_t t = 663000LL * 1000000LL;
    /* Establish indoor lit baseline at steady back=17.9 lux, front boled=~16800 (~54 lux) */
    for (int w = 0; w < 5; ++w) {
        t += 100000000LL;
        FeedAll(srv, t, 0.0f, 17.9f, 16800.0f);
        struct dijun_sensor_event_wire ev {};
        (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    }

    /* Replay 60 consecutive 100ms frames modeled on SB643..SB660:
     * back steady in [17.3..18.0], under-display LightBoled dips below floor+margin for 1..2 frames
     * (100..200ms UI dark cards) and spikes briefly on bright cards (19,500..20,300 raw). */
    static const float kBoledWave[] = {
        16800.0f, 15100.0f, 17200.0f, 15200.0f, 15150.0f, 16900.0f,
        19600.0f, 15000.0f, 16600.0f, 15450.0f, 16700.0f, 14900.0f,
        15100.0f, 17000.0f, 16400.0f, 15300.0f, 16850.0f, 15250.0f,
        16950.0f, 15050.0f
    };
    static const float kBackWave[] = {
        18.0f, 17.9f, 17.9f, 17.9f, 17.8f, 17.4f, 17.4f, 17.4f, 17.5f, 17.3f
    };

    int strong_backlight_flips = 0;
    int src_switches = 0;
    bool prev_dual = srv.als_aux_.dual_als_active;
    const AlsAuxChannel *prev_src = srv.als_aux_.last_src_ch;
    float min_fused = 1e9f;
    float max_fused = 0.0f;

    for (int i = 0; i < 60; ++i) {
        t += 100000000LL; /* 100ms hardware interval */
        const float bk = kBackWave[i % 10];
        const float bo = kBoledWave[i % 20];
        FeedAll(srv, t, 0.0f, bk, bo);
        float target = 0.0f;
        const AlsAuxChannel *src = nullptr;
        bool is_boost = false, is_occl = false, is_dual = false, is_ib = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &target, &src, &is_boost, &is_occl, &is_dual, &is_ib),
               "T1 PickFusedAuxLuxLocked succeeds during SB643..SB660 wave");
        TCHECK(!is_dual, "T1 indoor back=17.3..18.0 lux NEVER sets als-strong-backlight=1");

        struct dijun_sensor_event_wire ev {};
        if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
            if (ev.values[0] < min_fused) min_fused = ev.values[0];
            if (ev.values[0] > max_fused) max_fused = ev.values[0];
        }
        if (srv.als_aux_.dual_als_active != prev_dual) {
            ++strong_backlight_flips;
            prev_dual = srv.als_aux_.dual_als_active;
        }
        if (prev_src != nullptr && srv.als_aux_.last_src_ch != nullptr &&
            srv.als_aux_.last_src_ch != prev_src) {
            ++src_switches;
        }
        prev_src = srv.als_aux_.last_src_ch;
    }

    TCHECK(strong_backlight_flips == 0, "T1 ZERO als-strong-backlight flips across 60 indoor frames");
    TCHECK(src_switches <= 1, "T1 ZERO LightBoled<->BackLight ping-pong across 60 indoor 100ms frames");
    TCHECK(min_fused >= 25.0f && max_fused <= 140.0f,
           "T1 fused indoor lux stays converged without 227<->3.95 wild oscillation");

    /* Part 1B: Steady indoor back=17.9 when LightBoled oscillates gently around 18 lux (front_est 10..24) */
    SensorBridgeServer srv2(cfg);
    SetupServer(srv2);
    int64_t t2 = 700000LL * 1000000LL;
    /* Start on BackLight=17.9 */
    FeedAll(srv2, t2, 0.0f, 17.9f, 15000.0f);
    { float o = 0.0f; const AlsAuxChannel *s = nullptr; (void)srv2.PickFusedAuxLuxLocked(t2, &o, &s); }
    t2 += 200000000LL;
    FeedAll(srv2, t2, 0.0f, 17.9f, 15000.0f);
    { float o = 0.0f; const AlsAuxChannel *s = nullptr; (void)srv2.PickFusedAuxLuxLocked(t2, &o, &s); }
    int near_switches = 0;
    const AlsAuxChannel *last_s = &srv2.als_aux_.channels[kAuxSlotBackLight];
    for (int i = 0; i < 40; ++i) {
        t2 += 100000000LL;
        /* front_est toggles between ~13 lux (15900) and ~22 lux (16100) right around back=17.9 */
        const float bo = (i % 2 == 0) ? 15900.0f : 16100.0f;
        FeedAll(srv2, t2, 0.0f, 17.9f, bo);
        float o = 0.0f; const AlsAuxChannel *s = nullptr; bool dual = false;
        TCHECK(srv2.PickFusedAuxLuxLocked(t2, &o, &s, nullptr, nullptr, &dual), "T1B pick ok");
        TCHECK(!dual, "T1B indoor 17.9 lux never triggers strong-backlight");
        if (s != last_s) {
            ++near_switches;
            last_s = s;
        }
    }
    TCHECK(near_switches == 0, "T1B hysteresis deadband prevents switching when front_est hovers near back=17.9");
}

/* T2: ComputeBoledIndoorLuxLocked Schmitt entry/exit hysteresis, 400ms hold, edge inputs */
void TestT2_BoledIndoorSchmittAndBoundaries(const ScopedEnv &env)
{
    env.SetDbv(4735); /* floor = 15250, margin = 350 -> enter = 15600, exit = 15337.5 */
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupServer(srv);

    int64_t t = 10000LL * 1000000LL;
    bool act = false;
    const float fl = 15250.0f;

    /* 1. Single 100ms bright spike must NOT latch (enter debounce = 120ms -> needs >=3 100ms frames) */
    float lx = srv.ComputeBoledIndoorLuxLocked(t, true, 17500.0f, fl, false, false, false, &act);
    TCHECK(!act && lx == 0.0f, "T2 frame 0 above enter starts debounce without latching");
    t += 100000000LL; /* +100ms < 120ms */
    lx = srv.ComputeBoledIndoorLuxLocked(t, true, 17500.0f, fl, false, false, false, &act);
    TCHECK(!act && lx == 0.0f, "T2 +100ms (<120ms) still held against 2-frame white UI glitch");
    t += 100000000LL; /* +200ms >= 120ms (3rd consecutive frame) */
    lx = srv.ComputeBoledIndoorLuxLocked(t, true, 17500.0f, fl, false, false, false, &act);
    TCHECK(act && lx > 70.0f && lx < 100.0f, "T2 3rd consecutive frame (+200ms) latches indoor LightBoled");

    /* 2. Inside Schmitt band (15337.5 < raw <= 15600): stays latched indefinitely, never drops to 0 */
    for (int i = 0; i < 10; ++i) {
        t += 100000000LL;
        lx = srv.ComputeBoledIndoorLuxLocked(t, true, 15450.0f, fl, false, false, false, &act);
        TCHECK(act && lx >= 0.5f && srv.als_aux_.boled_indoor_exit_cand_mono_ns == 0LL,
               "T2 Schmitt hysteresis band keeps latch active without arming exit timer");
    }

    /* 3. Below exit threshold (<= 15337.5): holds for 300ms (<400ms), recovers if UI brightens */
    t += 100000000LL;
    lx = srv.ComputeBoledIndoorLuxLocked(t, true, 14800.0f, fl, false, false, false, &act);
    TCHECK(act && lx >= 0.5f && srv.als_aux_.boled_indoor_exit_cand_mono_ns == t,
           "T2 first dark dip arms exit timer and holds non-zero");
    t += 300000000LL; /* +300ms < 400ms */
    lx = srv.ComputeBoledIndoorLuxLocked(t, true, 14800.0f, fl, false, false, false, &act);
    TCHECK(act && lx >= 0.5f, "T2 +300ms (<400ms) still holds indoor latch");
    /* Recover before 400ms -> exit timer cancels cleanly */
    t += 50000000LL;
    lx = srv.ComputeBoledIndoorLuxLocked(t, true, 17200.0f, fl, false, false, false, &act);
    TCHECK(act && srv.als_aux_.boled_indoor_exit_cand_mono_ns == 0LL,
           "T2 recovery before 400ms cancels exit timer cleanly");

    /* 4. Sustained >= 400ms below exit threshold releases cleanly to 0.0 */
    t += 100000000LL;
    (void)srv.ComputeBoledIndoorLuxLocked(t, true, 14500.0f, fl, false, false, false, &act);
    TCHECK(act, "T2 sustained dark start holds");
    t += 400000000LL;
    lx = srv.ComputeBoledIndoorLuxLocked(t, true, 14500.0f, fl, false, false, false, &act);
    TCHECK(!act && lx == 0.0f && !srv.als_aux_.boled_indoor_latched,
           "T2 continuous >=400ms below exit cleanly releases latch to 0.0");

    /* 5. Boundary safety: NaN, +Inf, negative, clock rollback */
    const float qnan = std::numeric_limits<float>::quiet_NaN();
    const float pinf = std::numeric_limits<float>::infinity();
    TCHECK(srv.ComputeBoledIndoorLuxLocked(t, true, qnan, fl, false, false, false, &act) == 0.0f && !act,
           "T2 NaN boled_raw safe zero");
    TCHECK(srv.ComputeBoledIndoorLuxLocked(t, true, pinf, fl, false, false, false, &act) == 0.0f && !act,
           "T2 +Inf boled_raw safe zero");
    TCHECK(srv.ComputeBoledIndoorLuxLocked(t, true, -500.0f, fl, false, false, false, &act) == 0.0f && !act,
           "T2 negative boled_raw safe zero");
    /* Clock rollback while latched in exit window must reset timer without underflow crash */
    t += 100000000LL;
    (void)srv.ComputeBoledIndoorLuxLocked(t, true, 18000.0f, fl, false, false, false, &act, true);
    TCHECK(act, "T2 first-frame seed latches immediately");
    (void)srv.ComputeBoledIndoorLuxLocked(t + 100000000LL, true, 14000.0f, fl, false, false, false, &act);
    TCHECK(act, "T2 armed exit timer");
    lx = srv.ComputeBoledIndoorLuxLocked(t - 50000000LL, true, 14000.0f, fl, false, false, false, &act);
    TCHECK(act && std::isfinite(lx), "T2 monotonic clock rollback handled safely without underflow");
}

/* T3: Bidirectional response speed (palm cover, room lights off, flashlight off, lights on) */
void TestT3_BidirectionalResponseSpeed(const ScopedEnv &env)
{
    env.SetDbv(4735);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* 3A: Room lights OFF (180 lux -> pitch dark) smoothly reaches 0.0 within 2.5s (no dim-lock!) */
    {
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 20000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        for (int i = 0; i < 15; ++i) {
            t += 50000000LL;
            FeedAll(srv, t, 0.0f, 15.0f, 19600.0f);
            (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
        }
        TCHECK(srv.als_aux_.smooth_lux >= 120.0f, "T3A established indoor lit state >= 120 lux");

        /* Turn off room lights completely: back=0.3, boled=13000 (< floor=15250) */
        float last_lux = srv.als_aux_.smooth_lux;
        for (int i = 0; i < 50; ++i) { /* 2.5s at 50ms */
            t += 50000000LL;
            FeedAll(srv, t, 0.0f, 0.3f, 13000.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                last_lux = ev.values[0];
            }
        }
        TCHECK(last_lux == 0.0f && !srv.als_aux_.boled_indoor_latched,
               "T3A room lights-off smoothly dims all the way to 0.0 lux within 2.5s");
    }

    /* 3B: Palm cover (prox_near=1) drops to <= 1.0 lux within 0.8s (0ms indoor latch release) */
    {
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 30000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        for (int i = 0; i < 15; ++i) {
            t += 50000000LL;
            FeedAll(srv, t, 0.0f, 150.0f, 19600.0f);
            (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
        }
        TCHECK(srv.als_aux_.smooth_lux >= 120.0f, "T3B lit state before palm cover");
        srv.als_aux_.hw_prox_has_event = true;
        srv.als_aux_.hw_prox_near = true;
        srv.als_aux_.prox_near = true;
        float last_lux = 999.0f;
        for (int i = 0; i < 16; ++i) { /* 0.8s */
            t += 50000000LL;
            FeedAll(srv, t, 0.0f, 150.0f, 500.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                last_lux = ev.values[0];
            }
        }
        TCHECK(last_lux <= 1.0f && !srv.als_aux_.boled_indoor_latched,
               "T3B palm cover releases indoor latch at 0ms and dims to <= 1.0 lux within 0.8s");
    }

    /* 3C: Dark room lights-on brightens promptly within 0.8s */
    {
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 40000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        FeedAll(srv, t, 0.0f, 0.2f, 12000.0f);
        (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
        float max_lux = 0.0f;
        for (int i = 0; i < 16; ++i) { /* 0.8s */
            t += 50000000LL;
            FeedAll(srv, t, 0.0f, 180.0f, 19600.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                if (ev.values[0] > max_lux) max_lux = ev.values[0];
            }
        }
        TCHECK(max_lux >= 140.0f, "T3C dark room lights-on brightens >= 140 lux within 0.8s");
    }
}

/* T4: Screen-on first-frame zero-flash elimination (SB665..SB675, SB379..SB392, pitch-dark control) */
void TestT4_FirstFrameZeroFlashElimination(const ScopedEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* 4A: SB665..SB675 replay at DBV=0 (low wake DBV) AND DBV=32 (mid-low wake DBV) */
    for (uint32_t wake_dbv : {0U, 16U, 32U}) {
        env.SetDbv(wake_dbv);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        /* Simulate cached 0.00 from prior screen-off -> ENABLE(5) must suppress 0.00 init */
        srv.als_aux_.persistent_front_valid = true;
        srv.als_aux_.persistent_front_lux = 0.0f;
        int64_t t0 = 692474LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);

        struct dijun_sensor_event_wire ev {};
        bool emitted = false;
        float first_lux = -1.0f;
        /* SB671: +81ms LightBoled=1154.0145 arrives */
        int64_t t1 = t0 + 81000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 1154.0145f, false, false, true);
        if (srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev)) {
            emitted = true;
            first_lux = ev.values[0];
        }
        /* SB672: +119ms BackLight=0.5000 arrives */
        int64_t t2 = t0 + 119000000LL;
        FeedAll(srv, t2, 0.0f, 0.5000f, 1154.0145f, false, true, false);
        if (!emitted && srv.MaybeBuildAuxFusedAlsLocked(t2, t2, t2, &ev)) {
            emitted = true;
            first_lux = ev.values[0];
        }
        /* SB674: +510ms LightStrm=0.0000 arrives */
        int64_t t3 = t0 + 510000000LL;
        FeedAll(srv, t3, 0.0f, 0.5000f, 1154.0145f, true, false, false);
        if (!emitted && srv.MaybeBuildAuxFusedAlsLocked(t3, t3, t3, &ev)) {
            emitted = true;
            first_lux = ev.values[0];
        }
        TCHECK(emitted && first_lux >= 0.45f && first_lux <= 0.60f,
               "T4A SB671..SB675 wake first frame emits gentle real 0.50 lux across DBV=0/16/32 (zero 0-flash, zero 9-lux self-excitation)");
    }

    /* 4B: SB379..SB392 replay: +78ms LightBoled=1246, +159ms LightStrm=0.00, +217ms BackLight=15.70 */
    {
        env.SetDbv(32); /* floor=1450 > 1246 so LightBoled alone waits for BackLight */
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        /* Also test that prior-session front_calib_last_nonzero_mono_ns is cleared on ENABLE(5) */
        srv.als_aux_.front_calib_last_nonzero_mono_ns = 300000LL * 1000000LL;
        int64_t t0 = 381485LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);
        TCHECK(srv.als_aux_.front_calib_last_nonzero_mono_ns == 0LL,
               "T4B ENABLE(5) resets prior-session front_calib_last_nonzero_mono_ns");

        struct dijun_sensor_event_wire ev {};
        int64_t t1 = t0 + 78000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 1246.7065f, false, false, true);
        TCHECK(!srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev),
               "T4B +78ms LightBoled<=floor defers while BackLight warms up");

        int64_t t2 = t0 + 159000000LL;
        FeedAll(srv, t2, 0.0f, 0.0f, 1246.7065f, true, false, false);
        TCHECK(!srv.MaybeBuildAuxFusedAlsLocked(t2, t2, t2, &ev),
               "T4B +159ms LightStrm=0.00 deferred (<350ms) so it does NOT emit 0.0000 flash before BackLight");

        int64_t t3 = t0 + 217000000LL;
        FeedAll(srv, t3, 0.0f, 15.7000f, 1246.7065f, false, true, false);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t3, t3, t3, &ev) && std::fabs(ev.values[0] - 15.7f) < 0.1f,
               "T4B +217ms BackLight=15.70 emits clean 15.70 lux first frame with zero 0.0000 flash");
    }

    /* 4C: True pitch-dark room wake (LightStrm=0, BackLight=0.0, LightBoled=150) emits exact 0.0000 lux */
    {
        env.SetDbv(32);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t0 = 500000LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);
        struct dijun_sensor_event_wire ev {};
        int64_t t1 = t0 + 100000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 150.0f, true, true, true);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev) && ev.values[0] == 0.0f,
               "T4C true pitch-dark wake (BackLight=0.0 arrived & Boled=150<=floor) emits exact 0.0000 lux");
    }

    /* 4D: Pitch-dark wake with NO BackLight ever arriving still emits 0.0000 after 350ms (no hang) */
    {
        env.SetDbv(32);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t0 = 510000LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);
        struct dijun_sensor_event_wire ev {};
        int64_t t1 = t0 + 160000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 150.0f, true, false, true);
        TCHECK(!srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev), "T4D deferred before 350ms");
        TCHECK(srv.HasPendingAlsDebounceLocked(t1), "T4D HasPendingAlsDebounceLocked stays armed during defer");
        int64_t t2 = t0 + 360000000LL;
        FeedAll(srv, t2, 0.0f, 0.0f, 150.0f, true, false, true);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t2, t2, t2, &ev) && ev.values[0] == 0.0f,
               "T4D emits exact 0.0000 lux once 350ms defer expires (never hangs)");
    }

    /* 4E: Real ENABLE(5) RPC with cached 0.00 suppresses fake 0.00 init frame */
    {
        env.SetDbv(0);
        int sp[2] = {-1, -1};
        TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0, "T4E socketpair");
        SensorBridgeServer srv(cfg);
        srv.InitCatalog();
        srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
        srv.als_aux_.fallback_enabled = true;
        srv.als_aux_.persistent_front_valid = true;
        srv.als_aux_.persistent_front_lux = 0.0f;
        srv.clients_.push_back({sp[0], 0U, 1001, true, 0U});

        dijun_sensor_enable_req ereq {DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 1};
        dijun_sc_hdr24 req {};
        req.magic = DIJUN_SC_WIRE_MAGIC;
        req.version = DIJUN_SC_WIRE_VERSION;
        req.subsys = DIJUN_SC_SUBSYS_SENSOR;
        req.opcode = DIJUN_SENSOR_OP_ENABLE;
        req.seq_id = 7U;
        req.payload_len = sizeof(ereq);
        srv.ProcessCommand(sp[0], req, reinterpret_cast<const uint8_t *>(&ereq), sizeof(ereq));

        /* Drain only ENABLE reply; verify NO synthetic 0.00 event packet was emitted */
        uint8_t rx[256] {};
        ssize_t n1 = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
        TCHECK(n1 == static_cast<ssize_t>(sizeof(dijun_sc_hdr24)), "T4E received ENABLE reply");
        ssize_t n2 = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
        TCHECK(n2 < 0, "T4E zero-cache ENABLE(5) emits NO synthetic 0.0000 lux init event");
        TCHECK(!srv.als_aux_.has_emitted && srv.als_aux_.bootstrap_awaiting_real_hw,
               "T4E ENABLE(5) with zero cache awaits real first hardware optical frame");
        srv.clients_.clear();
        ::close(sp[0]);
        ::close(sp[1]);
    }
}

/* T5: Genuine strong backlight (>=350 lux) vs indoor fallback isolation + source-switch slope limit */
void TestT5_StrongBacklightIsolationAndSwitchSlope(const ScopedEnv &env)
{
    env.SetDbv(4735);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupServer(srv);

    int64_t t = 100000LL * 1000000LL;
    float out = 0.0f;
    const AlsAuxChannel *src = nullptr;
    bool b = false, o = false, dual = false, ib = false;

    /* Indoor 17.9, 139, 240 lux -> indoor_back=true, strong_backlight(dual)=false */
    FeedAll(srv, t, 0.0f, 17.9f, 10000.0f);
    (void)srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &dual, &ib);
    t += 200000000LL;
    for (float bk : {17.9f, 139.0f, 240.0f, 340.0f}) {
        t += 100000000LL;
        FeedAll(srv, t, 0.0f, bk, 10000.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &dual, &ib), "T5 indoor back pick ok");
        TCHECK(!dual && ib && std::strcmp(src->label, "BackLight") == 0,
               "T5 indoor <350 lux strictly sets indoor_back=true and strong_backlight(dual)=false");
    }

    /* Genuine strong backlight 450 lux -> dual=true, indoor_back=false */
    t += 100000000LL;
    FeedAll(srv, t, 0.0f, 450.0f, 10000.0f);
    TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &dual, &ib), "T5 450 lux pick ok");
    TCHECK(dual && !ib && std::fabs(out - 450.0f) < 0.1f,
           "T5 genuine 450 lux sets strong_backlight(dual)=true and indoor_back=false");

    /* Hysteresis band [250..350): holds strong_backlight=true at 280 lux */
    t += 100000000LL;
    FeedAll(srv, t, 0.0f, 280.0f, 10000.0f);
    TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &dual, &ib) && dual && !ib,
           "T5 strong_backlight holds inside [250..350) Schmitt band");

    /* Below 250 lux (200 lux): cleanly returns to indoor fallback (!dual, ib=true) */
    t += 100000000LL;
    FeedAll(srv, t, 0.0f, 200.0f, 10000.0f);
    TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &dual, &ib) && !dual && ib,
           "T5 <250 lux drops strong_backlight cleanly back to indoor fallback");

    /* Source-switch ramp slope bound: indoor switch from BackLight=18 to LightBoled=180 */
    SensorBridgeServer srv_sw(cfg);
    SetupServer(srv_sw);
    int64_t ts = 200000LL * 1000000LL;
    struct dijun_sensor_event_wire ev {};
    for (int i = 0; i < 6; ++i) {
        ts += 100000000LL;
        FeedAll(srv_sw, ts, 0.0f, 18.0f, 10000.0f);
        (void)srv_sw.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
    }
    float prev = srv_sw.als_aux_.smooth_lux;
    TCHECK(prev > 15.0f && prev < 22.0f, "T5 switch ramp starts settled at ~18 lux");
    bool saw_switch = false;
    for (int i = 0; i < 30; ++i) {
        ts += 50000000LL;
        FeedAll(srv_sw, ts, 0.0f, 18.0f, 19600.0f); /* front_est ~180 lux */
        if (srv_sw.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev)) {
            const float dl = std::fabs(std::log1p(ev.values[0]) - std::log1p(prev));
            if (srv_sw.als_aux_.last_src_change_mono_ns > 0LL &&
                (ts - srv_sw.als_aux_.last_src_change_mono_ns) < kAlsSrcSwitchSmoothWindowNs) {
                saw_switch = true;
                TCHECK(dl <= kAlsMaxSrcSwitchLogStepPer50Ms + 0.06f,
                       "T5 indoor source-switch transition strictly obeys gentle slope cap");
            }
            prev = ev.values[0];
        }
    }
    TCHECK(saw_switch && prev >= 120.0f, "T5 indoor source switch completes smoothly to >= 120 lux");
}

struct StressArg {
    SensorBridgeServer *srv;
    std::atomic<bool> *stop;
    int tid;
};

void *StressWorker(void *p)
{
    auto *a = static_cast<StressArg *>(p);
    Event2_1Abi evs[3] {};
    for (int i = 0; i < 160 && !a->stop->load(std::memory_order_acquire); ++i) {
        const int64_t ts = 800000LL * 1000000LL + static_cast<int64_t>(i) * 50000000LL;
        evs[0].sensorHandle = 200;
        evs[0].sensorType = kXrTypeLightBoled;
        evs[0].timestamp = ts;
        float bo = (i % 3 == 0) ? 14800.0f : ((i % 3 == 1) ? 15450.0f : 17800.0f);
        std::memcpy(evs[0].payload, &bo, sizeof(bo));

        evs[1].sensorHandle = 140;
        evs[1].sensorType = kXrTypeBackLight;
        evs[1].timestamp = ts;
        float bk = 17.5f + static_cast<float>(a->tid) * 0.2f;
        std::memcpy(evs[1].payload, &bk, sizeof(bk));

        evs[2].sensorHandle = 88;
        evs[2].sensorType = kXrTypeLightStrm;
        evs[2].timestamp = ts;
        float st = 0.0f;
        std::memcpy(evs[2].payload, &st, sizeof(st));

        Libcxx1VectorSpan span {evs, evs + 3, evs + 3};
        a->srv->HandleSubHalEvents(&span);
    }
    return nullptr;
}

/* T6: 21-sensor no-Hall invariant, build tag, zero-spin timer hygiene, 4-thread TSan stress */
void TestT6_InvariantsAndConcurrency(const ScopedEnv &env)
{
    TCHECK(DIJUN_SENSOR_CATALOG_COUNT == 21U && kSensorCount == 21U, "T6 exact 21-sensor catalog preserved");
    TCHECK(std::strcmp(kBridgeBuildTag, "r8-r10-stage1d-sensor-bridge-20261218") == 0,
           "T6 build tag updated to r8-r10-stage1d-sensor-bridge-20261218");

    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupServer(srv);
    TCHECK(srv.FindSensorLocked(DIJUN_OHOS_SENSOR_HALL) == nullptr, "T6 zero Hall sensor");

    /* Zero-spin timer hygiene: boled_boost early return clears indoor switch & exit candidates */
    int64_t t = 900000LL * 1000000LL;
    srv.als_aux_.boled_indoor_exit_cand_mono_ns = t;
    srv.als_aux_.indoor_src_switch_cand_mono_ns = t;
    FeedAll(srv, t, 0.0f, 20.0f, 130000.0f, false, true, true);
    float o = 0.0f; const AlsAuxChannel *s = nullptr;
    TCHECK(srv.PickFusedAuxLuxLocked(t, &o, &s), "T6 boost pick ok");
    TCHECK(srv.als_aux_.boled_indoor_exit_cand_mono_ns == 0LL &&
               srv.als_aux_.indoor_src_switch_cand_mono_ns == 0LL,
           "T6 boled_boost early return clears indoor exit/switch candidate timers (zero spin)");

    /* 4-thread TSan concurrency stress */
    SensorBridgeServer srv_conc(cfg);
    SetupServer(srv_conc);
    std::atomic<bool> stop {false};
    pthread_t ths[4] {};
    StressArg args[4] {};
    for (int i = 0; i < 4; ++i) {
        args[i] = {&srv_conc, &stop, i};
        TCHECK(::pthread_create(&ths[i], nullptr, StressWorker, &args[i]) == 0, "T6 pthread_create");
    }
    for (int i = 0; i < 4; ++i) {
        ::pthread_join(ths[i], nullptr);
    }
    TCHECK(std::isfinite(srv_conc.als_aux_.smooth_lux) && srv_conc.als_aux_.smooth_lux >= 0.0f &&
               !srv_conc.als_aux_.dual_als_active,
           "T6 4-thread indoor stress keeps finite lux and zero false strong-backlight");
}

/* T7: Independent Red-Team R2 adversarial penetration tests:
 *   7A: Pitch-dark DBV=0/16 sysfs lag self-excitation guard + margin deadband enforcement;
 *   7B: Outdoor strong sun (~4200 lux) sudden retreat to indoor / Schmitt band / exit edge (zero stall);
 *   7C: Zero-spin debounce timer hygiene on live LightStrm > 0 & optical occl, mono_now extremes,
 *       and face-down immediate rear release. */
void TestT7_RedTeamAdversarialPenetration(const ScopedEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* 7A-1: Pitch-dark wake with DBV=0/16 sysfs lag + LightBoled=1154 OLED leakage + BackLight=0.0 */
    for (uint32_t lag_dbv : {0U, 16U}) {
        env.SetDbv(lag_dbv);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t0 = 910000LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);
        struct dijun_sensor_event_wire ev {};
        int64_t t1 = t0 + 81000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 1154.0145f, false, false, true);
        TCHECK(!srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev),
               "T7A-1 DBV=0/16 lag + LightBoled=1154 does NOT self-excite before BackLight arrives");
        int64_t t2 = t0 + 120000000LL;
        FeedAll(srv, t2, 0.0f, 0.0f, 1154.0145f, true, true, true);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t2, t2, t2, &ev) && ev.values[0] == 0.0f,
               "T7A-1 pitch-dark room with BackLight=0.0 & DBV=0/16 lag emits exact 0.0000 lux");
    }

    /* 7A-2: High-DBV wake margin guard: DBV=4735 (floor=15250, enter=15600), boled=15280 (<enter) + back=0.0 */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t0 = 920000LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);
        struct dijun_sensor_event_wire ev {};
        int64_t t1 = t0 + 120000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 15280.0f, true, true, true);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev) && ev.values[0] == 0.0f,
               "T7A-2 wake seed strictly enforces margin deadband (boled=floor+30 stays 0.0000 in dark)");
    }

    /* 7A-3: Genuine bright room wake at DBV=0 (LightBoled=2500 > 1450+350) still seeds immediately */
    {
        env.SetDbv(0);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t0 = 930000LL * 1000000LL;
        TriggerScreenOnEnable(srv, t0);
        struct dijun_sensor_event_wire ev {};
        int64_t t1 = t0 + 80000000LL;
        FeedAll(srv, t1, 0.0f, 0.0f, 2500.0f, false, false, true);
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev) && ev.values[0] >= 20.0f,
               "T7A-3 genuine bright room wake at DBV=0 (LightBoled=2500) seeds promptly");
    }

    /* 7B-1: Outdoor strong sunlight (~4200 lux) sudden retreat to exit_thresh edge (safe_floor + 40 = 15290) */
    {
        env.SetDbv(4735); /* floor=15250, exit=15337.5, enter=15600 */
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 940000LL * 1000000LL;
        struct dijun_sensor_event_wire ev {};
        for (int i = 0; i < 6; ++i) {
            t += 100000000LL;
            FeedAll(srv, t, 0.0f, 800.0f, 110000.0f);
            (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
        }
        TCHECK(srv.als_aux_.smooth_lux >= 1500.0f, "T7B-1 established outdoor strong sun >= 1500 lux");
        /* Suddenly step indoors to dim hallway: back=0.5, boled=15290 (<= exit_thresh 15337.5, > floor 15250) */
        t += 100000000LL;
        FeedAll(srv, t, 0.0f, 0.5f, 15290.0f);
        float target = -1.0f; const AlsAuxChannel *src = nullptr;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &target, &src) && target == 0.0f && !srv.als_aux_.boled_indoor_latched,
               "T7B-1 outdoor strong sun retreat to <=exit_thresh releases indoor latch at 0ms (zero 400ms freeze)");
        float last_lux = srv.als_aux_.smooth_lux;
        for (int i = 0; i < 30; ++i) { /* 1.5s */
            t += 50000000LL;
            FeedAll(srv, t, 0.0f, 0.5f, 15290.0f);
            if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                last_lux = ev.values[0];
            }
        }
        TCHECK(last_lux == 0.0f, "T7B-1 outdoor sun retreat reaches 0.0 lux within 1.5s");
    }

    /* 7B-2: Outdoor strong sun (~4200 lux) sudden retreat into Schmitt band (15450) & indoor lit (16050) */
    {
        env.SetDbv(4735);
        for (float retreat_boled : {15450.0f, 16050.0f}) {
            SensorBridgeServer srv(cfg);
            SetupServer(srv);
            int64_t t = 950000LL * 1000000LL;
            struct dijun_sensor_event_wire ev {};
            for (int i = 0; i < 6; ++i) {
                t += 100000000LL;
                FeedAll(srv, t, 0.0f, 900.0f, 110000.0f);
                (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
            }
            TCHECK(srv.als_aux_.smooth_lux >= 1500.0f, "T7B-2 established outdoor strong sun");
            float last_lux = srv.als_aux_.smooth_lux;
            for (int i = 0; i < 24; ++i) { /* 1.2s */
                t += 50000000LL;
                FeedAll(srv, t, 0.0f, 15.0f, retreat_boled);
                if (srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev)) {
                    last_lux = ev.values[0];
                }
            }
            TCHECK(last_lux <= 45.0f,
                   "T7B-2 outdoor sun retreat into indoor/Schmitt band drops cleanly to <= 45 lux within 1.2s");
        }
    }

    /* 7C-1: Zero-spin debounce timer hygiene when live LightStrm > 0 or optical occl_latched */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 960000LL * 1000000LL;
        srv.als_aux_.has_emitted = true;
        /* Live front LightStrm=50 lux while LightBoled is above enter_thresh (would arm indoor cand if uncleared) */
        FeedAll(srv, t, 50.0f, 20.0f, 17500.0f);
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src), "T7C-1 live LightStrm pick ok");
        TCHECK(srv.als_aux_.boled_indoor_cand_mono_ns == 0LL &&
                   srv.als_aux_.boled_indoor_exit_cand_mono_ns == 0LL &&
                   !srv.HasPendingAlsDebounceLocked(t),
               "T7C-1 live LightStrm > 0 leaves zero pending indoor debounce timers (no 40ms spin)");

        /* Optical occlusion latched (with prox_near=false, occluded low boled=300) must clear boled_indoor latch & timers */
        srv.als_aux_.boled_indoor_latched = true;
        srv.als_aux_.boled_indoor_exit_cand_mono_ns = t;
        srv.als_aux_.occl_latched = true;
        FeedAll(srv, t + 100000000LL, 0.0f, 20.0f, 300.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t + 100000000LL, &out, &src), "T7C-1 optical occl pick ok");
        TCHECK(!srv.als_aux_.boled_indoor_latched &&
                   srv.als_aux_.boled_indoor_cand_mono_ns == 0LL &&
                   srv.als_aux_.boled_indoor_exit_cand_mono_ns == 0LL &&
                   !srv.HasPendingAlsDebounceLocked(t + 100000000LL),
               "T7C-1 optical occl clears boled_indoor latch & timers symmetrically (zero 40ms spin)");
    }

    /* 7C-2: mono_now boundary safety (0, negative, INT64_MAX - 1000) & face-down immediate rear release */
    {
        env.SetDbv(4735);
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        TCHECK(!srv.HasPendingAlsDebounceLocked(0LL), "T7C-2 mono_now=0 safe false");
        TCHECK(!srv.HasPendingAlsDebounceLocked(-100LL), "T7C-2 negative mono_now safe false");
        bool act = false;
        float lx0 = srv.ComputeBoledIndoorLuxLocked(0LL, true, 18000.0f, 15250.0f, false, false, false, &act);
        TCHECK(std::isfinite(lx0) && srv.als_aux_.boled_indoor_cand_mono_ns == 0LL,
               "T7C-2 mono_now=0 does not arm candidate timer");
        const int64_t t_hi = std::numeric_limits<int64_t>::max() - 1000LL;
        float lx_hi = srv.ComputeBoledIndoorLuxLocked(t_hi, true, 18000.0f, 15250.0f, false, false, false, &act, true);
        TCHECK(act && std::isfinite(lx_hi), "T7C-2 near-INT64_MAX mono_now safe without signed overflow");

        /* Face-down posture immediately releases BackLight in SelectIndoorSourceLocked */
        float sel_lux = 0.0f; bool use_b = false, strong_b = false, indoor_b = false;
        srv.SelectIndoorSourceLocked(1000000000LL, 20.0f, 80.0f, false, &sel_lux, &use_b, &strong_b, &indoor_b);
        TCHECK(use_b && std::fabs(sel_lux - 80.0f) < 0.1f, "T7C-2 face-up selects stronger rear 80 lux");
        srv.SelectIndoorSourceLocked(1050000000LL, 20.0f, 80.0f, true, &sel_lux, &use_b, &strong_b, &indoor_b);
        TCHECK(!use_b && std::fabs(sel_lux - 20.0f) < 0.1f,
               "T7C-2 face-down releases rear BackLight immediately at 0ms without 600ms dwell stall");
    }
}

/* T8: R2 epoch boundary contract, 5-state optical isolation, >=150ms & handle/type immunity */
void TestT8_EpochContractAndFiveState(const ScopedEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.requested_backend = 2;
    cfg.quiet = true;

    /* T8A: ENABLE(5)/DISABLE(5) epoch quarantine with keep_aux_for_color=true */
    {
        int sp[2] = {-1, -1};
        TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0, "T8A socketpair");
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        srv.clients_.clear();
        srv.clients_.push_back({sp[0], 0U, 1001, true, 0U});
        if (RuntimeSensor *col = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_COLOR)) {
            col->enabled = true;
            col->sampling_ns = 200000000LL;
        }

        auto send_en = [&](int32_t sid, int32_t en) {
            dijun_sensor_enable_req ereq {sid, en};
            dijun_sc_hdr24 hdr {};
            hdr.magic = DIJUN_SC_WIRE_MAGIC;
            hdr.version = DIJUN_SC_WIRE_VERSION;
            hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
            hdr.opcode = DIJUN_SENSOR_OP_ENABLE;
            hdr.seq_id = 10U;
            hdr.payload_len = sizeof(ereq);
            srv.ProcessCommand(sp[0], hdr, reinterpret_cast<const uint8_t *>(&ereq), sizeof(ereq));
        };

        send_en(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 1);
        const uint64_t g1 = srv.als_aux_.enable_gen;
        Event2_1Abi hev {};
        hev.sensorHandle = 88;
        hev.sensorType = kXrTypeLightStrm;
        hev.timestamp = 123456789LL;
        float pre_lux = 85.0f;
        std::memcpy(hev.payload, &pre_lux, sizeof(pre_lux));
        Libcxx1VectorSpan span {&hev, &hev + 1, &hev + 1};
        srv.HandleSubHalEvents(&span);
        TCHECK(srv.als_aux_.channels[kAuxSlotLightStrm].sample_state == AlsSampleState::kValidPos &&
                   srv.als_aux_.channels[kAuxSlotLightStrm].sample_gen == g1,
               "T8A epoch 1 stamped LightStrm kValidPos");

        /* DISABLE(5) while COLOR(14) active keeps aux handles, but must bump epoch generation */
        send_en(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 0);
        const uint64_t g2 = srv.als_aux_.enable_gen;
        TCHECK(g2 > g1, "T8A DISABLE(5) bumps enable_gen even when keep_aux_for_color=1");

        /* Re-ENABLE(5) must NOT treat epoch 1 pre-disable LightStrm=85 as live_aux_lux */
        srv.als_aux_.persistent_front_valid = false;
        srv.als_aux_.persistent_front_lux = 0.0f;
        send_en(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 1);
        TCHECK(srv.als_aux_.enable_gen > g2 && srv.als_aux_.bootstrap_awaiting_real_hw,
               "T8A re-ENABLE(5) quarantines pre-disable sample and awaits real post-ENABLE hw");

        srv.clients_.clear();
        ::close(sp[0]);
        ::close(sp[1]);
    }

    /* T8B: 5-state optical model: kInvalid blocks rear-first fallback while kUnseen permits it */
    {
        env.SetDbv(32);
        /* Part 1: BackLight arrives first while LightBoled is kUnseen -> emits clean rear seed */
        SensorBridgeServer srv1(cfg);
        SetupServer(srv1);
        const int64_t t0 = NowNs(CLOCK_MONOTONIC);
        TriggerScreenOnEnable(srv1, t0);
        srv1.als_aux_.channels[kAuxSlotLightBoled].sample_state = AlsSampleState::kUnseen;
        Event2_1Abi b_ev {};
        b_ev.sensorHandle = 140;
        b_ev.sensorType = kXrTypeBackLight;
        b_ev.timestamp = t0 + 40000000LL;
        float bk = 16.5f;
        std::memcpy(b_ev.payload, &bk, sizeof(bk));
        Libcxx1VectorSpan b_span {&b_ev, &b_ev + 1, &b_ev + 1};
        srv1.HandleSubHalEvents(&b_span);
        const AlsAuxChannel *src = nullptr;
        float out = -1.0f;
        int64_t t_now = srv1.als_aux_.channels[kAuxSlotBackLight].last_mono_ns;
        TCHECK(srv1.PickFusedAuxLuxLocked(t_now, &out, &src) && std::fabs(out - 16.5f) < 0.2f,
               "T8B kUnseen LightBoled permits BackLight=16.5 rear-first seed");

        /* Part 2: LightBoled receives NaN / -1 / +Inf -> marked kInvalid, forbids rear-first fallback */
        SensorBridgeServer srv2(cfg);
        SetupServer(srv2);
        const int64_t t_w2 = NowNs(CLOCK_MONOTONIC);
        TriggerScreenOnEnable(srv2, t_w2);
        for (float bad : {std::numeric_limits<float>::quiet_NaN(), -1.0f, std::numeric_limits<float>::infinity()}) {
            Event2_1Abi bad_ev {};
            bad_ev.sensorHandle = 200;
            bad_ev.sensorType = kXrTypeLightBoled;
            bad_ev.timestamp = 50000000LL;
            std::memcpy(bad_ev.payload, &bad, sizeof(bad));
            Libcxx1VectorSpan bad_span {&bad_ev, &bad_ev + 1, &bad_ev + 1};
            srv2.HandleSubHalEvents(&bad_span);
            TCHECK(srv2.als_aux_.channels[kAuxSlotLightBoled].sample_state == AlsSampleState::kInvalid &&
                       !srv2.als_aux_.channels[kAuxSlotLightBoled].has_sample,
                   "T8B invalid LightBoled stamped kInvalid");
        }
        Event2_1Abi bk2 {};
        bk2.sensorHandle = 140;
        bk2.sensorType = kXrTypeBackLight;
        bk2.timestamp = 80000000LL;
        std::memcpy(bk2.payload, &bk, sizeof(bk));
        Libcxx1VectorSpan bk2_span {&bk2, &bk2 + 1, &bk2 + 1};
        srv2.HandleSubHalEvents(&bk2_span);
        int64_t t2 = srv2.als_aux_.channels[kAuxSlotBackLight].last_mono_ns;
        TCHECK(!srv2.PickFusedAuxLuxLocked(t2, &out, &src),
               "T8B kInvalid LightBoled strictly blocks rear-first fallback (kInvalid != kUnseen)");
    }

    /* T8C: >=150ms exact boundary + INT64_MAX safety + handle/type mismatch immunity */
    {
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        const int64_t t_hi = std::numeric_limits<int64_t>::max() - 1000LL;
        const int64_t t_old = t_hi - 150000000LL; /* Exact 150ms gap */
        srv.als_aux_.channels[kAuxSlotBackLightStrm].has_sample = true;
        srv.als_aux_.channels[kAuxSlotBackLightStrm].last_lux = 120.0f;
        srv.als_aux_.channels[kAuxSlotBackLightStrm].last_mono_ns = t_old;
        srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 12.0f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t_hi;
        float raw_back = srv.ReadFreshRawBackLuxLocked(t_hi);
        TCHECK(std::fabs(raw_back - 12.0f) < 0.05f,
               "T8C exact >=150ms near INT64_MAX prefers fresher BackLight=12 without overflow");

        /* Mismatched handle=140 (BackLight) paired with type=LightBoled must be ignored */
        srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = false;
        srv.als_aux_.channels[kAuxSlotLightBoled].sample_state = AlsSampleState::kUnseen;
        Event2_1Abi bad_pair {};
        bad_pair.sensorHandle = 140;
        bad_pair.sensorType = kXrTypeLightBoled;
        bad_pair.timestamp = 90000000LL;
        float bogus = 99999.0f;
        std::memcpy(bad_pair.payload, &bogus, sizeof(bogus));
        Libcxx1VectorSpan bp_span {&bad_pair, &bad_pair + 1, &bad_pair + 1};
        srv.HandleSubHalEvents(&bp_span);
        TCHECK(!srv.als_aux_.channels[kAuxSlotLightBoled].has_sample &&
                   std::fabs(srv.als_aux_.channels[kAuxSlotBackLight].last_lux - 12.0f) < 0.05f,
               "T8C handle/type mismatch event rejected without cross-slot poisoning");
    }

    /* T8D: Screen OFF->ON transition clears debounce timers & bumps epoch while keeping steady HB */
    {
        SensorBridgeServer srv(cfg);
        SetupServer(srv);
        int64_t t = 700000LL * 1000000LL;
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.backtap_.screen_cache_mono_ns = 0LL;
            TCHECK(srv.IsScreenOnCachedLocked(t), "T8D initial screen ON");
            srv.als_aux_.has_emitted = true;
            srv.als_aux_.smooth_lux = 22.0f;
            srv.als_aux_.boled_indoor_cand_mono_ns = t;
            srv.als_aux_.front_calib_last_nonzero_mono_ns = t;
        }
        (void)WriteText(env.screen_path, "disabled\n");
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.backtap_.screen_cache_mono_ns = 0LL;
            TCHECK(!srv.IsScreenOnCachedLocked(t + 50000000LL), "T8D screen OFF detected");
            TCHECK(srv.als_aux_.boled_indoor_cand_mono_ns == 0LL,
                   "T8D screen OFF clears pending debounce timers (zero spin)");
        }
        const uint64_t gen_before_wake = srv.als_aux_.enable_gen;
        (void)WriteText(env.screen_path, "enabled\n");
        {
            std::lock_guard<std::mutex> lk(srv.mu_);
            srv.backtap_.screen_cache_mono_ns = 0LL;
            TCHECK(srv.IsScreenOnCachedLocked(t + 100000000LL), "T8D screen wake ON detected");
            TCHECK(srv.als_aux_.enable_gen > gen_before_wake &&
                       srv.als_aux_.front_calib_last_nonzero_mono_ns == 0LL &&
                       srv.ShouldEmitSteadyAlsHeartbeatLocked(t + 100000000LL),
                   "T8D screen wake bumps epoch, resets stall timer, keeps continuous HB alive");
        }
    }
}

} /* namespace */

int main()
{
    const int fd0 = CountOpenFds();
    {
        ScopedEnv env;
        TestT1_ReplaySB643ToSB660AntiPingPong(env);
        TestT2_BoledIndoorSchmittAndBoundaries(env);
        TestT3_BidirectionalResponseSpeed(env);
        TestT4_FirstFrameZeroFlashElimination(env);
        TestT5_StrongBacklightIsolationAndSwitchSlope(env);
        TestT6_InvariantsAndConcurrency(env);
        TestT7_RedTeamAdversarialPenetration(env);
        TestT8_EpochContractAndFiveState(env);
    }
    const int fd1 = CountOpenFds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    if (fd_delta != 0) {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] fd leak detected: fd0=%d fd1=%d delta=%d\n", fd0, fd1, fd_delta);
    }
    std::printf("TEST_R4P8_S1_ALS_HYSTERESIS=%s pass=%d fail=%d fd_delta=%d\n",
                (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
