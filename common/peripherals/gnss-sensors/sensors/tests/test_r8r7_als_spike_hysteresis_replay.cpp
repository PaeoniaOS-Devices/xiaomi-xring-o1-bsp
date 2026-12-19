/* SPDX-License-Identifier: Apache-2.0
 * test_r8r7_als_spike_hysteresis_replay.cpp - 3-mode regression & real R8-r6 log replay suite:
 *   T1: Reject unconfirmed LightBoled hardware overflow (>1,000,000, real 1,154,016 @ t=437.346s)
 *       without poisoning the 3-frame median window or exempting proximity occlusion.
 *   T2: Preserve genuine flashlight (694k, 2-frame) and cross-confirmed sunlight HBM.
 *   T3: Enforce kAlsFirstFrameBoledSeedCapLux (30.0 lux) on ComputeBoledIndoorLuxLocked wake seed
 *       (real LightBoled=3860.89 @ t=1136.015s must not emit 92.74 lux).
 *   T4: Single-sided dropout hold + synthetic alternating front flutter check over real
 *       R8-r6 sensor_bridge_diag.log timestamps/back values (T4B uses synthetic front input
 *       fr = (i % 2U == 0U) ? 0.0f : (bk * 1.4f + 6.0f), NOT real front ALS playback).
 *   T5: fast_drop_since_mono_ns tolerates symmetric deadband (+/-1%) and <=+8% micro noise
 *       for <250ms, expires stale timer on >=250ms (or rollback) before drop_matches so mild
 *       drops cannot bypass 1.50/120ms, and resets immediately on +40% rise.
 *   T6: Zero-timer hygiene (bounded HasPendingAlsDebounceLocked, SyncAlsScreenPowerTransitionLocked
 *       screen-off and ResetAlsSessionEpochLocked clear timers, fd_delta == 0).
 */
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

namespace {

int g_pass = 0;
int g_fail = 0;

#define RCHECK(cond, msg)                                                                  \
    do {                                                                                   \
        if (cond) {                                                                        \
            ++g_pass;                                                                      \
        } else {                                                                           \
            ++g_fail;                                                                      \
            std::fprintf(stderr, "[R8R7_ALS_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));\
            return;                                                                        \
        }                                                                                  \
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

struct ScopedAlsEnv {
    std::string dir;
    std::string bri_path;
    std::string bri_max_path;
    std::string screen_path;
    std::string torch_path;
    std::string offset_path;
    std::string sock_path;

    ScopedAlsEnv()
    {
        const char *base = ::getenv("TMPDIR");
        if (base == nullptr || base[0] == '\0') base = ".";
        char tmpl[256] {};
        std::snprintf(tmpl, sizeof(tmpl), "%s/r8r7_als_XXXXXX", base);
        char *made = ::mkdtemp(tmpl);
        dir = (made != nullptr) ? std::string(made) : std::string(base);
        bri_path = dir + "/actual_brightness";
        bri_max_path = dir + "/max_brightness";
        screen_path = dir + "/screen_state";
        torch_path = dir + "/torch_state";
        offset_path = dir + "/brightness_user_offset.conf";
        sock_path = dir + "/s.v1";

        (void)WriteText(bri_max_path, "16383\n");
        (void)WriteText(bri_path, "644\n");
        (void)WriteText(screen_path, "enabled\n");
        (void)WriteText(torch_path, "0\n");

        ::setenv("DIJUN_BACKLIGHT_PATH", bri_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_MAX_PATH", bri_max_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_CACHE_MS", "0", 1);
        ::setenv("DIJUN_SCREEN_STATE_PATH", screen_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_SYSFS_DIR", (dir + "/no_torch").c_str(), 1);
        ::setenv("DIJUN_TORCH_STATE_PATH", torch_path.c_str(), 1);
        ::setenv("DIJUN_ALS_TORCH_POLL_MS", "0", 1);
        ::setenv("DIJUN_ALS_DBV_LUT_PATH", (dir + "/missing_lut.conf").c_str(), 1);
        ::setenv("DIJUN_ALS_DBV_LUT_TTL_MS", "0", 1);
        ::setenv("DIJUN_BRI_USER_OFFSET_PATH", offset_path.c_str(), 1);
        ::setenv("DIJUN_SENSOR_DIAG_DISABLE", "1", 1);
    }

    ~ScopedAlsEnv()
    {
        ::unlink(bri_path.c_str());
        ::unlink(bri_max_path.c_str());
        ::unlink(screen_path.c_str());
        ::unlink(torch_path.c_str());
        ::unlink(offset_path.c_str());
        ::unlink(sock_path.c_str());
        ::rmdir(dir.c_str());
    }

    void SetDbv(uint32_t dbv) const
    {
        char b[32] {};
        std::snprintf(b, sizeof(b), "%u\n", dbv);
        (void)WriteText(bri_path, b);
    }
};

void InitSrv(SensorBridgeServer &srv)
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

void Feed(SensorBridgeServer &srv, int64_t t_ns, float front, float back, float boled,
          bool f_strm = true, bool f_back = true, bool f_boled = true)
{
    if (f_strm) {
        srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = front;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t_ns;
        srv.als_aux_.channels[kAuxSlotLightStrm].sample_gen = srv.als_aux_.enable_gen;
        srv.NoteFrontCalibSampleLocked(front, t_ns, false);
    }
    if (f_back) {
        srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = back;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t_ns;
        srv.als_aux_.channels[kAuxSlotBackLight].sample_gen = srv.als_aux_.enable_gen;
        srv.als_aux_.has_back_lux = true;
        srv.als_aux_.last_back_lux = back;
        srv.als_aux_.last_back_mono_ns = t_ns;
    }
    if (f_boled) {
        srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = boled;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t_ns;
        srv.als_aux_.channels[kAuxSlotLightBoled].sample_gen = srv.als_aux_.enable_gen;
        srv.RecordBoledRawSampleLocked(boled, t_ns);
        srv.UpdateBoledBaselineLocked(boled, t_ns);
    }
}

void TestT1_OverflowRejection(const ScopedAlsEnv &env)
{
    env.SetDbv(644);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    InitSrv(srv);

    int64_t t = 437000LL * 1000000LL;
    /* Establish normal indoor ambient before real t=437.346s 1,154,016 overflow burst */
    for (int i = 0; i < 4; ++i) {
        t += 50000000LL;
        Feed(srv, t, 0.0f, 70.7f, 3200.0f);
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src);
    }
    const size_t hist_before = srv.als_aux_.boled_hist_count;

    /* Feed 10 consecutive unconfirmed 1,154,016.0 overflow frames with back=71.8 (<400) */
    float max_lux = 0.0f;
    for (int i = 0; i < 10; ++i) {
        t += 100000000LL;
        if (i == 1) {
            srv.als_aux_.hw_prox_has_event = true;
            srv.als_aux_.hw_prox_near = true;
            srv.als_aux_.prox_near = true;
        }
        Feed(srv, t, 0.0f, 71.8f, 1154016.0f);
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        bool is_boost = false, is_occl = false;
        RCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &is_boost, &is_occl),
               "T1 PickFusedAuxLuxLocked ok during overflow burst");
        RCHECK(!is_boost, "T1 unconfirmed 1,154,016 overflow NEVER sets boled_boost=1");
        if (out > max_lux) max_lux = out;
    }
    RCHECK(srv.als_aux_.boled_hist_count == hist_before,
           "T1 overflow samples are not inserted into 3-frame median ring");
    for (size_t i = 0; i < srv.als_aux_.boled_hist_count; ++i) {
        RCHECK(srv.als_aux_.boled_hist_raw[i] < 10000.0f,
               "T1 median ring remains unpoisoned (<10k raw)");
    }
    RCHECK(max_lux < 120.0f, "T1 fused lux stays <120 instead of spiking to 11548 lux");
    RCHECK(srv.als_aux_.occl_latched, "T1 prox_near=1 still latches occlusion despite overflow");
}

void TestT2_RealTorchAndSunlight(const ScopedAlsEnv &env)
{
    env.SetDbv(4735);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    InitSrv(srv);

    int64_t t = 500000LL * 1000000LL;
    /* 2-frame real flashlight (694k <= 700k) still triggers boost */
    Feed(srv, t, 0.0f, 14.2f, 16000.0f);
    { float o = 0.0f; const AlsAuxChannel *s = nullptr; (void)srv.PickFusedAuxLuxLocked(t, &o, &s); }
    bool boosted = false;
    float boost_lux = 0.0f;
    for (int i = 0; i < 2; ++i) {
        t += 100000000LL;
        Feed(srv, t, 0.0f, 14.2f, 694000.0f);
        const AlsAuxChannel *s = nullptr;
        (void)srv.PickFusedAuxLuxLocked(t, &boost_lux, &s, &boosted);
    }
    RCHECK(boosted && boost_lux > 5000.0f, "T2 genuine 694k flashlight still boosts on frame 2");

    /* Cross-confirmed outdoor sunlight (back=800 >= 400) with saturated 1,154,016 still allows HBM */
    SensorBridgeServer srv2(cfg);
    InitSrv(srv2);
    int64_t t2 = 520000LL * 1000000LL;
    Feed(srv2, t2, 0.0f, 800.0f, 1154016.0f);
    float sun_lux = 0.0f; const AlsAuxChannel *s2 = nullptr; bool sun_boost = false;
    RCHECK(srv2.PickFusedAuxLuxLocked(t2, &sun_lux, &s2, &sun_boost), "T2 sun pick ok");
    RCHECK(sun_boost && sun_lux >= 20000.0f, "T2 cross-confirmed sunlight still drives HBM");
}

void TestT3_FirstFrameSeedCap(const ScopedAlsEnv &env)
{
    env.SetDbv(32);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    InitSrv(srv);

    int64_t t0 = 1135946LL * 1000000LL;
    srv.ResetAlsSessionEpochLocked(true, false, true, t0);
    srv.als_aux_.channels[kAuxSlotLightBoled].activated = true;
    srv.als_aux_.channels[kAuxSlotBackLight].activated = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].activated = true;
    srv.als_aux_.bootstrap_awaiting_real_hw = true;
    srv.als_aux_.stale_bootstrap = true;
    srv.als_aux_.has_emitted = false;
    int64_t t1 = t0 + 69000000LL; /* real +69ms LightBoled=3860.8916 */
    Feed(srv, t1, 0.0f, 0.0f, 3860.8916f, false, false, true);
    struct dijun_sensor_event_wire ev {};
    RCHECK(srv.MaybeBuildAuxFusedAlsLocked(t1, t1, t1, &ev), "T3 first frame emits");
    RCHECK(ev.values[0] >= 1.0f && ev.values[0] <= kAlsFirstFrameBoledSeedCapLux + 0.01f,
           "T3 first-frame LightBoled seed clamped to <=30.0 lux (no 92.74 lux overshoot)");
}

void TestT4_IndoorReplayAndDropoutHold(const ScopedAlsEnv &env)
{
    env.SetDbv(4735);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* Part A: Direct SelectIndoorSourceLocked <=500ms single-sided dropout causes 0 switches */
    {
        SensorBridgeServer srv(cfg);
        InitSrv(srv);
        int64_t t = 660000LL * 1000000LL;
        float out = 0.0f; bool ub = false, sb = false, ib = false;
        srv.SelectIndoorSourceLocked(t, 28.0f, 14.5f, false, &out, &ub, &sb, &ib);
        RCHECK(!ub, "T4A initialized on front");
        for (int i = 1; i <= 5; ++i) { /* 500ms < 800ms dropout hold */
            srv.SelectIndoorSourceLocked(t + static_cast<int64_t>(i) * 100000000LL,
                                         0.0f, 14.5f, false, &out, &ub, &sb, &ib);
            RCHECK(!ub && out > 20.0f, "T4A <=500ms front dropout held without ping-pong");
        }
        RCHECK(srv.HasPendingAlsDebounceLocked(t + 500000000LL),
               "T4A HasPendingAlsDebounceLocked active while dropout hold runs");
        /* Sustained 900ms dropout switches cleanly to BackLight */
        srv.SelectIndoorSourceLocked(t + 1000000000LL, 0.0f, 14.5f, false, &out, &ub, &sb, &ib);
        RCHECK(ub && ib && std::fabs(out - 14.5f) < 0.01f, "T4A >=800ms dropout switches to BackLight");
        RCHECK(srv.als_aux_.indoor_src_dropout_cand_mono_ns == 0LL, "T4A dropout timer cleared");
    }

    /* Part B: Real R8-r6 log transition timestamps and back values paired with SYNTHETIC
     * alternating front input (NOT real front ALS playback; fr < bk * 1.80 + 12.0 for all bk >= 0). */
    std::vector<std::pair<int64_t, float>> back_events;
    const char *log_path = ::getenv("DIJUN_R8R6_DIAG_LOG");
    int orig_short_flips = 0;
    if (log_path != nullptr && log_path[0] != '\0') {
        std::ifstream ifs(log_path);
        std::string line;
        double prev_t = -1.0;
        while (std::getline(ifs, line)) {
            if (line.find("als-indoor-back=") == std::string::npos) continue;
            double ts = 0.0;
            if (std::sscanf(line.c_str(), "[%lf]", &ts) != 1) continue;
            if (prev_t > 0.0 && (ts - prev_t) < 1.0) ++orig_short_flips;
            prev_t = ts;
            size_t bpos = line.find("back=");
            float bk = 15.0f;
            if (bpos != std::string::npos) {
                bk = std::strtof(line.c_str() + bpos + 5U, nullptr);
            }
            if (ts >= 660.0 && ts <= 1250.0) {
                back_events.emplace_back(static_cast<int64_t>(ts * 1000000000.0), bk);
            }
        }
    }
    if (back_events.size() < 10U) {
        static const struct { double ts; float bk; } kExcerpt[] = {
            {664.200, 14.5f}, {665.155, 14.0f}, {665.591, 13.8f}, {666.649, 14.7f},
            {698.301, 15.2f}, {699.907, 15.4f}, {701.703, 15.0f}, {703.487, 14.9f},
            {711.690, 18.0f}, {712.193, 18.1f}, {734.160, 19.2f}, {734.279, 19.0f},
            {768.720, 20.5f}, {768.820, 20.4f}, {1003.870, 22.0f}, {1003.970, 22.1f},
            {1004.070, 22.0f}, {1201.450, 24.0f}, {1201.652, 24.1f}, {1233.250, 23.8f},
        };
        for (const auto &e : kExcerpt) {
            back_events.emplace_back(static_cast<int64_t>(e.ts * 1000000000.0), e.bk);
        }
    }
    SensorBridgeServer srv2(cfg);
    InitSrv(srv2);
    int new_short_flips = 0;
    int new_total_flips = 0;
    int64_t last_flip_ns = 0LL;
    bool have_prev = false;
    bool prev_ib = false;
    for (size_t i = 0; i < back_events.size(); ++i) {
        const int64_t t_ns = back_events[i].first;
        const float bk = back_events[i].second;
        /* SYNTHETIC alternating front input (NOT real front ALS playback):
         * always strictly below the calm-indoor switch threshold (bk * 1.80 + 12.0). */
        const float fr = (i % 2U == 0U) ? 0.0f : (bk * 1.4f + 6.0f);
        float out = 0.0f; bool ub = false, sb = false, ib = false;
        srv2.SelectIndoorSourceLocked(t_ns, fr, bk, false, &out, &ub, &sb, &ib);
        if (have_prev && ib != prev_ib) {
            ++new_total_flips;
            if (last_flip_ns > 0LL && (t_ns - last_flip_ns) < 1000000000LL) {
                ++new_short_flips;
            }
            last_flip_ns = t_ns;
        }
        have_prev = true;
        prev_ib = ib;
    }
    RCHECK(new_short_flips == 0,
           "T4B zero <1.0s indoor ping-pong flips under synthetic alternating front input");
    if (orig_short_flips > 0) {
        std::printf("[T4B] synthetic_front_replay events=%zu orig_dt_lt_1s=%d new_dt_lt_1s=%d new_total=%d\n",
                    back_events.size(), orig_short_flips, new_short_flips, new_total_flips);
    }
}

void TestT5_FastDropNoiseImmunity(const ScopedAlsEnv &env)
{
    env.SetDbv(4735);
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    InitSrv(srv);

    int64_t t = 900000LL * 1000000LL;
    struct dijun_sensor_event_wire ev {};
    /* Use LightStrm inside unity-gain linear zone (>120 lux and <soft-knee) for exact +4% delta */
    Feed(srv, t, 2000.0f, 30.0f, 15000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    RCHECK(std::fabs(srv.als_aux_.smooth_lux - 2000.0f) < 5.0f,
           "T5 initial 2000 lux latched in unity-gain LightStrm zone");
    /* Start dropping toward 2 lux -> arms fast_drop_since_mono_ns */
    t += 60000000LL;
    Feed(srv, t, 2.0f, 15.0f, 2000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    const int64_t armed_ts = srv.als_aux_.fast_drop_since_mono_ns;
    RCHECK(armed_ts > 0LL && srv.als_aux_.smooth_lux > 200.0f,
           "T5 fast_drop armed on sharp 2000->2 drop");

    /* Inject tiny +4% upward noise (60ms < 250ms, diff_ln ~ +0.039 <= 0.08) */
    const float cur_s = srv.als_aux_.smooth_lux;
    t += 60000000LL;
    Feed(srv, t, cur_s * 1.04f, 30.0f, 15000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    RCHECK(srv.als_aux_.fast_drop_since_mono_ns == armed_ts &&
               srv.als_aux_.fast_drop_noise_since_mono_ns > 0LL,
           "T5 +4% transient micro-noise does NOT reset fast_drop_since_mono_ns");

    /* Follow-up +1% deadband jitter (120ms total < 250ms) also keeps fast_drop armed */
    t += 60000000LL;
    Feed(srv, t, srv.als_aux_.smooth_lux * 1.01f, 30.0f, 15000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    RCHECK(srv.als_aux_.fast_drop_since_mono_ns == armed_ts &&
               srv.als_aux_.fast_drop_noise_since_mono_ns > 0LL,
           "T5 +1% deadband micro-noise preserves fast_drop inside 250ms hold");

    /* Resume dropping -> noise timer clears and fast_drop stays armed */
    t += 60000000LL;
    Feed(srv, t, 2.0f, 15.0f, 2000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    RCHECK(srv.als_aux_.fast_drop_since_mono_ns == armed_ts &&
               srv.als_aux_.fast_drop_noise_since_mono_ns == 0LL,
           "T5 fast_drop survives brief micro-noise and resumes cleanly");

    /* Sustained >=250ms +4% micro-noise expires hold and clears fast_drop */
    for (int i = 0; i < 4; ++i) {
        t += 100000000LL;
        Feed(srv, t, srv.als_aux_.smooth_lux * 1.04f, 30.0f, 15000.0f);
        (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    }
    RCHECK(srv.als_aux_.fast_drop_since_mono_ns == 0LL &&
               srv.als_aux_.fast_drop_noise_since_mono_ns == 0LL,
           "T5 sustained >=250ms micro-noise clears fast_drop");

    /* Significant +40% upward jump clears freshly armed fast_drop immediately */
    t += 60000000LL;
    Feed(srv, t, 2.0f, 15.0f, 2000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    RCHECK(srv.als_aux_.fast_drop_since_mono_ns > 0LL, "T5 re-armed before +40% jump");
    t += 60000000LL;
    Feed(srv, t, srv.als_aux_.smooth_lux * 1.40f, 30.0f, 15000.0f);
    (void)srv.MaybeBuildAuxFusedAlsLocked(t, t, t, &ev);
    RCHECK(srv.als_aux_.fast_drop_since_mono_ns == 0LL,
           "T5 significant +40% rise clears fast_drop immediately");

    /* P1-4(i): Symmetric deadband -1% micro-jitter preserves fast_drop_since_mono_ns,
     * followed by +1% deadband jitter keeping the original noise hold timestamp. */
    {
        SensorBridgeServer s1(cfg);
        InitSrv(s1);
        int64_t ts = 910000LL * 1000000LL;
        Feed(s1, ts, 2000.0f, 30.0f, 15000.0f);
        (void)s1.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        ts += 60000000LL;
        const int64_t arm1 = ts;
        Feed(s1, ts, 2.0f, 15.0f, 2000.0f);
        (void)s1.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(s1.als_aux_.fast_drop_since_mono_ns == arm1 && s1.als_aux_.smooth_lux > 400.0f,
               "T5b fast_drop armed before -1% deadband jitter");

        ts += 60000000LL;
        const int64_t noise1 = ts;
        Feed(s1, ts, s1.als_aux_.smooth_lux * 0.99f, 30.0f, 15000.0f);
        (void)s1.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(!s1.als_aux_.smooth_pending &&
                   s1.als_aux_.fast_drop_since_mono_ns == arm1 &&
                   s1.als_aux_.fast_drop_noise_since_mono_ns == noise1,
               "T5b -1% deadband jitter preserves fast_drop and starts noise hold");

        ts += 60000000LL;
        Feed(s1, ts, s1.als_aux_.smooth_lux * 1.01f, 30.0f, 15000.0f);
        (void)s1.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(!s1.als_aux_.smooth_pending &&
                   s1.als_aux_.fast_drop_since_mono_ns == arm1 &&
                   s1.als_aux_.fast_drop_noise_since_mono_ns == noise1,
               "T5b +1% deadband jitter retains fast_drop and original noise timestamp");

        /* P1-4(iii): Mild drop (0.40 <= drop_ln < 1.50) within <250ms continues fast-drop */
        ts = noise1 + 200000000LL; /* 200ms < 250ms hold, 260ms >= 120ms confirm */
        const float pre_resume = s1.als_aux_.smooth_lux;
        Feed(s1, ts, pre_resume * 0.50f, 30.0f, 15000.0f);
        (void)s1.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        const float resume_dln = std::log(1.0f + pre_resume) - std::log(1.0f + s1.als_aux_.smooth_lux);
        RCHECK(s1.als_aux_.fast_drop_since_mono_ns == arm1 &&
                   s1.als_aux_.fast_drop_noise_since_mono_ns == 0LL &&
                   resume_dln > 0.17f,
               "T5b mild drop inside <250ms hold continues confirmed fast-drop");
    }

    /* P1-4(ii): After >=250ms with smooth_pending==false, mild drop (0.40 <= drop_ln < 1.50)
     * must NOT reuse stale fast_drop_since_mono_ns to bypass 1.50 enter / 120ms confirm. */
    {
        SensorBridgeServer s2(cfg);
        InitSrv(s2);
        int64_t ts = 920000LL * 1000000LL;
        Feed(s2, ts, 2000.0f, 30.0f, 15000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        ts += 60000000LL;
        const int64_t arm2 = ts;
        Feed(s2, ts, 2.0f, 15.0f, 2000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(s2.als_aux_.fast_drop_since_mono_ns == arm2, "T5c armed before stale hold");

        ts += 60000000LL;
        const int64_t noise2 = ts;
        Feed(s2, ts, s2.als_aux_.smooth_lux * 0.99f, 30.0f, 15000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(!s2.als_aux_.smooth_pending && s2.als_aux_.fast_drop_noise_since_mono_ns == noise2,
               "T5c entered smooth_pending==false deadband with active noise hold");
        RCHECK(s2.HasPendingAlsDebounceLocked(noise2 + kAlsFastDropResetHoldNs - 1LL) &&
                   !s2.HasPendingAlsDebounceLocked(noise2 + kAlsFastDropResetHoldNs),
               "T5c HasPendingAlsDebounceLocked strictly bounded by 250ms");

        /* Exact 250ms expiry followed by mild 50% drop (drop_ln ~ 0.69 in [0.40, 1.50)) */
        ts = noise2 + kAlsFastDropResetHoldNs;
        const float pre_mild = s2.als_aux_.smooth_lux;
        Feed(s2, ts, pre_mild * 0.50f, 30.0f, 15000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        const float mild_dln = std::log(1.0f + pre_mild) - std::log(1.0f + s2.als_aux_.smooth_lux);
        RCHECK(s2.als_aux_.fast_drop_since_mono_ns == 0LL &&
                   s2.als_aux_.fast_drop_noise_since_mono_ns == 0LL &&
                   mild_dln < 0.15f,
               "T5c >=250ms expired noise hold clears fast_drop; mild drop stays normal tau");

        /* Sharp drop (>=1.50) after >=250ms must re-arm fresh timestamp (not bypass 120ms confirm) */
        ts += 60000000LL;
        const int64_t arm3 = ts;
        Feed(s2, ts, 2.0f, 15.0f, 2000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        ts += 60000000LL;
        const int64_t noise3 = ts;
        Feed(s2, ts, s2.als_aux_.smooth_lux * 0.99f, 30.0f, 15000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(s2.als_aux_.fast_drop_since_mono_ns == arm3 &&
                   s2.als_aux_.fast_drop_noise_since_mono_ns == noise3,
               "T5c re-armed before sharp-drop expiry check");
        ts = noise3 + kAlsFastDropResetHoldNs + 50000000LL;
        Feed(s2, ts, 2.0f, 15.0f, 2000.0f);
        (void)s2.MaybeBuildAuxFusedAlsLocked(ts, ts, ts, &ev);
        RCHECK(s2.als_aux_.fast_drop_since_mono_ns == ts &&
                   s2.als_aux_.fast_drop_noise_since_mono_ns == 0LL,
               "T5c sharp drop after >=250ms gets fresh fast_drop timestamp (no 120ms bypass)");

        /* Clock rollback (mono_now < fast_drop_noise_since_mono_ns) clears both timers */
        SensorBridgeServer s3(cfg);
        InitSrv(s3);
        int64_t tr = 930000LL * 1000000LL;
        Feed(s3, tr, 1000.0f, 30.0f, 15000.0f);
        (void)s3.MaybeBuildAuxFusedAlsLocked(tr, tr, tr, &ev);
        s3.als_aux_.smooth_pending = false;
        s3.als_aux_.fast_drop_since_mono_ns = tr - 10000000LL;
        s3.als_aux_.fast_drop_noise_since_mono_ns = tr + 500000000LL;
        Feed(s3, tr + 100000000LL, 1000.0f, 30.0f, 15000.0f);
        (void)s3.MaybeBuildAuxFusedAlsLocked(tr + 100000000LL, tr + 100000000LL, tr + 100000000LL, &ev);
        RCHECK(s3.als_aux_.fast_drop_since_mono_ns == 0LL &&
                   s3.als_aux_.fast_drop_noise_since_mono_ns == 0LL,
               "T5c rollback (mono_now < fast_drop_noise_since_mono_ns) clears both timers");
    }
}

void TestT6_ScreenOffZeroTimerHygiene(const ScopedAlsEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    InitSrv(srv);

    int64_t t = 950000LL * 1000000LL;
    /* P1-4(iv): HasPendingAlsDebounceLocked requires both timers and enforces 250ms upper bound */
    srv.als_aux_.fast_drop_since_mono_ns = 0LL;
    srv.als_aux_.fast_drop_noise_since_mono_ns = t;
    RCHECK(!srv.HasPendingAlsDebounceLocked(t + 10000000LL),
           "T6 orphan fast_drop_noise without fast_drop_since returns false");
    srv.als_aux_.fast_drop_since_mono_ns = t;
    srv.als_aux_.fast_drop_noise_since_mono_ns = 0LL;
    RCHECK(!srv.HasPendingAlsDebounceLocked(t + 10000000LL),
           "T6 fast_drop_since without noise timer returns false");
    srv.als_aux_.fast_drop_noise_since_mono_ns = t;
    RCHECK(srv.HasPendingAlsDebounceLocked(t) &&
               srv.HasPendingAlsDebounceLocked(t + kAlsFastDropResetHoldNs - 1LL) &&
               !srv.HasPendingAlsDebounceLocked(t + kAlsFastDropResetHoldNs) &&
               !srv.HasPendingAlsDebounceLocked(t - 1LL),
           "T6 HasPendingAlsDebounceLocked strictly bounded [t, t+250ms)");

    /* Exercise SyncAlsScreenPowerTransitionLocked(false, ...) directly (closes P2-2 gap) */
    srv.als_aux_.indoor_src_dropout_cand_mono_ns = t;
    srv.als_aux_.fast_drop_noise_since_mono_ns = t;
    srv.als_aux_.fast_drop_since_mono_ns = t;
    srv.als_aux_.smooth_pending = false;
    (void)WriteText(env.screen_path, "disabled\n");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    srv.als_aux_.last_screen_on_known = true;
    srv.als_aux_.last_screen_on = true;
    srv.SyncAlsScreenPowerTransitionLocked(false, t + 10000000LL);
    RCHECK(srv.als_aux_.indoor_src_dropout_cand_mono_ns == 0LL &&
               srv.als_aux_.fast_drop_since_mono_ns == 0LL &&
               srv.als_aux_.fast_drop_noise_since_mono_ns == 0LL &&
               !srv.HasPendingAlsDebounceLocked(t + 10000000LL),
           "T6 SyncAlsScreenPowerTransitionLocked(false) clears both fast_drop and dropout timers");
    bool scr_on = true;
    const int poll_off_ms = srv.ComputeRunLoopPollMsLocked(t + 10000000LL, &scr_on);
    RCHECK(!scr_on && poll_off_ms == kRunLoopPollScreenOffMs,
           "T6 screen-off poll timeout returns idle screen-off cadence (no 40ms spin)");

    /* Also confirm ResetAlsSessionEpochLocked clears all timers */
    srv.als_aux_.indoor_src_dropout_cand_mono_ns = t;
    srv.als_aux_.fast_drop_noise_since_mono_ns = t;
    srv.als_aux_.fast_drop_since_mono_ns = t;
    srv.ResetAlsSessionEpochLocked(false, false, false, t + 20000000LL);
    RCHECK(srv.als_aux_.indoor_src_dropout_cand_mono_ns == 0LL &&
               srv.als_aux_.fast_drop_since_mono_ns == 0LL &&
               srv.als_aux_.fast_drop_noise_since_mono_ns == 0LL &&
               !srv.HasPendingAlsDebounceLocked(t + 20000000LL),
           "T6 disable/reset clears dropout & fast_drop timers (zero spin)");
}

} // namespace

int main()
{
    const int fd0 = CountOpenFds();
    {
        ScopedAlsEnv env;
        TestT1_OverflowRejection(env);
        TestT2_RealTorchAndSunlight(env);
        TestT3_FirstFrameSeedCap(env);
        TestT4_IndoorReplayAndDropoutHold(env);
        TestT5_FastDropNoiseImmunity(env);
        TestT6_ScreenOffZeroTimerHygiene(env);
    }
    const int fd1 = CountOpenFds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    if (fd_delta != 0) {
        ++g_fail;
        std::fprintf(stderr, "[R8R7_ALS_FAIL] fd_delta=%d\n", fd_delta);
    }
    std::printf("R8R7_ALS_REPLAY_SUMMARY pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
