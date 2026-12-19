/* SPDX-License-Identifier: Apache-2.0
 * test_r3_auto_brightness_tcs3720_leakage.cpp
 *
 * 5-mode (normal / ASan+UBSan+LSan / TSan / fortify3-clang / fortify3-gcc) regression
 * and real-silicon R2 log replay suite for R3 Auto-Brightness Fix C:
 *   - Eliminates LightBoled (type=33171111, h=200) OLED self-leakage positive feedback
 *   - Eliminates false occl_latched 0.5 lux lock & 100ms front_occl ping-pong
 *   - Preserves external flashlight response (500/2000/10000 lux + close prox_near=1 694k)
 *   - Preserves true pocket occlusion, rear torch exclusion, and 50,000 lux outdoor HBM
 */
#include <atomic>
#include <cassert>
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

#define TCHECK(cond, msg)                                                                  \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));         \
            ++g_fail;                                                                      \
            return;                                                                        \
        }                                                                                  \
        ++g_pass;                                                                          \
    } while (0)

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) {
        return -1;
    }
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') {
            continue;
        }
        ++n;
    }
    ::closedir(d);
    return n - 1;
}

bool WriteFileStr(const std::string &path, const std::string &content)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return false;
    }
    ssize_t n = ::write(fd, content.data(), content.size());
    ::close(fd);
    return n == static_cast<ssize_t>(content.size());
}

struct TestEnv {
    std::string dir;
    std::string bri_path;
    std::string max_path;
    std::string diag_path;
    std::string offset_path;
    std::string torch_state_path;
    std::string torch_diag_path;
    std::string torch_sysfs_dir;
    std::string sock_path;

    explicit TestEnv(const std::string &base) : dir(base)
    {
        bri_path = dir + "/brightness";
        max_path = dir + "/max_brightness";
        diag_path = dir + "/sensor_bridge_diag.log";
        offset_path = dir + "/brightness_user_offset.conf";
        torch_state_path = dir + "/torch_state";
        torch_diag_path = dir + "/torch_diag.log";
        torch_sysfs_dir = dir + "/no_torch_sysfs";
        sock_path = dir + "/sensor.v1";
        (void)WriteFileStr(max_path, "16383\n");
        (void)WriteFileStr(bri_path, "2457\n");
        (void)WriteFileStr(offset_path, "offset_delta_nit=0.0\n");
        (void)WriteFileStr(torch_state_path, "0\n");
        (void)WriteFileStr(torch_diag_path, "");
        ::setenv("DIJUN_BACKLIGHT_PATH", bri_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_MAX_PATH", max_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_CACHE_MS", "0", 1);
        ::setenv("DIJUN_SENSOR_BRIDGE_LOG", diag_path.c_str(), 1);
        ::setenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG", "", 1);
        ::setenv("DIJUN_BRIGHTNESS_OFFSET_CONF", offset_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_STATE_PATH", torch_state_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_DIAG_LOG", torch_diag_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_SYSFS_DIR", torch_sysfs_dir.c_str(), 1);
        ::setenv("DIJUN_ALS_TORCH_POLL_MS", "0", 1);
        RotateBridgeDiagLogIfCapped();
    }

    ~TestEnv()
    {
        ::unsetenv("DIJUN_BACKLIGHT_PATH");
        ::unsetenv("DIJUN_BACKLIGHT_MAX_PATH");
        ::unsetenv("DIJUN_BACKLIGHT_CACHE_MS");
        ::unsetenv("DIJUN_SENSOR_BRIDGE_LOG");
        ::unsetenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG");
        ::unsetenv("DIJUN_BRIGHTNESS_OFFSET_CONF");
        ::unsetenv("DIJUN_TORCH_STATE_PATH");
        ::unsetenv("DIJUN_TORCH_DIAG_LOG");
        ::unsetenv("DIJUN_TORCH_SYSFS_DIR");
        ::unsetenv("DIJUN_ALS_TORCH_POLL_MS");
    }

    void SetBriNorm(float norm) const
    {
        if (norm < 0.0f) norm = 0.0f;
        if (norm > 1.0f) norm = 1.0f;
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%d\n", static_cast<int>(std::lround(norm * 16383.0f)));
        (void)WriteFileStr(bri_path, buf);
    }
};

void SetupAuxChannels(SensorBridgeServer &srv)
{
    srv.InitCatalog();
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
        als->has_subhal = true;
        als->subhal_handle = 20;
        als->sampling_ns = 50000000LL;
    }
    RuntimeSensor *prox = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_PROXIMITY);
    if (prox != nullptr) {
        prox->enabled = true;
        prox->has_subhal = true;
        prox->subhal_handle = 29;
        prox->meta.max_range = 5.0f;
    }
}

void FeedSamples(SensorBridgeServer &srv, int64_t t_ns, float front_lux, float back_lux,
                 float boled_raw, bool set_primary = true)
{
    if (set_primary) {
        srv.als_aux_.primary_has_sample = true;
        srv.als_aux_.primary_last_lux = front_lux;
        srv.als_aux_.primary_last_mono_ns = t_ns;
        srv.NoteFrontCalibSampleLocked(front_lux, t_ns, true);
    }
    srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = front_lux;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t_ns;
    srv.NoteFrontCalibSampleLocked(front_lux, t_ns, false);

    srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
    srv.als_aux_.channels[kAuxSlotBackLight].last_lux = back_lux;
    srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t_ns;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].has_sample = true;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].last_lux = back_lux;
    srv.als_aux_.channels[kAuxSlotBackLightStrm].last_mono_ns = t_ns;
    srv.als_aux_.last_back_lux = back_lux;
    srv.als_aux_.has_back_lux = true;
    srv.als_aux_.last_back_mono_ns = t_ns;

    srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = boled_raw;
    srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t_ns;
    srv.UpdateBoledBaselineLocked(boled_raw, t_ns);
}

/* T1: All 14 empirical R2 sensor_bridge_diag.log indoor handover points (LightStrm=0, raw LightBoled leak) */
void TestEmpiricalR2HandoverPoints(const TestEnv &env)
{
    struct Hpt { int line; float bri; float boled; float back; float old_r2_lux; };
    static const Hpt kPts[] = {
        {140, 0.002f,   445.2f,  0.5f,    18.14f},
        {161, 0.149f,  6326.8f,  0.6f,   834.51f},
        {180, 0.190f,  5245.3f,  0.5f,   160.40f},
        {200, 0.289f, 13500.0f,  2.6f,  3713.90f},
        {226, 0.284f, 13159.8f,  2.5f,  3411.40f},
        {407, 0.146f,  1866.9f, 19.1f,     4.59f},
        {778, 0.002f,  1315.4f,  0.1f,    92.11f},
        {797, 0.031f,   604.7f,  0.8f,    18.23f},
        {818, 0.013f,   820.6f,  0.5f,    45.06f},
        {852, 0.015f,   947.6f,  0.7f,    54.63f},
        {939, 0.036f,  1986.9f, 22.0f,   133.29f},
        {961, 0.037f,  1489.6f, 20.7f,    90.40f},
        {980, 0.034f,  1722.7f, 19.3f,   112.04f},
        {597, 1.000f, 44829.5f, 17.8f, 23509.08f},
    };
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupAuxChannels(srv);

    int64_t t_ns = 10000000000LL;
    for (const auto &pt : kPts) {
        t_ns += 500000000LL;
        env.SetBriNorm(pt.bri);
        TCHECK(SensorBridgeServer::ComputeOledCompensatedBoledLux(pt.boled, pt.bri) == 0.0f,
               "T1 empirical indoor white OLED reading sits strictly below new floor");
        FeedSamples(srv, t_ns, 0.0f, pt.back, pt.boled, false);
        float out = -1.0f;
        const AlsAuxChannel *src = nullptr;
        bool boost = false, occl = false, dual = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &boost, &occl, &dual),
               "T1 PickFusedAuxLuxLocked returns true");
        TCHECK(!boost && !occl, "T1 zero false boost and zero false occl");
        if (pt.back < kBackHandoverEnterLux) {
            /* R4-A3: dark-room rear ambient (<3.0 lux) stays at true dark 0.00 lux
             * without false handover lift (covers 0.1..2.6 lux wall bounce). */
            TCHECK(out == 0.0f && !dual, "T1 dark-room / dim-cover point stays at true dark 0.00 lux");
        } else {
            /* R4-A3 + R4P8-S1: indoor stalled-front (>=3.0 lux) hands over cleanly to OLED-free
             * BackLight after 150ms anti-glitch confirmation, marked as indoor fallback (!dual). */
            t_ns += 160000000LL;
            FeedSamples(srv, t_ns, 0.0f, pt.back, pt.boled, false);
            bool indoor_back = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &boost, &occl, &dual, &indoor_back),
                   "T1 confirmed indoor pick returns true");
            TCHECK(src != nullptr && std::strcmp(src->label, "BackLight") == 0,
                   "T1 indoor stalled-front selects OLED-free BackLight");
            TCHECK(indoor_back && !dual, "T1 indoor room point uses indoor BackLight fallback without false strong-backlight");
            TCHECK(std::fabs(out - pt.back) < 0.05f, "T1 output matches real rear ambient lux");
        }
        (void)pt.old_r2_lux;
    }
}

/* T2: Embedded + optional full-file live R2 sensor_bridge_diag.log timeline replay */
void TestRealR2DiagLogReplay(const TestEnv &env)
{
    struct Ev { int line; double ts_s; float bri; float boled; float back; bool prox_near; bool is_flash; };
    static const Ev kSeq[] = {
        {378,   33.398, 0.15f,   1640.1f, 14.0f, false, false},
        {407,   41.905, 0.146f,  1866.9f, 19.1f, false, false},
        {430,   71.236, 0.85f,  25886.6f, 18.3f, false, false},
        {431,   72.430, 0.85f,  24982.5f, 18.3f, false, false},
        {439,   80.854, 0.85f,  26545.0f, 18.3f, false, false},
        {454,   98.098, 0.90f,  26923.0f, 17.8f, false, false},
        {459,  103.372, 0.90f,  28191.0f, 17.8f, false, false},
        {463,  114.425, 0.50f,   9281.7f, 17.8f, false, false},
        {471,  120.927, 0.85f,  25326.5f, 17.8f, false, false},
        {488,  140.703, 0.85f,  26307.7f, 17.8f, false, false},
        {501,  191.913, 0.40f,   1807.8f, 19.0f, false, false},
        {512,  217.854, 0.85f,  26914.5f, 16.9f, false, false},
        {524,  295.598, 0.85f,  25216.1f, 16.9f, false, false},
        {533,  359.562, 0.95f,  38637.1f, 19.1f, false, false},
        {571,  456.202, 0.95f,  36367.3f, 20.0f, false, false},
        {577,  472.638, 1.00f,  40223.4f, 20.0f, false, false},
        {590,  498.054, 1.00f,  44458.2f, 17.8f, false, false},
        {595,  516.793, 0.60f,   9377.7f, 17.8f, false, false},
        {597,  516.893, 1.00f,  44829.5f, 17.8f, false, false},
        {602,  524.623, 0.40f,   3630.4f, 14.9f, false, false},
        {610,  529.526, 0.95f,  36498.1f, 18.9f, false, false},
        {630,  561.081, 1.00f,  40770.8f, 19.5f, false, false},
        {645,  601.328, 0.90f,  34789.5f, 20.9f, false, false},
        {660,  618.192, 0.15f,   1744.0f, 18.5f, true,  false}, /* real hand cover start */
        {661,  618.320, 0.15f,   1744.0f, 18.5f, true,  false}, /* +128ms -> occluded */
        {662,  618.483, 0.15f,   1793.3f, 18.5f, false, false}, /* uncover -> fast unlock (back>=10) */
        {675,  662.904, 0.85f,  25517.7f, 14.2f, false, false},
        {680,  668.326, 0.85f, 602096.0f, 14.2f, false, true},  /* real external flashlight! */
        {681,  672.195, 0.85f,  15224.4f, 14.2f, false, false},
        {685,  675.010, 0.85f, 592640.0f, 14.2f, false, true},  /* real external flashlight! */
        {687,  675.415, 0.85f, 694000.0f, 14.2f, true,  true},  /* close flashlight with prox_near=1! */
        {695,  715.767, 0.15f,   1741.5f, 14.2f, false, false},
        {827,  972.608, 0.15f, 442272.0f,  0.5f, false, true},  /* flat-on-desk flashlight! */
        {828,  981.112, 0.50f,  17078.3f,  0.5f, false, false},
        {888, 1199.105, 0.85f,  27339.7f,  0.8f, false, false},
        {891, 1207.873, 0.95f,  38420.9f,  0.8f, false, false},
        {917, 1255.440, 0.95f,  38864.9f,  0.8f, false, false},
        {985, 1311.756, 0.85f,  28460.5f, 17.3f, false, false},
        {986, 1312.012, 0.85f,  22770.7f, 17.3f, false, false},
        {987, 1312.116, 0.35f,   9500.0f, 17.3f, false, false},
        {991, 1313.519, 0.50f,  20050.0f, 17.3f, false, false},
        {992, 1313.619, 0.35f,   9500.0f, 17.3f, false, false},
        {993, 1313.719, 0.50f,  20050.0f, 19.4f, false, false},
        {994, 1320.971, 0.85f,  26354.4f, 19.4f, false, false},
        {998, 1329.408, 0.45f,  15401.7f, 22.7f, false, false},
        {1004,1330.811, 0.35f,   9500.0f, 22.7f, false, false},
        {1005,1331.012, 0.50f,  19500.0f, 22.7f, false, false},
    };

    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupAuxChannels(srv);

    float max_indoor_lux = 0.0f;
    int false_boost = 0;
    int false_indoor_occl = 0;
    int flash_ok = 0;
    bool hand_occl_seen = false;
    bool prev_occl = false;
    int64_t prev_t = 0LL;
    int rapid_occl_flips = 0;

    for (const auto &e : kSeq) {
        const int64_t t_ns = static_cast<int64_t>(e.ts_s * 1e9);
        env.SetBriNorm(e.bri);
        srv.als_aux_.hw_prox_has_event = true;
        srv.als_aux_.hw_prox_near = e.prox_near;
        srv.als_aux_.prox_near = e.prox_near;
        FeedSamples(srv, t_ns, 0.0f, e.back, e.boled, false);
        float out = -1.0f;
        const AlsAuxChannel *src = nullptr;
        bool boost = false, occl = false, dual = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &boost, &occl, &dual),
               "T2 replay pick succeeded");
        if (prev_t > 0LL && (t_ns - prev_t) <= 350000000LL &&
            srv.als_aux_.occl_latched != prev_occl && !e.prox_near && e.line != 662) {
            ++rapid_occl_flips;
        }
        prev_occl = srv.als_aux_.occl_latched;
        prev_t = t_ns;

        if (e.is_flash) {
            TCHECK(boost && !occl && !srv.als_aux_.occl_latched,
                   "T2 real flashlight triggers boost and clears occlusion (including L687 prox_near=1)");
            TCHECK(out >= 15000.0f && out < 36000.0f,
                   "T2 real flashlight drives HBM range below 36k asymptote");
            ++flash_ok;
        } else if (e.prox_near) {
            if (e.line == 661) {
                TCHECK(occl && srv.als_aux_.occl_latched && out == 0.0f,
                       "T2 real hand cover (L661) latches occlusion dark");
                hand_occl_seen = true;
            }
        } else {
            if (out > max_indoor_lux) max_indoor_lux = out;
            if (boost) ++false_boost;
            if (occl || srv.als_aux_.occl_latched) ++false_indoor_occl;
            /* R4-A3: dark points (<3.0 lux) stay 0.0; lit indoor points (>=3.0 lux) smoothly track e.back
             * (or hold 0.0 during the single 150ms entry confirmation step) with zero OLED runaway. */
            if (e.back < kBackHandoverExitLux) {
                TCHECK(out == 0.0f, "T2 dark indoor point (<2.0 lux) stays true dark 0.00 lux");
            } else {
                TCHECK(out >= 0.0f && out <= e.back + 0.05f,
                       "T2 lit indoor point tracks rear ambient safely without OLED leakage runaway");
            }
        }
    }
    TCHECK(max_indoor_lux <= 22.8f, "T2 max indoor lux <= 22.8 (was 30,170.45 in R2)");
    TCHECK(false_boost == 0, "T2 zero false indoor als-front-boost");
    TCHECK(false_indoor_occl == 0, "T2 zero false indoor als-front-occl");
    TCHECK(rapid_occl_flips == 0, "T2 zero rapid <=350ms occl ping-pong flips");
    TCHECK(flash_ok == 4, "T2 all 4 real flashlight events verified");
    TCHECK(hand_occl_seen, "T2 real hand-cover proximity verified");

    /* Optional full-file replay of actual 1,021-line sensor_bridge_diag.log when provided via env */
    const char *raw_log = ::getenv("DIJUN_R2_DIAG_LOG_PATH");
    if (raw_log != nullptr && raw_log[0] != '\0') {
        int fd = ::open(raw_log, O_RDONLY | O_CLOEXEC);
        TCHECK(fd >= 0, "T2b open real sensor_bridge_diag.log");
        std::string buf;
        char chunk[4096];
        for (;;) {
            ssize_t n = ::read(fd, chunk, sizeof(chunk));
            if (n <= 0) break;
            for (ssize_t k = 0; k < n; ++k) {
                if (chunk[k] != '\0') buf.push_back(chunk[k]);
            }
        }
        ::close(fd);

        SensorBridgeServer fsrv(cfg);
        SetupAuxChannels(fsrv);
        float cur_back = 0.0f;
        float cur_bri = 0.20f;
        bool cur_prox = false;
        int64_t boot_offset_ns = 0LL;
        int64_t last_raw_ns = 0LL;
        int parsed_indoor = 0, parsed_flash = 0, file_false_boost = 0, file_flips = 0;
        float file_max_indoor = 0.0f;
        bool fprev_occl = false;
        int64_t fprev_t = 0LL;

        size_t pos = 0;
        while (pos < buf.size()) {
            size_t nl = buf.find('\n', pos);
            if (nl == std::string::npos) nl = buf.size();
            std::string ln = buf.substr(pos, nl - pos);
            pos = nl + 1;
            if (ln.size() < 6 || ln[0] != '[') continue;
            char *ep = nullptr;
            double ts_s = std::strtod(ln.c_str() + 1, &ep);
            if (ep == ln.c_str() + 1) continue;
            int64_t raw_ns = static_cast<int64_t>(ts_s * 1e9);
            if (ln.find("bridge-build=") != std::string::npos && last_raw_ns > 0LL) {
                boot_offset_ns += last_raw_ns + 10000000000LL;
                cur_back = 0.0f;
                cur_prox = false;
            }
            last_raw_ns = raw_ns;
            int64_t t_ns = boot_offset_ns + raw_ns;

            if (ln.find("aux-als-sample name=BackLight") != std::string::npos) {
                size_t lp = ln.find("lux=");
                if (lp != std::string::npos) cur_back = std::strtof(ln.c_str() + lp + 4, nullptr);
            } else if (ln.find("als-strong-backlight=") != std::string::npos) {
                size_t bp = ln.find("back=");
                if (bp != std::string::npos) cur_back = std::strtof(ln.c_str() + bp + 5, nullptr);
            } else if (ln.find("prox-transition near=") != std::string::npos) {
                size_t np = ln.find("near=");
                if (np != std::string::npos) cur_prox = (ln[np + 5] == '1');
            }

            float boled_v = -1.0f;
            if (ln.find("aux-als-sample name=LightBoled") != std::string::npos) {
                size_t lp = ln.find("lux=");
                if (lp != std::string::npos) boled_v = std::strtof(ln.c_str() + lp + 4, nullptr);
            } else if (ln.find("boled=") != std::string::npos) {
                size_t bp = ln.find("boled=");
                boled_v = std::strtof(ln.c_str() + bp + 6, nullptr);
                size_t brp = ln.find("bri=");
                if (brp != std::string::npos) {
                    cur_bri = std::strtof(ln.c_str() + brp + 4, nullptr);
                } else {
                    cur_bri = (boled_v > 20000.0f) ? 0.90f : 0.35f;
                }
            }
            if (boled_v < 0.0f) continue;

            env.SetBriNorm(cur_bri);
            fsrv.als_aux_.hw_prox_has_event = true;
            fsrv.als_aux_.hw_prox_near = cur_prox;
            fsrv.als_aux_.prox_near = cur_prox;
            FeedSamples(fsrv, t_ns, 0.0f, cur_back, boled_v, false);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool boost = false, occl = false, dual = false;
            if (!fsrv.PickFusedAuxLuxLocked(t_ns, &out, &src, &boost, &occl, &dual)) continue;

            if (fprev_t > 0LL && (t_ns - fprev_t) <= 350000000LL &&
                !cur_prox && fsrv.als_aux_.occl_latched != fprev_occl) {
                ++file_flips;
            }
            fprev_occl = fsrv.als_aux_.occl_latched;
            fprev_t = t_ns;

            if (boled_v >= 200000.0f) {
                ++parsed_flash;
                TCHECK(boost && !occl && out >= 15000.0f && out < 36000.0f,
                       "T2b full-file flashlight sample drives HBM");
            } else {
                ++parsed_indoor;
                if (boost) ++file_false_boost;
                if (out > file_max_indoor) file_max_indoor = out;
            }
        }
        std::printf("[INFO] full_file_replay indoor=%d flash=%d max_indoor=%.2f false_boost=%d nonprox_flips=%d\n",
                    parsed_indoor, parsed_flash, file_max_indoor, file_false_boost, file_flips);
        TCHECK(parsed_indoor >= 120, "T2b parsed >=120 real indoor LightBoled samples");
        TCHECK(parsed_flash == 5, "T2b parsed all 5 real flashlight samples (442k..694k)");
        TCHECK(file_max_indoor <= 23.0f, "T2b full-file max indoor lux <= 23.0");
        TCHECK(file_false_boost == 0, "T2b full-file zero false indoor boost");
        TCHECK(file_flips == 0, "T2b full-file zero non-prox occl flips");
    }
}

/* T3: R2 L985..L1005 100ms rapid window across bri=0.15 / 0.45 / 0.80 */
void TestRapid100msWindowZeroPingPong(const TestEnv &env)
{
    static const float kSeq[] = {
        28460.5f, 22770.7f, 10200.0f, 20050.0f, 10100.0f, 20050.0f,
        26354.4f, 15401.7f, 20100.0f, 10050.0f, 44829.5f,  1200.0f
    };
    for (float bri : {0.15f, 0.45f, 0.80f}) {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(bri);
        srv.als_aux_.boled_baseline_lux = 22441.7f; /* adversarial pre-inflated baseline */

        int64_t t_ns = 5000000000LL;
        int occl_flips = 0, boost_flips = 0, src_flips = 0;
        bool prev_o = false, prev_b = false;
        const char *prev_src = nullptr;
        for (size_t i = 0; i < sizeof(kSeq) / sizeof(kSeq[0]); ++i) {
            t_ns += 100000000LL;
            const float bk = (i >= 8) ? 22.7f : 17.3f;
            FeedSamples(srv, t_ns, 0.0f, bk, kSeq[i], false);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T3 pick ok");
            TCHECK(!b && !o && !srv.als_aux_.occl_latched,
                   "T3 indoor rapid boled oscillation causes zero false boost/occl");
            const float cur_floor = SensorBridgeServer::ComputeBoledOledFloor(bri);
            if (kSeq[i] <= cur_floor + kBoledIndoorMarginRaw) {
                TCHECK(out <= bk + 0.05f, "T3 sub-floor indoor stalled-front tracks real rear ambient without OLED spike");
            } else {
                /* When raw LightBoled genuinely exceeds OLED floor + margin at low bri, R4-A3 indoor
                 * LightBoled unlocks bounded front illumination cleanly without HBM runaway. */
                TCHECK(out >= 0.0f && out < 2000.0f, "T3 above-floor boled stays bounded without HBM runaway");
            }
            if (i > 0) {
                if (srv.als_aux_.occl_latched != prev_o) ++occl_flips;
                if (b != prev_b) ++boost_flips;
                if (bri >= 0.80f && i > 2 && i < 10 &&
                    prev_src != nullptr && std::strcmp(prev_src, src->label) != 0) {
                    ++src_flips;
                }
            }
            prev_o = srv.als_aux_.occl_latched;
            prev_b = b;
            prev_src = src->label;
        }
        TCHECK(occl_flips == 0 && boost_flips == 0 && src_flips == 0,
               "T3 zero occl/boost/src flips across all 100ms steps");
    }
}

/* T4: Closed-loop OLED leakage feedback simulation (100 iterations = 10s pure white screen) */
void TestClosedLoopZeroRunaway(const TestEnv &env)
{
    for (float room_back : {0.6f, 2.6f, 18.0f, 120.0f}) {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);

        float bri_norm = 0.25f;
        int64_t t_ns = 1000000000LL;
        for (int iter = 0; iter < 100; ++iter) {
            t_ns += 100000000LL;
            env.SetBriNorm(bri_norm);
            /* Simulated worst-case full-white OLED leakage (45,000 * bri + 600 + 28 * ambient) */
            const float sim_boled = 45000.0f * bri_norm + 600.0f + room_back * 28.0f;
            FeedSamples(srv, t_ns, 0.0f, room_back, sim_boled, false);
            float out = 0.0f;
            const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T4 pick ok");
            if (room_back < kBackHandoverEnterLux) {
                TCHECK(!b && !o && out == 0.0f,
                       "T4 closed-loop pure-white dark screen stays exact 0.00 lux (zero runaway)");
            } else {
                TCHECK(!b && !o && out <= room_back * 1.5f + 5.0f,
                       "T4 closed-loop pure-white indoor screen tracks room ambient without runaway");
            }
            /* Realistic auto-brightness curve mapping lux -> bri_norm */
            float tgt_bri = 0.05f + 0.95f * std::fmin(1.0f, std::log1p(out) / std::log1p(15000.0f));
            bri_norm = bri_norm * 0.7f + tgt_bri * 0.3f;
        }
        TCHECK(bri_norm < 0.60f, "T4 panel brightness converged safely without HBM runaway");
    }
}

/* T5: Rapid black<->white desktop toggling under constant 100 lux ambient */
void TestBlackWhiteDesktopZeroDrift(const TestEnv &env)
{
    /* 5a: Calibrated front ALS alive (100 lux), back=80 lux */
    for (float bri : {0.05f, 0.25f, 0.60f, 1.00f}) {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(bri);

        float lo = 1e9f, hi = 0.0f;
        int64_t t_ns = 2000000000LL;
        for (int k = 0; k < 50; ++k) {
            t_ns += 50000000LL;
            const float boled = (k % 2 == 0) ? 400.0f : 44800.0f;
            FeedSamples(srv, t_ns, 100.0f, 80.0f, boled, true);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T5a pick ok");
            TCHECK(!b && !o && !srv.als_aux_.occl_latched, "T5a zero false boost/occl");
            if (out < lo) lo = out;
            if (out > hi) hi = out;
        }
        TCHECK((hi - lo) < 0.01f, "T5a calibrated front black<->white drift < 0.01 lux (was 2,202.95)");
        TCHECK(std::fabs(lo - CalibrateFrontUnderDisplayLux(100.0f)) < 0.05f,
               "T5a tracks exact calibrated 100 lux");
    }

    /* 5b: Calibrated front stalled at 0.0, rear sip2326 = 100 lux */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.75f);

        /* 5b-1: R4-A3 indoor stalled-front (back=100 >= 3.0 lux) unlocks rear indoor fallback with 0 OLED drift */
        float lo = 1e9f, hi = 0.0f;
        int64_t t_ns = 2000000000LL;
        FeedSamples(srv, t_ns, 0.0f, 100.0f, 400.0f, false);
        {
            float out_w = 0.0f; const AlsAuxChannel *sw = nullptr;
            srv.PickFusedAuxLuxLocked(t_ns, &out_w, &sw);
            t_ns += 200000000LL;
            FeedSamples(srv, t_ns, 0.0f, 100.0f, 400.0f, false);
            srv.PickFusedAuxLuxLocked(t_ns, &out_w, &sw);
        }
        for (int k = 0; k < 50; ++k) {
            t_ns += 100000000LL;
            /* At bri=0.75, floor=31,000 -> simulate black=400 vs white=29,000 OLED leakage */
            const float boled = (k % 2 == 0) ? 400.0f : 29000.0f;
            FeedSamples(srv, t_ns, 0.0f, 100.0f, boled, false);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false, ib = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d, &ib), "T5b pick ok");
            TCHECK(!b && !o && !srv.als_aux_.occl_latched && ib && !d,
                   "T5b indoor 100 lux uses indoor BackLight fallback without false strong-backlight");
            if (out < lo) lo = out;
            if (out > hi) hi = out;
        }
        TCHECK((hi - lo) < 0.01f && std::fabs(lo - 100.0f) < 0.05f,
               "T5b stalled-front indoor 100 lux black<->white drift == 0.00 lux");

        /* 5b-2: Genuine strong backlight (back=500 >= 350 lux, past 200ms debounce) holds 500 lux with 0 drift */
        SensorBridgeServer srv_hi(cfg);
        SetupAuxChannels(srv_hi);
        lo = 1e9f; hi = 0.0f;
        t_ns = 2000000000LL;
        FeedSamples(srv_hi, t_ns, 0.0f, 500.0f, 400.0f, false);
        {
            float out_w = 0.0f; const AlsAuxChannel *sw = nullptr;
            srv_hi.PickFusedAuxLuxLocked(t_ns, &out_w, &sw);
            t_ns += 250000000LL;
            FeedSamples(srv_hi, t_ns, 0.0f, 500.0f, 400.0f, false);
            srv_hi.PickFusedAuxLuxLocked(t_ns, &out_w, &sw);
        }
        for (int k = 0; k < 40; ++k) {
            t_ns += 100000000LL;
            const float boled = (k % 2 == 0) ? 400.0f : 44800.0f;
            FeedSamples(srv_hi, t_ns, 0.0f, 500.0f, boled, false);
            float out = -1.0f;
            const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false;
            TCHECK(srv_hi.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T5b-2 pick ok");
            TCHECK(!b && !o && !srv_hi.als_aux_.occl_latched && d, "T5b-2 steady strong rear handover");
            if (out < lo) lo = out;
            if (out > hi) hi = out;
        }
        TCHECK((hi - lo) < 0.01f && std::fabs(lo - 500.0f) < 0.05f,
               "T5b-2 stalled-front strong backlight black<->white drift == 0.00 lux at 500 lux");
    }

    /* 5c: Lower-envelope EMA prevents white spikes from dominating baseline */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.80f);
        int64_t t_ns = 1000000000LL;
        for (int k = 0; k < 60; ++k) {
            t_ns += 50000000LL;
            srv.UpdateBoledBaselineLocked((k % 2 == 0) ? 1000.0f : 30000.0f, t_ns);
        }
        /* With alpha_down=0.14 > alpha_up=0.05, steady average is weighted heavily toward 1000 (< 10000) */
        TCHECK(srv.als_aux_.boled_baseline_lux < 10000.0f,
               "T5c lower-envelope EMA resists white-desktop baseline inflation");
    }
}

/* T6: External flashlight: white desktop -> dark desktop -> 500 / 2,000 / 10,000 lux + optical occl unlock */
void TestExternalFlashlightAndOcclUnlock(const TestEnv &env)
{
    /* 6a: White desktop -> dark desktop (2s) -> 500 / 2000 / 10000 lux (prox=0 AND prox=1) */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.70f);
        int64_t t_ns = 10000000000LL;

        /* White desktop for 1s */
        for (int i = 0; i < 10; ++i) {
            t_ns += 100000000LL;
            FeedSamples(srv, t_ns, 80.0f, 50.0f, 30000.0f, true);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src);
        }
        /* Switch to dark desktop for 2s */
        for (int i = 0; i < 20; ++i) {
            t_ns += 100000000LL;
            FeedSamples(srv, t_ns, 80.0f, 50.0f, 500.0f, true);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
            TCHECK(!o && !srv.als_aux_.occl_latched, "T6a dark desktop never latches occl");
            TCHECK(std::fabs(out - CalibrateFrontUnderDisplayLux(80.0f)) < 0.1f,
                   "T6a dark desktop keeps real 80 lux");
        }
        /* External flashlight 500 / 2000 / 10000 lux (with low boled=12000 & both prox=0/1) */
        for (bool pnear : {false, true}) {
            srv.als_aux_.hw_prox_has_event = true;
            srv.als_aux_.hw_prox_near = pnear;
            srv.als_aux_.prox_near = pnear;
            for (float fl : {500.0f, 2000.0f, 10000.0f}) {
                t_ns += 100000000LL;
                FeedSamples(srv, t_ns, fl, 50.0f, 12000.0f, true);
                float out = 0.0f; const AlsAuxChannel *src = nullptr;
                bool b = false, o = false, d = false;
                srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
                TCHECK(!o && !srv.als_aux_.occl_latched, "T6a flashlight never occluded");
                TCHECK(std::fabs(out - fl) < 1.0f, "T6a flashlight exact lux (500/2000/10000)");
            }
        }
    }

    /* 6b: Genuine optical occlusion latched (>=400ms) -> immediate 0ms unlock on 25/500/2000/10000 lux */
    for (float flash_lux : {25.0f, 500.0f, 2000.0f, 10000.0f}) {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.20f);
        int64_t t_ns = 10000000000LL;

        /* Lit baseline */
        for (int i = 0; i < 6; ++i) {
            t_ns += 100000000LL;
            FeedSamples(srv, t_ns, 120.0f, 2.0f, 6000.0f, true);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src);
        }
        /* Simultaneous drop in front_cal (120 -> 1.0) and boled (6000 -> 200) */
        for (int i = 0; i < 3; ++i) {
            t_ns += 100000000LL; /* 0ms, 100ms, 200ms < 400ms debounce */
            FeedSamples(srv, t_ns, 1.0f, 2.0f, 200.0f, true);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src);
            TCHECK(!srv.als_aux_.occl_latched, "T6b optical occl debounces < 400ms");
        }
        t_ns += 250000000LL; /* total 450ms >= 400ms */
        FeedSamples(srv, t_ns, 1.0f, 2.0f, 200.0f, true);
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        bool b = false, o = false, d = false;
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
        TCHECK(srv.als_aux_.occl_latched && o && out <= 0.5f,
               "T6b genuine simultaneous drop latches occlusion after 400ms");

        /* External light hits immediately with boled still below old exit_thresh! */
        t_ns += 50000000LL;
        FeedSamples(srv, t_ns, flash_lux, 2.0f, 1200.0f, true);
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
        TCHECK(!srv.als_aux_.occl_latched && !o,
               "T6b external light immediately unlocks occl_latched at 0ms");
        TCHECK(std::fabs(out - CalibrateFrontUnderDisplayLux(flash_lux)) < 1.0f,
               "T6b external light NOT crushed to 0.5 lux");
    }

    /* 6c: Force-latched occl_latched + stalled front -> raw LightBoled flashlight unlocks */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.50f);
        int64_t t_ns = 20000000000LL;
        for (float br : {95000.0f, 200000.0f, 450000.0f, 694000.0f}) {
            srv.als_aux_.occl_latched = true;
            srv.als_aux_.occl_enter_boled_raw = 500.0f;
            srv.als_aux_.boled_boost_latched = false;
            t_ns += 100000000LL;
            FeedSamples(srv, t_ns, 0.0f, 5.0f, br, false);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            bool b = false, o = false, d = false;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
            TCHECK(!srv.als_aux_.occl_latched && !o, "T6c raw flashlight clears occl immediately");
            if (br < 120000.0f) {
                t_ns += 150000000LL; /* clear 120ms debounce for [76k..120k) */
                FeedSamples(srv, t_ns, 0.0f, 5.0f, br, false);
                srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
            }
            TCHECK(b && out > 500.0f && out < 36000.0f, "T6c raw flashlight boosts smoothly");
        }
        /* Rear ambient 500 / 2000 / 10000 lux when front is stalled zero -> exact responsive lift */
        {
            SensorBridgeServer rsrv(cfg);
            SetupAuxChannels(rsrv);
            env.SetBriNorm(0.20f);
            int64_t rt = 25000000000LL;
            for (float rlux : {500.0f, 2000.0f, 10000.0f}) {
                rt += 100000000LL;
                FeedSamples(rsrv, rt, 0.0f, rlux, 800.0f, false);
                float out = 0.0f; const AlsAuxChannel *src = nullptr;
                bool b = false, o = false, d = false;
                TCHECK(rsrv.PickFusedAuxLuxLocked(rt, &out, &src, &b, &o, &d), "T6e rear pick ok");
                if (!d) {
                    rt += 250000000LL; /* clear 200ms strong-backlight entry debounce */
                    FeedSamples(rsrv, rt, 0.0f, rlux, 800.0f, false);
                    TCHECK(rsrv.PickFusedAuxLuxLocked(rt, &out, &src, &b, &o, &d), "T6e rear debounce pick ok");
                }
                TCHECK(!o && d && std::fabs(out - rlux) < 1.0f,
                       "T6e stalled-front responds cleanly to 500/2000/10000 lux ambient via rear ALS");
            }
        }
    }

    /* 6d: Backlight dimming step (0.80 -> 0.20) suppresses false optical occlusion for 1.0s */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.80f);
        int64_t t_ns = 10000000000LL;
        for (int i = 0; i < 4; ++i) {
            t_ns += 100000000LL;
            FeedSamples(srv, t_ns, 100.0f, 2.0f, 20000.0f, true);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src);
        }
        env.SetBriNorm(0.20f);
        for (int i = 0; i < 6; ++i) {
            t_ns += 100000000LL; /* 600ms inside 1000ms suppress window */
            FeedSamples(srv, t_ns, 5.0f, 2.0f, 1000.0f, true);
            float out = 0.0f; const AlsAuxChannel *src = nullptr;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src);
            TCHECK(!srv.als_aux_.occl_latched, "T6d backlight dimming suppresses optical occl");
        }
    }
}

/* T7: True pocket occlusion, palm reflection, exit recovery, and pre-HW optical proximity guard */
void TestTruePocketOcclusion(const TestEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupAuxChannels(srv);
    env.SetBriNorm(0.50f);
    int64_t t_ns = 30000000000LL;

    /* Pre-HW-prox indoor room (boled=1200, front=0, back=17.3) MUST NOT trigger opt_prox_near!
     * First call initializes prox_initialized=true with FAR (5.0 cm); second call stays silent. */
    srv.als_aux_.hw_prox_has_event = false;
    srv.als_aux_.hw_prox_near = false;
    srv.als_aux_.prox_near = false;
    srv.als_aux_.prox_initialized = false;
    FeedSamples(srv, t_ns, 0.0f, 17.3f, 1200.0f, false);
    struct dijun_sensor_event_wire pw {};
    bool init_emit = srv.MaybeUpdateOpticalProximityLocked(t_ns, t_ns, t_ns, &pw);
    TCHECK(init_emit && !srv.als_aux_.opt_prox_near && !srv.als_aux_.prox_near && pw.values[0] == 5.0f,
           "T7 indoor LightBoled below white ceiling initializes FAR (5.0cm), not opt_prox_near");
    t_ns += 50000000LL;
    FeedSamples(srv, t_ns, 0.0f, 17.3f, 1200.0f, false);
    TCHECK(!srv.MaybeUpdateOpticalProximityLocked(t_ns, t_ns, t_ns, &pw) && !srv.als_aux_.opt_prox_near,
           "T7 indoor steady call emits nothing and keeps opt_prox_near=false");

    /* Pitch-black pocket before HW prox (boled=20, front=0, back=10) DOES trigger, boled=400 clears */
    t_ns += 100000000LL;
    FeedSamples(srv, t_ns, 0.0f, 10.0f, 20.0f, false);
    TCHECK(srv.MaybeUpdateOpticalProximityLocked(t_ns, t_ns, t_ns, &pw) &&
               srv.als_aux_.opt_prox_near && pw.values[0] == 0.0f,
           "T7 pitch-black opt_prox_near engages");
    t_ns += 100000000LL;
    FeedSamples(srv, t_ns, 0.0f, 10.0f, 400.0f, false);
    TCHECK(srv.MaybeUpdateOpticalProximityLocked(t_ns, t_ns, t_ns, &pw) &&
               !srv.als_aux_.opt_prox_near && pw.values[0] == 5.0f,
           "T7 opt_prox_near clears when boled rises >= 300");

    /* Transient 50ms HW prox glitch must not latch */
    srv.als_aux_.hw_prox_has_event = true;
    srv.als_aux_.hw_prox_near = true;
    srv.als_aux_.prox_near = true;
    t_ns += 50000000LL;
    FeedSamples(srv, t_ns, 4.0f, 500.0f, 1500.0f, true);
    float out = 0.0f; const AlsAuxChannel *src = nullptr;
    bool b = false, o = false, d = false;
    srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    TCHECK(!srv.als_aux_.occl_latched && !d, "T7 transient prox starts debounce and blocks rear lift");

    t_ns += 50000000LL; /* still 50ms < 100ms */
    FeedSamples(srv, t_ns, 4.0f, 500.0f, 1500.0f, true);
    srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    TCHECK(!srv.als_aux_.occl_latched, "T7 50ms prox < 100ms does not latch");

    /* Sustained >=100ms pocket with white palm OLED reflection (boled=30000) & bright back=500 */
    t_ns += 80000000LL; /* total 130ms >= 100ms */
    FeedSamples(srv, t_ns, 4.0f, 500.0f, 30000.0f, true);
    srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    TCHECK(srv.als_aux_.occl_latched && o && !d && out <= 0.5f,
           "T7 sustained pocket latches dark <= 0.5 lux and blocks rear 500 lux assist");

    /* Remove from pocket in dim room (front=2, back=2) -> debounces 120ms then unlocks */
    srv.als_aux_.hw_prox_near = false;
    srv.als_aux_.prox_near = false;
    t_ns += 50000000LL;
    FeedSamples(srv, t_ns, 2.0f, 2.0f, 800.0f, true);
    srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    TCHECK(srv.als_aux_.occl_latched, "T7 dim pocket exit starts 120ms debounce");
    t_ns += 150000000LL;
    FeedSamples(srv, t_ns, 2.0f, 2.0f, 800.0f, true);
    srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    TCHECK(!srv.als_aux_.occl_latched && !o && out > 2.0f, "T7 dim pocket unlocks cleanly after 120ms");
}

/* T8: Outdoor 50,000 lux direct sunlight + cross-confirmed boost orthogonality */
void TestOutdoorSunlight50k(const TestEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SetupAuxChannels(srv);
    env.SetBriNorm(1.00f);
    int64_t t_ns = 40000000000LL;

    /* 8a: Full alive front 50,000 lux */
    FeedSamples(srv, t_ns, 50000.0f, 40000.0f, 800000.0f, true);
    float out = 0.0f; const AlsAuxChannel *src = nullptr;
    bool b = false, o = false, d = false;
    TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T8a pick ok");
    TCHECK(out > 32000.0f && out < 36000.0f && !o, "T8a 50k lux maps cleanly to ~32.2k soft-knee HBM");

    /* 8b: Stalled front, rear 50,000 lux */
    SensorBridgeServer srv2(cfg);
    SetupAuxChannels(srv2);
    t_ns += 500000000LL;
    FeedSamples(srv2, t_ns, 0.0f, 50000.0f, 800000.0f, false);
    TCHECK(srv2.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T8b pick ok");
    TCHECK(out > 32000.0f && out < 36000.0f && !o, "T8b stalled-front outdoor hits ~32.2k HBM");

    /* 8c: Saturated front (1500 lux), rear shaded (1000 lux), direct sun boled=900,000 */
    SensorBridgeServer srv3(cfg);
    SetupAuxChannels(srv3);
    t_ns += 500000000LL;
    FeedSamples(srv3, t_ns, 1500.0f, 1000.0f, 900000.0f, true);
    TCHECK(srv3.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d), "T8c pick ok");
    TCHECK(b && out > 29000.0f && out < 36000.0f, "T8c saturated front smoothly hands over to LightBoled");

    /* 8d: Cross-confirmed low excess (boled=60k, front=1500, back=50k) must NOT suppress rear assist */
    SensorBridgeServer srv4(cfg);
    SetupAuxChannels(srv4);
    FeedSamples(srv4, t_ns, 1500.0f, 50000.0f, 60000.0f, true);
    srv4.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    t_ns += 200000000LL;
    FeedSamples(srv4, t_ns, 1500.0f, 50000.0f, 60000.0f, true);
    srv4.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
    TCHECK(b && d && out > 1950.0f, "T8d cross-confirmed boost preserves ComputeStrongBacklightAssist");

    /* 8e: Unconfirmed indoor boled=70,000 (between 56k and 76k, back=20, front=100) stays unboosted */
    SensorBridgeServer srv5(cfg);
    SetupAuxChannels(srv5);
    t_ns += 500000000LL;
    for (int i = 0; i < 6; ++i) {
        t_ns += 100000000LL;
        FeedSamples(srv5, t_ns, 100.0f, 20.0f, 70000.0f, true);
        srv5.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, &o, &d);
        TCHECK(!b && std::fabs(out - CalibrateFrontUnderDisplayLux(100.0f)) < 0.05f,
               "T8e unconfirmed 70k raw indoors rejected");
    }
}

/* T9: Boundary jitter Schmitt hysteresis tests */
void TestHysteresisAntiJitter(const TestEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    env.SetBriNorm(0.50f);

    /* Jitter across 76,000 extreme threshold */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t_ns = 10000000000LL;
        int flips = 0; bool prev_b = false;
        for (int i = 0; i < 40; ++i) {
            t_ns += 50000000LL;
            float bo = (i % 2 == 0) ? 75900.0f : 76100.0f;
            FeedSamples(srv, t_ns, 0.0f, 15.0f, bo, false);
            float out = 0.0f; const AlsAuxChannel *src = nullptr; bool b = false;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b);
            if (i > 0 && b != prev_b) ++flips;
            prev_b = b;
        }
        TCHECK(flips <= 1, "T9a 75.9k<->76.1k jitter causes <=1 boost flip");
    }

    /* Jitter across 56,000 cross-confirmed threshold */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t_ns = 10000000000LL;
        /* First latch boost cleanly */
        FeedSamples(srv, t_ns, 0.0f, 1000.0f, 58000.0f, false);
        float out = 0.0f; const AlsAuxChannel *src = nullptr; bool b = false;
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b);
        t_ns += 200000000LL;
        FeedSamples(srv, t_ns, 0.0f, 1000.0f, 58000.0f, false);
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b);
        TCHECK(b, "T9b latched boost at 58k cross-confirmed");
        int flips = 0;
        for (int i = 0; i < 40; ++i) {
            t_ns += 50000000LL;
            float bo = (i % 2 == 0) ? 55900.0f : 56100.0f;
            FeedSamples(srv, t_ns, 0.0f, 1000.0f, bo, false);
            bool b2 = false;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b2);
            if (!b2) ++flips;
        }
        TCHECK(flips == 0, "T9b 55.9k<->56.1k jitter stays latched inside [50k..56k] hysteresis band");
    }

    /* R4-A3: Rear indoor fallback debounced hysteresis [2.0..3.0] lux (blocks dark wall bounce <3.0, unlocks >=3.0) */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t_ns = 10000000000LL;
        for (float dk : {0.35f, 1.20f, 2.50f, 2.90f}) {
            t_ns += 250000000LL;
            FeedSamples(srv, t_ns, 0.0f, dk, 500.0f, false);
            float out = -1.0f; const AlsAuxChannel *src = nullptr; bool d = true;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &d);
            TCHECK(!d && out == 0.0f, "T9c dark room (<3.0 lux) does NOT enter rear handover");
        }

        t_ns += 100000000LL;
        FeedSamples(srv, t_ns, 0.0f, 45.0f, 500.0f, false);
        float out = -1.0f; const AlsAuxChannel *src = nullptr; bool d = true; bool ib = true;
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &d, &ib);
        TCHECK(!d && !ib && out == 0.0f, "T9c indoor rear handover held during 150ms entry debounce");
        t_ns += 180000000LL;
        FeedSamples(srv, t_ns, 0.0f, 45.0f, 500.0f, false);
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &d, &ib);
        TCHECK(!d && ib && std::fabs(out - 45.0f) < 0.05f,
               "T9c indoor rear handover entered at 45 lux after 150ms debounce (indoor fallback, !strong-backlight)");
        for (int i = 0; i < 20; ++i) {
            t_ns += 100000000LL;
            float bk = (i % 2 == 0) ? 2.1f : 2.9f;
            FeedSamples(srv, t_ns, 0.0f, bk, 500.0f, false);
            bool d2 = true, ib2 = false;
            srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &d2, &ib2);
            TCHECK(!d2 && ib2, "T9c rear handover stays latched inside [2.0..3.0] hysteresis band");
        }
        t_ns += 100000000LL;
        FeedSamples(srv, t_ns, 0.0f, 1.5f, 500.0f, false);
        bool d3 = true, ib3 = true;
        srv.PickFusedAuxLuxLocked(t_ns, &out, &src, nullptr, nullptr, &d3, &ib3);
        TCHECK(!d3 && !ib3 && out == 0.0f, "T9c rear handover exits cleanly below 2.0 lux");
    }
}

struct TsanArg {
    SensorBridgeServer *srv;
    std::atomic<bool> *stop;
    int tid;
};

void *TsanWorker(void *p)
{
    auto *a = static_cast<TsanArg *>(p);
    Event2_1Abi evs[3] {};
    for (int i = 0; i < 120 && !a->stop->load(std::memory_order_acquire); ++i) {
        evs[0].sensorHandle = 200;
        evs[0].sensorType = kXrTypeLightBoled;
        evs[0].timestamp = 1000000000LL + i * 10000000LL;
        float bo = (i % 3 == 0) ? 1200.0f : ((i % 3 == 1) ? 44000.0f : 500000.0f);
        std::memcpy(evs[0].payload, &bo, sizeof(bo));

        evs[1].sensorHandle = 140;
        evs[1].sensorType = kXrTypeBackLight;
        evs[1].timestamp = evs[0].timestamp;
        float bk = 18.5f + static_cast<float>(a->tid);
        std::memcpy(evs[1].payload, &bk, sizeof(bk));

        evs[2].sensorHandle = 88;
        evs[2].sensorType = kXrTypeLightStrm;
        evs[2].timestamp = evs[0].timestamp;
        float st = (a->tid % 2 == 0) ? 0.0f : 100.0f;
        std::memcpy(evs[2].payload, &st, sizeof(st));

        Libcxx1VectorSpan span {evs, evs + 3, evs + 3};
        a->srv->HandleSubHalEvents(&span);
    }
    return nullptr;
}

/* T10: NaN/Inf/negative, missing sysfs, torch exclusion, monotonicity, clock jump, warmup defer, TSan */
void TestEdgeCasesAndConcurrency(const TestEnv &env)
{
    const float qnan = std::numeric_limits<float>::quiet_NaN();
    const float pinf = std::numeric_limits<float>::infinity();
    const float ninf = -std::numeric_limits<float>::infinity();

    /* Monotonicity of floor and compensated lux */
    float prev_f = 0.0f;
    for (int i = 0; i <= 100; ++i) {
        float b = static_cast<float>(i) / 100.0f;
        float f = SensorBridgeServer::ComputeBoledOledFloor(b);
        TCHECK(std::isfinite(f) && f >= prev_f, "T10 floor monotonic in bri_norm");
        prev_f = f;
    }
    TCHECK(SensorBridgeServer::ComputeBoledOledFloor(qnan) == kBoledBoostStartLux, "T10 NaN bri conservative");
    TCHECK(SensorBridgeServer::ComputeBoledOledFloor(pinf) == kBoledBoostStartLux, "T10 +Inf bri conservative");
    TCHECK(SensorBridgeServer::ComputeBoledOledFloor(-5.0f) == kBoledFloorDarkMin, "T10 negative bri clamped");

    float prev_l = 0.0f;
    for (float r = 0.0f; r <= 800000.0f; r += 8000.0f) {
        float l = SensorBridgeServer::ComputeOledCompensatedBoledLux(r, 0.5f);
        TCHECK(std::isfinite(l) && l >= prev_l, "T10 compensated lux monotonic in raw");
        prev_l = l;
    }
    TCHECK(SensorBridgeServer::ComputeOledCompensatedBoledLux(qnan, 0.5f) == 0.0f, "T10 NaN boled safe");
    TCHECK(SensorBridgeServer::ComputeOledCompensatedBoledLux(ninf, 0.5f) == 0.0f, "T10 -Inf boled safe");

    /* Direct NaN/Inf/negative injection into PickFusedAuxLuxLocked + backward clock */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t_ns = 10000000000LL;
        srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = qnan;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t_ns;
        srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = pinf;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t_ns;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src) && std::isfinite(out) && out >= 0.0f,
               "T10 NaN/Inf payload produces finite non-negative output");

        /* Backward clock regression safety */
        srv.als_aux_.occl_enter_cand_mono_ns = t_ns + 5000000000LL;
        srv.als_aux_.boled_boost_cand_mono_ns = t_ns + 5000000000LL;
        FeedSamples(srv, t_ns - 1000000000LL, 0.0f, 15.0f, 90000.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t_ns - 1000000000LL, &out, &src) && std::isfinite(out),
               "T10 backward clock handled without underflow or premature latch");
        TCHECK(!srv.als_aux_.boled_boost_latched, "T10 backward clock resets boost candidate");
    }

    /* Missing backlight sysfs -> conservative 56k floor */
    {
        std::string miss = env.dir + "/nonexistent_bri";
        ::setenv("DIJUN_BACKLIGHT_PATH", miss.c_str(), 1);
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t_ns = 10000000000LL;
        FeedSamples(srv, t_ns, 0.0f, 19.0f, 44800.0f, false);
        float out = -1.0f; const AlsAuxChannel *src = nullptr; bool b = true;
        const bool ok_miss = srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b);
        ::setenv("DIJUN_BACKLIGHT_PATH", env.bri_path.c_str(), 1);
        TCHECK(ok_miss && !b && out == 0.0f,
               "T10 missing backlight sysfs falls back conservatively to 56k ceiling without indoor rear lift");
    }

    /* Rear torch active -> hard-suppresses rear BackLight AND LightBoled boost */
    {
        (void)WriteFileStr(env.torch_state_path, "1\n");
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        srv.als_aux_.has_emitted = true;
        srv.als_aux_.last_emitted_lux = 12.0f;
        int64_t t_ns = 10000000000LL;
        FeedSamples(srv, t_ns, 0.0f, 5000.0f, 500000.0f, false);
        float out = -1.0f; const AlsAuxChannel *src = nullptr; bool b = true, d = true;
        TCHECK(srv.PickFusedAuxLuxLocked(t_ns, &out, &src, &b, nullptr, &d), "T10 torch pick ok");
        TCHECK(!b && !d && out <= 12.1f, "T10 rear torch suppresses both back and boled spikes");
        (void)WriteFileStr(env.torch_state_path, "0\n");
    }

    /* !have_front 500ms warmup defer prevents transient 0.0 before rear BackLight arrives
     * (covers real silicon Boot 1 411ms & Boot 2 397ms hot-replay BackLight latency). */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t0 = 10000000000LL;
        srv.als_aux_.enable_mono_ns = t0;
        srv.als_aux_.aux_activate_mono_ns = t0;
        srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = 1800.0f;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t0 + 40000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        TCHECK(!srv.PickFusedAuxLuxLocked(t0 + 40000000LL, &out, &src),
               "T10 defers 0.0 emission for indoor LightBoled at +40ms awaiting BackLight");
        TCHECK(!srv.PickFusedAuxLuxLocked(t0 + 420000000LL, &out, &src),
               "T10 keeps deferring at +420ms (covers real 397..412ms cold-boot BackLight)");
        TCHECK(srv.PickFusedAuxLuxLocked(t0 + 550000000LL, &out, &src) && out == 0.0f,
               "T10 emits 0.0 after 500ms warmup if truly no BackLight arrived");

        /* Cold-boot hot-replay delay (Boot 2 L288=32.656s, L373=33.001s, L375=33.140s, L378=33.398s) */
        SensorBridgeServer srv2(cfg);
        SetupAuxChannels(srv2);
        srv2.als_aux_.enable_mono_ns = 32656348000LL;
        srv2.als_aux_.aux_activate_mono_ns = 33001525000LL;
        srv2.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_lux = 1640.1f;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = 33139927000LL;
        TCHECK(!srv2.PickFusedAuxLuxLocked(33139927000LL, &out, &src),
               "T10 Boot 2 L375 defers relative to aux_activate_mono_ns (not stale enable_mono_ns)");
        srv2.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_lux = 14.0f;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = 33398273000LL;
        TCHECK(srv2.PickFusedAuxLuxLocked(33398273000LL, &out, &src) && out == 0.0f,
               "T10 Boot 2 L378 !have_front holds 14.0 lux during 150ms entry debounce");
        srv2.als_aux_.channels[kAuxSlotBackLight].last_lux = 35.0f;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = 33498273000LL;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = 33498273000LL;
        TCHECK(srv2.PickFusedAuxLuxLocked(33498273000LL, &out, &src) && out == 0.0f,
               "T10 Boot 2 !have_front still holds at +100ms (<150ms debounce)");
        srv2.als_aux_.channels[kAuxSlotBackLight].last_lux = 400.0f;
        srv2.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = 33560000000LL;
        srv2.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = 33560000000LL;
        TCHECK(srv2.PickFusedAuxLuxLocked(33560000000LL, &out, &src) && std::fabs(out - 400.0f) < 0.05f,
               "T10 Boot 2 !have_front emits rear fallback cleanly after 150ms debounce");
    }

    /* Log-domain smoothing monotonicity (17.14 -> 20000 -> 17.14) */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.50f);
        int64_t t_ns = 10000000000LL;
        FeedSamples(srv, t_ns, 12.0f, 17.3f, 5000.0f, false); /* CalibrateFrontUnderDisplayLux(12.0) = 17.1425 */
        struct dijun_sensor_event_wire ev {};
        TCHECK(srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev) && std::fabs(ev.values[0] - 17.1425f) < 0.1f,
               "T10 smooth initial emit 17.14");
        float prev = ev.values[0];
        for (int i = 0; i < 12; ++i) {
            t_ns += 60000000LL;
            FeedSamples(srv, t_ns, 12.0f, 17.3f, 500000.0f, false);
            if (srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev)) {
                TCHECK(ev.values[0] >= prev - 0.01f && ev.values[0] < 36000.0f,
                       "T10 upward log smooth strictly monotonic without overshoot");
                prev = ev.values[0];
            }
        }
        TCHECK(prev > 18000.0f, "T10 upward smooth converged to flashlight target");
        for (int i = 0; i < 40; ++i) {
            t_ns += 60000000LL;
            FeedSamples(srv, t_ns, 12.0f, 17.3f, 5000.0f, false);
            if (srv.MaybeBuildAuxFusedAlsLocked(t_ns, t_ns, t_ns, &ev)) {
                TCHECK(ev.values[0] <= prev + 0.01f && ev.values[0] >= 17.0f,
                       "T10 downward log smooth strictly monotonic without undershoot");
                prev = ev.values[0];
            }
        }
        TCHECK(std::fabs(prev - 17.1425f) < 0.5f, "T10 downward smooth returned cleanly to 17.14 lux");
    }

    /* Multi-threaded TSan concurrency stress via HandleSubHalEvents */
    {
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.50f);
        std::atomic<bool> stop {false};
        pthread_t th[4] {};
        TsanArg args[4] {};
        for (int i = 0; i < 4; ++i) {
            args[i] = {&srv, &stop, i};
            TCHECK(::pthread_create(&th[i], nullptr, TsanWorker, &args[i]) == 0, "T10 spawn tsan worker");
        }
        for (int i = 0; i < 4; ++i) {
            (void)::pthread_join(th[i], nullptr);
        }
        TCHECK(std::isfinite(srv.als_aux_.last_emitted_lux) && srv.als_aux_.last_emitted_lux >= 0.0f,
               "T10 concurrent HandleSubHalEvents stayed race-free and finite");
    }

    /* ALS disable/re-enable cleanly resets all R3 latch/debounce/baseline fields */
    {
        int sp[2] = {-1, -1};
        TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
               "T10 socketpair for toggle reset");
        BridgeConfig cfg {};
        cfg.sock_path = env.sock_path.c_str();
        cfg.requested_backend = 1;
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        decltype(srv.clients_)::value_type cc {};
        cc.fd = sp[0];
        cc.subscribed = true;
        srv.clients_.push_back(cc);
        srv.als_aux_.aux_activate_mono_ns = 99999LL;
        srv.als_aux_.occl_latched = true;
        srv.als_aux_.occl_entered_by_prox = true;
        srv.als_aux_.boled_boost_latched = true;
        srv.als_aux_.boled_cross_confirmed_latched = true;
        srv.als_aux_.back_handover_latched = true;
        srv.als_aux_.front_cal_baseline_lux = 123.0f;
        srv.als_aux_.back_cal_baseline_lux = 45.0f;
        srv.als_aux_.occl_enter_back_lux = 12.0f;
        srv.als_aux_.boled_baseline_lux = 9999.0f;
        srv.als_aux_.boled_baseline_bri_norm = 0.7f;
        srv.als_aux_.backlight_anchor_mono_ns = 44444LL;
        srv.als_aux_.occl_enter_cand_mono_ns = 12345LL;
        srv.als_aux_.occl_exit_cand_mono_ns = 67890LL;
        srv.als_aux_.boled_boost_cand_mono_ns = 55555LL;
        srv.als_aux_.backlight_drop_mono_ns = 77777LL;
        srv.als_aux_.backlight_rise_mono_ns = 88888LL;

        struct dijun_sc_hdr24 hdr {};
        hdr.magic = DIJUN_SC_WIRE_MAGIC;
        hdr.version = DIJUN_SC_WIRE_VERSION;
        hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
        hdr.opcode = DIJUN_SENSOR_OP_ENABLE;
        hdr.seq_id = 1u;
        hdr.payload_len = sizeof(struct dijun_sensor_enable_req);
        struct dijun_sensor_enable_req req {};
        req.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
        req.enable = 0;
        srv.ProcessCommand(sp[0], hdr, reinterpret_cast<const uint8_t *>(&req), sizeof(req));
        TCHECK(!srv.als_aux_.occl_latched && !srv.als_aux_.occl_entered_by_prox &&
                   !srv.als_aux_.boled_boost_latched && !srv.als_aux_.boled_cross_confirmed_latched &&
                   !srv.als_aux_.back_handover_latched &&
                   srv.als_aux_.aux_activate_mono_ns == 0LL &&
                   srv.als_aux_.front_cal_baseline_lux == 0.0f &&
                   srv.als_aux_.back_cal_baseline_lux == 0.0f &&
                   srv.als_aux_.occl_enter_back_lux == 0.0f &&
                   srv.als_aux_.boled_baseline_lux == 0.0f &&
                   srv.als_aux_.boled_baseline_bri_norm < 0.0f &&
                   srv.als_aux_.backlight_anchor_mono_ns == 0LL &&
                   srv.als_aux_.occl_enter_cand_mono_ns == 0LL &&
                   srv.als_aux_.occl_exit_cand_mono_ns == 0LL &&
                   srv.als_aux_.boled_boost_cand_mono_ns == 0LL &&
                   srv.als_aux_.backlight_drop_mono_ns == 0LL &&
                   srv.als_aux_.backlight_rise_mono_ns == 0LL,
               "T10 ALS disable resets all R3 latch/debounce/baseline fields");
        srv.clients_.clear();
        ::close(sp[0]);
        ::close(sp[1]);
    }
}

/* T11: Adversarial review regressions (deadlock, smooth ramps, prox debounce, hysteresis honesty,
 *      low-bri 76k..100k flashlight gain, lights-off asymmetry, opt->prox upgrade, dim-room exit,
 *      stale BackLightStrm max, cross-confirm hysteresis, COLOR(14) exemption, 1Hz rear gap). */
void TestAdversarialReviewRegressions(const TestEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;

    /* 11a: PackSubHalEventLocked must NOT self-deadlock when TYPE_LIGHT(5) triggers opt_prox emit */
    {
        int sp[2] = {-1, -1};
        TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
               "T11a socketpair");
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        decltype(srv.clients_)::value_type cc {};
        cc.fd = sp[0];
        cc.subscribed = true;
        srv.clients_.push_back(cc);
        int64_t now = NowNs(CLOCK_MONOTONIC);
        srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = 50.0f;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = now;
        srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 15.0f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = now;
        srv.als_aux_.hw_prox_has_event = false;
        srv.als_aux_.prox_initialized = false;
        Event2_1Abi ev {};
        ev.sensorHandle = 20;
        ev.sensorType = 5;
        ev.timestamp = now;
        float lux = 0.0f;
        std::memcpy(ev.payload, &lux, sizeof(lux));
        Libcxx1VectorSpan span {&ev, &ev + 1, &ev + 1};
        srv.HandleSubHalEvents(&span);
        TCHECK(srv.als_aux_.prox_initialized && srv.als_aux_.opt_prox_near,
               "T11a TYPE_LIGHT optical proximity emitted without recursive mu_ deadlock");
        uint8_t rx[256] {};
        ssize_t n = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
        TCHECK(n > static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24)),
               "T11a deferred PROXIMITY frame delivered to client after releasing mu_");
        srv.clients_.clear();
        ::close(sp[0]);
        ::close(sp[1]);
    }

    /* 11b: Smooth backlight dimming & brightening ramps (<0.05/step) caught cumulatively + rescaled */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 10000000000LL;
        env.SetBriNorm(1.0f);
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        for (int i = 0; i < 6; ++i) {
            t += 50000000LL;
            FeedSamples(srv, t, 100.0f, 2.0f, 28000.0f, true);
            srv.PickFusedAuxLuxLocked(t, &out, &src);
        }
        int drop_updates = 0;
        int64_t prev_drop = 0LL;
        for (int i = 1; i <= 34; ++i) {
            t += 50000000LL;
            float bn = 1.0f - static_cast<float>(i) * 0.025f;
            env.SetBriNorm(bn);
            FeedSamples(srv, t, 5.0f, 2.0f, bn * 28000.0f, true);
            srv.PickFusedAuxLuxLocked(t, &out, &src);
            if (srv.als_aux_.backlight_drop_mono_ns > prev_drop) {
                ++drop_updates;
                prev_drop = srv.als_aux_.backlight_drop_mono_ns;
            }
            TCHECK(!srv.als_aux_.occl_latched, "T11b smooth dimming ramp suppresses false optical occl");
        }
        TCHECK(drop_updates >= 10, "T11b cumulative dimming ramp updates backlight_drop_mono_ns");
        TCHECK(srv.als_aux_.boled_baseline_lux < 6000.0f,
               "T11b cumulative ramp rescales boled_baseline_lux proportionally");

        /* Smooth brightening ramp while optically occluded must NOT falsely unlock via palm reflection */
        SensorBridgeServer srv2(cfg);
        SetupAuxChannels(srv2);
        t = 10000000000LL;
        env.SetBriNorm(0.20f);
        for (int i = 0; i < 6; ++i) {
            t += 100000000LL;
            FeedSamples(srv2, t, 120.0f, 2.0f, 6000.0f, true);
            srv2.PickFusedAuxLuxLocked(t, &out, &src);
        }
        t += 100000000LL;
        FeedSamples(srv2, t, 1.0f, 2.0f, 200.0f, true);
        srv2.PickFusedAuxLuxLocked(t, &out, &src);
        t += 450000000LL;
        FeedSamples(srv2, t, 1.0f, 2.0f, 200.0f, true);
        srv2.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(srv2.als_aux_.occl_latched, "T11b setup latched optical occlusion");
        for (int i = 1; i <= 15; ++i) {
            t += 50000000LL;
            env.SetBriNorm(0.20f + static_cast<float>(i) * 0.04f);
            FeedSamples(srv2, t, 1.0f, 2.0f, 200.0f + static_cast<float>(i) * 260.0f, true);
            srv2.PickFusedAuxLuxLocked(t, &out, &src);
        }
        TCHECK(srv2.als_aux_.backlight_rise_mono_ns > 0LL && srv2.als_aux_.occl_latched,
               "T11b smooth brightening ramp sets rise_mono_ns and blocks palm-reflection false unlock");
    }

    /* 11c: Decaying backlight peak hold preserves secondary peak without cliff */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t0 = 10000000000LL;
        float e0 = srv.UpdateBacklightTrackLocked(1.0f, true, t0);
        float e1 = srv.UpdateBacklightTrackLocked(0.20f, true, t0 + 200000000LL);
        float e2 = srv.UpdateBacklightTrackLocked(0.85f, true, t0 + 300000000LL);
        float e3 = srv.UpdateBacklightTrackLocked(0.10f, true, t0 + 360000000LL);
        TCHECK(std::fabs(e0 - 1.0f) < 0.01f && e1 > 0.35f && std::fabs(e2 - 0.85f) < 0.01f && e3 > 0.65f,
               "T11c secondary 0.85 peak held continuously at +60ms (no cliff to 0.10)");
    }

    /* 11d: Transient <100ms HW prox glitch must NOT zero stalled-front strong BackLight handover */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.20f);
        int64_t t = 10000000000LL;
        FeedSamples(srv, t, 0.0f, 400.0f, 2000.0f, false);
        float out = -1.0f; const AlsAuxChannel *src = nullptr; bool o = false, d = false;
        (void)srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, &o, &d);
        t += 220000000LL; /* >= 200ms strong-backlight debounce */
        FeedSamples(srv, t, 0.0f, 400.0f, 2000.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, &o, &d) && std::fabs(out - 400.0f) < 0.05f,
               "T11d initial stalled-front strong BackLight = 400.0");
        srv.als_aux_.hw_prox_has_event = true;
        srv.als_aux_.hw_prox_near = true;
        srv.als_aux_.prox_near = true;
        t += 10000000LL; /* 10ms < 100ms debounce */
        FeedSamples(srv, t, 0.0f, 400.0f, 2000.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, &o, &d) &&
                   !srv.als_aux_.occl_latched && d && std::fabs(out - 400.0f) < 0.05f,
               "T11d 10ms prox glitch keeps steady 400.0 lux during debounce");
        TCHECK(srv.HasPendingAlsDebounceLocked(t), "T11d pending debounce schedules timer wakeup");
        t += 120000000LL; /* >= 100ms -> now latches */
        FeedSamples(srv, t, 0.0f, 400.0f, 2000.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, nullptr, &o, &d) &&
                   srv.als_aux_.occl_latched && o && out == 0.0f,
               "T11d sustained >=100ms prox cleanly latches dark 0.0 lux");
    }

    /* 11e: Honest boost flag inside hysteresis, low-bri 76k..100k flashlight responsiveness, back=400 hysteresis */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.10f); /* oled_floor = 7,400 */
        int64_t t = 10000000000LL;
        FeedSamples(srv, t, 0.0f, 0.5f, 80000.0f, false);
        float out = -1.0f; const AlsAuxChannel *src = nullptr; bool b = false;
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b);
        t += 150000000LL;
        FeedSamples(srv, t, 0.0f, 0.5f, 80000.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b);
        TCHECK(b && out > 1000.0f,
               "T11e low-bri 80k real flashlight produces strong responsive lift (>1000 lux, was 25 lux)");

        /* Drop to exact hysteresis exit floor 66,000 -> boost flag MUST be false;
         * R4-A3 DBV-compensated indoor LightBoled seamlessly bridges 66,000 raw (>5,100 floor)
         * without a cliff drop to 0.0 lux! */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 15.0f, 66000.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b);
        TCHECK(!b && out > 1000.0f,
               "T11e 66k edge sets boost=0 while DBV-compensated LightBoled smoothly bridges without cliff");

        /* Drop into mid-hysteresis 70,000 from 130,000 -> smooth genuine positive boost */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 15.0f, 130000.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b);
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 15.0f, 70000.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b);
        TCHECK(b && out > 50.0f && std::strcmp(src->label, "LightBoled") == 0,
               "T11e 70k inside [66k..76k] hysteresis yields smooth genuine LightBoled output");

        /* Cross-confirmed back=400 hysteresis prevents cliff on 405 <-> 395 jitter */
        SensorBridgeServer srv2(cfg);
        SetupAuxChannels(srv2);
        env.SetBriNorm(1.0f);
        t = 10000000000LL;
        FeedSamples(srv2, t, 0.0f, 405.0f, 70000.0f, false);
        srv2.PickFusedAuxLuxLocked(t, &out, &src, &b);
        t += 200000000LL;
        FeedSamples(srv2, t, 0.0f, 405.0f, 70000.0f, false);
        float o_hi = 0.0f, o_lo = 0.0f; bool b_hi = false, b_lo = false;
        srv2.PickFusedAuxLuxLocked(t, &o_hi, &src, &b_hi);
        t += 50000000LL;
        FeedSamples(srv2, t, 0.0f, 395.0f, 70000.0f, false);
        srv2.PickFusedAuxLuxLocked(t, &o_lo, &src, &b_lo);
        TCHECK(b_hi && b_lo && std::fabs(o_hi - o_lo) < 0.05f,
               "T11e back 405<->395 jitter causes zero cliff inside [300..400] hysteresis");

        /* Closed-loop bright room + direct flashlight verifies strictly negative OLED feedback */
        SensorBridgeServer srv3(cfg);
        SetupAuxChannels(srv3);
        float bri = 0.15f;
        t = 10000000000LL;
        float first_boost = 0.0f, last_boost = 0.0f;
        for (int i = 0; i < 40; ++i) {
            t += 100000000LL;
            env.SetBriNorm(bri);
            const float sim_boled = 45000.0f * bri + 90000.0f; /* fixed 90k external + white OLED */
            FeedSamples(srv3, t, 0.0f, 500.0f, sim_boled, false);
            srv3.PickFusedAuxLuxLocked(t, &out, &src, &b);
            if (i == 2) first_boost = out;
            last_boost = out;
            float tgt = 0.05f + 0.95f * std::fmin(1.0f, std::log1p(out) / std::log1p(15000.0f));
            bri = bri * 0.6f + tgt * 0.4f;
        }
        TCHECK(last_boost <= first_boost + 1.0f && last_boost < 4500.0f,
               "T11e closed-loop oled_floor subtraction under active boost is strictly negative feedback");
    }

    /* 11f: Room lights turned off (front & back drop together) must NOT falsely latch occlusion */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.20f);
        int64_t t = 10000000000LL;
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        for (int i = 0; i < 6; ++i) {
            t += 100000000LL;
            FeedSamples(srv, t, 120.0f, 100.0f, 6000.0f, true);
            srv.PickFusedAuxLuxLocked(t, &out, &src);
        }
        t += 100000000LL;
        FeedSamples(srv, t, 1.0f, 1.0f, 200.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 500000000LL;
        FeedSamples(srv, t, 1.0f, 1.0f, 200.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(!srv.als_aux_.occl_latched, "T11f simultaneous room lights-off never latches occl");
        t += 500000000LL;
        FeedSamples(srv, t, 8.0f, 8.0f, 500.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(std::fabs(out - CalibrateFrontUnderDisplayLux(8.0f)) < 0.1f,
               "T11f bedside 8 lux lamp after lights-off is NOT crushed to 0.50 lux");
    }

    /* 11g: Optical occlusion upgraded to HW prox unlocks cleanly + no dim-room re-lock; rear surge unlocks */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.20f);
        int64_t t = 10000000000LL;
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        for (int i = 0; i < 6; ++i) {
            t += 100000000LL;
            FeedSamples(srv, t, 120.0f, 2.0f, 6000.0f, true);
            srv.PickFusedAuxLuxLocked(t, &out, &src);
        }
        t += 100000000LL; FeedSamples(srv, t, 1.0f, 2.0f, 200.0f, true); srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 500000000LL; FeedSamples(srv, t, 1.0f, 2.0f, 200.0f, true); srv.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(srv.als_aux_.occl_latched && !srv.als_aux_.occl_entered_by_prox, "T11g optical latched");
        srv.als_aux_.hw_prox_has_event = true;
        srv.als_aux_.hw_prox_near = true;
        srv.als_aux_.prox_near = true;
        t += 200000000LL; FeedSamples(srv, t, 1.0f, 2.0f, 200.0f, true); srv.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(srv.als_aux_.occl_entered_by_prox, "T11g upgraded to HW proximity ownership");
        srv.als_aux_.hw_prox_near = false;
        srv.als_aux_.prox_near = false;
        for (int i = 0; i < 8; ++i) {
            t += 100000000LL;
            FeedSamples(srv, t, 8.0f, 20.0f, 1500.0f, true);
            srv.PickFusedAuxLuxLocked(t, &out, &src);
        }
        TCHECK(!srv.als_aux_.occl_latched &&
                   std::fabs(out - CalibrateFrontUnderDisplayLux(8.0f)) < 0.1f,
               "T11g pocket exit into dim room unlocks and does NOT re-lock on stale 120 lux baseline");

        /* Rear ambient room-light surge unlocks optical occlusion when front stalled at 0 */
        SensorBridgeServer srv2(cfg);
        SetupAuxChannels(srv2);
        env.SetBriNorm(0.20f);
        t = 10000000000LL;
        for (int i = 0; i < 6; ++i) {
            t += 100000000LL;
            FeedSamples(srv2, t, 120.0f, 2.0f, 6000.0f, true);
            srv2.PickFusedAuxLuxLocked(t, &out, &src);
        }
        t += 100000000LL; FeedSamples(srv2, t, 0.0f, 2.0f, 200.0f, true); srv2.PickFusedAuxLuxLocked(t, &out, &src);
        t += 500000000LL; FeedSamples(srv2, t, 0.0f, 2.0f, 200.0f, true); srv2.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(srv2.als_aux_.occl_latched, "T11g-2 optical latched");
        /* Indoor 150 lux does NOT falsely unlock stalled-front optical occlusion; genuine strong 500 lux does */
        t += 2500000000LL; FeedSamples(srv2, t, 0.0f, 150.0f, 1000.0f, true); srv2.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(srv2.als_aux_.occl_latched && out == 0.0f,
               "T11g-2 indoor 150 lux does NOT falsely unlock stalled-front optical occlusion");
        t += 100000000LL; FeedSamples(srv2, t, 0.0f, 500.0f, 1000.0f, true); srv2.PickFusedAuxLuxLocked(t, &out, &src);
        t += 250000000LL; FeedSamples(srv2, t, 0.0f, 500.0f, 1000.0f, true); srv2.PickFusedAuxLuxLocked(t, &out, &src);
        TCHECK(!srv2.als_aux_.occl_latched && std::fabs(out - 500.0f) < 0.1f,
               "T11g-2 genuine strong 500 lux rear surge unlocks stalled-front optical occlusion");
    }

    /* 11h: Fresher on-change BackLight darkening overrides stale 1Hz BackLightStrm + realistic 1Hz gap */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.20f);
        int64_t t = 10000000000LL;
        FeedSamples(srv, t, 0.0f, 2000.0f, 1500.0f, false);
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 250000000LL;
        FeedSamples(srv, t, 0.0f, 2000.0f, 1500.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && std::fabs(out - 2000.0f) < 0.5f,
               "T11h initial 2000 lux latches strong rear handover after debounce");
        t += 300000000LL;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 6.5f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && std::fabs(out - 6.5f) < 0.05f,
               "T11h fresher on-change BackLight (6.5) overrides 300ms-older BackLightStrm (2000.0) cleanly");
        t += 100000000LL;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 1.5f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src) && out == 0.0f,
               "T11h fresher BackLight (1.5 < 2.0) exits rear handover cleanly to dark 0.0");

        /* Re-latch genuine strong backlight (500 lux) and verify independent 1Hz BackLightStrm cadence: zero dropouts */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 500.0f, 1500.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src);
        t += 250000000LL;
        FeedSamples(srv, t, 0.0f, 500.0f, 1500.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src);
        for (int step = 1; step <= 25; ++step) {
            t += 100000000LL;
            srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = (step % 2 == 0) ? 800.0f : 32000.0f;
            srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
            srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t;
            if (step % 10 == 0) {
                srv.als_aux_.channels[kAuxSlotBackLightStrm].last_lux = 500.0f;
                srv.als_aux_.channels[kAuxSlotBackLightStrm].last_mono_ns = t;
            }
            bool b = false, o = false, d = false;
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && !b && !o && d && out >= 499.0f,
                   "T11h steady strong-backlight handover across realistic 1.0s rear ALS update intervals");
        }
    }

    /* 11i: COLOR(14) ResolveBackLuxForColorLocked respects bright_direct_exempt without rear spoofing */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 10000000000LL;
        srv.als_aux_.hw_prox_has_event = true;
        srv.als_aux_.hw_prox_near = true;
        srv.als_aux_.prox_near = true;
        FeedSamples(srv, t, 250.0f, 5000.0f, 10000.0f, true);
        float cback = srv.ResolveBackLuxForColorLocked(t, 250.0f);
        TCHECK(cback > 700.0f, "T11i live front 250 lux exempts COLOR(14) backLux under prox=1");

        /* Cached front_lux=250 with actual front_cal=0 & boled=1000 (pocketed!) must NOT exempt */
        FeedSamples(srv, t + 100000000LL, 0.0f, 5000.0f, 1000.0f, true);
        float cback_pocket = srv.ResolveBackLuxForColorLocked(t + 100000000LL, 250.0f);
        TCHECK(std::fabs(cback_pocket - 250.0f) < 0.05f,
               "T11i pocketed prox=1 with front_cal=0 does NOT spoof COLOR(14) exemption");
    }
}

/* T12: R3.3-C (#394 Issues 3B & 3A) hand-cover extreme dark lux, post-alive falling edge,
 *      COLOR(14) dark cover non-lift, and brightness JSON config schema validation. */
void TestIssue3bHandCoverAndBrightnessJsonConfigs(const TestEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    env.SetBriNorm(0.05f);

    /* 12a: Exact #394 dark-room replay (LightStrm=0.00, BackLight=0.20..0.40, prox_near=0) */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 10000000000LL;
        for (float bk : {0.20f, 0.25f, 0.30f, 0.35f, 0.40f, 1.50f}) {
            t += 100000000LL;
            FeedSamples(srv, t, 0.0f, bk, 500.0f, false);
            float out = -1.0f; const AlsAuxChannel *src = nullptr;
            bool b = true, o = true, d = true;
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d), "T12a pick ok");
            TCHECK(out == 0.0f && !b && !d, "T12a dark-room hand cover outputs exact 0.00 lux without rear lift");
        }
    }

    /* 12b: Working front ALS covered by hand in dim indoor room (12 -> 0 lux, rear stays 10..20 lux, prox=0) */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 20000000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        bool b = false, o = false, d = false;
        /* Front ALS alive at 12 lux for 500ms */
        for (int i = 0; i < 5; ++i) {
            t += 100000000LL;
            FeedSamples(srv, t, 12.0f, 10.0f, 1200.0f, true);
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && out > 5.0f, "T12b front alive");
        }
        /* Hand covers front ALS without triggering prox -> LightStrm drops to 0.00 & boled drops 1200->350;
         * sustain optical cover across 400ms debounce -> latches occl_latched and blocks rear lift! */
        for (int c = 0; c < 6; ++c) {
            t += 100000000LL;
            FeedSamples(srv, t, 0.0f, 10.0f, 350.0f, true);
            (void)srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        }
        t += 2100000000LL;
        for (float bk : {10.0f, 15.0f, 25.0f, 41.2f, 200.0f}) {
            t += 250000000LL;
            FeedSamples(srv, t, 0.0f, bk, 350.0f, true);
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d), "T12b hand cover pick ok");
            TCHECK(out == 0.0f && !d && srv.als_aux_.occl_latched,
                   "T12b sustained optical hand cover stays exact 0.00 lux (no rear lift < 350 lux)");
        }
        /* Genuine strong backlight (>= 350 lux, past 200ms debounce) -> engages rear assist cleanly */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 450.0f, 1200.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        t += 250000000LL;
        FeedSamples(srv, t, 0.0f, 450.0f, 1200.0f, true);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && d && std::fabs(out - 450.0f) < 0.1f,
               "T12b genuine strong backlight 450 lux engages rear handover cleanly");
        /* R4-A3 + R4P8-S1 hysteresis keeps indoor handover latched at 2.4 lux (>= 2.0 lux, !strong-backlight),
         * and exits cleanly below 2.0 lux (e.g. 1.5 lux). */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 2.4f, 1200.0f, true);
        bool ib_hold = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d, &ib_hold) && ib_hold && !d,
               "T12b post-alive handover stays latched inside [2.0..3.0] hysteresis without strong-backlight flag");
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 1.5f, 1200.0f, true);
        bool ib_exit = true;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d, &ib_exit) && !d && !ib_exit && out == 0.0f,
               "T12b post-alive handover exits cleanly below 2.0 lux");
    }

    /* 12c: ComputeStrongBacklightAssist rejects < 350 lux (eliminates indoor 9..41/300 lux lift) */
    {
        bool a1 = true, a2 = true, a3 = true, a4 = false;
        float f1 = ComputeStrongBacklightAssist(0.0f, 0.35f, false, kDualAlsBackAssistGain, &a1);
        float f2 = ComputeStrongBacklightAssist(1.64f, 41.2f, false, kDualAlsBackAssistGain, &a2);
        float f3 = ComputeStrongBacklightAssist(10.0f, 300.0f, false, kDualAlsBackAssistGain, &a3);
        float f4 = ComputeStrongBacklightAssist(50.0f, 800.0f, false, kDualAlsBackAssistGain, &a4);
        TCHECK(f1 == 0.0f && !a1 && std::fabs(f2 - 1.64f) < 1e-4f && !a2 &&
                   std::fabs(f3 - 10.0f) < 1e-4f && !a3 && f4 > 50.0f && a4,
               "T12c ComputeStrongBacklightAssist blocks <350 lux indoor scatter and lifts true 800/50 backlight");
    }

    /* 12d: COLOR(14) ResolveBackLuxForColorLocked under dark cover does NOT lift values[10] */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 30000000000LL;
        srv.als_aux_.occl_latched = true;
        FeedSamples(srv, t, 0.0f, 0.35f, 300.0f, false);
        float cback = srv.ResolveBackLuxForColorLocked(t, 0.0f);
        TCHECK(cback == 0.0f, "T12d COLOR(14) ResolveBackLuxForColorLocked stays 0.0f under dark cover");
    }

    /* 12e: Validate R3.3-C brightness JSON configs (Issue 3A & 3B) when config dir provided */
    const char *cfg_dir = ::getenv("DIJUN_BRIGHTNESS_CFG_DIR");
    if (cfg_dir != nullptr && cfg_dir[0] != '\0') {
        auto read_all = [](const std::string &path) -> std::string {
            int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0) return {};
            std::string s;
            char b[4096];
            for (;;) {
                ssize_t n = ::read(fd, b, sizeof(b));
                if (n <= 0) break;
                s.append(b, static_cast<size_t>(n));
            }
            ::close(fd);
            return s;
        };
        const std::string bc = read_all(std::string(cfg_dir) + "/brightness_config.json");
        const std::string bo = read_all(std::string(cfg_dir) + "/brightness_optional_config.json");
        const std::string cv = read_all(std::string(cfg_dir) + "/brightness_curve_config.json");
        TCHECK(!bc.empty() && !bo.empty() && !cv.empty(), "T12e all 3 brightness JSON files readable");
        TCHECK(bc.find("\"displayModeData\"") != std::string::npos &&
               bc.find("\"dualScreenOnDislpayModeList\"") != std::string::npos &&
               bc.find("\"foldStatus\"") != std::string::npos &&
               bc.find("\"highPrecisionMinBrightness\": 10") != std::string::npos,
               "T12e brightness_config.json has displayModeData/foldStatus schema & min=10");
        TCHECK(bo.find("\"highPrecisionMinBrightness\": 10") != std::string::npos &&
               bo.find("\"highPrecisionMinBrightnessFac\": 10") != std::string::npos &&
               bo.find("\"darkModeMinBrightness\": 10") != std::string::npos &&
               bo.find("\"ambientSensorIds\"") != std::string::npos &&
               bo.find("\"isFloatStableLuxSupport\"") != std::string::npos &&
               bo.find("\"limitMaxLevel\"") != std::string::npos,
               "T12e brightness_optional_config.json has full parser keys & min=10");
        std::string cv_compact;
        cv_compact.reserve(cv.size());
        for (char c : cv) {
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') cv_compact.push_back(c);
        }
        TCHECK(cv_compact.find("[0,2]") != std::string::npos &&
               cv_compact.find("[0,9]") == std::string::npos &&
               cv_compact.find("[2,18]") == std::string::npos &&
               cv_compact.find("[0,1]") != std::string::npos,
               "T12e brightness_curve_config.json 0 lux target lowered to 2/255, monotonic, floor 1/255");
    }
}

/* T13: R3.5 Track F (#428 #4) LightBoled=759280 spike filter, !have_front 30 lux gate,
 *      dim/cold front_occl hysteresis latch blocking back=3..6 lux, and sunlight non-regression. */
void TestR35TrackFSpikeRejectionFrontOcclAndNoFrontGate(const TestEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    env.SetBriNorm(0.10f);

    /* 13a: Exact #428 LightBoled=759280 single-frame spike rejection (10Hz indoor + 2-sample + sparse) */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 10000000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        bool b = false, o = false, d = false;

        /* 2 normal indoor frames (1521, 2119) followed by 759,280 hardware overflow spike */
        FeedSamples(srv, t, 0.0f, 15.2f, 1521.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && !b, "T13a indoor frame 1");
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 20.7f, 2119.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && !b, "T13a indoor frame 2");
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 20.7f, 759280.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d), "T13a spike frame pick ok");
        TCHECK(!b && out <= 21.0f,
               "T13a 10Hz median-3 rejects isolated LightBoled=759280 spike (no 30,955 lux explosion)");
        /* Next frame repeats 759,280 (double consecutive overflow burst) -> still rejected! */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 20.7f, 759280.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && !b && out <= 21.0f,
               "T13a double consecutive unconfirmed 759280 overflow burst also rejected (R2 hardening)");
        /* Next frame returns to 20,224 -> still zero boost */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 20.7f, 20224.0f, false);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && !b && out <= 21.0f,
               "T13a post-spike recovery frame stays calm");

        /* Sparse isolated single-frame >700k spike (cold start, !cross_confirmed) also blocked */
        SensorBridgeServer srv_sparse(cfg);
        SetupAuxChannels(srv_sparse);
        int64_t ts = 50000000000LL;
        FeedSamples(srv_sparse, ts, 0.0f, 20.7f, 759280.0f, false);
        TCHECK(srv_sparse.PickFusedAuxLuxLocked(ts, &out, &src, &b, &o, &d), "T13a sparse spike pick");
        TCHECK(!b && out <= 21.0f, "T13a sparse unconfirmed 759280 overflow spike rejected on frame 1");

        /* Physical upper clamp on ComputeOledCompensatedBoledLux */
        const float pinf = std::numeric_limits<float>::infinity();
        const float qnan = std::numeric_limits<float>::quiet_NaN();
        TCHECK(SensorBridgeServer::ComputeOledCompensatedBoledLux(50000000.0f, 0.0f) <= kBoledCompensatedMaxLux,
               "T13a ComputeOledCompensatedBoledLux clamps extreme overflow to kBoledCompensatedMaxLux");
        TCHECK(SensorBridgeServer::ComputeOledCompensatedBoledLux(pinf, 0.0f) == 0.0f &&
               SensorBridgeServer::ComputeOledCompensatedBoledLux(qnan, 0.0f) == 0.0f,
               "T13a ComputeOledCompensatedBoledLux rejects +Inf and NaN cleanly");
    }

    /* 13b: R4-A3 !have_front blocks dark wall-bounce (<3.0 lux) and unlocks indoor >=3.0 lux after 150ms */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 20000000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        bool b = false, o = false, d = false;
        /* Never populate primary or LightStrm -> !have_front is strictly true */
        for (float bk : {0.5f, 1.5f, 2.5f, 2.9f}) {
            t += 250000000LL;
            srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
            srv.als_aux_.channels[kAuxSlotBackLight].last_lux = bk;
            srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
            srv.als_aux_.channels[kAuxSlotLightBoled].has_sample = true;
            srv.als_aux_.channels[kAuxSlotLightBoled].last_lux = 500.0f;
            srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d), "T13b !have_front pick ok");
            TCHECK(!d && out == 0.0f,
                   "T13b !have_front strictly blocks dark bounce < 3.0 lux");
        }
        /* Indoor >= 3.0 lux engages after 150ms debounce, [2.0..3.0] holds, <2.0 exits */
        t += 100000000LL;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 45.0f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
        bool ib = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d, &ib) && !d && !ib && out == 0.0f,
               "T13b !have_front holds during 150ms entry debounce");
        t += 180000000LL;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 45.0f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d, &ib) && !d && ib && std::fabs(out - 45.0f) < 0.1f,
               "T13b !have_front unlocks indoor BackLight >= 3.0 lux after 150ms debounce");
        t += 100000000LL;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 2.4f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d, &ib) && !d && ib,
               "T13b !have_front hysteresis holds inside [2.0..3.0] lux");
        t += 100000000LL;
        srv.als_aux_.channels[kAuxSlotBackLight].last_lux = 1.5f;
        srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightBoled].last_mono_ns = t;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d, &ib) && !d && !ib && out == 0.0f,
               "T13b !have_front exits cleanly below 2.0 lux");
    }

    /* 13c: Dim-room & cold-start front_occl debounce hysteresis latch blocking back=3..6/18 lux */
    {
        /* Dim indoor (front=4.41 -> hand cover 0.00, boled=1600 -> 200, prox=0, back=3..12) */
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        int64_t t = 30000000000LL;
        float out = -1.0f; const AlsAuxChannel *src = nullptr;
        bool b = false, o = false, d = false;
        for (int i = 0; i < 6; ++i) {
            t += 100000000LL;
            FeedSamples(srv, t, 4.41f, 5.0f, 1600.0f, true);
            TCHECK(srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d) && !o && out > 4.0f,
                   "T13c dim indoor baseline");
        }
        /* Cover front: 200ms < 400ms must NOT prematurely latch */
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 5.6f, 200.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        TCHECK(!srv.als_aux_.occl_latched && !d && out == 0.0f, "T13c debounce pending at 0ms");
        t += 200000000LL;
        FeedSamples(srv, t, 0.0f, 5.6f, 200.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        TCHECK(!srv.als_aux_.occl_latched && !d && out == 0.0f, "T13c debounce still pending at 200ms");
        /* >= 400ms sustained cover latches front_occl=1 and blocks back=3.0/5.6/12.0 lux */
        t += 250000000LL;
        FeedSamples(srv, t, 0.0f, 5.6f, 200.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        TCHECK(srv.als_aux_.occl_latched && o && !d && out == 0.0f,
               "T13c dim-room front cover latches front_occl=1 after 400ms debounce");
        for (float bk : {3.0f, 5.6f, 12.0f, 22.0f}) {
            t += 100000000LL;
            FeedSamples(srv, t, 0.0f, bk, 200.0f, true);
            srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
            TCHECK(srv.als_aux_.occl_latched && o && !d && out == 0.0f,
                   "T13c front_occl latch blocks back=3..22 lux hijack");
            TCHECK(srv.ResolveBackLuxForColorLocked(t, 0.0f) == 0.0f,
                   "T13c COLOR(14) backLux stays 0.0f while front_occl latched");
        }
        /* Uncover hand -> unlocks cleanly back to dim indoor lux */
        t += 100000000LL;
        FeedSamples(srv, t, 4.41f, 5.0f, 1600.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        t += 200000000LL;
        FeedSamples(srv, t, 4.41f, 5.0f, 1600.0f, true);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        TCHECK(!srv.als_aux_.occl_latched && !o && out > 4.0f,
               "T13c removing hand cleanly unlocks dim-room front_occl");

        /* Cold stalled-front full cover (boled=1500 -> 180) latches front_occl=1 and blocks back=18 */
        SensorBridgeServer srv_cold(cfg);
        SetupAuxChannels(srv_cold);
        int64_t tc = 40000000000LL;
        for (int i = 0; i < 6; ++i) {
            tc += 100000000LL;
            FeedSamples(srv_cold, tc, 0.0f, 16.0f, 1500.0f, false);
            srv_cold.PickFusedAuxLuxLocked(tc, &out, &src, &b, &o, &d);
        }
        tc += 100000000LL;
        FeedSamples(srv_cold, tc, 0.0f, 18.0f, 180.0f, false);
        srv_cold.PickFusedAuxLuxLocked(tc, &out, &src, &b, &o, &d);
        tc += 450000000LL;
        FeedSamples(srv_cold, tc, 0.0f, 18.0f, 180.0f, false);
        srv_cold.PickFusedAuxLuxLocked(tc, &out, &src, &b, &o, &d);
        TCHECK(srv_cold.als_aux_.occl_latched && o && !d && out == 0.0f,
               "T13c cold-start deep front cover latches front_occl=1 and blocks back=18 lux");

        /* Faint front leakage (0.20 lux) vs back=3..12 lux blocked by ComputeStrongBacklightAssist */
        bool ast = true;
        float lifted = ComputeStrongBacklightAssist(0.20f, 12.0f, false, kDualAlsBackAssistGain, &ast);
        TCHECK(!ast && std::fabs(lifted - 0.20f) < 1e-4f,
               "T13c faint front leakage 0.20 lux rejects back=12 lux assist");
    }

    /* 13d: Sustained flashlight (>=2 frames) and outdoor sunlight preserve full HBM boost without regression */
    {
        SensorBridgeServer srv(cfg);
        SetupAuxChannels(srv);
        env.SetBriNorm(0.50f);
        int64_t t = 60000000000LL;
        float out = 0.0f; const AlsAuxChannel *src = nullptr;
        bool b = false, o = false, d = false;
        /* Indoor baseline then sustained 2-frame flashlight 500,000 raw */
        FeedSamples(srv, t, 0.0f, 18.0f, 1800.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 18.0f, 500000.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        TCHECK(!b, "T13d frame 1 of sudden 500k jump held pending 2nd confirming frame");
        t += 100000000LL;
        FeedSamples(srv, t, 0.0f, 18.0f, 500000.0f, false);
        srv.PickFusedAuxLuxLocked(t, &out, &src, &b, &o, &d);
        TCHECK(b && !o && out > 15000.0f && out < 36000.0f,
               "T13d frame 2 of sustained 500k flashlight immediately triggers HBM boost (zero regression)");

        /* Cross-confirmed outdoor sunlight triggers on frame 1 without delay */
        SensorBridgeServer srv_sun(cfg);
        SetupAuxChannels(srv_sun);
        env.SetBriNorm(1.00f);
        int64_t ts = 70000000000LL;
        FeedSamples(srv_sun, ts, 1500.0f, 40000.0f, 800000.0f, true);
        srv_sun.PickFusedAuxLuxLocked(ts, &out, &src, &b, &o, &d);
        TCHECK(b && !o && out > 28000.0f && out < 36000.0f,
               "T13d cross-confirmed outdoor sunlight 800k immediately boosts without regression");
    }
}

void CleanupDir(const std::string &dir)
{
    DIR *d = ::opendir(dir.c_str());
    if (d != nullptr) {
        struct dirent *de = nullptr;
        while ((de = ::readdir(d)) != nullptr) {
            if (de->d_name[0] == '.') continue;
            std::string p = dir + "/" + de->d_name;
            ::unlink(p.c_str());
        }
        ::closedir(d);
    }
    ::rmdir(dir.c_str());
}

} // namespace

int main()
{
    const char *base_tmp = ::getenv("TMPDIR");
    if (base_tmp == nullptr || base_tmp[0] == '\0') {
        base_tmp = "/tmp";
    }
    char tmpl[512];
    std::snprintf(tmpl, sizeof(tmpl), "%s/t_r3_als_XXXXXX", base_tmp);
    char *td = ::mkdtemp(tmpl);
    assert(td != nullptr);
    std::string tdir(td);

    int fd_before = CountOpenFds();
    {
        TestEnv env(tdir);
        TestEmpiricalR2HandoverPoints(env);
        TestRealR2DiagLogReplay(env);
        TestRapid100msWindowZeroPingPong(env);
        TestClosedLoopZeroRunaway(env);
        TestBlackWhiteDesktopZeroDrift(env);
        TestExternalFlashlightAndOcclUnlock(env);
        TestTruePocketOcclusion(env);
        TestOutdoorSunlight50k(env);
        TestHysteresisAntiJitter(env);
        TestEdgeCasesAndConcurrency(env);
        TestAdversarialReviewRegressions(env);
        TestIssue3bHandCoverAndBrightnessJsonConfigs(env);
        TestR35TrackFSpikeRejectionFrontOcclAndNoFrontGate(env);
    }
    int fd_after = CountOpenFds();
    CleanupDir(tdir);

    if (fd_before < 0 || fd_after != fd_before) {
        std::fprintf(stderr, "[FAIL] fd leak: before=%d after=%d\n", fd_before, fd_after);
        return 1;
    }
    if (g_fail != 0) {
        std::fprintf(stderr, "TEST_R3_AUTO_BRIGHTNESS_TCS3720=FAIL pass=%d fail=%d\n", g_pass, g_fail);
        return 1;
    }
    std::printf("TEST_R3_AUTO_BRIGHTNESS_TCS3720=PASS checks=%d fd_delta=%d\n",
                g_pass, fd_after - fd_before);
    return 0;
}
