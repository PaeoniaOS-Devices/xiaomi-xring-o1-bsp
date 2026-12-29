/* SPDX-License-Identifier: Apache-2.0
 * test_b000029_t4_torch_als_hbm.cpp - 3-mode host regression suite (Normal / ASan+UBSan+LSan / TSan)
 * for b000029 Track 4 Item 2:
 *   - Dual-source torch state reading:
 *       1) /data/vendor/dijun/torch_ext_power.state (dijun_torch_ext_state.h:68)
 *       2) /data/vendor/dijun/torch_hw.state        (dijun_ctrl_agent.c:2980, with boot_id guard)
 *     without relying on write-only stock xrisp_flash sysfs (xrisp_flash_core.c:485 show==NULL).
 *   - Frame-0 0ms-latency spike bypass: even inside 50ms poll TTL cache window, a sudden 537,593 lux
 *     rear ALS flash bleed immediately re-probes dual torch state files and blocks HBM surge!
 *   - 2.5s post-off cooldown + rear latch purge: stale 537,593 lux cannot leak out during OR after
 *     cooldown expires.
 *   - Race arbitration: newer torch_ext_power.state powered=0 overrides lagged system-owned torch_hw.state,
 *     while power_owner=agent stays protected.
 *   - boot_id mismatch guard: stale hw_powered=1 left by a prior boot never latches suppression.
 *   - Normal strong backlight (>=350 lux, >=4x front) works unimpeded when torch is OFF.
 *   - Concurrent TSan check + zero FD leak.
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
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg)                                                                        \
    do {                                                                                         \
        if (cond) {                                                                              \
            ++g_pass;                                                                            \
        } else {                                                                                 \
            ++g_fail;                                                                            \
            std::fprintf(stderr, "[T4_ALS_TORCH_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                                        \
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

bool WriteTextFile(const std::string &path, const std::string &txt) noexcept
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, txt.data(), txt.size());
    ::close(fd);
    return w == static_cast<ssize_t>(txt.size());
}

void SetMtimeSec(const std::string &path, time_t sec) noexcept
{
    struct timespec ts[2] {};
    ts[0].tv_sec = sec;
    ts[1].tv_sec = sec;
    (void)::utimensat(AT_FDCWD, path.c_str(), ts, AT_SYMLINK_NOFOLLOW);
}

struct ScopedTorchAlsEnv {
    std::string dir;
    std::string bri_path;
    std::string bri_max_path;
    std::string screen_path;
    std::string ext_state_path;
    std::string hw_state_path;
    std::string boot_id_path;
    std::string legacy_state_path;
    std::string diag_log_path;
    std::string offset_path;
    std::string sock_path;

    ScopedTorchAlsEnv()
    {
        const char *base = ::getenv("DIJUN_TEST_TMPDIR");
        if (base == nullptr || base[0] == '\0') base = ".";
        char tmpl[512] {};
        std::snprintf(tmpl, sizeof(tmpl), "%s/t4_als_torch_XXXXXX", base);
        char *made = ::mkdtemp(tmpl);
        dir = (made != nullptr) ? std::string(made) : std::string(base);
        bri_path = dir + "/actual_brightness";
        bri_max_path = dir + "/max_brightness";
        screen_path = dir + "/screen_state";
        ext_state_path = dir + "/torch_ext_power.state";
        hw_state_path = dir + "/torch_hw.state";
        boot_id_path = dir + "/boot_id";
        legacy_state_path = dir + "/torch_state";
        diag_log_path = dir + "/torch_diag.log";
        offset_path = dir + "/brightness_user_offset.conf";
        sock_path = dir + "/s.v1";

        (void)WriteTextFile(bri_max_path, "16383\n");
        (void)WriteTextFile(bri_path, "1600\n");
        (void)WriteTextFile(screen_path, "enabled\n");
        (void)WriteTextFile(boot_id_path, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(ext_state_path, "powered=0\nlevel=0\n");
        (void)WriteTextFile(hw_state_path,
                            "hw_powered=0\npower_owner=none\nhw_level=0\nhw_ma=0\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");

        ::setenv("DIJUN_BACKLIGHT_PATH", bri_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_MAX_PATH", bri_max_path.c_str(), 1);
        ::setenv("DIJUN_BACKLIGHT_CACHE_MS", "0", 1);
        ::setenv("DIJUN_SCREEN_STATE_PATH", screen_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_EXT_POWER_STATE_PATH", ext_state_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_HW_STATE_PATH", hw_state_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_BOOT_ID_PATH", boot_id_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_STATE_PATH", legacy_state_path.c_str(), 1);
        ::setenv("DIJUN_TORCH_DIAG_LOG", diag_log_path.c_str(), 1);
        ::unsetenv("DIJUN_TORCH_SYSFS_DIR"); /* Confirm ZERO reliance on write-only xrisp_flash sysfs */
        ::setenv("DIJUN_ALS_TORCH_POLL_MS", "50", 1); /* Real 50ms TTL to test frame-0 spike bypass! */
        ::setenv("DIJUN_ALS_DBV_LUT_PATH", (dir + "/missing_lut.conf").c_str(), 1);
        ::setenv("DIJUN_ALS_DBV_LUT_TTL_MS", "0", 1);
        ::setenv("DIJUN_BRI_USER_OFFSET_PATH", offset_path.c_str(), 1);
        ::setenv("DIJUN_SENSOR_DIAG_DISABLE", "1", 1);
    }

    ~ScopedTorchAlsEnv()
    {
        ::unlink(bri_path.c_str());
        ::unlink(bri_max_path.c_str());
        ::unlink(screen_path.c_str());
        ::unlink(ext_state_path.c_str());
        ::unlink(hw_state_path.c_str());
        ::unlink(boot_id_path.c_str());
        ::unlink(legacy_state_path.c_str());
        ::unlink(diag_log_path.c_str());
        ::unlink(offset_path.c_str());
        ::rmdir(dir.c_str());
    }
};

BridgeConfig MakeCfg(const ScopedTorchAlsEnv &env)
{
    BridgeConfig cfg {};
    cfg.sock_path = env.sock_path.c_str();
    cfg.quiet = true;
    return cfg;
}

void SetupServer(SensorBridgeServer &srv, int64_t t0_ns)
{
    srv.InitCatalog();
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    srv.als_aux_.fallback_enabled = true;
    srv.als_aux_.enable_mono_ns = t0_ns;
    srv.als_aux_.aux_activate_mono_ns = t0_ns;
    srv.als_aux_.bootstrap_awaiting_real_hw = false;
    srv.als_aux_.has_emitted = true;
    srv.als_aux_.last_emitted_lux = 45.0f;
    srv.als_aux_.smooth_lux = 45.0f;
    srv.als_aux_.channels[kAuxSlotLightStrm].handle = 88;
    srv.als_aux_.channels[kAuxSlotLightStrm].activated = true;
    srv.als_aux_.channels[kAuxSlotBackLight].handle = 165;
    srv.als_aux_.channels[kAuxSlotBackLight].activated = true;
    srv.als_aux_.channels[kAuxSlotLightBoled].handle = 171;
    srv.als_aux_.channels[kAuxSlotLightBoled].activated = true;
}

void FeedIndoorAmbient(SensorBridgeServer &srv, int64_t mono_ns, float front_lux, float back_lux)
{
    srv.als_aux_.primary_has_sample = true;
    srv.als_aux_.primary_last_lux = front_lux;
    srv.als_aux_.primary_last_mono_ns = mono_ns;
    srv.als_aux_.channels[kAuxSlotLightStrm].has_sample = true;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_lux = front_lux;
    srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = mono_ns;
    srv.als_aux_.channels[kAuxSlotLightStrm].sample_gen = srv.als_aux_.enable_gen;
    srv.als_aux_.channels[kAuxSlotBackLight].has_sample = true;
    srv.als_aux_.channels[kAuxSlotBackLight].last_lux = back_lux;
    srv.als_aux_.channels[kAuxSlotBackLight].last_mono_ns = mono_ns;
    srv.als_aux_.channels[kAuxSlotBackLight].sample_gen = srv.als_aux_.enable_gen;
    srv.als_aux_.has_back_lux = true;
    srv.als_aux_.last_back_lux = back_lux;
    srv.als_aux_.last_back_mono_ns = mono_ns;
}

struct TsanCtx {
    const ScopedTorchAlsEnv *env;
    std::atomic<bool> stop { false };
    std::atomic<int> failures { 0 };
};

void *WriterThread(void *arg)
{
    auto *ctx = static_cast<TsanCtx *>(arg);
    for (int i = 0; i < 60; ++i) {
        char buf[192];
        if ((i & 1) == 0) {
            std::snprintf(buf, sizeof(buf),
                          "powered=1\nlevel=120\nopaque_restore=0\nmono_ms=%d\n"
                          "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
                          10000 + i * 10);
        } else {
            std::snprintf(buf, sizeof(buf),
                          "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=%d\n"
                          "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
                          10000 + i * 10);
        }
        (void)WriteTextFile(ctx->env->ext_state_path, buf);
        ::usleep(300);
    }
    ctx->stop.store(true, std::memory_order_release);
    return nullptr;
}

} // namespace

int main()
{
    ScopedTorchAlsEnv env;
    const BridgeConfig cfg = MakeCfg(env);
    const int fd_start = CountOpenFds();

    /* ===== Test 1: Frame-0 0ms-latency spike catch via torch_ext_power.state (537,593 lux!) ===== */
    {
        SensorBridgeServer srv(cfg);
        int64_t t = 100000000000LL; /* 100s */
        SetupServer(srv, t);
        FeedIndoorAmbient(srv, t, 20.0f, 18.0f);

        float fused = 0.0f;
        const AlsAuxChannel *src = nullptr;
        bool dual = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused, &src, nullptr, nullptr, &dual, nullptr),
               "T1a: baseline indoor ambient fusion ok");
        TCHECK(fused > 10.0f && fused < 120.0f && !dual, "T1b: baseline indoor lux normal");

        /* Only 10ms later (< 50ms poll TTL!): user turns ON system torch -> torch_ext_power.state=1
         * AND rear ALS instantaneously jumps to 537,593 lux (real b000028-r2 HBM surge value)! */
        t += 10000000LL; /* +10ms inside 50ms TTL */
        TCHECK(WriteTextFile(env.ext_state_path,
                             "powered=1\nlevel=128\nopaque_restore=0\nmono_ms=100010\n"
                             "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"),
               "T1c: write ext powered=1 with boot_id + mono_ms");
        FeedIndoorAmbient(srv, t, 20.0f, 537593.0f);

        float fused_spike = 0.0f;
        bool dual_spike = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused_spike, &src, nullptr, nullptr, &dual_spike, nullptr),
               "T1d: frame-0 spike fusion returns true");
        TCHECK(fused_spike < 150.0f && !dual_spike,
               "T1e: 537,593 lux rear ALS spike BLOCKED on frame-0 (0ms latency bypass, zero HBM surge)");

        float color_back = srv.ResolveBackLuxForColorLocked(t, fused_spike);
        TCHECK(color_back < 150.0f, "T1f: ResolveBackLuxForColorLocked blocks 537,593 lux from color sensor values[10]");

        /* Sustained torch ON for 1s: still suppressed, rear latch purged */
        t += 1000000000LL;
        FeedIndoorAmbient(srv, t, 20.0f, 537593.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused_spike, &src, nullptr, nullptr, &dual_spike, nullptr),
               "T1g: sustained torch ON fusion ok");
        TCHECK(fused_spike < 150.0f && !dual_spike, "T1h: sustained torch ON stays below 150 lux");

        /* Torch turned OFF: 2.5s post-off cooldown keeps suppressing decaying rear ALS spike */
        t += 100000000LL;
        TCHECK(WriteTextFile(env.ext_state_path,
                             "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=101110\n"
                             "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"),
               "T1i: write ext powered=0 with boot_id + mono_ms");
        FeedIndoorAmbient(srv, t, 20.0f, 12000.0f);
        bool active_now = true, cooling_now = false;
        bool sup = srv.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(sup && !active_now && cooling_now, "T1j: post-off enters 2.5s cooldown cleanly");
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused_spike, &src, nullptr, nullptr, &dual_spike, nullptr),
               "T1k: cooldown fusion ok");
        TCHECK(fused_spike < 150.0f && !dual_spike, "T1l: cooldown blocks 12,000 lux rebound");

        /* After 2.6s cooldown expiry (without feeding a fresh rear frame): stale 537k/12k MUST NOT leak! */
        t += 2600000000LL;
        srv.als_aux_.primary_last_mono_ns = t;
        srv.als_aux_.channels[kAuxSlotLightStrm].last_mono_ns = t;
        sup = srv.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(!sup && !active_now && !cooling_now, "T1m: suppression ends cleanly after 2.5s cooldown");
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused_spike, &src, nullptr, nullptr, &dual_spike, nullptr),
               "T1n: post-cooldown fusion ok");
        TCHECK(fused_spike < 150.0f && !dual_spike,
               "T1o: purged stale rear ALS does NOT rebound after cooldown expires");
    }

    /* ===== Test 2: Dual-source torch_hw.state + cross-reboot boot_id stale guard (BOTH files!) ===== */
    {
        SensorBridgeServer srv(cfg);
        int64_t t = 200000000000LL;
        SetupServer(srv, t);
        (void)WriteTextFile(env.ext_state_path,
                            "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=200000\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=1\npower_owner=agent\nhw_level=160\nhw_ma=96\n"
                            "mono_ms=200001\nboot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        FeedIndoorAmbient(srv, t, 18.0f, 537593.0f);

        float fused = 0.0f;
        const AlsAuxChannel *src = nullptr;
        bool dual = false;
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused, &src, nullptr, nullptr, &dual, nullptr),
               "T2a: QuickTile torch_hw.state=1 fusion ok");
        TCHECK(fused < 150.0f && !dual,
               "T2b: QuickTile torch_hw.state=1 (even when ext_power=0) suppresses 537,593 lux spike");

        /* Stale boot_id in torch_hw.state MUST be ignored (no permanent latch after reboot) */
        SensorBridgeServer srv_boot(cfg);
        t = 300000000000LL;
        SetupServer(srv_boot, t);
        (void)WriteTextFile(env.ext_state_path,
                            "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=10\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=1\npower_owner=agent\nhw_level=160\nhw_ma=96\n"
                            "mono_ms=999999\nboot_id=99999999-0000-0000-0000-000000000000\n");
        bool active_now = true, cooling_now = true;
        bool sup = srv_boot.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(!sup && !active_now && !cooling_now,
               "T2c: stale boot_id in torch_hw.state ignored (zero post-reboot stuck suppression)");

        /* b000029 T4 P0-3: Stale boot_id in torch_ext_power.state (after crash/reboot while torch ON)
         * MUST be ignored so rear ALS is NEVER permanently locked after reboot! */
        SensorBridgeServer srv_ext_stale(cfg);
        t = 310000000000LL;
        SetupServer(srv_ext_stale, t);
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=0\npower_owner=none\nhw_level=0\nhw_ma=0\n"
                            "mono_ms=10\nboot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.ext_state_path,
                            "powered=1\nlevel=255\nopaque_restore=1\nmono_ms=999999\n"
                            "boot_id=11111111-2222-3333-4444-555555555555\n");
        sup = srv_ext_stale.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(!sup && !active_now && !cooling_now,
               "T2d: stale boot_id in torch_ext_power.state ignored after crash/reboot");

        /* Legacy torch_ext_power.state missing boot_id completely while kernel boot_id is readable */
        SensorBridgeServer srv_ext_nobid(cfg);
        t = 320000000000LL;
        SetupServer(srv_ext_nobid, t);
        (void)WriteTextFile(env.ext_state_path, "powered=1\nlevel=255\n");
        sup = srv_ext_nobid.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(!sup && !active_now && !cooling_now,
               "T2e: legacy torch_ext_power.state without boot_id rejected Fail-Closed");
    }

    /* ===== Test 3: Monotonic race arbitration IMMUNE to wall-clock / NTP rollback ===== */
    {
        SensorBridgeServer srv(cfg);
        int64_t t = 400000000000LL;
        SetupServer(srv, t);
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=1\npower_owner=system\nhw_level=128\nhw_ma=60\n"
                            "mono_ms=400000\nboot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.ext_state_path,
                            "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=400050\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        /* Simulate severe 10-year wall-clock rollback on ext_state_path!
         * Old st_mtim arbitration would FAIL here; monotonic mono_ms MUST still win! */
        SetMtimeSec(env.hw_state_path, 1766000000);
        SetMtimeSec(env.ext_state_path, 1450000000); /* 10 years OLDER wall-clock mtime! */

        bool active_now = true, cooling_now = false;
        bool sup = srv.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(!active_now && !sup,
               "T3a: monotonic ext_mono_ms > hw_mono_ms overrides lagged system torch_hw.state EVEN under 10yr wall-clock rollback");

        /* Conversely, if ext_mono_ms < hw_mono_ms (stale ext OFF vs newer system ON), hw stays active */
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=1\npower_owner=system\nhw_level=128\nhw_ma=60\n"
                            "mono_ms=400500\nboot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.ext_state_path,
                            "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=400100\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        SetMtimeSec(env.hw_state_path, 1450000000);
        SetMtimeSec(env.ext_state_path, 1766000000); /* misleadingly newer wall-clock mtime! */
        sup = srv.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(sup && active_now,
               "T3b: older ext_mono_ms < hw_mono_ms does NOT override newer system torch_hw.state despite newer wall-clock mtime");

        /* Meanwhile power_owner=agent is NOT overridden by newer ext_powered=0 */
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=1\npower_owner=agent\nhw_level=128\nhw_ma=60\n"
                            "mono_ms=400000\nboot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.ext_state_path,
                            "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=400900\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        sup = srv.IsTorchSuppressedLocked(t, &active_now, &cooling_now, true);
        TCHECK(sup && active_now,
               "T3c: power_owner=agent stays active even when ext_powered=0 has newer mono_ms");
    }

    /* ===== Test 4: Normal outdoor strong-backlight auto-brightness works unimpeded when torch OFF ===== */
    {
        SensorBridgeServer srv(cfg);
        int64_t t = 500000000000LL;
        SetupServer(srv, t);
        (void)WriteTextFile(env.ext_state_path,
                            "powered=0\nlevel=0\nopaque_restore=0\nmono_ms=500000\n"
                            "boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
        (void)WriteTextFile(env.hw_state_path,
                            "hw_powered=0\npower_owner=none\nhw_level=0\nhw_ma=0\n"
                            "mono_ms=500000\nboot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");

        /* Feed genuine strong backlight (front=25, back=900 lux) across 200ms entry debounce */
        float fused1 = 0.0f, fused2 = 0.0f;
        const AlsAuxChannel *src = nullptr;
        bool dual1 = false, dual2 = false;
        FeedIndoorAmbient(srv, t, 25.0f, 900.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused1, &src, nullptr, nullptr, &dual1, nullptr),
               "T4a: normal strong backlight t=0 ok");
        t += 260000000LL; /* +260ms > 200ms strong-backlight entry debounce */
        FeedIndoorAmbient(srv, t, 25.0f, 900.0f);
        TCHECK(srv.PickFusedAuxLuxLocked(t, &fused2, &src, nullptr, nullptr, &dual2, nullptr),
               "T4b: normal strong backlight t=+260ms ok");
        TCHECK(dual2 && fused2 > fused1 + 50.0f,
               "T4c: normal outdoor strong-backlight assist activates unimpeded when torch OFF");
    }

    /* ===== Test 5: Concurrent TSan file-write vs sensor-fusion race safety ===== */
    {
        SensorBridgeServer srv(cfg);
        int64_t t = 600000000000LL;
        SetupServer(srv, t);
        TsanCtx tctx { &env };
        pthread_t th {};
        TCHECK(::pthread_create(&th, nullptr, WriterThread, &tctx) == 0, "T5a: pthread_create ok");
        int iters = 0;
        while (!tctx.stop.load(std::memory_order_acquire) && iters < 500) {
            t += 10000000LL;
            FeedIndoorAmbient(srv, t, 20.0f, 537593.0f);
            float fused = 0.0f;
            const AlsAuxChannel *src = nullptr;
            (void)srv.PickFusedAuxLuxLocked(t, &fused, &src, nullptr, nullptr, nullptr, nullptr);
            ++iters;
        }
        (void)::pthread_join(th, nullptr);
        TCHECK(tctx.failures.load() == 0 && iters > 0, "T5b: concurrent writer/reader zero TSan race");
    }

    const int fd_end = CountOpenFds();
    TCHECK(fd_end == fd_start, "T6: zero FD leak across all dual-source torch ALS tests");

    std::printf("SENSOR_B000029_T4_TORCH_ALS_HBM pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
