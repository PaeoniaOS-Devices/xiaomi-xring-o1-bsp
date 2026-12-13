/* SPDX-License-Identifier: Apache-2.0
 * test_mod11_w5_sensor_rotation.cpp - MOD11-W5 3-mode host verification suite
 * Verifies real SensorBridgeServer (dijun_sensor_bridge.cpp) -> live audio.v1
 * Sidecar Bridge (dijun_sidecar_bridge.c + xr_audio_backend.c) landscape rotation producer:
 *   1. Screen-OFF invariant: 20 orientation + 20 landscape gravity frames produce ZERO dispatches,
 *      ZERO IPC connections, ZERO wakeups, rotation_deg untouched.
 *   2. Screen-ON orientation transitions 0/90/180/270 update xr_audio_ctx.profile.rotation_deg
 *      & lr_swapped_active (1 iff 270) while strictly preserving user sound_mode=SPATIAL_DAP & outdoor_boost_200=1.
 *   3. Gravity hysteresis: flat (0,0,9.8) produces zero jitter; right-landscape (-9.5,0.3,1.0)
 *      held < 150ms does not trigger, held >= 150ms triggers 270 deg once and dedupes.
 *   4. Clean Shutdown() + fd_delta == 0.
 */
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"
}

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#include "dijun_sensor_bridge.cpp"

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

int CountOpenFds()
{
    DIR *dp = ::opendir("/proc/self/fd");
    if (!dp) return -1;
    int dfd = ::dirfd(dp), n = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        ++n;
    }
    ::closedir(dp);
    return n;
}

struct AudioSrvCtx {
    struct dijun_bridge_server srv;
    std::atomic<int> stop{0};
};

void *AudioServerThread(void *arg)
{
    auto *ctx = static_cast<AudioSrvCtx *>(arg);
    while (ctx->stop.load(std::memory_order_acquire) == 0) {
        (void)dijun_bridge_poll_once(&ctx->srv, 10);
    }
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    const char *tmpdir = (argc >= 2 && argv[1][0]) ? argv[1] : ".";
    char sock_dir[256] {};
    char audio_sock[300] {};
    char diag_br[300] {};
    std::snprintf(sock_dir, sizeof(sock_dir), "%s/sc_rot", tmpdir);
    (void)::mkdir(sock_dir, 0755);
    std::snprintf(audio_sock, sizeof(audio_sock), "%s/audio.v1", sock_dir);
    std::snprintf(diag_br, sizeof(diag_br), "%s/rot_br.log", tmpdir);
    ::setenv("DIJUN_AUDIO_SOCK_PATH", audio_sock, 1);
    ::setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    const int fd_before = CountOpenFds();

    auto *sctx = new AudioSrvCtx();
    struct dijun_bridge_cfg bcfg {};
    bcfg.sock_dir = sock_dir;
    bcfg.stage_mask = 0x1Fu;
    bcfg.audio_only = true;
    bcfg.mock_audio = true;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = ::getuid();
    bcfg.deny_endpoint_subsys = -1;
    Check(dijun_bridge_init(&sctx->srv, &bcfg) == 0, "dijun_bridge_init mock");
    struct dijun_bridge_server *srv = &sctx->srv;

    /* Preset non-default user acoustics profile (SpatialDap + Outdoor 200%) to verify RMW preservation */
    struct dijun_audio_profile_cfg init_p {};
    xr_audio_get_profile(&srv->audio, &init_p);
    init_p.sound_mode = 1u; /* SPATIAL_DAP */
    init_p.outdoor_boost_200 = 1u;
    init_p.auto_rotate_lr = 1u;
    init_p.rotation_deg = 0u;
    Check(xr_audio_set_profile(&srv->audio, &init_p) == 0, "preset SPATIAL_DAP + outdoor_boost_200");

    pthread_t srv_tid {};
    Check(::pthread_create(&srv_tid, nullptr, AudioServerThread, sctx) == 0, "start audio.v1 server");
    ::usleep(30000);

    {
        BridgeConfig cfg {};
        cfg.quiet = true;
        SensorBridgeServer sb(cfg);

        int64_t t = 10000000000LL; /* 10s monotonic */

        /* 1. Screen-OFF invariant: 20 orientation + 20 landscape gravity frames -> ZERO dispatches */
        sb.SetScreenOnForTest(false, t);
        for (int i = 0; i < 20; ++i) {
            t += 50000000LL; /* +50ms */
            sb.SetScreenOnForTest(false, t);
            sb.FeedOrientationForTest(static_cast<float>(i % 4), t);
            sb.FeedGravityForTest(-9.5f, 0.3f, 1.0f, t);
        }
        ::usleep(40000);
        Check(sb.GetAudioRotationDispatchCountForTest() == 0ULL,
              "Screen-OFF: ZERO audio rotation dispatches");
        Check(sb.GetAudioRotationLastAckDegForTest() == -1,
              "Screen-OFF: ZERO acked rotation IPCs");
        struct dijun_audio_profile_cfg cur_p {};
        xr_audio_get_profile(&srv->audio, &cur_p);
        Check(cur_p.rotation_deg == 0u && cur_p.lr_swapped_active == 0u,
              "Screen-OFF: audio backend rotation untouched");

        /* 2. Screen-ON orientation transitions 0 -> 90 -> 180 -> 270 -> 0 */
        const float vals[5] = { 0.0f, 1.0f, 2.0f, 3.0f, 0.0f };
        const uint32_t exp_deg[5] = { 0u, 90u, 180u, 270u, 0u };
        uint64_t expected_disp = 0ULL;
        for (int i = 0; i < 5; ++i) {
            t += 100000000LL;
            sb.SetScreenOnForTest(true, t);
            /* Feed vertical gravity so flat-deadzone does not suppress device orientation */
            sb.FeedGravityForTest(0.0f, 9.8f, 0.0f, t);
            t += 300000000LL;
            sb.SetScreenOnForTest(true, t);
            sb.FeedOrientationForTest(vals[i], t);
            expected_disp++;
            Check(sb.WaitAudioRotationDispatchesForTest(expected_disp, 1500),
                  "Screen-ON: wait orientation dispatch");
            Check(sb.GetAudioRotationLastAckDegForTest() == static_cast<int32_t>(exp_deg[i]),
                  "Screen-ON: ack deg matches orientation");
            xr_audio_get_profile(&srv->audio, &cur_p);
            Check(cur_p.rotation_deg == exp_deg[i], "audio backend rotation_deg synced");
            Check(cur_p.lr_swapped_active == (exp_deg[i] == 270u ? 1u : 0u),
                  "audio backend lr_swapped_active == (deg==270)");
            Check(cur_p.sound_mode == 1u && cur_p.outdoor_boost_200 == 1u,
                  "RMW strictly preserves user SPATIAL_DAP + outdoor_boost_200");
        }

        /* 3. Gravity hysteresis: flat (0,0,9.8) -> zero jitter */
        uint64_t before_flat = sb.GetAudioRotationDispatchCountForTest();
        /* Verify DEVICE_ORIENTATION transition cleanly cleared any stale gravity hold timer */
        Check(before_flat == expected_disp,
              "No phantom gravity rotation fired across DEVICE_ORIENTATION transitions");
        for (int i = 0; i < 6; ++i) {
            t += 60000000LL;
            sb.SetScreenOnForTest(true, t);
            sb.FeedGravityForTest(0.1f, -0.1f, 9.8f, t);
        }
        ::usleep(30000);
        Check(sb.GetAudioRotationDispatchCountForTest() == before_flat,
              "Flat gravity (0,0,9.8): zero jitter dispatches");

        /* Right-landscape (-9.5, 0.3, 1.0) held < 150ms -> no trigger */
        t += 50000000LL;
        sb.SetScreenOnForTest(true, t);
        sb.FeedGravityForTest(-9.5f, 0.3f, 1.0f, t);
        t += 100000000LL; /* +100ms < 150ms */
        sb.SetScreenOnForTest(true, t);
        sb.FeedGravityForTest(-9.5f, 0.3f, 1.0f, t);
        ::usleep(30000);
        Check(sb.GetAudioRotationDispatchCountForTest() == before_flat,
              "Gravity right-landscape < 150ms hold does NOT trigger");

        /* Hold >= 150ms -> triggers 270 deg once */
        t += 80000000LL; /* total 180ms >= 150ms */
        sb.SetScreenOnForTest(true, t);
        sb.FeedGravityForTest(-9.5f, 0.3f, 1.0f, t);
        expected_disp = before_flat + 1ULL;
        Check(sb.WaitAudioRotationDispatchesForTest(expected_disp, 1500),
              "Gravity right-landscape >= 150ms triggers 270 deg");
        xr_audio_get_profile(&srv->audio, &cur_p);
        Check(cur_p.rotation_deg == 270u && cur_p.lr_swapped_active == 1u,
              "Gravity hysteresis activated 270 deg L/R swap");

        /* Dedupe repeated same-orientation gravity frames */
        for (int i = 0; i < 5; ++i) {
            t += 100000000LL;
            sb.SetScreenOnForTest(true, t);
            sb.FeedGravityForTest(-9.5f, 0.3f, 1.0f, t);
        }
        ::usleep(30000);
        Check(sb.GetAudioRotationDispatchCountForTest() == expected_disp,
              "Gravity steady-state 270 deg deduped (zero redundant IPC)");

        /* 4. Transient / early-boot audio.v1 failure MUST recover on retry after cooldown! */
        char dead_sock[256];
        std::snprintf(dead_sock, sizeof(dead_sock), "%s/nonexistent_audio.v1", sock_dir);
        ::setenv("DIJUN_AUDIO_SOCK_PATH", dead_sock, 1);
        t += 100000000LL;
        sb.SetScreenOnForTest(true, t);
        sb.FeedGravityForTest(0.0f, 9.8f, 0.0f, t);
        t += 300000000LL;
        sb.SetScreenOnForTest(true, t);
        sb.FeedOrientationForTest(1.0f, t); /* 90 deg -> fails against dead_sock */
        expected_disp++;
        Check(sb.WaitAudioRotationDispatchesForTest(expected_disp, 1500),
              "Retry test: failed push still accounted");
        Check(sb.GetAudioRotationLastAckDegForTest() == 270,
              "Retry test: failed push did NOT falsely update ack_deg");

        /* Restore live audio.v1, advance > 500ms retry cooldown, feed 90 deg again -> MUST succeed! */
        ::setenv("DIJUN_AUDIO_SOCK_PATH", audio_sock, 1);
        t += 600000000LL; /* +600ms >= 500ms retry cooldown */
        sb.SetScreenOnForTest(true, t);
        sb.FeedOrientationForTest(1.0f, t);
        expected_disp++;
        Check(sb.WaitAudioRotationDispatchesForTest(expected_disp, 1500),
              "Retry test: retry dispatched after audio.v1 recovery");
        Check(sb.GetAudioRotationLastAckDegForTest() == 90,
              "Retry test: ack_deg recovered to 90 deg");
        xr_audio_get_profile(&srv->audio, &cur_p);
        Check(cur_p.rotation_deg == 90u && cur_p.lr_swapped_active == 0u,
              "Retry test: live audio backend synced to 90 deg after boot retry");

        sb.Shutdown();
    }

    sctx->stop.store(1, std::memory_order_release);
    (void)::pthread_join(srv_tid, nullptr);
    dijun_bridge_shutdown(&sctx->srv);
    delete sctx;

    ::unsetenv("DIJUN_AUDIO_SOCK_PATH");
    ::unsetenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG");
    (void)::unlink(audio_sock);
    (void)::unlink(diag_br);
    (void)::rmdir(sock_dir);

    const int fd_after = CountOpenFds();
    const int fd_delta = fd_after - fd_before;
    Check(fd_delta == 0, "fd_delta == 0");

    std::printf("MOD11-W5 Sensor Rotation Test: pass=%d fail=%d fd_delta=%d\n",
                g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
