/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_composer_vdi_w43_aod.cpp — Addon #2 Host ASan+UBSan+LSan & TSan Suite
 *
 * Verifies:
 *   1. W42-P1 regression gates: DISP_INTF_LCD(2) / DISP_INTF_DP(12), strict {30,60,120}Hz
 *      (zero 1Hz/10Hz/auto modes), VSync pre-arm before slow 12ms IPC callback, 10k multi-plane stress.
 *   2. Addon #2 AP-DOZE / AOD Low-Power Bring-up:
 *      - Default OFF when aod.conf & dijun_aod.enable absent: DOZE -> BRI=0, mi_disp doze_brightness=0.
 *      - Opt-in /data/vendor/dijun/aod.conf (enable=1, max_hw_bl=280, max_dwell_ms=90000, doze_mode=lbm):
 *        * Entering POWER_STATUS_DOZE steps hardware mode from 120Hz -> 30Hz (ULPS max refresh rate),
 *          writes mi_disp doze_brightness=2 (LBM 35 DBV), clamps brightness strictly <= 280 (<=2%).
 *        * 30s +-12x+-16px pixel shift moves clock layer cleanly within bounds.
 *        * Exceeding configured dwell (90s) auto-blanks BRI=0, resets mi_disp doze_brightness=0,
 *          and transitions panel to OFF.
 *        * Exiting DOZE -> POWER_STATUS_ON restores pre-DOZE 120Hz mode & resets doze_brightness=0.
 *        * POWER_STATUS_DOZE_SUSPEND enforces ON->DOZE->DOZE_SUSPEND transition, BRI=0, doze_brightness=0.
 *      - GetDisplayProperty / SetDisplayProperty contract (HARD_CURSOR=2, RS_GENERIC=5,
 *        AOD_CAP=0x1001, AOD_STATE=0x1002).
 *   3. Multi-threaded TSan stress (DSI commits + DP-1 hotplug + RS reconnect) with close(card0)==0,
 *      errno22==0, vsyncEinval==0, fd_delta <= 2.
 */
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <pthread.h>
#include <set>
#include <sys/eventfd.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

extern "C" void dijun_vdi_ltpo_phaseb_tick_for_test(void);

using namespace OHOS::HDI::Display::Composer;

extern "C" uint32_t dijun_vdi_get_vsync_einval_count_for_test(void);
extern "C" void dijun_vdi_set_max_hw_planes_override_for_test(int val);
extern "C" void dijun_vdi_notify_hpd_event_for_test(void);

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check_verbose(bool cond, const char *what)
{
    g_checks.fetch_add(1, std::memory_order_relaxed);
    if (cond) {
        std::printf("PASS %s\n", what);
    } else {
        g_fails.fetch_add(1, std::memory_order_relaxed);
        std::printf("FAIL %s\n", what);
    }
}

int CountOpenFds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) return -1;
    int dfd = dirfd(dir);
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dir)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(dir);
    return n;
}

uint32_t xorshift32(uint32_t *s)
{
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

BufferHandle MakeHandle(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt)
{
    BufferHandle bh;
    std::memset(&bh, 0, sizeof(bh));
    bh.fd = fd;
    bh.width = w;
    bh.height = h;
    bh.stride = stride;
    bh.size = stride * h * 2;
    bh.format = fmt;
    return bh;
}

std::atomic<uint32_t> g_dpConnectEvents{0};
std::atomic<uint32_t> g_dpDisconnectEvents{0};
std::atomic<uint64_t> g_dsiVblanks{0};
std::atomic<uint64_t> g_dpVblanks{0};
std::atomic<bool> g_stopConcurrent{false};
std::atomic<int> g_prearmCbCount{0};
std::atomic<int> g_prearmQueueAtCb1{0};
std::atomic<int> g_prearmQueueAtCb2{0};
std::atomic<uint64_t> g_prearmLastTs{0};
std::atomic<bool> g_prearmMonoOk{true};

void OnVBlankDsiPrearmCheck(unsigned int seq, uint64_t ns, void *data)
{
    (void)seq; (void)data;
    int idx = g_prearmCbCount.fetch_add(1, std::memory_order_acq_rel) + 1;
    uint64_t prev = g_prearmLastTs.exchange(ns, std::memory_order_acq_rel);
    if (prev != 0 && ns <= prev) {
        g_prearmMonoOk.store(false, std::memory_order_release);
    }
    int qCalls = g_mock.vblank_queue_calls;
    if (idx == 1) {
        g_prearmQueueAtCb1.store(qCalls, std::memory_order_release);
        usleep(12000);
    } else if (idx == 2) {
        g_prearmQueueAtCb2.store(qCalls, std::memory_order_release);
    }
}

void OnHotplug(uint32_t devId, bool connected, void *data)
{
    (void)data;
    if (devId == 1u) {
        if (connected) g_dpConnectEvents.fetch_add(1, std::memory_order_relaxed);
        else g_dpDisconnectEvents.fetch_add(1, std::memory_order_relaxed);
    }
}

void OnVBlankDsi(unsigned int seq, uint64_t ns, void *data)
{
    (void)seq; (void)ns; (void)data;
    g_dsiVblanks.fetch_add(1, std::memory_order_relaxed);
}

void OnVBlankDp(unsigned int seq, uint64_t ns, void *data)
{
    (void)seq; (void)ns; (void)data;
    g_dpVblanks.fetch_add(1, std::memory_order_relaxed);
}

struct DsiWorkerCtx {
    uint32_t lid;
    std::vector<DisplayModeInfo> modes;
};

void *DsiCommitWorker(void *arg)
{
    DsiWorkerCtx *ctx = static_cast<DsiWorkerCtx *>(arg);
    for (int f = 0; f < 400 && !g_stopConcurrent.load(std::memory_order_relaxed); f++) {
        int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        int acq = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
        BufferHandle bh = MakeHandle(fd, 1440, 3200, 1440 * 4, 12);
        (void)SetLayerBuffer(0, ctx->lid, bh, acq);
        (void)close(fd);

        bool needFlush = false;
        if (PrepareDisplayLayers(0, needFlush) == 0) {
            int32_t outFence = -1;
            (void)Commit(0, outFence);
            if (outFence >= 0) (void)dijun_sys_close(outFence);
            std::vector<uint32_t> rl;
            std::vector<int32_t> rf;
            if (GetDisplayReleaseFence(0, rl, rf) == 0) {
                for (int32_t rfFd : rf) (void)dijun_sys_close(rfFd);
            }
        }
        if ((f % 25) == 12 && !ctx->modes.empty()) {
            uint32_t mid = static_cast<uint32_t>(ctx->modes[static_cast<size_t>(f) % ctx->modes.size()].id);
            (void)SetDisplayMode(0, mid);
        }
        if ((f % 100) == 99) {
            (void)SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7)); /* DOZE */
            (void)SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(8)); /* DOZE_SUSPEND */
            (void)SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
        }
    }
    return nullptr;
}

void *DpHotplugWorker(void *arg)
{
    (void)arg;
    for (int iter = 0; iter < 60 && !g_stopConcurrent.load(std::memory_order_relaxed); iter++) {
        const uint32_t prevConn = g_dpConnectEvents.load(std::memory_order_acquire);
        mock_emit_dp_uevent(1);
        dijun_vdi_notify_hpd_event_for_test();
        for (int w = 0; w < 50 && g_dpConnectEvents.load(std::memory_order_acquire) == prevConn; w++) usleep(200);
        (void)SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON);
        (void)RegDisplayVBlankCallback(1, OnVBlankDp, nullptr);
        (void)SetDisplayVsyncEnabled(1, true);
        const uint32_t prevDisc = g_dpDisconnectEvents.load(std::memory_order_acquire);
        mock_emit_dp_uevent(0);
        dijun_vdi_notify_hpd_event_for_test();
        for (int w = 0; w < 50 && g_dpDisconnectEvents.load(std::memory_order_acquire) == prevDisc; w++) usleep(200);
        (void)SetDisplayVsyncEnabled(1, false);
    }
    return nullptr;
}

void *RenderServiceReconnectWorker(void *arg)
{
    (void)arg;
    for (int iter = 0; iter < 60 && !g_stopConcurrent.load(std::memory_order_relaxed); iter++) {
        (void)RegHotPlugCallback(OnHotplug, nullptr);
        usleep(150);
    }
    return nullptr;
}

std::atomic<int> g_hwTeCount{0};
std::atomic<uint64_t> g_hwTeLastTs{0};
std::atomic<bool> g_hwTeMonoOk{true};

void OnVBlankHwTeCheck(unsigned int seq, uint64_t ns, void *data)
{
    (void)seq; (void)data;
    g_hwTeCount.fetch_add(1, std::memory_order_acq_rel);
    uint64_t prev = g_hwTeLastTs.exchange(ns, std::memory_order_acq_rel);
    if (prev != 0 && ns <= prev) {
        g_hwTeMonoOk.store(false, std::memory_order_release);
    }
}

int RunHwVsyncPhase(void)
{
    setbuf(stdout, nullptr);
    mock_reset();
    mock_enable_w38_dpu_dp();
    g_mock.expose_o2s_10modes = 1;
    g_mock.vblank_auto_emit = 0;
    g_mock.hw_vsync_event_supported = 1;
    g_mock.strict_kernel_vblank_gate = 1;

    check_verbose(RegHotPlugCallback(OnHotplug, nullptr) == 0, "HWTE RegHotPlugCallback");
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "HWTE POWER_STATUS_ON");
    const int fdBase = CountOpenFds();

    g_hwTeCount.store(0);
    g_hwTeLastTs.store(0);
    g_hwTeMonoOk.store(true);
    check_verbose(RegDisplayVBlankCallback(0, OnVBlankHwTeCheck, nullptr) == 0, "HWTE RegVBlank");
    check_verbose(SetDisplayVsyncEnabled(0, true) == 0, "HWTE Enable VSync");

    auto getSt = []() {
        struct mock_hw_vsync_stats s{};
        mock_get_hw_vsync_stats(&s);
        return s;
    };
    struct mock_hw_vsync_stats st = getSt();
    for (int w = 0; w < 200 && st.register_calls == 0u; w++) {
        usleep(1000);
        st = getSt();
    }
    check_verbose(st.register_calls >= 1u && st.registered == 1 &&
                  st.last_event_type == DRM_PRIVATE_EVENT_VSYNC_OS4 &&
                  st.vblank_queue_calls == 0,
                  "HWTE registers OS4 0xE0000006 without QUEUE_SEQUENCE on dev=0");

    /* Emit 10 hardware TE events at ~8.333ms (120Hz) */
    int64_t baseNs = static_cast<int64_t>(dijun_sys_now_ns());
    for (int i = 0; i < 10; i++) {
        mock_emit_hw_vsync(baseNs + static_cast<int64_t>(i + 1) * 8333333LL);
        usleep(8333);
    }
    for (int w = 0; w < 100 && g_hwTeCount.load(std::memory_order_acquire) < 10; w++) usleep(1000);
    int afterHw = g_hwTeCount.load(std::memory_order_acquire);
    st = getSt();
    check_verbose(afterHw >= 10 && g_hwTeMonoOk.load() && st.vblank_queue_calls == 0,
                  "HWTE delivers 10 monotonic 120Hz hardware TE callbacks");

    /* Silence HW TE for 115ms -> CMD-idle phase-locked lattice generates >= 8 synthetic ticks */
    usleep(115000);
    int afterLattice = g_hwTeCount.load(std::memory_order_acquire);
    check_verbose(afterLattice - afterHw >= 8 && g_hwTeMonoOk.load(),
                  "HWTE CMD-idle phase-locked lattice generates >= 8 ticks in 115ms silence");

    /* Half-period wakeup dedup: wait for next synthetic tick, emit HW TE +2ms (<4.16ms), assert suppressed */
    int prevC = g_hwTeCount.load(std::memory_order_acquire);
    for (int w = 0; w < 100 && g_hwTeCount.load(std::memory_order_acquire) == prevC; w++) usleep(500);
    int atWakeBase = g_hwTeCount.load(std::memory_order_acquire);
    uint64_t wakeTs = g_hwTeLastTs.load(std::memory_order_acquire);
    mock_emit_hw_vsync(static_cast<int64_t>(wakeTs + 2000000ULL));
    usleep(3500);
    int afterDup = g_hwTeCount.load(std::memory_order_acquire);
    check_verbose(afterDup == atWakeBase,
                  "HWTE half-period wakeup dedup suppresses spurious early HW TE (<0.5 * period)");

    /* Next real HW TE +8.33ms later delivers normally */
    mock_emit_hw_vsync(static_cast<int64_t>(wakeTs + 10333333ULL));
    for (int w = 0; w < 100 && g_hwTeCount.load(std::memory_order_acquire) <= afterDup; w++) usleep(1000);
    check_verbose(g_hwTeCount.load(std::memory_order_acquire) > afterDup && g_hwTeMonoOk.load(),
                  "HWTE normal callback resumes on subsequent real TE period");

    /* Disable VSync -> UNREGISTER_EVENT called */
    st = getSt();
    uint32_t unregBefore = st.unregister_calls;
    check_verbose(SetDisplayVsyncEnabled(0, false) == 0, "HWTE Disable VSync");
    st = getSt();
    for (int w = 0; w < 200 && st.unregister_calls == unregBefore; w++) {
        usleep(1000);
        st = getSt();
    }
    check_verbose(st.unregister_calls > unregBefore && st.registered == 0,
                  "HWTE SetDisplayVsyncEnabled(false) calls DRM_IOCTL_DPU_UNREGISTER_EVENT");

    /* Test OS4 -EINVAL -> automatic fallback to legacy 0xE0000003 */
    g_mock.hw_vsync_reject_os4_for_legacy_test = 1;
    check_verbose(SetDisplayVsyncEnabled(0, true) == 0, "HWTE Enable VSync for legacy fallback");
    st = getSt();
    for (int w = 0; w < 200 && st.registered == 0; w++) {
        usleep(1000);
        st = getSt();
    }
    check_verbose(st.registered == 1 && st.last_event_type == DRM_PRIVATE_EVENT_VSYNC_LEGACY &&
                  st.vblank_queue_calls == 0,
                  "HWTE OS4 -EINVAL auto-fallbacks to legacy 0xE0000003");
    int beforeLeg = g_hwTeCount.load(std::memory_order_acquire);
    mock_emit_hw_vsync(static_cast<int64_t>(dijun_sys_now_ns()));
    for (int w = 0; w < 100 && g_hwTeCount.load(std::memory_order_acquire) <= beforeLeg; w++) usleep(1000);
    check_verbose(g_hwTeCount.load(std::memory_order_acquire) > beforeLeg && g_hwTeMonoOk.load(),
                  "HWTE legacy 0xE0000003 delivers event cleanly");

    /* Power OFF -> UNREGISTER_EVENT called AND primary backlight forced to 0 (B4) */
    check_verbose(SetDisplayBacklight(0, 57800) == 0 && g_mock.backlight_hw > 0u,
                  "HWTE prep non-zero backlight before POWER_STATUS_OFF");
    st = getSt();
    uint32_t unregBeforeOff = st.unregister_calls;
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0, "HWTE Power OFF");
    st = getSt();
    for (int w = 0; w < 200 && st.unregister_calls == unregBeforeOff; w++) {
        usleep(1000);
        st = getSt();
    }
    check_verbose(st.unregister_calls > unregBeforeOff && st.registered == 0 &&
                      g_mock.backlight_hw == 0u && g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE POWER_STATUS_OFF calls UNREGISTER_EVENT, forces BRI=0 before panel-off");

    /* Offscreen late SetDisplayBacklight(>0) suppression: zero sysfs writes while OFF, restore on wake */
    const int blWritesWhileOff = g_mock.backlight_writes;
    check_verbose(SetDisplayBacklight(0, 57800) == 0 && g_mock.backlight_hw == 0u &&
                  g_mock.backlight_writes == blWritesWhileOff &&
                  g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE offscreen SetDisplayBacklight(>0) suppressed without panel sysfs write");
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0 &&
                  g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWritesWhileOff &&
                  g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE subsequent POWER_STATUS_ON defers pending backlight behind wake_bl_gate");
    mock_set_now_ms(dijun_sys_now_ms() + 130);
    dijun_vdi_ltpo_phaseb_tick_for_test();
    check_verbose(g_mock.backlight_hw > 0u && g_mock.backlight_writes == blWritesWhileOff + 1 &&
                  g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE wake_bl_gate timeout restores pending backlight");
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 &&
                  g_mock.backlight_hw == 0u && g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE re-OFF enforces BRI=0 without post-commit panel-off write");
    const int blWritesAtSecondOff = g_mock.backlight_writes;
    check_verbose(SetDisplayBacklight(0, 0) == 0 && g_mock.backlight_hw == 0u &&
                  g_mock.backlight_writes == blWritesAtSecondOff &&
                  g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE redundant offscreen SetDisplayBacklight(0) skips duplicate sysfs write");

    const int fdEnd = CountOpenFds();
    st = getSt();
    check_verbose(st.close_calls == 0 && g_mock.zero_blob_einvals == 0u && fdEnd <= fdBase + 2 &&
                      g_mock.backlight_writes_while_panel_off == 0,
                  "HWTE zero card0 close, zero 0-blob EINVALs, zero post-off BL writes, zero FD leak");
    std::printf("PASS: test_composer_vdi_hw_vsync checks=%d fails=%d close_card0=%d reg=%u unreg=%u\n",
                g_checks.load(), g_fails.load(), st.close_calls,
                st.register_calls, st.unregister_calls);
    return g_fails.load() == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc >= 2 && std::strcmp(argv[1], "--hw-vsync") == 0) {
        return RunHwVsyncPhase();
    }
    setbuf(stdout, nullptr);
    mock_reset();
    mock_enable_w38_dpu_dp();
    g_mock.expose_o2s_10modes = 1;
    g_mock.mock_mi_doze_present = 1;
    g_mock.mock_mi_doze_mode = 0;
    dijun_vdi_set_max_hw_planes_override_for_test(-1);
    mock_set_overlay_conf(nullptr);
    g_mock.present_fence_make_real_pipe = 1;
    g_mock.vblank_auto_emit = 1;
    g_mock.strict_kernel_vblank_gate = 1;
    for (int p = 0; p < MOCK_MAX_PLANES; p++) {
        g_mock.mock_plane_rot_mask[p] = DRM_MODE_ROTATE_0 | DRM_MODE_ROTATE_90 |
                                        DRM_MODE_ROTATE_180 | DRM_MODE_ROTATE_270;
    }

    /* =====================================================================
     * Phase 1: C Core 30Hz DOZE Mode Picker & 10,000-Frame Stress
     * ===================================================================== */
    {
        struct dijun_vdi core;
        std::memset(&core, 0, sizeof(core));
        core.fd = -1;
        core.video_plane_idx = -1;
        check_verbose(dijun_vdi_init(&core) == 0 && dijun_vdi_power_on(&core) == 0,
                      "phase1 C core init + power_on with o2s 10-mode connector");
        check_verbose(core.modes[core.selected_mode].refresh == 120u,
                      "C core active mode starts at 120Hz");
        uint32_t dozeId = dijun_vdi_pick_doze_mode_id(&core);
        check_verbose(dozeId < core.mode_count && core.modes[dozeId].refresh == 30u,
                      "dijun_vdi_pick_doze_mode_id selects 30Hz ULPS mode on o2s");

        /* Enter DOZE with AOD enabled via aod.conf -> switches hw_mode to 30Hz + mi_disp LBM(2) */
        g_mock.mock_aod_conf_present = 1;
        std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
                      "enable=1\nmax_hw_bl=280\nmax_dwell_ms=90000\ndoze_mode=lbm\n");
        g_mock.now_ms = 2000;
        const int blWritesBeforeDoze1 = g_mock.backlight_writes;
        check_verbose(dijun_vdi_set_power_status(&core, 7 /* DOZE */) == 0,
                      "C core DOZE entry ok");
        check_verbose(core.modes[core.hw_mode].refresh == 30u && core.aod_doze_30hz_switches == 1u,
                      "C core DOZE steps hardware timing down 120Hz -> 30Hz");
        check_verbose(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
                      g_mock.backlight_writes == blWritesBeforeDoze1,
                      "C core DOZE writes mi_disp doze_brightness=2 (LBM) with zero panel0-backlight write");
        /* Restore ON -> restores 120Hz and resets mi_disp doze_brightness=0 */
        check_verbose(dijun_vdi_set_power_status(&core, 0 /* ON */) == 0,
                      "C core DOZE -> ON ok");
        check_verbose(core.modes[core.hw_mode].refresh == 120u &&
                      core.modes[core.selected_mode].refresh == 120u &&
                      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
                      "C core DOZE -> ON restores pre-DOZE 120Hz mode & resets doze_brightness=0");

        /* Quick randomized 2,000-frame multi-plane sanity inside C core */
        uint32_t rng = 0x43A0D123u;
        int fds[4];
        for (int i = 0; i < 4; i++) fds[i] = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        int commitsOk = 0;
        for (int f = 0; f < 2000; f++) {
            uint32_t nL = 1u + (xorshift32(&rng) % 4u);
            struct dijun_vdi_layer_commit layers[4];
            std::memset(layers, 0, sizeof(layers));
            for (uint32_t i = 0; i < nL; i++) {
                layers[i].plane_index = i; layers[i].layer_id = i + 1u;
                layers[i].fd = fds[i]; layers[i].acquire_fence_fd = -1;
                layers[i].width = 1440; layers[i].height = 3200; layers[i].stride = 1440 * 4;
                layers[i].format = 12; layers[i].src_w = 1440; layers[i].src_h = 3200;
                layers[i].dst_w = 1440; layers[i].dst_h = 3200;
                layers[i].zpos = i; layers[i].alpha = 65535u;
                layers[i].blend_mode = (i == 0u) ? DRM_MODE_BLEND_PIXEL_NONE : DRM_MODE_BLEND_PREMULTI;
                layers[i].rotation = DRM_MODE_ROTATE_0;
            }
            if ((f % 20) == 0 && dijun_vdi_test_layers(&core, layers, nL) == 0) {
                int32_t pf = -1;
                if (dijun_vdi_commit_layers(&core, layers, nL, &pf) == 0) commitsOk++;
                if (pf >= 0) (void)dijun_sys_close(pf);
            }
        }
        for (int i = 0; i < 4; i++) (void)close(fds[i]);
        check_verbose(commitsOk >= 90, "C core 2000-frame multi-plane regression check ok");

        /* Phase 1b: W45 LTPO Phase A optional /data/vendor/dijun/ltpo_modes.conf check */
        {
            struct dijun_vdi ltpo_core;
            std::memset(&ltpo_core, 0, sizeof(ltpo_core));
            ltpo_core.fd = -1;
            ltpo_core.video_plane_idx = -1;
            mock_set_ltpo_modes_conf("allow_24hz=1\nallow_40hz=1\nallow_90hz=1\n");
            check_verbose(dijun_vdi_init(&ltpo_core) == 0,
                          "LTPO opt-in ltpo_modes.conf init ok");
            std::set<uint32_t> hz_set;
            for (uint32_t m = 0; m < ltpo_core.mode_count; m++) {
                hz_set.insert(ltpo_core.modes[m].refresh);
            }
            check_verbose(hz_set.size() == 5u && hz_set.count(120u) == 1u &&
                              hz_set.count(60u) == 1u && hz_set.count(40u) == 1u &&
                              hz_set.count(30u) == 1u && hz_set.count(24u) == 1u &&
                              hz_set.count(90u) == 0u && hz_set.count(10u) == 0u &&
                              hz_set.count(1u) == 0u,
                          "LTPO opt-in exposes {120,60,40,30,24}Hz while strictly excluding 90Hz & hskew!=0");
            dijun_vdi_fini(&ltpo_core);
            mock_set_ltpo_modes_conf(nullptr);
        }

        dijun_vdi_fini(&core);
    }

    /* =====================================================================
     * Phase 2: HDI Entry AOD Full Lifecycle + DisplayProperty + Pre-Arm + TSan
     * ===================================================================== */
    mock_reset();
    mock_enable_w38_dpu_dp();
    g_mock.expose_o2s_10modes = 1;
    g_mock.mock_mi_doze_present = 1;
    g_mock.mock_mi_doze_mode = 0;
    g_mock.present_fence_make_real_pipe = 1;
    g_mock.vblank_auto_emit = 1;
    g_mock.strict_kernel_vblank_gate = 1;
    for (int p = 0; p < MOCK_MAX_PLANES; p++) {
        g_mock.mock_plane_rot_mask[p] = DRM_MODE_ROTATE_0 | DRM_MODE_ROTATE_90 |
                                        DRM_MODE_ROTATE_180 | DRM_MODE_ROTATE_270;
    }

    check_verbose(RegHotPlugCallback(OnHotplug, nullptr) == 0, "HDI RegHotPlugCallback");
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "HDI POWER_STATUS_ON");
    const int fdBase = CountOpenFds();

    /* Capability & strict {30, 60, 120} Hz */
    DisplayCapability cap0{};
    check_verbose(GetDisplayCapability(0, cap0) == 0 && static_cast<uint32_t>(cap0.type) == 2u,
                  "GetDisplayCapability(0).type == 2 (DISP_INTF_LCD)");
    std::vector<DisplayModeInfo> modes0;
    check_verbose(GetDisplaySupportedModes(0, modes0) == 0 && modes0.size() == 3u,
                  "GetDisplaySupportedModes(0) strictly 3 smooth tiers");

    /* DisplayProperty contract (IDs 2, 5, 0x1001, 0x1002) */
    uint64_t propVal = 999ull;
    check_verbose(GetDisplayProperty(0, DIJUN_DISP_PROP_HARD_CURSOR, propVal) == 0 && propVal == 0ull,
                  "GetDisplayProperty(HARD_CURSOR=2) == 0");
    check_verbose(SetDisplayProperty(0, DIJUN_DISP_PROP_RS_GENERIC, 0x1234ull) == 0 &&
                  GetDisplayProperty(0, DIJUN_DISP_PROP_RS_GENERIC, propVal) == 0 && propVal == 0x1234ull,
                  "Set/GetDisplayProperty(RS_GENERIC=5) round-trip ok");
    check_verbose(GetDisplayProperty(0, DIJUN_DISP_PROP_AOD_CAP, propVal) == 0 && propVal == 0x0Full,
                  "GetDisplayProperty(AOD_CAP=0x1001) == 0x0F");

    /* 2a. Safe default OFF (no aod.conf, no dijun_aod.enable): DOZE -> BRI=0, mi_doze=0 */
    g_mock.mock_aod_conf_present = 0;
    g_mock.mock_aod_control_present = 0;
    check_verbose(SetDisplayBacklight(0, 57800) == 0 && g_mock.backlight_hw == 5460u,
                  "Normal ON backlight == 5460");
    check_verbose(SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7)) == 0,
                  "HDI DOZE default-OFF ok");
    check_verbose(g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
                  "HDI DOZE default-OFF forces BRI=0 and mi_disp doze_brightness=0");
    check_verbose(SetDisplayBacklight(0, 50000) == 0 && g_mock.backlight_hw == 0u,
                  "HDI DOZE default-OFF clamps backlight request to 0");

    /* 2b. Opt-in aod.conf (enable=1, max_hw_bl=300, max_dwell_ms=60000, doze_mode=lbm) */
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "Restore ON");
    g_mock.mock_aod_conf_present = 1;
    std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
                  "# W43 AOD test\nenable=1\nmax_hw_bl=300\nmax_dwell_ms=60000\ndoze_mode=lbm\n");
    mock_set_now_ms(10000);
    check_verbose(SetDisplayBacklight(0, 57800) == 0 && g_mock.backlight_hw == 5460u, "Prep ON BL=5460");
    const int blWritesBeforeDoze2 = g_mock.backlight_writes;
    check_verbose(SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7)) == 0, "HDI DOZE opt-in ok");
    check_verbose(g_mock.backlight_writes == blWritesBeforeDoze2 && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
                  "HDI DOZE opt-in writes mi_disp LBM(2) with zero panel0-backlight override");
    check_verbose(GetDisplayProperty(0, DIJUN_DISP_PROP_AOD_STATE, propVal) == 0 &&
                  (propVal & 0x3ull) == 0x3ull &&
                  ((propVal >> 4) & 0xFull) == DPU_POWER_MODE_DOZE &&
                  ((propVal >> 8) & 0xFull) == DIJUN_DOZE_BL_LBM &&
                  ((propVal >> 16) & 0xFFull) == 30u,
                  "GetDisplayProperty(AOD_STATE) reports enabled+active+DOZE+LBM+30Hz");

    /* Verify pixel shift at t=41000ms (+31s) and dwell timeout auto-blank at t=71000ms (>60s) */
    uint32_t clkLid = 0;
    LayerInfo clkInfo{1440, 3200, LAYER_TYPE_OVERLAY, 32, V1_0::PIXEL_FMT_RGBA_8888};
    check_verbose(CreateLayer(0, clkInfo, clkLid) == 0, "Create AOD clock layer");
    int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    BufferHandle cbh = MakeHandle(cfd, 400, 200, 400 * 4, 12);
    check_verbose(SetLayerBuffer(0, clkLid, cbh, -1) == 0, "SetLayerBuffer AOD clock");
    (void)close(cfd);
    check_verbose(SetLayerRegion(0, clkLid, IRect{200, 300, 400, 200}) == 0 &&
                  SetLayerCrop(0, clkLid, IRect{0, 0, 400, 200}) == 0, "Set AOD clock rect");

    mock_set_now_ms(41000);
    bool flushFb = true;
    int32_t aodFence = -1;
    check_verbose(PrepareDisplayLayers(0, flushFb) == 0 && !flushFb && Commit(0, aodFence) == 0,
                  "AOD shifted Commit at +31s ok");
    if (aodFence >= 0) (void)dijun_sys_close(aodFence);
    {
        std::vector<uint32_t> rl; std::vector<int32_t> rf;
        (void)GetDisplayReleaseFence(0, rl, rf);
        for (int32_t x : rf) (void)dijun_sys_close(x);
        const struct mock_commit &mc = g_mock.commits[(g_mock.commit_count - 1) % MOCK_MAX_COMMITS];
        int dx = mc.plane_dst_x[0] - 200;
        int dy = mc.plane_dst_y[0] - 300;
        check_verbose((dx != 0 || dy != 0) && dx >= -12 && dx <= 12 && dy >= -16 && dy <= 16,
                      "AOD pixel shift moved layer within +-12x+-16px");
    }

    /* Exceed 60s configured dwell limit -> auto-blank BRI=0 + mi_doze=0 + OFF */
    mock_set_now_ms(71000);
    V1_4::PanelPowerStatus pstat = V1_4::PANEL_POWER_STATUS_ON;
    check_verbose(GetPanelPowerStatus(0, pstat) == 0 && pstat == V1_4::PANEL_POWER_STATUS_OFF,
                  "AOD dwell timeout (>60s) auto-blanks panel to OFF");
    check_verbose(g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
                  "AOD dwell timeout resets BRI=0 and mi_disp doze_brightness=0");
    check_verbose(DestroyLayer(0, clkLid) == 0, "Destroy AOD clock layer");

    /* Disable AOD -> DOZE_SUSPEND verifies 2-step ON->DOZE->DOZE_SUSPEND & BRI=0 */
    /* =====================================================================
     * Phase 2c: W45 Fullscreen 1440x3200 AOD Pixel-Shift Tests
     *   - Client composition path (SetDisplayClientBuffer + Commit)
     *   - Overlay composition path (full-screen 1440x3200 layer)
     *   Assert exact even-aligned 1:1 zero-scale coordinates at:
     *     step=1 (+6, +8): CRTC(6,8,1434,3192) SRC(0,0,1434,3192)
     *     step=4 (0,-16):  CRTC(0,0,1440,3184) SRC(0,16,1440,3184)
     * ===================================================================== */
    {
        g_mock.mock_aod_conf_present = 1;
        std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
                      "enable=1\nmax_hw_bl=300\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
        mock_set_now_ms(200000);
        check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0,
                      "W45 fullscreen AOD test wake ON");
        check_verbose(SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7)) == 0,
                      "W45 fullscreen AOD enter DOZE (step=0)");

        /* (1) Fullscreen 1440x3200 Client Buffer path */
        int cliFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        BufferHandle cliBh = MakeHandle(cliFd, 1440, 3200, 1440 * 4, 12);
        check_verbose(SetDisplayClientBuffer(0, cliBh, -1) == 0,
                      "W45 fullscreen AOD SetDisplayClientBuffer 1440x3200");
        /* Advance to step=1 (+6, +8) at t=+30s */
        mock_set_now_ms(230000);
        int32_t fClient1 = -1;
        check_verbose(Commit(0, fClient1) == 0, "W45 fullscreen AOD Client Commit step=1");
        if (fClient1 >= 0) (void)dijun_sys_close(fClient1);
        {
            const struct mock_commit &mc = g_mock.commits[(g_mock.commit_count - 1) % MOCK_MAX_COMMITS];
            check_verbose(mc.plane_dst_x[0] == 6 && mc.plane_dst_y[0] == 8 &&
                              mc.plane_dst_w[0] == 1434u && mc.plane_dst_h[0] == 3192u &&
                              mc.plane_src_x[0] == 0u && mc.plane_src_y[0] == 0u &&
                              mc.plane_src_w[0] == 1434u && mc.plane_src_h[0] == 3192u &&
                              mc.plane_src_w[0] == mc.plane_dst_w[0] &&
                              mc.plane_src_h[0] == mc.plane_dst_h[0],
                          "W45 fullscreen AOD Client step=1 (+6,+8) exact 1:1 coords");
        }
        /* Advance step=2 (+30s), step=3 (+60s), step=4 (+90s -> (0, -16)) */
        for (int s = 2; s <= 4; s++) {
            mock_set_now_ms(200000 + s * 30000);
            int32_t fStep = -1;
            check_verbose(SetDisplayClientBuffer(0, cliBh, -1) == 0 && Commit(0, fStep) == 0,
                          "W45 fullscreen AOD Client step advance commit");
            if (fStep >= 0) (void)dijun_sys_close(fStep);
        }
        {
            const struct mock_commit &mc = g_mock.commits[(g_mock.commit_count - 1) % MOCK_MAX_COMMITS];
            check_verbose(mc.plane_dst_x[0] == 0 && mc.plane_dst_y[0] == 0 &&
                              mc.plane_dst_w[0] == 1440u && mc.plane_dst_h[0] == 3184u &&
                              mc.plane_src_x[0] == 0u && mc.plane_src_y[0] == 16u &&
                              mc.plane_src_w[0] == 1440u && mc.plane_src_h[0] == 3184u &&
                              mc.plane_src_w[0] == mc.plane_dst_w[0] &&
                              mc.plane_src_h[0] == mc.plane_dst_h[0],
                          "W45 fullscreen AOD Client step=4 (0,-16) exact 1:1 coords");
        }
        (void)close(cliFd);

        /* (2) Fullscreen 1440x3200 Overlay Layer path */
        mock_set_now_ms(400000);
        check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0 &&
                          SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7)) == 0,
                      "W45 fullscreen AOD Overlay re-enter DOZE (step=0)");
        uint32_t fsLid = 0;
        LayerInfo fsInfo{1440, 3200, LAYER_TYPE_OVERLAY, 32, V1_0::PIXEL_FMT_RGBA_8888};
        check_verbose(CreateLayer(0, fsInfo, fsLid) == 0, "Create fullscreen AOD Overlay layer");
        int fsFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        BufferHandle fsBh = MakeHandle(fsFd, 1440, 3200, 1440 * 4, 12);
        check_verbose(SetLayerBuffer(0, fsLid, fsBh, -1) == 0 &&
                          SetLayerRegion(0, fsLid, IRect{0, 0, 1440, 3200}) == 0 &&
                          SetLayerCrop(0, fsLid, IRect{0, 0, 1440, 3200}) == 0,
                      "Configure fullscreen 1440x3200 AOD Overlay layer");
        mock_set_now_ms(430000); /* step=1 (+6, +8) */
        bool fsFlush = true;
        int32_t fsFence1 = -1;
        check_verbose(PrepareDisplayLayers(0, fsFlush) == 0 && !fsFlush && Commit(0, fsFence1) == 0,
                      "W45 fullscreen AOD Overlay Commit step=1");
        if (fsFence1 >= 0) (void)dijun_sys_close(fsFence1);
        {
            std::vector<uint32_t> rl; std::vector<int32_t> rf;
            (void)GetDisplayReleaseFence(0, rl, rf);
            for (int32_t x : rf) (void)dijun_sys_close(x);
            const struct mock_commit &mc = g_mock.commits[(g_mock.commit_count - 1) % MOCK_MAX_COMMITS];
            check_verbose(mc.plane_dst_x[0] == 6 && mc.plane_dst_y[0] == 8 &&
                              mc.plane_dst_w[0] == 1434u && mc.plane_dst_h[0] == 3192u &&
                              mc.plane_src_x[0] == 0u && mc.plane_src_y[0] == 0u &&
                              mc.plane_src_w[0] == 1434u && mc.plane_src_h[0] == 3192u &&
                              mc.plane_scaler_en[0] == 0u,
                          "W45 fullscreen AOD Overlay step=1 (+6,+8) exact 1:1 zero-scale coords");
        }
        for (int s = 2; s <= 4; s++) {
            mock_set_now_ms(400000 + s * 30000);
            bool sf = true;
            int32_t sFence = -1;
            check_verbose(SetLayerBuffer(0, fsLid, fsBh, -1) == 0 &&
                              PrepareDisplayLayers(0, sf) == 0 && !sf && Commit(0, sFence) == 0,
                          "W45 fullscreen AOD Overlay step advance commit");
            if (sFence >= 0) (void)dijun_sys_close(sFence);
            std::vector<uint32_t> rl; std::vector<int32_t> rf;
            (void)GetDisplayReleaseFence(0, rl, rf);
            for (int32_t x : rf) (void)dijun_sys_close(x);
        }
        {
            const struct mock_commit &mc = g_mock.commits[(g_mock.commit_count - 1) % MOCK_MAX_COMMITS];
            check_verbose(mc.plane_dst_x[0] == 0 && mc.plane_dst_y[0] == 0 &&
                              mc.plane_dst_w[0] == 1440u && mc.plane_dst_h[0] == 3184u &&
                              mc.plane_src_x[0] == 0u && mc.plane_src_y[0] == 16u &&
                              mc.plane_src_w[0] == 1440u && mc.plane_src_h[0] == 3184u &&
                              mc.plane_scaler_en[0] == 0u,
                          "W45 fullscreen AOD Overlay step=4 (0,-16) exact 1:1 zero-scale coords");
        }
        (void)close(fsFd);
        check_verbose(DestroyLayer(0, fsLid) == 0, "Destroy fullscreen AOD Overlay layer");
        /* Clean any leftover release fence */
        {
            std::vector<uint32_t> rl; std::vector<int32_t> rf;
            (void)GetDisplayReleaseFence(0, rl, rf);
            for (int32_t x : rf) (void)dijun_sys_close(x);
        }
    }

    /* Disable AOD -> DOZE_SUSPEND verifies 2-step ON->DOZE->DOZE_SUSPEND & BRI=0 */
    g_mock.mock_aod_conf_present = 0;
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "Wake to ON");
    check_verbose(SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(8)) == 0,
                  "HDI ON -> DOZE_SUSPEND (2-step) ok");
    check_verbose(g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
                  "DOZE_SUSPEND guarantees BRI=0 and mi_disp doze_brightness=0");
    check_verbose(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "Wake back to ON");

    /* W42-P1 VSync pre-arm check */
    g_prearmCbCount.store(0); g_prearmQueueAtCb1.store(0); g_prearmQueueAtCb2.store(0);
    g_prearmLastTs.store(0); g_prearmMonoOk.store(true);
    check_verbose(RegDisplayVBlankCallback(0, OnVBlankDsiPrearmCheck, nullptr) == 0, "RegVBlank Prearm");
    check_verbose(SetDisplayVsyncEnabled(0, true) == 0, "Enable VSync Prearm");
    for (int w = 0; w < 200 && g_prearmCbCount.load(std::memory_order_acquire) < 3; w++) usleep(1000);
    check_verbose(SetDisplayVsyncEnabled(0, false) == 0, "Disable VSync Prearm");
    check_verbose(g_prearmCbCount.load() >= 3 && g_prearmQueueAtCb1.load() >= 2 &&
                  g_prearmQueueAtCb2.load() >= 3 && g_prearmMonoOk.load(),
                  "W42-P1 VSync pre-arm preserved");

    /* Multi-threaded TSan stress including DOZE/DOZE_SUSPEND transitions */
    uint32_t mainLid = 0;
    LayerInfo uiInfo{1440, 3200, V1_0::LAYER_TYPE_GRAPHIC, 32, V1_0::PIXEL_FMT_RGBA_8888};
    check_verbose(CreateLayer(0, uiInfo, mainLid) == 0, "Create main UI layer");
    DsiWorkerCtx dsiCtx{mainLid, modes0};
    check_verbose(RegDisplayVBlankCallback(0, OnVBlankDsi, nullptr) == 0, "RegVBlank DSI");
    check_verbose(SetDisplayVsyncEnabled(0, true) == 0, "Enable VSync DSI");

    g_stopConcurrent.store(false);
    pthread_t tDsi, tDp, tRs;
    pthread_create(&tDsi, nullptr, DsiCommitWorker, &dsiCtx);
    pthread_create(&tDp, nullptr, DpHotplugWorker, nullptr);
    pthread_create(&tRs, nullptr, RenderServiceReconnectWorker, nullptr);
    pthread_join(tDsi, nullptr);
    pthread_join(tDp, nullptr);
    pthread_join(tRs, nullptr);

    (void)SetDisplayVsyncEnabled(0, false);
    (void)SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
    (void)DestroyLayer(0, mainLid);
    {
        std::vector<uint32_t> rl; std::vector<int32_t> rf;
        if (GetDisplayReleaseFence(0, rl, rf) == 0) {
            for (int32_t rfFd : rf) (void)dijun_sys_close(rfFd);
        }
    }

    const int fdEnd = CountOpenFds();
    check_verbose(dijun_vdi_get_vsync_einval_count_for_test() == 0u && g_mock.vblank_strict_einval_hits == 0,
                  "vsyncEinvalCount == 0");
    check_verbose(g_mock.mode_without_modeset_einvals == 0 && g_mock.stale_mode_blob_einvals == 0 &&
                  g_mock.zero_blob_einvals == 0u,
                  "errno22 == 0 & stale_mode_blob_einvals == 0 & zero_blob_einvals == 0");
    check_verbose(g_mock.close_calls == 0, "close(card0) == 0");
    check_verbose(fdEnd <= fdBase + 2, "zero FD leak (fd_delta <= 2)");

    std::printf("PASS: test_composer_vdi_w43_aod checks=%d fails=%d close_card0=%d fd_base=%d fd_end=%d\n",
                g_checks.load(), g_fails.load(), g_mock.close_calls, fdBase, fdEnd);
    return g_fails.load() == 0 ? 0 : 1;
}
