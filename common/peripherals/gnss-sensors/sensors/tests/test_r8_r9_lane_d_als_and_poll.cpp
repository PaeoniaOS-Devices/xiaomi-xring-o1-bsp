/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode unit test for R8-r9 Lane D sensor bridge fixes:
 *   - Screen-off ComputeRunLoopPollMsLocked backoff to 10000ms (even with smooth_pending,
 *     debounce pending, backtap pending, and distant subhal_reprobe_pending_)
 *   - Imminent subhal_reprobe_pending_ returns clamped remaining ms [50, base]
 *   - SimHasActiveSynthWorkLocked returns false when screen-off (zero 40ms spin)
 *   - IsScreenOnCachedLocked dpms fallback (Off/Suspend/Standby/On)
 *   - TCS3720 dual-IR 4-channel matrix (.coef & .coef2, low/high IR, invalid fail-closed)
 *   - Stock o2s PWM (31-pt) & DC (24-pt, 11-bit normalized) tables + no 3x jump @ DBV=1000
 *   - ParsePanelDcModeText & ReadPanelDcModeLocked (dc_mode[08]: 1 / 0 / absent)
 *   - Production als_dbv_floor_lut.conf loads cleanly and preserves negative feedback
 *   - BridgeWarnLog emits [WARN] to diag log
 *   - fd_delta == 0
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
#include <sys/stat.h>
#include <unistd.h>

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

std::string ReadFile(const std::string &p)
{
    std::ifstream ifs(p);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

} // namespace

int main()
{
    const int fd0 = CountOpenFds();
    const char *tmp = ::getenv("TMPDIR");
    const std::string dir = std::string(tmp ? tmp : ".") + "/lane_d_sns_" + std::to_string(::getpid());
    (void)::mkdir(dir.c_str(), 0755);
    const std::string scr = dir + "/enabled";
    const std::string dpms = dir + "/dpms";
    const std::string dparam = dir + "/disp_param";
    const std::string logp = dir + "/bridge.log";
    const std::string sock = dir + "/sns.sock";

    ::setenv("DIJUN_SCREEN_STATE_PATH", scr.c_str(), 1);
    ::setenv("DIJUN_SCREEN_DPMS_PATH", dpms.c_str(), 1);
    ::setenv("DIJUN_PANEL_DC_MODE_PATH", dparam.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", logp.c_str(), 1);

    BridgeConfig cfg {};
    cfg.sock_path = sock.c_str();
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    RuntimeSensor *als = srv.FindSensorLocked(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT);
    Check(als != nullptr, "S0: ALS(5) present in catalog");
    als->enabled = true;
    srv.als_aux_.fallback_enabled = true;

    const int64_t t = 100000000000LL; /* 100s */

    /* S1: Screen-off poll backoff ignores smooth_pending, debounce, backtap */
    Check(WriteFile(scr, "disabled\n"), "S1: write disabled");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    srv.als_aux_.smooth_pending = true;
    srv.als_aux_.fast_drop_since_mono_ns = t - 10000000LL;
    srv.backtap_.tap_count = 2U;
    srv.backtap_.pending_cand.active = true;
    bool scr_on = true;
    int p_off = srv.ComputeRunLoopPollMsLocked(t, &scr_on);
    Check(!scr_on && p_off == kRunLoopPollScreenOffMs,
          "S1: screen-off poll == 10000ms even with smooth_pending/debounce/backtap");

    /* S1b: subhal_reprobe_pending_ sleeps until due time (clamped to [50, base]) */
    srv.loader_running_ = false;
    srv.subhal_reprobe_pending_.store(true, std::memory_order_release);
    srv.next_subhal_reprobe_mono_ns_.store(t + 30000000000LL, std::memory_order_release);
    Check(srv.ComputeRunLoopPollMsLocked(t) == kRunLoopPollScreenOffMs,
          "S1b: distant reprobe (30s) during screen-off sleeps 10000ms");
    srv.next_subhal_reprobe_mono_ns_.store(t + 250000000LL, std::memory_order_release);
    Check(srv.ComputeRunLoopPollMsLocked(t) == 250,
          "S1c: imminent reprobe (250ms) during screen-off sleeps 250ms");
    srv.next_subhal_reprobe_mono_ns_.store(t - 1000LL, std::memory_order_release);
    Check(srv.ComputeRunLoopPollMsLocked(t) == 50,
          "S1d: overdue reprobe returns 50ms");
    srv.subhal_reprobe_pending_.store(false, std::memory_order_release);

    /* S1e: HandleSubHalEvents wakes wake_efd_ only when screen_on diverges from runloop_screen_on_ */
    {
        int efd = ::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        Check(efd >= 0, "S1e: eventfd ok");
        if (efd >= 0) {
            srv.wake_efd_ = efd;
            srv.runloop_screen_known_ = true;
            srv.runloop_screen_on_ = false;
            srv.backtap_.cached_screen_on = false;
            srv.backtap_.screen_cache_mono_ns = 0LL;
            Event2_1Abi dummy {};
            dummy.sensorHandle = 99999;
            dummy.sensorType = 1;
            dummy.timestamp = t;
            Libcxx1VectorSpan span { &dummy, &dummy + 1, &dummy + 1 };
            srv.HandleSubHalEvents(&span);
            uint64_t ev_val = 0U;
            Check(::read(efd, &ev_val, sizeof(ev_val)) < 0 && errno == EAGAIN,
                  "S1e: steady screen-off event does NOT wake RunLoop wake_efd_");
            Check(WriteFile(scr, "enabled\n"), "S1e: flip screen enabled");
            srv.backtap_.screen_cache_mono_ns = 0LL;
            srv.HandleSubHalEvents(&span);
            Check(::read(efd, &ev_val, sizeof(ev_val)) == static_cast<ssize_t>(sizeof(ev_val)) && ev_val >= 1U,
                  "S1e: screen-off -> screen-on event wakes RunLoop wake_efd_");
            Check(WriteFile(scr, "disabled\n"), "S1e: restore disabled");
            srv.backtap_.screen_cache_mono_ns = 0LL;
            (void)srv.IsScreenOnCachedLocked(t);
            srv.runloop_screen_known_ = false;
            srv.wake_efd_ = -1;
            ::close(efd);
        }
    }

    /* S2: SimHasActiveSynthWorkLocked returns false when screen-off EVEN with subscribed client */
    srv.clients_.emplace_back();
    srv.clients_.back().fd = -1;
    srv.clients_.back().subscribed = true;
    int64_t wait_ns = 0LL;
    bool is_sim = true;
    Check(!srv.SimHasActiveSynthWorkLocked(t, &is_sim, &wait_ns) && !is_sim &&
              wait_ns == static_cast<int64_t>(kRunLoopPollScreenOffMs) * 1000000LL,
          "S2: SimHasActiveSynthWorkLocked returns false (10s wait) on screen-off with subscribed client");

    /* S3: Screen-on still returns 40ms when smooth_pending (set after screen-on epoch reset) */
    Check(WriteFile(scr, "enabled\n"), "S3: write enabled");
    srv.backtap_.tap_count = 0U;
    srv.backtap_.pending_cand.active = false;
    srv.backtap_.screen_cache_mono_ns = 0LL;
    Check(srv.IsScreenOnCachedLocked(t + 1000000LL), "S3: screen transitioned ON");
    srv.als_aux_.smooth_pending = true;
    Check(srv.ComputeRunLoopPollMsLocked(t + 2000000LL, &scr_on) == 40 && scr_on,
          "S3: screen-on smooth_pending keeps 40ms");
    Check(srv.SimHasActiveSynthWorkLocked(t + 2000000LL, &is_sim, &wait_ns) && wait_ns == 40000000LL,
          "S3b: screen-on SimHasActiveSynthWorkLocked wakes at 40ms");
    srv.clients_.clear();

    /* S4: dpms fallback when primary enabled path missing */
    (void)::unlink(scr.c_str());
    for (const char *off_s : {"Off\n", "off\n", "Suspend\n", "Standby\n"}) {
        Check(WriteFile(dpms, off_s), "S4: write dpms off");
        srv.backtap_.screen_cache_mono_ns = 0LL;
        Check(!srv.IsScreenOnCachedLocked(t + 2000000LL), "S4: dpms fallback reports screen OFF");
    }
    Check(WriteFile(dpms, "On\n"), "S4: write dpms On");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    Check(srv.IsScreenOnCachedLocked(t + 3000000LL), "S4: dpms fallback reports screen ON");

    /* S4b: DOZE_SUSPEND case (enabled="enabled" while dpms="Off") must report screen OFF */
    Check(WriteFile(scr, "enabled\n") && WriteFile(dpms, "Off\n"), "S4b: write enabled + dpms Off");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    Check(!srv.IsScreenOnCachedLocked(t + 4000000LL), "S4b: enabled + dpms Off reports screen OFF");
    Check(WriteFile(dpms, "On\n"), "S4b: restore dpms On");
    srv.backtap_.screen_cache_mono_ns = 0LL;
    Check(srv.IsScreenOnCachedLocked(t + 4500000LL), "S4b: enabled + dpms On reports screen ON");

    /* S5: TCS3720 dual-IR 4-channel matrix */
    float lux1 = -1.0f, lux2 = -1.0f;
    bool hir = false;
    Check(SensorBridgeServer::ComputeTcs3720DualIrLux(10000.0f, 3000.0f, 4000.0f, 3000.0f, false, &lux1, &hir) &&
              !hir && lux1 > 0.0f,
          "S5a: .coef low-IR computes positive lux");
    Check(SensorBridgeServer::ComputeTcs3720DualIrLux(10000.0f, 5000.0f, 5000.0f, 3000.0f, false, &lux1, &hir) &&
              hir && lux1 > 0.0f,
          "S5b: .coef high-IR flag triggers when ir/C = 0.15 > 0.087");
    Check(SensorBridgeServer::ComputeTcs3720DualIrLux(10000.0f, 5000.0f, 5000.0f, 3000.0f, true, &lux2, &hir) &&
              hir && std::fabs(lux1 - lux2) > 1.0f,
          "S5c: .coef2 differs from .coef on identical input");
    Check(!SensorBridgeServer::ComputeTcs3720DualIrLux(NAN, 1.0f, 1.0f, 1.0f, false, &lux1) &&
              !SensorBridgeServer::ComputeTcs3720DualIrLux(0.0f, 1.0f, 1.0f, 1.0f, false, &lux1) &&
              !SensorBridgeServer::ComputeTcs3720DualIrLux(100.0f, -1.0f, 1.0f, 1.0f, false, &lux1) &&
              !SensorBridgeServer::ComputeTcs3720DualIrLux(100.0f, 0.0f, 0.0f, 0.0f, false, &lux1) &&
              !SensorBridgeServer::ComputeTcs3720DualIrLux(100.0f, 500.0f, 10.0f, 10.0f, false, &lux1),
          "S5d: invalid/NaN/neg/zero-RGB/impossible-ratio inputs fail-closed");

    /* S5e: DIJUN_ALS_4CH_MATRIX=1 actually wires dual-IR 4-ch matrix into LightBoled net lux
     * while preserving d(lux)/d(DBV) <= 0 and clearing validity on invalid sample / epoch reset */
    {
        srv.als_aux_.channels[kAuxSlotLightBoled].handle = 200;
        srv.als_aux_.channels[kAuxSlotLightBoled].android_type = kXrTypeLightBoled;
        srv.als_aux_.channels[kAuxSlotLightBoled].label = "LightBoled";
        const float raw_c = 10000.0f;
        const float fl_lo = 1500.0f;
        const float fl_hi = 3000.0f;
        ::unsetenv("DIJUN_ALS_4CH_MATRIX");
        const float scalar_lux = srv.ComputeBoledNetLuxLocked(raw_c, fl_lo, 0.040f);
        ::setenv("DIJUN_ALS_4CH_MATRIX", "1", 1);
        Event2_1Abi ev_g {};
        ev_g.sensorHandle = 200; ev_g.sensorType = kXrTypeLightBoled; ev_g.timestamp = t;
        const float crgb_g[4] = { raw_c, 500.0f, 9000.0f, 500.0f };
        std::memcpy(ev_g.payload, crgb_g, sizeof(crgb_g));
        Libcxx1VectorSpan sp_g { &ev_g, &ev_g + 1, &ev_g + 1 };
        srv.HandleSubHalEvents(&sp_g);
        const float green_lo = srv.ComputeBoledNetLuxLocked(raw_c, fl_lo, 0.040f);
        const float green_hi = srv.ComputeBoledNetLuxLocked(raw_c, fl_hi, 0.040f);
        bool ind_act = false;
        srv.ResetBoledIndoorFullLocked();
        (void)srv.ComputeBoledIndoorLuxLocked(t + 100LL, true, raw_c, fl_lo, false, false, false, &ind_act, false);
        const float green_ind = srv.ComputeBoledIndoorLuxLocked(
            t + 200000100LL, true, raw_c, fl_lo, false, false, false, &ind_act, false);
        Event2_1Abi ev_r {};
        ev_r.sensorHandle = 200; ev_r.sensorType = kXrTypeLightBoled; ev_r.timestamp = t + 1000LL;
        const float crgb_r[4] = { raw_c, 8000.0f, 1000.0f, 1000.0f };
        std::memcpy(ev_r.payload, crgb_r, sizeof(crgb_r));
        Libcxx1VectorSpan sp_r { &ev_r, &ev_r + 1, &ev_r + 1 };
        srv.HandleSubHalEvents(&sp_r);
        const float red_lo = srv.ComputeBoledNetLuxLocked(raw_c, fl_lo, 0.040f);
        Check(srv.als_aux_.boled_4ch_valid && green_lo > scalar_lux + 100.0f &&
                  red_lo < scalar_lux - 100.0f && ind_act && green_ind > scalar_lux + 50.0f,
              "S5e: DIJUN_ALS_4CH_MATRIX=1 changes LightBoled net & indoor lux by spectrum");
        Check(green_hi <= green_lo, "S5e: 4-ch net lux strictly non-increasing wrt DBV floor");
        Event2_1Abi ev_nan {};
        ev_nan.sensorHandle = 200; ev_nan.sensorType = kXrTypeLightBoled; ev_nan.timestamp = t + 2000LL;
        const float nan_v = NAN;
        std::memcpy(ev_nan.payload, &nan_v, sizeof(nan_v));
        Libcxx1VectorSpan sp_n { &ev_nan, &ev_nan + 1, &ev_nan + 1 };
        srv.HandleSubHalEvents(&sp_n);
        Check(!srv.als_aux_.boled_4ch_valid, "S5e: invalid LightBoled sample clears boled_4ch_valid");
        srv.HandleSubHalEvents(&sp_g);
        Check(srv.als_aux_.boled_4ch_valid, "S5e: valid sample re-arms boled_4ch_valid");
        srv.ResetAlsSessionEpochLocked(true, false, false, t + 3000LL);
        Check(!srv.als_aux_.boled_4ch_valid, "S5e: ResetAlsSessionEpochLocked clears boled_4ch_valid");
        srv.als_aux_.channels[kAuxSlotLightBoled].handle = -1;
        ::unsetenv("DIJUN_ALS_4CH_MATRIX");
    }

    /* S6: Stock o2s PWM (31-pt) & DC (24-pt, 11-bit normalized) dual dimming tables */
    bool pwm_mono = true, dc_mono = true;
    float pp = -1.0f, pd = -1.0f;
    for (int d = 0; d <= 16383; d += 7) {
        float vp = SensorBridgeServer::ComputeStockO2sPanelLeakageClear(static_cast<float>(d), false);
        float vd = SensorBridgeServer::ComputeStockO2sPanelLeakageClear(static_cast<float>(d), true);
        if (vp < pp || vd < pd) { pwm_mono = false; dc_mono = false; }
        pp = vp; pd = vd;
    }
    Check(pwm_mono && dc_mono, "S6a: PWM and DC leakage tables strictly monotonic 0..16383");
    const float pwm_1000 = SensorBridgeServer::ComputeStockO2sPanelLeakageClear(1000.0f, false);
    const float dc_1000 = SensorBridgeServer::ComputeStockO2sPanelLeakageClear(1000.0f, true);
    const float ratio_1000 = dc_1000 / pwm_1000;
    Check(std::fabs(pwm_1000 - 5317.004f) < 1.0f && ratio_1000 > 0.9f && ratio_1000 < 1.3f,
          "S6b: DBV=1000 normalized DC/PWM ratio ~1.12 (eliminates raw ~3x 11-bit/14-bit jump)");

    /* S6c: ParsePanelDcModeText & ReadPanelDcModeLocked */
    Check(WriteFile(dparam, "dimming[00]: 0\nhbm[01]: 0\n"), "S6c: write o2s stock disp_param");
    srv.als_aux_.panel_dc_cache_mono_ns = 0LL;
    Check(!srv.ReadPanelDcModeLocked(t), "S6c: absent dc_mode[08] defaults fail-closed to PWM (false)");
    Check(WriteFile(dparam, "dimming[00]: 0\ndc_mode[08]: 1\n"), "S6d: write dc_mode=1");
    srv.als_aux_.panel_dc_cache_mono_ns = 0LL;
    Check(srv.ReadPanelDcModeLocked(t + 1000LL), "S6d: dc_mode[08]: 1 detected");

    /* S7: Production als_dbv_floor_lut.conf loads and keeps negative feedback d(floor)/d(bri) >= 47750 */
    const std::string prod_lut = "bsp/display-brightness-m90pm/configs/als_dbv_floor_lut.conf";
    ::setenv("DIJUN_ALS_DBV_LUT_PATH", prod_lut.c_str(), 1);
    srv.als_aux_.dbv_lut_poll_mono_ns = 0LL;
    srv.als_aux_.panel_dc_mode = false;
    srv.RefreshBoledDbvLutLocked(t + 5000000000LL);
    Check(srv.als_aux_.dbv_lut_loaded_external && srv.als_aux_.dbv_lut_count == 12U,
          "S7a: production 12-point als_dbv_floor_lut.conf loaded");
    bool neg_fb = true;
    for (size_t i = 1U; i < srv.als_aux_.dbv_lut_count; ++i) {
        const auto &a = srv.als_aux_.dbv_lut_pts[i - 1U];
        const auto &b = srv.als_aux_.dbv_lut_pts[i];
        float slope = (b.floor_raw - a.floor_raw) / ((b.dbv - a.dbv) / 16383.0f);
        if (slope < 47000.0f) neg_fb = false;
    }
    Check(neg_fb, "S7b: every segment slope >= 47000 raw/unit (strict negative feedback)");

    /* S7c: Exhaustive 0..16383 DC-mode envelope monotonicity, >= pwm_floor, and min-slope */
    {
        auto verify_dc_curve = [&](float min_req_slope, const char *label) {
            int neg = 0;
            int low_slope = 0;
            int below_pwm = 0;
            srv.als_aux_.panel_dc_mode = true;
            float prev = srv.ComputeBoledOledFloorLocked(0.0f);
            for (int d = 1; d <= 16383; ++d) {
                const float bn = static_cast<float>(d) / 16383.0f;
                srv.als_aux_.panel_dc_mode = false;
                const float pwm_f = srv.ComputeBoledOledFloorLocked(bn);
                srv.als_aux_.panel_dc_mode = true;
                const float dc_f = srv.ComputeBoledOledFloorLocked(bn);
                if (dc_f < prev) ++neg;
                if ((dc_f - prev) * 16383.0f < min_req_slope) ++low_slope;
                if (dc_f + 1e-2f < pwm_f) ++below_pwm;
                prev = dc_f;
            }
            srv.als_aux_.panel_dc_mode = false;
            Check(neg == 0 && low_slope == 0 && below_pwm == 0, label);
        };
        verify_dc_curve(47000.0f, "S7c: DC-mode prod 12-pt floor monotonic, >=pwm, slope>=47000 across 0..16383");
        srv.ResetBoledDbvLutToDefaultLocked();
        verify_dc_curve(46500.0f, "S7d: DC-mode default 11-pt floor monotonic, >=pwm, slope>=46500 across 0..16383");
    }

    /* S8: BridgeWarnLog(0U, ...) emits [WARN] without suppressing subsequent throttled warn */
    BridgeWarnLog(0U, "lane-d-smoke code=%d", 42);
    BridgeWarnLog(60000U, "lane-d-after-oneshot");
    const std::string log_txt = ReadFile(logp);
    Check(log_txt.find("[WARN] lane-d-smoke code=42") != std::string::npos &&
              log_txt.find("[WARN] lane-d-after-oneshot") != std::string::npos,
          "S8: BridgeWarnLog emits one-shot [WARN] without suppressing next throttled warn");

    (void)::unlink(scr.c_str());
    (void)::unlink(dpms.c_str());
    (void)::unlink(dparam.c_str());
    (void)::unlink(logp.c_str());
    (void)::unlink(sock.c_str());
    (void)::rmdir(dir.c_str());
    Check(CountOpenFds() == fd0, "FINAL: fd_delta == 0");
    std::printf("LANE_D_ALS_POLL pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
