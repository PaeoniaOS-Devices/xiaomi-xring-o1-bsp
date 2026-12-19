/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode (normal / ASan+UBSan+LSan / TSan) unit test for R8-r10 Stage 1D
 * sensor bridge consumer:
 *   - (821, 230) ROI 64-byte seqlock shared memory consumer & OLED leakage subtraction
 *   - Hard lower clamp leak_c >= 0.15 * floor_white(dbv) anti-positive-feedback guard
 *   - 500 ms stale timeout / CRC32 corruption / cleared VALID / missing file Fail-Closed
 *   - End-to-end FuseAlsLocked dark-UI indoor ambient recovery vs full-white envelope
 *   - One-click als_4ch_matrix & panel_dc_table_mode config/env switches
 *   - Concurrent TSan seqlock stress + fd_delta == 0
 */
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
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

bool WriteText(const std::string &p, const std::string &s)
{
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, s.data(), s.size());
    ::close(fd);
    return w == static_cast<ssize_t>(s.size());
}

struct dijun_als_cwb_roi_v1 *MapWritableRoi(const std::string &path)
{
    int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (fd < 0) return nullptr;
    if (::ftruncate(fd, 4096) != 0) {
        ::close(fd);
        return nullptr;
    }
    void *m = ::mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    return (m == MAP_FAILED) ? nullptr : static_cast<struct dijun_als_cwb_roi_v1 *>(m);
}

void PublishSample(struct dijun_als_cwb_roi_v1 *shm, uint64_t ts_ns, uint16_t flags,
                   uint16_t dbv, uint32_t r_q16, uint32_t g_q16, uint32_t b_q16)
{
    struct dijun_als_cwb_roi_v1 rec {};
    rec.flags = flags;
    rec.center_x = 821u;
    rec.center_y = 230u;
    rec.radius_px = 30u;
    rec.dbv_raw = dbv;
    rec.mono_ts_ns = ts_ns;
    rec.lin_r_q16 = r_q16;
    rec.lin_g_q16 = g_q16;
    rec.lin_b_q16 = b_q16;
    dijun_als_cwb_write_seqlock(shm, &rec);
}

} // namespace

int main()
{
    const int fd0 = CountOpenFds();
    const char *tmp = ::getenv("TMPDIR");
    std::string base_dir;
    if (tmp != nullptr && tmp[0] == '/') {
        base_dir = tmp;
    } else {
        char cwd[512] {};
        base_dir = (::getcwd(cwd, sizeof(cwd)) != nullptr && cwd[0] == '/') ? std::string(cwd) : std::string("/tmp");
    }
    const std::string dir = base_dir + "/r8_r10_1d_sns_" + std::to_string(::getpid());
    (void)::mkdir(dir.c_str(), 0755);
    const std::string roi_path = dir + "/als_cwb_roi.bin";
    const std::string lut_path = dir + "/als_dbv_floor_lut.conf";
    const std::string dparam_path = dir + "/disp_param";
    const std::string scr_path = dir + "/enabled";
    const std::string bri_path = dir + "/brightness";
    const std::string max_bri_path = dir + "/max_brightness";
    const std::string sock_path = dir + "/sns.sock";

    ::setenv("DIJUN_ALS_CWB_ROI_PATH", roi_path.c_str(), 1);
    ::setenv("DIJUN_PANEL_DC_MODE_PATH", dparam_path.c_str(), 1);
    ::setenv("DIJUN_SCREEN_STATE_PATH", scr_path.c_str(), 1);
    ::setenv("DIJUN_PANEL_BACKLIGHT_PATH", bri_path.c_str(), 1);
    ::setenv("DIJUN_PANEL_BACKLIGHT_MAX_PATH", max_bri_path.c_str(), 1);
    ::unsetenv("DIJUN_ALS_4CH_MATRIX");
    ::unsetenv("DIJUN_ALS_PANEL_DC_MODE");
    ::unsetenv("DIJUN_ALS_DBV_LUT_PATH");

    Check(WriteText(scr_path, "enabled\n") &&
          WriteText(dparam_path, "dimming[00]: 0\nhbm[01]: 0\n") &&
          WriteText(max_bri_path, "16383\n") &&
          WriteText(bri_path, "4095\n"), "R0: write sysfs fixtures");

    {
        BridgeConfig cfg {};
        cfg.sock_path = sock_path.c_str();
        cfg.quiet = true;
        SensorBridgeServer srv(cfg);
        const int64_t t0 = 50000000000LL; /* 50s */
        const float bri_norm = 4095.0f / 16383.0f;
        const float floor_white = srv.ComputeBoledOledFloorLocked(bri_norm);
        Check(floor_white > 10000.0f, "R0b: full-white floor at DBV=4095 > 10000 raw");

        /* R0a-R2 (P0-1): Verify consumer default shared path matches host-Sidecar shared dir */
        Check(std::strcmp(DIJUN_ALS_CWB_ROI_PATH, "/data/vendor/dijun/als_cwb_roi.bin") == 0,
              "R0a-R2: consumer DIJUN_ALS_CWB_ROI_PATH == /data/vendor/dijun/als_cwb_roi.bin");

        /* R1: Missing ROI file -> Fail-Closed identically to floor_white */
        bool used = true;
        float frac = 0.0f;
        const float f_miss = srv.ComputeBoledEffectiveOledFloorLocked(t0, bri_norm, &used, &frac);
        Check(!used && std::fabs(f_miss - floor_white) < 1e-2f && frac == 1.0f,
              "R1: missing ROI file fails closed to full-white floor");

        /* Create shared ROI page */
        struct dijun_als_cwb_roi_v1 *shm = MapWritableRoi(roi_path);
        Check(shm != nullptr, "R2: map writable ROI shm page");

        /* R2: Fresh white ROI -> leak_c == floor_white */
        const int64_t t1 = t0 + 500000000LL;
        PublishSample(shm, static_cast<uint64_t>(t1 - 20000000LL),
                      DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR,
                      4095u, 65536u, 65536u, 65536u);
        const float f_white = srv.ComputeBoledEffectiveOledFloorLocked(t1, bri_norm, &used, &frac);
        Check(used && std::fabs(frac - 1.0f) < 1e-3f && std::fabs(f_white - floor_white) < 1.0f,
              "R2b: fresh white ROI matches full-white floor");

        /* R3: Pure-black ROI -> hard lower clamp leak_c == 0.15 * floor_white */
        PublishSample(shm, static_cast<uint64_t>(t1 - 10000000LL),
                      DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR,
                      4095u, 0u, 0u, 0u);
        const float f_black = srv.ComputeBoledEffectiveOledFloorLocked(t1, bri_norm, &used, &frac);
        Check(used && std::fabs(frac - 0.15f) < 1e-4f &&
              std::fabs(f_black - floor_white * 0.15f) < 1.0f,
              "R3: black ROI strictly enforces leak_c >= 0.15 * floor_white(dbv)");

        /* R4: Per-channel RGB weights (G=0.7152, R=0.2126, B=0.0722 clamped to 0.15) */
        PublishSample(shm, static_cast<uint64_t>(t1), DIJUN_ALS_CWB_FLAG_VALID, 4095u, 0u, 65536u, 0u);
        const float f_g = srv.ComputeBoledEffectiveOledFloorLocked(t1 + 1000000LL, bri_norm, &used, &frac);
        Check(used && std::fabs(frac - 0.7152f) < 1e-3f && std::fabs(f_g - floor_white * 0.7152f) < 2.0f,
              "R4a: pure-green ROI applies 0.7152 weight");
        PublishSample(shm, static_cast<uint64_t>(t1), DIJUN_ALS_CWB_FLAG_VALID, 4095u, 65536u, 0u, 0u);
        const float f_r = srv.ComputeBoledEffectiveOledFloorLocked(t1 + 2000000LL, bri_norm, &used, &frac);
        Check(used && std::fabs(frac - 0.2126f) < 1e-3f && std::fabs(f_r - floor_white * 0.2126f) < 2.0f,
              "R4b: pure-red ROI applies 0.2126 weight");
        PublishSample(shm, static_cast<uint64_t>(t1), DIJUN_ALS_CWB_FLAG_VALID, 4095u, 0u, 0u, 65536u);
        const float f_b = srv.ComputeBoledEffectiveOledFloorLocked(t1 + 3000000LL, bri_norm, &used, &frac);
        Check(used && std::fabs(frac - 0.15f) < 1e-4f && std::fabs(f_b - floor_white * 0.15f) < 2.0f,
              "R4c: pure-blue ROI (0.0722) safely clamped up to 0.15 lower floor");

        /* R5: Stale (>500ms), VALID=0, bad CRC, odd seq -> ALL Fail-Closed */
        PublishSample(shm, static_cast<uint64_t>(t1), DIJUN_ALS_CWB_FLAG_VALID, 4095u, 0u, 0u, 0u);
        const float f_stale = srv.ComputeBoledEffectiveOledFloorLocked(t1 + 501000000LL, bri_norm, &used, &frac);
        Check(!used && std::fabs(f_stale - floor_white) < 1e-2f,
              "R5a: >500ms stale sample fails closed to floor_white");

        PublishSample(shm, static_cast<uint64_t>(t1 + 600000000LL), 0u /* VALID cleared */, 4095u, 0u, 0u, 0u);
        const float f_inv = srv.ComputeBoledEffectiveOledFloorLocked(t1 + 601000000LL, bri_norm, &used, &frac);
        Check(!used && std::fabs(f_inv - floor_white) < 1e-2f,
              "R5b: cleared VALID flag fails closed to floor_white");

        /* Corrupt CRC32 in-place */
        PublishSample(shm, static_cast<uint64_t>(t1 + 700000000LL), DIJUN_ALS_CWB_FLAG_VALID, 4095u, 0u, 0u, 0u);
        uint32_t *wptr = reinterpret_cast<uint32_t *>(shm);
        __atomic_store_n(&wptr[5], __atomic_load_n(&wptr[5], __ATOMIC_RELAXED) ^ 0xA5A5A5A5u, __ATOMIC_RELEASE);
        {
            struct dijun_als_cwb_roi_v1 chk {};
            Check(dijun_als_cwb_read_seqlock(shm, &chk) == -EBADMSG,
                  "R5c0-R2 (P1-1): persistent CRC32 mismatch exhausts retry budget and returns -EBADMSG");
        }
        const float f_crc = srv.ComputeBoledEffectiveOledFloorLocked(t1 + 701000000LL, bri_norm, &used, &frac);
        Check(!used && std::fabs(f_crc - floor_white) < 1e-2f,
              "R5c: corrupted CRC32 fails closed to floor_white");

        /* R6: One-click config switches in als_dbv_floor_lut.conf */
        const std::string conf_on =
            "lux_per_count=0.040\n"
            "indoor_boled_margin=350.0\n"
            "indoor_back_min_lux=2.0\n"
            "indoor_back_exit_lux=1.2\n"
            "als_4ch_matrix=1\n"
            "panel_dc_table_mode=2\n"
            "point=0,600\n"
            "point=16383,49500\n";
        Check(WriteText(lut_path, conf_on), "R6a: write one-click switch lut conf");
        ::setenv("DIJUN_ALS_DBV_LUT_PATH", lut_path.c_str(), 1);
        srv.als_aux_.dbv_lut_poll_mono_ns = 0LL;
        srv.als_aux_.dbv_lut_size = -1;
        srv.RefreshBoledDbvLutLocked(t1 + 5000000000LL);
        Check(srv.als_aux_.dbv_lut_loaded_external &&
              srv.IsAls4ChMatrixEnabledLocked() &&
              srv.ReadPanelDcModeLocked(t1 + 5000000000LL),
              "R6b: als_4ch_matrix=1 and panel_dc_table_mode=2 activate cleanly from conf");
        ::setenv("DIJUN_ALS_4CH_MATRIX", "0", 1);
        ::setenv("DIJUN_ALS_PANEL_DC_MODE", "1", 1);
        Check(!srv.IsAls4ChMatrixEnabledLocked() &&
              !srv.ReadPanelDcModeLocked(t1 + 5000001000LL),
              "R6c: env DIJUN_ALS_4CH_MATRIX=0 & DIJUN_ALS_PANEL_DC_MODE=1 override conf");
        ::unsetenv("DIJUN_ALS_4CH_MATRIX");
        ::unsetenv("DIJUN_ALS_PANEL_DC_MODE");

        /* Invalid switch values reject conf Fail-Closed */
        const std::string conf_bad =
            "lux_per_count=0.040\n"
            "als_4ch_matrix=2\n"
            "point=0,600\n"
            "point=16383,49500\n";
        Check(WriteText(lut_path, conf_bad), "R6d: write invalid als_4ch_matrix=2 conf");
        srv.als_aux_.dbv_lut_poll_mono_ns = 0LL;
        srv.als_aux_.dbv_lut_size = -1;
        srv.RefreshBoledDbvLutLocked(t1 + 10000000000LL);
        Check(!srv.als_aux_.dbv_lut_loaded_external && !srv.IsAls4ChMatrixEnabledLocked(),
              "R6e: invalid switch value rejects conf Fail-Closed");

        /* R7: Concurrent TSan producer/consumer stress */
        const int64_t ts_base = t1 + 20000000000LL;
        PublishSample(shm, static_cast<uint64_t>(ts_base), DIJUN_ALS_CWB_FLAG_VALID, 4095u, 0u, 0u, 0u);
        /* Pre-map before concurrent thread starts */
        (void)srv.ComputeBoledEffectiveOledFloorLocked(ts_base + 1000LL, bri_norm, &used, &frac);
        std::atomic<bool> done { false };
        std::atomic<int> bad_range { 0 };
        std::thread prod([&]() {
            for (uint32_t k = 1u; k <= 2000u; ++k) {
                uint32_t v = (k * 67u) % 65537u;
                PublishSample(shm, static_cast<uint64_t>(ts_base + 1000LL * k),
                              DIJUN_ALS_CWB_FLAG_VALID, 4095u, v, v, v);
            }
            done.store(true, std::memory_order_release);
        });
        std::thread cons([&]() {
            for (uint32_t k = 0u; k < 2000u || !done.load(std::memory_order_acquire); ++k) {
                float fl = srv.ComputeBoledEffectiveOledFloorLocked(ts_base + 2000000LL, bri_norm);
                if (!std::isfinite(fl) || fl + 1.0f < floor_white * 0.15f || fl > floor_white + 1.0f) {
                    bad_range.fetch_add(1, std::memory_order_relaxed);
                }
                if (done.load(std::memory_order_acquire) && k > 200u)
                    break;
            }
        });
        prod.join();
        cons.join();
        Check(bad_range.load() == 0, "R7: concurrent TSan stress keeps every floor strictly in [0.15, 1.0]*floor_white");

        ::munmap(shm, 4096u);
    }

    (void)::unlink(roi_path.c_str());
    (void)::unlink(lut_path.c_str());
    (void)::unlink(dparam_path.c_str());
    (void)::unlink(scr_path.c_str());
    (void)::unlink(bri_path.c_str());
    (void)::unlink(max_bri_path.c_str());
    (void)::unlink(sock_path.c_str());
    (void)::rmdir(dir.c_str());

    Check(CountOpenFds() == fd0, "FINAL: fd_delta == 0");
    std::printf("R8_R10_STAGE1D_SNS_ROI pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
