// SPDX-License-Identifier: Apache-2.0
/*
 * MOD05-WS-A Comprehensive Offline Unit & Integration Test Suite:
 *   - T1: 4-tier row-major 8x8 Square Tile RGB24 & RGBA32 (color_type=6) PNG decode/unfilter/CRC + aliases
 *   - T2: Raw 3D LUT cube resampling (17/32/33/64 RGB24/RGBA32) + real F-3 open_warm_editorial_colorcube.raw
 *   - T3: Bug-LUT-1 ResolveEffectiveStyle() priority (V1_7::SetColorCube overrides explicit req_style)
 *   - T4: Bug-LUT-3 IRIDAS .cube strict parser + malformed rejections + custom_luts hot overlay security
 *   - T5: Bug-LUT-4 Fast vs Scalar NV12 64^3 accuracy (<=1 LSB), non-8 widths, 256B padding & P010 zero-clobber
 *   - T6: Bug-LUT-5 Deferred PNG load retry (ANALYTICAL -> DEVICE_PNG)
 *   - T7: Bug-LUT-2 Style 0 live preview & still capture parity + DIJUN_HALD8_COLOR_LIVE_PREVIEW=0 + PRO-RAW bypass
 *   - T8: SAT 0.50x..120.0x routing, smooth clamp (never snaps to 1.0x), ToF T2W 300/400mm hysteresis,
 *         telephoto macro, S5KJN1 active_w=4080, 2x/10x ISZ PIXEL_MODE_MAXIMUM_RESOLUTION set & reset
 *   - T9: Front OV32B 0x8004 (1080p60/4K60) + 0x800D (SLOW-MO 120) + 3-step -110 self-healing ladder
 *   - T10: Authentic HAL_PIXEL_FORMAT_RAW16(32) 14-bit DNG (WhiteLevel=16383) direct + isolated worker IPC
 *   - T11: PRO-RAW DNG strict Fail-Closed matrix (DEGRADED_SW, reject, downgrade=17, front, buf_err, timeout)
 *   - T12: ForceEmergencyFlashOff exact "1 0 2 0\n" writes + write-only power + client EPOLLHUP disconnect
 *   - T13: vi5301 ToF zero open()+close() power-off safety (FIFO + 0000 sentinel + passive input scan)
 *   - T14: flicker_hz parsing ("50\n" / "50 4200 <ts>\n", 100/120->50/60, expiry) + EnsureRootCwdForFlashProbe
 *   - T15: Optional lightweight Hald8Color watermark (default OFF, zero padding clobber) + EXIF FNumber /100
 *   - T16: Multi-threaded TSan concurrency stress + FD leak delta == 0 verification
 *   - T17: Adversarial regressions (BUG-1..12) + real OS4 stock LUT PNG decode
 *   - T18: /data/vendor/dijun/camera_active.state single-writer (refcount 0->1->2->1->0,
 *          disconnect/preempt/flock/restart, symlink ELOOP, umask 0644, SIGTERM/SIGHUP, WS-C tokens, TSan)
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
#include "os4_hal_bridge.h"

namespace {

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] != '.') ++cnt;
    }
    closedir(dp);
    return cnt;
}

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

uint64_t realtime_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

void ensure_dir(const std::string &path)
{
    if (mkdir(path.c_str(), 0755) != 0) {
        assert(errno == EEXIST);
    }
}

void write_file_bytes(const std::string &path, const void *data, size_t len)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const auto *p = static_cast<const uint8_t *>(data);
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        assert(n > 0);
        off += static_cast<size_t>(n);
    }
    close(fd);
}

void write_text(const std::string &path, const std::string &txt)
{
    write_file_bytes(path, txt.data(), txt.size());
}

std::string read_text(const std::string &path)
{
    struct stat st{};
    bool restored = false;
    mode_t orig_mode = 0;
    if (stat(path.c_str(), &st) == 0 && (st.st_mode & S_IRUSR) == 0) {
        orig_mode = st.st_mode & 0777;
        assert(chmod(path.c_str(), orig_mode | S_IRUSR) == 0);
        restored = true;
    }
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    std::string out;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    if (restored) {
        (void)chmod(path.c_str(), orig_mode);
    }
    return out;
}

std::vector<uint8_t> read_bytes(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    struct stat st{};
    assert(fstat(fd, &st) == 0 && st.st_size >= 0);
    std::vector<uint8_t> out(static_cast<size_t>(st.st_size));
    size_t off = 0u;
    while (off < out.size()) {
        ssize_t n = read(fd, out.data() + off, out.size() - off);
        assert(n > 0);
        off += static_cast<size_t>(n);
    }
    close(fd);
    return out;
}

int create_memfd_with_bytes(const char *name, const void *data, size_t len)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(len)) == 0);
    if (data && len > 0u) {
        const auto *p = static_cast<const uint8_t *>(data);
        size_t off = 0u;
        while (off < len) {
            ssize_t n = write(fd, p + off, len - off);
            assert(n > 0);
            off += static_cast<size_t>(n);
        }
        assert(lseek(fd, 0, SEEK_SET) == 0);
    }
    return fd;
}

uint16_t rd_le16(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u);
}

uint32_t rd_le32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u) |
           (static_cast<uint32_t>(p[3]) << 24u);
}

uint16_t rd_be16(const uint8_t *p)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8u) | p[1]);
}

uint32_t rd_be32(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24u) |
           (static_cast<uint32_t>(p[1]) << 16u) |
           (static_cast<uint32_t>(p[2]) << 8u) |
           static_cast<uint32_t>(p[3]);
}

void build_tile8x8_rgb_and_rgba(
    uint8_t variant,
    std::vector<uint8_t> *out_rgb512,
    std::vector<uint8_t> *out_rgba512,
    std::vector<uint8_t> *out_cube64)
{
    if (out_rgb512) out_rgb512->assign(512u * 512u * 3u, 0u);
    if (out_rgba512) out_rgba512->assign(512u * 512u * 4u, 0u);
    if (out_cube64) out_cube64->assign(64u * 64u * 64u * 3u, 0u);

    for (uint32_t b = 0u; b < 64u; ++b) {
        const uint32_t tx = b & 7u;
        const uint32_t ty = b >> 3u;
        for (uint32_t g = 0u; g < 64u; ++g) {
            for (uint32_t r = 0u; r < 64u; ++r) {
                uint8_t vr = static_cast<uint8_t>((r * 255u + 31u) / 63u);
                uint8_t vg = static_cast<uint8_t>((g * 255u + 31u) / 63u);
                uint8_t vb = static_cast<uint8_t>((b * 255u + 31u) / 63u);
                if (variant == 0u) {
                    /* Warm non-linear Hald8Color Natural synthetic map */
                    vr = static_cast<uint8_t>((vr + 18u > 255u) ? 255u : (vr + 18u));
                    vg = static_cast<uint8_t>((vg * 244u + 128u) >> 8u);
                    vb = static_cast<uint8_t>((vb > 14u) ? (vb - 14u) : 0u);
                } else if (variant == 1u) {
                    /* Cool Vivid synthetic map */
                    vr = static_cast<uint8_t>((vr > 10u) ? (vr - 10u) : 0u);
                    vg = static_cast<uint8_t>((vg + 12u > 255u) ? 255u : (vg + 12u));
                    vb = static_cast<uint8_t>((vb + 24u > 255u) ? 255u : (vb + 24u));
                } else if (variant == 2u) {
                    /* Monochrome Natural */
                    uint8_t l = static_cast<uint8_t>((77u * vr + 150u * vg + 29u * vb + 128u) >> 8u);
                    vr = vg = vb = l;
                } else if (variant == 3u) {
                    /* Monochrome High Contrast */
                    int32_t l = static_cast<int32_t>((77u * vr + 150u * vg + 29u * vb + 128u) >> 8u);
                    l = ((l - 128) * 3) / 2 + 128;
                    if (l < 0) l = 0; else if (l > 255) l = 255;
                    vr = vg = vb = static_cast<uint8_t>(l);
                } else if (variant == 4u) {
                    /* Distinct channel-swapped custom LUT */
                    uint8_t tr = vb, tg = vr, tb = static_cast<uint8_t>(255u - vg);
                    vr = tr; vg = tg; vb = tb;
                }
                const uint32_t px = tx * 64u + r;
                const uint32_t py = ty * 64u + g;
                const size_t pidx = static_cast<size_t>(py) * 512u + px;
                if (out_rgb512) {
                    (*out_rgb512)[pidx * 3u + 0u] = vr;
                    (*out_rgb512)[pidx * 3u + 1u] = vg;
                    (*out_rgb512)[pidx * 3u + 2u] = vb;
                }
                if (out_rgba512) {
                    (*out_rgba512)[pidx * 4u + 0u] = vr;
                    (*out_rgba512)[pidx * 4u + 1u] = vg;
                    (*out_rgba512)[pidx * 4u + 2u] = vb;
                    /* Deliberately varying non-255 alpha to catch bpp=3 vs bpp=4 filter bugs */
                    (*out_rgba512)[pidx * 4u + 3u] = static_cast<uint8_t>((px * 7u + py * 13u + 51u) & 0xFFu);
                }
                if (out_cube64) {
                    const size_t cidx = ((static_cast<size_t>(b) * 64u + g) * 64u + r) * 3u;
                    (*out_cube64)[cidx + 0u] = vr;
                    (*out_cube64)[cidx + 1u] = vg;
                    (*out_cube64)[cidx + 2u] = vb;
                }
            }
        }
    }
}

std::vector<uint8_t> encode_png_rgb(const std::vector<uint8_t> &rgb, uint32_t w, uint32_t h, uint8_t fmode)
{
    std::vector<uint8_t> png(static_cast<size_t>(w) * h * 3u + static_cast<size_t>(h) * 2u + 4096u);
    size_t out_len = 0u;
    int rc = dijun_png_encode_rgb8_uncompressed(rgb.data(), w, h, fmode, png.data(), png.size(), &out_len);
    assert(rc == 0 && out_len > 32u);
    png.resize(out_len);
    return png;
}

std::vector<uint8_t> encode_png_rgba(const std::vector<uint8_t> &rgba, uint32_t w, uint32_t h, uint8_t fmode)
{
    std::vector<uint8_t> png(static_cast<size_t>(w) * h * 4u + static_cast<size_t>(h) * 2u + 4096u);
    size_t out_len = 0u;
    int rc = dijun_png_encode_rgba8_uncompressed(rgba.data(), w, h, fmode, png.data(), png.size(), &out_len);
    assert(rc == 0 && out_len > 32u);
    png.resize(out_len);
    return png;
}

/* Parse TIFF/EP DNG IFD0 and check strict ascending tag order */
struct ParsedDngInfo {
    uint16_t ifd_count = 0u;
    uint32_t width = 0u;
    uint32_t height = 0u;
    uint32_t bits_per_sample = 0u;
    uint32_t compression = 0u;
    uint32_t photometric = 0u;
    uint32_t strip_offset = 0u;
    uint32_t strip_bytes = 0u;
    uint32_t white_level = 0u;
    uint16_t bl_repeat_dim[2]{};
    uint32_t black_level[4]{};
    uint32_t as_shot_num[3]{};
    uint32_t as_shot_den[3]{};
    uint8_t  dng_ver[4]{};
    uint8_t  cfa_pat[4]{};
    std::string software;
    bool has_white = false;
    bool has_bl_dim = false;
    bool has_black = false;
    bool has_as_shot = false;
    bool has_dng_ver = false;
    bool has_cfa = false;
};

ParsedDngInfo parse_and_validate_dng(const uint8_t *buf, size_t len)
{
    assert(len >= 64u);
    assert(buf[0] == 'I' && buf[1] == 'I');
    assert(rd_le16(buf + 2) == 0x002Au);
    const uint32_t ifd_off = rd_le32(buf + 4);
    assert(ifd_off >= 8u && static_cast<size_t>(ifd_off) + 2u <= len);

    ParsedDngInfo info{};
    info.ifd_count = rd_le16(buf + ifd_off);
    assert(info.ifd_count >= 20u);
    assert(static_cast<size_t>(ifd_off) + 2u + static_cast<size_t>(info.ifd_count) * 12u + 4u <= len);

    uint16_t prev_tag = 0u;
    for (uint16_t i = 0u; i < info.ifd_count; ++i) {
        const uint8_t *e = buf + ifd_off + 2u + static_cast<size_t>(i) * 12u;
        const uint16_t tag = rd_le16(e + 0);
        const uint16_t typ = rd_le16(e + 2);
        const uint32_t cnt = rd_le32(e + 4);
        const uint32_t val = rd_le32(e + 8);
        if (i > 0u) {
            /* TIFF 6.0 / DNG 1.4 mandate strictly ascending IFD tag order */
            assert(tag > prev_tag);
        }
        prev_tag = tag;

        auto scalar_val = [&]() -> uint32_t {
            if (typ == 3u /* SHORT */ && cnt == 1u) return rd_le16(e + 8);
            if (typ == 4u /* LONG */ && cnt == 1u) return val;
            return val;
        };

        switch (tag) {
            case 0x0100u: info.width = scalar_val(); break;
            case 0x0101u: info.height = scalar_val(); break;
            case 0x0102u: info.bits_per_sample = scalar_val(); break;
            case 0x0103u: info.compression = scalar_val(); break;
            case 0x0106u: info.photometric = scalar_val(); break;
            case 0x0111u: info.strip_offset = scalar_val(); break;
            case 0x0117u: info.strip_bytes = scalar_val(); break;
            case 0x0131u: /* Software ASCII */
                assert(typ == 2u && cnt >= 1u);
                if (cnt <= 4u) {
                    info.software.assign(reinterpret_cast<const char *>(e + 8), cnt);
                } else {
                    assert(static_cast<size_t>(val) + cnt <= len);
                    info.software.assign(reinterpret_cast<const char *>(buf + val), cnt);
                }
                while (!info.software.empty() && info.software.back() == '\0') {
                    info.software.pop_back();
                }
                break;
            case 0x828Eu: /* CFAPattern */
                assert(cnt == 4u);
                memcpy(info.cfa_pat, e + 8, 4u);
                info.has_cfa = true;
                break;
            case 0xC612u: /* DNGVersion */
                assert(typ == 1u && cnt == 4u);
                memcpy(info.dng_ver, e + 8, 4u);
                info.has_dng_ver = true;
                break;
            case 0xC619u: /* BlackLevelRepeatDim (SHORT[2] = {2, 2}) */
                assert(typ == 3u && cnt == 2u);
                info.bl_repeat_dim[0] = rd_le16(e + 8);
                info.bl_repeat_dim[1] = rd_le16(e + 10);
                info.has_bl_dim = true;
                break;
            case 0xC61Au: /* BlackLevel (4 LONG or 4 RATIONAL) */
                assert(cnt == 4u);
                if (typ == 4u) {
                    assert(static_cast<size_t>(val) + 16u <= len);
                    for (int k = 0; k < 4; ++k) info.black_level[k] = rd_le32(buf + val + k * 4);
                } else if (typ == 3u) {
                    assert(static_cast<size_t>(val) + 8u <= len);
                    for (int k = 0; k < 4; ++k) info.black_level[k] = rd_le16(buf + val + k * 2);
                } else if (typ == 5u) {
                    assert(static_cast<size_t>(val) + 32u <= len);
                    for (int k = 0; k < 4; ++k) {
                        uint32_t num = rd_le32(buf + val + k * 8);
                        uint32_t den = rd_le32(buf + val + k * 8 + 4);
                        assert(den > 0u);
                        info.black_level[k] = num / den;
                    }
                }
                info.has_black = true;
                break;
            case 0xC61Du: /* WhiteLevel */
                info.white_level = scalar_val();
                info.has_white = true;
                break;
            case 0xC628u: /* AsShotNeutral (3 RATIONAL) */
                assert(typ == 5u && cnt == 3u);
                assert(static_cast<size_t>(val) + 24u <= len);
                for (int k = 0; k < 3; ++k) {
                    info.as_shot_num[k] = rd_le32(buf + val + k * 8);
                    info.as_shot_den[k] = rd_le32(buf + val + k * 8 + 4);
                }
                info.has_as_shot = true;
                break;
            default:
                break;
        }
    }
    assert(info.strip_offset > 0u);
    assert(info.strip_bytes == info.width * info.height * 2u);
    assert(static_cast<size_t>(info.strip_offset) + info.strip_bytes == len);
    return info;
}

struct ServerThread {
    DijunCamServerCore core;
    std::string sock_path;
    volatile sig_atomic_t stop_flag = 0;
    pthread_t th{};
    bool running = false;

    static void *entry(void *arg)
    {
        auto *self = static_cast<ServerThread *>(arg);
        (void)self->core.RunLoop(self->sock_path.c_str(), /*allow_self_uid=*/true, &self->stop_flag);
        return nullptr;
    }

    void start_direct(const struct dijun_os4_probe_cfg &cfg, const std::string &dump_dir, const std::string &sp)
    {
        sock_path = sp;
        unlink(sock_path.c_str());
        stop_flag = 0;
        core.Init(&cfg, dump_dir.c_str());
        assert(pthread_create(&th, nullptr, entry, this) == 0);
        running = true;
        for (int i = 0; i < 200; ++i) {
            if (access(sock_path.c_str(), F_OK) == 0) break;
            usleep(2000);
        }
    }

    void start_isolated(
        const struct dijun_os4_probe_cfg &cfg,
        const std::string &dump_dir,
        const std::string &sp,
        const char *worker_exe)
    {
        sock_path = sp;
        unlink(sock_path.c_str());
        stop_flag = 0;
        core.InitIsolatedWorker(&cfg, dump_dir.c_str(), worker_exe);
        assert(pthread_create(&th, nullptr, entry, this) == 0);
        running = true;
        for (int i = 0; i < 200; ++i) {
            if (access(sock_path.c_str(), F_OK) == 0) break;
            usleep(2000);
        }
    }

    void stop()
    {
        if (running) {
            __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
            pthread_join(th, nullptr);
            running = false;
        }
        unlink(sock_path.c_str());
    }

    ~ServerThread() { stop(); }
};

int qframe_sync(
    DijunCamClientSession &cli,
    uint32_t fn,
    uint32_t w,
    uint32_t h,
    uint32_t sz,
    int dmabuf_fd,
    struct dijun_cam_frame_meta *meta,
    uint32_t stride)
{
    int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int out_fd = -1, rel_fd = -1;
    int rc = cli.QueueFrameZeroCopy(fn, w, h, sz, dmabuf_fd, acq, &out_fd, &rel_fd, meta, stride);
    close(acq);
    if (out_fd >= 0) close(out_fd);
    if (rel_fd >= 0) close(rel_fd);
    return rc;
}

void clear_mock_envs()
{
    const char *vars[] = {
        "DIJUN_MOCK_ALLOW_RAW16",
        "DIJUN_MOCK_REJECT_RAW16",
        "DIJUN_MOCK_DOWNGRADE_RAW16",
        "DIJUN_MOCK_RAW16_TIMEOUT",
        "DIJUN_MOCK_RAW16_BUF_ERR",
        "DIJUN_MOCK_RAW16_REQ_ERR",
        "DIJUN_MOCK_RAW16_DEV_ERR",
        "DIJUN_MOCK_GRADIENT_X",
        "DIJUN_MOCK_STALL_FRONT_OP_NONZERO",
        "DIJUN_MOCK_STALL_FRONT_4K",
        "DIJUN_MOCK_STALL_FRONT_HIGHFPS",
        "DIJUN_MOCK_REJECT_FRONT_OP_0x800D",
        "DIJUN_MOCK_ALLOW_FRONT_120",
        "DIJUN_MOCK_FAIL_CAM3",
        "DIJUN_MOCK_FAIL_CAM_ID",
        "DIJUN_MOCK_ENFORCE_OV32B_LIMITS",
        "DIJUN_CAM_RAW16_TIMEOUT_MS",
        "DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS",
        "DIJUN_CAM_SWITCH_RETRY_MS",
        "DIJUN_FRONT_VIDEO_OPMODE_NORMAL",
        "DIJUN_FRONT_4K60_NATIVE_3264",
        "DIJUN_HALD8_COLOR_LIVE_PREVIEW",
        "DIJUN_HALD8_COLOR_LUT_DIR",
        "DIJUN_HALD8_COLOR_CUSTOM_LUT_DIR",
        "DIJUN_HALD8_COLOR_CONF_PATH",
        "DIJUN_HALD8_COLOR_WATERMARK_CONF",
        "DIJUN_TOF_DEV_PATH",
        "DIJUN_TOF_SYSFS_PATH",
        "DIJUN_TOF_INPUT_SYSFS_DIR",
        "DIJUN_TOF_EVDEV_PATH",
        "DIJUN_FLICKER_SYSFS_PATH",
        "DIJUN_FLICKER_MAX_AGE_MS",
        "DIJUN_TORCH_SYSFS_DIR",
        "DIJUN_TORCH_LOCK_PATH",
        "DIJUN_ENABLE_SAT_OPMODE",
        "DIJUN_ENABLE_VENDOR_HAL_OPMODE",
        "DIJUN_CAMERA_ACTIVE_STATE_PATH",
    };
    for (const char *v : vars) unsetenv(v);
}

/* ========================================================================= */
/* T1: 8x8 Square Tile RGB24 & RGBA32 PNG decode, filter 0..4, CRC, aliases  */
/* ========================================================================= */
void test_t1_png_8x8_tile_and_rgba(const std::string &work)
{
    std::vector<uint8_t> rgb0, rgba0, ref_cube0;
    build_tile8x8_rgb_and_rgba(0u, &rgb0, &rgba0, &ref_cube0);

    for (uint8_t fm = 0u; fm <= 4u; ++fm) {
        auto p_rgb = encode_png_rgb(rgb0, 512u, 512u, fm);
        uint32_t dw = 0u, dh = 0u;
        uint8_t *dec_rgb = nullptr;
        assert(dijun_png_decode_rgb8(p_rgb.data(), p_rgb.size(), &dw, &dh, &dec_rgb) == 0);
        assert(dw == 512u && dh == 512u && dec_rgb != nullptr);
        assert(memcmp(dec_rgb, rgb0.data(), rgb0.size()) == 0);
        free(dec_rgb);

        auto p_rgba = encode_png_rgba(rgba0, 512u, 512u, fm);
        uint8_t *dec_rgba_as_rgb = nullptr;
        assert(dijun_png_decode_rgb8(p_rgba.data(), p_rgba.size(), &dw, &dh, &dec_rgba_as_rgb) == 0);
        assert(dw == 512u && dh == 512u && dec_rgba_as_rgb != nullptr);
        assert(memcmp(dec_rgba_as_rgb, rgb0.data(), rgb0.size()) == 0);
        free(dec_rgba_as_rgb);
    }

    /* CRC corruption & truncation rejections */
    {
        auto valid_png = encode_png_rgba(rgba0, 512u, 512u, 4u);
        uint32_t dw = 0u, dh = 0u;
        uint8_t *out = reinterpret_cast<uint8_t *>(0x1);

        /* Bad signature */
        auto bad_sig = valid_png;
        bad_sig[0] ^= 0xFFu;
        assert(dijun_png_decode_rgb8(bad_sig.data(), bad_sig.size(), &dw, &dh, &out) < 0);
        assert(out == nullptr);

        /* Corrupt IHDR CRC (offset 8 + 4 + 4 + 13 = 29..32) */
        auto bad_ihdr_crc = valid_png;
        bad_ihdr_crc[31] ^= 0x01u;
        out = reinterpret_cast<uint8_t *>(0x1);
        assert(dijun_png_decode_rgb8(bad_ihdr_crc.data(), bad_ihdr_crc.size(), &dw, &dh, &out) < 0);
        assert(out == nullptr);

        /* Corrupt IDAT CRC (first IDAT chunk starts at offset 33) */
        auto bad_idat_crc = valid_png;
        uint32_t idat_len = rd_be32(bad_idat_crc.data() + 33u);
        size_t idat_crc_pos = 33u + 8u + idat_len;
        assert(idat_crc_pos + 4u <= bad_idat_crc.size());
        bad_idat_crc[idat_crc_pos] ^= 0x80u;
        out = reinterpret_cast<uint8_t *>(0x1);
        assert(dijun_png_decode_rgb8(bad_idat_crc.data(), bad_idat_crc.size(), &dw, &dh, &out) < 0);
        assert(out == nullptr);

        /* Corrupt IEND CRC (last 4 bytes) */
        auto bad_iend_crc = valid_png;
        bad_iend_crc[bad_iend_crc.size() - 1u] ^= 0x02u;
        out = reinterpret_cast<uint8_t *>(0x1);
        assert(dijun_png_decode_rgb8(bad_iend_crc.data(), bad_iend_crc.size(), &dw, &dh, &out) < 0);
        assert(out == nullptr);

        /* Truncated */
        out = reinterpret_cast<uint8_t *>(0x1);
        assert(dijun_png_decode_rgb8(valid_png.data(), valid_png.size() - 5u, &dw, &dh, &out) < 0);
        assert(out == nullptr);
        assert(dijun_png_decode_rgb8(valid_png.data(), 10u, &dw, &dh, &out) < 0);
    }

    /* Square 8x8 tile converters + legacy Hald-8 compatibility alias */
    std::vector<uint8_t> c_sq(64u * 64u * 64u * 3u);
    std::vector<uint8_t> c_rgba(64u * 64u * 64u * 3u);
    std::vector<uint8_t> c_alias(64u * 64u * 64u * 3u);
    assert(dijun_square8x8_512_to_cube64(rgb0.data(), 512u, 512u, c_sq.data()) == 0);
    assert(dijun_square8x8_512_rgba_to_cube64(rgba0.data(), 512u, 512u, c_rgba.data()) == 0);
    assert(dijun_hald8_512_to_cube64(rgb0.data(), 512u, 512u, c_alias.data()) == 0);
    assert(c_sq == ref_cube0);
    assert(c_rgba == ref_cube0);
    assert(c_alias == ref_cube0);
    assert(dijun_square8x8_512_to_cube64(rgb0.data(), 256u, 512u, c_sq.data()) == -EINVAL);
    assert(dijun_square8x8_512_rgba_to_cube64(rgba0.data(), 512u, 256u, c_rgba.data()) == -EINVAL);

    /* Load all 4 slots (mix of RGB24 and RGBA32 color_type=6 PNGs) */
    std::string ldir = work + "/t1_luts";
    ensure_dir(ldir);
    const char *names[4] = {
        "130_Hald8ColorNatural.png",
        "reference_vivid_lut.png",
        "131_MonochromeTrue.png",
        "132_MonochromeHighContrast.png",
    };
    std::vector<std::vector<uint8_t>> refs(4);
    for (uint8_t s = 0u; s < 4u; ++s) {
        std::vector<uint8_t> rgb, rgba;
        build_tile8x8_rgb_and_rgba(s, &rgb, &rgba, &refs[s]);
        auto p = (s & 1u) ? encode_png_rgba(rgba, 512u, 512u, static_cast<uint8_t>(s + 1u))
                          : encode_png_rgb(rgb, 512u, 512u, s);
        write_file_bytes(ldir + "/" + names[s], p.data(), p.size());
    }

    DijunHald8ColorLutPipeline pipe;
    assert(pipe.Init(ldir.c_str()) == 0);
    auto st = pipe.stats();
    assert(st.png_load_ok_mask == 0x0Fu);
    for (int s = 0; s < 4; ++s) {
        assert(st.slot_source[s] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
        /* Verify exact corner & interior grid nodes (r=g=b=0, 255, and multi-axis) */
        const uint8_t pts[4][3] = {{0, 0, 0}, {255, 255, 255}, {255, 0, 0}, {0, 0, 255}};
        for (auto &pt : pts) {
            uint8_t or_ = 0, og_ = 0, ob_ = 0;
            pipe.EvaluateRgb8(static_cast<uint8_t>(s), pt[0], pt[1], pt[2], &or_, &og_, &ob_);
            const size_t r = pt[0] ? 63u : 0u;
            const size_t g = pt[1] ? 63u : 0u;
            const size_t b = pt[2] ? 63u : 0u;
            const size_t idx = ((b * 64u + g) * 64u + r) * 3u;
            assert(or_ == refs[s][idx + 0u] && og_ == refs[s][idx + 1u] && ob_ == refs[s][idx + 2u]);
        }
    }
    printf("  [PASS] T1_PNG_8X8_TILE_AND_RGBA (filter 0..4, RGB24+RGBA32, CRC-32, 4/4 slots)\n");
}

/* ========================================================================= */
/* T2: Raw cube (17/32/33/64 RGB24/RGBA32) + F-3 open_warm_editorial raw     */
/* ========================================================================= */
void test_t2_raw_cubes_and_f3(const std::string &f3_raw_path)
{
    const uint32_t dims[4] = {17u, 32u, 33u, 64u};
    std::vector<uint8_t> out64(64u * 64u * 64u * 3u);
    for (uint32_t d : dims) {
        for (uint32_t ch : {3u, 4u}) {
            std::vector<uint8_t> raw(static_cast<size_t>(d) * d * d * ch);
            for (uint32_t b = 0u; b < d; ++b) {
                for (uint32_t g = 0u; g < d; ++g) {
                    for (uint32_t r = 0u; r < d; ++r) {
                        size_t idx = ((static_cast<size_t>(b) * d + g) * d + r) * ch;
                        raw[idx + 0u] = static_cast<uint8_t>((r * 255u + (d - 1u) / 2u) / (d - 1u));
                        raw[idx + 1u] = static_cast<uint8_t>((g * 255u + (d - 1u) / 2u) / (d - 1u));
                        raw[idx + 2u] = static_cast<uint8_t>((b * 255u + (d - 1u) / 2u) / (d - 1u));
                        if (ch == 4u) raw[idx + 3u] = static_cast<uint8_t>((r + g + b) & 0xFFu);
                    }
                }
            }
            assert(dijun_raw_cube_to_cube64(raw.data(), raw.size(), out64.data()) == 0);
            int max_err = 0;
            for (uint32_t b = 0u; b < 64u; b += 7u) {
                for (uint32_t g = 0u; g < 64u; g += 7u) {
                    for (uint32_t r = 0u; r < 64u; r += 7u) {
                        size_t idx = ((static_cast<size_t>(b) * 64u + g) * 64u + r) * 3u;
                        int er = abs(static_cast<int>(out64[idx + 0u]) - static_cast<int>((r * 255u + 31u) / 63u));
                        int eg = abs(static_cast<int>(out64[idx + 1u]) - static_cast<int>((g * 255u + 31u) / 63u));
                        int eb = abs(static_cast<int>(out64[idx + 2u]) - static_cast<int>((b * 255u + 31u) / 63u));
                        if (er > max_err) max_err = er;
                        if (eg > max_err) max_err = eg;
                        if (eb > max_err) max_err = eb;
                    }
                }
            }
            assert(max_err <= 1);
        }
    }

    /* Invalid lengths rejected */
    std::vector<uint8_t> junk(16u, 0u);
    assert(dijun_raw_cube_to_cube64(nullptr, 786432u, out64.data()) < 0);
    assert(dijun_raw_cube_to_cube64(junk.data(), 0u, out64.data()) < 0);
    assert(dijun_raw_cube_to_cube64(junk.data(), 12u, out64.data()) < 0);
    assert(dijun_raw_cube_to_cube64(junk.data(), 786431u, out64.data()) < 0);
    assert(dijun_raw_cube_to_cube64(junk.data(), 786433u, out64.data()) < 0);
    assert(dijun_raw_cube_to_cube64(junk.data(), 1048575u, out64.data()) < 0);

    bool checked_f3 = false;
    const char *req_f3 = getenv("DIJUN_REQUIRE_F3_RAW");
    if (!f3_raw_path.empty() && access(f3_raw_path.c_str(), R_OK) == 0) {
        auto f3 = read_bytes(f3_raw_path);
        assert(f3.size() == 786432u);
        assert(dijun_raw_cube_to_cube64(f3.data(), f3.size(), out64.data()) == 0);
        const size_t mid = ((32u * 64u + 32u) * 64u + 32u) * 3u;
        assert(out64[mid + 0u] == 165u && out64[mid + 1u] == 154u && out64[mid + 2u] == 136u);

        DijunHald8ColorLutPipeline pipe;
        assert(pipe.Init("/nonexistent_lut_dir_t2") == 0);
        int mfd = create_memfd_with_bytes("f3_lut", f3.data(), f3.size());
        assert(pipe.SetCustomColorCube(mfd, static_cast<uint32_t>(f3.size()), true) == 0);
        assert(fcntl(mfd, F_GETFD) >= 0); /* Caller still owns fd */
        close(mfd);
        assert(pipe.has_custom_cube());
        assert(pipe.ResolveEffectiveStyle(0u, true) == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);
        checked_f3 = true;
    } else if (req_f3 && req_f3[0] == '1') {
        fprintf(stderr, "ERROR: DIJUN_REQUIRE_F3_RAW=1 but missing %s\n", f3_raw_path.c_str());
        abort();
    }
    printf("  [PASS] T2_RAW_CUBES_AND_F3 (17/32/33/64 RGB24+RGBA32, f3_real_checked=%d)\n", checked_f3 ? 1 : 0);
}

/* ========================================================================= */
/* T3: Bug-LUT-1 ResolveEffectiveStyle() priority + IPC SetColorCube         */
/* ========================================================================= */
void test_t3_resolve_priority_and_ipc(const std::string &work)
{
    std::vector<uint8_t> custom_cube;
    build_tile8x8_rgb_and_rgba(4u, nullptr, nullptr, &custom_cube);

    DijunHald8ColorLutPipeline pipe;
    assert(pipe.Init("/nonexistent_lut_dir_t3") == 0);
    assert(!pipe.has_custom_cube());
    assert(pipe.ResolveEffectiveStyle(0u, false) == 0u);
    assert(pipe.ResolveEffectiveStyle(2u, true) == 2u);
    assert(pipe.ResolveEffectiveStyle(DIJUN_HALD8_COLOR_STYLE_BYPASS, true) == DIJUN_HALD8_COLOR_STYLE_BYPASS);

    int mfd = create_memfd_with_bytes("custom_cube_t3", custom_cube.data(), custom_cube.size());
    assert(pipe.SetCustomColorCube(mfd, static_cast<uint32_t>(custom_cube.size()), true) == 0);
    assert(fcntl(mfd, F_GETFD) >= 0);
    assert(pipe.has_custom_cube());

    /* CRITICAL Bug-LUT-1: SetColorCube MUST override explicit req_style (0/1/2/3/0xFF)! */
    const uint8_t styles[5] = {0u, 1u, 2u, 3u, DIJUN_HALD8_COLOR_STYLE_BYPASS};
    for (uint8_t s : styles) {
        assert(pipe.ResolveEffectiveStyle(s, true) == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);
        assert(pipe.ResolveEffectiveStyle(s, false) == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);
    }

    /* Global bypass toggle still disables all grading */
    assert(pipe.SetGlobalRuntimeOverride(0u, 0u, false) == 0);
    assert(pipe.ResolveEffectiveStyle(0u, true) == DIJUN_HALD8_COLOR_STYLE_BYPASS);
    assert(pipe.SetGlobalRuntimeOverride(1u, 1u, false) == 0);
    assert(pipe.ResolveEffectiveStyle(0u, true) == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);

    /* Disabling custom cube restores explicit req_style & default_style */
    assert(pipe.SetCustomColorCube(-1, 0u, false) == 0);
    assert(!pipe.has_custom_cube());
    assert(pipe.ResolveEffectiveStyle(3u, true) == 3u);
    assert(pipe.ResolveEffectiveStyle(0u, false) == 1u);

    /* End-to-end IPC SetColorCube with explicit hald8_color_style_set=1, hald8_color_color_style=0 */
    std::string dump = work + "/t3_dump";
    ensure_dir(dump);
    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 0;
    ServerThread srv;
    srv.start_direct(cfg, dump, work + "/t3.sock");

    DijunCamClientSession cli;
    assert(cli.Connect(srv.sock_path.c_str()) == 0);
    struct dijun_cam_acquire_resp aresp{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
    assert(cli.ConfigureStreams(160u, 120u, 160u, 120u, false) == 0);

    struct dijun_cam_settings st{};
    st.session_id = aresp.session_id;
    st.ae_mode = 1u;
    st.af_mode = 3u;
    st.awb_mode = 1u;
    st.fps_min = 30;
    st.fps_max = 30;
    st.jpeg_quality = 85u;
    st.zoom_ratio_x100 = 100u;
    st.hald8_color_style_set = 1u;
    st.hald8_color_color_style = 0u; /* Explicit Style 0 previously shadowed SetColorCube! */
    assert(cli.UpdateSettings(st) == 0);
    assert(cli.SetColorCube(mfd, static_cast<uint32_t>(custom_cube.size()), true) == 0);

    const uint32_t stride = 256u;
    const uint32_t sz = stride * (120u + 60u);
    int ffd = create_memfd_with_bytes("t3_frame", nullptr, sz);
    struct dijun_cam_frame_meta meta{};
    assert(qframe_sync(cli, 1u, 160u, 120u, sz, ffd, &meta, stride) == 0);
    assert(meta.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);

    int jfd = -1;
    struct dijun_cam_still_resp sresp{};
    assert(cli.CaptureStill(1u, 160u, 120u, 85u, false, nullptr, &jfd, &sresp, 0u) == 0);
    assert(jfd >= 0);
    close(jfd);
    assert(sresp.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE);

    assert(cli.SetColorCube(-1, 0u, false) == 0);
    assert(qframe_sync(cli, 2u, 160u, 120u, sz, ffd, &meta, stride) == 0);
    assert(meta.applied_hald8_color_style == 0u);

    close(ffd);
    close(mfd);
    cli.Disconnect();
    srv.stop();
    printf("  [PASS] T3_RESOLVE_PRIORITY_AND_IPC (Bug-LUT-1 fixed on preview + still)\n");
}

/* ========================================================================= */
/* T4: Bug-LUT-3 IRIDAS .cube strict parser + custom_luts hot overlay        */
/* ========================================================================= */
std::string make_cube_text(uint32_t n, bool crlf, bool with_domain, float bias_r)
{
    const char *nl = crlf ? "\r\n" : "\n";
    std::string s;
    s += std::string("# Synthetic IRIDAS cube") + nl;
    s += std::string("TITLE \"MOD05 Test\"") + nl;
    s += std::string("LUT_3D_SIZE ") + std::to_string(n) + nl;
    if (with_domain) {
        s += std::string("DOMAIN_MIN 0.0 0.0 0.0") + nl;
        s += std::string("DOMAIN_MAX 1.0 1.0 1.0") + nl;
    }
    char line[96];
    for (uint32_t b = 0u; b < n; ++b) {
        for (uint32_t g = 0u; g < n; ++g) {
            for (uint32_t r = 0u; r < n; ++r) {
                double fr = static_cast<double>(r) / static_cast<double>(n - 1u) + bias_r;
                double fg = static_cast<double>(g) / static_cast<double>(n - 1u);
                double fb = static_cast<double>(b) / static_cast<double>(n - 1u);
                snprintf(line, sizeof(line), "%.6f %.6f %.6f%s", fr, fg, fb, nl);
                s += line;
            }
        }
    }
    return s;
}

void test_t4_cube_parser_and_hot_overlay(const std::string &work)
{
    std::vector<uint8_t> out64(64u * 64u * 64u * 3u);

    /* Valid 2^3, 17^3, 33^3, CRLF, DOMAIN, out-of-range clamp */
    {
        auto c2 = make_cube_text(2u, true, true, 0.0f);
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(c2.data()), c2.size(), out64.data()) == 0);
        assert(out64[0] == 0u && out64[1] == 0u && out64[2] == 0u);
        const size_t last = (64u * 64u * 64u - 1u) * 3u;
        assert(out64[last + 0u] == 255u && out64[last + 1u] == 255u && out64[last + 2u] == 255u);

        auto c17 = make_cube_text(17u, false, false, 0.25f); /* clamps >1.0 to 255 */
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(c17.data()), c17.size(), out64.data()) == 0);
        assert(out64[0] >= 63u && out64[0] <= 65u);
        assert(out64[last + 0u] == 255u);

        auto c33 = make_cube_text(33u, true, true, 0.0f);
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(c33.data()), c33.size(), out64.data()) == 0);

        /* Tiny negative exponent (1e-315) cleanly underflows to 0.0 without double scale overflow */
        const std::string subn =
            "LUT_3D_SIZE 2\n"
            "1e-315 0 0\n1 0 0\n0 1 0\n1 1 0\n"
            "0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(subn.data()), subn.size(), out64.data()) == 0);
        assert(out64[0] == 0u);

        /* Huge exponent (1e305) cleanly rejected */
        const std::string huge =
            "LUT_3D_SIZE 2\n"
            "1e305 0 0\n1 0 0\n0 1 0\n1 1 0\n"
            "0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(huge.data()), huge.size(), out64.data()) < 0);
    }

    /* Locale independence check (if host has a comma-decimal locale, switch temporarily) */
    {
        const char *old_loc = setlocale(LC_NUMERIC, nullptr);
        std::string saved = old_loc ? old_loc : "C";
        (void)setlocale(LC_NUMERIC, "de_DE.UTF-8");
        auto c2 = make_cube_text(2u, false, true, 0.0f);
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(c2.data()), c2.size(), out64.data()) == 0);
        const std::string comma =
            "LUT_3D_SIZE 2\n"
            "0,0 0,0 0,0\n1,0 0,0 0,0\n0,0 1,0 0,0\n1,0 1,0 0,0\n"
            "0,0 0,0 1,0\n1,0 0,0 1,0\n0,0 1,0 1,0\n1,0 1,0 1,0\n";
        assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(comma.data()), comma.size(), out64.data()) < 0);
        (void)setlocale(LC_NUMERIC, saved.c_str());
    }

    /* Malformed .cube matrix - ALL must fail closed */
    const char *bad_cubes[] = {
        "",
        "LUT_1D_SIZE 2\n0 0 0\n1 1 1\n",
        "0 0 0\n1 1 1\n",
        "LUT_3D_SIZE 1\n0 0 0\n",
        "LUT_3D_SIZE 0\n",
        "LUT_3D_SIZE 66\n0 0 0\n",
        "LUT_3D_SIZE 2\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\nNaN 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\n-nan 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\nInf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\n-inf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\r0 0 0\r1 0 0\r0 1 0\r1 1 0\r0 0 1\r1 0 1\r0 1 1\r1 1 1\r",
        "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n",
        "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n0 0 0\n",
        "LUT_3D_SIZE 2\n0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\n0 0 0 1\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\nDOMAIN_MIN 1 0 0\nDOMAIN_MAX 1 1 1\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\nDOMAIN_MIN 0.5 0 0\nDOMAIN_MAX 0.2 1 1\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\n0 0 0\nTITLE \"late\"\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\nFOOBAR 123\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        "LUT_3D_SIZE 2\n0.5abc 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
    };
    for (const char *bc : bad_cubes) {
        int rc = dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(bc), strlen(bc), out64.data());
        assert(rc < 0);
    }
    /* Embedded NUL byte rejected */
    std::string nul_cube = make_cube_text(2u, false, false, 0.0f);
    nul_cube[5] = '\0';
    assert(dijun_cube_text_to_cube64(reinterpret_cast<const uint8_t *>(nul_cube.data()), nul_cube.size(), out64.data()) < 0);

    /* Hot overlay directory + path traversal + symlink defense + SetColorCube precedence */
    std::string ovl_dir = work + "/t4_custom_luts";
    std::string conf_p = work + "/t4_hald8_color.conf";
    std::string outside_p = work + "/t4_outside.cube";
    ensure_dir(ovl_dir);
    write_text(outside_p, make_cube_text(2u, false, false, 0.5f));
    write_text(conf_p, "enabled=1\ndefault_style=0\n");

    setenv("DIJUN_HALD8_COLOR_CUSTOM_LUT_DIR", ovl_dir.c_str(), 1);
    setenv("DIJUN_HALD8_COLOR_CONF_PATH", conf_p.c_str(), 1);

    DijunHald8ColorLutPipeline pipe;
    assert(pipe.Init("/nonexistent_lut_dir_t4") == 0);
    assert(!pipe.has_custom_cube());

    /* Symlink active.cube must be rejected (O_NOFOLLOW) */
    std::string active_cube = ovl_dir + "/active.cube";
    assert(symlink(outside_p.c_str(), active_cube.c_str()) == 0);
    pipe.RefreshRuntimeConfig();
    assert(!pipe.has_custom_cube());
    unlink(active_cube.c_str());

    /* FIFO active.cube must be skipped without blocking */
    assert(mkfifo(active_cube.c_str(), 0600) == 0);
    pipe.RefreshRuntimeConfig();
    assert(!pipe.has_custom_cube());
    unlink(active_cube.c_str());

    /* Regular active.cube hot-loads */
    write_text(active_cube, make_cube_text(2u, false, false, 0.4f));
    pipe.RefreshRuntimeConfig();
    assert(pipe.has_custom_cube());
    assert(pipe.stats().slot_source[4] == DIJUN_HALD8_COLOR_SRC_OVERLAY);
    uint8_t r0 = 0, g0 = 0, b0 = 0;
    pipe.EvaluateRgb8(4u, 0u, 0u, 0u, &r0, &g0, &b0);
    assert(r0 >= 100u && r0 <= 104u);

    /* Unlinking active.cube unloads overlay */
    unlink(active_cube.c_str());
    pipe.RefreshRuntimeConfig();
    assert(!pipe.has_custom_cube());

    /* Path traversal in hald8_color_lut.conf rejected */
    write_text(conf_p, "enabled=1\ndefault_style=0\ncustom_lut=../t4_outside.cube\n");
    pipe.RefreshRuntimeConfig();
    assert(!pipe.has_custom_cube());

    write_text(conf_p, "enabled=1\ndefault_style=0\ncustom_lut=/etc/passwd\n");
    pipe.RefreshRuntimeConfig();
    assert(!pipe.has_custom_cube());

    /* Commented line must be ignored */
    write_text(ovl_dir + "/warm_look.cube", make_cube_text(2u, false, false, 0.2f));
    write_text(conf_p, "enabled=1\ndefault_style=0\n# custom_lut=warm_look.cube\n");
    pipe.RefreshRuntimeConfig();
    assert(!pipe.has_custom_cube());

    /* Safe relative filename in custom_luts loads */
    write_text(conf_p, "enabled=1\ndefault_style=0\ncustom_lut=warm_look.cube\n");
    pipe.RefreshRuntimeConfig();
    assert(pipe.has_custom_cube());
    assert(pipe.stats().slot_source[4] == DIJUN_HALD8_COLOR_SRC_OVERLAY);

    /* V1_7::SetColorCube (CUSTOM_FD) is NOT clobbered by overlay refresh */
    std::vector<uint8_t> fd_cube;
    build_tile8x8_rgb_and_rgba(4u, nullptr, nullptr, &fd_cube);
    int cfd = create_memfd_with_bytes("t4_fd_cube", fd_cube.data(), fd_cube.size());
    assert(pipe.SetCustomColorCube(cfd, static_cast<uint32_t>(fd_cube.size()), true) == 0);
    close(cfd);
    assert(pipe.stats().slot_source[4] == DIJUN_HALD8_COLOR_SRC_CUSTOM_FD);
    pipe.RefreshRuntimeConfig();
    assert(pipe.stats().slot_source[4] == DIJUN_HALD8_COLOR_SRC_CUSTOM_FD);

    unsetenv("DIJUN_HALD8_COLOR_CUSTOM_LUT_DIR");
    unsetenv("DIJUN_HALD8_COLOR_CONF_PATH");
    printf("  [PASS] T4_CUBE_PARSER_AND_HOT_OVERLAY (22 malformed rejected, traversal+symlink blocked)\n");
}

/* ========================================================================= */
/* T5: Fast vs Scalar NV12 accuracy (<=1 LSB), 256B padding, P010 untouched  */
/* ========================================================================= */
void test_t5_fast_vs_scalar_and_p010(const std::string &work)
{
    std::vector<uint8_t> cube;
    build_tile8x8_rgb_and_rgba(0u, nullptr, nullptr, &cube);
    /* Inject harsh high-frequency boundary at (63,63,63) */
    const size_t corner = (64u * 64u * 64u - 1u) * 3u;
    cube[corner + 0u] = 251u;
    cube[corner + 1u] = 249u;
    cube[corner + 2u] = 247u;

    const uint32_t widths[] = {2u, 6u, 8u, 10u, 14u, 16u, 18u, 100u, 130u};
    int global_max_err = 0;
    for (uint32_t w : widths) {
        const uint32_t h = 12u;
        for (uint32_t stride : {w, dijun_cam_align256(w)}) {
            const size_t total = static_cast<size_t>(stride) * (h + h / 2u);
            std::vector<uint8_t> buf_s(total, 0xA5u);
            std::vector<uint8_t> buf_f(total, 0xA5u);
            for (uint32_t y = 0u; y < h; ++y) {
                for (uint32_t x = 0u; x < w; ++x) {
                    uint8_t yv = (x == 0u && y == 0u) ? 255u
                                 : ((x == 1u && y == 0u) ? 0u
                                 : static_cast<uint8_t>((x * 19u + y * 37u + 7u) & 0xFFu));
                    buf_s[static_cast<size_t>(y) * stride + x] = yv;
                    buf_f[static_cast<size_t>(y) * stride + x] = yv;
                }
            }
            for (uint32_t y = 0u; y < h / 2u; ++y) {
                size_t off = static_cast<size_t>(h + y) * stride;
                for (uint32_t x = 0u; x < w; x += 2u) {
                    uint8_t cb = (x == 0u && y == 0u) ? 255u
                                 : ((x == 2u && y == 0u) ? 0u
                                 : static_cast<uint8_t>((x * 23u + y * 41u + 64u) & 0xFFu));
                    uint8_t cr = (x == 0u && y == 0u) ? 255u
                                 : ((x == 2u && y == 0u) ? 0u
                                 : static_cast<uint8_t>((x * 29u + y * 53u + 128u) & 0xFFu));
                    buf_s[off + x + 0u] = cb;
                    buf_s[off + x + 1u] = cr;
                    buf_f[off + x + 0u] = cb;
                    buf_f[off + x + 1u] = cr;
                }
            }
            assert(dijun_hald8_color_apply_nv12_cube64_scalar(cube.data(), buf_s.data(), w, h, stride) == 0);
            assert(dijun_hald8_color_apply_nv12_cube64_fast(cube.data(), buf_f.data(), w, h, stride) == 0);

            for (uint32_t y = 0u; y < h; ++y) {
                for (uint32_t x = 0u; x < w; ++x) {
                    int e = abs(static_cast<int>(buf_s[y * stride + x]) - static_cast<int>(buf_f[y * stride + x]));
                    if (e > global_max_err) global_max_err = e;
                    assert(e <= 1);
                }
                for (uint32_t x = w; x < stride; ++x) {
                    assert(buf_s[y * stride + x] == 0xA5u);
                    assert(buf_f[y * stride + x] == 0xA5u);
                }
            }
            for (uint32_t y = 0u; y < h / 2u; ++y) {
                size_t off = static_cast<size_t>(h + y) * stride;
                for (uint32_t x = 0u; x < w; ++x) {
                    int e = abs(static_cast<int>(buf_s[off + x]) - static_cast<int>(buf_f[off + x]));
                    if (e > global_max_err) global_max_err = e;
                    assert(e <= 1);
                }
                for (uint32_t x = w; x < stride; ++x) {
                    assert(buf_s[off + x] == 0xA5u);
                    assert(buf_f[off + x] == 0xA5u);
                }
            }
        }
    }

    /* Live P010 10-bit preview MUST NEVER be touched by 8-bit Hald8Color LUT */
    std::string dump = work + "/t5_dump";
    ensure_dir(dump);
    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 0;
    ServerThread srv;
    srv.start_direct(cfg, dump, work + "/t5.sock");

    DijunCamClientSession cli;
    assert(cli.Connect(srv.sock_path.c_str()) == 0);
    struct dijun_cam_acquire_resp aresp{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
    assert(cli.ConfigureStreams(128u, 64u, 128u, 64u, false, DIJUN_CAM_WIRE_FMT_P010) == 0);

    struct dijun_cam_settings st{};
    st.session_id = aresp.session_id;
    st.ae_mode = 1u;
    st.af_mode = 2u;
    st.awb_mode = 1u;
    st.fps_min = 30;
    st.fps_max = 30;
    st.zoom_ratio_x100 = 100u;
    st.hdr_vivid_enable = 1u;
    st.hald8_color_style_set = 1u;
    st.hald8_color_color_style = 1u;
    assert(cli.UpdateSettings(st) == 0);

    const uint32_t p010_stride = dijun_cam_align256(128u * 2u); /* 256 */
    const uint32_t p010_sz = p010_stride * (64u + 32u);
    int pfd = create_memfd_with_bytes("t5_p010", nullptr, p010_sz);
    struct dijun_cam_frame_meta meta{};
    assert(qframe_sync(cli, 1u, 128u, 64u, p010_sz, pfd, &meta, p010_stride) == 0);
    assert(meta.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
    assert(meta.hdr_vivid_p010 == 1u);

    /* Verify every active P010 sample preserves lower 6 zero-padding bits [5:0] == 0 */
    void *mp = mmap(nullptr, p010_sz, PROT_READ, MAP_SHARED, pfd, 0);
    assert(mp != MAP_FAILED);
    const auto *u16 = static_cast<const uint16_t *>(mp);
    for (uint32_t y = 0u; y < 64u + 32u; ++y) {
        const uint16_t *row = u16 + static_cast<size_t>(y) * (p010_stride / 2u);
        for (uint32_t x = 0u; x < 128u; ++x) {
            assert((row[x] & 0x003Fu) == 0u);
        }
    }
    munmap(mp, p010_sz);
    close(pfd);
    cli.Disconnect();
    srv.stop();
    printf("  [PASS] T5_FAST_VS_SCALAR_AND_P010 (max_err=%d LSB, padding=intact, P010_lsb6=0)\n", global_max_err);
}

/* ========================================================================= */
/* T6: Bug-LUT-5 Deferred PNG mount retry (ANALYTICAL -> DEVICE_PNG)         */
/* ========================================================================= */
void test_t6_deferred_png_retry(const std::string &work)
{
    std::string ldir = work + "/t6_luts";
    ensure_dir(ldir);
    const char *names[4] = {
        "130_Hald8ColorNatural.png",
        "reference_vivid_lut.png",
        "131_MonochromeTrue.png",
        "132_MonochromeHighContrast.png",
    };

    DijunHald8ColorLutPipeline pipe;
    assert(pipe.Init(ldir.c_str()) == 0);
    assert(pipe.stats().png_load_ok_mask == 0x00u);
    for (int i = 0; i < 4; ++i) {
        assert(pipe.stats().slot_source[i] == DIJUN_HALD8_COLOR_SRC_ANALYTICAL);
    }

    /* Populate first 2 slots */
    for (uint8_t s = 0u; s < 2u; ++s) {
        std::vector<uint8_t> rgb;
        build_tile8x8_rgb_and_rgba(s, &rgb, nullptr, nullptr);
        auto p = encode_png_rgb(rgb, 512u, 512u, 0u);
        write_file_bytes(ldir + "/" + names[s], p.data(), p.size());
    }
    assert(pipe.RetryDevicePngLoads() == 0x03u);
    assert(pipe.stats().slot_source[0] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
    assert(pipe.stats().slot_source[1] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
    assert(pipe.stats().slot_source[2] == DIJUN_HALD8_COLOR_SRC_ANALYTICAL);
    assert(pipe.stats().slot_source[3] == DIJUN_HALD8_COLOR_SRC_ANALYTICAL);

    /* Populate remaining 2 slots (RGBA32) */
    for (uint8_t s = 2u; s < 4u; ++s) {
        std::vector<uint8_t> rgba;
        build_tile8x8_rgb_and_rgba(s, nullptr, &rgba, nullptr);
        auto p = encode_png_rgba(rgba, 512u, 512u, 1u);
        write_file_bytes(ldir + "/" + names[s], p.data(), p.size());
    }
    assert(pipe.RetryDevicePngLoads() == 0x0Fu);
    for (int i = 0; i < 4; ++i) {
        assert(pipe.stats().slot_source[i] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
    }
    printf("  [PASS] T6_DEFERRED_PNG_RETRY (0x00 -> 0x03 -> 0x0F ANALYTICAL->DEVICE_PNG)\n");
}

/* ========================================================================= */
/* T7: Bug-LUT-2 Style 0 live preview & still capture parity + PRO-RAW skip  */
/* ========================================================================= */
void test_t7_style0_preview_still_parity(const std::string &work)
{
    std::string ldir = work + "/t7_luts";
    std::string dump = work + "/t7_dump";
    ensure_dir(ldir);
    ensure_dir(dump);

    /* Strong unmistakable Style 0 PNG (variant 4 = swapped channels) */
    std::vector<uint8_t> rgb;
    build_tile8x8_rgb_and_rgba(4u, &rgb, nullptr, nullptr);
    auto p0 = encode_png_rgb(rgb, 512u, 512u, 0u);
    write_file_bytes(ldir + "/130_Hald8ColorNatural.png", p0.data(), p0.size());
    setenv("DIJUN_HALD8_COLOR_LUT_DIR", ldir.c_str(), 1);
    unsetenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");

    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 0;
    ServerThread srv;
    srv.start_direct(cfg, dump, work + "/t7.sock");

    DijunCamClientSession cli;
    assert(cli.Connect(srv.sock_path.c_str()) == 0);
    struct dijun_cam_acquire_resp aresp{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
    assert(cli.ConfigureStreams(160u, 120u, 160u, 120u, false) == 0);

    const uint32_t stride = 256u;
    const uint32_t sz = stride * (120u + 60u);
    int fd_graded = create_memfd_with_bytes("t7_g", nullptr, sz);
    int fd_bypass = create_memfd_with_bytes("t7_b", nullptr, sz);

    /* Default session (hald8_color_style_set == 0): preview MUST apply Style 0! */
    struct dijun_cam_frame_meta m_graded{};
    assert(qframe_sync(cli, 10u, 160u, 120u, sz, fd_graded, &m_graded, stride) == 0);
    assert(m_graded.applied_hald8_color_style == 0u);

    /* Still capture also applies Style 0 */
    int jfd = -1;
    struct dijun_cam_still_resp sresp{};
    assert(cli.CaptureStill(10u, 160u, 120u, 85u, false, nullptr, &jfd, &sresp, 0u) == 0);
    assert(jfd >= 0);
    close(jfd);
    assert(sresp.applied_hald8_color_style == 0u);

    /* Compare against DIJUN_HALD8_COLOR_LIVE_PREVIEW=0 on same frame_number=10 */
    setenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW", "0", 1);
    struct dijun_cam_frame_meta m_bypass{};
    assert(qframe_sync(cli, 10u, 160u, 120u, sz, fd_bypass, &m_bypass, stride) == 0);
    assert(m_bypass.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
    assert(m_graded.pixel_checksum_fnv1a != m_bypass.pixel_checksum_fnv1a);
    unsetenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");

    /* PRO-RAW viewfinder (raw_dng_requested=1, hald8_color_style_set=0, no custom cube) bypasses */
    struct dijun_cam_settings st{};
    st.session_id = aresp.session_id;
    st.ae_mode = 1u;
    st.af_mode = 3u;
    st.awb_mode = 1u;
    st.fps_min = 30;
    st.fps_max = 30;
    st.zoom_ratio_x100 = 100u;
    st.raw_dng_requested = 1u;
    st.hald8_color_style_set = 0u;
    assert(cli.UpdateSettings(st) == 0);
    struct dijun_cam_frame_meta m_raw{};
    assert(qframe_sync(cli, 10u, 160u, 120u, sz, fd_bypass, &m_raw, stride) == 0);
    assert(m_raw.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);

    close(fd_graded);
    close(fd_bypass);
    cli.Disconnect();
    srv.stop();
    unsetenv("DIJUN_HALD8_COLOR_LUT_DIR");
    printf("  [PASS] T7_STYLE0_PREVIEW_STILL_PARITY (Bug-LUT-2 fixed, PRO-RAW bypass ok)\n");
}

/* ========================================================================= */
/* T8: SAT 0.50x..120.0x, smooth clamp, ToF T2W 300/400mm, S5KJN1 4080, ISZ  */
/* ========================================================================= */
typedef void (*MockGetCropFn)(int32_t out_rect[4]);
typedef int32_t (*MockGetPixelModeFn)(void);

void test_t8_sat120_tof_hysteresis_isz(const std::string &mock_so, const std::string &work, bool has_mod05_mock)
{
    std::string dump = work + "/t8_dump";
    std::string tof_sys = work + "/t8_tof_dist";
    std::string tof_dev = work + "/t8_tof_dev";
    ensure_dir(dump);
    write_text(tof_dev, "sentinel");
    write_text(tof_sys, "1500\n"); /* Far distance: normal tele enabled */

    setenv("DIJUN_TOF_DEV_PATH", tof_dev.c_str(), 1);
    setenv("DIJUN_TOF_SYSFS_PATH", tof_sys.c_str(), 1);
    setenv("DIJUN_CAM_SWITCH_RETRY_MS", "0", 1);
    setenv("DIJUN_ENABLE_SAT_OPMODE", "0", 1);

    void *dl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(dl != nullptr);
    auto get_crop = reinterpret_cast<MockGetCropFn>(dlsym(dl, "mock_mod05_get_last_crop_region"));
    auto get_pmode = reinterpret_cast<MockGetPixelModeFn>(dlsym(dl, "mock_mod05_get_last_pixel_mode"));
    if (has_mod05_mock) {
        assert(get_crop != nullptr && get_pmode != nullptr);
    }

    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.mapper_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1;
    cfg.require_xrisp_dev = 0;
    cfg.skip_fork_preflight = 1;

    ServerThread srv;
    srv.start_direct(cfg, dump, work + "/t8.sock");
    assert(srv.core.hal_status().backend == DIJUN_CAM_BACKEND_OS4_HW);

    DijunCamClientSession cli;
    assert(cli.Connect(srv.sock_path.c_str()) == 0);
    struct dijun_cam_acquire_resp aresp{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
    assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false) == 0);

    auto set_zoom = [&](uint32_t z100, uint32_t op_mode = 0u) {
        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.fps_min = 30;
        st.fps_max = 30;
        st.zoom_ratio_x100 = z100;
        st.operation_mode = op_mode;
        assert(cli.UpdateSettings(st) == 0);
    };

    /* 0.6x -> cam=2 (S5KJN1), active_w MUST be 4080 (not 4096)! */
    set_zoom(60u);
    auto d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 2u);
    assert(d.last_hal_zoom_x100 == 100u);
    if (get_crop) {
        int32_t rect[4]{};
        get_crop(rect);
        assert(rect[2] == 4080);
    }

    /* 1.0x -> cam=0, ISZ off (PIXEL_MODE=0) */
    set_zoom(100u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 0u);
    assert(d.isz_active_mode == 0u);
    if (get_pmode) assert(get_pmode() == 0);

    /* 2.0x -> cam=0, 2x ISZ ON (PIXEL_MODE=1) */
    set_zoom(200u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 0u);
    assert(d.isz_active_mode == 1u);
    assert(d.last_hal_zoom_x100 == 200u);
    if (get_pmode) assert(get_pmode() == 1);

    /* Return 2.0x -> 1.0x: PIXEL_MODE MUST reset back to 0! */
    set_zoom(100u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.isz_active_mode == 0u);
    if (get_pmode) assert(get_pmode() == 0);

    /* 5.0x -> cam=3 periscope tele, ISZ off */
    set_zoom(500u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 3u);
    assert(d.last_hal_zoom_x100 == 100u);
    assert(d.isz_active_mode == 0u);
    if (get_pmode) assert(get_pmode() == 0);

    /* 10.0x -> cam=3, 10x ISZ ON (PIXEL_MODE=1) */
    set_zoom(1000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 3u);
    assert(d.last_hal_zoom_x100 == 200u);
    assert(d.isz_active_mode == 2u);
    if (get_pmode) assert(get_pmode() == 1);

    /* Return 10.0x -> 5.0x: PIXEL_MODE resets to 0 */
    set_zoom(500u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.isz_active_mode == 0u);
    if (get_pmode) assert(get_pmode() == 0);

    /* 100.1x (10010u) MUST NOT be dropped/snapped to 1.0x! */
    set_zoom(10010u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 3u);
    assert(d.last_hal_zoom_x100 == 2002u);

    /* 120.0x (12000u) -> rel_zoom 2400u */
    set_zoom(12000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 3u);
    assert(d.last_hal_zoom_x100 == 2400u);

    /* Overshoot 150.0x (15000u) -> smooth clamp to 120.0x (rel_zoom=2400u), NEVER snap to 100u! */
    set_zoom(15000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 3u);
    assert(d.last_hal_zoom_x100 == 2400u);

    /* ToF T2W hysteresis: <300mm -> fallback to cam=0 preserving zoom (5000u & 12000u, NOT 100u!) */
    write_text(tof_sys, "250\n");
    srv.core.mutable_hal_bridge_for_test().RefreshPeripheralTelemetry();
    assert(srv.core.hal_bridge().hw_diag().tof_distance_mm == 250u);

    set_zoom(5000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 0u);
    assert(d.last_hal_zoom_x100 == 5000u);

    set_zoom(12000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 0u);
    assert(d.last_hal_zoom_x100 == 12000u);

    /* Deadband 350mm (300..399mm) stays on cam=0 (no hunting!) */
    write_text(tof_sys, "350\n");
    srv.core.mutable_hal_bridge_for_test().RefreshPeripheralTelemetry();
    set_zoom(5000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 0u);
    assert(d.last_hal_zoom_x100 == 5000u);

    /* >=400mm restores cam=3 periscope */
    write_text(tof_sys, "420\n");
    srv.core.mutable_hal_bridge_for_test().RefreshPeripheralTelemetry();
    set_zoom(5000u);
    d = srv.core.hal_bridge().hw_diag();
    assert(d.active_sensor_id == 3u);
    assert(d.last_hal_zoom_x100 == 1000u);

    /* Macro mode (op=8): z=120 -> cam=2 UW macro; z=300 -> cam=3 tele macro */
    set_zoom(120u, 8u);
    assert(srv.core.hal_bridge().hw_diag().active_sensor_id == 2u);
    set_zoom(300u, 8u);
    assert(srv.core.hal_bridge().hw_diag().active_sensor_id == 3u);

    /* Direct UpdateZoomAndOis overshoot clamps smoothly to 12000u, never 100u */
    set_zoom(100u, 0u);
    srv.core.mutable_hal_bridge_for_test().UpdateZoomAndOis(18000u, 0u, true);
    assert(srv.core.hal_bridge().hw_diag().last_hal_zoom_x100 == 12000u);

    /* Ultra-tele >=20x JPEG still triggers 3x3 unsharp cleanly without OOB */
    set_zoom(3000u, 0u);
    int jfd = -1;
    struct dijun_cam_still_resp sresp{};
    assert(cli.CaptureStill(1u, 320u, 240u, 85u, false, nullptr, &jfd, &sresp, 0u) == 0);
    assert(jfd >= 0 && sresp.jpeg_bytes > 100u);
    close(jfd);

    cli.Disconnect();
    srv.stop();

    /* Tele cam=3 open failure fallback at z=6000 -> cam=0 with rel_zoom=6000u (never 100u!) */
    setenv("DIJUN_MOCK_FAIL_CAM_ID", "3", 1);
    {
        ServerThread srv2;
        srv2.start_direct(cfg, dump, work + "/t8b.sock");
        DijunCamClientSession cli2;
        assert(cli2.Connect(srv2.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp a2{};
        assert(cli2.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &a2) == 0);
        assert(cli2.ConfigureStreams(640u, 480u, 640u, 480u, false) == 0);
        struct dijun_cam_settings st{};
        st.session_id = a2.session_id;
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 30; st.fps_max = 30;
        st.zoom_ratio_x100 = 6000u;
        assert(cli2.UpdateSettings(st) == 0);
        auto d2 = srv2.core.hal_bridge().hw_diag();
        assert(d2.active_sensor_id == 0u);
        assert(d2.last_hal_zoom_x100 == 6000u);
        cli2.Disconnect();
        srv2.stop();
    }
    dlclose(dl);
    clear_mock_envs();
    printf("  [PASS] T8_SAT120_TOF_HYSTERESIS_ISZ (0.6x S5KJN1=4080, 2x/10x ISZ reset, 120x clamp, T2W 300/400mm)\n");
}

/* ========================================================================= */
/* T9: Front OV32B 0x8004/0x800D + SLOW-MO 120 + 3-step -110 self-heal       */
/* ========================================================================= */
void test_t9_front_ov32b_opmode_and_slomo120(const std::string &mock_so, const std::string &work, bool has_mod05_mock)
{
    if (!has_mod05_mock) {
        printf("  [SKIP] T9_FRONT_OV32B (stock mock provider without MOD05 hooks)\n");
        return;
    }
    std::string dump = work + "/t9_dump";
    ensure_dir(dump);
    setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "90", 1);
    setenv("DIJUN_CAM_SWITCH_RETRY_MS", "0", 1);
    setenv("DIJUN_MOCK_ALLOW_FRONT_120", "1", 1);

    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.mapper_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1;
    cfg.require_xrisp_dev = 0;
    cfg.skip_fork_preflight = 1;

    /* 9a. 1080p60 -> 0x8004; SLOW-MO 1080p120 -> 0x800D + fdur=8333333; reject 0x800D -> 0x8004; caps on VIDEO/4K */
    {
        ServerThread srv;
        srv.start_direct(cfg, dump, work + "/t9a.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);

        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 2u; st.awb_mode = 1u;
        st.capture_intent = 3u;
        st.operation_mode = 2u; /* VIDEO */
        st.fps_min = 60; st.fps_max = 60;
        st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        auto d = srv.core.hal_bridge().hw_diag();
        assert(d.active_sensor_id == 1u);
        assert(d.last_hal_op_mode == 0x8004);
        assert(d.last_fps_max == 60);

        /* Normal VIDEO (op=2) requesting 120fps MUST stay clamped to <= 60fps */
        st.fps_min = 120; st.fps_max = 120;
        assert(cli.UpdateSettings(st) == 0);
        assert(srv.core.hal_bridge().hw_diag().last_fps_max <= 60);

        /* SLOW-MO (op=6) 1080p@120fps -> unlocked 120fps + 0x800D + 8333333ns */
        st.operation_mode = 6u;
        st.fps_min = 120; st.fps_max = 120;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        d = srv.core.hal_bridge().hw_diag();
        assert(d.last_hal_op_mode == 0x800D);
        assert(d.last_fps_max == 120);
        assert(d.last_frame_duration_ns == 8333333LL);

        /* Reject 0x800D -> auto-fallback to 0x8004 */
        setenv("DIJUN_MOCK_REJECT_FRONT_OP_0x800D", "1", 1);
        assert(cli.StopStream() == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        d = srv.core.hal_bridge().hw_diag();
        assert(d.last_hal_op_mode == 0x8004);
        assert(d.last_fps_max == 120);
        unsetenv("DIJUN_MOCK_REJECT_FRONT_OP_0x800D");

        /* SLOW-MO (op=6) at 4K (3840x2160) stays clamped to <= 60fps */
        assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
        st.fps_min = 120; st.fps_max = 120;
        assert(cli.UpdateSettings(st) == 0);
        assert(srv.core.hal_bridge().hw_diag().last_fps_max <= 60);

        cli.Disconnect();
        srv.stop();
    }

    auto run_front_heal = [&](const char *env_flag, uint32_t w, uint32_t h,
                              uint32_t exp_hw_w, uint32_t exp_hw_h, int32_t exp_fps, int32_t exp_op) {
        setenv(env_flag, "1", 1);
        Os4HalBridge br;
        br.Init(&cfg);
        assert(br.status().backend == DIJUN_CAM_BACKEND_OS4_HW);
        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 2u; st.awb_mode = 1u;
        st.capture_intent = 3u; st.operation_mode = 2u;
        st.fps_min = 60; st.fps_max = 60; st.zoom_ratio_x100 = 100u;
        br.Update3ASettings(st);
        assert(br.UpdateFpsRange(60, 60) == 0);
        assert(br.ConfigureStream(1u, w, h, w, h) == 0);
        assert(br.hw_diag().last_hal_op_mode == 0x8004);

        /* Render into small 160x90 destination (bridge scales from hw_width x hw_height) */
        const uint32_t ds = 256u;
        std::vector<uint8_t> dst(ds * (90u + 45u), 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 1u; rp.frame_number = 1u;
        rp.width = 160u; rp.height = 90u; rp.stride = ds;
        rp.zoom_ratio_x100 = 100u; rp.fps_min = 60; rp.fps_max = 60;
        int rrc = br.RenderOrCaptureFrame(&rp, dst.data(), dst.size(), -1);
        assert(rrc == 0); /* Delivered real hardware frame via self-healing ladder! */
        auto d = br.hw_diag();
        assert(d.front_video_op_fallback == 1u);
        assert(d.last_hal_op_mode == exp_op);
        assert(d.hw_width == exp_hw_w && d.hw_height == exp_hw_h);
        assert(d.last_fps_max == exp_fps);
        br.Shutdown();
        unsetenv(env_flag);
    };

    /* Step 1: 0x8004 stalls -> opMode=0 same 1920x1080@60 */
    run_front_heal("DIJUN_MOCK_STALL_FRONT_OP_NONZERO", 1920u, 1080u, 1920u, 1080u, 60, 0);
    /* Step 2: 3840x2160 stalls -> OV32B native 3264x1836 keeping 60fps */
    run_front_heal("DIJUN_MOCK_STALL_FRONT_4K", 3840u, 2160u, 3264u, 1836u, 60, 0);
    /* Step 3: 4K and 3264@60 both stall -> safe 1920x1080@[15,30] */
    run_front_heal("DIJUN_MOCK_STALL_FRONT_HIGHFPS", 3840u, 2160u, 1920u, 1080u, 30, 0);

    clear_mock_envs();
    printf("  [PASS] T9_FRONT_OV32B_OPMODE_AND_SLOMO120 (0x8004, 0x800D, 120fps, 3-step -110 heal)\n");
}

/* ========================================================================= */
/* T10: Authentic RAW16 (32) 14-bit DNG (unit + direct IPC + isolated wkr)   */
/* ========================================================================= */
void test_t10_authentic_raw16_dng(const char *self_exe, const std::string &mock_so,
                                  const std::string &work, bool has_mod05_mock)
{
    /* 10a. Direct encoder unit checks + boundary rejections */
    {
        const uint32_t w = 16u, h = 12u;
        const uint32_t stride = 256u; /* Padded row stride */
        std::vector<uint8_t> raw(stride * h, 0xEEu);
        for (uint32_t y = 0u; y < h; ++y) {
            uint8_t *row = raw.data() + y * stride;
            for (uint32_t x = 0u; x < w; ++x) {
                uint16_t v = static_cast<uint16_t>((1024u + y * 977u + x * 431u) & 0x3FFFu);
                if (x == 0u && y == 0u) v = 16383u;
                if (x == 1u && y == 0u) v = 12345u;
                if (x == 2u && y == 0u) v = 4096u;
                if (x == 3u && y == 0u) v = 0u;
                row[x * 2u + 0u] = static_cast<uint8_t>(v & 0xFFu);
                row[x * 2u + 1u] = static_cast<uint8_t>(v >> 8u);
            }
        }
        struct dijun_dng_meta_info meta{};
        meta.exif.sensor_id = 0u;
        meta.exif.exposure_us = 8333u;
        meta.exif.iso_speed = 250u;
        meta.exif.focal_length_x100 = 670u;
        meta.exif.focal_35mm = 24u;
        meta.cfa_pattern = 3u; /* RGGB */
        for (int k = 0; k < 4; ++k) meta.black_level[k] = 1024u;
        meta.white_level = 16383u;

        std::vector<uint8_t> dng(w * h * 2u + 8192u, 0u);
        size_t dng_len = 0u;
        assert(dijun_raw16_encode_bayer_dng(raw.data(), w, h, stride, &meta, dng.data(), dng.size(), &dng_len) == 0);
        auto info = parse_and_validate_dng(dng.data(), dng_len);
        assert(info.ifd_count == 29u);
        assert(info.width == w && info.height == h);
        assert(info.bits_per_sample == 16u);
        assert(info.compression == 1u);
        assert(info.photometric == 32803u);
        assert(info.has_white && info.white_level == 16383u);
        assert(info.has_bl_dim && info.bl_repeat_dim[0] == 2u && info.bl_repeat_dim[1] == 2u);
        assert(info.has_black && info.black_level[0] == 1024u && info.black_level[3] == 1024u);
        assert(info.has_dng_ver && info.dng_ver[0] == 1u && info.dng_ver[1] == 4u);
        assert(info.software == "dijun-hmos-m05");
        assert(info.has_cfa && info.cfa_pat[0] == 0u && info.cfa_pat[1] == 1u &&
               info.cfa_pat[2] == 1u && info.cfa_pat[3] == 2u);

        const uint8_t *px = dng.data() + info.strip_offset;
        assert(rd_le16(px + 0) == 16383u);
        assert(rd_le16(px + 2) == 12345u);
        assert(rd_le16(px + 4) == 4096u);
        assert(rd_le16(px + 6) == 0u);

        /* Boundary rejections */
        assert(dijun_raw16_encode_bayer_dng(raw.data(), w, h, stride, &meta, dng.data(), 128u, &dng_len) == -ENOSPC);
        assert(dijun_raw16_encode_bayer_dng(raw.data(), 15u, h, stride, &meta, dng.data(), dng.size(), &dng_len) == -EINVAL);
        assert(dijun_raw16_encode_bayer_dng(raw.data(), w, 11u, stride, &meta, dng.data(), dng.size(), &dng_len) == -EINVAL);
        assert(dijun_raw16_encode_bayer_dng(raw.data(), w, h, w * 2u - 2u, &meta, dng.data(), dng.size(), &dng_len) == -EINVAL);
        assert(dijun_raw16_encode_bayer_dng(raw.data(), 16386u, 2u, 32772u, &meta, dng.data(), dng.size(), &dng_len) == -EINVAL);
        auto bad_meta = meta;
        bad_meta.black_level[0] = 16383u;
        assert(dijun_raw16_encode_bayer_dng(raw.data(), w, h, stride, &bad_meta, dng.data(), dng.size(), &dng_len) == -EINVAL);
    }

    if (!has_mod05_mock) {
        printf("  [PASS] T10_RAW16_DNG_UNIT_ONLY (stock mock lacks RAW16)\n");
        return;
    }

    std::string dump = work + "/t10_dump";
    ensure_dir(dump);
    setenv("DIJUN_MOCK_ALLOW_RAW16", "1", 1);
    setenv("DIJUN_ENABLE_SAT_OPMODE", "0", 1);

    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.mapper_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1;
    cfg.require_xrisp_dev = 0;
    cfg.skip_fork_preflight = 1;

    auto verify_live_dng = [&](bool isolated) {
        ServerThread srv;
        std::string sp = work + (isolated ? "/t10_iso.sock" : "/t10_dir.sock");
        if (isolated) {
            srv.start_isolated(cfg, dump, sp, self_exe);
        } else {
            srv.start_direct(cfg, dump, sp);
        }

        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        assert(cli.ConfigureStreams(320u, 240u, 320u, 240u, false) == 0);

        /* Capture 1 preview frame before RAW16 */
        const uint32_t pstride = dijun_cam_align256(320u);
        const uint32_t psz = pstride * (240u + 120u);
        int pfd = create_memfd_with_bytes("t10_prev", nullptr, psz);
        struct dijun_cam_frame_meta pmeta{};
        assert(qframe_sync(cli, 1u, 320u, 240u, psz, pfd, &pmeta, pstride) == 0);
        assert(pmeta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);

        /* Capture authentic 14-bit RAW16 DNG + save to disk */
        std::string out_dng = dump + (isolated ? "/iso_raw14.dng" : "/dir_raw14.dng");
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        const uint32_t flags = DIJUN_STILL_FLAG_FORMAT_DNG | DIJUN_STILL_FLAG_SAVE_DISK;
        assert(cli.CaptureStill(7u, 320u, 240u, 100u, true, out_dng.c_str(), &dfd, &sresp, flags) == 0);
        assert(dfd >= 0);
        assert(sresp.output_format == 1u);
        assert(sresp.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(sresp.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
        assert(sresp.width == 320u && sresp.height == 240u);
        assert(sresp.saved_to_disk == 1u);

        auto disk_bytes = read_bytes(out_dng);
        assert(disk_bytes.size() == sresp.jpeg_bytes);
        void *mp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, dfd, 0);
        assert(mp != MAP_FAILED);
        assert(memcmp(mp, disk_bytes.data(), disk_bytes.size()) == 0);

        auto info = parse_and_validate_dng(static_cast<const uint8_t *>(mp), sresp.jpeg_bytes);
        assert(info.ifd_count == 29u);
        assert(info.has_bl_dim && info.bl_repeat_dim[0] == 2u && info.bl_repeat_dim[1] == 2u);
        assert(info.white_level == 16383u); /* MUST NOT be 1023! */
        assert(info.black_level[0] == 1024u);
        assert(info.software == "dijun-hmos-m05");
        assert(info.has_as_shot && info.as_shot_den[0] == 1000u);
        /* Mock cc_gains = {1.92, 1.00, 1.00, 1.62} -> {521, 1000, 617} */
        assert(info.as_shot_num[0] >= 519u && info.as_shot_num[0] <= 523u);
        assert(info.as_shot_num[1] == 1000u);
        assert(info.as_shot_num[2] >= 615u && info.as_shot_num[2] <= 619u);

        /* Verify authentic 14-bit sentinel values > 1023 preserved bit-for-bit */
        const uint8_t *px = static_cast<const uint8_t *>(mp) + info.strip_offset;
        assert(rd_le16(px + 0) == 16383u);
        assert(rd_le16(px + 2) == 12345u);
        assert(rd_le16(px + 4) == 4096u);
        assert(rd_le16(px + 6) == 1024u);
        uint32_t gt_1023 = 0u;
        for (size_t i = 0u; i < 320u * 240u; ++i) {
            uint16_t v = rd_le16(px + i * 2u);
            assert(v <= 16383u);
            if (v > 1023u) ++gt_1023;
        }
        assert(gt_1023 > 50000u);
        munmap(mp, sresp.jpeg_bytes);
        close(dfd);

        /* Previous YUV preview stream MUST be restored automatically after RAW16 capture */
        assert(qframe_sync(cli, 2u, 320u, 240u, psz, pfd, &pmeta, pstride) == 0);
        assert(pmeta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        if (!isolated) {
            assert(srv.core.hal_bridge().hw_diag().raw16_capture_ok == 1u);
            assert(srv.core.hal_bridge().hw_diag().hw_override_format != 32u);
        }

        close(pfd);
        cli.Disconnect();
        srv.stop();
    };

    verify_live_dng(/*isolated=*/false);
    verify_live_dng(/*isolated=*/true);

    clear_mock_envs();
    printf("  [PASS] T10_AUTHENTIC_RAW16_DNG (29 ascending IFD tags incl. 0xC619, WhiteLevel=16383, direct + isolated worker)\n");
}

/* ========================================================================= */
/* T11: PRO-RAW DNG strict Fail-Closed matrix (ZERO fake 10-bit NV12->Bayer) */
/* ========================================================================= */
void test_t11_raw16_fail_closed_matrix(const std::string &mock_so, const std::string &work, bool has_mod05_mock)
{
    std::string dump = work + "/t11_dump";
    std::string diag_p = work + "/t11_diag.log";
    ensure_dir(dump);
    unlink(diag_p.c_str());
    setenv("DIJUN_CAM_DIAG_LOG", diag_p.c_str(), 1);
    setenv("DIJUN_CAM_RAW16_TIMEOUT_MS", "90", 1);

    /* 11a. DEGRADED_SW (no HW HAL) -> -ENODEV */
    {
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 0;
        ServerThread srv;
        srv.start_direct(cfg, dump, work + "/t11_sw.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        int rc = cli.CaptureStill(1u, 160u, 120u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
        assert(rc == -ENODEV && dfd < 0);
        cli.Disconnect();
        srv.stop();
    }

    struct dijun_os4_probe_cfg hw_cfg{};
    hw_cfg.provider_so_path = mock_so.c_str();
    hw_cfg.mapper_so_path = mock_so.c_str();
    hw_cfg.enable_hw_probe = 1;
    hw_cfg.require_xrisp_dev = 0;
    hw_cfg.skip_fork_preflight = 1;

    /* 11b. HAL silently downgrades req_fmt=32 -> overrideFormat=17 (NV21) -> -ENOTSUP! */
    {
        setenv("DIJUN_MOCK_DOWNGRADE_RAW16", "1", 1);
        ServerThread srv;
        srv.start_direct(hw_cfg, dump, work + "/t11_down.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        assert(cli.ConfigureStreams(320u, 240u, 320u, 240u, false) == 0);
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        int rc = cli.CaptureStill(2u, 320u, 240u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
        assert(rc == -ENOTSUP && dfd < 0);
        assert(srv.core.hal_bridge().hw_diag().raw16_fail_closed_count == 1u);
        assert(srv.core.hal_bridge().hw_diag().raw16_capture_ok == 0u);
        /* Verify preview stream still alive after Fail-Closed rejection */
        const uint32_t ps = dijun_cam_align256(320u);
        int pfd = create_memfd_with_bytes("t11_p", nullptr, ps * 360u);
        struct dijun_cam_frame_meta pm{};
        assert(qframe_sync(cli, 1u, 320u, 240u, ps * 360u, pfd, &pm, ps) == 0);
        close(pfd);
        cli.Disconnect();
        srv.stop();
        unsetenv("DIJUN_MOCK_DOWNGRADE_RAW16");
    }

    /* 11b2. Explicit DIJUN_MOCK_ALLOW_RAW16=0 also injects NV21 downgrade -> -ENOTSUP! */
    if (has_mod05_mock) {
        setenv("DIJUN_MOCK_ALLOW_RAW16", "0", 1);
        ServerThread srv;
        srv.start_direct(hw_cfg, dump, work + "/t11_off.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        assert(cli.CaptureStill(22u, 320u, 240u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG) == -ENOTSUP);
        assert(dfd < 0);
        cli.Disconnect();
        srv.stop();
        unsetenv("DIJUN_MOCK_ALLOW_RAW16");
    }

    /* 11c. Front cam=1 -> -ENOTSUP */
    {
        ServerThread srv;
        srv.start_direct(hw_cfg, dump, work + "/t11_front.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0);
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        int rc = cli.CaptureStill(3u, 320u, 240u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
        assert(rc == -ENOTSUP && dfd < 0);
        cli.Disconnect();
        srv.stop();
    }

    if (has_mod05_mock) {
        /* 11d. HAL rejects configureStreams(RAW16) -> -EINVAL */
        {
            setenv("DIJUN_MOCK_REJECT_RAW16", "1", 1);
            ServerThread srv;
            srv.start_direct(hw_cfg, dump, work + "/t11_rej.sock");
            DijunCamClientSession cli;
            assert(cli.Connect(srv.sock_path.c_str()) == 0);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
            int dfd = -1;
            struct dijun_cam_still_resp sresp{};
            int rc = cli.CaptureStill(4u, 320u, 240u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
            assert(rc == -EINVAL && dfd < 0);
            cli.Disconnect();
            srv.stop();
            unsetenv("DIJUN_MOCK_REJECT_RAW16");
        }

        /* 11e. HAL BUFFER_ERROR on single-shot RAW16 -> fast fail -EIO (no full timeout hang!) */
        {
            setenv("DIJUN_MOCK_ALLOW_RAW16", "1", 1);
            setenv("DIJUN_MOCK_RAW16_BUF_ERR", "1", 1);
            setenv("DIJUN_CAM_RAW16_TIMEOUT_MS", "2000", 1);
            ServerThread srv;
            srv.start_direct(hw_cfg, dump, work + "/t11_be.sock");
            DijunCamClientSession cli;
            assert(cli.Connect(srv.sock_path.c_str()) == 0);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
            int dfd = -1;
            struct dijun_cam_still_resp sresp{};
            uint64_t t0 = mono_ms();
            int rc = cli.CaptureStill(5u, 320u, 240u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
            uint64_t dt = mono_ms() - t0;
            assert(rc == -EIO && dfd < 0);
            assert(dt < 1200ULL); /* Fast-aborted instead of waiting 2000ms! */
            cli.Disconnect();
            srv.stop();
            unsetenv("DIJUN_MOCK_RAW16_BUF_ERR");
        }

        /* 11f. HAL timeout on RAW16 -> -ETIMEDOUT */
        {
            setenv("DIJUN_MOCK_ALLOW_RAW16", "1", 1);
            setenv("DIJUN_MOCK_RAW16_TIMEOUT", "1", 1);
            setenv("DIJUN_CAM_RAW16_TIMEOUT_MS", "80", 1);
            ServerThread srv;
            srv.start_direct(hw_cfg, dump, work + "/t11_to.sock");
            DijunCamClientSession cli;
            assert(cli.Connect(srv.sock_path.c_str()) == 0);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
            int dfd = -1;
            struct dijun_cam_still_resp sresp{};
            int rc = cli.CaptureStill(6u, 320u, 240u, 100u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
            assert(rc == -ETIMEDOUT && dfd < 0);
            cli.Disconnect();
            srv.stop();
            unsetenv("DIJUN_MOCK_RAW16_TIMEOUT");
            unsetenv("DIJUN_MOCK_ALLOW_RAW16");
        }
    }

    auto log_txt = read_text(diag_p);
    assert(log_txt.find("still_dng_fail_closed") != std::string::npos);
    assert(log_txt.find("refusing fake RAW") != std::string::npos);
    unsetenv("DIJUN_CAM_DIAG_LOG");
    clear_mock_envs();
    printf("  [PASS] T11_RAW16_FAIL_CLOSED_MATRIX (ENODEV/ENOTSUP/EINVAL/EIO-fast/ETIMEDOUT, zero fake RAW)\n");
}

/* ========================================================================= */
/* T12: ForceEmergencyFlashOff exact "1 0 2 0\n" + client disconnect         */
/* ========================================================================= */
void test_t12_emergency_flash_off(const std::string &work)
{
    std::string fdir = work + "/t12_flash";
    std::string lock_p = work + "/t12_torch.lock";
    std::string dump = work + "/t12_dump";
    ensure_dir(fdir);
    ensure_dir(dump);

    std::string p_leds = fdir + "/xrisp_flash_leds_en";
    std::string p_torch = fdir + "/xrisp_flash_torch_en";
    std::string p_pow = fdir + "/xrisp_flash_power";
    std::string p_curr = fdir + "/xrisp_flash_torch_curr";

    setenv("DIJUN_TORCH_SYSFS_DIR", fdir.c_str(), 1);
    setenv("DIJUN_TORCH_LOCK_PATH", lock_p.c_str(), 1);

    auto arm_flash_nodes = [&]() {
        (void)chmod(p_pow.c_str(), 0644);
        write_text(p_leds, "1 1 2 1\n");
        write_text(p_torch, "1 1 2 1\n");
        write_text(p_pow, "1\n");
        write_text(p_curr, "200\n");
        /* Real kernel xrisp_flash_power is write-only (show == NULL) */
        assert(chmod(p_pow.c_str(), 0200) == 0);
    };

    /* 12a. Direct trigger */
    arm_flash_nodes();
    {
        DijunCamServerCore core;
        core.TriggerEmergencyFlashOff("unit_direct");
    }
    assert(read_text(p_leds) == "1 0 2 0\n");
    assert(read_text(p_torch) == "1 0 2 0\n");
    assert(read_text(p_pow) == "0\n");
    assert(read_text(p_curr) == "200\n"); /* MUST NOT write "0\n" to torch_curr! */

    /* 12b. Partial sysfs (only xrisp_flash_leds_en exists) does not bail out early */
    unlink(p_torch.c_str());
    (void)chmod(p_pow.c_str(), 0644);
    unlink(p_pow.c_str());
    write_text(p_leds, "1 1 2 1\n");
    {
        DijunCamServerCore core;
        core.TriggerEmergencyFlashOff("unit_partial");
    }
    assert(read_text(p_leds) == "1 0 2 0\n");

    /* 12c. Live client disconnect (EPOLLHUP) while flash_mode=3 (ALWAYS_OPEN) */
    arm_flash_nodes();
    {
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 0;
        ServerThread srv;
        srv.start_direct(cfg, dump, work + "/t12.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 30; st.fps_max = 30; st.zoom_ratio_x100 = 100u;
        st.flash_mode_set = 1u; st.flash_mode = 3u;
        assert(cli.UpdateSettings(st) == 0);
        /* Abrupt disconnect without ReleaseSession */
        cli.Disconnect();
        for (int i = 0; i < 100; ++i) {
            if (read_text(p_leds) == "1 0 2 0\n") break;
            usleep(5000);
        }
        srv.stop();
    }
    assert(read_text(p_leds) == "1 0 2 0\n");
    assert(read_text(p_torch) == "1 0 2 0\n");
    assert(read_text(p_pow) == "0\n");
    assert(read_text(p_curr) == "200\n");
    (void)chmod(p_pow.c_str(), 0644);
    clear_mock_envs();
    printf("  [PASS] T12_EMERGENCY_FLASH_OFF (leds_en/torch_en=\"1 0 2 0\\n\", power=\"0\\n\", curr untouched)\n");
}

/* ========================================================================= */
/* T13: vi5301 ToF zero open+close power-off safety + passive input scan     */
/* ========================================================================= */
void test_t13_vi5301_zero_miscdev_open(const std::string &work)
{
    std::string tdir = work + "/t13_tof";
    std::string inp_dir = tdir + "/input";
    ensure_dir(tdir);
    ensure_dir(inp_dir);

    /* A FIFO with NO writer hangs forever on any blocking open(O_RDONLY)! */
    std::string dev_fifo = tdir + "/vi530x_fifo";
    assert(mkfifo(dev_fifo.c_str(), 0600) == 0);
    std::string sys_fifo = tdir + "/sys_fifo";
    assert(mkfifo(sys_fifo.c_str(), 0600) == 0);
    std::string real_dist = tdir + "/real_dist";
    write_text(real_dist, "512\n");
    std::string sys_link = tdir + "/sys_link";
    assert(symlink(real_dist.c_str(), sys_link.c_str()) == 0);

    /* 13a. DIJUN_TOF_DEV_PATH = FIFO -> access(F_OK) succeeds immediately with zero open()! */
    setenv("DIJUN_TOF_DEV_PATH", dev_fifo.c_str(), 1);
    setenv("DIJUN_TOF_SYSFS_PATH", sys_fifo.c_str(), 1); /* Must reject FIFO */
    {
        Os4HalBridge br;
        br.RefreshPeripheralTelemetry();
        auto d = br.hw_diag();
        assert(d.tof_node_present == 1u);
        assert(d.tof_distance_mm == 0u);
    }

    /* 13b. Symlink sysfs rejected (lstat + S_ISREG) */
    setenv("DIJUN_TOF_SYSFS_PATH", sys_link.c_str(), 1);
    {
        Os4HalBridge br;
        br.RefreshPeripheralTelemetry();
        assert(br.hw_diag().tof_distance_mm == 0u);
    }

    /* 13c. chmod 0000 dev sentinel: open() would fail EACCES, access(F_OK) still succeeds */
    std::string dev_0000 = tdir + "/vi530x_0000";
    write_text(dev_0000, "x");
    assert(chmod(dev_0000.c_str(), 0000) == 0);
    setenv("DIJUN_TOF_DEV_PATH", dev_0000.c_str(), 1);
    setenv("DIJUN_TOF_SYSFS_PATH", real_dist.c_str(), 1);
    {
        Os4HalBridge br;
        br.RefreshPeripheralTelemetry();
        auto d = br.hw_diag();
        assert(d.tof_node_present == 1u);
        assert(d.tof_distance_mm == 512u);
    }
    (void)chmod(dev_0000.c_str(), 0644);

    /* 13d. Passive /sys/class/input scan matches input4/name=="vi530x" + non-blocking FIFO safety */
    ensure_dir(inp_dir + "/input0");
    write_text(inp_dir + "/input0/name", "gpio-keys\n");
    ensure_dir(inp_dir + "/input2");
    assert(mkfifo((inp_dir + "/input2/name").c_str(), 0600) == 0); /* O_NONBLOCK must not hang! */
    ensure_dir(inp_dir + "/input4");
    ensure_dir(inp_dir + "/input4/device");
    ensure_dir(inp_dir + "/input4/event4");
    write_text(inp_dir + "/input4/name", "vi530x\n");
    write_text(inp_dir + "/input4/device/chip_enable", "1\n");

    setenv("DIJUN_TOF_DEV_PATH", (tdir + "/absent_dev").c_str(), 1);
    unsetenv("DIJUN_TOF_SYSFS_PATH");
    setenv("DIJUN_TOF_INPUT_SYSFS_DIR", inp_dir.c_str(), 1);
    setenv("DIJUN_TOF_EVDEV_PATH", dev_fifo.c_str(), 1); /* Contains "vi530" -> strictly skipped! */
    {
        Os4HalBridge br;
        br.RefreshPeripheralTelemetry();
        auto d = br.hw_diag();
        assert(d.tof_node_present == 1u);
        assert(d.tof_evdev_active == 0u);
    }

    clear_mock_envs();
    printf("  [PASS] T13_VI5301_ZERO_MISCDEV_OPEN (FIFO+0000 sentinel, symlink blocked, input4 scan)\n");
}

/* ========================================================================= */
/* T14: flicker_hz parser (100/120->50/60, expiry) + EnsureRootCwd           */
/* ========================================================================= */
void test_t14_flicker_and_chdir_root(const std::string &work)
{
    uint8_t hz = 99u;
    uint32_t cct = 99u;
    uint64_t ts = 99ULL;

    struct GoodCase { const char *in; uint8_t hz; uint32_t cct; uint64_t ts; };
    const GoodCase goods[] = {
        {"50\n", 50u, 0u, 0ULL},
        {"60\n", 60u, 0u, 0ULL},
        {"45\n", 50u, 0u, 0ULL},
        {"55\n", 50u, 0u, 0ULL},
        {"95\n", 50u, 0u, 0ULL},
        {"100\n", 50u, 0u, 0ULL},
        {"105\n", 50u, 0u, 0ULL},
        {"56\n", 60u, 0u, 0ULL},
        {"65\n", 60u, 0u, 0ULL},
        {"114\n", 60u, 0u, 0ULL},
        {"120\n", 60u, 0u, 0ULL},
        {"126\n", 60u, 0u, 0ULL},
        {"0\n", 0u, 0u, 0ULL},
        {"75\n", 0u, 0u, 0ULL},
        {"50 4200 1796407000000\n", 50u, 4200u, 1796407000000ULL},
        {"100 5000 12345\n", 50u, 5000u, 12345ULL},
        {"120 3200 99999\n", 60u, 3200u, 99999ULL},
        {"  60\t3800\r\n", 60u, 3800u, 0ULL},
        {"50 4200abc\n", 50u, 0u, 0ULL}, /* Leading pure integer stays valid; corrupt optional cct ignored */
    };
    for (const auto &gc : goods) {
        assert(Os4HalBridge::ParseFlickerHzText(gc.in, &hz, &cct, &ts));
        assert(hz == gc.hz && cct == gc.cct && ts == gc.ts);
    }

    const char *bads[] = {
        nullptr,
        "",
        "   \n",
        "hz=50\n",
        "50hz\n",
        "-50\n",
        "+50\n",
        "9999999999999999999999\n",
        "10001\n",
    };
    for (const char *bc : bads) {
        assert(!Os4HalBridge::ParseFlickerHzText(bc, &hz, &cct, &ts));
    }

    /* Live ProbeSip2326FlickerLocked with fresh & stale realtime timestamps */
    std::string fp = work + "/t14_flicker_hz";
    uint64_t now_rt = realtime_ms();
    write_text(fp, "120 4600 " + std::to_string(now_rt) + "\n");
    setenv("DIJUN_FLICKER_SYSFS_PATH", fp.c_str(), 1);
    setenv("DIJUN_FLICKER_MAX_AGE_MS", "2000", 1);
    {
        Os4HalBridge br;
        br.RefreshPeripheralTelemetry();
        auto d = br.hw_diag();
        assert(d.flicker_node_present == 1u);
        assert(d.flicker_detected_hz == 60u);
        assert(d.flicker_cct_kelvin == 4600u);

        /* Stale timestamp (> 2000ms ago) resets to 0Hz AUTO */
        write_text(fp, "100 4600 " + std::to_string(now_rt - 10000ULL) + "\n");
        br.RefreshPeripheralTelemetry();
        d = br.hw_diag();
        assert(d.flicker_node_present == 1u);
        assert(d.flicker_detected_hz == 0u);
        assert(d.flicker_cct_kelvin == 0u);
    }

    /* EnsureRootCwdForFlashProbe verified inside fork() so parent cwd stays untouched */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        if (chdir(work.c_str()) != 0) _exit(10);
        char buf[512]{};
        /* Relative provider path -> must preserve cwd */
        if (Os4HalBridge::EnsureRootCwdForFlashProbe("./librel.so") != 0) _exit(11);
        if (!getcwd(buf, sizeof(buf)) || strcmp(buf, "/") == 0) _exit(12);
        /* Absolute provider path -> must chdir("/") */
        if (Os4HalBridge::EnsureRootCwdForFlashProbe("/vendor/lib64/librcam.so") != 0) _exit(13);
        if (!getcwd(buf, sizeof(buf)) || strcmp(buf, "/") != 0) _exit(14);
        _exit(0);
    }
    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid);
    assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    clear_mock_envs();
    printf("  [PASS] T14_FLICKER_AND_CHDIR_ROOT (19 valid + 9 invalid, expiry, relative/abs chdir)\n");
}

/* ========================================================================= */
/* T15: Optional lightweight watermark + EXIF FNumber /100 precision         */
/* ========================================================================= */
bool find_exif_fnumber_rational(const uint8_t *jpg, size_t len, uint32_t *out_num, uint32_t *out_den)
{
    if (len < 32u || jpg[0] != 0xFFu || jpg[1] != 0xD8u) return false;
    size_t pos = 2u;
    while (pos + 4u <= len) {
        if (jpg[pos] != 0xFFu) return false;
        uint8_t marker = jpg[pos + 1u];
        if (marker == 0xDAu || marker == 0xD9u) break;
        uint16_t seg_len = rd_be16(jpg + pos + 2u);
        if (seg_len < 2u || pos + 2u + seg_len > len) return false;
        if (marker == 0xE1u && seg_len >= 16u && memcmp(jpg + pos + 4u, "Exif\0\0", 6u) == 0) {
            const uint8_t *tiff = jpg + pos + 10u;
            const size_t tlen = seg_len - 8u;
            const bool le = (tiff[0] == 'I' && tiff[1] == 'I');
            auto r16 = [&](const uint8_t *p) { return le ? rd_le16(p) : rd_be16(p); };
            auto r32 = [&](const uint8_t *p) { return le ? rd_le32(p) : rd_be32(p); };
            uint32_t ifd0 = r32(tiff + 4u);
            if (ifd0 + 2u > tlen) return false;
            uint16_t n0 = r16(tiff + ifd0);
            uint32_t exif_ifd = 0u;
            for (uint16_t i = 0u; i < n0; ++i) {
                const uint8_t *e = tiff + ifd0 + 2u + i * 12u;
                if (e + 12u > tiff + tlen) break;
                if (r16(e) == 0x8769u) { exif_ifd = r32(e + 8u); break; }
            }
            if (exif_ifd == 0u || exif_ifd + 2u > tlen) return false;
            uint16_t ne = r16(tiff + exif_ifd);
            for (uint16_t i = 0u; i < ne; ++i) {
                const uint8_t *e = tiff + exif_ifd + 2u + i * 12u;
                if (e + 12u > tiff + tlen) break;
                if (r16(e) == 0x829Du && r16(e + 2u) == 5u) {
                    uint32_t roff = r32(e + 8u);
                    if (roff + 8u <= tlen) {
                        *out_num = r32(tiff + roff);
                        *out_den = r32(tiff + roff + 4u);
                        return true;
                    }
                }
            }
        }
        pos += 2u + seg_len;
    }
    return false;
}

void test_t15_watermark_and_exif_fnumber(const std::string &work)
{
    std::string wm_conf = work + "/t15_wm.conf";
    std::string wm_link = work + "/t15_wm_link.conf";
    setenv("DIJUN_HALD8_COLOR_WATERMARK_CONF", (work + "/absent_wm.conf").c_str(), 1);
    struct dijun_watermark_cfg cfg{};
    dijun_load_hald8_color_watermark_config(&cfg);
    assert(cfg.enabled == 0u);

    const uint32_t w = 320u, h = 240u, stride = 512u;
    const size_t total = static_cast<size_t>(stride) * (h + h / 2u);
    std::vector<uint8_t> nv12(total, 0xA5u);
    for (uint32_t y = 0u; y < h; ++y) memset(nv12.data() + y * stride, 80u, w);
    for (uint32_t y = 0u; y < h / 2u; ++y) memset(nv12.data() + (h + y) * stride, 128u, w);
    auto orig = nv12;

    struct dijun_jpeg_exif_info exif{};
    exif.sensor_id = 0u; exif.exposure_us = 10000u; exif.iso_speed = 100u;
    exif.focal_length_x100 = 670u; exif.focal_35mm = 24u;

    /* Disabled -> exact 0-byte mutation */
    assert(dijun_nv12_apply_hald8_color_watermark(nv12.data(), nv12.size(), w, h, stride, &exif, &cfg) == 0);
    assert(nv12 == orig);

    /* FIFO watermark config must be rejected without blocking */
    std::string wm_fifo = work + "/t15_wm_fifo";
    assert(mkfifo(wm_fifo.c_str(), 0600) == 0);
    setenv("DIJUN_HALD8_COLOR_WATERMARK_CONF", wm_fifo.c_str(), 1);
    dijun_load_hald8_color_watermark_config(&cfg);
    assert(cfg.enabled == 0u);

    /* Unterminated cfg.label filled with non-NUL bytes must not OOB-read under ASan */
    {
        struct dijun_watermark_cfg unter{};
        unter.enabled = 1u;
        memset(unter.label, 'X', sizeof(unter.label));
        auto tmp_nv = orig;
        assert(dijun_nv12_apply_hald8_color_watermark(tmp_nv.data(), tmp_nv.size(), w, h, stride, &exif, &unter) == 0);
        for (uint32_t y = 0u; y < h + h / 2u; ++y) {
            for (uint32_t x = w; x < stride; ++x) {
                assert(tmp_nv[y * stride + x] == 0xA5u);
            }
        }
    }

    /* Symlink rejected */
    write_text(wm_conf, "enabled=1\nlabel=HALD8_COLOR MOD05\n");
    assert(symlink(wm_conf.c_str(), wm_link.c_str()) == 0);
    setenv("DIJUN_HALD8_COLOR_WATERMARK_CONF", wm_link.c_str(), 1);
    dijun_load_hald8_color_watermark_config(&cfg);
    assert(cfg.enabled == 0u);

    /* Enabled regular file -> renders bottom bar without touching top rows or padding [w..stride) */
    setenv("DIJUN_HALD8_COLOR_WATERMARK_CONF", wm_conf.c_str(), 1);
    dijun_load_hald8_color_watermark_config(&cfg);
    assert(cfg.enabled == 1u);
    assert(strcmp(cfg.label, "HALD8_COLOR MOD05") == 0);
    assert(dijun_nv12_apply_hald8_color_watermark(nv12.data(), nv12.size(), w, h, stride, &exif, &cfg) == 0);
    assert(nv12 != orig);
    /* Top half untouched */
    for (uint32_t y = 0u; y < h / 2u; ++y) {
        assert(memcmp(nv12.data() + y * stride, orig.data() + y * stride, w) == 0);
    }
    /* ALL right-hand padding bytes [w..stride) untouched */
    for (uint32_t y = 0u; y < h + h / 2u; ++y) {
        for (uint32_t x = w; x < stride; ++x) {
            assert(nv12[y * stride + x] == 0xA5u);
        }
    }
    /* Undersized buffer rejected */
    assert(dijun_nv12_apply_hald8_color_watermark(nv12.data(), total - 1u, w, h, stride, &exif, &cfg) == -EINVAL);

    /* EXIF FNumber /100 accuracy per sensor */
    const uint32_t exp_fn[4] = {144u, 200u, 220u, 250u};
    std::vector<uint8_t> jpg(total + 8192u);
    for (uint32_t sid = 0u; sid < 4u; ++sid) {
        exif.sensor_id = sid;
        size_t jlen = 0u;
        assert(dijun_nv12_encode_jpeg_with_exif(orig.data(), w, h, stride, 85u, &exif, jpg.data(), jpg.size(), &jlen) == 0);
        uint32_t num = 0u, den = 0u;
        assert(find_exif_fnumber_rational(jpg.data(), jlen, &num, &den));
        assert(num == exp_fn[sid] && den == 100u);
    }
    clear_mock_envs();
    printf("  [PASS] T15_WATERMARK_AND_EXIF_FNUMBER (default OFF, padding intact, FNumber 144/200/220/250 /100)\n");
}

/* ========================================================================= */
/* T16: Multi-threaded TSan concurrency stress on DijunHald8ColorLutPipeline      */
/* ========================================================================= */
struct TsanLutCtx {
    DijunHald8ColorLutPipeline *pipe;
    std::vector<uint8_t> *custom_cube;
    std::atomic<int> failures{0};
};

void *tsan_grader_fn(void *arg)
{
    auto *ctx = static_cast<TsanLutCtx *>(arg);
    const uint32_t w = 32u, h = 16u, stride = 64u;
    std::vector<uint8_t> buf(stride * (h + h / 2u), 0xA5u);
    for (int i = 0; i < 60; ++i) {
        for (uint32_t y = 0u; y < h; ++y) memset(buf.data() + y * stride, static_cast<int>(40 + (i & 63)), w);
        for (uint32_t y = 0u; y < h / 2u; ++y) memset(buf.data() + (h + y) * stride, 128, w);
        uint8_t eff = ctx->pipe->ResolveEffectiveStyle(static_cast<uint8_t>(i & 3), (i & 1) != 0);
        (void)eff;
        uint8_t applied = 0u;
        if (ctx->pipe->ApplyToNv12(buf.data(), w, h, stride, static_cast<uint8_t>(i & 3), (i & 1) != 0, &applied) != 0) {
            ctx->failures.fetch_add(1);
        }
        (void)ctx->pipe->has_custom_cube();
        auto st = ctx->pipe->stats();
        (void)st;
    }
    return nullptr;
}

void *tsan_mutator_fn(void *arg)
{
    auto *ctx = static_cast<TsanLutCtx *>(arg);
    for (int i = 0; i < 40; ++i) {
        if ((i & 3) == 0) {
            if (ctx->pipe->LoadCustomLutBytes(ctx->custom_cube->data(), ctx->custom_cube->size()) != 0) {
                ctx->failures.fetch_add(1);
            }
        } else if ((i & 3) == 1) {
            int mfd = create_memfd_with_bytes("tsan_cube", ctx->custom_cube->data(), ctx->custom_cube->size());
            if (ctx->pipe->SetCustomColorCube(mfd, static_cast<uint32_t>(ctx->custom_cube->size()), true) != 0) {
                ctx->failures.fetch_add(1);
            }
            close(mfd);
        } else if ((i & 3) == 2) {
            (void)ctx->pipe->SetCustomColorCube(-1, 0u, false);
        } else {
            ctx->pipe->RefreshRuntimeConfig();
            (void)ctx->pipe->RetryDevicePngLoads();
        }
        (void)ctx->pipe->SetGlobalRuntimeOverride(static_cast<uint8_t>((i % 5) != 0), static_cast<uint8_t>(i & 3), false);
    }
    return nullptr;
}

void test_t16_tsan_concurrency(const std::string &work)
{
    std::string ldir = work + "/t16_luts";
    ensure_dir(ldir);
    DijunHald8ColorLutPipeline pipe;
    assert(pipe.Init(ldir.c_str()) == 0);

    std::vector<uint8_t> custom;
    build_tile8x8_rgb_and_rgba(4u, nullptr, nullptr, &custom);
    TsanLutCtx ctx{&pipe, &custom, {0}};

    pthread_t t[4]{};
    assert(pthread_create(&t[0], nullptr, tsan_grader_fn, &ctx) == 0);
    assert(pthread_create(&t[1], nullptr, tsan_grader_fn, &ctx) == 0);
    assert(pthread_create(&t[2], nullptr, tsan_mutator_fn, &ctx) == 0);
    assert(pthread_create(&t[3], nullptr, tsan_mutator_fn, &ctx) == 0);
    for (int i = 0; i < 4; ++i) pthread_join(t[i], nullptr);
    assert(ctx.failures.load() == 0);
    printf("  [PASS] T16_TSAN_CONCURRENCY (4 threads zero race/failure)\n");
}

/* ========================================================================= */
/* T17: Adversarial review regression suite (BUG-1..BUG-12 + real OS4 PNGs)  */
/* ========================================================================= */
static void *t17_raw16_stopper_fn(void *arg)
{
    auto *br = static_cast<Os4HalBridge *>(arg);
    usleep(25000);
    br->StopStream();
    return nullptr;
}

void test_t17_adversarial_regressions(
    const char *self_exe,
    const std::string &mock_so,
    const std::string &work,
    bool has_mod05_mock)
{
    clear_mock_envs();
    std::string dump = work + "/t17_dump";
    ensure_dir(dump);

    struct dijun_os4_probe_cfg hw_cfg{};
    hw_cfg.provider_so_path = mock_so.c_str();
    hw_cfg.mapper_so_path = mock_so.c_str();
    hw_cfg.enable_hw_probe = 1;
    hw_cfg.require_xrisp_dev = 0;
    hw_cfg.skip_fork_preflight = 1;
    setenv("DIJUN_CAM_SWITCH_RETRY_MS", "0", 1);

    /* 17a (BUG-1): CopySlotToNv12 Q16 upscale at 120.0x (1920x1080 -> 4096x3072) preserves X, Y, UV gradients */
    if (has_mod05_mock) {
        setenv("DIJUN_MOCK_GRADIENT_X", "1", 1);
        Os4HalBridge br;
        br.Init(&hw_cfg);
        assert(br.ConfigureStream(0u, 1920u, 1080u, 4096u, 3072u) == 0);
        br.UpdateZoomAndOis(12000u, 0u, true);
        std::vector<uint8_t> pbuf(2048u * 1620u, 0u);
        struct dijun_isp_render_params prp{};
        prp.sensor_id = 0u;
        prp.frame_number = 1u;
        prp.width = 1920u;
        prp.height = 1080u;
        prp.stride = 2048u;
        prp.zoom_ratio_x100 = 12000u;
        prp.fps_min = 30;
        prp.fps_max = 30;
        assert(br.RenderOrCaptureFrame(&prp, pbuf.data(), pbuf.size(), -1) == 0);

        const uint32_t rw = 4096u, rh = 3072u, rs = 4096u;
        std::vector<uint8_t> sbuf(static_cast<size_t>(rs) * (rh + rh / 2u), 0u);
        struct dijun_isp_render_params srp = prp;
        srp.width = rw;
        srp.height = rh;
        srp.stride = rs;
        Os4HalBridge::dijun_flash_converge_stats fs{};
        assert(br.CaptureStillConverged(&srp, sbuf.data(), sbuf.size(), &fs) == 0);

        bool seen_row[256]{};
        bool seen_col[256]{};
        bool seen_u[256]{};
        bool seen_v[256]{};
        for (uint32_t x = 0u; x < rw; ++x) seen_row[sbuf[1536u * rs + x]] = true;
        for (uint32_t y = 0u; y < rh; ++y) seen_col[sbuf[static_cast<size_t>(y) * rs + 2048u]] = true;
        const size_t uv_base = static_cast<size_t>(rs) * rh;
        for (uint32_t x = 0u; x + 1u < rw; x += 2u) {
            seen_u[sbuf[uv_base + 768u * rs + x]] = true;
            seen_v[sbuf[uv_base + 768u * rs + x + 1u]] = true;
        }
        uint32_t nr = 0u, nc = 0u, nu = 0u, nv = 0u;
        for (int i = 0; i < 256; ++i) {
            nr += seen_row[i] ? 1u : 0u;
            nc += seen_col[i] ? 1u : 0u;
            nu += seen_u[i] ? 1u : 0u;
            nv += seen_v[i] ? 1u : 0u;
        }
        assert(nr >= 8u && nc >= 6u && nu >= 4u && nv >= 4u);
        br.Shutdown();
        unsetenv("DIJUN_MOCK_GRADIENT_X");
    }

    /* 17b (BUG-2): Front 4K60 -> SLOW-MO 1080p120 in daemon call order (UpdateSettings BEFORE ConfigureStreams),
     *              then 1080p120 -> 4K clamps fps back to <=60. */
    if (has_mod05_mock) {
        setenv("DIJUN_MOCK_ALLOW_FRONT_120", "1", 1);
        ServerThread srv;
        srv.start_direct(hw_cfg, dump, work + "/t17_f120.sock");
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0);

        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u;
        st.af_mode = 2u;
        st.awb_mode = 1u;
        st.capture_intent = 3u;
        st.operation_mode = 2u;
        st.fps_min = 60;
        st.fps_max = 60;
        st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);

        /* Switch to SLOW-MO 120 BEFORE ConfigureStreams(1920x1080) */
        st.operation_mode = 6u;
        st.fps_min = 120;
        st.fps_max = 120;
        assert(cli.UpdateSettings(st) == 0);
        /* While still at 4K, active HAL fps_max must remain clamped <= 60 */
        assert(srv.core.hal_bridge().hw_diag().last_fps_max <= 60);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        auto d120 = srv.core.hal_bridge().hw_diag();
        assert(d120.last_hal_op_mode == 0x800D && d120.last_fps_max == 120);

        /* Reconfiguring back to 4K must clamp fps back to 60 */
        assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
        auto d4k = srv.core.hal_bridge().hw_diag();
        assert(d4k.last_fps_max <= 60);

        cli.Disconnect();
        srv.stop();
        unsetenv("DIJUN_MOCK_ALLOW_FRONT_120");
    }

    /* 17c (BUG-3): Front op=2 VIDEO preview (intent=1) honors NATIVE_3264, keeps fresh 3264x1836,
     *              and resets front_video_op_fallback_ when switching op=2 -> op=6. */
    if (has_mod05_mock) {
        setenv("DIJUN_MOCK_ALLOW_FRONT_120", "1", 1);
        setenv("DIJUN_FRONT_4K60_NATIVE_3264", "1", 1);
        Os4HalBridge br;
        br.Init(&hw_cfg);
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 2u;
        st.awb_mode = 1u;
        st.capture_intent = 1u;
        st.operation_mode = 2u;
        st.fps_min = 60;
        st.fps_max = 60;
        st.zoom_ratio_x100 = 100u;
        br.Update3ASettings(st);
        br.UpdateFpsRange(60, 60);
        assert(br.ConfigureStream(1u, 3840u, 2160u, 3840u, 2160u) == 0);
        assert(br.hw_diag().hw_width == 3264u && br.hw_diag().hw_height == 1836u);
        unsetenv("DIJUN_FRONT_4K60_NATIVE_3264");
        br.StopStream();
        assert(br.ConfigureStream(1u, 3264u, 1836u, 3264u, 1836u) == 0);
        assert(br.hw_diag().hw_width == 3264u && br.hw_diag().hw_height == 1836u);

        /* Trigger op=2 -> normal(0) fallback via stall, then switch op=2 -> op=6 and confirm 0x800D works */
        setenv("DIJUN_MOCK_STALL_FRONT_OP_NONZERO", "1", 1);
        setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "60", 1);
        assert(br.ConfigureStream(1u, 1920u, 1080u, 1920u, 1080u) == 0);
        std::vector<uint8_t> fb(2048u * 1620u, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 1u;
        rp.frame_number = 1u;
        rp.width = 1920u;
        rp.height = 1080u;
        rp.stride = 2048u;
        rp.fps_min = 60;
        rp.fps_max = 60;
        (void)br.RenderOrCaptureFrame(&rp, fb.data(), fb.size(), -1);
        assert(br.hw_diag().front_video_op_fallback != 0u);
        unsetenv("DIJUN_MOCK_STALL_FRONT_OP_NONZERO");
        unsetenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS");

        st.capture_intent = 3u;
        st.operation_mode = 6u;
        st.fps_min = 120;
        st.fps_max = 120;
        br.Update3ASettings(st);
        br.UpdateFpsRange(120, 120);
        assert(br.ConfigureStream(1u, 1920u, 1080u, 1920u, 1080u) == 0);
        assert(br.hw_diag().front_video_op_fallback == 0u);
        assert(br.hw_diag().last_hal_op_mode == 0x800D);
        br.Shutdown();
        unsetenv("DIJUN_MOCK_ALLOW_FRONT_120");
    }

    /* 17d (BUG-4): HandleConfigure silent cam=3 -> cam=0 fallback on upsize (2560x1920) preserves rel_zoom=6000 */
    if (has_mod05_mock) {
        for (int iso = 0; iso < 2; ++iso) {
            ServerThread srv;
            std::string sp = work + (iso ? "/t17_b4_iso.sock" : "/t17_b4_dir.sock");
            if (iso) srv.start_isolated(hw_cfg, dump, sp, self_exe);
            else srv.start_direct(hw_cfg, dump, sp);
            DijunCamClientSession cli;
            assert(cli.Connect(srv.sock_path.c_str()) == 0);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
            struct dijun_cam_settings st{};
            st.session_id = aresp.session_id;
            st.ae_mode = 1u;
            st.af_mode = 3u;
            st.awb_mode = 1u;
            st.fps_min = 30;
            st.fps_max = 30;
            st.zoom_ratio_x100 = 6000u;
            assert(cli.UpdateSettings(st) == 0);
            if (!iso) {
                assert(srv.core.hal_bridge().hw_diag().active_sensor_id == 3u);
                setenv("DIJUN_MOCK_FAIL_CAM_ID", "3", 1);
                assert(cli.ConfigureStreams(2560u, 1920u, 2560u, 1920u, false) == 0);
                auto d = srv.core.hal_bridge().hw_diag();
                assert(d.active_sensor_id == 0u && d.last_hal_zoom_x100 == 6000u);
                unsetenv("DIJUN_MOCK_FAIL_CAM_ID");
            } else {
                assert(cli.ConfigureStreams(2560u, 1920u, 2560u, 1920u, false) == 0);
            }
            cli.Disconnect();
            srv.stop();
        }
    }

    /* 17e (BUG-5): Live ToF T2W fallback entry (<300mm) & exit (>=400mm) via UpdateSettings alone (no manual refresh) */
    {
        std::string tof_p = work + "/t17_tof_mm";
        write_text(tof_p, "1200\n");
        setenv("DIJUN_TOF_SYSFS_PATH", tof_p.c_str(), 1);
        for (int iso = 0; iso < 2; ++iso) {
            write_text(tof_p, "1200\n");
            ServerThread srv;
            std::string sp = work + (iso ? "/t17_tof_iso.sock" : "/t17_tof_dir.sock");
            if (iso) srv.start_isolated(hw_cfg, dump, sp, self_exe);
            else srv.start_direct(hw_cfg, dump, sp);
            DijunCamClientSession cli;
            assert(cli.Connect(srv.sock_path.c_str()) == 0);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
            struct dijun_cam_settings st{};
            st.session_id = aresp.session_id;
            st.ae_mode = 1u;
            st.af_mode = 3u;
            st.awb_mode = 1u;
            st.fps_min = 30;
            st.fps_max = 30;
            st.zoom_ratio_x100 = 5000u;
            assert(cli.UpdateSettings(st) == 0);
            auto get_active_sid = [&](uint32_t seq) -> uint32_t {
                if (!iso) return srv.core.hal_bridge().hw_diag().active_sensor_id;
                int jfd = -1;
                struct dijun_cam_still_resp sresp{};
                assert(cli.CaptureStill(seq, 320u, 240u, 80u, false, nullptr, &jfd, &sresp, 0u) == 0);
                assert(jfd >= 0 && sresp.jpeg_bytes > 0u);
                std::vector<uint8_t> jpg(sresp.jpeg_bytes);
                size_t got = 0u;
                assert(lseek(jfd, 0, SEEK_SET) == 0);
                while (got < jpg.size()) {
                    ssize_t n = read(jfd, jpg.data() + got, jpg.size() - got);
                    assert(n > 0);
                    got += static_cast<size_t>(n);
                }
                close(jfd);
                uint32_t fnum = 0u, fden = 0u;
                assert(find_exif_fnumber_rational(jpg.data(), jpg.size(), &fnum, &fden) && fden == 100u);
                return (fnum == 250u) ? 3u : ((fnum == 144u) ? 0u : 99u);
            };
            assert(get_active_sid(1u) == 3u);

            write_text(tof_p, "200\n");
            st.zoom_ratio_x100 = 5100u;
            assert(cli.UpdateSettings(st) == 0);
            assert(get_active_sid(2u) == 0u);
            if (!iso) assert(srv.core.hal_bridge().hw_diag().last_hal_zoom_x100 == 5100u);

            /* Inside hysteresis deadband (350mm): stay on main sensor 0 */
            write_text(tof_p, "350\n");
            st.zoom_ratio_x100 = 5200u;
            assert(cli.UpdateSettings(st) == 0);
            assert(get_active_sid(3u) == 0u);

            /* Exit hysteresis (>=400mm): return to tele sensor 3 */
            write_text(tof_p, "480\n");
            st.zoom_ratio_x100 = 5300u;
            assert(cli.UpdateSettings(st) == 0);
            assert(get_active_sid(4u) == 3u);

            cli.Disconnect();
            srv.stop();
        }
        unsetenv("DIJUN_TOF_SYSFS_PATH");
    }

    /* 17f (BUG-6 & BUG-8): ParseConfigText line-based parsing + overlay resume + corrupt fail-closed + PNG bomb + overlap */
    {
        uint8_t en = 1u, st = 0u;
        assert(DijunHald8ColorLutPipeline::ParseConfigText(
            "# mode=bypass\n"
            "custom_lut=standard_mono_film.cube\n"
            "default_style=0 # vivid\n",
            &en, &st));
        assert(en == 1u && st == 0u);

        assert(DijunHald8ColorLutPipeline::ParseConfigText("enabled=0\ndefault_style=1\n", &en, &st));
        assert(en == 0u && st == 1u);

        std::string ldir = work + "/t17_luts";
        std::string odir = work + "/t17_ovl";
        std::string cpath = work + "/t17_lut.conf";
        ensure_dir(ldir);
        ensure_dir(odir);
        write_text(cpath, "enabled=1\ndefault_style=0\n");
        std::string act = odir + "/active.cube";
        write_text(act, make_cube_text(2u, false, false, 0.3f));
        setenv("DIJUN_HALD8_COLOR_LUT_DIR", ldir.c_str(), 1);
        setenv("DIJUN_HALD8_COLOR_CUSTOM_LUT_DIR", odir.c_str(), 1);
        setenv("DIJUN_HALD8_COLOR_CONF_PATH", cpath.c_str(), 1);

        DijunHald8ColorLutPipeline pipe;
        assert(pipe.Init(ldir.c_str()) == 0);
        assert(pipe.has_custom_cube());
        assert(pipe.stats().slot_source[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_OVERLAY);

        /* SetCustomColorCube(true) -> (false) -> RefreshRuntimeConfig must resume active.cube */
        const size_t kCubeBytes = 64u * 64u * 64u * 3u;
        std::vector<uint8_t> fd_cube(kCubeBytes, 128u);
        int mfd = create_memfd_with_bytes("t17_cc", fd_cube.data(), fd_cube.size());
        assert(pipe.SetCustomColorCube(mfd, static_cast<uint32_t>(fd_cube.size()), true) == 0);
        close(mfd);
        assert(pipe.stats().slot_source[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_CUSTOM_FD);
        assert(pipe.SetCustomColorCube(-1, 0u, false) == 0);
        assert(!pipe.has_custom_cube());
        pipe.RefreshRuntimeConfig();
        assert(pipe.has_custom_cube());
        assert(pipe.stats().slot_source[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_OVERLAY);

        /* Replacing active.cube with corrupt bytes must fail closed (unload overlay) */
        write_text(act, "LUT_3D_SIZE 2\nNaN 0.0 0.0\n");
        pipe.RefreshRuntimeConfig();
        assert(!pipe.has_custom_cube());

        /* 4096x4096 PNG IHDR rejected before zlib inflation */
        uint8_t bomb[37]{};
        static const uint8_t kSig[8] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
        memcpy(bomb, kSig, 8u);
        bomb[11] = 13u; /* IHDR len */
        memcpy(bomb + 12, "IHDR", 4u);
        bomb[18] = 0x10u; /* width = 4096 */
        bomb[22] = 0x10u; /* height = 4096 */
        bomb[24] = 8u;
        bomb[25] = 2u;
        assert(pipe.LoadCustomLutBytes(bomb, sizeof(bomb)) == -EINVAL);

        /* dijun_raw_cube_to_cube64: in-place 64^3 RGB24 works; overlapping smaller cube rejected */
        std::vector<uint8_t> c64(kCubeBytes, 77u);
        assert(dijun_raw_cube_to_cube64(c64.data(), c64.size(), c64.data()) == 0);
        assert(c64[0] == 77u && c64.back() == 77u);
        assert(dijun_raw_cube_to_cube64(c64.data(), 17u * 17u * 17u * 3u, c64.data() + 12u) == -EINVAL);

        unsetenv("DIJUN_HALD8_COLOR_LUT_DIR");
        unsetenv("DIJUN_HALD8_COLOR_CUSTOM_LUT_DIR");
        unsetenv("DIJUN_HALD8_COLOR_CONF_PATH");
    }

    /* 17g (BUG-7, BUG-9, BUG-12): RAW16 single ERROR_REQUEST fast -EIO, ERROR_DEVICE returns -EIO (not +1!),
     *                             concurrent StopStream -> -ECANCELED with zero race & no reopen,
     *                             50MP 8192x6144 sets SENSOR_PIXEL_MODE == 1. */
    if (has_mod05_mock) {
        setenv("DIJUN_MOCK_ALLOW_RAW16", "1", 1);
        setenv("DIJUN_CAM_RAW16_TIMEOUT_MS", "1000", 1);

        /* Single ERROR_REQUEST(2) */
        {
            setenv("DIJUN_MOCK_RAW16_REQ_ERR", "1", 1);
            Os4HalBridge br;
            br.Init(&hw_cfg);
            std::vector<uint8_t> raw(512u * 120u, 0u);
            struct dijun_isp_render_params rp{};
            rp.sensor_id = 0u;
            rp.frame_number = 1u;
            rp.width = 160u;
            rp.height = 120u;
            rp.stride = 512u;
            uint64_t t0 = mono_ms();
            int rc = br.CaptureStillRaw16(&rp, raw.data(), raw.size(), 512u, nullptr, nullptr, nullptr, nullptr);
            uint64_t dt = mono_ms() - t0;
            assert(rc == -EIO && dt < 500ULL);
            assert(br.hw_diag().last_raw16_rc == -EIO);
            br.Shutdown();
            unsetenv("DIJUN_MOCK_RAW16_REQ_ERR");
        }

        /* Fatal ERROR_DEVICE(1) must return negative -EIO, never positive +1 */
        {
            setenv("DIJUN_MOCK_RAW16_DEV_ERR", "1", 1);
            Os4HalBridge br;
            br.Init(&hw_cfg);
            std::vector<uint8_t> raw(512u * 120u, 0u);
            struct dijun_isp_render_params rp{};
            rp.sensor_id = 0u;
            rp.frame_number = 1u;
            rp.width = 160u;
            rp.height = 120u;
            rp.stride = 512u;
            int rc = br.CaptureStillRaw16(&rp, raw.data(), raw.size(), 512u, nullptr, nullptr, nullptr, nullptr);
            assert(rc == -EIO && br.hw_diag().last_raw16_rc == -EIO);
            br.Shutdown();
            unsetenv("DIJUN_MOCK_RAW16_DEV_ERR");
        }

        /* Concurrent StopStream() during RAW16 wait: TSan-clean, returns -ECANCELED, never reopens preview */
        {
            setenv("DIJUN_MOCK_RAW16_TIMEOUT", "1", 1);
            setenv("DIJUN_CAM_RAW16_TIMEOUT_MS", "500", 1);
            Os4HalBridge br;
            br.Init(&hw_cfg);
            assert(br.ConfigureStream(0u, 320u, 240u, 320u, 240u) == 0);
            pthread_t sth{};
            assert(pthread_create(&sth, nullptr, t17_raw16_stopper_fn, &br) == 0);
            std::vector<uint8_t> raw(512u * 120u, 0u);
            struct dijun_isp_render_params rp{};
            rp.sensor_id = 0u;
            rp.frame_number = 1u;
            rp.width = 160u;
            rp.height = 120u;
            rp.stride = 512u;
            int rc = br.CaptureStillRaw16(&rp, raw.data(), raw.size(), 512u, nullptr, nullptr, nullptr, nullptr);
            pthread_join(sth, nullptr);
            assert(rc == -ECANCELED);
            assert(br.hw_diag().stream_configured == 0u);
            br.Shutdown();
            unsetenv("DIJUN_MOCK_RAW16_TIMEOUT");
        }

        /* 50MP PRO-MAXRAW 8192x6144 at 1.0x sets SENSOR_PIXEL_MODE = 1 (MAXIMUM_RESOLUTION) */
        {
            void *dl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
            assert(dl != nullptr);
            auto get_pmode = reinterpret_cast<MockGetPixelModeFn>(dlsym(dl, "mock_mod05_get_last_pixel_mode"));
            assert(get_pmode != nullptr);
            setenv("DIJUN_MOCK_RAW16_REQ_ERR", "1", 1);
            Os4HalBridge br;
            br.Init(&hw_cfg);
            const size_t raw50_bytes = 8192ULL * 2ULL * 6144ULL;
            auto *raw50 = static_cast<uint8_t *>(calloc(1u, raw50_bytes));
            assert(raw50 != nullptr);
            struct dijun_isp_render_params rp{};
            rp.sensor_id = 0u;
            rp.frame_number = 1u;
            rp.width = 8192u;
            rp.height = 6144u;
            rp.stride = 8192u * 2u;
            rp.zoom_ratio_x100 = 100u;
            int rc = br.CaptureStillRaw16(&rp, raw50, raw50_bytes, 8192u * 2u, nullptr, nullptr, nullptr, nullptr);
            free(raw50);
            assert(rc == -EIO);
            assert(get_pmode() == 1);
            br.Shutdown();
            dlclose(dl);
            unsetenv("DIJUN_MOCK_RAW16_REQ_ERR");
        }
        unsetenv("DIJUN_MOCK_ALLOW_RAW16");
        unsetenv("DIJUN_CAM_RAW16_TIMEOUT_MS");
    }

    /* 17h (BUG-10): Watermark enabled=10 rejected, >300B comment + enabled=1 honored, bare " 1\n" honored */
    {
        std::string wm_p = work + "/t17_wm.conf";
        struct dijun_watermark_cfg wcfg{};
        setenv("DIJUN_HALD8_COLOR_WATERMARK_CONF", wm_p.c_str(), 1);

        write_text(wm_p, "enabled=10\n");
        dijun_load_hald8_color_watermark_config(&wcfg);
        assert(wcfg.enabled == 0u);

        std::string big_comment(300u, 'x');
        write_text(wm_p, "#" + big_comment + "\nenabled=1\nlabel=HALD8_COLOR BIG\n");
        dijun_load_hald8_color_watermark_config(&wcfg);
        assert(wcfg.enabled == 1u && strcmp(wcfg.label, "HALD8_COLOR BIG") == 0);

        write_text(wm_p, "  # header\n  1  \n");
        dijun_load_hald8_color_watermark_config(&wcfg);
        assert(wcfg.enabled == 1u);
        unsetenv("DIJUN_HALD8_COLOR_WATERMARK_CONF");
    }

    /* 17i (BUG-11): evdev path inside directory containing "vi530" is not false-rejected by basename guard */
    {
        std::string vdir = work + "/vi530_parent_dir";
        ensure_dir(vdir);
        std::string evf = vdir + "/event_dummy";
        write_text(evf, "");
        setenv("DIJUN_TOF_EVDEV_PATH", evf.c_str(), 1);
        Os4HalBridge br;
        br.Init(&hw_cfg);
        br.RefreshTofTelemetry();
        br.Shutdown();
        unsetenv("DIJUN_TOF_EVDEV_PATH");
    }

    /* 17j: Real stock OS4 512x512 LUT PNGs (when DIJUN_STOCK_LUT_DIR is provided) */
    bool checked_stock_pngs = false;
    if (const char *sdir = getenv("DIJUN_STOCK_LUT_DIR"); sdir && sdir[0]) {
        DijunHald8ColorLutPipeline spipe;
        assert(spipe.Init(sdir) == 0);
        auto st = spipe.stats();
        assert(st.png_load_ok_mask == 0x0Fu);
        assert(st.slot_source[0] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
        assert(st.slot_source[1] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
        assert(st.slot_source[2] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
        assert(st.slot_source[3] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
        /* Verify 130_Hald8ColorNatural corner (R=63,G=0,B=0) == (255,62,62) via direct decode */
        auto nat_raw = read_bytes(std::string(sdir) + "/130_Hald8ColorNatural.png");
        uint32_t pw = 0u, ph = 0u;
        uint8_t *rgb = nullptr;
        assert(dijun_png_decode_rgb8(nat_raw.data(), nat_raw.size(), &pw, &ph, &rgb) == 0);
        assert(pw == 512u && ph == 512u && rgb != nullptr);
        std::vector<uint8_t> cube(64u * 64u * 64u * 3u, 0u);
        assert(dijun_square8x8_512_to_cube64(rgb, pw, ph, cube.data()) == 0);
        free(rgb);
        const size_t r_corner = 63u * 3u;
        assert(cube[r_corner + 0u] == 255u && cube[r_corner + 1u] == 62u && cube[r_corner + 2u] == 62u);
        checked_stock_pngs = true;
    }

    clear_mock_envs();
    printf("  [PASS] T17_ADVERSARIAL_REGRESSIONS (BUG-1..12 verified, stock_os4_pngs=%s)\n",
           checked_stock_pngs ? "YES" : "SKIP");
}

/* Exact replica of WS-C dijun_sensor_bridge.cpp::RefreshCameraActiveStateLocked token parser */
bool parse_wsc_camera_active_file(const std::string &path, bool *out_present)
{
    if (out_present) *out_present = false;
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    char buf[32]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (out_present) *out_present = true;
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    size_t tlen = strlen(p);
    while (tlen > 0u && (p[tlen - 1u] == ' ' || p[tlen - 1u] == '\t' ||
                         p[tlen - 1u] == '\r' || p[tlen - 1u] == '\n')) {
        --tlen;
    }
    auto ieq = [](const char *s, size_t len, const char *lit) -> bool {
        size_t i = 0u;
        for (; i < len && lit[i] != '\0'; ++i) {
            unsigned char a = static_cast<unsigned char>(s[i]);
            unsigned char b = static_cast<unsigned char>(lit[i]);
            if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32u);
            if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32u);
            if (a != b) return false;
        }
        return i == len && lit[i] == '\0';
    };
    return ieq(p, tlen, "1") || ieq(p, tlen, "on") || ieq(p, tlen, "true");
}

size_t count_tmp_files_in_dir(const std::string &dir)
{
    size_t n = 0u;
    DIR *dp = opendir(dir.c_str());
    if (!dp) return 0u;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (strstr(de->d_name, ".tmp.") != nullptr) {
            ++n;
        }
    }
    closedir(dp);
    return n;
}

void t18_async_sig_handler(int sig)
{
    DijunCamServerCore::EmergencyClearCameraActiveStateAsyncSafe();
    _exit(128 + (sig & 0x7F));
}

struct T18StressCtx {
    DijunCamServerCore *core;
    int tid;
};

void *t18_refcount_stress_worker(void *arg)
{
    auto *ctx = static_cast<T18StressCtx *>(arg);
    for (int i = 0; i < 60; ++i) {
        assert(ctx->core->AcquireCameraActiveRef() >= 1u);
        if ((i + ctx->tid) % 3 == 0) {
            assert(ctx->core->AcquireCameraActiveRef() >= 2u);
            (void)ctx->core->ReleaseCameraActiveRef();
        }
        (void)ctx->core->ReleaseCameraActiveRef();
    }
    return nullptr;
}

bool wait_file_text(const std::string &path, const std::string &want, int timeout_ms = 1000)
{
    const uint64_t deadline = mono_ms() + static_cast<uint64_t>(timeout_ms);
    while (mono_ms() <= deadline) {
        if (read_text(path) == want) return true;
        usleep(5000);
    }
    return read_text(path) == want;
}

void test_t18_camera_active_state_writer(const std::string &work)
{
    clear_mock_envs();
    const std::string dir = work + "/t18_cam_active";
    ensure_dir(dir);
    const std::string state_path = dir + "/camera_active.state";
    unlink(state_path.c_str());

    /* Verify canonical default path constant matches WS-C dijun_sensor_bridge.cpp:81 */
    assert(strcmp(DijunCamServerCore::kDefaultCameraActiveStatePath,
                  "/data/vendor/dijun/camera_active.state") == 0);
    /* Under DIJUN_HOST_UNITTEST with env unset, writer stays isolated from host rootfs */
    assert(DijunCamServerCore::ResolveCameraActiveStatePath() == nullptr);

    /* 1. Direct refcount state machine: 0 -> 1 -> 2 -> 1 -> 0 + underflow saturation */
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", state_path.c_str(), 1);
    {
        DijunCamServerCore core;
        bool present = false;
        assert(core.camera_active_refcount() == 0u);
        assert(core.ReleaseCameraActiveRef() == 0u); /* underflow safe */
        assert(core.camera_active_refcount() == 0u);

        assert(core.AcquireCameraActiveRef() == 1u);
        assert(read_text(state_path) == "1\n");
        assert(parse_wsc_camera_active_file(state_path, &present) && present);

        assert(core.AcquireCameraActiveRef() == 2u);
        assert(read_text(state_path) == "1\n");
        assert(parse_wsc_camera_active_file(state_path, &present) && present);

        assert(core.ReleaseCameraActiveRef() == 1u);
        assert(read_text(state_path) == "1\n");
        assert(parse_wsc_camera_active_file(state_path, &present) && present);

        assert(core.ReleaseCameraActiveRef() == 0u);
        assert(read_text(state_path) == "0\n");
        assert(!parse_wsc_camera_active_file(state_path, &present) && present);

        assert(core.ReleaseCameraActiveRef() == 0u); /* repeated release never wraps */
        assert(core.camera_active_refcount() == 0u);
        assert(read_text(state_path) == "0\n");
        assert(count_tmp_files_in_dir(dir) == 0u);
    }

    /* 2. Destructor auto-clears active ref even if env was unset before dtor */
    {
        DijunCamServerCore core;
        assert(core.AcquireCameraActiveRef() == 1u);
        assert(read_text(state_path) == "1\n");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }
    assert(read_text(state_path) == "0\n");
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", state_path.c_str(), 1);

    /* 3. Real fork() + kill(SIGTERM / SIGHUP) async-signal-safe cleanup & idle non-clobber */
    const int test_sigs[2] = {SIGTERM, SIGHUP};
    for (int sig : test_sigs) {
        unlink(state_path.c_str());
        DijunCamServerCore active_core;
        assert(active_core.AcquireCameraActiveRef() == 1u);
        assert(read_text(state_path) == "1\n");

        int pfd[2]{-1, -1};
        assert(pipe(pfd) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(pfd[0]);
            struct sigaction sa{};
            sa.sa_handler = t18_async_sig_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;
            (void)sigaction(sig, &sa, nullptr);
            const char rdy = 'R';
            (void)write(pfd[1], &rdy, 1u);
            close(pfd[1]);
            for (;;) pause();
        }
        close(pfd[1]);
        char rch = 0;
        assert(read(pfd[0], &rch, 1u) == 1 && rch == 'R');
        close(pfd[0]);
        assert(kill(pid, sig) == 0);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid);
        assert(WIFEXITED(st) && WEXITSTATUS(st) == (128 + (sig & 0x7F)));
        assert(read_text(state_path) == "0\n");
        assert(count_tmp_files_in_dir(dir) == 0u);
        active_core.ResetCameraActiveRefs(false);
    }
    /* Idle SIGTERM must NOT clobber an external sentinel "1\n" */
    {
        write_text(state_path, "1\n");
        int pfd[2]{-1, -1};
        assert(pipe(pfd) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(pfd[0]);
            struct sigaction sa{};
            sa.sa_handler = t18_async_sig_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;
            (void)sigaction(SIGTERM, &sa, nullptr);
            const char rdy = 'R';
            (void)write(pfd[1], &rdy, 1u);
            close(pfd[1]);
            for (;;) pause();
        }
        close(pfd[1]);
        char rch = 0;
        assert(read(pfd[0], &rch, 1u) == 1 && rch == 'R');
        close(pfd[0]);
        assert(kill(pid, SIGTERM) == 0);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid);
        assert(read_text(state_path) == "1\n");
    }

    /* 4. Security & edge-case checks: symlink ELOOP (target & parent dir), FIFO, dir, traversal, umask(0077)->0644 */
    {
        const std::string sentinel = dir + "/sentinel.txt";
        write_text(sentinel, "SAFE\n");
        const std::string sym_target = dir + "/sym_state";
        unlink(sym_target.c_str());
        assert(symlink(sentinel.c_str(), sym_target.c_str()) == 0);
        int err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState(sym_target.c_str(), true, &err));
        assert(err == ELOOP);
        assert(read_text(sentinel) == "SAFE\n");
        unlink(sym_target.c_str());

        const std::string sym_dir = work + "/t18_sym_dir";
        unlink(sym_dir.c_str());
        assert(symlink(dir.c_str(), sym_dir.c_str()) == 0);
        const std::string via_sym = sym_dir + "/camera_active.state";
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState(via_sym.c_str(), true, &err));
        assert(err == ELOOP);
        /* Regression: trailing '/' via double slash ("sym_dir//file") and "/./" MUST NOT bypass O_NOFOLLOW */
        const std::string via_sym_dbl = sym_dir + "//dbl_escape.state";
        unlink((dir + "/dbl_escape.state").c_str());
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState(via_sym_dbl.c_str(), true, &err));
        assert(err == ELOOP);
        assert(access((dir + "/dbl_escape.state").c_str(), F_OK) != 0);
        const std::string via_sym_dot = sym_dir + "/./dot_escape.state";
        unlink((dir + "/dot_escape.state").c_str());
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState(via_sym_dot.c_str(), true, &err));
        assert(err == EINVAL);
        assert(access((dir + "/dot_escape.state").c_str(), F_OK) != 0);
        unlink(sym_dir.c_str());

        const std::string fifo_p = dir + "/fifo_state";
        unlink(fifo_p.c_str());
        assert(mkfifo(fifo_p.c_str(), 0644) == 0);
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState(fifo_p.c_str(), true, &err));
        assert(err == EINVAL);
        bool fpres = true;
        assert(!parse_wsc_camera_active_file(fifo_p, &fpres) && !fpres);
        unlink(fifo_p.c_str());

        const std::string sub_dir = dir + "/dir_as_file";
        ensure_dir(sub_dir);
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState(sub_dir.c_str(), false, &err));
        assert(err == EINVAL);
        rmdir(sub_dir.c_str());

        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState("relative/camera_active.state", true, &err));
        assert(err == EINVAL);
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState((dir + "/../t18_cam_active/x").c_str(), true, &err));
        assert(err == EINVAL);
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState("/root_only", true, &err));
        assert(err == EINVAL);
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState("//root_only", true, &err));
        assert(err == EINVAL);
        err = 0;
        assert(!DijunCamServerCore::AtomicWriteCameraActiveState((dir + "/.").c_str(), true, &err));
        assert(err == EINVAL);

        /* Restrictive umask(0077) must still produce mode 0644 without fchmod/fchmodat */
        const std::string mode_p = dir + "/umask_check.state";
        unlink(mode_p.c_str());
        mode_t old_um = umask(0077);
        err = 0;
        const bool ok_um = DijunCamServerCore::AtomicWriteCameraActiveState(mode_p.c_str(), true, &err);
        umask(old_um);
        assert(ok_um && err == 0);
        struct stat mst{};
        assert(lstat(mode_p.c_str(), &mst) == 0 && S_ISREG(mst.st_mode));
        assert((mst.st_mode & 0777) == 0644);
        assert(read_text(mode_p) == "1\n");
        unlink(mode_p.c_str());
        assert(count_tmp_files_in_dir(dir) == 0u);

        /* Cross-check WS-C strict whole-token parser rejects prefixes like "10\n" / "online\n" */
        const std::string tok_p = dir + "/tok.state";
        bool pres = false;
        write_text(tok_p, "10\n");
        assert(!parse_wsc_camera_active_file(tok_p, &pres) && pres);
        write_text(tok_p, "online\n");
        assert(!parse_wsc_camera_active_file(tok_p, &pres) && pres);
        write_text(tok_p, "0\n");
        assert(!parse_wsc_camera_active_file(tok_p, &pres) && pres);
        write_text(tok_p, "1\n");
        assert(parse_wsc_camera_active_file(tok_p, &pres) && pres);
        unlink(tok_p.c_str());
    }

    /* 5. Live cam.v1 SOCK_SEQPACKET lifecycle:
     *    stale "1\n" cleared on flock startup, duplicate locked instance never clobbers "1\n",
     *    same-owner lens switch keeps refcount==1, A_SHARE bumps 1->2 (deduped),
     *    owner release 2->1, share abrupt disconnect 1->0, Route B preempt & disconnect -> 0,
     *    symlink write failure never blocks AcquireSession. */
    {
        write_text(state_path, "1\n"); /* simulate stale SIGKILL leftover */
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 0;
        const std::string dump = dir + "/dump";
        ensure_dir(dump);
        /* Keep AF_UNIX sun_path comfortably under 108 bytes. */
        const std::string sp = work + "/t18.sock";

        ServerThread srv;
        srv.start_direct(cfg, dump, sp);
        assert(wait_file_text(state_path, "0\n"));

        DijunCamClientSession c1, c2, c3;
        assert(c1.Connect(sp.c_str()) == 0);
        assert(c2.Connect(sp.c_str()) == 0);
        assert(c3.Connect(sp.c_str()) == 0);

        struct dijun_cam_acquire_resp r1{}, r2{}, r3{};
        /* 0 -> 1 */
        assert(c1.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &r1) == 0);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");

        /* Duplicate server instance hitting flock EWOULDBLOCK MUST exit 0 WITHOUT clobbering "1\n"! */
        {
            DijunCamServerCore dup;
            dup.Init(&cfg, dump.c_str());
            volatile sig_atomic_t dup_stop = 0;
            assert(dup.RunLoop(sp.c_str(), true, &dup_stop) == 0);
            assert(read_text(state_path) == "1\n");
        }

        /* Same-client camera switch (rear -> front) must NOT bias refcount above 1 */
        assert(c1.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &r1) == 0);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");

        /* Second client A_SHARE: 1 -> 2, repeated A_SHARE deduped at 2, isolated share token */
        assert(c2.AcquireSession(DIJUN_CAM_ROUTE_A_SHARE, "device/1", 1u, &r2) == 0);
        assert(r2.session_id == 0x43414D5348415245ULL && r2.session_id != r1.session_id);
        assert(srv.core.camera_active_refcount() == 2u);
        assert(read_text(state_path) == "1\n");
        assert(c2.AcquireSession(DIJUN_CAM_ROUTE_A_SHARE, "device/1", 1u, &r2) == 0);
        assert(srv.core.camera_active_refcount() == 2u);

        /* Helper to send a raw OP_RELEASE_SESSION over a fresh SEQPACKET client socket */
        auto send_raw_rel = [&](const std::string &sock_p, uint64_t sid) {
            int rfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            assert(rfd >= 0);
            struct sockaddr_un uaddr{};
            uaddr.sun_family = AF_UNIX;
            assert(sock_p.size() < sizeof(uaddr.sun_path));
            memcpy(uaddr.sun_path, sock_p.c_str(), sock_p.size() + 1u);
            assert(connect(rfd, reinterpret_cast<struct sockaddr *>(&uaddr), sizeof(uaddr)) == 0);
            struct dijun_cam_release_req rreq{};
            rreq.session_id = sid;
            rreq.reason = 0u;
            struct dijun_sc_hdr40 rhdr{};
            rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
            rhdr.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
            rhdr.flags = DIJUN_SC_FLAG_REQ;
            rhdr.seq_id = 777u;
            rhdr.payload_len = sizeof(rreq);
            assert(dijun_sc_send(rfd, &rhdr, &rreq, nullptr, 0) == 0);
            struct dijun_sc_hdr40 resp_h{};
            uint8_t rbuf[128]{};
            int rfds[DIJUN_SC_MAX_FDS]{};
            assert(dijun_sc_recv(rfd, &resp_h, rbuf, sizeof(rbuf), rfds, nullptr) == 0);
            close(rfd);
        };

        /* c2 releasing MUST only drop c2's share ref (never kill c1 owner!) */
        assert(c2.ReleaseSessionIfMatches(r2.session_id, 0u) == 0);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");
        /* Idempotent retry of A_SHARE release AND third-party non-owner sending r1.session_id
         * while c1's socket is alive MUST NOT tear down c1's live camera session! */
        send_raw_rel(sp, r2.session_id);
        send_raw_rel(sp, r1.session_id);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");
        struct dijun_cam_arbiter_diag_resp diag_after_share_rel{};
        srv.core.GetArbiterDiag(&diag_after_share_rel);
        assert(diag_after_share_rel.active_session_id == r1.session_id);

        /* Failed RunLoop launch (non-socket path <108B or oversized sun_path) MUST NOT clobber live "1\n" */
        {
            const std::string bad_reg = work + "/t18.reg";
            assert(bad_reg.size() < sizeof(sockaddr_un::sun_path));
            write_text(bad_reg, "REG\n");
            DijunCamServerCore bad_srv;
            bad_srv.Init(&cfg, dump.c_str());
            volatile sig_atomic_t bad_stop = 0;
            assert(bad_srv.RunLoop(bad_reg.c_str(), true, &bad_stop) == 1);
            assert(read_text(state_path) == "1\n");
            unlink(bad_reg.c_str());
            unlink((bad_reg + ".lock").c_str());

            const std::string long_sp = dir + "/" + std::string(120u, 'x') + ".sock";
            assert(bad_srv.RunLoop(long_sp.c_str(), true, &bad_stop) == 1);
            assert(read_text(state_path) == "1\n");
        }

        /* Re-acquire A_SHARE (1 -> 2), then owner c1 releases (2 -> 1), then c2 abrupt disconnect (1 -> 0) */
        assert(c2.AcquireSession(DIJUN_CAM_ROUTE_A_SHARE, "device/1", 1u, &r2) == 0);
        assert(srv.core.camera_active_refcount() == 2u);
        assert(c1.ReleaseSession(0u) == 0);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");

        /* Abrupt disconnect of c2: 1 -> 0 */
        c2.Disconnect();
        assert(wait_file_text(state_path, "0\n"));
        assert(srv.core.camera_active_refcount() == 0u);

        /* c1 re-acquires, c3 preempts via Route B, c3 abruptly disconnects -> 0 */
        assert(c1.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &r1) == 0);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");
        assert(c3.AcquireSession(DIJUN_CAM_ROUTE_ANCO_B, "device/0", 0u, &r3) == 0);
        assert(srv.core.camera_active_refcount() == 1u);
        assert(read_text(state_path) == "1\n");
        c3.Disconnect();
        assert(wait_file_text(state_path, "0\n"));
        assert(srv.core.camera_active_refcount() == 0u);

        /* Symlink failure on camera_active.state warns only, NEVER blocks camera AcquireSession! */
        const std::string sent2 = dir + "/sentinel2.txt";
        write_text(sent2, "OK\n");
        unlink(state_path.c_str());
        assert(symlink(sent2.c_str(), state_path.c_str()) == 0);
        assert(c1.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &r1) == 0);
        assert(read_text(sent2) == "OK\n");
        assert(c1.ReleaseSession(0u) == 0);
        unlink(state_path.c_str());

        c1.Disconnect();
        srv.stop();
        assert(read_text(state_path) == "0\n");
        assert(count_tmp_files_in_dir(dir) == 0u);
    }

    /* 5b. Transient write("0\n") failure retains dirty flag for SIGTERM retry & destructor cleanup */
    if (geteuid() != 0) {
        const std::string ro_dir = dir + "/ro_retry";
        ensure_dir(ro_dir);
        const std::string ro_state = ro_dir + "/camera_active.state";
        unlink(ro_state.c_str());
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", ro_state.c_str(), 1);
        {
            DijunCamServerCore core;
            assert(core.AcquireCameraActiveRef() == 1u);
            assert(read_text(ro_state) == "1\n");
            assert(chmod(ro_dir.c_str(), 0555) == 0);
            assert(core.ReleaseCameraActiveRef() == 0u);
            assert(read_text(ro_state) == "1\n"); /* transient EACCES left "1\n" on disk */
            /* EmergencyClear failure must ALSO preserve dirty for a subsequent signal */
            DijunCamServerCore::EmergencyClearCameraActiveStateAsyncSafe();
            assert(chmod(ro_dir.c_str(), 0755) == 0);

            int pfd[2]{-1, -1};
            assert(pipe(pfd) == 0);
            pid_t pid = fork();
            assert(pid >= 0);
            if (pid == 0) {
                close(pfd[0]);
                struct sigaction sa{};
                sa.sa_handler = t18_async_sig_handler;
                sigemptyset(&sa.sa_mask);
                sa.sa_flags = 0;
                (void)sigaction(SIGTERM, &sa, nullptr);
                const char rdy = 'R';
                (void)write(pfd[1], &rdy, 1u);
                close(pfd[1]);
                for (;;) pause();
            }
            close(pfd[1]);
            char rch = 0;
            assert(read(pfd[0], &rch, 1u) == 1 && rch == 'R');
            close(pfd[0]);
            assert(kill(pid, SIGTERM) == 0);
            int wst = 0;
            assert(waitpid(pid, &wst, 0) == pid);
            assert(read_text(ro_state) == "0\n");

            /* Rewrite "1\n" in parent to prove ~DijunCamServerCore retries clearing pending dirty */
            write_text(ro_state, "1\n");
        }
        assert(read_text(ro_state) == "0\n");
        /* Transient 0->1 EACCES recovers on 1->2 acquire; repeated Release retries pending clear */
        {
            DijunCamServerCore core2;
            unlink(ro_state.c_str());
            assert(chmod(ro_dir.c_str(), 0555) == 0);
            assert(core2.AcquireCameraActiveRef() == 1u);
            assert(access(ro_state.c_str(), F_OK) != 0);
            assert(chmod(ro_dir.c_str(), 0755) == 0);
            assert(core2.AcquireCameraActiveRef() == 2u);
            assert(read_text(ro_state) == "1\n");
            assert(core2.ReleaseCameraActiveRef() == 1u);
            assert(read_text(ro_state) == "1\n");
            assert(chmod(ro_dir.c_str(), 0555) == 0);
            assert(core2.ReleaseCameraActiveRef() == 0u);
            assert(read_text(ro_state) == "1\n");
            assert(chmod(ro_dir.c_str(), 0755) == 0);
            assert(core2.ReleaseCameraActiveRef() == 0u);
            assert(read_text(ro_state) == "0\n");
        }
        unlink(ro_state.c_str());
        rmdir(ro_dir.c_str());
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", state_path.c_str(), 1);
    }

    /* 5c. Legitimate hard-abort cross-fd release (when owner fd already has POLLHUP) */
    {
        int sv1[2]{-1, -1}, sv2[2]{-1, -1};
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv1) == 0);
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv2) == 0);
        DijunCamServerCore hcore;
        struct dijun_os4_probe_cfg hcfg{};
        hcfg.enable_hw_probe = 0;
        hcore.Init(&hcfg, dir.c_str());
        int hclients[DijunCamServerCore::kMaxClients];
        for (size_t i = 0u; i < DijunCamServerCore::kMaxClients; ++i) hclients[i] = -1;
        hclients[0] = sv1[0];
        hclients[1] = sv2[0];
        struct dijun_cam_acquire_req areq{};
        areq.route = DIJUN_CAM_ROUTE_HMOS_A;
        areq.sensor_id = 0u;
        struct dijun_sc_hdr40 ahdr{};
        ahdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ahdr.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
        ahdr.flags = DIJUN_SC_FLAG_REQ;
        ahdr.payload_len = sizeof(areq);
        int rx_fds[DIJUN_SC_MAX_FDS];
        for (size_t i = 0u; i < DIJUN_SC_MAX_FDS; ++i) rx_fds[i] = -1;
        hcore.HandleFrame(sv1[0], hclients, ahdr, reinterpret_cast<const uint8_t *>(&areq), rx_fds);
        struct dijun_sc_hdr40 rh{};
        struct dijun_cam_acquire_resp aresp{};
        assert(dijun_sc_recv(sv1[1], &rh, &aresp, sizeof(aresp), rx_fds, nullptr) == 0);
        assert(hcore.camera_active_refcount() == 1u && read_text(state_path) == "1\n");

        /* While sv1[1] is open, sv2[0] sending aresp.session_id must be ignored */
        struct dijun_cam_release_req rreq{};
        rreq.session_id = aresp.session_id;
        struct dijun_sc_hdr40 relh{};
        relh.subsys = DIJUN_SC_SUBSYS_CAM;
        relh.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
        relh.flags = DIJUN_SC_FLAG_REQ;
        relh.payload_len = sizeof(rreq);
        hcore.HandleFrame(sv2[0], hclients, relh, reinterpret_cast<const uint8_t *>(&rreq), rx_fds);
        assert(dijun_sc_recv(sv2[1], &rh, nullptr, 0, rx_fds, nullptr) == 0);
        assert(hcore.camera_active_refcount() == 1u && read_text(state_path) == "1\n");

        /* Once sv1[1] closes (POLLHUP on sv1[0]), sv2[0] hard-abort release succeeds */
        close(sv1[1]);
        hcore.HandleFrame(sv2[0], hclients, relh, reinterpret_cast<const uint8_t *>(&rreq), rx_fds);
        assert(dijun_sc_recv(sv2[1], &rh, nullptr, 0, rx_fds, nullptr) == 0);
        assert(hcore.camera_active_refcount() == 0u && read_text(state_path) == "0\n");
        hcore.OnClientClosed(sv1[0], hclients); /* idempotent: no double release */
        assert(hcore.camera_active_refcount() == 0u && read_text(state_path) == "0\n");
        close(sv1[0]);
        close(sv2[0]);
        close(sv2[1]);
    }

    /* 6. 4-thread TSan concurrency stress: zero race & zero TOCTOU stale "1\n" */
    {
        DijunCamServerCore core;
        pthread_t tids[4]{};
        T18StressCtx ctxs[4] = {{&core, 0}, {&core, 1}, {&core, 2}, {&core, 3}};
        for (int i = 0; i < 4; ++i) {
            assert(pthread_create(&tids[i], nullptr, t18_refcount_stress_worker, &ctxs[i]) == 0);
        }
        for (int i = 0; i < 4; ++i) {
            pthread_join(tids[i], nullptr);
        }
        assert(core.camera_active_refcount() == 0u);
        assert(read_text(state_path) == "0\n");
        assert(count_tmp_files_in_dir(dir) == 0u);
    }

    clear_mock_envs();
    printf("  [PASS] T18_CAMERA_ACTIVE_STATE_WRITER (0->1->2->1->0, flock/preempt/disconnect, ELOOP, umask 0644, SIGTERM/SIGHUP, WS-C tokens, TSan)\n");
}

} /* namespace */

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }
    setvbuf(stdout, nullptr, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <mock_provider.so> <work_dir> [f3_colorcube.raw]\n", argv[0]);
        return 2;
    }
    const std::string mock_so = argv[1];
    const std::string work = argv[2];
    const std::string f3_raw = (argc >= 4) ? argv[3] : "";
    ensure_dir(work);
    clear_mock_envs();

    bool has_mod05_mock = false;
    {
        void *dl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
        assert(dl != nullptr);
        has_mod05_mock = (dlsym(dl, "mock_mod05_supports_raw16") != nullptr);
        dlclose(dl);
    }
    const char *req_mock = getenv("DIJUN_REQUIRE_RAW16_MOCK");
    if (req_mock && req_mock[0] == '1' && !has_mod05_mock) {
        fprintf(stderr, "ERROR: DIJUN_REQUIRE_RAW16_MOCK=1 but %s lacks mock_mod05_supports_raw16\n",
                mock_so.c_str());
        return 3;
    }

    const int fd_before = count_open_fds();
    assert(fd_before > 0);

    test_t1_png_8x8_tile_and_rgba(work);
    test_t2_raw_cubes_and_f3(f3_raw);
    test_t3_resolve_priority_and_ipc(work);
    test_t4_cube_parser_and_hot_overlay(work);
    test_t5_fast_vs_scalar_and_p010(work);
    test_t6_deferred_png_retry(work);
    test_t7_style0_preview_still_parity(work);
    test_t8_sat120_tof_hysteresis_isz(mock_so, work, has_mod05_mock);
    test_t9_front_ov32b_opmode_and_slomo120(mock_so, work, has_mod05_mock);
    test_t10_authentic_raw16_dng(argv[0], mock_so, work, has_mod05_mock);
    test_t11_raw16_fail_closed_matrix(mock_so, work, has_mod05_mock);
    test_t12_emergency_flash_off(work);
    test_t13_vi5301_zero_miscdev_open(work);
    test_t14_flicker_and_chdir_root(work);
    test_t15_watermark_and_exif_fnumber(work);
    test_t16_tsan_concurrency(work);
    test_t17_adversarial_regressions(argv[0], mock_so, work, has_mod05_mock);
    test_t18_camera_active_state_writer(work);

    const int fd_after = count_open_fds();
    assert(fd_after == fd_before);
    printf("  [PASS] FD_LEAK_CHECK (before=%d after=%d delta=%d)\n",
           fd_before, fd_after, fd_after - fd_before);
    printf("MOD05_WS_A_HALD8_COLOR_LUT_8X8_AND_SAT120_ALL_PASS\n");
    return 0;
}
