/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_bionic_worker.cpp - Zero-JNI on-demand Android Bionic Sidecar worker
 * for Plan 1 (odm/lib64/libocr_api.so + 3.69 MiB plaintext ocr_aio).
 *
 * Zero resident threads, zero network sockets, zero JNI/ART dependency.
 * Supports two zero-resident local transports:
 *   1. Canonical Sidecar IPC: --serve-seqpacket --socket /dev/unix/socket/dijun/ocr.v1 --idle-ms <ms>
 *      (AF_UNIX SOCK_SEQPACKET + SO_PEERCRED UID gate + SCM_RIGHTS memfd zero-copy + idle auto-exit 0)
 *   2. Framed stdin/stdout pipe: --oneshot | --idle-ms <ms>
 *      (with PR_SET_PDEATHSIG(SIGKILL) in --oneshot mode and STDOUT redirected -> /dev/null)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_miocr_abi_v1.hpp"
#include "dijun_ocr_aio.h"
#include "dijun_ocr_worker_proto.h"
#include "dijun_offline_ocr.h"

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <android/dlext.h>
#endif

namespace {

using dijun_miocr_abi::AbiString;
using dijun_miocr_abi::AbiVector;
using dijun_miocr_abi::MiOCREngineCreateFn;
using dijun_miocr_abi::MiOCREngineDestroyFn;
using dijun_miocr_abi::MiOCRLineDetectFn;
using dijun_miocr_abi::MiOCRRecognizeFn;

constexpr const char *kDefaultApiLib = "/odm/lib64/libocr_api.so";
constexpr const char *kDefaultModelFile = "/odm/etc/camera/ocr_aio";
constexpr const char *kDefaultCacheDir = "/data/vendor/dijun/ocr_cache";
constexpr const char *kDefaultSeqpacketSock = DIJUN_OCR_DEFAULT_SIDECAR_SOCK;
constexpr uint32_t kMaxWorkerIdleMs = 60000U;
constexpr size_t kSeqpacketInlineChunkBytes = 32768U;

volatile sig_atomic_t g_worker_stop = 0;

void on_worker_signal(int /*sig*/) noexcept {
    g_worker_stop = 1;
}

uint64_t mono_ms() noexcept {
    struct timespec ts;
    std::memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

void copy_cstr(char *dst, size_t cap, const char *src) noexcept {
    if (dst == nullptr || cap == 0U) return;
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t n = std::strlen(src);
    if (n >= cap) n = cap - 1U;
    std::memcpy(dst, src, n);
    dst[n] = '\0';
}

bool sha256_hex_eq(const char *a, const char *b) noexcept {
    if (a == nullptr || b == nullptr) return false;
    if (std::strlen(a) != DIJUN_OCR_SHA256_HEX_LEN ||
        std::strlen(b) != DIJUN_OCR_SHA256_HEX_LEN) {
        return false;
    }
    unsigned int diff = 0U;
    for (size_t i = 0U; i < DIJUN_OCR_SHA256_HEX_LEN; ++i) {
        diff |= static_cast<unsigned int>(
            std::tolower(static_cast<unsigned char>(a[i])) ^
            std::tolower(static_cast<unsigned char>(b[i])));
    }
    return diff == 0U;
}

/* Real .130 OHOS authorized OCR service UIDs (aligned with offline_ocr_selinux_delta.cil):
 *   0    = root (cameradaemon / xring_cam_arbiter_stub / dijun_ctrl_agent)
 *   1000 = system
 *   1013 = media (media_service / anco_cam_bridge)
 *   1047 = cameraserver (camera_service)
 *   2000 = shell (hdcd / diagnostics)
 *   3028 = camera_host (HDF camera_host)
 * Unprivileged app UIDs (e.g. >= 10000 / 20020054) and unrelated UIDs are strictly denied. */
bool worker_peer_uid_is_prod_allowed(uint32_t uid) noexcept {
    switch (uid) {
        case 0U:
        case 1000U:
        case 1013U:
        case 1047U:
        case 2000U:
        case 3028U:
            return true;
        default:
            return false;
    }
}

bool worker_peer_uid_allowed(uint32_t uid, bool strict_uid_only) noexcept {
    if (worker_peer_uid_is_prod_allowed(uid)) {
        return true;
    }
#if !defined(__ANDROID__)
    if (!strict_uid_only && uid == static_cast<uint32_t>(getuid())) {
        return true;
    }
#else
    (void)strict_uid_only;
#endif
    return false;
}

bool parse_strict_u32(const char *s, uint32_t *out) noexcept {
    if (s == nullptr || s[0] == '\0' || out == nullptr) return false;
    uint64_t val = 0ULL;
    for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') return false;
        val = val * 10ULL + static_cast<uint64_t>(*p - '0');
        if (val > 0xFFFFFFFFULL) return false;
    }
    *out = static_cast<uint32_t>(val);
    return true;
}

int write_all_fd(int fd, const void *buf, size_t len) noexcept {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += static_cast<size_t>(w);
    }
    return 0;
}

/* Returns: 1 = read full len, 0 = clean EOF before any byte or idle timeout, -1 = error/trunc */
int read_exact_idle(int fd, void *buf, size_t len, uint32_t wait_limit_ms, bool allow_idle) noexcept {
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t got = 0U;
    uint64_t deadline = (wait_limit_ms > 0U) ? (mono_ms() + static_cast<uint64_t>(wait_limit_ms)) : 0ULL;
    while (got < len) {
        if (wait_limit_ms > 0U) {
            uint64_t now = mono_ms();
            if (now >= deadline) {
                return (allow_idle && got == 0U) ? 0 : -1;
            }
            int poll_ms = static_cast<int>(deadline - now);
            if (poll_ms > 200) poll_ms = 200;
            struct pollfd pfd = { fd, POLLIN, 0 };
            int pr = poll(&pfd, 1, poll_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (pr == 0) continue;
        }
        ssize_t r = read(fd, dst + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            return (got == 0U) ? 0 : -1;
        }
        got += static_cast<size_t>(r);
    }
    return 1;
}

struct LoadedApi {
    void *dl_handle = nullptr;
    MiOCREngineCreateFn fn_create = nullptr;
    MiOCREngineDestroyFn fn_destroy = nullptr;
    MiOCRLineDetectFn fn_detect = nullptr;
    MiOCRRecognizeFn fn_recognize = nullptr;
    void *engine_handle = nullptr;
    char lib_sha256[65] = { 0 };
    char aio_sha256[65] = { 0 };

    void close_all() noexcept {
        if (engine_handle != nullptr && fn_destroy != nullptr) {
            (void)fn_destroy(engine_handle);
        }
        engine_handle = nullptr;
        fn_create = nullptr;
        fn_destroy = nullptr;
        fn_detect = nullptr;
        fn_recognize = nullptr;
        if (dl_handle != nullptr) {
            (void)dlclose(dl_handle);
            dl_handle = nullptr;
        }
    }

    ~LoadedApi() noexcept { close_all(); }
};

int load_libocr_api(const char *lib_path,
                    const char *expected_sha256,
                    const char *model_path,
                    const char *cache_dir,
                    bool create_engine,
                    LoadedApi &out_api,
                    char *err_detail,
                    size_t err_cap) noexcept {
    if (!dijun_ocr_path_is_safe(lib_path) || !dijun_ocr_path_is_safe(model_path) ||
        (cache_dir != nullptr && cache_dir[0] != '\0' && !dijun_ocr_path_is_safe(cache_dir))) {
        copy_cstr(err_detail, err_cap, "unsafe worker path");
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }

    /* 1. Validate plaintext ocr_aio container strictly before dlopen */
    struct dijun_ocr_aio_info aio_info;
    int arc = dijun_ocr_aio_validate_file(model_path, &aio_info);
    if (arc != DIJUN_OCR_OK) {
        copy_cstr(err_detail, err_cap,
                  (arc == DIJUN_OCR_ERR_MISSING_MODEL) ? "ocr_aio missing"
                  : (arc == DIJUN_OCR_ERR_UNSAFE_PATH) ? "ocr_aio unsafe path"
                                                       : "ocr_aio container invalid");
        return arc;
    }
    copy_cstr(out_api.aio_sha256, sizeof(out_api.aio_sha256), aio_info.sha256_hex);

    /* 2. Open libocr_api.so safely (O_NOFOLLOW + fstat regular + inode check) */
    struct stat lst;
    std::memset(&lst, 0, sizeof(lst));
    if (lstat(lib_path, &lst) != 0) {
        int rc = (errno == ENOENT || errno == ENOTDIR) ? DIJUN_OCR_ERR_MISSING_LIB
                                                       : DIJUN_OCR_ERR_IO_ERROR;
        copy_cstr(err_detail, err_cap, "libocr_api.so missing");
        return rc;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        copy_cstr(err_detail, err_cap, "libocr_api.so not regular file");
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (lst.st_size <= 0 || static_cast<uint64_t>(lst.st_size) > DIJUN_OCR_MAX_IMAGE_BYTES) {
        copy_cstr(err_detail, err_cap, "libocr_api.so size out of bounds");
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    int fd = open(lib_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int rc = (errno == ELOOP) ? DIJUN_OCR_ERR_UNSAFE_PATH
                 : (errno == ENOENT || errno == ENOTDIR) ? DIJUN_OCR_ERR_MISSING_LIB
                                                         : DIJUN_OCR_ERR_IO_ERROR;
        copy_cstr(err_detail, err_cap, "libocr_api.so open failed");
        return rc;
    }

    struct stat fst;
    std::memset(&fst, 0, sizeof(fst));
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_ino != lst.st_ino || fst.st_dev != lst.st_dev) {
        close(fd);
        copy_cstr(err_detail, err_cap, "libocr_api.so TOCTOU mismatch");
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (fst.st_size <= 0 || static_cast<uint64_t>(fst.st_size) > DIJUN_OCR_MAX_IMAGE_BYTES) {
        close(fd);
        copy_cstr(err_detail, err_cap, "libocr_api.so size limit");
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    /* Optional SHA-256 verification on the exact opened fd (zero TOCTOU) */
    if (expected_sha256 != nullptr && expected_sha256[0] != '\0') {
        size_t sz = static_cast<size_t>(fst.st_size);
        uint8_t *buf = static_cast<uint8_t *>(std::malloc(sz));
        if (buf == nullptr) {
            close(fd);
            copy_cstr(err_detail, err_cap, "oom reading libocr_api.so");
            return DIJUN_OCR_ERR_NOMEM;
        }
        size_t got = 0U;
        while (got < sz) {
            ssize_t r = read(fd, buf + got, sz - got);
            if (r < 0) {
                if (errno == EINTR) continue;
                std::free(buf);
                close(fd);
                copy_cstr(err_detail, err_cap, "read error hashing libocr_api.so");
                return DIJUN_OCR_ERR_IO_ERROR;
            }
            if (r == 0) break;
            got += static_cast<size_t>(r);
        }
        if (got != sz) {
            std::free(buf);
            close(fd);
            copy_cstr(err_detail, err_cap, "short read hashing libocr_api.so");
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        uint8_t dig[32];
        dijun_ocr_sha256_bytes(buf, sz, dig);
        dijun_ocr_sha256_hex(dig, out_api.lib_sha256);
        std::free(buf);
        if (!sha256_hex_eq(out_api.lib_sha256, expected_sha256)) {
            close(fd);
            copy_cstr(err_detail, err_cap, "libocr_api.so SHA-256 mismatch");
            return DIJUN_OCR_ERR_LIB_CHECKSUM;
        }
        if (lseek(fd, 0, SEEK_SET) != 0) {
            close(fd);
            copy_cstr(err_detail, err_cap, "lseek failed on libocr_api.so");
            return DIJUN_OCR_ERR_IO_ERROR;
        }
    }

    void *h = nullptr;
#if defined(__ANDROID__)
    android_dlextinfo ext;
    std::memset(&ext, 0, sizeof(ext));
    ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    ext.library_fd = fd;
    h = android_dlopen_ext(lib_path, RTLD_NOW | RTLD_LOCAL, &ext);
#else
    char fd_path[64];
    std::snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
    h = dlopen(fd_path, RTLD_NOW | RTLD_LOCAL);
#endif
    const char *dl_err = (h == nullptr) ? dlerror() : nullptr;
    close(fd);
    if (h == nullptr) {
        copy_cstr(err_detail, err_cap,
                  (dl_err != nullptr && dl_err[0] != '\0') ? "dlopen failed" : "dlopen libocr_api.so failed");
        return DIJUN_OCR_ERR_IO_ERROR;
    }

    void *s_create = dlsym(h, dijun_miocr_abi::kSymMiOCREngineCreate);
    void *s_destroy = dlsym(h, dijun_miocr_abi::kSymMiOCREngineDestroy);
    void *s_detect = dlsym(h, dijun_miocr_abi::kSymMiOCRLineDetect);
    void *s_rec = dlsym(h, dijun_miocr_abi::kSymMiOCRRecognize);
    if (s_create == nullptr || s_destroy == nullptr || s_detect == nullptr || s_rec == nullptr) {
        (void)dlclose(h);
        copy_cstr(err_detail, err_cap, "missing MiOCR C++ symbol(s)");
        return DIJUN_OCR_ERR_SYMBOL_MISSING;
    }

    out_api.dl_handle = h;
    std::memcpy(&out_api.fn_create, &s_create, sizeof(s_create));
    std::memcpy(&out_api.fn_destroy, &s_destroy, sizeof(s_destroy));
    std::memcpy(&out_api.fn_detect, &s_detect, sizeof(s_detect));
    std::memcpy(&out_api.fn_recognize, &s_rec, sizeof(s_rec));

    if (create_engine) {
        const char *cdir = (cache_dir != nullptr && cache_dir[0] != '\0')
                               ? cache_dir
                               : kDefaultCacheDir;
        AbiString cache_s(cdir);
        AbiString model_s(model_path);
        void *eh = out_api.fn_create(cache_s, model_s);
        if (eh == nullptr) {
            out_api.close_all();
            copy_cstr(err_detail, err_cap, "MiOCREngineCreate returned null");
            return DIJUN_OCR_ERR_BACKEND_ERROR;
        }
        out_api.engine_handle = eh;
    }
    return DIJUN_OCR_OK;
}

uint8_t clamp_u8(int v) noexcept {
    if (v < 0) return 0U;
    if (v > 255) return 255U;
    return static_cast<uint8_t>(v);
}

/* Converts validated input frame into contiguous 3-channel RGB888 (fmt=3).
 * Empirical proof on real libocr_api.so under qemu-aarch64: passing fmt=1 (CV_8UC1)
 * passes the top-level check but throws uncaught cv::Exception inside ocr_recognizer /
 * ocr_orientation (COLOR_RGB2GRAY=7). Replicating GRAY8/PGM_P5 -> RGB888 prevents SIGABRT. */
int normalize_pixels_for_miocr(const struct dijun_ocr_image_view &img,
                               uint8_t **out_buf,
                               int *out_miocr_fmt) noexcept {
    *out_buf = nullptr;
    *out_miocr_fmt = 0;

    uint64_t pixels = static_cast<uint64_t>(img.width) * static_cast<uint64_t>(img.height);
    if (pixels == 0ULL || pixels > DIJUN_OCR_MAX_PIXELS) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    uint64_t rgb_bytes = pixels * 3ULL;
    if (rgb_bytes > DIJUN_OCR_MAX_IMAGE_BYTES) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    uint8_t *dst = static_cast<uint8_t *>(std::malloc(static_cast<size_t>(rgb_bytes)));
    if (dst == nullptr) return DIJUN_OCR_ERR_NOMEM;

    if (img.format == DIJUN_OCR_FMT_GRAY8 || img.format == DIJUN_OCR_FMT_PGM_P5) {
        uint32_t stride = img.stride_bytes ? img.stride_bytes : img.width;
        if (stride < img.width) {
            std::free(dst);
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        for (uint32_t y = 0U; y < img.height; ++y) {
            const uint8_t *srow = img.data + static_cast<size_t>(y) * stride;
            uint8_t *drow = dst + static_cast<size_t>(y) * (img.width * 3U);
            for (uint32_t x = 0U; x < img.width; ++x) {
                uint8_t g = srow[x];
                drow[x * 3U + 0U] = g;
                drow[x * 3U + 1U] = g;
                drow[x * 3U + 2U] = g;
            }
        }
    } else if (img.format == DIJUN_OCR_FMT_RGB888 || img.format == DIJUN_OCR_FMT_PPM_P6) {
        uint32_t min_stride = img.width * 3U;
        uint32_t stride = img.stride_bytes ? img.stride_bytes : min_stride;
        if (stride < min_stride) {
            std::free(dst);
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        for (uint32_t y = 0U; y < img.height; ++y) {
            std::memcpy(dst + static_cast<size_t>(y) * min_stride,
                        img.data + static_cast<size_t>(y) * stride,
                        min_stride);
        }
    } else if (img.format == DIJUN_OCR_FMT_RGBA8888) {
        uint32_t min_stride = img.width * 4U;
        uint32_t stride = img.stride_bytes ? img.stride_bytes : min_stride;
        if (stride < min_stride) {
            std::free(dst);
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        for (uint32_t y = 0U; y < img.height; ++y) {
            const uint8_t *srow = img.data + static_cast<size_t>(y) * stride;
            uint8_t *drow = dst + static_cast<size_t>(y) * (img.width * 3U);
            for (uint32_t x = 0U; x < img.width; ++x) {
                drow[x * 3U + 0U] = srow[x * 4U + 0U];
                drow[x * 3U + 1U] = srow[x * 4U + 1U];
                drow[x * 3U + 2U] = srow[x * 4U + 2U];
            }
        }
    } else if (img.format == DIJUN_OCR_FMT_NV21) {
        const uint8_t *y_plane = img.data;
        const uint8_t *vu_plane = img.data + static_cast<size_t>(pixels);
        for (uint32_t y = 0U; y < img.height; ++y) {
            uint8_t *drow = dst + static_cast<size_t>(y) * (img.width * 3U);
            const uint8_t *vu_row = vu_plane + static_cast<size_t>(y >> 1U) * img.width;
            for (uint32_t x = 0U; x < img.width; ++x) {
                int Y = static_cast<int>(y_plane[static_cast<size_t>(y) * img.width + x]);
                uint32_t uv_idx = (x & ~1U);
                int V = static_cast<int>(vu_row[uv_idx + 0U]) - 128;
                int U = static_cast<int>(vu_row[uv_idx + 1U]) - 128;
                int R = Y + ((359 * V) >> 8);
                int G = Y - ((88 * U + 183 * V) >> 8);
                int B = Y + ((454 * U) >> 8);
                drow[x * 3U + 0U] = clamp_u8(R);
                drow[x * 3U + 1U] = clamp_u8(G);
                drow[x * 3U + 2U] = clamp_u8(B);
            }
        }
    } else {
        std::free(dst);
        return DIJUN_OCR_ERR_BAD_INPUT;
    }

    *out_buf = dst;
    *out_miocr_fmt = dijun_miocr_abi::kMiOcrFmtRgb888;
    return DIJUN_OCR_OK;
}

size_t copy_utf8_safe(char *dst, size_t cap, const char *src, size_t src_len) noexcept {
    if (dst == nullptr || cap == 0U) return 0U;
    if (src == nullptr || src_len == 0U) {
        dst[0] = '\0';
        return 0U;
    }
    size_t n = src_len;
    if (n >= cap) {
        n = cap - 1U;
        while (n > 0U && (static_cast<unsigned char>(src[n]) & 0xC0U) == 0x80U) {
            --n;
        }
    }
    std::memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}

void fill_wire_geometry(const AbiVector<float> &pts, struct dijun_ocr_wire_block &blk) noexcept {
    size_t n = pts.size();
    size_t pairs = n / 2U;
    if (pairs == 0U) return;

    bool have_any = false;
    float min_x = 0.0f, min_y = 0.0f, max_x = 0.0f, max_y = 0.0f;
    for (size_t k = 0U; k < pairs; ++k) {
        float px = pts[k * 2U];
        float py = pts[k * 2U + 1U];
        if (!std::isfinite(px) || !std::isfinite(py)) continue;
        if (!have_any) {
            min_x = max_x = px;
            min_y = max_y = py;
            have_any = true;
        } else {
            if (px < min_x) min_x = px;
            if (py < min_y) min_y = py;
            if (px > max_x) max_x = px;
            if (py > max_y) max_y = py;
        }
    }
    if (!have_any) return;

    int32_t ix = static_cast<int32_t>(std::lround(min_x));
    int32_t iy = static_cast<int32_t>(std::lround(min_y));
    int32_t ix2 = static_cast<int32_t>(std::lround(max_x));
    int32_t iy2 = static_cast<int32_t>(std::lround(max_y));
    blk.x = ix;
    blk.y = iy;
    blk.w = (ix2 > ix) ? (ix2 - ix) : 0;
    blk.h = (iy2 > iy) ? (iy2 - iy) : 0;

    if (n == 8U) {
        bool all_fin = true;
        for (size_t j = 0U; j < 8U; ++j) {
            if (!std::isfinite(pts[j])) {
                all_fin = false;
                break;
            }
        }
        if (all_fin) {
            for (size_t j = 0U; j < 8U; ++j) {
                blk.quad[j] = static_cast<int32_t>(std::lround(pts[j]));
            }
            return;
        }
    }
    blk.quad[0] = ix;  blk.quad[1] = iy;
    blk.quad[2] = ix2; blk.quad[3] = iy;
    blk.quad[4] = ix2; blk.quad[5] = iy2;
    blk.quad[6] = ix;  blk.quad[7] = iy2;
}

const char *worker_err_name(int32_t err) noexcept {
    switch (err) {
        case DIJUN_OCR_OK:                         return "OK";
        case DIJUN_OCR_ERR_BAD_INPUT:              return "BAD_INPUT";
        case DIJUN_OCR_ERR_DIM_LIMIT:              return "DIM_LIMIT";
        case DIJUN_OCR_ERR_TIMEOUT:                return "TIMEOUT";
        case DIJUN_OCR_ERR_MISSING_LIB:            return "MISSING_LIB";
        case DIJUN_OCR_ERR_MISSING_MODEL:          return "MISSING_MODEL";
        case DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED: return "BIONIC_BRIDGE_REQUIRED";
        case DIJUN_OCR_ERR_SYMBOL_MISSING:         return "SYMBOL_MISSING";
        case DIJUN_OCR_ERR_LIB_CHECKSUM:           return "LIB_CHECKSUM";
        case DIJUN_OCR_ERR_UNSAFE_PATH:            return "UNSAFE_PATH";
        case DIJUN_OCR_ERR_BACKEND_ERROR:          return "BACKEND_ERROR";
        case DIJUN_OCR_ERR_NOMEM:                  return "NOMEM";
        case DIJUN_OCR_ERR_IO_ERROR:               return "IO_ERROR";
        case DIJUN_OCR_ERR_BUSY:                   return "BUSY";
        default:                                   return "UNKNOWN_ERROR";
    }
}

void build_resp_hdr(struct dijun_ocr_wire_resp_hdr &hdr,
                    uint16_t msg_type, int32_t status_code, uint32_t elapsed_ms,
                    const char *detail, uint32_t block_count) noexcept {
    std::memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_OCR_PROTO_MAGIC;
    hdr.version = DIJUN_OCR_PROTO_VERSION;
    hdr.msg_type = msg_type;
    hdr.status_code = status_code;
    hdr.block_count = block_count;
    hdr.elapsed_ms = elapsed_ms;
    hdr.payload_bytes = block_count * static_cast<uint32_t>(sizeof(struct dijun_ocr_wire_block));
    copy_cstr(hdr.version_str, sizeof(hdr.version_str), dijun_miocr_abi::kLibOcrApiVersion);
    copy_cstr(hdr.detail, sizeof(hdr.detail), detail ? detail : worker_err_name(status_code));
}

int send_response_pipe(int out_fd, uint16_t msg_type, int32_t status_code, uint32_t elapsed_ms,
                       const char *detail, const struct dijun_ocr_wire_block *blocks,
                       uint32_t block_count) noexcept {
    struct dijun_ocr_wire_resp_hdr hdr;
    build_resp_hdr(hdr, msg_type, status_code, elapsed_ms, detail, block_count);
    if (write_all_fd(out_fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (block_count > 0U && blocks != nullptr) {
        if (write_all_fd(out_fd, blocks, hdr.payload_bytes) != 0) return -1;
    }
    return 0;
}

int send_seqpacket_packet(int fd, const void *buf, size_t len) noexcept {
    for (;;) {
        ssize_t w = send(fd, buf, len, MSG_EOR | MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        return (static_cast<size_t>(w) == len) ? 0 : -1;
    }
}

int send_response_seqpacket(int cfd, uint16_t msg_type, int32_t status_code, uint32_t elapsed_ms,
                            const char *detail, const struct dijun_ocr_wire_block *blocks,
                            uint32_t block_count) noexcept {
    struct dijun_ocr_wire_resp_hdr hdr;
    build_resp_hdr(hdr, msg_type, status_code, elapsed_ms, detail, block_count);
    if (send_seqpacket_packet(cfd, &hdr, sizeof(hdr)) != 0) return -1;
    if (block_count > 0U && blocks != nullptr) {
        uint32_t sent = 0U;
        while (sent < block_count) {
            uint32_t chunk = block_count - sent;
            if (chunk > DIJUN_OCR_SEQPACKET_CHUNK_BLOCKS) {
                chunk = DIJUN_OCR_SEQPACKET_CHUNK_BLOCKS;
            }
            if (send_seqpacket_packet(cfd, blocks + sent,
                                      static_cast<size_t>(chunk) * sizeof(struct dijun_ocr_wire_block)) != 0) {
                return -1;
            }
            sent += chunk;
        }
    }
    return 0;
}

int execute_recognize(LoadedApi &api,
                      const struct dijun_ocr_image_view &view,
                      uint32_t req_flags,
                      struct dijun_ocr_wire_block **out_blocks,
                      uint32_t *out_count,
                      char *detail,
                      size_t detail_cap) noexcept {
    *out_blocks = nullptr;
    *out_count = 0U;

    uint8_t *norm_buf = nullptr;
    int miocr_fmt = 0;
    int nrc = normalize_pixels_for_miocr(view, &norm_buf, &miocr_fmt);
    if (nrc != DIJUN_OCR_OK) {
        copy_cstr(detail, detail_cap, "pixel convert failed");
        return nrc;
    }

    AbiVector<OCRLocation> locs;
    int drc = api.fn_detect(api.engine_handle, norm_buf,
                            static_cast<int>(view.width),
                            static_cast<int>(view.height),
                            miocr_fmt, locs);
    if (drc != dijun_miocr_abi::kMiOcrRcOk) {
        std::free(norm_buf);
        copy_cstr(detail, detail_cap, "MiOCRLineDetect failed");
        return DIJUN_OCR_ERR_BACKEND_ERROR;
    }

    if (locs.empty()) {
        std::free(norm_buf);
        copy_cstr(detail, detail_cap, "ok_empty");
        return DIJUN_OCR_OK;
    }

    ResultStruct rstruct;
    bool do_orientation = (req_flags & DIJUN_OCR_REQ_FLAG_DO_ORIENTATION) != 0U;
    int rec_rc = api.fn_recognize(api.engine_handle, norm_buf,
                                  static_cast<int>(view.width),
                                  static_cast<int>(view.height),
                                  miocr_fmt, locs, rstruct, do_orientation);
    std::free(norm_buf);
    if (rec_rc != dijun_miocr_abi::kMiOcrRcOk) {
        copy_cstr(detail, detail_cap, "MiOCRRecognize failed");
        return DIJUN_OCR_ERR_BACKEND_ERROR;
    }

    size_t cnt = rstruct.texts.size();
    if (rstruct.scores.size() < cnt) cnt = rstruct.scores.size();
    if (rstruct.boxes.size() < cnt) cnt = rstruct.boxes.size();
    if (cnt > DIJUN_OCR_WIRE_MAX_BLOCKS) cnt = DIJUN_OCR_WIRE_MAX_BLOCKS;

    if (cnt > 0U) {
        struct dijun_ocr_wire_block *blks = static_cast<struct dijun_ocr_wire_block *>(
            std::calloc(cnt, sizeof(struct dijun_ocr_wire_block)));
        if (blks == nullptr) {
            copy_cstr(detail, detail_cap, "oom blocks");
            return DIJUN_OCR_ERR_NOMEM;
        }
        for (size_t i = 0U; i < cnt; ++i) {
            float sc = rstruct.scores[i];
            if (!std::isfinite(sc) || sc < 0.0f) sc = 0.0f;
            if (sc > 1.0f) sc = 1.0f;
            blks[i].confidence = sc;
            blks[i].line_index = static_cast<int32_t>(i);
            blks[i].paragraph_index = 0;
            fill_wire_geometry(rstruct.boxes[i], blks[i]);
            size_t tlen = copy_utf8_safe(blks[i].text, sizeof(blks[i].text),
                                         rstruct.texts[i].c_str(), rstruct.texts[i].size());
            blks[i].text_len = static_cast<uint16_t>(tlen);
        }
        *out_blocks = blks;
        *out_count = static_cast<uint32_t>(cnt);
    }
    copy_cstr(detail, detail_cap, "ok");
    return DIJUN_OCR_OK;
}

int recv_seqpacket_req(int cfd, struct dijun_ocr_wire_req_hdr &req, int &out_fd,
                       uint32_t io_timeout_ms) noexcept {
    out_fd = -1;
    uint64_t deadline = mono_ms() + static_cast<uint64_t>(io_timeout_ms);
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline) return -ETIMEDOUT;
        int wait_ms = static_cast<int>(deadline - now);
        if (wait_ms > 200) wait_ms = 200;
        struct pollfd pfd = { cfd, POLLIN, 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        if (pr == 0) continue;

        struct iovec iov = { &req, sizeof(req) };
        alignas(struct cmsghdr) uint8_t cbuf[CMSG_SPACE(sizeof(int) * 4U)];
        std::memset(cbuf, 0, sizeof(cbuf));
        struct msghdr msg;
        std::memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        ssize_t n = recvmsg(cfd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        /* Always take ownership of EVERY SCM_RIGHTS FD immediately before checking payload! */
        int first_fd = -1;
        bool bad_fd_count = false;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                size_t data_len = (cm->cmsg_len >= CMSG_LEN(0))
                                      ? static_cast<size_t>(cm->cmsg_len - CMSG_LEN(0))
                                      : 0U;
                size_t n_fds = data_len / sizeof(int);
                const uint8_t *fp = CMSG_DATA(cm);
                for (size_t i = 0U; i < n_fds; ++i) {
                    int rfd = -1;
                    std::memcpy(&rfd, fp + i * sizeof(int), sizeof(int));
                    if (first_fd < 0) {
                        first_fd = rfd;
                    } else {
                        if (rfd >= 0) close(rfd);
                        bad_fd_count = true;
                    }
                }
            }
        }
        if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || bad_fd_count ||
            n != static_cast<ssize_t>(sizeof(req))) {
            if (first_fd >= 0) close(first_fd);
            return (n == 0) ? -EPIPE : -EINVAL;
        }
        out_fd = first_fd;
        return 0;
    }
}

int recv_seqpacket_inline_bytes(int cfd, uint8_t *dst, size_t total, uint32_t io_timeout_ms) noexcept {
    size_t got = 0U;
    uint64_t deadline = mono_ms() + static_cast<uint64_t>(io_timeout_ms);
    while (got < total) {
        uint64_t now = mono_ms();
        if (now >= deadline) return -ETIMEDOUT;
        int wait_ms = static_cast<int>(deadline - now);
        if (wait_ms > 200) wait_ms = 200;
        struct pollfd pfd = { cfd, POLLIN, 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        if (pr == 0) continue;
        size_t want = total - got;
        if (want > kSeqpacketInlineChunkBytes) want = kSeqpacketInlineChunkBytes;
        ssize_t n = recv(cfd, dst + got, want, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        if (n == 0) return -EPIPE;
        got += static_cast<size_t>(n);
    }
    return 0;
}

int run_seqpacket_server(const char *sock_path,
                         int adopt_fd,
                         const char *lib_path,
                         const char *expected_sha,
                         const char *model_path,
                         const char *cache_dir,
                         uint32_t idle_ms,
                         uint32_t io_timeout_ms,
                         bool strict_uid_only,
                         int64_t host_test_peer_uid) noexcept {
    const bool adopted = (adopt_fd >= 0);
    int lfd = -1;

    if (adopted) {
        if (adopt_fd < 3) {
            return 4;
        }
        int stype = 0;
        socklen_t slen = sizeof(stype);
        int listening = 0;
        socklen_t llen = sizeof(listening);
        if (getsockopt(adopt_fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 ||
            stype != SOCK_SEQPACKET ||
            getsockopt(adopt_fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &llen) != 0 ||
            listening == 0) {
            return 4;
        }
        (void)fcntl(adopt_fd, F_SETFD, FD_CLOEXEC);
        lfd = adopt_fd;
    } else {
        if (!dijun_ocr_path_is_safe(sock_path)) {
            return 2;
        }
        struct sockaddr_un addr;
        std::memset(&addr, 0, sizeof(addr));
        if (std::strlen(sock_path) >= sizeof(addr.sun_path)) {
            return 2;
        }

        lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (lfd < 0) {
            return 4;
        }
        (void)unlink(sock_path);
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, sock_path, std::strlen(sock_path) + 1U);
        mode_t old_um = umask(0111);
        int brc = bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
        (void)umask(old_um);
        if (brc != 0 || listen(lfd, 8) != 0) {
            close(lfd);
            return 4;
        }
    }

    /* Redirect stdout -> /dev/null so libocr_api.so logs never pollute caller */
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
        (void)dup2(devnull, STDOUT_FILENO);
        close(devnull);
    }

    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_worker_signal;
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGTERM, &sa, nullptr);

    LoadedApi api;
    bool api_loaded = false;
    uint32_t eff_idle = (idle_ms > 0U) ? idle_ms : DIJUN_OCR_DEFAULT_IDLE_MS;
    if (eff_idle > kMaxWorkerIdleMs) eff_idle = kMaxWorkerIdleMs;
    uint64_t idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
    bool shutdown_requested = false;

    while (!g_worker_stop && !shutdown_requested) {
        uint64_t now = mono_ms();
        if (now >= idle_deadline) {
            break;
        }
        int rem_ms = static_cast<int>(idle_deadline - now);
        if (rem_ms > 200) rem_ms = 200;
        struct pollfd pfd = { lfd, POLLIN, 0 };
        int pr = poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            continue;
        }

        struct ucred cred;
        socklen_t clen = sizeof(cred);
        std::memset(&cred, 0, sizeof(cred));
        bool peer_ok = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 && cred.pid > 0);
        uint32_t check_uid = static_cast<uint32_t>(cred.uid);
#if !defined(__ANDROID__)
        if (peer_ok && host_test_peer_uid >= 0) {
            check_uid = static_cast<uint32_t>(host_test_peer_uid);
        }
#else
        (void)host_test_peer_uid;
#endif
        if (!peer_ok || !worker_peer_uid_allowed(check_uid, strict_uid_only)) {
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                          DIJUN_OCR_ERR_UNSAFE_PATH, 0U,
                                          "unauthorized peer uid", nullptr, 0U);
            close(cfd);
            /* Denied peers MUST NOT extend idle timer */
            continue;
        }

        struct dijun_ocr_wire_req_hdr req;
        std::memset(&req, 0, sizeof(req));
        int mem_fd = -1;
        int rrc = recv_seqpacket_req(cfd, req, mem_fd, io_timeout_ms);
        if (rrc != 0) {
            if (mem_fd >= 0) close(mem_fd);
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                          (rrc == -ETIMEDOUT) ? DIJUN_OCR_ERR_TIMEOUT
                                                              : DIJUN_OCR_ERR_IO_ERROR,
                                          0U, "bad seqpacket req", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        if (req.magic != DIJUN_OCR_PROTO_MAGIC || req.version != DIJUN_OCR_PROTO_VERSION) {
            if (mem_fd >= 0) close(mem_fd);
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                          DIJUN_OCR_ERR_BAD_INPUT, 0U,
                                          "bad protocol header", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        if (req.msg_type == DIJUN_OCR_MSG_SHUTDOWN) {
            if (mem_fd >= 0) close(mem_fd);
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_PONG, DIJUN_OCR_OK, 0U,
                                          "shutdown", nullptr, 0U);
            close(cfd);
            shutdown_requested = true;
            break;
        }

        uint64_t t0 = mono_ms();
        if (req.msg_type == DIJUN_OCR_MSG_PING) {
            if (mem_fd >= 0) close(mem_fd);
            if (!api_loaded) {
                char detail[40] = { 0 };
                int lrc = load_libocr_api(lib_path, expected_sha, model_path, cache_dir,
                                          true, api, detail, sizeof(detail));
                if (lrc != DIJUN_OCR_OK) {
                    (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_PONG, lrc,
                                                  static_cast<uint32_t>(mono_ms() - t0),
                                                  detail, nullptr, 0U);
                    close(cfd);
                    idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
                    continue;
                }
                api_loaded = true;
            }
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_PONG, DIJUN_OCR_OK,
                                          static_cast<uint32_t>(mono_ms() - t0),
                                          "pong", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        if (req.msg_type != DIJUN_OCR_MSG_RECOGNIZE_REQ) {
            if (mem_fd >= 0) close(mem_fd);
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                          DIJUN_OCR_ERR_BAD_INPUT, 0U,
                                          "unknown msg_type", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        if (req.payload_bytes == 0U || req.payload_bytes > DIJUN_OCR_MAX_IMAGE_BYTES) {
            if (mem_fd >= 0) close(mem_fd);
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                          DIJUN_OCR_ERR_DIM_LIMIT, 0U,
                                          "payload_bytes out of bounds", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        const uint8_t *px_ptr = nullptr;
        void *mapped_ptr = nullptr;
        uint8_t *heap_payload = nullptr;
        int map_rc = DIJUN_OCR_OK;

        if ((req.flags & DIJUN_OCR_REQ_FLAG_PIXELS_MEMFD) != 0U) {
            if (mem_fd < 0) {
                map_rc = DIJUN_OCR_ERR_BAD_INPUT;
            } else {
                struct stat mst;
                std::memset(&mst, 0, sizeof(mst));
                if (fstat(mem_fd, &mst) != 0 || !S_ISREG(mst.st_mode) ||
                    mst.st_size < 0 ||
                    static_cast<uint64_t>(mst.st_size) < static_cast<uint64_t>(req.payload_bytes) ||
                    static_cast<uint64_t>(mst.st_size) > DIJUN_OCR_MAX_IMAGE_BYTES) {
                    map_rc = DIJUN_OCR_ERR_BAD_INPUT;
                } else {
                    void *mp = mmap(nullptr, req.payload_bytes, PROT_READ, MAP_SHARED, mem_fd, 0);
                    if (mp == MAP_FAILED) {
                        map_rc = DIJUN_OCR_ERR_IO_ERROR;
                    } else {
                        mapped_ptr = mp;
                        px_ptr = static_cast<const uint8_t *>(mp);
                    }
                }
                close(mem_fd);
                mem_fd = -1;
            }
        } else {
            if (mem_fd >= 0) {
                close(mem_fd);
                mem_fd = -1;
            }
            heap_payload = static_cast<uint8_t *>(std::malloc(req.payload_bytes));
            if (heap_payload == nullptr) {
                map_rc = DIJUN_OCR_ERR_NOMEM;
            } else if (recv_seqpacket_inline_bytes(cfd, heap_payload, req.payload_bytes, io_timeout_ms) != 0) {
                std::free(heap_payload);
                heap_payload = nullptr;
                map_rc = DIJUN_OCR_ERR_IO_ERROR;
            } else {
                px_ptr = heap_payload;
            }
        }

        if (map_rc != DIJUN_OCR_OK) {
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP, map_rc,
                                          static_cast<uint32_t>(mono_ms() - t0),
                                          "pixel transport invalid", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        struct dijun_ocr_image_view view;
        view.width = req.width;
        view.height = req.height;
        view.stride_bytes = req.stride_bytes;
        view.format = static_cast<enum dijun_ocr_pixel_format>(req.pixel_format);
        view.data = px_ptr;
        view.data_len = req.payload_bytes;

        int vrc = dijun_ocr_validate_image_view(&view);
        if (vrc != DIJUN_OCR_OK) {
            if (mapped_ptr != nullptr) (void)munmap(mapped_ptr, req.payload_bytes);
            if (heap_payload != nullptr) std::free(heap_payload);
            (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP, vrc,
                                          static_cast<uint32_t>(mono_ms() - t0),
                                          "invalid image view", nullptr, 0U);
            close(cfd);
            idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
            continue;
        }

        if (!api_loaded) {
            char detail[40] = { 0 };
            int lrc = load_libocr_api(lib_path, expected_sha, model_path, cache_dir,
                                      true, api, detail, sizeof(detail));
            if (lrc != DIJUN_OCR_OK) {
                if (mapped_ptr != nullptr) (void)munmap(mapped_ptr, req.payload_bytes);
                if (heap_payload != nullptr) std::free(heap_payload);
                (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP, lrc,
                                              static_cast<uint32_t>(mono_ms() - t0),
                                              detail, nullptr, 0U);
                close(cfd);
                idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
                continue;
            }
            api_loaded = true;
        }

        struct dijun_ocr_wire_block *out_blks = nullptr;
        uint32_t out_cnt = 0U;
        char detail[40] = { 0 };
        int erc = execute_recognize(api, view, req.flags, &out_blks, &out_cnt, detail, sizeof(detail));
        if (mapped_ptr != nullptr) (void)munmap(mapped_ptr, req.payload_bytes);
        if (heap_payload != nullptr) std::free(heap_payload);

        (void)send_response_seqpacket(cfd, DIJUN_OCR_MSG_RECOGNIZE_RESP, erc,
                                      static_cast<uint32_t>(mono_ms() - t0),
                                      detail, out_blks, out_cnt);
        std::free(out_blks);
        close(cfd);
        idle_deadline = mono_ms() + static_cast<uint64_t>(eff_idle);
    }

    api.close_all();
    close(lfd);
    /* Layer-4 --adopt-fd contract: NEVER unlink parent-owned listening socket on idle exit! */
    if (!adopted) {
        (void)unlink(sock_path);
    }
    return 0;
}

int run_self_test() noexcept {
    bool sso_ok = dijun_miocr_abi::verify_ndk1_string_sso_runtime();
    std::printf("{\"ok\":%s,\"abi_version\":%u,\"ndk1_sso_ok\":%s,"
                "\"sizeof_string\":%zu,\"sizeof_ocrlocation\":%zu,\"sizeof_resultstruct\":%zu,"
                "\"fmt_gray8\":%d,\"fmt_rgb888\":%d,\"zero_cloud\":true,\"zero_jni\":true}\n",
                sso_ok ? "true" : "false",
                DIJUN_OCR_ABI_VERSION,
                sso_ok ? "true" : "false",
                sizeof(AbiString),
                sizeof(OCRLocation),
                sizeof(ResultStruct),
                dijun_miocr_abi::kMiOcrFmtGray8,
                dijun_miocr_abi::kMiOcrFmtRgb888);
    return sso_ok ? 0 : 1;
}

} /* namespace */

int main(int argc, char **argv) {
    (void)signal(SIGPIPE, SIG_IGN);

    const char *lib_path = kDefaultApiLib;
    const char *model_path = kDefaultModelFile;
    const char *cache_dir = kDefaultCacheDir;
    const char *sock_path = kDefaultSeqpacketSock;
    const char *expected_sha = nullptr;
    uint32_t idle_ms = 0U;
    uint32_t timeout_ms = DIJUN_OCR_DEFAULT_TIMEOUT_MS;
    int adopt_fd = -1;
    bool adopt_from_env = false;
    bool oneshot = false;
    bool serve_seqpacket = false;
    bool strict_uid_only = false;
    bool probe_only = false;
    bool probe_create = false;
    bool self_test = false;
    bool check_peer_uid_mode = false;
    uint32_t check_peer_uid_val = 0U;
    int64_t host_test_peer_uid = -1;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (std::strcmp(argv[i], "--probe-only") == 0) {
            probe_only = true;
        } else if (std::strcmp(argv[i], "--probe-create") == 0) {
            probe_only = true;
            probe_create = true;
        } else if (std::strcmp(argv[i], "--oneshot") == 0) {
            oneshot = true;
        } else if (std::strcmp(argv[i], "--serve-seqpacket") == 0 ||
                   std::strcmp(argv[i], "--serve") == 0) {
            serve_seqpacket = true;
        } else if (std::strcmp(argv[i], "--idle-exit") == 0) {
            if (idle_ms == 0U) {
                idle_ms = DIJUN_OCR_DEFAULT_IDLE_MS;
            }
        } else if (std::strcmp(argv[i], "--adopt-fd") == 0) {
            serve_seqpacket = true;
            uint32_t parsed_fd = 0U;
            if (i + 1 < argc && argv[i + 1][0] != '-' && parse_strict_u32(argv[i + 1], &parsed_fd)) {
                adopt_fd = static_cast<int>(parsed_fd);
                ++i;
            } else {
                adopt_from_env = true;
            }
        } else if (std::strcmp(argv[i], "--strict-uid-only") == 0) {
            strict_uid_only = true;
        } else if (std::strcmp(argv[i], "--check-peer-uid") == 0 && i + 1 < argc) {
            if (!parse_strict_u32(argv[++i], &check_peer_uid_val)) {
                return 2;
            }
            check_peer_uid_mode = true;
#if !defined(__ANDROID__)
        } else if (std::strcmp(argv[i], "--host-test-peer-uid") == 0 && i + 1 < argc) {
            uint32_t pv = 0U;
            if (!parse_strict_u32(argv[++i], &pv)) {
                return 2;
            }
            host_test_peer_uid = static_cast<int64_t>(pv);
#endif
        } else if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (std::strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (std::strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            model_path = argv[++i];
        } else if (std::strcmp(argv[i], "--cache-dir") == 0 && i + 1 < argc) {
            cache_dir = argv[++i];
        } else if (std::strcmp(argv[i], "--sha256") == 0 && i + 1 < argc) {
            expected_sha = argv[++i];
        } else if (std::strcmp(argv[i], "--idle-ms") == 0 && i + 1 < argc) {
            unsigned long v = std::strtoul(argv[++i], nullptr, 10);
            idle_ms = (v > kMaxWorkerIdleMs) ? kMaxWorkerIdleMs : static_cast<uint32_t>(v);
        } else if (std::strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            unsigned long v = std::strtoul(argv[++i], nullptr, 10);
            if (v >= DIJUN_OCR_MIN_TIMEOUT_MS && v <= DIJUN_OCR_MAX_TIMEOUT_MS) {
                timeout_ms = static_cast<uint32_t>(v);
            }
        } else if (std::strcmp(argv[i], "-h") == 0 || std::strcmp(argv[i], "--help") == 0) {
            std::puts("Usage: dijun_ocr_bionic_worker [--self-test | --check-peer-uid <uid> | "
                      "--probe-only [--probe-create] | "
                      "--serve [--adopt-fd [<fd>] | --socket <p>] [--idle-exit] [--idle-ms <ms>] | "
                      "--oneshot | --idle-ms <ms>] "
                      "[--lib <path>] [--model <ocr_aio>] [--cache-dir <dir>] [--sha256 <hex>] "
                      "[--timeout-ms <ms>] [--strict-uid-only]");
            return 0;
        } else {
            return 2;
        }
    }

    if (check_peer_uid_mode) {
        bool ok = worker_peer_uid_is_prod_allowed(check_peer_uid_val);
        std::printf("{\"uid\":%u,\"allowed\":%s}\n", check_peer_uid_val, ok ? "true" : "false");
        return ok ? 0 : 1;
    }

    if (self_test) {
        return run_self_test();
    }

    if (!dijun_miocr_abi::verify_ndk1_string_sso_runtime()) {
        return 3;
    }

    if (probe_only) {
        LoadedApi api;
        char detail[40] = { 0 };
        int rc = load_libocr_api(lib_path, expected_sha, model_path, cache_dir,
                                 probe_create, api, detail, sizeof(detail));
        std::printf("{\"ok\":%s,\"rc\":%d,\"error_name\":\"%s\",\"detail\":\"%s\","
                    "\"version\":\"%s\",\"aio_sha256\":\"%s\",\"zero_jni\":true,\"zero_cloud\":true}\n",
                    (rc == DIJUN_OCR_OK) ? "true" : "false",
                    rc, worker_err_name(rc), detail,
                    dijun_miocr_abi::kLibOcrApiVersion, api.aio_sha256);
        return (rc == DIJUN_OCR_OK) ? 0 : 1;
    }

    if (serve_seqpacket) {
        if (adopt_from_env) {
            const char *ev = std::getenv("DIJUN_OCR_LISTEN_FD");
            uint32_t parsed_fd = 0U;
            if (ev == nullptr || !parse_strict_u32(ev, &parsed_fd) || parsed_fd < 3U) {
                return 4;
            }
            adopt_fd = static_cast<int>(parsed_fd);
        }
        return run_seqpacket_server(sock_path, adopt_fd, lib_path, expected_sha, model_path,
                                    cache_dir, idle_ms, timeout_ms, strict_uid_only,
                                    host_test_peer_uid);
    }

    /* Oneshot pipe child MUST die immediately if parent/launcher dies (zero orphan workers) */
    if (oneshot) {
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
    }

    /* Isolate protocol pipes from stdout/stdin so libocr_api.so logs never corrupt frames */
    int proto_in = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    int proto_out = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (proto_in < 0 || proto_out < 0) {
        if (proto_in >= 0) close(proto_in);
        if (proto_out >= 0) close(proto_out);
        return 4;
    }
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        close(devnull);
    }

    LoadedApi api;
    bool api_loaded = false;
    bool use_idle = (!oneshot && idle_ms > 0U);

    for (;;) {
        struct dijun_ocr_wire_req_hdr req;
        std::memset(&req, 0, sizeof(req));
        int rrc = read_exact_idle(proto_in, &req, sizeof(req),
                                  use_idle ? idle_ms : timeout_ms, use_idle);
        if (rrc <= 0) {
            break;
        }
        if (req.magic != DIJUN_OCR_PROTO_MAGIC || req.version != DIJUN_OCR_PROTO_VERSION) {
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                     DIJUN_OCR_ERR_BAD_INPUT, 0U, "bad protocol header", nullptr, 0U);
            break;
        }
        if (req.msg_type == DIJUN_OCR_MSG_SHUTDOWN) {
            break;
        }

        uint64_t t0 = mono_ms();
        if (req.msg_type == DIJUN_OCR_MSG_PING) {
            if (req.payload_bytes != 0U) {
                (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_PONG,
                                         DIJUN_OCR_ERR_BAD_INPUT, 0U, "unexpected ping payload", nullptr, 0U);
                break;
            }
            if (!api_loaded) {
                char detail[40] = { 0 };
                int lrc = load_libocr_api(lib_path, expected_sha, model_path, cache_dir,
                                          true, api, detail, sizeof(detail));
                if (lrc != DIJUN_OCR_OK) {
                    (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_PONG, lrc,
                                             static_cast<uint32_t>(mono_ms() - t0), detail, nullptr, 0U);
                    if (oneshot || idle_ms == 0U) break;
                    continue;
                }
                api_loaded = true;
            }
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_PONG, DIJUN_OCR_OK,
                                     static_cast<uint32_t>(mono_ms() - t0), "pong", nullptr, 0U);
            if (oneshot || idle_ms == 0U) break;
            continue;
        }

        if (req.msg_type != DIJUN_OCR_MSG_RECOGNIZE_REQ) {
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                     DIJUN_OCR_ERR_BAD_INPUT, 0U, "unknown msg_type", nullptr, 0U);
            break;
        }

        if (req.payload_bytes == 0U || req.payload_bytes > DIJUN_OCR_MAX_IMAGE_BYTES) {
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                     DIJUN_OCR_ERR_DIM_LIMIT, 0U, "payload_bytes out of bounds", nullptr, 0U);
            break;
        }

        uint8_t *payload = static_cast<uint8_t *>(std::malloc(req.payload_bytes));
        if (payload == nullptr) {
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                     DIJUN_OCR_ERR_NOMEM, 0U, "oom payload", nullptr, 0U);
            break;
        }
        int prc = read_exact_idle(proto_in, payload, req.payload_bytes, timeout_ms, false);
        if (prc != 1) {
            std::free(payload);
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP,
                                     DIJUN_OCR_ERR_IO_ERROR, 0U, "truncated payload", nullptr, 0U);
            break;
        }

        struct dijun_ocr_image_view view;
        view.width = req.width;
        view.height = req.height;
        view.stride_bytes = req.stride_bytes;
        view.format = static_cast<enum dijun_ocr_pixel_format>(req.pixel_format);
        view.data = payload;
        view.data_len = req.payload_bytes;

        int vrc = dijun_ocr_validate_image_view(&view);
        if (vrc != DIJUN_OCR_OK) {
            std::free(payload);
            (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP, vrc,
                                     static_cast<uint32_t>(mono_ms() - t0), "invalid image view",
                                     nullptr, 0U);
            if (oneshot || idle_ms == 0U) break;
            continue;
        }

        if (!api_loaded) {
            char detail[40] = { 0 };
            int lrc = load_libocr_api(lib_path, expected_sha, model_path, cache_dir,
                                      true, api, detail, sizeof(detail));
            if (lrc != DIJUN_OCR_OK) {
                std::free(payload);
                (void)send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP, lrc,
                                         static_cast<uint32_t>(mono_ms() - t0), detail, nullptr, 0U);
                if (oneshot || idle_ms == 0U) break;
                continue;
            }
            api_loaded = true;
        }

        struct dijun_ocr_wire_block *out_blks = nullptr;
        uint32_t out_cnt = 0U;
        char detail[40] = { 0 };
        int erc = execute_recognize(api, view, req.flags, &out_blks, &out_cnt, detail, sizeof(detail));
        std::free(payload);

        int wrc = send_response_pipe(proto_out, DIJUN_OCR_MSG_RECOGNIZE_RESP, erc,
                                     static_cast<uint32_t>(mono_ms() - t0),
                                     detail, out_blks, out_cnt);
        std::free(out_blks);
        if (wrc != 0 || oneshot || idle_ms == 0U) {
            break;
        }
    }

    api.close_all();
    close(proto_in);
    close(proto_out);
    return 0;
}
