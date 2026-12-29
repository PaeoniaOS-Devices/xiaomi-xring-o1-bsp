/* SPDX-License-Identifier: Apache-2.0 */
// Upgraded DMA-heap buffer VDI for dijun (XRING O1) HarmonyOS 7.0 bring-up.
// Implements the unmodified OpenHarmony IDisplayBufferVdi ABI.
#include "idisplay_buffer_vdi.h"
#include "dijun_buffer_log.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <mutex>
#include <pthread.h>
#include <new>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <type_traits>
#include <unistd.h>

namespace OHOS::HDI::Display::Buffer::V1_0 {
namespace {

constexpr int32_t OK = 0;
constexpr int32_t FAIL = -1;
constexpr int32_t INVALID = -3;
constexpr int32_t NULL_PTR = -4;    // DISPLAY_NULL_PTR
constexpr int32_t UNSUPPORTED = -5; // DISPLAY_NOT_SUPPORT
constexpr int32_t NOMEM = -6;       // DISPLAY_NOMEM
constexpr int32_t BUSY = -7;        // DISPLAY_SYS_BUSY

// OS4 mapper.xring.so Mali-G925 linear alignment contract (0x356dc..0x357ac):
// - RGB formats: LCM(64, bytes_per_pixel) -> 64 B for 1/2/4/8 Bpp, 192 B (64 px) for 3 Bpp RGB_888
// - Semi-planar YUV (NV12/NV21/P010/422_SP): 128 B across both Y and UV planes
// - 3-plane YUV (I420/YV12/422_P): 256 B on Y so U/V (stride / 2) remain strictly 128 B aligned
#ifndef DIJUN_LINEAR_STRIDE_ALIGNMENT
#define DIJUN_LINEAR_STRIDE_ALIGNMENT 64
#endif
#ifndef DIJUN_YUV_SP_STRIDE_ALIGNMENT
#define DIJUN_YUV_SP_STRIDE_ALIGNMENT 128
#endif
#ifndef DIJUN_YUV_PLANAR_STRIDE_ALIGNMENT
#define DIJUN_YUV_PLANAR_STRIDE_ALIGNMENT 256
#endif

constexpr uint32_t STRIDE_ALIGNMENT = DIJUN_LINEAR_STRIDE_ALIGNMENT;
constexpr uint32_t YUV_SP_ALIGNMENT = DIJUN_YUV_SP_STRIDE_ALIGNMENT;
constexpr uint32_t YUV_PLANAR_ALIGNMENT = DIJUN_YUV_PLANAR_STRIDE_ALIGNMENT;
static_assert(STRIDE_ALIGNMENT && !(STRIDE_ALIGNMENT & (STRIDE_ALIGNMENT - 1)),
              "STRIDE_ALIGNMENT must be a power of two");
static_assert(YUV_SP_ALIGNMENT && !(YUV_SP_ALIGNMENT & (YUV_SP_ALIGNMENT - 1)),
              "YUV_SP_ALIGNMENT must be a power of two");
static_assert(YUV_PLANAR_ALIGNMENT >= YUV_SP_ALIGNMENT * 2U &&
                  !(YUV_PLANAR_ALIGNMENT & (YUV_PLANAR_ALIGNMENT - 1)),
              "YUV_PLANAR_ALIGNMENT must keep chromaStride aligned");

constexpr uint64_t MAX_SIZE = 256ULL * 1024ULL * 1024ULL;
constexpr uint64_t PAGE_SIZE_BYTES = 4096ULL;
constexpr uint64_t MAX_PIXEL_SIZE = MAX_SIZE - PAGE_SIZE_BYTES;
constexpr uint32_t MAX_RESERVE_FDS = 16U;
constexpr uint32_t MAX_RESERVE_INTS = 64U;
constexpr uint32_t DIJUN_BH_RESERVE_MOD_MAGIC = 0x444A4D44U; // 'DJMD'
constexpr uint32_t DIJUN_BH_RESERVE_INTS = 4U;

constexpr uint64_t DIJUN_MOD_LINEAR = 0ULL;
constexpr uint64_t DIJUN_MOD_AFBC_16x16_SPLIT_YTR = 0x0800000000000031ULL;
constexpr uint64_t DIJUN_MOD_AFBC_16x16_SPLIT = 0x0800000000000021ULL;
constexpr uint64_t DIJUN_MOD_AFBC_16x16_SPLIT_YTR_SPARSE = 0x0800000000000071ULL;
constexpr uint64_t DIJUN_MOD_AFBC_16x16_SPLIT_SPARSE = 0x0800000000000061ULL;
constexpr uint64_t DIJUN_MOD_AFBC_16x16_TILED_YTR = 0x0800000000000111ULL;
constexpr uint64_t DIJUN_MOD_AFBC_16x16_TILED = 0x0800000000000101ULL;
constexpr uint64_t DIJUN_MOD_AFBC_FLAG_TILED = (1ULL << 8);

constexpr const char *DPU_AFBC_CONF_PRIMARY = "/data/vendor/dijun/dpu_afbc.conf";
constexpr const char *DPU_AFBC_CONF_FALLBACK = "/data/local/tmp/dpu_afbc.conf";
#ifndef DIJUN_HOST_TEST
constexpr const char *DPU_AFBC_CONF_VENDOR_RO = "/vendor/etc/dijun/dpu_afbc.conf.default";
constexpr const char *DPU_AFBC_CONF_VENDOR_RO_ALT = "/vendor/etc/dijun/dpu_afbc_default.conf";
#endif
constexpr const char *XR_DMABUF_HELPER_DEV = "/dev/xr_dmabuf_helper";

struct xr_heap_buffer_header {
    long long header_size;
};

struct xr_dmabuf_helper_args {
    int dmabuf_fd;
    uint32_t sfd;
    uint64_t reserved_pad8;
    struct xr_heap_buffer_header header;
    uint32_t scene;
    uint32_t action;
    uint32_t size;
    int file_fd;
    long long offset;
    long long ppos;
    uint64_t reserved_pad56;
};
static_assert(sizeof(xr_dmabuf_helper_args) == 64U, "xr_dmabuf_helper_args OS4 64B ABI mismatch");
static_assert(offsetof(xr_dmabuf_helper_args, dmabuf_fd) == 0U, "dmabuf_fd offset mismatch");
static_assert(offsetof(xr_dmabuf_helper_args, header) == 16U, "header offset mismatch");

constexpr unsigned long XR_HELPER_IOCTL_HEADERSIZE_CMD =
    _IOWR('X', 0x0, xr_dmabuf_helper_args);
static_assert(XR_HELPER_IOCTL_HEADERSIZE_CMD == 0xC0405800UL,
              "XR_HELPER_IOCTL_HEADERSIZE cmd mismatch");

struct DpuAfbcConfig {
    bool enabled;
    bool scramble;
    bool vpuAfbcEnabled;
};

#ifdef DIJUN_HOST_TEST
std::atomic<int> g_testAfbcOverride{-1}; // -1 = read conf, 0 = force off, 1 = force on
#endif

constexpr size_t HANDLE_LOCK_BUCKETS = 64U;

pthread_mutex_t &HandleBucketLock(const BufferHandle &h)
{
    static pthread_mutex_t buckets[HANDLE_LOCK_BUCKETS];
    static pthread_once_t initOnce = PTHREAD_ONCE_INIT;
    pthread_once(&initOnce, []() {
        for (size_t i = 0; i < HANDLE_LOCK_BUCKETS; ++i) {
            pthread_mutex_init(&buckets[i], nullptr);
        }
    });
    const uintptr_t key = reinterpret_cast<uintptr_t>(&h);
    const size_t idx = ((key >> 4) ^ (key >> 11)) & (HANDLE_LOCK_BUCKETS - 1U);
    return buckets[idx];
}

struct BucketLockGuard {
    pthread_mutex_t *mu;
    explicit BucketLockGuard(pthread_mutex_t &m) : mu(&m) { pthread_mutex_lock(mu); }
    ~BucketLockGuard() { pthread_mutex_unlock(mu); }
    BucketLockGuard(const BucketLockGuard &) = delete;
    BucketLockGuard &operator=(const BucketLockGuard &) = delete;
};

void AtomicCopyToShared(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        __atomic_store_n(&dst[i], src[i], __ATOMIC_RELAXED);
    }
}

void AtomicCopyFromShared(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        dst[i] = __atomic_load_n(&src[i], __ATOMIC_RELAXED);
    }
}

bool CheckedAlignUp(uint64_t value, uint64_t align, uint64_t &out)
{
    if (align == 0ULL || (align & (align - 1ULL)) != 0ULL) {
        return false;
    }
    const uint64_t mask = align - 1ULL;
    if (value > UINT64_MAX - mask) {
        return false;
    }
    out = (value + mask) & ~mask;
    return true;
}

bool CheckedAlignUpModulo(uint64_t value, uint64_t align, uint64_t &out)
{
    if (align == 0ULL) {
        return false;
    }
    if ((align & (align - 1ULL)) == 0ULL) {
        return CheckedAlignUp(value, align, out);
    }
    const uint64_t rem = value % align;
    if (rem == 0ULL) {
        out = value;
        return true;
    }
    const uint64_t add = align - rem;
    if (value > UINT64_MAX - add) {
        return false;
    }
    out = value + add;
    return true;
}

uint64_t StrideAlignForRgbBpp(unsigned bpp)
{
    return (bpp == 3U) ? (static_cast<uint64_t>(STRIDE_ALIGNMENT) * 3ULL)
                       : static_cast<uint64_t>(STRIDE_ALIGNMENT);
}

// Non-colliding Android / legacy PixelFormat normalization (AUDIT-GFX-VPU-AOD §3.4):
// Never remap colliding OHOS enums (3=RGB_565, 5=RGBX_4444, 17=BGRX_5551, 22=YCBCR_422_SP, 33=VYUY, 35=P010).
uint32_t NormalizeLegacyPixelFormat(uint32_t format)
{
    switch (format) {
        case 1U:          return 12U; // HAL_PIXEL_FORMAT_RGBA_8888 -> PIXEL_FMT_RGBA_8888
        case 2U:          return 11U; // HAL_PIXEL_FORMAT_RGBX_8888 -> PIXEL_FMT_RGBX_8888
        case 4U:          return 3U;  // HAL_PIXEL_FORMAT_RGB_565   -> PIXEL_FMT_RGB_565
        case 43U:         return 34U; // HAL_PIXEL_FORMAT_RGBA_1010102 -> PIXEL_FMT_RGBA_1010102
        case 54U:         return 35U; // HAL_PIXEL_FORMAT_YCBCR_P010 -> PIXEL_FMT_YCBCR_P010
        case 0x32315659U: return 29U; // HAL_PIXEL_FORMAT_YV12      -> PIXEL_FMT_YCRCB_420_P
        default:          return format;
    }
}

constexpr uint64_t USE_CPU_READ = 1ULL << 0;
constexpr uint64_t USE_CPU_WRITE = 1ULL << 1;
constexpr uint64_t USE_MEM_MMZ = 1ULL << 2;
constexpr uint64_t USE_MEM_DMA = 1ULL << 3;
constexpr uint64_t USE_MEM_SHARE = 1ULL << 4;
constexpr uint64_t USE_MEM_MMZ_CACHE = 1ULL << 5;
constexpr uint64_t USE_MEM_FB = 1ULL << 6;
constexpr uint64_t USE_ASSIGN_SIZE = 1ULL << 7;
constexpr uint64_t USE_HW_RENDER = 1ULL << 8;
constexpr uint64_t USE_HW_TEXTURE = 1ULL << 9;
constexpr uint64_t USE_HW_COMPOSER = 1ULL << 10;
constexpr uint64_t USE_PROTECTED = 1ULL << 11; // Fail-Closed (-5): strictly excluded from SUPPORTED_USAGE
constexpr uint64_t USE_CAMERA_READ = 1ULL << 12;
constexpr uint64_t USE_CAMERA_WRITE = 1ULL << 13;
constexpr uint64_t USE_VIDEO_ENCODER = 1ULL << 14;
constexpr uint64_t USE_VIDEO_DECODER = 1ULL << 15;
constexpr uint64_t USE_CPU_READ_OFTEN = 1ULL << 16;
constexpr uint64_t USE_CPU_HW_BOTH = 1ULL << 17;
constexpr uint64_t USE_GPU_PERFORMANCE = 1ULL << 18;
constexpr uint64_t USE_RGB_TO_YUV = 1ULL << 19;
constexpr uint64_t USE_AUX_MASK = (0xFULL << 20);
constexpr uint64_t USE_DRM_REDRAW = 1ULL << 24;
constexpr uint64_t USE_RS_INTERNAL_25 = 1ULL << 25;
constexpr uint64_t USE_PREFER_NO_PADDING = 1ULL << 26;
constexpr uint64_t USE_ALLOC_NO_IPC = 1ULL << 27;
constexpr uint64_t USE_NO_AFBC_HINT = 1ULL << 29;
constexpr uint64_t USE_FRAMEWORK_EXT_MASK = 0x00000FFFF0000000ULL; // bits 28..43
// Allow benign OpenHarmony BUFFER_USAGE_VENDOR_PRI0..PRI19 hints (bits 44..63).
constexpr uint64_t USE_VENDOR_PRI_MASK = 0xFFFFF00000000000ULL;

constexpr uint64_t SUPPORTED_USAGE =
    USE_CPU_READ | USE_CPU_WRITE | USE_MEM_MMZ | USE_MEM_DMA | USE_MEM_SHARE |
    USE_MEM_MMZ_CACHE | USE_MEM_FB | USE_ASSIGN_SIZE | USE_HW_RENDER | USE_HW_TEXTURE |
    USE_HW_COMPOSER | USE_CAMERA_READ | USE_CAMERA_WRITE |
    USE_VIDEO_ENCODER | USE_VIDEO_DECODER | USE_CPU_READ_OFTEN |
    USE_CPU_HW_BOTH | USE_GPU_PERFORMANCE | USE_RGB_TO_YUV | USE_AUX_MASK |
    USE_DRM_REDRAW | USE_RS_INTERNAL_25 | USE_PREFER_NO_PADDING | USE_ALLOC_NO_IPC |
    USE_FRAMEWORK_EXT_MASK | USE_VENDOR_PRI_MASK;
static_assert((SUPPORTED_USAGE & USE_PROTECTED) == 0ULL,
              "USE_PROTECTED must remain excluded from SUPPORTED_USAGE");

constexpr uint64_t CPU_READ_MASK = USE_CPU_READ | USE_CPU_READ_OFTEN | USE_CPU_HW_BOTH;
constexpr uint64_t CPU_WRITE_MASK = USE_CPU_WRITE | USE_CPU_HW_BOTH;
constexpr uint64_t CPU_ACCESS_MASK = CPU_READ_MASK | CPU_WRITE_MASK;
constexpr uint64_t HW_ONLY_MASK = USE_HW_RENDER | USE_HW_TEXTURE | USE_HW_COMPOSER;

constexpr const char *HEAP_UNCACHED = "/dev/dma_heap/system-uncached";
constexpr const char *HEAP_SYSTEM = "/dev/dma_heap/system";

constexpr uint32_t FMT_BLOB = 38;
constexpr uint32_t FMT_NV12 = 24;
constexpr uint32_t FMT_RGBA_U16 = 44;

constexpr uint32_t DIAG_HIGH_FREQ_LIMIT = 64U;
std::atomic<uint32_t> gFlushLogCount{0};
std::atomic<uint32_t> gInvalidateLogCount{0};
std::atomic<uint32_t> gMetaLogCount{0};
std::atomic<uint32_t> gReAllocLogCount{0};
std::atomic<uint32_t> gCloneLogCount{0};

bool ShouldLogDiag(std::atomic<uint32_t> &counter, bool forceLog)
{
    if (counter.load(std::memory_order_relaxed) < DIAG_HIGH_FREQ_LIMIT) {
        if (counter.fetch_add(1, std::memory_order_relaxed) < DIAG_HIGH_FREQ_LIMIT) {
            return true;
        }
    }
    if (forceLog) {
        if (counter.load(std::memory_order_relaxed) < DIAG_HIGH_FREQ_LIMIT * 2U) {
            return counter.fetch_add(1, std::memory_order_relaxed) < DIAG_HIGH_FREQ_LIMIT * 2U;
        }
    }
    return false;
}

constexpr uint64_t AlignUp(uint64_t value, uint64_t align)
{
    return (value + align - 1ULL) & ~(align - 1ULL);
}

bool IsYuvPlanarOrSemi(uint32_t format);

bool ShouldUseUncachedHeap(uint64_t usage, uint32_t normFormat)
{
    // XRING O1 vdec0@E7400000 is non-coherent DMA (dma_coherent == 0); xr_mem_s1.ko
    // only clears cache at alloc and maps write-combining (WC) on system-uncached.
    // Route USE_VIDEO_DECODER surfaces to HEAP_UNCACHED even with CPU_READ/CPU_WRITE
    // so CPU pixel readback never hits stale L2/L3 cache lines.
    if ((usage & USE_VIDEO_DECODER) != 0ULL) {
        return true;
    }
    // MOD04-DOUYIN: OH_NativeWindow_NativeWindowFlushBuffer -> ProducerSurface::FlushBuffer
    // never invokes SurfaceBufferImpl::FlushCache() in .115 libsurface.z.so. XComponent
    // NativeWindow YUV surfaces receive default usage 0x409 (CPU_READ | MEM_DMA | HW_COMPOSER)
    // when producers omit SET_USAGE, and software renderers (e.g. Douyin libttplayer.so
    // oh_render.cpp) raw-mmap(PROT_WRITE)+memcpy()+munmap() without DMA_BUF_IOCTL_SYNC.
    // On non-coherent XRING O1 DPU/GPU, cached HEAP_SYSTEM leaves dirty CPU L2/L3 cache lines
    // unseen by HW scanout/sampling, causing horizontal-band corruption (dx=0).
    // Route HW-composited/sampled YUV (planar/semi-planar) to HEAP_UNCACHED (WC) unless the
    // caller explicitly requests USE_MEM_MMZ_CACHE or belongs to camera/video-encoder CPU paths.
    if (IsYuvPlanarOrSemi(normFormat) &&
        (usage & HW_ONLY_MASK) != 0ULL &&
        (usage & (USE_MEM_MMZ_CACHE | USE_CAMERA_WRITE | USE_CAMERA_READ | USE_VIDEO_ENCODER)) == 0ULL) {
        return true;
    }
    return (usage & HW_ONLY_MASK) != 0ULL && (usage & CPU_ACCESS_MASK) == 0ULL;
}

bool HasCpuRead(uint64_t usage)
{
    return (usage & CPU_READ_MASK) != 0;
}

bool IsP010(uint32_t format)
{
    return format == 35 || format == 36; // PIXEL_FMT_YCBCR_P010, PIXEL_FMT_YCRCB_P010
}

bool IsSemiPlanar420(uint32_t format)
{
    return format == 24 || format == 25 || IsP010(format);
}

bool IsPlanar420(uint32_t format)
{
    return format == 28 || format == 29;
}

bool IsYuv420(uint32_t format)
{
    return IsSemiPlanar420(format) || IsPlanar420(format);
}

bool IsSemiPlanar422(uint32_t format)
{
    return format == 22 || format == 23;
}

bool IsPlanar422(uint32_t format)
{
    return format == 26 || format == 27;
}

bool IsYuv422(uint32_t format)
{
    return IsSemiPlanar422(format) || IsPlanar422(format);
}

bool IsYuvPlanarOrSemi(uint32_t format)
{
    return IsYuv420(format) || IsYuv422(format);
}

// video_processing_service requests 1D non-renderable storage using NV12 with height=1 and width=filesize.
bool Is1dYuvStorage(uint32_t format, uint32_t height, uint64_t usage)
{
    return format == FMT_NV12 && height == 1U && (usage & HW_ONLY_MASK) == 0ULL;
}

unsigned BytesPerPixel(uint32_t format)
{
    switch (format) {
        case 10: // PIXEL_FMT_ALPHA_8 / R8_UNORM (1 Bpp mask/glyph texture)
            return 1;
        case 3:  // PIXEL_FMT_RGB_565
        case 5:  // PIXEL_FMT_RGBX_4444
        case 6:  // PIXEL_FMT_RGBA_4444
        case 8:  // PIXEL_FMT_RGBX_5551
        case 9:  // PIXEL_FMT_RGBA_5551
        case 14: // PIXEL_FMT_BGR_565
        case 15: // PIXEL_FMT_BGRX_4444
        case 16: // PIXEL_FMT_BGRA_4444
        case 17: // PIXEL_FMT_BGRX_5551
        case 18: // PIXEL_FMT_BGRA_5551
        case 21: // PIXEL_FMT_YUV_422_I
        case 30: // PIXEL_FMT_YUYV_422_PKG
        case 31: // PIXEL_FMT_UYVY_422_PKG
        case 32: // PIXEL_FMT_YVYU_422_PKG
        case 33: // PIXEL_FMT_VYUY_422_PKG
            return 2;
        case 13: // PIXEL_FMT_RGB_888
            return 3;
        case 11: // PIXEL_FMT_RGBX_8888
        case 12: // PIXEL_FMT_RGBA_8888
        case 19: // PIXEL_FMT_BGRX_8888
        case 20: // PIXEL_FMT_BGRA_8888
        case 34: // PIXEL_FMT_RGBA_1010102
        case 0x7FFF0001U: // DIJUN_PIXEL_FMT_ARGB_2101010
        case 0x7FFF0002U: // DIJUN_PIXEL_FMT_BGRA_1010102
        case 0x7FFF0003U: // DIJUN_PIXEL_FMT_RGBX_1010102
        case 0x7FFF0004U: // DIJUN_PIXEL_FMT_BGRX_1010102
            return 4;
        case 39:           // PIXEL_FMT_RGBA16_FLOAT
        case FMT_RGBA_U16: // PIXEL_FMT_RGBA_U16
            return 8;
        default:
            return 0;
    }
}

uint32_t StrideAlignForYuv(uint32_t format)
{
    if (IsPlanar420(format) || IsPlanar422(format)) {
        return YUV_PLANAR_ALIGNMENT;
    }
    return YUV_SP_ALIGNMENT;
}

DpuAfbcConfig ParseDpuAfbcConfBuf(const char *buf, ssize_t len)
{
    const char *p = buf;
    const char *end = buf + len;
    DpuAfbcConfig cfg{false, true, false};

    while (p < end) {
        const char *lineEnd = p;
        while (lineEnd < end && *lineEnd != '\n' && *lineEnd != '\r') {
            ++lineEnd;
        }
        while (p < lineEnd && (*p == ' ' || *p == '\t')) {
            ++p;
        }
        if (p < lineEnd && *p != '#') {
            const size_t ll = static_cast<size_t>(lineEnd - p);
            if (ll >= 8U && strncmp(p, "enable=", 7) == 0) {
                cfg.enabled = (p[7] == '1');
            } else if (ll >= 6U && strncmp(p, "afbc=", 5) == 0) {
                cfg.enabled = (p[5] == '1');
            } else if (ll >= 10U && strncmp(p, "scramble=", 9) == 0) {
                cfg.scramble = (p[9] != '0');
            } else if (ll >= 10U && strncmp(p, "vpu_afbc=", 9) == 0) {
                cfg.vpuAfbcEnabled = (p[9] == '1');
            }
        }
        p = lineEnd;
        while (p < end && (*p == '\n' || *p == '\r')) {
            ++p;
        }
    }
    return cfg;
}

ssize_t ReadConfFdBounded(int fd, char *buf, size_t cap)
{
    if (fd < 0 || buf == nullptr || cap < 2U) {
        return -1;
    }
    size_t total = 0U;
    while (total < cap - 1U) {
        const ssize_t r = read(fd, buf + total, (cap - 1U) - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            buf[0] = '\0';
            return -1;
        }
        if (r == 0) {
            break;
        }
        total += static_cast<size_t>(r);
    }
    buf[total] = '\0';
    return static_cast<ssize_t>(total);
}

DpuAfbcConfig ReadDpuAfbcConfig()
{
    constexpr size_t kConfBufCap = 1024U; // Matches mali_hybris read_dpu_afbc_scramble_conf()
    DpuAfbcConfig cfg{false, true, false};
    bool loaded = false;
#ifdef DIJUN_HOST_TEST
    const char *envPath = getenv("DIJUN_DPU_AFBC_CONF_PATH");
    if (envPath != nullptr && envPath[0] != '\0') {
        const int efd = open(envPath, O_RDONLY | O_CLOEXEC);
        if (efd >= 0) {
            char ebuf[kConfBufCap]{};
            const ssize_t en = ReadConfFdBounded(efd, ebuf, sizeof(ebuf));
            close(efd);
            if (en > 0) {
                cfg = ParseDpuAfbcConfBuf(ebuf, en);
            }
            loaded = true;
        }
    }
#endif
    if (!loaded) {
#ifdef DIJUN_HOST_TEST
        const char *fallbackCand = DPU_AFBC_CONF_FALLBACK;
#else
        /* Service domains MUST NOT probe /data/local/tmp (triggers data_local AVC under Enforcing=1). */
        const uid_t euid = geteuid();
        const char *fallbackCand = (euid == 0U || euid == 2000U) ? DPU_AFBC_CONF_FALLBACK : nullptr;
#endif
        const char *cands[4] = {
            DPU_AFBC_CONF_PRIMARY,
            fallbackCand,
#ifdef DIJUN_HOST_TEST
            getenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH"),
            getenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH"),
#else
            DPU_AFBC_CONF_VENDOR_RO,
            DPU_AFBC_CONF_VENDOR_RO_ALT,
#endif
        };
        int fd = -1;
        for (size_t i = 0; i < 4U; ++i) {
            if (cands[i] == nullptr || cands[i][0] == '\0') {
                continue;
            }
            fd = open(cands[i], O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                break;
            }
        }
        if (fd >= 0) {
            char buf[kConfBufCap]{};
            const ssize_t n = ReadConfFdBounded(fd, buf, sizeof(buf));
            close(fd);
            if (n > 0) {
                cfg = ParseDpuAfbcConfBuf(buf, n);
            }
        }
    }
#ifdef DIJUN_HOST_TEST
    const int ov = g_testAfbcOverride.load(std::memory_order_acquire);
    if (ov >= 0) {
        cfg.enabled = (ov != 0);
    }
#endif
    return cfg;
}

uint64_t SelectDpuAfbcModifier(uint32_t width, uint32_t height, uint64_t usage,
                               uint32_t format, const DpuAfbcConfig &cfg)
{
    format = NormalizeLegacyPixelFormat(format);
    // Hard safety rule: ANY CPU read/write or assign-size or explicit no-AFBC hint or 1D/BLOB buffer MUST remain LINEAR (0).
    if ((usage & CPU_ACCESS_MASK) != 0ULL || (usage & USE_ASSIGN_SIZE) != 0ULL ||
        (usage & USE_NO_AFBC_HINT) != 0ULL) {
        return DIJUN_MOD_LINEAR;
    }
    if (format == FMT_BLOB || Is1dYuvStorage(format, height, usage)) {
        return DIJUN_MOD_LINEAR;
    }
    if (width < 16U || height < 16U || width > 16384U || height > 16384U) {
        return DIJUN_MOD_LINEAR;
    }
    // Symmetric VENC AFBC gate (#04.2 / #04.5): VC8000E and CPU RGB->NV12 only consume LINEAR inputs;
    // never emit AFBC (+scramble) when USE_VIDEO_ENCODER is set (even with HW_RENDER|HW_COMPOSER).
    if ((usage & USE_VIDEO_ENCODER) != 0ULL) {
        return DIJUN_MOD_LINEAR;
    }
    // Non-AFBC VPU safety gate: VC8000D/libvpudec writes LINEAR NV12/P010 unless vpu_afbc=1 is explicitly enabled,
    // and VC8000D PPU0 16x16 tiled/AFBC requires 8-pixel aligned dimensions within 8K (non-8-aligned portrait stays LINEAR).
    if ((usage & USE_VIDEO_DECODER) != 0ULL) {
        if (!cfg.vpuAfbcEnabled || (width & 7U) != 0U || (height & 7U) != 0U ||
            width > 8192U || height > 8192U) {
            return DIJUN_MOD_LINEAR;
        }
    }
    const bool isGpuOrVpu = (usage & (USE_MEM_FB | USE_HW_RENDER | USE_VIDEO_DECODER)) != 0ULL;
    const bool isScanout = (usage & (USE_HW_COMPOSER | USE_MEM_FB)) != 0ULL;
    if (!isGpuOrVpu || !isScanout || !cfg.enabled) {
        return DIJUN_MOD_LINEAR;
    }
    if (IsYuv420(format) && ((width | height) & 1U) != 0U) {
        return DIJUN_MOD_LINEAR;
    }
    switch (format) {
        case 12U: // PIXEL_FMT_RGBA_8888 (AB24)
        case 34U: // PIXEL_FMT_RGBA_1010102 (AB30)
            // OS4 mapper.xring.so IP cap table: GPU/DPU disable AFBC_TILED (no SC) and enable 16x16|YTR|SPLIT|SPARSE.
            // SPLIT halves 1440w RDMA SRAM from 96 KB to 48 KB, fitting xring-drm.ko lite 64 KB (0x800*32B) budget.
            return DIJUN_MOD_AFBC_16x16_SPLIT_YTR_SPARSE; // 0x0800000000000071
        case 11U:        // PIXEL_FMT_RGBX_8888 (XB24)
        case 13U:        // PIXEL_FMT_RGB_888 (BG24)
        case 19U:        // PIXEL_FMT_BGRX_8888 (XR24)
        case 20U:        // PIXEL_FMT_BGRA_8888 (AR24)
        case 0x7FFF0001U:// DIJUN_PIXEL_FMT_ARGB_2101010 (AR30)
        case 0x7FFF0002U:// DIJUN_PIXEL_FMT_BGRA_1010102 (AR30)
            return DIJUN_MOD_AFBC_16x16_SPLIT_SPARSE; // 0x0800000000000061
        case 24U:        // PIXEL_FMT_YCBCR_420_SP (NV12 - no YTR!)
        case 35U:        // PIXEL_FMT_YCBCR_P010 (P010 - no YTR!)
            return DIJUN_MOD_AFBC_16x16_SPLIT; // 0x0800000000000021
        default:
            return DIJUN_MOD_LINEAR;
    }
}

// OS4 mapper.xring.so mali_libformat_get_layout + compute_allocation exact AFBC 16x16 byte layout:
// non-TILED aligns width/height to 16px, TILED aligns to 128px; header is always 4K-page aligned (sysconf _SC_PAGESIZE).
bool ComputeAfbc16x16Layout(uint32_t width, uint32_t height, uint32_t format, uint64_t modifier,
                            uint32_t &outStride, uint64_t &outSize, uint32_t &outHeaderBytes)
{
    format = NormalizeLegacyPixelFormat(format);
    const uint64_t dimAlign = ((modifier & DIJUN_MOD_AFBC_FLAG_TILED) != 0ULL) ? 128ULL : 16ULL;
    uint64_t wAligned = 0;
    uint64_t hAligned = 0;
    if (!CheckedAlignUp(static_cast<uint64_t>(width), dimAlign, wAligned) ||
        !CheckedAlignUp(static_cast<uint64_t>(height), dimAlign, hAligned)) {
        return false;
    }
    const uint64_t sbCols = wAligned / 16ULL;
    const uint64_t sbRows = hAligned / 16ULL;
    if (sbCols == 0ULL || sbRows == 0ULL || sbCols > MAX_PIXEL_SIZE / sbRows) {
        return false;
    }
    const uint64_t nSb = sbCols * sbRows;
    uint64_t headerBytes = 0;
    if (nSb > MAX_PIXEL_SIZE / 16ULL ||
        !CheckedAlignUp(nSb * 16ULL, PAGE_SIZE_BYTES, headerBytes) ||
        headerBytes > UINT32_MAX) {
        return false;
    }

    uint64_t payloadBytesPerSb = 0;
    uint64_t strideBytesPerPx = 0;
    switch (format) {
        case 10U: // PIXEL_FMT_ALPHA_8: 1 B/px => 256 B/sb
            payloadBytesPerSb = 256ULL;
            strideBytesPerPx = 1ULL;
            break;
        case 13U: // PIXEL_FMT_RGB_888: 3 B/px => 768 B/sb
            payloadBytesPerSb = 256ULL * 3ULL;
            strideBytesPerPx = 3ULL;
            break;
        case 11U:
        case 12U:
        case 19U:
        case 20U:
        case 34U:
        case 0x7FFF0001U:
        case 0x7FFF0002U:
            payloadBytesPerSb = 256ULL * 4ULL; // 1024 B per 16x16 superblock
            strideBytesPerPx = 4ULL;
            break;
        case 24U: // NV12 8-bit 4:2:0: 1.5 B/px => 384 B/sb
            payloadBytesPerSb = 384ULL;
            strideBytesPerPx = 1ULL;
            break;
        case 35U: // P010 10-bit (16-bit container) 4:2:0: 3 B/px => 768 B/sb
            payloadBytesPerSb = 768ULL;
            strideBytesPerPx = 2ULL;
            break;
        default:
            return false;
    }

    if (nSb > (MAX_PIXEL_SIZE - headerBytes) / payloadBytesPerSb) {
        return false;
    }
    const uint64_t payloadBytes = nSb * payloadBytesPerSb;
    const uint64_t totalAfbcBytes = headerBytes + payloadBytes;
    uint64_t alignedTotal = 0;
    if (!CheckedAlignUp(totalAfbcBytes, PAGE_SIZE_BYTES, alignedTotal) ||
        alignedTotal > MAX_PIXEL_SIZE) {
        return false;
    }
    uint64_t alignedStride = 0;
    const uint64_t strideAlign = IsYuvPlanarOrSemi(format)
        ? static_cast<uint64_t>(StrideAlignForYuv(format))
        : StrideAlignForRgbBpp(static_cast<unsigned>(strideBytesPerPx));
    if (!CheckedAlignUpModulo(wAligned * strideBytesPerPx, strideAlign, alignedStride) ||
        alignedStride > static_cast<uint64_t>(INT32_MAX)) {
        return false;
    }
    outStride = static_cast<uint32_t>(alignedStride);
    outSize = totalAfbcBytes;
    outHeaderBytes = static_cast<uint32_t>(headerBytes);
    return true;
}

enum class DmtaModProbe {
    NONE = 0,
    VALID = 1,
    CORRUPT = 2,
};

DmtaModProbe ProbeDmtaModifierTrailer(int fd, int32_t width, int32_t height, int32_t stride,
                                      int32_t format, int32_t declaredSize, uint64_t &outMod);

bool HasDjmdReserveTag(const BufferHandle &h)
{
    if (h.reserveInts < 3U || h.reserveFds > MAX_RESERVE_FDS || h.reserveInts > MAX_RESERVE_INTS) {
        return false;
    }
    return static_cast<uint32_t>(h.reserve[h.reserveFds]) == DIJUN_BH_RESERVE_MOD_MAGIC;
}

bool ResolveHandleModifier(const BufferHandle &h, uint64_t &outMod)
{
    outMod = DIJUN_MOD_LINEAR;
    if ((h.usage & USE_PROTECTED) != 0ULL) {
        return false;
    }
    if (HasDjmdReserveTag(h)) {
        const uint32_t base = h.reserveFds;
        const uint64_t lo = static_cast<uint32_t>(h.reserve[base + 1U]);
        const uint64_t hi = static_cast<uint32_t>(h.reserve[base + 2U]);
        outMod = lo | (hi << 32U);
        return true;
    }
    if (h.fd >= 0) {
        uint64_t dmtaMod = DIJUN_MOD_LINEAR;
        const DmtaModProbe pr = ProbeDmtaModifierTrailer(
            h.fd, h.width, h.height, h.stride, h.format, h.size, dmtaMod);
        if (pr == DmtaModProbe::VALID) {
            outMod = dmtaMod;
            return true;
        }
        if (pr == DmtaModProbe::CORRUPT) {
            return false;
        }
    }
    return true;
}

uint32_t ExtractHandleSliceHeight(const BufferHandle &h, uint32_t fallbackHeight)
{
    if (h.reserveInts < 5U || h.reserveFds > MAX_RESERVE_FDS || h.reserveInts > MAX_RESERVE_INTS) {
        return fallbackHeight;
    }
    const uint32_t base = h.reserveFds;
    if (static_cast<uint32_t>(h.reserve[base]) != DIJUN_BH_RESERVE_MOD_MAGIC) {
        return fallbackHeight;
    }
    const int32_t rawSh = h.reserve[base + 4U];
    if (rawSh >= static_cast<int32_t>(fallbackHeight) &&
        static_cast<uint32_t>(rawSh) <= fallbackHeight + 128U) {
        return static_cast<uint32_t>(rawSh);
    }
    return fallbackHeight;
}

bool ComputeBufferGeometry(uint32_t width, uint32_t height, uint64_t usage, uint32_t format,
            uint32_t &stride, uint64_t &size)
{
    format = NormalizeLegacyPixelFormat(format);
    if ((usage & USE_PROTECTED) != 0ULL || (usage & ~SUPPORTED_USAGE) != 0ULL) {
        return false;
    }

    // BLOB width is a 1D byte count; non-renderable, with shared metadata tail page for ColorSpace/VPE info.
    if (format == FMT_BLOB) {
        uint64_t alignedSize = 0;
        if (!width || height != 1 || width > MAX_PIXEL_SIZE || (usage & HW_ONLY_MASK)) {
            return false;
        }
        if (!CheckedAlignUp(static_cast<uint64_t>(width), PAGE_SIZE_BYTES, alignedSize) ||
            alignedSize > MAX_PIXEL_SIZE) {
            return false;
        }
        stride = width;
        size = width;
        return true;
    }

    // VPE non-renderable 1D NV12 asset storage (width can exceed 16384 when height == 1).
    if (Is1dYuvStorage(format, height, usage)) {
        uint64_t alignedSize = 0;
        if (!width || width > MAX_PIXEL_SIZE) {
            return false;
        }
        if (!CheckedAlignUp(static_cast<uint64_t>(width), PAGE_SIZE_BYTES, alignedSize) ||
            alignedSize > MAX_PIXEL_SIZE) {
            return false;
        }
        stride = width;
        size = width;
        return true;
    }

    if (!width || !height || width > 16384 || height > 16384) {
        return false;
    }

    if (IsYuvPlanarOrSemi(format)) {
        // R2-Track5: Permit odd logical YUV420/YUV422 sizes (e.g. Douyin XComponent
        // 1627x2892, 1797x3194, 1624x2887): keep BufferHandle.width/height as the exact
        // logical viewport dimensions while rounding backing dimensions up to even
        // before 128B (semi-planar) / 256B (3-plane) stride alignment. Odd YUV420 stays
        // LINEAR in SelectDpuAfbcModifier() and Fail-Closed in composer_vdi DPU scanout.
        const uint64_t allocW = (uint64_t(width) + 1ULL) & ~1ULL;
        const uint64_t allocH = IsYuv420(format)
            ? ((uint64_t(height) + 1ULL) & ~1ULL)
            : uint64_t(height);
        const uint64_t sampleBytes = IsP010(format) ? 2ULL : 1ULL;
        const uint32_t align = StrideAlignForYuv(format);
        uint64_t alignedStride = 0;
        if (!CheckedAlignUp(allocW * sampleBytes, align, alignedStride) ||
            alignedStride > static_cast<uint64_t>(INT32_MAX)) {
            return false;
        }
        stride = static_cast<uint32_t>(alignedStride);
        const uint64_t luma = uint64_t(stride) * allocH;
        const uint64_t chroma = IsYuv420(format)
            ? uint64_t(stride) * (allocH / 2ULL)
            : luma;
        if (luma > MAX_PIXEL_SIZE || chroma > MAX_PIXEL_SIZE - luma) {
            return false;
        }
        uint64_t backingSize = luma + chroma;
        // Cross-track contract with w49b-t2 VC8000D ext_pool & Mali OES non-8/16 height guard:
        // Keep compact plane offset (uv_off = stride * height), while reserving align(allocH, 64)
        // pixel capacity for USE_VIDEO_DECODER so 1080p/4K HEVC/VP9/AV1 zero-copy CTU writes never
        // cross into the trailing 4KB 'DMTA' metadata page, and align(allocH, 16) for odd/non-8-aligned
        // heights (e.g. 1280x534, 1624x2887) to prevent Mali OES GL_OUT_OF_MEMORY (1285).
        uint64_t reserveH = allocH;
        if ((usage & USE_VIDEO_DECODER) != 0ULL) {
            reserveH = AlignUp(allocH, 64ULL);
        } else if ((height & 7U) != 0U || (allocH & 7ULL) != 0ULL) {
            reserveH = AlignUp(allocH, 16ULL);
        }
        if (reserveH > allocH) {
            if (uint64_t(stride) > MAX_PIXEL_SIZE / reserveH) {
                return false;
            }
            const uint64_t padLuma = uint64_t(stride) * reserveH;
            const uint64_t padChroma = IsYuv420(format)
                ? uint64_t(stride) * (reserveH / 2ULL)
                : padLuma;
            if (padChroma > MAX_PIXEL_SIZE - padLuma) {
                return false;
            }
            const uint64_t padTotal = padLuma + padChroma;
            if (padTotal > backingSize) {
                backingSize = padTotal;
            }
        }
        size = backingSize;
        uint64_t alignedTotal = 0;
        return CheckedAlignUp(size, PAGE_SIZE_BYTES, alignedTotal) &&
               alignedTotal <= MAX_PIXEL_SIZE;
    }

    const unsigned bpp = BytesPerPixel(format);
    if (!bpp) {
        return false;
    }

    uint64_t alignedStride = 0;
    if (!CheckedAlignUpModulo(uint64_t(width) * uint64_t(bpp), StrideAlignForRgbBpp(bpp), alignedStride) ||
        alignedStride > static_cast<uint64_t>(INT32_MAX)) {
        return false;
    }
    stride = static_cast<uint32_t>(alignedStride);
    uint64_t backingHeight = 0;
    if (!CheckedAlignUp(uint64_t(height), 4ULL, backingHeight)) {
        return false;
    }
    if (backingHeight > 0ULL && uint64_t(stride) > MAX_PIXEL_SIZE / backingHeight) {
        return false;
    }
    size = static_cast<uint64_t>(stride) * static_cast<uint64_t>(backingHeight);
    uint64_t alignedTotal = 0;
    return CheckedAlignUp(size, PAGE_SIZE_BYTES, alignedTotal) &&
           alignedTotal <= MAX_PIXEL_SIZE;
}

bool LayoutWithModifier(uint32_t width, uint32_t height, uint64_t usage, uint32_t format,
                        uint64_t modifier, uint32_t &stride, uint64_t &size, uint32_t &headerBytes)
{
    format = NormalizeLegacyPixelFormat(format);
    headerBytes = 0U;
    if (modifier == DIJUN_MOD_LINEAR) {
        return Layout(width, height, usage, format, stride, size);
    }
    if ((usage & CPU_ACCESS_MASK) != 0ULL || (usage & USE_ASSIGN_SIZE) != 0ULL ||
        (usage & USE_NO_AFBC_HINT) != 0ULL || (usage & USE_VIDEO_ENCODER) != 0ULL) {
        return false;
    }
    if (modifier != DIJUN_MOD_AFBC_16x16_SPLIT_YTR &&
        modifier != DIJUN_MOD_AFBC_16x16_SPLIT &&
        modifier != DIJUN_MOD_AFBC_16x16_SPLIT_YTR_SPARSE &&
        modifier != DIJUN_MOD_AFBC_16x16_SPLIT_SPARSE &&
        modifier != DIJUN_MOD_AFBC_16x16_TILED_YTR &&
        modifier != DIJUN_MOD_AFBC_16x16_TILED) {
        return false;
    }
    if (IsYuvPlanarOrSemi(format) &&
        modifier != DIJUN_MOD_AFBC_16x16_SPLIT &&
        modifier != DIJUN_MOD_AFBC_16x16_TILED) {
        return false; // YUV strictly forbids YTR / SPARSE / SC
    }
    if (IsYuv420(format) && ((width | height) & 1U) != 0U) {
        return false; // Odd YUV420 dimensions must stay LINEAR (never AFBC)
    }
    uint32_t linStride = 0;
    uint64_t linSize = 0;
    if (!ComputeBufferGeometry(width, height, usage, format, linStride, linSize)) {
        return false;
    }
    return ComputeAfbc16x16Layout(width, height, format, modifier, stride, size, headerBytes);
}

bool ValidateLinearImportLayout(const BufferHandle &h, uint64_t &compactPixelsOut)
{
    if (h.width <= 0 || h.height <= 0 || h.stride <= 0 || h.size <= 0) {
        return false;
    }
    const uint32_t width = static_cast<uint32_t>(h.width);
    const uint32_t height = static_cast<uint32_t>(h.height);
    const uint32_t fmt = NormalizeLegacyPixelFormat(static_cast<uint32_t>(h.format));
    uint32_t allocStride = 0;
    uint64_t allocSize = 0;
    if (!ComputeBufferGeometry(width, height, h.usage, fmt, allocStride, allocSize)) {
        return false;
    }
    if (fmt != FMT_BLOB && !Is1dYuvStorage(fmt, height, h.usage) && IsYuvPlanarOrSemi(fmt)) {
        const uint64_t evenW = (static_cast<uint64_t>(width) + 1ULL) & ~1ULL;
        const uint64_t minStride = evenW * (IsP010(fmt) ? 2ULL : 1ULL);
        const uint64_t rawStride = static_cast<uint64_t>(h.stride);
        if (rawStride < minStride || rawStride > static_cast<uint64_t>(INT32_MAX)) {
            return false;
        }
        if ((IsPlanar420(fmt) || IsPlanar422(fmt)) && (rawStride & 1ULL) != 0ULL) {
            return false;
        }
        if (rawStride > MAX_PIXEL_SIZE / static_cast<uint64_t>(height)) {
            return false;
        }
        const uint64_t luma = rawStride * static_cast<uint64_t>(height);
        const uint64_t chromaRows = IsYuv420(fmt)
            ? static_cast<uint64_t>((height + 1U) / 2U)
            : static_cast<uint64_t>(height);
        if (chromaRows > 0ULL && rawStride > MAX_PIXEL_SIZE / chromaRows) {
            return false;
        }
        const uint64_t chroma = rawStride * chromaRows;
        if (luma > MAX_PIXEL_SIZE || chroma > MAX_PIXEL_SIZE - luma) {
            return false;
        }
        const uint64_t compactPixels = luma + chroma;
        const uint64_t rawSize = static_cast<uint64_t>(h.size);
        if (rawSize < compactPixels || rawSize > MAX_SIZE) {
            return false;
        }
        compactPixelsOut = compactPixels;
        return true;
    }
    if (static_cast<uint32_t>(h.stride) != allocStride ||
        static_cast<uint64_t>(h.size) < allocSize ||
        static_cast<uint64_t>(h.size) > MAX_SIZE) {
        return false;
    }
    compactPixelsOut = allocSize;
    return true;
}

bool ValidWithModifier(const BufferHandle &h, uint64_t &outMod,
                       uint64_t *outPixels = nullptr, uint32_t *outHeaderBytes = nullptr)
{
    outMod = DIJUN_MOD_LINEAR;
    if (outPixels) {
        *outPixels = 0;
    }
    if (outHeaderBytes) {
        *outHeaderBytes = 0;
    }
    if ((h.usage & USE_PROTECTED) != 0ULL) {
        return false;
    }
    if (h.fd < 0 || h.reserveFds != 0 || h.reserveInts > MAX_RESERVE_INTS ||
        (h.reserveInts != 0U && h.reserveInts < 3U) ||
        h.width <= 0 || h.height <= 0 || h.stride <= 0 || h.size <= 0) {
        return false;
    }
    uint64_t mod = DIJUN_MOD_LINEAR;
    if (!ResolveHandleModifier(h, mod)) {
        return false;
    }
    if (mod == DIJUN_MOD_LINEAR) {
        uint64_t compactPixels = 0;
        if (!ValidateLinearImportLayout(h, compactPixels)) {
            return false;
        }
        outMod = mod;
        if (outPixels) {
            *outPixels = compactPixels;
        }
        return true;
    }
    uint32_t stride = 0;
    uint64_t size = 0;
    uint32_t headerBytes = 0;
    if (!LayoutWithModifier(static_cast<uint32_t>(h.width), static_cast<uint32_t>(h.height),
                            h.usage, static_cast<uint32_t>(h.format), mod, stride, size, headerBytes) ||
        static_cast<uint32_t>(h.stride) != stride ||
        static_cast<uint64_t>(h.size) < size ||
        static_cast<uint64_t>(h.size) > MAX_SIZE) {
        return false;
    }
    outMod = mod;
    if (outPixels) {
        *outPixels = size;
    }
    if (outHeaderBytes) {
        *outHeaderBytes = headerBytes;
    }
    return true;
}

bool Valid(const BufferHandle &h)
{
    uint64_t mod = DIJUN_MOD_LINEAR;
    return ValidWithModifier(h, mod);
}

inline bool IsNullRef(const void *p)
{
    // Defeat optimizer nonnull folding so raw vtable callers passing NULL fail closed.
    __asm__("" : "+r"(p));
    return p == nullptr;
}

bool IsOpenFd(int fd)
{
    return fd >= 0 && fcntl(fd, F_GETFD) >= 0;
}

int DupFdCloexec(int srcFd, int &errOut)
{
    errOut = 0;
    if (srcFd < 0) {
        errOut = EBADF;
        return -1;
    }
    for (int attempt = 0; attempt < 16; ++attempt) {
        const int dupFd = fcntl(srcFd, F_DUPFD_CLOEXEC, 0);
        if (dupFd >= 0) {
            return dupFd;
        }
        errOut = errno;
        if (errOut != EINTR) {
            break;
        }
    }
    return -1;
}

int32_t DupErrorToDispCode(int err)
{
    if (err == EBADF || err == EINVAL) {
        return INVALID;
    }
    if (err == EMFILE || err == ENFILE || err == ENOMEM) {
        return NOMEM;
    }
    return FAIL;
}

bool CollidesPendingSourceFd(int dupFd, const int32_t *srcFds, uint32_t startIdx, uint32_t count)
{
    for (uint32_t k = startIdx; k < count; ++k) {
        if (dupFd == srcFds[k]) {
            return true;
        }
    }
    return false;
}

uint64_t ExtractModifierFromInts(const int32_t *ints, uint32_t reserveInts)
{
    if (reserveInts < 3U || reserveInts > MAX_RESERVE_INTS) {
        return DIJUN_MOD_LINEAR;
    }
    if (static_cast<uint32_t>(ints[0]) != DIJUN_BH_RESERVE_MOD_MAGIC) {
        return DIJUN_MOD_LINEAR;
    }
    const uint64_t lo = static_cast<uint32_t>(ints[1]);
    const uint64_t hi = static_cast<uint32_t>(ints[2]);
    return lo | (hi << 32U);
}

bool ValidHandleGeometrySnapshot(int32_t widthIn, int32_t heightIn, int32_t strideIn,
                                 int32_t sizeIn, int32_t formatIn, uint64_t usage,
                                 uint64_t mod, bool allowUnknownFormat)
{
    if (widthIn <= 0 || heightIn <= 0 || strideIn <= 0 || sizeIn <= 0 ||
        formatIn < 0 || static_cast<uint64_t>(sizeIn) > MAX_SIZE) {
        return false;
    }
    const uint32_t width = static_cast<uint32_t>(widthIn);
    const uint32_t height = static_cast<uint32_t>(heightIn);
    const uint32_t fmt = NormalizeLegacyPixelFormat(static_cast<uint32_t>(formatIn));
    if (mod != DIJUN_MOD_LINEAR) {
        uint32_t afbcStride = 0;
        uint64_t afbcSize = 0;
        uint32_t headerBytes = 0;
        return LayoutWithModifier(width, height, usage, fmt, mod,
                                  afbcStride, afbcSize, headerBytes) &&
               static_cast<uint32_t>(strideIn) == afbcStride &&
               static_cast<uint64_t>(sizeIn) >= afbcSize &&
               static_cast<uint64_t>(sizeIn) <= MAX_SIZE;
    }

    const uint64_t rawW = static_cast<uint64_t>(width);
    const uint64_t rawH = static_cast<uint64_t>(height);
    const uint64_t rawStride = static_cast<uint64_t>(strideIn);
    const uint64_t rawSize = static_cast<uint64_t>(sizeIn);
    // Reject overflowing or under-sized linear stride * height (subsumes size < stride).
    if (rawStride > rawSize / rawH) {
        return false;
    }
    if (fmt == FMT_BLOB) {
        return rawH == 1ULL && rawStride >= rawW && (usage & HW_ONLY_MASK) == 0ULL;
    }
    if (Is1dYuvStorage(fmt, height, usage)) {
        return rawStride >= rawW;
    }
    if (IsYuvPlanarOrSemi(fmt)) {
        if (width > 16384U || height > 16384U) {
            return false;
        }
        const uint64_t evenW = (rawW + 1ULL) & ~1ULL;
        const uint64_t minStride = evenW * (IsP010(fmt) ? 2ULL : 1ULL);
        if (rawStride < minStride) {
            return false;
        }
        if ((IsPlanar420(fmt) || IsPlanar422(fmt)) && (rawStride & 1ULL) != 0ULL) {
            return false;
        }
        const uint64_t luma = rawStride * rawH;
        const uint64_t chromaRows = IsYuv420(fmt) ? ((rawH + 1ULL) / 2ULL) : rawH;
        return chromaRows == 0ULL || rawStride <= (rawSize - luma) / chromaRows;
    }
    const unsigned bpp = BytesPerPixel(fmt);
    if (bpp != 0U) {
        // Accept valid external padded linear RGB strides (>= width * bpp) and exact
        // compact row heights (no mandatory 4-row backing pad) since ReAllocMem and
        // CloneDmaBufferHandle never map or read source pixel bytes.
        return width <= 16384U && height <= 16384U &&
               rawW <= rawStride / static_cast<uint64_t>(bpp);
    }
    if (!allowUnknownFormat) {
        return false;
    }
    // Permit unknown/external non-negative PixelFormat (e.g. PIXEL_FMT_CLUT8 = 0) in
    // CloneDmaBufferHandle while still capping width to sub-byte 1-bpp maximum.
    return rawW <= rawStride * 8ULL;
}

bool ValidHandleLayoutForReAlloc(const BufferHandle &h)
{
    if (h.fd < 0 || h.reserveFds > MAX_RESERVE_FDS || h.reserveInts > MAX_RESERVE_INTS) {
        return false;
    }
    uint64_t mod = DIJUN_MOD_LINEAR;
    if (!ResolveHandleModifier(h, mod)) {
        return false;
    }
    if (!ValidHandleGeometrySnapshot(h.width, h.height, h.stride, h.size, h.format,
                                     h.usage, mod, false)) {
        return false;
    }
    if (!IsOpenFd(h.fd)) {
        return false;
    }
    for (uint32_t i = 0; i < h.reserveFds; ++i) {
        if (!IsOpenFd(h.reserve[i])) {
            return false;
        }
    }
    return true;
}

int32_t SyncFdRaw(int fd, uint64_t flags, int &errOut)
{
    dma_buf_sync sync{flags};
    int rc = 0;
    errOut = 0;
    for (int attempt = 0; attempt < 64; ++attempt) {
        rc = ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync);
        if (rc == 0) {
            return OK;
        }
        errOut = errno;
        if (errOut != EINTR && errOut != EAGAIN) {
            break;
        }
    }
    return FAIL;
}

int32_t SyncFd(int fd, uint64_t flags)
{
    int unusedErr = 0;
    return SyncFdRaw(fd, flags, unusedErr);
}

int32_t Sync(const BufferHandle &h, uint64_t flags)
{
    if ((h.usage & USE_PROTECTED) != 0ULL) {
        errno = EPERM;
        return -EPERM;
    }
    if (!Valid(h)) {
        return INVALID;
    }
    return SyncFd(h.fd, flags);
}

// Expanded shared tail-page Metadata with seqlock generation counter.
// Supports >= 24 keys (32 slots) and single value up to 2048 bytes in a 4096-byte page.
constexpr uint32_t META_MAGIC = 0x444D5441; // 'DMTA'
constexpr uint32_t META_VERSION = 4;
constexpr uint32_t META_FLAG_CACHED_HEAP = 1U << 0;
constexpr uint32_t META_FLAG_HAS_MOD_TRAILER = 1U << 1;
constexpr uint32_t DMTA_MOD_TRAILER_MAGIC = 0x444D544DU; // 'DMTM'
constexpr uint32_t DMTA_MOD_TRAILER_VERSION = 1U;
constexpr size_t DMTA_MOD_TRAILER_SIZE = 64U;
constexpr uint32_t DMTA_MOD_FLAG_SCRAMBLE = 1U << 0;
constexpr uint32_t DMTA_MOD_FLAG_CACHED_HEAP = 1U << 1;
constexpr uint32_t META_CROP_KEY = 7;
constexpr uint32_t META_ALPHA_KEY = 12;
constexpr uint32_t META_COLORSPACE_INFO_KEY = 1;
constexpr uint32_t META_KEY_DIJUN_SLICE_H = 0x444A5348U; // 'DJSH'
constexpr uint32_t MAX_META_KEY_ID = 0x7FFFU;
constexpr uint32_t MAX_META_KEYS = 32;
constexpr size_t MAX_META_VALUE_SIZE = 3296; /* 0xCE0: aligned with GrallocAttrBufferMgr & < META_ARENA_SIZE (3680) */

constexpr uint32_t META_ENTRY_ACTIVE = 1U;
constexpr uint32_t META_ENTRY_TOMBSTONE = 2U;

struct MetadataEntry {
    uint32_t key;
    uint16_t offset;
    uint16_t length;
    uint32_t flags; // 1 = active, 2 = explicitly erased tombstone
};
static_assert(sizeof(MetadataEntry) == 12, "MetadataEntry must be 12 bytes");

constexpr size_t META_HEADER_AND_TABLE_SIZE = 32U + MAX_META_KEYS * sizeof(MetadataEntry);
constexpr size_t META_ARENA_SIZE = PAGE_SIZE_BYTES - META_HEADER_AND_TABLE_SIZE; // 3680 B
static_assert(META_ARENA_SIZE >= MAX_META_VALUE_SIZE,
              "Metadata arena must accommodate a 2048-byte value");

struct MetadataPage {
    uint32_t magic;
    uint32_t version;
    uint32_t writeLock;
    uint32_t seq;       // Even = consistent, odd = write in progress
    uint32_t count;     // Active entries in [0..MAX_META_KEYS]
    uint32_t arenaUsed; // Bytes used in arena in [0..META_ARENA_SIZE]
    uint32_t reserved0; // Bit 0 = META_FLAG_CACHED_HEAP
    uint32_t reserved1;
    MetadataEntry entries[MAX_META_KEYS];
    uint8_t arena[META_ARENA_SIZE];
};
static_assert(sizeof(MetadataPage) == PAGE_SIZE_BYTES, "MetadataPage must be 4096 bytes");

struct DmtaModifierTrailer {
    uint32_t magic;           // 'DMTM'
    uint32_t version;         // 1
    uint32_t modLo;
    uint32_t modHi;
    uint32_t afbcHeaderBytes;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;          // Normalized OHOS pixel format
    uint32_t totalSize;       // Total DMA-BUF size including trailing 4KB DMTA page
    uint32_t flags;           // Bit 0 = scramble enabled, bit 1 = cached heap
    uint32_t usageLo;
    uint32_t usageHi;
    uint32_t reserved0;
    uint32_t reserved1;
    uint32_t crc32;           // CRC32-IEEE over bytes [0..59]
};
static_assert(sizeof(DmtaModifierTrailer) == DMTA_MOD_TRAILER_SIZE,
              "DmtaModifierTrailer must be 64 bytes");
constexpr size_t META_ARENA_WITH_TRAILER_SIZE = META_ARENA_SIZE - DMTA_MOD_TRAILER_SIZE; // 3616 B
static_assert(META_ARENA_WITH_TRAILER_SIZE >= MAX_META_VALUE_SIZE,
              "Metadata arena with modifier trailer must fit MAX_META_VALUE_SIZE");
constexpr size_t DMTA_MOD_TRAILER_OFFSET = PAGE_SIZE_BYTES - DMTA_MOD_TRAILER_SIZE; // 4032 B

uint32_t Crc32Ieee(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (unsigned b = 0; b < 8U; ++b) {
            const uint32_t mask = (crc & 1U) ? 0xEDB88320U : 0U;
            crc = (crc >> 1U) ^ mask;
        }
    }
    return ~crc;
}

size_t EffectiveArenaSize(const MetadataPage *page)
{
    const uint32_t r0 = __atomic_load_n(&page->reserved0, __ATOMIC_ACQUIRE);
    return ((r0 & META_FLAG_HAS_MOD_TRAILER) != 0U) ? META_ARENA_WITH_TRAILER_SIZE : META_ARENA_SIZE;
}

DmtaModProbe ProbeDmtaModifierTrailer(int fd, int32_t width, int32_t height, int32_t stride,
                                      int32_t format, int32_t declaredSize, uint64_t &outMod)
{
    outMod = DIJUN_MOD_LINEAR;
    if (fd < 0 || width <= 0 || height <= 0 || stride <= 0 || format < 0 || declaredSize < 0) {
        return DmtaModProbe::NONE;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(PAGE_SIZE_BYTES * 2ULL)) {
        return DmtaModProbe::NONE;
    }
    const uint64_t statBytes = static_cast<uint64_t>(st.st_size);
    const uint64_t probeSize = (declaredSize > 0) ? static_cast<uint64_t>(declaredSize) : statBytes;
    if (probeSize < PAGE_SIZE_BYTES * 2ULL || (probeSize & (PAGE_SIZE_BYTES - 1ULL)) != 0ULL ||
        probeSize > statBytes || probeSize > MAX_SIZE) {
        return DmtaModProbe::NONE;
    }
    void *mp = mmap(nullptr, PAGE_SIZE_BYTES, PROT_READ, MAP_SHARED, fd,
                    static_cast<off_t>(probeSize - PAGE_SIZE_BYTES));
    if (mp == MAP_FAILED) {
        return DmtaModProbe::NONE;
    }
    const auto *page = static_cast<const MetadataPage *>(mp);
    const uint32_t magic = __atomic_load_n(&page->magic, __ATOMIC_ACQUIRE);
    const uint32_t ver = __atomic_load_n(&page->version, __ATOMIC_ACQUIRE);
    const uint32_t res0 = __atomic_load_n(&page->reserved0, __ATOMIC_ACQUIRE);
    if (magic != META_MAGIC || ver != META_VERSION || (res0 & META_FLAG_HAS_MOD_TRAILER) == 0U) {
        munmap(mp, PAGE_SIZE_BYTES);
        return DmtaModProbe::NONE;
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    uint8_t raw[DMTA_MOD_TRAILER_SIZE]{};
    AtomicCopyFromShared(raw, static_cast<const uint8_t *>(mp) + DMTA_MOD_TRAILER_OFFSET,
                         DMTA_MOD_TRAILER_SIZE);
    munmap(mp, PAGE_SIZE_BYTES);

    DmtaModifierTrailer t{};
    memcpy(&t, raw, sizeof(t));
    if (t.magic != DMTA_MOD_TRAILER_MAGIC || t.version != DMTA_MOD_TRAILER_VERSION ||
        Crc32Ieee(raw, sizeof(t) - sizeof(t.crc32)) != t.crc32) {
        return DmtaModProbe::CORRUPT;
    }
    if (t.width != static_cast<uint32_t>(width) ||
        t.height != static_cast<uint32_t>(height) ||
        t.stride != static_cast<uint32_t>(stride) ||
        NormalizeLegacyPixelFormat(t.format) != NormalizeLegacyPixelFormat(static_cast<uint32_t>(format)) ||
        static_cast<uint64_t>(t.totalSize) != probeSize) {
        return DmtaModProbe::CORRUPT;
    }
    const uint64_t cand = static_cast<uint64_t>(t.modLo) | (static_cast<uint64_t>(t.modHi) << 32U);
    if (cand == DIJUN_MOD_LINEAR) {
        return DmtaModProbe::CORRUPT;
    }
    outMod = cand;
    return DmtaModProbe::VALID;
}

bool KnownMetadata(uint32_t key)
{
    return key >= 1U && key <= MAX_META_KEY_ID;
}

bool SynthesizeDefaultMetadata(const BufferHandle &h, uint32_t key,
                               uint8_t outBuf[MAX_META_VALUE_SIZE], uint16_t &outLen)
{
    const uint32_t fmt = NormalizeLegacyPixelFormat(static_cast<uint32_t>(h.format));
    if (fmt == FMT_BLOB || Is1dYuvStorage(fmt, static_cast<uint32_t>(h.height), h.usage)) {
        return false;
    }
    const bool isP010 = IsP010(fmt);
    const bool isYuv = IsYuvPlanarOrSemi(fmt);
    switch (key) {
        case META_COLORSPACE_INFO_KEY: {
            uint32_t csInfo[4]{};
            if (isP010) {
                // Cross-track contract: P010 defaults to CM_BT2020_HLG_LIMIT
                csInfo[0] = 9U; // BT.2020 primaries
                csInfo[1] = 5U; // TRANSFUNC_HLG
                csInfo[2] = 9U; // MATRIX_BT2020
                csInfo[3] = 2U; // RANGE_LIMITED
            } else if (isYuv) {
                csInfo[0] = 1U; // COLORPRIMARIES_BT709
                csInfo[1] = 1U; // TRANSFUNC_BT709
                csInfo[2] = 1U; // MATRIX_BT709
                csInfo[3] = 2U; // RANGE_LIMITED
            } else {
                csInfo[0] = 1U; // COLORPRIMARIES_SRGB
                csInfo[1] = 2U; // TRANSFUNC_SRGB
                csInfo[2] = 3U; // MATRIX_BT601_N
                csInfo[3] = 1U; // RANGE_FULL
            }
            memcpy(outBuf, csInfo, sizeof(csInfo));
            outLen = static_cast<uint16_t>(sizeof(csInfo));
            return true;
        }
        case 2U: {
            const uint32_t csType = isP010
                ? 0x00440504U // CM_BT2020_HLG_LIMIT
                : (isYuv
                    ? ((1U) | (1U << 8) | (1U << 16) | (2U << 21))
                    : ((1U) | (2U << 8) | (3U << 16) | (1U << 21)));
            memcpy(outBuf, &csType, sizeof(csType));
            outLen = static_cast<uint16_t>(sizeof(csType));
            return true;
        }
        case 3U:
        case 6U: {
            const uint32_t zeroVal = 0U;
            memcpy(outBuf, &zeroVal, sizeof(zeroVal));
            outLen = static_cast<uint16_t>(sizeof(zeroVal));
            return true;
        }
        case META_CROP_KEY: {
            const uint32_t rect[4] = {
                0U, 0U,
                static_cast<uint32_t>(h.width),
                static_cast<uint32_t>(h.height),
            };
            memcpy(outBuf, rect, sizeof(rect));
            outLen = static_cast<uint16_t>(sizeof(rect));
            return true;
        }
        default:
            return false;
    }
}

bool ValidMetadata(const BufferHandle &h, uint32_t key, const std::vector<uint8_t> &value)
{
    const size_t size = value.size();
    if (size > MAX_META_VALUE_SIZE) {
        return false;
    }
    switch (key) {
        case META_COLORSPACE_INFO_KEY: // ATTRKEY_COLORSPACE_INFO: CM_ColorSpaceInfo (16B) or compact 4B CM_ColorSpaceType
            return size == 16 || size == 4;
        case 2:  // ATTRKEY_COLORSPACE_TYPE
        case 8:  // ATTRKEY_EXPECT_FPS
        case 9:  // ATTRKEY_DATA_ACCESS
        case 10: // ATTRKEY_REQUEST_ACCESS_TYPE
        case 11: // ATTRKEY_ACCESS_TYPE
            return size == 4;
        case 3:  // ATTRKEY_HDR_METADATA_TYPE: 4B enum or 1B compact byte enum
            return size == 4 || size == 1;
        case 4:  // ATTRKEY_HDR_STATIC_METADATA (may be empty on HLG/HDR Vivid streams via VpeUtils)
        case 5:  // ATTRKEY_HDR_DYNAMIC_METADATA (may be empty on SDR/HLG streams via VpeUtils)
            return true;
        case 6:  // ATTRKEY_HDR_PROCESSED (1B/4B), DMTA_KEY_DYN_HDR_RPU (>= 8B), or empty clear (0B)
            return size == 0 || size == 1 || size == 4 || (size >= 8 && size <= MAX_META_VALUE_SIZE);
        case META_ALPHA_KEY: { // ATTRKEY_FORCE_GLOBAL_ALPHA
            if (size != 4) {
                return false;
            }
            int32_t alpha = 0;
            memcpy(&alpha, value.data(), sizeof(alpha));
            return alpha >= -1 && alpha <= 255;
        }
        case META_CROP_KEY: { // ATTRKEY_CROP_REGION
            if (size != 16) {
                return false;
            }
            uint32_t rect[4]{};
            memcpy(rect, value.data(), sizeof(rect));
            if (rect[0] == 0U && rect[1] == 0U && rect[2] == 0U && rect[3] == 0U) {
                return true; // Explicit zero-rect crop reset
            }
            if (h.width <= 0 || h.height <= 0 || rect[2] == 0U || rect[3] == 0U ||
                rect[0] > 16384U || rect[1] > 16384U || rect[2] > 16384U || rect[3] > 16384U) {
                return false;
            }
            // Full-frame origin-zero crop copied across rotated/thumbnail buffers (VpeUtils::CopySurfaceBufferInfo)
            // is accepted and safely clamped to target dimensions in SetMetadata().
            if (rect[0] == 0U && rect[1] == 0U) {
                return true;
            }
            return uint64_t(rect[0]) + rect[2] <= static_cast<uint32_t>(h.width) &&
                   uint64_t(rect[1]) + rect[3] <= static_cast<uint32_t>(h.height);
        }
        default:
            // General variable-length metadata keys (key >= 13): allow empty payload clear semantics
            return true;
    }
}

bool HasTailMetadataPage(const BufferHandle &h)
{
    if ((h.usage & USE_PROTECTED) != 0ULL) {
        return false;
    }
    uint64_t mod = DIJUN_MOD_LINEAR;
    uint64_t pixels = 0;
    uint32_t headerBytes = 0;
    if (!ValidWithModifier(h, mod, &pixels, &headerBytes)) {
        return false;
    }
    const uint32_t fmt = NormalizeLegacyPixelFormat(static_cast<uint32_t>(h.format));
    const uint64_t minExtra =
        (mod != DIJUN_MOD_LINEAR && !IsYuvPlanarOrSemi(fmt) && headerBytes > 0U)
            ? (2ULL * PAGE_SIZE_BYTES)
            : PAGE_SIZE_BYTES;
    uint64_t alignedPixels = 0;
    if (!CheckedAlignUp(pixels, PAGE_SIZE_BYTES, alignedPixels) ||
        alignedPixels > MAX_SIZE - minExtra) {
        return false;
    }
    const uint64_t minWithTail = alignedPixels + minExtra;
    return static_cast<uint64_t>(h.size) >= minWithTail &&
           (static_cast<uint64_t>(h.size) % PAGE_SIZE_BYTES) == 0;
}

class TailPageMapping {
public:
    MetadataPage *page = nullptr;
    bool writable = false;
    bool locked = false;

    TailPageMapping(const TailPageMapping &) = delete;
    TailPageMapping &operator=(const TailPageMapping &) = delete;
    TailPageMapping(TailPageMapping &&) = delete;
    TailPageMapping &operator=(TailPageMapping &&) = delete;

    TailPageMapping(const BufferHandle &h, bool writeAccess)
    {
        if (!HasTailMetadataPage(h)) {
            return;
        }
        const int prot = writeAccess ? (PROT_READ | PROT_WRITE) : PROT_READ;
        void *p = mmap(nullptr, PAGE_SIZE_BYTES, prot, MAP_SHARED, h.fd,
                       static_cast<off_t>(static_cast<uint64_t>(h.size) - PAGE_SIZE_BYTES));
        if (p == MAP_FAILED) {
            return;
        }
        page = static_cast<MetadataPage *>(p);
        writable = writeAccess;
        if (__atomic_load_n(&page->magic, __ATOMIC_ACQUIRE) != META_MAGIC ||
            __atomic_load_n(&page->version, __ATOMIC_ACQUIRE) != META_VERSION) {
            return;
        }
        if (writeAccess) {
            for (int i = 0; i < 768; ++i) {
                uint32_t expected = 0;
                if (__atomic_compare_exchange_n(&page->writeLock, &expected, 1U, false,
                                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    locked = true;
                    break;
                }
                if (i < 512) {
                    sched_yield();
                } else {
                    const struct timespec ts{0, 100000L};
                    nanosleep(&ts, nullptr);
                }
            }
        }
    }

    ~TailPageMapping()
    {
        if (locked && page != nullptr) {
            __atomic_store_n(&page->writeLock, 0U, __ATOMIC_RELEASE);
        }
        if (page) {
            munmap(page, PAGE_SIZE_BYTES);
        }
    }

    bool HeaderValid() const
    {
        return page != nullptr &&
               __atomic_load_n(&page->magic, __ATOMIC_ACQUIRE) == META_MAGIC &&
               __atomic_load_n(&page->version, __ATOMIC_ACQUIRE) == META_VERSION;
    }
};

static_assert(!std::is_copy_constructible<TailPageMapping>::value,
              "TailPageMapping must not be copy constructible");
static_assert(!std::is_copy_assignable<TailPageMapping>::value,
              "TailPageMapping must not be copy assignable");
static_assert(!std::is_move_constructible<TailPageMapping>::value,
              "TailPageMapping must not be move constructible");
static_assert(!std::is_move_assignable<TailPageMapping>::value,
              "TailPageMapping must not be move assignable");

inline void MetadataReadBackoff(int retry)
{
    if (retry < 512) {
        sched_yield();
    } else {
        const struct timespec ts{0, 50000L};
        nanosleep(&ts, nullptr);
    }
}

bool IsBackedByCachedHeap(const BufferHandle &h)
{
    if (!HasTailMetadataPage(h)) {
        return false;
    }
    TailPageMapping m(h, false);
    if (!m.HeaderValid()) {
        return false;
    }
    return (__atomic_load_n(&m.page->reserved0, __ATOMIC_ACQUIRE) & META_FLAG_CACHED_HEAP) != 0U;
}

void CompactArena(MetadataPage *page)
{
    uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
    if (c > MAX_META_KEYS) {
        c = MAX_META_KEYS;
    }
    const size_t arenaCap = EffectiveArenaSize(page);
    uint8_t scratch[META_ARENA_SIZE]{};
    uint32_t newUsed = 0;
    for (uint32_t i = 0; i < c; ++i) {
        MetadataEntry &e = page->entries[i];
        const uint32_t ef = __atomic_load_n(&e.flags, __ATOMIC_RELAXED);
        const uint16_t eo = __atomic_load_n(&e.offset, __ATOMIC_RELAXED);
        const uint16_t el = __atomic_load_n(&e.length, __ATOMIC_RELAXED);
        if (ef == META_ENTRY_TOMBSTONE) {
            __atomic_store_n(&e.offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&e.length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            continue;
        }
        if (ef == META_ENTRY_ACTIVE && el == 0) {
            __atomic_store_n(&e.offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            continue;
        }
        if (ef != META_ENTRY_ACTIVE || el > MAX_META_VALUE_SIZE ||
            uint32_t(eo) + el > arenaCap ||
            newUsed + el > arenaCap) {
            __atomic_store_n(&e.flags, 0U, __ATOMIC_RELAXED);
            __atomic_store_n(&e.offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&e.length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            continue;
        }
        AtomicCopyFromShared(scratch + newUsed, page->arena + eo, el);
        __atomic_store_n(&e.offset, static_cast<uint16_t>(newUsed), __ATOMIC_RELAXED);
        newUsed += el;
    }
    const uint32_t prevUsedRaw = __atomic_load_n(&page->arenaUsed, __ATOMIC_RELAXED);
    const uint32_t prevUsed = (prevUsedRaw > arenaCap) ? static_cast<uint32_t>(arenaCap) : prevUsedRaw;
    const uint32_t copySpan = (prevUsed > newUsed) ? prevUsed : newUsed;
    if (copySpan > 0U) {
        AtomicCopyToShared(page->arena, scratch, copySpan);
    }
    __atomic_store_n(&page->arenaUsed, newUsed, __ATOMIC_RELAXED);
}

void LogHeapOpenError(const char *path, int openError)
{
    struct stat st {};
    const int statResult = stat(path, &st);
    const int statError = statResult ? errno : 0;
    char context[160]{};
    const ssize_t contextLength = getxattr(path, "security.selinux", context, sizeof(context) - 1);
    const int contextError = contextLength < 0 ? errno : 0;
    DijunLog("AllocMem heap open path=%s errno=%d stat=%d stat_errno=%d uid=%u gid=%u mode=%o context=%s context_errno=%d",
             path, openError, statResult, statError,
             static_cast<unsigned>(st.st_uid), static_cast<unsigned>(st.st_gid),
             static_cast<unsigned>(st.st_mode & 07777), context, contextError);
}

class LinearBuffer final : public IDisplayBufferVdi {
public:
    LinearBuffer *regNext = nullptr;

    static int32_t AllocFromHeap(bool wantUncached, uint64_t allocSize, const AllocInfo &info,
                                 const char *&actualHeap, bool &fallbackUsed, int &outFd)
    {
        actualHeap = wantUncached ? HEAP_UNCACHED : HEAP_SYSTEM;
        fallbackUsed = false;
        outFd = -1;

        int heap = open(actualHeap, O_RDONLY | O_CLOEXEC);
        int openErr = (heap < 0) ? errno : 0;
        if (heap < 0 && wantUncached && (openErr == ENOENT || openErr == EACCES)) {
            fallbackUsed = true;
            const uint64_t fbCount = dijun_buf_log::FallbackCount().fetch_add(1, std::memory_order_relaxed) + 1ULL;
            DijunLog("AllocMem heap_fallback=1 reason=%s errno=%d requested=%s actual=%s fallback_count=%llu",
                     (openErr == ENOENT) ? "ENOENT" : "EACCES", openErr,
                     HEAP_UNCACHED, HEAP_SYSTEM, static_cast<unsigned long long>(fbCount));
            actualHeap = HEAP_SYSTEM;
            heap = open(actualHeap, O_RDONLY | O_CLOEXEC);
            openErr = (heap < 0) ? errno : 0;
        }
        if (heap < 0) {
            LogHeapOpenError(actualHeap, openErr);
            return FAIL;
        }

        dma_heap_allocation_data request{};
        request.len = allocSize;
        request.fd_flags = O_RDWR | O_CLOEXEC;
        const int rc = ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &request);
        const int allocError = errno;
        close(heap);
        if (rc) {
            DijunLog("AllocMem heap ioctl errno=%d heap=%s w=%u h=%u format=%u size=%llu usage=0x%llx",
                     allocError, actualHeap, info.width, info.height, info.format,
                     static_cast<unsigned long long>(allocSize),
                     static_cast<unsigned long long>(info.usage));
            return FAIL;
        }
        outFd = static_cast<int>(request.fd);
        return OK;
    }

    static bool InitAfbcHeaders(int dmaFd, uint32_t headerBytes, uint64_t numSuperblocks,
                                uint64_t afbcTotalBytes, bool needCpuSync)
    {
        if (dmaFd < 0 || headerBytes == 0U || numSuperblocks == 0ULL ||
            numSuperblocks > static_cast<uint64_t>(headerBytes) / 16ULL ||
            afbcTotalBytes == 0ULL || (afbcTotalBytes % PAGE_SIZE_BYTES) != 0ULL ||
            afbcTotalBytes > UINT32_MAX) {
            return false;
        }
        void *hdrPtr = mmap(nullptr, headerBytes, PROT_READ | PROT_WRITE, MAP_SHARED, dmaFd, 0);
        if (hdrPtr == MAP_FAILED) {
            return false;
        }
        void *zeroPtr = mmap(nullptr, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, dmaFd,
                             static_cast<off_t>(afbcTotalBytes));
        if (zeroPtr == MAP_FAILED) {
            munmap(hdrPtr, headerBytes);
            return false;
        }
        if (needCpuSync) {
            (void)SyncFd(dmaFd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
        }
        const uint64_t hdrLo =
            (0x41041041ULL << 32U) | static_cast<uint64_t>(static_cast<uint32_t>(afbcTotalBytes));
        const uint64_t hdrHi = 0x0410410410410410ULL;
        auto *words = static_cast<uint64_t *>(hdrPtr);
        for (uint64_t i = 0ULL; i < numSuperblocks; ++i) {
            words[i * 2ULL] = hdrLo;
            words[i * 2ULL + 1ULL] = hdrHi;
        }
        const size_t sbBytes = static_cast<size_t>(numSuperblocks) * 16U;
        if (sbBytes < static_cast<size_t>(headerBytes)) {
            memset(static_cast<uint8_t *>(hdrPtr) + sbBytes, 0,
                   static_cast<size_t>(headerBytes) - sbBytes);
        }
        /* Keep dedicated AFBC dummy zero page physically separate from tail MetadataPage. */
        memset(zeroPtr, 0, PAGE_SIZE_BYTES);
        if (needCpuSync) {
            (void)SyncFd(dmaFd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        }
        munmap(zeroPtr, PAGE_SIZE_BYTES);
        munmap(hdrPtr, headerBytes);
        return true;
    }

    static bool SetDmabufHeaderSize(int dmabufFd, uint64_t headerPages, int &errOut)
    {
        errOut = 0;
        if (dmabufFd < 0 || headerPages == 0ULL) {
            return true;
        }
        int hfd = open(XR_DMABUF_HELPER_DEV, O_RDWR | O_CLOEXEC);
        if (hfd < 0) {
            hfd = open(XR_DMABUF_HELPER_DEV, O_RDONLY | O_CLOEXEC);
        }
        if (hfd < 0) {
            errOut = errno;
            return false;
        }
        xr_dmabuf_helper_args args{};
        args.dmabuf_fd = dmabufFd;
        args.header.header_size = static_cast<long long>(headerPages);
        const int rc = ioctl(hfd, XR_HELPER_IOCTL_HEADERSIZE_CMD, &args);
        errOut = (rc == 0) ? 0 : errno;
        close(hfd);
        return rc == 0;
    }

    int32_t AllocMem(const AllocInfo &info, BufferHandle *&handle) const override
    {
        dijun_buf_log::EmitIdentityOnce("AllocMem");
        handle = nullptr;
        DijunLog("AllocMem width=%u height=%u format=%u usage=0x%llx expected=%u",
                 info.width, info.height, info.format,
                 static_cast<unsigned long long>(info.usage), info.expectedSize);

        const uint32_t normFormat = NormalizeLegacyPixelFormat(info.format);
        const DpuAfbcConfig afbcCfg = ReadDpuAfbcConfig();
        uint64_t chosenMod = afbcCfg.enabled
            ? SelectDpuAfbcModifier(info.width, info.height, info.usage, normFormat, afbcCfg)
            : DIJUN_MOD_LINEAR;
        uint32_t stride = 0;
        uint64_t size = 0;
        uint32_t afbcHeaderBytes = 0;
        if (!LayoutWithModifier(info.width, info.height, info.usage, normFormat,
                                chosenMod, stride, size, afbcHeaderBytes)) {
            DijunLog("AllocMem unsupported layout/usage w=%u h=%u format=%u(norm=%u) usage=0x%llx mod=0x%llx",
                     info.width, info.height, info.format, normFormat,
                     static_cast<unsigned long long>(info.usage),
                     static_cast<unsigned long long>(chosenMod));
            return UNSUPPORTED;
        }
        if (info.usage & USE_ASSIGN_SIZE) {
            if (static_cast<uint64_t>(info.expectedSize) < size ||
                static_cast<uint64_t>(info.expectedSize) > MAX_PIXEL_SIZE) {
                DijunLog("AllocMem invalid expectedSize=%u min=%llu w=%u h=%u format=%u usage=0x%llx",
                         info.expectedSize, static_cast<unsigned long long>(size),
                         info.width, info.height, normFormat,
                         static_cast<unsigned long long>(info.usage));
                return INVALID;
            }
            size = info.expectedSize;
        }
        const bool needAfbcDummyZeroPage =
            (chosenMod != DIJUN_MOD_LINEAR && !IsYuvPlanarOrSemi(normFormat) && afbcHeaderBytes > 0U);
        const uint64_t extraTailPages = needAfbcDummyZeroPage ? 2ULL : 1ULL;
        uint64_t alignedSize = 0;
        if (!CheckedAlignUp(size, PAGE_SIZE_BYTES, alignedSize) ||
            alignedSize > MAX_SIZE - extraTailPages * PAGE_SIZE_BYTES) {
            DijunLog("AllocMem size overflow size=%llu w=%u h=%u format=%u usage=0x%llx",
                     static_cast<unsigned long long>(size),
                     info.width, info.height, info.format,
                     static_cast<unsigned long long>(info.usage));
            return INVALID;
        }
        size = alignedSize + extraTailPages * PAGE_SIZE_BYTES;
        if (size > MAX_SIZE || size > static_cast<uint64_t>(INT32_MAX)) {
            DijunLog("AllocMem size overflow size=%llu w=%u h=%u format=%u usage=0x%llx",
                     static_cast<unsigned long long>(size),
                     info.width, info.height, info.format,
                     static_cast<unsigned long long>(info.usage));
            return INVALID;
        }

        const bool wantUncached = ShouldUseUncachedHeap(info.usage, normFormat);
        const char *actualHeap = wantUncached ? HEAP_UNCACHED : HEAP_SYSTEM;
        bool fallbackUsed = false;
        int dmaFd = -1;
        const int32_t allocRc = AllocFromHeap(wantUncached, size, info, actualHeap, fallbackUsed, dmaFd);
        if (allocRc != OK) {
            return allocRc;
        }

        const bool needCpuSync = !(wantUncached && !fallbackUsed);
        bool afbcInitOk = true;
        if (chosenMod != DIJUN_MOD_LINEAR && !IsYuvPlanarOrSemi(normFormat) && afbcHeaderBytes > 0U) {
            const uint64_t dimAlign = ((chosenMod & DIJUN_MOD_AFBC_FLAG_TILED) != 0ULL) ? 128ULL : 16ULL;
            uint64_t wAligned = 0;
            uint64_t hAligned = 0;
            if (!CheckedAlignUp(static_cast<uint64_t>(info.width), dimAlign, wAligned) ||
                !CheckedAlignUp(static_cast<uint64_t>(info.height), dimAlign, hAligned)) {
                afbcInitOk = false;
            } else {
                const uint64_t nSb = (wAligned / 16ULL) * (hAligned / 16ULL);
                afbcInitOk = InitAfbcHeaders(dmaFd, afbcHeaderBytes, nSb, alignedSize, needCpuSync);
            }
        }

        int helperErr = 0;
        const bool allowScramble =
            afbcCfg.scramble && ((info.usage & (USE_VIDEO_DECODER | USE_VIDEO_ENCODER)) == 0ULL);
        uint64_t headerPages = (chosenMod != DIJUN_MOD_LINEAR && allowScramble && afbcHeaderBytes > 0U)
            ? (static_cast<uint64_t>(afbcHeaderBytes) / PAGE_SIZE_BYTES)
            : 0ULL;
        if (!afbcInitOk ||
            (headerPages > 0ULL && !SetDmabufHeaderSize(dmaFd, headerPages, helperErr))) {
            DijunLog("AllocMem afbc setup failed init_ok=%d helper_err=%d pages=%llu -> fail-closed LINEAR",
                     afbcInitOk ? 1 : 0, helperErr, static_cast<unsigned long long>(headerPages));
            close(dmaFd);
            dmaFd = -1;
            chosenMod = DIJUN_MOD_LINEAR;
            afbcHeaderBytes = 0U;
            headerPages = 0ULL;
            uint32_t linStride = 0;
            uint64_t linSize = 0;
            uint32_t linHdr = 0;
            if (!LayoutWithModifier(info.width, info.height, info.usage, normFormat,
                                    DIJUN_MOD_LINEAR, linStride, linSize, linHdr)) {
                return UNSUPPORTED;
            }
            if (info.usage & USE_ASSIGN_SIZE) {
                linSize = info.expectedSize;
            }
            uint64_t linAligned = 0;
            if (!CheckedAlignUp(linSize, PAGE_SIZE_BYTES, linAligned) ||
                linAligned > MAX_PIXEL_SIZE ||
                linAligned + PAGE_SIZE_BYTES > MAX_SIZE ||
                linAligned + PAGE_SIZE_BYTES > static_cast<uint64_t>(INT32_MAX)) {
                return INVALID;
            }
            stride = linStride;
            size = linAligned + PAGE_SIZE_BYTES;
            const int32_t linRc = AllocFromHeap(wantUncached, size, info, actualHeap, fallbackUsed, dmaFd);
            if (linRc != OK) {
                return linRc;
            }
        }

        const size_t allocHandleBytes =
            sizeof(BufferHandle) + static_cast<size_t>(DIJUN_BH_RESERVE_INTS) * sizeof(int32_t);
        auto *h = static_cast<BufferHandle *>(calloc(1, allocHandleBytes));
        if (!h) {
            close(dmaFd);
            return NOMEM;
        }
        h->fd = static_cast<int32_t>(dmaFd);
        h->width = static_cast<int32_t>(info.width);
        h->height = static_cast<int32_t>(info.height);
        h->stride = static_cast<int32_t>(stride);
        h->size = static_cast<int32_t>(size);
        h->format = static_cast<int32_t>(normFormat);
        h->usage = info.usage;
        h->reserveFds = 0;
        h->reserveInts = DIJUN_BH_RESERVE_INTS;
        h->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
        h->reserve[1] = static_cast<int32_t>(static_cast<uint32_t>(chosenMod & 0xFFFFFFFFULL));
        h->reserve[2] = static_cast<int32_t>(static_cast<uint32_t>((chosenMod >> 32U) & 0xFFFFFFFFULL));
        h->reserve[3] = static_cast<int32_t>(afbcHeaderBytes);

        {
            void *p = mmap(nullptr, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED,
                           h->fd, static_cast<off_t>(size - PAGE_SIZE_BYTES));
            if (p == MAP_FAILED) {
                close(h->fd);
                free(h);
                return FAIL;
            }
            const bool metaCpuSync = !(wantUncached && !fallbackUsed);
            if (metaCpuSync) {
                (void)SyncFd(h->fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
            }
            memset(p, 0, PAGE_SIZE_BYTES);
            auto *meta = static_cast<MetadataPage *>(p);
            const bool hasModTrailer = (chosenMod != DIJUN_MOD_LINEAR);
            uint32_t metaFlags = metaCpuSync ? META_FLAG_CACHED_HEAP : 0U;
            if (hasModTrailer) {
                DmtaModifierTrailer tr{};
                tr.magic = DMTA_MOD_TRAILER_MAGIC;
                tr.version = DMTA_MOD_TRAILER_VERSION;
                tr.modLo = static_cast<uint32_t>(chosenMod & 0xFFFFFFFFULL);
                tr.modHi = static_cast<uint32_t>((chosenMod >> 32U) & 0xFFFFFFFFULL);
                tr.afbcHeaderBytes = afbcHeaderBytes;
                tr.width = info.width;
                tr.height = info.height;
                tr.stride = stride;
                tr.format = normFormat;
                tr.totalSize = static_cast<uint32_t>(size);
                tr.flags = ((headerPages > 0ULL) ? DMTA_MOD_FLAG_SCRAMBLE : 0U) |
                           (metaCpuSync ? DMTA_MOD_FLAG_CACHED_HEAP : 0U);
                tr.usageLo = static_cast<uint32_t>(info.usage & 0xFFFFFFFFULL);
                tr.usageHi = static_cast<uint32_t>((info.usage >> 32U) & 0xFFFFFFFFULL);
                tr.crc32 = Crc32Ieee(reinterpret_cast<const uint8_t *>(&tr),
                                     sizeof(tr) - sizeof(tr.crc32));
                memcpy(static_cast<uint8_t *>(p) + DMTA_MOD_TRAILER_OFFSET, &tr, sizeof(tr));
                metaFlags |= META_FLAG_HAS_MOD_TRAILER;
            }
            __atomic_store_n(&meta->version, META_VERSION, __ATOMIC_RELAXED);
            __atomic_store_n(&meta->seq, 0U, __ATOMIC_RELAXED);
            __atomic_store_n(&meta->reserved0, metaFlags, __ATOMIC_RELAXED);
            __atomic_store_n(&meta->magic, META_MAGIC, __ATOMIC_RELEASE);
            if (metaCpuSync) {
                (void)SyncFd(h->fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
            }
            munmap(p, PAGE_SIZE_BYTES);
        }

        handle = h;
        DijunLog("AllocMem success fd=%d heap=%s fallback=%d w=%u h=%u format=%u stride=%u size=%llu mod=0x%llx hdr_pages=%llu scramble=%d helper_rc=%d usage=0x%llx",
                 h->fd, actualHeap, fallbackUsed ? 1 : 0, info.width, info.height,
                 info.format, stride, static_cast<unsigned long long>(size),
                 static_cast<unsigned long long>(chosenMod),
                 static_cast<unsigned long long>(headerPages),
                 allowScramble ? 1 : 0, helperErr,
                 static_cast<unsigned long long>(info.usage));
        return OK;
    }

    void FreeMem(const BufferHandle &handle) const override
    {
        auto &h = const_cast<BufferHandle &>(handle);
        {
            BucketLockGuard guard(HandleBucketLock(h));
            if (h.virAddr && h.virAddr != MAP_FAILED && h.size > 0) {
                munmap(h.virAddr, static_cast<size_t>(h.size));
                h.virAddr = nullptr;
            }
            if (h.fd >= 0) {
                close(h.fd);
                h.fd = -1;
            }
            const uint32_t safeReserveFds =
                h.reserveFds <= MAX_RESERVE_FDS ? h.reserveFds : MAX_RESERVE_FDS;
            for (uint32_t i = 0; i < safeReserveFds; ++i) {
                if (h.reserve[i] >= 0) {
                    close(h.reserve[i]);
                    h.reserve[i] = -1;
                }
            }
            h.reserveFds = 0;
        }
        free(&h);
    }

    void *Mmap(const BufferHandle &handle) const override
    {
        BucketLockGuard guard(HandleBucketLock(handle));
        if ((handle.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return nullptr;
        }
        if (!Valid(handle)) {
            return nullptr;
        }
        auto &h = const_cast<BufferHandle &>(handle);
        const bool newlyMapped = !(h.virAddr && h.virAddr != MAP_FAILED);
        void *p = h.virAddr;
        if (newlyMapped) {
            p = mmap(nullptr, static_cast<size_t>(h.size), PROT_READ | PROT_WRITE,
                     MAP_SHARED, h.fd, 0);
            if (p == MAP_FAILED) {
                return nullptr;
            }
            h.virAddr = p;
        }
        if ((h.usage & CPU_ACCESS_MASK) != 0) {
            uint64_t syncFlags = DMA_BUF_SYNC_START;
            if (HasCpuRead(h.usage) && (h.usage & CPU_WRITE_MASK)) {
                syncFlags |= DMA_BUF_SYNC_RW;
            } else if (h.usage & CPU_WRITE_MASK) {
                syncFlags |= DMA_BUF_SYNC_WRITE;
            } else {
                syncFlags |= DMA_BUF_SYNC_READ;
            }
            if (Sync(h, syncFlags) != OK) {
                DijunLog("Mmap DMA_BUF_IOCTL_SYNC START failed fd=%d flags=0x%llx errno=%d",
                         h.fd, static_cast<unsigned long long>(syncFlags), errno);
                if (newlyMapped) {
                    munmap(p, static_cast<size_t>(h.size));
                    h.virAddr = nullptr;
                }
                return nullptr;
            }
        } else if (IsBackedByCachedHeap(h)) {
            int syncErr = 0;
            const uint64_t syncFlags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW;
            if (SyncFdRaw(h.fd, syncFlags, syncErr) != OK &&
                syncErr != ENOTTY && syncErr != EINVAL && syncErr != ENOSYS) {
                DijunLog("Mmap cached-fallback DMA_BUF_IOCTL_SYNC START failed fd=%d errno=%d",
                         h.fd, syncErr);
                if (newlyMapped) {
                    munmap(p, static_cast<size_t>(h.size));
                    h.virAddr = nullptr;
                }
                return nullptr;
            }
        }
        return h.virAddr;
    }

    int32_t Unmap(const BufferHandle &handle) const override
    {
        BucketLockGuard guard(HandleBucketLock(handle));
        if ((handle.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        if (!Valid(handle) || !handle.virAddr || handle.virAddr == MAP_FAILED) {
            return INVALID;
        }
        auto &h = const_cast<BufferHandle &>(handle);
        int32_t syncRc = OK;
        if ((h.usage & CPU_ACCESS_MASK) != 0) {
            const uint64_t syncFlags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
            syncRc = Sync(h, syncFlags);
            if (syncRc != OK) {
                DijunLog("Unmap DMA_BUF_IOCTL_SYNC END failed fd=%d flags=0x%llx errno=%d",
                         h.fd, static_cast<unsigned long long>(syncFlags), errno);
            }
        } else if (IsBackedByCachedHeap(h)) {
            int syncErr = 0;
            const uint64_t syncFlags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
            if (SyncFdRaw(h.fd, syncFlags, syncErr) != OK &&
                syncErr != ENOTTY && syncErr != EINVAL && syncErr != ENOSYS) {
                DijunLog("Unmap cached-fallback DMA_BUF_IOCTL_SYNC END failed fd=%d errno=%d",
                         h.fd, syncErr);
                syncRc = FAIL;
            }
        }
        void *addr = h.virAddr;
        h.virAddr = nullptr;
        if (munmap(addr, static_cast<size_t>(h.size))) {
            return FAIL;
        }
        return syncRc;
    }

    int32_t FlushCache(const BufferHandle &h) const override
    {
        dijun_buf_log::EmitIdentityOnce("FlushCache");
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        const int32_t rc = Sync(h, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
        const int err = (rc != OK) ? errno : 0;
        if (ShouldLogDiag(gFlushLogCount, rc != OK)) {
            DijunLog("FlushCache w=%d h=%d format=%d stride=%d size=%d usage=0x%llx fd=%d rc=%d errno=%d",
                     h.width, h.height, h.format, h.stride, h.size,
                     static_cast<unsigned long long>(h.usage), h.fd, rc, err);
        }
        return rc;
    }

    int32_t InvalidateCache(const BufferHandle &h) const override
    {
        dijun_buf_log::EmitIdentityOnce("InvalidateCache");
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        const int32_t rc = Sync(h, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
        const int err = (rc != OK) ? errno : 0;
        if (ShouldLogDiag(gInvalidateLogCount, rc != OK)) {
            DijunLog("InvalidateCache w=%d h=%d format=%d stride=%d size=%d usage=0x%llx fd=%d rc=%d errno=%d",
                     h.width, h.height, h.format, h.stride, h.size,
                     static_cast<unsigned long long>(h.usage), h.fd, rc, err);
        }
        return rc;
    }

    int32_t IsSupportedAlloc(const std::vector<VerifyAllocInfo> &infos,
                             std::vector<bool> &supported) const override
    {
        try {
            supported.clear();
            supported.reserve(infos.size());
            for (const auto &i : infos) {
                uint32_t stride = 0;
                uint64_t size = 0;
                supported.push_back(Layout(i.width, i.height, i.usage, i.format, stride, size));
            }
            return OK;
        } catch (...) {
            return NOMEM;
        }
    }

    int32_t RegisterBuffer(const BufferHandle &h) override
    {
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        return Valid(h) && fcntl(h.fd, F_GETFD) >= 0 ? OK : INVALID;
    }

    int32_t SetMetadata(const BufferHandle &h, uint32_t key, const std::vector<uint8_t> &value) override
    {
        dijun_buf_log::EmitIdentityOnce("SetMetadata");
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        auto logSetFail = [&](int32_t rc) {
            if (ShouldLogDiag(gMetaLogCount, true)) {
                DijunLogWarn("SetMetadata w=%d h=%d format=%d stride=%d size=%d usage=0x%llx key=%u len=%zu rc=%d",
                         h.width, h.height, h.format, h.stride, h.size,
                         static_cast<unsigned long long>(h.usage), key, value.size(), rc);
            }
            return rc;
        };
        if (!KnownMetadata(key)) {
            return logSetFail(UNSUPPORTED);
        }
        if (!ValidMetadata(h, key, value)) {
            return logSetFail(INVALID);
        }
        TailPageMapping m(h, true);
        if (!m.HeaderValid()) {
            return logSetFail(UNSUPPORTED);
        }
        if (!m.locked) {
            return logSetFail(BUSY);
        }
        MetadataPage *page = m.page;
        uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
        if (c > MAX_META_KEYS) {
            return logSetFail(INVALID);
        }
        const uint32_t s = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
        if (s & 1U) {
            return logSetFail(BUSY);
        }

        int foundIdx = -1;
        for (uint32_t i = 0; i < c; ++i) {
            const uint32_t ef = __atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED);
            const uint32_t ek = __atomic_load_n(&page->entries[i].key, __ATOMIC_RELAXED);
            if ((ef == META_ENTRY_ACTIVE || ef == META_ENTRY_TOMBSTONE) && ek == key) {
                foundIdx = static_cast<int>(i);
                break;
            }
        }

        const uint8_t *writePtr = value.data();
        uint32_t clampedCrop[4]{};
        if (key == META_CROP_KEY && value.size() == sizeof(clampedCrop) &&
            h.width > 0 && h.height > 0) {
            memcpy(clampedCrop, value.data(), sizeof(clampedCrop));
            if (clampedCrop[0] == 0U && clampedCrop[1] == 0U &&
                (clampedCrop[2] > static_cast<uint32_t>(h.width) ||
                 clampedCrop[3] > static_cast<uint32_t>(h.height))) {
                if (clampedCrop[2] > static_cast<uint32_t>(h.width)) {
                    clampedCrop[2] = static_cast<uint32_t>(h.width);
                }
                if (clampedCrop[3] > static_cast<uint32_t>(h.height)) {
                    clampedCrop[3] = static_cast<uint32_t>(h.height);
                }
                writePtr = reinterpret_cast<const uint8_t *>(clampedCrop);
            }
        }

        const size_t arenaCap = EffectiveArenaSize(page);
        const uint16_t newLen = static_cast<uint16_t>(value.size());
        if (foundIdx >= 0 &&
            __atomic_load_n(&page->entries[foundIdx].flags, __ATOMIC_RELAXED) == META_ENTRY_ACTIVE &&
            newLen <= __atomic_load_n(&page->entries[foundIdx].length, __ATOMIC_RELAXED) &&
            uint32_t(__atomic_load_n(&page->entries[foundIdx].offset, __ATOMIC_RELAXED)) + newLen <= arenaCap) {
            const uint16_t existOff = __atomic_load_n(&page->entries[foundIdx].offset, __ATOMIC_RELAXED);
            __atomic_store_n(&page->seq, s + 1U, __ATOMIC_RELEASE);
            __atomic_thread_fence(__ATOMIC_ACQ_REL);
            if (newLen > 0U) {
                AtomicCopyToShared(page->arena + existOff, writePtr, newLen);
            } else {
                __atomic_store_n(&page->entries[foundIdx].offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            }
            __atomic_store_n(&page->entries[foundIdx].length, newLen, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&page->seq, s + 2U, __ATOMIC_RELEASE);
            return OK;
        }

        int reusableSlot = -1;
        if (foundIdx < 0) {
            for (uint32_t i = 0; i < c; ++i) {
                if (__atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED) == 0U) {
                    reusableSlot = static_cast<int>(i);
                    break;
                }
            }
            if (reusableSlot < 0 && c >= MAX_META_KEYS) {
                for (uint32_t i = 0; i < c; ++i) {
                    if (__atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED) == META_ENTRY_TOMBSTONE) {
                        reusableSlot = static_cast<int>(i);
                        break;
                    }
                }
                if (reusableSlot < 0) {
                    return logSetFail(NOMEM);
                }
            }
        }

        // Compute space after removing old entry (if updating) and optional compaction.
        uint32_t activeSum = 0;
        for (uint32_t i = 0; i < c; ++i) {
            if (static_cast<int>(i) == foundIdx ||
                __atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED) != 1U) {
                continue;
            }
            activeSum += __atomic_load_n(&page->entries[i].length, __ATOMIC_RELAXED);
        }
        if (activeSum + newLen > arenaCap) {
            return logSetFail(NOMEM);
        }

        __atomic_store_n(&page->seq, s + 1U, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_ACQ_REL);

        if (foundIdx >= 0) {
            __atomic_store_n(&page->entries[foundIdx].flags, 0U, __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[foundIdx].length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
        }
        if (newLen > 0U && __atomic_load_n(&page->arenaUsed, __ATOMIC_RELAXED) + newLen > arenaCap) {
            CompactArena(page);
        }
        uint32_t slot = 0;
        if (foundIdx >= 0) {
            slot = static_cast<uint32_t>(foundIdx);
        } else if (reusableSlot >= 0) {
            slot = static_cast<uint32_t>(reusableSlot);
        } else {
            slot = c;
            __atomic_store_n(&page->count, c + 1U, __ATOMIC_RELAXED);
        }
        uint16_t off = 0U;
        if (newLen > 0U) {
            const uint32_t curUsed = __atomic_load_n(&page->arenaUsed, __ATOMIC_RELAXED);
            off = static_cast<uint16_t>(curUsed);
            AtomicCopyToShared(page->arena + off, writePtr, newLen);
            __atomic_store_n(&page->arenaUsed, curUsed + newLen, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&page->entries[slot].key, key, __ATOMIC_RELAXED);
        __atomic_store_n(&page->entries[slot].offset, off, __ATOMIC_RELAXED);
        __atomic_store_n(&page->entries[slot].length, newLen, __ATOMIC_RELAXED);
        __atomic_store_n(&page->entries[slot].flags, META_ENTRY_ACTIVE, __ATOMIC_RELAXED);

        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&page->seq, s + 2U, __ATOMIC_RELEASE);
        return OK;
    }

    int32_t GetMetadata(const BufferHandle &h, uint32_t key, std::vector<uint8_t> &value) override
    {
        dijun_buf_log::EmitIdentityOnce("GetMetadata");
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        auto logMeta = [&](int32_t rc, size_t valLen) {
            const bool severe = (rc != OK && rc != UNSUPPORTED);
            if (ShouldLogDiag(gMetaLogCount, severe)) {
                DijunLog("GetMetadata w=%d h=%d format=%d stride=%d size=%d usage=0x%llx key=%u len=%zu rc=%d",
                         h.width, h.height, h.format, h.stride, h.size,
                         static_cast<unsigned long long>(h.usage), key, valLen, rc);
            }
        };

        if (!KnownMetadata(key)) {
            logMeta(UNSUPPORTED, 0);
            return UNSUPPORTED;
        }
        TailPageMapping m(h, false);
        if (!m.HeaderValid()) {
            logMeta(UNSUPPORTED, 0);
            return UNSUPPORTED;
        }
        const MetadataPage *page = m.page;
        uint8_t localBuf[MAX_META_VALUE_SIZE]{};

        for (int retry = 0; retry < 1024; ++retry) {
            const uint32_t s1 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
            if (s1 & 1U) {
                MetadataReadBackoff(retry);
                continue;
            }
            const uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
            if (c > MAX_META_KEYS) {
                MetadataReadBackoff(retry);
                continue;
            }
            bool found = false;
            bool tombstoned = false;
            uint16_t len = 0;
            bool corrupt = false;
            for (uint32_t i = 0; i < c; ++i) {
                const uint32_t ek = __atomic_load_n(&page->entries[i].key, __ATOMIC_RELAXED);
                const uint32_t ef = __atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED);
                if (ef == META_ENTRY_TOMBSTONE && ek == key) {
                    tombstoned = true;
                    break;
                }
                if (ef == META_ENTRY_ACTIVE && ek == key) {
                    const uint16_t eo = __atomic_load_n(&page->entries[i].offset, __ATOMIC_RELAXED);
                    const uint16_t el = __atomic_load_n(&page->entries[i].length, __ATOMIC_RELAXED);
                    if (el > MAX_META_VALUE_SIZE ||
                        uint32_t(eo) + el > EffectiveArenaSize(page)) {
                        corrupt = true;
                        break;
                    }
                    if (el > 0U) {
                        AtomicCopyFromShared(localBuf, page->arena + eo, el);
                    }
                    len = el;
                    found = true;
                    break;
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            const uint32_t s2 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
            if (s1 != s2) {
                MetadataReadBackoff(retry);
                continue;
            }
            if (corrupt) {
                logMeta(INVALID, 0);
                return INVALID;
            }
            if (!found) {
                if (tombstoned || !SynthesizeDefaultMetadata(h, key, localBuf, len)) {
                    logMeta(UNSUPPORTED, 0);
                    return UNSUPPORTED;
                }
            }
            try {
                value.assign(localBuf, localBuf + len);
            } catch (...) {
                logMeta(NOMEM, 0);
                return NOMEM;
            }
            logMeta(OK, len);
            return OK;
        }
        logMeta(BUSY, 0);
        return BUSY;
    }

    int32_t ListMetadataKeys(const BufferHandle &h, std::vector<uint32_t> &keys) override
    {
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        TailPageMapping m(h, false);
        if (!m.HeaderValid()) {
            return UNSUPPORTED;
        }
        const MetadataPage *page = m.page;
        uint32_t localKeys[MAX_META_KEYS]{};

        for (int retry = 0; retry < 1024; ++retry) {
            const uint32_t s1 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
            if (s1 & 1U) {
                MetadataReadBackoff(retry);
                continue;
            }
            const uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
            if (c > MAX_META_KEYS) {
                MetadataReadBackoff(retry);
                continue;
            }
            uint32_t n = 0;
            for (uint32_t i = 0; i < c; ++i) {
                const uint32_t ef = __atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED);
                const uint32_t ek = __atomic_load_n(&page->entries[i].key, __ATOMIC_RELAXED);
                if (ef == 1U && ek >= 1U) {
                    localKeys[n++] = ek;
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            const uint32_t s2 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
            if (s1 != s2) {
                MetadataReadBackoff(retry);
                continue;
            }
            try {
                keys.assign(localKeys, localKeys + n);
            } catch (...) {
                return NOMEM;
            }
            return OK;
        }
        return BUSY;
    }

    int32_t EraseMetadataKey(const BufferHandle &h, uint32_t key) override
    {
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        if (!KnownMetadata(key)) {
            return UNSUPPORTED;
        }
        TailPageMapping m(h, true);
        if (!m.HeaderValid()) {
            return UNSUPPORTED;
        }
        if (!m.locked) {
            return BUSY;
        }
        MetadataPage *page = m.page;
        uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
        if (c > MAX_META_KEYS) {
            return INVALID;
        }
        const uint32_t s = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
        if (s & 1U) {
            return BUSY;
        }

        int foundIdx = -1;
        for (uint32_t i = 0; i < c; ++i) {
            const uint32_t ef = __atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED);
            const uint32_t ek = __atomic_load_n(&page->entries[i].key, __ATOMIC_RELAXED);
            if ((ef == META_ENTRY_ACTIVE || ef == META_ENTRY_TOMBSTONE) && ek == key) {
                foundIdx = static_cast<int>(i);
                break;
            }
        }
        uint8_t dummyBuf[MAX_META_VALUE_SIZE]{};
        uint16_t dummyLen = 0;
        const bool hasDefault = SynthesizeDefaultMetadata(h, key, dummyBuf, dummyLen);
        if (foundIdx < 0) {
            if (!hasDefault) {
                return OK;
            }
            int freeSlot = -1;
            for (uint32_t i = 0; i < c; ++i) {
                if (__atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED) == 0U) {
                    freeSlot = static_cast<int>(i);
                    break;
                }
            }
            if (freeSlot < 0 && c >= MAX_META_KEYS) {
                return OK;
            }
            __atomic_store_n(&page->seq, s + 1U, __ATOMIC_RELEASE);
            __atomic_thread_fence(__ATOMIC_ACQ_REL);
            const uint32_t slot = (freeSlot >= 0) ? static_cast<uint32_t>(freeSlot) : c;
            if (freeSlot < 0) {
                __atomic_store_n(&page->count, c + 1U, __ATOMIC_RELAXED);
            }
            __atomic_store_n(&page->entries[slot].key, key, __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[slot].offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[slot].length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[slot].flags, META_ENTRY_TOMBSTONE, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&page->seq, s + 2U, __ATOMIC_RELEASE);
            return OK;
        }
        if (__atomic_load_n(&page->entries[foundIdx].flags, __ATOMIC_RELAXED) == META_ENTRY_TOMBSTONE) {
            return OK;
        }

        __atomic_store_n(&page->seq, s + 1U, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_ACQ_REL);
        const uint32_t idx = static_cast<uint32_t>(foundIdx);
        if (hasDefault) {
            __atomic_store_n(&page->entries[idx].key, key, __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[idx].offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[idx].length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[idx].flags, META_ENTRY_TOMBSTONE, __ATOMIC_RELAXED);
        } else {
            for (uint32_t i = idx; i + 1 < c; ++i) {
                const uint32_t nk = __atomic_load_n(&page->entries[i + 1].key, __ATOMIC_RELAXED);
                const uint16_t no = __atomic_load_n(&page->entries[i + 1].offset, __ATOMIC_RELAXED);
                const uint16_t nl = __atomic_load_n(&page->entries[i + 1].length, __ATOMIC_RELAXED);
                const uint32_t nf = __atomic_load_n(&page->entries[i + 1].flags, __ATOMIC_RELAXED);
                __atomic_store_n(&page->entries[i].key, nk, __ATOMIC_RELAXED);
                __atomic_store_n(&page->entries[i].offset, no, __ATOMIC_RELAXED);
                __atomic_store_n(&page->entries[i].length, nl, __ATOMIC_RELAXED);
                __atomic_store_n(&page->entries[i].flags, nf, __ATOMIC_RELAXED);
            }
            --c;
            __atomic_store_n(&page->entries[c].key, 0U, __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[c].offset, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[c].length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            __atomic_store_n(&page->entries[c].flags, 0U, __ATOMIC_RELAXED);
            __atomic_store_n(&page->count, c, __ATOMIC_RELAXED);
        }
        CompactArena(page);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&page->seq, s + 2U, __ATOMIC_RELEASE);
        return OK;
    }

    int32_t GetImageLayout(const BufferHandle &h, V1_2::ImageLayout &layout) const override
    {
        if ((h.usage & USE_PROTECTED) != 0ULL) {
            errno = EPERM;
            return -EPERM;
        }
        uint64_t mod = DIJUN_MOD_LINEAR;
        if (!ValidWithModifier(h, mod)) {
            return INVALID;
        }
        const uint32_t fmt = NormalizeLegacyPixelFormat(static_cast<uint32_t>(h.format));
        const uint32_t stride = static_cast<uint32_t>(h.stride);
        const uint32_t height = static_cast<uint32_t>(h.height);

        try {
            // Match donor Huawei V1_2::ImagePlane contract:
            //   hStride (+0x04 -> OH_NativeBuffer_Plane.rowStride)    = horizontal sample byte step (+dx)
            //   vStride (+0x08 -> OH_NativeBuffer_Plane.columnStride) = vertical row byte pitch (+dy)
            // YUV planar/semi-planar always returns 3 planes in fixed [0]=Y, [1]=Cb(U), [2]=Cr(V) order.
            std::vector<V1_2::ImagePlane> planes;
            if (mod != DIJUN_MOD_LINEAR) {
                // Single combined AFBC header+payload stream (DRM num_planes == 1)
                const uint32_t elem = IsYuvPlanarOrSemi(fmt) ? (IsP010(fmt) ? 2U : 1U) : BytesPerPixel(fmt);
                planes.push_back({0U, elem, stride});
            } else if (fmt == FMT_BLOB || Is1dYuvStorage(fmt, height, h.usage)) {
                planes.push_back({0U, 1U, stride});
            } else if (IsYuvPlanarOrSemi(fmt)) {
                const uint32_t sampleBytes = IsP010(fmt) ? 2U : 1U;
                uint64_t usableCap = static_cast<uint64_t>(h.size);
                TailPageMapping tailCheck(h, false);
                if (tailCheck.HeaderValid() && usableCap >= PAGE_SIZE_BYTES) {
                    usableCap -= PAGE_SIZE_BYTES;
                }
                uint32_t sliceHeight = ExtractHandleSliceHeight(h, height);
                if (sliceHeight == height && tailCheck.HeaderValid()) {
                    const MetadataPage *page = tailCheck.page;
                    const size_t arenaCap = EffectiveArenaSize(page);
                    for (int retry = 0; retry < 16; ++retry) {
                        const uint32_t s1 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
                        if ((s1 & 1U) != 0U) {
                            continue;
                        }
                        const uint32_t c = __atomic_load_n(&page->count, __ATOMIC_RELAXED);
                        uint32_t candSh = 0U;
                        if (c <= MAX_META_KEYS) {
                            for (uint32_t i = 0; i < c; ++i) {
                                const uint32_t ef = __atomic_load_n(&page->entries[i].flags, __ATOMIC_RELAXED);
                                const uint32_t ek = __atomic_load_n(&page->entries[i].key, __ATOMIC_RELAXED);
                                const uint16_t eo = __atomic_load_n(&page->entries[i].offset, __ATOMIC_RELAXED);
                                const uint16_t el = __atomic_load_n(&page->entries[i].length, __ATOMIC_RELAXED);
                                if (ef != META_ENTRY_ACTIVE || ek != META_KEY_DIJUN_SLICE_H ||
                                    el < 4U || static_cast<size_t>(eo) + el > arenaCap) {
                                    continue;
                                }
                                uint8_t rawSh[4]{};
                                AtomicCopyFromShared(rawSh, page->arena + eo, sizeof(rawSh));
                                const uint32_t shVal = static_cast<uint32_t>(rawSh[0]) |
                                                       (static_cast<uint32_t>(rawSh[1]) << 8U) |
                                                       (static_cast<uint32_t>(rawSh[2]) << 16U) |
                                                       (static_cast<uint32_t>(rawSh[3]) << 24U);
                                if (shVal > height && shVal <= height + 128U) {
                                    candSh = shVal;
                                }
                            }
                        }
                        __atomic_thread_fence(__ATOMIC_ACQUIRE);
                        if (__atomic_load_n(&page->seq, __ATOMIC_ACQUIRE) == s1) {
                            if (candSh > height) {
                                sliceHeight = candSh;
                            }
                            break;
                        }
                    }
                }
                uint64_t luma64 = uint64_t(stride) * uint64_t(sliceHeight);
                const uint32_t chromaH = IsYuv420(fmt) ? ((height + 1U) / 2U) : height;
                if (IsPlanar420(fmt) || IsPlanar422(fmt)) {
                    const uint32_t chromaStride = stride / 2U;
                    const uint64_t csCoded64 = uint64_t(chromaStride) *
                        uint64_t(IsYuv420(fmt) ? ((sliceHeight + 1U) / 2U) : sliceHeight);
                    const uint64_t csActive64 = uint64_t(chromaStride) * uint64_t(chromaH);
                    if (sliceHeight > height && luma64 + csCoded64 + csActive64 > usableCap) {
                        sliceHeight = height;
                        luma64 = uint64_t(stride) * uint64_t(height);
                    }
                    const uint64_t csFinalCoded = uint64_t(chromaStride) *
                        uint64_t(IsYuv420(fmt) ? ((sliceHeight + 1U) / 2U) : sliceHeight);
                    if (luma64 > usableCap || luma64 > UINT32_MAX ||
                        csFinalCoded > UINT32_MAX || csActive64 > UINT32_MAX ||
                        csFinalCoded > usableCap - luma64 ||
                        csActive64 > usableCap - luma64 - csFinalCoded) {
                        return INVALID;
                    }
                    const uint32_t luma = static_cast<uint32_t>(luma64);
                    const uint32_t chromaStep = static_cast<uint32_t>(csFinalCoded);
                    planes.reserve(3);
                    planes.push_back({0U, sampleBytes, stride});
                    const bool isCrFirst = (fmt == 29U || fmt == 27U);
                    if (isCrFirst) {
                        planes.push_back({luma + chromaStep, 1U, chromaStride}); // Cb (U)
                        planes.push_back({luma, 1U, chromaStride});              // Cr (V)
                    } else {
                        planes.push_back({luma, 1U, chromaStride});              // Cb (U)
                        planes.push_back({luma + chromaStep, 1U, chromaStride}); // Cr (V)
                    }
                } else {
                    const uint32_t chromaElem = IsP010(fmt) ? 4U : 2U;
                    const uint64_t chromaBytes64 = uint64_t(stride) * uint64_t(chromaH);
                    if (sliceHeight > height && luma64 + chromaBytes64 > usableCap) {
                        sliceHeight = height;
                        luma64 = uint64_t(stride) * uint64_t(height);
                    }
                    if (luma64 > usableCap || luma64 > UINT32_MAX ||
                        chromaBytes64 > usableCap - luma64 ||
                        luma64 + uint64_t(sampleBytes) > UINT32_MAX) {
                        return INVALID;
                    }
                    const uint32_t luma = static_cast<uint32_t>(luma64);
                    planes.reserve(3);
                    planes.push_back({0U, sampleBytes, stride});
                    const bool isCrFirst = (fmt == 25U || fmt == 36U || fmt == 23U);
                    if (isCrFirst) {
                        planes.push_back({luma + sampleBytes, chromaElem, stride}); // Cb (U)
                        planes.push_back({luma, chromaElem, stride});               // Cr (V)
                    } else {
                        planes.push_back({luma, chromaElem, stride});               // Cb (U)
                        planes.push_back({luma + sampleBytes, chromaElem, stride}); // Cr (V)
                    }
                }
            } else {
                planes.push_back({0U, BytesPerPixel(fmt), stride});
            }
            layout.pixelFormat = fmt;
            layout.planes = std::move(planes);
            return OK;
        } catch (...) {
            return NOMEM;
        }
    }

    int32_t IsSupportAllocPassthrough(const AllocInfo &) const override
    {
        return UNSUPPORTED; // Strictly DISPLAY_NOT_SUPPORT (-5)
    }

    int32_t ReAllocMem(const AllocInfo &info, const BufferHandle &inHandle,
                       BufferHandle *&outHandle) const override
    {
        dijun_buf_log::EmitIdentityOnce("ReAllocMem");
        const bool infoNull = IsNullRef(&info);
        const bool inNull = IsNullRef(&inHandle);
        const bool outNull = IsNullRef(&outHandle);
        if (infoNull || inNull || outNull) {
            if (ShouldLogDiag(gReAllocLogCount, true)) {
                DijunLog("ReAllocMem null_arg info=%d in=%d out=%d rc=%d",
                         infoNull ? 1 : 0, inNull ? 1 : 0, outNull ? 1 : 0, NULL_PTR);
            }
            return NULL_PTR;
        }

        // Snapshot and validate source handle under its bucket lock, then unlock
        // before AllocMem so no bucket lock is held across heap ioctl/mmap or logging.
        // Ownership: inHandle stays caller-owned and unmodified (never freed or closed);
        // outHandle is written only after AllocMem succeeds.
        int32_t inFd = -1;
        int32_t inW = 0;
        int32_t inH = 0;
        int32_t inFmt = 0;
        int32_t inSize = 0;
        uint64_t inUsage = 0;
        bool inUnsupportedUsage = false;
        bool inValid = false;
        {
            BucketLockGuard guard(HandleBucketLock(inHandle));
            inFd = inHandle.fd;
            inW = inHandle.width;
            inH = inHandle.height;
            inFmt = inHandle.format;
            inSize = inHandle.size;
            inUsage = inHandle.usage;
            inUnsupportedUsage =
                ((inUsage & USE_PROTECTED) != 0ULL) || ((inUsage & ~SUPPORTED_USAGE) != 0ULL);
            if (!inUnsupportedUsage) {
                inValid = ValidHandleLayoutForReAlloc(inHandle);
            }
        }
        if (inUnsupportedUsage) {
            if (ShouldLogDiag(gReAllocLogCount, true)) {
                DijunLog("ReAllocMem reject unsupported inHandle usage fd=%d usage=0x%llx rc=%d",
                         inFd, static_cast<unsigned long long>(inUsage), UNSUPPORTED);
            }
            return UNSUPPORTED;
        }
        if (!inValid) {
            if (ShouldLogDiag(gReAllocLogCount, true)) {
                DijunLog("ReAllocMem invalid inHandle fd=%d w=%d h=%d fmt=%d size=%d rc=%d",
                         inFd, inW, inH, inFmt, inSize, INVALID);
            }
            return INVALID;
        }

        if (info.width == 0U || info.height == 0U ||
            info.width > static_cast<uint32_t>(INT32_MAX) ||
            info.height > static_cast<uint32_t>(INT32_MAX)) {
            if (ShouldLogDiag(gReAllocLogCount, true)) {
                DijunLog("ReAllocMem invalid info w=%u h=%u fmt=%u usage=0x%llx rc=%d",
                         info.width, info.height, info.format,
                         static_cast<unsigned long long>(info.usage), INVALID);
            }
            return INVALID;
        }
        if ((info.usage & USE_PROTECTED) != 0ULL || (info.usage & ~SUPPORTED_USAGE) != 0ULL) {
            if (ShouldLogDiag(gReAllocLogCount, true)) {
                DijunLog("ReAllocMem unsupported usage=0x%llx w=%u h=%u fmt=%u rc=%d",
                         static_cast<unsigned long long>(info.usage),
                         info.width, info.height, info.format, UNSUPPORTED);
            }
            return UNSUPPORTED;
        }

        // Match OpenHarmony MapperService::ReAllocMem contract: allocate a fresh buffer
        // with the requested layout without copying old pixel bytes (cross-format,
        // cross-usage, expand/shrink, and LINEAR <-> AFBC transitions all work cleanly).
        BufferHandle *newHandle = nullptr;
        const int32_t rc = AllocMem(info, newHandle);
        if (rc != OK || newHandle == nullptr) {
            if (newHandle != nullptr) {
                FreeMem(*newHandle);
            }
            const int32_t errRc = (rc != OK) ? rc : FAIL;
            if (ShouldLogDiag(gReAllocLogCount, true)) {
                DijunLog("ReAllocMem AllocMem failed in_fd=%d (%dx%d fmt=%d) -> (%ux%u fmt=%u) rc=%d",
                         inFd, inW, inH, inFmt, info.width, info.height, info.format, errRc);
            }
            return errRc;
        }

        outHandle = newHandle;
        if (ShouldLogDiag(gReAllocLogCount, false)) {
            DijunLog("ReAllocMem success in_fd=%d (%dx%d fmt=%d size=%d) -> out_fd=%d (%dx%d fmt=%d stride=%d size=%d)",
                     inFd, inW, inH, inFmt, inSize,
                     newHandle->fd, newHandle->width, newHandle->height,
                     newHandle->format, newHandle->stride, newHandle->size);
        }
        return OK;
    }

    int32_t CloneDmaBufferHandle(const BufferHandle &inHandle,
                                 BufferHandle *&outHandle) const override
    {
        dijun_buf_log::EmitIdentityOnce("CloneDmaBufferHandle");
        const bool inNull = IsNullRef(&inHandle);
        const bool outNull = IsNullRef(&outHandle);
        if (inNull || outNull) {
            if (ShouldLogDiag(gCloneLogCount, true)) {
                DijunLog("CloneDmaBufferHandle null_arg in=%d out=%d rc=%d",
                         inNull ? 1 : 0, outNull ? 1 : 0, NULL_PTR);
            }
            return NULL_PTR;
        }

        int32_t dupMainFd = -1;
        int32_t dupReserveFds[MAX_RESERVE_FDS]{};
        int32_t reserveIntCopy[MAX_RESERVE_INTS]{};
        for (uint32_t i = 0; i < MAX_RESERVE_FDS; ++i) {
            dupReserveFds[i] = -1;
        }

        int32_t inFd = -1;
        int32_t width = 0;
        int32_t stride = 0;
        int32_t height = 0;
        int32_t size = 0;
        int32_t format = 0;
        uint64_t usage = 0;
        uint64_t phyAddr = 0;
        uint32_t reserveFds = 0;
        uint32_t reserveInts = 0;
        uint32_t dupedReserveCount = 0;
        int dupErr = 0;
        int32_t errRc = OK;

        {
            BucketLockGuard guard(HandleBucketLock(inHandle));
            inFd = inHandle.fd;
            width = inHandle.width;
            stride = inHandle.stride;
            height = inHandle.height;
            size = inHandle.size;
            format = inHandle.format;
            usage = inHandle.usage;
            phyAddr = inHandle.phyAddr;
            reserveFds = inHandle.reserveFds;
            reserveInts = inHandle.reserveInts;

            if ((usage & USE_PROTECTED) != 0ULL || (usage & ~SUPPORTED_USAGE) != 0ULL) {
                errRc = UNSUPPORTED;
            } else if (inFd < 0 || width <= 0 || height <= 0 || stride <= 0 || size <= 0 ||
                       format < 0 || static_cast<uint64_t>(size) > MAX_SIZE ||
                       reserveFds > MAX_RESERVE_FDS || reserveInts > MAX_RESERVE_INTS) {
                errRc = INVALID;
            } else {
                const uint64_t totalReserve =
                    static_cast<uint64_t>(reserveFds) + static_cast<uint64_t>(reserveInts);
                if (totalReserve > (SIZE_MAX - sizeof(BufferHandle)) / sizeof(int32_t)) {
                    errRc = INVALID;
                } else {
                    int32_t srcReserveFds[MAX_RESERVE_FDS]{};
                    for (uint32_t i = 0; i < reserveFds; ++i) {
                        srcReserveFds[i] = inHandle.reserve[i];
                    }
                    for (uint32_t i = 0; i < reserveInts; ++i) {
                        reserveIntCopy[i] = inHandle.reserve[reserveFds + i];
                    }
                    uint64_t mod = ExtractModifierFromInts(reserveIntCopy, reserveInts);
                    const bool hasDjmd = (reserveInts >= 3U &&
                        static_cast<uint32_t>(reserveIntCopy[0]) == DIJUN_BH_RESERVE_MOD_MAGIC);
                    bool modCorrupt = false;
                    if (!hasDjmd) {
                        uint64_t dmtaMod = DIJUN_MOD_LINEAR;
                        const DmtaModProbe pr = ProbeDmtaModifierTrailer(
                            inFd, width, height, stride, format, size, dmtaMod);
                        if (pr == DmtaModProbe::VALID) {
                            mod = dmtaMod;
                        } else if (pr == DmtaModProbe::CORRUPT) {
                            modCorrupt = true;
                        }
                    }
                    if (modCorrupt || !ValidHandleGeometrySnapshot(width, height, stride, size, format,
                                                                   usage, mod, true)) {
                        errRc = INVALID;
                    } else if (!IsOpenFd(inFd)) {
                        dupErr = errno;
                        errRc = DupErrorToDispCode(dupErr);
                    } else {
                        // Pre-validate all snapshotted source fds before calling F_DUPFD_CLOEXEC.
                        for (uint32_t i = 0; i < reserveFds; ++i) {
                            if (!IsOpenFd(srcReserveFds[i])) {
                                dupErr = (srcReserveFds[i] < 0) ? EBADF : errno;
                                errRc = DupErrorToDispCode(dupErr);
                                break;
                            }
                        }
                    }
                    if (errRc == OK) {
                        dupMainFd = DupFdCloexec(inFd, dupErr);
                        if (dupMainFd < 0) {
                            errRc = DupErrorToDispCode(dupErr);
                        } else if (CollidesPendingSourceFd(dupMainFd, srcReserveFds, 0U, reserveFds)) {
                            // A reserve fd was closed concurrently after IsOpenFd and F_DUPFD_CLOEXEC
                            // recycled its numeric slot; fail closed instead of silently aliasing inFd.
                            dupErr = EBADF;
                            errRc = INVALID;
                        } else {
                            for (uint32_t i = 0; i < reserveFds; ++i) {
                                const int d = DupFdCloexec(srcReserveFds[i], dupErr);
                                if (d < 0) {
                                    errRc = DupErrorToDispCode(dupErr);
                                    break;
                                }
                                dupReserveFds[i] = static_cast<int32_t>(d);
                                dupedReserveCount = i + 1U;
                                if (CollidesPendingSourceFd(d, srcReserveFds, i + 1U, reserveFds)) {
                                    dupErr = EBADF;
                                    errRc = INVALID;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        auto rollbackFds = [&]() {
            for (uint32_t i = 0; i < dupedReserveCount; ++i) {
                if (dupReserveFds[i] >= 0) {
                    close(dupReserveFds[i]);
                    dupReserveFds[i] = -1;
                }
            }
            dupedReserveCount = 0;
            if (dupMainFd >= 0) {
                close(dupMainFd);
                dupMainFd = -1;
            }
        };

        if (errRc != OK) {
            rollbackFds();
            if (ShouldLogDiag(gCloneLogCount, true)) {
                DijunLog("CloneDmaBufferHandle failed in_fd=%d w=%d h=%d stride=%d size=%d fmt=%d rfds=%u rints=%u errno=%d rc=%d",
                         inFd, width, height, stride, size, format, reserveFds, reserveInts, dupErr, errRc);
            }
            return errRc;
        }

        const size_t totalReserve =
            static_cast<size_t>(reserveFds) + static_cast<size_t>(reserveInts);
        const size_t allocBytes = sizeof(BufferHandle) + totalReserve * sizeof(int32_t);
        auto *cloned = static_cast<BufferHandle *>(calloc(1, allocBytes));
        if (!cloned) {
            rollbackFds();
            if (ShouldLogDiag(gCloneLogCount, true)) {
                DijunLog("CloneDmaBufferHandle calloc failed bytes=%zu rc=%d", allocBytes, NOMEM);
            }
            return NOMEM;
        }

        cloned->fd = dupMainFd;
        cloned->width = width;
        cloned->stride = stride;
        cloned->height = height;
        cloned->size = size;
        cloned->format = format;
        cloned->usage = usage;
        cloned->virAddr = nullptr; // Independent VMA ownership; never alias inHandle.virAddr
        cloned->phyAddr = phyAddr;
        cloned->reserveFds = reserveFds;
        cloned->reserveInts = reserveInts;
        for (uint32_t i = 0; i < reserveFds; ++i) {
            cloned->reserve[i] = dupReserveFds[i];
        }
        for (uint32_t i = 0; i < reserveInts; ++i) {
            cloned->reserve[reserveFds + i] = reserveIntCopy[i];
        }

        outHandle = cloned;
        if (ShouldLogDiag(gCloneLogCount, false)) {
            DijunLog("CloneDmaBufferHandle success in_fd=%d out_fd=%d w=%d h=%d fmt=%d size=%d rfds=%u rints=%u",
                     inFd, cloned->fd, width, height, format, size, reserveFds, reserveInts);
        }
        return OK;
    }
};

static_assert(sizeof(BufferHandle) == 56, "BufferHandle ABI size mismatch");
static_assert(offsetof(BufferHandle, reserve) == sizeof(BufferHandle),
              "BufferHandle reserve tail offset mismatch");
static_assert(sizeof(AllocInfo) == 24, "AllocInfo ABI size mismatch");
static_assert(sizeof(V1_2::ImagePlane) == 16, "ImagePlane ABI size mismatch");

pthread_mutex_t g_vdiRegistryMu = PTHREAD_MUTEX_INITIALIZER;
LinearBuffer *g_vdiRegistryHead = nullptr;

__attribute__((constructor)) static void DijunBufferVdiOnLoad()
{
    dijun_buf_log::EmitIdentityOnce("constructor");
}

} // namespace

extern "C" IDisplayBufferVdi *CreateDisplayBufferVdi()
{
    dijun_buf_log::EmitIdentityOnce("CreateDisplayBufferVdi");
    LinearBuffer *obj = new (std::nothrow) LinearBuffer;
    if (obj != nullptr) {
        pthread_mutex_lock(&g_vdiRegistryMu);
        obj->regNext = g_vdiRegistryHead;
        g_vdiRegistryHead = obj;
        pthread_mutex_unlock(&g_vdiRegistryMu);
    }
    return obj;
}

extern "C" void DestroyDisplayBufferVdi(IDisplayBufferVdi *vdi)
{
    if (vdi == nullptr) {
        return;
    }
    LinearBuffer *found = nullptr;
    pthread_mutex_lock(&g_vdiRegistryMu);
    LinearBuffer **pp = &g_vdiRegistryHead;
    while (*pp != nullptr) {
        if (static_cast<const IDisplayBufferVdi *>(*pp) == vdi) {
            found = *pp;
            *pp = found->regNext;
            found->regNext = nullptr;
            break;
        }
        pp = &(*pp)->regNext;
    }
    pthread_mutex_unlock(&g_vdiRegistryMu);
    if (found != nullptr) {
        delete found;
    }
}

#ifdef DIJUN_HOST_TEST
extern "C" void dijun_buffer_set_afbc_override_for_test(int mode)
{
    g_testAfbcOverride.store(mode, std::memory_order_release);
}
#endif

} // namespace OHOS::HDI::Display::Buffer::V1_0

#define DIJUN_GRALLOC_PRIV_COMPAT_IMPL 1
#include "dijun_gralloc_priv_compat.h"
