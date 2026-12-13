/* SPDX-License-Identifier: Apache-2.0
 * Mod04 Douyin Horizontal-Stripe Fix: Display Buffer VDI Host Unit Test Suite
 * (Normal / ASan+UBSan+LSan / TSan)
 *
 * Verifies non-coherent XRING O1 DMA-BUF heap routing for HW-composited/sampled YUV
 * XComponent NativeWindow surfaces (default usage 0x409 = CPU_READ | MEM_DMA | HW_COMPOSER
 * produced by OH_NativeWindow_CreateNativeWindow 0x9 | RS CreateNodeAndSurface 0x408),
 * preserving cached HEAP_SYSTEM for RGBA UI, pure CPU YUV, camera/encoder CPU YUV, and
 * explicit USE_MEM_MMZ_CACHE, plus ENOENT/EACCES fallback, raw mmap oh_render parity,
 * odd-width/odd-height UV offset parity, and 4-thread TSan stress with 0 FD leak.
 */
#include "idisplay_buffer_vdi.h"
#include "mock_state.h"

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <mutex>
#include <string>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace OHOS::HDI::Display::Buffer::V1_0;
using namespace OHOS::HDI::Display::Buffer::V1_2;

extern "C" void dijun_buffer_set_afbc_override_for_test(int val);

namespace {

constexpr int MOCK_UNCACHED_HEAP_FD = 94001;
constexpr int MOCK_SYSTEM_HEAP_FD = 94002;
constexpr int MOCK_XR_HELPER_FD = 94004;

constexpr uint64_t kCpuRead = 1ULL << 0;
constexpr uint64_t kCpuWrite = 1ULL << 1;
constexpr uint64_t kMemDma = 1ULL << 3;
constexpr uint64_t kMemMmzCache = 1ULL << 5;
constexpr uint64_t kHwRender = 1ULL << 8;
constexpr uint64_t kHwTexture = 1ULL << 9;
constexpr uint64_t kHwComposer = 1ULL << 10;
constexpr uint64_t kProtected = 1ULL << 11;
constexpr uint64_t kCameraRead = 1ULL << 12;
constexpr uint64_t kCameraWrite = 1ULL << 13;
constexpr uint64_t kVideoEncoder = 1ULL << 14;
constexpr uint64_t kVideoDecoder = 1ULL << 15;
constexpr uint64_t kCpuReadOften = 1ULL << 16;
constexpr uint64_t kCpuHwBoth = 1ULL << 17;

constexpr uint32_t kMetaMagic = 0x444D5441U;
constexpr uint32_t kMetaVersion = 4U;
constexpr uint32_t kMetaFlagCachedHeap = 1U << 0;

struct MockHeapState {
    std::mutex mu;
    int failUncachedErrno = 0;
    std::unordered_map<int, int> fdHeap;
    std::unordered_map<int, size_t> fdSize;
    uint64_t syncCount = 0;
};

MockHeapState &State()
{
    static MockHeapState s;
    return s;
}

int CreateMemfd(size_t len)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, "mod04_dy_buf", 1U));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(len)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

size_t CountOpenFds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    size_t n = 0;
    while (struct dirent *e = readdir(d)) {
        if (e->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

bool ReadTailMeta(const BufferHandle &h, uint32_t &magic, uint32_t &ver, uint32_t &reserved0)
{
    if (h.fd < 0 || h.size < 4096) return false;
    void *p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, h.fd, static_cast<off_t>(h.size - 4096));
    if (p == MAP_FAILED) return false;
    const auto *b = static_cast<const uint8_t *>(p);
    std::memcpy(&magic, b + 0, 4);
    std::memcpy(&ver, b + 4, 4);
    std::memcpy(&reserved0, b + 24, 4);
    munmap(p, 4096);
    return true;
}

int gFailCount = 0;
#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            gFailCount++;                                                                \
            std::exit(1);                                                                \
        }                                                                                \
    } while (0)

} // namespace

extern "C" {
int __real_open(const char *pathname, int flags, ...);
int __real_ioctl(int fd, unsigned long request, ...);
int __real_close(int fd);
int __real_stat(const char *pathname, struct stat *statbuf);
ssize_t __real_getxattr(const char *path, const char *name, void *value, size_t size);

int __wrap_open(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (pathname) {
        if (std::strcmp(pathname, "/dev/dma_heap/system-uncached") == 0) {
            std::lock_guard<std::mutex> lk(State().mu);
            if (State().failUncachedErrno != 0) {
                errno = State().failUncachedErrno;
                return -1;
            }
            return MOCK_UNCACHED_HEAP_FD;
        }
        if (std::strcmp(pathname, "/dev/dma_heap/system") == 0) {
            return MOCK_SYSTEM_HEAP_FD;
        }
        if (std::strcmp(pathname, "/dev/xr_dmabuf_helper") == 0) {
            return MOCK_XR_HELPER_FD;
        }
    }
    return (flags & O_CREAT) ? __real_open(pathname, flags, mode) : __real_open(pathname, flags);
}

int __wrap_ioctl(int fd, unsigned long request, ...)
{
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD) {
        if (request == DMA_HEAP_IOCTL_ALLOC && arg) {
            auto *a = static_cast<struct dma_heap_allocation_data *>(arg);
            int mfd = CreateMemfd(static_cast<size_t>(a->len));
            if (mfd < 0) {
                errno = ENOMEM;
                return -1;
            }
            a->fd = static_cast<uint32_t>(mfd);
            std::lock_guard<std::mutex> lk(State().mu);
            State().fdHeap[mfd] = fd;
            State().fdSize[mfd] = static_cast<size_t>(a->len);
            return 0;
        }
        errno = ENOTTY;
        return -1;
    }
    if (fd == MOCK_XR_HELPER_FD) {
        return 0;
    }
    if (request == DMA_BUF_IOCTL_SYNC) {
        std::lock_guard<std::mutex> lk(State().mu);
        if (State().fdHeap.count(fd) != 0U) {
            State().syncCount++;
            return 0;
        }
    }
    return __real_ioctl(fd, request, arg);
}

int __wrap_close(int fd)
{
    if (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD || fd == MOCK_XR_HELPER_FD) {
        return 0;
    }
    {
        std::lock_guard<std::mutex> lk(State().mu);
        State().fdHeap.erase(fd);
        State().fdSize.erase(fd);
    }
    return __real_close(fd);
}

int __wrap_stat(const char *pathname, struct stat *statbuf)
{
    return __real_stat(pathname, statbuf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
    return __real_getxattr(path, name, value, size);
}
} // extern "C"

int main()
{
    dijun_buffer_set_afbc_override_for_test(0);
    IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
    CHECK(vdi != nullptr);

    const size_t fdStart = CountOpenFds();

    /* 1. Douyin XComponent default NativeWindow usage (0x409) & variants -> HEAP_UNCACHED */
    {
        const struct {
            uint32_t w;
            uint32_t h;
            uint32_t expSpStride;
        } dims[] = {
            {576U, 1024U, 640U},
            {720U, 1280U, 768U},
            {720U, 1282U, 768U},
            {1080U, 1920U, 1152U},
            {1280U, 720U, 1280U},
            {1627U, 2892U, 1664U},
            {1624U, 2887U, 1664U},
            {1797U, 3194U, 1920U},
        };
        const uint64_t hwYuvUsages[] = {
            kCpuRead | kMemDma | kHwComposer,                          /* 0x409 exact XComponent */
            kCpuRead | kCpuWrite | kMemDma | kHwComposer,              /* 0x40b */
            kCpuRead | kMemDma | kHwTexture,                           /* 0x209 */
            kCpuRead | kMemDma | kHwTexture | kHwComposer,             /* 0x609 */
            kCpuRead | kCpuWrite | kMemDma | kHwRender | kHwTexture | kHwComposer, /* 0x70b */
            kCpuReadOften | kMemDma | kHwComposer,                     /* 0x10408 */
            kCpuHwBoth | kMemDma | kHwComposer,                        /* 0x20408 */
        };
        const uint32_t yuvFmts[] = {
            24U, 25U, 35U, 36U, 28U, 29U, 22U, 23U, 26U, 27U,
            54U,          /* legacy HAL P010 -> 35 */
            0x32315659U,  /* legacy HAL YV12 -> 29 */
        };
        for (const auto &d : dims) {
            for (uint64_t u : hwYuvUsages) {
                BufferHandle *bh = nullptr;
                CHECK(vdi->AllocMem({d.w, d.h, u, 24U, 0U}, bh) == 0 && bh != nullptr);
                CHECK(static_cast<uint32_t>(bh->width) == d.w);
                CHECK(static_cast<uint32_t>(bh->height) == d.h);
                CHECK(static_cast<uint32_t>(bh->stride) == d.expSpStride);
                {
                    std::lock_guard<std::mutex> lk(State().mu);
                    CHECK(State().fdHeap[bh->fd] == MOCK_UNCACHED_HEAP_FD);
                }
                uint32_t magic = 0, ver = 0, res0 = 0;
                CHECK(ReadTailMeta(*bh, magic, ver, res0));
                CHECK(magic == kMetaMagic && ver == kMetaVersion);
                CHECK((res0 & kMetaFlagCachedHeap) == 0U);
                vdi->FreeMem(*bh);
            }
        }
        for (uint32_t fmt : yuvFmts) {
            BufferHandle *bh = nullptr;
            const uint64_t u = kCpuRead | kMemDma | kHwComposer; /* 0x409 */
            CHECK(vdi->AllocMem({576U, 1024U, u, fmt, 0U}, bh) == 0 && bh != nullptr);
            {
                std::lock_guard<std::mutex> lk(State().mu);
                CHECK(State().fdHeap[bh->fd] == MOCK_UNCACHED_HEAP_FD);
            }
            uint32_t magic = 0, ver = 0, res0 = 0;
            CHECK(ReadTailMeta(*bh, magic, ver, res0));
            CHECK((res0 & kMetaFlagCachedHeap) == 0U);
            vdi->FreeMem(*bh);
        }
    }

    /* 2. Strict non-regression exclusions -> MUST stay HEAP_SYSTEM (cached) */
    {
        const struct {
            uint32_t w;
            uint32_t h;
            uint64_t usage;
            uint32_t fmt;
            int expHeap;
        } guardCases[] = {
            /* Explicit USE_MEM_MMZ_CACHE opt-in */
            {720U, 1280U, kCpuRead | kMemDma | kMemMmzCache | kHwComposer, 24U, MOCK_SYSTEM_HEAP_FD},
            {720U, 1280U, kCpuRead | kCpuWrite | kMemDma | kMemMmzCache | kHwTexture, 24U, MOCK_SYSTEM_HEAP_FD},
            /* Camera and video-encoder CPU paths */
            {1920U, 1080U, kCpuRead | kMemDma | kHwComposer | kCameraWrite, 24U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kCpuRead | kMemDma | kHwTexture | kCameraRead, 24U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kCpuRead | kMemDma | kHwComposer | kVideoEncoder, 24U, MOCK_SYSTEM_HEAP_FD},
            /* Pure CPU YUV without HW_ONLY_MASK */
            {1920U, 1080U, kCpuRead | kMemDma, 24U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kCpuRead | kCpuWrite | kMemDma, 24U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kCpuReadOften | kCpuWrite | kMemDma, 28U, MOCK_SYSTEM_HEAP_FD},
            /* 1D YUV storage */
            {4096U, 1U, kCpuRead | kCpuWrite | kMemDma, 24U, MOCK_SYSTEM_HEAP_FD},
            /* RGBA / BGRA / RGB565 with CPU access stay cached */
            {1080U, 1920U, kCpuRead | kMemDma | kHwComposer, 12U, MOCK_SYSTEM_HEAP_FD},
            {1080U, 1920U, kCpuRead | kCpuWrite | kMemDma | kHwRender | kHwComposer, 12U, MOCK_SYSTEM_HEAP_FD},
            {1080U, 1920U, kCpuWrite | kMemDma | kHwTexture | kHwComposer, 20U, MOCK_SYSTEM_HEAP_FD},
            {1080U, 1920U, kCpuRead | kMemDma | kHwComposer, 3U, MOCK_SYSTEM_HEAP_FD},
            /* Pure HW RGB & VDEC always uncached */
            {1080U, 1920U, kMemDma | kHwRender | kHwTexture | kHwComposer, 12U, MOCK_UNCACHED_HEAP_FD},
            {576U, 1024U, kCpuRead | kMemDma | kVideoDecoder | kMemMmzCache, 24U, MOCK_UNCACHED_HEAP_FD},
            {720U, 1280U, kMemDma | kVideoDecoder, 24U, MOCK_UNCACHED_HEAP_FD},
        };
        for (const auto &c : guardCases) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({c.w, c.h, c.usage, c.fmt, 0U}, bh) == 0 && bh != nullptr);
            {
                std::lock_guard<std::mutex> lk(State().mu);
                CHECK(State().fdHeap[bh->fd] == c.expHeap);
            }
            uint32_t magic = 0, ver = 0, res0 = 0;
            CHECK(ReadTailMeta(*bh, magic, ver, res0));
            const bool expCached = (c.expHeap == MOCK_SYSTEM_HEAP_FD);
            CHECK(((res0 & kMetaFlagCachedHeap) != 0U) == expCached);
            vdi->FreeMem(*bh);
        }
        /* USE_PROTECTED remains strictly Fail-Closed (-5) */
        BufferHandle *prot = nullptr;
        CHECK(vdi->AllocMem({1627U, 2892U, kCpuRead | kMemDma | kHwComposer | kProtected, 24U, 0U}, prot) == -5);
        CHECK(prot == nullptr);
    }

    /* 3. Graceful fallback on /dev/dma_heap/system-uncached ENOENT and EACCES */
    for (int err : {ENOENT, EACCES}) {
        {
            std::lock_guard<std::mutex> lk(State().mu);
            State().failUncachedErrno = err;
        }
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1627U, 2892U, kCpuRead | kMemDma | kHwComposer, 24U, 0U}, bh) == 0 && bh != nullptr);
        {
            std::lock_guard<std::mutex> lk(State().mu);
            CHECK(State().fdHeap[bh->fd] == MOCK_SYSTEM_HEAP_FD);
            State().failUncachedErrno = 0;
        }
        uint32_t magic = 0, ver = 0, res0 = 0;
        CHECK(ReadTailMeta(*bh, magic, ver, res0));
        CHECK((res0 & kMetaFlagCachedHeap) != 0U);
        vdi->FreeMem(*bh);
    }

    /* 4. Simulated Douyin oh_render.cpp raw mmap(PROT_WRITE)+memcpy()+munmap() without FlushCache
     *    + GetImageLayout UV offset parity (stride * height) on odd width & odd height */
    {
        const struct {
            uint32_t w;
            uint32_t h;
            uint32_t expStride;
        } renderDims[] = {
            {576U, 1024U, 640U},
            {720U, 1280U, 768U},
            {1627U, 2892U, 1664U},
            {1624U, 2887U, 1664U},
        };
        for (const auto &d : renderDims) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({d.w, d.h, kCpuRead | kMemDma | kHwComposer, 24U, 0U}, bh) == 0 && bh != nullptr);
            CHECK(static_cast<uint32_t>(bh->stride) == d.expStride);

            ImageLayout layout{};
            CHECK(vdi->GetImageLayout(*bh, layout) == 0);
            CHECK(layout.planes.size() >= 2U);
            const uint64_t expectedUvOff = static_cast<uint64_t>(d.expStride) * static_cast<uint64_t>(d.h);
            CHECK(layout.planes[0].offset == 0U);
            CHECK(layout.planes[1].offset == expectedUvOff);

            const uint64_t uvRows = (static_cast<uint64_t>(d.h) + 1ULL) / 2ULL;
            const uint64_t tailStart = static_cast<uint64_t>(bh->size) - 4096ULL;
            CHECK(expectedUvOff + static_cast<uint64_t>(d.expStride) * uvRows <= tailStart);

            /* oh_render::draw writes PROT_WRITE directly with zero DMA_BUF_IOCTL_SYNC */
            void *wmap = mmap(nullptr, static_cast<size_t>(bh->size), PROT_WRITE, MAP_SHARED, bh->fd, 0);
            CHECK(wmap != MAP_FAILED);
            auto *wp = static_cast<uint8_t *>(wmap);
            wp[0] = 0x5AU;
            wp[expectedUvOff - 1U] = 0xA5U;
            wp[expectedUvOff] = 0x3CU;
            wp[expectedUvOff + static_cast<uint64_t>(d.expStride) * (uvRows - 1U) + ((d.w + 1U) & ~1U) - 1U] = 0xC3U;
            CHECK(munmap(wmap, static_cast<size_t>(bh->size)) == 0);

            /* Verify DMTA tail metadata survived untouched and pixel values landed in backing fd */
            uint32_t magic = 0, ver = 0, res0 = 0;
            CHECK(ReadTailMeta(*bh, magic, ver, res0));
            CHECK(magic == kMetaMagic && ver == kMetaVersion && (res0 & kMetaFlagCachedHeap) == 0U);

            void *rmap = mmap(nullptr, static_cast<size_t>(bh->size), PROT_READ, MAP_SHARED, bh->fd, 0);
            CHECK(rmap != MAP_FAILED);
            const auto *rp = static_cast<const uint8_t *>(rmap);
            CHECK(rp[0] == 0x5AU);
            CHECK(rp[expectedUvOff - 1U] == 0xA5U);
            CHECK(rp[expectedUvOff] == 0x3CU);
            CHECK(rp[expectedUvOff + static_cast<uint64_t>(d.expStride) * (uvRows - 1U) + ((d.w + 1U) & ~1U) - 1U] == 0xC3U);
            CHECK(munmap(rmap, static_cast<size_t>(bh->size)) == 0);
            vdi->FreeMem(*bh);
        }

        /* Also verify NV21 (25) and YV12 (29) odd-height (1624x2887) oh_render::draw layout parity */
        {
            BufferHandle *bh25 = nullptr;
            CHECK(vdi->AllocMem({1624U, 2887U, kCpuRead | kMemDma | kHwComposer, 25U, 0U}, bh25) == 0 && bh25);
            ImageLayout l25{};
            CHECK(vdi->GetImageLayout(*bh25, l25) == 0 && l25.planes.size() == 3U);
            const uint64_t uv25 = static_cast<uint64_t>(bh25->stride) * 2887ULL;
            CHECK(l25.planes[2].offset == uv25 && l25.planes[1].offset == uv25 + 1ULL);
            vdi->FreeMem(*bh25);

            BufferHandle *bh29 = nullptr;
            CHECK(vdi->AllocMem({1624U, 2887U, kCpuRead | kMemDma | kHwComposer, 29U, 0U}, bh29) == 0 && bh29);
            CHECK((static_cast<uint32_t>(bh29->stride) % 256U) == 0U);
            ImageLayout l29{};
            CHECK(vdi->GetImageLayout(*bh29, l29) == 0 && l29.planes.size() == 3U);
            const uint64_t vOff = static_cast<uint64_t>(bh29->stride) * 2887ULL;
            const uint64_t cStride = static_cast<uint64_t>(bh29->stride) / 2ULL;
            const uint64_t cRows = (2887ULL + 1ULL) / 2ULL;
            CHECK(l29.planes[2].offset == vOff);
            CHECK(l29.planes[1].offset == vOff + cStride * cRows);
            CHECK(vOff + cStride * cRows * 2ULL <= static_cast<uint64_t>(bh29->size) - 4096ULL);
            vdi->FreeMem(*bh29);
        }
    }

    /* 5. 4-thread concurrent TSan stress across mixed cached/uncached allocations & 0 FD leak */
    {
        std::atomic<int> okOps{0};
        std::vector<std::thread> thrs;
        for (int t = 0; t < 4; ++t) {
            thrs.emplace_back([&, t]() {
                for (int i = 0; i < 40; ++i) {
                    const uint32_t sel = static_cast<uint32_t>((t + i) % 4);
                    uint32_t w = (sel == 0) ? 1627U : ((sel == 1) ? 576U : ((sel == 2) ? 720U : 1080U));
                    uint32_t h = (sel == 0) ? 2892U : ((sel == 1) ? 1024U : ((sel == 2) ? 1280U : 1920U));
                    uint32_t fmt = (sel == 3) ? 12U : 24U;
                    uint64_t u = (sel == 2) ? (kCpuRead | kMemDma | kMemMmzCache | kHwComposer)
                                            : (kCpuRead | kMemDma | kHwComposer);
                    int expHeap = (sel == 0 || sel == 1) ? MOCK_UNCACHED_HEAP_FD : MOCK_SYSTEM_HEAP_FD;
                    BufferHandle *bh = nullptr;
                    CHECK(vdi->AllocMem({w, h, u, fmt, 0U}, bh) == 0 && bh != nullptr);
                    {
                        std::lock_guard<std::mutex> lk(State().mu);
                        CHECK(State().fdHeap[bh->fd] == expHeap);
                    }
                    ImageLayout lay{};
                    if (fmt == 24U) {
                        CHECK(vdi->GetImageLayout(*bh, lay) == 0);
                        CHECK(lay.planes[1].offset == static_cast<uint64_t>(bh->stride) * h);
                    }
                    void *p = vdi->Mmap(*bh);
                    CHECK(p != nullptr);
                    CHECK(vdi->Unmap(*bh) == 0);
                    vdi->FreeMem(*bh);
                    okOps.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto &th : thrs) th.join();
        CHECK(okOps.load() == 160);
    }

    const size_t fdEnd = CountOpenFds();
    CHECK(fdEnd == fdStart);
    DestroyDisplayBufferVdi(vdi);
    std::printf("PASS: test_mod04_douyin_buffer_cache (all assertions green, fd_delta=0)\n");
    return gFailCount ? 1 : 0;
}
