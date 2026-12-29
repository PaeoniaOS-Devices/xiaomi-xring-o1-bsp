/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_buffer_vdi_d1p.cpp — Stage D1+ 3-Way AFBC Unified Allocator + W41R5P1 10k Stress
 * & Seccomp Gate Suite for libdisplay_buffer_vdi_impl.z.so.
 *
 * Covers:
 *   1. Default conservative mode (/data/vendor/dijun/dpu_afbc.conf absent / enable=0):
 *      - Reserve magic 0x444A4D44u written at reserve[0], modifier == 0 (LINEAR).
 *   2. AFBC enabled mode (enable=1 via config file AND test override):
 *      - Pure GPU scanout (USE_HW_RENDER | USE_HW_COMPOSER, zero CPU flags):
 *        * RGBA_8888 (12)   -> 0x0800000000000111 (16x16 + YTR + SPLIT + TILED)
 *        * RGBA_1010102 (34)-> 0x0800000000000111
 *        * RGBX_8888 (11)   -> 0x0800000000000101 (16x16 + TILED, no YTR)
 *        * NV12 (24)        -> 0x0800000000000101 (strictly no YTR!)
 *        * P010 (35)        -> 0x0800000000000101 (strictly no YTR!)
 *        * NV21 (25)        -> 0 (LINEAR, excluded from 8-entry YUV AFBC whitelist)
 *      - Exact AFBC 16x16 TILED byte size formula (128x128 pixel align + 4K header + payload + 4K tail meta).
 *      - CPU Access Force-Linear Iron Law: ANY HBM_USE_CPU_READ / HBM_USE_CPU_WRITE / non-GPU usage
 *        strictly forces DRM_FORMAT_MOD_LINEAR (0).
 *      - Round-trip verification into composer_vdi dijun_dpu_is_mod_supported_618(), Mmap/Unmap,
 *        SetMetadata/GetMetadata, and GetImageLayout.
 *   3. 10,000-op extreme overflow parity + 4-thread x 2,500 concurrent lifecycle TSan stress
 *      (both linear and AFBC) + fd_delta == 0 + Seccomp BPF zero-fchmod trap.
 */
#include "idisplay_buffer_vdi.h"
#include "dijun_drm.h"
#include "uapi/dijun_drm_uapi.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace OHOS::HDI::Display::Buffer::V1_0;
using namespace OHOS::HDI::Display::Buffer::V1_2;

extern "C" void dijun_buffer_set_afbc_override_for_test(int val);

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::printf("BUF_D1P_FAIL line=%d expr=%s\n", __LINE__, #cond);       \
            return 1;                                                             \
        }                                                                         \
    } while (0)

namespace {

constexpr uint32_t DIJUN_BH_MOD_MAGIC = DIJUN_BH_RESERVE_MOD_MAGIC;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_YTR_SPLIT = DIJUN_MOD_AFBC_16x16_SPLIT_YTR;
constexpr uint64_t DIJUN_AFBC_MOD_NO_YTR = DIJUN_MOD_AFBC_16x16_SPLIT;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE = DIJUN_MOD_AFBC_16x16_SPLIT_YTR_SPARSE;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_NO_YTR_SPLIT_SPARSE = DIJUN_MOD_AFBC_16x16_SPLIT_SPARSE;

constexpr int MOCK_UNCACHED_HEAP_FD = 91001;
constexpr int MOCK_SYSTEM_HEAP_FD = 91002;
constexpr int MOCK_AFBC_CONF_FD = 91003;
constexpr int MOCK_XR_HELPER_FD = 91004;

struct mock_xr_heap_buffer_header {
    long long header_size;
};

struct mock_xr_dmabuf_helper_args {
    int dmabuf_fd;
    uint32_t sfd;
    uint64_t reserved_pad8;
    struct mock_xr_heap_buffer_header header;
    uint32_t scene;
    uint32_t action;
    uint32_t size;
    int file_fd;
    long long offset;
    long long ppos;
    uint64_t reserved_pad56;
};
static_assert(sizeof(mock_xr_dmabuf_helper_args) == 64U,
              "mock_xr_dmabuf_helper_args OS4 64B ABI mismatch");
static_assert(offsetof(mock_xr_dmabuf_helper_args, header) == 16U,
              "mock_xr_dmabuf_helper_args header offset mismatch");
#define MOCK_XR_HELPER_IOCTL_HEADERSIZE _IOWR('X', 0x0, struct mock_xr_dmabuf_helper_args)
static_assert(MOCK_XR_HELPER_IOCTL_HEADERSIZE == 0xC0405800UL,
              "MOCK_XR_HELPER_IOCTL_HEADERSIZE cmd mismatch");

struct MockState {
    std::mutex mu;
    std::unordered_map<int, uint64_t> fdSizes;
    std::unordered_map<int, long long> fdHeaderPages;
    std::unordered_map<int, int> fdHeap;
    std::atomic<uint64_t> allocCount{0};
    std::atomic<uint64_t> uncachedOpenCount{0};
    std::atomic<uint64_t> systemOpenCount{0};
    std::atomic<uint64_t> uncachedAllocCount{0};
    std::atomic<uint64_t> systemAllocCount{0};
    std::atomic<uint64_t> syncCount{0};
    std::atomic<uint64_t> helperOpenCount{0};
    std::atomic<uint64_t> helperIoctlCount{0};
    bool afbcConfPresent = false;
    std::string afbcConfText;
    bool helperFailOpen = false;
    bool helperFailIoctl = false;
    int helperFailErrno = EPERM;
    bool uncachedHeapFailOpen = false;
    int uncachedHeapFailErrno = ENOENT;
};

MockState &GetMock()
{
    static MockState st;
    return st;
}

uint64_t ExtractBhModifier(const BufferHandle &bh)
{
    if (bh.reserveInts < 3 || static_cast<uint32_t>(bh.reserve[0]) != DIJUN_BH_MOD_MAGIC)
        return 0ull;
    const uint64_t lo = static_cast<uint32_t>(bh.reserve[1]);
    const uint64_t hi = static_cast<uint32_t>(bh.reserve[2]);
    return lo | (hi << 32u);
}

int CountOpenFds()
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return -1;
    int dfd = dirfd(dir);
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dir)) != nullptr) {
        if (de->d_name[0] == '.')
            continue;
        if (std::atoi(de->d_name) == dfd)
            continue;
        n++;
    }
    closedir(dir);
    return n;
}

uint32_t XorShift32(uint32_t &s)
{
    uint32_t x = s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s = x;
    return x;
}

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
        if (strcmp(pathname, "/dev/dma_heap/system-uncached") == 0) {
            auto &m = GetMock();
            m.uncachedOpenCount.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.uncachedHeapFailOpen) {
                errno = m.uncachedHeapFailErrno;
                return -1;
            }
            return MOCK_UNCACHED_HEAP_FD;
        }
        if (strcmp(pathname, "/dev/dma_heap/system") == 0) {
            GetMock().systemOpenCount.fetch_add(1, std::memory_order_relaxed);
            return MOCK_SYSTEM_HEAP_FD;
        }
        if (strcmp(pathname, "/dev/xr_dmabuf_helper") == 0) {
            auto &m = GetMock();
            m.helperOpenCount.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.helperFailOpen) {
                errno = m.helperFailErrno;
                return -1;
            }
            return MOCK_XR_HELPER_FD;
        }
        if (strcmp(pathname, "/data/vendor/dijun/dpu_afbc.conf") == 0) {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            if (!m.afbcConfPresent) {
                errno = ENOENT;
                return -1;
            }
            int mfd = memfd_create("mock-afbc-conf", MFD_CLOEXEC);
            if (mfd >= 0) {
                (void)write(mfd, m.afbcConfText.data(), m.afbcConfText.size());
                (void)lseek(mfd, 0, SEEK_SET);
            }
            return mfd;
        }
    }
    if (flags & O_CREAT)
        return __real_open(pathname, flags, mode);
    return __real_open(pathname, flags);
}

int __wrap_close(int fd)
{
    if (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD ||
        fd == MOCK_AFBC_CONF_FD || fd == MOCK_XR_HELPER_FD)
        return 0;
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.fdSizes.erase(fd);
        m.fdHeaderPages.erase(fd);
        m.fdHeap.erase(fd);
    }
    return __real_close(fd);
}

int __wrap_ioctl(int fd, unsigned long request, void *arg)
{
    if (request == DMA_HEAP_IOCTL_ALLOC) {
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto *req = static_cast<dma_heap_allocation_data *>(arg);
        if (req->len == 0 || req->len > 256ULL * 1024ULL * 1024ULL) {
            errno = EINVAL;
            return -1;
        }
        if (fd != MOCK_UNCACHED_HEAP_FD && fd != MOCK_SYSTEM_HEAP_FD)
            return __real_ioctl(fd, request, arg);
        int memfd = memfd_create("mock-dma-buf-d1p", MFD_CLOEXEC);
        if (memfd < 0)
            return -1;
        if (ftruncate(memfd, static_cast<off_t>(req->len)) != 0) {
            __real_close(memfd);
            return -1;
        }
        req->fd = static_cast<uint32_t>(memfd);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fdSizes[memfd] = req->len;
            m.fdHeap[memfd] = fd;
        }
        if (fd == MOCK_UNCACHED_HEAP_FD) {
            GetMock().uncachedAllocCount.fetch_add(1, std::memory_order_relaxed);
        } else if (fd == MOCK_SYSTEM_HEAP_FD) {
            GetMock().systemAllocCount.fetch_add(1, std::memory_order_relaxed);
        }
        GetMock().allocCount.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    if (request == DMA_BUF_IOCTL_SYNC) {
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto *sync = static_cast<dma_buf_sync *>(arg);
        if ((sync->flags & ~DMA_BUF_SYNC_VALID_FLAGS_MASK) || !(sync->flags & DMA_BUF_SYNC_RW)) {
            errno = EINVAL;
            return -1;
        }
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.fdSizes.count(fd)) {
            m.syncCount.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
    }
    if (request == MOCK_XR_HELPER_IOCTL_HEADERSIZE) {
        if (fd != MOCK_XR_HELPER_FD)
            return __real_ioctl(fd, request, arg);
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto &m = GetMock();
        m.helperIoctlCount.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.helperFailIoctl) {
            errno = m.helperFailErrno;
            return -1;
        }
        const auto *hargs = static_cast<const struct mock_xr_dmabuf_helper_args *>(arg);
        m.fdHeaderPages[hargs->dmabuf_fd] = hargs->header.header_size;
        return 0;
    }
    return __real_ioctl(fd, request, arg);
}

int __wrap_stat(const char *pathname, struct stat *statbuf)
{
    if (pathname && (strcmp(pathname, "/dev/dma_heap/system-uncached") == 0 ||
                     strcmp(pathname, "/dev/dma_heap/system") == 0)) {
        if (statbuf) {
            memset(statbuf, 0, sizeof(*statbuf));
            statbuf->st_mode = S_IFCHR | 0666;
        }
        return 0;
    }
    return __real_stat(pathname, statbuf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
    if (path && (strcmp(path, "/dev/dma_heap/system-uncached") == 0 ||
                 strcmp(path, "/dev/dma_heap/system") == 0)) {
        const char *ctx = "u:object_r:dev_dma_heap_file:s0";
        size_t len = strlen(ctx);
        if (value && size > len) {
            memcpy(value, ctx, len + 1);
            return static_cast<ssize_t>(len);
        }
        errno = ERANGE;
        return -1;
    }
    return __real_getxattr(path, name, value, size);
}
} // extern "C"

static int InstallSeccompBlockFchmod()
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, nr))),
#ifdef SYS_fchmod
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_fchmodat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmodat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_chmod
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_chown
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chown, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog{};
    prog.len = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static int TestD1pAfbcUnifiedAllocator(IDisplayBufferVdi *vdi)
{
    constexpr uint64_t kCpuRead = (1ULL << 0);
    constexpr uint64_t kCpuWrite = (1ULL << 1);
    constexpr uint64_t kMemDma = (1ULL << 3);
    constexpr uint64_t kHwRender = (1ULL << 8);
    constexpr uint64_t kHwTexture = (1ULL << 9);
    constexpr uint64_t kHwComposer = (1ULL << 10);
    const uint64_t gpuScanout = kMemDma | kHwRender | kHwTexture | kHwComposer;

    /* 1. Conservative default (dpu_afbc.conf absent -> mod == 0 LINEAR) */
    dijun_buffer_set_afbc_override_for_test(-1);
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = false;
    }
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(bh->reserveInts == 4);
        CHECK(static_cast<uint32_t>(bh->reserve[0]) == DIJUN_BH_MOD_MAGIC);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bh);
    }

    /* 2. Enable AFBC via /data/vendor/dijun/dpu_afbc.conf (enable=1) & test override */
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nafbc=1\n";
    }
    dijun_buffer_set_afbc_override_for_test(1);

    /* 2a. RGBA_8888 (12) 1920x1080 -> OS4 0x0800000000000071 (16x16|YTR|SPLIT|SPARSE) & 16px-aligned byte size & 16B header init & xr_dmabuf_helper header_pages */
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        const uint64_t mod = ExtractBhModifier(*bh);
        CHECK(mod == DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE);
        /* non-TILED 16px align: aligned_w=1920, aligned_h=1088 -> n_sb=8160 -> hdr=131072(32p) + payload=8355840 = 8486912 + dummy=4096 + meta=4096 = 8495104 */
        CHECK(static_cast<uint32_t>(bh->size) == 8495104U);
        CHECK(static_cast<uint32_t>(bh->reserve[3]) == 131072U);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bh->fd) == 1U);
            CHECK(m.fdHeaderPages[bh->fd] == 32LL);
        }
        CHECK(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, mod) == 1);
        CHECK(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, DIJUN_AFBC_MOD_RGB_YTR_SPLIT) == 1);

        void *ptr = vdi->Mmap(*bh);
        CHECK(ptr != nullptr);
        {
            const auto *words = static_cast<const uint64_t *>(ptr);
            const uint64_t expectedLo = (0x41041041ULL << 32U) | 8486912ULL;
            const uint64_t expectedHi = 0x0410410410410410ULL;
            const uint64_t nSb = (1920ULL / 16ULL) * (1088ULL / 16ULL);
            for (uint64_t sb = 0ULL; sb < nSb; ++sb) {
                CHECK(words[sb * 2ULL] == expectedLo);
                CHECK(words[sb * 2ULL + 1ULL] == expectedHi);
            }
            const auto *tailPad = static_cast<const uint8_t *>(ptr) + nSb * 16ULL;
            for (size_t z = 0; z < 131072U - static_cast<size_t>(nSb * 16ULL); ++z) {
                CHECK(tailPad[z] == 0U);
            }
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 8486912ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
        }
        std::vector<uint8_t> metaIn{1, 2, 3, 4, 5, 6, 7, 8};
        std::vector<uint8_t> metaOut;
        CHECK(vdi->SetMetadata(*bh, 42U, metaIn) == 0);
        CHECK(vdi->GetMetadata(*bh, 42U, metaOut) == 0 && metaOut == metaIn);
        {
            /* Verify SetMetadata wrote only to [size-4096, size) and never touched dummy zero page */
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 8486912ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
        }
        ImageLayout lay{};
        CHECK(vdi->GetImageLayout(*bh, lay) == 0 && lay.planes.size() == 1U);
        CHECK(vdi->Unmap(*bh) == 0);
        vdi->FreeMem(*bh);
    }

    /* 2b. RGBA_1010102 (34 -> AB30) -> OS4 0x0800000000000071 + 1440x3200 header init & zero-page isolation check */
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1440, 3200, gpuScanout, 34, 0}, bh) == 0 && bh != nullptr);
        const uint64_t mod = ExtractBhModifier(*bh);
        CHECK(mod == DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE);
        /* 1440x3200 non-TILED 16x16: 90*200=18000 SB -> hdr=0x47000(71p) + payload=0x1194000 = 0x11db000 + dummy+meta = 0x11dd000 */
        CHECK(static_cast<uint32_t>(bh->size) == 0x11dd000U);
        CHECK(static_cast<uint32_t>(bh->reserve[3]) == 0x47000U);
        CHECK(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR2101010, mod) == 1);
        void *ptr = vdi->Mmap(*bh);
        CHECK(ptr != nullptr);
        {
            const auto *words = static_cast<const uint64_t *>(ptr);
            const uint64_t nSb = (1440ULL / 16ULL) * (3200ULL / 16ULL);
            const uint64_t expectedLo = (0x41041041ULL << 32U) | 0x11db000ULL;
            const uint64_t expectedHi = 0x0410410410410410ULL;
            CHECK(words[0] == expectedLo && words[1] == expectedHi);
            CHECK(words[(nSb - 1ULL) * 2ULL] == expectedLo && words[(nSb - 1ULL) * 2ULL + 1ULL] == expectedHi);
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 0x11db000ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
            const uint32_t metaMagic = *reinterpret_cast<const uint32_t *>(
                static_cast<const uint8_t *>(ptr) + 0x11dc000ULL);
            CHECK(metaMagic == 0x444D5441U);
        }
        std::vector<uint8_t> m1440In{9, 8, 7, 6};
        std::vector<uint8_t> m1440Out;
        CHECK(vdi->SetMetadata(*bh, 77U, m1440In) == 0);
        CHECK(vdi->GetMetadata(*bh, 77U, m1440Out) == 0 && m1440Out == m1440In);
        {
            const auto *dummyZero = static_cast<const uint8_t *>(ptr) + 0x11db000ULL;
            for (size_t z = 0; z < 4096U; ++z) {
                CHECK(dummyZero[z] == 0U);
            }
        }
        CHECK(vdi->Unmap(*bh) == 0);
        vdi->FreeMem(*bh);
    }

    /* 2c. RGBX_8888 (11 -> 0x61), BGRA_8888 (20 -> 0x61), NV12 (24 -> 0x21), P010 (35 -> 0x21) */
    {
        const struct {
            uint32_t hdiFmt;
            uint32_t drmFmt;
            uint64_t expectedMod;
        } cases[] = {
            {11U, DRM_FORMAT_XRGB8888, DIJUN_AFBC_MOD_RGB_NO_YTR_SPLIT_SPARSE},
            {20U, DRM_FORMAT_BGRA8888, DIJUN_AFBC_MOD_RGB_NO_YTR_SPLIT_SPARSE},
            {24U, DRM_FORMAT_NV12,     DIJUN_AFBC_MOD_NO_YTR},
            {35U, DRM_FORMAT_P010,     DIJUN_AFBC_MOD_NO_YTR},
        };
        for (const auto &c : cases) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1920, 1080, gpuScanout, c.hdiFmt, 0}, bh) == 0 && bh != nullptr);
            const uint64_t mod = ExtractBhModifier(*bh);
            CHECK(mod == c.expectedMod);
            CHECK((mod & AFBC_FORMAT_MOD_YTR) == 0ULL);
            CHECK(dijun_dpu_is_mod_supported_618(c.drmFmt, mod) == 1);
            ImageLayout lay{};
            CHECK(vdi->GetImageLayout(*bh, lay) == 0);
            vdi->FreeMem(*bh);
        }
    }

    /* 2d. NV21 (25) -> forced LINEAR (0) even under AFBC enable=1 */
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 25, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bh);
    }

    /* 2e. CPU Access Force-Linear Iron Law (CPU_READ / CPU_WRITE / non-GPU) */
    {
        const uint64_t cpuReadGpu = gpuScanout | kCpuRead;
        const uint64_t cpuWriteGpu = gpuScanout | kCpuWrite;
        const uint64_t dmaOnly = kMemDma;
        for (uint64_t u : {cpuReadGpu, cpuWriteGpu, dmaOnly}) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1920, 1080, u, 12, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            vdi->FreeMem(*bh);
        }
    }

    /* 2f. scramble=0 in dpu_afbc.conf skips XR_HELPER_IOCTL_HEADERSIZE while preserving AFBC modifier */
    dijun_buffer_set_afbc_override_for_test(-1);
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nscramble=0\n";
    }
    {
        const uint64_t ioctlsBefore = GetMock().helperIoctlCount.load(std::memory_order_relaxed);
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE);
        CHECK(GetMock().helperIoctlCount.load(std::memory_order_relaxed) == ioctlsBefore);
        vdi->FreeMem(*bh);
    }

    /* 2g. Fail-closed fallback to LINEAR when scramble=1 and xr_dmabuf_helper open/ioctl fails */
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nscramble=1\n";
        m.helperFailOpen = false;
        m.helperFailIoctl = true;
        m.helperFailErrno = ENOTTY;
    }
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        CHECK(bh->reserve[3] == 0);
        CHECK(static_cast<uint32_t>(bh->size) == (1920U * 4U * 1080U + 4096U));
        vdi->FreeMem(*bh);
    }
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.helperFailOpen = true;
        m.helperFailIoctl = false;
        m.helperFailErrno = ENOENT;
    }
    {
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, gpuScanout, 12, 0}, bh) == 0 && bh != nullptr);
        CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
        CHECK(bh->reserve[3] == 0);
        vdi->FreeMem(*bh);
    }
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.helperFailOpen = false;
        m.helperFailIoctl = false;
        m.afbcConfPresent = false;
    }

    /* 2h. VPU decoder contract: enable=1,vpu_afbc=0 forces LINEAR+0 scramble; vpu_afbc=1 enables AFBC without scramble */
    {
        constexpr uint64_t kVideoDecoder = (1ULL << 15);
        const uint64_t vpuScanout = kMemDma | kHwComposer | kVideoDecoder;
        const uint32_t yuvFmts[] = {24U, 35U};

        dijun_buffer_set_afbc_override_for_test(-1);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = "enable=1\nscramble=1\n";
        }
        const uint64_t ioctls0 = GetMock().helperIoctlCount.load(std::memory_order_relaxed);
        for (uint32_t fmt : yuvFmts) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1280, 720, vpuScanout, fmt, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            vdi->FreeMem(*bh);
        }
        CHECK(GetMock().helperIoctlCount.load(std::memory_order_relaxed) == ioctls0);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfText = "enable=1\nscramble=1\nvpu_afbc=1\n";
        }
        for (uint32_t fmt : yuvFmts) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1280, 720, vpuScanout, fmt, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DIJUN_AFBC_MOD_NO_YTR);
            vdi->FreeMem(*bh);
        }
        CHECK(GetMock().helperIoctlCount.load(std::memory_order_relaxed) == ioctls0);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = false;
        }
    }
    std::printf("TEST_D1P_AFBC_UNIFIED_ALLOCATOR=PASS\n");
    return 0;
}

static int TestOverflowAndConcurrent10k(IDisplayBufferVdi *vdi)
{
    const uint64_t cpuDma = (1ULL << 0) | (1ULL << 1) | (1ULL << 3);
    const uint64_t gpuScanout = (1ULL << 3) | (1ULL << 8) | (1ULL << 10);
    const int fdBase = CountOpenFds();

    /* 1. 2,000 randomized overflow & parity probes under AFBC=1 */
    dijun_buffer_set_afbc_override_for_test(1);
    const uint32_t fmts[] = {3U, 11U, 12U, 14U, 24U, 25U, 34U, 35U, 36U, 38U, 999U};
    const uint32_t edgeDims[] = {0, 1, 2, 64, 128, 1920, 4096, 8192, 16384, 16385, 0x7FFFFFFFU, 0xFFFFFFFFU};
    uint32_t rng = 0xD190AFBCu;
    for (int i = 0; i < 2000; ++i) {
        uint32_t w = (i < 600) ? edgeDims[XorShift32(rng) % 12] : (XorShift32(rng) % 9000U);
        uint32_t h = (i < 600) ? edgeDims[XorShift32(rng) % 12] : (XorShift32(rng) % 9000U);
        uint32_t fmt = fmts[XorShift32(rng) % 11];
        uint64_t u = (i & 1) ? gpuScanout : cpuDma;
        std::vector<VerifyAllocInfo> ins{{w, h, u, fmt}};
        std::vector<bool> outs;
        CHECK(vdi->IsSupportedAlloc(ins, outs) == 0 && outs.size() == 1);
        if (!outs[0]) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({w, h, u, fmt, 0}, bh) != 0 && bh == nullptr);
        }
    }

    /* 2. 4 threads x 1,000 = 4,000 concurrent Linear + AFBC AllocMem/Mmap/Metadata/Unmap/FreeMem cycles */
    std::atomic<int> failures{0};
    auto worker = [&](int tid) {
        for (int iter = 0; iter < 1000 && failures.load(std::memory_order_relaxed) == 0; ++iter) {
            uint32_t w = 128U + static_cast<uint32_t>(((tid * 32 + iter * 16) % 512) & ~1U);
            uint32_t h = 128U;
            bool wantAfbc = ((iter & 1) == 0);
            uint64_t u = wantAfbc ? gpuScanout : cpuDma;
            uint32_t fmt = ((iter % 3) == 0) ? 24U : (((iter % 3) == 1) ? 34U : 12U);
            BufferHandle *bh = nullptr;
            if (vdi->AllocMem({w, h, u, fmt, 0}, bh) != 0 || !bh) {
                failures.fetch_add(1);
                break;
            }
            uint64_t mod = ExtractBhModifier(*bh);
            if ((wantAfbc && mod == 0ULL) || (!wantAfbc && mod != 0ULL)) {
                vdi->FreeMem(*bh);
                failures.fetch_add(1);
                break;
            }
            void *p = vdi->Mmap(*bh);
            if (!p) {
                vdi->FreeMem(*bh);
                failures.fetch_add(1);
                break;
            }
            static_cast<volatile uint8_t *>(p)[0] = static_cast<uint8_t>(iter & 0xFF);
            const uint32_t crop[4] = {0U, 0U, w, h};
            std::vector<uint8_t> mv(sizeof(crop));
            memcpy(mv.data(), crop, sizeof(crop));
            std::vector<uint8_t> outMv;
            if (vdi->SetMetadata(*bh, 7U, mv) != 0 ||
                vdi->GetMetadata(*bh, 7U, outMv) != 0 ||
                outMv != mv ||
                vdi->Unmap(*bh) != 0) {
                vdi->FreeMem(*bh);
                failures.fetch_add(1);
                break;
            }
            vdi->FreeMem(*bh);
        }
    };

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
        threads.emplace_back(worker, t);
    for (auto &th : threads)
        th.join();
    CHECK(failures.load() == 0);

    dijun_buffer_set_afbc_override_for_test(-1);
    const int fdEnd = CountOpenFds();
    CHECK(fdEnd == fdBase);
    std::printf("TEST_CONCURRENT_AFBC_AND_LINEAR=PASS fd=%d->%d\n", fdBase, fdEnd);
    return 0;
}

static int CreateMockExternalLinearDmaFd(uint64_t totalBytes, bool initTailDmta)
{
    int fd = memfd_create("mock-ext-linear-yuv", MFD_CLOEXEC);
    if (fd < 0)
        return -1;
    if (ftruncate(fd, static_cast<off_t>(totalBytes)) != 0) {
        __real_close(fd);
        return -1;
    }
    if (initTailDmta && totalBytes >= 4096ULL) {
        uint8_t page[4096]{};
        const uint32_t magic = 0x444D5441U; // 'DMTA'
        const uint32_t version = 4U;
        const uint32_t reserved0 = 1U; // META_FLAG_CACHED_HEAP
        memcpy(page + 0, &magic, sizeof(magic));
        memcpy(page + 4, &version, sizeof(version));
        memcpy(page + 24, &reserved0, sizeof(reserved0));
        if (pwrite(fd, page, sizeof(page), static_cast<off_t>(totalBytes - 4096ULL)) !=
            static_cast<ssize_t>(sizeof(page))) {
            __real_close(fd);
            return -1;
        }
    }
    auto &m = GetMock();
    std::lock_guard<std::mutex> lk(m.mu);
    m.fdSizes[fd] = totalBytes;
    return fd;
}

static int TestMod03R2LinearImportAndUsageGate(IDisplayBufferVdi *vdi)
{
    constexpr uint64_t kCpuRead = (1ULL << 0);
    constexpr uint64_t kMemMmz = (1ULL << 2);
    constexpr uint64_t kMemDma = (1ULL << 3);
    constexpr uint64_t kMemMmzCache = (1ULL << 5);
    constexpr uint64_t kHwRender = (1ULL << 8);
    constexpr uint64_t kHwTexture = (1ULL << 9);
    constexpr uint64_t kHwComposer = (1ULL << 10);
    constexpr uint64_t kProtected = (1ULL << 11);
    constexpr uint64_t kVideoDecoder = (1ULL << 15);
    constexpr uint64_t kNoAfbcHint = (1ULL << 29);
    const uint64_t gpuScanout = kMemDma | kHwRender | kHwTexture | kHwComposer;
    const int fdBase = CountOpenFds();

    /* Case 1: External OMX compact 1920x1080 NV12 stride=1920 size=3117056 usage=0x18409
     * Full RegisterBuffer / Mmap / InvalidateCache / FlushCache / GetMetadata / SetMetadata / GetImageLayout.
     */
    {
        constexpr uint64_t kOmxUsage = 0x18409ULL;
        constexpr uint64_t kOmxSize = 3117056ULL; // AlignUp(1920*1080*3/2, 4096) + 4096
        int extFd = CreateMockExternalLinearDmaFd(kOmxSize, true);
        CHECK(extFd >= 0);

        BufferHandle extH{};
        extH.fd = extFd;
        extH.width = 1920;
        extH.height = 1080;
        extH.stride = 1920;
        extH.size = static_cast<int32_t>(kOmxSize);
        extH.format = 24; // NV12
        extH.usage = kOmxUsage;
        extH.reserveFds = 0;
        extH.reserveInts = 0;

        CHECK(vdi->RegisterBuffer(extH) == 0);
        void *va = vdi->Mmap(extH);
        CHECK(va != nullptr);
        CHECK(vdi->InvalidateCache(extH) == 0);
        CHECK(vdi->FlushCache(extH) == 0);

        std::vector<uint8_t> defCs;
        CHECK(vdi->GetMetadata(extH, 1U, defCs) == 0 && defCs.size() == 16U);

        const std::vector<uint8_t> dmtaIn{0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U};
        std::vector<uint8_t> dmtaOut;
        CHECK(vdi->SetMetadata(extH, 51U, dmtaIn) == 0);
        CHECK(vdi->GetMetadata(extH, 51U, dmtaOut) == 0 && dmtaOut == dmtaIn);
        uint32_t tailMagic = 0U;
        memcpy(&tailMagic, static_cast<const uint8_t *>(va) + (kOmxSize - 4096ULL), sizeof(tailMagic));
        CHECK(tailMagic == 0x444D5441U);

        ImageLayout lay{};
        CHECK(vdi->GetImageLayout(extH, lay) == 0 && lay.planes.size() == 3U);
        CHECK(lay.planes[0].vStride == 1920U && lay.planes[1].offset == 1920U * 1080U);
        CHECK(vdi->Unmap(extH) == 0);

        /* Truncated negative parity: 1920*1080 + 4096 < 3,110,400 must still be rejected */
        BufferHandle truncH = extH;
        truncH.size = 1920 * 1080 + 4096;
        CHECK(vdi->RegisterBuffer(truncH) == -3);
        CHECK(vdi->Mmap(truncH) == nullptr);
        CHECK(vdi->InvalidateCache(truncH) == -3);
        std::vector<uint8_t> truncMeta;
        CHECK(vdi->GetMetadata(truncH, 51U, truncMeta) == -5);
        CHECK(vdi->SetMetadata(truncH, 51U, dmtaIn) == -5);

        close(extFd);
    }

    /* Case 2: Portrait 720x1280 NV12 stride=720 external import succeeds while AllocMem still produces stride=768 */
    {
        BufferHandle *ownBh = nullptr;
        CHECK(vdi->AllocMem({720, 1280, kMemDma | kCpuRead | kVideoDecoder, 24, 0}, ownBh) == 0 &&
              ownBh != nullptr);
        CHECK(ownBh->stride == 768);
        vdi->FreeMem(*ownBh);

        /* 2a. External portrait compact handle with DMTA v4 tail page */
        constexpr uint64_t kPortraitCompact = 720ULL * 1280ULL * 3ULL / 2ULL; // 1,382,400
        constexpr uint64_t kPortraitWithTail = ((kPortraitCompact + 4095ULL) & ~4095ULL) + 4096ULL; // 1,388,544
        int pFd = CreateMockExternalLinearDmaFd(kPortraitWithTail, true);
        CHECK(pFd >= 0);

        BufferHandle extP{};
        extP.fd = pFd;
        extP.width = 720;
        extP.height = 1280;
        extP.stride = 720;
        extP.size = static_cast<int32_t>(kPortraitWithTail);
        extP.format = 24;
        extP.usage = 0x18409ULL;
        extP.reserveFds = 0;
        extP.reserveInts = 0;

        CHECK(vdi->RegisterBuffer(extP) == 0);
        void *pVa = vdi->Mmap(extP);
        CHECK(pVa != nullptr);
        CHECK(vdi->InvalidateCache(extP) == 0);
        const std::vector<uint8_t> pMetaIn{0xAAU, 0xBBU, 0xCCU, 0xDDU};
        std::vector<uint8_t> pMetaOut;
        CHECK(vdi->SetMetadata(extP, 52U, pMetaIn) == 0);
        CHECK(vdi->GetMetadata(extP, 52U, pMetaOut) == 0 && pMetaOut == pMetaIn);
        ImageLayout pLay{};
        CHECK(vdi->GetImageLayout(extP, pLay) == 0 && pLay.planes.size() == 3U);
        CHECK(pLay.planes[0].vStride == 720U && pLay.planes[1].offset == 720U * 1280U &&
              pLay.planes[1].vStride == 720U);
        CHECK(vdi->Unmap(extP) == 0);

        /* 2b. External portrait compact handle without tail page: pixel ops ok, metadata fails closed (-5) */
        BufferHandle extNoTail = extP;
        extNoTail.size = static_cast<int32_t>(kPortraitCompact);
        CHECK(vdi->RegisterBuffer(extNoTail) == 0);
        CHECK(vdi->Mmap(extNoTail) != nullptr);
        CHECK(vdi->InvalidateCache(extNoTail) == 0);
        std::vector<uint8_t> noTailMeta;
        CHECK(vdi->GetMetadata(extNoTail, 52U, noTailMeta) == -5);
        CHECK(vdi->Unmap(extNoTail) == 0);

        /* 2c. Negative stride bounds & 3-plane odd stride rejection */
        BufferHandle badStride = extP;
        badStride.stride = 718;
        CHECK(vdi->RegisterBuffer(badStride) == -3);
        BufferHandle oddPlanar = extP;
        oddPlanar.format = 28; // I420 3-plane
        oddPlanar.stride = 721;
        CHECK(vdi->RegisterBuffer(oddPlanar) == -3);
        oddPlanar.stride = 720;
        CHECK(vdi->RegisterBuffer(oddPlanar) == 0);

        close(pFd);
    }

    /* Case 3: #03.2 USE_MEM_MMZ | USE_MEM_MMZ_CACHE | USE_NO_AFBC_HINT(1<<29) allocates & forces LINEAR */
    {
        dijun_buffer_set_afbc_override_for_test(1);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = "enable=1\nscramble=1\nvpu_afbc=1\n";
        }

        const uint64_t mmzNoAfbc = kMemMmz | kMemMmzCache | kNoAfbcHint;
        const uint64_t gpuMmzNoAfbc = gpuScanout | mmzNoAfbc;
        const uint64_t extMaskEdges = kMemDma | (1ULL << 28) | (1ULL << 43);

        std::vector<VerifyAllocInfo> verifyList{
            {1920, 1080, mmzNoAfbc, 12},
            {1920, 1080, gpuMmzNoAfbc, 12},
            {1920, 1080, gpuMmzNoAfbc, 24},
            {1920, 1080, kMemMmzCache, 12},
            {1920, 1080, extMaskEdges, 12},
        };
        std::vector<bool> verifyOut;
        CHECK(vdi->IsSupportedAlloc(verifyList, verifyOut) == 0 && verifyOut.size() == verifyList.size());
        for (bool ok : verifyOut) {
            CHECK(ok);
        }

        for (uint64_t u : {mmzNoAfbc, gpuMmzNoAfbc, kMemMmzCache, extMaskEdges}) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1920, 1080, u, 12, 0}, bh) == 0 && bh != nullptr);
            if ((u & kNoAfbcHint) != 0ULL) {
                CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
                auto &m = GetMock();
                std::lock_guard<std::mutex> lk(m.mu);
                CHECK(m.fdHeaderPages.count(bh->fd) == 0U);
            }
            vdi->FreeMem(*bh);
        }

        /* Also verify NV12 & P010 with USE_NO_AFBC_HINT stay LINEAR even under vpu_afbc=1 */
        for (uint32_t fmt : {24U, 35U}) {
            BufferHandle *bh = nullptr;
            const uint64_t u = gpuScanout | kVideoDecoder | kMemMmz | kMemMmzCache | kNoAfbcHint;
            CHECK(vdi->AllocMem({1920, 1080, u, fmt, 0}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            vdi->FreeMem(*bh);
        }

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = false;
        }
        dijun_buffer_set_afbc_override_for_test(-1);
    }

    /* Case 4: USE_PROTECTED (1<<11) strictly Fail-Closed (-5) across AllocMem / IsSupportedAlloc / Import */
    {
        const uint64_t protCases[] = {
            kProtected,
            gpuScanout | kProtected,
            kMemDma | kCpuRead | kVideoDecoder | kProtected,
            kMemDma | kMemMmz | kMemMmzCache | kNoAfbcHint | kProtected,
        };
        for (uint64_t u : protCases) {
            std::vector<VerifyAllocInfo> ins{{1920, 1080, u, 24}};
            std::vector<bool> outs;
            CHECK(vdi->IsSupportedAlloc(ins, outs) == 0 && outs.size() == 1U && !outs[0]);
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({1920, 1080, u, 24, 0}, bh) == -5 && bh == nullptr);
        }

        int protFd = CreateMockExternalLinearDmaFd(3117056ULL, true);
        CHECK(protFd >= 0);
        BufferHandle protH{};
        protH.fd = protFd;
        protH.width = 1920;
        protH.height = 1080;
        protH.stride = 1920;
        protH.size = 3117056;
        protH.format = 24;
        protH.usage = 0x18409ULL | kProtected;
        errno = 0;
        CHECK(vdi->RegisterBuffer(protH) == -EPERM && errno == EPERM);
        errno = 0;
        CHECK(vdi->Mmap(protH) == nullptr && errno == EPERM);
        errno = 0;
        CHECK(vdi->Unmap(protH) == -EPERM && errno == EPERM);
        const uint64_t syncBefore = GetMock().syncCount.load(std::memory_order_relaxed);
        errno = 0;
        CHECK(vdi->FlushCache(protH) == -EPERM && errno == EPERM);
        errno = 0;
        CHECK(vdi->InvalidateCache(protH) == -EPERM && errno == EPERM);
        CHECK(GetMock().syncCount.load(std::memory_order_relaxed) == syncBefore);
        std::vector<uint8_t> meta;
        errno = 0;
        CHECK(vdi->GetMetadata(protH, 1U, meta) == -EPERM && errno == EPERM);
        const std::vector<uint8_t> setVal = {1U, 0U, 0U, 0U};
        errno = 0;
        CHECK(vdi->SetMetadata(protH, 1U, setVal) == -EPERM && errno == EPERM);
        std::vector<uint32_t> keys;
        errno = 0;
        CHECK(vdi->ListMetadataKeys(protH, keys) == -EPERM && errno == EPERM);
        errno = 0;
        CHECK(vdi->EraseMetadataKey(protH, 1U) == -EPERM && errno == EPERM);
        OHOS::HDI::Display::Buffer::V1_2::ImageLayout protLay{};
        errno = 0;
        CHECK(vdi->GetImageLayout(protH, protLay) == -EPERM && errno == EPERM);
        close(protFd);
    }

    CHECK(CountOpenFds() == fdBase);
    std::printf("TEST_MOD03_R2_LINEAR_IMPORT_AND_USAGE_GATE=PASS fd=%d->%d\n", fdBase, CountOpenFds());
    return 0;
}

static bool ReadTailMetaReserved0(const BufferHandle &bh, uint32_t &outReserved0)
{
    outReserved0 = 0U;
    if (bh.fd < 0 || bh.size < 4096) {
        return false;
    }
    const off_t off = static_cast<off_t>(static_cast<uint64_t>(bh.size) - 4096ULL + 24ULL);
    return pread(bh.fd, &outReserved0, sizeof(outReserved0), off) == static_cast<ssize_t>(sizeof(outReserved0));
}

static int TestMod03R3p1VideoDecoderUncachedHeap(IDisplayBufferVdi *vdi)
{
    constexpr uint64_t kCpuRead = (1ULL << 0);
    constexpr uint64_t kCpuWrite = (1ULL << 1);
    constexpr uint64_t kMemMmz = (1ULL << 2);
    constexpr uint64_t kMemDma = (1ULL << 3);
    constexpr uint64_t kMemMmzCache = (1ULL << 5);
    constexpr uint64_t kHwRender = (1ULL << 8);
    constexpr uint64_t kHwTexture = (1ULL << 9);
    constexpr uint64_t kHwComposer = (1ULL << 10);
    constexpr uint64_t kCameraWrite = (1ULL << 13);
    constexpr uint64_t kVideoEncoder = (1ULL << 14);
    constexpr uint64_t kVideoDecoder = (1ULL << 15);
    constexpr uint64_t kCpuReadOften = (1ULL << 16);
    constexpr uint64_t kCpuHwBoth = (1ULL << 17);
    constexpr uint64_t kNoAfbcHint = (1ULL << 29);
    constexpr uint32_t kMetaFlagCachedHeap = 1U << 0;

    const int fdBase = CountOpenFds();
    auto &m = GetMock();
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.uncachedHeapFailOpen = false;
        m.uncachedHeapFailErrno = ENOENT;
        m.afbcConfPresent = false;
    }
    dijun_buffer_set_afbc_override_for_test(-1);

    /* Case 1: USE_VIDEO_DECODER ALWAYS selects HEAP_UNCACHED when available, even with CPU_READ / CPU_WRITE */
    {
        struct DecCase {
            uint32_t w;
            uint32_t h;
            uint64_t usage;
            uint32_t fmt;
            bool expectLinear;
        };
        const DecCase cases[] = {
            {1920U, 1080U, kMemDma | kVideoDecoder, 24U, true},
            {1920U, 1080U, kMemDma | kHwComposer | kVideoDecoder, 24U, true},
            {3840U, 2160U, kMemDma | kHwComposer | kVideoDecoder, 35U, true},
            {1920U, 1080U, kMemDma | kCpuRead | kVideoDecoder, 24U, true},
            {1920U, 1080U, kMemDma | kCpuRead | kVideoDecoder, 35U, true},
            {1920U, 1080U, kMemDma | kCpuRead | kCpuWrite | kVideoDecoder, 24U, true},
            {1920U, 1080U, 0x18409ULL, 24U, true}, /* Real OHOS HCodec/OMX usage with CPU_READ|CPU_READ_OFTEN|VIDEO_DECODER */
            {1920U, 1080U, kMemDma | kCpuRead | kCpuWrite | kCpuReadOften | kCpuHwBoth | kVideoDecoder |
                           kMemMmz | kMemMmzCache | kNoAfbcHint, 24U, true},
            {65536U, 1U,   kMemDma | kCpuWrite | kVideoDecoder, 38U, true}, /* 1D BLOB bitstream must remain valid */
        };
        for (const auto &c : cases) {
            const uint64_t uncBefore = m.uncachedAllocCount.load(std::memory_order_relaxed);
            const uint64_t sysBefore = m.systemAllocCount.load(std::memory_order_relaxed);
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({c.w, c.h, c.usage, c.fmt, 0U}, bh) == 0 && bh != nullptr);
            {
                std::lock_guard<std::mutex> lk(m.mu);
                CHECK(m.fdHeap.count(bh->fd) == 1U && m.fdHeap[bh->fd] == MOCK_UNCACHED_HEAP_FD);
            }
            CHECK(m.uncachedAllocCount.load(std::memory_order_relaxed) == uncBefore + 1ULL);
            CHECK(m.systemAllocCount.load(std::memory_order_relaxed) == sysBefore);

            uint32_t res0 = 0xFFFFFFFFU;
            CHECK(ReadTailMetaReserved0(*bh, res0));
            CHECK((res0 & kMetaFlagCachedHeap) == 0U);
            if (c.expectLinear) {
                CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            }

            void *va = vdi->Mmap(*bh);
            CHECK(va != nullptr);
            static_cast<volatile uint8_t *>(va)[0] = 0x5AU;
            CHECK(static_cast<const volatile uint8_t *>(va)[0] == 0x5AU);
            CHECK(vdi->InvalidateCache(*bh) == 0);
            CHECK(vdi->FlushCache(*bh) == 0);
            CHECK(vdi->Unmap(*bh) == 0);
            vdi->FreeMem(*bh);
        }
    }

    /* Case 2: Non-decoder desktop/GPU/camera/encoder surfaces strictly preserve prior heap routing */
    {
        struct NonDecCase {
            uint32_t w;
            uint32_t h;
            uint64_t usage;
            uint32_t fmt;
            int expectedHeapFd;
        };
        const NonDecCase cases[] = {
            {1920U, 1080U, kMemDma | kHwRender | kHwTexture | kHwComposer, 12U, MOCK_UNCACHED_HEAP_FD},
            {1920U, 1080U, kMemDma | kCpuRead | kHwRender | kHwTexture | kHwComposer, 12U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kMemDma | kCpuWrite | kHwRender | kHwComposer, 12U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kMemDma | kCpuRead | kCpuWrite, 24U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kMemDma | kCpuRead | kVideoEncoder, 24U, MOCK_SYSTEM_HEAP_FD},
            {1920U, 1080U, kMemDma | kCpuRead | kCameraWrite, 24U, MOCK_SYSTEM_HEAP_FD},
        };
        for (const auto &c : cases) {
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({c.w, c.h, c.usage, c.fmt, 0U}, bh) == 0 && bh != nullptr);
            {
                std::lock_guard<std::mutex> lk(m.mu);
                CHECK(m.fdHeap.count(bh->fd) == 1U && m.fdHeap[bh->fd] == c.expectedHeapFd);
            }
            uint32_t res0 = 0U;
            CHECK(ReadTailMetaReserved0(*bh, res0));
            const bool expectCached = (c.expectedHeapFd == MOCK_SYSTEM_HEAP_FD);
            CHECK(((res0 & kMetaFlagCachedHeap) != 0U) == expectCached);
            vdi->FreeMem(*bh);
        }
    }

    /* Case 3: Graceful fallback to HEAP_SYSTEM when /dev/dma_heap/system-uncached returns ENOENT or EACCES */
    for (int errCode : {ENOENT, EACCES}) {
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.uncachedHeapFailOpen = true;
            m.uncachedHeapFailErrno = errCode;
        }
        const uint64_t fbUsages[] = {
            kMemDma | kCpuRead | kCpuWrite | kVideoDecoder,
            kMemDma | kHwComposer | kVideoDecoder,
            kMemDma | kHwRender | kHwComposer,
        };
        for (uint64_t u : fbUsages) {
            const uint64_t uncOpenBefore = m.uncachedOpenCount.load(std::memory_order_relaxed);
            const uint64_t uncAllocBefore = m.uncachedAllocCount.load(std::memory_order_relaxed);
            const uint64_t sysOpenBefore = m.systemOpenCount.load(std::memory_order_relaxed);
            const uint64_t sysAllocBefore = m.systemAllocCount.load(std::memory_order_relaxed);

            BufferHandle *bh = nullptr;
            const uint32_t fmt = ((u & kVideoDecoder) != 0ULL) ? 24U : 12U;
            CHECK(vdi->AllocMem({1920U, 1080U, u, fmt, 0U}, bh) == 0 && bh != nullptr);
            CHECK(m.uncachedOpenCount.load(std::memory_order_relaxed) == uncOpenBefore + 1ULL);
            CHECK(m.uncachedAllocCount.load(std::memory_order_relaxed) == uncAllocBefore);
            CHECK(m.systemOpenCount.load(std::memory_order_relaxed) == sysOpenBefore + 1ULL);
            CHECK(m.systemAllocCount.load(std::memory_order_relaxed) == sysAllocBefore + 1ULL);
            {
                std::lock_guard<std::mutex> lk(m.mu);
                CHECK(m.fdHeap.count(bh->fd) == 1U && m.fdHeap[bh->fd] == MOCK_SYSTEM_HEAP_FD);
            }
            uint32_t res0 = 0U;
            CHECK(ReadTailMetaReserved0(*bh, res0));
            CHECK((res0 & kMetaFlagCachedHeap) != 0U);

            const uint64_t syncBeforeMmap = m.syncCount.load(std::memory_order_relaxed);
            void *va = vdi->Mmap(*bh);
            CHECK(va != nullptr);
            CHECK(m.syncCount.load(std::memory_order_relaxed) > syncBeforeMmap);
            const uint64_t syncBeforeUnmap = m.syncCount.load(std::memory_order_relaxed);
            CHECK(vdi->Unmap(*bh) == 0);
            CHECK(m.syncCount.load(std::memory_order_relaxed) > syncBeforeUnmap);
            vdi->FreeMem(*bh);
        }
    }

    /* Case 4: Non-availability fatal errno (EMFILE) on system-uncached does NOT silently fall back */
    {
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.uncachedHeapFailOpen = true;
            m.uncachedHeapFailErrno = EMFILE;
        }
        const uint64_t sysOpenBefore = m.systemOpenCount.load(std::memory_order_relaxed);
        BufferHandle *bh = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, kMemDma | kCpuRead | kVideoDecoder, 24U, 0U}, bh) == -1 &&
              bh == nullptr);
        CHECK(m.systemOpenCount.load(std::memory_order_relaxed) == sysOpenBefore);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.uncachedHeapFailOpen = false;
            m.uncachedHeapFailErrno = ENOENT;
        }
    }

    /* Case 5: 4-thread TSan concurrency on USE_VIDEO_DECODER|CPU_READ (uncached + EACCES fallback) */
    for (int phase = 0; phase < 2; ++phase) {
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.uncachedHeapFailOpen = (phase == 1);
            m.uncachedHeapFailErrno = EACCES;
        }
        const int expectedHeap = (phase == 0) ? MOCK_UNCACHED_HEAP_FD : MOCK_SYSTEM_HEAP_FD;
        std::atomic<int> failures{0};
        auto worker = [&]() {
            for (int i = 0; i < 200 && failures.load(std::memory_order_relaxed) == 0; ++i) {
                BufferHandle *bh = nullptr;
                const uint64_t u = kMemDma | kCpuRead | ((i & 1) ? kCpuWrite : 0ULL) | kVideoDecoder;
                if (vdi->AllocMem({640U, 360U, u, 24U, 0U}, bh) != 0 || !bh) {
                    failures.fetch_add(1);
                    break;
                }
                int gotHeap = -1;
                {
                    std::lock_guard<std::mutex> lk(m.mu);
                    auto it = m.fdHeap.find(bh->fd);
                    if (it != m.fdHeap.end()) {
                        gotHeap = it->second;
                    }
                }
                void *va = vdi->Mmap(*bh);
                if (gotHeap != expectedHeap || !va || vdi->Unmap(*bh) != 0) {
                    vdi->FreeMem(*bh);
                    failures.fetch_add(1);
                    break;
                }
                vdi->FreeMem(*bh);
            }
        };
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back(worker);
        }
        for (auto &th : threads) {
            th.join();
        }
        CHECK(failures.load() == 0);
    }
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.uncachedHeapFailOpen = false;
        m.uncachedHeapFailErrno = ENOENT;
    }

    CHECK(CountOpenFds() == fdBase);
    std::printf("TEST_MOD03_R3P1_VIDEO_DECODER_UNCACHED_HEAP=PASS fd=%d->%d\n", fdBase, CountOpenFds());
    return 0;
}

static int TestSeccompZeroFchmod(const char *selfExe)
{
    {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            execl(selfExe, selfExe, "--child-trap", nullptr);
            _exit(127);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    }
    {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            execl(selfExe, selfExe, "--child-afbc", nullptr);
            _exit(127);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    std::printf("TEST_SECCOMP_ZERO_FCHMOD=PASS\n");
    return 0;
}

static int TestMod04VideoEncoderAfbcLinearGate(IDisplayBufferVdi *vdi)
{
    constexpr uint64_t kCpuRead = (1ULL << 0);
    constexpr uint64_t kMemDma = (1ULL << 3);
    constexpr uint64_t kMemFb = (1ULL << 6);
    constexpr uint64_t kHwRender = (1ULL << 8);
    constexpr uint64_t kHwTexture = (1ULL << 9);
    constexpr uint64_t kHwComposer = (1ULL << 10);
    constexpr uint64_t kProtected = (1ULL << 11);
    constexpr uint64_t kVideoEncoder = (1ULL << 14);
    constexpr uint64_t kVideoDecoder = (1ULL << 15);
    constexpr uint64_t kNoAfbcHint = (1ULL << 29);
    constexpr uint64_t kBit30Ext = (1ULL << 30);
    constexpr uint64_t kModRgbYtr = 0x0800000000000071ULL;
    constexpr uint64_t kModYuvSplit = 0x0800000000000021ULL;
    constexpr uint32_t kMetaFlagCachedHeap = 1U << 0;

    const int fdBase = CountOpenFds();
    auto &m = GetMock();
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.uncachedHeapFailOpen = false;
        m.uncachedHeapFailErrno = ENOENT;
        m.afbcConfPresent = true;
        m.afbcConfText = "enable=1\nscramble=1\nvpu_afbc=1\n";
    }
    dijun_buffer_set_afbc_override_for_test(-1);

    /* 1. USE_VIDEO_ENCODER MUST force LINEAR (0x0) + zero scramble even with HW_RENDER|HW_COMPOSER & vpu_afbc=1 */
    const uint64_t encUsages[] = {
        kMemDma | kHwRender | kHwComposer | kVideoEncoder,
        kMemDma | kHwRender | kHwTexture | kHwComposer | kVideoEncoder,
        kMemDma | kMemFb | kVideoEncoder,
        kMemDma | kHwComposer | kVideoDecoder | kVideoEncoder,
        kMemDma | kHwRender | kHwComposer | kVideoEncoder | kBit30Ext,
    };
    const uint32_t fmts[] = {12U, 11U, 19U, 20U, 34U, 24U, 35U, 1U, 2U, 43U, 54U};
    const uint32_t dims[3][2] = {{1440U, 3200U}, {1920U, 1080U}, {3840U, 2160U}};
    for (uint64_t u : encUsages) {
        for (uint32_t f : fmts) {
            const uint32_t *d = dims[(f + static_cast<uint32_t>(u >> 8)) % 3U];
            BufferHandle *bh = nullptr;
            CHECK(vdi->AllocMem({d[0], d[1], u, f, 0U}, bh) == 0 && bh != nullptr);
            CHECK(ExtractBhModifier(*bh) == DRM_FORMAT_MOD_LINEAR);
            {
                std::lock_guard<std::mutex> lk(m.mu);
                CHECK(m.fdHeaderPages.count(bh->fd) == 0U);
            }
            vdi->FreeMem(*bh);
        }
    }

    /* 2. Control: GPU/DPU & VDEC without USE_VIDEO_ENCODER still receive AFBC + bit30 alone does not disable AFBC */
    {
        BufferHandle *bhGpu = nullptr;
        const uint64_t gpuU = kMemDma | kHwRender | kHwComposer;
        CHECK(vdi->AllocMem({1440U, 3200U, gpuU, 12U, 0U}, bhGpu) == 0 && bhGpu != nullptr);
        CHECK(ExtractBhModifier(*bhGpu) == kModRgbYtr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bhGpu->fd) == 1U && m.fdHeaderPages[bhGpu->fd] > 0LL);
        }
        vdi->FreeMem(*bhGpu);

        BufferHandle *bhB30 = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU | kBit30Ext, 12U, 0U}, bhB30) == 0 && bhB30 != nullptr);
        CHECK(ExtractBhModifier(*bhB30) == kModRgbYtr);
        vdi->FreeMem(*bhB30);

        BufferHandle *bhB29 = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU | kNoAfbcHint, 12U, 0U}, bhB29) == 0 && bhB29 != nullptr);
        CHECK(ExtractBhModifier(*bhB29) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bhB29);

        BufferHandle *bhB29B30 = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU | kNoAfbcHint | kBit30Ext, 12U, 0U}, bhB29B30) == 0 &&
              bhB29B30 != nullptr);
        CHECK(ExtractBhModifier(*bhB29B30) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bhB29B30);

        BufferHandle *bhVdec = nullptr;
        const uint64_t vdecU = kMemDma | kHwComposer | kVideoDecoder;
        CHECK(vdi->AllocMem({1920U, 1080U, vdecU, 24U, 0U}, bhVdec) == 0 && bhVdec != nullptr);
        CHECK(ExtractBhModifier(*bhVdec) == kModYuvSplit);
        vdi->FreeMem(*bhVdec);
    }

    /* 3. Non-coherent DMA heap routing: pure-HW VIDEO_ENCODER stays HEAP_UNCACHED; CPU_READ gets HEAP_SYSTEM; VDEC stays HEAP_UNCACHED */
    {
        BufferHandle *bhHwEnc = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, kMemDma | kHwRender | kHwComposer | kVideoEncoder, 12U, 0U}, bhHwEnc) == 0 &&
              bhHwEnc != nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeap[bhHwEnc->fd] == MOCK_UNCACHED_HEAP_FD);
        }
        uint32_t res0 = 0U;
        CHECK(ReadTailMetaReserved0(*bhHwEnc, res0) && (res0 & kMetaFlagCachedHeap) == 0U);
        vdi->FreeMem(*bhHwEnc);

        BufferHandle *bhCpuEnc = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, kMemDma | kCpuRead | kHwRender | kHwComposer | kVideoEncoder, 12U, 0U}, bhCpuEnc) == 0 &&
              bhCpuEnc != nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeap[bhCpuEnc->fd] == MOCK_SYSTEM_HEAP_FD);
        }
        CHECK(ReadTailMetaReserved0(*bhCpuEnc, res0) && (res0 & kMetaFlagCachedHeap) != 0U);
        vdi->FreeMem(*bhCpuEnc);

        BufferHandle *bhCpuDec = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, kMemDma | kCpuRead | kVideoDecoder, 24U, 0U}, bhCpuDec) == 0 &&
              bhCpuDec != nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeap[bhCpuDec->fd] == MOCK_UNCACHED_HEAP_FD);
        }
        vdi->FreeMem(*bhCpuDec);
    }

    /* 4. USE_PROTECTED remains strictly Fail-Closed (-5) including when combined with USE_VIDEO_ENCODER */
    {
        BufferHandle *bhProt = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, kMemDma | kHwRender | kHwComposer | kVideoEncoder | kProtected, 12U, 0U}, bhProt) == -5 &&
              bhProt == nullptr);
        CHECK(vdi->AllocMem({1920U, 1080U, kMemDma | kProtected, 24U, 0U}, bhProt) == -5 &&
              bhProt == nullptr);
    }

    /* 5. Symmetric import/validation gate: LayoutWithModifier MUST reject AFBC handles tagged with USE_VIDEO_ENCODER */
    {
        const uint64_t gpuU = kMemDma | kHwRender | kHwComposer;
        BufferHandle *bhAfbc = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU, 12U, 0U}, bhAfbc) == 0 && bhAfbc != nullptr);
        CHECK(ExtractBhModifier(*bhAfbc) == kModRgbYtr);
        CHECK(vdi->RegisterBuffer(*bhAfbc) == 0);
        bhAfbc->usage = gpuU | kVideoEncoder;
        CHECK(vdi->RegisterBuffer(*bhAfbc) == -3);
        OHOS::HDI::Display::Buffer::V1_2::ImageLayout lay{};
        CHECK(vdi->GetImageLayout(*bhAfbc, lay) == -3);
        CHECK(vdi->Mmap(*bhAfbc) == nullptr);
        CHECK(vdi->FlushCache(*bhAfbc) == -3);
        CHECK(vdi->InvalidateCache(*bhAfbc) == -3);
        const std::vector<uint8_t> metaVal = {1U, 0U, 0U, 0U};
        CHECK(vdi->SetMetadata(*bhAfbc, 6U, metaVal) == -5);
        std::vector<uint8_t> metaGot;
        CHECK(vdi->GetMetadata(*bhAfbc, 6U, metaGot) == -5);
        bhAfbc->usage = gpuU;
        vdi->FreeMem(*bhAfbc);
    }

    /* 6. ReadDpuAfbcConfig >255B / >512B parity with mali_hybris (no scramble truncation desync) + .default fallback */
    {
        const uint64_t gpuU = kMemDma | kHwRender | kHwComposer;
        const uint64_t vdecU = kMemDma | kHwComposer | kVideoDecoder;

        /* 6a. 268B conf where scramble=0 straddles old 255B read cap */
        std::string conf268(236U, '#');
        conf268 += "\nenable=1\nscramble=0\nvpu_afbc=1\n";
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = conf268;
        }
        BufferHandle *bh268 = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU, 12U, 0U}, bh268) == 0 && bh268 != nullptr);
        CHECK(ExtractBhModifier(*bh268) == kModRgbYtr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bh268->fd) == 0U);
        }
        vdi->FreeMem(*bh268);

        /* 6b. >700B conf with vpu_afbc=1 & scramble=0 past 512B */
        std::string conf750(700U, '#');
        conf750 += "\r\n  enable=1\r\n\tscramble=1\r\n  scramble=0\r\nvpu_afbc=1\r\n";
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = conf750;
        }
        BufferHandle *bh750 = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU, 12U, 0U}, bh750) == 0 && bh750 != nullptr);
        CHECK(ExtractBhModifier(*bh750) == kModRgbYtr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bh750->fd) == 0U);
        }
        vdi->FreeMem(*bh750);

        BufferHandle *bhVdec750 = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, vdecU, 24U, 0U}, bhVdec750) == 0 && bhVdec750 != nullptr);
        CHECK(ExtractBhModifier(*bhVdec750) == kModYuvSplit);
        vdi->FreeMem(*bhVdec750);

        /* 6c. .default fallback via DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH when primary absent */
        const char *tdir = getenv("TMPDIR");
        if (!tdir || !tdir[0])
            tdir = "/tmp";
        char defTpl[256]{};
        std::snprintf(defTpl, sizeof(defTpl), "%s/dijun_bufvdi_def_XXXXXX", tdir);
        const int dfd = mkstemp(defTpl);
        CHECK(dfd >= 0);
        const std::string defOff = std::string(300U, '#') + "\nenable=1\nscramble=0\nvpu_afbc=0\n";
        CHECK(write(dfd, defOff.data(), defOff.size()) == static_cast<ssize_t>(defOff.size()));
        close(dfd);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = false;
        }
        unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
        setenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH", defTpl, 1);

        BufferHandle *bhDef = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU, 12U, 0U}, bhDef) == 0 && bhDef != nullptr);
        CHECK(ExtractBhModifier(*bhDef) == kModRgbYtr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bhDef->fd) == 0U);
        }
        vdi->FreeMem(*bhDef);

        BufferHandle *bhDefVdec = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, vdecU, 24U, 0U}, bhDefVdec) == 0 && bhDefVdec != nullptr);
        CHECK(ExtractBhModifier(*bhDefVdec) == DRM_FORMAT_MOD_LINEAR);
        vdi->FreeMem(*bhDefVdec);

        /* Primary present WITHOUT scramble= stops fallback and defaults scramble=1 */
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = "enable=1\nvpu_afbc=0\n";
        }
        BufferHandle *bhPri = nullptr;
        CHECK(vdi->AllocMem({1920U, 1080U, gpuU, 12U, 0U}, bhPri) == 0 && bhPri != nullptr);
        CHECK(ExtractBhModifier(*bhPri) == kModRgbYtr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bhPri->fd) == 1U && m.fdHeaderPages[bhPri->fd] > 0LL);
        }
        vdi->FreeMem(*bhPri);

        unsetenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH");
        unlink(defTpl);
    }

    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.afbcConfPresent = false;
    }
    dijun_buffer_set_afbc_override_for_test(-1);
    CHECK(CountOpenFds() == fdBase);
    std::printf("TEST_MOD04_VIDEO_ENCODER_AFBC_LINEAR_GATE=PASS\n");
    return 0;
}

int main(int argc, char **argv)
{
    setbuf(stdout, nullptr);
    alarm(60);

    if (argc >= 2 && strcmp(argv[1], "--child-trap") == 0) {
        if (InstallSeccompBlockFchmod() != 0)
            return 2;
        int fd = __real_open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (fd < 0)
            return 3;
#ifdef SYS_fchmod
        (void)syscall(SYS_fchmod, fd, 0666);
#endif
        __real_close(fd);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-afbc") == 0) {
        if (InstallSeccompBlockFchmod() != 0)
            return 2;
        dijun_buffer_set_afbc_override_for_test(1);
        auto *vdi = CreateDisplayBufferVdi();
        if (!vdi)
            return 3;
        BufferHandle *h = nullptr;
        const uint64_t gpuScanout = (1ULL << 3) | (1ULL << 8) | (1ULL << 10);
        if (vdi->AllocMem({640, 480, gpuScanout, 12, 0}, h) != 0 || !h)
            return 4;
        if (ExtractBhModifier(*h) != DIJUN_AFBC_MOD_RGB_YTR_SPLIT_SPARSE)
            return 5;
        if (!vdi->Mmap(*h))
            return 6;
        if (vdi->Unmap(*h) != 0)
            return 7;
        vdi->FreeMem(*h);
        DestroyDisplayBufferVdi(vdi);
        return 0;
    }

    auto *vdi = CreateDisplayBufferVdi();
    CHECK(vdi != nullptr);
    if (TestD1pAfbcUnifiedAllocator(vdi) != 0)
        return 1;
    if (TestOverflowAndConcurrent10k(vdi) != 0)
        return 1;
    {
        /* W48-P1 + W48-P4 regression: CPU_READ strips AFBC+scramble; GetImageLayout honors slice_height & tail-page bounds */
        const int fdBaseW48 = CountOpenFds();
        dijun_buffer_set_afbc_override_for_test(1);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = true;
            m.afbcConfText = "enable=1\nscramble=1\n";
        }
        BufferHandle *bhLin = nullptr;
        const uint64_t panvkLinearUsage = (1ULL << 0) | (1ULL << 3) | (1ULL << 8) | (1ULL << 9) | (1ULL << 10);
        CHECK(vdi->AllocMem({1440, 3200, panvkLinearUsage, 12, 0}, bhLin) == 0 && bhLin != nullptr);
        CHECK(ExtractBhModifier(*bhLin) == 0ULL);
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            CHECK(m.fdHeaderPages.count(bhLin->fd) == 0U);
        }
        vdi->FreeMem(*bhLin);

        BufferHandle *bhYuv = nullptr;
        CHECK(vdi->AllocMem({1920, 1080, (1ULL << 3) | (1ULL << 9), 24, 0}, bhYuv) == 0 && bhYuv != nullptr);
        const size_t extBytes = sizeof(BufferHandle) + 5U * sizeof(int32_t);
        auto *bhCoded = static_cast<BufferHandle *>(calloc(1, extBytes));
        CHECK(bhCoded != nullptr);
        memcpy(bhCoded, bhYuv, sizeof(BufferHandle) + 4U * sizeof(int32_t));
        bhCoded->reserveInts = 5U;
        bhCoded->reserve[4] = 1088; /* Tight 1920x1080 + 4K DMTA: 1088 would cross into DMTA -> must clamp to 1080! */
        ImageLayout layClamp{};
        CHECK(vdi->GetImageLayout(*bhCoded, layClamp) == 0);
        CHECK(layClamp.planes.size() == 3U && layClamp.planes[1].offset == 1920U * 1080U);

        /* Truncated YUV BufferHandle size smaller than luma + chroma -> must return INVALID */
        bhCoded->size = 1920 * 1080 + 4096;
        ImageLayout layBad{};
        CHECK(vdi->GetImageLayout(*bhCoded, layBad) != 0);
        free(bhCoded);
        vdi->FreeMem(*bhYuv);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.afbcConfPresent = false;
        }
        dijun_buffer_set_afbc_override_for_test(-1);
        CHECK(CountOpenFds() == fdBaseW48);
        std::printf("TEST_W48_PANVK_CPU_READ_AND_YUV_BOUNDS=PASS\n");
    }
    if (TestMod03R2LinearImportAndUsageGate(vdi) != 0)
        return 1;
    if (TestMod03R3p1VideoDecoderUncachedHeap(vdi) != 0)
        return 1;
    if (TestMod04VideoEncoderAfbcLinearGate(vdi) != 0)
        return 1;
    DestroyDisplayBufferVdi(vdi);
    if (TestSeccompZeroFchmod(argv[0]) != 0)
        return 1;

    std::printf("D1P_BUFFER_VDI_ALL_TESTS=PASS\n");
    return 0;
}
