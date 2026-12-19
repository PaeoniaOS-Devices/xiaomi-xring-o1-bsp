/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r3_buffer_vdi_realloc_clone.cpp - Dedicated host test suite for
 * IDisplayBufferVdi::ReAllocMem (vtable slot +0x80) and
 * IDisplayBufferVdi::CloneDmaBufferHandle (vtable slot +0x88).
 *
 * Covers:
 *   T1: ABI struct sizes / offsets and vtable slots +0x80 / +0x88 non-stub check (!= -2).
 *   T2: Raw-vtable NULL pointer arguments fail closed with DISPLAY_NULL_PTR (-4).
 *   T3: ReAllocMem expand / shrink / same-size / cross-format (OHOS UT001..007) /
 *       cross-usage / RGB_888 192B stride / P010 / odd YUV420 / BLOB / 1D NV12 /
 *       legacy format / USE_ASSIGN_SIZE / AFBC <-> LINEAR / helper fallback /
 *       external reserveFds=1 / outHandle preservation on failed follow-up call.
 *   T4: ReAllocMem boundary, overflow, invalid inHandle, protected usage, heap open/ioctl
 *       failure rollback, aliasing rollback, and 500-case randomized fuzz matrix.
 *   T5: CloneDmaBufferHandle deep copy (LINEAR, AFBC, reserveFds=0..16, reserveInts=0..64),
 *       FD_CLOEXEC on every dup fd, virAddr=nullptr isolation, duplicate source fds,
 *       shared kernel dma-buf + tail metadata visibility, independent fd lifetimes
 *       (free-in-first, free-out-first, 3-hop chain), and ReAllocMem from cloned handle.
 *   T6: CloneDmaBufferHandle boundary/overflow (including 32-bit wrap reserveFds+reserveInts),
 *       mid-loop EBADF rollback (-1 and closed fd at every index 0..7),
 *       real-kernel EMFILE rollback via RLIMIT_NOFILE at every slot count 0..7.
 *   T7: Seccomp-BPF strict zero fchmod/fchmodat/fchmodat2/chmod/chown trap (fail-closed
 *       arch check, negative SIGSYS control, linear+AFBC+multi-fd+metadata coverage).
 *   T8: 6-thread concurrent stress (ReAllocMem + CloneDmaBufferHandle + Mmap/Unmap +
 *       FlushCache/InvalidateCache + multi-fd clone + EBADF rollback) for TSan x5.
 *   T9: Adversarial regressions (external padded/non-4-row linear RGB & padded BLOB
 *       ReAllocMem, Clone overflow/inconsistent geometry & corrupt DJMD rejection,
 *       AFBC 16x4096 NV12 clone where stride*height > size, fd==0 source & dup->0
 *       with rollback, plus optional --wrap=fcntl self-recycling TOCTOU/mid-loop
 *       EBADF/EINTR and --wrap=calloc OOM rollback hooks).
 *   Global fd_delta == 0 verification across every phase.
 */
#include "idisplay_buffer_vdi.h"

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
#include <linux/audit.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <mutex>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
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

static std::atomic<uint64_t> g_passCount{0};

#define CHECK(cond)                                                                   \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::printf("R3_BUFVDI_FAIL line=%d expr=%s\n", __LINE__, #cond);         \
            return 1;                                                                 \
        }                                                                             \
        g_passCount.fetch_add(1, std::memory_order_relaxed);                          \
    } while (0)

namespace {

constexpr int32_t kOk = 0;
constexpr int32_t kFail = -1;
constexpr int32_t kNotSupportStub = -2;
constexpr int32_t kInvalid = -3;
constexpr int32_t kNullPtr = -4;
constexpr int32_t kUnsupported = -5;
constexpr int32_t kNomem = -6;

constexpr uint64_t kMaxSize = 256ULL * 1024ULL * 1024ULL;
constexpr uint64_t kPageSize = 4096ULL;
constexpr uint64_t kMaxPixelSize = kMaxSize - kPageSize;
constexpr uint32_t kMaxReserveFds = 16U;
constexpr uint32_t kMaxReserveInts = 64U;
constexpr uint32_t kDijunModMagic = 0x444A4D44U;

constexpr uint64_t kUseCpuRead = 1ULL << 0;
constexpr uint64_t kUseCpuWrite = 1ULL << 1;
constexpr uint64_t kUseMemDma = 1ULL << 3;
constexpr uint64_t kUseAssignSize = 1ULL << 7;
constexpr uint64_t kUseHwRender = 1ULL << 8;
constexpr uint64_t kUseHwComposer = 1ULL << 10;
constexpr uint64_t kUseProtected = 1ULL << 11;
constexpr uint64_t kUseVideoDecoder = 1ULL << 15;
constexpr uint64_t kUseCpuHwBoth = 1ULL << 17;

constexpr uint32_t kFmtRgba8888 = 12U;
constexpr uint32_t kFmtRgb888 = 13U;
constexpr uint32_t kFmtNv12 = 24U;
constexpr uint32_t kFmtYcbcr420P = 28U;
constexpr uint32_t kFmtRgba1010102 = 34U;
constexpr uint32_t kFmtP010 = 35U;
constexpr uint32_t kFmtBlob = 38U;
constexpr uint32_t kFmtRgbaF16 = 39U;

constexpr int kMockUncachedHeapFd = 92001;
constexpr int kMockSystemHeapFd = 92002;
constexpr int kMockXrHelperFd = 92003;

struct MockXrHelperHeader {
    long long header_size;
};

struct MockXrHelperArgs {
    int dmabuf_fd;
    uint32_t sfd;
    uint64_t reserved_pad8;
    MockXrHelperHeader header;
    uint32_t scene;
    uint32_t action;
    uint32_t size;
    int file_fd;
    long long offset;
    long long ppos;
    uint64_t reserved_pad56;
};
constexpr unsigned long kMockXrHelperIoctl = _IOWR('X', 0x0, MockXrHelperArgs);

struct MockState {
    std::mutex mu;
    bool failSystemOpen = false;
    int systemOpenErrno = ENOENT;
    bool failUncachedOpen = false;
    int uncachedOpenErrno = ENOENT;
    bool failAllocIoctl = false;
    int allocIoctlErrno = ENOMEM;
    int failAllocAfterN = -1; // -1 disabled; 0 fails next alloc
    bool failHelperIoctl = false;
    int helperErrno = EPERM;
    bool failSyncIoctl = false;
    int syncErrno = EIO;
    std::atomic<uint64_t> allocCalls{0};
    std::atomic<uint64_t> syncCalls{0};
    std::unordered_map<int, uint64_t> fdSizes;
#ifdef DIJUN_TEST_WRAP_FCNTL
    int fcntlCloseVictimFd = -1;
    int fcntlCloseTriggerSrcFd = -1;
    int fcntlFailDupAfterN = -1;
    int fcntlFailDupErrno = EBADF;
    int fcntlEintrCount = 0;
#endif
#ifdef DIJUN_TEST_WRAP_CALLOC
    bool failNextCalloc = false;
#endif
};

MockState &GetMock()
{
    static MockState st;
    return st;
}

void ResetMock()
{
    auto &m = GetMock();
    std::lock_guard<std::mutex> lk(m.mu);
    m.failSystemOpen = false;
    m.systemOpenErrno = ENOENT;
    m.failUncachedOpen = false;
    m.uncachedOpenErrno = ENOENT;
    m.failAllocIoctl = false;
    m.allocIoctlErrno = ENOMEM;
    m.failAllocAfterN = -1;
    m.failHelperIoctl = false;
    m.helperErrno = EPERM;
    m.failSyncIoctl = false;
    m.syncErrno = EIO;
#ifdef DIJUN_TEST_WRAP_FCNTL
    m.fcntlCloseVictimFd = -1;
    m.fcntlCloseTriggerSrcFd = -1;
    m.fcntlFailDupAfterN = -1;
    m.fcntlFailDupErrno = EBADF;
    m.fcntlEintrCount = 0;
#endif
#ifdef DIJUN_TEST_WRAP_CALLOC
    m.failNextCalloc = false;
#endif
}

int CountOpenFds()
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) {
        return -1;
    }
    const int dfd = dirfd(dir);
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dir)) != nullptr) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (std::atoi(de->d_name) == dfd) {
            continue;
        }
        ++n;
    }
    closedir(dir);
    return n;
}

int FindMaxOpenFd()
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) {
        return -1;
    }
    const int dfd = dirfd(dir);
    int maxFd = 2;
    struct dirent *de = nullptr;
    while ((de = readdir(dir)) != nullptr) {
        if (de->d_name[0] == '.') {
            continue;
        }
        const int fd = std::atoi(de->d_name);
        if (fd == dfd) {
            continue;
        }
        if (fd > maxFd) {
            maxFd = fd;
        }
    }
    closedir(dir);
    return maxFd;
}

bool HasCloexec(int fd)
{
    if (fd < 0) {
        return false;
    }
    const int flags = fcntl(fd, F_GETFD);
    return flags >= 0 && (flags & FD_CLOEXEC) != 0;
}

bool IsFdOpen(int fd)
{
    return fd >= 0 && fcntl(fd, F_GETFD) >= 0;
}

uint64_t ReadBhModifier(const BufferHandle &bh)
{
    if (bh.reserveInts < 3U || bh.reserveFds > kMaxReserveFds || bh.reserveInts > kMaxReserveInts) {
        return 0ULL;
    }
    const uint32_t base = bh.reserveFds;
    if (static_cast<uint32_t>(bh.reserve[base]) != kDijunModMagic) {
        return 0ULL;
    }
    const uint64_t lo = static_cast<uint32_t>(bh.reserve[base + 1U]);
    const uint64_t hi = static_cast<uint32_t>(bh.reserve[base + 2U]);
    return lo | (hi << 32U);
}

int MakeTaggedMemfd(const char *name, size_t size, uint32_t tag)
{
    const int fd = memfd_create(name, MFD_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (ftruncate(fd, static_cast<off_t>(size)) != 0) {
        close(fd);
        return -1;
    }
    if (size >= sizeof(tag)) {
        const ssize_t w = pwrite(fd, &tag, sizeof(tag), 0);
        if (w != static_cast<ssize_t>(sizeof(tag))) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

bool ReadTagFromFd(int fd, uint32_t &outTag)
{
    outTag = 0;
    return pread(fd, &outTag, sizeof(outTag), 0) == static_cast<ssize_t>(sizeof(outTag));
}

BufferHandle *MakeCustomHandle(uint32_t reserveFds, uint32_t reserveInts)
{
    const size_t bytes =
        sizeof(BufferHandle) + (static_cast<size_t>(reserveFds) + reserveInts) * sizeof(int32_t);
    auto *h = static_cast<BufferHandle *>(std::calloc(1, bytes));
    if (!h) {
        return nullptr;
    }
    h->fd = -1;
    h->reserveFds = reserveFds;
    h->reserveInts = reserveInts;
    for (uint32_t i = 0; i < reserveFds; ++i) {
        h->reserve[i] = -1;
    }
    return h;
}

void DestroyCustomHandleNoCloseDup(BufferHandle *h)
{
    if (!h) {
        return;
    }
    if (h->fd >= 0) {
        close(h->fd);
        h->fd = -1;
    }
    for (uint32_t i = 0; i < h->reserveFds; ++i) {
        if (h->reserve[i] >= 0) {
            close(h->reserve[i]);
            h->reserve[i] = -1;
        }
    }
    std::free(h);
}

uint32_t XorShift32(uint32_t &state)
{
    uint32_t x = state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    state = x;
    return x;
}

} // namespace

extern "C" {
int __real_open(const char *pathname, int flags, ...);
int __real___open_2(const char *pathname, int flags);
int __real_ioctl(int fd, unsigned long request, ...);
int __real_close(int fd);
int __real_stat(const char *pathname, struct stat *statbuf);
ssize_t __real_getxattr(const char *path, const char *name, void *value, size_t size);

int __wrap_open(const char *pathname, int flags, ...);

int __wrap___open_2(const char *pathname, int flags)
{
    return __wrap_open(pathname, flags);
}

int __wrap_open(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (pathname != nullptr) {
        if (std::strcmp(pathname, "/dev/dma_heap/system-uncached") == 0) {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.failUncachedOpen) {
                errno = m.uncachedOpenErrno;
                return -1;
            }
            return kMockUncachedHeapFd;
        }
        if (std::strcmp(pathname, "/dev/dma_heap/system") == 0) {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.failSystemOpen) {
                errno = m.systemOpenErrno;
                return -1;
            }
            return kMockSystemHeapFd;
        }
        if (std::strcmp(pathname, "/dev/xr_dmabuf_helper") == 0) {
            return kMockXrHelperFd;
        }
        if (std::strcmp(pathname, "/data/vendor/dijun/dpu_afbc.conf") == 0 ||
            std::strcmp(pathname, "/data/local/tmp/dpu_afbc.conf") == 0) {
            errno = ENOENT;
            return -1;
        }
    }
    if ((flags & O_CREAT) != 0) {
        return __real_open(pathname, flags, mode);
    }
    return __real_open(pathname, flags);
}

int __wrap_close(int fd)
{
    if (fd == kMockUncachedHeapFd || fd == kMockSystemHeapFd || fd == kMockXrHelperFd) {
        return 0;
    }
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.fdSizes.erase(fd);
    }
    return __real_close(fd);
}

int __wrap_ioctl(int fd, unsigned long request, ...)
{
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (request == DMA_HEAP_IOCTL_ALLOC &&
        (fd == kMockSystemHeapFd || fd == kMockUncachedHeapFd)) {
        auto &m = GetMock();
        m.allocCalls.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.failAllocIoctl) {
                errno = m.allocIoctlErrno;
                return -1;
            }
            if (m.failAllocAfterN == 0) {
                m.failAllocAfterN = -1;
                errno = m.allocIoctlErrno;
                return -1;
            }
            if (m.failAllocAfterN > 0) {
                --m.failAllocAfterN;
            }
        }
        if (!arg) {
            errno = EFAULT;
            return -1;
        }
        auto *req = static_cast<dma_heap_allocation_data *>(arg);
        if (req->len == 0 || req->len > kMaxSize) {
            errno = EINVAL;
            return -1;
        }
        const unsigned int mfdFlags = (req->fd_flags & O_CLOEXEC) ? MFD_CLOEXEC : 0U;
        const int mfd = memfd_create("mock-dmabuf", mfdFlags);
        if (mfd < 0) {
            return -1;
        }
        if (ftruncate(mfd, static_cast<off_t>(req->len)) != 0) {
            const int saved = errno;
            __real_close(mfd);
            errno = saved;
            return -1;
        }
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.fdSizes[mfd] = req->len;
        }
        req->fd = static_cast<uint32_t>(mfd);
        return 0;
    }

    if (request == kMockXrHelperIoctl && fd == kMockXrHelperFd) {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.failHelperIoctl) {
            errno = m.helperErrno;
            return -1;
        }
        return 0;
    }

    if (request == DMA_BUF_IOCTL_SYNC) {
        auto &m = GetMock();
        m.syncCalls.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.failSyncIoctl) {
            errno = m.syncErrno;
            return -1;
        }
        return 0;
    }

    return __real_ioctl(fd, request, arg);
}

int __wrap_stat(const char *pathname, struct stat *statbuf)
{
    if (pathname != nullptr && std::strncmp(pathname, "/dev/dma_heap/", 14) == 0) {
        errno = ENOENT;
        return -1;
    }
    return __real_stat(pathname, statbuf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
    if (path != nullptr && std::strncmp(path, "/dev/dma_heap/", 14) == 0) {
        errno = ENODATA;
        return -1;
    }
    return __real_getxattr(path, name, value, size);
}

#ifdef DIJUN_TEST_WRAP_FCNTL
int __real_fcntl(int fd, int cmd, ...);

int __wrap_fcntl(int fd, int cmd, ...)
{
    if (cmd == F_DUPFD_CLOEXEC) {
        va_list ap;
        va_start(ap, cmd);
        const int minFd = va_arg(ap, int);
        va_end(ap);
        int victim = -1;
        int failErr = 0;
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            if (m.fcntlEintrCount > 0) {
                --m.fcntlEintrCount;
                failErr = EINTR;
            } else if (m.fcntlFailDupAfterN == 0) {
                m.fcntlFailDupAfterN = -1;
                failErr = m.fcntlFailDupErrno;
            } else {
                if (m.fcntlFailDupAfterN > 0) {
                    --m.fcntlFailDupAfterN;
                }
                if (m.fcntlCloseVictimFd >= 0 && fd == m.fcntlCloseTriggerSrcFd) {
                    victim = m.fcntlCloseVictimFd;
                    m.fcntlCloseVictimFd = -1;
                    m.fcntlCloseTriggerSrcFd = -1;
                }
            }
        }
        if (failErr != 0) {
            errno = failErr;
            return -1;
        }
        if (victim >= 0) {
            (void)__real_close(victim);
        }
        return __real_fcntl(fd, cmd, minFd);
    }
    if (cmd == F_GETFD || cmd == F_GETFL) {
        return __real_fcntl(fd, cmd);
    }
    va_list ap;
    va_start(ap, cmd);
    const unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);
    return __real_fcntl(fd, cmd, arg);
}
#endif

#ifdef DIJUN_TEST_WRAP_CALLOC
void *__real_calloc(size_t nmemb, size_t size);

void *__wrap_calloc(size_t nmemb, size_t size)
{
    bool fail = false;
    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        if (m.failNextCalloc) {
            m.failNextCalloc = false;
            fail = true;
        }
    }
    if (fail) {
        errno = ENOMEM;
        return nullptr;
    }
    return __real_calloc(nmemb, size);
}
#endif
} // extern "C"

namespace {

int TestT1VtableAbi(IDisplayBufferVdi *vdi)
{
    static_assert(sizeof(BufferHandle) == 56U, "BufferHandle size mismatch");
    static_assert(offsetof(BufferHandle, reserve) == 56U, "BufferHandle reserve offset mismatch");
    static_assert(sizeof(AllocInfo) == 24U, "AllocInfo size mismatch");

    void *const *vtable = *reinterpret_cast<void *const *const *>(vdi);
    CHECK(vtable != nullptr);
    void *allocSlot = vtable[2];    // +0x10 AllocMem
    void *freeSlot = vtable[3];     // +0x18 FreeMem
    void *passSlot = vtable[15];    // +0x78 IsSupportAllocPassthrough
    void *reallocSlot = vtable[16]; // +0x80 ReAllocMem
    void *cloneSlot = vtable[17];   // +0x88 CloneDmaBufferHandle
    CHECK(allocSlot != nullptr);
    CHECK(freeSlot != nullptr);
    CHECK(passSlot != nullptr);
    CHECK(reallocSlot != nullptr);
    CHECK(cloneSlot != nullptr);
    CHECK(reallocSlot != cloneSlot);
    CHECK(reallocSlot != passSlot);
    CHECK(cloneSlot != passSlot);

    // Warm up buffer logger once so subsequent fd_delta checks exclude lazy LogFd().
    BufferHandle *warm = nullptr;
    const AllocInfo warmInfo{64U, 64U, kUseMemDma | kUseCpuRead | kUseCpuWrite, kFmtRgba8888, 0U};
    CHECK(vdi->AllocMem(warmInfo, warm) == kOk && warm != nullptr);
    vdi->FreeMem(*warm);

    std::printf("T1_VTABLE_ABI=PASS\n");
    return 0;
}

int TestT2RawNullPtrGuards(IDisplayBufferVdi *vdi)
{
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    using RawReAllocFn = int32_t (*)(const IDisplayBufferVdi *, const AllocInfo *,
                                     const BufferHandle *, BufferHandle **);
    using RawCloneFn = int32_t (*)(const IDisplayBufferVdi *, const BufferHandle *,
                                   BufferHandle **);

    void *const *vtable = *reinterpret_cast<void *const *const *>(vdi);
    RawReAllocFn rawReAlloc = nullptr;
    RawCloneFn rawClone = nullptr;
    std::memcpy(&rawReAlloc, &vtable[16], sizeof(rawReAlloc));
    std::memcpy(&rawClone, &vtable[17], sizeof(rawClone));

    const AllocInfo info{64U, 64U, kUseMemDma | kUseCpuRead | kUseCpuWrite, kFmtRgba8888, 0U};
    BufferHandle *in = nullptr;
    CHECK(vdi->AllocMem(info, in) == kOk && in != nullptr);

    BufferHandle *sentinel = in;
    CHECK(rawReAlloc(vdi, nullptr, in, &sentinel) == kNullPtr);
    CHECK(sentinel == in);
    CHECK(rawReAlloc(vdi, &info, nullptr, &sentinel) == kNullPtr);
    CHECK(sentinel == in);
    CHECK(rawReAlloc(vdi, &info, in, nullptr) == kNullPtr);
    CHECK(rawReAlloc(vdi, nullptr, nullptr, nullptr) == kNullPtr);

    CHECK(rawClone(vdi, nullptr, &sentinel) == kNullPtr);
    CHECK(sentinel == in);
    CHECK(rawClone(vdi, in, nullptr) == kNullPtr);
    CHECK(rawClone(vdi, nullptr, nullptr) == kNullPtr);

    CHECK(IsFdOpen(in->fd));
    vdi->FreeMem(*in);
    CHECK(CountOpenFds() == fdBase);

    std::printf("T2_RAW_NULL_GUARDS=PASS\n");
    return 0;
}

int TestT3ReAllocFunctional(IDisplayBufferVdi *vdi)
{
    ResetMock();
    dijun_buffer_set_afbc_override_for_test(0);
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
    const uint64_t vdecHwc = kUseMemDma | kUseVideoDecoder | kUseHwComposer;
    const uint64_t gpuHwc = kUseMemDma | kUseHwRender | kUseHwComposer;

    // 1. Mirror all 7 upstream buffer_ut_community.cpp ReAllocMem transitions + follow-up nullInfo.
    struct Case {
        AllocInfo src;
        AllocInfo dst;
    };
    const Case utCases[] = {
        {{1080U, 1920U, cpuRw, kFmtYcbcr420P, 0U}, {1920U, 1080U, vdecHwc, kFmtYcbcr420P, 0U}},
        {{720U, 1920U, cpuRw, kFmtYcbcr420P, 0U}, {1920U, 1080U, vdecHwc, kFmtYcbcr420P, 0U}},
        {{1280U, 1920U, cpuRw, kFmtYcbcr420P, 0U}, {1920U, 1080U, vdecHwc, kFmtYcbcr420P, 0U}},
        {{1080U, 1920U, kUseCpuHwBoth | kUseCpuWrite, kFmtRgba1010102, 0U},
         {1920U, 1080U, vdecHwc, kFmtYcbcr420P, 0U}},
        {{1280U, 1920U, cpuRw, kFmtYcbcr420P, 0U},
         {1080U, 1920U, kUseCpuHwBoth | kUseCpuWrite, kFmtRgba1010102, 0U}},
        {{1080U, 1920U, kUseMemDma | kUseCpuWrite, kFmtRgba1010102, 0U},
         {1920U, 1080U, vdecHwc, kFmtYcbcr420P, 0U}},
        {{1280U, 1920U, cpuRw, kFmtYcbcr420P, 0U},
         {1080U, 1920U, kUseMemDma | kUseCpuWrite, kFmtRgba1010102, 0U}},
    };
    for (const auto &c : utCases) {
        BufferHandle *inBuf = nullptr;
        CHECK(vdi->AllocMem(c.src, inBuf) == kOk && inBuf != nullptr);
        BufferHandle *outBuf = nullptr;
        const int32_t rc = vdi->ReAllocMem(c.dst, *inBuf, outBuf);
        CHECK(rc == kOk && outBuf != nullptr);
        CHECK(outBuf != inBuf);
        CHECK(outBuf->fd >= 0 && outBuf->fd != inBuf->fd);
        CHECK(HasCloexec(outBuf->fd));
        CHECK(outBuf->virAddr == nullptr);
        CHECK(outBuf->width == static_cast<int32_t>(c.dst.width));
        CHECK(outBuf->height == static_cast<int32_t>(c.dst.height));
        CHECK(outBuf->format == static_cast<int32_t>(c.dst.format));
        CHECK(outBuf->usage == c.dst.usage);

        // Follow-up invalid ReAllocMem must NOT overwrite previously valid outBuf!
        BufferHandle *savedOut = outBuf;
        const AllocInfo zeroInfo{};
        const int32_t badRc = vdi->ReAllocMem(zeroInfo, *inBuf, outBuf);
        CHECK(badRc == kInvalid && badRc != kNotSupportStub);
        CHECK(outBuf == savedOut);

        vdi->FreeMem(*inBuf);
        vdi->FreeMem(*outBuf);
    }
    CHECK(CountOpenFds() == fdBase);

    // 2. Expand, shrink, and same-size with mapped source buffer & metadata isolation.
    BufferHandle *src = nullptr;
    CHECK(vdi->AllocMem({256U, 256U, cpuRw, kFmtRgba8888, 0U}, src) == kOk && src != nullptr);
    void *srcMap = vdi->Mmap(*src);
    CHECK(srcMap != nullptr);
    std::memset(srcMap, 0x5A, 4096U);
    const std::vector<uint8_t> metaVal = {0x11, 0x22, 0x33, 0x44};
    CHECK(vdi->SetMetadata(*src, 2U, metaVal) == kOk);

    const AllocInfo resizeSeq[] = {
        {512U, 512U, cpuRw, kFmtRgba8888, 0U},   // expand (4x)
        {128U, 64U, cpuRw, kFmtRgba8888, 0U},    // shrink
        {256U, 256U, cpuRw, kFmtRgba8888, 0U},   // same size
        {100U, 64U, cpuRw, kFmtRgb888, 0U},      // 3-Bpp 192B aligned stride (384)
        {320U, 240U, cpuRw, kFmtP010, 0U},       // 10-bit P010
        {1627U, 2892U, cpuRw, kFmtNv12, 0U},     // odd YUV420 logical dimensions
        {8192U, 1U, cpuRw, kFmtBlob, 0U},        // BLOB
        {12288U, 1U, cpuRw, kFmtNv12, 0U},       // 1D NV12
        {64U, 64U, cpuRw, 1U, 0U},               // legacy HAL_PIXEL_FORMAT_RGBA_8888 -> 12
        {64U, 64U, cpuRw | kUseAssignSize, kFmtRgba8888, 65536U}, // USE_ASSIGN_SIZE
    };
    for (size_t idx = 0; idx < sizeof(resizeSeq) / sizeof(resizeSeq[0]); ++idx) {
        BufferHandle *dst = nullptr;
        CHECK(vdi->ReAllocMem(resizeSeq[idx], *src, dst) == kOk && dst != nullptr);
        CHECK(dst->fd != src->fd && HasCloexec(dst->fd));
        CHECK(dst->virAddr == nullptr);
        if (idx == 0) {
            CHECK(dst->size > src->size);
        } else if (idx == 1) {
            CHECK(dst->size < src->size);
        } else if (idx == 2) {
            CHECK(dst->size == src->size);
        } else if (idx == 3) {
            CHECK(dst->stride == 384); // ceil(300 / 192) * 192
        } else if (idx == 8) {
            CHECK(dst->format == static_cast<int32_t>(kFmtRgba8888));
        } else if (idx == 9) {
            CHECK(dst->size == 65536 + static_cast<int32_t>(kPageSize));
        }

        // Fresh buffer must NOT copy old pixel bytes (zero-initialized memfd).
        void *dstMap = vdi->Mmap(*dst);
        CHECK(dstMap != nullptr);
        CHECK(static_cast<const uint8_t *>(dstMap)[0] == 0x00U);
        static_cast<uint8_t *>(dstMap)[0] = 0xC3U;
        CHECK(vdi->Unmap(*dst) == kOk);

        // Source remains mapped with untouched bytes and metadata.
        CHECK(src->virAddr == srcMap);
        CHECK(static_cast<const uint8_t *>(srcMap)[0] == 0x5AU);
        std::vector<uint8_t> gotMeta;
        CHECK(vdi->GetMetadata(*src, 2U, gotMeta) == kOk && gotMeta == metaVal);

        ImageLayout layout{};
        CHECK(vdi->GetImageLayout(*dst, layout) == kOk && !layout.planes.empty());
        CHECK(vdi->RegisterBuffer(*dst) == kOk);
        vdi->FreeMem(*dst);
    }
    CHECK(vdi->Unmap(*src) == kOk);

    // 3. AFBC <-> LINEAR transitions and fail-closed xr_dmabuf_helper fallback.
    dijun_buffer_set_afbc_override_for_test(1);
    BufferHandle *afbc1 = nullptr;
    CHECK(vdi->ReAllocMem({256U, 256U, gpuHwc, kFmtRgba8888, 0U}, *src, afbc1) == kOk && afbc1 != nullptr);
    CHECK(ReadBhModifier(*afbc1) != 0ULL);

    BufferHandle *afbcBig = nullptr;
    CHECK(vdi->ReAllocMem({512U, 512U, gpuHwc, kFmtRgba8888, 0U}, *afbc1, afbcBig) == kOk && afbcBig != nullptr);
    CHECK(ReadBhModifier(*afbcBig) != 0ULL && afbcBig->size > afbc1->size);

    BufferHandle *afbcSmall = nullptr;
    CHECK(vdi->ReAllocMem({128U, 128U, gpuHwc, kFmtRgba8888, 0U}, *afbcBig, afbcSmall) == kOk && afbcSmall != nullptr);
    CHECK(ReadBhModifier(*afbcSmall) != 0ULL && afbcSmall->size < afbcBig->size);

    BufferHandle *backLin = nullptr;
    CHECK(vdi->ReAllocMem({128U, 128U, cpuRw, kFmtRgba8888, 0U}, *afbcSmall, backLin) == kOk && backLin != nullptr);
    CHECK(ReadBhModifier(*backLin) == 0ULL);

    {
        auto &m = GetMock();
        std::lock_guard<std::mutex> lk(m.mu);
        m.failHelperIoctl = true;
        m.helperErrno = EPERM;
    }
    BufferHandle *fallbackLin = nullptr;
    CHECK(vdi->ReAllocMem({256U, 256U, gpuHwc, kFmtRgba8888, 0U}, *afbc1, fallbackLin) == kOk && fallbackLin != nullptr);
    CHECK(ReadBhModifier(*fallbackLin) == 0ULL);
    ResetMock();

    vdi->FreeMem(*fallbackLin);
    vdi->FreeMem(*backLin);
    vdi->FreeMem(*afbcSmall);
    vdi->FreeMem(*afbcBig);
    vdi->FreeMem(*afbc1);
    vdi->FreeMem(*src);
    dijun_buffer_set_afbc_override_for_test(0);

    // 4. External handle with reserveFds=1 (e.g. PrivHandle attrFd) accepted and untouched.
    BufferHandle *ext = MakeCustomHandle(1U, 0U);
    CHECK(ext != nullptr);
    ext->fd = MakeTaggedMemfd("ext-main", 64U * 256U, 0x12345678U);
    ext->reserve[0] = MakeTaggedMemfd("ext-attr", 4096U, 0x87654321U);
    CHECK(ext->fd >= 0 && ext->reserve[0] >= 0);
    ext->width = 64;
    ext->height = 64;
    ext->stride = 256;
    ext->size = 64 * 256;
    ext->format = static_cast<int32_t>(kFmtRgba8888);
    ext->usage = cpuRw;
    BufferHandle *fromExt = nullptr;
    CHECK(vdi->ReAllocMem({128U, 128U, cpuRw, kFmtRgba8888, 0U}, *ext, fromExt) == kOk && fromExt != nullptr);
    CHECK(IsFdOpen(ext->fd) && IsFdOpen(ext->reserve[0]));
    vdi->FreeMem(*fromExt);
    DestroyCustomHandleNoCloseDup(ext);

    CHECK(CountOpenFds() == fdBase);
    std::printf("T3_REALLOC_FUNCTIONAL=PASS\n");
    return 0;
}

int TestT4ReAllocBoundariesAndRollback(IDisplayBufferVdi *vdi)
{
    ResetMock();
    dijun_buffer_set_afbc_override_for_test(0);
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
    BufferHandle *validIn = nullptr;
    CHECK(vdi->AllocMem({64U, 64U, cpuRw, kFmtRgba8888, 0U}, validIn) == kOk && validIn != nullptr);
    void *mapped = vdi->Mmap(*validIn);
    CHECK(mapped != nullptr);
    std::memset(mapped, 0xA5, 2048U);

    // 1. Invalid AllocInfo cases.
    const AllocInfo badInfos[] = {
        {0U, 64U, cpuRw, kFmtRgba8888, 0U},
        {64U, 0U, cpuRw, kFmtRgba8888, 0U},
        {0U, 0U, 0ULL, 0U, 0U},
        {0x80000000U, 64U, cpuRw, kFmtRgba8888, 0U},
        {64U, 0x80000000U, cpuRw, kFmtRgba8888, 0U},
        {0xFFFFFFFFU, 0xFFFFFFFFU, cpuRw, kFmtRgba8888, 0U},
        {16385U, 64U, cpuRw, kFmtRgba8888, 0U},
        {64U, 16385U, cpuRw, kFmtRgba8888, 0U},
        {16384U, 16384U, cpuRw, kFmtRgba8888, 0U}, // 1 GiB > MAX_PIXEL_SIZE
        {16384U, 16384U, cpuRw, kFmtRgbaF16, 0U},  // 2 GiB > MAX_PIXEL_SIZE
        {4096U, 2U, cpuRw, kFmtBlob, 0U},          // BLOB requires height == 1
        {static_cast<uint32_t>(kMaxPixelSize + 1ULL), 1U, cpuRw, kFmtBlob, 0U},
        {64U, 64U, cpuRw, 9999U, 0U},
        {64U, 64U, cpuRw | kUseProtected, kFmtRgba8888, 0U},
        {64U, 64U, cpuRw | kUseAssignSize, kFmtRgba8888, 16U}, // expectedSize < min
        {64U, 64U, cpuRw | kUseAssignSize, kFmtRgba8888, static_cast<uint32_t>(kMaxPixelSize + 1ULL)},
    };
    for (const auto &bi : badInfos) {
        BufferHandle *outNull = nullptr;
        const int32_t rc1 = vdi->ReAllocMem(bi, *validIn, outNull);
        CHECK(rc1 < 0 && rc1 != kNotSupportStub && outNull == nullptr);

        BufferHandle *sentinel = validIn;
        const int32_t rc2 = vdi->ReAllocMem(bi, *validIn, sentinel);
        CHECK(rc2 == rc1 && sentinel == validIn);
    }

    // 2. Invalid inHandle cases.
    const AllocInfo goodInfo{64U, 64U, cpuRw, kFmtRgba8888, 0U};
    auto checkBadIn = [&](const BufferHandle &bh, int32_t expectRc) -> int {
        BufferHandle *out = validIn;
        const int32_t rc = vdi->ReAllocMem(goodInfo, bh, out);
        CHECK(rc == expectRc && rc != kNotSupportStub);
        CHECK(out == validIn);
        return 0;
    };

    BufferHandle *bad = MakeCustomHandle(0U, 4U);
    CHECK(bad != nullptr);
    const int tmpFd = MakeTaggedMemfd("bad-in", 64U * 256U, 0x1111U);
    CHECK(tmpFd >= 0);
    auto resetBad = [&]() {
        bad->fd = tmpFd;
        bad->width = 64;
        bad->height = 64;
        bad->stride = 256;
        bad->size = 64 * 256;
        bad->format = static_cast<int32_t>(kFmtRgba8888);
        bad->usage = cpuRw;
        bad->virAddr = nullptr;
        bad->phyAddr = 0;
        bad->reserveFds = 0;
        bad->reserveInts = 4;
        bad->reserve[0] = static_cast<int32_t>(kDijunModMagic);
        bad->reserve[1] = 0;
        bad->reserve[2] = 0;
        bad->reserve[3] = 0;
    };

    resetBad(); bad->fd = -1; CHECK(checkBadIn(*bad, kInvalid) == 0);
    int closedFd = memfd_create("closed-in", MFD_CLOEXEC);
    CHECK(closedFd >= 0);
    close(closedFd);
    resetBad(); bad->fd = closedFd; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->width = 0; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->width = -64; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->height = 0; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->height = -64; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->stride = 0; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->stride = -256; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->stride = 192; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->size = 0; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->size = -4096; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->size = 4096; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->size = static_cast<int32_t>(kMaxSize + 4096ULL); CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->format = -1; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->format = 9999; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->usage = cpuRw | kUseProtected; CHECK(checkBadIn(*bad, kUnsupported) == 0);
    resetBad(); bad->reserveFds = kMaxReserveFds + 1U; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->reserveFds = 0xFFFFFFFFU; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->reserveInts = kMaxReserveInts + 1U; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->reserveInts = 0xFFFFFFFFU; CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->reserve[1] = static_cast<int32_t>(0xDEADBEEFU); CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->reserveFds = 1; bad->reserveInts = 0; bad->reserve[0] = -1;
    CHECK(checkBadIn(*bad, kInvalid) == 0);
    resetBad(); bad->reserveFds = 1; bad->reserveInts = 0; bad->reserve[0] = closedFd;
    CHECK(checkBadIn(*bad, kInvalid) == 0);
    close(tmpFd);
    std::free(bad);

    // 3. Heap open & ioctl failure injection rollback (source and outHandle stay intact).
    const int fdBeforeFail = CountOpenFds();
    auto checkHeapFail = [&](bool failSys, int sysErr, bool failUnc, int uncErr,
                             bool failIoctl, int ioctlErr, uint64_t usage) -> int {
        ResetMock();
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.failSystemOpen = failSys;
            m.systemOpenErrno = sysErr;
            m.failUncachedOpen = failUnc;
            m.uncachedOpenErrno = uncErr;
            m.failAllocIoctl = failIoctl;
            m.allocIoctlErrno = ioctlErr;
        }
        BufferHandle *out = nullptr;
        const int32_t rc = vdi->ReAllocMem({128U, 128U, usage, kFmtRgba8888, 0U}, *validIn, out);
        CHECK(rc == kFail && out == nullptr);
        BufferHandle *alias = validIn;
        const int32_t rcAlias = vdi->ReAllocMem({128U, 128U, usage, kFmtRgba8888, 0U}, *alias, alias);
        CHECK(rcAlias == kFail && alias == validIn);
        CHECK(IsFdOpen(validIn->fd));
        CHECK(validIn->virAddr == mapped);
        CHECK(static_cast<const uint8_t *>(mapped)[0] == 0xA5U);
        CHECK(static_cast<const uint8_t *>(mapped)[2047] == 0xA5U);
        CHECK(CountOpenFds() == fdBeforeFail);
        ResetMock();
        return 0;
    };
    const uint64_t gpuOnly = kUseMemDma | kUseHwRender | kUseHwComposer;
    CHECK(checkHeapFail(true, ENOENT, false, 0, false, 0, cpuRw) == 0);
    CHECK(checkHeapFail(true, EACCES, false, 0, false, 0, cpuRw) == 0);
    CHECK(checkHeapFail(false, 0, true, EPERM, false, 0, gpuOnly) == 0);
    CHECK(checkHeapFail(true, EACCES, true, ENOENT, false, 0, gpuOnly) == 0);
    CHECK(checkHeapFail(false, 0, false, 0, true, ENOMEM, cpuRw) == 0);
    CHECK(checkHeapFail(false, 0, false, 0, true, EINVAL, gpuOnly) == 0);

    // 4. 500-case randomized boundary fuzz on ReAllocMem.
    const uint32_t edgeDims[] = {
        0U, 1U, 2U, 3U, 15U, 16U, 64U, 127U, 128U, 16384U, 16385U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFFFU
    };
    const uint32_t fmts[] = {0U, 1U, 3U, 12U, 13U, 24U, 28U, 34U, 35U, 38U, 39U, 777U};
    uint32_t rng = 0x52334256U;
    for (int i = 0; i < 500; ++i) {
        const uint32_t w = edgeDims[XorShift32(rng) % (sizeof(edgeDims) / sizeof(edgeDims[0]))];
        const uint32_t h = edgeDims[XorShift32(rng) % (sizeof(edgeDims) / sizeof(edgeDims[0]))];
        const uint32_t f = fmts[XorShift32(rng) % (sizeof(fmts) / sizeof(fmts[0]))];
        const uint64_t u = (i % 7 == 0) ? (cpuRw | kUseProtected) : cpuRw;
        BufferHandle *out = nullptr;
        const int32_t rc = vdi->ReAllocMem({w, h, u, f, 0U}, *validIn, out);
        CHECK(rc != kNotSupportStub);
        if (rc == kOk) {
            CHECK(out != nullptr && out->fd != validIn->fd);
            vdi->FreeMem(*out);
        } else {
            CHECK(out == nullptr);
        }
    }

    CHECK(vdi->Unmap(*validIn) == kOk);
    vdi->FreeMem(*validIn);
    CHECK(CountOpenFds() == fdBase);

    std::printf("T4_REALLOC_BOUNDARIES_ROLLBACK=PASS\n");
    return 0;
}

int TestT5CloneFunctionalAndLifetimes(IDisplayBufferVdi *vdi)
{
    ResetMock();
    dijun_buffer_set_afbc_override_for_test(0);
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
    const uint64_t gpuHwc = kUseMemDma | kUseHwRender | kUseHwComposer;

    // 1. Clone AllocMem LINEAR buffer while mapped; free source FIRST.
    BufferHandle *h1 = nullptr;
    CHECK(vdi->AllocMem({128U, 96U, cpuRw, kFmtRgba8888, 0U}, h1) == kOk && h1 != nullptr);
    h1->phyAddr = 0x123456789ABCDEF0ULL;
    void *p1 = vdi->Mmap(*h1);
    CHECK(p1 != nullptr);
    static_cast<uint8_t *>(p1)[0] = 0xDE;
    static_cast<uint8_t *>(p1)[1023] = 0xAD;
    const std::vector<uint8_t> meta = {0x09, 0x05, 0x09, 0x02, 0xAA, 0xBB, 0xCC, 0xDD,
                                       0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    CHECK(vdi->SetMetadata(*h1, 1U, meta) == kOk);

    BufferHandle *h2 = nullptr;
    CHECK(vdi->CloneDmaBufferHandle(*h1, h2) == kOk && h2 != nullptr);
    CHECK(h2 != h1);
    CHECK(h2->fd >= 0 && h2->fd != h1->fd);
    CHECK(HasCloexec(h2->fd));
    CHECK(h2->virAddr == nullptr); // Never alias h1->virAddr!
    CHECK(h2->width == h1->width);
    CHECK(h2->stride == h1->stride);
    CHECK(h2->height == h1->height);
    CHECK(h2->size == h1->size);
    CHECK(h2->format == h1->format);
    CHECK(h2->usage == h1->usage);
    CHECK(h2->phyAddr == h1->phyAddr);
    CHECK(h2->reserveFds == h1->reserveFds);
    CHECK(h2->reserveInts == h1->reserveInts);
    for (uint32_t i = 0; i < h1->reserveInts; ++i) {
        CHECK(h2->reserve[i] == h1->reserve[i]);
    }

    // Free h1 FIRST (unmaps p1 and closes h1->fd); h2 must stay completely valid.
    vdi->FreeMem(*h1);
    CHECK(IsFdOpen(h2->fd) && HasCloexec(h2->fd));
    CHECK(vdi->RegisterBuffer(*h2) == kOk);
    void *p2 = vdi->Mmap(*h2);
    CHECK(p2 != nullptr);
    CHECK(static_cast<const uint8_t *>(p2)[0] == 0xDEU);
    CHECK(static_cast<const uint8_t *>(p2)[1023] == 0xADU);
    static_cast<uint8_t *>(p2)[7] = 0x77U;
    std::vector<uint8_t> gotMeta;
    CHECK(vdi->GetMetadata(*h2, 1U, gotMeta) == kOk && gotMeta == meta);
    CHECK(vdi->Unmap(*h2) == kOk);

    // Chained clone h2 -> h3, then free h2 before reading h3.
    BufferHandle *h3 = nullptr;
    CHECK(vdi->CloneDmaBufferHandle(*h2, h3) == kOk && h3 != nullptr);
    CHECK(h3->fd != h2->fd && HasCloexec(h3->fd));
    vdi->FreeMem(*h2);
    void *p3 = vdi->Mmap(*h3);
    CHECK(p3 != nullptr && static_cast<const uint8_t *>(p3)[7] == 0x77U);
    CHECK(vdi->Unmap(*h3) == kOk);

    // ReAllocMem using a cloned handle after originals are freed.
    BufferHandle *re = nullptr;
    CHECK(vdi->ReAllocMem({256U, 128U, cpuRw, kFmtRgba8888, 0U}, *h3, re) == kOk && re != nullptr);
    vdi->FreeMem(*re);

    // Free-clone-first lifetime: clone h3 -> h4, free h4, verify h3 still open and readable.
    BufferHandle *h4 = nullptr;
    CHECK(vdi->CloneDmaBufferHandle(*h3, h4) == kOk && h4 != nullptr);
    vdi->FreeMem(*h4);
    CHECK(IsFdOpen(h3->fd));
    void *p3b = vdi->Mmap(*h3);
    CHECK(p3b != nullptr && static_cast<const uint8_t *>(p3b)[0] == 0xDEU);
    CHECK(vdi->Unmap(*h3) == kOk);
    vdi->FreeMem(*h3);
    CHECK(CountOpenFds() == fdBase);

    // 2. Clone AFBC buffer (preserves modifier and header bytes).
    dijun_buffer_set_afbc_override_for_test(1);
    BufferHandle *afbc = nullptr;
    CHECK(vdi->AllocMem({256U, 256U, gpuHwc, kFmtRgba8888, 0U}, afbc) == kOk && afbc != nullptr);
    CHECK(ReadBhModifier(*afbc) != 0ULL);
    BufferHandle *afbcClone = nullptr;
    CHECK(vdi->CloneDmaBufferHandle(*afbc, afbcClone) == kOk && afbcClone != nullptr);
    CHECK(ReadBhModifier(*afbcClone) == ReadBhModifier(*afbc));
    CHECK(afbcClone->reserve[3] == afbc->reserve[3]);
    ImageLayout l1{}, l2{};
    CHECK(vdi->GetImageLayout(*afbc, l1) == kOk);
    CHECK(vdi->GetImageLayout(*afbcClone, l2) == kOk);
    CHECK(l1.pixelFormat == l2.pixelFormat && l1.planes.size() == l2.planes.size());
    vdi->FreeMem(*afbc);
    vdi->FreeMem(*afbcClone);
    dijun_buffer_set_afbc_override_for_test(0);

    // 3. Multi-fd + reserveInts deep copy across boundaries including (16, 64).
    const struct {
        uint32_t rfds;
        uint32_t rints;
    } shapes[] = {
        {0U, 0U},
        {0U, 1U},
        {0U, 2U},
        {1U, 0U},
        {4U, 7U},
        {kMaxReserveFds, 0U},
        {0U, kMaxReserveInts},
        {kMaxReserveFds, kMaxReserveInts},
    };
    for (const auto &sh : shapes) {
        BufferHandle *orig = MakeCustomHandle(sh.rfds, sh.rints);
        CHECK(orig != nullptr);
        orig->fd = MakeTaggedMemfd("shape-main", 4096U, 0xAA000000U | sh.rfds);
        CHECK(orig->fd >= 0);
        orig->width = 64;
        orig->height = 16;
        orig->stride = 256;
        orig->size = 4096;
        orig->format = 0; // PIXEL_FMT_CLUT8 = 0 is valid non-negative enum
        orig->usage = cpuRw;
        orig->virAddr = reinterpret_cast<void *>(0x1000); // fake non-null; never dereferenced/copied
        orig->phyAddr = 0xCAFEBABE00000000ULL | sh.rints;
        for (uint32_t i = 0; i < sh.rfds; ++i) {
            orig->reserve[i] = MakeTaggedMemfd("shape-res", 4096U, 0xBB000000U | i);
            CHECK(orig->reserve[i] >= 0);
        }
        for (uint32_t i = 0; i < sh.rints; ++i) {
            int32_t val = static_cast<int32_t>(0x13579BDFU ^ (i * 0x01010101U));
            if (i == 0) {
                val = INT32_MIN;
            } else if (i == 1) {
                val = INT32_MAX;
            }
            orig->reserve[sh.rfds + i] = val;
        }

        BufferHandle *cloned = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*orig, cloned) == kOk && cloned != nullptr);
        CHECK(cloned->virAddr == nullptr);
        CHECK(cloned->fd >= 0 && cloned->fd != orig->fd && HasCloexec(cloned->fd));
        CHECK(cloned->reserveFds == sh.rfds && cloned->reserveInts == sh.rints);
        CHECK(cloned->phyAddr == orig->phyAddr);
        CHECK(cloned->format == 0);

        // Save expected ints and destroy orig first to verify full independence.
        std::vector<int32_t> expectedInts(sh.rints);
        for (uint32_t i = 0; i < sh.rints; ++i) {
            expectedInts[i] = orig->reserve[sh.rfds + i];
        }
        for (uint32_t i = 0; i < sh.rfds; ++i) {
            CHECK(cloned->reserve[i] >= 0 && cloned->reserve[i] != orig->reserve[i]);
            CHECK(HasCloexec(cloned->reserve[i]));
        }
        orig->virAddr = nullptr;
        DestroyCustomHandleNoCloseDup(orig);

        uint32_t tag = 0;
        CHECK(ReadTagFromFd(cloned->fd, tag) && tag == (0xAA000000U | sh.rfds));
        for (uint32_t i = 0; i < sh.rfds; ++i) {
            CHECK(ReadTagFromFd(cloned->reserve[i], tag) && tag == (0xBB000000U | i));
        }
        for (uint32_t i = 0; i < sh.rints; ++i) {
            CHECK(cloned->reserve[sh.rfds + i] == expectedInts[i]);
        }
        vdi->FreeMem(*cloned);
    }

    // 4. Duplicate source fd numbers across main fd and reserveFds -> all cloned fds distinct.
    BufferHandle *dupSrc = MakeCustomHandle(2U, 1U);
    CHECK(dupSrc != nullptr);
    const int sharedFd = MakeTaggedMemfd("dup-src", 4096U, 0xFACEB00CU);
    CHECK(sharedFd >= 0);
    dupSrc->fd = sharedFd;
    dupSrc->width = 32;
    dupSrc->height = 32;
    dupSrc->stride = 128;
    dupSrc->size = 4096;
    dupSrc->format = static_cast<int32_t>(kFmtRgba8888);
    dupSrc->usage = cpuRw;
    dupSrc->reserve[0] = sharedFd;
    dupSrc->reserve[1] = sharedFd;
    dupSrc->reserve[2] = 42;
    BufferHandle *dupOut = nullptr;
    CHECK(vdi->CloneDmaBufferHandle(*dupSrc, dupOut) == kOk && dupOut != nullptr);
    CHECK(dupOut->fd != sharedFd && dupOut->reserve[0] != sharedFd && dupOut->reserve[1] != sharedFd);
    CHECK(dupOut->fd != dupOut->reserve[0] && dupOut->fd != dupOut->reserve[1] &&
          dupOut->reserve[0] != dupOut->reserve[1]);
    CHECK(dupOut->reserve[2] == 42);
    vdi->FreeMem(*dupOut);
    CHECK(IsFdOpen(sharedFd));
    close(sharedFd);
    std::free(dupSrc);

    CHECK(CountOpenFds() == fdBase);
    std::printf("T5_CLONE_FUNCTIONAL_LIFETIMES=PASS\n");
    return 0;
}

int TestT6CloneBoundariesAndDupRollback(IDisplayBufferVdi *vdi)
{
    ResetMock();
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
    const int goodFd = MakeTaggedMemfd("clone-base", 4096U, 0x10203040U);
    CHECK(goodFd >= 0);
    int closedFd = memfd_create("clone-closed", MFD_CLOEXEC);
    CHECK(closedFd >= 0);
    close(closedFd);

    BufferHandle h{};
    auto resetH = [&]() {
        std::memset(&h, 0, sizeof(h));
        h.fd = goodFd;
        h.width = 64;
        h.height = 16;
        h.stride = 256;
        h.size = 4096;
        h.format = static_cast<int32_t>(kFmtRgba8888);
        h.usage = cpuRw;
    };
    BufferHandle *sentinel = &h;
    auto expectFail = [&](int32_t want) -> int {
        BufferHandle *out = sentinel;
        const int32_t rc = vdi->CloneDmaBufferHandle(h, out);
        CHECK(rc == want && rc != kNotSupportStub);
        CHECK(out == sentinel);
        return 0;
    };

    resetH(); h.fd = -1; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.fd = closedFd; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.width = 0; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.width = -1; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.height = 0; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.height = -1; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.stride = 0; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.stride = -1; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.size = 0; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.size = -1; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.size = 128; h.stride = 256; CHECK(expectFail(kInvalid) == 0); // size < stride
    resetH(); h.size = static_cast<int32_t>(kMaxSize + 1ULL); CHECK(expectFail(kInvalid) == 0);
    resetH(); h.format = -1; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.usage = cpuRw | kUseProtected; CHECK(expectFail(kUnsupported) == 0);
    resetH(); h.reserveFds = kMaxReserveFds + 1U; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.reserveFds = 0x80000000U; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.reserveFds = 0xFFFFFFFFU; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.reserveInts = kMaxReserveInts + 1U; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.reserveInts = 0x80000000U; CHECK(expectFail(kInvalid) == 0);
    resetH(); h.reserveInts = 0xFFFFFFFFU; CHECK(expectFail(kInvalid) == 0);
    // 32-bit unsigned sum wraparound (0x80000000 + 0x80000000 == 0 mod 2^32)
    resetH(); h.reserveFds = 0x80000000U; h.reserveInts = 0x80000000U; CHECK(expectFail(kInvalid) == 0);

    // Aliasing failure preserves pointer.
    resetH(); h.fd = -1;
    BufferHandle *aliasPtr = &h;
    CHECK(vdi->CloneDmaBufferHandle(*aliasPtr, aliasPtr) == kInvalid);
    CHECK(aliasPtr == &h);

    close(goodFd);
    CHECK(CountOpenFds() == fdBase);

    // 2. Mid-loop EBADF rollback at EVERY reserve index 0..7 (-1, lowest-free closed fd
    //    slot to guard against dup fd recycling aliasing, and high invalid fd 99999).
    constexpr uint32_t kNumRes = 8U;
    for (int mode = 0; mode < 3; ++mode) {
        for (uint32_t failIdx = 0; failIdx < kNumRes; ++failIdx) {
            BufferHandle *mh = MakeCustomHandle(kNumRes, 3U);
            CHECK(mh != nullptr);
            mh->fd = MakeTaggedMemfd("rb-main", 4096U, 1U);
            CHECK(mh->fd >= 0);
            mh->width = 64;
            mh->height = 16;
            mh->stride = 256;
            mh->size = 4096;
            mh->format = static_cast<int32_t>(kFmtRgba8888);
            mh->usage = cpuRw;
            // Allocate all reserve fds FIRST so closing failIdx does NOT get reused by
            // a later loop iteration; instead it stays the lowest free fd number!
            for (uint32_t i = 0; i < kNumRes; ++i) {
                mh->reserve[i] = MakeTaggedMemfd("rb-res", 4096U, i + 10U);
                CHECK(mh->reserve[i] >= 0);
            }
            if (mode == 0) {
                close(mh->reserve[failIdx]);
                mh->reserve[failIdx] = -1;
            } else if (mode == 1) {
                // Close in place: mh->reserve[failIdx] is now the exact lowest free fd number!
                close(mh->reserve[failIdx]);
            } else {
                close(mh->reserve[failIdx]);
                mh->reserve[failIdx] = 99999;
            }
            const int beforeCall = CountOpenFds();
            BufferHandle *outNull = nullptr;
            CHECK(vdi->CloneDmaBufferHandle(*mh, outNull) == kInvalid);
            CHECK(outNull == nullptr);
            CHECK(CountOpenFds() == beforeCall);

            BufferHandle *outSent = mh;
            CHECK(vdi->CloneDmaBufferHandle(*mh, outSent) == kInvalid);
            CHECK(outSent == mh);
            CHECK(CountOpenFds() == beforeCall);

            CHECK(IsFdOpen(mh->fd));
            for (uint32_t i = 0; i < kNumRes; ++i) {
                if (i != failIdx) {
                    CHECK(IsFdOpen(mh->reserve[i]));
                } else {
                    mh->reserve[i] = -1; // avoid closing already-closed fd in helper
                }
            }
            DestroyCustomHandleNoCloseDup(mh);
            CHECK(CountOpenFds() == fdBase);
        }
    }

    // 3. Real-kernel EMFILE rollback via RLIMIT_NOFILE at allowSlots = 0..6 and exact fit = 7.
    constexpr uint32_t kEmfileRes = 6U;
    BufferHandle *eh = MakeCustomHandle(kEmfileRes, 2U);
    CHECK(eh != nullptr);
    eh->fd = MakeTaggedMemfd("em-main", 4096U, 0x55U);
    CHECK(eh->fd >= 0);
    eh->width = 64;
    eh->height = 16;
    eh->stride = 256;
    eh->size = 4096;
    eh->format = static_cast<int32_t>(kFmtRgba8888);
    eh->usage = cpuRw;
    for (uint32_t i = 0; i < kEmfileRes; ++i) {
        eh->reserve[i] = MakeTaggedMemfd("em-res", 4096U, 0x60U + i);
        CHECK(eh->reserve[i] >= 0);
    }
    eh->reserve[kEmfileRes] = 111;
    eh->reserve[kEmfileRes + 1U] = 222;

    struct rlimit origLim{};
    CHECK(getrlimit(RLIMIT_NOFILE, &origLim) == 0);
    const int devNull = __real_open("/dev/null", O_RDONLY | O_CLOEXEC);
    CHECK(devNull >= 0);
    const int curMax = FindMaxOpenFd();
    CHECK(curMax >= 0);
    const rlim_t targetSoft = static_cast<rlim_t>(curMax) + 24U;
    CHECK(targetSoft <= origLim.rlim_max);

    for (uint32_t allowSlots = 0U; allowSlots <= kEmfileRes + 1U; ++allowSlots) {
        const int baselineLoop = CountOpenFds();
        struct rlimit lowLim = origLim;
        lowLim.rlim_cur = targetSoft;
        CHECK(setrlimit(RLIMIT_NOFILE, &lowLim) == 0);

        std::vector<int> fillers;
        const size_t maxFillers = static_cast<size_t>(targetSoft) + 16U;
        for (size_t guard = 0; guard < maxFillers; ++guard) {
            const int dfd = fcntl(devNull, F_DUPFD_CLOEXEC, 0);
            if (dfd < 0) {
                break;
            }
            fillers.push_back(dfd);
        }
        if (fillers.size() < allowSlots) {
            (void)setrlimit(RLIMIT_NOFILE, &origLim);
            for (int f : fillers) {
                close(f);
            }
            close(devNull);
            DestroyCustomHandleNoCloseDup(eh);
            std::printf("R3_BUFVDI_FAIL insufficient filler slots=%zu need=%u\n",
                        fillers.size(), allowSlots);
            return 1;
        }
        for (uint32_t k = 0; k < allowSlots; ++k) {
            close(fillers.back());
            fillers.pop_back();
        }

        BufferHandle *out = nullptr;
        const int32_t rc = vdi->CloneDmaBufferHandle(*eh, out);

        // Restore soft limit immediately before checking /proc/self/fd (opendir needs 1 fd).
        CHECK(setrlimit(RLIMIT_NOFILE, &origLim) == 0);
        for (int f : fillers) {
            close(f);
        }

        if (allowSlots <= kEmfileRes) {
            CHECK(rc == kNomem && out == nullptr);
            CHECK(CountOpenFds() == baselineLoop);
        } else {
            CHECK(rc == kOk && out != nullptr);
            CHECK(out->reserve[kEmfileRes] == 111 && out->reserve[kEmfileRes + 1U] == 222);
            CHECK(HasCloexec(out->fd));
            for (uint32_t i = 0; i < kEmfileRes; ++i) {
                CHECK(HasCloexec(out->reserve[i]));
            }
            vdi->FreeMem(*out);
            CHECK(CountOpenFds() == baselineLoop);
        }
    }
    close(devNull);
    DestroyCustomHandleNoCloseDup(eh);
    CHECK(CountOpenFds() == fdBase);

    std::printf("T6_CLONE_BOUNDARIES_EMFILE_ROLLBACK=PASS\n");
    return 0;
}

int TestT7SeccompZeroFchmodTrap(IDisplayBufferVdi *vdi)
{
#if defined(__x86_64__) || defined(__aarch64__)
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    auto installFilter = []() -> bool {
        std::vector<struct sock_filter> prog;
        const uint32_t expectedArch =
#if defined(__x86_64__)
            AUDIT_ARCH_X86_64;
#else
            AUDIT_ARCH_AARCH64;
#endif
        // Fail closed on unexpected syscall architecture (no compat-mode bypass).
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expectedArch, 1, 0));
        prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
        auto denyNr = [&](uint32_t nr) {
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
            prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        };
#ifdef __NR_fchmod
        denyNr(__NR_fchmod);
#endif
#ifdef __NR_fchmodat
        denyNr(__NR_fchmodat);
#endif
#ifdef __NR_fchmodat2
        denyNr(__NR_fchmodat2);
#endif
#ifdef __NR_chmod
        denyNr(__NR_chmod);
#endif
#ifdef __NR_fchown
        denyNr(__NR_fchown);
#endif
#ifdef __NR_fchownat
        denyNr(__NR_fchownat);
#endif
#ifdef __NR_chown
        denyNr(__NR_chown);
#endif
#ifdef __NR_lchown
        denyNr(__NR_lchown);
#endif
        prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

        struct sock_fprog fprog{};
        fprog.len = static_cast<unsigned short>(prog.size());
        fprog.filter = prog.data();
        return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
               prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) == 0;
    };

    // Negative control: verify the exact BPF filter kills a child calling fchmod.
    std::fflush(nullptr);
    const pid_t negPid = fork();
    CHECK(negPid >= 0);
    if (negPid == 0) {
        const int fd = memfd_create("seccomp-neg", MFD_CLOEXEC);
        if (fd < 0 || !installFilter()) {
            _exit(2);
        }
#ifdef __NR_fchmod
        (void)syscall(__NR_fchmod, fd, 0600);
#elif defined(__NR_fchmodat)
        (void)syscall(__NR_fchmodat, AT_FDCWD, "/dev/null", 0600, 0);
#endif
        _exit(99);
    }
    int negStatus = 0;
    CHECK(waitpid(negPid, &negStatus, 0) == negPid);
    CHECK(WIFSIGNALED(negStatus) && WTERMSIG(negStatus) == SIGSYS);

    // Positive run: linear + AFBC ReAllocMem + multi-fd Clone + metadata + Mmap/Unmap.
    std::fflush(nullptr);
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (!installFilter()) {
            _exit(2);
        }
        const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
        const uint64_t gpuHwc = kUseMemDma | kUseHwRender | kUseHwComposer;
        BufferHandle *a = nullptr;
        BufferHandle *b = nullptr;
        BufferHandle *afbc = nullptr;
        BufferHandle *c = nullptr;
        if (vdi->AllocMem({64U, 64U, cpuRw, kFmtRgba8888, 0U}, a) != kOk || !a) {
            _exit(3);
        }
        if (vdi->ReAllocMem({128U, 64U, cpuRw, kFmtRgba8888, 0U}, *a, b) != kOk || !b) {
            _exit(4);
        }
        const std::vector<uint8_t> mv = {0xAA, 0xBB, 0xCC, 0xDD};
        std::vector<uint8_t> got;
        if (vdi->SetMetadata(*b, 2U, mv) != kOk || vdi->GetMetadata(*b, 2U, got) != kOk ||
            got != mv) {
            _exit(5);
        }
        dijun_buffer_set_afbc_override_for_test(1);
        if (vdi->ReAllocMem({128U, 128U, gpuHwc, kFmtRgba8888, 0U}, *b, afbc) != kOk || !afbc) {
            _exit(6);
        }
        dijun_buffer_set_afbc_override_for_test(0);
        if (vdi->CloneDmaBufferHandle(*b, c) != kOk || !c) {
            _exit(7);
        }
        void *p = vdi->Mmap(*c);
        if (!p || vdi->Unmap(*c) != kOk) {
            _exit(8);
        }
        BufferHandle *mf = MakeCustomHandle(2U, 4U);
        BufferHandle *mfc = nullptr;
        if (!mf) {
            _exit(9);
        }
        mf->fd = MakeTaggedMemfd("sc-main", 4096U, 1U);
        mf->reserve[0] = MakeTaggedMemfd("sc-r0", 4096U, 2U);
        mf->reserve[1] = MakeTaggedMemfd("sc-r1", 4096U, 3U);
        mf->width = 64;
        mf->height = 16;
        mf->stride = 256;
        mf->size = 4096;
        mf->format = static_cast<int32_t>(kFmtRgba8888);
        mf->usage = cpuRw;
        if (mf->fd < 0 || mf->reserve[0] < 0 || mf->reserve[1] < 0 ||
            vdi->CloneDmaBufferHandle(*mf, mfc) != kOk || !mfc) {
            _exit(10);
        }
        vdi->FreeMem(*mfc);
        DestroyCustomHandleNoCloseDup(mf);
        vdi->FreeMem(*c);
        vdi->FreeMem(*afbc);
        vdi->FreeMem(*b);
        vdi->FreeMem(*a);
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(CountOpenFds() == fdBase);
    std::printf("T7_SECCOMP_ZERO_FCHMOD=PASS\n");
#else
    (void)vdi;
#endif
    return 0;
}

int TestT8ConcurrentStress(IDisplayBufferVdi *vdi)
{
    ResetMock();
    dijun_buffer_set_afbc_override_for_test(1);
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
    const uint64_t gpuHwc = kUseMemDma | kUseHwRender | kUseHwComposer;

    BufferHandle *sharedIn = nullptr;
    CHECK(vdi->AllocMem({128U, 128U, cpuRw, kFmtRgba8888, 0U}, sharedIn) == kOk && sharedIn != nullptr);
    void *initMap = vdi->Mmap(*sharedIn);
    CHECK(initMap != nullptr);
    static_cast<uint8_t *>(initMap)[0] = 0x3C;
    CHECK(vdi->Unmap(*sharedIn) == kOk);
    const std::vector<uint8_t> meta = {0x01, 0x02, 0x03, 0x04};
    CHECK(vdi->SetMetadata(*sharedIn, 2U, meta) == kOk);

    BufferHandle *sharedMulti = MakeCustomHandle(4U, 8U);
    CHECK(sharedMulti != nullptr);
    sharedMulti->fd = MakeTaggedMemfd("mt-main", 4096U, 0x4242U);
    CHECK(sharedMulti->fd >= 0);
    sharedMulti->width = 64;
    sharedMulti->height = 16;
    sharedMulti->stride = 256;
    sharedMulti->size = 4096;
    sharedMulti->format = static_cast<int32_t>(kFmtRgba8888);
    sharedMulti->usage = cpuRw;
    for (uint32_t i = 0; i < 4U; ++i) {
        sharedMulti->reserve[i] = MakeTaggedMemfd("mt-res", 4096U, 0x9000U + i);
        CHECK(sharedMulti->reserve[i] >= 0);
    }
    for (uint32_t i = 0; i < 8U; ++i) {
        sharedMulti->reserve[4U + i] = static_cast<int32_t>(1000U + i);
    }

    BufferHandle *sharedBad = MakeCustomHandle(4U, 2U);
    CHECK(sharedBad != nullptr);
    sharedBad->fd = MakeTaggedMemfd("mt-bad-main", 4096U, 0x77U);
    CHECK(sharedBad->fd >= 0);
    sharedBad->width = 64;
    sharedBad->height = 16;
    sharedBad->stride = 256;
    sharedBad->size = 4096;
    sharedBad->format = static_cast<int32_t>(kFmtRgba8888);
    sharedBad->usage = cpuRw;
    sharedBad->reserve[0] = MakeTaggedMemfd("mt-bad-0", 4096U, 1U);
    sharedBad->reserve[1] = MakeTaggedMemfd("mt-bad-1", 4096U, 2U);
    sharedBad->reserve[2] = -1; // forces mid-loop rollback
    sharedBad->reserve[3] = MakeTaggedMemfd("mt-bad-3", 4096U, 3U);
    CHECK(sharedBad->reserve[0] >= 0 && sharedBad->reserve[1] >= 0 && sharedBad->reserve[3] >= 0);

    std::atomic<int> failures{0};
    constexpr int kIters = 300;
    std::vector<std::thread> threads;

    // Threads 0..1: concurrent ReAllocMem on sharedIn (linear, AFBC, resize, invalid).
    for (int t = 0; t < 2; ++t) {
        threads.emplace_back([&, t]() {
            for (int i = 0; i < kIters && failures.load(std::memory_order_relaxed) == 0; ++i) {
                if ((i % 5) == 0) {
                    BufferHandle *badOut = nullptr;
                    const int32_t rc = vdi->ReAllocMem({0U, 64U, cpuRw, kFmtRgba8888, 0U},
                                                       *sharedIn, badOut);
                    if (rc != kInvalid || badOut != nullptr) {
                        failures.fetch_add(1);
                        break;
                    }
                    continue;
                }
                const uint32_t w = 64U + static_cast<uint32_t>(((t * 32 + i * 16) % 256));
                const uint32_t h = 64U + static_cast<uint32_t>(((i * 16) % 192));
                const bool useAfbc = ((i & 1) == 0);
                const uint64_t u = useAfbc ? gpuHwc : cpuRw;
                const uint32_t fmt = ((i % 3) == 0) ? kFmtNv12 : kFmtRgba8888;
                BufferHandle *out = nullptr;
                if (vdi->ReAllocMem({w, h, u, fmt, 0U}, *sharedIn, out) != kOk || !out) {
                    failures.fetch_add(1);
                    break;
                }
                if (!HasCloexec(out->fd) || out->virAddr != nullptr) {
                    vdi->FreeMem(*out);
                    failures.fetch_add(1);
                    break;
                }
                vdi->FreeMem(*out);
            }
        });
    }

    // Threads 2..3: concurrent CloneDmaBufferHandle on sharedIn + pixel/meta read.
    for (int t = 0; t < 2; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < kIters && failures.load(std::memory_order_relaxed) == 0; ++i) {
                BufferHandle *c = nullptr;
                if (vdi->CloneDmaBufferHandle(*sharedIn, c) != kOk || !c) {
                    failures.fetch_add(1);
                    break;
                }
                if (c->fd == sharedIn->fd || !HasCloexec(c->fd) || c->virAddr != nullptr) {
                    vdi->FreeMem(*c);
                    failures.fetch_add(1);
                    break;
                }
                void *pm = vdi->Mmap(*c);
                std::vector<uint8_t> gm;
                if (!pm || static_cast<const uint8_t *>(pm)[0] != 0x3CU ||
                    vdi->GetMetadata(*c, 2U, gm) != kOk || gm != meta ||
                    vdi->Unmap(*c) != kOk) {
                    vdi->FreeMem(*c);
                    failures.fetch_add(1);
                    break;
                }
                vdi->FreeMem(*c);
            }
        });
    }

    // Thread 4: concurrent Mmap/Flush/Invalidate/Unmap on sharedIn.
    threads.emplace_back([&]() {
        for (int i = 0; i < kIters && failures.load(std::memory_order_relaxed) == 0; ++i) {
            void *p = vdi->Mmap(*sharedIn);
            if (!p || static_cast<const uint8_t *>(p)[0] != 0x3CU ||
                vdi->FlushCache(*sharedIn) != kOk ||
                vdi->InvalidateCache(*sharedIn) != kOk ||
                vdi->Unmap(*sharedIn) != kOk) {
                failures.fetch_add(1);
                break;
            }
        }
    });

    // Thread 5: concurrent multi-fd clone + EBADF rollback clone.
    threads.emplace_back([&]() {
        for (int i = 0; i < kIters && failures.load(std::memory_order_relaxed) == 0; ++i) {
            BufferHandle *cm = nullptr;
            if (vdi->CloneDmaBufferHandle(*sharedMulti, cm) != kOk || !cm) {
                failures.fetch_add(1);
                break;
            }
            uint32_t tag = 0;
            bool ok = HasCloexec(cm->fd) && ReadTagFromFd(cm->fd, tag) && tag == 0x4242U;
            for (uint32_t r = 0; ok && r < 4U; ++r) {
                ok = HasCloexec(cm->reserve[r]) && ReadTagFromFd(cm->reserve[r], tag) &&
                     tag == (0x9000U + r);
            }
            for (uint32_t r = 0; ok && r < 8U; ++r) {
                ok = (cm->reserve[4U + r] == static_cast<int32_t>(1000U + r));
            }
            vdi->FreeMem(*cm);
            if (!ok) {
                failures.fetch_add(1);
                break;
            }

            BufferHandle *cb = nullptr;
            if (vdi->CloneDmaBufferHandle(*sharedBad, cb) != kInvalid || cb != nullptr) {
                failures.fetch_add(1);
                break;
            }
        }
    });

    for (auto &th : threads) {
        th.join();
    }
    CHECK(failures.load() == 0);

    DestroyCustomHandleNoCloseDup(sharedBad);
    DestroyCustomHandleNoCloseDup(sharedMulti);
    vdi->FreeMem(*sharedIn);
    dijun_buffer_set_afbc_override_for_test(0);
    CHECK(CountOpenFds() == fdBase);

    std::printf("T8_CONCURRENT_STRESS=PASS\n");
    return 0;
}

int TestT9AdversarialRegressions(IDisplayBufferVdi *vdi)
{
    ResetMock();
    dijun_buffer_set_afbc_override_for_test(0);
    const int fdBase = CountOpenFds();
    CHECK(fdBase >= 0);

    const uint64_t cpuRw = kUseMemDma | kUseCpuRead | kUseCpuWrite;
    const uint64_t gpuHwc = kUseMemDma | kUseHwRender | kUseHwComposer;
    const AllocInfo dstInfo{128U, 128U, cpuRw, kFmtRgba8888, 0U};

    // 1. Valid external padded linear RGB strides, non-4-row height, and padded BLOB.
    const struct {
        int32_t w;
        int32_t h;
        int32_t stride;
        int32_t size;
        int32_t fmt;
    } extValid[] = {
        {100, 64, 512, 32768, static_cast<int32_t>(kFmtRgba8888)},     // 512B padded (> 448B)
        {100, 64, 320, 20480, static_cast<int32_t>(kFmtRgb888)},       // 64B aligned (> 300B)
        {512, 17, 2048, 36864, static_cast<int32_t>(kFmtRgba8888)},    // 4K aligned, non-4-row height
        {1080, 1921, 4352, 8364032, static_cast<int32_t>(kFmtRgba8888)}, // portrait non-4-row
        {100, 1, 128, 4096, static_cast<int32_t>(kFmtBlob)},           // padded BLOB stride
    };
    for (const auto &ev : extValid) {
        BufferHandle *ext = MakeCustomHandle(0U, 0U);
        CHECK(ext != nullptr);
        ext->fd = MakeTaggedMemfd("ext-ok", 4096U, 0x31415926U);
        CHECK(ext->fd >= 0);
        ext->width = ev.w;
        ext->height = ev.h;
        ext->stride = ev.stride;
        ext->size = ev.size;
        ext->format = ev.fmt;
        ext->usage = cpuRw;

        BufferHandle *cloned = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*ext, cloned) == kOk && cloned != nullptr);
        BufferHandle *re = nullptr;
        CHECK(vdi->ReAllocMem(dstInfo, *cloned, re) == kOk && re != nullptr);
        vdi->FreeMem(*re);
        vdi->FreeMem(*cloned);

        BufferHandle *reDirect = nullptr;
        CHECK(vdi->ReAllocMem(dstInfo, *ext, reDirect) == kOk && reDirect != nullptr);
        vdi->FreeMem(*reDirect);
        DestroyCustomHandleNoCloseDup(ext);
    }

    // 2. CloneDmaBufferHandle rejects overflowing / inconsistent linear geometry & bad DJMD mod.
    const int baseFd = MakeTaggedMemfd("geom-bad", 4096U, 0xCAFEU);
    CHECK(baseFd >= 0);
    const struct {
        int32_t w;
        int32_t h;
        int32_t stride;
        int32_t size;
        int32_t fmt;
        uint64_t usage;
    } badGeom[] = {
        {16384, INT32_MAX, 4096, 4096, static_cast<int32_t>(kFmtRgba8888), cpuRw},
        {1000, 1000, 4096, 4096, static_cast<int32_t>(kFmtRgba8888), cpuRw},
        {16384, 1, 64, 4096, static_cast<int32_t>(kFmtRgba8888), cpuRw},
        {INT32_MAX, 1, 64, 64, 0, cpuRw},
        {64, 64, 256, 16384, static_cast<int32_t>(kFmtNv12), cpuRw},       // missing chroma plane
        {64, 64, 255, 32768, static_cast<int32_t>(kFmtYcbcr420P), cpuRw},  // odd planar stride
        {100, 2, 128, 4096, static_cast<int32_t>(kFmtBlob), cpuRw},        // BLOB height != 1
        {100, 1, 64, 4096, static_cast<int32_t>(kFmtBlob), cpuRw},         // BLOB stride < width
        {100, 1, 128, 4096, static_cast<int32_t>(kFmtBlob), gpuHwc},       // BLOB with HW_ONLY
    };
    for (const auto &bg : badGeom) {
        BufferHandle h{};
        h.fd = baseFd;
        h.width = bg.w;
        h.height = bg.h;
        h.stride = bg.stride;
        h.size = bg.size;
        h.format = bg.fmt;
        h.usage = bg.usage;
        BufferHandle *sent = &h;
        CHECK(vdi->CloneDmaBufferHandle(h, sent) == kInvalid && sent == &h);
        CHECK(vdi->ReAllocMem(dstInfo, h, sent) == kInvalid && sent == &h);
    }

    // Corrupted DJMD modifier must fail closed in both CloneDmaBufferHandle and ReAllocMem.
    {
        BufferHandle *badMod = MakeCustomHandle(0U, 4U);
        CHECK(badMod != nullptr);
        badMod->fd = baseFd;
        badMod->width = 64;
        badMod->height = 64;
        badMod->stride = 256;
        badMod->size = 20480;
        badMod->format = static_cast<int32_t>(kFmtRgba8888);
        badMod->usage = cpuRw;
        badMod->reserve[0] = static_cast<int32_t>(kDijunModMagic);
        badMod->reserve[1] = static_cast<int32_t>(0xDEADBEEFU);
        badMod->reserve[2] = 0;
        badMod->reserve[3] = 0;
        BufferHandle *sent = badMod;
        CHECK(vdi->CloneDmaBufferHandle(*badMod, sent) == kInvalid && sent == badMod);
        CHECK(vdi->ReAllocMem(dstInfo, *badMod, sent) == kInvalid && sent == badMod);
        std::free(badMod);
    }
    close(baseFd);

    // 3. Valid AFBC 16x4096 NV12 where stride * height (524288) > size (106496).
    {
        BufferHandle *afbcTall = MakeCustomHandle(0U, 4U);
        CHECK(afbcTall != nullptr);
        afbcTall->fd = MakeTaggedMemfd("afbc-tall", 106496U, 0x600DF00DU);
        CHECK(afbcTall->fd >= 0);
        afbcTall->width = 16;
        afbcTall->height = 4096;
        afbcTall->stride = 128;
        afbcTall->size = 106496;
        afbcTall->format = static_cast<int32_t>(kFmtNv12);
        afbcTall->usage = gpuHwc;
        afbcTall->reserve[0] = static_cast<int32_t>(kDijunModMagic);
        afbcTall->reserve[1] = 0x00000021;
        afbcTall->reserve[2] = 0x08000000;
        afbcTall->reserve[3] = 4096;
        BufferHandle *c = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*afbcTall, c) == kOk && c != nullptr);
        BufferHandle *r = nullptr;
        CHECK(vdi->ReAllocMem(dstInfo, *c, r) == kOk && r != nullptr);
        vdi->FreeMem(*r);
        vdi->FreeMem(*c);
        DestroyCustomHandleNoCloseDup(afbcTall);
    }

    // 4. fd == 0 source fd and dup -> fd == 0 destination (including rollback).
    {
        const int saved0 = fcntl(0, F_DUPFD_CLOEXEC, 3);
        const bool had0 = (saved0 >= 0);
        if (had0) {
            close(0);
        }
        const int zfd = MakeTaggedMemfd("fd-zero", 16384U, 0x77777777U);
        CHECK(zfd == 0);
        BufferHandle *zh = MakeCustomHandle(0U, 0U);
        CHECK(zh != nullptr);
        zh->fd = zfd;
        zh->width = 64;
        zh->height = 64;
        zh->stride = 256;
        zh->size = 16384;
        zh->format = static_cast<int32_t>(kFmtRgba8888);
        zh->usage = cpuRw;

        BufferHandle *re0 = nullptr;
        CHECK(vdi->ReAllocMem(dstInfo, *zh, re0) == kOk && re0 != nullptr);
        vdi->FreeMem(*re0);

        BufferHandle *c1 = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*zh, c1) == kOk && c1 != nullptr && c1->fd > 0);
        close(zfd); // release fd 0 so next F_DUPFD_CLOEXEC acquires fd 0
        std::free(zh);

        BufferHandle *c2 = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*c1, c2) == kOk && c2 != nullptr && c2->fd == 0);
        CHECK(HasCloexec(0));
        uint32_t tag = 0;
        CHECK(ReadTagFromFd(c2->fd, tag) && tag == 0x77777777U);
        vdi->FreeMem(*c2);
        CHECK(!IsFdOpen(0));
        vdi->FreeMem(*c1);

        if (had0) {
            CHECK(dup2(saved0, 0) == 0);
            close(saved0);
        }
    }

#ifdef DIJUN_TEST_WRAP_FCNTL
    // 5. Deterministic concurrent self-recycling fd aliasing rollback (via --wrap=fcntl).
    {
        // 5a: dupMainFd recycles concurrently closed reserve[0].
        const int resFd = MakeTaggedMemfd("alias-r0", 4096U, 0xBBBBBBBBU);
        const int mainFd = MakeTaggedMemfd("alias-main", 4096U, 0xAAAAAAAAU);
        CHECK(resFd >= 0 && mainFd > resFd);
        BufferHandle *h = MakeCustomHandle(1U, 0U);
        CHECK(h != nullptr);
        h->fd = mainFd;
        h->width = 64;
        h->height = 16;
        h->stride = 256;
        h->size = 4096;
        h->format = static_cast<int32_t>(kFmtRgba8888);
        h->usage = cpuRw;
        h->reserve[0] = resFd;
        const int before = CountOpenFds();
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fcntlCloseTriggerSrcFd = mainFd;
            m.fcntlCloseVictimFd = resFd;
        }
        BufferHandle *sent = h;
        CHECK(vdi->CloneDmaBufferHandle(*h, sent) == kInvalid && sent == h);
        // resFd was closed by the simulated concurrent thread -> open count == before - 1.
        CHECK(CountOpenFds() == before - 1);
        CHECK(!IsFdOpen(resFd) && IsFdOpen(mainFd));
        close(mainFd);
        std::free(h);
        ResetMock();
    }
    {
        // 5b: dupReserveFds[0] recycles concurrently closed reserve[2].
        const int r2 = MakeTaggedMemfd("alias2-r2", 4096U, 0x22222222U);
        const int r0 = MakeTaggedMemfd("alias2-r0", 4096U, 0x00000001U);
        const int r1 = MakeTaggedMemfd("alias2-r1", 4096U, 0x11111111U);
        const int mainFd = MakeTaggedMemfd("alias2-main", 4096U, 0x99999999U);
        CHECK(r2 >= 0 && r0 > r2 && r1 > r0 && mainFd > r1);
        BufferHandle *h = MakeCustomHandle(3U, 0U);
        CHECK(h != nullptr);
        h->fd = mainFd;
        h->width = 64;
        h->height = 16;
        h->stride = 256;
        h->size = 4096;
        h->format = static_cast<int32_t>(kFmtRgba8888);
        h->usage = cpuRw;
        h->reserve[0] = r0;
        h->reserve[1] = r1;
        h->reserve[2] = r2;
        const int before = CountOpenFds();
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fcntlCloseTriggerSrcFd = r0;
            m.fcntlCloseVictimFd = r2;
        }
        BufferHandle *out = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*h, out) == kInvalid && out == nullptr);
        CHECK(CountOpenFds() == before - 1);
        CHECK(!IsFdOpen(r2) && IsFdOpen(mainFd) && IsFdOpen(r0) && IsFdOpen(r1));
        close(mainFd);
        close(r0);
        close(r1);
        std::free(h);
        ResetMock();
    }
    {
        // 5c: duplicate source reserve={r, s, r}, r closed right before dup(s).
        const int r = MakeTaggedMemfd("dup-r", 4096U, 0x12121212U);
        const int s = MakeTaggedMemfd("dup-s", 4096U, 0x34343434U);
        const int mainFd = MakeTaggedMemfd("dup-m", 4096U, 0x56565656U);
        CHECK(r >= 0 && s > r && mainFd > s);
        BufferHandle *h = MakeCustomHandle(3U, 0U);
        CHECK(h != nullptr);
        h->fd = mainFd;
        h->width = 64;
        h->height = 16;
        h->stride = 256;
        h->size = 4096;
        h->format = static_cast<int32_t>(kFmtRgba8888);
        h->usage = cpuRw;
        h->reserve[0] = r;
        h->reserve[1] = s;
        h->reserve[2] = r;
        const int before = CountOpenFds();
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fcntlCloseTriggerSrcFd = s;
            m.fcntlCloseVictimFd = r;
        }
        BufferHandle *out = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*h, out) == kInvalid && out == nullptr);
        CHECK(CountOpenFds() == before - 1);
        close(mainFd);
        close(s);
        std::free(h);
        ResetMock();
    }
    {
        // 5d: mid-loop EBADF rollback after dupMainFd + k reserve fds already duped,
        //     plus EINTR recovery (3 retries) and EINTR exhaustion (16 retries -> FAIL).
        BufferHandle *h = MakeCustomHandle(5U, 2U);
        CHECK(h != nullptr);
        h->fd = MakeTaggedMemfd("ml-main", 4096U, 1U);
        CHECK(h->fd >= 0);
        for (uint32_t i = 0; i < 5U; ++i) {
            h->reserve[i] = MakeTaggedMemfd("ml-r", 4096U, i + 2U);
            CHECK(h->reserve[i] >= 0);
        }
        h->width = 64;
        h->height = 16;
        h->stride = 256;
        h->size = 4096;
        h->format = static_cast<int32_t>(kFmtRgba8888);
        h->usage = cpuRw;
        const int before = CountOpenFds();
        for (int afterN = 0; afterN <= 5; ++afterN) {
            {
                auto &m = GetMock();
                std::lock_guard<std::mutex> lk(m.mu);
                m.fcntlFailDupAfterN = afterN;
                m.fcntlFailDupErrno = EBADF;
            }
            BufferHandle *out = nullptr;
            CHECK(vdi->CloneDmaBufferHandle(*h, out) == kInvalid && out == nullptr);
            CHECK(CountOpenFds() == before);
        }
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fcntlEintrCount = 3;
        }
        BufferHandle *okOut = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*h, okOut) == kOk && okOut != nullptr);
        CHECK(HasCloexec(okOut->fd));
        vdi->FreeMem(*okOut);
        CHECK(CountOpenFds() == before);

        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.fcntlEintrCount = 16;
        }
        BufferHandle *failOut = nullptr;
        CHECK(vdi->CloneDmaBufferHandle(*h, failOut) == kFail && failOut == nullptr);
        CHECK(CountOpenFds() == before);

        DestroyCustomHandleNoCloseDup(h);
        ResetMock();
    }
    std::printf("T9_FCNTL_INJECTION=PASS\n");
#endif

#ifdef DIJUN_TEST_WRAP_CALLOC
    // 6. calloc OOM rollback across ReAllocMem, Clone(6,2), and Clone(16,64).
    {
        BufferHandle *src = nullptr;
        CHECK(vdi->AllocMem({64U, 64U, cpuRw, kFmtRgba8888, 0U}, src) == kOk && src != nullptr);
        const int before = CountOpenFds();
        {
            auto &m = GetMock();
            std::lock_guard<std::mutex> lk(m.mu);
            m.failNextCalloc = true;
        }
        BufferHandle *sent = src;
        CHECK(vdi->ReAllocMem({128U, 128U, cpuRw, kFmtRgba8888, 0U}, *src, sent) == kNomem);
        CHECK(sent == src && CountOpenFds() == before);
        vdi->FreeMem(*src);

        const uint32_t rfdCounts[] = {6U, kMaxReserveFds};
        const uint32_t rintCounts[] = {2U, kMaxReserveInts};
        for (size_t idx = 0; idx < 2; ++idx) {
            BufferHandle *mh = MakeCustomHandle(rfdCounts[idx], rintCounts[idx]);
            CHECK(mh != nullptr);
            mh->fd = MakeTaggedMemfd("oom-m", 4096U, 1U);
            CHECK(mh->fd >= 0);
            for (uint32_t i = 0; i < rfdCounts[idx]; ++i) {
                mh->reserve[i] = MakeTaggedMemfd("oom-r", 4096U, i + 2U);
                CHECK(mh->reserve[i] >= 0);
            }
            mh->width = 64;
            mh->height = 16;
            mh->stride = 256;
            mh->size = 4096;
            mh->format = static_cast<int32_t>(kFmtRgba8888);
            mh->usage = cpuRw;
            const int bClone = CountOpenFds();
            {
                auto &m = GetMock();
                std::lock_guard<std::mutex> lk(m.mu);
                m.failNextCalloc = true;
            }
            BufferHandle *cSent = mh;
            CHECK(vdi->CloneDmaBufferHandle(*mh, cSent) == kNomem && cSent == mh);
            CHECK(CountOpenFds() == bClone);
            DestroyCustomHandleNoCloseDup(mh);
        }
        ResetMock();
    }
    std::printf("T9_CALLOC_OOM_INJECTION=PASS\n");
#endif

    CHECK(CountOpenFds() == fdBase);
    std::printf("T9_ADVERSARIAL_REGRESSIONS=PASS\n");
    return 0;
}

} // namespace

int main()
{
    IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
    CHECK(vdi != nullptr);

    if (TestT1VtableAbi(vdi) != 0) {
        DestroyDisplayBufferVdi(vdi);
        return 1;
    }
    const int globalFdBase = CountOpenFds();
    CHECK(globalFdBase >= 0);

    int rc = 0;
    if (rc == 0) rc = TestT2RawNullPtrGuards(vdi);
    if (rc == 0) rc = TestT3ReAllocFunctional(vdi);
    if (rc == 0) rc = TestT4ReAllocBoundariesAndRollback(vdi);
    if (rc == 0) rc = TestT5CloneFunctionalAndLifetimes(vdi);
    if (rc == 0) rc = TestT6CloneBoundariesAndDupRollback(vdi);
    if (rc == 0) rc = TestT7SeccompZeroFchmodTrap(vdi);
    if (rc == 0) rc = TestT8ConcurrentStress(vdi);
    if (rc == 0) rc = TestT9AdversarialRegressions(vdi);

    const int globalFdEnd = CountOpenFds();
    const int fdDelta = (globalFdEnd >= 0) ? (globalFdEnd - globalFdBase) : -999;
    DestroyDisplayBufferVdi(vdi);

    if (rc != 0 || fdDelta != 0) {
        std::printf("R3_BUFVDI_OVERALL=FAIL rc=%d fd_delta=%d checks=%llu\n",
                    rc, fdDelta, static_cast<unsigned long long>(g_passCount.load()));
        return 1;
    }
    std::printf("R3_BUFVDI_OVERALL=PASS checks=%llu fd_delta=0\n",
                static_cast<unsigned long long>(g_passCount.load()));
    return 0;
}
