/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_GRALLOC_PRIV_COMPAT_H
#define DIJUN_GRALLOC_PRIV_COMPAT_H

// Independent Huawei gralloc::* ABI compatibility bridge for stock
// /vendor/lib64/passthrough/libgralloc_priv.z.so (DT_NEEDED: libdisplay_buffer_vdi_impl.z.so,
// FLAGS=BIND_NOW). Restores all 12 strong undefined C++ symbols required by
// libmediacomm.z.so / AAE Copybit / medialibrarydata thumbnail pipeline.
//
// All struct layouts and return-value contracts were verified directly against
// libgralloc_priv.z.so AArch64 disassembly (PrivHandle+0x38 attrFd, GrAllocInfo 64B,
// MemInfo 192B = 0x58 basic + 0x04 compressType + 0x64 compressOpt, CalBufferInfo 0x4d80
// + _hilog_ 0x068d "linear type" & convert_buffer_handle 0x5884: 0=LINEAR, 1/10=AFBC,
// 5=HFBC, 6=HEBC) and libHalEncoder.z.so::IsLinear (0x15404: compressType == 0).

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <linux/dma-heap.h>
#include <pthread.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace gralloc {

struct PrivHandle {
    int32_t fd;
    int32_t width;
    int32_t stride;
    int32_t height;
    int32_t size;
    int32_t format;
    uint64_t usage;
    void *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t attrFd;
};
static_assert(offsetof(PrivHandle, attrFd) == 0x38U, "PrivHandle::attrFd offset mismatch");

struct GrAllocInfo {
    int32_t width;
    int32_t height;
    uint64_t usage;
    int32_t format;
    uint32_t reserved[11];
};
static_assert(sizeof(GrAllocInfo) == 64U, "GrAllocInfo size mismatch");
static_assert(offsetof(GrAllocInfo, width) == 0x00U, "GrAllocInfo::width mismatch");
static_assert(offsetof(GrAllocInfo, height) == 0x04U, "GrAllocInfo::height mismatch");
static_assert(offsetof(GrAllocInfo, usage) == 0x08U, "GrAllocInfo::usage mismatch");
static_assert(offsetof(GrAllocInfo, format) == 0x10U, "GrAllocInfo::format mismatch");

struct MemInfo {
    uint32_t reserved0[4];    // 0x00..0x0f
    int32_t format;           // 0x10
    uint32_t reserved1;       // 0x14
    int32_t width;            // 0x18
    int32_t height;           // 0x1c
    uint32_t reserved2[2];    // 0x20..0x27
    int32_t strideInPixel;    // 0x28
    int32_t strideInByte;     // 0x2c
    uint64_t size;            // 0x30
    uint64_t usage;           // 0x38
    uint32_t reserved3;       // 0x40
    int32_t uStride;          // 0x44
    int32_t vStride;          // 0x48
    int32_t uOffset;          // 0x4c
    int32_t vOffset;          // 0x50
    uint32_t reserved4;       // 0x54
    int32_t compressType;     // 0x58
    uint8_t compressOpt[100]; // 0x5c..0xbf (total 0xc0 == 192 B, matches [x29 - 0xc0])
};
static_assert(sizeof(MemInfo) == 0xc0U, "MemInfo size mismatch");
static_assert(offsetof(MemInfo, format) == 0x10U, "MemInfo::format mismatch");
static_assert(offsetof(MemInfo, width) == 0x18U, "MemInfo::width mismatch");
static_assert(offsetof(MemInfo, height) == 0x1cU, "MemInfo::height mismatch");
static_assert(offsetof(MemInfo, strideInPixel) == 0x28U, "MemInfo::strideInPixel mismatch");
static_assert(offsetof(MemInfo, strideInByte) == 0x2cU, "MemInfo::strideInByte mismatch");
static_assert(offsetof(MemInfo, size) == 0x30U, "MemInfo::size mismatch");
static_assert(offsetof(MemInfo, usage) == 0x38U, "MemInfo::usage mismatch");
static_assert(offsetof(MemInfo, uStride) == 0x44U, "MemInfo::uStride mismatch");
static_assert(offsetof(MemInfo, vStride) == 0x48U, "MemInfo::vStride mismatch");
static_assert(offsetof(MemInfo, uOffset) == 0x4cU, "MemInfo::uOffset mismatch");
static_assert(offsetof(MemInfo, vOffset) == 0x50U, "MemInfo::vOffset mismatch");
static_assert(offsetof(MemInfo, compressType) == 0x58U, "MemInfo::compressType mismatch");

namespace detail {

constexpr uint32_t kAttrMagic = 0x444A4154U; // "DJAT"
constexpr uint32_t kAttrVersion = 1U;
constexpr size_t kAttrPageBytes = 4096U;
constexpr uint32_t kAttrMaxEntries = 64U;
constexpr uint32_t kAttrMaxDim = 16384U;

struct AttrEntry {
    uint32_t key;
    uint16_t offset;
    uint16_t length;
    uint32_t flags;
};

struct AttrPage {
    uint32_t magic;
    uint32_t version;
    uint32_t seq;
    uint32_t count;
    uint32_t usedBytes;
    uint32_t reserved[3];
    AttrEntry entries[kAttrMaxEntries];
    uint8_t arena[kAttrPageBytes - 32U - sizeof(AttrEntry) * kAttrMaxEntries];
};
static_assert(sizeof(AttrPage) == kAttrPageBytes, "AttrPage must fit one 4K page");

constexpr size_t kAttrArenaCap = sizeof(AttrPage::arena);
constexpr size_t kAttrLockBuckets = 32U;

inline pthread_mutex_t &AttrLockForFd(int32_t fd)
{
    static pthread_mutex_t locks[kAttrLockBuckets] = {
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    };
    const uint32_t idx = static_cast<uint32_t>(fd >= 0 ? fd : 0) & (kAttrLockBuckets - 1U);
    return locks[idx];
}

struct ScopedAttrMutex {
    pthread_mutex_t &mu;
    explicit ScopedAttrMutex(pthread_mutex_t &m) : mu(m) { pthread_mutex_lock(&mu); }
    ~ScopedAttrMutex() { pthread_mutex_unlock(&mu); }
    ScopedAttrMutex(const ScopedAttrMutex &) = delete;
    ScopedAttrMutex &operator=(const ScopedAttrMutex &) = delete;
};

struct ScopedAttrMap {
    AttrPage *page = nullptr;
    explicit ScopedAttrMap(int32_t fd, bool writable)
    {
        if (fd < 0) {
            return;
        }
        struct stat st {};
        if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(kAttrPageBytes)) {
            return;
        }
        const int prot = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
        void *p = mmap(nullptr, kAttrPageBytes, prot, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
            page = static_cast<AttrPage *>(p);
        }
    }
    ~ScopedAttrMap()
    {
        if (page != nullptr) {
            munmap(page, kAttrPageBytes);
        }
    }
    ScopedAttrMap(const ScopedAttrMap &) = delete;
    ScopedAttrMap &operator=(const ScopedAttrMap &) = delete;
};

inline void AttrBackoffPause(int attempt)
{
    if (attempt < 16) {
        sched_yield();
        return;
    }
    struct timespec ts {};
    ts.tv_nsec = 50000L; // 50 us backoff under heavy multi-writer contention
    nanosleep(&ts, nullptr);
}

// Cross-dup(fd) and cross-process atomic writer lock stored in AttrPage::reserved[0].
// Prevents concurrent writers on two dup()'d fds (or two IPC processes sharing the memfd)
// from bypassing process-local AttrLockForFd(fd) and corrupting seq/entries/arena.
struct ScopedPageWriterLock {
    AttrPage *page = nullptr;
    bool locked = false;
    explicit ScopedPageWriterLock(AttrPage *p) : page(p)
    {
        if (page == nullptr) {
            return;
        }
        for (uint32_t spins = 0U; spins < 500000U; ++spins) {
            uint32_t expected = 0U;
            if (__atomic_compare_exchange_n(&page->reserved[0], &expected, 1U, false,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                locked = true;
                return;
            }
            if ((spins & 31U) == 31U) {
                AttrBackoffPause(static_cast<int>(spins >> 5));
            }
        }
    }
    ~ScopedPageWriterLock()
    {
        if (locked && page != nullptr) {
            __atomic_store_n(&page->reserved[0], 0U, __ATOMIC_RELEASE);
        }
    }
    ScopedPageWriterLock(const ScopedPageWriterLock &) = delete;
    ScopedPageWriterLock &operator=(const ScopedPageWriterLock &) = delete;
};

inline void AttrAtomicCopyToShared(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t i = 0U; i < len; ++i) {
        __atomic_store_n(&dst[i], src[i], __ATOMIC_RELAXED);
    }
}

inline void AttrAtomicCopyFromShared(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t i = 0U; i < len; ++i) {
        dst[i] = __atomic_load_n(&src[i], __ATOMIC_RELAXED);
    }
}

inline void AttrAtomicZeroShared(uint8_t *dst, size_t len)
{
    for (size_t i = 0U; i < len; ++i) {
        __atomic_store_n(&dst[i], static_cast<uint8_t>(0U), __ATOMIC_RELAXED);
    }
}

inline void AttrAtomicStoreEntry(AttrEntry &dst, uint32_t key, uint16_t off, uint16_t len, uint32_t flags)
{
    __atomic_store_n(&dst.key, key, __ATOMIC_RELAXED);
    __atomic_store_n(&dst.offset, off, __ATOMIC_RELAXED);
    __atomic_store_n(&dst.length, len, __ATOMIC_RELAXED);
    __atomic_store_n(&dst.flags, flags, __ATOMIC_RELAXED);
}

// Caller MUST hold ScopedPageWriterLock(p); preserves p->reserved[0] lock word!
inline void InitAttrPageLocked(AttrPage *p)
{
    __atomic_store_n(&p->version, kAttrVersion, __ATOMIC_RELAXED);
    __atomic_store_n(&p->seq, 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&p->count, 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&p->usedBytes, 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&p->reserved[1], 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&p->reserved[2], 0U, __ATOMIC_RELAXED);
    for (uint32_t i = 0U; i < kAttrMaxEntries; ++i) {
        AttrAtomicStoreEntry(p->entries[i], 0U, 0U, 0U, 0U);
    }
    AttrAtomicZeroShared(p->arena, kAttrArenaCap);
    __atomic_store_n(&p->magic, kAttrMagic, __ATOMIC_RELEASE);
}

inline bool EnsureWritableAttrHeaderLocked(AttrPage *p)
{
    const uint32_t magic = __atomic_load_n(&p->magic, __ATOMIC_ACQUIRE);
    if (magic == kAttrMagic) {
        return __atomic_load_n(&p->version, __ATOMIC_RELAXED) == kAttrVersion;
    }
    if (magic == 0U) {
        InitAttrPageLocked(p);
        return true;
    }
    return false;
}

inline void CompactAttrArena(AttrPage *p)
{
    uint8_t scratch[kAttrArenaCap];
    uint32_t cursor = 0U;
    uint32_t count = __atomic_load_n(&p->count, __ATOMIC_RELAXED);
    if (count > kAttrMaxEntries) {
        count = kAttrMaxEntries;
    }
    for (uint32_t i = 0U; i < count; ++i) {
        const uint16_t off = __atomic_load_n(&p->entries[i].offset, __ATOMIC_RELAXED);
        const uint16_t len = __atomic_load_n(&p->entries[i].length, __ATOMIC_RELAXED);
        if (static_cast<size_t>(off) + static_cast<size_t>(len) <= kAttrArenaCap &&
            cursor + static_cast<uint32_t>(len) <= kAttrArenaCap) {
            if (len > 0U) {
                AttrAtomicCopyFromShared(scratch + cursor, p->arena + off, len);
            }
            __atomic_store_n(&p->entries[i].offset, static_cast<uint16_t>(cursor), __ATOMIC_RELAXED);
            cursor += static_cast<uint32_t>(len);
        } else {
            __atomic_store_n(&p->entries[i].offset, static_cast<uint16_t>(cursor), __ATOMIC_RELAXED);
            __atomic_store_n(&p->entries[i].length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
        }
    }
    if (cursor > 0U) {
        AttrAtomicCopyToShared(p->arena, scratch, cursor);
    }
    if (cursor < kAttrArenaCap) {
        AttrAtomicZeroShared(p->arena + cursor, kAttrArenaCap - cursor);
    }
    __atomic_store_n(&p->usedBytes, cursor, __ATOMIC_RELAXED);
}

inline int CreateAttrSharedFd()
{
    int fd = -1;
#ifdef SYS_memfd_create
    fd = static_cast<int>(syscall(SYS_memfd_create, "dijun_gralloc_attr", static_cast<unsigned int>(MFD_CLOEXEC)));
    if (fd >= 0) {
        if (ftruncate(fd, static_cast<off_t>(kAttrPageBytes)) != 0) {
            close(fd);
            fd = -1;
        }
    }
#endif
    if (fd < 0) {
        const int heapFd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
        if (heapFd >= 0) {
            struct dma_heap_allocation_data req {};
            req.len = kAttrPageBytes;
            req.fd_flags = O_RDWR | O_CLOEXEC;
            if (ioctl(heapFd, DMA_HEAP_IOCTL_ALLOC, &req) == 0 && static_cast<int>(req.fd) >= 0) {
                fd = static_cast<int>(req.fd);
            }
            close(heapFd);
        }
    }
    if (fd >= 0 && fd <= 2) {
        const int nfd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (nfd >= 0) {
            close(fd);
            fd = nfd;
        }
    }
    return fd;
}

inline uint32_t NormalizeFormatCompat(int32_t rawFormat)
{
    if (rawFormat < 0) {
        return 0U;
    }
    const uint32_t f = static_cast<uint32_t>(rawFormat);
    switch (f) {
        case 1U:          return 12U; // HAL_PIXEL_FORMAT_RGBA_8888 -> PIXEL_FMT_RGBA_8888
        case 2U:          return 11U; // HAL_PIXEL_FORMAT_RGBX_8888 -> PIXEL_FMT_RGBX_8888
        case 4U:          return 3U;  // HAL_PIXEL_FORMAT_RGB_565 -> PIXEL_FMT_RGB_565
        case 43U:         return 34U; // HAL_PIXEL_FORMAT_RGBA_1010102 -> PIXEL_FMT_RGBA_1010102
        case 54U:         return 35U; // HAL_PIXEL_FORMAT_YCBCR_P010 -> PIXEL_FMT_YCBCR_P010
        case 0x32315659U: return 29U; // HAL_PIXEL_FORMAT_YV12 -> PIXEL_FMT_YCRCB_420_P
        default:          return f;
    }
}

inline unsigned BppCompat(uint32_t fmt)
{
    switch (fmt) {
        case 10U: return 1U;
        case 3U: case 5U: case 6U: case 8U: case 9U:
        case 14U: case 15U: case 16U: case 17U: case 18U:
        case 21U: case 30U: case 31U: case 32U: case 33U:
            return 2U;
        case 13U: return 3U;
        case 11U: case 12U: case 19U: case 20U: case 34U:
        case 0x7FFF0001U: case 0x7FFF0002U: case 0x7FFF0003U: case 0x7FFF0004U:
            return 4U;
        case 39U: case 44U:
            return 8U;
        default:
            return 0U;
    }
}

inline bool IsP010Compat(uint32_t fmt) { return fmt == 35U || fmt == 36U; }
inline bool IsSemiPlanar420Compat(uint32_t fmt) { return fmt == 24U || fmt == 25U || IsP010Compat(fmt); }
inline bool IsPlanar420Compat(uint32_t fmt) { return fmt == 28U || fmt == 29U; }
inline bool IsSemiPlanar422Compat(uint32_t fmt) { return fmt == 22U || fmt == 23U; }
inline bool IsPlanar422Compat(uint32_t fmt) { return fmt == 26U || fmt == 27U; }
inline bool IsYuvCompat(uint32_t fmt)
{
    return IsSemiPlanar420Compat(fmt) || IsPlanar420Compat(fmt) ||
           IsSemiPlanar422Compat(fmt) || IsPlanar422Compat(fmt);
}

// Handles both power-of-two (64/128/256/4096) and non-power-of-two (192 for 3-Bpp RGB_888) alignments!
inline uint64_t AlignUpCompat(uint64_t val, uint64_t align)
{
    if (align == 0ULL) {
        return 0ULL;
    }
    if ((align & (align - 1ULL)) == 0ULL) {
        const uint64_t mask = align - 1ULL;
        if (val > UINT64_MAX - mask) {
            return 0ULL;
        }
        return (val + mask) & ~mask;
    }
    const uint64_t rem = val % align;
    if (rem == 0ULL) {
        return val;
    }
    const uint64_t add = align - rem;
    if (val > UINT64_MAX - add) {
        return 0ULL;
    }
    return val + add;
}

inline bool ComputeLinearMemInfo(const GrAllocInfo &info, MemInfo &out)
{
    if (info.width <= 0 || info.height <= 0 ||
        static_cast<uint32_t>(info.width) > kAttrMaxDim ||
        static_cast<uint32_t>(info.height) > kAttrMaxDim) {
        return false;
    }
    const uint32_t w = static_cast<uint32_t>(info.width);
    const uint32_t h = static_cast<uint32_t>(info.height);
    const uint32_t fmt = NormalizeFormatCompat(info.format);

    uint64_t strideBytes = 0ULL;
    uint64_t stridePx = 0ULL;
    uint64_t totalBytes = 0ULL;
    uint32_t uStride = 0U;
    uint32_t vStride = 0U;
    uint32_t uOffset = 0U;
    uint32_t vOffset = 0U;

    if (fmt == 38U) { // PIXEL_FMT_BLOB
        strideBytes = w;
        stridePx = w;
        totalBytes = AlignUpCompat(static_cast<uint64_t>(w) * static_cast<uint64_t>(h), kAttrPageBytes);
    } else if (IsYuvCompat(fmt)) {
        const uint32_t sampleBytes = IsP010Compat(fmt) ? 2U : 1U;
        const bool isPlanar = IsPlanar420Compat(fmt) || IsPlanar422Compat(fmt);
        const bool is420 = IsSemiPlanar420Compat(fmt) || IsPlanar420Compat(fmt);
        const uint64_t align = isPlanar ? 256ULL : 128ULL;
        const uint64_t rawRow = static_cast<uint64_t>(w) * static_cast<uint64_t>(sampleBytes);
        strideBytes = AlignUpCompat(rawRow, align);
        stridePx = strideBytes / static_cast<uint64_t>(sampleBytes);
        const uint64_t yBytes = strideBytes * static_cast<uint64_t>(h);
        const uint64_t chromaH = is420 ? ((static_cast<uint64_t>(h) + 1ULL) / 2ULL) : static_cast<uint64_t>(h);
        if (isPlanar) {
            const uint64_t cStride = strideBytes / 2ULL;
            const uint64_t cBytes = cStride * chromaH;
            if (yBytes > UINT32_MAX || yBytes + cBytes > UINT32_MAX) {
                return false;
            }
            uStride = static_cast<uint32_t>(cStride);
            vStride = static_cast<uint32_t>(cStride);
            const bool isCrFirst = (fmt == 29U || fmt == 27U);
            if (isCrFirst) {
                vOffset = static_cast<uint32_t>(yBytes);
                uOffset = static_cast<uint32_t>(yBytes + cBytes);
            } else {
                uOffset = static_cast<uint32_t>(yBytes);
                vOffset = static_cast<uint32_t>(yBytes + cBytes);
            }
            totalBytes = AlignUpCompat(yBytes + 2ULL * cBytes, kAttrPageBytes);
        } else {
            const uint64_t uvBytes = strideBytes * chromaH;
            if (yBytes + sampleBytes > UINT32_MAX) {
                return false;
            }
            uStride = static_cast<uint32_t>(strideBytes);
            vStride = static_cast<uint32_t>(strideBytes);
            const bool isCrFirst = (fmt == 25U || fmt == 36U || fmt == 23U);
            if (isCrFirst) {
                vOffset = static_cast<uint32_t>(yBytes);
                uOffset = static_cast<uint32_t>(yBytes + sampleBytes);
            } else {
                uOffset = static_cast<uint32_t>(yBytes);
                vOffset = static_cast<uint32_t>(yBytes + sampleBytes);
            }
            totalBytes = AlignUpCompat(yBytes + uvBytes, kAttrPageBytes);
        }
    } else {
        const unsigned bpp = BppCompat(fmt);
        if (bpp == 0U) {
            return false;
        }
        const uint64_t align = (bpp == 3U) ? 192ULL : 64ULL;
        strideBytes = AlignUpCompat(static_cast<uint64_t>(w) * static_cast<uint64_t>(bpp), align);
        stridePx = strideBytes / static_cast<uint64_t>(bpp);
        totalBytes = AlignUpCompat(strideBytes * static_cast<uint64_t>(h), kAttrPageBytes);
    }

    if (strideBytes == 0ULL || strideBytes > INT32_MAX || stridePx > INT32_MAX ||
        totalBytes == 0ULL || totalBytes > (512ULL * 1024ULL * 1024ULL)) {
        return false;
    }

    // Linear-only compatibility calculator: Fail-Closed if caller explicitly requests
    // compressed (AFBC=1/10, HFBC=5, HEBC=6..8) layout instead of emitting fake zero compressOpt.
    if (out.compressType != 0) {
        return false;
    }

    std::memset(&out, 0, sizeof(MemInfo));
    out.format = info.format;
    out.width = info.width;
    out.height = info.height;
    out.strideInPixel = static_cast<int32_t>(stridePx);
    out.strideInByte = static_cast<int32_t>(strideBytes);
    out.size = totalBytes;
    out.usage = info.usage;
    out.uStride = static_cast<int32_t>(uStride);
    out.vStride = static_cast<int32_t>(vStride);
    out.uOffset = static_cast<int32_t>(uOffset);
    out.vOffset = static_cast<int32_t>(vOffset);
    out.compressType = 0; // 0 == LINEAR (libgralloc_priv.z.so & libHalEncoder.z.so::IsLinear)
    return true;
}

} // namespace detail

class __attribute__((visibility("default"))) GrallocAttrBufferMgr {
public:
    static int32_t AllocAttrBuffer(PrivHandle &handle);
    static int32_t FreeAttrBuffer(PrivHandle &handle);
    static int32_t SetMetadata(PrivHandle &handle, uint32_t key, const std::vector<uint8_t> &value);
    static int32_t GetMetadata(PrivHandle &handle, uint32_t key, std::vector<uint8_t> &value);
    static int32_t ListMetadataKeys(PrivHandle &handle, std::vector<uint32_t> &keys);
    static int32_t EraseMetadataKey(PrivHandle &handle, uint32_t key);
};

class __attribute__((visibility("default"))) GrallocCompressionMgr {
public:
    GrallocCompressionMgr();
    ~GrallocCompressionMgr();
    int32_t DetermineCompressType(const GrAllocInfo &info);
private:
    uint64_t reserved_;
};

class __attribute__((visibility("default"))) GrallocMemInfoMgr {
public:
    GrallocMemInfoMgr();
    ~GrallocMemInfoMgr();
    int32_t GetMemInfo(const GrAllocInfo &info, MemInfo &memInfo);
private:
    uint64_t reserved_[6];
};
static_assert(sizeof(GrallocMemInfoMgr) == 48U, "GrallocMemInfoMgr stack layout size mismatch");

#ifdef DIJUN_GRALLOC_PRIV_COMPAT_IMPL

int32_t GrallocAttrBufferMgr::AllocAttrBuffer(PrivHandle &handle)
{
    const int fd = detail::CreateAttrSharedFd();
    if (fd < 0) {
        handle.attrFd = -1;
        return -1;
    }
    {
        detail::ScopedAttrMutex guard(detail::AttrLockForFd(fd));
        detail::ScopedAttrMap map(fd, true);
        if (map.page == nullptr) {
            close(fd);
            handle.attrFd = -1;
            return -1;
        }
        detail::ScopedPageWriterLock pageLock(map.page);
        if (!pageLock.locked) {
            close(fd);
            handle.attrFd = -1;
            return -1;
        }
        detail::InitAttrPageLocked(map.page);
    }
    handle.attrFd = fd;
    return 0;
}

int32_t GrallocAttrBufferMgr::FreeAttrBuffer(PrivHandle &handle)
{
    if (handle.attrFd > 2) {
        close(handle.attrFd);
    }
    handle.attrFd = -1;
    return 0;
}

int32_t GrallocAttrBufferMgr::SetMetadata(PrivHandle &handle, uint32_t key, const std::vector<uint8_t> &value)
{
    if (handle.attrFd < 0 || value.size() > detail::kAttrArenaCap) {
        return -1;
    }
    detail::ScopedAttrMutex guard(detail::AttrLockForFd(handle.attrFd));
    detail::ScopedAttrMap map(handle.attrFd, true);
    if (map.page == nullptr) {
        return -1;
    }
    detail::ScopedPageWriterLock pageLock(map.page);
    if (!pageLock.locked || !detail::EnsureWritableAttrHeaderLocked(map.page)) {
        return -1;
    }
    detail::AttrPage *p = map.page;
    uint32_t count = __atomic_load_n(&p->count, __ATOMIC_RELAXED);
    if (count > detail::kAttrMaxEntries) {
        return -1;
    }
    uint32_t found = detail::kAttrMaxEntries;
    size_t otherBytes = 0U;
    for (uint32_t i = 0U; i < count; ++i) {
        const uint32_t ek = __atomic_load_n(&p->entries[i].key, __ATOMIC_RELAXED);
        const uint16_t el = __atomic_load_n(&p->entries[i].length, __ATOMIC_RELAXED);
        if (ek == key) {
            found = i;
        } else {
            otherBytes += static_cast<size_t>(el);
        }
    }
    if (found == detail::kAttrMaxEntries && count >= detail::kAttrMaxEntries) {
        return -1;
    }
    if (otherBytes + value.size() > detail::kAttrArenaCap) {
        return -1;
    }

    const uint32_t s = __atomic_load_n(&p->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&p->seq, s + 1U, __ATOMIC_RELEASE);

    if (found < count) {
        const uint16_t oldOff = __atomic_load_n(&p->entries[found].offset, __ATOMIC_RELAXED);
        const uint16_t oldLen = __atomic_load_n(&p->entries[found].length, __ATOMIC_RELAXED);
        if (value.size() <= static_cast<size_t>(oldLen) &&
            static_cast<size_t>(oldOff) + value.size() <= detail::kAttrArenaCap) {
            if (!value.empty()) {
                detail::AttrAtomicCopyToShared(p->arena + oldOff, value.data(), value.size());
            }
            __atomic_store_n(&p->entries[found].length, static_cast<uint16_t>(value.size()), __ATOMIC_RELAXED);
            __atomic_store_n(&p->entries[found].flags, 1U, __ATOMIC_RELAXED);
            if (value.size() < static_cast<size_t>(oldLen)) {
                detail::CompactAttrArena(p);
            }
        } else {
            __atomic_store_n(&p->entries[found].length, static_cast<uint16_t>(0U), __ATOMIC_RELAXED);
            detail::CompactAttrArena(p);
            const uint32_t curUsed = __atomic_load_n(&p->usedBytes, __ATOMIC_RELAXED);
            if (curUsed + value.size() > detail::kAttrArenaCap) {
                __atomic_store_n(&p->seq, s + 2U, __ATOMIC_RELEASE);
                return -1;
            }
            if (!value.empty()) {
                detail::AttrAtomicCopyToShared(p->arena + curUsed, value.data(), value.size());
            }
            __atomic_store_n(&p->entries[found].offset, static_cast<uint16_t>(curUsed), __ATOMIC_RELAXED);
            __atomic_store_n(&p->entries[found].length, static_cast<uint16_t>(value.size()), __ATOMIC_RELAXED);
            __atomic_store_n(&p->entries[found].flags, 1U, __ATOMIC_RELAXED);
            __atomic_store_n(&p->usedBytes, curUsed + static_cast<uint32_t>(value.size()), __ATOMIC_RELAXED);
        }
    } else {
        uint32_t curUsed = __atomic_load_n(&p->usedBytes, __ATOMIC_RELAXED);
        if (curUsed + value.size() > detail::kAttrArenaCap) {
            detail::CompactAttrArena(p);
            curUsed = __atomic_load_n(&p->usedBytes, __ATOMIC_RELAXED);
        }
        if (curUsed + value.size() > detail::kAttrArenaCap) {
            __atomic_store_n(&p->seq, s + 2U, __ATOMIC_RELEASE);
            return -1;
        }
        if (!value.empty()) {
            detail::AttrAtomicCopyToShared(p->arena + curUsed, value.data(), value.size());
        }
        detail::AttrAtomicStoreEntry(p->entries[count], key, static_cast<uint16_t>(curUsed),
                                     static_cast<uint16_t>(value.size()), 1U);
        __atomic_store_n(&p->count, count + 1U, __ATOMIC_RELAXED);
        __atomic_store_n(&p->usedBytes, curUsed + static_cast<uint32_t>(value.size()), __ATOMIC_RELAXED);
    }

    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&p->seq, s + 2U, __ATOMIC_RELEASE);
    return 0;
}

int32_t GrallocAttrBufferMgr::GetMetadata(PrivHandle &handle, uint32_t key, std::vector<uint8_t> &value)
{
    if (handle.attrFd < 0) {
        return -1;
    }
    detail::ScopedAttrMutex guard(detail::AttrLockForFd(handle.attrFd));
    detail::ScopedAttrMap map(handle.attrFd, false);
    if (map.page == nullptr) {
        return -1;
    }
    const detail::AttrPage *p = map.page;
    if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != detail::kAttrMagic ||
        __atomic_load_n(&p->version, __ATOMIC_RELAXED) != detail::kAttrVersion) {
        return -1;
    }
    for (int attempt = 0; attempt < 256; ++attempt) {
        const uint32_t s1 = __atomic_load_n(&p->seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1U) != 0U) {
            detail::AttrBackoffPause(attempt);
            continue;
        }
        const uint32_t count = __atomic_load_n(&p->count, __ATOMIC_RELAXED);
        if (count > detail::kAttrMaxEntries) {
            if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) != s1) {
                detail::AttrBackoffPause(attempt);
                continue;
            }
            return -1;
        }
        bool matched = false;
        uint16_t off = 0U;
        uint16_t len = 0U;
        for (uint32_t i = 0U; i < count; ++i) {
            if (__atomic_load_n(&p->entries[i].key, __ATOMIC_RELAXED) == key) {
                off = __atomic_load_n(&p->entries[i].offset, __ATOMIC_RELAXED);
                len = __atomic_load_n(&p->entries[i].length, __ATOMIC_RELAXED);
                matched = true;
                break;
            }
        }
        if (!matched) {
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) == s1) {
                return -1;
            }
            detail::AttrBackoffPause(attempt);
            continue;
        }
        if (static_cast<size_t>(off) + static_cast<size_t>(len) > detail::kAttrArenaCap) {
            if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) != s1) {
                detail::AttrBackoffPause(attempt);
                continue;
            }
            return -1;
        }
        uint8_t localBuf[detail::kAttrArenaCap];
        if (len > 0U) {
            detail::AttrAtomicCopyFromShared(localBuf, p->arena + off, len);
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) == s1) {
            try {
                value.assign(localBuf, localBuf + len);
            } catch (...) {
                return -1;
            }
            return 0;
        }
        detail::AttrBackoffPause(attempt);
    }
    return -1;
}

int32_t GrallocAttrBufferMgr::ListMetadataKeys(PrivHandle &handle, std::vector<uint32_t> &keys)
{
    if (handle.attrFd < 0) {
        return -1;
    }
    detail::ScopedAttrMutex guard(detail::AttrLockForFd(handle.attrFd));
    detail::ScopedAttrMap map(handle.attrFd, false);
    if (map.page == nullptr) {
        return -1;
    }
    const detail::AttrPage *p = map.page;
    const uint32_t magic = __atomic_load_n(&p->magic, __ATOMIC_ACQUIRE);
    if (magic == 0U) {
        keys.clear();
        return 0;
    }
    if (magic != detail::kAttrMagic ||
        __atomic_load_n(&p->version, __ATOMIC_RELAXED) != detail::kAttrVersion) {
        return -1;
    }
    for (int attempt = 0; attempt < 256; ++attempt) {
        const uint32_t s1 = __atomic_load_n(&p->seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1U) != 0U) {
            detail::AttrBackoffPause(attempt);
            continue;
        }
        const uint32_t count = __atomic_load_n(&p->count, __ATOMIC_RELAXED);
        if (count > detail::kAttrMaxEntries) {
            if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) != s1) {
                detail::AttrBackoffPause(attempt);
                continue;
            }
            return -1;
        }
        uint32_t localKeys[detail::kAttrMaxEntries];
        for (uint32_t i = 0U; i < count; ++i) {
            localKeys[i] = __atomic_load_n(&p->entries[i].key, __ATOMIC_RELAXED);
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) == s1) {
            try {
                keys.assign(localKeys, localKeys + count);
            } catch (...) {
                return -1;
            }
            return 0;
        }
        detail::AttrBackoffPause(attempt);
    }
    return -1;
}

int32_t GrallocAttrBufferMgr::EraseMetadataKey(PrivHandle &handle, uint32_t key)
{
    if (handle.attrFd < 0) {
        return -1;
    }
    detail::ScopedAttrMutex guard(detail::AttrLockForFd(handle.attrFd));
    detail::ScopedAttrMap map(handle.attrFd, true);
    if (map.page == nullptr) {
        return -1;
    }
    detail::ScopedPageWriterLock pageLock(map.page);
    if (!pageLock.locked ||
        __atomic_load_n(&map.page->magic, __ATOMIC_ACQUIRE) != detail::kAttrMagic ||
        __atomic_load_n(&map.page->version, __ATOMIC_RELAXED) != detail::kAttrVersion) {
        return -1;
    }
    detail::AttrPage *p = map.page;
    uint32_t count = __atomic_load_n(&p->count, __ATOMIC_RELAXED);
    if (count > detail::kAttrMaxEntries) {
        return -1;
    }
    uint32_t found = detail::kAttrMaxEntries;
    for (uint32_t i = 0U; i < count; ++i) {
        if (__atomic_load_n(&p->entries[i].key, __ATOMIC_RELAXED) == key) {
            found = i;
            break;
        }
    }
    if (found == detail::kAttrMaxEntries) {
        return -1;
    }

    const uint32_t s = __atomic_load_n(&p->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&p->seq, s + 1U, __ATOMIC_RELEASE);

    for (uint32_t i = found + 1U; i < count; ++i) {
        const uint32_t ek = __atomic_load_n(&p->entries[i].key, __ATOMIC_RELAXED);
        const uint16_t eo = __atomic_load_n(&p->entries[i].offset, __ATOMIC_RELAXED);
        const uint16_t el = __atomic_load_n(&p->entries[i].length, __ATOMIC_RELAXED);
        const uint32_t ef = __atomic_load_n(&p->entries[i].flags, __ATOMIC_RELAXED);
        detail::AttrAtomicStoreEntry(p->entries[i - 1U], ek, eo, el, ef);
    }
    --count;
    detail::AttrAtomicStoreEntry(p->entries[count], 0U, 0U, 0U, 0U);
    __atomic_store_n(&p->count, count, __ATOMIC_RELAXED);
    detail::CompactAttrArena(p);

    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&p->seq, s + 2U, __ATOMIC_RELEASE);
    return 0;
}

GrallocCompressionMgr::GrallocCompressionMgr() : reserved_(0ULL) {}
GrallocCompressionMgr::~GrallocCompressionMgr() { (void)reserved_; }

int32_t GrallocCompressionMgr::DetermineCompressType(const GrAllocInfo &info)
{
    // Verified against libgralloc_priv.z.so (CalBufferInfo 0x4d80 + _hilog_ 0x068d "linear type",
    // convert_buffer_handle 0x5884) and libHalEncoder.z.so::IsLinear (0x15404):
    //   0 = LINEAR, 1/10 = AFBC, 5 = HFBC, 6..8 = HEBC.
    // On XRING O1 (dijun), Huawei Kirin private HEBC/HFBC/AFBC GrallocPriv layout params
    // (compressOpt[100] headerYStride/payloadYStride) are not present; returning 0 (LINEAR)
    // preserves exact semantics so CalBufferInfo cleanly reports "linear type" instead of
    // fabricating a non-zero compressType with zeroed header/payload strides.
    (void)info;
    return 0;
}

GrallocMemInfoMgr::GrallocMemInfoMgr()
{
    std::memset(reserved_, 0, sizeof(reserved_));
}

GrallocMemInfoMgr::~GrallocMemInfoMgr() = default;

int32_t GrallocMemInfoMgr::GetMemInfo(const GrAllocInfo &info, MemInfo &memInfo)
{
    return detail::ComputeLinearMemInfo(info, memInfo) ? 0 : -1;
}

#endif // DIJUN_GRALLOC_PRIV_COMPAT_IMPL

} // namespace gralloc

#endif // DIJUN_GRALLOC_PRIV_COMPAT_H
