/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_gralloc_priv_compat.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

// Provide passthrough --wrap symbols required by run_buffer_host_suite link flags.
extern "C" {
int __real_open(const char *path, int flags, ...);
int __real_ioctl(int fd, unsigned long req, ...);
int __real_close(int fd);
int __real_stat(const char *path, struct stat *st);
ssize_t __real_getxattr(const char *path, const char *name, void *val, size_t sz);

int __wrap_open(const char *path, int flags, ...) { return __real_open(path, flags, 0); }
int __wrap_ioctl(int fd, unsigned long req, ...) { errno = ENOTTY; return -1; }
int __wrap_close(int fd) { return __real_close(fd); }
int __wrap_stat(const char *path, struct stat *st) { return __real_stat(path, st); }
ssize_t __wrap_getxattr(const char *path, const char *name, void *val, size_t sz) {
    return __real_getxattr(path, name, val, sz);
}
}

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::printf("GRALLOC_COMPAT_FAIL line=%d expr=%s\n", __LINE__, #cond); \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int CountFds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    const int dfd = dirfd(d);
    int n = 0;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        ++n;
    }
    closedir(d);
    return n;
}

int main()
{
    const int fdsBefore = CountFds();
    CHECK(fdsBefore >= 0);

    // 1. AllocAttrBuffer + Set/Get/List/Erase + Update + Compact + FreeAttrBuffer
    gralloc::PrivHandle h{};
    h.fd = -1;
    h.attrFd = -1;
    CHECK(gralloc::GrallocAttrBufferMgr::AllocAttrBuffer(h) == 0);
    CHECK(h.attrFd >= 3);

    std::vector<uint8_t> crop(16U, 0U);
    const int32_t rect[4] = {0, 0, 1440, 3200};
    std::memcpy(crop.data(), rect, sizeof(rect));
    CHECK(gralloc::GrallocAttrBufferMgr::SetMetadata(h, 7U, crop) == 0);

    std::vector<uint8_t> v1 = {0x11, 0x22, 0x33, 0x44};
    CHECK(gralloc::GrallocAttrBufferMgr::SetMetadata(h, 0x100U, v1) == 0);

    std::vector<uint8_t> out;
    CHECK(gralloc::GrallocAttrBufferMgr::GetMetadata(h, 7U, out) == 0);
    CHECK(out == crop);

    // Overwrite with larger payload (triggers compaction)
    std::vector<uint8_t> v1Big(128U, 0x5AU);
    CHECK(gralloc::GrallocAttrBufferMgr::SetMetadata(h, 0x100U, v1Big) == 0);
    CHECK(gralloc::GrallocAttrBufferMgr::GetMetadata(h, 0x100U, out) == 0);
    CHECK(out == v1Big);

    // Cross-handle IPC sharing via dup(attrFd)
    gralloc::PrivHandle dupH{};
    dupH.attrFd = fcntl(h.attrFd, F_DUPFD_CLOEXEC, 3);
    CHECK(dupH.attrFd >= 3);
    std::vector<uint8_t> outDup;
    CHECK(gralloc::GrallocAttrBufferMgr::GetMetadata(dupH, 0x100U, outDup) == 0);
    CHECK(outDup == v1Big);
    CHECK(gralloc::GrallocAttrBufferMgr::FreeAttrBuffer(dupH) == 0);
    CHECK(dupH.attrFd == -1);

    // List & Erase
    std::vector<uint32_t> keys;
    CHECK(gralloc::GrallocAttrBufferMgr::ListMetadataKeys(h, keys) == 0);
    CHECK(keys.size() == 2U);
    CHECK(gralloc::GrallocAttrBufferMgr::EraseMetadataKey(h, 7U) == 0);
    CHECK(gralloc::GrallocAttrBufferMgr::EraseMetadataKey(h, 7U) != 0);
    CHECK(gralloc::GrallocAttrBufferMgr::GetMetadata(h, 7U, out) != 0);
    CHECK(gralloc::GrallocAttrBufferMgr::ListMetadataKeys(h, keys) == 0);
    CHECK(keys.size() == 1U && keys[0] == 0x100U);

    // Boundary: oversized value rejected cleanly
    std::vector<uint8_t> huge(4096U, 0xFFU);
    CHECK(gralloc::GrallocAttrBufferMgr::SetMetadata(h, 0x200U, huge) != 0);

    // Concurrent multi-thread Set/Get/List/Erase stress across TWO distinct dup(attrFd) handles
    // (verifies in-page ScopedPageWriterLock + atomic seqlock with 0 TSan races!).
    gralloc::PrivHandle dupStressH{};
    dupStressH.attrFd = fcntl(h.attrFd, F_DUPFD_CLOEXEC, 3);
    CHECK(dupStressH.attrFd >= 3 && dupStressH.attrFd != h.attrFd);
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            gralloc::PrivHandle &target = (t & 1) ? dupStressH : h;
            for (int iter = 0; iter < 150; ++iter) {
                const uint32_t k = static_cast<uint32_t>(0x300 + t * 4 + (iter & 3));
                std::vector<uint8_t> payload(16U, static_cast<uint8_t>((t * 31 + iter) & 0xFF));
                if (gralloc::GrallocAttrBufferMgr::SetMetadata(target, k, payload) != 0) {
                    failures.fetch_add(1);
                    return;
                }
                gralloc::PrivHandle &readerTarget = (t & 1) ? h : dupStressH;
                std::vector<uint8_t> rd;
                if (gralloc::GrallocAttrBufferMgr::GetMetadata(readerTarget, k, rd) != 0 || rd.size() != 16U) {
                    failures.fetch_add(1);
                    return;
                }
                std::vector<uint32_t> ks;
                if (gralloc::GrallocAttrBufferMgr::ListMetadataKeys(readerTarget, ks) != 0) {
                    failures.fetch_add(1);
                    return;
                }
                if ((iter & 7) == 7) {
                    (void)gralloc::GrallocAttrBufferMgr::EraseMetadataKey(target, k);
                }
            }
        });
    }
    for (auto &th : threads) th.join();
    CHECK(failures.load() == 0);
    CHECK(gralloc::GrallocAttrBufferMgr::FreeAttrBuffer(dupStressH) == 0);

    // Corrupt non-zero magic MUST fail-closed (-1) in ListMetadataKeys & GetMetadata
    {
        gralloc::PrivHandle badH{};
        CHECK(gralloc::GrallocAttrBufferMgr::AllocAttrBuffer(badH) == 0);
        void *mp = mmap(nullptr, gralloc::detail::kAttrPageBytes, PROT_READ | PROT_WRITE, MAP_SHARED, badH.attrFd, 0);
        CHECK(mp != MAP_FAILED);
        auto *bp = static_cast<gralloc::detail::AttrPage *>(mp);
        __atomic_store_n(&bp->magic, 0xDEADBEEFU, __ATOMIC_RELEASE);
        munmap(mp, gralloc::detail::kAttrPageBytes);
        std::vector<uint32_t> badKeys;
        CHECK(gralloc::GrallocAttrBufferMgr::ListMetadataKeys(badH, badKeys) != 0);
        CHECK(gralloc::GrallocAttrBufferMgr::GetMetadata(badH, 1U, out) != 0);
        CHECK(gralloc::GrallocAttrBufferMgr::SetMetadata(badH, 1U, v1) != 0);
        CHECK(gralloc::GrallocAttrBufferMgr::FreeAttrBuffer(badH) == 0);
    }

    // FreeAttrBuffer + invalid fd fail-closed checks
    CHECK(gralloc::GrallocAttrBufferMgr::FreeAttrBuffer(h) == 0);
    CHECK(h.attrFd == -1);
    CHECK(gralloc::GrallocAttrBufferMgr::GetMetadata(h, 0x100U, out) != 0);
    CHECK(gralloc::GrallocAttrBufferMgr::SetMetadata(h, 0x100U, v1) != 0);
    CHECK(gralloc::GrallocAttrBufferMgr::ListMetadataKeys(h, keys) != 0);
    CHECK(gralloc::GrallocAttrBufferMgr::EraseMetadataKey(h, 0x100U) != 0);

    // 2. GrallocCompressionMgr + GrallocMemInfoMgr (0 == LINEAR, RGB_888 non-POT 192B align,
    //    NV12, P010, Fail-Closed compressed requests & invalid inputs)
    gralloc::GrallocCompressionMgr compMgr;
    gralloc::GrallocMemInfoMgr memMgr;

    // RGBA_8888 (12), 1440x3200 -> DetermineCompressType MUST return 0 (LINEAR, NEVER fake 1=AFBC!)
    gralloc::GrAllocInfo rgba{};
    rgba.width = 1440;
    rgba.height = 3200;
    rgba.usage = 0x303ULL;
    rgba.format = 12;
    const int32_t ct = compMgr.DetermineCompressType(rgba);
    CHECK(ct == 0);
    gralloc::MemInfo mi{};
    mi.compressType = ct;
    CHECK(memMgr.GetMemInfo(rgba, mi) == 0);
    CHECK(mi.width == 1440 && mi.height == 3200 && mi.format == 12);
    CHECK(mi.strideInByte == 1440 * 4 && mi.strideInPixel == 1440);
    CHECK(mi.size >= static_cast<uint64_t>(1440) * 3200 * 4);
    CHECK(mi.compressType == 0);

    // Non-zero compressType (AFBC=1 / HEBC=6) MUST fail-closed (-1), never emit zeroed compressOpt!
    gralloc::MemInfo miAfbc{};
    miAfbc.compressType = 1;
    CHECK(memMgr.GetMemInfo(rgba, miAfbc) != 0);
    miAfbc.compressType = 6;
    CHECK(memMgr.GetMemInfo(rgba, miAfbc) != 0);

    // RGB_888 (13, 3 Bpp): exact 192-byte non-power-of-two modulo alignment
    gralloc::GrAllocInfo rgb888{};
    rgb888.width = 64;
    rgb888.height = 64;
    rgb888.usage = 0x3ULL;
    rgb888.format = 13;
    CHECK(compMgr.DetermineCompressType(rgb888) == 0);
    gralloc::MemInfo miRgb{};
    CHECK(memMgr.GetMemInfo(rgb888, miRgb) == 0);
    CHECK(miRgb.strideInByte == 192 && miRgb.strideInPixel == 64);
    rgb888.width = 85; // 85 * 3 = 255 -> ceil_192(255) = 384 (128 px * 3 Bpp), NOT 256!
    miRgb = {};
    CHECK(memMgr.GetMemInfo(rgb888, miRgb) == 0);
    CHECK(miRgb.strideInByte == 384 && miRgb.strideInPixel == 128);
    CHECK((miRgb.strideInByte % 192) == 0 && miRgb.strideInByte == miRgb.strideInPixel * 3);

    // NV12 (24), 1920x1080
    gralloc::GrAllocInfo nv12{};
    nv12.width = 1920;
    nv12.height = 1080;
    nv12.usage = 0x109ULL;
    nv12.format = 24;
    CHECK(compMgr.DetermineCompressType(nv12) == 0);
    gralloc::MemInfo miNv12{};
    miNv12.compressType = 0;
    CHECK(memMgr.GetMemInfo(nv12, miNv12) == 0);
    CHECK(miNv12.strideInByte == 1920 && miNv12.uStride == 1920 && miNv12.vStride == 1920);
    CHECK(miNv12.uOffset == 1920 * 1080 && miNv12.vOffset == 1920 * 1080 + 1);
    CHECK(miNv12.size >= static_cast<uint64_t>(1920) * 1080 * 3 / 2);
    CHECK(miNv12.compressType == 0);

    // P010 (35), 3840x2160
    gralloc::GrAllocInfo p010{};
    p010.width = 3840;
    p010.height = 2160;
    p010.usage = 0x109ULL;
    p010.format = 35;
    CHECK(compMgr.DetermineCompressType(p010) == 0);
    gralloc::MemInfo miP010{};
    miP010.compressType = 0;
    CHECK(memMgr.GetMemInfo(p010, miP010) == 0);
    CHECK(miP010.strideInByte == 7680 && miP010.strideInPixel == 3840);
    CHECK(miP010.uOffset == 7680 * 2160 && miP010.vOffset == 7680 * 2160 + 2);
    CHECK(miP010.compressType == 0);

    // Fail-closed invalid inputs
    gralloc::GrAllocInfo bad{};
    bad.width = 0;
    bad.height = 100;
    bad.format = 12;
    CHECK(compMgr.DetermineCompressType(bad) == 0);
    CHECK(memMgr.GetMemInfo(bad, mi) != 0);

    bad.width = 64;
    bad.height = 64;
    bad.format = 99999;
    CHECK(compMgr.DetermineCompressType(bad) == 0);
    CHECK(memMgr.GetMemInfo(bad, mi) != 0);

    bad.width = 20000;
    bad.height = 20000;
    bad.format = 12;
    CHECK(compMgr.DetermineCompressType(bad) == 0);
    CHECK(memMgr.GetMemInfo(bad, mi) != 0);

    const int fdsAfter = CountFds();
    CHECK(fdsAfter == fdsBefore);

    std::printf("GRALLOC_COMPAT_ALL_PASS fd_delta=%d\n", fdsAfter - fdsBefore);
    return 0;
}
