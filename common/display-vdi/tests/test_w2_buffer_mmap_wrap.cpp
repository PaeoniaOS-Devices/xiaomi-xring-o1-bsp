/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_w2_buffer_mmap_wrap.cpp - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression test verifying via real -Wl,--wrap=mmap and -Wl,--wrap=ioctl that
 * ALL 10 IDisplayBufferVdi paths hard-reject USE_PROTECTED (1ULL<<11) handles
 * with zero DJMD reserve tags (reserveInts==0) WITHOUT ever invoking mmap() or
 * ioctl(), and return -EPERM (nullptr for Mmap) with errno==EPERM.
 */
#include "idisplay_buffer_vdi.h"

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace OHOS::HDI::Display::Buffer::V1_0;
using namespace OHOS::HDI::Display::Buffer::V1_2;

namespace {

constexpr uint64_t kOhosUseProtected = (1ULL << 11);

std::atomic<bool> g_mmap_wrap_active{false};
std::atomic<int> g_tracked_prot_fd{-1};
std::atomic<int> g_prot_mmap_hits{0};
std::atomic<int> g_prot_ioctl_hits{0};
std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void Check(bool cond, const char *what)
{
    g_checks.fetch_add(1, std::memory_order_relaxed);
    if (cond) {
        std::printf("PASS %s\n", what);
    } else {
        g_fails.fetch_add(1, std::memory_order_relaxed);
        std::printf("FAIL %s\n", what);
    }
}

int CountOpenFds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int n = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != nullptr) {
        if (ent->d_name[0] != '.')
            n++;
    }
    closedir(d);
    return n;
}

int MakeTempFd(size_t bytes)
{
    const char *base = std::getenv("DIJUN_TEST_TMPDIR");
    if (!base || base[0] == '\0')
        base = std::getenv("TMPDIR");
    if (!base || base[0] == '\0')
        base = ".";
    char tmpl[512];
    int n = std::snprintf(tmpl, sizeof(tmpl), "%s/dijun_w2_bmmap_XXXXXX", base);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(tmpl))
        return -1;
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return -1;
    unlink(tmpl);
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

} // namespace

extern "C" {
void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
int __real_open(const char *path, int flags, ...);
int __real_ioctl(int fd, unsigned long req, ...);
int __real_close(int fd);
int __real_stat(const char *path, struct stat *buf);
ssize_t __real_getxattr(const char *path, const char *name, void *value, size_t size);

void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    g_mmap_wrap_active.store(true, std::memory_order_relaxed);
    const int tracked = g_tracked_prot_fd.load(std::memory_order_relaxed);
    if (tracked >= 0 && fd == tracked) {
        g_prot_mmap_hits.fetch_add(1, std::memory_order_relaxed);
    }
    return __real_mmap(addr, len, prot, flags, fd, off);
}

int __wrap_open(const char *path, int flags, ...)
{
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        int mode = va_arg(ap, int);
        va_end(ap);
        return __real_open(path, flags, mode);
    }
    return __real_open(path, flags);
}

int __wrap_ioctl(int fd, unsigned long req, ...)
{
    const int tracked = g_tracked_prot_fd.load(std::memory_order_relaxed);
    if (tracked >= 0 && fd == tracked) {
        g_prot_ioctl_hits.fetch_add(1, std::memory_order_relaxed);
    }
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return __real_ioctl(fd, req, arg);
}

int __wrap_close(int fd)
{
    return __real_close(fd);
}

int __wrap_stat(const char *path, struct stat *buf)
{
    return __real_stat(path, buf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
    return __real_getxattr(path, name, value, size);
}
} // extern "C"

int main()
{
    const int fdBase = CountOpenFds();

    /* Confirm -Wl,--wrap=mmap is genuinely wired before asserting 0 hits. */
    void *probe = mmap(nullptr, 4096u, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (probe != MAP_FAILED)
        munmap(probe, 4096u);
    Check(g_mmap_wrap_active.load(std::memory_order_relaxed),
          "setup: -Wl,--wrap=mmap active");

    IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
    Check(vdi != nullptr, "setup: CreateDisplayBufferVdi ok");
    if (!vdi)
        return 1;

    /* Linear NV12 1920x1080 + trailing 4K page, reserveInts == 0 (no DJMD tag). */
    const size_t nv12Bytes = 1920u * 1080u * 3u / 2u + 4096u;
    int protFd = MakeTempFd(nv12Bytes);
    Check(protFd >= 0, "setup: temp protected backing fd");
    if (protFd < 0) {
        DestroyDisplayBufferVdi(vdi);
        return 1;
    }

    BufferHandle h{};
    h.fd = protFd;
    h.width = 1920;
    h.height = 1080;
    h.stride = 1920;
    h.size = static_cast<int32_t>(nv12Bytes);
    h.format = 24; /* NV12 */
    h.usage = 0x18409ULL | kOhosUseProtected;
    h.reserveFds = 0;
    h.reserveInts = 0;

    g_tracked_prot_fd.store(protFd, std::memory_order_relaxed);
    g_prot_mmap_hits.store(0, std::memory_order_relaxed);
    g_prot_ioctl_hits.store(0, std::memory_order_relaxed);

    auto runOp = [&](const char *name, auto &&fn) {
        const int m0 = g_prot_mmap_hits.load(std::memory_order_relaxed);
        const int i0 = g_prot_ioctl_hits.load(std::memory_order_relaxed);
        errno = 0;
        const bool ok = fn();
        const int dm = g_prot_mmap_hits.load(std::memory_order_relaxed) - m0;
        const int di = g_prot_ioctl_hits.load(std::memory_order_relaxed) - i0;
        Check(ok && dm == 0 && di == 0, name);
    };

    runOp("Mmap returns nullptr+EPERM with 0 mmap/ioctl", [&]() {
        return vdi->Mmap(h) == nullptr && errno == EPERM;
    });
    runOp("Unmap returns -EPERM with 0 mmap/ioctl", [&]() {
        return vdi->Unmap(h) == -EPERM && errno == EPERM;
    });
    runOp("FlushCache returns -EPERM with 0 mmap/ioctl", [&]() {
        return vdi->FlushCache(h) == -EPERM && errno == EPERM;
    });
    runOp("InvalidateCache returns -EPERM with 0 mmap/ioctl", [&]() {
        return vdi->InvalidateCache(h) == -EPERM && errno == EPERM;
    });
    runOp("RegisterBuffer returns -EPERM with 0 mmap/ioctl", [&]() {
        return vdi->RegisterBuffer(h) == -EPERM && errno == EPERM;
    });
    runOp("GetMetadata returns -EPERM with 0 mmap/ioctl", [&]() {
        std::vector<uint8_t> val;
        return vdi->GetMetadata(h, 1U, val) == -EPERM && errno == EPERM;
    });
    runOp("SetMetadata returns -EPERM with 0 mmap/ioctl", [&]() {
        const std::vector<uint8_t> val = {1U, 0U, 0U, 0U};
        return vdi->SetMetadata(h, 1U, val) == -EPERM && errno == EPERM;
    });
    runOp("ListMetadataKeys returns -EPERM with 0 mmap/ioctl", [&]() {
        std::vector<uint32_t> keys;
        return vdi->ListMetadataKeys(h, keys) == -EPERM && errno == EPERM;
    });
    runOp("EraseMetadataKey returns -EPERM with 0 mmap/ioctl", [&]() {
        return vdi->EraseMetadataKey(h, 1U) == -EPERM && errno == EPERM;
    });
    runOp("GetImageLayout returns -EPERM with 0 mmap/ioctl", [&]() {
        ImageLayout lay{};
        return vdi->GetImageLayout(h, lay) == -EPERM && errno == EPERM;
    });

    const int totalMmap = g_prot_mmap_hits.load(std::memory_order_relaxed);
    const int totalIoctl = g_prot_ioctl_hits.load(std::memory_order_relaxed);
    g_tracked_prot_fd.store(-1, std::memory_order_relaxed);
    close(protFd);
    DestroyDisplayBufferVdi(vdi);

    const int fdDelta = CountOpenFds() - fdBase;
    Check(totalMmap == 0 && totalIoctl == 0, "total_prot_mmap_hits==0 && total_prot_ioctl_hits==0");
    Check(fdDelta == 0, "fd_delta==0");

    std::printf("W2_BUF_MMAP_WRAP_SUMMARY checks=%d fails=%d total_prot_mmap_hits=%d total_prot_ioctl_hits=%d fd_delta=%d\n",
                g_checks.load(), g_fails.load(), totalMmap, totalIoctl, fdDelta);
    return (g_fails.load() == 0) ? 0 : 1;
}
