/* SPDX-License-Identifier: Apache-2.0
 * Track 2 Display Buffer VDI Suite (Normal / ASan+UBSan+LSan / TSan):
 *   1. BUG-GFX-07: Safe vpu_afbc=1 gating for USE_VIDEO_DECODER + USE_HW_COMPOSER:
 *      - 8px-aligned 720x1280, 1920x1080, 3840x2160, and 7680x4320 (8K) NV12/P010 receive
 *        DIJUN_MOD_AFBC_16x16_SPLIT (0x0800000000000021).
 *      - Non-8px-aligned portrait 480x852 (852 % 8 == 4) safely stays DIJUN_MOD_LINEAR (0)
 *        for zero-copy stride-aligned UseBuffer output.
 *   2. BUG-GFX-09: SetMetadata / GetMetadata on key 6 supports both 4-byte ATTRKEY_HDR_PROCESSED
 *      and >=8-byte DMTA_KEY_DYN_HDR_RPU (NAL_UNSPEC62 SpatialDap Vision RPU).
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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace OHOS::HDI::Display::Buffer::V1_0;
using namespace OHOS::HDI::Display::Buffer::V1_2;

extern "C" void dijun_buffer_set_afbc_override_for_test(int val);

namespace {

constexpr int MOCK_UNCACHED_HEAP_FD = 92001;
constexpr int MOCK_SYSTEM_HEAP_FD = 92002;
constexpr int MOCK_XR_HELPER_FD = 92004;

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
#define MOCK_XR_HELPER_IOCTL_HEADERSIZE _IOWR('X', 0x0, struct mock_xr_dmabuf_helper_args)

struct BufMockState {
	std::mutex mu;
	std::unordered_map<int, uint64_t> fdSizes;
};

BufMockState &GetBufMock()
{
	static BufMockState st;
	return st;
}

uint64_t ReadBhModifier(const BufferHandle &bh)
{
	if (bh.reserveInts < 3)
		return 0ULL;
	const uint32_t base = bh.reserveFds;
	if (static_cast<uint32_t>(bh.reserve[base]) != 0x444A4D44U)
		return 0ULL;
	const uint64_t lo = static_cast<uint32_t>(bh.reserve[base + 1]);
	const uint64_t hi = static_cast<uint32_t>(bh.reserve[base + 2]);
	return (hi << 32) | lo;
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
	if (pathname != nullptr) {
		if (std::strcmp(pathname, "/dev/dma_heap/system-uncached") == 0)
			return MOCK_UNCACHED_HEAP_FD;
		if (std::strcmp(pathname, "/dev/dma_heap/system") == 0)
			return MOCK_SYSTEM_HEAP_FD;
		if (std::strcmp(pathname, "/dev/xr_dmabuf_helper") == 0)
			return MOCK_XR_HELPER_FD;
		if (std::strcmp(pathname, "/data/vendor/dijun/dpu_afbc.conf") == 0) {
			errno = ENOENT;
			return -1;
		}
	}
	if (flags & O_CREAT)
		return __real_open(pathname, flags, mode);
	return __real_open(pathname, flags);
}

int __wrap_close(int fd)
{
	if (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD || fd == MOCK_XR_HELPER_FD)
		return 0;
	{
		auto &m = GetBufMock();
		std::lock_guard<std::mutex> lk(m.mu);
		m.fdSizes.erase(fd);
	}
	return __real_close(fd);
}

int __wrap_ioctl(int fd, unsigned long request, void *arg)
{
	if (request == DMA_HEAP_IOCTL_ALLOC) {
		if (arg == nullptr) {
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
		int memfd = memfd_create("mock-dma-buf-w49f", MFD_CLOEXEC);
		if (memfd < 0)
			return -1;
		if (ftruncate(memfd, static_cast<off_t>(req->len)) != 0) {
			__real_close(memfd);
			return -1;
		}
		req->fd = static_cast<uint32_t>(memfd);
		{
			auto &m = GetBufMock();
			std::lock_guard<std::mutex> lk(m.mu);
			m.fdSizes[memfd] = req->len;
		}
		return 0;
	}
	if (request == DMA_BUF_IOCTL_SYNC) {
		if (arg == nullptr) {
			errno = EFAULT;
			return -1;
		}
		auto &m = GetBufMock();
		std::lock_guard<std::mutex> lk(m.mu);
		if (m.fdSizes.count(fd))
			return 0;
	}
	if (request == MOCK_XR_HELPER_IOCTL_HEADERSIZE && fd == MOCK_XR_HELPER_FD)
		return 0;
	return __real_ioctl(fd, request, arg);
}

int __wrap_stat(const char *pathname, struct stat *statbuf)
{
	if (pathname != nullptr &&
	    (std::strcmp(pathname, "/dev/dma_heap/system-uncached") == 0 ||
	     std::strcmp(pathname, "/dev/dma_heap/system") == 0)) {
		if (statbuf != nullptr) {
			std::memset(statbuf, 0, sizeof(*statbuf));
			statbuf->st_mode = S_IFCHR | 0666;
		}
		return 0;
	}
	return __real_stat(pathname, statbuf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
	if (path != nullptr &&
	    (std::strcmp(path, "/dev/dma_heap/system-uncached") == 0 ||
	     std::strcmp(path, "/dev/dma_heap/system") == 0)) {
		const char *ctx = "u:object_r:dev_dma_heap_file:s0";
		size_t len = std::strlen(ctx);
		if (value != nullptr && size > len) {
			std::memcpy(value, ctx, len + 1);
			return static_cast<ssize_t>(len);
		}
		errno = ERANGE;
		return -1;
	}
	return __real_getxattr(path, name, value, size);
}
} // extern "C"

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *msg)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (!cond) {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int dfd = dirfd(d);
	int count = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		count++;
	}
	closedir(d);
	return count;
}

} // namespace

int main()
{
	const int fdStart = CountOpenFds();
	char confTpl[] = "/tmp/w49f_afbc_conf_XXXXXX";
	int cfd = mkstemp(confTpl);
	check(cfd >= 0, "create temp dpu_afbc.conf");
	const char *confBody = "enable=1\nscramble=1\nvpu_afbc=1\n";
	check(::write(cfd, confBody, std::strlen(confBody)) == static_cast<ssize_t>(std::strlen(confBody)),
	      "write dpu_afbc.conf");
	(void)__real_close(cfd);
	(void)setenv("DIJUN_DPU_AFBC_CONF_PATH", confTpl, 1);
	dijun_buffer_set_afbc_override_for_test(-1);

	IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
	check(vdi != nullptr, "CreateDisplayBufferVdi");

	constexpr uint64_t kZeroCopyVpuScanout = (1ULL << 3) | (1ULL << 10) | (1ULL << 15); /* MEM_DMA | HW_COMPOSER | VIDEO_DECODER */
	constexpr uint64_t kExpectedYuvAfbc = 0x0800000000000021ULL;

	/* 1. 8px-aligned 720x1280, 1920x1080, 3840x2160, and 7680x4320 (8K) get AFBC */
	const uint32_t kAligned[4][2] = {{720u, 1280u}, {1920u, 1080u}, {3840u, 2160u}, {7680u, 4320u}};
	for (int i = 0; i < 4; ++i) {
		AllocInfo info{};
		info.width = kAligned[i][0];
		info.height = kAligned[i][1];
		info.usage = kZeroCopyVpuScanout;
		info.format = (i >= 2) ? 35 : 24; /* P010 for 4K/8K, NV12 for 720p/1080p */
		BufferHandle *bh = nullptr;
		check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "AllocMem aligned VPU AFBC");
		if (bh != nullptr) {
			check(ReadBhModifier(*bh) == kExpectedYuvAfbc, "8px-aligned VPU scanout receives AFBC 16x16 SPLIT");
			vdi->FreeMem(*bh);
		}
	}

	/* 2. Non-8px-aligned portrait 480x852 (852 % 8 == 4) stays LINEAR (0) */
	{
		AllocInfo info{};
		info.width = 480u;
		info.height = 852u;
		info.usage = kZeroCopyVpuScanout;
		info.format = 24;
		BufferHandle *bh = nullptr;
		check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "AllocMem 480x852 portrait");
		if (bh != nullptr) {
			check(ReadBhModifier(*bh) == 0ULL, "480x852 non-8px portrait safely stays LINEAR (0)");
			/* 3. Verify DMTA key 6 accepts both >=8B DynHdr RPU and 4B ATTRKEY_HDR_PROCESSED */
			const std::vector<uint8_t> rpuIn = {0x19, 0x08, 0x09, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44};
			std::vector<uint8_t> rpuOut;
			check(vdi->SetMetadata(*bh, 6u, rpuIn) == 0, "SetMetadata(6, DynHdr RPU 12B)");
			check(vdi->GetMetadata(*bh, 6u, rpuOut) == 0 && rpuOut == rpuIn, "GetMetadata(6, DynHdr RPU) round-trip");
			const std::vector<uint8_t> hdrProc = {1u, 0u, 0u, 0u};
			check(vdi->SetMetadata(*bh, 6u, hdrProc) == 0, "SetMetadata(6, ATTRKEY_HDR_PROCESSED 4B)");
			vdi->FreeMem(*bh);
		}
	}

	/* 4. #04.2 / #04.5: USE_VIDEO_ENCODER MUST stay LINEAR (0) even under enable=1, scramble=1, vpu_afbc=1 */
	{
		constexpr uint64_t kHwRender = (1ULL << 8);
		constexpr uint64_t kHwComposer = (1ULL << 10);
		constexpr uint64_t kProtected = (1ULL << 11);
		constexpr uint64_t kVideoEncoder = (1ULL << 14);
		constexpr uint64_t kEncSurfUsage = (1ULL << 3) | kHwRender | kHwComposer | kVideoEncoder;
		constexpr uint64_t kDualCodecUsage = kZeroCopyVpuScanout | kVideoEncoder;
		const uint32_t kEncFmts[] = {12u, 11u, 19u, 20u, 34u, 24u, 35u};
		for (uint32_t fmt : kEncFmts) {
			AllocInfo info{1440u, 3200u, kEncSurfUsage, fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr,
			      "AllocMem VIDEO_ENCODER|HW_RENDER|HW_COMPOSER");
			if (bh != nullptr) {
				check(ReadBhModifier(*bh) == 0ULL,
				      "VIDEO_ENCODER|HW_RENDER|HW_COMPOSER stays LINEAR (0x0) under vpu_afbc=1");
				vdi->FreeMem(*bh);
			}
		}
		for (uint32_t fmt : {24u, 35u}) {
			AllocInfo info{1920u, 1080u, kDualCodecUsage, fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr,
			      "AllocMem VIDEO_ENCODER|VIDEO_DECODER|HW_COMPOSER");
			if (bh != nullptr) {
				check(ReadBhModifier(*bh) == 0ULL,
				      "VIDEO_ENCODER dominates VIDEO_DECODER AFBC -> LINEAR (0x0)");
				vdi->FreeMem(*bh);
			}
		}
		BufferHandle *bhProt = nullptr;
		AllocInfo protInfo{1920u, 1080u, kEncSurfUsage | kProtected, 12u, 0u};
		check(vdi->AllocMem(protInfo, bhProt) == -5 && bhProt == nullptr,
		      "USE_PROTECTED | USE_VIDEO_ENCODER Fail-Closed (-5)");
	}

	DestroyDisplayBufferVdi(vdi);
	(void)unsetenv("DIJUN_DPU_AFBC_CONF_PATH");
	(void)::unlink(confTpl);

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdStart, "zero FD leak across W49F buffer suite");
	std::printf("SUMMARY suite=w49f_t2_buffer_vpu_afbc checks=%d fails=%d fd_delta=%d status=%s\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdStart,
		    g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
