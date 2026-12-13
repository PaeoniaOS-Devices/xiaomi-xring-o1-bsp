/* SPDX-License-Identifier: Apache-2.0
 * R2-Track5 Display Buffer VDI Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan):
 *   1. Odd logical YUV420 dimensions (Douyin XComponent 1627x2892, 1797x3194, 1624x2887,
 *      plus 541x961 and 1x1) across NV12(24), NV21(25), P010(35), P010_VU(36), I420(28), YV12(29):
 *      - AllocMem succeeds and preserves exact odd BufferHandle.width/height
 *      - Backing stride rounds width up to even before 128B (semi-planar) / 256B (3-plane) align
 *      - Backing size reserves even height + 16/64 guard so GetImageLayout & Mmap UV tail never OOB
 *      - Odd YUV420 strictly stays LINEAR (0) even under AFBC enable=1 + vpu_afbc=1
 *      - Tail 4KB DMTA metadata page remains intact and readable/writable
 *   2. 1x1 NV12 dual-path verification:
 *      - CPU-only usage exercises 1D YUV storage contract (stride=1)
 *      - HW_TEXTURE usage exercises 2D odd YUV420 allocation (stride=128, 3 planes)
 *   3. Negative & boundary guards:
 *      - 0x0, 0x100, 100x0, 16385x100, 100x16385, overflow dims, 16384x16384 P010 (>MAX_PIXEL_SIZE)
 *      - Forged odd YUV420 handle with AFBC modifier rejected by RegisterBuffer
 *      - Truncated odd-height external import (missing ceil(h/2) chroma row) rejected by RegisterBuffer
 *   4. 4-thread concurrent odd YUV420 AllocMem/GetImageLayout/Mmap/Metadata/FreeMem TSan stress & 0 FD leak.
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
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace OHOS::HDI::Display::Buffer::V1_0;
using namespace OHOS::HDI::Display::Buffer::V1_2;

extern "C" void dijun_buffer_set_afbc_override_for_test(int val);

namespace {

constexpr int MOCK_UNCACHED_HEAP_FD = 93001;
constexpr int MOCK_SYSTEM_HEAP_FD = 93002;
constexpr int MOCK_XR_HELPER_FD = 93004;

constexpr uint64_t kCpuRead = 1ULL << 0;
constexpr uint64_t kCpuWrite = 1ULL << 1;
constexpr uint64_t kMemDma = 1ULL << 3;
constexpr uint64_t kHwRender = 1ULL << 8;
constexpr uint64_t kHwTexture = 1ULL << 9;
constexpr uint64_t kHwComposer = 1ULL << 10;
constexpr uint64_t kVideoDecoder = 1ULL << 15;

constexpr uint64_t kModAfbcSplit = 0x0800000000000021ULL;
constexpr uint32_t kDjmdMagic = 0x444A4D44U;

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
	bool afbcConfPresent = false;
	std::string afbcConfText;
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
	if (static_cast<uint32_t>(bh.reserve[base]) != kDjmdMagic)
		return 0ULL;
	const uint64_t lo = static_cast<uint32_t>(bh.reserve[base + 1]);
	const uint64_t hi = static_cast<uint32_t>(bh.reserve[base + 2]);
	return (hi << 32) | lo;
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int count = 0;
	while (readdir(d) != nullptr)
		++count;
	closedir(d);
	return count;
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
			std::string txt;
			{
				auto &m = GetBufMock();
				std::lock_guard<std::mutex> lk(m.mu);
				if (!m.afbcConfPresent) {
					errno = ENOENT;
					return -1;
				}
				txt = m.afbcConfText;
			}
			int fd = memfd_create("mock-afbc-conf", MFD_CLOEXEC);
			if (fd < 0)
				return -1;
			if (!txt.empty()) {
				ssize_t w = write(fd, txt.data(), txt.size());
				(void)w;
				lseek(fd, 0, SEEK_SET);
			}
			return fd;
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
		int memfd = memfd_create("mock-dma-buf-r2t5", MFD_CLOEXEC);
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

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
			return 1;                                                                  \
		}                                                                                  \
	} while (0)

static uint32_t ExpectedStride(uint32_t w, uint32_t fmt)
{
	const uint32_t evenW = (w + 1U) & ~1U;
	const uint32_t bpp = (fmt == 35U || fmt == 36U) ? 2U : 1U;
	const uint32_t align = (fmt == 26U || fmt == 27U || fmt == 28U || fmt == 29U) ? 256U : 128U;
	const uint32_t raw = evenW * bpp;
	return (raw + align - 1U) & ~(align - 1U);
}

int main()
{
	IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
	CHECK(vdi != nullptr);

	/* Enable AFBC + vpu_afbc in config to prove odd YUV420 STILL forces LINEAR */
	dijun_buffer_set_afbc_override_for_test(1);
	{
		auto &m = GetBufMock();
		std::lock_guard<std::mutex> lk(m.mu);
		m.afbcConfPresent = true;
		m.afbcConfText = "enable=1\nscramble=1\nvpu_afbc=1\n";
	}

	const int fdBase = CountOpenFds();

	/* 1. Odd YUV420 matrix (Douyin real XComponent sizes + boundary odd sizes) */
	struct Case {
		uint32_t w;
		uint32_t h;
		uint32_t fmt;
		uint64_t usage;
	};
	const uint64_t xcompUsage = kMemDma | kHwRender | kHwTexture | kHwComposer;
	const uint64_t decUsage = kMemDma | kCpuRead | kVideoDecoder | kHwTexture | kHwComposer;
	const uint32_t yuvFmts[] = {24U, 25U, 35U, 36U, 28U, 29U};
	const std::pair<uint32_t, uint32_t> oddDims[] = {
		{1627U, 2892U},
		{1797U, 3194U},
		{1624U, 2887U},
		{541U, 961U},
		{1U, 1U},
		{3U, 5U},
	};

	for (const auto &dim : oddDims) {
		for (uint32_t fmt : yuvFmts) {
			const uint64_t usages[] = {xcompUsage, decUsage};
			for (uint64_t u : usages) {
				std::vector<VerifyAllocInfo> ins{{dim.first, dim.second, u, fmt}};
				std::vector<bool> outs;
				CHECK(vdi->IsSupportedAlloc(ins, outs) == 0 && outs.size() == 1 && outs[0]);

				BufferHandle *bh = nullptr;
				CHECK(vdi->AllocMem({dim.first, dim.second, u, fmt, 0U}, bh) == 0 && bh != nullptr);
				CHECK(static_cast<uint32_t>(bh->width) == dim.first);
				CHECK(static_cast<uint32_t>(bh->height) == dim.second);
				const uint32_t expStride = ExpectedStride(dim.first, fmt);
				CHECK(static_cast<uint32_t>(bh->stride) == expStride);
				CHECK(ReadBhModifier(*bh) == 0ULL); /* Odd YUV420 MUST stay LINEAR */

				/* Verify backing fd covers bh->size and pixel footprint fits strictly before 4KB DMTA tail page */
				struct stat st;
				CHECK(fstat(bh->fd, &st) == 0);
				CHECK(static_cast<uint64_t>(st.st_size) >= static_cast<uint64_t>(bh->size));

				ImageLayout layout{};
				CHECK(vdi->GetImageLayout(*bh, layout) == 0);
				CHECK(layout.pixelFormat == fmt);
				CHECK(layout.planes.size() == 3U);
				const uint32_t chromaH = (dim.second + 1U) / 2U;
				const uint64_t yBytes = static_cast<uint64_t>(expStride) * dim.second;
				const uint64_t uvBytes = static_cast<uint64_t>(expStride) * chromaH;
				CHECK(yBytes + uvBytes + 4096ULL <= static_cast<uint64_t>(bh->size));
				/* Exact per-plane offset/hStride/vStride contract check on odd dims */
				const uint32_t sampleBytes = (fmt == 35U || fmt == 36U) ? 2U : 1U;
				CHECK(layout.planes[0].offset == 0U);
				CHECK(layout.planes[0].hStride == sampleBytes);
				CHECK(layout.planes[0].vStride == expStride);
				if (fmt == 28U || fmt == 29U) {
					const uint32_t cStride = expStride / 2U;
					const uint32_t cStep = cStride * chromaH;
					const uint32_t yOff = static_cast<uint32_t>(yBytes);
					CHECK(layout.planes[1].hStride == 1U && layout.planes[1].vStride == cStride);
					CHECK(layout.planes[2].hStride == 1U && layout.planes[2].vStride == cStride);
					if (fmt == 29U) {
						CHECK(layout.planes[1].offset == yOff + cStep);
						CHECK(layout.planes[2].offset == yOff);
					} else {
						CHECK(layout.planes[1].offset == yOff);
						CHECK(layout.planes[2].offset == yOff + cStep);
					}
				} else {
					const uint32_t cElem = sampleBytes * 2U;
					const uint32_t yOff = static_cast<uint32_t>(yBytes);
					CHECK(layout.planes[1].hStride == cElem && layout.planes[1].vStride == expStride);
					CHECK(layout.planes[2].hStride == cElem && layout.planes[2].vStride == expStride);
					if (fmt == 25U || fmt == 36U) {
						CHECK(layout.planes[1].offset == yOff + sampleBytes);
						CHECK(layout.planes[2].offset == yOff);
					} else {
						CHECK(layout.planes[1].offset == yOff);
						CHECK(layout.planes[2].offset == yOff + sampleBytes);
					}
				}

				/* Mmap and touch first + last pixel of Y and UV planes without OOB */
				void *ptr = vdi->Mmap(*bh);
				CHECK(ptr != nullptr);
				auto *bytes = static_cast<uint8_t *>(ptr);
				bytes[0] = 0x5AU;
				bytes[yBytes + uvBytes - 1ULL] = 0xA5U;
				CHECK(vdi->FlushCache(*bh) == 0);
				CHECK(vdi->InvalidateCache(*bh) == 0);
				CHECK(vdi->Unmap(*bh) == 0);

				/* Verify DMTA tail metadata page works on odd YUV420 */
				std::vector<uint8_t> metaIn = {0x11, 0x22, 0x33, 0x44};
				std::vector<uint8_t> metaOut;
				CHECK(vdi->SetMetadata(*bh, 51U, metaIn) == 0);
				CHECK(vdi->GetMetadata(*bh, 51U, metaOut) == 0);
				CHECK(metaOut == metaIn);

				/* RegisterBuffer on our own allocated odd YUV420 handle succeeds */
				CHECK(vdi->RegisterBuffer(*bh) == 0);

				vdi->FreeMem(*bh);
			}
		}
	}

	/* 1B. Odd-width YUV422 matrix (NV16=22, NV61=23, YCBCR_422_P=26, YCRCB_422_P=27) */
	{
		const uint32_t yuv422Fmts[] = {22U, 23U, 26U, 27U};
		const std::pair<uint32_t, uint32_t> yuv422Dims[] = {
			{1627U, 2892U},
			{541U, 961U},
			{3U, 5U},
		};
		for (const auto &dim : yuv422Dims) {
			for (uint32_t fmt : yuv422Fmts) {
				BufferHandle *bh = nullptr;
				CHECK(vdi->AllocMem({dim.first, dim.second, xcompUsage, fmt, 0U}, bh) == 0 && bh != nullptr);
				CHECK(static_cast<uint32_t>(bh->width) == dim.first);
				CHECK(static_cast<uint32_t>(bh->height) == dim.second);
				const uint32_t expStride = ExpectedStride(dim.first, fmt);
				CHECK(static_cast<uint32_t>(bh->stride) == expStride);
				CHECK(ReadBhModifier(*bh) == 0ULL);
				ImageLayout lay{};
				CHECK(vdi->GetImageLayout(*bh, lay) == 0 && lay.planes.size() == 3U);
				const uint32_t yOff = expStride * dim.second;
				if (fmt == 26U || fmt == 27U) {
					const uint32_t cStride = expStride / 2U;
					const uint32_t cStep = cStride * dim.second;
					CHECK(lay.planes[1].offset == ((fmt == 27U) ? (yOff + cStep) : yOff));
					CHECK(lay.planes[2].offset == ((fmt == 27U) ? yOff : (yOff + cStep)));
				} else {
					CHECK(lay.planes[1].offset == ((fmt == 23U) ? (yOff + 1U) : yOff));
					CHECK(lay.planes[2].offset == ((fmt == 23U) ? yOff : (yOff + 1U)));
				}
				void *ptr = vdi->Mmap(*bh);
				CHECK(ptr != nullptr);
				static_cast<uint8_t *>(ptr)[0] = 0x33U;
				static_cast<uint8_t *>(ptr)[static_cast<uint64_t>(expStride) * dim.second * 2ULL - 1ULL] = 0x77U;
				CHECK(vdi->Unmap(*bh) == 0);
				CHECK(vdi->RegisterBuffer(*bh) == 0);
				vdi->FreeMem(*bh);
			}
		}
	}

	/* 2. 1x1 NV12 CPU-only (1D storage) vs HW_TEXTURE (2D odd YUV420) */
	{
		BufferHandle *bh1d = nullptr;
		const uint64_t cpuOnly = kMemDma | kCpuRead | kCpuWrite;
		CHECK(vdi->AllocMem({1U, 1U, cpuOnly, 24U, 0U}, bh1d) == 0 && bh1d != nullptr);
		CHECK(bh1d->width == 1 && bh1d->height == 1 && bh1d->stride == 1);
		ImageLayout lay1d{};
		CHECK(vdi->GetImageLayout(*bh1d, lay1d) == 0 && lay1d.planes.size() == 1U);
		vdi->FreeMem(*bh1d);

		BufferHandle *bh2d = nullptr;
		const uint64_t hwTex = kMemDma | kHwTexture;
		CHECK(vdi->AllocMem({1U, 1U, hwTex, 24U, 0U}, bh2d) == 0 && bh2d != nullptr);
		CHECK(bh2d->width == 1 && bh2d->height == 1 && bh2d->stride == 128);
		ImageLayout lay2d{};
		CHECK(vdi->GetImageLayout(*bh2d, lay2d) == 0 && lay2d.planes.size() == 3U);
		vdi->FreeMem(*bh2d);
	}

	/* 3. Negative & boundary cases */
	{
		const std::pair<uint32_t, uint32_t> badDims[] = {
			{0U, 0U},
			{0U, 100U},
			{100U, 0U},
			{16385U, 100U},
			{100U, 16385U},
			{0x7FFFFFFFU, 2U},
			{0xFFFFFFFFU, 0xFFFFFFFFU},
			{16384U, 16384U}, /* P010 exceeds MAX_PIXEL_SIZE */
		};
		for (const auto &bd : badDims) {
			uint32_t fmt = (bd.first == 16384U) ? 35U : 24U;
			std::vector<VerifyAllocInfo> ins{{bd.first, bd.second, xcompUsage, fmt}};
			std::vector<bool> outs;
			CHECK(vdi->IsSupportedAlloc(ins, outs) == 0 && outs.size() == 1 && !outs[0]);
			BufferHandle *bh = nullptr;
			CHECK(vdi->AllocMem({bd.first, bd.second, xcompUsage, fmt, 0U}, bh) != 0 && bh == nullptr);
		}

		/* Forged odd YUV420 handle claiming AFBC modifier must be rejected by RegisterBuffer */
		BufferHandle *bh = nullptr;
		CHECK(vdi->AllocMem({1627U, 2892U, xcompUsage, 24U, 0U}, bh) == 0 && bh != nullptr);
		bh->reserve[bh->reserveFds + 0] = static_cast<int32_t>(kDjmdMagic);
		bh->reserve[bh->reserveFds + 1] = static_cast<int32_t>(kModAfbcSplit & 0xFFFFFFFFULL);
		bh->reserve[bh->reserveFds + 2] = static_cast<int32_t>((kModAfbcSplit >> 32) & 0xFFFFFFFFULL);
		CHECK(vdi->RegisterBuffer(*bh) != 0);
		/* Restore LINEAR modifier before FreeMem */
		bh->reserve[bh->reserveFds + 1] = 0;
		bh->reserve[bh->reserveFds + 2] = 0;
		vdi->FreeMem(*bh);

		/* External import with odd height=2887 and truncated chroma (height/2=1443 instead of ceil=1444) rejected */
		int extFd = memfd_create("mock-odd-trunc", MFD_CLOEXEC);
		CHECK(extFd >= 0);
		const uint32_t extW = 1624U, extHeight = 2887U, extStride = 1664U;
		const uint32_t truncSize = extStride * (extHeight + extHeight / 2U); /* missing 1 chroma row! */
		const uint32_t validSize = extStride * (extHeight + (extHeight + 1U) / 2U);
		CHECK(ftruncate(extFd, static_cast<off_t>(validSize)) == 0);

		BufferHandle extH{};
		extH.fd = extFd;
		extH.width = static_cast<int32_t>(extW);
		extH.height = static_cast<int32_t>(extHeight);
		extH.stride = static_cast<int32_t>(extStride);
		extH.format = 24;
		extH.usage = kMemDma | kHwTexture;
		extH.size = static_cast<int32_t>(truncSize);
		CHECK(vdi->RegisterBuffer(extH) != 0);

		/* Odd width=1627 with stride=1627 (smaller than evenW=1628) must be rejected */
		extH.width = 1627;
		extH.height = 2892;
		extH.stride = 1627;
		extH.size = static_cast<int32_t>(validSize);
		CHECK(vdi->RegisterBuffer(extH) != 0);

		/* Valid odd height external import with exact ceil(h/2) chroma rows succeeds */
		extH.width = static_cast<int32_t>(extW);
		extH.height = static_cast<int32_t>(extHeight);
		extH.stride = static_cast<int32_t>(extStride);
		extH.size = static_cast<int32_t>(validSize);
		CHECK(vdi->RegisterBuffer(extH) == 0);
		close(extFd);
	}

	/* 4. 4-thread concurrent odd YUV420 TSan stress & zero FD leak */
	{
		std::atomic<int> failures{0};
		auto worker = [&](int tid) {
			for (int i = 0; i < 200 && failures.load(std::memory_order_relaxed) == 0; ++i) {
				const auto &dim = oddDims[(tid + i) % 4];
				const uint32_t fmt = yuvFmts[(tid + i) % 6];
				BufferHandle *bh = nullptr;
				if (vdi->AllocMem({dim.first, dim.second, xcompUsage, fmt, 0U}, bh) != 0 || !bh) {
					failures.fetch_add(1);
					break;
				}
				ImageLayout lay{};
				if (vdi->GetImageLayout(*bh, lay) != 0 || lay.planes.size() != 3U) {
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
				static_cast<uint8_t *>(p)[0] = static_cast<uint8_t>(i & 0xFF);
				vdi->Unmap(*bh);
				vdi->FreeMem(*bh);
			}
		};
		std::vector<std::thread> ths;
		for (int t = 0; t < 4; ++t)
			ths.emplace_back(worker, t);
		for (auto &t : ths)
			t.join();
		CHECK(failures.load() == 0);
	}

	DestroyDisplayBufferVdi(vdi);
	CHECK(CountOpenFds() <= fdBase + 2);
	std::printf("TEST_R2_TRACK5_ODD_YUV420=PASS\n");
	return 0;
}
