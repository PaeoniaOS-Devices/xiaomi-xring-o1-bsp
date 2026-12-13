/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Track 1 Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan):
 *   1. OS4 mapper.xring.so stride alignment:
 *      - RGB_888 (13) -> LCM(64, 3) = 192B (64px) integer stride (BUF-BUG-01)
 *      - RGB 1/2/4/8 Bpp (ALPHA_8=10, RGB_565=3, RGBA_8888=12, RGBA_FP16=39) -> 64B
 *      - YUV Semi-Planar (NV12=24, NV21=25, P010=35/36, 422_SP=22/23) -> 128B (BUF-BUG-02)
 *      - YUV Planar 3-Plane (I420=28, YV12=29) -> 256B (U/V = 128B) (BUF-BUG-02, 03)
 *   2. Non-colliding legacy Android pixel format normalization (BUF-BUG-03, 04, 05):
 *      - 1 -> 12 (RGBA_8888), 2 -> 11 (RGBX_8888), 4 -> 3 (RGB_565),
 *        43 -> 34 (RGBA_1010102), 54 -> 35 (YCBCR_P010), 0x32315659 -> 29 (YV12),
 *        ALPHA_8 (10), BLOB (38), while preserving OHOS 3 (RGB_565) & 35 (YCBCR_P010)
 *   3. Cross-Track Contract #1 (with w49b-t2):
 *      - When usage has USE_VIDEO_DECODER (1ULL << 15), underlying DMA-BUF capacity
 *        before 4KB DMTA tail page >= align(height, 64) * stride * 3 / 2 (1080p->1088, 2160p->2176)
 *        while logical BufferHandle.size / compact uv_off = stride * height stays intact!
 *   4. Cross-Track Contract #2 (CAM-HDR-03 with w49b-t2):
 *      - SynthesizeDefaultMetadata on P010 (35/36) synthesizes CM_BT2020_HLG_LIMIT:
 *        ATTRKEY_COLORSPACE_INFO (1) -> {primaries=9, transfunc=5, matrix=9, range=2}
 *        ATTRKEY_HDR_METADATA_TYPE (2) -> 0x00440504 (CM_VIDEO_HLG)
 *   5. 8-thread concurrent AllocMem/SetMetadata/GetMetadata/Mmap/FreeMem TSan stress & zero FD leak.
 */
#include "idisplay_buffer_vdi.h"
#include "mock_state.h"

#include <atomic>
#include <cerrno>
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
#include <mutex>
#include <pthread.h>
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

constexpr int MOCK_UNCACHED_HEAP_FD = 91001;
constexpr int MOCK_SYSTEM_HEAP_FD = 91002;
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
		int memfd = memfd_create("mock-dma-buf-w49b", MFD_CLOEXEC);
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

constexpr uint64_t kUsageCpuRead   = (1ULL << 0);
constexpr uint64_t kUsageCpuWrite  = (1ULL << 1);
constexpr uint64_t kUsageMemDma    = (1ULL << 3);
constexpr uint64_t kUsageVideoDec  = (1ULL << 15);

void *ConcurrentBufferStress(void *arg)
{
	const int tid = static_cast<int>(reinterpret_cast<intptr_t>(arg));
	IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
	if (vdi == nullptr)
		return nullptr;

	const int fmts[6] = {13, 10, 24, 29, 35, 38};
	for (int i = 0; i < 40; i++) {
		const int fmt = fmts[(tid + i) % 6];
		AllocInfo info{};
		info.width = (fmt == 38) ? 65536u : (fmt == 13 ? 100u + static_cast<uint32_t>(i * 2) : 720u);
		info.height = (fmt == 38) ? 1u : 534u;
		info.usage = kUsageMemDma | kUsageCpuRead | kUsageCpuWrite |
			((fmt == 24 || fmt == 35) ? kUsageVideoDec : 0ULL);
		info.format = fmt;

		BufferHandle *bh = nullptr;
		if (vdi->AllocMem(info, bh) == 0 && bh != nullptr) {
			std::vector<uint8_t> cs;
			(void)vdi->GetMetadata(*bh, 1u, cs);
			void *va = vdi->Mmap(*bh);
			if (va != nullptr) {
				std::memset(va, 0x2A, 64u);
				(void)vdi->FlushCache(*bh);
				(void)vdi->Unmap(*bh);
			}
			vdi->FreeMem(*bh);
		}
	}
	DestroyDisplayBufferVdi(vdi);
	return nullptr;
}

} // namespace

int main()
{
	mock_reset();
	const int fdBase = CountOpenFds();

	IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
	check(vdi != nullptr, "CreateDisplayBufferVdi non-null");
	if (vdi == nullptr)
		return 1;

	/* 1. BUF-BUG-01: PIXEL_FMT_RGB_888 (13) -> 192B (64px) stride alignment */
	{
		const uint32_t testWidths[4] = {1u, 64u, 100u, 1080u};
		const int32_t expStrides[4] = {192, 192, 384, 3264};
		for (int k = 0; k < 4; k++) {
			AllocInfo info{testWidths[k], 100u, kUsageMemDma | kUsageCpuRead, 13, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "AllocMem RGB_888(13) ok");
			if (bh != nullptr) {
				check(bh->format == 13 && bh->stride == expStrides[k] &&
				      (bh->stride % 192) == 0 && (bh->stride % 3) == 0,
				      "RGB_888(13) stride strictly 192B (LCM(64,3)) & integer pixels");
				vdi->FreeMem(*bh);
			}
		}
	}

	/* 2. BUF-BUG-02: YUV Semi-Planar 128B & Planar 256B alignment */
	{
		/* 720x1280 portrait NV12(24) & NV21(25): 720 -> align(720, 128) = 768 */
		for (uint32_t fmt : {24u, 25u}) {
			AllocInfo info{720u, 1280u, kUsageMemDma | kUsageCpuRead, fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "AllocMem portrait 720x1280 YUV SP ok");
			if (bh != nullptr) {
				check(bh->stride == 768 && (bh->stride % 128) == 0,
				      "Portrait 720x1280 NV12/NV21 stride aligned to 128B (768)");
				vdi->FreeMem(*bh);
			}
		}
		/* 1080x1920 portrait P010(35 & 36): 1080*2 = 2160 -> align(2160, 128) = 2176 */
		for (uint32_t fmt : {35u, 36u}) {
			AllocInfo info{1080u, 1920u, kUsageMemDma | kUsageCpuRead, fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "AllocMem portrait 1080x1920 P010 ok");
			if (bh != nullptr) {
				check(bh->stride == 2176 && (bh->stride % 128) == 0,
				      "Portrait 1080x1920 P010 stride aligned to 128B (2176)");
				vdi->FreeMem(*bh);
			}
		}
		/* Planar I420(28) & YV12(29): 720 -> align(720, 256) = 768 so U/V = 384 (% 128 == 0) */
		for (uint32_t fmt : {28u, 29u}) {
			AllocInfo info{720u, 1280u, kUsageMemDma | kUsageCpuRead, fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "AllocMem 720x1280 I420/YV12 ok");
			if (bh != nullptr) {
				ImageLayout layout{};
				check(bh->stride == 768 && (bh->stride % 256) == 0 &&
				      ((bh->stride / 2) % 128) == 0,
				      "Planar I420/YV12 Y-stride 256B & U/V-stride 128B aligned");
				check(vdi->GetImageLayout(*bh, layout) == 0 && layout.planes.size() == 3u,
				      "Planar I420/YV12 GetImageLayout returns 3 planes");
				vdi->FreeMem(*bh);
			}
		}
	}

	/* 3. BUF-BUG-03, 04, 05: Non-colliding legacy formats + ALPHA_8(10) + BLOB(38) */
	{
		struct LegacyCase {
			uint32_t inFmt;
			int expFmt;
			uint32_t w;
			uint32_t h;
			int32_t expMinBpp;
		};
		const LegacyCase cases[] = {
			{1u, 12, 100u, 64u, 4},           /* HAL RGBA_8888 -> OHOS 12 */
			{2u, 11, 100u, 64u, 4},           /* HAL RGBX_8888 -> OHOS 11 */
			{4u, 3, 100u, 64u, 2},            /* HAL RGB_565 -> OHOS 3 */
			{3u, 3, 100u, 64u, 2},            /* OHOS RGB_565(3) preserved as 2Bpp (not collided!) */
			{43u, 34, 100u, 64u, 4},          /* HAL RGBA_1010102 -> OHOS 34 */
			{54u, 35, 128u, 64u, 2},          /* HAL YCBCR_P010 -> OHOS 35 */
			{0x32315659u, 29, 128u, 64u, 1},  /* HAL YV12 -> OHOS 29 */
			{10u, 10, 100u, 64u, 1},          /* OHOS ALPHA_8(10) 1Bpp 64B aligned */
			{38u, 38, 131072u, 1u, 1},        /* OHOS BLOB(38) 1D payload */
		};
		for (const auto &c : cases) {
			AllocInfo info{c.w, c.h, kUsageMemDma | kUsageCpuRead, c.inFmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "Legacy/ALPHA8/BLOB AllocMem ok");
			if (bh != nullptr) {
				check(bh->format == c.expFmt &&
				      bh->stride >= static_cast<int32_t>(c.w) * c.expMinBpp &&
				      (bh->stride % 64) == 0,
				      "Normalized format & >=64B stride verified");
				vdi->FreeMem(*bh);
			}
		}
	}

	/* 4. Cross-Track Contract #1: USE_VIDEO_DECODER align(h, 64) capacity before DMTA tail page */
	{
		struct VpuCase {
			uint32_t w;
			uint32_t h;
			uint32_t h64;
			uint32_t fmt;
			int bppLuma;
		};
		const VpuCase vcases[] = {
			{1920u, 1080u, 1088u, 24u, 1}, /* 1080p NV12 -> align(1080,64)=1088 */
			{1280u, 534u,  576u,  24u, 1}, /* 1280x534 NV12 -> align(534,64)=576 */
			{3840u, 2160u, 2176u, 35u, 2}, /* 4K P010 -> align(2160,64)=2176 */
			{1920u, 1080u, 1088u, 35u, 2}, /* 1080p P010 -> align(1080,64)=1088 */
		};
		for (const auto &vc : vcases) {
			AllocInfo info{vc.w, vc.h, kUsageMemDma | kUsageCpuWrite | kUsageVideoDec, vc.fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "USE_VIDEO_DECODER YUV AllocMem ok");
			if (bh != nullptr) {
				struct stat st{};
				check(fstat(bh->fd, &st) == 0 && st.st_size >= 8192, "fstat underlying DMA-BUF ok");
				const uint64_t usableBeforeDmta = static_cast<uint64_t>(st.st_size) - 4096ULL;
				const uint64_t reqVpu64 = static_cast<uint64_t>(bh->stride) *
					static_cast<uint64_t>(vc.h64) * 3ULL / 2ULL;
				check(usableBeforeDmta >= reqVpu64,
				      "Underlying DMA-BUF capacity before 4KB DMTA >= align(h,64)*stride*3/2");

				/* Compact layout preserved: uv_off == stride * height */
				ImageLayout layout{};
				check(vdi->GetImageLayout(*bh, layout) == 0 && layout.planes.size() >= 2u &&
				      layout.planes[1].offset == static_cast<uint64_t>(bh->stride) * vc.h,
				      "Compact uv_off == stride * height preserved for zero-copy consumers");

				/* Simulate VC8000D writing up to reqVpu64 - 1 and verify DMTA magic & stored metadata survive! */
				const std::vector<uint8_t> sentinelMeta = {0xDEu, 0xADu, 0xBEu, 0xEFu, 0x42u, 0x99u};
				check(vdi->SetMetadata(*bh, 100u, sentinelMeta) == 0,
				      "Write explicit sentinel metadata into 4KB DMTA tail page");
				std::vector<uint8_t> metaBefore;
				check(vdi->GetMetadata(*bh, 100u, metaBefore) == 0 && metaBefore == sentinelMeta,
				      "DMTA tail metadata readable before VPU 64-row write");
				uint8_t zeroPage[256];
				std::memset(zeroPage, 0xA5, sizeof(zeroPage));
				check(::pwrite(bh->fd, zeroPage, sizeof(zeroPage),
					       static_cast<off_t>(reqVpu64 - sizeof(zeroPage))) ==
				      static_cast<ssize_t>(sizeof(zeroPage)),
				      "Simulated VC8000D write up to align(h,64)*stride*3/2 succeeds");
				std::vector<uint8_t> metaAfter;
				check(vdi->GetMetadata(*bh, 100u, metaAfter) == 0 && metaAfter == sentinelMeta,
				      "4KB DMTA tail page completely intact after VC8000D 64-aligned write");
				vdi->FreeMem(*bh);
			}
		}
	}

	/* 5. Cross-Track Contract #2 (CAM-HDR-03): P010 default CM_BT2020_HLG_LIMIT synthesis */
	{
		for (uint32_t fmt : {35u, 36u, 54u}) {
			AllocInfo info{3840u, 2160u, kUsageMemDma | kUsageCpuRead, fmt, 0u};
			BufferHandle *bh = nullptr;
			check(vdi->AllocMem(info, bh) == 0 && bh != nullptr, "P010 AllocMem for HDR metadata check");
			if (bh != nullptr) {
				std::vector<uint8_t> cs;
				std::vector<uint8_t> hdrType;
				uint32_t csWords[4] = {0u, 0u, 0u, 0u};
				check(vdi->GetMetadata(*bh, 1u, cs) == 0 && cs.size() == 16u,
				      "P010 default ATTRKEY_COLORSPACE_INFO size == 16B (4x uint32_t)");
				if (cs.size() == 16u)
					std::memcpy(csWords, cs.data(), 16u);
				check(csWords[0] == 9u && csWords[1] == 5u &&
				      csWords[2] == 9u && csWords[3] == 2u,
				      "P010 default ATTRKEY_COLORSPACE_INFO == {9,5,9,2} (CM_BT2020_HLG_LIMIT)");
				uint32_t ht = 0u;
				check(vdi->GetMetadata(*bh, 2u, hdrType) == 0 && hdrType.size() == 4u,
				      "P010 default ATTRKEY_HDR_METADATA_TYPE size == 4");
				if (hdrType.size() == 4u)
					std::memcpy(&ht, hdrType.data(), 4u);
				check(ht == 0x00440504u,
				      "P010 default ATTRKEY_HDR_METADATA_TYPE == 0x00440504 (CM_VIDEO_HLG)");
				vdi->FreeMem(*bh);
			}
		}
	}

	/* 5b. #04.2 / #04.5: VIDEO_ENCODER|HW_RENDER|HW_COMPOSER under AFBC override forces LINEAR + single 4K DMTA tail */
	{
		constexpr uint64_t kUsageHwRender = (1ULL << 8);
		constexpr uint64_t kUsageHwComp   = (1ULL << 10);
		constexpr uint64_t kUsageProt     = (1ULL << 11);
		constexpr uint64_t kUsageVideoEnc = (1ULL << 14);
		dijun_buffer_set_afbc_override_for_test(1);
		AllocInfo info{1920u, 1080u, kUsageMemDma | kUsageHwRender | kUsageHwComp | kUsageVideoEnc, 12u, 0u};
		BufferHandle *bh = nullptr;
		check(vdi->AllocMem(info, bh) == 0 && bh != nullptr,
		      "DMTA suite: VIDEO_ENCODER|HW_RENDER|HW_COMPOSER AllocMem ok");
		if (bh != nullptr) {
			uint64_t mod = 0ULL;
			if (bh->reserveInts >= 3u && static_cast<uint32_t>(bh->reserve[bh->reserveFds]) == 0x444A4D44u) {
				mod = static_cast<uint64_t>(static_cast<uint32_t>(bh->reserve[bh->reserveFds + 1u])) |
				      (static_cast<uint64_t>(static_cast<uint32_t>(bh->reserve[bh->reserveFds + 2u])) << 32u);
			}
			check(mod == 0ULL, "DMTA suite: VIDEO_ENCODER|HW_RENDER|HW_COMPOSER modifier == 0x0");
			const uint64_t expectLinSz = static_cast<uint64_t>(bh->stride) * 1080ULL + 4096ULL;
			check(static_cast<uint64_t>(bh->size) == ((expectLinSz + 4095ULL) & ~4095ULL),
			      "DMTA suite: linear VIDEO_ENCODER has single 4K DMTA tail page (no dummy AFBC page)");
			const std::vector<uint8_t> tag = {0x01u, 0x00u, 0x00u, 0x00u};
			std::vector<uint8_t> got;
			check(vdi->SetMetadata(*bh, 6u, tag) == 0 && vdi->GetMetadata(*bh, 6u, got) == 0 && got == tag,
			      "DMTA suite: VIDEO_ENCODER metadata round-trip intact");
			vdi->FreeMem(*bh);
		}
		BufferHandle *bhProt = nullptr;
		check(vdi->AllocMem({1920u, 1080u, kUsageMemDma | kUsageVideoEnc | kUsageProt, 12u, 0u}, bhProt) == -5 &&
		      bhProt == nullptr,
		      "DMTA suite: USE_PROTECTED | USE_VIDEO_ENCODER Fail-Closed (-5)");
		dijun_buffer_set_afbc_override_for_test(-1);
	}

	/* 6. 8-thread TSan concurrency & strict zero FD leak */
	{
		pthread_t th[8];
		for (int i = 0; i < 8; i++) {
			pthread_create(&th[i], nullptr, ConcurrentBufferStress,
				       reinterpret_cast<void *>(static_cast<intptr_t>(i)));
		}
		for (int i = 0; i < 8; i++)
			pthread_join(th[i], nullptr);
	}

	DestroyDisplayBufferVdi(vdi);
	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "test_w49b_t1_buffer_dmta zero FD leak (fdEnd == fdBase)");

	std::printf("PASS: test_w49b_t1_buffer_dmta checks=%d fails=%d fd_delta=%d\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdBase);
	return g_fails.load() == 0 ? 0 : 1;
}
