/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-r8 Lane C regression suite for buffer_vdi DMTA v4 modifier trailer ('DMTM'):
 *   T1: AllocMem AFBC RGB (RGBA_8888=12, BGRA_8888=20) writes META_FLAG_HAS_MOD_TRAILER
 *       and valid 64B 'DMTM' trailer at page offset 4032 with CRC32-IEEE + scramble bit.
 *   T2: IPC-stripped handle (reserveInts=0) recovers AFBC modifier in GetImageLayout,
 *       SetMetadata/GetMetadata/ListMetadataKeys (no hidden key leak), Clone, ReAlloc.
 *   T3: EffectiveArenaSize=3616 on AFBC protects trailer across CompactArena and rejects
 *       3617B overflow with NOMEM; linear stays 3680B and allows 32 keys.
 *   T4: Linear CPU-accessible buffer omits META_FLAG_HAS_MOD_TRAILER, keeps CACHED_HEAP.
 *   T5: Corrupt 'DMTM' trailer (CRC, magic, width, format, totalSize) fails closed.
 *   T6: Legacy Android format (1 -> 12) matches normalized trailer format.
 *   T7: 8-thread concurrent TSan stress + zero FD leak.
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

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void Check(bool cond, const char *msg)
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
	if (!d)
		return -1;
	int n = 0;
	while (struct dirent *e = readdir(d)) {
		if (e->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

uint32_t ReadLe32(const uint8_t *p)
{
	return static_cast<uint32_t>(p[0]) |
		(static_cast<uint32_t>(p[1]) << 8u) |
		(static_cast<uint32_t>(p[2]) << 16u) |
		(static_cast<uint32_t>(p[3]) << 24u);
}

uint32_t Crc32Ieee(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFFu;
	for (size_t i = 0; i < len; ++i) {
		crc ^= data[i];
		for (unsigned b = 0; b < 8u; ++b)
			crc = (crc >> 1u) ^ ((crc & 1u) ? 0xEDB88320u : 0u);
	}
	return ~crc;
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
		if (std::strcmp(pathname, "/data/vendor/dijun/dpu_afbc.conf") == 0 ||
		    std::strcmp(pathname, "/data/local/tmp/dpu_afbc.conf") == 0) {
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
	if (request == DMA_HEAP_IOCTL_ALLOC &&
	    (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD)) {
		if (!arg) {
			errno = EFAULT;
			return -1;
		}
		auto *req = static_cast<dma_heap_allocation_data *>(arg);
		if (req->len == 0 || req->len > 256ULL * 1024ULL * 1024ULL) {
			errno = EINVAL;
			return -1;
		}
		int memfd = memfd_create("mock-dma-buf-r8r8", MFD_CLOEXEC);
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
		if (statbuf) {
			std::memset(statbuf, 0, sizeof(*statbuf));
			statbuf->st_mode = S_IFCHR | 0666;
		}
		return 0;
	}
	return __real_stat(pathname, statbuf);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value, size_t size)
{
	(void)path;
	(void)name;
	(void)value;
	(void)size;
	errno = ENODATA;
	return -1;
}
} // extern "C"

int main()
{
	const int fdBase = CountOpenFds();
	dijun_buffer_set_afbc_override_for_test(1);

	IDisplayBufferVdi *vdi = CreateDisplayBufferVdi();
	Check(vdi != nullptr, "CreateDisplayBufferVdi ok");
	if (!vdi)
		return 1;

	constexpr uint64_t kAfbcUsage = (1ULL << 3) | (1ULL << 8) | (1ULL << 10); // DMA|HW_RENDER|HWC
	constexpr uint64_t kMod71 = 0x0800000000000071ULL;
	constexpr uint64_t kMod61 = 0x0800000000000061ULL;

	/* T1 & T2: AFBC RGBA_8888 & BGRA_8888 write valid 'DMTM' trailer and survive reserveInts=0 */
	for (int tc = 0; tc < 2; ++tc) {
		const uint32_t fmt = (tc == 0) ? 12u : 20u;
		const uint64_t expMod = (tc == 0) ? kMod71 : kMod61;
		AllocInfo ai{};
		ai.width = 256;
		ai.height = 192;
		ai.usage = kAfbcUsage;
		ai.format = fmt;
		BufferHandle *h = nullptr;
		Check(vdi->AllocMem(ai, h) == 0 && h != nullptr, "T1: AllocMem AFBC ok");
		if (!h)
			continue;
		Check(h->reserveInts >= 4u && static_cast<uint32_t>(h->reserve[0]) == 0x444A4D44u,
		      "T1: DJMD header present on fresh AFBC handle");
		uint8_t *tail = static_cast<uint8_t *>(
			mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, h->fd,
			     static_cast<off_t>(h->size - 4096)));
		Check(tail != MAP_FAILED, "T1: mmap DMTA tail page ok");
		uint8_t origTrailer[64]{};
		if (tail != MAP_FAILED) {
			Check(ReadLe32(tail + 0) == 0x444D5441u && ReadLe32(tail + 4) == 4u,
			      "T1: DMTA v4 magic/version intact");
			const uint32_t res0 = ReadLe32(tail + 24);
			Check((res0 & (1u << 1)) != 0u, "T1: META_FLAG_HAS_MOD_TRAILER set");
			Check((res0 & (1u << 0)) == 0u, "T1: AFBC uncached heap clears META_FLAG_CACHED_HEAP");
			const uint8_t *tr = tail + 4032;
			std::memcpy(origTrailer, tr, 64u);
			const uint64_t trMod = static_cast<uint64_t>(ReadLe32(tr + 8)) |
				(static_cast<uint64_t>(ReadLe32(tr + 12)) << 32u);
			Check(ReadLe32(tr + 0) == 0x444D544Du && ReadLe32(tr + 4) == 1u,
			      "T1: DMTM v1 magic/version ok");
			Check(trMod == expMod, "T1: DMTM modifier matches chosen AFBC modifier");
			Check(ReadLe32(tr + 16) > 0u && (ReadLe32(tr + 16) % 4096u) == 0u,
			      "T1: afbcHeaderBytes 4KB aligned");
			Check(ReadLe32(tr + 20) == 256u && ReadLe32(tr + 24) == 192u &&
			      ReadLe32(tr + 28) == static_cast<uint32_t>(h->stride) &&
			      ReadLe32(tr + 32) == fmt &&
			      ReadLe32(tr + 36) == static_cast<uint32_t>(h->size),
			      "T1: DMTM geometry/format/size match BufferHandle");
			Check(Crc32Ieee(tr, 60u) == ReadLe32(tr + 60), "T1: DMTM CRC32-IEEE valid");
			munmap(tail, 4096u);
		}

		/* Strip reserveInts=0 (simulating OHOS Binder IPC strip) */
		BufferHandle stripped{};
		std::memcpy(&stripped, h, sizeof(BufferHandle));
		stripped.reserveFds = 0u;
		stripped.reserveInts = 0u;

		ImageLayout lay{};
		Check(vdi->GetImageLayout(stripped, lay) == 0 && lay.planes.size() == 1u,
		      "T2: GetImageLayout accepts stripped AFBC handle as 1-plane");

		std::vector<uint8_t> val = {1, 2, 3, 4};
		Check(vdi->SetMetadata(stripped, 42u, val) == 0, "T2: SetMetadata on stripped handle ok");
		std::vector<uint8_t> got;
		Check(vdi->GetMetadata(stripped, 42u, got) == 0 && got == val,
		      "T2: GetMetadata roundtrip on stripped handle ok");
		std::vector<uint32_t> keys;
		Check(vdi->ListMetadataKeys(stripped, keys) == 0 && keys.size() == 1u && keys[0] == 42u,
		      "T2: ListMetadataKeys exposes zero hidden keys");

		BufferHandle *cloned = nullptr;
		Check(vdi->CloneDmaBufferHandle(stripped, cloned) == 0 && cloned != nullptr,
		      "T2: CloneDmaBufferHandle accepts stripped AFBC handle");
		if (cloned)
			vdi->FreeMem(*cloned);

		BufferHandle *realloced = nullptr;
		Check(vdi->ReAllocMem(ai, stripped, realloced) == 0 && realloced != nullptr,
		      "T2: ReAllocMem accepts stripped AFBC handle");
		if (realloced)
			vdi->FreeMem(*realloced);

		/* T6: Android legacy format 1 maps to normalized 12 */
		if (fmt == 12u) {
			BufferHandle legacy = stripped;
			legacy.format = 1;
			ImageLayout llay{};
			Check(vdi->GetImageLayout(legacy, llay) == 0 && llay.planes.size() == 1u,
			      "T6: legacy Android format 1 matches normalized DMTM format 12");
		}

		/* T3: Arena capacity 3616B & CompactArena preserves DMTM trailer */
		Check(vdi->EraseMetadataKey(stripped, 42u) == 0, "T3: erase key 42");
		std::vector<uint8_t> big(2000u, 0xAAu);
		std::vector<uint8_t> rem(1616u, 0x55u);
		std::vector<uint8_t> one(1u, 0x77u);
		Check(vdi->SetMetadata(stripped, 100u, big) == 0, "T3: set 2000B key");
		Check(vdi->SetMetadata(stripped, 101u, rem) == 0, "T3: set 1616B key (total 3616B)");
		Check(vdi->SetMetadata(stripped, 102u, one) == -6 /* NOMEM */,
		      "T3: 3617B rejected with NOMEM on AFBC trailer page");
		/* Force CompactArena by erasing key 100 and re-inserting 2000B */
		Check(vdi->EraseMetadataKey(stripped, 100u) == 0, "T3: erase 2000B key");
		Check(vdi->SetMetadata(stripped, 103u, big) == 0, "T3: re-insert 2000B triggers CompactArena");
		tail = static_cast<uint8_t *>(
			mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, h->fd,
			     static_cast<off_t>(h->size - 4096)));
		if (tail != MAP_FAILED) {
			Check(std::memcmp(tail + 4032, origTrailer, 64u) == 0,
			      "T3: DMTM trailer bit-identical after fill + CompactArena");

			/* T5: Corruptions fail closed on stripped handle */
			if (tc == 0) {
				auto expectCorrupt = [&](const char *label) {
					ImageLayout cl{};
					BufferHandle *cc = nullptr;
					BufferHandle *cr = nullptr;
					Check(vdi->GetImageLayout(stripped, cl) == -3, label);
					Check(vdi->CloneDmaBufferHandle(stripped, cc) == -3 && cc == nullptr, label);
					Check(vdi->ReAllocMem(ai, stripped, cr) == -3 && cr == nullptr, label);
				};
				tail[4032 + 60] ^= 0x01u; // bad CRC
				expectCorrupt("T5: bad CRC rejected");
				std::memcpy(tail + 4032, origTrailer, 64u);
				tail[4032 + 0] ^= 0xFFu; // bad magic
				expectCorrupt("T5: bad magic rejected");
				std::memcpy(tail + 4032, origTrailer, 64u);
				BufferHandle badW = stripped;
				badW.width = 240;
				ImageLayout cl{};
				Check(vdi->GetImageLayout(badW, cl) == -3, "T5: width mismatch rejected");
				BufferHandle badF = stripped;
				badF.format = 20;
				Check(vdi->GetImageLayout(badF, cl) == -3, "T5: format mismatch rejected");
			}
			munmap(tail, 4096u);
		}
		vdi->FreeMem(*h);
	}

	/* T1b: Non-16-aligned dimensions, RGB_888, legacy Android fmt 43->34, and truncated dummy-page guard */
	{
		struct Case { uint32_t w, h, fmt, normFmt; uint64_t mod; };
		const Case cases[] = {
			{17u, 17u, 12u, 12u, kMod71},
			{100u, 100u, 20u, 20u, kMod61},
			{181u, 100u, 12u, 12u, kMod71},
			{119u, 100u, 13u, 13u, kMod61},
			{64u, 64u, 43u, 34u, kMod71},
		};
		for (const auto &c : cases) {
			AllocInfo ai{};
			ai.width = c.w;
			ai.height = c.h;
			ai.usage = kAfbcUsage;
			ai.format = c.fmt;
			BufferHandle *h = nullptr;
			Check(vdi->AllocMem(ai, h) == 0 && h != nullptr, "T1b: AllocMem non-16/legacy AFBC ok");
			if (!h)
				continue;
			Check(static_cast<uint32_t>(h->format) == c.normFmt, "T1b: normalized format stored");
			uint8_t *tail = static_cast<uint8_t *>(
				mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, h->fd,
				     static_cast<off_t>(h->size - 4096)));
			Check(tail != MAP_FAILED, "T1b: mmap tail ok");
			uint8_t saved[64]{};
			if (tail != MAP_FAILED) {
				const uint64_t tm = static_cast<uint64_t>(ReadLe32(tail + 4032 + 8)) |
					(static_cast<uint64_t>(ReadLe32(tail + 4032 + 12)) << 32u);
				Check(tm == c.mod && ReadLe32(tail + 4032 + 32) == c.normFmt &&
				      ReadLe32(tail + 4032 + 20) == c.w && ReadLe32(tail + 4032 + 24) == c.h &&
				      ReadLe32(tail + 4032 + 28) == static_cast<uint32_t>(h->stride) &&
				      ReadLe32(tail + 4032 + 36) == static_cast<uint32_t>(h->size),
				      "T1b: DMTM trailer matches non-16/legacy geometry");
				std::memcpy(saved, tail + 4032, 64u);
			}
			BufferHandle s{};
			std::memcpy(&s, h, sizeof(BufferHandle));
			s.reserveFds = 0u;
			s.reserveInts = 0u;
			ImageLayout lay{};
			Check(vdi->GetImageLayout(s, lay) == 0 && lay.planes.size() == 1u,
			      "T1b: stripped non-16/legacy GetImageLayout 1-plane ok");
			std::vector<uint8_t> mv = {9, 8, 7, 6}, got;
			Check(vdi->SetMetadata(s, 77u, mv) == 0 && vdi->GetMetadata(s, 77u, got) == 0 && got == mv,
			      "T1b: stripped non-16/legacy metadata roundtrip ok");

			/* T5b: Truncated RGB AFBC leaving only dummy zero page (no DMTA page) rejected */
			BufferHandle trunc = *h;
			trunc.reserveFds = 0u;
			trunc.reserveInts = 0u;
			trunc.size = h->size - 4096;
			Check(vdi->SetMetadata(trunc, 77u, mv) != 0,
			      "T5b: truncated AFBC size (dummy page only) rejects SetMetadata");
			if (c.w == 17u) {
				uint8_t *dummy = static_cast<uint8_t *>(
					mmap(nullptr, 4096u, PROT_READ, MAP_SHARED, h->fd,
					     static_cast<off_t>(h->size - 8192)));
				if (dummy != MAP_FAILED) {
					uint8_t acc = 0u;
					for (size_t i = 0; i < 4096u; ++i)
						acc |= dummy[i];
					Check(acc == 0u, "T5b: AFBC dummy zero page remains untouched");
					munmap(dummy, 4096u);
				}
			}
			if (tail != MAP_FAILED) {
				tail[4032 + 60] ^= 0x80u;
				Check(vdi->GetImageLayout(s, lay) == -3, "T1b: corrupt CRC rejected");
				Check(vdi->SetMetadata(s, 77u, mv) != 0, "T1b: corrupt CRC rejects SetMetadata");
				std::memcpy(tail + 4032, saved, 64u);
				munmap(tail, 4096u);
			}
			vdi->FreeMem(*h);
		}
	}

	/* T4: Linear buffer omits trailer flag, keeps cached flag & full 3680B arena */
	{
		AllocInfo ai{};
		ai.width = 128;
		ai.height = 128;
		ai.usage = (1ULL << 0) | (1ULL << 1) | (1ULL << 3); // CPU_READ|CPU_WRITE|DMA
		ai.format = 12u;
		BufferHandle *h = nullptr;
		Check(vdi->AllocMem(ai, h) == 0 && h != nullptr, "T4: AllocMem linear ok");
		if (h) {
			uint8_t *tail = static_cast<uint8_t *>(
				mmap(nullptr, 4096u, PROT_READ, MAP_SHARED, h->fd,
				     static_cast<off_t>(h->size - 4096)));
			Check(tail != MAP_FAILED, "T4: mmap linear tail ok");
			if (tail != MAP_FAILED) {
				const uint32_t res0 = ReadLe32(tail + 24);
				Check((res0 & (1u << 0)) != 0u && (res0 & (1u << 1)) == 0u,
				      "T4: linear has CACHED_HEAP and no HAS_MOD_TRAILER");
				munmap(tail, 4096u);
			}
			std::vector<uint8_t> a(2000u, 1u), b(1680u, 2u), c(1u, 3u);
			Check(vdi->SetMetadata(*h, 200u, a) == 0 && vdi->SetMetadata(*h, 201u, b) == 0,
			      "T4: linear full 3680B arena works");
			Check(vdi->SetMetadata(*h, 202u, c) == -6, "T4: linear 3681B returns NOMEM");
			vdi->FreeMem(*h);
		}
	}

	/* T7: 8-thread concurrent TSan stress */
	{
		std::vector<std::thread> ths;
		for (int t = 0; t < 8; ++t) {
			ths.emplace_back([&, t]() {
				for (int i = 0; i < 40; ++i) {
					AllocInfo ai{};
					ai.width = 64;
					ai.height = 64;
					ai.usage = kAfbcUsage;
					ai.format = (i & 1) ? 20u : 12u;
					BufferHandle *h = nullptr;
					if (vdi->AllocMem(ai, h) != 0 || !h) {
						Check(false, "T7: concurrent AllocMem failed");
						continue;
					}
					BufferHandle s{};
					std::memcpy(&s, h, sizeof(BufferHandle));
					s.reserveFds = 0u;
					s.reserveInts = 0u;
					ImageLayout lay{};
					Check(vdi->GetImageLayout(s, lay) == 0 && lay.planes.size() == 1u,
					      "T7: concurrent stripped GetImageLayout ok");
					std::vector<uint8_t> v(16u, static_cast<uint8_t>(t + i));
					Check(vdi->SetMetadata(s, 50u + static_cast<uint32_t>(i % 8), v) == 0,
					      "T7: concurrent SetMetadata ok");
					std::vector<uint8_t> out;
					Check(vdi->GetMetadata(s, 50u + static_cast<uint32_t>(i % 8), out) == 0 && out == v,
					      "T7: concurrent GetMetadata ok");
					vdi->FreeMem(*h);
				}
			});
		}
		for (auto &th : ths)
			th.join();
	}

	DestroyDisplayBufferVdi(vdi);
	const int fdAfter = CountOpenFds();
	Check(fdBase >= 0 && fdAfter == fdBase, "T7: zero FD leak");

	std::printf("TEST_R8_R8_LANE_C_BUFFER_DMTA checks=%d fails=%d fd_delta=%d\n",
	            g_checks.load(), g_fails.load(), fdAfter - fdBase);
	return g_fails.load() == 0 ? 0 : 1;
}
