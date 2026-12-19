/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R3.3-C Dedicated Host Unit Test Suite — Issue 4A (buffer_vdi SetMetadata):
 *   - T1: Empty payload (size==0) on variable HDR/user keys (4, 5, 6, 13, 100) returns 0 (NOT -3)
 *         and round-trips via GetMetadata / ListMetadataKeys
 *   - T2: Overwrite empty <-> 64B/80B payload x 60 iterations exercises CompactArena safely
 *   - T3: Key 7 (HDR crop rect) accepts {0,0,0,0} reset and rejects negative / OOB rect (-3)
 *   - T4: Fixed-size metadata keys (1, 2, 3, 7, 8..12) still reject empty payload (-3)
 *   - T5: 4-thread TSan concurrency stress (SetMetadata / GetMetadata / ListMetadataKeys / Erase)
 *   - T6: fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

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

extern "C" {
IDisplayBufferVdi *CreateDisplayBufferVdi(void);
void DestroyDisplayBufferVdi(IDisplayBufferVdi *vdi);
int __real_open(const char *pathname, int flags, ...);
int __real___open_2(const char *pathname, int flags);
int __real_ioctl(int fd, unsigned long request, ...);
int __real_close(int fd);
int __real_stat(const char *pathname, struct stat *statbuf);
ssize_t __real_getxattr(const char *path, const char *name, void *value, size_t size);
}

namespace {

constexpr int MOCK_UNCACHED_HEAP_FD = 92001;
constexpr int MOCK_SYSTEM_HEAP_FD = 92002;

struct HeapMockState {
	std::mutex mu;
	std::unordered_map<int, uint64_t> fdSizes;
};

HeapMockState &GetHeapMock()
{
	static HeapMockState st;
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
	if (d == nullptr) return -1;
	int dfd = dirfd(d);
	int n = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] == '.') continue;
		if (std::atoi(de->d_name) == dfd) continue;
		++n;
	}
	(void)closedir(d);
	return n;
}

struct MetaTsanCtx {
	IDisplayBufferVdi *vdi;
	BufferHandle *bh;
	int tid;
	std::atomic<int> *errors;
};

void *MetaTsanWorker(void *arg)
{
	auto *c = static_cast<MetaTsanCtx *>(arg);
	for (int i = 0; i < 150; ++i) {
		std::vector<uint8_t> empty_v;
		std::vector<uint8_t> dyn_v(static_cast<size_t>(4 + ((i + c->tid) % 32)),
					   static_cast<uint8_t>(i & 0xFF));
		int32_t rc1 = c->vdi->SetMetadata(*c->bh, 4u, (i & 1) ? empty_v : dyn_v);
		int32_t rc2 = c->vdi->SetMetadata(*c->bh, 5u, (i & 1) ? dyn_v : empty_v);
		std::vector<uint8_t> got;
		int32_t rc3 = c->vdi->GetMetadata(*c->bh, 4u, got);
		std::vector<uint32_t> keys;
		int32_t rc4 = c->vdi->ListMetadataKeys(*c->bh, keys);
		if (rc1 != 0 || rc2 != 0 || rc3 != 0 || rc4 != 0) {
			c->errors->fetch_add(1, std::memory_order_relaxed);
		}
		if ((i % 25) == 0) {
			(void)c->vdi->EraseMetadataKey(*c->bh, 13u + static_cast<uint32_t>(c->tid));
			(void)c->vdi->SetMetadata(*c->bh, 13u + static_cast<uint32_t>(c->tid), empty_v);
		}
	}
	return nullptr;
}

} // namespace

extern "C" {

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
		if (std::strcmp(pathname, "/dev/dma_heap/system-uncached") == 0) {
			return MOCK_UNCACHED_HEAP_FD;
		}
		if (std::strcmp(pathname, "/dev/dma_heap/system") == 0) {
			return MOCK_SYSTEM_HEAP_FD;
		}
		if (std::strcmp(pathname, "/dev/xr_dmabuf_helper") == 0 ||
		    std::strcmp(pathname, "/data/vendor/dijun/dpu_afbc.conf") == 0) {
			errno = ENOENT;
			return -1;
		}
	}
	if (flags & O_CREAT) {
		return __real_open(pathname, flags, mode);
	}
	return __real_open(pathname, flags);
}

int __wrap___open_2(const char *pathname, int flags)
{
	return __wrap_open(pathname, flags);
}

int __wrap_close(int fd)
{
	if (fd == MOCK_UNCACHED_HEAP_FD || fd == MOCK_SYSTEM_HEAP_FD) {
		return 0;
	}
	{
		auto &m = GetHeapMock();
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
		if (fd != MOCK_UNCACHED_HEAP_FD && fd != MOCK_SYSTEM_HEAP_FD) {
			return __real_ioctl(fd, request, arg);
		}
		int memfd = memfd_create("mock-dma-buf-r3p3c", MFD_CLOEXEC);
		if (memfd < 0) return -1;
		if (ftruncate(memfd, static_cast<off_t>(req->len)) != 0) {
			(void)__real_close(memfd);
			return -1;
		}
		req->fd = static_cast<uint32_t>(memfd);
		{
			auto &m = GetHeapMock();
			std::lock_guard<std::mutex> lk(m.mu);
			m.fdSizes[memfd] = req->len;
		}
		return 0;
	}
	if (request == DMA_BUF_IOCTL_SYNC) {
		auto &m = GetHeapMock();
		std::lock_guard<std::mutex> lk(m.mu);
		if (m.fdSizes.count(fd) > 0u) return 0;
	}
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
		const size_t len = std::strlen(ctx);
		if (value != nullptr && size > len) {
			std::memcpy(value, ctx, len + 1u);
			return static_cast<ssize_t>(len);
		}
		errno = ERANGE;
		return -1;
	}
	return __real_getxattr(path, name, value, size);
}

} // extern "C"

int main()
{
	const int fd_start = CountOpenFds();

	auto *vdi = CreateDisplayBufferVdi();
	Check(vdi != nullptr, "T1.1: CreateDisplayBufferVdi succeeded");
	if (vdi != nullptr) {
		AllocInfo ai{};
		ai.width = 1920u;
		ai.height = 1080u;
		ai.format = 12u; /* PIXEL_FMT_RGBA_8888 */
		ai.usage = (1ULL << 0) | (1ULL << 1) | (1ULL << 3);
		BufferHandle *bh = nullptr;
		int32_t arc = vdi->AllocMem(ai, bh);
		Check(arc == 0 && bh != nullptr, "T1.2: AllocMem returned valid BufferHandle");
		if (arc == 0 && bh != nullptr) {
			/* T1: Empty HDR static (4), HDR dynamic (5), HDR Vivid (6), and custom >=13 MUST return 0 */
			std::vector<uint8_t> empty_val;
			for (uint32_t k : {4u, 5u, 6u, 13u, 100u}) {
				int32_t rc = vdi->SetMetadata(*bh, k, empty_val);
				Check(rc == 0, "T1.3: SetMetadata empty payload returns 0 for variable HDR/user key");
				std::vector<uint8_t> out(7u, 0xAAu);
				int32_t grc = vdi->GetMetadata(*bh, k, out);
				Check(grc == 0 && out.empty(), "T1.3b: GetMetadata returns 0 with empty vector");
			}

			std::vector<uint32_t> keys;
			Check(vdi->ListMetadataKeys(*bh, keys) == 0 && keys.size() == 5u,
			      "T1.4: ListMetadataKeys includes all 5 active empty keys");

			/* T2: Repeated empty <-> non-empty overwrite triggers safe CompactArena */
			std::vector<uint8_t> hdr_dyn(64u, 0x5Au);
			Check(vdi->SetMetadata(*bh, 5u, hdr_dyn) == 0, "T2.1: overwrite empty key 5 with 64B payload");
			std::vector<uint8_t> read_back;
			Check(vdi->GetMetadata(*bh, 5u, read_back) == 0 && read_back == hdr_dyn,
			      "T2.2: GetMetadata key 5 matches 64B payload");
			for (int r = 0; r < 60; ++r) {
				std::vector<uint8_t> tmp(80u, static_cast<uint8_t>(r));
				Check(vdi->SetMetadata(*bh, 5u, (r % 3 == 0) ? empty_val : tmp) == 0,
				      "T2.3: repeated empty/non-empty overwrite triggers safe CompactArena");
			}

			/* T3: Key 7 (HDR crop rect) {0,0,0,0} reset allowed; negative/OOB still rejected (-3) */
			int32_t zero_crop[4] = {0, 0, 0, 0};
			std::vector<uint8_t> zcrop_v(reinterpret_cast<uint8_t *>(zero_crop),
						     reinterpret_cast<uint8_t *>(zero_crop) + sizeof(zero_crop));
			Check(vdi->SetMetadata(*bh, 7u, zcrop_v) == 0, "T3.1: key 7 zero-rect {0,0,0,0} reset allowed");

			int32_t bad_crop[4] = {-1, 0, 100, 100};
			std::vector<uint8_t> bcrop_v(reinterpret_cast<uint8_t *>(bad_crop),
						     reinterpret_cast<uint8_t *>(bad_crop) + sizeof(bad_crop));
			Check(vdi->SetMetadata(*bh, 7u, bcrop_v) == -3, "T3.2: key 7 negative crop still rejected (-3)");

			int32_t oob_crop[4] = {100, 100, 4096, 4096};
			std::vector<uint8_t> ocrop_v(reinterpret_cast<uint8_t *>(oob_crop),
						     reinterpret_cast<uint8_t *>(oob_crop) + sizeof(oob_crop));
			Check(vdi->SetMetadata(*bh, 7u, ocrop_v) == -3, "T3.3: key 7 OOB crop still rejected (-3)");

			/* T4: Fixed-size metadata keys still reject empty payload (-3) */
			for (uint32_t fk : {1u, 2u, 3u, 7u, 8u, 9u, 10u, 11u, 12u}) {
				Check(vdi->SetMetadata(*bh, fk, empty_val) == -3,
				      "T4.1: fixed-size metadata key still rejects empty payload (-3)");
			}

			/* T5: 4-thread TSan concurrency stress */
			std::atomic<int> tsan_errs{0};
			pthread_t th[4]{};
			MetaTsanCtx ctxs[4]{};
			for (int i = 0; i < 4; ++i) {
				ctxs[i] = {vdi, bh, i, &tsan_errs};
				Check(pthread_create(&th[i], nullptr, MetaTsanWorker, &ctxs[i]) == 0,
				      "T5.1: spawn meta TSan worker");
			}
			for (int i = 0; i < 4; ++i) {
				(void)pthread_join(th[i], nullptr);
			}
			Check(tsan_errs.load() == 0, "T5.2: 4-thread concurrent metadata stress zero errors");

			vdi->FreeMem(*bh);
		}
		DestroyDisplayBufferVdi(vdi);
	}

	const int fd_end = CountOpenFds();
	Check(fd_start >= 0 && fd_end == fd_start, "T6: zero FD leaks (fd_delta == 0)");
	std::printf("TEST_FIX_R3P3_C_BUFFER_META_ALL: checks=%d fails=%d fd_delta=%d\n",
		    g_checks.load(), g_fails.load(), fd_end - fd_start);
	return (g_fails.load() == 0) ? 0 : 1;
}
