/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-r10 Stage 1E (R10-P0-4) dedicated RES-2 regression suite for composer_vdi:
 *   Verifies strict DMA-BUF cache flush ordering and prebuilt_fb_id handling
 *   without touching mock_drm.c or mock_state.h (uses -Wl,--wrap=dijun_sys_ioctl):
 *
 *   T1: Client path (dijun_vdi_commit_client_rch_fences):
 *       PRIME_FD_TO_HANDLE -> ADDFB2 -> DMA_BUF_IOCTL_SYNC -> ATOMIC.
 *   T2: Client import_fb failure:
 *       Injected ADDFB2 error -> rc < 0, ZERO DMA_BUF_IOCTL_SYNC calls, and
 *       client_dmabuf_sync_skip / client_dmabuf_cpu_write are consumed/reset.
 *   T3: Multi-layer path (dijun_vdi_commit_layers_fences):
 *       Fresh linear RGB layers execute PRIME_FD_TO_HANDLE -> ADDFB2 ->
 *       DMA_BUF_IOCTL_SYNC -> ATOMIC; failed ADDFB2 executes ZERO sync for
 *       the failing layer.
 *   T4: prebuilt_fb_id != 0u reuse path in dijun_vdi_commit_layers_fences:
 *       - Cached linear RGB buffer with prebuilt_fb_id != 0u & fd >= 0 skips
 *         ADDFB2 yet STILL executes DMA_BUF_IOCTL_SYNC before ATOMIC.
 *       - Cached linear YUV (DMTA v4 META_FLAG_CACHED_HEAP=1, sync_skip=1)
 *         with prebuilt_fb_id != 0u & fd >= 0 ALSO executes DMA_BUF_IOCTL_SYNC.
 *       - Solid-color (fd == -1), AFBC (modifier != 0), uncached linear RGB
 *         (sync_skip=1), and uncached YUV (META_FLAG_CACHED_HEAP=0, sync_skip=1)
 *         all execute ZERO DMA_BUF_IOCTL_SYNC.
 *   T5: Writeback-1 path (dijun_vdi_commit_wb1_layers):
 *       Fresh linear layer executes ADDFB2 -> DMA_BUF_IOCTL_SYNC -> ATOMIC;
 *       prebuilt_fb_id != 0u linear layer executes DMA_BUF_IOCTL_SYNC;
 *       failed ADDFB2 executes ZERO sync.
 *   T6: Concurrent TSan stress + fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace {

struct LocalSyncArg {
	uint64_t flags;
};

constexpr unsigned long kCmdDmaBufSync = _IOW('b', 0, LocalSyncArg);

struct IoctlEvent {
	int fd;
	unsigned long req;
	int rc;
};

std::mutex g_trace_mu;
std::vector<IoctlEvent> g_trace;
std::atomic<int> g_fail_next_addfb2{0};
std::atomic<int> g_trace_enabled{0};

void TraceReset()
{
	std::lock_guard<std::mutex> lk(g_trace_mu);
	g_trace.clear();
}

std::vector<IoctlEvent> TraceSnapshot()
{
	std::lock_guard<std::mutex> lk(g_trace_mu);
	return g_trace;
}

int g_checks = 0;
int g_fails = 0;

void Check(bool cond, const char *msg)
{
	g_checks++;
	if (!cond) {
		g_fails++;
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

int MakeMemfd(size_t totalBytes, bool withDmta, bool cachedHeap)
{
	int fd = memfd_create("res2-dmabuf", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, static_cast<off_t>(totalBytes)) != 0) {
		close(fd);
		return -1;
	}
	if (withDmta && totalBytes >= 8192u) {
		uint32_t hdr[8];
		std::memset(hdr, 0, sizeof(hdr));
		hdr[0] = 0x444D5441u; /* 'DMTA' */
		hdr[1] = 4u;          /* v4 */
		hdr[6] = cachedHeap ? 1u : 0u; /* META_FLAG_CACHED_HEAP */
		(void)pwrite(fd, hdr, sizeof(hdr), static_cast<off_t>(totalBytes - 4096u));
	}
	return fd;
}

int FirstIdx(const std::vector<IoctlEvent> &ev, unsigned long req, int matchFd = -1)
{
	for (size_t i = 0; i < ev.size(); ++i) {
		if (ev[i].req == req && (matchFd < 0 || ev[i].fd == matchFd))
			return static_cast<int>(i);
	}
	return -1;
}

int CountReq(const std::vector<IoctlEvent> &ev, unsigned long req, int matchFd = -1)
{
	int c = 0;
	for (const auto &e : ev) {
		if (e.req == req && (matchFd < 0 || e.fd == matchFd))
			c++;
	}
	return c;
}

uint32_t MakePrebuiltFb(struct dijun_vdi *v, int dmaFd, uint32_t w, uint32_t h,
                        uint32_t stride, uint32_t fourcc, uint64_t mod, int isYuv)
{
	struct drm_prime_handle ph;
	std::memset(&ph, 0, sizeof(ph));
	ph.fd = dmaFd;
	if (dijun_sys_ioctl(v->fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &ph) != 0)
		return 0u;

	struct drm_mode_fb_cmd2 cmd;
	std::memset(&cmd, 0, sizeof(cmd));
	cmd.width = w;
	cmd.height = h;
	cmd.pixel_format = fourcc;
	cmd.handles[0] = ph.handle;
	cmd.pitches[0] = stride;
	cmd.offsets[0] = 0u;
	if (isYuv && mod == 0ull) {
		cmd.handles[1] = ph.handle;
		cmd.pitches[1] = stride;
		cmd.offsets[1] = stride * h;
	}
	if (mod != 0ull) {
		cmd.flags = DRM_MODE_FB_MODIFIERS;
		cmd.modifier[0] = mod;
	}
	uint32_t fbId = 0u;
	if (dijun_sys_ioctl(v->fd, DRM_IOCTL_MODE_ADDFB2, &cmd) == 0)
		fbId = cmd.fb_id;

	struct drm_gem_close gc;
	std::memset(&gc, 0, sizeof(gc));
	gc.handle = ph.handle;
	(void)dijun_sys_ioctl(v->fd, DRM_IOCTL_GEM_CLOSE, &gc);
	return fbId;
}

void DestroyPrebuiltFb(struct dijun_vdi *v, uint32_t fbId)
{
	if (fbId != 0u) {
		uint32_t id = fbId;
		(void)dijun_sys_ioctl(v->fd, DRM_IOCTL_MODE_RMFB, &id);
	}
}

} // namespace

extern "C" {
int __real_dijun_sys_ioctl(int fd, unsigned long request, void *arg);

int __wrap_dijun_sys_ioctl(int fd, unsigned long request, void *arg)
{
	if (request == DRM_IOCTL_MODE_ADDFB2 &&
	    g_fail_next_addfb2.load(std::memory_order_acquire) > 0) {
		if (g_fail_next_addfb2.fetch_sub(1, std::memory_order_acq_rel) > 0) {
			errno = EINVAL;
			if (g_trace_enabled.load(std::memory_order_acquire)) {
				std::lock_guard<std::mutex> lk(g_trace_mu);
				g_trace.push_back(IoctlEvent{fd, request, -1});
			}
			return -1;
		}
	}
	int rc = __real_dijun_sys_ioctl(fd, request, arg);
	if (g_trace_enabled.load(std::memory_order_acquire)) {
		std::lock_guard<std::mutex> lk(g_trace_mu);
		g_trace.push_back(IoctlEvent{fd, request, rc});
	}
	return rc;
}
}

int main()
{
	mock_reset();
	mock_enable_os4_618_d1p();

	const int fdBase = CountOpenFds();
	constexpr size_t kTinySz = 16384u;
	constexpr uint64_t kAfbcMod = 0x0800000000000031ULL;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "init/power_on primary vdi");

	/* ---- T1: Client path strict ioctl ordering ---- */
	{
		int fd = MakeMemfd(kTinySz, true, true);
		Check(fd >= 0, "T1: make memfd");
		struct dijun_vdi_client_buffer cb{fd, 1440, 3200, 1440 * 4, 12};
		v.client_dmabuf_sync_skip = 0u;
		v.client_dmabuf_cpu_write = 1u;

		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		int32_t pf = -1, rf = -1;
		int rc = dijun_vdi_commit_client_rch_fences(&v, &cb, -1, 0ull, -1, &pf, &rf);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);

		auto ev = TraceSnapshot();
		int iPrime = FirstIdx(ev, DRM_IOCTL_PRIME_FD_TO_HANDLE);
		int iAddFb = FirstIdx(ev, DRM_IOCTL_MODE_ADDFB2);
		int iSync = FirstIdx(ev, kCmdDmaBufSync, fd);
		int iAtom = FirstIdx(ev, DRM_IOCTL_MODE_ATOMIC);
		Check(rc == 0, "T1: client commit ok");
		Check(iPrime >= 0 && iAddFb > iPrime, "T1: PRIME_FD_TO_HANDLE before ADDFB2");
		Check(iSync > iAddFb, "T1: DMA_BUF_IOCTL_SYNC strictly AFTER ADDFB2");
		Check(iAtom > iSync, "T1: DMA_BUF_IOCTL_SYNC strictly BEFORE ATOMIC");
		Check(CountReq(ev, kCmdDmaBufSync, fd) == 1, "T1: exactly 1 DMA_BUF_IOCTL_SYNC");
		close(fd);
	}

	/* ---- T2: Client import_fb failure skips sync and resets per-frame flags ---- */
	{
		int fd = MakeMemfd(kTinySz, true, true);
		struct dijun_vdi_client_buffer cb{fd, 1440, 3200, 1440 * 4, 12};
		v.client_dmabuf_sync_skip = 1u;
		v.client_dmabuf_cpu_write = 1u;

		TraceReset();
		g_fail_next_addfb2.store(1, std::memory_order_release);
		g_trace_enabled.store(1, std::memory_order_release);
		int32_t pf = -1, rf = -1;
		int rc = dijun_vdi_commit_client_rch_fences(&v, &cb, -1, 0ull, -1, &pf, &rf);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);

		auto ev = TraceSnapshot();
		Check(rc != 0, "T2: injected ADDFB2 error fails client commit");
		Check(CountReq(ev, kCmdDmaBufSync) == 0, "T2: failed import_fb executes ZERO DMA_BUF_IOCTL_SYNC");
		Check(v.client_dmabuf_sync_skip == 0u && v.client_dmabuf_cpu_write == 0u,
		      "T2: client_dmabuf flags consumed & reset even on import_fb failure");
		close(fd);
	}

	/* ---- T3: Multi-layer path strict ordering & zero sync on import_fb failure ---- */
	{
		int fd0 = MakeMemfd(kTinySz, true, true);
		int fd1 = MakeMemfd(kTinySz, true, true);
		struct dijun_vdi_layer_commit layers[2];
		std::memset(layers, 0, sizeof(layers));
		for (int i = 0; i < 2; ++i) {
			layers[i].plane_index = static_cast<uint32_t>(i);
			layers[i].zpos = static_cast<uint32_t>(i);
			layers[i].fd = (i == 0) ? fd0 : fd1;
			layers[i].width = 1440;
			layers[i].height = 3200;
			layers[i].stride = 1440 * 4;
			layers[i].format = 12;
			layers[i].src_w = 1440;
			layers[i].src_h = 3200;
			layers[i].dst_w = 1440;
			layers[i].dst_h = 3200;
			layers[i].acquire_fence_fd = -1;
			layers[i].alpha = 255u;
			layers[i].assigned_rch_id = (i == 0) ? DIJUN_RCH_G_0 : DIJUN_RCH_G_2;
		}

		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		int32_t pf = -1, rf[2] = {-1, -1};
		int rc = dijun_vdi_commit_layers_fences(&v, layers, 2u, &pf, rf);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		for (int i = 0; i < 2; ++i) if (rf[i] >= 0) close(rf[i]);

		auto ev = TraceSnapshot();
		int iAdd0 = FirstIdx(ev, DRM_IOCTL_MODE_ADDFB2);
		int iSync0 = FirstIdx(ev, kCmdDmaBufSync, fd0);
		int iSync1 = FirstIdx(ev, kCmdDmaBufSync, fd1);
		int iAtom = FirstIdx(ev, DRM_IOCTL_MODE_ATOMIC);
		Check(rc == 0, "T3: 2-layer commit ok");
		Check(iAdd0 >= 0 && iSync0 > iAdd0 && iSync1 > iSync0 && iAtom > iSync1,
		      "T3: layer ADDFB2 precedes DMA_BUF_IOCTL_SYNC and both precede ATOMIC");

		/* Now fail ADDFB2 on layer 0 -> zero sync for both layers */
		TraceReset();
		g_fail_next_addfb2.store(1, std::memory_order_release);
		g_trace_enabled.store(1, std::memory_order_release);
		pf = -1; rf[0] = -1; rf[1] = -1;
		rc = dijun_vdi_commit_layers_fences(&v, layers, 2u, &pf, rf);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		for (int i = 0; i < 2; ++i) if (rf[i] >= 0) close(rf[i]);

		ev = TraceSnapshot();
		Check(rc != 0, "T3b: failed ADDFB2 aborts layers commit");
		Check(CountReq(ev, kCmdDmaBufSync) == 0, "T3b: failed layer import_fb triggers ZERO sync");
		close(fd0);
		close(fd1);
	}

	/* ---- T4: prebuilt_fb_id != 0u cached linear RGB & DMTA-cached-YUV vs skip cases ---- */
	{
		int fdLinRgb = MakeMemfd(kTinySz, true, true);
		int fdCacYuv = MakeMemfd(kTinySz, true, true);
		int fdUncYuv = MakeMemfd(kTinySz, true, false);
		int fdAfbc   = MakeMemfd(kTinySz, false, false);

		uint32_t fbRgb    = MakePrebuiltFb(&v, fdLinRgb, 1440u, 3200u, 1440u * 4u, DRM_FORMAT_ABGR8888, 0ull, 0);
		uint32_t fbCacYuv = MakePrebuiltFb(&v, fdCacYuv, 640u, 480u, 640u, DRM_FORMAT_NV12, 0ull, 1);
		uint32_t fbUncYuv = MakePrebuiltFb(&v, fdUncYuv, 640u, 480u, 640u, DRM_FORMAT_NV12, 0ull, 1);
		uint32_t fbAfbc   = MakePrebuiltFb(&v, fdAfbc,   1440u, 3200u, 1440u * 4u, DRM_FORMAT_ABGR8888, kAfbcMod, 0);
		Check(fbRgb != 0u && fbCacYuv != 0u && fbUncYuv != 0u && fbAfbc != 0u, "T4: create prebuilt FBs");

		/* 4a: prebuilt linear RGB + prebuilt DMTA-cached-YUV (sync_skip=1) -> BOTH sync, ZERO ADDFB2 */
		struct dijun_vdi_layer_commit layers[2];
		std::memset(layers, 0, sizeof(layers));
		layers[0].plane_index = 0u;
		layers[0].zpos = 0u;
		layers[0].fd = fdLinRgb;
		layers[0].prebuilt_fb_id = fbRgb;
		layers[0].width = 1440; layers[0].height = 3200; layers[0].stride = 1440 * 4;
		layers[0].format = 12; /* RGBA_8888 */
		layers[0].src_w = 1440; layers[0].src_h = 3200; layers[0].dst_w = 1440; layers[0].dst_h = 3200;
		layers[0].acquire_fence_fd = -1; layers[0].alpha = 255u; layers[0].assigned_rch_id = DIJUN_RCH_G_0;
		layers[0].dmabuf_sync_skip = 0u;

		layers[1].plane_index = 1u;
		layers[1].zpos = 1u;
		layers[1].fd = fdCacYuv;
		layers[1].prebuilt_fb_id = fbCacYuv;
		layers[1].width = 640; layers[1].height = 480; layers[1].stride = 640;
		layers[1].format = 24; /* OHOS_PIXEL_FMT_YCBCR_420_SP (NV12) */
		layers[1].src_w = 640; layers[1].src_h = 480; layers[1].dst_w = 640; layers[1].dst_h = 480;
		layers[1].acquire_fence_fd = -1; layers[1].alpha = 255u; layers[1].assigned_rch_id = DIJUN_RCH_V_0;
		layers[1].dmabuf_sync_skip = 1u; /* video YUV path -> DMTA cached-heap probe must still sync! */

		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		int32_t pf = -1, rf[2] = {-1, -1};
		int rc = dijun_vdi_commit_layers_fences(&v, layers, 2u, &pf, rf);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		for (int i = 0; i < 2; ++i) if (rf[i] >= 0) close(rf[i]);

		auto ev = TraceSnapshot();
		int iAtom = FirstIdx(ev, DRM_IOCTL_MODE_ATOMIC);
		int iSyncRgb = FirstIdx(ev, kCmdDmaBufSync, fdLinRgb);
		int iSyncYuv = FirstIdx(ev, kCmdDmaBufSync, fdCacYuv);
		Check(rc == 0, "T4a: prebuilt cached linear RGB + YUV commit ok");
		Check(CountReq(ev, DRM_IOCTL_MODE_ADDFB2) == 0, "T4a: prebuilt FBs bypass ADDFB2");
		Check(iSyncRgb >= 0 && iSyncRgb < iAtom, "T4a: prebuilt linear RGB STILL syncs before ATOMIC");
		Check(iSyncYuv >= 0 && iSyncYuv < iAtom, "T4a: prebuilt DMTA-cached YUV STILL syncs before ATOMIC");

		/* 4b: prebuilt skip cases: solid-color (fd=-1), AFBC (mod!=0), uncached YUV (sync_skip=1, DMTA cached=0) */
		struct dijun_vdi_layer_commit skips[3];
		std::memset(skips, 0, sizeof(skips));
		skips[0] = layers[0];
		skips[0].fd = -1; /* solid-color prebuilt FB */
		skips[1] = layers[0];
		skips[1].plane_index = 1u; skips[1].zpos = 1u;
		skips[1].assigned_rch_id = DIJUN_RCH_G_2;
		skips[1].fd = fdAfbc; skips[1].prebuilt_fb_id = fbAfbc; skips[1].modifier = kAfbcMod;
		skips[2] = layers[1];
		skips[2].plane_index = 2u; skips[2].zpos = 2u;
		skips[2].fd = fdUncYuv; skips[2].prebuilt_fb_id = fbUncYuv; skips[2].dmabuf_sync_skip = 1u;

		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		pf = -1;
		int32_t rf3[3] = {-1, -1, -1};
		rc = dijun_vdi_commit_layers_fences(&v, skips, 3u, &pf, rf3);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		for (int i = 0; i < 3; ++i) if (rf3[i] >= 0) close(rf3[i]);

		ev = TraceSnapshot();
		Check(rc == 0, "T4b: prebuilt skip layers commit ok");
		Check(CountReq(ev, kCmdDmaBufSync) == 0,
		      "T4b: solid-color(fd=-1), AFBC, and uncached YUV execute ZERO DMA_BUF_IOCTL_SYNC");

		/* 4c (P0-3-C): fresh (non-prebuilt) linear NV12 with sync_skip=1:
		 * system-uncached (DMTA reserved0 == 0u) MUST execute ZERO DMA_BUF_IOCTL_SYNC;
		 * cached system/memfd fallback (DMTA reserved0 == 1u) MUST execute 1 DMA_BUF_IOCTL_SYNC
		 * strictly AFTER ADDFB2 and BEFORE ATOMIC. */
		struct dijun_vdi_layer_commit freshYuv[2];
		std::memset(freshYuv, 0, sizeof(freshYuv));
		freshYuv[0] = layers[1];
		freshYuv[0].plane_index = 0u; freshYuv[0].zpos = 0u;
		freshYuv[0].fd = fdUncYuv; freshYuv[0].prebuilt_fb_id = 0u;
		freshYuv[0].dmabuf_sync_skip = 1u;
		freshYuv[1] = layers[1];
		freshYuv[1].plane_index = 1u; freshYuv[1].zpos = 1u;
		freshYuv[1].assigned_rch_id = DIJUN_RCH_V_1;
		freshYuv[1].fd = fdCacYuv; freshYuv[1].prebuilt_fb_id = 0u;
		freshYuv[1].dmabuf_sync_skip = 1u;

		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		pf = -1;
		int32_t rf2[2] = {-1, -1};
		rc = dijun_vdi_commit_layers_fences(&v, freshYuv, 2u, &pf, rf2);
		g_trace_enabled.store(0, std::memory_order_release);
		if (pf >= 0) close(pf);
		for (int i = 0; i < 2; ++i) if (rf2[i] >= 0) close(rf2[i]);

		ev = TraceSnapshot();
		int iAddFresh = FirstIdx(ev, DRM_IOCTL_MODE_ADDFB2);
		int iSyncFreshCac = FirstIdx(ev, kCmdDmaBufSync, fdCacYuv);
		int iAtomFresh = FirstIdx(ev, DRM_IOCTL_MODE_ATOMIC);
		Check(rc == 0, "T4c: fresh uncached + cached linear NV12 commit ok");
		Check(CountReq(ev, kCmdDmaBufSync, fdUncYuv) == 0,
		      "T4c: system-uncached NV12 (reserved0=0, sync_skip=1) executes ZERO DMA_BUF_IOCTL_SYNC");
		Check(CountReq(ev, kCmdDmaBufSync, fdCacYuv) == 1 &&
		      iAddFresh >= 0 && iSyncFreshCac > iAddFresh && iAtomFresh > iSyncFreshCac,
		      "T4c: cached NV12 fallback (reserved0=1, sync_skip=1) executes 1 DMA_BUF_IOCTL_SYNC after ADDFB2 before ATOMIC");

		/* Flush plane references by committing a fresh non-prebuilt buffer before destroying prebuilt FBs */
		int fdFlush = MakeMemfd(kTinySz, true, false);
		struct dijun_vdi_client_buffer cbf{fdFlush, 1440, 3200, 1440 * 4, 12};
		pf = -1;
		int32_t rfFlush = -1;
		(void)dijun_vdi_commit_client_rch_fences(&v, &cbf, -1, 0ull, -1, &pf, &rfFlush);
		if (pf >= 0) close(pf);
		if (rfFlush >= 0) close(rfFlush);
		close(fdFlush);

		DestroyPrebuiltFb(&v, fbRgb);
		DestroyPrebuiltFb(&v, fbCacYuv);
		DestroyPrebuiltFb(&v, fbUncYuv);
		DestroyPrebuiltFb(&v, fbAfbc);
		close(fdLinRgb);
		close(fdCacYuv);
		close(fdUncYuv);
		close(fdAfbc);
	}

	/* ---- T5: Writeback-1 path (fresh ordering, prebuilt sync, failed ADDFB2 zero sync) ---- */
	{
		struct dijun_wb_engine wb;
		std::memset(&wb, 0, sizeof(wb));
		Check(dijun_vdi_wb_init(&wb, v.fd) == 0, "T5: init wb1");

		int fdSrc = MakeMemfd(kTinySz, true, true);
		int fdDst = MakeMemfd(kTinySz, true, true);
		struct dijun_vdi_layer_commit lc;
		std::memset(&lc, 0, sizeof(lc));
		lc.plane_index = 0u;
		lc.zpos = 0u;
		lc.fd = fdSrc;
		lc.width = 1920; lc.height = 1080; lc.stride = 1920 * 4; lc.format = 12;
		lc.src_w = 1920; lc.src_h = 1080; lc.dst_w = 1920; lc.dst_h = 1080;
		lc.acquire_fence_fd = -1; lc.alpha = 65535u;
		lc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
		lc.rotation = DRM_MODE_ROTATE_0;
		lc.assigned_rch_id = -1;

		struct dijun_vdi_client_buffer outBuf{fdDst, 1920, 1080, 1920 * 4, 12};
		int32_t outFence = -1;
		uint16_t busyMask = v.active_rch_mask;

		/* 5a: Fresh linear layer -> ADDFB2 before DMA_BUF_IOCTL_SYNC before ATOMIC */
		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		int rc = dijun_vdi_wb_commit_offline(&wb, &v, &lc, 1u, busyMask, &outBuf, 0ull, &outFence);
		g_trace_enabled.store(0, std::memory_order_release);
		if (outFence >= 0) close(outFence);

		auto ev = TraceSnapshot();
		int iAdd = FirstIdx(ev, DRM_IOCTL_MODE_ADDFB2);
		int iSync = FirstIdx(ev, kCmdDmaBufSync, fdSrc);
		int iAtom = FirstIdx(ev, DRM_IOCTL_MODE_ATOMIC);
		Check(rc == 0, "T5a: wb1 fresh commit ok");
		Check(iAdd >= 0 && iSync > iAdd && iAtom > iSync,
		      "T5a: wb1 ADDFB2 strictly precedes DMA_BUF_IOCTL_SYNC before ATOMIC");

		/* 5b: prebuilt_fb_id != 0u linear layer on wb1 STILL syncs */
		uint32_t fbSrc = MakePrebuiltFb(&v, fdSrc, 1920u, 1080u, 1920u * 4u, DRM_FORMAT_ABGR8888, 0ull, 0);
		Check(fbSrc != 0u, "T5b: make prebuilt wb1 src fb");
		lc.prebuilt_fb_id = fbSrc;
		outFence = -1;
		TraceReset();
		g_trace_enabled.store(1, std::memory_order_release);
		rc = dijun_vdi_wb_commit_offline(&wb, &v, &lc, 1u, busyMask, &outBuf, 0ull, &outFence);
		g_trace_enabled.store(0, std::memory_order_release);
		if (outFence >= 0) close(outFence);

		ev = TraceSnapshot();
		iSync = FirstIdx(ev, kCmdDmaBufSync, fdSrc);
		iAtom = FirstIdx(ev, DRM_IOCTL_MODE_ATOMIC);
		Check(rc == 0, "T5b: wb1 prebuilt commit ok");
		Check(iSync >= 0 && iSync < iAtom, "T5b: wb1 prebuilt linear layer STILL syncs before ATOMIC");

		/* 5c: Failed ADDFB2 on fresh wb1 layer -> ZERO DMA_BUF_IOCTL_SYNC */
		lc.prebuilt_fb_id = 0u;
		outFence = -1;
		TraceReset();
		g_fail_next_addfb2.store(1, std::memory_order_release);
		g_trace_enabled.store(1, std::memory_order_release);
		rc = dijun_vdi_wb_commit_offline(&wb, &v, &lc, 1u, busyMask, &outBuf, 0ull, &outFence);
		g_trace_enabled.store(0, std::memory_order_release);
		if (outFence >= 0) close(outFence);

		ev = TraceSnapshot();
		Check(rc != 0, "T5c: wb1 failed ADDFB2 fails commit");
		Check(CountReq(ev, kCmdDmaBufSync, fdSrc) == 0, "T5c: wb1 failed ADDFB2 triggers ZERO sync");

		dijun_vdi_wb_release_session(&wb, &v);
		dijun_vdi_wb_fini(&wb, v.fd);
		DestroyPrebuiltFb(&v, fbSrc);
		close(fdSrc);
		close(fdDst);
	}

	/* ---- T6: Concurrent TSan stress (primary DSI CRTC-0 + offline WB1 CRTC-2) + fd_delta == 0 ---- */
	{
		struct dijun_wb_engine wb;
		std::memset(&wb, 0, sizeof(wb));
		Check(dijun_vdi_wb_init(&wb, v.fd) == 0, "T6: init wb1");
		std::atomic<int> thFails{0};
		std::thread t1([&]() {
			int fd = MakeMemfd(kTinySz, true, true);
			struct dijun_vdi_client_buffer cb{fd, 1440, 3200, 1440 * 4, 12};
			for (int k = 0; k < 20; ++k) {
				int32_t pf = -1, rf = -1;
				if (dijun_vdi_commit_client_rch_fences(&v, &cb, -1, 0ull, -1, &pf, &rf) != 0)
					thFails.fetch_add(1);
				if (pf >= 0) close(pf);
				if (rf >= 0) close(rf);
			}
			close(fd);
		});
		std::thread t2([&]() {
			int fdSrc = MakeMemfd(kTinySz, true, true);
			int fdDst = MakeMemfd(kTinySz, true, true);
			struct dijun_vdi_layer_commit lc;
			std::memset(&lc, 0, sizeof(lc));
			lc.plane_index = 0u; lc.zpos = 0u; lc.fd = fdSrc;
			lc.width = 1920; lc.height = 1080; lc.stride = 1920 * 4; lc.format = 12;
			lc.src_w = 1920; lc.src_h = 1080; lc.dst_w = 1920; lc.dst_h = 1080;
			lc.acquire_fence_fd = -1; lc.alpha = 65535u;
			lc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
			lc.rotation = DRM_MODE_ROTATE_0;
			lc.assigned_rch_id = DIJUN_RCH_V_1; /* RCH 3 (Pair 1: 2,3), SRAM-pair-disjoint from DSI Pair 0 (0,1) */
			struct dijun_vdi_client_buffer outBuf{fdDst, 1920, 1080, 1920 * 4, 12};
			for (int k = 0; k < 20; ++k) {
				int32_t of = -1;
				if (dijun_vdi_wb_commit_offline(&wb, &v, &lc, 1u, 0x0001u, &outBuf, 0ull, &of) != 0)
					thFails.fetch_add(1);
				if (of >= 0) close(of);
			}
			close(fdSrc);
			close(fdDst);
		});
		t1.join();
		t2.join();
		dijun_vdi_wb_release_session(&wb, &v);
		dijun_vdi_wb_fini(&wb, v.fd);
		Check(thFails.load() == 0, "T6: concurrent TSan commit stress passed");
	}

	dijun_vdi_fini(&v);

	const int fdEnd = CountOpenFds();
	Check(fdBase >= 0 && fdEnd == fdBase, "T6: fd_delta == 0 across full RES-2 test");

	std::printf("TEST_R8_R10_RES2_DMABUF_SYNC checks=%d fails=%d fd_delta=%d\n",
	            g_checks, g_fails, (fdBase >= 0 && fdEnd >= 0) ? (fdEnd - fdBase) : -999);
	return (g_fails == 0) ? 0 : 1;
}
