/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-r8 Lane C regression suite for composer_vdi:
 *   T1 (G1-A): DMTA v4 'DMTM' trailer recovery when reserveInts=0 (client & layer,
 *              RGBA_8888 0x71 -> 0x31, BGRA_8888 0x61 -> 0x21); corrupt trailer &
 *              unsupported modifier (AFRC / AFBC|SC) fail closed (never LINEAR 0).
 *   T2 (G1-B): SMQ replay dedup by DMA-BUF (dev, ino) when fence==-1; fresh fence
 *              and distinct swapchain slot advance seq; stale-mixed hold preserves
 *              acquire fences across frame-3 release & notifies refresh on hold 1;
 *              tryAssignAndTestPrefix includes ClientTarget plane in ATOMIC_TEST_ONLY.
 *   T3 (G1-D): sync_linear_rgb_dmabuf_for_device gating by usage, DMTA cached heap,
 *              AFBC, unsignaled vs signaled vs delayed-signaled acquire_fence.
 *   T4 (PostPQ): active frame stream defers standalone postpq-matrix commit, merges on
 *                next frame & clears color_transform_dirty; idle uses ATOMIC_NONBLOCK;
 *                EBUSY stays dirty & increments postpq_deferred_count; non-consecutive
 *                DIJUN_AOD_CMD_COLOR_UPDATE coalesced in DrainAodIpcSocket.
 *   T5 (DP + VSync): dijun_vdi_init_external initializes active_client_fd=-1; VBlank
 *                    callback suppressed after SetDisplayPowerStatus(OFF).
 *   T6: fd_delta == 0.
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
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
using OHOS::HDI::Display::Composer::HotPlugCallback;
using OHOS::HDI::Display::Composer::RefreshCallback;
using OHOS::HDI::Display::Composer::VBlankCallback;
using OHOS::HDI::Display::Composer::V1_0::IRect;
using OHOS::HDI::Display::Composer::V1_0::LayerInfo;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t RegRefreshCallback(RefreshCallback cb, void *data);
int32_t RegDisplayVBlankCallback(uint32_t devId, VBlankCallback cb, void *data);
int32_t SetDisplayVsyncEnabled(uint32_t devId, bool enabled);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t CreateLayer(uint32_t devId, const LayerInfo &layerInfo, uint32_t &layerId);
int32_t DestroyLayer(uint32_t devId, uint32_t layerId);
int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer, int32_t fence);
int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder);
int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, V1_0::CompositionType type);
int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb);
int32_t GetDisplayCompChange(uint32_t devId, std::vector<uint32_t> &layers, std::vector<int32_t> &types);
int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence);
int32_t ClearDisplayClientBuffer(uint32_t devId);
int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers, std::vector<int32_t> &fences);
int32_t Commit(uint32_t devId, int32_t &fence);
int32_t CreateVirtualDisplay(uint32_t width, uint32_t height, int32_t &format, uint32_t &devId);
int32_t DestroyVirtualDisplay(uint32_t devId);
int32_t SetVirtualDisplayBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence);
int32_t dijun_vdi_entry_arm_wb0_clone(const BufferHandle &buffer, int32_t *outWbFence);
int32_t dijun_vdi_entry_set_color_transform(uint32_t devId, const float *matrix, uint32_t count);
void dijun_vdi_notify_hpd_event_for_test(void);

struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
void dijun_vdi_run_ltpo_idle_stepdown_for_test(void);
void dijun_vdi_get_postpq_stats_for_test(uint32_t devId, int *outDirty,
	uint32_t *outDeferred, uint32_t *outFlushed);
uint64_t dijun_vdi_get_stale_mixed_hold_count_for_test(uint32_t devId);
void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd);
void dijun_vdi_reset_r4p8_d1_stats_for_test(void);
void dijun_vdi_get_r4p8_d1_stats_for_test(uint32_t *outCoalescedPairs,
	uint32_t *outUrgentYields, uint32_t *outHbmBoosts, uint32_t *outHbmRestores,
	uint32_t *outPartialBlits, uint32_t *outDozeBlMode, uint32_t *outAodMaxDwellMs);
}

namespace {

int g_checks = 0;
int g_fails = 0;
std::atomic<int> g_refresh{0};
std::atomic<int> g_vblank{0};

void Check(bool cond, const char *msg)
{
	g_checks++;
	if (!cond) {
		g_fails++;
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

void OnHotPlug(uint32_t, bool, void *) {}
void OnRefresh(uint32_t, void *) { g_refresh.fetch_add(1, std::memory_order_relaxed); }
void OnVBlank(unsigned int, uint64_t, void *) { g_vblank.fetch_add(1, std::memory_order_relaxed); }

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

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> ids;
	std::vector<int32_t> fds;
	(void)GetDisplayReleaseFence(devId, ids, fds);
	for (int32_t fd : fds) {
		if (fd >= 0)
			close(fd);
	}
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

void PutLe32(uint8_t *p, uint32_t v)
{
	p[0] = static_cast<uint8_t>(v & 0xFFu);
	p[1] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
	p[2] = static_cast<uint8_t>((v >> 16u) & 0xFFu);
	p[3] = static_cast<uint8_t>((v >> 24u) & 0xFFu);
}

struct MemBh {
	BufferHandle *p{nullptr};
	int fd{-1};
	size_t total{0};

	MemBh(int32_t w, int32_t h, int32_t stride, int32_t fmt, size_t totalBytes,
	      uint64_t usage = 0ULL, bool withDjmd = false, uint64_t djmdMod = 0ULL,
	      bool withDmta = false, bool cachedHeap = false, bool withDmtm = false,
	      uint64_t dmtmMod = 0ULL, bool corruptCrc = false)
		: total(totalBytes)
	{
		fd = memfd_create("comp-r8r8", MFD_CLOEXEC);
		if (fd >= 0)
			(void)ftruncate(fd, static_cast<off_t>(totalBytes));
		const size_t nInts = withDjmd ? 3u : 0u;
		p = static_cast<BufferHandle *>(std::calloc(1u, sizeof(BufferHandle) + nInts * sizeof(int32_t)));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->format = fmt;
		p->size = static_cast<int32_t>(totalBytes);
		p->usage = usage;
		p->reserveFds = 0u;
		p->reserveInts = static_cast<uint32_t>(nInts);
		if (withDjmd) {
			p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
			p->reserve[1] = static_cast<int32_t>(djmdMod & 0xFFFFFFFFULL);
			p->reserve[2] = static_cast<int32_t>((djmdMod >> 32u) & 0xFFFFFFFFULL);
		}
		if (withDmta && fd >= 0 && totalBytes >= 8192u && (totalBytes % 4096u) == 0u) {
			uint8_t page[4096]{};
			PutLe32(page + 0, 0x444D5441u);
			PutLe32(page + 4, 4u);
			uint32_t res0 = (cachedHeap ? 1u : 0u) | (withDmtm ? 2u : 0u);
			PutLe32(page + 24, res0);
			if (withDmtm) {
				uint8_t *tr = page + 4032;
				PutLe32(tr + 0, 0x444D544Du);
				PutLe32(tr + 4, 1u);
				PutLe32(tr + 8, static_cast<uint32_t>(dmtmMod & 0xFFFFFFFFULL));
				PutLe32(tr + 12, static_cast<uint32_t>((dmtmMod >> 32u) & 0xFFFFFFFFULL));
				PutLe32(tr + 16, 4096u);
				PutLe32(tr + 20, static_cast<uint32_t>(w));
				PutLe32(tr + 24, static_cast<uint32_t>(h));
				PutLe32(tr + 28, static_cast<uint32_t>(stride));
				PutLe32(tr + 32, static_cast<uint32_t>(fmt));
				PutLe32(tr + 36, static_cast<uint32_t>(totalBytes));
				uint32_t crc = Crc32Ieee(tr, 60u);
				if (corruptCrc)
					crc ^= 1u;
				PutLe32(tr + 60, crc);
			}
			(void)pwrite(fd, page, sizeof(page), static_cast<off_t>(totalBytes - 4096u));
		}
	}

	~MemBh()
	{
		std::free(p);
		if (fd >= 0)
			close(fd);
	}
};

} // namespace

int main()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	Check(RegHotPlugCallback(OnHotPlug, nullptr) == 0, "init RegHotPlugCallback ok");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "init power ON ok");

	struct dijun_vdi *kms0 = dijun_vdi_get_kms_for_test(0u);
	Check(kms0 != nullptr, "kms0 ready");
	if (!kms0)
		return 1;
	const int fdBase = CountOpenFds();

	constexpr uint64_t kMod71 = 0x0800000000000071ULL;
	constexpr uint64_t kMod31 = 0x0800000000000031ULL;
	constexpr uint64_t kModAfrc = 0x0820000000000001ULL;
	constexpr uint64_t kModSc = 0x0800000000000231ULL;
	const size_t kTinySz = 16384u;

	/* ---- T1: G1-A DMTA recovery + unsupported fail-closed ---- */
	{
		MemBh afbcClient(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL,
		                 false, 0ULL, true, false, true, kMod71, false);
		Check(SetDisplayClientBuffer(0u, *afbcClient.p, -1) == 0, "T1: set stripped AFBC client");
		int32_t pf = -1;
		g_mock.dma_buf_sync_calls = 0u;
		Check(Commit(0u, pf) == 0, "T1: commit stripped AFBC client ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.last_fb_modifier == kMod31, "T1: client AFBC 0x71 recovered via DMTA (not LINEAR)");
		Check(g_mock.dma_buf_sync_calls == 0u, "T3: AFBC client skips DMA_BUF_IOCTL_SYNC");

		MemBh badCrc(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL,
		             false, 0ULL, true, false, true, kMod71, true);
		Check(SetDisplayClientBuffer(0u, *badCrc.p, -1) == 0, "T1: set corrupt DMTA client");
		const uint32_t fBefore = kms0->frame_commit_count;
		Check(Commit(0u, pf) == -1 && kms0->frame_commit_count == fBefore,
		      "T1: corrupt DMTA modifier fails closed (HDF_FAIL)");

		MemBh afrcClient(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL, true, kModAfrc);
		int acq = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
		Check(SetDisplayClientBuffer(0u, *afrcClient.p, acq) == 0, "T1: set AFRC client");
		Check(Commit(0u, pf) == -1 && kms0->frame_commit_count == fBefore,
		      "T1: unsupported AFRC client fails closed (never LINEAR 0)");

		MemBh scClient(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL, true, kModSc);
		Check(SetDisplayClientBuffer(0u, *scClient.p, -1) == 0, "T1: set AFBC|SC client");
		Check(Commit(0u, pf) == -1 && kms0->frame_commit_count == fBefore,
		      "T1: unsupported AFBC|SC client fails closed");

		Check(ClearDisplayClientBuffer(0u) == 0, "T1: clear client");
	}

	/* Layer DMTA recovery + unsupported rejection */
	uint32_t lid0 = 0u, lid1 = 0u;
	LayerInfo li{};
	li.width = 1440;
	li.height = 3200;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.pixFormat = V1_0::PIXEL_FMT_RGBA_8888;
	Check(CreateLayer(0u, li, lid0) == 0, "T1: create lid0");
	Check(CreateLayer(0u, li, lid1) == 0, "T1: create lid1");
	Check(SetLayerZorder(0u, lid0, 0u) == 0 && SetLayerZorder(0u, lid1, 1u) == 0, "zorder ok");
	Check(SetLayerRegion(0u, lid0, {0, 0, 1440, 3200}) == 0 &&
	      SetLayerCrop(0u, lid0, {0, 0, 1440, 3200}) == 0, "lid0 rect ok");
	Check(SetLayerRegion(0u, lid1, {0, 0, 1440, 3200}) == 0 &&
	      SetLayerCrop(0u, lid1, {0, 0, 1440, 3200}) == 0, "lid1 rect ok");

	{
		MemBh afbcLayer(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL,
		                false, 0ULL, true, false, true, kMod71, false);
		Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_DEVICE) == 0, "T1: lid0 DEVICE");
		Check(SetLayerBuffer(0u, lid0, *afbcLayer.p, -1) == 0, "T1: set stripped AFBC layer");
		Check(DestroyLayer(0u, lid1) == 0, "T1: remove lid1 temporarily");
		bool nf = true;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf, "T1: prepare stripped AFBC overlay");
		int32_t pf = -1;
		g_mock.dma_buf_sync_calls = 0u;
		Check(Commit(0u, pf) == 0, "T1: commit stripped AFBC overlay");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.last_fb_modifier == kMod31, "T1: layer AFBC 0x71 recovered via DMTA");
		Check(g_mock.dma_buf_sync_calls == 0u, "T3: AFBC layer skips DMA_BUF_IOCTL_SYNC");

		MemBh badLayer(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL, true, kModAfrc);
		Check(SetLayerBuffer(0u, lid0, *badLayer.p, -1) == 0, "T1: set AFRC layer");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1: AFRC layer rejected from DEVICE scanout");

		Check(CreateLayer(0u, li, lid1) == 0, "recreate lid1");
		Check(SetLayerZorder(0u, lid1, 1u) == 0 &&
		      SetLayerRegion(0u, lid1, {0, 0, 1440, 3200}) == 0 &&
		      SetLayerCrop(0u, lid1, {0, 0, 1440, 3200}) == 0, "lid1 restore ok");
	}

	/* ---- T2: G1-B SMQ replay dedup + preserved fence + TEST_ONLY ClientTarget ---- */
	{
		Check(RegRefreshCallback(OnRefresh, nullptr) == 0, "T2: RegRefreshCallback");
		MemBh bot(1440, 3200, 1440, 24 /* NV12 */, kTinySz);
		MemBh top1(1440, 3200, 1440 * 4, 12, kTinySz);
		MemBh top2(1440, 3200, 1440 * 4, 12, kTinySz);
		MemBh c1(1440, 3200, 1440 * 4, 12, kTinySz);
		MemBh c2(1440, 3200, 1440 * 4, 12, kTinySz);

		Check(SetLayerBuffer(0u, lid0, *bot.p, -1) == 0, "T2: bot");
		Check(SetLayerBuffer(0u, lid1, *top1.p, -1) == 0, "T2: top1");
		Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_CLIENT) == 0 &&
		      SetLayerCompositionType(0u, lid1, V1_0::COMPOSITION_CLIENT) == 0, "T2: pure CLIENT");
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T2: prepare CLIENT");
		Check(SetDisplayClientBuffer(0u, *c1.p, -1) == 0, "T2: set c1");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T2: commit c1");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		/* Switch to MIXED and replay exact same memfd c1 with fence=-1 (SMQ replay) */
		Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_DEVICE) == 0, "T2: bot DEVICE");
		g_mock.last_test_commit.plane_count = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T2: prepare MIXED");
		Check(g_mock.last_test_commit.plane_count == 2u,
		      "T2: ATOMIC_TEST_ONLY includes ClientTarget plane (2 planes total)");

		g_refresh.store(0);
		Check(SetDisplayClientBuffer(0u, *c1.p, -1) == 0, "T2: SMQ replay c1 fence=-1");
		int botFence = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
		Check(SetLayerBuffer(0u, lid0, *bot.p, botFence) == 0, "T2: attach botFence");
		uint32_t fb = kms0->frame_commit_count;
		Check(Commit(0u, pf) == 0 && pf == -1 &&
		      kms0->frame_commit_count == fb &&
		      dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 1u,
		      "T2: SMQ replay c1 does NOT bypass stale-mixed hold (1/2)");
		Check(g_refresh.load() == 1, "T2: hold 1 notifies refresh immediately");

		/* Replay again -> hold 2 (must NOT reset counter!) */
		Check(SetDisplayClientBuffer(0u, *c1.p, -1) == 0, "T2: SMQ replay c1 again");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf &&
		      Commit(0u, pf) == 0 && pf == -1 &&
		      dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 2u,
		      "T2: SMQ replay c1 keeps hold counter at 2/2");

		/* Frame 3 releases with preserved botFence (not stripped to -1!) */
		g_mock.last_dsi_commit.plane_acquire_fences[0] = -99;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf &&
		      Commit(0u, pf) == 0 && kms0->frame_commit_count == fb + 1u &&
		      dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 0u,
		      "T2: frame 3 releases mixed commit");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.last_dsi_commit.plane_acquire_fences[0] >= 0,
		      "T2: preserved acquireFence passed to DRM on frame-3 release");

		/* Change tail, replay c1 WITH fresh fence>=0 -> NOT treated as replay, commits immediately */
		Check(SetLayerBuffer(0u, lid1, *top2.p, -1) == 0, "T2: top2");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T2: prepare top2");
		int cf = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
		Check(SetDisplayClientBuffer(0u, *c1.p, cf) == 0, "T2: c1 with fresh fence");
		fb = kms0->frame_commit_count;
		Check(Commit(0u, pf) == 0 && kms0->frame_commit_count == fb + 1u,
		      "T2: same DMA-BUF with fresh fence>=0 is accepted as fresh render");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		/* Change tail, rotate to c2 (different inode) with fence=-1 -> commits immediately */
		Check(SetLayerBuffer(0u, lid1, *top1.p, -1) == 0, "T2: top1");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T2: prepare top1");
		Check(SetDisplayClientBuffer(0u, *c2.p, -1) == 0, "T2: rotate to c2 fence=-1");
		fb = kms0->frame_commit_count;
		Check(Commit(0u, pf) == 0 && kms0->frame_commit_count == fb + 1u,
		      "T2: distinct swapchain DMA-BUF inode accepted with fence=-1");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		Check(RegRefreshCallback(nullptr, nullptr) == 0, "T2: unregister refresh");
		Check(ClearDisplayClientBuffer(0u) == 0, "T2: clear client");
		Check(DestroyLayer(0u, lid1) == 0, "T2: destroy lid1");
	}

	/* ---- T3: G1-D sync_linear_rgb gating ---- */
	{
		constexpr uint64_t kGpuOnly = (1ULL << 8) | (1ULL << 10);
		constexpr uint64_t kCpuWrite = (1ULL << 1);
		bool nf = false;
		int32_t pf = -1;

		MemBh gpuLin(1440, 3200, 1440 * 4, 12, kTinySz, kGpuOnly);
		Check(SetLayerBuffer(0u, lid0, *gpuLin.p, -1) == 0, "T3: gpuLin");
		g_mock.dma_buf_sync_calls = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T3: commit gpuLin");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls == 0u, "T3: GPU-only linear skips DMA_BUF_IOCTL_SYNC");

		MemBh uncLin(1440, 3200, 1440 * 4, 12, kTinySz, kCpuWrite, false, 0ULL, true, false);
		Check(SetLayerBuffer(0u, lid0, *uncLin.p, -1) == 0, "T3: uncLin");
		g_mock.dma_buf_sync_calls = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T3: commit uncLin");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls == 0u, "T3: uncached-heap DMTA linear skips sync");

		MemBh cacLin(1440, 3200, 1440 * 4, 12, kTinySz, kCpuWrite, false, 0ULL, true, true);
		Check(SetLayerBuffer(0u, lid0, *cacLin.p, -1) == 0, "T3: cacLin");
		g_mock.dma_buf_sync_calls = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T3: commit cacLin");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls >= 1u, "T3: cached-heap CPU-write linear runs sync");

		MemBh legLin(1440, 3200, 1440 * 4, 12, kTinySz, 0ULL);
		int unsig = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		Check(SetLayerBuffer(0u, lid0, *legLin.p, unsig) == 0, "T3: unsignaled fence");
		g_mock.dma_buf_sync_calls = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T3: commit unsignaled");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls == 0u, "T3: unsignaled fence (usage=0) skips sync");

		int sig = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
		Check(SetLayerBuffer(0u, lid0, *legLin.p, sig) == 0, "T3: signaled fence");
		g_mock.dma_buf_sync_calls = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T3: commit signaled");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls >= 1u, "T3: signaled fence runs sync");

		int delayed = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int delayedDup = fcntl(delayed, F_DUPFD_CLOEXEC, 0);
		std::thread w([delayedDup]() {
			usleep(25000);
			uint64_t one = 1u;
			(void)write(delayedDup, &one, sizeof(one));
			close(delayedDup);
		});
		Check(SetLayerBuffer(0u, lid0, *cacLin.p, delayed) == 0, "T3: delayed CPU-write fence");
		g_mock.dma_buf_sync_calls = 0u;
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T3: commit delayed");
		w.join();
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls >= 1u, "T3: cached CPU-write waits for delayed fence & syncs");
	}

	/* ---- T1b: YUV odd-seq1 DMTM probe + SetVirtualDisplayBuffer DMTM recovery/reject ---- */
	{
		constexpr uint64_t kMod21 = 0x0800000000000021ULL;
		MemBh yuvAfbc(640, 480, 640, 24, kTinySz, 0ULL,
		              false, 0ULL, true, false, true, kMod21, false);
		uint32_t oddSeq = 1u;
		(void)pwrite(yuvAfbc.fd, &oddSeq, sizeof(oddSeq), static_cast<off_t>(kTinySz - 4096u + 12u));
		bool nf = false;
		int32_t pf = -1;
		Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_DEVICE) == 0, "T1b: yuv comp device");
		Check(SetLayerRegion(0u, lid0, IRect{0, 0, 640, 480}) == 0 &&
		      SetLayerCrop(0u, lid0, IRect{0, 0, 640, 480}) == 0, "T1b: yuv rects");
		Check(SetLayerBuffer(0u, lid0, *yuvAfbc.p, -1) == 0, "T1b: set stripped YUV AFBC (odd seq1)");
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T1b: commit YUV AFBC (odd seq1)");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.last_fb_modifier == kMod21,
		      "T1b: YUV immutable DMTM recovered even when DMTA seq1 is odd");
		Check(SetLayerRegion(0u, lid0, IRect{0, 0, 1440, 3200}) == 0 &&
		      SetLayerCrop(0u, lid0, IRect{0, 0, 1440, 3200}) == 0, "T1b: restore lid0 rects");

		int32_t vfmt = 12;
		uint32_t vdev = 0u;
		if (CreateVirtualDisplay(1920u, 1080u, vfmt, vdev) == 0) {
			MemBh wbSrc(1920, 1080, 1920 * 4, 12, kTinySz);
			MemBh wbOutOk(1920, 1080, 1920 * 4, 12, kTinySz, 0ULL,
			              false, 0ULL, true, false, true, kMod71, false);
			MemBh wbOutBad(1920, 1080, 1920 * 4, 12, kTinySz, 0ULL,
			               false, 0ULL, true, false, true, kMod71, true);
			Check(SetDisplayClientBuffer(vdev, *wbSrc.p, -1) == 0, "T1b: wb client src");
			Check(SetVirtualDisplayBuffer(vdev, *wbOutOk.p, -1) == 0, "T1b: wb stripped AFBC out");
			int32_t wf = -1;
			Check(Commit(vdev, wf) == 0, "T1b: wb commit stripped AFBC ok");
			if (wf >= 0) close(wf);
			Check(SetVirtualDisplayBuffer(vdev, *wbOutBad.p, -1) == 0, "T1b: wb corrupt DMTM out");
			wf = -1;
			Check(Commit(vdev, wf) != 0, "T1b: wb commit rejects corrupt DMTM output (fail-closed)");
			if (wf >= 0) close(wf);
			Check(DestroyVirtualDisplay(vdev) == 0, "T1b: destroy virtual display");
		}
	}

	/* ---- T3b: direct dijun_vdi_commit_client_rch_fences clears stale client_dmabuf_sync_skip ---- */
	{
		struct dijun_vdi sv{};
		Check(dijun_vdi_init(&sv) == 0 && dijun_vdi_power_on(&sv) == 0, "T3b: standalone vdi init/on");
		MemBh lin(1440, 3200, 1440 * 4, 12, kTinySz);
		struct dijun_vdi_client_buffer cb{lin.fd, 1440, 3200, 1440 * 4, 12};
		sv.client_dmabuf_sync_skip = 1u;
		g_mock.dma_buf_sync_calls = 0u;
		int32_t pf = -1, rf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&sv, &cb, -1, 0ULL, -1, &pf, &rf) == 0,
		      "T3b: commit with skip=1");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);
		Check(g_mock.dma_buf_sync_calls == 0u && sv.client_dmabuf_sync_skip == 0u,
		      "T3b: skip=1 honored and auto-reset after consumption");
		pf = -1; rf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&sv, &cb, -1, 0ULL, -1, &pf, &rf) == 0,
		      "T3b: second direct commit without skip");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);
		Check(g_mock.dma_buf_sync_calls >= 1u,
		      "T3b: direct commit does not inherit stale client_dmabuf_sync_skip");
		dijun_vdi_fini(&sv);
	}

	/* ---- T4: postpq-matrix defer + dirty clear + NONBLOCK + COLOR_UPDATE coalesce ---- */
	{
		auto getPq = [](int &dirty, uint32_t &def, uint32_t &fl) {
			dirty = -1; def = 0u; fl = 0u;
			dijun_vdi_get_postpq_stats_for_test(0u, &dirty, &def, &fl);
		};
		MemBh lin(1440, 3200, 1440 * 4, 12, kTinySz);
		mock_set_now_ms(1000);
		bool nf = false;
		int32_t pf = -1;
		Check(SetLayerBuffer(0u, lid0, *lin.p, -1) == 0, "T4: set layer");
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0, "T4: active commit @1000ms");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		mock_set_now_ms(1010);
		float warm[16] = {
			1.0f, 0.0f, 0.0f, 0.0f,
			0.0f, 0.9f, 0.0f, 0.0f,
			0.0f, 0.0f, 0.8f, 0.0f,
			0.0f, 0.0f, 0.0f, 1.0f,
		};
		const uint32_t ccBefore = g_mock.commit_count;
		int pqDirty = 0; uint32_t defBefore = 0u, flNow = 0u, defNow = 0u;
		getPq(pqDirty, defBefore, flNow);
		Check(dijun_vdi_entry_set_color_transform(0u, warm, 16u) == 0, "T4: set_color_transform active");
		getPq(pqDirty, defNow, flNow);
		Check(g_mock.commit_count == ccBefore &&
		      pqDirty == 1 &&
		      defNow == defBefore + 1u,
		      "T4: active stream defers standalone postpq-matrix commit");

		mock_set_now_ms(1020);
		Check(Commit(0u, pf) == 0, "T4: next frame merges postpq");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		getPq(pqDirty, defNow, flNow);
		Check(pqDirty == 0 && g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		      "T4: next frame commit merges matrix and clears color_transform_dirty");

		mock_set_now_ms(1600); // idle (>50ms)
		const uint32_t nbBefore = g_mock.nonblock_atomic_calls;
		Check(dijun_vdi_entry_set_color_transform(0u, nullptr, 0u) == 0, "T4: clear color_transform idle");
		getPq(pqDirty, defNow, flNow);
		Check(g_mock.nonblock_atomic_calls > nbBefore && pqDirty == 0,
		      "T4: idle postpq-off uses ATOMIC_NONBLOCK and clears dirty");

		g_mock.nonblock_atomic_errno = EBUSY;
		g_mock.nonblock_atomic_errno_times = 1;
		uint32_t defEb = 0u;
		getPq(pqDirty, defEb, flNow);
		Check(dijun_vdi_entry_set_color_transform(0u, warm, 16u) == 0, "T4: EBUSY non-fatal");
		getPq(pqDirty, defNow, flNow);
		Check(pqDirty == 1 && defNow == defEb + 1u,
		      "T4: EBUSY preserves dirty and increments postpq_deferred_count");
		g_mock.nonblock_atomic_errno = 0;
		mock_set_now_ms(1630);
		dijun_vdi_run_ltpo_idle_stepdown_for_test();
		uint32_t flBefore = 0u;
		getPq(pqDirty, defNow, flBefore);
		Check(pqDirty == 1, "T4b: deferred postpq waits <55ms before idle flush");
		mock_set_now_ms(1660);
		dijun_vdi_run_ltpo_idle_stepdown_for_test();
		getPq(pqDirty, defNow, flNow);
		Check(pqDirty == 0 && flNow == flBefore + 1u,
		      "T4b: idle stepdown flushes deferred postpq after >=55ms with no next frame");

		/* Active-stream deferred postpq-matrix flushes once stream goes idle */
		mock_set_now_ms(2000);
		Check(Commit(0u, pf) == 0, "T4b: frame @2000ms");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		mock_set_now_ms(2010);
		Check(dijun_vdi_entry_set_color_transform(0u, nullptr, 0u) == 0, "T4b: postpq-off entry call ok");
		getPq(pqDirty, defNow, flNow);
		Check(pqDirty == 1, "T4b: postpq-off deferred during active stream");
		mock_set_now_ms(2070);
		dijun_vdi_run_ltpo_idle_stepdown_for_test();
		getPq(pqDirty, defNow, flNow);
		Check(pqDirty == 0 && flNow == flBefore + 2u,
		      "T4b: deferred postpq-off flushed on idle stepdown");

		/* fb_width == 0 must not falsely clear color_transform_dirty (standalone vdi, race-free) */
		{
			struct dijun_vdi sv{};
			Check(dijun_vdi_init(&sv) == 0 && dijun_vdi_power_on(&sv) == 0, "T4b: standalone vdi init/on");
			const uint32_t savedW = sv.fb_width;
			sv.fb_width = 0u;
			mock_set_now_ms(2500);
			Check(dijun_vdi_set_color_transform(&sv, warm, 16u) == 0 && sv.color_transform_dirty == 1,
			      "T4b: fb_width==0 preserves color_transform_dirty");
			sv.fb_width = savedW;
			Check(dijun_vdi_flush_deferred_postpq(&sv, 1) == 0 && sv.color_transform_dirty == 0,
			      "T4b: force flush succeeds once fb_width restored");
			dijun_vdi_fini(&sv);
		}

		Check(dijun_vdi_entry_set_color_transform(0u, nullptr, 0u) == 0, "T4: cleanup color_transform");
		mock_set_now_ms(0);

		/* Non-consecutive COLOR_UPDATE coalescing */
		int sv[2] = {-1, -1};
		Check(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0, "T4: socketpair");
		if (sv[0] >= 0) {
			dijun_vdi_reset_r4p8_d1_stats_for_test();
			struct dijun_aod_ipc_msg m{};
			m.magic = DIJUN_AOD_IPC_MAGIC;
			m.version = DIJUN_AOD_IPC_VERSION;
			m.cmd = DIJUN_AOD_CMD_COLOR_UPDATE; m.shift_step = 1u; (void)send(sv[1], &m, sizeof(m), 0);
			m.cmd = DIJUN_AOD_CMD_TOUCH_BOOST;  m.shift_step = 0u; (void)send(sv[1], &m, sizeof(m), 0);
			m.cmd = DIJUN_AOD_CMD_COLOR_UPDATE; m.shift_step = 2u; (void)send(sv[1], &m, sizeof(m), 0);
			m.cmd = DIJUN_AOD_CMD_TOUCH_BOOST;  m.shift_step = 0u; (void)send(sv[1], &m, sizeof(m), 0);
			m.cmd = DIJUN_AOD_CMD_COLOR_UPDATE; m.shift_step = 3u; (void)send(sv[1], &m, sizeof(m), 0);
			dijun_vdi_drain_aod_ipc_fd_for_test(sv[0]);
			uint32_t coal = 0u;
			dijun_vdi_get_r4p8_d1_stats_for_test(&coal, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
			Check(coal >= 2u, "T4: non-consecutive COLOR_UPDATE messages coalesced");
			close(sv[0]);
			close(sv[1]);
		}
	}

	/* ---- T5: DP init active_client_fd=-1 & screen-off VBlank suppression ---- */
	Check(DestroyLayer(0u, lid0) == 0, "cleanup lid0 before T5");
	const int fdAfterT4 = CountOpenFds();
	Check(fdBase >= 0 && fdAfterT4 == fdBase, "T6a: zero FD leak across T1..T4");
	{
		mock_set_dp_extended_conf("extended=0\n");
		mock_set_dp_mirror_mode_conf("mode=mirror\n");
		struct dijun_vdi dp{};
		std::memset(&dp, 0x5A, sizeof(dp));
		dp.init_state = 0;
		g_mock.dp_conn_status = 1;
		uint32_t extId = 0u, extType = 0u, extModes = 0u;
		int extConn = 0;
		if (dijun_vdi_probe_external_connector(kms0->fd, &extId, &extType, &extConn, &extModes) == 0 && extId != 0u) {
			Check(dijun_vdi_init_external(&dp, kms0, extId) == 0, "T5: dp init ok");
			Check(dp.active_client_fd == -1, "T5: dp active_client_fd initialized to -1 (not 0)");
			dijun_vdi_detach_external(&dp);
		}
		/* DP mirror sync-skip propagation & arm_wb0_clone DMTM check */
		mock_emit_dp_uevent(1);
		dijun_vdi_notify_hpd_event_for_test();
		{
			char txt[256];
			for (int wi = 0; wi < 120; wi++) {
				std::memset(txt, 0, sizeof(txt));
				(void)mock_get_dp_audio_state(txt, sizeof(txt));
				if (std::strstr(txt, "connected=1") != nullptr)
					break;
				usleep(5000);
			}
		}
		{
			MemBh wb0Bad(1920, 1080, 1920 * 4, 12, kTinySz, 0ULL,
			             false, 0ULL, true, false, true, kMod71, true);
			int32_t wf0 = -1;
			Check(dijun_vdi_entry_arm_wb0_clone(*wb0Bad.p, &wf0) != 0,
			      "T5b: arm_wb0_clone rejects corrupt DMTM trailer");
			MemBh gpuLin(1440, 3200, 1440 * 4, 12, kTinySz, (1ULL << 8) | (1ULL << 10));
			uint32_t cLid = 0u;
			Check(CreateLayer(0u, li, cLid) == 0, "T5b: create client-comp layer");
			Check(SetLayerRegion(0u, cLid, {0, 0, 1440, 3200}) == 0 &&
			      SetLayerCrop(0u, cLid, {0, 0, 1440, 3200}) == 0 &&
			      SetLayerCompositionType(0u, cLid, V1_0::COMPOSITION_CLIENT) == 0 &&
			      SetLayerBuffer(0u, cLid, *gpuLin.p, -1) == 0,
			      "T5b: configure client-comp layer");
			bool nf5 = false;
			Check(PrepareDisplayLayers(0u, nf5) == 0 && nf5, "T5b: prepare forces pure client path");
			Check(ClearDisplayClientBuffer(0u) == 0, "T5b: clear client");
			Check(SetDisplayClientBuffer(0u, *gpuLin.p, -1) == 0, "T5b: set GPU-only linear client");
			g_mock.dma_buf_sync_calls = 0u;
			const uint32_t dpBefore = g_mock.dp_commit_count;
			int32_t pf = -1;
			Check(Commit(0u, pf) == 0, "T5b: commit primary + DP mirror GPU-only linear");
			if (pf >= 0) close(pf);
			DrainReleaseFences(0u);
			Check(g_mock.dp_commit_count > dpBefore,
			      "T5b: DP clientMirror committed frame");
			Check(g_mock.dma_buf_sync_calls == 0u,
			      "T5b: DP clientMirror preserves dmabuf_sync_skip (0 DMA_BUF_SYNC)");
			Check(DestroyLayer(0u, cLid) == 0, "T5b: destroy client-comp layer");
			Check(ClearDisplayClientBuffer(0u) == 0, "T5b: cleanup client");
		}
		mock_emit_dp_uevent(0);
		dijun_vdi_notify_hpd_event_for_test();
		{
			char txt[256];
			for (int wi = 0; wi < 120; wi++) {
				std::memset(txt, 0, sizeof(txt));
				(void)mock_get_dp_audio_state(txt, sizeof(txt));
				if (std::strstr(txt, "connected=0") != nullptr)
					break;
				usleep(5000);
			}
		}
		mock_set_dp_mirror_mode_conf(nullptr);
		mock_set_dp_extended_conf(nullptr);
		Check(RegDisplayVBlankCallback(0u, OnVBlank, nullptr) == 0, "T5: reg vblank");
		Check(SetDisplayVsyncEnabled(0u, true) == 0, "T5: enable vsync");
		Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T5: power OFF");
		usleep(20000);
		const int vbBefore = g_vblank.load();
		mock_emit_vblank(100u, 1000000LL, 0u);
		usleep(30000);
		Check(g_vblank.load() == vbBefore, "T5: VBlank callback suppressed while powered OFF");
		Check(SetDisplayVsyncEnabled(0u, false) == 0, "T5: disable vsync");
		Check(RegDisplayVBlankCallback(0u, nullptr, nullptr) == 0, "T5: unreg vblank");
		Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T5: restore power ON");
	}
	/* First SetDisplayVsyncEnabled lazily spawns persistent VsyncLoop (stopEventFd + ctrlEventFd = +2). */
	const int fdAfterVsync1 = CountOpenFds();
	Check(fdAfterVsync1 >= fdBase && fdAfterVsync1 <= fdBase + 2,
	      "T6b: VsyncLoop spawn adds at most 2 persistent eventfds");
	Check(SetDisplayVsyncEnabled(0u, true) == 0 && SetDisplayVsyncEnabled(0u, false) == 0,
	      "T5: second vsync toggle ok");
	const int fdAfter = CountOpenFds();
	Check(fdAfter == fdAfterVsync1, "T6c: zero FD leak on repeated vsync toggle");

	std::printf("TEST_R8_R8_LANE_C_COMPOSER checks=%d fails=%d fd_t1_t4_delta=%d fd_delta=%d\n",
	            g_checks, g_fails, fdAfterT4 - fdBase, fdAfter - fdAfterVsync1);
	return g_fails == 0 ? 0 : 1;
}
