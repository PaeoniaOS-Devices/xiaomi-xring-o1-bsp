/* SPDX-License-Identifier: Apache-2.0 */
/*
 * #03-R3.3 Host Unit Test Suite — Display Composer VDI DMTA v4 Geometry Contract:
 *   1. explicitColorMeta=1 still parses DMTA_KEY_CROP_RECT (7) while preserving explicit
 *      colorSpace/HDR (DMTA key 5/6 do not overwrite); explicitColorMeta=0 keeps HDR/DynHdr backfill.
 *   2. dmtaCrop safe intersection clips aligned trailing rows (544/816/1088 -> 540/810/1080)
 *      without disrupting valid sub-rect zoom/PiP crops or non-video RGB layers.
 *   3. DMTA_KEY_DIJUN_SLICE_H (0x444A5348) and BufferHandle::reserve[base+4] ('DJMD') fallback
 *      drive linear NV12/P010 ADDFB2 offsets[1] = stride * slice_h when backing capacity
 *      (minus 4KB DMTA tail page) permits, and safely clamp back to height on overflow,
 *      tight DMTA boundary intrusion, >align64(height), bad magic, or unstatable fds.
 *   4. Slot buffer switch and ClearLayerBuffer zero out dmtaCrop / dmtaSliceH with zero residue
 *      and zero FD / GEM / FB leaks.
 */
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *desc)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (!cond) {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL: %s\n", desc);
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

void OnHotplug(uint32_t devId, bool connected, void *data)
{
	(void)devId;
	(void)connected;
	(void)data;
}

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> ls;
	std::vector<int32_t> fs;
	if (GetDisplayReleaseFence(devId, ls, fs) == 0) {
		for (int32_t f : fs) {
			if (f >= 0)
				(void)dijun_sys_close(f);
		}
	}
}

struct FlexBh {
	std::vector<uint8_t> raw;

	FlexBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, int32_t sz,
		uint32_t reserveFds = 0u, uint32_t reserveInts = 0u)
	{
		const size_t total = sizeof(BufferHandle) +
			static_cast<size_t>(reserveFds + reserveInts) * sizeof(int32_t);
		raw.assign(total, 0u);
		auto *bh = ptr();
		bh->fd = fd;
		bh->width = w;
		bh->stride = stride;
		bh->height = h;
		bh->size = sz;
		bh->format = fmt;
		bh->usage = 0ULL;
		bh->reserveFds = reserveFds;
		bh->reserveInts = reserveInts;
	}

	BufferHandle *ptr() { return reinterpret_cast<BufferHandle *>(raw.data()); }

	void setDjmd(uint64_t mod, int32_t sliceH = 0, uint32_t magic = DIJUN_BH_RESERVE_MOD_MAGIC)
	{
		auto *bh = ptr();
		const uint32_t base = bh->reserveFds;
		if (bh->reserveInts >= 3u) {
			bh->reserve[base + 0u] = static_cast<int32_t>(magic);
			bh->reserve[base + 1u] = static_cast<int32_t>(static_cast<uint32_t>(mod & 0xFFFFFFFFULL));
			bh->reserve[base + 2u] = static_cast<int32_t>(static_cast<uint32_t>((mod >> 32u) & 0xFFFFFFFFULL));
		}
		if (bh->reserveInts >= 5u)
			bh->reserve[base + 4u] = sliceH;
	}
};

struct DmtaEntrySpec {
	uint32_t key;
	std::vector<uint8_t> val;
};

void AppendLeU32(std::vector<uint8_t> &v, uint32_t x)
{
	v.push_back(static_cast<uint8_t>(x & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 8u) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 16u) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 24u) & 0xFFu));
}

std::vector<uint8_t> MakeCropVal(int32_t x, int32_t y, int32_t w, int32_t h)
{
	std::vector<uint8_t> v;
	AppendLeU32(v, static_cast<uint32_t>(x));
	AppendLeU32(v, static_cast<uint32_t>(y));
	AppendLeU32(v, static_cast<uint32_t>(w));
	AppendLeU32(v, static_cast<uint32_t>(h));
	return v;
}

std::vector<uint8_t> MakeU32Val(uint32_t x)
{
	std::vector<uint8_t> v;
	AppendLeU32(v, x);
	return v;
}

int CreateMemfdWithDmta(size_t totalBytes, const std::vector<DmtaEntrySpec> &entries, bool writeDmta = true)
{
	int fd = memfd_create("mod03-r3p3-vdi", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, static_cast<off_t>(totalBytes)) != 0) {
		(void)close(fd);
		return -1;
	}
	if (!writeDmta)
		return fd;

	void *mp = ::mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		static_cast<off_t>(totalBytes - 4096u));
	if (mp == MAP_FAILED) {
		(void)close(fd);
		return -1;
	}
	std::memset(mp, 0, 4096u);
	auto *u32 = static_cast<uint32_t *>(mp);
	auto *arena = static_cast<uint8_t *>(mp) + 32u + 32u * 12u;
	u32[0] = 0x444D5441u; /* 'DMTA' */
	u32[1] = 4u;          /* version 4 */
	u32[2] = 0u;
	u32[3] = 2u;          /* even seq */
	uint32_t used = 0u;
	uint32_t cnt = 0u;
	for (const auto &e : entries) {
		if (cnt >= 32u)
			break;
		uint32_t *ent = u32 + 8u + cnt * 3u;
		ent[0] = e.key;
		ent[1] = (static_cast<uint32_t>(e.val.size()) << 16u) | (used & 0xFFFFu);
		ent[2] = 1u;
		if (!e.val.empty())
			std::memcpy(arena + used, e.val.data(), e.val.size());
		used += static_cast<uint32_t>((e.val.size() + 3u) & ~3u);
		cnt++;
	}
	u32[4] = cnt;
	u32[5] = used;
	(void)::munmap(mp, 4096u);
	return fd;
}

size_t Align4k(size_t n)
{
	return (n + 4095u) & ~static_cast<size_t>(4095u);
}

bool PrepareAndCommitSingleLayer(uint32_t devId)
{
	bool needFlush = true;
	if (PrepareDisplayLayers(devId, needFlush) != 0 || needFlush)
		return false;
	int32_t presentFence = -1;
	if (Commit(devId, presentFence) != 0)
		return false;
	if (presentFence >= 0)
		(void)dijun_sys_close(presentFence);
	DrainReleaseFences(devId);
	return true;
}

} // namespace

int main()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.backlight_hw = 2400u;
	g_mock.present_fence_make_real_pipe = 1;

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "R3.3: RegHotPlugCallback");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "R3.3: POWER_STATUS_ON");
	check(SetDisplayBacklight(0u, 32768u) == 0, "R3.3: SetDisplayBacklight");
	const int fdBase = CountOpenFds();

	/* =========================================================================
	 * T1: explicitColorMeta=1 still parses DMTA key=7 crop without overwriting
	 *     explicit colorSpace / HDR; explicitColorMeta=0 keeps HDR/DynHdr backfill.
	 * ========================================================================= */
	{
		const size_t sz1088 = Align4k(1920u * 1088u * 3u / 2u) + 4096u;
		const std::vector<uint8_t> kDynHdrRpu(12u, 0xA5u);
		const std::vector<uint8_t> kHdrDyn(8u, 0x5Au);
		int fd = CreateMemfdWithDmta(sz1088, {
			{6u, kDynHdrRpu},
			{5u, kHdrDyn},
			{7u, MakeCropVal(0, 0, 1920, 1080)},
		});
		check(fd >= 0, "T1: create memfd with DynHdr + HDR + DMTA crop");

		uint32_t lid = 0u;
		V1_0::LayerInfo info{};
		info.width = 1920;
		info.height = 1088;
		info.type = V1_0::LAYER_TYPE_GRAPHIC;
		info.bpp = 12;
		info.pixFormat = static_cast<V1_0::PixelFormat>(24); /* YCBCR_420_SP (NV12) */
		check(CreateLayer(0u, info, lid) == 0, "T1: CreateLayer NV12 1920x1088");

		/* Set explicit SDR BT.709 color meta (explicitColorMeta = true, colorSpace = 0, isHdrLayer = 0) */
		std::vector<int8_t> csSdr = {0};
		check(SetLayerPerFrameParameter(0u, lid, "ColorSpace", csSdr) == 0,
		      "T1: SetLayerPerFrameParameter ColorSpace=0 (explicitColorMeta=1)");

		FlexBh bh(fd, 1920, 1088, 1920, 24, static_cast<int32_t>(sz1088));
		check(SetLayerBuffer(0u, lid, *bh.ptr(), -1) == 0, "T1: SetLayerBuffer");
		check(SetLayerCrop(0u, lid, {0, 0, 1920, 1088}) == 0, "T1: SetLayerCrop 1920x1088");
		check(SetLayerRegion(0u, lid, {0, 0, 1440, 810}) == 0, "T1: SetLayerRegion 1440x810");

		g_mock.tm_blob_created_seen = 0;
		check(PrepareAndCommitSingleLayer(0u), "T1: Commit explicitColorMeta=1 layer");
		/* Scaled 1920x1080 -> 1440x810 applies 5-tap 2px inset on 1080 (=> 1076, strictly <= 1080, never 1084) */
		check(g_mock.last_dsi_commit.plane_src_y[0] + g_mock.last_dsi_commit.plane_src_h[0] <= 1080u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 1076u,
		      "T1: explicitColorMeta=1 still applies DMTA key=7 crop (h<=1080, 1076 after 5-tap inset)");
		check(g_mock.last_dsi_commit.plane_tm_en[0] == 0u && g_mock.tm_blob_created_seen == 0 &&
		      g_mock.last_y2r_blob_data.matrix[2] == 1836,
		      "T1: explicitColorMeta=1 preserves BT.709 SDR and blocks DMTA key 5/6 overwrite");
		check(DestroyLayer(0u, lid) == 0, "T1: DestroyLayer explicitColorMeta=1");

		/* Control: explicitColorMeta=0 on the same DMTA buffer still enables DynHdr PQ HDR backfill */
		uint32_t lid2 = 0u;
		check(CreateLayer(0u, info, lid2) == 0, "T1-ctrl: CreateLayer NV12");
		check(SetLayerBuffer(0u, lid2, *bh.ptr(), -1) == 0, "T1-ctrl: SetLayerBuffer");
		check(SetLayerCrop(0u, lid2, {0, 0, 1920, 1088}) == 0, "T1-ctrl: SetLayerCrop");
		check(SetLayerRegion(0u, lid2, {0, 0, 1440, 810}) == 0, "T1-ctrl: SetLayerRegion");
		g_mock.tm_blob_created_seen = 0;
		check(PrepareAndCommitSingleLayer(0u), "T1-ctrl: Commit explicitColorMeta=0 layer");
		check(g_mock.last_dsi_commit.plane_tm_en[0] == 1u && g_mock.tm_blob_created_seen == 1 &&
		      g_mock.last_y2r_blob_data.matrix[2] == 1718,
		      "T1-ctrl: explicitColorMeta=0 still backfills DynHdr RPU BT.2020 PQ + PrePQ TM");
		check(g_mock.last_dsi_commit.plane_src_h[0] == 1076u,
		      "T1-ctrl: explicitColorMeta=0 also applies DMTA key=7 crop");
		check(DestroyLayer(0u, lid2) == 0, "T1-ctrl: DestroyLayer");
		(void)close(fd);
		std::printf("[PASS] T1 explicitColorMeta=1 DMTA key=7 crop & HDR isolation verified\n");
	}

	/* =========================================================================
	 * T2: dmtaCrop safe intersection clips aligned trailing rows without
	 *     breaking sub-region zoom/PiP crops or non-video RGB layers.
	 * ========================================================================= */
	{
		const size_t sz544 = Align4k(960u * 544u * 3u / 2u) + 4096u;
		int fd = CreateMemfdWithDmta(sz544, {
			{7u, MakeCropVal(0, 0, 960, 540)},
		});
		check(fd >= 0, "T2: create 960x544 memfd with DMTA crop 960x540");

		uint32_t lid = 0u;
		V1_0::LayerInfo info{};
		info.width = 960;
		info.height = 544;
		info.type = V1_0::LAYER_TYPE_GRAPHIC;
		info.bpp = 12;
		info.pixFormat = static_cast<V1_0::PixelFormat>(24);
		check(CreateLayer(0u, info, lid) == 0, "T2: CreateLayer 960x544");

		FlexBh bh(fd, 960, 544, 960, 24, static_cast<int32_t>(sz544));
		check(SetLayerBuffer(0u, lid, *bh.ptr(), -1) == 0, "T2: SetLayerBuffer");

		/* 2a. Full aligned crop 960x544 -> intersected to 960x540 (1:1 zero-scale, exact 540) */
		check(SetLayerCrop(0u, lid, {0, 0, 960, 544}) == 0, "T2a: SetLayerCrop 960x544");
		check(SetLayerRegion(0u, lid, {0, 0, 960, 540}) == 0, "T2a: SetLayerRegion 960x540");
		check(PrepareAndCommitSingleLayer(0u), "T2a: Commit 960x544 -> 960x540");
		check(g_mock.last_dsi_commit.plane_src_x[0] == 0u &&
		      g_mock.last_dsi_commit.plane_src_y[0] == 0u &&
		      g_mock.last_dsi_commit.plane_src_w[0] == 960u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 540u,
		      "T2a: aligned 960x544 crop intersected cleanly to 960x540");

		/* 2b. Sub-rect zoom/PiP strictly inside dmtaCrop -> preserved verbatim */
		check(SetLayerCrop(0u, lid, {160, 80, 640, 360}) == 0, "T2b: SetLayerCrop sub-rect");
		check(SetLayerRegion(0u, lid, {100, 200, 640, 360}) == 0, "T2b: SetLayerRegion 1:1 sub-rect");
		check(PrepareAndCommitSingleLayer(0u), "T2b: Commit sub-rect");
		check(g_mock.last_dsi_commit.plane_src_x[0] == 160u &&
		      g_mock.last_dsi_commit.plane_src_y[0] == 80u &&
		      g_mock.last_dsi_commit.plane_src_w[0] == 640u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 360u,
		      "T2b: valid sub-region zoom/PiP crop preserved untouched");

		/* 2c. Partial sub-rect overflowing bottom aligned rows -> intersected at bottom edge */
		check(SetLayerCrop(0u, lid, {160, 180, 640, 364}) == 0, "T2c: SetLayerCrop overflowing sub-rect");
		check(SetLayerRegion(0u, lid, {100, 200, 640, 360}) == 0, "T2c: SetLayerRegion 640x360");
		check(PrepareAndCommitSingleLayer(0u), "T2c: Commit overflowing sub-rect");
		check(g_mock.last_dsi_commit.plane_src_x[0] == 160u &&
		      g_mock.last_dsi_commit.plane_src_y[0] == 180u &&
		      g_mock.last_dsi_commit.plane_src_w[0] == 640u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 360u,
		      "T2c: overflowing sub-rect clipped at dmtaCrop bottom (h=360)");

		/* 2d. Non-zero origin dmtaCrop={16,8,928,528} + invalid dmtaCrop rejected */
		int fdOff = CreateMemfdWithDmta(sz544, {
			{7u, MakeCropVal(16, 8, 928, 528)},
		});
		FlexBh bhOff(fdOff, 960, 544, 960, 24, static_cast<int32_t>(sz544));
		check(SetLayerBuffer(0u, lid, *bhOff.ptr(), -1) == 0, "T2d: SetLayerBuffer offset dmtaCrop");
		check(SetLayerCrop(0u, lid, {0, 0, 960, 544}) == 0, "T2d: SetLayerCrop full");
		check(SetLayerRegion(0u, lid, {0, 0, 928, 528}) == 0, "T2d: SetLayerRegion 928x528");
		check(PrepareAndCommitSingleLayer(0u), "T2d: Commit offset dmtaCrop");
		check(g_mock.last_dsi_commit.plane_src_x[0] == 16u &&
		      g_mock.last_dsi_commit.plane_src_y[0] == 8u &&
		      g_mock.last_dsi_commit.plane_src_w[0] == 928u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 528u,
		      "T2d: non-zero origin dmtaCrop intersected accurately");

		int fdBadCrop = CreateMemfdWithDmta(sz544, {
			{7u, MakeCropVal(0, 0, 960, 600)}, /* y+h > buffer.height -> must ignore */
		});
		FlexBh bhBadCrop(fdBadCrop, 960, 544, 960, 24, static_cast<int32_t>(sz544));
		check(SetLayerBuffer(0u, lid, *bhBadCrop.ptr(), -1) == 0, "T2d: SetLayerBuffer OOB dmtaCrop");
		check(SetLayerCrop(0u, lid, {0, 0, 960, 544}) == 0, "T2d: SetLayerCrop 960x544");
		check(SetLayerRegion(0u, lid, {0, 0, 960, 544}) == 0, "T2d: SetLayerRegion 960x544");
		check(PrepareAndCommitSingleLayer(0u), "T2d: Commit OOB dmtaCrop ignored");
		check(g_mock.last_dsi_commit.plane_src_w[0] == 960u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 544u,
		      "T2d: out-of-bounds dmtaCrop ignored safely");
		check(DestroyLayer(0u, lid) == 0, "T2: DestroyLayer YUV");
		(void)close(fd);
		(void)close(fdOff);
		(void)close(fdBadCrop);

		/* 2e. Non-video RGB layer unaffected even if tail page contains DMTA key=7 */
		const size_t szRgb = Align4k(640u * 480u * 4u) + 4096u;
		int fdRgb = CreateMemfdWithDmta(szRgb, {
			{7u, MakeCropVal(0, 0, 320, 240)},
		});
		uint32_t lidRgb = 0u;
		V1_0::LayerInfo rgbInfo{};
		rgbInfo.width = 640;
		rgbInfo.height = 480;
		rgbInfo.type = V1_0::LAYER_TYPE_GRAPHIC;
		rgbInfo.bpp = 32;
		rgbInfo.pixFormat = static_cast<V1_0::PixelFormat>(12); /* RGBA_8888 */
		check(CreateLayer(0u, rgbInfo, lidRgb) == 0, "T2e: CreateLayer RGB");
		FlexBh bhRgb(fdRgb, 640, 480, 640 * 4, 12, static_cast<int32_t>(szRgb));
		check(SetLayerBuffer(0u, lidRgb, *bhRgb.ptr(), -1) == 0, "T2e: SetLayerBuffer RGB");
		check(SetLayerCrop(0u, lidRgb, {0, 0, 640, 480}) == 0, "T2e: SetLayerCrop RGB");
		check(SetLayerRegion(0u, lidRgb, {0, 0, 640, 480}) == 0, "T2e: SetLayerRegion RGB");
		check(PrepareAndCommitSingleLayer(0u), "T2e: Commit RGB");
		check(g_mock.last_dsi_commit.plane_src_w[0] == 640u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 480u,
		      "T2e: non-video RGB layer is never cropped by DMTA");
		check(DestroyLayer(0u, lidRgb) == 0, "T2e: DestroyLayer RGB");
		(void)close(fdRgb);
		std::printf("[PASS] T2 dmtaCrop safe intersection, sub-rect zoom & RGB isolation verified\n");
	}

	/* =========================================================================
	 * T3: DMTA_KEY_DIJUN_SLICE_H (0x444A5348) & reserve[base+4] ('DJMD')
	 *     UV offset handling + strict bounds / 4KB DMTA tail guard clamp.
	 * ========================================================================= */
	{
		uint32_t lid = 0u;
		V1_0::LayerInfo info{};
		info.width = 1920;
		info.height = 1080;
		info.type = V1_0::LAYER_TYPE_GRAPHIC;
		info.bpp = 12;
		info.pixFormat = static_cast<V1_0::PixelFormat>(24);
		check(CreateLayer(0u, info, lid) == 0, "T3: CreateLayer");
		check(SetLayerCrop(0u, lid, {0, 0, 1920, 1080}) == 0, "T3: SetLayerCrop");
		check(SetLayerRegion(0u, lid, {0, 0, 1440, 810}) == 0, "T3: SetLayerRegion");

		/* 3a. Valid NV12 slice_h=1088 via DMTA_KEY_DIJUN_SLICE_H with USE_VIDEO_DECODER capacity */
		const size_t szNv12Dec = Align4k(1920u * 1088u * 3u / 2u) + 4096u; /* 3,133,440 + 4,096 */
		int fdNv12 = CreateMemfdWithDmta(szNv12Dec, {
			{0x444A5348u, MakeU32Val(1088u)},
		});
		FlexBh bhNv12(fdNv12, 1920, 1080, 1920, 24, static_cast<int32_t>(szNv12Dec));
		check(SetLayerBuffer(0u, lid, *bhNv12.ptr(), -1) == 0, "T3a: SetLayerBuffer NV12 slice_h=1088");
		check(PrepareAndCommitSingleLayer(0u), "T3a: Commit NV12 slice_h=1088");
		check(g_mock.last_fb_offsets[0] == 0u &&
		      g_mock.last_fb_offsets[1] == 1920u * 1088u,
		      "T3a: NV12 valid DMTA_KEY_DIJUN_SLICE_H=1088 sets ADDFB2 offsets[1]=stride*1088");
		(void)close(fdNv12);

		/* 3b. Valid P010 slice_h=1088 via DMTA_KEY_DIJUN_SLICE_H */
		const size_t szP010Dec = Align4k(3840u * 1088u * 3u / 2u) + 4096u; /* 6,266,880 + 4,096 */
		int fdP010 = CreateMemfdWithDmta(szP010Dec, {
			{0x444A5348u, MakeU32Val(1088u)},
		});
		FlexBh bhP010(fdP010, 1920, 1080, 3840, 35, static_cast<int32_t>(szP010Dec));
		check(SetLayerBuffer(0u, lid, *bhP010.ptr(), -1) == 0, "T3b: SetLayerBuffer P010 slice_h=1088");
		check(PrepareAndCommitSingleLayer(0u), "T3b: Commit P010 slice_h=1088");
		check(g_mock.last_fb_offsets[0] == 0u &&
		      g_mock.last_fb_offsets[1] == 3840u * 1088u,
		      "T3b: P010 valid DMTA_KEY_DIJUN_SLICE_H=1088 sets ADDFB2 offsets[1]=stride*1088");
		(void)close(fdP010);

		/* 3c. Fallback to BufferHandle::reserve[base+4] with 'DJMD' magic (with reserveFds=1 offset) */
		int fdRes = CreateMemfdWithDmta(szNv12Dec, {}); /* DMTA page present, no 0x444A5348 key */
		FlexBh bhRes(fdRes, 1920, 1080, 1920, 24, static_cast<int32_t>(szNv12Dec), 1u, 5u);
		bhRes.setDjmd(0ULL, 1088, DIJUN_BH_RESERVE_MOD_MAGIC);
		check(SetLayerBuffer(0u, lid, *bhRes.ptr(), -1) == 0, "T3c: SetLayerBuffer reserve[base+4] DJMD");
		check(PrepareAndCommitSingleLayer(0u), "T3c: Commit reserve[base+4] DJMD");
		check(g_mock.last_fb_offsets[1] == 1920u * 1088u,
		      "T3c: BufferHandle::reserve[base+4] ('DJMD') fallback sets offsets[1]=stride*1088");

		/* Wrong magic in reserve[base] must be ignored -> stays compact height */
		bhRes.setDjmd(0ULL, 1088, 0x12345678u);
		check(SetLayerBuffer(0u, lid, *bhRes.ptr(), -1) == 0, "T3c-bad: SetLayerBuffer wrong magic");
		check(PrepareAndCommitSingleLayer(0u), "T3c-bad: Commit wrong magic");
		check(g_mock.last_fb_offsets[1] == 1920u * 1080u,
		      "T3c-bad: wrong magic in reserve[base] ignored -> offsets[1]=stride*1080");
		(void)close(fdRes);

		/* 3d. Tight 1920x1080 + 4KB DMTA (test_buffer_vdi_d1p:1342 contract): slice_h=1088 MUST clamp to 1080 */
		const size_t szTight = Align4k(1920u * 1080u * 3u / 2u) + 4096u; /* 3,112,960 + 4,096 */
		int fdTight = CreateMemfdWithDmta(szTight, {
			{0x444A5348u, MakeU32Val(1088u)},
		});
		FlexBh bhTight(fdTight, 1920, 1080, 1920, 24, static_cast<int32_t>(szTight), 0u, 5u);
		bhTight.setDjmd(0ULL, 1088, DIJUN_BH_RESERVE_MOD_MAGIC);
		check(SetLayerBuffer(0u, lid, *bhTight.ptr(), -1) == 0, "T3d: SetLayerBuffer tight 1080");
		check(PrepareAndCommitSingleLayer(0u), "T3d: Commit tight 1080");
		check(g_mock.last_fb_offsets[1] == 1920u * 1080u,
		      "T3d: tight 1920x1080 + 4KB DMTA clamps slice_h=1088 safely back to height=1080");
		(void)close(fdTight);

		/* 3e. Razor-edge 4KB DMTA intrusion guard:
		 *     1280x530 NV12: compact=1,017,600 -> align4k=1,019,904 -> +4KB DMTA=1,024,000.
		 *     slice_h=532 needs 1280*532 + 1280*265 = 1,020,160: < 1,024,000 (fd size)
		 *     but > 1,019,904 (intrudes into trailing 4KB DMTA page) -> MUST clamp to 530! */
		const size_t szEdge = Align4k(1280u * 530u * 3u / 2u) + 4096u; /* 1,019,904 + 4,096 = 1,024,000 */
		int fdEdge = CreateMemfdWithDmta(szEdge, {
			{0x444A5348u, MakeU32Val(532u)},
		});
		FlexBh bhEdge(fdEdge, 1280, 530, 1280, 24, static_cast<int32_t>(szEdge));
		check(SetLayerBuffer(0u, lid, *bhEdge.ptr(), -1) == 0, "T3e: SetLayerBuffer razor-edge DMTA");
		check(SetLayerCrop(0u, lid, {0, 0, 1280, 530}) == 0, "T3e: SetLayerCrop 1280x530");
		check(SetLayerRegion(0u, lid, {0, 0, 1280, 530}) == 0, "T3e: SetLayerRegion 1280x530");
		check(PrepareAndCommitSingleLayer(0u), "T3e: Commit razor-edge DMTA");
		check(g_mock.last_fb_offsets[1] == 1280u * 530u,
		      "T3e: slice_h=532 intruding into 4KB DMTA tail page strictly clamped to 530");
		(void)close(fdEdge);

		/* 3f. slice_h > align64(height) (1152 > 1088) must clamp back to height even with 8MB backing */
		const size_t szHuge = 8u * 1024u * 1024u;
		int fdHuge = CreateMemfdWithDmta(szHuge, {
			{0x444A5348u, MakeU32Val(1152u)},
		});
		FlexBh bhHuge(fdHuge, 1920, 1080, 1920, 24, static_cast<int32_t>(szHuge));
		check(SetLayerBuffer(0u, lid, *bhHuge.ptr(), -1) == 0, "T3f: SetLayerBuffer slice_h=1152");
		check(SetLayerCrop(0u, lid, {0, 0, 1920, 1080}) == 0, "T3f: SetLayerCrop 1920x1080");
		check(SetLayerRegion(0u, lid, {0, 0, 1440, 810}) == 0, "T3f: SetLayerRegion 1440x810");
		check(PrepareAndCommitSingleLayer(0u), "T3f: Commit slice_h=1152");
		check(g_mock.last_fb_offsets[1] == 1920u * 1080u,
		      "T3f: slice_h=1152 > align64(1080)=1088 clamped back to height=1080");
		(void)close(fdHuge);

		/* 3g. Unstatable fixture fd (eventfd, st_size=0) with reserve[4]=1088 fails closed to height=1080 */
		int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		FlexBh bhEfd(efd, 1920, 1080, 1920, 24, static_cast<int32_t>(szNv12Dec), 0u, 5u);
		bhEfd.setDjmd(0ULL, 1088, DIJUN_BH_RESERVE_MOD_MAGIC);
		check(SetLayerBuffer(0u, lid, *bhEfd.ptr(), -1) == 0, "T3g: SetLayerBuffer eventfd");
		check(PrepareAndCommitSingleLayer(0u), "T3g: Commit eventfd");
		check(g_mock.last_fb_offsets[1] == 1920u * 1080u,
		      "T3g: eventfd (st_size==0) fails closed to compact offsets[1]=stride*1080");
		(void)close(efd);

		check(DestroyLayer(0u, lid) == 0, "T3: DestroyLayer");
		std::printf("[PASS] T3 DMTA_KEY_DIJUN_SLICE_H, reserve[base+4] fallback & 4KB DMTA clamp verified\n");
	}

	/* =========================================================================
	 * T4: Slot buffer switch & ClearLayerBuffer zero out dmtaCrop / dmtaSliceH
	 *     with zero residue across frames.
	 * ========================================================================= */
	{
		const size_t szBig = Align4k(960u * 576u * 3u / 2u) + 4096u; /* fits slice_h=576 + 4KB DMTA */
		const size_t szPlain = Align4k(960u * 544u * 3u / 2u);       /* no DMTA page */
		int fdA = CreateMemfdWithDmta(szBig, {
			{7u, MakeCropVal(0, 0, 960, 540)},
			{0x444A5348u, MakeU32Val(576u)},
		});
		int fdB = CreateMemfdWithDmta(szPlain, {}, false);

		uint32_t lid = 0u;
		V1_0::LayerInfo info{};
		info.width = 960;
		info.height = 544;
		info.type = V1_0::LAYER_TYPE_GRAPHIC;
		info.bpp = 12;
		info.pixFormat = static_cast<V1_0::PixelFormat>(24);
		check(CreateLayer(0u, info, lid) == 0, "T4: CreateLayer");

		FlexBh bhA(fdA, 960, 544, 960, 24, static_cast<int32_t>(szBig));
		FlexBh bhB(fdB, 960, 544, 960, 24, static_cast<int32_t>(szPlain));

		/* Frame 1: buffer A sets dmtaCrop={0,0,960,540} and dmtaSliceH=576 */
		check(SetLayerBuffer(0u, lid, *bhA.ptr(), -1) == 0, "T4: SetLayerBuffer frame 1 (DMTA)");
		check(SetLayerCrop(0u, lid, {0, 0, 960, 544}) == 0, "T4: SetLayerCrop 960x544");
		check(SetLayerRegion(0u, lid, {0, 0, 960, 540}) == 0, "T4: SetLayerRegion 960x540");
		check(PrepareAndCommitSingleLayer(0u), "T4: Commit frame 1");
		check(g_mock.last_dsi_commit.plane_src_h[0] == 540u &&
		      g_mock.last_fb_offsets[1] == 960u * 576u,
		      "T4: frame 1 active dmtaCrop=540 & dmtaSliceH=576");

		/* Frame 2: direct switch to buffer B (no DMTA) -> both dmtaCrop & dmtaSliceH cleared */
		check(SetLayerBuffer(0u, lid, *bhB.ptr(), -1) == 0, "T4: SetLayerBuffer frame 2 (plain)");
		check(SetLayerRegion(0u, lid, {0, 0, 960, 544}) == 0, "T4: SetLayerRegion 960x544");
		check(PrepareAndCommitSingleLayer(0u), "T4: Commit frame 2");
		check(g_mock.last_dsi_commit.plane_src_h[0] == 544u &&
		      g_mock.last_fb_offsets[1] == 960u * 544u,
		      "T4: direct buffer switch leaves zero dmtaCrop/dmtaSliceH residue");

		/* Frame 3: re-bind buffer A, then ClearLayerBuffer, then bind buffer B -> zero residue */
		check(SetLayerBuffer(0u, lid, *bhA.ptr(), -1) == 0, "T4: re-bind buffer A");
		check(ClearLayerBuffer(0u, lid) == 0, "T4: ClearLayerBuffer");
		check(SetLayerBuffer(0u, lid, *bhB.ptr(), -1) == 0, "T4: bind buffer B after ClearLayerBuffer");
		check(PrepareAndCommitSingleLayer(0u), "T4: Commit after ClearLayerBuffer");
		check(g_mock.last_dsi_commit.plane_src_h[0] == 544u &&
		      g_mock.last_fb_offsets[1] == 960u * 544u,
		      "T4: ClearLayerBuffer leaves zero dmtaCrop/dmtaSliceH residue");

		check(DestroyLayer(0u, lid) == 0, "T4: DestroyLayer");
		(void)close(fdA);
		(void)close(fdB);
		std::printf("[PASS] T4 slot buffer switch & ClearLayerBuffer zero-residue verified\n");
	}

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "R3.3: zero FD leak (fdEnd == fdBase)");
	check(g_mock.live_gem_handles == 0, "R3.3: zero GEM handle leak");
	std::printf("SUMMARY suite=mod03_r3p3_dmta_crop_slice checks=%d fails=%d fd_delta=%d status=%s\n",
		g_checks.load(), g_fails.load(), fdEnd - fdBase,
		g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
