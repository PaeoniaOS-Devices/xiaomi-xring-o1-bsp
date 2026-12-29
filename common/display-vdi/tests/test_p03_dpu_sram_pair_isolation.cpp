/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * P0-3-A Host Verification Suite: XRING O1 DPU Pair-Shared Line-Buffer SRAM
 * Isolation + Two-Pass Conflict-Avoidant RCH Picker + All 3 Commit Paths
 * (Regular Atomic / Modeset Re-attach, WB1 Offline, LTPO PhaseB Async).
 *
 * Runs cleanly under:
 *   1) Normal -O2 -Wall -Wextra -Werror
 *   2) ASan + UBSan + LSan
 *   3) TSan
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <mutex>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_set_max_hw_planes_override_for_test(int val);

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void Check(bool cond, const char *what)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (!cond) {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL: %s\n", what);
	}
}

int CountOpenFds()
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	int dfd = dirfd(dir);
	int count = 0;
	while (struct dirent *de = readdir(dir)) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		count++;
	}
	closedir(dir);
	return count;
}

/* ==========================================================================
 * Exact replica of kernel xring-modules/drivers/display/dpu/dpu_plane.c
 * (IS_ODD_RCH L47-51, dpu_plane_pipe_check L97-160, dpu_format.c L22-86)
 * ========================================================================== */
constexpr uint16_t kOneSramSize = 4096u;
constexpr uint16_t kDoubleSramSize = 8192u;
constexpr uint32_t kExtenderModeNone = 0u;
constexpr uint32_t kExtenderModeRight = 2u;

bool KernelIsOddRch(int32_t rch_id)
{
	return rch_id == DIJUN_RCH_V_0 || rch_id == DIJUN_RCH_V_1 ||
		rch_id == DIJUN_RCH_G_3 || rch_id == DIJUN_RCH_V_2 ||
		rch_id == DIJUN_RCH_G_5;
}

bool KernelIsVideoRch(int32_t rch_id)
{
	return rch_id == DIJUN_RCH_V_0 || rch_id == DIJUN_RCH_V_1 ||
		rch_id == DIJUN_RCH_V_2 || rch_id == DIJUN_RCH_V_3;
}

bool KernelFmtIsAfbc(uint64_t mod)
{
	return (mod >> 52u) == ((DRM_FORMAT_MOD_VENDOR_ARM << 4u) | DRM_FORMAT_MOD_ARM_TYPE_AFBC);
}

int KernelFormatPlaneCount(uint32_t drm_fmt)
{
	switch (drm_fmt) {
	case DRM_FORMAT_NV12:
	case DRM_FORMAT_NV21:
	case DRM_FORMAT_P010:
	case DRM_FORMAT_P016:
		return 2;
	case DRM_FORMAT_YUV420:
	case DRM_FORMAT_YVU420:
		return 3;
	default:
		return 1;
	}
}

bool KernelFormatIsYuv(uint32_t drm_fmt)
{
	switch (drm_fmt) {
	case DRM_FORMAT_YUYV:
	case DRM_FORMAT_UYVY:
	case DRM_FORMAT_NV12:
	case DRM_FORMAT_NV21:
	case DRM_FORMAT_YUV420:
	case DRM_FORMAT_YVU420:
	case DRM_FORMAT_P010:
	case DRM_FORMAT_P016:
		return true;
	default:
		return false;
	}
}

/* Returns 0 on pass, negative error code matching dpu_plane_pipe_check on violation. */
int KernelDpuPlanePipeCheck(int32_t rch_id, uint32_t drm_fmt, uint64_t modifier,
                            uint32_t rotation, uint32_t extender_mode,
                            const struct dijun_dpu_sram_param &sram)
{
	if (rch_id < 0 || rch_id >= static_cast<int32_t>(DIJUN_RCH_COUNT))
		return -1;
	if (sram.total_sram_size == 0u)
		return -2;
	const uint16_t max_lbuf = KernelIsOddRch(rch_id) ? kDoubleSramSize : kOneSramSize;
	if (sram.total_sram_size > max_lbuf)
		return -3;
	if (KernelIsOddRch(rch_id)) {
		if ((static_cast<uint32_t>(sram.sram_base_addr) +
		     static_cast<uint32_t>(sram.total_sram_size)) > kOneSramSize &&
		    sram.sram_mem_map == 0u)
			return -4;
	} else if (sram.sram_mem_map != 1u) {
		return -5;
	}
	if (!KernelFmtIsAfbc(modifier) && KernelFormatPlaneCount(drm_fmt) != 1 &&
	    static_cast<uint32_t>(sram.left_sram_size << 1u) != sram.total_sram_size)
		return -6;
	if (extender_mode == kExtenderModeRight &&
	    (static_cast<uint32_t>(sram.left_sram_size) +
	     static_cast<uint32_t>(sram.right_sram_size)) != sram.total_sram_size)
		return -7;
	const uint32_t rot_mode = DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270;
	if (!KernelIsVideoRch(rch_id)) {
		if ((rotation & rot_mode) != 0u || KernelFormatIsYuv(drm_fmt))
			return -8;
	}
	return 0;
}

struct PlaneSramRecord {
	int32_t rch_id;
	uint32_t drm_fmt;
	uint64_t modifier;
	uint32_t rotation;
	struct dijun_dpu_sram_param sram;
};

/* Enforces BOTH kernel dpu_plane_pipe_check AND XRING O1 silicon pair-shared SRAM isolation. */
bool VerifyFrameSramInvariants(const std::vector<PlaneSramRecord> &planes,
                               uint16_t extra_busy_mask,
                               bool expect_zero_pair_collision)
{
	bool seen_rch[DIJUN_RCH_COUNT] = {false};
	struct dijun_dpu_sram_param by_rch[DIJUN_RCH_COUNT];
	std::memset(by_rch, 0, sizeof(by_rch));

	for (const auto &rec : planes) {
		if (rec.rch_id < 0 || rec.rch_id >= static_cast<int32_t>(DIJUN_RCH_COUNT))
			return false;
		if (seen_rch[rec.rch_id])
			return false; /* duplicate RCH in same frame */
		if (KernelDpuPlanePipeCheck(rec.rch_id, rec.drm_fmt, rec.modifier,
		                            rec.rotation, kExtenderModeNone, rec.sram) != 0)
			return false;
		if (rec.sram.right_sram_size != 0u)
			return false;
		if (rec.sram.sram_base_addr >= 4096u) /* 12-bit LBUF_MEM_BASE_ADDR field */
			return false;
		if (KernelIsOddRch(rec.rch_id)) {
			if (rec.sram.sram_mem_map != 0u)
				return false;
			if (static_cast<uint32_t>(rec.sram.sram_base_addr) +
			    static_cast<uint32_t>(rec.sram.total_sram_size) >= 4096u)
				return false;
		} else {
			if (rec.sram.sram_mem_map != 1u)
				return false;
			if (static_cast<uint32_t>(rec.sram.sram_base_addr) +
			    static_cast<uint32_t>(rec.sram.total_sram_size) > 4096u)
				return false;
		}
		seen_rch[rec.rch_id] = true;
		by_rch[rec.rch_id] = rec.sram;
	}

	/* Verify pair-level isolation across all 5 hardware SRAM pairs (0,1)..(8,9) */
	for (int pair = 0; pair < 5; ++pair) {
		const int even = pair * 2;
		const int odd = pair * 2 + 1;
		const bool even_active = seen_rch[even] || (((extra_busy_mask >> even) & 1u) != 0u);
		const bool odd_active = seen_rch[odd] || (((extra_busy_mask >> odd) & 1u) != 0u);

		if (expect_zero_pair_collision && even_active && odd_active)
			return false;

		if (seen_rch[even] && odd_active) {
			if (by_rch[even].sram_base_addr != 0u ||
			    by_rch[even].total_sram_size != 2048u ||
			    by_rch[even].sram_mem_map != 1u)
				return false;
		}
		if (seen_rch[odd] && even_active) {
			if (by_rch[odd].sram_base_addr != 2048u ||
			    by_rch[odd].total_sram_size != 2016u ||
			    by_rch[odd].sram_mem_map != 0u)
				return false;
		}
		if (seen_rch[even] && seen_rch[odd]) {
			const uint32_t e0 = by_rch[even].sram_base_addr;
			const uint32_t e1 = e0 + by_rch[even].total_sram_size;
			const uint32_t o0 = by_rch[odd].sram_base_addr;
			const uint32_t o1 = o0 + by_rch[odd].total_sram_size;
			/* Strict non-overlap: [e0, e1) and [o0, o1) disjoint */
			if (!(e1 <= o0 || o1 <= e0))
				return false;
		}
	}
	return true;
}

struct CrtcSramSnapshot {
	uint32_t crtc_id;
	std::vector<PlaneSramRecord> planes;
};

/* P0-3-A (R2): Chip-wide cross-CRTC joint SRAM validator.
 * Verifies BOTH per-CRTC kernel invariants AND strict global cross-CRTC isolation:
 *   1. No two distinct CRTCs may simultaneously occupy RCHs in the same physical SRAM pair (2k, 2k+1).
 *   2. Across all live planes on all CRTCs sharing pair p, [base, base + total) intervals are strictly disjoint. */
bool VerifyChipWideCrossCrtcSramInvariants(const std::vector<CrtcSramSnapshot> &crtcs)
{
	uint32_t pair_owner[5] = {0u, 0u, 0u, 0u, 0u};
	struct Interval {
		uint32_t crtc_id;
		int32_t rch_id;
		uint32_t lo;
		uint32_t hi;
	};
	std::vector<Interval> pair_intervals[5];

	for (const auto &c : crtcs) {
		if (c.planes.empty())
			continue;
		if (!VerifyFrameSramInvariants(c.planes, 0u, false))
			return false;
		for (const auto &rec : c.planes) {
			const int pair = rec.rch_id / 2;
			if (pair < 0 || pair >= 5)
				return false;
			if (pair_owner[pair] != 0u && pair_owner[pair] != c.crtc_id)
				return false; /* Cross-CRTC physical SRAM pair collision! */
			pair_owner[pair] = c.crtc_id;
			const uint32_t lo = rec.sram.sram_base_addr;
			const uint32_t hi = lo + rec.sram.total_sram_size;
			for (const auto &prev : pair_intervals[pair]) {
				if (prev.rch_id == rec.rch_id)
					return false; /* Global duplicate RCH across chip */
				if (!(hi <= prev.lo || prev.hi <= lo))
					return false; /* Overlapping physical SRAM intervals! */
			}
			pair_intervals[pair].push_back(Interval{c.crtc_id, rec.rch_id, lo, hi});
		}
	}
	return true;
}

std::vector<PlaneSramRecord> ExtractCommitRecords(const struct mock_commit &cm,
                                                  const std::vector<uint32_t> &z_fmts,
                                                  const std::vector<uint64_t> &z_mods)
{
	std::vector<PlaneSramRecord> recs;
	for (unsigned int i = 0; i < cm.plane_count; ++i) {
		if (cm.plane_fbs[i] == 0u)
			continue; /* Skip detached planes (fb_id == 0) from previous frame teardown */
		uint32_t z = cm.plane_zpos[i];
		uint32_t df = (z < z_fmts.size()) ? z_fmts[z] : DRM_FORMAT_ABGR8888;
		uint64_t md = (z < z_mods.size()) ? z_mods[z] : 0ull;
		int32_t rch = cm.plane_cmdlist_seen[i] ? static_cast<int32_t>(cm.plane_cmdlist_rch[i]) :
			(cm.plane_rch_id_seen[i] ? static_cast<int32_t>(cm.plane_rch_id_val[i]) : -1);
		recs.push_back(PlaneSramRecord{rch, df, md, cm.plane_rotations[i], cm.plane_sram[i]});
	}
	return recs;
}

int MakeTinyMemfd(size_t sz)
{
	int fd = memfd_create("p03-sram-test", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

struct ScopedBh {
	BufferHandle *p = nullptr;
	int owned_fd = -1;
	ScopedBh(int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ull)
	{
		owned_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1, bytes));
		p->fd = owned_fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->size = stride * h * 2;
		p->format = fmt;
		p->reserveFds = 0;
		p->reserveInts = 4;
		p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
		p->reserve[1] = static_cast<int32_t>(mod & 0xFFFFFFFFull);
		p->reserve[2] = static_cast<int32_t>((mod >> 32u) & 0xFFFFFFFFull);
		p->reserve[3] = 0;
	}
	~ScopedBh()
	{
		if (owned_fd >= 0)
			close(owned_fd);
		std::free(p);
	}
};

void DummyHotplug(uint32_t, bool, void *) {}

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> rl;
	std::vector<int32_t> rf;
	if (GetDisplayReleaseFence(devId, rl, rf) == 0) {
		for (int32_t f : rf) {
			if (f >= 0)
				(void)dijun_sys_close(f);
		}
	}
}

uint32_t MakeUiLayer(uint32_t devId, int32_t w, int32_t h,
                     int32_t dstX, int32_t dstY, int32_t dstW, int32_t dstH,
                     int32_t fmt, uint32_t zpos, const BufferHandle *bh,
                     V1_0::TransformType rot = V1_0::ROTATE_NONE)
{
	LayerInfo li{};
	li.width = w;
	li.height = h;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.bpp = 32;
	li.pixFormat = static_cast<V1_0::PixelFormat>(fmt);
	uint32_t lid = 0;
	if (CreateLayer(devId, li, lid) != 0)
		return 0xFFFFFFFFu;
	IRect src{0, 0, w, h};
	IRect dst{dstX, dstY, dstW, dstH};
	SetLayerCrop(devId, lid, src);
	SetLayerRegion(devId, lid, dst);
	SetLayerZorder(devId, lid, zpos);
	SetLayerCompositionType(devId, lid, V1_0::COMPOSITION_DEVICE);
	SetLayerBlendType(devId, lid, V1_0::BLEND_SRCOVER);
	SetLayerTransformMode(devId, lid, rot);
	LayerAlpha alpha{true, false, 255, 255, 0};
	SetLayerAlpha(devId, lid, alpha);
	SetLayerBuffer(devId, lid, *bh, -1);
	return lid;
}

/* ==========================================================================
 * T1: Direct exhaustive unit test of dijun_dpu_compute_plane_sram()
 * ========================================================================== */
void TestComputePlaneSramExhaustive()
{
	/* Null pointer guard */
	dijun_dpu_compute_plane_sram(0, 0x0001u, 0, nullptr);

	/* Invalid rch_id guards (negative, >= 10, INT32_MIN/MAX) + dirty buffer zeroing */
	const int32_t bad_rchs[] = { -1, -7, -2147483647 - 1, 10, 11, 64, 0x7FFFFFFF };
	for (int32_t bad : bad_rchs) {
		for (int lin_yuv = 0; lin_yuv <= 1; ++lin_yuv) {
			struct dijun_dpu_sram_param out;
			std::memset(&out, 0xAA, sizeof(out));
			dijun_dpu_compute_plane_sram(bad, 0xFFFFu, lin_yuv, &out);
			Check(out.total_sram_size == 4096u &&
			      out.left_sram_size == (lin_yuv ? 2048u : 4096u) &&
			      out.right_sram_size == 0u &&
			      out.sram_base_addr == 0u &&
			      out.sram_mem_map == 1u,
			      "T1: invalid rch_id produces clean safe even defaults without UB");
		}
	}

	/* Exhaustive valid rch_id 0..9 x exclusive/shared/high-junk-bits x single/2-plane/3-plane/AFBC */
	constexpr uint64_t kAfbcMod = (0x08ULL << 56) | 0x31ULL;
	const struct {
		uint32_t drm_fmt;
		uint64_t mod;
		int is_lin_planar_yuv;
	} fmt_cases[] = {
		{ DRM_FORMAT_ABGR8888, 0ull,     0 },
		{ DRM_FORMAT_ABGR8888, kAfbcMod, 0 },
		{ DRM_FORMAT_NV12,     0ull,     1 },
		{ DRM_FORMAT_NV21,     0ull,     1 },
		{ DRM_FORMAT_P010,     0ull,     1 },
		{ DRM_FORMAT_YUV420,   0ull,     1 }, /* 3-plane linear YUV */
		{ DRM_FORMAT_YVU420,   0ull,     1 }, /* 3-plane linear YVU */
		{ DRM_FORMAT_NV12,     kAfbcMod, 0 }, /* AFBC YUV -> kernel skips multi-plane check */
		{ DRM_FORMAT_YUYV,     0ull,     0 }, /* packed 1-plane YUV */
	};

	for (int32_t r = 0; r < static_cast<int32_t>(DIJUN_RCH_COUNT); ++r) {
		const bool odd = KernelIsOddRch(r);
		const int32_t partner = r ^ 1;
		const uint16_t masks[] = {
			static_cast<uint16_t>(1u << r),                                     /* exclusive */
			static_cast<uint16_t>((1u << r) | 0xFC00u),                         /* exclusive + junk upper bits */
			static_cast<uint16_t>((1u << r) | (1u << partner)),                 /* pair shared */
			static_cast<uint16_t>(0x03FFu),                                     /* all 10 active */
			static_cast<uint16_t>(0x03FFu & ~(1u << partner)),                  /* all except partner */
		};
		for (uint16_t mask : masks) {
			const bool shared = ((mask >> partner) & 1u) != 0u;
			for (const auto &fc : fmt_cases) {
				if (KernelFormatIsYuv(fc.drm_fmt) && !KernelIsVideoRch(r))
					continue;
				struct dijun_dpu_sram_param sram;
				std::memset(&sram, 0x55, sizeof(sram));
				dijun_dpu_compute_plane_sram(r, mask, fc.is_lin_planar_yuv, &sram);

				const uint16_t exp_total = shared ? (odd ? 2016u : 2048u) : (odd ? 4064u : 4096u);
				const uint16_t exp_base = (shared && odd) ? 2048u : 0u;
				const uint16_t exp_map = odd ? 0u : 1u;
				const uint16_t exp_left = fc.is_lin_planar_yuv ?
					static_cast<uint16_t>(exp_total >> 1u) : exp_total;

				Check(sram.total_sram_size == exp_total &&
				      sram.left_sram_size == exp_left &&
				      sram.right_sram_size == 0u &&
				      sram.sram_base_addr == exp_base &&
				      sram.sram_mem_map == exp_map,
				      "T1: compute_plane_sram exact fields match silicon spec");
				Check(KernelDpuPlanePipeCheck(r, fc.drm_fmt, fc.mod, DRM_MODE_ROTATE_0,
				                              kExtenderModeNone, sram) == 0,
				      "T1: compute_plane_sram passes kernel dpu_plane_pipe_check");
				if (odd) {
					Check(static_cast<uint32_t>(sram.sram_base_addr) +
					      static_cast<uint32_t>(sram.total_sram_size) < 4096u,
					      "T1: odd RCH base+total strictly < 4096");
				}
			}
		}
	}

	/* Verify every shared pair (2p, 2p+1) has disjoint [0,2048) and [2048,4064) */
	for (int p = 0; p < 5; ++p) {
		struct dijun_dpu_sram_param se, so;
		const uint16_t pm = static_cast<uint16_t>((1u << (2 * p)) | (1u << (2 * p + 1)));
		dijun_dpu_compute_plane_sram(2 * p, pm, 0, &se);
		dijun_dpu_compute_plane_sram(2 * p + 1, pm, 1, &so);
		Check(se.sram_base_addr == 0u && se.total_sram_size == 2048u &&
		      so.sram_base_addr == 2048u && so.total_sram_size == 2016u &&
		      (se.sram_base_addr + se.total_sram_size) <= so.sram_base_addr &&
		      (so.sram_base_addr + so.total_sram_size) == 4064u &&
		      se.sram_mem_map == 1u && so.sram_mem_map == 0u &&
		      (so.left_sram_size << 1u) == so.total_sram_size,
		      "T1: shared pair even=[0,2048) and odd=[2048,4064) strictly disjoint");
	}
}

/* ==========================================================================
 * T2: dijun_dpu_pick_rch_from_pool() OOBE + 1..10 Layer Combinatorial Matrix
 * ========================================================================== */
void TestPickerPairAvoidanceMatrix()
{
	/* Test all valid combinations (n_vid in 0..4, n_gfx in 0..10 - n_vid) with both
	 * video-first and gfx-first allocation orders! */
	for (int vid_first = 0; vid_first <= 1; ++vid_first) {
		for (int n_vid = 0; n_vid <= 4; ++n_vid) {
			for (int n_gfx = 0; n_gfx <= 10 - n_vid; ++n_gfx) {
				const int total = n_vid + n_gfx;
				if (total == 0)
					continue;
				uint16_t fv = DIJUN_DPU_VIDEO_RCH_MASK;
				uint16_t fg = DIJUN_DPU_GRAPHIC_RCH_MASK;
				uint16_t mask = 0u;
				std::vector<PlaneSramRecord> frame;
				frame.reserve(static_cast<size_t>(total));

				auto pick_vid = [&](int idx) {
					int32_t r = dijun_dpu_pick_rch_from_pool(
						1, 1, 0, 1080, 2340, 1080, 2340, &fv, &fg);
					Check(r >= 0 && r < 10 && KernelIsVideoRch(r),
					      "T2: video layer picks valid Video RCH");
					Check(((mask >> r) & 1u) == 0u, "T2: no duplicate Video RCH");
					mask |= static_cast<uint16_t>(1u << r);
					uint32_t fmt = (idx == 0) ? DRM_FORMAT_NV12 :
						(idx == 1 ? DRM_FORMAT_P010 : DRM_FORMAT_YUV420);
					frame.push_back(PlaneSramRecord{r, fmt, 0ull, DRM_MODE_ROTATE_0, {}});
				};
				auto pick_gfx = [&]() {
					int32_t r = dijun_dpu_pick_rch_from_pool(
						0, 0, 0, 1440, 3200, 1440, 3200, &fv, &fg);
					Check(r >= 0 && r < 10, "T2: gfx layer picks valid RCH");
					Check(((mask >> r) & 1u) == 0u, "T2: no duplicate Gfx RCH");
					mask |= static_cast<uint16_t>(1u << r);
					frame.push_back(PlaneSramRecord{r, DRM_FORMAT_ABGR8888, 0ull, DRM_MODE_ROTATE_0, {}});
				};

				if (vid_first) {
					for (int i = 0; i < n_vid; ++i) pick_vid(i);
					for (int i = 0; i < n_gfx; ++i) pick_gfx();
				} else {
					for (int i = 0; i < n_gfx; ++i) pick_gfx();
					for (int i = 0; i < n_vid; ++i) pick_vid(i);
				}

				for (auto &rec : frame) {
					int is_lin_yuv = (rec.modifier == 0ull &&
						KernelFormatPlaneCount(rec.drm_fmt) != 1) ? 1 : 0;
					dijun_dpu_compute_plane_sram(rec.rch_id, mask, is_lin_yuv, &rec.sram);
				}
				const bool expect_zero_sharing = (total <= 5) &&
					(vid_first != 0 || !(n_gfx == 1 && n_vid == 4));
				Check(VerifyFrameSramInvariants(frame, 0u, expect_zero_sharing),
				      "T2: 1..10 layer matrix satisfies zero-collision(<=5) and pair isolation(6..10)");
			}
		}
	}

	/* Specific OOBE check: 2 UI first, then 2 NV12 videos MUST land in 4 distinct SRAM pairs! */
	{
		uint16_t fv = DIJUN_DPU_VIDEO_RCH_MASK;
		uint16_t fg = DIJUN_DPU_GRAPHIC_RCH_MASK;
		int32_t ui0 = dijun_dpu_pick_rch_from_pool(0, 0, 0, 1440, 3200, 1440, 3200, &fv, &fg);
		int32_t ui1 = dijun_dpu_pick_rch_from_pool(0, 0, 0, 1440, 3200, 1440, 3200, &fv, &fg);
		int32_t vid0 = dijun_dpu_pick_rch_from_pool(1, 1, 0, 1080, 2340, 1440, 3200, &fv, &fg);
		int32_t vid1 = dijun_dpu_pick_rch_from_pool(1, 1, 0, 1080, 2340, 1440, 3200, &fv, &fg);
		Check(ui0 == 0 && ui1 == 4, "T2: OOBE 2 UI land on Pair 0 (RCH 0) and Pair 2 (RCH 4)");
		Check(vid0 == 3 && vid1 == 7 &&
		      (ui0 >> 1) != (ui1 >> 1) && (ui0 >> 1) != (vid0 >> 1) &&
		      (ui0 >> 1) != (vid1 >> 1) && (ui1 >> 1) != (vid0 >> 1) &&
		      (ui1 >> 1) != (vid1 >> 1) && (vid0 >> 1) != (vid1 >> 1),
		      "T2: OOBE 2 NV12 videos bypass busy pairs and land in 4 disjoint SRAM pairs");
	}

	/* Rot90 > 1500px still reliably gets RCH_V_0(1) even if RCH_G_0(0) is busy */
	{
		uint16_t fv = DIJUN_DPU_VIDEO_RCH_MASK;
		uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~(1u << 0));
		int32_t r = dijun_dpu_pick_rch_from_pool(1, 1, 1, 1920, 1080, 1080, 1920, &fv, &fg);
		Check(r == DIJUN_RCH_V_0, "T2: rot90 >1500px falls back to pass 2 and secures RCH_V_0(1)");
	}

	/* 4K scaled video still bypasses RCH_V_0(1) */
	{
		uint16_t fv = DIJUN_DPU_VIDEO_RCH_MASK;
		uint16_t fg = DIJUN_DPU_GRAPHIC_RCH_MASK;
		int32_t r1 = dijun_dpu_pick_rch_from_pool(1, 1, 0, 3840, 2160, 1440, 810, &fv, &fg);
		int32_t r2 = dijun_dpu_pick_rch_from_pool(1, 1, 0, 3840, 2160, 1440, 810, &fv, &fg);
		Check(r1 == DIJUN_RCH_V_1 && r2 == DIJUN_RCH_V_2,
		      "T2: 4K wide-scaled video preserves RCH_V_1(3) / RCH_V_2(7) priority");
	}
}

/* ==========================================================================
 * T3: Full Composer VDI E2E (OOBE 2UI+1NV12, 2UI+2NV12, 10-layer mixed)
 * ========================================================================== */
void TestComposerVdiEndToEndScenes()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	Check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "T3: RegHotPlugCallback");
	SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
	SetDisplayBacklight(0, 8192);
	dijun_vdi_set_max_hw_planes_override_for_test(10);
	const int t3_fd_base = CountOpenFds();

	constexpr int32_t FMT_RGBA8888 = 12;
	constexpr int32_t FMT_NV12 = 24;
	constexpr int32_t FMT_P010 = 35;
	constexpr int32_t FMT_YUV420 = 28;
	constexpr uint64_t MOD_AFBC = (0x08ULL << 56) | 0x31ULL;

	auto verify_last_dsi = [](uint32_t expected_planes, bool expect_zero_pair_collision,
	                          const std::vector<uint32_t> &z_fmts,
	                          const std::vector<uint64_t> &z_mods,
	                          const char *tag) {
		const struct mock_commit &cm = g_mock.last_dsi_commit;
		Check(cm.plane_count == expected_planes, tag);
		std::vector<PlaneSramRecord> recs;
		for (unsigned int i = 0; i < cm.plane_count; ++i) {
			Check(cm.plane_sram_seen[i] == 1 && cm.plane_cmdlist_seen[i] == 1, tag);
			uint32_t z = cm.plane_zpos[i];
			uint32_t df = (z < z_fmts.size()) ? z_fmts[z] : DRM_FORMAT_ABGR8888;
			uint64_t md = (z < z_mods.size()) ? z_mods[z] : 0ull;
			recs.push_back(PlaneSramRecord{
				static_cast<int32_t>(cm.plane_cmdlist_rch[i]),
				df, md, cm.plane_rotations[i], cm.plane_sram[i]
			});
		}
		Check(VerifyFrameSramInvariants(recs, 0u, expect_zero_pair_collision), tag);
	};

	/* 3a: OOBE scene 1 -> 2 UI + 1 NV12 (1080x2340) -> 3 layers, ZERO pair sharing */
	{
		ScopedBh bh_vid(1080, 2340, 1088, FMT_NV12, 0ull);
		ScopedBh bh_ui0(1440, 3200, 1440 * 4, FMT_RGBA8888, MOD_AFBC);
		ScopedBh bh_ui1(1440, 320, 1440 * 4, FMT_RGBA8888, 0ull);
		uint32_t l0 = MakeUiLayer(0, 1080, 2340, 0, 0, 1440, 3200, FMT_NV12, 0, bh_vid.p);
		uint32_t l1 = MakeUiLayer(0, 1440, 3200, 0, 0, 1440, 3200, FMT_RGBA8888, 1, bh_ui0.p);
		uint32_t l2 = MakeUiLayer(0, 1440, 320, 0, 2600, 1440, 320, FMT_RGBA8888, 2, bh_ui1.p);
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush, "T3a: OOBE 2UI+1NV12 prepare");
		Check(Commit(0, pf) == 0, "T3a: OOBE 2UI+1NV12 commit");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0);
		verify_last_dsi(3u, true,
		                {DRM_FORMAT_NV12, DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888},
		                {0ull, MOD_AFBC, 0ull},
		                "T3a: OOBE 2UI+1NV12 zero pair collision + kernel invariants");
		DestroyLayer(0, l2); DestroyLayer(0, l1); DestroyLayer(0, l0);
	}

	/* 3b: OOBE scene 2 -> 2 UI + 2 NV12 (ball_bg + welcome_port) -> 4 layers, ZERO pair sharing */
	{
		ScopedBh bh_v0(1080, 2340, 1088, FMT_NV12, 0ull);
		ScopedBh bh_v1(1080, 2340, 1088, FMT_NV12, 0ull);
		ScopedBh bh_ui0(1440, 3200, 1440 * 4, FMT_RGBA8888, MOD_AFBC);
		ScopedBh bh_ui1(1440, 320, 1440 * 4, FMT_RGBA8888, 0ull);
		uint32_t l0 = MakeUiLayer(0, 1080, 2340, 0, 0, 1440, 3200, FMT_NV12, 0, bh_v0.p);
		uint32_t l1 = MakeUiLayer(0, 1080, 2340, 0, 0, 1440, 3200, FMT_NV12, 1, bh_v1.p);
		uint32_t l2 = MakeUiLayer(0, 1440, 3200, 0, 0, 1440, 3200, FMT_RGBA8888, 2, bh_ui0.p);
		uint32_t l3 = MakeUiLayer(0, 1440, 320, 0, 2600, 1440, 320, FMT_RGBA8888, 3, bh_ui1.p);
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush, "T3b: OOBE 2UI+2NV12 prepare");
		Check(Commit(0, pf) == 0, "T3b: OOBE 2UI+2NV12 commit");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0);
		verify_last_dsi(4u, true,
		                {DRM_FORMAT_NV12, DRM_FORMAT_NV12, DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888},
		                {0ull, 0ull, MOD_AFBC, 0ull},
		                "T3b: OOBE 2UI+2NV12 zero pair collision + kernel invariants");
		DestroyLayer(0, l3); DestroyLayer(0, l2); DestroyLayer(0, l1); DestroyLayer(0, l0);
	}

	/* 3c: Full 10-layer scene (NV12 + P010 + YUV420 3-plane + NV12 + 6 RGB/AFBC UI) */
	{
		ScopedBh bh_v0(1920, 1080, 1920, FMT_NV12, 0ull);
		ScopedBh bh_v1(1920, 1080, 3840, FMT_P010, 0ull);
		ScopedBh bh_v2(1280, 720, 1280, FMT_YUV420, 0ull);
		ScopedBh bh_v3(1280, 720, 1280, FMT_NV12, 0ull);
		ScopedBh bh_ui_afbc(1440, 3200, 1440 * 4, FMT_RGBA8888, MOD_AFBC);
		ScopedBh bh_ui_lin(400, 120, 400 * 4, FMT_RGBA8888, 0ull);
		std::vector<uint32_t> lids;
		lids.push_back(MakeUiLayer(0, 1920, 1080, 0, 0, 1440, 810, FMT_NV12, 0, bh_v0.p));
		lids.push_back(MakeUiLayer(0, 1920, 1080, 0, 820, 1440, 810, FMT_P010, 1, bh_v1.p));
		lids.push_back(MakeUiLayer(0, 1280, 720, 0, 1640, 720, 405, FMT_YUV420, 2, bh_v2.p));
		lids.push_back(MakeUiLayer(0, 1280, 720, 720, 1640, 720, 405, FMT_NV12, 3, bh_v3.p));
		lids.push_back(MakeUiLayer(0, 1440, 3200, 0, 0, 1440, 3200, FMT_RGBA8888, 4, bh_ui_afbc.p));
		for (uint32_t k = 5u; k < 10u; ++k) {
			lids.push_back(MakeUiLayer(0, 400, 120, 0, static_cast<int32_t>((k - 5u) * 140u),
			                           400, 120, FMT_RGBA8888, k, bh_ui_lin.p));
		}
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush, "T3c: 10-layer mixed prepare");
		Check(Commit(0, pf) == 0, "T3c: 10-layer mixed commit");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0);
		verify_last_dsi(10u, false,
		                {DRM_FORMAT_NV12, DRM_FORMAT_P010, DRM_FORMAT_YUV420, DRM_FORMAT_NV12,
		                 DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888,
		                 DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888},
		                {0ull, 0ull, 0ull, 0ull, MOD_AFBC, 0ull, 0ull, 0ull, 0ull, 0ull},
		                "T3c: 10-layer mixed all 5 pairs split cleanly + zero overlap");
		for (uint32_t id : lids)
			DestroyLayer(0, id);
	}

	/* 3d (P1-1): Consecutive 3-frame persistent-layer E2E in Composer VDI HDI.
	 * Keep Layer 0 ALIVE & UNCHANGED across 3 frames:
	 *   Frame 1: Layer 0 alone -> exclusive full 128 KiB SRAM [0,4096).
	 *   Frame 2: Layer 0 unchanged + 5 new layers (6 total) -> forces pair sharing on Layer 0's pair;
	 *            verify persistent Layer 0 re-emits shrunk [0,2048) (or [2048,4064)) cleanly.
	 *   Frame 3: Remove 5 added layers keeping Layer 0 unchanged -> restores exclusive [0,4096). */
	{
		ScopedBh bh_persist(1440, 3200, 1440 * 4, FMT_RGBA8888, 0ull);
		ScopedBh bh_extra(400, 120, 400 * 4, FMT_RGBA8888, 0ull);
		ScopedBh bh_vid(1080, 1920, 1088, FMT_NV12, 0ull);
		uint32_t l_persist = MakeUiLayer(0, 1440, 3200, 0, 0, 1440, 3200, FMT_RGBA8888, 0, bh_persist.p);
		bool needFlush = true;
		int32_t pf = -1;

		/* Frame 1: persistent Layer 0 alone */
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush, "T3d-F1: persistent layer alone prepare");
		Check(Commit(0, pf) == 0, "T3d-F1: persistent layer alone commit");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0);
		{
			auto r1 = ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull});
			Check(r1.size() == 1u &&
			      g_mock.last_dsi_commit.plane_sram_seen[0] == 1 &&
			      r1[0].sram.sram_base_addr == 0u &&
			      r1[0].sram.total_sram_size == 4096u &&
			      r1[0].sram.sram_mem_map == 1u,
			      "T3d-F1: persistent Layer 0 starts exclusive [0,4096)");
		}

		/* Frame 2: keep l_persist untouched, add 5 layers (1 NV12 + 4 UI -> 6 layers forces pair split!) */
		std::vector<uint32_t> extra_ids;
		extra_ids.push_back(MakeUiLayer(0, 1080, 1920, 0, 0, 1080, 1920, FMT_NV12, 1, bh_vid.p));
		for (uint32_t k = 2u; k < 6u; ++k) {
			extra_ids.push_back(MakeUiLayer(0, 400, 120, 0, static_cast<int32_t>(k * 130u),
			                                400, 120, FMT_RGBA8888, k, bh_extra.p));
		}
		pf = -1;
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush, "T3d-F2: persistent + 5 layers prepare");
		Check(Commit(0, pf) == 0, "T3d-F2: persistent + 5 layers commit");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0);
		verify_last_dsi(6u, false,
		                {DRM_FORMAT_ABGR8888, DRM_FORMAT_NV12, DRM_FORMAT_ABGR8888,
		                 DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888},
		                {0ull, 0ull, 0ull, 0ull, 0ull, 0ull},
		                "T3d-F2: persistent + 5 layers valid paired SRAM split");
		bool found_shrunk_pair = false;
		for (unsigned int i = 0; i < g_mock.last_dsi_commit.plane_count; ++i) {
			if (g_mock.last_dsi_commit.plane_fbs[i] != 0u &&
			    (g_mock.last_dsi_commit.plane_sram[i].total_sram_size == 2048u ||
			     g_mock.last_dsi_commit.plane_sram[i].total_sram_size == 2016u))
				found_shrunk_pair = true;
		}
		Check(found_shrunk_pair, "T3d-F2: 6-layer frame re-emitted shrunk paired SRAM bank");

		/* Frame 3: remove added layers keeping l_persist untouched -> restores [0,4096) */
		for (uint32_t id : extra_ids)
			DestroyLayer(0, id);
		pf = -1;
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush, "T3d-F3: restore persistent alone prepare");
		Check(Commit(0, pf) == 0, "T3d-F3: restore persistent alone commit");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0);
		{
			auto r3 = ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull});
			Check(r3.size() == 1u &&
			      g_mock.last_dsi_commit.plane_sram_seen[0] == 1 &&
			      r3[0].sram.sram_base_addr == 0u &&
			      r3[0].sram.total_sram_size == 4096u &&
			      r3[0].sram.sram_mem_map == 1u,
			      "T3d-F3: persistent Layer 0 restores exclusive [0,4096) after paired removal");
		}
		DestroyLayer(0, l_persist);
	}

	/* 3e (P0-3 R3): Full Composer VDI Commit() repick exhaustion test.
	 * Prepare 3 layers (2 UI + 1 NV12) while Pairs 0..4 are free, then let an external
	 * CRTC (DP-1) claim Pairs 1..4 (RCHs 2, 4, 6, 8) BEFORE DSI Commit() so only 2 RCHs
	 * (Pair 0: RCH 0, 1) remain. Commit() MUST catch repick exhaustion (-1) and return
	 * HDF_FAIL without ever issuing a DRM atomic commit with assigned_rch_id == -1. */
	{
		ScopedBh bh_v(1080, 2340, 1088, FMT_NV12, 0ull);
		ScopedBh bh_u0(1440, 3200, 1440 * 4, FMT_RGBA8888, 0ull);
		ScopedBh bh_u1(1440, 320, 1440 * 4, FMT_RGBA8888, 0ull);
		uint32_t l0 = MakeUiLayer(0, 1080, 2340, 0, 0, 1440, 3200, FMT_NV12, 0, bh_v.p);
		uint32_t l1 = MakeUiLayer(0, 1440, 3200, 0, 0, 1440, 3200, FMT_RGBA8888, 1, bh_u0.p);
		uint32_t l2 = MakeUiLayer(0, 1440, 320, 0, 2600, 1440, 320, FMT_RGBA8888, 2, bh_u1.p);
		bool needFlush = true;
		Check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
		      "T3e: PrepareDisplayLayers 3 layers ok before external CRTC claims Pairs 1..4");

		/* Expose DP-1 connector directly without emitting netlink HPD uevent so VdiState's
		 * background HPD thread does not concurrently race with this deterministic external CRTC hog. */
		g_mock.dp_conn_status = DRM_MODE_CONNECTED;
		struct dijun_vdi ext_helper;
		std::memset(&ext_helper, 0, sizeof(ext_helper));
		ext_helper.fd = dijun_sys_open(DIJUN_VDI_CARD_PATH, O_RDWR);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(ext_helper.fd >= 0 &&
		      dijun_vdi_probe_external_connector(ext_helper.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u, "T3e: probe DP-1");
		struct dijun_vdi dp_hog;
		std::memset(&dp_hog, 0, sizeof(dp_hog));
		Check(dijun_vdi_init_external(&dp_hog, &ext_helper, ext_conn) == 0 &&
		      dijun_vdi_power_on(&dp_hog) == 0, "T3e: init & power_on DP-1");

		int hog_fds[4];
		struct dijun_vdi_layer_commit hog[4];
		std::memset(hog, 0, sizeof(hog));
		/* Pair 1: G_1(2), Pair 2: G_2(4), Pair 3: G_4(6), Pair 4: G_5(9) -> blocks 0x03FC,
		 * leaving ONLY Pair 0 (RCH 0, 1) = 2 RCHs for DSI's 3 prepared layers! */
		static const int32_t kHogRchs[4] = { DIJUN_RCH_G_1, DIJUN_RCH_G_2, DIJUN_RCH_G_4, DIJUN_RCH_G_5 };
		for (int i = 0; i < 4; ++i) {
			hog_fds[i] = MakeTinyMemfd(16384u);
			hog[i].plane_index = static_cast<uint32_t>(i);
			hog[i].zpos = static_cast<uint32_t>(i);
			hog[i].layer_id = static_cast<uint32_t>(900 + i);
			hog[i].fd = hog_fds[i];
			hog[i].width = static_cast<int32_t>(dp_hog.fb_width);
			hog[i].height = static_cast<int32_t>(dp_hog.fb_height);
			hog[i].stride = static_cast<int32_t>(dp_hog.fb_width * 4u);
			hog[i].format = 12;
			hog[i].src_w = hog[i].width; hog[i].src_h = hog[i].height;
			hog[i].dst_w = hog[i].width; hog[i].dst_h = hog[i].height;
			hog[i].alpha = 65535u;
			hog[i].blend_mode = DRM_MODE_BLEND_PREMULTI;
			hog[i].rotation = DRM_MODE_ROTATE_0;
			hog[i].acquire_fence_fd = -1;
			hog[i].assigned_rch_id = kHogRchs[i]; /* Pairs 1..4 -> leaves only Pair 0 (2 RCHs) */
		}
		int32_t hpf = -1, hrf = -1;
		Check(dijun_vdi_commit_layers_fences(&dp_hog, hog, 4u, &hpf, &hrf) == 0,
		      "T3e: DP-1 claims Pairs 1..4 leaving only 2 RCHs for DSI's 3 prepared layers");
		if (hpf >= 0) close(hpf);
		if (hrf >= 0) close(hrf);

		const unsigned int dsi_attempts_before = g_mock.atomic_attempts;
		const uint64_t dsi_frame_before = g_mock.last_dsi_commit.frame_no;
		int32_t c_fence = -1;
		const int32_t c_rc = Commit(0, c_fence);
		if (c_fence >= 0) (void)dijun_sys_close(c_fence);
		Check(c_rc != 0 && g_mock.atomic_attempts == dsi_attempts_before &&
		      g_mock.last_dsi_commit.frame_no == dsi_frame_before &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T3e: Commit() intercepts repick exhaustion (-1) and returns HDF_FAIL without DRM ioctl");

		DestroyLayer(0, l2); DestroyLayer(0, l1); DestroyLayer(0, l0);
		dijun_vdi_detach_external(&dp_hog);
		g_mock.dp_conn_status = DRM_MODE_DISCONNECTED;
		for (int i = 0; i < 4; ++i) close(hog_fds[i]);
		if (ext_helper.fd >= 0) close(ext_helper.fd);
	}

	dijun_vdi_set_max_hw_planes_override_for_test(-1);
	const int t3_fd_end = CountOpenFds();
	Check(t3_fd_base >= 0 && t3_fd_end == t3_fd_base,
	      "T3: fd_delta == 0 across OOBE + 10-layer + 3-frame persistent E2E scenes");
}

/* ==========================================================================
 * T4: Direct verification of ALL 3 Commit Paths + Modeset Re-attach
 *     (Regular Atomic + TestOnly + Modeset, WB1 Offline, PhaseB Async)
 *     including pre-poisoned plane_sram buffers & reversed odd-before-even order!
 * ========================================================================== */
void TestAllThreeCommitPathsDirect()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	mock_set_now_ms(1000);

	const int fd_base = CountOpenFds();

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T4: init & power_on vdi");
	v.handoff_done = 1;
	v.cur_backlight_known = 1;
	v.cur_backlight_level = 8192u;

	constexpr uint64_t MOD_AFBC = (0x08ULL << 56) | 0x31ULL;
	int fds[6];
	for (int i = 0; i < 6; ++i) {
		fds[i] = MakeTinyMemfd(16384u);
		Check(fds[i] >= 0, "T4: make layer memfd");
	}

	/* Build 6 layers spanning 3 shared pairs: (0,1), (2,3), (8,9).
	 * Deliberately place ODD channels BEFORE their EVEN partners in layers[]
	 * so any partial-mask bug during iteration is caught immediately! */
	struct dijun_vdi_layer_commit layers[6];
	std::memset(layers, 0, sizeof(layers));
	const struct {
		int32_t rch;
		int32_t ohos_fmt;
		uint32_t drm_fmt;
		uint64_t mod;
		int32_t w;
		int32_t h;
		int32_t stride;
	} spec[6] = {
		{ DIJUN_RCH_V_0, 24, DRM_FORMAT_NV12,     0ull,     1080, 2340, 1088 }, /* odd 1 (first!) */
		{ DIJUN_RCH_G_0, 12, DRM_FORMAT_ABGR8888, 0ull,     1440, 3200, 5760 }, /* even 0 */
		{ DIJUN_RCH_V_1, 35, DRM_FORMAT_P010,     0ull,     1920, 1080, 3840 }, /* odd 3 (first!) */
		{ DIJUN_RCH_G_1, 12, DRM_FORMAT_ABGR8888, MOD_AFBC, 1440, 3200, 5760 }, /* even 2 */
		{ DIJUN_RCH_G_5, 12, DRM_FORMAT_ABGR8888, 0ull,     1440,  400, 5760 }, /* odd 9 (first!) */
		{ DIJUN_RCH_V_3, 28, DRM_FORMAT_YUV420,   0ull,     1280,  720, 1280 }, /* even 8 (3-plane!) */
	};

	for (int i = 0; i < 6; ++i) {
		layers[i].plane_index = static_cast<uint32_t>(i);
		layers[i].zpos = static_cast<uint32_t>(i);
		layers[i].fd = fds[i];
		layers[i].width = spec[i].w;
		layers[i].height = spec[i].h;
		layers[i].stride = spec[i].stride;
		layers[i].format = spec[i].ohos_fmt;
		layers[i].modifier = spec[i].mod;
		layers[i].src_w = spec[i].w;
		layers[i].src_h = spec[i].h;
		layers[i].dst_w = (spec[i].w <= 1440) ? spec[i].w : 1440;
		layers[i].dst_h = (spec[i].h <= 3200) ? spec[i].h : 3200;
		layers[i].alpha = 65535u;
		layers[i].blend_mode = DRM_MODE_BLEND_PREMULTI;
		layers[i].rotation = DRM_MODE_ROTATE_0;
		layers[i].acquire_fence_fd = -1;
		layers[i].assigned_rch_id = spec[i].rch;
	}

	auto verify_commit_against_spec = [&](const struct mock_commit &cm, uint32_t n,
	                                      uint16_t extra_busy, const char *label) {
		Check(cm.plane_count == n, label);
		std::vector<PlaneSramRecord> recs;
		for (uint32_t i = 0; i < cm.plane_count; ++i) {
			Check(cm.plane_sram_seen[i] == 1, label);
			uint32_t z = cm.plane_zpos[i];
			Check(z < n, label);
			recs.push_back(PlaneSramRecord{
				spec[z].rch, spec[z].drm_fmt, spec[z].mod,
				DRM_MODE_ROTATE_0, cm.plane_sram[i]
			});
		}
		Check(VerifyFrameSramInvariants(recs, extra_busy, false), label);
	};

	/* --- Path 1a: Regular atomic TEST_ONLY & Commit with pre-poisoned v.plane_sram --- */
	std::memset(v.plane_sram, 0xAA, sizeof(v.plane_sram));
	Check(dijun_vdi_test_layers(&v, layers, 6u) == 0, "T4-P1: dijun_vdi_test_layers ok");

	std::memset(v.plane_sram, 0xAA, sizeof(v.plane_sram));
	int32_t pf = -1, rf = -1;
	Check(dijun_vdi_commit_layers_fences(&v, layers, 6u, &pf, &rf) == 0,
	      "T4-P1: regular multi-layer commit ok");
	if (pf >= 0) close(pf);
	if (rf >= 0) close(rf);
	verify_commit_against_spec(g_mock.last_dsi_commit, 6u, 0u,
	                           "T4-P1: regular commit complete mask + zero poison + pair isolation");
	/* Specifically check plane 0 (odd RCH 1, NV12) got shared [2048,4064) left=1008 even though listed BEFORE even RCH 0! */
	Check(v.plane_sram[0].sram_base_addr == 2048u && v.plane_sram[0].total_sram_size == 2016u &&
	      v.plane_sram[0].left_sram_size == 1008u && v.plane_sram[0].right_sram_size == 0u &&
	      v.plane_sram[0].sram_mem_map == 0u,
	      "T4-P1: odd RCH 1 listed before even RCH 0 still sees full frame_rch_mask");
	/* Specifically check plane 5 (even RCH 8, 3-plane YUV420) got shared [0,2048) left=1024! */
	Check(v.plane_sram[5].sram_base_addr == 0u && v.plane_sram[5].total_sram_size == 2048u &&
	      v.plane_sram[5].left_sram_size == 1024u && v.plane_sram[5].right_sram_size == 0u &&
	      v.plane_sram[5].sram_mem_map == 1u,
	      "T4-P1: even RCH 8 3-plane YUV420 satisfies (left<<1)==total under shared pair (8,9)");

	/* --- Path 1b: Live modeset resident re-attach (attach_resident_planes_for_modeset) --- */
	if (v.mode_count >= 2u) {
		uint32_t alt_mode = (v.selected_mode == 0u) ? 1u : 0u;
		std::memset(v.plane_sram, 0xBB, sizeof(v.plane_sram));
		Check(dijun_vdi_set_mode(&v, alt_mode) == 0, "T4-P1b: set_mode");
		Check(dijun_vdi_flush_deferred_mode(&v, 1) == 0, "T4-P1b: flush_deferred_mode");
		verify_commit_against_spec(g_mock.last_dsi_commit, 6u, 0u,
		                           "T4-P1b: live modeset resident re-attach preserves pair-split SRAM");
	}

	/* --- Path 3: LTPO PhaseB Async Commit (dijun_vdi_phaseb_prepare_job + execute_job) --- */
	{
		struct dijun_vdi_phaseb_env env;
		std::memset(&env, 0, sizeof(env));
		env.conf.conf_present = 1;
		env.conf.phase_b_vrr = 1;
		env.conf.idle_stepdown = 1;
		env.conf.idle_ms = 500u;
		env.conf.min_bl_threshold = 400u;
		env.conf.fuse_timeout_ms = 8u;
		env.conf.max_consec_errors = 3u;
		env.conf.min_vrr_hz = 10u;
		env.bl_readable = 1;
		env.hw_backlight = 8192u;
		env.perf_status_fresh = 0;
		env.perf_interactive_locked = 0;

		dijun_vdi_phaseb_note_activity(&v);
		mock_set_now_ms(5000);

		struct dijun_vdi_phaseb_job job;
		std::memset(&job, 0xEE, sizeof(job)); /* poison before prepare! */
		int act = dijun_vdi_phaseb_prepare_job(&v, &env, 0, 0, &job);
		Check(act == DIJUN_PHASEB_ACTION_ENTER && job.action == DIJUN_PHASEB_ACTION_ENTER,
		      "T4-P3: PhaseB prepare_job returns ENTER with 6 resident layers");
		if (act == DIJUN_PHASEB_ACTION_ENTER) {
			/* Verify job.plane_sram directly has zero 0xEE poison and complete pair split */
			Check(job.plane_sram[0].sram_base_addr == 2048u &&
			      job.plane_sram[0].total_sram_size == 2016u &&
			      job.plane_sram[0].left_sram_size == 1008u &&
			      job.plane_sram[0].right_sram_size == 0u &&
			      job.plane_sram[0].sram_mem_map == 0u,
			      "T4-P3: PhaseB job.plane_sram[0] (odd RCH 1) clean + full phaseb_rch_mask");
			Check(job.plane_sram[1].sram_base_addr == 0u &&
			      job.plane_sram[1].total_sram_size == 2048u &&
			      job.plane_sram[1].left_sram_size == 2048u &&
			      job.plane_sram[1].right_sram_size == 0u &&
			      job.plane_sram[1].sram_mem_map == 1u,
			      "T4-P3: PhaseB job.plane_sram[1] (even RCH 0) clean + full phaseb_rch_mask");
			dijun_vdi_phaseb_execute_job(&job);
			Check(job.ioctl_rc == 0, "T4-P3: PhaseB execute_job atomic commit ok");
			verify_commit_against_spec(g_mock.last_dsi_commit, 6u, 0u,
			                           "T4-P3: PhaseB committed mock_drm plane_sram passes all invariants");
			(void)dijun_vdi_phaseb_complete_job(&v, &job, 1);
			dijun_vdi_phaseb_release_job_fds(&job);
		}
	}

	/* --- Path 1d (P1-1): Direct 3-frame persistent-layer shrink & restore E2E ---
	 * Frame 1: Layer 0 alone on even RCH 0 -> [0,4096)
	 * Frame 2: IDENTICAL Layer 0 (same plane_index, fb/fd, rect, RCH 0) + newly added odd RCH 1 (NV12)
	 *          -> driver MUST re-emit Layer 0 shrunk to [0,2048) AND Layer 1 at [2048,4064)
	 * Frame 3: Remove Layer 1, keep IDENTICAL Layer 0 -> restores [0,4096) */
	{
		struct dijun_vdi_layer_commit p_pair[2];
		std::memset(p_pair, 0, sizeof(p_pair));
		p_pair[0] = layers[1]; /* even RCH 0, RGBA */
		p_pair[0].plane_index = 0u;
		p_pair[0].zpos = 0u;
		p_pair[0].layer_id = 7001u;
		p_pair[1] = layers[0]; /* odd RCH 1, linear NV12 */
		p_pair[1].plane_index = 1u;
		p_pair[1].zpos = 1u;
		p_pair[1].layer_id = 7002u;

		/* Frame 1: Layer 0 exclusive */
		int32_t f1p = -1, f1r = -1;
		Check(dijun_vdi_commit_layers_fences(&v, &p_pair[0], 1u, &f1p, &f1r) == 0,
		      "T4-P1d-F1: persistent Layer 0 (RCH 0) alone commit ok");
		if (f1p >= 0) close(f1p);
		if (f1r >= 0) close(f1r);
		{
			auto r1 = ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull});
			Check(r1.size() == 1u &&
			      g_mock.last_dsi_commit.plane_sram_seen[0] == 1 &&
			      r1[0].sram.sram_base_addr == 0u &&
			      r1[0].sram.total_sram_size == 4096u &&
			      r1[0].sram.left_sram_size == 4096u &&
			      r1[0].sram.sram_mem_map == 1u,
			      "T4-P1d-F1: Layer 0 (RCH 0) exclusive [0,4096)");
		}

		/* Frame 2: Layer 0 untouched + add paired odd RCH 1 */
		std::memset(v.plane_sram, 0x77, sizeof(v.plane_sram));
		int32_t f2p = -1, f2r = -1;
		Check(dijun_vdi_commit_layers_fences(&v, p_pair, 2u, &f2p, &f2r) == 0,
		      "T4-P1d-F2: persistent Layer 0 + added paired RCH 1 commit ok");
		if (f2p >= 0) close(f2p);
		if (f2r >= 0) close(f2r);
		Check(g_mock.last_dsi_commit.plane_count == 2u &&
		      g_mock.last_dsi_commit.plane_sram_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_sram_seen[1] == 1,
		      "T4-P1d-F2: both persistent Layer 0 and new Layer 1 emitted plane_sram");
		{
			auto recs2 = ExtractCommitRecords(g_mock.last_dsi_commit,
			                                  {DRM_FORMAT_ABGR8888, DRM_FORMAT_NV12},
			                                  {0ull, 0ull});
			Check(VerifyFrameSramInvariants(recs2, 0u, false),
			      "T4-P1d-F2: paired Frame 2 passes all kernel + non-overlap invariants");
			bool l0_shrunk = false, l1_split = false;
			for (const auto &r : recs2) {
				if (r.rch_id == DIJUN_RCH_G_0 &&
				    r.sram.sram_base_addr == 0u && r.sram.total_sram_size == 2048u &&
				    r.sram.left_sram_size == 2048u && r.sram.sram_mem_map == 1u)
					l0_shrunk = true;
				if (r.rch_id == DIJUN_RCH_V_0 &&
				    r.sram.sram_base_addr == 2048u && r.sram.total_sram_size == 2016u &&
				    r.sram.left_sram_size == 1008u && r.sram.sram_mem_map == 0u)
					l1_split = true;
			}
			Check(l0_shrunk && l1_split,
			      "T4-P1d-F2: untouched Layer 0 forced shrunk to [0,2048) while RCH 1 uses [2048,4064)");
		}

		/* Frame 3: Remove Layer 1, keep identical Layer 0 -> restores [0,4096) */
		int32_t f3p = -1, f3r = -1;
		Check(dijun_vdi_commit_layers_fences(&v, &p_pair[0], 1u, &f3p, &f3r) == 0,
		      "T4-P1d-F3: remove RCH 1 keeping Layer 0 commit ok");
		if (f3p >= 0) close(f3p);
		if (f3r >= 0) close(f3r);
		{
			auto r3 = ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull});
			Check(r3.size() == 1u &&
			      g_mock.last_dsi_commit.plane_sram_seen[0] == 1 &&
			      r3[0].sram.sram_base_addr == 0u &&
			      r3[0].sram.total_sram_size == 4096u &&
			      r3[0].sram.left_sram_size == 4096u &&
			      r3[0].sram.sram_mem_map == 1u,
			      "T4-P1d-F3: persistent Layer 0 restores full [0,4096) after RCH 1 removal");
		}
	}

	/* --- Path 2 (P0-1): WB1 Offline Commit with Full-Pair Cross-CRTC Blocking --- */
	{
		/* Park DSI CRTC-0 on RCH 4 (Pair 2) so Pair 0 (0,1) is free for WB1 intra-pair test */
		struct dijun_vdi_client_buffer dsi_c4{fds[1], 1440, 3200, 1440 * 4, 12};
		int32_t dpf = -1, drf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&v, &dsi_c4, -1, 0ull, DIJUN_RCH_G_2, &dpf, &drf) == 0,
		      "T4-P2: park DSI CRTC-0 on RCH 4 (Pair 2)");
		if (dpf >= 0) close(dpf);
		if (drf >= 0) close(drf);

		struct dijun_wb_engine wb;
		std::memset(&wb, 0, sizeof(wb));
		Check(dijun_vdi_wb_init(&wb, v.fd) == 0, "T4-P2: init wb1");

		int fd_out = MakeTinyMemfd(16384u);
		Check(fd_out >= 0, "T4-P2: make wb1 out memfd");
		struct dijun_vdi_client_buffer out_buf{fd_out, 1920, 1080, 1920 * 4, 12};

		/* 2a: Paired (odd 1 first, even 0 second) inside WB1 while DSI holds Pair 2 (RCH 4) */
		struct dijun_vdi_layer_commit wb_layers[2];
		std::memset(wb_layers, 0, sizeof(wb_layers));
		wb_layers[0] = layers[0]; /* odd RCH 1, NV12 */
		wb_layers[0].plane_index = 0u; wb_layers[0].zpos = 0u;
		wb_layers[0].width = 1280; wb_layers[0].height = 720; wb_layers[0].stride = 1280;
		wb_layers[0].src_w = 1280; wb_layers[0].src_h = 720;
		wb_layers[0].dst_w = 1280; wb_layers[0].dst_h = 720;

		wb_layers[1] = layers[1]; /* even RCH 0, RGBA */
		wb_layers[1].plane_index = 1u; wb_layers[1].zpos = 1u;
		wb_layers[1].width = 1920; wb_layers[1].height = 1080; wb_layers[1].stride = 1920 * 4;
		wb_layers[1].src_w = 1920; wb_layers[1].src_h = 1080;
		wb_layers[1].dst_w = 1920; wb_layers[1].dst_h = 1080;

		std::memset(wb.plane_sram, 0xDD, sizeof(wb.plane_sram));
		int32_t wb_fence = -1;
		Check(dijun_vdi_wb_commit_offline(&wb, &v, wb_layers, 2u, v.active_rch_mask, &out_buf, 0ull, &wb_fence) == 0,
		      "T4-P2a: wb1 2-layer paired commit ok");
		if (wb_fence >= 0) close(wb_fence);
		Check(wb.plane_sram[0].sram_base_addr == 2048u && wb.plane_sram[0].total_sram_size == 2016u &&
		      wb.plane_sram[0].left_sram_size == 1008u && wb.plane_sram[0].right_sram_size == 0u &&
		      wb.plane_sram[0].sram_mem_map == 0u,
		      "T4-P2a: wb1 odd RCH 1 (listed first) sees complete mask & zero 0xDD poison");
		Check(wb.plane_sram[1].sram_base_addr == 0u && wb.plane_sram[1].total_sram_size == 2048u &&
		      wb.plane_sram[1].left_sram_size == 2048u && wb.plane_sram[1].right_sram_size == 0u &&
		      wb.plane_sram[1].sram_mem_map == 1u,
		      "T4-P2a: wb1 even RCH 0 clean & zero 0xDD poison");
		{
			std::vector<CrtcSramSnapshot> chip = {
				{ v.crtc_id, ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
				{ wb.crtc2_id, ExtractCommitRecords(g_mock.last_wb_commit, {DRM_FORMAT_NV12, DRM_FORMAT_ABGR8888}, {0ull, 0ull}) },
			};
			Check(VerifyChipWideCrossCrtcSramInvariants(chip),
			      "T4-P2a: chip-wide joint validator passes (DSI Pair 2 + WB1 Pair 0)");
		}

		/* 2b (P0-1): Cross-CRTC full-pair blocking — NEVER one-sided shrink against a live CRTC! */
		/* Release WB1 first so DSI can move onto Pair 0 (RCH 0) cleanly */
		dijun_vdi_wb_release_session(&wb, &v);
		dpf = -1; drf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&v, &dsi_c4, -1, 0ull, DIJUN_RCH_G_0, &dpf, &drf) == 0,
		      "T4-P2b: park DSI CRTC-0 on even RCH 0 [0,4096)");
		if (dpf >= 0) close(dpf);
		if (drf >= 0) close(drf);
		wb_fence = -1;
		int rc_coll_odd = dijun_vdi_wb_commit_offline(&wb, &v, &wb_layers[0], 1u, v.active_rch_mask,
		                                              &out_buf, 0ull, &wb_fence);
		if (wb_fence >= 0) close(wb_fence);
		Check(rc_coll_odd == -EBUSY,
		      "T4-P2b: DSI on even RCH 0 -> WB1 explicit pin odd RCH 1 REJECTED with -EBUSY");

		/* Symmetric case: DSI on odd RCH 3 [0,4064), WB1 explicitly pins even RCH 2 -> -EBUSY */
		dpf = -1; drf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&v, &dsi_c4, -1, 0ull, DIJUN_RCH_V_1, &dpf, &drf) == 0,
		      "T4-P2b: park DSI CRTC-0 on odd RCH 3 [0,4064)");
		if (dpf >= 0) close(dpf);
		if (drf >= 0) close(drf);
		struct dijun_vdi_layer_commit wb_pin2 = wb_layers[1];
		wb_pin2.plane_index = 0u; wb_pin2.zpos = 0u;
		wb_pin2.assigned_rch_id = DIJUN_RCH_G_1; /* even RCH 2 collides with DSI odd RCH 3 (Pair 1) */
		wb_fence = -1;
		int rc_coll_even = dijun_vdi_wb_commit_offline(&wb, &v, &wb_pin2, 1u, v.active_rch_mask,
		                                               &out_buf, 0ull, &wb_fence);
		if (wb_fence >= 0) close(wb_fence);
		Check(rc_coll_even == -EBUSY,
		      "T4-P2b: DSI on odd RCH 3 -> WB1 explicit pin even RCH 2 REJECTED with -EBUSY");

		/* Exhaustion case: all 5 pairs busy via busy_rch_mask (0,2,4,6,8) -> auto-pick REJECTED -EBUSY */
		struct dijun_vdi_layer_commit wb_auto = wb_layers[0];
		wb_auto.assigned_rch_id = -1;
		wb_fence = -1;
		const uint16_t all_5_pairs_even = (1u << 0) | (1u << 2) | (1u << 4) | (1u << 6) | (1u << 8);
		int rc_exhaust = dijun_vdi_wb_commit_offline(&wb, &v, &wb_auto, 1u, all_5_pairs_even,
		                                             &out_buf, 0ull, &wb_fence);
		if (wb_fence >= 0) close(wb_fence);
		Check(rc_exhaust == -EBUSY,
		      "T4-P2b: all 5 SRAM pairs busy -> WB1 auto-pick REJECTED with -EBUSY");

		/* 2c: Non-colliding auto-pick: DSI on RCH 0 (Pair 0), WB1 auto-picks Pair 1 RCH 3 -> joint PASS */
		dpf = -1; drf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&v, &dsi_c4, -1, 0ull, DIJUN_RCH_G_0, &dpf, &drf) == 0,
		      "T4-P2c: park DSI CRTC-0 on RCH 0 (Pair 0)");
		if (dpf >= 0) close(dpf);
		if (drf >= 0) close(drf);
		std::memset(wb.plane_sram, 0xAB, sizeof(wb.plane_sram));
		wb_fence = -1;
		Check(dijun_vdi_wb_commit_offline(&wb, &v, &wb_auto, 1u, v.active_rch_mask,
		                                  &out_buf, 0ull, &wb_fence) == 0,
		      "T4-P2c: wb1 auto-pick commit ok");
		if (wb_fence >= 0) close(wb_fence);
		Check((wb.active_rch_mask & 0x0003u) == 0u && (wb.active_rch_mask & (1u << 3)) != 0u,
		      "T4-P2c: wb1 auto-pick avoids Pair 0 (0,1) and chooses exclusive RCH 3 (Pair 1)");
		Check(wb.plane_sram[0].sram_base_addr == 0u && wb.plane_sram[0].total_sram_size == 4064u &&
		      wb.plane_sram[0].left_sram_size == 2032u && wb.plane_sram[0].right_sram_size == 0u &&
		      wb.plane_sram[0].sram_mem_map == 0u,
		      "T4-P2c: wb1 exclusive odd RCH 3 gets full single-bank 4064/2032 mem_map=0");
		{
			std::vector<CrtcSramSnapshot> chip = {
				{ v.crtc_id, ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
				{ wb.crtc2_id, ExtractCommitRecords(g_mock.last_wb_commit, {DRM_FORMAT_NV12}, {0ull}) },
			};
			Check(VerifyChipWideCrossCrtcSramInvariants(chip),
			      "T4-P2c: chip-wide joint validator passes (DSI RCH 0 + WB1 RCH 3 zero overlap)");
		}

		dijun_vdi_wb_release_session(&wb, &v);
		dijun_vdi_wb_fini(&wb, v.fd);
		close(fd_out);
	}

	/* --- Path 4 (P0-2): DSI-1 + DP-1 Cross-CRTC Concurrent E2E ---
	 * Exact Blind-Review reproducer: DSI-1 commits 3 layers {0, 4, 3} (Pairs 0, 2, 1; RCH 3
	 * exclusive [0,4064)); DP-1 default power-on / client fallback (historically hardcoded RCH 2!)
	 * MUST auto-avoid Pair 1 -> land in Pair 3/4 with chip-wide zero SRAM overlap! */
	{
		struct dijun_vdi_layer_commit dsi3[3];
		std::memset(dsi3, 0, sizeof(dsi3));
		dsi3[0] = layers[1]; dsi3[0].plane_index = 0u; dsi3[0].zpos = 0u; dsi3[0].assigned_rch_id = DIJUN_RCH_G_0; /* 0 */
		dsi3[1] = layers[1]; dsi3[1].plane_index = 1u; dsi3[1].zpos = 1u; dsi3[1].assigned_rch_id = DIJUN_RCH_G_2; /* 4 */
		dsi3[2] = layers[2]; dsi3[2].plane_index = 2u; dsi3[2].zpos = 2u; dsi3[2].assigned_rch_id = DIJUN_RCH_V_1; /* 3 */
		int32_t pf3 = -1, rf3 = -1;
		Check(dijun_vdi_commit_layers_fences(&v, dsi3, 3u, &pf3, &rf3) == 0,
		      "T4-P4: DSI-1 3-layer {0,4,3} (Pairs 0,2,1) commit ok");
		if (pf3 >= 0) close(pf3);
		if (rf3 >= 0) close(rf3);

		mock_emit_dp_uevent(1);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(dijun_vdi_probe_external_connector(v.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u && ext_connected == 1,
		      "T4-P4: probe external DP-1 connector ok");

		struct dijun_vdi dp;
		std::memset(&dp, 0, sizeof(dp));
		Check(dijun_vdi_init_external(&dp, &v, ext_conn) == 0, "T4-P4: init_external DP-1 ok");
		Check(dijun_vdi_power_on(&dp) == 0, "T4-P4: DP-1 power_on auto-avoids DSI Pairs 0,1,2");
		Check((dp.active_rch_mask & 0x003Fu) == 0u && dp.active_rch_mask != 0u,
		      "T4-P4: DP-1 power_on avoided RCH 0..5 (Pairs 0..2) and chose Pair 3/4");
		{
			std::vector<CrtcSramSnapshot> chip = {
				{ v.crtc_id, ExtractCommitRecords(g_mock.last_dsi_commit,
				                                  {DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888, DRM_FORMAT_P010},
				                                  {0ull, 0ull, 0ull}) },
				{ dp.crtc_id, ExtractCommitRecords(g_mock.last_dp_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
			};
			Check(VerifyChipWideCrossCrtcSramInvariants(chip),
			      "T4-P4: DSI {0,4,3} + DP-1 power_on passes chip-wide joint SRAM validator");
		}

		/* DP-1 default client fallback (rch_id = -1) MUST also avoid RCH 2 (Pair 1)! */
		struct dijun_vdi_client_buffer dp_buf{fds[1], static_cast<int32_t>(dp.fb_width),
		                                      static_cast<int32_t>(dp.fb_height),
		                                      static_cast<int32_t>(dp.fb_width * 4u), 12};
		int32_t dpf1 = -1, drf1 = -1;
		Check(dijun_vdi_commit_client_rch_fences(&dp, &dp_buf, -1, 0ull, -1, &dpf1, &drf1) == 0,
		      "T4-P4: DP-1 default client commit (rch_id=-1) ok");
		if (dpf1 >= 0) close(dpf1);
		if (drf1 >= 0) close(drf1);
		Check((dp.active_rch_mask & 0x003Fu) == 0u && dp.active_rch_mask != 0u,
		      "T4-P4: DP-1 default client fallback avoided colliding RCH 2 (Pair 1)");
		{
			std::vector<CrtcSramSnapshot> chip = {
				{ v.crtc_id, ExtractCommitRecords(g_mock.last_dsi_commit,
				                                  {DRM_FORMAT_ABGR8888, DRM_FORMAT_ABGR8888, DRM_FORMAT_P010},
				                                  {0ull, 0ull, 0ull}) },
				{ dp.crtc_id, ExtractCommitRecords(g_mock.last_dp_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
			};
			Check(VerifyChipWideCrossCrtcSramInvariants(chip),
			      "T4-P4: DSI {0,4,3} + DP-1 default client passes chip-wide joint SRAM validator");
		}

		/* DP-1 explicit pin colliding RCH 2 (Pair 1 owned by DSI RCH 3) MUST fail with -EBUSY */
		int32_t dpf2 = -1, drf2 = -1;
		Check(dijun_vdi_commit_client_rch_fences(&dp, &dp_buf, -1, 0ull, DIJUN_RCH_G_1, &dpf2, &drf2) == -EBUSY,
		      "T4-P4: DP-1 explicit pin RCH 2 colliding with DSI RCH 3 rejected -EBUSY");
		if (dpf2 >= 0) close(dpf2);
		if (drf2 >= 0) close(drf2);

		/* DP-1 test_layers & commit_layers on colliding RCH 2 MUST fail with -EBUSY */
		struct dijun_vdi_layer_commit dp_bad = layers[1];
		dp_bad.plane_index = 0u; dp_bad.zpos = 0u; dp_bad.assigned_rch_id = DIJUN_RCH_G_1;
		dp_bad.width = static_cast<int32_t>(dp.fb_width);
		dp_bad.height = static_cast<int32_t>(dp.fb_height);
		dp_bad.stride = static_cast<int32_t>(dp.fb_width * 4u);
		dp_bad.src_w = dp_bad.width; dp_bad.src_h = dp_bad.height;
		dp_bad.dst_w = dp_bad.width; dp_bad.dst_h = dp_bad.height;
		Check(dijun_vdi_test_layers(&dp, &dp_bad, 1u) == -EBUSY,
		      "T4-P4: DP-1 test_layers colliding RCH 2 rejected -EBUSY");
		Check(dijun_vdi_commit_layers_fences(&dp, &dp_bad, 1u, &dpf2, &drf2) == -EBUSY,
		      "T4-P4: DP-1 commit_layers colliding RCH 2 rejected -EBUSY");

		/* DP-1 power_off releases its cross-CRTC slot so DSI can freely claim Pair 3 (RCH 6) */
		Check(dijun_vdi_power_off(&dp) == 0, "T4-P4: DP-1 power_off ok");
		Check(dijun_dpu_get_cross_crtc_active_mask(v.crtc_id) == 0u,
		      "T4-P4: DP-1 power_off cleared cross-CRTC active mask");
		struct dijun_vdi_client_buffer dsi_c6{fds[1], 1440, 3200, 1440 * 4, 12};
		int32_t p6 = -1, r6 = -1;
		Check(dijun_vdi_commit_client_rch_fences(&v, &dsi_c6, -1, 0ull, DIJUN_RCH_G_3, &p6, &r6) == 0,
		      "T4-P4: DSI claims former DP-1 Pair 3 (RCH 6) cleanly after DP-1 power_off");
		if (p6 >= 0) close(p6);
		if (r6 >= 0) close(r6);

		dijun_vdi_detach_external(&dp);
	}

	/* --- Path 5 (P2-1): Linear planar YUV client buffer -> modeset re-attach & PhaseB fallback ---
	 * Verify build_plane_rects_rch (modeset) and phaseb_build_atomic_req single-plane fallback
	 * both compute real is_linear_planar_yuv -> (left_sram_size << 1) == total_sram_size! */
	{
		struct dijun_vdi_client_buffer nv12_cb{fds[0], 1440, 3200, 1440, 24 /* PIXEL_FMT_YCBCR_420_SP */};
		int32_t npf = -1, nrf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&v, &nv12_cb, -1, 0ull, DIJUN_RCH_V_0, &npf, &nrf) == 0,
		      "T4-P5: linear NV12 client commit on RCH_V_0(1) ok");
		if (npf >= 0) close(npf);
		if (nrf >= 0) close(nrf);
		Check(g_mock.last_dsi_commit.plane_sram[0].total_sram_size == 4064u &&
		      g_mock.last_dsi_commit.plane_sram[0].left_sram_size == 2032u,
		      "T4-P5: initial linear NV12 client commit has left=2032 total=4064");

		/* 5a: Live modeset re-attach (attach_resident_planes_for_modeset -> build_plane_rects_rch) */
		if (v.mode_count >= 2u) {
			uint32_t alt_m = (v.selected_mode == 0u) ? 1u : 0u;
			std::memset(v.plane_sram, 0x55, sizeof(v.plane_sram));
			Check(dijun_vdi_set_mode(&v, alt_m) == 0 && dijun_vdi_flush_deferred_mode(&v, 1) == 0,
			      "T4-P5a: modeset re-attach with linear NV12 active_client_fb ok");
			Check(g_mock.last_dsi_commit.plane_sram_seen[0] == 1 &&
			      g_mock.last_dsi_commit.plane_sram[0].total_sram_size == 4064u &&
			      g_mock.last_dsi_commit.plane_sram[0].left_sram_size == 2032u &&
			      (g_mock.last_dsi_commit.plane_sram[0].left_sram_size << 1u) ==
			      g_mock.last_dsi_commit.plane_sram[0].total_sram_size &&
			      KernelDpuPlanePipeCheck(DIJUN_RCH_V_0, DRM_FORMAT_NV12, 0ull,
			                              DRM_MODE_ROTATE_0, kExtenderModeNone,
			                              g_mock.last_dsi_commit.plane_sram[0]) == 0,
			      "T4-P5a: build_plane_rects_rch computes real is_linear_planar_yuv=1 (left=2032)");
		}

		/* 5b: PhaseB single-plane client fallback (phaseb_build_atomic_req) */
		struct dijun_vdi_phaseb_env env2;
		std::memset(&env2, 0, sizeof(env2));
		env2.conf.conf_present = 1;
		env2.conf.phase_b_vrr = 1;
		env2.conf.idle_stepdown = 1;
		env2.conf.idle_ms = 500u;
		env2.conf.min_bl_threshold = 400u;
		env2.conf.fuse_timeout_ms = 8u;
		env2.conf.max_consec_errors = 3u;
		env2.conf.min_vrr_hz = 10u;
		env2.bl_readable = 1;
		env2.hw_backlight = 8192u;
		dijun_vdi_phaseb_note_activity(&v);
		mock_set_now_ms(12000);

		struct dijun_vdi_phaseb_job job2;
		std::memset(&job2, 0x66, sizeof(job2));
		int act2 = dijun_vdi_phaseb_prepare_job(&v, &env2, 0, 0, &job2);
		Check(act2 == DIJUN_PHASEB_ACTION_ENTER, "T4-P5b: PhaseB prepare_job ENTER on linear NV12 client");
		if (act2 == DIJUN_PHASEB_ACTION_ENTER) {
			Check(job2.plane_sram[0].total_sram_size == 4064u &&
			      job2.plane_sram[0].left_sram_size == 2032u &&
			      job2.plane_sram[0].right_sram_size == 0u &&
			      job2.plane_sram[0].sram_mem_map == 0u &&
			      KernelDpuPlanePipeCheck(DIJUN_RCH_V_0, DRM_FORMAT_NV12, 0ull,
			                              DRM_MODE_ROTATE_0, kExtenderModeNone,
			                              job2.plane_sram[0]) == 0,
			      "T4-P5b: PhaseB client fallback computes real is_linear_planar_yuv=1 (left=2032)");
			dijun_vdi_phaseb_execute_job(&job2);
			Check(job2.ioctl_rc == 0, "T4-P5b: PhaseB NV12 client execute_job ok");
			(void)dijun_vdi_phaseb_complete_job(&v, &job2, 1);
			dijun_vdi_phaseb_release_job_fds(&job2);
		}
	}

	for (int i = 0; i < 6; ++i)
		close(fds[i]);
	dijun_vdi_fini(&v);

	const int fd_end = CountOpenFds();
	Check(fd_base >= 0 && fd_end == fd_base, "T4: fd_delta == 0 across all 5 direct paths");
}

/* ==========================================================================
 * T5 (P2-2): Concurrent TSan Stress
 *   T5a: 4-thread x 500-iter pure helper stress
 *   T5b: 3-thread REAL concurrent DSI-1 + DP-1 + WB1 cross-CRTC DRM commit stress
 *        exercising g_cross_crtc_mu under TSan with zero races & zero pair collisions!
 * ========================================================================== */
void TestConcurrentTsanStress()
{
	/* T5a: 4-thread pure helper stress */
	{
		std::atomic<int> th_fails{0};
		std::vector<std::thread> workers;
		for (int t = 0; t < 4; ++t) {
			workers.emplace_back([&, t]() {
				for (int iter = 0; iter < 500; ++iter) {
					uint16_t fv = DIJUN_DPU_VIDEO_RCH_MASK;
					uint16_t fg = DIJUN_DPU_GRAPHIC_RCH_MASK;
					uint16_t mask = 0u;
					int32_t picked[6];
					for (int k = 0; k < 6; ++k) {
						int is_v = ((k + t) % 3 == 0) ? 1 : 0;
						picked[k] = dijun_dpu_pick_rch_from_pool(
							is_v, is_v, 0, 1080, 1920, 1080, 1920, &fv, &fg);
						if (picked[k] < 0 || picked[k] >= 10) {
							th_fails.fetch_add(1);
							return;
						}
						mask |= static_cast<uint16_t>(1u << picked[k]);
					}
					std::vector<PlaneSramRecord> recs;
					for (int k = 0; k < 6; ++k) {
						int is_v = ((k + t) % 3 == 0) ? 1 : 0;
						struct dijun_dpu_sram_param sp;
						dijun_dpu_compute_plane_sram(picked[k], mask, is_v, &sp);
						recs.push_back(PlaneSramRecord{
							picked[k],
							is_v ? DRM_FORMAT_NV12 : DRM_FORMAT_ABGR8888,
							0ull, DRM_MODE_ROTATE_0, sp
						});
					}
					if (!VerifyFrameSramInvariants(recs, 0u, false)) {
						th_fails.fetch_add(1);
						return;
					}
				}
			});
		}
		for (auto &w : workers)
			w.join();
		Check(th_fails.load() == 0, "T5a: 4-thread x 500-iter helper TSan stress passed");
	}

	/* T5b (P2-2): 3-thread REAL concurrent DSI-1 + DP-1 + WB1 cross-CRTC commit stress */
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		const int t5_fd_base = CountOpenFds();

		struct dijun_vdi dsi;
		std::memset(&dsi, 0, sizeof(dsi));
		Check(dijun_vdi_init(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0, "T5b: init DSI-1");

		mock_emit_dp_uevent(1);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(dijun_vdi_probe_external_connector(dsi.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u,
		      "T5b: probe DP-1");
		struct dijun_vdi dp;
		std::memset(&dp, 0, sizeof(dp));
		Check(dijun_vdi_init_external(&dp, &dsi, ext_conn) == 0 && dijun_vdi_power_on(&dp) == 0,
		      "T5b: init & power_on DP-1");

		struct dijun_wb_engine wb;
		std::memset(&wb, 0, sizeof(wb));
		Check(dijun_vdi_wb_init(&wb, dsi.fd) == 0, "T5b: init WB1");
		struct dijun_vdi wb_owner;
		std::memset(&wb_owner, 0, sizeof(wb_owner));
		wb_owner.fd = dsi.fd;
		wb_owner.shared_fd = 1;
		wb_owner.is_external = 1;

		std::atomic<int> dsi_ok{0}, dp_ok{0}, wb_ok{0}, wb_ebusy_caught{0}, th_errs{0};

		std::thread t_dsi([&]() {
			int fd = MakeTinyMemfd(16384u);
			struct dijun_vdi_client_buffer cb{fd, 1440, 3200, 1440 * 4, 12};
			for (int k = 0; k < 50; ++k) {
				int32_t pf = -1, rf = -1;
				/* DSI holds RCH 0 (Pair 0) consistently so WB1 colliding RCH 1 probes reliably hit -EBUSY */
				int rc = dijun_vdi_commit_client_rch_fences(&dsi, &cb, -1, 0ull,
				                                            DIJUN_RCH_G_0,
				                                            &pf, &rf);
				if (pf >= 0) close(pf);
				if (rf >= 0) close(rf);
				if (rc == 0)
					dsi_ok.fetch_add(1);
				else if (rc != -EBUSY)
					th_errs.fetch_add(1);
			}
			close(fd);
		});

		std::thread t_dp([&]() {
			int fd = MakeTinyMemfd(16384u);
			struct dijun_vdi_client_buffer cb{fd, static_cast<int32_t>(dp.fb_width),
			                                  static_cast<int32_t>(dp.fb_height),
			                                  static_cast<int32_t>(dp.fb_width * 4u), 12};
			for (int k = 0; k < 50; ++k) {
				int32_t pf = -1, rf = -1;
				/* DP-1 uses default fallback (rch_id=-1) to auto-avoid DSI & WB1 live pairs */
				int rc = dijun_vdi_commit_client_rch_fences(&dp, &cb, -1, 0ull, -1, &pf, &rf);
				if (pf >= 0) close(pf);
				if (rf >= 0) close(rf);
				if (rc == 0)
					dp_ok.fetch_add(1);
				else if (rc != -EBUSY)
					th_errs.fetch_add(1);
			}
			close(fd);
		});

		std::thread t_wb([&]() {
			int fd_in = MakeTinyMemfd(16384u);
			int fd_out = MakeTinyMemfd(16384u);
			struct dijun_vdi_layer_commit lc;
			std::memset(&lc, 0, sizeof(lc));
			lc.plane_index = 0u; lc.zpos = 0u; lc.fd = fd_in;
			lc.width = 1280; lc.height = 720; lc.stride = 1280; lc.format = 24; /* NV12 */
			lc.src_w = 1280; lc.src_h = 720; lc.dst_w = 1280; lc.dst_h = 720;
			lc.acquire_fence_fd = -1; lc.alpha = 65535u;
			lc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
			lc.rotation = DRM_MODE_ROTATE_0;
			struct dijun_vdi_client_buffer out_b{fd_out, 1920, 1080, 1920 * 4, 12};

			for (int k = 0; k < 50; ++k) {
				/* Alternate auto-pick (-1) and explicit colliding RCH 1 probe against DSI Pair 0 */
				lc.assigned_rch_id = (k % 3 == 0) ? DIJUN_RCH_V_0 : -1;
				int32_t of = -1;
				int rc = dijun_vdi_wb_commit_offline(&wb, &wb_owner, &lc, 1u, 0u, &out_b, 0ull, &of);
				if (of >= 0) close(of);
				if (rc == 0)
					wb_ok.fetch_add(1);
				else if (rc == -EBUSY)
					wb_ebusy_caught.fetch_add(1);
				else
					th_errs.fetch_add(1);
			}
			close(fd_in);
			close(fd_out);
		});

		t_dsi.join();
		t_dp.join();
		t_wb.join();

		Check(th_errs.load() == 0 && dsi_ok.load() >= 20 && dp_ok.load() >= 20 && wb_ok.load() >= 20,
		      "T5b: 3-thread concurrent DSI+DP-1+WB1 commits completed cleanly with zero unexpected errors");
		Check(wb_ebusy_caught.load() > 0,
		      "T5b: concurrent colliding WB1 RCH 1 probe deterministically triggered -EBUSY");
		Check(dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T5b: zero leaked cross-CRTC pending_mask after concurrent 3-CRTC stress");
		Check(g_mock.rch_collision_einvals == 0u && g_mock.rch_cap_einvals == 0u,
		      "T5b: zero DRM RCH collisions or capability violations under concurrent 3-CRTC TSan stress");
		{
			std::vector<CrtcSramSnapshot> chip = {
				{ dsi.crtc_id, ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
				{ dp.crtc_id, ExtractCommitRecords(g_mock.last_dp_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
				{ wb.crtc2_id, ExtractCommitRecords(g_mock.last_wb_commit, {DRM_FORMAT_NV12}, {0ull}) },
			};
			Check(VerifyChipWideCrossCrtcSramInvariants(chip),
			      "T5b: final 3-CRTC chip snapshot passes joint cross-CRTC SRAM interval validator");
		}

		dijun_vdi_wb_release_session(&wb, &wb_owner);
		dijun_vdi_wb_fini(&wb, dsi.fd);
		dijun_vdi_detach_external(&dp);
		dijun_vdi_fini(&dsi);

		const int t5_fd_end = CountOpenFds();
		Check(t5_fd_base >= 0 && t5_fd_end == t5_fd_base,
		      "T5b: fd_delta == 0 after 3-thread concurrent cross-CRTC stress");
	}
}

/* ==========================================================================
 * T6..T10 (R3 Remediation Suites):
 *   T6  (P0-1): commit_power_mode_doze_ex (!aod_on / DOZE active / DOZE_SUSPEND / fail rollback)
 *   T7  (P0-2): attach_resident_planes_for_modeset / apply_live_mode_commit non-cmdlist -EBUSY + dual-CRTC TSan
 *   T8  (P0-3): test_layers & commit_layers_fences all--1 / partial--1 / dup-RCH + Commit repick exhaustion
 *   T9  (P1-1): PhaseB async prepare/execute/abort TOCTOU closure + unregistered def_rch + 3-thread TSan
 *   T10 (Extra): dijun_vdi_detach_external hot-unplug slot cleanup even on power_off failure
 * ========================================================================== */
void TestR3ClosureSuites()
{
	/* ---- T6 (P0-1): DOZE / !aod_on / DOZE_SUSPEND / rollback pending_mask == 0 & pair reclamation ---- */
	{
		mock_reset();
		mock_enable_o2s_ltpo10();
		mock_enable_os4_618_d1p();
		g_mock.expose_o2s_10modes = 1;
		g_mock.mock_mi_doze_present = 1;
		mock_set_now_ms(1000);
		const int fd_base = CountOpenFds();

		struct dijun_vdi dsi;
		std::memset(&dsi, 0, sizeof(dsi));
		Check(dijun_vdi_init(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0, "T6: init & power_on DSI");

		mock_emit_dp_uevent(1);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(dijun_vdi_probe_external_connector(dsi.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u, "T6: probe DP-1");
		struct dijun_vdi dp;
		std::memset(&dp, 0, sizeof(dp));
		Check(dijun_vdi_init_external(&dp, &dsi, ext_conn) == 0, "T6: init DP-1");

		int fd0 = MakeTinyMemfd(16384u);
		int fd1 = MakeTinyMemfd(16384u);
		int fd_dp = MakeTinyMemfd(16384u);
		struct dijun_vdi_layer_commit two_pair[2];
		std::memset(two_pair, 0, sizeof(two_pair));
		for (int i = 0; i < 2; ++i) {
			two_pair[i].plane_index = static_cast<uint32_t>(i);
			two_pair[i].zpos = static_cast<uint32_t>(i);
			two_pair[i].layer_id = static_cast<uint32_t>(600 + i);
			two_pair[i].fd = (i == 0) ? fd0 : fd1;
			two_pair[i].width = 1440; two_pair[i].height = 3200;
			two_pair[i].stride = 1440 * 4; two_pair[i].format = 12;
			two_pair[i].src_w = 1440; two_pair[i].src_h = 3200;
			two_pair[i].dst_w = 1440; two_pair[i].dst_h = 3200;
			two_pair[i].alpha = 65535u;
			two_pair[i].blend_mode = DRM_MODE_BLEND_PREMULTI;
			two_pair[i].rotation = DRM_MODE_ROTATE_0;
			two_pair[i].acquire_fence_fd = -1;
			two_pair[i].assigned_rch_id = (i == 0) ? DIJUN_RCH_G_0 : DIJUN_RCH_G_2; /* Pair 0 + Pair 2 */
		}
		int32_t pf = -1, rf = -1;
		Check(dijun_vdi_commit_layers_fences(&dsi, two_pair, 2u, &pf, &rf) == 0,
		      "T6a: DSI commits Pair 0 (RCH 0) + Pair 2 (RCH 4)");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);
		Check(dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == 0x0011u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T6a: DSI active mask=0x0011, pending=0");

		/* T6a: !aod_on DOZE -> old pairs {0,4} reclaimed and pending_mask == 0 */
		dijun_vdi_aod_set_enabled(&dsi, 0);
		Check(dijun_vdi_set_power_status(&dsi, 7 /* DOZE */) == 0, "T6a: DOZE with !aod_on ok");
		Check(dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == 0u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T6a: !aod_on DOZE reclaimed all DSI pairs with pending_mask == 0");

		/* T6b: aod_on == 1 active DOZE -> shrinks 2 pairs {0,4} to 1 single AOD RCH, freeing Pair 2! */
		Check(dijun_vdi_power_on(&dsi) == 0, "T6b: re-power ON DSI");
		pf = -1; rf = -1;
		Check(dijun_vdi_commit_layers_fences(&dsi, two_pair, 2u, &pf, &rf) == 0,
		      "T6b: DSI re-acquires Pair 0 + Pair 2");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);
		dijun_vdi_aod_set_enabled(&dsi, 1);
		Check(dijun_vdi_set_power_status(&dsi, 7 /* DOZE */) == 0, "T6b: DOZE with aod_on=1 ok");
		const uint16_t doze_mask = dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id);
		Check(doze_mask != 0u && (doze_mask & (doze_mask - 1u)) == 0u &&
		      (doze_mask & (1u << DIJUN_RCH_G_2)) == 0u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T6b: active DOZE committed single AOD RCH, released Pair 2, pending_mask == 0");

		/* DP-1 immediately claims reclaimed Pair 2 (RCH 4)! */
		Check(dijun_vdi_power_on(&dp) == 0, "T6b: power_on DP-1 while DSI in DOZE");
		struct dijun_vdi_client_buffer dp_cb{fd_dp, static_cast<int32_t>(dp.fb_width),
		                                     static_cast<int32_t>(dp.fb_height),
		                                     static_cast<int32_t>(dp.fb_width * 4u), 12};
		pf = -1; rf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&dp, &dp_cb, -1, 0ull, DIJUN_RCH_G_2, &pf, &rf) == 0,
		      "T6b: DP-1 claims reclaimed Pair 2 (RCH 4) cleanly while DSI holds AOD RCH");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);

		/* T6c: DOZE_SUSPEND (active=0) -> clears DSI slot completely while preserving DP-1 */
		Check(dijun_vdi_set_power_status(&dsi, 8 /* DOZE_SUSPEND */) == 0,
		      "T6c: DOZE_SUSPEND clears DSI slot");
		Check(dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == 0u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T6c: DOZE_SUSPEND cleared DSI slot completely with pending_mask == 0");

		/* T6d: Failed DOZE atomic commit rolls back pending_mask == 0 and preserves committed slot */
		Check(dijun_vdi_power_on(&dsi) == 0, "T6d: power_on DSI");
		const uint16_t pre_fail_mask = dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id);
		g_mock.atomic_fail_from = 1;
		Check(dijun_vdi_set_power_status(&dsi, 7 /* DOZE */) != 0,
		      "T6d: injected atomic fail aborts DOZE cleanly");
		g_mock.atomic_fail_from = 0;
		Check(dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u &&
		      dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == pre_fail_mask,
		      "T6d: failed DOZE rolled back pending_mask == 0 and preserved committed DSI mask");

		close(fd0); close(fd1); close(fd_dp);
		dijun_vdi_detach_external(&dp);
		dijun_vdi_fini(&dsi);
		Check(CountOpenFds() == fd_base, "T6: fd_delta == 0");
	}

	/* ---- T7 (P0-2): attach_resident_planes_for_modeset / apply_live_mode_commit ---- */
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.expose_ltpo_modes = 1;
		mock_set_now_ms(1000);
		const int fd_base = CountOpenFds();

		struct dijun_vdi dsi;
		std::memset(&dsi, 0, sizeof(dsi));
		Check(dijun_vdi_init(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0, "T7: init DSI");
		mock_emit_dp_uevent(1);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(dijun_vdi_probe_external_connector(dsi.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u, "T7: probe DP-1");
		struct dijun_vdi dp;
		std::memset(&dp, 0, sizeof(dp));
		Check(dijun_vdi_init_external(&dp, &dsi, ext_conn) == 0 && dijun_vdi_power_on(&dp) == 0,
		      "T7: init & power_on DP-1");

		int fd_dp = MakeTinyMemfd(16384u);
		struct dijun_vdi_client_buffer dp_cb{fd_dp, static_cast<int32_t>(dp.fb_width),
		                                     static_cast<int32_t>(dp.fb_height),
		                                     static_cast<int32_t>(dp.fb_width * 4u), 12};

		/* Move DSI off Pair 0 via power_off -> let DP-1 take Pair 0 (RCH 1) -> restore DSI powered_on on Pair 2 */
		Check(dijun_vdi_power_off(&dsi) == 0, "T7a: power_off DSI to hand Pair 0 to DP-1");
		int32_t pf = -1, rf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&dp, &dp_cb, -1, 0ull, DIJUN_RCH_V_0, &pf, &rf) == 0,
		      "T7a: DP-1 occupies Pair 0 (RCH 1)");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);

		/* Power ON DSI (auto-avoids Pair 0 -> Pair 1/2), then simulate non-cmdlist hardware fixed to RCH 0 (Pair 0)! */
		Check(dijun_vdi_power_on(&dsi) == 0 && dsi.mode_count >= 2u, "T7a: power_on DSI on disjoint pair");
		const uint32_t alt_mode = (dsi.selected_mode == 0u) ? 1u : 0u;
		const int saved_cmdlist = dsi.has_cmdlist_rch_pool;
		const int saved_has_rch = dsi.hw_planes[0].has_rch_id;
		const uint32_t saved_hw_rch = dsi.hw_planes[0].rch_id;
		dsi.mode_down_debounce_ms = 0u;
		dsi.last_frame_commit_ms = 0;
		dsi.has_cmdlist_rch_pool = 0;
		dsi.hw_planes[0].has_rch_id = 1;
		dsi.hw_planes[0].rch_id = DIJUN_RCH_G_0; /* fixed hardware RCH 0 -> collides with DP-1 RCH 1! */
		dsi.last_client_rch_id = -1;
		dsi.last_commit_was_layers = 0;
		dsi.active_client_fb = 0u;

		/* Synchronous live modeset (apply_live_mode_commit) on non-cmdlist DSI MUST reject Pair 0 collision! */
		const int nc_rc = dijun_vdi_set_mode(&dsi, alt_mode);
		Check(nc_rc == -EBUSY && dsi.last_client_rch_id == -1 &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T7a: non-cmdlist modeset rejects Pair 0 collision with -EBUSY without stealing default RCH");

		/* T7b: Cmdlist modeset fallback auto-avoids DP-1 Pair 0 and updates active_rch_mask & last_client_rch_id */
		dsi.has_cmdlist_rch_pool = saved_cmdlist;
		dsi.hw_planes[0].has_rch_id = saved_has_rch;
		dsi.hw_planes[0].rch_id = saved_hw_rch;
		dsi.last_client_rch_id = -1;
		Check(dijun_vdi_set_mode(&dsi, alt_mode) == 0,
		      "T7b: cmdlist fallback modeset auto-avoids DP-1 Pair 0 cleanly");
		Check(dsi.last_client_rch_id >= 0 && (dsi.last_client_rch_id >> 1) != 0 &&
		      dsi.active_rch_mask == static_cast<uint16_t>(1u << dsi.last_client_rch_id) &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T7b: cmdlist fallback modeset wrote back non-Pair-0 RCH and committed registry cleanly");

		/* T7c: Concurrent dual-display DSI live modeset + DP-1 commits under TSan */
		std::atomic<int> ms_ok{0}, dp_ok{0}, errs{0};
		std::thread t_ms([&]() {
			for (int k = 0; k < 40; ++k) {
				uint32_t target = (k % 2 == 0) ? 0u : alt_mode;
				dsi.mode_flipflop_count = 0u;
				int r1 = dijun_vdi_set_mode(&dsi, target);
				if (r1 == 0)
					ms_ok.fetch_add(1);
				else if (r1 != -EBUSY)
					errs.fetch_add(1);
			}
		});
		std::thread t_dp2([&]() {
			for (int k = 0; k < 40; ++k) {
				int32_t lpf = -1, lrf = -1;
				int rc = dijun_vdi_commit_client_rch_fences(&dp, &dp_cb, -1, 0ull, -1, &lpf, &lrf);
				if (lpf >= 0) close(lpf);
				if (lrf >= 0) close(lrf);
				if (rc == 0)
					dp_ok.fetch_add(1);
				else if (rc != -EBUSY)
					errs.fetch_add(1);
			}
		});
		t_ms.join();
		t_dp2.join();
		Check(errs.load() == 0 && ms_ok.load() >= 20 && dp_ok.load() >= 20 &&
		      g_mock.rch_collision_einvals == 0u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T7c: concurrent dual-display modeset + DP-1 commit stress passed (0 race, 0 collision, pending=0)");
		{
			std::vector<CrtcSramSnapshot> chip = {
				{ dsi.crtc_id, ExtractCommitRecords(g_mock.last_dsi_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
				{ dp.crtc_id, ExtractCommitRecords(g_mock.last_dp_commit, {DRM_FORMAT_ABGR8888}, {0ull}) },
			};
			Check(VerifyChipWideCrossCrtcSramInvariants(chip),
			      "T7c: dual-display modeset final snapshot passes joint cross-CRTC SRAM validator");
		}

		close(fd_dp);
		dijun_vdi_detach_external(&dp);
		dijun_vdi_fini(&dsi);
		Check(CountOpenFds() == fd_base, "T7: fd_delta == 0");
	}

	/* ---- T8 (P0-3): test_layers / commit_layers_fences -1 & duplicate rejection + Commit exhaustion ---- */
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		const int fd_base = CountOpenFds();

		struct dijun_vdi dsi;
		std::memset(&dsi, 0, sizeof(dsi));
		Check(dijun_vdi_init(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0, "T8a: init DSI");
		int fd0 = MakeTinyMemfd(16384u);
		int fd1 = MakeTinyMemfd(16384u);
		struct dijun_vdi_layer_commit base_l[2];
		std::memset(base_l, 0, sizeof(base_l));
		for (int i = 0; i < 2; ++i) {
			base_l[i].plane_index = static_cast<uint32_t>(i);
			base_l[i].zpos = static_cast<uint32_t>(i);
			base_l[i].layer_id = static_cast<uint32_t>(800 + i);
			base_l[i].fd = (i == 0) ? fd0 : fd1;
			base_l[i].width = 1440; base_l[i].height = 3200;
			base_l[i].stride = 1440 * 4; base_l[i].format = 12;
			base_l[i].src_w = 1440; base_l[i].src_h = 3200;
			base_l[i].dst_w = 1440; base_l[i].dst_h = 3200;
			base_l[i].alpha = 65535u;
			base_l[i].blend_mode = DRM_MODE_BLEND_PREMULTI;
			base_l[i].rotation = DRM_MODE_ROTATE_0;
			base_l[i].acquire_fence_fd = -1;
			base_l[i].assigned_rch_id = (i == 0) ? DIJUN_RCH_G_0 : DIJUN_RCH_G_2;
		}
		int32_t pf = -1, rf = -1;
		Check(dijun_vdi_commit_layers_fences(&dsi, base_l, 2u, &pf, &rf) == 0, "T8a: baseline 2-layer commit ok");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);
		Check(dijun_dpu_get_cross_crtc_active_mask(9999u) == 0x0011u, "T8a: baseline slot == 0x0011");

		/* All -1 */
		struct dijun_vdi_layer_commit neg_all[2] = { base_l[0], base_l[1] };
		neg_all[0].assigned_rch_id = -1;
		neg_all[1].assigned_rch_id = -1;
		Check(dijun_vdi_test_layers(&dsi, neg_all, 2u) == -EINVAL &&
		      dijun_vdi_commit_layers_fences(&dsi, neg_all, 2u, &pf, &rf) == -EINVAL &&
		      dijun_dpu_get_cross_crtc_active_mask(9999u) == 0x0011u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T8a: all -1 rejected (-EINVAL) in test_layers & commit_layers_fences without wiping slot");

		/* Partial -1 */
		struct dijun_vdi_layer_commit neg_part[2] = { base_l[0], base_l[1] };
		neg_part[0].assigned_rch_id = DIJUN_RCH_G_0;
		neg_part[1].assigned_rch_id = -1;
		Check(dijun_vdi_test_layers(&dsi, neg_part, 2u) == -EINVAL &&
		      dijun_vdi_commit_layers_fences(&dsi, neg_part, 2u, &pf, &rf) == -EINVAL &&
		      dijun_dpu_get_cross_crtc_active_mask(9999u) == 0x0011u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T8a: partial -1 rejected (-EINVAL) without wiping slot");

		/* Intra-frame duplicate RCH */
		struct dijun_vdi_layer_commit neg_dup[2] = { base_l[0], base_l[1] };
		neg_dup[0].assigned_rch_id = DIJUN_RCH_G_1;
		neg_dup[1].assigned_rch_id = DIJUN_RCH_G_1;
		Check(dijun_vdi_test_layers(&dsi, neg_dup, 2u) == -EINVAL &&
		      dijun_vdi_commit_layers_fences(&dsi, neg_dup, 2u, &pf, &rf) == -EINVAL &&
		      dijun_dpu_get_cross_crtc_active_mask(9999u) == 0x0011u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T8a: intra-frame duplicate RCH rejected (-EINVAL) without wiping slot");

		close(fd0); close(fd1);
		dijun_vdi_fini(&dsi);
		Check(CountOpenFds() == fd_base, "T8a: fd_delta == 0");
	}

	/* ---- T9 (P1-1): PhaseB async prepare/execute/abort TOCTOU closure + 3-thread TSan ---- */
	{
		mock_reset();
		mock_enable_o2s_ltpo10();
		mock_enable_os4_618_d1p();
		g_mock.expose_o2s_10modes = 1;
		g_mock.allow_seamless_vrr_nonblock = 1;
		g_mock.conn_mode_count = 10;
		mock_set_now_ms(1000);
		const int fd_base = CountOpenFds();

		struct dijun_vdi dsi;
		std::memset(&dsi, 0, sizeof(dsi));
		Check(dijun_vdi_init(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0, "T9: init DSI LTPO10");
		mock_emit_dp_uevent(1);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(dijun_vdi_probe_external_connector(dsi.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u, "T9: probe DP-1");
		struct dijun_vdi dp;
		std::memset(&dp, 0, sizeof(dp));
		Check(dijun_vdi_init_external(&dp, &dsi, ext_conn) == 0 && dijun_vdi_power_on(&dp) == 0,
		      "T9: init & power_on DP-1");

		struct dijun_wb_engine wb;
		std::memset(&wb, 0, sizeof(wb));
		Check(dijun_vdi_wb_init(&wb, dsi.fd) == 0, "T9: init WB1");
		struct dijun_vdi wb_owner;
		std::memset(&wb_owner, 0, sizeof(wb_owner));
		wb_owner.fd = dsi.fd; wb_owner.shared_fd = 1; wb_owner.is_external = 1;

		struct dijun_vdi_phaseb_env env;
		std::memset(&env, 0, sizeof(env));
		env.conf.conf_present = 1;
		env.conf.phase_b_vrr = 1;
		env.conf.idle_stepdown = 1;
		env.conf.idle_ms = 500u;
		env.conf.min_bl_threshold = 400u;
		env.conf.fuse_timeout_ms = 32u;
		env.conf.max_consec_errors = 3u;
		env.conf.min_vrr_hz = 10u;
		env.bl_readable = 1;
		env.hw_backlight = 8192u;

		/* T9a: Single-plane fallback def_rch in-flight reservation blocks colliding WB1 RCH 1 */
		int fd_in = MakeTinyMemfd(16384u);
		int fd_out = MakeTinyMemfd(16384u);
		struct dijun_vdi_layer_commit wb_lc;
		std::memset(&wb_lc, 0, sizeof(wb_lc));
		wb_lc.plane_index = 0u; wb_lc.zpos = 0u; wb_lc.fd = fd_in;
		wb_lc.width = 1280; wb_lc.height = 720; wb_lc.stride = 1280; wb_lc.format = 24;
		wb_lc.src_w = 1280; wb_lc.src_h = 720; wb_lc.dst_w = 1280; wb_lc.dst_h = 720;
		wb_lc.acquire_fence_fd = -1; wb_lc.alpha = 65535u;
		wb_lc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE; wb_lc.rotation = DRM_MODE_ROTATE_0;
		struct dijun_vdi_client_buffer wb_out{fd_out, 1920, 1080, 1920 * 4, 12};

		/* T9a-0: Explicitly test UNREGISTERED def_rch fallback reservation & commit!
		 * Clear DSI cross-CRTC slot via power_off, then simulate live single-plane fallback
		 * without a prior committed slot (active_mask == 0) before PhaseB prepare_job. */
		Check(dijun_vdi_power_off(&dsi) == 0 &&
		      dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == 0u,
		      "T9a-0: cleared DSI slot so def_rch starts unregistered");
		dsi.powered_on = 1;
		dsi.power_mode = DPU_POWER_MODE_ON;
		dsi.handoff_done = 1;
		dsi.last_commit_was_layers = 0;
		dsi.active_client_fb = 0u;
		dsi.last_client_rch_id = DIJUN_RCH_G_0;

		dijun_vdi_phaseb_note_activity(&dsi);
		mock_set_now_ms(5000);
		struct dijun_vdi_phaseb_job job;
		std::memset(&job, 0, sizeof(job));
		Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job) == DIJUN_PHASEB_ACTION_ENTER &&
		      job.cross_crtc_reserved == 1u &&
		      job.cross_crtc_rch_mask == (1u << DIJUN_RCH_G_0) &&
		      dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == job.cross_crtc_rch_mask &&
		      dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == job.cross_crtc_rch_mask,
		      "T9a-0: PhaseB prepare_job atomically reserves unregistered def_rch before execute_job");

		/* While PhaseB job is in flight (pre-execute), colliding WB1 RCH 1 MUST be rejected (-EBUSY),
		 * while auto-pick (-1) succeeds on a disjoint SRAM pair! */
		wb_lc.assigned_rch_id = DIJUN_RCH_V_0;
		int32_t wbf = -1;
		Check(dijun_vdi_wb_commit_offline(&wb, &wb_owner, &wb_lc, 1u, 0u, &wb_out, 0ull, &wbf) == -EBUSY,
		      "T9a: colliding WB1 RCH 1 blocked (-EBUSY) by in-flight PhaseB reservation");
		wb_lc.assigned_rch_id = -1;
		Check(dijun_vdi_wb_commit_offline(&wb, &wb_owner, &wb_lc, 1u, 0u, &wb_out, 0ull, &wbf) == 0,
		      "T9a: non-colliding WB1 auto-pick succeeds while PhaseB job in flight");
		if (wbf >= 0) close(wbf);

		/* Execute succeeds -> pending_mask cleared and unregistered def_rch is now committed!
		 * Note: active_mask excluding DP-1 includes DSI (RCH 0) plus disjoint WB1 committed above. */
		dijun_vdi_phaseb_execute_job(&job);
		Check(job.ioctl_rc == 0 && dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u &&
		      (dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) & (1u << DIJUN_RCH_G_0)) != 0u,
		      "T9a: PhaseB execute_job commits unregistered def_rch and clears pending_mask == 0");
		(void)dijun_vdi_phaseb_complete_job(&dsi, &job, 1);

		/* Early cancel without execute_job -> release_job_fds aborts pending_mask == 0 */
		env.bl_readable = 0; /* force LEAVE */
		std::memset(&job, 0, sizeof(job));
		Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job) == DIJUN_PHASEB_ACTION_LEAVE &&
		      dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) != 0u,
		      "T9a: PhaseB LEAVE prepare sets pending_mask");
		dijun_vdi_phaseb_release_job_fds(&job);
		Check(dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u,
		      "T9a: early release_job_fds aborts PhaseB pending_mask == 0");

		/* Failed execute_job -> aborts pending_mask == 0 */
		std::memset(&job, 0, sizeof(job));
		Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job) == DIJUN_PHASEB_ACTION_LEAVE,
		      "T9a: PhaseB LEAVE re-prepare ok");
		g_mock.atomic_fail_from = 1;
		dijun_vdi_phaseb_execute_job(&job);
		g_mock.atomic_fail_from = 0;
		Check(job.ioctl_rc != 0 && dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u,
		      "T9a: failed PhaseB execute_job aborts pending_mask == 0");

		/* Restore normal cleanly before concurrent stress */
		env.bl_readable = 1;
		std::memset(&job, 0, sizeof(job));
		if (dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job) != DIJUN_PHASEB_ACTION_NONE) {
			dijun_vdi_phaseb_execute_job(&job);
			(void)dijun_vdi_phaseb_complete_job(&dsi, &job, 1);
		}

		/* T9b: Concurrent 3-thread PhaseB + WB1 + DP-1 TSan stress */
		std::atomic<int> pb_ok{0}, wb_ok{0}, wb_ebusy{0}, dp_ok{0}, errs{0};
		std::thread t_pb([&]() {
			struct dijun_vdi_phaseb_env lenv = env;
			for (int k = 0; k < 40; ++k) {
				mock_advance_now_ms(4000); /* exceed 3000ms dwell so thrash hysteresis stays 0 */
				lenv.bl_readable = (k % 2 == 0) ? 1 : 0; /* alternate ENTER / LEAVE */
				struct dijun_vdi_phaseb_job ljob;
				std::memset(&ljob, 0, sizeof(ljob));
				int act = dijun_vdi_phaseb_prepare_job(&dsi, &lenv, 0, 0, &ljob);
				if (act != DIJUN_PHASEB_ACTION_NONE) {
					dijun_vdi_phaseb_execute_job(&ljob);
					(void)dijun_vdi_phaseb_complete_job(&dsi, &ljob, 1);
					if (ljob.ioctl_rc == 0)
						pb_ok.fetch_add(1);
					else if (ljob.ioctl_rc != -EBUSY)
						errs.fetch_add(1);
				}
			}
		});
		std::thread t_wb2([&]() {
			struct dijun_vdi_layer_commit llc = wb_lc;
			for (int k = 0; k < 50; ++k) {
				llc.assigned_rch_id = (k % 3 == 0) ? DIJUN_RCH_V_0 : -1;
				int32_t of = -1;
				int rc = dijun_vdi_wb_commit_offline(&wb, &wb_owner, &llc, 1u, 0u, &wb_out, 0ull, &of);
				if (of >= 0) close(of);
				if (rc == 0)
					wb_ok.fetch_add(1);
				else if (rc == -EBUSY)
					wb_ebusy.fetch_add(1);
				else
					errs.fetch_add(1);
			}
		});
		std::thread t_dp3([&]() {
			int fd_d = MakeTinyMemfd(16384u);
			struct dijun_vdi_client_buffer dcb{fd_d, static_cast<int32_t>(dp.fb_width),
			                                   static_cast<int32_t>(dp.fb_height),
			                                   static_cast<int32_t>(dp.fb_width * 4u), 12};
			for (int k = 0; k < 50; ++k) {
				int32_t lpf = -1, lrf = -1;
				int rc = dijun_vdi_commit_client_rch_fences(&dp, &dcb, -1, 0ull, -1, &lpf, &lrf);
				if (lpf >= 0) close(lpf);
				if (lrf >= 0) close(lrf);
				if (rc == 0)
					dp_ok.fetch_add(1);
				else if (rc != -EBUSY)
					errs.fetch_add(1);
			}
			close(fd_d);
		});
		t_pb.join();
		t_wb2.join();
		t_dp3.join();

		Check(errs.load() == 0 && pb_ok.load() >= 10 && wb_ok.load() >= 20 &&
		      dp_ok.load() >= 20 && wb_ebusy.load() > 0 &&
		      g_mock.rch_collision_einvals == 0u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T9b: 3-thread PhaseB+WB1+DP-1 TSan stress passed (0 race, wb_ebusy>0, pending=0)");

		/* ---- T9c (R4 P0-1 / P1-1 / P1-2 ①②): Same-CRTC-0 overlapping tokens, stale Commit & power_off ---- */
		dijun_vdi_wb_release_session(&wb, &wb_owner);
		if (dsi.phase_b_active) {
			env.bl_readable = 0;
			std::memset(&job, 0, sizeof(job));
			if (dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job) != DIJUN_PHASEB_ACTION_NONE) {
				dijun_vdi_phaseb_execute_job(&job);
				(void)dijun_vdi_phaseb_complete_job(&dsi, &job, 1);
			}
			env.bl_readable = 1;
		}
		Check(dijun_vdi_power_off(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0,
		      "T9c: clean power cycle DSI onto persistent dumb fb_id[0] (RCH 0)");
		dsi.phase_b_fused = 0;
		dsi.phase_b_thrash_level = 0u;
		dijun_vdi_phaseb_note_activity(&dsi);
		mock_advance_now_ms(5000);

		/* T9c-1: Overlapping same-CRTC-0 job1 (RCH 0) + real in-flight Commit (RCH 4); early-canceling
		 * job1 MUST preserve the in-flight Commit's pending_mask on CRTC-0! Also verify overlapping
		 * PhaseB tokens and 8-slot pending exhaustion returning -EBUSY. */
		{
			struct dijun_vdi_phaseb_job job1, job2;
			std::memset(&job1, 0, sizeof(job1));
			std::memset(&job2, 0, sizeof(job2));
			dsi.last_client_rch_id = DIJUN_RCH_G_0;
			Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job1) == DIJUN_PHASEB_ACTION_ENTER &&
			      job1.cross_crtc_token != 0ull,
			      "T9c-1: prepare job1 (RCH 0) allocates non-zero token");

			/* Launch a real foreground Commit (RCH 4) that sleeps inside atomic ioctl while job1 is pending */
			int fd_ovl = MakeTinyMemfd(16384u);
			struct dijun_vdi_client_buffer cb_ovl{fd_ovl, 1440, 3200, 1440 * 4, 12};
			std::atomic<int> ovl_rc{-999};
			g_mock.atomic_sleep_ms = 120;
			std::thread t_ovl([&]() {
				int32_t opf = -1, orf = -1;
				int r = dijun_vdi_commit_client_rch_fences(&dsi, &cb_ovl, -1, 0ull,
				                                           DIJUN_RCH_G_2, &opf, &orf);
				if (opf >= 0) close(opf);
				if (orf >= 0) close(orf);
				ovl_rc.store(r);
			});
			const uint16_t want_both = static_cast<uint16_t>((1u << DIJUN_RCH_G_0) | (1u << DIJUN_RCH_G_2));
			bool saw_both = false;
			for (int wait_ms = 0; wait_ms < 1000; ++wait_ms) {
				if (dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == want_both) {
					saw_both = true;
					break;
				}
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
			/* Early-cancel job1 WHILE the real Commit is still in flight -> Commit's pending_mask MUST survive! */
			dijun_vdi_phaseb_release_job_fds(&job1);
			const uint16_t after_abort_commit_pending = dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id);
			t_ovl.join();
			g_mock.atomic_sleep_ms = 0;
			Check(saw_both && after_abort_commit_pending == static_cast<uint16_t>(1u << DIJUN_RCH_G_2) &&
			      ovl_rc.load() == 0 && dsi.active_rch_mask == static_cast<uint16_t>(1u << DIJUN_RCH_G_2) &&
			      dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u,
			      "T9c-1: early abort(job1) during overlapping real Commit preserves Commit pending_mask & commits RCH 4");

			/* Also test 2 overlapping PhaseB tokens + filling all 8 pending slots -> 9th returns -EBUSY */
			mock_advance_now_ms(5000);
			std::memset(&job1, 0, sizeof(job1));
			dsi.last_client_rch_id = DIJUN_RCH_G_0;
			Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job1) == DIJUN_PHASEB_ACTION_ENTER &&
			      job1.cross_crtc_token != 0ull,
			      "T9c-1b: re-prepare job1 (RCH 0) for 8-slot test");

			dsi.last_client_rch_id = DIJUN_RCH_G_2;
			Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &job2) == DIJUN_PHASEB_ACTION_ENTER &&
			      job2.cross_crtc_token != 0ull && job2.cross_crtc_token != job1.cross_crtc_token,
			      "T9c-1b: prepare overlapping job2 (RCH 4) allocates distinct token");
			Check(dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == want_both,
			      "T9c-1b: pending_mask exposes union of BOTH overlapping CRTC-0 reservations");

			dijun_vdi_phaseb_release_job_fds(&job1);
			Check(dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) ==
			      static_cast<uint16_t>(1u << DIJUN_RCH_G_2),
			      "T9c-1b: early abort(job1) preserves overlapping job2 pending_mask on CRTC-0");

			/* Fill remaining 7 pending slots (total 8) -> 9th reservation MUST fail with -EBUSY */
			struct dijun_vdi_phaseb_job extra_jobs[7];
			bool all7_ok = true;
			for (int s = 0; s < 7; ++s) {
				std::memset(&extra_jobs[s], 0, sizeof(extra_jobs[s]));
				if (dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &extra_jobs[s]) != DIJUN_PHASEB_ACTION_ENTER ||
				    extra_jobs[s].cross_crtc_token == 0ull)
					all7_ok = false;
			}
			Check(all7_ok, "T9c-1b: filled all 8 pending reservation slots on CRTC-0");
			int fd_9th = MakeTinyMemfd(16384u);
			struct dijun_vdi_client_buffer cb_9th{fd_9th, 1440, 3200, 1440 * 4, 12};
			int32_t pf9 = -1, rf9 = -1;
			Check(dijun_vdi_commit_client_rch_fences(&dsi, &cb_9th, -1, 0ull, DIJUN_RCH_G_0, &pf9, &rf9) == -EBUSY,
			      "T9c-1b: 9th overlapping reservation on full 8-slot CRTC-0 cleanly returns -EBUSY");
			if (pf9 >= 0) close(pf9);
			if (rf9 >= 0) close(rf9);
			close(fd_9th);

			for (int s = 0; s < 7; ++s)
				dijun_vdi_phaseb_release_job_fds(&extra_jobs[s]);
			dijun_vdi_phaseb_release_job_fds(&job2);
			Check(dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u,
			      "T9c-1b: releasing all 8 tokens drains pending_mask == 0");

			/* Reset cleanly back onto persistent dumb fb_id[0] before closing fd_ovl */
			Check(dijun_vdi_power_off(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0,
			      "T9c-1b: reset DSI onto dumb fb_id[0] before T9c-2");
			dsi.last_client_rch_id = DIJUN_RCH_G_0;
			close(fd_ovl);
		}

		/* T9c-2: Stale job1 (RCH 0, persistent fb_id[0]) executes with ioctl_rc==0 AFTER a newer
		 * foreground Commit switched CRTC-0 to RCH 4 -> MUST NOT overwrite committed_mask or
		 * pollute dsi.active_rch_mask! */
		{
			mock_advance_now_ms(5000);
			struct dijun_vdi_phaseb_job stale_job;
			std::memset(&stale_job, 0, sizeof(stale_job));
			dsi.last_client_rch_id = DIJUN_RCH_G_0;
			Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &stale_job) == DIJUN_PHASEB_ACTION_ENTER &&
			      stale_job.cross_crtc_rch_mask == (1u << DIJUN_RCH_G_0),
			      "T9c-2: prepare stale PhaseB job1 on RCH 0 (base_epoch captured)");

			/* Newer foreground Commit moves DSI to RCH 4 (Pair 2) and advances commit_epoch & frame_no */
			int fd_fg = MakeTinyMemfd(16384u);
			struct dijun_vdi_client_buffer cb_fg{fd_fg, 1440, 3200, 1440 * 4, 12};
			int32_t fpf = -1, frf = -1;
			Check(dijun_vdi_commit_client_rch_fences(&dsi, &cb_fg, -1, 0ull, DIJUN_RCH_G_2, &fpf, &frf) == 0,
			      "T9c-2: newer foreground Commit switches CRTC-0 to RCH 4 (advances commit_epoch)");
			if (fpf >= 0) close(fpf);
			if (frf >= 0) close(frf);
			Check(dsi.active_rch_mask == (1u << DIJUN_RCH_G_2) &&
			      dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == (1u << DIJUN_RCH_G_0),
			      "T9c-2: newer Commit committed RCH 4 while stale job1 token is still pending");

			/* Now stale job1 finishes with ioctl_rc == 0 (fb_id[0] remains valid) */
			dijun_vdi_phaseb_execute_job(&stale_job);
			Check(stale_job.ioctl_rc == 0 &&
			      dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u &&
			      dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == (1u << DIJUN_RCH_G_2),
			      "T9c-2: stale job1 ioctl_rc==0 revoked token without overwriting committed_mask (stays RCH 4)");

			/* Both gen_current=0 and stale frame_no with gen_current=1 MUST NOT pollute dsi.active_rch_mask */
			(void)dijun_vdi_phaseb_complete_job(&dsi, &stale_job, 0);
			Check(dsi.active_rch_mask == (1u << DIJUN_RCH_G_2),
			      "T9c-2: complete_job(gen_current=0) does NOT pollute dsi.active_rch_mask");
			(void)dijun_vdi_phaseb_complete_job(&dsi, &stale_job, 1);
			Check(dsi.active_rch_mask == (1u << DIJUN_RCH_G_2),
			      "T9c-2: complete_job(gen_current=1, stale frame_no) does NOT pollute dsi.active_rch_mask");
			close(fd_fg);
		}

		/* T9c-3: Stale job1 (RCH 0, persistent fb_id[0]) executes with ioctl_rc==0 AFTER power_off ->
		 * MUST NOT resurrect powered-off ghost slot or pollute dsi.active_rch_mask! */
		{
			Check(dijun_vdi_power_off(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0,
			      "T9c-3: reset DSI onto dumb fb_id[0]");
			dsi.phase_b_fused = 0;
			dsi.phase_b_thrash_level = 0u;
			dijun_vdi_phaseb_note_activity(&dsi);
			mock_advance_now_ms(5000);

			struct dijun_vdi_phaseb_job ghost_job;
			std::memset(&ghost_job, 0, sizeof(ghost_job));
			Check(dijun_vdi_phaseb_prepare_job(&dsi, &env, 0, 0, &ghost_job) == DIJUN_PHASEB_ACTION_ENTER,
			      "T9c-3: prepare PhaseB ghost_job before power_off");

			/* Power off DSI -> clears committed_mask=0 and increments commit_epoch */
			Check(dijun_vdi_power_off(&dsi) == 0 && dsi.active_rch_mask == 0u,
			      "T9c-3: power_off DSI advances commit_epoch and clears committed_mask");

			/* Stale ghost_job finishes with ioctl_rc == 0 -> MUST NOT resurrect ghost slot! */
			dijun_vdi_phaseb_execute_job(&ghost_job);
			Check(ghost_job.ioctl_rc == 0 &&
			      dijun_dpu_get_cross_crtc_pending_mask(dsi.crtc_id) == 0u &&
			      dijun_dpu_get_cross_crtc_active_mask(dp.crtc_id) == 0u,
			      "T9c-3: stale ghost_job ioctl_rc==0 after power_off does NOT resurrect ghost slot");

			(void)dijun_vdi_phaseb_complete_job(&dsi, &ghost_job, 0);
			(void)dijun_vdi_phaseb_complete_job(&dsi, &ghost_job, 1);
			Check(dsi.active_rch_mask == 0u && dsi.phase_b_active == 0 &&
			      dsi.phase_b_need_sync_restore == 0,
			      "T9c-3: stale complete_job after power_off does NOT pollute active_rch_mask or phase_b_active");
		}

		/* ---- T9d (R4 P1-2 ③): 4-thread same-CRTC-0 Commit + PhaseB(unlocked) + power_off + WB1 + DP-1 TSan ---- */
		{
			Check(dijun_vdi_power_on(&dsi) == 0, "T9d: power_on DSI for 4-thread TSan");
			dsi.phase_b_fused = 0;
			dsi.phase_b_thrash_level = 0u;
			g_mock.rch_collision_einvals = 0u;
			g_mock.rch_cap_einvals = 0u;
			g_mock.zpos_einvals = 0u;
			g_mock.zero_blob_einvals = 0u;
			g_mock.stale_mode_blob_einvals = 0u;
			g_mock.mode_without_modeset_einvals = 0u;

			std::mutex dsi_mu;
			uint64_t dsi_gen = 0ull;
			std::atomic<int> d_pb{0}, d_fg{0}, d_pwr{0}, d_wb{0}, d_dp{0}, d_mode_race{0}, d_errs{0};

			std::thread t_pb4([&]() {
				struct dijun_vdi_phaseb_env lenv = env;
				for (int k = 0; k < 40; ++k) {
					struct dijun_vdi_phaseb_job ljob;
					uint64_t snap_gen = 0ull;
					int act = DIJUN_PHASEB_ACTION_NONE;
					{
						std::lock_guard<std::mutex> lk(dsi_mu);
						if (dsi.powered_on && dsi.power_mode == DPU_POWER_MODE_ON) {
							dsi.phase_b_fused = 0;
							dsi.phase_b_thrash_level = 0u;
							if (dsi.phase_b_need_sync_restore) {
								(void)dijun_vdi_phaseb_restore_normal(&dsi, 1, "t9d-restore");
								dsi_gen++;
							}
							mock_advance_now_ms(4000);
							lenv.bl_readable = dsi.phase_b_active ? 0 : 1;
							std::memset(&ljob, 0, sizeof(ljob));
							act = dijun_vdi_phaseb_prepare_job(&dsi, &lenv, 0, 0, &ljob);
							snap_gen = dsi_gen;
						}
					}
					if (act != DIJUN_PHASEB_ACTION_NONE) {
						/* Unlocked async execute overlapping with t_fg4 Commit & power_off on CRTC-0! */
						dijun_vdi_phaseb_execute_job(&ljob);
						{
							std::lock_guard<std::mutex> lk(dsi_mu);
							(void)dijun_vdi_phaseb_complete_job(&dsi, &ljob,
							                                    (snap_gen == dsi_gen) ? 1 : 0);
						}
						d_pb.fetch_add(1);
					}
					std::this_thread::yield();
				}
			});

			std::thread t_fg4([&]() {
				int fd_c = MakeTinyMemfd(16384u);
				struct dijun_vdi_client_buffer dcb{fd_c, 1440, 3200, 1440 * 4, 12};
				for (int k = 0; k < 60; ++k) {
					{
						std::lock_guard<std::mutex> lk(dsi_mu);
						if (k % 10 == 5) {
							int r0 = dijun_vdi_power_off(&dsi);
							dsi_gen++;
							int r1 = dijun_vdi_power_on(&dsi);
							dsi_gen++;
							if (r0 == 0 && r1 == 0)
								d_pwr.fetch_add(1);
							else if (r0 != -EBUSY && r1 != -EBUSY)
								d_errs.fetch_add(1);
						} else {
							int32_t lpf = -1, lrf = -1;
							int rc = dijun_vdi_commit_client_rch_fences(&dsi, &dcb, -1, 0ull,
							                                            -1, &lpf, &lrf);
							dsi_gen++;
							if (lpf >= 0) close(lpf);
							if (lrf >= 0) close(lrf);
							if (rc == 0)
								d_fg.fetch_add(1);
							else if (rc == -EINVAL)
								/* Intentionally un-drained PhaseB mode-blob race; cross-checked post-join */
								d_mode_race.fetch_add(1);
							else if (rc != -EBUSY)
								d_errs.fetch_add(1);
						}
					}
					std::this_thread::yield();
				}
				close(fd_c);
			});

			std::thread t_wb4([&]() {
				struct dijun_vdi_layer_commit llc = wb_lc;
				for (int k = 0; k < 50; ++k) {
					llc.assigned_rch_id = (k % 3 == 0) ? DIJUN_RCH_V_0 : -1;
					int32_t of = -1;
					int rc = dijun_vdi_wb_commit_offline(&wb, &wb_owner, &llc, 1u, 0u, &wb_out, 0ull, &of);
					if (of >= 0) close(of);
					if (rc == 0)
						d_wb.fetch_add(1);
					else if (rc != -EBUSY)
						d_errs.fetch_add(1);
				}
			});

			std::thread t_dp4([&]() {
				int fd_d = MakeTinyMemfd(16384u);
				struct dijun_vdi_client_buffer dcb{fd_d, static_cast<int32_t>(dp.fb_width),
				                                   static_cast<int32_t>(dp.fb_height),
				                                   static_cast<int32_t>(dp.fb_width * 4u), 12};
				for (int k = 0; k < 50; ++k) {
					int32_t lpf = -1, lrf = -1;
					int rc = dijun_vdi_commit_client_rch_fences(&dp, &dcb, -1, 0ull, -1, &lpf, &lrf);
					if (lpf >= 0) close(lpf);
					if (lrf >= 0) close(lrf);
					if (rc == 0)
						d_dp.fetch_add(1);
					else if (rc != -EBUSY)
						d_errs.fetch_add(1);
				}
				close(fd_d);
			});

			t_pb4.join();
			t_fg4.join();
			t_wb4.join();
			t_dp4.join();

			const bool t9d_ok = (d_errs.load() == 0 &&
			      d_mode_race.load() == static_cast<int>(g_mock.mode_without_modeset_einvals) &&
			      d_pb.load() >= 10 && d_fg.load() >= 20 &&
			      d_pwr.load() >= 2 && d_wb.load() >= 20 && d_dp.load() >= 20 &&
			      g_mock.rch_collision_einvals == 0u &&
			      g_mock.rch_cap_einvals == 0u &&
			      g_mock.zpos_einvals == 0u &&
			      g_mock.zero_blob_einvals == 0u &&
			      g_mock.stale_mode_blob_einvals == 0u &&
			      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u);
			if (!t9d_ok) {
				std::printf("  T9d_DIAG errs=%d mode_race=%d/%u pb=%d fg=%d pwr=%d wb=%d dp=%d coll=%u cap=%u zpos=%u pend=0x%x\n",
				            d_errs.load(), d_mode_race.load(), g_mock.mode_without_modeset_einvals,
				            d_pb.load(), d_fg.load(), d_pwr.load(), d_wb.load(), d_dp.load(),
				            g_mock.rch_collision_einvals, g_mock.rch_cap_einvals, g_mock.zpos_einvals,
				            static_cast<unsigned>(dijun_dpu_get_cross_crtc_pending_mask(0u)));
			}
			Check(t9d_ok,
			      "T9d: 4-thread same-CRTC-0 PhaseB+Commit+power_off + WB1 + DP-1 TSan 0-race & 0-leak passed");
		}

		close(fd_in); close(fd_out);
		dijun_vdi_wb_release_session(&wb, &wb_owner);
		dijun_vdi_wb_fini(&wb, dsi.fd);
		dijun_vdi_detach_external(&dp);
		dijun_vdi_fini(&dsi);
		Check(CountOpenFds() == fd_base, "T9: fd_delta == 0");
	}

	/* ---- T10 (Extra): dijun_vdi_detach_external hot-unplug slot cleanup even on power_off failure ---- */
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		const int fd_base = CountOpenFds();

		struct dijun_vdi dsi;
		std::memset(&dsi, 0, sizeof(dsi));
		Check(dijun_vdi_init(&dsi) == 0 && dijun_vdi_power_on(&dsi) == 0, "T10: init DSI");
		mock_emit_dp_uevent(1);
		uint32_t ext_conn = 0u, ext_type = 0u, ext_modes = 0u;
		int ext_connected = 0;
		Check(dijun_vdi_probe_external_connector(dsi.fd, &ext_conn, &ext_type, &ext_connected, &ext_modes) == 0 &&
		      ext_conn != 0u, "T10: probe DP-1");
		struct dijun_vdi dp;
		std::memset(&dp, 0, sizeof(dp));
		Check(dijun_vdi_init_external(&dp, &dsi, ext_conn) == 0 && dijun_vdi_power_on(&dp) == 0,
		      "T10: init & power_on DP-1");

		int fd_dp = MakeTinyMemfd(16384u);
		struct dijun_vdi_client_buffer dp_cb{fd_dp, static_cast<int32_t>(dp.fb_width),
		                                     static_cast<int32_t>(dp.fb_height),
		                                     static_cast<int32_t>(dp.fb_width * 4u), 12};
		int32_t pf = -1, rf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&dp, &dp_cb, -1, 0ull, DIJUN_RCH_G_1, &pf, &rf) == 0,
		      "T10: DP-1 occupies Pair 1 (RCH 2)");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);
		Check(dijun_dpu_get_cross_crtc_active_mask(dsi.crtc_id) == (1u << DIJUN_RCH_G_1),
		      "T10: cross-CRTC registry tracks DP-1 RCH 2 before hot-unplug");

		/* Simulate USB-C hot-unplug causing power_off atomic ioctl to fail inside detach_external */
		g_mock.atomic_fail_from = 1;
		dijun_vdi_detach_external(&dp);
		g_mock.atomic_fail_from = 0;
		/* Physical DP hot-unplug tears down CRTC-1 in kernel hardware as well */
		g_mock.crtc_active_state[1] = 0u;
		g_mock.active_crtc_rch_mask[1] = 0u;
		Check(dijun_dpu_get_cross_crtc_active_mask(dsi.crtc_id) == 0u &&
		      dijun_dpu_get_cross_crtc_pending_mask(0u) == 0u,
		      "T10: detach_external cleared DP-1 cross-CRTC slot even when power_off ioctl failed");

		/* DSI can immediately reclaim Pair 1 (RCH 2) cleanly! */
		int fd_d = MakeTinyMemfd(16384u);
		struct dijun_vdi_client_buffer dsi_cb{fd_d, 1440, 3200, 1440 * 4, 12};
		pf = -1; rf = -1;
		Check(dijun_vdi_commit_client_rch_fences(&dsi, &dsi_cb, -1, 0ull, DIJUN_RCH_G_1, &pf, &rf) == 0,
		      "T10: DSI immediately claims freed Pair 1 (RCH 2) after DP-1 hot-unplug detach");
		if (pf >= 0) close(pf);
		if (rf >= 0) close(rf);

		close(fd_dp); close(fd_d);
		dijun_vdi_fini(&dsi);
		Check(CountOpenFds() == fd_base, "T10: fd_delta == 0");
	}
}

} // namespace

int main()
{
	const int fd_start = CountOpenFds();

	TestComputePlaneSramExhaustive();
	TestPickerPairAvoidanceMatrix();
	TestAllThreeCommitPathsDirect();
	TestComposerVdiEndToEndScenes();
	TestConcurrentTsanStress();
	TestR3ClosureSuites();

	const int fd_end = CountOpenFds();
	std::printf("TEST_P03_DPU_SRAM_PAIR_ISOLATION checks=%d fails=%d fd_start=%d fd_end=%d\n",
	            g_checks.load(), g_fails.load(), fd_start, fd_end);
	return (g_fails.load() == 0) ? 0 : 1;
}
