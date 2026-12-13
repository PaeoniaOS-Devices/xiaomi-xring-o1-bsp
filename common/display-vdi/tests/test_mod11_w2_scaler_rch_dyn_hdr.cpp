/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod11_w2_scaler_rch_dyn_hdr.cpp - MOD11-W2 (#11.5 Display + VPU + CB1) 3-Mode Verification Suite
 * Covers:
 *   T1: DPU 2D Scaler U3.15 (<<15, *32768) exact step formula & 18-bit clamping [1, 0x3FFFF]:
 *       4x == 0x20000, 2.67x (3840->1440) == 0x15555, 1x == 0x8000, 0.5x == 0x4000,
 *       extreme >8x clamped to 0x3FFFF, zero/negative invalid input rejection,
 *       stripe_init_phase == crop_width_out_phase == crop_height_out_phase == 0.
 *   T2: Lanczos3 Q10 (1.0 == 1024) 129-phase symmetric 6-tap kernel invariants:
 *       - k0_5[i] + k1_4[i] + k2_3[i] + k2_3[128-i] + k1_4[128-i] + k0_5[128-i] == 1024 for all i=0..128
 *       - Signed bit-width compliance: 0_5 in [-512,511] (10-bit 2's comp), 1_4 in [-1024,1023] (11-bit),
 *         2_3 in [0,2047] (11-bit unsigned) -> simulated dpu_hw_pre_scaler_ops.c register mask/unpack == 1024
 *       - Adaptive band-limited lowpass anti-aliasing kernel switch on downscale (ratio > 1.0) vs upscale
 *   T3: RCH_V_0 >3000px hardware limit guard:
 *       - scale_in_w=3840 (4K) REJECTED on RCH_V_0, ALLOWED on RCH_V_1/2/3
 *       - Unscaled or <=3000px allowed on RCH_V_0; RCH picker prioritizes RCH_V_1/2 for 3840x2160 video
 *   T4: End-to-end 3-layer SpatialDap Vision Profile 5 (IPT-PQ-C2) & Profile 7 FEL hard guard:
 *       - Synthesizes real CRC32-valid NAL_UNSPEC62 RPU bitstreams for P5 / P7 FEL / P7 MEL / P8.1 / P8.4
 *       - Verifies CB1 classify_route + pipeline_ingest_rpu (P5 & P7 FEL -> CB1_GPU_RESHAPE + ESSL 3.10 shader)
 *       - Verifies VPU OMX dijun_vpu_omx_classify_rpu_route matches 100%
 *       - Verifies Composer SetLayerBuffer DMTA v4 tail inspection:
 *           * Profile 5 (via DMTA_KEY_DYN_HDR_ROUTE or direct DMTA_KEY_DYN_HDR_RPU) -> GPU reshape, NEVER DPU direct!
 *           * Profile 7 FEL -> GPU reshape, NEVER DPU direct!
 *           * Profile 8.1 / 8.4 / 7 MEL -> allowed on single-layer DMTA direct scanout
 *           * Malformed/truncated RPU -> Fail-Closed GPU fallback
 *       - Strict fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

extern "C" {
size_t mod11_w2_build_valid_rpu_nal62(int profile_code, uint8_t *out_buf, size_t out_cap);
int mod11_w2_verify_cb1_routes(const uint8_t *p5, size_t p5_len,
                               const uint8_t *p7f, size_t p7f_len,
                               const uint8_t *p7m, size_t p7m_len,
                               const uint8_t *p81, size_t p81_len,
                               const uint8_t *p84, size_t p84_len);
uint32_t dijun_vpu_omx_classify_rpu_route(const uint8_t *nal_buf,
                                          uint32_t nal_len,
                                          uint32_t *out_profile);
}

using namespace OHOS::HDI::Display::Composer;

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *what)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (!cond) {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL: %s\n", what);
	}
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (!d) return -1;
	int dfd = dirfd(d);
	int n = 0;
	struct dirent *de;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] == '.') continue;
		if (std::atoi(de->d_name) == dfd) continue;
		n++;
	}
	closedir(d);
	return n;
}

/* Simulates kernel dpu_hw_pre_scaler_ops.c register masking + sign-extension */
int32_t SimKernelUnpackSigned(int16_t v, unsigned bits)
{
	const uint32_t mask = (1u << bits) - 1u;
	const uint32_t sign_bit = 1u << (bits - 1u);
	uint32_t raw = static_cast<uint32_t>(static_cast<int32_t>(v)) & mask;
	if (raw & sign_bit) {
		return static_cast<int32_t>(raw | ~mask);
	}
	return static_cast<int32_t>(raw);
}

void VerifyKernel129(const struct dijun_dpu_2d_scaler_lanczos3_kernel &k,
                     const char *label, bool is_downscale)
{
	for (int i = 0; i <= 128; ++i) {
		int16_t t0 = k.lanczos3_kernel_0_5[i];
		int16_t t1 = k.lanczos3_kernel_1_4[i];
		uint16_t t2 = k.lanczos3_kernel_2_3[i];
		uint16_t t3 = k.lanczos3_kernel_2_3[128 - i];
		int16_t t4 = k.lanczos3_kernel_1_4[128 - i];
		int16_t t5 = k.lanczos3_kernel_0_5[128 - i];

		if (t0 < -512 || t0 > 511 || t5 < -512 || t5 > 511 ||
		    t1 < -1024 || t1 > 1023 || t4 < -1024 || t4 > 1023 ||
		    t2 > 2047 || t3 > 2047) {
			std::fprintf(stderr, "FAIL %s phase %d bitwidth overflow: %d %d %u %u %d %d\n",
				label, i, t0, t1, t2, t3, t4, t5);
			check(false, label);
			return;
		}
		int32_t sum = static_cast<int32_t>(t0) + t1 + static_cast<int32_t>(t2) +
			static_cast<int32_t>(t3) + t4 + t5;
		int32_t hw_sum = SimKernelUnpackSigned(t0, 10u) + SimKernelUnpackSigned(t1, 11u) +
			static_cast<int32_t>(t2 & 0x7FFu) + static_cast<int32_t>(t3 & 0x7FFu) +
			SimKernelUnpackSigned(t4, 11u) + SimKernelUnpackSigned(t5, 10u);
		if (sum != 1024 || hw_sum != 1024) {
			std::fprintf(stderr, "FAIL %s phase %d sum=%d hw_sum=%d (expected 1024)\n",
				label, i, sum, hw_sum);
			check(false, label);
			return;
		}
	}
	if (is_downscale) {
		/* Band-limited anti-aliasing downscale kernel spreads weight across neighbors at phase 0 */
		check(k.lanczos3_kernel_2_3[0] > 0u && k.lanczos3_kernel_2_3[0] < 1024u, label);
	} else {
		/* Interpolating Lanczos3 upscale/unity kernel has exact Kronecker delta at phase 0 */
		check(k.lanczos3_kernel_2_3[0] == 1024u, label);
		check(k.lanczos3_kernel_0_5[0] == 0 && k.lanczos3_kernel_1_4[0] == 0 &&
		      k.lanczos3_kernel_2_3[128] == 0 && k.lanczos3_kernel_1_4[128] == 0 &&
		      k.lanczos3_kernel_0_5[128] == 0, label);
	}
}

std::vector<uint8_t> BuildValidRpuNal62(int prof_code)
{
	std::vector<uint8_t> out(2048u, 0u);
	size_t n = mod11_w2_build_valid_rpu_nal62(prof_code, out.data(), out.size());
	out.resize(n);
	return out;
}

void WriteDmtaTailPage(int fd, size_t totalBytes,
	const std::vector<uint8_t> *rpuBytes,
	bool writeRouteKey, uint32_t routeProf, uint32_t routeVal)
{
	void *mp = ::mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		static_cast<off_t>(totalBytes - 4096u));
	if (mp == MAP_FAILED) return;
	std::memset(mp, 0, 4096u);
	auto *u32 = static_cast<uint32_t *>(mp);
	u32[0] = 0x444D5441u; /* DMTA */
	u32[1] = 4u;
	u32[2] = 0u;
	u32[3] = 2u; /* even seq */

	uint32_t *ents = u32 + 8u;
	uint8_t *arena = static_cast<uint8_t *>(mp) + 32u + 32u * 12u;
	uint32_t cnt = 0u;
	uint32_t used = 0u;

	auto addEntry = [&](uint32_t key, const void *val, uint16_t len) {
		ents[cnt * 3u + 0u] = key;
		ents[cnt * 3u + 1u] = (static_cast<uint32_t>(len) << 16u) | used;
		ents[cnt * 3u + 2u] = 1u;
		std::memcpy(arena + used, val, len);
		used += len;
		cnt++;
	};

	uint32_t cs_info[4] = { 4u, 4u, 4u, 2u }; /* BT.2020 PQ limited */
	addEntry(1u, cs_info, sizeof(cs_info));
	uint32_t hdr_t = 3u;
	addEntry(3u, &hdr_t, sizeof(hdr_t));
	if (writeRouteKey) {
		uint32_t rec[2] = { routeProf, routeVal };
		addEntry(0x444F5652u, rec, sizeof(rec));
	}
	if (rpuBytes && !rpuBytes->empty()) {
		addEntry(6u, rpuBytes->data(), static_cast<uint16_t>(rpuBytes->size()));
	}

	u32[4] = cnt;
	u32[5] = used;
	(void)::munmap(mp, 4096u);
}

struct MemfdBh {
	BufferHandle *p = nullptr;
	int fd = -1;
	size_t totalSz = 0;

	MemfdBh(int32_t w, int32_t h, int32_t stride, int32_t fmt)
	{
		size_t pix = static_cast<size_t>(stride) * static_cast<size_t>(h) * 3u / 2u;
		totalSz = ((pix + 4095u) & ~4095u) + 4096u;
		fd = memfd_create("mod11_w2_dyn_hdr", MFD_CLOEXEC);
		if (fd >= 0) {
			(void)ftruncate(fd, static_cast<off_t>(totalSz));
		}
		p = static_cast<BufferHandle *>(std::calloc(1, sizeof(BufferHandle) + 4u * sizeof(int32_t)));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->size = static_cast<int32_t>(totalSz);
		p->format = fmt;
		p->reserveInts = 4;
		p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
	}
	~MemfdBh()
	{
		if (fd >= 0) close(fd);
		std::free(p);
	}
};

void DummyHotplug(uint32_t, bool, void *) {}

} // namespace

int main()
{
	int fd0 = CountOpenFds();

	/* ---------- T1: U3.15 Step & Zero Phase & 18-bit Clamping ---------- */
	struct dijun_dpu_2d_scaler_cfg sc{};
	check(dijun_dpu_build_2d_scaler_cfg(0, 1080, 1440, 1080, &sc) != 0, "reject 0 input width");
	check(dijun_dpu_build_2d_scaler_cfg(1920, 1080, 0, 1080, &sc) != 0, "reject 0 dst width");
	check(dijun_dpu_build_2d_scaler_cfg(1920, 1080, 1440, 1080, nullptr) != 0, "reject null out");

	/* 4x downscale: 3840 -> 960 => step = 4 * 32768 = 131072 = 0x20000 (fits 18-bit!) */
	check(dijun_dpu_build_2d_scaler_cfg(3840, 2160, 960, 540, &sc) == 0, "4x downscale succeeds");
	check(sc.x_step == 0x20000u && sc.y_step == 0x20000u, "4x U3.15 step == 0x20000");
	check(sc.stripe_init_phase == 0u && sc.crop_width_out_phase == 0u && sc.crop_height_out_phase == 0u,
	      "phases locked to 0 on 4x downscale");
	VerifyKernel129(sc.lanczos3_kernel, "4x_downscale_lanczos3", true);

	/* 2.67x downscale: 3840 -> 1440 => round(3840 * 32768 / 1440) = 87381 = 0x15555 */
	check(dijun_dpu_build_2d_scaler_cfg(3840, 2160, 1440, 810, &sc) == 0, "2.67x downscale succeeds");
	check(sc.x_step == 0x15555u && sc.y_step == 0x15555u, "2.67x U3.15 step == 0x15555");
	VerifyKernel129(sc.lanczos3_kernel, "2.67x_downscale_lanczos3", true);

	/* 1x unity: 1080 -> 1080 => 32768 = 0x8000 */
	struct dijun_dpu_2d_scaler_cfg sc_up{};
	check(dijun_dpu_build_2d_scaler_cfg(1080, 1080, 1080, 1080, &sc_up) == 0, "1x unity succeeds");
	check(sc_up.x_step == 0x8000u && sc_up.y_step == 0x8000u, "1x U3.15 step == 0x8000");
	VerifyKernel129(sc_up.lanczos3_kernel, "1x_unity_lanczos3", false);

	/* 0.5x upscale: 720 -> 1440 => 16384 = 0x4000 */
	check(dijun_dpu_build_2d_scaler_cfg(720, 480, 1440, 960, &sc_up) == 0, "0.5x upscale succeeds");
	check(sc_up.x_step == 0x4000u && sc_up.y_step == 0x4000u, "0.5x U3.15 step == 0x4000");
	VerifyKernel129(sc_up.lanczos3_kernel, "0.5x_upscale_lanczos3", false);

	/* Verify downscale adaptive lowpass differs from sharp upscale kernel at phase 64 (half-pixel) */
	check(sc.lanczos3_kernel.lanczos3_kernel_2_3[64] != sc_up.lanczos3_kernel.lanczos3_kernel_2_3[64],
	      "downscale switches to band-limited anti-aliasing lowpass kernel vs upscale");

	/* Extreme >8x downscale: clamped strictly to 18-bit max 0x3FFFF (no register truncation wrap!) */
	struct dijun_dpu_2d_scaler_cfg sc_ext{};
	check(dijun_dpu_build_2d_scaler_cfg(4096, 2160, 256, 128, &sc_ext) == 0, "extreme >8x clamped cleanly");
	check(sc_ext.x_step == 0x3FFFFu && sc_ext.y_step == 0x3FFFFu, ">8x U3.15 clamped to 0x3FFFF");
	VerifyKernel129(sc_ext.lanczos3_kernel, "extreme_8x_lanczos3", true);
	std::printf("[PASS] T1+T2 DPU 2D Scaler U3.15 steps + 129-phase Q10 Lanczos3/lowpass == 1024 verified\n");

	/* ---------- T3: RCH_V_0 >3000px Hardware Limit Guard & RCH_V_1/2 Priority Picker ---------- */
	check(dijun_dpu_rch_allows_layer(DIJUN_RCH_V_0, 1, 0, 3840, 2160, 1440, 810) == 0,
	      "RCH_V_0 rejects scale_in_w=3840 (>3000px hardware cap)");
	check(dijun_dpu_rch_allows_layer(DIJUN_RCH_V_1, 1, 0, 3840, 2160, 1440, 810) == 1,
	      "RCH_V_1 accepts scale_in_w=3840");
	check(dijun_dpu_rch_allows_layer(DIJUN_RCH_V_2, 1, 0, 3840, 2160, 1440, 810) == 1,
	      "RCH_V_2 accepts scale_in_w=3840");
	check(dijun_dpu_rch_allows_layer(DIJUN_RCH_V_0, 1, 0, 3000, 1688, 1440, 810) == 1,
	      "RCH_V_0 accepts scale_in_w==3000 exact boundary");
	check(dijun_dpu_rch_allows_layer(DIJUN_RCH_V_0, 1, 0, 3840, 2160, 3840, 2160) == 1,
	      "RCH_V_0 accepts unscaled 1:1 3840x2160");

	uint16_t free_v = DIJUN_DPU_VIDEO_RCH_MASK;
	uint16_t free_g = 0x275u;
	int32_t pick1 = dijun_dpu_pick_rch_from_pool(1, 1, 0, 3840, 2160, 1440, 810, &free_v, &free_g);
	int32_t pick2 = dijun_dpu_pick_rch_from_pool(1, 1, 0, 3840, 2160, 1440, 810, &free_v, &free_g);
	check(pick1 == static_cast<int32_t>(DIJUN_RCH_V_1) && pick2 == static_cast<int32_t>(DIJUN_RCH_V_2),
	      "4K scaled video layers prioritized to RCH_V_1 (3) and RCH_V_2 (7), bypassing RCH_V_0 (1)");
	std::printf("[PASS] T3 RCH_V_0 >3000px hardware limit guard verified\n");

	/* ---------- T4: 3-Layer SpatialDap Vision Profile 5 (IPT-PQ-C2) & Profile 7 FEL Hard Guard ---------- */
	std::vector<uint8_t> rpu_p5   = BuildValidRpuNal62(5);
	std::vector<uint8_t> rpu_p7f  = BuildValidRpuNal62(71);
	std::vector<uint8_t> rpu_p7m  = BuildValidRpuNal62(70);
	std::vector<uint8_t> rpu_p81  = BuildValidRpuNal62(81);
	std::vector<uint8_t> rpu_p84  = BuildValidRpuNal62(84);
	check(!rpu_p5.empty() && !rpu_p7f.empty() && !rpu_p7m.empty() && !rpu_p81.empty() && !rpu_p84.empty(),
	      "synthesized all 5 SpatialDap Vision NAL_UNSPEC62 RPU test bitstreams");

	/* 4a. CB1 Library Route Classifier & Production Pipeline Context */
	check(mod11_w2_verify_cb1_routes(
		rpu_p5.data(), rpu_p5.size(),
		rpu_p7f.data(), rpu_p7f.size(),
		rpu_p7m.data(), rpu_p7m.size(),
		rpu_p81.data(), rpu_p81.size(),
		rpu_p84.data(), rpu_p84.size()) == 0,
		"CB1 route classifier & Mali-G925 ESSL 3.10 pipeline context for P5/P7 FEL/P7 MEL/P8.1/P8.4");

	/* 4b. VPU OMX Zero-Dependency Classifier matches CB1 100% + Fail-Closed on bad RPU */
	uint32_t omx_prof = 0;
	check(dijun_vpu_omx_classify_rpu_route(rpu_p5.data(), static_cast<uint32_t>(rpu_p5.size()), &omx_prof) == 2u && omx_prof == 5u,
	      "VPU OMX routes Profile 5 -> GPU reshape (2)");
	check(dijun_vpu_omx_classify_rpu_route(rpu_p7f.data(), static_cast<uint32_t>(rpu_p7f.size()), &omx_prof) == 2u && omx_prof == 71u,
	      "VPU OMX routes Profile 7 FEL -> GPU reshape (2)");
	check(dijun_vpu_omx_classify_rpu_route(rpu_p7m.data(), static_cast<uint32_t>(rpu_p7m.size()), &omx_prof) == 1u && omx_prof == 70u,
	      "VPU OMX allows Profile 7 MEL -> DMTA_DIRECT (1)");
	check(dijun_vpu_omx_classify_rpu_route(rpu_p81.data(), static_cast<uint32_t>(rpu_p81.size()), &omx_prof) == 1u && omx_prof == 81u,
	      "VPU OMX allows Profile 8.1 -> DMTA_DIRECT (1)");
	check(dijun_vpu_omx_classify_rpu_route(rpu_p84.data(), static_cast<uint32_t>(rpu_p84.size()), &omx_prof) == 1u && omx_prof == 84u,
	      "VPU OMX allows Profile 8.4 -> DMTA_DIRECT (1)");
	const uint8_t junk[12] = { 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8 };
	check(dijun_vpu_omx_classify_rpu_route(junk, sizeof(junk), &omx_prof) == 2u && omx_prof == 0u,
	      "VPU OMX fail-closed on malformed RPU -> GPU fallback (2)");

	/* 4c. Composer VDI PrepareDisplayLayers end-to-end routing assertion */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.backlight_hw = 2400u;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.vblank_auto_emit = 1;

	check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "RegHotPlugCallback");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "POWER_STATUS_ON");
	/* Measure steady-state FD baseline after singleton Composer VDI init */
	fd0 = CountOpenFds();

	auto testComposerDynHdrLayer = [&](const std::vector<uint8_t> *rpu, bool withRouteKey,
		uint32_t routeProf, uint32_t routeVal, bool expectClientGpu, const char *tag) {
		MemfdBh bh(3840, 2160, 7680, 35); /* 4K P010 */
		WriteDmtaTailPage(bh.fd, bh.totalSz, rpu, withRouteKey, routeProf, routeVal);
		uint32_t lid = 0u;
		V1_0::LayerInfo li{};
		li.width = 3840;
		li.height = 2160;
		li.type = V1_0::LAYER_TYPE_GRAPHIC;
		li.bpp = 16;
		li.pixFormat = static_cast<V1_0::PixelFormat>(35);
		check(CreateLayer(0u, li, lid) == 0, tag);
		IRect crop{0, 0, 3840, 2160};
		IRect dst{0, 0, 1440, 810};
		check(SetLayerCrop(0u, lid, crop) == 0, tag);
		check(SetLayerRegion(0u, lid, dst) == 0, tag);
		check(SetLayerZorder(0u, lid, 1u) == 0, tag);
		check(SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE) == 0, tag);
		check(SetLayerBuffer(0u, lid, *bh.p, -1) == 0, tag);

		bool needFlush = false;
		check(PrepareDisplayLayers(0u, needFlush) == 0, tag);
		std::vector<uint32_t> chgL;
		std::vector<int32_t> chgT;
		check(GetDisplayCompChange(0u, chgL, chgT) == 0, tag);
		bool fellBackToClient = false;
		for (size_t i = 0; i < chgL.size(); ++i) {
			if (chgL[i] == lid && chgT[i] == V1_0::COMPOSITION_CLIENT) {
				fellBackToClient = true;
			}
		}
		if (expectClientGpu) {
			check(fellBackToClient, tag);
		} else {
			check(!fellBackToClient, tag);
		}
		check(DestroyLayer(0u, lid) == 0, tag);
	};

	/* Profile 5 via DMTA_KEY_DYN_HDR_ROUTE -> MUST force COMPOSITION_CLIENT (CB1 GPU reshape) */
	testComposerDynHdrLayer(nullptr, true, 5u, 2u, true, "Composer blocks Profile 5 (via DOVR) from DPU direct");
	/* Profile 5 sneak-in via raw DMTA_KEY_DYN_HDR_RPU ONLY -> MUST still force COMPOSITION_CLIENT! */
	testComposerDynHdrLayer(&rpu_p5, false, 0u, 0u, true, "Composer blocks Profile 5 sneak-in (raw RPU) from DPU direct");
	/* Profile 7 FEL sneak-in via raw DMTA_KEY_DYN_HDR_RPU ONLY -> MUST force COMPOSITION_CLIENT! */
	testComposerDynHdrLayer(&rpu_p7f, false, 0u, 0u, true, "Composer blocks Profile 7 FEL sneak-in from DPU direct");
	/* Profile 8.1 single-layer HDR10 cross-compat -> ALLOWED on DPU RCH_V_1/2 direct scanout! */
	testComposerDynHdrLayer(&rpu_p81, true, 81u, 1u, false, "Composer allows 4K Profile 8.1 on DPU RCH_V_1/2 direct scanout");
	/* Profile 8.4 HLG cross-compat -> ALLOWED on DPU direct scanout! */
	testComposerDynHdrLayer(&rpu_p84, true, 84u, 1u, false, "Composer allows 4K Profile 8.4 on DPU direct scanout");
	/* Malformed/truncated NAL_UNSPEC62 + 0x19 RPU -> Fail-Closed COMPOSITION_CLIENT */
	std::vector<uint8_t> badRpu = { 0x00, 0x00, 0x01, 0x7C, 0x01, 0x19, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00 };
	testComposerDynHdrLayer(&badRpu, false, 0u, 0u, true, "Composer fail-closed on malformed 0x19 RPU");
	/* Truncated NAL_UNSPEC62 without 0x19 -> Fail-Closed COMPOSITION_CLIENT */
	std::vector<uint8_t> truncNal62 = { 0x00, 0x00, 0x00, 0x01, 0x7C, 0x01, 0xAA, 0xBB };
	testComposerDynHdrLayer(&truncNal62, false, 0u, 0u, true, "Composer fail-closed on truncated NAL62 RPU");
	/* Explicit SDR ColorSpace meta + authoritative DOVR(P5, 2) MUST STILL force GPU reshape! */
	{
		MemfdBh bh(3840, 2160, 7680, 35);
		WriteDmtaTailPage(bh.fd, bh.totalSz, nullptr, true, 5u, 2u);
		uint32_t lid = 0u;
		V1_0::LayerInfo li{};
		li.width = 3840; li.height = 2160; li.type = V1_0::LAYER_TYPE_GRAPHIC;
		li.bpp = 16; li.pixFormat = static_cast<V1_0::PixelFormat>(35);
		check(CreateLayer(0u, li, lid) == 0, "explicitColorMeta+DOVR(P5) CreateLayer");
		std::vector<int8_t> csSdr = {0};
		check(SetLayerPerFrameParameter(0u, lid, "ColorSpace", csSdr) == 0, "explicitColorMeta+DOVR(P5) ColorSpace=0");
		IRect crop{0, 0, 3840, 2160}, dst{0, 0, 1440, 810};
		check(SetLayerCrop(0u, lid, crop) == 0 && SetLayerRegion(0u, lid, dst) == 0, "explicitColorMeta+DOVR(P5) rect");
		check(SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE) == 0, "explicitColorMeta+DOVR(P5) DEVICE");
		check(SetLayerBuffer(0u, lid, *bh.p, -1) == 0, "explicitColorMeta+DOVR(P5) SetLayerBuffer");
		bool nf = false;
		check(PrepareDisplayLayers(0u, nf) == 0, "explicitColorMeta+DOVR(P5) Prepare");
		std::vector<uint32_t> chgL; std::vector<int32_t> chgT;
		check(GetDisplayCompChange(0u, chgL, chgT) == 0, "explicitColorMeta+DOVR(P5) GetCompChange");
		bool forcedClient = false;
		for (size_t i = 0; i < chgL.size(); ++i)
			if (chgL[i] == lid && chgT[i] == V1_0::COMPOSITION_CLIENT) forcedClient = true;
		check(forcedClient, "authoritative DOVR(P5) forces GPU reshape even if explicitColorMeta=1");
		check(DestroyLayer(0u, lid) == 0, "explicitColorMeta+DOVR(P5) Destroy");
	}

	/* Oversized (>2048B) Profile 5 RPU MUST still classify as GPU reshape (2) */
	{
		std::vector<uint8_t> bigP5 = rpu_p5;
		bigP5.resize(3072u, 0u);
		uint32_t bigProf = 0u;
		check(dijun_vpu_omx_classify_rpu_route(bigP5.data(), static_cast<uint32_t>(bigP5.size()), &bigProf) == 2u && bigProf == 5u,
		      "VPU OMX routes oversized (>2048B) Profile 5 RPU -> GPU reshape (2)");
	}

	/* Explicit ColorSpace meta (render_service normal path) + raw Profile 5 / Profile 7 FEL RPU
	 * WITHOUT DOVR MUST STILL force GPU reshape (closing BUG-4a Profile 5 leak-through)! */
	for (int tc = 0; tc < 2; ++tc) {
		const std::vector<uint8_t> &rawRpu = (tc == 0) ? rpu_p5 : rpu_p7f;
		const char *lbl = (tc == 0)
			? "explicitColorMeta=1 + raw Profile 5 RPU (no DOVR) forces GPU reshape"
			: "explicitColorMeta=1 + raw Profile 7 FEL RPU (no DOVR) forces GPU reshape";
		MemfdBh bh(3840, 2160, 7680, 35);
		WriteDmtaTailPage(bh.fd, bh.totalSz, &rawRpu, false, 0u, 0u);
		uint32_t lid = 0u;
		V1_0::LayerInfo li{};
		li.width = 3840; li.height = 2160; li.type = V1_0::LAYER_TYPE_GRAPHIC;
		li.bpp = 16; li.pixFormat = static_cast<V1_0::PixelFormat>(35);
		check(CreateLayer(0u, li, lid) == 0, lbl);
		std::vector<int8_t> csHdr = {3};
		check(SetLayerPerFrameParameter(0u, lid, "ColorSpace", csHdr) == 0, lbl);
		IRect crop{0, 0, 3840, 2160}, dst{0, 0, 1440, 810};
		check(SetLayerCrop(0u, lid, crop) == 0 && SetLayerRegion(0u, lid, dst) == 0, lbl);
		check(SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE) == 0, lbl);
		check(SetLayerBuffer(0u, lid, *bh.p, -1) == 0, lbl);
		bool nf = false;
		check(PrepareDisplayLayers(0u, nf) == 0, lbl);
		std::vector<uint32_t> chgL; std::vector<int32_t> chgT;
		check(GetDisplayCompChange(0u, chgL, chgT) == 0, lbl);
		bool forcedClient = false;
		for (size_t i = 0; i < chgL.size(); ++i)
			if (chgL[i] == lid && chgT[i] == V1_0::COMPOSITION_CLIENT) forcedClient = true;
		check(forcedClient, lbl);
		check(DestroyLayer(0u, lid) == 0, lbl);
	}

	std::printf("[PASS] T4 3-layer SpatialDap Vision Profile 5/7 FEL GPU routing & P8.1/8.4 DPU direct scanout verified\n");

	int fd1 = CountOpenFds();
	check(fd1 == fd0, "zero FD leak across MOD11-W2 suite");
	std::printf("SUMMARY suite=mod11_w2_scaler_rch_dyn_hdr checks=%d fails=%d fd_delta=%d status=%s\n",
		g_checks.load(), g_fails.load(), fd1 - fd0, g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
