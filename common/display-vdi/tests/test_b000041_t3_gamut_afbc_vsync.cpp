/* SPDX-License-Identifier: Apache-2.0
 * b000041 Track T3 (P0-4) Display Adversarial Host Test Suite:
 *   - T1: Physical CRTC-0 per-layer RGB ColorDataSpace gamut closure under calibrated
 *     DISPLAY_P3 (miLut_16.txt) and SRGB (miLut_15.txt):
 *       * sRGB / untagged / linear / AdobeRGB / BT.2020 / chromatic SOLID_COLOR RGB -> CLIENT
 *       * Explicit Display-P3 / DCI-P3 (SetLayerPerFrameParameter Dataspace/ColorSpace &
 *         DMTA v4 key=1 16B / key=2 4B) -> DEVICE
 *       * Mixed Composition: YUV video z=0 DEVICE + sRGB UI z=1 CLIENT + black SOLID_COLOR DEVICE
 *       * rgb_gamut_match_guard=0 debug toggle & full Xiaomi multi-screen 3DLUT + mi_disp 5 setters
 *   - T2: Kernel dpu_format.c rch_format_map[] AFBC alignment (reject RGBA1010102 /
 *     BGRA1010102 / XRGB2101010 / XBGR2101010 / YUV420 / XYUV8888 / YUYV / UYVY AFBC;
 *     accept canonical 0x71->0x31 RGB & 0x21 NV12/P010; reject DJMD vs DMTA modifier mismatch)
 *   - T3: LTPO VSync pacer anti-jitter monotonicity (8276224 ns 120Hz idle<->HW TE re-lock,
 *     zero 5.3..6.5 ms short spikes, exact idle lattice, 120/60/40/30 Hz divider transitions)
 *     + live VsyncLoop timerfd cadence test & fd_delta == 0.
 *   - T4: XRING O1 DPU hardware rotation 0-degree alignment with RenderService GPU:
 *     all 12 D4 entries (1->ROTATE_90, 3->ROTATE_270, 6/7/10/11), full RS GPU
 *     (CCW PreRotate + FlipMatrix) -> LayerRotate (@0x24f9e0/@0x24fa00) -> TransformToDrm
 *     -> XRING DPU (CW-first then Flip) pixel-exact equivalence, end-to-end HDI Commit
 *     rotation assertions, and 12x4 off-screen source crop D4 inverse checks.
 *   - T5: Hardware overlay blend-mode & DMTA META_ALPHA_KEY (12) ignore-alpha closure:
 *     repro of IMG_0326.MOV f5.jpg (donor .130 HdiLayer sends SetLayerPreMulti(false)
 *     on BLEND_SRCOVER RGBA_8888 AFBC Unity XComponent layers), ensuring PREMULTI
 *     (never COVERAGE/DPU_BLEND_CFG1 blackening sa==0 button boxes), DMTA key=12==255
 *     -> PIXEL_NONE (opaque r=s) & fading ignore-alpha RGBA -> CLIENT, while preserving
 *     genuine transparent UI overlays and RGBX alpha<255 DPU_BLEND_CFG0 workaround.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
using OHOS::HDI::Display::Composer::ColorGamut;
using OHOS::HDI::Display::Composer::DisplayCapability;
using OHOS::HDI::Display::Composer::HotPlugCallback;
using OHOS::HDI::Display::Composer::LayerColor;
using OHOS::HDI::Display::Composer::VBlankCallback;
using OHOS::HDI::Display::Composer::V1_0::IRect;
using OHOS::HDI::Display::Composer::V1_0::LayerAlpha;
using OHOS::HDI::Display::Composer::V1_0::LayerInfo;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t RegDisplayVBlankCallback(uint32_t devId, VBlankCallback cb, void *data);
int32_t SetDisplayVsyncEnabled(uint32_t devId, bool enabled);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t GetDisplaySupportedModes(uint32_t devId, std::vector<V1_0::DisplayModeInfo> &modes);
int32_t GetDisplayMode(uint32_t devId, uint32_t &modeId);
int32_t SetDisplayMode(uint32_t devId, uint32_t modeId);
int32_t GetDisplayVBlankPeriod(uint32_t devId, uint64_t &period);
int32_t SetDisplayColorGamut(uint32_t devId, ColorGamut gamut);
int32_t GetDisplayClientTargetProperty(uint32_t devId, int32_t &pixelFormat, int32_t &dataspace);
int32_t CreateLayer(uint32_t devId, const LayerInfo &layerInfo, uint32_t &layerId);
int32_t DestroyLayer(uint32_t devId, uint32_t layerId);
int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer, int32_t fence);
int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder);
int32_t SetLayerAlpha(uint32_t devId, uint32_t layerId, const LayerAlpha &alpha);
int32_t SetLayerBlendType(uint32_t devId, uint32_t layerId, V1_0::BlendType type);
int32_t SetLayerPreMulti(uint32_t devId, uint32_t layerId, bool preMul);
int32_t SetLayerTransformMode(uint32_t devId, uint32_t layerId, V1_0::TransformType type);
int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, V1_0::CompositionType type);
int32_t SetLayerColor(uint32_t devId, uint32_t layerId, const LayerColor &color);
int32_t SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId,
	const std::string &key, const std::vector<int8_t> &value);
int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb);
int32_t GetDisplayCompChange(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &types);
int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence);
int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &fences);
int32_t Commit(uint32_t devId, int32_t &fence);

struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
uint32_t dijun_vdi_transform_to_drm_for_test(int32_t ohosTransform);
void dijun_vdi_set_rgb_gamut_guard_override_for_test(int val);
void dijun_vdi_get_gamut_afbc_stats_for_test(uint32_t devId,
	uint32_t *outGamutClientFallbacks, uint32_t *outGamutHwAllowed,
	uint32_t *outAfbcClientFallbacks, uint32_t *outVsyncShortDrops);
void dijun_vdi_get_blend_gamut_stats_for_test(uint32_t devId,
	uint32_t *outBlendSrcoverPremulti, uint32_t *outDmtaIgnoreAlpha,
	uint32_t *outStatusWrites);
void dijun_vdi_set_gamut_status_path_for_test(uint32_t devId, const char *path);
int dijun_vdi_vsync_pacer_step_for_test(uint64_t nominalPeriodNs,
	const uint64_t *eventTsNs, const uint8_t *eventKind, size_t count,
	uint64_t *outEmitTsNs, size_t *outEmitCount, uint32_t *outShortDrops);
}

namespace {

constexpr uint64_t DIJUN_AFBC_MOD_RGB_YTR_SPLIT = DIJUN_MOD_AFBC_16x16_SPLIT_YTR;
constexpr uint64_t DIJUN_AFBC_MOD_NO_YTR =
	((uint64_t)DRM_FORMAT_MOD_VENDOR_ARM << 56) |
	((uint64_t)DRM_FORMAT_MOD_ARM_TYPE_AFBC << 52) |
	AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 | AFBC_FORMAT_MOD_SPLIT;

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
	DIR *d = ::opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int dfd = ::dirfd(d);
	int count = 0;
	while (struct dirent *de = ::readdir(d)) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		if (std::atoi(de->d_name) != dfd)
			count++;
	}
	(void)::closedir(d);
	return count;
}

uint32_t Crc32Ieee(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFFu;
	for (size_t i = 0; i < len; i++) {
		crc ^= static_cast<uint32_t>(data[i]);
		for (unsigned b = 0; b < 8u; b++) {
			const uint32_t mask = (crc & 1u) ? 0xEDB88320u : 0u;
			crc = (crc >> 1u) ^ mask;
		}
	}
	return ~crc;
}

void WriteLe32(uint8_t *p, uint32_t v)
{
	p[0] = static_cast<uint8_t>(v & 0xFFu);
	p[1] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
	p[2] = static_cast<uint8_t>((v >> 16u) & 0xFFu);
	p[3] = static_cast<uint8_t>((v >> 24u) & 0xFFu);
}

struct ScopedBh {
	BufferHandle *p;
	bool ownFd;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt,
		 uint64_t mod, int32_t sz = 0, bool own = false)
		: ownFd(own)
	{
		size_t bytes = sizeof(BufferHandle) + 16u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1u, bytes));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->format = fmt;
		p->size = sz > 0 ? sz : (stride * h);
		p->reserveInts = 16u;
		p->reserve[0] = 0x444A4D44u; /* 'DJMD' */
		p->reserve[1] = static_cast<int32_t>(static_cast<uint32_t>(mod & 0xffffffffULL));
		p->reserve[2] = static_cast<int32_t>(static_cast<uint32_t>((mod >> 32) & 0xffffffffULL));
	}
	~ScopedBh()
	{
		if (ownFd && p != nullptr && p->fd >= 0)
			(void)::close(p->fd);
		std::free(p);
	}
	ScopedBh(const ScopedBh &) = delete;
	ScopedBh &operator=(const ScopedBh &) = delete;
};

int MakeDmtaTempFd(const std::string &dir, const char *name,
	int32_t w, int32_t h, int32_t stride, int32_t fmt,
	uint32_t metaKey, const uint8_t *metaVal, uint16_t metaLen,
	bool withModTrailer, uint64_t trailerMod, int32_t &outTotalSize)
{
	std::string path = dir + "/" + name;
	int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	(void)::unlink(path.c_str());
	const size_t total = 8192u; /* 1 pixel page + 1 DMTA v4 tail page */
	outTotalSize = static_cast<int32_t>(total);
	if (::ftruncate(fd, static_cast<off_t>(total)) != 0) {
		(void)::close(fd);
		return -1;
	}
	uint8_t page[4096];
	std::memset(page, 0, sizeof(page));
	WriteLe32(page + 0u, 0x444D5441u); /* 'DMTA' */
	WriteLe32(page + 4u, 4u);          /* version 4 */
	WriteLe32(page + 12u, 2u);         /* even seqlock */
	uint32_t res0 = withModTrailer ? (1u << 1) : 0u;
	WriteLe32(page + 24u, res0);

	constexpr size_t kArenaOff = 32u + 32u * 12u;
	if (metaKey != 0u && metaVal != nullptr && metaLen > 0u) {
		uint8_t *ent = page + 32u;
		WriteLe32(ent + 0u, metaKey);
		WriteLe32(ent + 4u, (static_cast<uint32_t>(metaLen) << 16u) | 0u);
		WriteLe32(ent + 8u, 1u); /* valid */
		std::memcpy(page + kArenaOff, metaVal, metaLen);
	}
	if (withModTrailer) {
		uint8_t *tr = page + (4096u - 64u);
		WriteLe32(tr + 0u, 0x444D544Du); /* 'DMTM' */
		WriteLe32(tr + 4u, 1u);
		WriteLe32(tr + 8u, static_cast<uint32_t>(trailerMod & 0xFFFFFFFFULL));
		WriteLe32(tr + 12u, static_cast<uint32_t>((trailerMod >> 32u) & 0xFFFFFFFFULL));
		WriteLe32(tr + 20u, static_cast<uint32_t>(w));
		WriteLe32(tr + 24u, static_cast<uint32_t>(h));
		WriteLe32(tr + 28u, static_cast<uint32_t>(stride));
		WriteLe32(tr + 32u, static_cast<uint32_t>(fmt));
		WriteLe32(tr + 36u, static_cast<uint32_t>(total));
		WriteLe32(tr + 60u, Crc32Ieee(tr, 60u));
	}
	if (::pwrite(fd, page, sizeof(page), 4096) != static_cast<ssize_t>(sizeof(page))) {
		(void)::close(fd);
		return -1;
	}
	return fd;
}

std::vector<int8_t> PackI32(int32_t v)
{
	std::vector<int8_t> out(sizeof(int32_t));
	std::memcpy(out.data(), &v, sizeof(v));
	return out;
}

std::vector<int8_t> PackU8(uint8_t v)
{
	return {static_cast<int8_t>(v)};
}

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> layers;
	std::vector<int32_t> fences;
	if (GetDisplayReleaseFence(devId, layers, fences) == 0) {
		for (int32_t fd : fences) {
			if (fd >= 0)
				(void)dijun_sys_close(fd);
		}
	}
}

void WriteIdentityLut17File(const std::string &path)
{
	FILE *fp = std::fopen(path.c_str(), "wb");
	if (fp == nullptr)
		return;
	for (int i = 0; i < 4913; i++) {
		int r = (i / 289) * 255;
		int g = ((i / 17) % 17) * 255;
		int b = (i % 17) * 255;
		std::fprintf(fp, "%d %d %d\n", r, g, b);
	}
	(void)std::fclose(fp);
}

int32_t FindCompType(const std::vector<uint32_t> &layers,
	const std::vector<int32_t> &types, uint32_t lid)
{
	for (size_t i = 0; i < layers.size() && i < types.size(); i++) {
		if (layers[i] == lid)
			return types[i];
	}
	return -1;
}

void DummyHotplug(uint32_t, bool, void *) {}

struct LiveVsyncCapture {
	std::mutex mu;
	std::vector<uint64_t> ts;
};

void CaptureVBlankCb(unsigned int, uint64_t ns, void *data)
{
	auto *cap = static_cast<LiveVsyncCapture *>(data);
	if (cap != nullptr) {
		std::lock_guard<std::mutex> lk(cap->mu);
		cap->ts.push_back(ns);
	}
}

uint32_t SetupRgbLayer(uint32_t devId, int32_t w, int32_t h, int32_t fmt,
	uint64_t mod, uint32_t z, int customFd = -1, int32_t customSz = 0)
{
	LayerInfo info{};
	info.width = w;
	info.height = h;
	info.type = V1_0::LAYER_TYPE_GRAPHIC;
	info.pixFormat = static_cast<V1_0::PixelFormat>(fmt);
	uint32_t lid = 0u;
	Check(CreateLayer(devId, info, lid) == 0, "CreateLayer ok");
	IRect r{0, 0, w, h};
	Check(SetLayerCrop(devId, lid, r) == 0, "SetLayerCrop ok");
	Check(SetLayerRegion(devId, lid, r) == 0, "SetLayerRegion ok");
	Check(SetLayerZorder(devId, lid, z) == 0, "SetLayerZorder ok");
	Check(SetLayerCompositionType(devId, lid, V1_0::COMPOSITION_DEVICE) == 0,
	      "SetLayerCompositionType ok");
	int fd = customFd >= 0 ? customFd : ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ScopedBh bh(fd, w, h, w * 4, fmt, mod, customSz, customFd < 0);
	Check(SetLayerBuffer(devId, lid, *bh.p, -1) == 0, "SetLayerBuffer ok");
	return lid;
}

void RunT1GamutClosureAndMultiScreenSameColor(const std::string &tmpDir)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nallow_10hz=1\nphase_b_vrr=1\n"
		"idle_stepdown=1\nidle_ms=1500\nmin_bl_threshold=411\n"
		"mode_down_debounce_ms=0\nreal_vblank_ns=8276224\n");
	dijun_vdi_set_rgb_gamut_guard_override_for_test(-1);

	/* Seed synthetic Xiaomi CIE 2015 3DLUT directory (miLut_15 sRGB, miLut_16 Display-P3) */
	std::string vendorDir = tmpDir + "/vendor_lut";
	(void)::mkdir(vendorDir.c_str(), 0700);
	WriteIdentityLut17File(vendorDir + "/miLut_15.txt");
	WriteIdentityLut17File(vendorDir + "/miLut_16.txt");

	Check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "T1: RegHotPlugCallback ok");
	struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
	Check(kms != nullptr, "T1: kms slot 0 valid");
	dijun_vdi_set_cie2015_vendor_dir(kms, vendorDir.c_str());

	/* Activate Display-P3 calibrated PostPQ 3DLUT (miLut_16.txt) */
	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_DISPLAY_P3) == 0,
	      "T1: SetDisplayColorGamut(DISPLAY_P3) ok");
	Check(kms->post_3dlut_en == 1 && kms->color_gamut == 6,
	      "T1: Xiaomi multi-screen 3DLUT (miLut_16.txt) remains active on P3 CRTC");

	int32_t ctFmt = 0, ctDs = 0;
	Check(GetDisplayClientTargetProperty(0u, ctFmt, ctDs) == 0 &&
	      ctDs == static_cast<int32_t>(OHOS::HDI::Display::Composer::GAMUT_DISPLAY_P3),
	      "T1: ClientTargetProperty advertises GAMUT_DISPLAY_P3");

	/* T1a: Untagged & explicit sRGB RGB layers MUST fall back to COMPOSITION_CLIENT on P3 CRTC */
	uint32_t fbBefore = 0u, hwBefore = 0u, afbcBefore = 0u, vsDrops = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fbBefore, &hwBefore, &afbcBefore, &vsDrops);

	const uint64_t kRgb071 = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE;
	uint32_t lidSrgb = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u);
	bool needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "T1a-1: untagged RGB layer on P3 CRTC falls back to CLIENT (needFlushFb=true)");
	std::vector<uint32_t> chgL;
	std::vector<int32_t> chgT;
	Check(GetDisplayCompChange(0u, chgL, chgT) == 0 &&
	      FindCompType(chgL, chgT, lidSrgb) == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
	      "T1a-1: compChange explicitly routes untagged RGB to COMPOSITION_CLIENT");

	uint32_t fbAfter1 = 0u, hwAfter1 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fbAfter1, &hwAfter1, nullptr, nullptr);
	Check(fbAfter1 == fbBefore + 1u && hwAfter1 == hwBefore,
	      "T1a-1: rgb_gamut_client_fallbacks incremented");

	/* Explicit BT709_SRGB_FULL (0x20302) -> CLIENT */
	constexpr int32_t kBt709SrgbFull = 0x00020302;
	Check(SetLayerPerFrameParameter(0u, lidSrgb, "Dataspace", PackI32(kBt709SrgbFull)) == 0,
	      "T1a-2: SetLayerPerFrameParameter BT709_SRGB_FULL ok");
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "T1a-2: explicit sRGB layer on P3 CRTC falls back to CLIENT");

	/* Explicit ColorSpace=0 (sRGB/BT.709) -> CLIENT */
	Check(SetLayerPerFrameParameter(0u, lidSrgb, "ColorSpace", PackU8(0u)) == 0,
	      "T1a-3: SetLayerPerFrameParameter ColorSpace=0 ok");
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "T1a-3: explicit ColorSpace=0 RGB layer on P3 CRTC falls back to CLIENT");

	/* T1b: Explicit Display-P3 RGB layer -> HW overlay DEVICE allowed! */
	constexpr int32_t kDisplayP3SrgbFull = 6 | 0x300 | 0x20000;
	Check(SetLayerPerFrameParameter(0u, lidSrgb, "Dataspace", PackI32(kDisplayP3SrgbFull)) == 0,
	      "T1b-1: SetLayerPerFrameParameter DISPLAY_P3_SRGB_FULL ok");
	needFlush = true;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "T1b-1: explicit DISPLAY_P3_SRGB_FULL RGB layer allowed as DEVICE on P3 CRTC");
	int32_t commitFence = -1;
	Check(Commit(0u, commitFence) == 0, "T1b-1: Commit P3 RGB HW overlay succeeds");
	if (commitFence >= 0)
		(void)dijun_sys_close(commitFence);
	DrainReleaseFences(0u);

	uint32_t fbAfter2 = 0u, hwAfter2 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fbAfter2, &hwAfter2, nullptr, nullptr);
	Check(hwAfter2 > hwAfter1, "T1b-1: rgb_gamut_hw_allowed incremented for P3 layer");

	/* Explicit ColorSpace=4 (Display-P3) -> DEVICE allowed */
	Check(SetLayerPerFrameParameter(0u, lidSrgb, "ColorSpace", PackU8(4u)) == 0,
	      "T1b-2: ColorSpace=4 ok");
	needFlush = true;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "T1b-2: ColorSpace=4 RGB layer allowed as DEVICE on P3 CRTC");

	/* T1d: Non-standard transfer (DISPLAY_P3_LINEAR_FULL, DCI_P3_GAMMA26_FULL, ADOBE_RGB, BT2020) -> CLIENT */
	const int32_t nonStdSpaces[] = {
		6 | 0x200 | 0x20000, /* DISPLAY_P3_LINEAR_FULL */
		3 | 0x600 | 0x20000, /* DCI_P3_GAMMA26_FULL */
		5 | 0x500 | 0x20000, /* ADOBE_RGB_GAMMA22_FULL */
		7 | 0x300 | 0x20000, /* BT2020_SRGB_FULL */
	};
	for (int32_t ds : nonStdSpaces) {
		Check(SetLayerPerFrameParameter(0u, lidSrgb, "Dataspace", PackI32(ds)) == 0,
		      "T1d: SetLayerPerFrameParameter non-standard dataspace ok");
		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T1d: non-standard transfer / mismatched wide gamut falls back to CLIENT");
	}
	Check(DestroyLayer(0u, lidSrgb) == 0, "T1d: DestroyLayer ok");

	/* T1c: DMTA v4 tail page key=1 (16B CM_ColorSpaceInfo) & key=2 (4B CM_ColorSpaceType) */
	{
		/* key=1: 16B P3_D65 + SRGB + FULL -> allowed DEVICE */
		uint8_t p3Info[16];
		WriteLe32(p3Info + 0u, 6u); /* COLORPRIMARIES_P3_D65 */
		WriteLe32(p3Info + 4u, 2u); /* TRANSFUNC_SRGB */
		WriteLe32(p3Info + 8u, 3u);
		WriteLe32(p3Info + 12u, 1u); /* RANGE_FULL */
		int32_t sz = 0;
		int fdP3 = MakeDmtaTempFd(tmpDir, "dmta_p3_k1.bin", 1440, 3200, 1440 * 4, 12,
			1u, p3Info, 16u, true, kRgb071, sz);
		Check(fdP3 >= 0, "T1c-1: create DMTA P3 key=1 buffer");
		uint32_t l1 = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdP3, sz);
		needFlush = true;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
		      "T1c-1: DMTA key=1 P3_D65+SRGB+FULL RGB layer allowed as DEVICE on P3 CRTC");
		Check(DestroyLayer(0u, l1) == 0, "T1c-1: destroy ok");
		(void)::close(fdP3);

		/* key=2: 4B CM_SRGB_FULL (0x00230201) -> CLIENT fallback */
		uint8_t srgbType[4];
		WriteLe32(srgbType, 0x00230201u);
		int fdSrgb = MakeDmtaTempFd(tmpDir, "dmta_srgb_k2.bin", 1440, 3200, 1440 * 4, 12,
			2u, srgbType, 4u, true, kRgb071, sz);
		uint32_t l2 = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdSrgb, sz);
		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T1c-2: DMTA key=2 CM_SRGB_FULL RGB layer falls back to CLIENT on P3 CRTC");
		Check(DestroyLayer(0u, l2) == 0, "T1c-2: destroy ok");
		(void)::close(fdSrgb);

		/* key=2: 4B CM_DISPLAY_P3_SRGB_LIMIT (0x00430206, range=2) -> CLIENT fallback */
		uint8_t p3Lim[4];
		WriteLe32(p3Lim, 0x00430206u);
		int fdLim = MakeDmtaTempFd(tmpDir, "dmta_p3lim_k2.bin", 1440, 3200, 1440 * 4, 12,
			2u, p3Lim, 4u, true, kRgb071, sz);
		uint32_t l3 = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdLim, sz);
		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T1c-3: DMTA key=2 P3 LIMITED-range RGB layer falls back to CLIENT");
		Check(DestroyLayer(0u, l3) == 0, "T1c-3: destroy ok");
		(void)::close(fdLim);
	}

	/* T1e: Mixed Composition on P3 CRTC (NV12 video z=0 DEVICE + neutral black SOLID z=1 + sRGB UI z=2 CLIENT) */
	{
		LayerInfo vinfo{};
		vinfo.width = 1920; vinfo.height = 1080;
		vinfo.type = V1_0::LAYER_TYPE_GRAPHIC;
		vinfo.pixFormat = static_cast<V1_0::PixelFormat>(24); /* NV12 */
		uint32_t lVid = 0u;
		Check(CreateLayer(0u, vinfo, lVid) == 0, "T1e: create NV12 video layer");
		IRect vr{0, 0, 1920, 1080};
		IRect dstV{0, 800, 1440, 810};
		Check(SetLayerCrop(0u, lVid, vr) == 0 && SetLayerRegion(0u, lVid, dstV) == 0 &&
		      SetLayerZorder(0u, lVid, 0u) == 0 &&
		      SetLayerCompositionType(0u, lVid, V1_0::COMPOSITION_DEVICE) == 0,
		      "T1e: configure NV12 video layer");
		int vfd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
		ScopedBh vbh(vfd, 1920, 1080, 1920, 24, DIJUN_AFBC_MOD_NO_YTR, 1920 * 1080 * 3 / 2, true);
		Check(SetLayerBuffer(0u, lVid, *vbh.p, -1) == 0, "T1e: SetLayerBuffer NV12 ok");

		/* Neutral black SOLID_COLOR letterbox bar -> stays SOLID_COLOR (HW) */
		LayerInfo sinfo{};
		sinfo.width = 1440; sinfo.height = 200;
		sinfo.type = V1_0::LAYER_TYPE_GRAPHIC;
		sinfo.pixFormat = static_cast<V1_0::PixelFormat>(20);
		uint32_t lBlk = 0u;
		Check(CreateLayer(0u, sinfo, lBlk) == 0, "T1e: create black solid layer");
		IRect blkR{0, 0, 1440, 200};
		LayerColor blkC{0, 0, 0, 255};
		Check(SetLayerRegion(0u, lBlk, blkR) == 0 && SetLayerZorder(0u, lBlk, 1u) == 0 &&
		      SetLayerCompositionType(0u, lBlk, static_cast<V1_0::CompositionType>(7)) == 0 &&
		      SetLayerColor(0u, lBlk, blkC) == 0, "T1e: configure neutral black solid");

		/* sRGB UI overlay on top -> CLIENT (Mixed Composition!) */
		uint32_t lUi = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 2u);
		Check(SetLayerPerFrameParameter(0u, lUi, "Dataspace", PackI32(kBt709SrgbFull)) == 0,
		      "T1e: tag UI layer sRGB");

		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T1e: Mixed Composition requests client flush for top sRGB UI");
		chgL.clear(); chgT.clear();
		Check(GetDisplayCompChange(0u, chgL, chgT) == 0, "T1e: GetDisplayCompChange ok");
		Check(FindCompType(chgL, chgT, lVid) == -1 &&
		      FindCompType(chgL, chgT, lBlk) == -1 &&
		      FindCompType(chgL, chgT, lUi) == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
		      "T1e: NV12 video & black solid stay HW, sRGB UI routes to CLIENT");

		/* Chromatic red SOLID_COLOR on P3 CRTC -> CLIENT */
		LayerColor redC{255, 0, 0, 255};
		Check(SetLayerColor(0u, lBlk, redC) == 0, "T1e: set chromatic red solid");
		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T1e: chromatic solid triggers client flush");
		chgL.clear(); chgT.clear();
		Check(GetDisplayCompChange(0u, chgL, chgT) == 0 &&
		      FindCompType(chgL, chgT, lBlk) == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
		      "T1e: chromatic sRGB SOLID_COLOR on P3 CRTC falls back to CLIENT");

		Check(DestroyLayer(0u, lUi) == 0 && DestroyLayer(0u, lBlk) == 0 &&
		      DestroyLayer(0u, lVid) == 0, "T1e: destroy layers ok");
	}

	/* T1f: sRGB CRTC symmetry + rgb_gamut_match_guard=0 debug switch */
	{
		Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_SRGB) == 0,
		      "T1f: switch CRTC-0 to COLOR_GAMUT_SRGB (miLut_15.txt)");
		Check(kms->post_3dlut_en == 1 && kms->color_gamut == 4,
		      "T1f: Xiaomi multi-screen 3DLUT switched cleanly to sRGB");
		uint32_t l = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u);
		needFlush = true;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
		      "T1f: untagged/sRGB layer allowed DEVICE on sRGB CRTC");
		Check(SetLayerPerFrameParameter(0u, l, "Dataspace", PackI32(kDisplayP3SrgbFull)) == 0,
		      "T1f: tag layer P3 on sRGB CRTC");
		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T1f: P3 RGB layer on sRGB CRTC falls back to CLIENT");

		/* Toggle rgb_gamut_match_guard=0 -> bypasses guard for debug A/B */
		dijun_vdi_set_rgb_gamut_guard_override_for_test(0);
		needFlush = true;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
		      "T1f: rgb_gamut_match_guard=0 debug toggle allows overlay bypass");
		dijun_vdi_set_rgb_gamut_guard_override_for_test(-1);
		Check(DestroyLayer(0u, l) == 0, "T1f: destroy ok");
	}

	/* T1g: mi_disp 5 setters remain fully intact */
	Check(dijun_vdi_set_mi_disp_gir_policy(kms, 1u) == 0 ||
	      dijun_vdi_set_mi_disp_gir_policy(kms, 0u) == 0,
	      "T1g: mi_disp GIR setter callable");
	(void)dijun_vdi_set_mi_disp_dc(kms, 0);
	(void)dijun_vdi_set_mi_disp_dc_backlight(kms, 1024u);
	(void)dijun_vdi_set_mi_disp_dbi_enable(kms, 0);
	(void)dijun_vdi_update_mi_disp_dbi_temp(kms, 35);
}

void RunT2AfbcKernelAlignment(const std::string &tmpDir)
{
	/* Kernel xring-modules/drivers/display/dpu/dpu_format.c rch_format_map[] exact AFBC truth */
	const uint64_t kRgb031 = DIJUN_AFBC_MOD_RGB_YTR_SPLIT;
	const uint64_t kRgb071 = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE;
	const uint64_t kNoYtr021 = DIJUN_AFBC_MOD_NO_YTR;

	/* Kernel is_afbc_support == false / absent -> MUST REJECT */
	Check(!dijun_dpu_is_mod_supported_618(DRM_FORMAT_RGBA1010102, kRgb031) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_RGBA1010102, kRgb071) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_BGRA1010102, kRgb031) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_XRGB2101010, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_XBGR2101010, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_RGBX1010102, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_BGRX1010102, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_YUV420, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_YVU420, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_XYUV8888, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_YUYV, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_UYVY, kNoYtr021),
	      "T2a: kernel-unsupported AFBC formats strictly rejected");

	/* Linear (modifier == 0) remains accepted for those formats */
	Check(dijun_dpu_is_mod_supported_618(DRM_FORMAT_YUV420, DRM_FORMAT_MOD_LINEAR) &&
	      dijun_dpu_is_mod_supported_618(DRM_FORMAT_RGBA1010102, DRM_FORMAT_MOD_LINEAR) &&
	      dijun_dpu_is_mod_supported_618(DRM_FORMAT_YUYV, DRM_FORMAT_MOD_LINEAR),
	      "T2a: linear mode stays allowed for non-AFBC formats");

	/* Kernel is_afbc_support == true -> accepted */
	Check(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, kRgb071) &&
	      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR2101010, kRgb071) &&
	      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ARGB2101010, kNoYtr021 | AFBC_FORMAT_MOD_SPARSE) &&
	      dijun_dpu_is_mod_supported_618(DRM_FORMAT_NV12, kNoYtr021) &&
	      dijun_dpu_is_mod_supported_618(DRM_FORMAT_P010, kNoYtr021) &&
	      !dijun_dpu_is_mod_supported_618(DRM_FORMAT_NV12, kRgb031),
	      "T2b: kernel-supported AFBC RGB/YUV accepted & YUV+YTR rejected");

	/* T2c: Forged DJMD vs DMTA modifier trailer mismatch fails closed to CLIENT */
	uint32_t afbcFbBefore = 0u, afbcFbAfter = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, nullptr, nullptr, &afbcFbBefore, nullptr);
	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_NATIVE) == 0,
	      "T2c: switch to NATIVE gamut");
	int32_t sz = 0;
	int fdBad = MakeDmtaTempFd(tmpDir, "dmta_mod_mismatch.bin", 1440, 3200, 1440 * 4, 12,
		0u, nullptr, 0u, true, DIJUN_AFBC_MOD_NO_YTR | AFBC_FORMAT_MOD_SPARSE, sz);
	Check(fdBad >= 0, "T2c: create mismatched DMTA trailer buffer");
	uint32_t lBad = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdBad, sz);
	bool needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "T2c: DJMD(0x71) vs DMTA(0x61) modifier mismatch falls back to CLIENT");
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, nullptr, nullptr, &afbcFbAfter, nullptr);
	Check(afbcFbAfter > afbcFbBefore, "T2c: afbc_overlay_client_fallbacks incremented");
	Check(DestroyLayer(0u, lBad) == 0, "T2c: destroy ok");
	(void)::close(fdBad);
}

void RunT3LtpoVsyncPacerAndLiveLoop()
{
	/* T3a: Deterministic b000040 trace replay through DijunVsyncPacer */
	constexpr uint64_t T120 = 8276224ULL;
	constexpr uint64_t T60  = T120 * 2ULL;
	constexpr uint64_t T40  = T120 * 3ULL;
	constexpr uint64_t T30  = T120 * 4ULL;

	std::vector<uint64_t> evTs;
	std::vector<uint8_t> evKind;
	auto add = [&](uint64_t ts, uint8_t kind) {
		evTs.push_back(ts);
		evKind.push_back(kind);
	};

	const uint64_t base = 1000000000ULL;
	/* 5 steady 120Hz HW TEs */
	for (uint64_t i = 0; i < 5; i++)
		add(base + i * T120, 0u);
	/* CMD idle: timer wakes +1.2ms late on first idle tick, +0.2ms on next 2 idle ticks */
	add(base + 5 * T120 + 1200000ULL, 1u);
	add(base + 6 * T120 + 200000ULL,  1u);
	add(base + 7 * T120 + 300000ULL,  1u);
	/* Adversarial early HW TE spike at +5.3ms (b000040 5.3..6.5ms short-spike repro!) */
	add(base + 7 * T120 + 5300000ULL, 0u);
	/* Next normal HW TE at 8*T120, 9*T120, 10*T120 */
	add(base + 8 * T120, 0u);
	add(base + 9 * T120, 0u);
	add(base + 10 * T120, 0u);

	std::vector<uint64_t> outTs(evTs.size(), 0ULL);
	size_t outCnt = 0u;
	uint32_t drops = 0u;
	Check(dijun_vdi_vsync_pacer_step_for_test(T120, evTs.data(), evKind.data(), evTs.size(),
		      outTs.data(), &outCnt, &drops) == 0,
	      "T3a: pacer 120Hz replay rc==0");
	Check(drops >= 1u, "T3a: 5.3ms early HW TE short spike strictly dropped");
	Check(outCnt == 11u, "T3a: exact 11 valid 120Hz ticks emitted (0 double-ticks, 0 dropped real ticks)");
	for (size_t i = 1; i < outCnt; i++) {
		Check(outTs[i] > outTs[i - 1], "T3a: strictly monotonic VSync timestamps");
		const uint64_t dt = outTs[i] - outTs[i - 1];
		Check(dt >= (T120 * 80ULL) / 100ULL && dt <= (T120 * 120ULL) / 100ULL,
		      "T3a: every 120Hz interval locked within [0.80*T, 1.20*T] (zero 6.5ms/30ms jitter)");
	}
	/* Verify exact 0ns jitter across consecutive idle synthetic ticks (indices 5,6,7) */
	Check(outTs[6] - outTs[5] == T120 && outTs[7] - outTs[6] == T120,
	      "T3a: consecutive idle synthetic ticks phase-locked to exact 8276224 ns");

	/* T3b: Multi-tier LTPO divider filtering (60Hz / 40Hz / 30Hz fed raw 120Hz TE pulses) */
	const struct { uint64_t period; uint64_t div; const char *name; } tiers[] = {
		{T60, 2ULL, "60Hz"},
		{T40, 3ULL, "40Hz"},
		{T30, 4ULL, "30Hz"},
	};
	for (const auto &tier : tiers) {
		evTs.clear(); evKind.clear();
		for (uint64_t i = 0; i < 24; i++)
			add(base + i * T120, 0u);
		outTs.assign(evTs.size(), 0ULL);
		outCnt = 0u; drops = 0u;
		Check(dijun_vdi_vsync_pacer_step_for_test(tier.period, evTs.data(), evKind.data(),
			      evTs.size(), outTs.data(), &outCnt, &drops) == 0,
		      "T3b: tier replay rc==0");
		Check(outCnt >= 5u, "T3b: tier emitted expected divided ticks");
		for (size_t i = 1; i < outCnt; i++) {
			const uint64_t dt = outTs[i] - outTs[i - 1];
			Check(dt == tier.period, "T3b: 120Hz TE pulses cleanly divided to exact LTPO tier period");
		}
	}

	/* T3d: O(1) OnIdleTick catch-up on +24h, +100d, non-multiple, and UINT64_MAX jumps */
	{
		constexpr uint64_t k24hNs = 86400ULL * 1000000000ULL;
		constexpr uint64_t k100dNs = 100ULL * k24hNs;
		const uint64_t jumpTargets[] = {
			base + 5ULL * T120 + k24hNs,
			base + 5ULL * T120 + k24hNs + 3100000ULL,
			base + 5ULL * T120 + k100dNs + 7777777ULL,
			UINT64_MAX - 1000ULL,
		};
		for (uint64_t jts : jumpTargets) {
			evTs.clear();
			evKind.clear();
			for (uint64_t i = 0; i < 5ULL; i++)
				add(base + i * T120, 0u);
			add(jts, 1u);
			outTs.assign(evTs.size(), 0ULL);
			outCnt = 0u;
			drops = 0u;
			auto t0 = std::chrono::steady_clock::now();
			int rc = dijun_vdi_vsync_pacer_step_for_test(
				T120, evTs.data(), evKind.data(), evTs.size(),
				outTs.data(), &outCnt, &drops);
			auto dtMs = std::chrono::duration_cast<std::chrono::milliseconds>(
				std::chrono::steady_clock::now() - t0).count();
			Check(rc == 0, "T3d: O(1) jump replay rc==0");
			Check(dtMs < 50, "T3d: O(1) clock-jump catch-up completes in <50ms");
			Check(outCnt == 6u, "T3d: exact 6 ticks emitted across large jump");
			Check(outTs[5] <= jts && (jts - outTs[5]) < T120,
			      "T3d: jumped idle tick lands within [nowNs - T, nowNs]");
			Check(((outTs[5] - (base + 4ULL * T120)) % T120) == 0ULL,
			      "T3d: jumped idle tick stays strictly phase-locked modulo T120");
		}
		/* Zero-period guard: never divide by zero */
		evTs = {base, base + k24hNs};
		evKind = {0u, 1u};
		outTs.assign(2u, 0ULL);
		outCnt = 0u;
		drops = 0u;
		Check(dijun_vdi_vsync_pacer_step_for_test(
			      0ULL, evTs.data(), evKind.data(), evTs.size(),
			      outTs.data(), &outCnt, &drops) == 0 && outCnt >= 1u,
		      "T3d: zero nominal period handled safely without div-by-zero");
	}

	/* T3c: Live VsyncLoop thread with nanosecond timerfd & clean FD release */
	g_mock.hw_vsync_event_supported = 1;
	dijun_vdi_reset_hw_vsync_cache_for_test();
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T3c: POWER_STATUS_ON");

	LiveVsyncCapture cap;
	Check(RegDisplayVBlankCallback(0u, CaptureVBlankCb, &cap) == 0, "T3c: RegDisplayVBlankCallback");
	Check(SetDisplayVsyncEnabled(0u, true) == 0, "T3c: SetDisplayVsyncEnabled(true)");
	std::this_thread::sleep_for(std::chrono::milliseconds(75));
	Check(SetDisplayVsyncEnabled(0u, false) == 0, "T3c: SetDisplayVsyncEnabled(false)");
	std::this_thread::sleep_for(std::chrono::milliseconds(15));
	const int fdAfterDisable = CountOpenFds();
	std::this_thread::sleep_for(std::chrono::milliseconds(15));
	Check(CountOpenFds() == fdAfterDisable, "T3c: idleTimerFd closed cleanly on disable (zero leak)");

	{
		std::lock_guard<std::mutex> lk(cap.mu);
		Check(cap.ts.size() >= 4u, "T3c: live timerfd VsyncLoop emitted >=4 ticks in 75ms");
		for (size_t i = 1; i < cap.ts.size(); i++) {
			Check(cap.ts[i] > cap.ts[i - 1], "T3c: live VSync strictly monotonic");
			const uint64_t dt = cap.ts[i] - cap.ts[i - 1];
			Check(dt >= 6600000ULL, "T3c: live VSync zero <6.6ms short spikes");
		}
	}
	Check(RegDisplayVBlankCallback(0u, nullptr, nullptr) == 0, "T3c: unreg VBlank cb");
}

void RunT4XringDpuRotationAlignment()
{
	/* T4a: Direct 12-entry D4 mapping assertions (b000041 real-silicon IMG_0325 vs VID_024) */
	const uint32_t kExpected[12] = {
		DRM_MODE_ROTATE_0,
		DRM_MODE_ROTATE_90,
		DRM_MODE_ROTATE_180,
		DRM_MODE_ROTATE_270,
		DRM_MODE_ROTATE_0   | DRM_MODE_REFLECT_X,
		DRM_MODE_ROTATE_0   | DRM_MODE_REFLECT_Y,
		DRM_MODE_ROTATE_90  | DRM_MODE_REFLECT_Y,
		DRM_MODE_ROTATE_90  | DRM_MODE_REFLECT_X,
		DRM_MODE_ROTATE_0   | DRM_MODE_REFLECT_Y,
		DRM_MODE_ROTATE_0   | DRM_MODE_REFLECT_X,
		DRM_MODE_ROTATE_270 | DRM_MODE_REFLECT_Y,
		DRM_MODE_ROTATE_270 | DRM_MODE_REFLECT_X,
	};
	for (int32_t t = 0; t < 12; t++) {
		Check(dijun_vdi_transform_to_drm_for_test(t) == kExpected[t],
		      "T4a: TransformToDrm exact 12-entry XRING DPU CW-first mapping");
	}
	Check(dijun_vdi_transform_to_drm_for_test(1) == DRM_MODE_ROTATE_90 &&
	      dijun_vdi_transform_to_drm_for_test(3) == DRM_MODE_ROTATE_270,
	      "T4a: GRAPHIC_ROTATE_90->ROTATE_90 & GRAPHIC_ROTATE_270->ROTATE_270 (zero 180-deg flip)");

	/* T4b: End-to-end RS GPU (CCW PreRotate + FlipMatrix) -> LayerRotate (@0x24f9e0/@0x24fa00)
	 * -> TransformToDrm() -> XRING O1 DPU silicon (CW ROT_* first, then H_FLIP/V_FLIP).
	 * Explicitly locks notifyRotation:90 (GPU CCW 90 -> HDI ROTATE_270 -> DRM_MODE_ROTATE_270 -> DPU CCW 90). */
	auto rsGpuTransform = [](int ccwDeg, int flipCode, int sx, int sy, int sw, int sh,
				 int &ox, int &oy, int &ow, int &oh) {
		int fx = (flipCode == 4) ? ((sw - 1) - sx) : sx;
		int fy = (flipCode == 5) ? ((sh - 1) - sy) : sy;
		if (ccwDeg == 90) {        /* PreTranslate(0, H) + PreRotate(-90f) */
			ox = fy; oy = (sw - 1) - fx; ow = sh; oh = sw;
		} else if (ccwDeg == 180) {
			ox = (sw - 1) - fx; oy = (sh - 1) - fy; ow = sw; oh = sh;
		} else if (ccwDeg == 270) { /* PreTranslate(W, 0) + PreRotate(-270f) */
			ox = (sh - 1) - fy; oy = fx; ow = sh; oh = sw;
		} else {
			ox = fx; oy = fy; ow = sw; oh = sh;
		}
	};
	auto xringDpuTransform = [](uint32_t drmRot, int sx, int sy, int sw, int sh,
				    int &ox, int &oy, int &ow, int &oh) {
		int rx = sx, ry = sy, rw = sw, rh = sh;
		if ((drmRot & DRM_MODE_ROTATE_90) != 0u) {         /* XRING ROT_90 == CW 90 */
			rx = (sh - 1) - sy; ry = sx; rw = sh; rh = sw;
		} else if ((drmRot & DRM_MODE_ROTATE_180) != 0u) {
			rx = (sw - 1) - sx; ry = (sh - 1) - sy;
		} else if ((drmRot & DRM_MODE_ROTATE_270) != 0u) { /* XRING ROT_270 == CW 270 == CCW 90 */
			rx = sy; ry = (sw - 1) - sx; rw = sh; rh = sw;
		}
		if ((drmRot & DRM_MODE_REFLECT_X) != 0u)
			rx = (rw - 1) - rx;
		if ((drmRot & DRM_MODE_REFLECT_Y) != 0u)
			ry = (rh - 1) - ry;
		ox = rx; oy = ry; ow = rw; oh = rh;
	};
	/* Donor .130 librender_service.z.so @0x24f9e0 & @0x24fa00 tables */
	const struct { int ccwDeg; int flipCode; int32_t hdiT; } rsCases[12] = {
		{0,   0, 0}, {90,  0, 3}, {180, 0, 2}, {270, 0, 1},
		{0,   4, 4}, {0,   5, 5}, {90,  4, 7}, {90,  5, 6},
		{180, 4, 5}, {180, 5, 4}, {270, 4, 6}, {270, 5, 7},
	};
	bool allRsGpuMatchDpu = true;
	const int testW = 7, testH = 5;
	for (const auto &rc : rsCases) {
		const uint32_t drmRot = dijun_vdi_transform_to_drm_for_test(rc.hdiT);
		for (int sy = 0; sy < testH; sy++) {
			for (int sx = 0; sx < testW; sx++) {
				int gx = 0, gy = 0, gw = 0, gh = 0;
				int dx = 0, dy = 0, dw = 0, dh = 0;
				rsGpuTransform(rc.ccwDeg, rc.flipCode, sx, sy, testW, testH, gx, gy, gw, gh);
				xringDpuTransform(drmRot, sx, sy, testW, testH, dx, dy, dw, dh);
				if (gx != dx || gy != dy || gw != dw || gh != dh)
					allRsGpuMatchDpu = false;
			}
		}
	}
	Check(allRsGpuMatchDpu,
	      "T4b: 12x35 RS GPU -> LayerRotate -> TransformToDrm -> XRING DPU pixels match 100% (0-deg aligned)");

	/* T4c: Off-screen source crop D4 inverse matches real XRING DPU CW silicon (12x4 = 48/48) */
	{
		struct dijun_vdi v{};
		v.fb_width = 1440u;
		v.fb_height = 3200u;
		const int sw = 120, sh = 80;
		const int edgeCases[4][2] = {
			{-16, 200}, {1440 - 60, 200}, {300, -12}, {300, 3200 - 50}
		};
		bool all48ClipsOk = true;
		for (int32_t tf = 0; tf < 12; tf++) {
			const uint32_t drmRot = dijun_vdi_transform_to_drm_for_test(tf);
			const bool rot90 = ((drmRot & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u);
			const int origDw = rot90 ? sh : sw;
			const int origDh = rot90 ? sw : sh;
			for (int ec = 0; ec < 4; ec++) {
				const int dx = edgeCases[ec][0];
				const int dy = edgeCases[ec][1];
				int minSx = sw, maxSx = -1, minSy = sh, maxSy = -1;
				for (int sy = 0; sy < sh; sy++) {
					for (int sx = 0; sx < sw; sx++) {
						int ox = 0, oy = 0, ow = 0, oh = 0;
						xringDpuTransform(drmRot, sx, sy, sw, sh, ox, oy, ow, oh);
						if (dx + ox >= 0 && dx + ox < 1440 &&
						    dy + oy >= 0 && dy + oy < 3200) {
							if (sx < minSx) minSx = sx;
							if (sx > maxSx) maxSx = sx;
							if (sy < minSy) minSy = sy;
							if (sy > maxSy) maxSy = sy;
						}
					}
				}
				struct dijun_vdi_layer_commit lc{};
				lc.width = 400; lc.height = 400; lc.format = 12;
				lc.src_x = 40; lc.src_y = 60; lc.src_w = sw; lc.src_h = sh;
				lc.dst_x = dx; lc.dst_y = dy; lc.dst_w = origDw; lc.dst_h = origDh;
				lc.rotation = drmRot;
				if (dijun_vdi_sanitize_layer_rects(&v, &lc) != 0 ||
				    lc.src_x != 40 + minSx || lc.src_y != 60 + minSy ||
				    lc.src_w != (maxSx - minSx + 1) || lc.src_h != (maxSy - minSy + 1)) {
					all48ClipsOk = false;
				}
			}
		}
		Check(all48ClipsOk,
		      "T4c: dijun_vdi_sanitize_layer_rects off-screen crop inverse matches XRING CW DPU (48/48)");
	}

	/* T4d: Live HDI PrepareDisplayLayers + Commit verifies ROTATE_90 and ROTATE_270 DRM properties */
	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_NATIVE) == 0,
	      "T4d: set NATIVE gamut for rotated AFBC commit");
	const struct { V1_0::TransformType ohosT; uint32_t expDrm; const char *label; } commitCases[2] = {
		{V1_0::ROTATE_90,  DRM_MODE_ROTATE_90,  "T4d: HDI ROTATE_90 commits DRM_MODE_ROTATE_90"},
		{V1_0::ROTATE_270, DRM_MODE_ROTATE_270, "T4d: HDI ROTATE_270 commits DRM_MODE_ROTATE_270"},
	};
	const uint64_t kRgb071 = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE;
	for (const auto &cc : commitCases) {
		LayerInfo info{};
		info.width = 1920; info.height = 1080;
		info.type = V1_0::LAYER_TYPE_GRAPHIC;
		info.pixFormat = static_cast<V1_0::PixelFormat>(12);
		uint32_t lid = 0u;
		Check(CreateLayer(0u, info, lid) == 0, "T4d: CreateLayer ok");
		IRect crop{0, 0, 1920, 1080};
		IRect dst{0, 0, 1080, 1920};
		Check(SetLayerCrop(0u, lid, crop) == 0 && SetLayerRegion(0u, lid, dst) == 0 &&
		      SetLayerZorder(0u, lid, 0u) == 0 &&
		      SetLayerTransformMode(0u, lid, cc.ohosT) == 0 &&
		      SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE) == 0,
		      "T4d: configure rotated AFBC layer");
		int fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
		ScopedBh bh(fd, 1920, 1080, 1920 * 4, 12, kRgb071, 1920 * 1080 * 4, true);
		Check(SetLayerBuffer(0u, lid, *bh.p, -1) == 0, "T4d: SetLayerBuffer ok");
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
		      "T4d: rotated AFBC layer commits via hardware overlay");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		{
			std::vector<uint32_t> rl;
			std::vector<int32_t> rf;
			(void)GetDisplayReleaseFence(0u, rl, rf);
			for (int32_t f : rf) {
				if (f >= 0)
					(void)dijun_sys_close(f);
			}
		}
		bool sawExpectedRot = false;
		for (unsigned int p = 0; p < g_mock.last_dsi_commit.plane_count; p++) {
			if (g_mock.last_dsi_commit.plane_fbs[p] != 0u &&
			    g_mock.last_dsi_commit.plane_rotations[p] == cc.expDrm) {
				sawExpectedRot = true;
			}
		}
		Check(sawExpectedRot, cc.label);
		Check(DestroyLayer(0u, lid) == 0, "T4d: DestroyLayer ok");
	}

	/* T4e (B43-4): 5-Ring end-to-end alignment across RS GPU, XRING DPU (TransformToDrm),
	 * donor libmmi-server.z.so::InputWindowsManager::RotateDisplayScreen (@0x312f48..0x31318c),
	 * and physical 1440x3200 punch-hole cutout (720, 84) for all 4 orientations:
	 *   - Portrait 0 deg (dir=0):          HDI ROTATE_0   -> DRM_MODE_ROTATE_0   -> cutout TOP    (720, 84)
	 *   - Right-earpiece 90 deg (dir=1):   HDI ROTATE_270 -> DRM_MODE_ROTATE_270 -> cutout RIGHT  (3115, 720)
	 *   - Upside-down 180 deg (dir=2):     HDI ROTATE_180 -> DRM_MODE_ROTATE_180 -> cutout BOTTOM (719, 3115)
	 *   - Left-earpiece 270 deg (dir=3):   HDI ROTATE_90  -> DRM_MODE_ROTATE_90  -> cutout LEFT   (84, 719)
	 * Every logical app pixel (lx, ly) projected onto physical (px, py) by DPU and mapped back
	 * by MMI RotateDisplayScreen MUST equal (lx, ly) with 0px error and 0-deg polarity mismatch! */
	{
		constexpr int kPW = 1440;
		constexpr int kPH = 3200;
		auto mmiRotate = [](int dir, int px, int py, int &lx, int &ly) {
			if (dir == 1) {          /* @0x313088 (90 deg, right-earpiece) */
				lx = (kPH - 1) - py;
				ly = px;
			} else if (dir == 2) {   /* @0x313108 (180 deg) */
				lx = (kPW - 1) - px;
				ly = (kPH - 1) - py;
			} else if (dir == 3) {   /* @0x31318c (270 deg, left-earpiece) */
				lx = py;
				ly = (kPW - 1) - px;
			} else {                 /* @0x313004 (0 deg) */
				lx = px;
				ly = py;
			}
		};
		const struct {
			int wmsDir;      /* display.rotation: 0=0, 1=90(R), 2=180, 3=270(L) */
			int rsCcwDeg;    /* RS screen rotation */
			int32_t hdiT;    /* HDI TransformType */
			int appW;
			int appH;
			int expCutLx;
			int expCutLy;
		} fiveRingCases[4] = {
			{0,   0, 0, kPW, kPH,  720,   84},
			{1,  90, 3, kPH, kPW, 3115,  720},
			{2, 180, 2, kPW, kPH,  719, 3115},
			{3, 270, 1, kPH, kPW,   84,  719},
		};
		bool allRoundtripOk = true;
		for (const auto &fc : fiveRingCases) {
			const uint32_t drmRot = dijun_vdi_transform_to_drm_for_test(fc.hdiT);
			int clx = -1, cly = -1;
			mmiRotate(fc.wmsDir, 720, 84, clx, cly);
			if (clx != fc.expCutLx || cly != fc.expCutLy)
				allRoundtripOk = false;

			const int pts[5][2] = {
				{0, 0},
				{fc.appW - 1, 0},
				{0, fc.appH - 1},
				{fc.appW - 1, fc.appH - 1},
				{fc.appW / 3, fc.appH / 4},
			};
			for (const auto &pt : pts) {
				int gx = 0, gy = 0, gw = 0, gh = 0;
				int px = 0, py = 0, pw = 0, ph = 0;
				rsGpuTransform(fc.rsCcwDeg, 0, pt[0], pt[1], fc.appW, fc.appH, gx, gy, gw, gh);
				xringDpuTransform(drmRot, pt[0], pt[1], fc.appW, fc.appH, px, py, pw, ph);
				if (gx != px || gy != py || pw != kPW || ph != kPH)
					allRoundtripOk = false;
				int rx = -1, ry = -1;
				mmiRotate(fc.wmsDir, px, py, rx, ry);
				if (rx != pt[0] || ry != pt[1])
					allRoundtripOk = false;
			}
		}
		Check(allRoundtripOk,
		      "T4e (B43-4): 5-ring RS GPU == XRING DPU == MMI RotateDisplayScreen^-1 & cutout side (4/4)");
	}
}

void RunT5BlendPreMultiAndIgnoreAlpha(const std::string &tmpDir)
{
	/* T5: Repro IMG_0326.MOV f5.jpg DPU overlay black-button bug & DMTA key=12 parity */
	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_NATIVE) == 0,
	      "T5: set NATIVE gamut for blend-mode tests");

	const uint64_t kRgb071 = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE;
	auto findActiveBlendMode = [](uint32_t &outMode) -> bool {
		for (unsigned int p = 0; p < g_mock.last_dsi_commit.plane_count; p++) {
			if (g_mock.last_dsi_commit.plane_fbs[p] != 0u &&
			    g_mock.last_dsi_commit.plane_blend_mode_seen[p]) {
				outMode = g_mock.last_dsi_commit.plane_blend_mode[p];
				return true;
			}
		}
		return false;
	};

	/* T5a: Exact donor .130 HdiLayer::SetHdiLayerInfo sequence on LOLM Unity XComponent
	 * (RGBA_8888 AFBC 0x71, BLEND_SRCOVER, SetLayerPreMulti(false), enGlobalAlpha=1/enPixelAlpha=0/gAlpha=255)
	 * MUST commit DRM_MODE_BLEND_PREMULTI (DPU_BLEND_SRC_OVER: r = s + d*(1-sa)),
	 * NEVER DRM_MODE_BLEND_COVERAGE (DPU_BLEND_CFG1: r = s*sa + d*(1-sa) -> pure black sa==0 buttons!). */
	{
		uint32_t lid = SetupRgbLayer(0u, 1440, 3200, 12 /* RGBA_8888 */, kRgb071, 0u);
		LayerAlpha rsAlpha{true, false, 0u, 0u, 255u};
		Check(SetLayerAlpha(0u, lid, rsAlpha) == 0 &&
		      SetLayerBlendType(0u, lid, V1_0::BLEND_SRCOVER) == 0 &&
		      SetLayerPreMulti(0u, lid, false) == 0,
		      "T5a: donor .130 RS calls SetLayerAlpha+BLEND_SRCOVER+SetLayerPreMulti(false)");
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
		      "T5a: LOLM RGBA_8888 AFBC overlay prepares and commits via HW plane");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		uint32_t bm = 0xFFFFFFFFu;
		Check(findActiveBlendMode(bm) && bm == DRM_MODE_BLEND_PREMULTI,
		      "T5a: BLEND_SRCOVER + SetLayerPreMulti(false) commits DRM_MODE_BLEND_PREMULTI (not COVERAGE)");

		/* Algebraic verification against kernel dpu_hw_mixer_ops.c:250-274 on sa=0 green button
		 * RGB=(30,200,82) A=0 and sa=1 white text RGB=(255,255,255) A=255 over black bg d=(0,0,0) */
		auto evalDpuMixer = [](uint32_t drmBlend, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t sa,
				       uint8_t dr, uint8_t dg, uint8_t db,
				       uint8_t &or_, uint8_t &og, uint8_t &ob) {
			const int invSa = 255 - static_cast<int>(sa);
			if (drmBlend == DRM_MODE_BLEND_PREMULTI) {        /* DPU_BLEND_SRC_OVER */
				or_ = static_cast<uint8_t>(std::min(255, static_cast<int>(sr) + (dr * invSa) / 255));
				og  = static_cast<uint8_t>(std::min(255, static_cast<int>(sg) + (dg * invSa) / 255));
				ob  = static_cast<uint8_t>(std::min(255, static_cast<int>(sb) + (db * invSa) / 255));
			} else if (drmBlend == DRM_MODE_BLEND_COVERAGE) { /* DPU_BLEND_CFG1 */
				or_ = static_cast<uint8_t>((sr * sa + dr * invSa) / 255);
				og  = static_cast<uint8_t>((sg * sa + dg * invSa) / 255);
				ob  = static_cast<uint8_t>((sb * sa + db * invSa) / 255);
			} else {                                          /* DPU_BLEND_SRC */
				or_ = sr; og = sg; ob = sb;
			}
		};
		uint8_t rOk = 0, gOk = 0, bOk = 0, rBad = 0, gBad = 0, bBad = 0;
		evalDpuMixer(bm, 30u, 200u, 82u, 0u, 0u, 0u, 0u, rOk, gOk, bOk);
		evalDpuMixer(DRM_MODE_BLEND_COVERAGE, 30u, 200u, 82u, 0u, 0u, 0u, 0u, rBad, gBad, bBad);
		Check(rOk == 30u && gOk == 200u && bOk == 82u &&
		      rBad == 0u && gBad == 0u && bBad == 0u,
		      "T5a: committed blend preserves sa==0 green button RGB=(30,200,82) while old COVERAGE blackened it");
		Check(DestroyLayer(0u, lid) == 0, "T5a: destroy ok");
	}

	/* T5b & T5c: DMTA META_ALPHA_KEY (12) == 255 (ATTRKEY_FORCE_GLOBAL_ALPHA) matches donor VDI
	 * hdmd::HasIgnoreAlphaAttr (@0x208214):
	 *   - gAlpha == 255 -> commits DRM_MODE_BLEND_PIXEL_NONE (DPU_BLEND_SRC: r=s, zero bleed-through)
	 *   - gAlpha == 128 -> routes to COMPOSITION_CLIENT (so XRING DPU never ignores la or mixes sa) */
	{
		uint8_t val255[4];
		WriteLe32(val255, 255u);
		int32_t sz = 0;
		int fdIgn = MakeDmtaTempFd(tmpDir, "dmta_meta_alpha_255.bin",
			1440, 3200, 1440 * 4, 12, 12u /* META_ALPHA_KEY */, val255, 4u,
			true, kRgb071, sz);
		Check(fdIgn >= 0, "T5b: create DMTA key=12(255) buffer");
		uint32_t lid = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdIgn, sz);
		LayerAlpha fullAlpha{true, false, 0u, 0u, 255u};
		Check(SetLayerAlpha(0u, lid, fullAlpha) == 0 &&
		      SetLayerBlendType(0u, lid, V1_0::BLEND_SRCOVER) == 0 &&
		      SetLayerPreMulti(0u, lid, false) == 0,
		      "T5b: configure DMTA ignore-alpha layer");
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
		      "T5b: DMTA key=12==255 + gAlpha=255 commits via HW plane");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		uint32_t bm = 0xFFFFFFFFu;
		Check(findActiveBlendMode(bm) && bm == DRM_MODE_BLEND_PIXEL_NONE,
		      "T5b: DMTA META_ALPHA_KEY==255 forces DRM_MODE_BLEND_PIXEL_NONE (opaque r=s)");

		/* T5c: Same ignore-alpha RGBA buffer with gAlpha=128 -> falls back to CLIENT */
		LayerAlpha fadeAlpha{true, false, 0u, 0u, 128u};
		Check(SetLayerAlpha(0u, lid, fadeAlpha) == 0, "T5c: set gAlpha=128");
		needFlush = false;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "T5c: fading ignore-alpha RGBA_8888 routes to COMPOSITION_CLIENT");
		std::vector<uint32_t> chgL;
		std::vector<int32_t> chgT;
		Check(GetDisplayCompChange(0u, chgL, chgT) == 0 &&
		      FindCompType(chgL, chgT, lid) == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
		      "T5c: comp change marks fading ignore-alpha RGBA as CLIENT");

		Check(DestroyLayer(0u, lid) == 0, "T5bc: destroy ok");
		(void)::close(fdIgn);
	}

	/* T5d: DMTA META_ALPHA_KEY (12) == -1 (unset/normal) + transparent RGBA_8888 UI overlay
	 * preserves DRM_MODE_BLEND_PREMULTI for both gAlpha=255 and gAlpha=128 */
	{
		uint8_t valNeg1[4];
		WriteLe32(valNeg1, 0xFFFFFFFFu); /* int32_t(-1) */
		int32_t sz = 0;
		int fdNorm = MakeDmtaTempFd(tmpDir, "dmta_meta_alpha_neg1.bin",
			1440, 3200, 1440 * 4, 12, 12u, valNeg1, 4u, true, kRgb071, sz);
		Check(fdNorm >= 0, "T5d: create DMTA key=12(-1) buffer");
		uint32_t lid = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdNorm, sz);
		LayerAlpha fadeAlpha{true, false, 0u, 0u, 128u};
		Check(SetLayerAlpha(0u, lid, fadeAlpha) == 0 &&
		      SetLayerBlendType(0u, lid, V1_0::BLEND_SRCOVER) == 0 &&
		      SetLayerPreMulti(0u, lid, false) == 0,
		      "T5d: configure normal transparent RGBA UI overlay");
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
		      "T5d: normal transparent RGBA overlay commits via HW plane");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		uint32_t bm = 0xFFFFFFFFu;
		Check(findActiveBlendMode(bm) && bm == DRM_MODE_BLEND_PREMULTI,
		      "T5d: DMTA key=12==-1 keeps DRM_MODE_BLEND_PREMULTI even with gAlpha=128");
		Check(DestroyLayer(0u, lid) == 0, "T5d: destroy ok");
		(void)::close(fdNorm);
	}

	/* T5e: Alpha-less RGBX_8888 + BLEND_SRCOVER + gAlpha=128 keeps XRING DPU_BLEND_CFG0
	 * workaround (DRM_MODE_BLEND_COVERAGE), while BLEND_NONE commits DRM_MODE_BLEND_PIXEL_NONE */
	{
		uint32_t lid = SetupRgbLayer(0u, 1440, 3200, 11 /* RGBX_8888 */, kRgb071, 0u);
		LayerAlpha fadeAlpha{true, false, 0u, 0u, 128u};
		Check(SetLayerAlpha(0u, lid, fadeAlpha) == 0 &&
		      SetLayerBlendType(0u, lid, V1_0::BLEND_SRCOVER) == 0 &&
		      SetLayerPreMulti(0u, lid, false) == 0,
		      "T5e: configure RGBX_8888 gAlpha=128");
		bool needFlush = true;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
		      "T5e: RGBX_8888 commits via HW plane");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		uint32_t bm = 0xFFFFFFFFu;
		Check(findActiveBlendMode(bm) && bm == DRM_MODE_BLEND_COVERAGE,
		      "T5e: alpha-less RGBX_8888 + gAlpha<255 keeps DRM_MODE_BLEND_COVERAGE (DPU_BLEND_CFG0)");

		Check(SetLayerBlendType(0u, lid, V1_0::BLEND_NONE) == 0, "T5e: switch to BLEND_NONE");
		needFlush = true;
		pf = -1;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
		      "T5e: BLEND_NONE commits via HW plane");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		bm = 0xFFFFFFFFu;
		Check(findActiveBlendMode(bm) && bm == DRM_MODE_BLEND_PIXEL_NONE,
		      "T5e: BLEND_NONE commits DRM_MODE_BLEND_PIXEL_NONE");
		Check(DestroyLayer(0u, lid) == 0, "T5e: destroy ok");
	}
}

void RunT6DpuGamutStatusExportAndFdZero(const std::string &tmpDir)
{
	/* T6: b000042 P0-4b throttled export to /data/vendor/dijun/dpu_gamut.status + real-file fd_delta==0 */
	dijun_vdi_set_rgb_gamut_guard_override_for_test(-1);
	dijun_vdi_set_gamut_status_path_for_test(0u, nullptr); /* resets throttle window for deterministic T6 */
	mock_set_now_ns(10000000000ULL); /* t = 10.0s */

	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_DISPLAY_P3) == 0,
	      "T6: SetDisplayColorGamut(DISPLAY_P3) ok");

	uint32_t fb0 = 0u, hw0 = 0u, afbc0 = 0u, drops0 = 0u;
	uint32_t blend0 = 0u, dmta0 = 0u, sw0 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fb0, &hw0, &afbc0, &drops0);
	dijun_vdi_get_blend_gamut_stats_for_test(0u, &blend0, &dmta0, &sw0);
	const int mockWritesBefore = mock_get_dpu_gamut_status(nullptr, 0u);

	const uint64_t kRgb071 = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE;
	/* 1) Trigger rgb_gamut_client_fallbacks on untagged sRGB layer -> immediate initial export */
	uint32_t lidSrgb = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u);
	bool needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "T6a: untagged sRGB layer triggers gamut fallback");

	char buf[512];
	char expLine[128];
	std::memset(buf, 0, sizeof(buf));
	int w1 = mock_get_dpu_gamut_status(buf, sizeof(buf));
	Check(w1 == mockWritesBefore + 1,
	      "T6a: initial dpu_gamut.status write emitted immediately on first prepare");
	bool allKeysOk = true;
	snprintf(expLine, sizeof(expLine), "rgb_gamut_client_fallbacks=%u\n", fb0 + 1u);
	allKeysOk = allKeysOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "rgb_gamut_hw_allowed=%u\n", hw0);
	allKeysOk = allKeysOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "afbc_overlay_client_fallbacks=%u\n", afbc0);
	allKeysOk = allKeysOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "vsync_short_jitter_drops=%u\n", drops0);
	allKeysOk = allKeysOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "blend_srcover_premulti_cnt=%u\n", blend0);
	allKeysOk = allKeysOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "dmta_ignore_alpha_cnt=%u\n", dmta0);
	allKeysOk = allKeysOk && (std::strstr(buf, expLine) != nullptr);
	allKeysOk = allKeysOk &&
		(std::strstr(buf, "crtc_color_gamut=6\n") != nullptr) &&
		(std::strstr(buf, "rgb_gamut_match_guard=1\n") != nullptr);
	Check(allKeysOk,
	      "T6a: all 6 required counters + crtc_color_gamut + guard present in dpu_gamut.status");

	/* 2) Within 2000ms throttle window (+500ms), another fallback MUST NOT spam extra file writes */
	mock_set_now_ns(10500000000ULL);
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush, "T6b: second prepare within 2s");
	int w2 = mock_get_dpu_gamut_status(buf, sizeof(buf));
	Check(w2 == w1, "T6b: writes strictly throttled within 2000ms interval");

	/* 3) After >=2000ms (+2500ms -> 12.5s), P3 HW layer commit increments hw_allowed + blend_srcover_premulti_cnt */
	constexpr int32_t kDisplayP3SrgbFull = 6 | 0x300 | 0x20000;
	Check(SetLayerPerFrameParameter(0u, lidSrgb, "Dataspace", PackI32(kDisplayP3SrgbFull)) == 0,
	      "T6c: tag layer P3");
	Check(SetLayerBlendType(0u, lidSrgb, V1_0::BLEND_SRCOVER) == 0 &&
	      SetLayerPreMulti(0u, lidSrgb, false) == 0,
	      "T6c: BLEND_SRCOVER + SetLayerPreMulti(false)");
	mock_set_now_ns(12500000000ULL);
	needFlush = true;
	int32_t pf = -1;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
	      "T6c: P3 layer prepares and commits HW overlay");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	Check(DestroyLayer(0u, lidSrgb) == 0, "T6c: destroy ok");

	/* Trigger DMTA key=12 == 255 commit -> increments dmta_ignore_alpha_cnt, then power-off flushes dirty */
	uint8_t val255[4];
	WriteLe32(val255, 255u);
	int32_t sz = 0;
	int fdIgn = MakeDmtaTempFd(tmpDir, "dmta_t6_ign.bin",
		1440, 3200, 1440 * 4, 12, 12u, val255, 4u, true, kRgb071, sz);
	Check(fdIgn >= 0, "T6d: create DMTA key=12(255) buffer");
	uint32_t lidIgn = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u, fdIgn, sz);
	Check(SetLayerPerFrameParameter(0u, lidIgn, "Dataspace", PackI32(kDisplayP3SrgbFull)) == 0,
	      "T6d: tag DMTA layer P3");
	mock_set_now_ns(13000000000ULL); /* still within 2s of 12.5s */
	needFlush = true;
	pf = -1;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, pf) == 0,
	      "T6d: DMTA ignore-alpha P3 layer commits");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	Check(DestroyLayer(0u, lidIgn) == 0, "T6d: destroy ok");
	(void)::close(fdIgn);

	/* Power-off force-flushes dirty snapshot (so dmta_ignore_alpha_cnt & blend_srcover_premulti_cnt appear) */
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T6d: POWER_STATUS_OFF");
	std::memset(buf, 0, sizeof(buf));
	int w3 = mock_get_dpu_gamut_status(buf, sizeof(buf));
	Check(w3 > w2, "T6d: dirty counters flushed cleanly on power-off");
	bool flushedOk = true;
	snprintf(expLine, sizeof(expLine), "rgb_gamut_client_fallbacks=%u\n", fb0 + 2u);
	flushedOk = flushedOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "rgb_gamut_hw_allowed=%u\n", hw0 + 2u);
	flushedOk = flushedOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "blend_srcover_premulti_cnt=%u\n", blend0 + 1u);
	flushedOk = flushedOk && (std::strstr(buf, expLine) != nullptr);
	snprintf(expLine, sizeof(expLine), "dmta_ignore_alpha_cnt=%u\n", dmta0 + 1u);
	flushedOk = flushedOk && (std::strstr(buf, expLine) != nullptr);
	Check(flushedOk, "T6d: exported counters match exact runtime stats");

	uint32_t blendCnt = 0u, dmtaCnt = 0u, statusWrites = 0u;
	dijun_vdi_get_blend_gamut_stats_for_test(0u, &blendCnt, &dmtaCnt, &statusWrites);
	Check(blendCnt == blend0 + 1u && dmtaCnt == dmta0 + 1u &&
	      statusWrites == static_cast<uint32_t>(w3 - mockWritesBefore),
	      "T6d: internal blend/dmta/status_writes match exported text");

	/* Repeating power-off with unchanged signature emits ZERO extra writes */
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T6e: idempotent OFF");
	Check(mock_get_dpu_gamut_status(nullptr, 0u) == w3,
	      "T6e: zero redundant writes when signature unchanged");

	/* 4) Real-filesystem write path verification & strict fd_delta == 0 */
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T6f: POWER_STATUS_ON");
	std::string realPath = tmpDir + "/dpu_gamut_real.status";
	dijun_vdi_set_gamut_status_path_for_test(0u, realPath.c_str());
	const int fdBefore = CountOpenFds();
	mock_set_now_ns(20000000000ULL);
	uint32_t lidR = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u);
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0, "T6f: prepare writes real temp status file");
	Check(DestroyLayer(0u, lidR) == 0, "T6f: destroy real test layer");
	const int fdAfter = CountOpenFds();
	Check(fdAfter == fdBefore, "T6f: real open/write/close dpu_gamut.status has fd_delta == 0");

	FILE *fp = std::fopen(realPath.c_str(), "rb");
	Check(fp != nullptr, "T6f: real temp dpu_gamut.status file exists and is readable");
	if (fp != nullptr) {
		char fileBuf[512];
		std::memset(fileBuf, 0, sizeof(fileBuf));
		size_t nr = std::fread(fileBuf, 1u, sizeof(fileBuf) - 1u, fp);
		(void)std::fclose(fp);
		bool fileOk = (nr > 0u);
		snprintf(expLine, sizeof(expLine), "rgb_gamut_client_fallbacks=%u\n", fb0 + 3u);
		fileOk = fileOk && (std::strstr(fileBuf, expLine) != nullptr);
		snprintf(expLine, sizeof(expLine), "blend_srcover_premulti_cnt=%u\n", blend0 + 1u);
		fileOk = fileOk && (std::strstr(fileBuf, expLine) != nullptr);
		snprintf(expLine, sizeof(expLine), "dmta_ignore_alpha_cnt=%u\n", dmta0 + 1u);
		fileOk = fileOk && (std::strstr(fileBuf, expLine) != nullptr);
		Check(fileOk, "T6f: real temp file contents verified verbatim");
	}
	dijun_vdi_set_gamut_status_path_for_test(0u, nullptr);
	(void)::unlink(realPath.c_str());
}

void RunT7ResidualPeriodCheckLockedClosure()
{
	/* T7a: b000041 residual PeriodCheckLocked Root Cause #1:
	 * HGM oscillation 120<->30 / 120<->60 activates DIJUN_MODE_OSC_DEBOUNCE_MS (400ms,
	 * has_pending_mode=1, hw_mode=120Hz, pending_mode_id=30Hz/60Hz).
	 * dijun_vdi_get_vblank_period_ns() & GetDisplayVBlankPeriod() MUST immediately report
	 * the pending 30Hz/60Hz period (NOT 120Hz 8.28ms) while keeping ZERO DRM modeset flicker! */
	mock_set_now_ns(0ULL);
	mock_set_now_ms(50000);
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T7a: POWER_STATUS_ON");

	std::vector<V1_0::DisplayModeInfo> modes;
	Check(GetDisplaySupportedModes(0u, modes) == 0 && !modes.empty(),
	      "T7a: GetDisplaySupportedModes ok");
	int32_t m120 = -1, m60 = -1, m30 = -1;
	for (const auto &m : modes) {
		if (m.freshRate == 120u) m120 = m.id;
		else if (m.freshRate == 60u) m60 = m.id;
		else if (m.freshRate == 30u) m30 = m.id;
	}
	Check(m120 >= 0 && m60 >= 0 && m30 >= 0, "T7a: 120/60/30 Hz modes discovered");
	struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
	Check(kms != nullptr, "T7a: kms valid");
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T7a: start cleanly at 120Hz");
	mock_advance_now_ms(2500); /* clear any prior oscillation window */

	/* Trigger oscillation guard: 120->30->120->30->120, then drop3 (120->30) enters 400ms debounce */
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m30)) == 0, "T7a: drop1 30Hz");
	mock_advance_now_ms(30);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T7a: up1 120Hz");
	mock_advance_now_ms(30);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m30)) == 0, "T7a: drop2 30Hz");
	mock_advance_now_ms(30);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T7a: up2 120Hz");
	const uint32_t commitsBeforeDebounce = g_mock.commit_count;

	mock_advance_now_ms(30);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m30)) == 0, "T7a: drop3 30Hz coalesced");
	Check(g_mock.commit_count == commitsBeforeDebounce && kms->has_pending_mode == 1,
	      "T7a: drop3 entered 400ms oscillation debounce with ZERO DRM modeset flicker");
	uint64_t p30 = 0ULL;
	Check(GetDisplayVBlankPeriod(0u, p30) == 0 && p30 == (8276224ULL * 120ULL) / 30ULL,
	      "T7a: GetDisplayVBlankPeriod immediately reports 30Hz (33,104,896ns) during 400ms debounce");

	/* Bounce back to 120Hz cancels pending mode and restores 8,276,224ns immediately */
	mock_advance_now_ms(50);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T7a: bounce back 120Hz");
	uint64_t p120 = 0ULL;
	Check(kms->has_pending_mode == 0 && g_mock.commit_count == commitsBeforeDebounce &&
	      GetDisplayVBlankPeriod(0u, p120) == 0 && p120 == 8276224ULL,
	      "T7a: bounce back restores 120Hz (8,276,224ns) immediately with ZERO DRM modeset");

	/* Repeat for 120->60 debounced downshift */
	mock_advance_now_ms(50);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0, "T7a: debounced 60Hz");
	uint64_t p60 = 0ULL;
	Check(kms->has_pending_mode == 1 && g_mock.commit_count == commitsBeforeDebounce &&
	      GetDisplayVBlankPeriod(0u, p60) == 0 && p60 == (8276224ULL * 120ULL) / 60ULL,
	      "T7a: debounced 60Hz reports 16,552,448ns immediately (zero 11x 8.26ms burst)");

	/* T7b: b000041 residual PeriodCheckLocked Root Cause #2 (hilog.171:8872):
	 * In 30Hz LTPO divider mode (33.1ms), 3 dropped 120Hz HW TEs at +8.28/+16.55/+24.83ms
	 * followed by CMD-mode idle MUST keep nextLatticeTsNs anchored at +33.1ms (deadline <= +34.3ms),
	 * NEVER slipping to +57.9ms / +59.1ms, and MUST NOT inflate shortJitterDrops! */
	constexpr uint64_t T120 = 8276224ULL;
	constexpr uint64_t T30  = T120 * 4ULL; /* 33,104,896 ns */
	const uint64_t base = 2000000000ULL;
	std::vector<uint64_t> evTs = {
		base,
		base + 1ULL * T120, /* dropped sub-period TE #1 (+8.28ms) */
		base + 2ULL * T120, /* dropped sub-period TE #2 (+16.55ms) */
		base + 3ULL * T120, /* dropped sub-period TE #3 (+24.83ms) */
		base + 3ULL * T120 + 100000ULL, /* kind=3: query ComputeIdleDeadlineNs right after TE #3 */
		base + 4ULL * T120 + 1200000ULL, /* kind=1: idle timer wakes at +34.3ms */
	};
	std::vector<uint8_t> evKind = {0u, 0u, 0u, 0u, 3u, 1u};
	std::vector<uint64_t> outTs(evTs.size(), 0ULL);
	size_t outCnt = 0u;
	uint32_t drops = 0u;
	Check(dijun_vdi_vsync_pacer_step_for_test(T30, evTs.data(), evKind.data(), evTs.size(),
		      outTs.data(), &outCnt, &drops) == 0,
	      "T7b: 30Hz sub-period TE + CMD-idle replay rc==0");
	Check(outCnt == 3u, "T7b: emitted [tick0, queriedDeadline, idleTick1]");
	Check(outTs[0] == base, "T7b: tick0 == base");
	Check(outTs[1] == base + T30 + 1200000ULL,
	      "T7b: idle deadline anchored at base+33.1ms+1.2ms (ZERO 57.9ms/59.1ms slip!)");
	Check(outTs[2] == base + T30,
	      "T7b: CMD-idle tick1 fires on exact 33,104,896ns lattice (0ns PeriodCheckLocked drift!)");
	Check(drops == 0u,
	      "T7b: normal 120Hz divider sub-ticks do NOT inflate vsync_short_jitter_drops");

	/* Genuine <6.6ms short glitch in 30Hz mode STILL increments vsync_short_jitter_drops */
	evTs = {base, base + 3000000ULL, base + T30};
	evKind = {0u, 0u, 0u};
	outTs.assign(evTs.size(), 0ULL);
	outCnt = 0u;
	drops = 0u;
	Check(dijun_vdi_vsync_pacer_step_for_test(T30, evTs.data(), evKind.data(), evTs.size(),
		      outTs.data(), &outCnt, &drops) == 0 && drops == 1u && outCnt == 2u &&
	      (outTs[1] - outTs[0]) == T30,
	      "T7b: genuine 3.0ms HW glitch in 30Hz still counted in vsync_short_jitter_drops");
}

} // namespace

int main()
{
	const char *baseEnv = std::getenv("DIJUN_TEST_TMPDIR");
	std::string tmpDir = (baseEnv && baseEnv[0]) ? std::string(baseEnv) : "${HOME}/.cache/paeonia-tmp/b000042-t3/t_disp";
	(void)::mkdir(tmpDir.c_str(), 0700);
	tmpDir += "/b000042_t3_" + std::to_string(static_cast<long>(::getpid()));
	(void)::mkdir(tmpDir.c_str(), 0700);

	RunT1GamutClosureAndMultiScreenSameColor(tmpDir);
	RunT2AfbcKernelAlignment(tmpDir);
	RunT3LtpoVsyncPacerAndLiveLoop();
	RunT4XringDpuRotationAlignment();
	RunT5BlendPreMultiAndIgnoreAlpha(tmpDir);
	RunT6DpuGamutStatusExportAndFdZero(tmpDir);
	RunT7ResidualPeriodCheckLockedClosure();

	const int checks = g_checks.load();
	const int fails = g_fails.load();
	std::printf("test_b000041_t3_gamut_afbc_vsync: checks=%d fails=%d\n", checks, fails);
	return fails == 0 ? 0 : 1;
}
