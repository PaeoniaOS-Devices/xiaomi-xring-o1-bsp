/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun DRM composer VDI —— HDI/VDI 入口层（HW-W38-DPU-PLANES-DP）。
 *
 * 契约来源：donor 的 libdisplay_composer_service_1.5.z.so 通过扁平符号表
 * dlopen("libdisplay_composer_vdi_impl.z.so") + 73 次 dlsym 装载，其中 38 个在
 * LoadVdiAdapter 里逐一判空（必需），其余 35 个在调用点判空（可选）。
 * 本文件导出全部 38 个必需入口、16 个已闭环可选入口及 SetHdrMetaData（共 55 个）。
 *
 * 核心能力：
 *   1. DPU 多平面硬件直扫（最多 8 层）+ PrepareDisplayLayers 阶段 DRM_MODE_ATOMIC_TEST_ONLY
 *      内核试算与毫秒级无缝回退 COMPOSITION_CLIENT（支持 dpu_overlay.conf 动态策略）。
 *   2. Type-C DisplayPort (DP-1) 4K60 第二屏幕 Netlink UEvent 热插拔、EDID 读取与双 CRTC 独立原子提交。
 *   3. 10-bit 广色域（AB30/AR30/P010）+ Peak HDR 静态/动态元数据管线。
 *   4. 100% 保留 F1 RS 重连自愈、永不运行期关闭 card0、零 abort/assert/exit/emutls/fchmod。
 */
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/input.h>
#include <mutex>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"

#include "dijun_drm.h"
#include "dijun_fod_early_preon.h"
#include "dijun_sys.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

namespace {

enum : int32_t {
	HDF_OK = 0,
	HDF_FAIL = -1,
	HDF_INVALID = -3,
	HDF_NULLPTR = -4,
	HDF_NOT_SUPPORT = -5,
};

constexpr uint32_t kMaxDisplays = 2; /* 0 = 内置 DSI-1, 1 = 外接 Type-C DP-1 */
constexpr uint32_t kVirtualDisplayId = 100u; /* Stage D1+: CRTC-2 + WB1 硬件离线回写虚拟屏 */
constexpr uint32_t kMaxLayers = 64;
constexpr uint64_t kMaxConsecStaleMixedHolds = 2ULL;
constexpr uint64_t kDpVblankCookieBit = (1ULL << 63);
constexpr uint32_t kEdgeDiagMaxEntries = 8u;

#ifndef BUS_VIRTUAL
#define BUS_VIRTUAL 0x06
#endif
#ifndef INPUT_PROP_DIRECT
#define INPUT_PROP_DIRECT 0x01
#endif
#ifndef INPUT_PROP_MAX
#define INPUT_PROP_MAX 0x1f
#endif
#ifndef EVIOCGPROP
#define EVIOCGPROP(len) _IOC(_IOC_READ, 'E', 0x09, len)
#endif

constexpr uint16_t kDijunVirtualVendorId = 0x2717u;
constexpr uint16_t kXmKernelTouchBusType = 0x0000u;
constexpr uint16_t kXmKernelTouchVendorId = 0x06C2u;
constexpr uint16_t kXmKernelTouchProductId = 0x0040u;

struct EdgeDiagEntry {
	uint32_t devId;
	int32_t dx;
	int32_t dy;
	int32_t dw;
	int32_t dh;
	int32_t format;
	int32_t compType;
	int32_t transform;
};

enum TouchEvdevRejectReason : int {
	kTouchEvdevAccept = 0,
	kTouchEvdevRejIoctlId = 1,
	kTouchEvdevRejBusVirtual = 2,
	kTouchEvdevRejVirtualVidPid = 3,
	kTouchEvdevRejIoctlName = 4,
	kTouchEvdevRejVirtualName = 5,
	kTouchEvdevRejSysfsProbe = 6,
	kTouchEvdevRejSysfsUinput = 7,
	kTouchEvdevRejSysfsVirtual = 8,
	kTouchEvdevRejNotMultitouch = 9,
};

struct TouchEvdevProbeOps {
	int (*get_id)(int fd, struct input_id *out, void *user);
	int (*get_name)(int fd, char *buf, size_t cap, void *user);
	int (*get_phys)(int fd, char *buf, size_t cap, void *user);
	int (*get_prop)(int fd, unsigned char *buf, size_t cap, void *user);
	int (*get_abs_bits)(int fd, unsigned char *buf, size_t cap, void *user);
	ssize_t (*readlink_fn)(const char *path, char *buf, size_t cap, void *user);
	void *user;
};

std::atomic<int> g_maxHwPlanesOverride{-1};
std::atomic<int> g_rgbGamutGuardOverride{-1};
std::atomic<int> g_dpExtendedOverride{-1};
std::atomic<int> g_dpMirrorModeOverride{-1};
std::atomic<int> g_ltpoPollMsOverride{0};

constexpr uint8_t kRgbGamutUnknown = 0u;
constexpr uint8_t kRgbGamutSrgb    = 1u;
constexpr uint8_t kRgbGamutP3      = 2u;
constexpr uint8_t kRgbGamutOther   = 3u;

static void ClassifyCmColorSpace(uint32_t primaries, uint32_t transfunc, uint32_t range,
	uint8_t &outGamut, uint8_t &outNonStdTransfer)
{
	outGamut = kRgbGamutUnknown;
	outNonStdTransfer = 0u;
	switch (primaries) {
	case 0u:
		outGamut = kRgbGamutUnknown;
		break;
	case 1u: /* COLORPRIMARIES_BT709 / SRGB */
	case 2u: /* COLORPRIMARIES_BT601_P */
	case 3u: /* COLORPRIMARIES_BT601_N */
		outGamut = kRgbGamutSrgb;
		break;
	case 5u: /* COLORPRIMARIES_P3_DCI */
	case 6u: /* COLORPRIMARIES_P3_D65 (Display-P3) */
		outGamut = kRgbGamutP3;
		break;
	default: /* BT2020 (4/9), MONO (7), ADOBERGB (8/10), etc. */
		outGamut = kRgbGamutOther;
		break;
	}
	/* Standard SDR RGB display transfer: unspecified(0), sRGB(2), BT709(1 on sRGB).
	 * Linear(3), PQ(4), HLG(5), AdobeRGB(6), etc. require GPU ClientTarget mapping. */
	const bool stdSdrTf = (transfunc == 0u || transfunc == 2u ||
		(outGamut == kRgbGamutSrgb && transfunc == 1u));
	/* Standard RGB range: unspecified(0) or FULL(1). Limited(2)/Extended(3) require GPU. */
	const bool stdFullRange = (range == 0u || range == 1u);
	if (!stdSdrTf || !stdFullRange)
		outNonStdTransfer = 1u;
}

static void ClassifyOhosDataspace(int32_t ds, uint8_t &outGamut, uint8_t &outNonStdTransfer,
	int32_t &outTransferCs, bool &outIsHdr)
{
	outGamut = kRgbGamutUnknown;
	outNonStdTransfer = 0u;
	outTransferCs = 0;
	outIsHdr = false;
	if (ds == 0)
		return;
	const uint32_t u = static_cast<uint32_t>(ds);
	const uint32_t gamut = u & 0xFFu;
	const uint32_t xform = u & 0xFF00u;
	const uint32_t prec  = u & 0xFF0000u;

	switch (gamut) {
	case 1u: /* GAMUT_BT601 */
		outGamut = kRgbGamutSrgb;
		outTransferCs = 1;
		break;
	case 2u: /* GAMUT_BT709 */
	case 4u: /* GAMUT_SRGB */
		outGamut = kRgbGamutSrgb;
		outTransferCs = 0;
		break;
	case 3u: /* GAMUT_DCI_P3 */
	case 6u: /* GAMUT_DISPLAY_P3 */
		outGamut = kRgbGamutP3;
		outTransferCs = 4;
		break;
	case 7u:  /* GAMUT_BT2020 */
	case 10u: /* GAMUT_DISPLAY_BT2020 */
		outGamut = kRgbGamutOther;
		if (xform == 0x800u) { /* TRANSFORM_FUNC_ST2084 */
			outTransferCs = 3;
			outIsHdr = true;
		} else if (xform == 0x900u) { /* TRANSFORM_FUNC_HLG */
			outTransferCs = 2;
			outIsHdr = true;
		} else {
			outTransferCs = 2;
		}
		break;
	case 8u: /* GAMUT_BT2100_PQ */
		outGamut = kRgbGamutOther;
		outTransferCs = 3;
		outIsHdr = true;
		break;
	case 9u: /* GAMUT_BT2100_HLG */
		outGamut = kRgbGamutOther;
		outTransferCs = 2;
		outIsHdr = true;
		break;
	case 5u: /* GAMUT_ADOBE_RGB */
		outGamut = kRgbGamutOther;
		outTransferCs = 0;
		break;
	default:
		outGamut = kRgbGamutOther;
		outTransferCs = 0;
		break;
	}

	const bool stdTf = (xform == 0u || xform == 0x100u /* UNSPEC */ ||
		xform == 0x300u /* SRGB */ || xform == 0x500u /* GM2_2 */);
	const bool stdPrec = (prec == 0u || prec == 0x10000u /* UNSPEC */ ||
		prec == 0x20000u /* FULL */);
	if (!stdTf || !stdPrec)
		outNonStdTransfer = 1u;
}

int CurrentDpMirrorMode(void)
{
	return dijun_vdi_read_dp_mirror_mode(
		g_dpMirrorModeOverride.load(std::memory_order_relaxed),
		g_dpExtendedOverride.load(std::memory_order_relaxed));
}

/*
 * SPEC §4.4: 从 BufferHandle::reserve[] 提取 64 位 DRM Format Modifier。
 * 匹配 DIJUN_BH_RESERVE_MOD_MAGIC (0x444A4D44u)，未携带魔数时安全回落 DRM_FORMAT_MOD_LINEAR (0)。
 */
uint64_t dijun_bh_extract_drm_modifier(const BufferHandle &bh)
{
	if (bh.reserveInts >= 3u && bh.reserveFds <= 16u && bh.reserveInts <= 64u) {
		const uint32_t base = bh.reserveFds;
		const uint32_t magic = static_cast<uint32_t>(bh.reserve[base]);
		if (magic == DIJUN_BH_RESERVE_MOD_MAGIC) {
			const uint64_t lo = static_cast<uint32_t>(bh.reserve[base + 1u]);
			const uint64_t hi = static_cast<uint32_t>(bh.reserve[base + 2u]);
			return lo | (hi << 32u);
		}
	}
	return DRM_FORMAT_MOD_LINEAR;
}

uint32_t dijun_bh_extract_slice_height(const BufferHandle &bh)
{
	if (bh.height <= 0)
		return 0u;
	if (bh.reserveInts >= 5u && bh.reserveFds <= 16u && bh.reserveInts <= 64u) {
		const uint32_t base = bh.reserveFds;
		const uint32_t magic = static_cast<uint32_t>(bh.reserve[base]);
		if (magic == DIJUN_BH_RESERVE_MOD_MAGIC) {
			const int32_t rawSh = bh.reserve[base + 4u];
			const uint32_t h = static_cast<uint32_t>(bh.height);
			if (rawSh >= bh.height && static_cast<uint32_t>(rawSh) <= h + 128u)
				return static_cast<uint32_t>(rawSh);
		}
	}
	return 0u;
}

uint32_t ReadLeU32(const uint8_t *p)
{
	return static_cast<uint32_t>(p[0]) |
		(static_cast<uint32_t>(p[1]) << 8u) |
		(static_cast<uint32_t>(p[2]) << 16u) |
		(static_cast<uint32_t>(p[3]) << 24u);
}

int32_t ReadLeI32(const uint8_t *p)
{
	return static_cast<int32_t>(ReadLeU32(p));
}

constexpr uint32_t kDmtaFlagCachedHeap = 1u << 0;
constexpr uint32_t kDmtaFlagHasModTrailer = 1u << 1;
constexpr uint32_t kDmtaModTrailerMagic = 0x444D544Du; /* 'DMTM' */
constexpr uint32_t kDmtaModTrailerVersion = 1u;
constexpr size_t kDmtaModTrailerSize = 64u;
constexpr size_t kDmtaModTrailerOffset = 4096u - kDmtaModTrailerSize;
constexpr uint64_t kOhosUseCpuWriteMask = (1ULL << 1) | (1ULL << 17); /* CPU_WRITE | CPU_HW_BOTH */
constexpr uint64_t kOhosUseProtected = (1ULL << 11); /* HBM_USE_PROTECTED (Stage 4B) */

static bool IsProtectedModifierAllowed(uint64_t mod, int isYuv)
{
	if (mod == DRM_FORMAT_MOD_LINEAR)
		return true;
	if (mod == DRM_FORMAT_MOD_INVALID)
		return false;
	if ((mod >> 56) != DRM_FORMAT_MOD_VENDOR_ARM)
		return false;
	if ((mod & (0xFULL << 52)) != (DRM_FORMAT_MOD_ARM_TYPE_AFBC << 52))
		return false;
	constexpr uint64_t kAllowed = AFBC_FORMAT_MOD_BLOCK_SIZE_MASK |
		AFBC_FORMAT_MOD_YTR | AFBC_FORMAT_MOD_SPLIT | AFBC_FORMAT_MOD_TILED;
	const uint64_t payload = mod & 0x000FFFFFFFFFFFFFULL;
	if ((payload & ~kAllowed) != 0ULL)
		return false;
	const uint64_t blk = payload & AFBC_FORMAT_MOD_BLOCK_SIZE_MASK;
	if (blk != AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 && blk != AFBC_FORMAT_MOD_BLOCK_SIZE_32x8)
		return false;
	return (isYuv == 0);
}

bool dijun_bh_has_djmd_tag(const BufferHandle &bh)
{
	return bh.reserveInts >= 3u && bh.reserveFds <= 16u && bh.reserveInts <= 64u &&
		static_cast<uint32_t>(bh.reserve[bh.reserveFds]) == DIJUN_BH_RESERVE_MOD_MAGIC;
}

uint32_t DmtaCrc32Ieee(const uint8_t *data, size_t len)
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

int32_t NormalizeComposerPixelFormat(int32_t fmt);

struct DmtaTailProbeResult {
	bool hasDmta;
	bool cachedHeap;
	bool hasModTrailer;
	bool modTrailerValid;
	uint64_t modifier;
	uint64_t probeSize;
	bool hasColorSpace;
	uint8_t rgbGamutClass;
	uint8_t nonStdTransfer;
	bool ignorePixelAlpha;
};

bool ParseDmtaModifierTrailer(const uint8_t *pageBytes, int32_t width, int32_t height,
	int32_t stride, int32_t normFormat, uint64_t probeSize, uint64_t &outMod)
{
	outMod = DRM_FORMAT_MOD_LINEAR;
	if (pageBytes == nullptr || width <= 0 || height <= 0 || stride <= 0 || probeSize < 8192ULL)
		return false;
	uint8_t raw[kDmtaModTrailerSize] = {};
	const uint8_t *src = pageBytes + kDmtaModTrailerOffset;
	for (size_t i = 0; i < kDmtaModTrailerSize; i++)
		raw[i] = __atomic_load_n(&src[i], __ATOMIC_RELAXED);
	const uint32_t magic = ReadLeU32(raw + 0u);
	const uint32_t ver = ReadLeU32(raw + 4u);
	const uint32_t storedCrc = ReadLeU32(raw + 60u);
	if (magic != kDmtaModTrailerMagic || ver != kDmtaModTrailerVersion ||
	    DmtaCrc32Ieee(raw, kDmtaModTrailerSize - 4u) != storedCrc)
		return false;
	const uint32_t modLo = ReadLeU32(raw + 8u);
	const uint32_t modHi = ReadLeU32(raw + 12u);
	const uint32_t tw = ReadLeU32(raw + 20u);
	const uint32_t th = ReadLeU32(raw + 24u);
	const uint32_t ts = ReadLeU32(raw + 28u);
	const int32_t tf = ReadLeI32(raw + 32u);
	const uint32_t tsz = ReadLeU32(raw + 36u);
	if (tw != static_cast<uint32_t>(width) || th != static_cast<uint32_t>(height) ||
	    ts != static_cast<uint32_t>(stride) || NormalizeComposerPixelFormat(tf) != normFormat ||
	    static_cast<uint64_t>(tsz) != probeSize)
		return false;
	const uint64_t cand = static_cast<uint64_t>(modLo) | (static_cast<uint64_t>(modHi) << 32u);
	if (cand == DRM_FORMAT_MOD_LINEAR)
		return false;
	outMod = cand;
	return true;
}

void ProbeDmtaTailPage(int fd, int32_t width, int32_t height, int32_t stride,
	int32_t normFormat, int32_t declaredSize, DmtaTailProbeResult &out)
{
	std::memset(&out, 0, sizeof(out));
	if (fd < 0 || width <= 0 || height <= 0 || stride <= 0 || declaredSize < 0)
		return;
	struct stat st;
	if (::fstat(fd, &st) != 0 || st.st_size < 8192)
		return;
	const uint64_t statBytes = static_cast<uint64_t>(st.st_size);
	const uint64_t probeSize = (declaredSize > 0) ?
		static_cast<uint64_t>(declaredSize) : statBytes;
	if (probeSize < 8192ULL || (probeSize & 4095ULL) != 0ULL || probeSize > statBytes)
		return;
	void *mp = ::mmap(nullptr, 4096u, PROT_READ, MAP_SHARED, fd,
		static_cast<off_t>(probeSize - 4096ULL));
	if (mp == MAP_FAILED)
		return;
	const auto *u32 = static_cast<const uint32_t *>(mp);
	const auto *bytes = static_cast<const uint8_t *>(mp);
	const uint32_t magic = __atomic_load_n(&u32[0], __ATOMIC_ACQUIRE);
	const uint32_t ver = __atomic_load_n(&u32[1], __ATOMIC_ACQUIRE);
	if (magic == 0x444D5441u && ver == 4u) {
		const uint32_t seq1 = __atomic_load_n(&u32[3], __ATOMIC_ACQUIRE);
		const uint32_t res0 = __atomic_load_n(&u32[6], __ATOMIC_ACQUIRE);
		out.hasDmta = true;
		out.cachedHeap = (res0 & kDmtaFlagCachedHeap) != 0u;
		out.probeSize = probeSize;
		if ((res0 & kDmtaFlagHasModTrailer) != 0u) {
			out.hasModTrailer = true;
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			uint64_t mod = DRM_FORMAT_MOD_LINEAR;
			if (ParseDmtaModifierTrailer(bytes,
				    width, height, stride, normFormat, probeSize, mod)) {
				out.modTrailerValid = true;
				out.modifier = mod;
			}
		}
		if ((seq1 & 1u) == 0u) {
			constexpr size_t kDmtaArenaOffset = 32u + 32u * 12u;
			constexpr size_t kDmtaArenaSize = 4096u - kDmtaArenaOffset;
			const size_t effArenaSize = ((res0 & kDmtaFlagHasModTrailer) != 0u) ?
				(kDmtaArenaSize - kDmtaModTrailerSize) : kDmtaArenaSize;
			bool gotCs = false;
			uint8_t csGamut = kRgbGamutUnknown;
			uint8_t csNonStd = 0u;
			bool gotIgnoreAlpha = false;
			for (uint32_t k = 0u; k < 32u; k++) {
				const uint32_t *ent = u32 + 8u + k * 3u;
				const uint32_t eKey = ent[0];
				const uint16_t eOff = static_cast<uint16_t>(ent[1] & 0xFFFFu);
				const uint16_t eLen = static_cast<uint16_t>((ent[1] >> 16) & 0xFFFFu);
				const uint32_t eFlg = ent[2];
				if (eFlg != 1u || eLen == 0u)
					continue;
				if (static_cast<size_t>(eOff) + static_cast<size_t>(eLen) > effArenaSize)
					continue;
				const uint8_t *valPtr = bytes + kDmtaArenaOffset + eOff;
				if (eKey == 1u && eLen == 16u) {
					/* META_COLORSPACE_INFO_KEY: 16B CM_ColorSpaceInfo {prim, tf, mat, range} */
					const uint32_t prim = ReadLeU32(valPtr + 0u);
					const uint32_t tf   = ReadLeU32(valPtr + 4u);
					const uint32_t rng  = ReadLeU32(valPtr + 12u);
					ClassifyCmColorSpace(prim, tf, rng, csGamut, csNonStd);
					gotCs = (prim != 0u || tf != 0u || rng != 0u);
				} else if ((eKey == 1u || eKey == 2u) && eLen == 4u && !gotCs) {
					/* Compact 4B CM_ColorSpaceType bitfield: [7:0]=prim, [15:8]=tf, [23:21]=range */
					const uint32_t packed = ReadLeU32(valPtr);
					if (packed != 0u) {
						const uint32_t prim = packed & 0xFFu;
						const uint32_t tf   = (packed >> 8u) & 0xFFu;
						const uint32_t rng  = (packed >> 21u) & 0x7u;
						ClassifyCmColorSpace(prim, tf, rng, csGamut, csNonStd);
						gotCs = true;
					}
				} else if (eKey == 12u && eLen == 4u) {
					/* META_ALPHA_KEY (12) = ATTRKEY_FORCE_GLOBAL_ALPHA:
					 * Match donor Huawei VDI hdmd::HasIgnoreAlphaAttr (@0x208214):
					 * value == 255 (0xFF) disables per-pixel alpha even on RGBA_8888. */
					gotIgnoreAlpha = (ReadLeI32(valPtr) == 255);
				}
			}
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			const uint32_t seq2 = __atomic_load_n(&u32[3], __ATOMIC_ACQUIRE);
			if (seq2 == seq1) {
				if (gotCs) {
					out.hasColorSpace = true;
					out.rgbGamutClass = csGamut;
					out.nonStdTransfer = csNonStd;
				}
				if (gotIgnoreAlpha)
					out.ignorePixelAlpha = true;
			}
		}
	}
	(void)::munmap(mp, 4096u);
}

int32_t NormalizeComposerPixelFormat(int32_t fmt)
{
	switch (fmt) {
	case 1:          /* Android HAL_PIXEL_FORMAT_RGBA_8888 */
		return 12;
	case 2:          /* Android HAL_PIXEL_FORMAT_RGBX_8888 */
		return 11;
	case 4:          /* Android HAL_PIXEL_FORMAT_RGB_565 */
		return 3;
	case 43:         /* Android HAL_PIXEL_FORMAT_RGBA_1010102 */
		return 34;
	case 54:         /* Android HAL_PIXEL_FORMAT_YCBCR_P010 */
		return 35;
	case 0x32315659: /* Android HAL_PIXEL_FORMAT_YV12 */
		return 29;
	default:
		return fmt;
	}
}

void vlog(const char *format, ...);

uint64_t ResolveComposerBufferModifier(const BufferHandle &buffer, int fd, int32_t normFmt,
	const char *caller, uint32_t devId)
{
	if (dijun_bh_has_djmd_tag(buffer))
		return dijun_bh_extract_drm_modifier(buffer);
	if (fd >= 0) {
		DmtaTailProbeResult pr;
		ProbeDmtaTailPage(fd, buffer.width, buffer.height, buffer.stride,
			normFmt, buffer.size, pr);
		if (pr.hasDmta && pr.hasModTrailer) {
			if (pr.modTrailerValid)
				return pr.modifier;
			vlog("%s dev=%u dmta-mod-corrupt %dx%d stride=%d fmt=%d",
				caller, devId, buffer.width, buffer.height, buffer.stride, normFmt);
			return DRM_FORMAT_MOD_INVALID;
		}
	}
	return DRM_FORMAT_MOD_LINEAR;
}

bool IsComposerP010Format(int32_t fmt)
{
	return fmt == 35 || fmt == 36;
}

uint32_t LayerColorToArgb8888(const LayerColor &c)
{
	return (static_cast<uint32_t>(c.a) << 24u) |
		(static_cast<uint32_t>(c.r) << 16u) |
		(static_cast<uint32_t>(c.g) << 8u) |
		static_cast<uint32_t>(c.b);
}

constexpr int32_t kCompTypeTunnel = 6;
constexpr int32_t kCompTypeSolidColor = 7;

bool IsSolidColorComp(V1_0::CompositionType t)
{
	return static_cast<int32_t>(t) == kCompTypeSolidColor;
}

bool IsTunnelComp(V1_0::CompositionType t)
{
	return static_cast<int32_t>(t) == kCompTypeTunnel;
}

bool IsHwcDirectResolved(V1_0::CompositionType t)
{
	return t == V1_0::COMPOSITION_DEVICE || IsTunnelComp(t) || IsSolidColorComp(t);
}

struct VdiLayer {
	bool active;
	bool bufferSet;
	bool visible;
	bool preMulti;
	bool explicitColorMeta;
	uint64_t bufferSeq;
	uint32_t layerId;
	int32_t dupFd;
	int32_t acquireFence;
	int32_t width;
	int32_t height;
	int32_t stride;
	int32_t format;
	uint64_t modifier;
	IRect srcRect;
	IRect dstRect;
	uint32_t zorder;
	uint32_t alpha;
	BlendType blendType;
	TransformType transform;
	V1_0::CompositionType requestedCompType;
	V1_0::CompositionType resolvedCompType;
	int assignedPlane;
	int32_t assignedRchId;
	uint32_t assignedZpos;
	uint32_t prebuiltFbId;
	int32_t colorSpace;
	int32_t isHdrLayer;
	bool hasExplicitTransfer;
	int32_t explicitTransferCs;
	bool explicitTransferIsHdr;
	bool hasMetadataType;
	int32_t metadataType;
	float hdrHeadroom;
	struct dijun_vdi_hdr_meta_input hdrMeta;
	LayerColor solidColor;
	MaskInfo maskInfo;
	uint32_t bufferSize;
	IRect dmtaCrop;
	int32_t hasDmtaCrop;
	uint32_t dmtaSliceH;
	uint32_t hasDmtaTail;
	uint8_t requiresCb1GpuReshape;
	uint32_t dyn_hdrProfile;
	uint8_t hasDynHdrRpuMeta;
	struct dijun_dyn_hdr_rpu_meta dyn_hdrRpuMeta;
	uint8_t hasCb1Cmv4Meta;
	struct dijun_cb1_cmv4_ext_meta cb1Cmv4Meta;
	uint8_t hasVisibleRegion;
	uint8_t visibleRegionCount; /* 0=empty/occluded, 1=single rect in visibleRegionRect, 2=multi-rect */
	IRect visibleRegionRect;
	uint8_t dmabufSyncSkip;
	uint8_t dmabufCpuWrite;
	uint8_t isProtected;
	int32_t rawDataspace;
	uint8_t perFrameRgbGamut;
	uint8_t perFrameNonStdTransfer;
	uint8_t dmtaRgbGamut;
	uint8_t dmtaNonStdTransfer;
	uint8_t dmtaColorParsed;
	uint8_t dmtaIgnoreAlpha;
};

static bool LayerVisibleRegionRestrictsDst(const VdiLayer &L,
	int32_t dstX, int32_t dstY, int32_t dstW, int32_t dstH)
{
	if (L.hasVisibleRegion == 0u)
		return false;
	if (L.visibleRegionCount == 0u || L.visibleRegionCount > 1u)
		return true;
	const IRect &vr = L.visibleRegionRect;
	if (vr.w <= 0 || vr.h <= 0 || dstW <= 0 || dstH <= 0)
		return true;
	const int64_t vx1 = vr.x;
	const int64_t vy1 = vr.y;
	const int64_t vx2 = vx1 + vr.w;
	const int64_t vy2 = vy1 + vr.h;
	const int64_t dx1 = dstX;
	const int64_t dy1 = dstY;
	const int64_t dx2 = dx1 + dstW;
	const int64_t dy2 = dy1 + dstH;
	return (vx1 > dx1 || vy1 > dy1 || vx2 < dx2 || vy2 < dy2);
}

/* MOD11-W2 SpatialDap Vision Profile 5 (IPT-PQ-C2) & Profile 7 FEL Color-Space Hard Guard:
 * Independently classifies raw NAL_UNSPEC62 RPU payload bytes so Profile 5 (IPT-PQ-C2)
 * and Profile 7 FEL NEVER slip into DPU BT.2020 PQ single-layer direct scanout.
 * Returns route: 0=NONE, 1=DMTA_DIRECT (P8.1/P8.4/P7 BL-MEL), 2=CB1_GPU_RESHAPE (P5/P7 FEL). */
static uint32_t ClassifyDynHdrRpuPayloadForComposer(const uint8_t *buf, size_t len, uint32_t *outProfile)
{
	if (outProfile != nullptr)
		*outProfile = 0u;
	if (buf == nullptr || len < 7u)
		return 0u;
	size_t pos = 0u;
	bool hasRpuPrefix = false;
	if (len >= 4u && buf[0] == 0u && buf[1] == 0u && buf[2] == 0u && buf[3] == 1u) {
		pos = 4u;
		hasRpuPrefix = true;
	} else if (len >= 3u && buf[0] == 0u && buf[1] == 0u && buf[2] == 1u) {
		pos = 3u;
		hasRpuPrefix = true;
	}
	if (pos + 2u < len && (((buf[pos] >> 1) & 0x3Fu) == 62u)) {
		pos += 2u;
		hasRpuPrefix = true;
	}

	uint8_t rbsp[32];
	size_t rn = 0u;
	unsigned zeros = 0u;
	for (size_t i = pos; i < len && rn < sizeof(rbsp); ++i) {
		uint8_t b = buf[i];
		if (zeros >= 2u && b == 0x03u) {
			zeros = 0u;
			continue;
		}
		rbsp[rn++] = b;
		zeros = (b == 0u) ? (zeros + 1u) : 0u;
	}
	if (rn >= 1u && rbsp[0] == 0x19u)
		hasRpuPrefix = true;
	if (!hasRpuPrefix) {
		/* Legacy opaque non-bitstream DMTA_KEY_DYN_HDR_RPU marker (no Annex-B/NAL62/0x19 prefix):
		 * Real VPU/codec streams always carry Annex-B/NAL62/0x19 RPU or authoritative DOVR key. */
		return 1u;
	}
	if (rn < 5u || rbsp[0] != 0x19u) {
		/* Fail-closed: truncated or malformed RPU bitstream never enters BT.2020 PQ direct scanout. */
		if (outProfile != nullptr)
			*outProfile = 0u;
		return 2u;
	}

	const uint8_t *bits = rbsp + 1u;
	const size_t totalBits = (rn - 1u) * 8u;
	size_t bp = 0u;
	auto getBits = [&](unsigned n) -> uint32_t {
		if (n == 0u || bp + n > totalBits)
			return 0u;
		uint32_t v = 0u;
		for (unsigned k = 0u; k < n; ++k) {
			size_t p = bp++;
			v = (v << 1) | ((bits[p >> 3] >> (7u - (p & 7u))) & 1u);
		}
		return v;
	};
	auto getUe = [&]() -> uint32_t {
		unsigned z = 0u;
		while (bp < totalBits && getBits(1u) == 0u) {
			z++;
			if (z > 24u)
				return 0u;
		}
		if (z == 0u)
			return 0u;
		return ((1u << z) - 1u) + getBits(z);
	};

	const uint32_t rpuType = getBits(6u);
	const uint32_t rpuFmt = getBits(11u);
	if (rpuType != 2u) {
		if (outProfile != nullptr)
			*outProfile = 0u;
		return 2u;
	}
	const uint32_t vdrProf = getBits(4u);
	(void)getBits(4u);
	const uint32_t seqPres = getBits(1u);

	if (vdrProf == 0u) {
		if (outProfile != nullptr)
			*outProfile = 5u;
		return 2u;
	}

	uint32_t extMap04 = 0u;
	uint32_t disableResidual = (vdrProf == 1u) ? 0u : 1u;
	if (seqPres != 0u) {
		(void)getBits(1u);
		const uint32_t coefType = getBits(2u);
		if (coefType == 0u)
			(void)getUe();
		(void)getBits(2u);
		(void)getBits(1u);
		if ((rpuFmt & 0x700u) == 0u) {
			(void)getUe();
			const uint32_t elRaw = getUe();
			(void)getUe();
			extMap04 = (elRaw >> 4u) & 0x1Fu;
			(void)getBits(1u);
			(void)getBits(3u);
			(void)getBits(1u);
			disableResidual = getBits(1u);
		}
	}

	if (vdrProf == 1u) {
		if (disableResidual == 0u) {
			if (outProfile != nullptr)
				*outProfile = 71u;
			return 2u;
		}
		if (outProfile != nullptr)
			*outProfile = 70u;
		return 1u;
	}
	if (vdrProf == 2u) {
		if (outProfile != nullptr)
			*outProfile = (extMap04 == 4u) ? 84u : 81u;
		return 1u;
	}
	/* Unknown vdr_rpu_profile in valid 0x19 RPU header: fail-closed to GPU reshape. */
	if (outProfile != nullptr)
		*outProfile = 0u;
	return 2u;
}

IRect ResolveEffectiveLayerSrcRect(const VdiLayer &L)
{
	IRect eff;
	eff.x = L.srcRect.x;
	eff.y = L.srcRect.y;
	eff.w = L.srcRect.w > 0 ? L.srcRect.w : L.width;
	eff.h = L.srcRect.h > 0 ? L.srcRect.h : L.height;
	if (L.hasDmtaCrop == 0)
		return eff;

	const int64_t ex1 = eff.x;
	const int64_t ey1 = eff.y;
	const int64_t ex2 = ex1 + eff.w;
	const int64_t ey2 = ey1 + eff.h;

	const int64_t dx1 = L.dmtaCrop.x;
	const int64_t dy1 = L.dmtaCrop.y;
	const int64_t dx2 = dx1 + L.dmtaCrop.w;
	const int64_t dy2 = dy1 + L.dmtaCrop.h;

	if (ex1 < dx1 || ey1 < dy1 || ex2 > dx2 || ey2 > dy2) {
		const int64_t ix1 = ex1 > dx1 ? ex1 : dx1;
		const int64_t iy1 = ey1 > dy1 ? ey1 : dy1;
		const int64_t ix2 = ex2 < dx2 ? ex2 : dx2;
		const int64_t iy2 = ey2 < dy2 ? ey2 : dy2;
		if (ix2 > ix1 && iy2 > iy1) {
			eff.x = static_cast<int32_t>(ix1);
			eff.y = static_cast<int32_t>(iy1);
			eff.w = static_cast<int32_t>(ix2 - ix1);
			eff.h = static_cast<int32_t>(iy2 - iy1);
		}
	}
	return eff;
}

struct DisplaySlot {
	bool connected;   /* 向 RS 上报的独立屏幕连接态（扩展模式下=1，镜像模式下=0） */
	bool hwConnected; /* 底层 DP-1 物理链路与 KMS 就绪态（镜像模式下保持=1 零 close(card0)） */
	bool explicitPowerOff;
	bool isVirtualWb;
	struct dijun_vdi kms;
	struct dijun_vdi_client_buffer client;
	uint64_t clientModifier;
	int32_t clientAcquireFence;
	bool clientBufferSet;
	bool clientHasStatId;
	uint64_t clientStatDev;
	uint64_t clientStatIno;
	int64_t clientStatSize;
	uint32_t clientBufferSize;
	uint32_t clientHasDmtaTail;
	uint8_t clientDmabufSyncSkip;
	uint8_t clientDmabufCpuWrite;
	uint64_t clientBufferSeq;
	uint64_t lastCommittedClientSeq;
	uint8_t lastCommitMode; /* 0=none, 1=client, 2=overlay, 3=mixed */
	uint32_t lastMixedDeviceCount;
	uint32_t preparedActiveCount;
	uint32_t lastMixedActiveCount;
	uint64_t preparedClientTailSig;
	uint64_t lastMixedClientTailSig;
	uint64_t staleMixedHoldCount;
	uint64_t staleMixedHoldTotal;
	uint32_t preparedResolvedCount;
	uint32_t preparedResolvedIds[kMaxLayers];
	int32_t preparedResolvedTypes[kMaxLayers];
	uint32_t lastMixedResolvedCount;
	uint32_t lastMixedResolvedIds[kMaxLayers];
	int32_t lastMixedResolvedTypes[kMaxLayers];
	/* COMP-BUG-01: Dedicated VirtualDisplay WB1 output slot strictly isolated from client */
	struct dijun_vdi_client_buffer wbOutput;
	uint64_t wbOutputModifier;
	int32_t wbOutputAcquireFence;
	bool wbOutputBufferSet;
	bool preparedOverlay;
	bool preparedMixed;
	bool forceProtectedBlackOnly;
	bool lastPrepareHadZeroLayers;
	uint64_t transientEmptyHoldCount;
	uint32_t mixedDeviceCount;
	int32_t mixedClientRchId;
	uint32_t layerCount;
	VdiLayer layers[kMaxLayers];
	std::vector<uint32_t> compChangeLayers;
	std::vector<int32_t> compChangeTypes;
	std::vector<uint32_t> pendingReleaseLayers;
	std::vector<int32_t> pendingReleaseFences;
	struct dijun_vdi_hdr_meta_input hdrInput;
	struct dijun_vdi_hdr_meta_input displayHdrInput;
	float displayUltrahdrHeadroom;
	bool hdrDirty;
	uint32_t dpMirrorOkCount;
	uint32_t dpMirrorErrCount;

	void InitDefaults(bool isExternal)
	{
		connected = false;
		hwConnected = false;
		explicitPowerOff = false;
		isVirtualWb = false;
		std::memset(&kms, 0, sizeof(kms));
		kms.fd = -1;
		kms.shared_fd = isExternal ? 1 : 0;
		kms.is_external = isExternal ? 1 : 0;
		kms.entry_managed_layers = isExternal ? 0u : 1u;
		kms.active_client_fd = -1;
		kms.video_plane_idx = -1;
		kms.last_client_rch_id = -1;
		kms.handoff_extra_frames = isExternal ? 0 : 1;
		kms.settle_ms = isExternal ? 0 : 34;
		kms.handoff_budget_ms = 1500;
		client = {-1, 0, 0, 0, 0};
		clientModifier = 0ULL;
		clientAcquireFence = -1;
		clientBufferSet = false;
		clientHasStatId = false;
		clientStatDev = 0ULL;
		clientStatIno = 0ULL;
		clientStatSize = 0;
		clientBufferSize = 0u;
		clientHasDmtaTail = 0u;
		clientDmabufSyncSkip = 0u;
		clientDmabufCpuWrite = 0u;
		clientBufferSeq = 0ULL;
		lastCommittedClientSeq = 0ULL;
		lastCommitMode = 0u;
		lastMixedDeviceCount = 0u;
		preparedActiveCount = 0u;
		lastMixedActiveCount = 0u;
		preparedClientTailSig = 0ULL;
		lastMixedClientTailSig = 0ULL;
		staleMixedHoldCount = 0ULL;
		staleMixedHoldTotal = 0ULL;
		preparedResolvedCount = 0u;
		lastMixedResolvedCount = 0u;
		std::memset(preparedResolvedIds, 0, sizeof(preparedResolvedIds));
		std::memset(preparedResolvedTypes, 0, sizeof(preparedResolvedTypes));
		std::memset(lastMixedResolvedIds, 0, sizeof(lastMixedResolvedIds));
		std::memset(lastMixedResolvedTypes, 0, sizeof(lastMixedResolvedTypes));
		wbOutput = {-1, 0, 0, 0, 0};
		wbOutputModifier = 0ULL;
		wbOutputAcquireFence = -1;
		wbOutputBufferSet = false;
		preparedOverlay = false;
		preparedMixed = false;
		forceProtectedBlackOnly = false;
		lastPrepareHadZeroLayers = false;
		transientEmptyHoldCount = 0ULL;
		mixedDeviceCount = 0u;
		mixedClientRchId = -1;
		layerCount = 0;
		std::memset(&hdrInput, 0, sizeof(hdrInput));
		std::memset(&displayHdrInput, 0, sizeof(displayHdrInput));
		displayUltrahdrHeadroom = 1.0f;
		hdrDirty = false;
		dpMirrorOkCount = 0u;
		dpMirrorErrCount = 0u;
		for (uint32_t i = 0; i < kMaxLayers; i++) {
			std::memset(&layers[i], 0, sizeof(layers[i]));
			layers[i].dupFd = -1;
			layers[i].acquireFence = -1;
			layers[i].assignedPlane = -1;
			layers[i].assignedRchId = -1;
		}
	}
};

struct PendingAsyncModeCb {
	ModeCallback cb;
	void *data;
	uint32_t modeId;
	uint64_t periodNs;
};

constexpr uint32_t kAsyncModeQueueCap = 16u;

struct VdiState {
	DisplaySlot displays[kMaxDisplays];
	DisplaySlot virtWbSlot;
	struct dijun_wb_engine wbEngine;
	HotPlugCallback hotplug;
	void *hotplugData;
	uint64_t hotplugGen;
	uint64_t hotplugReportedGen;

	/* HWC 可选事件回调槽位（独立叶锁 cbLock，绝不嵌套获取其他锁） */
	std::mutex cbLock;
	RefreshCallback refreshCb;
	void *refreshData;
	HwcEventCallback hwcEventCb;
	void *hwcEventData;
	SeamlessChangeCallback seamlessCb;
	void *seamlessData;
	VBlankIdleCallback vblankIdleCb;
	void *vblankIdleData;

	/* VSync 字段仅受 vsyncLock 保护，锁序：state.lock -> state.vsyncLock */
	std::mutex vsyncLock;
	VBlankCallback vblank[kMaxDisplays];
	void *vblankData[kMaxDisplays];
	void *vblankRefBase[kMaxDisplays];
	bool vblankDataRetained[kMaxDisplays];
	bool vsyncEnabled[kMaxDisplays];
	bool vsyncThreadStarted;
	bool vsyncStopRequested;
	int stopEventFd;
	int ctrlEventFd;
	pthread_t vsyncThread;
	int vsyncCardFd;
	bool vsyncHwEventEnabled;
	uint32_t vsyncCrtcId[kMaxDisplays];
	uint64_t vsyncPeriodNs[kMaxDisplays];
	bool vsyncReady[kMaxDisplays];
	bool vsyncPoweredOn[kMaxDisplays];
	bool vsyncPoweringDown[kMaxDisplays];
	bool vsyncInModeset[kMaxDisplays];
	int vsyncQueueInFlight[kMaxDisplays];
	int vsyncCbInFlight[kMaxDisplays];
	uint64_t vsyncModesetGen[kMaxDisplays];
	std::condition_variable vsyncInFlightCv;
	std::atomic<uint32_t> vsyncEinvalCount{0};

	/* DP-1 热插拔监听线程字段仅受 hpdLock 保护，锁序：state.lock -> state.hpdLock */
	std::mutex hpdLock;
	bool hpdThreadStarted;
	bool hpdStopRequested;
	int hpdStopEventFd;
	int hpdWakeEventFd;
	int hpdNetlinkFd;
	pthread_t hpdThread;

	/* LTPO Phase B 异步自刷新工作器控制字段，锁序：state.lock -> state.ltpoLock */
	std::mutex ltpoLock;
	std::condition_variable ltpoInFlightCv;
	bool ltpoThreadStarted;
	bool ltpoStopRequested;
	bool ltpoIoctlInFlight;
	uint64_t ltpoActivityGen;
	bool ltpoPendingResultValid;
	uint64_t ltpoPendingSnapGen;
	struct dijun_vdi_phaseb_job ltpoPendingJob;
	int ltpoStopEventFd;
	int ltpoWakeEventFd;
	int ltpoTimerFd;
	int aodIpcFd;
	int touchInputFd;
	char aodIpcBoundPath[108];
	pthread_t ltpoThread;
	PendingAsyncModeCb asyncModeQ[kAsyncModeQueueCap];
	uint32_t asyncModeHead;
	uint32_t asyncModeCount;
	uint32_t asyncModeCbInFlight;
	EdgeDiagEntry edgeDiag[kEdgeDiagMaxEntries];
	uint32_t edgeDiagCount;
	std::atomic<bool> fpAnimActiveFlag{false};
	std::atomic<uint64_t> fpAnimStepStartMs{0ull};
	std::atomic<bool> earlyPreOnActiveFlag{false};
	bool fodPreonThreadStarted;
	bool fodPreonStopRequested;
	std::atomic<bool> fodPreonExited{true};
	int fodPreonStopEventFd;
	char fodPreonPath[256];
	const struct dijun_fod_early_preon_page *fodPreonMap;
	pthread_t fodPreonThread;
	std::atomic<uint32_t> powerUrgentWaiters{0u};
	std::atomic<uint32_t> aodIpcCoalescedPairs{0u};
	std::atomic<uint32_t> urgentWakeYields{0u};
	std::atomic<uint32_t> asyncModeQueueFullRejects{0u};
	std::atomic<uint64_t> lastWakeLockWaitUs{0ull};
	std::atomic<uint64_t> maxWakeLockWaitUs{0ull};
	std::mutex aodIpcDrainLock;

	std::mutex lock;

	VdiState()
		: hotplug(nullptr), hotplugData(nullptr),
		  hotplugGen(0), hotplugReportedGen(0),
		  refreshCb(nullptr), refreshData(nullptr),
		  hwcEventCb(nullptr), hwcEventData(nullptr),
		  seamlessCb(nullptr), seamlessData(nullptr),
		  vblankIdleCb(nullptr), vblankIdleData(nullptr),
		  vsyncThreadStarted(false), vsyncStopRequested(false),
		  stopEventFd(-1), ctrlEventFd(-1), vsyncCardFd(-1),
		  vsyncHwEventEnabled(true),
		  hpdThreadStarted(false), hpdStopRequested(false),
		  hpdStopEventFd(-1), hpdWakeEventFd(-1), hpdNetlinkFd(-1),
		  ltpoThreadStarted(false), ltpoStopRequested(false),
		  ltpoIoctlInFlight(false), ltpoActivityGen(0),
		  ltpoPendingResultValid(false), ltpoPendingSnapGen(0),
		  ltpoStopEventFd(-1), ltpoWakeEventFd(-1),
		  ltpoTimerFd(-1), aodIpcFd(-1), touchInputFd(-1),
		  asyncModeHead(0u), asyncModeCount(0u), asyncModeCbInFlight(0u),
		  edgeDiagCount(0u),
		  fodPreonThreadStarted(false), fodPreonStopRequested(false),
		  fodPreonStopEventFd(-1), fodPreonMap(nullptr)
	{
		std::memset(aodIpcBoundPath, 0, sizeof(aodIpcBoundPath));
		std::memset(fodPreonPath, 0, sizeof(fodPreonPath));
		std::memset(&fodPreonThread, 0, sizeof(fodPreonThread));
		std::memset(&ltpoPendingJob, 0, sizeof(ltpoPendingJob));
		std::memset(&ltpoThread, 0, sizeof(ltpoThread));
		std::memset(asyncModeQ, 0, sizeof(asyncModeQ));
		std::memset(edgeDiag, 0, sizeof(edgeDiag));
		displays[0].InitDefaults(false);
		displays[1].InitDefaults(true);
		virtWbSlot.InitDefaults(true);
		virtWbSlot.isVirtualWb = true;
		std::memset(&wbEngine, 0, sizeof(wbEngine));
		for (uint32_t d = 0; d < kMaxDisplays; d++) {
			vblank[d] = nullptr;
			vblankData[d] = nullptr;
			vblankRefBase[d] = nullptr;
			vblankDataRetained[d] = false;
			vsyncEnabled[d] = false;
			vsyncCrtcId[d] = 0;
			vsyncPeriodNs[d] = (d == 0u) ? 8333333ULL : 16666667ULL;
			vsyncReady[d] = false;
			vsyncPoweredOn[d] = false;
			vsyncPoweringDown[d] = false;
			vsyncInModeset[d] = false;
			vsyncQueueInFlight[d] = 0;
			vsyncCbInFlight[d] = 0;
			vsyncModesetGen[d] = 0;
		}
		std::memset(&vsyncThread, 0, sizeof(vsyncThread));
		std::memset(&hpdThread, 0, sizeof(hpdThread));
	}
};

struct PendingVBlankRelease {
	void *refBase;
	void *data;
	void *owner;
	bool retained;
};

#ifdef DIJUN_HOST_TEST
using VBlankTestRefHook = void (*)(void *data);
std::atomic<VBlankTestRefHook> g_testVblankIncHook{nullptr};
std::atomic<VBlankTestRefHook> g_testVblankDecHook{nullptr};
#else
using OhosRefBaseOpFn = void (*)(void *refBase, const void *id);
pthread_once_t g_refBaseOpsOnce = PTHREAD_ONCE_INIT;
OhosRefBaseOpFn g_ohosIncStrongRef = nullptr;
OhosRefBaseOpFn g_ohosDecStrongRef = nullptr;

void InitRefBaseOps(void)
{
	g_ohosIncStrongRef = reinterpret_cast<OhosRefBaseOpFn>(
		dlsym(RTLD_DEFAULT, "_ZN4OHOS7RefBase12IncStrongRefEPKv"));
	g_ohosDecStrongRef = reinterpret_cast<OhosRefBaseOpFn>(
		dlsym(RTLD_DEFAULT, "_ZN4OHOS7RefBase12DecStrongRefEPKv"));
	if (g_ohosIncStrongRef == nullptr || g_ohosDecStrongRef == nullptr) {
		int flags = RTLD_LAZY;
#ifdef RTLD_NOLOAD
		flags |= RTLD_NOLOAD;
#endif
		void *h = dlopen("libutils.z.so", flags);
		if (h == nullptr)
			h = dlopen("/system/lib64/chipset-pub-sdk/libutils.z.so", flags);
		if (h == nullptr)
			h = dlopen("/system/lib64/libutils.z.so", flags);
		if (h != nullptr) {
			if (g_ohosIncStrongRef == nullptr)
				g_ohosIncStrongRef = reinterpret_cast<OhosRefBaseOpFn>(
					dlsym(h, "_ZN4OHOS7RefBase12IncStrongRefEPKv"));
			if (g_ohosDecStrongRef == nullptr)
				g_ohosDecStrongRef = reinterpret_cast<OhosRefBaseOpFn>(
					dlsym(h, "_ZN4OHOS7RefBase12DecStrongRefEPKv"));
		}
	}
}

void *ResolveVBlankRefBaseTarget(VBlankCallback cb, void *data)
{
	if (cb == nullptr || data == nullptr)
		return nullptr;
	(void)pthread_once(&g_refBaseOpsOnce, InitRefBaseOps);
	if (g_ohosIncStrongRef == nullptr || g_ohosDecStrongRef == nullptr)
		return nullptr;
	Dl_info cbInfo;
	std::memset(&cbInfo, 0, sizeof(cbInfo));
	if (dladdr(reinterpret_cast<const void *>(cb), &cbInfo) == 0 ||
	    cbInfo.dli_fname == nullptr ||
	    std::strstr(cbInfo.dli_fname, "display_composer") == nullptr) {
		return nullptr;
	}
	const char *const *vptrSlot = reinterpret_cast<const char *const *>(data);
	const char *vptr = *vptrSlot;
	if (vptr == nullptr)
		return nullptr;
	Dl_info vtInfo;
	std::memset(&vtInfo, 0, sizeof(vtInfo));
	if (dladdr(reinterpret_cast<const void *>(vptr), &vtInfo) == 0)
		return nullptr;
	const int64_t vbaseOff = *reinterpret_cast<const int64_t *>(vptr - 0x18);
	if (vbaseOff < -4096 || vbaseOff > 4096 || (vbaseOff & 7) != 0)
		return nullptr;
	return reinterpret_cast<void *>(reinterpret_cast<uintptr_t>(data) +
				       static_cast<ptrdiff_t>(vbaseOff));
}
#endif

bool RetainVBlankData(VBlankCallback cb, void *data, const void *owner, void **outRefBase)
{
	if (outRefBase != nullptr)
		*outRefBase = nullptr;
	if (cb == nullptr || data == nullptr)
		return false;
#ifdef DIJUN_HOST_TEST
	(void)owner;
	VBlankTestRefHook incHook = g_testVblankIncHook.load(std::memory_order_acquire);
	VBlankTestRefHook decHook = g_testVblankDecHook.load(std::memory_order_acquire);
	if (incHook != nullptr && decHook != nullptr) {
		incHook(data);
		if (outRefBase != nullptr)
			*outRefBase = data;
		return true;
	}
	return false;
#else
	void *refBase = ResolveVBlankRefBaseTarget(cb, data);
	if (refBase == nullptr || g_ohosIncStrongRef == nullptr)
		return false;
	g_ohosIncStrongRef(refBase, owner);
	if (outRefBase != nullptr)
		*outRefBase = refBase;
	return true;
#endif
}

void ReleasePendingVBlank(const PendingVBlankRelease &rel)
{
	if (!rel.retained || rel.refBase == nullptr)
		return;
#ifdef DIJUN_HOST_TEST
	(void)rel.data;
	(void)rel.owner;
	VBlankTestRefHook decHook = g_testVblankDecHook.load(std::memory_order_acquire);
	if (decHook != nullptr)
		decHook(rel.refBase);
#else
	(void)rel.data;
	if (g_ohosDecStrongRef != nullptr)
		g_ohosDecStrongRef(rel.refBase, rel.owner);
#endif
}

void WaitVsyncCbInFlightZeroVsyncLocked(VdiState &state, std::unique_lock<std::mutex> &vguard,
					 uint32_t devId)
{
	const bool inVsyncThread = state.vsyncThreadStarted &&
		pthread_equal(pthread_self(), state.vsyncThread) != 0;
	if (inVsyncThread)
		return;
	while (state.vsyncCbInFlight[devId] > 0)
		state.vsyncInFlightCv.wait(vguard);
}

VdiState &State()
{
	static VdiState state;

	return state;
}

void vlog(const char *format, ...)
{
	char message[384];
	va_list args;

	va_start(args, format);
	(void)vsnprintf(message, sizeof(message), format, args);
	va_end(args);
	dijun_sys_log(message);
}

void MirrorHiLog(int slot, int level, uint32_t minIntervalMs, const char *format, ...)
{
	char message[384];
	va_list args;

	va_start(args, format);
	(void)vsnprintf(message, sizeof(message), format, args);
	va_end(args);
	dijun_sys_hilog_mirror(slot, level, minIntervalMs, message);
}

const char *CommitModeName(uint8_t mode)
{
	switch (mode) {
	case 1u:
		return "client";
	case 2u:
		return "overlay";
	case 3u:
		return "mixed";
	default:
		return "none";
	}
}

/* r124：统一的失败行。所有失败返回都带 stage= 与 errno=，便于判"进来后停在哪"。 */
void fail_line(const char *entry, const char *stage, int err, int32_t rc)
{
	vlog("fail %s stage=%s errno=%d rc=%d", entry, stage, err, rc);
}

void judge_line(const char *phase, int32_t rc, int err, const char *format, ...);
void judge_ok(const char *phase, const char *format, ...);
void dump_state(const char *when);

void CloseFdSafe(int32_t &fd)
{
	if (fd >= 0) {
		(void)dijun_sys_close(fd);
		fd = -1;
	}
}

void ClearLayerSlot(VdiLayer &slot)
{
	CloseFdSafe(slot.dupFd);
	if (slot.acquireFence >= 0) {
		dijun_vdi_close_owned_fence(slot.acquireFence);
		slot.acquireFence = -1;
	}
	std::memset(&slot, 0, sizeof(slot));
	slot.dupFd = -1;
	slot.acquireFence = -1;
	slot.assignedPlane = -1;
	slot.assignedRchId = -1;
}

void ClearPendingReleaseFences(DisplaySlot &disp)
{
	for (size_t i = 0; i < disp.pendingReleaseFences.size(); i++) {
		if (disp.pendingReleaseFences[i] >= 0) {
			(void)dijun_sys_close(disp.pendingReleaseFences[i]);
			disp.pendingReleaseFences[i] = -1;
		}
	}
	disp.pendingReleaseLayers.clear();
	disp.pendingReleaseFences.clear();
}

void RefreshSlotStreamStateLocked(DisplaySlot &disp)
{
	const uint8_t active = (!disp.isVirtualWb &&
		(disp.layerCount > 0u || disp.clientBufferSet)) ? 1u : 0u;
	disp.kms.active_stream_has_layers = active;
	if (active == 0u)
		disp.kms.frame_prepare_in_flight = 0u;
}

void ClearSlotBuffersAndFences(DisplaySlot &disp)
{
	dijun_vdi_invalidate_borrowed_fd(&disp.kms, disp.client.fd);
	CloseFdSafe(disp.client.fd);
	if (disp.clientAcquireFence >= 0) {
		dijun_vdi_close_owned_fence(disp.clientAcquireFence);
		disp.clientAcquireFence = -1;
	}
	disp.client.width = 0;
	disp.client.height = 0;
	disp.client.stride = 0;
	disp.client.format = 0;
	disp.clientModifier = 0ULL;
	disp.clientBufferSet = false;
	disp.clientBufferSeq = 0ULL;
	disp.lastCommittedClientSeq = 0ULL;
	disp.lastCommitMode = 0u;
	disp.lastMixedDeviceCount = 0u;
	disp.preparedActiveCount = 0u;
	disp.lastMixedActiveCount = 0u;
	disp.preparedClientTailSig = 0ULL;
	disp.lastMixedClientTailSig = 0ULL;
	disp.staleMixedHoldCount = 0ULL;
	disp.staleMixedHoldTotal = 0ULL;
	disp.preparedResolvedCount = 0u;
	disp.lastMixedResolvedCount = 0u;
	CloseFdSafe(disp.wbOutput.fd);
	if (disp.wbOutputAcquireFence >= 0) {
		dijun_vdi_close_owned_fence(disp.wbOutputAcquireFence);
		disp.wbOutputAcquireFence = -1;
	}
	disp.wbOutput.width = 0;
	disp.wbOutput.height = 0;
	disp.wbOutput.stride = 0;
	disp.wbOutput.format = 0;
	disp.wbOutputModifier = 0ULL;
	disp.wbOutputBufferSet = false;
	for (uint32_t i = 0; i < kMaxLayers; i++) {
		if (disp.layers[i].active) {
			dijun_vdi_invalidate_borrowed_fd(&disp.kms, disp.layers[i].dupFd);
			ClearLayerSlot(disp.layers[i]);
		}
	}
	disp.layerCount = 0;
	disp.preparedOverlay = false;
	disp.preparedMixed = false;
	disp.mixedDeviceCount = 0u;
	disp.mixedClientRchId = -1;
	disp.compChangeLayers.clear();
	disp.compChangeTypes.clear();
	ClearPendingReleaseFences(disp);
	RefreshSlotStreamStateLocked(disp);
}

void ClearAllBuffersAndFences(VdiState &state)
{
	for (uint32_t d = 0; d < kMaxDisplays; d++)
		ClearSlotBuffersAndFences(state.displays[d]);
	ClearSlotBuffersAndFences(state.virtWbSlot);
	state.virtWbSlot.kms.has_cmdlist_rch_pool = 0;
	state.virtWbSlot.kms.hw_plane_count = 0u;
	state.virtWbSlot.connected = false;
}

DisplaySlot *GetDisplayLocked(VdiState &state, uint32_t devId)
{
	if (devId == 0)
		return &state.displays[0];
	if (devId == 1 && state.displays[1].connected && state.displays[1].kms.init_state > 0)
		return &state.displays[1];
	if (devId == kVirtualDisplayId && state.virtWbSlot.connected)
		return &state.virtWbSlot;
	return nullptr;
}

VdiLayer *FindActiveLayer(DisplaySlot &disp, uint32_t layerId)
{
	if (layerId == 0 || layerId > kMaxLayers)
		return nullptr;
	VdiLayer &slot = disp.layers[layerId - 1];
	if (!slot.active || slot.layerId != layerId)
		return nullptr;
	return &slot;
}

void SignalEventFd(int fd)
{
	if (fd < 0)
		return;
	uint64_t one = 1;
	(void)dijun_sys_write(fd, reinterpret_cast<const char *>(&one), sizeof(one));
}

void DrainEventFd(int fd)
{
	if (fd < 0)
		return;
	uint64_t val = 0;
	while (dijun_sys_read(fd, reinterpret_cast<char *>(&val), sizeof(val)) ==
	       static_cast<long>(sizeof(val))) {
	}
}

/*
 * COMP-BUG-05 / b000041-T3: Full 12-entry D4 dihedral group mapping from OHOS HDI
 * TransformType to XRING O1 DPU DRM rotation bitmask.
 *
 * Byte-level verified across 4 chains (donor .130 librender_service.z.so, donor VDI,
 * XRING O1 kernel DPU/VEU drivers, and real-silicon IMG_0325 vs VID_024 t=862s):
 *   1) RS GPU draws CCW (-90/-180/-270), then RSUniRenderComposerAdapter::LayerRotate
 *      maps CCW degrees via @0x24f9e0 (90->3 ROTATE_270, 270->1 ROTATE_90) and
 *      @0x24fa00 into CW HDI TransformType (Flip first, then CW rotate in y-down
 *      screen coords, matching Android HAL_TRANSFORM_* and donor VDI @0x6386c/0x1febd0).
 *   2) XRING O1 DPU silicon (dpu_plane.c:461-497 + dpu_hw_rdma_ops.c:173-185 +
 *      veu_wdma.c:110-143) executes CW ROT_* first (DRM_MODE_ROTATE_90 -> ROT_90 = CW 90,
 *      DRM_MODE_ROTATE_270 -> ROT_270 = CW 270 == CCW 90), then H_FLIP/V_FLIP second
 *      (proven by veu_wdma.c:131-138: FLIP_H+CW90 -> ROT_90+V_FLIP, FLIP_V+CW90 ->
 *      ROT_90+H_FLIP). Swapping 90<->270 caused a 180-degree hardware overlay inversion.
 *
 * Exact 12-entry mapping (Flip-first CW HDI == CW-first-then-Flip XRING DPU):
 *   0 (NONE)         -> ROTATE_0
 *   1 (ROTATE_90)    -> ROTATE_90  (CW 90 == XRING ROT_90)
 *   2 (ROTATE_180)   -> ROTATE_180
 *   3 (ROTATE_270)   -> ROTATE_270 (CW 270 == CCW 90 == XRING ROT_270)
 *   4 (FLIP_H)       -> ROTATE_0   | REFLECT_X
 *   5 (FLIP_V)       -> ROTATE_0   | REFLECT_Y
 *   6 (FLIP_H_ROT90) -> ROTATE_90  | REFLECT_Y (CW 90 then V_FLIP == FLIP_H then CW 90)
 *   7 (FLIP_V_ROT90) -> ROTATE_90  | REFLECT_X (CW 90 then H_FLIP == FLIP_V then CW 90)
 *   8 (FLIP_H_ROT180)-> ROTATE_0   | REFLECT_Y
 *   9 (FLIP_V_ROT180)-> ROTATE_0   | REFLECT_X
 *  10 (FLIP_H_ROT270)-> ROTATE_270 | REFLECT_Y (CW 270 then V_FLIP == FLIP_H then CW 270)
 *  11 (FLIP_V_ROT270)-> ROTATE_270 | REFLECT_X (CW 270 then H_FLIP == FLIP_V then CW 270)
 */
uint32_t TransformToDrm(TransformType type)
{
	switch (static_cast<int32_t>(type)) {
	case 0: /* GRAPHIC_ROTATE_NONE */
		return DRM_MODE_ROTATE_0;
	case 1: /* GRAPHIC_ROTATE_90 (CW 90) */
		return DRM_MODE_ROTATE_90;
	case 2: /* GRAPHIC_ROTATE_180 */
		return DRM_MODE_ROTATE_180;
	case 3: /* GRAPHIC_ROTATE_270 (CW 270 == CCW 90) */
		return DRM_MODE_ROTATE_270;
	case 4: /* GRAPHIC_FLIP_H */
		return DRM_MODE_ROTATE_0 | DRM_MODE_REFLECT_X;
	case 5: /* GRAPHIC_FLIP_V */
		return DRM_MODE_ROTATE_0 | DRM_MODE_REFLECT_Y;
	case 6: /* GRAPHIC_FLIP_H_ROT90 */
		return DRM_MODE_ROTATE_90 | DRM_MODE_REFLECT_Y;
	case 7: /* GRAPHIC_FLIP_V_ROT90 */
		return DRM_MODE_ROTATE_90 | DRM_MODE_REFLECT_X;
	case 8: /* GRAPHIC_FLIP_H_ROT180 */
		return DRM_MODE_ROTATE_0 | DRM_MODE_REFLECT_Y;
	case 9: /* GRAPHIC_FLIP_V_ROT180 */
		return DRM_MODE_ROTATE_0 | DRM_MODE_REFLECT_X;
	case 10: /* GRAPHIC_FLIP_H_ROT270 */
		return DRM_MODE_ROTATE_270 | DRM_MODE_REFLECT_Y;
	case 11: /* GRAPHIC_FLIP_V_ROT270 */
		return DRM_MODE_ROTATE_270 | DRM_MODE_REFLECT_X;
	default:
		return 0;
	}
}

bool TransformNeeds90Or270(TransformType type)
{
	const int32_t t = static_cast<int32_t>(type);
	return t == 1 || t == 3 || t == 6 || t == 7 || t == 10 || t == 11;
}

uint32_t BlendToDrm(BlendType type)
{
	switch (type) {
	case BLEND_NONE:
	case BLEND_SRC:
		return DRM_MODE_BLEND_PIXEL_NONE;
	case BLEND_SRCOVER:
		/* OHOS BLEND_SRCOVER (3) is always premultiplied SrcOver (r = s + d*(1-sa)),
		 * matching donor Huawei libdisplay_composer_vdi_impl.z.so (SetLayerBlendType
		 * @0x0be4b0 maps 3->PREMULTIPLIED unconditionally; SetLayerPreMulti @0x0c0d7c
		 * returns DISPLAY_NOT_SUPPORT). Donor .130 RSSurfaceLayer (@0x356dd4) and
		 * RSRenderSurfaceLayer (@0x77607c) default preMulti_=false and HdiLayer
		 * (@0x2f7d50) sends SetLayerPreMulti(false) on every overlay; honoring that
		 * as DRM_MODE_BLEND_COVERAGE triggered XRING O1 DPU DPU_BLEND_CFG1
		 * (r = s*sa + d*(1-sa)), turning sa==0 Unity/EGL button boxes pure black. */
		return DRM_MODE_BLEND_PREMULTI;
	default:
		return 0xFFFFFFFFu;
	}
}

bool FormatHasPixelAlpha(int32_t ohosFormat)
{
	const uint32_t drmFmt = dijun_vdi_pixel_format_to_drm(ohosFormat, nullptr);
	return drmFmt == DRM_FORMAT_ABGR8888 ||
	       drmFmt == DRM_FORMAT_ARGB8888 ||
	       drmFmt == DRM_FORMAT_ABGR2101010 ||
	       drmFmt == DRM_FORMAT_ARGB2101010;
}

uint32_t ResolveLayerDrmBlend(BlendType type, int32_t ohosFormat, uint32_t alpha,
	bool ignorePixelAlpha)
{
	const uint32_t mode = BlendToDrm(type);
	if (mode == 0xFFFFFFFFu)
		return mode;
	/* Donor Huawei VDI HasPixelAlpha (@0x1fdb60) + HasIgnoreAlphaAttr (@0x208214):
	 * DMTA META_ALPHA_KEY (12) == 255 disables per-pixel alpha even on RGBA_8888. */
	if (ignorePixelAlpha && mode == DRM_MODE_BLEND_PREMULTI && alpha >= 65535u)
		return DRM_MODE_BLEND_PIXEL_NONE;
	/* Work around XRING O1 dpu_hw_mixer_ops.c:259 choosing DPU_BLEND_CFG10
	 * instead of DPU_BLEND_CFG0 when !has_pixel_alpha && PREMULTI && alpha < 255. */
	if (mode == DRM_MODE_BLEND_PREMULTI && alpha < 65535u && !FormatHasPixelAlpha(ohosFormat))
		return DRM_MODE_BLEND_COVERAGE;
	return mode;
}

uint64_t ComputeClientTailSig(VdiLayer *const *activeList, uint32_t pLen, uint32_t activeCount)
{
	uint64_t h = 14695981039346656037ULL;
	auto mix = [&](uint64_t v) {
		h ^= v;
		h *= 1099511628211ULL;
	};
	mix(pLen);
	mix(activeCount);
	for (uint32_t k = pLen; k < activeCount; k++) {
		const VdiLayer *L = activeList[k];
		const IRect effSrc = ResolveEffectiveLayerSrcRect(*L);
		mix(L->layerId);
		mix(L->bufferSet ? 1ULL : 0ULL);
		mix(L->bufferSeq);
		mix(static_cast<uint32_t>(L->dupFd));
		mix(static_cast<uint32_t>(L->format));
		mix(static_cast<uint32_t>(L->width));
		mix(static_cast<uint32_t>(L->height));
		mix(static_cast<uint32_t>(L->stride));
		mix(L->alpha);
		mix(L->zorder);
		mix(L->preMulti ? 1ULL : 0ULL);
		mix(L->dmtaIgnoreAlpha);
		mix(static_cast<uint32_t>(L->blendType));
		mix(static_cast<uint32_t>(L->requestedCompType));
		mix(static_cast<uint32_t>(L->resolvedCompType));
		mix(static_cast<uint32_t>(L->srcRect.x));
		mix(static_cast<uint32_t>(L->srcRect.y));
		mix(static_cast<uint32_t>(L->srcRect.w));
		mix(static_cast<uint32_t>(L->srcRect.h));
		mix(static_cast<uint32_t>(effSrc.x));
		mix(static_cast<uint32_t>(effSrc.y));
		mix(static_cast<uint32_t>(effSrc.w));
		mix(static_cast<uint32_t>(effSrc.h));
		mix(static_cast<uint32_t>(L->dstRect.x));
		mix(static_cast<uint32_t>(L->dstRect.y));
		mix(static_cast<uint32_t>(L->dstRect.w));
		mix(static_cast<uint32_t>(L->dstRect.h));
		mix(static_cast<uint32_t>(L->transform));
		mix(LayerColorToArgb8888(L->solidColor));
		mix(static_cast<uint32_t>(L->colorSpace));
		mix(L->visible ? 1ULL : 0ULL);
		mix(L->hasVisibleRegion);
		mix(L->visibleRegionCount);
		mix(static_cast<uint32_t>(L->visibleRegionRect.x));
		mix(static_cast<uint32_t>(L->visibleRegionRect.y));
		mix(static_cast<uint32_t>(L->visibleRegionRect.w));
		mix(static_cast<uint32_t>(L->visibleRegionRect.h));
		mix(L->modifier);
	}
	return h;
}

/* r124：60 s 热插拔调用探针（只报告调用状态，不做任何 DRM 操作）。 */
std::atomic<int> g_hotplug_calls(0);
std::atomic<int> g_unloading(0);
std::atomic<int> g_probe_reported(0);
std::atomic<int> g_retry_started;
std::atomic<int> g_retry_alive;
std::atomic<int> g_hotplug_reported;
int g_load_mono_ms;

#ifndef DIJUN_PROBE_RETRY_JOIN
#define DIJUN_PROBE_RETRY_JOIN 1
#endif

#if DIJUN_PROBE_RETRY_JOIN
pthread_mutex_t g_worker_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_worker_wake = PTHREAD_COND_INITIALIZER;
pthread_t g_probe_thread;
pthread_t g_retry_thread;
bool g_probe_joinable;
bool g_retry_joinable;

bool WorkerWaitForStop(int milliseconds)
{
	struct timespec deadline;
	int result = 0;

	pthread_mutex_lock(&g_worker_lock);
	if (g_unloading.load() == 0 && milliseconds > 0) {
		result = clock_gettime(CLOCK_REALTIME, &deadline);
		if (result == 0) {
			deadline.tv_sec += milliseconds / 1000;
			deadline.tv_nsec += static_cast<long>(milliseconds % 1000) * 1000000L;
			if (deadline.tv_nsec >= 1000000000L) {
				deadline.tv_sec++;
				deadline.tv_nsec -= 1000000000L;
			}
			while (g_unloading.load() == 0 && result == 0)
				result = pthread_cond_timedwait(&g_worker_wake, &g_worker_lock, &deadline);
		}
	}
	bool stopped = g_unloading.load() != 0 || (result != 0 && result != ETIMEDOUT);
	pthread_mutex_unlock(&g_worker_lock);
	return stopped;
}

int StartWorker(pthread_t &thread, bool &joinable, void *(*entry)(void *))
{
	pthread_mutex_lock(&g_worker_lock);
	int result = 0;
	if (g_unloading.load() != 0)
		result = ECANCELED;
	else if (!joinable) {
		result = pthread_create(&thread, nullptr, entry, nullptr);
		if (result == 0)
			joinable = true;
	}
	pthread_mutex_unlock(&g_worker_lock);
	return result;
}

void StopBacklightWorker(void);
void EnsureBacklightWorkerLocked(VdiState &state);
void SyncBacklightAsyncPolicyLocked(VdiState &state);
void AcquireBacklightSyncBarrierLocked(VdiState &state);
void ReleaseBacklightSyncBarrierLocked(VdiState &state);
void StopVsyncWorker(void);
void StopDpHpdWorker(void);
void StopLtpoPhaseBWorker(void);
void SignalLtpoWake(VdiState &state);
void AbsorbLtpoPendingResultLocked(VdiState &state);
void DrainLtpoInFlightLocked(VdiState &state, bool bumpGen);

bool StopAndJoinWorkers(void)
{
	StopBacklightWorker();
	StopLtpoPhaseBWorker();
	StopVsyncWorker();
	StopDpHpdWorker();
	pthread_mutex_lock(&g_worker_lock);
	g_unloading.store(1);
	pthread_cond_broadcast(&g_worker_wake);
	const bool join_probe = g_probe_joinable;
	const bool join_retry = g_retry_joinable;
	pthread_mutex_unlock(&g_worker_lock);
	bool complete = true;
	if (join_probe) {
		int result = pthread_equal(pthread_self(), g_probe_thread) ? EDEADLK :
			pthread_join(g_probe_thread, nullptr);
		vlog("worker-join name=probe rc=%d", result);
		complete = complete && result == 0;
	}
	if (join_retry) {
		int result = pthread_equal(pthread_self(), g_retry_thread) ? EDEADLK :
			pthread_join(g_retry_thread, nullptr);
		vlog("worker-join name=retry rc=%d", result);
		complete = complete && result == 0;
	}
	vlog("worker-stop probe=%d retry=%d joined=%d", join_probe, join_retry, complete);
	return complete;
}
#else
void ProbeSleepMs(int ms)
{
	struct timespec ts;

	if (ms <= 0)
		return;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
	(void)nanosleep(&ts, nullptr);
}
#endif

void SignalVsyncCtrl(VdiState &state)
{
	int ctrlFd = -1;

	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		ctrlFd = state.ctrlEventFd;
	}
	SignalEventFd(ctrlFd);
}

void OnKmsVblankGate(void *user, int inModeset, int poweredOnAfter)
{
	uint32_t d = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(user));
	if (d >= kMaxDisplays)
		return;
	VdiState &state = State();
	int ctrlFd = -1;
	{
		std::unique_lock<std::mutex> vguard(state.vsyncLock);
		state.vsyncModesetGen[d]++;
		state.vsyncInModeset[d] = (inModeset != 0);
		if (state.vsyncPoweringDown[d] || (inModeset != 0 && poweredOnAfter == 0)) {
			/* 灭屏/挂起（含 ON -> DOZE -> DOZE_SUSPEND 两步过渡）期间全程摘除 vsyncPoweredOn */
			state.vsyncPoweredOn[d] = false;
		} else if (inModeset == 0) {
			state.vsyncPoweredOn[d] = (poweredOnAfter != 0);
		}
		if (inModeset != 0) {
			/* 等待已在途的非阻塞 QUEUE_SEQUENCE ioctl (<2us) 排空后再进入 ALLOW_MODESET */
			while (state.vsyncQueueInFlight[d] > 0)
				state.vsyncInFlightCv.wait(vguard);
		}
		ctrlFd = state.ctrlEventFd;
	}
	SignalEventFd(ctrlFd);
}

static inline uint64_t SafeVblankPeriodNs(const struct dijun_vdi &kms)
{
	uint64_t p = dijun_vdi_get_vblank_period_ns(&kms);
	const uint64_t fallback = kms.is_external ? 16666667ULL : 8333333ULL;
	return p >= 1000000ULL ? p : fallback;
}

static uint64_t ClampMonotonicTsNs(uint32_t d, uint64_t rawTs)
{
	static std::atomic<uint64_t> g_lastVsyncTsNs[kMaxDisplays] = {{0}, {0}};
	uint64_t ts = rawTs > 0ULL ? rawTs : dijun_sys_now_ns();
	uint64_t prev = g_lastVsyncTsNs[d].load(std::memory_order_relaxed);

	while (ts <= prev) {
		uint64_t next = prev + 1000ULL;
		if (g_lastVsyncTsNs[d].compare_exchange_weak(
			    prev, next, std::memory_order_relaxed)) {
			return next;
		}
	}
	while (ts > prev &&
	       !g_lastVsyncTsNs[d].compare_exchange_weak(
		       prev, ts, std::memory_order_relaxed)) {
		if (ts <= prev) {
			uint64_t next = prev + 1000ULL;
			while (ts <= prev) {
				next = prev + 1000ULL;
				if (g_lastVsyncTsNs[d].compare_exchange_weak(
					    prev, next, std::memory_order_relaxed)) {
					return next;
				}
			}
		}
	}
	return ts;
}

/* 锁序约定：总是先持 state.lock 再短暂持 state.vsyncLock；VsyncLoop 绝不取 state.lock。 */
void SyncVsyncKmsSnapshotLocked(VdiState &state)
{
	int ctrlFd = -1;

	state.displays[0].kms.vblank_gate_cb = OnKmsVblankGate;
	state.displays[0].kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
	state.displays[1].kms.vblank_gate_cb = OnKmsVblankGate;
	state.displays[1].kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(1u));

	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		state.vsyncCardFd = state.displays[0].kms.fd;
		state.vsyncHwEventEnabled = (state.displays[0].kms.hw_vsync_event_enabled != 0);
		for (uint32_t d = 0; d < kMaxDisplays; d++) {
			const DisplaySlot &slot = state.displays[d];
			state.vsyncCrtcId[d] = slot.kms.crtc_id;
			state.vsyncReady[d] = (slot.kms.init_state > 0) && (d == 0 || slot.connected);
			state.vsyncPoweringDown[d] = false;
			state.vsyncPoweredOn[d] = (slot.kms.powered_on != 0);
			state.vsyncInModeset[d] = false;
			state.vsyncPeriodNs[d] = SafeVblankPeriodNs(slot.kms);
		}
		ctrlFd = state.ctrlEventFd;
	}
	SignalEventFd(ctrlFd);
}

void NotifyModesetAppliedLocked(VdiState &state, uint32_t devId)
{
	if (devId < kMaxDisplays) {
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		state.vsyncModesetGen[devId]++;
	}
	SyncVsyncKmsSnapshotLocked(state);
	SignalVsyncCtrl(state);
}

/* F1：新 RS 重连时复位前任遗留的 VSync 状态与回调指针，遵守 state.lock -> vsyncLock 锁序。 */
int ResetVsyncForReconnectLocked(VdiState &state, PendingVBlankRelease outReleases[kMaxDisplays])
{
	int prevVsync = 0;
	int ctrlFd = -1;

	if (outReleases != nullptr)
		std::memset(outReleases, 0, sizeof(PendingVBlankRelease) * kMaxDisplays);

	{
		std::unique_lock<std::mutex> vguard(state.vsyncLock);
		prevVsync = (state.vsyncEnabled[0] || state.vsyncEnabled[1]) ? 1 : 0;
		state.vsyncCardFd = state.displays[0].kms.fd;
		state.vsyncHwEventEnabled = (state.displays[0].kms.hw_vsync_event_enabled != 0);
		for (uint32_t d = 0; d < kMaxDisplays; d++) {
			const DisplaySlot &slot = state.displays[d];
			state.vsyncEnabled[d] = false;
			__atomic_store_n(&state.displays[d].kms.hgm_owns_vsync, 0u,
				__ATOMIC_RELEASE);
			if (outReleases != nullptr) {
				outReleases[d].refBase = state.vblankRefBase[d];
				outReleases[d].data = state.vblankData[d];
				outReleases[d].owner = &state.vblankData[d];
				outReleases[d].retained = state.vblankDataRetained[d];
			}
			state.vblank[d] = nullptr;
			state.vblankData[d] = nullptr;
			state.vblankRefBase[d] = nullptr;
			state.vblankDataRetained[d] = false;
			state.vsyncCrtcId[d] = slot.kms.crtc_id;
			state.vsyncReady[d] = (slot.kms.init_state > 0) && (d == 0 || slot.connected);
			state.vsyncPoweringDown[d] = false;
			state.vsyncPoweredOn[d] = (slot.kms.powered_on != 0);
			state.vsyncPeriodNs[d] = SafeVblankPeriodNs(slot.kms);
			WaitVsyncCbInFlightZeroVsyncLocked(state, vguard, d);
		}
		ctrlFd = state.ctrlEventFd;
	}
	SignalEventFd(ctrlFd);
	return prevVsync;
}

/* b000041 T3 (P0-4): Phase-locked LTPO VSync pacer (pure state machine + nanosecond timerfd).
 * Eliminates coarse ms poll() ceiling overshoot and raw nowNs idle delivery spikes (6.5..30 ms)
 * that triggered RenderService PeriodCheckLocked / UpdatePeriodLocked failures. */
struct DijunVsyncPacer {
	bool inCmdIdle;
	uint64_t activeNominalPeriodNs;
	uint64_t measuredPeriodNs;
	uint64_t lastHwTsNs;
	uint64_t lastDeliveredTsNs;
	uint64_t nextLatticeTsNs;
	uint32_t shortJitterDrops;

	void Reset(uint64_t nominalPeriodNs, uint64_t nowNs)
	{
		const uint64_t p = (nominalPeriodNs >= 1000000ULL) ? nominalPeriodNs : 8333333ULL;
		inCmdIdle = false;
		activeNominalPeriodNs = p;
		measuredPeriodNs = p;
		lastHwTsNs = 0ULL;
		lastDeliveredTsNs = 0ULL;
		nextLatticeTsNs = (nowNs > 0ULL) ? (nowNs + p) : 0ULL;
	}

	void OnPeriodChange(uint64_t newNominalPeriodNs, uint64_t nowNs)
	{
		const uint64_t p = (newNominalPeriodNs >= 1000000ULL) ? newNominalPeriodNs : 8333333ULL;
		activeNominalPeriodNs = p;
		measuredPeriodNs = p;
		lastHwTsNs = 0ULL;
		inCmdIdle = false;
		if (lastDeliveredTsNs > 0ULL && lastDeliveredTsNs <= nowNs &&
		    (lastDeliveredTsNs + p) > nowNs) {
			nextLatticeTsNs = lastDeliveredTsNs + p;
		} else {
			nextLatticeTsNs = nowNs + p;
		}
	}

	uint64_t EffectivePeriodNs(void) const
	{
		const uint64_t nomNs = (activeNominalPeriodNs >= 1000000ULL) ?
			activeNominalPeriodNs : 8333333ULL;
		uint64_t effNs = nomNs;
		if (measuredPeriodNs >= (nomNs * 85ULL) / 100ULL &&
		    measuredPeriodNs <= (nomNs * 115ULL) / 100ULL) {
			effNs = measuredPeriodNs;
		}
		return effNs >= 1000000ULL ? effNs : 8333333ULL;
	}

	static uint64_t ComputeTeGateNs(uint64_t effNs)
	{
		const uint64_t pctGate = (effNs * 80ULL) / 100ULL;
		const uint64_t divGate = (effNs > 6000000ULL) ? (effNs - 4000000ULL) : (effNs / 2ULL);
		return pctGate > divGate ? pctGate : divGate;
	}

	uint64_t ComputeIdleDeadlineNs(uint64_t nowNs)
	{
		const uint64_t effNs = EffectivePeriodNs();
		if (nextLatticeTsNs == 0ULL) {
			nextLatticeTsNs = (lastDeliveredTsNs > 0ULL && lastDeliveredTsNs <= nowNs) ?
				(lastDeliveredTsNs + effNs) : (nowNs + effNs);
		}
		/* Tight grace window on active->idle entry (<=1.2ms) avoids 2.9ms overshoot,
		 * while steady idle ticks fire right on exact lattice boundary (grace=0). */
		const uint64_t graceNs = inCmdIdle ? 0ULL :
			((effNs / 6ULL) < 1200000ULL ? (effNs / 6ULL) : 1200000ULL);
		return nextLatticeTsNs + graceNs;
	}

	bool OnHwTe(uint64_t rawTs, uint64_t &outEmitTs)
	{
		const uint64_t nomNs = (activeNominalPeriodNs >= 1000000ULL) ?
			activeNominalPeriodNs : 8333333ULL;
		uint64_t effNs = EffectivePeriodNs();
		const uint64_t prevHwTs = lastHwTsNs;
		if (lastHwTsNs != 0ULL && rawTs > lastHwTsNs) {
			const uint64_t dt = rawTs - lastHwTsNs;
			if (dt >= (nomNs * 85ULL) / 100ULL && dt <= (nomNs * 115ULL) / 100ULL) {
				measuredPeriodNs = (measuredPeriodNs * 7ULL + dt) / 8ULL;
				effNs = EffectivePeriodNs();
			}
		}
		lastHwTsNs = rawTs;
		if (lastDeliveredTsNs > rawTs && (lastDeliveredTsNs - rawTs) > 500000000ULL)
			lastDeliveredTsNs = 0ULL;
		const uint64_t gateNs = ComputeTeGateNs(effNs);
		if (lastDeliveredTsNs != 0ULL &&
		    (rawTs <= lastDeliveredTsNs || (rawTs - lastDeliveredTsNs) < gateNs)) {
			const bool isDividerSubTick = (effNs >= 12000000ULL &&
				rawTs > lastDeliveredTsNs &&
				(prevHwTs == 0ULL || (rawTs - prevHwTs) >= 6600000ULL));
			if (!isDividerSubTick)
				shortJitterDrops++;
			inCmdIdle = false;
			/* b000042 P0-4b: Only phase-slip nextLatticeTsNs to rawTs+effNs in native
			 * 120Hz mode (<12ms). In LTPO divider modes (60/40/30/24/10/1Hz), intermediate
			 * 120Hz HW TEs (e.g. 24.8ms in 30Hz) MUST keep nextLatticeTsNs anchored at
			 * lastDeliveredTsNs + effNs (33.1ms), never slipping idle deadline to 57.9ms. */
			if (effNs < 12000000ULL && rawTs > lastDeliveredTsNs &&
			    (rawTs + effNs) >= (lastDeliveredTsNs + gateNs))
				nextLatticeTsNs = rawTs + effNs;
			else
				nextLatticeTsNs = lastDeliveredTsNs + effNs;
			return false;
		}
		lastDeliveredTsNs = rawTs;
		inCmdIdle = false;
		nextLatticeTsNs = rawTs + effNs;
		outEmitTs = rawTs;
		return true;
	}

	bool OnIdleTick(uint64_t nowNs, uint64_t &outEmitTs)
	{
		const uint64_t effNs = EffectivePeriodNs();
		if (effNs == 0ULL)
			return false;
		const uint64_t gateNs = ComputeTeGateNs(effNs);
		inCmdIdle = true;
		if (nextLatticeTsNs == 0ULL) {
			if (lastDeliveredTsNs > 0ULL && lastDeliveredTsNs <= nowNs &&
			    effNs <= (UINT64_MAX - lastDeliveredTsNs)) {
				nextLatticeTsNs = lastDeliveredTsNs + effNs;
			} else {
				nextLatticeTsNs = nowNs;
			}
		}
		if (nextLatticeTsNs < nowNs) {
			const uint64_t steps = (nowNs - nextLatticeTsNs) / effNs;
			nextLatticeTsNs += steps * effNs;
		}
		const uint64_t emitTs = (nextLatticeTsNs <= nowNs) ? nextLatticeTsNs : nowNs;
		if (lastDeliveredTsNs != 0ULL &&
		    (emitTs <= lastDeliveredTsNs || (emitTs - lastDeliveredTsNs) < gateNs)) {
			nextLatticeTsNs = (effNs <= (UINT64_MAX - lastDeliveredTsNs)) ?
				(lastDeliveredTsNs + effNs) : UINT64_MAX;
			return false;
		}
		lastDeliveredTsNs = emitTs;
		nextLatticeTsNs = (effNs <= (UINT64_MAX - emitTs)) ?
			(emitTs + effNs) : UINT64_MAX;
		outEmitTs = emitTs;
		return true;
	}
};

static void ArmRelativeTimerFdNs(int tfd, uint64_t remNs)
{
	if (tfd < 0)
		return;
	if (remNs < 100000ULL)
		remNs = 100000ULL;
	struct itimerspec its;
	std::memset(&its, 0, sizeof(its));
	its.it_value.tv_sec = static_cast<time_t>(remNs / 1000000000ULL);
	its.it_value.tv_nsec = static_cast<long>(remNs % 1000000000ULL);
	(void)::timerfd_settime(tfd, 0, &its, nullptr);
}

static void DisarmTimerFd(int tfd)
{
	if (tfd < 0)
		return;
	struct itimerspec its;
	std::memset(&its, 0, sizeof(its));
	(void)::timerfd_settime(tfd, 0, &its, nullptr);
}

static void DrainVsyncTimerFd(int tfd)
{
	if (tfd < 0)
		return;
	uint64_t exp = 0;
	while (::read(tfd, &exp, sizeof(exp)) == static_cast<ssize_t>(sizeof(exp))) {
	}
}

void *VsyncLoop(void *)
{
	bool vblankArmed[kMaxDisplays] = {false, false};
	uint64_t armedModesetGen[kMaxDisplays] = {0, 0};
	uint64_t vblankSeqCookie = 0;
	uint32_t einvalLogCount = 0;
	uint32_t errLogCount = 0;

	bool hwEventRegistered = false;
	bool hwEventUnsupported = false;
	int registeredCardFd = -1;
	uint32_t registeredCrtcId = 0;
	uint32_t registeredEventType = 0;
	int probedCardFd = -1;
	uint32_t probedCrtcId = 0;
	int idleTimerFd = -1;
	DijunVsyncPacer pacer{};
	pacer.Reset(8333333ULL, 0ULL);
	uint64_t latticeSeq = 0;
	uint32_t hwEventLogCount = 0;

	/* baseline-P1: 温和提升 VSync 线程优先级，降低高负载下 120Hz VBlank 调度抖动 */
	(void)setpriority(PRIO_PROCESS, 0, -10);

	for (;;) {
		VdiState &state = State();
		int stopFd = -1;
		int ctrlFd = -1;
		int cardFd = -1;
		bool hwEventEnabled = false;
		uint32_t crtcId[kMaxDisplays] = {0, 0};
		uint64_t periodSnap[kMaxDisplays] = {8333333ULL, 16666667ULL};
		bool wantVblank[kMaxDisplays] = {false, false};
		bool shortBackoff = false;

		uint64_t genSnap[kMaxDisplays] = {0, 0};
		bool doQueue[kMaxDisplays] = {false, false};
		bool needUnregHw = false;
		bool needRegHw = false;
		bool keepHwEvent0 = false;
		int unregFd = -1;
		uint32_t unregCrtc = 0;
		uint32_t unregType = 0;
		{
			std::lock_guard<std::mutex> vguard(state.vsyncLock);
			if (state.vsyncStopRequested || g_unloading.load() != 0)
				break;
			stopFd = state.stopEventFd;
			ctrlFd = state.ctrlEventFd;
			cardFd = state.vsyncCardFd;
			hwEventEnabled = state.vsyncHwEventEnabled;
			for (uint32_t d = 0; d < kMaxDisplays; d++) {
				if (vblankArmed[d] && state.vsyncModesetGen[d] != armedModesetGen[d])
					vblankArmed[d] = false;
				crtcId[d] = state.vsyncCrtcId[d];
				periodSnap[d] = state.vsyncPeriodNs[d] >= 1000000ULL
					? state.vsyncPeriodNs[d]
					: ((d == 0u) ? 8333333ULL : 16666667ULL);
				const bool baseActive = state.vsyncEnabled[d] &&
					state.vblank[d] != nullptr &&
					state.vsyncReady[d] &&
					cardFd >= 0 &&
					crtcId[d] != 0 &&
					state.vsyncPoweredOn[d] &&
					!state.vsyncPoweringDown[d];
				if (d == 0u)
					keepHwEvent0 = baseActive;
				wantVblank[d] = baseActive && !state.vsyncInModeset[d];
			}
			if (cardFd != probedCardFd || crtcId[0] != probedCrtcId) {
				hwEventUnsupported = false;
				probedCardFd = cardFd;
				probedCrtcId = crtcId[0];
			}
			/* Keep DRM_PRIVATE_EVENT_VSYNC registered across seamless same-res refresh switches
			 * (vsyncInModeset[0]) so HW TE stream never drops pulses or resets phase lattice! */
			if (hwEventRegistered &&
			    (!keepHwEvent0 || !hwEventEnabled || hwEventUnsupported ||
			     cardFd != registeredCardFd || crtcId[0] != registeredCrtcId)) {
				needUnregHw = true;
				unregFd = registeredCardFd;
				unregCrtc = registeredCrtcId;
				unregType = registeredEventType;
				if (unregFd >= 0 && unregCrtc != 0)
					state.vsyncQueueInFlight[0]++;
			}
			if (keepHwEvent0 && hwEventEnabled && !hwEventUnsupported &&
			    (!hwEventRegistered || needUnregHw)) {
				needRegHw = true;
				state.vsyncQueueInFlight[0]++;
				genSnap[0] = state.vsyncModesetGen[0];
			} else if (wantVblank[0] && (!hwEventEnabled || hwEventUnsupported) && !vblankArmed[0]) {
				state.vsyncQueueInFlight[0]++;
				genSnap[0] = state.vsyncModesetGen[0];
				doQueue[0] = true;
			}
			if (wantVblank[1] && !vblankArmed[1]) {
				state.vsyncQueueInFlight[1]++;
				genSnap[1] = state.vsyncModesetGen[1];
				doQueue[1] = true;
			}
		}

		if (needUnregHw) {
			if (unregFd >= 0 && unregCrtc != 0) {
				(void)dijun_vdi_unregister_hw_vsync_fd(unregFd, unregCrtc, unregType);
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				if (state.vsyncQueueInFlight[0] > 0) {
					state.vsyncQueueInFlight[0]--;
					if (state.vsyncQueueInFlight[0] == 0)
						state.vsyncInFlightCv.notify_all();
				}
			}
			hwEventRegistered = false;
			registeredCardFd = -1;
			registeredCrtcId = 0;
			registeredEventType = 0;
			pacer.Reset(8333333ULL, 0ULL);
			if (idleTimerFd >= 0) {
				(void)::close(idleTimerFd);
				idleTimerFd = -1;
			}
		}

		if (needRegHw) {
			uint32_t regType = 0;
			int rrc = dijun_vdi_register_hw_vsync_fd(cardFd, crtcId[0], &regType);
			bool fallBackNow = false;
			if (rrc == 0) {
				hwEventRegistered = true;
				registeredCardFd = cardFd;
				registeredCrtcId = crtcId[0];
				registeredEventType = regType;
				vblankArmed[0] = false;
				pacer.Reset(periodSnap[0], dijun_sys_now_ns());
				if (idleTimerFd < 0)
					idleTimerFd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
			} else if (rrc == -ENOTTY || rrc == -EINVAL || rrc == -ENOENT || rrc == -EOPNOTSUPP) {
				hwEventUnsupported = true;
				if (hwEventLogCount < 3u) {
					hwEventLogCount++;
					vlog("hw-vsync-event unsupported rc=%d, fallback to queue-sequence", rrc);
				}
				fallBackNow = true;
			} else {
				errLogCount++;
				if (errLogCount <= 5u || (errLogCount % 100u) == 0u)
					vlog("hw-vsync-event register dev=0 rc=%d count=%u", rrc, errLogCount);
				shortBackoff = true;
			}
			{
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				if (state.vsyncQueueInFlight[0] > 0) {
					state.vsyncQueueInFlight[0]--;
					if (state.vsyncQueueInFlight[0] == 0)
						state.vsyncInFlightCv.notify_all();
				}
				if (fallBackNow &&
				    state.vsyncEnabled[0] &&
				    state.vblank[0] != nullptr &&
				    state.vsyncReady[0] &&
				    cardFd >= 0 &&
				    state.vsyncCrtcId[0] != 0 &&
				    state.vsyncPoweredOn[0] &&
				    !state.vsyncPoweringDown[0] &&
				    !state.vsyncInModeset[0]) {
					crtcId[0] = state.vsyncCrtcId[0];
					state.vsyncQueueInFlight[0]++;
					genSnap[0] = state.vsyncModesetGen[0];
					doQueue[0] = true;
				}
			}
		}

		if (hwEventRegistered && periodSnap[0] != pacer.activeNominalPeriodNs)
			pacer.OnPeriodChange(periodSnap[0], dijun_sys_now_ns());

		/* 在完全无锁状态下按屏幕独立执行 QUEUE_SEQUENCE ioctl（在途计数与 OnKmsVblankGate 互斥） */
		for (uint32_t d = 0; d < kMaxDisplays; d++) {
			if (doQueue[d]) {
				uint64_t seq = 0;
				uint64_t cookie = (++vblankSeqCookie) & ~kDpVblankCookieBit;
				if (d == 1)
					cookie |= kDpVblankCookieBit;
				int rc = dijun_vdi_queue_vblank_fd(cardFd, crtcId[d], cookie, &seq);
				bool benignTransition = false;
				{
					std::lock_guard<std::mutex> vguard(state.vsyncLock);
					if (state.vsyncQueueInFlight[d] > 0) {
						state.vsyncQueueInFlight[d]--;
						if (state.vsyncQueueInFlight[d] == 0)
							state.vsyncInFlightCv.notify_all();
					}
					benignTransition = (state.vsyncModesetGen[d] != genSnap[d]) ||
						!state.vsyncPoweredOn[d] ||
						state.vsyncInModeset[d] ||
						!state.vsyncEnabled[d];
				}
				if (rc == 0) {
					vblankArmed[d] = true;
					armedModesetGen[d] = genSnap[d];
				} else if (rc == -EINVAL) {
					if (!benignTransition) {
						state.vsyncEinvalCount.fetch_add(1u, std::memory_order_relaxed);
						einvalLogCount++;
						if (einvalLogCount <= 5u || (einvalLogCount % 100u) == 0u)
							vlog("vblank queue-sequence EINVAL dev=%u (timing-switch), rescheduling count=%u",
								d, einvalLogCount);
						shortBackoff = true;
					}
				} else {
					errLogCount++;
					if (errLogCount <= 5u || (errLogCount % 100u) == 0u)
						vlog("vblank queue-sequence dev=%u rc=%d count=%u", d, rc, errLogCount);
					shortBackoff = true;
				}
			} else if (!wantVblank[d]) {
				vblankArmed[d] = false;
				if (d == 0u && !keepHwEvent0) {
					pacer.Reset(periodSnap[0], 0ULL);
					DisarmTimerFd(idleTimerFd);
				}
			}
		}
		const bool anyArmed = ((keepHwEvent0 && hwEventRegistered) || (wantVblank[0] && vblankArmed[0])) ||
			(wantVblank[1] && vblankArmed[1]);
		const bool histArmed = (__atomic_load_n(&state.displays[0].kms.hist_event_registered,
			__ATOMIC_ACQUIRE) != 0u);

		struct pollfd pfds[4];
		nfds_t nfds = 0;
		int stopIdx = -1;
		int ctrlIdx = -1;
		int cardIdx = -1;
		int timerIdx = -1;

		if (stopFd >= 0) {
			stopIdx = static_cast<int>(nfds);
			pfds[nfds++] = {stopFd, POLLIN, 0};
		}
		if (ctrlFd >= 0) {
			ctrlIdx = static_cast<int>(nfds);
			pfds[nfds++] = {ctrlFd, POLLIN, 0};
		}
		if ((anyArmed || histArmed) && cardFd >= 0) {
			cardIdx = static_cast<int>(nfds);
			pfds[nfds++] = {cardFd, POLLIN, 0};
		}
		if (nfds == 0)
			break;

		uint64_t effNs = pacer.EffectivePeriodNs();

		int timeoutMs = shortBackoff ? 4 : -1;
		if (wantVblank[0] && hwEventRegistered && !shortBackoff) {
			uint64_t nowNs = dijun_sys_now_ns();
			uint64_t deadlineNs = pacer.ComputeIdleDeadlineNs(nowNs);
			uint64_t remNs = (deadlineNs > nowNs) ? (deadlineNs - nowNs) : 0ULL;
			if (idleTimerFd >= 0) {
				ArmRelativeTimerFdNs(idleTimerFd, remNs);
				timerIdx = static_cast<int>(nfds);
				pfds[nfds++] = {idleTimerFd, POLLIN, 0};
			} else {
				int latticeMs = 0;
				if (remNs > 0ULL) {
					latticeMs = static_cast<int>((remNs + 999999ULL) / 1000000ULL);
					if (latticeMs < 1)
						latticeMs = 1;
				}
				if (timeoutMs < 0 || latticeMs < timeoutMs)
					timeoutMs = latticeMs;
			}
		} else {
			DisarmTimerFd(idleTimerFd);
		}

		int prc = dijun_sys_poll(pfds, static_cast<unsigned long>(nfds), timeoutMs);
		if (prc < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (stopIdx >= 0 && (pfds[stopIdx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0)
			break;
		if (ctrlIdx >= 0 && (pfds[ctrlIdx].revents & POLLIN) != 0)
			DrainEventFd(ctrlFd);
		const bool idleTimerFired = (timerIdx >= 0 && (pfds[timerIdx].revents & POLLIN) != 0);
		if (idleTimerFired)
			DrainVsyncTimerFd(idleTimerFd);

		if (cardIdx >= 0 && (pfds[cardIdx].revents & POLLIN) != 0) {
			struct dijun_vdi_vblank_event events[8];
			int count = dijun_vdi_read_vblank_events_fd(cardFd, events, 8);
			VBlankCallback cb[kMaxDisplays] = {nullptr, nullptr};
			void *cbData[kMaxDisplays] = {nullptr, nullptr};
			bool deliver[kMaxDisplays] = {false, false};
			bool rearmNeeded[kMaxDisplays] = {false, false};
			bool doRearm[kMaxDisplays] = {false, false};
			uint64_t rearmGenSnap[kMaxDisplays] = {0, 0};
			uint32_t histBlobIds[8] = {0};
			int histCount = 0;
			int vblankCount = 0;

			if (count <= 0) {
				if (anyArmed) {
					vblankArmed[0] = false;
					vblankArmed[1] = false;
				}
			} else {
				for (int i = 0; i < count; i++) {
					if (events[i].event_type == DRM_PRIVATE_EVENT_HISTOGRAM) {
						if (histCount < 8 && events[i].hist_blob_id != 0u)
							histBlobIds[histCount++] = events[i].hist_blob_id;
						continue;
					}
					vblankCount++;
					uint32_t d = (events[i].user_data & kDpVblankCookieBit) != 0 ? 1u : 0u;
					if (d == 1u || !hwEventRegistered) {
						vblankArmed[d] = false;
						rearmNeeded[d] = true;
					}
				}
			}
			{
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				if (!state.vsyncStopRequested && g_unloading.load() == 0) {
					for (uint32_t d = 0; d < kMaxDisplays; d++) {
						if (vblankCount > 0 && state.vsyncEnabled[d] && state.vblank[d] != nullptr &&
							state.vsyncPoweredOn[d] && !state.vsyncPoweringDown[d]) {
							cb[d] = state.vblank[d];
							cbData[d] = state.vblankData[d];
							deliver[d] = true;
							state.vsyncCbInFlight[d]++;
						}
						if (rearmNeeded[d] &&
							state.vsyncEnabled[d] &&
							state.vblank[d] != nullptr &&
							state.vsyncReady[d] &&
							cardFd >= 0 &&
							state.vsyncCrtcId[d] != 0 &&
							state.vsyncPoweredOn[d] &&
							!state.vsyncPoweringDown[d] &&
							!state.vsyncInModeset[d]) {
							crtcId[d] = state.vsyncCrtcId[d];
							state.vsyncQueueInFlight[d]++;
							rearmGenSnap[d] = state.vsyncModesetGen[d];
							doRearm[d] = true;
						}
					}
				}
			}

			/*
			 * baseline-P1: 收到硬件 VBlank 后、调用跨进程同步 cb[d]() 之前，
			 * 立即无锁预排队下一次硬件 VBlank (<2us)，避免高负载下 Binder IPC
			 * 耗时超过 8.29ms 导致 120Hz 丢帧引发 VSync UpdatePeriodLocked 报错。
			 */
			for (uint32_t d = 0; d < kMaxDisplays; d++) {
				if (!doRearm[d])
					continue;
				uint64_t seq = 0;
				uint64_t cookie = (++vblankSeqCookie) & ~kDpVblankCookieBit;
				if (d == 1)
					cookie |= kDpVblankCookieBit;
				int rc = dijun_vdi_queue_vblank_fd(cardFd, crtcId[d], cookie, &seq);
				bool benignTransition = false;
				{
					std::lock_guard<std::mutex> vguard(state.vsyncLock);
					if (state.vsyncQueueInFlight[d] > 0) {
						state.vsyncQueueInFlight[d]--;
						if (state.vsyncQueueInFlight[d] == 0)
							state.vsyncInFlightCv.notify_all();
					}
					benignTransition = (state.vsyncModesetGen[d] != rearmGenSnap[d]) ||
						!state.vsyncPoweredOn[d] ||
						state.vsyncInModeset[d] ||
						!state.vsyncEnabled[d];
				}
				if (rc == 0) {
					vblankArmed[d] = true;
					armedModesetGen[d] = rearmGenSnap[d];
				} else if (rc == -EINVAL) {
					if (!benignTransition) {
						state.vsyncEinvalCount.fetch_add(1u, std::memory_order_relaxed);
						einvalLogCount++;
						if (einvalLogCount <= 5u || (einvalLogCount % 100u) == 0u)
							vlog("vblank pre-arm queue-sequence EINVAL dev=%u (timing-switch), count=%u",
								d, einvalLogCount);
					}
				} else {
					errLogCount++;
					if (errLogCount <= 5u || (errLogCount % 100u) == 0u)
						vlog("vblank pre-arm queue-sequence dev=%u rc=%d count=%u", d, rc, errLogCount);
				}
			}

			if (vblankCount > 0) {
				for (int i = 0; i < count; i++) {
					if (events[i].event_type == DRM_PRIVATE_EVENT_HISTOGRAM)
						continue;
					uint32_t d = (events[i].user_data & kDpVblankCookieBit) != 0 ? 1u : 0u;
					if (!deliver[d] || cb[d] == nullptr)
						continue;
					uint64_t rawTs = events[i].time_ns > 0ULL ? events[i].time_ns : dijun_sys_now_ns();
					uint64_t emitTs = rawTs;
					if (d == 0u && hwEventRegistered) {
						const uint32_t prevDrops = pacer.shortJitterDrops;
						if (!pacer.OnHwTe(rawTs, emitTs)) {
							if (pacer.shortJitterDrops != prevDrops)
								__atomic_fetch_add(&state.displays[0].kms.vsync_short_jitter_drops, 1u, __ATOMIC_RELAXED);
							continue;
						}
						effNs = pacer.EffectivePeriodNs();
					} else if (d == 0u) {
						const uint64_t gateNs = DijunVsyncPacer::ComputeTeGateNs(effNs);
						if (effNs >= 12000000ULL && pacer.lastDeliveredTsNs != 0ULL &&
						    rawTs > pacer.lastDeliveredTsNs && (rawTs - pacer.lastDeliveredTsNs) < gateNs) {
							continue;
						}
						pacer.lastDeliveredTsNs = rawTs;
					}
					uint64_t ts = ClampMonotonicTsNs(d, emitTs);
					cb[d](static_cast<unsigned int>(events[i].sequence), ts, cbData[d]);
				}
			}
			if (deliver[0] || deliver[1]) {
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				for (uint32_t d = 0; d < kMaxDisplays; d++) {
					if (deliver[d] && state.vsyncCbInFlight[d] > 0)
						state.vsyncCbInFlight[d]--;
				}
				state.vsyncInFlightCv.notify_all();
			}
			/* P2-1A (P0-4): Consume DRM_PRIVATE_EVENT_HISTOGRAM (4B blob_id) -> GETPROPBLOB 1024B
			 * -> feed SDR2HDR 4x385 PostPQ USR_GAMMA, Adaptive HDR & CB1 2.4 Look-ahead DTM. */
			if (histCount > 0 && cardFd >= 0 && g_unloading.load() == 0) {
				for (int hi = 0; hi < histCount; hi++) {
					uint32_t bins[DIJUN_HIST_BIN_COUNT];
					if (dijun_vdi_read_hist_blob_fd(cardFd, histBlobIds[hi], bins) != 0)
						continue;
					for (int tries = 0; tries < 20; tries++) {
						bool stopNow = false;
						{
							std::lock_guard<std::mutex> vguard(state.vsyncLock);
							stopNow = state.vsyncStopRequested;
						}
						if (stopNow || g_unloading.load() != 0)
							break;
						std::unique_lock<std::mutex> hguard(state.lock, std::try_to_lock);
						if (hguard.owns_lock()) {
							if (state.displays[0].kms.init_state > 0) {
								(void)dijun_vdi_ingest_dpu_histogram(&state.displays[0].kms,
									bins, dijun_sys_now_ns() / 1000000ULL, 0);
							}
							break;
						}
						struct timespec ts{0, 1000000L};
						(void)nanosleep(&ts, nullptr);
					}
				}
			}
		} else if ((idleTimerFired || prc == 0) && wantVblank[0] && hwEventRegistered && !shortBackoff) {
			VBlankCallback cb0 = nullptr;
			void *cbData0 = nullptr;
			bool deliver0 = false;
			{
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				if (!state.vsyncStopRequested && g_unloading.load() == 0 &&
				    state.vsyncEnabled[0] && state.vblank[0] != nullptr &&
				    state.vsyncReady[0] && state.vsyncPoweredOn[0] &&
				    !state.vsyncPoweringDown[0] && !state.vsyncInModeset[0]) {
					cb0 = state.vblank[0];
					cbData0 = state.vblankData[0];
					deliver0 = true;
					state.vsyncCbInFlight[0]++;
				}
			}
			if (deliver0 && cb0 != nullptr) {
				uint64_t emitTs = 0ULL;
				if (pacer.OnIdleTick(dijun_sys_now_ns(), emitTs)) {
					uint64_t ts = ClampMonotonicTsNs(0u, emitTs);
					uint32_t seq = static_cast<uint32_t>(++latticeSeq);
					cb0(seq, ts, cbData0);
				}
				{
					std::lock_guard<std::mutex> vguard(state.vsyncLock);
					if (state.vsyncCbInFlight[0] > 0)
						state.vsyncCbInFlight[0]--;
					state.vsyncInFlightCv.notify_all();
				}
			}
		} else if (cardIdx >= 0 && (pfds[cardIdx].revents & (POLLERR | POLLNVAL)) != 0) {
			vblankArmed[0] = false;
			vblankArmed[1] = false;
		}
	}
	if (idleTimerFd >= 0) {
		(void)::close(idleTimerFd);
		idleTimerFd = -1;
	}
	if (hwEventRegistered && registeredCardFd >= 0 && registeredCrtcId != 0u)
		(void)dijun_vdi_unregister_hw_vsync_fd(registeredCardFd, registeredCrtcId, registeredEventType);
	return nullptr;
}

int EnsureVsyncInfraVsyncLocked(VdiState &state)
{
	if (state.vsyncStopRequested || g_unloading.load() != 0)
		return -ECANCELED;
	if (state.stopEventFd < 0) {
		state.stopEventFd = dijun_sys_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.stopEventFd < 0)
			return -errno;
	}
	if (state.ctrlEventFd < 0) {
		state.ctrlEventFd = dijun_sys_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.ctrlEventFd < 0)
			return -errno;
	}
	if (!state.vsyncThreadStarted) {
		int rc = pthread_create(&state.vsyncThread, nullptr, VsyncLoop, nullptr);
		if (rc != 0)
			return -rc;
		state.vsyncThreadStarted = true;
	}
	return 0;
}

void StopVsyncWorker(void)
{
	VdiState &state = State();
	pthread_t tid;
	bool needJoin = false;
	int stopFd = -1;

	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		state.vsyncStopRequested = true;
		state.vsyncEnabled[0] = false;
		state.vsyncEnabled[1] = false;
		stopFd = state.stopEventFd;
		tid = state.vsyncThread;
		needJoin = state.vsyncThreadStarted;
	}
	if (stopFd >= 0)
		SignalEventFd(stopFd);
	if (needJoin && !pthread_equal(pthread_self(), tid))
		(void)pthread_join(tid, nullptr);
	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		state.vsyncThreadStarted = false;
		CloseFdSafe(state.stopEventFd);
		CloseFdSafe(state.ctrlEventFd);
	}
}

/* ---------- Type-C DP-1 热插拔同步与 Netlink UEvent 监听线程 ---------- */

bool UeventContainsHotplugToken(const char *buf, long len)
{
	long i = 0;
	bool sawHotplug = false;

	if (buf == nullptr || len <= 0)
		return false;
	while (i < len) {
		const char *tok = buf + i;
		long slen = 0;

		while (i + slen < len && buf[i + slen] != '\0')
			slen++;
		if (slen >= 19 && std::memcmp(tok, "NEED_EXCEPTION_DUMP", 19) == 0)
			return false;
		if (slen >= 7 && std::memcmp(tok, "DP_HPD=", 7) == 0)
			sawHotplug = true;
		else if (slen >= 9 && std::memcmp(tok, "HOTPLUG=1", 9) == 0)
			sawHotplug = true;
		else if (slen >= 11 && std::memcmp(tok, "STATE=HDMI=", 11) == 0)
			sawHotplug = true;
		else if (slen >= 8 && std::memcmp(tok, "STATE=DP", 8) == 0)
			sawHotplug = true;
		i += slen + 1;
	}
	return sawHotplug;
}

static int32_t PickDpMirrorLayerIndex(const struct dijun_vdi_layer_commit *commits,
	uint32_t hwOnlyCount, uint32_t hwLayerCount, bool usedClientPlane)
{
	if (usedClientPlane && hwOnlyCount < hwLayerCount &&
	    commits[hwOnlyCount].prebuilt_fb_id == 0u && commits[hwOnlyCount].fd >= 0) {
		return static_cast<int32_t>(hwOnlyCount);
	}
	int32_t bestIdx = -1;
	int64_t bestArea = -1;
	uint32_t bestZpos = 0u;
	for (uint32_t i = 0; i < hwOnlyCount; i++) {
		if (commits[i].prebuilt_fb_id != 0u || commits[i].fd < 0)
			continue;
		const int32_t dw = commits[i].dst_w > 0 ? commits[i].dst_w : commits[i].width;
		const int32_t dh = commits[i].dst_h > 0 ? commits[i].dst_h : commits[i].height;
		const int64_t area = static_cast<int64_t>(dw) * static_cast<int64_t>(dh);
		if (bestIdx < 0 || area > bestArea ||
		    (area == bestArea && commits[i].zpos >= bestZpos)) {
			bestIdx = static_cast<int32_t>(i);
			bestArea = area;
			bestZpos = commits[i].zpos;
		}
	}
	return bestIdx;
}

static bool CenterCropMirrorSrcForMaxDownscale(int32_t &srcX, int32_t &srcY,
	int32_t &srcW, int32_t &srcH, int rot90, int32_t dpW, int32_t dpH)
{
	int32_t effInW = rot90 ? srcH : srcW;
	int32_t effInH = rot90 ? srcW : srcH;
	int32_t maxInW = (dpW & ~1) * 4;
	int32_t maxInH = (dpH & ~1) * 4;
	if (maxInW > 4096)
		maxInW = 4096;
	if (maxInH > 4096)
		maxInH = 4096;
	if (maxInW < 16 || maxInH < 16)
		return false;

	bool cropped = false;
	if (effInW > maxInW) {
		const int32_t cw = maxInW & ~1;
		if (rot90) {
			srcY += ((srcH - cw) / 2) & ~1;
			srcH = cw;
		} else {
			srcX += ((srcW - cw) / 2) & ~1;
			srcW = cw;
		}
		cropped = true;
	}
	if (effInH > maxInH) {
		const int32_t ch = maxInH & ~1;
		if (rot90) {
			srcX += ((srcW - ch) / 2) & ~1;
			srcW = ch;
		} else {
			srcY += ((srcH - ch) / 2) & ~1;
			srcH = ch;
		}
		cropped = true;
	}
	return cropped && srcW >= 16 && srcH >= 16;
}

/* DP-1 镜像统一提交：走 dijun_vdi_commit_layers_fences 补齐 PrePQ 2D 缩放/Y2R/TM blob、
 * 显式 alpha=0xffff / blend_mode=PIXEL_NONE、等比居中 Letterbox 与 dup(acquire_fence) 零泄漏。
 * 调用方将 dupAcquireFence 所有权移交本函数，本函数在所有退出路径均无条件关闭它。 */
static void CommitDpMirrorLocked(VdiState &state, const DisplaySlot &primary,
	const struct dijun_vdi_layer_commit &srcLayer, int32_t dupAcquireFence)
{
	struct ScopedOwnedFence {
		int32_t fd;
		~ScopedOwnedFence()
		{
			if (fd >= 0) {
				dijun_vdi_close_owned_fence(fd);
				fd = -1;
			}
		}
	};
	ScopedOwnedFence acquireGuard{dupAcquireFence};

	DisplaySlot &dpMirror = state.displays[1];
	const int dpMode = CurrentDpMirrorMode();
	if (dpMode == DIJUN_DP_MIRROR_RS_HOTPLUG)
		return;
	if (!dpMirror.hwConnected || dpMirror.connected || dpMirror.explicitPowerOff ||
	    primary.kms.pre_on_active || primary.kms.aod_active)
		return;
	if (srcLayer.is_protected != 0u)
		return; /* Never mirror protected buffer onto unprotected external DP */
	if (srcLayer.fd < 0 || srcLayer.prebuilt_fb_id != 0u ||
	    srcLayer.width <= 0 || srcLayer.height <= 0 || srcLayer.stride <= 0)
		return;

	const uint16_t mirrorBusy = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
		primary.kms.active_rch_mask | state.wbEngine.active_rch_mask |
		dijun_dpu_get_cross_crtc_active_mask(dpMirror.kms.crtc_id)));
	if (dpMirror.kms.powered_on == 0) {
		if (dpMirror.kms.has_cmdlist_rch_pool) {
			uint16_t fv = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~mirrorBusy);
			uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~mirrorBusy);
			const int32_t w = dpMirror.kms.fb_width > 0 ?
				static_cast<int32_t>(dpMirror.kms.fb_width) : 1920;
			const int32_t h = dpMirror.kms.fb_height > 0 ?
				static_cast<int32_t>(dpMirror.kms.fb_height) : 1080;
			dpMirror.kms.last_client_rch_id = dijun_dpu_pick_rch_from_pool(
				0, 0, 0, w, h, w, h, &fv, &fg);
		}
		dpMirror.kms.vblank_gate_cb = OnKmsVblankGate;
		dpMirror.kms.vblank_gate_user =
			reinterpret_cast<void *>(static_cast<uintptr_t>(1u));
		const int ponRc = dijun_vdi_power_on(&dpMirror.kms);
		if (ponRc != 0 || dpMirror.kms.powered_on == 0) {
			dpMirror.dpMirrorErrCount++;
			if (dpMirror.dpMirrorErrCount <= DIJUN_VDI_FRAME_LOG_BURST ||
			    (dpMirror.dpMirrorErrCount % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
				vlog("dp-mirror power-on failed mode=%s rc=%d err=%d count=%u",
					dijun_vdi_dp_mirror_mode_name(dpMode),
					ponRc, dpMirror.kms.fail_errno, dpMirror.dpMirrorErrCount);
			}
			return;
		}
	}

	const int32_t dpW = static_cast<int32_t>(dpMirror.kms.fb_width);
	const int32_t dpH = static_cast<int32_t>(dpMirror.kms.fb_height);
	if (dpW < 4 || dpH < 4 || dpMirror.kms.hw_plane_count == 0u)
		return;

	int isYuv = 0;
	const uint32_t drmFmt = dijun_vdi_pixel_format_to_drm(srcLayer.format, &isYuv);
	if (drmFmt == 0u)
		return;
	if (srcLayer.modifier != 0ULL && !dijun_dpu_is_mod_supported_618(drmFmt, srcLayer.modifier)) {
		dpMirror.dpMirrorErrCount++;
		if (dpMirror.dpMirrorErrCount <= DIJUN_VDI_FRAME_LOG_BURST ||
		    (dpMirror.dpMirrorErrCount % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
			vlog("dp-mirror reject unsupported modifier=0x%llx fmt=%d drm=0x%x count=%u",
				static_cast<unsigned long long>(srcLayer.modifier),
				srcLayer.format, drmFmt, dpMirror.dpMirrorErrCount);
		}
		return;
	}
	const uint64_t effMod = srcLayer.modifier;
	const bool isAfbc = ((effMod >> 52) ==
		((DRM_FORMAT_MOD_VENDOR_ARM << 4) | DRM_FORMAT_MOD_ARM_TYPE_AFBC));

	int32_t srcX = srcLayer.src_x >= 0 ? srcLayer.src_x : 0;
	int32_t srcY = srcLayer.src_y >= 0 ? srcLayer.src_y : 0;
	int32_t srcW = srcLayer.src_w > 0 ? srcLayer.src_w : srcLayer.width;
	int32_t srcH = srcLayer.src_h > 0 ? srcLayer.src_h : srcLayer.height;
	if (srcX >= srcLayer.width || srcY >= srcLayer.height)
		return;
	if (srcX + srcW > srcLayer.width)
		srcW = srcLayer.width - srcX;
	if (srcY + srcH > srcLayer.height)
		srcH = srcLayer.height - srcY;
	if (isAfbc || isYuv != 0) {
		if ((srcX & 1) != 0 && srcW > 2) {
			srcX += 1;
			srcW -= 1;
		}
		if ((srcY & 1) != 0 && srcH > 2) {
			srcY += 1;
			srcH -= 1;
		}
		srcW &= ~1;
		srcH &= ~1;
	}
	if (srcW <= 0 || srcH <= 0)
		return;

	uint32_t drmRot = srcLayer.rotation != 0u ? srcLayer.rotation : DRM_MODE_ROTATE_0;
	bool forceNoScale = (dpMode == DIJUN_DP_MIRROR_VDI_NOSCALE_1TO1);
	if (dpMode == DIJUN_DP_MIRROR_VDI_SCALER_LINEAR && isAfbc) {
		dpMirror.kms.dp_mirror_afbc_scaler_skips++;
		forceNoScale = true;
	}

	auto resolveGeomAndRch = [&](uint32_t tryRot,
		int32_t &outSrcX, int32_t &outSrcY, int32_t &outSrcW, int32_t &outSrcH,
		int32_t &outDstX, int32_t &outDstY, int32_t &outDstW, int32_t &outDstH,
		int32_t &outRch) -> bool {
		if (forceNoScale) {
			if (tryRot != DRM_MODE_ROTATE_0)
				return false;
			int32_t copyW = (srcW < dpW ? srcW : dpW) & ~1;
			int32_t copyH = (srcH < dpH ? srcH : dpH) & ~1;
			if (copyW < 4 || copyH < 4)
				return false;
			outSrcX = (srcX + (srcW - copyW) / 2) & ~1;
			outSrcY = (srcY + (srcH - copyH) / 2) & ~1;
			outSrcW = copyW;
			outSrcH = copyH;
			outDstX = ((dpW - copyW) / 2) & ~1;
			outDstY = ((dpH - copyH) / 2) & ~1;
			outDstW = copyW;
			outDstH = copyH;
			const bool needVid = (isYuv != 0) ||
				srcLayer.is_hdr_layer != 0 || srcLayer.hdr_headroom > 1.01f;
			uint16_t freeVid = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~mirrorBusy);
			uint16_t freeGfx = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~mirrorBusy);
			outRch = dijun_dpu_pick_rch_from_pool(needVid ? 1 : 0, isYuv, 0,
				outSrcW, outSrcH, outDstW, outDstH, &freeVid, &freeGfx);
			return outRch >= 0;
		}
		outSrcX = srcX;
		outSrcY = srcY;
		outSrcW = srcW;
		outSrcH = srcH;
		const int rot90 = ((tryRot & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
		if (rot90 && effMod == 0ULL)
			return false;
		int32_t effInW = rot90 ? outSrcH : outSrcW;
		int32_t effInH = rot90 ? outSrcW : outSrcH;
		int lbRc = dijun_vdi_compute_mirror_letterbox(effInW, effInH, dpW, dpH,
			&outDstX, &outDstY, &outDstW, &outDstH);
		if (lbRc == -ERANGE &&
		    CenterCropMirrorSrcForMaxDownscale(outSrcX, outSrcY, outSrcW, outSrcH,
			rot90, dpW, dpH)) {
			effInW = rot90 ? outSrcH : outSrcW;
			effInH = rot90 ? outSrcW : outSrcH;
			lbRc = dijun_vdi_compute_mirror_letterbox(effInW, effInH, dpW, dpH,
				&outDstX, &outDstY, &outDstW, &outDstH);
		}
		if (lbRc != 0)
			return false;
		const bool needScale = (effInW != outDstW || effInH != outDstH);
		const bool needVid = needScale || isYuv != 0 || rot90 != 0 ||
			srcLayer.is_hdr_layer != 0 || srcLayer.hdr_headroom > 1.01f;
		uint16_t freeVid = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~mirrorBusy);
		uint16_t freeGfx = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~mirrorBusy);
		outRch = dijun_dpu_pick_rch_from_pool(needVid ? 1 : 0, isYuv, rot90,
			effInW, effInH, outDstW, outDstH, &freeVid, &freeGfx);
		if (outRch < 0)
			return false;
		if (tryRot != DRM_MODE_ROTATE_0 &&
		    !dijun_vdi_rch_transform_supported(&dpMirror.kms, 0, outRch, tryRot, effMod,
			isYuv, outSrcW, outSrcH, outDstW, outDstH)) {
			return false;
		}
		return true;
	};

	if (forceNoScale)
		drmRot = DRM_MODE_ROTATE_0;
	int32_t mSrcX = 0, mSrcY = 0, mSrcW = 0, mSrcH = 0;
	int32_t mDstX = 0, mDstY = 0, mDstW = 0, mDstH = 0;
	int32_t mRch = -1;
	bool ok = resolveGeomAndRch(drmRot, mSrcX, mSrcY, mSrcW, mSrcH,
		mDstX, mDstY, mDstW, mDstH, mRch);
	if (!ok && drmRot != DRM_MODE_ROTATE_0) {
		drmRot = DRM_MODE_ROTATE_0;
		ok = resolveGeomAndRch(drmRot, mSrcX, mSrcY, mSrcW, mSrcH,
			mDstX, mDstY, mDstW, mDstH, mRch);
	}
	if (!ok) {
		dpMirror.dpMirrorErrCount++;
		if (dpMirror.dpMirrorErrCount <= DIJUN_VDI_FRAME_LOG_BURST ||
		    (dpMirror.dpMirrorErrCount % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
			vlog("dp-mirror skip no-rch/geom mode=%s src=%dx%d dp=%dx%d busy=0x%x err_count=%u",
				dijun_vdi_dp_mirror_mode_name(dpMode),
				srcW, srcH, dpW, dpH, static_cast<unsigned>(mirrorBusy),
				dpMirror.dpMirrorErrCount);
		}
		return;
	}

	struct dijun_vdi_layer_commit mirrorLayer;
	std::memset(&mirrorLayer, 0, sizeof(mirrorLayer));
	mirrorLayer.plane_index = 0u;
	mirrorLayer.layer_id = srcLayer.layer_id;
	mirrorLayer.fd = srcLayer.fd;
	mirrorLayer.acquire_fence_fd = acquireGuard.fd;
	mirrorLayer.prebuilt_fb_id = 0u;
	mirrorLayer.width = srcLayer.width;
	mirrorLayer.height = srcLayer.height;
	mirrorLayer.stride = srcLayer.stride;
	mirrorLayer.format = srcLayer.format;
	mirrorLayer.modifier = effMod;
	mirrorLayer.slice_h = srcLayer.slice_h;
	mirrorLayer.buffer_size = srcLayer.buffer_size;
	mirrorLayer.has_dmta_tail = srcLayer.has_dmta_tail;
	mirrorLayer.dmabuf_sync_skip = srcLayer.dmabuf_sync_skip;
	mirrorLayer.dmabuf_cpu_write = srcLayer.dmabuf_cpu_write;
	mirrorLayer.src_x = mSrcX;
	mirrorLayer.src_y = mSrcY;
	mirrorLayer.src_w = mSrcW;
	mirrorLayer.src_h = mSrcH;
	mirrorLayer.dst_x = mDstX;
	mirrorLayer.dst_y = mDstY;
	mirrorLayer.dst_w = mDstW;
	mirrorLayer.dst_h = mDstH;
	mirrorLayer.zpos = 0u;
	mirrorLayer.alpha = 65535u;
	mirrorLayer.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
	mirrorLayer.rotation = drmRot;
	mirrorLayer.assigned_rch_id = mRch;
	mirrorLayer.color_space = srcLayer.color_space;
	mirrorLayer.is_hdr_layer = srcLayer.is_hdr_layer;
	mirrorLayer.hdr_headroom = srcLayer.hdr_headroom;

	int32_t mFence = -1;
	const int mrc = dijun_vdi_commit_layers_fences(&dpMirror.kms, &mirrorLayer, 1u,
		&mFence, nullptr);
	dijun_vdi_close_owned_fence(mFence);
	const int rot90Used = ((drmRot & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
	const int scalerUsed = ((rot90Used ? mSrcH : mSrcW) != mDstW ||
		(rot90Used ? mSrcW : mSrcH) != mDstH) ? 1 : 0;
	if (mrc != 0) {
		dpMirror.dpMirrorErrCount++;
		dijun_vdi_dp_log_diag_snapshot(&dpMirror.kms, dpMode, mRch,
			mSrcX, mSrcY, mSrcW, mSrcH, mDstX, mDstY, mDstW, mDstH,
			effMod, scalerUsed, mrc, dpMirror.dpMirrorOkCount,
			dpMirror.dpMirrorErrCount, dpMirror.dpMirrorErrCount <= DIJUN_VDI_FRAME_LOG_BURST ? 1 : 0);
		return;
	}
	dpMirror.dpMirrorOkCount++;
	dijun_vdi_dp_log_diag_snapshot(&dpMirror.kms, dpMode, mRch,
		mSrcX, mSrcY, mSrcW, mSrcH, mDstX, mDstY, mDstW, mDstH,
		effMod, scalerUsed, 0, dpMirror.dpMirrorOkCount,
		dpMirror.dpMirrorErrCount, 0);
	if (dpMirror.dpMirrorOkCount <= DIJUN_VDI_FRAME_LOG_BURST ||
	    (dpMirror.dpMirrorOkCount % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
		vlog("dp-mirror commit ok mode=%s seq=%u src=%dx%d@(%d,%d) dst=%dx%d@(%d,%d) "
		     "dp=%dx%d rch=%d fmt=%d mod=0x%llx rot=0x%x fence=%d",
			dijun_vdi_dp_mirror_mode_name(dpMode),
			dpMirror.dpMirrorOkCount, mSrcW, mSrcH, mSrcX, mSrcY,
			mDstW, mDstH, mDstX, mDstY, dpW, dpH, mRch, srcLayer.format,
			static_cast<unsigned long long>(effMod), drmRot, acquireGuard.fd);
	}
}

static pthread_mutex_t g_dp_hpd_param_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_dp_hpd_param_last = -1;
#ifdef DIJUN_HOST_TEST
static int (*g_test_dp_hpd_set_param_hook)(const char *, const char *) = nullptr;
#endif

static int (*ResolveDpHpdSetParamFnLocked())(const char *, const char *)
{
	using SetParamFn = int (*)(const char *, const char *);
#ifdef DIJUN_HOST_TEST
	if (g_test_dp_hpd_set_param_hook != nullptr)
		return g_test_dp_hpd_set_param_hook;
#endif
	static SetParamFn s_set_param = nullptr;
	static void *s_beget_dl = nullptr;
	static int s_probed = 0;
	if (s_probed == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "SetParameter");
		if (sym == nullptr) {
			static const char *const kBegetPaths[] = {
				"libbegetutil.z.so",
				"/system/lib64/chipset-pub-sdk/libbegetutil.z.so",
				"/system/lib64/chipset-sdk-sp/libbegetutil.z.so",
				"/system/lib64/platformsdk/libbegetutil.z.so",
			};
			for (size_t i = 0; i < sizeof(kBegetPaths) / sizeof(kBegetPaths[0]); ++i) {
				void *h = dlopen(kBegetPaths[i], RTLD_LAZY | RTLD_LOCAL);
				if (h != nullptr) {
					void *s = dlsym(h, "SetParameter");
					if (s != nullptr) {
						s_beget_dl = h;
						sym = s;
						break;
					}
					dlclose(h);
				}
			}
		}
		(void)s_beget_dl;
		if (sym != nullptr)
			std::memcpy(&s_set_param, &sym, sizeof(sym));
		s_probed = 1;
	}
	return s_set_param;
}

static void NotifyDpHpdParam(bool connected)
{
	const int cur = connected ? 1 : 0;
	pthread_mutex_lock(&g_dp_hpd_param_mtx);
	if (g_dp_hpd_param_last == cur) {
		pthread_mutex_unlock(&g_dp_hpd_param_mtx);
		return;
	}
	int (*fn)(const char *, const char *) = ResolveDpHpdSetParamFnLocked();
	if (fn == nullptr) {
		pthread_mutex_unlock(&g_dp_hpd_param_mtx);
		vlog("dp-hpd param SetParameter unresolved want=%d (will retry)", cur);
		return;
	}
	int rc = fn("dijun.dp.hpd_connected", connected ? "1" : "0");
	if (rc == 0) {
		g_dp_hpd_param_last = cur;
		pthread_mutex_unlock(&g_dp_hpd_param_mtx);
		vlog("dp-hpd param dijun.dp.hpd_connected=%d ok", cur);
	} else {
		pthread_mutex_unlock(&g_dp_hpd_param_mtx);
		vlog("dp-hpd param dijun.dp.hpd_connected=%d failed rc=%d (will retry)", cur, rc);
	}
}

void SyncExternalDpLocked(VdiState &state, bool *outChanged, bool *outConnected,
			  PendingVBlankRelease *outRelease = nullptr)
{
	uint32_t extConnId = 0;
	uint32_t extConnType = 0;
	int extConnected = 0;
	uint32_t extModes = 0;
	DisplaySlot &dpSlot = state.displays[1];
	const int dpMode = CurrentDpMirrorMode();
	const int wantExtended = (dpMode == DIJUN_DP_MIRROR_RS_HOTPLUG) ? 1 : 0;

	if (outChanged != nullptr)
		*outChanged = false;
	if (outConnected != nullptr)
		*outConnected = dpSlot.connected;
	if (outRelease != nullptr)
		std::memset(outRelease, 0, sizeof(*outRelease));
	if (state.displays[0].kms.init_state <= 0 || state.displays[0].kms.fd < 0)
		return;

	int prc = dijun_vdi_probe_external_connector(state.displays[0].kms.fd,
		&extConnId, &extConnType, &extConnected, &extModes);
	if (prc == 0 && extConnected != 0 && extConnId != 0) {
		if (!dpSlot.hwConnected || dpSlot.kms.init_state <= 0 ||
		    dpSlot.kms.connector_id != extConnId) {
			DrainLtpoInFlightLocked(state, true);
			(void)dijun_vdi_phaseb_restore_normal(&state.displays[0].kms, 0, "dp-plug");
			ClearSlotBuffersAndFences(dpSlot);
			if (dijun_vdi_init_external(&dpSlot.kms, &state.displays[0].kms, extConnId) == 0) {
				dpSlot.hwConnected = true;
				dpSlot.explicitPowerOff = false;
				(void)dijun_vdi_sync_dp_edid_audio(&dpSlot.kms);
				vlog("dp-hpd plug dev=1 conn=%u type=%u crtc=%u modes=%u selected=%ux%u@%u mode=%s(%d) extended=%d",
					extConnId, extConnType, dpSlot.kms.crtc_id, dpSlot.kms.mode_count,
					dpSlot.kms.modes[dpSlot.kms.selected_mode].width,
					dpSlot.kms.modes[dpSlot.kms.selected_mode].height,
					dpSlot.kms.modes[dpSlot.kms.selected_mode].refresh,
					dijun_vdi_dp_mirror_mode_name(dpMode), dpMode,
					wantExtended);
				MirrorHiLog(DIJUN_HILOG_SLOT_DP_HPD, 4, 100u,
					"dp-hpd plug dev=1 conn=%u type=%u crtc=%u modes=%u %ux%u@%u mode=%s(%d) ext=%d",
					extConnId, extConnType, dpSlot.kms.crtc_id, dpSlot.kms.mode_count,
					dpSlot.kms.modes[dpSlot.kms.selected_mode].width,
					dpSlot.kms.modes[dpSlot.kms.selected_mode].height,
					dpSlot.kms.modes[dpSlot.kms.selected_mode].refresh,
					dijun_vdi_dp_mirror_mode_name(dpMode), dpMode,
					wantExtended);
				dijun_vdi_dp_log_diag_snapshot(&dpSlot.kms, dpMode, -1,
					0, 0, 0, 0, 0, 0,
					static_cast<int32_t>(dpSlot.kms.fb_width),
					static_cast<int32_t>(dpSlot.kms.fb_height),
					0ULL, 0, 0, dpSlot.dpMirrorOkCount, dpSlot.dpMirrorErrCount, 1);
			}
		}
		if (dpSlot.hwConnected) {
			const bool wantRsScreen = (wantExtended != 0);
			if (wantRsScreen && !dpSlot.connected) {
				dpSlot.connected = true;
				dpSlot.explicitPowerOff = false;
				SyncVsyncKmsSnapshotLocked(state);
				if (outChanged != nullptr)
					*outChanged = true;
				if (outConnected != nullptr)
					*outConnected = true;
			} else if (!wantRsScreen && dpSlot.connected) {
				/* 扩展屏热切换为镜像模式：摘除 RS 独立副屏 VBlank，保持底层 CRTC-1 与 card0 不断开 */
				{
					std::lock_guard<std::mutex> vguard(state.vsyncLock);
					state.vsyncPoweringDown[1] = true;
					state.vsyncEnabled[1] = false;
					__atomic_store_n(&state.displays[1].kms.hgm_owns_vsync, 0u,
						__ATOMIC_RELEASE);
					state.vsyncReady[1] = false;
					state.vsyncPoweredOn[1] = false;
				}
				OnKmsVblankGate(reinterpret_cast<void *>(static_cast<uintptr_t>(1u)), 1, 0);
				ClearSlotBuffersAndFences(dpSlot);
				dpSlot.connected = false;
				{
					std::unique_lock<std::mutex> vguard(state.vsyncLock);
					if (outRelease != nullptr) {
						outRelease->refBase = state.vblankRefBase[1];
						outRelease->data = state.vblankData[1];
						outRelease->owner = &state.vblankData[1];
						outRelease->retained = state.vblankDataRetained[1];
					}
					state.vblank[1] = nullptr;
					state.vblankData[1] = nullptr;
					state.vblankRefBase[1] = nullptr;
					state.vblankDataRetained[1] = false;
					state.vsyncPoweringDown[1] = false;
					state.vsyncInModeset[1] = false;
					WaitVsyncCbInFlightZeroVsyncLocked(state, vguard, 1u);
				}
				SignalVsyncCtrl(state);
				if (outChanged != nullptr)
					*outChanged = true;
				if (outConnected != nullptr)
					*outConnected = false;
				vlog("dp-mode switch=%s(%d) dev=1 card0_fd_kept=%d",
					dijun_vdi_dp_mirror_mode_name(dpMode), dpMode,
					state.displays[0].kms.fd);
				MirrorHiLog(DIJUN_HILOG_SLOT_DP_HPD, 4, 100u,
					"dp-mode switch=%s(%d) dev=1 card0_fd_kept=%d",
					dijun_vdi_dp_mirror_mode_name(dpMode), dpMode,
					state.displays[0].kms.fd);
			}
		}
	} else if (dpSlot.hwConnected || dpSlot.connected) {
		const bool wasReported = dpSlot.connected;
		uint32_t oldConn = dpSlot.kms.connector_id;
		/* 严格遵守 state.lock -> vsyncLock 锁序：先摘除 DP-1 VBlank 并排空在途 ioctl，再 detach */
		{
			std::lock_guard<std::mutex> vguard(state.vsyncLock);
			state.vsyncPoweringDown[1] = true;
			state.vsyncEnabled[1] = false;
			state.vsyncReady[1] = false;
			state.vsyncPoweredOn[1] = false;
		}
		OnKmsVblankGate(reinterpret_cast<void *>(static_cast<uintptr_t>(1u)), 1, 0);
		ClearSlotBuffersAndFences(dpSlot);
		dijun_vdi_detach_external(&dpSlot.kms);
		dijun_vdi_clear_dp_edid_audio();
		std::memset(&dpSlot.hdrInput, 0, sizeof(dpSlot.hdrInput));
		std::memset(&dpSlot.displayHdrInput, 0, sizeof(dpSlot.displayHdrInput));
		dpSlot.displayUltrahdrHeadroom = 1.0f;
		dpSlot.compChangeLayers.clear();
		dpSlot.compChangeTypes.clear();
		dpSlot.hwConnected = false;
		dpSlot.connected = false;
		dpSlot.explicitPowerOff = false;
		{
			std::unique_lock<std::mutex> vguard(state.vsyncLock);
			state.vsyncEnabled[1] = false;
			if (outRelease != nullptr) {
				outRelease->refBase = state.vblankRefBase[1];
				outRelease->data = state.vblankData[1];
				outRelease->owner = &state.vblankData[1];
				outRelease->retained = state.vblankDataRetained[1];
			}
			state.vblank[1] = nullptr;
			state.vblankData[1] = nullptr;
			state.vblankRefBase[1] = nullptr;
			state.vblankDataRetained[1] = false;
			state.vsyncReady[1] = false;
			state.vsyncPoweredOn[1] = false;
			state.vsyncPoweringDown[1] = false;
			state.vsyncInModeset[1] = false;
			state.vsyncCrtcId[1] = 0;
			WaitVsyncCbInFlightZeroVsyncLocked(state, vguard, 1u);
		}
		SignalVsyncCtrl(state);
		SignalLtpoWake(state);
		if (wasReported) {
			if (outChanged != nullptr)
				*outChanged = true;
			if (outConnected != nullptr)
				*outConnected = false;
		}
		vlog("dp-hpd unplug dev=1 conn=%u card0_fd_kept=%d", oldConn, state.displays[0].kms.fd);
		MirrorHiLog(DIJUN_HILOG_SLOT_DP_HPD, 4, 100u,
			"dp-hpd unplug dev=1 conn=%u card0_fd_kept=%d", oldConn, state.displays[0].kms.fd);
	}
}

void *DpHpdLoop(void *)
{
	char ueventBuf[4096];

	for (;;) {
		VdiState &state = State();
		int stopFd = -1;
		int wakeFd = -1;
		int nlFd = -1;

		{
			std::lock_guard<std::mutex> hguard(state.hpdLock);
			if (state.hpdStopRequested || g_unloading.load() != 0)
				break;
			stopFd = state.hpdStopEventFd;
			wakeFd = state.hpdWakeEventFd;
			nlFd = state.hpdNetlinkFd;
		}

		struct pollfd pfds[3];
		nfds_t nfds = 0;
		int stopIdx = -1;
		int wakeIdx = -1;
		int nlIdx = -1;

		if (stopFd >= 0) {
			stopIdx = static_cast<int>(nfds);
			pfds[nfds++] = {stopFd, POLLIN, 0};
		}
		if (wakeFd >= 0) {
			wakeIdx = static_cast<int>(nfds);
			pfds[nfds++] = {wakeFd, POLLIN, 0};
		}
		if (nlFd >= 0) {
			nlIdx = static_cast<int>(nfds);
			pfds[nfds++] = {nlFd, POLLIN, 0};
		}
		if (nfds == 0)
			break;

		int prc = dijun_sys_poll(pfds, static_cast<unsigned long>(nfds), -1);
		if (prc < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (stopIdx >= 0 && (pfds[stopIdx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0)
			break;

		bool shouldReprobe = false;
		if (wakeIdx >= 0 && (pfds[wakeIdx].revents & POLLIN) != 0) {
			DrainEventFd(wakeFd);
			shouldReprobe = true;
		}
		if (nlIdx >= 0 && (pfds[nlIdx].revents & POLLIN) != 0) {
			for (;;) {
				long n = dijun_sys_read(nlFd, ueventBuf, sizeof(ueventBuf) - 1);
				if (n <= 0)
					break;
				ueventBuf[n] = '\0';
				if (UeventContainsHotplugToken(ueventBuf, n))
					shouldReprobe = true;
			}
		}

		if (shouldReprobe && g_unloading.load() == 0) {
			HotPlugCallback cb = nullptr;
			void *cbData = nullptr;
			bool changed = false;
			bool nowConn = false;
			bool syncRan = false;
			bool hwConn = false;
			PendingVBlankRelease dpRel{};

			{
				std::lock_guard<std::mutex> guard(state.lock);
				if (g_unloading.load() == 0 && state.hotplug != nullptr) {
					SyncExternalDpLocked(state, &changed, &nowConn, &dpRel);
					hwConn = state.displays[1].hwConnected;
					syncRan = true;
					if (changed) {
						cb = state.hotplug;
						cbData = state.hotplugData;
					}
				}
			}
			ReleasePendingVBlank(dpRel);
			if (changed && cb != nullptr && g_unloading.load() == 0) {
				cb(1u, nowConn, cbData);
				vlog("hotplug dev=1 connected=%d delivered source=uevent", nowConn ? 1 : 0);
			}
			if (syncRan && g_unloading.load() == 0) {
				NotifyDpHpdParam(hwConn);
			}
		}
	}
	return nullptr;
}

void EnsureDpHpdWorkerLocked(VdiState &state)
{
	std::lock_guard<std::mutex> hguard(state.hpdLock);
	if (state.hpdStopRequested || g_unloading.load() != 0)
		return;
	if (state.hpdStopEventFd < 0) {
		state.hpdStopEventFd = dijun_sys_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.hpdStopEventFd < 0)
			return;
	}
	if (state.hpdWakeEventFd < 0) {
		state.hpdWakeEventFd = dijun_sys_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.hpdWakeEventFd < 0)
			return;
	}
	if (state.hpdNetlinkFd < 0)
		state.hpdNetlinkFd = dijun_sys_netlink_open();
	if (!state.hpdThreadStarted) {
		if (pthread_create(&state.hpdThread, nullptr, DpHpdLoop, nullptr) == 0) {
			state.hpdThreadStarted = true;
			vlog("dp-hpd monitor started netlink_fd=%d", state.hpdNetlinkFd);
			MirrorHiLog(DIJUN_HILOG_SLOT_DP_HPD, 4, 100u,
				"dp-hpd monitor started netlink_fd=%d", state.hpdNetlinkFd);
		}
	}
}

void StopDpHpdWorker(void)
{
	VdiState &state = State();
	pthread_t tid;
	bool needJoin = false;
	int stopFd = -1;

	{
		std::lock_guard<std::mutex> hguard(state.hpdLock);
		state.hpdStopRequested = true;
		stopFd = state.hpdStopEventFd;
		tid = state.hpdThread;
		needJoin = state.hpdThreadStarted;
	}
	if (stopFd >= 0)
		SignalEventFd(stopFd);
	if (needJoin && !pthread_equal(pthread_self(), tid))
		(void)pthread_join(tid, nullptr);
	{
		std::lock_guard<std::mutex> hguard(state.hpdLock);
		state.hpdThreadStarted = false;
		CloseFdSafe(state.hpdStopEventFd);
		CloseFdSafe(state.hpdWakeEventFd);
		CloseFdSafe(state.hpdNetlinkFd);
	}
}

void SignalDpHpdWake(VdiState &state)
{
	int wakeFd = -1;

	{
		std::lock_guard<std::mutex> hguard(state.hpdLock);
		wakeFd = state.hpdWakeEventFd;
	}
	SignalEventFd(wakeFd);
}

void MaybeSyncDpModeSwitchLocked(VdiState &state)
{
	const DisplaySlot &dpSlot = state.displays[1];
	if (!dpSlot.hwConnected)
		return;
	const bool wantRs = (CurrentDpMirrorMode() == DIJUN_DP_MIRROR_RS_HOTPLUG);
	if (wantRs != dpSlot.connected)
		SignalDpHpdWake(state);
}

/* ---------- LTPO Phase B 异步 DDIC 自刷新工作器与 32ms 熔断协同 ---------- */

void SignalLtpoWake(VdiState &state)
{
	int wakeFd = -1;

	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		wakeFd = state.ltpoWakeEventFd;
	}
	SignalEventFd(wakeFd);
}

/* 必须在持有 state.lock 下调用；严守 state.lock -> state.ltpoLock 锁序。 */
void AbsorbLtpoPendingResultLocked(VdiState &state)
{
	bool haveResult = false;
	uint64_t snapGen = 0;
	uint64_t curGen = 0;
	struct dijun_vdi_phaseb_job doneJob;

	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		if (state.ltpoPendingResultValid) {
			doneJob = state.ltpoPendingJob;
			snapGen = state.ltpoPendingSnapGen;
			curGen = state.ltpoActivityGen;
			state.ltpoPendingResultValid = false;
			haveResult = true;
		}
	}
	if (haveResult) {
		(void)dijun_vdi_phaseb_complete_job(&state.displays[0].kms, &doneJob,
			snapGen == curGen ? 1 : 0);
	}
}

/* 必须在持有 state.lock 下调用：排空在途无锁 NONBLOCK ioctl 并立刻合并其结果。 */
void DrainLtpoInFlightLocked(VdiState &state, bool bumpGen)
{
	bool haveResult = false;
	uint64_t snapGen = 0;
	uint64_t curGen = 0;
	struct dijun_vdi_phaseb_job doneJob;

	{
		std::unique_lock<std::mutex> lguard(state.ltpoLock);
		if (bumpGen)
			state.ltpoActivityGen++;
		while (state.ltpoIoctlInFlight)
			state.ltpoInFlightCv.wait(lguard);
		if (state.ltpoPendingResultValid) {
			doneJob = state.ltpoPendingJob;
			snapGen = state.ltpoPendingSnapGen;
			curGen = state.ltpoActivityGen;
			state.ltpoPendingResultValid = false;
			haveResult = true;
		}
	}
	if (haveResult) {
		(void)dijun_vdi_phaseb_complete_job(&state.displays[0].kms, &doneJob,
			snapGen == curGen ? 1 : 0);
	}
}

bool RunLtpoPhaseBStep(VdiState &state)
{
	struct dijun_vdi_phaseb_env env;
	struct dijun_vdi_phaseb_job job;
	uint64_t snapGen = 0;
	int action = DIJUN_PHASEB_ACTION_NONE;
	bool needImmediateRecheck = false;

	if (g_unloading.load() != 0)
		return false;

	/* 所有配置文件 / sysfs / perf_daemon.status I/O 均在 state.lock 之外完成 */
	dijun_vdi_phaseb_sample_env(&env);

	{
		std::lock_guard<std::mutex> guard(state.lock);
		if (g_unloading.load() != 0)
			return false;
		AbsorbLtpoPendingResultLocked(state);
		(void)dijun_vdi_flush_wake_backlight_if_ready(&state.displays[0].kms, 0);
		SyncBacklightAsyncPolicyLocked(state);

		const int dpActive = (state.displays[1].hwConnected || state.displays[1].connected) ? 1 : 0;
		const int wbActive = (state.virtWbSlot.connected ||
			state.displays[1].kms.wb0_clone_pending != 0) ? 1 : 0;
		action = dijun_vdi_phaseb_prepare_job(&state.displays[0].kms, &env,
			dpActive, wbActive, &job);
		if (action != DIJUN_PHASEB_ACTION_NONE) {
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.ltpoStopRequested || g_unloading.load() != 0 ||
			    state.ltpoIoctlInFlight || state.ltpoPendingResultValid) {
				dijun_vdi_phaseb_release_job_fds(&job);
				return false;
			}
			snapGen = state.ltpoActivityGen;
			state.ltpoIoctlInFlight = true;
		}
	}

	if (action == DIJUN_PHASEB_ACTION_NONE)
		return false;

	/* 绝对不在持有 state.lock 时执行 DRM_MODE_ATOMIC_NONBLOCK 或 CREATEPROPBLOB */
	dijun_vdi_phaseb_execute_job(&job);

	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		state.ltpoPendingJob = job;
		state.ltpoPendingSnapGen = snapGen;
		state.ltpoPendingResultValid = true;
		state.ltpoIoctlInFlight = false;
		state.ltpoInFlightCv.notify_all();
	}

	{
		std::lock_guard<std::mutex> guard(state.lock);
		AbsorbLtpoPendingResultLocked(state);
		SyncBacklightAsyncPolicyLocked(state);
		const struct dijun_vdi &p = state.displays[0].kms;
		if (p.phase_b_active && p.phase_b_fused && !p.phase_b_need_sync_restore)
			needImmediateRecheck = true;
	}
	return needImmediateRecheck;
}

void CloseRealFdSafe(int &fd)
{
	if (fd >= 0) {
		(void)::close(fd);
		fd = -1;
	}
}

void ArmLtpoIdleTimerFd(int tfd, uint32_t delayMs)
{
	if (tfd < 0)
		return;
	struct itimerspec its;
	std::memset(&its, 0, sizeof(its));
	if (delayMs > 0u) {
		its.it_value.tv_sec = static_cast<time_t>(delayMs / 1000u);
		its.it_value.tv_nsec = static_cast<long>(delayMs % 1000u) * 1000000L;
	}
	(void)::timerfd_settime(tfd, 0, &its, nullptr);
}

void DrainTimerFd(int tfd)
{
	if (tfd < 0)
		return;
	uint64_t exp = 0;
	while (::read(tfd, &exp, sizeof(exp)) == static_cast<ssize_t>(sizeof(exp))) {
	}
}

int BindAodIpcSocketOne(const char *path, char *outBound, size_t outCap)
{
	if (outBound != nullptr && outCap > 0u)
		outBound[0] = '\0';
	if (path == nullptr || path[0] != '/')
		return -1;
	const size_t plen = std::strlen(path);
	struct sockaddr_un addr;
	if (plen == 0u || plen >= sizeof(addr.sun_path) || path[plen - 1u] == '/')
		return -1;
	if (outBound != nullptr && outCap <= plen)
		return -1;
	if (std::strstr(path, "/../") != nullptr ||
	    (plen >= 3u && std::strcmp(path + plen - 3u, "/..") == 0))
		return -1;

	/* Reject symlink immediate parent directory before touching target path. */
	size_t dlen = plen;
	while (dlen > 0u && path[dlen - 1u] != '/')
		dlen--;
	if (dlen > 1u) {
		char parentDir[sizeof(addr.sun_path)];
		const size_t pLenDir = dlen - 1u;
		if (pLenDir >= sizeof(parentDir))
			return -1;
		std::memcpy(parentDir, path, pLenDir);
		parentDir[pLenDir] = '\0';
		struct stat dirSt;
		if (::lstat(parentDir, &dirSt) != 0 || !S_ISDIR(dirSt.st_mode)) {
			vlog("aod-ipc-reject bad-parent dir=%s", parentDir);
			return -1;
		}
	}

	/* Anti-symlink guard: only remove a stale AF_UNIX socket; reject symlinks/regular files/dirs. */
	struct stat preSt;
	if (::lstat(path, &preSt) == 0) {
		if (!S_ISSOCK(preSt.st_mode)) {
			vlog("aod-ipc-reject non-socket path=%s mode=0%o",
				path, static_cast<unsigned>(preSt.st_mode & S_IFMT));
			return -1;
		}
		if (::unlink(path) != 0)
			return -1;
	}

	std::memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	int sfd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (sfd < 0)
		return -1;
	std::memcpy(addr.sun_path, path, plen + 1u);
	if (::bind(sfd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
		(void)::close(sfd);
		return -1;
	}

	/* Re-verify bound node via lstat (no symlink following, owner matches euid) before chown/chmod.
	 * Strictly forbids fchmod/fchmodat; uses chown(path, -1, 1003 [graphics]) + chmod(path, 0660). */
	struct stat postSt;
	const uid_t selfUid = ::geteuid();
	if (::lstat(path, &postSt) != 0 || !S_ISSOCK(postSt.st_mode) || postSt.st_uid != selfUid) {
		vlog("aod-ipc-reject post-bind-mismatch path=%s", path);
		(void)::close(sfd);
		return -1;
	}
	if (::chown(path, static_cast<uid_t>(-1),
		    static_cast<gid_t>(DIJUN_AOD_IPC_GRAPHICS_GID)) != 0) {
		vlog("aod-ipc-chown-warn path=%s gid=%u errno=%d",
			path, static_cast<unsigned>(DIJUN_AOD_IPC_GRAPHICS_GID), errno);
	}
	struct stat postChownSt;
	if (::lstat(path, &postChownSt) != 0 || !S_ISSOCK(postChownSt.st_mode) ||
	    postChownSt.st_dev != postSt.st_dev || postChownSt.st_ino != postSt.st_ino ||
	    postChownSt.st_uid != selfUid) {
		vlog("aod-ipc-reject post-chown-race path=%s", path);
		(void)::close(sfd);
		return -1;
	}
	if (::chmod(path, static_cast<mode_t>(DIJUN_AOD_IPC_SOCK_MODE)) != 0) {
		vlog("aod-ipc-chmod-warn path=%s mode=0%o errno=%d",
			path, static_cast<unsigned>(DIJUN_AOD_IPC_SOCK_MODE), errno);
	}
	if (outBound != nullptr && outCap > plen)
		std::memcpy(outBound, path, plen + 1u);
	return sfd;
}

int TouchEvdevIoctlPtr(int fd, uint32_t req, void *arg)
{
#if defined(__GLIBC__)
	return ::ioctl(fd, static_cast<unsigned long>(req), arg);
#else
	return ::ioctl(fd, static_cast<int>(req), arg);
#endif
}

unsigned char TouchAsciiLower(unsigned char c)
{
	return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c - 'A' + 'a') : c;
}

bool TouchStartsWithIcase(const char *s, const char *prefix)
{
	if (s == nullptr || prefix == nullptr)
		return false;
	while (*prefix != '\0') {
		if (*s == '\0' ||
		    TouchAsciiLower(static_cast<unsigned char>(*s)) !=
			    TouchAsciiLower(static_cast<unsigned char>(*prefix)))
			return false;
		s++;
		prefix++;
	}
	return true;
}

bool TouchEndsWithIcase(const char *s, const char *suffix)
{
	if (s == nullptr || suffix == nullptr)
		return false;
	const size_t slen = std::strlen(s);
	const size_t xlen = std::strlen(suffix);
	if (xlen == 0u || slen < xlen)
		return false;
	return TouchStartsWithIcase(s + (slen - xlen), suffix);
}

bool TouchContainsIcase(const char *hay, const char *needle)
{
	if (hay == nullptr || needle == nullptr || needle[0] == '\0')
		return false;
	const size_t nlen = std::strlen(needle);
	for (const char *p = hay; *p != '\0'; ++p) {
		size_t i = 0u;
		while (i < nlen && p[i] != '\0' &&
		       TouchAsciiLower(static_cast<unsigned char>(p[i])) ==
			       TouchAsciiLower(static_cast<unsigned char>(needle[i]))) {
			i++;
		}
		if (i == nlen)
			return true;
	}
	return false;
}

bool TouchHasPrefixedDigits(const char *s, const char *prefix)
{
	if (s == nullptr || prefix == nullptr)
		return false;
	const size_t plen = std::strlen(prefix);
	if (std::strncmp(s, prefix, plen) != 0)
		return false;
	if (s[plen] < '0' || s[plen] > '9')
		return false;
	for (size_t i = plen + 1u; s[i] != '\0'; ++i) {
		if (s[i] < '0' || s[i] > '9')
			return false;
	}
	return true;
}

bool TouchIsKnownVirtualVidPid(const struct input_id *id)
{
	if (id == nullptr)
		return true;
	if (id->vendor == kDijunVirtualVendorId &&
	    (id->product == 0xD14Au || /* dijun_touch_wake_bridge */
	     id->product == 0x5F0Du || /* dijun-fod-wakeup */
	     id->product == 0x5B7Au || /* dijun-backtap-input */
	     id->product == 0x4904u))  /* dijun-headset-media-key */
		return true;
	if (id->vendor == 0x18D1u && id->product == 0x4E45u)
		return true; /* dijun_anco_touch_240hz */
	return false;
}

bool TouchIsVirtualBridgeName(const char *name)
{
	if (name == nullptr || name[0] == '\0')
		return true;
	if (TouchStartsWithIcase(name, "dijun_") ||
	    TouchStartsWithIcase(name, "dijun-") ||
	    TouchStartsWithIcase(name, "uinput") ||
	    TouchContainsIcase(name, "uinput"))
		return true;
	if (TouchEndsWithIcase(name, "_bridge") ||
	    TouchEndsWithIcase(name, "-bridge"))
		return true;
	return false;
}

bool TouchPathHasSegment(const char *path, const char *seg)
{
	if (path == nullptr || seg == nullptr || seg[0] == '\0')
		return false;
	const size_t slen = std::strlen(seg);
	const char *p = path;
	while (*p != '\0') {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		const char *start = p;
		while (*p != '\0' && *p != '/')
			p++;
		if (static_cast<size_t>(p - start) == slen &&
		    std::memcmp(start, seg, slen) == 0)
			return true;
	}
	return false;
}

/* Match exact adjacent path segment pair: ".../<seg1>/<seg2>/..." (also at start/end). */
bool TouchPathHasSegmentPair(const char *path, const char *seg1, const char *seg2,
	const char **afterSeg2Out)
{
	if (afterSeg2Out != nullptr)
		*afterSeg2Out = nullptr;
	if (path == nullptr || seg1 == nullptr || seg2 == nullptr ||
	    seg1[0] == '\0' || seg2[0] == '\0')
		return false;
	const size_t l1 = std::strlen(seg1);
	const size_t l2 = std::strlen(seg2);
	const char *prevStart = nullptr;
	size_t prevLen = 0u;
	const char *p = path;
	while (*p != '\0') {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		const char *start = p;
		while (*p != '\0' && *p != '/')
			p++;
		const size_t curLen = static_cast<size_t>(p - start);
		if (prevStart != nullptr && prevLen == l1 && curLen == l2 &&
		    std::memcmp(prevStart, seg1, l1) == 0 &&
		    std::memcmp(start, seg2, l2) == 0) {
			if (afterSeg2Out != nullptr)
				*afterSeg2Out = p;
			return true;
		}
		prevStart = start;
		prevLen = curLen;
	}
	return false;
}

bool TouchPathIsUinputOrNonInputVirtualSysfs(const char *target)
{
	if (target == nullptr || target[0] == '\0')
		return false;
	if (TouchPathHasSegment(target, "uinput") ||
	    TouchPathHasSegment(target, "uhid"))
		return true;
	const char *afterVirt = nullptr;
	if (TouchPathHasSegmentPair(target, "devices", "virtual", &afterVirt)) {
		while (*afterVirt == '/')
			afterVirt++;
		if (*afterVirt == '\0')
			return true;
		const char *end = afterVirt;
		while (*end != '\0' && *end != '/')
			end++;
		if (static_cast<size_t>(end - afterVirt) != 5u ||
		    std::memcmp(afterVirt, "input", 5u) != 0)
			return true; /* e.g. devices/virtual/misc/..., devices/virtual/hid/... */
	}
	return false;
}

bool TouchPathIsVirtualInputSysfs(const char *target)
{
	if (target == nullptr || target[0] == '\0')
		return false;
	return TouchPathHasSegmentPair(target, "virtual", "input", nullptr);
}

bool TouchExtractInputLeaf(const char *target, char *out, size_t cap)
{
	if (target == nullptr || out == nullptr || cap < 8u)
		return false;
	size_t len = std::strlen(target);
	while (len > 0u && target[len - 1u] == '/')
		len--;
	if (len == 0u)
		return false;
	size_t start = len;
	while (start > 0u && target[start - 1u] != '/')
		start--;
	const size_t leafLen = len - start;
	if (leafLen == 0u || leafLen >= cap)
		return false;
	std::memcpy(out, target + start, leafLen);
	out[leafLen] = '\0';
	return TouchHasPrefixedDigits(out, "input");
}

ssize_t TouchDoReadlink(const char *path, char *buf, size_t cap,
	const TouchEvdevProbeOps *ops)
{
	if (path == nullptr || buf == nullptr || cap < 2u)
		return -1;
	const ssize_t rl = (ops != nullptr && ops->readlink_fn != nullptr)
		? ops->readlink_fn(path, buf, cap - 1u, ops->user)
		: ::readlink(path, buf, cap - 1u);
	if (rl <= 0) {
		buf[0] = '\0';
		return -1;
	}
	if (static_cast<size_t>(rl) >= (cap - 1u)) {
		buf[0] = '\0';
		return -2; /* Truncation -> immediate Fail-Closed */
	}
	buf[rl] = '\0';
	return rl;
}

/* Classify <sysfsRoot>/class/input/<evName> via 2-hop readlink (zero /proc access).
 * Returns: 1=physical, 0=virtual (/devices/virtual/input/), -3=explicit uinput (never whitelisted),
 *          -1=probe failed / truncated (Fail-Closed). */
int TouchProbeSysfsEvdevKind(const char *sysfsRoot, const char *evName,
	const TouchEvdevProbeOps *ops)
{
	if (sysfsRoot == nullptr || sysfsRoot[0] == '\0' ||
	    !TouchHasPrefixedDigits(evName, "event"))
		return -1;

	char pEv[512];
	char pDev[512];
	char pInp[512];
	char lEv[512];
	char lDev[512];
	char lInp[512];
	lEv[0] = '\0';
	lDev[0] = '\0';
	lInp[0] = '\0';

	const int n1 = std::snprintf(pEv, sizeof(pEv), "%s/class/input/%s", sysfsRoot, evName);
	const int n2 = std::snprintf(pDev, sizeof(pDev), "%s/class/input/%s/device", sysfsRoot, evName);
	if (n1 <= 0 || static_cast<size_t>(n1) >= sizeof(pEv) ||
	    n2 <= 0 || static_cast<size_t>(n2) >= sizeof(pDev))
		return -1;

	const ssize_t rEv = TouchDoReadlink(pEv, lEv, sizeof(lEv), ops);
	if (rEv == -2)
		return -1;
	const ssize_t rDev = TouchDoReadlink(pDev, lDev, sizeof(lDev), ops);
	if (rDev == -2)
		return -1;
	const bool gotEv = (rEv > 0);
	const bool gotDev = (rDev > 0);
	bool gotInp = false;

	if (gotDev && !TouchPathHasSegment(lDev, "devices")) {
		char inLeaf[64];
		if (TouchExtractInputLeaf(lDev, inLeaf, sizeof(inLeaf))) {
			const int n3 = std::snprintf(pInp, sizeof(pInp), "%s/class/input/%s",
				sysfsRoot, inLeaf);
			if (n3 <= 0 || static_cast<size_t>(n3) >= sizeof(pInp))
				return -1; /* 2nd-hop path truncation -> immediate Fail-Closed */
			const ssize_t rInp = TouchDoReadlink(pInp, lInp, sizeof(lInp), ops);
			if (rInp == -2)
				return -1;
			gotInp = (rInp > 0);
		}
	}

	if (!gotEv && !gotDev && !gotInp)
		return -1;

	if ((gotEv && TouchPathIsUinputOrNonInputVirtualSysfs(lEv)) ||
	    (gotDev && TouchPathIsUinputOrNonInputVirtualSysfs(lDev)) ||
	    (gotInp && TouchPathIsUinputOrNonInputVirtualSysfs(lInp)))
		return -3;

	if ((gotEv && TouchPathIsVirtualInputSysfs(lEv)) ||
	    (gotDev && TouchPathIsVirtualInputSysfs(lDev)) ||
	    (gotInp && TouchPathIsVirtualInputSysfs(lInp)))
		return 0;

	const bool hasDevices = (gotEv && TouchPathHasSegment(lEv, "devices")) ||
		(gotDev && TouchPathHasSegment(lDev, "devices")) ||
		(gotInp && TouchPathHasSegment(lInp, "devices"));
	return hasDevices ? 1 : -1;
}

constexpr size_t kAbsBitBytes = (static_cast<size_t>(ABS_MAX) / 8u) + 1u;
constexpr size_t kInputPropBitBytes = (static_cast<size_t>(INPUT_PROP_MAX) / 8u) + 1u;

bool TouchHasAbsMtXY(const unsigned char absBits[kAbsBitBytes])
{
	const bool hasX = ((absBits[ABS_MT_POSITION_X / 8] &
		(1u << (ABS_MT_POSITION_X % 8))) != 0u);
	const bool hasY = ((absBits[ABS_MT_POSITION_Y / 8] &
		(1u << (ABS_MT_POSITION_Y % 8))) != 0u);
	return hasX && hasY;
}

/* Narrow 6-condition exception for Xiaomi 15S Pro xiaomi_touch_dijun.ko kernel touchscreen
 * wrapper (aligned with #246): Bus=0x0000, Vendor=0x06C2, Product=0x0040, Version=0x0000,
 * Name=Xiaomi_Touch_Input_<N>, Phys=Xiaomi_Touch_Device_<same N>, INPUT_PROP_DIRECT,
 * and MT-B ABS_MT_POSITION_X & ABS_MT_POSITION_Y. Never called for explicit uinput/uhid
 * or non-input virtual paths. */
bool TouchIsXiaomiKernelTouchWrapper(int fd, const struct input_id *id, const char *name,
	bool gotAbs, const unsigned char absBits[kAbsBitBytes],
	const TouchEvdevProbeOps *ops)
{
	if (id == nullptr || name == nullptr || !gotAbs)
		return false;
	if (id->bustype != kXmKernelTouchBusType ||
	    id->vendor != kXmKernelTouchVendorId ||
	    id->product != kXmKernelTouchProductId ||
	    id->version != 0x0000u)
		return false;
	if (!TouchHasPrefixedDigits(name, "Xiaomi_Touch_Input_"))
		return false;
	if (!TouchHasAbsMtXY(absBits))
		return false;
	char phys[256];
	std::memset(phys, 0, sizeof(phys));
	const int prc = (ops != nullptr && ops->get_phys != nullptr)
		? ops->get_phys(fd, phys, sizeof(phys) - 1u, ops->user)
		: TouchEvdevIoctlPtr(fd, static_cast<uint32_t>(EVIOCGPHYS(sizeof(phys) - 1u)), phys);
	phys[sizeof(phys) - 1u] = '\0';
	if (prc < 0 || static_cast<size_t>(prc) >= (sizeof(phys) - 1u) ||
	    !TouchHasPrefixedDigits(phys, "Xiaomi_Touch_Device_"))
		return false;
	if (std::strcmp(name + 19, phys + 20) != 0)
		return false;
	unsigned char propBits[kInputPropBitBytes];
	std::memset(propBits, 0, sizeof(propBits));
	const int gprc = (ops != nullptr && ops->get_prop != nullptr)
		? ops->get_prop(fd, propBits, sizeof(propBits), ops->user)
		: TouchEvdevIoctlPtr(fd, static_cast<uint32_t>(EVIOCGPROP(sizeof(propBits))), propBits);
	if (gprc < 0)
		return false;
	return ((propBits[INPUT_PROP_DIRECT / 8] &
		(1u << (INPUT_PROP_DIRECT % 8))) != 0u);
}

bool TouchEvdevShouldAccept(int fd, const char *sysfsRoot, const char *evName,
	const TouchEvdevProbeOps *ops, int *reasonOut)
{
	if (reasonOut != nullptr)
		*reasonOut = kTouchEvdevRejIoctlId;

	struct input_id id;
	std::memset(&id, 0, sizeof(id));
	const int irc = (ops != nullptr && ops->get_id != nullptr)
		? ops->get_id(fd, &id, ops->user)
		: TouchEvdevIoctlPtr(fd, static_cast<uint32_t>(EVIOCGID), &id);
	if (irc < 0) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejIoctlId;
		return false;
	}
	if (id.bustype == BUS_VIRTUAL) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejBusVirtual;
		return false;
	}
	if (TouchIsKnownVirtualVidPid(&id)) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejVirtualVidPid;
		return false;
	}

	char name[256];
	std::memset(name, 0, sizeof(name));
	const int nrc = (ops != nullptr && ops->get_name != nullptr)
		? ops->get_name(fd, name, sizeof(name) - 1u, ops->user)
		: TouchEvdevIoctlPtr(fd, static_cast<uint32_t>(EVIOCGNAME(sizeof(name) - 1u)), name);
	name[sizeof(name) - 1u] = '\0';
	if (nrc < 0 || static_cast<size_t>(nrc) >= (sizeof(name) - 1u) || name[0] == '\0') {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejIoctlName;
		return false;
	}
	if (TouchIsVirtualBridgeName(name)) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejVirtualName;
		return false;
	}

	const int skind = TouchProbeSysfsEvdevKind(sysfsRoot, evName, ops);
	if (skind == -3) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejSysfsUinput;
		return false;
	}
	if (skind < 0) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejSysfsProbe;
		return false;
	}

	unsigned char absBits[kAbsBitBytes];
	std::memset(absBits, 0, sizeof(absBits));
	const bool gotAbs = ((ops != nullptr && ops->get_abs_bits != nullptr)
		? ops->get_abs_bits(fd, absBits, sizeof(absBits), ops->user)
		: TouchEvdevIoctlPtr(fd, static_cast<uint32_t>(EVIOCGBIT(EV_ABS, sizeof(absBits))), absBits)) >= 0;
	if (!gotAbs || !TouchHasAbsMtXY(absBits)) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejNotMultitouch;
		return false;
	}
	if (skind == 0 &&
	    !TouchIsXiaomiKernelTouchWrapper(fd, &id, name, gotAbs, absBits, ops)) {
		if (reasonOut != nullptr)
			*reasonOut = kTouchEvdevRejSysfsVirtual;
		return false;
	}
	if (reasonOut != nullptr)
		*reasonOut = kTouchEvdevAccept;
	return true;
}

int OpenTouchscreenInputFdFromRoots(const char *devDir, const char *sysfsRoot,
	const TouchEvdevProbeOps *ops)
{
	if (devDir == nullptr || devDir[0] == '\0' ||
	    sysfsRoot == nullptr || sysfsRoot[0] == '\0')
		return -1;
	for (int idx = 0; idx < 64; idx++) {
		char evName[24];
		char devPath[256];
		const int ne = std::snprintf(evName, sizeof(evName), "event%d", idx);
		if (ne <= 0 || static_cast<size_t>(ne) >= sizeof(evName) ||
		    !TouchHasPrefixedDigits(evName, "event"))
			continue;
		const int np = std::snprintf(devPath, sizeof(devPath), "%s/%s", devDir, evName);
		if (np <= 0 || static_cast<size_t>(np) >= sizeof(devPath))
			continue;
		const int fd = ::open(devPath, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
		if (fd < 0)
			continue;
		struct stat st;
		if (::fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
			(void)::close(fd);
			continue;
		}
		int reason = kTouchEvdevRejIoctlId;
		if (TouchEvdevShouldAccept(fd, sysfsRoot, evName, ops, &reason))
			return fd;
		(void)::close(fd);
	}
	return -1;
}

int OpenTouchscreenInputFd(const char *explicitPath)
{
	if (explicitPath != nullptr && explicitPath[0] != '\0')
		return ::open(explicitPath, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
#ifdef DIJUN_HOST_TEST
	return -1;
#else
	return OpenTouchscreenInputFdFromRoots("/dev/input", "/sys", nullptr);
#endif
}

/* R3-H [3(c)] Low-frequency deduplicated read-only diagnostic (max 8 lines per process):
 * distinguishes upper-layer near-fullscreen 1..2px offset overlays from GPU client-baked frames. */
void RecordNearFullscreenEdgeDiagLocked(VdiState &state, uint32_t devId,
	const DisplaySlot &disp, const VdiLayer &layer)
{
	if (state.edgeDiagCount >= kEdgeDiagMaxEntries)
		return;
	const int64_t crtcW = static_cast<int64_t>(disp.kms.fb_width);
	const int64_t crtcH = static_cast<int64_t>(disp.kms.fb_height);
	if (crtcW <= 0 || crtcH <= 0)
		return;
	const bool isSolid = IsSolidColorComp(layer.requestedCompType);
	const int32_t dw = layer.dstRect.w > 0 ? layer.dstRect.w :
		(isSolid ? static_cast<int32_t>(disp.kms.fb_width) : layer.width);
	const int32_t dh = layer.dstRect.h > 0 ? layer.dstRect.h :
		(isSolid ? static_cast<int32_t>(disp.kms.fb_height) : layer.height);
	const int32_t dx = layer.dstRect.x;
	const int32_t dy = layer.dstRect.y;
	if (dw <= 0 || dh <= 0)
		return;
	const int64_t rightGap = crtcW - (static_cast<int64_t>(dx) + static_cast<int64_t>(dw));
	const int64_t bottomGap = crtcH - (static_cast<int64_t>(dy) + static_cast<int64_t>(dh));
	if (dx < -2 || dx > 2 || dy < -2 || dy > 2 ||
	    rightGap < -2 || rightGap > 2 || bottomGap < -2 || bottomGap > 2)
		return;
	if (dx != 1 && dx != 2 && dy != 1 && dy != 2 &&
	    rightGap != 1 && rightGap != 2 && bottomGap != 1 && bottomGap != 2)
		return;
	const int32_t compType = static_cast<int32_t>(layer.requestedCompType);
	const int32_t transform = static_cast<int32_t>(layer.transform);
	for (uint32_t i = 0u; i < state.edgeDiagCount; i++) {
		const EdgeDiagEntry &e = state.edgeDiag[i];
		if (e.devId == devId && e.dx == dx && e.dy == dy &&
		    e.dw == dw && e.dh == dh && e.format == layer.format &&
		    e.compType == compType && e.transform == transform)
			return;
	}
	EdgeDiagEntry &slot = state.edgeDiag[state.edgeDiagCount++];
	slot.devId = devId;
	slot.dx = dx;
	slot.dy = dy;
	slot.dw = dw;
	slot.dh = dh;
	slot.format = layer.format;
	slot.compType = compType;
	slot.transform = transform;
	vlog("edge-diag-near-fs dev=%u idx=%u/%u lid=%u dst=(%d,%d,%d,%d) crtc=(%lld,%lld) "
	     "gap_rb=(%lld,%lld) fmt=%d comp=%d tf=%d",
		devId, state.edgeDiagCount, kEdgeDiagMaxEntries, layer.layerId,
		dx, dy, dw, dh, static_cast<long long>(crtcW), static_cast<long long>(crtcH),
		static_cast<long long>(rightGap), static_cast<long long>(bottomGap),
		layer.format, compType, transform);
}

void SignalLtpoFrameActivity(VdiState &state, uint32_t nextIdleMs = 1050u)
{
	int tfd = -1;
	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		tfd = state.ltpoTimerFd;
	}
	if (tfd >= 0)
		ArmLtpoIdleTimerFd(tfd, nextIdleMs);
}

bool ShouldArmPostpqFlushLocked(const struct dijun_vdi &kms)
{
	return !kms.is_external && kms.powered_on != 0 &&
		kms.power_mode == DPU_POWER_MODE_ON &&
		kms.aod_active == 0u && kms.fp_anim_active == 0u &&
		(kms.color_transform_dirty != 0 || kms.post_3dlut_dirty != 0) &&
		kms.postpq_flush_retries < 10u;
}

void DrainTouchInputAndBoost(VdiState &state, int touchFd)
{
	if (touchFd < 0)
		return;
	struct input_event evs[32];
	bool sawTouch = false;
	for (;;) {
		const ssize_t n = ::read(touchFd, evs, sizeof(evs));
		if (n < static_cast<ssize_t>(sizeof(struct input_event)))
			break;
		const size_t count = static_cast<size_t>(n) / sizeof(struct input_event);
		for (size_t i = 0; i < count; i++) {
			if ((evs[i].type == EV_ABS &&
			     (evs[i].code == ABS_MT_POSITION_X ||
			      evs[i].code == ABS_MT_POSITION_Y ||
			      evs[i].code == ABS_MT_TRACKING_ID)) ||
			    (evs[i].type == EV_KEY && evs[i].code == BTN_TOUCH && evs[i].value != 0)) {
				sawTouch = true;
			}
		}
	}
	if (!sawTouch)
		return;
	const uint64_t nowNs = dijun_sys_now_ns();
	bool modeChanged = false;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		DrainLtpoInFlightLocked(state, true);
		struct dijun_vdi &kms = state.displays[0].kms;
		bool hgmOwnsVsync = false;
		{
			std::lock_guard<std::mutex> vguard(state.vsyncLock);
			hgmOwnsVsync = state.vsyncEnabled[0];
			__atomic_store_n(&kms.hgm_owns_vsync, hgmOwnsVsync ? 1u : 0u,
				__ATOMIC_RELEASE);
		}
		dijun_vdi_ltpo_touch_boost(&kms, nowNs);
		if (kms.powered_on && kms.power_mode == DPU_POWER_MODE_ON && !kms.pre_on_active) {
			const uint32_t prevHw = kms.hw_mode;
			const uint32_t prevSel = kms.selected_mode;
			const uint32_t prevExec = kms.modeset_exec_count;
			const uint8_t prevDef = kms.deferred_modeset_pending;
			const uint32_t prevDefId = kms.deferred_mode_id;
			kms.vblank_gate_cb = OnKmsVblankGate;
			kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
			if (kms.phase_b_active || kms.phase_b_need_sync_restore)
				(void)dijun_vdi_phaseb_restore_normal(&kms, 1, "evdev-touch-boost");
			/* DEF-15: When RenderService/HGM actively owns VSync sampling
			 * (vsyncEnabled[0]==true), let HGM drive CRTC SetDisplayMode(120Hz) so
			 * VSyncGenerator::currRefreshRate_ never desyncs with UpdatePeriodLocked. */
			if (!hgmOwnsVsync) {
				for (uint32_t m = 0; m < kms.mode_count; m++) {
					if (kms.modes[m].refresh >= 120u) {
						if (kms.hw_mode != m || kms.selected_mode != m)
							(void)dijun_vdi_set_mode(&kms, kms.modes[m].id);
						break;
					}
				}
			}
			modeChanged = (kms.hw_mode != prevHw || kms.selected_mode != prevSel ||
				kms.modeset_exec_count != prevExec ||
				kms.deferred_modeset_pending != prevDef ||
				kms.deferred_mode_id != prevDefId);
			if (modeChanged)
				NotifyModesetAppliedLocked(state, 0u);
		}
	}
	SignalLtpoFrameActivity(state, 1550u);
}

int OnKmsUrgentWakePending(void *user)
{
	if (user == nullptr)
		return 0;
	const VdiState *st = static_cast<const VdiState *>(user);
	return st->powerUrgentWaiters.load(std::memory_order_acquire) != 0u ? 1 : 0;
}

bool IsUrgentWakePending(const VdiState &state)
{
	return state.powerUrgentWaiters.load(std::memory_order_acquire) != 0u;
}

struct UrgentPowerWaiterGuard {
	VdiState &st;
	bool active;
	UrgentPowerWaiterGuard(VdiState &s, bool enable) : st(s), active(enable)
	{
		if (active)
			st.powerUrgentWaiters.fetch_add(1u, std::memory_order_acq_rel);
	}
	void Release()
	{
		if (active) {
			st.powerUrgentWaiters.fetch_sub(1u, std::memory_order_acq_rel);
			active = false;
		}
	}
	~UrgentPowerWaiterGuard()
	{
		Release();
	}
};

constexpr uint64_t kFpAnimTargetPeriodMs = 32ull;
constexpr uint64_t kFpAnimStepThresholdMs = 28ull;

size_t CoalesceAodIpcBatch(const struct dijun_aod_ipc_msg *in, size_t inCount,
	struct dijun_aod_ipc_msg *out, bool initialFpActive, uint32_t *outCoalescedPairs)
{
	size_t outCount = 0u;
	uint32_t coalesced = 0u;
	bool priorFpActive = initialFpActive;

	for (size_t i = 0u; i < inCount; i++) {
		const struct dijun_aod_ipc_msg &m = in[i];
		if (m.magic != DIJUN_AOD_IPC_MAGIC || m.version != DIJUN_AOD_IPC_VERSION)
			continue;

		if (m.cmd == DIJUN_AOD_CMD_FP_RELEASE && m.force_off == 0u) {
			/* Tail-coalesce stale queued (FP_PRESS, FP_RELEASE) short-pulse pair.
			 * If fp_anim was already active prior to this batch and nothing stopped it yet,
			 * preserve a real FP_RELEASE instead of dropping both! */
			if (outCount > 0u &&
			    out[outCount - 1u].cmd == DIJUN_AOD_CMD_FP_PRESS &&
			    out[outCount - 1u].force_off == 0u) {
				if (priorFpActive) {
					out[outCount - 1u] = m;
					priorFpActive = false;
				} else {
					outCount--;
				}
				coalesced++;
				continue;
			}
			if (outCount > 0u &&
			    out[outCount - 1u].cmd == DIJUN_AOD_CMD_FP_RELEASE &&
			    out[outCount - 1u].force_off == 0u) {
				out[outCount - 1u] = m;
				priorFpActive = false;
				coalesced++;
				continue;
			}
			priorFpActive = false;
		} else if (m.cmd == DIJUN_AOD_CMD_FP_PRESS && m.force_off == 0u) {
			if (outCount > 0u &&
			    out[outCount - 1u].cmd == DIJUN_AOD_CMD_FP_PRESS &&
			    out[outCount - 1u].force_off == 0u) {
				out[outCount - 1u] = m;
				coalesced++;
				continue;
			}
		} else if (m.cmd == DIJUN_AOD_CMD_FORCE_OFF) {
			/* Pop trailing FP_PRESS before FORCE_OFF(1) so [FORCE_OFF(0), FP_PRESS, FORCE_OFF(1)]
			 * also collapses cleanly to [FORCE_OFF(1)]. */
			if (m.force_off != 0u && outCount > 0u &&
			    out[outCount - 1u].cmd == DIJUN_AOD_CMD_FP_PRESS) {
				outCount--;
				coalesced++;
			}
			/* Collapse redundant FORCE_OFF(0) immediately followed by FORCE_OFF(1)
			 * after an intermediate (FP_PRESS, FP_RELEASE) blind-unlock pair cancelled out */
			if (outCount > 0u && out[outCount - 1u].cmd == DIJUN_AOD_CMD_FORCE_OFF) {
				out[outCount - 1u] = m;
				if (m.force_off != 0u)
					priorFpActive = false;
				coalesced++;
				continue;
			}
			if (m.force_off != 0u)
				priorFpActive = false;
		} else if (m.cmd == DIJUN_AOD_CMD_TOUCH_BOOST) {
			if (outCount > 0u && out[outCount - 1u].cmd == DIJUN_AOD_CMD_TOUCH_BOOST) {
				if (m.timestamp_ns >= out[outCount - 1u].timestamp_ns)
					out[outCount - 1u] = m;
				coalesced++;
				continue;
			}
		} else if (m.cmd == DIJUN_AOD_CMD_ALS_PROX) {
			if (outCount > 0u && out[outCount - 1u].cmd == DIJUN_AOD_CMD_ALS_PROX &&
			    out[outCount - 1u].prox_near == m.prox_near &&
			    out[outCount - 1u].force_off == m.force_off) {
				out[outCount - 1u] = m;
				coalesced++;
				continue;
			}
		} else if (m.cmd == DIJUN_AOD_CMD_NATIVE_FRAME) {
			if (outCount > 0u && out[outCount - 1u].cmd == DIJUN_AOD_CMD_NATIVE_FRAME &&
			    out[outCount - 1u].force_off == m.force_off) {
				out[outCount - 1u] = m;
				coalesced++;
				continue;
			}
		} else if (m.cmd == DIJUN_AOD_CMD_COLOR_UPDATE) {
			bool merged = false;
			for (size_t prev = outCount; prev > 0u; prev--) {
				if (out[prev - 1u].cmd == DIJUN_AOD_CMD_COLOR_UPDATE) {
					out[prev - 1u] = m;
					coalesced++;
					merged = true;
					break;
				}
			}
			if (merged)
				continue;
		} else if (m.cmd == DIJUN_AOD_CMD_AMBIENT_CCT) {
			bool merged = false;
			for (size_t prev = outCount; prev > 0u; prev--) {
				if (out[prev - 1u].cmd == DIJUN_AOD_CMD_AMBIENT_CCT) {
					out[prev - 1u] = m;
					coalesced++;
					merged = true;
					break;
				}
			}
			if (merged)
				continue;
		} else if (m.cmd == DIJUN_AOD_CMD_POCKET || m.cmd == DIJUN_AOD_CMD_DWELL_EXPIRE ||
		           m.force_off != 0u) {
			priorFpActive = false;
		}
		out[outCount++] = m;
	}
	if (outCoalescedPairs != nullptr)
		*outCoalescedPairs = coalesced;
	return outCount;
}

void DrainAodIpcSocket(VdiState &state, int ipcFd)
{
	if (ipcFd < 0)
		return;
	/* Lock order: aodIpcDrainLock -> state.lock. SetDisplayPowerStatus NEVER acquires
	 * aodIpcDrainLock, so urgent PRE_ON/ON preemption stays non-blocking while concurrent
	 * callers of DrainAodIpcSocket stay strictly serialized and never return early before
	 * an already-dequeued packet finishes applying. */
	std::lock_guard<std::mutex> dguard(state.aodIpcDrainLock);
	struct dijun_aod_ipc_msg rawBatch[64];
	struct dijun_aod_ipc_msg batch[64];
	size_t rawCount = 0u;

	/* Drain queued datagrams OUTSIDE state.lock to eliminate lock starvation of PRE_ON/ON */
	while (rawCount < 64u) {
		struct dijun_aod_ipc_msg m;
		std::memset(&m, 0, sizeof(m));
		const ssize_t n = ::recv(ipcFd, &m, sizeof(m), MSG_DONTWAIT);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		if (n == static_cast<ssize_t>(sizeof(m)))
			rawBatch[rawCount++] = m;
	}
	if (rawCount == 0u)
		return;

	uint32_t coalescedPairs = 0u;
	const bool initialFpActive = state.fpAnimActiveFlag.load(std::memory_order_acquire);
	const size_t count = CoalesceAodIpcBatch(rawBatch, rawCount, batch, initialFpActive, &coalescedPairs);
	if (coalescedPairs > 0u) {
		state.aodIpcCoalescedPairs.fetch_add(coalescedPairs, std::memory_order_relaxed);
		vlog("aod-ipc coalesced raw=%zu effective=%zu dropped=%u",
			rawCount, count, coalescedPairs);
	}

	bool needTouchBoost = false;
	bool needPostpqFlush = false;
	for (size_t idx = 0u; idx < count; idx++) {
		const struct dijun_aod_ipc_msg &msg = batch[idx];
		if (IsUrgentWakePending(state)) {
			/* R10-FOD-Display: Both ON and PRE_ON immediately stop fp-anim inside
			 * dijun_vdi_power_on_ex(), so skip both FP_PRESS and FP_RELEASE off-lock
			 * to avoid contending with SetDisplayPowerStatus(PRE_ON/ON) on state.lock. */
			const bool skippableOnWake = (msg.force_off == 0u &&
				(msg.cmd == DIJUN_AOD_CMD_FP_PRESS ||
				 msg.cmd == DIJUN_AOD_CMD_FP_RELEASE ||
				 msg.cmd == DIJUN_AOD_CMD_TAP_WAKE ||
				 msg.cmd == DIJUN_AOD_CMD_MINUTE_TICK ||
				 msg.cmd == DIJUN_AOD_CMD_DWELL_EXPIRE ||
				 msg.cmd == DIJUN_AOD_CMD_ALS_PROX ||
				 msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME));
			if (skippableOnWake) {
				state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
				vlog("aod-ipc yield-for-urgent-wake skip cmd=%u rem=%zu",
					static_cast<unsigned>(msg.cmd), count - idx);
				(void)sched_yield();
				/* Continue scanning batch so trailing safety/state cmds (FORCE_OFF/POCKET/FP_RELEASE/TOUCH_BOOST)
				 * already dequeued from the socket are never silently dropped. */
				continue;
			}
			(void)sched_yield();
		}
		/*
		 * R4P10 P1-05: Perform 18MB native_aod_frame.bin read + IEEE CRC32 + OPR/FP
		 * verification OUTSIDE state.lock, and defer synchronous status fsync+rename
		 * until AFTER state.lock is released.
		 */
		struct dijun_native_aod_staged_frame staged{};
		bool hasStaged = false;
		if (msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME && msg.force_off == 0u &&
		    !IsUrgentWakePending(state)) {
			char framePath[256] = {};
			uint32_t maxOpr = 0u;
			uint64_t maxAge = 0ull;
			bool shouldStage = false;
			{
				std::lock_guard<std::mutex> cfgGuard(state.lock);
				const struct dijun_vdi &kmsCfg = state.displays[0].kms;
				if (!kmsCfg.aod_force_off && !kmsCfg.aod_pocket_occluded &&
				    !(kmsCfg.powered_on && kmsCfg.power_mode == DPU_POWER_MODE_ON)) {
					dijun_vdi_native_aod_get_config(&kmsCfg,
						framePath, sizeof(framePath),
						nullptr, 0u, &maxOpr, &maxAge);
					shouldStage = (framePath[0] == '/');
				}
			}
			if (shouldStage && !IsUrgentWakePending(state)) {
				(void)dijun_vdi_native_aod_stage_frame_unlocked(
					framePath, maxOpr, maxAge, dijun_sys_now_ns(), &staged);
				hasStaged = true;
			}
		}
		/*
		 * R10-FOD-Display: Stage fp-anim PNG theme cache OUTSIDE state.lock so disk I/O + PNG
		 * decode never stalls SetDisplayPowerStatus(PRE_ON/ON). Skip completely when ultrasonic
		 * screen-off fp-anim is disabled or an urgent wake waiter arrives mid-load.
		 */
		struct dijun_aod_fp_anim_cache stagedFpCache;
		dijun_aod_fp_anim_init(&stagedFpCache);
		bool hasStagedFp = false;
		if (msg.cmd == DIJUN_AOD_CMD_FP_PRESS && msg.force_off == 0u &&
		    !IsUrgentWakePending(state)) {
			char fpRoot[256] = {};
			char fpTheme[40] = {};
			bool shouldStageFp = false;
			{
				std::lock_guard<std::mutex> cfgGuard(state.lock);
				struct dijun_vdi &kmsCfg = state.displays[0].kms;
				kmsCfg.urgent_wake_cb = OnKmsUrgentWakePending;
				kmsCfg.urgent_wake_user = &state;
				if (dijun_vdi_fp_anim_would_start_locked(&kmsCfg) != 0 &&
				    (!kmsCfg.fp_anim_cache.loaded || kmsCfg.fp_anim_cache.frame_count == 0u)) {
					dijun_vdi_fp_anim_get_paths_locked(&kmsCfg,
						fpRoot, sizeof(fpRoot), fpTheme, sizeof(fpTheme));
					shouldStageFp = (fpRoot[0] != '\0');
				}
			}
			if (shouldStageFp && !IsUrgentWakePending(state)) {
				if (dijun_aod_fp_anim_load(&stagedFpCache, fpRoot,
				        fpTheme[0] != '\0' ? fpTheme : nullptr) == 0 &&
				    stagedFpCache.frame_count > 0u) {
					/* Actually pre-decode initial PNG frames (0..3, covering the ~130ms
					 * unlock window) OUTSIDE state.lock so disk I/O + zlib inflate never
					 * stall SetDisplayPowerStatus(PRE_ON/ON); abort immediately on wake. */
					const uint32_t preloadFrames = stagedFpCache.frame_count < 4u ?
						stagedFpCache.frame_count : 4u;
					for (uint32_t fi = 0u; fi < preloadFrames && !IsUrgentWakePending(state); fi++) {
						const struct dijun_aod_fp_rgba_frame *preFrame = nullptr;
						(void)dijun_aod_fp_anim_get_frame(&stagedFpCache, fi, &preFrame);
					}
					hasStagedFp = true;
				}
			}
			if (IsUrgentWakePending(state)) {
				dijun_aod_fp_anim_release(&stagedFpCache);
				hasStagedFp = false;
				state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
				(void)sched_yield();
				continue;
			}
		}
		bool statusDirty = false;
		struct dijun_native_aod_status_snap pendingStatus{};
		char pendingStatusPath[256] = {};
		{
			std::lock_guard<std::mutex> guard(state.lock);
			if (IsUrgentWakePending(state) && msg.force_off == 0u &&
			    (msg.cmd == DIJUN_AOD_CMD_FP_PRESS ||
			     msg.cmd == DIJUN_AOD_CMD_FP_RELEASE ||
			     msg.cmd == DIJUN_AOD_CMD_DWELL_EXPIRE ||
			     msg.cmd == DIJUN_AOD_CMD_TAP_WAKE ||
			     msg.cmd == DIJUN_AOD_CMD_MINUTE_TICK ||
			     msg.cmd == DIJUN_AOD_CMD_ALS_PROX ||
			     msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME)) {
				struct dijun_vdi &kmsPre = state.displays[0].kms;
				if (kmsPre.fp_anim_active != 0u) {
					kmsPre.fp_anim_urgent_abort_count++;
					(void)dijun_vdi_fp_anim_stop(&kmsPre, 0);
					state.fpAnimActiveFlag.store(false, std::memory_order_release);
					state.fpAnimStepStartMs.store(0ull, std::memory_order_release);
				}
				state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
				dijun_aod_fp_anim_release(&stagedFpCache);
				hasStagedFp = false;
				dijun_vdi_native_aod_stage_free(&staged);
				continue;
			}
			DrainLtpoInFlightLocked(state, true);
			struct dijun_vdi &kms = state.displays[0].kms;
			kms.urgent_wake_cb = OnKmsUrgentWakePending;
			kms.urgent_wake_user = &state;
			const bool isPowerOrBlankCmd = (msg.cmd == DIJUN_AOD_CMD_FORCE_OFF ||
				msg.cmd == DIJUN_AOD_CMD_DWELL_EXPIRE ||
				msg.cmd == DIJUN_AOD_CMD_POCKET ||
				msg.cmd == DIJUN_AOD_CMD_ALS_PROX ||
				msg.cmd == DIJUN_AOD_CMD_TAP_WAKE ||
				msg.cmd == DIJUN_AOD_CMD_FP_PRESS ||
				msg.cmd == DIJUN_AOD_CMD_FP_RELEASE ||
				msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME ||
				msg.force_off != 0u);
			if (isPowerOrBlankCmd)
				AcquireBacklightSyncBarrierLocked(state);
			if (IsUrgentWakePending(state) && msg.force_off == 0u &&
			    msg.cmd == DIJUN_AOD_CMD_FP_PRESS) {
				if (kms.fp_anim_active != 0u) {
					kms.fp_anim_urgent_abort_count++;
					(void)dijun_vdi_fp_anim_stop(&kms, 0);
					state.fpAnimActiveFlag.store(false, std::memory_order_release);
					state.fpAnimStepStartMs.store(0ull, std::memory_order_release);
				}
				state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
				if (isPowerOrBlankCmd)
					ReleaseBacklightSyncBarrierLocked(state);
				dijun_aod_fp_anim_release(&stagedFpCache);
				hasStagedFp = false;
				dijun_vdi_native_aod_stage_free(&staged);
				continue;
			}
			/* Transfer staged PNG cache ONLY after barrier & urgent-wake checks AND
			 * after confirming fp-anim will actually start (zero leaked cache on skip/ON). */
			if (hasStagedFp && msg.cmd == DIJUN_AOD_CMD_FP_PRESS && msg.force_off == 0u &&
			    dijun_vdi_fp_anim_would_start_locked(&kms) != 0 &&
			    (!kms.fp_anim_cache.loaded || kms.fp_anim_cache.frame_count == 0u)) {
				dijun_aod_fp_anim_release(&kms.fp_anim_cache);
				kms.fp_anim_cache = stagedFpCache;
				std::memset(&stagedFpCache, 0, sizeof(stagedFpCache));
				hasStagedFp = false;
				kms.fp_anim_preloaded_hits++;
			}
			if (kms.has_cmdlist_rch_pool) {
				const uint16_t otherMask = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
					((state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
					 state.displays[1].kms.active_rch_mask : 0u) |
					state.wbEngine.active_rch_mask |
					dijun_dpu_get_cross_crtc_active_mask(kms.crtc_id)));
				uint16_t fv = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~otherMask);
				uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherMask);
				const int32_t w = kms.fb_width > 0 ? static_cast<int32_t>(kms.fb_width) : 1440;
				const int32_t h = kms.fb_height > 0 ? static_cast<int32_t>(kms.fb_height) : 3200;
				int32_t picked = dijun_dpu_pick_rch_from_pool(0, 0, 0, w, h, w, h, &fv, &fg);
				if (picked >= 0)
					kms.last_client_rch_id = picked;
			}
			kms.vblank_gate_cb = OnKmsVblankGate;
			kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
			{
				/* R4P9 P1-03: Update hgm_owns_vsync synchronously inside vsyncLock */
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				__atomic_store_n(&kms.hgm_owns_vsync,
					state.vsyncEnabled[0] ? 1u : 0u, __ATOMIC_RELEASE);
			}
			const uint32_t prevHw = kms.hw_mode;
			const uint32_t prevSel = kms.selected_mode;
			const uint32_t prevExec = kms.modeset_exec_count;
			const uint8_t prevDef = kms.deferred_modeset_pending;
			const uint32_t prevDefId = kms.deferred_mode_id;
			const uint32_t prevPostpqDef = kms.postpq_deferred_count;
			kms.native_aod_staged = hasStaged ? &staged : nullptr;
			kms.native_aod_defer_status_write = 1u;
			kms.native_aod_status_dirty = 0u;
			(void)dijun_vdi_aod_apply_ipc(&kms, &msg);
			if (kms.postpq_deferred_count != prevPostpqDef && ShouldArmPostpqFlushLocked(kms))
				needPostpqFlush = true;
			kms.native_aod_staged = nullptr;
			if (kms.native_aod_status_dirty != 0u) {
				statusDirty = true;
				pendingStatus = kms.native_aod_pending_status;
				std::snprintf(pendingStatusPath, sizeof(pendingStatusPath), "%s",
					kms.native_aod_pending_status_path);
				kms.native_aod_status_dirty = 0u;
				kms.native_aod_deferred_status_flushes++;
			}
			kms.native_aod_defer_status_write = 0u;
			state.fpAnimActiveFlag.store(kms.fp_anim_active != 0u, std::memory_order_release);
			state.fpAnimStepStartMs.store(kms.fp_anim_step_start_ms, std::memory_order_release);
			if (kms.power_mode == DPU_POWER_MODE_OFF)
				ClearPendingReleaseFences(state.displays[0]);
			if (kms.hw_mode != prevHw || kms.selected_mode != prevSel ||
			    kms.modeset_exec_count != prevExec ||
			    kms.deferred_modeset_pending != prevDef ||
			    kms.deferred_mode_id != prevDefId) {
				NotifyModesetAppliedLocked(state, 0u);
			} else {
				SyncVsyncKmsSnapshotLocked(state);
			}
			if (isPowerOrBlankCmd)
				ReleaseBacklightSyncBarrierLocked(state);
			if (msg.cmd == DIJUN_AOD_CMD_TOUCH_BOOST)
				needTouchBoost = true;
			if (msg.cmd == DIJUN_AOD_CMD_FP_PRESS && kms.fp_anim_active != 0u)
				SignalLtpoWake(state);
		}
		if (statusDirty)
			dijun_vdi_native_aod_write_status_unlocked(pendingStatusPath, &pendingStatus);
		if (hasStagedFp)
			dijun_aod_fp_anim_release(&stagedFpCache);
		dijun_vdi_native_aod_stage_free(&staged);
		if (IsUrgentWakePending(state))
			(void)sched_yield();
	}
	if (needPostpqFlush)
		SignalLtpoFrameActivity(state, 64u);
	else if (needTouchBoost)
		SignalLtpoFrameActivity(state, 1550u);
}

/*
 * AOD-BUG-07: Independent daily LTPO step-down driven by timerfd inside composer_vdi.
 * Steps 120Hz -> 60Hz (after >=1000ms idle) -> 30Hz (after >=2200ms idle) when
 * idle_stepdown=1 in ltpo_modes.conf, hw_backlight >= 411, and no DP/WB session is active,
 * even when RenderService stops calling Commit() on a static screen.
 */
void RunLtpoDailyIdleStepdown(VdiState &state)
{
	if (IsUrgentWakePending(state)) {
		state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
		(void)sched_yield();
		return;
	}
	bool armPostpqRetry = false;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		if (g_unloading.load() != 0)
			return;
		struct dijun_vdi &kms = state.displays[0].kms;
		kms.urgent_wake_cb = OnKmsUrgentWakePending;
		kms.urgent_wake_user = &state;
		if (IsUrgentWakePending(state)) {
			if (kms.fp_anim_active != 0u) {
				kms.fp_anim_urgent_abort_count++;
				(void)dijun_vdi_fp_anim_stop(&kms, 0);
				state.fpAnimActiveFlag.store(false, std::memory_order_release);
				state.fpAnimStepStartMs.store(0ull, std::memory_order_release);
			}
			state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
			return;
		}
		if (kms.fp_anim_active != 0u) {
			const int rawNow = dijun_sys_now_ms();
			const uint64_t nowMs = rawNow > 0 ? static_cast<uint64_t>(static_cast<uint32_t>(rawNow)) : 0ull;
			const uint64_t refMs = kms.fp_anim_step_start_ms > 0ull ?
				kms.fp_anim_step_start_ms : kms.fp_anim_last_step_ms;
			if (refMs == 0ull || nowMs < refMs ||
			    (nowMs - refMs) >= kFpAnimStepThresholdMs) {
				AcquireBacklightSyncBarrierLocked(state);
				DrainLtpoInFlightLocked(state, true);
				if (IsUrgentWakePending(state)) {
					kms.fp_anim_urgent_abort_count++;
					(void)dijun_vdi_fp_anim_stop(&kms, 0);
					state.fpAnimActiveFlag.store(false, std::memory_order_release);
					state.fpAnimStepStartMs.store(0ull, std::memory_order_release);
					state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
					ReleaseBacklightSyncBarrierLocked(state);
					return;
				}
				kms.vblank_gate_cb = OnKmsVblankGate;
				kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
				(void)dijun_vdi_fp_anim_step(&kms);
				state.fpAnimActiveFlag.store(kms.fp_anim_active != 0u, std::memory_order_release);
				state.fpAnimStepStartMs.store(kms.fp_anim_step_start_ms, std::memory_order_release);
				if (kms.power_mode == DPU_POWER_MODE_OFF) {
					ClearPendingReleaseFences(state.displays[0]);
					SyncVsyncKmsSnapshotLocked(state);
				}
				ReleaseBacklightSyncBarrierLocked(state);
			}
			return;
		}
		if (kms.power_mode == DPU_POWER_MODE_DOZE ||
		    kms.power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
			AcquireBacklightSyncBarrierLocked(state);
			DrainLtpoInFlightLocked(state, true);
			if (IsUrgentWakePending(state)) {
				state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
				ReleaseBacklightSyncBarrierLocked(state);
				return;
			}
			kms.vblank_gate_cb = OnKmsVblankGate;
			kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
			if (dijun_vdi_aod_tick_and_guard(&kms) != 0 &&
			    kms.power_mode == DPU_POWER_MODE_OFF) {
				ClearPendingReleaseFences(state.displays[0]);
				SyncVsyncKmsSnapshotLocked(state);
			}
			ReleaseBacklightSyncBarrierLocked(state);
			return;
		}
		if (kms.early_pre_on_active != 0u) {
			AcquireBacklightSyncBarrierLocked(state);
			DrainLtpoInFlightLocked(state, true);
			if (IsUrgentWakePending(state)) {
				state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
				ReleaseBacklightSyncBarrierLocked(state);
				return;
			}
			kms.vblank_gate_cb = OnKmsVblankGate;
			kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
			if (dijun_vdi_early_pre_on_check_timeout(&kms) != 0) {
				state.earlyPreOnActiveFlag.store(false, std::memory_order_release);
				ClearPendingReleaseFences(state.displays[0]);
				SyncVsyncKmsSnapshotLocked(state);
			}
			ReleaseBacklightSyncBarrierLocked(state);
			return;
		}
		MaybeSyncDpModeSwitchLocked(state);
		if (kms.powered_on && kms.power_mode == DPU_POWER_MODE_ON &&
		    !kms.aod_active && !kms.fp_anim_active) {
			const uint64_t nowMs = dijun_sys_now_ns() / 1000000ULL;
			if (kms.thermal_last_poll_ms == 0ULL || nowMs < kms.thermal_last_poll_ms ||
			    (nowMs - kms.thermal_last_poll_ms) >= 250ULL) {
				const uint32_t prevHw = kms.hw_mode;
				const uint32_t prevSel = kms.selected_mode;
				const uint32_t prevExec = kms.modeset_exec_count;
				(void)dijun_vdi_refresh_thermal_scene_cap(&kms, nowMs);
				if (kms.hw_mode != prevHw || kms.selected_mode != prevSel ||
				    kms.modeset_exec_count != prevExec) {
					NotifyModesetAppliedLocked(state, 0u);
				}
			}
		}
		(void)dijun_vdi_flush_wake_backlight_if_ready(&kms, 0);
		SyncBacklightAsyncPolicyLocked(state);
		/* R4P9 P1-04: Flush stale deferred modeset when no next frame arrives (>55ms) */
		if (kms.powered_on && kms.power_mode == DPU_POWER_MODE_ON &&
		    !kms.aod_active && !kms.fp_anim_active && kms.deferred_modeset_pending != 0u) {
			DrainLtpoInFlightLocked(state, true);
			const uint32_t prevHw = kms.hw_mode;
			const uint32_t prevSel = kms.selected_mode;
			const uint32_t prevExec = kms.modeset_exec_count;
			const uint8_t prevDef = kms.deferred_modeset_pending;
			const uint32_t prevDefId = kms.deferred_mode_id;
			(void)dijun_vdi_flush_deferred_mode(&kms, 0);
			if (kms.hw_mode != prevHw || kms.selected_mode != prevSel ||
			    kms.modeset_exec_count != prevExec ||
			    kms.deferred_modeset_pending != prevDef ||
			    kms.deferred_mode_id != prevDefId) {
				NotifyModesetAppliedLocked(state, 0u);
			}
		}
		if (kms.powered_on && kms.power_mode == DPU_POWER_MODE_ON &&
		    !kms.aod_active && !kms.fp_anim_active &&
		    (kms.color_transform_dirty != 0 || kms.post_3dlut_dirty != 0)) {
			(void)dijun_vdi_flush_deferred_postpq(&kms, 0);
			if (ShouldArmPostpqFlushLocked(kms))
				armPostpqRetry = true;
		}
	}
	if (armPostpqRetry)
		SignalLtpoFrameActivity(state, 64u);
	struct dijun_vdi_phaseb_env env;
	dijun_vdi_phaseb_sample_env(&env);
	if (!env.conf.conf_present || env.conf.idle_stepdown == 0)
		return;
	const uint32_t minBl = env.conf.min_bl_threshold >= DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD ?
		env.conf.min_bl_threshold : DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;
	if (!env.bl_readable || env.hw_backlight < minBl)
		return;
	if (env.perf_status_fresh && env.perf_interactive_locked)
		return;

	bool modeChanged = false;
	uint32_t nextTimerMs = 0u;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		if (g_unloading.load() != 0)
			return;
		struct dijun_vdi &kms = state.displays[0].kms;
		kms.ltpo_idle_stepdown_enabled = 1;
		if (!kms.powered_on || kms.power_mode != DPU_POWER_MODE_ON ||
		    kms.aod_active || kms.pre_on_active ||
		    kms.frame_commit_count == 0u || kms.phase_b_active)
			return;
		{
			std::lock_guard<std::mutex> vguard(state.vsyncLock);
			/* BUG-GFX-11: When hgm_full_ltpo / idle_stepdown_with_vsync is active and
			 * Commit() has been idle >= 2500ms on a static desktop, step down cleanly and sync
			 * vsyncModesetGen; otherwise yield CRTC ownership while HGM VSync is active. */
			if (state.vsyncEnabled[0]) {
				const uint64_t preNowNs = dijun_sys_now_ns();
				const uint64_t preLastNs = kms.ltpo_last_frame_ns;
				const bool allowStaticStep = (kms.ltpo_idle_stepdown_with_vsync != 0 &&
					kms.frame_commit_count > 0u && preLastNs > 0ull &&
					preNowNs > preLastNs &&
					((preNowNs - preLastNs) / 1000000ull) >= 2500ull);
				if (!allowStaticStep)
					return;
			}
		}
		if (state.displays[1].hwConnected || state.displays[1].connected ||
		    state.virtWbSlot.connected || state.displays[1].kms.wb0_clone_pending != 0)
			return;

		const uint64_t nowNs = dijun_sys_now_ns();
		uint64_t lastActNs = kms.ltpo_last_frame_ns;
		if (kms.ltpo_last_touch_ns > lastActNs)
			lastActNs = kms.ltpo_last_touch_ns;
		if (kms.ltpo_last_video_pts_ns > lastActNs)
			lastActNs = kms.ltpo_last_video_pts_ns;
		if (lastActNs == 0ull || nowNs <= lastActNs)
			return;

		const uint64_t idleMs = (nowNs - lastActNs) / 1000000ull;
		const uint32_t curHz = kms.hw_mode < kms.mode_count ?
			kms.modes[kms.hw_mode].refresh : 120u;
		uint32_t targetHz = curHz;
		bool has1Hz = false;
		bool has10Hz = false;
		for (uint32_t m = 0; m < kms.mode_count; m++) {
			if (kms.modes[m].refresh == 1u)
				has1Hz = true;
			else if (kms.modes[m].refresh == 10u)
				has10Hz = true;
		}
		if (has1Hz && idleMs >= 4500ull) {
			targetHz = 1u;
		} else if (has10Hz && idleMs >= 3200ull) {
			targetHz = 10u;
			if (has1Hz)
				nextTimerMs = static_cast<uint32_t>(4550ull - idleMs);
		} else if (idleMs >= 2200ull) {
			targetHz = 30u;
			if (has10Hz)
				nextTimerMs = static_cast<uint32_t>(3250ull - idleMs);
		} else if (idleMs >= 1000ull) {
			targetHz = 60u;
			nextTimerMs = static_cast<uint32_t>(2250ull - idleMs);
		} else {
			nextTimerMs = static_cast<uint32_t>(1050ull - idleMs);
		}
		if (targetHz < curHz) {
			for (uint32_t m = 0; m < kms.mode_count; m++) {
				if (kms.modes[m].refresh == targetHz) {
					const uint32_t prevHw = kms.hw_mode;
					const uint32_t prevSel = kms.selected_mode;
					const uint32_t prevExec = kms.modeset_exec_count;
					const uint8_t prevDef = kms.deferred_modeset_pending;
					const uint32_t prevDefId = kms.deferred_mode_id;
					kms.has_pending_mode = 0;
					const uint32_t savedDebounce = kms.mode_down_debounce_ms;
					const int savedCfg = kms.mode_down_debounce_configured;
					const uint64_t savedPhaseBActMs = kms.phase_b_last_activity_ms;
					kms.mode_down_debounce_ms = 0u;
					kms.mode_down_debounce_configured = 1;
					(void)dijun_vdi_set_mode(&kms, kms.modes[m].id);
					kms.mode_down_debounce_ms = savedDebounce;
					kms.mode_down_debounce_configured = savedCfg;
					if (!kms.phase_b_active && savedPhaseBActMs > 0ull)
						kms.phase_b_last_activity_ms = savedPhaseBActMs;
					modeChanged = (kms.hw_mode != prevHw || kms.selected_mode != prevSel ||
						kms.modeset_exec_count != prevExec ||
						kms.deferred_modeset_pending != prevDef ||
						kms.deferred_mode_id != prevDefId);
					if (modeChanged)
						NotifyModesetAppliedLocked(state, 0u);
					break;
				}
			}
		}
	}
	if (armPostpqRetry && (nextTimerMs == 0u || nextTimerMs > 64u))
		nextTimerMs = 64u;
	if (nextTimerMs > 0u)
		SignalLtpoFrameActivity(state, nextTimerMs);
}

void NotifyRefreshCallback(uint32_t devId)
{
	VdiState &state = State();
	RefreshCallback cb = nullptr;
	void *data = nullptr;
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		cb = state.refreshCb;
		data = state.refreshData;
	}
	if (cb != nullptr)
		cb(devId, data);
}

void NotifyVBlankIdleCallback(uint32_t devId, uint64_t ns)
{
	VdiState &state = State();
	VBlankIdleCallback cb = nullptr;
	void *data = nullptr;
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		cb = state.vblankIdleCb;
		data = state.vblankIdleData;
	}
	if (cb != nullptr)
		cb(devId, ns, data);
}

void DrainAsyncModeCallbacks(VdiState &state, bool yieldBeforeInvoke)
{
	for (;;) {
		PendingAsyncModeCb batch[kAsyncModeQueueCap];
		uint32_t count = 0u;
		{
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.asyncModeCount == 0u || g_unloading.load() != 0)
				break;
			while (state.asyncModeCount > 0u && count < kAsyncModeQueueCap) {
				batch[count++] = state.asyncModeQ[state.asyncModeHead];
				state.asyncModeHead = (state.asyncModeHead + 1u) % kAsyncModeQueueCap;
				state.asyncModeCount--;
			}
			state.asyncModeCbInFlight += count;
		}
		if (count == 0u)
			break;
		if (yieldBeforeInvoke) {
			/* Ensure DisplayComposerService::SetDisplayModeAsync finishes storing this->modeCb_ = cb
			 * right after VDI returns 0 before OnMode fires on the worker thread. */
			(void)::usleep(60u);
		}
		for (uint32_t i = 0u; i < count; i++) {
			if (batch[i].cb != nullptr)
				batch[i].cb(batch[i].modeId, batch[i].periodNs, batch[i].data);
		}
		{
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.asyncModeCbInFlight >= count)
				state.asyncModeCbInFlight -= count;
			else
				state.asyncModeCbInFlight = 0u;
			if (state.asyncModeCbInFlight == 0u && state.asyncModeCount == 0u)
				state.ltpoInFlightCv.notify_all();
		}
	}
}

void *LtpoPhaseBLoop(void *)
{
	(void)setpriority(PRIO_PROCESS, 0, 10);
	bool immediateRecheck = false;

	for (;;) {
		VdiState &state = State();
		int stopFd = -1;
		int wakeFd = -1;
		int timerFd = -1;
		int ipcFd = -1;
		int touchFd = -1;

		DrainAsyncModeCallbacks(state, true);
		{
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.ltpoStopRequested || g_unloading.load() != 0)
				break;
			stopFd = state.ltpoStopEventFd;
			wakeFd = state.ltpoWakeEventFd;
			timerFd = state.ltpoTimerFd;
			ipcFd = state.aodIpcFd;
			touchFd = state.touchInputFd;
		}

		if (!immediateRecheck) {
			struct pollfd pfds[5];
			nfds_t nfds = 0;
			int stopIdx = -1;
			int wakeIdx = -1;
			int timerIdx = -1;
			int ipcIdx = -1;
			int touchIdx = -1;

			if (stopFd >= 0) {
				stopIdx = static_cast<int>(nfds);
				pfds[nfds++] = {stopFd, POLLIN, 0};
			}
			if (wakeFd >= 0) {
				wakeIdx = static_cast<int>(nfds);
				pfds[nfds++] = {wakeFd, POLLIN, 0};
			}
			if (timerFd >= 0) {
				timerIdx = static_cast<int>(nfds);
				pfds[nfds++] = {timerFd, POLLIN, 0};
			}
			if (ipcFd >= 0) {
				ipcIdx = static_cast<int>(nfds);
				pfds[nfds++] = {ipcFd, POLLIN, 0};
			}
			if (touchFd >= 0) {
				touchIdx = static_cast<int>(nfds);
				pfds[nfds++] = {touchFd, POLLIN, 0};
			}
			if (nfds == 0)
				break;

			int pollMs = g_ltpoPollMsOverride.load(std::memory_order_relaxed);
			if (pollMs <= 0)
				pollMs = static_cast<int>(DIJUN_LTPO_PHASEB_DEFAULT_POLL_MS);
			if (state.fpAnimActiveFlag.load(std::memory_order_acquire)) {
				const int rawNow = dijun_sys_now_ms();
				const uint64_t nowMs = rawNow > 0 ?
					static_cast<uint64_t>(static_cast<uint32_t>(rawNow)) : 0ull;
				const uint64_t stepStart = state.fpAnimStepStartMs.load(std::memory_order_acquire);
				int fpWaitMs = static_cast<int>(kFpAnimTargetPeriodMs);
				if (stepStart > 0ull && nowMs >= stepStart) {
					const uint64_t elapsed = nowMs - stepStart;
					if (elapsed >= kFpAnimStepThresholdMs)
						fpWaitMs = 1;
					else
						fpWaitMs = static_cast<int>(kFpAnimTargetPeriodMs - elapsed);
				}
				if (fpWaitMs < 1)
					fpWaitMs = 1;
				if (pollMs > fpWaitMs)
					pollMs = fpWaitMs;
			}

			if (state.earlyPreOnActiveFlag.load(std::memory_order_acquire) && pollMs > 50)
				pollMs = 50;

			int prc = dijun_sys_poll(pfds, static_cast<unsigned long>(nfds), pollMs);
			if (prc < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (stopIdx >= 0 &&
			    (pfds[stopIdx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0)
				break;
			if (wakeIdx >= 0 && (pfds[wakeIdx].revents & POLLIN) != 0) {
				DrainEventFd(wakeFd);
				DrainAsyncModeCallbacks(state, true);
#ifndef DIJUN_HOST_TEST
				if (touchFd < 0) {
					int newTfd = OpenTouchscreenInputFd(nullptr);
					if (newTfd >= 0) {
						std::lock_guard<std::mutex> lguard(state.ltpoLock);
						if (state.touchInputFd < 0 && !state.ltpoStopRequested) {
							state.touchInputFd = newTfd;
							touchFd = newTfd;
							vlog("ltpo-phaseb late touch evdev attached fd=%d", newTfd);
						} else {
							(void)::close(newTfd);
						}
					}
				}
#endif
			}
			if (touchIdx >= 0 && (pfds[touchIdx].revents & POLLIN) != 0)
				DrainTouchInputAndBoost(state, touchFd);
			if (ipcIdx >= 0 && (pfds[ipcIdx].revents & POLLIN) != 0)
				DrainAodIpcSocket(state, ipcFd);
			if (timerIdx >= 0 && (pfds[timerIdx].revents & POLLIN) != 0) {
				DrainTimerFd(timerFd);
				RunLtpoDailyIdleStepdown(state);
			}
		}
		RunLtpoDailyIdleStepdown(state);
		immediateRecheck = RunLtpoPhaseBStep(state);
	}
	return nullptr;
}

void *FodEarlyPreOnLoop(void *)
{
	VdiState &state = State();
	char path[256];
	int stopFd = -1;

	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		(void)snprintf(path, sizeof(path), "%s", state.fodPreonPath);
		stopFd = state.fodPreonStopEventFd;
	}

	const struct dijun_fod_early_preon_page *page = nullptr;
	uint32_t lastSeq = 0u;
	uint32_t mappedSeqInit = 0u;

	for (;;) {
		{
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.fodPreonStopRequested || state.ltpoStopRequested || g_unloading.load() != 0)
				break;
		}
		if (page == nullptr) {
			page = dijun_fod_early_preon_open_ro(path);
			if (page == nullptr) {
				if (stopFd < 0)
					break;
				struct pollfd pfd = {stopFd, POLLIN, 0};
				int prc = ::poll(&pfd, 1u, 500);
				if (prc > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0)
					break;
				continue;
			}
			mappedSeqInit = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
			lastSeq = mappedSeqInit;
			{
				std::lock_guard<std::mutex> lguard(state.ltpoLock);
				state.fodPreonMap = page;
				if (state.fodPreonStopRequested || state.ltpoStopRequested || g_unloading.load() != 0)
					break;
			}
			vlog("fod-early-preon attached ro path=%s init_seq=%u", path, mappedSeqInit);
		}

		/* Zero-Hz idle wait: blocks in kernel futex until auth_succeeded or shutdown wake. */
		(void)dijun_fod_early_preon_wait(page, lastSeq, nullptr);
		{
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.fodPreonStopRequested || state.ltpoStopRequested || g_unloading.load() != 0)
				break;
		}

		struct dijun_fod_early_preon_snap snap;
		uint32_t obsSeq = lastSeq;
		std::memset(&snap, 0, sizeof(snap));
		if (dijun_fod_early_preon_read_snapshot_state(page, &snap, &obsSeq) != 1) {
			/* Anchor lastSeq strictly to the seq observed inside the read attempt
			 * (NEVER a fresh post-failure reload):
			 *  - Stable invalid/zero even seq -> 0 Hz sleep in FUTEX_WAIT(obsSeq).
			 *  - Producer crashed mid-publish (odd obsSeq) -> 0 Hz sleep in FUTEX_WAIT(odd).
			 *  - Producer finished odd->even right after -EAGAIN -> FUTEX_WAIT(odd) returns
			 *    -EAGAIN immediately without sleeping (ZERO lost wakeups!). */
			lastSeq = obsSeq;
			continue;
		}
		if (snap.seq == lastSeq)
			continue;
		lastSeq = snap.seq;

		const uint64_t nowMonoNs = dijun_fod_early_preon_now_mono_ns();
		if (dijun_fod_early_preon_is_fresh(snap.auth_mono_ns, nowMonoNs) == 0) {
			std::lock_guard<std::mutex> guard(state.lock);
			state.displays[0].kms.early_pre_on_rejected_count++;
			vlog("fod-early-preon reject stale seq=%u sched=%llu",
				snap.seq, static_cast<unsigned long long>(snap.schedule_id));
			continue;
		}
		if (IsUrgentWakePending(state)) {
			state.urgentWakeYields.fetch_add(1u, std::memory_order_relaxed);
			continue;
		}

		int wakeLtpoFd = -1;
		const bool isCancel = ((snap.flags & DIJUN_FOD_EARLY_PREON_FLAG_CANCEL) != 0u);
		const bool isSpec = (!isCancel &&
			(snap.flags & DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK) == 0u &&
			(snap.flags & DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE) != 0u);
		{
			std::lock_guard<std::mutex> guard(state.lock);
			if (g_unloading.load() != 0)
				break;
			struct dijun_vdi &kms = state.displays[0].kms;
			if (isCancel) {
				if (kms.early_pre_on_active == 0u || kms.early_pre_on_speculative == 0u ||
				    IsUrgentWakePending(state))
					continue;
				EnsureBacklightWorkerLocked(state);
				AcquireBacklightSyncBarrierLocked(state);
				DrainLtpoInFlightLocked(state, true);
				kms.vblank_gate_cb = OnKmsVblankGate;
				kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
				if (dijun_vdi_early_pre_on_cancel(&kms) != 0) {
					state.earlyPreOnActiveFlag.store(kms.early_pre_on_active != 0u,
						std::memory_order_release);
					ClearPendingReleaseFences(state.displays[0]);
					SyncVsyncKmsSnapshotLocked(state);
				}
				ReleaseBacklightSyncBarrierLocked(state);
				continue;
			}
			if (!kms.handoff_done ||
			    (kms.powered_on && kms.power_mode == DPU_POWER_MODE_ON &&
			     kms.early_pre_on_active == 0u) ||
			    IsUrgentWakePending(state)) {
				kms.early_pre_on_rejected_count++;
				continue;
			}
			EnsureBacklightWorkerLocked(state);
			AcquireBacklightSyncBarrierLocked(state);
			DrainLtpoInFlightLocked(state, true);
			kms.vblank_gate_cb = OnKmsVblankGate;
			kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
			kms.urgent_wake_cb = OnKmsUrgentWakePending;
			kms.urgent_wake_user = &state;
			const uint32_t ttlMs = isSpec ?
				DIJUN_FOD_EARLY_PREON_SPECULATIVE_TTL_MS : DIJUN_FOD_EARLY_PREON_TTL_MS;
			const int rc = dijun_vdi_early_pre_on_zero_bl_ex(&kms, ttlMs, isSpec ? 1 : 0);
			state.fpAnimActiveFlag.store(kms.fp_anim_active != 0u,
				std::memory_order_release);
			state.fpAnimStepStartMs.store(kms.fp_anim_step_start_ms,
				std::memory_order_release);
			state.earlyPreOnActiveFlag.store(kms.early_pre_on_active != 0u,
				std::memory_order_release);
			if (rc == 0 && kms.early_pre_on_active != 0u) {
				SyncVsyncKmsSnapshotLocked(state);
				std::lock_guard<std::mutex> lguard(state.ltpoLock);
				wakeLtpoFd = state.ltpoWakeEventFd;
			}
			ReleaseBacklightSyncBarrierLocked(state);
		}
		if (wakeLtpoFd >= 0)
			SignalEventFd(wakeLtpoFd);
	}

	if (page != nullptr) {
		{
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			state.fodPreonMap = nullptr;
		}
		dijun_fod_early_preon_close(page);
		page = nullptr;
	}
	state.fodPreonExited.store(true, std::memory_order_release);
	return nullptr;
}

void StartFodEarlyPreOnWorkerLocked(VdiState &state, const char *path)
{
	if (path == nullptr || path[0] != '/')
		return;
	if (state.fodPreonThreadStarted || state.ltpoStopRequested || g_unloading.load() != 0)
		return;
	if (state.fodPreonStopEventFd < 0) {
		state.fodPreonStopEventFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.fodPreonStopEventFd < 0)
			return;
	}
	(void)snprintf(state.fodPreonPath, sizeof(state.fodPreonPath), "%s", path);
	state.fodPreonStopRequested = false;
	state.fodPreonExited.store(false, std::memory_order_release);
	if (pthread_create(&state.fodPreonThread, nullptr, FodEarlyPreOnLoop, nullptr) == 0) {
		state.fodPreonThreadStarted = true;
		vlog("fod-early-preon worker started path=%s", state.fodPreonPath);
	} else {
		state.fodPreonExited.store(true, std::memory_order_release);
		CloseRealFdSafe(state.fodPreonStopEventFd);
	}
}

void StopFodEarlyPreOnWorker(VdiState &state)
{
	pthread_t tid;
	bool needJoin = false;
	int stopFd = -1;

	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		state.fodPreonStopRequested = true;
		stopFd = state.fodPreonStopEventFd;
		tid = state.fodPreonThread;
		needJoin = state.fodPreonThreadStarted;
		if (state.fodPreonMap != nullptr)
			dijun_fod_early_preon_wake(state.fodPreonMap);
	}
	if (stopFd >= 0) {
		uint64_t one = 1ull;
		ssize_t wr = ::write(stopFd, &one, sizeof(one));
		(void)wr;
	}
	if (needJoin && !pthread_equal(pthread_self(), tid)) {
		/* Close tiny TOCTOU gap between stopRequested check and SYS_futex(FUTEX_WAIT). */
		for (int i = 0; i < 200 && !state.fodPreonExited.load(std::memory_order_acquire); i++) {
			{
				std::lock_guard<std::mutex> lguard(state.ltpoLock);
				if (state.fodPreonMap != nullptr)
					dijun_fod_early_preon_wake(state.fodPreonMap);
			}
			struct timespec ts = {0, 2000000L}; /* 2 ms */
			(void)nanosleep(&ts, nullptr);
		}
		(void)pthread_join(tid, nullptr);
	}
	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		state.fodPreonThreadStarted = false;
		state.fodPreonStopRequested = false;
		state.fodPreonMap = nullptr;
		state.fodPreonPath[0] = '\0';
		CloseRealFdSafe(state.fodPreonStopEventFd);
	}
}

void EnsureLtpoPhaseBWorkerLocked(VdiState &state)
{
	std::lock_guard<std::mutex> lguard(state.ltpoLock);
	if (state.ltpoStopRequested || g_unloading.load() != 0)
		return;
	if (state.ltpoStopEventFd < 0) {
		state.ltpoStopEventFd = dijun_sys_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.ltpoStopEventFd < 0)
			return;
	}
	if (state.ltpoWakeEventFd < 0) {
		state.ltpoWakeEventFd = dijun_sys_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (state.ltpoWakeEventFd < 0)
			return;
	}
	if (state.ltpoTimerFd < 0)
		state.ltpoTimerFd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
#ifndef DIJUN_HOST_TEST
	if (state.aodIpcFd < 0) {
		const char *envSock = std::getenv(DIJUN_AOD_IPC_ENV_KEY);
		if (envSock != nullptr && envSock[0] != '\0') {
			state.aodIpcFd = BindAodIpcSocketOne(envSock, state.aodIpcBoundPath,
				sizeof(state.aodIpcBoundPath));
		} else {
			state.aodIpcFd = BindAodIpcSocketOne(DIJUN_AOD_IPC_SOCK_DISPLAY,
				state.aodIpcBoundPath, sizeof(state.aodIpcBoundPath));
			if (state.aodIpcFd < 0) {
				state.aodIpcFd = BindAodIpcSocketOne(DIJUN_AOD_IPC_SOCK_VENDOR,
					state.aodIpcBoundPath, sizeof(state.aodIpcBoundPath));
			}
		}
	}
	if (state.touchInputFd < 0)
		state.touchInputFd = OpenTouchscreenInputFd(nullptr);
#endif
	if (!state.ltpoThreadStarted) {
		if (pthread_create(&state.ltpoThread, nullptr, LtpoPhaseBLoop, nullptr) == 0) {
			state.ltpoThreadStarted = true;
			vlog("ltpo-phaseb worker started poll_ms=%u ddic_modes=%u timer_fd=%d ipc_fd=%d touch_fd=%d",
				DIJUN_LTPO_PHASEB_DEFAULT_POLL_MS,
				state.displays[0].kms.ddic_mode_count,
				state.ltpoTimerFd, state.aodIpcFd, state.touchInputFd);
		}
	}
#ifndef DIJUN_HOST_TEST
	StartFodEarlyPreOnWorkerLocked(state, dijun_fod_early_preon_resolve_path(nullptr, 1));
#endif
}

void StopLtpoPhaseBWorker(void)
{
	VdiState &state = State();
	StopFodEarlyPreOnWorker(state);
	pthread_t tid;
	bool needJoin = false;
	int stopFd = -1;

	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		state.ltpoStopRequested = true;
		stopFd = state.ltpoStopEventFd;
		tid = state.ltpoThread;
		needJoin = state.ltpoThreadStarted;
	}
	if (stopFd >= 0)
		SignalEventFd(stopFd);
	if (needJoin && !pthread_equal(pthread_self(), tid))
		(void)pthread_join(tid, nullptr);
	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		state.ltpoThreadStarted = false;
		state.ltpoIoctlInFlight = false;
		state.ltpoPendingResultValid = false;
		state.asyncModeHead = 0u;
		state.asyncModeCount = 0u;
		state.asyncModeCbInFlight = 0u;
		CloseFdSafe(state.ltpoStopEventFd);
		CloseFdSafe(state.ltpoWakeEventFd);
		CloseRealFdSafe(state.ltpoTimerFd);
		CloseRealFdSafe(state.aodIpcFd);
		if (state.aodIpcBoundPath[0] != '\0') {
			(void)::unlink(state.aodIpcBoundPath);
			state.aodIpcBoundPath[0] = '\0';
		}
		CloseRealFdSafe(state.touchInputFd);
	}
}

/*
 * Alpha R4-B1 (P0-1): Trivial-POD backlight async coordinator with static pthread primitives
 * (zero C++ destructor -> immune to __cxa_atexit vs .fini_array destruction ordering on glibc/musl,
 * zero extra FDs, strict lock order: state.lock -> g_bl_lock; blThread NEVER acquires state.lock).
 */
struct BacklightAsyncState {
	pthread_t thread;
	bool threadStarted;
	bool stopRequested;
	bool panelReadyForAsync;
	bool syncBlocked;
	bool writeInFlight;
	bool pendingValid;
	uint32_t pendingLevel;
	uint32_t lastRequestedLevel;
	uint64_t lastRequestedGen;
	uint32_t lastWrittenLevel;
	uint32_t lastWrittenHw;
	int hbmHwState;
	uint64_t barrierGen;
	uint64_t lastWrittenGen;
	uint64_t lastAsyncCommitSeq;
	uint64_t syncedSeq;
	uint32_t asyncEnqueuedCount;
	uint32_t asyncCoalescedCount;
	uint32_t asyncFlushedCount;
	uint32_t directUnlockedCount;
	uint32_t syncBarrierCount;
	uint32_t thermalBlCapPct;
};

pthread_mutex_t g_bl_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_bl_cv = PTHREAD_COND_INITIALIZER;
BacklightAsyncState g_bl{};

void *BacklightWorkerLoop(void *)
{
	for (;;) {
		uint32_t levelToWrite = 0u;
		int localHbm = 0;
		uint64_t startGen = 0ull;

		pthread_mutex_lock(&g_bl_lock);
		while (!g_bl.stopRequested && g_unloading.load() == 0 &&
		       (!g_bl.pendingValid || g_bl.syncBlocked ||
			!g_bl.panelReadyForAsync || g_bl.writeInFlight)) {
			pthread_cond_wait(&g_bl_cv, &g_bl_lock);
		}
		if (g_bl.stopRequested || g_unloading.load() != 0) {
			pthread_mutex_unlock(&g_bl_lock);
			break;
		}
		levelToWrite = g_bl.pendingLevel;
		const uint32_t effBlCapPct = g_bl.thermalBlCapPct;
		g_bl.pendingValid = false;
		g_bl.writeInFlight = true;
		localHbm = g_bl.hbmHwState;
		startGen = g_bl.barrierGen;
		pthread_mutex_unlock(&g_bl_lock);

		uint32_t writtenHw = 0u;
		int wrc = 0;
		if (levelToWrite > 0u) {
			const uint32_t clampedLevel = dijun_vdi_thermal_clamp_level_pct(
				levelToWrite, effBlCapPct);
			wrc = dijun_vdi_backlight_write_nonzero_standalone(
				clampedLevel, &localHbm, &writtenHw);
		}

		pthread_mutex_lock(&g_bl_lock);
		g_bl.hbmHwState = localHbm;
		if (wrc == 0 && levelToWrite > 0u) {
			g_bl.lastWrittenLevel = levelToWrite;
			g_bl.lastWrittenHw = writtenHw;
			g_bl.lastWrittenGen = startGen;
			g_bl.lastAsyncCommitSeq++;
			g_bl.asyncFlushedCount++;
		} else if (wrc != 0 && g_bl.lastRequestedLevel == levelToWrite &&
			   g_bl.lastRequestedGen == startGen) {
			g_bl.lastRequestedLevel = 0u;
		}
		g_bl.writeInFlight = false;
		pthread_cond_broadcast(&g_bl_cv);
		pthread_mutex_unlock(&g_bl_lock);
	}
	return nullptr;
}

void EnsureBacklightWorkerLocked(VdiState &state)
{
	(void)state;
	pthread_mutex_lock(&g_bl_lock);
	if (!g_bl.stopRequested && g_unloading.load() == 0 && !g_bl.threadStarted) {
		if (pthread_create(&g_bl.thread, nullptr, BacklightWorkerLoop, nullptr) == 0)
			g_bl.threadStarted = true;
	}
	pthread_mutex_unlock(&g_bl_lock);
}

bool PanelReadyForAsyncBacklightLocked(const struct dijun_vdi &kms)
{
	return kms.init_state > 0 &&
		kms.powered_on != 0 &&
		kms.power_mode == DPU_POWER_MODE_ON &&
		kms.pre_on_active == 0u &&
		kms.early_pre_on_active == 0u &&
		kms.fp_anim_active == 0u &&
		kms.aod_active == 0u &&
		kms.wake_bl_gate_armed == 0u &&
		kms.bootanim_window_closed != 0 &&
		kms.phase_b_active == 0 &&
		kms.cur_backlight_known != 0 &&
		kms.cur_backlight_level > 0u;
}

void SyncBacklightAsyncPolicyLocked(VdiState &state)
{
	struct dijun_vdi &kms = state.displays[0].kms;
	const bool ready = PanelReadyForAsyncBacklightLocked(kms);
	uint32_t syncHwForMiDisp = 0u;

	pthread_mutex_lock(&g_bl_lock);
	if (g_bl.lastAsyncCommitSeq != g_bl.syncedSeq) {
		kms.mi_disp_hbm_enabled = g_bl.hbmHwState;
		if (!g_bl.pendingValid && g_bl.lastWrittenLevel > 0u &&
		    g_bl.lastWrittenGen == g_bl.barrierGen) {
			kms.cur_backlight_level = g_bl.lastWrittenLevel;
			kms.cur_backlight_known = 1;
			kms.pending_backlight_restore = 0;
			if (g_bl.lastWrittenHw > 0u) {
				kms.last_hw_bl_dbv = g_bl.lastWrittenHw;
				syncHwForMiDisp = g_bl.lastWrittenHw;
			}
		}
		g_bl.syncedSeq = g_bl.lastAsyncCommitSeq;
	} else {
		g_bl.hbmHwState = kms.mi_disp_hbm_enabled;
	}
	g_bl.panelReadyForAsync = ready && !g_bl.syncBlocked;
	g_bl.thermalBlCapPct = dijun_vdi_thermal_effective_bl_cap_pct(&kms);
	if (g_bl.panelReadyForAsync && g_bl.pendingValid && !g_bl.writeInFlight)
		pthread_cond_signal(&g_bl_cv);
	pthread_mutex_unlock(&g_bl_lock);

	if (syncHwForMiDisp > 0u && ready)
		dijun_vdi_sync_mi_disp_after_backlight(&kms, syncHwForMiDisp);
}

void AcquireBacklightSyncBarrierLocked(VdiState &state)
{
	pthread_mutex_lock(&g_bl_lock);
	const uint64_t prevGen = g_bl.barrierGen;
	g_bl.syncBlocked = true;
	g_bl.panelReadyForAsync = false;
	g_bl.pendingValid = false;
	g_bl.pendingLevel = 0u;
	g_bl.barrierGen++;
	g_bl.syncBarrierCount++;
	while (g_bl.writeInFlight)
		pthread_cond_wait(&g_bl_cv, &g_bl_lock);
	const uint32_t latestReq = (g_bl.lastRequestedGen == prevGen) ?
		g_bl.lastRequestedLevel : 0u;
	g_bl.lastRequestedLevel = 0u;
	struct dijun_vdi &kms = state.displays[0].kms;
	if (g_bl.lastAsyncCommitSeq != g_bl.syncedSeq) {
		kms.mi_disp_hbm_enabled = g_bl.hbmHwState;
		if (latestReq > 0u) {
			kms.cur_backlight_level = latestReq;
			kms.cur_backlight_known = 1;
			kms.pending_backlight_restore = 0;
		} else if (g_bl.lastWrittenLevel > 0u && g_bl.lastWrittenGen == prevGen) {
			kms.cur_backlight_level = g_bl.lastWrittenLevel;
			kms.cur_backlight_known = 1;
			kms.pending_backlight_restore = 0;
		}
		if (g_bl.lastWrittenHw > 0u && g_bl.lastWrittenGen == prevGen)
			kms.last_hw_bl_dbv = g_bl.lastWrittenHw;
		g_bl.syncedSeq = g_bl.lastAsyncCommitSeq;
	} else if (latestReq > 0u) {
		kms.cur_backlight_level = latestReq;
		kms.cur_backlight_known = 1;
		kms.pending_backlight_restore = 0;
	}
	pthread_mutex_unlock(&g_bl_lock);
}

void ReleaseBacklightSyncBarrierLocked(VdiState &state)
{
	const struct dijun_vdi &kms = state.displays[0].kms;
	const bool ready = PanelReadyForAsyncBacklightLocked(kms);

	pthread_mutex_lock(&g_bl_lock);
	g_bl.syncBlocked = false;
	g_bl.panelReadyForAsync = ready;
	g_bl.thermalBlCapPct = dijun_vdi_thermal_effective_bl_cap_pct(&kms);
	g_bl.hbmHwState = kms.mi_disp_hbm_enabled;
	pthread_cond_broadcast(&g_bl_cv);
	pthread_mutex_unlock(&g_bl_lock);
}

void StopBacklightWorker(void)
{
	pthread_t tid;
	bool needJoin = false;

	pthread_mutex_lock(&g_bl_lock);
	g_bl.stopRequested = true;
	g_bl.syncBlocked = true;
	g_bl.panelReadyForAsync = false;
	g_bl.pendingValid = false;
	g_bl.pendingLevel = 0u;
	tid = g_bl.thread;
	needJoin = g_bl.threadStarted;
	pthread_cond_broadcast(&g_bl_cv);
	pthread_mutex_unlock(&g_bl_lock);
	if (needJoin && !pthread_equal(pthread_self(), tid))
		(void)pthread_join(tid, nullptr);
	pthread_mutex_lock(&g_bl_lock);
	g_bl.threadStarted = false;
	g_bl.writeInFlight = false;
	pthread_mutex_unlock(&g_bl_lock);
}

void *HotplugProbeThread(void *)
{
	const int window_ms = 60000;
	int target = g_load_mono_ms + 1000;

	if (target < window_ms)
		target = window_ms;
	const int wait_ms = target - g_load_mono_ms;
#if DIJUN_PROBE_RETRY_JOIN
	if (WorkerWaitForStop(wait_ms))
		return nullptr;
#else
	ProbeSleepMs(wait_ms);
	if (g_unloading.load() != 0)
		return nullptr;
#endif
	const int calls = g_hotplug_calls.load();
	g_probe_reported.store(1);
	if (calls == 0) {
		vlog("probe hotplug=absent window_ms=%d up_ms=%d note=RegHotPlugCallback-never-called",
			window_ms, dijun_sys_now_ms());
	} else {
		vlog("probe hotplug=present window_ms=%d up_ms=%d calls=%d",
			window_ms, dijun_sys_now_ms(), calls);
	}
	return nullptr;
}

void StartHotplugProbe(void)
{
#if !DIJUN_PROBE_RETRY_JOIN
	pthread_t thread;
#endif
	int rc;

	g_load_mono_ms = dijun_sys_now_ms();
#if DIJUN_PROBE_RETRY_JOIN
	rc = StartWorker(g_probe_thread, g_probe_joinable, HotplugProbeThread);
#else
	rc = pthread_create(&thread, nullptr, HotplugProbeThread, nullptr);
#endif
	if (rc != 0) {
		vlog("probe hotplug=thread-unavailable step=pthread-create rc=%d", rc);
		return;
	}
#if !DIJUN_PROBE_RETRY_JOIN
	(void)pthread_detach(thread);
#endif
	vlog("probe hotplug=armed up_ms=%d window_ms=60000 pid=%d", g_load_mono_ms,
		dijun_sys_getpid());
}

int32_t InitLocked(VdiState &state)
{
	int rc;
	DisplaySlot &primary = state.displays[0];
	primary.kms.vblank_gate_cb = OnKmsVblankGate;
	primary.kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));

	if (primary.kms.init_state > 0) {
		primary.connected = true;
		return HDF_OK;
	}
	rc = dijun_vdi_init(&primary.kms);
	if (rc != 0) {
		vlog("init failed rc=%d stage=%s errno=%d", rc,
			dijun_vdi_stage_name(primary.kms.fail_stage), primary.kms.fail_errno);
		judge_line("init_done", HDF_FAIL,
			primary.kms.fail_errno != 0 ? primary.kms.fail_errno : EIO,
			"stage=%s rc_internal=%d inline",
			dijun_vdi_stage_name(primary.kms.fail_stage), rc);
		return HDF_FAIL;
	}
	primary.connected = true;
	(void)dijun_vdi_reload_color_effect_state(&primary.kms);
	(void)dijun_vdi_wb_init(&state.wbEngine, primary.kms.fd);
	(void)dijun_vdi_reload_dpu_offload_conf(&primary.kms, &state.wbEngine);
	EnsureBacklightWorkerLocked(state);
	SyncBacklightAsyncPolicyLocked(state);
	SyncVsyncKmsSnapshotLocked(state);
	judge_ok("init_done", "stage=ok inline mode_count=%u", primary.kms.mode_count);
	return HDF_OK;
}

bool Ready(VdiState &state)
{
	return state.displays[0].kms.init_state > 0;
}

const int kRetryFirstMs = 45000;
const int kRetryLastMs = 120000;
const int kRetryIntervalMs = 1000;
const int kRetryExtraWindowMs = 15000;
const int kRetrySummaryEvery = 10;

void judge_line(const char *phase, int32_t rc, int err, const char *format, ...)
{
	char detail[224];
	va_list args;

	detail[0] = '\0';
	if (format != nullptr) {
		va_start(args, format);
		(void)vsnprintf(detail, sizeof(detail), format, args);
		va_end(args);
	}
	vlog("%s ret=%d errno=%d detail=%s", phase, static_cast<int>(rc), err,
		detail[0] != '\0' ? detail : "-");
}

void judge_ok(const char *phase, const char *format, ...)
{
	char detail[224];
	va_list args;

	detail[0] = '\0';
	if (format != nullptr) {
		va_start(args, format);
		(void)vsnprintf(detail, sizeof(detail), format, args);
		va_end(args);
	}
	vlog("%s ret=0 errno=0 detail=%s", phase, detail[0] != '\0' ? detail : "-");
}

void dump_state(const char *when)
{
	VdiState &state = State();
	bool vsyncOn = false;

	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		vsyncOn = state.vsyncEnabled[0];
	}
	const DisplaySlot &p = state.displays[0];
	vlog("%s ret=0 errno=0 detail=init_state=%d fd=%d hotplug_calls=%d retry_started=%d "
		"retry_alive=%d hotplug_reported=%d reg_hotplug=%d client_buffer_set=%d "
		"vsync_enabled=%d layer_count=%u fb0=%u fb1=%u mode_count=%u dp_connected=%d",
		when, p.kms.init_state, p.kms.fd, g_hotplug_calls.load(),
		g_retry_started.load(), g_retry_alive.load(), g_hotplug_reported.load(),
		state.hotplug != nullptr ? 1 : 0, p.clientBufferSet ? 1 : 0,
		vsyncOn ? 1 : 0, p.layerCount, p.kms.fb_id[0],
		p.kms.fb_id[1], p.kms.mode_count, state.displays[1].connected ? 1 : 0);
}

bool RetryableStage(int stage)
{
	switch (stage) {
	case DIJUN_STAGE_NO_CONNECTED_DSI:
	case DIJUN_STAGE_NO_CONNECTED_DSI_TIMEOUT:
	case DIJUN_STAGE_NO_MODES:
	case DIJUN_STAGE_GET_ENCODER:
		return true;
	default:
		return false;
	}
}

void *ConnectorRetryThread(void *)
{
	const int load_ms = dijun_sys_now_ms();
	const int start_ms = load_ms < kRetryFirstMs ? kRetryFirstMs : load_ms;
	int end_ms = kRetryLastMs;
	int n = 0;
	int delivered = 0;

	if (end_ms <= start_ms)
		end_ms = start_ms + kRetryExtraWindowMs;
	g_retry_alive.store(1);
	vlog("retry armed start_ms=%d end_ms=%d interval_ms=%d pid=%d",
		start_ms, end_ms, kRetryIntervalMs, dijun_sys_getpid());
	if (start_ms > load_ms) {
#if DIJUN_PROBE_RETRY_JOIN
		if (WorkerWaitForStop(start_ms - load_ms)) {
#else
		ProbeSleepMs(start_ms - load_ms);
		if (g_unloading.load() != 0) {
#endif
			g_retry_alive.store(0);
			return nullptr;
		}
	}
	for (;;) {
		VdiState &state = State();
		struct dijun_vdi_probe probe;
		HotPlugCallback cb = nullptr;
		void *data = nullptr;
		uint32_t connId = 0;
		uint32_t modeCount = 0;
		uint32_t commitCount = 0;
		int failStage = 0;
		int failErrno = 0;
		bool shouldDeliver = false;
		int rc;
		int now;

		if (g_unloading.load() != 0)
			break;
		now = dijun_sys_now_ms();
		if (now > end_ms)
			break;
		{
			std::lock_guard<std::mutex> guard(state.lock);

#if DIJUN_PROBE_RETRY_JOIN
			if (g_unloading.load() != 0)
				break;
#endif
			cb = state.hotplug;
			data = state.hotplugData;
			const uint64_t retryGen = state.hotplugGen;
			rc = dijun_vdi_retry_once(&state.displays[0].kms, &probe);
			if (rc == 0) {
				state.displays[0].connected = true;
				SyncVsyncKmsSnapshotLocked(state);
				connId = state.displays[0].kms.connector_id;
				modeCount = state.displays[0].kms.mode_count;
				commitCount = state.displays[0].kms.commit_count;
				if (state.hotplugReportedGen < retryGen &&
				    g_hotplug_reported.exchange(1) == 0) {
					state.hotplugReportedGen = retryGen;
					shouldDeliver = true;
				}
			} else {
				failStage = state.displays[0].kms.fail_stage;
				failErrno = state.displays[0].kms.fail_errno;
			}
		}
		n++;
		vlog("retry n=%d status=%d modes=%u open=%d", n, probe.status, probe.modes,
			probe.open_ok);
		if (rc == 0) {
			if (shouldDeliver) {
				vlog("retry success n=%d at_ms=%d connector=%u modes=%u commits=%u",
					n, dijun_sys_now_ms(), connId,
					modeCount, commitCount);
#if DIJUN_PROBE_RETRY_JOIN
				if (cb != nullptr && g_unloading.load() == 0) {
#else
				if (cb != nullptr) {
#endif
					cb(0, true, data);
					vlog("hotplug dev=0 connected=1 delivered source=retry");
				}
			}
			delivered = 1;
			break;
		}
		if (n % kRetrySummaryEvery == 0) {
			vlog("retry n=%d last=stage=%s errno=%d fails=%d", n,
				dijun_vdi_stage_name(failStage),
				failErrno, n);
		}
#if DIJUN_PROBE_RETRY_JOIN
		if (WorkerWaitForStop(kRetryIntervalMs))
			break;
#else
		ProbeSleepMs(kRetryIntervalMs);
#endif
	}
	if (!delivered) {
		VdiState &state = State();

		vlog("retry giveup n=%d last=stage=%s errno=%d up_ms=%d", n,
			dijun_vdi_stage_name(state.displays[0].kms.fail_stage),
			state.displays[0].kms.fail_errno, dijun_sys_now_ms());
	}
	g_retry_alive.store(0);
	return nullptr;
}

bool StartConnectorRetry(void)
{
#if !DIJUN_PROBE_RETRY_JOIN
	pthread_t thread;
#endif
	int rc;

	if (g_retry_started.exchange(1) != 0)
		return true;
#if DIJUN_PROBE_RETRY_JOIN
	rc = StartWorker(g_retry_thread, g_retry_joinable, ConnectorRetryThread);
#else
	rc = pthread_create(&thread, nullptr, ConnectorRetryThread, nullptr);
#endif
	if (rc != 0) {
#if DIJUN_PROBE_RETRY_JOIN
		g_retry_started.store(0);
#endif
		vlog("retry thread-unavailable step=pthread-create rc=%d", rc);
		return false;
	}
#if !DIJUN_PROBE_RETRY_JOIN
	(void)pthread_detach(thread);
#endif
	return true;
}

const char *PowerStatusName(int32_t s)
{
	switch (s) {
	case 0:
		return "ON";
	case 1:
		return "STANDBY(DOZE)";
	case 2:
		return "SUSPEND(DOZE_SUSPEND)";
	case 3:
		return "OFF";
	case 4:
		return "OFF_FAKE";
	case 5:
		return "PRE_ON";
	case 7:
		return "DOZE";
	case 8:
		return "DOZE_SUSPEND";
	default:
		return "UNSUPPORTED";
	}
}

void RecordCompChangeLocked(DisplaySlot &disp, VdiLayer &layer, V1_0::CompositionType target)
{
	layer.resolvedCompType = target;
	if (layer.requestedCompType != target) {
		disp.compChangeLayers.push_back(layer.layerId);
		disp.compChangeTypes.push_back(static_cast<int32_t>(target));
	}
}

int32_t GamutToDataspace(int32_t gamut)
{
	switch (gamut) {
	case 3: /* DCI_P3 */
		return static_cast<int32_t>(DCI_P3_SRGB_FULL);
	case 4: /* SRGB */
	case 2: /* BT709 */
		return static_cast<int32_t>(BT709_SRGB_FULL);
	case 7: /* BT2020 */
	case 10: /* DISPLAY_BT2020 */
		return static_cast<int32_t>(BT2020_SRGB_FULL);
	case 8: /* BT2100_PQ */
		return static_cast<int32_t>(BT2020_ST2084_FULL);
	case 9: /* BT2100_HLG */
		return static_cast<int32_t>(BT2020_HLG_FULL);
	case 6: /* DISPLAY_P3 */
	default:
		return static_cast<int32_t>(GAMUT_DISPLAY_P3);
	}
}

static float ParseHdrHeadroomLocked(const std::string &key,
	const std::vector<int8_t> &value)
{
	float hr = 1.0f;
	if (key == "HdrHeadroom" && value.size() >= sizeof(float)) {
		std::memcpy(&hr, value.data(), sizeof(hr));
		if (!std::isfinite(hr))
			hr = 1.0f;
	} else if (key == "GainmapMetadata" && !value.empty()) {
		if (value.size() == sizeof(float)) {
			float cand = 1.0f;
			std::memcpy(&cand, value.data(), sizeof(cand));
			hr = (std::isfinite(cand) && cand >= 1.0f && cand <= 8.0f) ? cand : 2.5f;
		} else {
			hr = 2.5f;
		}
	}
	if (!std::isfinite(hr) || hr < 1.0f)
		hr = 1.0f;
	if (hr > 8.0f)
		hr = 8.0f;
	return hr;
}

static bool HasHdrPayload(const struct dijun_vdi_hdr_meta_input &m, float hr)
{
	return (std::isfinite(m.max_lum) && m.max_lum > 0.0f) ||
		(std::isfinite(m.max_cll) && m.max_cll > 0.0f) ||
		m.dyn_size > 0u ||
		m.peak_nit > 0u ||
		(std::isfinite(hr) && hr >= 1.5f);
}

static bool ApplyHdrParamToTargetLocked(struct dijun_vdi_hdr_meta_input &target,
	float &targetHeadroom, const std::string &key, const std::vector<int8_t> &value)
{
	if (key == "HdrStaticMetadata") {
		if (value.empty()) {
			target.red_x = 0.0f;
			target.red_y = 0.0f;
			target.green_x = 0.0f;
			target.green_y = 0.0f;
			target.blue_x = 0.0f;
			target.blue_y = 0.0f;
			target.white_x = 0.0f;
			target.white_y = 0.0f;
			target.max_lum = 0.0f;
			target.min_lum = 0.0f;
			target.max_cll = 0.0f;
			target.max_fall = 0.0f;
			if (!HasHdrPayload(target, targetHeadroom))
				target.eotf = 0u;
			return true;
		}
		if (value.size() >= sizeof(float) * 12u) {
			float f[12];
			std::memcpy(f, value.data(), sizeof(f));
			for (int i = 0; i < 12; i++) {
				if (!std::isfinite(f[i]))
					f[i] = 0.0f;
			}
			target.red_x = f[0];
			target.green_x = f[1];
			target.blue_x = f[2];
			target.white_x = f[3];
			target.red_y = f[4];
			target.green_y = f[5];
			target.blue_y = f[6];
			target.white_y = f[7];
			target.max_lum = f[8];
			target.min_lum = f[9];
			target.max_cll = f[10];
			target.max_fall = f[11];
			if (target.eotf == 0u && HasHdrPayload(target, targetHeadroom))
				target.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
			return true;
		}
		if (value.size() >= sizeof(struct hdr_metadata_infoframe)) {
			struct hdr_metadata_infoframe info;
			std::memcpy(&info, value.data(), sizeof(info));
			target.eotf = info.eotf;
			target.red_x = static_cast<float>(info.display_primaries[0].x) / 50000.0f;
			target.red_y = static_cast<float>(info.display_primaries[0].y) / 50000.0f;
			target.green_x = static_cast<float>(info.display_primaries[1].x) / 50000.0f;
			target.green_y = static_cast<float>(info.display_primaries[1].y) / 50000.0f;
			target.blue_x = static_cast<float>(info.display_primaries[2].x) / 50000.0f;
			target.blue_y = static_cast<float>(info.display_primaries[2].y) / 50000.0f;
			target.white_x = static_cast<float>(info.white_point.x) / 50000.0f;
			target.white_y = static_cast<float>(info.white_point.y) / 50000.0f;
			target.max_lum = static_cast<float>(info.max_display_mastering_luminance);
			target.min_lum = static_cast<float>(info.min_display_mastering_luminance) / 10000.0f;
			target.max_cll = static_cast<float>(info.max_cll);
			target.max_fall = static_cast<float>(info.max_fall);
			return true;
		}
		return false;
	}
	if (key == "HdrDynamicMetadata" || key == "HdrVividMetadata" ||
	    key == "SpatialDapVisionMetadata") {
		if (value.empty()) {
			target.dyn_size = 0u;
			if (!HasHdrPayload(target, targetHeadroom))
				target.eotf = 0u;
			return true;
		}
		uint32_t n = value.size() <= DIJUN_DP_MAX_METADATA_SIZE ?
			static_cast<uint32_t>(value.size()) : DIJUN_DP_MAX_METADATA_SIZE;
		target.dyn_size = n;
		std::memcpy(target.dyn_data, value.data(), n);
		if (target.eotf == 0u)
			target.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
		return true;
	}
	if (key == "MetadataType") {
		/* OHOS .130 CM_HDR_Metadata_Type (verified in librender_service.z.so):
		 *   0: CM_METADATA_NONE (SDR)
		 *   1: CM_VIDEO_HLG (HLG)
		 *   2: CM_VIDEO_HDR10 (PQ ST2084)
		 *   3: CM_VIDEO_HDR_VIVID (HDR Vivid)
		 *   4: CM_IMAGE_HDR_VIVID_DUAL (SDR base + Gainmap -> NEVER force PQ!)
		 *   5: CM_IMAGE_HDR_VIVID_SINGLE (single-layer HDR Vivid)
		 *   6: CM_IMAGE_HDR_ISO_DUAL (ISO 21496-1 SDR base + Gainmap -> NEVER force PQ!)
		 *   7: CM_IMAGE_HDR_ISO_SINGLE (single-layer ISO HDR)
		 *  60..63: CM_VIDEO_AI_HDR* (SDR video + AI metadata -> NEVER force PQ!)
		 */
		if (value.size() >= sizeof(int32_t)) {
			int32_t mt = 0;
			std::memcpy(&mt, value.data(), sizeof(mt));
			if (mt == 1 || mt == 3 || mt == 5) {
				target.eotf = DIJUN_CTA861_EOTF_HLG;
			} else if (mt == 2 || mt == 7) {
				target.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
			} else if (mt == 4 || mt == 6) {
				/* Dual-layer SDR base + Gainmap: base buffer is SDR, NEVER force ST2084 */
				target.eotf = 0u;
			} else {
				/* SDR (0), AI_HDR SDR (60..63), or unknown */
				if (!HasHdrPayload(target, targetHeadroom))
					target.eotf = 0u;
			}
		}
		return true;
	}
	if (key == "SDRBrightnessRatio") {
		if (value.size() >= sizeof(float)) {
			float r = 1.0f;
			std::memcpy(&r, value.data(), sizeof(r));
			if (std::isfinite(r) && r > 0.0f)
				target.sdr_ratio = r;
		}
		return true;
	}
	if (key == "HdrHeadroom" || key == "GainmapMetadata") {
		const float hr = ParseHdrHeadroomLocked(key, value);
		targetHeadroom = hr;
		if (hr >= 1.5f) {
			uint32_t estNit = static_cast<uint32_t>(203.0f * hr * 2.0f + 0.5f);
			if (estNit < 1200u)
				estNit = 1200u;
			if (estNit > 3200u)
				estNit = 3200u;
			if (target.peak_nit < estNit)
				target.peak_nit = estNit;
			if (target.eotf == 0u)
				target.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
		} else if (target.max_lum <= 0.0f &&
			   target.max_cll <= 0.0f &&
			   target.dyn_size == 0u) {
			target.peak_nit = 0u;
			target.eotf = 0u;
		}
		return true;
	}
	if (key == "BrightnessNit") {
		if (value.size() >= sizeof(uint32_t)) {
			uint32_t nit = 0;
			std::memcpy(&nit, value.data(), sizeof(nit));
			target.peak_nit = nit;
			if (nit == 0u && !HasHdrPayload(target, targetHeadroom))
				target.eotf = 0u;
		}
		return true;
	}
	if (key == "Dataspace")
		return true;
	return false;
}

static void RecomputeEffectiveHdrLocked(DisplaySlot &disp)
{
	struct dijun_vdi_hdr_meta_input eff{};
	float maxHr = (std::isfinite(disp.displayUltrahdrHeadroom) &&
		disp.displayUltrahdrHeadroom >= 1.0f) ? disp.displayUltrahdrHeadroom : 1.0f;
	bool anyHdr = false;

	auto mergeSource = [&](const struct dijun_vdi_hdr_meta_input &src, float srcHr) {
		if (std::isfinite(srcHr) && srcHr > maxHr)
			maxHr = srcHr;
		if (!HasHdrPayload(src, srcHr))
			return;
		anyHdr = true;
		if (src.eotf != 0u && eff.eotf == 0u)
			eff.eotf = src.eotf;
		if (src.max_lum > eff.max_lum || (eff.max_lum <= 0.0f && src.max_cll > 0.0f)) {
			eff.red_x = src.red_x;
			eff.red_y = src.red_y;
			eff.green_x = src.green_x;
			eff.green_y = src.green_y;
			eff.blue_x = src.blue_x;
			eff.blue_y = src.blue_y;
			eff.white_x = src.white_x;
			eff.white_y = src.white_y;
			eff.max_lum = src.max_lum;
			eff.min_lum = src.min_lum;
			eff.max_cll = src.max_cll;
			eff.max_fall = src.max_fall;
		}
		if (src.dyn_size > 0u && eff.dyn_size == 0u) {
			eff.dyn_size = src.dyn_size <= DIJUN_DP_MAX_METADATA_SIZE ?
				src.dyn_size : DIJUN_DP_MAX_METADATA_SIZE;
			std::memcpy(eff.dyn_data, src.dyn_data, eff.dyn_size);
		}
		if (src.peak_nit > eff.peak_nit)
			eff.peak_nit = src.peak_nit;
		if (std::isfinite(src.sdr_ratio) && src.sdr_ratio > 0.0f && eff.sdr_ratio <= 0.0f)
			eff.sdr_ratio = src.sdr_ratio;
	};

	mergeSource(disp.displayHdrInput, disp.displayUltrahdrHeadroom);
	for (uint32_t i = 0; i < kMaxLayers; i++) {
		const VdiLayer &L = disp.layers[i];
		if (!L.active)
			continue;
		mergeSource(L.hdrMeta, L.hdrHeadroom);
	}
	if (eff.sdr_ratio <= 0.0f && std::isfinite(disp.displayHdrInput.sdr_ratio) &&
	    disp.displayHdrInput.sdr_ratio > 0.0f)
		eff.sdr_ratio = disp.displayHdrInput.sdr_ratio;

	if (!std::isfinite(maxHr) || maxHr < 1.0f)
		maxHr = 1.0f;
	if (maxHr > 8.0f)
		maxHr = 8.0f;
	disp.kms.ultrahdr_headroom = maxHr;
	disp.hdrInput = eff;

	if (anyHdr) {
		if (disp.hdrInput.eotf == 0u)
			disp.hdrInput.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
		(void)dijun_vdi_set_hdr_metadata(&disp.kms, &disp.hdrInput);
	} else if (disp.kms.hdr_meta_active) {
		dijun_vdi_clear_hdr_metadata(&disp.kms);
	}
}

bool ParsePerFrameHdrParameterLocked(DisplaySlot &disp, const std::string &key,
	const std::vector<int8_t> &value)
{
	if (key == "ColorTransform" || key == "SetDisplayColorTransform" ||
	    key == "DisplayColorTransform") {
		if (disp.isVirtualWb)
			return false;
		if (value.empty()) {
			return dijun_vdi_set_color_transform(&disp.kms, nullptr, 0u) == 0;
		}
		if (value.size() >= sizeof(float) * 16u) {
			float m16[16];
			std::memcpy(m16, value.data(), sizeof(m16));
			return dijun_vdi_set_color_transform(&disp.kms, m16, 16u) == 0;
		}
		if (value.size() >= sizeof(float) * 12u) {
			float m12[12];
			std::memcpy(m12, value.data(), sizeof(m12));
			return dijun_vdi_set_color_transform(&disp.kms, m12, 12u) == 0;
		}
		if (value.size() >= sizeof(float) * 9u) {
			float m9[9];
			std::memcpy(m9, value.data(), sizeof(m9));
			return dijun_vdi_set_color_transform(&disp.kms, m9, 9u) == 0;
		}
		return false;
	}
	if (!ApplyHdrParamToTargetLocked(disp.displayHdrInput, disp.displayUltrahdrHeadroom, key, value))
		return false;
	if (key != "Dataspace")
		RecomputeEffectiveHdrLocked(disp);
	return true;
}

/*
 * Order-independent resolver for layer colorSpace & isHdrLayer (b000026-T1 P0-1):
 * Recomputes effective transfer/HDR classification from explicit intent fields
 * {hasExplicitTransfer, hasMetadataType, hdrMeta, hdrHeadroom} so arrival order
 * between ColorSpace/Dataspace, MetadataType, and Hdr*Metadata never misroutes
 * dual-layer SDR (4/6), HLG/HDR_VIVID (1/3/5), or Display-P3 (cs=4) into PQ ST2084.
 */
static void ResolveLayerColorAndHdrLocked(VdiLayer &layer)
{
	const bool hasHeadroom = std::isfinite(layer.hdrHeadroom) && layer.hdrHeadroom > 1.01f;
	const bool hasStaticOrDynMeta = (layer.hdrMeta.max_lum > 0.0f ||
		layer.hdrMeta.max_cll > 0.0f || layer.hdrMeta.max_fall > 0.0f ||
		layer.hdrMeta.dyn_size > 0u ||
		(!hasHeadroom && layer.hdrMeta.eotf != 0u));
	const int32_t sdrCs = (layer.hasExplicitTransfer &&
		(layer.explicitTransferCs == 0 || layer.explicitTransferCs == 1 ||
		 layer.explicitTransferCs == 4)) ? layer.explicitTransferCs : 0;

	if (layer.hasMetadataType) {
		const int32_t mt = layer.metadataType;
		if (mt == 4 || mt == 6) {
			/* CM_IMAGE_HDR_VIVID_DUAL(4) / CM_IMAGE_HDR_ISO_DUAL(6):
			 * Base buffer is ALWAYS SDR (sRGB/BT.601/Display-P3) + separate gainmap.
			 * NEVER force PQ ST2084 even when HdrStaticMetadata/HdrVividMetadata payload
			 * arrives before or after MetadataType! Only boost via SDR headroom when >1.01. */
			layer.colorSpace = sdrCs;
			layer.isHdrLayer = hasHeadroom ? 1 : 0;
		} else if (mt == 1 || mt == 3 || mt == 5) {
			/* CM_VIDEO_HLG(1), CM_VIDEO_HDR_VIVID(3), CM_IMAGE_HDR_VIVID_SINGLE(5):
			 * Preserve PQ(3) ONLY when ColorSpace/Dataspace explicitly requested ST2084;
			 * speculative PQ from an earlier HdrStatic/Dynamic payload MUST yield to HLG(2). */
			layer.colorSpace = (layer.hasExplicitTransfer &&
				layer.explicitTransferCs == 3) ? 3 : 2;
			layer.isHdrLayer = 1;
		} else if (mt == 2 || mt == 7) {
			/* CM_VIDEO_HDR10(2), CM_IMAGE_HDR_ISO_SINGLE(7): true PQ ST2084 */
			layer.colorSpace = 3;
			layer.isHdrLayer = 1;
		} else {
			/* SDR(0), CM_VIDEO_AI_HDR*(60..63), negative, or unknown: strictly SDR */
			layer.colorSpace = sdrCs;
			layer.isHdrLayer = 0;
		}
		return;
	}

	if (hasStaticOrDynMeta) {
		layer.isHdrLayer = 1;
		if (layer.hasExplicitTransfer &&
		    (layer.explicitTransferCs == 2 || layer.explicitTransferCs == 3)) {
			layer.colorSpace = layer.explicitTransferCs;
		} else {
			layer.colorSpace = 3;
		}
	} else if (hasHeadroom) {
		layer.isHdrLayer = 1;
		layer.colorSpace = layer.hasExplicitTransfer ? layer.explicitTransferCs : 0;
	} else if (layer.hasExplicitTransfer) {
		layer.colorSpace = layer.explicitTransferCs;
		layer.isHdrLayer = layer.explicitTransferIsHdr ? 1 : 0;
	} else {
		layer.isHdrLayer = 0;
	}
}

bool ParseLayerPerFrameParameterLocked(DisplaySlot &disp, VdiLayer &layer,
	const std::string &key, const std::vector<int8_t> &value)
{
	if (key == "ColorSpace") {
		if (!value.empty()) {
			uint8_t cs = static_cast<uint8_t>(value[0]);
			layer.explicitColorMeta = true;
			layer.hasExplicitTransfer = true;
			layer.explicitTransferCs = static_cast<int32_t>(cs);
			/* Only cs == 3 (BT2020_PQ) is implicitly HDR; cs == 4 (Display-P3) is SDR! */
			layer.explicitTransferIsHdr = (cs == 3u);
			if (cs == 4u) {
				layer.perFrameRgbGamut = kRgbGamutP3;
				layer.perFrameNonStdTransfer = 0u;
			} else if (cs == 0u || cs == 1u) {
				layer.perFrameRgbGamut = kRgbGamutSrgb;
				layer.perFrameNonStdTransfer = 0u;
			} else if (cs == 2u || cs == 3u) {
				layer.perFrameRgbGamut = kRgbGamutOther;
				layer.perFrameNonStdTransfer = 1u;
			} else {
				layer.perFrameRgbGamut = kRgbGamutUnknown;
				layer.perFrameNonStdTransfer = 1u;
			}
			ResolveLayerColorAndHdrLocked(layer);
			RecomputeEffectiveHdrLocked(disp);
		}
		return true;
	}
	if (key == "Dataspace") {
		if (value.size() >= sizeof(int32_t)) {
			int32_t ds = 0;
			std::memcpy(&ds, value.data(), sizeof(ds));
			layer.explicitColorMeta = true;
			layer.hasExplicitTransfer = true;
			layer.rawDataspace = ds;
			uint8_t rgbGamut = kRgbGamutUnknown;
			uint8_t nonStdTf = 0u;
			int32_t transferCs = 0;
			bool isHdr = false;
			ClassifyOhosDataspace(ds, rgbGamut, nonStdTf, transferCs, isHdr);
			layer.perFrameRgbGamut = rgbGamut;
			layer.perFrameNonStdTransfer = nonStdTf;
			layer.explicitTransferCs = transferCs;
			layer.explicitTransferIsHdr = isHdr;
			ResolveLayerColorAndHdrLocked(layer);
			RecomputeEffectiveHdrLocked(disp);
		}
		return true;
	}
	if (key == "ColorTransform" || key == "SetDisplayColorTransform" ||
	    key == "DisplayColorTransform") {
		return ParsePerFrameHdrParameterLocked(disp, key, value);
	}
	if (key == "Cb1Cmv4ExtMeta" || key == "DynHdrCmv4ExtMeta") {
		if (value.size() < sizeof(struct dijun_cb1_cmv4_ext_meta))
			return false;
		std::memcpy(&layer.cb1Cmv4Meta, value.data(), sizeof(layer.cb1Cmv4Meta));
		layer.hasCb1Cmv4Meta = 1u;
		return true;
	}
	if (key == "HdrStaticMetadata" || key == "HdrDynamicMetadata" ||
	    key == "HdrVividMetadata" || key == "SpatialDapVisionMetadata") {
		layer.explicitColorMeta = true;
		if (!ApplyHdrParamToTargetLocked(layer.hdrMeta, layer.hdrHeadroom, key, value))
			return false;
		if (layer.hasMetadataType && (layer.metadataType == 4 || layer.metadataType == 6))
			layer.hdrMeta.eotf = 0u;
		ResolveLayerColorAndHdrLocked(layer);
		RecomputeEffectiveHdrLocked(disp);
		return true;
	}
	if (key == "HdrHeadroom" || key == "GainmapMetadata") {
		if (!ApplyHdrParamToTargetLocked(layer.hdrMeta, layer.hdrHeadroom, key, value))
			return false;
		ResolveLayerColorAndHdrLocked(layer);
		RecomputeEffectiveHdrLocked(disp);
		return true;
	}
	if (key == "MetadataType") {
		if (value.size() >= sizeof(int32_t)) {
			int32_t mt = 0;
			std::memcpy(&mt, value.data(), sizeof(mt));
			layer.explicitColorMeta = true;
			if (mt == 1 || mt == 2 || mt == 3 || mt == 4 ||
			    mt == 5 || mt == 6 || mt == 7) {
				layer.hasMetadataType = true;
				layer.metadataType = mt;
			} else {
				/* SDR (0), CM_VIDEO_AI_HDR* (60..63), negative, or unknown: clear stale HDR
				 * and release hasMetadataType so a reused surface can later accept HDR keys */
				layer.hasMetadataType = false;
				layer.metadataType = 0;
				layer.hdrHeadroom = 1.0f;
				std::memset(&layer.hdrMeta, 0, sizeof(layer.hdrMeta));
				layer.colorSpace = (layer.hasExplicitTransfer &&
					(layer.explicitTransferCs == 0 ||
					 layer.explicitTransferCs == 1 ||
					 layer.explicitTransferCs == 4)) ?
					layer.explicitTransferCs : 0;
			}
		}
		(void)ApplyHdrParamToTargetLocked(layer.hdrMeta, layer.hdrHeadroom, key, value);
		ResolveLayerColorAndHdrLocked(layer);
		RecomputeEffectiveHdrLocked(disp);
		return true;
	}
	if (!ApplyHdrParamToTargetLocked(layer.hdrMeta, layer.hdrHeadroom, key, value))
		return false;
	if (key == "BrightnessNit")
		ResolveLayerColorAndHdrLocked(layer);
	RecomputeEffectiveHdrLocked(disp);
	return true;
}

} // namespace

extern "C" {

uint32_t dijun_vdi_transform_to_drm_for_test(int32_t ohosTransform)
{
	return TransformToDrm(static_cast<TransformType>(ohosTransform));
}

int dijun_vdi_evdev_id_allowed_for_test(uint16_t bustype, uint16_t vendor,
	uint16_t product, uint16_t version)
{
	struct input_id id{};
	id.bustype = bustype;
	id.vendor = vendor;
	id.product = product;
	id.version = version;
	if (id.bustype == BUS_VIRTUAL)
		return 0;
	return TouchIsKnownVirtualVidPid(&id) ? 0 : 1;
}

int dijun_vdi_sysfs_evdev_kind_for_test(const char *sysfsRoot, const char *evName,
	ssize_t (*readlinkFn)(const char *, char *, size_t, void *), void *user)
{
	TouchEvdevProbeOps ops{};
	ops.readlink_fn = readlinkFn;
	ops.user = user;
	return TouchProbeSysfsEvdevKind(sysfsRoot, evName, readlinkFn != nullptr ? &ops : nullptr);
}

int dijun_vdi_touch_evdev_should_accept_for_test(int fd, const char *sysfsRoot,
	const char *evName,
	int (*getId)(int, struct input_id *, void *),
	int (*getName)(int, char *, size_t, void *),
	int (*getPhys)(int, char *, size_t, void *),
	int (*getProp)(int, unsigned char *, size_t, void *),
	int (*getAbsBits)(int, unsigned char *, size_t, void *),
	ssize_t (*readlinkFn)(const char *, char *, size_t, void *),
	void *user, int *reasonOut)
{
	TouchEvdevProbeOps ops{};
	ops.get_id = getId;
	ops.get_name = getName;
	ops.get_phys = getPhys;
	ops.get_prop = getProp;
	ops.get_abs_bits = getAbsBits;
	ops.readlink_fn = readlinkFn;
	ops.user = user;
	return TouchEvdevShouldAccept(fd, sysfsRoot, evName, &ops, reasonOut) ? 1 : 0;
}

int dijun_vdi_open_touch_evdev_from_roots_for_test(const char *devDir, const char *sysfsRoot)
{
	return OpenTouchscreenInputFdFromRoots(devDir, sysfsRoot, nullptr);
}

uint32_t dijun_vdi_get_edge_diag_count_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	return state.edgeDiagCount;
}

void dijun_vdi_reset_edge_diag_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	state.edgeDiagCount = 0u;
	std::memset(state.edgeDiag, 0, sizeof(state.edgeDiag));
}

int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath)
{
	VdiState &state = State();
	int bindRc = 0;
	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		CloseRealFdSafe(state.aodIpcFd);
		if (state.aodIpcBoundPath[0] != '\0') {
			(void)::unlink(state.aodIpcBoundPath);
			state.aodIpcBoundPath[0] = '\0';
		}
		CloseRealFdSafe(state.touchInputFd);
		if (sockPath != nullptr && sockPath[0] != '\0') {
			state.aodIpcFd = BindAodIpcSocketOne(sockPath, state.aodIpcBoundPath,
				sizeof(state.aodIpcBoundPath));
			if (state.aodIpcFd < 0)
				bindRc = -1;
		}
		if (touchPath != nullptr && touchPath[0] != '\0')
			state.touchInputFd = OpenTouchscreenInputFd(touchPath);
	}
	SignalLtpoWake(state);
	return bindRc;
}

void dijun_vdi_ltpo_daily_step_for_test(void)
{
	VdiState &state = State();
	int ipcFd = -1;
	int touchFd = -1;
	{
		std::lock_guard<std::mutex> lguard(state.ltpoLock);
		ipcFd = state.aodIpcFd;
		touchFd = state.touchInputFd;
	}
	if (touchFd >= 0)
		DrainTouchInputAndBoost(state, touchFd);
	if (ipcFd >= 0)
		DrainAodIpcSocket(state, ipcFd);
	RunLtpoDailyIdleStepdown(state);
}

void dijun_vdi_get_aod_stats_for_test(uint32_t *outOprPpm, uint32_t *outFlushes,
	uint32_t *outGramMode)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outOprPpm != nullptr)
		*outOprPpm = kms.aod_last_opr_ppm;
	if (outFlushes != nullptr)
		*outFlushes = kms.aod_gram_flushes;
	if (outGramMode != nullptr)
		*outGramMode = kms.aod_hw_gram_mode;
}

/* 内部测试钩子（exports.map local:* 隐藏，不暴露到目标 .z.so 动态符号表） */
void dijun_vdi_notify_hpd_event_for_test(void)
{
	VdiState &state = State();
	int wakeFd = -1;

	{
		std::lock_guard<std::mutex> hguard(state.hpdLock);
		wakeFd = state.hpdWakeEventFd;
	}
	if (wakeFd >= 0) {
		SignalEventFd(wakeFd);
		return;
	}
	HotPlugCallback cb = nullptr;
	void *cbData = nullptr;
	bool changed = false;
	bool nowConn = false;
	bool hwConn = false;
	PendingVBlankRelease dpRel{};
	{
		std::lock_guard<std::mutex> guard(state.lock);
		SyncExternalDpLocked(state, &changed, &nowConn, &dpRel);
		hwConn = state.displays[1].hwConnected;
		if (changed) {
			cb = state.hotplug;
			cbData = state.hotplugData;
		}
	}
	ReleasePendingVBlank(dpRel);
	if (changed && cb != nullptr)
		cb(1u, nowConn, cbData);
	NotifyDpHpdParam(hwConn);
}

#ifdef DIJUN_HOST_TEST
void dijun_vdi_set_dp_hpd_param_hook_for_test(int (*fn)(const char *, const char *))
{
	pthread_mutex_lock(&g_dp_hpd_param_mtx);
	g_test_dp_hpd_set_param_hook = fn;
	g_dp_hpd_param_last = -1;
	pthread_mutex_unlock(&g_dp_hpd_param_mtx);
}

void dijun_vdi_notify_dp_hpd_for_test(int connected)
{
	NotifyDpHpdParam(connected != 0);
}

void dijun_vdi_set_vblank_ref_hooks_for_test(void (*inc)(void *), void (*dec)(void *))
{
	g_testVblankIncHook.store(inc, std::memory_order_release);
	g_testVblankDecHook.store(dec, std::memory_order_release);
}

int dijun_vdi_uevent_is_hotplug_for_test(const char *buf, long len)
{
	return UeventContainsHotplugToken(buf, len) ? 1 : 0;
}

int dijun_vdi_get_virt_wb_cmdlist_pool_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	return state.virtWbSlot.kms.has_cmdlist_rch_pool;
}

uint32_t dijun_vdi_get_wb_plane_count_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	return state.wbEngine.hw_plane_count;
}

void dijun_vdi_get_wb_plane_cmdlist_for_test(uint32_t idx, int *outHas, uint32_t *outProp)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (idx < state.wbEngine.hw_plane_count && idx < DIJUN_VDI_MAX_PLANES) {
		if (outHas != nullptr)
			*outHas = state.wbEngine.hw_planes[idx].has_cmdlist_node_id;
		if (outProp != nullptr)
			*outProp = state.wbEngine.hw_planes[idx].cmdlist_node_id_prop;
	} else {
		if (outHas != nullptr)
			*outHas = 0;
		if (outProp != nullptr)
			*outProp = 0u;
	}
}

void dijun_vdi_set_wb_plane_cmdlist_for_test(uint32_t idx, int hasNodeId, uint32_t propId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (idx < state.wbEngine.hw_plane_count && idx < DIJUN_VDI_MAX_PLANES) {
		struct dijun_vdi_plane &p = state.wbEngine.hw_planes[idx];
		p.has_cmdlist_node_id = (hasNodeId != 0) ? 1 : 0;
		p.cmdlist_node_id_prop = propId;
		p.is_video = (p.has_cmdlist_node_id != 0 || p.supports_yuv != 0) ? 1 : 0;
	}
}

void dijun_vdi_get_wb_plane_yuv_for_test(uint32_t idx, int *outSupportsYuv, int *outIsVideo)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (idx < state.wbEngine.hw_plane_count && idx < DIJUN_VDI_MAX_PLANES) {
		if (outSupportsYuv != nullptr)
			*outSupportsYuv = state.wbEngine.hw_planes[idx].supports_yuv;
		if (outIsVideo != nullptr)
			*outIsVideo = state.wbEngine.hw_planes[idx].is_video;
	} else {
		if (outSupportsYuv != nullptr)
			*outSupportsYuv = 0;
		if (outIsVideo != nullptr)
			*outIsVideo = 0;
	}
}

void dijun_vdi_set_wb_plane_yuv_for_test(uint32_t idx, int supportsYuv)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (idx < state.wbEngine.hw_plane_count && idx < DIJUN_VDI_MAX_PLANES) {
		struct dijun_vdi_plane &p = state.wbEngine.hw_planes[idx];
		p.supports_yuv = (supportsYuv != 0) ? 1 : 0;
		p.is_video = (p.has_cmdlist_node_id != 0 || p.supports_yuv != 0) ? 1 : 0;
	}
}
#endif

void dijun_vdi_set_max_hw_planes_override_for_test(int val)
{
	g_maxHwPlanesOverride.store(val, std::memory_order_relaxed);
}

void dijun_vdi_set_dp_extended_override_for_test(int val)
{
	g_dpExtendedOverride.store(val, std::memory_order_relaxed);
}

void dijun_vdi_set_dp_mirror_mode_override_for_test(int val)
{
	g_dpMirrorModeOverride.store(val, std::memory_order_relaxed);
}

void dijun_vdi_set_fp_anim_paths_for_test(const char *rootDir, const char *themeOverride)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	dijun_vdi_fp_anim_set_paths(&state.displays[0].kms, rootDir, themeOverride);
}

void dijun_vdi_set_fp_anim_screen_off_override_for_test(int overrideMode)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	dijun_vdi_fp_anim_set_screen_off_override(&state.displays[0].kms, overrideMode);
}

void dijun_vdi_get_r10_fp_anim_stats_for_test(uint32_t *outScreenOffSkips,
	uint32_t *outUrgentAborts, uint32_t *outPreloadedHits,
	uint64_t *outLastWakeLockWaitUs, uint64_t *outMaxWakeLockWaitUs)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outScreenOffSkips != nullptr)
		*outScreenOffSkips = kms.fp_anim_screen_off_skip_count;
	if (outUrgentAborts != nullptr)
		*outUrgentAborts = kms.fp_anim_urgent_abort_count;
	if (outPreloadedHits != nullptr)
		*outPreloadedHits = kms.fp_anim_preloaded_hits;
	if (outLastWakeLockWaitUs != nullptr)
		*outLastWakeLockWaitUs = state.lastWakeLockWaitUs.load(std::memory_order_acquire);
	if (outMaxWakeLockWaitUs != nullptr)
		*outMaxWakeLockWaitUs = state.maxWakeLockWaitUs.load(std::memory_order_acquire);
}

void dijun_vdi_reset_r10_fp_anim_stats_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi &kms = state.displays[0].kms;
	kms.fp_anim_screen_off_skip_count = 0u;
	kms.fp_anim_urgent_abort_count = 0u;
	kms.fp_anim_preloaded_hits = 0u;
	state.lastWakeLockWaitUs.store(0ull, std::memory_order_release);
	state.maxWakeLockWaitUs.store(0ull, std::memory_order_release);
}

void dijun_vdi_get_fp_anim_cache_state_for_test(uint32_t *outLoaded, uint32_t *outDecodedCount)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outLoaded != nullptr)
		*outLoaded = kms.fp_anim_cache.loaded;
	if (outDecodedCount != nullptr)
		*outDecodedCount = kms.fp_anim_cache.decoded_count;
}

void dijun_vdi_set_native_aod_paths_for_test(const char *framePath, const char *statusPath,
	uint32_t maxOprPpm, uint64_t maxAgeNs)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi &kms = state.displays[0].kms;
	dijun_vdi_native_aod_set_paths(&kms, framePath, statusPath);
	kms.native_aod_max_opr_ppm = maxOprPpm;
	kms.native_aod_max_age_ns = maxAgeNs;
	kms.native_aod_frame_active = 0u;
	kms.native_aod_last_used = 0u;
	kms.native_aod_frame_seq = 0u;
	kms.native_aod_latched_seq = 0u;
	kms.native_aod_hit_count = 0u;
	kms.native_aod_fallback_count = 0u;
}

void dijun_vdi_get_native_aod_stats_for_test(uint32_t *outActive, uint32_t *outLastUsed,
	uint32_t *outLatchedSeq, uint32_t *outHitCount, uint32_t *outFallbackCount,
	uint32_t *outPowerMode, uint32_t *outAodFbId, uint32_t *outOprPpm,
	uint32_t *outCenterPixel, int32_t *outClkDx, int32_t *outClkDy)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outActive != nullptr)
		*outActive = kms.native_aod_frame_active;
	if (outLastUsed != nullptr)
		*outLastUsed = kms.native_aod_last_used;
	if (outLatchedSeq != nullptr)
		*outLatchedSeq = kms.native_aod_latched_seq;
	if (outHitCount != nullptr)
		*outHitCount = kms.native_aod_hit_count;
	if (outFallbackCount != nullptr)
		*outFallbackCount = kms.native_aod_fallback_count;
	if (outPowerMode != nullptr)
		*outPowerMode = kms.power_mode;
	if (outAodFbId != nullptr)
		*outAodFbId = kms.aod_fb_id[kms.aod_front_idx & 1u];
	if (outOprPpm != nullptr)
		*outOprPpm = kms.aod_last_opr_ppm;
	if (outCenterPixel != nullptr)
		*outCenterPixel = kms.aod_last_stats.center_pixel;
	if (outClkDx != nullptr)
		*outClkDx = kms.aod_last_stats.clock_dx;
	if (outClkDy != nullptr)
		*outClkDy = kms.aod_last_stats.clock_dy;
}

void dijun_vdi_set_aod_shift_step_for_test(uint32_t step)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	state.displays[0].kms.aod_shift_step = step;
}

int dijun_vdi_fp_anim_step_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi &kms = state.displays[0].kms;
	kms.urgent_wake_cb = OnKmsUrgentWakePending;
	kms.urgent_wake_user = &state;
	kms.vblank_gate_cb = OnKmsVblankGate;
	kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
	int rc = dijun_vdi_fp_anim_step(&kms);
	state.fpAnimActiveFlag.store(kms.fp_anim_active != 0u, std::memory_order_release);
	state.fpAnimStepStartMs.store(kms.fp_anim_step_start_ms, std::memory_order_release);
	return rc;
}

void dijun_vdi_get_r4p8_d1_stats_for_test(uint32_t *outCoalescedPairs,
	uint32_t *outUrgentYields, uint32_t *outHbmBoosts, uint32_t *outHbmRestores,
	uint32_t *outPartialBlits, uint32_t *outDozeBlMode, uint32_t *outAodMaxDwellMs)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outCoalescedPairs != nullptr)
		*outCoalescedPairs = state.aodIpcCoalescedPairs.load(std::memory_order_relaxed);
	if (outUrgentYields != nullptr)
		*outUrgentYields = state.urgentWakeYields.load(std::memory_order_relaxed) +
			kms.post_off_preempt_yields;
	if (outHbmBoosts != nullptr)
		*outHbmBoosts = kms.fp_anim_hbm_boost_count;
	if (outHbmRestores != nullptr)
		*outHbmRestores = kms.fp_anim_hbm_restore_count;
	if (outPartialBlits != nullptr)
		*outPartialBlits = kms.fp_anim_partial_blits;
	if (outDozeBlMode != nullptr)
		*outDozeBlMode = kms.aod_doze_bl_mode;
	if (outAodMaxDwellMs != nullptr)
		*outAodMaxDwellMs = kms.aod_max_dwell_ms;
}

void dijun_vdi_reset_r4p8_d1_stats_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	state.aodIpcCoalescedPairs.store(0u, std::memory_order_relaxed);
	state.urgentWakeYields.store(0u, std::memory_order_relaxed);
	state.displays[0].kms.post_off_preempt_yields = 0u;
	state.displays[0].kms.fp_anim_hbm_boost_count = 0u;
	state.displays[0].kms.fp_anim_hbm_restore_count = 0u;
	state.displays[0].kms.fp_anim_partial_blits = 0u;
	state.displays[0].kms.aod_short_dwell_ignored = 0u;
}

void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd)
{
	VdiState &state = State();
	DrainAodIpcSocket(state, ipcFd);
}

void dijun_vdi_get_mode_state_for_test(uint32_t devId, uint32_t *outActiveMode,
	uint32_t *outTargetMode, uint8_t *outDeferredPending,
	uint32_t *outDeferredFailCount, uint32_t *outDeferredTimeoutFlushes,
	uint32_t *outAsyncQueueFullRejects)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return;
	(void)dijun_vdi_get_active_mode(&disp->kms, outActiveMode, outTargetMode, outDeferredPending);
	if (outDeferredFailCount != nullptr)
		*outDeferredFailCount = disp->kms.deferred_modeset_fail_count;
	if (outDeferredTimeoutFlushes != nullptr)
		*outDeferredTimeoutFlushes = disp->kms.deferred_modeset_timeout_flushes;
	if (outAsyncQueueFullRejects != nullptr)
		*outAsyncQueueFullRejects = state.asyncModeQueueFullRejects.load(std::memory_order_acquire);
}

void dijun_vdi_get_native_aod_p105_stats_for_test(uint32_t *outStagedHits,
	uint32_t *outDeferredStatusFlushes)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (outStagedHits != nullptr)
		*outStagedHits = state.displays[0].kms.native_aod_staged_hit_count;
	if (outDeferredStatusFlushes != nullptr)
		*outDeferredStatusFlushes = state.displays[0].kms.native_aod_deferred_status_flushes;
}

void dijun_vdi_get_fp_anim_stats_for_test(uint32_t *outActive, uint32_t *outFrameCount,
	uint32_t *outFramesCommitted, int32_t *outCenterX, int32_t *outCenterY,
	uint32_t *outHbmSpot, uint32_t *outStartCount, uint32_t *outStopCount)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outActive != nullptr)
		*outActive = kms.fp_anim_active;
	if (outFrameCount != nullptr)
		*outFrameCount = kms.fp_anim_cache.frame_count;
	if (outFramesCommitted != nullptr)
		*outFramesCommitted = kms.fp_anim_frames_committed;
	if (outCenterX != nullptr)
		*outCenterX = kms.fp_anim_last_stats.center_x;
	if (outCenterY != nullptr)
		*outCenterY = kms.fp_anim_last_stats.center_y;
	if (outHbmSpot != nullptr)
		*outHbmSpot = kms.fp_anim_last_stats.oled_hbm_spot;
	if (outStartCount != nullptr)
		*outStartCount = kms.fp_anim_start_count;
	if (outStopCount != nullptr)
		*outStopCount = kms.fp_anim_stop_count;
}

void dijun_vdi_flush_backlight_worker_for_test(void)
{
	pthread_mutex_lock(&g_bl_lock);
	while (g_bl.threadStarted && !g_bl.stopRequested &&
	       (g_bl.writeInFlight ||
		(g_bl.pendingValid && g_bl.panelReadyForAsync && !g_bl.syncBlocked))) {
		pthread_cond_wait(&g_bl_cv, &g_bl_lock);
	}
	pthread_mutex_unlock(&g_bl_lock);
}

void dijun_vdi_get_p01_stats_for_test(uint32_t *outAsyncEnq, uint32_t *outAsyncCoalesced,
	uint32_t *outAsyncFlushed, uint32_t *outDirectUnlocked, uint32_t *outSyncBarriers,
	uint32_t *outTmCreates, uint32_t *outTmCacheHits,
	uint32_t *outDpDiagSnapshots, uint32_t *outDpAfbcSkips)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	pthread_mutex_lock(&g_bl_lock);
	if (outAsyncEnq != nullptr)
		*outAsyncEnq = g_bl.asyncEnqueuedCount;
	if (outAsyncCoalesced != nullptr)
		*outAsyncCoalesced = g_bl.asyncCoalescedCount;
	if (outAsyncFlushed != nullptr)
		*outAsyncFlushed = g_bl.asyncFlushedCount;
	if (outDirectUnlocked != nullptr)
		*outDirectUnlocked = g_bl.directUnlockedCount;
	if (outSyncBarriers != nullptr)
		*outSyncBarriers = g_bl.syncBarrierCount;
	pthread_mutex_unlock(&g_bl_lock);
	if (outTmCreates != nullptr)
		*outTmCreates = state.displays[0].kms.prepq_tm_blob_creates;
	if (outTmCacheHits != nullptr)
		*outTmCacheHits = state.displays[0].kms.prepq_tm_blob_cache_hits;
	if (outDpDiagSnapshots != nullptr)
		*outDpDiagSnapshots = state.displays[1].kms.dp_diag_snapshot_count;
	if (outDpAfbcSkips != nullptr)
		*outDpAfbcSkips = state.displays[1].kms.dp_mirror_afbc_scaler_skips;
}

void dijun_vdi_ltpo_phaseb_set_poll_ms_for_test(int pollMs)
{
	g_ltpoPollMsOverride.store(pollMs, std::memory_order_relaxed);
}

void dijun_vdi_ltpo_phaseb_wake_for_test(void)
{
	SignalLtpoWake(State());
}

void dijun_vdi_ltpo_phaseb_tick_for_test(void)
{
	VdiState &state = State();
	{
		std::lock_guard<std::mutex> guard(state.lock);
		DrainLtpoInFlightLocked(state, false);
		SyncBacklightAsyncPolicyLocked(state);
	}
	if (RunLtpoPhaseBStep(state))
		(void)RunLtpoPhaseBStep(state);
	{
		std::lock_guard<std::mutex> guard(state.lock);
		DrainLtpoInFlightLocked(state, false);
		SyncBacklightAsyncPolicyLocked(state);
	}
	if (RunLtpoPhaseBStep(state))
		(void)RunLtpoPhaseBStep(state);
	{
		std::lock_guard<std::mutex> guard(state.lock);
		DrainLtpoInFlightLocked(state, false);
		SyncBacklightAsyncPolicyLocked(state);
	}
}

int32_t dijun_vdi_entry_set_color_transform(uint32_t devId, const float *matrix, uint32_t count)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr || disp->isVirtualWb)
		return HDF_INVALID;
	const uint32_t prevPostpqDef = disp->kms.postpq_deferred_count;
	int rc = dijun_vdi_set_color_transform(&disp->kms, matrix, count);
	if (devId == 0u && disp->kms.postpq_deferred_count != prevPostpqDef &&
	    ShouldArmPostpqFlushLocked(disp->kms))
		SignalLtpoFrameActivity(state, 64u);
	return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
}

int32_t dijun_vdi_entry_arm_wb0_clone(const BufferHandle &buffer, int32_t *outWbFence)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (outWbFence != nullptr)
		*outWbFence = -1;
	if ((buffer.usage & kOhosUseProtected) != 0ULL) {
		errno = EPERM;
		fail_line("ArmWb0Clone", "protected-wb0-clone", EPERM, HDF_FAIL);
		return HDF_FAIL;
	}
	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DrainLtpoInFlightLocked(state, true);
	(void)dijun_vdi_phaseb_restore_normal(&state.displays[0].kms, 0, "wb0-clone");
	DisplaySlot &dpSlot = state.displays[1];
	if (!dpSlot.hwConnected || dpSlot.kms.init_state <= 0)
		return HDF_INVALID;
	const int32_t normFmt = NormalizeComposerPixelFormat(buffer.format);
	struct dijun_vdi_client_buffer wbBuf{
		buffer.fd, buffer.width, buffer.height, buffer.stride, normFmt
	};
	const uint64_t mod = ResolveComposerBufferModifier(buffer, buffer.fd, normFmt, "ArmWb0Clone", 1u);
	int rc = dijun_vdi_wb0_arm_clone(&dpSlot.kms, &state.wbEngine, &wbBuf, mod, outWbFence);
	if (rc == -ENOTSUP)
		return HDF_NOT_SUPPORT;
	return rc == 0 ? HDF_OK : HDF_INVALID;
}

uint32_t dijun_vdi_get_vsync_einval_count_for_test(void)
{
	return State().vsyncEinvalCount.load(std::memory_order_relaxed);
}

uint64_t dijun_vdi_get_vsync_modeset_gen_for_test(uint32_t devId)
{
	VdiState &state = State();
	if (devId >= kMaxDisplays)
		return 0ULL;
	std::lock_guard<std::mutex> vguard(state.vsyncLock);
	return state.vsyncModesetGen[devId];
}

void dijun_vdi_flush_async_mode_cbs_for_test(void)
{
	VdiState &state = State();
	SignalLtpoWake(state);
	std::unique_lock<std::mutex> lguard(state.ltpoLock);
	while (state.ltpoThreadStarted && !state.ltpoStopRequested &&
	       (state.asyncModeCount > 0u || state.asyncModeCbInFlight > 0u)) {
		state.ltpoInFlightCv.wait_for(lguard, std::chrono::milliseconds(5));
	}
}

void dijun_vdi_emit_refresh_for_test(uint32_t devId)
{
	NotifyRefreshCallback(devId);
}

void dijun_vdi_emit_vblank_idle_for_test(uint32_t devId, uint64_t ns)
{
	NotifyVBlankIdleCallback(devId, ns);
}

int32_t RegHotPlugCallback(HotPlugCallback cb, void *data)
{
	vlog("enter RegHotPlugCallback");
	(void)g_hotplug_calls.fetch_add(1);
	VdiState &state = State();
	std::unique_lock<std::mutex> guard(state.lock);

	vlog("RegHotPlugCallback called cb=%p", reinterpret_cast<void *>(cb));
	state.hotplug = cb;
	state.hotplugData = data;
	if (cb == nullptr) {
		fail_line("RegHotPlugCallback", "null-callback", EINVAL, HDF_NULLPTR);
		judge_line("reg_hotplug", HDF_NULLPTR, EINVAL, "step=null-callback");
		return HDF_NULLPTR;
	}
	const uint64_t gen = ++state.hotplugGen;
	if (InitLocked(state) != HDF_OK) {
		int stage = state.displays[0].kms.fail_stage;
		bool retryable = RetryableStage(stage);
		bool retry_started = false;

		g_hotplug_reported.store(0);
		fail_line("RegHotPlugCallback", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
		if (retryable) {
			vlog("retry scheduled stage=%s errno=%d interval_ms=%d end_ms=%d",
				dijun_vdi_stage_name(stage), state.displays[0].kms.fail_errno,
				kRetryIntervalMs, kRetryLastMs);
			retry_started = StartConnectorRetry();
		}
		judge_line("reg_hotplug", HDF_FAIL,
			state.displays[0].kms.fail_errno != 0 ? state.displays[0].kms.fail_errno : EIO,
			"step=inline-init stage=%s retryable=%d retry_started=%d",
			dijun_vdi_stage_name(stage), retryable ? 1 : 0, retry_started ? 1 : 0);
		return HDF_FAIL;
	}
	const bool isReconnect = (state.hotplugReportedGen != 0u) ||
		(g_hotplug_reported.load() != 0);
	PendingVBlankRelease reconnectReleases[kMaxDisplays]{};
	if (isReconnect) {
		DrainLtpoInFlightLocked(state, true);
		(void)dijun_vdi_phaseb_restore_normal(&state.displays[0].kms, 0, "reconnect");
		const uint32_t prevLayers = state.displays[0].layerCount + state.displays[1].layerCount;
		const int prevClient = (state.displays[0].clientBufferSet || state.displays[1].clientBufferSet) ? 1 : 0;
		const size_t prevRelFences = state.displays[0].pendingReleaseFences.size() +
			state.displays[1].pendingReleaseFences.size();
		ClearAllBuffersAndFences(state);
		const int prevVsync = ResetVsyncForReconnectLocked(state, reconnectReleases);
		vlog("hotplug reconnect ClearAllBuffersAndFences gen=%llu prev_layers=%u "
			"prev_client=%d prev_rel_fences=%zu prev_vsync=%d",
			static_cast<unsigned long long>(gen), prevLayers, prevClient,
			prevRelFences, prevVsync);
	}
	bool dpChanged = false;
	bool dpConnectedNow = false;
	PendingVBlankRelease dpRel{};
	SyncExternalDpLocked(state, &dpChanged, &dpConnectedNow, &dpRel);
	const bool dpHwConnectedNow = state.displays[1].hwConnected;
	EnsureDpHpdWorkerLocked(state);
	EnsureLtpoPhaseBWorkerLocked(state);

	state.hotplugReportedGen = gen;
	g_hotplug_reported.store(1);
	guard.unlock();
	for (uint32_t d = 0; d < kMaxDisplays; d++)
		ReleasePendingVBlank(reconnectReleases[d]);
	ReleasePendingVBlank(dpRel);
	cb(0, true, data);
	vlog("hotplug dev=0 connected=1 delivered reconnect=%d gen=%llu",
		isReconnect ? 1 : 0, static_cast<unsigned long long>(gen));
	if (dpConnectedNow) {
		cb(1, true, data);
		vlog("hotplug dev=1 connected=1 delivered reconnect=%d gen=%llu",
			isReconnect ? 1 : 0, static_cast<unsigned long long>(gen));
	}
	if (dpHwConnectedNow || isReconnect) {
		NotifyDpHpdParam(dpHwConnectedNow);
	}
	judge_ok("reg_hotplug", "step=delivered cb=present reconnect=%d dp=%d",
		isReconnect ? 1 : 0, dpConnectedNow ? 1 : 0);
	return HDF_OK;
}

int32_t GetDisplayCapability(uint32_t devId, DisplayCapability &info)
{
	vlog("enter GetDisplayCapability");
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK) {
		fail_line("GetDisplayCapability", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
		judge_line("capability", HDF_FAIL,
			state.displays[0].kms.fail_errno != 0 ? state.displays[0].kms.fail_errno : EIO,
			"step=init stage=%s", dijun_vdi_stage_name(state.displays[0].kms.fail_stage));
		return HDF_FAIL;
	}
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("GetDisplayCapability", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("capability", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	uint32_t phyWidthMm = disp->kms.mm_width;
	uint32_t phyHeightMm = disp->kms.mm_height;
	if (devId == 0) {
		if (phyWidthMm > 300u && phyHeightMm > 300u) {
			phyWidthMm = (phyWidthMm + 5u) / 10u;
			phyHeightMm = (phyHeightMm + 5u) / 10u;
		}
	} else {
		if (phyWidthMm == 0u || phyHeightMm == 0u) {
			phyWidthMm = 600u;
			phyHeightMm = 340u;
		}
	}
	try {
		if (devId == 0) {
			info.name = "dijun-xring-dsi";
			/*
			 * (#03): .115 libcomposer.z.so (HdiDeviceImpl::GetScreenCapability @ 0xbd0c)
			 * copies HDI DisplayCapability.type 1:1 into GraphicDisplayCapability.type.
			 * In .115 librender_service.z.so (CapabilityTypeDump @ 0x655618, table @ 0x7a9970):
			 *   0 = DISP_INTF_UNKNOW, 1 = DISP_INTF_HDMI, 2 = DISP_INTF_LCD (built-in panel),
			 *   9 = DISP_INTF_VGA, 10 = INVALID_DISP_INTF, 12 = DISP_INTF_DP.
			 * Report 2 (DISP_INTF_LCD) for built-in MIPI DSI-1 panel so rs_screen dumps valid LCD
			 * while GetDisplayConnectionType(0) == DISPLAY_CONNECTION_TYPE_INTERNAL(0).
			 */
			info.type = static_cast<OHOS::HDI::Display::Composer::V1_0::InterfaceType>(2);
		} else {
			info.name = "dijun-xring-dp";
			/* External Type-C DisplayPort -> 12 (DISP_INTF_DP in .115 CapabilityTypeDump) */
			info.type = static_cast<OHOS::HDI::Display::Composer::V1_0::InterfaceType>(12);
		}
		const bool hasHwWb = (devId == 0u) &&
			(state.wbEngine.wb[1].present != 0) &&
			(state.wbEngine.crtc2_id != 0u);
		info.phyWidth = phyWidthMm;
		info.phyHeight = phyHeightMm;
		info.supportLayers = disp->kms.hw_plane_count > 0 ? disp->kms.hw_plane_count : 5;
		info.virtualDispCount = hasHwWb ? 1u : 0u;
		info.supportWriteBack = hasHwWb;
		info.propertyCount = 0;
		info.props.clear();
	} catch (...) {
		fail_line("GetDisplayCapability", "alloc", ENOMEM, HDF_FAIL);
		judge_line("capability", HDF_FAIL, ENOMEM, "step=alloc");
		return HDF_FAIL;
	}
	vlog("GetDisplayCapability dev=%u type=%u phy=%ux%u raw_mm=%ux%u planes=%u",
		devId, static_cast<uint32_t>(info.type), phyWidthMm, phyHeightMm,
		disp->kms.mm_width, disp->kms.mm_height, info.supportLayers);
	judge_ok("capability", "dev=%u type=%u phy=%ux%u raw_mm=%ux%u supportLayers=%u virtualDisp=0",
		devId, static_cast<uint32_t>(info.type), phyWidthMm, phyHeightMm,
		disp->kms.mm_width, disp->kms.mm_height, info.supportLayers);
	return HDF_OK;
}

int32_t GetDisplayConnectionType(uint32_t devId, V1_4::DisplayConnectionType &outType)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	outType = (devId == 0) ? V1_4::DISPLAY_CONNECTION_TYPE_INTERNAL :
		V1_4::DISPLAY_CONNECTION_TYPE_EXTERNAL;
	return HDF_OK;
}

int32_t GetDisplayIdentificationData(uint32_t devId, uint8_t &portId, std::vector<uint8_t> &edidData)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	portId = static_cast<uint8_t>(devId);
	uint8_t rawEdid[1024];
	uint32_t len = 0;
	int rc = dijun_vdi_get_edid(&disp->kms, rawEdid, sizeof(rawEdid), &len);
	try {
		edidData.clear();
		if (rc == 0 && len > 0)
			edidData.assign(rawEdid, rawEdid + len);
		else if (devId == 0)
			return HDF_NOT_SUPPORT;
		else
			return HDF_NOT_SUPPORT;
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t GetDisplayClientTargetProperty(uint32_t devId, int32_t &pixelFormat, int32_t &dataspace)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	const int32_t effGamut = dijun_vdi_effective_crtc_gamut(&disp->kms);
	const bool isHdrGamut = (effGamut == 8 || effGamut == 9);
	pixelFormat = isHdrGamut ? static_cast<int32_t>(V1_0::PIXEL_FMT_RGBA_1010102) :
		static_cast<int32_t>(V1_0::PIXEL_FMT_RGBA_8888);
	dataspace = GamutToDataspace(effGamut);
	return HDF_OK;
}

int32_t GetSupportLayerType(uint32_t devId, std::vector<V1_0::LayerType> &types)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	if (GetDisplayLocked(state, devId) == nullptr)
		return HDF_INVALID;
	try {
		types.clear();
		types.push_back(V1_0::LAYER_TYPE_GRAPHIC);
		types.push_back(V1_0::LAYER_TYPE_OVERLAY);
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t GetDisplaySupportedModes(uint32_t devId, std::vector<DisplayModeInfo> &modes)
{
	vlog("enter GetDisplaySupportedModes");
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	uint32_t i;

	if (!Ready(state) && InitLocked(state) != HDF_OK) {
		fail_line("GetDisplaySupportedModes", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
		judge_line("supported_modes", HDF_FAIL,
			state.displays[0].kms.fail_errno != 0 ? state.displays[0].kms.fail_errno : EIO,
			"step=init stage=%s", dijun_vdi_stage_name(state.displays[0].kms.fail_stage));
		return HDF_FAIL;
	}
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("GetDisplaySupportedModes", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("supported_modes", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	try {
		modes.clear();
		for (i = 0; i < disp->kms.mode_count; i++) {
			DisplayModeInfo mode;

			mode.width = static_cast<int32_t>(disp->kms.modes[i].width);
			mode.height = static_cast<int32_t>(disp->kms.modes[i].height);
			mode.freshRate = disp->kms.modes[i].refresh;
			mode.id = static_cast<int32_t>(disp->kms.modes[i].id);
			modes.push_back(mode);
		}
	} catch (...) {
		vlog("GetDisplaySupportedModes alloc-failed dev=%u -> returning failure", devId);
		fail_line("GetDisplaySupportedModes", "alloc", ENOMEM, HDF_FAIL);
		judge_line("supported_modes", HDF_FAIL, ENOMEM, "step=alloc-vector");
		return HDF_FAIL;
	}
	vlog("GetDisplaySupportedModes dev=%u count=%zu", devId, modes.size());
	judge_ok("supported_modes", "dev=%u count=%zu", devId, modes.size());
	return HDF_OK;
}

int32_t GetDisplaySupportedModesExt(uint32_t devId, std::vector<DisplayModeInfoExt> &modes)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	try {
		modes.clear();
		for (uint32_t i = 0; i < disp->kms.mode_count; i++) {
			DisplayModeInfoExt ext;

			ext.v1_0.width = static_cast<int32_t>(disp->kms.modes[i].width);
			ext.v1_0.height = static_cast<int32_t>(disp->kms.modes[i].height);
			ext.v1_0.freshRate = disp->kms.modes[i].refresh;
			ext.v1_0.id = static_cast<int32_t>(disp->kms.modes[i].id);
			ext.groupId = 0;
			modes.push_back(ext);
		}
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t GetDisplayMode(uint32_t devId, uint32_t &modeId)
{
	static std::atomic<uint32_t> getModeEnterCount{0};
	if (getModeEnterCount.fetch_add(1, std::memory_order_relaxed) < DIJUN_VDI_FRAME_LOG_BURST)
		vlog("enter GetDisplayMode");
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK) {
		fail_line("GetDisplayMode", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
		judge_line("get_mode", HDF_FAIL,
			state.displays[0].kms.fail_errno != 0 ? state.displays[0].kms.fail_errno : EIO,
			"step=init stage=%s", dijun_vdi_stage_name(state.displays[0].kms.fail_stage));
		return HDF_FAIL;
	}
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("GetDisplayMode", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("get_mode", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	modeId = disp->kms.modes[disp->kms.selected_mode].id;
	return HDF_OK;
}

static int32_t SetDisplayModeLocked(VdiState &state, uint32_t devId, uint32_t modeId,
	bool *outArmDeferredFlush)
{
	int32_t rc;

	if (outArmDeferredFlush != nullptr)
		*outArmDeferredFlush = false;
	if (!Ready(state) && InitLocked(state) != HDF_OK) {
		fail_line("SetDisplayMode", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
		judge_line("set_mode", HDF_FAIL,
			state.displays[0].kms.fail_errno != 0 ? state.displays[0].kms.fail_errno : EIO,
			"step=init stage=%s", dijun_vdi_stage_name(state.displays[0].kms.fail_stage));
		return HDF_FAIL;
	}
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("SetDisplayMode", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("set_mode", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	if (devId == 0u) {
		DrainLtpoInFlightLocked(state, true);
		const uint64_t nowMs = dijun_sys_now_ns() / 1000000ULL;
		if (disp->kms.thermal_last_poll_ms == 0ULL || nowMs < disp->kms.thermal_last_poll_ms ||
		    (nowMs - disp->kms.thermal_last_poll_ms) >= 250ULL) {
			(void)dijun_vdi_refresh_thermal_scene_cap(&disp->kms, nowMs);
		}
	}
	const uint32_t prevHwMode = disp->kms.hw_mode;
	const uint32_t prevSelMode = disp->kms.selected_mode;
	const uint32_t prevExec = disp->kms.modeset_exec_count;
	const uint8_t prevDef = disp->kms.deferred_modeset_pending;
	const uint32_t prevDefId = disp->kms.deferred_mode_id;
	const int prevHasPending = disp->kms.has_pending_mode;
	const uint32_t prevPendingId = disp->kms.pending_mode_id;
	rc = dijun_vdi_set_mode(&disp->kms, modeId);
	if (rc != 0) {
		int32_t out = modeId >= disp->kms.mode_count ? HDF_INVALID : HDF_FAIL;

		vlog("SetDisplayMode rejected dev=%u id=%u", devId, modeId);
		fail_line("SetDisplayMode", "set-mode", rc < 0 ? -rc : EINVAL, out);
		judge_line("set_mode", out, rc < 0 ? -rc : EINVAL,
			"step=set-mode dev=%u id=%u mode_count=%u rc_internal=%d",
			devId, modeId, disp->kms.mode_count, rc);
		return out;
	}
	if (disp->kms.hw_mode != prevHwMode || disp->kms.selected_mode != prevSelMode ||
	    disp->kms.modeset_exec_count != prevExec ||
	    disp->kms.deferred_modeset_pending != prevDef ||
	    disp->kms.deferred_mode_id != prevDefId ||
	    disp->kms.has_pending_mode != prevHasPending ||
	    disp->kms.pending_mode_id != prevPendingId) {
		NotifyModesetAppliedLocked(state, devId);
		if (disp->kms.modeset_exec_count <= 10u ||
		    (disp->kms.modeset_exec_count % 50u) == 0u)
			judge_ok("set_mode", "dev=%u mode_id=%u exec=%u coalesced=%u",
				devId, modeId, disp->kms.modeset_exec_count,
				disp->kms.modeset_coalesced_count);
	}
	if (devId == 0u && disp->kms.deferred_modeset_pending != 0u && outArmDeferredFlush != nullptr)
		*outArmDeferredFlush = true;
	return HDF_OK;
}

int32_t SetDisplayMode(uint32_t devId, uint32_t modeId)
{
	static std::atomic<uint32_t> setModeEnterCount{0};
	const uint32_t enterSeq = setModeEnterCount.fetch_add(1, std::memory_order_relaxed) + 1u;
	if (enterSeq <= DIJUN_VDI_FRAME_LOG_BURST)
		vlog("enter SetDisplayMode");
	VdiState &state = State();
	bool armDeferredFlush = false;
	int32_t rc;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		rc = SetDisplayModeLocked(state, devId, modeId, &armDeferredFlush);
	}
	if (rc == HDF_OK && armDeferredFlush)
		SignalLtpoFrameActivity(state, 64u);
	return rc;
}

int32_t SetDisplayModeAsync(uint32_t devId, uint32_t modeId, ModeCallback cb, void *data)
{
	VdiState &state = State();
	uint64_t period = 0;
	bool queuedAsync = false;
	bool armDeferredFlush = false;
	int wakeFd = -1;
	int32_t rc = HDF_OK;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		if (cb != nullptr) {
			EnsureLtpoPhaseBWorkerLocked(state);
			std::lock_guard<std::mutex> lguard(state.ltpoLock);
			if (state.ltpoThreadStarted && !state.ltpoStopRequested &&
			    g_unloading.load() == 0 &&
			    state.asyncModeCount >= kAsyncModeQueueCap) {
				/*
				 * R4P9 P1-04: Never silently overwrite/drop pending async ModeCallbacks.
				 * Wake worker and reject explicitly BEFORE mutating mode state so logical
				 * and physical refresh periods never desync.
				 */
				state.asyncModeQueueFullRejects.fetch_add(1u, std::memory_order_release);
				wakeFd = state.ltpoWakeEventFd;
				vlog("SetDisplayModeAsync rejected dev=%u mode=%u reason=queue-full cap=%u",
					devId, modeId, kAsyncModeQueueCap);
				rc = HDF_FAIL;
			}
		}
		if (rc == HDF_OK) {
			rc = SetDisplayModeLocked(state, devId, modeId, &armDeferredFlush);
			if (rc == HDF_OK && cb != nullptr) {
				DisplaySlot *disp = GetDisplayLocked(state, devId);
				if (disp != nullptr)
					period = dijun_vdi_get_mode_period_ns(&disp->kms, modeId);
				std::lock_guard<std::mutex> lguard(state.ltpoLock);
				if (state.ltpoThreadStarted && !state.ltpoStopRequested &&
				    g_unloading.load() == 0) {
					if (state.asyncModeCount >= kAsyncModeQueueCap) {
						state.asyncModeQueueFullRejects.fetch_add(1u,
							std::memory_order_release);
						wakeFd = state.ltpoWakeEventFd;
						rc = HDF_FAIL;
					} else {
						const uint32_t tail = (state.asyncModeHead + state.asyncModeCount) %
							kAsyncModeQueueCap;
						state.asyncModeQ[tail] = {cb, data, modeId, period};
						state.asyncModeCount++;
						wakeFd = state.ltpoWakeEventFd;
						queuedAsync = true;
					}
				}
			}
		}
	}
	if (armDeferredFlush)
		SignalLtpoFrameActivity(state, 64u);
	if (rc != HDF_OK) {
		if (wakeFd >= 0)
			SignalEventFd(wakeFd);
		return rc;
	}
	if (cb == nullptr)
		return HDF_OK;
	if (queuedAsync) {
		SignalEventFd(wakeFd);
		return HDF_OK;
	}
	cb(modeId, period, data);
	return HDF_OK;
}

int32_t RegSeamlessChangeCallback(SeamlessChangeCallback cb, void *data)
{
	VdiState &state = State();
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		state.seamlessCb = cb;
		state.seamlessData = data;
	}
	static std::atomic<uint32_t> logCnt{0};
	if (logCnt.fetch_add(1u, std::memory_order_relaxed) < 8u)
		vlog("RegSeamlessChangeCallback cb=%p data=%p", reinterpret_cast<void *>(cb), data);
	return HDF_OK;
}

int32_t RegRefreshCallback(RefreshCallback cb, void *data)
{
	VdiState &state = State();
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		state.refreshCb = cb;
		state.refreshData = data;
	}
	static std::atomic<uint32_t> logCnt{0};
	if (logCnt.fetch_add(1u, std::memory_order_relaxed) < 8u)
		vlog("RegRefreshCallback cb=%p data=%p", reinterpret_cast<void *>(cb), data);
	return HDF_OK;
}

int32_t RegDisplayVBlankIdleCallback(VBlankIdleCallback cb, void *data)
{
	VdiState &state = State();
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		state.vblankIdleCb = cb;
		state.vblankIdleData = data;
	}
	static std::atomic<uint32_t> logCnt{0};
	if (logCnt.fetch_add(1u, std::memory_order_relaxed) < 8u)
		vlog("RegDisplayVBlankIdleCallback cb=%p data=%p", reinterpret_cast<void *>(cb), data);
	return HDF_OK;
}

int32_t RegHwcEventCallback(HwcEventCallback cb, void *data)
{
	VdiState &state = State();
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		state.hwcEventCb = cb;
		state.hwcEventData = data;
	}
	static std::atomic<uint32_t> logCnt{0};
	if (logCnt.fetch_add(1u, std::memory_order_relaxed) < 8u)
		vlog("RegHwcEventCallback cb=%p data=%p", reinterpret_cast<void *>(cb), data);
	return HDF_OK;
}

int32_t GetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus &status)
{
	vlog("enter GetDisplayPowerStatus");
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	int32_t value = 0;
	int rc;

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("GetDisplayPowerStatus", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("get_power", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	rc = dijun_vdi_get_power(&disp->kms, &value);
	if (rc != 0) {
		fail_line("GetDisplayPowerStatus", "get-power", rc < 0 ? -rc : EINVAL, HDF_FAIL);
		judge_line("get_power", HDF_FAIL, rc < 0 ? -rc : EINVAL,
			"step=get-power stage=%s", dijun_vdi_stage_name(disp->kms.fail_stage));
		return HDF_FAIL;
	}
	status = static_cast<V1_0::DispPowerStatus>(value);
	judge_ok("get_power", "dev=%u status=%d", devId, value);
	return HDF_OK;
}

int32_t GetPanelPowerStatus(uint32_t devId, V1_4::PanelPowerStatus &status)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	int32_t value = 3;

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	if (devId == 0)
		(void)dijun_vdi_aod_tick_and_guard(&disp->kms);
	if (dijun_vdi_get_power(&disp->kms, &value) != 0)
		return HDF_FAIL;
	status = (value == 0 || value == 1 || value == 5 || value == 7) ?
		V1_4::PANEL_POWER_STATUS_ON : V1_4::PANEL_POWER_STATUS_OFF;
	return HDF_OK;
}

int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status)
{
	vlog("enter SetDisplayPowerStatus");
	VdiState &state = State();
	const int32_t rawStatus = static_cast<int32_t>(status);
	const bool trackWakeLockWait = (devId == 0u && (rawStatus == 0 || rawStatus == 5));
	struct timespec wakeWaitT0{};
	if (trackWakeLockWait)
		(void)clock_gettime(CLOCK_MONOTONIC, &wakeWaitT0);
	UrgentPowerWaiterGuard urgentGuard(state, trackWakeLockWait);
	std::unique_lock<std::mutex> guard(state.lock);
	urgentGuard.Release();
	if (trackWakeLockWait) {
		struct timespec wakeWaitT1{};
		(void)clock_gettime(CLOCK_MONOTONIC, &wakeWaitT1);
		int64_t waitNs =
			(static_cast<int64_t>(wakeWaitT1.tv_sec) - static_cast<int64_t>(wakeWaitT0.tv_sec)) * 1000000000LL +
			(static_cast<int64_t>(wakeWaitT1.tv_nsec) - static_cast<int64_t>(wakeWaitT0.tv_nsec));
		if (waitNs < 0)
			waitNs = 0;
		const uint64_t waitUs = static_cast<uint64_t>(waitNs) / 1000ULL;
		state.lastWakeLockWaitUs.store(waitUs, std::memory_order_release);
		uint64_t prevMax = state.maxWakeLockWaitUs.load(std::memory_order_relaxed);
		while (waitUs > prevMax &&
		       !state.maxWakeLockWaitUs.compare_exchange_weak(
			       prevMax, waitUs, std::memory_order_relaxed)) {
		}
		if (waitUs >= 5000ULL) {
			vlog("SetDisplayPowerStatus dev=%u status=%s lock_wait_us=%llu",
				devId, PowerStatusName(rawStatus),
				static_cast<unsigned long long>(waitUs));
		}
	}
	int rc;
	bool flushNativeStatus = false;
	struct dijun_native_aod_status_snap nativeStatusSnap;
	char nativeStatusPath[256];
	std::memset(&nativeStatusSnap, 0, sizeof(nativeStatusSnap));
	nativeStatusPath[0] = '\0';

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("SetDisplayPowerStatus", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("set_power", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	if (disp->isVirtualWb || devId >= kMaxDisplays) {
		vlog("SetDisplayPowerStatus virtual dev=%u status=%d -> NOT_SUPPORT", devId, rawStatus);
		return HDF_NOT_SUPPORT;
	}
	if (rawStatus != 0 && rawStatus != 1 && rawStatus != 2 &&
	    rawStatus != 3 && rawStatus != 4 && rawStatus != 5 &&
	    rawStatus != 7 && rawStatus != 8) {
		vlog("SetDisplayPowerStatus unsupported status=%d", rawStatus);
		fail_line("SetDisplayPowerStatus", "arg-status", EINVAL, HDF_NOT_SUPPORT);
		judge_line("set_power", HDF_NOT_SUPPORT, EINVAL, "step=arg-status status=%d",
			rawStatus);
		return HDF_NOT_SUPPORT;
	}
	vlog("SetDisplayPowerStatus dev=%u status=%s", devId, PowerStatusName(rawStatus));
	disp->lastPrepareHadZeroLayers = false;
	if (rawStatus == 2 || rawStatus == 3 || rawStatus == 4 || rawStatus == 8)
		disp->kms.frame_prepare_in_flight = 0u;
	const bool useBlBarrier = (devId == 0u);
	if (useBlBarrier) {
		EnsureBacklightWorkerLocked(state);
		AcquireBacklightSyncBarrierLocked(state);
		DrainLtpoInFlightLocked(state, true);
	}
	disp->kms.vblank_gate_cb = OnKmsVblankGate;
	disp->kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(devId));
	if (devId == 0u) {
		disp->kms.urgent_wake_cb = OnKmsUrgentWakePending;
		disp->kms.urgent_wake_user = &state;
	}
	if (rawStatus == 2 || rawStatus == 3 || rawStatus == 4 || rawStatus == 8) {
		{
			std::lock_guard<std::mutex> vguard(state.vsyncLock);
			state.vsyncPoweringDown[devId] = true;
		}
		OnKmsVblankGate(reinterpret_cast<void *>(static_cast<uintptr_t>(devId)), 1, 0);
	}
	if (devId == 1) {
		if (rawStatus == 0 || rawStatus == 5)
			disp->explicitPowerOff = false;
		else
			disp->explicitPowerOff = true;
	}
	if (devId == 1 && (rawStatus == 1 || rawStatus == 2 || rawStatus == 4 || rawStatus == 7 || rawStatus == 8)) {
		rc = dijun_vdi_power_off(&disp->kms);
	} else {
		if ((devId == 0u || rawStatus == 0 || rawStatus == 5) && disp->kms.has_cmdlist_rch_pool) {
			const uint16_t otherMask = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(((devId == 0u) ?
				((state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
				 state.displays[1].kms.active_rch_mask : 0u) :
				((state.displays[0].kms.powered_on ||
				  state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
				 state.displays[0].kms.active_rch_mask : 0u)) |
				state.wbEngine.active_rch_mask |
				dijun_dpu_get_cross_crtc_active_mask(disp->kms.crtc_id)));
			uint16_t fv = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~otherMask);
			uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherMask);
			const int32_t w = disp->kms.fb_width > 0 ? static_cast<int32_t>(disp->kms.fb_width) : 1920;
			const int32_t h = disp->kms.fb_height > 0 ? static_cast<int32_t>(disp->kms.fb_height) : 1080;
			disp->kms.last_client_rch_id = dijun_dpu_pick_rch_from_pool(
				0, 0, 0, w, h, w, h, &fv, &fg);
		}
		if (devId == 0u) {
			disp->kms.native_aod_defer_status_write = 1u;
			disp->kms.native_aod_status_dirty = 0u;
		}
		rc = dijun_vdi_set_power_status(&disp->kms, rawStatus);
		if (devId == 0u) {
			if (disp->kms.native_aod_status_dirty != 0u) {
				nativeStatusSnap = disp->kms.native_aod_pending_status;
				(void)snprintf(nativeStatusPath, sizeof(nativeStatusPath), "%s",
					disp->kms.native_aod_pending_status_path);
				disp->kms.native_aod_status_dirty = 0u;
				disp->kms.native_aod_deferred_status_flushes++;
				flushNativeStatus = true;
			}
			disp->kms.native_aod_defer_status_write = 0u;
		}
	}
	if (devId == 0u) {
		state.fpAnimActiveFlag.store(disp->kms.fp_anim_active != 0u, std::memory_order_release);
		state.fpAnimStepStartMs.store(disp->kms.fp_anim_step_start_ms, std::memory_order_release);
		state.earlyPreOnActiveFlag.store(disp->kms.early_pre_on_active != 0u, std::memory_order_release);
	}
	if (rc != 0) {
		SyncVsyncKmsSnapshotLocked(state);
		if (useBlBarrier)
			ReleaseBacklightSyncBarrierLocked(state);
		int err = disp->kms.fail_errno != 0 ? disp->kms.fail_errno :
			(rc < 0 ? -rc : EIO);
		vlog("power dev=%u status=%d failed rc=%d stage=%s errno=%d", devId, rawStatus, rc,
			dijun_vdi_stage_name(disp->kms.fail_stage), err);
		fail_line("SetDisplayPowerStatus", "set-power", err, HDF_FAIL);
		judge_line("set_power", HDF_FAIL, err,
			"step=set-power dev=%u status=%d stage=%s rc_internal=%d fb0=%u fb1=%u",
			devId, rawStatus, dijun_vdi_stage_name(disp->kms.fail_stage), rc,
			disp->kms.fb_id[0], disp->kms.fb_id[1]);
		return HDF_FAIL;
	}
	disp->staleMixedHoldCount = 0ULL;
	if (rawStatus == 2 || rawStatus == 3 || rawStatus == 4 || rawStatus == 8 ||
	    disp->kms.power_mode == DPU_POWER_MODE_OFF) {
		ClearPendingReleaseFences(*disp);
		disp->lastCommitMode = 0u;
		disp->lastMixedResolvedCount = 0u;
		if (devId == 0u && disp->kms.gamut_status_writes > 0u) {
			dijun_vdi_maybe_export_gamut_status(&disp->kms,
				dijun_vdi_read_rgb_gamut_match_guard(
					g_rgbGamutGuardOverride.load(std::memory_order_relaxed)),
				1);
		}
	}
	SyncVsyncKmsSnapshotLocked(state);
	if (useBlBarrier)
		ReleaseBacklightSyncBarrierLocked(state);
	if (devId == 0u && (rawStatus == 0 || rawStatus == 5)) {
		if (disp->kms.frame_commit_count > 0u)
			disp->kms.ltpo_last_frame_ns = dijun_sys_now_ns();
		SignalLtpoWake(state);
		if (disp->kms.wake_bl_gate_armed)
			SignalLtpoFrameActivity(state, rawStatus == 5 ? 55u : 125u);
		else if (rawStatus == 0 && ShouldArmPostpqFlushLocked(disp->kms))
			SignalLtpoFrameActivity(state, 64u);
	}
	judge_ok("set_power", "dev=%u status=%s mode_count=%u fb0=%u fb1=%u",
		devId, PowerStatusName(rawStatus), disp->kms.mode_count,
		disp->kms.fb_id[0], disp->kms.fb_id[1]);
	guard.unlock();
	if (flushNativeStatus && nativeStatusPath[0] != '\0')
		dijun_vdi_native_aod_write_status_unlocked(nativeStatusPath, &nativeStatusSnap);
	return HDF_OK;
}

int32_t GetDisplayBacklight(uint32_t devId, uint32_t &level)
{
	uint32_t value = 0;
	int rc;

	if (devId == 1) {
		VdiState &state = State();
		std::lock_guard<std::mutex> guard(state.lock);
		if (GetDisplayLocked(state, devId) == nullptr)
			return HDF_INVALID;
		return HDF_NOT_SUPPORT;
	}
	if (devId != 0)
		return HDF_INVALID;
	rc = dijun_vdi_backlight_get(&value);
	if (rc != 0) {
		vlog("GetDisplayBacklight unavailable rc=%d", rc);
		return HDF_NOT_SUPPORT;
	}
	level = value;
	return HDF_OK;
}

int32_t SetDisplayBacklight(uint32_t devId, uint32_t level)
{
	VdiState &state = State();

	if (devId == 1) {
		std::lock_guard<std::mutex> guard(state.lock);
		return GetDisplayLocked(state, devId) != nullptr ? HDF_NOT_SUPPORT : HDF_INVALID;
	}
	if (devId != 0)
		return HDF_INVALID;
	if (level > DIJUN_BL_INPUT_MAX)
		return HDF_INVALID;

	/*
	 * Alpha R4-B1 (P0-1) OLED Sync Hard Redline:
	 * BRI == 0 MUST unconditionally acquire the synchronous barrier (cancel any
	 * queued BRI > 0 and wait for any in-flight write to complete) before writing 0.
	 */
	if (level == 0u) {
		std::lock_guard<std::mutex> guard(state.lock);
		AcquireBacklightSyncBarrierLocked(state);
		DrainLtpoInFlightLocked(state, true);
		(void)dijun_vdi_aod_tick_and_guard(&state.displays[0].kms);
		const int rc = dijun_vdi_backlight_set_for_vdi(&state.displays[0].kms, 0u);
		ReleaseBacklightSyncBarrierLocked(state);
		if (rc != 0) {
			vlog("SetDisplayBacklight level=0 unavailable rc=%d", rc);
			return rc == -EINVAL ? HDF_INVALID : HDF_NOT_SUPPORT;
		}
		return HDF_OK;
	}

	/*
	 * Alpha R4-B1 (P0-1) Contention-Free Non-Zero Dimming Path:
	 * 1. If Commit() holds state.lock, coalesce latest BRI > 0 under leaf blLock and
	 *    wake blThread (<0.05ms return, zero blocking on DRM_IOCTL_MODE_ATOMIC).
	 * 2. If state.lock is free and panel is in steady ON state, update lightweight
	 *    metadata, release state.lock immediately, and write sysfs outside state.lock
	 *    so concurrent Commit() never stalls on backlight sysfs I/O.
	 */
	std::unique_lock<std::mutex> guard(state.lock, std::try_to_lock);
	if (!guard.owns_lock()) {
		bool enqueued = false;

		pthread_mutex_lock(&g_bl_lock);
		if (g_bl.panelReadyForAsync && !g_bl.syncBlocked &&
		    g_bl.threadStarted && !g_bl.stopRequested) {
			if (g_bl.pendingValid)
				g_bl.asyncCoalescedCount++;
			g_bl.pendingLevel = level;
			g_bl.pendingValid = true;
			g_bl.lastRequestedLevel = level;
			g_bl.lastRequestedGen = g_bl.barrierGen;
			g_bl.asyncEnqueuedCount++;
			pthread_cond_signal(&g_bl_cv);
			enqueued = true;
		}
		pthread_mutex_unlock(&g_bl_lock);
		if (enqueued) {
			SignalLtpoWake(state);
			return HDF_OK;
		}
		guard.lock();
	}

	EnsureBacklightWorkerLocked(state);
	struct dijun_vdi &kms = state.displays[0].kms;
	if (PanelReadyForAsyncBacklightLocked(kms)) {
		bool runDirectUnlocked = false;
		bool coalescedToWorker = false;
		int localHbm = 0;
		uint64_t startGen = 0ull;
		uint32_t effBlCapPct = dijun_vdi_thermal_effective_bl_cap_pct(&kms);

		dijun_vdi_phaseb_note_activity(&kms);

		pthread_mutex_lock(&g_bl_lock);
		g_bl.panelReadyForAsync = !g_bl.syncBlocked;
		g_bl.thermalBlCapPct = effBlCapPct;
		if (!g_bl.syncBlocked && !g_bl.writeInFlight) {
			g_bl.writeInFlight = true;
			g_bl.pendingValid = false;
			g_bl.lastRequestedLevel = level;
			g_bl.lastRequestedGen = g_bl.barrierGen;
			localHbm = g_bl.hbmHwState;
			startGen = g_bl.barrierGen;
			g_bl.directUnlockedCount++;
			runDirectUnlocked = true;
		} else if (!g_bl.syncBlocked && g_bl.threadStarted && !g_bl.stopRequested) {
			if (g_bl.pendingValid)
				g_bl.asyncCoalescedCount++;
			g_bl.pendingLevel = level;
			g_bl.pendingValid = true;
			g_bl.lastRequestedLevel = level;
			g_bl.lastRequestedGen = g_bl.barrierGen;
			g_bl.asyncEnqueuedCount++;
			pthread_cond_signal(&g_bl_cv);
			coalescedToWorker = true;
		}
		pthread_mutex_unlock(&g_bl_lock);
		if (coalescedToWorker) {
			kms.cur_backlight_level = level;
			kms.cur_backlight_known = 1;
			kms.pending_backlight_restore = 0;
			guard.unlock();
			SignalLtpoWake(state);
			return HDF_OK;
		}
		if (runDirectUnlocked) {
			const uint32_t writeLevel = dijun_vdi_thermal_clamp_level_pct(level, effBlCapPct);
			guard.unlock();
			uint32_t writtenHw = 0u;
			const int wrc = dijun_vdi_backlight_write_nonzero_standalone(
				writeLevel, &localHbm, &writtenHw);
			pthread_mutex_lock(&g_bl_lock);
			g_bl.hbmHwState = localHbm;
			if (wrc == 0) {
				g_bl.lastWrittenLevel = level;
				g_bl.lastWrittenHw = writtenHw;
				g_bl.lastWrittenGen = startGen;
				g_bl.lastAsyncCommitSeq++;
			} else if (g_bl.lastRequestedLevel == level &&
				   g_bl.lastRequestedGen == startGen) {
				g_bl.lastRequestedLevel = 0u;
			}
			g_bl.writeInFlight = false;
			pthread_cond_broadcast(&g_bl_cv);
			pthread_mutex_unlock(&g_bl_lock);
			if (wrc != 0) {
				vlog("SetDisplayBacklight level=%u unavailable rc=%d", level, wrc);
				return wrc == -EINVAL ? HDF_INVALID : HDF_NOT_SUPPORT;
			}
			{
				std::unique_lock<std::mutex> postGuard(state.lock, std::try_to_lock);
				if (postGuard.owns_lock()) {
					if (writeLevel < level)
						state.displays[0].kms.thermal_bl_clamp_count++;
					SyncBacklightAsyncPolicyLocked(state);
				}
			}
			SignalLtpoWake(state);
			return HDF_OK;
		}
	}

	AcquireBacklightSyncBarrierLocked(state);
	DrainLtpoInFlightLocked(state, true);
	(void)dijun_vdi_aod_tick_and_guard(&kms);
	const int rc = dijun_vdi_backlight_set_for_vdi(&kms, level);
	ReleaseBacklightSyncBarrierLocked(state);
	if (rc != 0) {
		vlog("SetDisplayBacklight level=%u unavailable rc=%d", level, rc);
		return rc == -EINVAL ? HDF_INVALID : HDF_NOT_SUPPORT;
	}
	SignalLtpoWake(state);
	if (kms.wake_bl_gate_armed)
		SignalLtpoFrameActivity(state, kms.pre_on_active ? 55u : 125u);
	return HDF_OK;
}

int32_t GetDisplayProperty(uint32_t devId, uint32_t id, uint64_t &value)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	if (id == DIJUN_DISP_PROP_SKIP_VALIDATE) {
		value = 0u;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_HARD_CURSOR) {
		value = 0u;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_ADAPTIVE_SYNC) {
		/* Non-zero means AdaptiveSync (game-specific AS) not enabled on o2s panel */
		value = 1u;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_RS_GENERIC) {
		value = disp->kms.rs_display_prop_val;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_AOD_CAP) {
		/* bit0=30Hz AP-DOZE, bit1=mi_disp doze_brightness, bit2=burn-in guard, bit3=default-OFF opt-in */
		value = (devId == 0u) ? 0x0Full : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_AOD_STATE) {
		uint32_t hwHz = 0u;
		if (disp->kms.hw_mode < disp->kms.mode_count)
			hwHz = disp->kms.modes[disp->kms.hw_mode].refresh & 0xFFu;
		uint64_t packed = 0ull;
		if (disp->kms.aod_enabled)
			packed |= 1ull << 0;
		if (disp->kms.aod_active)
			packed |= 1ull << 1;
		if (disp->kms.aod_timed_out)
			packed |= 1ull << 2;
		if (disp->kms.aod_hw_gram_mode)
			packed |= 1ull << 3;
		packed |= (static_cast<uint64_t>(disp->kms.power_mode & 0xFu)) << 4;
		packed |= (static_cast<uint64_t>(disp->kms.aod_doze_bl_mode & 0xFu)) << 8;
		packed |= (static_cast<uint64_t>(hwHz)) << 16;
		if (disp->kms.aod_pocket_occluded)
			packed |= 1ull << 24;
		packed |= (static_cast<uint64_t>(disp->kms.aod_last_opr_ppm & 0xFFFFu)) << 32;
		value = packed;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_LTPO_PHASEB_CAP) {
		value = (devId == 0u) ? dijun_vdi_phaseb_pack_cap(&disp->kms) : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_LTPO_PHASEB_STATE) {
		if (devId == 0u)
			AbsorbLtpoPendingResultLocked(state);
		value = (devId == 0u) ? dijun_vdi_phaseb_pack_state(&disp->kms) : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_LTPO_CADENCE_STATE) {
		value = (devId == 0u) ? dijun_vdi_ltpo_pack_cadence_state(&disp->kms) : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_MI_DISP_DC && devId == 0u) {
		value = disp->kms.mi_disp_ctrl.dc_hw_active;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_MI_DISP_DC_BACKLIGHT && devId == 0u) {
		value = disp->kms.mi_disp_ctrl.dc_bl_hw_last;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_MI_DISP_GIR_POLICY && devId == 0u) {
		value = disp->kms.mi_disp_ctrl.gir_policy;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_MI_DISP_DBI_ENABLE && devId == 0u) {
		value = disp->kms.mi_disp_ctrl.dbi_enabled;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_MI_DISP_DBI_RAW && devId == 0u) {
		value = disp->kms.mi_disp_ctrl.dbi_hw_val;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_TRUETONE_ENABLE && devId == 0u) {
		value = disp->kms.truetone_enabled;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_MULTI_SAME_COLOR && devId == 0u) {
		value = disp->kms.cie2015_policy_disabled ? 0ull : 1ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN) {
		value = dijun_vdi_wb_is_enabled(&state.wbEngine) ? 1ull : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN && devId == 0u) {
		value = dijun_veu_is_enabled(&disp->kms.veu_ctx) ? 1ull : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_DPU_HIST_SDR2HDR_EN && devId == 0u) {
		value = dijun_hist_sdr2hdr_is_enabled(&disp->kms.hist_sdr2hdr) ? 1ull : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_DPU_CB1_24_EN && devId == 0u) {
		value = dijun_cb1_bridge_is_enabled(&disp->kms.cb1_bridge) ? 1ull : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_POSTPQ_DITHER && devId == 0u) {
		value = disp->kms.post_dither_en ? 1ull : 0ull;
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_RHYTHM_EYECARE && devId == 0u) {
		const uint32_t hx10 = static_cast<uint32_t>(
			disp->kms.rhythm_local_hour_24 >= 0.0f ?
			disp->kms.rhythm_local_hour_24 * 10.0f + 0.5f : 0.0f) & 0xFFu;
		value = static_cast<uint64_t>(disp->kms.rhythm_eyecare_en ? 1u : 0u) |
			(static_cast<uint64_t>(disp->kms.rhythm_app_type) << 8) |
			(static_cast<uint64_t>(disp->kms.rhythm_dark_mode ? 1u : 0u) << 16) |
			(static_cast<uint64_t>(hx10) << 24);
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_QINGSHAN_3DLUT && devId == 0u) {
		value = static_cast<uint64_t>(disp->kms.qingshan_eyecare_en ? 1u : 0u) |
			(static_cast<uint64_t>(disp->kms.qingshan_level) << 8) |
			(static_cast<uint64_t>(disp->kms.qingshan_google_gray_exempt ? 1u : 0u) << 16);
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_SRE_LCH && devId == 0u) {
		const uint32_t dcx100 = static_cast<uint32_t>(
			disp->kms.sre_delta_c >= 0.0f ?
			disp->kms.sre_delta_c * 100.0f + 0.5f : 0.0f) & 0xFFFFu;
		value = static_cast<uint64_t>(disp->kms.sre_lch_en ? 1u : 0u) |
			(static_cast<uint64_t>(dcx100) << 8);
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_PAPER_MODE && devId == 0u) {
		value = static_cast<uint64_t>(disp->kms.b6_paper_mode) |
			(static_cast<uint64_t>(disp->kms.b6_classic_eyecare_en ? 1u : 0u) << 8) |
			(static_cast<uint64_t>(disp->kms.b6_paper_classic_cct_k) << 16);
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_B6_ASSET_MODE && devId == 0u) {
		value = static_cast<uint64_t>(static_cast<uint32_t>(disp->kms.b6_sre_acad_asset_mode)) |
			(static_cast<uint64_t>(static_cast<uint32_t>(disp->kms.b6_hdr_lut_asset_mode)) << 32);
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_TRUETONE_V2 && devId == 0u) {
		value = static_cast<uint64_t>(disp->kms.b6_truetone_v2_en ? 1u : 0u) |
			(static_cast<uint64_t>(disp->kms.b6_truetone_v2_gallery ? 1u : 0u) << 8);
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_TRUETONE_V2_TOUCH && devId == 0u) {
		value = static_cast<uint64_t>(disp->kms.tt2_state.touch_active ? 1u : 0u) |
			(static_cast<uint64_t>(disp->kms.tt2_state.touch_release_valid ? 1u : 0u) << 1);
		return HDF_OK;
	}
	return HDF_NOT_SUPPORT;
}

int32_t GetDisplayCompChange(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &types)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	try {
		layers = disp->compChangeLayers;
		types = disp->compChangeTypes;
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t SetDisplayClientCrop(uint32_t devId, const IRect &rect)
{
	(void)rect;
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	return GetDisplayLocked(state, devId) != nullptr ? HDF_OK : HDF_INVALID;
}

int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		dijun_vdi_close_owned_fence(fence);
		return HDF_INVALID;
	}
	if ((buffer.usage & kOhosUseProtected) != 0ULL) {
		dijun_vdi_close_owned_fence(fence);
		errno = EPERM;
		fail_line("SetDisplayClientBuffer", "protected-client-target", EPERM, HDF_FAIL);
		return HDF_FAIL;
	}
	if (devId == 0u)
		DrainLtpoInFlightLocked(state, true);
	dijun_vdi_invalidate_borrowed_fd(&disp->kms, disp->client.fd);
	CloseFdSafe(disp->client.fd);
	if (disp->clientAcquireFence >= 0) {
		dijun_vdi_close_owned_fence(disp->clientAcquireFence);
		disp->clientAcquireFence = -1;
	}
	int32_t dupFd = -1;
	if (buffer.fd >= 0) {
		dupFd = dijun_sys_dup_cloexec(buffer.fd);
		if (dupFd < 0) {
			dijun_vdi_close_owned_fence(fence);
			fail_line("SetDisplayClientBuffer", "dup-fd", errno, HDF_FAIL);
			return HDF_FAIL;
		}
	}
	const bool prevSet = disp->clientBufferSet;
	const bool prevHasStat = disp->clientHasStatId;
	const uint64_t prevDev = disp->clientStatDev;
	const uint64_t prevIno = disp->clientStatIno;
	const int64_t prevStatSz = disp->clientStatSize;
	const int32_t prevW = disp->client.width;
	const int32_t prevH = disp->client.height;
	const int32_t prevStride = disp->client.stride;
	const int32_t prevFmt = disp->client.format;
	const uint64_t prevMod = disp->clientModifier;
	const uint32_t prevBufSz = disp->clientBufferSize;
	const int32_t normFmt = NormalizeComposerPixelFormat(buffer.format);
	const uint32_t newBufSz = buffer.size > 0 ? static_cast<uint32_t>(buffer.size) : 0u;
	uint64_t newMod = dijun_bh_extract_drm_modifier(buffer);
	uint32_t newHasDmta = 0u;
	bool newCachedHeap = true;
	int clientIsYuv = 0;
	(void)dijun_vdi_pixel_format_to_drm(normFmt, &clientIsYuv);
	const bool clientHasDjmd = dijun_bh_has_djmd_tag(buffer);
	const bool clientExplicitCpuWrite = (buffer.usage & kOhosUseCpuWriteMask) != 0ULL;
	bool curHasStat = false;
	uint64_t curDev = 0ULL;
	uint64_t curIno = 0ULL;
	int64_t curStatSz = 0;
	if (dupFd >= 0) {
		struct stat cst;
		if (::fstat(dupFd, &cst) == 0 && cst.st_size >= 4096) {
			curHasStat = true;
			curDev = static_cast<uint64_t>(cst.st_dev);
			curIno = static_cast<uint64_t>(cst.st_ino);
			curStatSz = static_cast<int64_t>(cst.st_size);
		}
		const bool needDmtaProbe = !clientHasDjmd ||
			(newMod == DRM_FORMAT_MOD_LINEAR && clientIsYuv == 0 &&
			 (buffer.usage == 0ULL || clientExplicitCpuWrite));
		if (needDmtaProbe) {
			DmtaTailProbeResult pr;
			ProbeDmtaTailPage(dupFd, buffer.width, buffer.height, buffer.stride,
				normFmt, buffer.size, pr);
			if (pr.hasDmta) {
				newHasDmta = 1u;
				newCachedHeap = pr.cachedHeap;
				if (!clientHasDjmd && pr.hasModTrailer) {
					if (pr.modTrailerValid) {
						newMod = pr.modifier;
					} else {
						vlog("SetDisplayClientBuffer dev=%u dmta-mod-corrupt %dx%d stride=%d fmt=%d",
							devId, buffer.width, buffer.height, buffer.stride, normFmt);
						newMod = DRM_FORMAT_MOD_INVALID;
					}
				}
			}
		}
	}
	const bool skipClientSync = (newMod != DRM_FORMAT_MOD_LINEAR) || (clientIsYuv != 0) ||
		(newHasDmta != 0u && !newCachedHeap) ||
		(buffer.usage != 0ULL && !clientExplicitCpuWrite);
	disp->client.fd = dupFd;
	disp->client.width = buffer.width;
	disp->client.height = buffer.height;
	disp->client.stride = buffer.stride;
	disp->client.format = normFmt;
	disp->clientModifier = newMod;
	disp->clientBufferSize = newBufSz;
	disp->clientHasDmtaTail = newHasDmta;
	disp->clientDmabufSyncSkip = skipClientSync ? 1u : 0u;
	disp->clientDmabufCpuWrite = (!skipClientSync && clientExplicitCpuWrite) ? 1u : 0u;
	disp->clientHasStatId = curHasStat;
	disp->clientStatDev = curDev;
	disp->clientStatIno = curIno;
	disp->clientStatSize = curStatSz;
	disp->clientAcquireFence = fence;
	disp->clientBufferSet = dupFd >= 0;
	const bool isSmqReplay = (dupFd >= 0 && prevSet && prevHasStat && curHasStat && fence < 0 &&
		prevDev == curDev && prevIno == curIno && prevStatSz == curStatSz &&
		prevW == buffer.width && prevH == buffer.height && prevStride == buffer.stride &&
		prevFmt == normFmt && prevMod == newMod && prevBufSz == newBufSz &&
		disp->clientBufferSeq == disp->lastCommittedClientSeq && disp->clientBufferSeq != 0ULL);
	if (dupFd >= 0) {
		if (!isSmqReplay) {
			disp->clientBufferSeq++;
			if (disp->clientBufferSeq == 0ULL)
				disp->clientBufferSeq = 1ULL;
			disp->staleMixedHoldCount = 0ULL;
		}
	} else {
		disp->clientBufferSeq = 0ULL;
		disp->lastCommittedClientSeq = 0ULL;
		disp->lastMixedResolvedCount = 0u;
		disp->staleMixedHoldCount = 0ULL;
	}
	disp->lastPrepareHadZeroLayers = false;
	if (!disp->isVirtualWb && !disp->kms.is_external && dupFd >= 0)
		disp->kms.frame_prepare_in_flight = 1u;
	RefreshSlotStreamStateLocked(*disp);
	{
		static uint32_t clientBufLogCount = 0;

		if (clientBufLogCount < DIJUN_VDI_FRAME_LOG_BURST) {
			clientBufLogCount++;
			vlog("SetDisplayClientBuffer dev=%u fd=%d dup=%d %dx%d stride=%d format=%d fence=%d",
				devId, buffer.fd, dupFd, buffer.width, buffer.height, buffer.stride,
				buffer.format, fence);
			judge_ok("client_buffer", "dev=%u fd=%d %dx%d stride=%d format=%d", devId, dupFd,
				buffer.width, buffer.height, buffer.stride, buffer.format);
		}
	}
	return HDF_OK;
}

int32_t ClearDisplayClientBuffer(uint32_t devId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	if (devId == 0u)
		DrainLtpoInFlightLocked(state, true);
	dijun_vdi_invalidate_borrowed_fd(&disp->kms, disp->client.fd);
	CloseFdSafe(disp->client.fd);
	if (disp->clientAcquireFence >= 0) {
		dijun_vdi_close_owned_fence(disp->clientAcquireFence);
		disp->clientAcquireFence = -1;
	}
	disp->client.width = 0;
	disp->client.height = 0;
	disp->client.stride = 0;
	disp->client.format = 0;
	disp->clientModifier = 0ULL;
	disp->clientBufferSize = 0u;
	disp->clientHasDmtaTail = 0u;
	disp->clientDmabufSyncSkip = 0u;
	disp->clientDmabufCpuWrite = 0u;
	disp->clientHasStatId = false;
	disp->clientStatDev = 0ULL;
	disp->clientStatIno = 0ULL;
	disp->clientStatSize = 0;
	disp->clientBufferSet = false;
	disp->clientBufferSeq = 0ULL;
	disp->lastCommittedClientSeq = 0ULL;
	disp->staleMixedHoldCount = 0ULL;
	disp->lastMixedResolvedCount = 0u;
	RefreshSlotStreamStateLocked(*disp);
	return HDF_OK;
}

int32_t SetDisplayClientDamage(uint32_t devId, std::vector<IRect> &rects)
{
	(void)rects;
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	return GetDisplayLocked(state, devId) != nullptr ? HDF_OK : HDF_INVALID;
}

int32_t SetDisplayVsyncEnabled(uint32_t devId, bool enabled)
{
	VdiState &state = State();

	if (devId >= kMaxDisplays)
		return HDF_INVALID;

	bool needInit = false;
	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		needInit = (enabled && !state.vsyncReady[devId]) || (devId == 1 && !state.vsyncReady[1]);
	}
	if (needInit) {
		std::lock_guard<std::mutex> guard(state.lock);
		if (!Ready(state) && InitLocked(state) != HDF_OK) {
			fail_line("SetDisplayVsyncEnabled", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
			return HDF_FAIL;
		}
		if (GetDisplayLocked(state, devId) == nullptr)
			return HDF_INVALID;
		SyncVsyncKmsSnapshotLocked(state);
	}

	int ctrlFd = -1;
	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		if (devId == 1 && !state.vsyncReady[1])
			return HDF_INVALID;
		if (enabled) {
			int infraRc = EnsureVsyncInfraVsyncLocked(state);
			if (infraRc != 0) {
				fail_line("SetDisplayVsyncEnabled", "vsync-thread", -infraRc, HDF_FAIL);
				return HDF_FAIL;
			}
		}
		state.vsyncEnabled[devId] = enabled;
		__atomic_store_n(&state.displays[devId].kms.hgm_owns_vsync,
			enabled ? 1u : 0u, __ATOMIC_RELEASE);
		ctrlFd = state.ctrlEventFd;
	}
	SignalEventFd(ctrlFd);
	{
		static std::atomic<uint32_t> vsyncLogCount{0};
		if (vsyncLogCount.fetch_add(1, std::memory_order_relaxed) < 8u)
			vlog("SetDisplayVsyncEnabled dev=%u enabled=%d", devId, enabled ? 1 : 0);
	}
	return HDF_OK;
}

int32_t RegDisplayVBlankCallback(uint32_t devId, VBlankCallback cb, void *data)
{
	VdiState &state = State();

	if (devId >= kMaxDisplays)
		return HDF_INVALID;
	if (devId == 1) {
		std::lock_guard<std::mutex> guard(state.lock);
		if (GetDisplayLocked(state, devId) == nullptr)
			return HDF_INVALID;
	}
	void *newRefBase = nullptr;
	bool newRetained = RetainVBlankData(cb, data, &state.vblankData[devId], &newRefBase);
	PendingVBlankRelease oldRel{};
	int ctrlFd = -1;
	{
		std::unique_lock<std::mutex> vguard(state.vsyncLock);
		oldRel.refBase = state.vblankRefBase[devId];
		oldRel.data = state.vblankData[devId];
		oldRel.owner = &state.vblankData[devId];
		oldRel.retained = state.vblankDataRetained[devId];
		state.vblank[devId] = cb;
		state.vblankData[devId] = data;
		state.vblankRefBase[devId] = newRefBase;
		state.vblankDataRetained[devId] = newRetained;
		ctrlFd = state.ctrlEventFd;
		WaitVsyncCbInFlightZeroVsyncLocked(state, vguard, devId);
	}
	SignalEventFd(ctrlFd);
	ReleasePendingVBlank(oldRel);
	{
		static std::atomic<uint32_t> regVblankLogCount{0};
		if (regVblankLogCount.fetch_add(1u, std::memory_order_relaxed) < 16u)
			vlog("RegDisplayVBlankCallback dev=%u cb=%p data=%p retained=%d",
			     devId, reinterpret_cast<void *>(cb), data, newRetained ? 1 : 0);
	}
	return HDF_OK;
}

int32_t GetDisplayVBlankPeriod(uint32_t devId, uint64_t &period)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	period = dijun_vdi_get_vblank_period_ns(&disp->kms);
	return HDF_OK;
}

int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &fences)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	try {
		layers.clear();
		fences.clear();
		layers.swap(disp->pendingReleaseLayers);
		fences.swap(disp->pendingReleaseFences);
	} catch (...) {
		ClearPendingReleaseFences(*disp);
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t GetDisplaySupportedColorGamuts(uint32_t devId, std::vector<ColorGamut> &gamuts)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	try {
		gamuts.clear();
		gamuts.push_back(COLOR_GAMUT_NATIVE);
		gamuts.push_back(COLOR_GAMUT_SRGB);
		if (disp->kms.is_external) {
			struct dijun_vdi_hdr_caps hdrCaps;
			std::memset(&hdrCaps, 0, sizeof(hdrCaps));
			(void)dijun_vdi_get_hdr_caps(&disp->kms, &hdrCaps);
			const struct dijun_dp_edid_caps &ec = disp->kms.dp_edid_caps;
			const bool hasP3 = (!ec.parsed) || ec.supports_dcip3 != 0u ||
				((ec.colorimetry_mask & DIJUN_DP_COLORIMETRY_DCIP3) != 0u) ||
				hdrCaps.hdr_supported != 0;
			const bool hasBt2020 = ((ec.colorimetry_mask & DIJUN_DP_COLORIMETRY_BT2020) != 0u) ||
				hdrCaps.hdr_supported != 0;
			if (hasP3) {
				gamuts.push_back(COLOR_GAMUT_DISPLAY_P3);
				gamuts.push_back(COLOR_GAMUT_DCI_P3);
			}
			if (hasBt2020)
				gamuts.push_back(COLOR_GAMUT_BT2020);
			if (hdrCaps.hdr_supported != 0) {
				if ((hdrCaps.eotf_mask & DIJUN_DP_EOTF_PQ) != 0u)
					gamuts.push_back(COLOR_GAMUT_BT2100_PQ);
				if ((hdrCaps.eotf_mask & DIJUN_DP_EOTF_HLG) != 0u)
					gamuts.push_back(COLOR_GAMUT_BT2100_HLG);
			}
		} else {
			gamuts.push_back(COLOR_GAMUT_DISPLAY_P3);
			gamuts.push_back(COLOR_GAMUT_DCI_P3);
			gamuts.push_back(COLOR_GAMUT_BT2020);
			gamuts.push_back(COLOR_GAMUT_BT2100_PQ);
			gamuts.push_back(COLOR_GAMUT_BT2100_HLG);
		}
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t SetDisplayColorGamut(uint32_t devId, ColorGamut gamut)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr || disp->isVirtualWb)
		return HDF_INVALID;
	const uint32_t prevPostpqDef = disp->kms.postpq_deferred_count;
	int rc = dijun_vdi_set_color_gamut(&disp->kms, static_cast<int32_t>(gamut));
	if (devId == 0u && disp->kms.postpq_deferred_count != prevPostpqDef &&
	    ShouldArmPostpqFlushLocked(disp->kms))
		SignalLtpoFrameActivity(state, 64u);
	if (rc == -ENOTSUP)
		return HDF_NOT_SUPPORT;
	if (rc == -EINVAL)
		return HDF_INVALID;
	return rc == 0 ? HDF_OK : HDF_FAIL;
}

int32_t GetHDRCapabilityInfos(uint32_t devId, HDRCapability &info)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi_hdr_caps caps;

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	std::memset(&caps, 0, sizeof(caps));
	if (dijun_vdi_get_hdr_caps(&disp->kms, &caps) != 0)
		return HDF_FAIL;
	try {
		info.formats.clear();
		if (caps.hdr_supported) {
			if (caps.spatial_dap_vision_supported)
				info.formats.push_back(SPATIAL_DAP_VISION);
			info.formats.push_back(HDR10);
			info.formats.push_back(HLG);
			if (caps.hdr10_plus_supported)
				info.formats.push_back(HDR10_PLUS);
			if (caps.hdr_vivid_supported)
				info.formats.push_back(HDR_VIVID);
		} else {
			info.formats.push_back(NOT_SUPPORT_HDR);
		}
		info.formatCount = static_cast<uint32_t>(info.formats.size());
		info.maxLum = caps.max_lum;
		info.maxAverageLum = caps.max_avg_lum;
		info.minLum = caps.min_lum;
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t SetHdrMetaData(uint32_t devId, const std::vector<V1_0::HDRMetaData> &metaData)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	if (metaData.empty()) {
		dijun_vdi_clear_hdr_metadata(&disp->kms);
		std::memset(&disp->hdrInput, 0, sizeof(disp->hdrInput));
		std::memset(&disp->displayHdrInput, 0, sizeof(disp->displayHdrInput));
		return HDF_OK;
	}

	struct dijun_vdi_hdr_meta_input &in = disp->displayHdrInput;
	if (in.eotf == 0u)
		in.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
	for (size_t i = 0; i < metaData.size(); i++) {
		switch (metaData[i].key) {
		case V1_0::MATAKEY_RED_PRIMARY_X:
			in.red_x = metaData[i].value;
			break;
		case V1_0::MATAKEY_RED_PRIMARY_Y:
			in.red_y = metaData[i].value;
			break;
		case V1_0::MATAKEY_GREEN_PRIMARY_X:
			in.green_x = metaData[i].value;
			break;
		case V1_0::MATAKEY_GREEN_PRIMARY_Y:
			in.green_y = metaData[i].value;
			break;
		case V1_0::MATAKEY_BLUE_PRIMARY_X:
			in.blue_x = metaData[i].value;
			break;
		case V1_0::MATAKEY_BLUE_PRIMARY_Y:
			in.blue_y = metaData[i].value;
			break;
		case V1_0::MATAKEY_WHITE_PRIMARY_X:
			in.white_x = metaData[i].value;
			break;
		case V1_0::MATAKEY_WHITE_PRIMARY_Y:
			in.white_y = metaData[i].value;
			break;
		case V1_0::MATAKEY_MAX_LUMINANCE:
			in.max_lum = metaData[i].value;
			break;
		case V1_0::MATAKEY_MIN_LUMINANCE:
			in.min_lum = metaData[i].value;
			break;
		case V1_0::MATAKEY_MAX_CONTENT_LIGHT_LEVEL:
			in.max_cll = metaData[i].value;
			break;
		case V1_0::MATAKEY_MAX_FRAME_AVERAGE_LIGHT_LEVEL:
			in.max_fall = metaData[i].value;
			break;
		case V1_0::MATAKEY_HDR10_PLUS:
		case V1_0::MATAKEY_HDR_VIVID:
			in.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
			break;
		default:
			break;
		}
	}
	disp->hdrInput = in;
	const uint32_t prevPostpqDef = disp->kms.postpq_deferred_count;
	int rc = dijun_vdi_set_hdr_metadata(&disp->kms, &in);
	if (devId == 0u && disp->kms.postpq_deferred_count != prevPostpqDef &&
	    ShouldArmPostpqFlushLocked(disp->kms))
		SignalLtpoFrameActivity(state, 64u);
	return rc == 0 ? HDF_OK : HDF_FAIL;
}

int32_t GetSupportedLayerPerFrameParameterKey(std::vector<std::string> &keys)
{
	try {
		keys.clear();
		keys.push_back("HdrStaticMetadata");
		keys.push_back("HdrDynamicMetadata");
		keys.push_back("MetadataType");
		keys.push_back("SDRBrightnessRatio");
		keys.push_back("BrightnessNit");
		keys.push_back("Dataspace");
		keys.push_back("ColorTransform");
		keys.push_back("GainmapMetadata");
		keys.push_back("HdrHeadroom");
		keys.push_back("HdrVividMetadata");
		keys.push_back("SpatialDapVisionMetadata");
		keys.push_back("Cb1Cmv4ExtMeta");
	} catch (...) {
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId,
	const std::string &key, const std::vector<int8_t> &value)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *layer = FindActiveLayer(*disp, layerId);
	if (layer == nullptr)
		return HDF_INVALID;
	const uint32_t prevPostpqDef = disp->kms.postpq_deferred_count;
	if (!ParseLayerPerFrameParameterLocked(*disp, *layer, key, value))
		return HDF_NOT_SUPPORT;
	if (devId == 0u && disp->kms.postpq_deferred_count != prevPostpqDef &&
	    ShouldArmPostpqFlushLocked(disp->kms))
		SignalLtpoFrameActivity(state, 64u);
	return HDF_OK;
}

int32_t SetDisplayPerFrameParameter(uint32_t devId, const std::string &key,
	const std::vector<int8_t> &value)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	const uint32_t prevPostpqDef = disp->kms.postpq_deferred_count;
	if (!ParsePerFrameHdrParameterLocked(*disp, key, value))
		return HDF_NOT_SUPPORT;
	if (devId == 0u && disp->kms.postpq_deferred_count != prevPostpqDef &&
	    ShouldArmPostpqFlushLocked(disp->kms))
		SignalLtpoFrameActivity(state, 64u);
	return HDF_OK;
}

int32_t CreateVirtualDisplay(uint32_t width, uint32_t height, int32_t &format,
	uint32_t &devId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK)
		return HDF_FAIL;
	if (!dijun_vdi_wb_is_enabled(&state.wbEngine) ||
	    !state.wbEngine.wb[1].present || state.wbEngine.crtc2_id == 0u ||
	    state.wbEngine.hw_plane_count == 0u) {
		vlog("CreateVirtualDisplay %ux%u -> NOT_SUPPORT (wb1 disabled or absent)", width, height);
		return HDF_NOT_SUPPORT;
	}
	if (width < 16u || height < 16u || width > 4096u || height > 4096u)
		return HDF_INVALID;
	if (state.virtWbSlot.connected)
		return HDF_FAIL;

	DrainLtpoInFlightLocked(state, true);
	(void)dijun_vdi_phaseb_restore_normal(&state.displays[0].kms, 0, "wb1-create");
	ClearSlotBuffersAndFences(state.virtWbSlot);
	state.virtWbSlot.isVirtualWb = true;
	state.virtWbSlot.connected = true;
	state.virtWbSlot.kms.fb_width = width;
	state.virtWbSlot.kms.fb_height = height;
	const uint32_t wbPlaneCount = (state.wbEngine.hw_plane_count <= DIJUN_VDI_MAX_PLANES)
		? state.wbEngine.hw_plane_count
		: DIJUN_VDI_MAX_PLANES;
	state.virtWbSlot.kms.hw_plane_count = wbPlaneCount;
	std::memcpy(state.virtWbSlot.kms.hw_planes, state.wbEngine.hw_planes,
		sizeof(state.virtWbSlot.kms.hw_planes));
	int wbHasCmdlistPool = 0;
	for (uint32_t i = 0u; i < wbPlaneCount; i++) {
		if (state.wbEngine.hw_planes[i].has_cmdlist_node_id != 0 &&
		    state.wbEngine.hw_planes[i].cmdlist_node_id_prop != 0u) {
			wbHasCmdlistPool = 1;
			break;
		}
	}
	state.virtWbSlot.kms.has_cmdlist_rch_pool = wbHasCmdlistPool;
	if (format <= 0)
		format = static_cast<int32_t>(V1_0::PIXEL_FMT_RGBA_8888);
	devId = kVirtualDisplayId;
	vlog("CreateVirtualDisplay %ux%u fmt=%d -> devId=%u (CRTC-2 WB1 cmdlist_pool=%d)",
		width, height, format, devId, wbHasCmdlistPool);
	return HDF_OK;
}

int32_t DestroyVirtualDisplay(uint32_t devId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (devId != kVirtualDisplayId || !state.virtWbSlot.connected)
		return HDF_NOT_SUPPORT;
	ClearSlotBuffersAndFences(state.virtWbSlot);
	dijun_vdi_wb_release_session(&state.wbEngine, &state.displays[0].kms);
	state.virtWbSlot.kms.has_cmdlist_rch_pool = 0;
	state.virtWbSlot.kms.hw_plane_count = 0u;
	state.virtWbSlot.connected = false;
	SignalLtpoWake(state);
	return HDF_OK;
}

int32_t SetVirtualDisplayBuffer(uint32_t devId, const BufferHandle &buffer,
	const int32_t fence)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (devId != kVirtualDisplayId || !state.virtWbSlot.connected) {
		dijun_vdi_close_owned_fence(fence);
		return HDF_NOT_SUPPORT;
	}
	if ((buffer.usage & kOhosUseProtected) != 0ULL) {
		dijun_vdi_close_owned_fence(fence);
		errno = EPERM;
		fail_line("SetVirtualDisplayBuffer", "protected-wb-output", EPERM, HDF_FAIL);
		return HDF_FAIL;
	}
	DisplaySlot &vslot = state.virtWbSlot;
	CloseFdSafe(vslot.wbOutput.fd);
	if (vslot.wbOutputAcquireFence >= 0) {
		dijun_vdi_close_owned_fence(vslot.wbOutputAcquireFence);
		vslot.wbOutputAcquireFence = -1;
	}
	int32_t dupFd = -1;
	if (buffer.fd >= 0) {
		dupFd = dijun_sys_dup_cloexec(buffer.fd);
		if (dupFd < 0) {
			dijun_vdi_close_owned_fence(fence);
			return HDF_FAIL;
		}
	}
	const int32_t normFmt = NormalizeComposerPixelFormat(buffer.format);
	vslot.wbOutput.fd = dupFd;
	vslot.wbOutput.width = buffer.width;
	vslot.wbOutput.height = buffer.height;
	vslot.wbOutput.stride = buffer.stride;
	vslot.wbOutput.format = normFmt;
	vslot.wbOutputModifier = ResolveComposerBufferModifier(
		buffer, dupFd, normFmt, "SetVirtualDisplayBuffer", devId);
	vslot.wbOutputAcquireFence = fence;
	vslot.wbOutputBufferSet = dupFd >= 0;
	return HDF_OK;
}

int32_t SetDisplayProperty(uint32_t devId, uint32_t id, uint64_t value)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	if (id == DIJUN_DISP_PROP_RS_GENERIC) {
		static std::atomic<uint32_t> propLogCount{0};
		disp->kms.rs_display_prop_val = value;
		if (propLogCount.fetch_add(1, std::memory_order_relaxed) < DIJUN_VDI_FRAME_LOG_BURST)
			vlog("SetDisplayProperty dev=%u id=%u val=0x%llx", devId, id,
				static_cast<unsigned long long>(value));
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_LTPO_CADENCE_STATE && devId == 0u) {
		if (value != 0ull)
			dijun_vdi_ltpo_touch_boost(&disp->kms, value > 1ull ? value : dijun_sys_now_ns());
		return HDF_OK;
	}
	if (id == DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN) {
		if (value > 1ull)
			return HDF_INVALID;
		dijun_vdi_wb_set_enabled(&state.wbEngine, value != 0ull ? 1 : 0);
		return HDF_OK;
	}
	if (devId == 0u && !disp->isVirtualWb) {
		int rc = 0;
		switch (id) {
		case DIJUN_DISP_PROP_MI_DISP_DC:
			if (value > 1ull)
				return HDF_INVALID;
			rc = dijun_vdi_set_mi_disp_dc(&disp->kms, static_cast<int>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_MI_DISP_DC_BACKLIGHT:
			if (value > 16383ull)
				return HDF_INVALID;
			rc = dijun_vdi_set_mi_disp_dc_backlight(&disp->kms, static_cast<uint32_t>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_MI_DISP_GIR_POLICY:
			if (value > DIJUN_MI_DISP_GIR_POLICY_AUTO_BL)
				return HDF_INVALID;
			rc = dijun_vdi_set_mi_disp_gir_policy(&disp->kms, static_cast<uint32_t>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_MI_DISP_DBI_ENABLE:
			if (value > 1ull)
				return HDF_INVALID;
			rc = dijun_vdi_set_mi_disp_dbi_enable(&disp->kms, static_cast<int>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_MI_DISP_DBI_RAW:
			if (value > 0xFFFFFFFFull)
				return HDF_INVALID;
			rc = dijun_vdi_set_mi_disp_dbi_raw(&disp->kms, static_cast<uint32_t>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_WAVE_H2_FEATURE: {
			const uint32_t feat = static_cast<uint32_t>(value >> 32);
			const int32_t fval = static_cast<int32_t>(value & 0xFFFFFFFFull);
			rc = dijun_vdi_set_wave_h2_display_feature(&disp->kms, feat, fval);
			if (rc == -ENOTSUP)
				return HDF_NOT_SUPPORT;
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		}
		case DIJUN_DISP_PROP_TRUETONE_ENABLE:
			if (value > 1ull)
				return HDF_INVALID;
			rc = dijun_vdi_set_wave_h2_display_feature(&disp->kms,
				DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE, static_cast<int32_t>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_MULTI_SAME_COLOR:
			if (value > 1ull)
				return HDF_INVALID;
			rc = dijun_vdi_set_wave_h2_display_feature(&disp->kms,
				DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR, static_cast<int32_t>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN:
			if (value > 1ull)
				return HDF_INVALID;
			dijun_veu_set_enabled(&disp->kms.veu_ctx, value != 0ull ? 1 : 0);
			return HDF_OK;
		case DIJUN_DISP_PROP_DPU_HIST_SDR2HDR_EN: {
			if (value > 1ull)
				return HDF_INVALID;
			const int en = value != 0ull ? 1 : 0;
			dijun_hist_sdr2hdr_set_enabled(&disp->kms.hist_sdr2hdr, en);
			dijun_adaptive_hdr_set_config(&disp->kms.hist_sdr2hdr, nullptr, en);
			(void)dijun_vdi_sync_hist_hw_enable(&disp->kms);
			(void)dijun_vdi_update_adaptive_hdr_state(&disp->kms);
			int wakeFd = -1;
			{
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				wakeFd = state.ctrlEventFd;
			}
			if (wakeFd >= 0)
				SignalEventFd(wakeFd);
			return HDF_OK;
		}
		case DIJUN_DISP_PROP_DPU_CB1_24_EN: {
			if (value > 1ull)
				return HDF_INVALID;
			dijun_cb1_bridge_set_enabled(&disp->kms.cb1_bridge, value != 0ull ? 1 : 0);
			(void)dijun_vdi_sync_hist_hw_enable(&disp->kms);
			int wakeFd = -1;
			{
				std::lock_guard<std::mutex> vguard(state.vsyncLock);
				wakeFd = state.ctrlEventFd;
			}
			if (wakeFd >= 0)
				SignalEventFd(wakeFd);
			return HDF_OK;
		}
		case DIJUN_DISP_PROP_POSTPQ_DITHER:
			if (value > 1ull)
				return HDF_INVALID;
			rc = dijun_vdi_set_postpq_dither(&disp->kms, static_cast<int>(value));
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		case DIJUN_DISP_PROP_RHYTHM_EYECARE: {
			const uint8_t en = static_cast<uint8_t>(value & 0x1ull);
			const uint8_t app = static_cast<uint8_t>((value >> 8) & 0xFFull);
			const uint8_t dark = static_cast<uint8_t>((value >> 16) & 0x1ull);
			const float hour24 = static_cast<float>((value >> 24) & 0xFFull) / 10.0f;
			if (app > 2u || hour24 > 24.0f)
				return HDF_INVALID;
			dijun_vdi_set_b6_rhythm_eyecare(&disp->kms, en, app, dark, hour24);
			return HDF_OK;
		}
		case DIJUN_DISP_PROP_QINGSHAN_3DLUT: {
			const uint8_t en = static_cast<uint8_t>(value & 0x1ull);
			const uint8_t lvl = static_cast<uint8_t>((value >> 8) & 0xFFull);
			const uint8_t gray = static_cast<uint8_t>((value >> 16) & 0x1ull);
			dijun_vdi_set_b6_3dlut_effects(&disp->kms,
				disp->kms.sre_lch_en, disp->kms.sre_delta_c, en, lvl, gray);
			return HDF_OK;
		}
		case DIJUN_DISP_PROP_SRE_LCH: {
			const uint8_t en = static_cast<uint8_t>(value & 0x1ull);
			const float dc = static_cast<float>((value >> 8) & 0xFFFFull) / 100.0f;
			if (dc > 20.0f)
				return HDF_INVALID;
			dijun_vdi_set_b6_3dlut_effects(&disp->kms,
				en, dc, disp->kms.qingshan_eyecare_en,
				disp->kms.qingshan_level, disp->kms.qingshan_google_gray_exempt);
			return HDF_OK;
		}
		case DIJUN_DISP_PROP_PAPER_MODE: {
			const uint8_t mode = static_cast<uint8_t>(value & 0xFFull);
			const uint8_t classic = static_cast<uint8_t>((value >> 8) & 0x1ull);
			const uint16_t cct = static_cast<uint16_t>((value >> 16) & 0xFFFFull);
			rc = dijun_vdi_set_b6_paper_mode(&disp->kms, mode, classic, cct);
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		}
		case DIJUN_DISP_PROP_B6_ASSET_MODE: {
			const int sreMode = static_cast<int>(static_cast<int32_t>(value & 0xFFFFFFFFull));
			const int hdrMode = static_cast<int>(static_cast<int32_t>((value >> 32) & 0xFFFFFFFFull));
			if (sreMode < -1 || sreMode > 1 || hdrMode < -1 || hdrMode > 1)
				return HDF_INVALID;
			dijun_vdi_set_b6_asset_modes(&disp->kms, sreMode, hdrMode);
			return HDF_OK;
		}
		case DIJUN_DISP_PROP_TRUETONE_V2: {
			const uint8_t en = static_cast<uint8_t>(value & 0x1ull);
			const uint8_t gal = static_cast<uint8_t>((value >> 8) & 0x1ull);
			rc = dijun_vdi_set_b6_truetone_v2(&disp->kms, en, gal);
			return rc == 0 ? HDF_OK : (rc == -EINVAL ? HDF_INVALID : HDF_FAIL);
		}
		case DIJUN_DISP_PROP_TRUETONE_V2_TOUCH: {
			const int isDown = static_cast<int>(value & 0x1ull);
			const uint64_t optMs = (value >> 8);
			const uint64_t tsMs = optMs != 0ull ? optMs :
				static_cast<uint64_t>(static_cast<uint32_t>(dijun_sys_now_ms()));
			dijun_vdi_set_b6_truetone_v2_touch(&disp->kms, isDown, tsMs);
			return HDF_OK;
		}
		default:
			break;
		}
	}
	return HDF_NOT_SUPPORT;
}

int32_t Commit(uint32_t devId, int32_t &fence)
{
	static std::atomic<uint64_t> commitEnterCount{0};
	const uint64_t cseq = commitEnterCount.fetch_add(1, std::memory_order_relaxed) + 1u;
	if (cseq <= DIJUN_VDI_FRAME_LOG_BURST)
		vlog("enter Commit");
	VdiState &state = State();
	std::unique_lock<std::mutex> guard(state.lock);
	bool requestRefreshAfterCommit = false;
	int32_t out = -1;
	int rc;

	fence = -1;
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("Commit", "arg-dev-id", EINVAL, HDF_INVALID);
		judge_line("commit", HDF_INVALID, EINVAL, "step=arg-dev-id dev=%u", devId);
		return HDF_INVALID;
	}
	if (devId == 0u && !disp->isVirtualWb) {
		DrainLtpoInFlightLocked(state, true);
		if (disp->kms.fp_anim_active != 0u) {
			(void)dijun_vdi_fp_anim_stop(&disp->kms, 0);
			state.fpAnimActiveFlag.store(false, std::memory_order_release);
			state.fpAnimStepStartMs.store(0ull, std::memory_order_release);
		}
	}
	ClearPendingReleaseFences(*disp);

	/* Stage D1+ & COMP-BUG-01: VirtualDisplay (CRTC-2 + WB1 离线硬件回写提交，严格分离 wbOutput 与 client) */
	if (disp->isVirtualWb) {
		struct dijun_vdi_layer_commit wbCommits[DIJUN_VDI_MAX_PLANES];
		VdiLayer *wbLayers[DIJUN_VDI_MAX_PLANES] = {};
		uint32_t wbCount = 0;

		std::memset(wbCommits, 0, sizeof(wbCommits));
		if (disp->forceProtectedBlackOnly) {
			uint32_t blackFb = 0u;
			if (dijun_vdi_ensure_solid_color_fb(&state.displays[0].kms,
				    0u, 0xFF000000u, &blackFb) != 0 || blackFb == 0u) {
				for (uint32_t i = 0; i < kMaxLayers; i++) {
					if (disp->layers[i].acquireFence >= 0) {
						dijun_vdi_close_owned_fence(disp->layers[i].acquireFence);
						disp->layers[i].acquireFence = -1;
					}
				}
				if (disp->clientAcquireFence >= 0) {
					dijun_vdi_close_owned_fence(disp->clientAcquireFence);
					disp->clientAcquireFence = -1;
				}
				if (disp->wbOutputAcquireFence >= 0) {
					dijun_vdi_close_owned_fence(disp->wbOutputAcquireFence);
					disp->wbOutputAcquireFence = -1;
				}
				return HDF_FAIL;
			}
			const int32_t dstW = disp->wbOutputBufferSet ?
				disp->wbOutput.width : static_cast<int32_t>(disp->kms.fb_width);
			const int32_t dstH = disp->wbOutputBufferSet ?
				disp->wbOutput.height : static_cast<int32_t>(disp->kms.fb_height);
			int32_t sW = dstW <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
				dstW : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			int32_t sH = dstH <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
				dstH : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			if (sW != dstW || sH != dstH) {
				if (sW < 10)
					sW = 10;
				if (sH < 10)
					sH = 10;
			}
			struct dijun_vdi_layer_commit &c = wbCommits[0];
			c.plane_index = 0u;
			c.fd = -1;
			c.acquire_fence_fd = -1;
			c.prebuilt_fb_id = blackFb;
			c.is_protected = 0u;
			c.width = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			c.height = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			c.stride = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM * 4u);
			c.format = 20;
			c.modifier = 0ULL;
			c.src_w = sW;
			c.src_h = sH;
			c.dst_w = dstW;
			c.dst_h = dstH;
			c.alpha = 65535u;
			c.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
			c.rotation = DRM_MODE_ROTATE_0;
			c.assigned_rch_id = -1;
			wbCount = 1u;
		}
		const bool useLayerInputs = !disp->forceProtectedBlackOnly &&
			(disp->preparedOverlay || !disp->clientBufferSet);
		if (useLayerInputs) {
			VdiLayer *sortedWb[kMaxLayers];
			uint32_t sortedCnt = 0;
			for (uint32_t i = 0; i < kMaxLayers; i++) {
				VdiLayer &L = disp->layers[i];
				if (!L.active)
					continue;
				if (L.isProtected == 0u && L.prebuiltFbId == 0u &&
				    (!L.bufferSet || L.dupFd < 0))
					continue;
				sortedWb[sortedCnt++] = &L;
			}
			for (uint32_t i = 1; i < sortedCnt; i++) {
				VdiLayer *key = sortedWb[i];
				int j = static_cast<int>(i) - 1;
				while (j >= 0 &&
				       (sortedWb[j]->zorder > key->zorder ||
					(sortedWb[j]->zorder == key->zorder &&
					 sortedWb[j]->layerId > key->layerId))) {
					sortedWb[j + 1] = sortedWb[j];
					j--;
				}
				sortedWb[j + 1] = key;
			}
			uint32_t wbBlackSlot = 0u;
			for (uint32_t i = 0; i < sortedCnt && wbCount < DIJUN_VDI_MAX_PLANES; i++) {
				VdiLayer &L = *sortedWb[i];
				struct dijun_vdi_layer_commit &c = wbCommits[wbCount];
				if (L.isProtected != 0u || L.prebuiltFbId != 0u) {
					uint32_t blackFb = L.prebuiltFbId;
					if (blackFb == 0u) {
						if (wbBlackSlot >= DIJUN_VDI_MAX_SOLID_FBS ||
						    dijun_vdi_ensure_solid_color_fb(&state.displays[0].kms,
							    wbBlackSlot, 0xFF000000u, &blackFb) != 0 ||
						    blackFb == 0u) {
							return HDF_FAIL;
						}
						wbBlackSlot++;
					}
					const int32_t dstW = L.dstRect.w > 0 ? L.dstRect.w : L.width;
					const int32_t dstH = L.dstRect.h > 0 ? L.dstRect.h : L.height;
					int32_t sW = dstW <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
						dstW : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
					int32_t sH = dstH <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
						dstH : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
					if (sW != dstW || sH != dstH) {
						if (sW < 10)
							sW = 10;
						if (sH < 10)
							sH = 10;
					}
					c.plane_index = wbCount;
					c.layer_id = L.layerId;
					c.fd = -1;
					c.acquire_fence_fd = -1;
					c.prebuilt_fb_id = blackFb;
					c.is_protected = 0u;
					c.width = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
					c.height = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
					c.stride = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM * 4u);
					c.format = 20;
					c.modifier = 0ULL;
					c.src_x = 0;
					c.src_y = 0;
					c.src_w = sW;
					c.src_h = sH;
					c.dst_x = L.dstRect.x;
					c.dst_y = L.dstRect.y;
					c.dst_w = dstW;
					c.dst_h = dstH;
					c.zpos = wbCount;
					c.alpha = 65535u;
					c.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
					c.rotation = DRM_MODE_ROTATE_0;
					c.assigned_rch_id = L.assignedRchId;
					wbLayers[wbCount++] = &L;
					continue;
				}
				c.plane_index = wbCount;
				c.layer_id = L.layerId;
				const IRect effSrc = ResolveEffectiveLayerSrcRect(L);
				c.fd = L.dupFd;
				c.acquire_fence_fd = L.acquireFence;
				c.width = L.width;
				c.height = L.height;
				c.stride = L.stride;
				c.format = L.format;
				c.modifier = L.modifier;
				c.slice_h = L.dmtaSliceH;
				c.buffer_size = L.bufferSize;
				c.has_dmta_tail = L.hasDmtaTail;
				c.dmabuf_sync_skip = L.dmabufSyncSkip;
				c.dmabuf_cpu_write = L.dmabufCpuWrite;
				c.is_protected = 0u;
				c.src_x = effSrc.x;
				c.src_y = effSrc.y;
				c.src_w = effSrc.w;
				c.src_h = effSrc.h;
				c.dst_x = L.dstRect.x;
				c.dst_y = L.dstRect.y;
				c.dst_w = L.dstRect.w > 0 ? L.dstRect.w : L.width;
				c.dst_h = L.dstRect.h > 0 ? L.dstRect.h : L.height;
				c.zpos = wbCount;
				c.alpha = L.alpha;
				c.blend_mode = ResolveLayerDrmBlend(L.blendType, L.format,
					L.alpha, L.dmtaIgnoreAlpha != 0u);
				c.rotation = TransformToDrm(L.transform);
				c.assigned_rch_id = L.assignedRchId;
				c.color_space = L.colorSpace;
				c.is_hdr_layer = L.isHdrLayer;
				c.hdr_headroom = L.hdrHeadroom;
				wbLayers[wbCount++] = &L;
			}
		}
		if (wbCount == 0u && !disp->forceProtectedBlackOnly && disp->clientBufferSet) {
			/* RS Client 合成输入源 (disp->client) -> WB1 离线硬件回写至独立 disp->wbOutput */
			const uint32_t cDrmFmt = dijun_vdi_pixel_format_to_drm(disp->client.format, nullptr);
			if (disp->clientModifier != 0ULL &&
			    (cDrmFmt == 0u || !dijun_dpu_is_mod_supported_618(cDrmFmt, disp->clientModifier))) {
				vlog("wb-commit dev=%u reject unsupported client modifier=0x%llx fmt=%d",
					devId, static_cast<unsigned long long>(disp->clientModifier),
					disp->client.format);
			} else {
			struct dijun_vdi_layer_commit &c = wbCommits[0];
			c.plane_index = 0u;
			c.fd = disp->client.fd;
			c.acquire_fence_fd = disp->clientAcquireFence;
			c.width = disp->client.width;
			c.height = disp->client.height;
			c.stride = disp->client.stride;
			c.format = disp->client.format;
			c.modifier = disp->clientModifier;
			c.buffer_size = disp->clientBufferSize;
			c.has_dmta_tail = disp->clientHasDmtaTail;
			c.dmabuf_sync_skip = disp->clientDmabufSyncSkip;
			c.dmabuf_cpu_write = disp->clientDmabufCpuWrite;
			c.src_w = disp->client.width;
			c.src_h = disp->client.height;
			c.dst_w = disp->wbOutputBufferSet ? disp->wbOutput.width : disp->client.width;
			c.dst_h = disp->wbOutputBufferSet ? disp->wbOutput.height : disp->client.height;
			c.alpha = 65535u;
			c.blend_mode = DRM_MODE_BLEND_PREMULTI;
			c.rotation = DRM_MODE_ROTATE_0;
			c.assigned_rch_id = -1;
			wbCount = 1u;
			}
		}
		const uint16_t busyRch = static_cast<uint16_t>(
			((state.displays[0].kms.powered_on ||
			  state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
			 state.displays[0].kms.active_rch_mask : 0u) |
			((state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
			 state.displays[1].kms.active_rch_mask : 0u));
		const uint16_t busyPairs = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
			busyRch | dijun_dpu_get_cross_crtc_active_mask(state.wbEngine.crtc2_id)));
		bool wbNeedRepick = false;
		for (uint32_t i = 0u; i < wbCount; i++) {
			const int32_t r = wbCommits[i].assigned_rch_id;
			if (r >= 0 && r < static_cast<int32_t>(DIJUN_RCH_COUNT) &&
			    ((busyPairs >> static_cast<uint32_t>(r)) & 1u) != 0u) {
				wbNeedRepick = true;
				break;
			}
		}
		if (wbNeedRepick) {
			for (uint32_t i = 0u; i < wbCount; i++)
				wbCommits[i].assigned_rch_id = -1;
		}
		int wrc = HDF_INVALID;
		if (wbCount > 0u && disp->wbOutputBufferSet) {
			bool veuHandled = false;
			/* P2-1A (P0-3): Single-input virtual 2D pass routes to ADE/VEU when
			 * DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN is active; any failure/missing dev
			 * gracefully falls back to CRTC-2 WB1 / GPU composition. */
			if (wbCount == 1u &&
			    wbCommits[0].fd >= 0 && disp->wbOutput.fd >= 0 &&
			    wbCommits[0].prebuilt_fb_id == 0u &&
			    dijun_veu_is_enabled(&state.displays[0].kms.veu_ctx)) {
				struct dijun_veu_job_result vres{};
				if (dijun_vdi_try_veu_2d_offload(&state.displays[0].kms,
					&wbCommits[0], &disp->wbOutput,
					disp->wbOutputModifier, &vres) == 0) {
					wrc = 0;
					out = -1;
					veuHandled = true;
				}
			}
			if (!veuHandled) {
				wrc = dijun_vdi_wb_commit_offline(&state.wbEngine, &state.displays[0].kms,
					wbCommits, wbCount, busyRch, &disp->wbOutput, disp->wbOutputModifier, &out);
			}
		}
		for (uint32_t i = 0; i < kMaxLayers; i++) {
			if (disp->layers[i].acquireFence >= 0) {
				dijun_vdi_close_owned_fence(disp->layers[i].acquireFence);
				disp->layers[i].acquireFence = -1;
			}
		}
		if (disp->clientAcquireFence >= 0) {
			dijun_vdi_close_owned_fence(disp->clientAcquireFence);
			disp->clientAcquireFence = -1;
		}
		if (disp->wbOutputAcquireFence >= 0) {
			dijun_vdi_close_owned_fence(disp->wbOutputAcquireFence);
			disp->wbOutputAcquireFence = -1;
		}
		if (wrc != 0)
			return HDF_FAIL;
		fence = out;
		if (out >= 0) {
			try {
				for (uint32_t i = 0; i < kMaxLayers; i++) {
					const VdiLayer &L = disp->layers[i];
					if (!L.active || !L.bufferSet)
						continue;
					int32_t rel = dijun_sys_dup_cloexec(out);
					if (rel >= 0) {
						disp->pendingReleaseLayers.push_back(L.layerId);
						disp->pendingReleaseFences.push_back(rel);
					}
				}
			} catch (...) {
				ClearPendingReleaseFences(*disp);
			}
		}
		return HDF_OK;
	}

	/* 外接 Type-C DP-1 未显式下电时，首帧有效 Commit 自动触发一次 modeset 点亮 */
	if (devId == 1 && disp->connected && !disp->explicitPowerOff && disp->kms.powered_on == 0) {
		bool hasFrame = disp->clientBufferSet;
		if (!hasFrame && (disp->preparedOverlay || disp->preparedMixed)) {
			for (uint32_t i = 0; i < kMaxLayers; i++) {
				const VdiLayer &L = disp->layers[i];
				if (L.active && IsHwcDirectResolved(L.resolvedCompType) &&
				    L.assignedPlane >= 0 &&
				    ((L.bufferSet && L.dupFd >= 0) || L.prebuiltFbId != 0u)) {
					hasFrame = true;
					break;
				}
			}
		}
		if (hasFrame) {
			vlog("dp-auto-power-on dev=1 on first commit");
			if (disp->kms.has_cmdlist_rch_pool) {
				const uint16_t otherMask = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
					((state.displays[0].kms.powered_on ||
					  state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
					 state.displays[0].kms.active_rch_mask : 0u) |
					state.wbEngine.active_rch_mask |
					dijun_dpu_get_cross_crtc_active_mask(disp->kms.crtc_id)));
				uint16_t fv = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~otherMask);
				uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherMask);
				const int32_t w = disp->kms.fb_width > 0 ? static_cast<int32_t>(disp->kms.fb_width) : 1920;
				const int32_t h = disp->kms.fb_height > 0 ? static_cast<int32_t>(disp->kms.fb_height) : 1080;
				disp->kms.last_client_rch_id = dijun_dpu_pick_rch_from_pool(
					0, 0, 0, w, h, w, h, &fv, &fg);
			}
			disp->kms.vblank_gate_cb = OnKmsVblankGate;
			disp->kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(devId));
			rc = dijun_vdi_power_on(&disp->kms);
			SyncVsyncKmsSnapshotLocked(state);
			if (rc != 0) {
				int err = disp->kms.fail_errno != 0 ? disp->kms.fail_errno :
					(rc < 0 ? -rc : EIO);
				vlog("dp-auto-power-on dev=1 failed rc=%d stage=%s errno=%d",
					rc, dijun_vdi_stage_name(disp->kms.fail_stage), err);
				for (uint32_t i = 0; i < kMaxLayers; i++) {
					if (disp->layers[i].acquireFence >= 0) {
						dijun_vdi_close_owned_fence(disp->layers[i].acquireFence);
						disp->layers[i].acquireFence = -1;
					}
				}
				if (disp->clientAcquireFence >= 0) {
					dijun_vdi_close_owned_fence(disp->clientAcquireFence);
					disp->clientAcquireFence = -1;
				}
				disp->preparedOverlay = false;
				disp->preparedMixed = false;
				fail_line("Commit", "dp-auto-power-on", err, HDF_FAIL);
				return HDF_FAIL;
			}
		}
	}

	/* BRI=0 熄屏 / DOZE_SUSPEND 态保护：清理 RS 晚到帧的 acquireFence 并平稳返回 HDF_OK，消除 -ENODEV 告警与 fd 泄漏 */
	if (disp->kms.powered_on == 0 && disp->kms.power_mode != DPU_POWER_MODE_DOZE) {
		for (uint32_t i = 0; i < kMaxLayers; i++) {
			if (disp->layers[i].acquireFence >= 0) {
				dijun_vdi_close_owned_fence(disp->layers[i].acquireFence);
				disp->layers[i].acquireFence = -1;
			}
		}
		if (disp->clientAcquireFence >= 0) {
			dijun_vdi_close_owned_fence(disp->clientAcquireFence);
			disp->clientAcquireFence = -1;
		}
		disp->preparedOverlay = false;
		disp->preparedMixed = false;
		disp->staleMixedHoldCount = 0ULL;
		fence = -1;
		if (cseq <= DIJUN_VDI_FRAME_LOG_BURST)
			judge_ok("commit", "dev=%u step=skip-power-off power_mode=%u", devId, disp->kms.power_mode);
		return HDF_OK;
	}

	if (disp->preparedMixed && disp->clientBufferSet &&
	    devId == 0u && !disp->isVirtualWb && disp->kms.frame_commit_count > 0u) {
		const bool clientFresh = (disp->clientBufferSeq != disp->lastCommittedClientSeq);
		bool resolvedSeqSame = (disp->preparedResolvedCount == disp->lastMixedResolvedCount &&
			disp->preparedResolvedCount == disp->preparedActiveCount);
		for (uint32_t i = 0; resolvedSeqSame && i < disp->preparedResolvedCount; i++) {
			if (disp->preparedResolvedIds[i] != disp->lastMixedResolvedIds[i] ||
			    disp->preparedResolvedTypes[i] != disp->lastMixedResolvedTypes[i])
				resolvedSeqSame = false;
		}
		const bool safeSteadyReuse = (!clientFresh &&
			disp->lastCommitMode == 3u &&
			disp->lastMixedDeviceCount == disp->mixedDeviceCount &&
			disp->lastMixedActiveCount == disp->preparedActiveCount &&
			disp->lastMixedClientTailSig == disp->preparedClientTailSig &&
			resolvedSeqSame);
		const bool wakeGateBypass = (disp->kms.wake_bl_gate_armed != 0u &&
			disp->kms.powered_on != 0 &&
			disp->kms.power_mode == DPU_POWER_MODE_ON);
		const bool holdCapReached = (disp->staleMixedHoldCount >= kMaxConsecStaleMixedHolds);
		if (!clientFresh && !safeSteadyReuse && !wakeGateBypass && !holdCapReached) {
			/* Preserve clientAcquireFence & layer acquireFences while holding the retained
			 * buffers so the bounded frame-3 release (or subsequent commit) never scans out
			 * with a stripped fence (-1); fences are still closed on replacement/clear/power-off. */
			disp->kms.frame_prepare_in_flight = 0u;
			disp->staleMixedHoldCount++;
			disp->staleMixedHoldTotal++;
			const bool notifyNow = (disp->staleMixedHoldCount == 1ULL);
			fence = -1;
			if (disp->staleMixedHoldTotal <= 16ULL ||
			    (disp->staleMixedHoldTotal % 100ULL) == 0ULL) {
				vlog("commit dev=%u step=stale-mixed-client-hold last_mode=%s cseq=%llu pLen=%u active=%u consec=%llu total=%llu",
					devId, CommitModeName(disp->lastCommitMode),
					static_cast<unsigned long long>(disp->clientBufferSeq),
					disp->mixedDeviceCount, disp->preparedActiveCount,
					static_cast<unsigned long long>(disp->staleMixedHoldCount),
					static_cast<unsigned long long>(disp->staleMixedHoldTotal));
				MirrorHiLog(DIJUN_HILOG_SLOT_COMP_MODE, 4, 100u,
					"stale-mixed-client-hold dev=%u last_mode=%s cseq=%llu pLen=%u active=%u consec=%llu total=%llu",
					devId, CommitModeName(disp->lastCommitMode),
					static_cast<unsigned long long>(disp->clientBufferSeq),
					disp->mixedDeviceCount, disp->preparedActiveCount,
					static_cast<unsigned long long>(disp->staleMixedHoldCount),
					static_cast<unsigned long long>(disp->staleMixedHoldTotal));
			}
			if (notifyNow) {
				guard.unlock();
				NotifyRefreshCallback(devId);
			}
			return HDF_OK;
		}
		if (!clientFresh && !safeSteadyReuse && holdCapReached && !wakeGateBypass) {
			requestRefreshAfterCommit = true;
			vlog("commit dev=%u step=stale-mixed-client-release last_mode=%s cseq=%llu pLen=%u active=%u consec=%llu total=%llu",
				devId, CommitModeName(disp->lastCommitMode),
				static_cast<unsigned long long>(disp->clientBufferSeq),
				disp->mixedDeviceCount, disp->preparedActiveCount,
				static_cast<unsigned long long>(disp->staleMixedHoldCount),
				static_cast<unsigned long long>(disp->staleMixedHoldTotal));
			MirrorHiLog(DIJUN_HILOG_SLOT_COMP_MODE, 4, 100u,
				"stale-mixed-client-release dev=%u last_mode=%s cseq=%llu pLen=%u active=%u consec=%llu total=%llu",
				devId, CommitModeName(disp->lastCommitMode),
				static_cast<unsigned long long>(disp->clientBufferSeq),
				disp->mixedDeviceCount, disp->preparedActiveCount,
				static_cast<unsigned long long>(disp->staleMixedHoldCount),
				static_cast<unsigned long long>(disp->staleMixedHoldTotal));
		}
	}

	if (disp->forceProtectedBlackOnly) {
		uint32_t blackFb = 0u;
		int blackRc = dijun_vdi_ensure_solid_color_fb(&disp->kms, 0u, 0xFF000000u, &blackFb);
		if (blackRc == 0 && blackFb != 0u) {
			struct dijun_vdi_layer_commit bc;
			std::memset(&bc, 0, sizeof(bc));
			const int32_t dstW = static_cast<int32_t>(disp->kms.fb_width);
			const int32_t dstH = static_cast<int32_t>(disp->kms.fb_height);
			int32_t sW = dstW <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
				dstW : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			int32_t sH = dstH <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
				dstH : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			if (sW != dstW || sH != dstH) {
				if (sW < 10)
					sW = 10;
				if (sH < 10)
					sH = 10;
			}
			int32_t bRch = -1;
			if (disp->kms.has_cmdlist_rch_pool) {
				const uint16_t otherMask = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
					((devId == 0u) ?
					 ((state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
					  state.displays[1].kms.active_rch_mask : 0u) :
					 ((state.displays[0].kms.powered_on ||
					   state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
					  state.displays[0].kms.active_rch_mask : 0u)) |
					state.wbEngine.active_rch_mask |
					dijun_dpu_get_cross_crtc_active_mask(disp->kms.crtc_id)));
				uint16_t fv = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~otherMask);
				uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherMask);
				bRch = dijun_dpu_pick_rch_from_pool_ex(
					(sW != dstW || sH != dstH) ? 1 : 0, 0, 0, sW, sH, dstW, dstH, &fv, &fg, 0u);
			}
			bc.plane_index = 0u;
			bc.fd = -1;
			bc.acquire_fence_fd = -1;
			bc.prebuilt_fb_id = blackFb;
			bc.is_protected = 0u;
			bc.width = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			bc.height = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			bc.stride = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM * 4u);
			bc.format = 20;
			bc.modifier = 0ULL;
			bc.src_w = sW;
			bc.src_h = sH;
			bc.dst_w = dstW;
			bc.dst_h = dstH;
			bc.zpos = 0u;
			bc.alpha = 65535u;
			bc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
			bc.rotation = DRM_MODE_ROTATE_0;
			bc.assigned_rch_id = bRch;
			int32_t outRelease = -1;
			blackRc = dijun_vdi_commit_layers_fences(&disp->kms, &bc, 1u, &out, &outRelease);
			disp->kms.frame_prepare_in_flight = 0u;
			if (blackRc == 0) {
				fence = out;
				const int32_t relSrc = (disp->kms.crtc_release_fence_prop != 0u) ?
					outRelease : out;
				if (relSrc >= 0) {
					try {
						for (uint32_t i = 0; i < kMaxLayers; i++) {
							const VdiLayer &L = disp->layers[i];
							if (!L.active || !L.bufferSet)
								continue;
							int32_t rel = dijun_sys_dup_cloexec(relSrc);
							if (rel >= 0) {
								disp->pendingReleaseLayers.push_back(L.layerId);
								disp->pendingReleaseFences.push_back(rel);
							}
						}
					} catch (...) {
						ClearPendingReleaseFences(*disp);
					}
				}
				if (outRelease >= 0 && outRelease != out)
					dijun_vdi_close_owned_fence(outRelease);
			}
		}
		for (uint32_t i = 0; i < kMaxLayers; i++) {
			if (disp->layers[i].acquireFence >= 0) {
				dijun_vdi_close_owned_fence(disp->layers[i].acquireFence);
				disp->layers[i].acquireFence = -1;
			}
		}
		if (disp->clientAcquireFence >= 0) {
			dijun_vdi_close_owned_fence(disp->clientAcquireFence);
			disp->clientAcquireFence = -1;
		}
		return (blackRc == 0 && blackFb != 0u) ? HDF_OK : HDF_FAIL;
	}

	if (disp->preparedOverlay || (disp->preparedMixed && disp->clientBufferSet)) {
		struct dijun_vdi_layer_commit commits[DIJUN_VDI_MAX_PLANES];
		VdiLayer *committed[DIJUN_VDI_MAX_PLANES] = {};
		uint32_t count = 0;
		bool usedClientPlane = false;

		std::memset(commits, 0, sizeof(commits));
		for (uint32_t i = 0; i < kMaxLayers && count < DIJUN_VDI_MAX_PLANES; i++) {
			VdiLayer &L = disp->layers[i];
			if (!L.active || !IsHwcDirectResolved(L.resolvedCompType) || L.assignedPlane < 0)
				continue;
			if (L.prebuiltFbId == 0u && (!L.bufferSet || L.dupFd < 0))
				continue;
			committed[count++] = &L;
		}
		for (uint32_t i = 1; i < count; i++) {
			VdiLayer *key = committed[i];
			int j = static_cast<int>(i) - 1;
			while (j >= 0 && committed[j]->assignedZpos > key->assignedZpos) {
				committed[j + 1] = committed[j];
				j--;
			}
			committed[j + 1] = key;
		}
		for (uint32_t i = 0; i < count; i++) {
			VdiLayer &L = *committed[i];
			struct dijun_vdi_layer_commit &c = commits[i];
			c.plane_index = static_cast<uint32_t>(L.assignedPlane);
			c.layer_id = L.layerId;
			c.zpos = L.assignedZpos;
			c.alpha = L.alpha;
			c.blend_mode = ResolveLayerDrmBlend(L.blendType,
				L.prebuiltFbId != 0u ? 20 : L.format, L.alpha,
				L.prebuiltFbId == 0u && L.dmtaIgnoreAlpha != 0u);
			c.assigned_rch_id = L.assignedRchId;
			c.color_space = L.colorSpace;
			c.is_hdr_layer = L.isHdrLayer;
			c.hdr_headroom = L.hdrHeadroom;
			if (L.prebuiltFbId != 0u) {
				const int32_t dstW = L.dstRect.w > 0 ? L.dstRect.w :
					static_cast<int32_t>(disp->kms.fb_width);
				const int32_t dstH = L.dstRect.h > 0 ? L.dstRect.h :
					static_cast<int32_t>(disp->kms.fb_height);
				int32_t sW = dstW <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
					dstW : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				int32_t sH = dstH <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
					dstH : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				if (sW != dstW || sH != dstH) {
					if (sW < 10)
						sW = 10;
					if (sH < 10)
						sH = 10;
				}
				c.fd = -1;
				c.acquire_fence_fd = -1;
				c.prebuilt_fb_id = L.prebuiltFbId;
				c.width = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				c.height = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				c.stride = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM * 4u);
				c.format = 20; /* BGRA_8888 -> DRM_FORMAT_ARGB8888 */
				c.modifier = 0ULL;
				c.src_x = 0;
				c.src_y = 0;
				c.src_w = sW;
				c.src_h = sH;
				c.dst_x = L.dstRect.x;
				c.dst_y = L.dstRect.y;
				c.dst_w = dstW;
				c.dst_h = dstH;
				c.rotation = DRM_MODE_ROTATE_0;
			} else {
				const IRect effSrc = ResolveEffectiveLayerSrcRect(L);
				c.fd = L.dupFd;
				c.acquire_fence_fd = L.acquireFence;
				c.prebuilt_fb_id = 0u;
				c.width = L.width;
				c.height = L.height;
				c.stride = L.stride;
				c.format = L.format;
				c.modifier = L.modifier;
				c.slice_h = L.dmtaSliceH;
				c.buffer_size = L.bufferSize;
				c.has_dmta_tail = L.hasDmtaTail;
				c.dmabuf_sync_skip = L.dmabufSyncSkip;
				c.dmabuf_cpu_write = L.dmabufCpuWrite;
				c.is_protected = (L.prebuiltFbId == 0u && L.isProtected != 0u) ? 1u : 0u;
				c.src_x = effSrc.x;
				c.src_y = effSrc.y;
				c.src_w = effSrc.w;
				c.src_h = effSrc.h;
				c.dst_x = L.dstRect.x;
				c.dst_y = L.dstRect.y;
				c.dst_w = L.dstRect.w > 0 ? L.dstRect.w : L.width;
				c.dst_h = L.dstRect.h > 0 ? L.dstRect.h : L.height;
				c.rotation = TransformToDrm(L.transform);
			}
		}
		uint32_t hwLayerCount = count;
		if (disp->preparedMixed && disp->clientBufferSet && count > 0u &&
		    count < DIJUN_VDI_MAX_PLANES && count < disp->kms.hw_plane_count) {
			uint32_t clientPlaneIdx = count;
			bool planeUsedByHw[DIJUN_VDI_MAX_PLANES] = {false};
			for (uint32_t pi = 0; pi < count; pi++) {
				if (commits[pi].plane_index < DIJUN_VDI_MAX_PLANES)
					planeUsedByHw[commits[pi].plane_index] = true;
			}
			if (clientPlaneIdx >= disp->kms.hw_plane_count || planeUsedByHw[clientPlaneIdx]) {
				clientPlaneIdx = DIJUN_VDI_MAX_PLANES;
				for (uint32_t pi = 0; pi < disp->kms.hw_plane_count && pi < DIJUN_VDI_MAX_PLANES; pi++) {
					if (!planeUsedByHw[pi]) {
						clientPlaneIdx = pi;
						break;
					}
				}
			}
			if (clientPlaneIdx < disp->kms.hw_plane_count) {
			const uint32_t cDrmFmt = dijun_vdi_pixel_format_to_drm(disp->client.format, nullptr);
			if (disp->clientModifier != 0ULL &&
			    (cDrmFmt == 0u || !dijun_dpu_is_mod_supported_618(cDrmFmt, disp->clientModifier))) {
				vlog("Commit dev=%u reject unsupported mixed client modifier=0x%llx fmt=%d",
					devId, static_cast<unsigned long long>(disp->clientModifier),
					disp->client.format);
				for (uint32_t fi = 0; fi < kMaxLayers; fi++) {
					if (disp->layers[fi].acquireFence >= 0) {
						dijun_vdi_close_owned_fence(disp->layers[fi].acquireFence);
						disp->layers[fi].acquireFence = -1;
					}
				}
				if (disp->clientAcquireFence >= 0) {
					dijun_vdi_close_owned_fence(disp->clientAcquireFence);
					disp->clientAcquireFence = -1;
				}
				disp->preparedOverlay = false;
				disp->preparedMixed = false;
				disp->kms.frame_prepare_in_flight = 0u;
				fail_line("Commit", "unsupported-mixed-client-mod", EINVAL, HDF_FAIL);
				return HDF_FAIL;
			}
			const uint64_t effClientMod = disp->clientModifier;
			struct dijun_vdi_layer_commit &mc = commits[count];
			mc.plane_index = clientPlaneIdx;
			mc.layer_id = 0u;
			mc.fd = disp->client.fd;
			mc.acquire_fence_fd = disp->clientAcquireFence;
			mc.prebuilt_fb_id = 0u;
			mc.width = disp->client.width;
			mc.height = disp->client.height;
			mc.stride = disp->client.stride;
			mc.format = disp->client.format;
			mc.modifier = effClientMod;
			mc.buffer_size = disp->clientBufferSize;
			mc.has_dmta_tail = disp->clientHasDmtaTail;
			mc.dmabuf_sync_skip = disp->clientDmabufSyncSkip;
			mc.dmabuf_cpu_write = disp->clientDmabufCpuWrite;
			mc.src_x = 0;
			mc.src_y = 0;
			mc.src_w = disp->client.width;
			mc.src_h = disp->client.height;
			mc.dst_x = 0;
			mc.dst_y = 0;
			mc.dst_w = static_cast<int32_t>(disp->kms.fb_width);
			mc.dst_h = static_cast<int32_t>(disp->kms.fb_height);
			mc.zpos = count;
			mc.alpha = 65535u;
			mc.blend_mode = DRM_MODE_BLEND_PREMULTI;
			mc.rotation = DRM_MODE_ROTATE_0;
			mc.assigned_rch_id = disp->mixedClientRchId;
			hwLayerCount = count + 1u;
			usedClientPlane = true;
			}
		}
		if (hwLayerCount > 0u) {
			const uint64_t commitNowNs = dijun_sys_now_ns();
			bool hasYuvVideoInCommit = false;
			for (uint32_t i = 0; i < hwLayerCount; i++) {
				int isYuvChk = 0;
				(void)dijun_vdi_pixel_format_to_drm(commits[i].format, &isYuvChk);
				if (isYuvChk != 0) {
					hasYuvVideoInCommit = true;
					break;
				}
			}
			if (devId == 0u) {
				disp->kms.ltpo_last_frame_ns = commitNowNs;
				if (hasYuvVideoInCommit)
					dijun_vdi_ltpo_observe_video_frame(&disp->kms, commitNowNs);
				SignalLtpoFrameActivity(state);
			}

			if (disp->kms.has_cmdlist_rch_pool) {
				const uint16_t otherBusy = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
					((devId == 0u) ?
					 ((state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
					  state.displays[1].kms.active_rch_mask : 0u) :
					 ((state.displays[0].kms.powered_on ||
					   state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
					  state.displays[0].kms.active_rch_mask : 0u)) |
					state.wbEngine.active_rch_mask |
					dijun_dpu_get_cross_crtc_active_mask(disp->kms.crtc_id)));
				uint16_t curMask = 0u;
				bool needRepick = false;
				for (uint32_t i = 0; i < hwLayerCount; i++) {
					int32_t r = commits[i].assigned_rch_id;
					if (r < 0 || r >= static_cast<int32_t>(DIJUN_RCH_COUNT) ||
					    ((otherBusy | curMask) & (1u << static_cast<uint32_t>(r))) != 0u) {
						needRepick = true;
						break;
					}
					curMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(r));
				}
				if (needRepick) {
					uint16_t fv = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~otherBusy);
					uint16_t fg = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherBusy);
					uint16_t selfUsed = 0u;
					for (uint32_t i = 0; i < hwLayerCount; i++)
						commits[i].assigned_rch_id = -2;
					for (uint32_t i = 0; i < hwLayerCount; i++) {
						int isYuv = 0;
						(void)dijun_vdi_pixel_format_to_drm(commits[i].format, &isYuv);
						int rot90 = ((commits[i].rotation &
							(DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
						int32_t sinW = rot90 ? commits[i].src_h : commits[i].src_w;
						int32_t sinH = rot90 ? commits[i].src_w : commits[i].src_h;
						if (rot90 && (sinW > 1500 || sinH > 1500)) {
							int32_t r = dijun_dpu_pick_rch_from_pool_ex(
								1, isYuv, 1, sinW, sinH,
								commits[i].dst_w, commits[i].dst_h, &fv, &fg,
								(otherBusy != 0u) ? selfUsed : 0u);
							commits[i].assigned_rch_id = r;
							if (r >= 0)
								selfUsed |= static_cast<uint16_t>(1u << static_cast<uint32_t>(r));
						}
					}
					for (uint32_t i = 0; i < hwLayerCount; i++) {
						if (commits[i].assigned_rch_id != -2)
							continue;
						int isYuv = 0;
						(void)dijun_vdi_pixel_format_to_drm(commits[i].format, &isYuv);
						if (!isYuv)
							continue;
						int rot90 = ((commits[i].rotation &
							(DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
						int32_t sinW = rot90 ? commits[i].src_h : commits[i].src_w;
						int32_t sinH = rot90 ? commits[i].src_w : commits[i].src_h;
						int32_t r = dijun_dpu_pick_rch_from_pool_ex(
							1, 1, rot90, sinW, sinH,
							commits[i].dst_w, commits[i].dst_h, &fv, &fg,
							(otherBusy != 0u) ? selfUsed : 0u);
						commits[i].assigned_rch_id = r;
						if (r >= 0)
							selfUsed |= static_cast<uint16_t>(1u << static_cast<uint32_t>(r));
					}
					for (uint32_t i = 0; i < hwLayerCount; i++) {
						if (commits[i].assigned_rch_id != -2)
							continue;
						int rot90 = ((commits[i].rotation &
							(DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
						int32_t sinW = rot90 ? commits[i].src_h : commits[i].src_w;
						int32_t sinH = rot90 ? commits[i].src_w : commits[i].src_h;
						int needVid = rot90 || sinW != commits[i].dst_w ||
							sinH != commits[i].dst_h || commits[i].is_hdr_layer ||
							commits[i].hdr_headroom > 1.01f;
						if (needVid) {
							int32_t r = dijun_dpu_pick_rch_from_pool_ex(
								1, 0, rot90, sinW, sinH,
								commits[i].dst_w, commits[i].dst_h, &fv, &fg,
								(otherBusy != 0u) ? selfUsed : 0u);
							commits[i].assigned_rch_id = r;
							if (r >= 0)
								selfUsed |= static_cast<uint16_t>(1u << static_cast<uint32_t>(r));
						}
					}
					int peakHdrGuard = (disp->kms.peak_hdr_hw_enabled || disp->kms.hdr_meta_active ||
						disp->kms.spatial_dap_vision_active || disp->kms.hdr_vivid_active) ? 1 : 0;
					for (uint32_t i = 0; i < hwLayerCount; i++) {
						if (commits[i].assigned_rch_id == -2) {
							/* Multi-CRTC guard: only borrow Video RCH for RGB Peak HDR when no
							 * concurrent CRTC is active so scarce Video RCHs & SRAM pairs are not starved. */
							int borrowVid = (peakHdrGuard && otherBusy == 0u && fv != 0u) ? 1 : 0;
							int32_t r = dijun_dpu_pick_rch_from_pool_ex(
								borrowVid, 0, 0, commits[i].src_w, commits[i].src_h,
								commits[i].dst_w, commits[i].dst_h, &fv, &fg,
								(otherBusy != 0u) ? selfUsed : 0u);
							commits[i].assigned_rch_id = r;
							if (r >= 0)
								selfUsed |= static_cast<uint16_t>(1u << static_cast<uint32_t>(r));
						}
					}
				}
				/* P0-3 (R3): Never pass exhausted (-1), out-of-range, colliding, or duplicate
				 * RCH assignments into dijun_vdi_commit_layers_fences. Fail safely and let
				 * RenderService re-prepare client composition on the next frame. */
				bool rchValid = true;
				uint16_t finalMask = 0u;
				for (uint32_t i = 0; i < hwLayerCount; i++) {
					int32_t r = commits[i].assigned_rch_id;
					if (r < 0 || r >= static_cast<int32_t>(DIJUN_RCH_COUNT) ||
					    ((otherBusy | finalMask) & (1u << static_cast<uint32_t>(r))) != 0u) {
						rchValid = false;
						break;
					}
					finalMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(r));
				}
				if (!rchValid) {
					for (uint32_t i = 0; i < count; i++) {
						if (committed[i]->acquireFence >= 0) {
							dijun_vdi_close_owned_fence(committed[i]->acquireFence);
							committed[i]->acquireFence = -1;
						}
					}
					if (usedClientPlane && disp->clientAcquireFence >= 0) {
						dijun_vdi_close_owned_fence(disp->clientAcquireFence);
						disp->clientAcquireFence = -1;
					}
					disp->preparedOverlay = false;
					disp->preparedMixed = false;
					disp->kms.frame_prepare_in_flight = 0u;
					fail_line("Commit", "overlay-rch-exhausted", EBUSY, HDF_FAIL);
					judge_line("commit", HDF_FAIL, EBUSY,
						"step=overlay-rch-exhausted dev=%u count=%u other_busy=0x%x",
						devId, hwLayerCount, static_cast<unsigned>(otherBusy));
					return HDF_FAIL;
				}
			}
			/* R4P10 P1-08 / P2-08: Explicit per-frame cleartext video RPU -> HW 3DLUT boundary.
			 * Planes with valid cleartext Profile 8.1/8.4 RPU stage a fresh 31,216 B LUT;
			 * planes without valid RPU MUST clear any previous frame's LUT (honest degradation). */
			if (devId == 0u && !disp->isVirtualWb) {
				bool planeHasRpu[DIJUN_VDI_MAX_PLANES] = {false};
				for (uint32_t i = 0; i < count; i++) {
					VdiLayer &L = *committed[i];
					const uint32_t pidx = commits[i].plane_index;
					if (pidx >= DIJUN_VDI_MAX_PLANES)
						continue;
					if (L.hasDynHdrRpuMeta != 0u && !L.requiresCb1GpuReshape) {
						enum dijun_dyn_hdr_route dyn_hdrRoute = DIJUN_DYN_HDR_ROUTE_NONE;
						struct dijun_cb1_cmv4_ext_meta autoCmv4{};
						const struct dijun_cb1_cmv4_ext_meta *cmv4Ptr = nullptr;
						if (L.hasCb1Cmv4Meta != 0u) {
							cmv4Ptr = &L.cb1Cmv4Meta;
						} else if (dijun_cb1_bridge_is_enabled(&disp->kms.cb1_bridge)) {
							autoCmv4.has_l8 = 1u;
							autoCmv4.l8_trim_slope = 0;
							autoCmv4.l8_trim_offset = 0;
							autoCmv4.l8_trim_power = 0;
							if (disp->kms.truetone_sample_valid != 0u) {
								autoCmv4.has_l9 = 1u;
								autoCmv4.l9_primary_index =
									(L.colorSpace == 4) ? 0u :
									((L.colorSpace == 2 || L.colorSpace == 3) ? 1u : 2u);
							}
							autoCmv4.has_l10 = 1u;
							autoCmv4.l10_min_pq = L.dyn_hdrRpuMeta.l1_min_pq;
							autoCmv4.l10_max_pq = L.dyn_hdrRpuMeta.l1_max_pq;
							cmv4Ptr = &autoCmv4;
						}
						if (dijun_vdi_apply_dyn_hdr_3dlut_ex(&disp->kms, pidx,
							&L.dyn_hdrRpuMeta, cmv4Ptr,
							disp->kms.xring_frame_no,
							static_cast<int64_t>(dijun_sys_now_ns() / 1000ull),
							&dyn_hdrRoute, nullptr) == 0 &&
						    dyn_hdrRoute == DIJUN_DYN_HDR_ROUTE_HW_3DLUT) {
							planeHasRpu[pidx] = true;
						} else {
							dijun_vdi_clear_plane_lut3d(&disp->kms, pidx);
						}
					} else if (commits[i].is_protected == 0u &&
					           commits[i].is_hdr_layer != 0 &&
					           dijun_hist_sdr2hdr_is_adaptive_hdr_enabled(&disp->kms.hist_sdr2hdr)) {
						const uint8_t ahdrType = disp->kms.spatial_dap_vision_active ?
							DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR : DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG;
						if (dijun_vdi_stage_prepq_adaptive_hdr_for_layer(&disp->kms,
							&commits[i], nullptr, ahdrType) == 1)
							planeHasRpu[pidx] = true;
						else
							dijun_vdi_clear_plane_lut3d(&disp->kms, pidx);
					} else {
						dijun_vdi_clear_plane_lut3d(&disp->kms, pidx);
					}
				}
				for (uint32_t pi = 0u; pi < disp->kms.hw_plane_count && pi < DIJUN_VDI_MAX_PLANES; pi++) {
					if (!planeHasRpu[pi] && disp->kms.hw_planes[pi].staged_lut3d_active != 0u)
						dijun_vdi_clear_plane_lut3d(&disp->kms, pi);
				}
			}
			const uint32_t prevHwMode = disp->kms.hw_mode;
			const uint32_t prevSelMode = disp->kms.selected_mode;
			const uint32_t prevExec = disp->kms.modeset_exec_count;
			const uint8_t prevDef = disp->kms.deferred_modeset_pending;
			const uint32_t prevDefId = disp->kms.deferred_mode_id;
			const int prevHasPending = disp->kms.has_pending_mode;
			const uint32_t prevPendingId = disp->kms.pending_mode_id;
			int32_t outRelease = -1;
			rc = dijun_vdi_commit_layers_fences(&disp->kms, commits, hwLayerCount, &out, &outRelease);
			disp->kms.frame_prepare_in_flight = 0u;
			if (disp->kms.hw_mode != prevHwMode ||
			    disp->kms.selected_mode != prevSelMode ||
			    disp->kms.modeset_exec_count != prevExec ||
			    disp->kms.deferred_modeset_pending != prevDef ||
			    disp->kms.deferred_mode_id != prevDefId ||
			    disp->kms.has_pending_mode != prevHasPending ||
			    disp->kms.pending_mode_id != prevPendingId)
				NotifyModesetAppliedLocked(state, devId);
			int32_t mirrorSrcIdx = -1;
			int32_t mirrorAcquireFence = -1;
			if (rc == 0 && devId == 0u && !disp->kms.pre_on_active && !disp->kms.aod_active &&
			    state.displays[1].hwConnected &&
			    !state.displays[1].connected && !state.displays[1].explicitPowerOff) {
				mirrorSrcIdx = PickDpMirrorLayerIndex(commits, count, hwLayerCount,
					usedClientPlane);
				if (mirrorSrcIdx >= 0 && commits[mirrorSrcIdx].acquire_fence_fd >= 0) {
					mirrorAcquireFence = dijun_sys_dup_cloexec(
						commits[mirrorSrcIdx].acquire_fence_fd);
					if (mirrorAcquireFence < 0)
						mirrorAcquireFence = -1;
				}
			}
			for (uint32_t i = 0; i < count; i++) {
				if (committed[i]->acquireFence >= 0) {
					dijun_vdi_close_owned_fence(committed[i]->acquireFence);
					committed[i]->acquireFence = -1;
				}
			}
			if (usedClientPlane && disp->clientAcquireFence >= 0) {
				dijun_vdi_close_owned_fence(disp->clientAcquireFence);
				disp->clientAcquireFence = -1;
			}
			if (rc != 0) {
				if (mirrorAcquireFence >= 0) {
					dijun_vdi_close_owned_fence(mirrorAcquireFence);
					mirrorAcquireFence = -1;
				}
				if (out >= 0) {
					dijun_vdi_close_owned_fence(out);
					out = -1;
				}
				if (outRelease >= 0) {
					dijun_vdi_close_owned_fence(outRelease);
					outRelease = -1;
				}
				int err = disp->kms.fail_errno != 0 ? disp->kms.fail_errno :
					(rc < 0 ? -rc : EIO);
				if (devId == 1u && count > 0u) {
					dijun_vdi_dp_log_diag_snapshot(&disp->kms, CurrentDpMirrorMode(),
						commits[0].assigned_rch_id,
						commits[0].src_x, commits[0].src_y,
						commits[0].src_w, commits[0].src_h,
						commits[0].dst_x, commits[0].dst_y,
						commits[0].dst_w, commits[0].dst_h,
						commits[0].modifier,
						(commits[0].src_w != commits[0].dst_w ||
						 commits[0].src_h != commits[0].dst_h) ? 1 : 0,
						rc, disp->kms.frame_commit_count,
						disp->dpMirrorErrCount + 1u, 1);
				}
				if (devId == 0u && ShouldArmPostpqFlushLocked(disp->kms))
					SignalLtpoFrameActivity(state, 64u);
				fail_line("Commit", "commit-layers", err, HDF_FAIL);
				judge_line("commit", HDF_FAIL, err,
					"step=commit-layers dev=%u stage=%s rc_internal=%d count=%u",
					devId, dijun_vdi_stage_name(disp->kms.fail_stage), rc, hwLayerCount);
				return HDF_FAIL;
			}
			if (devId == 0u) {
				for (uint32_t i = 0; i < count; i++) {
					if (committed[i]->blendType == BLEND_SRCOVER &&
					    commits[i].blend_mode == DRM_MODE_BLEND_PREMULTI)
						disp->kms.blend_srcover_premulti_cnt++;
					if (committed[i]->prebuiltFbId == 0u &&
					    committed[i]->dmtaIgnoreAlpha != 0u &&
					    commits[i].blend_mode == DRM_MODE_BLEND_PIXEL_NONE)
						disp->kms.dmta_ignore_alpha_cnt++;
				}
				dijun_vdi_maybe_export_gamut_status(&disp->kms,
					dijun_vdi_read_rgb_gamut_match_guard(
						g_rgbGamutGuardOverride.load(std::memory_order_relaxed)),
					0);
				(void)dijun_vdi_flush_wake_backlight_if_ready(&disp->kms, 1);
				SyncBacklightAsyncPolicyLocked(state);
				MaybeSyncDpModeSwitchLocked(state);
				if (disp->kms.wake_bl_gate_armed)
					SignalLtpoFrameActivity(state, disp->kms.pre_on_active ? 55u : 125u);
			} else if (devId == 1u) {
				dijun_vdi_dp_log_diag_snapshot(&disp->kms, CurrentDpMirrorMode(),
					commits[0].assigned_rch_id,
					commits[0].src_x, commits[0].src_y,
					commits[0].src_w, commits[0].src_h,
					commits[0].dst_x, commits[0].dst_y,
					commits[0].dst_w, commits[0].dst_h,
					commits[0].modifier,
					(commits[0].src_w != commits[0].dst_w ||
					 commits[0].src_h != commits[0].dst_h) ? 1 : 0,
					0, disp->kms.frame_commit_count, disp->dpMirrorErrCount, 0);
			}
			/* DP-1 镜像模式自动克隆主屏合成画面至 CRTC-1 (mixer_type=2，带完整 PrePQ/Letterbox/fence) */
			if (mirrorSrcIdx >= 0) {
				CommitDpMirrorLocked(state, *disp, commits[mirrorSrcIdx],
					mirrorAcquireFence);
			} else if (mirrorAcquireFence >= 0) {
				dijun_vdi_close_owned_fence(mirrorAcquireFence);
			}
			fence = out;
			{
				const int32_t relSrc = (disp->kms.crtc_release_fence_prop != 0u) ?
					outRelease : out;
				if (relSrc >= 0) {
					try {
						if (usedClientPlane) {
							for (uint32_t i = 0; i < kMaxLayers; i++) {
								const VdiLayer &L = disp->layers[i];
								if (!L.active || !L.bufferSet)
									continue;
								int32_t rel = dijun_sys_dup_cloexec(relSrc);
								if (rel >= 0) {
									disp->pendingReleaseLayers.push_back(L.layerId);
									disp->pendingReleaseFences.push_back(rel);
								}
							}
						} else {
							for (uint32_t i = 0; i < count; i++) {
								if (!committed[i]->bufferSet)
									continue;
								int32_t rel = dijun_sys_dup_cloexec(relSrc);
								if (rel >= 0) {
									disp->pendingReleaseLayers.push_back(committed[i]->layerId);
									disp->pendingReleaseFences.push_back(rel);
								}
							}
						}
					} catch (...) {
						ClearPendingReleaseFences(*disp);
					}
				}
			}
			const int32_t loggedRel = outRelease;
			if (outRelease >= 0) {
				dijun_vdi_close_owned_fence(outRelease);
				outRelease = -1;
			}
			if (disp->kms.frame_commit_count <= DIJUN_VDI_FRAME_LOG_BURST ||
			    (disp->kms.frame_commit_count % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
				judge_ok("commit", "dev=%u mode=%s count=%u fence=%d rel_fence=%d frames=%u modesets=%u coalesced=%u",
					devId, usedClientPlane ? "mixed" : "overlay",
					hwLayerCount, out, loggedRel, disp->kms.frame_commit_count,
					disp->kms.modeset_exec_count, disp->kms.modeset_coalesced_count);
			}
			{
				const uint8_t newMode = usedClientPlane ? 3u : 2u;
				if (devId == 0u && newMode != disp->lastCommitMode) {
					MirrorHiLog(DIJUN_HILOG_SLOT_COMP_MODE, 4, 200u,
						"comp-mode dev=%u %s->%s count=%u pLen=%u cfresh=%d",
						devId, CommitModeName(disp->lastCommitMode),
						CommitModeName(newMode), hwLayerCount,
						disp->mixedDeviceCount,
						(disp->clientBufferSeq != disp->lastCommittedClientSeq) ? 1 : 0);
				}
				disp->lastCommitMode = newMode;
				disp->staleMixedHoldCount = 0ULL;
				if (usedClientPlane) {
					disp->lastCommittedClientSeq = disp->clientBufferSeq;
					disp->lastMixedDeviceCount = disp->mixedDeviceCount;
					disp->lastMixedActiveCount = disp->preparedActiveCount;
					disp->lastMixedClientTailSig = disp->preparedClientTailSig;
					disp->lastMixedResolvedCount = disp->preparedResolvedCount;
					if (disp->preparedResolvedCount > 0u) {
						std::memcpy(disp->lastMixedResolvedIds,
							disp->preparedResolvedIds,
							disp->preparedResolvedCount * sizeof(uint32_t));
						std::memcpy(disp->lastMixedResolvedTypes,
							disp->preparedResolvedTypes,
							disp->preparedResolvedCount * sizeof(int32_t));
					}
				} else {
					disp->lastMixedResolvedCount = 0u;
				}
			}
			disp->lastPrepareHadZeroLayers = false;
			if (requestRefreshAfterCommit) {
				guard.unlock();
				NotifyRefreshCallback(devId);
			}
			return HDF_OK;
		}
	}

	/* R3.3-C (Issue 3C): Hold last valid scanned-out frame across transient zero-layer frames
	 * (e.g., totemweather MapRender EGL/Vulkan surface teardown/rebuild when PrepareDisplayLayers
	 * observed activeCount == 0 and set needFlushFb = false). Avoids committing a stale/blank
	 * client buffer while preserving explicit power-off (handled above) and fresh client submits. */
	if (devId == 0u && !disp->isVirtualWb && disp->lastPrepareHadZeroLayers &&
	    disp->kms.frame_commit_count > 0u) {
		if (disp->clientAcquireFence >= 0) {
			dijun_vdi_close_owned_fence(disp->clientAcquireFence);
			disp->clientAcquireFence = -1;
		}
		disp->lastPrepareHadZeroLayers = false;
		disp->kms.frame_prepare_in_flight = 0u;
		disp->transientEmptyHoldCount++;
		fence = -1;
		if (disp->transientEmptyHoldCount <= 16ULL ||
		    (disp->transientEmptyHoldCount % 100ULL) == 0ULL) {
			judge_ok("commit", "dev=%u step=transient-empty-hold frames=%u holds=%llu",
				devId, disp->kms.frame_commit_count,
				static_cast<unsigned long long>(disp->transientEmptyHoldCount));
		}
		return HDF_OK;
	}

	if (!disp->clientBufferSet) {
		if (cseq <= DIJUN_VDI_FRAME_LOG_BURST)
			judge_ok("commit", "dev=%u step=no-client-buffer note=keep-handoff-frame", devId);
		return HDF_OK;
	}
	if (devId == 0u) {
		const uint64_t commitNowNs = dijun_sys_now_ns();
		disp->kms.ltpo_last_frame_ns = commitNowNs;
		bool hasActiveYuv = false;
		for (uint32_t i = 0; i < kMaxLayers; i++) {
			const VdiLayer &L = disp->layers[i];
			if (!L.active || !L.bufferSet)
				continue;
			int isYuv = 0;
			(void)dijun_vdi_pixel_format_to_drm(L.format, &isYuv);
			if (isYuv != 0) {
				hasActiveYuv = true;
				break;
			}
		}
		if (hasActiveYuv)
			dijun_vdi_ltpo_observe_video_frame(&disp->kms, commitNowNs);
		SignalLtpoFrameActivity(state);
	}
	int32_t outRelease = -1;
	{
		const uint32_t prevHwMode = disp->kms.hw_mode;
		const uint32_t prevSelMode = disp->kms.selected_mode;
		const uint32_t prevExec = disp->kms.modeset_exec_count;
		const uint8_t prevDef = disp->kms.deferred_modeset_pending;
		const uint32_t prevDefId = disp->kms.deferred_mode_id;
		const int prevHasPending = disp->kms.has_pending_mode;
		const uint32_t prevPendingId = disp->kms.pending_mode_id;
		const uint32_t clientDrmFmt = dijun_vdi_pixel_format_to_drm(disp->client.format, nullptr);
		if (disp->clientModifier != 0ULL &&
		    (clientDrmFmt == 0u || !dijun_dpu_is_mod_supported_618(clientDrmFmt, disp->clientModifier))) {
			vlog("Commit dev=%u reject unsupported client modifier=0x%llx fmt=%d",
				devId, static_cast<unsigned long long>(disp->clientModifier),
				disp->client.format);
			if (disp->clientAcquireFence >= 0) {
				dijun_vdi_close_owned_fence(disp->clientAcquireFence);
				disp->clientAcquireFence = -1;
			}
			disp->preparedOverlay = false;
			disp->preparedMixed = false;
			disp->kms.frame_prepare_in_flight = 0u;
			fail_line("Commit", "unsupported-client-mod", EINVAL, HDF_FAIL);
			return HDF_FAIL;
		}
		const uint64_t effClientMod = disp->clientModifier;
		int32_t clientRch = -1;
		if (disp->kms.has_cmdlist_rch_pool) {
			const uint16_t otherMask = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(((devId == 0u) ?
				((state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
				 state.displays[1].kms.active_rch_mask : 0u) :
				((state.displays[0].kms.powered_on ||
				  state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
				 state.displays[0].kms.active_rch_mask : 0u)) |
				state.wbEngine.active_rch_mask |
				dijun_dpu_get_cross_crtc_active_mask(disp->kms.crtc_id)));
			uint16_t freeVid = DIJUN_DPU_VIDEO_RCH_MASK & ~otherMask;
			uint16_t freeGfx = DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherMask;
			const bool needScale = (static_cast<uint32_t>(disp->client.width) != disp->kms.fb_width) ||
				(static_cast<uint32_t>(disp->client.height) != disp->kms.fb_height);
			int32_t pickSrcW = disp->client.width;
			int32_t pickSrcH = disp->client.height;
			int32_t pickDstW = static_cast<int32_t>(disp->kms.fb_width);
			int32_t pickDstH = static_cast<int32_t>(disp->kms.fb_height);
			if (disp->kms.is_external && needScale) {
				int32_t dummyX = 0, dummyY = 0;
				int lbRc = dijun_vdi_compute_mirror_letterbox(pickSrcW, pickSrcH,
					pickDstW, pickDstH, &dummyX, &dummyY, &pickDstW, &pickDstH);
				if (lbRc == -ERANGE) {
					int32_t dummySx = 0, dummySy = 0;
					if (CenterCropMirrorSrcForMaxDownscale(dummySx, dummySy,
						pickSrcW, pickSrcH, 0,
						static_cast<int32_t>(disp->kms.fb_width),
						static_cast<int32_t>(disp->kms.fb_height))) {
						(void)dijun_vdi_compute_mirror_letterbox(pickSrcW, pickSrcH,
							static_cast<int32_t>(disp->kms.fb_width),
							static_cast<int32_t>(disp->kms.fb_height),
							&dummyX, &dummyY, &pickDstW, &pickDstH);
					}
				}
			}
			clientRch = dijun_dpu_pick_rch_from_pool(needScale ? 1 : 0, 0, 0,
				pickSrcW, pickSrcH, pickDstW, pickDstH,
				&freeVid, &freeGfx);
		}
		disp->kms.client_dmabuf_sync_skip = disp->clientDmabufSyncSkip;
		disp->kms.client_dmabuf_cpu_write = disp->clientDmabufCpuWrite;
		rc = dijun_vdi_commit_client_rch_fences(&disp->kms, &disp->client,
			disp->clientAcquireFence, effClientMod, clientRch, &out, &outRelease);
		disp->kms.frame_prepare_in_flight = 0u;
		if (disp->kms.hw_mode != prevHwMode ||
		    disp->kms.selected_mode != prevSelMode ||
		    disp->kms.modeset_exec_count != prevExec ||
		    disp->kms.deferred_modeset_pending != prevDef ||
		    disp->kms.deferred_mode_id != prevDefId ||
		    disp->kms.has_pending_mode != prevHasPending ||
		    disp->kms.pending_mode_id != prevPendingId)
			NotifyModesetAppliedLocked(state, devId);
		if (rc == 0 && devId == 0u) {
			dijun_vdi_maybe_export_gamut_status(&disp->kms,
				dijun_vdi_read_rgb_gamut_match_guard(
					g_rgbGamutGuardOverride.load(std::memory_order_relaxed)),
				0);
			(void)dijun_vdi_flush_wake_backlight_if_ready(&disp->kms, 1);
			SyncBacklightAsyncPolicyLocked(state);
			MaybeSyncDpModeSwitchLocked(state);
			if (disp->kms.wake_bl_gate_armed)
				SignalLtpoFrameActivity(state, disp->kms.pre_on_active ? 55u : 125u);
		} else if (devId == 1u) {
			const int dpScaler = (static_cast<uint32_t>(disp->client.width) != disp->kms.fb_width ||
				static_cast<uint32_t>(disp->client.height) != disp->kms.fb_height) ? 1 : 0;
			dijun_vdi_dp_log_diag_snapshot(&disp->kms, CurrentDpMirrorMode(),
				disp->kms.last_client_rch_id,
				0, 0, disp->client.width, disp->client.height,
				0, 0, static_cast<int32_t>(disp->kms.fb_width),
				static_cast<int32_t>(disp->kms.fb_height),
				effClientMod, dpScaler, rc,
				disp->kms.frame_commit_count, disp->dpMirrorErrCount,
				rc != 0 ? 1 : 0);
		}
		if (rc == 0 && devId == 0u && !disp->kms.pre_on_active && !disp->kms.aod_active &&
		    state.displays[1].hwConnected &&
		    !state.displays[1].connected && !state.displays[1].explicitPowerOff) {
			struct dijun_vdi_layer_commit clientMirror;
			std::memset(&clientMirror, 0, sizeof(clientMirror));
			clientMirror.fd = disp->client.fd;
			clientMirror.acquire_fence_fd = -1;
			clientMirror.width = disp->client.width;
			clientMirror.height = disp->client.height;
			clientMirror.stride = disp->client.stride;
			clientMirror.format = disp->client.format;
			clientMirror.modifier = effClientMod;
			clientMirror.buffer_size = disp->clientBufferSize;
			clientMirror.has_dmta_tail = disp->clientHasDmtaTail;
			clientMirror.dmabuf_sync_skip = disp->clientDmabufSyncSkip;
			clientMirror.dmabuf_cpu_write = disp->clientDmabufCpuWrite;
			clientMirror.src_x = 0;
			clientMirror.src_y = 0;
			clientMirror.src_w = disp->client.width;
			clientMirror.src_h = disp->client.height;
			clientMirror.dst_x = 0;
			clientMirror.dst_y = 0;
			clientMirror.dst_w = static_cast<int32_t>(disp->kms.fb_width);
			clientMirror.dst_h = static_cast<int32_t>(disp->kms.fb_height);
			clientMirror.alpha = 65535u;
			clientMirror.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
			clientMirror.rotation = DRM_MODE_ROTATE_0;
			int32_t mirrorAcquireFence = (disp->clientAcquireFence >= 0) ?
				dijun_sys_dup_cloexec(disp->clientAcquireFence) : -1;
			if (mirrorAcquireFence < 0)
				mirrorAcquireFence = -1;
			CommitDpMirrorLocked(state, *disp, clientMirror, mirrorAcquireFence);
		}
	}
	if (disp->clientAcquireFence >= 0) {
		dijun_vdi_close_owned_fence(disp->clientAcquireFence);
		disp->clientAcquireFence = -1;
	}
	if (rc != 0) {
		if (out >= 0) {
			dijun_vdi_close_owned_fence(out);
			out = -1;
		}
		if (outRelease >= 0) {
			dijun_vdi_close_owned_fence(outRelease);
			outRelease = -1;
		}
		int err = disp->kms.fail_errno != 0 ? disp->kms.fail_errno :
			(rc < 0 ? -rc : EIO);
		vlog("Commit dev=%u failed rc=%d stage=%s errno=%d", devId, rc,
			dijun_vdi_stage_name(disp->kms.fail_stage), err);
		if (devId == 0u && ShouldArmPostpqFlushLocked(disp->kms))
			SignalLtpoFrameActivity(state, 64u);
		fail_line("Commit", "commit-client", err, HDF_FAIL);
		judge_line("commit", HDF_FAIL, err,
			"step=commit-client dev=%u stage=%s rc_internal=%d",
			devId, dijun_vdi_stage_name(disp->kms.fail_stage), rc);
		return HDF_FAIL;
	}
	fence = out;
	{
		const int32_t relSrc = (disp->kms.crtc_release_fence_prop != 0u) ?
			outRelease : out;
		if (relSrc >= 0) {
			try {
				for (uint32_t i = 0; i < kMaxLayers; i++) {
					const VdiLayer &L = disp->layers[i];
					if (!L.active || !L.bufferSet)
						continue;
					int32_t rel = dijun_sys_dup_cloexec(relSrc);
					if (rel >= 0) {
						disp->pendingReleaseLayers.push_back(L.layerId);
						disp->pendingReleaseFences.push_back(rel);
					}
				}
			} catch (...) {
				ClearPendingReleaseFences(*disp);
			}
		}
	}
	const int32_t loggedRel = outRelease;
	if (outRelease >= 0) {
		dijun_vdi_close_owned_fence(outRelease);
		outRelease = -1;
	}
	if (devId == 1) {
		static std::atomic<uint32_t> dpCommitLogCount{0};
		if (dpCommitLogCount.fetch_add(1u, std::memory_order_relaxed) < 10u)
			vlog("Commit dev=1 mode=%s fence=%d powered=%d",
			     disp->preparedOverlay ? "overlay" : "client", out,
			     disp->kms.powered_on);
	}
	if (disp->kms.frame_commit_count <= DIJUN_VDI_FRAME_LOG_BURST ||
	    (disp->kms.frame_commit_count % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
		judge_ok("commit", "dev=%u mode=client fence=%d rel_fence=%d frames=%u modesets=%u coalesced=%u",
			devId, out, loggedRel, disp->kms.frame_commit_count,
			disp->kms.modeset_exec_count, disp->kms.modeset_coalesced_count);
	}
	if (devId == 0u && disp->lastCommitMode != 1u) {
		MirrorHiLog(DIJUN_HILOG_SLOT_COMP_MODE, 4, 200u,
			"comp-mode dev=%u %s->client count=1 pLen=0 cfresh=%d",
			devId, CommitModeName(disp->lastCommitMode),
			(disp->clientBufferSeq != disp->lastCommittedClientSeq) ? 1 : 0);
	}
	disp->lastCommitMode = 1u;
	disp->lastCommittedClientSeq = disp->clientBufferSeq;
	disp->staleMixedHoldCount = 0ULL;
	disp->lastMixedResolvedCount = 0u;
	if (requestRefreshAfterCommit) {
		guard.unlock();
		NotifyRefreshCallback(devId);
	}
	return HDF_OK;
}

int32_t CreateLayer(uint32_t devId, const LayerInfo &info, uint32_t &layerId)
{
	VdiState &state = State();
	bool notifyLtpo = false;
	bool created = false;
	{
		std::lock_guard<std::mutex> guard(state.lock);

		DisplaySlot *disp = GetDisplayLocked(state, devId);
		if (disp == nullptr || info.width <= 0 || info.height <= 0 ||
		    info.width > 16384 || info.height > 16384)
			return HDF_INVALID;
		if (disp->layerCount >= kMaxLayers)
			return HDF_INVALID;
		for (uint32_t i = 0; i < kMaxLayers; i++) {
			if (!disp->layers[i].active) {
				VdiLayer &slot = disp->layers[i];

				ClearLayerSlot(slot);
				slot.active = true;
				slot.visible = true;
				slot.preMulti = true;
				slot.layerId = i + 1;
				slot.width = info.width;
				slot.height = info.height;
				slot.stride = info.width * 4;
				slot.format = NormalizeComposerPixelFormat(static_cast<int32_t>(info.pixFormat));
				if (IsComposerP010Format(slot.format)) {
					slot.colorSpace = 2; /* BT.2020 HLG default (CAM-HDR-03) */
					slot.isHdrLayer = 1;
				}
				slot.srcRect = {0, 0, info.width, info.height};
				slot.dstRect = {0, 0, info.width, info.height};
				slot.zorder = i;
				slot.alpha = 65535u;
				slot.blendType = BLEND_SRCOVER;
				slot.transform = ROTATE_NONE;
				slot.requestedCompType = V1_0::COMPOSITION_DEVICE;
				slot.resolvedCompType = V1_0::COMPOSITION_DEVICE;
				disp->layerCount++;
				layerId = slot.layerId;
				created = true;
				RefreshSlotStreamStateLocked(*disp);
				if (devId == 0u && disp->kms.powered_on &&
				    disp->kms.power_mode == DPU_POWER_MODE_ON && !disp->kms.aod_active) {
					dijun_vdi_phaseb_note_activity(&disp->kms);
					if (disp->kms.frame_commit_count > 0u)
						disp->kms.ltpo_last_frame_ns = dijun_sys_now_ns();
					notifyLtpo = true;
				}
				break;
			}
		}
	}
	if (!created)
		return HDF_INVALID;
	if (notifyLtpo)
		SignalLtpoFrameActivity(state);
	return HDF_OK;
}

int32_t DestroyLayer(uint32_t devId, uint32_t layerId)
{
	VdiState &state = State();
	bool notifyLtpo = false;
	{
		std::lock_guard<std::mutex> guard(state.lock);

		DisplaySlot *disp = GetDisplayLocked(state, devId);
		if (disp == nullptr)
			return HDF_INVALID;
		VdiLayer *slot = FindActiveLayer(*disp, layerId);
		if (slot == nullptr)
			return HDF_INVALID;
		if (devId == 0u && (slot->bufferSet || slot->dupFd >= 0))
			DrainLtpoInFlightLocked(state, true);
		dijun_vdi_invalidate_borrowed_fd(&disp->kms, slot->dupFd);
		ClearLayerSlot(*slot);
		if (disp->layerCount > 0)
			disp->layerCount--;
		RefreshSlotStreamStateLocked(*disp);
		RecomputeEffectiveHdrLocked(*disp);
		for (size_t i = 0; i < disp->pendingReleaseLayers.size();) {
			if (disp->pendingReleaseLayers[i] == layerId) {
				if (disp->pendingReleaseFences[i] >= 0)
					(void)dijun_sys_close(disp->pendingReleaseFences[i]);
				disp->pendingReleaseLayers.erase(disp->pendingReleaseLayers.begin() + i);
				disp->pendingReleaseFences.erase(disp->pendingReleaseFences.begin() + i);
			} else {
				i++;
			}
		}
		if (devId == 0u && disp->kms.powered_on &&
		    disp->kms.power_mode == DPU_POWER_MODE_ON && !disp->kms.aod_active) {
			dijun_vdi_phaseb_note_activity(&disp->kms);
			if (disp->kms.frame_commit_count > 0u)
				disp->kms.ltpo_last_frame_ns = dijun_sys_now_ns();
			notifyLtpo = true;
		}
	}
	if (notifyLtpo)
		SignalLtpoFrameActivity(state);
	return HDF_OK;
}

int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb)
{
	static std::atomic<uint64_t> prepareEnterCount{0};
	if (prepareEnterCount.fetch_add(1, std::memory_order_relaxed) < DIJUN_VDI_FRAME_LOG_BURST)
		vlog("enter PrepareDisplayLayers");
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	if (!Ready(state) && InitLocked(state) != HDF_OK) {
		fail_line("PrepareDisplayLayers", "init", state.displays[0].kms.fail_errno, HDF_FAIL);
		return HDF_FAIL;
	}
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		fail_line("PrepareDisplayLayers", "arg-dev-id", EINVAL, HDF_INVALID);
		return HDF_INVALID;
	}
	if (devId == 0)
		(void)dijun_vdi_aod_tick_and_guard(&disp->kms);

	try {
		disp->compChangeLayers.clear();
		disp->compChangeTypes.clear();
		disp->preparedOverlay = false;
		disp->preparedMixed = false;
		disp->forceProtectedBlackOnly = false;
		disp->mixedDeviceCount = 0u;
		disp->mixedClientRchId = -1;
		disp->preparedActiveCount = 0u;
		disp->preparedClientTailSig = 0ULL;
		disp->preparedResolvedCount = 0u;

		VdiLayer *activeList[kMaxLayers];
		uint32_t activeCount = 0;

		for (uint32_t i = 0; i < kMaxLayers; i++) {
			if (disp->layers[i].active) {
				disp->layers[i].assignedPlane = -1;
				disp->layers[i].assignedRchId = -1;
				disp->layers[i].prebuiltFbId = 0u;
				activeList[activeCount++] = &disp->layers[i];
			}
		}
		if (activeCount == 0) {
			disp->lastPrepareHadZeroLayers = true;
			disp->kms.frame_prepare_in_flight = 0u;
			needFlushFb = false;
			return HDF_OK;
		}
		disp->lastPrepareHadZeroLayers = false;
		if (!disp->isVirtualWb && !disp->kms.is_external)
			disp->kms.frame_prepare_in_flight = 1u;
		/* 按 (zorder, layerId) 稳定排序，确保每 CRTC zpos 严格单调唯一 */
		for (uint32_t i = 1; i < activeCount; i++) {
			VdiLayer *key = activeList[i];
			int j = static_cast<int>(i) - 1;
			while (j >= 0 &&
			       (activeList[j]->zorder > key->zorder ||
				(activeList[j]->zorder == key->zorder &&
				 activeList[j]->layerId > key->layerId))) {
				activeList[j + 1] = activeList[j];
				j--;
			}
			activeList[j + 1] = key;
		}

		/* R3-H [3(c)] Record near-fullscreen 1..2px offset layers across all displays incl. WB1 screenrec */
		for (uint32_t i = 0; i < activeCount; i++)
			RecordNearFullscreenEdgeDiagLocked(state, devId, *disp, *activeList[i]);

		const uint16_t busy0 = (state.displays[0].kms.powered_on ||
			state.displays[0].kms.power_mode == DPU_POWER_MODE_DOZE) ?
			state.displays[0].kms.active_rch_mask : 0u;
		const uint16_t busy1 = (state.displays[1].hwConnected && state.displays[1].kms.powered_on) ?
			state.displays[1].kms.active_rch_mask : 0u;

		/* COMP-BUG-01: Full VirtualDisplay (WB1) layer precheck before marking COMPOSITION_DEVICE */
		if (disp->isVirtualWb) {
			bool wbHasProtected = false;
			for (uint32_t i = 0; i < activeCount; i++) {
				if (activeList[i]->isProtected != 0u) {
					wbHasProtected = true;
					break;
				}
			}
			const uint32_t wbMax = disp->kms.hw_plane_count;
			bool wbAllOk = (wbMax > 0u && wbMax <= DIJUN_VDI_MAX_PLANES && activeCount <= wbMax);
			const uint16_t wbBusyPairs = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
				busy0 | busy1 | dijun_dpu_get_cross_crtc_active_mask(state.wbEngine.crtc2_id)));
			uint16_t wbFreeVid = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~wbBusyPairs);
			uint16_t wbFreeGfx = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~wbBusyPairs);
			uint16_t wbSelfUsed = 0u;

			uint32_t wbSolidUsed = 0u;
			for (uint32_t i = 0; wbAllOk && i < activeCount; i++) {
				VdiLayer *L = activeList[i];
				L->prebuiltFbId = 0u;
				if (L->isProtected != 0u) {
					/* Stage 4B: Never leak protected content to unprotected WB1 or GPU;
					 * substitute solid black frame 0xFF000000u directly. */
					uint32_t blackFb = 0u;
					if (wbSolidUsed >= DIJUN_VDI_MAX_SOLID_FBS ||
					    dijun_vdi_ensure_solid_color_fb(&state.displays[0].kms,
						    wbSolidUsed, 0xFF000000u, &blackFb) != 0 ||
					    blackFb == 0u) {
						wbAllOk = false;
						break;
					}
					wbSolidUsed++;
					L->prebuiltFbId = blackFb;
					const int32_t dw = L->dstRect.w > 0 ? L->dstRect.w : L->width;
					const int32_t dh = L->dstRect.h > 0 ? L->dstRect.h : L->height;
					int32_t sw = dw <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
						dw : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
					int32_t sh = dh <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
						dh : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
					if (sw != dw || sh != dh) {
						if (sw < 10)
							sw = 10;
						if (sh < 10)
							sh = 10;
					}
					const int needVidB = (sw != dw || sh != dh);
					const int32_t bRch = dijun_dpu_pick_rch_from_pool_ex(
						needVidB, 0, 0, sw, sh, dw, dh, &wbFreeVid, &wbFreeGfx,
						(wbBusyPairs != 0u) ? wbSelfUsed : 0u);
					if (bRch < 0) {
						wbAllOk = false;
						break;
					}
					wbSelfUsed |= static_cast<uint16_t>(1u << static_cast<uint32_t>(bRch));
					L->assignedPlane = static_cast<int>(i);
					L->assignedRchId = (disp->kms.has_cmdlist_rch_pool != 0 &&
						disp->kms.hw_planes[i].has_cmdlist_node_id != 0 &&
						disp->kms.hw_planes[i].cmdlist_node_id_prop != 0u) ? bRch : -1;
					L->assignedZpos = i;
					continue;
				}
				int isYuv = 0;
				uint32_t drmFmt = dijun_vdi_pixel_format_to_drm(L->format, &isYuv);
				const uint32_t drmRot = TransformToDrm(L->transform);
				if (!L->bufferSet || L->dupFd < 0 ||
				    L->requestedCompType == V1_0::COMPOSITION_CLIENT ||
				    IsSolidColorComp(L->requestedCompType) ||
				    dijun_vdi_format_is_fp16(L->format) ||
				    drmFmt == 0u ||
				    !dijun_dpu_is_mod_supported_618(drmFmt, L->modifier) ||
				    drmRot == 0u ||
				    BlendToDrm(L->blendType) == 0xFFFFFFFFu ||
				    (L->dmtaIgnoreAlpha != 0u && L->alpha < 65535u &&
				     L->blendType == BLEND_SRCOVER && FormatHasPixelAlpha(L->format))) {
					wbAllOk = false;
					break;
				}
				struct dijun_vdi_layer_commit slc;
				std::memset(&slc, 0, sizeof(slc));
				const IRect effSrc = ResolveEffectiveLayerSrcRect(*L);
				slc.width = L->width;
				slc.height = L->height;
				slc.format = L->format;
				slc.modifier = L->modifier;
				slc.slice_h = L->dmtaSliceH;
				slc.buffer_size = L->bufferSize;
				slc.has_dmta_tail = L->hasDmtaTail;
				slc.src_x = effSrc.x;
				slc.src_y = effSrc.y;
				slc.src_w = effSrc.w;
				slc.src_h = effSrc.h;
				slc.dst_x = L->dstRect.x;
				slc.dst_y = L->dstRect.y;
				slc.dst_w = L->dstRect.w > 0 ? L->dstRect.w : L->width;
				slc.dst_h = L->dstRect.h > 0 ? L->dstRect.h : L->height;
				slc.rotation = drmRot;
				if (dijun_vdi_sanitize_layer_rects(&disp->kms, &slc) != 0) {
					wbAllOk = false;
					break;
				}
				const bool rot90 = TransformNeeds90Or270(L->transform);
				const int32_t sinW = rot90 ? slc.src_h : slc.src_w;
				const int32_t sinH = rot90 ? slc.src_w : slc.src_h;
				const bool planeHasCmdlist =
					disp->kms.has_cmdlist_rch_pool != 0 &&
					disp->kms.hw_planes[i].has_cmdlist_node_id != 0 &&
					disp->kms.hw_planes[i].cmdlist_node_id_prop != 0u;
				if (!planeHasCmdlist && !disp->kms.hw_planes[i].is_video &&
				    (isYuv != 0 || rot90 || sinW != slc.dst_w || sinH != slc.dst_h)) {
					wbAllOk = false;
					break;
				}
				if (!dijun_vdi_scale_supported(&disp->kms, static_cast<int>(i),
					    isYuv, sinW, sinH, slc.dst_w, slc.dst_h)) {
					wbAllOk = false;
					break;
				}
				const int needVid = (isYuv != 0) || rot90 ||
					(sinW != slc.dst_w) || (sinH != slc.dst_h) ||
					(L->isHdrLayer != 0);
				const int32_t poolRch = dijun_dpu_pick_rch_from_pool_ex(
					needVid, isYuv, rot90 ? 1 : 0, sinW, sinH,
					slc.dst_w, slc.dst_h, &wbFreeVid, &wbFreeGfx,
					(wbBusyPairs != 0u) ? wbSelfUsed : 0u);
				if (poolRch >= 0)
					wbSelfUsed |= static_cast<uint16_t>(1u << static_cast<uint32_t>(poolRch));
				const int32_t effRch = planeHasCmdlist ? poolRch : -1;
				if (poolRch < 0 ||
				    !dijun_vdi_rch_transform_supported(&disp->kms, static_cast<int>(i),
					    effRch, drmRot, L->modifier, isYuv,
					    slc.src_w, slc.src_h, slc.dst_w, slc.dst_h)) {
					wbAllOk = false;
					break;
				}
				L->assignedPlane = static_cast<int>(i);
				L->assignedRchId = effRch;
				L->assignedZpos = i;
			}
			if (!wbAllOk) {
				if (wbHasProtected) {
					for (uint32_t k = 0; k < activeCount; k++) {
						activeList[k]->assignedPlane = -1;
						activeList[k]->assignedRchId = -1;
						activeList[k]->prebuiltFbId = 0u;
						RecordCompChangeLocked(*disp, *activeList[k],
							V1_0::COMPOSITION_DEVICE);
					}
					disp->forceProtectedBlackOnly = true;
					needFlushFb = false;
					return HDF_OK;
				}
				for (uint32_t k = 0; k < activeCount; k++) {
					activeList[k]->assignedPlane = -1;
					activeList[k]->assignedRchId = -1;
					RecordCompChangeLocked(*disp, *activeList[k], V1_0::COMPOSITION_CLIENT);
				}
				needFlushFb = true;
				return HDF_OK;
			}
			for (uint32_t i = 0; i < activeCount; i++) {
				V1_0::CompositionType tgt = IsTunnelComp(activeList[i]->requestedCompType) ?
					activeList[i]->requestedCompType : V1_0::COMPOSITION_DEVICE;
				RecordCompChangeLocked(*disp, *activeList[i], tgt);
			}
			disp->preparedOverlay = true;
			needFlushFb = false;
			return HDF_OK;
		}

		const uint32_t hwCount = disp->kms.hw_plane_count;
		const int policyCap = dijun_vdi_read_max_hw_planes(
			g_maxHwPlanesOverride.load(std::memory_order_relaxed));
		const int rgbGamutGuard = (!disp->isVirtualWb && !disp->kms.is_external) ?
			dijun_vdi_read_rgb_gamut_match_guard(
				g_rgbGamutGuardOverride.load(std::memory_order_relaxed)) : 0;
		const int32_t crtcGamut = dijun_vdi_effective_crtc_gamut(&disp->kms);
		const uint32_t maxAllowed = std::min<uint32_t>(
			hwCount, static_cast<uint32_t>(policyCap >= 0 ? policyCap : 0));

		auto rgbLayerMatchesCrtcGamut = [&](const VdiLayer &L, bool isSolid) -> bool {
			if (rgbGamutGuard == 0)
				return true;
			/* Widevine L1 protected layers (Wave A-W2) must NEVER fall back to
			 * COMPOSITION_CLIENT via RGB gamut guard (handled exclusively on protected
			 * HW plane or protected-black Fail-Closed path). */
			if (L.isProtected != 0u)
				return true;
			uint8_t effGamut = kRgbGamutUnknown;
			uint8_t nonStdTf = 0u;
			if (L.perFrameRgbGamut != kRgbGamutUnknown || L.hasExplicitTransfer) {
				effGamut = L.perFrameRgbGamut;
				nonStdTf = L.perFrameNonStdTransfer;
			} else if (L.dmtaColorParsed != 0u) {
				effGamut = L.dmtaRgbGamut;
				nonStdTf = L.dmtaNonStdTransfer;
			}
			if (isSolid && effGamut == kRgbGamutUnknown) {
				/* Neutral gray/black/white is invariant under sRGB->P3 D65 matrix,
				 * preserving black letterbox bars in video Mixed Composition. */
				if (L.solidColor.r == L.solidColor.g && L.solidColor.g == L.solidColor.b)
					return true;
				effGamut = kRgbGamutSrgb;
			}
			if (nonStdTf != 0u)
				return false;
			/* Genuine COLOR_GAMUT_NATIVE (0, post_3dlut_en==0): permit legal SDR sRGB/P3
			 * and untagged RGB hardware direct scanout while failing closed HDR/BT2020/other. */
			if (crtcGamut <= 0) {
				return (L.isHdrLayer == 0 &&
					(effGamut == kRgbGamutUnknown ||
					 effGamut == kRgbGamutSrgb ||
					 effGamut == kRgbGamutP3));
			}
			if (crtcGamut == 6 /* DISPLAY_P3 */ || crtcGamut == 3 /* DCI_P3 */)
				return (effGamut == kRgbGamutP3 && L.isHdrLayer == 0);
			if (crtcGamut == 4 /* SRGB */ || crtcGamut == 2 /* BT709 */ || crtcGamut == 1 /* BT601 */)
				return ((effGamut == kRgbGamutSrgb || effGamut == kRgbGamutUnknown) && L.isHdrLayer == 0);
			if (crtcGamut == 7 /* BT2020 */ || crtcGamut == 10 /* DISPLAY_BT2020 */ ||
			    crtcGamut == 8 /* BT2100_PQ */ || crtcGamut == 9 /* BT2100_HLG */)
				return (effGamut == kRgbGamutOther);
			return false;
		};

		struct LayerPrepMeta {
			bool eligible;
			bool needsVideo;
			bool isVideoPriority;
			int isYuv;
			int32_t effFormat;
			uint64_t effMod;
			uint32_t solidFbId;
			int32_t srcW;
			int32_t srcH;
			int32_t dstW;
			int32_t dstH;
		};
		LayerPrepMeta meta[DIJUN_VDI_MAX_PLANES];
		std::memset(meta, 0, sizeof(meta));
		uint32_t solidUsed = 0u;
		bool hasAnyProtectedPlaneCap = false;
		for (uint32_t pi = 0u; pi < hwCount; pi++) {
			if (disp->kms.hw_planes[pi].protected_prop != 0u &&
			    disp->kms.hw_planes[pi].ext_state_prop != 0u) {
				hasAnyProtectedPlaneCap = true;
				break;
			}
		}

		auto assignProtectedBlack = [&](VdiLayer *L, LayerPrepMeta &m) -> bool {
			if (solidUsed >= DIJUN_VDI_MAX_SOLID_FBS)
				return false;
			const int32_t dw = L->dstRect.w > 0 ? L->dstRect.w :
				static_cast<int32_t>(disp->kms.fb_width);
			const int32_t dh = L->dstRect.h > 0 ? L->dstRect.h :
				static_cast<int32_t>(disp->kms.fb_height);
			int32_t sw = dw <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
				dw : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			int32_t sh = dh <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
				dh : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
			if (sw != dw || sh != dh) {
				if (sw < 10)
					sw = 10;
				if (sh < 10)
					sh = 10;
			}
			uint32_t blackFb = 0u;
			if (dijun_vdi_ensure_solid_color_fb(&disp->kms, solidUsed,
				    0xFF000000u, &blackFb) != 0 || blackFb == 0u) {
				return false;
			}
			solidUsed++;
			m.eligible = true;
			m.isYuv = 0;
			m.isVideoPriority = false;
			m.effFormat = 20;
			m.effMod = 0ULL;
			m.solidFbId = blackFb;
			m.srcW = sw;
			m.srcH = sh;
			m.dstW = dw;
			m.dstH = dh;
			m.needsVideo = (sw != dw) || (sh != dh);
			return true;
		};

		const uint32_t evalLimit = std::min<uint32_t>(activeCount, maxAllowed);
		for (uint32_t i = 0; i < evalLimit && i < DIJUN_VDI_MAX_PLANES; i++) {
			VdiLayer *L = activeList[i];
			LayerPrepMeta &m = meta[i];

			if (L->isProtected != 0u) {
				int pIsYuv = 0;
				const uint32_t pDrmFmt = dijun_vdi_pixel_format_to_drm(L->format, &pIsYuv);
				const uint32_t pDrmRot = TransformToDrm(L->transform);
				const bool protHwOk =
					(L->requestedCompType != V1_0::COMPOSITION_CLIENT) &&
					(disp->kms.wb0_clone_pending == 0) &&
					hasAnyProtectedPlaneCap &&
					L->bufferSet && L->dupFd >= 0 &&
					!dijun_vdi_format_is_fp16(L->format) &&
					(pDrmFmt != 0u) && (pDrmRot != 0u) &&
					IsProtectedModifierAllowed(L->modifier, pIsYuv);
				if (!protHwOk) {
					(void)assignProtectedBlack(L, m);
					continue;
				}
			}

			if (L->requestedCompType == V1_0::COMPOSITION_CLIENT)
				continue;
			if (BlendToDrm(L->blendType) == 0xFFFFFFFFu)
				continue;
			{
				const int32_t checkDstW = L->dstRect.w > 0 ? L->dstRect.w :
					(IsSolidColorComp(L->requestedCompType) ?
					 static_cast<int32_t>(disp->kms.fb_width) : L->width);
				const int32_t checkDstH = L->dstRect.h > 0 ? L->dstRect.h :
					(IsSolidColorComp(L->requestedCompType) ?
					 static_cast<int32_t>(disp->kms.fb_height) : L->height);
				if (LayerVisibleRegionRestrictsDst(*L, L->dstRect.x, L->dstRect.y,
					    checkDstW, checkDstH))
					continue;
			}

			if (IsSolidColorComp(L->requestedCompType)) {
				if (!rgbLayerMatchesCrtcGamut(*L, true)) {
					disp->kms.rgb_gamut_client_fallbacks++;
					continue;
				}
				if (solidUsed >= DIJUN_VDI_MAX_SOLID_FBS)
					continue;
				const int32_t dw = L->dstRect.w > 0 ? L->dstRect.w :
					static_cast<int32_t>(disp->kms.fb_width);
				const int32_t dh = L->dstRect.h > 0 ? L->dstRect.h :
					static_cast<int32_t>(disp->kms.fb_height);
				int32_t sw = dw <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
					dw : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				int32_t sh = dh <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
					dh : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				if (sw != dw || sh != dh) {
					if (sw < 10)
						sw = 10;
					if (sh < 10)
						sh = 10;
				}
				struct dijun_vdi_layer_commit slc;
				std::memset(&slc, 0, sizeof(slc));
				slc.width = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				slc.height = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				slc.format = 20; /* BGRA_8888 -> DRM_FORMAT_ARGB8888 */
				slc.modifier = 0ULL;
				slc.src_x = 0;
				slc.src_y = 0;
				slc.src_w = sw;
				slc.src_h = sh;
				slc.dst_x = L->dstRect.x;
				slc.dst_y = L->dstRect.y;
				slc.dst_w = dw;
				slc.dst_h = dh;
				slc.rotation = DRM_MODE_ROTATE_0;
				if (dijun_vdi_sanitize_layer_rects(&disp->kms, &slc) != 0)
					continue;
				/* Alpha R4-B1 (R4-07 W44-P1): Solid-color FBs (512x512) stretched to 4K60
				 * must also fall back to RS GPU 1:1 ClientTarget in rs_hotplug mode so
				 * CRTC-1 never activates hw_scaler on plane 105. */
				if (disp->kms.is_external &&
				    CurrentDpMirrorMode() == DIJUN_DP_MIRROR_RS_HOTPLUG &&
				    (slc.src_w != slc.dst_w || slc.src_h != slc.dst_h)) {
					continue;
				}
				uint32_t sfb = 0u;
				if (dijun_vdi_ensure_solid_color_fb(&disp->kms, solidUsed,
					    LayerColorToArgb8888(L->solidColor), &sfb) != 0 || sfb == 0u)
					continue;
				solidUsed++;
				m.eligible = true;
				m.isYuv = 0;
				m.effFormat = 20;
				m.effMod = 0ULL;
				m.solidFbId = sfb;
				m.srcW = slc.src_w;
				m.srcH = slc.src_h;
				m.dstW = slc.dst_w;
				m.dstH = slc.dst_h;
				m.needsVideo = (m.srcW != m.dstW) || (m.srcH != m.dstH);
				continue;
			}

			if (!L->bufferSet || L->dupFd < 0 || dijun_vdi_format_is_fp16(L->format))
				continue;
			/* XRING O1 dpu_hw_mixer_ops.c:268 uses DPU_BLEND_SRC (ignoring layer_alpha)
			 * for NONE+has_pixel_alpha, and DPU_BLEND_CFG10 (using pixel alpha) for
			 * PREMULTI+has_pixel_alpha. Route fading ignore-alpha RGBA layers to CLIENT. */
			if (L->dmtaIgnoreAlpha != 0u && L->alpha < 65535u &&
			    L->blendType == BLEND_SRCOVER && FormatHasPixelAlpha(L->format)) {
				disp->kms.dmta_ignore_alpha_cnt++;
				continue;
			}
			if (L->requiresCb1GpuReshape != 0u) {
				if (L->dyn_hdrProfile == 5u)
					disp->kms.video_dyn_hdr_p5_gpu_routed++;
				else
					disp->kms.video_dyn_hdr_p7fel_gpu_routed++;
				disp->kms.video_fallback_count++;
				continue;
			}
			int isYuv = 0;
			const uint32_t drmFmt = dijun_vdi_pixel_format_to_drm(L->format, &isYuv);
			const uint32_t drmRot = TransformToDrm(L->transform);
			if (drmFmt == 0u || drmRot == 0u)
				continue;
			if (!dijun_dpu_is_mod_supported_618(drmFmt, L->modifier)) {
				if (L->modifier != DRM_FORMAT_MOD_LINEAR)
					disp->kms.afbc_overlay_client_fallbacks++;
				continue;
			}
			/* b000041 T3 (P0-4): XRING O1 DPU graphic RCHs have zero pre_3dlut/gamut matrix
			 * (only RCH_V_0 owns PRE_LUT3D_MAX=1). Route RGB layers whose gamut/transfer does
			 * not match physical CRTC-0 PostPQ gamut (e.g. sRGB/untagged on P3 miLut_16.txt)
			 * to COMPOSITION_CLIENT so RenderService GPU converts them uniformly, guaranteeing
			 * physical display == VirtualDisplay screen recording while keeping CIE 2015 3DLUT intact. */
			if (isYuv == 0) {
				if (!rgbLayerMatchesCrtcGamut(*L, false)) {
					disp->kms.rgb_gamut_client_fallbacks++;
					continue;
				}
				if (rgbGamutGuard != 0)
					disp->kms.rgb_gamut_hw_allowed++;
			}

			struct dijun_vdi_layer_commit slc;
			std::memset(&slc, 0, sizeof(slc));
			const IRect effSrc = ResolveEffectiveLayerSrcRect(*L);
			slc.width = L->width;
			slc.height = L->height;
			slc.stride = L->stride;
			slc.format = L->format;
			slc.modifier = L->modifier;
			slc.slice_h = L->dmtaSliceH;
			slc.buffer_size = L->bufferSize;
			slc.has_dmta_tail = L->hasDmtaTail;
			slc.src_x = effSrc.x;
			slc.src_y = effSrc.y;
			slc.src_w = effSrc.w;
			slc.src_h = effSrc.h;
			slc.dst_x = L->dstRect.x;
			slc.dst_y = L->dstRect.y;
			slc.dst_w = L->dstRect.w > 0 ? L->dstRect.w : L->width;
			slc.dst_h = L->dstRect.h > 0 ? L->dstRect.h : L->height;
			slc.rotation = drmRot;
			if (dijun_vdi_sanitize_layer_rects(&disp->kms, &slc) != 0)
				continue;

			/* Alpha R4-B1 (R4-07 W44-P1): On external DP-1 in rs_hotplug mode, keep
			 * direct scanout strictly 1:1 zero-scale (no CRTC-1 hw_scaler or rot90);
			 * scaled/rotated layers fall back to RS GPU 1:1 ClientTarget safely. */
			if (disp->kms.is_external &&
			    CurrentDpMirrorMode() == DIJUN_DP_MIRROR_RS_HOTPLUG &&
			    (slc.src_w != slc.dst_w || slc.src_h != slc.dst_h ||
			     TransformNeeds90Or270(L->transform))) {
				continue;
			}

			m.eligible = true;
			m.isYuv = isYuv;
			m.isVideoPriority = (dijun_vdi_format_is_video_priority(L->format, L->modifier) != 0);
			m.effFormat = L->format;
			m.effMod = L->modifier;
			m.solidFbId = 0u;
			m.srcW = slc.src_w;
			m.srcH = slc.src_h;
			m.dstW = slc.dst_w;
			m.dstH = slc.dst_h;
			m.needsVideo = (isYuv != 0) ||
				(m.srcW != m.dstW) || (m.srcH != m.dstH) ||
				TransformNeeds90Or270(L->transform) ||
				(L->isHdrLayer != 0) || (L->hdrHeadroom > 1.01f);
		}

		auto fillTestCommit = [&](uint32_t idx, const VdiLayer *L, const LayerPrepMeta &m,
					  struct dijun_vdi_layer_commit &tc) {
			std::memset(&tc, 0, sizeof(tc));
			tc.plane_index = static_cast<uint32_t>(L->assignedPlane);
			tc.layer_id = L->layerId;
			tc.zpos = idx;
			tc.alpha = L->alpha;
			tc.blend_mode = ResolveLayerDrmBlend(L->blendType,
				m.solidFbId != 0u ? 20 : L->format, L->alpha,
				m.solidFbId == 0u && L->dmtaIgnoreAlpha != 0u);
			tc.assigned_rch_id = L->assignedRchId;
			tc.color_space = L->colorSpace;
			tc.is_hdr_layer = L->isHdrLayer;
			tc.hdr_headroom = L->hdrHeadroom;
			if (m.solidFbId != 0u) {
				const int32_t dw = L->dstRect.w > 0 ? L->dstRect.w :
					static_cast<int32_t>(disp->kms.fb_width);
				const int32_t dh = L->dstRect.h > 0 ? L->dstRect.h :
					static_cast<int32_t>(disp->kms.fb_height);
				int32_t sw = dw <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
					dw : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				int32_t sh = dh <= static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM) ?
					dh : static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				if (sw != dw || sh != dh) {
					if (sw < 10)
						sw = 10;
					if (sh < 10)
						sh = 10;
				}
				tc.fd = -1;
				tc.acquire_fence_fd = -1;
				tc.prebuilt_fb_id = m.solidFbId;
				tc.width = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				tc.height = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM);
				tc.stride = static_cast<int32_t>(DIJUN_VDI_SOLID_FB_DIM * 4u);
				tc.format = 20;
				tc.modifier = 0ULL;
				tc.src_x = 0;
				tc.src_y = 0;
				tc.src_w = sw;
				tc.src_h = sh;
				tc.dst_x = L->dstRect.x;
				tc.dst_y = L->dstRect.y;
				tc.dst_w = dw;
				tc.dst_h = dh;
				tc.rotation = DRM_MODE_ROTATE_0;
			} else {
				const IRect effSrc = ResolveEffectiveLayerSrcRect(*L);
				tc.fd = L->dupFd;
				tc.acquire_fence_fd = -1;
				tc.prebuilt_fb_id = 0u;
				tc.width = L->width;
				tc.height = L->height;
				tc.stride = L->stride;
				tc.format = L->format;
				tc.modifier = L->modifier;
				tc.slice_h = L->dmtaSliceH;
				tc.buffer_size = L->bufferSize;
				tc.has_dmta_tail = L->hasDmtaTail;
				tc.is_protected = (m.solidFbId == 0u && L->isProtected != 0u) ? 1u : 0u;
				tc.src_x = effSrc.x;
				tc.src_y = effSrc.y;
				tc.src_w = effSrc.w;
				tc.src_h = effSrc.h;
				tc.dst_x = L->dstRect.x;
				tc.dst_y = L->dstRect.y;
				tc.dst_w = L->dstRect.w > 0 ? L->dstRect.w : L->width;
				tc.dst_h = L->dstRect.h > 0 ? L->dstRect.h : L->height;
				tc.rotation = TransformToDrm(L->transform);
			}
		};

		const uint16_t otherBusyRch = dijun_dpu_expand_sram_pair_mask(static_cast<uint16_t>(
			((devId == 0u) ? busy1 : busy0) | state.wbEngine.active_rch_mask |
			dijun_dpu_get_cross_crtc_active_mask(disp->kms.crtc_id)));

		auto clearPrefixAssign = [&](uint32_t n) {
			for (uint32_t k = 0u; k < n; k++) {
				activeList[k]->assignedPlane = -1;
				activeList[k]->assignedRchId = -1;
				activeList[k]->prebuiltFbId = 0u;
			}
		};

		auto tryAssignAndTestPrefix = [&](uint32_t countToAssign, bool reserveClientSlot,
						  int32_t *outClientRch) -> bool {
			clearPrefixAssign(countToAssign);
			for (uint32_t i = 0; i < countToAssign; i++) {
				activeList[i]->prebuiltFbId = meta[i].solidFbId;
				if (!meta[i].eligible) {
					clearPrefixAssign(countToAssign);
					return false;
				}
			}
			bool planeTaken[DIJUN_VDI_MAX_PLANES] = {false};
			uint16_t freeVideoMask = static_cast<uint16_t>(DIJUN_DPU_VIDEO_RCH_MASK & ~otherBusyRch);
			uint16_t freeGfxMask = static_cast<uint16_t>(DIJUN_DPU_GRAPHIC_RCH_MASK & ~otherBusyRch);
			uint16_t selfUsedMask = 0u;
			int32_t clientRch = -1;

			if (disp->kms.has_cmdlist_rch_pool) {
				if (reserveClientSlot) {
					const int32_t cw = disp->kms.fb_width > 0 ?
						static_cast<int32_t>(disp->kms.fb_width) : 1440;
					const int32_t ch = disp->kms.fb_height > 0 ?
						static_cast<int32_t>(disp->kms.fb_height) : 3200;
					clientRch = dijun_dpu_pick_rch_from_pool_ex(
						0, 0, 0, cw, ch, cw, ch, &freeVideoMask, &freeGfxMask,
						(otherBusyRch != 0u) ? selfUsedMask : 0u);
					if (clientRch < 0)
						return false;
					selfUsedMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(clientRch));
				}
				/* Pass 1: Exclusive RCH_V_0 (1) needs — rot90 > 1500px or SpatialDap Vision RPU
				 * (PRE_LUT3D_MAX=1 on RCH_V_0) when scaler input <= 3000px. */
				for (uint32_t i = 0; i < countToAssign; i++) {
					if (!meta[i].needsVideo)
						continue;
					VdiLayer *L = activeList[i];
					const bool rot90 = !IsSolidColorComp(L->requestedCompType) &&
						TransformNeeds90Or270(L->transform);
					const int32_t sinW = rot90 ? meta[i].srcH : meta[i].srcW;
					const int32_t sinH = rot90 ? meta[i].srcW : meta[i].srcH;
					const bool wideRot = rot90 && (sinW > 1500 || sinH > 1500);
					const bool dyn_hdrRch0 = (L->hasDynHdrRpuMeta != 0u) &&
						!(sinW != meta[i].dstW && sinW > 3000);
					if (!wideRot && !dyn_hdrRch0)
						continue;
					int32_t rch = -1;
					if (dyn_hdrRch0 && ((freeVideoMask >> DIJUN_RCH_V_0) & 1u) != 0u &&
					    dijun_dpu_rch_allows_layer(DIJUN_RCH_V_0, meta[i].isYuv,
					        rot90 ? 1 : 0, sinW, sinH, meta[i].dstW, meta[i].dstH)) {
						freeVideoMask &= static_cast<uint16_t>(~(1u << DIJUN_RCH_V_0));
						rch = static_cast<int32_t>(DIJUN_RCH_V_0);
					} else {
						rch = dijun_dpu_pick_rch_from_pool_ex(1, meta[i].isYuv,
							rot90 ? 1 : 0, sinW, sinH, meta[i].dstW, meta[i].dstH,
							&freeVideoMask, &freeGfxMask,
							(otherBusyRch != 0u) ? selfUsedMask : 0u);
					}
					if (rch < 0)
						return false;
					L->assignedRchId = rch;
					selfUsedMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(rch));
				}
				/* Pass 2: Wide-scaler (>3000px) layers MUST claim from RCH_V_1..3 ({3,7,8})
				 * before 1080p YUV layers consume them (RCH_V_0 scaler input caps at 3000px). */
				for (uint32_t i = 0; i < countToAssign; i++) {
					VdiLayer *L = activeList[i];
					if (!meta[i].needsVideo || L->assignedRchId >= 0)
						continue;
					const bool rot90 = !IsSolidColorComp(L->requestedCompType) &&
						TransformNeeds90Or270(L->transform);
					const int32_t sinW = rot90 ? meta[i].srcH : meta[i].srcW;
					const int32_t sinH = rot90 ? meta[i].srcW : meta[i].srcH;
					const bool needScale = (sinW != meta[i].dstW || sinH != meta[i].dstH);
					if (!needScale || sinW <= 3000)
						continue;
					int32_t rch = dijun_dpu_pick_rch_from_pool_ex(1, meta[i].isYuv,
						rot90 ? 1 : 0, sinW, sinH, meta[i].dstW, meta[i].dstH,
						&freeVideoMask, &freeGfxMask,
						(otherBusyRch != 0u) ? selfUsedMask : 0u);
					if (rch < 0)
						return false;
					L->assignedRchId = rch;
					selfUsedMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(rch));
				}
				/* Pass 3: Strict priority for all video layers (NV12/NV21/P010/AFBC 10-bit)
				 * across remaining 4x RCH_V ({1,3,7,8}) before non-video RGB layers. */
				for (uint32_t i = 0; i < countToAssign; i++) {
					VdiLayer *L = activeList[i];
					if (!meta[i].needsVideo || L->assignedRchId >= 0 ||
					    (!meta[i].isYuv && !meta[i].isVideoPriority))
						continue;
					const bool rot90 = TransformNeeds90Or270(L->transform);
					const int32_t sinW = rot90 ? meta[i].srcH : meta[i].srcW;
					const int32_t sinH = rot90 ? meta[i].srcW : meta[i].srcH;
					int32_t rch = dijun_dpu_pick_rch_from_pool_ex(1, meta[i].isYuv,
						rot90 ? 1 : 0, sinW, sinH, meta[i].dstW, meta[i].dstH,
						&freeVideoMask, &freeGfxMask,
						(otherBusyRch != 0u) ? selfUsedMask : 0u);
					if (rch < 0)
						return false;
					L->assignedRchId = rch;
					selfUsedMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(rch));
				}
				/* Pass 4: Non-video scaled/rotated/HDR RGB layers on remaining RCH_V */
				for (uint32_t i = 0; i < countToAssign; i++) {
					VdiLayer *L = activeList[i];
					if (!meta[i].needsVideo || L->assignedRchId >= 0)
						continue;
					const bool rot90 = !IsSolidColorComp(L->requestedCompType) &&
						TransformNeeds90Or270(L->transform);
					const int32_t sinW = rot90 ? meta[i].srcH : meta[i].srcW;
					const int32_t sinH = rot90 ? meta[i].srcW : meta[i].srcH;
					int32_t rch = dijun_dpu_pick_rch_from_pool_ex(1, meta[i].isYuv,
						rot90 ? 1 : 0, sinW, sinH, meta[i].dstW, meta[i].dstH,
						&freeVideoMask, &freeGfxMask,
						(otherBusyRch != 0u) ? selfUsedMask : 0u);
					if (rch < 0)
						return false;
					L->assignedRchId = rch;
					selfUsedMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(rch));
				}
				const bool needSdrUiCap = (disp->kms.peak_hdr_mode != 0u &&
					disp->kms.sdr_ui_oetf_max > 0u &&
					disp->kms.sdr_ui_oetf_max < DIJUN_TM_OETF_MAX_12BIT);
				for (uint32_t i = 0; i < countToAssign; i++) {
					VdiLayer *L = activeList[i];
					if (L->assignedRchId >= 0)
						continue;
					/* Multi-CRTC guard: only borrow a Video RCH for SDR RGB UI when an
					 * explicit SDR UI cap (< 4095) is active; never route SDR UI onto Video
					 * PrePQ TM during normal SDR+video/wizard scenes. */
					int borrowVid = (needSdrUiCap && otherBusyRch == 0u && freeVideoMask != 0u) ? 1 : 0;
					int32_t rch = dijun_dpu_pick_rch_from_pool_ex(borrowVid, 0, 0,
						meta[i].srcW, meta[i].srcH, meta[i].dstW, meta[i].dstH,
						&freeVideoMask, &freeGfxMask,
						(otherBusyRch != 0u) ? selfUsedMask : 0u);
					if (rch < 0)
						return false;
					L->assignedRchId = rch;
					selfUsedMask |= static_cast<uint16_t>(1u << static_cast<uint32_t>(rch));
				}
				for (uint32_t i = 0; i < countToAssign; i++) {
					activeList[i]->assignedPlane = static_cast<int>(i);
					planeTaken[i] = true;
				}
			} else {
				for (uint32_t i = 0; i < countToAssign; i++) {
					if (!meta[i].needsVideo)
						continue;
					int picked = -1;
					if (disp->kms.video_plane_idx >= 0 &&
					    static_cast<uint32_t>(disp->kms.video_plane_idx) < hwCount &&
					    !planeTaken[disp->kms.video_plane_idx]) {
						picked = disp->kms.video_plane_idx;
					} else {
						for (uint32_t p = 0; p < hwCount; p++) {
							if (!planeTaken[p] && disp->kms.hw_planes[p].is_video) {
								picked = static_cast<int>(p);
								break;
							}
						}
					}
					if (picked < 0)
						return false;
					activeList[i]->assignedPlane = picked;
					planeTaken[picked] = true;
				}
			}

			uint32_t nextPlane = 0u;
			for (uint32_t i = 0; i < countToAssign; i++) {
				VdiLayer *L = activeList[i];
				if (L->assignedPlane < 0) {
					while (nextPlane < hwCount && planeTaken[nextPlane])
						nextPlane++;
					if (nextPlane >= hwCount)
						return false;
					L->assignedPlane = static_cast<int>(nextPlane);
					planeTaken[nextPlane] = true;
					nextPlane++;
				}
				if (dijun_vdi_format_is_10bit(meta[i].effFormat) &&
				    !disp->kms.hw_planes[L->assignedPlane].supports_10bit &&
				    !disp->kms.hw_planes[L->assignedPlane].supports_yuv) {
					return false;
				}
				if (L->isProtected != 0u && meta[i].solidFbId == 0u &&
				    (disp->kms.hw_planes[L->assignedPlane].protected_prop == 0u ||
				     disp->kms.hw_planes[L->assignedPlane].ext_state_prop == 0u)) {
					return false;
				}
				const bool rot90 = !IsSolidColorComp(L->requestedCompType) &&
					TransformNeeds90Or270(L->transform);
				const int32_t sinW = rot90 ? meta[i].srcH : meta[i].srcW;
				const int32_t sinH = rot90 ? meta[i].srcW : meta[i].srcH;
				if (!dijun_vdi_scale_supported(&disp->kms, L->assignedPlane,
					    meta[i].isYuv, sinW, sinH, meta[i].dstW, meta[i].dstH)) {
					return false;
				}
				const uint32_t drmRot = IsSolidColorComp(L->requestedCompType) ?
					DRM_MODE_ROTATE_0 : TransformToDrm(L->transform);
				/* COMP-BUG-02: Validate rotation against assignedRchId on dynamic 10-RCH pool */
				if (!dijun_vdi_rch_transform_supported(&disp->kms, L->assignedPlane,
					    L->assignedRchId, drmRot, meta[i].effMod, meta[i].isYuv,
					    meta[i].srcW, meta[i].srcH, meta[i].dstW, meta[i].dstH)) {
					if (!reserveClientSlot) {
						disp->kms.rot_fallback_count++;
						if (disp->kms.rot_fallback_count <= DIJUN_VDI_FRAME_LOG_BURST ||
						    (disp->kms.rot_fallback_count % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
							uint32_t rmask = L->assignedPlane >= 0 &&
								static_cast<uint32_t>(L->assignedPlane) < hwCount ?
								disp->kms.hw_planes[L->assignedPlane].rotation_supported_mask : 0u;
							vlog("prepare_rot_fallback dev=%u layer=%u plane=%d rch=%d transform=%d "
							     "drm_rot=0x%x rot_mask=0x%x mod=0x%llx size=%dx%d->%dx%d",
							     devId, L->layerId, L->assignedPlane, L->assignedRchId,
							     static_cast<int>(L->transform), drmRot, rmask,
							     static_cast<unsigned long long>(meta[i].effMod),
							     meta[i].srcW, meta[i].srcH, meta[i].dstW, meta[i].dstH);
						}
					}
					return false;
				}
			}

			struct dijun_vdi_layer_commit testCommits[DIJUN_VDI_MAX_PLANES];
			std::memset(testCommits, 0, sizeof(testCommits));
			for (uint32_t i = 0; i < countToAssign; i++)
				fillTestCommit(i, activeList[i], meta[i], testCommits[i]);
			uint32_t testCount = countToAssign;
			if (reserveClientSlot && disp->clientBufferSet && disp->client.fd >= 0) {
				const uint32_t cDrmFmt = dijun_vdi_pixel_format_to_drm(disp->client.format, nullptr);
				if (disp->clientModifier != 0ULL &&
				    (cDrmFmt == 0u || !dijun_dpu_is_mod_supported_618(cDrmFmt, disp->clientModifier))) {
					clearPrefixAssign(countToAssign);
					return false;
				}
				if (countToAssign < DIJUN_VDI_MAX_PLANES && countToAssign < hwCount) {
					uint32_t cPlane = countToAssign;
					if (planeTaken[cPlane]) {
						cPlane = DIJUN_VDI_MAX_PLANES;
						for (uint32_t pi = 0; pi < hwCount && pi < DIJUN_VDI_MAX_PLANES; pi++) {
							if (!planeTaken[pi]) {
								cPlane = pi;
								break;
							}
						}
					}
					if (cPlane < hwCount && cPlane < DIJUN_VDI_MAX_PLANES) {
						struct dijun_vdi_layer_commit &tc = testCommits[countToAssign];
						tc.plane_index = cPlane;
						tc.layer_id = 0u;
						tc.fd = disp->client.fd;
						tc.acquire_fence_fd = -1;
						tc.prebuilt_fb_id = 0u;
						tc.width = disp->client.width;
						tc.height = disp->client.height;
						tc.stride = disp->client.stride;
						tc.format = disp->client.format;
						tc.modifier = disp->clientModifier;
						tc.buffer_size = disp->clientBufferSize;
						tc.has_dmta_tail = disp->clientHasDmtaTail;
						tc.dmabuf_sync_skip = 1u;
						tc.src_x = 0;
						tc.src_y = 0;
						tc.src_w = disp->client.width;
						tc.src_h = disp->client.height;
						tc.dst_x = 0;
						tc.dst_y = 0;
						tc.dst_w = static_cast<int32_t>(disp->kms.fb_width);
						tc.dst_h = static_cast<int32_t>(disp->kms.fb_height);
						tc.zpos = countToAssign;
						tc.alpha = 65535u;
						tc.blend_mode = DRM_MODE_BLEND_PREMULTI;
						tc.rotation = DRM_MODE_ROTATE_0;
						tc.assigned_rch_id = clientRch;
						testCount = countToAssign + 1u;
					}
				}
			}
			if (dijun_vdi_test_layers(&disp->kms, testCommits, testCount) != 0) {
				clearPrefixAssign(countToAssign);
				return false;
			}
			if (outClientRch != nullptr)
				*outClientRch = clientRch;
			return true;
		};

		bool allDeviceOk = (maxAllowed > 0u && activeCount <= maxAllowed) &&
			tryAssignAndTestPrefix(activeCount, false, nullptr);
		if (!allDeviceOk) {
			clearPrefixAssign(activeCount);
			bool replacedAnyProt = false;
			for (uint32_t i = 0u; i < evalLimit && i < DIJUN_VDI_MAX_PLANES; i++) {
				if (activeList[i]->isProtected != 0u && meta[i].solidFbId == 0u) {
					if (assignProtectedBlack(activeList[i], meta[i]))
						replacedAnyProt = true;
				}
			}
			if (replacedAnyProt && maxAllowed > 0u && activeCount <= maxAllowed) {
				allDeviceOk = tryAssignAndTestPrefix(activeCount, false, nullptr);
				if (!allDeviceOk)
					clearPrefixAssign(activeCount);
			}
		}

		if (allDeviceOk) {
			for (uint32_t i = 0; i < activeCount; i++) {
				VdiLayer *L = activeList[i];
				L->assignedZpos = i;
				if (meta[i].isYuv != 0 || meta[i].isVideoPriority)
					disp->kms.video_direct_scanout_hits++;
				V1_0::CompositionType tgt = (IsTunnelComp(L->requestedCompType) ||
					IsSolidColorComp(L->requestedCompType)) ?
					L->requestedCompType : V1_0::COMPOSITION_DEVICE;
				RecordCompChangeLocked(*disp, *L, tgt);
			}
			disp->preparedOverlay = true;
			needFlushFb = false;
			if (devId == 0u && !disp->isVirtualWb)
				dijun_vdi_maybe_export_gamut_status(&disp->kms, rgbGamutGuard, 0);
			return HDF_OK;
		}

		/*
		 * COMP-BUG-03 & COMP-BUG-04: Mixed Composition (bottom video/tunnel/solid-color
		 * DEVICE prefix + upper merged ClientTarget plane) when allDeviceOk is blocked by
		 * upper COMPOSITION_CLIENT widgets, subtitles, blur bars, or shadows.
		 */
		if (maxAllowed >= 2u && activeCount >= 2u && activeCount <= maxAllowed) {
			uint32_t maxPrefix = 0u;
			while (maxPrefix < activeCount - 1u &&
			       maxPrefix + 1u <= maxAllowed &&
			       meta[maxPrefix].eligible) {
				maxPrefix++;
			}
			for (uint32_t pLen = maxPrefix; pLen >= 1u; pLen--) {
				bool bottomHasVideoTunnelOrSolid = false;
				bool tailHasExplicitClient = false;
				for (uint32_t i = 0; i < pLen; i++) {
					if (meta[i].isYuv != 0 ||
					    IsTunnelComp(activeList[i]->requestedCompType) ||
					    IsSolidColorComp(activeList[i]->requestedCompType)) {
						bottomHasVideoTunnelOrSolid = true;
						break;
					}
				}
				for (uint32_t k = pLen; k < activeCount; k++) {
					if (activeList[k]->requestedCompType == V1_0::COMPOSITION_CLIENT) {
						tailHasExplicitClient = true;
						break;
					}
				}
				{
					bool tailHasProtected = false;
					for (uint32_t k = pLen; k < activeCount; k++) {
						if (activeList[k]->isProtected != 0u) {
							tailHasProtected = true;
							break;
						}
					}
					if (tailHasProtected)
						continue;
				}
				if (!bottomHasVideoTunnelOrSolid && !tailHasExplicitClient)
					continue;
				/* Guard against promoting dynamically scaled/rotated plain-RGB UI app layers
				 * underneath an explicit COMPOSITION_CLIENT blur/notification-shade plane
				 * (avoids DPU 2D scaler toggle & scale mismatch against GPU ClientTarget).
				 * Checked per-layer so a SOLID_COLOR backdrop at z=0 never bypasses the guard
				 * for a scaled plain-RGB UI app at z=1, while scaled YUV video / tunnel / solid
				 * layers remain eligible for Mixed Composition. */
				{
					bool hasScaledOrRotRgbUi = false;
					for (uint32_t i = 0; i < pLen; i++) {
						if (meta[i].isYuv != 0 ||
						    IsTunnelComp(activeList[i]->requestedCompType) ||
						    IsSolidColorComp(activeList[i]->requestedCompType)) {
							continue;
						}
						if (meta[i].srcW != meta[i].dstW ||
						    meta[i].srcH != meta[i].dstH ||
						    TransformNeeds90Or270(activeList[i]->transform)) {
							hasScaledOrRotRgbUi = true;
							break;
						}
					}
					if (hasScaledOrRotRgbUi)
						continue;
				}

				int32_t mixedClientRch = -1;
				if (tryAssignAndTestPrefix(pLen, true, &mixedClientRch)) {
					for (uint32_t i = 0; i < pLen; i++) {
						VdiLayer *L = activeList[i];
						L->assignedZpos = i;
						if (meta[i].isYuv != 0 || meta[i].isVideoPriority)
							disp->kms.video_direct_scanout_hits++;
						V1_0::CompositionType tgt = (IsTunnelComp(L->requestedCompType) ||
							IsSolidColorComp(L->requestedCompType)) ?
							L->requestedCompType : V1_0::COMPOSITION_DEVICE;
						RecordCompChangeLocked(*disp, *L, tgt);
					}
					for (uint32_t k = pLen; k < activeCount; k++) {
						activeList[k]->assignedPlane = -1;
						activeList[k]->assignedRchId = -1;
						activeList[k]->prebuiltFbId = 0u;
						RecordCompChangeLocked(*disp, *activeList[k],
							V1_0::COMPOSITION_CLIENT);
					}
					disp->preparedMixed = true;
					disp->mixedDeviceCount = pLen;
					disp->mixedClientRchId = mixedClientRch;
					disp->preparedActiveCount = activeCount;
					disp->preparedClientTailSig = ComputeClientTailSig(
						activeList, pLen, activeCount);
					disp->preparedResolvedCount = activeCount <= kMaxLayers ?
						activeCount : kMaxLayers;
					for (uint32_t i = 0; i < disp->preparedResolvedCount; i++) {
						disp->preparedResolvedIds[i] = activeList[i]->layerId;
						disp->preparedResolvedTypes[i] =
							static_cast<int32_t>(activeList[i]->resolvedCompType);
					}
					needFlushFb = true;
					if (devId == 0u && !disp->isVirtualWb)
						dijun_vdi_maybe_export_gamut_status(&disp->kms, rgbGamutGuard, 0);
					return HDF_OK;
				}
				clearPrefixAssign(pLen);
			}
		}

		bool anyProtected = false;
		for (uint32_t k = 0; k < activeCount; k++) {
			if (activeList[k]->isProtected != 0u) {
				anyProtected = true;
				break;
			}
		}
		if (anyProtected) {
			for (uint32_t k = 0; k < activeCount; k++) {
				activeList[k]->assignedPlane = -1;
				activeList[k]->assignedRchId = -1;
				activeList[k]->prebuiltFbId = 0u;
				RecordCompChangeLocked(*disp, *activeList[k],
					V1_0::COMPOSITION_DEVICE);
			}
			disp->forceProtectedBlackOnly = true;
			needFlushFb = false;
			if (devId == 0u && !disp->isVirtualWb)
				dijun_vdi_maybe_export_gamut_status(&disp->kms, rgbGamutGuard, 0);
			return HDF_OK;
		}
		for (uint32_t k = 0; k < activeCount; k++) {
			activeList[k]->assignedPlane = -1;
			activeList[k]->assignedRchId = -1;
			activeList[k]->prebuiltFbId = 0u;
			RecordCompChangeLocked(*disp, *activeList[k],
				V1_0::COMPOSITION_CLIENT);
		}
		needFlushFb = true;
		if (devId == 0u && !disp->isVirtualWb)
			dijun_vdi_maybe_export_gamut_status(&disp->kms, rgbGamutGuard, 0);
		return HDF_OK;
	} catch (...) {
		fail_line("PrepareDisplayLayers", "alloc", ENOMEM, HDF_FAIL);
		return HDF_FAIL;
	}
	return HDF_OK;
}

int32_t SetLayerAlpha(uint32_t devId, uint32_t layerId, const LayerAlpha &alpha)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->alpha = alpha.enGlobalAlpha ? static_cast<uint32_t>(alpha.gAlpha) * 257u : 65535u;
	return HDF_OK;
}

int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->dstRect = rect;
	return HDF_OK;
}

int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->srcRect = rect;
	return HDF_OK;
}

int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->zorder = zorder;
	return HDF_OK;
}

int32_t SetLayerPreMulti(uint32_t devId, uint32_t layerId, bool preMul)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->preMulti = preMul;
	return HDF_OK;
}

int32_t SetLayerTransformMode(uint32_t devId, uint32_t layerId, TransformType type)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->transform = type;
	return HDF_OK;
}

int32_t SetLayerDirtyRegion(uint32_t devId, uint32_t layerId,
	const std::vector<IRect> &rects)
{
	(void)rects;
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr || FindActiveLayer(*disp, layerId) == nullptr)
		return HDF_INVALID;
	return HDF_OK;
}

int32_t SetLayerVisibleRegion(uint32_t devId, uint32_t layerId,
	std::vector<IRect> &rects)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->hasVisibleRegion = 1u;
	if (rects.empty()) {
		slot->visibleRegionCount = 0u;
		slot->visibleRegionRect = {0, 0, 0, 0};
	} else if (rects.size() == 1u) {
		slot->visibleRegionCount = 1u;
		slot->visibleRegionRect = rects[0];
	} else {
		slot->visibleRegionCount = 2u;
		slot->visibleRegionRect = rects[0];
	}
	return HDF_OK;
}

int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer,
	int32_t fence)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr) {
		dijun_vdi_close_owned_fence(fence);
		return HDF_INVALID;
	}
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr) {
		dijun_vdi_close_owned_fence(fence);
		return HDF_INVALID;
	}
	if (devId == 0u)
		DrainLtpoInFlightLocked(state, true);
	dijun_vdi_invalidate_borrowed_fd(&disp->kms, slot->dupFd);
	CloseFdSafe(slot->dupFd);
	if (slot->acquireFence >= 0) {
		dijun_vdi_close_owned_fence(slot->acquireFence);
		slot->acquireFence = -1;
	}
	int32_t dupFd = -1;
	if (buffer.fd >= 0) {
		dupFd = dijun_sys_dup_cloexec(buffer.fd);
		if (dupFd < 0) {
			dijun_vdi_close_owned_fence(fence);
			return HDF_FAIL;
		}
	}
	slot->dupFd = dupFd;
	slot->acquireFence = fence;
	slot->width = buffer.width;
	slot->height = buffer.height;
	slot->stride = buffer.stride;
	slot->format = NormalizeComposerPixelFormat(buffer.format);
	slot->bufferSize = buffer.size > 0 ? static_cast<uint32_t>(buffer.size) : 0u;
	slot->dmtaCrop = {0, 0, 0, 0};
	slot->hasDmtaCrop = 0;
	slot->dmtaSliceH = 0u;
	slot->hasDmtaTail = 0u;
	slot->requiresCb1GpuReshape = 0u;
	slot->dyn_hdrProfile = 0u;
	slot->hasDynHdrRpuMeta = 0u;
	slot->modifier = dijun_bh_extract_drm_modifier(buffer);
	slot->dmabufSyncSkip = 0u;
	slot->dmabufCpuWrite = 0u;
	slot->isProtected = ((buffer.usage & kOhosUseProtected) != 0ULL) ? 1u : 0u;
	slot->dmtaRgbGamut = kRgbGamutUnknown;
	slot->dmtaNonStdTransfer = 0u;
	slot->dmtaColorParsed = 0u;
	slot->dmtaIgnoreAlpha = 0u;
	std::memset(&slot->dyn_hdrRpuMeta, 0, sizeof(slot->dyn_hdrRpuMeta));
	slot->hasCb1Cmv4Meta = 0u;
	std::memset(&slot->cb1Cmv4Meta, 0, sizeof(slot->cb1Cmv4Meta));
	if (IsComposerP010Format(slot->format) && !slot->explicitColorMeta) {
		slot->colorSpace = 2; /* BT.2020 HLG default (CAM-HDR-03) */
		slot->isHdrLayer = 1;
	}
	/*
	 * BUG-GFX-09 + #03-R3.3 DMTA v4 geometry contract:
	 * Always inspect trailing 4KB DMTA v4 page on video YUV buffers regardless of explicitColorMeta:
	 *   - DMTA_KEY_CROP_RECT (7) & DMTA_KEY_DIJUN_SLICE_H (0x444A5348) always parsed;
	 *   - DMTA_KEY_DYN_HDR_RPU (6) & DMTA_KEY_HDR_DYNAMIC (5) still gated by !slot->explicitColorMeta.
	 * Fallback to BufferHandle::reserve[base+4] ('DJMD') for slice_h if DMTA key is absent.
	 */
	{
		int isYuvProbe = 0;
		(void)dijun_vdi_pixel_format_to_drm(slot->format, &isYuvProbe);
		const bool isVideoYuv = (isYuvProbe != 0 || IsComposerP010Format(slot->format));
		const bool layerHasDjmd = dijun_bh_has_djmd_tag(buffer);
		const bool layerExplicitCpuWrite = (buffer.usage & kOhosUseCpuWriteMask) != 0ULL;
		bool layerCachedHeap = true;
		if (dupFd >= 0 && isVideoYuv && slot->isProtected == 0u) {
			struct stat st;
			const bool statOk = (::fstat(dupFd, &st) == 0 && st.st_size >= 8192);
			const uint64_t statBytes = statOk ? static_cast<uint64_t>(st.st_size) : 0ULL;
			const uint64_t probeSize = (buffer.size > 0) ?
				static_cast<uint64_t>(buffer.size) : statBytes;
			if (statOk && probeSize >= 8192ULL && (probeSize & 4095ULL) == 0ULL &&
			    probeSize <= statBytes) {
				void *mp = ::mmap(nullptr, 4096u, PROT_READ, MAP_SHARED, dupFd,
					static_cast<off_t>(probeSize - 4096ULL));
				if (mp != MAP_FAILED) {
					constexpr uint32_t kDmtaMagic = 0x444D5441u;
					constexpr uint32_t kDmtaVersion = 4u;
					constexpr uint32_t kDmtaKeyHdrDynamic = 5u;
					constexpr uint32_t kDmtaKeyDynHdrRpu = 6u;
					constexpr uint32_t kDmtaKeyCropRect = 7u;
					constexpr uint32_t kDmtaKeyDijunSliceH = 0x444A5348u;
					constexpr uint32_t kDmtaKeyDynHdrRoute = 0x444F5652u;
					constexpr size_t kDmtaArenaOffset = 32u + 32u * 12u;
					constexpr size_t kDmtaArenaSize = 4096u - kDmtaArenaOffset;

					const auto *u32 = static_cast<const uint32_t *>(mp);
					const auto *bytes = static_cast<const uint8_t *>(mp);
					const uint32_t magic = __atomic_load_n(&u32[0], __ATOMIC_ACQUIRE);
					const uint32_t ver = __atomic_load_n(&u32[1], __ATOMIC_ACQUIRE);
					const uint32_t seq1 = __atomic_load_n(&u32[3], __ATOMIC_ACQUIRE);
					if (magic == kDmtaMagic && ver == kDmtaVersion) {
						const uint32_t res0 = __atomic_load_n(&u32[6], __ATOMIC_ACQUIRE);
						const size_t effArenaSize = ((res0 & kDmtaFlagHasModTrailer) != 0u) ?
							(kDmtaArenaSize - kDmtaModTrailerSize) : kDmtaArenaSize;
						slot->hasDmtaTail = 1u;
						layerCachedHeap = (res0 & kDmtaFlagCachedHeap) != 0u;
						if (slot->bufferSize == 0u && probeSize <= 0xFFFFFFFFULL)
							slot->bufferSize = static_cast<uint32_t>(probeSize);
						if (!layerHasDjmd && (res0 & kDmtaFlagHasModTrailer) != 0u) {
							__atomic_thread_fence(__ATOMIC_ACQUIRE);
							uint64_t dmtaMod = DRM_FORMAT_MOD_LINEAR;
							if (ParseDmtaModifierTrailer(bytes, buffer.width, buffer.height,
								    buffer.stride, slot->format, probeSize, dmtaMod)) {
								slot->modifier = dmtaMod;
							} else {
								vlog("SetLayerBuffer dev=%u layer=%u dmta-mod-corrupt %dx%d stride=%d fmt=%d",
									devId, layerId, buffer.width, buffer.height,
									buffer.stride, slot->format);
								slot->modifier = DRM_FORMAT_MOD_INVALID;
							}
						}
					if ((seq1 & 1u) == 0u) {

						bool parsedDynHdrDirect = false;
						bool parsedRouteExplicitGpu = false;
						bool parsedRpuNeedCb1Gpu = false;
						bool parsedHasRealRpuMeta = false;
						uint32_t parsedRouteProfile = 0u;
						uint32_t parsedDynHdrProfile = 0u;
						bool parsedHdrDyn = false;
						bool parsedHasCrop = false;
						IRect parsedCrop{0, 0, 0, 0};
						uint32_t parsedSliceH = 0u;

						for (uint32_t k = 0u; k < 32u; k++) {
							const uint32_t *ent = u32 + 8u + k * 3u;
							const uint32_t eKey = ent[0];
							const uint16_t eOff = static_cast<uint16_t>(ent[1] & 0xFFFFu);
							const uint16_t eLen = static_cast<uint16_t>((ent[1] >> 16) & 0xFFFFu);
							const uint32_t eFlg = ent[2];
							if (eFlg != 1u || eLen == 0u)
								continue;
							if (static_cast<size_t>(eOff) + static_cast<size_t>(eLen) > effArenaSize)
								continue;
							const uint8_t *valPtr = bytes + kDmtaArenaOffset + eOff;
							if (eKey == kDmtaKeyDynHdrRoute && eLen >= 8u) {
								const uint32_t rProf = ReadLeU32(valPtr + 0u);
								const uint32_t rRoute = ReadLeU32(valPtr + 4u);
								parsedRouteProfile = rProf;
								if (rRoute == 2u || rProf == 5u || rProf == 71u) {
									parsedRouteExplicitGpu = true;
									parsedDynHdrDirect = false;
								} else if (rRoute == 1u && !parsedRouteExplicitGpu && !parsedRpuNeedCb1Gpu) {
									parsedDynHdrDirect = true;
									parsedDynHdrProfile = rProf;
									if (rProf == 81u || rProf == 82u || rProf == 84u)
										parsedHasRealRpuMeta = true;
								}
							} else if (eKey == kDmtaKeyDynHdrRpu && eLen >= 8u) {
								uint32_t rpuProf = 0u;
								const uint32_t rpuRoute = ClassifyDynHdrRpuPayloadForComposer(valPtr, eLen, &rpuProf);
								if (rpuRoute == 2u || rpuProf == 5u || rpuProf == 71u) {
									parsedRpuNeedCb1Gpu = true;
									parsedDynHdrDirect = false;
									parsedDynHdrProfile = rpuProf;
									parsedHasRealRpuMeta = false;
								} else if (!parsedRouteExplicitGpu && !parsedRpuNeedCb1Gpu && rpuRoute == 1u) {
									parsedDynHdrDirect = true;
									if (parsedDynHdrProfile == 0u)
										parsedDynHdrProfile = rpuProf;
									if (rpuProf == 81u || rpuProf == 82u || rpuProf == 84u)
										parsedHasRealRpuMeta = true;
								}
							} else if (eKey == kDmtaKeyHdrDynamic && eLen >= 4u) {
								parsedHdrDyn = true;
							} else if (eKey == kDmtaKeyCropRect && eLen >= 16u) {
								const int32_t cx = ReadLeI32(valPtr + 0u);
								const int32_t cy = ReadLeI32(valPtr + 4u);
								const int32_t cw = ReadLeI32(valPtr + 8u);
								const int32_t ch = ReadLeI32(valPtr + 12u);
								if (cx >= 0 && cy >= 0 && cw > 0 && ch > 0 &&
								    static_cast<int64_t>(cx) + static_cast<int64_t>(cw) <= static_cast<int64_t>(buffer.width) &&
								    static_cast<int64_t>(cy) + static_cast<int64_t>(ch) <= static_cast<int64_t>(buffer.height)) {
									parsedCrop = {cx, cy, cw, ch};
									parsedHasCrop = true;
								}
							} else if (eKey == kDmtaKeyDijunSliceH && eLen >= 4u) {
								const uint32_t shVal = ReadLeU32(valPtr);
								if (shVal > 0u)
									parsedSliceH = shVal;
							}
						}
						__atomic_thread_fence(__ATOMIC_ACQUIRE);
						const uint32_t seq2 = __atomic_load_n(&u32[3], __ATOMIC_ACQUIRE);
						if (seq2 == seq1) {
							const int prevDynHdr = disp->kms.spatial_dap_vision_active;
							const int prevHdrVivid = disp->kms.hdr_vivid_active;
							if (parsedRouteExplicitGpu || parsedRpuNeedCb1Gpu) {
								/* Profile 5 (IPT-PQ-C2) & Profile 7 FEL MUST NEVER leak to BT.2020 PQ
								 * DPU direct scanout, even when render_service sets explicitColorMeta=1. */
								slot->dyn_hdrProfile = parsedRouteExplicitGpu ? parsedRouteProfile : parsedDynHdrProfile;
								slot->requiresCb1GpuReshape = 1u;
								slot->isHdrLayer = 0;
								slot->hasDynHdrRpuMeta = 0u;
							} else if (parsedDynHdrDirect && parsedHasRealRpuMeta &&
								   (parsedDynHdrProfile == 81u || parsedDynHdrProfile == 82u ||
								    parsedDynHdrProfile == 84u)) {
								slot->hasDynHdrRpuMeta = 1u;
								slot->dyn_hdrRpuMeta.profile = parsedDynHdrProfile;
								slot->dyn_hdrRpuMeta.is_encrypted_drm = 0u;
								slot->dyn_hdrRpuMeta.pic_mode = 0u;
								slot->dyn_hdrRpuMeta.l1_min_pq = 12u;
								slot->dyn_hdrRpuMeta.l1_max_pq = (parsedDynHdrProfile == 84u) ? 3079u : 3400u;
								slot->dyn_hdrRpuMeta.l1_avg_pq = 1400u;
								if (!slot->explicitColorMeta) {
									slot->dyn_hdrProfile = parsedDynHdrProfile;
									slot->colorSpace = (parsedDynHdrProfile == 84u) ? 2 : 3;
									slot->isHdrLayer = 1;
									if (slot->hdrHeadroom < 2.5f)
										slot->hdrHeadroom = 2.5f;
									disp->kms.spatial_dap_vision_active = 1;
								}
								if (parsedHdrDyn && !slot->explicitColorMeta) {
									if (slot->colorSpace < 2)
										slot->colorSpace = 2;
									slot->isHdrLayer = 1;
									disp->kms.hdr_vivid_active = 1;
								}
							} else if (!slot->explicitColorMeta) {
								slot->dyn_hdrProfile = parsedDynHdrProfile;
								if (parsedDynHdrDirect) {
									slot->colorSpace = (parsedDynHdrProfile == 84u) ? 2 : 3;
									slot->isHdrLayer = 1;
									if (slot->hdrHeadroom < 2.5f)
										slot->hdrHeadroom = 2.5f;
									disp->kms.spatial_dap_vision_active = 1;
								}
								if (parsedHdrDyn) {
									if (slot->colorSpace < 2)
										slot->colorSpace = 2;
									slot->isHdrLayer = 1;
									disp->kms.hdr_vivid_active = 1;
								}
							}
							if (parsedHasCrop) {
								slot->dmtaCrop = parsedCrop;
								slot->hasDmtaCrop = 1;
							}
							if (parsedSliceH > 0u)
								slot->dmtaSliceH = parsedSliceH;
							if (disp->kms.spatial_dap_vision_active != prevDynHdr ||
							    disp->kms.hdr_vivid_active != prevHdrVivid) {
								const uint32_t prevPostpqDef = disp->kms.postpq_deferred_count;
								(void)dijun_vdi_refresh_color_postpq(&disp->kms);
								if (devId == 0u &&
								    disp->kms.postpq_deferred_count != prevPostpqDef &&
								    ShouldArmPostpqFlushLocked(disp->kms))
									SignalLtpoFrameActivity(state, 64u);
							}
						}
					}
					}
					(void)::munmap(mp, 4096u);
				}
			}
			if (slot->dmtaSliceH == 0u)
				slot->dmtaSliceH = dijun_bh_extract_slice_height(buffer);
		} else if (dupFd >= 0 && !isVideoYuv && slot->isProtected == 0u) {
			DmtaTailProbeResult pr;
			ProbeDmtaTailPage(dupFd, buffer.width, buffer.height, buffer.stride,
				slot->format, buffer.size, pr);
			if (pr.hasDmta) {
				slot->hasDmtaTail = 1u;
				layerCachedHeap = pr.cachedHeap;
				if (slot->bufferSize == 0u && pr.probeSize <= 0xFFFFFFFFULL)
					slot->bufferSize = static_cast<uint32_t>(pr.probeSize);
				if (pr.hasModTrailer) {
					if (!pr.modTrailerValid) {
						vlog("SetLayerBuffer dev=%u layer=%u dmta-mod-corrupt %dx%d stride=%d fmt=%d",
							devId, layerId, buffer.width, buffer.height,
							buffer.stride, slot->format);
						slot->modifier = DRM_FORMAT_MOD_INVALID;
					} else if (!layerHasDjmd) {
						slot->modifier = pr.modifier;
					} else if (slot->modifier != pr.modifier) {
						vlog("SetLayerBuffer dev=%u layer=%u dmta-djmd-mod-mismatch djmd=0x%llx dmta=0x%llx",
							devId, layerId,
							static_cast<unsigned long long>(slot->modifier),
							static_cast<unsigned long long>(pr.modifier));
						slot->modifier = DRM_FORMAT_MOD_INVALID;
					}
				}
				if (pr.hasColorSpace) {
					slot->dmtaRgbGamut = pr.rgbGamutClass;
					slot->dmtaNonStdTransfer = pr.nonStdTransfer;
					slot->dmtaColorParsed = 1u;
				}
				if (pr.ignorePixelAlpha)
					slot->dmtaIgnoreAlpha = 1u;
			}
		}
		const bool skipLayerSync = (slot->isProtected != 0u) ||
			(slot->modifier != DRM_FORMAT_MOD_LINEAR) || isVideoYuv ||
			(slot->hasDmtaTail != 0u && !layerCachedHeap) ||
			(buffer.usage != 0ULL && !layerExplicitCpuWrite);
		slot->dmabufSyncSkip = skipLayerSync ? 1u : 0u;
		slot->dmabufCpuWrite = (slot->isProtected == 0u && !skipLayerSync && layerExplicitCpuWrite) ? 1u : 0u;
	}
	slot->bufferSet = dupFd >= 0;
	slot->bufferSeq++;
	if (!disp->isVirtualWb && !disp->kms.is_external && dupFd >= 0)
		disp->kms.frame_prepare_in_flight = 1u;
	RefreshSlotStreamStateLocked(*disp);
	return HDF_OK;
}

int32_t ClearLayerBuffer(uint32_t devId, uint32_t layerId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	if (devId == 0u)
		DrainLtpoInFlightLocked(state, true);
	dijun_vdi_invalidate_borrowed_fd(&disp->kms, slot->dupFd);
	CloseFdSafe(slot->dupFd);
	if (slot->acquireFence >= 0) {
		dijun_vdi_close_owned_fence(slot->acquireFence);
		slot->acquireFence = -1;
	}
	slot->bufferSize = 0u;
	slot->dmtaCrop = {0, 0, 0, 0};
	slot->hasDmtaCrop = 0;
	slot->dmtaSliceH = 0u;
	slot->hasDmtaTail = 0u;
	slot->requiresCb1GpuReshape = 0u;
	slot->dyn_hdrProfile = 0u;
	slot->hasDynHdrRpuMeta = 0u;
	slot->dmabufSyncSkip = 0u;
	slot->dmabufCpuWrite = 0u;
	slot->isProtected = 0u;
	slot->dmtaRgbGamut = kRgbGamutUnknown;
	slot->dmtaNonStdTransfer = 0u;
	slot->dmtaColorParsed = 0u;
	slot->dmtaIgnoreAlpha = 0u;
	std::memset(&slot->dyn_hdrRpuMeta, 0, sizeof(slot->dyn_hdrRpuMeta));
	slot->hasCb1Cmv4Meta = 0u;
	std::memset(&slot->cb1Cmv4Meta, 0, sizeof(slot->cb1Cmv4Meta));
	slot->bufferSet = false;
	slot->bufferSeq++;
	RefreshSlotStreamStateLocked(*disp);
	return HDF_OK;
}

int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId,
	V1_0::CompositionType type)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->requestedCompType = type;
	return HDF_OK;
}

int32_t SetLayerBlendType(uint32_t devId, uint32_t layerId, BlendType type)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->blendType = type;
	return HDF_OK;
}

int32_t SetLayerMaskInfo(uint32_t devId, uint32_t layerId, const MaskInfo maskInfo)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->maskInfo = maskInfo;
	return HDF_OK;
}

int32_t SetLayerColor(uint32_t devId, uint32_t layerId, const LayerColor &layerColor)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);

	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return HDF_INVALID;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	if (slot == nullptr)
		return HDF_INVALID;
	slot->solidColor = layerColor;
	return HDF_OK;
}

} // extern "C"

__attribute__((constructor)) static void DijunVdiLoad(void)
{
	Dl_info info;
	const char *map_name = "?";
	void *base = nullptr;
	int dlrc;

	vlog("enter constructor");
	std::memset(&info, 0, sizeof(info));
	dlrc = dladdr(reinterpret_cast<void *>(&DijunVdiLoad), &info);
	if (dlrc != 0) {
		if (info.dli_fname != nullptr)
			map_name = info.dli_fname;
		base = info.dli_fbase;
	}
	vlog("dlopen note=constructor pid=%d uid=%d dladdr=%d link_map=%s base=%p",
		dijun_sys_getpid(), dijun_sys_getuid(), dlrc, map_name, base);
	judge_ok("ctor_done", "dladdr=%d link_map=%s", dlrc, map_name);
	StartHotplugProbe();
}

__attribute__((destructor)) static void DijunVdiUnload(void)
{
	dump_state("unload_state");
	if (g_hotplug_calls.load() == 0)
		vlog("unload_no_hotplug ret=0 errno=0 detail=RegHotPlugCallback never called "
			"note=host-dlclosed-before-any-entry");
	else if (g_hotplug_reported.load() == 0)
		vlog("unload_no_hotplug ret=0 errno=0 detail=RegHotPlugCallback called "
			"hotplug_reported=0 note=connected-never-delivered");
#if DIJUN_PROBE_RETRY_JOIN
	if (!StopAndJoinWorkers()) {
		vlog("unload unsupported reason=worker-join-failed note=fini-cannot-refuse-dlclose");
		judge_line("unload", 0, 0, "step=worker-join-failed note=return-without-fini");
		return;
	}
#endif
	VdiState &state = State();

#if !DIJUN_PROBE_RETRY_JOIN
	StopBacklightWorker();
	StopLtpoPhaseBWorker();
	g_unloading.store(1);
	for (int i = 0; i < 30 && g_retry_alive.load() != 0; i++)
		ProbeSleepMs(50);
#endif
	PendingVBlankRelease unloadReleases[kMaxDisplays]{};
	{
		std::lock_guard<std::mutex> vguard(state.vsyncLock);
		for (uint32_t d = 0; d < kMaxDisplays; d++) {
			unloadReleases[d].refBase = state.vblankRefBase[d];
			unloadReleases[d].data = state.vblankData[d];
			unloadReleases[d].owner = &state.vblankData[d];
			unloadReleases[d].retained = state.vblankDataRetained[d];
			state.vblank[d] = nullptr;
			state.vblankData[d] = nullptr;
			state.vblankRefBase[d] = nullptr;
			state.vblankDataRetained[d] = false;
		}
	}
	for (uint32_t d = 0; d < kMaxDisplays; d++)
		ReleasePendingVBlank(unloadReleases[d]);
	{
		std::lock_guard<std::mutex> cguard(state.cbLock);
		state.refreshCb = nullptr;
		state.refreshData = nullptr;
		state.hwcEventCb = nullptr;
		state.hwcEventData = nullptr;
		state.seamlessCb = nullptr;
		state.seamlessData = nullptr;
		state.vblankIdleCb = nullptr;
		state.vblankIdleData = nullptr;
	}
	{
		std::lock_guard<std::mutex> guard(state.lock);
		ClearAllBuffersAndFences(state);
		dijun_vdi_wb_fini(&state.wbEngine, state.displays[0].kms.fd);
		if (state.displays[1].kms.init_state > 0 || state.displays[1].hwConnected) {
			dijun_vdi_detach_external(&state.displays[1].kms);
			dijun_vdi_clear_dp_edid_audio();
			state.displays[1].hwConnected = false;
			state.displays[1].connected = false;
		}
	}
	vlog("unload, closing card0 fd");
	dijun_vdi_fini(&state.displays[0].kms);
	judge_line("unload", 0, 0, "step=fini-done fd_closed=1");
}

#ifdef DIJUN_HOST_TEST
extern "C" {

uint64_t dijun_vdi_get_stale_mixed_hold_count_for_test(uint32_t devId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	return disp != nullptr ? disp->staleMixedHoldCount : 0ULL;
}

uint64_t dijun_vdi_get_stale_mixed_hold_total_for_test(uint32_t devId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	return disp != nullptr ? disp->staleMixedHoldTotal : 0ULL;
}

int dijun_vdi_set_layer_visible_for_test(uint32_t devId, uint32_t layerId, int visible)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	VdiLayer *slot = disp != nullptr ? FindActiveLayer(*disp, layerId) : nullptr;
	if (slot == nullptr)
		return -EINVAL;
	slot->visible = (visible != 0);
	return 0;
}

void dijun_vdi_set_color_state_path_for_test(uint32_t devId, const char *path)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = (devId < kMaxDisplays) ? &state.displays[devId] : nullptr;
	if (disp != nullptr)
		dijun_vdi_set_color_state_path(&disp->kms, path);
}

int dijun_vdi_get_color_effect_state_for_test(uint32_t devId, int *outActive,
	int *outBypassed, uint32_t *outSeq, int32_t *outColorMode,
	int32_t *outXccMode, int32_t outMat[9])
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = (devId < kMaxDisplays) ? &state.displays[devId] : nullptr;
	if (disp == nullptr)
		return -EINVAL;
	if (outActive != nullptr)
		*outActive = disp->kms.effect_matrix_active;
	if (outBypassed != nullptr)
		*outBypassed = disp->kms.effect_hdr_bypassed;
	if (outSeq != nullptr)
		*outSeq = disp->kms.effect_state_seq;
	if (outColorMode != nullptr)
		*outColorMode = disp->kms.effect_color_mode;
	if (outXccMode != nullptr)
		*outXccMode = disp->kms.effect_xcc_mode;
	if (outMat != nullptr)
		std::memcpy(outMat, disp->kms.effect_matrix_cfg.matrix, sizeof(int32_t) * 9u);
	return 0;
}

int dijun_vdi_reload_color_effect_for_test(uint32_t devId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = (devId < kMaxDisplays) ? &state.displays[devId] : nullptr;
	if (disp == nullptr)
		return -EINVAL;
	return dijun_vdi_reload_color_effect_state(&disp->kms);
}

struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId)
{
	VdiState &state = State();
	return (devId < kMaxDisplays) ? &state.displays[devId].kms : nullptr;
}

int32_t dijun_vdi_get_layer_is_hdr_for_test(uint32_t devId, uint32_t layerId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return -1;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	return slot != nullptr ? slot->isHdrLayer : -1;
}

int32_t dijun_vdi_get_layer_color_space_for_test(uint32_t devId, uint32_t layerId)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	DisplaySlot *disp = GetDisplayLocked(state, devId);
	if (disp == nullptr)
		return -1;
	VdiLayer *slot = FindActiveLayer(*disp, layerId);
	return slot != nullptr ? slot->colorSpace : -1;
}

void dijun_vdi_run_ltpo_idle_stepdown_for_test(void)
{
	RunLtpoDailyIdleStepdown(State());
}

void dijun_vdi_get_postpq_stats_for_test(uint32_t devId, int *outDirty,
	uint32_t *outDeferred, uint32_t *outFlushed)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (devId >= kMaxDisplays)
		return;
	const struct dijun_vdi &kms = state.displays[devId].kms;
	if (outDirty != nullptr)
		*outDirty = kms.color_transform_dirty;
	if (outDeferred != nullptr)
		*outDeferred = kms.postpq_deferred_count;
	if (outFlushed != nullptr)
		*outFlushed = kms.postpq_flush_count;
}

void dijun_vdi_set_rgb_gamut_guard_override_for_test(int val)
{
	g_rgbGamutGuardOverride.store(val, std::memory_order_relaxed);
}

void dijun_vdi_get_gamut_afbc_stats_for_test(uint32_t devId,
	uint32_t *outGamutClientFallbacks, uint32_t *outGamutHwAllowed,
	uint32_t *outAfbcClientFallbacks, uint32_t *outVsyncShortDrops)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (devId >= kMaxDisplays)
		return;
	const struct dijun_vdi &kms = state.displays[devId].kms;
	if (outGamutClientFallbacks != nullptr)
		*outGamutClientFallbacks = kms.rgb_gamut_client_fallbacks;
	if (outGamutHwAllowed != nullptr)
		*outGamutHwAllowed = kms.rgb_gamut_hw_allowed;
	if (outAfbcClientFallbacks != nullptr)
		*outAfbcClientFallbacks = kms.afbc_overlay_client_fallbacks;
	if (outVsyncShortDrops != nullptr)
		*outVsyncShortDrops = __atomic_load_n(&kms.vsync_short_jitter_drops, __ATOMIC_RELAXED);
}

void dijun_vdi_get_blend_gamut_stats_for_test(uint32_t devId,
	uint32_t *outBlendSrcoverPremulti, uint32_t *outDmtaIgnoreAlpha,
	uint32_t *outStatusWrites)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (devId >= kMaxDisplays)
		return;
	const struct dijun_vdi &kms = state.displays[devId].kms;
	if (outBlendSrcoverPremulti != nullptr)
		*outBlendSrcoverPremulti = kms.blend_srcover_premulti_cnt;
	if (outDmtaIgnoreAlpha != nullptr)
		*outDmtaIgnoreAlpha = kms.dmta_ignore_alpha_cnt;
	if (outStatusWrites != nullptr)
		*outStatusWrites = kms.gamut_status_writes;
}

void dijun_vdi_set_gamut_status_path_for_test(uint32_t devId, const char *path)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (devId >= kMaxDisplays)
		return;
	struct dijun_vdi &kms = state.displays[devId].kms;
	if (path == nullptr || path[0] == '\0') {
		kms.gamut_status_path_override[0] = '\0';
	} else {
		(void)snprintf(kms.gamut_status_path_override,
			sizeof(kms.gamut_status_path_override), "%s", path);
	}
	kms.gamut_status_last_write_ms = 0ULL;
	kms.gamut_status_last_sig = 0ULL;
	kms.gamut_status_writes = 0u;
}

int dijun_vdi_vsync_pacer_step_for_test(uint64_t nominalPeriodNs,
	const uint64_t *eventTsNs, const uint8_t *eventKind, size_t count,
	uint64_t *outEmitTsNs, size_t *outEmitCount, uint32_t *outShortDrops)
{
	if (eventTsNs == nullptr || eventKind == nullptr ||
	    outEmitTsNs == nullptr || outEmitCount == nullptr)
		return -EINVAL;
	DijunVsyncPacer p{};
	p.Reset(nominalPeriodNs, count > 0u ? eventTsNs[0] : 0ULL);
	size_t emitted = 0u;
	for (size_t i = 0u; i < count; i++) {
		uint64_t ts = 0ULL;
		if (eventKind[i] == 0u) { /* HW TE */
			if (p.OnHwTe(eventTsNs[i], ts))
				outEmitTsNs[emitted++] = ts;
		} else if (eventKind[i] == 1u) { /* Idle synthetic tick */
			if (p.OnIdleTick(eventTsNs[i], ts))
				outEmitTsNs[emitted++] = ts;
		} else if (eventKind[i] == 2u) { /* Period switch: eventTsNs[i] holds newPeriod */
			const uint64_t nowTs = (emitted > 0u) ? outEmitTsNs[emitted - 1u] : 0ULL;
			p.OnPeriodChange(eventTsNs[i], nowTs);
		} else if (eventKind[i] == 3u) { /* Query idle deadline at eventTsNs[i] */
			outEmitTsNs[emitted++] = p.ComputeIdleDeadlineNs(eventTsNs[i]);
		}
	}
	*outEmitCount = emitted;
	if (outShortDrops != nullptr)
		*outShortDrops = p.shortJitterDrops;
	return 0;
}

void dijun_vdi_set_veu_sys_ops_for_test(uint32_t devId, const struct dijun_veu_sys_ops *ops)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (devId >= kMaxDisplays)
		return;
	dijun_veu_set_sys_ops(&state.displays[devId].kms.veu_ctx, ops);
}

void dijun_vdi_get_p2_1a_stats_for_test(uint32_t devId,
	uint32_t *outVeuHits, uint32_t *outVeuFallbacks,
	uint32_t *outHistEvents, uint32_t *outGammaCreates,
	int *outAdaptiveLutId, uint32_t *outCmv4Calls)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	if (devId >= kMaxDisplays)
		return;
	const struct dijun_vdi &kms = state.displays[devId].kms;
	if (outVeuHits != nullptr)
		*outVeuHits = kms.veu_offload_hits;
	if (outVeuFallbacks != nullptr)
		*outVeuFallbacks = kms.veu_offload_fallbacks;
	if (outHistEvents != nullptr)
		*outHistEvents = kms.hist_events_consumed;
	if (outGammaCreates != nullptr)
		*outGammaCreates = kms.post_gamma_blob_creates;
	if (outAdaptiveLutId != nullptr)
		*outAdaptiveLutId = kms.adaptive_hdr_last_lut_id;
	if (outCmv4Calls != nullptr)
		*outCmv4Calls = kms.cb1_cmv4_apply_calls;
}

int dijun_vdi_fod_early_preon_start_for_test(const char *path)
{
	if (path == nullptr || path[0] != '/')
		return -EINVAL;
	VdiState &state = State();
	StopFodEarlyPreOnWorker(state);
	std::lock_guard<std::mutex> lguard(state.ltpoLock);
	state.ltpoStopRequested = false;
	StartFodEarlyPreOnWorkerLocked(state, path);
	return state.fodPreonThreadStarted ? 0 : -EIO;
}

void dijun_vdi_fod_early_preon_stop_for_test(void)
{
	StopFodEarlyPreOnWorker(State());
}

int dijun_vdi_early_pre_on_zero_bl_for_test(uint32_t ttlMs)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi &kms = state.displays[0].kms;
	kms.vblank_gate_cb = OnKmsVblankGate;
	kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
	kms.urgent_wake_cb = OnKmsUrgentWakePending;
	kms.urgent_wake_user = &state;
	int rc = dijun_vdi_early_pre_on_zero_bl(&kms, ttlMs);
	state.fpAnimActiveFlag.store(kms.fp_anim_active != 0u, std::memory_order_release);
	state.fpAnimStepStartMs.store(kms.fp_anim_step_start_ms, std::memory_order_release);
	state.earlyPreOnActiveFlag.store(kms.early_pre_on_active != 0u, std::memory_order_release);
	return rc;
}

int dijun_vdi_get_r11_fp_anim_flag_for_test(void)
{
	return State().fpAnimActiveFlag.load(std::memory_order_acquire) ? 1 : 0;
}

int dijun_vdi_early_pre_on_check_timeout_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi &kms = state.displays[0].kms;
	kms.vblank_gate_cb = OnKmsVblankGate;
	kms.vblank_gate_user = reinterpret_cast<void *>(static_cast<uintptr_t>(0u));
	int rc = dijun_vdi_early_pre_on_check_timeout(&kms);
	state.earlyPreOnActiveFlag.store(kms.early_pre_on_active != 0u, std::memory_order_release);
	return rc;
}

void dijun_vdi_get_r11_early_preon_stats_for_test(uint32_t *outActive,
	uint32_t *outCount, uint32_t *outPromoted,
	uint32_t *outTimeoutReclaims, uint32_t *outRejected)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outActive != nullptr)
		*outActive = kms.early_pre_on_active;
	if (outCount != nullptr)
		*outCount = kms.early_pre_on_count;
	if (outPromoted != nullptr)
		*outPromoted = kms.early_pre_on_promoted_count;
	if (outTimeoutReclaims != nullptr)
		*outTimeoutReclaims = kms.early_pre_on_timeout_reclaim_count;
	if (outRejected != nullptr)
		*outRejected = kms.early_pre_on_rejected_count;
}

void dijun_vdi_get_r12_early_preon_ext_stats_for_test(uint32_t *outSpeculative,
	uint32_t *outCancels)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	const struct dijun_vdi &kms = state.displays[0].kms;
	if (outSpeculative != nullptr)
		*outSpeculative = kms.early_pre_on_speculative;
	if (outCancels != nullptr)
		*outCancels = kms.early_pre_on_cancel_count;
}

void dijun_vdi_reset_r11_early_preon_stats_for_test(void)
{
	VdiState &state = State();
	std::lock_guard<std::mutex> guard(state.lock);
	struct dijun_vdi &kms = state.displays[0].kms;
	kms.early_pre_on_count = 0u;
	kms.early_pre_on_promoted_count = 0u;
	kms.early_pre_on_timeout_reclaim_count = 0u;
	kms.early_pre_on_rejected_count = 0u;
	kms.early_pre_on_cancel_count = 0u;
}

} // extern "C"
#endif
