/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Alpha R4-B1 Comprehensive Host Regression & Concurrency Suite:
 *   1. R4-07: DP-1 W44-P1 1:1 zero-scale default (rs_hotplug), 4-tier runtime switch
 *      (rs_hotplug / vdi_noscale_1to1 / vdi_scaler_linear / vdi_scaler_afbc),
 *      ATOMIC_TEST_ONLY errno=22 safe fallback, 2s throttled diag snapshot,
 *      DP audio & inner DSI PostPQ isolation, close(card0)==0.
 *   2. R4-08B: SetDisplayPowerStatus full status matrix (0/1/2/3/4/5/7/8 -> 0,
 *      6/9/-1 -> -5), OFF_FAKE(4) & OFF(3) strict BRI=0 sync barrier, self-contained
 *      pure-C11 PNG decoder (color types 0/2/3/4/6, filters 0..4, bit depths 1/2/4/8,
 *      real .130 12-frame res/black/ PNGs, dynamic 1..30 frame enumeration, corrupt/bomb
 *      fail-safe), physical center lock y=782 ((720,2502) @ 1440x3200), oled_hbm_spot==0,
 *      aod_ipc.sock FP_PRESS(8)/FP_RELEASE(9) playback & cleanup, zero memory/FD leak.
 *   3. P0-1: PrePQ tm_blob/y2r/scaler content-dedup cache (hit rate + zero leak),
 *      lock-decoupled non-zero backlight coalescing under active Commit (zero wait on
 *      state.lock) + reverse Commit non-blocking under slow backlight write, and
 *      high-frequency concurrent BRI>0 + Commit + BRI=0/OFF/OFF_FAKE TSan stress
 *      proving backlight_hw ALWAYS converges to 0 with backlight_writes_while_panel_off==0.
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fstream>
#include <mutex>
#include <string>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_aod_renderer.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
namespace V1_1 = OHOS::HDI::Display::Composer::V1_1;
namespace V1_4 = OHOS::HDI::Display::Composer::V1_4;
using OHOS::HDI::Display::Composer::HotPlugCallback;
using OHOS::HDI::Display::Composer::V1_0::DisplayCapability;
using OHOS::HDI::Display::Composer::V1_0::HDRMetaData;
using OHOS::HDI::Display::Composer::V1_0::IRect;
using OHOS::HDI::Display::Composer::V1_0::LayerInfo;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t GetDisplayCapability(uint32_t devId, DisplayCapability &info);
int32_t GetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus &status);
int32_t GetPanelPowerStatus(uint32_t devId, V1_4::PanelPowerStatus &status);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);
int32_t CreateLayer(uint32_t devId, const LayerInfo &layerInfo, uint32_t &layerId);
int32_t DestroyLayer(uint32_t devId, uint32_t layerId);
int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer, int32_t fence);
int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder);
int32_t SetLayerTransformMode(uint32_t devId, uint32_t layerId, V1_0::TransformType type);
int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, V1_0::CompositionType type);
int32_t SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId,
	const std::string &key, const std::vector<int8_t> &value);
int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence);
int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb);
int32_t GetDisplayCompChange(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &types);
int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &fences);
int32_t Commit(uint32_t devId, int32_t &fence);
int32_t SetHdrMetaData(uint32_t devId, const std::vector<HDRMetaData> &metaData);

void dijun_vdi_notify_hpd_event_for_test(void);
void dijun_vdi_set_dp_extended_override_for_test(int val);
void dijun_vdi_set_dp_mirror_mode_override_for_test(int val);
void dijun_vdi_set_fp_anim_paths_for_test(const char *rootDir, const char *themeOverride);
int dijun_vdi_fp_anim_step_for_test(void);
void dijun_vdi_get_fp_anim_stats_for_test(uint32_t *outActive, uint32_t *outFrameCount,
	uint32_t *outFramesCommitted, int32_t *outCenterX, int32_t *outCenterY,
	uint32_t *outHbmSpot, uint32_t *outStartCount, uint32_t *outStopCount);
int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath);
void dijun_vdi_ltpo_daily_step_for_test(void);
void dijun_vdi_ltpo_phaseb_tick_for_test(void);
void dijun_vdi_flush_backlight_worker_for_test(void);
void dijun_vdi_get_p01_stats_for_test(uint32_t *outAsyncEnq, uint32_t *outAsyncCoalesced,
	uint32_t *outAsyncFlushed, uint32_t *outDirectUnlocked, uint32_t *outSyncBarriers,
	uint32_t *outTmCreates, uint32_t *outTmCacheHits,
	uint32_t *outDpDiagSnapshots, uint32_t *outDpAfbcSkips);
int32_t dijun_vdi_entry_set_color_transform(uint32_t devId, const float *matrix, uint32_t count);
}

namespace {

int g_checks = 0;
int g_fails = 0;

void check(bool cond, const char *msg)
{
	g_checks++;
	if (cond) {
		std::printf("PASS %s\n", msg);
	} else {
		g_fails++;
		std::printf("FAIL %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *dir = ::opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	int count = 0;
	while (struct dirent *ent = ::readdir(dir)) {
		if (ent->d_name[0] == '.')
			continue;
		count++;
	}
	::closedir(dir);
	return count;
}

struct ScopedBh {
	std::vector<uint8_t> storage;
	BufferHandle *p;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ULL)
	{
		const uint32_t rInts = mod != 0ULL ? 3u : 0u;
		storage.resize(sizeof(BufferHandle) + rInts * sizeof(int32_t), 0u);
		p = reinterpret_cast<BufferHandle *>(storage.data());
		p->fd = fd;
		p->width = w;
		p->stride = stride;
		p->height = h;
		p->size = stride * h;
		p->format = fmt;
		p->usage = 0u;
		p->reserveFds = 0u;
		p->reserveInts = rInts;
		if (mod != 0ULL) {
			p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
			p->reserve[1] = static_cast<int32_t>(mod & 0xFFFFFFFFULL);
			p->reserve[2] = static_cast<int32_t>((mod >> 32u) & 0xFFFFFFFFULL);
		}
	}
};

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> layers;
	std::vector<int32_t> fences;
	if (GetDisplayReleaseFence(devId, layers, fences) == 0) {
		for (int32_t f : fences) {
			if (f >= 0)
				(void)dijun_sys_close(f);
		}
	}
}

std::mutex g_hpMu;
std::vector<std::pair<uint32_t, bool>> g_hpList;

void OnHotPlug(uint32_t devId, bool connected, void *)
{
	std::lock_guard<std::mutex> lk(g_hpMu);
	g_hpList.push_back({devId, connected});
}

bool WaitHotPlugEvent(uint32_t devId, bool wantConn, int timeoutMs = 400)
{
	const int iters = timeoutMs / 5;
	for (int i = 0; i < iters; i++) {
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			for (const auto &ev : g_hpList) {
				if (ev.first == devId && ev.second == wantConn)
					return true;
			}
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
	return false;
}

/* ---------- Minimal deterministic uncompressed-DEFLATE PNG writer for unit tests ---------- */

uint32_t Crc32Update(uint32_t crc, const uint8_t *buf, size_t len)
{
	uint32_t c = crc ^ 0xFFFFFFFFu;
	for (size_t i = 0; i < len; i++) {
		c ^= buf[i];
		for (int b = 0; b < 8; b++)
			c = (c >> 1u) ^ (0xEDB88320u & (0u - (c & 1u)));
	}
	return c ^ 0xFFFFFFFFu;
}

uint32_t Adler32(const uint8_t *buf, size_t len)
{
	uint32_t s1 = 1u;
	uint32_t s2 = 0u;
	for (size_t i = 0; i < len; i++) {
		s1 = (s1 + buf[i]) % 65521u;
		s2 = (s2 + s1) % 65521u;
	}
	return (s2 << 16u) | s1;
}

void AppendBe32(std::vector<uint8_t> &out, uint32_t v)
{
	out.push_back(static_cast<uint8_t>((v >> 24u) & 0xFFu));
	out.push_back(static_cast<uint8_t>((v >> 16u) & 0xFFu));
	out.push_back(static_cast<uint8_t>((v >> 8u) & 0xFFu));
	out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void AppendPngChunk(std::vector<uint8_t> &png, const char type[4], const std::vector<uint8_t> &data)
{
	AppendBe32(png, static_cast<uint32_t>(data.size()));
	const size_t tStart = png.size();
	png.insert(png.end(), type, type + 4);
	png.insert(png.end(), data.begin(), data.end());
	const uint32_t crc = Crc32Update(0u, png.data() + tStart, 4u + data.size());
	AppendBe32(png, crc);
}

std::vector<uint8_t> ZlibStore(const std::vector<uint8_t> &raw)
{
	std::vector<uint8_t> z;
	z.push_back(0x78u);
	z.push_back(0x01u);
	size_t off = 0u;
	while (off < raw.size() || raw.empty()) {
		size_t chunk = raw.size() - off;
		if (chunk > 65535u)
			chunk = 65535u;
		const bool finalBlk = (off + chunk >= raw.size());
		z.push_back(finalBlk ? 0x01u : 0x00u);
		const uint16_t len16 = static_cast<uint16_t>(chunk);
		const uint16_t nlen16 = static_cast<uint16_t>(~len16);
		z.push_back(static_cast<uint8_t>(len16 & 0xFFu));
		z.push_back(static_cast<uint8_t>((len16 >> 8u) & 0xFFu));
		z.push_back(static_cast<uint8_t>(nlen16 & 0xFFu));
		z.push_back(static_cast<uint8_t>((nlen16 >> 8u) & 0xFFu));
		if (chunk > 0u)
			z.insert(z.end(), raw.begin() + static_cast<ptrdiff_t>(off),
				raw.begin() + static_cast<ptrdiff_t>(off + chunk));
		off += chunk;
		if (finalBlk)
			break;
	}
	AppendBe32(z, Adler32(raw.data(), raw.size()));
	return z;
}

uint8_t PaethByte(int a, int b, int c)
{
	int p = a + b - c;
	int pa = p - a; if (pa < 0) pa = -pa;
	int pb = p - b; if (pb < 0) pb = -pb;
	int pc = p - c; if (pc < 0) pc = -pc;
	if (pa <= pb && pa <= pc) return static_cast<uint8_t>(a);
	if (pb <= pc) return static_cast<uint8_t>(b);
	return static_cast<uint8_t>(c);
}

std::vector<uint8_t> BuildTestPng(uint32_t w, uint32_t h, uint8_t bitDepth, uint8_t colorType,
	const std::vector<uint8_t> &rawScanlines, uint8_t filterType,
	const std::vector<uint8_t> &plte = {}, const std::vector<uint8_t> &trns = {},
	bool splitIdat = false)
{
	const size_t rowBytes = rawScanlines.size() / h;
	const uint32_t bpp = (colorType == 6u) ? 4u : ((colorType == 2u) ? 3u :
		((colorType == 4u) ? 2u : 1u));
	std::vector<uint8_t> filtered;
	filtered.reserve(h * (rowBytes + 1u));
	for (uint32_t y = 0; y < h; y++) {
		filtered.push_back(filterType);
		const uint8_t *cur = rawScanlines.data() + y * rowBytes;
		const uint8_t *prev = (y > 0u) ? (rawScanlines.data() + (y - 1u) * rowBytes) : nullptr;
		for (size_t x = 0; x < rowBytes; x++) {
			const int a = (x >= bpp) ? cur[x - bpp] : 0;
			const int b = (prev != nullptr) ? prev[x] : 0;
			const int c = (prev != nullptr && x >= bpp) ? prev[x - bpp] : 0;
			uint8_t v = cur[x];
			if (filterType == 1u) v = static_cast<uint8_t>((cur[x] - a) & 0xFF);
			else if (filterType == 2u) v = static_cast<uint8_t>((cur[x] - b) & 0xFF);
			else if (filterType == 3u) v = static_cast<uint8_t>((cur[x] - ((a + b) >> 1)) & 0xFF);
			else if (filterType == 4u) v = static_cast<uint8_t>((cur[x] - PaethByte(a, b, c)) & 0xFF);
			filtered.push_back(v);
		}
	}
	std::vector<uint8_t> png = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
	std::vector<uint8_t> ihdr;
	AppendBe32(ihdr, w);
	AppendBe32(ihdr, h);
	ihdr.push_back(bitDepth);
	ihdr.push_back(colorType);
	ihdr.push_back(0u);
	ihdr.push_back(0u);
	ihdr.push_back(0u);
	AppendPngChunk(png, "IHDR", ihdr);
	if (!plte.empty())
		AppendPngChunk(png, "PLTE", plte);
	if (!trns.empty())
		AppendPngChunk(png, "tRNS", trns);
	const std::vector<uint8_t> z = ZlibStore(filtered);
	if (splitIdat && z.size() > 8u) {
		std::vector<uint8_t> p1(z.begin(), z.begin() + static_cast<ptrdiff_t>(z.size() / 2u));
		std::vector<uint8_t> p2(z.begin() + static_cast<ptrdiff_t>(z.size() / 2u), z.end());
		AppendPngChunk(png, "IDAT", p1);
		AppendPngChunk(png, "IDAT", p2);
	} else {
		AppendPngChunk(png, "IDAT", z);
	}
	AppendPngChunk(png, "IEND", {});
	return png;
}

bool WriteFileBytes(const std::string &path, const std::vector<uint8_t> &bytes)
{
	std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
	if (!ofs.is_open())
		return false;
	ofs.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
	return ofs.good();
}

void RemoveTreeFiles(const std::string &dir, uint32_t maxFrames)
{
	for (uint32_t i = 1u; i <= maxFrames; i++) {
		char fp[512];
		std::snprintf(fp, sizeof(fp), "%s/theme1/res/black/%03u.png", dir.c_str(), i);
		(void)::unlink(fp);
	}
	(void)::unlink((dir + "/default").c_str());
	(void)::rmdir((dir + "/theme1/res/black").c_str());
	(void)::rmdir((dir + "/theme1/res").c_str());
	(void)::rmdir((dir + "/theme1").c_str());
	(void)::rmdir(dir.c_str());
}

bool CreateSyntheticTheme(const std::string &rootDir, uint32_t numFrames, uint32_t dim = 96u)
{
	(void)::mkdir(rootDir.c_str(), 0700);
	(void)::mkdir((rootDir + "/theme1").c_str(), 0700);
	(void)::mkdir((rootDir + "/theme1/res").c_str(), 0700);
	(void)::mkdir((rootDir + "/theme1/res/black").c_str(), 0700);
	{
		std::ofstream def(rootDir + "/default", std::ios::trunc);
		def << "theme1\n";
	}
	std::vector<uint8_t> plte = {
		0, 0, 0,         /* idx 0: transparent black */
		64, 180, 255,    /* idx 1: cyan glow ring */
		255, 220, 120,   /* idx 2: warm highlight */
	};
	std::vector<uint8_t> trns = {0u, 200u, 255u};
	for (uint32_t f = 1u; f <= numFrames; f++) {
		std::vector<uint8_t> raw(dim * dim, 0u);
		const int cx = static_cast<int>(dim / 2u);
		const int cy = static_cast<int>(dim / 2u);
		const int outerR = static_cast<int>((dim >= 80u ? 30u : 4u) + (f % 8u));
		for (uint32_t y = 0; y < dim; y++) {
			for (uint32_t x = 0; x < dim; x++) {
				int dx = static_cast<int>(x) - cx;
				int dy = static_cast<int>(y) - cy;
				int d2 = dx * dx + dy * dy;
				/* R4P10 P0-11: Intentionally paint bright pixels inside r<=24px core
				 * AND an outer glow ring at r=30..37px so tests prove full-disc clear
				 * while preserving outer ultrasonic fingerprint halo. */
				if (d2 <= 18 * 18)
					raw[y * dim + x] = 2u;
				else if (d2 >= (outerR - 1) * (outerR - 1) && d2 <= (outerR + 1) * (outerR + 1))
					raw[y * dim + x] = (f & 1u) ? 1u : 2u;
			}
		}
		auto png = BuildTestPng(dim, dim, 8u, 3u, raw, static_cast<uint8_t>(f % 5u),
			plte, trns, (f % 2u) == 0u);
		char fp[512];
		std::snprintf(fp, sizeof(fp), "%s/theme1/res/black/%03u.png", rootDir.c_str(), f);
		if (!WriteFileBytes(fp, png))
			return false;
	}
	return true;
}

void TestPngDecoderAndDynamicFrames(const std::string &scratchRoot)
{
	/* 1. Color types 0, 2, 3, 4, 6 & filters 0..4 & bit depths 1/2/4/8 */
	{
		std::vector<uint8_t> rgbaRaw = {
			255, 0, 0, 255,   0, 255, 0, 128,
			0, 0, 255, 64,    255, 255, 255, 0,
		};
		bool allFiltersOk = true;
		for (uint8_t flt = 0u; flt < 5u; flt++) {
			auto png = BuildTestPng(2u, 2u, 8u, 6u, rgbaRaw, flt, {}, {}, flt == 4u);
			uint32_t w = 0u, h = 0u;
			uint8_t *dec = nullptr;
			int rc = dijun_aod_decode_png_rgba(png.data(), png.size(), &w, &h, &dec);
			if (rc != 0 || w != 2u || h != 2u || dec == nullptr ||
			    std::memcmp(dec, rgbaRaw.data(), rgbaRaw.size()) != 0) {
				allFiltersOk = false;
			}
			std::free(dec);
		}
		check(allFiltersOk, "png-dec RGBA color_type=6 passes all 5 filters (None/Sub/Up/Avg/Paeth) + multi-IDAT");
	}
	{
		/* Indexed palette 4-bit + tRNS */
		std::vector<uint8_t> plte = {0, 0, 0,  10, 20, 30,  200, 100, 50};
		std::vector<uint8_t> trns = {0u, 128u, 255u};
		std::vector<uint8_t> raw = {0x01u, 0x20u}; /* 2 rows of 2x4bit pixels: (0,1), (2,0) */
		auto png = BuildTestPng(2u, 2u, 4u, 3u, raw, 0u, plte, trns, true);
		uint32_t w = 0u, h = 0u;
		uint8_t *dec = nullptr;
		int rc = dijun_aod_decode_png_rgba(png.data(), png.size(), &w, &h, &dec);
		bool ok = (rc == 0 && w == 2u && h == 2u && dec != nullptr &&
			dec[3] == 0u && dec[4] == 10u && dec[7] == 128u &&
			dec[8] == 200u && dec[11] == 255u && dec[15] == 0u);
		std::free(dec);
		check(ok, "png-dec indexed 4-bit PLTE + tRNS alpha decodes pixel-exact");
	}
	{
		/* Grayscale color_type=0 (1-bit) + RGB color_type=2 + Gray+Alpha color_type=4 */
		std::vector<uint8_t> g1Raw = {0x80u, 0x40u};
		auto pngG1 = BuildTestPng(2u, 2u, 1u, 0u, g1Raw, 0u);
		uint32_t w = 0u, h = 0u; uint8_t *dec = nullptr;
		bool okG1 = (dijun_aod_decode_png_rgba(pngG1.data(), pngG1.size(), &w, &h, &dec) == 0 &&
			dec != nullptr && dec[0] == 255u && dec[4] == 0u && dec[8] == 0u && dec[12] == 255u);
		std::free(dec);

		std::vector<uint8_t> rgbRaw = {11, 22, 33, 44, 55, 66};
		auto pngRgb = BuildTestPng(2u, 1u, 8u, 2u, rgbRaw, 1u);
		dec = nullptr;
		bool okRgb = (dijun_aod_decode_png_rgba(pngRgb.data(), pngRgb.size(), &w, &h, &dec) == 0 &&
			dec != nullptr && dec[0] == 11u && dec[2] == 33u && dec[3] == 255u && dec[4] == 44u);
		std::free(dec);

		std::vector<uint8_t> gaRaw = {90, 200, 10, 0};
		auto pngGa = BuildTestPng(2u, 1u, 8u, 4u, gaRaw, 0u);
		dec = nullptr;
		bool okGa = (dijun_aod_decode_png_rgba(pngGa.data(), pngGa.size(), &w, &h, &dec) == 0 &&
			dec != nullptr && dec[0] == 90u && dec[3] == 200u && dec[7] == 0u);
		std::free(dec);

		check(okG1 && okRgb && okGa, "png-dec color_type=0(1b), color_type=2(RGB), color_type=4(GA) all ok");
	}
	{
		/* Fail-safe corrupt / truncated / oversized bomb inputs */
		uint8_t badSig[16] = {1, 2, 3, 4, 5, 6, 7, 8};
		uint32_t w = 0u, h = 0u; uint8_t *dec = nullptr;
		int rc1 = dijun_aod_decode_png_rgba(badSig, sizeof(badSig), &w, &h, &dec);
		int rc2 = dijun_aod_decode_png_rgba(nullptr, 0u, &w, &h, &dec);
		/* Oversized header 4096x4096 rejected before huge allocation */
		std::vector<uint8_t> bombPng = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
		std::vector<uint8_t> ihdr;
		AppendBe32(ihdr, 4096u);
		AppendBe32(ihdr, 4096u);
		ihdr.insert(ihdr.end(), {8u, 6u, 0u, 0u, 0u});
		AppendPngChunk(bombPng, "IHDR", ihdr);
		AppendPngChunk(bombPng, "IEND", {});
		int rc3 = dijun_aod_decode_png_rgba(bombPng.data(), bombPng.size(), &w, &h, &dec);
		check(rc1 != 0 && rc2 != 0 && rc3 != 0 && dec == nullptr,
		      "png-dec rejects bad signature, NULL, and oversized 4096x4096 bomb cleanly");
	}

	/* 2. Dynamic frame enumeration across 1, 12 (.130 exact), 24, 30 frames + missing dir */
	const uint32_t counts[4] = {1u, 12u, 24u, 30u};
	for (uint32_t ci = 0u; ci < 4u; ci++) {
		const uint32_t cnt = counts[ci];
		const std::string dir = scratchRoot + "/syn_fp_" + std::to_string(cnt);
		check(CreateSyntheticTheme(dir, cnt, 96u), "fp-anim synthetic theme created");
		struct dijun_aod_fp_anim_cache cache;
		dijun_aod_fp_anim_init(&cache);
		int lrc = dijun_aod_fp_anim_load(&cache, dir.c_str(), nullptr);
		bool framesOk = (lrc == 0 && cache.frame_count == cnt && cache.oled_hbm_spot == 0u);
		std::vector<uint32_t> fb(1440u * 3200u, 0u);
		struct dijun_aod_fp_anim_stats st{};
		if (framesOk) {
			for (uint32_t fi = 0u; fi < cnt && framesOk; fi++) {
				int crc = dijun_aod_fp_anim_composite_xrgb8888(&cache, fi, fb.data(),
					1440u, 3200u, 1440u * 4u, 1, &st);
				int discBlack = dijun_aod_verify_fp_core_disc_black(fb.data(),
					1440u, 3200u, 1440u * 4u, 720, 2502,
					DIJUN_AOD_FP_CORE_REF_RADIUS);
				if (crc != 0 || st.frame_count != cnt ||
				    st.center_x != 720 || st.center_y != 2502 ||
				    st.oled_hbm_spot != 0u || st.center_pixel != 0u ||
				    discBlack != 1 || st.lit_pixels == 0ull)
					framesOk = false;
			}
		}
		dijun_aod_fp_anim_release(&cache);
		RemoveTreeFiles(dir, cnt);
		char label[128];
		std::snprintf(label, sizeof(label),
			"fp-anim dynamic enumeration count=%u center=(720,2502) y=782 hbm_spot=0", cnt);
		check(framesOk, label);
	}
	{
		struct dijun_aod_fp_anim_cache cache;
		dijun_aod_fp_anim_init(&cache);
		int rc = dijun_aod_fp_anim_load(&cache, (scratchRoot + "/does_not_exist").c_str(), nullptr);
		check(rc != 0 && cache.loaded == 0u && cache.frame_count == 0u,
		      "fp-anim missing directory fails safely with zero crash/leak");
		dijun_aod_fp_anim_release(&cache);
	}

	/* 3. Optional real .130 theme1/res/black/001..012.png verification if env set */
	const char *realRoot = std::getenv("DIJUN_TEST_FP_THEMES_ROOT");
	if (realRoot != nullptr && realRoot[0] != '\0') {
		struct dijun_aod_fp_anim_cache cache;
		dijun_aod_fp_anim_init(&cache);
		int lrc = dijun_aod_fp_anim_load(&cache, realRoot, nullptr);
		std::vector<uint32_t> fb(1440u * 3200u, 0u);
		bool all12Ok = (lrc == 0 && cache.frame_count == 12u && cache.oled_hbm_spot == 0u);
		uint64_t litFrame0 = 0ull;
		for (uint32_t i = 0u; all12Ok && i < cache.frame_count; i++) {
			struct dijun_aod_fp_anim_stats st{};
			int crc = dijun_aod_fp_anim_composite_xrgb8888(&cache, i, fb.data(),
				1440u, 3200u, 1440u * 4u, 1, &st);
			if (crc != 0 || st.src_width != 600u || st.src_height != 600u ||
			    st.center_x != 720 || st.center_y != 2502 ||
			    st.oled_hbm_spot != 0u || st.center_pixel != 0u) {
				all12Ok = false;
			}
			if (i == 0u)
				litFrame0 = st.lit_pixels;
		}
		dijun_aod_fp_anim_release(&cache);
		check(all12Ok && litFrame0 > 1000ull,
		      "fp-anim real .130 theme1/res/black 12/12 600x600 PNGs decode+composite at (720,2502) hbm_spot=0");
	}
}

void TestDpModeParsingAndShippedConf()
{
	mock_set_dp_mirror_param(nullptr);
	mock_set_dp_mirror_mode_conf(nullptr);
	mock_set_dp_extended_conf(nullptr);
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_RS_HOTPLUG &&
	      dijun_vdi_read_dp_extended_mode(-1) == 1,
	      "R4-07 default dp_mirror_mode is rs_hotplug(0) / W44-P1");

	int parsed = -1;
	check(dijun_vdi_parse_dp_mirror_mode("rs_hotplug", &parsed) == 0 && parsed == 0 &&
	      dijun_vdi_parse_dp_mirror_mode("vdi_noscale_1to1", &parsed) == 0 && parsed == 1 &&
	      dijun_vdi_parse_dp_mirror_mode("vdi_scaler_linear", &parsed) == 0 && parsed == 2 &&
	      dijun_vdi_parse_dp_mirror_mode("vdi_scaler_afbc", &parsed) == 0 && parsed == 3 &&
	      dijun_vdi_parse_dp_mirror_mode("bogus_mode", &parsed) != 0,
	      "R4-07 parse_dp_mirror_mode accepts all 4 tiers & rejects bogus token");

	/* Priority: param > dp_mirror_mode.conf > legacy dp_extended.conf */
	mock_set_dp_extended_conf("extended=0\nmode=mirror\n");
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_VDI_SCALER_AFBC,
	      "R4-07 legacy extended=0 maps cleanly to vdi_scaler_afbc(3)");
	mock_set_dp_mirror_mode_conf("dp_mirror_mode=vdi_noscale_1to1\n");
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_VDI_NOSCALE_1TO1,
	      "R4-07 dp_mirror_mode.conf overrides legacy dp_extended.conf");
	mock_set_dp_mirror_param("vdi_scaler_linear");
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_VDI_SCALER_LINEAR,
	      "R4-07 persist.dijun.dp_mirror_mode overrides both config files");
	mock_set_dp_mirror_param("rs_hotplug");
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_RS_HOTPLUG,
	      "R4-07 persist.dijun.dp_mirror_mode=rs_hotplug restores W44-P1 over stale /data conf");
	mock_set_dp_mirror_param(nullptr);
	mock_set_dp_mirror_mode_conf(nullptr);
	mock_set_dp_extended_conf(nullptr);

	/* Verify shipped configs/dp_extended.conf if accessible from CWD or env */
	const char *confPath = std::getenv("DIJUN_TEST_DP_CONF_PATH");
	if (confPath != nullptr && confPath[0] != '\0') {
		std::ifstream ifs(confPath);
		std::string body((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
		check(body.find("dp_mirror_mode=rs_hotplug") != std::string::npos &&
		      body.find("extended=1") != std::string::npos,
		      "R4-07 shipped dp_extended.conf defaults to dp_mirror_mode=rs_hotplug & extended=1");
	}
}

void SendAodIpc(const std::string &sockPath, uint32_t cmd)
{
	int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0)
		return;
	struct sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
	struct dijun_aod_ipc_msg msg{};
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = cmd;
	msg.battery_pct = 85u;
	(void)::sendto(fd, &msg, sizeof(msg), 0, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
	(void)::close(fd);
}

void TestHdiEndToEndAllThreeFixes(const std::string &scratchRoot)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.allow_seamless_vrr_nonblock = 1;
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nphase_b_vrr=1\nidle_stepdown=1\n"
		"idle_ms=1500\nmin_bl_threshold=411\nmode_down_debounce_ms=0\n");
	g_mock.mock_expose_open_source_rch_id = 1;
	g_mock.dp_conn_status = 1;
	g_mock.dp_mode_profile = 0; /* 4K60 3840x2160 */
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	mock_set_now_ms(1000);
	dijun_vdi_set_dp_extended_override_for_test(-1);
	dijun_vdi_set_dp_mirror_mode_override_for_test(-1);

	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		g_hpList.clear();
	}
	check(RegHotPlugCallback(OnHotPlug, nullptr) == 0, "hdi RegHotPlugCallback ok");
	check(WaitHotPlugEvent(0u, true) && WaitHotPlugEvent(1u, true),
	      "R4-07 W44-P1 default delivers OnHotPlug(0, true) AND OnHotPlug(1, true)");

	DisplayCapability dpCap{};
	check(GetDisplayCapability(1u, dpCap) == 0 && g_mock.dp_audio_writes >= 1,
	      "R4-07 devId=1 exposed to RenderService with DP EDID audio notified");

	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "hdi dev0 POWER_STATUS_ON");
	check(SetDisplayPowerStatus(1u, V1_0::POWER_STATUS_ON) == 0, "hdi dev1 POWER_STATUS_ON");
	check(SetDisplayBacklight(0u, 32768u) == 0 && mock_get_backlight_hw_tsan() > 1000u,
	      "hdi initial backlight ok");

	/* --- R4-07A: W44-P1 rs_hotplug 1:1 zero-scale + scaled/TEST_ONLY errno=22 fallback + 2s diag --- */
	{
		const int fds0 = CountOpenFds();
		LayerInfo li{}; li.width = 3840; li.height = 2160; li.type = V1_0::LAYER_TYPE_GRAPHIC;
		uint32_t l1 = 0u;
		check(CreateLayer(1u, li, l1) == 0, "R4-07 CreateLayer(1) 4K60");
		int fd1 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh bh1(fd1, 3840, 2160, 3840 * 4, 12, DIJUN_MOD_AFBC_16x16_SPLIT_YTR);
		(void)SetLayerBuffer(1u, l1, *bh1.p, -1);
		(void)SetLayerCrop(1u, l1, {0, 0, 3840, 2160});
		(void)SetLayerRegion(1u, l1, {0, 0, 3840, 2160});
		(void)SetLayerZorder(1u, l1, 0u);
		(void)SetLayerCompositionType(1u, l1, V1_0::COMPOSITION_DEVICE);
		bool nf = true;
		check(PrepareDisplayLayers(1u, nf) == 0 && !nf,
		      "R4-07 rs_hotplug 1:1 3840x2160 layer stays COMPOSITION_DEVICE");
		int32_t pf = -1;
		check(Commit(1u, pf) == 0 && pf >= 0 &&
		      g_mock.last_dp_commit.plane_ids[0] == 105u &&
		      g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
		      g_mock.last_dp_commit.plane_cmdlist_seen[0] == 1 &&
		      g_mock.last_dp_commit.plane_scaler_en[0] == 0u,
		      "R4-07 rs_hotplug 1:1 commits on plane 105 with rch_id+cmdlist dual-write & scaler=0");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(1u);

		/* Scaled layer on DP-1 in rs_hotplug MUST fall back to COMPOSITION_CLIENT (no CRTC-1 hw_scaler) */
		(void)SetLayerCrop(1u, l1, {0, 0, 1440, 2160});
		(void)SetLayerRegion(1u, l1, {0, 0, 3840, 2160});
		nf = false;
		check(PrepareDisplayLayers(1u, nf) == 0 && nf,
		      "R4-07 rs_hotplug scaled DP-1 layer safely falls back to COMPOSITION_CLIENT");

		/* TEST_ONLY errno=22 on 1:1 DP-1 layer also falls back cleanly to COMPOSITION_CLIENT */
		(void)SetLayerCrop(1u, l1, {0, 0, 3840, 2160});
		g_mock.atomic_test_only_errno = EINVAL;
		nf = false;
		check(PrepareDisplayLayers(1u, nf) == 0 && nf,
		      "R4-07 rs_hotplug ATOMIC_TEST_ONLY errno=22 falls back cleanly (no silent drop)");
		g_mock.atomic_test_only_errno = 0;

		/* ClientTarget 1:1 3840x2160 scans out cleanly + verify 2s throttled dp-diag snapshot */
		(void)SetDisplayClientBuffer(1u, *bh1.p, -1);
		const int fdsWithClient1 = CountOpenFds();
		uint32_t snap0 = 0u, snap1 = 0u, snap2 = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			nullptr, nullptr, &snap0, nullptr);
		mock_advance_now_ms(500); /* < 2000ms -> throttled */
		pf = -1;
		check(Commit(1u, pf) == 0 && pf >= 0 && g_mock.last_dp_commit.plane_scaler_en[0] == 0u,
		      "R4-07 rs_hotplug 1:1 ClientTarget scans out cleanly with scaler=0");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(1u);
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			nullptr, nullptr, &snap1, nullptr);
		mock_advance_now_ms(2100); /* >= 2000ms -> emits next snapshot */
		pf = -1;
		(void)Commit(1u, pf);
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(1u);
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			nullptr, nullptr, &snap2, nullptr);
		check(snap1 == snap0 && snap2 == snap0 + 1u &&
		      std::strstr(mock_logs(), "dp-diag mode=rs_hotplug(0)") != nullptr,
		      "R4-07 dp-diag snapshot strictly throttled at 2000ms interval");

		/* Inner DSI PostPQ isolation: set color transform on dev0, verify dev1 unaffected */
		float mat[16] = {1,0,0,0, 0,0.8f,0,0, 0,0,0.8f,0, 0,0,0,1};
		check(dijun_vdi_entry_set_color_transform(0u, mat, 16u) == 0 &&
		      g_mock.last_dp_commit.mul_matrix_enable == 0u,
		      "R4-07 inner DSI PostPQ color transform stays isolated from DP-1");

		(void)DestroyLayer(1u, l1);
		(void)::close(fd1);
		/* displays[1] retains its 1 active client dup fd across commits; zero extra fd leak */
		check(CountOpenFds() == fds0 + 1 && fdsWithClient1 == fds0 + 3,
		      "R4-07 rs_hotplug section fd_delta == 0 (excluding 1 active client slot fd)");
	}

	/* --- R4-07B: Hot-switch across all 4 dp_mirror_mode tiers with close(card0)==0 --- */
	{
		const int fds0 = CountOpenFds();
		int afbcFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int linFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh afbcBh(afbcFd, 1440, 3200, 1440 * 4, 12, DIJUN_MOD_AFBC_16x16_SPLIT_YTR);
		ScopedBh linBh(linFd, 1440, 3200, 1440 * 4, 12, 0ULL);

		/* Switch rs_hotplug -> vdi_noscale_1to1 */
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			g_hpList.clear();
		}
		mock_set_dp_mirror_param("vdi_noscale_1to1");
		dijun_vdi_notify_hpd_event_for_test();
		check(WaitHotPlugEvent(1u, false), "R4-07 hot-switch rs_hotplug -> vdi_noscale_1to1 detaches RS dev1");

		(void)SetDisplayClientBuffer(0u, *afbcBh.p, -1);
		int32_t pf = -1;
		check(Commit(0u, pf) == 0 && pf >= 0, "R4-07 Commit(0) triggers vdi_noscale_1to1 DP-1 mirror");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		check(g_mock.last_dp_commit.plane_src_w[0] == 1440u &&
		      g_mock.last_dp_commit.plane_src_h[0] == 2160u &&
		      g_mock.last_dp_commit.plane_dst_w[0] == 1440 &&
		      g_mock.last_dp_commit.plane_dst_h[0] == 2160 &&
		      g_mock.last_dp_commit.plane_dst_x[0] == 1200 &&
		      g_mock.last_dp_commit.plane_dst_y[0] == 0 &&
		      g_mock.last_dp_commit.plane_scaler_en[0] == 0u,
		      "R4-07 vdi_noscale_1to1 center-crops 1440x2160@(0,520)->@(1200,0) with scaler=0");

		/* Switch to vdi_scaler_linear: AFBC guarded to 1:1, linear gets 2D scaler */
		mock_set_dp_mirror_param("vdi_scaler_linear");
		uint32_t skipsBefore = 0u, skipsAfter = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			nullptr, nullptr, nullptr, &skipsBefore);
		pf = -1;
		(void)Commit(0u, pf);
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			nullptr, nullptr, nullptr, &skipsAfter);
		check(skipsAfter == skipsBefore + 1u && g_mock.last_dp_commit.plane_scaler_en[0] == 0u,
		      "R4-07 vdi_scaler_linear guards AFBC buffer away from CRTC-1 2D scaler (falls back 1:1)");

		(void)SetDisplayClientBuffer(0u, *linBh.p, -1);
		pf = -1;
		(void)Commit(0u, pf);
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		check(g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
		      g_mock.last_dp_commit.plane_dst_w[0] == 972 &&
		      g_mock.last_dp_commit.plane_dst_h[0] == 2160,
		      "R4-07 vdi_scaler_linear scales linear buffer to 972x2160 letterbox");

		/* Switch to vdi_scaler_afbc: AFBC allowed with 2D scaler */
		mock_set_dp_mirror_param("vdi_scaler_afbc");
		(void)SetDisplayClientBuffer(0u, *afbcBh.p, -1);
		pf = -1;
		(void)Commit(0u, pf);
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		check(g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
		      g_mock.last_dp_commit.plane_dst_w[0] == 972,
		      "R4-07 vdi_scaler_afbc scales AFBC buffer to 972x2160 letterbox");

		/* Switch back to rs_hotplug -> OnHotPlug(1, true) restored with close(card0)==0 */
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			g_hpList.clear();
		}
		mock_set_dp_mirror_param("rs_hotplug");
		dijun_vdi_notify_hpd_event_for_test();
		check(WaitHotPlugEvent(1u, true) && g_mock.close_calls == 0,
		      "R4-07 hot-switch back to rs_hotplug re-exposes dev1 with close(card0)==0");

		(void)::close(afbcFd);
		(void)::close(linFd);
		check(CountOpenFds() == fds0, "R4-07 4-tier hot-switch section fd_delta == 0");
	}

	/* --- R4-08B: Full power status matrix (0/1/2/3/4/5/7/8 -> 0) + AOD/screen-off FP anim --- */
	{
		const int fds0 = CountOpenFds();
		g_mock.mock_aod_control_present = 1;
		g_mock.mock_aod_control_enabled = 1;
		V1_4::PanelPowerStatus pps = V1_4::PANEL_POWER_STATUS_BUTT;
		const int32_t validStatuses[] = {0, 1, 2, 3, 4, 5, 7, 8};
		bool allValidOk = true;
		for (int32_t s : validStatuses) {
			if (SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(s)) != 0)
				allValidOk = false;
		}
		check(allValidOk, "R4-08B SetDisplayPowerStatus accepts all 0/1/2/3/4/5/7/8 returning 0");

		check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(6)) == -5 &&
		      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(9)) == -5 &&
		      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(-1)) == -5,
		      "R4-08B SetDisplayPowerStatus rejects invalid 6/9/-1 with HDF_NOT_SUPPORT(-5)");

		/* OFF_FAKE(4) strictly blanks OLED (BRI==0, PANEL_POWER_STATUS_OFF) even with AOD enabled */
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
		      SetDisplayBacklight(0u, 30000u) == 0 &&
		      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(4)) == 0 &&
		      mock_get_backlight_hw_tsan() == 0u &&
		      GetPanelPowerStatus(0u, pps) == 0 && pps == V1_4::PANEL_POWER_STATUS_OFF,
		      "R4-08B OFF_FAKE(4) strictly blanks OLED (BRI=0, PanelPowerStatus=OFF)");

		/* Prepare 12-frame theme (or real .130 theme if env provided) & bind aod_ipc.sock */
		const char *realRoot = std::getenv("DIJUN_TEST_FP_THEMES_ROOT");
		std::string fpDir;
		bool createdSyn = false;
		if (realRoot != nullptr && realRoot[0] != '\0') {
			fpDir = realRoot;
		} else {
			fpDir = scratchRoot + "/e2e_fp12";
			createdSyn = CreateSyntheticTheme(fpDir, 12u, 64u);
			check(createdSyn, "R4-08B synthetic 12-frame theme created");
		}
		dijun_vdi_set_fp_anim_paths_for_test(fpDir.c_str(), "theme1");
		/* BindAodIpcSocketOne requires an absolute path strictly < 108 bytes (UNIX_PATH_MAX) */
		std::string sockDir;
		bool cleanupSockDir = false;
		const char *envHome = std::getenv("HOME");
		if (envHome != nullptr && envHome[0] == '/') {
			std::string cacheBase = std::string(envHome) + "/.cache/paeonia-tmp";
			(void)::mkdir(cacheBase.c_str(), 0700);
			char sdir[96];
			std::snprintf(sdir, sizeof(sdir), "%s/r4b1s_%ld",
				cacheBase.c_str(), static_cast<long>(::getpid()));
			if (::mkdir(sdir, 0700) == 0 || errno == EEXIST) {
				sockDir = sdir;
				cleanupSockDir = true;
			}
		}
		std::string sockPath = (!sockDir.empty() ? sockDir : scratchRoot) + "/a.sock";
		(void)::unlink(sockPath.c_str());
		check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0,
		      "R4-08B rebind aod_ipc.sock ok");

		/* Scenario A: Screen-Off (OFF, AOD disabled) -> FP_PRESS(8) -> step 12 frames -> FP_RELEASE(9) -> OFF(BRI=0) */
		g_mock.mock_aod_control_enabled = 0;
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
		      mock_get_backlight_hw_tsan() == 0u,
		      "R4-08B screen-off baseline BRI=0");
		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
		dijun_vdi_ltpo_daily_step_for_test();
		uint32_t fActive = 0u, fCount = 0u, fComm = 0u, fHbm = 99u, fStart = 0u, fStop = 0u;
		int32_t fCx = 0, fCy = 0;
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 1u && fCount == 12u && fComm >= 1u &&
		      fCx == 720 && fCy == 2502 && fHbm == 0u &&
		      mock_get_backlight_hw_tsan() > 0u,
		      "R4-08B screen-off FP_PRESS plays 12-frame res/black glow at (720,2502) y=782 hbm_spot=0");

		for (int s = 0; s < 11; s++) {
			mock_advance_now_ms(20);
			check(dijun_vdi_fp_anim_step_for_test() == 0, "R4-08B fp_anim step ok");
		}
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 1u && fComm >= 12u && fCx == 720 && fCy == 2502 && fHbm == 0u,
		      "R4-08B stepped all 12 frames with center locked & hbm_spot=0");

		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_RELEASE);
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 0u && fCount == 0u && fStop >= 1u &&
		      mock_get_backlight_hw_tsan() == 0u &&
		      GetPanelPowerStatus(0u, pps) == 0 && pps == V1_4::PANEL_POWER_STATUS_OFF,
		      "R4-08B FP_RELEASE clears anim cache & restores strict OLED OFF (BRI=0)");

		/* Scenario B: AOD (DOZE_SUSPEND) -> FP_PRESS(8) -> step -> FP_RELEASE(9) -> restores AOD */
		g_mock.mock_aod_control_enabled = 1;
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
		      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
		      "R4-08B enter 1Hz GRAM AOD");
		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 1u && fCount == 12u && fCx == 720 && fCy == 2502 && fHbm == 0u,
		      "R4-08B AOD FP_PRESS overlays glow at (720,2502) hbm_spot=0");
		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_RELEASE);
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 0u && fCount == 0u, "R4-08B AOD FP_RELEASE clears glow & restores AOD");

		/* Scenario C: Safety timeout (3000ms without release) & oled_blank.lock guard */
		g_mock.mock_aod_control_enabled = 0;
		(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 1u && fCount == 12u, "R4-08B timeout test armed FP anim active==1");
		mock_advance_now_ms(3200);
		(void)dijun_vdi_fp_anim_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 0u && mock_get_backlight_hw_tsan() == 0u,
		      "R4-08B 3000ms safety timeout auto-stops FP anim & restores BRI=0");

		g_mock.mock_oled_blank_lock_present = 1;
		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 0u && mock_get_backlight_hw_tsan() == 0u,
		      "R4-08B oled_blank.lock strictly blocks FP_PRESS from lighting OLED");
		g_mock.mock_oled_blank_lock_present = 0;

		/* Scenario D: PRE_ON(5) -> RS Commit(0) clears FP anim cleanly */
		SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 1u, "R4-08B PRE_ON handoff test armed FP anim active==1");
		check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0,
		      "R4-08B PRE_ON(5) during FP anim returns 0");
		int cfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbh(cfd, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *cbh.p, -1);
		int32_t pf = -1;
		check(Commit(0u, pf) == 0, "R4-08B RS Commit(0) during PRE_ON succeeds");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		(void)::close(cfd);
		dijun_vdi_get_fp_anim_stats_for_test(&fActive, &fCount, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
		check(fActive == 0u && fCount == 0u, "R4-08B RS Commit(0) cleanly stops & releases VDI FP anim");

		(void)dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr);
		(void)::unlink(sockPath.c_str());
		if (cleanupSockDir)
			(void)::rmdir(sockDir.c_str());
		dijun_vdi_set_fp_anim_paths_for_test(nullptr, nullptr);
		if (createdSyn)
			RemoveTreeFiles(fpDir, 12u);
		check(CountOpenFds() == fds0, "R4-08B section fd_delta == 0");
	}

	/* --- P0-1A: PrePQ tm_blob content-dedup cache (hit rate + update + zero leak on OFF) --- */
	{
		const int fds0 = CountOpenFds();
		g_mock.mock_aod_control_enabled = 0;
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "P0-1A power ON");
		mock_advance_now_ms(200);
		check(SetDisplayBacklight(0u, 32768u) == 0, "P0-1A release wake_bl_gate + steady ON");

		LayerInfo li{}; li.width = 1440; li.height = 3200; li.type = V1_0::LAYER_TYPE_GRAPHIC;
		uint32_t lHdr = 0u;
		check(CreateLayer(0u, li, lHdr) == 0, "P0-1A CreateLayer HDR");
		int hfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh hbh(hfd, 1440, 3200, 1440 * 4, 34 /* RGBA_1010102 */, DIJUN_MOD_AFBC_16x16_SPLIT_YTR);
		(void)SetLayerBuffer(0u, lHdr, *hbh.p, -1);
		(void)SetLayerCrop(0u, lHdr, {0, 0, 1440, 3200});
		(void)SetLayerRegion(0u, lHdr, {0, 0, 1440, 3200});
		(void)SetLayerZorder(0u, lHdr, 0u);
		(void)SetLayerCompositionType(0u, lHdr, V1_0::COMPOSITION_DEVICE);
		float headroom = 2.5f;
		std::vector<int8_t> hrBytes(sizeof(float));
		std::memcpy(hrBytes.data(), &headroom, sizeof(float));
		(void)SetLayerPerFrameParameter(0u, lHdr, "HdrHeadroom", hrBytes);

		uint32_t tmCr0 = 0u, tmHit0 = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			&tmCr0, &tmHit0, nullptr, nullptr);

		bool commitOk = true;
		int liveBlobsAfter1 = 0;
		for (int i = 0; i < 10; i++) {
			bool nf = true;
			if (PrepareDisplayLayers(0u, nf) != 0 || nf)
				commitOk = false;
			int32_t pf = -1;
			if (Commit(0u, pf) != 0 || pf < 0)
				commitOk = false;
			if (pf >= 0) (void)dijun_sys_close(pf);
			DrainReleaseFences(0u);
			if (i == 0)
				liveBlobsAfter1 = g_mock.live_blob_count;
		}
		uint32_t tmCr1 = 0u, tmHit1 = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			&tmCr1, &tmHit1, nullptr, nullptr);
		/* Frame 1 creates tm_blob on TEST_ONLY + Commit (2 creates), frames 2..10 reuse cache (18 hits)! */
		check(commitOk && (tmCr1 - tmCr0) <= 2u && (tmHit1 - tmHit0) >= 18u &&
		      g_mock.live_blob_count == liveBlobsAfter1,
		      "P0-1A 10 identical HDR frames hit PrePQ tm_blob dedup cache (>=18 hits, zero blob churn)");

		/* Changing headroom invalidates cache and replaces blob without leak */
		headroom = 4.0f;
		std::memcpy(hrBytes.data(), &headroom, sizeof(float));
		(void)SetLayerPerFrameParameter(0u, lHdr, "HdrHeadroom", hrBytes);
		bool nf = true;
		int32_t pf = -1;
		check(PrepareDisplayLayers(0u, nf) == 0 && !nf && Commit(0u, pf) == 0,
		      "P0-1A changed HDR headroom commits cleanly");
		if (pf >= 0) (void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		uint32_t tmCr2 = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			&tmCr2, nullptr, nullptr, nullptr);
		check(tmCr2 > tmCr1 && g_mock.live_blob_count == liveBlobsAfter1,
		      "P0-1A changed HDR headroom creates new tm_blob & destroys old (zero leak)");

		(void)DestroyLayer(0u, lHdr);
		(void)::close(hfd);
		check(CountOpenFds() == fds0, "P0-1A section fd_delta == 0");
	}

	/* --- P0-1B: Zero lock contention between Commit() and SetDisplayBacklight(>0) --- */
	{
		const int fds0 = CountOpenFds();
		int cfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbh(cfd, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *cbh.p, -1);
		int32_t initPf = -1;
		check(Commit(0u, initPf) == 0, "P0-1B warm commit ok");
		if (initPf >= 0) (void)dijun_sys_close(initPf);
		DrainReleaseFences(0u);

		/* Forward decoupling: Commit holds state.lock for 80ms -> 20 backlight calls return in <25ms! */
		g_mock.atomic_sleep_ms = 80;
		mock_set_backlight_write_sleep_ms(6);
		uint32_t enq0 = 0u, coal0 = 0u, flush0 = 0u;
		dijun_vdi_get_p01_stats_for_test(&enq0, &coal0, &flush0, nullptr, nullptr,
			nullptr, nullptr, nullptr, nullptr);

		std::atomic<bool> commitStarted{false};
		std::atomic<int> commitRc{-1};
		std::thread tCommit([&]() {
			commitStarted.store(true, std::memory_order_release);
			int32_t pf = -1;
			int rc = Commit(0u, pf);
			if (pf >= 0) (void)dijun_sys_close(pf);
			commitRc.store(rc, std::memory_order_release);
		});
		while (!commitStarted.load(std::memory_order_acquire))
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		std::this_thread::sleep_for(std::chrono::milliseconds(15));

		auto t0 = std::chrono::steady_clock::now();
		bool blAllOk = true;
		for (uint32_t i = 0u; i < 20u; i++) {
			if (SetDisplayBacklight(0u, 10000u + i * 1000u) != 0)
				blAllOk = false;
		}
		auto blElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now() - t0).count();
		tCommit.join();
		g_mock.atomic_sleep_ms = 0;
		DrainReleaseFences(0u);
		dijun_vdi_flush_backlight_worker_for_test();

		uint32_t enq1 = 0u, coal1 = 0u, flush1 = 0u;
		dijun_vdi_get_p01_stats_for_test(&enq1, &coal1, &flush1, nullptr, nullptr,
			nullptr, nullptr, nullptr, nullptr);
		const uint32_t expectedHw = dijun_vdi_backlight_map_to_hw(29000u, g_mock.backlight_max);
		check(commitRc.load() == 0 && blAllOk && blElapsedMs < 40 &&
		      (enq1 - enq0) >= 10u && (coal1 - coal0) >= 5u &&
		      mock_get_backlight_hw_tsan() == expectedHw,
		      "P0-1B 20 BRI>0 calls during 80ms Commit complete <40ms, coalesce & converge to exact final HW DBV");

		/* Reverse decoupling: 60ms slow backlight write outside state.lock does NOT block Commit()! */
		mock_set_backlight_write_sleep_ms(60);
		std::atomic<bool> blStarted{false};
		std::atomic<int> blRc{-1};
		std::thread tBl([&]() {
			blStarted.store(true, std::memory_order_release);
			blRc.store(SetDisplayBacklight(0u, 45000u), std::memory_order_release);
		});
		while (!blStarted.load(std::memory_order_acquire))
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		std::this_thread::sleep_for(std::chrono::milliseconds(10));

		auto c0 = std::chrono::steady_clock::now();
		int32_t fastPf = -1;
		int fastRc = Commit(0u, fastPf);
		auto cElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now() - c0).count();
		if (fastPf >= 0) (void)dijun_sys_close(fastPf);
		DrainReleaseFences(0u);
		tBl.join();
		mock_set_backlight_write_sleep_ms(0);
		check(blRc.load() == 0 && fastRc == 0 && cElapsedMs < 35,
		      "P0-1B Commit() completes <35ms concurrently during 60ms unlocked backlight write");

		(void)::close(cfd);
		check(CountOpenFds() == fds0, "P0-1B section fd_delta == 0");
	}

	/* --- P0-1C: Adversarial concurrent BRI>0 spam + Commit + BRI=0 / OFF / OFF_FAKE OLED sync barrier --- */
	{
		const int fds0 = CountOpenFds();
		g_mock.mock_aod_control_enabled = 0;
		g_mock.backlight_writes_while_panel_off = 0;
		mock_set_backlight_write_sleep_ms(2);
		int cfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbh(cfd, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *cbh.p, -1);

		uint32_t bar0 = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, &bar0,
			nullptr, nullptr, nullptr, nullptr);

		std::atomic<bool> stopStress{false};
		std::thread tBlSpam([&]() {
			uint32_t lvl = 12000u;
			while (!stopStress.load(std::memory_order_relaxed)) {
				(void)SetDisplayBacklight(0u, lvl);
				lvl = (lvl >= 60000u) ? 12000u : (lvl + 8000u);
			}
		});
		std::thread tCommitSpam([&]() {
			while (!stopStress.load(std::memory_order_relaxed)) {
				int32_t pf = -1;
				if (Commit(0u, pf) == 0 && pf >= 0)
					(void)dijun_sys_close(pf);
				DrainReleaseFences(0u);
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
		});

		bool offBarrierInvariantOk = true;
		for (int iter = 0; iter < 16; iter++) {
			if (SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) != 0)
				offBarrierInvariantOk = false;
			mock_advance_now_ms(150);
			std::this_thread::sleep_for(std::chrono::milliseconds(4));
			/* Alternate OFF(3) and OFF_FAKE(4) preceded by BRI=0 */
			if (SetDisplayBacklight(0u, 0u) != 0)
				offBarrierInvariantOk = false;
			const V1_0::DispPowerStatus offCode = ((iter & 1) == 0) ?
				V1_0::POWER_STATUS_OFF : static_cast<V1_0::DispPowerStatus>(4);
			if (SetDisplayPowerStatus(0u, offCode) != 0)
				offBarrierInvariantOk = false;
			/* Even while tBlSpam is still firing BRI>0, panel is OFF so HW backlight MUST stay 0! */
			if (mock_get_backlight_hw_tsan() != 0u)
				offBarrierInvariantOk = false;
			std::this_thread::sleep_for(std::chrono::milliseconds(3));
			if (mock_get_backlight_hw_tsan() != 0u)
				offBarrierInvariantOk = false;
		}
		stopStress.store(true, std::memory_order_relaxed);
		tBlSpam.join();
		tCommitSpam.join();
		mock_set_backlight_write_sleep_ms(0);
		dijun_vdi_flush_backlight_worker_for_test();
		DrainReleaseFences(0u);
		(void)::close(cfd);

		uint32_t bar1 = 0u;
		dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, nullptr, &bar1,
			nullptr, nullptr, nullptr, nullptr);
		check(offBarrierInvariantOk &&
		      mock_get_backlight_hw_tsan() == 0u &&
		      g_mock.backlight_writes_while_panel_off == 0 &&
		      (bar1 - bar0) >= 32u,
		      "P0-1C 16-round concurrent BRI>0+Commit+BRI=0/OFF/OFF_FAKE stress strictly holds HW BRI==0 & 0 off-writes");
		check(CountOpenFds() == fds0, "P0-1C stress section fd_delta == 0");
	}

	/* --- R4-B1 Red-Team Adversarial Hardening Regression Suite (ADV-2A..ADV-10) --- */
	{
		const int fds0 = CountOpenFds();

		/* ADV-2A: Corrupted zlib Adler-32 checksum MUST be rejected (-EILSEQ) */
		{
			std::vector<uint8_t> raw(4u * 4u * 4u, 0xCCu);
			std::vector<uint8_t> goodPng = BuildTestPng(4u, 4u, 8u, 6u, raw, 0u);
			/* Flip last byte of IDAT payload (Adler-32 trailer sits 16 bytes before EOF: 4 CRC + 12 IEND) */
			std::vector<uint8_t> badAdler = goodPng;
			if (badAdler.size() > 17u)
				badAdler[badAdler.size() - 17u] ^= 0xFFu;
			uint32_t w = 0u, h = 0u;
			uint8_t *rgba = nullptr;
			int rcGood = dijun_aod_decode_png_rgba(goodPng.data(), goodPng.size(), &w, &h, &rgba);
			std::free(rgba);
			rgba = nullptr;
			int rcBad = dijun_aod_decode_png_rgba(badAdler.data(), badAdler.size(), &w, &h, &rgba);
			std::free(rgba);
			check(rcGood == 0 && rcBad == -EILSEQ,
			      "ADV-2A PNG decoder enforces exact zlib Adler-32 verification (-EILSEQ on corrupt trailer)");
		}

		/* ADV-2C: tRNS length > PLTE entries rejected (-EILSEQ) & center zeroing adjusts lit_pixels */
		{
			std::vector<uint8_t> raw = {0u};
			std::vector<uint8_t> plte = {255u, 0u, 0u}; /* 1 entry */
			std::vector<uint8_t> trns = {255u, 128u};   /* 2 > 1 */
			std::vector<uint8_t> badTrns = BuildTestPng(1u, 1u, 8u, 3u, raw, 0u, plte, trns);
			uint32_t w = 0u, h = 0u;
			uint8_t *rgba = nullptr;
			int rc = dijun_aod_decode_png_rgba(badTrns.data(), badTrns.size(), &w, &h, &rgba);
			std::free(rgba);
			check(rc == -EILSEQ, "ADV-2C indexed PNG tRNS length > palette_entries rejected (-EILSEQ)");

			/* 1x1 opaque white frame rendered at center: center pixel forced 0x00000000 -> lit_pixels == 0 */
			std::vector<uint8_t> white1 = {255u, 255u, 255u, 255u};
			std::vector<uint8_t> onePng = BuildTestPng(1u, 1u, 8u, 6u, white1, 0u);
			std::string oneRoot = scratchRoot + "/adv2c_one";
			(void)::mkdir(oneRoot.c_str(), 0700);
			(void)::mkdir((oneRoot + "/theme1").c_str(), 0700);
			(void)::mkdir((oneRoot + "/theme1/res").c_str(), 0700);
			(void)::mkdir((oneRoot + "/theme1/res/black").c_str(), 0700);
			(void)WriteFileBytes(oneRoot + "/theme1/res/black/001.png", onePng);
			struct dijun_aod_fp_anim_cache c;
			dijun_aod_fp_anim_init(&c);
			std::vector<uint32_t> fb(1440u * 3200u, 0u);
			struct dijun_aod_fp_anim_stats st{};
			int lrc = dijun_aod_fp_anim_load(&c, oneRoot.c_str(), "theme1");
			int rrc = dijun_aod_fp_anim_composite_xrgb8888(&c, 0u, fb.data(), 1440u, 3200u, 1440u * 4u, 1, &st);
			dijun_aod_fp_anim_release(&c);
			RemoveTreeFiles(oneRoot, 1u);
			check(lrc == 0 && rrc == 0 && st.center_pixel == 0u && st.lit_pixels == 0ull &&
			      st.oled_hbm_spot == 0u,
			      "ADV-2C center pixel zeroing accurately decrements lit_pixels (0 lit for 1x1 center pixel)");
		}

		/* ADV-2B: >32 PNGs created in reverse order retains natural top-32 (001.png..032.png) */
		{
			std::string dir40 = scratchRoot + "/adv2b_40";
			(void)::mkdir(dir40.c_str(), 0700);
			(void)::mkdir((dir40 + "/theme1").c_str(), 0700);
			(void)::mkdir((dir40 + "/theme1/res").c_str(), 0700);
			(void)::mkdir((dir40 + "/theme1/res/black").c_str(), 0700);
			std::vector<uint8_t> raw(4u * 4u * 4u, 0x80u);
			std::vector<uint8_t> png = BuildTestPng(4u, 4u, 8u, 6u, raw, 0u);
			for (uint32_t i = 40u; i >= 1u; i--) {
				char p[512];
				std::snprintf(p, sizeof(p), "%s/theme1/res/black/%03u.png", dir40.c_str(), i);
				(void)WriteFileBytes(p, png);
			}
			struct dijun_aod_fp_anim_cache c;
			dijun_aod_fp_anim_init(&c);
			int lrc = dijun_aod_fp_anim_load(&c, dir40.c_str(), "theme1");
			std::string first = c.frame_paths[0];
			std::string last = c.frame_count > 0u ? c.frame_paths[c.frame_count - 1u] : "";
			dijun_aod_fp_anim_release(&c);
			RemoveTreeFiles(dir40, 40u);
			check(lrc == 0 && c.frame_count == 0u /* released */ &&
			      first.find("001.png") != std::string::npos &&
			      last.find("032.png") != std::string::npos,
			      "ADV-2B 40-file reverse-created dir retains natural top-32 (001.png..032.png)");
		}

		/* ADV-4C & ADV-4D: persist.dijun.fp_theme selection, traversal rejection & theme1/res/light step-4 fallback */
		{
			std::string tRoot = scratchRoot + "/adv4cd";
			(void)::mkdir(tRoot.c_str(), 0700);
			(void)::mkdir((tRoot + "/theme1").c_str(), 0700);
			(void)::mkdir((tRoot + "/theme1/res").c_str(), 0700);
			(void)::mkdir((tRoot + "/theme1/res/light").c_str(), 0700);
			(void)::mkdir((tRoot + "/theme2").c_str(), 0700);
			(void)::mkdir((tRoot + "/theme2/res").c_str(), 0700);
			(void)::mkdir((tRoot + "/theme2/res/black").c_str(), 0700);
			std::vector<uint8_t> raw(4u * 4u * 4u, 0x90u);
			std::vector<uint8_t> png = BuildTestPng(4u, 4u, 8u, 6u, raw, 0u);
			(void)WriteFileBytes(tRoot + "/theme1/res/light/001.png", png);
			(void)WriteFileBytes(tRoot + "/theme1/res/light/002.png", png);
			(void)WriteFileBytes(tRoot + "/theme2/res/black/001.png", png);

			mock_set_fp_theme_param("theme2");
			struct dijun_aod_fp_anim_cache c;
			dijun_aod_fp_anim_init(&c);
			int rc2 = dijun_aod_fp_anim_load(&c, tRoot.c_str(), nullptr);
			bool okParam = (rc2 == 0 && std::strcmp(c.resolved_theme, "theme2") == 0 &&
				c.frame_count == 1u && c.used_fallback_light == 0u);
			dijun_aod_fp_anim_release(&c);

			/* Traversal value rejected -> falls through to theme1/res/light step-4 fallback! */
			mock_set_fp_theme_param("../etc");
			int rcFb = dijun_aod_fp_anim_load(&c, tRoot.c_str(), "theme3");
			bool okFb = (rcFb == 0 && c.used_fallback_light == 1u && c.frame_count == 2u &&
				std::strcmp(c.resolved_theme, "theme1") == 0);
			dijun_aod_fp_anim_release(&c);
			mock_set_fp_theme_param(nullptr);

			(void)::unlink((tRoot + "/theme1/res/light/001.png").c_str());
			(void)::unlink((tRoot + "/theme1/res/light/002.png").c_str());
			(void)::unlink((tRoot + "/theme2/res/black/001.png").c_str());
			(void)::rmdir((tRoot + "/theme1/res/light").c_str());
			(void)::rmdir((tRoot + "/theme1/res").c_str());
			(void)::rmdir((tRoot + "/theme1").c_str());
			(void)::rmdir((tRoot + "/theme2/res/black").c_str());
			(void)::rmdir((tRoot + "/theme2/res").c_str());
			(void)::rmdir((tRoot + "/theme2").c_str());
			(void)::rmdir(tRoot.c_str());
			check(okParam && okFb,
			      "ADV-4C/4D persist.dijun.fp_theme selects theme2, rejects ../etc & falls back to theme1/res/light");
		}

		/* ADV-7 & ADV-8: DP-1 SOLID_COLOR 1:1 guard & live runtime dp_mirror_mode switch without replug */
		{
			g_mock.dp_conn_status = 1;
			mock_set_dp_mirror_param("rs_hotplug");
			dijun_vdi_set_dp_mirror_mode_override_for_test(-1);
			DisplayCapability advDpCap{};
			check(GetDisplayCapability(1u, advDpCap) == 0, "ADV-7/8 DP-1 already exposed in rs_hotplug");

			/* ADV-7: COMPOSITION_SOLID_COLOR scaled 512x512->3840x2160 MUST fall back to CLIENT (scaler==0) */
			LayerInfo li{}; li.width = 3840; li.height = 2160; li.type = V1_0::LAYER_TYPE_GRAPHIC;
			uint32_t sLid = 0u;
			check(CreateLayer(1u, li, sLid) == 0, "ADV-7 CreateLayer on DP-1");
			(void)SetLayerCompositionType(1u, sLid, static_cast<V1_0::CompositionType>(V1_1::COMPOSITION_SOLID_COLOR));
			(void)SetLayerCrop(1u, sLid, {0, 0, 512, 512});
			(void)SetLayerRegion(1u, sLid, {0, 0, 3840, 2160});
			(void)SetLayerZorder(1u, sLid, 0u);
			bool needFlush = false;
			int prc = PrepareDisplayLayers(1u, needFlush);
			int sfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh cbh(sfd, 3840, 2160, 3840 * 4, 12, 0ULL);
			(void)SetDisplayClientBuffer(1u, *cbh.p, -1);
			int32_t pf = -1;
			int crc = Commit(1u, pf);
			if (pf >= 0) (void)dijun_sys_close(pf);
			DrainReleaseFences(1u);
			(void)DestroyLayer(1u, sLid);
			(void)::close(sfd);
			check(prc == 0 && needFlush && crc == 0 && g_mock.last_dp_commit.plane_scaler_en[0] == 0u,
			      "ADV-7 DP-1 SOLID_COLOR falls back to 1:1 CLIENT (needFlush=1, scaler_en=0)");

			/* ADV-8: Switch runtime persist.dijun.dp_mirror_mode WITHOUT cable replug -> auto OnHotPlug! */
			{
				std::lock_guard<std::mutex> lk(g_hpMu);
				g_hpList.clear();
			}
			mock_set_dp_mirror_param("vdi_noscale_1to1");
			dijun_vdi_ltpo_daily_step_for_test();
			bool gotDisconnect = WaitHotPlugEvent(1u, false, 400);
			{
				std::lock_guard<std::mutex> lk(g_hpMu);
				g_hpList.clear();
			}
			mock_set_dp_mirror_param("rs_hotplug");
			dijun_vdi_ltpo_daily_step_for_test();
			bool gotReconnect = WaitHotPlugEvent(1u, true, 400);
			check(gotDisconnect && gotReconnect,
			      "ADV-8 live runtime dp_mirror_mode switch auto-delivers OnHotPlug(1, false/true) without replug");

			g_mock.dp_conn_status = 2;
			mock_emit_dp_uevent(0);
			dijun_vdi_notify_hpd_event_for_test();
			(void)WaitHotPlugEvent(1u, false, 400);
			mock_set_dp_mirror_param(nullptr);
		}

		/* ADV-3, ADV-4, ADV-5B, ADV-5C/ADV-10: FP_ANIM + PRE_ON/DOZE_SUSPEND/mi_doze + ON directUnlocked barrier */
		{
			std::string fpDir = scratchRoot + "/adv_fp12";
			check(CreateSyntheticTheme(fpDir, 12u, 32u), "ADV-3/4/5 synthetic 12-frame theme");
			dijun_vdi_set_fp_anim_paths_for_test(fpDir.c_str(), "theme1");
			std::string sockDir;
			bool cleanupSockDir = false;
			const char *envHome = std::getenv("HOME");
			if (envHome != nullptr && envHome[0] == '/') {
				std::string cacheBase = std::string(envHome) + "/.cache/paeonia-tmp";
				(void)::mkdir(cacheBase.c_str(), 0700);
				char sdir[96];
				std::snprintf(sdir, sizeof(sdir), "%s/r4b1a_%ld",
					cacheBase.c_str(), static_cast<long>(::getpid()));
				if (::mkdir(sdir, 0700) == 0 || errno == EEXIST) {
					sockDir = sdir;
					cleanupSockDir = true;
				}
			}
			std::string sockPath = (!sockDir.empty() ? sockDir : scratchRoot) + "/adv.sock";
			(void)::unlink(sockPath.c_str());
			check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0,
			      "ADV-3/4/5 rebind aod_ipc.sock ok");

			/* ADV-3: Screen OFF -> FP_PRESS -> PRE_ON(5) -> FP_RELEASE keeps PRE_ON alive & Commit(0)==0 */
			g_mock.mock_aod_control_enabled = 0;
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
			SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
			dijun_vdi_ltpo_daily_step_for_test();
			check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0,
			      "ADV-3 PRE_ON(5) while FP_PRESS active returns 0");
			SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_RELEASE);
			dijun_vdi_ltpo_daily_step_for_test();
			V1_0::DispPowerStatus pstAfterRel = V1_0::POWER_STATUS_OFF;
			(void)GetDisplayPowerStatus(0u, pstAfterRel);
			int pfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh pbh(pfd, 1440, 3200, 1440 * 4, 12, 0ULL);
			(void)SetDisplayClientBuffer(0u, *pbh.p, -1);
			int32_t pf = -1;
			int crc = Commit(0u, pf);
			if (pf >= 0) (void)dijun_sys_close(pf);
			DrainReleaseFences(0u);
			(void)::close(pfd);
			check(static_cast<int>(pstAfterRel) == 5 && crc == 0,
			      "ADV-3 FP_RELEASE after PRE_ON(5) preserves PRE_ON and allows RS Commit(0)==0");

			/* ADV-4: AOD + FP_PRESS + SetDisplayPowerStatus(DOZE_SUSPEND=8) stops fp_anim immediately */
			g_mock.mock_aod_control_present = 1;
			g_mock.mock_aod_control_enabled = 1;
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON);
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
			SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
			dijun_vdi_ltpo_daily_step_for_test();
			(void)SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(8));
			uint32_t act = 1u, c0 = 0u, c1 = 0u;
			dijun_vdi_get_fp_anim_stats_for_test(&act, nullptr, &c0, nullptr, nullptr, nullptr, nullptr, nullptr);
			mock_advance_now_ms(50);
			dijun_vdi_ltpo_daily_step_for_test();
			dijun_vdi_get_fp_anim_stats_for_test(&act, nullptr, &c1, nullptr, nullptr, nullptr, nullptr, nullptr);
			check(act == 0u && c1 == c0,
			      "ADV-4 SetDisplayPowerStatus(DOZE_SUSPEND=8) immediately stops fp_anim_active & stepping");
			g_mock.mock_aod_control_enabled = 0;

			/* ADV-5C + ADV-10: mock_mi_hwc_doze_skip=1 screen-off FP_PRESS routes through write_mi_doze_brightness & timeout powers off */
			g_mock.mock_mi_doze_present = 1;
			g_mock.mock_mi_disp_param_present = 1;
			g_mock.mock_mi_hwc_doze_skip = 1;
			g_mock.mock_mi_doze_writes = 0;
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
			SendAodIpc(sockPath, DIJUN_AOD_CMD_FP_PRESS);
			dijun_vdi_ltpo_daily_step_for_test();
			uint32_t blAnim = mock_get_backlight_hw_tsan();
			int dozeWr = g_mock.mock_mi_doze_writes;
			int nzBeforeTimeout = g_mock.mock_backlight_nonzero_writes;
			mock_advance_now_ms(3500);
			dijun_vdi_ltpo_daily_step_for_test();
			check(blAnim > 0u && dozeWr > 0 && mock_get_backlight_hw_tsan() == 0u &&
			      g_mock.primary_panel_powered_off == 1 &&
			      g_mock.mock_backlight_nonzero_writes == nzBeforeTimeout,
			      "ADV-5C/10 screen-off FP_PRESS uses mi_doze latch & 3500ms timeout cleanly powers off to BRI=0");
			g_mock.mock_mi_hwc_doze_skip = 0;

			/* ADV-5B: ON slow directUnlocked backlight write racing with OFF and BRI=0 strictly holds OLED sync barrier */
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON);
			mock_advance_now_ms(200);
			(void)SetDisplayBacklight(0u, 30000u);
			dijun_vdi_flush_backlight_worker_for_test();
			g_mock.backlight_writes_while_panel_off = 0;
			uint32_t dir0 = 0u, bar0 = 0u;
			dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, &dir0, &bar0, nullptr, nullptr, nullptr, nullptr);
			mock_set_backlight_write_sleep_ms(80);
			std::atomic<bool> started{false};
			std::thread tSlowBl([&]() {
				started.store(true, std::memory_order_release);
				(void)SetDisplayBacklight(0u, 50000u);
			});
			while (!started.load(std::memory_order_acquire))
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			std::this_thread::sleep_for(std::chrono::milliseconds(15));
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
			tSlowBl.join();
			mock_set_backlight_write_sleep_ms(0);
			uint32_t dir1 = 0u, bar1 = 0u;
			dijun_vdi_get_p01_stats_for_test(nullptr, nullptr, nullptr, &dir1, &bar1, nullptr, nullptr, nullptr, nullptr);
			check(dir1 > dir0 && bar1 > bar0 && mock_get_backlight_hw_tsan() == 0u &&
			      g_mock.backlight_writes_while_panel_off == 0 && g_mock.primary_panel_powered_off == 1,
			      "ADV-5B slow directUnlocked backlight write racing with OFF strictly converges to BRI=0 (0 offWrites)");

			(void)dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr);
			(void)::unlink(sockPath.c_str());
			if (cleanupSockDir)
				(void)::rmdir(sockDir.c_str());
			dijun_vdi_set_fp_anim_paths_for_test(nullptr, nullptr);
			RemoveTreeFiles(fpDir, 12u);
		}

		/* ADV-6: LTPO Phase B active -> dim backlight (<411 DBV) runs synchronously & exits Phase B immediately */
		{
			(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON);
			mock_advance_now_ms(200);
			(void)SetDisplayBacklight(0u, 32768u);
			dijun_vdi_flush_backlight_worker_for_test();
			int tBase = dijun_sys_now_ms();
			if (tBase < 45000)
				tBase = 45000;
			else
				tBase += 2000;
			mock_set_now_ms(tBase);
			LayerInfo ali{}; ali.width = 1440; ali.height = 3200; ali.type = V1_0::LAYER_TYPE_GRAPHIC;
			uint32_t aLid = 0u;
			if (CreateLayer(0u, ali, aLid) == 0)
				(void)DestroyLayer(0u, aLid);
			mock_set_now_ms(tBase + 1600);
			dijun_vdi_ltpo_phaseb_tick_for_test();
			char stBefore[512]{};
			char stAfter[512]{};
			(void)mock_get_ltpo_phaseb_state(stBefore, sizeof(stBefore));
			const bool enteredPhaseB = (std::strstr(stBefore, "phase_b_active=1") != nullptr);
			uint32_t dir0 = 0u, enq0 = 0u;
			dijun_vdi_get_p01_stats_for_test(&enq0, nullptr, nullptr, &dir0, nullptr, nullptr, nullptr, nullptr, nullptr);
			(void)SetDisplayBacklight(0u, 500u); /* < 411 DBV */
			uint32_t dir1 = 0u, enq1 = 0u;
			dijun_vdi_get_p01_stats_for_test(&enq1, nullptr, nullptr, &dir1, nullptr, nullptr, nullptr, nullptr, nullptr);
			(void)mock_get_ltpo_phaseb_state(stAfter, sizeof(stAfter));
			const bool exitedPhaseB = (std::strstr(stAfter, "phase_b_active=0") != nullptr);
			check(enteredPhaseB && exitedPhaseB && dir1 == dir0 && enq1 == enq0,
			      "ADV-6 LTPO Phase B syncs async policy so dim BL (<411 DBV) runs synchronously & exits Phase B");
		}

		/* ADV-9: SetHdrMetaData identical metadata dedups DRM hdr_output_blob (0 extra CREATEPROPBLOB) */
		{
			std::vector<HDRMetaData> meta = {
				{V1_0::MATAKEY_MAX_LUMINANCE, 1600.0f},
				{V1_0::MATAKEY_MAX_CONTENT_LIGHT_LEVEL, 1200.0f},
			};
			check(SetHdrMetaData(0u, meta) == 0, "ADV-9 initial SetHdrMetaData ok");
			int creates0 = g_mock.blob_calls;
			int live0 = g_mock.live_blob_count;
			for (int i = 0; i < 10; i++)
				(void)SetHdrMetaData(0u, meta);
			int creates1 = g_mock.blob_calls;
			meta[0].value = 2000.0f;
			(void)SetHdrMetaData(0u, meta);
			int creates2 = g_mock.blob_calls;
			int live2 = g_mock.live_blob_count;
			check(creates1 == creates0 && creates2 == creates1 + 1 && live2 == live0,
			      "ADV-9 10 identical SetHdrMetaData calls create 0 extra blobs; changed metadata replaces with 0 leak");
		}

		check(CountOpenFds() == fds0, "ADV-2A..ADV-10 red-team hardening section fd_delta == 0");
	}
}

} // namespace

int main()
{
	char tmpl[] = ".build_tmp_r4b1_ut_XXXXXX";
	std::string scratch;
	const char *envTmp = std::getenv("DIJUN_TEST_SCRATCH_DIR");
	if (envTmp != nullptr && envTmp[0] != '\0') {
		scratch = envTmp;
		(void)::mkdir(scratch.c_str(), 0700);
	} else {
		char *d = ::mkdtemp(tmpl);
		scratch = (d != nullptr) ? std::string(d) : std::string(".build_tmp_r4b1_ut");
	}

	TestPngDecoderAndDynamicFrames(scratch);
	TestDpModeParsingAndShippedConf();
	TestHdiEndToEndAllThreeFixes(scratch);

	if (envTmp == nullptr || envTmp[0] == '\0')
		(void)::rmdir(scratch.c_str());

	std::printf("SUMMARY suite=fix_r4_b1_display_vdi_dp1_aod_p01 checks=%d failures=%d status=%s\n",
		g_checks, g_fails, g_fails == 0 ? "PASS" : "FAIL");
	return g_fails == 0 ? 0 : 1;
}
