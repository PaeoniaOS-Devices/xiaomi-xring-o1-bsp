/* SPDX-License-Identifier: Apache-2.0
 * Wave G1-FIX Display VDI Regression Suite (3-mode: Normal + ASan/UBSan/LSan + TSan):
 *   - Suite A (P1-10): (821, 230) r=30px ROI sampling, C1 smoothstep low-DBV gain curve,
 *                      4ch (C/R/G/B) OLED crosstalk matrix compensation & anti-black-crush
 *                      clamping, low-DBV EMA damping, reversible switches, als_cwb_roi.conf
 *                      <= 511 B & 0644 hygiene, exact 64B ABI preservation.
 *   - Suite B (rgb_gamut_hw_allowed): boot-active CIE 2015 P3 3DLUT effective CRTC gamut
 *                      alignment (color_gamut==0 + post_3dlut_en==1 -> effective P3),
 *                      NATIVE mode legal sRGB/P3 hardware direct scanout increment vs
 *                      abnormal/non-std-transfer/HDR-on-SDR Fail-Closed fallback, and
 *                      Wave A-W2 Widevine L1 protected layer immunity from CLIENT fallback.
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
#include <string>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_als_cwb_roi.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;

extern "C" {
void dijun_vdi_set_rgb_gamut_guard_override_for_test(int val);
struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
void dijun_vdi_get_gamut_afbc_stats_for_test(uint32_t devId,
	uint32_t *outGamutClientFallbacks, uint32_t *outGamutHwAllowed,
	uint32_t *outAfbcClientFallbacks, uint32_t *outVsyncShortDrops);
void dijun_vdi_set_gamut_status_path_for_test(uint32_t devId, const char *path);
}

using namespace OHOS::HDI::Display::Composer;

namespace {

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
	int n = 0;
	while (struct dirent *de = ::readdir(d)) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		if (std::atoi(de->d_name) != dfd)
			n++;
	}
	::closedir(d);
	return n;
}

void DummyHotplug(uint32_t, bool, void *) {}

std::vector<int8_t> PackI32(int32_t v)
{
	std::vector<int8_t> out(4u, 0);
	std::memcpy(out.data(), &v, 4u);
	return out;
}

void WriteIdentityLut17File(const std::string &path)
{
	FILE *fp = std::fopen(path.c_str(), "wb");
	if (!fp)
		return;
	for (int b = 0; b < 17; b++) {
		for (int g = 0; g < 17; g++) {
			for (int r = 0; r < 17; r++) {
				int rv = (r * 4095 + 8) / 16;
				int gv = (g * 4095 + 8) / 16;
				int bv = (b * 4095 + 8) / 16;
				std::fprintf(fp, "%d %d %d\n", rv, gv, bv);
			}
		}
	}
	(void)std::fclose(fp);
}

struct ScopedBh {
	BufferHandle *p;
	bool ownFd;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt,
		uint64_t mod, int32_t size, uint64_t usage, bool own = true)
		: p(nullptr), ownFd(own)
	{
		size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1u, bytes));
		p->fd = fd;
		p->width = w;
		p->stride = stride;
		p->height = h;
		p->size = size;
		p->format = fmt;
		p->usage = usage;
		p->reserveFds = 0u;
		p->reserveInts = 4u;
		p->reserve[0] = static_cast<int32_t>(0x444A4D44u); /* 'DJMD' */
		p->reserve[1] = static_cast<int32_t>(mod & 0xFFFFFFFFULL);
		p->reserve[2] = static_cast<int32_t>((mod >> 32) & 0xFFFFFFFFULL);
		p->reserve[3] = 0;
	}
	~ScopedBh()
	{
		if (p) {
			if (ownFd && p->fd >= 0)
				(void)::close(p->fd);
			std::free(p);
		}
	}
};

uint32_t SetupRgbLayer(uint32_t devId, int32_t w, int32_t h, int32_t fmt,
	uint64_t mod, uint32_t z, uint64_t usage = 0ULL)
{
	V1_0::LayerInfo info{};
	info.width = w;
	info.height = h;
	info.type = V1_0::LAYER_TYPE_GRAPHIC;
	info.pixFormat = static_cast<V1_0::PixelFormat>(fmt);
	uint32_t lid = 0u;
	Check(CreateLayer(devId, info, lid) == 0, "SetupRgbLayer: CreateLayer ok");
	V1_0::IRect r{0, 0, w, h};
	Check(SetLayerCrop(devId, lid, r) == 0 && SetLayerRegion(devId, lid, r) == 0 &&
	      SetLayerZorder(devId, lid, z) == 0 &&
	      SetLayerCompositionType(devId, lid, V1_0::COMPOSITION_DEVICE) == 0,
	      "SetupRgbLayer: layer properties ok");
	int fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	Check(fd >= 0, "SetupRgbLayer: eventfd ok");
	ScopedBh bh(fd, w, h, w * 4, fmt, mod, w * h * 4, usage, true);
	Check(SetLayerBuffer(devId, lid, *bh.p, -1) == 0, "SetupRgbLayer: SetLayerBuffer ok");
	return lid;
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

int CreateSolidRgbMemFile(const std::string &path, uint32_t w, uint32_t h,
	uint8_t r, uint8_t g, uint8_t b)
{
	int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	std::vector<uint8_t> row(static_cast<size_t>(w) * 4u);
	for (uint32_t x = 0u; x < w; x++) {
		row[x * 4u + 0u] = r;
		row[x * 4u + 1u] = g;
		row[x * 4u + 2u] = b;
		row[x * 4u + 3u] = 255u;
	}
	for (uint32_t y = 0u; y < h; y++) {
		if (::write(fd, row.data(), row.size()) != static_cast<ssize_t>(row.size())) {
			(void)::close(fd);
			return -1;
		}
	}
	return fd;
}

void RunSuiteAP110AlsRoiAnd4chAntiCrush(const std::string &tmpDir)
{
	/* A1: Repo als_cwb_roi.conf size <= 511 B, mode 0644/readable, all extended keys parsed */
	{
		const std::string confPath = "configs/als_cwb_roi.conf";
		struct stat st{};
		Check(::stat(confPath.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
		      st.st_size > 0 && st.st_size <= 511,
		      "A1a: configs/als_cwb_roi.conf exists, regular file, strictly <= 511 B");
		Check((st.st_mode & 0777) == 0644,
		      "A1a: configs/als_cwb_roi.conf preserves 0644 DAC hygiene");

		char absBuf[4096];
		Check(::realpath(confPath.c_str(), absBuf) != nullptr, "A1a: realpath ok");
		struct dijun_als_roi_conf_v1 cfg{};
		dijun_als_roi_conf_init_default(&cfg);
		Check(dijun_als_roi_parse_conf_file_ex(absBuf, &cfg) == 0,
		      "A1b: parse_conf_file_ex succeeds on repo als_cwb_roi.conf");
		Check(cfg.enable == 1u && cfg.center_x == 821u && cfg.center_y == 230u &&
		      cfg.radius_px == 30u && cfg.anti_crush == 1u && cfg.matrix_comp == 1u &&
		      cfg.low_dbv_knee == 512u && cfg.leak_cap_permille == 850u &&
		      cfg.low_dbv_ema_num == 3u,
		      "A1b: all (821,230) r=30 & anti-black-crush config keys match SSOT");

		/* Legacy 5-arg parser compatibility */
		uint8_t en = 0u;
		uint16_t cx = 0u, cy = 0u, rad = 0u;
		Check(dijun_als_roi_parse_conf_file(absBuf, &en, &cx, &cy, &rad) == 0 &&
		      en == 1u && cx == 821u && cy == 230u && rad == 30u,
		      "A1c: legacy 5-arg dijun_als_roi_parse_conf_file remains 100% compatible");
	}

	/* A2: Low-DBV C1 smoothstep gain curve boundary & strict monotonicity */
	{
		Check(dijun_als_low_dbv_gain_q16(0u, 512u, 1) == 0u,
		      "A2a: dbv=0 produces exact 0 leakage gain");
		Check(dijun_als_low_dbv_gain_q16(512u, 512u, 1) == DIJUN_ALS_CWB_Q16_ONE &&
		      dijun_als_low_dbv_gain_q16(4095u, 512u, 1) == DIJUN_ALS_CWB_Q16_ONE &&
		      dijun_als_low_dbv_gain_q16(16383u, 512u, 1) == DIJUN_ALS_CWB_Q16_ONE,
		      "A2b: dbv >= low_dbv_knee returns exact 65536 (1.0x)");
		Check(dijun_als_low_dbv_gain_q16(32u, 512u, 0) == DIJUN_ALS_CWB_Q16_ONE,
		      "A2c: anti_crush_en=0 reversible switch restores flat 1.0x gain");

		uint32_t prev = dijun_als_low_dbv_gain_q16(1u, 512u, 1);
		Check(prev >= DIJUN_ALS_CWB_LOW_DBV_MIN_GAIN_Q16 && prev < DIJUN_ALS_CWB_Q16_ONE / 8u,
		      "A2d: dbv=1 starts safely at low-DBV anti-crush floor");
		bool mono = true;
		for (uint32_t dbv = 2u; dbv <= 512u; dbv++) {
			uint32_t cur = dijun_als_low_dbv_gain_q16(dbv, 512u, 1);
			if (cur < prev || cur > DIJUN_ALS_CWB_Q16_ONE)
				mono = false;
			prev = cur;
		}
		Check(mono && prev == DIJUN_ALS_CWB_Q16_ONE,
		      "A2e: low-DBV curve strictly monotonic across [1..512] with exact 65536 join");
	}

	/* A3: 4ch (C/R/G/B) spectral crosstalk matrix compensation & anti-black-crush clamp */
	{
		struct dijun_als_4ch_matrix_q12 mat{};
		dijun_als_4ch_matrix_init_dijun_default(&mat);

		/* Valid high-DBV white ROI record */
		struct dijun_als_cwb_roi_v1 roi{};
		roi.seq = 2u;
		roi.magic = DIJUN_ALS_CWB_MAGIC;
		roi.version = DIJUN_ALS_CWB_VERSION;
		roi.flags = DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR;
		roi.center_x = 821u;
		roi.center_y = 230u;
		roi.radius_px = 30u;
		roi.dbv_raw = 8192u; /* ~50% DBV */
		roi.mono_ts_ns = 1000000000ULL;
		roi.lin_r_q16 = DIJUN_ALS_CWB_Q16_ONE;
		roi.lin_g_q16 = DIJUN_ALS_CWB_Q16_ONE;
		roi.lin_b_q16 = DIJUN_ALS_CWB_Q16_ONE;
		roi.crc32 = dijun_als_cwb_compute_crc32(&roi);

		/* A3a: Bright ambient + OLED white leakage -> clean subtraction without clamping */
		struct dijun_als_4ch_raw bright{20000u, 8000u, 12000u, 6000u};
		struct dijun_als_4ch_comp_out out{};
		Check(dijun_als_4ch_compensate(&bright, &roi, &mat, &out) == 0 && out.applied == 1u,
		      "A3a: 4ch compensation applied on valid ROI");
		Check(out.clamped_mask == 0u &&
		      out.comp.c < bright.c && out.comp.r < bright.r &&
		      out.comp.g < bright.g && out.comp.b < bright.b &&
		      out.comp.c == bright.c - out.est_leak.c,
		      "A3a: bright ambient subtracts exact 4ch crosstalk leakage with zero clamping");

		/* A3b: Dim dark-room ambient under bright white UI -> anti-black-crush prevents 0 dead-black! */
		struct dijun_als_4ch_raw dim{100u, 40u, 60u, 20u};
		struct dijun_als_4ch_comp_out outDim{};
		Check(dijun_als_4ch_compensate(&dim, &roi, &mat, &outDim) == 0 && outDim.applied == 1u,
		      "A3b: dim ambient compensation succeeds");
		Check(outDim.clamped_mask == 0x0Fu &&
		      outDim.comp.c >= 15u && outDim.comp.r >= 6u &&
		      outDim.comp.g >= 9u && outDim.comp.b >= 3u,
		      "A3b: anti-black-crush 85% cap keeps >=15% positive ambient residual across all 4ch");

		/* Ultra-dim 2-count reading preserves >=1 count ambient floor */
		struct dijun_als_4ch_raw ultraDim{2u, 1u, 1u, 0u};
		struct dijun_als_4ch_comp_out outUltra{};
		Check(dijun_als_4ch_compensate(&ultraDim, &roi, &mat, &outUltra) == 0 &&
		      outUltra.comp.c >= 1u && outUltra.comp.r == 1u &&
		      outUltra.comp.g == 1u && outUltra.comp.b == 0u,
		      "A3c: ultra-dim reading preserves min_ambient_floor=1 while zero stays zero");

		/* Reversible switch: anti_crush_en=0 allows full saturating subtraction to 0 */
		struct dijun_als_4ch_matrix_q12 matNoCrush = mat;
		matNoCrush.anti_crush_en = 0u;
		struct dijun_als_4ch_comp_out outUncapped{};
		Check(dijun_als_4ch_compensate(&dim, &roi, &matNoCrush, &outUncapped) == 0 &&
		      outUncapped.clamped_mask == 0u && outUncapped.comp.c == 0u,
		      "A3d: anti_crush_en=0 reversible switch bypasses anti-crush clamp");

		/* Reversible switch: matrix_comp_en=0 -> Fail-Closed passthrough */
		struct dijun_als_4ch_matrix_q12 matOff = mat;
		matOff.matrix_comp_en = 0u;
		struct dijun_als_4ch_comp_out outOff{};
		Check(dijun_als_4ch_compensate(&bright, &roi, &matOff, &outOff) == 0 &&
		      outOff.applied == 0u && outOff.comp.c == bright.c && outOff.comp.g == bright.g,
		      "A3e: matrix_comp_en=0 cleanly bypasses 4ch compensation");

		/* Fail-Closed on corrupted CRC or cleared VALID flag */
		struct dijun_als_cwb_roi_v1 badRoi = roi;
		badRoi.flags = 0u;
		badRoi.crc32 = dijun_als_cwb_compute_crc32(&badRoi);
		struct dijun_als_4ch_comp_out outInvalid{};
		Check(dijun_als_4ch_compensate(&bright, &badRoi, &mat, &outInvalid) == 0 &&
		      outInvalid.applied == 0u && outInvalid.comp.c == bright.c,
		      "A3f: VALID=0 ROI fails closed to untouched raw counts");

		/* Pure-R OLED pixel cross-talk: R channel leakage >> G & B channel leakage */
		struct dijun_als_cwb_roi_v1 redRoi = roi;
		redRoi.lin_r_q16 = DIJUN_ALS_CWB_Q16_ONE;
		redRoi.lin_g_q16 = 0u;
		redRoi.lin_b_q16 = 0u;
		redRoi.crc32 = dijun_als_cwb_compute_crc32(&redRoi);
		struct dijun_als_4ch_comp_out outRed{};
		Check(dijun_als_4ch_compensate(&bright, &redRoi, &mat, &outRed) == 0 &&
		      outRed.est_leak.r > outRed.est_leak.g * 5u &&
		      outRed.est_leak.g > outRed.est_leak.b * 4u,
		      "A3g: pure-Red ROI exhibits dominant R leakage with bounded G/B crosstalk");

		/* Overflow/saturation immunity on UINT32_MAX raw counts */
		struct dijun_als_4ch_raw maxRaw{UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX};
		struct dijun_als_4ch_comp_out outMax{};
		Check(dijun_als_4ch_compensate(&maxRaw, &roi, &mat, &outMax) == 0 &&
		      outMax.applied == 1u && outMax.comp.c < UINT32_MAX &&
		      outMax.comp.c > UINT32_MAX - 10000u,
		      "A3h: UINT32_MAX raw counts free of integer overflow");
	}

	/* A4: Producer end-to-end low-DBV damping & EMA smoothing vs high-DBV exact passthrough */
	{
		std::string shmPath = tmpDir + "/als_g1_shm.bin";
		std::string fbWhitePath = tmpDir + "/fb_white_g1.bin";
		std::string fbBlackPath = tmpDir + "/fb_black_g1.bin";
		int fdW = CreateSolidRgbMemFile(fbWhitePath, 960u, 320u, 255u, 255u, 255u);
		int fdB = CreateSolidRgbMemFile(fbBlackPath, 960u, 320u, 0u, 0u, 0u);
		Check(fdW >= 0 && fdB >= 0, "A4: create linear test framebuffers");

		struct dijun_als_roi_producer prod{};
		dijun_als_roi_producer_init(&prod);
		std::snprintf(prod.shm_path_override, sizeof(prod.shm_path_override), "%s", shmPath.c_str());
		prod.enabled_override_set = 1u;
		prod.enabled_override_val = 1u;

		/* Low-DBV=128 (< knee=512) white frame -> damped strictly below 65536 and tagged */
		Check(dijun_als_roi_producer_on_frame(&prod, 1000000000ULL, 1, 0, 0,
			128u, fdW, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_ABGR8888,
			960u, 320u, 960u * 4u) == 0, "A4a: low-DBV frame 1 publish ok");
		struct dijun_als_cwb_roi_v1 rec1{};
		Check(dijun_als_cwb_read_seqlock(prod.shm_page, &rec1) == 0 &&
		      rec1.center_x == 821u && rec1.center_y == 230u && rec1.radius_px == 30u &&
		      rec1.lin_r_q16 > 0u && rec1.lin_r_q16 < DIJUN_ALS_CWB_Q16_ONE / 2u &&
		      (rec1.flags & DIJUN_ALS_CWB_FLAG_LOW_DBV_SCALED) != 0u &&
		      prod.low_dbv_damped_count == 1u,
		      "A4a: low-DBV white ROI smoothly damped below 0.5x and tagged LOW_DBV_SCALED");

		/* A4d (P0-2): Chained producer -> consumer at dbv=128 MUST apply gain exactly 1x
		 * (never gain^2 double attenuation), matching an un-damped raw dbv=128 ROI! */
		{
			struct dijun_als_4ch_matrix_q12 mat{};
			dijun_als_4ch_matrix_init_dijun_default(&mat);
			struct dijun_als_4ch_raw amb{20000u, 8000u, 12000u, 6000u};
			struct dijun_als_4ch_comp_out chainedOut{};
			Check(dijun_als_4ch_compensate(&amb, &rec1, &mat, &chainedOut) == 0 &&
			      chainedOut.applied == 1u &&
			      chainedOut.low_dbv_gain_q16 == DIJUN_ALS_CWB_Q16_ONE,
			      "A4d: consumer skips duplicate low-DBV scaling when LOW_DBV_SCALED set");

			struct dijun_als_cwb_roi_v1 rawUnscaled = rec1;
			rawUnscaled.flags = (uint16_t)(DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR);
			rawUnscaled.lin_r_q16 = DIJUN_ALS_CWB_Q16_ONE;
			rawUnscaled.lin_g_q16 = DIJUN_ALS_CWB_Q16_ONE;
			rawUnscaled.lin_b_q16 = DIJUN_ALS_CWB_Q16_ONE;
			rawUnscaled.crc32 = dijun_als_cwb_compute_crc32(&rawUnscaled);
			struct dijun_als_4ch_comp_out rawOut{};
			uint32_t expectedGain = dijun_als_low_dbv_gain_q16(128u, mat.low_dbv_knee, 1);
			Check(dijun_als_4ch_compensate(&amb, &rawUnscaled, &mat, &rawOut) == 0 &&
			      rawOut.applied == 1u && rawOut.low_dbv_gain_q16 == expectedGain,
			      "A4d: un-scaled raw dbv=128 ROI applies single low-DBV gain on consumer");

			auto absDiff = [](uint32_t a, uint32_t b) -> uint32_t {
				return (a >= b) ? (a - b) : (b - a);
			};
			Check(chainedOut.est_leak.c > 0u && rawOut.est_leak.c > 0u &&
			      absDiff(chainedOut.est_leak.c, rawOut.est_leak.c) <= 2u &&
			      absDiff(chainedOut.est_leak.r, rawOut.est_leak.r) <= 2u &&
			      absDiff(chainedOut.est_leak.g, rawOut.est_leak.g) <= 2u &&
			      absDiff(chainedOut.est_leak.b, rawOut.est_leak.b) <= 2u,
			      "A4d: dbv=128 producer->consumer matches 1x gain (zero gain^2 double attenuation)");
		}

		/* Next low-DBV frame drops to black -> 3/4 EMA prevents abrupt single-frame zero drop */
		Check(dijun_als_roi_producer_on_frame(&prod, 1200000000ULL, 1, 0, 0,
			128u, fdB, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_ABGR8888,
			960u, 320u, 960u * 4u) == 0, "A4b: low-DBV frame 2 publish ok");
		struct dijun_als_cwb_roi_v1 rec2{};
		Check(dijun_als_cwb_read_seqlock(prod.shm_page, &rec2) == 0 &&
		      rec2.lin_r_q16 > 0u && rec2.lin_r_q16 < rec1.lin_r_q16 &&
		      prod.low_dbv_damped_count == 2u,
		      "A4b: low-DBV EMA smooths abrupt white->black transition without sudden step");

		/* High-DBV=4095 (>= knee=512) white frame -> bit-exact 65536 untouched */
		Check(dijun_als_roi_producer_on_frame(&prod, 1400000000ULL, 1, 0, 0,
			4095u, fdW, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_ABGR8888,
			960u, 320u, 960u * 4u) == 0, "A4c: high-DBV frame 3 publish ok");
		struct dijun_als_cwb_roi_v1 rec3{};
		Check(dijun_als_cwb_read_seqlock(prod.shm_page, &rec3) == 0 &&
		      rec3.lin_r_q16 == DIJUN_ALS_CWB_Q16_ONE &&
		      rec3.lin_g_q16 == DIJUN_ALS_CWB_Q16_ONE &&
		      rec3.lin_b_q16 == DIJUN_ALS_CWB_Q16_ONE &&
		      (rec3.flags & DIJUN_ALS_CWB_FLAG_LOW_DBV_SCALED) == 0u &&
		      rec3.reserved[0] == 0u && rec3.reserved[3] == 0u,
		      "A4c: high-DBV linear RGB remains 1:1 bit-exact (65536) with 64B ABI intact");

		dijun_als_roi_producer_fini(&prod, 1600000000ULL);
		(void)::close(fdW);
		(void)::close(fdB);
		(void)::unlink(shmPath.c_str());
		(void)::unlink(fbWhitePath.c_str());
		(void)::unlink(fbBlackPath.c_str());
	}
}

void RunSuiteBRgbGamutHwAllowedAlignment(const std::string &tmpDir)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	std::string vendorDir = tmpDir + "/vendor_lut";
	(void)::mkdir(vendorDir.c_str(), 0700);
	WriteIdentityLut17File(vendorDir + "/miLut_15.txt");
	WriteIdentityLut17File(vendorDir + "/miLut_16.txt");

	Check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "B1: RegHotPlugCallback ok");
	const int fdStart = CountOpenFds();
	struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
	Check(kms != nullptr, "B1: kms valid");
	dijun_vdi_set_cie2015_vendor_dir(kms, vendorDir.c_str());
	dijun_vdi_set_rgb_gamut_guard_override_for_test(-1);

	/* B1: Cold-boot state (b000043 repro): SetDisplayPowerStatus(ON) loads CIE 2015 P3
	 * 3DLUT (miLut_16.txt, post_3dlut_en==1) BEFORE RenderService calls SetDisplayColorGamut(),
	 * so raw kms->color_gamut == 0! Effective CRTC gamut MUST resolve to DISPLAY_P3 (6)! */
	kms->color_gamut = 0;
	kms->cie2015_boot_attempted = 0u;
	kms->post_3dlut_en = 0;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "B1a: POWER_STATUS_ON");
	Check(kms->color_gamut == 0 && kms->post_3dlut_en == 1 &&
	      dijun_vdi_effective_crtc_gamut(kms) == 6,
	      "B1a: boot-active P3 3DLUT with raw color_gamut==0 resolves effective CRTC gamut == 6");

	int32_t ctFmt = 0, ctDs = 0;
	Check(GetDisplayClientTargetProperty(0u, ctFmt, ctDs) == 0 &&
	      ctDs == static_cast<int32_t>(OHOS::HDI::Display::Composer::GAMUT_DISPLAY_P3),
	      "B1b: GetDisplayClientTargetProperty advertises GAMUT_DISPLAY_P3 on boot P3 3DLUT");

	/* P3 RGB layer on boot P3 3DLUT increments rgb_gamut_hw_allowed! */
	const uint64_t kRgb071 = DRM_FORMAT_MOD_ARM_AFBC(
		AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 | AFBC_FORMAT_MOD_YTR |
		AFBC_FORMAT_MOD_SPLIT | AFBC_FORMAT_MOD_SPARSE);
	constexpr int32_t kDisplayP3SrgbFull = 6 | 0x300 | 0x20000;
	constexpr int32_t kBt709SrgbFull     = 0x00020302;
	constexpr int32_t kBt2020SrgbFull    = 7 | 0x300 | 0x20000;
	constexpr int32_t kP3LinearFull      = 6 | 0x200 | 0x20000;

	uint32_t fb0 = 0u, hw0 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fb0, &hw0, nullptr, nullptr);

	uint32_t lidP3 = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u);
	Check(SetLayerPerFrameParameter(0u, lidP3, "Dataspace", PackI32(kDisplayP3SrgbFull)) == 0,
	      "B1c: tag P3 layer");
	bool needFlush = true;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "B1c: P3 RGB layer passes HW direct scanout on boot-active P3 3DLUT (color_gamut==0)");
	uint32_t fb1 = 0u, hw1 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fb1, &hw1, nullptr, nullptr);
	Check(hw1 == hw0 + 1u && fb1 == fb0,
	      "B1c: rgb_gamut_hw_allowed incremented cleanly on boot P3 3DLUT");

	/* Exported dpu_gamut.status reports crtc_color_gamut=6 & rgb_gamut_hw_allowed >= 1 */
	{
		std::string stPath = tmpDir + "/dpu_gamut_b1.status";
		dijun_vdi_set_gamut_status_path_for_test(0u, stPath.c_str());
		dijun_vdi_maybe_export_gamut_status(kms, 1, 1);
		FILE *fp = std::fopen(stPath.c_str(), "rb");
		Check(fp != nullptr, "B1d: dpu_gamut.status written");
		if (fp) {
			char buf[512]{};
			(void)std::fread(buf, 1u, sizeof(buf) - 1u, fp);
			(void)std::fclose(fp);
			Check(std::strstr(buf, "crtc_color_gamut=6\n") != nullptr &&
			      std::strstr(buf, "rgb_gamut_hw_allowed=1\n") != nullptr,
			      "B1d: dpu_gamut.status reflects effective crtc_color_gamut=6 & hw_allowed=1");
		}
		dijun_vdi_set_gamut_status_path_for_test(0u, nullptr);
		(void)::unlink(stPath.c_str());
	}

	/* Untagged/sRGB layer on boot P3 3DLUT still routes Fail-Closed to CLIENT (protects 3DLUT) */
	Check(SetLayerPerFrameParameter(0u, lidP3, "Dataspace", PackI32(kBt709SrgbFull)) == 0,
	      "B1e: re-tag layer sRGB");
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "B1e: sRGB layer on boot P3 3DLUT routes Fail-Closed to CLIENT");
	Check(DestroyLayer(0u, lidP3) == 0, "B1e: destroy ok");

	/* B1f (P1-3): When HDR bypasses 3DLUT with raw color_gamut==0, effective CRTC gamut
	 * MUST NOT deduce SDR P3/sRGB from post_3dlut_en! */
	{
		kms->hdr_meta_active = 1;
		Check(dijun_vdi_effective_crtc_gamut(kms) == 0,
		      "B1f: hdr_meta_active bypasses 3DLUT SDR gamut deduction");
		kms->hdr_meta_active = 0;

		kms->spatial_dap_vision_active = 1;
		Check(dijun_vdi_effective_crtc_gamut(kms) == 0,
		      "B1f: spatial_dap_vision_active bypasses 3DLUT SDR gamut deduction");
		kms->spatial_dap_vision_active = 0;

		kms->hdr_vivid_active = 1;
		Check(dijun_vdi_effective_crtc_gamut(kms) == 0,
		      "B1f: hdr_vivid_active bypasses 3DLUT SDR gamut deduction");
		kms->hdr_vivid_active = 0;

		kms->peak_hdr_hw_enabled = 1;
		Check(dijun_vdi_effective_crtc_gamut(kms) == 0,
		      "B1f: peak_hdr_hw_enabled bypasses 3DLUT SDR gamut deduction");
		kms->peak_hdr_hw_enabled = 0;

		kms->post_3dlut_hdr_bypassed = 1;
		Check(dijun_vdi_effective_crtc_gamut(kms) == 0,
		      "B1f: post_3dlut_hdr_bypassed bypasses 3DLUT SDR gamut deduction");
		kms->post_3dlut_hdr_bypassed = 0;

		Check(dijun_vdi_effective_crtc_gamut(kms) == 6,
		      "B1f: clearing all HDR bypass flags restores effective CRTC P3 gamut == 6");
	}

	/* B2: Genuine COLOR_GAMUT_NATIVE (post_3dlut_en==0): legal sRGB & P3 RGB layers
	 * increment rgb_gamut_hw_allowed, while non-standard transfer & BT2020 Fail-Closed! */
	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_NATIVE) == 0,
	      "B2a: switch to COLOR_GAMUT_NATIVE");
	Check(kms->color_gamut == 0 && kms->post_3dlut_en == 0 &&
	      dijun_vdi_effective_crtc_gamut(kms) == 0,
	      "B2a: explicit COLOR_GAMUT_NATIVE has post_3dlut_en==0 & effective gamut==0");

	uint32_t fbN0 = 0u, hwN0 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fbN0, &hwN0, nullptr, nullptr);

	uint32_t lidNat = SetupRgbLayer(0u, 1440, 3200, 12, kRgb071, 0u);
	Check(SetLayerPerFrameParameter(0u, lidNat, "Dataspace", PackI32(kBt709SrgbFull)) == 0,
	      "B2b: tag sRGB in NATIVE");
	needFlush = true;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "B2b: legal sRGB RGB layer allowed HW scanout in NATIVE");

	Check(SetLayerPerFrameParameter(0u, lidNat, "Dataspace", PackI32(kDisplayP3SrgbFull)) == 0,
	      "B2c: tag P3 in NATIVE");
	needFlush = true;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "B2c: legal P3 RGB layer allowed HW scanout in NATIVE");

	uint32_t fbN1 = 0u, hwN1 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fbN1, &hwN1, nullptr, nullptr);
	Check(hwN1 == hwN0 + 2u && fbN1 == fbN0,
	      "B2c: both legal sRGB & P3 RGB layers incremented rgb_gamut_hw_allowed in NATIVE");

	/* Negative/abnormal layers in NATIVE MUST Fail-Closed to COMPOSITION_CLIENT */
	Check(SetLayerPerFrameParameter(0u, lidNat, "Dataspace", PackI32(kP3LinearFull)) == 0,
	      "B2d: tag non-standard linear transfer in NATIVE");
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "B2d: non-standard transfer RGB layer fails closed to CLIENT in NATIVE");

	Check(SetLayerPerFrameParameter(0u, lidNat, "Dataspace", PackI32(kBt2020SrgbFull)) == 0,
	      "B2e: tag BT2020 wide gamut in NATIVE");
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "B2e: incompatible BT2020 RGB layer fails closed to CLIENT in NATIVE");

	uint32_t fbN2 = 0u, hwN2 = 0u;
	dijun_vdi_get_gamut_afbc_stats_for_test(0u, &fbN2, &hwN2, nullptr, nullptr);
	Check(fbN2 == fbN1 + 2u && hwN2 == hwN1,
	      "B2e: abnormal NATIVE layers incremented rgb_gamut_client_fallbacks (Fail-Closed)");
	Check(DestroyLayer(0u, lidNat) == 0, "B2e: destroy ok");

	/* B3: Wave A-W2 Widevine L1 protected RGB layer on P3 CRTC MUST NEVER route to CLIENT! */
	Check(SetDisplayColorGamut(0u, OHOS::HDI::Display::Composer::COLOR_GAMUT_DISPLAY_P3) == 0,
	      "B3: switch to DISPLAY_P3");
	constexpr uint64_t kOhosUseProtected = (1ULL << 11); /* HBM_USE_PROTECTED */
	uint32_t lidProt = SetupRgbLayer(0u, 1440, 3200, 12, DRM_FORMAT_MOD_LINEAR, 0u, kOhosUseProtected);
	/* Even if untagged/sRGB, protected layer MUST NOT fall back to COMPOSITION_CLIENT! */
	Check(SetLayerPerFrameParameter(0u, lidProt, "Dataspace", PackI32(kBt709SrgbFull)) == 0,
	      "B3: tag protected RGB layer sRGB on P3 CRTC");
	needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0, "B3: PrepareDisplayLayers ok");
	std::vector<uint32_t> chgL;
	std::vector<int32_t> chgT;
	Check(GetDisplayCompChange(0u, chgL, chgT) == 0 &&
	      FindCompType(chgL, chgT, lidProt) != static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
	      "B3: Widevine L1 protected layer NEVER routed to COMPOSITION_CLIENT by RGB gamut guard");
	Check(DestroyLayer(0u, lidProt) == 0, "B3: destroy protected layer ok");

	Check(CountOpenFds() == fdStart, "B4: strict fd_delta == 0");
}

} // namespace

int main()
{
	const char *baseEnv = std::getenv("DIJUN_TEST_TMPDIR");
	if (!baseEnv || !baseEnv[0])
		baseEnv = std::getenv("TMPDIR");
	const char *homeEnv = std::getenv("HOME");
	std::string tmpDir = (baseEnv && baseEnv[0])
				     ? std::string(baseEnv)
				     : (homeEnv && homeEnv[0]
						? (std::string(homeEnv) + "/.cache/paeonia-tmp/g1_disp")
						: std::string("."));
	(void)::mkdir(tmpDir.c_str(), 0700);
	tmpDir += "/g1_fix_" + std::to_string(static_cast<long>(::getpid()));
	(void)::mkdir(tmpDir.c_str(), 0700);

	RunSuiteAP110AlsRoiAnd4chAntiCrush(tmpDir);
	RunSuiteBRgbGamutHwAllowedAlignment(tmpDir);

	const int checks = g_checks.load();
	const int fails = g_fails.load();
	std::printf("test_g1_fix_als_roi_and_gamut: checks=%d fails=%d\n", checks, fails);
	return fails == 0 ? 0 : 1;
}
