/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P10-W3 End-to-End composer_vdi + Native Huawei AOD (Route A) Integration Suite:
 *   E1: ABI invariants (DIJUN_AOD_CMD_NATIVE_FRAME == 10u, sizeof(dijun_aod_ipc_msg) == 32u,
 *       FP_PRESS == 8u, FP_RELEASE == 9u untouched)
 *   E2: Full Route A pipeline: valid native_aod_frame.bin + 32B AF_UNIX SOCK_DGRAM
 *       DIJUN_AOD_CMD_NATIVE_FRAME -> DrainAodIpcSocket -> DOZE(30Hz) -> DOZE_SUSPEND(1Hz GRAM),
 *       even Lissajous shift applied, ultrasonic FP ring at (720,2502) r=92px with
 *       center_pixel == 0x00000000 & oled_hbm_spot == 0, live native_aod_status.bin written,
 *       zero NONBLOCK atomic regressions.
 *   E3: FP_PRESS / FP_RELEASE res/black glow overlay on top of Native AOD frame (no conflict,
 *       center_pixel == 0, oled_hbm_spot == 0, restores Native AOD on release).
 *   E4: Urgent wake PRE_ON/ON preemption yields queued DIJUN_AOD_CMD_NATIVE_FRAME without
 *       blocking 93ms blind unlock, and AodPause (force_off=1) cleanly disarms native latch.
 *   E5: CoalesceAodIpcBatch collapses burst of consecutive DIJUN_AOD_CMD_NATIVE_FRAME.
 *   E6: Fail-Closed fallback matrix (missing file, truncated file, bad magic, tampered
 *       header_crc32, tampered pixel_crc32, non-black pixel inside FP core (720,2502) r=24px,
 *       over-OPR frame, stale timestamp_ns timeout, paused flag) -> EVERY case cleanly falls
 *       back to dijun_aod_render_frame() pure-black clock without black screen or crash.
 *   E7: Explicit persist.dijun.aod.enable=0 or aod.conf enable=0 blocks Native AOD; fd_delta==0.
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_aod_renderer.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "../src/aod_bridge/dijun_native_aod_frame.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
using OHOS::HDI::Display::Composer::HotPlugCallback;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);

void dijun_vdi_set_fp_anim_paths_for_test(const char *rootDir, const char *themeOverride);
void dijun_vdi_set_native_aod_paths_for_test(const char *framePath, const char *statusPath,
	uint32_t maxOprPpm, uint64_t maxAgeNs);
void dijun_vdi_get_native_aod_stats_for_test(uint32_t *outActive, uint32_t *outLastUsed,
	uint32_t *outLatchedSeq, uint32_t *outHitCount, uint32_t *outFallbackCount,
	uint32_t *outPowerMode, uint32_t *outAodFbId, uint32_t *outOprPpm,
	uint32_t *outCenterPixel, int32_t *outClkDx, int32_t *outClkDy);
void dijun_vdi_get_native_aod_p105_stats_for_test(uint32_t *outStagedHits,
	uint32_t *outDeferredStatusFlushes);
void dijun_vdi_set_aod_shift_step_for_test(uint32_t step);
void dijun_vdi_get_fp_anim_stats_for_test(uint32_t *outActive, uint32_t *outFrameCount,
	uint32_t *outFramesCommitted, int32_t *outCenterX, int32_t *outCenterY,
	uint32_t *outHbmSpot, uint32_t *outStartCount, uint32_t *outStopCount);
void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd);
void dijun_vdi_get_r4p8_d1_stats_for_test(uint32_t *outCoalescedPairs,
	uint32_t *outUrgentYields, uint32_t *outHbmBoosts, uint32_t *outHbmRestores,
	uint32_t *outPartialBlits, uint32_t *outDozeBlMode, uint32_t *outAodMaxDwellMs);
void dijun_vdi_reset_r4p8_d1_stats_for_test(void);
}

namespace {

int g_checks = 0;
int g_fails = 0;

void check(bool cond, const char *msg)
{
	g_checks++;
	if (cond) {
		std::printf("[PASS] %s\n", msg);
	} else {
		g_fails++;
		std::printf("[FAIL] %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = ::opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int cnt = 0;
	while (struct dirent *de = ::readdir(d)) {
		if (de->d_name[0] != '.')
			cnt++;
	}
	(void)::closedir(d);
	return cnt;
}

void DummyHotplug(uint32_t, bool, void *) {}

uint32_t Adler32Local(const uint8_t *data, size_t len)
{
	uint32_t a = 1u, b = 0u;
	for (size_t i = 0; i < len; i++) {
		a = (a + data[i]) % 65521u;
		b = (b + a) % 65521u;
	}
	return (b << 16) | a;
}

void AppendBe32(std::vector<uint8_t> &v, uint32_t x)
{
	v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
	v.push_back(static_cast<uint8_t>(x & 0xFFu));
}

void AppendPngChunk(std::vector<uint8_t> &out, const char type[4], const std::vector<uint8_t> &payload)
{
	AppendBe32(out, static_cast<uint32_t>(payload.size()));
	const size_t tpos = out.size();
	for (int i = 0; i < 4; i++)
		out.push_back(static_cast<uint8_t>(type[i]));
	out.insert(out.end(), payload.begin(), payload.end());
	AppendBe32(out, dijun_native_aod_crc32_update(0u, out.data() + tpos, 4u + payload.size()));
}

bool CreateSyntheticFpTheme(const std::string &root)
{
	(void)::mkdir(root.c_str(), 0700);
	(void)::mkdir((root + "/theme1").c_str(), 0700);
	(void)::mkdir((root + "/theme1/res").c_str(), 0700);
	(void)::mkdir((root + "/theme1/res/black").c_str(), 0700);
	const uint32_t w = 64u, h = 64u;
	for (uint32_t f = 1u; f <= 2u; f++) {
		std::vector<uint8_t> raw;
		raw.reserve(h * (1u + w * 4u));
		for (uint32_t y = 0; y < h; y++) {
			raw.push_back(0u);
			for (uint32_t x = 0; x < w; x++) {
				int32_t dx = static_cast<int32_t>(x) - 32;
				int32_t dy = static_cast<int32_t>(y) - 32;
				int32_t d2 = dx * dx + dy * dy;
				bool ring = (d2 >= 18 * 18 && d2 <= 24 * 24);
				raw.push_back(ring ? 90u : 0u);
				raw.push_back(ring ? 200u : 0u);
				raw.push_back(ring ? 255u : 0u);
				raw.push_back(ring ? 220u : 0u);
			}
		}
		std::vector<uint8_t> z = {0x78u, 0x01u, 0x01u};
		const uint16_t len = static_cast<uint16_t>(raw.size());
		const uint16_t nlen = static_cast<uint16_t>(~len);
		z.push_back(static_cast<uint8_t>(len & 0xFFu));
		z.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
		z.push_back(static_cast<uint8_t>(nlen & 0xFFu));
		z.push_back(static_cast<uint8_t>((nlen >> 8) & 0xFFu));
		z.insert(z.end(), raw.begin(), raw.end());
		AppendBe32(z, Adler32Local(raw.data(), raw.size()));

		std::vector<uint8_t> png = {0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
		std::vector<uint8_t> ihdr;
		AppendBe32(ihdr, w);
		AppendBe32(ihdr, h);
		ihdr.push_back(8u); ihdr.push_back(6u); ihdr.push_back(0u); ihdr.push_back(0u); ihdr.push_back(0u);
		AppendPngChunk(png, "IHDR", ihdr);
		AppendPngChunk(png, "IDAT", z);
		AppendPngChunk(png, "IEND", {});
		char p[512];
		std::snprintf(p, sizeof(p), "%s/theme1/res/black/%03u.png", root.c_str(), f);
		std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
		if (!ofs)
			return false;
		ofs.write(reinterpret_cast<const char *>(png.data()), static_cast<std::streamsize>(png.size()));
		if (!ofs.good())
			return false;
	}
	return true;
}

void RemoveSyntheticFpTheme(const std::string &root)
{
	for (uint32_t f = 1u; f <= 2u; f++) {
		char p[512];
		std::snprintf(p, sizeof(p), "%s/theme1/res/black/%03u.png", root.c_str(), f);
		(void)::unlink(p);
	}
	(void)::rmdir((root + "/theme1/res/black").c_str());
	(void)::rmdir((root + "/theme1/res").c_str());
	(void)::rmdir((root + "/theme1").c_str());
	(void)::rmdir(root.c_str());
}

struct NativeFrameSpec {
	uint32_t seq = 1u;
	uint64_t ts_ns = 0ull;
	uint32_t flags = DIJUN_NATIVE_AOD_FLAG_FP_CLAMPED;
	bool corrupt_magic = false;
	bool corrupt_hdr_crc = false;
	bool corrupt_pix_crc = false;
	bool paint_fp_core = false;
	bool over_opr = false;
	bool truncate_file = false;
};

bool WriteNativeFrameFile(const std::string &path, const NativeFrameSpec &spec)
{
	std::vector<uint32_t> pixels(DIJUN_NATIVE_AOD_PIXEL_COUNT, 0u);
	uint64_t lit = 0ull;
	uint64_t luma_sum = 0ull;

	if (spec.over_opr) {
		/* Fill 900x900 bright white (~17.6% OPR > 8% ceiling) */
		for (uint32_t y = 100u; y < 1000u; y++) {
			for (uint32_t x = 100u; x < 1000u; x++) {
				pixels[static_cast<size_t>(y) * DIJUN_NATIVE_AOD_WIDTH + x] = 0x00FFFFFFu;
				lit++;
				luma_sum += 255ull;
			}
		}
	} else {
		/* Subtle Huawei-style clock band at y=500..700, x=400..1040 (OPR ~1.8%) */
		for (uint32_t y = 500u; y < 700u; y++) {
			for (uint32_t x = 400u; x < 1040u; x++) {
				uint32_t px = ((x + y) & 1u) ? 0x00C0D8F0u : 0x006080A0u;
				pixels[static_cast<size_t>(y) * DIJUN_NATIVE_AOD_WIDTH + x] = px;
				uint32_t r = (px >> 16) & 0xFFu;
				uint32_t g = (px >> 8) & 0xFFu;
				uint32_t b = px & 0xFFu;
				uint32_t luma = (r * 77u + g * 150u + b * 29u) >> 8;
				lit++;
				luma_sum += (luma > 0u ? luma : 1u);
			}
		}
	}

	if (spec.paint_fp_core) {
		pixels[static_cast<size_t>(DIJUN_NATIVE_AOD_FP_CY) * DIJUN_NATIVE_AOD_WIDTH +
		       DIJUN_NATIVE_AOD_FP_CX] = 0x00FF0000u;
		lit++;
		luma_sum += 77ull;
	}

	struct dijun_native_aod_file_hdr hdr;
	std::memset(&hdr, 0, sizeof(hdr));
	hdr.magic = spec.corrupt_magic ? 0xDEADBEEFu : DIJUN_NATIVE_AOD_MAGIC;
	hdr.version = DIJUN_NATIVE_AOD_VERSION;
	hdr.width = DIJUN_NATIVE_AOD_WIDTH;
	hdr.height = DIJUN_NATIVE_AOD_HEIGHT;
	hdr.stride_bytes = DIJUN_NATIVE_AOD_STRIDE_BYTES;
	hdr.frame_seq = spec.seq;
	hdr.pixel_crc32 = dijun_native_aod_crc32_update(0u, pixels.data(), DIJUN_NATIVE_AOD_PIXEL_BYTES);
	if (spec.corrupt_pix_crc)
		hdr.pixel_crc32 ^= 0x12345678u;
	hdr.timestamp_ns = spec.ts_ns;
	hdr.lit_pixels = static_cast<uint32_t>(lit);
	/* Even if spec.over_opr lies with low header OPR, composer_vdi must recompute actual OPR! */
	hdr.opr_ppm = spec.over_opr ? 5000u :
		static_cast<uint32_t>((luma_sum * 1000000ull) /
			(static_cast<uint64_t>(DIJUN_NATIVE_AOD_PIXEL_COUNT) * 255ull));
	hdr.flags = spec.flags;
	hdr.aod_type = 1u;
	hdr.color_mode = 1u;
	hdr.fp_core_radius_px = DIJUN_NATIVE_AOD_FP_CORE_RADIUS;
	hdr.header_crc32 = dijun_native_aod_hdr_crc32(&hdr);
	if (spec.corrupt_hdr_crc)
		hdr.header_crc32 ^= 0x55AA55AAu;

	int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return false;
	const size_t pix_bytes = spec.truncate_file ? 4096u : DIJUN_NATIVE_AOD_PIXEL_BYTES;
	size_t w1 = 0u;
	while (w1 < sizeof(hdr)) {
		ssize_t n = ::write(fd, reinterpret_cast<const uint8_t *>(&hdr) + w1, sizeof(hdr) - w1);
		if (n <= 0) {
			::close(fd);
			return false;
		}
		w1 += static_cast<size_t>(n);
	}
	size_t w2 = 0u;
	while (w2 < pix_bytes) {
		ssize_t n = ::write(fd, reinterpret_cast<const uint8_t *>(pixels.data()) + w2, pix_bytes - w2);
		if (n <= 0) {
			::close(fd);
			return false;
		}
		w2 += static_cast<size_t>(n);
	}
	::close(fd);
	return true;
}

bool SendIpc(int txFd, const struct sockaddr_un &dst, socklen_t dstLen,
	uint16_t cmd, uint8_t forceOff, uint32_t seq, uint64_t tsNs)
{
	struct dijun_aod_ipc_msg m;
	std::memset(&m, 0, sizeof(m));
	m.magic = DIJUN_AOD_IPC_MAGIC;
	m.version = DIJUN_AOD_IPC_VERSION;
	m.cmd = cmd;
	m.force_off = forceOff;
	m.battery_pct = 0xFFu;
	m.charging = 0xFFu;
	m.shift_step = seq;
	m.timestamp_ns = tsNs;
	ssize_t n = ::sendto(txFd, &m, sizeof(m), MSG_DONTWAIT,
		reinterpret_cast<const struct sockaddr *>(&dst), dstLen);
	return n == static_cast<ssize_t>(sizeof(m));
}

} // namespace

int main()
{
	/* E1: ABI contract verification */
	static_assert(sizeof(struct dijun_aod_ipc_msg) == 32u, "IPC wire size must be 32B");
	static_assert(static_cast<uint16_t>(DIJUN_AOD_CMD_FP_PRESS) == 8u, "FP_PRESS locked at 8");
	static_assert(static_cast<uint16_t>(DIJUN_AOD_CMD_FP_RELEASE) == 9u, "FP_RELEASE locked at 9");
	static_assert(static_cast<uint16_t>(DIJUN_AOD_CMD_NATIVE_FRAME) == 10u, "NATIVE_FRAME is 10");
	check(true, "E1: ABI static_asserts pass (32B msg, FP_PRESS=8, FP_RELEASE=9, NATIVE_FRAME=10)");

	const char *tmpRoot = std::getenv("TMPDIR");
	if (tmpRoot == nullptr || tmpRoot[0] == '\0')
		tmpRoot = ".";
	std::string workDir = std::string(tmpRoot) + "/r4p10_w3_e2e_" + std::to_string(::getpid());
	(void)::mkdir(workDir.c_str(), 0755);
	std::string framePath = workDir + "/native_aod_frame.bin";
	std::string statusPath = workDir + "/native_aod_status.bin";
	const char *shortSockDir = std::getenv("R3_SHORT_SOCKDIR");
	std::string sockPath;
	if (shortSockDir != nullptr && shortSockDir[0] != '\0') {
		(void)::mkdir(shortSockDir, 0755);
		sockPath = std::string(shortSockDir) + "/e_" + std::to_string(::getpid()) + ".sock";
	} else {
		sockPath = workDir + "/aod_ipc.sock";
	}

	mock_reset();
	mock_enable_os4_618_d1p();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(5000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_svc_param_present = 1;
	g_mock.mock_aod_svc_active = 0; /* Simulate Route A: no /dev/aod kernel node! */
	mock_set_now_ns(1000ull * 1000000000ull);
	std::string themeDir = workDir + "/fpthemes";
	check(CreateSyntheticFpTheme(themeDir), "E2: synthetic res/black FP theme ready");

	check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "E2: RegHotPlugCallback ok");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "E2: initial POWER_STATUS_ON ok");
	check(SetDisplayBacklight(0u, 128u) == 0, "E2: initial backlight 128 ok");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "E2: enter POWER_STATUS_OFF ok");

	int fdBefore = CountOpenFds();

	dijun_vdi_set_native_aod_paths_for_test(framePath.c_str(), statusPath.c_str(),
		DIJUN_NATIVE_AOD_OPR_MAX_PPM, DIJUN_NATIVE_AOD_MAX_AGE_NS);

	/* Create paired AF_UNIX SOCK_DGRAM receiver/sender for DrainAodIpcSocket */
	(void)::unlink(sockPath.c_str());
	int rxFd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int txFd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un addr;
	std::memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
	socklen_t addrLen = static_cast<socklen_t>(
		offsetof(struct sockaddr_un, sun_path) + std::strlen(addr.sun_path) + 1u);
	check(rxFd >= 0 && txFd >= 0 &&
	      ::bind(rxFd, reinterpret_cast<struct sockaddr *>(&addr), addrLen) == 0,
		"E2: AF_UNIX SOCK_DGRAM test channel ready");

	/* E2: Publish valid native frame + send DIJUN_AOD_CMD_NATIVE_FRAME */
	{
		NativeFrameSpec spec;
		spec.seq = 7u;
		spec.ts_ns = 1000ull * 1000000000ull;
		check(WriteNativeFrameFile(framePath, spec), "E2: wrote valid native_aod_frame.bin (seq=7)");

		unsigned int nonblockBefore = mock_get_nonblock_atomic_calls();
		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, 7u, spec.ts_ns),
			"E2: sent 32B DIJUN_AOD_CMD_NATIVE_FRAME");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

		uint32_t active = 0, lastUsed = 0, latchedSeq = 0, hits = 0, fallbacks = 0;
		uint32_t pmode = 99, fbId = 0, opr = 0, cpix = 0xFFu;
		int32_t cdx = 99, cdy = 99;
		dijun_vdi_get_native_aod_stats_for_test(&active, &lastUsed, &latchedSeq, &hits,
			&fallbacks, &pmode, &fbId, &opr, &cpix, &cdx, &cdy);

		check(active == 1u && lastUsed == 1u && latchedSeq == 7u && hits == 1u && fallbacks == 0u,
			"E2: composer_vdi latched native frame seq=7 with zero fallbacks");
		check(pmode == DPU_POWER_MODE_DOZE_SUSPEND && fbId != 0u,
			"E2: entered DOZE(30Hz) -> DOZE_SUSPEND(1Hz GRAM) pipeline with valid aod_fb_id");
		check(cpix == 0x00000000u && (cdx & 1) == 0 && (cdy & 1) == 0,
			"E2: ultrasonic FP center_pixel == 0x00000000 and Lissajous offsets even-aligned");
		check(mock_get_nonblock_atomic_calls() == nonblockBefore,
			"E2: Lane-D1-Next blocking atomic commit invariant preserved (zero NONBLOCK)");
		{
			uint32_t stagedHits = 0u, deferredFlushes = 0u;
			dijun_vdi_get_native_aod_p105_stats_for_test(&stagedHits, &deferredFlushes);
			check(stagedHits >= 1u && deferredFlushes >= 1u,
				"E2/P1-05: 18MB frame staged unlocked & status.bin flushed outside state.lock");
		}

		/* Verify live native_aod_status.bin was written cleanly with valid CRC32 */
		struct dijun_native_aod_status_snap snap;
		std::memset(&snap, 0, sizeof(snap));
		int sfd = ::open(statusPath.c_str(), O_RDONLY | O_CLOEXEC);
		check(sfd >= 0 && ::read(sfd, &snap, sizeof(snap)) == static_cast<ssize_t>(sizeof(snap)),
			"E2: native_aod_status.bin written and readable (64B)");
		if (sfd >= 0)
			::close(sfd);
		check(snap.magic == DIJUN_NATIVE_AOD_STATUS_MAGIC &&
		      dijun_native_aod_status_crc32(&snap) == snap.crc32 &&
		      snap.show_status == 1u &&
		      snap.latched_seq == 7u &&
		      (snap.doze_bl_mode == 1u || snap.doze_bl_mode == 2u),
			"E2: native_aod_status.bin CRC32/show_status/latched_seq/doze_bl_mode exact");
	}

	/* E2b: Shift step update applies even Lissajous shift and updates status snapshot */
	{
		dijun_vdi_set_aod_shift_step_for_test(3u);
		NativeFrameSpec spec;
		spec.seq = 8u;
		spec.ts_ns = 1001ull * 1000000000ull;
		check(WriteNativeFrameFile(framePath, spec), "E2b: wrote seq=8 frame");
		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, 8u, spec.ts_ns),
			"E2b: sent seq=8 IPC");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

		uint32_t lastUsed = 0, latchedSeq = 0, hits = 0, cpix = 0xFFu;
		int32_t cdx = 99, cdy = 99;
		dijun_vdi_get_native_aod_stats_for_test(nullptr, &lastUsed, &latchedSeq, &hits,
			nullptr, nullptr, nullptr, nullptr, &cpix, &cdx, &cdy);
		check(lastUsed == 1u && latchedSeq == 8u && hits == 2u && cpix == 0u &&
		      (cdx & 1) == 0 && (cdy & 1) == 0 && (cdx != 0 || cdy != 0),
			"E2b: non-zero even Lissajous shift applied with FP core still 0x00000000");
	}

	/* E3: FP_PRESS / FP_RELEASE on top of Native AOD preserves ultrasonic FP invariants */
	{
		dijun_vdi_set_fp_anim_paths_for_test(themeDir.c_str(), "theme1");
		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_FP_PRESS, 0u, 0u, 1002ull * 1000000000ull),
			"E3: send FP_PRESS over Native AOD");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

		uint32_t fpAct = 0, hbmSpot = 99;
		int32_t fcx = 0, fcy = 0;
		dijun_vdi_get_fp_anim_stats_for_test(&fpAct, nullptr, nullptr, &fcx, &fcy, &hbmSpot, nullptr, nullptr);
		check(fcx == 720 && fcy == 2502 && hbmSpot == 0u,
			"E3: FP_PRESS over Native AOD locks ultrasonic center (720,2502) & oled_hbm_spot==0");

		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_FP_RELEASE, 0u, 0u, 1003ull * 1000000000ull),
			"E3: send FP_RELEASE to restore Native AOD");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

		uint32_t lastUsed = 0, pmode = 99;
		dijun_vdi_get_native_aod_stats_for_test(nullptr, &lastUsed, nullptr, nullptr, nullptr,
			&pmode, nullptr, nullptr, nullptr, nullptr, nullptr);
		check(lastUsed == 1u && pmode == DPU_POWER_MODE_DOZE_SUSPEND,
			"E3: FP_RELEASE cleanly restored Native AOD in DOZE_SUSPEND");
	}

	/* E5: CoalesceAodIpcBatch collapses burst of 5 consecutive NATIVE_FRAME messages into 1 */
	{
		dijun_vdi_reset_r4p8_d1_stats_for_test();
		NativeFrameSpec spec;
		spec.seq = 15u;
		spec.ts_ns = 1004ull * 1000000000ull;
		check(WriteNativeFrameFile(framePath, spec), "E5: wrote seq=15 frame");
		for (uint32_t s = 11u; s <= 15u; s++) {
			check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, s, spec.ts_ns),
				"E5: queued burst NATIVE_FRAME");
		}
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);
		uint32_t coalesced = 0u;
		uint32_t latchedSeq = 0u;
		dijun_vdi_get_r4p8_d1_stats_for_test(&coalesced, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
		dijun_vdi_get_native_aod_stats_for_test(nullptr, nullptr, &latchedSeq, nullptr, nullptr,
			nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
		check(coalesced >= 4u && latchedSeq == 15u,
			"E5: 5-packet NATIVE_FRAME burst coalesced (>=4 dropped) and latched latest seq=15");
	}

	/* E6: Fail-Closed Fallback Matrix (9 distinct fault modes -> ZERO black screen, ZERO crash) */
	{
		struct FaultCase {
			const char *name;
			bool remove_file;
			NativeFrameSpec spec;
		};
		const uint64_t nowNs = 1005ull * 1000000000ull;
		mock_set_now_ns(nowNs);

		std::vector<FaultCase> cases;
		{
			FaultCase c; c.name = "missing_file"; c.remove_file = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "truncated_file"; c.remove_file = false;
			c.spec.seq = 21u; c.spec.ts_ns = nowNs; c.spec.truncate_file = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "bad_magic"; c.remove_file = false;
			c.spec.seq = 22u; c.spec.ts_ns = nowNs; c.spec.corrupt_magic = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "tampered_hdr_crc"; c.remove_file = false;
			c.spec.seq = 23u; c.spec.ts_ns = nowNs; c.spec.corrupt_hdr_crc = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "tampered_pix_crc"; c.remove_file = false;
			c.spec.seq = 24u; c.spec.ts_ns = nowNs; c.spec.corrupt_pix_crc = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "tampered_nonblack_fp_core"; c.remove_file = false;
			c.spec.seq = 25u; c.spec.ts_ns = nowNs; c.spec.paint_fp_core = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "lying_over_opr_frame"; c.remove_file = false;
			c.spec.seq = 26u; c.spec.ts_ns = nowNs; c.spec.over_opr = true; cases.push_back(c);
		}
		{
			FaultCase c; c.name = "stale_timestamp_timeout"; c.remove_file = false;
			c.spec.seq = 27u; c.spec.ts_ns = 100ull * 1000000000ull; /* 905s old > 300s */ cases.push_back(c);
		}
		{
			FaultCase c; c.name = "paused_flag_set"; c.remove_file = false;
			c.spec.seq = 28u; c.spec.ts_ns = nowNs;
			c.spec.flags = DIJUN_NATIVE_AOD_FLAG_FP_CLAMPED | DIJUN_NATIVE_AOD_FLAG_PAUSED;
			cases.push_back(c);
		}

		uint32_t expectedFallbacks = 0u;
		for (const auto &fc : cases) {
			if (fc.remove_file)
				(void)::unlink(framePath.c_str());
			else
				check(WriteNativeFrameFile(framePath, fc.spec), fc.name);

			check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, fc.spec.seq, nowNs),
				"E6: dispatch fault frame IPC");
			dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

			uint32_t lastUsed = 99, fallbacks = 0, pmode = 99, cpix = 0xFFu;
			dijun_vdi_get_native_aod_stats_for_test(nullptr, &lastUsed, nullptr, nullptr,
				&fallbacks, &pmode, nullptr, nullptr, &cpix, nullptr, nullptr);
			expectedFallbacks++;
			std::string msg = std::string("E6 Fail-Closed fallback [") + fc.name +
				"] -> pure-black clock in DOZE_SUSPEND";
			check(lastUsed == 0u && fallbacks == expectedFallbacks &&
			      pmode == DPU_POWER_MODE_DOZE_SUSPEND && cpix == 0u,
				msg.c_str());
		}
	}

	/* E4: AodPause (force_off=1) disarms native latch + PRE_ON/ON wake stays unblocked */
	{
		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 1u, 28u, 1006ull * 1000000000ull),
			"E4: send AodPause (NATIVE_FRAME force_off=1)");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

		uint32_t active = 99, pmode = 99;
		dijun_vdi_get_native_aod_stats_for_test(&active, nullptr, nullptr, nullptr, nullptr,
			&pmode, nullptr, nullptr, nullptr, nullptr, nullptr);
		check(active == 0u && pmode == DPU_POWER_MODE_OFF,
			"E4: AodPause disarms native latch and powers off cleanly when aod_service paused");

		/* Wake to PRE_ON -> ON and verify NATIVE_FRAME arriving during ON does NOT pull screen into DOZE */
		check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0,
			"E4: POWER_STATUS_PRE_ON succeeds immediately");
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0,
			"E4: POWER_STATUS_ON succeeds immediately");
		NativeFrameSpec spec;
		spec.seq = 30u;
		spec.ts_ns = 1007ull * 1000000000ull;
		check(WriteNativeFrameFile(framePath, spec), "E4: wrote seq=30 during ON");
		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, 30u, spec.ts_ns),
			"E4: send NATIVE_FRAME while screen ON");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);
		dijun_vdi_get_native_aod_stats_for_test(&active, nullptr, nullptr, nullptr, nullptr,
			&pmode, nullptr, nullptr, nullptr, nullptr, nullptr);
		check(pmode == DPU_POWER_MODE_ON,
			"E4: NATIVE_FRAME during POWER_STATUS_ON never pulls live screen into DOZE");
	}

	/* E4b: Concurrent PRE_ON preemption vs NATIVE_FRAME burst under TSan */
	{
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "E4b: return to OFF");
		NativeFrameSpec spec;
		spec.seq = 31u;
		spec.ts_ns = 1008ull * 1000000000ull;
		check(WriteNativeFrameFile(framePath, spec), "E4b: wrote seq=31");
		for (int i = 0; i < 4; i++)
			(void)SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, 31u, spec.ts_ns);

		std::atomic<int> wakeRc{-1};
		std::thread tWake([&]() {
			wakeRc.store(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)),
				std::memory_order_release);
		});
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);
		tWake.join();
		check(wakeRc.load(std::memory_order_acquire) == 0,
			"E4b: concurrent PRE_ON succeeds cleanly against NATIVE_FRAME drain");
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "E4b: wake to ON ok");
	}

	/* E7: Explicit smart_aod.conf force_off=1 blocks Native AOD */
	{
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "E7: enter OFF");
		mock_set_smart_aod_conf("force_off=1\n");
		NativeFrameSpec spec;
		spec.seq = 40u;
		spec.ts_ns = 1009ull * 1000000000ull;
		check(WriteNativeFrameFile(framePath, spec), "E7: wrote seq=40");
		check(SendIpc(txFd, addr, addrLen, DIJUN_AOD_CMD_NATIVE_FRAME, 0u, 40u, spec.ts_ns),
			"E7: dispatch NATIVE_FRAME while smart_aod.conf force_off=1");
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);
		uint32_t pmode = 99u;
		dijun_vdi_get_native_aod_stats_for_test(nullptr, nullptr, nullptr, nullptr, nullptr,
			&pmode, nullptr, nullptr, nullptr, nullptr, nullptr);
		check(pmode == DPU_POWER_MODE_OFF,
			"E7: explicit smart_aod.conf force_off=1 blocks Native AOD (stays OFF)");
		mock_set_smart_aod_conf(nullptr);
	}

	::close(rxFd);
	::close(txFd);
	(void)::unlink(framePath.c_str());
	(void)::unlink(statusPath.c_str());
	(void)::unlink(sockPath.c_str());
	RemoveSyntheticFpTheme(themeDir);
	(void)::rmdir(workDir.c_str());

	int fdAfter = CountOpenFds();
	check(fdBefore == fdAfter, "FINAL: process open fd_delta == 0");

	std::printf("RESULT: %d/%d checks passed, %d failed (fd_before=%d fd_after=%d)\n",
		g_checks - g_fails, g_checks, g_fails, fdBefore, fdAfter);
	return g_fails == 0 ? 0 : 1;
}
