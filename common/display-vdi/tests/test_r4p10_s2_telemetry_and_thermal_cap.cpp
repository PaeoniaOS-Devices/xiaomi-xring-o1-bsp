/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_s2_telemetry_and_thermal_cap.cpp
 * R4P10-S2 Track 1 Dedicated Regression Suite covering:
 *   - Suite A (P1-16 + P2-04): Frame telemetry single-writer lifetime, monotonic seq without
 *     touching frozen ABI, cross-boot stale page reset (including odd torn seq recovery),
 *     zero process-wide umask() mutation, exact file mode 0640, power-off/fini clear,
 *     and 4-thread concurrent reader/writer TSan stress.
 *   - Suite B (P1-21): thermal_scene.state v2 display policy consumer honoring
 *     dijun_r4p10_perf_hb_is_alive() and explicit priority:
 *     OLED_BLANK/BRI=0/OFF > AOD/FP_ANIM (exempt) > Screen-ON thermal cap > User bl/Hz,
 *     plus Fail-Open restoration on expired/future/missing heartbeat.
 *   - Suite C (P2-08): Explicit VDI Commit cleartext video DMTA RPU -> HW 3DLUT boundary
 *     and honest degradation (per-frame clear) when subsequent frames lack valid RPU.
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
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_frame_telemetry.h"
#include "dijun_sys.h"
#include "mock_state.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
using OHOS::HDI::Display::Composer::HotPlugCallback;
using OHOS::HDI::Display::Composer::V1_0::IRect;
using OHOS::HDI::Display::Composer::V1_0::LayerInfo;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);
int32_t CreateLayer(uint32_t devId, const LayerInfo &layerInfo, uint32_t &layerId);
int32_t DestroyLayer(uint32_t devId, uint32_t layerId);
int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer, int32_t fence);
int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder);
int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, V1_0::CompositionType type);
int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb);
int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &fences);
int32_t Commit(uint32_t devId, int32_t &fence);
}

namespace {

std::atomic<int> g_pass{0};
std::atomic<int> g_fail{0};

void Check(bool cond, const char *msg)
{
	if (cond) {
		g_pass.fetch_add(1, std::memory_order_relaxed);
	} else {
		g_fail.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "[R4P10_S2_FAIL] %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int dfd = dirfd(d);
	int n = 0;
	struct dirent *de;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		n++;
	}
	closedir(d);
	return n;
}

void DummyHotplug(uint32_t, bool, void *) {}

struct ScopedBh {
	BufferHandle *p = nullptr;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, int32_t size)
	{
		size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1u, bytes));
		p->fd = fd;
		p->width = w;
		p->stride = stride;
		p->height = h;
		p->size = size;
		p->format = fmt;
		p->reserveFds = 0u;
		p->reserveInts = 4u;
		p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
	}
	~ScopedBh() { std::free(p); }
};

void WriteLeU32(uint8_t *dst, uint32_t v)
{
	dst[0] = static_cast<uint8_t>(v & 0xFFu);
	dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
	dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
	dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

int CreateVideoDmabufWithDmta(bool includeDynHdrP81, int32_t *outSize)
{
	/* Full P010 1920x1080 (stride=3840) payload + 4096B DMTA v4 tail page */
	const size_t pix = 3840u * 1080u * 3u / 2u;
	const size_t total = ((pix + 4095u) & ~4095u) + 4096u;
	int fd = memfd_create("r4p10_s2_dmta", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, static_cast<off_t>(total)) != 0) {
		close(fd);
		return -1;
	}
	void *mp = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		static_cast<off_t>(total - 4096u));
	if (mp == MAP_FAILED) {
		close(fd);
		return -1;
	}
	uint8_t *page = static_cast<uint8_t *>(mp);
	std::memset(page, 0, 4096u);
	WriteLeU32(page + 0u, 0x444D5441u); /* kDmtaMagic */
	WriteLeU32(page + 4u, 4u);          /* kDmtaVersion */
	WriteLeU32(page + 12u, 2u);         /* even seqlock */
	if (includeDynHdrP81) {
		const size_t arenaOff = 32u + 32u * 12u;
		uint32_t cnt = 0u;
		uint32_t used = 0u;
		auto addEnt = [&](uint32_t key, const uint32_t *vals, uint32_t nwords) {
			uint8_t *ent = page + 32u + cnt * 12u;
			uint16_t blen = static_cast<uint16_t>(nwords * 4u);
			WriteLeU32(ent + 0u, key);
			WriteLeU32(ent + 4u, (static_cast<uint32_t>(blen) << 16) | used);
			WriteLeU32(ent + 8u, 1u);
			for (uint32_t wi = 0u; wi < nwords; wi++)
				WriteLeU32(page + arenaOff + used + wi * 4u, vals[wi]);
			used += blen;
			cnt++;
		};
		const uint32_t cs_info[4] = { 4u, 4u, 4u, 2u };
		const uint32_t hdr_t[1] = { 3u };
		const uint32_t dyn_hdr_route[2] = { 81u, 1u };
		addEnt(1u, cs_info, 4u);
		addEnt(3u, hdr_t, 1u);
		addEnt(0x444F5652u, dyn_hdr_route, 2u);
		WriteLeU32(page + 16u, cnt);
		WriteLeU32(page + 20u, used);
	}
	munmap(mp, 4096u);
	if (outSize != nullptr)
		*outSize = static_cast<int32_t>(total);
	return fd;
}

void WriteTextFile(const std::string &path, const std::string &content)
{
	std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
	ofs << content;
	ofs.flush();
}

void TestSuiteATelemetryPublisher(const std::string &workDir)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	const std::string telPath = workDir + "/frame_telemetry.mmap";
	(void)::unlink(telPath.c_str());

	/* 1. Seed cross-boot stale telemetry page with ODD torn seq=41 & stale power_on=1 / commits=99999 */
	{
		int sfd = ::open(telPath.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		Check(sfd >= 0 && ftruncate(sfd, DIJUN_FRAME_TELEMETRY_PAGE_BYTES) == 0,
		      "A1: seeded stale telemetry file");
		void *mp = mmap(nullptr, DIJUN_FRAME_TELEMETRY_PAGE_BYTES,
			PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
		::close(sfd);
		Check(mp != MAP_FAILED, "A1: mapped stale telemetry page");
		auto *pg = static_cast<struct dijun_frame_telemetry_page *>(mp);
		std::memset(pg, 0, sizeof(*pg));
		pg->magic = DIJUN_FRAME_TELEMETRY_MAGIC;
		pg->version = DIJUN_FRAME_TELEMETRY_VERSION;
		pg->seq = 41u; /* Simulated crash mid-write (odd!) */
		pg->reserved0 = 0x12345678u;
		pg->display_power_on = 1u;
		pg->total_commits = 99999ULL;
		pg->commit_ts_ns = 888888888ULL;
		munmap(mp, DIJUN_FRAME_TELEMETRY_PAGE_BYTES);
	}

	/* 2. Set strict process umask 0077; verify publisher does NOT mutate process-wide umask */
	mode_t savedMask = ::umask(0077);
	struct dijun_vdi v1;
	std::memset(&v1, 0, sizeof(v1));
	v1.fd = -1;
	Check(dijun_vdi_init(&v1) == 0 && dijun_vdi_power_on(&v1) == 0, "A2: v1 init & power_on");
	dijun_vdi_set_frame_telemetry_path(&v1, telPath.c_str());

	Check(dijun_vdi_publish_frame_telemetry_now(&v1, 1000000000ULL, 1001000000ULL, 120u, 2u, 1u) == 0,
	      "A2: first telemetry publish ok");
	mode_t maskAfter = ::umask(savedMask);
	Check(maskAfter == 0077,
	      "A2/P2-04: frame telemetry publisher NEVER mutates process-wide umask (kept 0077)");

	struct stat st{};
	Check(::stat(telPath.c_str(), &st) == 0 && (st.st_mode & 0777u) == 0640u,
	      "A2/P2-04: telemetry file permissions set at file level to exact 0640");

	/* Open read-only consumer view */
	int rfd = ::open(telPath.c_str(), O_RDONLY | O_CLOEXEC);
	Check(rfd >= 0, "A3: consumer opened telemetry mmap RO");
	const auto *roPage = static_cast<const struct dijun_frame_telemetry_page *>(
		mmap(nullptr, DIJUN_FRAME_TELEMETRY_PAGE_BYTES, PROT_READ, MAP_SHARED, rfd, 0));
	::close(rfd);
	Check(roPage != MAP_FAILED, "A3: consumer mapped telemetry RO");

	struct dijun_frame_telemetry_sample samp{};
	Check(dijun_frame_telemetry_read(roPage, &samp), "A3: seqlock read succeeded");
	uint32_t seq1 = __atomic_load_n(&roPage->seq, __ATOMIC_ACQUIRE);
	uint32_t epoch1 = __atomic_load_n(&roPage->reserved0, __ATOMIC_RELAXED);
	Check((seq1 & 1u) == 0u && seq1 >= 44u && epoch1 != 0u && epoch1 != 0x12345678u &&
	      samp.total_commits == 1ULL && samp.display_power_on == 1u &&
	      samp.active_refresh_hz == 120u && samp.surface_layer_count == 2u,
	      "A3/P1-16: stale cross-boot page reset cleanly, seq strictly monotonic (>=44), new writer epoch stamped");

	/* 3. Second concurrent writer on the same path MUST be blocked (single-writer invariant) */
	struct dijun_vdi v2;
	std::memset(&v2, 0, sizeof(v2));
	v2.fd = -1;
	dijun_vdi_set_frame_telemetry_path(&v2, telPath.c_str());
	Check(dijun_vdi_publish_frame_telemetry_now(&v2, 2000000000ULL, 2001000000ULL, 60u, 1u, 1u) == -ENOENT &&
	      v2.frame_telemetry_write_errors >= 1u,
	      "A4/P1-16: second writer on active telemetry path rejected (single-writer protection)");

	/* 4. Multi-thread TSan concurrent writer + 3 seqlock readers */
	std::atomic<bool> stopRead{false};
	std::atomic<int> readersReady{0};
	std::atomic<int> readOk{0};
	std::atomic<int> seqRegress{0};
	std::vector<std::thread> readers;
	for (int t = 0; t < 3; t++) {
		readers.emplace_back([&]() {
			uint32_t lastSeq = 0u;
			readersReady.fetch_add(1, std::memory_order_release);
			while (!stopRead.load(std::memory_order_acquire)) {
				struct dijun_frame_telemetry_sample s{};
				if (dijun_frame_telemetry_read(roPage, &s)) {
					uint32_t curSeq = __atomic_load_n(&roPage->seq, __ATOMIC_ACQUIRE);
					if (curSeq < lastSeq)
						seqRegress.fetch_add(1, std::memory_order_relaxed);
					lastSeq = curSeq;
					readOk.fetch_add(1, std::memory_order_relaxed);
				}
				std::this_thread::yield();
			}
		});
	}
	while (readersReady.load(std::memory_order_acquire) < 3)
		std::this_thread::yield();
	uint64_t ts = 1010000000ULL;
	for (int i = 0; i < 256; i++) {
		ts += 8333333ULL;
		(void)dijun_vdi_publish_frame_telemetry_now(&v1, ts - 1000000ULL, ts, 120u, 3u, 1u);
		if ((i & 7) == 0)
			std::this_thread::yield();
	}
	while (readOk.load(std::memory_order_acquire) < 16)
		std::this_thread::yield();
	stopRead.store(true, std::memory_order_release);
	for (auto &th : readers)
		th.join();
	Check(readOk.load() > 0 && seqRegress.load() == 0,
	      "A5/P1-16: 3-reader TSan concurrent seqlock reads saw 0 torn frames and 0 seq regressions");

	/* 5. power_off publishes display_power_on=0 monotonically; fini unmaps & releases owner */
	uint32_t seqBeforeOff = __atomic_load_n(&roPage->seq, __ATOMIC_ACQUIRE);
	Check(dijun_vdi_power_off(&v1) == 0, "A6: v1 power_off ok");
	uint32_t seqAfterOff = __atomic_load_n(&roPage->seq, __ATOMIC_ACQUIRE);
	Check(dijun_frame_telemetry_read(roPage, &samp) &&
	      samp.display_power_on == 0u && samp.surface_layer_count == 0u &&
	      seqAfterOff > seqBeforeOff && (seqAfterOff & 1u) == 0u,
	      "A6/P1-16: power_off publishes clean display_power_on=0 with strictly higher even seq");

	dijun_vdi_fini(&v1);
	uint32_t seqAfterFini = __atomic_load_n(&roPage->seq, __ATOMIC_ACQUIRE);
	Check(seqAfterFini >= seqAfterOff && (seqAfterFini & 1u) == 0u,
	      "A6: fini preserves clean monotonic even seq");
	munmap(const_cast<struct dijun_frame_telemetry_page *>(roPage), DIJUN_FRAME_TELEMETRY_PAGE_BYTES);
	(void)::unlink(telPath.c_str());
}

void TestSuiteBThermalSceneConsumer(const std::string &workDir)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	mock_enable_o2s_ltpo10();
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 5000u;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_aod_control_enabled = 1;
	mock_set_now_ms(5000);

	const std::string thPath = workDir + "/thermal_scene.state";
	(void)::unlink(thPath.c_str());

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "B1: init & power_on");
	v.wake_bl_gate_armed = 0u;
	v.bootanim_window_closed = 1;
	v.mode_down_debounce_ms = 0u;
	dijun_vdi_set_thermal_scene_path(&v, thPath.c_str());

	/* Locate 120Hz and 60Hz mode IDs */
	uint32_t m120 = 0u, m60 = 0u;
	for (uint32_t i = 0u; i < v.mode_count; i++) {
		if (v.modes[i].refresh == 120u) m120 = i;
		if (v.modes[i].refresh == 60u) m60 = i;
	}
	Check(v.modes[m120].refresh == 120u && v.modes[m60].refresh == 60u, "B1: found 120Hz & 60Hz modes");

	/* Baseline: user sets 100% brightness (65535) and 120Hz with no thermal file */
	Check(dijun_vdi_backlight_set_for_vdi(&v, 65535u) == 0, "B1: user sets full backlight 65535");
	const uint32_t fullHwBl = g_mock.backlight_hw;
	Check(dijun_vdi_set_mode(&v, m120) == 0 && v.hw_mode == m120, "B1: user sets 120Hz");
	Check(dijun_vdi_refresh_thermal_scene_cap(&v, 10000ULL) == 0 &&
	      dijun_vdi_thermal_effective_bl_cap_pct(&v) == 100u &&
	      dijun_vdi_thermal_effective_hz_cap(&v) == 0u,
	      "B1: absent thermal_scene.state -> Fail-Open (100% / 0 Hz cap)");

	/* 2. Alive v2 thermal_scene.state with disp_bl_cap_pct=60 & disp_hz_cap=60 */
	WriteTextFile(thPath,
		"schema_version=2\n"
		"perf_hb_mono_ms=10000\n"
		"perf_hb_ttl_ms=5000\n"
		"disp_bl_cap_pct=60\n"
		"disp_hz_cap=60\n");
	Check(dijun_vdi_refresh_thermal_scene_cap(&v, 11000ULL) == 1 &&
	      dijun_vdi_thermal_effective_bl_cap_pct(&v) == 60u &&
	      dijun_vdi_thermal_effective_hz_cap(&v) == 60u,
	      "B2/P1-21: alive thermal_scene v2 activates 60% backlight & 60Hz cap");
	const uint32_t cappedHwBl = g_mock.backlight_hw;
	Check(cappedHwBl < fullHwBl && v.cur_backlight_level == 65535u && v.hw_mode == m60,
	      "B2/P1-21: hardware backlight clamped < full while preserving user 65535 intent & 60Hz applied");

	/* User requesting 120Hz or touch boost while thermal cap active stays clamped to 60Hz */
	Check(dijun_vdi_set_mode(&v, m120) == 0 && v.hw_mode == m60,
	      "B2/P1-21: set_mode(120Hz) clamped to 60Hz while recording unclamped 120Hz intent");
	dijun_vdi_ltpo_touch_boost(&v, 11000ULL * 1000000ULL);
	Check(dijun_vdi_ltpo_recommend_hz(&v, 11050ULL * 1000000ULL) == 60u,
	      "B2/P1-21: LTPO touch boost recommendation respects thermal disp_hz_cap=60");

	/* 3. Priority Check: AOD and FP_ANIM strictly EXEMPT from thermal caps; BRI=0 stays 0 */
	v.fp_anim_active = 1u;
	Check(dijun_vdi_thermal_effective_bl_cap_pct(&v) == 100u &&
	      dijun_vdi_thermal_effective_hz_cap(&v) == 0u,
	      "B3/P1-21: FP_ANIM is strictly exempt from Screen-ON thermal caps");
	v.fp_anim_active = 0u;
	v.aod_active = 1u;
	Check(dijun_vdi_thermal_effective_bl_cap_pct(&v) == 100u &&
	      dijun_vdi_thermal_effective_hz_cap(&v) == 0u,
	      "B3/P1-21: AOD is strictly exempt from Screen-ON thermal caps");
	v.aod_active = 0u;
	Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
	      "B3/P1-21: BRI=0 safety floor always overrides thermal cap");
	Check(dijun_vdi_backlight_set_for_vdi(&v, 65535u) == 0 && g_mock.backlight_hw == cappedHwBl,
	      "B3/P1-21: restoring user 65535 re-applies active 60% thermal cap");

	/* 4. Expired heartbeat (> 5000ms screen-on TTL) -> Fail-Open & restore user 65535 + 120Hz! */
	Check(dijun_vdi_refresh_thermal_scene_cap(&v, 16001ULL) == 0 &&
	      v.thermal_hb_expired_count >= 1u &&
	      dijun_vdi_thermal_effective_bl_cap_pct(&v) == 100u &&
	      dijun_vdi_thermal_effective_hz_cap(&v) == 0u &&
	      g_mock.backlight_hw == fullHwBl &&
	      v.hw_mode == m120,
	      "B4/P1-21: expired perf_hb_mono_ms Fails Open & restores user full backlight and 120Hz");

	/* 5. Future heartbeat timestamp or missing perf_hb_mono_ms MUST fail closed to Fail-Open */
	WriteTextFile(thPath,
		"schema_version=2\n"
		"perf_hb_mono_ms=99999\n"
		"perf_hb_ttl_ms=5000\n"
		"disp_bl_cap_pct=50\n"
		"disp_hz_cap=60\n");
	Check(dijun_vdi_refresh_thermal_scene_cap(&v, 20000ULL) == 0 &&
	      dijun_vdi_thermal_effective_bl_cap_pct(&v) == 100u,
	      "B5/P1-21: future perf_hb_mono_ms rejected -> Fail-Open");

	WriteTextFile(thPath,
		"schema_version=2\n"
		"timestamp_ms=20000\n"
		"disp_bl_cap_pct=50\n"
		"disp_hz_cap=60\n");
	Check(dijun_vdi_refresh_thermal_scene_cap(&v, 20000ULL) == 0 &&
	      dijun_vdi_thermal_effective_bl_cap_pct(&v) == 100u,
	      "B5/P1-21: missing perf_hb_mono_ms (deprecated timestamp_ms only) rejected -> Fail-Open");

	dijun_vdi_fini(&v);
	(void)::unlink(thPath.c_str());
}

void TestSuiteCVdiCleartextRpu3dlutBoundary()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	mock_enable_o2s_ltpo10();
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 5000u;
	mock_set_now_ms(10000);

	Check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "C1: RegHotPlugCallback ok");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "C1: power ON ok");
	Check(SetDisplayBacklight(0u, 32768u) == 0, "C1: backlight ok");

	uint32_t lid = 0u;
	LayerInfo li{};
	li.width = 1920;
	li.height = 1080;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.bpp = 16;
	li.pixFormat = static_cast<V1_0::PixelFormat>(35); /* P010 */
	Check(CreateLayer(0u, li, lid) == 0, "C1: CreateLayer video ok");
	(void)SetLayerZorder(0u, lid, 0u);
	(void)SetLayerRegion(0u, lid, {0, 0, 1440, 810});
	(void)SetLayerCrop(0u, lid, {0, 0, 1920, 1080});
	(void)SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE);

	/* Frame 1: Cleartext Profile 8.1 DMTA v4 metadata -> Commit stages & commits HW 3DLUT */
	int32_t sz1 = 0;
	int fd1 = CreateVideoDmabufWithDmta(true, &sz1);
	Check(fd1 >= 0, "C1: created Profile 8.1 DMTA video buffer");
	ScopedBh bh1(fd1, 1920, 1080, 3840, 35 /* P010 */, sz1);
	Check(SetLayerBuffer(0u, lid, *bh1.p, -1) == 0, "C1: SetLayerBuffer P8.1 ok");
	::close(fd1);
	bool needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush, "C1: Prepare P8.1 ok");
	int32_t pf = -1;
	Check(Commit(0u, pf) == 0, "C1: Commit P8.1 ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	{
		std::vector<uint32_t> rl;
		std::vector<int32_t> rf;
		(void)GetDisplayReleaseFence(0u, rl, rf);
		for (int32_t f : rf)
			if (f >= 0)
				(void)dijun_sys_close(f);
	}
	const struct mock_commit *c1 = &g_mock.commits[g_mock.commit_count - 1u];
	bool sawLut3dEn1 = false;
	for (uint32_t i = 0u; i < MOCK_MAX_PLANES; i++) {
		if (c1->plane_lut3d_en[i] == 1u && c1->plane_lut3d_blob[i] != 0u)
			sawLut3dEn1 = true;
	}
	Check(sawLut3dEn1 && g_mock.lut3d_blob_created_seen >= 1 && g_mock.last_lut3d_blob_len == 31216u,
	      "C1/P2-08: cleartext Profile 8.1 DMTA video layer invokes HW 3DLUT (31,216 B) through VDI Commit");

	/* Frame 2: Plain video buffer WITHOUT valid RPU -> Commit MUST clear 3DLUT (no stale retention!) */
	int32_t sz2 = 0;
	int fd2 = CreateVideoDmabufWithDmta(false, &sz2);
	Check(fd2 >= 0, "C2: created plain video buffer without RPU");
	ScopedBh bh2(fd2, 1920, 1080, 3840, 35 /* P010 */, sz2);
	Check(SetLayerBuffer(0u, lid, *bh2.p, -1) == 0, "C2: SetLayerBuffer plain video ok");
	::close(fd2);
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush, "C2: Prepare plain video ok");
	pf = -1;
	Check(Commit(0u, pf) == 0, "C2: Commit plain video ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	{
		std::vector<uint32_t> rl;
		std::vector<int32_t> rf;
		(void)GetDisplayReleaseFence(0u, rl, rf);
		for (int32_t f : rf)
			if (f >= 0)
				(void)dijun_sys_close(f);
	}
	const struct mock_commit *c2 = &g_mock.commits[g_mock.commit_count - 1u];
	bool anyLut3dLeftOn = false;
	for (uint32_t i = 0u; i < MOCK_MAX_PLANES; i++) {
		if (c2->plane_lut3d_en[i] != 0u)
			anyLut3dLeftOn = true;
	}
	Check(!anyLut3dLeftOn,
	      "C2/P2-08: frame lacking valid RPU honestly clears PLANE_COLOR_LUT3D_EN=0 (zero stale LUT retention)");

	Check(DestroyLayer(0u, lid) == 0, "C2: DestroyLayer ok");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "C2: final power OFF ok");
}

} // namespace

int main()
{
	const char *tmpRoot = std::getenv("TMPDIR");
	if (tmpRoot == nullptr || tmpRoot[0] == '\0')
		tmpRoot = ".";
	std::string workDir = std::string(tmpRoot) + "/r4p10_s2_tel_th_" + std::to_string(::getpid());
	(void)::mkdir(workDir.c_str(), 0700);

	TestSuiteATelemetryPublisher(workDir);
	TestSuiteBThermalSceneConsumer(workDir);

	/* Warm up singleton VDI worker threads before FD baseline for Suite C */
	TestSuiteCVdiCleartextRpu3dlutBoundary();
	const int fd0 = CountOpenFds();
	TestSuiteATelemetryPublisher(workDir);
	TestSuiteBThermalSceneConsumer(workDir);
	const int fd1 = CountOpenFds();
	Check(fd0 >= 0 && fd1 == fd0, "FINAL: strict fd_delta == 0");

	(void)::rmdir(workDir.c_str());
	std::printf("SUMMARY_R4P10_S2_TEL_TH_DYN_HDR pass=%d fail=%d fd_delta=%d\n",
		g_pass.load(), g_fail.load(), fd1 - fd0);
	return g_fail.load() == 0 ? 0 : 1;
}
