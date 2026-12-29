/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_w2_cpa_protected_plane.cpp - 3-mode verification suite
 * (Normal + ASan+UBSan+LSan + TSan) for Wave A W2 Widevine L1 / Stage 4B
 * open-source xring_cpa protected plane wiring in bsp/display-vdi:
 *   T1. Atomic sync of "rch_protected_buffer"=1 & plane_ext_state.protected_en(+0x0f)=1,
 *       clearing back to 0 on non-protected plane reuse, zero DMA_BUF_IOCTL_SYNC & DMTA mmap.
 *   T2. Fail-Closed -EACCES when "rch_protected_buffer" prop is missing.
 *   T3. Modifier & RCH gates: reject SPARSE, YUV+YTR, YUV+AFBC (vpu_afbc=0), and Graphic RCH
 *       for protected YUV.
 *   T4. Unprotected WB1 offline writeback & WB0 clone reject is_protected=1 (-EACCES);
 *       non-protected WB1 commit clears protected_en=0 & rch_protected_buffer=0.
 *   T5. SetDisplayClientBuffer(), SetVirtualDisplayBuffer(), and arm_wb0_clone() reject
 *       USE_PROTECTED (1<<11) with HDF_FAIL + errno=EPERM; real -Wl,--wrap=mmap verifies
 *       zero mmap() across protected YUV SetLayerBuffer (C1a), protected RGB SetLayerBuffer
 *       (C1b), protected slice_h=1088 import_fb (C5), and arm_wb0_clone.
 *   T6. Phase B async commit preserves rch_protected_buffer=1 + plane_ext_state.protected_en=1.
 *   T7. Adversarial multi-layer P0-3 regression (C2 / C2b / C3 / C4): protected layers NEVER
 *       leak into COMPOSITION_CLIENT or unprotected WB1 GPU composition.
 */
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_set_max_hw_planes_override_for_test(int val);
extern "C" int32_t dijun_vdi_entry_arm_wb0_clone(const BufferHandle &buffer, int32_t *outWbFence);

namespace {

constexpr uint64_t kOhosUseProtected = (1ULL << 11);
constexpr uint64_t kModAfbcSparse =
	(DRM_FORMAT_MOD_VENDOR_ARM << 56) | AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 |
	AFBC_FORMAT_MOD_SPLIT | AFBC_FORMAT_MOD_SPARSE;
constexpr uint64_t kModAfbcYuvSplit =
	(DRM_FORMAT_MOD_VENDOR_ARM << 56) | AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 |
	AFBC_FORMAT_MOD_SPLIT;
constexpr uint64_t kModAfbcYuvYtr =
	(DRM_FORMAT_MOD_VENDOR_ARM << 56) | AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 |
	AFBC_FORMAT_MOD_YTR;

std::atomic<bool> g_wrap_active{false};
std::atomic<uint64_t> g_prot_dev_0{0ULL};
std::atomic<uint64_t> g_prot_ino_0{0ULL};
std::atomic<uint64_t> g_prot_dev_1{0ULL};
std::atomic<uint64_t> g_prot_ino_1{0ULL};
std::atomic<int> g_prot_mmap_hits{0};

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *what)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (cond) {
		std::printf("PASS %s\n", what);
	} else {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::printf("FAIL %s\n", what);
	}
}

void TrackProtectedInode(int slot, int fd)
{
	struct stat st{};
	if (fd >= 0 && fstat(fd, &st) == 0) {
		if (slot == 0) {
			g_prot_dev_0.store(static_cast<uint64_t>(st.st_dev), std::memory_order_relaxed);
			g_prot_ino_0.store(static_cast<uint64_t>(st.st_ino), std::memory_order_relaxed);
		} else {
			g_prot_dev_1.store(static_cast<uint64_t>(st.st_dev), std::memory_order_relaxed);
			g_prot_ino_1.store(static_cast<uint64_t>(st.st_ino), std::memory_order_relaxed);
		}
	}
}

void ClearProtectedInodes(void)
{
	g_prot_ino_0.store(0ULL, std::memory_order_relaxed);
	g_prot_ino_1.store(0ULL, std::memory_order_relaxed);
}

int CountOpenFds(void)
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int n = 0;
	struct dirent *ent;
	while ((ent = readdir(d)) != nullptr) {
		if (ent->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

void OnHotplug(uint32_t, bool, void *) {}

int MakeTempFd(size_t bytes)
{
	const char *base = std::getenv("DIJUN_TEST_TMPDIR");
	if (!base || base[0] == '\0')
		base = std::getenv("TMPDIR");
	if (!base || base[0] == '\0')
		base = ".";
	char tmpl[512];
	int n = std::snprintf(tmpl, sizeof(tmpl), "%s/dijun_w2_vdi_XXXXXX", base);
	if (n <= 0 || static_cast<size_t>(n) >= sizeof(tmpl))
		return -1;
	int fd = mkstemp(tmpl);
	if (fd < 0)
		return -1;
	unlink(tmpl);
	if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

struct TestBh {
	BufferHandle bh;
};

void InitBh(TestBh &tb, int fd, int32_t w, int32_t h, int32_t stride,
	    int32_t fmt, uint64_t usage, int32_t size)
{
	std::memset(&tb, 0, sizeof(tb));
	tb.bh.fd = fd;
	tb.bh.width = w;
	tb.bh.height = h;
	tb.bh.stride = stride;
	tb.bh.format = fmt;
	tb.bh.usage = usage;
	tb.bh.size = size;
}

struct dijun_vdi_layer_commit MakeNv12Layer(int fd, uint32_t planeIdx, int32_t rchId,
					    uint64_t mod, uint8_t isProt)
{
	struct dijun_vdi_layer_commit lc;
	std::memset(&lc, 0, sizeof(lc));
	lc.plane_index = planeIdx;
	lc.layer_id = 100u + planeIdx;
	lc.fd = fd;
	lc.acquire_fence_fd = -1;
	lc.width = 1920;
	lc.height = 1080;
	lc.stride = 1920;
	lc.format = 24; /* NV12 */
	lc.modifier = mod;
	lc.src_w = 1920;
	lc.src_h = 1080;
	lc.dst_w = 1440;
	lc.dst_h = 810;
	lc.zpos = 0u;
	lc.alpha = 65535u;
	lc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
	lc.rotation = DRM_MODE_ROTATE_0;
	lc.assigned_rch_id = rchId;
	lc.is_protected = isProt;
	return lc;
}

bool LayerResolvedToClient(uint32_t devId, uint32_t targetLayerId)
{
	std::vector<uint32_t> chLayers;
	std::vector<int32_t> chTypes;
	(void)GetDisplayCompChange(devId, chLayers, chTypes);
	for (size_t i = 0; i < chLayers.size() && i < chTypes.size(); i++) {
		if (chLayers[i] == targetLayerId)
			return chTypes[i] == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT);
	}
	return false;
}

bool AnyLayerResolvedToClient(uint32_t devId)
{
	std::vector<uint32_t> chLayers;
	std::vector<int32_t> chTypes;
	(void)GetDisplayCompChange(devId, chLayers, chTypes);
	for (int32_t t : chTypes) {
		if (t == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT))
			return true;
	}
	return false;
}

} // namespace

extern "C" {
void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);

void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
	g_wrap_active.store(true, std::memory_order_relaxed);
	if (fd >= 0) {
		const uint64_t ino0 = g_prot_ino_0.load(std::memory_order_relaxed);
		const uint64_t ino1 = g_prot_ino_1.load(std::memory_order_relaxed);
		if (ino0 != 0ULL || ino1 != 0ULL) {
			struct stat st{};
			if (fstat(fd, &st) == 0) {
				const uint64_t d = static_cast<uint64_t>(st.st_dev);
				const uint64_t ino = static_cast<uint64_t>(st.st_ino);
				if ((ino0 != 0ULL && ino == ino0 &&
				     d == g_prot_dev_0.load(std::memory_order_relaxed)) ||
				    (ino1 != 0ULL && ino == ino1 &&
				     d == g_prot_dev_1.load(std::memory_order_relaxed))) {
					g_prot_mmap_hits.fetch_add(1, std::memory_order_relaxed);
				}
			}
		}
	}
	return __real_mmap(addr, len, prot, flags, fd, off);
}
} // extern "C"

int main()
{
	const int fdBase = CountOpenFds();
	(void)fdBase;

	/* Confirm -Wl,--wrap=mmap is genuinely active before asserting 0 hits. */
	void *probe = mmap(nullptr, 4096u, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (probe != MAP_FAILED)
		munmap(probe, 4096u);
	check(g_wrap_active.load(std::memory_order_relaxed), "setup: -Wl,--wrap=mmap active");

	const size_t nv12Bytes = 1920u * 1088u * 3u / 2u + 4096u; /* page-aligned >=8K for slice_h=1088 */
	const size_t nv12BytesAligned = (nv12Bytes + 4095u) & ~4095u;
	const size_t rgbaBytes = 1440u * 3200u * 4u;
	int vidFd = MakeTempFd(nv12BytesAligned);
	int normVidFd = MakeTempFd(nv12BytesAligned);
	int rgbFd = MakeTempFd(rgbaBytes);
	int normRgbFd = MakeTempFd(rgbaBytes);
	check(vidFd >= 0 && normVidFd >= 0 && rgbFd >= 0 && normRgbFd >= 0,
	      "setup: temp backing fds created");
	if (vidFd < 0 || normVidFd < 0 || rgbFd < 0 || normRgbFd < 0)
		return 1;
	TrackProtectedInode(0, vidFd);
	TrackProtectedInode(1, rgbFd);

	/* ---------- T1..T4 + C5 + T6: Direct dijun_drm.c contract tests ---------- */
	g_mock.vblank_pipe_rd = -1;
	g_mock.vblank_pipe_wr = -1;
	g_mock.netlink_pipe_rd = -1;
	g_mock.netlink_pipe_wr = -1;
	const int directFdBase = CountOpenFds();
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.expose_o2s_10modes = 1;
		g_mock.allow_seamless_vrr_nonblock = 1;
		g_mock.expose_rch_protected_prop = 1;
		g_mock.backlight_present = 1;
		g_mock.backlight_max = 16383u;
		g_mock.backlight_hw = 2400u;
		mock_set_ltpo_modes_conf("extra_modes=1\nphase_b_vrr=1\nidle_stepdown=1\nidle_ms=100\nmin_bl=10\n");
		mock_set_now_ms(1000);
		mock_set_now_ns(1000ULL * 1000000ULL);

		struct dijun_vdi v;
		std::memset(&v, 0, sizeof(v));
		check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0,
		      "T1.0: dijun_vdi init+power_on with expose_rch_protected_prop=1");
		check(v.hw_plane_count > 0u && v.hw_planes[0].protected_prop != 0u,
		      "T1.1: discovers rch_protected_buffer prop on hardware planes");

		/* T1 + C5: Protected linear NV12 with slice_h=1088 and has_dmta_tail=0 on RCH_V_2 (7) */
		unsigned int syncBefore = g_mock.dma_buf_sync_calls;
		int mmapBefore = g_prot_mmap_hits.load(std::memory_order_relaxed);
		struct dijun_vdi_layer_commit lc = MakeNv12Layer(vidFd, 0u, DIJUN_RCH_V_2, 0ULL, 1u);
		lc.slice_h = 1088u;
		lc.buffer_size = static_cast<uint32_t>(nv12BytesAligned);
		lc.has_dmta_tail = 0u;
		int32_t pFence = -1, rFence = -1;
		int rc = dijun_vdi_commit_layers_fences(&v, &lc, 1u, &pFence, &rFence);
		dijun_vdi_close_owned_fence(pFence);
		dijun_vdi_close_owned_fence(rFence);
		check(rc == 0, "T1.2: protected NV12 (slice_h=1088) on RCH_V_2 commits cleanly");
		check(g_prot_mmap_hits.load(std::memory_order_relaxed) == mmapBefore,
		      "C5: import_fb skips DMTA mmap for protected slice_h=1088 (prot_mmap_hits==0)");
		check(g_mock.last_dsi_commit.plane_protected_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_protected_val[0] == 1ull,
		      "T1.3: atomic commit sets rch_protected_buffer=1");
		check(g_mock.last_dsi_commit.plane_ext_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_ext_bytes[0][0x0f] == 1u,
		      "T1.4: atomic commit syncs plane_ext_state.protected_en(+0x0f)=1");
		check(g_mock.dma_buf_sync_calls == syncBefore,
		      "T1.5: zero DMA_BUF_IOCTL_SYNC on protected layer");

		/* T6: Phase B keeps protected_en=1 and rch_protected_buffer=1 on resident protected layer */
		{
			mock_advance_now_ms(500);
			mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
			struct dijun_vdi_phaseb_env env{};
			struct dijun_vdi_phaseb_job job{};
			dijun_vdi_phaseb_sample_env(&env);
			int pbAct = dijun_vdi_phaseb_prepare_job(&v, &env, 0, 0, &job);
			check(pbAct == DIJUN_PHASEB_ACTION_ENTER,
			      "T6.1: phaseb_prepare_job returns ENTER for resident protected layer");
			if (pbAct == DIJUN_PHASEB_ACTION_ENTER) {
				check(job.plane_ext[0].protected_en == 1u,
				      "T6.2: phaseb preserves plane_ext_state.protected_en=1");
				dijun_vdi_phaseb_execute_job(&job);
				check(dijun_vdi_phaseb_complete_job(&v, &job, 1) == 0 &&
				      g_mock.last_dsi_commit.plane_protected_seen[0] == 1 &&
				      g_mock.last_dsi_commit.plane_protected_val[0] == 1ull &&
				      g_mock.last_dsi_commit.plane_ext_bytes[0][0x0f] == 1u,
				      "T6.3: phaseb commit emits rch_protected_buffer=1 and protected_en=1");
				(void)dijun_vdi_phaseb_restore_normal(&v, 1, "w2-test-leave");
			} else {
				dijun_vdi_phaseb_release_job_fds(&job);
			}
		}

		/* T1b: Reuse same plane with normal non-protected layer -> clears both to 0 */
		struct dijun_vdi_layer_commit normLc = MakeNv12Layer(normVidFd, 0u, DIJUN_RCH_V_2, 0ULL, 0u);
		normLc.dmabuf_sync_skip = 1u;
		rc = dijun_vdi_commit_layers_fences(&v, &normLc, 1u, &pFence, &rFence);
		dijun_vdi_close_owned_fence(pFence);
		dijun_vdi_close_owned_fence(rFence);
		check(rc == 0 &&
		      g_mock.last_dsi_commit.plane_protected_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_protected_val[0] == 0ull &&
		      g_mock.last_dsi_commit.plane_ext_bytes[0][0x0f] == 0u,
		      "T1.6: non-protected reuse clears rch_protected_buffer=0 and protected_en=0");

		/* T3: Forbidden modifiers & Graphic RCH for protected YUV */
		struct dijun_vdi_layer_commit badSparse = MakeNv12Layer(rgbFd, 0u, DIJUN_RCH_G_0, kModAfbcSparse, 1u);
		badSparse.format = 12; /* RGBA_8888 */
		badSparse.width = 1440; badSparse.height = 3200; badSparse.stride = 5760;
		badSparse.src_w = 1440; badSparse.src_h = 3200; badSparse.dst_w = 1440; badSparse.dst_h = 3200;
		check(dijun_vdi_commit_layers_fences(&v, &badSparse, 1u, &pFence, &rFence) == -EINVAL,
		      "T3.1: protected AFBC SPARSE rejected (-EINVAL)");

		struct dijun_vdi_layer_commit badYuvAfbc = MakeNv12Layer(vidFd, 0u, DIJUN_RCH_V_2, kModAfbcYuvSplit, 1u);
		check(dijun_vdi_commit_layers_fences(&v, &badYuvAfbc, 1u, &pFence, &rFence) == -EINVAL,
		      "T3.2: protected YUV AFBC rejected under vpu_afbc=0 (-EINVAL)");

		struct dijun_vdi_layer_commit badYuvYtr = MakeNv12Layer(vidFd, 0u, DIJUN_RCH_V_2, kModAfbcYuvYtr, 1u);
		check(dijun_vdi_commit_layers_fences(&v, &badYuvYtr, 1u, &pFence, &rFence) == -EINVAL,
		      "T3.3: protected YUV+YTR rejected (-EINVAL)");

		struct dijun_vdi_layer_commit badGfxRch = MakeNv12Layer(vidFd, 0u, DIJUN_RCH_G_0, 0ULL, 1u);
		check(dijun_vdi_commit_layers_fences(&v, &badGfxRch, 1u, &pFence, &rFence) == -EINVAL,
		      "T3.4: protected YUV on Graphic RCH_G_0 rejected (-EINVAL)");

		/* T4: Unprotected WB1 offline writeback & WB0 clone reject protected layer (-EACCES) */
		struct dijun_wb_engine wb;
		std::memset(&wb, 0, sizeof(wb));
		check(dijun_vdi_wb_init(&wb, v.fd) == 0, "T4.0: wb_init succeeds");
		wb.offload_enabled = 1;
		struct dijun_vdi_client_buffer wbOut{};
		wbOut.fd = normRgbFd; wbOut.width = 1440; wbOut.height = 3200;
		wbOut.stride = 5760; wbOut.format = 12;
		int32_t wbFence = -1;
		unsigned int wbCommitsBefore = wb.offline_commits;
		check(dijun_vdi_wb_commit_offline(&wb, &v, &lc, 1u, 0u, &wbOut, 0ULL, &wbFence) == -EACCES &&
		      wb.offline_commits == wbCommitsBefore,
		      "T4.1: WB1 offline writeback rejects is_protected=1 (-EACCES)");

		int32_t wb0Fence = -1;
		int armRc = dijun_vdi_wb0_arm_clone_ex(&v, &wb, &wbOut, 0ULL, 0, &wb0Fence);
		check(armRc == 0, "T4.2: WB0 clone armed");
		if (armRc == 0) {
			check(dijun_vdi_commit_layers_fences(&v, &lc, 1u, &pFence, &rFence) == -EACCES,
			      "T4.3: WB0 clone rejects is_protected=1 (-EACCES)");
		}

		/* T4b: Non-protected WB1 commit keeps protected_en=0 and rch_protected_buffer=0 */
		struct dijun_vdi_layer_commit wbNorm = MakeNv12Layer(normRgbFd, 0u, -1, 0ULL, 0u);
		wbNorm.format = 12; wbNorm.width = 1440; wbNorm.height = 3200; wbNorm.stride = 5760;
		wbNorm.src_w = 1440; wbNorm.src_h = 3200; wbNorm.dst_w = 1440; wbNorm.dst_h = 3200;
		wbNorm.dmabuf_sync_skip = 1u;
		int wbOk = dijun_vdi_wb_commit_offline(&wb, &v, &wbNorm, 1u, 0x018Au, &wbOut, 0ULL, &wbFence);
		dijun_vdi_close_owned_fence(wbFence);
		check(wbOk == 0 &&
		      g_mock.last_wb_commit.plane_ext_bytes[0][0x0f] == 0u &&
		      g_mock.last_wb_commit.plane_protected_val[0] == 0ull,
		      "T4.4: non-protected WB1 commit clears protected_en=0 and rch_protected_buffer=0");

		dijun_vdi_wb_release_session(&wb, &v);
		dijun_vdi_fini(&v);
	}

	/* ---------- T2: Missing rch_protected_buffer prop -> -EACCES fail-closed ---------- */
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.expose_rch_protected_prop = 0;
		g_mock.backlight_present = 1;
		g_mock.backlight_max = 16383u;
		g_mock.backlight_hw = 2400u;

		struct dijun_vdi v;
		std::memset(&v, 0, sizeof(v));
		check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0,
		      "T2.0: init without rch_protected_buffer prop");
		struct dijun_vdi_layer_commit lc = MakeNv12Layer(vidFd, 0u, DIJUN_RCH_V_2, 0ULL, 1u);
		int32_t pFence = -1, rFence = -1;
		check(dijun_vdi_commit_layers_fences(&v, &lc, 1u, &pFence, &rFence) == -EACCES,
		      "T2.1: direct protected commit fails closed (-EACCES) when prop missing");
		dijun_vdi_fini(&v);
	}
	mock_reset();
	const int directFdAfter = CountOpenFds();
	check(directFdAfter == directFdBase, "Direct dijun_drm.c FD leak check: fd_delta == 0");

	/* ---------- T5 + T7 (C1a/C1b/arm_wb0_clone/C2/C2b/C3/C4): Full HWC entry flow ---------- */
	int entryFdBase = -1;
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.expose_rch_protected_prop = 1;
		g_mock.backlight_present = 1;
		g_mock.backlight_max = 16383u;
		g_mock.backlight_hw = 2400u;
		dijun_vdi_set_max_hw_planes_override_for_test(DIJUN_VDI_MAX_PLANES);

		check(RegHotPlugCallback(OnHotplug, nullptr) == 0 &&
		      SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0,
		      "T5.0: entry init + power on");
		entryFdBase = CountOpenFds();

		TestBh protClient{};
		InitBh(protClient, rgbFd, 1440, 3200, 5760, 12, kOhosUseProtected, static_cast<int32_t>(rgbaBytes));
		TestBh normClient{};
		InitBh(normClient, normRgbFd, 1440, 3200, 5760, 12, 0ULL, static_cast<int32_t>(rgbaBytes));
		TestBh protVid{};
		InitBh(protVid, vidFd, 1920, 1080, 1920, 24, kOhosUseProtected, static_cast<int32_t>(nv12BytesAligned));

		/* Reject USE_PROTECTED on unprotected GPU ClientTarget and arm_wb0_clone */
		int m0 = g_prot_mmap_hits.load(std::memory_order_relaxed);
		errno = 0;
		check(SetDisplayClientBuffer(0, protClient.bh, -1) != 0 && errno == EPERM &&
		      g_prot_mmap_hits.load(std::memory_order_relaxed) == m0,
		      "T5.1: SetDisplayClientBuffer rejects USE_PROTECTED (HDF_FAIL + EPERM + 0 mmap)");

		int32_t cloneFence = -1;
		m0 = g_prot_mmap_hits.load(std::memory_order_relaxed);
		errno = 0;
		check(dijun_vdi_entry_arm_wb0_clone(protClient.bh, &cloneFence) != 0 && errno == EPERM &&
		      g_prot_mmap_hits.load(std::memory_order_relaxed) == m0,
		      "P0-2: arm_wb0_clone rejects USE_PROTECTED (HDF_FAIL + EPERM + 0 mmap)");

		/* C1a & C1b: Protected YUV and protected RGB SetLayerBuffer trigger 0 real mmap() */
		LayerInfo vidInfo{};
		vidInfo.width = 1920; vidInfo.height = 1080;
		vidInfo.type = V1_0::LAYER_TYPE_GRAPHIC; vidInfo.bpp = 32;
		vidInfo.pixFormat = static_cast<V1_0::PixelFormat>(24);
		LayerInfo rgbInfo{};
		rgbInfo.width = 1440; rgbInfo.height = 3200;
		rgbInfo.type = V1_0::LAYER_TYPE_GRAPHIC; rgbInfo.bpp = 32;
		rgbInfo.pixFormat = static_cast<V1_0::PixelFormat>(12);

		uint32_t lid = 0u;
		check(CreateLayer(0, vidInfo, lid) == 0, "T5.2: CreateLayer YUV succeeds");
		m0 = g_prot_mmap_hits.load(std::memory_order_relaxed);
		check(SetLayerBuffer(0, lid, protVid.bh, -1) == 0 &&
		      g_prot_mmap_hits.load(std::memory_order_relaxed) == m0,
		      "C1a: SetLayerBuffer protected YUV triggers 0 real mmap()");

		uint32_t protRgbLid = 0u;
		check(CreateLayer(0, rgbInfo, protRgbLid) == 0, "C1b.0: CreateLayer RGB succeeds");
		m0 = g_prot_mmap_hits.load(std::memory_order_relaxed);
		check(SetLayerBuffer(0, protRgbLid, protClient.bh, -1) == 0 &&
		      g_prot_mmap_hits.load(std::memory_order_relaxed) == m0,
		      "C1b: SetLayerBuffer protected RGB triggers 0 real mmap()");
		check(DestroyLayer(0, protRgbLid) == 0, "C1b.1: DestroyLayer protected RGB");

		/* Single protected layer requested as COMPOSITION_CLIENT -> black frame, never CLIENT */
		check(SetLayerRegion(0, lid, {0, 0, 1440, 810}) == 0 &&
		      SetLayerCrop(0, lid, {0, 0, 1920, 1080}) == 0 &&
		      SetLayerZorder(0, lid, 1u) == 0 &&
		      SetLayerCompositionType(0, lid, V1_0::COMPOSITION_CLIENT) == 0,
		      "T5.5: configure protected layer with COMPOSITION_CLIENT request");
		bool needFlush = true;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
		      "T5.6: protected CLIENT request routes to solid black frame (needFlush=false)");
		check(!AnyLayerResolvedToClient(0), "T5.7: protected layer never resolves to COMPOSITION_CLIENT");

		/* Switch to COMPOSITION_DEVICE -> genuine protected HW commit */
		check(SetLayerCompositionType(0, lid, V1_0::COMPOSITION_DEVICE) == 0,
		      "T5.8: switch protected layer to COMPOSITION_DEVICE");
		needFlush = true;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
		      "T5.9: PrepareDisplayLayers approves protected HW plane");
		int32_t cFence = -1;
		unsigned int syncBefore = g_mock.dma_buf_sync_calls;
		check(Commit(0, cFence) == 0, "T5.10: Commit protected HW plane succeeds");
		dijun_vdi_close_owned_fence(cFence);
		check(g_mock.last_dsi_commit.plane_protected_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_protected_val[0] == 1ull &&
		      g_mock.last_dsi_commit.plane_ext_bytes[0][0x0f] == 1u &&
		      g_mock.dma_buf_sync_calls == syncBefore,
		      "T5.11: entry Commit syncs rch_protected_buffer=1 + protected_en=1 with zero sync ioctl");

		/* ---------- P0-3 C2: Primary Mixed Tail (z=0 normal, z=1 protected DEVICE, z=2 normal CLIENT) ---------- */
		check(SetDisplayClientBuffer(0, normClient.bh, -1) == 0, "C2.0: set normal ClientTarget");
		uint32_t l0 = 0u, l2 = 0u;
		check(CreateLayer(0, rgbInfo, l0) == 0 &&
		      SetLayerBuffer(0, l0, normClient.bh, -1) == 0 &&
		      SetLayerRegion(0, l0, {0, 0, 1440, 3200}) == 0 &&
		      SetLayerCrop(0, l0, {0, 0, 1440, 3200}) == 0 &&
		      SetLayerZorder(0, l0, 0u) == 0 &&
		      SetLayerCompositionType(0, l0, V1_0::COMPOSITION_DEVICE) == 0 &&
		      CreateLayer(0, rgbInfo, l2) == 0 &&
		      SetLayerBuffer(0, l2, normClient.bh, -1) == 0 &&
		      SetLayerRegion(0, l2, {0, 0, 1440, 200}) == 0 &&
		      SetLayerCrop(0, l2, {0, 0, 1440, 200}) == 0 &&
		      SetLayerZorder(0, l2, 2u) == 0 &&
		      SetLayerCompositionType(0, l2, V1_0::COMPOSITION_CLIENT) == 0,
		      "C2.1: configure z=0 normal DEVICE, z=1 protected DEVICE, z=2 normal CLIENT");
		needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 &&
		      !LayerResolvedToClient(0, lid),
		      "C2: protected layer z=1 never leaked to COMPOSITION_CLIENT tail");
		check(Commit(0, cFence) == 0, "C2.2: Commit succeeds");
		dijun_vdi_close_owned_fence(cFence);

		/* ---------- P0-3 C2b: Primary Mixed Tail (z=0 normal, z=1 protected CLIENT, z=2 normal CLIENT) ---------- */
		check(SetLayerCompositionType(0, lid, V1_0::COMPOSITION_CLIENT) == 0,
		      "C2b.0: set protected z=1 requested COMPOSITION_CLIENT");
		needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 &&
		      !LayerResolvedToClient(0, lid),
		      "C2b: CLIENT-requested protected layer z=1 never leaked to COMPOSITION_CLIENT tail");
		check(Commit(0, cFence) == 0, "C2b.1: Commit succeeds with black FB for z=1");
		dijun_vdi_close_owned_fence(cFence);

		/* ---------- P0-3 C3: Primary Full Fallback (z=0 normal CLIENT, z=1 protected DEVICE) ---------- */
		check(DestroyLayer(0, l2) == 0 &&
		      SetLayerCompositionType(0, l0, V1_0::COMPOSITION_CLIENT) == 0 &&
		      SetLayerCompositionType(0, lid, V1_0::COMPOSITION_DEVICE) == 0,
		      "C3.0: configure z=0 normal CLIENT, z=1 protected DEVICE");
		needFlush = true;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush &&
		      !AnyLayerResolvedToClient(0),
		      "C3: full fallback routes to safe black-only HW plane (needFlush=false, 0 CLIENT)");
		check(Commit(0, cFence) == 0 &&
		      g_mock.last_dsi_commit.plane_protected_val[0] == 0ull,
		      "C3.1: Commit succeeds with single non-protected fullscreen black FB");
		dijun_vdi_close_owned_fence(cFence);

		check(DestroyLayer(0, l0) == 0, "C3.2: cleanup l0");

		/* ---------- P0-3 C4: VirtualDisplay WB1 Fallback (z=0 protected, z=1 normal CLIENT) ---------- */
		uint32_t wbDevId = 0u;
		int32_t wbFmt = 12;
		check(CreateVirtualDisplay(1440u, 3200u, wbFmt, wbDevId) == 0,
		      "T5.12: CreateVirtualDisplay succeeds");
		errno = 0;
		check(SetVirtualDisplayBuffer(wbDevId, protClient.bh, -1) != 0 && errno == EPERM,
		      "T5.13: SetVirtualDisplayBuffer rejects USE_PROTECTED output (HDF_FAIL + EPERM)");
		check(SetVirtualDisplayBuffer(wbDevId, normClient.bh, -1) == 0,
		      "T5.14: SetVirtualDisplayBuffer accepts normal output");
		uint32_t wbLid = 0u, wbUiLid = 0u;
		check(CreateLayer(wbDevId, vidInfo, wbLid) == 0 &&
		      SetLayerBuffer(wbDevId, wbLid, protVid.bh, -1) == 0 &&
		      SetLayerRegion(wbDevId, wbLid, {0, 0, 1440, 810}) == 0 &&
		      SetLayerCrop(wbDevId, wbLid, {0, 0, 1920, 1080}) == 0 &&
		      SetLayerZorder(wbDevId, wbLid, 1u) == 0 &&
		      SetLayerCompositionType(wbDevId, wbLid, V1_0::COMPOSITION_DEVICE) == 0,
		      "T5.15: configure protected input layer on VirtualDisplay WB1");
		bool wbNeedFlush = true;
		check(PrepareDisplayLayers(wbDevId, wbNeedFlush) == 0 && !wbNeedFlush,
		      "T5.16: WB1 PrepareDisplayLayers replaces protected layer with black frame");

		check(CreateLayer(wbDevId, rgbInfo, wbUiLid) == 0 &&
		      SetLayerBuffer(wbDevId, wbUiLid, normClient.bh, -1) == 0 &&
		      SetLayerRegion(wbDevId, wbUiLid, {0, 0, 1440, 3200}) == 0 &&
		      SetLayerCrop(wbDevId, wbUiLid, {0, 0, 1440, 3200}) == 0 &&
		      SetLayerZorder(wbDevId, wbUiLid, 2u) == 0 &&
		      SetLayerCompositionType(wbDevId, wbUiLid, V1_0::COMPOSITION_CLIENT) == 0,
		      "C4.0: add co-existing normal CLIENT layer on WB1");
		wbNeedFlush = true;
		check(PrepareDisplayLayers(wbDevId, wbNeedFlush) == 0 && !wbNeedFlush &&
		      !AnyLayerResolvedToClient(wbDevId),
		      "C4: WB1 fallback blocks GPU leak (needFlush=false, 0 CLIENT)");
		int32_t wbFence = -1;
		check(Commit(wbDevId, wbFence) == 0 &&
		      g_mock.last_wb_commit.plane_protected_val[0] == 0ull,
		      "C4.1: WB1 fallback Commit outputs safe fullscreen black FB");
		dijun_vdi_close_owned_fence(wbFence);

		check(DestroyLayer(wbDevId, wbUiLid) == 0 &&
		      DestroyLayer(wbDevId, wbLid) == 0 &&
		      DestroyVirtualDisplay(wbDevId) == 0,
		      "T5.17: VirtualDisplay cleanup succeeds");
		check(DestroyLayer(0, lid) == 0, "T5.18: primary layer cleanup succeeds");
		TestBh emptyClient{};
		InitBh(emptyClient, -1, 1440, 3200, 5760, 12, 0ULL, 0);
		check(SetDisplayClientBuffer(0, emptyClient.bh, -1) == 0, "T5.18b: release ClientTarget fd");
		check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0, "T5.19: power off ok");
	}
	const int entryFdAfter = CountOpenFds();
	check(entryFdAfter == entryFdBase, "Entry HWC FD leak check: fd_delta == 0");

	const int totalProtMmap = g_prot_mmap_hits.load(std::memory_order_relaxed);
	check(totalProtMmap == 0, "Global -Wl,--wrap=mmap check: total_prot_mmap_hits == 0");
	ClearProtectedInodes();

	close(vidFd);
	close(normVidFd);
	close(rgbFd);
	close(normRgbFd);
	const int fdAfter = CountOpenFds();
	const int directDelta = directFdAfter - directFdBase;
	const int entryDelta = entryFdAfter - entryFdBase;
	check(fdAfter == entryFdBase - 4, "Overall backing FD cleanup ok");

	std::printf("W2_CPA_VDI_SUMMARY checks=%d fails=%d prot_mmap_hits=%d direct_fd_delta=%d entry_fd_delta=%d\n",
		    g_checks.load(), g_fails.load(), totalProtMmap, directDelta, entryDelta);
	return (g_fails.load() == 0) ? 0 : 1;
}
