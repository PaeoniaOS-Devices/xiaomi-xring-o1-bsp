/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-R7 targeted host & TSan regression suite for composer_vdi:
 *   - Task 1: SOLID_COLOR ping-pong double buffering, stale mixed ClientTarget hold,
 *             linear RGB DMA_BUF_IOCTL_SYNC, alpha-less PREMULTI -> COVERAGE workaround,
 *             rate-limited HiLogPrint mirror counters.
 *   - Task 2: 5-state AOD decision (omitted enable= + aod_service_active=1 alone stays
 *             true OFF; TAP_WAKE / native_aod_frame_active / persist=1 enters 1Hz GRAM AOD;
 *             explicit enable=0 / force_off=1 / persist="0"|"false" / native_aod.disable
 *             blocks AOD).
 *   - Task 3: display_color.state CRC32 reload + DIJUN_AOD_CMD_COLOR_UPDATE (11u) IPC,
 *             orthogonal 3-layer M_transform * M_effect * M_gamut composition,
 *             HDR bypass & restore, external display isolation, power-cycle retention,
 *             anti-blackout & corrupt state rejection, TSan stress, fd_delta == 0.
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_color_state.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
using OHOS::HDI::Display::Composer::HotPlugCallback;
using OHOS::HDI::Display::Composer::RefreshCallback;
using OHOS::HDI::Display::Composer::V1_0::BlendType;
using OHOS::HDI::Display::Composer::V1_0::IRect;
using OHOS::HDI::Display::Composer::V1_0::LayerAlpha;
using OHOS::HDI::Display::Composer::V1_0::LayerColor;
using OHOS::HDI::Display::Composer::V1_0::LayerInfo;
using OHOS::HDI::Display::Composer::V1_0::TransformType;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t RegRefreshCallback(RefreshCallback cb, void *data);
int32_t GetDisplayCompChange(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &types);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);
int32_t CreateLayer(uint32_t devId, const LayerInfo &layerInfo, uint32_t &layerId);
int32_t DestroyLayer(uint32_t devId, uint32_t layerId);
int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer, int32_t fence);
int32_t ClearLayerBuffer(uint32_t devId, uint32_t layerId);
int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder);
int32_t SetLayerAlpha(uint32_t devId, uint32_t layerId, const LayerAlpha &alpha);
int32_t SetLayerPreMulti(uint32_t devId, uint32_t layerId, bool preMulti);
int32_t SetLayerBlendType(uint32_t devId, uint32_t layerId, BlendType type);
int32_t SetLayerTransformMode(uint32_t devId, uint32_t layerId, TransformType type);
int32_t SetLayerVisibleRegion(uint32_t devId, uint32_t layerId, std::vector<IRect> &rects);
int32_t SetLayerColor(uint32_t devId, uint32_t layerId, const LayerColor &layerColor);
int32_t SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId,
	const std::string &key, const std::vector<int8_t> &value);
int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, V1_0::CompositionType type);
int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb);
int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence);
int32_t ClearDisplayClientBuffer(uint32_t devId);
int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &fences);
int32_t Commit(uint32_t devId, int32_t &fence);

void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd);
uint64_t dijun_vdi_get_stale_mixed_hold_count_for_test(uint32_t devId);
uint64_t dijun_vdi_get_stale_mixed_hold_total_for_test(uint32_t devId);
int dijun_vdi_set_layer_visible_for_test(uint32_t devId, uint32_t layerId, int visible);
void dijun_vdi_set_color_state_path_for_test(uint32_t devId, const char *path);
int dijun_vdi_get_color_effect_state_for_test(uint32_t devId, int *outActive,
	int *outBypassed, uint32_t *outSeq, int32_t *outColorMode,
	int32_t *outXccMode, int32_t outMat[9]);
int dijun_vdi_reload_color_effect_for_test(uint32_t devId);
struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
}

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

std::atomic<int> g_refreshCalls{0};
void DummyHotplug(uint32_t, bool, void *) {}
void OnRefresh(uint32_t, void *) { g_refreshCalls.fetch_add(1, std::memory_order_relaxed); }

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

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> ids;
	std::vector<int32_t> fds;
	(void)GetDisplayReleaseFence(devId, ids, fds);
	for (int32_t fd : fds) {
		if (fd >= 0)
			close(fd);
	}
}

struct ScopedBh {
	BufferHandle *p{nullptr};
	int ownedFd{-1};

	ScopedBh(int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ULL)
	{
		ownedFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		const size_t nInts = (mod != 0ULL) ? 3u : 0u;
		p = static_cast<BufferHandle *>(std::calloc(1u, sizeof(BufferHandle) + nInts * sizeof(int32_t)));
		p->fd = ownedFd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->format = fmt;
		p->size = stride * h;
		p->reserveFds = 0u;
		p->reserveInts = static_cast<uint32_t>(nInts);
		if (mod != 0ULL) {
			p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
			p->reserve[1] = static_cast<int32_t>(mod & 0xFFFFFFFFULL);
			p->reserve[2] = static_cast<int32_t>((mod >> 32u) & 0xFFFFFFFFULL);
		}
	}

	~ScopedBh()
	{
		std::free(p);
		if (ownedFd >= 0)
			close(ownedFd);
	}
};

bool WriteColorStateFile(const std::string &path, const void *buf, size_t len)
{
	std::string tmp = path + ".tmp";
	(void)unlink(tmp.c_str());
	int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return false;
	ssize_t n = write(fd, buf, len);
	close(fd);
	if (n != static_cast<ssize_t>(len)) {
		(void)unlink(tmp.c_str());
		return false;
	}
	return rename(tmp.c_str(), path.c_str()) == 0;
}

dijun_color_effect_state MakeValidState(uint32_t seq, uint32_t flags,
	int32_t cmode, int32_t xmode, const int32_t m[9])
{
	dijun_color_effect_state st{};
	st.magic = DIJUN_COLOR_STATE_MAGIC;
	st.version = DIJUN_COLOR_STATE_VERSION;
	st.seq = seq;
	st.flags = flags;
	st.color_mode = cmode;
	st.xcc_mode = xmode;
	std::memcpy(st.matrix, m, sizeof(int32_t) * 9u);
	st.crc32 = dijun_color_state_crc32(&st);
	return st;
}

} // namespace

int main()
{
	static_assert(DIJUN_AOD_CMD_COLOR_UPDATE == 11u, "CMD_COLOR_UPDATE must be 11");
	static_assert(DIJUN_AOD_CMD_NATIVE_FRAME == 10u, "CMD_NATIVE_FRAME must remain 10");
	static_assert(sizeof(dijun_aod_ipc_msg) == 32u, "IPC wire size must remain 32B");

	const char *tmpBase = std::getenv("TMPDIR");
	const char *sockBase = std::getenv("R3_SHORT_SOCKDIR");
	std::string workDir = std::string(tmpBase ? tmpBase : ".") + "/r8r7_disp_" +
		std::to_string(static_cast<long>(getpid()));
	std::string sockDir = std::string(sockBase ? sockBase : workDir.c_str());
	(void)mkdir(workDir.c_str(), 0755);
	(void)mkdir(sockDir.c_str(), 0755);
	std::string colorPath = workDir + "/display_color.state";
	std::string sockPath = sockDir + "/c_" + std::to_string(static_cast<long>(getpid())) + ".sock";
	(void)unlink(colorPath.c_str());
	(void)unlink(sockPath.c_str());

	mock_reset();
	mock_enable_os4_618_d1p();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(5000);
	mock_set_now_ns(5000ULL * 1000000ULL);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_svc_param_present = 1;
	g_mock.mock_aod_svc_active = 0;

	dijun_vdi_set_color_state_path_for_test(0u, colorPath.c_str());
	Check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "init: RegHotPlugCallback ok");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "init: POWER_STATUS_ON ok");
	Check(SetDisplayBacklight(0u, 128u) == 0, "init: backlight 128 ok");

	int fdBase = CountOpenFds();
	struct dijun_vdi *kms0 = dijun_vdi_get_kms_for_test(0u);
	Check(kms0 != nullptr && kms0->init_state > 0, "init: primary kms ready");

	/* ---- T1a: SOLID_COLOR ping-pong double buffering ---- */
	uint32_t sfb1 = 0u, sfb2 = 0u, sfb1Again = 0u, sfb3 = 0u;
	Check(dijun_vdi_ensure_solid_color_fb(kms0, 0u, 0xFF112233u, &sfb1) == 0 && sfb1 != 0u,
		"T1a: first solid FB allocated");
	Check(dijun_vdi_ensure_solid_color_fb(kms0, 0u, 0xFF445566u, &sfb2) == 0 &&
		sfb2 != 0u && sfb2 != sfb1,
		"T1a: color change ping-pongs to second FB without overwriting sfb1");
	Check(dijun_vdi_ensure_solid_color_fb(kms0, 0u, 0xFF112233u, &sfb1Again) == 0 &&
		sfb1Again == sfb1,
		"T1a: reverting to cached color reuses sfb1");
	Check(dijun_vdi_ensure_solid_color_fb(kms0, 0u, 0xFF778899u, &sfb3) == 0 &&
		sfb3 == sfb2,
		"T1a: third color overwrites inactive sfb2, not active sfb1");

	/* ---- T1a-r2 (P1-2): Prepare rejected-layer & double-Prepare never overwrite committed FB ---- */
	{
		uint32_t sLid = 0u, sRej = 0u;
		LayerInfo sli{};
		sli.width = 256;
		sli.height = 256;
		sli.type = V1_0::LAYER_TYPE_GRAPHIC;
		sli.pixFormat = V1_0::PIXEL_FMT_BGRA_8888;
		Check(CreateLayer(0u, sli, sLid) == 0, "T1a-r2: CreateLayer solid ok");
		Check(SetLayerZorder(0u, sLid, 1u) == 0, "T1a-r2: zorder ok");
		Check(SetLayerRegion(0u, sLid, {0, 0, 256, 256}) == 0, "T1a-r2: region ok");
		Check(SetLayerCompositionType(0u, sLid, static_cast<V1_0::CompositionType>(7)) == 0,
			"T1a-r2: SOLID_COLOR comp");
		Check(SetLayerColor(0u, sLid, LayerColor{0xAA, 0xBB, 0xCC, 0xFF}) == 0, "T1a-r2: color C1");
		bool nf = false;
		int32_t pf = -1;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf && Commit(0u, pf) == 0,
			"T1a-r2: commit C1 solid layer");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		const uint8_t committedIdx = kms0->solid_last_committed_idx[0];
		const uint32_t committedFb = kms0->solid_fb_id[0][committedIdx];
		Check(kms0->solid_last_committed_valid[0] == 1u && committedFb != 0u &&
			kms0->solid_color_argb[0][committedIdx] == 0xFFAABBCCu,
			"T1a-r2: solid_last_committed_idx tracks scanning-out C1");

		/* Double Prepare before Commit with two different new colors C2, C3 */
		Check(SetLayerColor(0u, sLid, LayerColor{0x10, 0x20, 0x30, 0xFF}) == 0 &&
			PrepareDisplayLayers(0u, nf) == 0, "T1a-r2: Prepare C2 (no Commit)");
		Check(SetLayerColor(0u, sLid, LayerColor{0x40, 0x50, 0x60, 0xFF}) == 0 &&
			PrepareDisplayLayers(0u, nf) == 0, "T1a-r2: Prepare C3 (no Commit)");
		Check(kms0->solid_color_argb[0][committedIdx] == 0xFFAABBCCu &&
			kms0->solid_last_committed_idx[0] == committedIdx,
			"T1a-r2: double Prepare never overwrote scanning-out C1 slot");

		/* Add lower-zorder SOLID_COLOR with out-of-bounds rect (rejected by sanitize_layer_rects) */
		Check(CreateLayer(0u, sli, sRej) == 0 &&
			SetLayerZorder(0u, sRej, 0u) == 0 &&
			SetLayerRegion(0u, sRej, {9999, 9999, 256, 256}) == 0 &&
			SetLayerCompositionType(0u, sRej, static_cast<V1_0::CompositionType>(7)) == 0 &&
			SetLayerColor(0u, sRej, LayerColor{0xDE, 0xAD, 0xBE, 0xFF}) == 0,
			"T1a-r2: setup rejected solid layer");
		Check(SetLayerColor(0u, sLid, LayerColor{0x70, 0x80, 0x90, 0xFF}) == 0,
			"T1a-r2: set C4 on valid solid layer");
		Check(PrepareDisplayLayers(0u, nf) == 0, "T1a-r2: Prepare with rejected + valid solid");
		Check(kms0->solid_color_argb[0][committedIdx] == 0xFFAABBCCu,
			"T1a-r2: rejected solid layer did not corrupt committed C1 slot");

		Check(DestroyLayer(0u, sRej) == 0, "T1a-r2: destroy rejected solid");
		Check(PrepareDisplayLayers(0u, nf) == 0 && Commit(0u, pf) == 0,
			"T1a-r2: commit C4 advances committedIdx");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(kms0->solid_last_committed_idx[0] != committedIdx &&
			kms0->solid_color_argb[0][kms0->solid_last_committed_idx[0]] == 0xFF708090u,
			"T1a-r2: Commit advanced solid_last_committed_idx to C4");
		Check(DestroyLayer(0u, sLid) == 0, "T1a-r2: destroy solid");
	}

	/* ---- T1c & T1d: Linear RGB DMA_BUF_IOCTL_SYNC & alpha-less PREMULTI -> COVERAGE ---- */
	uint32_t lid0 = 0u;
	LayerInfo li{};
	li.width = 1440;
	li.height = 3200;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.pixFormat = V1_0::PIXEL_FMT_RGBX_8888;
	Check(CreateLayer(0u, li, lid0) == 0, "T1c: CreateLayer RGBX ok");
	Check(SetLayerZorder(0u, lid0, 0u) == 0, "T1c: zorder ok");
	Check(SetLayerRegion(0u, lid0, {0, 0, 1440, 3200}) == 0, "T1c: region ok");
	Check(SetLayerCrop(0u, lid0, {0, 0, 1440, 3200}) == 0, "T1c: crop ok");
	Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_DEVICE) == 0, "T1c: comp ok");
	Check(SetLayerBlendType(0u, lid0, V1_0::BLEND_SRCOVER) == 0, "T1d: blend SRCOVER ok");
	Check(SetLayerPreMulti(0u, lid0, true) == 0, "T1d: preMulti=true ok");
	LayerAlpha la{};
	la.enGlobalAlpha = true;
	la.gAlpha = 128u;
	Check(SetLayerAlpha(0u, lid0, la) == 0, "T1d: alpha=128 ok");

	{
		ScopedBh bhRgbx(1440, 3200, 1440 * 4, 11 /* RGBX_8888 */, 0ULL);
		Check(SetLayerBuffer(0u, lid0, *bhRgbx.p, -1) == 0, "T1c: SetLayerBuffer RGBX ok");
		g_mock.dma_buf_sync_calls = 0u;
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf, "T1c: Prepare overlay ok");
		Check(g_mock.dma_buf_sync_calls == 0u, "T1c: TEST_ONLY Prepare does not call DMA_BUF_IOCTL_SYNC");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T1c: Commit linear RGBX overlay ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls >= 1u &&
			g_mock.last_dma_buf_sync_flags == ((1ULL << 2) | (2ULL << 0)),
			"T1c: Commit linear RGB calls DMA_BUF_IOCTL_SYNC END|WRITE");
		Check(g_mock.last_dsi_commit.plane_blend_mode_seen[0] &&
			g_mock.last_dsi_commit.plane_blend_mode[0] == DRM_MODE_BLEND_COVERAGE,
			"T1d: alpha-less RGBX + PREMULTI + alpha<255 downgraded to COVERAGE");
	}
	/* Full alpha (255) RGBX stays PREMULTI, and RGBA alpha<255 stays PREMULTI */
	{
		ScopedBh bhRgbxFull(1440, 3200, 1440 * 4, 11 /* RGBX_8888 */, 0ULL);
		la.gAlpha = 255u;
		Check(SetLayerAlpha(0u, lid0, la) == 0, "T1d: alpha=255 ok");
		Check(SetLayerBuffer(0u, lid0, *bhRgbxFull.p, -1) == 0, "T1d: SetLayerBuffer RGBX255 ok");
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf, "T1d: Prepare RGBX255 ok");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T1d: Commit RGBX255 ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.last_dsi_commit.plane_blend_mode[0] == DRM_MODE_BLEND_PREMULTI,
			"T1d: RGBX + PREMULTI + alpha=255 stays PREMULTI");
		la.gAlpha = 128u;
		Check(SetLayerAlpha(0u, lid0, la) == 0, "T1d: restore alpha=128 ok");
	}
	{
		ScopedBh bhRgba(1440, 3200, 1440 * 4, 12 /* RGBA_8888 */, 0ULL);
		Check(SetLayerBuffer(0u, lid0, *bhRgba.p, -1) == 0, "T1d: SetLayerBuffer RGBA ok");
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf, "T1d: Prepare RGBA ok");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T1d: Commit RGBA ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.last_dsi_commit.plane_blend_mode[0] == DRM_MODE_BLEND_PREMULTI,
			"T1d: RGBA + PREMULTI + alpha<255 stays PREMULTI");
	}
	/* AFBC & linear YUV skip linear RGB DMA_BUF_IOCTL_SYNC */
	{
		ScopedBh bhYuv(1440, 3200, 1440, 24 /* YCBCR_420_SP / NV12 */, 0ULL);
		Check(SetLayerBuffer(0u, lid0, *bhYuv.p, -1) == 0, "T1c: SetLayerBuffer NV12 ok");
		g_mock.dma_buf_sync_calls = 0u;
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0, "T1c: Prepare NV12 ok");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T1c: Commit NV12 ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls == 0u, "T1c: linear NV12 skips linear RGB DMA_BUF_IOCTL_SYNC");
	}
	{
		ScopedBh bhAfbc(1440, 3200, 1440 * 4, 12, DIJUN_MOD_AFBC_16x16_SPLIT_YTR);
		Check(SetLayerBuffer(0u, lid0, *bhAfbc.p, -1) == 0, "T1c: SetLayerBuffer AFBC ok");
		g_mock.dma_buf_sync_calls = 0u;
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0, "T1c: Prepare AFBC ok");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T1c: Commit AFBC ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(g_mock.dma_buf_sync_calls == 0u, "T1c: AFBC skips linear DMA_BUF_IOCTL_SYNC");
	}

	/* ---- T1b: Stale mixed ClientTarget hold ---- */
	uint32_t lidTop = 0u;
	LayerInfo liTop = li;
	liTop.pixFormat = V1_0::PIXEL_FMT_RGBA_8888;
	Check(CreateLayer(0u, liTop, lidTop) == 0, "T1b: CreateLayer top ok");
	Check(SetLayerZorder(0u, lidTop, 10u) == 0, "T1b: top zorder ok");
	Check(SetLayerRegion(0u, lidTop, {0, 0, 1440, 3200}) == 0, "T1b: top region ok");
	Check(SetLayerCrop(0u, lidTop, {0, 0, 1440, 3200}) == 0, "T1b: top crop ok");
	Check(SetLayerCompositionType(0u, lidTop, V1_0::COMPOSITION_CLIENT) == 0, "T1b: top CLIENT ok");
	la.enGlobalAlpha = false;
	Check(SetLayerAlpha(0u, lid0, la) == 0, "T1b: bottom alpha reset");
	Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_CLIENT) == 0, "T1b: bottom CLIENT ok");

	{
		ScopedBh bhClient1(1440, 3200, 1440 * 4, 12, 0ULL);
		ScopedBh bhClient2(1440, 3200, 1440 * 4, 12, 0ULL);
		ScopedBh bhTop1(1440, 3200, 1440 * 4, 12, 0ULL);
		ScopedBh bhTop2(1440, 3200, 1440 * 4, 12, 0ULL);
		ScopedBh bhBot(1440, 3200, 1440 * 4, 12, 0ULL);
		Check(SetLayerBuffer(0u, lid0, *bhBot.p, -1) == 0, "T1b: bottom buf ok");
		Check(SetLayerBuffer(0u, lidTop, *bhTop1.p, -1) == 0, "T1b: top buf1 ok");
		/* Frame 1: pure CLIENT commit consumes bhClient1 */
		bool nf = false;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1b: pure CLIENT prepare");
		Check(SetDisplayClientBuffer(0u, *bhClient1.p, -1) == 0, "T1b: set client1");
		int32_t pf = -1;
		Check(Commit(0u, pf) == 0, "T1b: pure CLIENT commit ok");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		/* Frame 2: transition CLIENT -> MIXED WITHOUT updating ClientTarget -> HOLD! */
		Check(SetLayerCompositionType(0u, lid0, V1_0::COMPOSITION_DEVICE) == 0, "T1b: bottom DEVICE");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1b: MIXED prepare needFlushFb=true");
		uint64_t holdsBefore = dijun_vdi_get_stale_mixed_hold_count_for_test(0u);
		uint32_t framesBefore = kms0->frame_commit_count;
		int acq = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
		Check(SetLayerBuffer(0u, lid0, *bhBot.p, acq) == 0, "T1b: attach acquire fence");
		pf = 99;
		Check(Commit(0u, pf) == 0 && pf == -1, "T1b: stale MIXED commit holds last frame");
		Check(dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == holdsBefore + 1u &&
			kms0->frame_commit_count == framesBefore,
			"T1b: staleMixedHoldCount incremented and no DRM commit issued");

		/* Supply fresh ClientTarget -> MIXED commit succeeds */
		Check(SetDisplayClientBuffer(0u, *bhClient2.p, -1) == 0, "T1b: set fresh client2");
		Check(Commit(0u, pf) == 0, "T1b: fresh MIXED commit succeeds");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(kms0->frame_commit_count == framesBefore + 1u, "T1b: DRM commit issued for fresh MIXED");

		/* Steady-state MIXED with unchanged tail layer -> safe reuse allowed */
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1b: steady MIXED prepare");
		framesBefore = kms0->frame_commit_count;
		Check(Commit(0u, pf) == 0 && kms0->frame_commit_count == framesBefore + 1u,
			"T1b: steady-state unchanged MIXED allows ClientTarget reuse");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		/* Tail layer buffer changed without updating ClientTarget -> HOLD (consec 1, 2) -> frame 3 RELEASE! */
		Check(RegRefreshCallback(OnRefresh, nullptr) == 0, "T1b-r2: RegRefreshCallback ok");
		g_refreshCalls.store(0, std::memory_order_release);
		Check(SetLayerBuffer(0u, lidTop, *bhTop2.p, -1) == 0, "T1b: update top layer buf2");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1b: changed-tail MIXED prepare");
		Check(Commit(0u, pf) == 0 && pf == -1 &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 1u,
			"T1b: changed upper CLIENT layer without fresh ClientTarget is held (1/2)");
		framesBefore = kms0->frame_commit_count;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf &&
			Commit(0u, pf) == 0 && pf == -1 &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 2u &&
			kms0->frame_commit_count == framesBefore,
			"T1b-r2: stale MIXED held (2/2)");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf &&
			Commit(0u, pf) == 0 &&
			kms0->frame_commit_count == framesBefore + 1u &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 0u &&
			g_refreshCalls.load(std::memory_order_acquire) >= 1,
			"T1b-r2: frame 3 exceeds hold cap, releases commit, resets count, notifies refresh");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		Check(RegRefreshCallback(nullptr, nullptr) == 0, "T1b-r2: unregister refresh cb");

		/* T1b-r2 (P0-1): VDI downgrade (DEVICE -> CLIENT) yields non-empty compChangeLayers every frame,
		 * yet steady-state MIXED must still reuse ClientTarget instead of stalling!
		 * Use a bottom NV12 video layer so bottomHasVideoTunnelOrSolid=true keeps MIXED active. */
		ScopedBh bhBotYuv(1440, 3200, 1440, 24 /* NV12 */, 0ULL);
		Check(SetLayerBuffer(0u, lid0, *bhBotYuv.p, -1) == 0, "T1b-r2: bottom NV12 video ok");
		Check(SetLayerCompositionType(0u, lidTop, V1_0::COMPOSITION_DEVICE) == 0,
			"T1b-r2: top requested DEVICE");
		std::vector<IRect> multiVis = {{0, 0, 100, 100}, {200, 200, 100, 100}};
		Check(SetLayerVisibleRegion(0u, lidTop, multiVis) == 0,
			"T1b-r2: restrict top visible region to force CLIENT downgrade");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1b-r2: prepare downgraded MIXED");
		std::vector<uint32_t> ccIds;
		std::vector<int32_t> ccTypes;
		Check(GetDisplayCompChange(0u, ccIds, ccTypes) == 0 &&
			ccIds.size() == 1u && ccIds[0] == lidTop &&
			ccTypes[0] == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
			"T1b-r2: compChangeLayers has only downgraded top layer (true MIXED)");
		Check(SetDisplayClientBuffer(0u, *bhClient1.p, -1) == 0 &&
			Commit(0u, pf) == 0, "T1b-r2: fresh commit downgraded MIXED");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
		framesBefore = kms0->frame_commit_count;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf &&
			GetDisplayCompChange(0u, ccIds, ccTypes) == 0 &&
			ccIds.size() == 1u && ccIds[0] == lidTop &&
			Commit(0u, pf) == 0 &&
			kms0->frame_commit_count == framesBefore + 1u &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 0u,
			"T1b-r2: steady downgraded MIXED reuses ClientTarget despite non-empty compChangeLayers");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);

		/* T1b-r2 (P2-5): srcRect, transform, solidColor, colorSpace, visible each invalidate reuse */
		auto assertTailChangeHolds = [&](const char *label) {
			Check(PrepareDisplayLayers(0u, nf) == 0 && nf, label);
			uint32_t fb = kms0->frame_commit_count;
			int32_t cpf = 99;
			Check(Commit(0u, cpf) == 0 && cpf == -1 &&
				kms0->frame_commit_count == fb &&
				dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 1u,
				label);
			if (cpf >= 0) { close(cpf); DrainReleaseFences(0u); }
			Check(SetDisplayClientBuffer(0u, *bhClient2.p, -1) == 0 &&
				Commit(0u, cpf) == 0, label);
			if (cpf >= 0) close(cpf);
			DrainReleaseFences(0u);
		};
		Check(SetLayerCrop(0u, lidTop, {0, 0, 720, 1600}) == 0, "T1b-r2: change srcRect");
		assertTailChangeHolds("T1b-r2: srcRect change invalidates safeSteadyReuse");
		Check(SetLayerTransformMode(0u, lidTop, static_cast<TransformType>(2)) == 0,
			"T1b-r2: change transform");
		assertTailChangeHolds("T1b-r2: transform change invalidates safeSteadyReuse");
		Check(SetLayerColor(0u, lidTop, LayerColor{1, 2, 3, 255}) == 0, "T1b-r2: change solidColor");
		assertTailChangeHolds("T1b-r2: solidColor change invalidates safeSteadyReuse");
		std::vector<int8_t> csVal = {2};
		Check(SetLayerPerFrameParameter(0u, lidTop, "ColorSpace", csVal) == 0,
			"T1b-r2: change colorSpace");
		assertTailChangeHolds("T1b-r2: colorSpace change invalidates safeSteadyReuse");
		Check(dijun_vdi_set_layer_visible_for_test(0u, lidTop, 0) == 0, "T1b-r2: change visible");
		assertTailChangeHolds("T1b-r2: visible change invalidates safeSteadyReuse");
		Check(dijun_vdi_set_layer_visible_for_test(0u, lidTop, 1) == 0, "T1b-r2: restore visible");

		/* T1b-r2 (P0-1): wake_bl_gate_armed + ON never holds first frame and flushes wake backlight */
		Check(SetLayerCrop(0u, lidTop, {0, 0, 1440, 3200}) == 0, "T1b-r2: restore crop");
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf, "T1b-r2: prepare before wake gate");
		Check(Commit(0u, pf) == 0 && pf == -1 &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 1u,
			"T1b-r2: hold before power cycle");
		Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 0u,
			"T1b-r2: power OFF resets staleMixedHoldCount to 0");
		Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
			dijun_vdi_get_stale_mixed_hold_count_for_test(0u) == 0u,
			"T1b-r2: power ON keeps staleMixedHoldCount 0");
		kms0->wake_bl_gate_armed = 1u;
		kms0->wake_bl_gate_commits_left = 1u;
		kms0->wake_bl_gate_deadline_ms = 60000ULL;
		kms0->pending_backlight_restore = 1;
		kms0->cur_backlight_known = 1;
		kms0->cur_backlight_level = 128u;
		int blBefore = g_mock.mock_backlight_nonzero_writes;
		framesBefore = kms0->frame_commit_count;
		Check(PrepareDisplayLayers(0u, nf) == 0 && nf &&
			Commit(0u, pf) == 0 &&
			kms0->frame_commit_count == framesBefore + 1u &&
			kms0->wake_bl_gate_armed == 0u &&
			g_mock.mock_backlight_nonzero_writes > blBefore,
			"T1b-r2: wake_bl_gate_armed + ON never holds first frame and flushes backlight");
		if (pf >= 0) close(pf);
		DrainReleaseFences(0u);
	}
	Check(DestroyLayer(0u, lidTop) == 0 && DestroyLayer(0u, lid0) == 0, "T1b: cleanup layers");
	Check(ClearDisplayClientBuffer(0u) == 0, "T1b: clear client");
	Check(g_mock.hilog_mirror_calls >= 1u &&
		g_mock.hilog_mirror_slot_calls[DIJUN_HILOG_SLOT_COMP_MODE] >= 1u,
		"T1e: HiLogPrint mirror recorded comp-mode transitions");

	/* ---- T2 (P1-1): 5-state AOD decision with omitted enable= ---- */
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"version=r4p9_hw_aod_ondemand_v2\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	g_mock.mock_aod_svc_active = 1;
	g_mock.mock_aod_enable_param_present = 0;
	mock_set_native_aod_disable(0);
	/* State 1 (OOBE / idle / just-turned-off): aod_service PID alive alone stays true OFF */
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
		g_mock.last_dsi_power_mode == DPU_POWER_MODE_OFF,
		"T2-s1: omitted enable= + aod_service_active=1 alone stays true OFF");
	Check(g_mock.hilog_mirror_slot_calls[DIJUN_HILOG_SLOT_POWER] >= 1u,
		"T2a: power HiLog mirror recorded");

	/* State 2 (tap-to-show): TAP_WAKE enters DOZE_SUSPEND when aod_service active, blocked when 0 */
	{
		dijun_aod_ipc_msg tap{};
		tap.magic = DIJUN_AOD_IPC_MAGIC;
		tap.version = DIJUN_AOD_IPC_VERSION;
		tap.cmd = DIJUN_AOD_CMD_TAP_WAKE;
		tap.dwell_ms = 5000u;
		g_mock.mock_aod_svc_active = 0;
		Check(dijun_vdi_aod_apply_ipc(kms0, &tap) == 0 &&
			kms0->power_mode == DPU_POWER_MODE_OFF,
			"T2-s2: TAP_WAKE blocked when aod_service_active=0");
		g_mock.mock_aod_svc_active = 1;
		Check(dijun_vdi_aod_apply_ipc(kms0, &tap) == 0 &&
			(kms0->power_mode == DPU_POWER_MODE_DOZE ||
			 kms0->power_mode == DPU_POWER_MODE_DOZE_SUSPEND),
			"T2-s2: TAP_WAKE enters 1Hz GRAM AOD with omitted enable=");
		Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T2-s2: wake ON");
	}

	/* State 3 (explicit off): enable=0 / force_off=1 / persist=0/false force true OFF */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nforce_off=0\n");
	kms0->native_aod_frame_active = 1u;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
		g_mock.last_dsi_power_mode == DPU_POWER_MODE_OFF,
		"T2-s3: explicit enable=0 forces true OFF even with native_aod_frame_active");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T2-s3: wake ON");
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"force_off=1\nmax_dwell_ms=180000\n");
	Check(dijun_vdi_aod_is_enabled(kms0) == 0, "T2-s3: explicit force_off=1 forces OFF");

	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"force_off=0\nmax_dwell_ms=180000\n");
	g_mock.mock_aod_enable_param_present = 1;
	std::snprintf(g_mock.mock_aod_enable_param_val, sizeof(g_mock.mock_aod_enable_param_val), "0");
	Check(dijun_vdi_aod_is_enabled(kms0) == 0,
		"T2-s3: persist.dijun.aod.enable=0 (rc=1) blocks native AOD");
	std::snprintf(g_mock.mock_aod_enable_param_val, sizeof(g_mock.mock_aod_enable_param_val), "false");
	Check(dijun_vdi_aod_is_enabled(kms0) == 0,
		"T2-s3: persist.dijun.aod.enable=false (rc=5) blocks native AOD");

	/* State 4 (native_aod.disable sentinel): blocks native frame, explicit param, and tap */
	std::snprintf(g_mock.mock_aod_enable_param_val, sizeof(g_mock.mock_aod_enable_param_val), "1");
	mock_set_native_aod_disable(1);
	Check(dijun_vdi_aod_is_enabled(kms0) == 0,
		"T2-s4: native_aod.disable blocks native_aod_frame_active + persist=1");
	kms0->native_aod_frame_active = 0u;
	Check(dijun_vdi_aod_is_enabled(kms0) == 0,
		"T2-s4: native_aod.disable blocks persist.dijun.aod.enable=1");
	mock_set_native_aod_disable(0);

	/* State 5 (valid native frame or explicit persist.dijun.aod.enable=1): enables AOD */
	g_mock.mock_aod_svc_active = 0;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
		(g_mock.last_dsi_power_mode == DPU_POWER_MODE_DOZE ||
		 g_mock.last_dsi_power_mode == DPU_POWER_MODE_DOZE_SUSPEND),
		"T2-s5: explicit persist.dijun.aod.enable=1 enables DOZE");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T2-s5: wake ON");
	g_mock.mock_aod_enable_param_present = 0;
	kms0->native_aod_frame_active = 1u;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
		(g_mock.last_dsi_power_mode == DPU_POWER_MODE_DOZE ||
		 g_mock.last_dsi_power_mode == DPU_POWER_MODE_DOZE_SUSPEND),
		"T2-s5: native_aod_frame_active=1 enables DOZE with omitted enable=");
	kms0->native_aod_frame_active = 0u;
	g_mock.mock_aod_enable_param_present = 0;
	g_mock.mock_aod_conf_present = 0;
	g_mock.mock_aod_svc_active = 0;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T2: back to ON");

	/* ---- T3: Color effect state + IPC + 3-layer compose + HDR bypass + suspend retain ---- */
	int rxFd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int txFd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
	socklen_t addrLen = static_cast<socklen_t>(
		offsetof(sockaddr_un, sun_path) + std::strlen(addr.sun_path) + 1u);
	Check(rxFd >= 0 && txFd >= 0 &&
		bind(rxFd, reinterpret_cast<sockaddr *>(&addr), addrLen) == 0,
		"T3a: IPC socket pair bound");

	const int32_t warmMat[9] = {
		4096, 0, 0,
		0, 3584, 0,
		0, 0, 3072
	};
	auto st1 = MakeValidState(1u, DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_XCC, 0, 0x2d, warmMat);
	Check(WriteColorStateFile(colorPath, &st1, sizeof(st1)), "T3a: write valid state file");

	dijun_aod_ipc_msg msg{};
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = DIJUN_AOD_CMD_COLOR_UPDATE;
	msg.shift_step = 1u;
	Check(sendto(txFd, &msg, sizeof(msg), MSG_DONTWAIT,
		reinterpret_cast<sockaddr *>(&addr), addrLen) == static_cast<ssize_t>(sizeof(msg)),
		"T3a: send CMD_COLOR_UPDATE");
	dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);

	int act = 0, byp = 0;
	uint32_t seq = 0u;
	int32_t cm = 0, xm = 0, gotM[9] = {};
	Check(dijun_vdi_get_color_effect_state_for_test(0u, &act, &byp, &seq, &cm, &xm, gotM) == 0 &&
		act == 1 && byp == 0 && seq == 1u && gotM[4] == 3584 &&
		g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
		g_mock.last_matrix_blob_data.matrix[4] == 3584,
		"T3a: CMD_COLOR_UPDATE reloaded and applied to MUL_MATRIX");

	/* T3a: Orthogonal 3-layer composition: transform * effect * gamut */
	Check(dijun_vdi_set_color_gamut(kms0, 4 /* SRGB */) == 0, "T3a: set SRGB gamut");
	/* SRGB row 1 is [136, 3960, 0]; warmMat scales G by 3584/4096 = 0.875 -> 3960*0.875 = 3465 */
	Check(g_mock.last_matrix_blob_data.matrix[4] == 3465,
		"T3a: effect * gamut composed accurately (3465)");

	const float xform[9] = {
		1.0f, 0.0f, 0.0f,
		0.0f, 0.5f, 0.0f,
		0.0f, 0.0f, 1.0f
	};
	Check(dijun_vdi_set_color_transform(kms0, xform, 9u) == 0, "T3a: set transform");
	/* 0.5 * 3465 = 1732.5 -> 1733 */
	Check(g_mock.last_matrix_blob_data.matrix[4] >= 1732 &&
		g_mock.last_matrix_blob_data.matrix[4] <= 1733,
		"T3a: transform * effect * gamut 3-layer composed accurately");
	Check(dijun_vdi_set_color_transform(kms0, nullptr, 0u) == 0, "T3a: clear transform");
	Check(dijun_vdi_set_color_gamut(kms0, 6 /* DISPLAY_P3 */) == 0, "T3a: restore P3 gamut");

	/* T3a-r2: Non-diagonal matrix multiplication order (transform * effect != effect * transform) */
	{
		const int32_t vividM[9] = {
			4580, -439, -45,
			-131, 4272, -45,
			-131, -439, 4666
		};
		auto stVivid = MakeValidState(99u, DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_GMP, 2, 0, vividM);
		struct dijun_dpu_post_matrix_3x4_cfg ecfg{};
		std::memcpy(ecfg.matrix, stVivid.matrix, sizeof(vividM));
		Check(dijun_vdi_set_color_effect_matrix(kms0, &ecfg, 1, 1u, 2, 0, stVivid.flags) == 0,
			"T3a-r2: set non-diagonal vivid effect");
		const float shearT[9] = {
			1.0f, 0.25f, 0.0f,
			0.0f, 1.0f,  0.0f,
			0.0f, 0.0f,  1.0f
		};
		Check(dijun_vdi_set_color_transform(kms0, shearT, 9u) == 0 &&
			g_mock.last_matrix_blob_data.matrix[0] == 4547 &&
			g_mock.last_matrix_blob_data.matrix[1] == 629 &&
			g_mock.last_matrix_blob_data.matrix[3] == -131,
			"T3a-r2: non-diagonal transform * effect order verified (629 != 706)");
		Check(dijun_vdi_set_color_transform(kms0, nullptr, 0u) == 0, "T3a-r2: clear shearT");
		struct dijun_dpu_post_matrix_3x4_cfg wcfg{};
		std::memcpy(wcfg.matrix, warmMat, sizeof(warmMat));
		Check(dijun_vdi_set_color_effect_matrix(kms0, &wcfg, 1, 1u, 0, 0x2d,
			DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_XCC) == 0,
			"T3a-r2: restore warmMat effect");
	}

	/* T3b: HDR bypass & restore */
	Check(dijun_vdi_set_color_gamut(kms0, 8 /* BT2100_PQ */) == 0, "T3b: enter BT2100_PQ");
	Check(dijun_vdi_get_color_effect_state_for_test(0u, &act, &byp, nullptr, nullptr, nullptr, nullptr) == 0 &&
		act == 1 && byp == 1,
		"T3b: HDR gamut bypasses effect matrix while retaining config");
	Check(dijun_vdi_set_color_gamut(kms0, 6 /* DISPLAY_P3 */) == 0, "T3b: exit BT2100_PQ");
	Check(dijun_vdi_get_color_effect_state_for_test(0u, &act, &byp, nullptr, nullptr, nullptr, nullptr) == 0 &&
		act == 1 && byp == 0 && g_mock.last_matrix_blob_data.matrix[4] == 3584,
		"T3b: exiting HDR gamut restores effect matrix");

	struct dijun_vdi_hdr_meta_input hdrIn{};
	hdrIn.peak_nit = 1200u;
	Check(dijun_vdi_set_hdr_metadata(kms0, &hdrIn) == 0, "T3b: set HDR metadata");
	Check(kms0->effect_hdr_bypassed == 1 && g_mock.last_dsi_commit.mul_matrix_enable == 0u,
		"T3b: HDR metadata bypasses effect to identity");
	dijun_vdi_clear_hdr_metadata(kms0);
	Check(kms0->effect_hdr_bypassed == 0 && g_mock.last_matrix_blob_data.matrix[4] == 3584,
		"T3b: clearing HDR metadata restores effect");

	/* T3b-r2 (P2-1): DMTA HDR dynamic flag & peak_hdr_hw_enabled immediately bypass effect */
	{
		std::string dmtaPath = workDir + "/dmta_hdr.bin";
		int dfd = open(dmtaPath.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		Check(dfd >= 0, "T3b-r2: create dmta file");
		if (dfd >= 0) {
			std::vector<uint8_t> page(8192u, 0u);
			uint32_t *u32 = reinterpret_cast<uint32_t *>(page.data() + 4096u);
			u32[0] = 0x444D5441u; /* 'DMTA' */
			u32[1] = 4u;          /* version 4 */
			u32[3] = 2u;          /* even seq */
			u32[8 + 0] = 5u;      /* kDmtaKeyHdrDynamic */
			u32[8 + 1] = (4u << 16) | 0u; /* off=0, len=4 */
			u32[8 + 2] = 1u;      /* valid flag */
			page[4096u + 32u + 32u * 12u] = 1u;
			Check(write(dfd, page.data(), page.size()) == static_cast<ssize_t>(page.size()),
				"T3b-r2: write dmta file");
			uint32_t dlid = 0u;
			LayerInfo dli{};
			dli.width = 64;
			dli.height = 64;
			dli.type = V1_0::LAYER_TYPE_GRAPHIC;
			dli.pixFormat = V1_0::PIXEL_FMT_YCBCR_420_SP;
			Check(CreateLayer(0u, dli, dlid) == 0, "T3b-r2: create video layer");
			BufferHandle *dbh = static_cast<BufferHandle *>(std::calloc(1u, sizeof(BufferHandle)));
			dbh->fd = dfd;
			dbh->width = 64;
			dbh->height = 64;
			dbh->stride = 64;
			dbh->format = 24;
			dbh->size = 8192;
			Check(SetLayerBuffer(0u, dlid, *dbh, -1) == 0 &&
				kms0->hdr_vivid_active == 1 && kms0->effect_hdr_bypassed == 1 &&
				g_mock.last_dsi_commit.mul_matrix_enable == 0u,
				"T3b-r2: DMTA hdr_vivid_active immediately bypasses effect matrix");
			std::free(dbh);
			Check(DestroyLayer(0u, dlid) == 0, "T3b-r2: destroy video layer");
			close(dfd);
			(void)unlink(dmtaPath.c_str());
			kms0->hdr_vivid_active = 0;
			Check(dijun_vdi_refresh_color_postpq(kms0) == 0 &&
				kms0->effect_hdr_bypassed == 0 &&
				g_mock.last_matrix_blob_data.matrix[4] == 3584,
				"T3b-r2: clearing hdr_vivid_active + refresh restores effect");
		}
		mock_advance_now_ms(500);
		kms0->wake_bl_gate_armed = 0u;
		kms0->peak_hdr_mode = 1u;
		dijun_vdi_set_mi_disp_hdr_feat_optin(kms0, 1);
		Check(dijun_vdi_backlight_set_for_vdi(kms0, 40000u) == 0 &&
			kms0->peak_hdr_hw_enabled == 1 && kms0->effect_hdr_bypassed == 1 &&
			g_mock.last_dsi_commit.mul_matrix_enable == 0u,
			"T3b-r2: sync_mi_disp_peak_hdr 0->1 immediately bypasses effect");
		dijun_vdi_set_mi_disp_hdr_feat_optin(kms0, 0);
		kms0->peak_hdr_mode = 0u;
		Check(kms0->peak_hdr_hw_enabled == 0 && kms0->effect_hdr_bypassed == 0 &&
			g_mock.last_matrix_blob_data.matrix[4] == 3584,
			"T3b-r2: sync_mi_disp_peak_hdr 1->0 immediately restores effect");
	}

	/* T3c: Suspend/resume retains effect matrix */
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T3c: OFF");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T3c: ON");
	Check(kms0->effect_matrix_active == 1 && kms0->matrix_blob != 0u &&
		kms0->color_transform_en == 1,
		"T3c: power cycle preserves effect matrix & blob");

	/* T3c: External display isolated */
	struct dijun_vdi extVdi{};
	extVdi.is_external = 1;
	Check(dijun_vdi_reload_color_effect_state(&extVdi) == 0 && extVdi.effect_matrix_active == 0,
		"T3c: external display ignores color effect state");

	/* T3d: Corrupt CRC32, bad magic, truncated & all-zero rejected preserving prior state */
	auto badCrc = st1;
	badCrc.crc32 ^= 0x1u;
	Check(WriteColorStateFile(colorPath, &badCrc, sizeof(badCrc)) &&
		dijun_vdi_reload_color_effect_for_test(0u) == -EBADMSG &&
		kms0->effect_state_seq == 1u,
		"T3d: bad CRC32 rejected preserving seq=1");
	auto badMagic = st1;
	badMagic.magic = 0xDEADBEEFu;
	badMagic.crc32 = dijun_color_state_crc32(&badMagic);
	Check(WriteColorStateFile(colorPath, &badMagic, sizeof(badMagic)) &&
		dijun_vdi_reload_color_effect_for_test(0u) == -EBADMSG,
		"T3d: bad magic rejected");
	Check(WriteColorStateFile(colorPath, &st1, 16u) &&
		dijun_vdi_reload_color_effect_for_test(0u) == -EBADMSG,
		"T3d: truncated file rejected");
	const int32_t zeroM[9] = {};
	auto zeroSt = MakeValidState(2u, DIJUN_COLOR_FLAG_ACTIVE, 0, 0x2d, zeroM);
	Check(WriteColorStateFile(colorPath, &zeroSt, sizeof(zeroSt)) &&
		dijun_vdi_reload_color_effect_for_test(0u) == -EBADMSG &&
		kms0->effect_state_seq == 1u,
		"T3d: all-zero anti-blackout rejected preserving seq=1");
	const int32_t diag1M[9] = {1, 0, 0, 0, 0, 0, 0, 0, 0};
	auto bypassSt = MakeValidState(3u, DIJUN_COLOR_FLAG_ACTIVE, 0, 0x2d, diag1M);
	bypassSt.offset[0] = 4095;
	bypassSt.offset[1] = 4095;
	bypassSt.offset[2] = 4095;
	bypassSt.crc32 = dijun_color_state_crc32(&bypassSt);
	Check(WriteColorStateFile(colorPath, &bypassSt, sizeof(bypassSt)) &&
		dijun_vdi_reload_color_effect_for_test(0u) == -EBADMSG &&
		kms0->effect_state_seq == 1u,
		"T3d-r2: offset-bypass state file rejected preserving seq=1");

	/* T3e: Concurrent TSan stress */
	std::atomic<bool> stop{false};
	std::thread tWriter([&]() {
		for (uint32_t s = 2u; s <= 40u; s++) {
			int32_t g = 3072 + static_cast<int32_t>((s * 23u) % 1024u);
			int32_t m[9] = {4096, 0, 0, 0, g, 0, 0, 0, 3200};
			auto st = MakeValidState(s, DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_XCC, 0, 0x2d, m);
			(void)WriteColorStateFile(colorPath, &st, sizeof(st));
			dijun_aod_ipc_msg im{};
			im.magic = DIJUN_AOD_IPC_MAGIC;
			im.version = DIJUN_AOD_IPC_VERSION;
			im.cmd = DIJUN_AOD_CMD_COLOR_UPDATE;
			im.shift_step = s;
			(void)sendto(txFd, &im, sizeof(im), MSG_DONTWAIT,
				reinterpret_cast<sockaddr *>(&addr), addrLen);
		}
		stop.store(true, std::memory_order_release);
	});
	std::thread tReader([&]() {
		while (!stop.load(std::memory_order_acquire)) {
			dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);
			int a = 0;
			(void)dijun_vdi_get_color_effect_state_for_test(0u, &a, nullptr, nullptr, nullptr, nullptr, nullptr);
		}
		dijun_vdi_drain_aod_ipc_fd_for_test(rxFd);
	});
	tWriter.join();
	tReader.join();
	Check(dijun_vdi_get_color_effect_state_for_test(0u, &act, &byp, &seq, nullptr, nullptr, nullptr) == 0 &&
		act == 1 && seq >= 2u,
		"T3e: concurrent writer/reader IPC reload clean");

	close(rxFd);
	close(txFd);
	(void)unlink(colorPath.c_str());
	(void)unlink((colorPath + ".tmp").c_str());
	(void)unlink(sockPath.c_str());
	(void)rmdir(workDir.c_str());

	int fdAfter = CountOpenFds();
	Check(fdAfter == fdBase, "T3e: fd_delta == 0");

	std::printf("R8_R7_DISP_OOBE_AOD_COLOR pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
