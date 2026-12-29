/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p2_1a_dpu_hw_offload_display.cpp - Comprehensive 3-mode regression suite
 * (Normal + ASan+UBSan+LSan + TSan) for Wave5-2 P2-1A:
 *   T1. Xiaomi mi_disp 5 setters production call chain (DC/DC_BL/GIR/DBI_EN/DBI_RAW),
 *       idempotent dedup, bounds check, re-entrancy guard, error degradation & offload conf.
 *   T2. True Tone ambient CCT extreme lux/NaN/Inf/invalid sensor tolerance & smooth convergence.
 *   T3. DP-1 EDID CEA-861 colorimetry/mode/gamut selection, rapid hotplug disconnect cleanup
 *       (0 dangling handles, 0 FD leaks, close(card0)==0) & mid-init failure cleanup.
 *   T4. 4-way RCH_V ({1,3,7,8}) video layer direct scanout priority (NV12/NV21/4K P010/AFBC 10-bit),
 *       DynHdr RCH_V_0 preservation, Mixed Composition hits, overflow/stride/crop/rot/mixed-axis fallback.
 *   T5. DPU WB0/WB1 zero-GPU writeback: routing rule, reversible switch, owned WB0 FD dup/re-arm,
 *       WB1 failure cleanup (prebuilt FB preserved, 0 FD/fence/FB/blob leaks), color consistency.
 *   T6. ADE/VEU 2D offload: 3 devices (all O_CLOEXEC), 7 SPEC-02 ioctls, HARD 127U vs 128U (-EINVAL)
 *       rejection, AFBC 16x16/32x8 split, scaling/sec/DDR floor, missing-node fallback, trylock -EBUSY.
 *   T7. 100ms DPU hardware histogram 4x385 LUT SDR2HDR (overflow/zero-div/anti-flicker 50/30/20),
 *       PostPQ USR_GAMMA atomic commit, 12-state Adaptive HDR & read-only CB1 2.4 linkage (incl. dlopen).
 *   T8. Multi-threaded TSan concurrency & malformed input stress across all 5 modules.
 */
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_cb1_bridge.h"
#include "dijun_drm.h"
#include "dijun_hist_sdr2hdr.h"
#include "dijun_mi_disp_ctrl.h"
#include "dijun_sys.h"
#include "dijun_veu_offload.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"
#include "uapi/dijun_gcb_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_notify_hpd_event_for_test(void);
extern "C" void dijun_vdi_set_max_hw_planes_override_for_test(int val);
extern "C" int32_t dijun_vdi_entry_arm_wb0_clone(const BufferHandle &buffer, int32_t *outWbFence);
extern "C" void dijun_vdi_set_veu_sys_ops_for_test(uint32_t devId,
	const struct dijun_veu_sys_ops *ops);
extern "C" void dijun_vdi_get_p2_1a_stats_for_test(uint32_t devId,
	uint32_t *outVeuHits, uint32_t *outVeuFallbacks,
	uint32_t *outHistEvents, uint32_t *outGammaCreates,
	int *outAdaptiveLutId, uint32_t *outCmv4Calls);

namespace {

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

int CountOpenFds(void)
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	int dfd = dirfd(dir);
	int count = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(dir)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		count++;
	}
	closedir(dir);
	return count;
}

struct ScopedBh {
	BufferHandle *p;
	ScopedBh(int32_t fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod)
	{
		size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1, bytes));
		p->fd = fd;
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
	~ScopedBh() { std::free(p); }
};

std::mutex g_hpMu;
std::vector<std::pair<uint32_t, bool>> g_hpEvents;

void OnHotplug(uint32_t devId, bool connected, void *data)
{
	(void)data;
	std::lock_guard<std::mutex> lk(g_hpMu);
	g_hpEvents.push_back({devId, connected});
}

void WaitHotplugLen(size_t want)
{
	for (int i = 0; i < 80; i++) {
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			if (g_hpEvents.size() >= want)
				return;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
}

uint32_t SetupVideoOrUiLayer(uint32_t devId, int32_t w, int32_t h,
	int32_t dstX, int32_t dstY, int32_t dstW, int32_t dstH,
	int32_t fmt, uint64_t mod, uint32_t zpos,
	V1_0::TransformType rot = V1_0::ROTATE_NONE,
	V1_0::CompositionType reqComp = V1_0::COMPOSITION_DEVICE,
	int32_t strideOverride = 0)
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
	(void)SetLayerRegion(devId, lid, dst);
	(void)SetLayerCrop(devId, lid, src);
	(void)SetLayerZorder(devId, lid, zpos);
	LayerAlpha alpha{true, false, 255, 255, 0};
	(void)SetLayerAlpha(devId, lid, alpha);
	(void)SetLayerTransformMode(devId, lid, rot);
	(void)SetLayerCompositionType(devId, lid, reqComp);
	(void)SetLayerBlendType(devId, lid, V1_0::BLEND_SRCOVER);
	int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int32_t stride = strideOverride != 0 ? strideOverride :
		((fmt == 35) ? (w * 2) : ((fmt == 24 || fmt == 25) ? w : (w * 4)));
	ScopedBh bh(fd, w, h, stride, fmt, mod);
	(void)SetLayerBuffer(devId, lid, *bh.p, -1);
	(void)close(fd);
	return lid;
}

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

/* ---------- Strict Kernel-Faithful Mock for ADE/VEU 3 chrdevs + 7 SPEC-02 ioctls ---------- */
struct MockVeuNodeSlot {
	int64_t  node_id = 0;
	uint32_t pool_offset = 0;
	uint32_t max_items = 0;
	int      active = 0;
	int      synced = 0;
};

struct MockVeuState {
	std::mutex mu;
	int fail_open_missing = 0;
	int fail_present_errno = 0;
	int open_calls = 0;
	int close_calls = 0;
	int live_fds = 0;
	int all_cloexec = 1;
	int mmap_calls = 0;
	int munmap_calls = 0;
	int live_mmaps = 0;
	int ioctl_info_get = 0;
	int ioctl_node_create = 0;
	int ioctl_node_sync = 0;
	int ioctl_node_destroy = 0;
	int ioctl_iommu_get = 0;
	int ioctl_map_buf = 0;
	int ioctl_unmap_buf = 0;
	int ioctl_set_perf = 0;
	int ioctl_present = 0;
	int live_nodes = 0;
	int live_iommu_maps = 0;
	int64_t next_node_id = 100;
	uint32_t next_slot = 0;
	int header_corrupted = 0;
	int sync_abi_errors = 0;
	int valid_sync_items = 0;
	int cfg_rdy_append_ok = 0;
	int present_contract_rejects = 0;
	uint32_t last_present_nodes = 0;
	uint32_t last_present_stripes = 0;
	uint64_t last_present_ddr_bw = 0;
	uint8_t last_present_is_sec = 0;
	uint32_t last_perf_level = 0;
	int wb_fd_val = 7001;
	int cmdlist_fd_val = 7002;
	int iommu_fd_val = 7003;
	MockVeuNodeSlot slots[16];
	uint8_t fake_pool[65536];
};

int mock_veu_open(const char *path, int flags, void *user)
{
	auto *ms = static_cast<MockVeuState *>(user);
	std::lock_guard<std::mutex> lk(ms->mu);
	ms->open_calls++;
	if ((flags & O_CLOEXEC) == 0)
		ms->all_cloexec = 0;
	if (ms->fail_open_missing) {
		errno = ENOENT;
		return -1;
	}
	ms->live_fds++;
	if (std::strcmp(path, DIJUN_VEU_DEV_GCB_WB) == 0)
		return ms->wb_fd_val;
	if (std::strcmp(path, DIJUN_VEU_DEV_CMDLIST) == 0)
		return ms->cmdlist_fd_val;
	if (std::strcmp(path, DIJUN_VEU_DEV_DPU_IOMMU) == 0)
		return ms->iommu_fd_val;
	ms->live_fds--;
	errno = ENOENT;
	return -1;
}

int mock_veu_close(int fd, void *user)
{
	auto *ms = static_cast<MockVeuState *>(user);
	std::lock_guard<std::mutex> lk(ms->mu);
	(void)fd;
	ms->close_calls++;
	if (ms->live_fds > 0)
		ms->live_fds--;
	return 0;
}

void *mock_veu_mmap(void *addr, size_t len, int prot, int flags, int fd, long off, void *user)
{
	auto *ms = static_cast<MockVeuState *>(user);
	std::lock_guard<std::mutex> lk(ms->mu);
	(void)addr; (void)prot; (void)flags; (void)fd; (void)off;
	if (len > sizeof(ms->fake_pool)) {
		errno = ENOMEM;
		return reinterpret_cast<void *>(-1);
	}
	ms->mmap_calls++;
	ms->live_mmaps++;
	return ms->fake_pool;
}

int mock_veu_munmap(void *addr, size_t len, void *user)
{
	auto *ms = static_cast<MockVeuState *>(user);
	std::lock_guard<std::mutex> lk(ms->mu);
	(void)addr; (void)len;
	ms->munmap_calls++;
	if (ms->live_mmaps > 0)
		ms->live_mmaps--;
	return 0;
}

int mock_veu_ioctl(int fd, unsigned long req, void *arg, void *user)
{
	auto *ms = static_cast<MockVeuState *>(user);
	std::lock_guard<std::mutex> lk(ms->mu);
	(void)fd;
	if (req == DIJUN_CMDLIST_IOCTL_INFO_GET) {
		auto *ci = static_cast<struct dijun_cmdlist_info_arg *>(arg);
		ms->ioctl_info_get++;
		if (ci->in.type == DIJUN_CMDLIST_TYPE_DPU) {
			ci->out.channel_count = 10u;
			ci->out.start_ch = DIJUN_CMDLIST_DPU_USER_START_CH;
		} else {
			ci->out.channel_count = 2u;
			ci->out.start_ch = DIJUN_CMDLIST_VEU_USER_START_CH;
		}
		ci->out.pool_size = static_cast<uint32_t>(sizeof(ms->fake_pool));
		return 0;
	}
	if (req == DIJUN_CMDLIST_IOCTL_NODE_CREATE) {
		auto *nc = static_cast<struct dijun_cmdlist_node_create_arg *>(arg);
		uint32_t slot = ms->next_slot % 16u;
		uint32_t off = slot * DIJUN_CMDLIST_MINI_NODE_SIZE;
		ms->next_slot++;
		ms->ioctl_node_create++;
		ms->live_nodes++;
		nc->out.node_id = ms->next_node_id++;
		nc->out.mem_pool_offset = off;
		nc->out.max_items = DIJUN_CMDLIST_MINI_NODE_MAX_ITEMS;
		/* Seed 16B struct cmdlist_header sentinel (0xCC): userspace MUST NOT overwrite it */
		std::memset(ms->fake_pool + off, 0xCC, DIJUN_CMDLIST_HEADER_SIZE);
		std::memset(ms->fake_pool + off + DIJUN_CMDLIST_HEADER_SIZE, 0,
			DIJUN_CMDLIST_MINI_NODE_SIZE - DIJUN_CMDLIST_HEADER_SIZE);
		ms->slots[slot].node_id = nc->out.node_id;
		ms->slots[slot].pool_offset = off;
		ms->slots[slot].max_items = nc->out.max_items;
		ms->slots[slot].active = 1;
		ms->slots[slot].synced = 0;
		return 0;
	}
	if (req == DIJUN_CMDLIST_IOCTL_NODE_SYNC) {
		auto *ns = static_cast<struct dijun_cmdlist_node_sync_arg *>(arg);
		ms->ioctl_node_sync++;
		MockVeuNodeSlot *found = nullptr;
		for (auto &s : ms->slots) {
			if (s.active && s.node_id == ns->in.node_id) {
				found = &s;
				break;
			}
		}
		if (found == nullptr) {
			ms->sync_abi_errors++;
			errno = ENOENT;
			return -1;
		}
		/* 1. Verify 16B struct cmdlist_header at pool_offset+0 is 100% untouched */
		for (uint32_t b = 0u; b < DIJUN_CMDLIST_HEADER_SIZE; b++) {
			if (ms->fake_pool[found->pool_offset + b] != 0xCCu) {
				ms->header_corrupted++;
				errno = EFAULT;
				return -1;
			}
		}
		/* 2. Verify 0-based current_index & non-zero last_cfg_info (dpu_cmdlist.c:970-1056) */
		if (ns->in.current_index >= found->max_items || ns->in.last_cfg_info == 0u) {
			ms->sync_abi_errors++;
			errno = EINVAL;
			return -1;
		}
		const auto *items = reinterpret_cast<const struct dijun_cmdlist_item *>(
			ms->fake_pool + found->pool_offset + DIJUN_CMDLIST_HEADER_SIZE);
		for (uint32_t idx = 0u; idx <= ns->in.current_index; idx++) {
			const uint32_t ci = items[idx].cfg_info;
			const uint32_t cfg_addr = ci & DIJUN_CMDLIST_CFG_ADDR_MASK;
			const uint32_t cfg_strobe = (ci >> DIJUN_CMDLIST_CFG_STROBE_SHIFT) &
				DIJUN_CMDLIST_CFG_STROBE_MASK;
			const uint32_t last_row = (ci >> 31u) & 1u;
			if (cfg_addr == 0u || cfg_strobe != 0x00Fu || last_row != 0u) {
				ms->sync_abi_errors++;
				errno = EINVAL;
				return -1;
			}
			ms->valid_sync_items++;
		}
		if (items[ns->in.current_index].cfg_info != ns->in.last_cfg_info) {
			ms->sync_abi_errors++;
			errno = EINVAL;
			return -1;
		}
		/* 3. Simulate kernel veu_wb.c appending cfg_rdy at items[current_index + 1] */
		auto *mut_items = reinterpret_cast<struct dijun_cmdlist_item *>(
			ms->fake_pool + found->pool_offset + DIJUN_CMDLIST_HEADER_SIZE);
		const uint32_t saved_last_cfg = mut_items[ns->in.current_index].cfg_info;
		const uint32_t saved_last_d0 = mut_items[ns->in.current_index].data0;
		const uint32_t next_idx = ns->in.current_index + 1u;
		mut_items[next_idx].cfg_info = DIJUN_CMDLIST_PACK_CFG_INFO(0x0004u, 0x00Fu, 1u);
		mut_items[next_idx].data0 = 1u;
		if (mut_items[ns->in.current_index].cfg_info == saved_last_cfg &&
		    mut_items[ns->in.current_index].data0 == saved_last_d0)
			ms->cfg_rdy_append_ok++;
		found->synced = 1;
		ns->out.mem_pool_offset = found->pool_offset;
		ns->out.max_items = found->max_items;
		return 0;
	}
	if (req == DIJUN_CMDLIST_IOCTL_NODE_DESTROY) {
		auto *nd = static_cast<struct dijun_cmdlist_node_id_arg *>(arg);
		ms->ioctl_node_destroy++;
		for (auto &s : ms->slots) {
			if (s.active && s.node_id == nd->node_id) {
				s.active = 0;
				break;
			}
		}
		if (ms->live_nodes > 0)
			ms->live_nodes--;
		return 0;
	}
	if (req == DIJUN_DKSM_IOMMU_IOCTL_GET) {
		auto *mb = static_cast<struct dijun_dksm_iommu_buf_info *>(arg);
		ms->ioctl_iommu_get++;
		mb->plane_num = 1u;
		mb->iova = 0x80000000ULL + static_cast<uint64_t>(ms->ioctl_iommu_get) * 0x100000ULL;
		mb->tlb_pa = 0x90000000ULL;
		return 0;
	}
	if (req == DIJUN_DKSM_IOMMU_IOCTL_MAP) {
		auto *mb = static_cast<struct dijun_dksm_iommu_buf_info *>(arg);
		ms->ioctl_map_buf++;
		ms->live_iommu_maps++;
		mb->plane_num = 1u;
		mb->iova = 0x80000000ULL + static_cast<uint64_t>(ms->ioctl_map_buf) * 0x100000ULL;
		mb->tlb_pa = 0x90000000ULL;
		return 0;
	}
	if (req == DIJUN_DKSM_IOMMU_IOCTL_UNMAP) {
		ms->ioctl_unmap_buf++;
		if (ms->live_iommu_maps > 0)
			ms->live_iommu_maps--;
		return 0;
	}
	if (req == DIJUN_WB_IOCTL_SET_PERF_LEVEL) {
		auto *pl = static_cast<uint32_t *>(arg);
		ms->ioctl_set_perf++;
		ms->last_perf_level = *pl;
		return 0;
	}
	if (req == DIJUN_WB_IOCTL_PRESENT) {
		auto *pi = static_cast<struct dijun_wb_present_info *>(arg);
		/* Strict kernel veu_wb.c:486-489 & 577-583 contract */
		if (pi->stripe_count == 0u || pi->stripe_count > DIJUN_WB_PRESENT_MAX_STRIPES ||
		    pi->node_count == 0u || pi->node_count > DIJUN_WB_PRESENT_MAX_NODES ||
		    pi->node_count != pi->stripe_count * 2u) {
			ms->present_contract_rejects++;
			errno = EINVAL;
			return -1;
		}
		ms->ioctl_present++;
		ms->last_present_nodes = pi->node_count;
		ms->last_present_stripes = pi->stripe_count;
		ms->last_present_ddr_bw = pi->ddr_bandwidth;
		ms->last_present_is_sec = pi->is_sec;
		if (ms->fail_present_errno != 0) {
			errno = ms->fail_present_errno;
			return -1;
		}
		return 0;
	}
	errno = ENOTTY;
	return -1;
}

/* ---------- Re-entrancy & error degradation test ops for mi_disp_ctrl ---------- */
struct MockMiDispHarness {
	struct dijun_mi_disp_ctrl_state *st = nullptr;
	const struct dijun_mi_disp_ctrl_ops *ops = nullptr;
	int attempt_reenter = 0;
	int reenter_rc = 0;
	int fail_errno = 0;
	int emit_calls = 0;
	int changed_calls = 0;
};

int mock_mi_emit(void *user, uint32_t feat_id, uint32_t val, uint32_t latch_bit)
{
	auto *h = static_cast<MockMiDispHarness *>(user);
	(void)feat_id; (void)val; (void)latch_bit;
	h->emit_calls++;
	if (h->attempt_reenter) {
		h->attempt_reenter = 0;
		h->reenter_rc = dijun_mi_disp_ctrl_dispatch_setter(h->st,
			DIJUN_MI_DISP_SETTER_DC, 1u, 1, 800u, 16383u, h->ops, h);
	}
	return h->fail_errno ? -h->fail_errno : 0;
}

void mock_mi_changed(void *user, const struct dijun_mi_disp_ctrl_state *st, uint32_t hw_bl)
{
	auto *h = static_cast<MockMiDispHarness *>(user);
	(void)st; (void)hw_bl;
	h->changed_calls++;
}

} // namespace

int main()
{
	/* Static UAPI & Redline assertions (P0-1 / P0-2 kernel-exact ABI checks) */
	check(sizeof(struct dijun_dpu_gamma_cfg) == 1544u &&
	      sizeof(struct dijun_dpu_hist_region) == 8u && alignof(struct dijun_dpu_hist_region) == 8u &&
	      sizeof(struct dijun_dpu_hist_mode) == 16u && alignof(struct dijun_dpu_hist_mode) == 8u &&
	      sizeof(struct dijun_dpu_hist_data) == 1024u && alignof(struct dijun_dpu_hist_data) == 8u &&
	      sizeof(struct dijun_dpu_hist_cfg) == 80u && alignof(struct dijun_dpu_hist_cfg) == 8u &&
	      offsetof(struct dijun_dpu_hist_cfg, roi_region) == 16u &&
	      offsetof(struct dijun_dpu_hist_cfg, blk_region) == 32u &&
	      offsetof(struct dijun_dpu_hist_cfg, roi_se_region) == 48u &&
	      offsetof(struct dijun_dpu_hist_cfg, mode_cfg) == 56u &&
	      offsetof(struct dijun_dpu_hist_cfg, hist_left) == 72u &&
	      sizeof(struct dijun_cmdlist_header) == 16u &&
	      sizeof(struct dijun_cmdlist_item) == 16u &&
	      DIJUN_WB_PRESENT_MAX_NODES == 127u &&
	      DIJUN_WB_PRESENT_MAX_STRIPES == 40u &&
	      DIJUN_SDR2HDR_TOTAL_ENTRIES * sizeof(uint32_t) == 6160u,
	      "Static ABI: gamma 1544B, hist_cfg 80B(align8), hist_data 1024B(align8), cmdlist 16B, WB_PRESENT_MAX_NODES==127U");

	/* ================= T1: mi_disp 5 setters production chain ================= */
	{
		struct dijun_mi_disp_ctrl_state st;
		std::memset(&st, 0, sizeof(st));
		struct dijun_mi_disp_ctrl_ops ops{mock_mi_emit, mock_mi_changed};
		MockMiDispHarness h{};
		h.st = &st;
		h.ops = &ops;
		h.attempt_reenter = 1;

		check(dijun_mi_disp_ctrl_module_tag() != nullptr &&
		      std::strstr(dijun_mi_disp_ctrl_module_tag(), "p2-1a") != nullptr,
		      "T1.0: dijun_mi_disp_ctrl.c production module tag linked");
		check(dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DC, 1u,
		      1, 800u, 16383u, &ops, &h) == 0 &&
		      h.reenter_rc == -EALREADY && st.reentrant_skips == 1u &&
		      st.dc_hw_active == 1u,
		      "T1.1: mi_disp_ctrl re-entrancy guard blocks nested dispatch (-EALREADY)");

		int prevEmits = h.emit_calls;
		uint32_t prevDedup = st.dedup_skips;
		check(dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DC, 1u,
		      1, 800u, 16383u, &ops, &h) == 0 &&
		      h.emit_calls == prevEmits && st.dedup_skips > prevDedup,
		      "T1.2: mi_disp_ctrl idempotent dedup skips redundant identical write");

		check(dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DC, 2u,
		      1, 800u, 16383u, &ops, &h) == -EINVAL &&
		      dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DC_BACKLIGHT, 16384u,
		      1, 800u, 16383u, &ops, &h) == -EINVAL &&
		      dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_GIR_POLICY, 3u,
		      1, 800u, 16383u, &ops, &h) == -EINVAL &&
		      dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DBI_ENABLE, 2u,
		      1, 800u, 16383u, &ops, &h) == -EINVAL &&
		      dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DBI_RAW, 19u,
		      1, 800u, 16383u, &ops, &h) == -EINVAL &&
		      dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DBI_RAW, 53u,
		      1, 800u, 16383u, &ops, &h) == -EINVAL,
		      "T1.3: mi_disp_ctrl bounds check rejects all out-of-range args across 5 setters");

		h.fail_errno = EIO;
		check(dijun_mi_disp_ctrl_dispatch_setter(&st, DIJUN_MI_DISP_SETTER_DBI_RAW, 36u,
		      1, 800u, 16383u, &ops, &h) == -EIO &&
		      st.error_degradations >= 1u && st.dbi_hw_val == 0u,
		      "T1.4: mi_disp_ctrl emit error degrades safely without corrupting hw state");
		h.fail_errno = 0;
	}

	/* Initialize full OS4 6.18 D1+ mock & VDI entry */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_p2_1a_postpq_hist_gamma = 1;
	g_mock.dp_conn_status = DRM_MODE_DISCONNECTED;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2400u;
	g_mock.mi_disp_feat_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	mock_set_dp_extended_conf("extended=1\n");
	dijun_vdi_set_max_hw_planes_override_for_test(DIJUN_VDI_MAX_PLANES);

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "Init: RegHotPlugCallback succeeds");
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "Init: DSI-1 POWER_STATUS_ON");
	check(SetDisplayBacklight(0, 8000u) == 0, "Init: DSI-1 backlight non-zero");

	/* Exercise all 5 mi_disp setters + Wave H2 + 小米屏幕多屏同色 through SetDisplayProperty/GetDisplayProperty */
	{
		uint64_t v = 0;
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC, 1ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC, v) == 0 && v == 1ull,
		      "T1.5: SetDisplayProperty(MI_DISP_DC=1) hits production chain");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC_BACKLIGHT, 1200ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC_BACKLIGHT, v) == 0 && v == 1200ull,
		      "T1.6: SetDisplayProperty(MI_DISP_DC_BACKLIGHT=1200) hits production chain");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_GIR_POLICY, 1ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_GIR_POLICY, v) == 0 && v == 1ull,
		      "T1.7: SetDisplayProperty(MI_DISP_GIR_POLICY=1) hits production chain");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_ENABLE, 1ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_ENABLE, v) == 0 && v == 1ull,
		      "T1.8: SetDisplayProperty(MI_DISP_DBI_ENABLE=1) hits production chain");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_RAW, 40ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_RAW, v) == 0 && v == 40ull,
		      "T1.9: SetDisplayProperty(MI_DISP_DBI_RAW=40) hits production chain");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MULTI_SAME_COLOR, 1ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_MULTI_SAME_COLOR, v) == 0 && v == 1ull,
		      "T1.10: MULTI_SAME_COLOR (Xiaomi Multi-Screen Same-Color) active");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC, 9ull) != 0 &&
		      SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_RAW, 99ull) != 0 &&
		      SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_GIR_POLICY, 9ull) != 0,
		      "T1.11: SetDisplayProperty rejects invalid mi_disp bounds");
		/* Reset DBI raw override back to auto */
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_ENABLE, 1ull) == 0,
		      "T1.12: DBI enable clears manual raw override cleanly");
	}

	/* ================= T2: True Tone extreme values & smooth convergence ================= */
	{
		struct dijun_vdi tv;
		std::memset(&tv, 0, sizeof(tv));
		check(dijun_vdi_init(&tv) == 0 && dijun_vdi_power_on(&tv) == 0,
		      "T2.0: isolated dijun_vdi init for True Tone stress");

		struct dijun_truetone_ambient_sample s{};
		s.valid = 0u;
		s.cct_kelvin = 4500u;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == -ENODATA &&
		      tv.truetone_active == 0u,
		      "T2.1: True Tone rejects invalid sensor (valid=0 -> -ENODATA)");

		s.valid = 1u;
		s.cct_kelvin = 4500u;
		s.lux = 200001u;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == -EINVAL,
		      "T2.2: True Tone rejects extreme lux > 200000 (-EINVAL)");
		s.lux = 0xFFFFFFFFu;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == -EINVAL,
		      "T2.3: True Tone rejects UINT32_MAX lux (-EINVAL)");

		s.lux = 300u;
		s.cie_x = std::numeric_limits<float>::quiet_NaN();
		s.cie_y = 0.33f;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == -EINVAL,
		      "T2.4: True Tone rejects NaN cie_x (-EINVAL)");
		s.cie_x = 0.31f;
		s.cie_y = std::numeric_limits<float>::infinity();
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == -EINVAL,
		      "T2.5: True Tone rejects Inf cie_y (-EINVAL)");
		s.cie_x = 0.8f;
		s.cie_y = 0.8f;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == -EINVAL,
		      "T2.6: True Tone rejects out-of-gamut CIE sum > 1.05 (-EINVAL)");

		/* Dark-room low-lux (1..9 lux) attenuation vs normal lux (300 lux) */
		s.cie_x = 0.3127f;
		s.cie_y = 0.3290f;
		s.cct_kelvin = 3000u;
		s.lux = 2u;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == 0 && tv.truetone_active == 1u,
		      "T2.7: True Tone dark-room lux=2 accepted");
		int32_t darkRoomBlue = tv.truetone_matrix_cfg.matrix[8];

		s.lux = 300u;
		check(dijun_vdi_apply_truetone_ambient_cct(&tv, 1, &s) == 0 &&
		      tv.truetone_matrix_cfg.matrix[8] < darkRoomBlue,
		      "T2.8: Dark-room lux=2 attenuates blue shift smoothly vs lux=300");

		/* Multi-step smooth convergence via DIJUN_AOD_CMD_AMBIENT_CCT */
		struct dijun_aod_ipc_msg msg{};
		msg.magic = DIJUN_AOD_IPC_MAGIC;
		msg.version = DIJUN_AOD_IPC_VERSION;
		msg.cmd = DIJUN_AOD_CMD_AMBIENT_CCT;
		msg.ambient_lux = 300u;
		msg.dwell_ms = 6500u;
		(void)dijun_vdi_aod_apply_ipc(&tv, &msg);
		uint32_t prevCct = tv.truetone_smooth_cct_k;
		bool monotonic = true;
		for (int step = 0; step < 20; step++) {
			msg.dwell_ms = 3000u;
			msg.timestamp_ns = static_cast<uint64_t>(step + 1) * 100000000ull;
			(void)dijun_vdi_aod_apply_ipc(&tv, &msg);
			if (tv.truetone_smooth_cct_k > prevCct ||
			    (prevCct - tv.truetone_smooth_cct_k) > 300u) {
				monotonic = false;
				break;
			}
			prevCct = tv.truetone_smooth_cct_k;
		}
		check(monotonic && tv.truetone_smooth_cct_k <= 3200u,
		      "T2.9: True Tone ALS CCT converges smoothly (<=300K/step, zero oscillation)");

		/* P1-1: dijun_vdi_update_ambient_cct_sample must reject invalid CIE with ZERO state poisoning (ON & OFF) */
		{
			struct dijun_truetone_ambient_sample good{};
			good.valid = 1u;
			good.cct_kelvin = 5200u;
			good.lux = 250u;
			good.cie_x = 0.34f;
			good.cie_y = 0.35f;
			good.timestamp_ns = 123456ull;
			check(dijun_vdi_update_ambient_cct_sample(&tv, &good) == 0 &&
			      tv.truetone_last_cct_k == 5200u && tv.truetone_smooth_cct_k == 5200u,
			      "T2.10a: Seed valid ambient sample (5200K, 250 lux)");

			struct dijun_truetone_ambient_sample badCieOn = good;
			badCieOn.cct_kelvin = 9999u;
			badCieOn.cie_x = 0.9f;
			badCieOn.cie_y = 0.9f;
			check(dijun_vdi_update_ambient_cct_sample(&tv, &badCieOn) == -EINVAL &&
			      tv.truetone_last_cct_k == 5200u &&
			      tv.truetone_smooth_cct_k == 5200u &&
			      tv.truetone_last_lux == 250u &&
			      tv.truetone_sample_valid == 1u,
			      "T2.10b (P1-1): Invalid CIE (x+y=1.8) while True Tone ON returns -EINVAL with 0 poisoning");

			(void)dijun_vdi_apply_truetone_ambient_cct(&tv, 0, nullptr);
			struct dijun_truetone_ambient_sample badCieOff = good;
			badCieOff.cct_kelvin = 11111u;
			badCieOff.cie_x = -0.5f;
			badCieOff.cie_y = 2.0f;
			check(dijun_vdi_update_ambient_cct_sample(&tv, &badCieOff) == -EINVAL &&
			      tv.truetone_last_cct_k == 5200u &&
			      tv.truetone_smooth_cct_k == 5200u &&
			      tv.truetone_last_lux == 250u &&
			      tv.truetone_sample_valid == 1u,
			      "T2.11 (P1-1): Invalid CIE (-0.5, 2.0) while True Tone OFF returns -EINVAL with 0 poisoning");
		}
		dijun_vdi_fini(&tv);
	}

	/* ================= T3: DP-1 EDID/gamut + rapid hotplug disconnect ================= */
	{
		int fdBeforeDp = CountOpenFds();
		int closeBeforeDp = mock_get_close_calls_tsan();
		mock_set_dp_state(DRM_MODE_CONNECTED, 1, 1, 0); /* DCI-P3 + BT2020 */
		size_t prevHp = 0;
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			prevHp = g_hpEvents.size();
		}
		mock_emit_dp_uevent(1);
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugLen(prevHp + 1u);

		std::vector<ColorGamut> gamutsWide;
		check(GetDisplaySupportedColorGamuts(1, gamutsWide) == 0 && gamutsWide.size() == 7u,
		      "T3.1: DP-1 CEA-861 DCI-P3+BT2020+HDR advertises all 7 gamuts");

		/* Unplug, switch to sRGB-only EDID + SDR-only dp_hdr_caps, re-plug */
		mock_set_dp_state(DRM_MODE_DISCONNECTED, -1, -1, -1);
		mock_emit_dp_uevent(0);
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugLen(prevHp + 2u);

		bool dummyNeedFlush = false;
		int32_t dummyFence = -1;
		check(PrepareDisplayLayers(1, dummyNeedFlush) != 0 && Commit(1, dummyFence) != 0,
		      "T3.2: Post-unplug DP-1 rejects Prepare/Commit cleanly (zero dangling handles)");

		mock_set_dp_state(DRM_MODE_CONNECTED, -1, 2, 1); /* sRGB-only + SDR */
		mock_emit_dp_uevent(1);
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugLen(prevHp + 3u);

		std::vector<ColorGamut> gamutsSrgb;
		check(GetDisplaySupportedColorGamuts(1, gamutsSrgb) == 0 &&
		      gamutsSrgb.size() == 2u &&
		      gamutsSrgb[0] == COLOR_GAMUT_NATIVE &&
		      gamutsSrgb[1] == COLOR_GAMUT_SRGB,
		      "T3.3: DP-1 sRGB-only EDID + SDR sink narrows gamuts strictly to NATIVE+SRGB");

		/* Rapid hotplug connect/commit/disconnect stress (6 cycles) */
		for (int cyc = 0; cyc < 6; cyc++) {
			check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON) == 0,
			      "T3.4a: DP-1 hotplug cycle power ON");
			int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh cbh(cfd, 3840, 2160, 3840 * 4, 12, 0ULL);
			(void)SetDisplayClientBuffer(1, *cbh.p, -1);
			(void)close(cfd);
			int32_t pf = -1;
			(void)Commit(1, pf);
			if (pf >= 0)
				(void)dijun_sys_close(pf);
			DrainReleaseFences(1);

			size_t curLen = 0;
			{
				std::lock_guard<std::mutex> lk(g_hpMu);
				curLen = g_hpEvents.size();
			}
			mock_set_dp_state(DRM_MODE_DISCONNECTED, -1, -1, -1);
			mock_emit_dp_uevent(0);
			dijun_vdi_notify_hpd_event_for_test();
			WaitHotplugLen(curLen + 1u);

			if (cyc < 5) {
				mock_set_dp_state(DRM_MODE_CONNECTED, -1, -1, -1);
				mock_emit_dp_uevent(1);
				dijun_vdi_notify_hpd_event_for_test();
				WaitHotplugLen(curLen + 2u);
			}
		}
		int fdAfterDp = CountOpenFds();
		check(fdAfterDp == fdBeforeDp && mock_get_close_calls_tsan() == closeBeforeDp,
		      "T3.5: Rapid DP-1 hotplug cycles leak 0 FDs and never close(card0)");
		mock_set_dp_state(-1, -1, 0, 0);
	}

	/* ================= T4: 4-way RCH_V ({1,3,7,8}) video direct scanout ================= */
	{
		check(dijun_vdi_format_is_video_priority(24, 0ULL) == 1 &&
		      dijun_vdi_format_is_video_priority(25, 0ULL) == 1 &&
		      dijun_vdi_format_is_video_priority(35, 0ULL) == 1 &&
		      dijun_vdi_format_is_video_priority(34, DIJUN_MOD_AFBC_16x16_SPLIT_YTR) == 1 &&
		      dijun_vdi_format_is_video_priority(12, 0ULL) == 0,
		      "T4.1: format_is_video_priority covers NV12/NV21/P010/AFBC-10bit only");

		/* RCH scaler hardware limits: >4x downscale, >8x upscale, RCH_V_0 >3000px rejected */
		check(dijun_dpu_rch_allows_layer(DIJUN_RCH_V_0, 1, 0, 3840, 2160, 1440, 810) == 0 &&
		      dijun_dpu_rch_allows_layer(DIJUN_RCH_V_1, 1, 0, 3840, 2160, 1440, 810) == 1 &&
		      dijun_dpu_rch_allows_layer(DIJUN_RCH_V_1, 1, 0, 2000, 1000, 400, 200) == 0 &&
		      dijun_dpu_rch_allows_layer(DIJUN_RCH_V_1, 1, 0, 100, 100, 900, 900) == 0 &&
		      dijun_dpu_rch_allows_layer(DIJUN_RCH_G_0, 1, 0, 1920, 1080, 1920, 1080) == 0,
		      "T4.2: RCH_V hardware limits enforce RCH_V_0<=3000, <=4x down, <=8x up, YUV off RCH_G");

		/* Overflow & stride lower-bound sanitization */
		struct dijun_vdi sv;
		std::memset(&sv, 0, sizeof(sv));
		sv.fb_width = 1440u;
		sv.fb_height = 3200u;
		struct dijun_vdi_layer_commit badStride{};
		badStride.width = 1920;
		badStride.height = 1080;
		badStride.stride = 100; /* < 1920*4 for RGBA8888 */
		badStride.format = 12;
		badStride.src_w = 1920;
		badStride.src_h = 1080;
		badStride.dst_w = 1440;
		badStride.dst_h = 810;
		check(dijun_vdi_sanitize_layer_rects(&sv, &badStride) == -EINVAL,
		      "T4.3: sanitize_layer_rects rejects undersized linear stride");
		badStride.stride = -4;
		check(dijun_vdi_sanitize_layer_rects(&sv, &badStride) == -EINVAL,
		      "T4.4: sanitize_layer_rects rejects negative stride");
		badStride.stride = 1920 * 4;
		badStride.src_w = 20000;
		check(dijun_vdi_sanitize_layer_rects(&sv, &badStride) == -EINVAL,
		      "T4.5: sanitize_layer_rects rejects oversized >16384 rect");

		/* 4 concurrent video layers (1080p NV12 + 1080p NV21 + 4K scaled P010 + scaled AFBC 10-bit) + UI */
		uint32_t l0 = SetupVideoOrUiLayer(0, 1920, 1080, 0, 0, 1440, 810, 24, 0ULL, 0);
		uint32_t l1 = SetupVideoOrUiLayer(0, 1920, 1080, 0, 810, 1440, 810, 25, 0ULL, 1);
		uint32_t l2 = SetupVideoOrUiLayer(0, 3840, 2160, 0, 1620, 1440, 810, 35, 0ULL, 2);
		uint32_t l3 = SetupVideoOrUiLayer(0, 1920, 1080, 0, 2430, 1440, 770,
			34, DIJUN_MOD_AFBC_16x16_SPLIT_YTR, 3);
		uint32_t l4 = SetupVideoOrUiLayer(0, 1440, 120, 0, 0, 1440, 120, 12, 0ULL, 4);
		bool needFlush = true;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
		      "T4.6: 4 concurrent video layers (NV12+NV21+4K P010+AFBC10b) + UI all direct-scanout");

		int32_t pf = -1;
		check(Commit(0, pf) == 0, "T4.7: 4x RCH_V concurrent video Commit succeeds");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0);

		uint16_t vidMask = 0u;
		bool p010OffRch0 = false;
		for (uint32_t i = 0; i < g_mock.last_dsi_commit.plane_count; i++) {
			uint32_t r = g_mock.last_dsi_commit.plane_cmdlist_rch[i];
			if (((DIJUN_DPU_VIDEO_RCH_MASK >> r) & 1u) != 0u)
				vidMask |= static_cast<uint16_t>(1u << r);
			if (g_mock.last_dsi_commit.plane_src_w[i] >= 3800u && r != DIJUN_RCH_V_0)
				p010OffRch0 = true;
		}
		check(vidMask == DIJUN_DPU_VIDEO_RCH_MASK && p010OffRch0,
		      "T4.8: All 4 RCH_V {1,3,7,8} utilized & 4K P010 routed to RCH_V_1..3");

		/* 5th video layer exceeds 4x RCH_V -> safely falls back to GPU (no crash) */
		uint32_t l5 = SetupVideoOrUiLayer(0, 1920, 1080, 0, 200, 1440, 810, 24, 0ULL, 5);
		needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "T4.9: 5th concurrent video layer safely falls back when 4x RCH_V exhausted");

		(void)DestroyLayer(0, l5);
		(void)DestroyLayer(0, l3);
		(void)DestroyLayer(0, l2);
		(void)DestroyLayer(0, l1);
		(void)DestroyLayer(0, l0);
		/* Return DSI-1 to 1 UI layer so all 4 RCH_V SRAM pairs are released for T5 multi-CRTC */
		{
			bool nfRel = false;
			(void)PrepareDisplayLayers(0, nfRel);
			int32_t relPf = -1;
			(void)Commit(0, relPf);
			if (relPf >= 0)
				(void)dijun_sys_close(relPf);
			DrainReleaseFences(0);
		}
		(void)DestroyLayer(0, l4);
	}

	/* ================= T5: DPU WB0/WB1 Writeback Fence/FD zero-leak ================= */
	{
		/* Routing rule SPEC-02 §2.2 */
		check(dijun_vdi_wb_routing_allowed(DPU_CRTC_THIRD, 0, 0x7u, 2u) == 0 &&
		      dijun_vdi_wb_routing_allowed(DPU_CRTC_SECONDARY, 1, 0x7u, 1u) == 0 &&
		      dijun_vdi_wb_routing_allowed(DPU_CRTC_PRIMARY, 0, 0x7u, 0u) == 1 &&
		      dijun_vdi_wb_routing_allowed(DPU_CRTC_SECONDARY, 0, 0x7u, 1u) == 1 &&
		      dijun_vdi_wb_routing_allowed(DPU_CRTC_THIRD, 1, 0x7u, 2u) == 1 &&
		      dijun_vdi_wb_routing_allowed(DPU_CRTC_THIRD, 1, 0x3u, 2u) == 0,
		      "T5.1: WB routing rule rejects mixer2+WB0, mixer1+WB1 & possible_crtcs mismatch");

		/* Reversible switch OFF -> CreateVirtualDisplay returns HDF_NOT_SUPPORT */
		uint64_t wbEn = 99;
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN, 0ull) == 0 &&
		      GetDisplayProperty(0, DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN, wbEn) == 0 &&
		      wbEn == 0ull,
		      "T5.2: WB offload reversible switch OFF");
		int32_t vfmt = 12;
		uint32_t vdev = 0;
		check(CreateVirtualDisplay(1920, 1080, vfmt, vdev) == -5,
		      "T5.3: CreateVirtualDisplay returns HDF_NOT_SUPPORT when WB offload OFF");
		check(SetDisplayProperty(0, DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN, 1ull) == 0,
		      "T5.4: WB offload reversible switch restored ON");

		/* Owned WB0 FD lifecycle: close caller FD immediately, re-arm, commit, 0 FD leak */
		int fdBeforeWb = CountOpenFds();
		mock_set_dp_state(DRM_MODE_CONNECTED, -1, -1, -1);
		size_t hpBefore = 0;
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			hpBefore = g_hpEvents.size();
		}
		mock_emit_dp_uevent(1);
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugLen(hpBefore + 1u);
		(void)SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON);

		int wbFd1 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int wbFd2 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int32_t wb0Fence = -1;
		{
			ScopedBh wbh1(wbFd1, 1920, 1080, 1920 * 4, 12, 0ULL);
			ScopedBh wbh2(wbFd2, 1920, 1080, 1920 * 4, 12, 0ULL);
			check(dijun_vdi_entry_arm_wb0_clone(*wbh1.p, &wb0Fence) == 0,
			      "T5.5: WB0 arm #1 succeeds");
			(void)close(wbFd1); /* Caller closes immediately -> owned dup stays valid */
			check(dijun_vdi_entry_arm_wb0_clone(*wbh2.p, &wb0Fence) == 0,
			      "T5.6: WB0 re-arm #2 releases prior owned dup FD cleanly");
			(void)close(wbFd2);
		}
		int dpClientFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh dpBh(dpClientFd, 3840, 2160, 3840 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(1, *dpBh.p, -1);
		(void)close(dpClientFd);
		int32_t dpPf = -1;
		int32_t dpCommitRc = Commit(1, dpPf);
		check(dpCommitRc == 0 && wb0Fence >= 0 && g_mock.last_dp_commit.wb_out_fence_seen == 1,
		      "T5.7: WB0 online clone commit succeeds with owned FD & WRITEBACK_OUT_FENCE_PTR");
		if (dpPf >= 0) (void)dijun_sys_close(dpPf);
		if (wb0Fence >= 0) (void)dijun_sys_close(wb0Fence);
		DrainReleaseFences(1);

		/* Unplug DP-1 cleanly */
		mock_set_dp_state(DRM_MODE_DISCONNECTED, -1, -1, -1);
		mock_emit_dp_uevent(0);
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugLen(hpBefore + 2u);

		/* WB1 offline commit failure cleanup: prebuilt_fb_id NOT destroyed, transient FB/blobs/fences cleaned */
		{
			struct dijun_vdi owner;
			struct dijun_wb_engine wb;
			std::memset(&owner, 0, sizeof(owner));
			std::memset(&wb, 0, sizeof(wb));
			check(dijun_vdi_init(&owner) == 0 && dijun_vdi_wb_init(&wb, owner.fd) == 0,
			      "T5.8: WB1 standalone engine init");
			int outFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			int inFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			struct dijun_vdi_client_buffer outBuf{outFd, 1920, 1080, 1920 * 4, 12};
			struct dijun_vdi_layer_commit layers[2];
			std::memset(layers, 0, sizeof(layers));
			layers[0].plane_index = 0u;
			layers[0].fd = -1;
			layers[0].prebuilt_fb_id = 7777u; /* Caller-owned prebuilt FB */
			layers[0].width = 1920;
			layers[0].height = 1080;
			layers[0].stride = 1920 * 4;
			layers[0].format = 12;
			layers[0].src_w = 1920; layers[0].src_h = 1080;
			layers[0].dst_w = 1920; layers[0].dst_h = 1080;
			layers[0].alpha = 65535u;
			layers[0].blend_mode = DRM_MODE_BLEND_PREMULTI;
			layers[0].rotation = DRM_MODE_ROTATE_0;
			layers[0].assigned_rch_id = -1;

			layers[1].plane_index = 1u;
			layers[1].fd = inFd;
			layers[1].acquire_fence_fd = -1;
			layers[1].width = 1920;
			layers[1].height = 1080;
			layers[1].stride = 1920 * 4;
			layers[1].format = 12;
			layers[1].src_w = 1920; layers[1].src_h = 1080;
			layers[1].dst_w = 1920; layers[1].dst_h = 1080;
			layers[1].alpha = 65535u;
			layers[1].blend_mode = DRM_MODE_BLEND_PREMULTI;
			layers[1].rotation = DRM_MODE_ROTATE_0;
			layers[1].assigned_rch_id = -1;

			int liveFbBefore = g_mock.live_fb_count;
			g_mock.atomic_fail_from = static_cast<int>(g_mock.atomic_attempts) + 1;
			int32_t failFence = 123;
			int failRc = dijun_vdi_wb_commit_offline(&wb, &owner, layers, 2u, 0x0003u,
				&outBuf, DRM_FORMAT_MOD_LINEAR, &failFence);
			g_mock.atomic_fail_from = 0;
			check(failRc != 0 && failFence == -1 && g_mock.live_fb_count == liveFbBefore,
			      "T5.9: WB1 failed commit cleans transient FBs & fence without destroying prebuilt FB");

			/* P0-6: Positive WB1 commit with prebuilt_fb_id=7777u -> next-frame replace ->
			 * wb_release_session -> wb_fini MUST NEVER RMFB caller-owned prebuilt_fb_id! */
			{
				int32_t preFence = -1;
				int preRc = dijun_vdi_wb_commit_offline(&wb, &owner, layers, 1u, 0x0003u,
					&outBuf, DRM_FORMAT_MOD_LINEAR, &preFence);
				check(preRc == 0 && wb.hw_planes[0].active_fb_id == 7777u &&
				      wb.hw_planes[0].active_fb_owned == 0u &&
				      !mock_rmfb_contains(7777u),
				      "T5.9b (P0-6): Positive WB1 prebuilt_fb_id=7777u marks active_fb_owned=0");
				if (preFence >= 0) (void)dijun_sys_close(preFence);
			}

			/* Test WRITEBACK_OUT_FENCE_PTR fallback when crtc2_release_fence_prop == 0
			 * (next frame replaces prebuilt_fb_id=7777u with owned dmabuf FB -> must NOT RMFB 7777u!) */
			wb.crtc2_release_fence_prop = 0u;
			layers[0].prebuilt_fb_id = 0u;
			layers[0].fd = inFd;
			layers[0].acquire_fence_fd = -1;
			layers[0].color_space = 3;
			owner.color_gamut = 6;
			int32_t okFence = -1;
			int okRc = dijun_vdi_wb_commit_offline(&wb, &owner, layers, 1u, 0x0003u,
				&outBuf, DRM_FORMAT_MOD_LINEAR, &okFence);
			check(okRc == 0 && okFence >= 0 &&
			      wb.hw_planes[0].active_fb_owned == 1u &&
			      !mock_rmfb_contains(7777u) &&
			      g_mock.last_wb_commit.wb_out_fence_seen == 1 &&
			      wb.wb_color_gamut == 6 && wb.wb_output_color_space == 3,
			      "T5.10 (P0-6): Next-frame replace preserves prebuilt 7777u & uses WRITEBACK_OUT_FENCE_PTR");
			if (okFence >= 0) (void)dijun_sys_close(okFence);

			/* Also verify active prebuilt_fb_id=7778u survives wb_release_session & wb_fini */
			layers[0].prebuilt_fb_id = 7778u;
			layers[0].fd = -1;
			int32_t pre2Fence = -1;
			check(dijun_vdi_wb_commit_offline(&wb, &owner, layers, 1u, 0x0003u,
			      &outBuf, DRM_FORMAT_MOD_LINEAR, &pre2Fence) == 0,
			      "T5.10b (P0-6): Positive WB1 prebuilt_fb_id=7778u active before release/fini");
			if (pre2Fence >= 0) (void)dijun_sys_close(pre2Fence);

			(void)close(outFd);
			(void)close(inFd);
			dijun_vdi_wb_release_session(&wb, &owner);
			dijun_vdi_wb_fini(&wb, owner.fd);
			check(!mock_rmfb_contains(7777u) && !mock_rmfb_contains(7778u) &&
			      g_mock.live_fb_count == liveFbBefore,
			      "T5.10c (P0-6): release_session & wb_fini NEVER RMFB prebuilt FBs 7777u/7778u and leak 0 FBs");
			dijun_vdi_fini(&owner);
		}
		int fdAfterWb = CountOpenFds();
		check(fdAfterWb == fdBeforeWb, "T5.11: WB0+WB1 full lifecycle leaks 0 FDs");
	}

	/* ================= T6: ADE/VEU 2D offload (3 devs, 7 ioctls, 127U vs 128U) ================= */
	{
		MockVeuState ms{};
		struct dijun_veu_sys_ops vops{
			mock_veu_open, mock_veu_close, mock_veu_ioctl,
			mock_veu_mmap, mock_veu_munmap, &ms
		};
		struct dijun_veu_ctx veu;
		std::memset(&veu, 0, sizeof(veu));
		check(dijun_veu_init(&veu, &vops) == 0 && dijun_veu_is_enabled(&veu) == 0,
		      "T6.1: VEU init succeeds with reversible switch default OFF");

		int dmabufIn = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int dmabufOut = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		struct dijun_veu_surface inSurf{};
		inSurf.dmabuf_fd = dmabufIn;
		inSurf.drm_fourcc = DRM_FORMAT_NV12;
		inSurf.modifier = DRM_FORMAT_MOD_LINEAR;
		inSurf.width = 1920u;
		inSurf.height = 1080u;
		inSurf.stride = 1920u;
		inSurf.crop_w = 1920;
		inSurf.crop_h = 1080;
		inSurf.rotation = DRM_MODE_ROTATE_90;
		inSurf.color_space = 0;
		inSurf.perf_level = 1;

		struct dijun_veu_surface outSurf{};
		outSurf.dmabuf_fd = dmabufOut;
		outSurf.drm_fourcc = DRM_FORMAT_ABGR8888;
		outSurf.modifier = DRM_FORMAT_MOD_LINEAR;
		outSurf.width = 1080u;
		outSurf.height = 1920u;
		outSurf.stride = 1080u * 4u;
		outSurf.crop_w = 1080;
		outSurf.crop_h = 1920;
		outSurf.rotation = DRM_MODE_ROTATE_0;

		struct dijun_veu_job job{&inSurf, 1u, outSurf, 1000ull}; /* DDR < 4200 -> clamped */
		struct dijun_veu_job_result res{};
		check(dijun_veu_submit_2d(&veu, &job, &res) == -EOPNOTSUPP,
		      "T6.2: VEU submit rejected (-EOPNOTSUPP) while reversible switch OFF");

		dijun_veu_set_enabled(&veu, 1);
		check(dijun_veu_submit_2d(&veu, &job, &res) == 0 &&
		      ms.all_cloexec == 1 &&
		      ms.header_corrupted == 0 &&
		      ms.sync_abi_errors == 0 &&
		      ms.valid_sync_items >= 8 &&
		      ms.cfg_rdy_append_ok >= 2 &&
		      ms.ioctl_info_get >= 2 &&
		      ms.ioctl_node_create >= 2 && ms.ioctl_node_sync >= 2 &&
		      ms.ioctl_node_destroy >= 2 &&
		      ms.ioctl_iommu_get >= 2 &&
		      ms.ioctl_set_perf >= 1 && ms.ioctl_present == 1 &&
		      ms.last_present_ddr_bw == DIJUN_VEU_MIN_DDR_BANDWIDTH &&
		      res.used_csc == 1u &&
		      ms.live_nodes == 0 && ms.live_iommu_maps == 0,
		      "T6.3 (P0-1): VEU 2D preserves 16B header, emits 128-bit items, 0-based NODE_SYNC+cfg_rdy & 0 leaks");

		/* P0-1: Multi-input (input_count > 1) MUST be rejected -EINVAL, never silently dropped */
		struct dijun_veu_surface twoInputs[2] = {inSurf, inSurf};
		struct dijun_veu_job multiInJob{twoInputs, 2u, outSurf, 4200ull};
		check(dijun_veu_submit_2d(&veu, &multiInJob, &res) == -EINVAL,
		      "T6.3b (P0-1): VEU strictly rejects input_count==2 (-EINVAL), never drops inputs[1..]");

		/* HARD REDLINE aligned with veu_wb.c:486-489, 577-583:
		 * node_count == stripe_count * 2U && node_count <= 127U */
		int64_t nodes128[128];
		for (int i = 0; i < 128; i++)
			nodes128[i] = 1000 + i;
		int prevPres = ms.ioctl_present;
		check(dijun_veu_present_nodes(&veu, 4u, nodes128, 8u, 1, 5000ull, 0u) == 0 &&
		      dijun_veu_present_nodes(&veu, 40u, nodes128, 80u, 1, 5000ull, 0u) == 0 &&
		      ms.ioctl_present == prevPres + 2 && ms.last_present_nodes == 80u &&
		      ms.present_contract_rejects == 0,
		      "T6.4 (P0-1): VEU accepts exact stripe*2<=127 (4->8, 40->80) under strict kernel mock");
		check(dijun_veu_present_nodes(&veu, 4u, nodes128, 127u, 1, 5000ull, 0u) == -EINVAL &&
		      dijun_veu_present_nodes(&veu, 40u, nodes128, 81u, 1, 5000ull, 0u) == -EINVAL &&
		      dijun_veu_present_nodes(&veu, 64u, nodes128, 128u, 1, 5000ull, 0u) == -EINVAL &&
		      dijun_veu_present_nodes(&veu, 4u, nodes128, 128u, 1, 5000ull, 0u) == -EINVAL &&
		      dijun_veu_present_nodes(&veu, 4u, nodes128, 256u, 1, 5000ull, 0u) == -EINVAL &&
		      ms.ioctl_present == prevPres + 2,
		      "T6.5 (P0-1): VEU strictly rejects !=stripe*2 and >=128U (-EINVAL, 0 ioctl)");
		check(dijun_veu_present_nodes(&veu, 41u, nodes128, 82u, 1, 5000ull, 0u) == -EINVAL &&
		      dijun_veu_present_nodes(&veu, 1u, nodes128, 2u, 3, 5000ull, 0u) == -EINVAL,
		      "T6.6: VEU rejects stripe_count > 40U and perf_level > 2");

		/* AFBC 32x8 split check + scale boundary + DRM is_sec */
		const struct dijun_veu_fmt_desc *afbcRgb = dijun_veu_find_rdma_fmt(DRM_FORMAT_ABGR8888);
		uint64_t mod32x8Split = DRM_FORMAT_MOD_ARM_AFBC(AFBC_FORMAT_MOD_BLOCK_SIZE_32x8 |
			AFBC_FORMAT_MOD_SPLIT | AFBC_FORMAT_MOD_YTR);
		uint64_t mod32x8NoSplit = DRM_FORMAT_MOD_ARM_AFBC(AFBC_FORMAT_MOD_BLOCK_SIZE_32x8 |
			AFBC_FORMAT_MOD_YTR);
		check(afbcRgb != nullptr &&
		      dijun_veu_validate_afbc(afbcRgb, mod32x8Split, 1920u, 1080u) == 0 &&
		      dijun_veu_validate_afbc(afbcRgb, mod32x8NoSplit, 1920u, 1080u) == -EINVAL &&
		      dijun_veu_validate_scale(100u, 100u, 800u, 800u) == -ERANGE &&
		      dijun_veu_validate_scale(100u, 100u, 799u, 799u) == 0 &&
		      dijun_veu_validate_scale(400u, 400u, 100u, 100u) == 0 &&
		      dijun_veu_validate_scale(404u, 400u, 100u, 100u) == -ERANGE &&
		      dijun_veu_validate_scale(400u, 100u, 200u, 200u) == -EINVAL,
		      "T6.7: VEU validates AFBC 32x8 split, <8x up, <=4x down & same-axis scaling");

		/* DRM is_sec enforcement & propagation (SPEC-02 §1.4: sec in requires sec out) */
		inSurf.is_sec = 1u;
		outSurf.is_sec = 0u;
		struct dijun_veu_job badSecJob{&inSurf, 1u, outSurf, 4800ull};
		check(dijun_veu_submit_2d(&veu, &badSecJob, &res) == -EACCES,
		      "T6.8a: VEU rejects protected input to non-protected output (-EACCES)");
		outSurf.is_sec = 1u;
		struct dijun_veu_job secJob{&inSurf, 1u, outSurf, 4800ull};
		check(dijun_veu_submit_2d(&veu, &secJob, &res) == 0 &&
		      ms.last_present_is_sec == 1u && res.is_sec == 1u,
		      "T6.8b: VEU propagates DRM is_sec=1 when both input & output are protected");

		/* Present failure cleans all nodes & IOMMU maps */
		ms.fail_present_errno = EIO;
		check(dijun_veu_submit_2d(&veu, &secJob, &res) == -EIO &&
		      ms.live_nodes == 0 && ms.live_iommu_maps == 0,
		      "T6.9: VEU cleans all cmdlist nodes & IOMMU maps on present failure");
		ms.fail_present_errno = 0;

		dijun_veu_fini(&veu);
		check(ms.live_fds == 0 && ms.live_mmaps == 0,
		      "T6.10: VEU fini closes all 3 device FDs and unmaps cmdlist pool");

		/* Missing device nodes graceful fallback */
		inSurf.is_sec = 0u;
		outSurf.is_sec = 0u;
		struct dijun_veu_job plainJob{&inSurf, 1u, outSurf, 1000ull};
		ms.fail_open_missing = 1;
		check(dijun_veu_init(&veu, &vops) == 0, "T6.11: VEU init ok with absent nodes");
		dijun_veu_set_enabled(&veu, 1);
		check(dijun_veu_submit_2d(&veu, &plainJob, &res) == -ENOENT &&
		      veu.fallback_count >= 1u && ms.live_fds == 0 && ms.live_mmaps == 0,
		      "T6.12: VEU missing /dev/graphics/* degrades gracefully (-ENOENT, 0 leaks)");
		dijun_veu_fini(&veu);
		(void)close(dmabufIn);
		(void)close(dmabufOut);

		/* P0-3: End-to-End composer_vdi VirtualDisplay Commit -> VEU offload + graceful fallback */
		{
			MockVeuState e2eMs{};
			struct dijun_veu_sys_ops e2eOps{
				mock_veu_open, mock_veu_close, mock_veu_ioctl,
				mock_veu_mmap, mock_veu_munmap, &e2eMs
			};
			dijun_vdi_set_veu_sys_ops_for_test(0u, &e2eOps);
			check(SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN, 1ull) == 0,
			      "T6.13a (P0-3): Enable DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN on composer_vdi");

			int32_t vfmt = 12;
			uint32_t vdev = 0;
			check(CreateVirtualDisplay(720u, 1280u, vfmt, vdev) == 0,
			      "T6.13b (P0-3): CreateVirtualDisplay for VEU 2D offload");
			uint32_t vlid = SetupVideoOrUiLayer(vdev, 1280, 720, 0, 0, 720, 1280,
				24, 0ULL, 0, V1_0::ROTATE_90);
			int voutFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh voutBh(voutFd, 720, 1280, 720 * 4, 12, 0ULL);
			check(SetVirtualDisplayBuffer(vdev, *voutBh.p, -1) == 0,
			      "T6.13c (P0-3): SetVirtualDisplayBuffer");
			bool vNeedFlush = false;
			(void)PrepareDisplayLayers(vdev, vNeedFlush);
			int32_t vPf = -1;
			check(Commit(vdev, vPf) == 0,
			      "T6.13d (P0-3): VirtualDisplay Commit executes real ADE/VEU 2D offload");
			uint32_t vHits = 0u, vFallbacks = 0u;
			dijun_vdi_get_p2_1a_stats_for_test(0u, &vHits, &vFallbacks,
				nullptr, nullptr, nullptr, nullptr);
			check(vHits == 1u && vFallbacks == 0u &&
			      e2eMs.ioctl_present == 1 && e2eMs.header_corrupted == 0 &&
			      e2eMs.sync_abi_errors == 0 && e2eMs.live_nodes == 0,
			      "T6.14 (P0-3): dijun_vdi_entry Commit hit real dijun_veu_submit_2d() cleanly");
			if (vPf >= 0) (void)dijun_sys_close(vPf);

			/* Now force VEU failure -> verify graceful fallback to WB1 without crash */
			e2eMs.fail_present_errno = EIO;
			int32_t vPf2 = -1;
			check(Commit(vdev, vPf2) == 0,
			      "T6.15a (P0-3): VEU present failure falls back gracefully to WB1");
			dijun_vdi_get_p2_1a_stats_for_test(0u, &vHits, &vFallbacks,
				nullptr, nullptr, nullptr, nullptr);
			check(vFallbacks >= 1u && e2eMs.live_nodes == 0,
			      "T6.15b (P0-3): VEU fallback counter increments with 0 node leaks");
			if (vPf2 >= 0) (void)dijun_sys_close(vPf2);
			DrainReleaseFences(vdev);

			/* And when both VEU (cold open missing dev) & WB1 are unavailable, Commit degrades cleanly to HDF_FAIL (GPU) */
			e2eMs.fail_present_errno = 0;
			(void)SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN, 0ull);
			e2eMs.fail_open_missing = 1;
			(void)SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN, 1ull);
			(void)SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN, 0ull);
			int32_t vPf3 = -1;
			check(Commit(vdev, vPf3) != 0 && vPf3 == -1 && e2eMs.live_fds == 0,
			      "T6.15c (P0-3): VEU missing dev + WB1 OFF cleanly returns GPU fallback (0 leaks)");
			(void)SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN, 1ull);

			(void)close(voutFd);
			(void)DestroyLayer(vdev, vlid);
			(void)DestroyVirtualDisplay(vdev);
			(void)SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN, 0ull);
			dijun_vdi_set_veu_sys_ops_for_test(0u, nullptr);
		}
	}

	/* ================= T7: 100ms Histogram SDR2HDR + Adaptive HDR + CB1 2.4 ================= */
	{
		struct dijun_hist_sdr2hdr_ctx hc;
		std::memset(&hc, 0, sizeof(hc));
		check(dijun_hist_sdr2hdr_init(&hc) == 0 && dijun_hist_sdr2hdr_is_enabled(&hc) == 0,
		      "T7.1: Histogram SDR2HDR init ok with reversible switch default OFF");
		check(dijun_sdr2hdr_transition_steps(2u, 0u) == 50u &&
		      dijun_sdr2hdr_transition_steps(0u, 2u) == 30u &&
		      dijun_sdr2hdr_transition_steps(0u, 1u) == 20u,
		      "T7.2: SDR2HDR anti-flicker step counts (2->0:50, 0->2:30, other:20)");

		/* Overflow & zero-div boundary stress */
		uint32_t binsZero[256] = {0};
		uint32_t binsMax[256];
		for (int i = 0; i < 256; i++)
			binsMax[i] = 0xFFFFFFFFu;
		struct dijun_hist_metrics hmZero{}, hmMax{};
		check(dijun_hist_analyze_256(binsZero, 0u, &hmZero) == 0 &&
		      hmZero.total_pixels == 0ull && hmZero.degenerate == 1u,
		      "T7.3: Histogram analyzer handles all-zero bins with 0 div-by-zero");
		check(dijun_hist_analyze_256(binsMax, 0u, &hmMax) == 0 &&
		      hmMax.total_pixels == 256ull * 0xFFFFFFFFull &&
		      hmMax.mean_luma_permille <= 1000u && hmMax.contrast_bin <= 3u,
		      "T7.4: Histogram analyzer handles 256x UINT32_MAX without uint64 overflow");

		/* 100ms rate limit + smooth anti-flicker stepping + P1-2 now_ms==0 fix.
		 * Note: production defaults to o2s_hist_mode=1; opt into legacy heuristic here
		 * specifically to verify the synthetic {10:50k, 245:50k} P2-1A fixture. */
		dijun_hist_sdr2hdr_set_o2s_mode(&hc, 0);
		dijun_hist_sdr2hdr_set_enabled(&hc, 1);
		uint32_t binsBright[256] = {0};
		binsBright[10] = 50000u;
		binsBright[245] = 50000u; /* high contrast span -> high bin */
		check(dijun_hist_sdr2hdr_ingest(&hc, binsBright, 0ull, 0, nullptr) >= 0 &&
		      dijun_hist_sdr2hdr_ingest(&hc, binsBright, 10ull, 0, nullptr) == 0 &&
		      hc.rate_limited_skips == 1u &&
		      dijun_hist_sdr2hdr_ingest(&hc, binsBright, 1000ull, 0, nullptr) >= 0 &&
		      dijun_hist_sdr2hdr_ingest(&hc, binsBright, 1050ull, 0, nullptr) == 0 &&
		      hc.rate_limited_skips == 2u &&
		      dijun_hist_sdr2hdr_ingest(&hc, binsBright, 1100ull, 0, nullptr) >= 0,
		      "T7.5 (P1-2): Histogram ingest enforces 100ms cadence even when first sample is now_ms==0");

		struct dijun_dpu_gamma_cfg g0{}, g1{};
		int stepCount = 0;
		bool gammaMonotonicValid = true;
		while (dijun_hist_sdr2hdr_step(&hc, &g1, nullptr) > 0 && stepCount < 100) {
			if (g1.r[0] > g1.r[256] || g1.g[0] > g1.g[256] || g1.b[0] > g1.b[256])
				gammaMonotonicValid = false;
			stepCount++;
			g0 = g1;
		}
		check(stepCount >= 20 && gammaMonotonicValid && g0.r[256] == 4095u,
		      "T7.6: Anti-flicker 4x385 LUT smoothly steps to valid 12-bit DPU gamma");

		/* 12-state Adaptive HDR Lux/BL hysteresis (SPEC-02 §3.2) */
		struct dijun_adaptive_hdr_cfg ahCfg{};
		ahCfg.hdr_lux_levels[0] = 50u;
		ahCfg.hdr_lux_levels[1] = 300u;
		ahCfg.hdr_lux_levels[2] = 1800u;
		ahCfg.bl_threshold_nits = 400u;
		ahCfg.bl_level0_nits = 220u;
		ahCfg.v2_enable = 1u;
		dijun_adaptive_hdr_set_config(&hc, &ahCfg, 1);
		int lutLowBl = 0, lutHdrDark = 0, lutHdrBright = 0, lutDynHdrBright = 0;
		check(dijun_adaptive_hdr_select_lut(&hc, DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG,
		      500u, 80u, &lutLowBl) == 0 && lutLowBl == -1 &&
		      dijun_adaptive_hdr_select_lut(&hc, DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG,
		      30u, 200u, &lutHdrDark) == 1 && lutHdrDark >= 2 && lutHdrDark <= 11 &&
		      dijun_adaptive_hdr_select_lut(&hc, DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG,
		      2000u, 600u, &lutHdrBright) == 1 && lutHdrBright >= 2 && lutHdrBright <= 11 &&
		      dijun_adaptive_hdr_select_lut(&hc, DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR,
		      2000u, 600u, &lutDynHdrBright) == 1 && lutDynHdrBright >= 2 && lutDynHdrBright <= 11,
		      "T7.7: 12-state Adaptive HDR bypasses <120 nit & maps Lux/BL/DynHdr to LUT 2..11");
		dijun_hist_sdr2hdr_fini(&hc);

		/* PostPQ USR_GAMMA + HIST event + CB1 2.4 read-only linkage inside dijun_vdi */
		struct dijun_vdi hv;
		std::memset(&hv, 0, sizeof(hv));
		check(dijun_vdi_init(&hv) == 0 && dijun_vdi_power_on(&hv) == 0,
		      "T7.8: dijun_vdi init with PostPQ USR_GAMMA & HIST props");
		check(dijun_vdi_register_hist_event(&hv, 1) == 0 &&
		      g_mock.mock_hist_event_registered == 1,
		      "T7.9: DRM_PRIVATE_EVENT_HISTOGRAM register ok");
		dijun_hist_sdr2hdr_set_o2s_mode(&hv.hist_sdr2hdr, 0);
		dijun_hist_sdr2hdr_set_enabled(&hv.hist_sdr2hdr, 1);
		check(dijun_vdi_ingest_dpu_histogram(&hv, binsBright, 2000ull, 1) == 0 &&
		      hv.post_gamma_en == 1 && hv.post_gamma_blob != 0u,
		      "T7.10: 100ms DPU histogram stages DPU_CRTC_POSTPQ_USR_GAMMA blob");

		/* Commit a client frame and verify DPU_CRTC_POSTPQ_USR_GAMMA_EN=1 hits DRM atomic */
		int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		struct dijun_vdi_client_buffer cbuf{cfd, 1440, 3200, 1440 * 4, 12};
		int32_t cf = -1;
		check(dijun_vdi_commit_client(&hv, &cbuf, &cf) == 0 &&
		      g_mock.last_dsi_commit.post_gamma_en_seen == 1 &&
		      g_mock.last_dsi_commit.post_gamma_enable == 1u &&
		      g_mock.last_dsi_commit.post_gamma_blob == hv.post_gamma_blob,
		      "T7.11: Atomic commit programs DPU_CRTC_POSTPQ_USR_GAMMA_EN=1 & blob");
		if (cf >= 0) (void)dijun_sys_close(cf);
		(void)close(cfd);

		/* CB1 2.4 OFF == bit-identical legacy 3DLUT; CB1 2.4 ON == CMv4.0 L8/L9/L10 + Look-ahead DTM */
		struct dijun_dyn_hdr_rpu_meta rpu{};
		rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
		rpu.l1_min_pq = 12u;
		rpu.l1_max_pq = 3400u;
		rpu.l1_avg_pq = 1500u;
		enum dijun_dyn_hdr_route rt = DIJUN_DYN_HDR_ROUTE_NONE;
		check(dijun_vdi_apply_dyn_hdr_3dlut(&hv, 0u, &rpu, &rt) == 0 &&
		      rt == DIJUN_DYN_HDR_ROUTE_HW_3DLUT,
		      "T7.12: Legacy dijun_vdi_apply_dyn_hdr_3dlut baseline");
		uint64_t legacyHash = hv.hw_planes[0].staged_lut3d_hash;
		dijun_vdi_clear_plane_lut3d(&hv, 0u);

		struct dijun_cb1_bridge_report cb1Rep{};
		check(dijun_vdi_apply_dyn_hdr_3dlut_ex(&hv, 0u, &rpu, nullptr, 1ull, 100000ll,
		      &rt, &cb1Rep) == 0 &&
		      hv.hw_planes[0].staged_lut3d_hash == legacyHash,
		      "T7.13: CB1 2.4 switch OFF preserves bit-identical legacy 3DLUT hash");

		dijun_cb1_bridge_set_enabled(&hv.cb1_bridge, 1);
		const char *cb1LibEnv = std::getenv("DIJUN_TEST_CB1_LIB");
		if (cb1LibEnv != nullptr && cb1LibEnv[0] == '/') {
			dijun_cb1_bridge_set_lib_path(&hv.cb1_bridge, cb1LibEnv);
			check(dijun_cb1_bridge_probe_runtime(&hv.cb1_bridge) == 0 &&
			      hv.cb1_bridge.dlopen_verified_cb1_24 == 1 &&
			      std::strncmp(hv.cb1_bridge.engine_tag, "CB1 2.4", 7) == 0,
			      "T7.14a: Live dlopen(libdijun_cb1_dyn_hdr.so) verifies CB1 2.4 engine");
		}
		uint32_t binsDark[256] = {0};
		binsDark[10] = 50000u;
		binsDark[32] = 50000u; /* non-degenerate dark scene (~286 nits) -> bright flash (~1635 nits, >5x jump) */
		check(dijun_vdi_ingest_dpu_histogram(&hv, binsDark, 2200ull, 1) == 0 &&
		      dijun_vdi_ingest_dpu_histogram(&hv, binsBright, 2300ull, 1) == 0,
		      "T7.14b: Histogram pushes 2-frame Look-ahead DTM stats into CB1 2.4 bridge");

		struct dijun_cb1_cmv4_ext_meta cmv4{};
		cmv4.has_l8 = 1u;
		cmv4.l8_trim_slope = 256;
		cmv4.l8_trim_offset = 64;
		cmv4.l8_trim_power = 128;
		cmv4.l8_trim_sat_gain = 192;
		cmv4.enable_l8_mid_clip = 1u;
		cmv4.l8_mid_contrast = 128;
		cmv4.has_l9 = 1u;
		cmv4.l9_primary_index = 1u;
		cmv4.has_l10 = 1u;
		cmv4.l10_min_pq = 12u;
		cmv4.l10_max_pq = 3200u;

		check(dijun_vdi_apply_dyn_hdr_3dlut_ex(&hv, 0u, &rpu, &cmv4, 2ull, 2200000ll,
		      &rt, &cb1Rep) == 0 &&
		      cb1Rep.cb1_24_active == 1u &&
		      cb1Rep.l8_applied == 1u && cb1Rep.l9_applied == 1u && cb1Rep.l10_applied == 1u &&
		      cb1Rep.lookahead_dtm_used == 1u &&
		      (cb1LibEnv == nullptr || cb1LibEnv[0] != '/' || cb1Rep.used_dlopen_lib == 1u) &&
		      hv.hw_planes[0].staged_lut3d_hash != legacyHash &&
		      hv.hw_planes[0].staged_lut3d_cfg != nullptr,
		      "T7.15: CB1 2.4 ON applies CMv4.0 L8/L9/L10 + Look-ahead DTM to 31216B 3DLUT");

		/* P1-2: Dynamic target peak nits change rebuilds CB1 2.4 DTM config */
		{
			uint64_t hashPeak1700 = hv.hw_planes[0].staged_lut3d_hash;
			struct dijun_dyn_hdr_rpu_meta rpu800 = rpu;
			rpu800.target_max_nits = 800u;
			struct dijun_cb1_cmv4_ext_meta cmv4NoL10 = cmv4;
			cmv4NoL10.has_l10 = 0u;
			struct dijun_cb1_bridge_report cb1Rep800{};
			check(dijun_vdi_apply_dyn_hdr_3dlut_ex(&hv, 0u, &rpu800, &cmv4NoL10, 3ull, 2300000ll,
			      &rt, &cb1Rep800) == 0 &&
			      std::fabs(hv.cb1_bridge.dtm_cfg_target_peak_nits - 800.0f) < 1.0f &&
			      hv.hw_planes[0].staged_lut3d_hash != hashPeak1700,
			      "T7.15b (P1-2): CB1 2.4 dynamically rebuilds DTM on target_max_nits change (1700->800)");
		}

		/* P0-4: Production dijun_vdi_update_adaptive_hdr_state selects valid LUT 2..11 */
		{
			dijun_adaptive_hdr_set_config(&hv.hist_sdr2hdr, &ahCfg, 1);
			hv.hdr_meta_active = 1;
			hv.truetone_sample_valid = 1u;
			hv.truetone_last_lux = 2000u;
			hv.last_hw_bl_dbv = 3000u;
			int selLut = dijun_vdi_update_adaptive_hdr_state(&hv);
			check(selLut >= 2 && selLut <= 11 && hv.adaptive_hdr_last_lut_id == selLut,
			      "T7.15c (P0-4): Production dijun_vdi_update_adaptive_hdr_state selects LUT 2..11");
		}

		/* Verify 289-row zero-padding & 12-bit bounds on CB1 2.4 3DLUT */
		bool lutPadOk = true;
		const struct dijun_dpu_lut_3d_cfg *lut = hv.hw_planes[0].staged_lut3d_cfg;
		for (uint32_t row = 0; row < DIJUN_DPU_LUT_3D_ROWS && lutPadOk; row++) {
			uint32_t base = row * DIJUN_DPU_LUT_3D_ROW_STRIDE;
			for (uint32_t k = 0; k < DIJUN_DPU_LUT_3D_ROW_ACTIVE; k++) {
				if (lut->lut_3d[base + k] > DIJUN_DPU_LUT_3D_MAX_VAL)
					lutPadOk = false;
			}
			if (lut->lut_3d[base + 51u] != 0u ||
			    lut->lut_3d[base + 52u] != 0u ||
			    lut->lut_3d[base + 53u] != 0u)
				lutPadOk = false;
		}
		check(lutPadOk, "T7.16: CB1 2.4 3DLUT satisfies 12-bit range & 289-row 3-u16 zero pad");

		/* Encrypted DRM still rejected (-EACCES) with CB1 2.4 enabled */
		rpu.is_encrypted_drm = 1u;
		check(dijun_vdi_apply_dyn_hdr_3dlut_ex(&hv, 0u, &rpu, &cmv4, 3ull, 2400000ll,
		      &rt, &cb1Rep) == -EACCES && rt == DIJUN_DYN_HDR_ROUTE_REJECT_DRM,
		      "T7.17: CB1 2.4 bridge still strictly rejects encrypted DRM (-EACCES)");

		dijun_vdi_fini(&hv);
		check(g_mock.mock_hist_event_registered == 0,
		      "T7.18: dijun_vdi_fini unregisters HIST event and cleans gamma/CB1 resources");

		/* P0-4 End-to-End: SetDisplayProperty(HIST_SDR2HDR_EN=1, CB1_24_EN=1) ->
		 * atomic commit emits 80B DPU_CRTC_POSTPQ_HIST + READ_MODE=1 ->
		 * DRM_PRIVATE_EVENT_HISTOGRAM -> VSync thread -> GETPROPBLOB 1024B -> USR_GAMMA + Adaptive HDR ->
		 * Commit() with DMTA DynHdr RPU + Cb1Cmv4ExtMeta passes real non-null cmv4 */
		{
			static std::atomic<int> g_vblankHits{0};
			g_vblankHits.store(0);
			auto vbCb = [](unsigned int seq, uint64_t ns, void *data) {
				(void)seq; (void)ns; (void)data;
				g_vblankHits.fetch_add(1, std::memory_order_relaxed);
			};
			(void)RegDisplayVBlankCallback(0u, vbCb, nullptr);
			(void)SetDisplayVsyncEnabled(0u, true);

			g_mock.post_hist_blob_created_seen = 0;
			g_mock.last_post_hist_blob_len = 0u;
			check(SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_HIST_SDR2HDR_EN, 1ull) == 0 &&
			      SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_CB1_24_EN, 1ull) == 0 &&
			      g_mock.mock_hist_event_registered == 1 &&
			      g_mock.post_hist_blob_created_seen == 1 &&
			      g_mock.last_post_hist_blob_len == 80u,
			      "T7.19 (P0-4): Enabling HIST_SDR2HDR creates 80B DPU_CRTC_POSTPQ_HIST blob & registers event");

			/* Commit primary frame -> verify atomic CRTC props emit 80B blob & READ_MODE=ALWAYS */
			int pfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh pbh(pfd, 1440, 3200, 1440 * 4, 12, 0ULL);
			(void)SetDisplayClientBuffer(0u, *pbh.p, -1);
			(void)close(pfd);
			int32_t pf0 = -1;
			check(Commit(0u, pf0) == 0 &&
			      g_mock.last_dsi_commit.post_hist_blob != 0u &&
			      g_mock.last_dsi_commit.post_hist_read_mode_seen == 1 &&
			      g_mock.last_dsi_commit.post_hist_read_mode == DIJUN_HIST_READ_ALWAYS,
			      "T7.20 (P0-4): Atomic commit emits DPU_CRTC_POSTPQ_HIST + HIST_READ_MODE=ALWAYS");
			if (pf0 >= 0) (void)dijun_sys_close(pf0);
			DrainReleaseFences(0u);

			/* Inject kernel DRM_PRIVATE_EVENT_HISTOGRAM (4B blob_id) into DRM fd pipe */
			int vbBefore = g_vblankHits.load();
			uint32_t histBefore = 0u, gammaBefore = 0u;
			dijun_vdi_get_p2_1a_stats_for_test(0u, nullptr, nullptr,
				&histBefore, &gammaBefore, nullptr, nullptr);
			/* Inject 2 debounced o2s-mode histogram events (>=100ms apart) so default o2s_hist_mode=1
			 * transitions bin 0 -> bin 2 and drives GETPROPBLOB 1024B -> USR_GAMMA end-to-end. */
			uint32_t binsO2s[256] = {0};
			binsO2s[30] = 50000u;
			binsO2s[90] = 50000u;
			mock_emit_hist_event(9001u, binsO2s);
			std::this_thread::sleep_for(std::chrono::milliseconds(115));
			mock_emit_hist_event(9001u, binsO2s);
			uint32_t histAfter = histBefore, gammaAfter = gammaBefore;
			for (int wait = 0; wait < 80; wait++) {
				dijun_vdi_get_p2_1a_stats_for_test(0u, nullptr, nullptr,
					&histAfter, &gammaAfter, nullptr, nullptr);
				if (histAfter >= histBefore + 2u && gammaAfter > gammaBefore)
					break;
				std::this_thread::sleep_for(std::chrono::milliseconds(5));
			}
			check(histAfter > histBefore && gammaAfter > gammaBefore &&
			      g_vblankHits.load() == vbBefore,
			      "T7.21 (P0-4): VSync loop reads DRM_PRIVATE_EVENT_HISTOGRAM -> GETPROPBLOB 1024B -> USR_GAMMA (0 spurious VBlank)");

			/* Verify Commit() passes real non-null Cb1Cmv4ExtMeta into dijun_vdi_apply_dyn_hdr_3dlut_ex() */
			uint32_t cmv4Before = 0u;
			dijun_vdi_get_p2_1a_stats_for_test(0u, nullptr, nullptr,
				nullptr, nullptr, nullptr, &cmv4Before);
			/* Create real memfd with DMTA v4 tail carrying DynHdr Profile 8.1 route */
			int dyn_hdrFd = memfd_create("p2_1a_dyn_hdr_cmv4", MFD_CLOEXEC);
			if (dyn_hdrFd >= 0) {
				const size_t bufSz = 4096u * 3u;
				(void)ftruncate(dyn_hdrFd, static_cast<off_t>(bufSz));
				std::vector<uint8_t> dmta(4096u, 0u);
				auto *u32 = reinterpret_cast<uint32_t *>(dmta.data());
				u32[0] = 0x444D5441u; /* 'DMTA' */
				u32[1] = 4u;          /* version 4 */
				u32[3] = 2u;          /* even seq */
				u32[8] = 0x444F5652u; /* kDmtaKeyDynHdrRoute */
				u32[9] = (8u << 16) | 0u; /* len=8, off=0 */
				u32[10] = 1u;         /* valid */
				const size_t arenaOff = 32u + 32u * 12u;
				uint32_t rProf = 81u, rRoute = 1u;
				std::memcpy(dmta.data() + arenaOff + 0u, &rProf, 4u);
				std::memcpy(dmta.data() + arenaOff + 4u, &rRoute, 4u);
				(void)pwrite(dyn_hdrFd, dmta.data(), dmta.size(), static_cast<off_t>(bufSz - 4096u));

				LayerInfo dli{};
				dli.width = 1920; dli.height = 1080;
				dli.type = V1_0::LAYER_TYPE_GRAPHIC;
				dli.bpp = 16;
				dli.pixFormat = static_cast<V1_0::PixelFormat>(35); /* P010 */
				uint32_t dlid = 0u;
				check(CreateLayer(0u, dli, dlid) == 0,
				      "T7.22a (P0-4): Create P010 DynHdr layer");
				IRect dsrc{0, 0, 1920, 1080};
				IRect ddst{0, 0, 1440, 810};
				(void)SetLayerRegion(0u, dlid, ddst);
				(void)SetLayerCrop(0u, dlid, dsrc);
				(void)SetLayerZorder(0u, dlid, 0u);
				LayerAlpha da{true, false, 255, 255, 0};
				(void)SetLayerAlpha(0u, dlid, da);
				(void)SetLayerCompositionType(0u, dlid, V1_0::COMPOSITION_DEVICE);
				(void)SetLayerBlendType(0u, dlid, V1_0::BLEND_NONE);
				ScopedBh dbh(dyn_hdrFd, 1920, 1080, 1920 * 2, 35, 0ULL);
				dbh.p->size = static_cast<int32_t>(bufSz);
				(void)SetLayerBuffer(0u, dlid, *dbh.p, -1);
				std::vector<int8_t> cmv4Vec(sizeof(cmv4));
				std::memcpy(cmv4Vec.data(), &cmv4, sizeof(cmv4));
				check(SetLayerPerFrameParameter(0u, dlid, "Cb1Cmv4ExtMeta", cmv4Vec) == 0,
				      "T7.22b (P0-4): SetLayerPerFrameParameter(Cb1Cmv4ExtMeta) accepted");
				bool dNeedFlush = true;
				int32_t dPf = -1;
				check(PrepareDisplayLayers(0u, dNeedFlush) == 0 && !dNeedFlush &&
				      Commit(0u, dPf) == 0,
				      "T7.22c (P0-4): DynHdr Commit with Cb1Cmv4ExtMeta succeeds");
				uint32_t cmv4After = 0u;
				dijun_vdi_get_p2_1a_stats_for_test(0u, nullptr, nullptr,
					nullptr, nullptr, nullptr, &cmv4After);
				check(cmv4After > cmv4Before,
				      "T7.22d (P0-4): Commit passed real non-null cmv4 into dijun_vdi_apply_dyn_hdr_3dlut_ex");
				if (dPf >= 0) (void)dijun_sys_close(dPf);
				DrainReleaseFences(0u);
				(void)DestroyLayer(0u, dlid);
				(void)close(dyn_hdrFd);
			}

			/* Turn off HIST & CB1 2.4 cleanly */
			check(SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_HIST_SDR2HDR_EN, 0ull) == 0 &&
			      SetDisplayProperty(0u, DIJUN_DISP_PROP_DPU_CB1_24_EN, 0ull) == 0 &&
			      g_mock.mock_hist_event_registered == 0,
			      "T7.23 (P0-4): Disabling HIST_SDR2HDR & CB1_24 unregisters event & frees 80B blob");
			(void)SetDisplayVsyncEnabled(0u, false);
		}
	}

	/* ================= T8: True Shared-Object Multi-Writer + Multi-Reader TSan Stress (P0-5) ================= */
	{
		MockVeuState ms{};
		struct dijun_veu_sys_ops vops{
			mock_veu_open, mock_veu_close, mock_veu_ioctl,
			mock_veu_mmap, mock_veu_munmap, &ms
		};
		struct dijun_veu_ctx veu;
		struct dijun_hist_sdr2hdr_ctx hc;
		struct dijun_cb1_bridge_ctx cb1;
		std::memset(&veu, 0, sizeof(veu));
		std::memset(&hc, 0, sizeof(hc));
		std::memset(&cb1, 0, sizeof(cb1));
		(void)dijun_veu_init(&veu, &vops);
		dijun_veu_set_enabled(&veu, 1);
		(void)dijun_hist_sdr2hdr_init(&hc);
		dijun_hist_sdr2hdr_set_enabled(&hc, 1);
		dijun_adaptive_hdr_set_config(&hc, nullptr, 1);
		(void)dijun_cb1_bridge_init(&cb1);
		dijun_cb1_bridge_set_enabled(&cb1, 1);

		std::atomic<int> mtErrors{0};
		std::atomic<int> readyCnt{0};
		std::atomic<int> goFlag{0};
		constexpr int kThreads = 7;
		auto barrierWait = [&]() {
			readyCnt.fetch_add(1, std::memory_order_acq_rel);
			while (goFlag.load(std::memory_order_acquire) == 0)
				std::this_thread::yield();
		};
		int dmabufA = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int dmabufB = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

		std::thread tA([&]() {
			barrierWait();
			for (int i = 0; i < 40; i++) {
				uint64_t val = 0;
				(void)SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC, static_cast<uint64_t>(i & 1));
				(void)SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_GIR_POLICY, static_cast<uint64_t>(i % 3));
				(void)SetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DBI_RAW, 999ull); /* malformed */
				(void)GetDisplayProperty(0, DIJUN_DISP_PROP_MI_DISP_DC, val);
			}
		});
		/* Shared-object VEU writer (set_enabled / set_power_mode) racing against VEU reader/submitter */
		std::thread tVeuW([&]() {
			barrierWait();
			for (int i = 0; i < 60; i++) {
				dijun_veu_set_enabled(&veu, i & 1);
				(void)dijun_veu_is_enabled(&veu);
				(void)dijun_veu_set_power_mode(&veu, (i % 3) == 0 ? 0 : 1);
			}
			dijun_veu_set_enabled(&veu, 1);
		});
		std::thread tVeuR([&]() {
			barrierWait();
			int64_t ids[128];
			for (int i = 0; i < 128; i++) ids[i] = i + 1;
			for (int i = 0; i < 60; i++) {
				(void)dijun_veu_is_enabled(&veu);
				int rcBad = dijun_veu_present_nodes(&veu, 2u, ids, 128u, 0, 4200ull, 0u);
				if (rcBad != -EINVAL)
					mtErrors.fetch_add(1);
				struct dijun_veu_surface inS{};
				inS.dmabuf_fd = dmabufA;
				inS.drm_fourcc = DRM_FORMAT_NV12;
				inS.width = 640u; inS.height = 480u; inS.stride = 640u;
				inS.crop_w = 640; inS.crop_h = 480;
				inS.rotation = DRM_MODE_ROTATE_0;
				struct dijun_veu_surface outS{};
				outS.dmabuf_fd = dmabufB;
				outS.drm_fourcc = DRM_FORMAT_ABGR8888;
				outS.width = 640u; outS.height = 480u; outS.stride = 640u * 4u;
				outS.crop_w = 640; outS.crop_h = 480;
				struct dijun_veu_job j{&inS, 1u, outS, 4200ull};
				struct dijun_veu_job_result r{};
				int rc = dijun_veu_submit_2d(&veu, &j, &r);
				if (rc != 0 && rc != -EBUSY && rc != -EOPNOTSUPP)
					mtErrors.fetch_add(1);
			}
		});
		/* Shared-object Hist writer (set_enabled / adaptive_hdr_set_config) racing against Hist reader/stepper */
		std::thread tHistW([&]() {
			barrierWait();
			for (int i = 0; i < 80; i++) {
				dijun_hist_sdr2hdr_set_enabled(&hc, i & 1);
				dijun_adaptive_hdr_set_config(&hc, nullptr, (i >> 1) & 1);
				(void)dijun_hist_sdr2hdr_is_enabled(&hc);
			}
		});
		std::thread tHistR([&]() {
			barrierWait();
			uint32_t bins[256];
			struct dijun_dpu_gamma_cfg g{};
			for (int i = 0; i < 80; i++) {
				for (int b = 0; b < 256; b++)
					bins[b] = static_cast<uint32_t>((i * 13 + b) & 0x3FF);
				(void)dijun_hist_sdr2hdr_is_enabled(&hc);
				(void)dijun_hist_sdr2hdr_ingest(&hc, bins, static_cast<uint64_t>(i) * 100ull, 0, nullptr);
				(void)dijun_hist_sdr2hdr_step(&hc, &g, nullptr);
				int lutId = 0;
				(void)dijun_adaptive_hdr_select_lut(&hc, 1u, static_cast<uint32_t>(i * 40), 300u, &lutId);
			}
		});
		/* Shared-object CB1 writer (set_enabled) racing against CB1 push/build reader */
		std::thread tCb1W([&]() {
			barrierWait();
			for (int i = 0; i < 60; i++) {
				dijun_cb1_bridge_set_enabled(&cb1, i & 1);
				(void)dijun_cb1_bridge_is_enabled(&cb1);
			}
		});
		std::thread tCb1R([&]() {
			barrierWait();
			struct dijun_dyn_hdr_display_cfg dcfg{};
			dijun_dyn_hdr_cfg_seed_defaults(&dcfg);
			struct dijun_dyn_hdr_rpu_meta rpu{};
			rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
			rpu.l1_min_pq = 12u;
			rpu.l1_max_pq = 3200u;
			rpu.l1_avg_pq = 1400u;
			auto *lut = static_cast<struct dijun_dpu_lut_3d_cfg *>(
				std::calloc(1u, sizeof(struct dijun_dpu_lut_3d_cfg)));
			for (int i = 0; i < 24; i++) {
				(void)dijun_cb1_bridge_is_enabled(&cb1);
				struct dijun_hist_metrics hm{};
				hm.total_pixels = 100000ull;
				hm.mean_luma_permille = 400u;
				hm.peak_p99_permille = 850u;
				(void)dijun_cb1_bridge_push_hist_stats(&cb1, &hm,
					static_cast<uint64_t>(i + 1), static_cast<int64_t>(i) * 16667ll, 1700.0f);
				struct dijun_cb1_bridge_report rep{};
				int rc = dijun_cb1_bridge_build_hw_lut3d(&cb1, &rpu, nullptr, &dcfg,
					static_cast<uint64_t>(i + 1), static_cast<int64_t>(i) * 16667ll,
					lut, &rep);
				if (rc != 0 && rc != -EOPNOTSUPP)
					mtErrors.fetch_add(1);
			}
			std::free(lut);
		});

		while (readyCnt.load(std::memory_order_acquire) < kThreads)
			std::this_thread::yield();
		goFlag.store(1, std::memory_order_release);

		tA.join();
		tVeuW.join();
		tVeuR.join();
		tHistW.join();
		tHistR.join();
		tCb1W.join();
		tCb1R.join();

		check(mtErrors.load() == 0 && ms.live_nodes == 0 && ms.live_iommu_maps == 0 &&
		      ms.header_corrupted == 0 && ms.sync_abi_errors == 0,
		      "T8.1 (P0-5): 7-thread barrier shared-object TSan stress passes with 0 races/errors/leaks");

		dijun_cb1_bridge_fini(&cb1);
		dijun_hist_sdr2hdr_fini(&hc);
		dijun_veu_fini(&veu);
		(void)close(dmabufA);
		(void)close(dmabufB);
	}

	std::printf("SUMMARY P2-1A checks=%d fails=%d\n", g_checks.load(), g_fails.load());
	return g_fails.load() == 0 ? 0 : 1;
}
