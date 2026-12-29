/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_veu_offload.h - Independent XRING O1 ADE/VEU 2D hardware offload engine.
 *
 * Implements direct userspace driving of /dev/graphics/{gcb_wb,cmdlist,dpu_iommu}
 * across all 7 SPEC-02 ioctls with O_CLOEXEC on every open, strict 544px stripe
 * partitioning, <8x up / <=4x down same-direction scaling, AFBC 16x16 & 32x8 split
 * validation, DRM is_sec enforcement, DDR bandwidth floor (>=4200), and HARD
 * WB_PRESENT_MAX_NODES == 127U limit (rejecting >=128 with -EINVAL).
 *
 * Reversible default-safe switch: disabled by default (enabled=0); missing device
 * nodes or unsupported formats gracefully fall back without crashing or leaking FDs.
 */
#ifndef DIJUN_VEU_OFFLOAD_H
#define DIJUN_VEU_OFFLOAD_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "uapi/dijun_drm_uapi.h"
#include "uapi/dijun_gcb_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VEU_MAX_INPUT_LAYERS   1u    /* Single hardware RDMA path (0x0580) per VEU O1 pipe */
#define DIJUN_VEU_MAX_STRIPE_WIDTH   544u  /* 0x220 px per SPEC-02 §1.4 */
#define DIJUN_VEU_SCALE_UP_SHIFT     3u    /* strictly < 8x ((src << 3) > dst) */
#define DIJUN_VEU_SCALE_DOWN_SHIFT   2u    /* <= 4x ((src >> 2) <= dst) */
#define DIJUN_VEU_MIN_DDR_BANDWIDTH  4200u /* 0x1068 per SPEC-02 §1.4 */
#define DIJUN_VEU_MAX_PERF_LEVEL     2

struct dijun_veu_sys_ops {
	int   (*open_fn)(const char *path, int flags, void *user);
	int   (*close_fn)(int fd, void *user);
	int   (*ioctl_fn)(int fd, unsigned long req, void *arg, void *user);
	void *(*mmap_fn)(void *addr, size_t len, int prot, int flags, int fd, long off, void *user);
	int   (*munmap_fn)(void *addr, size_t len, void *user);
	void  *user;
};

struct dijun_veu_fmt_desc {
	uint32_t drm_fourcc;
	uint8_t  veu_fmt;
	uint8_t  afbc_ok;
	uint8_t  is_yuv;
	uint8_t  uv_swap;
	uint8_t  plane_num;
	uint8_t  bpp_bytes;
	uint8_t  bpp_bits;
	uint8_t  pad;
};

struct dijun_veu_surface {
	int32_t  dmabuf_fd;
	uint32_t drm_fourcc;
	uint64_t modifier;    /* 0 = linear, or DRM_FORMAT_MOD_ARM_AFBC(...) */
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t plane_offsets[DIJUN_DKSM_IOMMU_PLANE_MAX];
	int32_t  crop_x;
	int32_t  crop_y;
	int32_t  crop_w;
	int32_t  crop_h;
	uint32_t rotation;    /* DRM_MODE_ROTATE_* | DRM_MODE_REFLECT_* */
	int32_t  color_space; /* 0=BT709/sRGB, 1=BT601, 2=BT2020_HLG, 3=BT2020_PQ */
	int32_t  perf_level;  /* 0..2 */
	uint8_t  is_sec;      /* 1 = DRM protected buffer */
	uint8_t  pad[3];
};

struct dijun_veu_job {
	const struct dijun_veu_surface *inputs;
	uint32_t input_count; /* Strictly 1 (single hardware RDMA path 0x0580; >1 rejected -EINVAL) */
	struct dijun_veu_surface output;
	uint64_t ddr_bandwidth_hint;
};

struct dijun_veu_job_result {
	uint32_t stripe_count;
	uint32_t node_count;
	int32_t  perf_level;
	uint64_t ddr_bandwidth;
	uint8_t  is_sec;
	uint8_t  used_pattern_dither;
	uint8_t  used_2d_scaler;
	uint8_t  used_csc;
};

struct dijun_veu_ctx {
	pthread_mutex_t mu;
	int      initialized;
	int      enabled;        /* Reversible switch: 0 = disabled (default safe), 1 = enabled */
	int      power_on;
	int      wb_fd;
	int      cmdlist_fd;
	int      iommu_fd;
	void    *cmdlist_pool_map;
	uint32_t cmdlist_pool_size;
	uint8_t  dpu_ch_count;
	uint8_t  dpu_start_ch;
	uint8_t  veu_ch_count;
	uint8_t  veu_start_ch;
	uint32_t jobs_submitted;
	uint32_t jobs_failed;
	uint32_t fallback_count;
	uint32_t busy_rejects;
	struct dijun_veu_sys_ops ops;
};

/* Format & geometry validators (pure functions, testable offline without hardware) */
const struct dijun_veu_fmt_desc *dijun_veu_find_rdma_fmt(uint32_t drm_fourcc);
const struct dijun_veu_fmt_desc *dijun_veu_find_wdma_fmt(uint32_t drm_fourcc);
int dijun_veu_validate_afbc(const struct dijun_veu_fmt_desc *desc, uint64_t modifier,
	uint32_t width, uint32_t height);
int dijun_veu_validate_scale(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h);
int dijun_veu_validate_surface(const struct dijun_veu_surface *surf, int is_output);
int dijun_veu_compute_stripe_count(uint32_t src_w, uint32_t dst_w, uint32_t *out_stripes);
int dijun_veu_validate_present_info(const struct dijun_wb_present_info *info);

/* Lifecycle & runtime control */
int  dijun_veu_init(struct dijun_veu_ctx *ctx, const struct dijun_veu_sys_ops *ops_override);
void dijun_veu_fini(struct dijun_veu_ctx *ctx);
void dijun_veu_set_sys_ops(struct dijun_veu_ctx *ctx, const struct dijun_veu_sys_ops *ops_override);
void dijun_veu_set_enabled(struct dijun_veu_ctx *ctx, int enable);
int  dijun_veu_is_enabled(const struct dijun_veu_ctx *ctx);
int  dijun_veu_set_power_mode(struct dijun_veu_ctx *ctx, int on);

/* Direct low-level present enforcing WB_PRESENT_MAX_NODES == 127U */
int dijun_veu_present_nodes(struct dijun_veu_ctx *ctx,
	uint32_t stripe_count, const int64_t *node_ids, uint32_t node_count,
	int32_t perf_level, uint64_t ddr_bandwidth, uint8_t is_sec);

/* Full 2D offload pipeline (7 ioctls, atomic cleanup on failure, graceful fallback) */
int dijun_veu_submit_2d(struct dijun_veu_ctx *ctx,
	const struct dijun_veu_job *job,
	struct dijun_veu_job_result *out_res);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VEU_OFFLOAD_H */
