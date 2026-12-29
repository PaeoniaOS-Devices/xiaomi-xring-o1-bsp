/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_veu_offload.c - Independent XRING O1 ADE/VEU 2D hardware offload engine.
 *
 * Zero libm, zero abort/assert/exit/fchmod, O_CLOEXEC enforced on all device opens.
 * Strictly enforces WB_PRESENT_MAX_NODES == 127U (compile-time + runtime -EINVAL).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_veu_offload.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

/* Compile-time lock aligned with xring_gcb_uapi.h & veu_wb.c */
_Static_assert(DIJUN_WB_PRESENT_MAX_NODES == 127u,
	"VEU WB_PRESENT_MAX_NODES must stay strictly locked at 127U");
_Static_assert(DIJUN_WB_PRESENT_MAX_STRIPES == 40u,
	"VEU WB_PRESENT_MAX_STRIPES must stay strictly locked at 40U");
_Static_assert(DIJUN_VEU_MAX_INPUT_LAYERS == 1u,
	"VEU O1 hardware exposes a single RDMA path; multi-input jobs must be rejected");
_Static_assert(sizeof(struct dijun_cmdlist_header) == DIJUN_CMDLIST_HEADER_SIZE,
	"cmdlist_header must be 16B");
_Static_assert(sizeof(struct dijun_cmdlist_item) == 16u,
	"cmdlist_item must be 16B");

/* Default POSIX syscall backend (strict O_CLOEXEC on every open) */
static int veu_posix_open(const char *path, int flags, void *user)
{
	(void)user;
	if (path == NULL) {
		errno = EINVAL;
		return -1;
	}
	return open(path, flags | O_CLOEXEC);
}

static int veu_posix_close(int fd, void *user)
{
	(void)user;
	return close(fd);
}

static int veu_posix_ioctl(int fd, unsigned long req, void *arg, void *user)
{
	(void)user;
	return ioctl(fd, req, arg);
}

static void *veu_posix_mmap(void *addr, size_t len, int prot, int flags,
	int fd, long off, void *user)
{
	(void)user;
	return mmap(addr, len, prot, flags, fd, (off_t)off);
}

static int veu_posix_munmap(void *addr, size_t len, void *user)
{
	(void)user;
	return munmap(addr, len);
}

static const struct dijun_veu_sys_ops k_veu_posix_ops = {
	.open_fn   = veu_posix_open,
	.close_fn  = veu_posix_close,
	.ioctl_fn  = veu_posix_ioctl,
	.mmap_fn   = veu_posix_mmap,
	.munmap_fn = veu_posix_munmap,
	.user      = NULL,
};

static int veu_ioctl_retry(const struct dijun_veu_ctx *ctx, int fd,
	unsigned long req, void *arg)
{
	int tries = 0;

	if (ctx == NULL || fd < 0 || ctx->ops.ioctl_fn == NULL)
		return -EBADF;
	for (;;) {
		int r;

		errno = 0;
		r = ctx->ops.ioctl_fn(fd, req, arg, ctx->ops.user);
		if (r == 0)
			return 0;
		if (errno == EINTR && tries++ < 4)
			continue;
		return (errno != 0) ? -errno : -EIO;
	}
}

/* SPEC-02 §1.6: 32 RDMA input pixel formats */
static const struct dijun_veu_fmt_desc k_veu_rdma_fmts[] = {
	{ DRM_FORMAT_RGBA8888,    6u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGRA8888,    7u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_RGBX8888,    10u, 1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGRX8888,    11u, 1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_ABGR8888,    5u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_ARGB8888,    4u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_XBGR8888,    9u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_XRGB8888,    8u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_RGB888,      12u, 1u, 0u, 0u, 1u, 3u, 24u, 0u },
	{ DRM_FORMAT_BGR888,      13u, 1u, 0u, 0u, 1u, 3u, 24u, 0u },
	{ DRM_FORMAT_RGB565,      22u, 1u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_BGR565,      23u, 1u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_RGBA5551,    14u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_BGRA5551,    15u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_ARGB1555,    17u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_ABGR1555,    16u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_RGBX5551,    18u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_BGRX5551,    19u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_XRGB1555,    21u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_XBGR1555,    20u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_RGBA1010102, 2u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGRA1010102, 3u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_ARGB2101010, 0u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_ABGR2101010, 1u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_NV12,        37u, 1u, 1u, 0u, 2u, 1u, 12u, 0u },
	{ DRM_FORMAT_NV21,        37u, 1u, 1u, 1u, 2u, 1u, 12u, 0u },
	{ DRM_FORMAT_P010,        40u, 1u, 1u, 0u, 2u, 2u, 16u, 0u },
	{ DRM_FORMAT_P016,        40u, 1u, 1u, 1u, 2u, 2u, 16u, 0u },
	{ DRM_FORMAT_YUV420,      38u, 0u, 1u, 0u, 3u, 1u, 12u, 0u },
	{ DRM_FORMAT_YVU420,      38u, 0u, 1u, 1u, 3u, 1u, 12u, 0u },
	{ DRM_FORMAT_YUYV,        34u, 0u, 1u, 0u, 1u, 2u, 16u, 0u },
	{ DIJUN_FOURCC('Y', 'V', 'Y', 'U'), 35u, 0u, 1u, 0u, 1u, 2u, 16u, 0u },
};

/* SPEC-02 §1.6: WDMA output pixel formats (AFBC only on AB24/BG24/BG16/AB30/NV12/P010) */
static const struct dijun_veu_fmt_desc k_veu_wdma_fmts[] = {
	{ DRM_FORMAT_ABGR8888,    5u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGR888,      13u, 1u, 0u, 0u, 1u, 3u, 24u, 0u },
	{ DRM_FORMAT_BGR565,      23u, 1u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_ABGR2101010, 1u,  1u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_NV12,        25u, 1u, 1u, 0u, 2u, 1u, 12u, 0u },
	{ DRM_FORMAT_P010,        27u, 1u, 1u, 0u, 2u, 2u, 16u, 0u },
	{ DRM_FORMAT_RGBA8888,    6u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGRA8888,    7u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_ARGB8888,    4u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_XBGR8888,    9u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_XRGB8888,    8u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGRX8888,    11u, 0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_RGB888,      12u, 0u, 0u, 0u, 1u, 3u, 24u, 0u },
	{ DRM_FORMAT_RGB565,      22u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_RGBA5551,    18u, 0u, 0u, 0u, 1u, 2u, 16u, 0u },
	{ DRM_FORMAT_RGBA1010102, 2u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_BGRA1010102, 3u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_ARGB2101010, 0u,  0u, 0u, 0u, 1u, 4u, 32u, 0u },
	{ DRM_FORMAT_NV21,        24u, 0u, 1u, 1u, 2u, 1u, 12u, 0u },
	{ DRM_FORMAT_P016,        26u, 0u, 1u, 1u, 2u, 2u, 16u, 0u },
};

const struct dijun_veu_fmt_desc *dijun_veu_find_rdma_fmt(uint32_t drm_fourcc)
{
	size_t i;

	for (i = 0u; i < sizeof(k_veu_rdma_fmts) / sizeof(k_veu_rdma_fmts[0]); i++) {
		if (k_veu_rdma_fmts[i].drm_fourcc == drm_fourcc)
			return &k_veu_rdma_fmts[i];
	}
	return NULL;
}

const struct dijun_veu_fmt_desc *dijun_veu_find_wdma_fmt(uint32_t drm_fourcc)
{
	size_t i;

	for (i = 0u; i < sizeof(k_veu_wdma_fmts) / sizeof(k_veu_wdma_fmts[0]); i++) {
		if (k_veu_wdma_fmts[i].drm_fourcc == drm_fourcc)
			return &k_veu_wdma_fmts[i];
	}
	return NULL;
}

int dijun_veu_validate_afbc(const struct dijun_veu_fmt_desc *desc, uint64_t modifier,
	uint32_t width, uint32_t height)
{
	uint64_t vendor;
	uint64_t mtype;
	uint64_t sbl;
	int has_split;
	int has_ytr;

	if (desc == NULL)
		return -EINVAL;
	if (modifier == DRM_FORMAT_MOD_LINEAR)
		return 0;
	if (desc->afbc_ok == 0u)
		return -ENOTSUP;

	vendor = (modifier >> 56) & 0xFFull;
	mtype = (modifier >> 52) & 0x0Full;
	if (vendor != DRM_FORMAT_MOD_VENDOR_ARM || mtype != DRM_FORMAT_MOD_ARM_TYPE_AFBC)
		return -ENOTSUP;
	if ((modifier & AFBC_FORMAT_MOD_SPARSE) != 0ull)
		return -ENOTSUP;

	sbl = modifier & AFBC_FORMAT_MOD_BLOCK_SIZE_MASK;
	has_split = (modifier & AFBC_FORMAT_MOD_SPLIT) != 0ull ? 1 : 0;
	has_ytr = (modifier & AFBC_FORMAT_MOD_YTR) != 0ull ? 1 : 0;

	if (desc->is_yuv && has_ytr)
		return -EINVAL;

	if (desc->drm_fourcc == DRM_FORMAT_YUYV ||
	    desc->drm_fourcc == DIJUN_FOURCC('Y', 'V', 'Y', 'U')) {
		if (has_ytr)
			return -EINVAL;
		if (sbl == AFBC_FORMAT_MOD_BLOCK_SIZE_32x8 && has_split)
			return -EINVAL;
	}

	if (sbl == AFBC_FORMAT_MOD_BLOCK_SIZE_16x16) {
		if (width < 16u || height < 16u)
			return -EINVAL;
		return 0;
	}
	if (sbl == AFBC_FORMAT_MOD_BLOCK_SIZE_32x8) {
		if (width < 32u || height < 8u)
			return -EINVAL;
		/* SPEC-02 §1.4: bpp >= 17 requires split; bpp <= 16 forbids split */
		if (desc->bpp_bits >= 17u && !has_split)
			return -EINVAL;
		if (desc->bpp_bits < 17u && has_split)
			return -EINVAL;
		return 0;
	}
	return -ENOTSUP;
}

int dijun_veu_validate_scale(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h)
{
	int up_x;
	int down_x;
	int up_y;
	int down_y;

	if (src_w == 0u || src_h == 0u || dst_w == 0u || dst_h == 0u)
		return -EINVAL;
	if (src_w > 4096u || src_h > 4096u || dst_w > 4096u || dst_h > 4096u)
		return -EINVAL;
	if (src_w == dst_w && src_h == dst_h)
		return 0;

	if (src_w < 10u || src_h < 10u || dst_w < 4u || dst_h < 4u)
		return -EINVAL;

	/* SPEC-02 §1.4: same-direction constraint across X and Y axes */
	up_x = (dst_w > src_w) ? 1 : 0;
	down_x = (dst_w < src_w) ? 1 : 0;
	up_y = (dst_h > src_h) ? 1 : 0;
	down_y = (dst_h < src_h) ? 1 : 0;
	if ((up_x && down_y) || (down_x && up_y))
		return -EINVAL;

	/* Upscale strictly < 8x: (src << 3) > dst */
	if (((uint64_t)src_w << DIJUN_VEU_SCALE_UP_SHIFT) <= (uint64_t)dst_w ||
	    ((uint64_t)src_h << DIJUN_VEU_SCALE_UP_SHIFT) <= (uint64_t)dst_h)
		return -ERANGE;

	/* Downscale <= 4x: (src >> 2) <= dst */
	if ((src_w >> DIJUN_VEU_SCALE_DOWN_SHIFT) > dst_w ||
	    (src_h >> DIJUN_VEU_SCALE_DOWN_SHIFT) > dst_h)
		return -ERANGE;

	return 0;
}

int dijun_veu_validate_surface(const struct dijun_veu_surface *surf, int is_output)
{
	const struct dijun_veu_fmt_desc *desc;
	int64_t cx_end;
	int64_t cy_end;
	uint64_t min_stride;
	int rc;

	if (surf == NULL)
		return -EINVAL;
	if (surf->dmabuf_fd < 0)
		return -EINVAL;
	if (surf->width == 0u || surf->height == 0u ||
	    surf->width > 4096u || surf->height > 4096u)
		return -EINVAL;

	desc = is_output ? dijun_veu_find_wdma_fmt(surf->drm_fourcc) :
		dijun_veu_find_rdma_fmt(surf->drm_fourcc);
	if (desc == NULL)
		return -ENOTSUP;

	if (desc->is_yuv && ((surf->width & 1u) != 0u || (surf->height & 1u) != 0u))
		return -EINVAL;

	min_stride = (uint64_t)surf->width * (uint64_t)desc->bpp_bytes;
	if (surf->modifier == DRM_FORMAT_MOD_LINEAR &&
	    (surf->stride == 0u || (uint64_t)surf->stride < min_stride))
		return -EINVAL;

	if (surf->crop_x < 0 || surf->crop_y < 0 || surf->crop_w <= 0 || surf->crop_h <= 0)
		return -EINVAL;
	cx_end = (int64_t)surf->crop_x + (int64_t)surf->crop_w;
	cy_end = (int64_t)surf->crop_y + (int64_t)surf->crop_h;
	if (cx_end > (int64_t)surf->width || cy_end > (int64_t)surf->height)
		return -EINVAL;

	rc = dijun_veu_validate_afbc(desc, surf->modifier, surf->width, surf->height);
	if (rc != 0)
		return rc;
	return 0;
}

int dijun_veu_compute_stripe_count(uint32_t src_w, uint32_t dst_w, uint32_t *out_stripes)
{
	uint32_t max_w;
	uint32_t stripes;

	if (out_stripes == NULL || src_w == 0u || dst_w == 0u ||
	    src_w > 4096u || dst_w > 4096u)
		return -EINVAL;
	max_w = src_w > dst_w ? src_w : dst_w;
	stripes = (max_w + DIJUN_VEU_MAX_STRIPE_WIDTH - 1u) / DIJUN_VEU_MAX_STRIPE_WIDTH;
	if (stripes == 0u)
		stripes = 1u;
	if (stripes > DIJUN_WB_PRESENT_MAX_STRIPES)
		return -ERANGE;
	if (stripes * 2u > DIJUN_WB_PRESENT_MAX_NODES)
		return -ERANGE;
	*out_stripes = stripes;
	return 0;
}

int dijun_veu_validate_present_info(const struct dijun_wb_present_info *info)
{
	if (info == NULL)
		return -EINVAL;
	if (info->stripe_count == 0u || info->stripe_count > DIJUN_WB_PRESENT_MAX_STRIPES)
		return -EINVAL;
	/* HARD REDLINE aligned with veu_wb.c:486-489 & 577-583:
	 * strictly reject node_count == 0, >= 128U, or != stripe_count * 2U. */
	if (info->node_count == 0u || info->node_count > DIJUN_WB_PRESENT_MAX_NODES)
		return -EINVAL;
	if (info->node_count != info->stripe_count * 2u)
		return -EINVAL;
	if (info->nodes_ptr == 0ull)
		return -EINVAL;
	if (info->perf_level < 0 || info->perf_level > DIJUN_VEU_MAX_PERF_LEVEL)
		return -EINVAL;
	return 0;
}

static void veu_close_hw_locked(struct dijun_veu_ctx *ctx)
{
	if (ctx->cmdlist_pool_map != NULL && ctx->cmdlist_pool_size > 0u) {
		(void)ctx->ops.munmap_fn(ctx->cmdlist_pool_map, ctx->cmdlist_pool_size,
			ctx->ops.user);
		ctx->cmdlist_pool_map = NULL;
		ctx->cmdlist_pool_size = 0u;
	}
	if (ctx->wb_fd >= 0) {
		(void)ctx->ops.close_fn(ctx->wb_fd, ctx->ops.user);
		ctx->wb_fd = -1;
	}
	if (ctx->cmdlist_fd >= 0) {
		(void)ctx->ops.close_fn(ctx->cmdlist_fd, ctx->ops.user);
		ctx->cmdlist_fd = -1;
	}
	if (ctx->iommu_fd >= 0) {
		(void)ctx->ops.close_fn(ctx->iommu_fd, ctx->ops.user);
		ctx->iommu_fd = -1;
	}
	ctx->power_on = 0;
}

static int veu_open_hw_locked(struct dijun_veu_ctx *ctx)
{
	struct dijun_cmdlist_info_arg dpu_info;
	struct dijun_cmdlist_info_arg veu_info;
	int rc;

	if (ctx->power_on && ctx->wb_fd >= 0 && ctx->cmdlist_fd >= 0 && ctx->iommu_fd >= 0)
		return 0;

	/* Open all 3 character devices with O_RDWR | O_CLOEXEC */
	ctx->iommu_fd = ctx->ops.open_fn(DIJUN_VEU_DEV_DPU_IOMMU, O_RDWR | O_CLOEXEC, ctx->ops.user);
	if (ctx->iommu_fd < 0) {
		rc = (errno != 0) ? -errno : -ENODEV;
		goto err;
	}
	ctx->cmdlist_fd = ctx->ops.open_fn(DIJUN_VEU_DEV_CMDLIST, O_RDWR | O_CLOEXEC, ctx->ops.user);
	if (ctx->cmdlist_fd < 0) {
		rc = (errno != 0) ? -errno : -ENODEV;
		goto err;
	}
	ctx->wb_fd = ctx->ops.open_fn(DIJUN_VEU_DEV_GCB_WB, O_RDWR | O_CLOEXEC, ctx->ops.user);
	if (ctx->wb_fd < 0) {
		rc = (errno != 0) ? -errno : -ENODEV;
		goto err;
	}

	/* SPEC-02 §1.3: CMDLIST_IOCTL_INFO_GET for both DPU (type=0) and VEU (type=1) */
	memset(&dpu_info, 0, sizeof(dpu_info));
	dpu_info.in.type = (uint8_t)DIJUN_CMDLIST_TYPE_DPU;
	rc = veu_ioctl_retry(ctx, ctx->cmdlist_fd, DIJUN_CMDLIST_IOCTL_INFO_GET, &dpu_info);
	if (rc != 0)
		goto err;
	ctx->dpu_ch_count = dpu_info.out.channel_count;
	ctx->dpu_start_ch = dpu_info.out.start_ch;

	memset(&veu_info, 0, sizeof(veu_info));
	veu_info.in.type = (uint8_t)DIJUN_CMDLIST_TYPE_VEU;
	rc = veu_ioctl_retry(ctx, ctx->cmdlist_fd, DIJUN_CMDLIST_IOCTL_INFO_GET, &veu_info);
	if (rc != 0)
		goto err;
	ctx->veu_ch_count = veu_info.out.channel_count;
	ctx->veu_start_ch = veu_info.out.start_ch;
	if (veu_info.out.pool_size < DIJUN_CMDLIST_MINI_NODE_SIZE ||
	    veu_info.out.pool_size > (64u * 1024u * 1024u)) {
		rc = -EINVAL;
		goto err;
	}

	ctx->cmdlist_pool_map = ctx->ops.mmap_fn(NULL, veu_info.out.pool_size,
		PROT_READ | PROT_WRITE, MAP_SHARED, ctx->cmdlist_fd, 0L, ctx->ops.user);
	if (ctx->cmdlist_pool_map == MAP_FAILED || ctx->cmdlist_pool_map == NULL) {
		ctx->cmdlist_pool_map = NULL;
		rc = (errno != 0) ? -errno : -ENOMEM;
		goto err;
	}
	ctx->cmdlist_pool_size = veu_info.out.pool_size;
	ctx->power_on = 1;
	return 0;

err:
	veu_close_hw_locked(ctx);
	return rc;
}

int dijun_veu_init(struct dijun_veu_ctx *ctx, const struct dijun_veu_sys_ops *ops_override)
{
	if (ctx == NULL)
		return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
	if (pthread_mutex_init(&ctx->mu, NULL) != 0)
		return -ENOMEM;
	ctx->wb_fd = -1;
	ctx->cmdlist_fd = -1;
	ctx->iommu_fd = -1;
	__atomic_store_n(&ctx->enabled, 0, __ATOMIC_RELEASE); /* Safe reversible default OFF */
	ctx->ops = (ops_override != NULL) ? *ops_override : k_veu_posix_ops;
	if (ctx->ops.open_fn == NULL)
		ctx->ops.open_fn = veu_posix_open;
	if (ctx->ops.close_fn == NULL)
		ctx->ops.close_fn = veu_posix_close;
	if (ctx->ops.ioctl_fn == NULL)
		ctx->ops.ioctl_fn = veu_posix_ioctl;
	if (ctx->ops.mmap_fn == NULL)
		ctx->ops.mmap_fn = veu_posix_mmap;
	if (ctx->ops.munmap_fn == NULL)
		ctx->ops.munmap_fn = veu_posix_munmap;
	__atomic_store_n(&ctx->initialized, 1, __ATOMIC_RELEASE);
	return 0;
}

void dijun_veu_fini(struct dijun_veu_ctx *ctx)
{
	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0)
		return;
	pthread_mutex_lock(&ctx->mu);
	veu_close_hw_locked(ctx);
	__atomic_store_n(&ctx->enabled, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->initialized, 0, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&ctx->mu);
	(void)pthread_mutex_destroy(&ctx->mu);
}

void dijun_veu_set_sys_ops(struct dijun_veu_ctx *ctx, const struct dijun_veu_sys_ops *ops_override)
{
	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0)
		return;
	pthread_mutex_lock(&ctx->mu);
	veu_close_hw_locked(ctx);
	ctx->ops = (ops_override != NULL) ? *ops_override : k_veu_posix_ops;
	if (ctx->ops.open_fn == NULL)
		ctx->ops.open_fn = veu_posix_open;
	if (ctx->ops.close_fn == NULL)
		ctx->ops.close_fn = veu_posix_close;
	if (ctx->ops.ioctl_fn == NULL)
		ctx->ops.ioctl_fn = veu_posix_ioctl;
	if (ctx->ops.mmap_fn == NULL)
		ctx->ops.mmap_fn = veu_posix_mmap;
	if (ctx->ops.munmap_fn == NULL)
		ctx->ops.munmap_fn = veu_posix_munmap;
	pthread_mutex_unlock(&ctx->mu);
}

void dijun_veu_set_enabled(struct dijun_veu_ctx *ctx, int enable)
{
	int next;

	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0)
		return;
	next = enable ? 1 : 0;
	pthread_mutex_lock(&ctx->mu);
	__atomic_store_n(&ctx->enabled, next, __ATOMIC_RELEASE);
	if (!next && ctx->power_on)
		veu_close_hw_locked(ctx);
	pthread_mutex_unlock(&ctx->mu);
}

int dijun_veu_is_enabled(const struct dijun_veu_ctx *ctx)
{
	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0)
		return 0;
	return __atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE);
}

int dijun_veu_set_power_mode(struct dijun_veu_ctx *ctx, int on)
{
	int rc = 0;

	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0)
		return -EINVAL;
	pthread_mutex_lock(&ctx->mu);
	if (on) {
		if (__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE) == 0) {
			rc = -EOPNOTSUPP;
		} else {
			rc = veu_open_hw_locked(ctx);
		}
	} else {
		veu_close_hw_locked(ctx);
		rc = 0;
	}
	pthread_mutex_unlock(&ctx->mu);
	return rc;
}

static int veu_emit_reg(struct dijun_veu_ctx *ctx, uint32_t pool_offset,
	uint32_t max_items, uint32_t *io_count, uint32_t *out_last_cfg_info,
	uint32_t reg_off, uint32_t val)
{
	struct dijun_cmdlist_item item;
	size_t byte_off;
	uint32_t cfg_info;

	if (ctx->cmdlist_pool_map == NULL || io_count == NULL || out_last_cfg_info == NULL)
		return -EINVAL;
	if ((reg_off & 3u) != 0u)
		return -EINVAL;
	if (max_items == 0u || *io_count >= max_items ||
	    *io_count >= DIJUN_CMDLIST_MINI_NODE_MAX_ITEMS)
		return -ENOSPC;
	/* Items start strictly after 16B struct cmdlist_header (dpu_cmdlist_node.c:156) */
	byte_off = (size_t)pool_offset + (size_t)DIJUN_CMDLIST_HEADER_SIZE +
		(size_t)(*io_count) * sizeof(item);
	if (byte_off < (size_t)pool_offset || byte_off > ctx->cmdlist_pool_size ||
	    ctx->cmdlist_pool_size - byte_off < sizeof(item))
		return -ERANGE;

	/* Hardware 128-bit item: cfg_addr = reg_off >> 2, strobe = 0x00F (data0), last_row = 0 */
	cfg_info = DIJUN_CMDLIST_PACK_CFG_INFO(reg_off, 0x00Fu, 0u);
	item.cfg_info = cfg_info;
	item.data0 = val;
	item.data1 = 0u;
	item.data2 = 0u;
	memcpy((uint8_t *)ctx->cmdlist_pool_map + byte_off, &item, sizeof(item));
	*out_last_cfg_info = cfg_info;
	(*io_count)++;
	return 0;
}

static void veu_destroy_nodes_locked(struct dijun_veu_ctx *ctx,
	const int64_t *nodes, uint32_t count)
{
	uint32_t i;

	if (ctx->cmdlist_fd < 0 || nodes == NULL)
		return;
	for (i = 0u; i < count; i++) {
		if (nodes[i] > 0) {
			struct dijun_cmdlist_node_id_arg arg;

			memset(&arg, 0, sizeof(arg));
			arg.node_id = nodes[i];
			(void)veu_ioctl_retry(ctx, ctx->cmdlist_fd,
				DIJUN_CMDLIST_IOCTL_NODE_DESTROY, &arg);
		}
	}
}

int dijun_veu_present_nodes(struct dijun_veu_ctx *ctx,
	uint32_t stripe_count, const int64_t *node_ids, uint32_t node_count,
	int32_t perf_level, uint64_t ddr_bandwidth, uint8_t is_sec)
{
	struct dijun_wb_present_info info;
	int rc;

	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0 ||
	    node_ids == NULL)
		return -EINVAL;
	/* HARD REDLINE: enforce <= 127U BEFORE acquiring hardware or issuing ioctl */
	if (node_count == 0u || node_count > DIJUN_WB_PRESENT_MAX_NODES)
		return -EINVAL;

	memset(&info, 0, sizeof(info));
	info.stripe_count = stripe_count;
	info.node_count = node_count;
	info.nodes_ptr = (uint64_t)(uintptr_t)node_ids;
	info.perf_level = perf_level;
	info.ddr_bandwidth = (ddr_bandwidth < DIJUN_VEU_MIN_DDR_BANDWIDTH) ?
		DIJUN_VEU_MIN_DDR_BANDWIDTH : ddr_bandwidth;
	info.is_sec = is_sec ? 1u : 0u;

	rc = dijun_veu_validate_present_info(&info);
	if (rc != 0)
		return rc;

	if (pthread_mutex_trylock(&ctx->mu) != 0) {
		__atomic_fetch_add(&ctx->busy_rejects, 1u, __ATOMIC_RELAXED);
		return -EBUSY;
	}
	if (__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE) == 0) {
		ctx->fallback_count++;
		pthread_mutex_unlock(&ctx->mu);
		return -EOPNOTSUPP;
	}
	rc = veu_open_hw_locked(ctx);
	if (rc == 0) {
		uint32_t plevel = (uint32_t)info.perf_level;
		(void)veu_ioctl_retry(ctx, ctx->wb_fd, DIJUN_WB_IOCTL_SET_PERF_LEVEL, &plevel);
		rc = veu_ioctl_retry(ctx, ctx->wb_fd, DIJUN_WB_IOCTL_PRESENT, &info);
	}
	if (rc == 0)
		ctx->jobs_submitted++;
	else
		ctx->jobs_failed++;
	pthread_mutex_unlock(&ctx->mu);
	return rc;
}

int dijun_veu_submit_2d(struct dijun_veu_ctx *ctx,
	const struct dijun_veu_job *job,
	struct dijun_veu_job_result *out_res)
{
	const struct dijun_veu_fmt_desc *in_fmts[DIJUN_VEU_MAX_INPUT_LAYERS];
	const struct dijun_veu_fmt_desc *out_fmt;
	struct dijun_dksm_iommu_buf_info in_iommu[DIJUN_VEU_MAX_INPUT_LAYERS];
	struct dijun_dksm_iommu_buf_info out_iommu;
	int64_t node_ids[DIJUN_WB_PRESENT_MAX_NODES];
	uint32_t created_nodes = 0u;
	uint32_t stripe_count = 1u;
	uint32_t max_src_w = 0u;
	int32_t max_perf = 0;
	uint8_t any_in_sec = 0u;
	uint8_t used_scaler = 0u;
	uint8_t used_csc = 0u;
	uint64_t ddr_bw = DIJUN_VEU_MIN_DDR_BANDWIDTH;
	uint32_t i;
	int rc;

	if (out_res != NULL)
		memset(out_res, 0, sizeof(*out_res));
	if (ctx == NULL || __atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) == 0 ||
	    job == NULL || job->inputs == NULL)
		return -EINVAL;
	/* Single RDMA path (0x0580): strictly require input_count == 1; never drop inputs[1..] */
	if (job->input_count != DIJUN_VEU_MAX_INPUT_LAYERS)
		return -EINVAL;

	/* Validate output and every input surface strictly before touching hardware */
	rc = dijun_veu_validate_surface(&job->output, 1);
	if (rc != 0)
		return rc;
	out_fmt = dijun_veu_find_wdma_fmt(job->output.drm_fourcc);
	if (out_fmt == NULL)
		return -ENOTSUP;

	max_perf = job->output.perf_level;
	if (max_perf < 0)
		max_perf = 0;
	if (max_perf > DIJUN_VEU_MAX_PERF_LEVEL)
		max_perf = DIJUN_VEU_MAX_PERF_LEVEL;

	for (i = 0u; i < job->input_count; i++) {
		const struct dijun_veu_surface *in = &job->inputs[i];
		uint32_t eff_w;
		uint32_t eff_h;
		int rot90;

		rc = dijun_veu_validate_surface(in, 0);
		if (rc != 0)
			return rc;
		in_fmts[i] = dijun_veu_find_rdma_fmt(in->drm_fourcc);
		if (in_fmts[i] == NULL)
			return -ENOTSUP;

		rot90 = ((in->rotation & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
		eff_w = rot90 ? (uint32_t)in->crop_h : (uint32_t)in->crop_w;
		eff_h = rot90 ? (uint32_t)in->crop_w : (uint32_t)in->crop_h;

		rc = dijun_veu_validate_scale(eff_w, eff_h,
			(uint32_t)job->output.crop_w, (uint32_t)job->output.crop_h);
		if (rc != 0)
			return rc;

		if (eff_w != (uint32_t)job->output.crop_w || eff_h != (uint32_t)job->output.crop_h)
			used_scaler = 1u;
		if (in_fmts[i]->is_yuv != out_fmt->is_yuv ||
		    in->color_space != job->output.color_space)
			used_csc = 1u;
		if (eff_w > max_src_w)
			max_src_w = eff_w;
		if (in->is_sec != 0u)
			any_in_sec = 1u;
		if (in->perf_level > max_perf)
			max_perf = (in->perf_level <= DIJUN_VEU_MAX_PERF_LEVEL) ?
				in->perf_level : DIJUN_VEU_MAX_PERF_LEVEL;
	}

	/* SPEC-02 §1.4: protected input requires protected writeback output */
	if (any_in_sec != 0u && job->output.is_sec == 0u)
		return -EACCES;

	rc = dijun_veu_compute_stripe_count(max_src_w, (uint32_t)job->output.crop_w, &stripe_count);
	if (rc != 0)
		return rc;
	if (stripe_count * 2u > DIJUN_WB_PRESENT_MAX_NODES)
		return -EINVAL;

	/* DDR bandwidth estimate clamped to SPEC-02 §1.4 floor 4200 */
	{
		uint64_t pixels = (uint64_t)job->output.width * (uint64_t)job->output.height;
		uint64_t est_bw = (pixels * (uint64_t)(job->input_count + 1u) * 4ull) / 16384ull;

		if (job->ddr_bandwidth_hint > est_bw)
			est_bw = job->ddr_bandwidth_hint;
		ddr_bw = (est_bw < DIJUN_VEU_MIN_DDR_BANDWIDTH) ?
			DIJUN_VEU_MIN_DDR_BANDWIDTH : est_bw;
	}

	if (pthread_mutex_trylock(&ctx->mu) != 0) {
		__atomic_fetch_add(&ctx->busy_rejects, 1u, __ATOMIC_RELAXED);
		return -EBUSY;
	}
	if (__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE) == 0) {
		ctx->fallback_count++;
		pthread_mutex_unlock(&ctx->mu);
		return -EOPNOTSUPP;
	}

	rc = veu_open_hw_locked(ctx);
	if (rc != 0) {
		ctx->fallback_count++;
		pthread_mutex_unlock(&ctx->mu);
		return rc;
	}

	/* Map/query IOMMU IOVA + TLB PA via DKSM_IOMMU_IOCTL_GET (SPEC-02 §1.3) */
	for (i = 0u; i < job->input_count; i++) {
		memset(&in_iommu[i], 0, sizeof(in_iommu[i]));
		in_iommu[i].share_fd = job->inputs[i].dmabuf_fd;
		memcpy(in_iommu[i].format_info.offsets, job->inputs[i].plane_offsets,
			sizeof(in_iommu[i].format_info.offsets));
		in_iommu[i].format_info.is_afbc =
			(job->inputs[i].modifier != DRM_FORMAT_MOD_LINEAR) ? 1u : 0u;
		rc = veu_ioctl_retry(ctx, ctx->iommu_fd, DIJUN_DKSM_IOMMU_IOCTL_GET, &in_iommu[i]);
		if (rc != 0)
			goto err_cleanup;
	}

	memset(&out_iommu, 0, sizeof(out_iommu));
	out_iommu.share_fd = job->output.dmabuf_fd;
	memcpy(out_iommu.format_info.offsets, job->output.plane_offsets,
		sizeof(out_iommu.format_info.offsets));
	out_iommu.format_info.is_afbc =
		(job->output.modifier != DRM_FORMAT_MOD_LINEAR) ? 1u : 0u;
	rc = veu_ioctl_retry(ctx, ctx->iommu_fd, DIJUN_DKSM_IOMMU_IOCTL_GET, &out_iommu);
	if (rc != 0)
		goto err_cleanup;

	memset(node_ids, 0, sizeof(node_ids));
	/* Build 2 cmdlist nodes (Pre + Post) per stripe, bounded by WB_PRESENT_MAX_NODES=127U */
	for (i = 0u; i < stripe_count; i++) {
		struct dijun_cmdlist_node_create_arg pre_cr;
		struct dijun_cmdlist_node_create_arg post_cr;
		struct dijun_cmdlist_node_sync_arg sync_arg;
		uint32_t cnt_pre = 0u;
		uint32_t cnt_post = 0u;
		uint32_t last_cfg_pre = 0u;
		uint32_t last_cfg_post = 0u;
		uint32_t st_x0 = i * DIJUN_VEU_MAX_STRIPE_WIDTH;
		uint32_t st_w = ((uint32_t)job->output.crop_w > st_x0) ?
			((uint32_t)job->output.crop_w - st_x0) : 1u;

		if (st_w > DIJUN_VEU_MAX_STRIPE_WIDTH)
			st_w = DIJUN_VEU_MAX_STRIPE_WIDTH;

		/* Pre node (RDMA + TBU + 2D Scaler) */
		memset(&pre_cr, 0, sizeof(pre_cr));
		pre_cr.in.ch_id = ctx->veu_start_ch;
		pre_cr.in.node_type = 0u;
		pre_cr.in.is_async = 0u;
		pre_cr.in.cmdlist_type = (uint8_t)DIJUN_CMDLIST_TYPE_VEU;
		pre_cr.in.wait_event = 0ull;
		rc = veu_ioctl_retry(ctx, ctx->cmdlist_fd, DIJUN_CMDLIST_IOCTL_NODE_CREATE, &pre_cr);
		if (rc != 0)
			goto err_cleanup;
		node_ids[created_nodes++] = pre_cr.out.node_id;

		rc = veu_emit_reg(ctx, pre_cr.out.mem_pool_offset, pre_cr.out.max_items,
			&cnt_pre, &last_cfg_pre, DIJUN_VEU_REG_RDMA_PATH_BASE + 0x00u,
			((uint32_t)in_fmts[0]->veu_fmt & 0x3Fu) | ((uint32_t)in_fmts[0]->uv_swap << 8));
		if (rc == 0)
			rc = veu_emit_reg(ctx, pre_cr.out.mem_pool_offset, pre_cr.out.max_items,
				&cnt_pre, &last_cfg_pre, DIJUN_VEU_REG_RDMA_PATH_BASE + 0x34u,
				(uint32_t)(in_iommu[0].iova & 0xFFFFFFFFull));
		if (rc == 0)
			rc = veu_emit_reg(ctx, pre_cr.out.mem_pool_offset, pre_cr.out.max_items,
				&cnt_pre, &last_cfg_pre, DIJUN_VEU_REG_RDMA_TBU_BASE + 0x04u,
				(uint32_t)(in_iommu[0].tlb_pa & 0xFFFFFFFFull));
		if (rc == 0 && used_scaler)
			rc = veu_emit_reg(ctx, pre_cr.out.mem_pool_offset, pre_cr.out.max_items,
				&cnt_pre, &last_cfg_pre, DIJUN_VEU_REG_2DSCL_BASE + 0x00u,
				((st_w & 0xFFFFu) << 16) | ((uint32_t)job->output.crop_h & 0xFFFFu));
		if (rc != 0 || cnt_pre == 0u || last_cfg_pre == 0u) {
			if (rc == 0)
				rc = -EINVAL;
			goto err_cleanup;
		}

		/* dpu_cmdlist.c:970-1056: current_index is 0-based last written item index */
		memset(&sync_arg, 0, sizeof(sync_arg));
		sync_arg.in.node_id = pre_cr.out.node_id;
		sync_arg.in.current_index = cnt_pre - 1u;
		sync_arg.in.last_cfg_info = last_cfg_pre;
		sync_arg.in.is_last = 1u;
		rc = veu_ioctl_retry(ctx, ctx->cmdlist_fd, DIJUN_CMDLIST_IOCTL_NODE_SYNC, &sync_arg);
		if (rc != 0)
			goto err_cleanup;

		/* Post node (Pipe + CSC + Pattern Dither + WDMA TBU + WB Core) */
		memset(&post_cr, 0, sizeof(post_cr));
		post_cr.in.ch_id = ctx->veu_start_ch;
		post_cr.in.node_type = 1u;
		post_cr.in.is_async = 0u;
		post_cr.in.cmdlist_type = (uint8_t)DIJUN_CMDLIST_TYPE_VEU;
		post_cr.in.wait_event = (i + 1u == stripe_count) ? 0xd0ull : 0x100ull;
		rc = veu_ioctl_retry(ctx, ctx->cmdlist_fd, DIJUN_CMDLIST_IOCTL_NODE_CREATE, &post_cr);
		if (rc != 0)
			goto err_cleanup;
		node_ids[created_nodes++] = post_cr.out.node_id;

		rc = veu_emit_reg(ctx, post_cr.out.mem_pool_offset, post_cr.out.max_items,
			&cnt_post, &last_cfg_post, DIJUN_VEU_REG_PIPE_TOP_BASE + 0x04u,
			((uint32_t)used_csc << 0) | ((stripe_count > 1u ? 1u : 0u) << 1));
		if (rc == 0)
			rc = veu_emit_reg(ctx, post_cr.out.mem_pool_offset, post_cr.out.max_items,
				&cnt_post, &last_cfg_post, DIJUN_VEU_REG_WDMA_TBU_BASE + 0x04u, 1u);
		if (rc == 0)
			rc = veu_emit_reg(ctx, post_cr.out.mem_pool_offset, post_cr.out.max_items,
				&cnt_post, &last_cfg_post, DIJUN_VEU_REG_WDMA_TBU_BASE + 0x28u, 0xFFFFu);
		if (rc == 0)
			rc = veu_emit_reg(ctx, post_cr.out.mem_pool_offset, post_cr.out.max_items,
				&cnt_post, &last_cfg_post, DIJUN_VEU_REG_WB_CORE_BASE + 0x00u,
				((uint32_t)out_fmt->veu_fmt & 0x3Fu) | ((job->output.rotation & 0x3Fu) << 8));
		if (rc == 0)
			rc = veu_emit_reg(ctx, post_cr.out.mem_pool_offset, post_cr.out.max_items,
				&cnt_post, &last_cfg_post, DIJUN_VEU_REG_WB_CORE_BASE + 0x08u,
				(uint32_t)(out_iommu.iova & 0xFFFFFFFFull));
		if (rc != 0 || cnt_post == 0u || last_cfg_post == 0u) {
			if (rc == 0)
				rc = -EINVAL;
			goto err_cleanup;
		}

		memset(&sync_arg, 0, sizeof(sync_arg));
		sync_arg.in.node_id = post_cr.out.node_id;
		sync_arg.in.current_index = cnt_post - 1u;
		sync_arg.in.last_cfg_info = last_cfg_post;
		sync_arg.in.is_last = 1u;
		rc = veu_ioctl_retry(ctx, ctx->cmdlist_fd, DIJUN_CMDLIST_IOCTL_NODE_SYNC, &sync_arg);
		if (rc != 0)
			goto err_cleanup;
	}

	{
		struct dijun_wb_present_info pinfo;
		uint32_t plevel = (uint32_t)max_perf;

		memset(&pinfo, 0, sizeof(pinfo));
		pinfo.stripe_count = stripe_count;
		pinfo.node_count = created_nodes;
		pinfo.nodes_ptr = (uint64_t)(uintptr_t)node_ids;
		pinfo.perf_level = max_perf;
		pinfo.ddr_bandwidth = ddr_bw;
		pinfo.is_sec = any_in_sec ? 1u : 0u;

		rc = dijun_veu_validate_present_info(&pinfo);
		if (rc != 0)
			goto err_cleanup;

		(void)veu_ioctl_retry(ctx, ctx->wb_fd, DIJUN_WB_IOCTL_SET_PERF_LEVEL, &plevel);
		rc = veu_ioctl_retry(ctx, ctx->wb_fd, DIJUN_WB_IOCTL_PRESENT, &pinfo);
		if (rc != 0)
			goto err_cleanup;
	}

	/* Release cmdlist nodes deterministically after synchronous WB present */
	veu_destroy_nodes_locked(ctx, node_ids, created_nodes);
	ctx->jobs_submitted++;
	pthread_mutex_unlock(&ctx->mu);

	if (out_res != NULL) {
		out_res->stripe_count = stripe_count;
		out_res->node_count = created_nodes;
		out_res->perf_level = max_perf;
		out_res->ddr_bandwidth = ddr_bw;
		out_res->is_sec = any_in_sec ? 1u : 0u;
		out_res->used_pattern_dither = (stripe_count > 1u) ? 1u : 0u;
		out_res->used_2d_scaler = used_scaler;
		out_res->used_csc = used_csc;
	}
	return 0;

err_cleanup:
	veu_destroy_nodes_locked(ctx, node_ids, created_nodes);
	ctx->jobs_failed++;
	pthread_mutex_unlock(&ctx->mu);
	return rc;
}
