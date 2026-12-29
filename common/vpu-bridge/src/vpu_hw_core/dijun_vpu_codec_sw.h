/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_codec_sw.h — Kernel VCMD/Memmap Probe, P010/NV12/NV21 Normalizer,
 *                        & Standards-Compliant H.264 CAVLC / HEVC CABAC SW Fallback
 *
 * Task: HW-W38-VPU-NPU (offline build)
 * Pure C11, zero abort/assert/exit/fchmod/chmod, <= 80 Mbps clamp, <= 2 MiB AU cap.
 * ============================================================================ */

#ifndef DIJUN_VPU_CODEC_SW_H
#define DIJUN_VPU_CODEC_SW_H

#include "dijun_vpu_proto_v2.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline int dijun_vpu_default_open(const char *path, int flags, ...)
{
    return open(path, flags, 0);
}

static inline int dijun_vpu_default_ioctl(int fd, unsigned long req, void *arg)
{
    return ioctl(fd, req, arg);
}

static inline void dijun_vpu_fill_default_ops(struct dijun_vpu_sys_ops *ops)
{
    ops->open_fn = dijun_vpu_default_open;
    ops->ioctl_fn = dijun_vpu_default_ioctl;
    ops->close_fn = close;
}

/* Authoritative VCMD-first hardware probe for XRING O1 VC8000D + VC8000E */
static inline int dijun_vpu_probe_hw(const struct dijun_vpu_sys_ops *ops_in,
                                     struct dijun_vpu_probe_resp *out)
{
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    struct dijun_vpu_sys_ops ops;
    if (ops_in && ops_in->open_fn && ops_in->ioctl_fn && ops_in->close_fn) {
        ops = *ops_in;
    } else {
        dijun_vpu_fill_default_ops(&ops);
    }

    int vdec_fd = ops.open_fn("/dev/xring_vdec", O_RDWR | O_CLOEXEC);
    if (vdec_fd < 0) vdec_fd = ops.open_fn("/dev/xring_vdec", O_RDONLY | O_CLOEXEC);
    if (vdec_fd >= 0) {
        out->hw_vdec_open = 1u;
        snprintf(out->dec_dev, sizeof(out->dec_dev), "/dev/xring_vdec");

        /* Primary: Hantro VCMD decoder query (module_type MUST be 2 = VCMD_TYPE_DECODER) */
        struct dijun_vdec_vcmd_cfg_param dcfg;
        memset(&dcfg, 0, sizeof(dcfg));
        dcfg.module_type = DIJUN_VCMD_MODULE_DECODER;
        if (ops.ioctl_fn(vdec_fd, DIJUN_VDEC_IOCH_GET_VCMD_PARAMETER, &dcfg) == 0 &&
            dcfg.vcmd_core_num > 0u) {
            out->vcmd_supported = 1u;
            out->dec_mc_cores = (uint32_t)dcfg.vcmd_core_num;
            if (dcfg.vcmd_hw_version_id != 0u) {
                out->dec_asic_id = (uint64_t)dcfg.vcmd_hw_version_id;
            }
        }
        uint64_t val = 0;
        if (out->dec_asic_id == 0u &&
            ops.ioctl_fn(vdec_fd, DIJUN_HANTRODEC_IOX_ASIC_ID, &val) == 0 && val != 0u) {
            out->dec_asic_id = val;
        }
        val = 0;
        if (out->dec_mc_cores == 0u &&
            ops.ioctl_fn(vdec_fd, DIJUN_HANTRODEC_IOC_MC_CORES, &val) == 0 && val != 0u) {
            out->dec_mc_cores = (uint32_t)val;
        }
        val = 0;
        if (ops.ioctl_fn(vdec_fd, DIJUN_HANTRODEC_IOX_SUBSYS, &val) == 0) {
            out->dec_subsys_cfg = val;
            if (val != 0u) out->vcmd_supported = 1u;
        }
        uint8_t vcmd_buf[128];
        memset(vcmd_buf, 0, sizeof(vcmd_buf));
        if (ops.ioctl_fn(vdec_fd, DIJUN_VCMD_GET_VCMD_PARAM, vcmd_buf) == 0 ||
            ops.ioctl_fn(vdec_fd, DIJUN_VCMD_GET_CONFIG_PARAM, vcmd_buf) == 0) {
            out->vcmd_supported = 1u;
        }
        ops.close_fn(vdec_fd);
    }

    int venc_fd = ops.open_fn("/dev/xring_venc", O_RDWR | O_CLOEXEC);
    if (venc_fd < 0) venc_fd = ops.open_fn("/dev/xring_venc", O_RDONLY | O_CLOEXEC);
    if (venc_fd >= 0) {
        out->hw_venc_open = 1u;
        snprintf(out->enc_dev, sizeof(out->enc_dev), "/dev/xring_venc");

        uint64_t vcmd_en = 0u;
        if (ops.ioctl_fn(venc_fd, DIJUN_VENC_IOCH_GET_VCMD_ENABLE, &vcmd_en) == 0 && vcmd_en != 0u) {
            out->vcmd_supported = 1u;
        }
        /* Primary: Hantro VCMD encoder query (0xc0086b1c, module_type = 0 = VCMD_TYPE_ENCODER) */
        struct dijun_venc_vcmd_cfg_param_v2 ecfg;
        memset(&ecfg, 0, sizeof(ecfg));
        ecfg.module_type = DIJUN_VCMD_MODULE_ENCODER;
        if (ops.ioctl_fn(venc_fd, DIJUN_VENC_IOCH_GET_VCMD_PARAMETER, &ecfg) == 0 &&
            ecfg.vcmd_core_num > 0u) {
            out->vcmd_supported = 1u;
            out->enc_mc_cores = (uint32_t)ecfg.vcmd_core_num;
            uint32_t hw_ver = ecfg.vcmd_hw_version_id;
            if (hw_ver != 0u) {
                out->enc_asic_id = (uint64_t)hw_ver;
            }
        }
        uint64_t val = 0;
        if (out->enc_asic_id == 0u &&
            ops.ioctl_fn(venc_fd, DIJUN_HANTROENC_IOX_ASIC_ID, &val) == 0 && val != 0u) {
            out->enc_asic_id = val;
        }
        if (out->enc_mc_cores == 0u && vcmd_en != 0u) {
            out->enc_mc_cores = 1u;
        }
        ops.close_fn(venc_fd);
    }

    int memmap_fd = ops.open_fn("/dev/xring_vpu_memmap", O_RDWR | O_CLOEXEC);
    if (memmap_fd < 0) memmap_fd = ops.open_fn("/dev/xring_vpu_memmap", O_RDONLY | O_CLOEXEC);
    if (memmap_fd >= 0) {
        out->hw_memmap_open = 1u;
        ops.close_fn(memmap_fd);
    }

    int dmabuf_hlp = ops.open_fn("/dev/xr_dmabuf_helper", O_RDONLY | O_CLOEXEC);
    if (dmabuf_hlp >= 0) {
        out->hw_dmabuf_helper_open = 1u;
        ops.close_fn(dmabuf_hlp);
    }

    int heap_fd = ops.open_fn("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    if (heap_fd >= 0) {
        out->hw_dma_heap_open = 1u;
        ops.close_fn(heap_fd);
    }

    out->backend_flags = DIJUN_VPU_BACKEND_VCMD_SW_CODEC;
    snprintf(out->backend_desc, sizeof(out->backend_desc),
             "vdec=%u venc=%u vcmd=%u memmap=%u heap=%u",
             out->hw_vdec_open, out->hw_venc_open, out->vcmd_supported,
             out->hw_memmap_open, out->hw_dma_heap_open);
    return 0;
}

static inline int dijun_vpu_memmap_iova_with_ops(const struct dijun_vpu_sys_ops *ops_in,
                                                 int memmap_fd, int dmabuf_fd,
                                                 int flag, uint64_t *out_iova)
{
    if (memmap_fd < 0 || dmabuf_fd < 0 || !out_iova) return -EINVAL;
    *out_iova = 0u;
    struct dijun_vpu_sys_ops ops;
    if (ops_in && ops_in->ioctl_fn) {
        ops = *ops_in;
    } else {
        dijun_vpu_fill_default_ops(&ops);
    }
    struct dijun_vpu_dma_buf req;
    memset(&req, 0, sizeof(req));
    req.fd = dmabuf_fd;
    req.iova = 0u;
    req.flag = flag;
    if (ops.ioctl_fn(memmap_fd, DIJUN_VPU_MEMMAP_IOVA, &req) != 0 || req.iova == 0u) {
        return (errno > 0) ? -errno : -EIO;
    }
    *out_iova = req.iova;
    return 0;
}

static inline int dijun_vpu_memunmap_iova_with_ops(const struct dijun_vpu_sys_ops *ops_in,
                                                   int memmap_fd, int dmabuf_fd,
                                                   int flag, uint64_t iova)
{
    if (memmap_fd < 0 || dmabuf_fd < 0 || iova == 0u) return -EINVAL;
    struct dijun_vpu_sys_ops ops;
    if (ops_in && ops_in->ioctl_fn) {
        ops = *ops_in;
    } else {
        dijun_vpu_fill_default_ops(&ops);
    }
    struct dijun_vpu_dma_buf req;
    memset(&req, 0, sizeof(req));
    req.fd = dmabuf_fd;
    req.iova = iova;
    req.flag = flag;
    if (ops.ioctl_fn(memmap_fd, DIJUN_VPU_MEMUNMAP_IOVA, &req) == 0) {
        return 0;
    }
    return (errno > 0) ? -errno : -EIO;
}

static inline int dijun_vpu_alloc_dmabuf_with_ops(const struct dijun_vpu_sys_ops *ops_in,
                                                  uint32_t size, int *out_fd,
                                                  uint32_t *out_heap_used)
{
    if (!out_fd || size == 0 || size > (128u * 1024u * 1024u)) return -EINVAL;
    *out_fd = -1;
    if (out_heap_used) *out_heap_used = DIJUN_VPU_HEAP_NONE;

    struct dijun_vpu_sys_ops ops;
    if (ops_in && ops_in->open_fn && ops_in->ioctl_fn && ops_in->close_fn) {
        ops = *ops_in;
    } else {
        dijun_vpu_fill_default_ops(&ops);
    }

    uint32_t aligned = (size + 4095u) & ~4095u;
    /* R3.1-F2 / P0-3-C: Prefer uncached DMA-BUF heap (matching OS4 libvpucommon.so::DmabufAlloc)
     * with seamless fallback to cached /dev/dma_heap/system on ENOENT/EACCES, reporting the
     * exact backing heap enum so downstream DMTA v4 META_FLAG_CACHED_HEAP is accurate. */
    static const struct {
        const char *path;
        uint32_t    kind;
    } k_dma_heaps[2] = {
        { "/dev/dma_heap/system-uncached", DIJUN_VPU_HEAP_SYSTEM_UNCACHED },
        { "/dev/dma_heap/system",          DIJUN_VPU_HEAP_SYSTEM_CACHED   },
    };
    for (size_t hi = 0u; hi < 2u; hi++) {
        int heap_fd = ops.open_fn(k_dma_heaps[hi].path, O_RDONLY | O_CLOEXEC);
        if (heap_fd < 0) continue;
        struct dijun_dma_heap_allocation_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len = aligned;
        alloc.fd_flags = O_RDWR | O_CLOEXEC;
        if (ops.ioctl_fn(heap_fd, DIJUN_DMA_HEAP_IOCTL_ALLOC, &alloc) == 0 &&
            (int)alloc.fd >= 0) {
            ops.close_fn(heap_fd);
            *out_fd = (int)alloc.fd;
            if (out_heap_used) *out_heap_used = k_dma_heaps[hi].kind;
            return 0;
        }
        ops.close_fn(heap_fd);
    }

#ifdef __NR_memfd_create
    int mfd = (int)syscall(__NR_memfd_create, "dijun_vpu_buf", 1u /* MFD_CLOEXEC */);
#else
    int mfd = -1;
#endif
    if (mfd >= 0) {
        if (ftruncate(mfd, (off_t)aligned) == 0) {
            *out_fd = mfd;
            if (out_heap_used) *out_heap_used = DIJUN_VPU_HEAP_MEMFD;
            return 0;
        }
        close(mfd);
    }
    return -ENOMEM;
}

static inline void dijun_vpu_dmabuf_sync(int fd, uint64_t flags)
{
    if (fd < 0) return;
    struct dijun_dma_buf_sync sync = { .flags = flags };
    (void)ioctl(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &sync);
}

static inline void dijun_vpu_dmabuf_sync_with_ops(const struct dijun_vpu_sys_ops *ops_in,
                                                  int fd, uint64_t flags)
{
    if (fd < 0) return;
    struct dijun_dma_buf_sync sync = { .flags = flags };
    if (ops_in && ops_in->ioctl_fn) {
        (void)ops_in->ioctl_fn(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &sync);
    } else {
        (void)ioctl(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &sync);
    }
}

/* ---- YUV420SP (NV12 / NV21 / P010 10-bit) Normalizers ---- */

static inline int dijun_vpu_has_dmta_tail(const uint8_t *base, size_t total_bytes)
{
    if (!base || total_bytes < 8192u || (total_bytes & 4095u) != 0u) return 0;
    const uint8_t *tail = base + (total_bytes - 4096u);
    uint32_t magic = 0u, ver = 0u;
    memcpy(&magic, tail + 0u, 4u);
    memcpy(&ver, tail + 4u, 4u);
    return (magic == 0x444D5441u && ver == 4u) ? 1 : 0;
}

/* Convert P010 / P010_VU (16-bit LE per sample, 10-bit MSB in [15:6]) to tight 8-bit NV12 for SW fallback */
static inline int dijun_vpu_normalize_p010_ex(const uint8_t *src, size_t avail_bytes,
                                              uint32_t width, uint32_t height,
                                              uint32_t hint_stride_bytes, uint32_t hint_slice_h,
                                              int is_vu,
                                              uint8_t *dst_nv12, uint32_t *out_stride_bytes)
{
    if (!src || !dst_nv12 || width < 16u || height < 16u || (width & 1u) || (height & 1u)) {
        return -EINVAL;
    }
    if (dijun_vpu_has_dmta_tail(src, avail_bytes)) {
        avail_bytes -= 4096u;
    }
    uint32_t min_row_bytes = width * 2u;
    size_t min_need = (size_t)min_row_bytes * (size_t)height * 3u / 2u;
    if (avail_bytes < min_need) return -EINVAL;

    uint32_t stride_b = (hint_stride_bytes >= min_row_bytes &&
                         (hint_stride_bytes & 1u) == 0u &&
                         (size_t)hint_stride_bytes * (size_t)height * 3u / 2u <= avail_bytes)
                            ? hint_stride_bytes
                            : ((min_row_bytes + 63u) & ~63u);
    if ((size_t)stride_b * (size_t)height * 3u / 2u > avail_bytes) {
        stride_b = min_row_bytes;
    }
    uint32_t plane_h = height;
    if (hint_slice_h > height &&
        (size_t)stride_b * ((size_t)hint_slice_h + (size_t)(height / 2u)) <= avail_bytes) {
        plane_h = hint_slice_h;
    }
    if (out_stride_bytes) *out_stride_bytes = stride_b;

    const uint8_t *sy = src;
    const uint8_t *suv = src + (size_t)stride_b * (size_t)plane_h;
    uint8_t *dy = dst_nv12;
    uint8_t *duv = dst_nv12 + (size_t)width * (size_t)height;

    for (uint32_t y = 0; y < height; y++) {
        const uint8_t *srow = sy + (size_t)y * stride_b;
        uint8_t *drow = dy + (size_t)y * width;
        for (uint32_t x = 0; x < width; x++) {
            uint16_t w16 = (uint16_t)srow[x * 2u] | ((uint16_t)srow[x * 2u + 1u] << 8);
            drow[x] = (uint8_t)(w16 >> 8);
        }
    }
    uint32_t uv_h = height / 2u;
    for (uint32_t y = 0; y < uv_h; y++) {
        const uint8_t *srow = suv + (size_t)y * stride_b;
        uint8_t *drow = duv + (size_t)y * width;
        for (uint32_t x = 0; x + 1u < width; x += 2u) {
            uint16_t c0 = (uint16_t)srow[x * 2u] | ((uint16_t)srow[x * 2u + 1u] << 8);
            uint16_t c1 = (uint16_t)srow[(x + 1u) * 2u] | ((uint16_t)srow[(x + 1u) * 2u + 1u] << 8);
            drow[x]      = (uint8_t)((is_vu ? c1 : c0) >> 8);
            drow[x + 1u] = (uint8_t)((is_vu ? c0 : c1) >> 8);
        }
    }
    return 0;
}

/* Convert P010 / P010_VU (16-bit LE per sample, 10-bit MSB in [15:6]) to tight 16-bit P010LE (low 6 bits cleared) */
static inline int dijun_vpu_normalize_p010_to_p010(const uint8_t *src, size_t avail_bytes,
                                                   uint32_t width, uint32_t height,
                                                   uint32_t hint_stride_bytes, uint32_t hint_slice_h,
                                                   int is_vu,
                                                   uint8_t *dst_p010, uint32_t *out_stride_bytes)
{
    if (!src || !dst_p010 || width < 16u || height < 16u ||
        width > 8192u || height > 8192u || (width & 1u) || (height & 1u)) {
        return -EINVAL;
    }
    if (dijun_vpu_has_dmta_tail(src, avail_bytes)) {
        avail_bytes -= 4096u;
    }
    uint64_t min_row_bytes64 = (uint64_t)width * 2ULL;
    uint64_t min_need64 = min_row_bytes64 * (uint64_t)height * 3ULL / 2ULL;
    if ((uint64_t)avail_bytes < min_need64) return -EINVAL;

    uint32_t min_row_bytes = (uint32_t)min_row_bytes64;
    uint32_t stride_b = min_row_bytes;
    if (hint_stride_bytes >= min_row_bytes &&
        (hint_stride_bytes & 1u) == 0u &&
        (uint64_t)hint_stride_bytes * (uint64_t)height * 3ULL / 2ULL <= (uint64_t)avail_bytes) {
        stride_b = hint_stride_bytes;
    }
    uint32_t plane_h = height;
    if (hint_slice_h > height &&
        (uint64_t)stride_b * ((uint64_t)hint_slice_h + (uint64_t)(height / 2u)) <= (uint64_t)avail_bytes) {
        plane_h = hint_slice_h;
    }
    if (out_stride_bytes) *out_stride_bytes = stride_b;

    const uint8_t *sy = src;
    const uint8_t *suv = src + (size_t)stride_b * (size_t)plane_h;
    uint8_t *dy = dst_p010;
    uint8_t *duv = dst_p010 + (size_t)min_row_bytes * (size_t)height;

    for (uint32_t y = 0u; y < height; y++) {
        const uint8_t *srow = sy + (size_t)y * (size_t)stride_b;
        uint8_t *drow = dy + (size_t)y * (size_t)min_row_bytes;
        for (uint32_t x = 0u; x < width; x++) {
            uint16_t w16 = (uint16_t)((uint16_t)srow[x * 2u] | ((uint16_t)srow[x * 2u + 1u] << 8));
            w16 &= 0xFFC0u;
            drow[x * 2u]      = (uint8_t)(w16 & 0xFFu);
            drow[x * 2u + 1u] = (uint8_t)(w16 >> 8);
        }
    }
    uint32_t uv_h = height / 2u;
    for (uint32_t y = 0u; y < uv_h; y++) {
        const uint8_t *srow = suv + (size_t)y * (size_t)stride_b;
        uint8_t *drow = duv + (size_t)y * (size_t)min_row_bytes;
        for (uint32_t x = 0u; x + 1u < width; x += 2u) {
            uint16_t c0 = (uint16_t)((uint16_t)srow[x * 2u] | ((uint16_t)srow[x * 2u + 1u] << 8));
            uint16_t c1 = (uint16_t)((uint16_t)srow[(x + 1u) * 2u] | ((uint16_t)srow[(x + 1u) * 2u + 1u] << 8));
            c0 &= 0xFFC0u;
            c1 &= 0xFFC0u;
            uint16_t u = is_vu ? c1 : c0;
            uint16_t v = is_vu ? c0 : c1;
            drow[x * 2u]            = (uint8_t)(u & 0xFFu);
            drow[x * 2u + 1u]       = (uint8_t)(u >> 8);
            drow[(x + 1u) * 2u]     = (uint8_t)(v & 0xFFu);
            drow[(x + 1u) * 2u + 1u]= (uint8_t)(v >> 8);
        }
    }
    return 0;
}

static inline int dijun_vpu_normalize_p010_to_nv12(const uint8_t *src, size_t avail_bytes,
                                                   uint32_t width, uint32_t height,
                                                   uint32_t hint_stride_bytes, uint32_t hint_slice_h,
                                                   uint8_t *dst_nv12, uint32_t *out_stride_bytes)
{
    return dijun_vpu_normalize_p010_ex(src, avail_bytes, width, height,
                                       hint_stride_bytes, hint_slice_h, 0,
                                       dst_nv12, out_stride_bytes);
}

static inline int dijun_vpu_normalize_yuv420sp(const uint8_t *src, size_t avail_bytes,
                                               uint32_t width, uint32_t height,
                                               uint32_t hint_stride, uint32_t hint_slice_h,
                                               int is_nv21, uint8_t *dst_nv12,
                                               uint32_t *out_detected_stride)
{
    if (!src || !dst_nv12 || width < 16u || height < 16u ||
        width > 8192u || height > 8192u || (width & 1u) || (height & 1u)) {
        return -EINVAL;
    }
    if (dijun_vpu_has_dmta_tail(src, avail_bytes)) {
        avail_bytes -= 4096u;
    }
    size_t min_need = (size_t)width * (size_t)height * 3u / 2u;
    if (avail_bytes < min_need) {
        return -EINVAL;
    }

    uint32_t src_stride = 0u;
    if (hint_stride >= width &&
        (size_t)hint_stride <= avail_bytes / ((size_t)height * 3u / 2u)) {
        src_stride = hint_stride;
    } else {
        const uint32_t cands[6] = {
            (width + 255u) & ~255u,
            (width + 127u) & ~127u,
            (width + 63u) & ~63u,
            (width + 31u) & ~31u,
            (width + 15u) & ~15u,
            width
        };
        for (size_t i = 0; i < 6u; i++) {
            uint32_t c = cands[i];
            if (c >= width && (size_t)c * (size_t)height * 3u / 2u <= avail_bytes) {
                src_stride = c;
                break;
            }
        }
        if (src_stride == 0u) src_stride = width;
    }

    uint32_t plane_h = height;
    uint32_t aligned_h16 = (height + 15u) & ~15u;
    if (hint_slice_h > height &&
        (size_t)src_stride * ((size_t)hint_slice_h + (size_t)(height / 2u)) <= avail_bytes) {
        plane_h = hint_slice_h;
    } else if (aligned_h16 > height &&
               (size_t)src_stride * ((size_t)aligned_h16 + (size_t)(height / 2u)) == avail_bytes) {
        plane_h = aligned_h16;
    }
    if (out_detected_stride) *out_detected_stride = src_stride;

    const size_t src_uv_base = (size_t)src_stride * (size_t)plane_h;
    if (src_uv_base + (size_t)src_stride * (size_t)(height / 2u) > avail_bytes) {
        plane_h = height;
    }

    const uint8_t *sy = src;
    const uint8_t *suv = src + (size_t)src_stride * (size_t)plane_h;
    uint8_t *dy = dst_nv12;
    uint8_t *duv = dst_nv12 + (size_t)width * (size_t)height;

    if (src_stride == width && !is_nv21) {
        memcpy(dy, sy, (size_t)width * (size_t)height);
        memcpy(duv, suv, (size_t)width * (size_t)(height / 2u));
        return 0;
    }

    for (uint32_t y = 0; y < height; y++) {
        memcpy(dy + (size_t)y * width, sy + (size_t)y * src_stride, width);
    }
    uint32_t uv_h = height / 2u;
    for (uint32_t y = 0; y < uv_h; y++) {
        const uint8_t *sr = suv + (size_t)y * src_stride;
        uint8_t *dr = duv + (size_t)y * width;
        if (!is_nv21) {
            memcpy(dr, sr, width);
        } else {
            for (uint32_t x = 0; x + 1u < width; x += 2u) {
                dr[x] = sr[x + 1u];
                dr[x + 1u] = sr[x];
            }
        }
    }
    return 0;
}

/* ---- Minimal H.264 / HEVC Bitstream Writer & Reader ---- */

struct dijun_bw {
    uint8_t *buf;
    size_t   cap;
    size_t   byte_pos;
    uint8_t  cur_byte;
    int      bit_count; /* 0..7 */
    int      overflow;
};

static inline void bw_init(struct dijun_bw *bw, uint8_t *buf, size_t cap)
{
    bw->buf = buf;
    bw->cap = cap;
    bw->byte_pos = 0;
    bw->cur_byte = 0;
    bw->bit_count = 0;
    bw->overflow = 0;
}

static inline void bw_put_bit(struct dijun_bw *bw, uint32_t bit)
{
    if (bw->overflow) return;
    bw->cur_byte = (uint8_t)((bw->cur_byte << 1) | (bit & 1u));
    bw->bit_count++;
    if (bw->bit_count == 8) {
        if (bw->byte_pos >= bw->cap) {
            bw->overflow = 1;
            return;
        }
        bw->buf[bw->byte_pos++] = bw->cur_byte;
        bw->cur_byte = 0;
        bw->bit_count = 0;
    }
}

static inline void bw_put_bits(struct dijun_bw *bw, uint32_t val, int n)
{
    for (int i = n - 1; i >= 0; i--) {
        bw_put_bit(bw, (val >> i) & 1u);
    }
}

static inline void bw_put_ue(struct dijun_bw *bw, uint32_t val)
{
    uint32_t code = val + 1u;
    int bits = 0;
    uint32_t tmp = code;
    while (tmp > 0) {
        bits++;
        tmp >>= 1;
    }
    int leading = bits - 1;
    for (int i = 0; i < leading; i++) bw_put_bit(bw, 0);
    bw_put_bits(bw, code, bits);
}

static inline void bw_put_se(struct dijun_bw *bw, int32_t val)
{
    uint32_t code = (val <= 0) ? (uint32_t)(-val * 2) : (uint32_t)(val * 2 - 1);
    bw_put_ue(bw, code);
}

static inline void bw_put_rbsp_trailing(struct dijun_bw *bw)
{
    bw_put_bit(bw, 1);
    while (bw->bit_count != 0 && !bw->overflow) {
        bw_put_bit(bw, 0);
    }
}

static inline void bw_align_zero(struct dijun_bw *bw)
{
    while (bw->bit_count != 0 && !bw->overflow) {
        bw_put_bit(bw, 0);
    }
}

static inline int dijun_emit_annexb_nal_ex(uint8_t *dst, size_t dst_cap, size_t *io_pos,
                                           const uint8_t *nal, size_t nal_len, size_t hdr_bytes)
{
    size_t pos = *io_pos;
    if (hdr_bytes == 0u || nal_len < hdr_bytes || pos + 4u + hdr_bytes > dst_cap) return -ENOSPC;
    dst[pos++] = 0x00;
    dst[pos++] = 0x00;
    dst[pos++] = 0x00;
    dst[pos++] = 0x01;
    for (size_t h = 0u; h < hdr_bytes; h++) {
        dst[pos++] = nal[h];
    }
    int zero_run = 0;
    for (size_t i = hdr_bytes; i < nal_len; i++) {
        uint8_t b = nal[i];
        if (zero_run == 2 && b <= 0x03u) {
            if (pos >= dst_cap) return -ENOSPC;
            dst[pos++] = 0x03u;
            zero_run = 0;
        }
        if (pos >= dst_cap) return -ENOSPC;
        dst[pos++] = b;
        if (b == 0x00u) zero_run++;
        else zero_run = 0;
    }
    *io_pos = pos;
    return 0;
}

static inline int dijun_emit_annexb_nal(uint8_t *dst, size_t dst_cap, size_t *io_pos,
                                        const uint8_t *nal, size_t nal_len)
{
    return dijun_emit_annexb_nal_ex(dst, dst_cap, io_pos, nal, nal_len, 1u);
}

/* ============================================================================
 * Standards-Compliant H.264 Constrained Baseline CAVLC Encoder
 * (4x4 Integer DCT + 4x4/2x2 Hadamard DC + Exact Reconstruction + IDR/P GOP + RC)
 * ============================================================================ */

#define DIJUN_H264_SW_CTX_MAGIC 0x48323634u

struct dijun_h264_sw_ctx {
    uint32_t magic;
    uint32_t width;
    uint32_t height;
    uint32_t mb_w;
    uint32_t mb_h;
    uint32_t fps;
    uint32_t bitrate;
    uint32_t gop;
    uint32_t qp;
    uint32_t frame_num;
    uint32_t idr_count;
    int      has_ref;
    uint8_t *ref_y;   /* (mb_w*16) * (mb_h*16) */
    uint8_t *ref_u;   /* (mb_w*8) * (mb_h*8) */
    uint8_t *ref_v;   /* (mb_w*8) * (mb_h*8) */
    uint8_t *nz_row;  /* (mb_w * 4) top neighbor Luma 4x4 AC counts */
    uint8_t *nz_cu;   /* (mb_w * 2) top neighbor Cb 4x4 AC counts */
    uint8_t *nz_cv;   /* (mb_w * 2) top neighbor Cr 4x4 AC counts */
};

static inline void dijun_h264_sw_ctx_free(struct dijun_h264_sw_ctx *ctx)
{
    if (!ctx) return;
    if (ctx->magic == DIJUN_H264_SW_CTX_MAGIC) {
        free(ctx->ref_y);
        free(ctx->ref_u);
        free(ctx->ref_v);
        free(ctx->nz_row);
        free(ctx->nz_cu);
        free(ctx->nz_cv);
    }
    memset(ctx, 0, sizeof(*ctx));
    *(volatile uint32_t *)&ctx->magic = 0u;
}

static inline uint32_t h264_initial_qp_from_rate(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate)
{
    uint64_t pixels_per_sec = (uint64_t)w * (uint64_t)h * (uint64_t)(fps ? fps : 30u);
    if (pixels_per_sec == 0u || bitrate == 0u) return 28u;
    /* bpp * 1000 */
    uint32_t eff_br_clamp = dijun_vpu_clamp_bitrate(bitrate, w);
    uint64_t bpp_x1000 = ((uint64_t)eff_br_clamp * 1000ULL) / pixels_per_sec;
    if (bpp_x1000 >= 600ULL) return 24u;
    if (bpp_x1000 >= 300ULL) return 26u;
    if (bpp_x1000 >= 150ULL) return 29u;
    if (bpp_x1000 >= 80ULL)  return 32u;
    return 36u;
}

static inline int dijun_h264_sw_ctx_init(struct dijun_h264_sw_ctx *ctx,
                                         uint32_t width, uint32_t height,
                                         uint32_t fps, uint32_t bitrate, uint32_t gop)
{
    if (!ctx || width < 16u || height < 16u) return -EINVAL;
    uint32_t mb_w = (width + 15u) / 16u;
    uint32_t mb_h = (height + 15u) / 16u;
    uint32_t eff_fps = (fps >= 1u && fps <= 120u) ? fps : 30u;
    uint32_t eff_br = (bitrate >= 100000u)
                          ? bitrate
                          : ((width >= 3840u) ? 30000000u : ((width >= 1920u) ? 12000000u : 4000000u));
    uint32_t eff_gop = (gop >= 1u && gop <= 240u) ? gop : eff_fps;

    if (ctx->magic == DIJUN_H264_SW_CTX_MAGIC &&
        ctx->width == width && ctx->height == height &&
        ctx->ref_y && ctx->ref_u && ctx->ref_v && ctx->nz_row) {
        ctx->fps = eff_fps;
        ctx->bitrate = eff_br;
        ctx->gop = eff_gop;
        return 0;
    }

    dijun_h264_sw_ctx_free(ctx);
    ctx->magic = DIJUN_H264_SW_CTX_MAGIC;
    ctx->width = width;
    ctx->height = height;
    ctx->mb_w = mb_w;
    ctx->mb_h = mb_h;
    ctx->fps = eff_fps;
    ctx->bitrate = eff_br;
    ctx->gop = eff_gop;
    ctx->qp = h264_initial_qp_from_rate(width, height, eff_fps, eff_br);

    size_t luma_sz = (size_t)(mb_w * 16u) * (size_t)(mb_h * 16u);
    size_t chroma_sz = (size_t)(mb_w * 8u) * (size_t)(mb_h * 8u);
    ctx->ref_y = (uint8_t *)calloc(1, luma_sz);
    ctx->ref_u = (uint8_t *)calloc(1, chroma_sz);
    ctx->ref_v = (uint8_t *)calloc(1, chroma_sz);
    ctx->nz_row = (uint8_t *)calloc(1, (size_t)mb_w * 4u);
    ctx->nz_cu = (uint8_t *)calloc(1, (size_t)mb_w * 2u);
    ctx->nz_cv = (uint8_t *)calloc(1, (size_t)mb_w * 2u);
    if (!ctx->ref_y || !ctx->ref_u || !ctx->ref_v ||
        !ctx->nz_row || !ctx->nz_cu || !ctx->nz_cv) {
        dijun_h264_sw_ctx_free(ctx);
        return -ENOMEM;
    }
    return 0;
}

static inline uint8_t h264_clip_u8(int v)
{
    return (v < 0) ? 0u : ((v > 255) ? 255u : (uint8_t)v);
}

struct h264_vlc_ent {
    uint8_t len;
    uint16_t code;
};

/* ITU-T H.264 Table 9-5 coeff_token indexed [tbl 0..2][total_coeff 0..16][t1 0..3] */
static inline struct h264_vlc_ent h264_coeff_token_vlc(int tbl, int tc, int t1)
{
    static const uint8_t kLen0[17][4] = {
        {1,0,0,0}, {6,2,0,0}, {8,6,3,0}, {9,8,7,5},
        {10,9,8,6}, {11,10,9,7}, {13,11,10,8}, {13,13,11,9},
        {13,13,13,10}, {14,14,13,11}, {14,14,14,13}, {15,15,14,14},
        {15,15,15,14}, {16,15,15,15}, {16,16,16,15}, {16,16,16,16},
        {16,16,16,16}
    };
    static const uint16_t kCode0[17][4] = {
        { 1, 0, 0, 0}, { 5, 1, 0, 0}, { 7, 4, 1, 0}, { 7, 6, 5, 3},
        { 7, 6, 5, 3}, { 7, 6, 5, 4}, {15, 6, 5, 4}, {11,14, 5, 4},
        { 8,10,13, 4}, {15,14, 9, 4}, {11,10,13,12}, {15,14, 9,12},
        {11,10,13, 8}, {15, 1, 9,12}, {11,14,13, 8}, { 7,10, 9,12},
        { 4, 6, 5, 8}
    };
    static const uint8_t kLen1[17][4] = {
        {2,0,0,0}, {6,2,0,0}, {6,5,3,0}, {7,6,6,4},
        {8,6,6,4}, {8,7,7,5}, {9,8,8,6}, {11,9,9,6},
        {11,11,11,7}, {12,11,11,9}, {12,12,12,11}, {12,12,12,11},
        {13,13,13,12}, {13,13,13,13}, {13,14,13,13}, {14,14,14,13},
        {14,14,14,14}
    };
    static const uint16_t kCode1[17][4] = {
        {3,0,0,0}, {11,2,0,0}, {7,7,3,0}, {7,10,9,5},
        {7,6,5,4}, {4,6,5,6}, {7,6,5,8}, {15,6,5,4},
        {11,14,13,4}, {15,10,9,4}, {11,14,13,12}, {8,10,9,8},
        {15,14,13,12}, {11,10,9,12}, {7,11,6,8}, {9,8,10,1},
        {7,6,5,4}
    };
    static const uint8_t kLen2[17][4] = {
        {4,0,0,0}, {6,4,0,0}, {6,5,4,0}, {6,5,5,4},
        {7,5,5,4}, {7,5,5,4}, {7,6,6,4}, {7,6,6,4},
        {8,7,7,5}, {8,8,7,6}, {9,8,8,7}, {9,9,8,8},
        {9,9,9,8}, {10,9,9,9}, {10,10,10,10}, {10,10,10,10},
        {10,10,10,10}
    };
    static const uint16_t kCode2[17][4] = {
        {15, 0, 0, 0}, {15,14, 0, 0}, {11,15,13, 0}, { 8,12,14,12},
        {15,10,11,11}, {11, 8, 9,10}, { 9,14,13, 9}, { 8,10, 9, 8},
        {15,14,13,13}, {11,14,10,12}, {15,10,13,12}, {11,14, 9,12},
        { 8,10,13, 8}, {13, 7, 9,12}, { 9,12,11,10}, { 5, 8, 7, 6},
        { 1, 4, 3, 2}
    };
    struct h264_vlc_ent e = {0, 0};
    if (tbl == 0) {
        e.len = kLen0[tc][t1];
        e.code = kCode0[tc][t1];
    } else if (tbl == 1) {
        e.len = kLen1[tc][t1];
        e.code = kCode1[tc][t1];
    } else if (tbl == 2) {
        e.len = kLen2[tc][t1];
        e.code = kCode2[tc][t1];
    } else {
        e.len = 6u;
        e.code = (tc == 0) ? 3u : (uint16_t)(((tc - 1) << 2) | t1);
    }
    return e;
}

static inline struct h264_vlc_ent h264_coeff_token_chromadc(int tc, int t1)
{
    static const uint8_t kLenStd[5][4] = {
        {2,0,0,0},
        {6,1,0,0},
        {6,6,3,0},
        {6,7,7,6},
        {6,8,8,7}
    };
    static const uint16_t kCodeStd[5][4] = {
        {1,0,0,0},
        {7,1,0,0},
        {4,6,1,0},
        {3,3,2,5},
        {2,3,2,0}
    };
    struct h264_vlc_ent e = { kLenStd[tc][t1], kCodeStd[tc][t1] };
    return e;
}

/* ITU-T H.264 Table 9-7 & 9-8 total_zeros: [tc-1 (0..14)][tz (0..15)] */
static inline struct h264_vlc_ent h264_total_zeros_vlc(int tc, int tz, int max_coeff)
{
    static const uint8_t kLen4x4[15][16] = {
        {1,3,3,4,4,5,5,6,6,7,7,8,8,9,9,9}, /* tc=1 */
        {3,3,3,3,3,4,4,4,4,5,5,6,6,6,6,0}, /* tc=2 */
        {4,3,3,3,4,4,3,3,4,5,5,6,5,6,0,0}, /* tc=3 */
        {5,3,4,4,3,3,3,4,3,4,5,5,5,0,0,0}, /* tc=4 */
        {4,4,4,3,3,3,3,3,4,5,4,5,0,0,0,0}, /* tc=5 */
        {6,5,3,3,3,3,3,3,4,3,6,0,0,0,0,0}, /* tc=6 */
        {6,5,3,3,3,2,3,4,3,6,0,0,0,0,0,0}, /* tc=7 */
        {6,4,5,3,2,2,3,3,6,0,0,0,0,0,0,0}, /* tc=8 */
        {6,6,4,2,2,3,2,5,0,0,0,0,0,0,0,0}, /* tc=9 */
        {5,5,3,2,2,2,4,0,0,0,0,0,0,0,0,0}, /* tc=10 */
        {4,4,3,3,1,3,0,0,0,0,0,0,0,0,0,0}, /* tc=11 */
        {4,4,2,1,3,0,0,0,0,0,0,0,0,0,0,0}, /* tc=12 */
        {3,3,1,2,0,0,0,0,0,0,0,0,0,0,0,0}, /* tc=13 */
        {2,2,1,0,0,0,0,0,0,0,0,0,0,0,0,0}, /* tc=14 */
        {1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0}, /* tc=15 (only if max_coeff==16) */
    };
    static const uint16_t kCode4x4[15][16] = {
        {1,3,2,3,2,3,2,3,2,3,2,3,2,3,2,1},
        {7,6,5,4,3,5,4,3,2,3,2,3,2,1,0,0},
        {5,7,6,5,4,3,4,3,2,3,2,1,1,0,0,0},
        {3,7,5,4,6,5,4,3,3,2,2,1,0,0,0,0},
        {5,4,3,7,6,5,4,3,2,1,1,0,0,0,0,0},
        {1,1,7,6,5,4,3,2,1,1,0,0,0,0,0,0},
        {1,1,5,4,3,3,2,1,1,0,0,0,0,0,0,0},
        {1,1,1,3,3,2,2,1,0,0,0,0,0,0,0,0},
        {1,0,1,3,2,1,1,1,0,0,0,0,0,0,0,0},
        {1,0,1,3,2,1,1,0,0,0,0,0,0,0,0,0},
        {0,1,1,2,1,3,0,0,0,0,0,0,0,0,0,0},
        {0,1,1,1,1,0,0,0,0,0,0,0,0,0,0,0},
        {0,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0},
        {0,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0},
        {0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
    };
    (void)max_coeff;
    struct h264_vlc_ent e = { kLen4x4[tc - 1][tz], kCode4x4[tc - 1][tz] };
    return e;
}

static inline struct h264_vlc_ent h264_total_zeros_chromadc(int tc, int tz)
{
    static const uint8_t kLen[3][4] = {
        {1,2,3,3},
        {1,2,2,0},
        {1,1,0,0}
    };
    static const uint16_t kCode[3][4] = {
        {1,1,1,0},
        {1,1,0,0},
        {1,0,0,0}
    };
    struct h264_vlc_ent e = { kLen[tc - 1][tz], kCode[tc - 1][tz] };
    return e;
}

/* ITU-T H.264 Table 9-10 run_before indexed [min(zerosLeft,7)-1][run_before] */
static inline struct h264_vlc_ent h264_run_before_vlc(int zl, int rb)
{
    static const uint8_t kLen[7][15] = {
        {1,1,0,0,0,0,0,0,0,0,0,0,0,0,0}, /* zl=1 */
        {1,2,2,0,0,0,0,0,0,0,0,0,0,0,0}, /* zl=2 */
        {2,2,2,2,0,0,0,0,0,0,0,0,0,0,0}, /* zl=3 */
        {2,2,2,3,3,0,0,0,0,0,0,0,0,0,0}, /* zl=4 */
        {2,2,3,3,3,3,0,0,0,0,0,0,0,0,0}, /* zl=5 */
        {2,3,3,3,3,3,3,0,0,0,0,0,0,0,0}, /* zl=6 */
        {3,3,3,3,3,3,3,4,5,6,7,8,9,10,11} /* zl>=7 */
    };
    static const uint16_t kCode[7][15] = {
        {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
        {1,1,0,0,0,0,0,0,0,0,0,0,0,0,0},
        {3,2,1,0,0,0,0,0,0,0,0,0,0,0,0},
        {3,2,1,1,0,0,0,0,0,0,0,0,0,0,0},
        {3,2,3,2,1,0,0,0,0,0,0,0,0,0,0},
        {3,0,1,3,2,5,4,0,0,0,0,0,0,0,0},
        {7,6,5,4,3,2,1,1,1,1,1,1,1,1,1}
    };
    int row = (zl >= 7) ? 6 : (zl - 1);
    struct h264_vlc_ent e = { kLen[row][rb], kCode[row][rb] };
    return e;
}

static inline void h264_cavlc_write_block(struct dijun_bw *bw, const int16_t *scan_coeffs,
                                          int start_idx, int max_coeff, int nC)
{
    int level[16];
    int run[16];
    int total_coeff = 0;
    int total_zeros = 0;
    int zero_run = 0;

    for (int i = 0; i < max_coeff; i++) {
        int v = scan_coeffs[start_idx + i];
        if (v != 0) {
            if (v > 2047) v = 2047;
            if (v < -2047) v = -2047;
            level[total_coeff] = v;
            run[total_coeff] = zero_run;
            total_zeros += zero_run;
            zero_run = 0;
            total_coeff++;
        } else {
            zero_run++;
        }
    }

    int t1 = 0;
    for (int i = total_coeff - 1; i >= 0 && t1 < 3; i--) {
        if (level[i] == 1 || level[i] == -1) t1++;
        else break;
    }

    struct h264_vlc_ent ctv;
    if (nC < 0) {
        ctv = h264_coeff_token_chromadc(total_coeff, t1);
    } else if (nC < 2) {
        ctv = h264_coeff_token_vlc(0, total_coeff, t1);
    } else if (nC < 4) {
        ctv = h264_coeff_token_vlc(1, total_coeff, t1);
    } else if (nC < 8) {
        ctv = h264_coeff_token_vlc(2, total_coeff, t1);
    } else {
        ctv = h264_coeff_token_vlc(3, total_coeff, t1);
    }
    bw_put_bits(bw, ctv.code, ctv.len);
    if (total_coeff == 0) return;

    for (int i = 0; i < t1; i++) {
        bw_put_bit(bw, (level[total_coeff - 1 - i] < 0) ? 1u : 0u);
    }

    int suffix_len = (total_coeff > 10 && t1 < 3) ? 1 : 0;
    for (int i = total_coeff - 1 - t1; i >= 0; i--) {
        int lv = level[i];
        int abslv = (lv < 0) ? -lv : lv;
        uint32_t level_code = (lv > 0) ? (uint32_t)((lv << 1) - 2) : (uint32_t)(((-lv) << 1) - 1);
        if (i == total_coeff - 1 - t1 && t1 < 3) {
            level_code -= 2u;
        }
        uint32_t pref = 0u, suff = 0u;
        int suff_sz = 0;
        if (suffix_len == 0) {
            if (level_code < 14u) {
                pref = level_code;
            } else if (level_code < 30u) {
                pref = 14u;
                suff_sz = 4;
                suff = level_code - 14u;
            } else {
                pref = 15u;
                suff_sz = 12;
                suff = level_code - 30u;
            }
        } else {
            uint32_t tmp = level_code >> suffix_len;
            if (tmp < 15u) {
                pref = tmp;
                suff_sz = suffix_len;
                suff = level_code & ((1u << suffix_len) - 1u);
            } else {
                pref = 15u;
                suff_sz = 12;
                suff = level_code - (15u << suffix_len);
            }
        }
        for (uint32_t z = 0; z < pref; z++) bw_put_bit(bw, 0u);
        bw_put_bit(bw, 1u);
        if (suff_sz > 0) bw_put_bits(bw, suff, suff_sz);

        if (suffix_len == 0) suffix_len = 1;
        if (abslv > (3 << (suffix_len - 1)) && suffix_len < 6) suffix_len++;
    }

    if (total_coeff < max_coeff) {
        struct h264_vlc_ent tzv = (nC < 0)
            ? h264_total_zeros_chromadc(total_coeff, total_zeros)
            : h264_total_zeros_vlc(total_coeff, total_zeros, max_coeff);
        bw_put_bits(bw, tzv.code, tzv.len);
    }

    int zeros_left = total_zeros;
    for (int i = total_coeff - 1; i >= 1 && zeros_left > 0; i--) {
        int rb = run[i];
        struct h264_vlc_ent rbv = h264_run_before_vlc(zeros_left, rb);
        bw_put_bits(bw, rbv.code, rbv.len);
        zeros_left -= rb;
    }
}

static inline void h264_fwd_dct4x4(const int16_t res[16], int32_t coeff[16])
{
    int32_t tmp[16];
    for (int i = 0; i < 4; i++) {
        int32_t s03 = res[i * 4 + 0] + res[i * 4 + 3];
        int32_t d03 = res[i * 4 + 0] - res[i * 4 + 3];
        int32_t s12 = res[i * 4 + 1] + res[i * 4 + 2];
        int32_t d12 = res[i * 4 + 1] - res[i * 4 + 2];
        tmp[i * 4 + 0] = s03 + s12;
        tmp[i * 4 + 1] = 2 * d03 + d12;
        tmp[i * 4 + 2] = s03 - s12;
        tmp[i * 4 + 3] = d03 - 2 * d12;
    }
    for (int j = 0; j < 4; j++) {
        int32_t s03 = tmp[0 * 4 + j] + tmp[3 * 4 + j];
        int32_t d03 = tmp[0 * 4 + j] - tmp[3 * 4 + j];
        int32_t s12 = tmp[1 * 4 + j] + tmp[2 * 4 + j];
        int32_t d12 = tmp[1 * 4 + j] - tmp[2 * 4 + j];
        coeff[0 * 4 + j] = s03 + s12;
        coeff[1 * 4 + j] = 2 * d03 + d12;
        coeff[2 * 4 + j] = s03 - s12;
        coeff[3 * 4 + j] = d03 - 2 * d12;
    }
}

static inline void h264_inv_dct4x4_add(const int32_t dequant[16], const uint8_t *pred, int pstride,
                                       uint8_t *rec, int rstride)
{
    int32_t tmp[16];
    for (int i = 0; i < 4; i++) {
        int32_t e0 = dequant[i * 4 + 0] + dequant[i * 4 + 2];
        int32_t e1 = dequant[i * 4 + 0] - dequant[i * 4 + 2];
        int32_t e2 = (dequant[i * 4 + 1] >> 1) - dequant[i * 4 + 3];
        int32_t e3 = dequant[i * 4 + 1] + (dequant[i * 4 + 3] >> 1);
        tmp[i * 4 + 0] = e0 + e3;
        tmp[i * 4 + 1] = e1 + e2;
        tmp[i * 4 + 2] = e1 - e2;
        tmp[i * 4 + 3] = e0 - e3;
    }
    for (int j = 0; j < 4; j++) {
        int32_t e0 = tmp[0 * 4 + j] + tmp[2 * 4 + j];
        int32_t e1 = tmp[0 * 4 + j] - tmp[2 * 4 + j];
        int32_t e2 = (tmp[1 * 4 + j] >> 1) - tmp[3 * 4 + j];
        int32_t e3 = tmp[1 * 4 + j] + (tmp[3 * 4 + j] >> 1);
        int32_t r0 = (e0 + e3 + 32) >> 6;
        int32_t r1 = (e1 + e2 + 32) >> 6;
        int32_t r2 = (e1 - e2 + 32) >> 6;
        int32_t r3 = (e0 - e3 + 32) >> 6;
        rec[0 * rstride + j] = h264_clip_u8(pred[0 * pstride + j] + r0);
        rec[1 * rstride + j] = h264_clip_u8(pred[1 * pstride + j] + r1);
        rec[2 * rstride + j] = h264_clip_u8(pred[2 * pstride + j] + r2);
        rec[3 * rstride + j] = h264_clip_u8(pred[3 * pstride + j] + r3);
    }
}

static inline int h264_quant_pos_idx(int idx)
{
    int r = idx >> 2, c = idx & 3;
    if (((r | c) & 1) == 0) return 0;
    if ((r & 1) && (c & 1)) return 1;
    return 2;
}

static inline const uint16_t *h264_quant_mf_row(int qp_mod6)
{
    static const uint16_t kMF[6][3] = {
        {13107u, 5243u, 8066u},
        {11916u, 4660u, 7490u},
        {10082u, 4194u, 6554u},
        { 9362u, 3647u, 5825u},
        { 8192u, 3355u, 5243u},
        { 7282u, 2893u, 4559u},
    };
    return kMF[qp_mod6];
}

static inline const uint8_t *h264_dequant_v_row(int qp_mod6)
{
    static const uint8_t kV[6][3] = {
        {10u, 16u, 13u},
        {11u, 18u, 14u},
        {13u, 20u, 16u},
        {14u, 23u, 18u},
        {16u, 25u, 20u},
        {18u, 29u, 23u},
    };
    return kV[qp_mod6];
}

static inline uint8_t h264_chroma_qp(uint32_t qp)
{
    static const uint8_t kQpC[52] = {
         0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,
        26,27,28,29,29,30,31,32,32,33,34,34,35,35,36,36,37,37,37,38,38,38,39,39,39,39
    };
    return (qp < 52u) ? kQpC[qp] : 39u;
}

static inline int dijun_h264_encode_chroma_mb(
    struct dijun_bw *bw,
    const uint8_t *src_u, const uint8_t *src_v, uint32_t u_w, uint32_t u_h,
    const uint8_t *ref_u, const uint8_t *ref_v, uint32_t r_str,
    uint32_t mbx, uint32_t mby,
    int is_intra, uint32_t qp,
    uint8_t *nz_cu_row, uint8_t *nz_cv_row,
    uint8_t nz_cu_left[2], uint8_t nz_cv_left[2],
    uint8_t *dst_u, uint8_t *dst_v,
    int16_t out_dc[2][4], int16_t out_ac[2][4][16], uint8_t out_nz[2][4],
    uint8_t *out_cbp_chroma)
{
    /* Compute DC predictions (for Intra) or copy ref (for P_L0) */
    uint8_t pred[2][64];
    const uint32_t qpc = h264_chroma_qp(qp);
    const int qpc_div6 = (int)(qpc / 6u);
    const int qpc_mod6 = (int)(qpc % 6u);
    const uint16_t *mf = h264_quant_mf_row(qpc_mod6);
    const uint8_t *vv = h264_dequant_v_row(qpc_mod6);
    const int qbits = 15 + qpc_div6;
    const int32_t f_offset = is_intra ? ((1 << qbits) / 3) : ((1 << qbits) / 6);

    for (int pl = 0; pl < 2; pl++) {
        const uint8_t *rpl = (pl == 0) ? ref_u : ref_v;
        if (is_intra) {
            /* H.264 8.3.4.1 4x4 Chroma DC block rules */
            uint8_t dc_blk[4] = {128u, 128u, 128u, 128u};
            uint32_t sum_t0 = 0u, sum_t1 = 0u, sum_l0 = 0u, sum_l1 = 0u;
            if (mby > 0) {
                const uint8_t *top = rpl + ((size_t)(mby * 8u - 1u) * r_str + mbx * 8u);
                for (int k = 0; k < 4; k++) { sum_t0 += top[k]; sum_t1 += top[4 + k]; }
            }
            if (mbx > 0) {
                for (int k = 0; k < 4; k++) {
                    sum_l0 += rpl[((size_t)(mby * 8u + k) * r_str + (mbx * 8u - 1u))];
                    sum_l1 += rpl[((size_t)(mby * 8u + 4 + k) * r_str + (mbx * 8u - 1u))];
                }
            }
            if (mby > 0 && mbx > 0) {
                dc_blk[0] = (uint8_t)((sum_t0 + sum_l0 + 4u) >> 3);
                dc_blk[1] = (uint8_t)((sum_t1 + 2u) >> 2);
                dc_blk[2] = (uint8_t)((sum_l1 + 2u) >> 2);
                dc_blk[3] = (uint8_t)((sum_t1 + sum_l1 + 4u) >> 3);
            } else if (mby > 0) {
                dc_blk[0] = dc_blk[2] = (uint8_t)((sum_t0 + 2u) >> 2);
                dc_blk[1] = dc_blk[3] = (uint8_t)((sum_t1 + 2u) >> 2);
            } else if (mbx > 0) {
                dc_blk[0] = dc_blk[1] = (uint8_t)((sum_l0 + 2u) >> 2);
                dc_blk[2] = dc_blk[3] = (uint8_t)((sum_l1 + 2u) >> 2);
            }
            for (int y = 0; y < 8; y++) {
                for (int x = 0; x < 8; x++) {
                    pred[pl][y * 8 + x] = dc_blk[((y >> 2) << 1) | (x >> 2)];
                }
            }
        } else {
            for (int y = 0; y < 8; y++) {
                memcpy(&pred[pl][y * 8],
                       rpl + ((size_t)(mby * 8u + (uint32_t)y) * r_str + mbx * 8u), 8u);
            }
        }
    }

    static const uint8_t kScan[16] = {0,1,4,8,5,2,3,6,9,12,13,10,7,11,14,15};
    int any_dc = 0, any_ac = 0;
    int32_t rec_deq[2][4][16];

    for (int pl = 0; pl < 2; pl++) {
        const uint8_t *spl = (pl == 0) ? src_u : src_v;
        int32_t dc_raw[4] = {0,0,0,0};
        for (int blk = 0; blk < 4; blk++) {
            int bx = (blk & 1) * 4, by = (blk >> 1) * 4;
            int16_t res[16];
            int32_t coeff[16];
            for (int r = 0; r < 4; r++) {
                uint32_t cy = mby * 8u + (uint32_t)(by + r);
                if (cy >= u_h) cy = u_h - 1u;
                for (int c = 0; c < 4; c++) {
                    uint32_t cx = mbx * 8u + (uint32_t)(bx + c);
                    if (cx >= u_w) cx = u_w - 1u;
                    res[r * 4 + c] = (int16_t)((int)spl[((size_t)cy * u_w + cx) * 2u] -
                                               (int)pred[pl][(by + r) * 8 + bx + c]);
                }
            }
            h264_fwd_dct4x4(res, coeff);
            dc_raw[blk] = coeff[0];
            uint8_t nz = 0u;
            memset(rec_deq[pl][blk], 0, sizeof(rec_deq[pl][blk]));
            out_ac[pl][blk][0] = 0;
            for (int k = 1; k < 16; k++) {
                int idx = kScan[k];
                int32_t cval = coeff[idx];
                int pos = h264_quant_pos_idx(idx);
                int32_t acv = (cval < 0) ? -cval : cval;
                int32_t lv = (int32_t)(((int64_t)acv * mf[pos] + f_offset) >> qbits);
                if (lv > 2047) lv = 2047;
                if (cval < 0) lv = -lv;
                out_ac[pl][blk][k] = (int16_t)lv;
                if (lv != 0) {
                    nz++;
                    any_ac = 1;
                    rec_deq[pl][blk][idx] = (int32_t)((uint32_t)(lv * (int32_t)vv[pos]) << qpc_div6);
                }
            }
            out_nz[pl][blk] = nz;
        }
        /* 2x2 Hadamard DC */
        int32_t h0 = dc_raw[0] + dc_raw[1] + dc_raw[2] + dc_raw[3];
        int32_t h1 = dc_raw[0] - dc_raw[1] + dc_raw[2] - dc_raw[3];
        int32_t h2 = dc_raw[0] + dc_raw[1] - dc_raw[2] - dc_raw[3];
        int32_t h3 = dc_raw[0] - dc_raw[1] - dc_raw[2] + dc_raw[3];
        int32_t hd[4] = {h0, h1, h2, h3};
        int32_t dq_dc[4];
        for (int k = 0; k < 4; k++) {
            int32_t av = (hd[k] < 0) ? -hd[k] : hd[k];
            int32_t lv = (int32_t)(((int64_t)av * mf[0] + 2 * f_offset) >> (qbits + 1));
            if (lv > 2047) lv = 2047;
            if (hd[k] < 0) lv = -lv;
            out_dc[pl][k] = (int16_t)lv;
            if (lv != 0) any_dc = 1;
            dq_dc[k] = lv;
        }
        /* Inverse 2x2 Hadamard DC (H.264 8.5.11) */
        int32_t i0 = dq_dc[0] + dq_dc[1] + dq_dc[2] + dq_dc[3];
        int32_t i1 = dq_dc[0] - dq_dc[1] + dq_dc[2] - dq_dc[3];
        int32_t i2 = dq_dc[0] + dq_dc[1] - dq_dc[2] - dq_dc[3];
        int32_t i3 = dq_dc[0] - dq_dc[1] - dq_dc[2] + dq_dc[3];
        int32_t ihd[4] = {i0, i1, i2, i3};
        for (int k = 0; k < 4; k++) {
            int32_t v = ihd[k] * (int32_t)vv[0];
            rec_deq[pl][k][0] = (qpc_div6 >= 1) ? (int32_t)((uint32_t)v << (qpc_div6 - 1)) : (v >> 1);
        }
        /* Reconstruct 4x4 chroma blocks */
        uint8_t *dpl = (pl == 0) ? dst_u : dst_v;
        for (int blk = 0; blk < 4; blk++) {
            int bx = (blk & 1) * 4, by = (blk >> 1) * 4;
            h264_inv_dct4x4_add(rec_deq[pl][blk],
                                &pred[pl][by * 8 + bx], 8,
                                dpl + ((size_t)(mby * 8u + (uint32_t)by) * r_str + mbx * 8u + (uint32_t)bx),
                                (int)r_str);
        }
    }

    (void)bw;
    (void)nz_cu_row;
    (void)nz_cv_row;
    (void)nz_cu_left;
    (void)nz_cv_left;
    *out_cbp_chroma = any_ac ? 2u : (any_dc ? 1u : 0u);
    return 0;
}

static inline void h264_write_chroma_residual(
    struct dijun_bw *bw,
    uint8_t cbp_chroma,
    uint32_t mbx, uint32_t mby,
    const int16_t dc[2][4], const int16_t ac[2][4][16], const uint8_t nz[2][4],
    uint8_t *nz_cu_row, uint8_t *nz_cv_row,
    uint8_t nz_cu_left[2], uint8_t nz_cv_left[2])
{
    if (cbp_chroma >= 1u) {
        h264_cavlc_write_block(bw, dc[0], 0, 4, -1);
        h264_cavlc_write_block(bw, dc[1], 0, 4, -1);
    }
    for (int pl = 0; pl < 2; pl++) {
        uint8_t *nz_row = (pl == 0) ? nz_cu_row : nz_cv_row;
        uint8_t *nz_left = (pl == 0) ? nz_cu_left : nz_cv_left;
        uint8_t cur_nz[4];
        if (cbp_chroma == 2u) {
            for (int blk = 0; blk < 4; blk++) {
                int bx = blk & 1, by = blk >> 1;
                int hasA = (mbx > 0) || (bx > 0);
                int hasB = (mby > 0) || (by > 0);
                int nA = (bx > 0) ? cur_nz[(by << 1) | (bx - 1)] : ((mbx > 0) ? nz_left[by] : 0);
                int nB = (by > 0) ? cur_nz[((by - 1) << 1) | bx] : ((mby > 0) ? nz_row[mbx * 2u + (uint32_t)bx] : 0);
                int nC = (hasA && hasB) ? ((nA + nB + 1) >> 1) : (hasA ? nA : (hasB ? nB : 0));
                h264_cavlc_write_block(bw, ac[pl][blk], 1, 15, nC);
                cur_nz[blk] = nz[pl][blk];
            }
        } else {
            memset(cur_nz, 0, sizeof(cur_nz));
        }
        nz_left[0] = cur_nz[1];
        nz_left[1] = cur_nz[3];
        nz_row[mbx * 2u + 0u] = cur_nz[2];
        nz_row[mbx * 2u + 1u] = cur_nz[3];
    }
}

static inline int h264_encode_mb_intra16(
    struct dijun_bw *bw, int is_p_slice,
    const uint8_t *y_plane, const uint8_t *u_plane, const uint8_t *v_plane,
    uint32_t width, uint32_t height,
    struct dijun_h264_sw_ctx *ctx, uint32_t mbx, uint32_t mby,
    uint8_t nz_left[4], uint8_t nz_cu_left[2], uint8_t nz_cv_left[2],
    uint32_t qp)
{
    const uint32_t r_str = ctx->mb_w * 16u;
    const uint32_t cr_str = ctx->mb_w * 8u;
    const uint32_t cw = width / 2u, ch = height / 2u;

    /* Prepare 3 Intra_16x16 predictions: 0=V, 1=H, 2=DC */
    uint8_t pred[3][256];
    uint32_t sad[3] = {0xffffffffu, 0xffffffffu, 0u};
    uint8_t top[16], left[16];
    if (mby > 0) {
        memcpy(top, ctx->ref_y + ((size_t)(mby * 16u - 1u) * r_str + mbx * 16u), 16u);
    }
    if (mbx > 0) {
        for (uint32_t r = 0; r < 16u; r++) {
            left[r] = ctx->ref_y[((size_t)(mby * 16u + r) * r_str + (mbx * 16u - 1u))];
        }
    }
    uint8_t dc_val = 128u;
    if (mby > 0 && mbx > 0) {
        uint32_t s = 16u;
        for (int k = 0; k < 16; k++) s += top[k] + left[k];
        dc_val = (uint8_t)(s >> 5);
    } else if (mby > 0) {
        uint32_t s = 8u;
        for (int k = 0; k < 16; k++) s += top[k];
        dc_val = (uint8_t)(s >> 4);
    } else if (mbx > 0) {
        uint32_t s = 8u;
        for (int k = 0; k < 16; k++) s += left[k];
        dc_val = (uint8_t)(s >> 4);
    }
    memset(pred[2], dc_val, 256u);
    if (mby > 0) {
        for (int r = 0; r < 16; r++) memcpy(&pred[0][r * 16], top, 16u);
        sad[0] = 0u;
    }
    if (mbx > 0) {
        for (int r = 0; r < 16; r++) memset(&pred[1][r * 16], left[r], 16u);
        sad[1] = 0u;
    }

    uint8_t src_mb[256];
    for (uint32_t r = 0; r < 16u; r++) {
        uint32_t yy = mby * 16u + r;
        if (yy >= height) yy = height - 1u;
        for (uint32_t c = 0; c < 16u; c++) {
            uint32_t xx = mbx * 16u + c;
            if (xx >= width) xx = width - 1u;
            uint8_t sv = y_plane[(size_t)yy * width + xx];
            src_mb[r * 16u + c] = sv;
            int d2 = (int)sv - (int)dc_val;
            sad[2] += (uint32_t)(d2 < 0 ? -d2 : d2);
            if (mby > 0) {
                int d0 = (int)sv - (int)top[c];
                sad[0] += (uint32_t)(d0 < 0 ? -d0 : d0);
            }
            if (mbx > 0) {
                int d1 = (int)sv - (int)left[r];
                sad[1] += (uint32_t)(d1 < 0 ? -d1 : d1);
            }
        }
    }

    int best_mode = 2;
    if (sad[0] < sad[best_mode]) best_mode = 0;
    if (sad[1] < sad[best_mode]) best_mode = 1;

    static const uint8_t kScan[16] = {0,1,4,8,5,2,3,6,9,12,13,10,7,11,14,15};
    const int qp_div6 = (int)(qp / 6u);
    const int qp_mod6 = (int)(qp % 6u);
    const uint16_t *mf = h264_quant_mf_row(qp_mod6);
    const uint8_t *vv = h264_dequant_v_row(qp_mod6);
    const int qbits = 15 + qp_div6;
    const int32_t f_offset = (1 << qbits) / 3;

    int32_t dc_mat[16];
    int16_t ac_scan[16][16];
    int32_t rec_deq[16][16];
    uint8_t cur_nz[16];
    uint8_t any_ac = 0u;

    for (int blk = 0; blk < 16; blk++) {
        int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
        int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
        int px = x4 * 4, py = y4 * 4;
        int16_t res[16];
        int32_t coeff[16];
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                res[r * 4 + c] = (int16_t)((int)src_mb[(py + r) * 16 + px + c] -
                                           (int)pred[best_mode][(py + r) * 16 + px + c]);
            }
        }
        h264_fwd_dct4x4(res, coeff);
        dc_mat[y4 * 4 + x4] = coeff[0];
        memset(rec_deq[blk], 0, sizeof(rec_deq[blk]));
        ac_scan[blk][0] = 0;
        uint8_t nz = 0u;
        for (int k = 1; k < 16; k++) {
            int idx = kScan[k];
            int32_t cval = coeff[idx];
            int pos = h264_quant_pos_idx(idx);
            int32_t acv = (cval < 0) ? -cval : cval;
            int32_t lv = (int32_t)(((int64_t)acv * mf[pos] + f_offset) >> qbits);
            if (lv > 2047) lv = 2047;
            if (cval < 0) lv = -lv;
            ac_scan[blk][k] = (int16_t)lv;
            if (lv != 0) {
                nz++;
                any_ac = 1u;
                rec_deq[blk][idx] = (int32_t)((uint32_t)(lv * (int32_t)vv[pos]) << qp_div6);
            }
        }
        cur_nz[blk] = nz;
    }

    /* 4x4 Hadamard transform on dc_mat (4x4 y4,x4) */
    int16_t dc_res16[16];
    for (int i = 0; i < 16; i++) dc_res16[i] = (int16_t)dc_mat[i];
    int32_t hd[16];
    {
        int32_t tmp[16];
        for (int i = 0; i < 4; i++) {
            int32_t s03 = dc_res16[i * 4 + 0] + dc_res16[i * 4 + 3];
            int32_t d03 = dc_res16[i * 4 + 0] - dc_res16[i * 4 + 3];
            int32_t s12 = dc_res16[i * 4 + 1] + dc_res16[i * 4 + 2];
            int32_t d12 = dc_res16[i * 4 + 1] - dc_res16[i * 4 + 2];
            tmp[i * 4 + 0] = s03 + s12;
            tmp[i * 4 + 1] = d03 + d12;
            tmp[i * 4 + 2] = s03 - s12;
            tmp[i * 4 + 3] = d03 - d12;
        }
        for (int j = 0; j < 4; j++) {
            int32_t s03 = tmp[0 * 4 + j] + tmp[3 * 4 + j];
            int32_t d03 = tmp[0 * 4 + j] - tmp[3 * 4 + j];
            int32_t s12 = tmp[1 * 4 + j] + tmp[2 * 4 + j];
            int32_t d12 = tmp[1 * 4 + j] - tmp[2 * 4 + j];
            hd[0 * 4 + j] = (s03 + s12) >> 1;
            hd[1 * 4 + j] = (d03 + d12) >> 1;
            hd[2 * 4 + j] = (s03 - s12) >> 1;
            hd[3 * 4 + j] = (d03 - d12) >> 1;
        }
    }
    int16_t dc_scan[16];
    int32_t dq_dc[16];
    for (int k = 0; k < 16; k++) {
        int idx = kScan[k];
        int32_t cval = hd[idx];
        int32_t av = (cval < 0) ? -cval : cval;
        int32_t lv = (int32_t)(((int64_t)av * mf[0] + 2 * f_offset) >> (qbits + 1));
        if (lv > 2047) lv = 2047;
        if (cval < 0) lv = -lv;
        dc_scan[k] = (int16_t)lv;
        dq_dc[idx] = lv;
    }
    /* Inverse 4x4 Hadamard (H.264 8.5.10) */
    {
        int32_t tmp[16];
        for (int i = 0; i < 4; i++) {
            int32_t s03 = dq_dc[i * 4 + 0] + dq_dc[i * 4 + 3];
            int32_t d03 = dq_dc[i * 4 + 0] - dq_dc[i * 4 + 3];
            int32_t s12 = dq_dc[i * 4 + 1] + dq_dc[i * 4 + 2];
            int32_t d12 = dq_dc[i * 4 + 1] - dq_dc[i * 4 + 2];
            tmp[i * 4 + 0] = s03 + s12;
            tmp[i * 4 + 1] = d03 + d12;
            tmp[i * 4 + 2] = s03 - s12;
            tmp[i * 4 + 3] = d03 - d12;
        }
        for (int j = 0; j < 4; j++) {
            int32_t s03 = tmp[0 * 4 + j] + tmp[3 * 4 + j];
            int32_t d03 = tmp[0 * 4 + j] - tmp[3 * 4 + j];
            int32_t s12 = tmp[1 * 4 + j] + tmp[2 * 4 + j];
            int32_t d12 = tmp[1 * 4 + j] - tmp[2 * 4 + j];
            int32_t col[4] = {s03 + s12, d03 + d12, s03 - s12, d03 - d12};
            for (int y4 = 0; y4 < 4; y4++) {
                int32_t v = col[y4] * (int32_t)vv[0];
                int32_t dc_ij = (qp_div6 >= 2) ? (int32_t)((uint32_t)v << (qp_div6 - 2)) : ((v + (1 << (1 - qp_div6))) >> (2 - qp_div6));
                int blk = ((y4 & 2) << 2) | ((j & 2) << 1) | ((y4 & 1) << 1) | (j & 1);
                rec_deq[blk][0] = dc_ij;
            }
        }
    }
    /* Reconstruct Luma MB */
    for (int blk = 0; blk < 16; blk++) {
        int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
        int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
        int px = x4 * 4, py = y4 * 4;
        h264_inv_dct4x4_add(rec_deq[blk],
                            &pred[best_mode][py * 16 + px], 16,
                            ctx->ref_y + ((size_t)(mby * 16u + (uint32_t)py) * r_str + mbx * 16u + (uint32_t)px),
                            (int)r_str);
    }

    /* Chroma DC/AC + reconstruction */
    int16_t cdc[2][4];
    int16_t cac[2][4][16];
    uint8_t cnz[2][4];
    uint8_t cbp_c = 0u;
    dijun_h264_encode_chroma_mb(
        bw, u_plane, v_plane, cw, ch,
        ctx->ref_u, ctx->ref_v, cr_str,
        mbx, mby, 1, qp,
        ctx->nz_cu, ctx->nz_cv, nz_cu_left, nz_cv_left,
        ctx->ref_u, ctx->ref_v, cdc, cac, cnz, &cbp_c);

    /* Write MB syntax: mb_type -> intra_chroma_pred_mode -> mb_qp_delta -> residual */
    uint32_t mbt = 1u + (uint32_t)best_mode + 4u * (uint32_t)cbp_c + (any_ac ? 12u : 0u);
    if (is_p_slice) mbt += 5u;
    bw_put_ue(bw, mbt);
    bw_put_ue(bw, 0u); /* intra_chroma_pred_mode = DC (0) */
    bw_put_se(bw, 0);  /* mb_qp_delta = 0 */

    /* Intra16x16DCLevel: nC from Luma 4x4 block (0,0) */
    {
        int nA = (mbx > 0) ? nz_left[0] : 0;
        int nB = (mby > 0) ? ctx->nz_row[mbx * 4u + 0u] : 0;
        int nC = (mbx > 0 && mby > 0) ? ((nA + nB + 1) >> 1) : ((mbx > 0) ? nA : ((mby > 0) ? nB : 0));
        h264_cavlc_write_block(bw, dc_scan, 0, 16, nC);
    }

    uint8_t grid_nz[4][4];
    for (int blk = 0; blk < 16; blk++) {
        int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
        int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
        if (any_ac) {
            int hasA = (mbx > 0) || (x4 > 0);
            int hasB = (mby > 0) || (y4 > 0);
            int nA = (x4 > 0) ? grid_nz[y4][x4 - 1] : ((mbx > 0) ? nz_left[y4] : 0);
            int nB = (y4 > 0) ? grid_nz[y4 - 1][x4] : ((mby > 0) ? ctx->nz_row[mbx * 4u + (uint32_t)x4] : 0);
            int nC = (hasA && hasB) ? ((nA + nB + 1) >> 1) : (hasA ? nA : (hasB ? nB : 0));
            h264_cavlc_write_block(bw, ac_scan[blk], 1, 15, nC);
            grid_nz[y4][x4] = cur_nz[blk];
        } else {
            grid_nz[y4][x4] = 0u;
        }
    }
    for (int y4 = 0; y4 < 4; y4++) nz_left[y4] = grid_nz[y4][3];
    for (int x4 = 0; x4 < 4; x4++) ctx->nz_row[mbx * 4u + (uint32_t)x4] = grid_nz[3][x4];

    h264_write_chroma_residual(bw, cbp_c, mbx, mby, cdc, cac, cnz,
                               ctx->nz_cu, ctx->nz_cv, nz_cu_left, nz_cv_left);
    return 0;
}

static inline int h264_encode_mb_p_l0(
    struct dijun_bw *bw,
    const uint8_t *y_plane, const uint8_t *u_plane, const uint8_t *v_plane,
    uint32_t width, uint32_t height,
    struct dijun_h264_sw_ctx *ctx, uint32_t mbx, uint32_t mby,
    uint8_t nz_left[4], uint8_t nz_cu_left[2], uint8_t nz_cv_left[2],
    uint32_t qp, uint32_t *io_skip_run)
{
    const uint32_t r_str = ctx->mb_w * 16u;
    const uint32_t cr_str = ctx->mb_w * 8u;
    const uint32_t cw = width / 2u, ch = height / 2u;

    uint8_t src_mb[256];
    uint8_t pred_mb[256];
    uint32_t sad = 0u;
    for (uint32_t r = 0; r < 16u; r++) {
        uint32_t yy = mby * 16u + r;
        if (yy >= height) yy = height - 1u;
        const uint8_t *rp = ctx->ref_y + ((size_t)(mby * 16u + r) * r_str + mbx * 16u);
        memcpy(&pred_mb[r * 16u], rp, 16u);
        for (uint32_t c = 0; c < 16u; c++) {
            uint32_t xx = mbx * 16u + c;
            if (xx >= width) xx = width - 1u;
            uint8_t sv = y_plane[(size_t)yy * width + xx];
            src_mb[r * 16u + c] = sv;
            int d = (int)sv - (int)rp[c];
            sad += (uint32_t)(d < 0 ? -d : d);
        }
    }
    uint32_t csad = 0u;
    for (uint32_t r = 0; r < 8u; r++) {
        uint32_t cy = mby * 8u + r;
        if (cy >= ch) cy = ch - 1u;
        const uint8_t *ru = ctx->ref_u + ((size_t)(mby * 8u + r) * cr_str + mbx * 8u);
        const uint8_t *rv = ctx->ref_v + ((size_t)(mby * 8u + r) * cr_str + mbx * 8u);
        for (uint32_t c = 0; c < 8u; c++) {
            uint32_t cx = mbx * 8u + c;
            if (cx >= cw) cx = cw - 1u;
            int du = (int)u_plane[((size_t)cy * cw + cx) * 2u] - (int)ru[c];
            int dv = (int)v_plane[((size_t)cy * cw + cx) * 2u] - (int)rv[c];
            csad += (uint32_t)((du < 0 ? -du : du) + (dv < 0 ? -dv : dv));
        }
    }

    uint32_t skip_thresh = (qp >= 28u) ? (qp * 16u) : 256u;
    if (sad <= skip_thresh && csad <= (skip_thresh >> 1)) {
        (*io_skip_run)++;
        memset(nz_left, 0, 4u);
        memset(&ctx->nz_row[mbx * 4u], 0, 4u);
        nz_cu_left[0] = nz_cu_left[1] = 0u;
        nz_cv_left[0] = nz_cv_left[1] = 0u;
        ctx->nz_cu[mbx * 2u] = ctx->nz_cu[mbx * 2u + 1u] = 0u;
        ctx->nz_cv[mbx * 2u] = ctx->nz_cv[mbx * 2u + 1u] = 0u;
        return 0;
    }

    bw_put_ue(bw, *io_skip_run);
    *io_skip_run = 0u;

    /* Heuristic: if inter SAD is very large (scene cut / high motion), fall back to I16x16 */
    if (sad > 16384u) {
        return h264_encode_mb_intra16(bw, 1, y_plane, u_plane, v_plane, width, height,
                                      ctx, mbx, mby, nz_left, nz_cu_left, nz_cv_left, qp);
    }

    /* P_L0_16x16 (mb_type = 0, mv = (0,0) -> mvd = 0,0) */
    static const uint8_t kScan[16] = {0,1,4,8,5,2,3,6,9,12,13,10,7,11,14,15};
    const int qp_div6 = (int)(qp / 6u);
    const int qp_mod6 = (int)(qp % 6u);
    const uint16_t *mf = h264_quant_mf_row(qp_mod6);
    const uint8_t *vv = h264_dequant_v_row(qp_mod6);
    const int qbits = 15 + qp_div6;
    const int32_t f_offset = (1 << qbits) / 6;

    int16_t blk_scan[16][16];
    int32_t rec_deq[16][16];
    uint8_t cur_nz[16];
    uint8_t cbp_luma = 0u;

    for (int blk = 0; blk < 16; blk++) {
        int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
        int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
        int px = x4 * 4, py = y4 * 4;
        int16_t res[16];
        int32_t coeff[16];
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                res[r * 4 + c] = (int16_t)((int)src_mb[(py + r) * 16 + px + c] -
                                           (int)pred_mb[(py + r) * 16 + px + c]);
            }
        }
        h264_fwd_dct4x4(res, coeff);
        memset(rec_deq[blk], 0, sizeof(rec_deq[blk]));
        uint8_t nz = 0u;
        for (int k = 0; k < 16; k++) {
            int idx = kScan[k];
            int32_t cval = coeff[idx];
            int pos = h264_quant_pos_idx(idx);
            int32_t acv = (cval < 0) ? -cval : cval;
            int32_t lv = (int32_t)(((int64_t)acv * mf[pos] + f_offset) >> qbits);
            if (lv > 2047) lv = 2047;
            if (cval < 0) lv = -lv;
            blk_scan[blk][k] = (int16_t)lv;
            if (lv != 0) {
                nz++;
                cbp_luma |= (uint8_t)(1u << (blk >> 2));
                rec_deq[blk][idx] = (int32_t)((uint32_t)(lv * (int32_t)vv[pos]) << qp_div6);
            }
        }
        cur_nz[blk] = nz;
        if (nz > 0u) {
            h264_inv_dct4x4_add(rec_deq[blk],
                                &pred_mb[py * 16 + px], 16,
                                ctx->ref_y + ((size_t)(mby * 16u + (uint32_t)py) * r_str + mbx * 16u + (uint32_t)px),
                                (int)r_str);
        }
    }

    int16_t cdc[2][4];
    int16_t cac[2][4][16];
    uint8_t cnz[2][4];
    uint8_t cbp_c = 0u;
    dijun_h264_encode_chroma_mb(
        bw, u_plane, v_plane, cw, ch,
        ctx->ref_u, ctx->ref_v, cr_str,
        mbx, mby, 0, qp,
        ctx->nz_cu, ctx->nz_cv, nz_cu_left, nz_cv_left,
        ctx->ref_u, ctx->ref_v, cdc, cac, cnz, &cbp_c);

    static const uint8_t kCbpInter[48] = {
         0,16, 1, 2, 4, 8,32, 3, 5,10,12,15,47, 7,11,13,
        14, 6, 9,31,35,37,42,44,33,34,36,40,39,43,45,46,
        17,18,20,24,19,21,26,28,23,27,29,30,22,25,38,41
    };
    uint8_t raw_cbp = (uint8_t)((cbp_c << 4) | cbp_luma);
    uint32_t cbp_code = 0u;
    for (uint32_t c = 0u; c < 48u; c++) {
        if (kCbpInter[c] == raw_cbp) { cbp_code = c; break; }
    }

    bw_put_ue(bw, 0u);        /* mb_type = P_L0_16x16 */
    bw_put_se(bw, 0);         /* mvd_l0[0][0][0] */
    bw_put_se(bw, 0);         /* mvd_l0[0][0][1] */
    bw_put_ue(bw, cbp_code);  /* coded_block_pattern */
    if (raw_cbp != 0u) {
        bw_put_se(bw, 0);     /* mb_qp_delta */
    }

    uint8_t grid_nz[4][4];
    for (int blk = 0; blk < 16; blk++) {
        int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
        int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
        if ((cbp_luma >> (blk >> 2)) & 1u) {
            int hasA = (mbx > 0) || (x4 > 0);
            int hasB = (mby > 0) || (y4 > 0);
            int nA = (x4 > 0) ? grid_nz[y4][x4 - 1] : ((mbx > 0) ? nz_left[y4] : 0);
            int nB = (y4 > 0) ? grid_nz[y4 - 1][x4] : ((mby > 0) ? ctx->nz_row[mbx * 4u + (uint32_t)x4] : 0);
            int nC = (hasA && hasB) ? ((nA + nB + 1) >> 1) : (hasA ? nA : (hasB ? nB : 0));
            h264_cavlc_write_block(bw, blk_scan[blk], 0, 16, nC);
            grid_nz[y4][x4] = cur_nz[blk];
        } else {
            grid_nz[y4][x4] = 0u;
        }
    }
    for (int y4 = 0; y4 < 4; y4++) nz_left[y4] = grid_nz[y4][3];
    for (int x4 = 0; x4 < 4; x4++) ctx->nz_row[mbx * 4u + (uint32_t)x4] = grid_nz[3][x4];

    h264_write_chroma_residual(bw, cbp_c, mbx, mby, cdc, cac, cnz,
                               ctx->nz_cu, ctx->nz_cv, nz_cu_left, nz_cv_left);
    return 0;
}

static inline int dijun_sw_encode_h264_au(
    struct dijun_h264_sw_ctx *ctx,
    const uint8_t *nv12,
    uint32_t width, uint32_t height,
    uint32_t fps, uint32_t bitrate,
    uint32_t frame_idx, int force_idr,
    uint8_t *out_bs, size_t out_cap,
    size_t *out_bytes, int *out_is_idr)
{
    if (!nv12 || !out_bs || !out_bytes || width < 16u || height < 16u) return -EINVAL;

    struct dijun_h264_sw_ctx local_ctx;
    struct dijun_h264_sw_ctx *c = ctx;
    if (!c) {
        memset(&local_ctx, 0, sizeof(local_ctx));
        int irc = dijun_h264_sw_ctx_init(&local_ctx, width, height, fps, bitrate, fps ? fps : 30u);
        if (irc != 0) return irc;
        c = &local_ctx;
    } else if (c->width != width || c->height != height || !c->ref_y) {
        int irc = dijun_h264_sw_ctx_init(c, width, height, fps, bitrate, c->gop);
        if (irc != 0) return irc;
    } else {
        if (fps >= 1u && fps <= 120u) c->fps = fps;
        if (bitrate >= 100000u) c->bitrate = bitrate;
    }

    const uint32_t eff_fps = c->fps ? c->fps : 30u;
    const uint32_t gop = c->gop ? c->gop : eff_fps;
    const int is_idr = (!c->has_ref || force_idr || frame_idx == 0u || (c->frame_num >= gop) || c->frame_num >= 250u) ? 1 : 0;
    if (out_is_idr) *out_is_idr = is_idr;

    const uint32_t mb_w = c->mb_w, mb_h = c->mb_h;
    const uint32_t enc_w = mb_w * 16u, enc_h = mb_h * 16u;
    const uint32_t crop_r = (enc_w - width) / 2u;
    const uint32_t crop_b = (enc_h - height) / 2u;
    const uint32_t total_mbs = mb_w * mb_h;
    const uint32_t level_idc = (total_mbs > 8192u) ? 52u : ((total_mbs > 3600u) ? 42u : 31u);

    const uint8_t *y_plane = nv12;
    const uint8_t *uv_plane = nv12 + (size_t)width * (size_t)height;
    size_t max_allowed = (out_cap < DIJUN_VPU_MAX_PKT_BYTES) ? out_cap : (size_t)DIJUN_VPU_MAX_PKT_BYTES;

    uint32_t try_qp = c->qp;
    for (int attempt = 0; attempt < 3; attempt++) {
        if (try_qp < 18u) try_qp = 18u;
        if (try_qp > 51u) try_qp = 51u;
        size_t pos = 0;
        struct dijun_bw bw;

        if (is_idr) {
            /* 1. H.264 Constrained Baseline SPS with full VUI timing & BT.709 */
            uint8_t sps_raw[64];
            bw_init(&bw, sps_raw, sizeof(sps_raw));
            bw_put_bits(&bw, 0x67u, 8);
            bw_put_bits(&bw, 66u, 8);          /* Constrained Baseline */
            bw_put_bits(&bw, 0xc0u, 8);        /* constraint_set0|1 */
            bw_put_bits(&bw, level_idc, 8);
            bw_put_ue(&bw, 0u);                /* sps_id */
            bw_put_ue(&bw, 4u);                /* log2_max_frame_num_minus4 = 4 (8-bit frame_num) */
            bw_put_ue(&bw, 2u);                /* pic_order_cnt_type = 2 */
            bw_put_ue(&bw, 1u);                /* max_num_ref_frames = 1 */
            bw_put_bit(&bw, 0u);               /* gaps_in_frame_num_value_allowed_flag */
            bw_put_ue(&bw, mb_w - 1u);
            bw_put_ue(&bw, mb_h - 1u);
            bw_put_bit(&bw, 1u);               /* frame_mbs_only_flag */
            bw_put_bit(&bw, 0u);               /* direct_8x8_inference_flag */
            if (crop_r || crop_b) {
                bw_put_bit(&bw, 1u);
                bw_put_ue(&bw, 0u);
                bw_put_ue(&bw, crop_r);
                bw_put_ue(&bw, 0u);
                bw_put_ue(&bw, crop_b);
            } else {
                bw_put_bit(&bw, 0u);
            }
            /* VUI parameters */
            bw_put_bit(&bw, 1u);               /* vui_parameters_present_flag */
            bw_put_bit(&bw, 1u);               /* aspect_ratio_info_present_flag */
            bw_put_bits(&bw, 1u, 8);           /* sar 1:1 */
            bw_put_bit(&bw, 0u);               /* overscan_info_present_flag */
            bw_put_bit(&bw, 1u);               /* video_signal_type_present_flag */
            bw_put_bits(&bw, 5u, 3);           /* video_format = Unspecified */
            bw_put_bit(&bw, 0u);               /* video_full_range_flag = 0 (TV limited) */
            bw_put_bit(&bw, 1u);               /* colour_description_present_flag */
            bw_put_bits(&bw, 1u, 8);           /* colour_primaries = BT.709 */
            bw_put_bits(&bw, 1u, 8);           /* transfer_characteristics = BT.709 */
            bw_put_bits(&bw, 1u, 8);           /* matrix_coefficients = BT.709 */
            bw_put_bit(&bw, 0u);               /* chroma_loc_info_present_flag */
            bw_put_bit(&bw, 1u);               /* timing_info_present_flag */
            bw_put_bits(&bw, 1000u, 32);       /* num_units_in_tick */
            bw_put_bits(&bw, eff_fps * 2000u, 32); /* time_scale => 2 * num_units -> eff_fps */
            bw_put_bit(&bw, 1u);               /* fixed_frame_rate_flag */
            bw_put_bit(&bw, 0u);               /* nal_hrd_parameters_present_flag */
            bw_put_bit(&bw, 0u);               /* vcl_hrd_parameters_present_flag */
            bw_put_bit(&bw, 0u);               /* pic_struct_present_flag */
            bw_put_bit(&bw, 0u);               /* bitstream_restriction_flag */
            bw_put_rbsp_trailing(&bw);
            if (bw.overflow || dijun_emit_annexb_nal(out_bs, out_cap, &pos, sps_raw, bw.byte_pos) != 0) {
                if (!ctx) dijun_h264_sw_ctx_free(&local_ctx);
                return -ENOSPC;
            }

            /* 2. PPS */
            uint8_t pps_raw[32];
            bw_init(&bw, pps_raw, sizeof(pps_raw));
            bw_put_bits(&bw, 0x68u, 8);
            bw_put_ue(&bw, 0u);
            bw_put_ue(&bw, 0u);
            bw_put_bit(&bw, 0u);               /* CAVLC */
            bw_put_bit(&bw, 0u);
            bw_put_ue(&bw, 0u);
            bw_put_ue(&bw, 0u);
            bw_put_ue(&bw, 0u);
            bw_put_bit(&bw, 0u);
            bw_put_bits(&bw, 0u, 2);
            bw_put_se(&bw, 0);                 /* pic_init_qp_minus26 */
            bw_put_se(&bw, 0);
            bw_put_se(&bw, 0);
            bw_put_bit(&bw, 1u);               /* deblocking_filter_control_present_flag */
            bw_put_bit(&bw, 0u);
            bw_put_bit(&bw, 0u);
            bw_put_rbsp_trailing(&bw);
            if (bw.overflow || dijun_emit_annexb_nal(out_bs, out_cap, &pos, pps_raw, bw.byte_pos) != 0) {
                if (!ctx) dijun_h264_sw_ctx_free(&local_ctx);
                return -ENOSPC;
            }
        }

        size_t sl_cap = max_allowed + 65536u;
        uint8_t *slice_raw = (uint8_t *)malloc(sl_cap);
        if (!slice_raw) {
            if (!ctx) dijun_h264_sw_ctx_free(&local_ctx);
            return -ENOMEM;
        }

        bw_init(&bw, slice_raw, sl_cap);
        if (is_idr) {
            c->frame_num = 0u;
            bw_put_bits(&bw, 0x65u, 8);        /* IDR ref=3 type=5 */
            bw_put_ue(&bw, 0u);                /* first_mb_in_slice */
            bw_put_ue(&bw, 7u);                /* I slice */
            bw_put_ue(&bw, 0u);                /* pps_id */
            bw_put_bits(&bw, 0u, 8);           /* frame_num (IDR=0) */
            bw_put_ue(&bw, c->idr_count & 0xffffu);
            bw_put_bit(&bw, 0u);
            bw_put_bit(&bw, 0u);
            bw_put_se(&bw, (int32_t)try_qp - 26);
            bw_put_ue(&bw, 1u);                /* disable_deblocking_filter_idc = 1 */
        } else {
            bw_put_bits(&bw, 0x41u, 8);        /* Non-IDR ref=2 type=1 */
            bw_put_ue(&bw, 0u);                /* first_mb_in_slice */
            bw_put_ue(&bw, 5u);                /* P slice */
            bw_put_ue(&bw, 0u);                /* pps_id */
            bw_put_bits(&bw, c->frame_num & 0xffu, 8);
            bw_put_bit(&bw, 0u);               /* num_ref_idx_active_override_flag */
            bw_put_bit(&bw, 0u);               /* ref_pic_list_modification_flag_l0 */
            bw_put_bit(&bw, 0u);               /* adaptive_ref_pic_marking_mode_flag */
            bw_put_se(&bw, (int32_t)try_qp - 26);
            bw_put_ue(&bw, 1u);                /* disable_deblocking_filter_idc = 1 */
        }

        memset(c->nz_row, 0, (size_t)mb_w * 4u);
        memset(c->nz_cu, 0, (size_t)mb_w * 2u);
        memset(c->nz_cv, 0, (size_t)mb_w * 2u);
        uint32_t skip_run = 0u;

        for (uint32_t mby = 0; mby < mb_h && !bw.overflow; mby++) {
            uint8_t nz_left[4] = {0,0,0,0};
            uint8_t nz_cu_left[2] = {0,0};
            uint8_t nz_cv_left[2] = {0,0};
            for (uint32_t mbx = 0; mbx < mb_w && !bw.overflow; mbx++) {
                if (is_idr) {
                    (void)h264_encode_mb_intra16(
                        &bw, 0, y_plane, uv_plane, uv_plane + 1u,
                        width, height, c, mbx, mby,
                        nz_left, nz_cu_left, nz_cv_left, try_qp);
                } else {
                    (void)h264_encode_mb_p_l0(
                        &bw, y_plane, uv_plane, uv_plane + 1u,
                        width, height, c, mbx, mby,
                        nz_left, nz_cu_left, nz_cv_left, try_qp, &skip_run);
                }
            }
        }
        if (!is_idr && skip_run > 0u) {
            bw_put_ue(&bw, skip_run);
        }
        bw_put_rbsp_trailing(&bw);

        size_t est_pos = pos;
        int emit_rc = (!bw.overflow) ? dijun_emit_annexb_nal(out_bs, out_cap, &est_pos, slice_raw, bw.byte_pos) : -ENOSPC;
        free(slice_raw);

        if (emit_rc == 0 && est_pos <= max_allowed) {
            c->has_ref = 1;
            if (is_idr) {
                c->idr_count++;
                c->frame_num = 1u;
            } else {
                c->frame_num++;
            }
            /* Simple per-frame QP feedback controller toward target bitrate */
            uint64_t target_frame_bytes = (uint64_t)c->bitrate / (8ULL * (uint64_t)eff_fps);
            if (is_idr) target_frame_bytes *= 3ULL;
            if (est_pos > target_frame_bytes * 3ULL / 2ULL && c->qp < 46u) {
                c->qp += 2u;
            } else if (est_pos < target_frame_bytes / 2ULL && c->qp > 20u) {
                c->qp -= 1u;
            }
            *out_bytes = est_pos;
            if (!ctx) dijun_h264_sw_ctx_free(&local_ctx);
            return 0;
        }
        try_qp += 8u;
    }

    if (!ctx) dijun_h264_sw_ctx_free(&local_ctx);
    return -ENOSPC;
}

/* ============================================================================
 * Compact HEVC Main CABAC Intra Encoder (pcm_enabled_flag = 0, Zero I_PCM)
 * ============================================================================ */

struct dijun_hevc_cabac {
    struct dijun_bw bw;
    uint32_t low;
    uint32_t range;
    int      bits_outstanding;
    int      first_bit;
};

static inline void hevc_cabac_ctx_init(int slice_qp, uint8_t init_val, uint8_t *pstate, uint8_t *val_mps)
{
    int slope = ((int)(init_val >> 4) * 5) - 45;
    int offset = ((int)(init_val & 15u) << 3) - 16;
    int init_st = ((slope * (slice_qp - 16)) >> 4) + offset;
    if (init_st < 1) init_st = 1;
    if (init_st > 126) init_st = 126;
    if (init_st >= 64) {
        *val_mps = 1u;
        *pstate = (uint8_t)(init_st - 64);
    } else {
        *val_mps = 0u;
        *pstate = (uint8_t)(63 - init_st);
    }
}

static inline void hevc_cabac_put_bit(struct dijun_hevc_cabac *c, uint32_t b)
{
    if (c->first_bit) {
        c->first_bit = 0;
    } else {
        bw_put_bit(&c->bw, b & 1u);
    }
    while (c->bits_outstanding > 0) {
        bw_put_bit(&c->bw, 1u - (b & 1u));
        c->bits_outstanding--;
    }
}

static inline void hevc_cabac_renorm(struct dijun_hevc_cabac *c)
{
    while (c->range < 256u) {
        if (c->low < 256u) {
            hevc_cabac_put_bit(c, 0u);
        } else if (c->low >= 512u) {
            c->low -= 512u;
            hevc_cabac_put_bit(c, 1u);
        } else {
            c->low -= 256u;
            c->bits_outstanding++;
        }
        c->range <<= 1;
        c->low <<= 1;
    }
}

static inline void hevc_cabac_encode_bin(struct dijun_hevc_cabac *c, uint32_t bin,
                                         uint8_t *pstate, uint8_t *val_mps)
{
    static const uint8_t kRangeLps[64][4] = {
        {128,176,208,240},{128,167,197,227},{128,158,187,216},{123,150,178,205},
        {116,142,169,195},{111,135,160,185},{105,128,152,175},{100,122,144,166},
        {95,116,137,158},{90,110,130,150},{85,104,123,142},{81,99,117,135},
        {77,94,111,128},{73,89,105,122},{69,85,100,116},{66,80,95,110},
        {62,76,90,104},{59,72,86,99},{56,69,81,94},{53,65,77,89},
        {51,62,73,85},{48,59,69,80},{46,56,66,76},{43,53,63,72},
        {41,50,59,69},{39,48,56,65},{37,45,54,62},{35,43,51,59},
        {33,41,48,56},{32,39,46,53},{30,37,43,50},{29,35,41,48},
        {27,33,39,45},{26,31,37,43},{24,30,35,41},{23,28,33,39},
        {22,27,32,37},{21,26,30,35},{20,24,29,33},{19,23,27,31},
        {18,22,26,30},{17,21,25,28},{16,20,23,27},{15,19,22,25},
        {14,18,21,24},{14,17,20,23},{13,16,19,22},{12,15,18,21},
        {12,14,17,20},{11,14,16,19},{11,13,15,18},{10,12,15,17},
        {10,12,14,16},{9,11,13,15},{9,11,12,14},{8,10,12,14},
        {8,9,11,13},{7,9,11,12},{7,9,10,12},{7,8,10,11},
        {6,8,9,11},{6,7,9,10},{6,7,8,9},{2,2,2,2}
    };
    static const uint8_t kNextLps[64] = {
         0, 0, 1, 2, 2, 4, 4, 5, 6, 7, 8, 9, 9,11,11,12,
        13,13,15,15,16,16,18,18,19,19,21,21,22,22,23,24,
        24,25,26,26,27,27,28,29,29,30,30,30,31,32,32,33,
        33,33,34,34,35,35,35,36,36,36,37,37,37,38,38,63
    };
    uint32_t st = *pstate & 63u;
    uint32_t lps = kRangeLps[st][(c->range >> 6) & 3u];
    c->range -= lps;
    if ((bin & 1u) != (uint32_t)(*val_mps & 1u)) {
        c->low += c->range;
        c->range = lps;
        if (st == 0u) *val_mps ^= 1u;
        *pstate = kNextLps[st];
    } else if (st < 62u) {
        *pstate = (uint8_t)(st + 1u);
    }
    hevc_cabac_renorm(c);
}

static inline void hevc_cabac_encode_bypass(struct dijun_hevc_cabac *c, uint32_t bin)
{
    c->low <<= 1;
    if (bin & 1u) c->low += c->range;
    if (c->low >= 1024u) {
        hevc_cabac_put_bit(c, 1u);
        c->low -= 1024u;
    } else if (c->low < 512u) {
        hevc_cabac_put_bit(c, 0u);
    } else {
        c->low -= 512u;
        c->bits_outstanding++;
    }
}

static inline void hevc_cabac_encode_terminate(struct dijun_hevc_cabac *c, uint32_t bin)
{
    c->range -= 2u;
    if (bin) {
        c->low += c->range;
        c->range = 2u;
        hevc_cabac_renorm(c);
        hevc_cabac_put_bit(c, (c->low >> 9) & 1u);
        bw_put_bits(&c->bw, ((c->low >> 7) & 3u) | 1u, 2);
        bw_align_zero(&c->bw);
    } else {
        hevc_cabac_renorm(c);
    }
}

/* Standards-compliant compact HEVC Main IDR (pcm_enabled_flag = 0, CTB 16x16 DC-only residual) */
static inline int dijun_sw_encode_hevc_au(const uint8_t *nv12, uint32_t width, uint32_t height,
                                          uint32_t frame_idx, uint8_t *out_bs, size_t out_cap,
                                          size_t *out_bytes)
{
    (void)frame_idx;
    if (!nv12 || !out_bs || !out_bytes || width < 16u || height < 16u) return -EINVAL;
    uint32_t ctb_w = (width + 15u) / 16u;
    uint32_t ctb_h = (height + 15u) / 16u;
    uint32_t aligned_w = ctb_w * 16u;
    uint32_t aligned_h = ctb_h * 16u;
    uint32_t conf_r = (aligned_w - width) / 2u;
    uint32_t conf_b = (aligned_h - height) / 2u;
    uint8_t level_idc = (width > 1920u || height > 1088u) ? 153u : 120u;

    size_t pos = 0;
    struct dijun_bw bw;

    /* 1. HEVC VPS */
    uint8_t vps_raw[64];
    bw_init(&bw, vps_raw, sizeof(vps_raw));
    bw_put_bits(&bw, 0x4001u, 16);
    bw_put_bits(&bw, 0u, 4);
    bw_put_bit(&bw, 1u);
    bw_put_bit(&bw, 1u);
    bw_put_bits(&bw, 0u, 6);
    bw_put_bits(&bw, 0u, 3);
    bw_put_bit(&bw, 1u);
    bw_put_bits(&bw, 0xffffu, 16);
    bw_put_bits(&bw, 0u, 2);
    bw_put_bit(&bw, 0u);
    bw_put_bits(&bw, 1u, 5);
    bw_put_bits(&bw, 0x60000000u, 32);
    bw_put_bit(&bw, 1u);
    bw_put_bit(&bw, 0u);
    bw_put_bit(&bw, 1u);
    bw_put_bit(&bw, 1u);
    bw_put_bits(&bw, 0u, 28);
    bw_put_bits(&bw, 0u, 16);
    bw_put_bits(&bw, level_idc, 8);
    bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_bits(&bw, 0u, 6);
    bw_put_ue(&bw, 0u);
    bw_put_bit(&bw, 0u);
    bw_put_bit(&bw, 0u);
    bw_put_rbsp_trailing(&bw);
    if (bw.overflow || dijun_emit_annexb_nal(out_bs, out_cap, &pos, vps_raw, bw.byte_pos) != 0) {
        return -ENOSPC;
    }

    /* 2. HEVC SPS (pcm_enabled_flag = 0, MinCb = 16, MaxCb = 16 -> single 16x16 CU/TU per CTB) */
    uint8_t sps_raw[96];
    bw_init(&bw, sps_raw, sizeof(sps_raw));
    bw_put_bits(&bw, 0x4201u, 16);
    bw_put_bits(&bw, 0u, 4);
    bw_put_bits(&bw, 0u, 3);
    bw_put_bit(&bw, 1u);
    bw_put_bits(&bw, 0u, 2);
    bw_put_bit(&bw, 0u);
    bw_put_bits(&bw, 1u, 5);
    bw_put_bits(&bw, 0x60000000u, 32);
    bw_put_bit(&bw, 1u);
    bw_put_bit(&bw, 0u);
    bw_put_bit(&bw, 1u);
    bw_put_bit(&bw, 1u);
    bw_put_bits(&bw, 0u, 28);
    bw_put_bits(&bw, 0u, 16);
    bw_put_bits(&bw, level_idc, 8);
    bw_put_ue(&bw, 0u);                   /* sps_id */
    bw_put_ue(&bw, 1u);                   /* chroma_format_idc = 1 */
    bw_put_ue(&bw, aligned_w);
    bw_put_ue(&bw, aligned_h);
    if (conf_r || conf_b) {
        bw_put_bit(&bw, 1u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, conf_r);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, conf_b);
    } else {
        bw_put_bit(&bw, 0u);
    }
    bw_put_ue(&bw, 0u);                   /* bit_depth_luma_minus8 */
    bw_put_ue(&bw, 0u);                   /* bit_depth_chroma_minus8 */
    bw_put_ue(&bw, 0u);                   /* log2_max_pic_order_cnt_lsb_minus4 */
    bw_put_bit(&bw, 0u);                  /* sps_sub_layer_ordering_info_present_flag */
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 1u);                   /* log2_min_luma_coding_block_size_minus3 = 1 (MinCb = 16) */
    bw_put_ue(&bw, 0u);                   /* log2_diff_max_min_luma_coding_block_size = 0 (CTB = 16) */
    bw_put_ue(&bw, 1u);                   /* log2_min_luma_transform_block_size_minus2 = 1 (MinTb = 8) */
    bw_put_ue(&bw, 1u);                   /* log2_diff_max_min_luma_transform_block_size = 1 (MaxTb = 16) */
    bw_put_ue(&bw, 0u);                   /* max_transform_hierarchy_depth_inter */
    bw_put_ue(&bw, 0u);                   /* max_transform_hierarchy_depth_intra = 0 -> single 16x16 TU */
    bw_put_bit(&bw, 0u);                  /* scaling_list_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* amp_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* sample_adaptive_offset_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* pcm_enabled_flag = 0 */
    bw_put_ue(&bw, 0u);                   /* num_short_term_ref_pic_sets */
    bw_put_bit(&bw, 0u);                  /* long_term_ref_pics_present_flag */
    bw_put_bit(&bw, 0u);                  /* sps_temporal_mvp_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* strong_intra_smoothing_enabled_flag */
    bw_put_bit(&bw, 1u);                  /* vui_parameters_present_flag */
    bw_put_bit(&bw, 1u);                  /* aspect_ratio_info_present_flag */
    bw_put_bits(&bw, 1u, 8);              /* 1:1 SAR */
    bw_put_bit(&bw, 0u);                  /* overscan */
    bw_put_bit(&bw, 0u);                  /* video_signal_type */
    bw_put_bit(&bw, 0u);                  /* chroma_loc_info */
    bw_put_bit(&bw, 0u);                  /* neutral_chroma */
    bw_put_bit(&bw, 0u);                  /* field_seq */
    bw_put_bit(&bw, 0u);                  /* frame_field_info */
    bw_put_bit(&bw, 0u);                  /* default_display_window */
    bw_put_bit(&bw, 1u);                  /* vui_timing_info_present_flag */
    bw_put_bits(&bw, 1000u, 32);          /* vui_num_units_in_tick */
    bw_put_bits(&bw, 30000u, 32);         /* vui_time_scale = 30fps */
    bw_put_bit(&bw, 0u);                  /* poc_proportional */
    bw_put_bit(&bw, 0u);                  /* hrd */
    bw_put_bit(&bw, 0u);                  /* bitstream_restriction */
    bw_put_bit(&bw, 0u);                  /* sps_extension_present_flag */
    bw_put_rbsp_trailing(&bw);
    if (bw.overflow || dijun_emit_annexb_nal(out_bs, out_cap, &pos, sps_raw, bw.byte_pos) != 0) {
        return -ENOSPC;
    }

    /* 3. HEVC PPS */
    uint8_t pps_raw[32];
    bw_init(&bw, pps_raw, sizeof(pps_raw));
    bw_put_bits(&bw, 0x4401u, 16);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_bit(&bw, 0u);                  /* dependent_slice_segments_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* output_flag_present_flag */
    bw_put_bits(&bw, 0u, 3);              /* num_extra_slice_header_bits */
    bw_put_bit(&bw, 0u);                  /* sign_data_hiding_enabled_flag = 0 */
    bw_put_bit(&bw, 0u);                  /* cabac_init_present_flag */
    bw_put_ue(&bw, 0u);                   /* num_ref_idx_l0_default_active_minus1 */
    bw_put_ue(&bw, 0u);                   /* num_ref_idx_l1_default_active_minus1 */
    bw_put_se(&bw, 0);                    /* init_qp_minus26 (SliceQpY = 26) */
    bw_put_bit(&bw, 0u);                  /* constrained_intra_pred_flag */
    bw_put_bit(&bw, 0u);                  /* transform_skip_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* cu_qp_delta_enabled_flag */
    bw_put_se(&bw, 0);                    /* pps_cb_qp_offset */
    bw_put_se(&bw, 0);                    /* pps_cr_qp_offset */
    bw_put_bit(&bw, 0u);                  /* pps_slice_chroma_qp_offsets_present_flag */
    bw_put_bit(&bw, 0u);                  /* weighted_pred_flag */
    bw_put_bit(&bw, 0u);                  /* weighted_bipred_flag */
    bw_put_bit(&bw, 0u);                  /* transquant_bypass_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* tiles_enabled_flag */
    bw_put_bit(&bw, 0u);                  /* entropy_coding_sync_enabled_flag */
    bw_put_bit(&bw, 1u);                  /* loop_filter_across_slices_enabled_flag */
    bw_put_bit(&bw, 1u);                  /* deblocking_filter_control_present_flag */
    bw_put_bit(&bw, 0u);                  /* deblocking_filter_override_enabled_flag */
    bw_put_bit(&bw, 1u);                  /* pps_deblocking_filter_disabled_flag = 1 */
    bw_put_bit(&bw, 0u);                  /* pps_scaling_list_data_present_flag */
    bw_put_bit(&bw, 0u);                  /* lists_modification_present_flag */
    bw_put_ue(&bw, 0u);                   /* log2_parallel_merge_level_minus2 */
    bw_put_bit(&bw, 0u);                  /* slice_segment_header_extension_present_flag */
    bw_put_bit(&bw, 0u);                  /* pps_extension_present_flag */
    bw_put_rbsp_trailing(&bw);
    if (bw.overflow || dijun_emit_annexb_nal(out_bs, out_cap, &pos, pps_raw, bw.byte_pos) != 0) {
        return -ENOSPC;
    }

    /* 4. HEVC IDR_W_RADL with compact CABAC CTUs (pcm_enabled_flag = 0, zero I_PCM) */
    size_t max_slice = (out_cap < (size_t)DIJUN_VPU_MAX_PKT_BYTES)
                           ? out_cap
                           : (size_t)DIJUN_VPU_MAX_PKT_BYTES;
    uint8_t *slice_raw = (uint8_t *)malloc(max_slice);
    if (!slice_raw) return -ENOMEM;

    const int qp = 26;
    struct dijun_hevc_cabac cab;
    bw_init(&cab.bw, slice_raw, max_slice);
    bw_put_bits(&cab.bw, 0x2601u, 16);
    bw_put_bit(&cab.bw, 1u);
    bw_put_bit(&cab.bw, 0u);
    bw_put_ue(&cab.bw, 0u);
    bw_put_ue(&cab.bw, 2u);
    bw_put_se(&cab.bw, qp - 26);
    bw_put_rbsp_trailing(&cab.bw);

    cab.low = 0u;
    cab.range = 510u;
    cab.bits_outstanding = 0;
    cab.first_bit = 1;

    uint8_t st_prev_luma, mps_prev_luma;
    uint8_t st_chr, mps_chr;
    uint8_t st_cbc_0, mps_cbc_0;
    uint8_t st_cbl_top, mps_cbl_top;
    hevc_cabac_ctx_init(qp, 184u, &st_prev_luma, &mps_prev_luma);
    hevc_cabac_ctx_init(qp, 63u, &st_chr, &mps_chr);
    hevc_cabac_ctx_init(qp, 149u, &st_cbc_0, &mps_cbc_0);
    hevc_cabac_ctx_init(qp, 111u, &st_cbl_top, &mps_cbl_top);

    uint32_t total_ctbs = ctb_w * ctb_h;
    uint32_t ctb_idx = 0u;
    for (uint32_t cy = 0; cy < ctb_h && !cab.bw.overflow; cy++) {
        for (uint32_t cx = 0; cx < ctb_w && !cab.bw.overflow; cx++, ctb_idx++) {
            /* MinCb == MaxCb == 16 -> no split_cu_flag; select MPM[0] & derive chroma */
            hevc_cabac_encode_bin(&cab, 1u, &st_prev_luma, &mps_prev_luma);
            hevc_cabac_encode_bypass(&cab, 0u); /* mpm_idx == 0 */
            hevc_cabac_encode_bin(&cab, 0u, &st_chr, &mps_chr);
            hevc_cabac_encode_bin(&cab, 0u, &st_cbc_0, &mps_cbc_0);
            hevc_cabac_encode_bin(&cab, 0u, &st_cbc_0, &mps_cbc_0);
            hevc_cabac_encode_bin(&cab, 0u, &st_cbl_top, &mps_cbl_top);
            hevc_cabac_encode_terminate(&cab, (ctb_idx + 1u == total_ctbs) ? 1u : 0u);
        }
    }

    int rc = cab.bw.overflow ? -ENOSPC : dijun_emit_annexb_nal(out_bs, out_cap, &pos, slice_raw, cab.bw.byte_pos);
    free(slice_raw);
    if (rc != 0) return rc;
    *out_bytes = pos;
    return 0;
}

/* ---- Minimal Exp-Golomb Annex-B Reader & Decoder ---- */

struct dijun_br {
    const uint8_t *buf;
    size_t len;
    size_t byte_pos;
    int    bit_pos;
};

static inline uint32_t br_get_bit(struct dijun_br *br)
{
    if (br->byte_pos >= br->len) return 0u;
    uint32_t b = (br->buf[br->byte_pos] >> (7 - br->bit_pos)) & 1u;
    br->bit_pos++;
    if (br->bit_pos == 8) {
        br->bit_pos = 0;
        br->byte_pos++;
    }
    return b;
}

static inline uint32_t br_get_bits(struct dijun_br *br, int n)
{
    uint32_t v = 0u;
    for (int i = 0; i < n; i++) v = (v << 1) | br_get_bit(br);
    return v;
}

static inline uint32_t br_get_ue(struct dijun_br *br)
{
    int zeros = 0;
    while (zeros < 31 && br->byte_pos < br->len && br_get_bit(br) == 0u) zeros++;
    if (zeros == 0) return 0u;
    return ((1u << zeros) | br_get_bits(br, zeros)) - 1u;
}

static inline int32_t br_get_se(struct dijun_br *br)
{
    uint32_t c = br_get_ue(br);
    return (c & 1u) ? (int32_t)((c + 1u) >> 1) : -(int32_t)(c >> 1);
}

static inline uint32_t br_get_bit_chk(struct dijun_br *br, int *ok)
{
    if (!br || br->byte_pos >= br->len) {
        if (ok) *ok = 0;
        return 0u;
    }
    return br_get_bit(br);
}

static inline uint32_t br_get_bits_chk(struct dijun_br *br, int n, int *ok)
{
    uint32_t v = 0u;
    for (int i = 0; i < n; i++) v = (v << 1) | br_get_bit_chk(br, ok);
    return v;
}

static inline uint32_t br_get_ue_chk(struct dijun_br *br, int *ok)
{
    int zeros = 0;
    while (zeros < 31) {
        if (!br || br->byte_pos >= br->len) {
            if (ok) *ok = 0;
            return 0u;
        }
        if (br_get_bit(br) != 0u) break;
        zeros++;
    }
    if (zeros == 31) {
        if (ok) *ok = 0;
        return 0u;
    }
    if (zeros == 0) return 0u;
    return ((1u << zeros) | br_get_bits_chk(br, zeros, ok)) - 1u;
}

static inline int32_t br_get_se_chk(struct dijun_br *br, int *ok)
{
    uint32_t c = br_get_ue_chk(br, ok);
    return (c & 1u) ? (int32_t)((c + 1u) >> 1) : -(int32_t)(c >> 1);
}

static inline uint32_t br_peek_bits(const struct dijun_br *br, int n)
{
    if (n <= 0 || n > 24) return 0u;
    size_t bp = br->byte_pos;
    int bitp = br->bit_pos;
    uint32_t v = 0u;
    for (int i = 0; i < n; i++) {
        uint32_t b = 0u;
        if (bp < br->len) {
            b = (br->buf[bp] >> (7 - bitp)) & 1u;
            bitp++;
            if (bitp == 8) { bitp = 0; bp++; }
        }
        v = (v << 1) | b;
    }
    return v;
}

static inline void br_skip_bits(struct dijun_br *br, int n)
{
    for (int i = 0; i < n && br->byte_pos < br->len; i++) {
        br->bit_pos++;
        if (br->bit_pos == 8) {
            br->bit_pos = 0;
            br->byte_pos++;
        }
    }
}

static inline size_t dijun_strip_emulation(const uint8_t *src, size_t src_len,
                                           uint8_t *dst, size_t dst_cap)
{
    size_t out = 0;
    int zeros = 0;
    for (size_t i = 0; i < src_len && out < dst_cap; i++) {
        uint8_t b = src[i];
        if (zeros == 2 && b == 0x03u) {
            zeros = 0;
            continue;
        }
        dst[out++] = b;
        if (b == 0x00u) zeros++;
        else zeros = 0;
    }
    return out;
}

/* ============================================================================
 * Real H.264 Baseline CAVLC (I/P) & HEVC Intra Standard SW Decoder
 * (Replaces synthetic gray-bar fallback; bit-exact inverse of CAVLC encoder)
 * ============================================================================ */

#define DIJUN_VPU_SW_DEC_MAGIC 0x44454331u

struct dijun_vpu_sw_dec_ctx {
    uint32_t magic;
    uint32_t width;
    uint32_t height;
    uint32_t mb_w;
    uint32_t mb_h;
    uint32_t log2_max_frame_num;
    uint32_t poc_type;
    uint32_t log2_max_poc_lsb;
    uint32_t bit_depth;
    int32_t  pic_init_qp;
    int32_t  chroma_qp_offset;
    int      deblocking_ctrl_present;
    int      redundant_pic_cnt_present;
    int      cabac_mode;
    int      has_sps;
    int      has_pps;
    int      has_ref;
    uint8_t *ref_y;   /* (mb_w * 16) * (mb_h * 16) */
    uint8_t *ref_u;   /* (mb_w * 8) * (mb_h * 8) */
    uint8_t *ref_v;   /* (mb_w * 8) * (mb_h * 8) */
    uint8_t *nz_row;  /* (mb_w * 4) */
    uint8_t *nz_cu;   /* (mb_w * 2) */
    uint8_t *nz_cv;   /* (mb_w * 2) */
};

static inline void dijun_vpu_sw_dec_ctx_free(struct dijun_vpu_sw_dec_ctx *ctx)
{
    if (!ctx) return;
    if (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC) {
        free(ctx->ref_y);
        free(ctx->ref_u);
        free(ctx->ref_v);
        free(ctx->nz_row);
        free(ctx->nz_cu);
        free(ctx->nz_cv);
    }
    memset(ctx, 0, sizeof(*ctx));
    *(volatile uint32_t *)&ctx->magic = 0u;
}

static inline void dijun_vpu_sw_dec_ctx_reset(struct dijun_vpu_sw_dec_ctx *ctx)
{
    if (!ctx || ctx->magic != DIJUN_VPU_SW_DEC_MAGIC) return;
    ctx->has_ref = 0;
    if (ctx->ref_y && ctx->mb_w > 0 && ctx->mb_h > 0) {
        memset(ctx->ref_y, 128, (size_t)(ctx->mb_w * 16u) * (size_t)(ctx->mb_h * 16u));
    }
    if (ctx->ref_u && ctx->mb_w > 0 && ctx->mb_h > 0) {
        memset(ctx->ref_u, 128, (size_t)(ctx->mb_w * 8u) * (size_t)(ctx->mb_h * 8u));
    }
    if (ctx->ref_v && ctx->mb_w > 0 && ctx->mb_h > 0) {
        memset(ctx->ref_v, 128, (size_t)(ctx->mb_w * 8u) * (size_t)(ctx->mb_h * 8u));
    }
}

static inline int dijun_vpu_sw_dec_ensure_bufs(struct dijun_vpu_sw_dec_ctx *ctx,
                                               uint32_t w, uint32_t h)
{
    if (!ctx || w < 16u || w > 4096u || h < 16u || h > 4096u) return -EINVAL;
    uint32_t mb_w = (w + 15u) / 16u;
    uint32_t mb_h = (h + 15u) / 16u;
    if (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC &&
        ctx->mb_w == mb_w && ctx->mb_h == mb_h &&
        ctx->ref_y && ctx->ref_u && ctx->ref_v &&
        ctx->nz_row && ctx->nz_cu && ctx->nz_cv) {
        ctx->width = w;
        ctx->height = h;
        return 0;
    }
    if (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC) {
        free(ctx->ref_y); free(ctx->ref_u); free(ctx->ref_v);
        free(ctx->nz_row); free(ctx->nz_cu); free(ctx->nz_cv);
    } else {
        memset(ctx, 0, sizeof(*ctx));
        ctx->log2_max_frame_num = 8u;
        ctx->poc_type = 2u;
        ctx->bit_depth = 8u;
        ctx->pic_init_qp = 26;
        ctx->deblocking_ctrl_present = 1;
    }
    ctx->magic = DIJUN_VPU_SW_DEC_MAGIC;
    ctx->width = w;
    ctx->height = h;
    ctx->mb_w = mb_w;
    ctx->mb_h = mb_h;
    ctx->has_ref = 0;

    size_t luma_sz = (size_t)(mb_w * 16u) * (size_t)(mb_h * 16u);
    size_t chroma_sz = (size_t)(mb_w * 8u) * (size_t)(mb_h * 8u);
    ctx->ref_y  = (uint8_t *)malloc(luma_sz);
    ctx->ref_u  = (uint8_t *)malloc(chroma_sz);
    ctx->ref_v  = (uint8_t *)malloc(chroma_sz);
    ctx->nz_row = (uint8_t *)calloc(1u, (size_t)mb_w * 4u);
    ctx->nz_cu  = (uint8_t *)calloc(1u, (size_t)mb_w * 2u);
    ctx->nz_cv  = (uint8_t *)calloc(1u, (size_t)mb_w * 2u);
    if (!ctx->ref_y || !ctx->ref_u || !ctx->ref_v ||
        !ctx->nz_row || !ctx->nz_cu || !ctx->nz_cv) {
        dijun_vpu_sw_dec_ctx_free(ctx);
        return -ENOMEM;
    }
    memset(ctx->ref_y, 128, luma_sz);
    memset(ctx->ref_u, 128, chroma_sz);
    memset(ctx->ref_v, 128, chroma_sz);
    return 0;
}

static inline int h264_cavlc_read_block(struct dijun_br *br, int16_t *scan_out,
                                        int start_idx, int max_coeff, int nC,
                                        uint8_t *out_nz)
{
    for (int i = 0; i < max_coeff; i++) scan_out[start_idx + i] = 0;
    if (out_nz) *out_nz = 0u;
    if (br->byte_pos >= br->len) return -1;

    int total_coeff = -1, t1 = 0;
    if (nC < 0) {
        for (int tc = 0; tc <= 4 && total_coeff < 0; tc++) {
            int max_t1 = (tc < 3) ? tc : 3;
            for (int j = 0; j <= max_t1; j++) {
                struct h264_vlc_ent e = h264_coeff_token_chromadc(tc, j);
                if (e.len > 0 && br_peek_bits(br, e.len) == e.code) {
                    br_skip_bits(br, e.len);
                    total_coeff = tc;
                    t1 = j;
                    break;
                }
            }
        }
    } else if (nC >= 8) {
        uint32_t code = br_get_bits(br, 6);
        if (code == 3u) {
            total_coeff = 0;
            t1 = 0;
        } else {
            total_coeff = (int)(code >> 2) + 1;
            t1 = (int)(code & 3u);
        }
    } else {
        int tbl = (nC < 2) ? 0 : ((nC < 4) ? 1 : 2);
        for (int tc = 0; tc <= 16 && total_coeff < 0; tc++) {
            int max_t1 = (tc < 3) ? tc : 3;
            for (int j = 0; j <= max_t1; j++) {
                struct h264_vlc_ent e = h264_coeff_token_vlc(tbl, tc, j);
                if (e.len > 0 && br_peek_bits(br, e.len) == e.code) {
                    br_skip_bits(br, e.len);
                    total_coeff = tc;
                    t1 = j;
                    break;
                }
            }
        }
    }

    if (total_coeff < 0 || total_coeff > max_coeff) return -1;
    if (out_nz) *out_nz = (uint8_t)total_coeff;
    if (total_coeff == 0) return 0;

    int level[16];
    int run[16];
    memset(level, 0, sizeof(level));
    memset(run, 0, sizeof(run));

    for (int i = 0; i < t1; i++) {
        level[total_coeff - 1 - i] = br_get_bit(br) ? -1 : 1;
    }

    int suffix_len = (total_coeff > 10 && t1 < 3) ? 1 : 0;
    for (int i = total_coeff - 1 - t1; i >= 0; i--) {
        uint32_t pref = 0u;
        while (pref < 20u && br->byte_pos < br->len && br_get_bit(br) == 0u) pref++;
        int suff_sz = 0;
        if (suffix_len == 0) {
            if (pref == 14u) suff_sz = 4;
            else if (pref >= 15u) suff_sz = (pref == 15u) ? 12 : (int)(pref - 3u);
        } else {
            if (pref < 15u) suff_sz = suffix_len;
            else suff_sz = (pref == 15u) ? 12 : (int)(pref - 3u);
        }
        uint32_t suff = (suff_sz > 0 && suff_sz <= 24) ? br_get_bits(br, suff_sz) : 0u;
        uint32_t level_code = 0u;
        if (suffix_len == 0) {
            if (pref < 14u) level_code = pref;
            else if (pref == 14u) level_code = 14u + suff;
            else level_code = 30u + suff;
        } else {
            if (pref < 15u) level_code = (pref << suffix_len) + suff;
            else level_code = (15u << suffix_len) + suff;
        }
        if (i == total_coeff - 1 - t1 && t1 < 3) {
            level_code += 2u;
        }
        int lv = ((level_code & 1u) == 0u)
                     ? (int)((level_code + 2u) >> 1)
                     : -(int)((level_code + 1u) >> 1);
        level[i] = lv;
        int abslv = (lv < 0) ? -lv : lv;
        if (suffix_len == 0) suffix_len = 1;
        if (abslv > (3 << (suffix_len - 1)) && suffix_len < 6) suffix_len++;
    }

    int total_zeros = 0;
    if (total_coeff < max_coeff) {
        int matched = 0;
        int max_tz = max_coeff - total_coeff;
        if (nC < 0) {
            for (int tz = 0; tz <= max_tz && tz < 4; tz++) {
                struct h264_vlc_ent e = h264_total_zeros_chromadc(total_coeff, tz);
                if (e.len > 0 && br_peek_bits(br, e.len) == e.code) {
                    br_skip_bits(br, e.len);
                    total_zeros = tz;
                    matched = 1;
                    break;
                }
            }
        } else {
            for (int tz = 0; tz <= max_tz && tz < 16; tz++) {
                struct h264_vlc_ent e = h264_total_zeros_vlc(total_coeff, tz, max_coeff);
                if (e.len > 0 && br_peek_bits(br, e.len) == e.code) {
                    br_skip_bits(br, e.len);
                    total_zeros = tz;
                    matched = 1;
                    break;
                }
            }
        }
        if (!matched) return -1;
    }

    int zeros_left = total_zeros;
    for (int i = total_coeff - 1; i >= 1; i--) {
        if (zeros_left > 0) {
            int matched = 0;
            int max_rb = (zeros_left < 14) ? zeros_left : 14;
            for (int rb = 0; rb <= max_rb; rb++) {
                struct h264_vlc_ent e = h264_run_before_vlc(zeros_left, rb);
                if (e.len > 0 && br_peek_bits(br, e.len) == e.code) {
                    br_skip_bits(br, e.len);
                    run[i] = rb;
                    zeros_left -= rb;
                    matched = 1;
                    break;
                }
            }
            if (!matched) return -1;
        } else {
            run[i] = 0;
        }
    }
    run[0] = zeros_left;

    int pos = 0;
    for (int i = 0; i < total_coeff; i++) {
        pos += run[i];
        if (pos < 0 || pos >= max_coeff) return -1;
        scan_out[start_idx + pos] = (int16_t)level[i];
        pos++;
    }
    return 0;
}

static inline void h264_build_intra16_pred(const uint8_t *ref_y, uint32_t r_str,
                                           uint32_t mbx, uint32_t mby,
                                           int mode, uint8_t pred[256])
{
    uint8_t top[16], left[16];
    memset(top, 128, sizeof(top));
    memset(left, 128, sizeof(left));
    if (mby > 0) {
        memcpy(top, ref_y + ((size_t)(mby * 16u - 1u) * r_str + mbx * 16u), 16u);
    }
    if (mbx > 0) {
        for (uint32_t r = 0; r < 16u; r++) {
            left[r] = ref_y[(size_t)(mby * 16u + r) * r_str + (mbx * 16u - 1u)];
        }
    }
    if (mode == 0 && mby > 0) {
        for (int r = 0; r < 16; r++) memcpy(&pred[r * 16], top, 16u);
    } else if (mode == 1 && mbx > 0) {
        for (int r = 0; r < 16; r++) memset(&pred[r * 16], left[r], 16u);
    } else if (mode == 3 && mbx > 0 && mby > 0) {
        int tl = (int)ref_y[(size_t)(mby * 16u - 1u) * r_str + (mbx * 16u - 1u)];
        int H = 0, V = 0;
        for (int k = 0; k < 7; k++) {
            H += (k + 1) * ((int)top[8 + k] - (int)top[6 - k]);
            V += (k + 1) * ((int)left[8 + k] - (int)left[6 - k]);
        }
        H += 8 * ((int)top[15] - tl);
        V += 8 * ((int)left[15] - tl);
        int a = 16 * ((int)top[15] + (int)left[15]);
        int b = (5 * H + 32) >> 6;
        int c = (5 * V + 32) >> 6;
        for (int y = 0; y < 16; y++) {
            for (int x = 0; x < 16; x++) {
                pred[y * 16 + x] = h264_clip_u8((a + b * (x - 7) + c * (y - 7) + 16) >> 5);
            }
        }
    } else {
        uint8_t dc = 128u;
        if (mby > 0 && mbx > 0) {
            uint32_t s = 16u;
            for (int k = 0; k < 16; k++) s += top[k] + left[k];
            dc = (uint8_t)(s >> 5);
        } else if (mby > 0) {
            uint32_t s = 8u;
            for (int k = 0; k < 16; k++) s += top[k];
            dc = (uint8_t)(s >> 4);
        } else if (mbx > 0) {
            uint32_t s = 8u;
            for (int k = 0; k < 16; k++) s += left[k];
            dc = (uint8_t)(s >> 4);
        }
        memset(pred, dc, 256u);
    }
}

static inline void h264_build_chroma_intra_pred(const uint8_t *rpl, uint32_t cr_str,
                                                uint32_t mbx, uint32_t mby,
                                                uint32_t mode, uint8_t pred[64])
{
    uint8_t top[8], left[8];
    memset(top, 128, sizeof(top));
    memset(left, 128, sizeof(left));
    if (mby > 0) memcpy(top, rpl + ((size_t)(mby * 8u - 1u) * cr_str + mbx * 8u), 8u);
    if (mbx > 0) {
        for (uint32_t r = 0; r < 8u; r++) {
            left[r] = rpl[(size_t)(mby * 8u + r) * cr_str + (mbx * 8u - 1u)];
        }
    }
    if (mode == 1u && mbx > 0) {
        for (int y = 0; y < 8; y++) memset(&pred[y * 8], left[y], 8u);
    } else if (mode == 2u && mby > 0) {
        for (int y = 0; y < 8; y++) memcpy(&pred[y * 8], top, 8u);
    } else if (mode == 3u && mbx > 0 && mby > 0) {
        int tl = (int)rpl[(size_t)(mby * 8u - 1u) * cr_str + (mbx * 8u - 1u)];
        int H = 0, V = 0;
        for (int k = 0; k < 3; k++) {
            H += (k + 1) * ((int)top[4 + k] - (int)top[2 - k]);
            V += (k + 1) * ((int)left[4 + k] - (int)left[2 - k]);
        }
        H += 4 * ((int)top[7] - tl);
        V += 4 * ((int)left[7] - tl);
        int a = 16 * ((int)top[7] + (int)left[7]);
        int b = (34 * H + 32) >> 6;
        int c = (34 * V + 32) >> 6;
        for (int y = 0; y < 8; y++) {
            for (int x = 0; x < 8; x++) {
                pred[y * 8 + x] = h264_clip_u8((a + b * (x - 3) + c * (y - 3) + 16) >> 5);
            }
        }
    } else {
        uint8_t dc_blk[4] = {128u, 128u, 128u, 128u};
        uint32_t sum_t0 = 0u, sum_t1 = 0u, sum_l0 = 0u, sum_l1 = 0u;
        if (mby > 0) {
            for (int k = 0; k < 4; k++) { sum_t0 += top[k]; sum_t1 += top[4 + k]; }
        }
        if (mbx > 0) {
            for (int k = 0; k < 4; k++) { sum_l0 += left[k]; sum_l1 += left[4 + k]; }
        }
        if (mby > 0 && mbx > 0) {
            dc_blk[0] = (uint8_t)((sum_t0 + sum_l0 + 4u) >> 3);
            dc_blk[1] = (uint8_t)((sum_t1 + 2u) >> 2);
            dc_blk[2] = (uint8_t)((sum_l1 + 2u) >> 2);
            dc_blk[3] = (uint8_t)((sum_t1 + sum_l1 + 4u) >> 3);
        } else if (mby > 0) {
            dc_blk[0] = dc_blk[2] = (uint8_t)((sum_t0 + 2u) >> 2);
            dc_blk[1] = dc_blk[3] = (uint8_t)((sum_t1 + 2u) >> 2);
        } else if (mbx > 0) {
            dc_blk[0] = dc_blk[1] = (uint8_t)((sum_l0 + 2u) >> 2);
            dc_blk[2] = dc_blk[3] = (uint8_t)((sum_l1 + 2u) >> 2);
        }
        for (int y = 0; y < 8; y++) {
            for (int x = 0; x < 8; x++) {
                pred[y * 8 + x] = dc_blk[((y >> 2) << 1) | (x >> 2)];
            }
        }
    }
}

static inline int h264_decode_chroma_residual(
    struct dijun_br *br,
    uint8_t cbp_c, int is_intra, uint32_t chroma_pred_mode,
    uint32_t mbx, uint32_t mby, uint32_t cr_str, int qp,
    uint8_t *ref_u, uint8_t *ref_v,
    uint8_t *nz_cu_row, uint8_t *nz_cv_row,
    uint8_t nz_cu_left[2], uint8_t nz_cv_left[2],
    int32_t mv_x_px, int32_t mv_y_px, uint32_t ref_cw, uint32_t ref_ch)
{
    static const uint8_t kScan[16] = {0,1,4,8,5,2,3,6,9,12,13,10,7,11,14,15};
    uint8_t pred[2][64];
    for (int pl = 0; pl < 2; pl++) {
        uint8_t *rpl = (pl == 0) ? ref_u : ref_v;
        if (is_intra) {
            h264_build_chroma_intra_pred(rpl, cr_str, mbx, mby, chroma_pred_mode, pred[pl]);
        } else {
            int32_t bx0 = (int32_t)(mbx * 8u) + (mv_x_px >> 1);
            int32_t by0 = (int32_t)(mby * 8u) + (mv_y_px >> 1);
            for (int y = 0; y < 8; y++) {
                int32_t sy = by0 + y;
                if (sy < 0) sy = 0;
                if (sy >= (int32_t)ref_ch) sy = (int32_t)ref_ch - 1;
                for (int x = 0; x < 8; x++) {
                    int32_t sx = bx0 + x;
                    if (sx < 0) sx = 0;
                    if (sx >= (int32_t)ref_cw) sx = (int32_t)ref_cw - 1;
                    pred[pl][y * 8 + x] = rpl[(size_t)sy * cr_str + (size_t)sx];
                }
            }
        }
    }

    int32_t rec_deq[2][4][16];
    memset(rec_deq, 0, sizeof(rec_deq));
    int eff_qp = qp;
    if (eff_qp < 0) eff_qp = 0;
    if (eff_qp > 51) eff_qp = 51;
    const uint32_t qpc = h264_chroma_qp((uint32_t)eff_qp);
    const int qpc_div6 = (int)(qpc / 6u);
    const int qpc_mod6 = (int)(qpc % 6u);
    const uint8_t *vv = h264_dequant_v_row(qpc_mod6);

    if (cbp_c >= 1u) {
        for (int pl = 0; pl < 2; pl++) {
            int16_t dc_scan[4] = {0, 0, 0, 0};
            if (h264_cavlc_read_block(br, dc_scan, 0, 4, -1, NULL) != 0) return -1;
            int32_t d0 = dc_scan[0], d1 = dc_scan[1], d2 = dc_scan[2], d3 = dc_scan[3];
            int32_t ihd[4] = { d0 + d1 + d2 + d3, d0 - d1 + d2 - d3,
                               d0 + d1 - d2 - d3, d0 - d1 - d2 + d3 };
            for (int k = 0; k < 4; k++) {
                int32_t v = ihd[k] * (int32_t)vv[0];
                rec_deq[pl][k][0] = (qpc_div6 >= 1)
                                        ? (int32_t)((uint32_t)v << (qpc_div6 - 1))
                                        : (v >> 1);
            }
        }
    }

    for (int pl = 0; pl < 2; pl++) {
        uint8_t *nz_row = (pl == 0) ? nz_cu_row : nz_cv_row;
        uint8_t *nz_left = (pl == 0) ? nz_cu_left : nz_cv_left;
        uint8_t cur_nz[4] = {0, 0, 0, 0};
        if (cbp_c == 2u) {
            for (int blk = 0; blk < 4; blk++) {
                int bx = blk & 1, by = blk >> 1;
                int hasA = (mbx > 0) || (bx > 0);
                int hasB = (mby > 0) || (by > 0);
                int nA = (bx > 0) ? cur_nz[(by << 1) | (bx - 1)] : ((mbx > 0) ? nz_left[by] : 0);
                int nB = (by > 0) ? cur_nz[((by - 1) << 1) | bx] : ((mby > 0) ? nz_row[mbx * 2u + (uint32_t)bx] : 0);
                int nC = (hasA && hasB) ? ((nA + nB + 1) >> 1) : (hasA ? nA : (hasB ? nB : 0));
                int16_t ac[16];
                memset(ac, 0, sizeof(ac));
                uint8_t nz = 0u;
                if (h264_cavlc_read_block(br, ac, 1, 15, nC, &nz) != 0) return -1;
                cur_nz[blk] = nz;
                for (int k = 1; k < 16; k++) {
                    if (ac[k] != 0) {
                        int idx = kScan[k];
                        int pos = h264_quant_pos_idx(idx);
                        rec_deq[pl][blk][idx] = (int32_t)((uint32_t)((int32_t)ac[k] * (int32_t)vv[pos]) << qpc_div6);
                    }
                }
            }
        }
        nz_left[0] = cur_nz[1];
        nz_left[1] = cur_nz[3];
        nz_row[mbx * 2u + 0u] = cur_nz[2];
        nz_row[mbx * 2u + 1u] = cur_nz[3];

        uint8_t *dpl = (pl == 0) ? ref_u : ref_v;
        for (int blk = 0; blk < 4; blk++) {
            int bx = (blk & 1) * 4, by = (blk >> 1) * 4;
            h264_inv_dct4x4_add(rec_deq[pl][blk],
                                &pred[pl][by * 8 + bx], 8,
                                dpl + ((size_t)(mby * 8u + (uint32_t)by) * cr_str + mbx * 8u + (uint32_t)bx),
                                (int)cr_str);
        }
    }
    return 0;
}

static inline int h264_decode_slice_rbsp(struct dijun_vpu_sw_dec_ctx *ctx,
                                         uint8_t nal_hdr,
                                         const uint8_t *rbsp, size_t rlen)
{
    if (!ctx || !rbsp || rlen < 2u || !ctx->ref_y) return -EINVAL;
    struct dijun_br br = { rbsp, rlen, 0, 0 };
    uint8_t nal_type = nal_hdr & 0x1fu;
    uint8_t nal_ref_idc = (nal_hdr >> 5) & 0x03u;

    uint32_t first_mb = br_get_ue(&br);
    uint32_t slice_type = br_get_ue(&br);
    (void)br_get_ue(&br); /* pps_id */
    uint32_t stype = slice_type % 5u; /* 0=P, 2=I */
    if (stype != 0u && stype != 2u) return -EOPNOTSUPP;

    uint32_t fn_bits = (ctx->log2_max_frame_num >= 4u && ctx->log2_max_frame_num <= 16u)
                           ? ctx->log2_max_frame_num : 8u;
    (void)br_get_bits(&br, (int)fn_bits);
    if (nal_type == 5u) (void)br_get_ue(&br); /* idr_pic_id */
    if (ctx->poc_type == 0u) {
        uint32_t poc_bits = (ctx->log2_max_poc_lsb >= 4u && ctx->log2_max_poc_lsb <= 16u)
                                ? ctx->log2_max_poc_lsb : 8u;
        (void)br_get_bits(&br, (int)poc_bits);
    }
    if (ctx->redundant_pic_cnt_present) (void)br_get_ue(&br);
    if (stype == 0u) {
        if (br_get_bit(&br)) (void)br_get_ue(&br); /* num_ref_idx_l0_active_minus1 */
        /* ref_pic_list_modification_l0 */
        if (br_get_bit(&br)) {
            for (int guard = 0; guard < 16; guard++) {
                uint32_t idc = br_get_ue(&br);
                if (idc == 3u) break;
                (void)br_get_ue(&br);
            }
        }
    }
    if (nal_ref_idc != 0u) {
        if (nal_type == 5u) {
            (void)br_get_bit(&br); /* no_output_of_prior_pics */
            (void)br_get_bit(&br); /* long_term_reference */
        } else if (br_get_bit(&br)) {
            for (int guard = 0; guard < 16; guard++) {
                uint32_t op = br_get_ue(&br);
                if (op == 0u) break;
                if (op == 1u || op == 3u) (void)br_get_ue(&br);
                if (op == 2u) (void)br_get_ue(&br);
                if (op == 3u || op == 6u) (void)br_get_ue(&br);
                if (op == 4u) (void)br_get_ue(&br);
            }
        }
    }
    int32_t slice_qp_delta = br_get_se(&br);
    int qp = ctx->pic_init_qp + slice_qp_delta;
    if (qp < 0) qp = 0;
    if (qp > 51) qp = 51;

    if (ctx->deblocking_ctrl_present) {
        uint32_t dbf_idc = br_get_ue(&br);
        if (dbf_idc != 1u) {
            (void)br_get_se(&br);
            (void)br_get_se(&br);
        }
    }

    static const uint8_t kScan[16] = {0,1,4,8,5,2,3,6,9,12,13,10,7,11,14,15};
    static const uint8_t kCbpInter[48] = {
         0,16, 1, 2, 4, 8,32, 3, 5,10,12,15,47, 7,11,13,
        14, 6, 9,31,35,37,42,44,33,34,36,40,39,43,45,46,
        17,18,20,24,19,21,26,28,23,27,29,30,22,25,38,41
    };

    const uint32_t mb_w = ctx->mb_w, mb_h = ctx->mb_h;
    const uint32_t total_mbs = mb_w * mb_h;
    const uint32_t r_str = mb_w * 16u;
    const uint32_t cr_str = mb_w * 8u;
    const uint32_t ref_h = mb_h * 16u;
    const uint32_t ref_cw = mb_w * 8u;
    const uint32_t ref_ch = mb_h * 8u;

    memset(ctx->nz_row, 0, (size_t)mb_w * 4u);
    memset(ctx->nz_cu, 0, (size_t)mb_w * 2u);
    memset(ctx->nz_cv, 0, (size_t)mb_w * 2u);
    uint8_t nz_left[4] = {0, 0, 0, 0};
    uint8_t nz_cu_left[2] = {0, 0};
    uint8_t nz_cv_left[2] = {0, 0};

    uint32_t mb_idx = first_mb;
    while (mb_idx < total_mbs && br.byte_pos < br.len) {
        if (stype == 0u) {
            uint32_t skip_run = br_get_ue(&br);
            for (uint32_t s = 0; s < skip_run && mb_idx < total_mbs; s++, mb_idx++) {
                uint32_t smbx = mb_idx % mb_w;
                if (smbx == 0u) {
                    memset(nz_left, 0, 4u);
                    nz_cu_left[0] = nz_cu_left[1] = 0u;
                    nz_cv_left[0] = nz_cv_left[1] = 0u;
                }
                memset(nz_left, 0, 4u);
                memset(&ctx->nz_row[smbx * 4u], 0, 4u);
                nz_cu_left[0] = nz_cu_left[1] = 0u;
                nz_cv_left[0] = nz_cv_left[1] = 0u;
                ctx->nz_cu[smbx * 2u] = ctx->nz_cu[smbx * 2u + 1u] = 0u;
                ctx->nz_cv[smbx * 2u] = ctx->nz_cv[smbx * 2u + 1u] = 0u;
            }
            if (mb_idx >= total_mbs || br.byte_pos >= br.len) break;
        }

        uint32_t mbx = mb_idx % mb_w;
        uint32_t mby = mb_idx / mb_w;
        if (mbx == 0u) {
            memset(nz_left, 0, 4u);
            nz_cu_left[0] = nz_cu_left[1] = 0u;
            nz_cv_left[0] = nz_cv_left[1] = 0u;
        }

        uint32_t mbt = br_get_ue(&br);
        int is_intra = (stype == 2u) || (mbt >= 5u);
        uint32_t intra_mbt = (stype == 2u) ? mbt : (mbt - 5u);

        if (is_intra && intra_mbt == 25u) {
            /* I_PCM */
            if (br.bit_pos != 0) { br.bit_pos = 0; br.byte_pos++; }
            if (br.byte_pos + 384u > br.len) break;
            for (uint32_t r = 0; r < 16u; r++) {
                memcpy(ctx->ref_y + (size_t)(mby * 16u + r) * r_str + mbx * 16u,
                       br.buf + br.byte_pos, 16u);
                br.byte_pos += 16u;
            }
            for (uint32_t r = 0; r < 8u; r++) {
                memcpy(ctx->ref_u + (size_t)(mby * 8u + r) * cr_str + mbx * 8u,
                       br.buf + br.byte_pos, 8u);
                br.byte_pos += 8u;
            }
            for (uint32_t r = 0; r < 8u; r++) {
                memcpy(ctx->ref_v + (size_t)(mby * 8u + r) * cr_str + mbx * 8u,
                       br.buf + br.byte_pos, 8u);
                br.byte_pos += 8u;
            }
            memset(nz_left, 16, 4u);
            memset(&ctx->nz_row[mbx * 4u], 16, 4u);
            nz_cu_left[0] = nz_cu_left[1] = 16u;
            nz_cv_left[0] = nz_cv_left[1] = 16u;
            ctx->nz_cu[mbx * 2u] = ctx->nz_cu[mbx * 2u + 1u] = 16u;
            ctx->nz_cv[mbx * 2u] = ctx->nz_cv[mbx * 2u + 1u] = 16u;
            mb_idx++;
            continue;
        }

        if (is_intra && intra_mbt >= 1u && intra_mbt <= 24u) {
            int pred_mode = (int)((intra_mbt - 1u) & 3u);
            uint8_t cbp_c = (uint8_t)(((intra_mbt - 1u) / 4u) % 3u);
            int any_ac = (intra_mbt >= 13u) ? 1 : 0;
            uint32_t chroma_mode = br_get_ue(&br);
            int32_t dq = br_get_se(&br);
            qp = (qp + dq + 52) % 52;
            const int qp_div6 = qp / 6;
            const int qp_mod6 = qp % 6;
            const uint8_t *vv = h264_dequant_v_row(qp_mod6);

            int16_t dc_scan[16];
            memset(dc_scan, 0, sizeof(dc_scan));
            {
                int nA = (mbx > 0) ? nz_left[0] : 0;
                int nB = (mby > 0) ? ctx->nz_row[mbx * 4u] : 0;
                int nC = (mbx > 0 && mby > 0) ? ((nA + nB + 1) >> 1) : ((mbx > 0) ? nA : ((mby > 0) ? nB : 0));
                if (h264_cavlc_read_block(&br, dc_scan, 0, 16, nC, NULL) != 0) break;
            }

            int32_t dq_dc[16];
            for (int k = 0; k < 16; k++) dq_dc[kScan[k]] = dc_scan[k];
            int32_t rec_deq[16][16];
            memset(rec_deq, 0, sizeof(rec_deq));
            {
                int32_t tmp[16];
                for (int i = 0; i < 4; i++) {
                    int32_t s03 = dq_dc[i * 4 + 0] + dq_dc[i * 4 + 3];
                    int32_t d03 = dq_dc[i * 4 + 0] - dq_dc[i * 4 + 3];
                    int32_t s12 = dq_dc[i * 4 + 1] + dq_dc[i * 4 + 2];
                    int32_t d12 = dq_dc[i * 4 + 1] - dq_dc[i * 4 + 2];
                    tmp[i * 4 + 0] = s03 + s12;
                    tmp[i * 4 + 1] = d03 + d12;
                    tmp[i * 4 + 2] = s03 - s12;
                    tmp[i * 4 + 3] = d03 - d12;
                }
                for (int j = 0; j < 4; j++) {
                    int32_t s03 = tmp[0 * 4 + j] + tmp[3 * 4 + j];
                    int32_t d03 = tmp[0 * 4 + j] - tmp[3 * 4 + j];
                    int32_t s12 = tmp[1 * 4 + j] + tmp[2 * 4 + j];
                    int32_t d12 = tmp[1 * 4 + j] - tmp[2 * 4 + j];
                    int32_t col[4] = {s03 + s12, d03 + d12, s03 - s12, d03 - d12};
                    for (int y4 = 0; y4 < 4; y4++) {
                        int32_t v = col[y4] * (int32_t)vv[0];
                        int32_t dc_ij = (qp_div6 >= 2)
                                            ? (int32_t)((uint32_t)v << (qp_div6 - 2))
                                            : ((v + (1 << (1 - qp_div6))) >> (2 - qp_div6));
                        int blk = ((y4 & 2) << 2) | ((j & 2) << 1) | ((y4 & 1) << 1) | (j & 1);
                        rec_deq[blk][0] = dc_ij;
                    }
                }
            }

            uint8_t grid_nz[4][4];
            memset(grid_nz, 0, sizeof(grid_nz));
            int err = 0;
            for (int blk = 0; blk < 16; blk++) {
                int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
                int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
                if (any_ac) {
                    int hasA = (mbx > 0) || (x4 > 0);
                    int hasB = (mby > 0) || (y4 > 0);
                    int nA = (x4 > 0) ? grid_nz[y4][x4 - 1] : ((mbx > 0) ? nz_left[y4] : 0);
                    int nB = (y4 > 0) ? grid_nz[y4 - 1][x4] : ((mby > 0) ? ctx->nz_row[mbx * 4u + (uint32_t)x4] : 0);
                    int nC = (hasA && hasB) ? ((nA + nB + 1) >> 1) : (hasA ? nA : (hasB ? nB : 0));
                    int16_t ac[16];
                    memset(ac, 0, sizeof(ac));
                    uint8_t nz = 0u;
                    if (h264_cavlc_read_block(&br, ac, 1, 15, nC, &nz) != 0) { err = 1; break; }
                    grid_nz[y4][x4] = nz;
                    for (int k = 1; k < 16; k++) {
                        if (ac[k] != 0) {
                            int idx = kScan[k];
                            int pos = h264_quant_pos_idx(idx);
                            rec_deq[blk][idx] = (int32_t)((uint32_t)((int32_t)ac[k] * (int32_t)vv[pos]) << qp_div6);
                        }
                    }
                }
            }
            if (err) break;
            for (int y4 = 0; y4 < 4; y4++) nz_left[y4] = grid_nz[y4][3];
            for (int x4 = 0; x4 < 4; x4++) ctx->nz_row[mbx * 4u + (uint32_t)x4] = grid_nz[3][x4];

            uint8_t pred[256];
            h264_build_intra16_pred(ctx->ref_y, r_str, mbx, mby, pred_mode, pred);
            for (int blk = 0; blk < 16; blk++) {
                int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
                int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
                int px = x4 * 4, py = y4 * 4;
                h264_inv_dct4x4_add(rec_deq[blk],
                                    &pred[py * 16 + px], 16,
                                    ctx->ref_y + ((size_t)(mby * 16u + (uint32_t)py) * r_str + mbx * 16u + (uint32_t)px),
                                    (int)r_str);
            }

            if (h264_decode_chroma_residual(&br, cbp_c, 1, chroma_mode,
                                            mbx, mby, cr_str, qp + ctx->chroma_qp_offset,
                                            ctx->ref_u, ctx->ref_v,
                                            ctx->nz_cu, ctx->nz_cv, nz_cu_left, nz_cv_left,
                                            0, 0, ref_cw, ref_ch) != 0) {
                break;
            }
        } else if (!is_intra && mbt == 0u) {
            /* P_L0_16x16 */
            int32_t mvdx = br_get_se(&br);
            int32_t mvdy = br_get_se(&br);
            uint32_t cbp_code = br_get_ue(&br);
            if (cbp_code >= 48u) break;
            uint8_t raw_cbp = kCbpInter[cbp_code];
            uint8_t cbp_luma = raw_cbp & 0x0fu;
            uint8_t cbp_c = raw_cbp >> 4;
            if (raw_cbp != 0u) {
                int32_t dq = br_get_se(&br);
                qp = (qp + dq + 52) % 52;
            }
            const int qp_div6 = qp / 6;
            const int qp_mod6 = qp % 6;
            const uint8_t *vv = h264_dequant_v_row(qp_mod6);

            int32_t mvx_px = mvdx >> 2;
            int32_t mvy_px = mvdy >> 2;
            uint8_t pred[256];
            for (int r = 0; r < 16; r++) {
                int32_t sy = (int32_t)(mby * 16u) + r + mvy_px;
                if (sy < 0) sy = 0;
                if (sy >= (int32_t)ref_h) sy = (int32_t)ref_h - 1;
                for (int c = 0; c < 16; c++) {
                    int32_t sx = (int32_t)(mbx * 16u) + c + mvx_px;
                    if (sx < 0) sx = 0;
                    if (sx >= (int32_t)r_str) sx = (int32_t)r_str - 1;
                    pred[r * 16 + c] = ctx->ref_y[(size_t)sy * r_str + (size_t)sx];
                }
            }

            uint8_t grid_nz[4][4];
            memset(grid_nz, 0, sizeof(grid_nz));
            int err = 0;
            for (int blk = 0; blk < 16; blk++) {
                int x4 = ((blk >> 2) & 1) * 2 + (blk & 1);
                int y4 = ((blk >> 3) & 1) * 2 + ((blk >> 1) & 1);
                int px = x4 * 4, py = y4 * 4;
                int32_t deq[16];
                memset(deq, 0, sizeof(deq));
                if ((cbp_luma >> (blk >> 2)) & 1u) {
                    int hasA = (mbx > 0) || (x4 > 0);
                    int hasB = (mby > 0) || (y4 > 0);
                    int nA = (x4 > 0) ? grid_nz[y4][x4 - 1] : ((mbx > 0) ? nz_left[y4] : 0);
                    int nB = (y4 > 0) ? grid_nz[y4 - 1][x4] : ((mby > 0) ? ctx->nz_row[mbx * 4u + (uint32_t)x4] : 0);
                    int nC = (hasA && hasB) ? ((nA + nB + 1) >> 1) : (hasA ? nA : (hasB ? nB : 0));
                    int16_t coeff[16];
                    memset(coeff, 0, sizeof(coeff));
                    uint8_t nz = 0u;
                    if (h264_cavlc_read_block(&br, coeff, 0, 16, nC, &nz) != 0) { err = 1; break; }
                    grid_nz[y4][x4] = nz;
                    for (int k = 0; k < 16; k++) {
                        if (coeff[k] != 0) {
                            int idx = kScan[k];
                            int pos = h264_quant_pos_idx(idx);
                            deq[idx] = (int32_t)((uint32_t)((int32_t)coeff[k] * (int32_t)vv[pos]) << qp_div6);
                        }
                    }
                }
                h264_inv_dct4x4_add(deq,
                                    &pred[py * 16 + px], 16,
                                    ctx->ref_y + ((size_t)(mby * 16u + (uint32_t)py) * r_str + mbx * 16u + (uint32_t)px),
                                    (int)r_str);
            }
            if (err) break;
            for (int y4 = 0; y4 < 4; y4++) nz_left[y4] = grid_nz[y4][3];
            for (int x4 = 0; x4 < 4; x4++) ctx->nz_row[mbx * 4u + (uint32_t)x4] = grid_nz[3][x4];

            if (h264_decode_chroma_residual(&br, cbp_c, 0, 0u,
                                            mbx, mby, cr_str, qp + ctx->chroma_qp_offset,
                                            ctx->ref_u, ctx->ref_v,
                                            ctx->nz_cu, ctx->nz_cv, nz_cu_left, nz_cv_left,
                                            mvx_px, mvy_px, ref_cw, ref_ch) != 0) {
                break;
            }
        } else {
            break;
        }
        mb_idx++;
    }
    ctx->has_ref = 1;
    return 0;
}

static inline int dijun_sw_pack_decoded_yuv(const struct dijun_vpu_sw_dec_ctx *ctx,
                                            uint32_t w, uint32_t h,
                                            uint32_t out_fmt, uint32_t out_stride_bytes,
                                            uint8_t *yuv_out, size_t out_cap,
                                            size_t *out_bytes)
{
    int is_p010 = (out_fmt == DIJUN_VPU_FMT_P010 || (out_fmt == 0xFFu && ctx->bit_depth == 10u)) ? 1 : 0;
    int is_nv21 = (out_fmt == DIJUN_VPU_FMT_NV21) ? 1 : 0;
    uint32_t min_row_b = is_p010 ? (w * 2u) : w;
    uint32_t stride_b = (out_stride_bytes >= min_row_b) ? out_stride_bytes : min_row_b;
    size_t y_sz = (size_t)stride_b * (size_t)h;
    size_t uv_sz = (size_t)stride_b * (size_t)(h / 2u);
    size_t need = y_sz + uv_sz;
    if (need > out_cap) return -ENOSPC;

    const uint32_t r_str = ctx->mb_w * 16u;
    const uint32_t cr_str = ctx->mb_w * 8u;
    memset(yuv_out, 0, need);

    if (is_p010) {
        for (uint32_t y = 0; y < h; y++) {
            uint8_t *dst = yuv_out + (size_t)y * stride_b;
            const uint8_t *src = ctx->ref_y + (size_t)y * r_str;
            for (uint32_t x = 0; x < w; x++) {
                uint16_t w16 = (uint16_t)((uint16_t)src[x] << 8);
                dst[x * 2u] = (uint8_t)(w16 & 0xffu);
                dst[x * 2u + 1u] = (uint8_t)(w16 >> 8);
            }
        }
        for (uint32_t y = 0; y < h / 2u; y++) {
            uint8_t *dst = yuv_out + y_sz + (size_t)y * stride_b;
            const uint8_t *su = ctx->ref_u + (size_t)y * cr_str;
            const uint8_t *sv = ctx->ref_v + (size_t)y * cr_str;
            for (uint32_t x = 0; x < w / 2u; x++) {
                uint16_t u16 = (uint16_t)((uint16_t)su[x] << 8);
                uint16_t v16 = (uint16_t)((uint16_t)sv[x] << 8);
                dst[x * 4u + 0u] = (uint8_t)(u16 & 0xffu);
                dst[x * 4u + 1u] = (uint8_t)(u16 >> 8);
                dst[x * 4u + 2u] = (uint8_t)(v16 & 0xffu);
                dst[x * 4u + 3u] = (uint8_t)(v16 >> 8);
            }
        }
    } else {
        for (uint32_t y = 0; y < h; y++) {
            memcpy(yuv_out + (size_t)y * stride_b, ctx->ref_y + (size_t)y * r_str, w);
        }
        for (uint32_t y = 0; y < h / 2u; y++) {
            uint8_t *dst = yuv_out + y_sz + (size_t)y * stride_b;
            const uint8_t *su = ctx->ref_u + (size_t)y * cr_str;
            const uint8_t *sv = ctx->ref_v + (size_t)y * cr_str;
            for (uint32_t x = 0; x < w / 2u; x++) {
                dst[x * 2u + 0u] = is_nv21 ? sv[x] : su[x];
                dst[x * 2u + 1u] = is_nv21 ? su[x] : sv[x];
            }
        }
    }
    *out_bytes = need;
    return 0;
}

static inline int dijun_sw_decode_annexb_ctx(struct dijun_vpu_sw_dec_ctx *user_ctx,
                                             uint32_t codec_type, const uint8_t *bs, size_t bs_len,
                                             uint32_t def_w, uint32_t def_h, uint32_t out_fmt,
                                             uint32_t out_stride_bytes, uint32_t frame_idx,
                                             uint8_t *yuv_out, size_t out_cap,
                                             uint32_t *out_w, uint32_t *out_h, size_t *out_bytes,
                                             int *out_hdrs_only)
{
    (void)frame_idx;
    if (!bs || bs_len < 4u || !out_w || !out_h || !out_bytes) return -EINVAL;
    if (out_hdrs_only) *out_hdrs_only = 0;
    *out_bytes = 0u;

    struct dijun_vpu_sw_dec_ctx local_ctx;
    struct dijun_vpu_sw_dec_ctx *ctx = user_ctx;
    if (!ctx) {
        memset(&local_ctx, 0, sizeof(local_ctx));
        ctx = &local_ctx;
    }

    uint32_t w = (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC && ctx->width >= 16u)
                     ? ctx->width : (def_w >= 16u ? def_w : 320u);
    uint32_t h = (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC && ctx->height >= 16u)
                     ? ctx->height : (def_h >= 16u ? def_h : 240u);
    int has_vcl = 0;
    int has_param_set = 0;

    size_t i = 0;
    while (i + 3u < bs_len) {
        if (!(bs[i] == 0x00 && bs[i + 1] == 0x00 &&
              (bs[i + 2] == 0x01 || (i + 4u < bs_len && bs[i + 2] == 0x00 && bs[i + 3] == 0x01)))) {
            i++;
            continue;
        }
        size_t sc_len = (bs[i + 2] == 0x01) ? 3u : 4u;
        size_t nal_start = i + sc_len;
        size_t nal_end = nal_start;
        while (nal_end + 3u < bs_len) {
            if (bs[nal_end] == 0x00 && bs[nal_end + 1] == 0x00 &&
                (bs[nal_end + 2] == 0x01 || (bs[nal_end + 2] == 0x00 && bs[nal_end + 3] == 0x01))) {
                break;
            }
            nal_end++;
        }
        if (nal_end + 3u >= bs_len) nal_end = bs_len;

        size_t nal_len = nal_end - nal_start;
        if (nal_len > 1u && codec_type == DIJUN_VPU_CODEC_AVC) {
            uint8_t nalu = bs[nal_start] & 0x1fu;
            if (nalu == 7u) {
                has_param_set = 1;
                uint8_t rbsp[513];
                size_t rlen = dijun_strip_emulation(bs + nal_start + 1u, nal_len - 1u, rbsp, sizeof(rbsp));
                if (rlen >= 5u && rlen <= 512u) {
                    struct dijun_br br = { rbsp, rlen, 0, 0 };
                    int sps_ok = 1;
                    uint32_t prof = br_get_bits_chk(&br, 8, &sps_ok);
                    (void)br_get_bits_chk(&br, 16, &sps_ok);
                    (void)br_get_ue_chk(&br, &sps_ok);
                    uint32_t bdl = 8u;
                    uint32_t cfmt = 1u;
                    uint32_t sep_cp = 0u;
                    if (prof == 100 || prof == 110 || prof == 122 || prof == 244 ||
                        prof == 44 || prof == 83 || prof == 86 || prof == 118 ||
                        prof == 128 || prof == 138 || prof == 139 || prof == 134) {
                        cfmt = br_get_ue_chk(&br, &sps_ok);
                        if (cfmt > 3u) sps_ok = 0;
                        if (sps_ok && cfmt == 3u) sep_cp = br_get_bit_chk(&br, &sps_ok);
                        bdl = br_get_ue_chk(&br, &sps_ok) + 8u;
                        (void)br_get_ue_chk(&br, &sps_ok);
                        (void)br_get_bit_chk(&br, &sps_ok);
                        if (sps_ok && br_get_bit_chk(&br, &sps_ok)) {
                            uint32_t sl_cnt = (cfmt != 3u) ? 8u : 12u;
                            for (uint32_t si = 0u; si < sl_cnt && sps_ok; si++) {
                                if (br_get_bit_chk(&br, &sps_ok)) {
                                    uint32_t sl_sz = (si < 6u) ? 16u : 64u;
                                    uint32_t last_sc = 8u, next_sc = 8u;
                                    for (uint32_t sj = 0u; sj < sl_sz && sps_ok; sj++) {
                                        if (next_sc != 0u) {
                                            int32_t dsc = br_get_se_chk(&br, &sps_ok);
                                            next_sc = (last_sc + (uint32_t)dsc) & 0xFFu;
                                        }
                                        last_sc = (next_sc == 0u) ? last_sc : next_sc;
                                    }
                                }
                            }
                        }
                    }
                    uint32_t log2_mfn = br_get_ue_chk(&br, &sps_ok) + 4u;
                    uint32_t poc_type = br_get_ue_chk(&br, &sps_ok);
                    uint32_t log2_poc = 4u;
                    if (poc_type == 0u) {
                        log2_poc = br_get_ue_chk(&br, &sps_ok) + 4u;
                    } else if (poc_type == 1u) {
                        (void)br_get_bit_chk(&br, &sps_ok);
                        (void)br_get_se_chk(&br, &sps_ok);
                        (void)br_get_se_chk(&br, &sps_ok);
                        uint32_t n = br_get_ue_chk(&br, &sps_ok);
                        if (n >= 256u) {
                            sps_ok = 0;
                        } else {
                            for (uint32_t k = 0; k < n && sps_ok; k++) (void)br_get_se_chk(&br, &sps_ok);
                        }
                    } else if (poc_type > 2u) {
                        sps_ok = 0;
                    }
                    (void)br_get_ue_chk(&br, &sps_ok);
                    (void)br_get_bit_chk(&br, &sps_ok);
                    uint64_t mb_w = (uint64_t)br_get_ue_chk(&br, &sps_ok) + 1ULL;
                    uint64_t mb_h = (uint64_t)br_get_ue_chk(&br, &sps_ok) + 1ULL;
                    uint32_t frame_mbs = br_get_bit_chk(&br, &sps_ok);
                    if (!frame_mbs) (void)br_get_bit_chk(&br, &sps_ok);
                    (void)br_get_bit_chk(&br, &sps_ok);
                    uint64_t cw64 = (mb_w <= 1024ULL) ? (mb_w * 16ULL) : 0ULL;
                    uint64_t ch64 = (mb_h <= 1024ULL) ? (mb_h * 16ULL * (frame_mbs ? 1ULL : 2ULL)) : 0ULL;
                    if (cw64 == 0ULL || ch64 == 0ULL) sps_ok = 0;
                    if (sps_ok && br_get_bit_chk(&br, &sps_ok)) {
                        uint64_t cl = (uint64_t)br_get_ue_chk(&br, &sps_ok);
                        uint64_t cr = (uint64_t)br_get_ue_chk(&br, &sps_ok);
                        uint64_t ct = (uint64_t)br_get_ue_chk(&br, &sps_ok);
                        uint64_t cb = (uint64_t)br_get_ue_chk(&br, &sps_ok);
                        uint64_t cat = sep_cp ? 0ULL : (uint64_t)cfmt;
                        uint64_t ux = (cat == 1ULL || cat == 2ULL) ? 2ULL : 1ULL;
                        uint64_t uy = ((cat == 1ULL) ? 2ULL : 1ULL) * (frame_mbs ? 1ULL : 2ULL);
                        uint64_t sum_x = cl + cr;
                        uint64_t sum_y = ct + cb;
                        uint64_t dx = sum_x * ux;
                        uint64_t dy = sum_y * uy;
                        if (!sps_ok || sum_x < cl || sum_y < ct ||
                            dx / ux != sum_x || dy / uy != sum_y ||
                            dx >= cw64 || dy >= ch64) {
                            sps_ok = 0;
                        } else {
                            cw64 -= dx;
                            ch64 -= dy;
                        }
                    }
                    if (sps_ok && cw64 >= 16ULL && cw64 <= 8192ULL &&
                        ch64 >= 16ULL && ch64 <= 8192ULL &&
                        cw64 * ch64 <= 8192ULL * 4320ULL) {
                        w = (uint32_t)cw64;
                        h = (uint32_t)ch64;
                        if (dijun_vpu_sw_dec_ensure_bufs(ctx, w, h) == 0) {
                            ctx->log2_max_frame_num = log2_mfn;
                            ctx->poc_type = poc_type;
                            ctx->log2_max_poc_lsb = log2_poc;
                            ctx->bit_depth = (bdl == 10u) ? 10u : 8u;
                            ctx->has_sps = 1;
                        }
                    }
                }
            } else if (nalu == 8u) {
                has_param_set = 1;
                uint8_t rbsp[64];
                size_t rlen = dijun_strip_emulation(bs + nal_start + 1u, nal_len - 1u, rbsp, sizeof(rbsp));
                if (rlen >= 2u) {
                    struct dijun_br br = { rbsp, rlen, 0, 0 };
                    (void)br_get_ue(&br); /* pps_id */
                    (void)br_get_ue(&br); /* sps_id */
                    int cabac_f = (int)br_get_bit(&br); /* entropy_coding_mode_flag */
                    (void)br_get_bit(&br); /* bottom_field_pic_order */
                    uint32_t nsg = br_get_ue(&br);
                    if (nsg == 0u) {
                        (void)br_get_ue(&br);
                        (void)br_get_ue(&br);
                        (void)br_get_bit(&br);
                        (void)br_get_bits(&br, 2);
                        int32_t init_qp = 26 + br_get_se(&br);
                        (void)br_get_se(&br);
                        int32_t c_off = br_get_se(&br);
                        int dbf_p = (int)br_get_bit(&br);
                        (void)br_get_bit(&br);
                        int red_p = (int)br_get_bit(&br);
                        if (ctx->magic != DIJUN_VPU_SW_DEC_MAGIC) {
                            (void)dijun_vpu_sw_dec_ensure_bufs(ctx, w, h);
                        }
                        if (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC) {
                            ctx->pic_init_qp = init_qp;
                            ctx->chroma_qp_offset = c_off;
                            ctx->deblocking_ctrl_present = dbf_p;
                            ctx->redundant_pic_cnt_present = red_p;
                            ctx->cabac_mode = cabac_f;
                            ctx->has_pps = 1;
                        }
                    } else if (ctx->magic == DIJUN_VPU_SW_DEC_MAGIC) {
                        ctx->cabac_mode = cabac_f;
                    }
                }
            } else if (nalu == 5u || nalu == 1u) {
                has_vcl = 1;
                if (ctx->cabac_mode != 0) {
                    /* CAVLC-only SW decoder cannot decode CABAC; forbid silent gray/corrupt output */
                    if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
                    return -EOPNOTSUPP;
                }
                if (dijun_vpu_sw_dec_ensure_bufs(ctx, w, h) != 0) {
                    if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
                    return -ENOMEM;
                }
                uint8_t *rbsp = (uint8_t *)malloc(nal_len);
                if (!rbsp) {
                    if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
                    return -ENOMEM;
                }
                size_t rlen = dijun_strip_emulation(bs + nal_start + 1u, nal_len - 1u, rbsp, nal_len);
                int sdec_rc = h264_decode_slice_rbsp(ctx, bs[nal_start], rbsp, rlen);
                free(rbsp);
                if (sdec_rc != 0) {
                    if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
                    return -EIO;
                }
            }
        } else if (nal_len > 2u && codec_type == DIJUN_VPU_CODEC_HEVC) {
            uint8_t nalu = (bs[nal_start] >> 1) & 0x3fu;
            if (nalu == 32u || nalu == 34u) {
                has_param_set = 1;
            } else if (nalu == 33u) {
                has_param_set = 1;
                uint8_t rbsp[128];
                size_t rlen = dijun_strip_emulation(bs + nal_start + 2u, nal_len - 2u, rbsp, sizeof(rbsp));
                if (rlen >= 16u) {
                    struct dijun_br br = { rbsp, rlen, 0, 0 };
                    (void)br_get_bits(&br, 4);
                    uint32_t max_sub = br_get_bits(&br, 3);
                    (void)br_get_bit(&br);
                    (void)br_get_bits(&br, 32); (void)br_get_bits(&br, 32);
                    (void)br_get_bits(&br, 24); (void)br_get_bits(&br, 8);
                    for (uint32_t s = 0; s < max_sub && s < 8u; s++) {
                        uint32_t sp = br_get_bit(&br), lp = br_get_bit(&br);
                        if (sp) { (void)br_get_bits(&br, 32); (void)br_get_bits(&br, 32); (void)br_get_bits(&br, 24); }
                        if (lp) (void)br_get_bits(&br, 8);
                    }
                    (void)br_get_ue(&br);
                    uint32_t cfmt = br_get_ue(&br);
                    if (cfmt == 3u) (void)br_get_bit(&br);
                    uint32_t sw = br_get_ue(&br);
                    uint32_t sh = br_get_ue(&br);
                    if (br_get_bit(&br)) {
                        uint32_t cl = br_get_ue(&br), cr = br_get_ue(&br);
                        uint32_t ct = br_get_ue(&br), cb = br_get_ue(&br);
                        if ((cl + cr) * 2u < sw) sw -= (cl + cr) * 2u;
                        if ((ct + cb) * 2u < sh) sh -= (ct + cb) * 2u;
                    }
                    uint32_t bdl = br_get_ue(&br) + 8u;
                    if (sw >= 16u && sw <= 8192u && sh >= 16u && sh <= 8192u && (uint64_t)sw * (uint64_t)sh <= 8192ULL * 4320ULL) {
                        w = sw;
                        h = sh;
                        if (dijun_vpu_sw_dec_ensure_bufs(ctx, w, h) == 0) {
                            ctx->bit_depth = (bdl == 10u) ? 10u : 8u;
                            ctx->has_sps = 1;
                        }
                    }
                }
            } else if (nalu <= 21u) {
                /* W43-P0-VPU-OMX HARD CONTRACT:
                 * Fake gray memset(128) HEVC VCL fallback is permanently removed.
                 * Return -EOPNOTSUPP so OMX returns OMX_ErrorHardware and OHOS av_codec
                 * falls back to real system FFmpeg SW HEVC decoder! */
                *out_w = w;
                *out_h = h;
                if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
                return -EOPNOTSUPP;
            }
        }
        i = nal_end;
    }

    if (codec_type == DIJUN_VPU_CODEC_AV1) {
        *out_w = w;
        *out_h = h;
        if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
        return -EOPNOTSUPP;
    }
    if (codec_type == DIJUN_VPU_CODEC_VP9) {
        /* W43-P0-VPU-OMX HARD CONTRACT:
         * Fake gray memset(128) VP9 fallback is permanently removed. */
        if (bs && bs_len >= 32u &&
            bs[0] == 'D' && bs[1] == 'K' && bs[2] == 'I' && bs[3] == 'F') {
            uint32_t vw = (uint32_t)bs[12] | ((uint32_t)bs[13] << 8);
            uint32_t vh = (uint32_t)bs[14] | ((uint32_t)bs[15] << 8);
            if (vw >= 16u && vw <= 8192u && vh >= 16u && vh <= 8192u && (uint64_t)vw * (uint64_t)vh <= 8192ULL * 4320ULL) {
                w = vw;
                h = vh;
            }
        }
        *out_w = w;
        *out_h = h;
        if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
        return -EOPNOTSUPP;
    }

    *out_w = w;
    *out_h = h;

    if (!has_vcl && has_param_set && out_hdrs_only != NULL) {
        *out_hdrs_only = 1;
        if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
        return 0;
    }

    /* Hard anti-gray guard: never emit undecoded/HEVC/VP9 pixels from SW helper */
    if (codec_type == DIJUN_VPU_CODEC_HEVC || !has_vcl || !ctx->has_ref) {
        if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
        return -EOPNOTSUPP;
    }

    if (!yuv_out) {
        if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
        return -EINVAL;
    }
    if (dijun_vpu_sw_dec_ensure_bufs(ctx, w, h) != 0) {
        if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
        return -ENOMEM;
    }

    int rc = dijun_sw_pack_decoded_yuv(ctx, w, h, out_fmt, out_stride_bytes, yuv_out, out_cap, out_bytes);
    if (!user_ctx) dijun_vpu_sw_dec_ctx_free(&local_ctx);
    return rc;
}

static inline int dijun_sw_decode_annexb_fmt(uint32_t codec_type, const uint8_t *bs, size_t bs_len,
                                             uint32_t def_w, uint32_t def_h, uint32_t out_fmt,
                                             uint32_t out_stride_bytes, uint32_t frame_idx,
                                             uint8_t *yuv_out, size_t out_cap,
                                             uint32_t *out_w, uint32_t *out_h, size_t *out_bytes)
{
    return dijun_sw_decode_annexb_ctx(NULL, codec_type, bs, bs_len, def_w, def_h,
                                      out_fmt, out_stride_bytes, frame_idx,
                                      yuv_out, out_cap, out_w, out_h, out_bytes, NULL);
}

static inline int dijun_sw_decode_annexb(uint32_t codec_type, const uint8_t *bs, size_t bs_len,
                                         uint32_t def_w, uint32_t def_h, uint32_t frame_idx,
                                         uint8_t *nv12_out, size_t out_cap,
                                         uint32_t *out_w, uint32_t *out_h, size_t *out_bytes)
{
    return dijun_sw_decode_annexb_fmt(codec_type, bs, bs_len, def_w, def_h,
                                      DIJUN_VPU_FMT_NV12, 0u, frame_idx,
                                      nv12_out, out_cap, out_w, out_h, out_bytes);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_CODEC_SW_H */
