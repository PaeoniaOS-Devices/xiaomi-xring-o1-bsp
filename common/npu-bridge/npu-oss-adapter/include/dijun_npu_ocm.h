/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_ocm.h - P1-1 aligned XRING O1 OCM (4.25 MiB total / 252 KiB NPU
 * usable pool) zero-copy lease tracker and type-aware HDEV_DMA_BUFF_UNMAP
 * (0xC03C5801) collision guard.
 *
 * Verified against kernel commit 66d0252e (xring_ocm.c, xring_ocm_atf.c,
 * hpc_mem.c, hpc_rpmsg.c) and SPEC-04:
 *   - Physical OCM window: 0x440000 B (4.25 MiB); DPU reserves first 4.00 MiB.
 *   - NPU /dev/ocm-buf gen_pool usable window: 63 * 4 KiB = 252 KiB (0x3F000 B).
 *   - Real xring_ocm.c has NO OCM_FREE ioctl: unclaimed allocations (!ever_mapped)
 *     are reclaimed ONLY when the owning /dev/ocm-buf fd closes (ocm_release()).
 *     Each lease therefore owns an independent O_RDONLY|O_CLOEXEC /dev/ocm-buf fd.
 *   - OCM_ALLOC enforces PAGE_ALIGNED(size); fd==0 indicates swallowed error.
 *   - 64-bit monotonic alloc_gen + strict owner_id == caller_id defeat ABA and
 *     cross-caller hijacking.
 *   - HDEV_DMA_BUFF_UNMAP strictly populates info.type (0=DMA, 1=OCM).
 */
#ifndef DIJUN_NPU_OCM_H
#define DIJUN_NPU_OCM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_OCM_DEV_PATH              "/dev/ocm-buf"
#define DIJUN_OCM_TOTAL_BYTES           0x00440000u /* 4.25 MiB */
#define DIJUN_OCM_DPU_CARVEOUT_BYTES    0x00400000u /* 4.00 MiB */
#define DIJUN_OCM_USABLE_PAGE_BYTES     0x0003F000u /* 63 * 4 KiB = 252 KiB */
#define DIJUN_OCM_PAGE_SIZE             4096u
#define DIJUN_OCM_IDR_MIN               1
#define DIJUN_OCM_IDR_MAX_EXCL          16          /* IDs 1..15 */
#define DIJUN_OCM_MAX_LEASES            16u

#define DIJUN_OCM_BUF_TYPE_DMA          0u
#define DIJUN_OCM_BUF_TYPE_OCM          1u

#define DIJUN_OCM_IOCTL_ALLOC           0xC0084F01u
#define DIJUN_OCM_IOCTL_FREQ            0xC0044F02u
#define DIJUN_OCM_HPC_IOCTL_BUFF_MAP    0xC03C5800u
#define DIJUN_OCM_HPC_IOCTL_BUFF_UNMAP  0xC03C5801u

struct dijun_ocm_uapi_buf_info {
    int32_t  fd;
    uint32_t size;
};

struct dijun_ocm_uapi_mem_map_info {
    uint8_t  flag;
    uint8_t  flag4k;
    uint8_t  pad[2];
    int32_t  prot;
    int32_t  sid;
    int32_t  ssid;
    uint32_t da;
};

struct dijun_ocm_uapi_mem_info {
    int32_t  heap_status;
    int32_t  fd;
    uint32_t size;
    uint32_t type; /* 0 = DMA-BUF, 1 = OCM */
    int32_t  idr;
    struct dijun_ocm_uapi_mem_map_info mcu;
    struct dijun_ocm_uapi_mem_map_info vip;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_ocm_uapi_buf_info) == 8u, "ocm_buf_info == 8B");
_Static_assert(sizeof(struct dijun_ocm_uapi_mem_map_info) == 20u, "mem_map_info == 20B");
_Static_assert(sizeof(struct dijun_ocm_uapi_mem_info) == 60u, "mem_info == 60B");
_Static_assert(offsetof(struct dijun_ocm_uapi_mem_info, type) == 0x0Cu, "mem_info.type == 0x0C");
#endif

/* Injectable low-level OS callbacks for POSIX hardware or host fault injection. */
struct dijun_npu_ocm_sys_ops {
    void *ctx;
    int (*open_fn)(void *ctx, const char *path, int flags);
    int (*close_fn)(void *ctx, int fd);
    int (*ioctl_fn)(void *ctx, int fd, uint32_t req, void *arg);
    int (*attr_set_fn)(void *ctx, int32_t ocm_fd, uint32_t size);
    int (*attr_clr_fn)(void *ctx, int32_t ocm_fd, uint32_t size);
};

/* Opaque lease handle returned to borrowers (validated via alloc_gen + owner_id). */
struct dijun_npu_ocm_lease {
    uint32_t slot_id;    /* 1-based */
    int32_t  ocm_idr;    /* kernel idr 1..15 */
    uint32_t size;       /* PAGE_ALIGNED byte size */
    uint32_t buf_type;   /* always DIJUN_OCM_BUF_TYPE_OCM (1) */
    uint64_t alloc_gen;  /* 64-bit monotonic generation (ABA guard) */
    uint64_t owner_id;   /* caller process/context identity */
    uint32_t vip_da;     /* optional NPU-domain VIP IOVA (0 if unmapped) */
};

struct dijun_npu_ocm_stats {
    uint32_t total_bytes;
    uint32_t dpu_carveout_bytes;
    uint32_t usable_bytes;
    uint32_t used_bytes;
    uint32_t active_leases;
    uint32_t quarantined_leases;
    int32_t  total_ref_count;
    uint32_t power_vote_count;
    uint32_t open_ocm_fds;
    bool     dev_fd_open;
    uint64_t next_alloc_gen;
    uint64_t alloc_calls;
    uint64_t borrow_calls;
    uint64_t return_calls;
    uint64_t attr_set_calls;
    uint64_t attr_clr_calls;
    uint64_t aba_rejects;
    uint64_t unaligned_rejects;
    uint64_t collision_rejects;
    uint64_t type_mismatch_rejects;
    uint64_t ref_overflow_rejects;
    uint64_t unmap_fail_quarantines;
};

struct dijun_npu_ocm_pool;

/* Populate a type-aware HDEV_DMA_BUFF_UNMAP (0xC03C5801) payload safely. */
int dijun_npu_hpc_fill_unmap_info(uint32_t buf_type,
                                  int32_t fd,
                                  uint32_t size,
                                  int32_t heap_idr,
                                  struct dijun_ocm_uapi_mem_info *out_info);

/* Lifecycle (dev_path NULL -> "/dev/ocm-buf", ops NULL -> default POSIX). */
int dijun_npu_ocm_pool_create(const char *dev_path,
                              const struct dijun_npu_ocm_sys_ops *ops,
                              struct dijun_npu_ocm_pool **out_pool);
void dijun_npu_ocm_pool_destroy(struct dijun_npu_ocm_pool *pool);

/* Track an external DMA-BUF (type=0) (fd, size) pair to detect cross-type collisions. */
int dijun_npu_ocm_register_dma_ref(struct dijun_npu_ocm_pool *pool,
                                   int32_t dma_fd,
                                   uint32_t size);
int dijun_npu_ocm_unregister_dma_ref(struct dijun_npu_ocm_pool *pool,
                                     int32_t dma_fd,
                                     uint32_t size);

/* Allocate a PAGE_ALIGNED OCM zero-copy lease backed by its own O_RDONLY|O_CLOEXEC
 * /dev/ocm-buf fd. If rpmsg_fd >= 0 and heap_idr > 0, executes HDEV_DMA_BUFF_MAP
 * with type=1. On any failure after OCM_ALLOC, closes that lease's ocm_fd so
 * kernel ocm_release() immediately frees the IDR and gen_pool pages. */
int dijun_npu_ocm_alloc(struct dijun_npu_ocm_pool *pool,
                        uint32_t size,
                        uint64_t owner_id,
                        int32_t rpmsg_fd,
                        int32_t heap_idr,
                        int32_t iommu_prot,
                        struct dijun_npu_ocm_lease *out_lease);

/* Acquire an additional reference. Strictly enforces sl->owner_id == caller_id
 * (guards against forged caller_id, INT_MAX overflow, and ABA via alloc_gen). */
int dijun_npu_ocm_borrow(struct dijun_npu_ocm_pool *pool,
                         const struct dijun_npu_ocm_lease *lease,
                         uint64_t caller_id);

/* Release one reference. Strictly enforces sl->owner_id == caller_id.
 * If sl->hpc_mapped == true and rpmsg_fd < 0 on final put, fails closed with
 * -EINVAL without clearing the slot or closing ocm_fd. */
int dijun_npu_ocm_return(struct dijun_npu_ocm_pool *pool,
                         const struct dijun_npu_ocm_lease *lease,
                         uint64_t caller_id,
                         int32_t rpmsg_fd);

/* Force-reclaim any unclaimed (!ever_mapped) leases owned by owner_id (closes ocm_fd). */
int dijun_npu_ocm_reclaim_unclaimed_owner(struct dijun_npu_ocm_pool *pool,
                                          uint64_t owner_id);

/* Verify idle zero state (active_leases == 0, used_bytes == 0, power_vote == 0,
 * open_ocm_fds == 0). */
int dijun_npu_ocm_release_idle(struct dijun_npu_ocm_pool *pool,
                               bool *out_idle_clean);

/* Thread-safe telemetry snapshot. */
int dijun_npu_ocm_get_stats(struct dijun_npu_ocm_pool *pool,
                            struct dijun_npu_ocm_stats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NPU_OCM_H */
