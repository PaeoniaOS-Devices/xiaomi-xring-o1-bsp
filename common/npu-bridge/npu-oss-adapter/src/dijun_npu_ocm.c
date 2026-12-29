/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_ocm.c - P1-1 aligned XRING O1 OCM (4.25 MiB / 252 KiB usable)
 * zero-copy lease pool with per-lease /dev/ocm-buf fd ownership and
 * type-aware HDEV_DMA_BUFF_UNMAP collision guard.
 */
#define _GNU_SOURCE
#include "dijun_npu_ocm.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define DIJUN_OCM_MAX_DMA_REFS 64u

struct ocm_lease_slot {
    bool     in_use;
    bool     ever_mapped;
    bool     npu_attr_set;
    bool     hpc_mapped;
    bool     quarantined;
    int32_t  ocm_fd;   /* Per-lease /dev/ocm-buf fd (closed on final put / error). */
    int32_t  ocm_idr;
    uint32_t size;
    int32_t  ref_count;
    uint64_t alloc_gen;
    uint64_t owner_id;
    int32_t  heap_idr;
    uint32_t vip_da;
};

struct dma_ref_entry {
    bool     in_use;
    int32_t  fd;
    uint32_t size;
};

struct dijun_npu_ocm_pool {
    pthread_mutex_t              lock;
    char                         dev_path[256];
    struct dijun_npu_ocm_sys_ops ops;
    uint32_t                     used_bytes;
    uint32_t                     power_vote_count;
    uint32_t                     open_ocm_fds;
    uint64_t                     next_alloc_gen;
    uint64_t                     alloc_calls;
    uint64_t                     borrow_calls;
    uint64_t                     return_calls;
    uint64_t                     attr_set_calls;
    uint64_t                     attr_clr_calls;
    uint64_t                     aba_rejects;
    uint64_t                     unaligned_rejects;
    uint64_t                     collision_rejects;
    uint64_t                     type_mismatch_rejects;
    uint64_t                     ref_overflow_rejects;
    uint64_t                     unmap_fail_quarantines;
    struct ocm_lease_slot        slots[DIJUN_OCM_MAX_LEASES];
    struct dma_ref_entry         dma_refs[DIJUN_OCM_MAX_DMA_REFS];
};

static int posix_ocm_open(void *ctx, const char *path, int flags)
{
    int fd;
    (void)ctx;
    fd = open(path, flags);
    return (fd >= 0) ? fd : -errno;
}

static int posix_ocm_close(void *ctx, int fd)
{
    (void)ctx;
    if (fd < 0) return 0;
    return (close(fd) == 0) ? 0 : -errno;
}

static int posix_ocm_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    (void)ctx;
    if (fd < 0) return -EBADF;
    return (ioctl(fd, (unsigned long)req, arg) == 0) ? 0 : -errno;
}

static int validate_ocm_dev_path(const char *path)
{
    size_t len;
    if (!path || path[0] == '\0') return -EINVAL;
    len = strlen(path);
    if (len >= 256u) return -ENAMETOOLONG;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) return -EINVAL;
        if (c == '/' && i + 1u < len && path[i + 1u] == '/') return -EINVAL;
        if (c == '.' && i + 1u < len && path[i + 1u] == '.') {
            bool ps = (i == 0u || path[i - 1u] == '/');
            bool ns = (i + 2u == len || path[i + 2u] == '/');
            if (ps && ns) return -EPERM;
        }
    }
    return 0;
}

static void close_lease_fd_locked(struct dijun_npu_ocm_pool *pool, struct ocm_lease_slot *sl)
{
    if (sl->ocm_fd >= 0) {
        if (pool->ops.close_fn) {
            (void)pool->ops.close_fn(pool->ops.ctx, sl->ocm_fd);
        }
        sl->ocm_fd = -1;
        if (pool->open_ocm_fds > 0u) {
            pool->open_ocm_fds--;
        }
    }
}

int dijun_npu_hpc_fill_unmap_info(uint32_t buf_type,
                                  int32_t fd,
                                  uint32_t size,
                                  int32_t heap_idr,
                                  struct dijun_ocm_uapi_mem_info *out_info)
{
    if (!out_info || fd < 0 || size == 0u) {
        return -EINVAL;
    }
    if (buf_type != DIJUN_OCM_BUF_TYPE_DMA && buf_type != DIJUN_OCM_BUF_TYPE_OCM) {
        return -EINVAL;
    }
    if (buf_type == DIJUN_OCM_BUF_TYPE_OCM) {
        if ((size & (DIJUN_OCM_PAGE_SIZE - 1u)) != 0u) {
            return -EINVAL;
        }
        if (fd < DIJUN_OCM_IDR_MIN || fd >= DIJUN_OCM_IDR_MAX_EXCL) {
            return -EINVAL;
        }
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->fd = fd;
    out_info->size = size;
    out_info->type = buf_type;
    out_info->idr = heap_idr;
    return 0;
}

static bool has_dma_collision_locked(const struct dijun_npu_ocm_pool *pool,
                                     int32_t fd,
                                     uint32_t size)
{
    for (size_t i = 0u; i < DIJUN_OCM_MAX_DMA_REFS; i++) {
        if (pool->dma_refs[i].in_use &&
            pool->dma_refs[i].fd == fd &&
            pool->dma_refs[i].size == size) {
            return true;
        }
    }
    return false;
}

static bool has_ocm_collision_locked(const struct dijun_npu_ocm_pool *pool,
                                     int32_t idr,
                                     uint32_t size,
                                     bool check_size)
{
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        if (pool->slots[i].in_use && pool->slots[i].ocm_idr == idr) {
            if (!check_size || pool->slots[i].size == size) {
                return true;
            }
        }
    }
    return false;
}

static uint32_t count_live_leases_locked(const struct dijun_npu_ocm_pool *pool)
{
    uint32_t n = 0u;
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        if (pool->slots[i].in_use) n++;
    }
    return n;
}

int dijun_npu_ocm_pool_create(const char *dev_path,
                              const struct dijun_npu_ocm_sys_ops *ops,
                              struct dijun_npu_ocm_pool **out_pool)
{
    struct dijun_npu_ocm_pool *pool;
    const char *dp = (dev_path && dev_path[0]) ? dev_path : DIJUN_OCM_DEV_PATH;
    int rc;

    if (!out_pool) return -EINVAL;
    *out_pool = NULL;

    rc = validate_ocm_dev_path(dp);
    if (rc != 0) return rc;

    pool = (struct dijun_npu_ocm_pool *)calloc(1u, sizeof(*pool));
    if (!pool) return -ENOMEM;

    rc = pthread_mutex_init(&pool->lock, NULL);
    if (rc != 0) {
        free(pool);
        return -rc;
    }
    memcpy(pool->dev_path, dp, strlen(dp) + 1u);
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        pool->slots[i].ocm_fd = -1;
    }
    pool->next_alloc_gen = 1u;
    if (ops) {
        pool->ops = *ops;
    } else {
        pool->ops.open_fn = posix_ocm_open;
        pool->ops.close_fn = posix_ocm_close;
        pool->ops.ioctl_fn = posix_ocm_ioctl;
    }

    *out_pool = pool;
    return 0;
}

void dijun_npu_ocm_pool_destroy(struct dijun_npu_ocm_pool *pool)
{
    if (!pool) return;
    pthread_mutex_lock(&pool->lock);
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        struct ocm_lease_slot *sl = &pool->slots[i];
        if (!sl->in_use) {
            if (sl->ocm_fd >= 0) close_lease_fd_locked(pool, sl);
            continue;
        }
        if (sl->npu_attr_set && pool->ops.attr_clr_fn) {
            (void)pool->ops.attr_clr_fn(pool->ops.ctx, sl->ocm_idr, sl->size);
            sl->npu_attr_set = false;
            pool->attr_clr_calls++;
        }
        close_lease_fd_locked(pool, sl);
        if (pool->used_bytes >= sl->size) {
            pool->used_bytes -= sl->size;
        } else {
            pool->used_bytes = 0u;
        }
        if (pool->power_vote_count > 0u) {
            pool->power_vote_count--;
        }
        memset(sl, 0, sizeof(*sl));
        sl->ocm_fd = -1;
    }
    pool->power_vote_count = 0u;
    pool->used_bytes = 0u;
    pool->open_ocm_fds = 0u;
    pthread_mutex_unlock(&pool->lock);
    pthread_mutex_destroy(&pool->lock);
    free(pool);
}

int dijun_npu_ocm_register_dma_ref(struct dijun_npu_ocm_pool *pool,
                                   int32_t dma_fd,
                                   uint32_t size)
{
    int free_idx = -1;
    if (!pool || dma_fd < 0 || size == 0u) return -EINVAL;

    pthread_mutex_lock(&pool->lock);
    if (has_ocm_collision_locked(pool, dma_fd, size, true)) {
        pool->collision_rejects++;
        pthread_mutex_unlock(&pool->lock);
        return -EEXIST;
    }
    for (size_t i = 0u; i < DIJUN_OCM_MAX_DMA_REFS; i++) {
        if (pool->dma_refs[i].in_use) {
            if (pool->dma_refs[i].fd == dma_fd && pool->dma_refs[i].size == size) {
                pthread_mutex_unlock(&pool->lock);
                return -EEXIST;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) {
        pthread_mutex_unlock(&pool->lock);
        return -ENOSPC;
    }
    pool->dma_refs[free_idx].in_use = true;
    pool->dma_refs[free_idx].fd = dma_fd;
    pool->dma_refs[free_idx].size = size;
    pthread_mutex_unlock(&pool->lock);
    return 0;
}

int dijun_npu_ocm_unregister_dma_ref(struct dijun_npu_ocm_pool *pool,
                                     int32_t dma_fd,
                                     uint32_t size)
{
    if (!pool || dma_fd < 0 || size == 0u) return -EINVAL;

    pthread_mutex_lock(&pool->lock);
    for (size_t i = 0u; i < DIJUN_OCM_MAX_DMA_REFS; i++) {
        if (pool->dma_refs[i].in_use &&
            pool->dma_refs[i].fd == dma_fd &&
            pool->dma_refs[i].size == size) {
            pool->dma_refs[i].in_use = false;
            pool->dma_refs[i].fd = -1;
            pool->dma_refs[i].size = 0u;
            pthread_mutex_unlock(&pool->lock);
            return 0;
        }
    }
    if (has_ocm_collision_locked(pool, dma_fd, size, true)) {
        pool->type_mismatch_rejects++;
    }
    pthread_mutex_unlock(&pool->lock);
    return -ENOENT;
}

int dijun_npu_ocm_alloc(struct dijun_npu_ocm_pool *pool,
                        uint32_t size,
                        uint64_t owner_id,
                        int32_t rpmsg_fd,
                        int32_t heap_idr,
                        int32_t iommu_prot,
                        struct dijun_npu_ocm_lease *out_lease)
{
    struct dijun_ocm_uapi_buf_info oi;
    struct dijun_ocm_uapi_mem_info mi;
    int free_idx = -1;
    int lease_fd = -1;
    bool attr_set_here = false;
    int rc;

    if (!pool || !out_lease) return -EINVAL;
    memset(out_lease, 0, sizeof(*out_lease));

    if (size == 0u || (size & (DIJUN_OCM_PAGE_SIZE - 1u)) != 0u) {
        pthread_mutex_lock(&pool->lock);
        pool->unaligned_rejects++;
        pthread_mutex_unlock(&pool->lock);
        return -EINVAL;
    }
    if (size > DIJUN_OCM_USABLE_PAGE_BYTES) {
        return -ENOMEM;
    }
    if (!pool->ops.open_fn || !pool->ops.ioctl_fn || !pool->ops.close_fn) {
        return -ENOSYS;
    }

    pthread_mutex_lock(&pool->lock);
    if (pool->used_bytes > DIJUN_OCM_USABLE_PAGE_BYTES - size) {
        pthread_mutex_unlock(&pool->lock);
        return -ENOMEM;
    }
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        if (!pool->slots[i].in_use) {
            free_idx = (int)i;
            break;
        }
    }
    if (free_idx < 0) {
        pthread_mutex_unlock(&pool->lock);
        return -ENOSPC;
    }

    /*
     * P0-5: Open an independent O_RDONLY|O_CLOEXEC /dev/ocm-buf fd per lease so
     * close(lease_fd) triggers kernel ocm_release() to reclaim ONLY this exact
     * unclaimed allocation (real xring_ocm.c has no OCM_FREE ioctl).
     * Strictly O_RDONLY to align with OS4 ueventd 0444 /dev/ocm-buf DAC.
     */
    lease_fd = pool->ops.open_fn(pool->ops.ctx, pool->dev_path, O_RDONLY | O_CLOEXEC);
    if (lease_fd < 0) {
        pthread_mutex_unlock(&pool->lock);
        return lease_fd;
    }
    pool->open_ocm_fds++;

    memset(&oi, 0, sizeof(oi));
    oi.size = size;
    rc = pool->ops.ioctl_fn(pool->ops.ctx, lease_fd, DIJUN_OCM_IOCTL_ALLOC, &oi);
    if (rc < 0) {
        (void)pool->ops.close_fn(pool->ops.ctx, lease_fd);
        if (pool->open_ocm_fds > 0u) pool->open_ocm_fds--;
        pthread_mutex_unlock(&pool->lock);
        return rc;
    }
    /* Stock xring_ocm.c swallowed alloc error returning 0 with fd==0. */
    if (oi.fd == 0) {
        (void)pool->ops.close_fn(pool->ops.ctx, lease_fd);
        if (pool->open_ocm_fds > 0u) pool->open_ocm_fds--;
        pthread_mutex_unlock(&pool->lock);
        return -ENOMEM;
    }
    if (oi.fd < DIJUN_OCM_IDR_MIN || oi.fd >= DIJUN_OCM_IDR_MAX_EXCL) {
        (void)pool->ops.close_fn(pool->ops.ctx, lease_fd);
        if (pool->open_ocm_fds > 0u) pool->open_ocm_fds--;
        pthread_mutex_unlock(&pool->lock);
        return -EBADMSG;
    }
    if (has_ocm_collision_locked(pool, oi.fd, size, false) ||
        has_dma_collision_locked(pool, oi.fd, size)) {
        pool->collision_rejects++;
        (void)pool->ops.close_fn(pool->ops.ctx, lease_fd);
        if (pool->open_ocm_fds > 0u) pool->open_ocm_fds--;
        pthread_mutex_unlock(&pool->lock);
        return -EEXIST;
    }

    if (pool->ops.attr_set_fn) {
        rc = pool->ops.attr_set_fn(pool->ops.ctx, oi.fd, size);
        if (rc != 0) {
            (void)pool->ops.close_fn(pool->ops.ctx, lease_fd);
            if (pool->open_ocm_fds > 0u) pool->open_ocm_fds--;
            pthread_mutex_unlock(&pool->lock);
            return rc;
        }
        attr_set_here = true;
        pool->attr_set_calls++;
    }

    memset(&mi, 0, sizeof(mi));
    if (rpmsg_fd >= 0 && heap_idr > 0) {
        mi.fd = oi.fd;
        mi.size = size;
        mi.type = DIJUN_OCM_BUF_TYPE_OCM;
        mi.idr = heap_idr;
        mi.vip.flag = 1u;
        mi.vip.prot = iommu_prot;
        rc = pool->ops.ioctl_fn(pool->ops.ctx, rpmsg_fd, DIJUN_OCM_HPC_IOCTL_BUFF_MAP, &mi);
        if (rc < 0) {
            if (attr_set_here && pool->ops.attr_clr_fn) {
                (void)pool->ops.attr_clr_fn(pool->ops.ctx, oi.fd, size);
                pool->attr_clr_calls++;
            }
            (void)pool->ops.close_fn(pool->ops.ctx, lease_fd);
            if (pool->open_ocm_fds > 0u) pool->open_ocm_fds--;
            pthread_mutex_unlock(&pool->lock);
            return rc;
        }
    }

    {
        struct ocm_lease_slot *sl = &pool->slots[free_idx];
        uint64_t gen = pool->next_alloc_gen++;
        if (pool->next_alloc_gen == 0u) pool->next_alloc_gen = 1u;
        memset(sl, 0, sizeof(*sl));
        sl->in_use = true;
        sl->ever_mapped = (rpmsg_fd >= 0 && heap_idr > 0);
        sl->npu_attr_set = attr_set_here;
        sl->hpc_mapped = (rpmsg_fd >= 0 && heap_idr > 0);
        sl->ocm_fd = lease_fd;
        sl->ocm_idr = oi.fd;
        sl->size = size;
        sl->ref_count = 1;
        sl->alloc_gen = gen;
        sl->owner_id = owner_id;
        sl->heap_idr = heap_idr;
        sl->vip_da = mi.vip.da;
        pool->used_bytes += size;
        pool->power_vote_count++;
        pool->alloc_calls++;

        out_lease->slot_id = (uint32_t)(free_idx + 1);
        out_lease->ocm_idr = oi.fd;
        out_lease->size = size;
        out_lease->buf_type = DIJUN_OCM_BUF_TYPE_OCM;
        out_lease->alloc_gen = gen;
        out_lease->owner_id = owner_id;
        out_lease->vip_da = mi.vip.da;
    }

    pthread_mutex_unlock(&pool->lock);
    return 0;
}

static struct ocm_lease_slot *lookup_lease_locked(struct dijun_npu_ocm_pool *pool,
                                                  const struct dijun_npu_ocm_lease *lease)
{
    struct ocm_lease_slot *sl;
    if (!lease || lease->slot_id == 0u || lease->slot_id > DIJUN_OCM_MAX_LEASES) {
        return NULL;
    }
    if (lease->buf_type != DIJUN_OCM_BUF_TYPE_OCM) {
        pool->type_mismatch_rejects++;
        return NULL;
    }
    sl = &pool->slots[lease->slot_id - 1u];
    if (!sl->in_use ||
        sl->ocm_idr != lease->ocm_idr ||
        sl->size != lease->size ||
        sl->alloc_gen != lease->alloc_gen) {
        pool->aba_rejects++;
        return NULL;
    }
    return sl;
}

int dijun_npu_ocm_borrow(struct dijun_npu_ocm_pool *pool,
                         const struct dijun_npu_ocm_lease *lease,
                         uint64_t caller_id)
{
    struct ocm_lease_slot *sl;
    if (!pool || !lease) return -EINVAL;

    pthread_mutex_lock(&pool->lock);
    sl = lookup_lease_locked(pool, lease);
    if (!sl) {
        pthread_mutex_unlock(&pool->lock);
        return -ENOENT;
    }
    /* P1-1: Strict owner_id == caller_id verification (no lease->owner_id bypass). */
    if (sl->owner_id != caller_id) {
        pool->aba_rejects++;
        pthread_mutex_unlock(&pool->lock);
        return -EPERM;
    }
    if (sl->quarantined) {
        pthread_mutex_unlock(&pool->lock);
        return -EIO;
    }
    if (sl->ref_count >= INT_MAX) {
        pool->ref_overflow_rejects++;
        pthread_mutex_unlock(&pool->lock);
        return -EOVERFLOW;
    }
    sl->ref_count++;
    pool->borrow_calls++;
    pthread_mutex_unlock(&pool->lock);
    return 0;
}

int dijun_npu_ocm_return(struct dijun_npu_ocm_pool *pool,
                         const struct dijun_npu_ocm_lease *lease,
                         uint64_t caller_id,
                         int32_t rpmsg_fd)
{
    struct ocm_lease_slot *sl;
    if (!pool || !lease) return -EINVAL;

    pthread_mutex_lock(&pool->lock);
    sl = lookup_lease_locked(pool, lease);
    if (!sl) {
        pthread_mutex_unlock(&pool->lock);
        return -ENOENT;
    }
    /* P1-1: Strict owner_id == caller_id verification (no lease->owner_id bypass). */
    if (sl->owner_id != caller_id) {
        pool->aba_rejects++;
        pthread_mutex_unlock(&pool->lock);
        return -EPERM;
    }
    if (sl->ref_count <= 0) {
        pthread_mutex_unlock(&pool->lock);
        return -EINVAL;
    }
    if (sl->ref_count > 1) {
        sl->ref_count--;
        pool->return_calls++;
        pthread_mutex_unlock(&pool->lock);
        return 0;
    }

    /* P0-6: Refuse to release a mapped OCM lease without a valid rpmsg_fd for UNMAP. */
    if (sl->hpc_mapped) {
        struct dijun_ocm_uapi_mem_info umi;
        int urc;
        if (rpmsg_fd < 0) {
            pthread_mutex_unlock(&pool->lock);
            return -EINVAL;
        }
        urc = dijun_npu_hpc_fill_unmap_info(DIJUN_OCM_BUF_TYPE_OCM,
                                            sl->ocm_idr, sl->size, sl->heap_idr, &umi);
        if (urc == 0) {
            urc = pool->ops.ioctl_fn(pool->ops.ctx, rpmsg_fd, DIJUN_OCM_HPC_IOCTL_BUFF_UNMAP, &umi);
        }
        if (urc != 0) {
            /* Quarantine slot & retain ocm_fd so live kernel mapping is never dropped. */
            sl->quarantined = true;
            pool->unmap_fail_quarantines++;
            pthread_mutex_unlock(&pool->lock);
            return urc;
        }
        sl->hpc_mapped = false;
    }

    sl->ref_count = 0;
    if (sl->npu_attr_set && pool->ops.attr_clr_fn) {
        (void)pool->ops.attr_clr_fn(pool->ops.ctx, sl->ocm_idr, sl->size);
        sl->npu_attr_set = false;
        pool->attr_clr_calls++;
    }
    /* Close this lease's independent /dev/ocm-buf fd to trigger kernel ocm_release(). */
    close_lease_fd_locked(pool, sl);

    if (pool->used_bytes >= sl->size) {
        pool->used_bytes -= sl->size;
    } else {
        pool->used_bytes = 0u;
    }
    if (pool->power_vote_count > 0u) {
        pool->power_vote_count--;
    }
    memset(sl, 0, sizeof(*sl));
    sl->ocm_fd = -1;
    pool->return_calls++;

    pthread_mutex_unlock(&pool->lock);
    return 0;
}

int dijun_npu_ocm_reclaim_unclaimed_owner(struct dijun_npu_ocm_pool *pool,
                                          uint64_t owner_id)
{
    int reclaimed = 0;
    if (!pool) return -EINVAL;

    pthread_mutex_lock(&pool->lock);
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        struct ocm_lease_slot *sl = &pool->slots[i];
        if (!sl->in_use || sl->ever_mapped || sl->hpc_mapped || sl->quarantined ||
            sl->owner_id != owner_id || sl->ref_count != 1) {
            continue;
        }
        if (sl->npu_attr_set && pool->ops.attr_clr_fn) {
            (void)pool->ops.attr_clr_fn(pool->ops.ctx, sl->ocm_idr, sl->size);
            sl->npu_attr_set = false;
            pool->attr_clr_calls++;
        }
        close_lease_fd_locked(pool, sl);
        if (pool->used_bytes >= sl->size) {
            pool->used_bytes -= sl->size;
        } else {
            pool->used_bytes = 0u;
        }
        if (pool->power_vote_count > 0u) {
            pool->power_vote_count--;
        }
        memset(sl, 0, sizeof(*sl));
        sl->ocm_fd = -1;
        reclaimed++;
    }
    pthread_mutex_unlock(&pool->lock);
    return reclaimed;
}

int dijun_npu_ocm_release_idle(struct dijun_npu_ocm_pool *pool,
                               bool *out_idle_clean)
{
    bool clean;
    if (!pool) return -EINVAL;

    pthread_mutex_lock(&pool->lock);
    clean = (count_live_leases_locked(pool) == 0u &&
             pool->used_bytes == 0u &&
             pool->power_vote_count == 0u &&
             pool->open_ocm_fds == 0u);
    pthread_mutex_unlock(&pool->lock);
    if (out_idle_clean) *out_idle_clean = clean;
    return 0;
}

int dijun_npu_ocm_get_stats(struct dijun_npu_ocm_pool *pool,
                            struct dijun_npu_ocm_stats *out_stats)
{
    struct dijun_npu_ocm_stats st;
    if (!pool || !out_stats) return -EINVAL;

    memset(&st, 0, sizeof(st));
    st.total_bytes = DIJUN_OCM_TOTAL_BYTES;
    st.dpu_carveout_bytes = DIJUN_OCM_DPU_CARVEOUT_BYTES;
    st.usable_bytes = DIJUN_OCM_USABLE_PAGE_BYTES;

    pthread_mutex_lock(&pool->lock);
    st.used_bytes = pool->used_bytes;
    st.power_vote_count = pool->power_vote_count;
    st.open_ocm_fds = pool->open_ocm_fds;
    st.dev_fd_open = (pool->open_ocm_fds > 0u);
    st.next_alloc_gen = pool->next_alloc_gen;
    st.alloc_calls = pool->alloc_calls;
    st.borrow_calls = pool->borrow_calls;
    st.return_calls = pool->return_calls;
    st.attr_set_calls = pool->attr_set_calls;
    st.attr_clr_calls = pool->attr_clr_calls;
    st.aba_rejects = pool->aba_rejects;
    st.unaligned_rejects = pool->unaligned_rejects;
    st.collision_rejects = pool->collision_rejects;
    st.type_mismatch_rejects = pool->type_mismatch_rejects;
    st.ref_overflow_rejects = pool->ref_overflow_rejects;
    st.unmap_fail_quarantines = pool->unmap_fail_quarantines;
    for (size_t i = 0u; i < DIJUN_OCM_MAX_LEASES; i++) {
        if (pool->slots[i].in_use) {
            st.active_leases++;
            if (pool->slots[i].quarantined) st.quarantined_leases++;
            if (pool->slots[i].ref_count > 0 &&
                st.total_ref_count <= INT_MAX - pool->slots[i].ref_count) {
                st.total_ref_count += pool->slots[i].ref_count;
            }
        }
    }
    pthread_mutex_unlock(&pool->lock);
    *out_stats = st;
    return 0;
}
