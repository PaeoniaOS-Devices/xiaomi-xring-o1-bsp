/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_mem.c - Per-Session Private memmap_fd (MEMMAP_IOVA) & 34-Slot
 *                      External OH_NativeBuffer DMA-BUF Zero-Copy Pool
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Mitigates xring_vpu_memmap/memmap.c:164-179 kernel race & fd-key cache hazard:
 *   1. Every session opens its own dedicated `sess->memmap_fd`.
 *   2. Every MEMMAP_IOVA / MEMUNMAP_IOVA ioctl is strictly serialized under leaf
 *      lock `sess->buf_mu` (never calling VPU APIs while holding `sess->buf_mu`).
 *   3. `MEMUNMAP_IOVA` is ALWAYS executed BEFORE `close(local_fd)`.
 *   4. On RESOLUTION_CHANGED / UNREG_OUT_POOL, Step 3 (`InputQueueReset` via
 *      VCDecSetInfo + VCDecGetBufferInfo) is strictly completed BEFORE Step 4
 *      (`MEMUNMAP_IOVA` + `close(local_fd)`).
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <sys/stat.h>

int dijun_vpu_hw_mem_open_session(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return -EINVAL;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        sess->ext_out_pool[i].state = EXT_BUF_FREE;
        sess->ext_out_pool[i].local_fd = -1;
    }
    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        sess->enc_iova_cache[i].valid = 0;
        sess->enc_iova_cache[i].dup_fd = -1;
    }
    for (uint32_t i = 0u; i < DIJUN_VPU_FD_MMAP_CACHE_CAP; i++) {
        sess->fd_mmap_cache[i].valid = 0;
        sess->fd_mmap_cache[i].map_ptr = NULL;
    }
    sess->memmap_fd = sess->ctx->sys_ops.open_fn("/dev/xring_vpu_memmap", O_RDWR | O_CLOEXEC);
    return 0;
}

int dijun_vpu_hw_mem_map_iova(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                              int flag, size_t size, uint64_t *out_iova)
{
    (void)size;
    if (!sess || !sess->ctx || dmabuf_fd < 0 || !out_iova) return -EINVAL;
    *out_iova = 0u;

    int rc = -EOPNOTSUPP;
    pthread_mutex_lock(&sess->buf_mu);
    if (sess->memmap_fd >= 0) {
        rc = dijun_vpu_memmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                            dmabuf_fd, flag, out_iova);
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return (rc == 0 && *out_iova != 0u) ? 0 : -EOPNOTSUPP;
}

void dijun_vpu_hw_mem_unmap_iova(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                                 int flag, uint64_t iova)
{
    if (!sess || !sess->ctx || dmabuf_fd < 0 || iova == 0u) return;
    pthread_mutex_lock(&sess->buf_mu);
    if (sess->memmap_fd >= 0) {
        (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                               dmabuf_fd, flag, iova);
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

static void unmap_and_close_slot_locked(struct dijun_vpu_hw_session *sess,
                                        struct dijun_ext_out_slot *slot)
{
    if (!slot || slot->state == EXT_BUF_FREE) return;
    if (slot->dmta_map) {
        munmap(slot->dmta_map, 4096u);
        slot->dmta_map = NULL;
    }
    if (slot->local_fd >= 0 && slot->iova != 0u && sess->memmap_fd >= 0) {
        (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                               slot->local_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                               slot->iova);
    }
    if (slot->local_fd >= 0) {
        close(slot->local_fd);
    }
    memset(slot, 0, sizeof(*slot));
    slot->local_fd = -1;
    slot->state = EXT_BUF_FREE;
}

static void reset_slot_dwl_desc_locked(struct dijun_ext_out_slot *sl)
{
    if (!sl) return;
    memset(&sl->dwl_desc, 0, sizeof(sl->dwl_desc));
    sl->dwl_desc.virtual_address = NULL;
    sl->dwl_desc.bus_address = sl->iova;
    sl->dwl_desc.size = sl->size;
    sl->dwl_desc.logical_size = sl->size;
    sl->dwl_desc.mem_type = DIJUN_DWL_MEM_TYPE_DPB;
    sl->dwl_desc.dma_buf_fd = sl->local_fd;
}

static void flush_fd_mmap_cache_locked(struct dijun_vpu_hw_session *sess)
{
    for (uint32_t i = 0u; i < DIJUN_VPU_FD_MMAP_CACHE_CAP; i++) {
        struct dijun_fd_mmap_cache_slot *cs = &sess->fd_mmap_cache[i];
        if (!cs->valid) continue;
        if (cs->map_ptr && cs->map_sz > 0u) {
            munmap(cs->map_ptr, cs->map_sz);
        }
        memset(cs, 0, sizeof(*cs));
    }
}

void dijun_vpu_hw_mem_flush_fd_mmap_cache(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->buf_mu);
    flush_fd_mmap_cache_locked(sess);
    pthread_mutex_unlock(&sess->buf_mu);
}

/* W49F BUG-GFX-05: 8-slot persistent CPU mmap cache keyed by (st_dev, st_ino, st_size, prot).
 * Note: Live kernel VMA pins struct file/inode until munmap(), so zero extra dup_fd is needed
 * (preserving 0 mid-session fd delta while eliminating per-frame mmap/munmap TLB shootdowns!). */
int dijun_vpu_hw_mem_map_fd_cached(struct dijun_vpu_hw_session *sess, int fd,
                                   size_t min_len, int prot,
                                   void **out_ptr, size_t *out_map_len)
{
    if (!sess || fd < 0 || !out_ptr || !out_map_len) return -EINVAL;
    struct stat sb;
    if (fstat(fd, &sb) != 0) return -errno;
    if (S_ISCHR(sb.st_mode) || sb.st_ino == 0u || sb.st_size <= 0) return -EOPNOTSUPP;
    size_t sz = (size_t)sb.st_size;
    if (sz < min_len || sz == 0u) return -EINVAL;
    uint64_t dev_id = (uint64_t)sb.st_dev;
    uint64_t ino_id = (uint64_t)sb.st_ino;

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_FD_MMAP_CACHE_CAP; i++) {
        struct dijun_fd_mmap_cache_slot *cs = &sess->fd_mmap_cache[i];
        if (cs->valid && cs->dev_id == dev_id && cs->ino_id == ino_id) {
            if ((cs->prot & prot) == prot && cs->map_sz == sz && cs->map_ptr != NULL) {
                cs->last_seq = ++sess->fd_mmap_seq;
                *out_ptr = cs->map_ptr;
                *out_map_len = cs->map_sz;
                pthread_mutex_unlock(&sess->buf_mu);
                return 0;
            }
            if (cs->map_ptr && cs->map_sz > 0u) {
                munmap(cs->map_ptr, cs->map_sz);
            }
            memset(cs, 0, sizeof(*cs));
        }
    }

    void *mp = mmap(NULL, sz, prot, MAP_SHARED, fd, 0);
    if (mp == MAP_FAILED) {
        int err = -errno;
        pthread_mutex_unlock(&sess->buf_mu);
        return err;
    }

    int target = -1;
    uint64_t oldest_seq = UINT64_MAX;
    for (uint32_t i = 0u; i < DIJUN_VPU_FD_MMAP_CACHE_CAP; i++) {
        if (!sess->fd_mmap_cache[i].valid) {
            target = (int)i;
            break;
        }
        if (sess->fd_mmap_cache[i].last_seq < oldest_seq) {
            oldest_seq = sess->fd_mmap_cache[i].last_seq;
            target = (int)i;
        }
    }
    struct dijun_fd_mmap_cache_slot *dst = &sess->fd_mmap_cache[target];
    if (dst->valid && dst->map_ptr && dst->map_sz > 0u) {
        munmap(dst->map_ptr, dst->map_sz);
    }
    dst->valid = 1;
    dst->dev_id = dev_id;
    dst->ino_id = ino_id;
    dst->prot = prot;
    dst->map_ptr = mp;
    dst->map_sz = sz;
    dst->last_seq = ++sess->fd_mmap_seq;

    *out_ptr = mp;
    *out_map_len = sz;
    pthread_mutex_unlock(&sess->buf_mu);
    return 0;
}

static void flush_enc_cache_locked(struct dijun_vpu_hw_session *sess)
{
    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        struct dijun_enc_iova_cache_slot *cs = &sess->enc_iova_cache[i];
        if (!cs->valid) continue;
        /* Invariant: MEMUNMAP_IOVA strictly precedes close(dup_fd)! */
        if (cs->dup_fd >= 0 && cs->iova != 0u && sess->memmap_fd >= 0) {
            (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                                   cs->dup_fd, cs->flag, cs->iova);
        }
        if (cs->dup_fd >= 0) {
            close(cs->dup_fd);
        }
        memset(cs, 0, sizeof(*cs));
        cs->dup_fd = -1;
    }
}

void dijun_vpu_hw_mem_flush_enc_cache(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    pthread_mutex_lock(&sess->buf_mu);
    flush_enc_cache_locked(sess);
    flush_fd_mmap_cache_locked(sess);
    pthread_mutex_unlock(&sess->buf_mu);
}

/* 16-slot LRU encoder DMA-BUF IOVA cache keyed by (st_dev, st_ino, flag):
 * Eliminates per-frame SMMU TLB map/unmap storm at 4K60 while strictly unmapping
 * BEFORE closing cached dup_fd on LRU eviction, flush, or session teardown. */
int dijun_vpu_hw_mem_map_enc_cached(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                                    int flag, size_t size, uint64_t *out_iova)
{
    if (!sess || !sess->ctx || dmabuf_fd < 0 || !out_iova) return -EINVAL;
    *out_iova = 0u;

    struct stat st;
    if (fstat(dmabuf_fd, &st) != 0 || st.st_ino == 0u ||
        st.st_size <= 0 || (size_t)st.st_size < size) {
        return -EOPNOTSUPP;
    }
    uint64_t dev_id = (uint64_t)st.st_dev;
    uint64_t ino_id = (uint64_t)st.st_ino;

    pthread_mutex_lock(&sess->buf_mu);
    if (sess->memmap_fd < 0) {
        pthread_mutex_unlock(&sess->buf_mu);
        return -EOPNOTSUPP;
    }

    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        struct dijun_enc_iova_cache_slot *cs = &sess->enc_iova_cache[i];
        if (cs->valid && cs->dev_id == dev_id && cs->ino_id == ino_id &&
            cs->flag == flag && cs->size >= size && cs->iova != 0u) {
            cs->last_seq = ++sess->enc_iova_seq;
            *out_iova = cs->iova;
            pthread_mutex_unlock(&sess->buf_mu);
            return 0;
        }
    }

    int dup_fd = fcntl(dmabuf_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        pthread_mutex_unlock(&sess->buf_mu);
        return -errno;
    }

    uint64_t iova = 0u;
    if (dijun_vpu_memmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                       dup_fd, flag, &iova) != 0 || iova == 0u) {
        close(dup_fd);
        pthread_mutex_unlock(&sess->buf_mu);
        return -EOPNOTSUPP;
    }

    int target = -1;
    uint64_t oldest_seq = UINT64_MAX;
    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        if (!sess->enc_iova_cache[i].valid) {
            target = (int)i;
            break;
        }
        if (sess->enc_iova_cache[i].last_seq < oldest_seq) {
            oldest_seq = sess->enc_iova_cache[i].last_seq;
            target = (int)i;
        }
    }
    if (target >= 0) {
        struct dijun_enc_iova_cache_slot *cs = &sess->enc_iova_cache[target];
        if (cs->valid) {
            if (cs->dup_fd >= 0 && cs->iova != 0u) {
                (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                                       cs->dup_fd, cs->flag, cs->iova);
            }
            if (cs->dup_fd >= 0) close(cs->dup_fd);
        }
        cs->valid = 1;
        cs->dev_id = dev_id;
        cs->ino_id = ino_id;
        cs->size = (st.st_size > 0 && (size_t)st.st_size > size) ? (size_t)st.st_size : size;
        cs->flag = flag;
        cs->dup_fd = dup_fd;
        cs->iova = iova;
        cs->last_seq = ++sess->enc_iova_seq;
    } else {
        (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                               dup_fd, flag, iova);
        close(dup_fd);
        pthread_mutex_unlock(&sess->buf_mu);
        return -ENOSPC;
    }

    *out_iova = iova;
    pthread_mutex_unlock(&sess->buf_mu);
    return 0;
}

void dijun_vpu_hw_mem_close_session(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    pthread_mutex_lock(&sess->buf_mu);
    flush_enc_cache_locked(sess);
    flush_fd_mmap_cache_locked(sess);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        unmap_and_close_slot_locked(sess, &sess->ext_out_pool[i]);
    }
    if (sess->memmap_fd >= 0) {
        sess->ctx->sys_ops.close_fn(sess->memmap_fd);
        sess->memmap_fd = -1;
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

uint32_t dijun_vpu_hw_mem_count_avail_dec_slots(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return 0u;
    uint32_t cnt = 0u;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen == sess->active_pool_gen &&
            (sl->state == EXT_BUF_IN_DECODER || sl->state == EXT_BUF_REGISTERED)) {
            cnt++;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return cnt;
}

int dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(struct dijun_vpu_hw_session *sess,
                                                uint64_t next_buf_size,
                                                uint32_t req_buf_num,
                                                uint32_t *out_valid_slots,
                                                uint32_t *out_min_slot_size)
{
    if (out_valid_slots) *out_valid_slots = 0u;
    if (out_min_slot_size) *out_min_slot_size = 0u;
    if (!sess) return -EINVAL;

    uint32_t eff_req_num = (req_buf_num > 0u) ? req_buf_num : 1u;
    uint32_t active_slots = 0u;
    uint32_t valid_slots = 0u;
    uint32_t undersized = 0u;
    uint32_t min_sz = 0u;

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen != sess->active_pool_gen) continue;
        if (sl->state != EXT_BUF_REGISTERED &&
            sl->state != EXT_BUF_IN_DECODER &&
            sl->state != EXT_BUF_OWNED_BY_CLIENT) {
            continue;
        }
        active_slots++;
        if (min_sz == 0u || sl->size < min_sz) min_sz = sl->size;
        if (next_buf_size > 0u && (uint64_t)sl->size < next_buf_size) {
            undersized++;
            continue;
        }
        if (sl->local_fd >= 0 && sl->iova != 0u) {
            valid_slots++;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);

    if (out_valid_slots) *out_valid_slots = valid_slots;
    if (out_min_slot_size) *out_min_slot_size = min_sz;

    if (undersized > 0u) return -ENOSPC;
    if (active_slots == 0u || valid_slots < eff_req_num) return -ERANGE;
    return 0;
}

/* W48-P2: Detach all SMMU IOVA mappings AFTER VC8000D instance release, while keeping
 * active-generation local_fds open so internal DWL DPB fallback can crop-copy into them. */
void dijun_vpu_hw_mem_detach_iova_for_fallback(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    pthread_mutex_lock(&sess->buf_mu);
    /* Detach cached input SMMU IOVAs too without touching fd_mmap_cache (caller holds live in_ptr!) */
    flush_enc_cache_locked(sess);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_FREE) continue;
        if (sl->dmta_map) {
            munmap(sl->dmta_map, 4096u);
            sl->dmta_map = NULL;
        }
        if (sl->local_fd >= 0 && sl->iova != 0u && sess->memmap_fd >= 0) {
            (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                                   sl->local_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                                   sl->iova);
        }
        sl->iova = 0u;
        sl->in_hw_queue = 0u;
        memset(&sl->dwl_desc, 0, sizeof(sl->dwl_desc));
        memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
        sl->consumed_called = 1;
        if (sl->state == EXT_BUF_RETIRING || sl->pool_gen != sess->active_pool_gen) {
            if (sl->local_fd >= 0) close(sl->local_fd);
            memset(sl, 0, sizeof(*sl));
            sl->local_fd = -1;
            sl->state = EXT_BUF_FREE;
        } else if (sl->state == EXT_BUF_IN_DECODER) {
            sl->state = EXT_BUF_REGISTERED;
            sl->refcnt = 1u;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

int dijun_vpu_hw_mem_acquire_fallback_slot(struct dijun_vpu_hw_session *sess,
                                           int *out_dup_fd,
                                           uint32_t *out_pool_gen,
                                           uint32_t *out_buf_id,
                                           uint32_t *out_size,
                                           uint32_t *out_stride_bytes,
                                           uint32_t *out_color_format)
{
    if (out_dup_fd) *out_dup_fd = -1;
    if (!sess || !out_dup_fd) return -EINVAL;

    int rc = -ENOSPC;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen == sess->active_pool_gen &&
            sl->state == EXT_BUF_REGISTERED &&
            sl->local_fd >= 0) {
            int dfd = fcntl(sl->local_fd, F_DUPFD_CLOEXEC, 0);
            if (dfd < 0) {
                rc = -errno;
                break;
            }
            sl->state = EXT_BUF_OWNED_BY_CLIENT;
            sl->refcnt = 2u;
            sl->consumed_called = 1;
            *out_dup_fd = dfd;
            if (out_pool_gen) *out_pool_gen = sl->pool_gen;
            if (out_buf_id) *out_buf_id = sl->buf_id;
            if (out_size) *out_size = sl->size;
            if (out_stride_bytes) *out_stride_bytes = sl->stride_bytes;
            if (out_color_format) *out_color_format = sl->color_format;
            rc = 0;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return rc;
}

void dijun_vpu_hw_mem_release_fallback_slot_on_err(struct dijun_vpu_hw_session *sess,
                                                   uint32_t pool_gen,
                                                   uint32_t buf_id)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_OWNED_BY_CLIENT &&
            sl->pool_gen == pool_gen && sl->buf_id == buf_id) {
            sl->state = (sl->pool_gen == sess->active_pool_gen)
                            ? EXT_BUF_REGISTERED
                            : EXT_BUF_RETIRING;
            sl->refcnt = 1u;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

static int slot_size_ok_for_hw_locked(const struct dijun_vpu_hw_session *sess,
                                      const struct dijun_ext_out_slot *sl)
{
    if (!sess || !sl || sl->size == 0u || sl->iova < 0x40u || (sl->iova & 0xfu) != 0u) {
        return 0;
    }
    /* OS4 libvpudec.so::SwCheckBufferValid @ 0x5ed70 does NOT validate desc->size >= next_buf_size.
     * Enforce Fail-Closed capacity gate before VCDecAddBuffer so VC9000D never DMA-writes OOB. */
    if (sess->hw_dec_hdrs_ready && sess->hw_dec_min_buf_sz > 0u &&
        (uint64_t)sl->size < sess->hw_dec_min_buf_sz) {
        return 0;
    }
    return 1;
}

static int iova_in_hw_queue_locked(const struct dijun_vpu_hw_session *sess, uint64_t iova)
{
    if (!sess || iova == 0u) return 0;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *s = &sess->ext_out_pool[i];
        if (s->state != EXT_BUF_FREE && s->in_hw_queue != 0u && s->iova == iova) {
            return 1;
        }
    }
    return 0;
}

static uint32_t hw_queue_count_locked(const struct dijun_vpu_hw_session *sess)
{
    if (!sess) return 0u;
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *s = &sess->ext_out_pool[i];
        if (s->state != EXT_BUF_FREE && s->in_hw_queue != 0u) {
            cnt++;
        }
    }
    return cnt;
}

uint32_t dijun_vpu_hw_mem_count_in_hw_queue(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return 0u;
    pthread_mutex_lock(&sess->buf_mu);
    uint32_t cnt = hw_queue_count_locked(sess);
    pthread_mutex_unlock(&sess->buf_mu);
    return cnt;
}

void dijun_vpu_hw_mem_clear_all_hw_queue(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        sess->ext_out_pool[i].in_hw_queue = 0u;
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

int dijun_vpu_hw_mem_mark_iova_popped(struct dijun_vpu_hw_session *sess, uint64_t bus_addr)
{
    if (!sess || bus_addr == 0u) return 0;
    int popped = 0;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE && sl->in_hw_queue != 0u && sl->iova == bus_addr) {
            sl->in_hw_queue = 0u;
            if (sl->state == EXT_BUF_IN_DECODER && sl->pool_gen == sess->active_pool_gen) {
                sl->state = EXT_BUF_REGISTERED;
                sl->consumed_called = 0;
            }
            popped = 1;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return popped;
}

int dijun_vpu_hw_mem_feed_registered_to_dec(struct dijun_vpu_hw_session *sess)
{
    /* Pre-header hard guard: NEVER invoke VCDecSetOutBufInfo/VCDecAddBuffer before
     * HDRS_RDY + VCDecSetInfo have initialized dpb->storage in libvpudec.so
     * (prevents HevcDecAddBuffer+0x114 -> HevcAddParasiticBuf+0x44 SIGSEGV at [NULL+0x7710]). */
    if (!sess || !sess->ctx || !sess->hw_dec_inst ||
        !sess->hw_dec_hdrs_ready || !sess->hw_dec_info_set ||
        !sess->ctx->hw_ops.vcdec_add_buffer) {
        return 0;
    }
    int added = 0;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_dwl_linear_mem desc_copy;
        int need_add = 0;
        const char *block_rsn = NULL;
        uint32_t blk_bid = 0u, blk_sz = 0u, blk_sb = 0u;
        uint64_t blk_iova = 0u;

        pthread_mutex_lock(&sess->buf_mu);
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_REGISTERED && sl->pool_gen == sess->active_pool_gen &&
            sl->iova != 0u && sl->local_fd >= 0) {
            blk_bid = sl->buf_id;
            blk_sz = sl->size;
            blk_sb = sl->stride_bytes;
            blk_iova = sl->iova;
            if (sl->in_hw_queue != 0u) {
                block_rsn = "feed_already_in_hw";
            } else if (!slot_size_ok_for_hw_locked(sess, sl)) {
                block_rsn = "feed_undersized";
            } else if (iova_in_hw_queue_locked(sess, sl->iova)) {
                /* Prevents libvpudec.so::SwReplacePpOutBuf+0x110 (0x5f368) from poisoning
                 * existing FIFO head slot bus_address to 0xFFFFFFFFFFFFFFFF -> HW_BUS_ERROR! */
                block_rsn = "feed_dup_iova";
            } else if (hw_queue_count_locked(sess) >= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
                /* All 4 codecs enforce cmp w, #0x21 (34-slot cap) -> -9 on 35th add. */
                block_rsn = "feed_iq_full";
            } else {
                reset_slot_dwl_desc_locked(sl);
                desc_copy = sl->dwl_desc;
                need_add = 1;
            }
        }
        pthread_mutex_unlock(&sess->buf_mu);

        if (block_rsn) {
            dijun_vpu_hw_logf(sess->ctx,
                              "vcdec_add_buffer blocked(%s) sid=%u bid=%u sz=%u need=%llu iova=0x%llx sb=%u",
                              block_rsn, sess->session_id, blk_bid, blk_sz,
                              (unsigned long long)sess->hw_dec_min_buf_sz,
                              (unsigned long long)blk_iova, blk_sb);
            continue;
        }
        if (!need_add) continue;

        /* F6-1 FIX: Pass 12*72B (0x360) zero-padded PP buffer array so OS4 libvpudec.so
         * VCDecSetOutBufInfo/VCDecAddBuffer never reads 768B of uninitialized stack garbage! */
        _Alignas(struct dijun_dwl_linear_mem) uint8_t pp_bufs[DIJUN_VCDEC_PP_BUF_ARRAY_BYTES];
        dijun_fill_pp0_buf_array(pp_bufs, &desc_copy);
        struct dijun_dwl_linear_mem *pp0 = (struct dijun_dwl_linear_mem *)(void *)pp_bufs;

        /* Call VCDecSetOutBufInfo + VCDecAddBuffer OUTSIDE sess->buf_mu (holding only sess->op_mu) */
        if (sess->ctx->hw_ops.vcdec_set_out_buf_info) {
            uint8_t obuf_fmt[80];
            memset(obuf_fmt, 0, sizeof(obuf_fmt));
            (void)sess->ctx->hw_ops.vcdec_set_out_buf_info(sess->hw_dec_inst, pp0, obuf_fmt);
        }
        int32_t aret = sess->ctx->hw_ops.vcdec_add_buffer(sess->hw_dec_inst, pp0);
        pthread_mutex_lock(&sess->buf_mu);
        if (sl->state == EXT_BUF_REGISTERED && sl->pool_gen == sess->active_pool_gen) {
            if (aret >= 0) {
                memcpy(&sl->dwl_desc, pp_bufs, DIJUN_VCDEC_PP_BUF_STRIDE_BYTES);
                sl->state = EXT_BUF_IN_DECODER;
                sl->in_hw_queue = 1u;
                added++;
            } else {
                dijun_vpu_hw_logf(sess->ctx, "vcdec_add_buffer failed(feed) aret=%d bid=%u sz=%u %ux%u sb=%u",
                                  aret, sl->buf_id, sl->size,
                                  sess->width, sess->height, sl->stride_bytes);
                /* R3.6: Keep EXT_BUF_REGISTERED so unreg_out_pool reclaims IOVA/FD cleanly */
            }
        } else if (aret >= 0 && sl->state != EXT_BUF_FREE) {
            sl->in_hw_queue = 1u;
        }
        pthread_mutex_unlock(&sess->buf_mu);
    }
    return added;
}

struct dijun_ext_out_slot *dijun_vpu_hw_mem_claim_decoded_slot(struct dijun_vpu_hw_session *sess,
                                                               uint64_t luma_ba)
{
    if (!sess || luma_ba == 0u) return NULL;
    struct dijun_ext_out_slot *found = NULL;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if ((sl->state == EXT_BUF_IN_DECODER || sl->state == EXT_BUF_RETIRING) &&
            sl->iova == luma_ba) {
            sl->state = (sl->pool_gen == sess->active_pool_gen)
                            ? EXT_BUF_OWNED_BY_CLIENT
                            : EXT_BUF_RETIRING;
            sl->refcnt = 2u;
            sl->consumed_called = 0;
            found = sl;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return found;
}

void dijun_vpu_hw_mem_mark_gen_retiring(struct dijun_vpu_hw_session *sess, uint32_t old_gen)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE && sl->pool_gen == old_gen) {
            if (sl->state == EXT_BUF_IN_DECODER || sl->state == EXT_BUF_REGISTERED) {
                sl->consumed_called = 1;
            }
            sl->state = EXT_BUF_RETIRING;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

int dijun_vpu_hw_reg_out_buf(struct dijun_vpu_hw_session *sess,
                             const struct dijun_vpu_reg_buf_req *req,
                             int dmabuf_fd)
{
    if (!sess || !sess->ctx || !req || dmabuf_fd < 0 || sess->is_encoder) {
        return -EINVAL;
    }

    pthread_mutex_lock(&sess->op_mu);
    /* R3.3-G1: Reject stale pool_gen and 8-bit slots on 10-bit sessions BEFORE MEMMAP_IOVA! */
    if (req->pool_gen < sess->active_pool_gen) {
        dijun_vpu_hw_logf(sess->ctx,
                          "reg_out_buf failed: stale gen sid=%u req_gen=%u active_gen=%u bid=%u rc=-ESTALE",
                          sess->session_id, req->pool_gen, sess->active_pool_gen, req->buf_id);
        pthread_mutex_unlock(&sess->op_mu);
        return -ESTALE;
    }
    if (sess->bit_depth == 10u && !dijun_vpu_fmt_is_p010(req->color_format)) {
        dijun_vpu_hw_logf(sess->ctx,
                          "reg_out_buf failed: 8bit_on_10bit sid=%u gen=%u bid=%u fmt=%u bd=%u rc=-EINVAL",
                          sess->session_id, req->pool_gen, req->buf_id, req->color_format, sess->bit_depth);
        pthread_mutex_unlock(&sess->op_mu);
        return -EINVAL;
    }
    uint32_t ref_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
    uint32_t ref_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
    int is_10bit = dijun_vpu_fmt_is_p010(req->color_format) ? 1 : 0;
    int want_afbc = (req->flags & DIJUN_VPU_FLAG_AFBC_OUT) ? 1 : 0;

    if (want_afbc) {
        /* SPEC §5.2.(4) HW_AFBC admission check */
        if ((sess->ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_PP0_AFBC) == 0u ||
            ref_w > 8192u || ref_h > 8192u || (ref_w & 7u) != 0u || (ref_h & 7u) != 0u) {
            dijun_vpu_hw_logf(sess->ctx,
                              "reg_out_buf failed: afbc_unsupported sid=%u gen=%u bid=%u %ux%u",
                              sess->session_id, req->pool_gen, req->buf_id, ref_w, ref_h);
            pthread_mutex_unlock(&sess->op_mu);
            return -EOPNOTSUPP;
        }
        uint64_t min_afbc = dijun_vpu_calc_afbc_min_bytes(ref_w, ref_h, is_10bit, NULL, NULL);
        if ((uint64_t)req->size < min_afbc) {
            dijun_vpu_hw_logf(sess->ctx,
                              "reg_out_buf failed: afbc_enospc sid=%u gen=%u bid=%u sz=%u min=%llu",
                              sess->session_id, req->pool_gen, req->buf_id, req->size,
                              (unsigned long long)min_afbc);
            pthread_mutex_unlock(&sess->op_mu);
            return -ENOSPC;
        }
    } else {
        uint32_t bpp = is_10bit ? 2u : 1u;
        uint32_t min_sb = ref_w * bpp;
        if (req->stride_bytes < min_sb) {
            dijun_vpu_hw_logf(sess->ctx,
                              "reg_out_buf failed: stride_small sid=%u gen=%u bid=%u sb=%u min_sb=%u",
                              sess->session_id, req->pool_gen, req->buf_id, req->stride_bytes, min_sb);
            pthread_mutex_unlock(&sess->op_mu);
            return -EINVAL;
        }
        uint32_t hw_sh = (ref_h + 15u) & ~15u;
        uint32_t sh = (req->slice_height >= hw_sh) ? req->slice_height : hw_sh;
        uint32_t cs = req->chroma_stride ? req->chroma_stride : req->stride_bytes;
        uint64_t min_lin = (uint64_t)req->stride_bytes * (uint64_t)sh +
                           (uint64_t)cs * (uint64_t)((hw_sh + 1u) / 2u);
        uint64_t min_vis = (uint64_t)req->stride_bytes * (uint64_t)ref_h +
                           (uint64_t)cs * (uint64_t)((ref_h + 1u) / 2u);
        if ((req->stride_bytes % 64u) != 0u || (uint64_t)req->size < min_lin) {
            /* VPU-BUG-04: If mid-stream dynamic resolution change (after HDRS_RDY)
             * reconfigures Port 1 onto non-64B portrait stride (e.g. 720x1280) or
             * tight height buffers, seamlessly activate internal DWL DPB repack! */
            if (sess->hw_dec_seq_w != 0u && (uint64_t)req->size >= min_vis) {
                sess->ext_fallback_active = 1;
            } else {
                int err = ((req->stride_bytes % 64u) != 0u) ? -EINVAL : -ENOSPC;
                dijun_vpu_hw_logf(sess->ctx,
                                  "reg_out_buf failed: geom sid=%u gen=%u bid=%u sb=%u sz=%u min=%llu rc=%d",
                                  sess->session_id, req->pool_gen, req->buf_id,
                                  req->stride_bytes, req->size, (unsigned long long)min_lin, err);
                pthread_mutex_unlock(&sess->op_mu);
                return err;
            }
        }
    }

    int is_fallback = sess->ext_fallback_active ? 1 : 0;
    if (is_fallback && want_afbc) {
        pthread_mutex_unlock(&sess->op_mu);
        return -EOPNOTSUPP;
    }

    int dup_fd = fcntl(dmabuf_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        pthread_mutex_unlock(&sess->op_mu);
        return -errno;
    }

    int slot_idx = -1;
    uint64_t iova = 0u;
    struct dijun_dwl_linear_mem desc_copy;
    memset(&desc_copy, 0, sizeof(desc_copy));

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        if (sess->ext_out_pool[i].state != EXT_BUF_FREE &&
            sess->ext_out_pool[i].pool_gen == req->pool_gen &&
            sess->ext_out_pool[i].buf_id == req->buf_id) {
            pthread_mutex_unlock(&sess->buf_mu);
            close(dup_fd);
            pthread_mutex_unlock(&sess->op_mu);
            return -EEXIST;
        }
        if (slot_idx < 0 && sess->ext_out_pool[i].state == EXT_BUF_FREE) {
            slot_idx = (int)i;
        }
    }
    if (slot_idx < 0 || (!is_fallback && sess->memmap_fd < 0)) {
        int err = (slot_idx < 0) ? -ENOSPC : -ENODEV;
        pthread_mutex_unlock(&sess->buf_mu);
        close(dup_fd);
        dijun_vpu_hw_logf(sess->ctx,
                          "reg_out_buf failed: %s sid=%u gen=%u bid=%u rc=%d",
                          (slot_idx < 0) ? "pool_full_34" : "no_memmap",
                          sess->session_id, req->pool_gen, req->buf_id, err);
        pthread_mutex_unlock(&sess->op_mu);
        return err;
    }

    if (!is_fallback) {
        if (dijun_vpu_memmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd, dup_fd,
                                           DIJUN_VPU_MEMMAP_FLAG_DEC, &iova) != 0 ||
            iova < 0x40u || (iova & 0xfu) != 0u) {
            pthread_mutex_unlock(&sess->buf_mu);
            close(dup_fd);
            dijun_vpu_hw_logf(sess->ctx,
                              "reg_out_buf failed: memmap_iova sid=%u gen=%u bid=%u sz=%u rc=-EOPNOTSUPP",
                              sess->session_id, req->pool_gen, req->buf_id, req->size);
            pthread_mutex_unlock(&sess->op_mu);
            return -EOPNOTSUPP;
        }
        /* R3.1-F2: Clean/invalidate any initial dirty zero cache lines on externally
         * allocated cached DMA-BUFs once right after MEMMAP_IOVA (O(1) no-op in
         * xr_mem_s1.ko for system-uncached DMA-BUFs). */
        dijun_vpu_dmabuf_sync_with_ops(&sess->ctx->sys_ops, dup_fd,
                                       DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_RW);
    }

    struct dijun_ext_out_slot *sl = &sess->ext_out_pool[slot_idx];
    memset(sl, 0, sizeof(*sl));
    sl->state = EXT_BUF_REGISTERED;
    sl->pool_gen = req->pool_gen;
    sl->buf_id = req->buf_id;
    sl->refcnt = 1u;
    sl->local_fd = dup_fd;
    sl->iova = iova;
    sl->size = req->size;
    sl->stride_bytes = req->stride_bytes;
    sl->chroma_stride = req->chroma_stride ? req->chroma_stride : req->stride_bytes;
    uint32_t hw_sh_store = (ref_h + 15u) & ~15u;
    sl->slice_height = (req->slice_height >= hw_sh_store) ? req->slice_height : hw_sh_store;
    sl->color_format = req->color_format;
    sl->flags = req->flags;

    if (!is_fallback) {
        /* SwCheckBufferValid @ 0x5ed70: virtual_address = NULL (ZERO Sidecar CPU mmap!) */
        sl->dwl_desc.virtual_address = NULL;
        sl->dwl_desc.bus_address = iova;
        sl->dwl_desc.size = req->size;
        sl->dwl_desc.logical_size = req->size;
        sl->dwl_desc.mem_type = DIJUN_DWL_MEM_TYPE_DPB;
        sl->dwl_desc.dma_buf_fd = dup_fd;
        desc_copy = sl->dwl_desc;
    } else {
        sl->consumed_called = 1;
    }
    uint32_t new_sb = sl->stride_bytes;
    uint32_t new_csb = sl->chroma_stride;
    uint32_t new_sh = sl->slice_height;
    uint32_t new_cf = sl->color_format;
    pthread_mutex_unlock(&sess->buf_mu);

    if (is_fallback) {
        sess->active_pool_gen = req->pool_gen;
        sess->ext_stride_bytes = new_sb;
        sess->ext_chroma_stride = new_csb;
        sess->ext_slice_height = new_sh;
        if (!(sess->bit_depth == 10u && dijun_vpu_fmt_is_p010(sess->ext_color_format) &&
              !dijun_vpu_fmt_is_p010(new_cf))) {
            sess->ext_color_format = new_cf;
        }
        sess->ext_pool_mode = 0;
        sess->ext_afbc_active = 0;
        pthread_mutex_unlock(&sess->op_mu);
        return 0;
    }

    int rc = 0;
    /* MOD04-R3: Defer eager VCDecAddBuffer while Port 1 reconfig or stride recalibration is
     * pending so buffers are added ONCE after maybe_recal_ext_stride_before_decode() and
     * post_reconfig size validation (eliminates rp8e/rp8f 2x feed -> 0x5f368 -1 poisoning).
     * Commit session pool metadata ONLY AFTER eager admission gates + VCDecAddBuffer succeed! */
    int defer_feed = (sess->pending_res_reconfig != 0 || sess->ext_defer_feed != 0u) ? 1 : 0;
    if (!defer_feed && sess->hw_dec_hdrs_ready && sess->hw_dec_info_set &&
        sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_add_buffer) {
        const char *block_rsn = NULL;
        uint32_t blk_bid = 0u, blk_sz = 0u, blk_sb = 0u;
        uint64_t blk_iova = 0u;
        pthread_mutex_lock(&sess->buf_mu);
        blk_bid = sl->buf_id;
        blk_sz = sl->size;
        blk_sb = sl->stride_bytes;
        blk_iova = sl->iova;
        if (!slot_size_ok_for_hw_locked(sess, sl)) {
            block_rsn = "reg_undersized";
            rc = -ENOSPC;
            unmap_and_close_slot_locked(sess, sl);
        } else if (iova_in_hw_queue_locked(sess, sl->iova)) {
            block_rsn = "reg_dup_iova";
            rc = -EEXIST;
            unmap_and_close_slot_locked(sess, sl);
        } else if (hw_queue_count_locked(sess) >= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
            block_rsn = "reg_iq_full";
            rc = -ENOSPC;
            unmap_and_close_slot_locked(sess, sl);
        }
        pthread_mutex_unlock(&sess->buf_mu);
        if (block_rsn) {
            dijun_vpu_hw_logf(sess->ctx,
                              "vcdec_add_buffer blocked(%s) sid=%u bid=%u sz=%u need=%llu iova=0x%llx sb=%u",
                              block_rsn, sess->session_id, blk_bid, blk_sz,
                              (unsigned long long)sess->hw_dec_min_buf_sz,
                              (unsigned long long)blk_iova, blk_sb);
            pthread_mutex_unlock(&sess->op_mu);
            return rc;
        }

        _Alignas(struct dijun_dwl_linear_mem) uint8_t pp_bufs[DIJUN_VCDEC_PP_BUF_ARRAY_BYTES];
        dijun_fill_pp0_buf_array(pp_bufs, &desc_copy);
        struct dijun_dwl_linear_mem *pp0 = (struct dijun_dwl_linear_mem *)(void *)pp_bufs;

        if (sess->ctx->hw_ops.vcdec_set_out_buf_info) {
            uint8_t obuf_fmt[80];
            memset(obuf_fmt, 0, sizeof(obuf_fmt));
            (void)sess->ctx->hw_ops.vcdec_set_out_buf_info(sess->hw_dec_inst, pp0, obuf_fmt);
        }
        int32_t aret = sess->ctx->hw_ops.vcdec_add_buffer(sess->hw_dec_inst, pp0);
        pthread_mutex_lock(&sess->buf_mu);
        if (aret < 0) {
            dijun_vpu_hw_logf(sess->ctx, "vcdec_add_buffer failed(reg) aret=%d bid=%u sz=%u %ux%u sb=%u",
                              aret, sl->buf_id, sl->size,
                              sess->width, sess->height, sl->stride_bytes);
            unmap_and_close_slot_locked(sess, sl);
            rc = -EIO;
        } else {
            memcpy(&sl->dwl_desc, pp_bufs, DIJUN_VCDEC_PP_BUF_STRIDE_BYTES);
            sl->state = EXT_BUF_IN_DECODER;
            sl->in_hw_queue = 1u;
        }
        pthread_mutex_unlock(&sess->buf_mu);
    }

    if (rc == 0) {
        sess->active_pool_gen = req->pool_gen;
        sess->ext_stride_bytes = new_sb;
        sess->ext_chroma_stride = new_csb;
        sess->ext_slice_height = new_sh;
        /* R3.3-G1: Never allow an 8-bit slot to overwrite established 10-bit P010 format */
        if (!(sess->bit_depth == 10u && dijun_vpu_fmt_is_p010(sess->ext_color_format) &&
              !dijun_vpu_fmt_is_p010(new_cf))) {
            sess->ext_color_format = new_cf;
        }
        sess->ext_pool_mode = 1;
        sess->ext_afbc_active = want_afbc;
    }

    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

int dijun_vpu_hw_return_out_buf(struct dijun_vpu_hw_session *sess,
                                uint32_t pool_gen, uint32_t buf_id)
{
    if (!sess || !sess->ctx || sess->is_encoder) return -EINVAL;

    pthread_mutex_lock(&sess->op_mu);
    uint8_t pic_copy[DIJUN_VCDEC_PIC_PPU_SIZE];
    struct dijun_dwl_linear_mem desc_copy;
    memset(&desc_copy, 0, sizeof(desc_copy));
    struct dijun_ext_out_slot *readd_sl = NULL;
    int call_consumed = 0;
    int need_readd = 0;
    int bump_returned_post_flush = 0;
    int readd_block_rc = 0;
    const char *readd_block_rsn = NULL;
    uint32_t readd_blk_bid = 0u, readd_blk_sz = 0u, readd_blk_sb = 0u;
    uint64_t readd_blk_iova = 0u;
    int found = 0;

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_FREE || sl->pool_gen != pool_gen || sl->buf_id != buf_id) {
            continue;
        }
        found = 1;
        if (sess->ext_fallback_active) {
            if (sl->state == EXT_BUF_OWNED_BY_CLIENT && sl->pool_gen == sess->active_pool_gen) {
                sl->state = EXT_BUF_REGISTERED;
                sl->refcnt = 1u;
                sl->consumed_called = 1;
                __atomic_fetch_add(&sess->ext_bufs_returned, 1ULL, __ATOMIC_RELAXED);
            } else if (sl->state == EXT_BUF_RETIRING) {
                unmap_and_close_slot_locked(sess, sl);
            }
            break;
        }
        if (sl->state == EXT_BUF_OWNED_BY_CLIENT && sl->pool_gen == sess->active_pool_gen) {
            if (!sl->consumed_called) {
                memcpy(pic_copy, sl->saved_dec_pic, sizeof(pic_copy));
                memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
                sl->state = EXT_BUF_IN_DECODER;
                sl->refcnt = 1u;
                sl->consumed_called = 1;
                call_consumed = 1;
            } else {
                /* R3.6: Cross-flush client/Surface slot return. NEVER call vcdec_pic_consumed
                 * on the new hw_dec_inst (eliminates cross-generation Heap UAF & SwReplacePpOutBuf
                 * corruption). Reset clean DWL descriptor and re-add if HDRS_RDY info is already set. */
                memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
                reset_slot_dwl_desc_locked(sl);
                sl->state = EXT_BUF_REGISTERED;
                sl->refcnt = 1u;
                sl->consumed_called = 0;
                if (sess->pending_res_reconfig == 0 && sess->ext_defer_feed == 0u &&
                    sess->hw_dec_hdrs_ready && sess->hw_dec_info_set &&
                    sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_add_buffer &&
                    sl->local_fd >= 0 && sl->iova != 0u) {
                    if (sl->in_hw_queue != 0u || iova_in_hw_queue_locked(sess, sl->iova)) {
                        readd_block_rsn = "readd_dup_iova";
                        readd_block_rc = -EEXIST;
                        readd_blk_bid = sl->buf_id;
                        readd_blk_sz = sl->size;
                        readd_blk_sb = sl->stride_bytes;
                        readd_blk_iova = sl->iova;
                    } else if (!slot_size_ok_for_hw_locked(sess, sl)) {
                        readd_block_rsn = "readd_undersized";
                        readd_block_rc = -ENOSPC;
                        readd_blk_bid = sl->buf_id;
                        readd_blk_sz = sl->size;
                        readd_blk_sb = sl->stride_bytes;
                        readd_blk_iova = sl->iova;
                    } else if (hw_queue_count_locked(sess) >= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
                        readd_block_rsn = "readd_iq_full";
                        readd_block_rc = -ENOSPC;
                        readd_blk_bid = sl->buf_id;
                        readd_blk_sz = sl->size;
                        readd_blk_sb = sl->stride_bytes;
                        readd_blk_iova = sl->iova;
                    } else {
                        need_readd = 1;
                        readd_sl = sl;
                        desc_copy = sl->dwl_desc;
                    }
                } else {
                    bump_returned_post_flush = 1;
                }
            }
        } else if (sl->state == EXT_BUF_RETIRING) {
            if (sess->ext_iq_reset_done && sl->in_hw_queue == 0u) {
                unmap_and_close_slot_locked(sess, sl);
            } else {
                if (!sl->consumed_called) {
                    memcpy(pic_copy, sl->saved_dec_pic, sizeof(pic_copy));
                    memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
                    sl->consumed_called = 1;
                    call_consumed = 1;
                }
                sl->refcnt = 1u;
            }
        }
        break;
    }
    pthread_mutex_unlock(&sess->buf_mu);

    int rc = found ? readd_block_rc : -ENOENT;
    if (readd_block_rsn) {
        dijun_vpu_hw_logf(sess->ctx,
                          "vcdec_add_buffer blocked(%s) sid=%u bid=%u sz=%u need=%llu iova=0x%llx sb=%u",
                          readd_block_rsn, sess->session_id, readd_blk_bid, readd_blk_sz,
                          (unsigned long long)sess->hw_dec_min_buf_sz,
                          (unsigned long long)readd_blk_iova, readd_blk_sb);
    }
    if (call_consumed && sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_pic_consumed) {
        (void)sess->ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, pic_copy);
        __atomic_fetch_add(&sess->ext_bufs_returned, 1ULL, __ATOMIC_RELAXED);
    } else if (need_readd && readd_sl) {
        _Alignas(struct dijun_dwl_linear_mem) uint8_t pp_bufs[DIJUN_VCDEC_PP_BUF_ARRAY_BYTES];
        dijun_fill_pp0_buf_array(pp_bufs, &desc_copy);
        struct dijun_dwl_linear_mem *pp0 = (struct dijun_dwl_linear_mem *)(void *)pp_bufs;

        if (sess->ctx->hw_ops.vcdec_set_out_buf_info) {
            uint8_t obuf_fmt[80];
            memset(obuf_fmt, 0, sizeof(obuf_fmt));
            (void)sess->ctx->hw_ops.vcdec_set_out_buf_info(sess->hw_dec_inst, pp0, obuf_fmt);
        }
        int32_t aret = sess->ctx->hw_ops.vcdec_add_buffer(sess->hw_dec_inst, pp0);
        pthread_mutex_lock(&sess->buf_mu);
        if (aret >= 0) {
            if (readd_sl->state == EXT_BUF_REGISTERED &&
                readd_sl->pool_gen == sess->active_pool_gen) {
                memcpy(&readd_sl->dwl_desc, pp_bufs, DIJUN_VCDEC_PP_BUF_STRIDE_BYTES);
                readd_sl->state = EXT_BUF_IN_DECODER;
                readd_sl->in_hw_queue = 1u;
            } else if (readd_sl->state != EXT_BUF_FREE) {
                readd_sl->in_hw_queue = 1u;
            }
            __atomic_fetch_add(&sess->ext_bufs_returned, 1ULL, __ATOMIC_RELAXED);
        } else {
            dijun_vpu_hw_logf(sess->ctx,
                              "vcdec_add_buffer failed(readd) aret=%d bid=%u sz=%u %ux%u sb=%u",
                              aret, readd_sl->buf_id, readd_sl->size,
                              sess->width, sess->height, readd_sl->stride_bytes);
            /* Keep EXT_BUF_REGISTERED for unreg_out_pool cleanup (zero -ENOENT, zero FD leak) */
            rc = -EIO;
        }
        pthread_mutex_unlock(&sess->buf_mu);
    } else if (bump_returned_post_flush) {
        __atomic_fetch_add(&sess->ext_bufs_returned, 1ULL, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

/* SPEC §3.3.(2) Step 3 + Step 4:
 *   Step 3: Return any unconsumed pictures & synchronously reset hardware InputQueue
 *           via VCDecSetInfo + VCDecGetBufferInfo so VCMD holds ZERO old IOVAs.
 *   Step 4: ONLY after Step 3 completes, MEMUNMAP_IOVA -> close(local_fd) under buf_mu! */
int dijun_vpu_hw_unreg_out_pool(struct dijun_vpu_hw_session *sess, uint32_t pool_gen)
{
    if (!sess || !sess->ctx || sess->is_encoder) return -EINVAL;

    pthread_mutex_lock(&sess->op_mu);

    if (sess->ext_fallback_active) {
        if (pool_gen == 0xFFFFFFFFu &&
            (sess->hw_dec_inst != NULL || sess->hw_dwl_inst != NULL)) {
            dijun_vpu_hw_logf(sess->ctx,
                              "unreg_out_pool fallback_full_teardown sid=%u -> release_before_unmap",
                              sess->session_id);
            dijun_vpu_hw_dec_release_session(sess->ctx, sess);
            sess->hdr_sent_to_hw = 0;
            sess->hw_dec_hdrs_ready = 0;
            sess->hw_dec_in_flight = 0u;
            sess->has_eos_peek_pic = 0;
        }
        int unmapped_fb = 0;
        pthread_mutex_lock(&sess->buf_mu);
        if (pool_gen == 0xFFFFFFFFu) {
            flush_fd_mmap_cache_locked(sess);
            flush_enc_cache_locked(sess);
        }
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
            if (sl->state != EXT_BUF_FREE &&
                (pool_gen == 0xFFFFFFFFu || sl->pool_gen == pool_gen)) {
                unmap_and_close_slot_locked(sess, sl);
                unmapped_fb++;
            }
        }
        pthread_mutex_unlock(&sess->buf_mu);
        pthread_mutex_unlock(&sess->op_mu);
        return unmapped_fb;
    }

    /* Step 3a: Ensure all borrowed slots in target pool_gen have completed VCDecPictureConsumed */
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        uint8_t pic_copy[DIJUN_VCDEC_PIC_PPU_SIZE];
        int need_consume = 0;

        pthread_mutex_lock(&sess->buf_mu);
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE &&
            (pool_gen == 0xFFFFFFFFu || sl->pool_gen == pool_gen)) {
            if ((sl->state == EXT_BUF_OWNED_BY_CLIENT || sl->state == EXT_BUF_RETIRING) &&
                !sl->consumed_called) {
                memcpy(pic_copy, sl->saved_dec_pic, sizeof(pic_copy));
                sl->consumed_called = 1;
                need_consume = 1;
            }
            sl->state = EXT_BUF_RETIRING;
        }
        pthread_mutex_unlock(&sess->buf_mu);

        if (need_consume && sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_pic_consumed) {
            (void)sess->ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, pic_copy);
        }
    }

    /* Step 3b: Synchronously reset hardware InputQueue BEFORE any MEMUNMAP_IOVA!
     * R3.4 B+C+D-2: On a non-destroy unload of the active pool while a live GOP/DPB exists,
     * InputQueueReset alone does NOT release active DPB references to old IOVAs; force full
     * release+reinit BEFORE Step 4 MEMUNMAP_IOVA so HW never accesses unmapped IOVAs (-256).
     * Pre-decode HDRS_RDY / CODECCONFIG upgrades (in_flight == 0 && dec_pics_emitted == 0)
     * keep the fast reset_iq_for_reconfig path (falling back to release+reinit on error). */
    uint64_t emitted_now = __atomic_load_n(&sess->dec_pics_emitted, __ATOMIC_ACQUIRE);
    int live_dpb_active = (pool_gen != 0xFFFFFFFFu &&
                           pool_gen == sess->active_pool_gen &&
                           sess->hw_dec_hdrs_ready &&
                           (sess->hw_dec_in_flight > 0u || emitted_now > 0ULL))
                              ? 1 : 0;
    int reset_rc = 0;
    int reinit_rc = 0;
    int did_reinit = 0;
    if (pool_gen == 0xFFFFFFFFu &&
        (sess->hw_dec_inst != NULL || sess->hw_dwl_inst != NULL)) {
        /* MOD04-R3: Full-pool teardown (e.g. OMX close_vpu_session_cli_locked calling
         * unreg_out_pool(0xFFFFFFFFu) right before destroy_session). OS4 libvpudec.so
         * VCDecGetBufferInfo does NOT release queued buffers when release_buffer == 0,
         * and live DPB / async VCMD jobs may still reference these IOVAs. Release the
         * decoder instance strictly BEFORE Step 4 MEMUNMAP_IOVA so SMMU never faults! */
        dijun_vpu_hw_logf(sess->ctx,
                          "unreg_out_pool full_teardown sid=%u in_flight=%u emitted=%llu -> release_before_unmap",
                          sess->session_id, sess->hw_dec_in_flight,
                          (unsigned long long)emitted_now);
        dijun_vpu_hw_dec_release_session(sess->ctx, sess);
        sess->hdr_sent_to_hw = 0;
        sess->hw_dec_hdrs_ready = 0;
        sess->hw_dec_in_flight = 0u;
        sess->has_eos_peek_pic = 0;
    } else if (live_dpb_active) {
        dijun_vpu_hw_logf(sess->ctx,
                          "unreg_out_pool live_dpb sid=%u gen=%u in_flight=%u emitted=%llu -> release+reinit",
                          sess->session_id, pool_gen, sess->hw_dec_in_flight,
                          (unsigned long long)emitted_now);
        dijun_vpu_hw_dec_release_session(sess->ctx, sess);
        sess->hdr_sent_to_hw = 0;
        sess->hw_dec_hdrs_ready = 0;
        sess->hw_dec_in_flight = 0u;
        sess->has_eos_peek_pic = 0;
        reinit_rc = dijun_vpu_hw_dec_init_session(sess->ctx, sess);
        did_reinit = 1;
        if (reinit_rc != 0) {
            dijun_vpu_hw_logf(sess->ctx,
                              "unreg_out_pool live_dpb reinit failed rc=%d sid=%u gen=%u",
                              reinit_rc, sess->session_id, pool_gen);
        }
    } else {
        reset_rc = dijun_vpu_hw_dec_reset_iq_for_reconfig(sess);
        /* MOD04-R3: OS4 libvpudec.so::VCDecGetBufferInfo does NOT release queued buffers when
         * release_buffer == 0 (e.g. post_headroom_short before first decode). If ANY slot about
         * to be unmapped in Step 4 is still referenced inside hw_dec_inst's queue, force full
         * release+reinit BEFORE Step 4 MEMUNMAP_IOVA so HW never DMAs into unmapped IOVAs! */
        uint32_t stale_in_hw = 0u;
        if (sess->hw_dec_inst != NULL) {
            pthread_mutex_lock(&sess->buf_mu);
            for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
                const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
                if (sl->state != EXT_BUF_FREE && sl->in_hw_queue != 0u &&
                    (sl->pool_gen == pool_gen || sl->state == EXT_BUF_RETIRING)) {
                    stale_in_hw++;
                }
            }
            pthread_mutex_unlock(&sess->buf_mu);
        }
        if (reset_rc != 0 || stale_in_hw > 0u) {
            dijun_vpu_hw_logf(sess->ctx,
                              "unreg_out_pool reset_iq fallback rc=%d stale_in_hw=%u sid=%u gen=%u -> release+reinit",
                              reset_rc, stale_in_hw, sess->session_id, pool_gen);
            dijun_vpu_hw_dec_release_session(sess->ctx, sess);
            sess->hdr_sent_to_hw = 0;
            sess->hw_dec_hdrs_ready = 0;
            sess->hw_dec_in_flight = 0u;
            sess->has_eos_peek_pic = 0;
            reinit_rc = dijun_vpu_hw_dec_init_session(sess->ctx, sess);
            did_reinit = 1;
            if (reinit_rc != 0) {
                dijun_vpu_hw_logf(sess->ctx,
                                  "unreg_out_pool reinit failed rc=%d sid=%u gen=%u",
                                  reinit_rc, sess->session_id, pool_gen);
            }
        }
    }
    sess->ext_iq_reset_done = 1;

    /* Step 4: Safe MEMUNMAP_IOVA -> close(local_fd) -> FREE under sess->buf_mu */
    int unmapped = 0;
    pthread_mutex_lock(&sess->buf_mu);
    if (pool_gen == 0xFFFFFFFFu) {
        /* Release cached input bitstream mmaps and IOVAs immediately on full teardown */
        flush_fd_mmap_cache_locked(sess);
        flush_enc_cache_locked(sess);
    }
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE &&
            (pool_gen == 0xFFFFFFFFu || sl->pool_gen == pool_gen || sl->state == EXT_BUF_RETIRING)) {
            unmap_and_close_slot_locked(sess, sl);
            unmapped++;
        } else if (did_reinit && sl->state == EXT_BUF_IN_DECODER) {
            memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
            reset_slot_dwl_desc_locked(sl);
            sl->state = EXT_BUF_REGISTERED;
            sl->consumed_called = 0;
            sl->in_hw_queue = 0u;
        } else if (did_reinit && sl->state == EXT_BUF_OWNED_BY_CLIENT) {
            /* MOD04-R3: Old hw_dec_inst was already released; NEVER invoke VCDecPictureConsumed
             * on the new hw_dec_inst with stale saved_dec_pic (prevents cross-instance UAF). */
            memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
            reset_slot_dwl_desc_locked(sl);
            sl->consumed_called = 1;
            sl->in_hw_queue = 0u;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);

    dijun_vpu_hw_logf(sess->ctx,
                      "unreg_out_pool summary: sid=%u gen=%u unmapped=%d active_gen=%u reset_rc=%d reinit_rc=%d live_dpb=%d",
                      sess->session_id, pool_gen, unmapped, sess->active_pool_gen,
                      reset_rc, reinit_rc, live_dpb_active);

    pthread_mutex_unlock(&sess->op_mu);
    return (reinit_rc != 0) ? reinit_rc : unmapped;
}
