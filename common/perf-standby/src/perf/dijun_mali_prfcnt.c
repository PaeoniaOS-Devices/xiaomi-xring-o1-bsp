/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mali_prfcnt.c -- Direct Mali Immortalis-G925 KINSTR_PRFCNT 8-counter collector.
 *
 * Independent pure-C11 implementation with strict bounds validation, overflow-safe
 * allocation, single cleanup path (fd_delta == 0), and optional standalone CLI probe
 * when compiled with -DDIJUN_MALI_PRFCNT_PROBE_MAIN.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_mali_prfcnt.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define DIJUN_PRFCNT_MAX_EINTR_RETRIES  4U
#define DIJUN_PRFCNT_MAX_DRAIN_SLOTS    32U
#define DIJUN_PRFCNT_MAX_PERIODIC_DRAIN 64U
#define DIJUN_PRFCNT_MIN_PERIOD_NS      100000ULL /* 100 us kernel floor */
#define DIJUN_PRFCNT_INIT_MAGIC         0x444A4D50U /* "DJMP" */

static int default_open_fn(const char *path, int flags, void *user)
{
    (void)user;
    return open(path, flags);
}

static int default_close_fn(int fd, void *user)
{
    (void)user;
    return close(fd);
}

static int default_ioctl_fn(int fd, unsigned long req, void *arg, void *user)
{
    (void)user;
    return ioctl(fd, req, arg);
}

static void *default_mmap_fn(void *addr, size_t length, int prot, int flags,
                             int fd, off_t offset, void *user)
{
    (void)user;
    return mmap(addr, length, prot, flags, fd, offset);
}

static int default_munmap_fn(void *addr, size_t length, void *user)
{
    (void)user;
    return munmap(addr, length);
}

static int default_poll_fn(struct pollfd *fds, nfds_t nfds, int timeout_ms, void *user)
{
    (void)user;
    return poll(fds, nfds, timeout_ms);
}

static int call_ioctl_retry(const dijun_mali_prfcnt_ops_t *ops, int fd,
                            unsigned long req, void *arg)
{
    for (unsigned i = 0; i < DIJUN_PRFCNT_MAX_EINTR_RETRIES; i++) {
        errno = 0;
        int rc = ops->ioctl_fn(fd, req, arg, ops->user);
        if (rc >= 0) {
            return rc;
        }
        int err = (errno != 0) ? errno : EIO;
        if (err == EINTR) {
            continue;
        }
        return -err;
    }
    return -EINTR;
}

static int call_poll_retry(const dijun_mali_prfcnt_ops_t *ops, struct pollfd *fds,
                           nfds_t nfds, int timeout_ms)
{
    for (unsigned i = 0; i < DIJUN_PRFCNT_MAX_EINTR_RETRIES; i++) {
        errno = 0;
        int rc = ops->poll_fn(fds, nfds, timeout_ms, ops->user);
        if (rc >= 0) {
            return rc;
        }
        int err = (errno != 0) ? errno : EIO;
        if (err == EINTR) {
            continue;
        }
        return -err;
    }
    return -EINTR;
}

uint64_t dijun_mali_prfcnt_add_sat_u64(uint64_t a, uint64_t b)
{
    if (UINT64_MAX - a < b) {
        return UINT64_MAX;
    }
    return a + b;
}

uint64_t dijun_mali_prfcnt_wrap_delta(uint64_t prev, uint64_t cur, bool is_32bit)
{
    if (is_32bit) {
        uint32_t p32 = (uint32_t)(prev & 0xFFFFFFFFULL);
        uint32_t c32 = (uint32_t)(cur & 0xFFFFFFFFULL);
        return (uint64_t)(uint32_t)(c32 - p32);
    }
    return cur - prev;
}

static void set_counter_bit(uint64_t mask[2], uint16_t num_values, uint32_t idx)
{
    if (idx >= (uint32_t)num_values || idx >= DIJUN_MALI_PRFCNT_MAX_VALUES_PER_BLK) {
        return;
    }
    if (idx < 64U) {
        mask[0] |= (1ULL << idx);
    } else {
        mask[1] |= (1ULL << (idx - 64U));
    }
}

void dijun_mali_prfcnt_build_block_mask(uint8_t block_type,
                                        uint16_t num_values,
                                        const uint64_t avail_mask[2],
                                        uint64_t out_mask[2])
{
    out_mask[0] = 0ULL;
    out_mask[1] = 0ULL;

    if (num_values == 0U || num_values > DIJUN_MALI_PRFCNT_MAX_VALUES_PER_BLK) {
        return;
    }

    switch (block_type) {
    case DIJUN_PRFCNT_BLOCK_TYPE_FE:
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_GPU_ACTIVE);
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_CACHE_FLUSH_CYCLES);
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_ITER_FRAG_ACTIVE);
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_ITER_TILER_ACTIVE);
        break;
    case DIJUN_PRFCNT_BLOCK_TYPE_TILER:
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_OOM_STALL);
        break;
    case DIJUN_PRFCNT_BLOCK_TYPE_MEMORY:
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_L2_EXT_READ_BEATS);
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_L2_EXT_WRITE_BEATS);
        break;
    case DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE:
        set_counter_bit(out_mask, num_values, DIJUN_MALI_G925_IDX_SHADER_CORE_ACTIVE);
        break;
    default:
        break;
    }

    if (avail_mask != NULL) {
        out_mask[0] &= avail_mask[0];
        out_mask[1] &= avail_mask[1];
    }
}

static void reset_session_fields_locked(dijun_mali_prfcnt_t *ctx)
{
    ctx->mali_fd = -1;
    ctx->prfcnt_fd = -1;
    ctx->mmap_base = NULL;
    ctx->mmap_size = 0U;
    ctx->metadata_item_size = 0U;
    ctx->uk_major = 0U;
    ctx->uk_minor = 0U;
    ctx->mode = 0U;
    ctx->period_ns = 0ULL;
    ctx->started = false;
    ctx->open_ok = false;
    ctx->scope_supported = false;
    ctx->clock_domains = 0U;
    memset(ctx->blocks, 0, sizeof(ctx->blocks));
    memset(&ctx->ops, 0, sizeof(ctx->ops));
    ctx->ops.open_fn = default_open_fn;
    ctx->ops.close_fn = default_close_fn;
    ctx->ops.ioctl_fn = default_ioctl_fn;
    ctx->ops.mmap_fn = default_mmap_fn;
    ctx->ops.munmap_fn = default_munmap_fn;
    ctx->ops.poll_fn = default_poll_fn;
    ctx->samples_ok = 0ULL;
    ctx->samples_eagain = 0ULL;
    ctx->samples_overflow = 0ULL;
    ctx->samples_error = 0ULL;
    ctx->samples_malformed = 0ULL;
    ctx->last_seq = 0ULL;
    ctx->last_errno = 0;
}

void dijun_mali_prfcnt_init(dijun_mali_prfcnt_t *ctx)
{
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    (void)pthread_mutex_init(&ctx->lock, NULL);
    ctx->init_magic = DIJUN_PRFCNT_INIT_MAGIC;
    reset_session_fields_locked(ctx);
}

void dijun_mali_prfcnt_cfg_default(dijun_mali_prfcnt_cfg_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->dev_path = DIJUN_MALI_DEFAULT_DEV_PATH;
    cfg->mode = (uint8_t)DIJUN_PRFCNT_MODE_MANUAL;
    cfg->period_ns = 0ULL;
    cfg->cumulative_32bit = false;
    cfg->ops = NULL;
}

static bool enum_item_is_zero_sentinel(const struct dijun_prfcnt_enum_item *it)
{
    if (it->hdr.item_type != DIJUN_FLEX_LIST_TYPE_NONE || it->hdr.item_version != 0U) {
        return false;
    }
    const uint8_t *raw = (const uint8_t *)&it->u;
    for (size_t i = 0; i < sizeof(it->u); i++) {
        if (raw[i] != 0U) {
            return false;
        }
    }
    return true;
}

static int run_handshake_and_set_flags(dijun_mali_prfcnt_t *ctx)
{
    struct dijun_kbase_ioctl_version_check ver;
    memset(&ver, 0, sizeof(ver));
    ver.major = DIJUN_BASE_UK_VERSION_MAJOR;
    ver.minor = DIJUN_BASE_UK_VERSION_MINOR;

    int rc = call_ioctl_retry(&ctx->ops, ctx->mali_fd,
                              DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF, &ver);
    if (rc < 0) {
        return rc;
    }
    if (ver.major != DIJUN_BASE_UK_VERSION_MAJOR) {
        return -EPROTONOSUPPORT;
    }
    ctx->uk_major = ver.major;
    ctx->uk_minor = ver.minor;

    struct dijun_kbase_ioctl_set_flags sf;
    memset(&sf, 0, sizeof(sf));
    sf.create_flags = DIJUN_BASE_CONTEXT_SYSTEM_MONITOR_SUBMIT_DIS;
    rc = call_ioctl_retry(&ctx->ops, ctx->mali_fd, DIJUN_KBASE_IOCTL_SET_FLAGS, &sf);
    if (rc < 0) {
        return rc;
    }
    return 0;
}

static int run_enum_info(dijun_mali_prfcnt_t *ctx)
{
    struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info ei;
    memset(&ei, 0, sizeof(ei));

    /* Stage 1: query item size & count */
    int rc = call_ioctl_retry(&ctx->ops, ctx->mali_fd,
                              DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO, &ei);
    if (rc < 0) {
        return rc;
    }
    if (ei.info_item_size < sizeof(struct dijun_prfcnt_enum_item) ||
        ei.info_item_size > DIJUN_MALI_PRFCNT_MAX_ITEM_SIZE ||
        ei.info_item_count < 2U ||
        ei.info_item_count > DIJUN_MALI_PRFCNT_MAX_ENUM_ITEMS) {
        return -EBADMSG;
    }

    size_t item_sz = (size_t)ei.info_item_size;
    size_t item_cnt = (size_t)ei.info_item_count;
    if (item_sz > (SIZE_MAX / item_cnt)) {
        return -EOVERFLOW;
    }
    size_t total_bytes = item_sz * item_cnt;
    uint8_t *buf = (uint8_t *)calloc(1U, total_bytes);
    if (!buf) {
        return -ENOMEM;
    }

    /* Stage 2: populate enumeration stream */
    ei.info_list_ptr = (uint64_t)(uintptr_t)buf;
    rc = call_ioctl_retry(&ctx->ops, ctx->mali_fd,
                          DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO, &ei);
    if (rc < 0) {
        free(buf);
        return rc;
    }

    /* Validate final sentinel item */
    struct dijun_prfcnt_enum_item last_it;
    memcpy(&last_it, buf + (item_cnt - 1U) * item_sz, sizeof(last_it));
    if (!enum_item_is_zero_sentinel(&last_it)) {
        free(buf);
        return -EBADMSG;
    }

    bool mode_req_ok = false;
    bool enable_req_ok = false;
    ctx->scope_supported = false;
    ctx->clock_domains = 0U;
    memset(ctx->blocks, 0, sizeof(ctx->blocks));

    /*
     * Parse items [0 .. item_cnt - 2].
     * Remember: PRFCNT_ENUM_TYPE_BLOCK == 0 == FLEX_LIST_TYPE_NONE, so we MUST NOT
     * stop on item_type == 0 here; instead distinguish blocks by item_count bounds
     * and non-zero block descriptor fields.
     */
    for (size_t i = 0; i < item_cnt - 1U; i++) {
        struct dijun_prfcnt_enum_item it;
        memcpy(&it, buf + i * item_sz, sizeof(it));
        if (it.hdr.item_version > DIJUN_PRFCNT_READER_API_VERSION) {
            free(buf);
            return -EPROTONOSUPPORT;
        }
        if (it.hdr.item_type == DIJUN_PRFCNT_ENUM_TYPE_REQUEST) {
            if (it.u.request.request_item_type == DIJUN_PRFCNT_REQUEST_MODE &&
                (it.u.request.versions_mask & 1U) != 0U) {
                mode_req_ok = true;
            } else if (it.u.request.request_item_type == DIJUN_PRFCNT_REQUEST_ENABLE &&
                       (it.u.request.versions_mask & 1U) != 0U) {
                enable_req_ok = true;
            } else if (it.u.request.request_item_type == DIJUN_PRFCNT_REQUEST_SCOPE &&
                       (it.u.request.versions_mask & 1U) != 0U) {
                ctx->scope_supported = true;
            }
        } else if (it.hdr.item_type == DIJUN_PRFCNT_ENUM_TYPE_SAMPLE_INFO) {
            if (it.u.sample_info.num_clock_domains > DIJUN_PRFCNT_MAX_REPORTED_DOMAINS) {
                free(buf);
                return -EBADMSG;
            }
            ctx->clock_domains = it.u.sample_info.num_clock_domains;
        } else if (it.hdr.item_type == DIJUN_PRFCNT_ENUM_TYPE_BLOCK) {
            if (enum_item_is_zero_sentinel(&it)) {
                /* Premature zero sentinel before item_cnt - 1 -> reject malformed stream */
                free(buf);
                return -EBADMSG;
            }
            const struct dijun_prfcnt_enum_block_counter *bc = &it.u.block_counter;
            if (bc->num_values == 0U || bc->num_values > DIJUN_MALI_PRFCNT_MAX_VALUES_PER_BLK) {
                free(buf);
                return -EBADMSG;
            }
            if (bc->block_type < DIJUN_MALI_PRFCNT_CORE_BLOCK_TYPES &&
                bc->set == (uint8_t)DIJUN_PRFCNT_SET_PRIMARY &&
                bc->num_instances > 0U) {
                dijun_mali_prfcnt_block_info_t *dst = &ctx->blocks[bc->block_type];
                dst->present = true;
                dst->set = bc->set;
                dst->num_instances = bc->num_instances;
                dst->num_values = bc->num_values;
                dst->avail_mask[0] = bc->counter_mask[0];
                dst->avail_mask[1] = bc->counter_mask[1];
                dijun_mali_prfcnt_build_block_mask(bc->block_type, bc->num_values,
                                                   bc->counter_mask, dst->requested_mask);
            }
        } else {
            free(buf);
            return -EBADMSG;
        }
    }

    free(buf);

    if (!mode_req_ok || !enable_req_ok) {
        return -EOPNOTSUPP;
    }
    /* Require at least FE + SHADER_CORE blocks to yield meaningful GPU telemetry */
    if (!ctx->blocks[DIJUN_PRFCNT_BLOCK_TYPE_FE].present ||
        !ctx->blocks[DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE].present) {
        return -ENODEV;
    }
    return 0;
}

static int run_setup_and_mmap(dijun_mali_prfcnt_t *ctx, const dijun_mali_prfcnt_cfg_t *cfg)
{
    struct dijun_prfcnt_request_item reqs[8];
    memset(reqs, 0, sizeof(reqs));
    size_t nreq = 0U;

    /* 1. MODE request */
    reqs[nreq].hdr.item_type = DIJUN_PRFCNT_REQUEST_TYPE_MODE;
    reqs[nreq].hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    if (cfg->mode == (uint8_t)DIJUN_PRFCNT_MODE_PERIODIC) {
        uint64_t p_ns = cfg->period_ns;
        if (p_ns < DIJUN_PRFCNT_MIN_PERIOD_NS) {
            p_ns = DIJUN_PRFCNT_MIN_PERIOD_NS;
        }
        reqs[nreq].u.req_mode.mode = (uint8_t)DIJUN_PRFCNT_MODE_PERIODIC;
        reqs[nreq].u.req_mode.mode_config.periodic.period_ns = p_ns;
        ctx->mode = (uint8_t)DIJUN_PRFCNT_MODE_PERIODIC;
        ctx->period_ns = p_ns;
    } else {
        reqs[nreq].u.req_mode.mode = (uint8_t)DIJUN_PRFCNT_MODE_MANUAL;
        reqs[nreq].u.req_mode.mode_config.periodic.period_ns = 0ULL;
        ctx->mode = (uint8_t)DIJUN_PRFCNT_MODE_MANUAL;
        ctx->period_ns = 0ULL;
    }
    nreq++;

    /* 2. Optional SCOPE request (only if advertised by ENUM_INFO) */
    if (ctx->scope_supported) {
        reqs[nreq].hdr.item_type = DIJUN_PRFCNT_REQUEST_TYPE_SCOPE;
        reqs[nreq].hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
        reqs[nreq].u.req_scope.scope = (uint8_t)DIJUN_PRFCNT_SCOPE_GLOBAL;
        nreq++;
    }

    /* 3. ENABLE requests for present core blocks with non-zero 8-counter masks */
    size_t enabled_blocks = 0U;
    for (uint8_t bt = 0U; bt < DIJUN_MALI_PRFCNT_CORE_BLOCK_TYPES; bt++) {
        const dijun_mali_prfcnt_block_info_t *bi = &ctx->blocks[bt];
        if (!bi->present || (bi->requested_mask[0] == 0ULL && bi->requested_mask[1] == 0ULL)) {
            continue;
        }
        reqs[nreq].hdr.item_type = DIJUN_PRFCNT_REQUEST_TYPE_ENABLE;
        reqs[nreq].hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
        reqs[nreq].u.req_enable.block_type = bt;
        reqs[nreq].u.req_enable.set = bi->set;
        reqs[nreq].u.req_enable.enable_mask[0] = bi->requested_mask[0];
        reqs[nreq].u.req_enable.enable_mask[1] = bi->requested_mask[1];
        nreq++;
        enabled_blocks++;
    }
    if (enabled_blocks == 0U) {
        return -ENOENT;
    }

    /* 4. Terminating sentinel item (mandatory in mali_kbase_kinstr_prfcnt.c) */
    reqs[nreq].hdr.item_type = DIJUN_FLEX_LIST_TYPE_NONE;
    reqs[nreq].hdr.item_version = 0U;
    nreq++;

    union dijun_kbase_ioctl_kinstr_prfcnt_setup setup;
    memset(&setup, 0, sizeof(setup));
    setup.in.request_item_count = (uint32_t)nreq;
    setup.in.request_item_size = (uint32_t)sizeof(struct dijun_prfcnt_request_item);
    setup.in.requests_ptr = (uint64_t)(uintptr_t)reqs;

    int fd = call_ioctl_retry(&ctx->ops, ctx->mali_fd,
                              DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP, &setup);
    if (fd < 0) {
        return fd;
    }
    ctx->prfcnt_fd = fd;

    if (setup.out.prfcnt_metadata_item_size < sizeof(struct dijun_prfcnt_metadata) ||
        setup.out.prfcnt_metadata_item_size > DIJUN_MALI_PRFCNT_MAX_ITEM_SIZE ||
        setup.out.prfcnt_mmap_size_bytes < setup.out.prfcnt_metadata_item_size ||
        setup.out.prfcnt_mmap_size_bytes > DIJUN_MALI_PRFCNT_MAX_MMAP_BYTES) {
        return -EBADMSG;
    }

    ctx->metadata_item_size = setup.out.prfcnt_metadata_item_size;
    ctx->mmap_size = (size_t)setup.out.prfcnt_mmap_size_bytes;

    errno = 0;
    void *base = ctx->ops.mmap_fn(NULL, ctx->mmap_size, PROT_READ, MAP_SHARED,
                                  ctx->prfcnt_fd, 0, ctx->ops.user);
    if (base == NULL || base == MAP_FAILED) {
        int err = (errno != 0) ? errno : ENOMEM;
        ctx->mmap_base = NULL;
        ctx->mmap_size = 0U;
        return -err;
    }
    ctx->mmap_base = base;

    struct dijun_prfcnt_control_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.cmd = (uint16_t)DIJUN_PRFCNT_CONTROL_CMD_START;
    cmd.user_data = 0x444A5043ULL; /* "DJPC" */
    int rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                              DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD, &cmd);
    if (rc < 0) {
        return rc;
    }
    ctx->started = true;
    return 0;
}

static void close_locked(dijun_mali_prfcnt_t *ctx)
{
    if (ctx->started && ctx->prfcnt_fd >= 0 && ctx->ops.ioctl_fn != NULL) {
        struct dijun_prfcnt_control_cmd stop_cmd;
        memset(&stop_cmd, 0, sizeof(stop_cmd));
        stop_cmd.cmd = (uint16_t)DIJUN_PRFCNT_CONTROL_CMD_STOP;
        (void)call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                               DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD, &stop_cmd);
    }
    ctx->started = false;
    ctx->open_ok = false;

    if (ctx->mmap_base != NULL && ctx->mmap_size > 0U && ctx->ops.munmap_fn != NULL) {
        (void)ctx->ops.munmap_fn(ctx->mmap_base, ctx->mmap_size, ctx->ops.user);
    }
    ctx->mmap_base = NULL;
    ctx->mmap_size = 0U;

    if (ctx->prfcnt_fd >= 0 && ctx->ops.close_fn != NULL) {
        (void)ctx->ops.close_fn(ctx->prfcnt_fd, ctx->ops.user);
    }
    ctx->prfcnt_fd = -1;

    if (ctx->mali_fd >= 0 && ctx->ops.close_fn != NULL) {
        (void)ctx->ops.close_fn(ctx->mali_fd, ctx->ops.user);
    }
    ctx->mali_fd = -1;
}

int dijun_mali_prfcnt_open(dijun_mali_prfcnt_t *ctx, const dijun_mali_prfcnt_cfg_t *cfg)
{
    if (!ctx) {
        return -EINVAL;
    }
    if (ctx->init_magic != DIJUN_PRFCNT_INIT_MAGIC) {
        dijun_mali_prfcnt_init(ctx);
    }

    pthread_mutex_lock(&ctx->lock);
    close_locked(ctx);
    reset_session_fields_locked(ctx);

    dijun_mali_prfcnt_cfg_t local_cfg;
    dijun_mali_prfcnt_cfg_default(&local_cfg);
    if (cfg != NULL) {
        local_cfg = *cfg;
        if (!local_cfg.dev_path || local_cfg.dev_path[0] == '\0') {
            local_cfg.dev_path = DIJUN_MALI_DEFAULT_DEV_PATH;
        }
        if (local_cfg.ops != NULL) {
            if (local_cfg.ops->open_fn)   ctx->ops.open_fn   = local_cfg.ops->open_fn;
            if (local_cfg.ops->close_fn)  ctx->ops.close_fn  = local_cfg.ops->close_fn;
            if (local_cfg.ops->ioctl_fn)  ctx->ops.ioctl_fn  = local_cfg.ops->ioctl_fn;
            if (local_cfg.ops->mmap_fn)   ctx->ops.mmap_fn   = local_cfg.ops->mmap_fn;
            if (local_cfg.ops->munmap_fn) ctx->ops.munmap_fn = local_cfg.ops->munmap_fn;
            if (local_cfg.ops->poll_fn)   ctx->ops.poll_fn   = local_cfg.ops->poll_fn;
            ctx->ops.user = local_cfg.ops->user;
        }
    }

    errno = 0;
    int fd = ctx->ops.open_fn(local_cfg.dev_path, O_RDWR | O_CLOEXEC, ctx->ops.user);
    if (fd < 0) {
        int err = (errno != 0) ? errno : ENOENT;
        ctx->last_errno = err;
        pthread_mutex_unlock(&ctx->lock);
        return -err;
    }
    ctx->mali_fd = fd;

    int rc = run_handshake_and_set_flags(ctx);
    if (rc < 0) {
        ctx->last_errno = -rc;
        close_locked(ctx);
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    rc = run_enum_info(ctx);
    if (rc < 0) {
        ctx->last_errno = -rc;
        close_locked(ctx);
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    rc = run_setup_and_mmap(ctx, &local_cfg);
    if (rc < 0) {
        ctx->last_errno = -rc;
        close_locked(ctx);
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    ctx->open_ok = true;
    ctx->last_errno = 0;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

void dijun_mali_prfcnt_close(dijun_mali_prfcnt_t *ctx)
{
    if (!ctx || ctx->init_magic != DIJUN_PRFCNT_INIT_MAGIC) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    close_locked(ctx);
    pthread_mutex_unlock(&ctx->lock);
}

void dijun_mali_prfcnt_destroy(dijun_mali_prfcnt_t *ctx)
{
    if (!ctx || ctx->init_magic != DIJUN_PRFCNT_INIT_MAGIC) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    close_locked(ctx);
    ctx->init_magic = 0U;
    pthread_mutex_unlock(&ctx->lock);
    (void)pthread_mutex_destroy(&ctx->lock);
}

bool dijun_mali_prfcnt_is_open(dijun_mali_prfcnt_t *ctx)
{
    if (!ctx || ctx->init_magic != DIJUN_PRFCNT_INIT_MAGIC) {
        return false;
    }
    pthread_mutex_lock(&ctx->lock);
    bool open_ok = ctx->open_ok;
    pthread_mutex_unlock(&ctx->lock);
    return open_ok;
}

void dijun_mali_prfcnt_get_stats(dijun_mali_prfcnt_t *ctx,
                                 bool *out_open_ok,
                                 uint64_t *out_samples_ok)
{
    if (out_open_ok) *out_open_ok = false;
    if (out_samples_ok) *out_samples_ok = 0ULL;
    if (!ctx || ctx->init_magic != DIJUN_PRFCNT_INIT_MAGIC) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    if (out_open_ok) *out_open_ok = ctx->open_ok;
    if (out_samples_ok) *out_samples_ok = ctx->samples_ok;
    pthread_mutex_unlock(&ctx->lock);
}

static uint32_t ratio_permille_u64(uint64_t num, uint64_t den)
{
    if (den == 0ULL || num == 0ULL) {
        return 0U;
    }
    if (num >= den) {
        return 1000U;
    }
    /* Avoid overflow in num * 1000 when num is huge */
    if (num > (UINT64_MAX / 1000ULL)) {
        uint64_t scaled = (num / 1000ULL);
        uint64_t den_s = (den / 1000ULL);
        if (den_s == 0ULL) {
            return 1000U;
        }
        uint64_t r = (scaled * 1000ULL) / den_s;
        return (r > 1000ULL) ? 1000U : (uint32_t)r;
    }
    uint64_t r = (num * 1000ULL) / den;
    return (r > 1000ULL) ? 1000U : (uint32_t)r;
}

static uint64_t read_u64_unaligned(const uint8_t *base, size_t off)
{
    uint64_t v = 0ULL;
    memcpy(&v, base + off, sizeof(v));
    return v;
}

static int parse_mapped_sample(dijun_mali_prfcnt_t *ctx,
                               const struct dijun_prfcnt_sample_access *acc,
                               uint64_t cur_gpu_freq_hz,
                               dijun_mali_prfcnt_sample_t *out)
{
    if (!ctx || !acc || !out || !ctx->mmap_base || ctx->mmap_size == 0U ||
        ctx->metadata_item_size < sizeof(struct dijun_prfcnt_metadata)) {
        return -EINVAL;
    }

    const uint8_t *base = (const uint8_t *)ctx->mmap_base;
    const size_t mmap_sz = ctx->mmap_size;
    const size_t stride = (size_t)ctx->metadata_item_size;

    if (acc->sample_offset_bytes >= (uint64_t)mmap_sz) {
        return -EBADMSG;
    }
    size_t off = (size_t)acc->sample_offset_bytes;
    if ((off & 3U) != 0U || (mmap_sz - off) < stride) {
        return -EBADMSG;
    }

    dijun_mali_prfcnt_sample_t res;
    memset(&res, 0, sizeof(res));

    bool saw_sample_md = false;
    bool saw_sentinel = false;
    size_t min_val_off = mmap_sz;

    for (unsigned step = 0U; step < DIJUN_MALI_PRFCNT_MAX_META_ITEMS; step++) {
        if (off >= min_val_off || (min_val_off - off) < stride) {
            return -EBADMSG;
        }
        struct dijun_prfcnt_metadata md;
        memcpy(&md, base + off, sizeof(md));
        off += stride;

        if (md.hdr.item_type == DIJUN_FLEX_LIST_TYPE_NONE) {
            if (md.hdr.item_version != 0U) {
                return -EBADMSG;
            }
            saw_sentinel = true;
            break;
        }
        if (md.hdr.item_version > DIJUN_PRFCNT_READER_API_VERSION) {
            return -EPROTONOSUPPORT;
        }

        if (step == 0U) {
            if (md.hdr.item_type != DIJUN_PRFCNT_SAMPLE_META_TYPE_SAMPLE) {
                return -EBADMSG;
            }
            if (md.u.sample_md.seq != acc->sequence) {
                return -EBADMSG;
            }
            saw_sample_md = true;
            res.seq = md.u.sample_md.seq;
            res.timestamp_start_ns = md.u.sample_md.timestamp_start;
            res.timestamp_end_ns = md.u.sample_md.timestamp_end;
            res.dt_ns = (res.timestamp_end_ns >= res.timestamp_start_ns)
                            ? (res.timestamp_end_ns - res.timestamp_start_ns)
                            : 0ULL;
            res.sample_flags = md.u.sample_md.flags;
            if ((res.sample_flags & DIJUN_PRFCNT_SAMPLE_FLAG_OVERFLOW) != 0U) {
                ctx->samples_overflow++;
            }
            if ((res.sample_flags & DIJUN_PRFCNT_SAMPLE_FLAG_ERROR) != 0U) {
                ctx->samples_error++;
            }
        } else if (md.hdr.item_type == DIJUN_PRFCNT_SAMPLE_META_TYPE_CLOCK) {
            uint32_t nd = md.u.clock_md.num_domains;
            if (nd > DIJUN_PRFCNT_MAX_REPORTED_DOMAINS) {
                return -EBADMSG;
            }
            res.clock_domains = nd;
            if (nd >= 1U) {
                res.gpu_cycles = md.u.clock_md.cycles[0];
            }
            if (nd >= 2U && md.u.clock_md.cycles[1] > 0ULL) {
                res.sc_cycles = md.u.clock_md.cycles[1];
            } else {
                res.sc_cycles = res.gpu_cycles;
            }
        } else if (md.hdr.item_type == DIJUN_PRFCNT_SAMPLE_META_TYPE_BLOCK) {
            const struct dijun_prfcnt_block_metadata *bm = &md.u.block_md;
            if (bm->block_type >= DIJUN_MALI_PRFCNT_CORE_BLOCK_TYPES) {
                continue;
            }
            const dijun_mali_prfcnt_block_info_t *bi = &ctx->blocks[bm->block_type];
            if (!bi->present || bi->num_values == 0U ||
                bi->num_values > DIJUN_MALI_PRFCNT_MAX_VALUES_PER_BLK) {
                continue;
            }
            /* Strict bounds & 8-byte alignment check on values_offset */
            size_t val_bytes = (size_t)bi->num_values * sizeof(uint64_t);
            size_t voff = (size_t)bm->values_offset;
            if ((voff & 7U) != 0U || voff >= mmap_sz || (mmap_sz - voff) < val_bytes || voff < off) {
                return -EBADMSG;
            }
            if (voff < min_val_off) {
                min_val_off = voff;
            }
            /* Skip blocks unavailable to VM or running in protected content mode */
            if ((bm->block_state & (DIJUN_PRFCNT_BLOCK_STATE_UNAVAILABLE |
                                    DIJUN_PRFCNT_BLOCK_STATE_PROTECTED)) != 0U) {
                res.skipped_protected_blocks++;
                continue;
            }

            switch (bm->block_type) {
            case DIJUN_PRFCNT_BLOCK_TYPE_FE:
                if (DIJUN_MALI_G925_IDX_GPU_ACTIVE < bi->num_values) {
                    res.gpu_active = dijun_mali_prfcnt_add_sat_u64(
                        res.gpu_active,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_GPU_ACTIVE * 8U));
                }
                if (DIJUN_MALI_G925_IDX_CACHE_FLUSH_CYCLES < bi->num_values) {
                    res.cache_flush_cycles = dijun_mali_prfcnt_add_sat_u64(
                        res.cache_flush_cycles,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_CACHE_FLUSH_CYCLES * 8U));
                }
                if (DIJUN_MALI_G925_IDX_ITER_FRAG_ACTIVE < bi->num_values) {
                    res.iter_frag_active = dijun_mali_prfcnt_add_sat_u64(
                        res.iter_frag_active,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_ITER_FRAG_ACTIVE * 8U));
                }
                if (DIJUN_MALI_G925_IDX_ITER_TILER_ACTIVE < bi->num_values) {
                    res.iter_tiler_active = dijun_mali_prfcnt_add_sat_u64(
                        res.iter_tiler_active,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_ITER_TILER_ACTIVE * 8U));
                }
                break;

            case DIJUN_PRFCNT_BLOCK_TYPE_TILER:
                res.active_tiler_instances++;
                if (DIJUN_MALI_G925_IDX_OOM_STALL < bi->num_values) {
                    res.oom_stall = dijun_mali_prfcnt_add_sat_u64(
                        res.oom_stall,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_OOM_STALL * 8U));
                }
                break;

            case DIJUN_PRFCNT_BLOCK_TYPE_MEMORY:
                res.active_l2_instances++;
                if (DIJUN_MALI_G925_IDX_L2_EXT_READ_BEATS < bi->num_values) {
                    res.l2_ext_read_beats = dijun_mali_prfcnt_add_sat_u64(
                        res.l2_ext_read_beats,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_L2_EXT_READ_BEATS * 8U));
                }
                if (DIJUN_MALI_G925_IDX_L2_EXT_WRITE_BEATS < bi->num_values) {
                    res.l2_ext_write_beats = dijun_mali_prfcnt_add_sat_u64(
                        res.l2_ext_write_beats,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_L2_EXT_WRITE_BEATS * 8U));
                }
                break;

            case DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE:
                res.active_sc_instances++;
                if (DIJUN_MALI_G925_IDX_SHADER_CORE_ACTIVE < bi->num_values) {
                    res.shader_core_active = dijun_mali_prfcnt_add_sat_u64(
                        res.shader_core_active,
                        read_u64_unaligned(base, voff + DIJUN_MALI_G925_IDX_SHADER_CORE_ACTIVE * 8U));
                }
                break;

            default:
                break;
            }
        } else {
            return -EBADMSG;
        }
    }

    if (!saw_sample_md || !saw_sentinel) {
        return -EBADMSG;
    }

    /* Fallback cycle estimation if clock metadata was omitted or zero */
    uint64_t ref_top_cycles = res.gpu_cycles;
    if (ref_top_cycles == 0ULL && res.dt_ns > 0ULL && cur_gpu_freq_hz > 0ULL) {
        /* Avoid u64 overflow: (dt_ns / 1000) * (freq / 1000) / 1000 */
        uint64_t dt_us = res.dt_ns / 1000ULL;
        uint64_t freq_khz = cur_gpu_freq_hz / 1000ULL;
        if (dt_us > 0ULL && freq_khz > 0ULL && dt_us <= (UINT64_MAX / freq_khz)) {
            ref_top_cycles = (dt_us * freq_khz) / 1000ULL;
        }
    }
    if (ref_top_cycles == 0ULL) {
        ref_top_cycles = res.gpu_active;
    }
    uint64_t ref_sc_cycles = (res.sc_cycles > 0ULL) ? res.sc_cycles : ref_top_cycles;

    res.gpu_active_permille = ratio_permille_u64(res.gpu_active, ref_top_cycles);
    res.frag_iter_permille = ratio_permille_u64(res.iter_frag_active, ref_top_cycles);
    res.tiler_iter_permille = ratio_permille_u64(res.iter_tiler_active, ref_top_cycles);

    if (res.active_sc_instances > 0U && ref_sc_cycles > 0ULL) {
        uint64_t avg_sc = res.shader_core_active / (uint64_t)res.active_sc_instances;
        res.shader_active_permille = ratio_permille_u64(avg_sc, ref_sc_cycles);
    }

    /*
     * L2 external bandwidth pressure (permille):
     * Each L2 slice external AXI bus sustains ~1 read + 1 write beat per cycle peak;
     * normalizing total external beats against (gpu_active * active_l2_instances)
     * cleanly isolates memory-bandwidth-bound frames from ALU/shader-bound frames.
     */
    uint64_t l2_beats = dijun_mali_prfcnt_add_sat_u64(res.l2_ext_read_beats,
                                                      res.l2_ext_write_beats);
    uint64_t l2_slices = (res.active_l2_instances > 0U) ? (uint64_t)res.active_l2_instances : 1ULL;
    uint64_t bw_den = (res.gpu_active > 0ULL && res.gpu_active <= (UINT64_MAX / l2_slices))
                          ? (res.gpu_active * l2_slices)
                          : res.gpu_active;
    res.l2_bw_pressure_permille = ratio_permille_u64(l2_beats, bw_den);

    uint64_t stall_den = (res.gpu_active > 0ULL) ? res.gpu_active : ref_top_cycles;
    res.cache_flush_permille = ratio_permille_u64(res.cache_flush_cycles, stall_den);
    res.oom_stall_permille = ratio_permille_u64(res.oom_stall, stall_den);

    res.valid = ((res.sample_flags & DIJUN_PRFCNT_SAMPLE_FLAG_ERROR) == 0U);
    *out = res;
    return 0;
}

static int drain_stale_ring_locked(dijun_mali_prfcnt_t *ctx)
{
    struct dijun_prfcnt_control_cmd disc;
    memset(&disc, 0, sizeof(disc));
    disc.cmd = (uint16_t)DIJUN_PRFCNT_CONTROL_CMD_DISCARD;
    int rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                              DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD, &disc);
    if (rc == 0) {
        return 0;
    }

    /* Fallback if kernel/mock rejects CMD_DISCARD: drain via GET_SAMPLE + PUT_SAMPLE */
    for (unsigned i = 0; i < DIJUN_PRFCNT_MAX_DRAIN_SLOTS; i++) {
        struct dijun_prfcnt_sample_access acc;
        memset(&acc, 0, sizeof(acc));
        int grc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                   DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE, &acc);
        if (grc == -EAGAIN || grc == -EINVAL) {
            return 0;
        }
        if (grc < 0) {
            return grc;
        }
        int prc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                   DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE, &acc);
        if (prc < 0) {
            return prc;
        }
    }
    return 0;
}

int dijun_mali_prfcnt_sample(dijun_mali_prfcnt_t *ctx,
                             uint64_t cur_gpu_freq_hz,
                             dijun_mali_prfcnt_sample_t *out)
{
    if (!ctx || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (ctx->init_magic != DIJUN_PRFCNT_INIT_MAGIC) {
        return -ENODEV;
    }

    pthread_mutex_lock(&ctx->lock);
    if (!ctx->open_ok || !ctx->started || ctx->prfcnt_fd < 0 || !ctx->mmap_base) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENODEV;
    }

    if (ctx->mode == (uint8_t)DIJUN_PRFCNT_MODE_MANUAL) {
        struct dijun_prfcnt_control_cmd dump_cmd;
        memset(&dump_cmd, 0, sizeof(dump_cmd));
        dump_cmd.cmd = (uint16_t)DIJUN_PRFCNT_CONTROL_CMD_SAMPLE_SYNC;
        dump_cmd.user_data = ctx->samples_ok + 1ULL;
        int rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                  DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD, &dump_cmd);
        if (rc == -EBUSY) {
            /*
             * Ring is full (write_idx - read_idx == sample_count - 1).
             * Actively discard/drain stale buffered samples and retry once;
             * if still busy/desynced, propagate -EBUSY to trigger reconnect
             * rather than silently returning -EAGAIN (prevents permanent livelock).
             */
            int drc = drain_stale_ring_locked(ctx);
            if (drc < 0) {
                ctx->last_errno = -drc;
                pthread_mutex_unlock(&ctx->lock);
                return drc;
            }
            rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                  DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD, &dump_cmd);
        }
        if (rc < 0) {
            ctx->last_errno = -rc;
            if (rc == -EAGAIN) {
                ctx->samples_eagain++;
                pthread_mutex_unlock(&ctx->lock);
                return -EAGAIN;
            }
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }

        struct dijun_prfcnt_sample_access acc;
        memset(&acc, 0, sizeof(acc));
        rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                              DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE, &acc);
        if (rc < 0) {
            ctx->last_errno = -rc;
            /*
             * Kernel returns -EINVAL when empty (write_idx == read_idx), and -EBUSY
             * on protocol desync (read_idx != fetch_idx). Only map -EAGAIN/-EINVAL
             * to -EAGAIN; propagate -EBUSY verbatim to trigger reconnect.
             */
            if (rc == -EAGAIN || rc == -EINVAL) {
                ctx->samples_eagain++;
                pthread_mutex_unlock(&ctx->lock);
                return -EAGAIN;
            }
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }

        int parse_rc = parse_mapped_sample(ctx, &acc, cur_gpu_freq_hz, out);

        /* ALWAYS release sample slot back to kernel ring buffer even on parse error */
        int put_rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                      DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE, &acc);
        if (parse_rc < 0) {
            ctx->samples_malformed++;
            ctx->last_errno = -parse_rc;
            memset(out, 0, sizeof(*out));
            pthread_mutex_unlock(&ctx->lock);
            return parse_rc;
        }
        if (put_rc < 0) {
            ctx->last_errno = -put_rc;
            memset(out, 0, sizeof(*out));
            pthread_mutex_unlock(&ctx->lock);
            return put_rc;
        }

        ctx->samples_ok++;
        ctx->last_seq = out->seq;
        ctx->last_errno = 0;
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    /* PERIODIC mode: poll(timeout=0) for POLLIN and drain to the latest queued sample */
    struct pollfd pfd;
    pfd.fd = ctx->prfcnt_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int poll_rc = call_poll_retry(&ctx->ops, &pfd, 1U, 0);
    if (poll_rc < 0) {
        ctx->last_errno = -poll_rc;
        pthread_mutex_unlock(&ctx->lock);
        return poll_rc;
    }
    if (poll_rc == 0) {
        ctx->samples_eagain++;
        ctx->last_errno = EAGAIN;
        pthread_mutex_unlock(&ctx->lock);
        return -EAGAIN;
    }
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
        ctx->last_errno = EIO;
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }
    if ((pfd.revents & POLLIN) == 0) {
        ctx->samples_eagain++;
        ctx->last_errno = EAGAIN;
        pthread_mutex_unlock(&ctx->lock);
        return -EAGAIN;
    }

    dijun_mali_prfcnt_sample_t latest;
    memset(&latest, 0, sizeof(latest));
    bool got_any = false;

    for (unsigned iter = 0U; iter < DIJUN_PRFCNT_MAX_PERIODIC_DRAIN; iter++) {
        if (iter > 0U) {
            pfd.revents = 0;
            poll_rc = call_poll_retry(&ctx->ops, &pfd, 1U, 0);
            if (poll_rc <= 0 || (pfd.revents & POLLIN) == 0) {
                break;
            }
        }
        struct dijun_prfcnt_sample_access acc;
        memset(&acc, 0, sizeof(acc));
        int rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                  DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE, &acc);
        if (rc < 0) {
            if (rc == -EAGAIN || rc == -EINVAL) {
                if (got_any) {
                    break;
                }
                ctx->samples_eagain++;
                ctx->last_errno = -rc;
                pthread_mutex_unlock(&ctx->lock);
                return -EAGAIN;
            }
            ctx->last_errno = -rc;
            pthread_mutex_unlock(&ctx->lock);
            return rc;
        }

        dijun_mali_prfcnt_sample_t cur;
        memset(&cur, 0, sizeof(cur));
        int parse_rc = parse_mapped_sample(ctx, &acc, cur_gpu_freq_hz, &cur);
        int put_rc = call_ioctl_retry(&ctx->ops, ctx->prfcnt_fd,
                                      DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE, &acc);
        if (parse_rc < 0) {
            ctx->samples_malformed++;
            ctx->last_errno = -parse_rc;
            memset(out, 0, sizeof(*out));
            pthread_mutex_unlock(&ctx->lock);
            return parse_rc;
        }
        if (put_rc < 0) {
            ctx->last_errno = -put_rc;
            memset(out, 0, sizeof(*out));
            pthread_mutex_unlock(&ctx->lock);
            return put_rc;
        }
        latest = cur;
        got_any = true;
    }

    if (!got_any) {
        ctx->samples_eagain++;
        ctx->last_errno = EAGAIN;
        pthread_mutex_unlock(&ctx->lock);
        return -EAGAIN;
    }

    *out = latest;
    ctx->samples_ok++;
    ctx->last_seq = out->seq;
    ctx->last_errno = 0;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

#ifdef DIJUN_MALI_PRFCNT_PROBE_MAIN
int main(int argc, char **argv)
{
    const char *dev = DIJUN_MALI_DEFAULT_DEV_PATH;
    unsigned samples = 1U;
    unsigned interval_ms = 16U;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev = argv[++i];
        } else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v >= 1UL && v <= 1000UL) {
                samples = (unsigned)v;
            }
        } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            if (v >= 1UL && v <= 10000UL) {
                interval_ms = (unsigned)v;
            }
        }
    }

    dijun_mali_prfcnt_t ctx;
    dijun_mali_prfcnt_cfg_t cfg;
    dijun_mali_prfcnt_init(&ctx);
    dijun_mali_prfcnt_cfg_default(&cfg);
    cfg.dev_path = dev;

    int rc = dijun_mali_prfcnt_open(&ctx, &cfg);
    if (rc < 0) {
        fprintf(stderr, "dijun_mali_prfcnt_probe: open(%s) failed: rc=%d (%s)\n",
                dev, rc, strerror(-rc));
        return 1;
    }

    for (unsigned i = 0; i < samples; i++) {
        if (i > 0U) {
            usleep(interval_ms * 1000U);
        }
        dijun_mali_prfcnt_sample_t s;
        rc = dijun_mali_prfcnt_sample(&ctx, 0ULL, &s);
        if (rc < 0) {
            fprintf(stderr, "sample[%u] failed: rc=%d\n", i, rc);
            continue;
        }
        printf("seq=%" PRIu64 " dt_ns=%" PRIu64 " gpu_act=%" PRIu64 " frag=%" PRIu64
               " tiler=%" PRIu64 " sc=%" PRIu64 " l2_rd=%" PRIu64 " l2_wr=%" PRIu64
               " oom=%" PRIu64 " flush=%" PRIu64 " gpu_pm=%u sc_pm=%u l2_pm=%u flush_pm=%u\n",
               s.seq, s.dt_ns, s.gpu_active, s.iter_frag_active,
               s.iter_tiler_active, s.shader_core_active, s.l2_ext_read_beats,
               s.l2_ext_write_beats, s.oom_stall, s.cache_flush_cycles,
               s.gpu_active_permille, s.shader_active_permille,
               s.l2_bw_pressure_permille, s.cache_flush_permille);
    }

    dijun_mali_prfcnt_destroy(&ctx);
    return 0;
}
#endif
