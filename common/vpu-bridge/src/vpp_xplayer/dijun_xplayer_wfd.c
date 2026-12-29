/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_xplayer_wfd.c - ADE XPlayer WFD low-latency slice zero-copy client (P2-3B).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_xplayer_wfd.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct dijun_xplayer_client {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            enabled;
    bool            destroying;
    uint32_t        active_calls;
    bool            cancelled;
    char            dev_path[128];
    dijun_xplayer_ops_t ops;
    int             dev_fd;
    bool            inited;
    bool            deinit_sent;
    dijun_xplayer_role_t role;
    uint32_t        slice_num;
    uint32_t        slice_size;
    int32_t         default_timeout_ms;

    uint64_t events_read;
    uint64_t enc_slices_received;
    uint64_t enc_slices_released;
    uint64_t enc_slices_rejected_closed;
    uint64_t short_reads_continued;
    uint64_t eintr_retries;
    uint64_t present_index_updates;
    uint64_t deinit_calls;
    int32_t  last_errno;
};

static int default_open(void *user_ctx, const char *path, int flags)
{
    (void)user_ctx;
    int fd = open(path, flags);
    return (fd < 0) ? -errno : fd;
}

static int default_close(void *user_ctx, int fd)
{
    (void)user_ctx;
    if (fd < 0) return -EBADF;
    int rc = close(fd);
    return (rc < 0) ? -errno : 0;
}

static int default_ioctl(void *user_ctx, int fd, unsigned long req, void *arg)
{
    (void)user_ctx;
    int rc = ioctl(fd, req, arg);
    return (rc < 0) ? -errno : 0;
}

static ssize_t default_read(void *user_ctx, int fd, void *buf, size_t len)
{
    (void)user_ctx;
    ssize_t n = read(fd, buf, len);
    return (n < 0) ? -errno : n;
}

static int default_poll(void *user_ctx, struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
    (void)user_ctx;
    int rc = poll(fds, nfds, timeout_ms);
    return (rc < 0) ? -errno : rc;
}

int dijun_xplayer_calc_slice_size(uint32_t height,
                                  uint32_t slice_num,
                                  uint32_t *out_slice_size)
{
    if (!out_slice_size) return -EINVAL;
    if (height == 0u || slice_num == 0u || slice_num > DIJUN_WFD_MAX_SLICE_NUM) {
        return -EINVAL;
    }
    uint32_t q = height / slice_num;
    if (q == 0u) return -EINVAL;
    uint32_t align = DIJUN_WFD_SLICE_HEIGHT_ALIGN;
    if (q > UINT32_MAX - (align - 1u)) return -EOVERFLOW;
    *out_slice_size = (q + (align - 1u)) & ~(align - 1u);
    return 0;
}

int dijun_xplayer_build_tlb_cmdlist_config(uint64_t tlb_pa,
                                           struct dijun_xplayer_cmdlist_config *out_cfg)
{
    if (!out_cfg) return -EINVAL;
    if (tlb_pa == 0u || (tlb_pa & 0xFFFu) != 0u) return -EINVAL;
    uint32_t lo = (uint32_t)(tlb_pa & 0xFFFFFFFFULL);
    uint32_t hi = (uint32_t)(tlb_pa >> 32);
    out_cfg->write_value[0] = DIJUN_XPLAYER_DPU_TLB_CMD_HDR;
    out_cfg->write_value[1] = lo;
    out_cfg->write_value[2] = hi;
    out_cfg->write_value[3] = lo;
    return 0;
}

bool dijun_xplayer_verify_tlb_cmdlist_config(const struct dijun_xplayer_cmdlist_config *cfg,
                                             uint64_t expected_tlb_pa)
{
    if (!cfg) return false;
    if (expected_tlb_pa == 0u || (expected_tlb_pa & 0xFFFu) != 0u) return false;
    uint32_t lo = (uint32_t)(expected_tlb_pa & 0xFFFFFFFFULL);
    uint32_t hi = (uint32_t)(expected_tlb_pa >> 32);
    return cfg->write_value[0] == DIJUN_XPLAYER_DPU_TLB_CMD_HDR &&
           cfg->write_value[1] == lo &&
           cfg->write_value[2] == hi &&
           cfg->write_value[3] == lo;
}

dijun_xplayer_client_t *dijun_xplayer_client_create(bool enable_slice_identifier,
                                                    const char *opt_dev_path,
                                                    const dijun_xplayer_ops_t *opt_ops)
{
    dijun_xplayer_client_t *cli = calloc(1u, sizeof(*cli));
    if (!cli) return NULL;
    if (pthread_mutex_init(&cli->mu, NULL) != 0) {
        free(cli);
        return NULL;
    }
    if (pthread_cond_init(&cli->cv, NULL) != 0) {
        pthread_mutex_destroy(&cli->mu);
        free(cli);
        return NULL;
    }
    cli->enabled = enable_slice_identifier;
    cli->dev_fd = -1;
    cli->role = DIJUN_XPLAYER_ROLE_NONE;
    cli->default_timeout_ms = 500;
    __atomic_store_n(&cli->cancelled, false, __ATOMIC_RELAXED);
    (void)snprintf(cli->dev_path, sizeof(cli->dev_path), "%s",
                   (opt_dev_path && opt_dev_path[0] != '\0') ? opt_dev_path : DIJUN_XPLAYER_DEV_PATH);
    if (opt_ops) {
        cli->ops = *opt_ops;
    }
    if (!cli->ops.open_fn)  cli->ops.open_fn  = default_open;
    if (!cli->ops.close_fn) cli->ops.close_fn = default_close;
    if (!cli->ops.ioctl_fn) cli->ops.ioctl_fn = default_ioctl;
    if (!cli->ops.read_fn)  cli->ops.read_fn  = default_read;
    if (!cli->ops.poll_fn)  cli->ops.poll_fn  = default_poll;
    return cli;
}

static void deinit_locked(dijun_xplayer_client_t *cli)
{
    if (cli->dev_fd >= 0) {
        if (cli->inited && !cli->deinit_sent) {
            cli->deinit_sent = true;
            (void)cli->ops.ioctl_fn(cli->ops.user_ctx, cli->dev_fd,
                                    (unsigned long)DIJUN_XPLAYER_SLICE_DEINIT, NULL);
            __atomic_fetch_add(&cli->deinit_calls, 1u, __ATOMIC_RELAXED);
        }
        cli->inited = false;
        cli->deinit_sent = false;
        (void)cli->ops.close_fn(cli->ops.user_ctx, cli->dev_fd);
        cli->dev_fd = -1;
    }
    cli->role = DIJUN_XPLAYER_ROLE_NONE;
    cli->slice_num = 0u;
    cli->slice_size = 0u;
}

/*
 * Kernel xring_xplayer_drv.c has fops.poll == NULL (poll always reports POLLIN),
 * so read() blocks inside wait_event_interruptible until XPLAYER_SLICE_DEINIT
 * sets released=1 and wakes info_work.wq. We MUST send DEINIT once BEFORE
 * waiting for active_calls == 0 to prevent permanent deadlock, and hold an
 * active_calls reference during the ioctl so dev_fd cannot be closed underneath it.
 */
static void trigger_deinit_wakeup_locked(dijun_xplayer_client_t *cli)
{
    if (cli->dev_fd < 0 || !cli->inited || cli->deinit_sent) {
        return;
    }
    cli->deinit_sent = true;
    int fd_to_wake = cli->dev_fd;
    dijun_xplayer_ops_t ops = cli->ops;
    cli->active_calls++;
    pthread_mutex_unlock(&cli->mu);

    (void)ops.ioctl_fn(ops.user_ctx, fd_to_wake,
                       (unsigned long)DIJUN_XPLAYER_SLICE_DEINIT, NULL);
    __atomic_fetch_add(&cli->deinit_calls, 1u, __ATOMIC_RELAXED);

    pthread_mutex_lock(&cli->mu);
    cli->active_calls--;
    if (cli->active_calls == 0u) {
        pthread_cond_broadcast(&cli->cv);
    }
}

void dijun_xplayer_client_cancel(dijun_xplayer_client_t *cli)
{
    if (!cli) return;
    __atomic_store_n(&cli->cancelled, true, __ATOMIC_RELEASE);
}

int dijun_xplayer_deinit(dijun_xplayer_client_t *cli)
{
    if (!cli) return -EINVAL;
    __atomic_store_n(&cli->cancelled, true, __ATOMIC_RELEASE);
    pthread_mutex_lock(&cli->mu);
    trigger_deinit_wakeup_locked(cli);
    while (cli->active_calls > 0u) {
        pthread_cond_wait(&cli->cv, &cli->mu);
    }
    deinit_locked(cli);
    pthread_mutex_unlock(&cli->mu);
    return 0;
}

void dijun_xplayer_client_destroy(dijun_xplayer_client_t *cli)
{
    if (!cli) return;
    __atomic_store_n(&cli->cancelled, true, __ATOMIC_RELEASE);
    pthread_mutex_lock(&cli->mu);
    cli->destroying = true;
    trigger_deinit_wakeup_locked(cli);
    while (cli->active_calls > 0u) {
        pthread_cond_wait(&cli->cv, &cli->mu);
    }
    deinit_locked(cli);
    pthread_mutex_unlock(&cli->mu);
    pthread_cond_destroy(&cli->cv);
    pthread_mutex_destroy(&cli->mu);
    free(cli);
}

static int init_common(dijun_xplayer_client_t *cli,
                       dijun_xplayer_role_t role,
                       uint32_t init_flags,
                       uint32_t slice_num,
                       uint32_t slice_size,
                       int32_t poll_timeout_ms)
{
    if (!cli) return -EINVAL;
    if (!cli->enabled) return -ENOTSUP;
    if (slice_num == 0u || slice_num > DIJUN_WFD_MAX_SLICE_NUM) return -EINVAL;

    pthread_mutex_lock(&cli->mu);
    if (cli->destroying) {
        pthread_mutex_unlock(&cli->mu);
        return -ECANCELED;
    }
    if (cli->inited || cli->dev_fd >= 0) {
        pthread_mutex_unlock(&cli->mu);
        return -EBUSY;
    }
    __atomic_store_n(&cli->cancelled, false, __ATOMIC_RELEASE);

    int fd = cli->ops.open_fn(cli->ops.user_ctx, cli->dev_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        __atomic_store_n(&cli->last_errno, fd, __ATOMIC_RELAXED);
        pthread_mutex_unlock(&cli->mu);
        return fd;
    }

    unsigned long flag_arg = (unsigned long)init_flags;
    int rc = cli->ops.ioctl_fn(cli->ops.user_ctx, fd,
                               (unsigned long)DIJUN_XPLAYER_SLICE_INIT,
                               (void *)(uintptr_t)flag_arg);
    if (rc < 0) {
        __atomic_store_n(&cli->last_errno, rc, __ATOMIC_RELAXED);
        (void)cli->ops.close_fn(cli->ops.user_ctx, fd);
        pthread_mutex_unlock(&cli->mu);
        return rc;
    }

    cli->dev_fd = fd;
    cli->inited = true;
    cli->deinit_sent = false;
    cli->role = role;
    cli->slice_num = slice_num;
    cli->slice_size = slice_size;
    cli->default_timeout_ms = (poll_timeout_ms >= 0) ? poll_timeout_ms : 500;
    pthread_mutex_unlock(&cli->mu);
    return 0;
}

int dijun_xplayer_init_source(dijun_xplayer_client_t *cli,
                              const dijun_xplayer_source_cfg_t *cfg,
                              uint32_t *out_slice_size)
{
    if (!cli || !cfg) return -EINVAL;
    if (!cli->enabled) return -ENOTSUP;
    /* Hardware rule verified in dpu_wfd.c: WFD source forbids rotation and flip. */
    if (cfg->rotation != 0u || cfg->flip != 0u) return -EINVAL;
    if (cfg->width == 0u || cfg->height == 0u) return -EINVAL;

    uint32_t slice_size = 0u;
    int rc = dijun_xplayer_calc_slice_size(cfg->height, cfg->slice_num, &slice_size);
    if (rc < 0) return rc;

    rc = init_common(cli, DIJUN_XPLAYER_ROLE_SOURCE,
                     DIJUN_XPLAYER_WFD_SOURCE_INIT_FLAGS,
                     cfg->slice_num, slice_size, cfg->poll_timeout_ms);
    if (rc == 0 && out_slice_size) {
        *out_slice_size = slice_size;
    }
    return rc;
}

int dijun_xplayer_init_sink(dijun_xplayer_client_t *cli,
                            const dijun_xplayer_sink_cfg_t *cfg)
{
    if (!cli || !cfg) return -EINVAL;
    if (!cli->enabled) return -ENOTSUP;
    return init_common(cli, DIJUN_XPLAYER_ROLE_SINK,
                       DIJUN_XPLAYER_WFD_SINK_INIT_FLAGS,
                       cfg->slice_num, 0u, cfg->poll_timeout_ms);
}

int dijun_xplayer_set_present_index(dijun_xplayer_client_t *cli, uint8_t slice_idx)
{
    if (!cli) return -EINVAL;
    if (!cli->enabled) return -ENOTSUP;

    pthread_mutex_lock(&cli->mu);
    if (!cli->inited || cli->deinit_sent || cli->dev_fd < 0 || cli->role != DIJUN_XPLAYER_ROLE_SINK) {
        pthread_mutex_unlock(&cli->mu);
        return -EINVAL;
    }
    if ((uint32_t)slice_idx >= cli->slice_num) {
        pthread_mutex_unlock(&cli->mu);
        return -EINVAL;
    }
    int rc = cli->ops.ioctl_fn(cli->ops.user_ctx, cli->dev_fd,
                               (unsigned long)DIJUN_XPLAYER_SLICE_PRESENT_INDEX,
                               (void *)(uintptr_t)slice_idx);
    if (rc < 0) {
        __atomic_store_n(&cli->last_errno, rc, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&cli->present_index_updates, 1u, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&cli->mu);
    return rc;
}

static bool validate_enc_slice(const struct dijun_xplayer_encoded_slice_info *si,
                               uint32_t slice_num,
                               dijun_xplayer_role_t role)
{
    if (!si) return false;
    if (role != DIJUN_XPLAYER_ROLE_SOURCE) return false;
    if (si->fd < 0) return false;
    if (si->offset < 0 || si->length <= 0) return false;
    if (si->offset > INT32_MAX - si->length) return false;
    if (si->slice_index < 0 || (uint32_t)si->slice_index >= slice_num) return false;
    return true;
}

int dijun_xplayer_poll_event(dijun_xplayer_client_t *cli,
                             int timeout_ms,
                             struct dijun_xplayer_info *out_info)
{
    if (!cli || !out_info) return -EINVAL;
    memset(out_info, 0, sizeof(*out_info));
    out_info->type = DIJUN_XPLAYER_INFO_INVALID;
    if (!cli->enabled) return -ENOTSUP;

    pthread_mutex_lock(&cli->mu);
    if (cli->destroying || !cli->inited || cli->deinit_sent || cli->dev_fd < 0) {
        pthread_mutex_unlock(&cli->mu);
        return -EINVAL;
    }
    int fd = cli->dev_fd;
    uint32_t slice_num = cli->slice_num;
    dijun_xplayer_role_t role = cli->role;
    int eff_timeout = (timeout_ms >= 0) ? timeout_ms : cli->default_timeout_ms;
    dijun_xplayer_ops_t ops = cli->ops;
    cli->active_calls++;
    pthread_mutex_unlock(&cli->mu);

    int ret = 0;
    for (;;) {
        if (__atomic_load_n(&cli->cancelled, __ATOMIC_ACQUIRE)) {
            ret = 0;
            goto out;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = ops.poll_fn(ops.user_ctx, &pfd, 1u, eff_timeout);
        if (prc == -EINTR) {
            __atomic_fetch_add(&cli->eintr_retries, 1u, __ATOMIC_RELAXED);
            continue;
        }
        if (prc < 0) {
            ret = prc;
            goto out;
        }
        if (prc == 0) {
            ret = -ETIMEDOUT;
            goto out;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            ret = -EIO;
            goto out;
        }
        if ((pfd.revents & POLLHUP) != 0 && (pfd.revents & POLLIN) == 0) {
            ret = 0;
            goto out;
        }
        break;
    }

    uint8_t raw[sizeof(struct dijun_xplayer_info)];
    memset(raw, 0, sizeof(raw));
    size_t got = 0u;
    while (got < sizeof(raw)) {
        if (__atomic_load_n(&cli->cancelled, __ATOMIC_ACQUIRE)) {
            if (got == 0u) {
                ret = 0;
                goto out;
            }
            /* Drain remaining bytes of current 32B message so an installed ENC_SLICE fd is closed cleanly. */
        }
        ssize_t n = ops.read_fn(ops.user_ctx, fd, raw + got, sizeof(raw) - got);
        if (n == -EINTR) {
            __atomic_fetch_add(&cli->eintr_retries, 1u, __ATOMIC_RELAXED);
            continue;
        }
        if (n < 0) {
            ret = (int)n;
            goto out;
        }
        if (n == 0) {
            ret = (got == 0u || __atomic_load_n(&cli->cancelled, __ATOMIC_ACQUIRE)) ? 0 : -EIO;
            goto out;
        }
        got += (size_t)n;
        if (got < sizeof(raw)) {
            __atomic_fetch_add(&cli->short_reads_continued, 1u, __ATOMIC_RELAXED);
        }
    }

    struct dijun_xplayer_info decoded;
    memcpy(&decoded, raw, sizeof(decoded));

    if (decoded.type == DIJUN_XPLAYER_INFO_ENC_SLICE) {
        if (__atomic_load_n(&cli->cancelled, __ATOMIC_ACQUIRE) ||
            !validate_enc_slice(&decoded.slice_info, slice_num, role)) {
            if (decoded.slice_info.fd >= 0) {
                (void)ops.close_fn(ops.user_ctx, decoded.slice_info.fd);
                __atomic_fetch_add(&cli->enc_slices_rejected_closed, 1u, __ATOMIC_RELAXED);
            }
            ret = __atomic_load_n(&cli->cancelled, __ATOMIC_ACQUIRE) ? 0 : -EBADMSG;
            goto out;
        }
        __atomic_fetch_add(&cli->enc_slices_received, 1u, __ATOMIC_RELAXED);
    } else if (decoded.type < DIJUN_XPLAYER_INFO_VSYNC_NOTIFY ||
               decoded.type > DIJUN_XPLAYER_INFO_FRAME_DONE_NOTIFY) {
        ret = -EBADMSG;
        goto out;
    }

    *out_info = decoded;
    __atomic_fetch_add(&cli->events_read, 1u, __ATOMIC_RELAXED);
    ret = (int)sizeof(struct dijun_xplayer_info);

out:
    if (ret < 0) {
        __atomic_store_n(&cli->last_errno, ret, __ATOMIC_RELAXED);
    }
    pthread_mutex_lock(&cli->mu);
    cli->active_calls--;
    if (cli->active_calls == 0u) {
        pthread_cond_broadcast(&cli->cv);
    }
    pthread_mutex_unlock(&cli->mu);
    return ret;
}

int dijun_xplayer_release_slice(dijun_xplayer_client_t *cli,
                                struct dijun_xplayer_info *info)
{
    if (!cli || !info) return -EINVAL;
    if (info->type != DIJUN_XPLAYER_INFO_ENC_SLICE || info->slice_info.fd < 0) {
        return -EINVAL;
    }
    int fd = info->slice_info.fd;
    info->slice_info.fd = -1;
    int rc = cli->ops.close_fn(cli->ops.user_ctx, fd);
    if (rc == 0) {
        __atomic_fetch_add(&cli->enc_slices_released, 1u, __ATOMIC_RELAXED);
    } else {
        __atomic_store_n(&cli->last_errno, rc, __ATOMIC_RELAXED);
    }
    return rc;
}

dijun_xplayer_role_t dijun_xplayer_get_role(const dijun_xplayer_client_t *cli)
{
    if (!cli) return DIJUN_XPLAYER_ROLE_NONE;
    pthread_mutex_lock(&((dijun_xplayer_client_t *)cli)->mu);
    dijun_xplayer_role_t role = cli->role;
    pthread_mutex_unlock(&((dijun_xplayer_client_t *)cli)->mu);
    return role;
}

int dijun_xplayer_get_stats(const dijun_xplayer_client_t *cli,
                            dijun_xplayer_stats_t *out_stats)
{
    if (!cli || !out_stats) return -EINVAL;
    out_stats->events_read                = __atomic_load_n(&cli->events_read, __ATOMIC_RELAXED);
    out_stats->enc_slices_received        = __atomic_load_n(&cli->enc_slices_received, __ATOMIC_RELAXED);
    out_stats->enc_slices_released        = __atomic_load_n(&cli->enc_slices_released, __ATOMIC_RELAXED);
    out_stats->enc_slices_rejected_closed = __atomic_load_n(&cli->enc_slices_rejected_closed, __ATOMIC_RELAXED);
    out_stats->short_reads_continued      = __atomic_load_n(&cli->short_reads_continued, __ATOMIC_RELAXED);
    out_stats->eintr_retries              = __atomic_load_n(&cli->eintr_retries, __ATOMIC_RELAXED);
    out_stats->present_index_updates      = __atomic_load_n(&cli->present_index_updates, __ATOMIC_RELAXED);
    out_stats->deinit_calls               = __atomic_load_n(&cli->deinit_calls, __ATOMIC_RELAXED);
    out_stats->last_errno                 = __atomic_load_n(&cli->last_errno, __ATOMIC_RELAXED);
    return 0;
}
