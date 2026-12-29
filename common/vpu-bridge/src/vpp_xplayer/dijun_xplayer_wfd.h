/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_xplayer_wfd.h - ADE XPlayer WFD low-latency slice zero-copy client (P2-3B).
 *
 * Strictly default OFF unless enable_slice_identifier (XRING_SLICE_IDENTIFIER)
 * is explicitly set. Mirrors kernel /dev/xplayer and dpu_wfd.c contracts:
 *   - Single-instance open(O_RDWR | O_CLOEXEC) with accurate -EBUSY reporting.
 *   - WFD Source: slice_num in 1..4, hard-reject rotation/flip, slice_size =
 *     ALIGN(height / slice_num, 64), XPLAYER_SLICE_INIT(0x6), short-read safe
 *     32B struct dijun_xplayer_info polling, strict ENC_SLICE dma_buf fd cleanup.
 *   - WFD Sink: XPLAYER_SLICE_INIT(0x5), bounded XPLAYER_SLICE_PRESENT_INDEX,
 *     16B DPU Cmdlist TLB switch payload builder/verifier for reg 0xC104.
 */
#ifndef DIJUN_XPLAYER_WFD_H
#define DIJUN_XPLAYER_WFD_H

#include "dijun_xplayer_uapi.h"

#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum dijun_xplayer_role {
    DIJUN_XPLAYER_ROLE_NONE   = 0,
    DIJUN_XPLAYER_ROLE_SINK   = 1,
    DIJUN_XPLAYER_ROLE_SOURCE = 2,
} dijun_xplayer_role_t;

typedef struct dijun_xplayer_ops {
    void *user_ctx;
    int     (*open_fn)(void *user_ctx, const char *path, int flags);
    int     (*close_fn)(void *user_ctx, int fd);
    int     (*ioctl_fn)(void *user_ctx, int fd, unsigned long req, void *arg);
    ssize_t (*read_fn)(void *user_ctx, int fd, void *buf, size_t len);
    int     (*poll_fn)(void *user_ctx, struct pollfd *fds, nfds_t nfds, int timeout_ms);
} dijun_xplayer_ops_t;

typedef struct dijun_xplayer_source_cfg {
    uint32_t width;
    uint32_t height;
    uint32_t slice_num;     /* Strictly 1..4 */
    uint32_t rotation;      /* Must be 0 (hard-reject != 0 with -EINVAL) */
    uint32_t flip;          /* Must be 0 (hard-reject != 0 with -EINVAL) */
    int32_t  poll_timeout_ms;
} dijun_xplayer_source_cfg_t;

typedef struct dijun_xplayer_sink_cfg {
    uint32_t slice_num;     /* Strictly 1..4 */
    int32_t  poll_timeout_ms;
} dijun_xplayer_sink_cfg_t;

typedef struct dijun_xplayer_stats {
    uint64_t events_read;
    uint64_t enc_slices_received;
    uint64_t enc_slices_released;
    uint64_t enc_slices_rejected_closed;
    uint64_t short_reads_continued;
    uint64_t eintr_retries;
    uint64_t present_index_updates;
    uint64_t deinit_calls;
    int32_t  last_errno;
} dijun_xplayer_stats_t;

typedef struct dijun_xplayer_client dijun_xplayer_client_t;

/* Pure math & DPU cmdlist payload helpers */
int dijun_xplayer_calc_slice_size(uint32_t height,
                                  uint32_t slice_num,
                                  uint32_t *out_slice_size);

int dijun_xplayer_build_tlb_cmdlist_config(uint64_t tlb_pa,
                                           struct dijun_xplayer_cmdlist_config *out_cfg);

bool dijun_xplayer_verify_tlb_cmdlist_config(const struct dijun_xplayer_cmdlist_config *cfg,
                                             uint64_t expected_tlb_pa);

/* Client lifecycle (default OFF: enable_slice_identifier=false -> bypass without opening device) */
dijun_xplayer_client_t *dijun_xplayer_client_create(bool enable_slice_identifier,
                                                    const char *opt_dev_path,
                                                    const dijun_xplayer_ops_t *opt_ops);

void dijun_xplayer_client_destroy(dijun_xplayer_client_t *cli);

void dijun_xplayer_client_cancel(dijun_xplayer_client_t *cli);

int  dijun_xplayer_init_source(dijun_xplayer_client_t *cli,
                               const dijun_xplayer_source_cfg_t *cfg,
                               uint32_t *out_slice_size);

int  dijun_xplayer_init_sink(dijun_xplayer_client_t *cli,
                             const dijun_xplayer_sink_cfg_t *cfg);

int  dijun_xplayer_deinit(dijun_xplayer_client_t *cli);

/* Returns: 32 (sizeof struct dijun_xplayer_info) on event, 0 on EOF/cancelled, <0 (-errno) on error. */
int  dijun_xplayer_poll_event(dijun_xplayer_client_t *cli,
                              int timeout_ms,
                              struct dijun_xplayer_info *out_info);

/* Closes ENC_SLICE dma_buf fd owned by caller and sets info->slice_info.fd = -1. */
int  dijun_xplayer_release_slice(dijun_xplayer_client_t *cli,
                                 struct dijun_xplayer_info *info);

int  dijun_xplayer_set_present_index(dijun_xplayer_client_t *cli,
                                     uint8_t slice_idx);

dijun_xplayer_role_t dijun_xplayer_get_role(const dijun_xplayer_client_t *cli);
int  dijun_xplayer_get_stats(const dijun_xplayer_client_t *cli,
                             dijun_xplayer_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_XPLAYER_WFD_H */
