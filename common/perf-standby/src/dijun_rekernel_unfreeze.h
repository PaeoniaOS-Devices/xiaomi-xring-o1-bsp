/* SPDX-License-Identifier: Apache-2.0
 * dijun_rekernel_unfreeze.h - Unified Single-Consumer Re-Kernel 16GB
 * Freeze-Keepalive Unfreeze Dispatcher for dijun (XRING O1 / HarmonyOS 7.0).
 *
 * Architecture & Safety Invariants (MOD11-W6 / #11.1):
 *   - Sole exclusive read-only consumer of /dev/dijun_rekernel_hmos
 *     (kernel g_dev_core is a single destructive-pop ring; zero competing readers!).
 *   - Read buffer >= 128 B (256 B > DIJUN_REKERNEL_MSG_MAX + 1) with exponential
 *     backoff on -EINVAL/-EIO and clean drain on -EAGAIN (zero 100% CPU spin).
 *   - Auto-probes cgroup freezer roots (/dev/frz first for OHOS native ressched/memmgr,
 *     then /sys/fs/cgroup/unified, /sys/fs/cgroup, /sys/fs/cgroup/freezer).
 *   - Resolves target_pid's exact cgroup from /proc/<pid>/cgroup, enforces
 *     CGROUP2_SUPER_MAGIC/CGROUP_SUPER_MAGIC on real device, walks every directory
 *     component with O_NOFOLLOW (zero symlink escape), verifies target_pid is in
 *     cgroup.procs, and ONLY writes thaw when currently frozen.
 *   - Deployed kernel module dijun_rekernel_hmos.ko (1.1-opt4) hooks Binder
 *     transactions ONLY (android_vh_binder_proc_transaction); Signal wakeup is
 *     explicitly NOT claimed unless the optional Signal hook kernel patch is built.
 */
#ifndef DIJUN_REKERNEL_UNFREEZE_H
#define DIJUN_REKERNEL_UNFREEZE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_RK_UNFREEZE_MAX_ROOTS  6U
#define DIJUN_RK_UNFREEZE_READ_CAP   256U /* >= 128 B and > DIJUN_REKERNEL_MSG_MAX + 1 */

typedef enum {
    DIJUN_RK_EV_NONE   = 0,
    DIJUN_RK_EV_BINDER = 1,
    DIJUN_RK_EV_SIGNAL = 2 /* Forward-compatible only if optional kernel signal hook patch applied */
} dijun_rk_ev_type_t;

typedef struct {
    dijun_rk_ev_type_t ev_type;
    int32_t            caller_pid;
    uint32_t           caller_uid;
    int32_t            target_pid;
    uint32_t           target_uid;
    uint8_t            oneway;
} dijun_rk_parsed_ev_t;

typedef enum {
    DIJUN_RK_THAW_SKIPPED_NOT_FROZEN = 0,
    DIJUN_RK_THAW_OK_OHOS_NATIVE     = 1,
    DIJUN_RK_THAW_OK_ANCO_CONTAINER  = 2
} dijun_rk_thaw_outcome_t;

typedef struct {
    uint64_t events_read;
    uint64_t events_parsed;
    uint64_t events_ignored_async;
    uint64_t thawed_ohos_native;
    uint64_t thawed_anco_container;
    uint64_t skipped_not_frozen;
    uint64_t skipped_pid_mismatch;
    uint64_t symlink_rejected;
    uint64_t non_cgroup_rejected;
    uint64_t read_errors;
    uint64_t backoff_sleeps;
} dijun_rk_stats_t;

typedef struct {
    char     dev_path[256];      /* Default "/dev/dijun_rekernel_hmos" */
    char     proc_root[256];     /* Default "/proc" */
    char     sysroot[256];       /* Default "/" (for AnCo thaw lease file) */
    char     cgroup_roots[DIJUN_RK_UNFREEZE_MAX_ROOTS][256];
    uint32_t cgroup_root_count;
    int      strict_cgroup_magic;/* 1 = require CGROUP2_SUPER_MAGIC / CGROUP_SUPER_MAGIC */
    int      thaw_async_oneway;  /* Default 0 (sync transactions only) */
    uint32_t anco_lease_ms;      /* Default 5000 ms hold lease when thawing anco_hmos */
    uint32_t backoff_init_ms;    /* Default 10 ms */
    uint32_t backoff_max_ms;     /* Default 1000 ms */
} dijun_rk_unfreeze_cfg_t;

void dijun_rk_unfreeze_cfg_defaults(dijun_rk_unfreeze_cfg_t *cfg);

/* Parse a single ASCII event line from /dev/dijun_rekernel_hmos or Netlink. */
int dijun_rk_parse_event_line(const char *line, dijun_rk_parsed_ev_t *out_ev);

/* Query exact kernel-assigned netlink_unit via DIJUN_REKERNEL_IOC_GET_STATS.
 * Never blind-binds Netlink 22..28! Returns unit (22..31) or negative errno. */
int dijun_rk_query_nl_unit(int dev_fd);

/* Open Netlink socket on the exact kernel-assigned unit and send registration packet. */
int dijun_rk_open_and_register_nl(int dev_fd, int *out_unit);

/* Dispatch a single parsed event: resolve /proc/<target_pid>/cgroup, validate
 * cgroup root & O_NOFOLLOW path walk, confirm pid in cgroup.procs, thaw iff frozen. */
int dijun_rk_dispatch_event(const dijun_rk_unfreeze_cfg_t *cfg,
                            const dijun_rk_parsed_ev_t *ev,
                            dijun_rk_stats_t *stats,
                            dijun_rk_thaw_outcome_t *out_outcome);

/* Blocking single-consumer event loop on /dev/dijun_rekernel_hmos.
 * Stops cleanly when stop_efd is signaled (or SIGTERM/SIGINT in main). */
int dijun_rk_run_loop(const dijun_rk_unfreeze_cfg_t *cfg,
                      int dev_fd_override,
                      int stop_efd,
                      dijun_rk_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_REKERNEL_UNFREEZE_H */
