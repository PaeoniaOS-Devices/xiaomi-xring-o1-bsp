/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun #11.4 Zero-Daemon On-Demand Hald8Color Camera (<120ms) Fail-Closed Arbiter Bridge
 *
 * Wire-compatible with src/xiaomi-dijun-bsp/bsp/camera-daemon/src/cam/:
 *   - Endpoint: /dev/unix/socket/dijun/cam.v1 (AF_UNIX, SOCK_SEQPACKET)
 *   - Framing:  24-byte dijun_sc_hdr24 ("DJSC" magic 0x444A5343, version 1, subsys=6)
 *   - PAUSE_EXCLUSIVE: DIJUN_CAM_OP_ACQUIRE_SESSION (0x0100, route=ANCO_B, prio=100)
 *                      + mandatory DIJUN_CAM_OP_GET_ARBITER_DIAG (0x0404) verification
 *                      within <120ms Fail-Closed budget
 *   - RESUME_NATIVE:   DIJUN_CAM_OP_RELEASE_SESSION (0x0101)
 *                      + DIJUN_CAM_OP_GET_ARBITER_DIAG (0x0404) reclaim verification
 *
 * Security & Hygiene Contract:
 *   - Pure C11, zero background daemon, zero fchmod/fchmodat, zero abort/assert, zero __emutls.
 *   - Component-by-component O_DIRECTORY|O_NOFOLLOW traversal from '/'.
 *   - Strict 0660 permission gate + S_ISSOCK + inode re-check + SO_PEERCRED UID/GID allowlist.
 *   - Exclusive flock mutual exclusion + supervised child lifecycle with guaranteed umount + RESUME_NATIVE.
 */

#ifndef DIJUN_HALD8_COLOR_CAM_ARBITER_H
#define DIJUN_HALD8_COLOR_CAM_ARBITER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Exact Binary Wire Protocol Constants (aligned with dijun_sidecar_wire.h & cam_wire_protocol.h)
 * ============================================================================ */

#define DIJUN_LCA_SC_MAGIC              0x444A5343u /* "DJSC" little-endian */
#define DIJUN_LCA_SC_VERSION            0x0001u
#define DIJUN_LCA_SUBSYS_CAM            6u

#define DIJUN_LCA_FLAG_REQ              (1u << 0)
#define DIJUN_LCA_FLAG_RESP             (1u << 1)
#define DIJUN_LCA_FLAG_EVT              (1u << 2)
#define DIJUN_LCA_FLAG_PING             (1u << 4)
#define DIJUN_LCA_FLAG_EXT40            (1u << 8)

#define DIJUN_LCA_ROUTE_NONE            0u
#define DIJUN_LCA_ROUTE_HMOS_A          1u
#define DIJUN_LCA_ROUTE_ANCO_B          2u
#define DIJUN_LCA_ROUTE_A_SHARE         3u

#define DIJUN_LCA_PRIO_HMOS_A           50u
#define DIJUN_LCA_PRIO_ANCO_HALD8_COLOR_B     100u
#define DIJUN_LCA_PRIO_CELLULAR_CALL    200u

/* Opcodes matching enum dijun_cam_opcode in cam_wire_protocol.h */
#define DIJUN_LCA_OP_ACQUIRE_SESSION    0x0100u /* PAUSE_EXCLUSIVE (route=ANCO_B) */
#define DIJUN_LCA_OP_RELEASE_SESSION    0x0101u /* RESUME_NATIVE */
#define DIJUN_LCA_OP_GET_ARBITER_DIAG   0x0404u /* Verify ISP yield & reclaim */
#define DIJUN_LCA_EVT_PREEMPTED         0x8400u /* Async preemption by prio > 100 */
#define DIJUN_LCA_EVT_DEVICE_AVAILABLE  0x8401u /* Native Route A available */

#define DIJUN_LCA_DEFAULT_SOCKET_PATH   "/dev/unix/socket/dijun/cam.v1"
#define DIJUN_LCA_DEFAULT_LOCK_PATH     "/data/vendor/dijun/hald8_color_cam_arbiter.lock"
#define DIJUN_LCA_DEFAULT_STATE_PATH    "/data/vendor/dijun/hald8_color_cam_arbiter.state"
#define DIJUN_LCA_DEFAULT_TIMEOUT_MS          120u
#define DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS  2200u
#define DIJUN_LCA_REQUIRED_SOCK_MODE          0660u
#define DIJUN_LCA_MAX_ALLOWLIST         8u

struct dijun_lca_sc_hdr24 {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  fd_count;
    uint16_t opcode;
    uint16_t flags;
    uint32_t seq_id;
    int32_t  status;
    uint32_t payload_len;
};

struct dijun_lca_acquire_req {
    uint32_t route;
    uint32_t priority;
    int32_t  client_pid;
    uint32_t sensor_id;
    char     camera_id[32];
};

struct dijun_lca_acquire_resp {
    uint64_t session_id;
    uint32_t granted_route;
    uint32_t sensor_mask;
    uint32_t isp_hw_version;
    uint32_t reserved;
};

struct dijun_lca_release_req {
    uint64_t session_id;
    uint32_t reason; /* 0 = normal close, 1 = preempt_ack */
    uint32_t reserved;
};

struct dijun_lca_preempt_evt {
    uint64_t victim_session_id;
    uint32_t new_owner_route;
    uint32_t deadline_ms;
};

struct dijun_lca_arbiter_diag_resp {
    uint32_t active_route;
    uint32_t active_priority;
    uint64_t active_session_id;
    uint32_t isp_yielded_to_route_b;
    uint32_t route_b_handover_count;
    uint32_t route_a_reclaim_count;
    uint32_t borrow_frame_count;
    uint64_t last_handover_us;
    uint64_t max_handover_us;
    uint32_t closed_xrisp_fds_last;
    uint32_t sat_node_present;
    uint32_t isz_mode_active;
    uint32_t npu_aiawb_gate;
    uint32_t hald8_color_global_enabled;
    uint32_t hald8_color_last_style;
    uint32_t dps_completed_count;
    int32_t  isp_worker_pid;
    uint32_t isp_worker_generation;
};

#if defined(__cplusplus)
static_assert(sizeof(struct dijun_lca_sc_hdr24) == 24, "hdr24 must be 24B");
static_assert(sizeof(struct dijun_lca_acquire_req) == 48, "acquire_req must be 48B");
static_assert(sizeof(struct dijun_lca_acquire_resp) == 24, "acquire_resp must be 24B");
static_assert(sizeof(struct dijun_lca_release_req) == 16, "release_req must be 16B");
static_assert(sizeof(struct dijun_lca_preempt_evt) == 16, "preempt_evt must be 16B");
static_assert(sizeof(struct dijun_lca_arbiter_diag_resp) == 88, "diag_resp must be 88B");
#else
_Static_assert(sizeof(struct dijun_lca_sc_hdr24) == 24, "hdr24 must be 24B");
_Static_assert(sizeof(struct dijun_lca_acquire_req) == 48, "acquire_req must be 48B");
_Static_assert(sizeof(struct dijun_lca_acquire_resp) == 24, "acquire_resp must be 24B");
_Static_assert(sizeof(struct dijun_lca_release_req) == 16, "release_req must be 16B");
_Static_assert(sizeof(struct dijun_lca_preempt_evt) == 16, "preempt_evt must be 16B");
_Static_assert(sizeof(struct dijun_lca_arbiter_diag_resp) == 88, "diag_resp must be 88B");
#endif

/* ============================================================================
 * Arbiter Configuration & Result Types
 * ============================================================================ */

struct dijun_lca_cfg {
    const char *socket_path;
    const char *lock_path;
    const char *state_path;
    uint32_t    timeout_ms;
    uint32_t    sensor_id;
    uint32_t    priority;
    uid_t       allowed_uids[DIJUN_LCA_MAX_ALLOWLIST];
    size_t      allowed_uid_count;
    gid_t       allowed_gids[DIJUN_LCA_MAX_ALLOWLIST];
    size_t      allowed_gid_count;
    int         allow_self_cred;      /* 0 in production; 1 only for unprivileged host tests */
    int         require_0660_mode;    /* 1 by default: strict (mode & 07777) == 0660 */
    uint32_t    child_kill_grace_ms;  /* SIGTERM -> SIGKILL grace window */
    uint32_t    max_runtime_ms;       /* 0 = unlimited */
    uint32_t    reclaim_verify_timeout_ms; /* Post-release diag budget (default 2200ms for ISP worker respawn) */
    const char *mount_point;          /* Optional real mountpoint for umount2(MNT_DETACH) */
    const char *const *mount_argv;    /* Optional NULL-terminated argv for on-demand mount */
    const char *const *pre_umount_argv; /* Optional NULL-terminated argv run before umount (stop container provider) */
    const char *const *umount_argv;   /* Optional NULL-terminated argv for on-demand umount */
};

struct dijun_lca_acquire_result {
    uint64_t session_id;
    uint32_t granted_route;
    uint32_t isp_yielded_to_route_b;
    int32_t  isp_worker_pid;
    uint64_t handover_us;
    uid_t    peer_uid;
    gid_t    peer_gid;
    pid_t    peer_pid;
};

struct dijun_lca_status_result {
    int      lock_busy;
    uint32_t active_route;
    uint32_t active_priority;
    uint64_t active_session_id;
    uint32_t isp_yielded_to_route_b;
    int32_t  isp_worker_pid;
    uint64_t last_handover_us;
    uint32_t route_b_handover_count;
    uint32_t route_a_reclaim_count;
    uid_t    peer_uid;
    gid_t    peer_gid;
    pid_t    peer_pid;
};

struct dijun_lca_supervised_result {
    int      acquire_rc;
    int      mount_rc;
    int      child_spawned;
    int      child_exit_code;
    int      child_term_sig;
    int      preempted;
    int      signal_received;
    int      pre_umount_ran;
    int      pre_umount_rc;
    int      umount_ran;
    int      umount_rc;
    int      resume_ran;
    int      resume_rc;
    uint64_t handover_us;
    uint64_t session_id;
};

/* Populate default Fail-Closed configuration. */
void dijun_lca_cfg_init(struct dijun_lca_cfg *cfg);

/* Validate canonical absolute path (no '..', '.', '//', control chars, or length overflow). */
int dijun_lca_validate_abs_path(const char *path, size_t max_len);

/* Open & verify cam.v1 with O_NOFOLLOW parent walk, 0660 mode gate, inode check, and SO_PEERCRED. */
int dijun_lca_connect_verified(
    const struct dijun_lca_cfg *cfg,
    int *sock_fd_out,
    uid_t *peer_uid_out,
    gid_t *peer_gid_out,
    pid_t *peer_pid_out);

/* Acquire non-blocking exclusive flock on lock_path (O_NOFOLLOW traversal, no world access). */
int dijun_lca_acquire_flock(const char *lock_path, int *lock_fd_out);

/* Send PAUSE_EXCLUSIVE + verify ISP yield via GET_ARBITER_DIAG within cfg->timeout_ms. */
int dijun_lca_acquire_on_fd(
    int sock_fd,
    const struct dijun_lca_cfg *cfg,
    struct dijun_lca_acquire_result *res_out);

/* Send RESUME_NATIVE (RELEASE_SESSION) + verify reclaim via GET_ARBITER_DIAG. */
int dijun_lca_release_on_fd_ex(
    int sock_fd,
    uint64_t session_id,
    uint32_t reason,
    uint32_t release_timeout_ms,
    uint32_t diag_timeout_ms,
    struct dijun_lca_arbiter_diag_resp *diag_out);

int dijun_lca_release_on_fd(
    int sock_fd,
    uint64_t session_id,
    uint32_t reason,
    uint32_t timeout_ms,
    struct dijun_lca_arbiter_diag_resp *diag_out);

/* One-shot CLI operations (all guarantee fd_delta == 0). */
int dijun_lca_acquire(
    const struct dijun_lca_cfg *cfg,
    struct dijun_lca_acquire_result *res_out);

int dijun_lca_release(
    const struct dijun_lca_cfg *cfg,
    uint64_t session_id,
    uint32_t reason);

int dijun_lca_status(
    const struct dijun_lca_cfg *cfg,
    struct dijun_lca_status_result *res_out);

/* Zero-daemon supervised Hald8Color session: flock -> PAUSE_EXCLUSIVE (<120ms) -> mount ->
 * spawn/supervise child -> guaranteed cleanup (reap pgrp + umount + RESUME_NATIVE + unlock). */
int dijun_lca_run_supervised(
    const struct dijun_lca_cfg *cfg,
    const char *const *child_argv,
    struct dijun_lca_supervised_result *res_out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_HALD8_COLOR_CAM_ARBITER_H */
