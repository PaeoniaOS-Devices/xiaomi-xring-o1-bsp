/* SPDX-License-Identifier: Apache-2.0
 * cam_provider_sidecar_ctrl.h - CAM-S1 (R10-P1-6) Isolated binderfs &
 * Layer-4 On-Demand Lifecycle Controller for Stock OS4 Camera AIDL Provider
 * (`vendor.xring.camera.provider-service` + embedded/optional `aidlbgservice`
 * & `postprocservice`).
 *
 * Key invariants:
 *   1. Modular & decoupled from `dijun_sidecar_init.c` for zero-conflict merge
 *      with Stage 1B/1D/1E R2 (`face_misa.v1`).
 *   2. Fail-Closed preflight: missing config, provider binary, HAL core/MIVI
 *      libraries, or required MIVI plugin tree -> reject with 0 spawned procs.
 *   3. Single-flight coalescing: concurrent ACQUIRE calls share one isolated
 *      binderfs mount + service startup wave (TSan clean).
 *   4. Layer-4 zero-resident idle reclaim: when active leases reach 0 and
 *      `idle_timeout_ms` elapses, gracefully SIGTERM -> waitpid -> SIGKILL ->
 *      waitpid all managed services and unmount isolated binderfs (0 resident
 *      processes, 0 zombies, 0 wakeups).
 *   5. Single-engine AIDL convergence (Wave C4 Decision 3B): defaults to
 *      `enable=1` / `backend_mode=aidl_dual`; any unsupported backend mode is
 *      rejected Fail-Closed with `-EINVAL`.
 */
#ifndef DIJUN_CAM_PROVIDER_SIDECAR_CTRL_H
#define DIJUN_CAM_PROVIDER_SIDECAR_CTRL_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CAM_PROV_DEFAULT_CONF_PATH        "/vendor/etc/dijun/camera_provider.conf"
#define CAM_PROV_OVERRIDE_CONF_PATH       "/data/vendor/dijun/camera_provider.conf"
#define CAM_PROV_DEFAULT_SOCK_PATH        "/dev/unix/socket/dijun/cam_provider.v1"
#define CAM_PROV_DEFAULT_SOCK_NAME        "cam_provider.v1"
#define CAM_PROV_DEFAULT_BINDERFS_DIR     "/dev/cam_binderfs"
#define CAM_PROV_DEFAULT_CGROUP_PROCS_PATH "/dev/pids/dijun_sidecar/cam_provider/cgroup.procs"
#define CAM_PROV_DEFAULT_PROVIDER_BIN     "/vendor/bin/hw/vendor.xring.camera.provider-service"
#define CAM_PROV_DEFAULT_SM_BIN           "/system/bin/servicemanager"
#define CAM_PROV_DEFAULT_VNDSM_BIN        "/vendor/bin/vndservicemanager"
#define CAM_PROV_DEFAULT_ALLOC_BIN        "/vendor/bin/hw/android.hardware.graphics.allocator-V2-service"
#define CAM_PROV_DEFAULT_GCB_BIN          "/vendor/bin/hw/vendor.xring.graphics.gcb-service-default"
#define CAM_PROV_DEFAULT_HAL_CORE_SO      "/vendor/lib64/libmicamera_hal_core.so"
#define CAM_PROV_DEFAULT_MIALGO_SO        "/vendor/lib64/libmialgoengine.so"
#define CAM_PROV_DEFAULT_MIVI_PLUGINS_DIR "/odm/lib64/camera/plugins"
#define CAM_PROV_DEFAULT_MIVI_SUITE_DIR   "/odm/lib64/camera/suite"
#define CAM_PROV_DEFAULT_SDSR_VER_SRC     "/odm/etc/camera/sdsr_version.txt"
#define CAM_PROV_DEFAULT_SDSR_VER_DST     "/data/vendor/camera/sdsr_version.txt"
#define CAM_PROV_DEFAULT_EXIF_TZ          "CST-8"
#define CAM_PROV_DEFAULT_SELINUX_SHIM_SO  "/system/lib64/libsidecar_selinux_shim.so"
#define CAM_PROV_DEFAULT_NOTRACE_SHIM_SYS "/system/lib64/libdijun_sidecar_notrace_shim.so"
#define CAM_PROV_DEFAULT_NOTRACE_SHIM_VND "/vendor/lib64/libdijun_sidecar_notrace_shim.so"
#define CAM_PROV_DEFAULT_CRASH_TAIL_PATH  "/data/vendor/dijun/cam_crash_tail.log"
#define CAM_PROV_DEFAULT_CRASH_TAIL_SRC_LOG "/data/vendor/sidecar_diag.log"
#define CAM_PROV_CRASH_TAIL_MAX_LINES     64u
#define CAM_PROV_CRASH_TAIL_LINE_CAP      192u

#define CAM_PROV_LISTEN_FD_ENV            "DIJUN_CAM_PROV_LISTEN_FD"
#define CAM_PROV_BINDERFS_ENV             "DIJUN_CAM_BINDERFS_DIR"
#define CAM_PROV_GRAPHICS_GID             1003u
#define CAM_PROV_CAMERA_HOST_GID          3028u
#define CAM_PROV_DEV_CAMERA_GID           3090u

/* Vendor camera processes MUST keep ld_library_path == NULL so Bionic linker64
 * honors /linkerconfig/ld.config.txt isolated [vendor] namespaces (preserving
 * SDK 35 VNDK vs SDK 37 system ABI isolation). */

#define CAM_PROV_AIDL_PROVIDER_NAME       "android.hardware.camera.provider.ICameraProvider/vendor_xring/0"
#define CAM_PROV_AIDL_GCB_NAME            "vendor.xring.graphics.gcb.IGcb/default"
#define CAM_PROV_AIDL_BGSERVICE_NAME      "vendor.xiaomi.hardware.aidlbgservice.IBGService/default"
#define CAM_PROV_AIDL_POSTPROC_NAME       "vendor.xiaomi.hardware.postprocservice.IPostProcService/default"

#define CAM_PROV_DEFAULT_IDLE_TIMEOUT_MS  30000u
#define CAM_PROV_MIN_IDLE_TIMEOUT_MS      50u
#define CAM_PROV_MAX_IDLE_TIMEOUT_MS      600000u
#define CAM_PROV_DEFAULT_IDLE_PEER_TIMEOUT_MS 60000u
#define CAM_PROV_DEFAULT_START_TIMEOUT_MS 12000u
#define CAM_PROV_DEFAULT_STOP_GRACE_MS    1500u
#define CAM_PROV_SM_READY_TIMEOUT_MS      250u
#define CAM_PROV_SM_READY_POLL_STEP_MS    2u
#define CAM_PROV_PREWARM_DEFAULT_TTL_MS   1500u
#define CAM_PROV_PREWARM_MIN_TTL_MS       200u
#define CAM_PROV_PREWARM_MAX_TTL_MS       1500u
#define CAM_PROV_BACKOFF_BASE_MS          200u
#define CAM_PROV_BACKOFF_MAX_MS           5000u
#define CAM_PROV_STAT_POLL_INTERVAL_MS    250u
#define CAM_PROV_D_STATE_FAULT_MS         2500u
#define CAM_PROV_D_STATE_MIN_SAMPLES      3u
#define CAM_PROV_RECLAIM_BACKOFF_MAX_MS   30000u
#define CAM_PROV_MAX_LEASES               64u
#define CAM_PROV_MAX_PEERS                32u
#define CAM_PROV_PATH_MAX                 256u

enum cam_prov_backend_mode {
    CAM_PROV_MODE_AIDL_DUAL  = 1,
    CAM_PROV_MODE_AIDL_ONLY  = 2,
};

enum cam_prov_state {
    CAM_PROV_STATE_IDLE     = 0,
    CAM_PROV_STATE_STARTING = 1,
    CAM_PROV_STATE_READY    = 2,
    CAM_PROV_STATE_DRAINING = 3,
    CAM_PROV_STATE_STOPPING = 4,
    CAM_PROV_STATE_BACKOFF  = 5,
};

enum cam_prov_service_slot {
    CAM_SLOT_SERVICEMANAGER    = 0,
    CAM_SLOT_VNDSERVICEMANAGER = 1,
    CAM_SLOT_ALLOCATOR         = 2,
    CAM_SLOT_GCB               = 3,
    CAM_SLOT_PROVIDER          = 4,
    CAM_SLOT_AIDLBGSERVICE     = 5,
    CAM_SLOT_POSTPROCSERVICE   = 6,
    CAM_SLOT_COUNT             = 7,
};

enum cam_prov_aux_mode {
    CAM_AUX_ABSENT_OR_DISABLED = 0,
    CAM_AUX_EMBEDDED_IN_PROVIDER = 1,
    CAM_AUX_STANDALONE_PROCESS = 2,
};

struct cam_prov_config {
    bool enable;
    enum cam_prov_backend_mode backend_mode;
    bool isolate_mount_ns;
    bool require_mivi_plugins;
    bool require_bgservice_probe;
    bool require_postproc_probe;
    bool require_gcb_probe;
    uint32_t min_mivi_plugin_count;
    uint32_t min_suite_count;
    uint32_t idle_timeout_ms;
    uint32_t idle_peer_timeout_ms;
    uint32_t start_timeout_ms;
    uint32_t stop_grace_ms;
    uint32_t probe_interval_ms;
    uint32_t backoff_base_ms;
    uint32_t backoff_max_ms;
    char binderfs_mount_dir[CAM_PROV_PATH_MAX];
    char control_sock_path[CAM_PROV_PATH_MAX];
    char provider_bin[CAM_PROV_PATH_MAX];
    char servicemanager_bin[CAM_PROV_PATH_MAX];
    char vndservicemanager_bin[CAM_PROV_PATH_MAX];
    char allocator_bin[CAM_PROV_PATH_MAX];
    char gcb_bin[CAM_PROV_PATH_MAX];
    char aidlbgservice_bin[CAM_PROV_PATH_MAX];
    char postprocservice_bin[CAM_PROV_PATH_MAX];
    char hal_core_so[CAM_PROV_PATH_MAX];
    char mialgo_so[CAM_PROV_PATH_MAX];
    char mivi_plugins_dir[CAM_PROV_PATH_MAX];
    char mivi_suite_dir[CAM_PROV_PATH_MAX];
};

struct cam_prov_preflight_report {
    bool ok;
    int err_code;
    bool provider_bin_ok;
    bool servicemanager_bin_ok;
    bool gcb_bin_ok;
    bool hal_core_ok;
    bool mialgo_ok;
    uint32_t mivi_plugin_count;
    uint32_t mivi_suite_count;
    enum cam_prov_aux_mode bgservice_mode;
    enum cam_prov_aux_mode postproc_mode;
    char reason[160];
};

struct cam_prov_spawn_req {
    enum cam_prov_service_slot slot;
    const char *name;
    const char *bin_path;
    const char *binderfs_dir;
    const char *binder_dev_path;
    const char *secon;
    const char *ld_library_path;
    const char *ld_preload;
    uid_t uid;
    gid_t gid;
    uint64_t caps_mask;
    const char *arg1;
    bool isolate_mount_ns;
    const char *sdsr_ver_src;
    const char *sdsr_ver_dst;
    const char *etc_timezone_path;
};

struct cam_prov_sys_ops {
    uint64_t (*now_ms)(void *ctx);
    void (*sleep_ms)(uint32_t ms, void *ctx);
    int (*mount_binderfs)(const char *mount_dir, uint32_t *out_major, void *ctx);
    int (*umount_binderfs)(const char *mount_dir, void *ctx);
    pid_t (*spawn_service)(const struct cam_prov_spawn_req *req, void *ctx);
    int (*probe_aidl_service)(const char *binderfs_dir, const char *aidl_name, void *ctx);
    int (*send_signal)(pid_t pid, int sig, void *ctx);
    pid_t (*waitpid_nb)(pid_t pid, int *wstatus, void *ctx);
    void (*log_line)(const char *msg, void *ctx);
    int (*read_proc_stat)(pid_t pid, char *out_state, char *out_wchan, size_t wchan_cap, void *ctx);
    int (*probe_sm_ready)(const char *binderfs_dir, const char *binder_dev_name, void *ctx);
};

struct cam_prov_lease {
    bool in_use;
    bool detached;
    uint64_t lease_id;
    uint64_t acquired_ms;
    uint64_t last_heartbeat_ms;
    char client_tag[32];
};

struct cam_prov_snapshot {
    enum cam_prov_state state;
    bool binderfs_mounted;
    uint32_t binderfs_major;
    uint32_t active_leases;
    uint32_t resident_procs;
    pid_t slot_pids[CAM_SLOT_COUNT];
    enum cam_prov_aux_mode bgservice_mode;
    enum cam_prov_aux_mode postproc_mode;
    uint32_t consec_failures;
    uint64_t start_count;
    uint64_t singleflight_coalesced_count;
    uint64_t reclaim_count;
    uint64_t reclaim_signal_err_count;
    uint64_t cgroup_io_err_count;
    uint64_t preflight_reject_count;
    uint64_t idle_since_ms;
    uint64_t backoff_until_ms;
    bool enable;
    enum cam_prov_backend_mode backend_mode;
    int last_start_err;
    bool prewarm_active;
    uint64_t prewarm_deadline_ms;
    uint64_t prewarm_count;
    uint64_t prewarm_coalesced_count;
    uint64_t prewarm_expired_reclaim_count;
};

struct cam_prov_ctrl {
    struct cam_prov_config cfg;
    struct cam_prov_sys_ops ops;
    void *ops_ctx;
    bool initialized;

    pthread_mutex_t mu;
    pthread_cond_t cv;

    enum cam_prov_state state;
    bool binderfs_mounted;
    uint32_t binderfs_major;
    pid_t slot_pids[CAM_SLOT_COUNT];
    int slot_last_wstatus[CAM_SLOT_COUNT];
    pid_t slot_last_pid[CAM_SLOT_COUNT];
    bool slot_last_reaped_valid[CAM_SLOT_COUNT];
    enum cam_prov_aux_mode bgservice_mode;
    enum cam_prov_aux_mode postproc_mode;

    struct cam_prov_lease leases[CAM_PROV_MAX_LEASES];
    uint64_t next_lease_id;
    uint32_t active_leases;

    uint32_t consec_failures;
    uint64_t backoff_until_ms;
    uint64_t idle_since_ms;
    uint64_t start_count;
    uint64_t singleflight_coalesced_count;
    uint64_t reclaim_count;
    uint64_t preflight_reject_count;
    int last_start_err;
    uint64_t start_generation;

    /* Non-blocking STARTING / STOPPING step state (zero event-loop freeze) */
    bool start_spawning;
    uint64_t start_deadline_ms;
    uint64_t last_probe_ms;
    bool prov_ready;
    bool gcb_ready;
    bool bg_ready;
    bool pp_ready;
    /* b000046-r10 Tier 3: bounded <=1500ms PREWARM short-window lease state */
    bool prewarm_active;
    uint64_t prewarm_deadline_ms;
    uint64_t prewarm_count;
    uint64_t prewarm_coalesced_count;
    uint64_t prewarm_expired_reclaim_count;
    char prewarm_tag[32];
    uint64_t stop_deadline_ms;
    bool stop_sigkill_sent;
    bool stop_is_reclaim;
    bool stop_enters_backoff;
    bool stop_reclaim_stuck_warned;
    /* Unit-test opt-in ONLY: never honored on production default_send_signal/default_waitpid_nb */
    bool force_clear_unreapable_slots;
    int cgroup_dirfd;
    bool cgroup_armed;
    char cgroup_procs_path[CAM_PROV_PATH_MAX];
    uint64_t reclaim_signal_err_count;
    uint64_t cgroup_io_err_count;
    /* P0-2b/2c: READY D/Z health probe tracking & reclaim_stuck exponential backoff */
    uint64_t ready_stat_last_ms;
    uint64_t slot_d_state_since_ms[CAM_SLOT_COUNT];
    uint32_t slot_d_state_hits[CAM_SLOT_COUNT];
    uint32_t stop_reclaim_backoff_step;
    uint64_t reclaim_stuck_log_count;
    uint64_t stop_retry_count;
    const char *sdsr_ver_src;
    const char *sdsr_ver_dst;
    const char *etc_timezone_path;
    const char *notrace_shim_system_so;
    const char *notrace_shim_vendor_so;

    /* b000046 P0-NEW-2: Bounded <=64-line crash tail log ring & dump path (0 PII, 0 new CIL) */
    pthread_mutex_t crash_tail_mu;
    char crash_tail_path[CAM_PROV_PATH_MAX];
    char crash_tail_src_log_path[CAM_PROV_PATH_MAX];
    char crash_tail_ring[CAM_PROV_CRASH_TAIL_MAX_LINES][CAM_PROV_CRASH_TAIL_LINE_CAP];
    uint32_t crash_tail_ring_head;
    uint32_t crash_tail_ring_count;
    uint64_t crash_tail_dump_count;
};

struct cam_prov_peer_slot {
    int fd;
    uint64_t lease_id;
    uint64_t last_activity_ms;
    bool awaiting_acquire;
    bool awaiting_detached;
    char pending_tag[32];
};

struct cam_prov_sock_server {
    struct cam_prov_ctrl *ctrl;
    int listen_fd;
    bool owns_listen_fd;
    int lock_fd;
    int ep_fd;
    char sock_path[CAM_PROV_PATH_MAX];
    struct cam_prov_peer_slot peers[CAM_PROV_MAX_PEERS];
};

/* Configuration & Preflight */
void cam_prov_config_init_defaults(struct cam_prov_config *cfg);
int cam_prov_config_load_file(const char *conf_path, struct cam_prov_config *cfg);
int cam_prov_config_load_with_override(const char *override_path,
                                       const char *default_path,
                                       struct cam_prov_config *cfg,
                                       const char **out_used_path);
bool cam_prov_path_is_safe(const char *path);
int cam_prov_preflight_assets(const struct cam_prov_config *cfg,
                              struct cam_prov_preflight_report *rep);

/* Backoff helper (saturating uint64_t arithmetic, overflow-safe) */
uint64_t cam_prov_calc_backoff_ms(uint32_t consec_failures,
                                  uint32_t base_ms,
                                  uint32_t max_ms);

/* String conversions & policy helpers */
const char *cam_prov_state_name(enum cam_prov_state st);
const char *cam_prov_slot_name(enum cam_prov_service_slot slot);
const char *cam_prov_backend_mode_name(enum cam_prov_backend_mode mode);

/* Default Linux/Sidecar system ops & isolated binderfs/binder helpers */
void cam_prov_default_sys_ops(struct cam_prov_sys_ops *ops);
const gid_t *cam_prov_default_cam_gids(size_t *out_count);
int cam_prov_enter_isolated_binderfs_mount_ns(const char *binderfs_dir,
                                              const char *target_binderfs_dir);
int cam_prov_resolve_effective_tz(const char *env_tz,
                                  const char *etc_timezone_path,
                                  char *out_tz,
                                  size_t out_cap);
int cam_prov_sync_sdsr_version_file(const char *src_path,
                                    const char *dst_path,
                                    uid_t owner_uid,
                                    gid_t owner_gid);
bool cam_prov_is_selinux_active(void);
int cam_prov_write_exec_secon(const char *attr_path, const char *secon);
bool cam_prov_ld_preload_matches_namespace(bool is_vendor_ns, const char *ld_preload);
int cam_prov_compose_ld_preload(const char *base_preload,
                                const char *primary_extra_so,
                                const char *fallback_extra_so,
                                char *out_buf,
                                size_t out_cap);
int cam_prov_probe_aidl_service_timeout(const char *binderfs_dir,
                                        const char *aidl_name,
                                        uint32_t timeout_ms);
int cam_prov_probe_binder_ctx_mgr_ready(const char *binderfs_dir,
                                        const char *binder_dev_name,
                                        uint32_t timeout_ms);
size_t cam_prov_binder_build_free_buffer_cmd(uint64_t reply_buf,
                                             uint8_t *out_buf,
                                             size_t out_cap);
ssize_t cam_prov_binder_build_check_service_parcel(const char *service_name,
                                                   uint8_t *out_buf,
                                                   size_t out_cap);
int cam_prov_binder_parse_check_service_reply(const uint8_t *data,
                                              size_t data_size,
                                              const uint64_t *offsets,
                                              size_t offsets_count,
                                              uint32_t *out_handle);

/* Lifecycle Controller API */
int cam_prov_ctrl_init(struct cam_prov_ctrl *ctrl,
                       const struct cam_prov_config *cfg,
                       const struct cam_prov_sys_ops *ops,
                       void *ops_ctx);
void cam_prov_ctrl_destroy(struct cam_prov_ctrl *ctrl);

int cam_prov_ctrl_acquire(struct cam_prov_ctrl *ctrl,
                          const char *client_tag,
                          uint64_t *out_lease_id,
                          struct cam_prov_snapshot *out_snap);
int cam_prov_ctrl_acquire_ex(struct cam_prov_ctrl *ctrl,
                             const char *client_tag,
                             bool detached,
                             uint64_t *out_lease_id,
                             struct cam_prov_snapshot *out_snap);
int cam_prov_ctrl_begin_acquire_nb(struct cam_prov_ctrl *ctrl,
                                   const char *client_tag,
                                   bool detached,
                                   uint64_t *out_lease_id,
                                   bool *out_pending,
                                   struct cam_prov_snapshot *out_snap);
int cam_prov_ctrl_prewarm_nb(struct cam_prov_ctrl *ctrl,
                             uint32_t req_ttl_ms,
                             const char *client_tag,
                             uint32_t *out_clamped_ttl_ms,
                             bool *out_ready,
                             struct cam_prov_snapshot *out_snap);
int cam_prov_ctrl_release(struct cam_prov_ctrl *ctrl, uint64_t lease_id);
int cam_prov_ctrl_release_checked(struct cam_prov_ctrl *ctrl,
                                  uint64_t lease_id,
                                  uint64_t caller_bound_lease_id);
int cam_prov_ctrl_heartbeat(struct cam_prov_ctrl *ctrl, uint64_t lease_id);
int cam_prov_ctrl_tick(struct cam_prov_ctrl *ctrl);
int cam_prov_ctrl_reclaim_now(struct cam_prov_ctrl *ctrl, bool force);
int cam_prov_ctrl_begin_reclaim_nb(struct cam_prov_ctrl *ctrl, bool force);
bool cam_prov_ctrl_on_child_reaped(struct cam_prov_ctrl *ctrl, pid_t pid, int wstatus);
void cam_prov_ctrl_get_snapshot(struct cam_prov_ctrl *ctrl, struct cam_prov_snapshot *out_snap);
void cam_prov_ctrl_set_cgroup_procs_path(struct cam_prov_ctrl *ctrl, const char *path);
int cam_prov_ctrl_set_cgroup_dirfd(struct cam_prov_ctrl *ctrl, int dirfd);
void cam_prov_ctrl_note_cgroup_io_err(struct cam_prov_ctrl *ctrl);
void cam_prov_ctrl_set_crash_tail_path(struct cam_prov_ctrl *ctrl, const char *path);
void cam_prov_ctrl_set_crash_tail_src_log_path(struct cam_prov_ctrl *ctrl, const char *path);
void cam_prov_ctrl_record_log_line(struct cam_prov_ctrl *ctrl, const char *line);
uint64_t cam_prov_ctrl_get_crash_tail_dump_count(struct cam_prov_ctrl *ctrl);
int cam_prov_ctrl_recommended_epoll_timeout_ms(struct cam_prov_ctrl *ctrl);

/* Layer-4 AF_UNIX SOCK_SEQPACKET Control Server & Client */
int cam_prov_open_listen_socket(const char *sock_path, bool chown_camera_host);
int cam_prov_open_listen_socket_locked(const char *sock_path,
                                       bool chown_camera_host,
                                       int *out_lock_fd);
int cam_prov_sock_server_init(struct cam_prov_sock_server *srv,
                              struct cam_prov_ctrl *ctrl,
                              int listen_fd,
                              bool owns_listen_fd,
                              const char *sock_path);
int cam_prov_sock_server_init_locked(struct cam_prov_sock_server *srv,
                                     struct cam_prov_ctrl *ctrl,
                                     int listen_fd,
                                     bool owns_listen_fd,
                                     int lock_fd,
                                     const char *sock_path);
int cam_prov_sock_server_attach_epoll(struct cam_prov_sock_server *srv, int ep_fd);
bool cam_prov_sock_server_owns_fd(const struct cam_prov_sock_server *srv, int fd);
void cam_prov_sock_server_close(struct cam_prov_sock_server *srv);
int cam_prov_sock_server_poll_once(struct cam_prov_sock_server *srv, int timeout_ms);
int cam_prov_sock_server_handle_listen_readable(struct cam_prov_sock_server *srv);
bool cam_prov_sock_server_handle_fd(struct cam_prov_sock_server *srv, int fd);
void cam_prov_sock_server_flush_pending(struct cam_prov_sock_server *srv);
size_t cam_prov_sock_server_reap_idle_peers(struct cam_prov_sock_server *srv);
size_t cam_prov_sock_server_active_peers(const struct cam_prov_sock_server *srv);
int cam_prov_ctl_client_request(const char *sock_path,
                                const char *req,
                                char *resp_buf,
                                size_t resp_cap,
                                uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CAM_PROVIDER_SIDECAR_CTRL_H */
