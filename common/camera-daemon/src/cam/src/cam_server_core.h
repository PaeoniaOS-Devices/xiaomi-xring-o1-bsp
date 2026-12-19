/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_SERVER_CORE_H
#define DIJUN_CAM_SERVER_CORE_H

/* ============================================================================
 * Shared Camera Arbiter & Multi-Sensor ISP Core (`CamServerCore`)
 *
 * Used identically by Bionic `/vendor/bin/xring_cam_host` AND pure OHOS musl
 * fallback `/vendor/bin/xring_cam_arbiter_stub` (`-nostdlib++` & ASan safe).
 * ============================================================================ */

#include "cam_wire_protocol.h"
#include "hald8_color_lut_pipeline.h"
#include "os4_hal_bridge.h"

#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

class DijunCamServerCore {
public:
    static constexpr size_t kMaxClients = 8;
    static constexpr size_t kMaxDpsJobs = 32;
    static constexpr const char *kDefaultCameraActiveStatePath = "/data/vendor/dijun/camera_active.state";
    static constexpr const char *kDefaultHostSummaryPath = "/data/vendor/dijun/cam_host_summary.txt";
    static constexpr const char *kDefaultSensorSocketPath = "/dev/unix/socket/dijun/sensor.v1";
    static constexpr uint32_t kInitialDegradedBackoffRetries = 8u;
    static constexpr uint64_t kDefaultOnDemandReprobeCooldownMs = 15000ULL;
    static constexpr uint64_t kStageWatchdogGraceMs = 2000ULL;
    static constexpr uint32_t kRpcWatchdogMaxRespawnsPerWindow = 4u;
    static constexpr uint64_t kRpcWatchdogWindowMs = 30000ULL;
    static constexpr uint64_t kRpcWatchdogBaseBackoffMs = 1000ULL;
    static constexpr uint32_t kRpcWatchdogConsecTimeoutThreshold = 2u;

    enum class ReprobeTrigger : uint32_t {
        kPeriodicTick  = 0u,
        kClientAcquire = 1u,
        kClientEnum    = 2u,
        kSensorReady   = 3u,
    };

    struct WorkerWatchdogDiag {
        int32_t  worker_state;
        int32_t  worker_pid;
        uint32_t generation;
        uint32_t init_phase;          /* 0=none, 1=preflight, 2=main_init, 3=done */
        uint32_t backend;
        uint32_t xrisp_present;
        uint32_t isp_fw_present;
        uint32_t hw_camera_count;
        uint32_t preflight_hw_cams;
        uint32_t degraded_retries;
        uint32_t ondemand_reprobes;
        uint32_t total_reprobes;
        uint32_t crash_streak;
        uint32_t sensor_sock_ready;
        uint64_t preflight_elapsed_ms;
        uint64_t main_init_elapsed_ms;
        uint64_t total_init_elapsed_ms;
        uint64_t probe_timeout_ms;
        uint64_t stage_budget_ms;
        uint64_t total_budget_ms;
        uint64_t cooldown_ms;
        uint64_t updated_mono_ms;
        char     preflight_status[32];
        char     reason[64];
        char     last_fail_reason[64];
        char     last_trigger[32];
        uint32_t rpc_timeout_kills;
        uint32_t slowmo_hung_opmode_mask;
        uint32_t worker_consec_timeouts;
        uint32_t tof_idle_cleanups;
        uint32_t sensor_sock_reconnects;
    };

    DijunCamServerCore();
    ~DijunCamServerCore();

    DijunCamServerCore(const DijunCamServerCore &) = delete;
    DijunCamServerCore &operator=(const DijunCamServerCore &) = delete;

    void Init(const struct dijun_os4_probe_cfg *hal_cfg, const char *jpeg_dump_dir);
    /* Binds/listens immediately in DEGRADED_SW, then probes OS4 HAL asynchronously after socket bind. */
    void InitAsync(const struct dijun_os4_probe_cfg *hal_cfg, const char *jpeg_dump_dir);
    /* R2 Isolated ISP Worker Architecture:
     * Main arbiter parent NEVER dlopens librcam_rci_provider_wrapper.so; all OS4 RCI HAL
     * singletons & /dev/video0 fds run in an isolated xring_isp_worker subprocess. */
    void InitIsolatedWorker(
        const struct dijun_os4_probe_cfg *hal_cfg,
        const char *jpeg_dump_dir,
        const char *worker_exe_path = nullptr);
    static bool IsIspWorkerArgv(int argc, char **argv);
    static int RunIspWorkerMain(int argc, char **argv);
    void SetExitOnRouteB(bool enabled) { exit_on_route_b_ = enabled; }

    /* Run blocking `SOCK_SEQPACKET` server loop on `sock_path`. Returns 0 on clean shutdown. */
    int RunLoop(const char *sock_path, bool allow_self_uid, volatile sig_atomic_t *stop_flag);

    /* Query sensor table (for testing / probing without starting socket loop) */
    void BuildEnumResponse(struct dijun_cam_enum_resp *out);
    struct dijun_os4_hal_status hal_status();
    const Os4HalBridge &hal_bridge() const { return hal_bridge_; }
    Os4HalBridge &mutable_hal_bridge_for_test() { return hal_bridge_; }
    DijunHald8ColorLutPipeline &hald8_color_lut() { return hald8_color_lut_; }
    struct ZoomRoutingDiag {
        uint32_t active_sensor_id;
        uint32_t logical_zoom_x100;
        uint32_t active_zoom_x100;
        uint32_t lens_switch_count;
        uint8_t  tof_t2w_fallback_active;
        /* R4P8-C1 smooth zoom relay telemetry appended at tail */
        uint8_t  deferred_lens_switch_pending;
        uint8_t  async_lens_switch_inflight;
        uint8_t  reserved_r4p8;
        uint32_t drag_relay_events;
        uint32_t async_cfg_completed_count;
        uint32_t relay_frames_served;
    };

    void GetArbiterDiag(struct dijun_cam_arbiter_diag_resp *out);
    void GetZoomRoutingDiag(ZoomRoutingDiag *out);
    void TriggerEmergencyFlashOff(const char *reason) { ForceEmergencyFlashOff(reason); }

    /* Single-writer /data/vendor/dijun/camera_active.state tracker (matched to dijun_sensor_bridge).
     * Atomic openat(O_CREAT|O_EXCL|O_NOFOLLOW) + write("1\n"/"0\n") + renameat, zero fchmod/fchmodat.
     * Override path with env DIJUN_CAMERA_ACTIVE_STATE_PATH for isolated unit tests. */
    static bool AtomicWriteReadOnlyFile0644(
        const char *path,
        const char *data,
        size_t len,
        int *out_errno = nullptr) noexcept;
    static bool AtomicWriteCameraActiveState(const char *path, bool active, int *out_errno = nullptr) noexcept;
    static void EmergencyClearCameraActiveStateAsyncSafe() noexcept;
    static const char *ResolveCameraActiveStatePath() noexcept;
    static const char *ResolveHostSummaryPath() noexcept;
    static const char *ResolveSensorSocketPath() noexcept;
    static uint64_t ResolveOnDemandReprobeCooldownMs() noexcept;
    static uint64_t CalcStageWatchdogBudgetMs(uint64_t probe_timeout_ms) noexcept;
    static uint64_t CalcTotalWatchdogBudgetMs(uint64_t probe_timeout_ms, bool skip_preflight) noexcept;
    bool TryRequestOnDemandReprobe(ReprobeTrigger trigger);
    void GetWorkerWatchdogDiag(WorkerWatchdogDiag *out);
    bool PublishHostSummary(int *out_errno = nullptr);
    uint32_t AcquireCameraActiveRef();
    uint32_t ReleaseCameraActiveRef();
    void ResetCameraActiveRefs(bool force_write_zero);
    uint32_t camera_active_refcount();
    uint32_t slowmo_hung_opmode_mask();
    uint32_t rpc_timeout_kills();
    uint32_t tof_idle_cleanup_count();
    pid_t worker_reap_pending_pid();
    uint32_t worker_reap_timeouts();
    bool PollPendingWorkerReap();
    uint32_t lens_generation() const noexcept
    {
        return __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE);
    }
    uint32_t stale_frame_drops() const noexcept
    {
        return __atomic_load_n(&stale_frame_drops_, __ATOMIC_ACQUIRE);
    }
    uint32_t night_switch_cancels() const noexcept
    {
        return __atomic_load_n(&night_switch_cancels_, __ATOMIC_ACQUIRE);
    }
#if defined(DIJUN_HOST_UNITTEST)
    void TestCacheRelayFrame(
        const uint8_t *pixels,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        size_t byte_size,
        bool is_p010,
        bool was_hw)
    {
        CacheRelayFrameLocked(pixels, width, height, stride, byte_size, is_p010, was_hw);
    }
    int TestRenderRelayZoomFrame(
        uint8_t *dst_pixels,
        uint32_t width,
        uint32_t height,
        uint32_t dst_stride,
        size_t dst_bytes,
        bool is_p010)
    {
        return RenderRelayZoomFrameLocked(dst_pixels, width, height, dst_stride, dst_bytes, is_p010);
    }
    bool TestRelayFrameValid() const noexcept
    {
        return __atomic_load_n(&test_relay_frame_valid_, __ATOMIC_ACQUIRE) != 0u;
    }
    size_t TestRelayFrameCap() const noexcept
    {
        return __atomic_load_n(&test_relay_frame_cap_, __ATOMIC_ACQUIRE);
    }
    uint32_t TestPreviewWidth() const noexcept
    {
        return __atomic_load_n(&test_preview_w_, __ATOMIC_ACQUIRE);
    }
    uint32_t TestPreviewHeight() const noexcept
    {
        return __atomic_load_n(&test_preview_h_, __ATOMIC_ACQUIRE);
    }
    uint32_t TestStaleAsyncCfgSeq() const noexcept
    {
        return __atomic_load_n(&test_stale_async_cfg_seq_, __ATOMIC_ACQUIRE);
    }
    uint32_t TestStaleAsyncCfgDrops() const noexcept
    {
        return __atomic_load_n(&test_stale_async_cfg_drops_, __ATOMIC_ACQUIRE);
    }
    void TestSetRelayProbeContext(
        uint32_t active_sid,
        uint32_t base_sid,
        uint32_t lens_gen,
        uint32_t logical_z100,
        uint32_t active_z100) noexcept
    {
        active_sensor_id_ = active_sid;
        base_sensor_id_ = base_sid;
        __atomic_store_n(&lens_generation_, lens_gen, __ATOMIC_RELEASE);
        logical_zoom_x100_ = logical_z100;
        active_zoom_x100_ = active_z100;
        SyncTestProbeAtomicsLocked();
    }
    struct TestWorkerReapHooks {
        pid_t (*waitpid_fn)(pid_t pid, int *status, int options, void *ctx);
        int   (*kill_fn)(pid_t pid, int sig, void *ctx);
        void *ctx;
        uint64_t reap_budget_ms;
    };
    static void TestSetWorkerReapHooks(const TestWorkerReapHooks *hooks) noexcept;
    void TestInjectWorkerForReap(pid_t pid, int sock_fd, int state);
    void TestTriggerRpcTimeoutWatchdog(uint16_t opcode, bool is_timeout = true);
    int  TestTrySpawnIspWorker(const char *trigger_name);
    bool TestTryDispatchPendingRpcRespawn(uint64_t now_ms);
#endif
    /* R4-A4: Monotonic hardware sensor timestamp sanitizer with jump-clamp & wall-clock fallback.
     * Guarantees strict monotonicity (*io_last_emitted_ts_ns strictly increases), preserves true
     * hardware frame cadence across BOOTTIME/MONOTONIC offset, and defends against zero/backward/huge jumps. */
    static uint64_t SanitizeSensorTimestampNs(
        uint64_t raw_hw_ts_ns,
        uint64_t wall_now_ns,
        int32_t target_fps_max,
        uint64_t *io_last_emitted_ts_ns,
        uint64_t *io_last_raw_hw_ts_ns,
        uint64_t *io_last_wall_ns) noexcept;

    /* Public for modular unit dispatch */
    void HandleFrame(
        int cfd,
        int (&clients)[kMaxClients],
        const struct dijun_sc_hdr40 &hdr,
        const uint8_t *payload,
        int rx_fds[DIJUN_SC_MAX_FDS]);
    void OnClientClosed(int cfd, int (&clients)[kMaxClients]);
    void TickWatchdog(int (&clients)[kMaxClients]);

private:
    struct DpsJob {
        bool     active;
        int      owner_fd;
        uint64_t session_id;
        uint32_t sensor_id;
        uint32_t full_w;
        uint32_t full_h;
        uint32_t zoom_x100;
        uint8_t  isz_mode;
        uint8_t  hald8_color_style;
        uint8_t  hald8_color_style_set;
        uint8_t  mivi_mode;
        int32_t  jpeg_orient;
        uint32_t jpeg_qual;
        char     image_id[32];
    };

    struct CamActiveHandoverGuard {
        DijunCamServerCore *core = nullptr;
        void Arm(DijunCamServerCore *c)
        {
            if (c && !core) {
                (void)c->AcquireCameraActiveRef();
                core = c;
            }
        }
        void Release()
        {
            if (core) {
                DijunCamServerCore *c = core;
                core = nullptr;
                (void)c->ReleaseCameraActiveRef();
            }
        }
        ~CamActiveHandoverGuard()
        {
            Release();
        }
    };

    void ResetSessionLocked(bool force_flash_off = false, bool skip_hw_stop = false);
    void ResetSettingsToDefaultsLocked();
    void ForceEmergencyFlashOff(const char *reason);
    bool HasShareClientLocked(int cfd) const;
    bool AddShareClientLocked(int cfd);
    bool RemoveShareClientLocked(int cfd);
    bool ClearAllShareClientsLocked();
    bool HasPendingCameraActiveCleanup();
    void LogCameraActiveWriteWarnLocked(const char *path, bool active, int err);
    const struct dijun_cam_sensor_desc *FindSensor(uint32_t sensor_id) const;
    void BroadcastDeviceAvailable(int (&clients)[kMaxClients], int skip_fd);
    void PopulateDefaultSensors(uint32_t backend);
    int RouteZoomAndConfigureLocked(
        uint32_t requested_z100,
        bool allow_configure,
        uint32_t ready_wait_ms = 4000u,
        bool allow_drag_defer = false,
        bool allow_async_switch = false);
    void PublishZoomRoutingDiagLocked();
    void CancelDeferredLensSwitchLocked();
    void InvalidateRelayFrameLocked(bool release_buffer = false);
    void CacheRelayFrameLocked(
        const uint8_t *pixels,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        size_t byte_size,
        bool is_p010,
        bool was_hw);
    int RenderRelayZoomFrameLocked(
        uint8_t *dst_pixels,
        uint32_t width,
        uint32_t height,
        uint32_t dst_stride,
        size_t dst_bytes,
        bool is_p010);
    int StartAsyncWorkerConfigureLocked(uint32_t prev_sid);
    void CompleteAsyncWorkerConfigureLocked(int rpc_status, const void *state_resp_ptr);
    void DrainAsyncWorkerConfigureLocked(bool suppress_resync);
    void MaybeFireDeferredLensSwitchLocked();
    void ConvergePendingLensSwitchForStillLocked();
    bool IsEffectiveSensorFailed(uint32_t sensor_id) const;
    int EnsureIspWorkerStarted();
    int SpawnIspWorker(const char *trigger_name = nullptr);
    void CloseAndReapIspWorker(bool fast_yield_route_b, uint32_t *out_closed_fds, uint64_t *out_elapsed_us);
    void HandleWorkerRpcTimeoutWatchdog(uint16_t opcode, bool is_timeout = true);
    bool TryDispatchPendingRpcWatchdogRespawn(uint64_t now_ms);
    void MaybeCleanupTofWhenAllSessionsIdle(const char *reason);
    void PumpIspWorkerEvents(int wait_ms);
    bool WaitIspWorkerReadyBounded(uint32_t max_wait_ms);
    bool SampleSensorSocketEdge(uint64_t now_ms, bool force_sample);
    bool IsHardwarePrereqReadyForReprobe() const;
    void SyncWatchdogDiagSnapshot(bool publish_summary, bool publish_host_status = false);
    static bool WriteHostSummarySnapshot(
        const char *path,
        const WorkerWatchdogDiag &d,
        int *out_errno) noexcept;
    void WriteHostStatusFileAtomic(const struct dijun_os4_hal_status &st) const;
    int WorkerConfigureCurrentLocked(uint32_t ready_wait_ms = 2000u);
    int WorkerRpc(
        uint16_t opcode,
        const void *req_payload,
        uint32_t req_len,
        const int *tx_fds,
        uint16_t tx_fd_count,
        void *resp_payload,
        size_t resp_cap,
        int timeout_ms,
        int cancel_watch_client_fd = -1);
    void FillRenderParamsLocked(
        uint32_t frame_num,
        uint32_t w,
        uint32_t h,
        uint32_t stride,
        uint32_t exp_us,
        uint32_t iso,
        struct dijun_isp_render_params *out) const;
    void StartAsyncHalProbeIfNeeded(int listen_fd);
    void StartInProcessHalProbeThread();
    void FinalizePreflightFailure(const char *reason, const char *stage, int32_t err, bool is_timeout);
    void CleanupPreflightChild();
    void SyncAsyncProbeCompletion();
    void JoinOrDetachAsyncProbe(bool is_stopping);
    static void *HalProbeThreadEntry(void *arg);
    int RenderFrameSafe(
        const struct dijun_isp_render_params *params,
        uint8_t *nv12_buf,
        size_t buf_bytes,
        int dmabuf_fd);

    void HandleAcquire(int cfd, int (&clients)[kMaxClients], const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleRelease(int cfd, int (&clients)[kMaxClients], const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleConfigure(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleStopStream(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleEnumCameras(int cfd, const struct dijun_sc_hdr40 &hdr);
    void HandleGetAbility(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleUpdateSettings(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleQueueFrame(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload, int rx_fds[DIJUN_SC_MAX_FDS]);
    void HandleQuickView(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload, int rx_fds[DIJUN_SC_MAX_FDS]);
    void HandleDpsProcess(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleCaptureStill(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleSetColorCube(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload, int rx_fds[DIJUN_SC_MAX_FDS]);
    void HandleSyncHald8ColorConfig(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleBorrowFrame(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleGetArbiterDiag(int cfd, const struct dijun_sc_hdr40 &hdr);

    Os4HalBridge hal_bridge_;
    Os4HalBridge fallback_bridge_;
    DijunHald8ColorLutPipeline hald8_color_lut_;
    bool async_probe_requested_;
    bool hal_published_;
    int async_probe_state_;
    bool probe_thread_started_;
    pthread_t probe_thread_;
    int probe_wake_fd_;
    pid_t preflight_pid_;
    int preflight_pipe_fd_;
    int preflight_state_; /* 0=idle, 1=running, 2=passed, 3=failed, 4=timed_out */
    uint8_t preflight_rx_buf_[sizeof(struct dijun_os4_preflight_result)];
    size_t preflight_rx_len_;
    uint64_t probe_start_ms_;
    uint64_t probe_timeout_ms_;
    bool probe_timed_out_;
    struct dijun_os4_probe_cfg async_cfg_;
    char async_provider_[256];
    char async_mapper_[256];
    char async_xrisp_[256];
    char async_isp_fw_[256];
    struct dijun_cam_sensor_desc sensors_[DIJUN_CAM_MAX_SENSORS];
    char jpeg_dump_dir_[256];

    uint64_t next_sid_;
    uint32_t next_dps_seq_;
    uint64_t active_sid_;
    uint32_t active_route_;
    uint32_t active_priority_;
    uint32_t base_sensor_id_;
    uint32_t active_sensor_id_;
    uint32_t logical_zoom_x100_;
    uint32_t active_zoom_x100_;
    uint8_t  tof_t2w_fallback_active_;
    uint32_t lens_switch_count_;
    uint32_t handoff_smooth_frames_;
    uint64_t last_lens_switch_ms_;
    /* R4P8-C1 smooth zoom drag digital relay + non-blocking async lens switch state */
    uint64_t last_zoom_update_ms_;
    uint32_t last_zoom_update_z100_;
    uint32_t rapid_zoom_streak_;
    bool     deferred_lens_switch_pending_;
    uint32_t deferred_target_sid_;
    uint32_t deferred_target_z100_;
    uint64_t deferred_switch_due_ms_;
    bool     async_cfg_inflight_;
    uint32_t async_cfg_seq_;
    uint32_t async_cfg_target_sid_;
    uint32_t async_cfg_prev_sid_;
    uint64_t async_cfg_start_ms_;
    int      async_cfg_timeout_ms_;
    bool     async_cfg_resync_needed_;
    bool     async_cfg_settings_dirty_;
    uint32_t async_cfg_resync_hops_;
    uint32_t drag_relay_events_;
    uint32_t async_cfg_completed_count_;
    uint32_t relay_frames_served_;
    uint8_t *relay_frame_buf_;
    size_t   relay_frame_cap_;
    size_t   relay_frame_bytes_;
    uint32_t relay_frame_w_;
    uint32_t relay_frame_h_;
    uint32_t relay_frame_stride_;
    uint32_t relay_frame_sensor_id_;
    uint32_t relay_frame_base_sensor_id_;
    uint32_t relay_frame_logical_zoom_x100_;
    uint32_t relay_frame_active_zoom_x100_;
    uint32_t relay_frame_gen_;
    uint64_t relay_frame_ts_ms_;
    bool     relay_frame_is_p010_;
    bool     relay_frame_was_hw_;
    bool     relay_frame_valid_;
    bool     worker_zoom_ois_dirty_;
    uint32_t stale_async_cfg_seq_;
    uint32_t stale_async_cfg_drops_;
    int      owner_fd_;
    bool     preempt_pending_;
    int      pending_cfd_;
    struct dijun_sc_hdr40 pending_hdr_;
    struct dijun_cam_acquire_req pending_req_;
    uint64_t preempt_deadline_ms_;
    uint32_t preview_w_;
    uint32_t preview_h_;
    uint32_t preview_fmt_;
    uint32_t capture_w_;
    uint32_t capture_h_;
    bool     dps_enabled_;
    struct dijun_cam_settings settings_;
    bool     exit_on_route_b_;
    DpsJob   dps_jobs_[kMaxDpsJobs];
    uint32_t route_b_handover_count_;
    uint32_t route_a_reclaim_count_;
    uint32_t borrow_frame_count_;
    uint32_t dps_completed_count_;
    uint64_t last_handover_us_;
    uint64_t max_handover_us_;
    uint32_t closed_xrisp_fds_last_;
    bool     isolated_worker_mode_;
    int      worker_state_; /* 0=idle, 1=starting, 2=ready, 3=degraded, 4=yielded_route_b, 5=reap_pending */
    pid_t    worker_pid_;
    pid_t    worker_reap_pending_pid_;
    uint64_t worker_reap_pending_since_ms_;
    uint32_t worker_reap_timeouts_;
    int      worker_sock_fd_;
    uint32_t worker_seq_gen_;
    uint32_t worker_generation_;
    uint32_t worker_crash_streak_;
    uint32_t worker_degraded_retries_;
    uint32_t worker_ondemand_reprobes_;
    uint32_t worker_total_reprobes_;
    uint32_t worker_init_phase_; /* 0=none, 1=preflight, 2=main_init, 3=done */
    bool     worker_skip_preflight_cur_;
    uint64_t worker_spawn_ms_;
    uint64_t worker_phase_start_ms_;
    uint64_t worker_degraded_since_ms_;
    uint64_t worker_last_reprobe_ms_;
    uint64_t worker_reprobe_cooldown_ms_;
    uint64_t worker_last_pf_ms_;
    uint64_t worker_last_main_ms_;
    uint64_t worker_last_total_ms_;
    uint32_t worker_last_pf_cams_;
    char     worker_last_pf_status_[32];
    char     worker_last_fail_reason_[64];
    char     worker_last_trigger_[32];
    bool     sensor_sock_sampled_;
    bool     sensor_sock_seen_;
    bool     sensor_sock_edge_pending_;
    bool     sensor_sock_summary_dirty_;
    uint32_t sensor_sock_reconnect_count_;
    dev_t    sensor_sock_dev_;
    ino_t    sensor_sock_ino_;
    uint64_t sensor_sock_last_poll_ms_;
    uint64_t sensor_prereq_backoff_until_ms_;
    pthread_mutex_t worker_reprobe_mu_;
    bool     worker_reprobe_in_flight_;
    bool     worker_ondemand_attempt_active_;
    bool     runloop_active_;
    pthread_t runloop_tid_;
    uint32_t pending_async_reprobe_trigger_; /* 0=none, else static_cast<uint32_t>(trigger)+1 */
    WorkerWatchdogDiag watchdog_diag_cache_;
    ZoomRoutingDiag zoom_routing_cache_;
    bool     worker_preflight_passed_once_;
    bool     worker_stream_configured_;
    bool     worker_session_touched_;
    uint32_t worker_consec_timeout_count_;
    uint32_t worker_rpc_timeout_kills_;
    uint64_t worker_rpc_respawn_window_start_ms_;
    uint32_t worker_rpc_respawns_in_window_;
    uint64_t worker_rpc_respawn_backoff_until_ms_;
    bool     worker_rpc_respawn_pending_;
    uint32_t slowmo_hung_opmode_mask_;
    int32_t  worker_inflight_configure_opmode_;
    int32_t  worker_active_hal_opmode_;
    uint32_t tof_idle_cleanup_count_;
    uint32_t worker_failed_sensor_mask_;
    uint32_t lens_generation_;
    uint32_t stale_frame_drops_;
    uint32_t night_switch_cancels_;
    uint64_t last_emitted_ts_ns_;
    uint64_t last_raw_hw_ts_ns_;
    uint64_t last_wall_ts_ns_;
    struct dijun_os4_hal_status worker_last_status_;
    struct dijun_os4_hw_diag worker_last_hw_diag_;
    Os4HalBridge::dijun_hw_result_meta worker_last_hw_meta_;
    char     worker_exe_path_[256];

    pthread_mutex_t cam_active_mu_;
    uint32_t cam_active_refcount_;
    bool     cam_active_sig_registered_;
    bool     cam_active_written_active_;
    bool     cam_active_needs_clear_;
    bool     owner_state_active_;
    int      share_client_fds_[kMaxClients];
    char     cam_active_last_path_[256];
    uint64_t cam_active_last_warn_ms_;
#if defined(DIJUN_HOST_UNITTEST)
    uint8_t  test_relay_frame_valid_;
    size_t   test_relay_frame_cap_;
    uint32_t test_preview_w_;
    uint32_t test_preview_h_;
    uint32_t test_stale_async_cfg_seq_;
    uint32_t test_stale_async_cfg_drops_;
    void SyncTestProbeAtomicsLocked() noexcept
    {
        __atomic_store_n(&test_relay_frame_valid_, relay_frame_valid_ ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&test_relay_frame_cap_, relay_frame_cap_, __ATOMIC_RELEASE);
        __atomic_store_n(&test_preview_w_, preview_w_, __ATOMIC_RELEASE);
        __atomic_store_n(&test_preview_h_, preview_h_, __ATOMIC_RELEASE);
        __atomic_store_n(&test_stale_async_cfg_seq_, stale_async_cfg_seq_, __ATOMIC_RELEASE);
        __atomic_store_n(&test_stale_async_cfg_drops_, stale_async_cfg_drops_, __ATOMIC_RELEASE);
    }
#else
    static inline void SyncTestProbeAtomicsLocked() noexcept {}
#endif

    bool IsProviderCandidateReadable() const;
};

#endif /* DIJUN_CAM_SERVER_CORE_H */
