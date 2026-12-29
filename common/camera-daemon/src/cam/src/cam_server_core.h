/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_SERVER_CORE_H
#define DIJUN_CAM_SERVER_CORE_H

/* ============================================================================
 * Shared Camera Arbiter & Multi-Sensor AIDL Core (`DijunCamServerCore`)
 *
 * Wave C4 (Decision 3B) Single-Engine Architecture:
 * Used identically by Bionic `/vendor/bin/xring_cam_host` (routing exclusively
 * through `Os4AidlHalBackend` over isolated `/dev/cam_binderfs`) and pure OHOS
 * musl `/vendor/bin/xring_cam_arbiter_stub` (`-nostdlib++` & ASan/TSan safe).
 * Zero handwritten CPU fake bokeh / 4-frame night / soft LUT / BLOB re-encode.
 * ============================================================================ */

#include "cam_hal_types.h"
#include "cam_wire_protocol.h"

#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* CAM-S2 C-style ops table decoupling DijunCamServerCore from Os4AidlHalBackend link unit */
struct DijunCamAidlOps {
    int      (*init)(void *ctx);
    int      (*init_standby)(void *ctx);
    int      (*ensure_ready)(void *ctx);
    int      (*release_idle_lease)(void *ctx);
    void     (*shutdown)(void *ctx);
    uint32_t (*enum_sensors)(void *ctx, struct dijun_cam_sensor_desc *out_descs, uint32_t max_descs);
    void     (*fill_hal_status)(void *ctx, struct dijun_os4_hal_status *out);
    int      (*configure_stream)(
        void *ctx,
        uint32_t sensor_id,
        uint32_t preview_w,
        uint32_t preview_h,
        uint32_t preview_wire_fmt,
        uint32_t capture_w,
        uint32_t capture_h,
        const struct dijun_cam_settings *settings);
    int      (*stop_stream)(void *ctx);
    int      (*route_zoom)(
        void *ctx,
        uint32_t logical_zoom_x100,
        uint32_t op_mode,
        uint32_t *out_physical_sid,
        uint32_t *out_rel_zoom_x100);
    int      (*submit_frame)(
        void *ctx,
        int32_t stream_id,
        const struct dijun_isp_render_params *params,
        int dmabuf_fd,
        const struct dijun_cam_settings *settings);
    int      (*capture_still)(
        void *ctx,
        uint32_t still_kind,
        const struct dijun_isp_render_params *params,
        int dmabuf_fd,
        uint8_t *mapped_buf,
        size_t buf_bytes,
        uint32_t flash_flags,
        const struct dijun_cam_settings *settings,
        uint32_t *out_raw_w,
        uint32_t *out_raw_h,
        uint8_t *out_raw_cfa,
        float out_cc_gains[4],
        uint8_t *out_cc_valid,
        struct dijun_flash_converge_stats *out_fstats);
    void     (*get_latest_hw_meta)(void *ctx, struct dijun_hw_result_meta *out);
    void     (*fill_hw_diag)(void *ctx, struct dijun_os4_hw_diag *out);
    int      (*yield_for_route_b)(void *ctx, uint32_t max_budget_ms, uint64_t *out_elapsed_us);
    int      (*reacquire_after_route_b)(void *ctx);
    size_t   (*format_summary)(void *ctx, char *buf, size_t cap);
    int      (*route_zoom_for_sensor)(
        void *ctx,
        uint32_t base_sensor_id,
        uint32_t logical_zoom_x100,
        uint32_t op_mode,
        uint32_t *out_physical_sid,
        uint32_t *out_rel_zoom_x100);
    int      (*update_settings)(void *ctx, const struct dijun_cam_settings *settings);
    int      (*capture_still_v2)(
        void *ctx,
        uint32_t still_kind,
        const struct dijun_isp_render_params *params,
        int dmabuf_fd,
        uint8_t *mapped_buf,
        size_t buf_bytes,
        uint32_t flash_flags,
        const struct dijun_cam_settings *settings,
        uint32_t *out_raw_w,
        uint32_t *out_raw_h,
        uint8_t *out_raw_cfa,
        float out_cc_gains[4],
        uint8_t *out_cc_valid,
        struct dijun_flash_converge_stats *out_fstats,
        size_t *out_blob_jpeg_len);
    bool     (*is_transport_dead)(void *ctx);
    uint32_t (*active_dps_jobs)(void *ctx);
    void     (*cancel_warmup)(void *ctx);
    void     (*clear_cancel_warmup)(void *ctx);
    int      (*prewarm_provider)(
        void *ctx,
        uint32_t ttl_ms,
        const char *tag,
        uint32_t *out_clamped_ttl_ms,
        uint32_t *out_state_code,
        uint32_t *out_prewarm_flag);
};

class DijunCamServerCore {
public:
    static constexpr size_t kMaxClients = 8;
    static constexpr size_t kMaxDpsJobs = 32;
    static constexpr const char *kDefaultCameraActiveStatePath = "/data/vendor/dijun/camera_active.state";
    static constexpr const char *kDefaultHostSummaryPath = "/data/vendor/dijun/cam_host_summary.txt";

    DijunCamServerCore();
    ~DijunCamServerCore();

    DijunCamServerCore(const DijunCamServerCore &) = delete;
    DijunCamServerCore &operator=(const DijunCamServerCore &) = delete;

    /* Pure OHOS musl standby arbiter mode without hardware ISP backend */
    void InitStandbyNoHardware(const char *jpeg_dump_dir);

    /* CAM-S1/S2 Stock OS4 AIDL V2 Provider Backend Mode:
     * Routes directly through CamBackendRouter -> Os4AidlHalBackend.
     * When eager_init == false (default daemon boot), enters 0-resident standby and
     * lazily acquires the Layer-4 provider lease on the first camera client request. */
    int InitAidlBackend(
        const struct DijunCamAidlOps *ops,
        void *ctx,
        const char *jpeg_dump_dir,
        bool eager_init = false);

    bool aidl_backend_mode() const noexcept { return aidl_backend_mode_; }
    void SetExitOnRouteB(bool enabled) { exit_on_route_b_ = enabled; }

    /* Run blocking `SOCK_SEQPACKET` server loop on `sock_path`. Returns 0 on clean shutdown. */
    int RunLoop(const char *sock_path, bool allow_self_uid, volatile sig_atomic_t *stop_flag);

    /* Query sensor table (for testing / probing without starting socket loop) */
    void BuildEnumResponse(struct dijun_cam_enum_resp *out);
    struct dijun_os4_hal_status hal_status();

    struct ZoomRoutingDiag {
        uint32_t active_sensor_id;
        uint32_t logical_zoom_x100;
        uint32_t active_zoom_x100;
        uint32_t lens_switch_count;
        uint8_t  tof_t2w_fallback_active;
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

    /* Single-writer /data/vendor/dijun/camera_active.state tracker */
    static bool AtomicWriteReadOnlyFile0644(
        const char *path,
        const char *data,
        size_t len,
        int *out_errno = nullptr) noexcept;
    static bool AtomicWriteCameraActiveState(const char *path, bool active, int *out_errno = nullptr) noexcept;
    static void EmergencyClearCameraActiveStateAsyncSafe() noexcept;
    static const char *ResolveCameraActiveStatePath() noexcept;
    static const char *ResolveHostSummaryPath() noexcept;
    bool PublishHostSummary(int *out_errno = nullptr);
    uint32_t AcquireCameraActiveRef();
    uint32_t ReleaseCameraActiveRef();
    void ResetCameraActiveRefs(bool force_write_zero);
    uint32_t camera_active_refcount();
    uint32_t tof_idle_cleanup_count();
    uint32_t active_client_count() const noexcept
    {
        return __atomic_load_n(&active_client_count_, __ATOMIC_ACQUIRE);
    }
    uint64_t active_session_id() const noexcept
    {
        return __atomic_load_n(&active_sid_, __ATOMIC_ACQUIRE);
    }
    uint32_t idle_lease_reclaim_count() const noexcept
    {
        return __atomic_load_n(&idle_lease_reclaim_count_, __ATOMIC_ACQUIRE);
    }
    bool deferred_idle_reclaim_pending() const noexcept
    {
        return __atomic_load_n(&deferred_idle_reclaim_pending_, __ATOMIC_ACQUIRE) != 0;
    }
    uint32_t active_dps_jobs_count() const noexcept
    {
        return __atomic_load_n(&active_dps_jobs_cached_, __ATOMIC_ACQUIRE);
    }
    uint32_t dps_timeout_reaps() const noexcept
    {
        return __atomic_load_n(&dps_timeout_reaps_, __ATOMIC_ACQUIRE);
    }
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
    uint32_t still_exif_sof_mismatches() const noexcept
    {
        return __atomic_load_n(&still_exif_sof_mismatches_, __ATOMIC_ACQUIRE);
    }
    static int32_t ResolveStillExifOrientationDeg(
        uint32_t sensor_id,
        int32_t req_deg,
        uint8_t capture_mirror = 0u) noexcept;

    /* Monotonic hardware sensor timestamp sanitizer with jump-clamp & wall-clock fallback */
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
        uint64_t deadline_ms;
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
    static void *AsyncWarmupThreadEntry(void *arg);
    bool IsWarmupRunningLocked() const;
    void ApplyWarmupResultLocked(int rc, bool was_reacq);
    void ReapCompletedWarmupLocked();
    void StartAsyncAidlWarmupLocked(bool is_reacquire);
    int  WaitAsyncAidlWarmupLocked();
    void CancelAndJoinAsyncAidlWarmupLocked();
    int  EnsureAidlReadyLocked();
    uint32_t ReapAndCountActiveDpsJobsLocked();
    void ReleaseIdleLeaseIfUnusedLocked();
    void RefreshAidlSensorsLocked();
    bool HasAnyShareClientLocked() const;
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
        bool allow_drag_defer = false);
    void PublishZoomRoutingDiagLocked();
    void CancelDeferredLensSwitchLocked();
    void MaybeFireDeferredLensSwitchLocked();
    void ConvergePendingLensSwitchForStillLocked();
    void MaybeCleanupTofWhenAllSessionsIdle(const char *reason);
    void FillRenderParamsLocked(
        uint32_t frame_num,
        uint32_t w,
        uint32_t h,
        uint32_t stride,
        uint32_t exp_us,
        uint32_t iso,
        struct dijun_isp_render_params *out) const;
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
    void HandlePrelaunchWarmup(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandlePrewarmProvider(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleBorrowFrame(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload);
    void HandleGetArbiterDiag(int cfd, const struct dijun_sc_hdr40 &hdr);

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
    uint64_t last_zoom_update_ms_;
    uint32_t last_zoom_update_z100_;
    uint32_t rapid_zoom_streak_;
    bool     deferred_lens_switch_pending_;
    uint32_t deferred_target_sid_;
    uint32_t deferred_target_z100_;
    uint64_t deferred_switch_due_ms_;
    uint32_t drag_relay_events_;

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

    pthread_mutex_t state_mu_;
    ZoomRoutingDiag zoom_routing_cache_;
    uint32_t tof_idle_cleanup_count_;
    uint32_t active_client_count_;
    uint32_t idle_lease_reclaim_count_;
    int      deferred_idle_reclaim_pending_;
    uint32_t active_dps_jobs_cached_;
    uint32_t dps_timeout_reaps_;
    bool     aidl_lease_acquired_;
    bool     aidl_lease_touched_;
    uint32_t lens_generation_;
    uint32_t stale_frame_drops_;
    uint32_t night_switch_cancels_;
    uint32_t still_exif_sof_mismatches_;
    uint64_t last_emitted_ts_ns_;
    uint64_t last_raw_hw_ts_ns_;
    uint64_t last_wall_ts_ns_;

    pthread_mutex_t cam_active_mu_;
    uint32_t cam_active_refcount_;
    bool     cam_active_sig_registered_;
    bool     cam_active_written_active_;
    bool     cam_active_needs_clear_;
    bool     owner_state_active_;
    int      share_client_fds_[kMaxClients];
    char     cam_active_last_path_[256];
    uint64_t cam_active_last_warn_ms_;

    bool     aidl_backend_mode_;
    bool     aidl_yielded_route_b_;
    const struct DijunCamAidlOps *aidl_ops_;
    void    *aidl_ctx_;

    mutable pthread_mutex_t warmup_mu_;
    pthread_t warmup_thread_;
    bool      warmup_thread_valid_;
    bool      warmup_running_;
    bool      warmup_is_reacquire_;
    int       warmup_rc_;
    uint64_t  prelaunch_warmup_deadline_ms_;
    bool      eager_init_hold_until_first_client_;
};

#endif /* DIJUN_CAM_SERVER_CORE_H */
