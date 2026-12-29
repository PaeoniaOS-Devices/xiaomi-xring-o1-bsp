/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_BACKEND_ROUTER_H
#define DIJUN_CAM_BACKEND_ROUTER_H

/* ============================================================================
 * CAM-S1/S2 Camera Backend Router (`CamBackendRouter`)
 *
 * Wave C4 (Decision 3B) Single-Engine Router:
 * Reads `/vendor/etc/dijun/camera_provider.conf` (with Fail-Closed override at
 * `/data/vendor/dijun/camera_provider.conf`) and routes exclusively to the
 * stock OS4 AIDL V2 backend (`Os4AidlHalBackend`).
 *   - `enable=1` + `backend_mode=aidl_dual` or `aidl_only`:
 *       Routes directly to `Os4AidlHalBackend`. On any init/runtime failure,
 *       latches explicit diagnostics (`DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED`).
 *   - Any invalid/unsupported mode, unknown key, or `enable=0`:
 *       Rejected Fail-Closed (`DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED`).
 * ============================================================================ */

#include "cam_hal_types.h"
#include "cam_server_core.h"
#include "os4_aidl_hal_backend.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DIJUN_CAM_PROV_CONF_DEFAULT   "/vendor/etc/dijun/camera_provider.conf"
#define DIJUN_CAM_PROV_CONF_OVERRIDE  "/data/vendor/dijun/camera_provider.conf"
#define DIJUN_CAM_AIDL_DIAG_PATH      "/data/vendor/dijun/cam_aidl_backend_diag.txt"

enum dijun_cam_route_decision : uint32_t {
    DIJUN_CAM_ROUTE_DECISION_UNSET       = 0u,
    DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE = 2u,
    DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED = 3u,
};

enum dijun_cam_conf_mode : uint32_t {
    DIJUN_CAM_CONF_MODE_AIDL_DUAL  = 1u,
    DIJUN_CAM_CONF_MODE_AIDL_ONLY  = 2u,
};

struct dijun_cam_router_config {
    bool     enable;
    uint32_t backend_mode; /* dijun_cam_conf_mode */
    bool     isolate_mount_ns;
    char     binderfs_mount_dir[256];
    char     control_sock_path[256];
    uint32_t start_timeout_ms;
    char     loaded_path[256];
};

struct dijun_cam_router_status {
    uint32_t decision; /* dijun_cam_route_decision */
    bool     config_loaded;
    int32_t  config_err;
    bool     config_enable;
    uint32_t config_backend_mode;
    bool     silent_fallback_allowed; /* ALWAYS false */
    uint32_t fail_closed_reject_count;
    char     config_path[256];
    char     reason[160];
    struct dijun_aidl_backend_diag aidl_diag;
};

class CamBackendRouter {
public:
    CamBackendRouter();
    ~CamBackendRouter();

    CamBackendRouter(const CamBackendRouter &) = delete;
    CamBackendRouter &operator=(const CamBackendRouter &) = delete;

    /* Load camera_provider.conf (override -> default) with O_NOFOLLOW + Fail-Closed validation */
    int LoadConfig(const char *override_path, const char *default_path);
    int LoadConfigFile(const char *conf_path);

    bool ShouldUseAidl() const noexcept;
    bool AllowSilentFallback() const noexcept { return false; }

    /* Boot-time 0-resident standby (saves config & populates descriptors without acquiring lease) */
    int InitAidlStandby(const char *truth_override_path = nullptr, const char *truth_default_path = nullptr);
    /* On-demand connect / auto-reconnect self-healing */
    int EnsureAidlReady();
    /* Release Layer-4 lease on idle so CAM-S1 reclaims provider to 0 resident (defers if DPS active) */
    int ReleaseIdleLease();
    uint32_t ActiveDpsJobCount();
    bool DeferredIdleReclaimPending() const noexcept { return aidl_.DeferredIdleReclaimPending(); }
    /* Initialize selected AIDL backend eagerly (e.g. --probe-hal-only / tests) */
    void SetTruthDictPaths(const char *truth_override_path, const char *truth_default_path);
    void SetHighResGpmUpscaleSupported(bool supported) noexcept { highres_gpm_upscale_supported_ = supported; }
    int InitAidlBackend(const char *truth_override_path = nullptr, const char *truth_default_path = nullptr);
    void Shutdown();

    /* Wave C1 Pillar 3: Direct 1..4 request AOSP ConstrainedHighSpeed batch submission */
    int SubmitHfrFrameBatch(
        uint32_t base_frame_number,
        int32_t stream_id,
        const int *dmabuf_fds,
        uint32_t batch_count,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        uint32_t target_fps,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed,
        uint32_t wait_timeout_ms = 0u);

    /* Build C-style ops table for DijunCamServerCore::InitAidlBackend() */
    static const struct DijunCamAidlOps *ServerOps() noexcept;

    Os4AidlHalBackend &aidl_backend() noexcept { return aidl_; }
    const Os4AidlHalBackend &aidl_backend() const noexcept { return aidl_; }
    const struct dijun_cam_router_config &config() const noexcept { return cfg_; }
    void GetStatus(struct dijun_cam_router_status *out) const;
    size_t FormatStatusText(char *buf, size_t cap) const;
    bool WriteDiagFile(const char *path = nullptr) const;

    static const char *DecisionName(uint32_t decision) noexcept;
    static const char *ConfModeName(uint32_t mode) noexcept;

private:
    static int OpsInit(void *ctx);
    static int OpsInitStandby(void *ctx);
    static int OpsEnsureReady(void *ctx);
    static int OpsReleaseIdleLease(void *ctx);
    static void OpsShutdown(void *ctx);
    static uint32_t OpsEnumSensors(void *ctx, struct dijun_cam_sensor_desc *out_descs, uint32_t max_descs);
    static void OpsFillHalStatus(void *ctx, struct dijun_os4_hal_status *out);
    static int OpsConfigureStream(
        void *ctx,
        uint32_t sensor_id,
        uint32_t preview_w,
        uint32_t preview_h,
        uint32_t preview_wire_fmt,
        uint32_t capture_w,
        uint32_t capture_h,
        const struct dijun_cam_settings *settings);
    static int OpsStopStream(void *ctx);
    static int OpsRouteZoom(
        void *ctx,
        uint32_t logical_zoom_x100,
        uint32_t op_mode,
        uint32_t *out_physical_sid,
        uint32_t *out_rel_zoom_x100);
    static int OpsRouteZoomForSensor(
        void *ctx,
        uint32_t base_sensor_id,
        uint32_t logical_zoom_x100,
        uint32_t op_mode,
        uint32_t *out_physical_sid,
        uint32_t *out_rel_zoom_x100);
    static int OpsUpdateSettings(void *ctx, const struct dijun_cam_settings *settings);
    static int OpsCaptureStillV2(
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
    static int OpsSubmitFrame(
        void *ctx,
        int32_t stream_id,
        const struct dijun_isp_render_params *params,
        int dmabuf_fd,
        const struct dijun_cam_settings *settings);
    static int OpsCaptureStill(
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
    static void OpsGetLatestHwMeta(void *ctx, struct dijun_hw_result_meta *out);
    static void OpsFillHwDiag(void *ctx, struct dijun_os4_hw_diag *out);
    static int OpsYieldForRouteB(void *ctx, uint32_t max_budget_ms, uint64_t *out_elapsed_us);
    static int OpsReacquireAfterRouteB(void *ctx);
    static size_t OpsFormatSummary(void *ctx, char *buf, size_t cap);
    static bool OpsIsTransportDead(void *ctx);
    static uint32_t OpsActiveDpsJobs(void *ctx);
    static void OpsCancelWarmup(void *ctx);
    static void OpsClearCancelWarmup(void *ctx);
    static int OpsPrewarmProvider(
        void *ctx,
        uint32_t ttl_ms,
        const char *tag,
        uint32_t *out_clamped_ttl_ms,
        uint32_t *out_state_code,
        uint32_t *out_prewarm_flag);

    mutable pthread_mutex_t status_mu_;
    struct dijun_cam_router_config cfg_;
    Os4AidlHalBackend aidl_;
    uint32_t decision_;
    bool     config_loaded_;
    int32_t  config_err_;
    uint32_t fail_closed_reject_count_;
    char     reason_[160];
    char     truth_override_path_[256];
    char     truth_default_path_[256];
    bool     highres_gpm_upscale_supported_;
};

#endif /* DIJUN_CAM_BACKEND_ROUTER_H */
