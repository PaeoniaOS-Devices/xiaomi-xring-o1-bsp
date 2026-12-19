/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_OS4_HAL_BRIDGE_H
#define DIJUN_OS4_HAL_BRIDGE_H

/* ============================================================================
 * OS4.0.5.0 RCI HAL & `mapper.xring.so` Bridge (`Os4HalBridge`)
 *
 * 运行在 Bionic Sidecar (`/vendor/bin/xring_cam_host`)，通过二进制精确 ABI 接入：
 *   1. `/dev/xrisp-manager` (-> `/dev/video0`) / `/dev/media0` / `/dev/dma_heap/system` / `/odm/firmware/isp_firmware`
 *   2. `librcam_rci_provider_wrapper.so` (`getRciCameraProviderInstance`)
 *      -> `RCam::CameraProvider` (vptr+0x20 getCameraIdList, +0x28 getDeviceInterface)
 *      -> `RCam::CameraDevice`   (vptr+0x18 getCharacteristics, +0x28 open)
 *      -> `RCam::CameraDeviceSession` (vptr+0x10 constructDefault, +0x18 configureStreams,
 *                                      +0x20 processCaptureRequest, +0x28 flush, +0x30 close)
 *   3. `mapper.xring.so` (`AIMapper_loadIMapper` + `mali_gralloc_buffer_allocate` via AAPCS64 x8 sret)
 *   4. `/data/vendor/sidecar_diag.log` 逐阶段硬件诊断日志；失败时安全回退可区分诊断帧，绝不黑屏或 abort。
 * ============================================================================ */

#include "cam_wire_protocol.h"
#include "jpeg_encoder.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_XRING_HANDLE_VERSION 12
#define DIJUN_XRING_HANDLE_NUM_FDS 2
#define DIJUN_XRING_HANDLE_NUM_INTS 45
#define DIJUN_XRING_HANDLE_MAGIC 0x03141592u

struct dijun_xring_private_handle {
    int32_t  version;
    int32_t  numFds;
    int32_t  numInts;
    int32_t  share_fd;
    int32_t  attr_fd;
    uint32_t magic;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;
    uint32_t size;
    uint32_t reserved[39];
};

typedef char check_xring_handle_sz_[
    (sizeof(struct dijun_xring_private_handle) == (3 + 2 + 45) * 4) ? 1 : -1];

#define DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS 12000u

struct dijun_os4_probe_cfg {
    const char *provider_so_path;
    const char *mapper_so_path;
    const char *xrisp_dev_path;
    const char *isp_fw_path;
    uint8_t     enable_hw_probe;
    uint8_t     require_xrisp_dev;
    uint8_t     skip_fork_preflight;  /* 0 = run fork() isolated preflight before in-process probe */
    uint8_t     quiet_internal_init;  /* 1 = internal fallback placeholder; suppress misleading DEGRADED_SW log */
    uint32_t    preflight_timeout_ms; /* 0 = use DIJUN_HAL_PROBE_TIMEOUT_MS or default 12000ms */
};

#define DIJUN_OS4_PREFLIGHT_MAGIC 0x50464C54u /* 'PFLT' */

struct dijun_os4_preflight_result {
    uint32_t magic;
    int32_t  rc;
    int32_t  crash_sig;
    uint32_t provider_loaded;
    uint32_t mapper_loaded;
    uint32_t hw_camera_count;
    uint64_t elapsed_ms;
    char     stage[64];
    char     reason[64];
    char     detail[384];
};

struct dijun_os4_hal_status {
    uint32_t backend; /* enum dijun_cam_hal_backend */
    uint8_t  xrisp_present;
    uint8_t  isp_fw_present;
    uint8_t  provider_loaded;
    uint8_t  mapper_loaded;
    uint32_t hw_camera_count;
    char     reason[64];
};

struct dijun_os4_hw_diag {
    uint32_t stream_configured;
    int32_t  last_hw_error;
    uint32_t active_sensor_id;
    uint32_t hw_width;
    uint32_t hw_height;
    uint32_t hw_override_format;
    uint64_t hw_frames_delivered;
    uint64_t hw_fallback_frames;
    char     last_stage[64];
    uint32_t last_hal_zoom_x100;
    uint8_t  last_hal_ois_mode;
    uint8_t  last_hal_video_stab_mode;
    uint8_t  reserved_w38[2];
    /* W38-R4 telemetry appended at tail */
    uint32_t last_operation_mode;
    int32_t  last_hal_op_mode;
    int32_t  last_fps_min;
    int32_t  last_fps_max;
    int64_t  last_frame_duration_ns;
    int64_t  last_max_exposure_ns;
    uint32_t last_req_template;
    uint32_t buffer_error_recovered;
    uint32_t request_error_recovered;
    uint32_t last_manual_iso;
    uint64_t last_manual_exposure_ns;
    float    last_manual_focus_distance;
    int32_t  last_manual_wb_kelvin;
    float    last_wb_gains[4];
    /* W42-CAM zero-colorbar & auto-recovery telemetry appended at tail */
    uint64_t hw_recover_attempts;
    uint64_t hw_recover_successes;
    uint64_t hw_hold_frames;
    uint64_t colorbar_debug_frames;
    /* W43-CAM bounded TearDown self-healing telemetry appended at tail */
    uint64_t hw_teardown_timeouts;
    /* W46-CAM OIS {0,3,4}, vi530x dToF, sip2326lr1n flicker & Fail-Safe AI AWB telemetry appended at tail */
    uint8_t  ois_supported;
    uint8_t  ois_fw_present;
    uint8_t  ois_active_mode;
    uint8_t  tof_node_present;
    uint16_t tof_distance_mm;
    uint8_t  flicker_node_present;
    uint8_t  flicker_detected_hz;
    uint8_t  last_antibanding_mode;
    uint8_t  npu_aiawb_gate;
    uint8_t  npu_aiawb_degraded;
    uint8_t  bayer_cfa_pattern;
    int32_t  npu_aiawb_probe_rc;
    uint64_t ois_gyro_sync_ts_ns;
    uint32_t ois_telemetry_updates;
    uint32_t tof_probe_count;
    uint32_t flicker_probe_count;
    uint32_t npu_aiawb_enabled_count;
    uint32_t npu_aiawb_degraded_count;
    char     last_aiawb_source[48];
    /* SAT / ISZ / Route B ISP Handover telemetry appended at tail */
    uint8_t  sat_node_present;
    uint8_t  sat_dual_standby_ready;
    uint8_t  isz_active_mode;          /* enum dijun_cam_isz_mode */
    uint8_t  isp_yielded_route_b;      /* 1 when /dev/xrisp-manager closed for Route B */
    int16_t  parallax_dx_px;
    int16_t  parallax_dy_px;
    uint32_t isz_crop_rect_50mp[4];    /* x, y, w, h on 8192x6144 full-res sensor array */
    uint32_t route_b_yield_count;
    uint32_t route_b_reacquire_count;
    uint64_t last_route_b_yield_us;
    /* Closed-Loop Gyro OIS (/dev/ois + SensorHub + persist calibration) telemetry */
    uint8_t  ois_node_present;
    uint8_t  ois_closed_loop_active;
    uint8_t  ois_persist_cal_present;
    uint8_t  ois_shub_router_present;
    uint32_t ois_open_count;
    uint32_t ois_gyro_samples_read;
    /* MOD05 authentic RAW16 DNG, passive evdev ToF, flicker CCT & front opMode fallback telemetry */
    uint32_t raw16_capture_attempts;
    uint32_t raw16_capture_ok;
    uint32_t raw16_fail_closed_count;
    int32_t  last_raw16_rc;
    uint32_t flicker_cct_kelvin;
    uint8_t  front_video_op_fallback;
    uint8_t  tof_evdev_active;
    uint8_t  reserved_mod05[2];
};

void dijun_xring_init_private_handle(
    struct dijun_xring_private_handle *out,
    int share_fd,
    int attr_fd,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t format,
    uint32_t size);

int dijun_xring_validate_private_handle(
    const void *native_handle_bytes,
    size_t byte_len,
    uint32_t *out_magic);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
class Os4HalBridge {
public:
    Os4HalBridge();
    ~Os4HalBridge();

    Os4HalBridge(const Os4HalBridge &) = delete;
    Os4HalBridge &operator=(const Os4HalBridge &) = delete;

    using PreflightStageCb = void (*)(
        void *ctx,
        uint32_t stage, /* 1=preflight_start, 2=preflight_pass, 3=preflight_fail, 4=main_init_start */
        int32_t rc,
        uint32_t hw_cams,
        uint64_t elapsed_ms,
        const char *reason);
    using ConfigureOpCb = void (*)(void *ctx, int32_t hal_op_mode);
    using TofCleanupHookFn = void (*)(void *ctx, const char *reason, const char *dev_path);

    /* Boot-volatile runtime hung opMode bitmask for SLOW-MO(6) / HIGH_FRAME_RATE(13) self-healing:
     * Fresh boot always attempts OS4 ConstrainedHighSpeed (0x0001 -> SingleHFRVideoMode) first;
     * bits are set ONLY after rpc_timeout_watchdog proves a hard hang inside librcam CONFIGURE,
     * RENDER_FRAME, UPDATE_SET, or STOP_STREAM and kills the wedged worker. */
    static constexpr uint32_t kSlowmoHungBit0x800D = (1u << 0);
    static constexpr uint32_t kSlowmoHungBit0x8004 = (1u << 1);
    static constexpr uint32_t kSlowmoHungBit0x0001 = (1u << 2);
    static constexpr uint32_t kSlowmoHungMaskAll   = (kSlowmoHungBit0x800D | kSlowmoHungBit0x8004 | kSlowmoHungBit0x0001);

    void Init(const struct dijun_os4_probe_cfg *cfg);
    void Shutdown();
    void SetFallbackTag(const char *tag);
    void SetActiveClientFd(int cfd) { __atomic_store_n(&active_client_fd_, cfd, __ATOMIC_RELEASE); }
    void SetPreflightStageCallback(PreflightStageCb cb, void *ctx) noexcept;
    void SetConfigureOpCallback(ConfigureOpCb cb, void *ctx) noexcept;
    void SetSlowmoHungOpModeMask(uint32_t mask) noexcept;
    uint32_t slowmo_hung_opmode_mask() const noexcept;

    /* Idle-only vi530x laser dToF hardware release guard (call ONLY when active camera sessions == 0):
     * Per vi5301/xrisp_tof.c:948-969, tof_open() is a no-op and tof_release() invokes __power_off()
     * (xshut=0, avdd off, disable_irq(250), fw_loaded=false) strictly when power_refs > 0 (idempotent
     * no-op when already powered off). Rejects symlinks/FIFOs/non-char nodes via lstat+O_NOFOLLOW. */
    static int EnsureVi530xTofPoweredOffIdle(const char *reason = nullptr) noexcept;
    static void SetTofCleanupHookForTest(TofCleanupHookFn fn, void *ctx) noexcept;
    static uint32_t tof_idle_cleanup_count() noexcept;
    static void ResetTofIdleCleanupCountForTest() noexcept;

    /* 统一写入 /data/vendor/sidecar_diag.log（或 DIJUN_CAM_DIAG_LOG）及
       /data/vendor/xring_cam_host.log（或 DIJUN_CAM_HOST_LOG）的带单调毫秒时间戳遥测接口 */
    static void WriteDiagLine(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
    /* 同时落盘至诊断日志与 stderr，用于预检崩溃/超时等关键事件 */
    static void WriteHostEventLine(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
    /* 辅助：将信号编号映射为可读名称（如 SIGABRT / SIGSEGV / SIGKILL） */
    static const char *SignalName(int sig);
    /* 为 xring_cam_host 主进程安装非侵入式 async-signal-safe 崩溃定位器（零 abort/exit 导入） */
    static void InstallHostCrashLogger();
    /* 辅助：检查硬件节点状态（只读、绝不触发第三方库加载） */
    static int ProbeHardwareNodesStatic(const struct dijun_os4_probe_cfg *cfg, struct dijun_os4_hal_status *out_status);
    /* 辅助：无损统计指定进程当前持有的 /dev/xrisp-manager / /dev/video0 句柄数 */
    static uint32_t CountOpenXrispFdsForPid(int32_t target_pid, const char *cfg_xrisp_override = nullptr);
    /* Async-signal-safe 0644 原子写（逐级目录 O_NOFOLLOW 防中间符号链接穿越 + fstatat 拒软链/FIFO/目录 + chmod 抗 umask，零 fchmod/fchmodat） */
    static bool AtomicWriteReadOnlyFile0644(
        const char *path,
        const char *data,
        size_t len,
        int *out_errno = nullptr) noexcept;
    /* 预检子进程入口：独立探测 getRciCameraProviderInstance + getCameraIdList + getDeviceInterface，
       通过 result_pipe_fd 回传结果并以 raw SYS_exit_group 退出（零 exit/_exit/abort 符号导入） */
    [[noreturn]] static void RunPreflightChildAndExit(const struct dijun_os4_probe_cfg *cfg, int result_pipe_fd);
    /* 同步 fork() 隔离预检（供 Os4HalBridge::Init 与 --probe-hal-only 使用）；返回 0 表示安全且检测到有效摄像头 */
    static int RunIsolatedPreflightSync(
        const struct dijun_os4_probe_cfg *cfg,
        uint64_t timeout_ms,
        struct dijun_os4_preflight_result *out_res,
        int *out_term_sig,
        int *out_exit_code,
        bool *out_timed_out);

    /* 将当前桥直接定格为 DEGRADED_SW 并记录原因（用于异步预检失败/崩溃/超时后无缝兜底） */
    void ForceDegradedStatus(const char *reason, const char *stage, int32_t err);

    /* 显式尝试按 sensor + 分辨率配置 OS4 IMicamDeviceSession 硬件流；若无硬件支持仍返回 0 并记录降级原因 */
    int ConfigureStream(
        uint32_t sensor_id,
        uint32_t preview_w,
        uint32_t preview_h,
        uint32_t capture_w,
        uint32_t capture_h);
    /* R4P8-C1: Pre-submit pipeline requests after ConfigureStream and wait boundedly until the
     * new sensor produces its first ready frame in ready_ring_ WITHOUT dequeuing it, so handoff
     * from smooth digital relay to the newly switched physical lens is instantaneous (0 black frame). */
    int PrewarmFirstFrame(uint32_t max_wait_ms = 150u);
    void StopStream();
    void ClearLastValidFrame();
    /* Route B (<120ms) exclusive ISP handover:
     * Tears down active session, destroys RCam::CameraProvider, and closes any open
     * /dev/xrisp-manager (or configured xrisp_dev_path) fd so kernel xrisp_cdm_close()
     * resets dev_opened 1 -> 0 with 0 EBUSY. */
    int ReleaseIspForRouteB(
        uint32_t max_teardown_ms,
        uint32_t *out_closed_xrisp_fds = nullptr,
        uint64_t *out_elapsed_us = nullptr);
    /* Re-acquires OS4 HAL standby after Route B (MiuiCamera) exits or goes background */
    int ReacquireIspAfterRouteB();
    bool is_isp_yielded_to_route_b() const;
    void SetSatTransitionHint(uint32_t prev_sensor_id, uint32_t new_sensor_id, uint32_t smooth_frames);
    int UpdateFpsRange(int32_t fps_min, int32_t fps_max);
    void Update3ASettings(const struct dijun_cam_settings &s);
    void UpdateZoomAndOis(uint32_t rel_zoom_x100, uint8_t video_stab_mode, bool ois_enable);
    struct dijun_hw_result_meta {
        uint32_t exposure_us;
        uint32_t iso_gain;
        uint8_t  focus_state;
        uint8_t  awb_state;
        uint8_t  valid;
        uint8_t  ae_state; /* camera3 CONTROL_AE_STATE (2=CONVERGED, 4=FLASH_REQUIRED, 5=PRECAPTURE) */
        uint64_t sensor_timestamp_ns; /* R4-A4: hardware SHUTTER / SENSOR_TIMESTAMP (ns, 0=unavailable) */
    };
    struct dijun_nv12_zone_stats {
        uint8_t mean_y;
        uint8_t clip245_pct;
        uint8_t center_mean_y;
        uint8_t center_clip245_pct;
        uint8_t peak_zone_mean_y;
    };
    struct dijun_flash_converge_stats {
        uint32_t pre_exposure_us;
        uint32_t pre_iso_gain;
        uint32_t converged_exposure_us;
        uint32_t converged_iso_gain;
        uint32_t drained_stale_frames;
        uint32_t post_flash_frames;
        uint8_t  mean_y;
        uint8_t  clip245_pct;
        uint8_t  ae_converged;
        uint8_t  tone_rolloff_applied;
        uint8_t  center_clip245_pct;
        uint8_t  peak_zone_mean_y;
        uint8_t  reused_active_stream;
        /* R4-A4 bounded <=6-frame Night fusion & cancellation telemetry appended at tail */
        uint8_t  merged_frames;
        uint8_t  night_fusion_applied;
        uint8_t  night_cancelled;
        uint8_t  reserved_night;
    };
    static void MeasureNv12ZoneStats(
        const uint8_t *nv12_buf,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        struct dijun_nv12_zone_stats *out);
    static void MeasureNv12LumaStats(
        const uint8_t *nv12_buf,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        uint8_t *out_mean_y,
        uint8_t *out_clip245_pct);
    static void MeasureP010LumaStats(
        const uint8_t *p010_buf,
        uint32_t width,
        uint32_t height,
        uint32_t stride_bytes,
        uint8_t *out_mean_y,
        uint8_t *out_clip245_pct);
    static bool ApplyFlashOverexposureGuardNv12(
        uint8_t *nv12_buf,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        uint8_t mean_y,
        uint8_t clip245_pct);
    struct dijun_awb_guard_state {
        float    ema_du;
        float    ema_dv;
        uint32_t valid_frames;
    };
    static bool ApplyOvx9100AwbCastGuardNv12(
        uint8_t *nv12_buf,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        struct dijun_awb_guard_state *io_state,
        float *out_applied_du,
        float *out_applied_dv);
    int CaptureStillWithFlashAeConvergence(
        const struct dijun_isp_render_params *params,
        uint32_t still_flags,
        uint8_t *nv12_buf,
        size_t buf_bytes,
        struct dijun_flash_converge_stats *out_stats);
    int CaptureStillConverged(
        const struct dijun_isp_render_params *params,
        uint8_t *nv12_buf,
        size_t buf_bytes,
        struct dijun_flash_converge_stats *out_stats);

    /* R4-A4: Cancel any in-flight multi-frame night capture and bump capture cancel token
     * BEFORE switching physical lens / reconfiguring stream (strict mutex + cancel-before-switch).
     * Never invalidates warm stream slots (stream_generation_ is bumped strictly on teardown). */
    uint32_t CancelInFlightCaptureAndBumpGeneration() noexcept;
    uint32_t stream_generation() const noexcept
    {
        return __atomic_load_n(&stream_generation_, __ATOMIC_ACQUIRE);
    }
    uint32_t capture_cancel_seq() const noexcept
    {
        return __atomic_load_n(&capture_cancel_seq_, __ATOMIC_ACQUIRE);
    }
    uint32_t night_cancelled_count() const noexcept
    {
        return __atomic_load_n(&night_cancelled_count_, __ATOMIC_ACQUIRE);
    }
    /* Bounded <=6-frame motion-adaptive Night NV12 fusion helper (exposed for direct unit tests).
     * Never writes outside active [0..width) x height and [0..width) x (height/2). */
    static constexpr uint32_t kNightMaxFramePool = 6u;
    static constexpr uint32_t kNightMinFramePool = 4u;
    static int FuseNightFramesNv12(
        const uint8_t *const *frames,
        uint32_t frame_count,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        uint8_t *out_nv12,
        size_t out_bytes);
    /* Authentic HAL_PIXEL_FORMAT_RAW16 (32) still capture (14-bit-in-16-bit LE Bayer).
     * Strictly Fail-Closed: returns negative errno (-ENODEV/-ENOTSUP/-ETIMEDOUT/-ERANGE)
     * if OS4 HAL is unavailable, rejects RAW16, or returns overrideFormat != 32.
     * NEVER synthesizes Bayer from NV12 YCbCr. Restores prior preview stream on exit. */
    int CaptureStillRaw16(
        const struct dijun_isp_render_params *params,
        uint8_t *raw16_buf,
        size_t buf_bytes,
        uint32_t dst_stride_bytes,
        uint32_t *out_width,
        uint32_t *out_height,
        uint8_t *out_cfa_pattern,
        struct dijun_flash_converge_stats *out_stats);
    /* Parse /data/vendor/dijun/flicker_hz text ("50\n" or "50 4200 <ts_ms>\n").
     * Uses pure leading integer strtol semantics; maps 45..55 & 95..105 -> 50Hz,
     * 56..65 & 114..126 -> 60Hz, other valid non-negative integers -> 0Hz (AUTO).
     * Rejects non-integer prefixes (e.g. "hz=50") and trailing garbage ("50abc"). */
    static bool ParseFlickerHzText(
        const char *buf,
        uint8_t *out_hz,
        uint32_t *out_cct_k = nullptr,
        uint64_t *out_ts_ms = nullptr);
    /* Defensive chdir("/") so librcam_hwcaps.so::RecordSgm37864ProbeState() relative
     * path "sys/bus/i2c/devices/i2c-10/10-0063/uevent" always resolves from root. */
    static int EnsureRootCwdForFlashProbe(const char *provider_so_path = nullptr);
    void GetLatestHwMeta(struct dijun_hw_result_meta *out) const;
    void GetLatestAwbDiag(float out_gains[4], uint8_t *out_gains_valid, uint64_t *out_guard_frames) const;
    void RefreshPeripheralTelemetry();
    void RefreshTofTelemetry();
    int  EvaluateAiAwbGuard(uint32_t *out_gate = nullptr);
    bool IsSensorFailed(uint32_t sensor_id) const;
    void SetFpsUpdateHook(void (*fn)(void *ctx, uint32_t tag, int32_t fps_min, int32_t fps_max), void *ctx);
    void SetZoomOisUpdateHook(
        void (*fn)(void *ctx, uint32_t sensor_id, float zoom_ratio, uint8_t ois_mode, uint8_t vstab_mode),
        void *ctx);

    const struct dijun_os4_hal_status &status() const { return status_; }
    struct dijun_os4_hal_status status_snapshot() const;
    struct dijun_os4_hw_diag hw_diag() const;

    /* 当后端为 OS4_HW 时先尝试通过硬件管线取真实帧并填充至 nv12_buf；
       若硬件取帧失败或未启用则返回 >0（并自动填充带时间戳校验的诊断 NV12 帧），绝不返回全黑零帧，绝不 abort。 */
    int RenderOrCaptureFrame(
        const struct dijun_isp_render_params *params,
        uint8_t *nv12_buf,
        size_t buf_bytes,
        int dmabuf_fd);

    /* 供内部静态 C++ ABI 回调桥接收 OS4 驱动结果 */
    void HandleCaptureResult(const void *vec_capture_result);
    void HandleNotify(const void *vec_notify_msg);
    void HandleRequestStreamBuffers(const void *vec_buf_req, const void *std_func_cb);
    void HandleReturnStreamBuffers(const void *vec_stream_buf);

    struct CallbackControlBlock;
    struct CallbackObject;

private:
    static constexpr size_t kMaxHwBuffers = 12u;
    static constexpr size_t kMaxCamIds = 8u;
    static constexpr uint32_t kTargetPipelineDepth = 4u;

    struct HwBufferSlot {
        bool        allocated;
        bool        in_flight;
        bool        req_attached;
        bool        hbm_assigned;
        bool        queued_ready;
        bool        reading;
        bool        imported_by_mapper;
        uint32_t    req_frame_num;
        uint32_t    done_frame_num;
        uint32_t    done_exp_us;
        uint32_t    done_iso_gain;
        uint8_t     done_ae_state;
        uint64_t    done_sensor_ts_ns;
        uint32_t    slot_generation;
        uint32_t    slot_sensor_id;
        uint64_t    buffer_id;
        void       *native_handle; /* private_handle_t* 或 fallback native_handle* */
        int         dmabuf_fd;     /* 不另 dup 时归属于 native_handle / own_fd */
        bool        owns_memfd;
        uint32_t    width;
        uint32_t    height;
        uint32_t    stride;
        uint32_t    uv_offset;
        uint32_t    uv_stride;
        uint32_t    alloc_bytes;
        int32_t     format;
    };

    void DiagLog(const char *fmt, ...) __attribute__((format(printf, 2, 3)));
    int ProbeHardwareNodes(const struct dijun_os4_probe_cfg *cfg, struct dijun_os4_hal_status *out_status);
    int TryOpenAndConfigureCamLocked(int32_t target_cam_id, uint32_t cfg_w, uint32_t cfg_h, bool require_raw16 = false);
    int ConfigureStreamLocked(
        uint32_t sensor_id,
        uint32_t width,
        uint32_t height,
        bool is_internal_night_reconfig = false);
    bool IsNightClientCancelPendingLocked() const noexcept;
    int SubmitPipelineRequestsLocked(uint32_t target_depth);
    void StopStreamLocked();
    void FreeBufferSlotsLocked();
    int AllocateSlotBufferLocked(size_t idx, uint32_t width, uint32_t height, int32_t fmt, uint64_t usage);
    int CaptureHardwareFrameLocked(
        const struct dijun_isp_render_params *params,
        uint8_t *nv12_buf,
        size_t buf_bytes);
    int AttemptStreamRecoveryLocked(
        const struct dijun_isp_render_params *params,
        uint8_t *nv12_buf,
        size_t buf_bytes,
        int32_t trigger_err);
    void SaveLastValidFrameLocked(const uint8_t *nv12_buf, uint32_t width, uint32_t height, uint32_t stride);
    int FillSafeHoldOrNeutralFrameLocked(
        uint8_t *nv12_buf,
        size_t buf_bytes,
        uint32_t req_w,
        uint32_t req_h,
        uint32_t dst_stride,
        bool want_p010 = false);
    int CopySlotToNv12(
        const HwBufferSlot &slot,
        uint8_t *nv12_buf,
        size_t buf_bytes,
        uint32_t req_w,
        uint32_t req_h,
        uint32_t zoom_ratio_x100,
        uint32_t dst_stride = 0u,
        int32_t parallax_dx = 0,
        int32_t parallax_dy = 0) const;
    int CopySlotToP010(
        const HwBufferSlot &slot,
        uint8_t *p010_buf,
        size_t buf_bytes,
        uint32_t req_w,
        uint32_t req_h,
        uint32_t zoom_ratio_x100,
        uint32_t dst_stride_bytes = 0u,
        int32_t parallax_dx = 0,
        int32_t parallax_dy = 0) const;
    int CopySlotToRaw16(
        const HwBufferSlot &slot,
        uint8_t *raw16_buf,
        size_t buf_bytes,
        uint32_t req_w,
        uint32_t req_h,
        uint32_t dst_stride_bytes,
        uint32_t *out_w,
        uint32_t *out_h) const;
    uint32_t SweepAndCloseXrispFdsLocked() const;
    void ComputeParallaxAndIszLocked(uint32_t rel_z100);
    void SetDiagStageLocked(const char *stage, int32_t err);
    void ReleaseOs4SharedPtr(void *&ptr, void *&cntrl) const;
    void ApplyFpsToMetadataLocked();
    void Apply3AToMetadataLocked(void *meta_ptr);
    void ProbeAndUpdateOisTelemetryLocked();
    void AcquireOisChannelLocked();
    void SyncOisGyroSampleLocked();
    void ReleaseOisChannelLocked();
    void SignalStoppingPreLock();
    void ProbeVi530xTofLocked();
    void ProbeSip2326FlickerLocked();
    int  EvaluateAndApplyAiAwbGuardLocked(uint32_t *out_gate = nullptr);
    void AcquireStreamDdrFloorLocked();
    void ReleaseStreamDdrFloorLocked();

    struct dijun_os4_hal_status status_;
    void *provider_dl_;
    void *mapper_dl_;
    void *libcpp_dl_;
    void *meta_dl_;
    void *provider_inst_; /* RCam::CameraProvider* */
    void *aimapper_inst_; /* AIMapper* */
    void *mali_alloc_fn_; /* _Z28mali_gralloc_buffer_allocateP19buffer_descriptor_t */
    void *native_handle_close_fn_;
    void *native_handle_delete_fn_;
    void *libcpp_new_fn_;
    void *libcpp_del_fn_;
    void *libcpp_rel_shared_fn_;
    void *mi_meta_update_u8_fn_;  /* _ZN10MiMetadata6updateEjPKhm */
    void *mi_meta_update_fn_;     /* _ZN10MiMetadata6updateEjPKim */
    void *mi_meta_update_i64_fn_; /* _ZN10MiMetadata6updateEjPKlm */
    void *mi_meta_update_f32_fn_; /* _ZN10MiMetadata6updateEjPKfm */
    void *mi_meta_find_fn_;       /* _ZNK10MiMetadata4findEj */

    int32_t hw_cam_ids_[kMaxCamIds];
    size_t  hw_cam_id_count_;

    mutable pthread_mutex_t hw_lock_;
    mutable pthread_mutex_t cb_lock_;
    pthread_cond_t  cb_cond_;

    bool     hw_configured_;
    bool     hw_stream_got_frame_;
    bool     hw_stream_broken_;
    bool     hw_stopping_;
    bool     hbm_active_;
    uint32_t failed_cam_mask_;
    int32_t  target_fps_min_;
    int32_t  target_fps_max_;
    uint8_t  ae_mode_;
    uint8_t  af_mode_;
    uint8_t  awb_mode_;
    uint8_t  af_trigger_;
    uint8_t  awb_lock_;
    uint8_t  ae_lock_;
    uint8_t  ae_precapture_trigger_;
    uint8_t  flash_mode_;
    uint8_t  capture_intent_;
    int32_t  ae_exposure_comp_;
    int32_t  af_region_[5];
    int32_t  jpeg_orientation_;
    uint32_t hw_last_exposure_us_;
    uint32_t hw_last_iso_gain_;
    uint8_t  hw_last_focus_state_;
    uint8_t  hw_last_awb_state_;
    uint8_t  hw_last_ae_state_;
    bool     hw_meta_valid_;
    uint64_t hw_last_sensor_ts_ns_;
    uint64_t hw_last_delivered_sensor_ts_ns_;
    struct ShutterTsEntry {
        uint32_t frame_number;
        uint64_t timestamp_ns;
    };
    static constexpr size_t kShutterTsRingSize = 32u;
    ShutterTsEntry shutter_ts_ring_[kShutterTsRingSize];
    size_t   shutter_ts_pos_;
    uint32_t stream_generation_;
    uint32_t capture_cancel_seq_;
    uint32_t night_capture_active_;
    uint32_t night_cancel_requested_;
    uint32_t night_cancelled_count_;
    void   (*fps_update_hook_)(void *ctx, uint32_t tag, int32_t fps_min, int32_t fps_max);
    void    *fps_update_hook_ctx_;
    void   (*zoom_ois_update_hook_)(void *ctx, uint32_t sensor_id, float zoom_ratio, uint8_t ois_mode, uint8_t vstab_mode);
    void    *zoom_ois_update_hook_ctx_;
    uint32_t hw_zoom_ratio_x100_;
    uint8_t  hw_video_stab_mode_;
    uint8_t  hw_ois_enable_;
    uint32_t hw_sensor_id_;
    uint32_t hw_width_;
    uint32_t hw_height_;
    uint32_t hw_req_w_;
    uint32_t hw_req_h_;
    int32_t  hw_override_fmt_;
    int32_t  hw_configured_req_fmt_;
    int32_t  hw_open_cam_id_;
    uint64_t hw_producer_usage_;
    uint32_t hw_max_buffers_;
    uint32_t hw_frame_seq_;
    uint64_t hw_next_buf_id_;

    void    *dev_ptr_;
    void    *dev_cntrl_;
    void    *session_ptr_;
    void    *session_cntrl_;
    void    *default_req_meta_ptr_;
    void    *default_req_meta_cntrl_;
    CallbackControlBlock *cb_ctrl_;
    CallbackObject *cb_obj_;

    HwBufferSlot hw_slots_[kMaxHwBuffers];
    size_t   ready_ring_[kMaxHwBuffers];
    size_t   ready_head_;
    size_t   ready_count_;
    uint32_t in_flight_reqs_;
    uint32_t max_inflight_observed_;
    uint32_t last_cb_frame_;
    uint64_t last_cb_buf_id_;
    bool     has_new_cb_frame_;
    int32_t  last_notify_err_;
    uint32_t completed_frames_[32];
    size_t   completed_frames_pos_;
    uint32_t inflight_hbm_fnums_[kMaxHwBuffers];
    size_t   inflight_hbm_head_;
    size_t   inflight_hbm_count_;
    uint32_t transient_err_streak_;
    uint32_t buffer_error_recovered_;
    uint32_t request_error_recovered_;
    uint32_t operation_mode_;
    uint32_t configured_op_mode_;
    uint8_t  configured_intent_;
    uint8_t  hdr_vivid_enable_;
    uint8_t  configured_hdr_vivid_;
    int32_t  active_hal_op_mode_;
    uint32_t active_req_template_;
    uint8_t  pro_manual_flags_;
    uint8_t  metering_mode_;
    uint8_t  night_sub_mode_;
    uint32_t manual_iso_;
    uint64_t manual_exposure_ns_;
    float    manual_focus_distance_;
    int32_t  manual_wb_kelvin_;
    float    last_wb_gains_[4];
    int64_t  last_frame_duration_ns_;
    int64_t  last_max_exposure_ns_;

    int32_t  last_hw_err_;
    uint64_t hw_frames_delivered_;
    uint64_t hw_fallback_frames_;
    uint64_t hw_recover_attempts_;
    uint64_t hw_recover_successes_;
    uint64_t hw_hold_frames_;
    uint64_t colorbar_debug_frames_;
    uint64_t hw_teardown_timeouts_;
    uint64_t hw_teardown_barrier_blocks_;
    uint64_t last_recover_ms_;
    uint8_t *last_valid_nv12_;
    size_t   last_valid_cap_;
    uint32_t last_valid_w_;
    uint32_t last_valid_h_;
    uint32_t last_valid_sensor_id_;
    uint8_t  last_frame_source_; /* 0=none, 1=os4_hw_frame, 2=safe_hold_or_neutral, 3=debug_colorbar */
    int      init_in_progress_;  /* atomic: 1 while Init() is probing lock-free */
    uint32_t stream_frames_delivered_;
    float    hw_last_cc_gains_[4];
    bool     hw_cc_gains_valid_;
    struct dijun_awb_guard_state awb_guard_state_;
    uint64_t awb_guard_applied_frames_;
    int      ddr_vote_fd_;
    uint8_t  antibanding_mode_;
    uint8_t  antibanding_mode_set_;
    uint8_t  last_antibanding_mode_;
    uint8_t  raw_dng_requested_;
    uint8_t  aiawb_policy_;
    uint8_t  ois_fw_present_;
    uint8_t  ois_active_mode_;
    uint8_t  tof_node_present_;
    uint16_t tof_distance_mm_;
    uint8_t  flicker_node_present_;
    uint8_t  flicker_detected_hz_;
    uint8_t  npu_aiawb_gate_;
    uint8_t  npu_aiawb_degraded_;
    uint8_t  bayer_cfa_pattern_;
    int32_t  npu_aiawb_probe_rc_;
    uint64_t ois_gyro_sync_ts_ns_;
    uint32_t ois_telemetry_updates_;
    uint32_t tof_probe_count_;
    uint32_t flicker_probe_count_;
    uint32_t npu_aiawb_enabled_count_;
    uint32_t npu_aiawb_degraded_count_;
    char     last_aiawb_source_[48];
    char     fallback_tag_[64];
    char     last_stage_[64];
    /* SAT / ISZ / Route B ISP Handover state */
    uint8_t  sat_node_present_;
    uint8_t  sat_enable_hint_;
    uint8_t  sat_dual_standby_ready_;
    uint8_t  isz_active_mode_;
    uint32_t isz_crop_rect_50mp_[4];
    int16_t  parallax_dx_px_;
    int16_t  parallax_dy_px_;
    uint32_t parallax_decay_frames_;
    bool     isp_yielded_route_b_;
    bool     has_saved_probe_cfg_;
    struct dijun_os4_probe_cfg saved_probe_cfg_;
    char     saved_provider_so_[256];
    char     saved_mapper_so_[256];
    char     saved_xrisp_dev_[256];
    char     saved_isp_fw_[256];
    uint32_t route_b_yield_count_;
    uint32_t route_b_reacquire_count_;
    uint64_t last_route_b_yield_us_;
    int      ois_dev_fd_;
    uint8_t  ois_node_present_;
    uint8_t  ois_closed_loop_active_;
    uint8_t  ois_persist_cal_present_;
    uint8_t  ois_shub_router_present_;
    uint32_t ois_open_count_;
    uint32_t ois_gyro_samples_read_;
    int      active_client_fd_;
    uint32_t raw16_capture_attempts_;
    uint32_t raw16_capture_ok_;
    uint32_t raw16_fail_closed_count_;
    int32_t  last_raw16_rc_;
    uint32_t flicker_cct_kelvin_;
    uint8_t  front_video_op_fallback_;
    uint8_t  rear_slowmo_op_fallback_;
    uint8_t  rear_sat_op_fallback_;
    uint8_t  tof_evdev_active_;
    int32_t  configured_fps_max_;
    PreflightStageCb preflight_stage_cb_;
    void    *preflight_stage_ctx_;
    ConfigureOpCb configure_op_cb_;
    void    *configure_op_ctx_;
    uint32_t slowmo_hung_opmode_mask_;
};
#endif

#endif /* DIJUN_OS4_HAL_BRIDGE_H */
