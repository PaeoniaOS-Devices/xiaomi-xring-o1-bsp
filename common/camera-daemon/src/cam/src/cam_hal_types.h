/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_HAL_TYPES_H
#define DIJUN_CAM_HAL_TYPES_H

/* ============================================================================
 * dijun Camera Shared HAL Data Types & Lightweight Host Utilities
 *
 * Extracted cleanly during Wave C4 (Decision 3B) when converging exclusively
 * onto the single stock OS4 AIDL V2 backend (`Os4AidlHalBackend`).
 * Contains ONLY pure ABI/telemetry structs, XRING gralloc private_handle
 * layout helpers, async-signal-safe atomic file/crash helpers, NV12/P010 luma
 * telemetry, and idle-only vi530x dToF power-off safety helper.
 * ============================================================================ */

#include "cam_wire_protocol.h"

#include <stdbool.h>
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

enum dijun_hald8_color_style_id {
    DIJUN_HALD8_COLOR_STYLE_NATURAL     = 0u,
    DIJUN_HALD8_COLOR_STYLE_VIVID       = 1u,
    DIJUN_HALD8_COLOR_STYLE_MONO_NAT    = 2u,
    DIJUN_HALD8_COLOR_STYLE_MONO_HC     = 3u,
    DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE = 4u,
    DIJUN_HALD8_COLOR_STYLE_BYPASS      = 0xFFu,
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
    uint64_t hw_recover_attempts;
    uint64_t hw_recover_successes;
    uint64_t hw_hold_frames;
    uint64_t colorbar_debug_frames;
    uint64_t hw_teardown_timeouts;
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
    uint8_t  sat_node_present;
    uint8_t  sat_dual_standby_ready;
    uint8_t  isz_active_mode;          /* enum dijun_cam_isz_mode */
    uint8_t  isp_yielded_route_b;      /* 1 when ISP yielded for Route B */
    int16_t  parallax_dx_px;
    int16_t  parallax_dy_px;
    uint32_t isz_crop_rect_50mp[4];    /* x, y, w, h on 8192x6144 full-res sensor array */
    uint32_t route_b_yield_count;
    uint32_t route_b_reacquire_count;
    uint64_t last_route_b_yield_us;
    uint8_t  ois_node_present;
    uint8_t  ois_closed_loop_active;
    uint8_t  ois_persist_cal_present;
    uint8_t  ois_shub_router_present;
    uint32_t ois_open_count;
    uint32_t ois_gyro_samples_read;
    uint32_t raw16_capture_attempts;
    uint32_t raw16_capture_ok;
    uint32_t raw16_fail_closed_count;
    int32_t  last_raw16_rc;
    uint32_t flicker_cct_kelvin;
    uint8_t  front_video_op_fallback;
    uint8_t  tof_evdev_active;
    uint8_t  reserved_mod05[2];
};

struct dijun_hw_result_meta {
    uint32_t exposure_us;
    uint32_t iso_gain;
    uint8_t  focus_state;
    uint8_t  awb_state;
    uint8_t  valid;
    uint8_t  ae_state;            /* camera3 CONTROL_AE_STATE */
    uint64_t sensor_timestamp_ns; /* hardware SHUTTER / SENSOR_TIMESTAMP (ns, 0=unavailable) */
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
    uint8_t  merged_frames;
    uint8_t  night_fusion_applied;
    uint8_t  night_cancelled;
    uint8_t  highres_gpm_safe_fallback;
};

typedef void (*dijun_cam_tof_cleanup_hook_fn)(void *ctx, const char *reason, const char *dev_path);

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

void dijun_cam_write_diag_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void dijun_cam_write_host_event_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
const char *dijun_cam_signal_name(int sig);
void dijun_cam_install_host_crash_logger(void);

bool dijun_cam_atomic_write_ro_0644(
    const char *path,
    const char *data,
    size_t len,
    int *out_errno);

void dijun_cam_measure_nv12_zone_stats(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    struct dijun_nv12_zone_stats *out);

void dijun_cam_measure_nv12_luma_stats(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint8_t *out_mean_y,
    uint8_t *out_clip245_pct);

void dijun_cam_measure_p010_luma_stats(
    const uint8_t *p010_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride_bytes,
    uint8_t *out_mean_y,
    uint8_t *out_clip245_pct);

int dijun_cam_ensure_vi530x_tof_powered_off_idle(const char *reason);
uint32_t dijun_cam_tof_idle_cleanup_count(void);
#if defined(DIJUN_HOST_UNITTEST)
void dijun_cam_set_tof_cleanup_hook_for_test(dijun_cam_tof_cleanup_hook_fn fn, void *ctx);
void dijun_cam_reset_tof_idle_cleanup_count_for_test(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CAM_HAL_TYPES_H */
