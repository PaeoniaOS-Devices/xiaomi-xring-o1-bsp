/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CAM_WIRE_PROTOCOL_H
#define CAM_WIRE_PROTOCOL_H

/* ============================================================================
 * Wire Protocol for `/dev/unix/socket/dijun/cam.v1` (Subsystem W6 = 6)
 *
 * 24-byte `SOCK_SEQPACKET` header (`dijun_sc_hdr24`) + `SCM_RIGHTS` zero-copy
 * `DMA-BUF fd` & `sync_file/eventfd fence fd` passing, Route A / Route B
 * time-sliced `CameraSessionArbiter`, and 2-stage DPS photo replacement.
 * ============================================================================ */

#include <stdint.h>
#include "dijun_sidecar_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_CAM_BORROW_SOCKET_PATH   "/dev/unix/socket/dijun/camera_borrow.sock"
#define DIJUN_CAM_EXT_CTRL_SOCKET_PATH "/dev/unix/socket/dijun/cam_ext_ctrl.v1"
#define DIJUN_CAM_LOCK_PATH            "/dev/unix/socket/dijun/cam.v1.lock"
#define DIJUN_HALD8_COLOR_HOST_CONF_PATH   "/data/vendor/dijun/hald8_color_lut.conf"
#define DIJUN_HALD8_COLOR_SHARED_CONF_PATH "/dev/unix/socket/dijun/hald8_color_lut.conf"

enum dijun_cam_route {
    DIJUN_CAM_ROUTE_NONE         = 0,
    DIJUN_CAM_ROUTE_HMOS_A       = 1, /* Native HarmonyOS apps via dijun_camera_daemon */
    DIJUN_CAM_ROUTE_ANCO_B       = 2, /* Xiaomi HyperOS Hald8Color Camera in anco_hmos (preempts Route A) */
    DIJUN_CAM_ROUTE_A_SHARE      = 3, /* Ordinary container apps borrowing OHOS frames (never touches xrisp) */
};

enum dijun_cam_priority {
    DIJUN_CAM_PRIO_A_SHARE       = 10u,
    DIJUN_CAM_PRIO_HMOS_A        = 50u,
    DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B  = 100u,
    DIJUN_CAM_PRIO_CELLULAR_CALL = 200u, /* VoLTE/Cellular video call emergency preempt over Route B */
};

enum dijun_cam_isz_mode {
    DIJUN_CAM_ISZ_NONE           = 0u,
    DIJUN_CAM_ISZ_2X_OVX9100     = 1u, /* 50MP 8192x6144 center 4096x3072 1:1 sensor crop (2.0x..4.99x) */
    DIJUN_CAM_ISZ_10X_IMX858     = 2u, /* 50MP 8192x6144 center 4096x3072 1:1 sensor crop (10.0x..30.0x) */
};

enum dijun_cam_opcode {
    DIJUN_CAM_OP_ACQUIRE_SESSION          = 0x0100,
    DIJUN_CAM_OP_RELEASE_SESSION          = 0x0101,
    DIJUN_CAM_OP_CONFIGURE_STREAMS        = 0x0102,
    DIJUN_CAM_OP_STOP_STREAM              = 0x0103, /* Stop active HW stream while keeping session_id alive */
    DIJUN_CAM_OP_SET_COLOR_CUBE           = 0x0104, /* SCM_RIGHTS: [0]=cube_fd (optional); V1_7::SetColorCube */
    DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG        = 0x0105, /* Sync host /data/vendor/dijun/hald8_color_lut.conf into Sidecar */
    DIJUN_CAM_OP_PRELAUNCH_WARMUP         = 0x0106, /* Non-blocking async provider warm-up with bounded TTL auto-reclaim */
    DIJUN_CAM_OP_QUEUE_FRAME              = 0x0200, /* SCM_RIGHTS: [0]=dmabuf_fd, [1]=acq_fence_fd */
    DIJUN_CAM_OP_BORROW_FRAME             = 0x0201, /* Route A-Share non-preempting NV12 frame borrow */
    DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW = 0x0300, /* SCM_RIGHTS: [0]=qv_dmabuf_fd, [1]=acq_fence_fd */
    DIJUN_CAM_OP_DPS_PROCESS_IMAGE        = 0x0301, /* Triggers Stage-2 HQ MIVI multi-frame + Hald8Color LUT */
    DIJUN_CAM_OP_ENUM_CAMERAS             = 0x0400, /* Enumerate logical cameras id=0..4 */
    DIJUN_CAM_OP_GET_ABILITY              = 0x0401, /* Query sensor static descriptors & ability */
    DIJUN_CAM_OP_UPDATE_SETTINGS          = 0x0402, /* Update 3A (AE/AF/AWB), FPS range, crop, orientation */
    DIJUN_CAM_OP_CAPTURE_STILL            = 0x0403, /* Capture + Hald8Color LUT + baseline JPEG/DNG encode */
    DIJUN_CAM_OP_GET_ARBITER_DIAG         = 0x0404, /* Query CameraSessionArbiter, SAT/ISZ & Hald8Color LUT stats */

    /* b000046-r10 Track 2 (0 new CIL): Lightweight read-only provider stack prewarm relay over
     * camera_borrow.sock -> cam_provider.v1 ("PREWARM <ttl> <tag>"). Hard-clamped <= 1500 ms;
     * NEVER opens camera session, NEVER captures frames, NEVER unlocks. */
    DIJUN_CAM_OP_PREWARM_PROVIDER         = 0x0500,

    /* Server -> Client events / responses */
    DIJUN_CAM_EVT_FRAME_READY             = 0x8200, /* SCM_RIGHTS: [0]=dmabuf_fd, [1]=rel_fence_fd */
    DIJUN_CAM_EVT_PREEMPTED               = 0x8400, /* ON_CAMERA_PREEMPTED: yield ISP immediately */
    DIJUN_CAM_EVT_DEVICE_AVAILABLE        = 0x8401, /* Route B closed: Route A may re-open */
    DIJUN_CAM_EVT_DPS_PROCESS_DONE_EXT    = 0x8301, /* SCM_RIGHTS: [0]=hq_dmabuf_fd, [1]=rel_fence_fd */
};

static inline uint32_t dijun_cam_align256(uint32_t v)
{
    return (v + 255u) & ~255u;
}

/* Physical XRING O1 sensor mask on Xiaomi 15S Pro (dijun) */
enum dijun_xring_sensor_bits {
    DIJUN_SENSOR_MAIN_OVX9100  = 1u << 0, /* id=0: Light Hunter 900 (OVX9100) 50MP Back Wide */
    DIJUN_SENSOR_FRONT_OV32B   = 1u << 1, /* id=1: OV32B 32MP Front */
    DIJUN_SENSOR_UW_S5KJN1     = 1u << 2, /* id=2: S5KJN1 50MP Ultra-Wide */
    DIJUN_SENSOR_TELE_IMX858   = 1u << 3, /* id=3: IMX858 50MP 5x Periscope Telephoto */
    DIJUN_SENSOR_WIDE_AUX      = 1u << 4, /* id=4: Aux wide logical/sensor alias (ovx9100_wide) */
    /* Legacy Phase 2 aliases kept for compatibility */
    DIJUN_SENSOR_MAIN_LYT900   = DIJUN_SENSOR_MAIN_OVX9100,
    DIJUN_SENSOR_UW_JN1        = DIJUN_SENSOR_UW_S5KJN1,
};

enum dijun_cam_facing {
    DIJUN_CAM_FACING_BACK  = 0,
    DIJUN_CAM_FACING_FRONT = 1,
};

enum dijun_cam_hal_backend {
    DIJUN_CAM_BACKEND_DEGRADED_SW = 0, /* Standby arbiter without HW ISP */
    DIJUN_CAM_BACKEND_OS4_HW      = 1, /* Stock OS4.0.5.0 AIDL V2 provider + xrisp */
};

struct dijun_cam_acquire_req {
    uint32_t route;       /* dijun_cam_route */
    uint32_t priority;    /* Route B = 100 > Route A = 50 */
    int32_t  client_pid;
    uint32_t sensor_id;   /* 0..3 */
    char     camera_id[32];
};

struct dijun_cam_acquire_resp {
    uint64_t session_id;
    uint32_t granted_route;
    uint32_t sensor_mask;
    uint32_t isp_hw_version; /* 0x00010100 = XRING O1 ISP v1.1 */
    uint32_t reserved;
};

struct dijun_cam_release_req {
    uint64_t session_id;
    uint32_t reason; /* 0 = normal close, 1 = preempt_ack */
    uint32_t reserved;
};

#define DIJUN_CAM_STOP_REASON_MODE_RESET   0u
#define DIJUN_CAM_STOP_REASON_IDLE_STOP    1u
#define DIJUN_CAM_STOP_REASON_KEEP_WARM_HW 2u /* Soft stop: cancel pending zoom/relay & zero dims, keep warm HW stream */

struct dijun_cam_stop_stream_req {
    uint64_t session_id;
    uint32_t reason; /* 0 = mode_reset, 1 = idle_stop, 2 = keep_warm_hw */
    uint32_t reserved;
};

struct dijun_cam_prelaunch_req {
    uint32_t sensor_id;
    uint32_t operation_mode;
    uint32_t ttl_ms;   /* 0 = server default bounded TTL (auto-reclaims to 0_resident if unused) */
    uint32_t reserved;
};

#define DIJUN_CAM_PREWARM_DEFAULT_TTL_MS 1500u
#define DIJUN_CAM_PREWARM_MIN_TTL_MS      200u
#define DIJUN_CAM_PREWARM_MAX_TTL_MS     1500u

enum dijun_cam_prewarm_state_code {
    DIJUN_CAM_PREWARM_STATE_FAILED     = 0u,
    DIJUN_CAM_PREWARM_STATE_PREWARMING = 1u,
    DIJUN_CAM_PREWARM_STATE_READY      = 2u,
};

struct dijun_cam_prewarm_req {
    uint32_t ttl_ms;  /* Requested prewarm TTL in ms; hard-clamped into [200, 1500] */
    uint32_t flags;   /* Reserved (0) */
    char     tag[24]; /* Optional ASCII tag (e.g. "face_pickup") */
};

struct dijun_cam_prewarm_resp {
    uint32_t state_code;     /* enum dijun_cam_prewarm_state_code */
    uint32_t clamped_ttl_ms; /* Effective TTL granted by cam_provider.v1 (<= 1500) */
    uint32_t prewarm_flag;   /* 1 if prewarm timer active, 0 if formal lease already active */
    uint32_t reserved;
};

#define DIJUN_CAM_WIRE_FMT_NV12 0x3231564Eu /* 'NV12' 8-bit SDR */
#define DIJUN_CAM_WIRE_FMT_P010 0x30313050u /* 'P010' 10-bit HDR Vivid [15:6] */

struct dijun_cam_stream_cfg_req {
    uint64_t session_id;
    uint32_t preview_width;
    uint32_t preview_height;
    uint32_t preview_format; /* DIJUN_CAM_WIRE_FMT_NV12 or DIJUN_CAM_WIRE_FMT_P010 */
    uint32_t capture_width;
    uint32_t capture_height;
    uint32_t dps_enabled;
};

struct dijun_cam_frame_req {
    uint64_t session_id;
    uint32_t stream_id;
    uint32_t frame_number;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t byte_size;
};

struct dijun_cam_frame_meta {
    uint64_t session_id;
    uint32_t stream_id;
    uint32_t frame_number;
    uint64_t sensor_timestamp_ns;
    uint32_t exposure_us;
    uint32_t analog_gain_iso;
    uint32_t pixel_checksum_fnv1a;
    uint32_t byte_size;
    /* M5 extensions appended at tail (preserves Phase 2 prefix offsets) */
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t crop_w;
    uint32_t crop_h;
    uint8_t  ae_mode;
    uint8_t  af_mode;
    uint8_t  awb_mode;
    uint8_t  hal_backend; /* enum dijun_cam_hal_backend */
    uint8_t  focus_state; /* 0=SCAN, 1=FOCUSED, 2=UNFOCUSED */
    uint8_t  awb_state;   /* camera3 CONTROL_AWB_STATE */
    uint8_t  flash_mode;  /* 0=CLOSE, 1=OPEN, 2=AUTO, 3=ALWAYS_OPEN */
    uint8_t  flash_state; /* 0=UNAVAILABLE, 1=READY, 2=FLASHING */
    /* W38-CAM-FLASH-AE extensions appended at tail (preserves prefix offsets) */
    uint8_t  ae_state;        /* camera3 CONTROL_AE_STATE (2=CONVERGED, 4=FLASH_REQUIRED, 5=PRECAPTURE) */
    uint8_t  exposure_state;  /* 0=default(CONVERGED), 1=SCAN(0), 2=CONVERGED(1) */
    uint8_t  light_status;    /* 0=auto-compute, 1=INSUFFICIENT_LOW_LIGHT(1), 2=NORMAL_BRIGHT(0) */
    uint8_t  mean_luma_y;     /* Sampled Y-plane mean luma [0..255] */
    uint32_t snapshot_duration_ms; /* OHOS 0x00000017 customSnapshotDuration */
    /* W38-R4 live status telemetry appended at tail */
    float    focus_distance_diopters;
    int32_t  wb_kelvin;
    uint32_t operation_mode;
    /* W46 Pro/RAW/OIS/dToF/Flicker/AIAWB telemetry appended at tail (preserves prefix offsets) */
    uint8_t  antibanding_mode;     /* 0=OFF, 1=50HZ, 2=60HZ, 3=AUTO */
    uint8_t  ois_active;           /* 1 when HW OIS active on rear {0,3,4}, 0 otherwise */
    uint8_t  tof_available;        /* 1 when vi530x dToF node online */
    uint8_t  flicker_detected_hz;  /* 0=unknown, 50 or 60 from sip2326lr1n */
    uint16_t tof_distance_mm;      /* vi530x laser distance in mm (0 if absent) */
    uint8_t  npu_aiawb_gate;       /* 1 when non-blocking Fail-Safe NPU AI AWB gate open */
    uint8_t  bayer_cfa_pattern;    /* 0=BGGR, 1=GBRG, 2=GRBG, 3=RGGB */
    uint64_t ois_gyro_ts_ns;       /* Monotonic OIS gyro sync timestamp (ns) */
    /* SAT / ISZ / Hald8Color 3D LUT / 256B Stride telemetry appended at tail */
    uint8_t  isz_mode;             /* enum dijun_cam_isz_mode (0=none, 1=2x_ovx9100, 2=10x_imx858) */
    uint8_t  sat_mode_active;      /* bit0=sat_node_ready, bit1=dual_standby_warm, bit2=parallax_smooth */
    uint8_t  applied_hald8_color_style;  /* 0..4 or 0xFF=bypass */
    uint8_t  hdr_vivid_p010;       /* 1 when 10-bit P010 HDR Vivid active */
    int16_t  parallax_comp_dx;     /* Sub-ROI optical-axis parallax X compensation (px) */
    int16_t  parallax_comp_dy;     /* Sub-ROI optical-axis parallax Y compensation (px) */
    /* R3.5.5 F3 smooth zoom live FPS telemetry appended at tail */
    uint32_t current_fps;          /* Live preview/record FPS (0 -> default 30) */
    /* R4-A4 Filter / XMAGE / ColorStyle 7-float telemetry appended at tail */
    uint8_t  applied_filter_type;       /* OHOS 0x20000001 filterType (0..8) */
    uint8_t  applied_xmage_effect;      /* OHOS 0x50000002 cameraXmageControlMode (0..3) */
    uint8_t  applied_color_style_valid; /* 1 -> emit 0x50000006 colorStyleSettingStatus FLOAT[7] */
    uint8_t  reserved_r4a4_meta;
    float    applied_color_style[7];    /* [type, hue, saturation, tone, vignette, noise, lambency] */
    /* Wave C1 HFR / AI 4x SLMT / Master Lens / SpatialDap / UltraRAW telemetry appended at tail */
    uint8_t  ai_interpolated;           /* 1 when SLMT 4x AI interpolation active (NEVER fake native 960fps!) */
    uint8_t  hfr_batch_size;            /* ConstrainedHighSpeed batch size (0=non-HFR, 1..4) */
    uint8_t  slmt_interp_factor;        /* 1=native, 4=SLMT 4x AI interpolation */
    uint8_t  active_master_lens_mm;     /* 0=off, 35, 50, 75, 90 */
    uint8_t  active_spatial_dap_vision;       /* 0=off, 1=Profile 8.4 HLG, 2=Profile 8.1 PQ */
    uint8_t  active_ultraraw;           /* 0=off, 1=12MP 14-bit UltraRAW, 2=50MP 14-bit UltraRAW */
    uint8_t  reserved_wave_c1[2];
    uint32_t native_sensor_fps;         /* True physical sensor readout FPS (e.g. 240) */
    uint32_t effective_output_fps;      /* Output stream FPS (e.g. 960 ONLY when ai_interpolated==1) */
};

#define DIJUN_CAM_MAX_SENSORS 5u

struct dijun_cam_sensor_desc {
    uint32_t sensor_id;      /* 0..4 */
    uint32_t facing;         /* enum dijun_cam_facing */
    int32_t  orientation;    /* 90 rear, 270 front */
    uint32_t active_width;
    uint32_t active_height;
    uint32_t preview_width;
    uint32_t preview_height;
    uint32_t hal_backend;    /* enum dijun_cam_hal_backend */
    uint8_t  flash_available;
    uint8_t  online;
    uint8_t  reserved[2];
    char     camera_id[16];  /* "device/0".."device/4" */
    char     sensor_name[32];/* "ovx9100", "ov32b", "s5kjn1", "imx858", "ovx9100_wide" */
};

struct dijun_cam_enum_resp {
    uint32_t count;
    uint32_t hal_backend;
    char     probe_reason[64];
    struct dijun_cam_sensor_desc sensors[DIJUN_CAM_MAX_SENSORS];
};

struct dijun_cam_ability_req {
    uint32_t sensor_id;
    char     camera_id[32];
};

struct dijun_cam_settings {
    uint64_t session_id;
    uint8_t  ae_mode;          /* 0=off, 1=on, 2=auto_flash */
    uint8_t  af_mode;          /* 0=off, 1=auto, 2=continuous_video, 3=continuous_picture */
    uint8_t  awb_mode;         /* 0=off, 1=auto */
    uint8_t  flash_mode;       /* 0=CLOSE, 1=OPEN, 2=AUTO, 3=ALWAYS_OPEN */
    int32_t  fps_min;
    int32_t  fps_max;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t crop_w;
    uint32_t crop_h;
    int32_t  jpeg_orientation; /* 0, 90, 180, 270 */
    uint32_t jpeg_quality;     /* 1..100 */
    /* R6/R7/W38 extensions appended at tail (preserves prefix offsets) */
    uint32_t zoom_ratio_x100;  /* 50..3000 (0 -> default/unchanged 100; 60=0.6x, 500=5x, 3000=30x) */
    uint8_t  auto_video_fps;   /* 0=off, 1=on */
    uint8_t  video_stab_mode;  /* 0=OFF, 1=LOW/OIS, 2=MIDDLE, 3=HIGH, 4=AUTO */
    uint8_t  flash_mode_set;   /* 1 when flash_mode explicitly updated via OHOS metadata */
    uint8_t  ois_mode;         /* 0=AUTO_HW_OIS_ON(rear wide/tele), 1=FORCE_ON, 2=FORCE_OFF */
    uint8_t  af_trigger;       /* 0=IDLE, 1=START, 2=CANCEL */
    uint8_t  awb_lock;         /* 0=OFF, 1=ON */
    uint8_t  capture_intent;   /* 1=PREVIEW, 2=STILL, 3=VIDEO_RECORD */
    uint8_t  stab_mode_set;    /* 1 when video_stab_mode explicitly updated via OHOS metadata */
    int32_t  af_region[5];     /* x0,y0,x1,y1,weight on 4096x3072 active array */
    /* W38-CAM-FLASH-AE extensions appended at tail */
    int32_t  ae_exposure_comp;       /* OHOS 0x10000001 aeExposureCompensation */
    uint8_t  light_status_ctrl;      /* OHOS 0x10060001 cameraLightStatusControl */
    uint8_t  flash_suggestion_ctrl;  /* OHOS 0x0000001A cameraControlFlashSuggestionSwitch */
    uint8_t  ae_lock;                /* OHOS 0x10000002 aeLock */
    uint8_t  ae_precapture_trigger;  /* 0=IDLE, 1=START, 2=CANCEL */
    /* W38-R4 Extended Modes, 60fps Shutter Lock & Pro Manual Controls appended at tail */
    uint8_t  metering_mode;          /* OHOS 0x10010005 meteringMode (0=SPOT,1=CENTER,2=MATRIX,3=OVERALL) */
    uint8_t  night_sub_mode;         /* OHOS 0x00000010/0x00000011 nightSubMode */
    uint8_t  pro_manual_flags;       /* bitmask enum dijun_pro_manual_flags */
    uint8_t  hald8_color_color_style;      /* 0=Natural,1=Vivid,2=MonoNat,3=MonoHC,0xFF=Bypass */
    uint32_t operation_mode;         /* OHOS OperationMode (0..24+, e.g. 2=PORTRAIT, 4=NIGHT, 11=PRO_PHOTO) */
    uint32_t manual_iso;             /* OHOS 0x10000023 / 0x00020004 manual ISO (50..12800, 0=auto) */
    uint64_t manual_exposure_ns;     /* OHOS 0x10000026 / 0x10000020 / 0x00020000 manual shutter in ns (0=auto) */
    float    manual_focus_distance;  /* OHOS 0x10020009 / 0x1002000C / 0x10020006 diopters (>=0 manual) */
    int32_t  manual_wb_kelvin;       /* OHOS 0x1000002A manual WB temperature in Kelvin (2000..12000, 0=auto) */
    float    virtual_aperture;       /* OHOS 0x2000001F virtualAperture (0.95..16.0, 0=default) */
    uint8_t  hald8_color_style_set;        /* 1 when hald8_color_color_style explicitly set via metadata */
    uint8_t  hdr_vivid_enable;       /* 1 when 10-bit P010 HDR Vivid video requested */
    uint8_t  dps_mivi_mode;          /* 0=auto_zsl_4frame, 1=force_mivi_hdr, 2=force_supernight */
    uint8_t  sat_enable_hint;        /* 0=auto_sat_0x9002, 1=force_sat, 2=disable_sat */
    /* W46 Pro/RAW/Antibanding/AIAWB extensions appended at tail (preserves prefix offsets) */
    uint8_t  antibanding_mode;       /* OHOS 0x10000000 aeAntibandingMode (0=OFF,1=50HZ,2=60HZ,3=AUTO) */
    uint8_t  antibanding_mode_set;   /* 1 when explicitly requested via OHOS metadata */
    uint8_t  raw_dng_requested;      /* 1 when active session includes DNG/RAW capture stream */
    uint8_t  aiawb_policy;           /* 0=auto_failsafe, 1=force_off, 2=prefer_on */
    /* R3.5.5 F3 smooth zoom prepare / fastpath state appended at tail */
    uint8_t  zoom_prepare_state;     /* OHOS 0x10050009 controlPreZoom (0=disabled, 1=enabled) */
    uint8_t  zoom_direction;         /* OHOS 0x10050010 controlZoomDirection (0=none, 1=in, 2=out) */
    uint8_t  zoom_only_fastpath;     /* 1=pure zoom/prepare tick; skip heavy sysfs/3A re-probes */
    uint8_t  reserved_f3;
    /* R4-A4 XMAGE / Filter / ColorStyle 7-float contract appended at tail */
    uint8_t  filter_type;            /* OHOS 0x20000001 filterType (0=NONE, 1..8=active filter) */
    uint8_t  filter_type_set;        /* 1 when filter_type explicitly set */
    uint8_t  xmage_color_effect;     /* OHOS 0x50000002 cameraXmageControlMode (0..3) */
    uint8_t  xmage_color_effect_set; /* 1 when 0x50000002 explicitly set */
    uint8_t  color_style_active;     /* 1 when 0x50000005 colorStyleSetting active */
    uint8_t  color_style_type;       /* f0 rounded uint8 (0..10) */
    uint8_t  color_style_stride;     /* 4 (legacy compat) or 7 (.130 full layout) */
    uint8_t  capture_mirror;         /* OHOS 0x10000019 captureMirror (0=off, 1=on; front mirror consistency) */
    float    color_style_params[7];  /* [type, hue, saturation, tone, vignette, noise, lambency] */
    /* Wave C1 extended control surface (OHOS ext metadata + cam_ext_ctrl.v1 UDS) appended at tail */
    uint8_t  master_lens_mm;         /* 0=off, 35, 50, 75, 90 (Master Lens Pack) */
    uint8_t  spatial_dap_vision_mode;      /* 0=off, 1=SpatialDap Vision HLG (P8.4), 2=SpatialDap Vision PQ (P8.1) */
    uint8_t  hfr_slmt_mode;          /* 0=off, 1=native 120fps, 2=native 240fps, 3=240fps + AI 4x SLMT (960fps) */
    uint8_t  ultraraw_mode;          /* 0=off, 1=12MP 14-bit UltraRAW, 2=50MP 14-bit UltraRAW */
    uint8_t  sdsr_mode;              /* 0=auto, 1=enable 120x SDSR, 2=disable */
    uint8_t  dps_stage_mode;         /* 0=auto, 1=two-stage DPS, 2=sync single-stage */
    uint8_t  watermark_mode;         /* 0=off, 1=Hald8Color classic bar, 2=Hald8Color 4-side frame */
    uint8_t  wave_c1_ext_flags;      /* bitmask of enum dijun_wave_c1_ext_flags */
};

enum dijun_wave_c1_ext_flags {
    DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE   = 1u << 0,
    DIJUN_C1_EXT_FLAG_MASTER_LENS   = 1u << 1,
    DIJUN_C1_EXT_FLAG_SPATIAL_DAP_VISION  = 1u << 2,
    DIJUN_C1_EXT_FLAG_HFR_SLMT      = 1u << 3,
    DIJUN_C1_EXT_FLAG_ULTRARAW      = 1u << 4,
    DIJUN_C1_EXT_FLAG_SDSR          = 1u << 5,
    DIJUN_C1_EXT_FLAG_DPS_STAGE     = 1u << 6,
    DIJUN_C1_EXT_FLAG_WATERMARK     = 1u << 7,
};

enum dijun_pro_manual_flags {
    DIJUN_PRO_FLAG_MANUAL_ISO   = 1u << 0,
    DIJUN_PRO_FLAG_MANUAL_EXP   = 1u << 1,
    DIJUN_PRO_FLAG_MANUAL_FOCUS = 1u << 2,
    DIJUN_PRO_FLAG_MANUAL_WB    = 1u << 3,
};

enum dijun_cam_still_flags {
    DIJUN_STILL_FLAG_SAVE_DISK         = 1u << 0, /* Bit 0 of dump_to_disk: write photo file */
    DIJUN_STILL_FLAG_FLASH_AE_CONVERGE = 1u << 1, /* Drain stale dark frames & converge ISP 3A under active flash */
    DIJUN_STILL_FLAG_FLASH_TORCH_FILL  = 1u << 2, /* Continuous ALWAYS_OPEN torch fill active */
    DIJUN_STILL_FLAG_FORMAT_DNG        = 1u << 3, /* Encode real Bayer TIFF/EP DNG instead of JPEG (rear only) */
    DIJUN_STILL_FLAG_DEFERRED_STAGE1   = 1u << 4, /* Enqueue background MIVI DPS job alongside fast shot */
    DIJUN_STILL_FLAG_NIGHT_MULTIFRAME  = 1u << 5, /* Bounded <=6-frame Night multi-frame capture & fusion */
};

struct dijun_cam_still_req {
    uint64_t session_id;
    uint32_t capture_seq;
    uint32_t width;
    uint32_t height;
    uint32_t jpeg_quality;
    uint32_t dump_to_disk;     /* Bitmask of enum dijun_cam_still_flags (bit 0 = save, bit 3 = DNG) */
    char     out_path[128];    /* Empty -> server auto-path in configured dump_dir */
};

struct dijun_cam_still_resp {
    uint64_t session_id;
    uint32_t capture_seq;
    uint32_t width;
    uint32_t height;
    uint32_t jpeg_bytes;
    uint32_t jpeg_checksum_fnv1a;
    uint32_t hal_backend;
    uint32_t saved_to_disk;
    char     saved_path[128];
    /* W38-CAM-FLASH-AE telemetry appended at tail */
    uint32_t converged_exposure_us;
    uint32_t converged_iso;
    uint32_t drained_stale_frames;
    uint8_t  converged_mean_y;
    uint8_t  clip245_pct;
    uint8_t  ae_converged;
    uint8_t  tone_rolloff_applied;
    /* W46 + Post-W48 DNG/RAW/Hald8Color/ISZ format telemetry appended at tail */
    uint8_t  output_format;        /* 0=JPEG, 1=DNG */
    uint8_t  bayer_cfa_pattern;    /* 3=RGGB */
    uint8_t  applied_hald8_color_style;  /* 0..4 or 0xFF=bypass */
    uint8_t  isz_mode_used;        /* enum dijun_cam_isz_mode */
    /* R4-A4 multi-frame night & color style telemetry appended at tail */
    uint8_t  night_merged_frames;      /* 1=single, 2..6=bounded multi-frame night fusion */
    uint8_t  applied_filter_type;      /* OHOS 0x20000001 (0..8) */
    uint8_t  applied_color_style_type; /* OHOS 0x50000005 f0 (0..10) */
    uint8_t  night_fusion_mode;        /* 0=none, 1=hw_multi_frame, 2=sw_multi_frame */
};

struct dijun_cam_preempt_evt {
    uint64_t victim_session_id;
    uint32_t new_owner_route;
    uint32_t deadline_ms; /* <120 ms graceful ISP handover budget */
};

struct dijun_cam_color_cube_req {
    uint64_t session_id;
    uint32_t byte_size;
    uint8_t  enable;
    uint8_t  reserved[3];
};

struct dijun_cam_hald8_color_cfg_sync_req {
    uint8_t  global_enabled;
    uint8_t  default_style;
    uint8_t  persist_shared;
    uint8_t  reserved;
};

struct dijun_cam_borrow_req {
    uint32_t sensor_id;
    uint32_t width;
    uint32_t height;
    uint32_t row_stride;
};

struct dijun_cam_borrow_resp {
    uint32_t width;
    uint32_t height;
    uint32_t row_stride;
    uint32_t byte_size;
    uint32_t checksum_fnv1a;
    uint32_t source_route;
};

struct dijun_cam_arbiter_diag_resp {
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

struct dijun_cam_quickview_req {
    uint64_t session_id;
    uint32_t capture_seq;
    uint32_t qv_width;
    uint32_t qv_height;
    uint32_t qv_byte_size;
    uint32_t full_width;
    uint32_t full_height;
};

struct dijun_cam_quickview_resp {
    uint64_t session_id;
    uint32_t capture_seq;
    uint32_t qv_checksum_fnv1a;
    char     image_id[32]; /* Correlates Stage-1 QuickView with Stage-2 DPS */
};

struct dijun_cam_dps_req {
    uint64_t session_id;
    char     image_id[32];
};

struct dijun_cam_dps_done_msg {
    uint64_t session_id;
    uint32_t width;
    uint32_t height;
    uint32_t byte_size;
    uint32_t hq_checksum_fnv1a;
    char     image_id[32];
    /* MIVI multi-frame + Hald8Color LUT + JPEG HQ replacement fields */
    uint32_t row_stride;
    uint32_t hq_jpeg_bytes;
    uint8_t  mivi_merged_frames;
    uint8_t  applied_hald8_color_style;
    uint8_t  isz_mode_used;
    uint8_t  output_is_jpeg;
};

static inline uint32_t dijun_fnv1a32(const uint8_t *data, size_t len)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

#ifdef __cplusplus
}
#endif

#endif /* CAM_WIRE_PROTOCOL_H */
