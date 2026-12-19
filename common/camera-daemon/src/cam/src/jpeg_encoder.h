/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_JPEG_ENCODER_H
#define DIJUN_JPEG_ENCODER_H

/* ============================================================================
 * Minimal Self-Contained NV12 ISP Pattern Renderer & Baseline JFIF Encoder
 *
 * Pure C/C++ with zero STL or dynamic-C++ runtime imports (`-nostdlib++` safe
 * on Android Bionic, OHOS musl, and host ASan/UBSan). Zero `abort`/`exit`.
 * ============================================================================ */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct dijun_isp_render_params {
    uint32_t sensor_id;      /* 0=ovx9100, 1=ov32b, 2=s5kjn1, 3=imx858, 4=ovx9100_wide */
    uint32_t frame_number;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t exposure_us;
    uint32_t iso_gain;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t crop_w;
    uint32_t crop_h;
    uint8_t  ae_mode;
    uint8_t  af_mode;
    uint8_t  awb_mode;
    uint8_t  hal_backend;
    uint32_t zoom_ratio_x100; /* default 100 (1.0x); !=100 triggers center ROI scaling */
    int32_t  fps_min;         /* 0 -> default 30 */
    int32_t  fps_max;         /* 0 -> default 30 */
    uint8_t  want_p010;       /* 1 -> output 10-bit P010 [15:6] LE uint16 into destination buffer */
    uint8_t  hdr_vivid;       /* 1 -> BT.2020 HLG HDR Vivid active */
    uint8_t  night_multiframe;/* 1 -> enable bounded <=6-frame night fusion in CaptureStillConverged */
    uint8_t  night_frame_budget; /* 0 -> default 6 frames, clamped [4..6] */
};

struct dijun_jpeg_exif_info {
    int32_t  orientation_deg;   /* 0, 90, 180, 270 -> EXIF Orientation 1/6/3/8 */
    uint32_t exposure_us;       /* Exposure time in microseconds */
    uint32_t iso_speed;         /* ISO speed ratings */
    uint32_t focal_length_x100; /* Actual focal length * 100 (e.g. 670 => 6.70 mm) */
    uint16_t focal_35mm;        /* 35mm eq focal length (e.g. 14, 24, 26, 120) */
    uint16_t subsec_ms;         /* Sub-second milliseconds (0..999) */
    int64_t  timestamp_sec;     /* POSIX epoch seconds (0 -> 2026-11-22 12:00:00+08:00) */
    uint32_t sensor_id;         /* 0..4 */
};

/* Populate an NV12 buffer (`Y[stride * height]` followed by `UV[stride * (height / 2)]`)
   with sensor-distinct deterministic test bars, exposure-modulated luma, and crop overlay. */
int dijun_nv12_fill_isp_frame(
    uint8_t *nv12_buf,
    size_t buf_bytes,
    const struct dijun_isp_render_params *params);

/* Encode NV12 (4:2:0 YCbCr interleaved UV) into a standard baseline JFIF/EXIF JPEG (`FF D8 .. FF D9`).
   Returns 0 on success, -ENOSPC if `out_cap` is too small, or -EINVAL on invalid args. */
int dijun_nv12_encode_baseline_jpeg(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t quality,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* Encode NV12 into baseline JPEG with standard APP1 TIFF/EXIF header (orientation, time, focal, ISO). */
int dijun_nv12_encode_jpeg_with_exif(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t quality,
    const struct dijun_jpeg_exif_info *exif,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

struct dijun_dng_meta_info {
    struct dijun_jpeg_exif_info exif;
    uint8_t  cfa_pattern;           /* 0=BGGR, 1=GBRG, 2=GRBG, 3=RGGB (default 3) */
    uint8_t  reserved[3];
    uint32_t black_level[4];        /* Per-channel black level (RAW16 14-bit default {1024,...}) */
    uint32_t white_level;           /* White level (RAW16 14-bit default 16383) */
    uint32_t as_shot_neutral_num[3];/* Default D65 neutral {540, 1000, 606} */
    uint32_t as_shot_neutral_den[3];/* Default {1000, 1000, 1000} */
};

/* Encode authentic HAL_PIXEL_FORMAT_RAW16 (32) 14-bit-in-16-bit LE Bayer CFA samples
 * into an uncompressed TIFF/EP DNG 1.4 file (`II* 0x002A`, default WhiteLevel=16383).
 * Zero synthetic YCbCr fabrication; copies exact hardware uint16 LE samples row-by-row.
 * Returns 0 on success, -ENOSPC if `out_cap` is too small, or -EINVAL on invalid args. */
int dijun_raw16_encode_bayer_dng(
    const uint8_t *raw16_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride_bytes,
    const struct dijun_dng_meta_info *dng_meta,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* DEPRECATED legacy helper kept solely for link compatibility with archived W46 unit tests.
 * MUST NOT be called by production still capture paths (use dijun_raw16_encode_bayer_dng). */
int dijun_nv12_encode_bayer_dng(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    const struct dijun_dng_meta_info *dng_meta,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

struct dijun_watermark_cfg {
    uint8_t enabled;       /* Default 0 (disabled; avoids doubling Camera.hap native watermark) */
    char    label[49];     /* Sanitized printable ASCII brand label */
};

/* Load optional watermark switch from DIJUN_HALD8_COLOR_WATERMARK_CONF or
 * /data/vendor/dijun/hald8_color_watermark.conf (O_NOFOLLOW, regular file only). */
void dijun_load_hald8_color_watermark_config(struct dijun_watermark_cfg *out_cfg);

/* Render lightweight optional Hald8Color optical frame bar onto the bottom strip of an
 * 8-bit NV12 buffer (NEVER call on 10-bit P010 or RAW16!). Never touches [width..stride).
 * Returns 0 on success (including no-op when cfg->enabled==0), -EINVAL on invalid bounds. */
int dijun_nv12_apply_hald8_color_watermark(
    uint8_t *nv12_buf,
    size_t buf_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    const struct dijun_jpeg_exif_info *exif,
    const struct dijun_watermark_cfg *cfg);

/* Persist buffer cleanly to `path` via POSIX write+fsync (`0` or `-errno`). */
int dijun_write_file_exact(const char *path, const uint8_t *data, size_t len);

/* Return immutable experiment build tag embedded in all camera binaries. */
const char *dijun_cam_build_tag(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_JPEG_ENCODER_H */
