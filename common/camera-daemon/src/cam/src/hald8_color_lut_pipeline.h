/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_HALD8_COLOR_LUT_PIPELINE_H
#define DIJUN_HALD8_COLOR_LUT_PIPELINE_H

/* ============================================================================
 * dijun Authentic 4-Tier Hald8Color 3D LUT & Zero-Distortion Pipeline
 *
 * Clean open-source implementation (-nostdlib++ safe, zero proprietary binary
 * assets embedded in source):
 *   - Runtime loads OS4 calibrated 512x512 8-bit RGB/RGBA row-major 8x8 Square Tile
 *     (64x64x64 = 262,144 RGB entries: tx = b & 7, ty = b >> 3, px = tx*64 + r,
 *     py = ty*64 + g) PNG CLUTs from device read-only vendor/odm:
 *       Style 0 (Natural / 原色默认) -> 130_Hald8ColorNatural.png
 *       Style 1 (Vivid   / 鲜艳)     -> reference_vivid_lut.png
 *       Style 2 (MonoNat / 明快单色) -> 131_MonochromeTrue.png
 *       Style 3 (MonoHC  / 高反差黑白)-> 132_MonochromeHighContrast.png
 *       Style 0xFF (Standard Bypass) -> 1:1 Identity (zero color distortion)
 *   - Syncs dynamically with DijunControl config (/data/vendor/dijun/hald8_color_lut.conf
 *     or /data/vendor/dijun/hald8_color_lut_mode.state), /data/vendor/dijun/custom_luts/
 *     hot overlay, and V1_7::SetColorCube() (highest priority when enabled).
 * ============================================================================ */

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum dijun_hald8_color_style_id {
    DIJUN_HALD8_COLOR_STYLE_NATURAL     = 0u,    /* 130_Hald8ColorNatural.png (Default) */
    DIJUN_HALD8_COLOR_STYLE_VIVID       = 1u,    /* reference_vivid_lut.png */
    DIJUN_HALD8_COLOR_STYLE_MONO_NAT    = 2u,    /* 131_MonochromeTrue.png */
    DIJUN_HALD8_COLOR_STYLE_MONO_HC     = 3u,    /* 132_MonochromeHighContrast.png */
    DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE = 4u,    /* Loaded via V1_7::SetColorCube(fd) */
    DIJUN_HALD8_COLOR_STYLE_BYPASS      = 0xFFu, /* Standard 1:1 Identity (0 distortion) */
};

enum dijun_hald8_color_lut_source {
    DIJUN_HALD8_COLOR_SRC_NONE          = 0u,
    DIJUN_HALD8_COLOR_SRC_DEVICE_PNG    = 1u, /* Loaded from real 512x512 8x8 Square Tile PNG */
    DIJUN_HALD8_COLOR_SRC_ANALYTICAL    = 2u, /* Clean host fallback curve when ODM unmounted */
    DIJUN_HALD8_COLOR_SRC_CUSTOM_FD     = 3u, /* Loaded via V1_7::SetColorCube(fd) */
    DIJUN_HALD8_COLOR_SRC_OVERLAY       = 4u, /* Loaded via /data/vendor/dijun/custom_luts/ hot overlay */
};

struct dijun_hald8_color_lut_stats {
    uint8_t  global_enabled;       /* 1=Hald8Color LUT active, 0=DijunControl standard bypass */
    uint8_t  default_style;        /* 0..3 */
    uint8_t  last_applied_style;   /* 0..4 or 0xFF */
    uint8_t  slot_source[5];       /* enum dijun_hald8_color_lut_source per slot */
    uint32_t frames_graded;
    uint32_t frames_bypassed;
    uint32_t png_load_ok_mask;     /* Bitmask of slots 0..3 loaded from PNG */
    char     loaded_paths[4][128];
};

/* Decode an 8-bit RGB (color_type=2) or RGBA (color_type=6, alpha discarded)
 * non-interlaced PNG (e.g. 512x512 8x8 Square Tile CLUT) into caller-freed
 * RGB24 buffer (malloc'd size = *out_w * *out_h * 3).
 * Returns 0 on success, negative errno on invalid/corrupt PNG. */
int dijun_png_decode_rgb8(
    const uint8_t *png_bytes,
    size_t png_len,
    uint32_t *out_w,
    uint32_t *out_h,
    uint8_t **out_rgb24);

/* Encode an 8-bit RGB24 image into a valid RFC 2083 / RFC 1950 PNG (used by
 * offline self-tests to verify PNG chunking, filtering, Adler32 & 8x8 Tile layout).
 * Returns 0 on success and sets *out_len. */
int dijun_png_encode_rgb8_uncompressed(
    const uint8_t *rgb24,
    uint32_t width,
    uint32_t height,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len);

/* Encode an 8-bit RGBA32 image (color_type=6) into an uncompressed valid PNG
 * (used by offline self-tests to exercise RGBA scanline unfiltering with bpp=4). */
int dijun_png_encode_rgba8_uncompressed(
    const uint8_t *rgba32,
    uint32_t width,
    uint32_t height,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len);

/* Convert a 512x512 RGB24 OS4 row-major 8x8 Square Tile image
 * (tile_x = b & 7, tile_y = b >> 3, px = tile_x*64 + r, py = tile_y*64 + g)
 * into packed 64x64x64x3 cube indexed as ((b * 64 + g) * 64 + r) * 3. */
int dijun_square8x8_512_to_cube64(
    const uint8_t *rgb512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb);

/* Convert a 512x512 RGBA32 row-major 8x8 Square Tile image (alpha ignored)
 * into packed 64x64x64x3 RGB24 cube. */
int dijun_square8x8_512_rgba_to_cube64(
    const uint8_t *rgba512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb);

/* Legacy compatibility alias for dijun_square8x8_512_to_cube64().
 * NOTE: The layout is row-major 8x8 Square Tile (NOT linear Hald-8). */
int dijun_hald8_512_to_cube64(
    const uint8_t *rgb512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb);

/* Parse a raw packed 3D LUT cube (dims 17/32/33/64, RGB24 or RGBA32, R fastest
 * then G then B; e.g. 786,432 B RGB24 compatible with F-3 open_*_colorcube.raw
 * or 1,048,576 B RGBA32) and trilinearly resample into packed 64x64x64 RGB24. */
int dijun_raw_cube_to_cube64(
    const uint8_t *raw_bytes,
    size_t raw_len,
    uint8_t *out_cube64_rgb);

/* Parse an IRIDAS / Adobe .cube 1.0 3D LUT text buffer (locale-independent,
 * strict validation rejecting NaN/Inf, LUT_1D_SIZE, bare CR, embedded NUL,
 * wrong tuple counts, or invalid DOMAIN_MIN/MAX) and resample to 64x64x64 RGB24. */
int dijun_cube_text_to_cube64(
    const uint8_t *cube_bytes,
    size_t cube_len,
    uint8_t *out_cube64_rgb);

/* Reference scalar and accelerated (precomputed table + AArch64 NEON) in-place
 * NV12 8-bit 64^3 3D LUT evaluators (max diff <= 1 LSB; never touches padding). */
int dijun_hald8_color_apply_nv12_cube64_scalar(
    const uint8_t *cube64,
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride);

int dijun_hald8_color_apply_nv12_cube64_fast(
    const uint8_t *cube64,
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride);

/* R4-A4: Pure zero-allocation, stride-safe in-place NV12 Filter (0x20000001) &
 * 7-float ColorStyleSetting (0x50000005: [type, hue, sat, tone, vignette, noise, lambency])
 * processor. Strictly identity (0 pixel writes) when filter_type == 0 and color_style is
 * inactive/neutral; never touches padding bytes [width..row_stride).
 * Returns 1 if pixels were graded, 0 if identity/no-op, negative errno on invalid args. */
int dijun_nv12_apply_filter_and_color_style(
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride,
    uint8_t filter_type,
    uint8_t color_style_active,
    const float color_style_params[7]);

#ifdef __cplusplus
} /* extern "C" */

class DijunHald8ColorLutPipeline {
public:
    static constexpr uint32_t kCubeDim = 64u;
    static constexpr size_t kCubeBytes = static_cast<size_t>(kCubeDim) * kCubeDim * kCubeDim * 3u; /* 786,432 B */

    DijunHald8ColorLutPipeline();
    ~DijunHald8ColorLutPipeline();

    DijunHald8ColorLutPipeline(const DijunHald8ColorLutPipeline &) = delete;
    DijunHald8ColorLutPipeline &operator=(const DijunHald8ColorLutPipeline &) = delete;

    /* Initialize / reload 4 Hald8Color LUT slots from device search paths or DIJUN_HALD8_COLOR_LUT_DIR */
    int Init(const char *override_lut_dir = nullptr);
    void Shutdown();

    /* Refresh runtime toggle from /data/vendor/dijun/hald8_color_lut.conf or shared /dev/unix/socket/dijun/hald8_color_lut.conf */
    void RefreshRuntimeConfig();

    /* Parse key=value or single-token Hald8Color LUT config text into (enabled, default_style) */
    static bool ParseConfigText(const char *buf, uint8_t *out_enabled, uint8_t *out_default_style);

    /* Apply host/IPC runtime LUT override and optionally persist into shared cross-ns config */
    int SetGlobalRuntimeOverride(uint8_t global_enabled, uint8_t default_style, bool persist_shared = false);

    /* Load or toggle custom 3D LUT cube from V1_7::ICameraDevice::SetColorCube(fd, size, enable).
     * Supports 64^3/33^3/32^3/17^3 RGB24 & RGBA32 raw cubes (incl. 786,432 B F-3 format),
     * 512x512 RGB24/RGBA32 8x8 Square Tile PNGs, and IRIDAS/Adobe .cube text files.
     * Does NOT take ownership of `fd` (caller closes `fd`). */
    int SetCustomColorCube(int fd, uint32_t byte_size, bool enable);

    /* Load custom 3D LUT directly from a memory buffer or regular file (O_NOFOLLOW). */
    int LoadCustomLutBytes(const uint8_t *data, size_t len, uint8_t source_tag = DIJUN_HALD8_COLOR_SRC_CUSTOM_FD);
    int LoadCustomLutFile(const char *path);

    /* Retry loading any stock slot (0..3) still on ANALYTICAL fallback after late
     * overlayfs mount; returns updated png_load_ok_mask (0x0F when all 4 loaded). */
    uint32_t RetryDevicePngLoads();

    /* Returns true when a custom ColorCube (V1_7::SetColorCube or hot overlay) is active. */
    bool has_custom_cube() const;

    /* Resolve effective style given session setting (hald8_color_style_set / hald8_color_color_style),
     * active custom ColorCube (highest priority under global_enabled_), and global bypass. */
    uint8_t ResolveEffectiveStyle(uint8_t req_style, bool req_style_explicit) const;

    /* Evaluate single RGB8 pixel through specified style's 64x64x64 trilinear LUT */
    void EvaluateRgb8(uint8_t style_id, uint8_t r, uint8_t g, uint8_t b,
                      uint8_t *out_r, uint8_t *out_g, uint8_t *out_b);

    /* Apply 3D LUT in-place to NV12 frame with explicit row_stride (>= width, e.g. 256B-aligned).
     * When effective style is DIJUN_HALD8_COLOR_STYLE_BYPASS, performs 0 pixel mutation (exact identity). */
    int ApplyToNv12(
        uint8_t *nv12_buf,
        uint32_t width,
        uint32_t height,
        uint32_t row_stride,
        uint8_t req_style,
        bool req_style_explicit,
        uint8_t *out_applied_style = nullptr);

    struct dijun_hald8_color_lut_stats stats() const;

private:
    int EnsureSlotLoadedLocked(uint8_t slot);
    bool TryLoadSlotPngLocked(uint8_t slot, uint8_t *cube_dst);
    void MaybeRetryPendingPngLoadsLocked(bool force);
    void BuildAnalyticalFallbackCubeLocked(uint8_t slot, uint8_t *cube_dst);
    void RefreshRuntimeConfigLocked();
    void RefreshCustomOverlayLocked();
    uint8_t ResolveEffectiveStyleLocked(uint8_t req_style, bool req_style_explicit) const;

    mutable pthread_mutex_t mu_;
    bool initialized_;
    uint8_t global_enabled_;
    uint8_t default_style_;
    uint8_t custom_cube_enabled_;
    uint8_t last_applied_style_;
    uint8_t *cubes_[5]; /* 0..3 = Hald8Color 4 styles, 4 = Custom SetColorCube / overlay */
    uint8_t slot_source_[5];
    uint32_t png_load_ok_mask_;
    uint32_t frames_graded_;
    uint32_t frames_bypassed_;
    int64_t last_conf_mtime_sec_;
    int64_t last_conf_mtime_nsec_;
    uint32_t last_conf_hash_;
    uint8_t has_ipc_override_;
    int64_t last_png_retry_ms_;
    int64_t last_ovl_mtime_sec_;
    int64_t last_ovl_mtime_nsec_;
    uint64_t last_ovl_size_;
    char custom_lut_dir_[192];
    char loaded_paths_[4][128];
    char conf_custom_lut_name_[128];
    char loaded_overlay_path_[256];
};

#endif /* __cplusplus */

#endif /* DIJUN_HALD8_COLOR_LUT_PIPELINE_H */
