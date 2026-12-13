/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_ondevice_bench_utils.h - Common Pure-C11 Utilities for Dijun VPU
 * On-Device Dual-Layer Benchmark Suite (MOD03-VPU-ONDEVICE-BENCH-SUITE)
 *
 * Shared cleanly between:
 *   - ARM64 OHOS Musl on-device binary (`dijun_vpu_ondevice_test`)
 *   - x86_64 Host 3-mode sanitizer test suite (Normal / ASan+UBSan+LSan / TSan)
 *
 * Zero abort()/assert() calls; strict C11; no external dependencies beyond libc/libm.
 * ============================================================================ */

#ifndef DIJUN_VPU_ONDEVICE_BENCH_UTILS_H
#define DIJUN_VPU_ONDEVICE_BENCH_UTILS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BENCH_REF_MAGIC   0x46525644u /* "DVRF" */
#define DIJUN_BENCH_REF_VERSION 1u
#define DIJUN_BENCH_MAX_CASES   64u
#define DIJUN_BENCH_MAX_CAPS    64u
#define DIJUN_BENCH_MAX_WORKERS 8u

#define DIJUN_BENCH_MIN_STD_Y_8BIT      15.0
#define DIJUN_BENCH_MIN_STD_Y_10BIT     60.0
#define DIJUN_BENCH_MIN_DEC_PSNR_DB     35.0
#define DIJUN_BENCH_MIN_ENC_PSNR_DB     32.0

enum dijun_bench_codec {
    DIJUN_BENCH_CODEC_AVC  = 1,
    DIJUN_BENCH_CODEC_HEVC = 2,
    DIJUN_BENCH_CODEC_VP9  = 4,
    DIJUN_BENCH_CODEC_AV1  = 5,
};

enum dijun_bench_container {
    DIJUN_BENCH_CONT_ANNEXB = 1,
    DIJUN_BENCH_CONT_IVF    = 2,
};

enum dijun_bench_pixfmt {
    DIJUN_BENCH_FMT_NV12 = 0,
    DIJUN_BENCH_FMT_P010 = 3,
};

struct dijun_au_slice {
    size_t  offset;
    size_t  length;
    int64_t pts_us;
    int     is_keyframe;
    int     is_codec_config;
};

struct dijun_bitstream_au_list {
    struct dijun_au_slice *items;
    size_t   count;
    size_t   capacity;
    uint32_t width;
    uint32_t height;
    uint32_t fps_num;
    uint32_t fps_den;
    char     fourcc[8];
    /* Optional standalone codec config bytes (first VPS/SPS/PPS found) */
    uint8_t *codec_cfg;
    size_t   codec_cfg_len;
};

struct dijun_ref_frame_sample {
    uint32_t frame_index;
    uint32_t y_bytes;
    uint32_t uv_bytes;
    uint32_t flags;
    float    ref_std_y;
    float    ref_mean_y;
    uint8_t *y_data;
    uint8_t *uv_data;
};

struct dijun_ref_baseline {
    uint32_t width;
    uint32_t height;
    uint32_t bit_depth;
    uint32_t step_x;
    uint32_t step_y;
    uint32_t grid_w;
    uint32_t grid_h;
    uint32_t total_frames;
    uint32_t num_samples;
    struct dijun_ref_frame_sample *samples;
};

struct dijun_frame_quality {
    double std_y;
    double mean_y;
    double mean_u;
    double mean_v;
    double uv_nonzero_ratio;
    int    is_all_zero;
    int    is_flat_gray;
    int    is_all_green;
    int    valid;
};

struct dijun_psnr_result {
    double psnr_y_db;
    double psnr_uv_db;
    double psnr_yuv_db;
    double mse_y;
    double mse_uv;
    int    compared;
};

struct dijun_bs_hdr_audit {
    int      has_sps;
    int      has_pps;
    int      has_idr;
    uint32_t parsed_w;
    uint32_t parsed_h;
    uint32_t bit_depth;
    int      vui_present;
    uint8_t  color_primaries;
    uint8_t  transfer_characteristics;
    uint8_t  matrix_coeffs;
    uint8_t  video_full_range;
    int      has_nal39_prefix_sei;
    int      has_cuva_hdr_vivid_sei;
    int      has_hdr10_mdcv_sei;
    int      has_hdr10_cll_sei;
    uint32_t cuva_payload_len;
    uint8_t  cuva_payload[64];
    /* MOD04-R3B: SPS level/profile, H.264 bitstream_restriction DPB fields & NAL counts */
    uint8_t  sps_profile_idc;
    uint8_t  sps_level_idc;
    uint32_t sps_max_num_ref_frames;
    int      bitstream_restriction_flag;
    uint32_t max_num_reorder_frames;
    uint32_t max_dec_frame_buffering;
    uint32_t sps_cnt;
    uint32_t pps_cnt;
    uint32_t idr_cnt;
    uint32_t non_idr_vcl_cnt;
};

struct dijun_bridge_diag_snapshot {
    int      readable;
    uint64_t sw_fallback_frames;
    uint64_t zerocopy_dec_frames;
    uint64_t zerocopy_enc_frames;
    int      hw_vdec_usable;
    int      hw_venc_usable;
    uint32_t lines_scanned;
};

struct dijun_oh_cap_entry {
    char     name[96];
    char     mime[48];
    int      is_encoder;
    int      is_hardware;
    int      is_secure;
    int32_t  max_instances;
    int32_t  min_width;
    int32_t  max_width;
    int32_t  min_height;
    int32_t  max_height;
    int32_t  min_fps;
    int32_t  max_fps;
    int32_t  min_bitrate;
    int32_t  max_bitrate;
    int      has_p010;
    int      has_nv12;
    int32_t  pixel_formats[16];
    uint32_t pixel_format_count;
    int32_t  native_formats[16];
    uint32_t native_format_count;
};

struct dijun_bench_case_result {
    char     case_id[64];
    char     layer[16];      /* "layer_a" | "layer_b" | "concurrent" */
    char     direction[16];  /* "decode" | "encode" | "omx_il" | "flush_seek" */
    char     mode[32];       /* "vdi_zc" | "omx" | "buffer" | "surface_zc" | "buffer_sw_northbound" | "afbc_hw_surf" */
    char     codec[16];      /* "h264" | "hevc" | "vp9" | "av1" */
    char     component_name[96];
    uint32_t width;
    uint32_t height;
    uint32_t bit_depth;
    uint32_t target_fps;
    int      is_encoder;
    int      is_hdr_vivid;

    /* Frame accounting */
    uint32_t in_frames;
    uint32_t out_frames;
    uint32_t dropped_frames;
    uint32_t hw_frames;
    uint32_t sw_fallback_frames;
    uint32_t zerocopy_frames;
    uint64_t total_out_bytes;

    /* Timing & throughput */
    double   elapsed_ms;
    double   fps;
    double   fps_floor;
    double   first_frame_ms;
    double   p50_ms;
    double   p99_ms;

    /* Pixel quality & PSNR */
    double   min_std_y;
    double   min_psnr_db;
    double   avg_psnr_db;
    uint32_t psnr_samples;
    uint32_t flat_or_green_frames;
    int      psnr_required;
    double   psnr_floor_db;

    /* HDR Vivid metadata audit (for HDR Vivid encode cases) */
    int      hdr_audit_required;
    struct dijun_bs_hdr_audit hdr_audit;

    /* System hardware counters & per-case FD hygiene */
    int      cap_is_hardware;   /* Gate 1 (Layer B) or VDI HW probe (Layer A) */
    int      cap_checked;
    int      is_upstream_sw_boundary; /* 1 only for declared Layer B VP9/AV1 SW northbound boundary */
    char     upstream_boundary[128];  /* Honest upstream boundary annotation */
    int      fd_before;
    int      fd_after;
    int      fd_delta;
    int      fd_checked;
    uint32_t backend_used_mask; /* bit1=OS4_HW, bit2=SW_CODEC */
    uint64_t vpu_irq_before;
    uint64_t vpu_irq_after;
    uint64_t vpu_irq_delta;
    int      irq_enforced;      /* 1 on real device where /proc/interrupts has VPU lines */

    /* R3.2: Async callback error accounting & pure-HW AFBC Surface BufferHandle audit */
    uint32_t async_err_count;
    int32_t  last_async_err;
    int      afbc_hw_surf_mode;      /* 1 only for --afbc-hw-surf pure-HW AFBC Surface cases */
    uint32_t expected_frames;        /* Expected full-stream frames (e.g. 60) */
    uint64_t surf_req_usage;         /* Usage configured on ConsumerSurface (must have 0 CPU_READ/WRITE) */
    int      surf_bh_captured;       /* 1 if at least one ConsumerSurface BufferHandle was inspected */
    uint32_t surf_frames_acquired;   /* ConsumerSurface frames acquired & released */
    uint32_t surf_afbc_frames;       /* Acquired frames whose BufferHandle carried an AFBC modifier */
    int32_t  surf_bh_format;         /* Actual BufferHandle.format (e.g. 24=NV12, 35=P010) */
    uint64_t surf_bh_usage;          /* Actual BufferHandle.usage */
    int32_t  surf_bh_size;           /* Actual BufferHandle.size (bytes) */
    int32_t  surf_bh_width;          /* Actual BufferHandle.width */
    int32_t  surf_bh_height;         /* Actual BufferHandle.height */
    int32_t  surf_bh_stride;         /* Actual BufferHandle.stride */
    uint64_t surf_bh_modifier;       /* Extracted 'DJMD' DRM modifier (0x0800000000000021 for AFBC_16x16_SPLIT) */
    uint32_t surf_bh_afbc_hdr_bytes; /* Extracted AFBC header size in bytes */
    int      surf_bh_has_cpu_access; /* Sticky 1 if any acquired BufferHandle had CPU_READ/CPU_WRITE bits */
    int      surf_bh_is_afbc;        /* 1 if captured and modifier indicates ARM AFBC (top12 == 0x080) */

    /* Five-fold anti-cheat gate verdicts */
    int      gate1_hw_cap;
    int      gate2_vdi_hw_zc;
    int      gate3_irq_delta;
    int      gate4_pixel_psnr;
    int      gate5_perf_and_drain;
    int      passed;
    int      skipped;
    char     fail_reason[192];
};

struct dijun_concurrent_worker_stat {
    uint32_t worker_id;
    char     role[32];
    char     codec[16];
    uint32_t width;
    uint32_t height;
    uint32_t in_frames;
    uint32_t out_frames;
    uint32_t hw_frames;
    uint32_t sw_fallback_frames;
    uint32_t zerocopy_frames;
    double   fps;
    double   min_std_y;
    int      error_code;
    int      passed;
};

struct dijun_concurrent_summary {
    int      executed;
    uint32_t vdec_workers;
    uint32_t venc_workers;
    int      fd_before;
    int      fd_after;
    int      fd_delta;
    uint64_t vpu_irq_delta;
    double   wall_ms;
    double   aggregate_fps;
    int      passed;
    char     fail_reason[160];
    struct dijun_concurrent_worker_stat workers[DIJUN_BENCH_MAX_WORKERS];
};

struct dijun_bench_report {
    char     suite_version[48];
    char     streams_dir[256];
    int      strict_hw;
    int      afbc_hw_surf_mode;
    int      vpu_probe_ok;
    uint32_t dec_caps_mask;
    uint32_t enc_caps_mask;
    uint32_t dec_max_width;
    uint32_t dec_max_height;
    uint32_t enc_max_width;
    uint32_t enc_max_height;
    uint32_t os4_vpusdk_ready;
    uint32_t max_ext_out_bufs;
    char     backend_desc[64];

    int      fd_start;
    int      fd_end;
    int      fd_delta;
    int      lb_fd_base;        /* FD count after Layer B first get_cap IPC warmup (-1 if not run) */
    int      lb_fd_after;       /* FD count after Layer B cases finish (-1 if not run) */
    int      lb_fd_delta;       /* lb_fd_after - lb_fd_base */
    int      lb_warmup_fds;     /* Process-resident Binder/epoll/hilog FDs opened on first OHOS IPC */
    uint64_t total_vpu_irq_before;
    uint64_t total_vpu_irq_after;
    uint32_t vpu_irq_lines_found;

    struct dijun_bridge_diag_snapshot diag_before;
    struct dijun_bridge_diag_snapshot diag_after;

    uint32_t omx_component_count;
    char     omx_components[24][64];

    uint32_t oh_cap_count;
    struct dijun_oh_cap_entry oh_caps[DIJUN_BENCH_MAX_CAPS];

    uint32_t case_count;
    struct dijun_bench_case_result cases[DIJUN_BENCH_MAX_CASES];

    struct dijun_concurrent_summary concurrent;

    uint32_t total_passed;
    uint32_t total_failed;
    uint32_t total_skipped;
    int      overall_pass;
};

/* ---- File & Timing Helpers ---- */
uint64_t dijun_bench_now_ns(void);
int      dijun_bench_read_entire_file(const char *path, uint8_t **out_buf, size_t *out_len);
int      dijun_bench_count_open_fds(void);

/* ---- Bitstream Splitting (Annex-B & IVF) ---- */
int  dijun_bench_parse_annexb(const uint8_t *buf, size_t len,
                              enum dijun_bench_codec codec, uint32_t fps,
                              struct dijun_bitstream_au_list *out);
int  dijun_bench_parse_ivf(const uint8_t *buf, size_t len,
                           struct dijun_bitstream_au_list *out);
void dijun_bench_free_au_list(struct dijun_bitstream_au_list *list);

/* ---- Reference Baseline (.ref) & Frame Quality / PSNR ---- */
int  dijun_bench_load_ref_file(const char *path, struct dijun_ref_baseline *out);
void dijun_bench_free_ref_file(struct dijun_ref_baseline *ref);
const struct dijun_ref_frame_sample *dijun_bench_find_ref_sample(
    const struct dijun_ref_baseline *ref, uint32_t frame_index);

void dijun_bench_gen_yuv_frame(uint8_t *dst, uint32_t w, uint32_t h,
                               uint32_t stride_bytes, uint32_t slice_height,
                               enum dijun_bench_pixfmt fmt, uint32_t frame_idx);

int  dijun_bench_check_frame_quality(const uint8_t *yuv, size_t yuv_len,
                                     uint32_t w, uint32_t h,
                                     uint32_t stride_bytes, uint32_t slice_height,
                                     enum dijun_bench_pixfmt fmt,
                                     struct dijun_frame_quality *out);

int  dijun_bench_compute_psnr_vs_ref(const uint8_t *yuv, size_t yuv_len,
                                     uint32_t stride_bytes, uint32_t slice_height,
                                     enum dijun_bench_pixfmt fmt,
                                     const struct dijun_ref_baseline *ref,
                                     uint32_t frame_index,
                                     struct dijun_psnr_result *out);

int  dijun_bench_compute_psnr_frames(const uint8_t *ref_yuv, size_t ref_len,
                                     uint32_t ref_stride, uint32_t ref_slice_h,
                                     const uint8_t *dec_yuv, size_t dec_len,
                                     uint32_t dec_stride, uint32_t dec_slice_h,
                                     uint32_t w, uint32_t h,
                                     enum dijun_bench_pixfmt fmt,
                                     uint32_t step,
                                     struct dijun_psnr_result *out);

/* ---- HEVC/H.264 SPS VUI & NAL 39 CUVA HDR Vivid SEI Auditor ---- */
int  dijun_bench_audit_bitstream_hdr(enum dijun_bench_codec codec,
                                     const uint8_t *data, size_t len,
                                     struct dijun_bs_hdr_audit *out);
int  dijun_bench_count_annexb_nals(enum dijun_bench_codec codec,
                                   const uint8_t *data, size_t len,
                                   uint32_t *out_sps, uint32_t *out_idr,
                                   uint32_t *out_non_idr_vcl);

/* ---- Interrupts & Bridge Diag Telemetry ---- */
int  dijun_bench_parse_vpu_irqs_text(const char *text, uint64_t *out_total,
                                     uint32_t *out_matched_lines);
int  dijun_bench_read_vpu_irqs(uint64_t *out_total, uint32_t *out_matched_lines);
void dijun_bench_parse_bridge_diag_text(const char *text,
                                        struct dijun_bridge_diag_snapshot *out);
void dijun_bench_read_bridge_diag(const char *path,
                                  struct dijun_bridge_diag_snapshot *out);

/* ---- Latency Percentiles & Five-Fold Anti-Cheat Evaluator ---- */
void   dijun_bench_compute_latency_stats(const double *lat_ms, size_t count,
                                         double *out_p50, double *out_p99,
                                         double *out_avg);
double dijun_bench_hw_fps_floor(uint32_t width, uint32_t height, int is_encoder);
int    dijun_bench_name_is_hw_codec(const char *name);
void   dijun_bench_evaluate_case(struct dijun_bench_case_result *r, int strict_hw);

/* ---- Layer B OH_AVCodec Output Packet Classification (R3-1A / R3-1B) ---- */
enum dijun_oh_out_kind {
    DIJUN_OH_OUT_IGNORE     = 0, /* Empty / standalone EOS / duplicate codec_data */
    DIJUN_OH_OUT_CODEC_DATA = 1, /* First SPS/PPS/VPS codec config payload */
    DIJUN_OH_OUT_FRAME      = 2, /* Decoded YUV frame or encoded video AU */
    DIJUN_OH_OUT_EOS_TAIL   = 3, /* Non-empty encoder EOS tail (6-10B EOS NAL): bytes only */
};

enum dijun_oh_out_kind dijun_bench_classify_oh_dec_output(uint32_t flags,
                                                          uint32_t flag_eos,
                                                          int32_t size);
enum dijun_oh_out_kind dijun_bench_classify_oh_enc_output(uint32_t flags,
                                                          uint32_t flag_eos,
                                                          uint32_t flag_codec_data,
                                                          int32_t size,
                                                          int has_addr,
                                                          int already_have_cfg);

/* ---- VDI Zero-Copy Pipeline, MORE_OUTPUT & EOS Drain Helpers (F6-4 / R3-4) ---- */
typedef int (*dijun_bench_vdi_drain_fn)(uint32_t req_flags,
                                        uint32_t *out_bytes_written,
                                        uint32_t *out_buf_id,
                                        uint32_t *out_flags,
                                        void *user_data);
typedef void (*dijun_bench_vdi_consume_fn)(void *user_data);

int dijun_bench_vdi_resp_has_frame(uint32_t out_bytes_written,
                                   uint32_t out_buf_id,
                                   uint32_t out_flags,
                                   int use_ext_pool,
                                   uint32_t flag_need_more_input);

int dijun_bench_drain_pending_outputs(uint32_t initial_out_flags,
                                      int use_ext_pool,
                                      uint32_t flag_more_output,
                                      uint32_t flag_ext_buf_miss,
                                      uint32_t flag_need_more_input,
                                      uint32_t flag_ext_pool_mode,
                                      uint32_t max_iters,
                                      dijun_bench_vdi_drain_fn drain_fn,
                                      dijun_bench_vdi_consume_fn consume_fn,
                                      void *user_data,
                                      uint32_t *out_drained_frames);

int dijun_bench_drain_eos_outputs(int use_ext_pool,
                                  uint32_t flag_eos,
                                  uint32_t flag_more_output,
                                  uint32_t flag_ext_buf_miss,
                                  uint32_t flag_need_more_input,
                                  uint32_t flag_ext_pool_mode,
                                  uint32_t max_iters,
                                  dijun_bench_vdi_drain_fn drain_fn,
                                  dijun_bench_vdi_consume_fn consume_fn,
                                  void *user_data,
                                  uint32_t *out_drained_frames,
                                  int *out_eos_reached);

/* ---- R3.1: Uncached-First DMA-BUF Allocator, Defensive Sync & Surface Enc Warmup ---- */
#define DIJUN_BENCH_HEAP_NONE            0u
#define DIJUN_BENCH_HEAP_SYSTEM_UNCACHED 1u
#define DIJUN_BENCH_HEAP_SYSTEM_CACHED   2u

#define DIJUN_BENCH_DMA_HEAP_IOCTL_ALLOC 0xc0184800u
#define DIJUN_BENCH_DMA_BUF_IOCTL_SYNC   0x40086200u
#define DIJUN_BENCH_DMA_BUF_SYNC_READ    1ULL
#define DIJUN_BENCH_DMA_BUF_SYNC_WRITE   2ULL
#define DIJUN_BENCH_DMA_BUF_SYNC_RW      3ULL
#define DIJUN_BENCH_DMA_BUF_SYNC_START   0ULL
#define DIJUN_BENCH_DMA_BUF_SYNC_END     4ULL

struct dijun_bench_dma_heap_alloc_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};

struct dijun_bench_dma_buf_sync_arg {
    uint64_t flags;
};

struct dijun_bench_dmabuf_sys_ops {
    int (*open_fn)(const char *path, int flags);
    int (*ioctl_fn)(int fd, unsigned long req, void *arg);
    int (*close_fn)(int fd);
};

int  dijun_bench_alloc_dmabuf_with_ops(const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                       uint32_t size, int *out_fd,
                                       uint32_t *out_heap_used);
void dijun_bench_dmabuf_sync_with_ops(const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                      int fd, uint64_t flags);
void dijun_bench_dmabuf_sync(int fd, uint64_t flags);

typedef void   *(*dijun_bench_avbuf_get_nb_fn)(void *user_ctx, void *avbuf);
typedef int32_t (*dijun_bench_nb_extract_fd_fn)(void *user_ctx, void *nb);
typedef int32_t (*dijun_bench_nb_unref_fn)(void *user_ctx, void *nb);

struct dijun_bench_lb_read_sync_guard {
    int                                      sync_fd;
    void                                    *owned_nb;
    void                                    *user_ctx;
    dijun_bench_nb_unref_fn                  nb_unref_fn;
    const struct dijun_bench_dmabuf_sys_ops *sys_ops;
};

void dijun_bench_lb_read_sync_begin_fd(struct dijun_bench_lb_read_sync_guard *g,
                                       const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                       int fd);
void dijun_bench_lb_read_sync_begin_avbuf(struct dijun_bench_lb_read_sync_guard *g,
                                          const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                          void *user_ctx,
                                          void *avbuf,
                                          dijun_bench_avbuf_get_nb_fn get_nb_fn,
                                          dijun_bench_nb_extract_fd_fn extract_fd_fn,
                                          dijun_bench_nb_unref_fn nb_unref_fn);
void dijun_bench_lb_read_sync_end(struct dijun_bench_lb_read_sync_guard *g);

struct dijun_bench_venc_warmup_ops {
    int  (*prepare_fn)(void *ctx);
    int  (*start_fn)(void *ctx);
    int  (*request_buf_fn)(void *ctx, void **out_nwb, int *out_fence);
    void (*wait_close_fence_fn)(void *ctx, int fence_fd);
    int  (*zero_fill_buf_fn)(void *ctx, void *nwb);
    int  (*flush_buf_fn)(void *ctx, void *nwb);
    int  (*abort_buf_fn)(void *ctx, void *nwb);
    int  (*notify_eos_fn)(void *ctx);
    void (*drain_eos_fn)(void *ctx, uint32_t timeout_ms,
                         uint32_t *out_freed, int *out_eos);
    int  (*stop_fn)(void *ctx);
    void (*destroy_enc_fn)(void *ctx);
    void (*destroy_win_fn)(void *ctx);
};

struct dijun_bench_venc_warmup_result {
    int      started;
    int      frame_flushed;
    int      eos_notified;
    int      eos_received;
    int      aborted_buf;
    int      stopped;
    uint32_t out_bufs_freed;
};

void dijun_bench_run_venc_surface_warmup(const struct dijun_bench_venc_warmup_ops *ops,
                                         void *ctx,
                                         uint32_t drain_timeout_ms,
                                         struct dijun_bench_venc_warmup_result *out_res);

/* ---- R3.2: Pure-Hardware AFBC Surface Probe Contract & BufferHandle Inspector ---- */
#define DIJUN_BENCH_AFBC_CASE_COUNT       4u

#define DIJUN_BENCH_USAGE_CPU_READ        (1ULL << 0)
#define DIJUN_BENCH_USAGE_CPU_WRITE       (1ULL << 1)
#define DIJUN_BENCH_USAGE_MEM_DMA         (1ULL << 3)
#define DIJUN_BENCH_USAGE_ASSIGN_SIZE     (1ULL << 7)
#define DIJUN_BENCH_USAGE_HW_RENDER       (1ULL << 8)
#define DIJUN_BENCH_USAGE_HW_TEXTURE      (1ULL << 9)
#define DIJUN_BENCH_USAGE_HW_COMPOSER     (1ULL << 10)
#define DIJUN_BENCH_USAGE_VIDEO_DECODER   (1ULL << 15)
#define DIJUN_BENCH_USAGE_CPU_READ_OFTEN  (1ULL << 16)
#define DIJUN_BENCH_USAGE_CPU_HW_BOTH     (1ULL << 17)
#define DIJUN_BENCH_USAGE_NO_AFBC_HINT    (1ULL << 29)

#define DIJUN_BENCH_USAGE_CPU_ACCESS_MASK \
    (DIJUN_BENCH_USAGE_CPU_READ | DIJUN_BENCH_USAGE_CPU_WRITE | \
     DIJUN_BENCH_USAGE_CPU_READ_OFTEN | DIJUN_BENCH_USAGE_CPU_HW_BOTH)

/* Real video-app pure hardware Surface usage: ZERO CPU_READ/CPU_WRITE bits,
 * combining USE_VIDEO_DECODER | USE_HW_COMPOSER | USE_MEM_DMA so dijun_buffer_vdi
 * allocates AFBC_16x16_SPLIT (0x0800000000000021) when vpu_afbc=1. */
#define DIJUN_BENCH_AFBC_HW_SURF_USAGE \
    (DIJUN_BENCH_USAGE_VIDEO_DECODER | DIJUN_BENCH_USAGE_HW_COMPOSER | DIJUN_BENCH_USAGE_MEM_DMA)

#define DIJUN_BENCH_BH_MOD_MAGIC          0x444A4D44u /* 'DJMD' */
#define DIJUN_BENCH_MOD_AFBC_16x16_SPLIT  0x0800000000000021ULL

struct dijun_afbc_hw_surf_case_spec {
    const char             *case_id;
    const char             *stream_suffix;
    const char             *codec_str;
    enum dijun_bench_codec  bench_codec;
    enum dijun_bench_pixfmt pixfmt;
    uint32_t                width;
    uint32_t                height;
    uint32_t                expected_frames;
    uint32_t                bit_depth;
    double                  min_fps;
    int32_t                 expected_nb_fmt;
    uint64_t                surface_usage;
};

const struct dijun_afbc_hw_surf_case_spec *dijun_bench_afbc_hw_surf_specs(size_t *out_count);
uint64_t dijun_bench_afbc_hw_surf_usage(void);
int      dijun_bench_usage_is_pure_hw_afbc(uint64_t usage);
int      dijun_bench_modifier_is_afbc(uint64_t modifier);
int      dijun_bench_extract_bh_modifier(const void *bh_ptr,
                                         size_t bh_base_bytes,
                                         uint32_t reserve_fds,
                                         uint32_t reserve_ints,
                                         uint64_t *out_modifier,
                                         uint32_t *out_hdr_bytes);
void     dijun_bench_record_afbc_surf_bh(struct dijun_bench_case_result *r,
                                         int32_t format,
                                         uint64_t usage,
                                         int32_t size,
                                         int32_t width,
                                         int32_t height,
                                         int32_t stride,
                                         uint64_t modifier,
                                         uint32_t afbc_hdr_bytes);

/* ---- MOD04-R2: RP8 OMX Consumer Pool Expansion & Annex-B EOS Tail Filter ---- */
#define DIJUN_RP8_OMX_MAX_CONS     12u
#define DIJUN_RP8_OMX_MAX_BUFS     32u
#define DIJUN_RP8_OMX_PER_CONS_CAP  3u

struct dijun_rp8_omx_bh_meta {
    int32_t width;
    int32_t height;
    int32_t stride;
    int32_t size;
    int32_t format;
};

struct dijun_rp8_omx_pool_ops {
    void       *(*cs_create)(void *uctx);
    void        (*cs_set_def_size)(void *uctx, void *cons, int32_t w, int32_t h);
    void        (*cs_set_def_usage)(void *uctx, void *cons, uint64_t usage);
    void       *(*ni_acquire_win)(void *uctx, void *cons);
    void        (*nw_config)(void *uctx, void *win, int32_t w, int32_t h, uint64_t usage, int32_t fmt);
    int         (*nw_request_buf)(void *uctx, void *win, void **out_nwb, int *out_fence_fd);
    const void *(*nw_get_buf_handle)(void *uctx, void *nwb);
    int         (*bh_get_meta)(void *uctx, const void *bh, struct dijun_rp8_omx_bh_meta *out);
    void        (*nw_abort_buf)(void *uctx, void *win, void *nwb);
    void        (*ni_destroy)(void *uctx, void **pcons);
    void        (*close_fence)(void *uctx, int fence_fd);
};

struct dijun_rp8_omx_pool {
    void       *consumers[DIJUN_RP8_OMX_MAX_CONS];
    void       *wins[DIJUN_RP8_OMX_MAX_CONS];
    uint32_t    cons_req_cnt[DIJUN_RP8_OMX_MAX_CONS];
    uint32_t    cons_w[DIJUN_RP8_OMX_MAX_CONS];
    uint32_t    cons_h[DIJUN_RP8_OMX_MAX_CONS];
    uint64_t    cons_usage[DIJUN_RP8_OMX_MAX_CONS];
    int32_t     cons_fmt[DIJUN_RP8_OMX_MAX_CONS];
    uint8_t     cons_exhausted[DIJUN_RP8_OMX_MAX_CONS];
    uint32_t    ncons;
    void       *nwbs[DIJUN_RP8_OMX_MAX_BUFS];
    void       *nwb_owner[DIJUN_RP8_OMX_MAX_BUFS];
    const void *bhs[DIJUN_RP8_OMX_MAX_BUFS];
    uint32_t    nbuf;
    uint32_t    total_req_calls;
    uint32_t    max_req_per_cons;
};

void     dijun_rp8_omx_pool_init(struct dijun_rp8_omx_pool *pool);
uint32_t dijun_rp8_omx_pool_grow(struct dijun_rp8_omx_pool *pool,
                                 const struct dijun_rp8_omx_pool_ops *ops,
                                 void *uctx,
                                 uint32_t target_bufs,
                                 uint32_t width, uint32_t height,
                                 uint64_t usage, int32_t fmt);
int      dijun_rp8_omx_pool_is_compat(const struct dijun_rp8_omx_pool *pool,
                                      const struct dijun_rp8_omx_pool_ops *ops,
                                      void *uctx,
                                      uint32_t req_w, uint32_t req_h, uint32_t vis_h,
                                      uint32_t min_stride, uint32_t slice_h,
                                      uint32_t min_buf_size, int32_t req_fmt,
                                      uint32_t bit_depth);
void     dijun_rp8_omx_pool_cleanup(struct dijun_rp8_omx_pool *pool,
                                    const struct dijun_rp8_omx_pool_ops *ops,
                                    void *uctx);

/* Returns 1 ONLY when omx_flags contains eos_flag AND the Annex-B payload is
 * empty, all-zero padding, or exclusively trailing EOS/EOB/filler NALs (zero
 * VCL slices). Preserves composite last-frame + EOS packets without dropping. */
int      dijun_bench_is_eos_only_bitstream(enum dijun_bench_codec codec,
                                           const uint8_t *buf, size_t len,
                                           uint32_t omx_flags, uint32_t eos_flag);

/* ---- Terminal Table & Structured JSON Report Output ---- */
void dijun_bench_print_table(const struct dijun_bench_report *rep);
int  dijun_bench_write_json_report(const char *path, const struct dijun_bench_report *rep);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_ONDEVICE_BENCH_UTILS_H */
