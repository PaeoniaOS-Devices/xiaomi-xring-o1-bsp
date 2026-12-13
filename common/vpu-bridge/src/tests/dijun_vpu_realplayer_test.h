/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_test.h - Real-World Video Player VPU Acceptance Suite
 * (--real-player, MOD03-VPU-R3P4-REALPLAYER-SUITE)
 *
 * Modular 5-group on-device test suite replicating real HarmonyOS video player
 * workloads (ImgoPlayer / Amp-0-OHVDec / AVPlayer / Mali-G925 GLES OES):
 *   1. rp1_imgo_paced_720p_bframe_corrupt
 *   2. rp2_widescreen_1280x536_surf
 *   3. rp3a_aimax_1920x804_10bit_annexb & rp3b_aimax_1920x804_10bit_hvcc
 *   4. rp4_hw_gles_oes_visual_readback
 *   5. rp5_avplayer_e2e_ts_and_mp4
 *
 * Pure C11, zero abort()/assert(), zero fchmod/chmod, DT_NEEDED = libc.so only.
 * Shared cleanly between ARM64 OHOS Musl on-device binary and x86_64 host
 * 3-mode sanitizer unit tests (Normal / ASan+UBSan+LSan / TSan).
 * ============================================================================ */

#ifndef DIJUN_VPU_REALPLAYER_TEST_H
#define DIJUN_VPU_REALPLAYER_TEST_H

#include "dijun_vpu_ohos_abi.h"
#include "dijun_vpu_ondevice_bench_utils.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_RP_HVCC_PACK_MAGIC    0x43435648u /* "HVCC" LE */
#define DIJUN_RP_HVCC_PACK_VERSION  1u
#define DIJUN_RP_HIST_BINS          24u         /* 8 R + 8 G + 8 B */
#define DIJUN_RP_MAX_SUBCASES       4u
#define DIJUN_RP_MAX_CASES          12u
#define DIJUN_RP_MAX_SEEK_ROUNDS    4u
#define DIJUN_RP_MAX_HDRS_RDY_OBS   16u
#define DIJUN_RP_DEFAULT_DIAG_HOST  "/data/dijun-sidecar/data_vendor/vpu_bridge_diag.log"

/* ---- Per-AU Display PTS List (.pts) & Monotonicity / Drift Tracker ---- */
struct dijun_rp_pts_entry {
    uint32_t au_index;
    int64_t  pts_us;
    int      is_keyframe;
};

struct dijun_rp_pts_list {
    struct dijun_rp_pts_entry *items;
    size_t count;
};

struct dijun_rp_pts_tracker {
    const int64_t *expected_pts_us;
    size_t         expected_count;
    int            has_prev;
    int64_t        prev_pts_us;
    uint32_t       samples;
    uint32_t       monotonic_violations;
    int64_t        max_abs_err_us;
};

int  dijun_rp_parse_pts_text(const char *text, struct dijun_rp_pts_list *out);
int  dijun_rp_load_pts_file(const char *path, struct dijun_rp_pts_list *out);
void dijun_rp_free_pts_list(struct dijun_rp_pts_list *list);

void dijun_rp_pts_tracker_init(struct dijun_rp_pts_tracker *tr,
                               const int64_t *expected_pts_us,
                               size_t expected_count);
void dijun_rp_pts_tracker_record(struct dijun_rp_pts_tracker *tr, int64_t out_pts_us);

/* ---- ISO 14496-15 hvcC Record & Length-Prefixed AU Utilities ---- */
struct dijun_rp_hvcc_info {
    uint8_t  configuration_version;
    uint8_t  general_profile_idc;
    uint8_t  general_level_idc;
    uint8_t  chroma_format;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  length_size_minus_one;
    uint8_t  num_arrays;
    uint32_t vps_count;
    uint32_t sps_count;
    uint32_t pps_count;
    uint32_t sei_count;
    int      valid;
};

struct dijun_rp_hvcc_sample {
    int64_t  pts_us;
    uint32_t flags;
    size_t   offset;
    size_t   length;
};

struct dijun_rp_hvcc_pack {
    uint8_t *raw_file;
    size_t   raw_len;
    const uint8_t *hvcc_record;
    size_t         hvcc_len;
    struct dijun_rp_hvcc_info info;
    struct dijun_rp_hvcc_sample *samples;
    size_t   sample_count;
};

int  dijun_rp_validate_hvcc_record(const uint8_t *buf, size_t len,
                                   struct dijun_rp_hvcc_info *out);
int  dijun_rp_build_hvcc_from_annexb(const uint8_t *annexb, size_t len,
                                     uint8_t **out_hvcc, size_t *out_len);
int  dijun_rp_annexb_au_to_length_prefixed(const uint8_t *au, size_t len,
                                           int strip_param_sets,
                                           int is_hevc,
                                           uint8_t **out_buf, size_t *out_len);
int  dijun_rp_strip_annexb_param_sets(const uint8_t *au, size_t len,
                                      int is_hevc,
                                      uint8_t **out_buf, size_t *out_len);
int  dijun_rp_annexb_au_has_param_sets(const uint8_t *au, size_t len, int is_hevc);
int  dijun_rp_hvcc_sample_is_hevc_rasl(const uint8_t *sample, size_t len);
int  dijun_rp_hvcc_sample_is_hevc_irap(const uint8_t *sample, size_t len);
int  dijun_rp_load_hvcc_pack(const char *path, struct dijun_rp_hvcc_pack *out);
void dijun_rp_free_hvcc_pack(struct dijun_rp_hvcc_pack *pack);

/* ---- Deterministic Corrupt Non-Keyframe Packet Injector (mpegts corrupt sim) ---- */
int dijun_rp_make_corrupt_packet(const uint8_t *src, size_t src_len,
                                 uint8_t *dst, size_t dst_cap,
                                 size_t *out_len);

/* ---- Incremental vpu_bridge_diag.log ext_buf_miss Scanner (Rotation + Rate-Limit Aware) ---- */
struct dijun_rp_diag_cursor {
    char     path[256];
    int      valid;
    uint64_t start_ino;
    uint64_t start_size;
};

struct dijun_rp_ext_buf_miss_stats {
    int      readable;
    int      rotated;
    uint32_t miss_lines;
    uint32_t miss_count;    /* Reconstructed real miss count via per-sid max(cnt) */
    uint32_t distinct_sids;
    double   miss_per_sec;
};

void dijun_rp_parse_ext_buf_miss_text(const char *text,
                                      struct dijun_rp_ext_buf_miss_stats *out);
void dijun_rp_diag_cursor_begin(const char *preferred_path,
                                const char *fallback_path,
                                struct dijun_rp_diag_cursor *cur);
void dijun_rp_diag_cursor_finish(const struct dijun_rp_diag_cursor *cur,
                                 double elapsed_sec,
                                 struct dijun_rp_ext_buf_miss_stats *out);

/* ---- YUV (NV12 / P010) Bottom 15% Green-Band All-Zero Pixel Scanner ---- */
struct dijun_rp_bottom15_scan {
    uint32_t start_row;
    uint32_t end_row_excl;
    uint64_t total_pixels;
    uint64_t zero_pixels;
    double   zero_pct;
    double   mean_y;
    int      valid;
};

int dijun_rp_scan_yuv_bottom15(const uint8_t *yuv, size_t yuv_len,
                               uint32_t w, uint32_t h,
                               uint32_t stride_bytes, uint32_t slice_height,
                               enum dijun_bench_pixfmt fmt,
                               struct dijun_rp_bottom15_scan *out);

/* ---- GLES RGBA8888 Top/Mid/Bottom 15% Visual & Histogram Correlation Analyzer ---- */
struct dijun_rp_visual_ref {
    char   stream_id[64];
    double ref_mid_luma_mean;
    double ref_bot15_green_pct;
    double ref_bot15_black_pct;
    double hist24[DIJUN_RP_HIST_BINS];
};

struct dijun_rp_rgba_metrics {
    double top15_green_pct;
    double mid15_green_pct;
    double bot15_green_pct;
    double top15_black_pct;
    double mid15_black_pct;
    double bot15_black_pct;
    double mid_luma_mean;
    double color_corr;
    double hist24[DIJUN_RP_HIST_BINS];
    int    valid;
};

int    dijun_rp_parse_visual_refs_text(const char *text,
                                       struct dijun_rp_visual_ref *out_arr,
                                       size_t max_items,
                                       size_t *out_count);
int    dijun_rp_load_visual_refs_file(const char *path,
                                      struct dijun_rp_visual_ref *out_arr,
                                      size_t max_items,
                                      size_t *out_count);
double dijun_rp_pearson_corr(const double *a, const double *b, size_t n);
int    dijun_rp_analyze_rgba_frame(const uint8_t *rgba,
                                   uint32_t w, uint32_t h,
                                   uint32_t stride_bytes,
                                   int bottom_up,
                                   const double *ref_hist24,
                                   struct dijun_rp_rgba_metrics *out);

/* ---- rp5 --strict-hw VPU Hardware IRQ Gate Evaluators ---- */
int    dijun_rp_eval_strict_hw_vpu_irq(int strict_hw,
                                       uint64_t vpu_irq_delta,
                                       char *fail_reason,
                                       size_t fail_reason_cap);
int    dijun_rp_eval_rp5_case_strict_hw(int strict_hw,
                                        const uint64_t *sub_irq_deltas,
                                        const int *sub_passed,
                                        uint32_t sub_count,
                                        uint64_t case_vpu_irq_delta,
                                        char *case_fail_reason,
                                        size_t case_fail_reason_cap);

/* ---- R3.6 Seek / Flush Held-Surface Diagnostics, PTS Jump & Gate Evaluators ---- */
struct dijun_rp_seek_diag_audit {
    int      readable;
    int      rotated;
    uint32_t lines_scanned;
    uint32_t err_minus256_cnt;
    uint32_t err_minus27_cnt;
    uint32_t err_80001000_cnt;
    uint32_t err_80001009_cnt;
    uint32_t err_add_buf_fail_cnt;
    uint32_t fatal_error_total;
    uint32_t hdrs_rdy_count;
    uint32_t hdrs_rdy_avail_obs[DIJUN_RP_MAX_HDRS_RDY_OBS];
    uint32_t hdrs_rdy_avail_min;
    int32_t  hdrs_rdy_avail_last;
};

struct dijun_rp_seek_pts_check {
    int64_t        expected_first_pts_us;
    int64_t        max_err_tol_us;
    const int64_t *expected_pts_us;
    size_t         expected_count;
    int            has_first;
    int64_t        actual_first_pts_us;
    int64_t        first_jump_err_us;
    int            first_jump_ok;
    int            has_prev;
    int64_t        prev_pts_us;
    uint32_t       samples;
    uint32_t       monotonic_violations;
    int64_t        max_abs_err_us;
};

struct dijun_rp_seek_round_metrics {
    char     round_id[48];
    uint32_t target_au;
    int      strip_param_sets;
    int      resend_codec_data;
    uint32_t held_fifo_before;
    uint32_t pinned_surf_before;
    int      pinned_replaced;
    int64_t  pts_offset_us;
    int64_t  expected_first_pts_us;
    int64_t  actual_first_pts_us;
    int64_t  first_pts_err_us;
    double   flush_start_ms;
    double   first_frame_ms;
    double   first_frame_from_start_ms;
    uint32_t in_frames;
    uint32_t out_frames;
    uint32_t rendered_frames;
    uint32_t acquired_frames;
    uint32_t pts_monotonic_violations;
    double   pts_max_err_ms;
    double   min_psnr_db;
    uint32_t psnr_samples;
    double   max_bottom15_zero_pct;
    uint64_t bottom15_zero_pixels_max;
    uint32_t bottom15_frames_checked;
    int32_t  hdrs_rdy_avail_obs;
    uint32_t hdrs_rdy_obs_count;
    uint32_t diag_fatal_errors;
    int      reached_eos;
    int      passed;
    char     fail_reason[192];
};

struct dijun_rp_seek_gate_cfg {
    double   max_first_frame_ms;
    double   min_psnr_db;
    int64_t  max_pts_err_us;
    uint32_t min_rendered_frames;
    uint32_t min_psnr_samples;
    uint32_t min_held_fifo_before;
    int      require_pinned_surf;
    int      require_eos;
};

void dijun_rp_parse_seek_diag_text(const char *text,
                                   struct dijun_rp_seek_diag_audit *out);
void dijun_rp_diag_cursor_finish_seek(const struct dijun_rp_diag_cursor *cur,
                                      struct dijun_rp_seek_diag_audit *out);

void dijun_rp_seek_pts_init(struct dijun_rp_seek_pts_check *chk,
                            int64_t expected_first_pts_us,
                            int64_t max_err_tol_us,
                            const int64_t *expected_pts_us,
                            size_t expected_count);
void dijun_rp_seek_pts_record(struct dijun_rp_seek_pts_check *chk,
                              int64_t out_pts_us);
int  dijun_rp_seek_pts_passed(const struct dijun_rp_seek_pts_check *chk,
                              uint32_t min_samples);

int  dijun_rp_eval_seek_round(const struct dijun_rp_seek_round_metrics *m,
                              const struct dijun_rp_seek_gate_cfg *cfg,
                              char *fail_reason,
                              size_t fail_reason_cap);
int  dijun_rp_eval_seek_case_gate(int strict_hw,
                                  uint32_t async_err_count,
                                  uint64_t vpu_irq_delta,
                                  int fd_delta,
                                  const struct dijun_rp_seek_diag_audit *diag,
                                  const struct dijun_rp_seek_round_metrics *rounds,
                                  uint32_t round_count,
                                  char *fail_reason,
                                  size_t fail_reason_cap);

/* ---- R3.7 Non-128 Aligned Stride (1440x810 AiMax + 1080x1920 Portrait) ---- */
#define DIJUN_RP8_MAX_EDGES       8u
#define DIJUN_RP8_MAX_CHECK_ROWS 12u

struct dijun_rp8_rgba_stride_metrics {
    uint32_t width;
    uint32_t height;
    double   corr_full;
    double   corr_top;
    double   corr_mid;
    double   corr_bot;
    uint32_t edges_expected;
    uint32_t rows_checked;
    uint32_t missing_edges;
    int32_t  max_row_drift_px;
    int32_t  max_exp_err_px;
    double   bot15_green_pct;
    uint64_t bot15_green_px;
    double   bot15_black_pct;
    int      valid;
};

struct dijun_rp8_nv12_stride_metrics {
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t slice_height;
    uint32_t edges_expected;
    uint32_t y_rows_checked;
    uint32_t uv_rows_checked;
    uint32_t y_missing_edges;
    uint32_t uv_missing_edges;
    int32_t  y_max_row_drift_px;
    int32_t  y_max_exp_err_px;
    int32_t  uv_max_row_drift_px;
    int32_t  uv_max_exp_err_px;
    int32_t  uv_vert_shift_luma_px;
    uint32_t uv_vert_edges_checked;
    uint32_t uv_vert_edges_missing;
    double   bot15_zero_pct;
    uint64_t bot15_zero_px;
    int      valid;
};

struct dijun_rp8_stride_gate_input {
    uint32_t width;
    uint32_t height;
    int32_t  expected_bh_stride;
    int32_t  bad_align64_stride;
    int32_t  actual_bh_stride;
    int32_t  actual_bh_height;
    int32_t  actual_bh_format;
    uint64_t actual_bh_modifier;
    uint32_t frames_rendered;
    uint32_t frames_analyzed;
    uint32_t async_err_count;
    uint32_t gl_err_count;
    uint64_t vpu_irq_delta;
    uint32_t diag_fatal_errors;
    int      strict_hw;
    struct dijun_rp8_rgba_stride_metrics rgba;
    struct dijun_rp8_nv12_stride_metrics cpu_nv12;
};

void dijun_rp8_eval_pattern_rgb(uint32_t w, uint32_t h, uint32_t frame_idx,
                                uint32_t x, uint32_t y, uint8_t out_rgb[3]);
void dijun_rp8_get_layout(uint32_t w, uint32_t h,
                          uint32_t *out_stripe_w,
                          uint32_t *out_edge_xs, uint32_t *out_edge_cnt,
                          uint32_t *out_check_rows, uint32_t *out_row_cnt);
int  dijun_rp8_analyze_rgba_stride(const uint8_t *rgba,
                                   uint32_t w, uint32_t h,
                                   uint32_t stride_bytes,
                                   int bottom_up,
                                   uint32_t ref_frame_idx,
                                   struct dijun_rp8_rgba_stride_metrics *out);
int  dijun_rp8_analyze_nv12_cpu_stride(const uint8_t *yuv, size_t yuv_len,
                                       uint32_t w, uint32_t h,
                                       uint32_t stride_bytes, uint32_t slice_height,
                                       struct dijun_rp8_nv12_stride_metrics *out);
int  dijun_rp8_eval_stride_subcase(const struct dijun_rp8_stride_gate_input *in,
                                   char *fail_reason,
                                   size_t fail_reason_cap);

/* ---- On-Device --real-player Suite Runner & Report ---- */
struct dijun_rp_run_opts {
    const char *streams_dir;
    const char *report_json;
    const char *diag_log_path;
    const char *case_filter;
    int         strict_hw;
};

int dijun_rp_run_suite(const struct dijun_rp_run_opts *opts);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_REALPLAYER_TEST_H */
