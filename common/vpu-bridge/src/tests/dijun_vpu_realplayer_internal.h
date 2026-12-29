/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_internal.h - Internal Shared Structures Between
 * Real-Player VPU Acceptance Submodules (rp1..rp3 & rp4..rp5 + reporter)
 * ============================================================================ */

#ifndef DIJUN_VPU_REALPLAYER_INTERNAL_H
#define DIJUN_VPU_REALPLAYER_INTERNAL_H

#include "dijun_vpu_realplayer_test.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_RP_ASYNC_QCAP  128u

struct rp_subcase_result {
    char     sub_id[64];
    char     file_name[96];
    uint32_t width;
    uint32_t height;
    uint32_t bit_depth;
    uint32_t frames_rendered;
    uint32_t frames_acquired;
    uint32_t async_err_count;
    int32_t  last_async_err;
    uint64_t bh_modifier;
    int32_t  bh_format;
    uint64_t bh_usage;
    int32_t  bh_width;
    int32_t  bh_height;
    int32_t  bh_stride;
    int32_t  bh_size;
    /* rp4 visual metrics */
    double   top15_green_pct;
    double   mid15_green_pct;
    double   bot15_green_pct;
    double   bot15_black_pct;
    double   mid_luma_mean;
    double   color_corr;
    double   tex_mtx_sy;
    /* rp5 AVPlayer state metrics */
    int      seen_prepared;
    int      seen_playing;
    int      seen_completed;
    int32_t  final_state;
    double   play_elapsed_ms;
    double   max_bot15_zero_pct;
    double   min_std_y;
    uint32_t flat_or_green_frames;
    uint64_t vpu_irq_before;
    uint64_t vpu_irq_after;
    uint64_t vpu_irq_delta;
    /* rp7 seek/flush subcase metrics */
    int      seek_mode;
    uint32_t seek_round_count;
    struct dijun_rp_seek_round_metrics seek_rounds[DIJUN_RP_MAX_SEEK_ROUNDS];
    struct dijun_rp_seek_diag_audit seek_diag;
    double   min_psnr_db;
    double   avg_psnr_db;
    uint32_t psnr_samples;
    double   max_first_frame_ms;
    uint32_t pts_monotonic_violations;
    double   pts_max_err_ms;
    int32_t  desc_pic_width;
    int32_t  desc_pic_height;
    /* rp8 non-128 stride Mali OES + CPU NV12 metrics */
    int      stride_mode;
    int32_t  expected_bh_stride;
    int32_t  bad_align64_stride;
    uint32_t frames_analyzed;
    uint32_t gl_err_count;
    uint32_t diag_fatal_errors;
    int      ext_pool_observed;
    struct dijun_rp8_rgba_stride_metrics rp8_rgba;
    struct dijun_rp8_nv12_stride_metrics rp8_cpu;
    int      fd_delta;
    int      passed;
    char     fail_reason[192];
};

struct rp_case_result {
    char     case_id[64];
    char     codec[24];
    char     component_name[96];
    uint32_t width;
    uint32_t height;
    uint32_t bit_depth;

    uint32_t in_frames;
    uint32_t out_frames;
    uint32_t rendered_frames;
    uint32_t acquired_frames;
    uint32_t async_err_count;
    int32_t  last_async_err;
    uint32_t reconfig_cnt;

    double   wall_ms;
    double   steady_fps;
    double   max_bottom15_zero_pct;
    uint64_t bottom15_zero_pixels_max;
    uint32_t bottom15_frames_checked;
    double   min_psnr_clean;
    double   avg_psnr_db;
    uint32_t psnr_samples;
    double   min_std_y;

    /* rp1 specific */
    uint32_t max_held_fifo;
    uint32_t max_held_total;
    uint32_t corrupt_injected;
    uint32_t pts_monotonic_violations;
    double   pts_max_err_ms;
    struct dijun_rp_ext_buf_miss_stats diag_miss;

    /* rp2 / rp3 BufferHandle & OutputDescription metadata */
    int      bh_captured;
    int32_t  bh_width;
    int32_t  bh_height;
    int32_t  bh_stride;
    int32_t  bh_size;
    int32_t  bh_format;
    uint64_t bh_usage;
    uint64_t bh_modifier;
    uint32_t bh_reserve_fds;
    uint32_t bh_reserve_ints;
    int32_t  bh_reserve[6];
    uint32_t bh_reserve_captured;
    int32_t  desc_pic_width;
    int32_t  desc_pic_height;
    int32_t  desc_stride;
    int32_t  desc_slice_height;
    int32_t  desc_nb_format;
    int      hvcc_mode;
    uint8_t  hvcc_first_byte;
    uint32_t hvcc_record_bytes;

    /* rp4 / rp5 / rp7 multi-subcase storage */
    char     gles_renderer[128];
    char     gles_vendor[128];
    char     gles_version[128];
    uint32_t subcase_count;
    struct rp_subcase_result subcases[DIJUN_RP_MAX_SUBCASES];

    /* rp6 / rp7 seek & flush held-surface diagnostics */
    int      seek_mode;
    uint32_t seek_target_hold_fifo;
    uint32_t seek_round_count;
    struct dijun_rp_seek_round_metrics seek_rounds[DIJUN_RP_MAX_SEEK_ROUNDS];
    struct dijun_rp_seek_diag_audit seek_diag;

    /* rp8 non-128 stride Mali OES mode */
    int      stride_mode;

    /* FD & IRQ hygiene */
    int      fd_before;
    int      fd_after;
    int      fd_delta;
    uint64_t vpu_irq_before;
    uint64_t vpu_irq_after;
    uint64_t vpu_irq_delta;

    int      skipped;
    int      passed;
    char     fail_reason[256];
};

struct rp_suite_report {
    char     suite_version[64];
    char     streams_dir[256];
    int      strict_hw;
    int      fd_start;
    int      fd_end;
    int      fd_delta;
    int      warmup_fds;
    uint64_t vpu_irq_before;
    uint64_t vpu_irq_after;
    uint32_t vpu_irq_lines;

    uint32_t case_count;
    struct rp_case_result cases[DIJUN_RP_MAX_CASES];
    uint32_t passed_count;
    uint32_t failed_count;
    uint32_t skipped_count;
    int      overall_pass;
};

/* Shared helpers implemented in dijun_vpu_realplayer_test.c */
int  rp_case_matches(const struct dijun_rp_run_opts *opts, const char *case_id);
void rp_append_reason(char *buf, size_t cap, const char *msg);
void rp_capture_bh_fields(const OH_BufferHandle *bh, struct rp_case_result *r);
int  rp_extract_nwb_dmabuf_fd(const struct dijun_ohos_media_api *oh,
                              OHNativeWindowBuffer *nwb,
                              OH_NativeBuffer *nb);
void rp_print_case_summary(const struct rp_case_result *r);

/* Case runners */
void rp_run_case_1_imgo_paced(const struct dijun_rp_run_opts *opts,
                              const struct dijun_ohos_media_api *oh,
                              struct rp_case_result *r);
void rp_run_case_2_widescreen_536(const struct dijun_rp_run_opts *opts,
                                  const struct dijun_ohos_media_api *oh,
                                  struct rp_case_result *r);
void rp_run_case_3_aimax_10bit(const struct dijun_rp_run_opts *opts,
                               const struct dijun_ohos_media_api *oh,
                               int is_hvcc,
                               struct rp_case_result *r);
void rp_run_case_4_hw_gles_oes(const struct dijun_rp_run_opts *opts,
                               const struct dijun_ohos_media_api *oh,
                               struct rp_case_result *r);
void rp_run_case_5_avplayer_e2e(const struct dijun_rp_run_opts *opts,
                                const struct dijun_ohos_media_api *oh,
                                struct rp_case_result *r);
void rp_run_case_6_seek_flush_h264(const struct dijun_rp_run_opts *opts,
                                   const struct dijun_ohos_media_api *oh,
                                   struct rp_case_result *r);
void rp_run_case_7_seek_flush_hevc10_and_536(const struct dijun_rp_run_opts *opts,
                                             const struct dijun_ohos_media_api *oh,
                                             struct rp_case_result *r);
void rp_run_case_8_non128_stride_mali_oes(const struct dijun_rp_run_opts *opts,
                                          const struct dijun_ohos_media_api *oh,
                                          struct rp_case_result *r);
void rp_run_case_9_ultrawide_lolm(const struct dijun_rp_run_opts *opts,
                                  const struct dijun_ohos_media_api *oh,
                                  struct rp_case_result *r);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_REALPLAYER_INTERNAL_H */
