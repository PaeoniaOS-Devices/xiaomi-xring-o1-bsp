/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_HFR_SLMT_PIPELINE_H
#define DIJUN_CAM_HFR_SLMT_PIPELINE_H

/* ============================================================================
 * Wave C1 Decision 2B: True HFR Slow-Motion (ConstrainedHighSpeed 4-Req Batch)
 * + Decoupled Dual-Thread Preview/Record Dispatcher + AI 4x SLMT Interpolator
 *
 * Pure `-nostdlib++` C++17 (zero STL, zero abort/assert, fd_delta == 0, TSan clean):
 *   1. Physical Sensor Capability Gate (binary-verified RCamControlSettings.txt):
 *      - Rear Wide (OVX9100, sid=0/4) & 5x Tele (IMX858, sid=3): 4K@120, 1080p@120/240, 720p@240
 *      - Rear UW (S5KJN1, sid=2): 1080p@120, 720p@240 (STRICTLY FORBIDS 4K@120 & 1080p@240)
 *      - Front (OV32B, sid=1/5): 4K@60, 1080p@120, 720p@120 (FORBIDS 240fps / 4K@120 / SLMT)
 *      - Physical 960fps DOES NOT EXIST: native_fps > 240 is strictly rejected;
 *        960fps is ONLY produced via 240fps + SLMT AI 4x with explicit ai_interpolated=true.
 *   2. AOSP ConstrainedHighSpeed 4-request batching (`DijunHfrBatchSpec`) for single-tx
 *      HAL submission (`DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED = 0x0001`).
 *   3. Decoupled Dual-Thread Frame Dispatcher (`DijunDualThreadFrameDispatcher`):
 *      - Recording zero-copy high-speed thread (DMA-BUF + release fence, unbounded by preview)
 *      - Preview throttled async thread (~30fps latest-frame mailbox, drops stale fds cleanly)
 *   4. AI 4x SLMT Interpolator (`DijunSlmt4xInterpolator`):
 *      - Validates stock `xmi_slmt_4x_{1080p,720p}.dlc` NNiM headers (`input_y`/`input_uv` ->
 *        `out_y_relu`/`out_uv_relu`, exact payload size match)
 *      - Supports pluggable NPU/mock backend + deterministic CPU temporal fallback
 *      - Mandatory honest metadata: `ai_interpolated=true` + `"AI 插帧"` label on every frame.
 * ============================================================================ */

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_HFR_MAX_BATCH_SIZE            4u
#define DIJUN_HFR_PREVIEW_THROTTLE_NS       33333333ULL /* ~30fps preview cadence */
#define DIJUN_HFR_RECORD_RING_CAP           32u
#define DIJUN_SLMT_INTERP_FACTOR            4u
#define DIJUN_SLMT_MAX_DLC_BYTES            (64u * 1024u * 1024u)
#define DIJUN_SLMT_DEFAULT_1080P_DLC        "/odm/etc/camera/xmi_slmt_4x_1080p.dlc"
#define DIJUN_SLMT_DEFAULT_720P_DLC         "/odm/etc/camera/xmi_slmt_4x_720p.dlc"
#define DIJUN_SLMT_AI_LABEL_ZH              "AI \xe6\x8f\x92\xe5\xb8\xa7" /* "AI 插帧" UTF-8 */

enum dijun_slmt_backend_kind : uint32_t {
    DIJUN_SLMT_BACKEND_NONE        = 0u,
    DIJUN_SLMT_BACKEND_XNN_NPU     = 1u,
    DIJUN_SLMT_BACKEND_MOCK        = 2u,
    DIJUN_SLMT_BACKEND_CPU_FALLBACK = 3u,
};

struct dijun_hfr_capability_plan {
    bool     supported;
    int32_t  reject_errno;
    uint32_t sensor_id;
    uint32_t width;
    uint32_t height;
    uint32_t hal_op_mode;         /* 0x0001 ConstrainedHighSpeed or 0x8004 VideoStd */
    uint32_t native_sensor_fps;   /* Physical readout FPS (<= 240; NEVER > 240) */
    uint32_t output_fps;          /* 120, 240, or 960 (ONLY when ai_interpolated==true) */
    uint32_t batch_size;          /* 1..4 AOSP ConstrainedHighSpeed batch size */
    uint32_t preview_div;         /* 4 for 120fps (30fps preview), 8 for 240fps (30fps preview) */
    bool     ai_interpolated;     /* Mandatory true for 960fps SLMT 4x */
    uint32_t interp_factor;       /* 1 (native) or 4 (AI 4x SLMT) */
    char     dlc_model_name[48];  /* xmi_slmt_4x_1080p.dlc / xmi_slmt_4x_720p.dlc / "" */
    char     interp_label[48];    /* "AI 插帧" when ai_interpolated, else "NATIVE" */
};

struct dijun_hfr_batch_entry {
    uint32_t frame_number;
    bool     include_preview;
    bool     include_video;
};

struct dijun_hfr_batch_plan {
    uint32_t count; /* 1..DIJUN_HFR_MAX_BATCH_SIZE */
    uint32_t batch_index;
    int32_t  fps_min;
    int32_t  fps_max;
    struct dijun_hfr_batch_entry reqs[DIJUN_HFR_MAX_BATCH_SIZE];
};

struct dijun_slmt_dlc_info {
    bool     valid;
    uint32_t version_major;
    uint32_t version_minor;
    uint32_t input_count;
    uint32_t output_count;
    uint64_t header_bytes;
    uint64_t payload_bytes;
    uint64_t file_size_bytes;
    char     input_names[4][32];
    char     output_names[4][32];
};

struct dijun_slmt_frame_meta {
    uint32_t source_pair_index;
    uint32_t sub_index;            /* 0=anchor, 1..3=synthesized intermediate */
    bool     ai_interpolated;      /* ALWAYS true for SLMT 4x output stream */
    bool     is_synthesized_frame; /* false for anchor(0), true for sub_index 1..3 */
    uint32_t native_sensor_fps;    /* 240 */
    uint32_t output_fps;           /* 960 */
    uint32_t interp_factor;        /* 4 */
    uint32_t backend_used;         /* enum dijun_slmt_backend_kind */
    int64_t  timestamp_ns;
    char     label[48];            /* Explicit "AI 插帧" annotation */
};

/* Binary-verified stock OS4.0.5.0 `/vendor/lib64/libxnn.so` pure C API ABI
 * (`vendor/xring/ai/mnne/xnn/c_api/XnnPredictor.cc`, disassembled @ 0x13c228..0x13f998):
 *   - XNNPredictor_create(void **out, const struct dijun_xnn_c_config *cfg) -> int32_t (0=ok)
 *   - XNNPredictor_getInput(void *pred, uint32_t idx) -> void* (XNNTensor*)
 *   - XNNPredictor_getOutput(void *pred, uint32_t idx) -> void* (XNNTensor*)
 *   - XNNPredictor_run(void *pred) -> int32_t (0=ok)
 *   - XNNPredictor_free(void *pred) -> int32_t (0=ok)
 *   - XNNTensor_mutableDataWithSize(void *tensor, size_t size) -> void*
 *   - XNNTensor_getAddr(void *tensor) -> void*
 */
struct dijun_xnn_c_config {
    int32_t     power_mode;          /* +0x00: 2 = high perf */
    int32_t     target_type;         /* +0x04: 5 = NPU, 6 = GPU */
    int32_t     threads;             /* +0x08: 1..3 */
    int32_t     precision;           /* +0x0c: 1 = FP16/INT8 (NPU accepts (prec|4)==5) */
    char        model_file[256];     /* +0x10..+0x10f: NUL-terminated DLC file path */
    const char *model_buffer;        /* +0x110: optional in-memory DLC buffer */
    uint32_t    model_buffer_size;   /* +0x118 */
    int32_t     log_level;           /* +0x11c */
    int32_t     extra_mode;          /* +0x120 */
    uint8_t     flag;                /* +0x124 */
    uint8_t     pad0[3];             /* +0x125..+0x127 */
    int32_t     reserved;            /* +0x128 */
    uint32_t    pad1;                /* +0x12c */
    const char *dmabuf_name;         /* +0x130: nullable (default "XNN_MODEL") */
};

#if defined(__cplusplus)
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, power_mode) == 0x00u, "xnn_cfg power_mode");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, target_type) == 0x04u, "xnn_cfg target_type");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, threads) == 0x08u, "xnn_cfg threads");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, precision) == 0x0cu, "xnn_cfg precision");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, model_file) == 0x10u, "xnn_cfg model_file");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, model_buffer) == 0x110u, "xnn_cfg model_buffer");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, model_buffer_size) == 0x118u, "xnn_cfg model_buffer_size");
static_assert(__builtin_offsetof(struct dijun_xnn_c_config, dmabuf_name) == 0x130u, "xnn_cfg dmabuf_name");
#endif

struct dijun_xnn_runtime_ops {
    int32_t (*create)(void **out_predictor, const struct dijun_xnn_c_config *cfg);
    void   *(*get_input)(void *predictor, uint32_t index);
    void   *(*get_output)(void *predictor, uint32_t index);
    int32_t (*run)(void *predictor);
    int32_t (*free_predictor)(void *predictor);
    void   *(*tensor_mutable_data_with_size)(void *tensor, size_t size);
    void   *(*tensor_get_addr)(void *tensor);
};

struct dijun_slmt_mock_ops {
    int (*infer_mid_frame)(
        const uint8_t *prev_nv12,
        const uint8_t *curr_nv12,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        float alpha, /* 0.25f, 0.50f, 0.75f */
        uint8_t *out_nv12,
        size_t out_bytes,
        void *ctx);
    void *ctx;
};

struct dijun_dual_frame_packet {
    uint32_t frame_number;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t byte_size;
    int32_t  pixel_format;
    int64_t  timestamp_ns;
    int      dmabuf_fd;        /* Owned by dispatcher inside callback; do NOT close in callback */
    int      release_fence_fd; /* Waited and closed by dispatcher before callback */
    bool     ai_interpolated;
    uint32_t native_sensor_fps;
    uint32_t effective_output_fps;
};

struct dijun_dual_dispatcher_cfg {
    uint64_t preview_min_interval_ns; /* Default 33,333,333 ns (~30fps) */
    uint32_t fence_wait_timeout_ms;   /* Default 100 ms */
    bool     enable_preview_thread;   /* Default true */
    bool     enable_video_thread;     /* Default true */
    void (*on_video_frame)(const struct dijun_dual_frame_packet *pkt, void *ctx);
    void  *on_video_ctx;
    void (*on_preview_frame)(const struct dijun_dual_frame_packet *pkt, void *ctx);
    void  *on_preview_ctx;
};

struct dijun_dual_dispatcher_stats {
    bool     running;
    uint32_t video_enqueued;
    uint32_t video_delivered;
    uint32_t video_dropped_full;
    uint32_t video_fence_timeouts;
    uint32_t preview_enqueued;
    uint32_t preview_delivered;
    uint32_t preview_throttled;
    uint32_t preview_overwritten;
    uint32_t fds_duped;
    uint32_t fds_closed;
};

/* Pure C-linkage capability, batch planner, and NNiM DLC verification helpers */
int  dijun_hfr_query_capability(
    uint32_t sensor_id,
    uint32_t width,
    uint32_t height,
    uint32_t target_fps,
    bool enable_slmt_4x,
    struct dijun_hfr_capability_plan *out_plan);

int  dijun_hfr_plan_batch(
    uint32_t base_frame_number,
    uint32_t batch_index,
    const struct dijun_hfr_capability_plan *cap,
    struct dijun_hfr_batch_plan *out_batch);

int  dijun_slmt_validate_dlc_file(
    const char *dlc_path,
    struct dijun_slmt_dlc_info *out_info);

void dijun_dual_dispatcher_cfg_init(struct dijun_dual_dispatcher_cfg *cfg);

#ifdef __cplusplus
} /* extern "C" */

class DijunDualThreadFrameDispatcher {
public:
    DijunDualThreadFrameDispatcher();
    ~DijunDualThreadFrameDispatcher();

    DijunDualThreadFrameDispatcher(const DijunDualThreadFrameDispatcher &) = delete;
    DijunDualThreadFrameDispatcher &operator=(const DijunDualThreadFrameDispatcher &) = delete;

    int  Start(const struct dijun_dual_dispatcher_cfg *cfg);
    void Stop();

    /* Enqueues zero-copy DMA-BUF + release fence into high-speed record ring AND
     * throttled preview mailbox. Independently dups FDs so caller keeps ownership of inputs. */
    int  SubmitFrame(
        const struct dijun_dual_frame_packet *pkt,
        bool deliver_to_video,
        bool deliver_to_preview);

    void GetStats(struct dijun_dual_dispatcher_stats *out) const;

private:
    static void *VideoThreadEntry(void *arg);
    static void *PreviewThreadEntry(void *arg);
    void RunVideoLoop();
    void RunPreviewLoop();
    void ClosePacketFdsLocked(struct dijun_dual_frame_packet &pkt);
    static int WaitAndCloseFence(int *fence_fd, uint32_t timeout_ms, bool *out_timed_out);

    mutable pthread_mutex_t mu_;
    pthread_cond_t          vid_cv_;
    pthread_cond_t          prev_cv_;
    pthread_t               vid_thread_;
    pthread_t               prev_thread_;
    bool                    vid_started_;
    bool                    prev_started_;
    bool                    stopping_;

    struct dijun_dual_dispatcher_cfg   cfg_;
    struct dijun_dual_dispatcher_stats stats_;

    /* Bounded FIFO ring for high-speed zero-copy recording thread */
    struct dijun_dual_frame_packet vid_ring_[DIJUN_HFR_RECORD_RING_CAP];
    size_t                         vid_head_;
    size_t                         vid_count_;

    /* Single latest-frame overwrite mailbox for ~30fps throttled preview thread */
    struct dijun_dual_frame_packet prev_slot_;
    bool                           prev_slot_valid_;
    uint64_t                       last_preview_deliver_ns_;
};

class DijunSlmt4xInterpolator {
public:
    DijunSlmt4xInterpolator();
    ~DijunSlmt4xInterpolator();

    DijunSlmt4xInterpolator(const DijunSlmt4xInterpolator &) = delete;
    DijunSlmt4xInterpolator &operator=(const DijunSlmt4xInterpolator &) = delete;

    /* Initialize for 1080p or 720p @ 240fps -> 960fps AI 4x interpolation.
     * Validates DLC NNiM header if dlc_path is present; gracefully falls back to CPU
     * temporal interpolation when libxnn.so NPU runtime or DLC is unavailable. */
    int  Init(
        uint32_t width,
        uint32_t height,
        uint32_t native_fps,
        const char *dlc_path = nullptr,
        const struct dijun_slmt_mock_ops *mock_ops = nullptr);
    /* Initialize with an explicit libxnn.so pure C API function table (used for deterministic
     * host verification of the exact XNNPredictor_create/getInput/run/getOutput/free chain). */
    int  InitWithXnnOps(
        uint32_t width,
        uint32_t height,
        uint32_t native_fps,
        const char *dlc_path,
        const struct dijun_xnn_runtime_ops *xnn_ops);
    void Shutdown();

    /* Process consecutive frame pair [prev_nv12, curr_nv12] -> emits 4 frames via callback:
     *   sub_index=0: anchor prev_nv12 (ai_interpolated=true stream flag, is_synthesized=false)
     *   sub_index=1..3: AI/fallback synthesized frames at t=0.25, 0.50, 0.75 (is_synthesized=true)
     * Every emitted metadata carries ai_interpolated=true & label="AI 插帧". */
    int  InterpolatePair(
        const uint8_t *prev_nv12,
        const uint8_t *curr_nv12,
        uint32_t stride,
        size_t frame_bytes,
        int64_t prev_ts_ns,
        int64_t curr_ts_ns,
        void (*on_out_frame)(const uint8_t *nv12, size_t bytes, const struct dijun_slmt_frame_meta *meta, void *ctx),
        void *ctx);

    uint32_t backend_kind() const noexcept { return backend_kind_; }
    bool     dlc_verified() const noexcept { return dlc_info_.valid; }
    const struct dijun_slmt_dlc_info &dlc_info() const noexcept { return dlc_info_; }
    uint32_t pairs_processed() const noexcept { return pairs_processed_; }
    uint32_t frames_synthesized() const noexcept { return frames_synthesized_; }
    uint32_t xnn_runs_ok() const noexcept { return xnn_runs_ok_; }
    uint32_t fallback_count() const noexcept { return fallback_count_; }

private:
    int  InitInternal(
        uint32_t width,
        uint32_t height,
        uint32_t native_fps,
        const char *dlc_path,
        const struct dijun_slmt_mock_ops *mock_ops,
        const struct dijun_xnn_runtime_ops *injected_xnn_ops);
    bool RunXnnPair(
        const uint8_t *prev_nv12,
        const uint8_t *curr_nv12,
        uint32_t stride,
        uint8_t *out_y_3frames,
        uint8_t *out_uv_3frames) noexcept;
    static void CpuBlendNv12(
        const uint8_t *a,
        const uint8_t *b,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        uint32_t num_w_b, /* 1, 2, 3 out of 4 */
        uint8_t *dst) noexcept;

    bool                      initialized_;
    uint32_t                  width_;
    uint32_t                  height_;
    uint32_t                  native_fps_;
    uint32_t                  backend_kind_;
    struct dijun_slmt_dlc_info dlc_info_;
    struct dijun_slmt_mock_ops mock_ops_;
    struct dijun_xnn_runtime_ops xnn_ops_;
    void                     *xnn_dl_handle_;
    void                     *xnn_predictor_;
    uint8_t                  *scratch_buf_;
    size_t                    scratch_cap_;
    uint8_t                  *xnn_out_buf_;
    size_t                    xnn_out_cap_;
    uint32_t                  pairs_processed_;
    uint32_t                  frames_synthesized_;
    uint32_t                  xnn_runs_ok_;
    uint32_t                  fallback_count_;
};

#endif /* __cplusplus */

#endif /* DIJUN_CAM_HFR_SLMT_PIPELINE_H */
