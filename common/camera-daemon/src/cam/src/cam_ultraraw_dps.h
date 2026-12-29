/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_ULTRARAW_DPS_H
#define DIJUN_CAM_ULTRARAW_DPS_H

/* ============================================================================
 * Wave C1 Pillar 4: 14-bit UltraRAW + Two-Stage DPS (IPostProcService /
 * IBGService) Session Manager + <120ms Arbiter Handover Coordinator
 *
 * Pure `-nostdlib++` C++17 (zero STL, zero exceptions/RTTI, zero abort/exit).
 * Safe across Android Bionic (`xring_cam_host`), OHOS musl, and Host
 * Normal / ASan+UBSan+LSan / TSan.
 *
 * Binary-Verified OS4.0.5.0 Contracts:
 *   - `vendor.xiaomi.hardware.postprocservice-V1-ndk.so`:
 *       Descriptor : "vendor.xiaomi.hardware.postprocservice.IPostProcService"
 *       Hash       : "1099e5955deeaf6e5cfdb7ca38b64d16fef7cbcc" (v1)
 *       tx=1       : configureSurface(SurfaceInfo{int32[3]}, NativeWindow) -> int32
 *       tx=2       : close() -> int32
 *   - `vendor.xiaomi.hardware.aidlbgservice-V1-ndk.so`:
 *       Descriptor : "vendor.xiaomi.hardware.aidlbgservice.IBGService"
 *       Hash       : "47adb550fc6511f9d2e7e89d485edf4b45f48fae" (v1)
 *       tx=1 setCapabilities, tx=2 setEventCallback, tx=3 setTimestamps,
 *       tx=4 setRequstCompleted, tx=8 setRequstCompletedImageName
 *       IEventCallback tx=1..5: notifyCallback, notifySnapshotAvailability,
 *       notifyCallbackInfo, onCaptureCompleted, onCaptureFailed.
 *   - `RCamControlSettings.txt` & `mivivendorstreamconfig.json`:
 *       SupportedBPP=0x0E (14-bit), isUltraRawSupported=0 (soft-lock),
 *       isHdRawSupported=1, UltraRawFeatureMask=0x1367,
 *       OpModes 0x900B (AlgoUltraRaw) / 0x900C (AlgoManualHdUltraRaw).
 * ============================================================================ */

#include "jpeg_encoder.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DIJUN_POSTPROC_DESCRIPTOR          "vendor.xiaomi.hardware.postprocservice.IPostProcService"
#define DIJUN_POSTPROC_SVC_NAME            "vendor.xiaomi.hardware.postprocservice.IPostProcService/default"
#define DIJUN_POSTPROC_HASH                "1099e5955deeaf6e5cfdb7ca38b64d16fef7cbcc"
#define DIJUN_POSTPROC_V1_VERSION          1
#define DIJUN_POSTPROC_TX_CONFIGURE_SURF   1u
#define DIJUN_POSTPROC_TX_CLOSE            2u

#define DIJUN_BGS_TX_SET_CAPABILITIES      1u
#define DIJUN_BGS_TX_SET_EVENT_CB          2u
#define DIJUN_BGS_TX_SET_TIMESTAMPS        3u
#define DIJUN_BGS_TX_SET_REQ_COMPLETED     4u
#define DIJUN_BGS_TX_SET_GALLERY_CB        5u
#define DIJUN_BGS_TX_GET_GALLERY_AVAIL     6u
#define DIJUN_BGS_TX_GET_STORAGE_STATUS    7u
#define DIJUN_BGS_TX_SET_REQ_IMG_NAME      8u

#define DIJUN_ULTRARAW_BIT_DEPTH           14u
#define DIJUN_ULTRARAW_WHITE_LEVEL         16383u
#define DIJUN_ULTRARAW_DEFAULT_BLACK       1024u
#define DIJUN_ULTRARAW_FEATURE_MASK_OS4    0x1367u

#define DIJUN_DPS_MAX_PENDING_JOBS         16u
#define DIJUN_DPS_DEFAULT_TIMEOUT_MS       10000u
#define DIJUN_DPS_MAX_IMAGE_NAME_LEN       96u

#define DIJUN_ARBITER_HANDOVER_BUDGET_MS   120u

enum dijun_ultraraw_capture_mode : uint32_t {
    DIJUN_ULTRARAW_MODE_OFF         = 0u,
    DIJUN_ULTRARAW_MODE_14BIT_12MP  = 1u, /* 0x900B AlgoUltraRaw (binned 4096x3072) */
    DIJUN_ULTRARAW_MODE_14BIT_50MP  = 2u, /* 0x900C AlgoManualHdUltraRaw (8192x6144) */
};

enum dijun_dps_job_state : uint32_t {
    DIJUN_DPS_JOB_FREE              = 0u,
    DIJUN_DPS_JOB_STAGE1_QUICKVIEW  = 1u, /* Fast preview / shutter delivered, waiting MIVI BG */
    DIJUN_DPS_JOB_STAGE2_PROCESSING = 2u, /* PostProcService / BGService active */
    DIJUN_DPS_JOB_COMPLETED         = 3u, /* High-quality stage-2 output finalized */
    DIJUN_DPS_JOB_FAILED            = 4u, /* HAL/PostProc error */
    DIJUN_DPS_JOB_TIMED_OUT         = 5u, /* Reaped after timeout_ms */
    DIJUN_DPS_JOB_CANCELED          = 6u, /* Canceled on session close or <120ms handover */
};

struct dijun_ultraraw_capability {
    bool     supported;
    bool     stock_softlock_bypassed;
    bool     hd_50mp_supported;
    uint8_t  bit_depth;
    uint32_t max_width;
    uint32_t max_height;
    uint32_t hal_op_mode;       /* 0x900B or 0x900C */
    uint32_t feature_mask;      /* 0x1367 */
    uint32_t white_level;       /* 16383 */
    char     reject_reason[64];
};

struct dijun_dng_validation_result {
    bool     valid;
    uint32_t width;
    uint32_t height;
    uint16_t bits_per_sample;
    uint16_t compression;
    uint16_t photometric;
    uint32_t strip_offset;
    uint32_t strip_byte_count;
    uint32_t white_level;
    uint32_t black_level[4];
    uint8_t  dng_version[4];
    uint8_t  cfa_pattern[4];
    bool     has_cfa_dim;
    bool     has_cfa_pattern;
    bool     has_dng_version;
    bool     has_white_level;
    bool     has_black_level;
    char     error_reason[64];
};

struct dijun_ultraraw_sample_stats {
    bool     valid;
    uint32_t pixel_count;
    uint16_t min_val;
    uint16_t max_val;
    uint32_t overflow_count; /* pixels > 16383 */
    uint32_t nonzero_count;
};

struct dijun_dps_event {
    uint32_t tx_code;        /* IEventCallback tx=1..5 */
    uint32_t frame_number;
    int32_t  client_id;
    int32_t  availability;
    int32_t  status_code;
    int64_t  timestamp_ns;
    char     image_name[DIJUN_DPS_MAX_IMAGE_NAME_LEN];
    char     extra_info[96];
};

struct dijun_dps_job_snapshot {
    uint64_t job_id;
    uint32_t frame_number;
    uint32_t sensor_id;
    uint32_t state;          /* enum dijun_dps_job_state */
    int32_t  last_error;
    uint64_t submit_ms;
    uint64_t update_ms;
    uint64_t deadline_ms;
    bool     has_stage1_quickview;
    bool     has_stage2_output;
    size_t   stage2_bytes;
    char     image_name[DIJUN_DPS_MAX_IMAGE_NAME_LEN];
};

struct dijun_dps_stats {
    uint32_t max_pending_limit;
    uint32_t current_pending;
    uint32_t peak_pending;
    uint32_t jobs_submitted;
    uint32_t jobs_rejected_queue_full;
    uint32_t stage1_quickviews;
    uint32_t jobs_completed;
    uint32_t jobs_failed;
    uint32_t jobs_timed_out;
    uint32_t jobs_canceled;
    uint32_t bg_events_received;
    int32_t  last_snapshot_availability;
    uint32_t fds_owned_acquired;
    uint32_t fds_owned_closed;
    uint64_t last_stage2_latency_ms;
    uint64_t max_stage2_latency_ms;
};

typedef void (*dijun_dps_completion_fn)(
    const struct dijun_dps_job_snapshot *snap,
    void *ctx);

/* ---- Pillar 4A: 14-bit UltraRAW Capability, Sample & DNG 1.4 Verification ---- */
int dijun_ultraraw_query_capability(
    uint32_t ohos_sensor_id,
    uint32_t capture_mode,
    bool vendor_tag_ultraraw_present,
    bool stock_ultraraw_softlocked,
    struct dijun_ultraraw_capability *out_cap);

int dijun_ultraraw_validate_raw16_samples(
    const uint8_t *raw16_bytes,
    size_t buf_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride_bytes,
    struct dijun_ultraraw_sample_stats *out_stats);

/* Strict byte-level TIFF/EP DNG 1.4 container validator (`II* 0x002A`, IFD0 tags,
 * StripOffsets/StripByteCounts bounds, 14-bit WhiteLevel=16383, CFA pattern). */
int dijun_dng_validate_container(
    const uint8_t *dng_bytes,
    size_t dng_len,
    uint32_t expected_w,
    uint32_t expected_h,
    uint32_t expected_white_level,
    struct dijun_dng_validation_result *out_res);

/* Encode validated 14-bit RAW16 buffer into DNG 1.4 and immediately self-verify container bytes. */
int dijun_ultraraw_encode_and_verify_dng(
    uint32_t ohos_sensor_id,
    const uint8_t *raw16_bytes,
    size_t raw16_buf_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride_bytes,
    const struct dijun_dng_meta_info *dng_meta,
    uint8_t *out_dng_buf,
    size_t out_dng_cap,
    size_t *out_dng_len,
    struct dijun_dng_validation_result *out_verify);

/* ---- Pillar 4B: Two-Stage DPS (IPostProcService / IBGService) Session Manager ---- */
class DijunDpsSessionManager {
public:
    DijunDpsSessionManager();
    ~DijunDpsSessionManager();

    DijunDpsSessionManager(const DijunDpsSessionManager &) = delete;
    DijunDpsSessionManager &operator=(const DijunDpsSessionManager &) = delete;

    void Configure(uint32_t max_pending, uint32_t default_timeout_ms);
    void SetCompletionCallback(dijun_dps_completion_fn fn, void *ctx);
    void Reset();

    /* Submit a new Stage-1 quickview job. Optionally transfers ownership of an output
     * DMA-BUF fd and/or fence fd (`>=0`), which are deterministically closed on finish/cancel/timeout.
     * Returns 0 on success, -EBUSY if pending queue is at max_pending, -EINVAL on bad args. */
    int SubmitStage1Job(
        uint32_t frame_number,
        uint32_t sensor_id,
        const char *image_name,
        int owned_dmabuf_fd,
        int owned_fence_fd,
        uint64_t now_ms,
        uint32_t timeout_ms_override,
        uint64_t *out_job_id);

    /* Mark Stage-1 quickview ready and transition job into Stage-2 MIVI background processing. */
    int MarkStage1QuickviewDelivered(uint64_t job_id, uint64_t now_ms);

    /* Ingest decoded IBGService::IEventCallback (tx=1..5) event. Fires completion callback
     * strictly OUTSIDE internal mutex to prevent lock inversion with Binder/Daemon locks. */
    int HandleBgEvent(const struct dijun_dps_event *ev, uint64_t now_ms);

    /* Reap all pending jobs whose deadline_ms <= now_ms (closes owned FDs, fires callbacks
     * strictly outside mutex). Returns count of reaped jobs. */
    uint32_t ReapExpiredJobs(uint64_t now_ms);

    /* Immediately cancel all pending Stage-1/Stage-2 jobs (used during <120ms Route-B
     * handover or session teardown). Guarantees zero leaked FDs and zero deadlock. */
    uint32_t CancelAllPending(int32_t cancel_reason, uint64_t now_ms);

    bool GetJobSnapshot(uint64_t job_id, struct dijun_dps_job_snapshot *out_snap) const;
    void GetStats(struct dijun_dps_stats *out_stats) const;

private:
    struct JobSlot {
        bool     occupied;
        uint64_t job_id;
        uint32_t frame_number;
        uint32_t sensor_id;
        uint32_t state;
        int32_t  last_error;
        uint64_t submit_ms;
        uint64_t update_ms;
        uint64_t deadline_ms;
        bool     has_stage1_quickview;
        bool     has_stage2_output;
        size_t   stage2_bytes;
        int      owned_dmabuf_fd;
        int      owned_fence_fd;
        char     image_name[DIJUN_DPS_MAX_IMAGE_NAME_LEN];
    };

    void CloseSlotFdsLocked(JobSlot &slot);
    void FillSnapshotLocked(const JobSlot &slot, struct dijun_dps_job_snapshot *out) const;
    int  FindSlotByImageOrFrameLocked(const char *image_name, uint32_t frame_number) const;

    mutable pthread_mutex_t mu_;
    uint32_t max_pending_;
    uint32_t default_timeout_ms_;
    uint64_t next_job_id_;
    dijun_dps_completion_fn cb_fn_;
    void *cb_ctx_;
    JobSlot jobs_[DIJUN_DPS_MAX_PENDING_JOBS];
    struct dijun_dps_stats stats_;
};

/* ---- Pillar 4C: <120ms Arbiter Handover Budget Coordinator ---- */
struct dijun_handover_budget_stats {
    uint32_t budget_ms;
    uint32_t total_handovers;
    uint32_t budget_ok_count;
    uint32_t budget_exceeded_count;
    uint32_t dps_jobs_canceled_total;
    uint64_t last_handover_us;
    uint64_t max_handover_us;
};

class DijunArbiterHandoverCoordinator {
public:
    DijunArbiterHandoverCoordinator();
    ~DijunArbiterHandoverCoordinator();

    DijunArbiterHandoverCoordinator(const DijunArbiterHandoverCoordinator &) = delete;
    DijunArbiterHandoverCoordinator &operator=(const DijunArbiterHandoverCoordinator &) = delete;

    void SetBudgetMs(uint32_t budget_ms);
    void AttachDpsManager(DijunDpsSessionManager *dps_mgr);

    /* Execute a bounded <120ms PAUSE_EXCLUSIVE handover: cancels pending DPS jobs, invokes
     * backend yield callback outside coordinator lock, and records real elapsed timing. */
    int ExecutePauseExclusive(
        int (*yield_fn)(uint32_t budget_ms, uint64_t *out_elapsed_us, void *ctx),
        void *yield_ctx,
        uint64_t *out_total_us);

    void GetStats(struct dijun_handover_budget_stats *out) const;

private:
    mutable pthread_mutex_t mu_;
    uint32_t budget_ms_;
    DijunDpsSessionManager *dps_mgr_;
    struct dijun_handover_budget_stats stats_;
};

#endif /* DIJUN_CAM_ULTRARAW_DPS_H */
