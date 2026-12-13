/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CAM_CLIENT_SESSION_H
#define CAM_CLIENT_SESSION_H

#include "cam_wire_protocol.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

typedef void (*DijunCamPreemptCallback)(uint64_t victim_session_id, uint32_t new_owner_route, void *user_ctx);
typedef void (*DijunCamAvailableCallback)(void *user_ctx);

class DijunCamClientSession {
public:
    DijunCamClientSession();
    ~DijunCamClientSession();

    int Connect(const char *socket_path = nullptr);
    void Disconnect();

    void SetPreemptCallback(DijunCamPreemptCallback cb, void *user_ctx);
    void SetAvailableCallback(DijunCamAvailableCallback cb, void *user_ctx);

    int AcquireSession(
        uint32_t route,
        const char *camera_id,
        uint32_t sensor_id,
        struct dijun_cam_acquire_resp *resp_out,
        uint32_t explicit_priority = 0u);

    int ConfigureStreams(
        uint32_t preview_w,
        uint32_t preview_h,
        uint32_t capture_w,
        uint32_t capture_h,
        bool dps_enabled,
        uint32_t preview_format = DIJUN_CAM_WIRE_FMT_NV12);

    int StopStream(uint32_t reason = 0);

    /* Zero-copy SCM_RIGHTS roundtrip: sends (dmabuf_fd, acq_fence_fd), receives
       (out_dmabuf_fd, out_rel_fence_fd) + ISP frame metadata. Caller owns returned fds. */
    int QueueFrameZeroCopy(
        uint32_t frame_number,
        uint32_t width,
        uint32_t height,
        uint32_t byte_size,
        int dmabuf_fd,
        int acq_fence_fd,
        int *out_dmabuf_fd,
        int *out_rel_fence_fd,
        struct dijun_cam_frame_meta *meta_out,
        uint32_t explicit_stride = 0u);

    int SetColorCube(int cube_fd, uint32_t byte_size, bool enable);
    int SyncHald8ColorConfig(uint8_t global_enabled, uint8_t default_style, bool persist_shared = true);
    int SyncHostHald8ColorConfIfChanged(const char *host_conf_path = nullptr);
    int BorrowSharedFrame(
        uint32_t sensor_id,
        uint32_t width,
        uint32_t height,
        uint32_t row_stride,
        int *out_dmabuf_fd,
        struct dijun_cam_borrow_resp *resp_out);
    int GetArbiterDiag(struct dijun_cam_arbiter_diag_resp *diag_out);

    /* Stage-1 Deferred Photo Capture: sends QuickView DMA-BUF fd + acq_fence_fd,
       receives imageId + populated QuickView fd + rel_fence_fd */
    int CaptureStage1QuickView(
        uint32_t capture_seq,
        uint32_t qv_width,
        uint32_t qv_height,
        uint32_t qv_byte_size,
        uint32_t full_width,
        uint32_t full_height,
        int qv_dmabuf_fd,
        int acq_fence_fd,
        int *out_qv_dmabuf_fd,
        int *out_rel_fence_fd,
        struct dijun_cam_quickview_resp *resp_out);

    /* Stage-2 DPS ProcessImage(imageId) -> OnProcessDoneExt receiving HQ full-res DMA-BUF fd */
    int ProcessImageStage2(
        const char *image_id,
        int *out_hq_dmabuf_fd,
        int *out_rel_fence_fd,
        struct dijun_cam_dps_done_msg *done_out);

    /* M5 Multi-Camera Enumeration, Ability, 3A/Crop Settings & JPEG Still Capture */
    int EnumCameras(struct dijun_cam_enum_resp *resp_out);
    int GetCameraAbility(
        uint32_t sensor_id,
        const char *camera_id,
        struct dijun_cam_sensor_desc *desc_out);
    int UpdateSettings(const struct dijun_cam_settings &settings);
    int CaptureStill(
        uint32_t capture_seq,
        uint32_t width,
        uint32_t height,
        uint32_t jpeg_quality,
        bool dump_to_disk,
        const char *out_path,
        int *out_jpeg_fd,
        struct dijun_cam_still_resp *resp_out,
        uint32_t still_flags = 0u);

    int ReleaseSession(uint32_t reason = 0);
    int ReleaseSessionIfMatches(uint64_t expected_sid, uint32_t reason = 0);

    /* Poll for asynchronous server events (e.g. ON_CAMERA_PREEMPTED when idle) */
    int PumpAsyncEvents(int timeout_ms);

    uint64_t session_id() const { return __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE); }
    bool is_connected() const { return __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) >= 0; }
    bool was_preempted() const { return __atomic_load_n(&preempted_flag_, __ATOMIC_ACQUIRE) != 0; }
    void SetAbortFrameWait(bool abort, bool drop_socket = false);

private:
    int ConnectLocked(const char *socket_path);

    int WaitMatchingReply(
        uint16_t expected_op1,
        uint16_t expected_op2,
        struct dijun_sc_hdr40 *hdr_out,
        void *payload_out,
        size_t payload_cap,
        int *fds_out,
        int timeout_ms,
        uint32_t expected_seq = 0u);

    void HandlePreemptEventLocked(const struct dijun_cam_preempt_evt &evt);

    int sock_fd_;
    int abort_efd_;
    uint64_t session_id_;
    uint64_t last_aborted_sid_;
    uint32_t route_;
    uint32_t seq_gen_;
    int preempted_flag_;
    int abort_frame_wait_;
    int soft_aborted_inflight_;
    DijunCamPreemptCallback preempt_cb_;
    void *preempt_ctx_;
    DijunCamAvailableCallback avail_cb_;
    void *avail_ctx_;
    uint32_t last_synced_hald8_color_hash_;
    char last_sock_path_[108];
    pthread_mutex_t io_lock_;
};

#endif /* CAM_CLIENT_SESSION_H */
