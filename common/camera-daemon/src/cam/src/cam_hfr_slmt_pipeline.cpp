/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_hfr_slmt_pipeline.h"
#include "os4_aidl_hal_backend.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

uint64_t hfr_mono_ns() noexcept
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

void hfr_copy_str(char *dst, size_t cap, const char *src) noexcept
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

bool read_u16_le(const uint8_t *buf, size_t len, size_t *pos, uint16_t *out) noexcept
{
    if (!buf || !pos || !out || *pos + 2u > len) return false;
    *out = static_cast<uint16_t>(buf[*pos]) | (static_cast<uint16_t>(buf[*pos + 1u]) << 8);
    *pos += 2u;
    return true;
}

bool read_u32_le(const uint8_t *buf, size_t len, size_t *pos, uint32_t *out) noexcept
{
    if (!buf || !pos || !out || *pos + 4u > len) return false;
    uint32_t v = 0u;
    memcpy(&v, buf + *pos, 4u);
    *pos += 4u;
    *out = v;
    return true;
}

bool read_u64_le(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out) noexcept
{
    if (!buf || !pos || !out || *pos + 8u > len) return false;
    uint64_t v = 0ULL;
    memcpy(&v, buf + *pos, 8u);
    *pos += 8u;
    *out = v;
    return true;
}

bool read_nnim_str_pair(const uint8_t *buf, size_t len, size_t *pos, char *out, size_t out_cap) noexcept
{
    /* Binary-verified stock xmi_slmt_4x_{1080p,720p}.dlc NNiM tensor header encoding:
     * each tensor entry stores two length-prefixed ASCII strings (logical name + tensor name). */
    uint32_t l1 = 0u;
    if (!read_u32_le(buf, len, pos, &l1) || l1 == 0u || l1 > 64u || *pos + l1 > len) return false;
    const size_t copy_n = (l1 < out_cap) ? l1 : (out_cap - 1u);
    if (out && out_cap > 0u) {
        memcpy(out, buf + *pos, copy_n);
        out[copy_n] = '\0';
    }
    *pos += l1;

    uint32_t l2 = 0u;
    if (!read_u32_le(buf, len, pos, &l2) || l2 == 0u || l2 > 64u || *pos + l2 > len) return false;
    *pos += l2;
    return true;
}

} // namespace

extern "C" {

int dijun_hfr_query_capability(
    uint32_t sensor_id,
    uint32_t width,
    uint32_t height,
    uint32_t target_fps,
    bool enable_slmt_4x,
    struct dijun_hfr_capability_plan *out_plan)
{
    if (!out_plan) return -EINVAL;
    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->sensor_id = sensor_id;
    out_plan->width = width;
    out_plan->height = height;

    auto reject = [&](int err) -> int {
        out_plan->supported = false;
        out_plan->reject_errno = err;
        return err;
    };

    if (width < 320u || height < 240u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return reject(-EINVAL);
    }

    /* Honesty invariant: NO physical sensor on Xiaomi 15S Pro supports native >240fps.
     * Physical 960fps claims without explicit AI 4x SLMT interpolation are strictly refused. */
    if (target_fps > 240u) {
        if (!enable_slmt_4x || target_fps != 960u) {
            return reject(-ENOTSUP);
        }
    }

    const bool is_4k = (width == 3840u && height == 2160u);
    const bool is_1080p = (width == 1920u && height == 1080u);
    const bool is_720p = (width == 1280u && height == 720u);
    const bool is_front = (sensor_id == 1u || sensor_id == 5u);
    const bool is_uw = (sensor_id == 2u);
    const bool is_wide_or_tele = (sensor_id == 0u || sensor_id == 3u || sensor_id == 4u);

    if (!is_front && !is_uw && !is_wide_or_tele) {
        return reject(-EINVAL);
    }

    /* SLMT AI 4x (240fps -> 960fps): rear sensors only, 1080p or 720p only */
    if (enable_slmt_4x) {
        if (is_front) return reject(-ENOTSUP);
        if (is_uw && is_1080p) return reject(-ENOTSUP); /* S5KJN1 UW has no 1080p@240 native readout */
        if (!is_1080p && !is_720p) return reject(-ENOTSUP);
        if (target_fps != 240u && target_fps != 960u) return reject(-EINVAL);

        out_plan->supported = true;
        out_plan->reject_errno = 0;
        out_plan->hal_op_mode = DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
        out_plan->native_sensor_fps = 240u;
        out_plan->output_fps = 960u;
        out_plan->batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
        out_plan->preview_div = 8u; /* 240 / 8 = 30fps preview cadence */
        out_plan->ai_interpolated = true;
        out_plan->interp_factor = DIJUN_SLMT_INTERP_FACTOR;
        hfr_copy_str(out_plan->dlc_model_name, sizeof(out_plan->dlc_model_name),
                     is_1080p ? "xmi_slmt_4x_1080p.dlc" : "xmi_slmt_4x_720p.dlc");
        hfr_copy_str(out_plan->interp_label, sizeof(out_plan->interp_label), DIJUN_SLMT_AI_LABEL_ZH);
        return 0;
    }

    /* Native HFR (no AI interpolation) */
    if (is_front) {
        if (target_fps == 120u && (is_1080p || is_720p)) {
            out_plan->supported = true;
            out_plan->hal_op_mode = DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
            out_plan->native_sensor_fps = 120u;
            out_plan->output_fps = 120u;
            out_plan->batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
            out_plan->preview_div = 4u;
            out_plan->ai_interpolated = false;
            out_plan->interp_factor = 1u;
            hfr_copy_str(out_plan->interp_label, sizeof(out_plan->interp_label), "NATIVE");
            return 0;
        }
        return reject(-ENOTSUP);
    }

    if (is_uw) {
        /* Ultra-wide S5KJN1 physically forbids 4K@120 and 1080p@240 */
        if (is_4k && target_fps > 60u) return reject(-ENOTSUP);
        if (is_1080p && target_fps == 120u) {
            out_plan->supported = true;
            out_plan->hal_op_mode = DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
            out_plan->native_sensor_fps = 120u;
            out_plan->output_fps = 120u;
            out_plan->batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
            out_plan->preview_div = 4u;
            out_plan->ai_interpolated = false;
            out_plan->interp_factor = 1u;
            hfr_copy_str(out_plan->interp_label, sizeof(out_plan->interp_label), "NATIVE");
            return 0;
        }
        if (is_720p && (target_fps == 120u || target_fps == 240u)) {
            out_plan->supported = true;
            out_plan->hal_op_mode = DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
            out_plan->native_sensor_fps = target_fps;
            out_plan->output_fps = target_fps;
            out_plan->batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
            out_plan->preview_div = (target_fps == 240u) ? 8u : 4u;
            out_plan->ai_interpolated = false;
            out_plan->interp_factor = 1u;
            hfr_copy_str(out_plan->interp_label, sizeof(out_plan->interp_label), "NATIVE");
            return 0;
        }
        return reject(-ENOTSUP);
    }

    /* Rear Wide (OVX9100, sid=0/4) & Rear 5x Tele (IMX858, sid=3) */
    if (is_4k && target_fps == 120u) {
        out_plan->supported = true;
        out_plan->hal_op_mode = DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
        out_plan->native_sensor_fps = 120u;
        out_plan->output_fps = 120u;
        out_plan->batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
        out_plan->preview_div = 4u;
        out_plan->ai_interpolated = false;
        out_plan->interp_factor = 1u;
        hfr_copy_str(out_plan->interp_label, sizeof(out_plan->interp_label), "NATIVE");
        return 0;
    }
    if ((is_1080p || is_720p) && (target_fps == 120u || target_fps == 240u)) {
        out_plan->supported = true;
        out_plan->hal_op_mode = DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED;
        out_plan->native_sensor_fps = target_fps;
        out_plan->output_fps = target_fps;
        out_plan->batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
        out_plan->preview_div = (target_fps == 240u) ? 8u : 4u;
        out_plan->ai_interpolated = false;
        out_plan->interp_factor = 1u;
        hfr_copy_str(out_plan->interp_label, sizeof(out_plan->interp_label), "NATIVE");
        return 0;
    }
    return reject(-ENOTSUP);
}

int dijun_hfr_plan_batch(
    uint32_t base_frame_number,
    uint32_t batch_index,
    const struct dijun_hfr_capability_plan *cap,
    struct dijun_hfr_batch_plan *out_batch)
{
    if (!cap || !out_batch || !cap->supported) return -EINVAL;
    if (cap->batch_size == 0u || cap->batch_size > DIJUN_HFR_MAX_BATCH_SIZE) return -EINVAL;

    memset(out_batch, 0, sizeof(*out_batch));
    out_batch->count = cap->batch_size;
    out_batch->batch_index = batch_index;
    out_batch->fps_min = static_cast<int32_t>(cap->native_sensor_fps);
    out_batch->fps_max = static_cast<int32_t>(cap->native_sensor_fps);

    /* AOSP ConstrainedHighSpeed cadence:
     *   - 120fps (preview_div=4): every batch req[0] outputs Preview+Video, req[1..3] Video only
     *   - 240fps (preview_div=8): even batch req[0] outputs Preview+Video, odd batch req[0..3] Video only */
    const uint32_t preview_div = (cap->preview_div >= 4u) ? cap->preview_div : 4u;
    for (uint32_t i = 0u; i < cap->batch_size; ++i) {
        const uint32_t global_slot = batch_index * cap->batch_size + i;
        out_batch->reqs[i].frame_number = base_frame_number + i;
        out_batch->reqs[i].include_preview = ((global_slot % preview_div) == 0u);
        out_batch->reqs[i].include_video = true;
    }
    return 0;
}

int dijun_slmt_validate_dlc_file(
    const char *dlc_path,
    struct dijun_slmt_dlc_info *out_info)
{
    if (!dlc_path || !dlc_path[0] || !out_info) return -EINVAL;
    memset(out_info, 0, sizeof(*out_info));
    if (dlc_path[0] != '/' || strstr(dlc_path, "..") != nullptr) {
        return -EINVAL;
    }

    int fd = open(dlc_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 64 || static_cast<uint64_t>(st.st_size) > DIJUN_SLMT_MAX_DLC_BYTES) {
        close(fd);
        return -EINVAL;
    }
    out_info->file_size_bytes = static_cast<uint64_t>(st.st_size);

    uint8_t hdr[512];
    const size_t want = (static_cast<size_t>(st.st_size) < sizeof(hdr))
                            ? static_cast<size_t>(st.st_size)
                            : sizeof(hdr);
    size_t got = 0u;
    while (got < want) {
        ssize_t n = read(fd, hdr + got, want - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    if (got < 32u) return -EBADMSG;

    /* Binary-verified stock NNiM container layout (xmi_slmt_4x_{1080p,720p}.dlc):
     *   0x00: "NNiM" (4B)
     *   0x04: u16 ver_major (1), u16 ver_minor (1)
     *   0x08: u32 meta_hdr_off (0x14), u16 flags (5), u16 sub_type (2), u32 reserved (1), u16 tag (3)
     *   0x16: u32 input_count (2) -> repeated [u32 len1 + str1 + u32 len2 + str2]
     *   next: u32 output_count (2) -> repeated [u32 len1 + str1 + u32 len2 + str2]
     *   next: u64 payload_bytes (header_bytes + payload_bytes == file_size_bytes) */
    if (memcmp(hdr, "NNiM", 4u) != 0) return -EBADMSG;

    size_t pos = 4u;
    uint16_t vmaj = 0u, vmin = 0u;
    uint32_t meta_off = 0u;
    uint16_t flags = 0u, subtype = 0u, tag = 0u;
    uint32_t res0 = 0u;
    if (!read_u16_le(hdr, got, &pos, &vmaj) ||
        !read_u16_le(hdr, got, &pos, &vmin) ||
        !read_u32_le(hdr, got, &pos, &meta_off) ||
        !read_u16_le(hdr, got, &pos, &flags) ||
        !read_u16_le(hdr, got, &pos, &subtype) ||
        !read_u32_le(hdr, got, &pos, &res0) ||
        !read_u16_le(hdr, got, &pos, &tag)) {
        return -EBADMSG;
    }
    (void)meta_off;
    (void)flags;
    (void)subtype;
    (void)res0;
    (void)tag;

    uint32_t in_cnt = 0u;
    if (!read_u32_le(hdr, got, &pos, &in_cnt) || in_cnt == 0u || in_cnt > 4u) return -EBADMSG;
    for (uint32_t i = 0u; i < in_cnt; ++i) {
        if (!read_nnim_str_pair(hdr, got, &pos, out_info->input_names[i], sizeof(out_info->input_names[i]))) {
            return -EBADMSG;
        }
    }

    uint32_t out_cnt = 0u;
    if (!read_u32_le(hdr, got, &pos, &out_cnt) || out_cnt == 0u || out_cnt > 4u) return -EBADMSG;
    for (uint32_t i = 0u; i < out_cnt; ++i) {
        if (!read_nnim_str_pair(hdr, got, &pos, out_info->output_names[i], sizeof(out_info->output_names[i]))) {
            return -EBADMSG;
        }
    }

    uint64_t payload_sz = 0ULL;
    if (!read_u64_le(hdr, got, &pos, &payload_sz) || payload_sz == 0ULL) return -EBADMSG;
    if (pos + payload_sz != out_info->file_size_bytes) return -EBADMSG;

    out_info->version_major = vmaj;
    out_info->version_minor = vmin;
    out_info->input_count = in_cnt;
    out_info->output_count = out_cnt;
    out_info->header_bytes = pos;
    out_info->payload_bytes = payload_sz;
    out_info->valid = true;
    return 0;
}

void dijun_dual_dispatcher_cfg_init(struct dijun_dual_dispatcher_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->preview_min_interval_ns = DIJUN_HFR_PREVIEW_THROTTLE_NS;
    cfg->fence_wait_timeout_ms = 100u;
    cfg->enable_preview_thread = true;
    cfg->enable_video_thread = true;
}

} /* extern "C" */

/* ============================================================================
 * DijunDualThreadFrameDispatcher Implementation
 * ============================================================================ */

DijunDualThreadFrameDispatcher::DijunDualThreadFrameDispatcher()
    : vid_thread_(0),
      prev_thread_(0),
      vid_started_(false),
      prev_started_(false),
      stopping_(false),
      vid_head_(0u),
      vid_count_(0u),
      prev_slot_valid_(false),
      last_preview_deliver_ns_(0ULL)
{
    pthread_mutex_init(&mu_, nullptr);
    pthread_cond_init(&vid_cv_, nullptr);
    pthread_cond_init(&prev_cv_, nullptr);
    dijun_dual_dispatcher_cfg_init(&cfg_);
    memset(&stats_, 0, sizeof(stats_));
    for (size_t i = 0u; i < DIJUN_HFR_RECORD_RING_CAP; ++i) {
        memset(&vid_ring_[i], 0, sizeof(vid_ring_[i]));
        vid_ring_[i].dmabuf_fd = -1;
        vid_ring_[i].release_fence_fd = -1;
    }
    memset(&prev_slot_, 0, sizeof(prev_slot_));
    prev_slot_.dmabuf_fd = -1;
    prev_slot_.release_fence_fd = -1;
}

DijunDualThreadFrameDispatcher::~DijunDualThreadFrameDispatcher()
{
    Stop();
    pthread_cond_destroy(&prev_cv_);
    pthread_cond_destroy(&vid_cv_);
    pthread_mutex_destroy(&mu_);
}

void DijunDualThreadFrameDispatcher::ClosePacketFdsLocked(struct dijun_dual_frame_packet &pkt)
{
    if (pkt.dmabuf_fd >= 0) {
        close(pkt.dmabuf_fd);
        pkt.dmabuf_fd = -1;
        ++stats_.fds_closed;
    }
    if (pkt.release_fence_fd >= 0) {
        close(pkt.release_fence_fd);
        pkt.release_fence_fd = -1;
        ++stats_.fds_closed;
    }
}

int DijunDualThreadFrameDispatcher::WaitAndCloseFence(int *fence_fd, uint32_t timeout_ms, bool *out_timed_out)
{
    if (out_timed_out) *out_timed_out = false;
    if (!fence_fd || *fence_fd < 0) return 0;
    const int fd = *fence_fd;
    int rc = 0;
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    int pr = -1;
    do {
        pr = poll(&pfd, 1u, static_cast<int>(timeout_ms ? timeout_ms : 100u));
    } while (pr < 0 && errno == EINTR);
    if (pr == 0) {
        if (out_timed_out) *out_timed_out = true;
        rc = -ETIMEDOUT;
    } else if (pr < 0) {
        rc = -errno;
    }
    close(fd);
    *fence_fd = -1;
    return rc;
}

int DijunDualThreadFrameDispatcher::Start(const struct dijun_dual_dispatcher_cfg *cfg_in)
{
    pthread_mutex_lock(&mu_);
    if (vid_started_ || prev_started_) {
        pthread_mutex_unlock(&mu_);
        return -EALREADY;
    }
    if (cfg_in) {
        cfg_ = *cfg_in;
    } else {
        dijun_dual_dispatcher_cfg_init(&cfg_);
    }
    if (cfg_.preview_min_interval_ns == 0ULL) {
        cfg_.preview_min_interval_ns = DIJUN_HFR_PREVIEW_THROTTLE_NS;
    }
    if (cfg_.fence_wait_timeout_ms == 0u) {
        cfg_.fence_wait_timeout_ms = 100u;
    }
    stopping_ = false;
    vid_head_ = 0u;
    vid_count_ = 0u;
    prev_slot_valid_ = false;
    last_preview_deliver_ns_ = 0ULL;
    memset(&stats_, 0, sizeof(stats_));
    stats_.running = true;

    int rc = 0;
    if (cfg_.enable_video_thread) {
        int trc = pthread_create(&vid_thread_, nullptr, &DijunDualThreadFrameDispatcher::VideoThreadEntry, this);
        if (trc != 0) {
            rc = -trc;
        } else {
            vid_started_ = true;
        }
    }
    if (rc == 0 && cfg_.enable_preview_thread) {
        int trc = pthread_create(&prev_thread_, nullptr, &DijunDualThreadFrameDispatcher::PreviewThreadEntry, this);
        if (trc != 0) {
            rc = -trc;
        } else {
            prev_started_ = true;
        }
    }
    if (rc != 0) {
        stopping_ = true;
        pthread_cond_broadcast(&vid_cv_);
        pthread_cond_broadcast(&prev_cv_);
        const bool join_v = vid_started_;
        const bool join_p = prev_started_;
        vid_started_ = false;
        prev_started_ = false;
        stats_.running = false;
        pthread_mutex_unlock(&mu_);
        if (join_v) (void)pthread_join(vid_thread_, nullptr);
        if (join_p) (void)pthread_join(prev_thread_, nullptr);
        return rc;
    }
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunDualThreadFrameDispatcher::Stop()
{
    pthread_mutex_lock(&mu_);
    stopping_ = true;
    pthread_cond_broadcast(&vid_cv_);
    pthread_cond_broadcast(&prev_cv_);
    const bool join_v = vid_started_;
    const bool join_p = prev_started_;
    const pthread_t vt = vid_thread_;
    const pthread_t pt = prev_thread_;
    vid_started_ = false;
    prev_started_ = false;
    pthread_mutex_unlock(&mu_);

    if (join_v) (void)pthread_join(vt, nullptr);
    if (join_p) (void)pthread_join(pt, nullptr);

    pthread_mutex_lock(&mu_);
    while (vid_count_ > 0u) {
        ClosePacketFdsLocked(vid_ring_[vid_head_]);
        vid_head_ = (vid_head_ + 1u) % DIJUN_HFR_RECORD_RING_CAP;
        --vid_count_;
    }
    if (prev_slot_valid_) {
        ClosePacketFdsLocked(prev_slot_);
        prev_slot_valid_ = false;
    }
    stats_.running = false;
    pthread_mutex_unlock(&mu_);
}

int DijunDualThreadFrameDispatcher::SubmitFrame(
    const struct dijun_dual_frame_packet *pkt,
    bool deliver_to_video,
    bool deliver_to_preview)
{
    if (!pkt || pkt->dmabuf_fd < 0) return -EINVAL;

    pthread_mutex_lock(&mu_);
    if (stopping_ || !stats_.running) {
        pthread_mutex_unlock(&mu_);
        return -ESHUTDOWN;
    }

    int rc = 0;
    /* 1. High-speed video zero-copy ring (NEVER blocked by preview throttling!) */
    if (deliver_to_video && cfg_.enable_video_thread) {
        if (vid_count_ >= DIJUN_HFR_RECORD_RING_CAP) {
            ++stats_.video_dropped_full;
            rc = -EAGAIN;
        } else {
            int dup_buf = fcntl(pkt->dmabuf_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_buf < 0) {
                rc = -errno;
            } else {
                int dup_fence = -1;
                if (pkt->release_fence_fd >= 0) {
                    dup_fence = fcntl(pkt->release_fence_fd, F_DUPFD_CLOEXEC, 0);
                    if (dup_fence < 0) {
                        int ferr = -errno;
                        close(dup_buf);
                        rc = ferr;
                    }
                }
                if (rc == 0) {
                    ++stats_.fds_duped;
                    if (dup_fence >= 0) ++stats_.fds_duped;
                    const size_t tail = (vid_head_ + vid_count_) % DIJUN_HFR_RECORD_RING_CAP;
                    vid_ring_[tail] = *pkt;
                    vid_ring_[tail].dmabuf_fd = dup_buf;
                    vid_ring_[tail].release_fence_fd = dup_fence;
                    ++vid_count_;
                    ++stats_.video_enqueued;
                    pthread_cond_signal(&vid_cv_);
                }
            }
        }
    }

    /* 2. Asynchronous ~30fps throttled preview mailbox (overwrite latest, zero backpressure) */
    if (deliver_to_preview && cfg_.enable_preview_thread) {
        const uint64_t now_ns = hfr_mono_ns();
        if (last_preview_deliver_ns_ > 0ULL &&
            now_ns >= last_preview_deliver_ns_ &&
            (now_ns - last_preview_deliver_ns_) < cfg_.preview_min_interval_ns) {
            ++stats_.preview_throttled;
        } else {
            int dup_buf = fcntl(pkt->dmabuf_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_buf >= 0) {
                int dup_fence = -1;
                bool fence_ok = true;
                if (pkt->release_fence_fd >= 0) {
                    dup_fence = fcntl(pkt->release_fence_fd, F_DUPFD_CLOEXEC, 0);
                    if (dup_fence < 0) {
                        close(dup_buf);
                        fence_ok = false;
                    }
                }
                if (fence_ok) {
                    ++stats_.fds_duped;
                    if (dup_fence >= 0) ++stats_.fds_duped;
                    if (prev_slot_valid_) {
                        ClosePacketFdsLocked(prev_slot_);
                        ++stats_.preview_overwritten;
                    }
                    prev_slot_ = *pkt;
                    prev_slot_.dmabuf_fd = dup_buf;
                    prev_slot_.release_fence_fd = dup_fence;
                    prev_slot_valid_ = true;
                    last_preview_deliver_ns_ = now_ns;
                    ++stats_.preview_enqueued;
                    pthread_cond_signal(&prev_cv_);
                }
            }
        }
    }

    pthread_mutex_unlock(&mu_);
    return rc;
}

void DijunDualThreadFrameDispatcher::GetStats(struct dijun_dual_dispatcher_stats *out) const
{
    if (!out) return;
    pthread_mutex_lock(&mu_);
    *out = stats_;
    pthread_mutex_unlock(&mu_);
}

void *DijunDualThreadFrameDispatcher::VideoThreadEntry(void *arg)
{
    auto *self = static_cast<DijunDualThreadFrameDispatcher *>(arg);
    if (self) self->RunVideoLoop();
    return nullptr;
}

void *DijunDualThreadFrameDispatcher::PreviewThreadEntry(void *arg)
{
    auto *self = static_cast<DijunDualThreadFrameDispatcher *>(arg);
    if (self) self->RunPreviewLoop();
    return nullptr;
}

void DijunDualThreadFrameDispatcher::RunVideoLoop()
{
    for (;;) {
        struct dijun_dual_frame_packet pkt{};
        pkt.dmabuf_fd = -1;
        pkt.release_fence_fd = -1;
        void (*cb)(const struct dijun_dual_frame_packet *, void *) = nullptr;
        void *cb_ctx = nullptr;
        uint32_t fence_tmo = 100u;

        pthread_mutex_lock(&mu_);
        while (!stopping_ && vid_count_ == 0u) {
            pthread_cond_wait(&vid_cv_, &mu_);
        }
        if (vid_count_ == 0u && stopping_) {
            pthread_mutex_unlock(&mu_);
            break;
        }
        pkt = vid_ring_[vid_head_];
        vid_ring_[vid_head_].dmabuf_fd = -1;
        vid_ring_[vid_head_].release_fence_fd = -1;
        vid_head_ = (vid_head_ + 1u) % DIJUN_HFR_RECORD_RING_CAP;
        --vid_count_;
        cb = cfg_.on_video_frame;
        cb_ctx = cfg_.on_video_ctx;
        fence_tmo = cfg_.fence_wait_timeout_ms;
        pthread_mutex_unlock(&mu_);

        bool had_fence = (pkt.release_fence_fd >= 0);
        bool fence_timed_out = false;
        if (had_fence) {
            (void)WaitAndCloseFence(&pkt.release_fence_fd, fence_tmo, &fence_timed_out);
        }
        if (cb) {
            cb(&pkt, cb_ctx);
        }
        if (pkt.dmabuf_fd >= 0) {
            close(pkt.dmabuf_fd);
            pkt.dmabuf_fd = -1;
        }

        pthread_mutex_lock(&mu_);
        ++stats_.fds_closed; /* dmabuf_fd */
        if (had_fence) ++stats_.fds_closed;
        if (fence_timed_out) ++stats_.video_fence_timeouts;
        ++stats_.video_delivered;
        pthread_mutex_unlock(&mu_);
    }
}

void DijunDualThreadFrameDispatcher::RunPreviewLoop()
{
    for (;;) {
        struct dijun_dual_frame_packet pkt{};
        pkt.dmabuf_fd = -1;
        pkt.release_fence_fd = -1;
        void (*cb)(const struct dijun_dual_frame_packet *, void *) = nullptr;
        void *cb_ctx = nullptr;
        uint32_t fence_tmo = 100u;

        pthread_mutex_lock(&mu_);
        while (!stopping_ && !prev_slot_valid_) {
            pthread_cond_wait(&prev_cv_, &mu_);
        }
        if (!prev_slot_valid_ && stopping_) {
            pthread_mutex_unlock(&mu_);
            break;
        }
        pkt = prev_slot_;
        prev_slot_.dmabuf_fd = -1;
        prev_slot_.release_fence_fd = -1;
        prev_slot_valid_ = false;
        cb = cfg_.on_preview_frame;
        cb_ctx = cfg_.on_preview_ctx;
        fence_tmo = cfg_.fence_wait_timeout_ms;
        pthread_mutex_unlock(&mu_);

        bool had_fence = (pkt.release_fence_fd >= 0);
        if (had_fence) {
            (void)WaitAndCloseFence(&pkt.release_fence_fd, fence_tmo, nullptr);
        }
        if (cb) {
            cb(&pkt, cb_ctx);
        }
        if (pkt.dmabuf_fd >= 0) {
            close(pkt.dmabuf_fd);
            pkt.dmabuf_fd = -1;
        }

        pthread_mutex_lock(&mu_);
        ++stats_.fds_closed;
        if (had_fence) ++stats_.fds_closed;
        ++stats_.preview_delivered;
        pthread_mutex_unlock(&mu_);
    }
}

/* ============================================================================
 * DijunSlmt4xInterpolator Implementation (xmi_slmt_4x_{1080p,720p}.dlc)
 * ============================================================================ */

DijunSlmt4xInterpolator::DijunSlmt4xInterpolator()
    : initialized_(false),
      width_(0u),
      height_(0u),
      native_fps_(0u),
      backend_kind_(DIJUN_SLMT_BACKEND_NONE),
      xnn_dl_handle_(nullptr),
      xnn_predictor_(nullptr),
      scratch_buf_(nullptr),
      scratch_cap_(0u),
      xnn_out_buf_(nullptr),
      xnn_out_cap_(0u),
      pairs_processed_(0u),
      frames_synthesized_(0u),
      xnn_runs_ok_(0u),
      fallback_count_(0u)
{
    memset(&dlc_info_, 0, sizeof(dlc_info_));
    memset(&mock_ops_, 0, sizeof(mock_ops_));
    memset(&xnn_ops_, 0, sizeof(xnn_ops_));
}

DijunSlmt4xInterpolator::~DijunSlmt4xInterpolator()
{
    Shutdown();
}

void DijunSlmt4xInterpolator::Shutdown()
{
    if (xnn_predictor_ && xnn_ops_.free_predictor) {
        (void)xnn_ops_.free_predictor(xnn_predictor_);
        xnn_predictor_ = nullptr;
    }
    if (xnn_out_buf_) {
        free(xnn_out_buf_);
        xnn_out_buf_ = nullptr;
        xnn_out_cap_ = 0u;
    }
    if (scratch_buf_) {
        free(scratch_buf_);
        scratch_buf_ = nullptr;
        scratch_cap_ = 0u;
    }
    if (xnn_dl_handle_) {
        (void)dlclose(xnn_dl_handle_);
        xnn_dl_handle_ = nullptr;
    }
    initialized_ = false;
    backend_kind_ = DIJUN_SLMT_BACKEND_NONE;
    memset(&dlc_info_, 0, sizeof(dlc_info_));
    memset(&mock_ops_, 0, sizeof(mock_ops_));
    memset(&xnn_ops_, 0, sizeof(xnn_ops_));
}

int DijunSlmt4xInterpolator::Init(
    uint32_t width,
    uint32_t height,
    uint32_t native_fps,
    const char *dlc_path,
    const struct dijun_slmt_mock_ops *mock_ops)
{
    return InitInternal(width, height, native_fps, dlc_path, mock_ops, nullptr);
}

int DijunSlmt4xInterpolator::InitWithXnnOps(
    uint32_t width,
    uint32_t height,
    uint32_t native_fps,
    const char *dlc_path,
    const struct dijun_xnn_runtime_ops *xnn_ops)
{
    return InitInternal(width, height, native_fps, dlc_path, nullptr, xnn_ops);
}

int DijunSlmt4xInterpolator::InitInternal(
    uint32_t width,
    uint32_t height,
    uint32_t native_fps,
    const char *dlc_path,
    const struct dijun_slmt_mock_ops *mock_ops,
    const struct dijun_xnn_runtime_ops *injected_xnn_ops)
{
    Shutdown();
    if (width < 16u || height < 16u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    if (native_fps == 0u || native_fps > 240u) {
        return -EINVAL;
    }

    width_ = width;
    height_ = height;
    native_fps_ = native_fps;
    pairs_processed_ = 0u;
    frames_synthesized_ = 0u;
    xnn_runs_ok_ = 0u;
    fallback_count_ = 0u;

    const char *eff_dlc = dlc_path;
    if (!eff_dlc || !eff_dlc[0]) {
        eff_dlc = (height >= 1080u) ? DIJUN_SLMT_DEFAULT_1080P_DLC : DIJUN_SLMT_DEFAULT_720P_DLC;
    }
    /* Validate NNiM DLC model header when present; absent DLC degrades gracefully */
    (void)dijun_slmt_validate_dlc_file(eff_dlc, &dlc_info_);

    auto try_create_xnn_predictor = [&](const struct dijun_xnn_runtime_ops &ops, const char *model_p) -> bool {
        if (!ops.create || !ops.get_input || !ops.get_output ||
            !ops.run || !ops.free_predictor ||
            (!ops.tensor_mutable_data_with_size && !ops.tensor_get_addr) ||
            !ops.tensor_get_addr) {
            return false;
        }
        struct dijun_xnn_c_config xcfg{};
        xcfg.power_mode = 2;    /* High performance NPU mode */
        xcfg.target_type = 5;   /* XRING VIP9000 NPU target */
        xcfg.threads = 2;       /* Bounded threads [1..3] */
        xcfg.precision = 1;     /* FP16/INT8 NPU precision ((prec|4)==5) */
        hfr_copy_str(xcfg.model_file, sizeof(xcfg.model_file), model_p ? model_p : "");
        xcfg.dmabuf_name = "XNN_SLMT_4X";
        void *pred = nullptr;
        if (ops.create(&pred, &xcfg) != 0 || !pred) {
            return false;
        }
        xnn_ops_ = ops;
        xnn_predictor_ = pred;
        return true;
    };

    if (injected_xnn_ops) {
        if (try_create_xnn_predictor(*injected_xnn_ops, eff_dlc)) {
            backend_kind_ = DIJUN_SLMT_BACKEND_XNN_NPU;
        } else {
            ++fallback_count_;
            backend_kind_ = DIJUN_SLMT_BACKEND_CPU_FALLBACK;
        }
    } else if (mock_ops && mock_ops->infer_mid_frame) {
        mock_ops_ = *mock_ops;
        backend_kind_ = DIJUN_SLMT_BACKEND_MOCK;
    } else if (dlc_info_.valid) {
        /* Dynamic dlopen of stock `/vendor/lib64/libxnn.so` pure C API (zero hard DT_NEEDED!).
         * Exact exported symbols verified via llvm-nm -D & llvm-objdump -d @ 0x13c228..0x13f998. */
        void *h = dlopen("/vendor/lib64/libxnn.so", RTLD_LAZY | RTLD_LOCAL);
        if (h) {
            struct dijun_xnn_runtime_ops ops{};
            ops.create = reinterpret_cast<int32_t (*)(void **, const struct dijun_xnn_c_config *)>(
                dlsym(h, "XNNPredictor_create"));
            ops.get_input = reinterpret_cast<void *(*)(void *, uint32_t)>(
                dlsym(h, "XNNPredictor_getInput"));
            ops.get_output = reinterpret_cast<void *(*)(void *, uint32_t)>(
                dlsym(h, "XNNPredictor_getOutput"));
            ops.run = reinterpret_cast<int32_t (*)(void *)>(
                dlsym(h, "XNNPredictor_run"));
            ops.free_predictor = reinterpret_cast<int32_t (*)(void *)>(
                dlsym(h, "XNNPredictor_free"));
            ops.tensor_mutable_data_with_size = reinterpret_cast<void *(*)(void *, size_t)>(
                dlsym(h, "XNNTensor_mutableDataWithSize"));
            ops.tensor_get_addr = reinterpret_cast<void *(*)(void *)>(
                dlsym(h, "XNNTensor_getAddr"));
            if (try_create_xnn_predictor(ops, eff_dlc)) {
                xnn_dl_handle_ = h;
                backend_kind_ = DIJUN_SLMT_BACKEND_XNN_NPU;
            } else {
                (void)dlclose(h);
                ++fallback_count_;
                backend_kind_ = DIJUN_SLMT_BACKEND_CPU_FALLBACK;
            }
        } else {
            backend_kind_ = DIJUN_SLMT_BACKEND_CPU_FALLBACK;
        }
    } else {
        backend_kind_ = DIJUN_SLMT_BACKEND_CPU_FALLBACK;
    }

    initialized_ = true;
    return 0;
}

bool DijunSlmt4xInterpolator::RunXnnPair(
    const uint8_t *prev_nv12,
    const uint8_t *curr_nv12,
    uint32_t stride,
    uint8_t *out_y_3frames,
    uint8_t *out_uv_3frames) noexcept
{
    if (!xnn_predictor_ || !xnn_ops_.get_input || !xnn_ops_.get_output ||
        !xnn_ops_.run || !xnn_ops_.tensor_get_addr) {
        return false;
    }
    const size_t y_plane_bytes = static_cast<size_t>(width_) * static_cast<size_t>(height_);
    const size_t uv_h = static_cast<size_t>(height_ >> 1);
    const size_t uv_plane_bytes = static_cast<size_t>(width_) * uv_h;
    const size_t in_y_bytes = y_plane_bytes * 2u;
    const size_t in_uv_bytes = uv_plane_bytes * 2u;
    const size_t out_y_bytes = y_plane_bytes * 3u;
    const size_t out_uv_bytes = uv_plane_bytes * 3u;

    void *t_in_y = xnn_ops_.get_input(xnn_predictor_, 0u);   /* input_y */
    void *t_in_uv = xnn_ops_.get_input(xnn_predictor_, 1u);  /* input_uv */
    void *t_out_y = xnn_ops_.get_output(xnn_predictor_, 0u); /* out_y_relu */
    void *t_out_uv = xnn_ops_.get_output(xnn_predictor_, 1u);/* out_uv_relu */
    if (!t_in_y || !t_in_uv || !t_out_y || !t_out_uv) {
        return false;
    }

    uint8_t *dst_in_y = static_cast<uint8_t *>(
        xnn_ops_.tensor_mutable_data_with_size
            ? xnn_ops_.tensor_mutable_data_with_size(t_in_y, in_y_bytes)
            : xnn_ops_.tensor_get_addr(t_in_y));
    uint8_t *dst_in_uv = static_cast<uint8_t *>(
        xnn_ops_.tensor_mutable_data_with_size
            ? xnn_ops_.tensor_mutable_data_with_size(t_in_uv, in_uv_bytes)
            : xnn_ops_.tensor_get_addr(t_in_uv));
    if (!dst_in_y || !dst_in_uv) {
        return false;
    }

    /* Pack prev+curr Y and UV tightly into XNN input_y / input_uv tensors */
    const uint8_t *prev_uv = prev_nv12 + static_cast<size_t>(stride) * height_;
    const uint8_t *curr_uv = curr_nv12 + static_cast<size_t>(stride) * height_;
    for (uint32_t y = 0u; y < height_; ++y) {
        memcpy(dst_in_y + static_cast<size_t>(y) * width_,
               prev_nv12 + static_cast<size_t>(y) * stride, width_);
        memcpy(dst_in_y + y_plane_bytes + static_cast<size_t>(y) * width_,
               curr_nv12 + static_cast<size_t>(y) * stride, width_);
    }
    for (size_t y = 0u; y < uv_h; ++y) {
        memcpy(dst_in_uv + y * width_, prev_uv + y * stride, width_);
        memcpy(dst_in_uv + uv_plane_bytes + y * width_, curr_uv + y * stride, width_);
    }

    if (xnn_ops_.run(xnn_predictor_) != 0) {
        return false;
    }

    const uint8_t *src_out_y = static_cast<const uint8_t *>(xnn_ops_.tensor_get_addr(t_out_y));
    const uint8_t *src_out_uv = static_cast<const uint8_t *>(xnn_ops_.tensor_get_addr(t_out_uv));
    if (!src_out_y || !src_out_uv) {
        return false;
    }
    memcpy(out_y_3frames, src_out_y, out_y_bytes);
    memcpy(out_uv_3frames, src_out_uv, out_uv_bytes);
    ++xnn_runs_ok_;
    return true;
}

void DijunSlmt4xInterpolator::CpuBlendNv12(
    const uint8_t *a,
    const uint8_t *b,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t num_w_b,
    uint8_t *dst) noexcept
{
    const uint32_t w_a = 4u - num_w_b;
    const uint32_t total_rows = height + (height >> 1);
    for (uint32_t y = 0u; y < total_rows; ++y) {
        const uint8_t *ra = a + static_cast<size_t>(y) * stride;
        const uint8_t *rb = b + static_cast<size_t>(y) * stride;
        uint8_t *rd = dst + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < width; ++x) {
            rd[x] = static_cast<uint8_t>((static_cast<uint32_t>(ra[x]) * w_a +
                                          static_cast<uint32_t>(rb[x]) * num_w_b + 2u) >> 2);
        }
        if (stride > width) {
            memset(rd + width, 0, stride - width);
        }
    }
}

int DijunSlmt4xInterpolator::InterpolatePair(
    const uint8_t *prev_nv12,
    const uint8_t *curr_nv12,
    uint32_t stride,
    size_t frame_bytes,
    int64_t prev_ts_ns,
    int64_t curr_ts_ns,
    void (*on_out_frame)(const uint8_t *nv12, size_t bytes, const struct dijun_slmt_frame_meta *meta, void *ctx),
    void *ctx)
{
    if (!initialized_ || !prev_nv12 || !curr_nv12 || !on_out_frame) return -EINVAL;
    if (stride < width_) return -EINVAL;
    const size_t min_bytes = static_cast<size_t>(stride) *
                             (static_cast<size_t>(height_) + static_cast<size_t>(height_ >> 1));
    if (frame_bytes < min_bytes) return -EINVAL;

    if (scratch_cap_ < min_bytes) {
        uint8_t *nb = static_cast<uint8_t *>(malloc(min_bytes));
        if (!nb) return -ENOMEM;
        free(scratch_buf_);
        scratch_buf_ = nb;
        scratch_cap_ = min_bytes;
    }

    const int64_t delta_ns = (curr_ts_ns > prev_ts_ns)
                                 ? (curr_ts_ns - prev_ts_ns)
                                 : (1000000000LL / static_cast<int64_t>(native_fps_ ? native_fps_ : 240u));

    auto make_meta = [&](uint32_t sub_idx, bool synth, uint32_t used_be) -> struct dijun_slmt_frame_meta {
        struct dijun_slmt_frame_meta m{};
        m.source_pair_index = pairs_processed_;
        m.sub_index = sub_idx;
        /* Honest metadata invariant: EVERY frame from SLMT 4x stream explicitly flags ai_interpolated=true */
        m.ai_interpolated = true;
        m.is_synthesized_frame = synth;
        m.native_sensor_fps = native_fps_;
        m.output_fps = native_fps_ * DIJUN_SLMT_INTERP_FACTOR;
        m.interp_factor = DIJUN_SLMT_INTERP_FACTOR;
        m.backend_used = used_be;
        m.timestamp_ns = prev_ts_ns + (delta_ns * static_cast<int64_t>(sub_idx)) / 4LL;
        hfr_copy_str(m.label, sizeof(m.label), DIJUN_SLMT_AI_LABEL_ZH);
        return m;
    };

    /* Sub-frame 0: original anchor frame */
    const struct dijun_slmt_frame_meta m0 = make_meta(0u, false, backend_kind_);
    on_out_frame(prev_nv12, min_bytes, &m0, ctx);

    /* Sub-frames 1, 2, 3: 4x temporal interpolation at alpha = 0.25, 0.50, 0.75 */
    const size_t y_plane_bytes = static_cast<size_t>(width_) * static_cast<size_t>(height_);
    const size_t uv_h = static_cast<size_t>(height_ >> 1);
    const size_t uv_plane_bytes = static_cast<size_t>(width_) * uv_h;
    const size_t xnn_need_bytes = (y_plane_bytes + uv_plane_bytes) * 3u;
    bool xnn_pair_ok = false;
    if (backend_kind_ == DIJUN_SLMT_BACKEND_XNN_NPU && xnn_predictor_) {
        if (xnn_out_cap_ < xnn_need_bytes) {
            uint8_t *xb = static_cast<uint8_t *>(malloc(xnn_need_bytes));
            if (xb) {
                free(xnn_out_buf_);
                xnn_out_buf_ = xb;
                xnn_out_cap_ = xnn_need_bytes;
            }
        }
        if (xnn_out_buf_ && xnn_out_cap_ >= xnn_need_bytes) {
            xnn_pair_ok = RunXnnPair(
                prev_nv12, curr_nv12, stride,
                xnn_out_buf_, xnn_out_buf_ + y_plane_bytes * 3u);
        }
    }

    static constexpr float kAlphas[3] = {0.25f, 0.50f, 0.75f};
    for (uint32_t si = 1u; si <= 3u; ++si) {
        uint32_t used_be = backend_kind_;
        bool synth_ok = false;
        if (backend_kind_ == DIJUN_SLMT_BACKEND_XNN_NPU && xnn_pair_ok) {
            const uint8_t *sy = xnn_out_buf_ + static_cast<size_t>(si - 1u) * y_plane_bytes;
            const uint8_t *suv = xnn_out_buf_ + y_plane_bytes * 3u + static_cast<size_t>(si - 1u) * uv_plane_bytes;
            for (uint32_t y = 0u; y < height_; ++y) {
                uint8_t *rd = scratch_buf_ + static_cast<size_t>(y) * stride;
                memcpy(rd, sy + static_cast<size_t>(y) * width_, width_);
                if (stride > width_) memset(rd + width_, 0, stride - width_);
            }
            uint8_t *dst_uv = scratch_buf_ + static_cast<size_t>(stride) * height_;
            for (size_t y = 0u; y < uv_h; ++y) {
                uint8_t *rd = dst_uv + y * stride;
                memcpy(rd, suv + y * width_, width_);
                if (stride > width_) memset(rd + width_, 0, stride - width_);
            }
            synth_ok = true;
            used_be = DIJUN_SLMT_BACKEND_XNN_NPU;
        } else if (backend_kind_ == DIJUN_SLMT_BACKEND_MOCK && mock_ops_.infer_mid_frame) {
            if (mock_ops_.infer_mid_frame(
                    prev_nv12, curr_nv12, width_, height_, stride,
                    kAlphas[si - 1u], scratch_buf_, min_bytes, mock_ops_.ctx) == 0) {
                synth_ok = true;
            }
        }
        /* Graceful degradation to CPU temporal interpolation when mock/NPU fails or unavailable */
        if (!synth_ok) {
            if (backend_kind_ != DIJUN_SLMT_BACKEND_CPU_FALLBACK) {
                ++fallback_count_;
            }
            used_be = DIJUN_SLMT_BACKEND_CPU_FALLBACK;
            CpuBlendNv12(prev_nv12, curr_nv12, width_, height_, stride, si, scratch_buf_);
        }
        const struct dijun_slmt_frame_meta ms = make_meta(si, true, used_be);
        on_out_frame(scratch_buf_, min_bytes, &ms, ctx);
        ++frames_synthesized_;
    }

    ++pairs_processed_;
    return 0;
}
