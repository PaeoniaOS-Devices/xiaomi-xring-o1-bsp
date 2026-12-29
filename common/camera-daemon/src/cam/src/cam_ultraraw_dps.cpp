/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * Wave C1 Pillar 4 Implementation: 14-bit UltraRAW + Two-Stage DPS Session
 * Manager + <120ms Arbiter Handover Coordinator (`cam_ultraraw_dps.cpp`)
 *
 * Pure `-nostdlib++` C++17 (zero STL, zero exceptions/RTTI, zero abort/exit).
 * ============================================================================ */

#include "cam_ultraraw_dps.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

namespace {

uint64_t dps_mono_us() noexcept
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

uint64_t dps_mono_ms() noexcept
{
    return dps_mono_us() / 1000ULL;
}

void dps_copy_str(char *dst, size_t cap, const char *src) noexcept
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

uint16_t rd_le16(const uint8_t *p) noexcept
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd_le32(const uint8_t *p) noexcept
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool is_rear_ultraraw_sensor(uint32_t ohos_sensor_id) noexcept
{
    /* dijun rear sensors:
     *   0 = Logical Rear SAT (primary OVX9100 50MP 14-bit)
     *   2 = 0.6x Ultrawide (S5KJN1 50MP)
     *   3 = 5x Periscope Tele (IMX858 50MP)
     *   4 = 1x Physical Wide (OVX9100 50MP)
     * Front OV32B (1 / 5) does NOT support 14-bit UltraRAW. */
    return (ohos_sensor_id == 0u || ohos_sensor_id == 2u ||
            ohos_sensor_id == 3u || ohos_sensor_id == 4u);
}

bool is_active_dps_state(uint32_t st) noexcept
{
    return (st == DIJUN_DPS_JOB_STAGE1_QUICKVIEW ||
            st == DIJUN_DPS_JOB_STAGE2_PROCESSING);
}

} // namespace

/* ---- Pillar 4A: 14-bit UltraRAW Capability, Sample & DNG 1.4 Verification ---- */

int dijun_ultraraw_query_capability(
    uint32_t ohos_sensor_id,
    uint32_t capture_mode,
    bool vendor_tag_ultraraw_present,
    bool stock_ultraraw_softlocked,
    struct dijun_ultraraw_capability *out_cap)
{
    if (!out_cap) return -EINVAL;
    memset(out_cap, 0, sizeof(*out_cap));

    if (capture_mode == DIJUN_ULTRARAW_MODE_OFF) {
        dps_copy_str(out_cap->reject_reason, sizeof(out_cap->reject_reason), "ultraraw_mode_off");
        return -EINVAL;
    }
    if (capture_mode != DIJUN_ULTRARAW_MODE_14BIT_12MP &&
        capture_mode != DIJUN_ULTRARAW_MODE_14BIT_50MP) {
        dps_copy_str(out_cap->reject_reason, sizeof(out_cap->reject_reason), "invalid_ultraraw_mode");
        return -EINVAL;
    }
    if (!is_rear_ultraraw_sensor(ohos_sensor_id)) {
        dps_copy_str(out_cap->reject_reason, sizeof(out_cap->reject_reason), "front_or_unknown_sensor_no_ultraraw");
        return -ENOTSUP;
    }
    if (!vendor_tag_ultraraw_present) {
        dps_copy_str(out_cap->reject_reason, sizeof(out_cap->reject_reason), "ultraraw_vendor_tag_missing");
        return -ENOTSUP;
    }

    out_cap->supported = true;
    /* OS4.0.5.0 RCamControlSettings.txt sets isUltraRawSupported=0 commercial soft-lock
     * while hardware SupportedBPP=0x0E (14-bit) & UltraRawFeatureMask=0x1367 & isHdRawSupported=1. */
    out_cap->stock_softlock_bypassed = stock_ultraraw_softlocked;
    out_cap->hd_50mp_supported = true;
    out_cap->bit_depth = DIJUN_ULTRARAW_BIT_DEPTH;
    out_cap->feature_mask = DIJUN_ULTRARAW_FEATURE_MASK_OS4;
    out_cap->white_level = DIJUN_ULTRARAW_WHITE_LEVEL;

    if (capture_mode == DIJUN_ULTRARAW_MODE_14BIT_50MP) {
        out_cap->max_width = 8192u;
        out_cap->max_height = 6144u;
        out_cap->hal_op_mode = 0x900Cu; /* AlgoManualHdUltraRaw */
    } else {
        out_cap->max_width = 4096u;
        out_cap->max_height = 3072u;
        out_cap->hal_op_mode = 0x900Bu; /* AlgoUltraRaw */
    }
    return 0;
}

int dijun_ultraraw_validate_raw16_samples(
    const uint8_t *raw16_bytes,
    size_t buf_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride_bytes,
    struct dijun_ultraraw_sample_stats *out_stats)
{
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!raw16_bytes || width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    if (width > 16384u || height > 12288u) {
        return -EINVAL;
    }
    const size_t row_min = static_cast<size_t>(width) * 2u;
    const size_t stride = (row_stride_bytes >= row_min) ? static_cast<size_t>(row_stride_bytes) : row_min;
    if (stride > (1u << 20)) {
        return -EINVAL;
    }
    const size_t need_bytes = stride * static_cast<size_t>(height);
    if (buf_bytes < need_bytes) {
        return -EINVAL;
    }

    uint16_t min_v = 0xFFFFu;
    uint16_t max_v = 0u;
    uint32_t overflow_cnt = 0u;
    uint32_t nonzero_cnt = 0u;
    uint32_t total_px = 0u;

    /* Stride-aware scan: sample every pixel for <=256K pixels, or dense deterministic grid for 12MP/50MP */
    const uint32_t step_y = (height > 512u) ? (height / 256u) : 1u;
    const uint32_t step_x = (width > 512u) ? (width / 256u) : 1u;
    for (uint32_t y = 0u; y < height; y += step_y) {
        const uint8_t *row = raw16_bytes + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < width; x += step_x) {
            const uint16_t px = rd_le16(row + static_cast<size_t>(x) * 2u);
            if (px < min_v) min_v = px;
            if (px > max_v) max_v = px;
            if (px > DIJUN_ULTRARAW_WHITE_LEVEL) {
                ++overflow_cnt;
            }
            if (px != 0u) {
                ++nonzero_cnt;
            }
            ++total_px;
        }
    }

    const bool ok = (total_px > 0u) && (overflow_cnt == 0u) && (nonzero_cnt > 0u);
    if (out_stats) {
        out_stats->valid = ok;
        out_stats->pixel_count = total_px;
        out_stats->min_val = (total_px > 0u) ? min_v : 0u;
        out_stats->max_val = max_v;
        out_stats->overflow_count = overflow_cnt;
        out_stats->nonzero_count = nonzero_cnt;
    }
    if (overflow_cnt > 0u) return -ERANGE;
    if (nonzero_cnt == 0u) return -EBADMSG;
    return 0;
}

int dijun_dng_validate_container(
    const uint8_t *dng_bytes,
    size_t dng_len,
    uint32_t expected_w,
    uint32_t expected_h,
    uint32_t expected_white_level,
    struct dijun_dng_validation_result *out_res)
{
    struct dijun_dng_validation_result local{};
    auto fail = [&](int rc, const char *reason) -> int {
        local.valid = false;
        dps_copy_str(local.error_reason, sizeof(local.error_reason), reason);
        if (out_res) *out_res = local;
        return rc;
    };

    if (!dng_bytes || dng_len < 16u) {
        return fail(-EBADMSG, "dng_too_short");
    }
    /* TIFF Little-Endian header: "II" + magic 42 (0x002A) + IFD0 offset */
    if (dng_bytes[0] != 'I' || dng_bytes[1] != 'I' || rd_le16(dng_bytes + 2u) != 42u) {
        return fail(-EBADMSG, "invalid_tiff_magic");
    }
    const uint32_t ifd0_off = rd_le32(dng_bytes + 4u);
    if (ifd0_off < 8u || static_cast<size_t>(ifd0_off) + 2u > dng_len) {
        return fail(-EBADMSG, "ifd0_offset_out_of_bounds");
    }

    const uint16_t entry_cnt = rd_le16(dng_bytes + ifd0_off);
    if (entry_cnt == 0u || entry_cnt > 128u) {
        return fail(-EBADMSG, "ifd0_entry_count_invalid");
    }
    const size_t ifd_end = static_cast<size_t>(ifd0_off) + 2u + static_cast<size_t>(entry_cnt) * 12u + 4u;
    if (ifd_end > dng_len) {
        return fail(-EBADMSG, "ifd0_truncated");
    }

    uint16_t prev_tag = 0u;
    for (uint16_t i = 0u; i < entry_cnt; ++i) {
        const uint8_t *e = dng_bytes + ifd0_off + 2u + static_cast<size_t>(i) * 12u;
        const uint16_t tag = rd_le16(e + 0u);
        const uint16_t typ = rd_le16(e + 2u);
        const uint32_t cnt = rd_le32(e + 4u);
        const uint32_t val = rd_le32(e + 8u);
        if (i > 0u && tag <= prev_tag) {
            return fail(-EBADMSG, "ifd0_tags_not_strictly_sorted");
        }
        prev_tag = tag;

        auto read_u32_scalar = [&]() -> uint32_t {
            if (typ == 3u /* SHORT */ && cnt == 1u) {
                return static_cast<uint32_t>(rd_le16(e + 8u));
            }
            return val;
        };

        switch (tag) {
        case 0x0100u: /* ImageWidth */
            local.width = read_u32_scalar();
            break;
        case 0x0101u: /* ImageLength */
            local.height = read_u32_scalar();
            break;
        case 0x0102u: /* BitsPerSample */
            local.bits_per_sample = static_cast<uint16_t>(read_u32_scalar());
            break;
        case 0x0103u: /* Compression */
            local.compression = static_cast<uint16_t>(read_u32_scalar());
            break;
        case 0x0106u: /* PhotometricInterpretation */
            local.photometric = static_cast<uint16_t>(read_u32_scalar());
            break;
        case 0x0111u: /* StripOffsets */
            local.strip_offset = read_u32_scalar();
            break;
        case 0x0117u: /* StripByteCounts */
            local.strip_byte_count = read_u32_scalar();
            break;
        case 0x828Du: /* CFARepeatPatternDim (2 SHORTs = {2,2}) */
            if (typ == 3u && cnt == 2u && rd_le16(e + 8u) == 2u && rd_le16(e + 10u) == 2u) {
                local.has_cfa_dim = true;
            }
            break;
        case 0x828Eu: /* CFAPattern (4 BYTEs inline) */
            if (typ == 1u && cnt == 4u) {
                memcpy(local.cfa_pattern, e + 8u, 4u);
                local.has_cfa_pattern = true;
            }
            break;
        case 0xC612u: /* DNGVersion (4 BYTEs inline) */
            if (typ == 1u && cnt == 4u) {
                memcpy(local.dng_version, e + 8u, 4u);
                local.has_dng_version = true;
            }
            break;
        case 0xC61Au: /* BlackLevel (4 LONGs out-of-line or 1 inline) */
            if (typ == 4u && cnt == 4u) {
                if (static_cast<size_t>(val) + 16u > dng_len) {
                    return fail(-EBADMSG, "black_level_oob");
                }
                for (size_t k = 0u; k < 4u; ++k) {
                    local.black_level[k] = rd_le32(dng_bytes + val + k * 4u);
                }
                local.has_black_level = true;
            } else if ((typ == 3u || typ == 4u) && cnt == 1u) {
                const uint32_t bl = read_u32_scalar();
                for (size_t k = 0u; k < 4u; ++k) local.black_level[k] = bl;
                local.has_black_level = true;
            }
            break;
        case 0xC61Du: /* WhiteLevel */
            if ((typ == 3u || typ == 4u) && cnt == 1u) {
                local.white_level = read_u32_scalar();
                local.has_white_level = true;
            }
            break;
        default:
            break;
        }
    }

    if (local.width < 2u || local.height < 2u || (local.width & 1u) != 0u || (local.height & 1u) != 0u) {
        return fail(-EBADMSG, "invalid_dng_dimensions");
    }
    if ((expected_w != 0u && local.width != expected_w) ||
        (expected_h != 0u && local.height != expected_h)) {
        return fail(-EBADMSG, "dng_dimension_mismatch");
    }
    if (local.bits_per_sample != 16u) {
        return fail(-EBADMSG, "bits_per_sample_not_16");
    }
    if (local.compression != 1u) {
        return fail(-EBADMSG, "compression_not_uncompressed");
    }
    if (local.photometric != 32803u /* CFA */) {
        return fail(-EBADMSG, "photometric_not_cfa");
    }
    if (!local.has_cfa_dim || !local.has_cfa_pattern) {
        return fail(-EBADMSG, "missing_cfa_metadata");
    }
    if (!local.has_dng_version || local.dng_version[0] < 1u ||
        (local.dng_version[0] == 1u && local.dng_version[1] < 4u)) {
        return fail(-EBADMSG, "dng_version_below_1_4");
    }
    if (!local.has_white_level || local.white_level == 0u || local.white_level > 65535u) {
        return fail(-EBADMSG, "missing_or_invalid_white_level");
    }
    if (expected_white_level != 0u && local.white_level != expected_white_level) {
        return fail(-EBADMSG, "white_level_mismatch");
    }
    if (!local.has_black_level) {
        return fail(-EBADMSG, "missing_black_level");
    }

    const uint64_t expected_strip = static_cast<uint64_t>(local.width) *
                                    static_cast<uint64_t>(local.height) * 2ULL;
    if (local.strip_byte_count < expected_strip) {
        return fail(-EBADMSG, "strip_byte_count_too_small");
    }
    if (static_cast<uint64_t>(local.strip_offset) + static_cast<uint64_t>(local.strip_byte_count) >
        static_cast<uint64_t>(dng_len)) {
        return fail(-EBADMSG, "strip_range_out_of_bounds");
    }

    local.valid = true;
    local.error_reason[0] = '\0';
    if (out_res) *out_res = local;
    return 0;
}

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
    struct dijun_dng_validation_result *out_verify)
{
    if (out_dng_len) *out_dng_len = 0u;
    if (out_verify) memset(out_verify, 0, sizeof(*out_verify));
    if (!is_rear_ultraraw_sensor(ohos_sensor_id)) {
        return -ENOTSUP;
    }
    if (!raw16_bytes || !out_dng_buf || !out_dng_len) {
        return -EINVAL;
    }

    struct dijun_ultraraw_sample_stats sstats{};
    int vrc = dijun_ultraraw_validate_raw16_samples(
        raw16_bytes, raw16_buf_bytes, width, height, row_stride_bytes, &sstats);
    if (vrc != 0) {
        return vrc;
    }

    struct dijun_dng_meta_info meta{};
    if (dng_meta) {
        meta = *dng_meta;
    } else {
        meta.cfa_pattern = 3u; /* RGGB */
    }
    if (meta.white_level == 0u || meta.white_level > DIJUN_ULTRARAW_WHITE_LEVEL) {
        meta.white_level = DIJUN_ULTRARAW_WHITE_LEVEL;
    }
    if (meta.black_level[0] == 0u && meta.black_level[1] == 0u &&
        meta.black_level[2] == 0u && meta.black_level[3] == 0u) {
        meta.black_level[0] = DIJUN_ULTRARAW_DEFAULT_BLACK;
        meta.black_level[1] = DIJUN_ULTRARAW_DEFAULT_BLACK;
        meta.black_level[2] = DIJUN_ULTRARAW_DEFAULT_BLACK;
        meta.black_level[3] = DIJUN_ULTRARAW_DEFAULT_BLACK;
    }

    size_t encoded_len = 0u;
    int erc = dijun_raw16_encode_bayer_dng(
        raw16_bytes, width, height, row_stride_bytes, &meta,
        out_dng_buf, out_dng_cap, &encoded_len);
    if (erc != 0) {
        return erc;
    }

    int drc = dijun_dng_validate_container(
        out_dng_buf, encoded_len, width, height, meta.white_level, out_verify);
    if (drc != 0) {
        return drc;
    }
    *out_dng_len = encoded_len;
    return 0;
}

/* ---- Pillar 4B: Two-Stage DPS (IPostProcService / IBGService) Session Manager ---- */

DijunDpsSessionManager::DijunDpsSessionManager()
    : max_pending_(DIJUN_DPS_MAX_PENDING_JOBS),
      default_timeout_ms_(DIJUN_DPS_DEFAULT_TIMEOUT_MS),
      next_job_id_(1ULL),
      cb_fn_(nullptr),
      cb_ctx_(nullptr)
{
    pthread_mutex_init(&mu_, nullptr);
    memset(jobs_, 0, sizeof(jobs_));
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        jobs_[i].owned_dmabuf_fd = -1;
        jobs_[i].owned_fence_fd = -1;
    }
    memset(&stats_, 0, sizeof(stats_));
    stats_.max_pending_limit = max_pending_;
    stats_.last_snapshot_availability = 1;
}

DijunDpsSessionManager::~DijunDpsSessionManager()
{
    Reset();
    pthread_mutex_destroy(&mu_);
}

void DijunDpsSessionManager::Configure(uint32_t max_pending, uint32_t default_timeout_ms)
{
    pthread_mutex_lock(&mu_);
    if (max_pending == 0u || max_pending > DIJUN_DPS_MAX_PENDING_JOBS) {
        max_pending_ = DIJUN_DPS_MAX_PENDING_JOBS;
    } else {
        max_pending_ = max_pending;
    }
    default_timeout_ms_ = (default_timeout_ms > 0u) ? default_timeout_ms : DIJUN_DPS_DEFAULT_TIMEOUT_MS;
    stats_.max_pending_limit = max_pending_;
    pthread_mutex_unlock(&mu_);
}

void DijunDpsSessionManager::SetCompletionCallback(dijun_dps_completion_fn fn, void *ctx)
{
    pthread_mutex_lock(&mu_);
    cb_fn_ = fn;
    cb_ctx_ = ctx;
    pthread_mutex_unlock(&mu_);
}

void DijunDpsSessionManager::CloseSlotFdsLocked(JobSlot &slot)
{
    if (slot.owned_dmabuf_fd >= 0) {
        close(slot.owned_dmabuf_fd);
        slot.owned_dmabuf_fd = -1;
        ++stats_.fds_owned_closed;
    }
    if (slot.owned_fence_fd >= 0) {
        close(slot.owned_fence_fd);
        slot.owned_fence_fd = -1;
        ++stats_.fds_owned_closed;
    }
}

void DijunDpsSessionManager::FillSnapshotLocked(
    const JobSlot &slot,
    struct dijun_dps_job_snapshot *out) const
{
    memset(out, 0, sizeof(*out));
    out->job_id = slot.job_id;
    out->frame_number = slot.frame_number;
    out->sensor_id = slot.sensor_id;
    out->state = slot.state;
    out->last_error = slot.last_error;
    out->submit_ms = slot.submit_ms;
    out->update_ms = slot.update_ms;
    out->deadline_ms = slot.deadline_ms;
    out->has_stage1_quickview = slot.has_stage1_quickview;
    out->has_stage2_output = slot.has_stage2_output;
    out->stage2_bytes = slot.stage2_bytes;
    dps_copy_str(out->image_name, sizeof(out->image_name), slot.image_name);
}

int DijunDpsSessionManager::FindSlotByImageOrFrameLocked(
    const char *image_name,
    uint32_t frame_number) const
{
    if (image_name && image_name[0]) {
        for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
            if (jobs_[i].occupied && is_active_dps_state(jobs_[i].state) &&
                strcmp(jobs_[i].image_name, image_name) == 0) {
                return static_cast<int>(i);
            }
        }
    }
    if (frame_number != 0u) {
        for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
            if (jobs_[i].occupied && is_active_dps_state(jobs_[i].state) &&
                jobs_[i].frame_number == frame_number) {
                return static_cast<int>(i);
            }
        }
    }
    return -1;
}

void DijunDpsSessionManager::Reset()
{
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        CloseSlotFdsLocked(jobs_[i]);
        jobs_[i].occupied = false;
        jobs_[i].state = DIJUN_DPS_JOB_FREE;
    }
    stats_.current_pending = 0u;
    pthread_mutex_unlock(&mu_);
}

int DijunDpsSessionManager::SubmitStage1Job(
    uint32_t frame_number,
    uint32_t sensor_id,
    const char *image_name,
    int owned_dmabuf_fd,
    int owned_fence_fd,
    uint64_t now_ms,
    uint32_t timeout_ms_override,
    uint64_t *out_job_id)
{
    if (out_job_id) *out_job_id = 0ULL;
    if (!image_name || !image_name[0]) {
        if (owned_dmabuf_fd >= 0) close(owned_dmabuf_fd);
        if (owned_fence_fd >= 0) close(owned_fence_fd);
        return -EINVAL;
    }
    const uint64_t ts_ms = now_ms ? now_ms : dps_mono_ms();

    pthread_mutex_lock(&mu_);
    if (stats_.current_pending >= max_pending_) {
        ++stats_.jobs_rejected_queue_full;
        pthread_mutex_unlock(&mu_);
        if (owned_dmabuf_fd >= 0) close(owned_dmabuf_fd);
        if (owned_fence_fd >= 0) close(owned_fence_fd);
        return -EBUSY;
    }

    int free_idx = -1;
    int oldest_terminal_idx = -1;
    uint64_t oldest_terminal_ms = ~0ULL;
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        if (!jobs_[i].occupied) {
            free_idx = static_cast<int>(i);
            break;
        }
        if (!is_active_dps_state(jobs_[i].state) && jobs_[i].update_ms < oldest_terminal_ms) {
            oldest_terminal_ms = jobs_[i].update_ms;
            oldest_terminal_idx = static_cast<int>(i);
        }
    }
    if (free_idx < 0) {
        free_idx = oldest_terminal_idx;
    }
    if (free_idx < 0) {
        ++stats_.jobs_rejected_queue_full;
        pthread_mutex_unlock(&mu_);
        if (owned_dmabuf_fd >= 0) close(owned_dmabuf_fd);
        if (owned_fence_fd >= 0) close(owned_fence_fd);
        return -EBUSY;
    }

    JobSlot &slot = jobs_[free_idx];
    CloseSlotFdsLocked(slot);
    memset(&slot, 0, sizeof(slot));
    slot.occupied = true;
    slot.job_id = next_job_id_++;
    slot.frame_number = frame_number;
    slot.sensor_id = sensor_id;
    slot.state = DIJUN_DPS_JOB_STAGE1_QUICKVIEW;
    slot.last_error = 0;
    slot.submit_ms = ts_ms;
    slot.update_ms = ts_ms;
    const uint32_t eff_to = timeout_ms_override ? timeout_ms_override : default_timeout_ms_;
    slot.deadline_ms = ts_ms + static_cast<uint64_t>(eff_to);
    slot.owned_dmabuf_fd = owned_dmabuf_fd;
    slot.owned_fence_fd = owned_fence_fd;
    if (owned_dmabuf_fd >= 0) ++stats_.fds_owned_acquired;
    if (owned_fence_fd >= 0) ++stats_.fds_owned_acquired;
    dps_copy_str(slot.image_name, sizeof(slot.image_name), image_name);

    ++stats_.jobs_submitted;
    ++stats_.current_pending;
    if (stats_.current_pending > stats_.peak_pending) {
        stats_.peak_pending = stats_.current_pending;
    }
    if (out_job_id) *out_job_id = slot.job_id;
    pthread_mutex_unlock(&mu_);
    return 0;
}

int DijunDpsSessionManager::MarkStage1QuickviewDelivered(uint64_t job_id, uint64_t now_ms)
{
    if (job_id == 0ULL) return -EINVAL;
    const uint64_t ts_ms = now_ms ? now_ms : dps_mono_ms();

    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        if (jobs_[i].occupied && jobs_[i].job_id == job_id) {
            if (!is_active_dps_state(jobs_[i].state)) {
                pthread_mutex_unlock(&mu_);
                return -EINVAL;
            }
            if (!jobs_[i].has_stage1_quickview) {
                jobs_[i].has_stage1_quickview = true;
                ++stats_.stage1_quickviews;
            }
            jobs_[i].state = DIJUN_DPS_JOB_STAGE2_PROCESSING;
            jobs_[i].update_ms = ts_ms;
            pthread_mutex_unlock(&mu_);
            return 0;
        }
    }
    pthread_mutex_unlock(&mu_);
    return -ENOENT;
}

int DijunDpsSessionManager::HandleBgEvent(const struct dijun_dps_event *ev, uint64_t now_ms)
{
    if (!ev) return -EINVAL;
    const uint64_t ts_ms = now_ms ? now_ms : dps_mono_ms();

    bool fire_cb = false;
    struct dijun_dps_job_snapshot snap{};
    dijun_dps_completion_fn cb_fn = nullptr;
    void *cb_ctx = nullptr;

    pthread_mutex_lock(&mu_);
    ++stats_.bg_events_received;

    if (ev->tx_code == 2u /* DIJUN_AIDL_TX_BG_CB_SNAPSHOT_AVAIL */) {
        stats_.last_snapshot_availability = ev->availability;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    const int idx = FindSlotByImageOrFrameLocked(ev->image_name, ev->frame_number);
    if (idx < 0) {
        pthread_mutex_unlock(&mu_);
        return -ENOENT;
    }

    JobSlot &slot = jobs_[idx];
    slot.update_ms = ts_ms;
    if (ev->tx_code == 1u /* notifyCallback */ || ev->tx_code == 3u /* notifyCallbackInfo */) {
        if (slot.state == DIJUN_DPS_JOB_STAGE1_QUICKVIEW) {
            slot.state = DIJUN_DPS_JOB_STAGE2_PROCESSING;
        }
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    if (ev->tx_code == 4u /* onCaptureCompleted */) {
        slot.state = DIJUN_DPS_JOB_COMPLETED;
        slot.has_stage2_output = true;
        slot.last_error = 0;
        if (ev->availability > 0) {
            slot.stage2_bytes = static_cast<size_t>(ev->availability);
        }
        CloseSlotFdsLocked(slot);
        if (stats_.current_pending > 0u) --stats_.current_pending;
        ++stats_.jobs_completed;
        const uint64_t lat = (ts_ms >= slot.submit_ms) ? (ts_ms - slot.submit_ms) : 0ULL;
        stats_.last_stage2_latency_ms = lat;
        if (lat > stats_.max_stage2_latency_ms) stats_.max_stage2_latency_ms = lat;
        FillSnapshotLocked(slot, &snap);
        cb_fn = cb_fn_;
        cb_ctx = cb_ctx_;
        fire_cb = (cb_fn != nullptr);
    } else if (ev->tx_code == 5u /* onCaptureFailed */) {
        slot.state = DIJUN_DPS_JOB_FAILED;
        slot.last_error = ev->status_code ? ev->status_code : -EIO;
        CloseSlotFdsLocked(slot);
        if (stats_.current_pending > 0u) --stats_.current_pending;
        ++stats_.jobs_failed;
        FillSnapshotLocked(slot, &snap);
        cb_fn = cb_fn_;
        cb_ctx = cb_ctx_;
        fire_cb = (cb_fn != nullptr);
    } else {
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }
    pthread_mutex_unlock(&mu_);

    if (fire_cb) {
        cb_fn(&snap, cb_ctx);
    }
    return 0;
}

uint32_t DijunDpsSessionManager::ReapExpiredJobs(uint64_t now_ms)
{
    const uint64_t ts_ms = now_ms ? now_ms : dps_mono_ms();
    struct dijun_dps_job_snapshot snaps[DIJUN_DPS_MAX_PENDING_JOBS];
    uint32_t reaped = 0u;
    dijun_dps_completion_fn cb_fn = nullptr;
    void *cb_ctx = nullptr;

    pthread_mutex_lock(&mu_);
    cb_fn = cb_fn_;
    cb_ctx = cb_ctx_;
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        if (jobs_[i].occupied && is_active_dps_state(jobs_[i].state) &&
            ts_ms >= jobs_[i].deadline_ms) {
            jobs_[i].state = DIJUN_DPS_JOB_TIMED_OUT;
            jobs_[i].last_error = -ETIMEDOUT;
            jobs_[i].update_ms = ts_ms;
            CloseSlotFdsLocked(jobs_[i]);
            if (stats_.current_pending > 0u) --stats_.current_pending;
            ++stats_.jobs_timed_out;
            FillSnapshotLocked(jobs_[i], &snaps[reaped]);
            ++reaped;
        }
    }
    pthread_mutex_unlock(&mu_);

    if (cb_fn) {
        for (uint32_t k = 0u; k < reaped; ++k) {
            cb_fn(&snaps[k], cb_ctx);
        }
    }
    return reaped;
}

uint32_t DijunDpsSessionManager::CancelAllPending(int32_t cancel_reason, uint64_t now_ms)
{
    const uint64_t ts_ms = now_ms ? now_ms : dps_mono_ms();
    struct dijun_dps_job_snapshot snaps[DIJUN_DPS_MAX_PENDING_JOBS];
    uint32_t canceled = 0u;
    dijun_dps_completion_fn cb_fn = nullptr;
    void *cb_ctx = nullptr;

    pthread_mutex_lock(&mu_);
    cb_fn = cb_fn_;
    cb_ctx = cb_ctx_;
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        if (jobs_[i].occupied && is_active_dps_state(jobs_[i].state)) {
            jobs_[i].state = DIJUN_DPS_JOB_CANCELED;
            jobs_[i].last_error = cancel_reason ? cancel_reason : -ECANCELED;
            jobs_[i].update_ms = ts_ms;
            CloseSlotFdsLocked(jobs_[i]);
            if (stats_.current_pending > 0u) --stats_.current_pending;
            ++stats_.jobs_canceled;
            FillSnapshotLocked(jobs_[i], &snaps[canceled]);
            ++canceled;
        }
    }
    pthread_mutex_unlock(&mu_);

    if (cb_fn) {
        for (uint32_t k = 0u; k < canceled; ++k) {
            cb_fn(&snaps[k], cb_ctx);
        }
    }
    return canceled;
}

bool DijunDpsSessionManager::GetJobSnapshot(
    uint64_t job_id,
    struct dijun_dps_job_snapshot *out_snap) const
{
    if (!out_snap || job_id == 0ULL) return false;
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < DIJUN_DPS_MAX_PENDING_JOBS; ++i) {
        if (jobs_[i].occupied && jobs_[i].job_id == job_id) {
            FillSnapshotLocked(jobs_[i], out_snap);
            pthread_mutex_unlock(&mu_);
            return true;
        }
    }
    pthread_mutex_unlock(&mu_);
    return false;
}

void DijunDpsSessionManager::GetStats(struct dijun_dps_stats *out_stats) const
{
    if (!out_stats) return;
    pthread_mutex_lock(&mu_);
    *out_stats = stats_;
    pthread_mutex_unlock(&mu_);
}

/* ---- Pillar 4C: <120ms Arbiter Handover Budget Coordinator ---- */

DijunArbiterHandoverCoordinator::DijunArbiterHandoverCoordinator()
    : budget_ms_(DIJUN_ARBITER_HANDOVER_BUDGET_MS),
      dps_mgr_(nullptr)
{
    pthread_mutex_init(&mu_, nullptr);
    memset(&stats_, 0, sizeof(stats_));
    stats_.budget_ms = budget_ms_;
}

DijunArbiterHandoverCoordinator::~DijunArbiterHandoverCoordinator()
{
    pthread_mutex_destroy(&mu_);
}

void DijunArbiterHandoverCoordinator::SetBudgetMs(uint32_t budget_ms)
{
    pthread_mutex_lock(&mu_);
    budget_ms_ = (budget_ms > 0u) ? budget_ms : DIJUN_ARBITER_HANDOVER_BUDGET_MS;
    stats_.budget_ms = budget_ms_;
    pthread_mutex_unlock(&mu_);
}

void DijunArbiterHandoverCoordinator::AttachDpsManager(DijunDpsSessionManager *dps_mgr)
{
    pthread_mutex_lock(&mu_);
    dps_mgr_ = dps_mgr;
    pthread_mutex_unlock(&mu_);
}

int DijunArbiterHandoverCoordinator::ExecutePauseExclusive(
    int (*yield_fn)(uint32_t budget_ms, uint64_t *out_elapsed_us, void *ctx),
    void *yield_ctx,
    uint64_t *out_total_us)
{
    if (out_total_us) *out_total_us = 0ULL;
    const uint64_t t0_us = dps_mono_us();

    pthread_mutex_lock(&mu_);
    const uint32_t budget_ms = budget_ms_;
    DijunDpsSessionManager *dps = dps_mgr_;
    pthread_mutex_unlock(&mu_);

    /* Flush/cancel pending DPS jobs BEFORE ISP yield so zero background callbacks race teardown */
    uint32_t canceled_dps = 0u;
    if (dps) {
        canceled_dps = dps->CancelAllPending(-ECANCELED, t0_us / 1000ULL);
    }

    int rc = 0;
    uint64_t backend_us = 0ULL;
    if (yield_fn) {
        rc = yield_fn(budget_ms, &backend_us, yield_ctx);
    }

    const uint64_t t1_us = dps_mono_us();
    const uint64_t total_us = (t1_us >= t0_us) ? (t1_us - t0_us) : backend_us;
    const bool within_budget = (total_us <= static_cast<uint64_t>(budget_ms) * 1000ULL);

    pthread_mutex_lock(&mu_);
    ++stats_.total_handovers;
    stats_.dps_jobs_canceled_total += canceled_dps;
    stats_.last_handover_us = total_us;
    if (total_us > stats_.max_handover_us) {
        stats_.max_handover_us = total_us;
    }
    if (within_budget && rc == 0) {
        ++stats_.budget_ok_count;
    } else if (!within_budget) {
        ++stats_.budget_exceeded_count;
    }
    pthread_mutex_unlock(&mu_);

    if (out_total_us) *out_total_us = total_us;
    if (rc != 0) return rc;
    return within_budget ? 0 : -ETIMEDOUT;
}

void DijunArbiterHandoverCoordinator::GetStats(struct dijun_handover_budget_stats *out) const
{
    if (!out) return;
    pthread_mutex_lock(&mu_);
    *out = stats_;
    pthread_mutex_unlock(&mu_);
}
