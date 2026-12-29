/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * b000046-r5 Track 2B Camera Front-Face Dual-Stream 1.25x Preview Zoom Gate
 *
 * Covers:
 *   1. DownsampleNv12Zoom() geometry & UV parity:
 *      - 1920x1440 (stride=2048) -> 1088x1088 (stride=1280) at zoom=100 vs zoom=125:
 *        * zoom=100: 1440x1440 ROI (roi_x=240, roi_y=0), bit-identical to DownsampleNv12()
 *        * zoom=125: 1152x1152 ROI (roi_x=384, roi_y=144), exact 1.25x magnification,
 *          outer margin outside [384..1535, 144..1295] 100% excluded on BOTH Y and UV planes
 *      - Zoom clamping (<100 -> 100, >400 -> 400) & 2x fast-path preservation at zoom=100
 *   2. SelectFrontFacePreviewZoomX100() strict isolation:
 *      - Returns 125u ONLY for sensor_id==1 square PREVIEW stream coexisting with a distinct
 *        1920x1440 streaming non-still/non-BLOB/non-video algorithm stream
 *      - Strictly returns 100u for regular front 1:1 photo, 4:3 photo, video, single preview,
 *        square+1920x1440 BLOB/VIDEO, target 1920x1440 itself, and ALL rear sensors (0/2/3/4)
 *   3. Global fd_delta == 0
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_client_session.h"
#include "cam_hal_types.h"
#include "cam_hfr_slmt_pipeline.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <vector>

#include "dijun_camera_daemon.cpp"

using namespace OHOS::HDI::Camera;

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK_R5(cond, msg)                                                       \
    do {                                                                           \
        if (cond) {                                                                \
            ++g_pass;                                                              \
        } else {                                                                   \
            ++g_fail;                                                              \
            fprintf(stderr, "[R5_CAM_ZOOM_FAIL] line=%d: %s\n", __LINE__, (msg));  \
        }                                                                          \
    } while (0)

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        ++n;
    }
    closedir(d);
    return n;
}

void measure_circle(const uint8_t *buf, uint32_t w, uint32_t h, uint32_t stride,
                    uint8_t thresh, int &span_x, int &span_y)
{
    int min_x = static_cast<int>(w), max_x = -1;
    int min_y = static_cast<int>(h), max_y = -1;
    for (uint32_t y = 0u; y < h; ++y) {
        const uint8_t *row = buf + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; ++x) {
            if (row[x] > thresh && row[x] < 245u) {
                if (static_cast<int>(x) < min_x) min_x = static_cast<int>(x);
                if (static_cast<int>(x) > max_x) max_x = static_cast<int>(x);
                if (static_cast<int>(y) < min_y) min_y = static_cast<int>(y);
                if (static_cast<int>(y) > max_y) max_y = static_cast<int>(y);
            }
        }
    }
    span_x = (max_x >= min_x) ? (max_x - min_x + 1) : 0;
    span_y = (max_y >= min_y) ? (max_y - min_y + 1) : 0;
}

void test_downsample_nv12_zoom_geometry()
{
    const uint32_t sw = 1920u, sh = 1440u, s_st = 2048u;
    const uint32_t dw = 1088u, dh = 1088u, d_st = 1280u;
    std::vector<uint8_t> src(static_cast<size_t>(s_st) * (sh + sh / 2u), 0u);
    std::vector<uint8_t> dst_leg(static_cast<size_t>(d_st) * (dh + dh / 2u), 0xAAu);
    std::vector<uint8_t> dst_100(static_cast<size_t>(d_st) * (dh + dh / 2u), 0xBBu);
    std::vector<uint8_t> dst_125(static_cast<size_t>(d_st) * (dh + dh / 2u), 0xCCu);
    std::vector<uint8_t> dst_low(static_cast<size_t>(d_st) * (dh + dh / 2u), 0xDDu);

    /* Outer margin outside 1152x1152 centered box [384..1535, 144..1295] marked Y=250, UV=(0x10,0xF0);
     * inner background marked Y=40, UV=(0x44,0xBB); centered circle radius=400 (diam=800) marked Y=200. */
    for (uint32_t y = 0u; y < sh; ++y) {
        uint8_t *row = src.data() + static_cast<size_t>(y) * s_st;
        for (uint32_t x = 0u; x < sw; ++x) {
            bool in_1152 = (x >= 384u && x < 1536u && y >= 144u && y < 1296u);
            if (!in_1152) {
                row[x] = 250u;
            } else {
                int32_t dx = static_cast<int32_t>(x) - 960;
                int32_t dy = static_cast<int32_t>(y) - 720;
                row[x] = (dx * dx + dy * dy <= 400 * 400) ? 200u : 40u;
            }
        }
    }
    uint8_t *suv = src.data() + static_cast<size_t>(s_st) * sh;
    for (uint32_t y = 0u; y < sh / 2u; ++y) {
        uint8_t *row = suv + static_cast<size_t>(y) * s_st;
        for (uint32_t x = 0u; x < sw; x += 2u) {
            bool in_1152 = (x >= 384u && x < 1536u && y >= 72u && y < 648u);
            row[x]      = in_1152 ? 0x44u : 0x10u;
            row[x + 1u] = in_1152 ? 0xBBu : 0xF0u;
        }
    }

    DownsampleNv12(src.data(), sw, sh, dst_leg.data(), dw, dh, s_st, d_st);
    DownsampleNv12Zoom(src.data(), sw, sh, dst_100.data(), dw, dh, s_st, d_st, 100u);
    DownsampleNv12Zoom(src.data(), sw, sh, dst_low.data(), dw, dh, s_st, d_st, 50u);
    DownsampleNv12Zoom(src.data(), sw, sh, dst_125.data(), dw, dh, s_st, d_st, 125u);

    /* Compare active pixels only (padding bytes between dw..d_st untouched) */
    bool eq_100 = true;
    bool eq_low = true;
    for (uint32_t y = 0u; y < dh && eq_100; ++y) {
        if (memcmp(dst_leg.data() + static_cast<size_t>(y) * d_st,
                   dst_100.data() + static_cast<size_t>(y) * d_st, dw) != 0) eq_100 = false;
        if (memcmp(dst_leg.data() + static_cast<size_t>(y) * d_st,
                   dst_low.data() + static_cast<size_t>(y) * d_st, dw) != 0) eq_low = false;
    }
    for (uint32_t y = 0u; y < dh / 2u && eq_100; ++y) {
        size_t off = static_cast<size_t>(d_st) * dh + static_cast<size_t>(y) * d_st;
        if (memcmp(dst_leg.data() + off, dst_100.data() + off, dw) != 0) eq_100 = false;
        if (memcmp(dst_leg.data() + off, dst_low.data() + off, dw) != 0) eq_low = false;
    }
    TCHECK_R5(eq_100 && eq_low,
              "G1: zoom=100 and clamped zoom=50 are bit-identical to legacy DownsampleNv12");

    int sx100 = 0, sy100 = 0, sx125 = 0, sy125 = 0;
    measure_circle(dst_100.data(), dw, dh, d_st, 120u, sx100, sy100);
    measure_circle(dst_125.data(), dw, dh, d_st, 120u, sx125, sy125);
    /* zoom=100: 800 * 1088 / 1440 = 604.4 px; zoom=125: 800 * 1088 / 1152 = 755.5 px (exact 1.25x!) */
    TCHECK_R5(sx100 >= 602 && sx100 <= 608 && sy100 >= 602 && sy100 <= 608 && abs(sx100 - sy100) <= 2,
              "G2: zoom=100 preserves exact 1440x1440 centered crop (circle ~604x604)");
    TCHECK_R5(sx125 >= 752 && sx125 <= 760 && sy125 >= 752 && sy125 <= 760 && abs(sx125 - sy125) <= 2,
              "G3: zoom=125 tightens centered crop to 1152x1152 (circle ~756x756, exact 1.25x)");

    /* Verify zoom=100 STILL sees the outer 250 border, while zoom=125 excludes 100% of outer 250/0x10 border! */
    TCHECK_R5(dst_100[0] == 250u && dst_100[static_cast<size_t>(dh - 1u) * d_st + (dw - 1u)] == 250u,
              "G4: zoom=100 includes outer border outside 1152x1152");

    bool any_outer_y_125 = false;
    for (uint32_t y = 0u; y < dh && !any_outer_y_125; ++y) {
        const uint8_t *row = dst_125.data() + static_cast<size_t>(y) * d_st;
        for (uint32_t x = 0u; x < dw; ++x) {
            if (row[x] >= 245u) { any_outer_y_125 = true; break; }
        }
    }
    bool all_inner_uv_125 = true;
    const uint8_t *duv125 = dst_125.data() + static_cast<size_t>(d_st) * dh;
    for (uint32_t y = 0u; y < dh / 2u && all_inner_uv_125; ++y) {
        const uint8_t *row = duv125 + static_cast<size_t>(y) * d_st;
        for (uint32_t x = 0u; x < dw; x += 2u) {
            if (row[x] != 0x44u || row[x + 1u] != 0xBBu) {
                all_inner_uv_125 = false;
                break;
            }
        }
    }
    TCHECK_R5(!any_outer_y_125 && all_inner_uv_125,
              "G5: zoom=125 strictly stays inside [384..1535, 144..1295] on BOTH Y and UV planes");

    /* 4K -> 1080p exact 2x fast-path remains intact at zoom=100 */
    const uint32_t fw = 64u, fh = 32u;
    std::vector<uint8_t> fsrc(fw * fh * 3u / 2u, 0x33u);
    std::vector<uint8_t> fdst1((fw / 2u) * (fh / 2u) * 3u / 2u, 0u);
    std::vector<uint8_t> fdst2((fw / 2u) * (fh / 2u) * 3u / 2u, 0u);
    DownsampleNv12(fsrc.data(), fw, fh, fdst1.data(), fw / 2u, fh / 2u);
    DownsampleNv12Zoom(fsrc.data(), fw, fh, fdst2.data(), fw / 2u, fh / 2u, 0u, 0u, 100u);
    TCHECK_R5(fdst1 == fdst2, "G6: exact 2x fast-path unchanged at zoom=100");
}

void test_front_face_dual_stream_isolation()
{
    /* Positive 1: Live FaceAuth signature (sensor=1, id=1 1088x1088 PREVIEW + id=2 1920x1440 PREVIEW) */
    const FrontFaceStreamDesc face_pair_prev[2] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 1920u, 1440u, DIJUN_STREAM_INTENT_PREVIEW, false },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, face_pair_prev[0], face_pair_prev, 2u) == 125u,
              "I1: front face enroll (1088x1088 + 1920x1440 YUV) activates 125u on 1088x1088");
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, face_pair_prev[1], face_pair_prev, 2u) == 100u,
              "I2: front face enroll keeps 1920x1440 algo stream at 100u (zero crop)");

    /* Positive 2: Coexisting 1920x1440 ANALYZE (intent=4) stream also activates 125u */
    const FrontFaceStreamDesc face_pair_analyze[2] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 1920u, 1440u, 4, false },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, face_pair_analyze[0], face_pair_analyze, 2u) == 125u,
              "I3: front face enroll (1088x1088 + 1920x1440 ANALYZE) activates 125u");

    /* Negative 1: Normal front 1:1 selfie photo (1088x1088 PREVIEW + 3072x3072 BLOB STILL) -> 100u */
    const FrontFaceStreamDesc selfie_1to1[2] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 3072u, 3072u, DIJUN_STREAM_INTENT_STILL_CAPTURE, true },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, selfie_1to1[0], selfie_1to1, 2u) == 100u,
              "I4: normal front 1:1 selfie photo strictly stays 100u");

    /* Negative 2: Single front 1088x1088 stream alone -> 100u */
    const FrontFaceStreamDesc single_sq[1] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, single_sq[0], single_sq, 1u) == 100u,
              "I5: single front 1088x1088 preview alone strictly stays 100u");

    /* Negative 3: Normal front 4:3 selfie photo (1920x1440 PREVIEW + 4096x3072 BLOB) -> 100u */
    const FrontFaceStreamDesc selfie_4to3[2] = {
        { 1, 1920u, 1440u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 4096u, 3072u, DIJUN_STREAM_INTENT_STILL_CAPTURE, true },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, selfie_4to3[0], selfie_4to3, 2u) == 100u,
              "I6: normal front 4:3 selfie photo strictly stays 100u");

    /* Negative 4: Normal front video (1920x1080 PREVIEW + 1920x1080 VIDEO) -> 100u */
    const FrontFaceStreamDesc front_video[2] = {
        { 1, 1920u, 1080u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 1920u, 1080u, DIJUN_STREAM_INTENT_VIDEO, false },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, front_video[0], front_video, 2u) == 100u,
              "I7: normal front video strictly stays 100u");

    /* Negative 5: Square preview + 1920x1440 STILL_CAPTURE/BLOB -> 100u */
    const FrontFaceStreamDesc sq_plus_still[2] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 1920u, 1440u, DIJUN_STREAM_INTENT_STILL_CAPTURE, true },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, sq_plus_still[0], sq_plus_still, 2u) == 100u,
              "I8: front 1088x1088 + 1920x1440 STILL/BLOB photo strictly stays 100u");

    /* Negative 6: Square preview + 1920x1440 VIDEO -> 100u */
    const FrontFaceStreamDesc sq_plus_video[2] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 1920u, 1440u, DIJUN_STREAM_INTENT_VIDEO, false },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, sq_plus_video[0], sq_plus_video, 2u) == 100u,
              "I9: front 1088x1088 + 1920x1440 VIDEO strictly stays 100u");

    /* Negative 7: Rear cameras (sensor_id = 0, 2, 3, 4) even with identical dual streams -> 100u */
    const uint32_t rear_ids[] = { 0u, 2u, 3u, 4u, 5u };
    for (uint32_t sid : rear_ids) {
        TCHECK_R5(SelectFrontFacePreviewZoomX100(sid, face_pair_prev[0], face_pair_prev, 2u) == 100u,
                  "I10: non-front sensor_id strictly stays 100u");
    }

    /* Negative 8: Front square + non-1920x1440 sibling (e.g. 1280x960) -> 100u */
    const FrontFaceStreamDesc sq_plus_1280[2] = {
        { 1, 1088u, 1088u, DIJUN_STREAM_INTENT_PREVIEW, false },
        { 2, 1280u, 960u, DIJUN_STREAM_INTENT_PREVIEW, false },
    };
    TCHECK_R5(SelectFrontFacePreviewZoomX100(1u, sq_plus_1280[0], sq_plus_1280, 2u) == 100u,
              "I11: front 1088x1088 + 1280x960 (non-1920x1440) strictly stays 100u");
}

} // namespace

int main()
{
    int fd0 = count_open_fds();
    test_downsample_nv12_zoom_geometry();
    test_front_face_dual_stream_isolation();
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    TCHECK_R5(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_B000046_R5_FRONT_FACE_ZOOM pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
