/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_dijun_vpu_ondevice_bench_host.c - Host-Side 3-Mode Sanitizer Unit Tests
 * (Normal / ASan+UBSan+LSan / TSan) for Dijun VPU On-Device Benchmark Suite
 *
 * Task: MOD03-VPU-ONDEVICE-BENCH-SUITE (offline build)
 *
 * Covers:
 *   1. Exact PSNR math verification (8-bit NV12, 10-bit P010, 720x1280 non-64B)
 *   2. Anti-zero / anti-flat-gray / anti-all-green pixel rejection
 *   3. HEVC/H.264 SPS VUI + NAL 39 CUVA HDR Vivid SEI bitstream parser
 *      (including EPB 00 00 03 unescaping and real 4K P010 generated bitstream)
 *   4. Annex-B & IVF demuxer + .ref loader validation on all 11 generated streams
 *   5. /proc/interrupts parser, bridge diag parser & 5-fold anti-cheat gates
 *   6. 6-worker (4 VDEC + 2 VENC) pthread_barrier concurrent stress + fd_delta==0
 *   7. Structured JSON report generation (validated by host Python json.loads)
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_ondevice_bench_utils.h"
#include "dijun_vpu_ohos_abi.h"
#include "dijun_vpu_realplayer_test.h"
#include "dijun_vpu_realplayer_rp8_streams.h"
#include "../vpu_hw_core/dijun_vpu_proto_v2.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_passed++;                                                        \
        } else {                                                               \
            g_failed++;                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* ---- Test 1: Exact PSNR Math (NV12 720x1280 non-64B & 10-bit P010) ---- */
static void test_psnr_math(void)
{
    const uint32_t w = 720u, h = 1280u;
    const uint32_t stride = 768u; /* 64B aligned > 720 */
    const uint32_t slice_h = 1280u;
    const size_t sz = (size_t)stride * slice_h * 3u / 2u;

    uint8_t *a = (uint8_t *)calloc(1u, sz);
    uint8_t *b = (uint8_t *)calloc(1u, sz);
    CHECK(a != NULL && b != NULL, "alloc 720x1280 NV12 buffers");
    if (!a || !b) { free(a); free(b); return; }

    dijun_bench_gen_yuv_frame(a, w, h, stride, slice_h, DIJUN_BENCH_FMT_NV12, 3u);
    memcpy(b, a, sz);

    struct dijun_psnr_result pr;
    int rc = dijun_bench_compute_psnr_frames(a, sz, stride, slice_h, b, sz, stride, slice_h,
                                             w, h, DIJUN_BENCH_FMT_NV12, 2u, &pr);
    CHECK(rc == 0 && pr.compared == 1, "NV12 identical PSNR ran");
    CHECK(pr.psnr_yuv_db >= 99.0 && pr.mse_y == 0.0, "NV12 identical PSNR >= 99 dB");

    /* Add exact +2 delta to every active Y pixel (keeping values in [16..235]) */
    for (uint32_t y = 0u; y < h; y++) {
        for (uint32_t x = 0u; x < w; x++) {
            uint8_t v = a[(size_t)y * stride + x];
            b[(size_t)y * stride + x] = (v <= 253u) ? (uint8_t)(v + 2u) : (uint8_t)(v - 2u);
        }
    }
    rc = dijun_bench_compute_psnr_frames(a, sz, stride, slice_h, b, sz, stride, slice_h,
                                         w, h, DIJUN_BENCH_FMT_NV12, 2u, &pr);
    double expected_8b = 20.0 * log10(255.0 / 2.0); /* 42.1102 dB */
    CHECK(rc == 0 && fabs(pr.psnr_y_db - expected_8b) < 0.05, "NV12 +2 delta PSNR == 42.11 dB");

    /* Add large +32 error -> must fall well below 35 dB */
    for (uint32_t y = 0u; y < h; y++) {
        for (uint32_t x = 0u; x < w; x++) {
            uint8_t v = a[(size_t)y * stride + x];
            b[(size_t)y * stride + x] = (v <= 220u) ? (uint8_t)(v + 32u) : (uint8_t)(v - 32u);
        }
    }
    rc = dijun_bench_compute_psnr_frames(a, sz, stride, slice_h, b, sz, stride, slice_h,
                                         w, h, DIJUN_BENCH_FMT_NV12, 2u, &pr);
    double expected_low = 20.0 * log10(255.0 / 32.0); /* 18.0278 dB */
    CHECK(rc == 0 && fabs(pr.psnr_y_db - expected_low) < 0.05 && pr.psnr_y_db < 35.0,
          "NV12 +32 error PSNR == 18.03 dB < 35 dB");

    free(a);
    free(b);

    /* 10-bit MSB P010 exact PSNR test */
    const uint32_t pw = 640u, ph = 360u, pstride = 1280u;
    const size_t psz = (size_t)pstride * ph * 3u / 2u;
    uint8_t *pa = (uint8_t *)calloc(1u, psz);
    uint8_t *pb = (uint8_t *)calloc(1u, psz);
    CHECK(pa != NULL && pb != NULL, "alloc P010 buffers");
    if (!pa || !pb) { free(pa); free(pb); return; }

    dijun_bench_gen_yuv_frame(pa, pw, ph, pstride, ph, DIJUN_BENCH_FMT_P010, 7u);
    memcpy(pb, pa, psz);
    uint16_t *pa16 = (uint16_t *)(void *)pa;
    uint16_t *pb16 = (uint16_t *)(void *)pb;
    for (uint32_t y = 0u; y < ph; y++) {
        for (uint32_t x = 0u; x < pw; x++) {
            uint32_t c = (pa16[(size_t)y * (pstride / 2u) + x] >> 6) & 0x3FFu;
            uint32_t nc = (c <= 1019u) ? (c + 4u) : (c - 4u);
            pb16[(size_t)y * (pstride / 2u) + x] = (uint16_t)(nc << 6);
        }
    }
    rc = dijun_bench_compute_psnr_frames(pa, psz, pstride, ph, pb, psz, pstride, ph,
                                         pw, ph, DIJUN_BENCH_FMT_P010, 2u, &pr);
    double expected_10b = 20.0 * log10(1023.0 / 4.0); /* 48.1563 dB */
    CHECK(rc == 0 && fabs(pr.psnr_y_db - expected_10b) < 0.05, "P010 +4 code PSNR == 48.16 dB");
    free(pa);
    free(pb);
}

/* ---- Test 2: Anti-Zero / Anti-Flat-Gray / Anti-All-Green Rejection ---- */
static void test_frame_quality_rejection(void)
{
    const uint32_t w = 320u, h = 240u, stride = 320u;
    const size_t sz = (size_t)stride * h * 3u / 2u;
    uint8_t *buf = (uint8_t *)calloc(1u, sz);
    CHECK(buf != NULL, "alloc quality test buffer");
    if (!buf) return;

    struct dijun_frame_quality q;
    /* 1. All-zero frame (also YUV 0/0/0 green) */
    CHECK(dijun_bench_check_frame_quality(buf, sz, w, h, stride, h, DIJUN_BENCH_FMT_NV12, &q) == 0,
          "check all-zero frame");
    CHECK(q.is_all_zero == 1 && q.valid == 0, "all-zero frame rejected");

    /* 2. Flat gray frame (Y=128, UV=128) */
    memset(buf, 128, sz);
    CHECK(dijun_bench_check_frame_quality(buf, sz, w, h, stride, h, DIJUN_BENCH_FMT_NV12, &q) == 0,
          "check flat-gray frame");
    CHECK(q.is_flat_gray == 1 && q.valid == 0, "flat-gray frame rejected");

    /* 3a. All-green saturated frame (U=28, V=20) */
    for (size_t i = 0u; i < (size_t)stride * h; i++) buf[i] = (uint8_t)(120u + (i % 40u));
    for (size_t i = (size_t)stride * h; i + 1u < sz; i += 2u) {
        buf[i] = 28u;
        buf[i + 1u] = 20u;
    }
    CHECK(dijun_bench_check_frame_quality(buf, sz, w, h, stride, h, DIJUN_BENCH_FMT_NV12, &q) == 0,
          "check all-green frame");
    CHECK(q.is_all_green == 1 && q.valid == 0, "all-green frame rejected");

    /* 3b. Zero-UV green frame (active Y texture, UV plane all zeros) */
    dijun_bench_gen_yuv_frame(buf, w, h, stride, h, DIJUN_BENCH_FMT_NV12, 11u);
    memset(buf + (size_t)stride * h, 0, sz - (size_t)stride * h);
    CHECK(dijun_bench_check_frame_quality(buf, sz, w, h, stride, h, DIJUN_BENCH_FMT_NV12, &q) == 0,
          "check zero-UV green frame");
    CHECK(q.is_all_green == 1 && q.valid == 0, "zero-UV green frame rejected");

    /* 4. Valid synthetic NV12 texture */
    dijun_bench_gen_yuv_frame(buf, w, h, stride, h, DIJUN_BENCH_FMT_NV12, 11u);
    CHECK(dijun_bench_check_frame_quality(buf, sz, w, h, stride, h, DIJUN_BENCH_FMT_NV12, &q) == 0,
          "check valid NV12 frame");
    CHECK(q.valid == 1 && q.std_y >= DIJUN_BENCH_MIN_STD_Y_8BIT, "valid NV12 frame passes");
    free(buf);

    /* 5. Valid synthetic P010 texture */
    const uint32_t pstride = 640u;
    const size_t psz = (size_t)pstride * h * 3u / 2u;
    uint8_t *pbuf = (uint8_t *)calloc(1u, psz);
    CHECK(pbuf != NULL, "alloc P010 quality buffer");
    if (!pbuf) return;
    dijun_bench_gen_yuv_frame(pbuf, w, h, pstride, h, DIJUN_BENCH_FMT_P010, 5u);
    CHECK(dijun_bench_check_frame_quality(pbuf, psz, w, h, pstride, h, DIJUN_BENCH_FMT_P010, &q) == 0,
          "check valid P010 frame");
    CHECK(q.valid == 1 && q.std_y >= DIJUN_BENCH_MIN_STD_Y_10BIT, "valid P010 frame passes");
    free(pbuf);
}

/* ---- Test 3: HEVC SPS VUI & NAL 39 CUVA HDR Vivid SEI Auditor ---- */
static void test_hdr_vivid_bitstream_audit(const char *streams_dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/dec_4k60_hevc_p010.h265", streams_dir);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    CHECK(dijun_bench_read_entire_file(path, &raw, &raw_len) == 0 && raw_len > 1024u,
          "read real dec_4k60_hevc_p010.h265");
    if (!raw) return;

    struct dijun_bs_hdr_audit ha;
    CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_HEVC, raw, raw_len, &ha) == 0,
          "audit real 4K P010 HEVC stream");
    CHECK(ha.has_sps == 1 && ha.has_pps == 1 && ha.has_idr == 1, "4K P010 has SPS/PPS/IDR");
    CHECK(ha.parsed_w == 3840u && ha.parsed_h == 2160u && ha.bit_depth == 10u,
          "4K P010 SPS dims=3840x2160 bit_depth=10");
    CHECK(ha.vui_present == 1 && ha.color_primaries == 9u &&
          ha.transfer_characteristics == 18u && ha.matrix_coeffs == 9u,
          "4K P010 VUI BT.2020/HLG (9/18/9)");
    CHECK(ha.has_cuva_hdr_vivid_sei == 0, "baseline 4K P010 stream has no CUVA SEI yet");

    /* Construct synthetic HEVC NAL 39 PREFIX_SEI carrying ITU-T T.35 CUVA HDR Vivid
     * with embedded emulation-prevention byte (00 00 03 01) inside payload */
    static const uint8_t k_cuva_sei_nal[] = {
        0x00, 0x00, 0x00, 0x01,
        0x4E, 0x01,                   /* HEVC NAL type 39 (PREFIX_SEI), tid=1 */
        0x04,                         /* payloadType = 4 (user_data_registered_itu_t_t35) */
        0x0A,                         /* payloadSize = 10 unescaped bytes */
        0x26,                         /* country_code = 0x26 (China) */
        0x00, 0x04,                   /* terminal_provider_code = 0x0004 (CUVA) */
        0x00, 0x05,                   /* terminal_provider_oriented_code = 0x0005 (HDR Vivid) */
        0x00, 0x00, 0x03, 0x01,       /* EPB escaped 0x00, 0x00, 0x01 */
        0x55, 0xAA,                   /* remaining 2 bytes */
        0x80                          /* rbsp_trailing_bits */
    };
    size_t combined_len = sizeof(k_cuva_sei_nal) + 2048u;
    if (combined_len > sizeof(k_cuva_sei_nal) + raw_len) combined_len = sizeof(k_cuva_sei_nal) + raw_len;
    uint8_t *combo = (uint8_t *)malloc(combined_len);
    CHECK(combo != NULL, "alloc combo HDR Vivid buffer");
    if (combo) {
        size_t head = combined_len - sizeof(k_cuva_sei_nal);
        memcpy(combo, raw, head);
        memcpy(combo + head, k_cuva_sei_nal, sizeof(k_cuva_sei_nal));
        CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_HEVC, combo, combined_len, &ha) == 0,
              "audit combo HDR Vivid bitstream");
        CHECK(ha.vui_present == 1 && ha.color_primaries == 9u && ha.transfer_characteristics == 18u,
              "combo keeps BT.2020 HLG VUI");
        CHECK(ha.has_nal39_prefix_sei == 1 && ha.has_cuva_hdr_vivid_sei == 1,
              "combo detects NAL 39 CUVA HDR Vivid SEI");
        CHECK(ha.cuva_payload_len == 10u && ha.cuva_payload[0] == 0x26u &&
              ha.cuva_payload[2] == 0x04u && ha.cuva_payload[4] == 0x05u &&
              ha.cuva_payload[7] == 0x01u,
              "CUVA payload unescaped EPB cleanly");
        free(combo);
    }
    free(raw);

    /* Non-CUVA (US 0xB5) T.35 SEI must NOT pass CUVA HDR Vivid check */
    static const uint8_t k_non_cuva_sei[] = {
        0x00, 0x00, 0x00, 0x01, 0x4E, 0x01, 0x04, 0x05,
        0xB5, 0x00, 0x3C, 0x00, 0x01, 0x80
    };
    CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_HEVC, k_non_cuva_sei,
                                          sizeof(k_non_cuva_sei), &ha) == 0,
          "audit non-CUVA SEI");
    CHECK(ha.has_nal39_prefix_sei == 1 && ha.has_cuva_hdr_vivid_sei == 0,
          "non-CUVA 0xB5 SEI rejected as CUVA");

    /* Also verify H.264 SPS parser on real 1080p60 stream */
    snprintf(path, sizeof(path), "%s/dec_1080p60_h264.h264", streams_dir);
    raw = NULL; raw_len = 0u;
    if (dijun_bench_read_entire_file(path, &raw, &raw_len) == 0) {
        CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_AVC, raw, raw_len, &ha) == 0,
              "audit real 1080p60 H264");
        CHECK(ha.has_sps == 1 && ha.parsed_w == 1920u && ha.parsed_h == 1080u && ha.bit_depth == 8u,
              "H264 SPS parsed_w=1920 parsed_h=1080");
        free(raw);
    } else {
        CHECK(0, "read dec_1080p60_h264.h264");
    }
}

/* ---- Test 4: Demuxer & .ref Validation Across All 11 Real Streams ---- */
static void test_all_11_streams_and_refs(const char *streams_dir)
{
    struct item_expect {
        const char *bs;
        const char *ref;
        enum dijun_bench_codec codec;
        enum dijun_bench_container cont;
        uint32_t w, h, fps, frames, bd;
    };
    static const struct item_expect k_all[] = {
        { "dec_720x1280_h264.h264",  "dec_720x1280_h264.ref",  DIJUN_BENCH_CODEC_AVC,  DIJUN_BENCH_CONT_ANNEXB,  720u, 1280u, 60u, 60u,  8u },
        { "dec_720x1280_hevc.h265",  "dec_720x1280_hevc.ref",  DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB,  720u, 1280u, 60u, 60u,  8u },
        { "dec_1080p60_h264.h264",   "dec_1080p60_h264.ref",   DIJUN_BENCH_CODEC_AVC,  DIJUN_BENCH_CONT_ANNEXB, 1920u, 1080u, 60u, 60u,  8u },
        { "dec_1080p60_hevc.h265",   "dec_1080p60_hevc.ref",   DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 1920u, 1080u, 60u, 60u,  8u },
        { "dec_1080p60_vp9.ivf",     "dec_1080p60_vp9.ref",    DIJUN_BENCH_CODEC_VP9,  DIJUN_BENCH_CONT_IVF,    1920u, 1080u, 60u, 60u,  8u },
        { "dec_1080p60_av1.ivf",     "dec_1080p60_av1.ref",    DIJUN_BENCH_CODEC_AV1,  DIJUN_BENCH_CONT_IVF,    1920u, 1080u, 60u, 60u,  8u },
        { "dec_4k60_hevc_8bit.h265", "dec_4k60_hevc_8bit.ref", DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 3840u, 2160u, 60u, 60u,  8u },
        { "dec_4k60_hevc_p010.h265", "dec_4k60_hevc_p010.ref", DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 3840u, 2160u, 60u, 60u, 10u },
        { "dec_8k30_hevc.h265",      "dec_8k30_hevc.ref",      DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 7680u, 4320u, 30u, 30u,  8u },
        { "dec_8k30_vp9.ivf",        "dec_8k30_vp9.ref",       DIJUN_BENCH_CODEC_VP9,  DIJUN_BENCH_CONT_IVF,    7680u, 4320u, 30u, 30u,  8u },
        { "dec_8k30_av1.ivf",        "dec_8k30_av1.ref",       DIJUN_BENCH_CODEC_AV1,  DIJUN_BENCH_CONT_IVF,    7680u, 4320u, 30u, 30u,  8u },
    };

    for (size_t i = 0u; i < sizeof(k_all) / sizeof(k_all[0]); i++) {
        char p[512];
        uint8_t *raw = NULL;
        size_t raw_len = 0u;
        snprintf(p, sizeof(p), "%s/%s", streams_dir, k_all[i].bs);
        CHECK(dijun_bench_read_entire_file(p, &raw, &raw_len) == 0 && raw_len > 0u, k_all[i].bs);
        if (!raw) continue;

        struct dijun_bitstream_au_list aus;
        int rc = (k_all[i].cont == DIJUN_BENCH_CONT_IVF)
                     ? dijun_bench_parse_ivf(raw, raw_len, &aus)
                     : dijun_bench_parse_annexb(raw, raw_len, k_all[i].codec, k_all[i].fps, &aus);
        CHECK(rc == 0 && aus.count == k_all[i].frames, "AU count matches manifest");
        CHECK(aus.count > 0u && aus.items[0].is_keyframe == 1, "AU[0] is keyframe");
        size_t max_au = 0u;
        for (size_t j = 0u; j < aus.count; j++) {
            CHECK(aus.items[j].offset + aus.items[j].length <= raw_len, "AU bounds valid");
            if (aus.items[j].length > max_au) max_au = aus.items[j].length;
        }
        CHECK(max_au > 0u && max_au <= 4u * 1024u * 1024u, "max AU <= 4 MiB");
        dijun_bench_free_au_list(&aus);
        free(raw);

        snprintf(p, sizeof(p), "%s/%s", streams_dir, k_all[i].ref);
        struct dijun_ref_baseline ref;
        CHECK(dijun_bench_load_ref_file(p, &ref) == 0, k_all[i].ref);
        CHECK(ref.width == k_all[i].w && ref.height == k_all[i].h &&
              ref.bit_depth == k_all[i].bd && ref.total_frames == k_all[i].frames &&
              ref.num_samples == 3u,
              "ref header matches stream geometry");
        double std_floor = (k_all[i].bd == 10u) ? DIJUN_BENCH_MIN_STD_Y_10BIT : DIJUN_BENCH_MIN_STD_Y_8BIT;
        CHECK(ref.samples[0].ref_std_y >= std_floor, "ref sample std_y healthy");
        dijun_bench_free_ref_file(&ref);
    }
}

/* ---- Test 5: IRQ Parser, Bridge Diag & Five-Fold Anti-Cheat Evaluator ---- */
static void test_irqs_diag_and_five_gates(void)
{
    const char *fake_irqs =
        "           CPU0       CPU1       CPU2       CPU3\n"
        " 42:       1000       2000        500        100     GICv3 102 Level     ufs\n"
        " 88:        120        340         50         90     GICv3 211 Level     xring_vdec_vcmd\n"
        " 89:         10         20         30         40     GICv3 212 Level     xring_venc_vc8000e\n"
        " 90:       9999       9999          0          0     GICv3 250 Level     mali_gpu\n";
    uint64_t irq_total = 0ULL;
    uint32_t irq_lines = 0u;
    CHECK(dijun_bench_parse_vpu_irqs_text(fake_irqs, &irq_total, &irq_lines) == 0, "parse interrupts");
    CHECK(irq_lines == 2u && irq_total == 700ULL, "VPU IRQs == 700 across 2 lines (ignoring ufs/gpu)");

    const char *fake_diag =
        "[boot] hw_vdec=1 hw_venc=1 sw_fallback_frames=0 zerocopy_dec_frames=120 zerocopy_enc_frames=60\n"
        "[tick] sw_fallback_frames=0 zerocopy_dec_frames=240 zerocopy_enc_frames=120\n";
    struct dijun_bridge_diag_snapshot snap;
    dijun_bench_parse_bridge_diag_text(fake_diag, &snap);
    CHECK(snap.readable == 1 && snap.hw_vdec_usable == 1 && snap.hw_venc_usable == 1 &&
          snap.sw_fallback_frames == 0ULL && snap.zerocopy_dec_frames == 240ULL &&
          snap.zerocopy_enc_frames == 120ULL,
          "bridge diag latest counters parsed");

    /* Five-fold gate: healthy passing baseline */
    struct dijun_bench_case_result good;
    memset(&good, 0, sizeof(good));
    snprintf(good.case_id, sizeof(good.case_id), "lb_dec_4k60_hevc_p010_surf");
    snprintf(good.layer, sizeof(good.layer), "layer_b");
    snprintf(good.mode, sizeof(good.mode), "surface_zc");
    snprintf(good.component_name, sizeof(good.component_name), "OMX.xring.video.decoder.hevc");
    good.width = 3840u; good.height = 2160u; good.bit_depth = 10u;
    good.in_frames = 60u; good.out_frames = 60u; good.hw_frames = 60u;
    good.zerocopy_frames = 60u; good.sw_fallback_frames = 0u;
    good.fps = 142.5; good.fps_floor = 60.0;
    good.min_std_y = 260.0; good.psnr_required = 1; good.psnr_samples = 3u; good.min_psnr_db = 44.2;
    good.cap_is_hardware = 1; good.irq_enforced = 1;
    good.vpu_irq_before = 100ULL; good.vpu_irq_after = 220ULL;
    dijun_bench_evaluate_case(&good, 1);
    CHECK(good.passed == 1 && good.gate1_hw_cap && good.gate2_vdi_hw_zc &&
          good.gate3_irq_delta && good.gate4_pixel_psnr && good.gate5_perf_and_drain,
          "healthy 4K60 P010 case passes all 5 anti-cheat gates");

    /* Gate 1 rejection: software codec name */
    struct dijun_bench_case_result bad = good;
    snprintf(bad.component_name, sizeof(bad.component_name), "OH.Media.Codec.Decoder.Video.HEVC");
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate1_hw_cap == 0, "G1 catches SW codec name");

    /* Gate 2 rejection: sw_fallback_frames > 0 */
    bad = good;
    bad.sw_fallback_frames = 1u;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate2_vdi_hw_zc == 0, "G2 catches silent sw_fallback");

    /* Gate 3 rejection: VPU IRQ delta == 0 */
    bad = good;
    bad.vpu_irq_after = bad.vpu_irq_before;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate3_irq_delta == 0, "G3 catches zero VPU IRQ delta");

    /* Gate 4 rejection: PSNR < 35 dB */
    bad = good;
    bad.min_psnr_db = 28.4;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate4_pixel_psnr == 0, "G4 catches PSNR < 35 dB");

    /* Gate 4 rejection: HDR Vivid missing NAL 39 CUVA SEI */
    bad = good;
    bad.is_encoder = 1;
    bad.hdr_audit_required = 1;
    bad.hdr_audit.vui_present = 1;
    bad.hdr_audit.color_primaries = 9u;
    bad.hdr_audit.transfer_characteristics = 18u;
    bad.hdr_audit.matrix_coeffs = 9u;
    bad.hdr_audit.has_nal39_prefix_sei = 0;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate4_pixel_psnr == 0, "G4 catches missing NAL 39 CUVA SEI");

    /* Gate 5 rejection: dropped frame + low fps */
    bad = good;
    bad.out_frames = 59u;
    bad.fps = 45.0;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate5_perf_and_drain == 0 && bad.dropped_frames == 1u,
          "G5 catches dropped frame & sub-floor fps");

    /* Gate 5 rejection: per-case FD leak */
    bad = good;
    bad.fd_checked = 1;
    bad.fd_before = 10;
    bad.fd_after = 11;
    bad.fd_delta = 1;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate5_perf_and_drain == 0,
          "G5 catches per-case fd_delta != 0");

    /* Runtime error rejection: fail_reason set (e.g. P4 nb_map fail) must force FAIL */
    bad = good;
    snprintf(bad.fail_reason, sizeof(bad.fail_reason), "surf_enc_nb_map_failed(frame=3)");
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0, "non-empty runtime fail_reason forces case FAIL");
}

/* ---- Test 5B: F3 Honest Split-Track (VP9/AV1 SW Northbound Boundary vs Anti-Cheat) ---- */
static void test_f3_honest_split_track_gates(void)
{
    struct dijun_bench_case_result vp9_sw;
    memset(&vp9_sw, 0, sizeof(vp9_sw));
    snprintf(vp9_sw.case_id, sizeof(vp9_sw.case_id), "lb_dec_1080p60_vp9_buf");
    snprintf(vp9_sw.layer, sizeof(vp9_sw.layer), "layer_b");
    snprintf(vp9_sw.direction, sizeof(vp9_sw.direction), "decode");
    snprintf(vp9_sw.mode, sizeof(vp9_sw.mode), "buffer_sw_northbound");
    snprintf(vp9_sw.codec, sizeof(vp9_sw.codec), "vp9");
    snprintf(vp9_sw.component_name, sizeof(vp9_sw.component_name),
             "OH.Media.Codec.Decoder.Video.VP9");
    snprintf(vp9_sw.upstream_boundary, sizeof(vp9_sw.upstream_boundary),
             "libhcodec_3proto_ceiling(avc/hevc/vvc); hw_verified_in_layer_a");
    vp9_sw.width = 1920u; vp9_sw.height = 1080u; vp9_sw.bit_depth = 8u;
    vp9_sw.in_frames = 60u; vp9_sw.out_frames = 60u;
    vp9_sw.cap_is_hardware = 0;
    vp9_sw.cap_checked = 1;
    vp9_sw.is_upstream_sw_boundary = 1;
    vp9_sw.irq_enforced = 1;
    vp9_sw.vpu_irq_before = 500ULL; vp9_sw.vpu_irq_after = 500ULL; /* SW -> 0 VPU IRQ */
    vp9_sw.fps = 48.0; vp9_sw.fps_floor = 0.0;
    vp9_sw.min_std_y = 42.5;
    vp9_sw.psnr_required = 1; vp9_sw.psnr_floor_db = 35.0;
    vp9_sw.psnr_samples = 3u; vp9_sw.min_psnr_db = 41.8; vp9_sw.avg_psnr_db = 42.6;
    vp9_sw.fd_checked = 1; vp9_sw.fd_before = 7; vp9_sw.fd_after = 7; vp9_sw.fd_delta = 0;

    dijun_bench_evaluate_case(&vp9_sw, 1);
    CHECK(vp9_sw.passed == 1 && vp9_sw.gate1_hw_cap == 1 && vp9_sw.gate2_vdi_hw_zc == 1 &&
          vp9_sw.gate3_irq_delta == 1 && vp9_sw.gate4_pixel_psnr == 1 &&
          vp9_sw.gate5_perf_and_drain == 1 && vp9_sw.cap_is_hardware == 0,
          "F3 Layer B VP9 declared SW northbound passes with honest cap_is_hardware=0");

    /* AV1 declared SW northbound also passes */
    struct dijun_bench_case_result av1_sw = vp9_sw;
    snprintf(av1_sw.case_id, sizeof(av1_sw.case_id), "lb_dec_1080p60_av1_buf");
    snprintf(av1_sw.codec, sizeof(av1_sw.codec), "av1");
    snprintf(av1_sw.component_name, sizeof(av1_sw.component_name),
             "OH.Media.Codec.Decoder.Video.AV1");
    av1_sw.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&av1_sw, 1);
    CHECK(av1_sw.passed == 1 && av1_sw.cap_is_hardware == 0,
          "F3 Layer B AV1 declared SW northbound passes");

    /* F3 Gate 4 still strictly enforces PSNR >= 35 dB */
    struct dijun_bench_case_result bad = vp9_sw;
    bad.min_psnr_db = 31.2;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate4_pixel_psnr == 0,
          "F3 VP9 SW northbound still rejects PSNR < 35 dB");

    /* F3 Gate 2/5 still strictly enforces complete frame drain (out == in) */
    bad = vp9_sw;
    bad.out_frames = 58u;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate2_vdi_hw_zc == 0 && bad.gate5_perf_and_drain == 0,
          "F3 VP9 SW northbound still rejects dropped frames in G2 and G5");

    /* Anti-cheat: HEVC MUST NEVER be exempted via is_upstream_sw_boundary */
    bad = vp9_sw;
    snprintf(bad.codec, sizeof(bad.codec), "hevc");
    snprintf(bad.component_name, sizeof(bad.component_name),
             "OH.Media.Codec.Decoder.Video.HEVC");
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate1_hw_cap == 0 && bad.gate3_irq_delta == 0,
          "F3 anti-cheat blocks HEVC from SW boundary exemption");

    /* Anti-cheat: H264 MUST NEVER be exempted via is_upstream_sw_boundary */
    bad = vp9_sw;
    snprintf(bad.codec, sizeof(bad.codec), "h264");
    snprintf(bad.component_name, sizeof(bad.component_name),
             "OH.Media.Codec.Decoder.Video.AVC");
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate1_hw_cap == 0 && bad.gate3_irq_delta == 0,
          "F3 anti-cheat blocks H264 from SW boundary exemption");

    /* Anti-cheat: Layer A VP9/AV1 MUST NEVER be exempted (100% HW gate in Layer A) */
    bad = vp9_sw;
    snprintf(bad.layer, sizeof(bad.layer), "layer_a");
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate1_hw_cap == 0 && bad.gate3_irq_delta == 0,
          "F3 anti-cheat keeps Layer A VP9 100% HW-gated");

    /* Anti-cheat: Forging cap_is_hardware=1 on SW codec name must FAIL */
    bad = vp9_sw;
    bad.cap_is_hardware = 1;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate1_hw_cap == 0,
          "F3 anti-cheat rejects forged cap_is_hardware=1 with SW component");
}

/* ---- Test 5C: F6-4 VDI Zero-Copy MORE_OUTPUT / EXT_BUF_MISS Drain Loop ---- */
struct mock_f6_drain_ctx {
    uint32_t queued_frames;
    uint32_t max_pool_slots;
    uint32_t in_use_slots;
    uint32_t drain_calls;
    uint32_t consumed_frames;
    uint32_t returned_slots;
    uint32_t seen_eos_flag;
    uint32_t last_req_flags;
    uint32_t next_buf_id;
    uint32_t frame_order[16];
    int      inject_err_at;
    int      emit_need_more_after;
};

static int mock_f6_drain_fn(uint32_t req_flags,
                            uint32_t *out_bytes_written,
                            uint32_t *out_buf_id,
                            uint32_t *out_flags,
                            void *user_data)
{
    struct mock_f6_drain_ctx *m = (struct mock_f6_drain_ctx *)user_data;
    m->drain_calls++;
    m->last_req_flags = req_flags;
    if (req_flags & DIJUN_VPU_FLAG_EOS) m->seen_eos_flag = 1u;

    if (m->inject_err_at > 0 && (int)m->drain_calls == m->inject_err_at) {
        return -EIO;
    }
    if (m->queued_frames == 0u) {
        *out_bytes_written = 0u;
        *out_buf_id = 0u;
        *out_flags = DIJUN_VPU_FLAG_NEED_MORE_INPUT;
        return 0;
    }
    if (m->max_pool_slots > 0u && m->in_use_slots >= m->max_pool_slots) {
        /* Would starve DPB if caller forgot to return external pool slot */
        return -ENOSPC;
    }
    m->in_use_slots++;
    m->queued_frames--;
    m->next_buf_id = (m->next_buf_id % 4u) + 1u;
    *out_bytes_written = 1920u * 1080u * 3u / 2u;
    *out_buf_id = m->next_buf_id;
    if (m->queued_frames > 0u || m->emit_need_more_after) {
        *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_MORE_OUTPUT;
    } else {
        *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    }
    return 0;
}

static void mock_f6_consume_fn(void *user_data)
{
    struct mock_f6_drain_ctx *m = (struct mock_f6_drain_ctx *)user_data;
    if (m->consumed_frames < 16u) {
        m->frame_order[m->consumed_frames] = m->consumed_frames;
    }
    m->consumed_frames++;
    /* Promptly return external pool slot so DPB never starves */
    if (m->in_use_slots > 0u) {
        m->in_use_slots--;
        m->returned_slots++;
    }
}

static void test_f6_vdi_more_output_drain(void)
{
    /* Case 1: No MORE_OUTPUT / EXT_BUF_MISS -> 0 drain calls */
    struct mock_f6_drain_ctx m;
    memset(&m, 0, sizeof(m));
    m.queued_frames = 2u;
    uint32_t drained = 99u;
    int rc = dijun_bench_drain_pending_outputs(
        DIJUN_VPU_FLAG_EXT_POOL_MODE, 1,
        DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        32u, mock_f6_drain_fn, mock_f6_consume_fn, &m, &drained);
    CHECK(rc == 0 && drained == 0u && m.drain_calls == 0u,
          "F6-4 no MORE_OUTPUT/EXT_BUF_MISS performs zero drains");

    /* Case 2: MORE_OUTPUT bursts 3 queued frames on tight 1-slot pool (proves immediate return) */
    memset(&m, 0, sizeof(m));
    m.queued_frames = 3u;
    m.max_pool_slots = 1u; /* Only 1 free slot: any missed return triggers -ENOSPC */
    rc = dijun_bench_drain_pending_outputs(
        DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_MORE_OUTPUT, 1,
        DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        32u, mock_f6_drain_fn, mock_f6_consume_fn, &m, &drained);
    CHECK(rc == 0 && drained == 3u && m.consumed_frames == 3u && m.returned_slots == 3u &&
          m.in_use_slots == 0u && m.seen_eos_flag == 0u &&
          m.last_req_flags == DIJUN_VPU_FLAG_EXT_POOL_MODE,
          "F6-4 MORE_OUTPUT drains all 3 frames, sets EXT_POOL_MODE only (no EOS), returns every slot");
    CHECK(m.frame_order[0] == 0u && m.frame_order[1] == 1u && m.frame_order[2] == 2u,
          "F6-4 frame sequence preserved in order without drift");

    /* Case 3: EXT_BUF_MISS drains 1 ready frame then exits cleanly on NEED_MORE_INPUT */
    memset(&m, 0, sizeof(m));
    m.queued_frames = 1u;
    m.max_pool_slots = 2u;
    m.emit_need_more_after = 1;
    rc = dijun_bench_drain_pending_outputs(
        DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_EXT_BUF_MISS, 1,
        DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        32u, mock_f6_drain_fn, mock_f6_consume_fn, &m, &drained);
    CHECK(rc == 0 && drained == 1u && m.drain_calls == 2u && m.returned_slots == 1u &&
          m.seen_eos_flag == 0u,
          "F6-4 EXT_BUF_MISS drains ready frame and stops cleanly on NEED_MORE_INPUT");

    /* Case 4: Non-ext-pool mode passes req_flags == 0 (never EOS) */
    memset(&m, 0, sizeof(m));
    m.queued_frames = 2u;
    rc = dijun_bench_drain_pending_outputs(
        DIJUN_VPU_FLAG_MORE_OUTPUT, 0,
        DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        32u, mock_f6_drain_fn, mock_f6_consume_fn, &m, &drained);
    CHECK(rc == 0 && drained == 2u && m.last_req_flags == 0u && m.seen_eos_flag == 0u,
          "F6-4 non-ext-pool MORE_OUTPUT drain uses req_flags=0 (no EOS)");

    /* Case 5: Transport error during drain propagates cleanly */
    memset(&m, 0, sizeof(m));
    m.queued_frames = 3u;
    m.inject_err_at = 2;
    rc = dijun_bench_drain_pending_outputs(
        DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_MORE_OUTPUT, 1,
        DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        32u, mock_f6_drain_fn, mock_f6_consume_fn, &m, &drained);
    CHECK(rc == -EIO && drained == 1u && m.returned_slots == 1u,
          "F6-4 drain error propagates -EIO after consuming prior frame");
}

/* ---- Test 5D: R3-1A / R3-1B Layer B SW Decoder & Encoder EOS Output Accounting ---- */
static void test_r3_1_oh_eos_output_accounting(void)
{
    /* R3-1A: Upstream SW decoder (VP9/AV1) emits 60 real frames + 1 EOS callback
     * whose reused buffer still reports stale non-zero a.size = 3110400. */
    uint32_t sw_out_frames = 0u;
    for (uint32_t i = 0u; i < 60u; i++) {
        enum dijun_oh_out_kind k = dijun_bench_classify_oh_dec_output(
            OH_AVCODEC_BUFFER_FLAGS_NONE, OH_AVCODEC_BUFFER_FLAGS_EOS, 3110400);
        if (k == DIJUN_OH_OUT_FRAME) sw_out_frames++;
    }
    enum dijun_oh_out_kind sw_eos_stale = dijun_bench_classify_oh_dec_output(
        OH_AVCODEC_BUFFER_FLAGS_EOS, OH_AVCODEC_BUFFER_FLAGS_EOS, 3110400);
    enum dijun_oh_out_kind sw_eos_zero = dijun_bench_classify_oh_dec_output(
        OH_AVCODEC_BUFFER_FLAGS_EOS, OH_AVCODEC_BUFFER_FLAGS_EOS, 0);
    enum dijun_oh_out_kind surf_zero_frame = dijun_bench_classify_oh_dec_output(
        OH_AVCODEC_BUFFER_FLAGS_NONE, OH_AVCODEC_BUFFER_FLAGS_EOS, 0);
    if (sw_eos_stale == DIJUN_OH_OUT_FRAME) sw_out_frames++;
    if (sw_eos_zero == DIJUN_OH_OUT_FRAME) sw_out_frames++;
    CHECK(sw_out_frames == 60u && sw_eos_stale == DIJUN_OH_OUT_IGNORE &&
          sw_eos_zero == DIJUN_OH_OUT_IGNORE && surf_zero_frame == DIJUN_OH_OUT_FRAME,
          "R3-1A skips EOS decoder callback even with stale non-zero size while keeping 0B surface frames");

    /* Verify 60/60 SW northbound case passes G2 & G5 cleanly */
    struct dijun_bench_case_result sw_case;
    memset(&sw_case, 0, sizeof(sw_case));
    snprintf(sw_case.case_id, sizeof(sw_case.case_id), "lb_dec_1080p60_vp9_buf");
    snprintf(sw_case.layer, sizeof(sw_case.layer), "layer_b");
    snprintf(sw_case.mode, sizeof(sw_case.mode), "buffer_sw_northbound");
    snprintf(sw_case.codec, sizeof(sw_case.codec), "vp9");
    snprintf(sw_case.component_name, sizeof(sw_case.component_name), "OH.Media.Codec.Decoder.Video.VP9");
    snprintf(sw_case.upstream_boundary, sizeof(sw_case.upstream_boundary),
             "libhcodec_3proto_ceiling(avc/hevc/vvc); hw_verified_in_layer_a");
    sw_case.width = 1920u; sw_case.height = 1080u; sw_case.bit_depth = 8u;
    sw_case.in_frames = 60u; sw_case.out_frames = sw_out_frames;
    sw_case.cap_is_hardware = 0; sw_case.cap_checked = 1; sw_case.is_upstream_sw_boundary = 1;
    sw_case.min_std_y = 69.5; sw_case.psnr_required = 1; sw_case.psnr_samples = 3u; sw_case.min_psnr_db = 99.99;
    sw_case.fd_checked = 1; sw_case.fd_delta = 0;
    dijun_bench_evaluate_case(&sw_case, 1);
    CHECK(sw_case.passed == 1 && sw_case.gate2_vdi_hw_zc == 1 && sw_case.gate5_perf_and_drain == 1,
          "R3-1A VP9 60/60 SW northbound passes G2/G5 after skipping stale-size EOS");

    /* R3-1B: Hardware encoder emits 1 CODEC_DATA(48B) + 60 frames(20000B each)
     * + 1 duplicate CODEC_DATA(48B) + 1 trailing EOS NAL(8B) + 1 empty EOS(0B). */
    int have_cfg = 0;
    uint32_t enc_out_frames = 0u, enc_hw_frames = 0u, enc_lat_cnt = 0u;
    uint64_t enc_total_bytes = 0ULL;
    size_t enc_cfg_len = 0u;

    /* First CODEC_DATA */
    enum dijun_oh_out_kind k = dijun_bench_classify_oh_enc_output(
        OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, OH_AVCODEC_BUFFER_FLAGS_EOS,
        OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, 48, 1, have_cfg);
    CHECK(k == DIJUN_OH_OUT_CODEC_DATA, "R3-1B first CODEC_DATA classified as CODEC_DATA");
    if (k == DIJUN_OH_OUT_CODEC_DATA) { have_cfg = 1; enc_cfg_len = 48u; }

    /* Duplicate CODEC_DATA must be ignored */
    k = dijun_bench_classify_oh_enc_output(
        OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, OH_AVCODEC_BUFFER_FLAGS_EOS,
        OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, 48, 1, have_cfg);
    CHECK(k == DIJUN_OH_OUT_IGNORE, "R3-1B duplicate CODEC_DATA ignored");

    /* 60 encoded frames */
    for (uint32_t i = 0u; i < 60u; i++) {
        uint32_t fl = (i == 0u) ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : OH_AVCODEC_BUFFER_FLAGS_NONE;
        k = dijun_bench_classify_oh_enc_output(
            fl, OH_AVCODEC_BUFFER_FLAGS_EOS, OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA,
            20000, 1, have_cfg);
        if (k == DIJUN_OH_OUT_FRAME) {
            enc_out_frames++;
            enc_hw_frames++;
            enc_lat_cnt++;
            enc_total_bytes += 20000ULL;
        }
    }

    /* Trailing 8B EOS NAL: accumulate bytes only, do NOT count as frame/hw/lat */
    k = dijun_bench_classify_oh_enc_output(
        OH_AVCODEC_BUFFER_FLAGS_EOS, OH_AVCODEC_BUFFER_FLAGS_EOS,
        OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, 8, 1, have_cfg);
    CHECK(k == DIJUN_OH_OUT_EOS_TAIL, "R3-1B 8B EOS NAL classified as EOS_TAIL");
    if (k == DIJUN_OH_OUT_EOS_TAIL) {
        enc_total_bytes += 8ULL;
    }

    /* Empty 0B EOS or NULL addr must be ignored */
    CHECK(dijun_bench_classify_oh_enc_output(
              OH_AVCODEC_BUFFER_FLAGS_EOS, OH_AVCODEC_BUFFER_FLAGS_EOS,
              OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, 0, 1, have_cfg) == DIJUN_OH_OUT_IGNORE,
          "R3-1B 0B EOS ignored");
    CHECK(dijun_bench_classify_oh_enc_output(
              OH_AVCODEC_BUFFER_FLAGS_NONE, OH_AVCODEC_BUFFER_FLAGS_EOS,
              OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA, 100, 0, have_cfg) == DIJUN_OH_OUT_IGNORE,
          "R3-1B NULL addr ignored");

    CHECK(enc_cfg_len == 48u && enc_out_frames == 60u && enc_hw_frames == 60u &&
          enc_lat_cnt == 60u && enc_total_bytes == 60ULL * 20000ULL + 8ULL,
          "R3-1B encoder counts 60/60 frames/hw/lat while keeping 8B EOS tail bytes");

    struct dijun_bench_case_result enc_case;
    memset(&enc_case, 0, sizeof(enc_case));
    snprintf(enc_case.case_id, sizeof(enc_case.case_id), "lb_enc_4k60_hevc_p010_hdrvivid_surf");
    snprintf(enc_case.layer, sizeof(enc_case.layer), "layer_b");
    snprintf(enc_case.mode, sizeof(enc_case.mode), "surface_zc");
    snprintf(enc_case.codec, sizeof(enc_case.codec), "hevc");
    snprintf(enc_case.component_name, sizeof(enc_case.component_name), "OMX.hisi.video.encoder.hevc");
    enc_case.width = 3840u; enc_case.height = 2160u; enc_case.bit_depth = 10u;
    enc_case.is_encoder = 1; enc_case.in_frames = 60u; enc_case.out_frames = enc_out_frames;
    enc_case.hw_frames = enc_hw_frames; enc_case.zerocopy_frames = 60u;
    enc_case.fps = 197.8; enc_case.fps_floor = 60.0;
    enc_case.psnr_required = 1; enc_case.psnr_samples = 4u; enc_case.min_psnr_db = 32.43;
    enc_case.cap_is_hardware = 1; enc_case.irq_enforced = 1;
    enc_case.vpu_irq_before = 10ULL; enc_case.vpu_irq_after = 70ULL;
    enc_case.fd_checked = 1; enc_case.fd_delta = 0;
    dijun_bench_evaluate_case(&enc_case, 1);
    CHECK(enc_case.passed == 1 && enc_case.gate5_perf_and_drain == 1,
          "R3-1B 60/60 encoder case passes G5 without 61/60 drift");
}

/* ---- Test 5E: R3-4 1-Frame In-Flight NEED_MORE_INPUT Prefetch + EOS Drain ---- */
struct mock_r3_pipe_ctx {
    uint32_t total_fed;
    uint32_t pipe_depth;       /* 1 for R3-A 4K/8K 1-frame in-flight prefetch, 2 for multi-frame */
    uint32_t pending_q[64];
    uint32_t pending_head;
    uint32_t pending_cnt;
    uint32_t max_pool_slots;
    uint32_t in_use_slots;
    uint32_t next_buf_id;
    uint32_t returned_slots;
    uint32_t out_frames;
    uint32_t emitted_order[64];
    uint32_t cur_emitted_frame;
    uint32_t cur_out_buf_id;
    uint32_t eos_calls;
    uint32_t last_eos_req_flags;
    uint64_t t_start_ns;
    uint64_t t_first_out_ns;
    int      emit_eos_on_last_frame; /* 1: attach EOS on final pic (matches dijun_vpu_hw_dec.c); 0: separate empty EOS */
    int      inject_eos_err;
};

static int mock_r3_pipe_process(struct mock_r3_pipe_ctx *m,
                                uint32_t frame_id,
                                uint32_t *out_bytes_written,
                                uint32_t *out_buf_id,
                                uint32_t *out_flags)
{
    m->pending_q[(m->pending_head + m->pending_cnt) % 64u] = frame_id;
    m->pending_cnt++;
    m->total_fed++;

    if (m->pending_cnt <= m->pipe_depth) {
        /* Prime pipeline: rc == 0, out_bytes_written == 0, NEED_MORE_INPUT */
        *out_bytes_written = 0u;
        *out_buf_id = 0u;
        *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_NEED_MORE_INPUT;
        return 0;
    }
    if (m->max_pool_slots > 0u && m->in_use_slots >= m->max_pool_slots) {
        return -ENOSPC;
    }
    m->cur_emitted_frame = m->pending_q[m->pending_head];
    m->pending_head = (m->pending_head + 1u) % 64u;
    m->pending_cnt--;
    m->in_use_slots++;
    m->next_buf_id = (m->next_buf_id % 12u) + 1u;
    m->cur_out_buf_id = m->next_buf_id;
    *out_bytes_written = 3840u * 2160u * 3u / 2u;
    *out_buf_id = m->cur_out_buf_id;
    *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_ZEROCOPY_IOVA;
    return 0;
}

static int mock_r3_eos_drain_fn(uint32_t req_flags,
                                uint32_t *out_bytes_written,
                                uint32_t *out_buf_id,
                                uint32_t *out_flags,
                                void *user_data)
{
    struct mock_r3_pipe_ctx *m = (struct mock_r3_pipe_ctx *)user_data;
    m->eos_calls++;
    m->last_eos_req_flags = req_flags;
    if (m->inject_eos_err != 0) {
        return m->inject_eos_err;
    }
    if (m->pending_cnt == 0u) {
        *out_bytes_written = 0u;
        *out_buf_id = 0u;
        *out_flags = DIJUN_VPU_FLAG_EOS;
        return 0;
    }
    if (m->max_pool_slots > 0u && m->in_use_slots >= m->max_pool_slots) {
        return -ENOSPC;
    }
    m->cur_emitted_frame = m->pending_q[m->pending_head];
    m->pending_head = (m->pending_head + 1u) % 64u;
    m->pending_cnt--;
    m->in_use_slots++;
    m->next_buf_id = (m->next_buf_id % 12u) + 1u;
    m->cur_out_buf_id = m->next_buf_id;
    *out_bytes_written = 3840u * 2160u * 3u / 2u;
    *out_buf_id = m->cur_out_buf_id;
    if (m->pending_cnt > 0u) {
        *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_ZEROCOPY_IOVA |
                     DIJUN_VPU_FLAG_MORE_OUTPUT;
    } else if (m->emit_eos_on_last_frame) {
        *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_ZEROCOPY_IOVA |
                     DIJUN_VPU_FLAG_EOS;
    } else {
        *out_flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_ZEROCOPY_IOVA;
    }
    return 0;
}

static void mock_r3_consume_fn(void *user_data)
{
    struct mock_r3_pipe_ctx *m = (struct mock_r3_pipe_ctx *)user_data;
    if (m->t_first_out_ns == 0ULL) {
        m->t_first_out_ns = dijun_bench_now_ns();
    }
    if (m->out_frames < 64u) {
        m->emitted_order[m->out_frames] = m->cur_emitted_frame;
    }
    m->out_frames++;
    /* Immediately execute client_return_out_buf */
    if (m->in_use_slots > 0u) {
        m->in_use_slots--;
        m->returned_slots++;
    }
}

static void test_r3_4_vdi_pipelined_prefetch_and_eos_drain(void)
{
    /* Predicate boundary checks for NEED_MORE_INPUT */
    CHECK(dijun_bench_vdi_resp_has_frame(
              0u, 0u, DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_NEED_MORE_INPUT,
              1, DIJUN_VPU_FLAG_NEED_MORE_INPUT) == 0,
          "R3-4 out_bytes=0 + NEED_MORE_INPUT reports no frame");
    CHECK(dijun_bench_vdi_resp_has_frame(
              0u, 3u, DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_NEED_MORE_INPUT,
              1, DIJUN_VPU_FLAG_NEED_MORE_INPUT) == 0,
          "R3-4 stale out_buf_id with out_bytes=0 + NEED_MORE_INPUT reports no frame");
    CHECK(dijun_bench_vdi_resp_has_frame(
              0u, 3u, DIJUN_VPU_FLAG_EXT_POOL_MODE,
              1, DIJUN_VPU_FLAG_NEED_MORE_INPUT) == 1,
          "R3-4 ext_pool out_buf_id != 0 without NEED_MORE_INPUT reports valid frame");

    /* Case 1: Exact R3-A 8K30 1-frame in-flight prefetch (N=30, tight 1-slot pool,
     * EOS attached directly to f29 matching dijun_vpu_hw_dec.c) */
    struct mock_r3_pipe_ctx m;
    memset(&m, 0, sizeof(m));
    m.pipe_depth = 1u;
    m.max_pool_slots = 1u;
    m.emit_eos_on_last_frame = 1;
    m.t_start_ns = dijun_bench_now_ns();

    const uint32_t N = 30u;
    for (uint32_t i = 0u; i < N; i++) {
        uint32_t ob = 0u, bid = 0u, ofl = 0u;
        int rc = mock_r3_pipe_process(&m, i, &ob, &bid, &ofl);
        CHECK(rc == 0, "R3-4 pipelined process_frame_v2 rc == 0");
        int got = dijun_bench_vdi_resp_has_frame(ob, bid, ofl, 1, DIJUN_VPU_FLAG_NEED_MORE_INPUT);
        if (i == 0u) {
            CHECK(got == 0 && (ofl & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u &&
                  m.t_first_out_ns == 0ULL,
                  "R3-4 f0 returns NEED_MORE_INPUT with no error and defers t_first_out");
        } else {
            CHECK(got == 1, "R3-4 f1..f29 emit f0..f28");
            mock_r3_consume_fn(&m);
        }
    }
    CHECK(m.out_frames == N - 1u && m.t_first_out_ns >= m.t_start_ns && m.t_first_out_ns > 0ULL,
          "R3-4 after feeding 30 AUs, 29 frames emitted and t_first_out captured on f0");

    uint32_t eos_drained = 0u;
    int eos_reached = 0;
    int erc = dijun_bench_drain_eos_outputs(
        1, DIJUN_VPU_FLAG_EOS, DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        64u, mock_r3_eos_drain_fn, mock_r3_consume_fn, &m, &eos_drained, &eos_reached);
    CHECK(erc == 0 && eos_drained == 1u && eos_reached == 1 && m.eos_calls == 1u &&
          m.last_eos_req_flags == (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_EXT_POOL_MODE),
          "R3-4 EOS drain flushes final f29 in 1 call with EOS|EXT_POOL_MODE");
    CHECK(m.out_frames == N && m.returned_slots == N && m.in_use_slots == 0u,
          "R3-4 complete 30/30 frames drained and every external pool slot returned");
    int seq_ok = 1;
    for (uint32_t i = 0u; i < N; i++) {
        if (m.emitted_order[i] != i) { seq_ok = 0; break; }
    }
    CHECK(seq_ok == 1, "R3-4 emitted frame order 0..29 matches .ref indices 1-to-1");

    /* Case 2: 2-frame buffered pipeline with MORE_OUTPUT + separate empty EOS ack */
    memset(&m, 0, sizeof(m));
    m.pipe_depth = 2u;
    m.max_pool_slots = 1u;
    m.emit_eos_on_last_frame = 0;
    m.t_start_ns = dijun_bench_now_ns();
    for (uint32_t i = 0u; i < 6u; i++) {
        uint32_t ob = 0u, bid = 0u, ofl = 0u;
        CHECK(mock_r3_pipe_process(&m, i, &ob, &bid, &ofl) == 0, "R3-4 depth-2 process rc == 0");
        if (dijun_bench_vdi_resp_has_frame(ob, bid, ofl, 1, DIJUN_VPU_FLAG_NEED_MORE_INPUT)) {
            mock_r3_consume_fn(&m);
        }
    }
    CHECK(m.out_frames == 4u, "R3-4 depth-2 leaves 2 frames in-flight before EOS");
    erc = dijun_bench_drain_eos_outputs(
        1, DIJUN_VPU_FLAG_EOS, DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        64u, mock_r3_eos_drain_fn, mock_r3_consume_fn, &m, &eos_drained, &eos_reached);
    CHECK(erc == 0 && eos_drained == 2u && eos_reached == 1 && m.eos_calls == 3u &&
          m.out_frames == 6u && m.returned_slots == 6u && m.in_use_slots == 0u,
          "R3-4 EOS drain continues across MORE_OUTPUT until terminal empty EOS (6/6)");
    CHECK(m.emitted_order[4] == 4u && m.emitted_order[5] == 5u,
          "R3-4 depth-2 EOS drained frames preserve exact order 4,5");

    /* Case 3: EOS transport error propagates cleanly */
    memset(&m, 0, sizeof(m));
    m.pending_cnt = 1u;
    m.inject_eos_err = -EIO;
    erc = dijun_bench_drain_eos_outputs(
        1, DIJUN_VPU_FLAG_EOS, DIJUN_VPU_FLAG_MORE_OUTPUT, DIJUN_VPU_FLAG_EXT_BUF_MISS,
        DIJUN_VPU_FLAG_NEED_MORE_INPUT, DIJUN_VPU_FLAG_EXT_POOL_MODE,
        64u, mock_r3_eos_drain_fn, mock_r3_consume_fn, &m, &eos_drained, &eos_reached);
    CHECK(erc == -EIO && eos_drained == 0u && eos_reached == 0,
          "R3-4 EOS drain propagates -EIO cleanly");
}

/* ---- Test 5E: R3.1 Uncached-First DMA-BUF Allocator & Fallback ---- */
struct mock_r3p1_heap_state {
    int      uncached_open_err;
    int      uncached_ioctl_err;
    int      cached_open_err;
    int      cached_ioctl_err;
    int      alloc_fd_val;
    int      open_cnt;
    int      ioctl_cnt;
    int      close_cnt;
    int      last_heap_fd_opened;
    uint64_t last_alloc_len;
    uint32_t last_fd_flags;
    char     opened_paths[4][64];
};

static struct mock_r3p1_heap_state g_r3p1_heap;

static int mock_r3p1_open(const char *path, int flags)
{
    (void)flags;
    int idx = g_r3p1_heap.open_cnt;
    if (idx < 4) {
        snprintf(g_r3p1_heap.opened_paths[idx], sizeof(g_r3p1_heap.opened_paths[idx]),
                 "%s", path ? path : "");
    }
    g_r3p1_heap.open_cnt++;
    if (path && strcmp(path, "/dev/dma_heap/system-uncached") == 0) {
        if (g_r3p1_heap.uncached_open_err != 0) {
            errno = g_r3p1_heap.uncached_open_err;
            return -1;
        }
        g_r3p1_heap.last_heap_fd_opened = 1001;
        return 1001;
    }
    if (path && strcmp(path, "/dev/dma_heap/system") == 0) {
        if (g_r3p1_heap.cached_open_err != 0) {
            errno = g_r3p1_heap.cached_open_err;
            return -1;
        }
        g_r3p1_heap.last_heap_fd_opened = 1002;
        return 1002;
    }
    errno = ENOENT;
    return -1;
}

static int mock_r3p1_ioctl(int fd, unsigned long req, void *arg)
{
    g_r3p1_heap.ioctl_cnt++;
    if (req != DIJUN_BENCH_DMA_HEAP_IOCTL_ALLOC || !arg) {
        errno = ENOTTY;
        return -1;
    }
    if (fd == 1001 && g_r3p1_heap.uncached_ioctl_err != 0) {
        errno = g_r3p1_heap.uncached_ioctl_err;
        return -1;
    }
    if (fd == 1002 && g_r3p1_heap.cached_ioctl_err != 0) {
        errno = g_r3p1_heap.cached_ioctl_err;
        return -1;
    }
    struct dijun_bench_dma_heap_alloc_data *a = (struct dijun_bench_dma_heap_alloc_data *)arg;
    g_r3p1_heap.last_alloc_len = a->len;
    g_r3p1_heap.last_fd_flags  = a->fd_flags;
    a->fd = (uint32_t)g_r3p1_heap.alloc_fd_val;
    return 0;
}

static int mock_r3p1_close(int fd)
{
    (void)fd;
    g_r3p1_heap.close_cnt++;
    return 0;
}

static void test_r3p1_dmabuf_uncached_first_alloc(void)
{
    struct dijun_bench_dmabuf_sys_ops ops = {
        mock_r3p1_open, mock_r3p1_ioctl, mock_r3p1_close
    };
    int fd = -1;
    uint32_t heap_used = 99u;

    /* 1. Primary path: /dev/dma_heap/system-uncached succeeds on first try */
    memset(&g_r3p1_heap, 0, sizeof(g_r3p1_heap));
    g_r3p1_heap.alloc_fd_val = 42;
    int rc = dijun_bench_alloc_dmabuf_with_ops(&ops, 437000u, &fd, &heap_used);
    CHECK(rc == 0 && fd == 42 && heap_used == DIJUN_BENCH_HEAP_SYSTEM_UNCACHED,
          "R3.1 dmabuf alloc selects system-uncached first");
    CHECK(g_r3p1_heap.open_cnt == 1 && g_r3p1_heap.close_cnt == 1 &&
          strcmp(g_r3p1_heap.opened_paths[0], "/dev/dma_heap/system-uncached") == 0,
          "R3.1 system-uncached opens once, closes heap fd cleanly, skips cached heap");
    CHECK(g_r3p1_heap.last_alloc_len == 438272ULL &&
          g_r3p1_heap.last_fd_flags == (uint32_t)(O_RDWR | O_CLOEXEC),
          "R3.1 alloc aligns size to 4096B and sets O_RDWR|O_CLOEXEC");

    /* 2. Fallback on ENOENT -> /dev/dma_heap/system */
    memset(&g_r3p1_heap, 0, sizeof(g_r3p1_heap));
    g_r3p1_heap.uncached_open_err = ENOENT;
    g_r3p1_heap.alloc_fd_val = 43;
    rc = dijun_bench_alloc_dmabuf_with_ops(&ops, 8192u, &fd, &heap_used);
    CHECK(rc == 0 && fd == 43 && heap_used == DIJUN_BENCH_HEAP_SYSTEM_CACHED &&
          g_r3p1_heap.open_cnt == 2 && g_r3p1_heap.close_cnt == 1 &&
          strcmp(g_r3p1_heap.opened_paths[1], "/dev/dma_heap/system") == 0,
          "R3.1 ENOENT on system-uncached falls back cleanly to system");

    /* 3. Fallback on EACCES -> /dev/dma_heap/system */
    memset(&g_r3p1_heap, 0, sizeof(g_r3p1_heap));
    g_r3p1_heap.uncached_open_err = EACCES;
    g_r3p1_heap.alloc_fd_val = 44;
    rc = dijun_bench_alloc_dmabuf_with_ops(&ops, 4096u, &fd, &heap_used);
    CHECK(rc == 0 && fd == 44 && heap_used == DIJUN_BENCH_HEAP_SYSTEM_CACHED &&
          g_r3p1_heap.open_cnt == 2 && g_r3p1_heap.close_cnt == 1,
          "R3.1 EACCES on system-uncached falls back cleanly to system");

    /* 4. Fallback when system-uncached open succeeds but ioctl fails: must close both heap fds */
    memset(&g_r3p1_heap, 0, sizeof(g_r3p1_heap));
    g_r3p1_heap.uncached_ioctl_err = ENOTTY;
    g_r3p1_heap.alloc_fd_val = 45;
    rc = dijun_bench_alloc_dmabuf_with_ops(&ops, 4096u, &fd, &heap_used);
    CHECK(rc == 0 && fd == 45 && heap_used == DIJUN_BENCH_HEAP_SYSTEM_CACHED &&
          g_r3p1_heap.open_cnt == 2 && g_r3p1_heap.close_cnt == 2,
          "R3.1 ioctl fail on system-uncached closes heap fd before falling back to system");

    /* 5. Both heaps unavailable -> clean error, fd=-1, heap_used=NONE */
    memset(&g_r3p1_heap, 0, sizeof(g_r3p1_heap));
    g_r3p1_heap.uncached_open_err = ENOENT;
    g_r3p1_heap.cached_open_err   = EACCES;
    rc = dijun_bench_alloc_dmabuf_with_ops(&ops, 4096u, &fd, &heap_used);
    CHECK(rc == -EACCES && fd == -1 && heap_used == DIJUN_BENCH_HEAP_NONE &&
          g_r3p1_heap.open_cnt == 2 && g_r3p1_heap.close_cnt == 0,
          "R3.1 both heaps unavailable returns negative errno cleanly");

    /* 6. Invalid argument rejection without touching open() */
    memset(&g_r3p1_heap, 0, sizeof(g_r3p1_heap));
    CHECK(dijun_bench_alloc_dmabuf_with_ops(&ops, 0u, &fd, &heap_used) == -EINVAL &&
          dijun_bench_alloc_dmabuf_with_ops(&ops, 129u * 1024u * 1024u, &fd, &heap_used) == -EINVAL &&
          dijun_bench_alloc_dmabuf_with_ops(&ops, 4096u, NULL, &heap_used) == -EINVAL &&
          g_r3p1_heap.open_cnt == 0,
          "R3.1 invalid dmabuf alloc sizes rejected with -EINVAL before open()");
}

/* ---- Test 5F: R3.1 Layer B Defensive dmabuf_sync Read Guard ---- */
struct mock_r3p1_sync_log {
    int      ev_cnt;
    char     ev[16];     /* 'G'=get_nb, 'S'=sync_start, 'E'=sync_end, 'U'=nb_unref */
    int      sync_fds[8];
    uint64_t sync_flags[8];
    int      sync_cnt;
    int      nb_refcnt;
    int      return_nb;
    int32_t  nb_fd;
    int      fake_nb_obj;
};

static struct mock_r3p1_sync_log g_r3p1_sync;

static int mock_r3p1_sync_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_BENCH_DMA_BUF_IOCTL_SYNC && arg) {
        const struct dijun_bench_dma_buf_sync_arg *s =
            (const struct dijun_bench_dma_buf_sync_arg *)arg;
        if (g_r3p1_sync.sync_cnt < 8) {
            g_r3p1_sync.sync_fds[g_r3p1_sync.sync_cnt]   = fd;
            g_r3p1_sync.sync_flags[g_r3p1_sync.sync_cnt] = s->flags;
        }
        g_r3p1_sync.sync_cnt++;
        if (g_r3p1_sync.ev_cnt < 16) {
            g_r3p1_sync.ev[g_r3p1_sync.ev_cnt++] =
                (s->flags & DIJUN_BENCH_DMA_BUF_SYNC_END) ? 'E' : 'S';
        }
        return 0;
    }
    return -1;
}

static void *mock_r3p1_get_nb(void *user_ctx, void *avbuf)
{
    struct mock_r3p1_sync_log *st = (struct mock_r3p1_sync_log *)user_ctx;
    (void)avbuf;
    if (st->ev_cnt < 16) st->ev[st->ev_cnt++] = 'G';
    if (!st->return_nb) return NULL;
    st->nb_refcnt++;
    return &st->fake_nb_obj;
}

static int32_t mock_r3p1_extract_fd(void *user_ctx, void *nb)
{
    struct mock_r3p1_sync_log *st = (struct mock_r3p1_sync_log *)user_ctx;
    if (!nb) return -1;
    return st->nb_fd;
}

static int32_t mock_r3p1_nb_unref(void *user_ctx, void *nb)
{
    struct mock_r3p1_sync_log *st = (struct mock_r3p1_sync_log *)user_ctx;
    if (!nb) return -1;
    st->nb_refcnt--;
    if (st->ev_cnt < 16) st->ev[st->ev_cnt++] = 'U';
    return 0;
}

static void test_r3p1_layer_b_defensive_read_sync(void)
{
    struct dijun_bench_dmabuf_sys_ops sops = { NULL, mock_r3p1_sync_ioctl, NULL };
    struct dijun_bench_lb_read_sync_guard rsg;
    int fake_avbuf = 1;

    /* 1. Surface path with valid BufferHandle->fd */
    memset(&g_r3p1_sync, 0, sizeof(g_r3p1_sync));
    dijun_bench_lb_read_sync_begin_fd(&rsg, &sops, 77);
    CHECK(g_r3p1_sync.sync_cnt == 1 && g_r3p1_sync.sync_fds[0] == 77 &&
          g_r3p1_sync.sync_flags[0] == (DIJUN_BENCH_DMA_BUF_SYNC_START | DIJUN_BENCH_DMA_BUF_SYNC_READ),
          "R3.1 Surface read sync emits START|READ before pixel read");
    dijun_bench_lb_read_sync_end(&rsg);
    dijun_bench_lb_read_sync_end(&rsg); /* idempotent second call */
    CHECK(g_r3p1_sync.sync_cnt == 2 && g_r3p1_sync.sync_fds[1] == 77 &&
          g_r3p1_sync.sync_flags[1] == (DIJUN_BENCH_DMA_BUF_SYNC_END | DIJUN_BENCH_DMA_BUF_SYNC_READ),
          "R3.1 Surface read sync emits paired END|READ once (idempotent)");

    /* 2. Surface path with invalid fd (-1) cleanly skips ioctl */
    memset(&g_r3p1_sync, 0, sizeof(g_r3p1_sync));
    dijun_bench_lb_read_sync_begin_fd(&rsg, &sops, -1);
    dijun_bench_lb_read_sync_end(&rsg);
    CHECK(g_r3p1_sync.sync_cnt == 0, "R3.1 invalid fd skips dmabuf_sync cleanly");

    /* 3. Buffer path with owning OH_NativeBuffer + valid fd: START|READ -> END|READ -> nb_unref */
    memset(&g_r3p1_sync, 0, sizeof(g_r3p1_sync));
    g_r3p1_sync.return_nb = 1;
    g_r3p1_sync.nb_fd = 88;
    dijun_bench_lb_read_sync_begin_avbuf(&rsg, &sops, &g_r3p1_sync, &fake_avbuf,
                                         mock_r3p1_get_nb, mock_r3p1_extract_fd, mock_r3p1_nb_unref);
    CHECK(g_r3p1_sync.nb_refcnt == 1 && g_r3p1_sync.sync_cnt == 1 &&
          g_r3p1_sync.sync_fds[0] == 88 &&
          g_r3p1_sync.sync_flags[0] == (DIJUN_BENCH_DMA_BUF_SYNC_START | DIJUN_BENCH_DMA_BUF_SYNC_READ),
          "R3.1 AVBuffer read guard keeps NativeBuffer ref alive across START|READ");
    dijun_bench_lb_read_sync_end(&rsg);
    dijun_bench_lb_read_sync_end(&rsg); /* idempotent */
    CHECK(g_r3p1_sync.nb_refcnt == 0 && g_r3p1_sync.sync_cnt == 2 &&
          g_r3p1_sync.sync_fds[1] == 88 &&
          g_r3p1_sync.sync_flags[1] == (DIJUN_BENCH_DMA_BUF_SYNC_END | DIJUN_BENCH_DMA_BUF_SYNC_READ) &&
          g_r3p1_sync.ev_cnt == 4 &&
          g_r3p1_sync.ev[0] == 'G' && g_r3p1_sync.ev[1] == 'S' &&
          g_r3p1_sync.ev[2] == 'E' && g_r3p1_sync.ev[3] == 'U',
          "R3.1 AVBuffer guard executes strict order GET_NB -> START|READ -> END|READ -> UNREF");

    /* 4. Buffer path with NativeBuffer but negative fd: skips sync yet still unrefs NativeBuffer */
    memset(&g_r3p1_sync, 0, sizeof(g_r3p1_sync));
    g_r3p1_sync.return_nb = 1;
    g_r3p1_sync.nb_fd = -1;
    dijun_bench_lb_read_sync_begin_avbuf(&rsg, &sops, &g_r3p1_sync, &fake_avbuf,
                                         mock_r3p1_get_nb, mock_r3p1_extract_fd, mock_r3p1_nb_unref);
    dijun_bench_lb_read_sync_end(&rsg);
    CHECK(g_r3p1_sync.sync_cnt == 0 && g_r3p1_sync.nb_refcnt == 0,
          "R3.1 AVBuffer with fd=-1 skips ioctl and releases NativeBuffer ref");

    /* 5. Buffer path SW/ashmem (get_nb returns NULL): clean no-op */
    memset(&g_r3p1_sync, 0, sizeof(g_r3p1_sync));
    g_r3p1_sync.return_nb = 0;
    dijun_bench_lb_read_sync_begin_avbuf(&rsg, &sops, &g_r3p1_sync, &fake_avbuf,
                                         mock_r3p1_get_nb, mock_r3p1_extract_fd, mock_r3p1_nb_unref);
    dijun_bench_lb_read_sync_end(&rsg);
    CHECK(g_r3p1_sync.sync_cnt == 0 && g_r3p1_sync.nb_refcnt == 0 && g_r3p1_sync.ev_cnt == 1,
          "R3.1 SW/ashmem AVBuffer (NULL NativeBuffer) cleanly skips sync");

    /* 6. Missing nb_unref function pointer must NEVER call get_nb (prevents ref leak) */
    memset(&g_r3p1_sync, 0, sizeof(g_r3p1_sync));
    g_r3p1_sync.return_nb = 1;
    g_r3p1_sync.nb_fd = 99;
    dijun_bench_lb_read_sync_begin_avbuf(&rsg, &sops, &g_r3p1_sync, &fake_avbuf,
                                         mock_r3p1_get_nb, mock_r3p1_extract_fd, NULL);
    dijun_bench_lb_read_sync_end(&rsg);
    CHECK(g_r3p1_sync.ev_cnt == 0 && g_r3p1_sync.nb_refcnt == 0,
          "R3.1 missing nb_unref skips get_nb to prevent NativeBuffer ref leak");
}

/* ---- Test 5G: R3.1 Layer B Surface VideoEncoder 1-Frame Warmup Cycle (TSan Async) ---- */
struct mock_r3p1_warmup_ctx {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       cb_tid;
    int             cb_thread_spawned;
    int             fail_start;
    int             fail_zero_fill;
    int             req_busy_times;
    int             req_calls;
    int             fence_pipe_w;
    int             fence_closed;
    uint8_t         frame_buf[64];
    int             out_q_flags[8];
    int             out_q_head;
    int             out_q_cnt;
    int             eos_notified_flag;
    int             step_cnt;
    char            steps[24];
};

static void mock_w_push_step(struct mock_r3p1_warmup_ctx *c, char s)
{
    pthread_mutex_lock(&c->mu);
    if (c->step_cnt < 24) c->steps[c->step_cnt++] = s;
    pthread_mutex_unlock(&c->mu);
}

static void *mock_w_async_enc_thread(void *arg)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)arg;
    pthread_mutex_lock(&c->mu);
    while (!c->eos_notified_flag) {
        pthread_cond_wait(&c->cv, &c->mu);
    }
    /* Emit 3 async outputs: CODEC_DATA(0), FRAME(0), EOS(1) */
    c->out_q_flags[0] = 0;
    c->out_q_flags[1] = 0;
    c->out_q_flags[2] = 1; /* EOS */
    c->out_q_head = 0;
    c->out_q_cnt = 3;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static int mock_w_prepare(void *v)
{
    mock_w_push_step((struct mock_r3p1_warmup_ctx *)v, 'P');
    return 0;
}

static int mock_w_start(void *v)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    mock_w_push_step(c, 'S');
    if (c->fail_start) return -1;
    if (!c->fail_zero_fill) {
        if (pthread_create(&c->cb_tid, NULL, mock_w_async_enc_thread, c) == 0) {
            c->cb_thread_spawned = 1;
        }
    }
    return 0;
}

static int mock_w_req_buf(void *v, void **out_nwb, int *out_fence)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    c->req_calls++;
    if (c->req_calls <= c->req_busy_times) {
        mock_w_push_step(c, 'b');
        *out_nwb = NULL;
        *out_fence = -1;
        return -1;
    }
    mock_w_push_step(c, 'R');
    int pfd[2] = { -1, -1 };
    if (pipe(pfd) == 0) {
        c->fence_pipe_w = pfd[1];
        *out_fence = pfd[0];
    } else {
        *out_fence = -1;
    }
    *out_nwb = c->frame_buf;
    return 0;
}

static void mock_w_wait_close_fence(void *v, int fence_fd)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    mock_w_push_step(c, 'C');
    if (fence_fd >= 0) {
        (void)close(fence_fd);
        c->fence_closed = 1;
    }
    if (c->fence_pipe_w >= 0) {
        (void)close(c->fence_pipe_w);
        c->fence_pipe_w = -1;
    }
}

static int mock_w_zero_fill(void *v, void *nwb)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    mock_w_push_step(c, 'Z');
    if (c->fail_zero_fill) return -1;
    memset(nwb, 0, sizeof(c->frame_buf));
    return 0;
}

static int mock_w_flush_buf(void *v, void *nwb)
{
    (void)nwb;
    mock_w_push_step((struct mock_r3p1_warmup_ctx *)v, 'F');
    return 0;
}

static int mock_w_abort_buf(void *v, void *nwb)
{
    (void)nwb;
    mock_w_push_step((struct mock_r3p1_warmup_ctx *)v, 'A');
    return 0;
}

static int mock_w_notify_eos(void *v)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    mock_w_push_step(c, 'N');
    pthread_mutex_lock(&c->mu);
    c->eos_notified_flag = 1;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return 0;
}

static void mock_w_drain_eos(void *v, uint32_t timeout_ms, uint32_t *out_freed, int *out_eos)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    mock_w_push_step(c, 'D');
    uint32_t freed = 0u;
    int eos_seen = 0;
    uint64_t deadline = dijun_bench_now_ns() + (uint64_t)timeout_ms * 1000000ULL;
    while (!eos_seen && dijun_bench_now_ns() < deadline) {
        int got = 0, is_eos = 0;
        pthread_mutex_lock(&c->mu);
        if (c->out_q_cnt > 0) {
            is_eos = c->out_q_flags[c->out_q_head++];
            c->out_q_cnt--;
            got = 1;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 10000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&c->cv, &c->mu, &ts);
        }
        pthread_mutex_unlock(&c->mu);
        if (got) {
            freed++;
            if (is_eos) eos_seen = 1;
        }
    }
    if (out_freed) *out_freed = freed;
    if (out_eos) *out_eos = eos_seen;
}

static int mock_w_stop(void *v)
{
    struct mock_r3p1_warmup_ctx *c = (struct mock_r3p1_warmup_ctx *)v;
    mock_w_push_step(c, 'T');
    if (c->cb_thread_spawned) {
        pthread_mutex_lock(&c->mu);
        c->eos_notified_flag = 1;
        pthread_cond_broadcast(&c->cv);
        pthread_mutex_unlock(&c->mu);
        (void)pthread_join(c->cb_tid, NULL);
        c->cb_thread_spawned = 0;
    }
    return 0;
}

static void mock_w_destroy_enc(void *v)
{
    mock_w_push_step((struct mock_r3p1_warmup_ctx *)v, 'X');
}

static void mock_w_destroy_win(void *v)
{
    mock_w_push_step((struct mock_r3p1_warmup_ctx *)v, 'W');
}

static void test_r3p1_venc_surface_warmup_cycle(void)
{
    struct dijun_bench_venc_warmup_ops wops = {
        mock_w_prepare, mock_w_start, mock_w_req_buf, mock_w_wait_close_fence,
        mock_w_zero_fill, mock_w_flush_buf, mock_w_abort_buf, mock_w_notify_eos,
        mock_w_drain_eos, mock_w_stop, mock_w_destroy_enc, mock_w_destroy_win
    };

    /* Case 1: Full 1-frame Surface encode + async EOS drain + strict teardown + fd_delta==0 */
    int fd0 = dijun_bench_count_open_fds();
    struct mock_r3p1_warmup_ctx wc;
    memset(&wc, 0, sizeof(wc));
    wc.fence_pipe_w = -1;
    wc.req_busy_times = 1; /* exercise 1 busy retry before request_buf succeeds */
    memset(wc.frame_buf, 0xA5, sizeof(wc.frame_buf));
    pthread_mutex_init(&wc.mu, NULL);
    pthread_cond_init(&wc.cv, NULL);

    struct dijun_bench_venc_warmup_result wres;
    dijun_bench_run_venc_surface_warmup(&wops, &wc, 1000u, &wres);
    pthread_cond_destroy(&wc.cv);
    pthread_mutex_destroy(&wc.mu);

    int fd1 = dijun_bench_count_open_fds();
    int all_zero = 1;
    for (size_t i = 0u; i < sizeof(wc.frame_buf); i++) {
        if (wc.frame_buf[i] != 0u) { all_zero = 0; break; }
    }
    CHECK(wres.started == 1 && wres.frame_flushed == 1 && wres.eos_notified == 1 &&
          wres.eos_received == 1 && wres.out_bufs_freed == 3u &&
          wres.aborted_buf == 0 && wres.stopped == 1,
          "R3.1 venc surface warmup completes full 1-frame encode + EOS drain cycle");
    CHECK(all_zero == 1 && wc.fence_closed == 1 && fd1 == fd0,
          "R3.1 warmup zero-fills frame, closes fence fd, and leaves fd_delta == 0");
    wc.steps[wc.step_cnt < 24 ? wc.step_cnt : 23] = '\0';
    CHECK(strcmp(wc.steps, "PSbRCZFNDTXW") == 0,
          "R3.1 warmup enforces exact sequence prepare->start->req->fill->flush->eos->drain->stop->destroy_enc->destroy_win");

    /* Case 2: zero_fill failure aborts buffer cleanly without flushing or notify_eos */
    memset(&wc, 0, sizeof(wc));
    wc.fence_pipe_w = -1;
    wc.fail_zero_fill = 1;
    pthread_mutex_init(&wc.mu, NULL);
    pthread_cond_init(&wc.cv, NULL);
    dijun_bench_run_venc_surface_warmup(&wops, &wc, 500u, &wres);
    pthread_cond_destroy(&wc.cv);
    pthread_mutex_destroy(&wc.mu);
    wc.steps[wc.step_cnt < 24 ? wc.step_cnt : 23] = '\0';
    CHECK(wres.started == 1 && wres.frame_flushed == 0 && wres.aborted_buf == 1 &&
          wres.eos_notified == 0 && wres.stopped == 1 &&
          strcmp(wc.steps, "PSRCZATXW") == 0,
          "R3.1 warmup aborts unmapped buffer and preserves stop->destroy_enc->destroy_win order");

    /* Case 3: start failure skips stop while preserving destroy_enc->destroy_win order */
    memset(&wc, 0, sizeof(wc));
    wc.fence_pipe_w = -1;
    wc.fail_start = 1;
    pthread_mutex_init(&wc.mu, NULL);
    pthread_cond_init(&wc.cv, NULL);
    dijun_bench_run_venc_surface_warmup(&wops, &wc, 500u, &wres);
    pthread_cond_destroy(&wc.cv);
    pthread_mutex_destroy(&wc.mu);
    wc.steps[wc.step_cnt < 24 ? wc.step_cnt : 23] = '\0';
    CHECK(wres.started == 0 && wres.stopped == 0 && wres.frame_flushed == 0 &&
          strcmp(wc.steps, "PSXW") == 0,
          "R3.1 warmup skips stop when venc_start fails and destroys enc before win");
}

/* ---- Test 6: 6-Thread Concurrent Mock Stress + fd_delta == 0 ---- */
struct mock_worker_ctx {
    uint32_t           id;
    int                is_encoder;
    const char        *stream_path;
    pthread_barrier_t *barrier;
    struct dijun_concurrent_worker_stat *st;
};

static void *mock_conc_worker(void *arg)
{
    struct mock_worker_ctx *w = (struct mock_worker_ctx *)arg;
    struct dijun_concurrent_worker_stat *st = w->st;
    memset(st, 0, sizeof(*st));
    st->worker_id = w->id;
    snprintf(st->role, sizeof(st->role), "%s_%u", w->is_encoder ? "venc" : "vdec", w->id);
    snprintf(st->codec, sizeof(st->codec), "hevc");
    st->width = 320u;
    st->height = 180u;

    (void)pthread_barrier_wait(w->barrier);

    /* Exercise real OS fd open/close + stream read + YUV quality/PSNR under concurrency */
    int pfd[2] = { -1, -1 };
    if (pipe(pfd) != 0) {
        st->error_code = -errno;
        return NULL;
    }
    uint8_t tok = (uint8_t)(0xA0u + w->id);
    uint8_t got = 0u;
    if (write(pfd[1], &tok, 1u) == 1 && read(pfd[0], &got, 1u) == 1 && got == tok) {
        size_t sz = (size_t)320u * 180u * 3u / 2u;
        uint8_t *buf = (uint8_t *)malloc(sz);
        if (buf) {
            for (uint32_t f = 0u; f < 10u; f++) {
                dijun_bench_gen_yuv_frame(buf, 320u, 180u, 320u, 180u, DIJUN_BENCH_FMT_NV12, f + w->id);
                struct dijun_frame_quality q;
                if (dijun_bench_check_frame_quality(buf, sz, 320u, 180u, 320u, 180u,
                                                    DIJUN_BENCH_FMT_NV12, &q) == 0 && q.valid) {
                    st->in_frames++;
                    st->out_frames++;
                    st->hw_frames++;
                    st->zerocopy_frames++;
                    if (st->min_std_y == 0.0 || q.std_y < st->min_std_y) st->min_std_y = q.std_y;
                }
            }
            free(buf);
        }
        if (!w->is_encoder && w->stream_path) {
            uint8_t *raw = NULL;
            size_t rlen = 0u;
            if (dijun_bench_read_entire_file(w->stream_path, &raw, &rlen) == 0) {
                free(raw);
            } else {
                st->error_code = -ENOENT;
            }
        }
    } else {
        st->error_code = -EIO;
    }
    close(pfd[0]);
    close(pfd[1]);
    st->fps = 240.0;
    st->passed = (st->error_code == 0 && st->out_frames == 10u) ? 1 : 0;
    return NULL;
}

static void test_concurrent_6workers_and_json(const char *streams_dir, const char *json_out_path)
{
    int fd_before = dijun_bench_count_open_fds();
    CHECK(fd_before > 0, "count_open_fds works on Linux /proc/self/fd");

    struct dijun_bench_report *rep = (struct dijun_bench_report *)calloc(1u, sizeof(*rep));
    CHECK(rep != NULL, "alloc bench report");
    if (!rep) return;

    snprintf(rep->suite_version, sizeof(rep->suite_version), "host-unit-test-1.0");
    snprintf(rep->streams_dir, sizeof(rep->streams_dir), "%s", streams_dir);
    rep->strict_hw = 1;
    rep->vpu_probe_ok = 1;
    rep->dec_caps_mask = 0x3Fu;
    rep->enc_caps_mask = 0x37u;
    rep->dec_max_width = 8192u; rep->dec_max_height = 4320u;
    rep->enc_max_width = 7680u; rep->enc_max_height = 4320u;
    rep->os4_vpusdk_ready = 1u;
    rep->max_ext_out_bufs = 34u;
    snprintf(rep->backend_desc, sizeof(rep->backend_desc), "XRING_O1 \"VCMD\" \\HW");

    rep->omx_component_count = 2u;
    snprintf(rep->omx_components[0], 64u, "OMX.xring.video.decoder.hevc");
    snprintf(rep->omx_components[1], 64u, "OMX.dijun.video.decoder.av1");

    rep->oh_cap_count = 1u;
    snprintf(rep->oh_caps[0].name, 96u, "OMX.xring.video.decoder.hevc");
    snprintf(rep->oh_caps[0].mime, 48u, "video/hevc");
    rep->oh_caps[0].is_hardware = 1;
    rep->oh_caps[0].max_width = 8192; rep->oh_caps[0].max_height = 4320;
    rep->oh_caps[0].has_nv12 = 1; rep->oh_caps[0].has_p010 = 1;
    rep->oh_caps[0].native_format_count = 2u;
    rep->oh_caps[0].native_formats[0] = 24;
    rep->oh_caps[0].native_formats[1] = 35;

    rep->case_count = 3u;
    struct dijun_bench_case_result *c = &rep->cases[0];
    snprintf(c->case_id, sizeof(c->case_id), "la_enc_4k60_hevc_p010_hdrvivid");
    snprintf(c->layer, sizeof(c->layer), "layer_a");
    snprintf(c->direction, sizeof(c->direction), "encode");
    snprintf(c->mode, sizeof(c->mode), "vdi_zc");
    snprintf(c->codec, sizeof(c->codec), "hevc");
    snprintf(c->component_name, sizeof(c->component_name), "dijun_vpu_bridge.venc.hevc");
    c->width = 3840u; c->height = 2160u; c->bit_depth = 10u; c->target_fps = 60u;
    c->is_encoder = 1; c->is_hdr_vivid = 1; c->hdr_audit_required = 1;
    c->hdr_audit.vui_present = 1; c->hdr_audit.color_primaries = 9u;
    c->hdr_audit.transfer_characteristics = 18u; c->hdr_audit.matrix_coeffs = 9u;
    c->hdr_audit.has_nal39_prefix_sei = 1; c->hdr_audit.has_cuva_hdr_vivid_sei = 1;
    c->hdr_audit.cuva_payload_len = 10u;
    c->in_frames = 60u; c->out_frames = 60u; c->hw_frames = 60u; c->zerocopy_frames = 60u;
    c->fps = 88.5; c->fps_floor = 60.0; c->first_frame_ms = 11.2;
    c->p50_ms = 10.8; c->p99_ms = 13.4;
    c->psnr_required = 1; c->psnr_floor_db = 32.0; c->psnr_samples = 4u;
    c->min_psnr_db = 38.7; c->avg_psnr_db = 39.4;
    c->cap_is_hardware = 1; c->irq_enforced = 1;
    c->vpu_irq_before = 10ULL; c->vpu_irq_after = 75ULL;
    c->fd_checked = 1; c->fd_before = fd_before; c->fd_after = fd_before; c->fd_delta = 0;
    dijun_bench_evaluate_case(c, 1);
    CHECK(c->passed == 1, "report synthetic HDR Vivid encode case passes");

    /* Second report entry: F3 honest Layer B VP9 SW northbound boundary case */
    struct dijun_bench_case_result *c1 = &rep->cases[1];
    snprintf(c1->case_id, sizeof(c1->case_id), "lb_dec_1080p60_vp9_buf");
    snprintf(c1->layer, sizeof(c1->layer), "layer_b");
    snprintf(c1->direction, sizeof(c1->direction), "decode");
    snprintf(c1->mode, sizeof(c1->mode), "buffer_sw_northbound");
    snprintf(c1->codec, sizeof(c1->codec), "vp9");
    snprintf(c1->component_name, sizeof(c1->component_name), "OH.Media.Codec.Decoder.Video.VP9");
    snprintf(c1->upstream_boundary, sizeof(c1->upstream_boundary),
             "libhcodec_3proto_ceiling(avc/hevc/vvc); hw_verified_in_layer_a");
    c1->width = 1920u; c1->height = 1080u; c1->bit_depth = 8u; c1->target_fps = 60u;
    c1->in_frames = 60u; c1->out_frames = 60u;
    c1->fps = 52.0; c1->fps_floor = 0.0; c1->first_frame_ms = 19.0;
    c1->p50_ms = 18.2; c1->p99_ms = 24.5;
    c1->min_std_y = 43.1; c1->psnr_required = 1; c1->psnr_floor_db = 35.0;
    c1->psnr_samples = 3u; c1->min_psnr_db = 43.5; c1->avg_psnr_db = 44.1;
    c1->cap_is_hardware = 0; c1->cap_checked = 1; c1->is_upstream_sw_boundary = 1;
    c1->irq_enforced = 1; c1->vpu_irq_before = 75ULL; c1->vpu_irq_after = 75ULL;
    c1->fd_checked = 1; c1->fd_before = fd_before; c1->fd_after = fd_before; c1->fd_delta = 0;
    dijun_bench_evaluate_case(c1, 1);
    CHECK(c1->passed == 1, "report synthetic F3 VP9 SW northbound case passes");

    /* Third report entry: R3.2 pure-HW AFBC Surface 4K60 P010 decode probe */
    struct dijun_bench_case_result *c2 = &rep->cases[2];
    snprintf(c2->case_id, sizeof(c2->case_id), "afbc_dec_4k60_hevc_p010_surf");
    snprintf(c2->layer, sizeof(c2->layer), "layer_b");
    snprintf(c2->direction, sizeof(c2->direction), "decode");
    snprintf(c2->mode, sizeof(c2->mode), "afbc_hw_surf");
    snprintf(c2->codec, sizeof(c2->codec), "hevc");
    snprintf(c2->component_name, sizeof(c2->component_name), "OMX.xring.video.decoder.hevc");
    c2->width = 3840u; c2->height = 2160u; c2->bit_depth = 10u; c2->target_fps = 60u;
    c2->in_frames = 60u; c2->out_frames = 60u; c2->hw_frames = 60u; c2->zerocopy_frames = 60u;
    c2->fps = 112.4; c2->fps_floor = 60.0; c2->first_frame_ms = 14.2;
    c2->p50_ms = 8.4; c2->p99_ms = 10.9;
    c2->psnr_required = 0; c2->cap_is_hardware = 1; c2->cap_checked = 1;
    c2->afbc_hw_surf_mode = 1; c2->expected_frames = 60u;
    c2->surf_req_usage = dijun_bench_afbc_hw_surf_usage();
    c2->async_err_count = 0u; c2->last_async_err = 0;
    c2->irq_enforced = 1; c2->vpu_irq_before = 200ULL; c2->vpu_irq_after = 264ULL;
    c2->fd_checked = 1; c2->fd_before = fd_before; c2->fd_after = fd_before; c2->fd_delta = 0;
    for (uint32_t fi = 0u; fi < 60u; fi++) {
        dijun_bench_record_afbc_surf_bh(c2, 35, dijun_bench_afbc_hw_surf_usage(),
                                        25415680, 3840, 2160, 7680,
                                        DIJUN_BENCH_MOD_AFBC_16x16_SPLIT, 524288u);
    }
    dijun_bench_evaluate_case(c2, 1);
    CHECK(c2->passed == 1 && c2->surf_bh_is_afbc == 1 && c2->surf_bh_has_cpu_access == 0 &&
          c2->surf_frames_acquired == 60u && c2->surf_afbc_frames == 60u,
          "report synthetic R3.2 AFBC HW Surface 4K60 P010 case passes");

    /* Run 6-thread concurrent mock stress */
    char spath[512];
    snprintf(spath, sizeof(spath), "%s/dec_720x1280_hevc.h265", streams_dir);
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 6u);
    pthread_t tids[6];
    struct mock_worker_ctx wctx[6];
    rep->concurrent.executed = 1;
    rep->concurrent.vdec_workers = 4u;
    rep->concurrent.venc_workers = 2u;
    rep->concurrent.fd_before = fd_before;

    uint64_t t0 = dijun_bench_now_ns();
    for (uint32_t i = 0u; i < 6u; i++) {
        wctx[i].id = i;
        wctx[i].is_encoder = (i >= 4u) ? 1 : 0;
        wctx[i].stream_path = spath;
        wctx[i].barrier = &bar;
        wctx[i].st = &rep->concurrent.workers[i];
        CHECK(pthread_create(&tids[i], NULL, mock_conc_worker, &wctx[i]) == 0, "spawn worker");
    }
    for (uint32_t i = 0u; i < 6u; i++) {
        (void)pthread_join(tids[i], NULL);
        CHECK(rep->concurrent.workers[i].passed == 1, "concurrent worker passed");
    }
    pthread_barrier_destroy(&bar);
    rep->concurrent.wall_ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
    rep->concurrent.aggregate_fps = 1440.0;
    rep->concurrent.fd_after = dijun_bench_count_open_fds();
    rep->concurrent.fd_delta = rep->concurrent.fd_after - rep->concurrent.fd_before;
    rep->concurrent.passed = (rep->concurrent.fd_delta == 0) ? 1 : 0;
    CHECK(rep->concurrent.fd_delta == 0, "6-worker concurrent stress fd_delta == 0");

    rep->fd_start = fd_before;
    rep->fd_end = dijun_bench_count_open_fds();
    rep->fd_delta = rep->fd_end - rep->fd_start;
    rep->lb_fd_base = fd_before;
    rep->lb_fd_after = rep->fd_end;
    rep->lb_fd_delta = rep->lb_fd_after - rep->lb_fd_base;
    rep->lb_warmup_fds = 0;
    rep->total_passed = 3u;
    rep->overall_pass = 1;

    dijun_bench_print_table(rep);
    if (json_out_path && json_out_path[0]) {
        CHECK(dijun_bench_write_json_report(json_out_path, rep) == 0, "write JSON report");
    }
    free(rep);
}

/* ---- Test 6: R3.2 Pure-HW AFBC Surface Spec, Usage Mask, BufferHandle & Gate Contract ---- */
static void test_r3p2_afbc_hw_surf_contract_and_gates(void)
{
    size_t cnt = 0u;
    const struct dijun_afbc_hw_surf_case_spec *specs = dijun_bench_afbc_hw_surf_specs(&cnt);
    CHECK(specs != NULL && cnt == 4u, "AFBC HW Surface spec table has exactly 4 cases");
    if (!specs || cnt != 4u) return;

    const char *exp_ids[4] = {
        "afbc_dec_1080p60_h264_surf",
        "afbc_dec_1080p60_hevc_surf",
        "afbc_dec_4k60_hevc_8bit_surf",
        "afbc_dec_4k60_hevc_p010_surf",
    };
    const uint32_t exp_w[4] = { 1920u, 1920u, 3840u, 3840u };
    const uint32_t exp_h[4] = { 1080u, 1080u, 2160u, 2160u };
    const uint32_t exp_bd[4] = { 8u, 8u, 8u, 10u };
    const double exp_fps[4] = { 120.0, 120.0, 60.0, 60.0 };
    const int32_t exp_fmt[4] = { 24, 24, 24, 35 };

    for (size_t i = 0u; i < cnt; i++) {
        CHECK(strcmp(specs[i].case_id, exp_ids[i]) == 0, "AFBC case_id matches spec");
        CHECK(specs[i].width == exp_w[i] && specs[i].height == exp_h[i],
              "AFBC case dimensions match spec");
        CHECK(specs[i].expected_frames == 60u, "AFBC case expects 60 frames");
        CHECK(specs[i].bit_depth == exp_bd[i], "AFBC case bit_depth matches spec");
        CHECK(fabs(specs[i].min_fps - exp_fps[i]) < 1e-6, "AFBC case FPS floor matches spec");
        CHECK(specs[i].expected_nb_fmt == exp_fmt[i], "AFBC case expected NativeBuffer format matches");
        CHECK((specs[i].surface_usage & DIJUN_BENCH_USAGE_CPU_READ) == 0ULL,
              "AFBC usage MUST NOT set CPU_READ");
        CHECK((specs[i].surface_usage & DIJUN_BENCH_USAGE_CPU_WRITE) == 0ULL,
              "AFBC usage MUST NOT set CPU_WRITE");
        CHECK((specs[i].surface_usage & DIJUN_BENCH_USAGE_CPU_READ_OFTEN) == 0ULL,
              "AFBC usage MUST NOT set CPU_READ_OFTEN");
        CHECK((specs[i].surface_usage & DIJUN_BENCH_USAGE_CPU_HW_BOTH) == 0ULL,
              "AFBC usage MUST NOT set CPU_HW_BOTH");
        CHECK((specs[i].surface_usage & DIJUN_BENCH_USAGE_VIDEO_DECODER) != 0ULL,
              "AFBC usage includes VIDEO_DECODER");
        CHECK((specs[i].surface_usage & DIJUN_BENCH_USAGE_HW_COMPOSER) != 0ULL,
              "AFBC usage includes HW_COMPOSER for scanout AFBC selection");
        CHECK(dijun_bench_usage_is_pure_hw_afbc(specs[i].surface_usage) == 1,
              "AFBC spec usage passes pure-HW AFBC validator");
    }

    uint64_t u_hw = dijun_bench_afbc_hw_surf_usage();
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw) == 1, "default AFBC usage is pure HW");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw | DIJUN_BENCH_USAGE_CPU_READ) == 0,
          "validator rejects CPU_READ");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw | DIJUN_BENCH_USAGE_CPU_WRITE) == 0,
          "validator rejects CPU_WRITE");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw | DIJUN_BENCH_USAGE_CPU_READ_OFTEN) == 0,
          "validator rejects CPU_READ_OFTEN");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw | DIJUN_BENCH_USAGE_CPU_HW_BOTH) == 0,
          "validator rejects CPU_HW_BOTH");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw | DIJUN_BENCH_USAGE_NO_AFBC_HINT) == 0,
          "validator rejects NO_AFBC_HINT");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw & ~DIJUN_BENCH_USAGE_HW_COMPOSER) == 0,
          "validator rejects missing HW_COMPOSER");
    CHECK(dijun_bench_usage_is_pure_hw_afbc(u_hw & ~DIJUN_BENCH_USAGE_VIDEO_DECODER) == 0,
          "validator rejects missing VIDEO_DECODER");

    /* BufferHandle DJMD modifier extraction (with and without reserveFds offset) */
    struct fake_bh_with_reserve {
        uint8_t base[56];
        int32_t reserve[8];
    } fbh;
    memset(&fbh, 0, sizeof(fbh));
    fbh.reserve[0] = (int32_t)DIJUN_BENCH_BH_MOD_MAGIC;
    fbh.reserve[1] = (int32_t)(uint32_t)(DIJUN_BENCH_MOD_AFBC_16x16_SPLIT & 0xFFFFFFFFULL);
    fbh.reserve[2] = (int32_t)(uint32_t)(DIJUN_BENCH_MOD_AFBC_16x16_SPLIT >> 32u);
    fbh.reserve[3] = 131072;
    uint64_t ext_mod = 0ULL;
    uint32_t ext_hdr = 0u;
    CHECK(dijun_bench_extract_bh_modifier(&fbh, 56u, 0u, 4u, &ext_mod, &ext_hdr) == 1 &&
          ext_mod == DIJUN_BENCH_MOD_AFBC_16x16_SPLIT && ext_hdr == 131072u &&
          dijun_bench_modifier_is_afbc(ext_mod) == 1,
          "extract_bh_modifier decodes AFBC_16x16_SPLIT & header bytes cleanly");

    memset(&fbh, 0, sizeof(fbh));
    fbh.reserve[0] = 7; /* reserveFd[0] */
    fbh.reserve[1] = 8; /* reserveFd[1] */
    fbh.reserve[2] = (int32_t)DIJUN_BENCH_BH_MOD_MAGIC;
    fbh.reserve[3] = (int32_t)(uint32_t)(DIJUN_BENCH_MOD_AFBC_16x16_SPLIT & 0xFFFFFFFFULL);
    fbh.reserve[4] = (int32_t)(uint32_t)(DIJUN_BENCH_MOD_AFBC_16x16_SPLIT >> 32u);
    fbh.reserve[5] = 524288;
    CHECK(dijun_bench_extract_bh_modifier(&fbh, 56u, 2u, 4u, &ext_mod, &ext_hdr) == 1 &&
          ext_mod == DIJUN_BENCH_MOD_AFBC_16x16_SPLIT && ext_hdr == 524288u,
          "extract_bh_modifier respects reserveFds offset");

    CHECK(dijun_bench_extract_bh_modifier(&fbh, 56u, 0u, 2u, &ext_mod, &ext_hdr) == 0 &&
          ext_mod == 0ULL && ext_hdr == 0u,
          "extract_bh_modifier safely rejects reserveInts < 3");
    CHECK(dijun_bench_extract_bh_modifier(&fbh, 56u, 17u, 4u, &ext_mod, &ext_hdr) == 0,
          "extract_bh_modifier safely rejects reserveFds > 16");
    CHECK(dijun_bench_extract_bh_modifier(NULL, 56u, 0u, 4u, &ext_mod, &ext_hdr) == 0,
          "extract_bh_modifier safely rejects NULL");

    /* Sticky CPU access detection across multi-frame BufferHandle stream */
    struct dijun_bench_case_result sticky;
    memset(&sticky, 0, sizeof(sticky));
    dijun_bench_record_afbc_surf_bh(&sticky, 24, u_hw, 3133440, 1920, 1080, 1920,
                                    DIJUN_BENCH_MOD_AFBC_16x16_SPLIT, 131072u);
    dijun_bench_record_afbc_surf_bh(&sticky, 24, u_hw | DIJUN_BENCH_USAGE_CPU_READ,
                                    3133440, 1920, 1080, 1920, 0ULL, 0u);
    dijun_bench_record_afbc_surf_bh(&sticky, 24, u_hw, 3133440, 1920, 1080, 1920,
                                    DIJUN_BENCH_MOD_AFBC_16x16_SPLIT, 131072u);
    CHECK(sticky.surf_frames_acquired == 3u && sticky.surf_afbc_frames == 2u &&
          sticky.surf_bh_has_cpu_access == 1,
          "record_afbc_surf_bh keeps surf_bh_has_cpu_access sticky if any frame has CPU_READ");

    /* Healthy 1080p60 NV12 AFBC HW Surface case passes all gates */
    struct dijun_bench_case_result ok1080;
    memset(&ok1080, 0, sizeof(ok1080));
    snprintf(ok1080.case_id, sizeof(ok1080.case_id), "afbc_dec_1080p60_h264_surf");
    snprintf(ok1080.layer, sizeof(ok1080.layer), "layer_b");
    snprintf(ok1080.direction, sizeof(ok1080.direction), "decode");
    snprintf(ok1080.mode, sizeof(ok1080.mode), "afbc_hw_surf");
    snprintf(ok1080.codec, sizeof(ok1080.codec), "h264");
    snprintf(ok1080.component_name, sizeof(ok1080.component_name), "OMX.xring.video.decoder.avc");
    ok1080.width = 1920u; ok1080.height = 1080u; ok1080.bit_depth = 8u; ok1080.target_fps = 60u;
    ok1080.in_frames = 60u; ok1080.out_frames = 60u; ok1080.hw_frames = 60u; ok1080.zerocopy_frames = 60u;
    ok1080.fps = 185.0; ok1080.fps_floor = 120.0;
    ok1080.cap_is_hardware = 1; ok1080.cap_checked = 1;
    ok1080.afbc_hw_surf_mode = 1; ok1080.expected_frames = 60u;
    ok1080.surf_req_usage = u_hw;
    ok1080.irq_enforced = 1; ok1080.vpu_irq_before = 100ULL; ok1080.vpu_irq_after = 160ULL;
    ok1080.fd_checked = 1; ok1080.fd_before = 12; ok1080.fd_after = 12; ok1080.fd_delta = 0;
    dijun_bench_record_afbc_surf_bh(&ok1080, 24, u_hw, 3264512, 1920, 1080, 1920,
                                    DIJUN_BENCH_MOD_AFBC_16x16_SPLIT, 131072u);
    dijun_bench_evaluate_case(&ok1080, 1);
    CHECK(ok1080.passed == 1 && ok1080.gate1_hw_cap && ok1080.gate2_vdi_hw_zc &&
          ok1080.gate3_irq_delta && ok1080.gate4_pixel_psnr && ok1080.gate5_perf_and_drain,
          "healthy 1080p60 AFBC HW Surface case passes all 5 gates");

    /* Negative 1: async_err_count > 0 (e.g. 0x80001009) MUST fail G2 & G5 */
    struct dijun_bench_case_result bad = ok1080;
    bad.async_err_count = 1u;
    bad.last_async_err = (int32_t)0x80001009u;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate2_vdi_hw_zc == 0 && bad.gate5_perf_and_drain == 0,
          "AFBC gate rejects async_err_count > 0 (0x80001009)");

    /* Negative 2: vpu_irq_delta < expected_frames (59 < 60) MUST fail G3 */
    bad = ok1080;
    bad.vpu_irq_after = bad.vpu_irq_before + 59ULL;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate3_irq_delta == 0,
          "AFBC gate enforces vpu_irq_delta >= expected_frames");

    /* Negative 3: out_frames != expected_frames (59/60) MUST fail G5 */
    bad = ok1080;
    bad.out_frames = 59u;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate5_perf_and_drain == 0,
          "AFBC gate rejects partial drain (59/60)");

    /* Negative 4: fd_delta != 0 MUST fail G5 */
    bad = ok1080;
    bad.fd_after = bad.fd_before + 1;
    bad.fd_delta = 1;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate5_perf_and_drain == 0,
          "AFBC gate rejects fd_delta != 0");

    /* Negative 5: fps < floor (119.5 < 120.0) MUST fail G5 */
    bad = ok1080;
    bad.fps = 119.5;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate5_perf_and_drain == 0,
          "AFBC gate rejects 1080p fps < 120.0");

    /* Negative 6: surf_req_usage with CPU_READ MUST fail G2 */
    bad = ok1080;
    bad.surf_req_usage = u_hw | DIJUN_BENCH_USAGE_CPU_READ;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate2_vdi_hw_zc == 0,
          "AFBC gate rejects requested usage containing CPU_READ");

    /* Negative 7: actual BufferHandle usage with CPU_READ MUST fail G2 & G4 */
    bad = ok1080;
    bad.surf_bh_usage = u_hw | DIJUN_BENCH_USAGE_CPU_READ;
    bad.surf_bh_has_cpu_access = 1;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate2_vdi_hw_zc == 0 && bad.gate4_pixel_psnr == 0,
          "AFBC gate rejects BufferHandle usage containing CPU_READ");

    /* Negative 8: 4K60 P010 silent downgrade to 8-bit NV12 (format=24) MUST fail G4 */
    bad = ok1080;
    snprintf(bad.case_id, sizeof(bad.case_id), "afbc_dec_4k60_hevc_p010_surf");
    bad.width = 3840u; bad.height = 2160u; bad.bit_depth = 10u; bad.fps_floor = 60.0;
    bad.surf_bh_format = 24; /* Wrong: NV12 instead of P010=35 */
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate4_pixel_psnr == 0,
          "AFBC gate rejects 4K60 P010 downgrade to NV12 format");

    /* Negative 9: missing BufferHandle capture MUST fail G2 & G4 */
    bad = ok1080;
    bad.surf_bh_captured = 0;
    bad.surf_frames_acquired = 0u;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate2_vdi_hw_zc == 0 && bad.gate4_pixel_psnr == 0,
          "AFBC gate rejects missing BufferHandle capture");

    /* Negative 10: AFBC case cannot abuse is_upstream_sw_boundary exemption */
    bad = ok1080;
    bad.is_upstream_sw_boundary = 1;
    bad.cap_is_hardware = 0;
    snprintf(bad.codec, sizeof(bad.codec), "vp9");
    snprintf(bad.component_name, sizeof(bad.component_name), "OH.Media.Codec.Decoder.Video.VP9");
    snprintf(bad.upstream_boundary, sizeof(bad.upstream_boundary), "fake");
    bad.vpu_irq_after = bad.vpu_irq_before;
    bad.fail_reason[0] = '\0';
    dijun_bench_evaluate_case(&bad, 1);
    CHECK(bad.passed == 0 && bad.gate1_hw_cap == 0 && bad.gate3_irq_delta == 0,
          "AFBC gate blocks SW boundary exemption abuse");
}

/* ---- Test 15: R3.4 Real-Player Suite Core Algorithms & Stream Contracts ---- */
static void test_r3p4_realplayer_suite(const char *rp_streams_dir)
{
    /* 1. PTS parser & B-frame monotonicity / drift tracker */
    const char *sample_pts =
        "# count=6 format=au_index pts_us is_key\n"
        "0 0 1\n"
        "1 120000 0\n"
        "2 40000 0\n"
        "3 80000 0\n"
        "4 200000 0\n"
        "5 160000 0\n";
    struct dijun_rp_pts_list plist;
    CHECK(dijun_rp_parse_pts_text(sample_pts, &plist) == 0 && plist.count == 6u,
          "RP PTS parser parses B-frame decoding-order PTS list");
    CHECK(plist.items[0].pts_us == 0 && plist.items[0].is_keyframe == 1 &&
          plist.items[1].pts_us == 120000 && plist.items[2].pts_us == 40000,
          "RP PTS parser preserves exact reordered timestamps");

    int64_t exp_pts[6];
    for (size_t i = 0u; i < 6u; i++) exp_pts[i] = plist.items[i].pts_us;
    struct dijun_rp_pts_tracker tr;
    dijun_rp_pts_tracker_init(&tr, exp_pts, 6u);
    /* Display order output: strictly monotonic with <= 1ms jitter */
    const int64_t good_out[6] = { 0, 40500, 80000, 120800, 160000, 200000 };
    for (size_t i = 0u; i < 6u; i++) dijun_rp_pts_tracker_record(&tr, good_out[i]);
    CHECK(tr.samples == 6u && tr.monotonic_violations == 0u && tr.max_abs_err_us == 800,
          "RP PTS tracker accepts monotonic reordered output with <5ms drift");

    /* Negative: non-monotonic & >5ms drift */
    dijun_rp_pts_tracker_init(&tr, exp_pts, 6u);
    dijun_rp_pts_tracker_record(&tr, 80000);
    dijun_rp_pts_tracker_record(&tr, 40000); /* violation */
    dijun_rp_pts_tracker_record(&tr, 132000); /* 12ms err from 120000 */
    CHECK(tr.monotonic_violations == 1u && tr.max_abs_err_us == 12000,
          "RP PTS tracker catches non-monotonic jump and >5ms drift");
    dijun_rp_free_pts_list(&plist);

    /* 2. Corrupt packet injector */
    uint8_t fake_au[200];
    fake_au[0] = 0; fake_au[1] = 0; fake_au[2] = 0; fake_au[3] = 1;
    fake_au[4] = 0x41; /* non-IDR slice */
    for (size_t i = 5u; i < sizeof(fake_au); i++) fake_au[i] = (uint8_t)(i & 0xFFu);
    uint8_t cor_au[200];
    size_t cor_len = 0u;
    CHECK(dijun_rp_make_corrupt_packet(fake_au, sizeof(fake_au), cor_au, sizeof(cor_au), &cor_len) == 0,
          "RP corrupt injector succeeds on valid slice");
    CHECK(cor_len > 24u && cor_len < sizeof(fake_au) &&
          memcmp(cor_au, fake_au, 16u) == 0 &&
          memcmp(cor_au + 16u, fake_au + 16u, cor_len - 16u) != 0,
          "RP corrupt injector preserves start-code/NAL hdr while truncating & flipping payload");

    /* 3. ext_buf_miss rate-limit-aware & multi-sid parser */
    const char *diag_txt =
        "[001.100] other_log sid=1 ok\n"
        "[001.200] ext_buf_miss: sid=7 codec=1 cnt=1 dret=-99 avail=0 owned=12 bp=1\n"
        "[001.400] ext_buf_miss: sid=7 codec=1 cnt=4 dret=-99 avail=0 owned=12 bp=1\n"
        "[001.800] ext_buf_miss: sid=7 codec=1 cnt=16 dret=-99 avail=0 owned=13 bp=1\n"
        "[002.600] ext_buf_miss: sid=7 codec=1 cnt=64 dret=-99 avail=0 owned=14 bp=1\n"
        "[002.900] ext_buf_miss: sid=9 codec=2 cnt=4 dret=-99 avail=0 owned=10 bp=1\n"
        "[003.000] legacy ext_buf_miss without cnt\n";
    struct dijun_rp_ext_buf_miss_stats ms;
    dijun_rp_parse_ext_buf_miss_text(diag_txt, &ms);
    CHECK(ms.readable == 1 && ms.miss_lines == 6u && ms.distinct_sids == 2u && ms.miss_count == 69u,
          "RP diag parser reconstructs 1/4/16/64n rate-limited miss count (64+4+1=69)");

    /* 3b. Real file incremental cursor + atomic .prev rotation seam test */
    if (rp_streams_dir && rp_streams_dir[0]) {
        char dpath[512], ppath[528];
        snprintf(dpath, sizeof(dpath), "%s/.diag_cursor_unit_%ld.log",
                 rp_streams_dir, (long)getpid());
        snprintf(ppath, sizeof(ppath), "%s.prev", dpath);
        FILE *df = fopen(dpath, "w");
        if (df) {
            fputs("[000.1] ext_buf_miss: sid=1 codec=1 cnt=16 old_session_ignored\n", df);
            fclose(df);
            struct dijun_rp_diag_cursor cur;
            dijun_rp_diag_cursor_begin(dpath, NULL, &cur);
            /* Append 2 lines then rotate to .prev and write 1 more in new file */
            df = fopen(dpath, "a");
            if (df) {
                fputs("[001.0] ext_buf_miss: sid=2 codec=1 cnt=1\n", df);
                fputs("[001.5] ext_buf_miss: sid=2 codec=1 cnt=4\n", df);
                fclose(df);
            }
            (void)rename(dpath, ppath);
            df = fopen(dpath, "w");
            if (df) {
                fputs("[002.0] ext_buf_miss: sid=2 codec=1 cnt=16\n", df);
                fclose(df);
            }
            struct dijun_rp_ext_buf_miss_stats rot_ms;
            dijun_rp_diag_cursor_finish(&cur, 4.0, &rot_ms);
            CHECK(rot_ms.readable == 1 && rot_ms.rotated == 1 &&
                  rot_ms.miss_lines == 3u && rot_ms.miss_count == 16u &&
                  fabs(rot_ms.miss_per_sec - 4.0) < 0.01,
                  "RP diag cursor stitches incremental tail across .prev rotation & ignores pre-cursor misses");
            (void)unlink(dpath);
            (void)unlink(ppath);
        }
    }

    /* 4. YUV NV12 (1280x536 non-16) & P010 (1920x804) bottom 15% green-band scanner */
    {
        const uint32_t w = 1280u, h = 536u, stride = 1280u, slice_h = 544u;
        size_t sz = (size_t)stride * slice_h * 3u / 2u;
        uint8_t *buf = (uint8_t *)malloc(sz);
        CHECK(buf != NULL, "alloc 1280x536 NV12 bottom15 test buf");
        if (buf) {
            dijun_bench_gen_yuv_frame(buf, w, h, stride, slice_h, DIJUN_BENCH_FMT_NV12, 3u);
            struct dijun_rp_bottom15_scan sc;
            CHECK(dijun_rp_scan_yuv_bottom15(buf, sz, w, h, stride, slice_h,
                                             DIJUN_BENCH_FMT_NV12, &sc) == 0 &&
                  sc.valid && sc.zero_pixels == 0ULL && sc.zero_pct == 0.0,
                  "RP NV12 1280x536 clean frame reports 0.0% bottom15 green band");
            /* Zero out bottom 15% Y & UV rows -> must detect 100% green band */
            uint32_t y0 = (h * 85u) / 100u;
            memset(buf + (size_t)y0 * stride, 0, (size_t)(h - y0) * stride);
            size_t uv_off = (size_t)stride * slice_h;
            memset(buf + uv_off + (size_t)(y0 / 2u) * stride, 0,
                   (size_t)(h / 2u - y0 / 2u) * stride);
            CHECK(dijun_rp_scan_yuv_bottom15(buf, sz, w, h, stride, slice_h,
                                             DIJUN_BENCH_FMT_NV12, &sc) == 0 &&
                  sc.zero_pct > 99.5,
                  "RP NV12 1280x536 zeroed bottom15 detected as >99.5% green band");
            free(buf);
        }
    }
    {
        const uint32_t w = 320u, h = 160u, stride = 640u, slice_h = 160u;
        size_t sz = (size_t)stride * slice_h * 3u / 2u;
        uint8_t *buf = (uint8_t *)malloc(sz);
        CHECK(buf != NULL, "alloc P010 bottom15 test buf");
        if (buf) {
            dijun_bench_gen_yuv_frame(buf, w, h, stride, slice_h, DIJUN_BENCH_FMT_P010, 5u);
            struct dijun_rp_bottom15_scan sc;
            CHECK(dijun_rp_scan_yuv_bottom15(buf, sz, w, h, stride, slice_h,
                                             DIJUN_BENCH_FMT_P010, &sc) == 0 &&
                  sc.zero_pct == 0.0,
                  "RP P010 clean frame reports 0.0% bottom15 zero pixels");
            uint32_t y0 = (h * 85u) / 100u;
            memset(buf + (size_t)y0 * stride, 0, (size_t)(h - y0) * stride);
            size_t uv_off = (size_t)stride * slice_h;
            memset(buf + uv_off + (size_t)(y0 / 2u) * stride, 0,
                   (size_t)(h / 2u - y0 / 2u) * stride);
            CHECK(dijun_rp_scan_yuv_bottom15(buf, sz, w, h, stride, slice_h,
                                             DIJUN_BENCH_FMT_P010, &sc) == 0 &&
                  sc.zero_pct > 99.5,
                  "RP P010 zeroed bottom15 detected as >99.5% green band");
            free(buf);
        }
    }

    /* 5. GLES RGBA8888 top/mid/bottom15 visual analyzer & Pearson correlation */
    {
        const uint32_t w = 64u, h = 100u;
        uint8_t *rgba = (uint8_t *)malloc((size_t)w * h * 4u);
        CHECK(rgba != NULL, "alloc RGBA test frame");
        if (rgba) {
            /* Paint bottom-up GL buffer: gl_row 0..14 (visual bottom15) = pure bright green;
             * gl_row 15..99 (visual mid & top) = neutral mid-gray (128,128,128). */
            for (uint32_t row = 0u; row < h; row++) {
                uint8_t *p = rgba + (size_t)row * w * 4u;
                for (uint32_t x = 0u; x < w; x++) {
                    if (row < 15u) { p[x*4+0] = 0u; p[x*4+1] = 180u; p[x*4+2] = 0u; p[x*4+3] = 255u; }
                    else           { p[x*4+0] = 128u; p[x*4+1] = 128u; p[x*4+2] = 128u; p[x*4+3] = 255u; }
                }
            }
            struct dijun_rp_rgba_metrics rm;
            CHECK(dijun_rp_analyze_rgba_frame(rgba, w, h, w * 4u, 1, NULL, &rm) == 0 &&
                  rm.bot15_green_pct > 99.0 && rm.top15_green_pct < 0.1 &&
                  fabs(rm.mid_luma_mean - 128.0) < 1.0,
                  "RP RGBA bottom_up=1 accurately isolates bottom15 pure-green band & mid luma");
            /* Self-correlation of histogram must be ~1.0 */
            double self_r = dijun_rp_pearson_corr(rm.hist24, rm.hist24, DIJUN_RP_HIST_BINS);
            CHECK(self_r > 0.999, "RP Pearson self-correlation == 1.0");
            free(rgba);
        }
    }

    /* 6. Real generated streams validation (if rp_streams_dir supplied & present) */
    if (rp_streams_dir && rp_streams_dir[0]) {
        char path[512];
        /* 6a. Real rp3 .hvcc pack + ISO 14496-15 validator + Annex-B -> hvcC builder */
        snprintf(path, sizeof(path), "%s/rp3_aimax_1920x804_hevc10.hvcc", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_rp_hvcc_pack pack;
            CHECK(dijun_rp_load_hvcc_pack(path, &pack) == 0,
                  "RP real rp3_aimax_1920x804_hevc10.hvcc loads & validates all 60 length-prefixed AUs");
            CHECK(pack.hvcc_record != NULL && pack.hvcc_record[0] == 0x01u &&
                  pack.info.valid == 1 && pack.info.bit_depth_luma == 10u &&
                  pack.info.length_size_minus_one == 3u && pack.sample_count == 60u &&
                  pack.info.vps_count >= 1u && pack.info.sps_count >= 1u && pack.info.pps_count >= 1u,
                  "RP real hvcC record conforms to ISO 14496-15 Main10 4B-length contract");
            /* Negative test: corrupt version byte must be rejected */
            uint8_t bad_hvcc[32];
            memset(bad_hvcc, 0, sizeof(bad_hvcc));
            bad_hvcc[0] = 0x02u;
            struct dijun_rp_hvcc_info binfo;
            CHECK(dijun_rp_validate_hvcc_record(bad_hvcc, sizeof(bad_hvcc), &binfo) != 0,
                  "RP hvcC validator rejects version != 0x01");
            dijun_rp_free_hvcc_pack(&pack);
        }

        /* 6b. Annex-B -> hvcC + length-prefixed converter on real rp3 .h265 */
        snprintf(path, sizeof(path), "%s/rp3_aimax_1920x804_hevc10.h265", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t bs_len = 0u;
            CHECK(dijun_bench_read_entire_file(path, &bs, &bs_len) == 0 && bs != NULL,
                  "RP read real rp3_aimax_1920x804_hevc10.h265");
            if (bs) {
                uint8_t *built_hvcc = NULL; size_t built_len = 0u;
                struct dijun_rp_hvcc_info hinfo;
                CHECK(dijun_rp_build_hvcc_from_annexb(bs, bs_len, &built_hvcc, &built_len) == 0 &&
                      dijun_rp_validate_hvcc_record(built_hvcc, built_len, &hinfo) == 0 &&
                      hinfo.configuration_version == 0x01u && hinfo.bit_depth_luma == 10u &&
                      hinfo.bit_depth_chroma == 10u && hinfo.length_size_minus_one == 3u,
                      "RP Annex-B -> ISO 14496-15 hvcC builder produces valid 10-bit record");
                free(built_hvcc);

                struct dijun_bitstream_au_list aus;
                CHECK(dijun_bench_parse_annexb(bs, bs_len, DIJUN_BENCH_CODEC_HEVC, 24u, &aus) == 0 &&
                      aus.count == 60u && aus.codec_cfg_len > 0u,
                      "RP rp3 Annex-B parses 60 AUs with standalone VPS+SPS+PPS");
                if (aus.count > 0u) {
                    uint8_t *lp = NULL; size_t lp_len = 0u;
                    CHECK(dijun_rp_annexb_au_to_length_prefixed(bs + aus.items[0].offset,
                                                                aus.items[0].length, 1, 1,
                                                                &lp, &lp_len) == 0 &&
                          lp_len > 4u,
                          "RP Annex-B AU -> 4B BE length-prefixed AU conversion succeeds");
                    free(lp);
                    uint8_t *stripped = NULL; size_t slen = 0u;
                    CHECK(dijun_rp_strip_annexb_param_sets(bs + aus.items[0].offset,
                                                           aus.items[0].length, 1,
                                                           &stripped, &slen) == 0 && slen > 4u,
                          "RP strip_annexb_param_sets retains VCL NALUs cleanly");
                    free(stripped);
                }
                dijun_bench_free_au_list(&aus);
                free(bs);
            }
        }

        /* 6c. Real rp1 .pts + .ref, rp2 .ref, and rp_visual_refs.txt */
        snprintf(path, sizeof(path), "%s/rp1_imgo_720p_h264_bframe.pts", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_rp_pts_list rpts;
            CHECK(dijun_rp_load_pts_file(path, &rpts) == 0 && rpts.count == 120u &&
                  rpts.items[45].is_keyframe == 0 && rpts.items[90].is_keyframe == 0,
                  "RP real rp1 .pts has 120 entries and AU 45/90 are non-keyframes");
            dijun_rp_free_pts_list(&rpts);
        }
        snprintf(path, sizeof(path), "%s/rp2_widescreen_1280x536_h264.ref", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_ref_baseline r2;
            CHECK(dijun_bench_load_ref_file(path, &r2) == 0 &&
                  r2.width == 1280u && r2.height == 536u && r2.total_frames == 60u,
                  "RP real rp2 1280x536 .ref loads cleanly");
            dijun_bench_free_ref_file(&r2);
        }
        snprintf(path, sizeof(path), "%s/rp_visual_refs.txt", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_rp_visual_ref vrefs[8];
            size_t vcnt = 0u;
            CHECK(dijun_rp_load_visual_refs_file(path, vrefs, 8u, &vcnt) == 0 && vcnt == 3u &&
                  vrefs[0].ref_bot15_green_pct == 0.0 && vrefs[1].ref_bot15_green_pct == 0.0 &&
                  vrefs[2].ref_bot15_green_pct == 0.0,
                  "RP real rp_visual_refs.txt loads 3 zero-green-bottom profiles");
        }
    }

    /* 7. rp5 --strict-hw VPU IRQ hardware gate (blocks silent [s.vdec] SW fallback) */
    {
        char reason[192];

        /* 7a. strict_hw=1 with vpu_irq_delta==0 MUST FAIL with strict_hw_no_vpu_irq */
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_strict_hw_vpu_irq(1, 0ULL, reason, sizeof(reason)) == 0 &&
              strcmp(reason, "strict_hw_no_vpu_irq") == 0,
              "RP5 strict_hw rejects subcase vpu_irq_delta==0 with strict_hw_no_vpu_irq");

        /* 7b. Appends cleanly after existing reason and deduplicates repeat calls */
        snprintf(reason, sizeof(reason), "pixel_invalid");
        CHECK(dijun_rp_eval_strict_hw_vpu_irq(1, 0ULL, reason, sizeof(reason)) == 0 &&
              strcmp(reason, "pixel_invalid; strict_hw_no_vpu_irq") == 0,
              "RP5 strict_hw appends strict_hw_no_vpu_irq without clobbering existing fail_reason");
        CHECK(dijun_rp_eval_strict_hw_vpu_irq(1, 0ULL, reason, sizeof(reason)) == 0 &&
              strcmp(reason, "pixel_invalid; strict_hw_no_vpu_irq") == 0,
              "RP5 strict_hw deduplicates strict_hw_no_vpu_irq on repeated evaluation");

        /* 7c. strict_hw=1 with positive VPU IRQ delta passes */
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_strict_hw_vpu_irq(1, 128ULL, reason, sizeof(reason)) == 1 &&
              reason[0] == '\0',
              "RP5 strict_hw accepts subcase with vpu_irq_delta > 0");

        /* 7d. strict_hw=0 allows vpu_irq_delta==0 without failing */
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_strict_hw_vpu_irq(0, 0ULL, reason, sizeof(reason)) == 1 &&
              reason[0] == '\0',
              "RP5 non-strict mode permits vpu_irq_delta==0");

        /* 7e. Whole rp5 case: all 3 subcases HW-decoded -> PASS */
        const uint64_t all_hw_irqs[3] = { 120ULL, 60ULL, 64ULL };
        const int all_pass[3] = { 1, 1, 1 };
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_rp5_case_strict_hw(1, all_hw_irqs, all_pass, 3u, 244ULL,
                                               reason, sizeof(reason)) == 1 &&
              reason[0] == '\0',
              "RP5 case strict_hw passes when all 3 subcases and total have vpu_irq_delta > 0");

        /* 7f. Whole rp5 case: 1 subcase silently fell back to SW [s.vdec] (irq==0) -> FAIL */
        const uint64_t one_sw_irqs[3] = { 120ULL, 0ULL, 64ULL };
        const int sub_pass_mixed[3] = { 1, 0, 1 };
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_rp5_case_strict_hw(1, one_sw_irqs, sub_pass_mixed, 3u, 184ULL,
                                               reason, sizeof(reason)) == 0 &&
              strstr(reason, "strict_hw_no_vpu_irq") != NULL,
              "RP5 case strict_hw fails when any subcase has vpu_irq_delta==0 (SW fallback)");

        /* 7g. Whole rp5 case: all 3 subcases SW-decoded (total irq==0) -> FAIL */
        const uint64_t all_sw_irqs[3] = { 0ULL, 0ULL, 0ULL };
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_rp5_case_strict_hw(1, all_sw_irqs, all_pass, 3u, 0ULL,
                                               reason, sizeof(reason)) == 0 &&
              strcmp(reason, "strict_hw_no_vpu_irq") == 0,
              "RP5 case strict_hw fails when all subcases & total have vpu_irq_delta==0");

        /* 7h. Whole rp5 case: total case_vpu_irq_delta==0 even if sub array empty -> FAIL */
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_rp5_case_strict_hw(1, NULL, NULL, 0u, 0ULL,
                                               reason, sizeof(reason)) == 0 &&
              strcmp(reason, "strict_hw_no_vpu_irq") == 0,
              "RP5 case strict_hw fails when total case_vpu_irq_delta==0");

        /* 7i. Whole rp5 case: strict_hw=0 permits all-zero IRQ when subcases passed */
        memset(reason, 0, sizeof(reason));
        CHECK(dijun_rp_eval_rp5_case_strict_hw(0, all_sw_irqs, all_pass, 3u, 0ULL,
                                               reason, sizeof(reason)) == 1 &&
              reason[0] == '\0',
              "RP5 case non-strict mode permits zero VPU IRQ when all subcases passed");
    }
}

/* ---- Test 16: R3.6 Real-Player Held-Surface Multi-Seek/Flush Contracts ---- */
static void test_r3p6_realplayer_seek_suite(const char *rp_streams_dir)
{
    /* 1. Seek diag scanner: clean log with dates (no false positive on -27) + hdrs_rdy avail */
    {
        const char *clean_diag =
            "[2026-11-27 01:02:03] session start sid=12 codec=1\n"
            "[2026-12-25 01:02:04] hdrs_rdy dret=4 sid=12 codec=1 1280x720 ext=1 need_sz=1478656 req_bufs=8 avail=15\n"
            "[2026-12-27 01:02:05] hdrs_rdy ext_pool post-feed ok: sid=12 codec=1 avail=16 need=8 headroom=16\n"
            "[001.500] ignore non-boundary tokens: dret=-270 val=-2560 code=0x800010001\n";
        struct dijun_rp_seek_diag_audit da;
        dijun_rp_parse_seek_diag_text(clean_diag, &da);
        CHECK(da.readable == 1 && da.lines_scanned == 4u && da.fatal_error_total == 0u &&
              da.err_minus256_cnt == 0u && da.err_minus27_cnt == 0u &&
              da.err_80001000_cnt == 0u && da.err_80001009_cnt == 0u &&
              da.err_add_buf_fail_cnt == 0u,
              "R3.6 seek diag scanner avoids false positives on dates & superstring codes");
        CHECK(da.hdrs_rdy_count == 2u && da.hdrs_rdy_avail_obs[0] == 15u &&
              da.hdrs_rdy_avail_obs[1] == 16u && da.hdrs_rdy_avail_min == 15u &&
              da.hdrs_rdy_avail_last == 16,
              "R3.6 seek diag scanner extracts hdrs_rdy avail observations accurately");
    }

    /* 2. Seek diag scanner: detects all 5 forbidden fatal errors */
    {
        const char *bad_diag =
            "[001.1] vcdec_decode dret=-256 hw bus error sid=5\n"
            "[001.2] vcdec_decode -27 corrupt breaker tripped sid=5\n"
            "[001.3] omx event err=0x80001000 insufficient resources\n"
            "[001.4] omx event err=0X80001009 hardware error\n"
            "[001.5] vcdec_add_buffer failed(feed) aret=-3 bid=7 sz=1478656\n"
            "[001.6] hdrs_rdy dret=4 sid=5 codec=1 1280x720 ext=1 need_sz=1478656 req_bufs=8 avail=3\n";
        struct dijun_rp_seek_diag_audit da;
        dijun_rp_parse_seek_diag_text(bad_diag, &da);
        CHECK(da.err_minus256_cnt == 1u && da.err_minus27_cnt == 1u &&
              da.err_80001000_cnt == 1u && da.err_80001009_cnt == 1u &&
              da.err_add_buf_fail_cnt == 1u && da.fatal_error_total == 5u &&
              da.hdrs_rdy_count == 1u && da.hdrs_rdy_avail_last == 3,
              "R3.6 seek diag scanner catches -256/-27/0x80001000/0x80001009/vcdec_add_buffer failed");
    }

    /* 3. Seek diag incremental cursor + .prev rotation seam test */
    if (rp_streams_dir && rp_streams_dir[0]) {
        char dpath[512], ppath[528];
        snprintf(dpath, sizeof(dpath), "%s/.seek_diag_unit_%ld.log",
                 rp_streams_dir, (long)getpid());
        snprintf(ppath, sizeof(ppath), "%s.prev", dpath);
        FILE *df = fopen(dpath, "w");
        if (df) {
            fputs("[000.1] pre-cursor error dret=-256 must be ignored\n", df);
            fclose(df);
            struct dijun_rp_diag_cursor cur;
            dijun_rp_diag_cursor_begin(dpath, NULL, &cur);
            df = fopen(dpath, "a");
            if (df) {
                fputs("[001.0] hdrs_rdy dret=4 sid=8 codec=1 1280x720 ext=1 need_sz=1478656 req_bufs=8 avail=14\n", df);
                fclose(df);
            }
            (void)rename(dpath, ppath);
            df = fopen(dpath, "w");
            if (df) {
                fputs("[002.0] hdrs_rdy dret=4 sid=8 codec=1 1280x720 ext=1 need_sz=1478656 req_bufs=8 avail=15\n", df);
                fclose(df);
            }
            struct dijun_rp_seek_diag_audit ra;
            dijun_rp_diag_cursor_finish_seek(&cur, &ra);
            CHECK(ra.readable == 1 && ra.rotated == 1 && ra.fatal_error_total == 0u &&
                  ra.hdrs_rdy_count == 2u && ra.hdrs_rdy_avail_obs[0] == 14u &&
                  ra.hdrs_rdy_avail_obs[1] == 15u && ra.hdrs_rdy_avail_min == 14u,
                  "R3.6 seek diag cursor ignores pre-cursor -256 & stitches rotated hdrs_rdy avail");
            (void)unlink(dpath);
            (void)unlink(ppath);
        }
    }

    /* 4. Seek PTS jump + monotonicity + tolerance checker */
    {
        const int64_t exp_seg[5] = {
            502000000LL, 502040000LL, 502080000LL, 502120000LL, 502160000LL
        };
        struct dijun_rp_seek_pts_check pc;
        dijun_rp_seek_pts_init(&pc, 502000000LL, 4999LL, exp_seg, 5u);
        for (size_t i = 0u; i < 5u; i++) dijun_rp_seek_pts_record(&pc, exp_seg[i]);
        CHECK(dijun_rp_seek_pts_passed(&pc, 5u) == 1 &&
              pc.first_jump_err_us == 0 && pc.monotonic_violations == 0u && pc.max_abs_err_us == 0,
              "R3.6 seek PTS checker accepts exact +500s jump & monotonic sequence");

        /* Negative 4a: stale pre-seek PTS leaks out first */
        dijun_rp_seek_pts_init(&pc, 502000000LL, 4999LL, exp_seg, 5u);
        dijun_rp_seek_pts_record(&pc, 480000LL);
        dijun_rp_seek_pts_record(&pc, 502000000LL);
        CHECK(dijun_rp_seek_pts_passed(&pc, 2u) == 0 && pc.first_jump_ok == 0,
              "R3.6 seek PTS checker rejects stale pre-seek first frame PTS");

        /* Negative 4b: non-monotonic PTS regression after jump */
        dijun_rp_seek_pts_init(&pc, 502000000LL, 4999LL, exp_seg, 5u);
        dijun_rp_seek_pts_record(&pc, 502000000LL);
        dijun_rp_seek_pts_record(&pc, 502080000LL);
        dijun_rp_seek_pts_record(&pc, 502040000LL);
        CHECK(dijun_rp_seek_pts_passed(&pc, 3u) == 0 && pc.monotonic_violations == 1u,
              "R3.6 seek PTS checker rejects post-seek non-monotonic PTS");

        /* Negative 4c: >5ms drift on subsequent frame */
        dijun_rp_seek_pts_init(&pc, 868792000LL, 4999LL,
                               (const int64_t[]){ 868792000LL, 868833667LL }, 2u);
        dijun_rp_seek_pts_record(&pc, 868792000LL);
        dijun_rp_seek_pts_record(&pc, 868840000LL); /* +6333us drift */
        CHECK(dijun_rp_seek_pts_passed(&pc, 2u) == 0 && pc.max_abs_err_us == 6333LL,
              "R3.6 seek PTS checker rejects >=5ms PTS drift");
    }

    /* 5. Seek round & whole-case hard gates (positive + 14 negative checks) */
    {
        struct dijun_rp_seek_round_metrics okm;
        memset(&okm, 0, sizeof(okm));
        snprintf(okm.round_id, sizeof(okm.round_id), "rp6_seek1_au50_sps_idr");
        okm.target_au = 50u;
        okm.held_fifo_before = 12u;
        okm.pinned_surf_before = 1u;
        okm.pinned_replaced = 1;
        okm.pts_offset_us = 500000000LL;
        okm.expected_first_pts_us = 502000000LL;
        okm.actual_first_pts_us = 502000000LL;
        okm.first_pts_err_us = 0LL;
        okm.flush_start_ms = 12.0;
        okm.first_frame_ms = 48.5;
        okm.first_frame_from_start_ms = 36.5;
        okm.rendered_frames = 10u;
        okm.acquired_frames = 10u;
        okm.min_psnr_db = 99.99;
        okm.psnr_samples = 2u;
        okm.max_bottom15_zero_pct = 0.0;
        okm.bottom15_zero_pixels_max = 0ULL;
        okm.bottom15_frames_checked = 10u;
        okm.hdrs_rdy_avail_obs = 15;
        okm.reached_eos = 1;
        okm.passed = 1;

        struct dijun_rp_seek_gate_cfg cfg = {
            .max_first_frame_ms   = 500.0,
            .min_psnr_db          = 99.0,
            .max_pts_err_us       = 4999LL,
            .min_rendered_frames  = 10u,
            .min_psnr_samples     = 2u,
            .min_held_fifo_before = 12u,
            .require_pinned_surf  = 1,
            .require_eos          = 1,
        };
        char rsn[192];

        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&okm, &cfg, rsn, sizeof(rsn)) == 1 && rsn[0] == '\0',
              "R3.6 seek round gate passes clean 12-held + 1-pinned seek round");

        struct dijun_rp_seek_round_metrics bad;
        /* 5a: first_frame_ms >= 500ms */
        bad = okm; bad.first_frame_ms = 500.1; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects first_frame_ms >= 500ms");
        /* 5b: first_frame_ms == 0 (never rendered) */
        bad = okm; bad.first_frame_ms = 0.0; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects missing first frame (0ms)");
        /* 5c: PSNR < 99.0 dB */
        bad = okm; bad.min_psnr_db = 98.95; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects PSNR < 99.0 dB");
        /* 5d: bottom15 nonzero pixel */
        bad = okm; bad.bottom15_zero_pixels_max = 1ULL; bad.max_bottom15_zero_pct = 0.001; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate enforces bottom15 == 0.000% (0 zero pixels)");
        /* 5e: insufficient held FIFO */
        bad = okm; bad.held_fifo_before = 11u; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects held_fifo_before < target");
        /* 5f: pinned surface not replaced */
        bad = okm; bad.pinned_replaced = 0; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects unreplaced pinned surface buffer");
        /* 5g: PTS jump error > 5ms */
        bad = okm; bad.first_pts_err_us = 6000LL; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects PTS jump error > 5ms");
        /* 5h: PTS monotonic violation */
        bad = okm; bad.pts_monotonic_violations = 1u; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects PTS monotonic violation");
        /* 5i: diag fatal error */
        bad = okm; bad.diag_fatal_errors = 1u; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects diag fatal errors > 0");
        /* 5j: EOS required but not reached */
        bad = okm; bad.reached_eos = 0; memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_round(&bad, &cfg, rsn, sizeof(rsn)) == 0,
              "R3.6 seek round gate rejects missing EOS on final round");

        /* Case-level gate positive & negatives */
        struct dijun_rp_seek_diag_audit clean_d;
        memset(&clean_d, 0, sizeof(clean_d));
        clean_d.readable = 1;
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_case_gate(1, 0u, 150ULL, 0, &clean_d, &okm, 1u, rsn, sizeof(rsn)) == 1 &&
              rsn[0] == '\0',
              "R3.6 seek case gate passes clean HW run");

        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_case_gate(1, 1u, 150ULL, 0, &clean_d, &okm, 1u, rsn, sizeof(rsn)) == 0,
              "R3.6 seek case gate rejects async_err_count > 0");
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_case_gate(1, 0u, 0ULL, 0, &clean_d, &okm, 1u, rsn, sizeof(rsn)) == 0,
              "R3.6 seek case gate rejects vpu_irq_delta == 0 under strict_hw");
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_case_gate(1, 0u, 150ULL, 1, &clean_d, &okm, 1u, rsn, sizeof(rsn)) == 0,
              "R3.6 seek case gate rejects fd_delta != 0");
        struct dijun_rp_seek_diag_audit dirty_d = clean_d;
        dirty_d.err_add_buf_fail_cnt = 1u;
        dirty_d.fatal_error_total = 1u;
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp_eval_seek_case_gate(1, 0u, 150ULL, 0, &dirty_d, &okm, 1u, rsn, sizeof(rsn)) == 0,
              "R3.6 seek case gate rejects diag vcdec_add_buffer failed");
    }

    /* 6. Real stream Seek-point & bare-IDR / HEVC CRA+RASL contract verification */
    if (rp_streams_dir && rp_streams_dir[0]) {
        char path[512];

        /* 6a: rp1 stream IDR @ AU 0, 50, 100 + bare-IDR stripping on AU 100 + .ref coverage */
        snprintf(path, sizeof(path), "%s/rp1_imgo_720p_h264_bframe.h264", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t bs_len = 0u;
            struct dijun_bitstream_au_list aus;
            memset(&aus, 0, sizeof(aus));
            CHECK(dijun_bench_read_entire_file(path, &bs, &bs_len) == 0 &&
                  dijun_bench_parse_annexb(bs, bs_len, DIJUN_BENCH_CODEC_AVC, 25u, &aus) == 0 &&
                  aus.count == 120u &&
                  aus.items[0].is_keyframe && aus.items[50].is_keyframe && aus.items[100].is_keyframe,
                  "R3.6 rp1 real stream has 120 AUs with exact IDRs at AU 0/50/100");
            if (aus.count == 120u) {
                CHECK(dijun_rp_annexb_au_has_param_sets(bs + aus.items[50].offset, aus.items[50].length, 0) == 1 &&
                      dijun_rp_annexb_au_has_param_sets(bs + aus.items[100].offset, aus.items[100].length, 0) == 1,
                      "R3.6 rp1 AU 50 & AU 100 carry SPS/PPS prior to stripping");
                uint8_t *bare = NULL; size_t blen = 0u;
                CHECK(dijun_rp_strip_annexb_param_sets(bs + aus.items[100].offset,
                                                       aus.items[100].length, 0,
                                                       &bare, &blen) == 0 &&
                      bare != NULL && blen > 100u && blen < aus.items[100].length &&
                      dijun_rp_annexb_au_has_param_sets(bare, blen, 0) == 0,
                      "R3.6 rp1 AU 100 strips SPS/PPS cleanly to bare IDR for rp6 Seek 2");
                free(bare);
            }
            dijun_bench_free_au_list(&aus);
            free(bs);
        }
        snprintf(path, sizeof(path), "%s/rp1_imgo_720p_h264_bframe.ref", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_ref_baseline r1;
            CHECK(dijun_bench_load_ref_file(path, &r1) == 0 &&
                  dijun_bench_find_ref_sample(&r1, 0u) != NULL &&
                  dijun_bench_find_ref_sample(&r1, 50u) != NULL &&
                  dijun_bench_find_ref_sample(&r1, 55u) != NULL &&
                  dijun_bench_find_ref_sample(&r1, 100u) != NULL &&
                  dijun_bench_find_ref_sample(&r1, 105u) != NULL &&
                  dijun_bench_find_ref_sample(&r1, 119u) != NULL,
                  "R3.6 rp1 .ref covers all rp6 seek checkpoints (0/50/55/100/105/119)");
            dijun_bench_free_ref_file(&r1);
        }

        /* 6b: rp2 1280x536 stream IDR @ AU 0, 30 + bare-IDR strip on AU 30 + .ref coverage */
        snprintf(path, sizeof(path), "%s/rp2_widescreen_1280x536_h264.h264", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t bs_len = 0u;
            struct dijun_bitstream_au_list aus;
            memset(&aus, 0, sizeof(aus));
            CHECK(dijun_bench_read_entire_file(path, &bs, &bs_len) == 0 &&
                  dijun_bench_parse_annexb(bs, bs_len, DIJUN_BENCH_CODEC_AVC, 25u, &aus) == 0 &&
                  aus.count == 60u && aus.items[0].is_keyframe && aus.items[30].is_keyframe,
                  "R3.6 rp2 1280x536 real stream has 60 AUs with exact IDRs at AU 0/30");
            if (aus.count == 60u) {
                uint8_t *bare = NULL; size_t blen = 0u;
                CHECK(dijun_rp_strip_annexb_param_sets(bs + aus.items[30].offset,
                                                       aus.items[30].length, 0,
                                                       &bare, &blen) == 0 &&
                      bare != NULL && blen > 100u &&
                      dijun_rp_annexb_au_has_param_sets(bare, blen, 0) == 0,
                      "R3.6 rp2 AU 30 strips SPS/PPS cleanly to bare IDR for rp7b Seek 2");
                free(bare);
            }
            dijun_bench_free_au_list(&aus);
            free(bs);
        }

        /* 6c: rp3 10-bit HEVC .hvcc IRAP @ sample 0 & 28, RASL @ sample 29 & 30 + .ref coverage */
        snprintf(path, sizeof(path), "%s/rp3_aimax_1920x804_hevc10.hvcc", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_rp_hvcc_pack pack;
            CHECK(dijun_rp_load_hvcc_pack(path, &pack) == 0 && pack.sample_count == 60u,
                  "R3.6 rp3 .hvcc loads 60 samples for rp7a");
            if (pack.sample_count == 60u) {
                const struct dijun_rp_hvcc_sample *s0  = &pack.samples[0];
                const struct dijun_rp_hvcc_sample *s28 = &pack.samples[28];
                const struct dijun_rp_hvcc_sample *s29 = &pack.samples[29];
                const struct dijun_rp_hvcc_sample *s30 = &pack.samples[30];
                const struct dijun_rp_hvcc_sample *s31 = &pack.samples[31];
                CHECK(dijun_rp_hvcc_sample_is_hevc_irap(pack.raw_file + s0->offset, s0->length) == 1 &&
                      dijun_rp_hvcc_sample_is_hevc_rasl(pack.raw_file + s0->offset, s0->length) == 0 &&
                      dijun_rp_hvcc_sample_is_hevc_irap(pack.raw_file + s28->offset, s28->length) == 1 &&
                      dijun_rp_hvcc_sample_is_hevc_rasl(pack.raw_file + s28->offset, s28->length) == 0 &&
                      s28->pts_us == 1250000LL,
                      "R3.6 rp3 .hvcc sample 0 (IDR) & sample 28 (CRA @ 1.25s) verified as HEVC IRAP");
                CHECK(dijun_rp_hvcc_sample_is_hevc_rasl(pack.raw_file + s29->offset, s29->length) == 1 &&
                      dijun_rp_hvcc_sample_is_hevc_rasl(pack.raw_file + s30->offset, s30->length) == 1 &&
                      dijun_rp_hvcc_sample_is_hevc_rasl(pack.raw_file + s31->offset, s31->length) == 0,
                      "R3.6 rp3 .hvcc accurately classifies sample 29/30 as CRA-leading RASL_N");
                uint32_t non_rasl_after_28 = 0u;
                for (size_t i = 28u; i < pack.sample_count; i++) {
                    int is_r = dijun_rp_hvcc_sample_is_hevc_rasl(
                        pack.raw_file + pack.samples[i].offset, pack.samples[i].length);
                    if (is_r == 0) non_rasl_after_28++;
                }
                CHECK(non_rasl_after_28 == 30u,
                      "R3.6 rp3 .hvcc post-CRA seek yields exact 30 clean decodable frames (fidx 30..59)");
            }
            dijun_rp_free_hvcc_pack(&pack);
        }
        snprintf(path, sizeof(path), "%s/rp3_aimax_1920x804_hevc10.ref", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_ref_baseline r3;
            CHECK(dijun_bench_load_ref_file(path, &r3) == 0 &&
                  r3.width == 1920u && r3.height == 804u && r3.bit_depth == 10u &&
                  dijun_bench_find_ref_sample(&r3, 0u) != NULL &&
                  dijun_bench_find_ref_sample(&r3, 30u) != NULL &&
                  dijun_bench_find_ref_sample(&r3, 40u) != NULL &&
                  dijun_bench_find_ref_sample(&r3, 50u) != NULL &&
                  dijun_bench_find_ref_sample(&r3, 59u) != NULL,
                  "R3.6 rp3 10-bit .ref covers all rp7a seek checkpoints (0/30/40/50/59)");
            dijun_bench_free_ref_file(&r3);
        }
    }
}

/* ---- Test 17: R3.7 Non-128 Aligned Stride (1440x810 AiMax + 1080x1920 Portrait)
 *      Positive & Negative (64B Stride Mismatch 1472->1536 & 1088->1152) Tests ---- */
static uint8_t clamp_u8_d(double v)
{
    if (v <= 0.0) return 0u;
    if (v >= 255.0) return 255u;
    return (uint8_t)(v + 0.5);
}

static void rp8_host_build_nv12_from_pattern(uint8_t *nv12, size_t nv12_len,
                                             uint32_t w, uint32_t h,
                                             uint32_t write_stride, uint32_t slice_h,
                                             uint32_t frame_idx)
{
    memset(nv12, 0x80, nv12_len);
    size_t uv_off = (size_t)write_stride * (size_t)slice_h;
    for (uint32_t y = 0u; y < h; y++) {
        uint8_t *yrow = nv12 + (size_t)y * write_stride;
        for (uint32_t x = 0u; x < w; x++) {
            uint8_t rgb[3];
            dijun_rp8_eval_pattern_rgb(w, h, frame_idx, x, y, rgb);
            double r = (double)rgb[0], g = (double)rgb[1], b = (double)rgb[2];
            /* BT.709 limited-range Y */
            double yv = 16.0 + 0.182586 * r + 0.614231 * g + 0.062007 * b;
            yrow[x] = clamp_u8_d(yv);
        }
    }
    for (uint32_t uy = 0u; uy < h / 2u; uy++) {
        uint8_t *uvrow = nv12 + uv_off + (size_t)uy * write_stride;
        for (uint32_t ux = 0u; ux < w / 2u; ux++) {
            uint8_t rgb[3];
            dijun_rp8_eval_pattern_rgb(w, h, frame_idx, ux * 2u, uy * 2u, rgb);
            double r = (double)rgb[0], g = (double)rgb[1], b = (double)rgb[2];
            /* BT.709 limited-range U/V */
            double u = 128.0 - 0.100644 * r - 0.338572 * g + 0.439216 * b;
            double v = 128.0 + 0.439216 * r - 0.398942 * g - 0.040274 * b;
            uvrow[ux * 2u + 0u] = clamp_u8_d(u);
            uvrow[ux * 2u + 1u] = clamp_u8_d(v);
        }
    }
}

/* Simulate Mali-G925 OES sampler reading linear NV12 DMA-BUF at read_stride & slice_h */
static void rp8_host_sample_nv12_to_rgba(const uint8_t *nv12, size_t nv12_len,
                                         uint32_t w, uint32_t h,
                                         uint32_t read_stride, uint32_t slice_h,
                                         int use_bt601,
                                         uint8_t *out_rgba)
{
    size_t uv_off = (size_t)read_stride * (size_t)slice_h;
    for (uint32_t y = 0u; y < h; y++) {
        size_t y_row_off = (size_t)y * read_stride;
        size_t uv_row_off = uv_off + (size_t)(y / 2u) * read_stride;
        uint8_t *dst = out_rgba + (size_t)y * w * 4u;
        for (uint32_t x = 0u; x < w; x++) {
            uint8_t y8 = (y_row_off + x < nv12_len) ? nv12[y_row_off + x] : 16u;
            uint32_t uvx = x & ~1u;
            uint8_t u8 = (uv_row_off + uvx < nv12_len) ? nv12[uv_row_off + uvx] : 128u;
            uint8_t v8 = (uv_row_off + uvx + 1u < nv12_len) ? nv12[uv_row_off + uvx + 1u] : 128u;
            double c = ((double)y8 - 16.0) * 1.164384;
            double d = (double)u8 - 128.0;
            double e = (double)v8 - 128.0;
            double r, g, b;
            if (use_bt601) {
                r = c + 1.596027 * e;
                g = c - 0.391762 * d - 0.812968 * e;
                b = c + 2.017232 * d;
            } else {
                r = c + 1.792741 * e;
                g = c - 0.213249 * d - 0.532909 * e;
                b = c + 2.112402 * d;
            }
            dst[x * 4u + 0u] = clamp_u8_d(r);
            dst[x * 4u + 1u] = clamp_u8_d(g);
            dst[x * 4u + 2u] = clamp_u8_d(b);
            dst[x * 4u + 3u] = 255u;
        }
    }
}

static void test_r3p7_one_res_pos_and_neg(const char *tag,
                                          uint32_t w, uint32_t h,
                                          uint32_t good_stride, uint32_t bad64_stride,
                                          uint32_t slice_h)
{
    size_t buf_sz = (size_t)good_stride * (size_t)slice_h * 3u / 2u + 4096u;
    uint8_t *nv12_good = (uint8_t *)malloc(buf_sz);
    uint8_t *nv12_bad  = (uint8_t *)malloc(buf_sz);
    uint8_t *rgba      = (uint8_t *)malloc((size_t)w * (size_t)h * 4u);
    CHECK(nv12_good != NULL && nv12_bad != NULL && rgba != NULL,
          "R3.7 alloc buffers for non-128 stride positive & negative test");
    if (!nv12_good || !nv12_bad || !rgba) {
        free(nv12_good); free(nv12_bad); free(rgba);
        return;
    }

    /* 1. POSITIVE: HW writes at ALIGN128 (good_stride), Mali & CPU read at good_stride */
    rp8_host_build_nv12_from_pattern(nv12_good, buf_sz, w, h, good_stride, slice_h, 0u);
    rp8_host_sample_nv12_to_rgba(nv12_good, buf_sz, w, h, good_stride, slice_h, 0, rgba);

    struct dijun_rp8_rgba_stride_metrics rm_ok;
    struct dijun_rp8_nv12_stride_metrics cm_ok;
    CHECK(dijun_rp8_analyze_rgba_stride(rgba, w, h, w * 4u, 0, 0u, &rm_ok) == 0 && rm_ok.valid,
          "R3.7 positive RGBA analyzer succeeds on correct ALIGN128 frame");
    CHECK(rm_ok.corr_full >= 0.99 && rm_ok.corr_top >= 0.99 &&
          rm_ok.corr_mid >= 0.99 && rm_ok.corr_bot >= 0.99 &&
          rm_ok.missing_edges == 0u && rm_ok.max_row_drift_px <= 1 &&
          rm_ok.max_exp_err_px <= 1 && rm_ok.bot15_green_px == 0ULL,
          "R3.7 positive BT.709 RGBA passes corr>=0.99, edge_drift<=1px, bot15_green==0%");

    /* Also verify BT.601 Mali matrix tolerance stays >= 0.985 with zero edge drift */
    rp8_host_sample_nv12_to_rgba(nv12_good, buf_sz, w, h, good_stride, slice_h, 1, rgba);
    struct dijun_rp8_rgba_stride_metrics rm_601;
    CHECK(dijun_rp8_analyze_rgba_stride(rgba, w, h, w * 4u, 0, 0u, &rm_601) == 0 &&
          rm_601.corr_full >= 0.985 && rm_601.corr_top >= 0.985 &&
          rm_601.corr_mid >= 0.985 && rm_601.corr_bot >= 0.985 &&
          rm_601.missing_edges == 0u && rm_601.max_row_drift_px <= 1 &&
          rm_601.bot15_green_px == 0ULL,
          "R3.7 positive BT.601 RGBA also passes corr>=0.985, edge_drift<=1px, bot15_green==0%");

    CHECK(dijun_rp8_analyze_nv12_cpu_stride(nv12_good, buf_sz, w, h, good_stride, slice_h, &cm_ok) == 0 &&
          cm_ok.valid && cm_ok.y_missing_edges == 0u && cm_ok.uv_missing_edges == 0u &&
          cm_ok.y_max_row_drift_px <= 1 && cm_ok.y_max_exp_err_px <= 1 &&
          cm_ok.uv_max_row_drift_px <= 2 && cm_ok.uv_max_exp_err_px <= 2 &&
          cm_ok.bot15_zero_px == 0ULL,
          "R3.7 positive CPU NV12 Y+UV edge drift<=2px & bot15_zero==0%");

    struct dijun_rp8_stride_gate_input gin;
    memset(&gin, 0, sizeof(gin));
    gin.width              = w;
    gin.height             = h;
    gin.expected_bh_stride = (int32_t)good_stride;
    gin.bad_align64_stride = (int32_t)bad64_stride;
    gin.actual_bh_stride   = (int32_t)good_stride;
    gin.actual_bh_height   = (int32_t)h;
    gin.actual_bh_format   = OH_NB_FMT_YCBCR_420_SP;
    gin.actual_bh_modifier = 0ULL;
    gin.frames_rendered    = 10u;
    gin.frames_analyzed    = 4u;
    gin.vpu_irq_delta      = 10ULL;
    gin.strict_hw          = 1;
    gin.rgba               = rm_ok;
    gin.cpu_nv12           = cm_ok;

    char rsn[256];
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gin, rsn, sizeof(rsn)) == 1 && rsn[0] == '\0',
          "R3.7 subcase gate PASSES on clean ALIGN128 frame");

    /* 2. NEGATIVE (CRITICAL): Simulate VC8000D bug writing at ALIGN64 (bad64_stride:
     *    1472 or 1088) while Mali-G925 & CPU read at ALIGN128 (good_stride: 1536 or 1152)! */
    rp8_host_build_nv12_from_pattern(nv12_bad, buf_sz, w, h, bad64_stride, slice_h, 0u);
    rp8_host_sample_nv12_to_rgba(nv12_bad, buf_sz, w, h, good_stride, slice_h, 0, rgba);

    struct dijun_rp8_rgba_stride_metrics rm_bad;
    struct dijun_rp8_nv12_stride_metrics cm_bad;
    CHECK(dijun_rp8_analyze_rgba_stride(rgba, w, h, w * 4u, 0, 0u, &rm_bad) == 0 && rm_bad.valid,
          "R3.7 negative 64B-skewed RGBA analyzer executes cleanly");
    CHECK(rm_bad.corr_full < 0.85 &&
          (rm_bad.missing_edges > 0u || rm_bad.max_row_drift_px > 2 || rm_bad.max_exp_err_px > 2),
          "R3.7 NEGATIVE: 64B stride mismatch (1472->1536 / 1088->1152) triggers RGBA corr drop & edge shear");

    CHECK(dijun_rp8_analyze_nv12_cpu_stride(nv12_bad, buf_sz, w, h, good_stride, slice_h, &cm_bad) == 0 &&
          cm_bad.valid &&
          (cm_bad.y_missing_edges > 0u || cm_bad.y_max_row_drift_px > 2 || cm_bad.y_max_exp_err_px > 2) &&
          (cm_bad.uv_missing_edges > 0u || cm_bad.uv_max_row_drift_px > 2 || cm_bad.uv_max_exp_err_px > 2),
          "R3.7 NEGATIVE: 64B stride mismatch triggers BOTH CPU Y-plane and UV-plane edge shear");

    struct dijun_rp8_stride_gate_input gbad = gin;
    gbad.rgba = rm_bad;
    gbad.cpu_nv12 = cm_bad;
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
          strstr(rsn, "rgba_corr_low") != NULL &&
          strstr(rsn, "rgba_edge_shear") != NULL &&
          strstr(rsn, "cpu_nv12_shear") != NULL,
          "R3.7 NEGATIVE: subcase gate 100% FAILS 64B stride skew on RGBA corr + RGBA shear + CPU NV12 shear");

    /* 3. NEGATIVE: Wrong BufferHandle stride (e.g. bad64_stride instead of good_stride) */
    gbad = gin;
    gbad.actual_bh_stride = (int32_t)bad64_stride;
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
          strstr(rsn, "bh_stride_mismatch") != NULL,
          "R3.7 NEGATIVE: subcase gate rejects BufferHandle stride == ALIGN64");

    /* 4. NEGATIVE: Single green pixel in bottom 15% must fail == 0.000% rule */
    gbad = gin;
    gbad.rgba.bot15_green_px = 1ULL;
    gbad.rgba.bot15_green_pct = 0.001;
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
          strstr(rsn, "rgba_bot15_green") != NULL,
          "R3.7 NEGATIVE: subcase gate rejects non-zero bottom15 green pixel");

    /* 5. NEGATIVE: strict_hw with vpu_irq_delta == 0 must fail */
    gbad = gin;
    gbad.vpu_irq_delta = 0ULL;
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
          strstr(rsn, "strict_hw_no_vpu_irq") != NULL,
          "R3.7 NEGATIVE: subcase gate rejects strict_hw vpu_irq_delta == 0");

    /* 6. NEGATIVE: Pure edge shear drift=3px even if corr==0.99 must fail */
    gbad = gin;
    gbad.rgba.max_row_drift_px = 3;
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
          strstr(rsn, "rgba_edge_shear") != NULL,
          "R3.7 NEGATIVE: subcase gate rejects rgba max_row_drift_px == 3 (>2px)");

    /* 7. NEGATIVE: Pure CPU UV drift=4px even if RGBA & Y clean must fail */
    gbad = gin;
    gbad.cpu_nv12.uv_max_row_drift_px = 4;
    memset(rsn, 0, sizeof(rsn));
    CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
          strstr(rsn, "cpu_nv12_shear") != NULL,
          "R3.7 NEGATIVE: subcase gate rejects CPU UV max_row_drift_px == 4 (>2px)");

    printf("  [RP8-HOST] %s (%ux%u): pos_corr=%.4f pos_drift=%dpx | "
           "neg(%u->%u) corr=%.4f rgba_drift=%dpx(miss=%u) cpu_y=%dpx(miss=%u) cpu_uv=%dpx(miss=%u)\n",
           tag, w, h, rm_ok.corr_full, rm_ok.max_row_drift_px,
           bad64_stride, good_stride, rm_bad.corr_full,
           rm_bad.max_row_drift_px, rm_bad.missing_edges,
           cm_bad.y_max_row_drift_px, cm_bad.y_missing_edges,
           cm_bad.uv_max_row_drift_px, cm_bad.uv_missing_edges);

    free(nv12_good);
    free(nv12_bad);
    free(rgba);
}

static void test_r3p7_realplayer_non128_stride_suite(const char *rp_streams_dir)
{
    /* Positive + 64B-skew negative tests for 1440x810, 1080x1920, 3360x1440, 1680x720 */
    test_r3p7_one_res_pos_and_neg("rp8a_aimax",    1440u,  810u, 1536u, 1472u,  816u);
    test_r3p7_one_res_pos_and_neg("rp8b_portrait", 1080u, 1920u, 1152u, 1088u, 1920u);
    test_r3p7_one_res_pos_and_neg("rp9a_lolm_uw",  3360u, 1440u, 3456u, 3392u, 1440u);
    test_r3p7_one_res_pos_and_neg("rp9b_lolm_uw",  1680u,  720u, 1792u, 1728u,  720u);

    /* Validate embedded H.264 Annex-B streams parse cleanly and stay compact */
    {
        struct dijun_bitstream_au_list aus_a, aus_b;
        memset(&aus_a, 0, sizeof(aus_a));
        memset(&aus_b, 0, sizeof(aus_b));
        CHECK(sizeof(k_dijun_rp8a_1440x810_h264) > 4096u &&
              sizeof(k_dijun_rp8a_1440x810_h264) < 131072u &&
              dijun_bench_parse_annexb(k_dijun_rp8a_1440x810_h264,
                                       sizeof(k_dijun_rp8a_1440x810_h264),
                                       DIJUN_BENCH_CODEC_AVC, 25u, &aus_a) == 0 &&
              aus_a.count == DIJUN_RP8A_FRAMES && aus_a.items[0].is_keyframe == 1 &&
              aus_a.codec_cfg_len > 0u,
              "R3.7 embedded rp8a 1440x810 H.264 stream is compact & parses 10 Annex-B AUs");
        CHECK(sizeof(k_dijun_rp8b_1080x1920_h264) > 4096u &&
              sizeof(k_dijun_rp8b_1080x1920_h264) < 131072u &&
              dijun_bench_parse_annexb(k_dijun_rp8b_1080x1920_h264,
                                       sizeof(k_dijun_rp8b_1080x1920_h264),
                                       DIJUN_BENCH_CODEC_AVC, 25u, &aus_b) == 0 &&
              aus_b.count == DIJUN_RP8B_FRAMES && aus_b.items[0].is_keyframe == 1 &&
              aus_b.codec_cfg_len > 0u,
              "R3.7 embedded rp8b 1080x1920 H.264 stream is compact & parses 10 Annex-B AUs");
        dijun_bench_free_au_list(&aus_a);
        dijun_bench_free_au_list(&aus_b);
    }

    /* Validate generated rp8a & rp8b files on disk match embedded bytes & .ref cleanly */
    if (rp_streams_dir && rp_streams_dir[0]) {
        char path[512];
        snprintf(path, sizeof(path), "%s/rp8a_aimax_1440x810_h264.h264", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t blen = 0u;
            CHECK(dijun_bench_read_entire_file(path, &bs, &blen) == 0 &&
                  blen == sizeof(k_dijun_rp8a_1440x810_h264) &&
                  memcmp(bs, k_dijun_rp8a_1440x810_h264, blen) == 0,
                  "R3.7 on-disk rp8a 1440x810 .h264 matches embedded header byte-for-byte");
            free(bs);
        }
        snprintf(path, sizeof(path), "%s/rp8b_portrait_1080x1920_h264.h264", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t blen = 0u;
            CHECK(dijun_bench_read_entire_file(path, &bs, &blen) == 0 &&
                  blen == sizeof(k_dijun_rp8b_1080x1920_h264) &&
                  memcmp(bs, k_dijun_rp8b_1080x1920_h264, blen) == 0,
                  "R3.7 on-disk rp8b 1080x1920 .h264 matches embedded header byte-for-byte");
            free(bs);
        }
        snprintf(path, sizeof(path), "%s/rp8a_aimax_1440x810_h264.ref", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_ref_baseline ra;
            CHECK(dijun_bench_load_ref_file(path, &ra) == 0 &&
                  ra.width == 1440u && ra.height == 810u && ra.total_frames == 10u,
                  "R3.7 on-disk rp8a 1440x810 .ref loads cleanly");
            dijun_bench_free_ref_file(&ra);
        }
        snprintf(path, sizeof(path), "%s/rp8b_portrait_1080x1920_h264.ref", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            struct dijun_ref_baseline rb;
            CHECK(dijun_bench_load_ref_file(path, &rb) == 0 &&
                  rb.width == 1080u && rb.height == 1920u && rb.total_frames == 10u,
                  "R3.7 on-disk rp8b 1080x1920 .ref loads cleanly");
            dijun_bench_free_ref_file(&rb);
        }
        snprintf(path, sizeof(path), "%s/rp9a_lolm_3360x1440_h264.h264", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t blen = 0u;
            struct dijun_bitstream_au_list aus9a;
            memset(&aus9a, 0, sizeof(aus9a));
            CHECK(dijun_bench_read_entire_file(path, &bs, &blen) == 0 &&
                  dijun_bench_parse_annexb(bs, blen, DIJUN_BENCH_CODEC_AVC, 30u, &aus9a) == 0 &&
                  aus9a.count == 10u && aus9a.items[0].is_keyframe == 1 && aus9a.codec_cfg_len > 0u,
                  "NEW-P on-disk rp9a 3360x1440 .h264 parses 10 Annex-B AUs");
            dijun_bench_free_au_list(&aus9a);
            free(bs);
        }
        snprintf(path, sizeof(path), "%s/rp9b_lolm_1680x720_h264.h264", rp_streams_dir);
        if (access(path, R_OK) == 0) {
            uint8_t *bs = NULL; size_t blen = 0u;
            struct dijun_bitstream_au_list aus9b;
            memset(&aus9b, 0, sizeof(aus9b));
            CHECK(dijun_bench_read_entire_file(path, &bs, &blen) == 0 &&
                  dijun_bench_parse_annexb(bs, blen, DIJUN_BENCH_CODEC_AVC, 30u, &aus9b) == 0 &&
                  aus9b.count == 10u && aus9b.items[0].is_keyframe == 1 && aus9b.codec_cfg_len > 0u,
                  "NEW-P on-disk rp9b 1680x720 .h264 parses 10 Annex-B AUs");
            dijun_bench_free_au_list(&aus9b);
            free(bs);
        }
    }
}

/* ---- MOD04-R2: RP8 OMX Consumer Pool Expansion & Geometry Compat ---- */
struct r2_mock_nwb {
    struct dijun_rp8_omx_bh_meta meta;
    int                          aborted;
    uint32_t                     owner_idx;
};

struct r2_mock_cons {
    uint32_t idx;
    uint32_t depth;
    uint32_t req_calls;
    int32_t  w;
    int32_t  h;
    int32_t  fmt;
    int      destroyed;
    int      fail_acquire;
    int      null_bh_on_call; /* 1-based request index returning NULL bh */
};

struct r2_mock_pool_ctx {
    struct r2_mock_cons cons[20];
    uint32_t            ncons;
    struct r2_mock_nwb  nwbs[64];
    uint32_t            nnwb;
    uint32_t            default_depth;
    uint32_t            abort_cnt;
    uint32_t            destroy_cnt;
    uint32_t            overcap_probes;
    uint32_t            reprobe_exhausted;
    int32_t             override_size;
    int32_t             override_stride;
    int                 emit_real_fence_fd;
    int                 fail_create_after; /* >0: cs_create returns NULL once ncons >= value */
    uint32_t            short_cons_idx;    /* UINT32_MAX = none */
    uint32_t            short_cons_depth;
    uint32_t            null_bh_cons_idx;  /* UINT32_MAX = none */
    int                 null_bh_on_call;
    uint32_t            mismatch_nwb_idx;  /* UINT32_MAX = none */
    int32_t             mismatch_stride;
};

static void *r2_cs_create(void *uctx)
{
    struct r2_mock_pool_ctx *m = (struct r2_mock_pool_ctx *)uctx;
    if (m->fail_create_after > 0 && m->ncons >= (uint32_t)m->fail_create_after) return NULL;
    if (m->ncons >= 20u) return NULL;
    struct r2_mock_cons *c = &m->cons[m->ncons];
    memset(c, 0, sizeof(*c));
    c->idx = m->ncons;
    c->depth = (m->ncons == m->short_cons_idx) ? m->short_cons_depth : m->default_depth;
    c->null_bh_on_call = (m->ncons == m->null_bh_cons_idx) ? m->null_bh_on_call : 0;
    m->ncons++;
    return c;
}

static void r2_cs_set_def_size(void *uctx, void *cons, int32_t w, int32_t h)
{
    (void)uctx;
    struct r2_mock_cons *c = (struct r2_mock_cons *)cons;
    c->w = w; c->h = h;
}

static void r2_cs_set_def_usage(void *uctx, void *cons, uint64_t usage)
{
    (void)uctx; (void)cons; (void)usage;
}

static void *r2_ni_acquire_win(void *uctx, void *cons)
{
    (void)uctx;
    struct r2_mock_cons *c = (struct r2_mock_cons *)cons;
    return c->fail_acquire ? NULL : c;
}

static void r2_nw_config(void *uctx, void *win, int32_t w, int32_t h, uint64_t usage, int32_t fmt)
{
    (void)uctx; (void)usage;
    struct r2_mock_cons *c = (struct r2_mock_cons *)win;
    c->w = w; c->h = h; c->fmt = fmt;
}

static int r2_nw_request_buf(void *uctx, void *win, void **out_nwb, int *out_fence_fd)
{
    struct r2_mock_pool_ctx *m = (struct r2_mock_pool_ctx *)uctx;
    struct r2_mock_cons *c = (struct r2_mock_cons *)win;
    if (out_fence_fd) {
        *out_fence_fd = m->emit_real_fence_fd ? open("/dev/null", O_RDONLY | O_CLOEXEC) : -1;
    }
    if (c->req_calls > c->depth) m->reprobe_exhausted++;
    c->req_calls++;
    if (c->req_calls > DIJUN_RP8_OMX_PER_CONS_CAP) m->overcap_probes++;
    if (c->req_calls > c->depth) {
        *out_nwb = NULL;
        return -1;
    }
    if (m->nnwb >= 64u) { *out_nwb = NULL; return -1; }
    struct r2_mock_nwb *b = &m->nwbs[m->nnwb];
    memset(b, 0, sizeof(*b));
    uint32_t bpp = (c->fmt == 35) ? 2u : 1u;
    int32_t sb = (m->override_stride > 0)
                     ? m->override_stride
                     : (int32_t)((((uint32_t)c->w * bpp) + 127u) & ~127u); /* dijun_buffer_vdi 128B alignment */
    if (m->nnwb == m->mismatch_nwb_idx) sb = m->mismatch_stride;
    uint32_t sh32 = ((uint32_t)c->h + 31u) & ~31u; /* matches dijun_buffer_vdi 32-row alignment */
    int32_t sz = (m->override_size > 0) ? m->override_size : (int32_t)(sb * (int32_t)sh32 * 3 / 2);
    b->meta.width = c->w;
    b->meta.height = c->h;
    b->meta.stride = sb;
    b->meta.size = sz;
    b->meta.format = c->fmt;
    b->owner_idx = c->idx;
    m->nnwb++;
    *out_nwb = b;
    return 0;
}

static const void *r2_nw_get_buf_handle(void *uctx, void *nwb)
{
    struct r2_mock_pool_ctx *m = (struct r2_mock_pool_ctx *)uctx;
    struct r2_mock_nwb *b = (struct r2_mock_nwb *)nwb;
    struct r2_mock_cons *c = &m->cons[b->owner_idx];
    if (c->null_bh_on_call > 0 && (int)c->req_calls == c->null_bh_on_call) return NULL;
    return &b->meta;
}

static int r2_bh_get_meta(void *uctx, const void *bh, struct dijun_rp8_omx_bh_meta *out)
{
    (void)uctx;
    memcpy(out, bh, sizeof(*out));
    return 0;
}

static void r2_nw_abort_buf(void *uctx, void *win, void *nwb)
{
    struct r2_mock_pool_ctx *m = (struct r2_mock_pool_ctx *)uctx;
    struct r2_mock_cons *c = (struct r2_mock_cons *)win;
    struct r2_mock_nwb *b = (struct r2_mock_nwb *)nwb;
    if (b->owner_idx == c->idx && !b->aborted) {
        b->aborted = 1;
        m->abort_cnt++;
    }
}

static void r2_ni_destroy(void *uctx, void **pcons)
{
    struct r2_mock_pool_ctx *m = (struct r2_mock_pool_ctx *)uctx;
    if (pcons && *pcons) {
        struct r2_mock_cons *c = (struct r2_mock_cons *)(*pcons);
        if (!c->destroyed) {
            c->destroyed = 1;
            m->destroy_cnt++;
        }
        *pcons = NULL;
    }
}

static void r2_init_mock(struct r2_mock_pool_ctx *m)
{
    memset(m, 0, sizeof(*m));
    m->default_depth = 3u;
    m->short_cons_idx = UINT32_MAX;
    m->null_bh_cons_idx = UINT32_MAX;
    m->mismatch_nwb_idx = UINT32_MAX;
}

static void test_mod04_r2_rp8_omx_pool_and_reconfig(void)
{
    const struct dijun_rp8_omx_pool_ops ops = {
        .cs_create        = r2_cs_create,
        .cs_set_def_size  = r2_cs_set_def_size,
        .cs_set_def_usage = r2_cs_set_def_usage,
        .ni_acquire_win   = r2_ni_acquire_win,
        .nw_config        = r2_nw_config,
        .nw_request_buf   = r2_nw_request_buf,
        .nw_get_buf_handle= r2_nw_get_buf_handle,
        .bh_get_meta      = r2_bh_get_meta,
        .nw_abort_buf     = r2_nw_abort_buf,
        .ni_destroy       = r2_ni_destroy,
        .close_fence      = NULL, /* exercises real close(ffd) */
    };
    int fds0 = dijun_bench_count_open_fds();

    /* 1. Initial 12 = 4x3 (0 over-cap 4th probes) -> VP9 17 (6 consumers: 3,3,3,3,3,2)
     *    -> secondary grow 17->20 tops up consumer[5]'s 3rd slot before creating consumer[6] */
    {
        struct r2_mock_pool_ctx m; r2_init_mock(&m);
        m.emit_real_fence_fd = 1;
        struct dijun_rp8_omx_pool pool; dijun_rp8_omx_pool_init(&pool);
        uint32_t g1 = dijun_rp8_omx_pool_grow(&pool, &ops, &m, 12u, 1440u, 810u, 0x29ULL, 24);
        CHECK(g1 == 12u && pool.ncons == 4u && pool.total_req_calls == 12u &&
              pool.max_req_per_cons == 3u && m.overcap_probes == 0u,
              "MOD04-R2 rp8 pool initial 12 uses 4x3 with zero 4th-request probes");

        /* Real silicon VP9 1440x810->1440x816: stride=1536, size=1916928 (832-aligned) is compat */
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 816u, 810u,
                                           1536u, 816u, 1866240u, 24, 8u) == 1,
              "MOD04-R2 rp8e VP9 1440x810 (size=1916928) compatible with coded 1440x816");

        /* Grow 12 -> 17 (VP9 headroom=17) */
        uint32_t g2 = dijun_rp8_omx_pool_grow(&pool, &ops, &m, 17u, 1440u, 810u, 0x29ULL, 24);
        CHECK(g2 == 17u && pool.ncons == 6u && pool.cons_req_cnt[4] == 3u &&
              pool.cons_req_cnt[5] == 2u && pool.total_req_calls == 17u &&
              pool.max_req_per_cons == 3u && m.overcap_probes == 0u,
              "MOD04-R2 rp8e VP9 headroom grow 12->17 allocates 6 consumers (5th=3, 6th=2)");

        /* Secondary grow 17 -> 20 reuses 6th consumer's 3rd slot first (only 1 new consumer!) */
        uint32_t g3 = dijun_rp8_omx_pool_grow(&pool, &ops, &m, 20u, 1440u, 810u, 0x29ULL, 24);
        CHECK(g3 == 20u && pool.ncons == 7u && pool.cons_req_cnt[5] == 3u &&
              pool.cons_req_cnt[6] == 2u && m.overcap_probes == 0u,
              "MOD04-R2 secondary grow 17->20 tops up consumer[5] to 3 before adding consumer[6]");

        /* Also verify AV1 1080x1920 grow 12->18, full cap 32, and clamp 40->32 */
        uint32_t g4 = dijun_rp8_omx_pool_grow(&pool, &ops, &m, 40u, 1440u, 810u, 0x29ULL, 24);
        CHECK(g4 == 32u && pool.nbuf == 32u && pool.ncons == 11u &&
              pool.max_req_per_cons == 3u && m.overcap_probes == 0u,
              "MOD04-R2 pool grow clamps 40->32 using 11 consumers (max_req=3)");

        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);
        CHECK(m.abort_cnt == m.nnwb && m.destroy_cnt == m.ncons && pool.nbuf == 0u && pool.ncons == 0u,
              "MOD04-R2 pool cleanup aborts every nwb and destroys every consumer cleanly");
    }

    /* 2. AV1 headroom=18 (1080x1920 exact 6x3) */
    {
        struct r2_mock_pool_ctx m; r2_init_mock(&m);
        struct dijun_rp8_omx_pool pool; dijun_rp8_omx_pool_init(&pool);
        CHECK(dijun_rp8_omx_pool_grow(&pool, &ops, &m, 12u, 1080u, 1920u, 0x29ULL, 24) == 12u,
              "MOD04-R2 AV1 1080x1920 initial 12");
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1080u, 1920u, 1920u,
                                           1152u, 1920u, 3317760u, 24, 8u) == 1,
              "MOD04-R2 AV1 1080x1920 stride=1152 size=3317760 compat");
        CHECK(dijun_rp8_omx_pool_grow(&pool, &ops, &m, 18u, 1080u, 1920u, 0x29ULL, 24) == 18u &&
              pool.ncons == 6u && pool.total_req_calls == 18u && m.overcap_probes == 0u,
              "MOD04-R2 rp8f AV1 headroom grow 12->18 allocates exact 6x3 consumers");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);
        CHECK(m.abort_cnt == 18u && m.destroy_cnt == 6u,
              "MOD04-R2 AV1 18-slot cleanup exact");
    }

    /* 3. Short depth-2 consumer marked exhausted & never re-probed; NULL bh aborts + closes fence */
    {
        struct r2_mock_pool_ctx m; r2_init_mock(&m);
        m.emit_real_fence_fd = 1;
        m.short_cons_idx = 0u;
        m.short_cons_depth = 2u;
        m.null_bh_cons_idx = 1u;
        m.null_bh_on_call = 2; /* 2nd request on cons[1] returns NULL bh -> must abort + exhaust */
        struct dijun_rp8_omx_pool pool; dijun_rp8_omx_pool_init(&pool);
        uint32_t g1 = dijun_rp8_omx_pool_grow(&pool, &ops, &m, 6u, 640u, 360u, 0x29ULL, 24);
        CHECK(g1 == 6u && pool.cons_exhausted[0] == 1u && pool.cons_exhausted[1] == 1u &&
              m.abort_cnt == 1u && m.reprobe_exhausted == 0u,
              "MOD04-R2 short depth-2 and NULL bh mark exhausted and abort orphaned nwb");
        uint32_t c0_before = m.cons[0].req_calls;
        uint32_t c1_before = m.cons[1].req_calls;
        uint32_t g2 = dijun_rp8_omx_pool_grow(&pool, &ops, &m, 9u, 640u, 360u, 0x29ULL, 24);
        CHECK(g2 == 9u && m.cons[0].req_calls == c0_before && m.cons[1].req_calls == c1_before &&
              m.reprobe_exhausted == 0u && m.overcap_probes == 0u,
              "MOD04-R2 exhausted consumers are never re-probed on subsequent grow");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);
        CHECK(m.abort_cnt == m.nnwb && m.destroy_cnt == m.ncons,
              "MOD04-R2 short/null-bh pool cleanup accounts for every nwb & consumer");
    }

    /* 4. Geometry incompatibility matrix (tight backing size, real growth, non-64B stride,
     *    cross-slot stride mismatch, format 24->35 upgrade, overflow req_h) */
    {
        struct r2_mock_pool_ctx m; r2_init_mock(&m);
        m.override_size = 1866240; /* < 1536*816*1.5 (1880064) */
        struct dijun_rp8_omx_pool pool; dijun_rp8_omx_pool_init(&pool);
        CHECK(dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 1440u, 810u, 0x29ULL, 24) == 3u,
              "MOD04-R2 tight-size pool alloc");
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 816u, 810u,
                                           1536u, 816u, 1866240u, 24, 8u) == 0,
              "MOD04-R2 tight size 1866240 rejected for 1440x816 (needs 1880064) -> triggers rebuild");
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 0xFFFFFFF8u, 810u,
                                           1536u, 816u, 1866240u, 24, 8u) == 0,
              "MOD04-R2 overflow req_h rejected cleanly");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* Real resolution growth 256x144 -> 640x360 and format 24 -> 35 */
        r2_init_mock(&m);
        dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 256u, 144u, 0x29ULL, 24);
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 640u, 360u, 360u,
                                           640u, 368u, 0u, 24, 8u) == 0,
              "MOD04-R2 resolution growth 256x144->640x360 rejected");
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 256u, 144u, 144u,
                                           256u, 144u, 0u, 35, 10u) == 0,
              "MOD04-R2 format change NV12(24)->P010(35) rejected");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* Non-64B stride rejected */
        r2_init_mock(&m);
        m.override_stride = 1440; /* 1440 % 64 == 32 != 0 */
        m.override_size = 1440 * 832 * 3 / 2;
        dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 1440u, 810u, 0x29ULL, 24);
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 810u, 810u,
                                           1440u, 816u, 0u, 24, 8u) == 0,
              "MOD04-R2 non-64B stride 1440 rejected");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* Cross-slot stride mismatch rejected */
        r2_init_mock(&m);
        m.mismatch_nwb_idx = 2u;
        m.mismatch_stride = 1600;
        m.override_size = 1600 * 832 * 3 / 2;
        dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 1440u, 810u, 0x29ULL, 24);
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 816u, 810u,
                                           1536u, 816u, 0u, 24, 8u) == 0,
              "MOD04-R2 cross-slot stride heterogeneity rejected");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* Different usage must NOT reuse partial existing consumer */
        r2_init_mock(&m);
        CHECK(dijun_rp8_omx_pool_grow(&pool, &ops, &m, 2u, 1440u, 810u, 0x29ULL, 24) == 2u,
              "MOD04-R2 pool alloc 2 with usage 0x29");
        CHECK(dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 1440u, 810u, 0x39ULL, 24) == 3u &&
              pool.ncons == 2u && pool.cons_usage[0] == 0x29ULL && pool.cons_usage[1] == 0x39ULL,
              "MOD04-R2 pool grow with different usage allocates fresh consumer");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* Invalid width/height rejected in pool_grow */
        r2_init_mock(&m);
        CHECK(dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 0u, 810u, 0x29ULL, 24) == 0u &&
              dijun_rp8_omx_pool_grow(&pool, &ops, &m, 3u, 1440u, 70000u, 0x29ULL, 24) == 0u &&
              pool.ncons == 0u,
              "MOD04-R2 pool grow rejects out-of-range geometry");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* Cross-slot height heterogeneity rejected */
        r2_init_mock(&m);
        dijun_rp8_omx_pool_grow(&pool, &ops, &m, 2u, 1440u, 810u, 0x29ULL, 24);
        m.nwbs[1].meta.height = 816;
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 816u, 810u,
                                           1536u, 816u, 0u, 24, 8u) == 0,
              "MOD04-R2 cross-slot height heterogeneity rejected");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);

        /* slice_h > hw_sh must cover slice_h * 3/2 bytes (matching libomx_core_vpu) */
        r2_init_mock(&m);
        m.override_size = 1536 * 832 + 1536 * 408; /* 8 UV rows short for slice_h=832 */
        dijun_rp8_omx_pool_grow(&pool, &ops, &m, 2u, 1440u, 810u, 0x29ULL, 24);
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 816u, 810u,
                                           1536u, 832u, 0u, 24, 8u) == 0,
              "MOD04-R2 slice_h=832 short UV backing rejected");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);
        r2_init_mock(&m);
        m.override_size = 1536 * 832 * 3 / 2; /* exact 1916928 (real buffer_vdi 1440x810) */
        dijun_rp8_omx_pool_grow(&pool, &ops, &m, 2u, 1440u, 810u, 0x29ULL, 24);
        CHECK(dijun_rp8_omx_pool_is_compat(&pool, &ops, &m, 1440u, 816u, 810u,
                                           1536u, 832u, 0u, 24, 8u) == 1,
              "MOD04-R2 slice_h=832 full 1916928 backing accepted");
        dijun_rp8_omx_pool_cleanup(&pool, &ops, &m);
    }

    CHECK(dijun_bench_count_open_fds() == fds0, "MOD04-R2 rp8 pool test zero fence FD leak");
}

/* ---- MOD04-R2: Annex-B Standalone EOS Tail vs Composite Frame+EOS Filter ---- */
static void test_mod04_r2_eos_tail_bitstream_filter(void)
{
    const uint32_t EOS = 0x00000001u;
    const uint8_t avc_eoseq4[]    = { 0x00, 0x00, 0x00, 0x01, 0x0A };
    const uint8_t avc_eoseq3[]    = { 0x00, 0x00, 0x01, 0x0A, 0x00 };
    const uint8_t avc_eostrm[]    = { 0x00, 0x00, 0x00, 0x01, 0x0B };
    const uint8_t avc_eoseq_nri[] = { 0x00, 0x00, 0x00, 0x01, 0x2A }; /* nal_ref_idc=1, type=10 */
    const uint8_t avc_filler[]    = { 0x00, 0x00, 0x00, 0x01, 0x0C, 0xFF, 0x80 };
    const uint8_t avc_sei_eos[]   = { 0x00, 0x00, 0x00, 0x01, 0x06, 0x05, 0x01, 0xAA, 0x80,
                                      0x00, 0x00, 0x00, 0x01, 0x0A };
    const uint8_t avc_aud_eos[]   = { 0x00, 0x00, 0x01, 0x09, 0x10, 0x00, 0x00, 0x01, 0x0B };
    const uint8_t avc_aud_only[]  = { 0x00, 0x00, 0x00, 0x01, 0x09, 0x10 };
    const uint8_t hevc_eos[]      = { 0x00, 0x00, 0x00, 0x01, 0x48, 0x01 }; /* NUT=36 */
    const uint8_t hevc_eob[]      = { 0x00, 0x00, 0x01, 0x4A, 0x01 };       /* NUT=37 */
    const uint8_t hevc_fd[]       = { 0x00, 0x00, 0x00, 0x01, 0x4C, 0x01, 0xFF, 0x80 }; /* NUT=38 */
    const uint8_t hevc_sei_eos[]  = { 0x00, 0x00, 0x00, 0x01, 0x4E, 0x01, 0x05, 0x80,
                                      0x00, 0x00, 0x00, 0x01, 0x48, 0x01 };
    const uint8_t zeros[8]        = { 0 };

    /* Positive cases (must return 1 -> skip standalone EOS tail) */
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, NULL, 0u, EOS, EOS) == 1,
          "MOD04-R2 EOS empty NULL -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, zeros, 0u, EOS, EOS) == 1,
          "MOD04-R2 EOS zero-len -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, zeros, sizeof(zeros), EOS, EOS) == 1,
          "MOD04-R2 EOS all-zero padding -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eoseq4, sizeof(avc_eoseq4), EOS, EOS) == 1,
          "MOD04-R2 AVC 4B EOSeq(10) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eoseq3, sizeof(avc_eoseq3), EOS, EOS) == 1,
          "MOD04-R2 AVC 3B EOSeq(10)+pad + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eostrm, sizeof(avc_eostrm), EOS, EOS) == 1,
          "MOD04-R2 AVC EOStream(11) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eoseq_nri, sizeof(avc_eoseq_nri), EOS, EOS) == 1,
          "MOD04-R2 AVC 0x2A EOSeq(10) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_filler, sizeof(avc_filler), EOS, EOS) == 1,
          "MOD04-R2 AVC pure Filler(12) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_sei_eos, sizeof(avc_sei_eos), EOS, EOS) == 1,
          "MOD04-R2 AVC SEI+EOSeq + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_aud_eos, sizeof(avc_aud_eos), EOS, EOS) == 1,
          "MOD04-R2 AVC AUD+EOStream + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_eos, sizeof(hevc_eos), EOS, EOS) == 1,
          "MOD04-R2 HEVC EOS_NUT(36) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_eob, sizeof(hevc_eob), EOS, EOS) == 1,
          "MOD04-R2 HEVC EOB_NUT(37) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_fd, sizeof(hevc_fd), EOS, EOS) == 1,
          "MOD04-R2 HEVC pure FD_NUT(38) + EOS -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_sei_eos, sizeof(hevc_sei_eos), EOS, EOS) == 1,
          "MOD04-R2 HEVC PREFIX_SEI+EOS_NUT + EOS -> 1");

    /* Negative cases (must return 0 -> NEVER drop real frame or ambiguous payload) */
    const uint8_t avc_idr_eos[]   = { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84,
                                      0x00, 0x00, 0x00, 0x01, 0x0A };
    const uint8_t avc_p_eos[]     = { 0x00, 0x00, 0x00, 0x01, 0x41, 0x9A,
                                      0x00, 0x00, 0x01, 0x0A };
    const uint8_t avc_sps_idr[]   = { 0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28,
                                      0x00, 0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C, 0x80,
                                      0x00, 0x00, 0x00, 0x01, 0x65, 0x88,
                                      0x00, 0x00, 0x00, 0x01, 0x0A };
    const uint8_t avc_eos_idr[]   = { 0x00, 0x00, 0x00, 0x01, 0x0A,
                                      0x00, 0x00, 0x00, 0x01, 0x65, 0x88 };
    const uint8_t avc_sps_only[]  = { 0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28 };
    const uint8_t hevc_idr_eos[]  = { 0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF,
                                      0x00, 0x00, 0x00, 0x01, 0x48, 0x01 }; /* IDR_W_RADL(19) */
    const uint8_t hevc_trail_r[]  = { 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0xD0 }; /* TRAIL_R(1) */
    const uint8_t hevc_trunc1b[]  = { 0x00, 0x00, 0x00, 0x01, 0x48 };
    const uint8_t avc_fzb1[]      = { 0x00, 0x00, 0x00, 0x01, 0x8A };
    const uint8_t hevc_fzb1[]     = { 0x00, 0x00, 0x00, 0x01, 0xC8, 0x01 };
    const uint8_t lead_nz[]       = { 0x55, 0x00, 0x00, 0x00, 0x01, 0x0A };
    const uint8_t avcc_lenpref[]  = { 0x00, 0x00, 0x00, 0x02, 0x0A, 0x00 };
    const uint8_t empty_sc[]      = { 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x0A };

    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eoseq4, sizeof(avc_eoseq4), 0u, EOS) == 0,
          "MOD04-R2 without EOS flag -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, NULL, 0u, 0u, EOS) == 0,
          "MOD04-R2 empty without EOS flag -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_aud_only, sizeof(avc_aud_only), EOS, EOS) == 0,
          "MOD04-R2 AVC AUD-only without EOS NAL -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_idr_eos, sizeof(avc_idr_eos), EOS, EOS) == 0,
          "MOD04-R2 composite AVC IDR(5)+EOSeq+EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_p_eos, sizeof(avc_p_eos), EOS, EOS) == 0,
          "MOD04-R2 composite AVC P(1)+EOSeq+EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_sps_idr, sizeof(avc_sps_idr), EOS, EOS) == 0,
          "MOD04-R2 composite AVC SPS+PPS+IDR+EOSeq+EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eos_idr, sizeof(avc_eos_idr), EOS, EOS) == 0,
          "MOD04-R2 reversed AVC EOSeq+IDR+EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_sps_only, sizeof(avc_sps_only), EOS, EOS) == 0,
          "MOD04-R2 AVC SPS-only + EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_idr_eos, sizeof(hevc_idr_eos), EOS, EOS) == 0,
          "MOD04-R2 composite HEVC IDR_W_RADL(19)+EOS_NUT preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_trail_r, sizeof(hevc_trail_r), EOS, EOS) == 0,
          "MOD04-R2 HEVC TRAIL_R(1)+EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_trunc1b, sizeof(hevc_trunc1b), EOS, EOS) == 0,
          "MOD04-R2 truncated 1B HEVC NAL header preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_fzb1, sizeof(avc_fzb1), EOS, EOS) == 0,
          "MOD04-R2 AVC forbidden_zero_bit=1 preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_fzb1, sizeof(hevc_fzb1), EOS, EOS) == 0,
          "MOD04-R2 HEVC forbidden_zero_bit=1 preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, lead_nz, sizeof(lead_nz), EOS, EOS) == 0,
          "MOD04-R2 leading non-zero bytes preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avcc_lenpref, sizeof(avcc_lenpref), EOS, EOS) == 0,
          "MOD04-R2 non-Annex-B length-prefixed payload preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, empty_sc, sizeof(empty_sc), EOS, EOS) == 0,
          "MOD04-R2 empty consecutive start code preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_VP9, avc_eoseq4, sizeof(avc_eoseq4), EOS, EOS) == 0,
          "MOD04-R2 non-empty VP9 + EOS preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AV1, hevc_eos, sizeof(hevc_eos), EOS, EOS) == 0,
          "MOD04-R2 non-empty AV1 + EOS preserved -> 0");

    /* Review regression guards: dangling 3B/4B start code, non-empty EOS RBSP, tid_plus1==0,
     * NULL buf with len>0, corrupt filler RBSP, valid filler with trailing zeros */
    const uint8_t avc_dang3[]     = { 0x00, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x01 };
    const uint8_t avc_dang4[]     = { 0x00, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x00, 0x01 };
    const uint8_t avc_eos_nz[]    = { 0x00, 0x00, 0x00, 0x01, 0x0A, 0xDE, 0xAD, 0xBE, 0xEF };
    const uint8_t hevc_eos_nz[]   = { 0x00, 0x00, 0x00, 0x01, 0x48, 0x01, 0xAA, 0xBB };
    const uint8_t hevc_eos_tid0[] = { 0x00, 0x00, 0x00, 0x01, 0x48, 0x00 };
    const uint8_t avc_fd_dang3[]  = { 0x00, 0x00, 0x00, 0x01, 0x0C, 0xFF, 0x80, 0x00, 0x00, 0x01 };
    const uint8_t avc_fd_bad[]    = { 0x00, 0x00, 0x00, 0x01, 0x0C, 0x12, 0x34, 0x56 };
    const uint8_t hevc_fd_pad[]   = { 0x00, 0x00, 0x00, 0x01, 0x4C, 0x01, 0x80, 0x00, 0x00 };
    const uint8_t avc_lead_z5[]   = { 0x00, 0x00, 0x00, 0x00, 0x01, 0x0A };
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_dang3, sizeof(avc_dang3), EOS, EOS) == 0,
          "MOD04-R2 trailing dangling 3B start code preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_dang4, sizeof(avc_dang4), EOS, EOS) == 0,
          "MOD04-R2 trailing dangling 4B start code preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_eos_nz, sizeof(avc_eos_nz), EOS, EOS) == 0,
          "MOD04-R2 AVC EOSeq with non-zero RBSP payload preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_eos_nz, sizeof(hevc_eos_nz), EOS, EOS) == 0,
          "MOD04-R2 HEVC EOS_NUT with non-zero RBSP payload preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_eos_tid0, sizeof(hevc_eos_tid0), EOS, EOS) == 0,
          "MOD04-R2 HEVC EOS_NUT with illegal temporal_id_plus1==0 preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, NULL, 4096u, EOS, EOS) == 0,
          "MOD04-R2 NULL buf with non-zero len preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_fd_dang3, sizeof(avc_fd_dang3), EOS, EOS) == 0,
          "MOD04-R2 AVC filler + dangling 3B start code preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_fd_bad, sizeof(avc_fd_bad), EOS, EOS) == 0,
          "MOD04-R2 AVC corrupt filler RBSP preserved -> 0");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_HEVC, hevc_fd_pad, sizeof(hevc_fd_pad), EOS, EOS) == 1,
          "MOD04-R2 HEVC valid minimal filler + trailing zeros -> 1");
    CHECK(dijun_bench_is_eos_only_bitstream(DIJUN_BENCH_CODEC_AVC, avc_lead_z5, sizeof(avc_lead_z5), EOS, EOS) == 1,
          "MOD04-R2 AVC extra leading zero byte + 4B start code EOSeq -> 1");
}

static void test_mod04_r3b_nal_counts_and_avc_sps_dpb_audit(void)
{
    /* 1. Exact real VID_1796359819_006.mp4 H.264 SPS (level 5.2, bitstream_restriction=0) */
    const uint8_t stock_vid_sps[] = {
        0x00, 0x00, 0x00, 0x01,
        0x27, 0x64, 0x00, 0x34, 0xac, 0x13, 0x1a, 0xa0,
        0xd8, 0x0f, 0x1a, 0x6a, 0x02, 0x02, 0x02, 0x04
    };
    struct dijun_bs_hdr_audit ha;
    CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_AVC, stock_vid_sps, sizeof(stock_vid_sps), &ha) == 0,
          "MOD04-R3B audit raw VID_1796359819_006.mp4 SPS succeeds");
    CHECK(ha.has_sps == 1 && ha.sps_cnt == 1u, "MOD04-R3B raw VID SPS detected");
    CHECK(ha.parsed_w == 864u && ha.parsed_h == 1920u, "MOD04-R3B raw VID SPS 864x1920");
    CHECK(ha.sps_profile_idc == 100u && ha.sps_level_idc == 52u && ha.sps_max_num_ref_frames == 1u,
          "MOD04-R3B raw VID SPS profile=100 level=52 max_ref=1");
    CHECK(ha.vui_present == 1 && ha.color_primaries == 1u && ha.transfer_characteristics == 1u &&
          ha.matrix_coeffs == 1u && ha.video_full_range == 0u,
          "MOD04-R3B raw VID SPS BT.709 VUI 1/1/1/0");
    CHECK(ha.bitstream_restriction_flag == 0,
          "MOD04-R3B raw VID SPS confirms bitstream_restriction_flag==0 defect");

    /* 2. Fixed Level 4.2 (0x2a) + BT.709 VUI + bitstream_restriction_flag=1 (reorder=0, dpb=1) SPS:
     *    Same 78-bit prefix with level=0x2a, followed by VUI:
     *    vui=1, ar=0, os=0, vst=1, vf=5(101), fr=0, cd=1, cp=1, tc=1, mc=1,
     *    chroma_loc=0, timing=0, nal_hrd=0, vcl_hrd=0, pic_struct=0,
     *    br=1, mv_over=1, max_bytes=ue(0), max_bits=ue(0), log2_mv_h=ue(15), log2_mv_v=ue(15),
     *    max_num_reorder_frames=ue(0), max_dec_frame_buffering=ue(1), rbsp_trailing */
    const uint8_t fixed_vid_sps[] = {
        0x00, 0x00, 0x00, 0x01,
        0x27, 0x64, 0x00, 0x2a, 0xac, 0x13, 0x1a, 0xa0,
        0xd8, 0x0f, 0x1a, 0x6a, 0x02, 0x02, 0x02, 0x04,
        0xf0, 0x80, 0x45, 0x00
    };
    /* Note: Verify exact bit layout with a dedicated synthetic SPS constructed cleanly via bit ops */
    (void)fixed_vid_sps;
    uint8_t syn_sps[48];
    memset(syn_sps, 0, sizeof(syn_sps));
    syn_sps[0] = 0x00u; syn_sps[1] = 0x00u; syn_sps[2] = 0x00u; syn_sps[3] = 0x01u;
    syn_sps[4] = 0x27u;
    /* Copy first 78 bits of stock_vid_sps RBSP (with level_idc byte changed 0x34 -> 0x2a) */
    uint8_t rbsp_in[15];
    memcpy(rbsp_in, stock_vid_sps + 5u, 15u);
    rbsp_in[2] = 0x2au; /* Level 4.2 */
    uint8_t rbsp_out[40];
    memset(rbsp_out, 0, sizeof(rbsp_out));
    size_t bitp = 0u;
    for (size_t b = 0u; b < 78u; b++) {
        uint8_t bit = (rbsp_in[b >> 3] >> (7u - (b & 7u))) & 1u;
        if (bit) rbsp_out[bitp >> 3] |= (uint8_t)(1u << (7u - (bitp & 7u)));
        bitp++;
    }
    /* Append VUI + bitstream_restriction(1, mv_over=1, 0, 0, 15, 15, reorder=0, dpb=1) + stop bit */
    const uint8_t vui_bits[] = {
        1, 0, 0, 1, 1, 0, 1, 0, 1, /* vui=1, ar=0, os=0, vst=1, vf=5(101), fr=0, cd=1 */
        0,0,0,0,0,0,0,1,           /* cp=1 */
        0,0,0,0,0,0,0,1,           /* tc=1 */
        0,0,0,0,0,0,0,1,           /* mc=1 */
        0, 0, 0, 0, 0,             /* chroma=0, timing=0, nal_hrd=0, vcl_hrd=0, pic_struct=0 */
        1, 1, 1, 1,                /* br=1, mv_over=1, ue(0), ue(0) */
        0,0,0,0,1,0,0,0,0,         /* ue(15) */
        0,0,0,0,1,0,0,0,0,         /* ue(15) */
        1,                         /* max_num_reorder_frames = ue(0) */
        0,1,0,                     /* max_dec_frame_buffering = ue(1) */
        1                          /* rbsp_stop_one_bit */
    };
    for (size_t k = 0u; k < sizeof(vui_bits); k++) {
        if (vui_bits[k]) rbsp_out[bitp >> 3] |= (uint8_t)(1u << (7u - (bitp & 7u)));
        bitp++;
    }
    size_t rbsp_bytes = (bitp + 7u) / 8u;
    /* Apply EPB escaping */
    size_t out_n = 5u;
    int zrun = 0;
    for (size_t i = 0u; i < rbsp_bytes; i++) {
        uint8_t b = rbsp_out[i];
        if (zrun == 2 && b <= 0x03u) { syn_sps[out_n++] = 0x03u; zrun = 0; }
        syn_sps[out_n++] = b;
        zrun = (b == 0u) ? (zrun + 1) : 0;
    }
    CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_AVC, syn_sps, out_n, &ha) == 0,
          "MOD04-R3B audit fixed Level 4.2 + DPB=1 SPS succeeds");
    CHECK(ha.parsed_w == 864u && ha.parsed_h == 1920u && ha.sps_level_idc == 42u,
          "MOD04-R3B fixed SPS reports 864x1920 level=42");
    CHECK(ha.vui_present == 1 && ha.color_primaries == 1u && ha.transfer_characteristics == 1u &&
          ha.matrix_coeffs == 1u && ha.video_full_range == 0u,
          "MOD04-R3B fixed SPS preserves BT.709 VUI");
    CHECK(ha.bitstream_restriction_flag == 1 && ha.max_num_reorder_frames == 0u &&
          ha.max_dec_frame_buffering == 1u,
          "MOD04-R3B fixed SPS reports bitstream_restriction=1 reorder=0 dpb=1");

    /* 3. Annex-B NAL counter detects all-IDR regression vs real GOP (AVC & HEVC) + bad FZB */
    uint8_t gop_avc[64];
    size_t p = 0u;
    const uint8_t sc4[4] = { 0, 0, 0, 1 };
    /* 1 SPS + 1 PPS + 1 IDR + 3 P-slices + 1 illegal FZB=1 NAL */
    memcpy(gop_avc + p, sc4, 4u); p += 4u; gop_avc[p++] = 0x67u; gop_avc[p++] = 0x64u;
    memcpy(gop_avc + p, sc4, 4u); p += 4u; gop_avc[p++] = 0x68u; gop_avc[p++] = 0xEEu;
    memcpy(gop_avc + p, sc4, 4u); p += 4u; gop_avc[p++] = 0x65u; gop_avc[p++] = 0x88u;
    for (int k = 0; k < 3; k++) {
        memcpy(gop_avc + p, sc4, 4u); p += 4u; gop_avc[p++] = 0x41u; gop_avc[p++] = 0x9Au;
    }
    memcpy(gop_avc + p, sc4, 4u); p += 4u; gop_avc[p++] = 0xC1u; gop_avc[p++] = 0x00u; /* FZB=1 ignored */
    uint32_t nsps = 0u, nidr = 0u, np = 0u;
    CHECK(dijun_bench_count_annexb_nals(DIJUN_BENCH_CODEC_AVC, gop_avc, p, &nsps, &nidr, &np) == 0,
          "MOD04-R3B AVC Annex-B NAL count succeeds");
    CHECK(nsps == 1u && nidr == 1u && np == 3u, "MOD04-R3B AVC GOP counts sps=1 idr=1 p=3");
    CHECK(dijun_bench_audit_bitstream_hdr(DIJUN_BENCH_CODEC_AVC, gop_avc, p, &ha) == 0 &&
          ha.sps_cnt == 1u && ha.idr_cnt == 1u && ha.non_idr_vcl_cnt == 3u,
          "MOD04-R3B audit_bitstream_hdr also ignores FZB=1 NAL (sps=1 idr=1 p=3)");

    uint8_t gop_hevc[64];
    p = 0u;
    memcpy(gop_hevc + p, sc4, 4u); p += 4u; gop_hevc[p++] = 0x42u; gop_hevc[p++] = 0x01u; /* SPS 33 */
    memcpy(gop_hevc + p, sc4, 4u); p += 4u; gop_hevc[p++] = 0x26u; gop_hevc[p++] = 0x01u; /* IDR 19 */
    memcpy(gop_hevc + p, sc4, 4u); p += 4u; gop_hevc[p++] = 0x02u; gop_hevc[p++] = 0x01u; /* TRAIL_R 1 */
    memcpy(gop_hevc + p, sc4, 4u); p += 4u; gop_hevc[p++] = 0x02u; gop_hevc[p++] = 0x01u; /* TRAIL_R 1 */
    CHECK(dijun_bench_count_annexb_nals(DIJUN_BENCH_CODEC_HEVC, gop_hevc, p, &nsps, &nidr, &np) == 0,
          "MOD04-R3B HEVC Annex-B NAL count succeeds");
    CHECK(nsps == 1u && nidr == 1u && np == 2u, "MOD04-R3B HEVC GOP counts sps=1 idr=1 p=2");
    CHECK(dijun_bench_count_annexb_nals(DIJUN_BENCH_CODEC_AVC, NULL, 0u, &nsps, &nidr, &np) == -EINVAL,
          "MOD04-R3B NULL input returns -EINVAL");
}

static void test_mod04_r4_cpu_uv_vertical_shift_and_bh_height_gate(void)
{
    /* Verify non-16-aligned CPU mmap vertical UV offset detector & BufferHandle->height == vis_h gate
     * across 1440x810 (pad 6->816), 1280x536 (pad 8->544), and 1920x1080 (pad 8->1088). */
    static const struct {
        const char *tag;
        uint32_t    w, vis_h, coded_h, stride, bad64;
    } k_cases[3] = {
        { "1440x810_pad6",  1440u,  810u,  816u, 1536u, 1472u },
        { "1280x536_pad8",  1280u,  536u,  544u, 1280u, 1216u },
        { "1920x1080_pad8", 1920u, 1080u, 1088u, 1920u, 1856u },
    };
    for (size_t ci = 0u; ci < 3u; ci++) {
        uint32_t w = k_cases[ci].w;
        uint32_t vh = k_cases[ci].vis_h;
        uint32_t ch = k_cases[ci].coded_h;
        uint32_t sb = k_cases[ci].stride;
        size_t bsz = (size_t)sb * (size_t)ch * 3u / 2u + 4096u;
        uint8_t *compact = (uint8_t *)calloc(bsz, 1u);
        uint8_t *padded  = (uint8_t *)calloc(bsz, 1u);
        uint8_t *rgba    = (uint8_t *)calloc((size_t)w * (size_t)vh * 4u, 1u);
        CHECK(compact && padded && rgba, "MOD04-R4 alloc buffers for UV vertical shift test");
        if (!compact || !padded || !rgba) {
            free(compact); free(padded); free(rgba);
            continue;
        }

        /* 1. POSITIVE: Compact HW PPU0 writes UV at stride * vis_h, CPU maps at vis_h */
        rp8_host_build_nv12_from_pattern(compact, bsz, w, vh, sb, vh, 0u);
        rp8_host_sample_nv12_to_rgba(compact, bsz, w, vh, sb, vh, 0, rgba);
        struct dijun_rp8_rgba_stride_metrics rm_ok;
        struct dijun_rp8_nv12_stride_metrics cm_ok;
        CHECK(dijun_rp8_analyze_rgba_stride(rgba, w, vh, w * 4u, 0, 0u, &rm_ok) == 0 && rm_ok.valid,
              "MOD04-R4 positive compact RGBA valid");
        CHECK(dijun_rp8_analyze_nv12_cpu_stride(compact, bsz, w, vh, sb, vh, &cm_ok) == 0 &&
              cm_ok.valid && cm_ok.uv_vert_edges_checked >= 4u &&
              cm_ok.uv_vert_edges_missing == 0u && cm_ok.uv_vert_shift_luma_px <= 2,
              "MOD04-R4 positive compact CPU NV12 has zero vertical UV shift");

        struct dijun_rp8_stride_gate_input gin;
        memset(&gin, 0, sizeof(gin));
        gin.width              = w;
        gin.height             = vh;
        gin.expected_bh_stride = (int32_t)sb;
        gin.bad_align64_stride = (int32_t)k_cases[ci].bad64;
        gin.actual_bh_stride   = (int32_t)sb;
        gin.actual_bh_height   = (int32_t)vh;
        gin.actual_bh_format   = OH_NB_FMT_YCBCR_420_SP;
        gin.actual_bh_modifier = 0ULL;
        gin.frames_rendered    = 10u;
        gin.frames_analyzed    = 4u;
        gin.vpu_irq_delta      = 10ULL;
        gin.strict_hw          = 1;
        gin.rgba               = rm_ok;
        gin.cpu_nv12           = cm_ok;
        char rsn[256];
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp8_eval_stride_subcase(&gin, rsn, sizeof(rsn)) == 1 && rsn[0] == '\0',
              "MOD04-R4 positive compact NV12 + bh_height==vis_h gate PASS");

        /* 2. NEGATIVE: Simulate R3B bug (HW writes UV at stride*coded_h, CPU reads at stride*vis_h) */
        rp8_host_build_nv12_from_pattern(padded, bsz, w, vh, sb, ch, 0u);
        struct dijun_rp8_nv12_stride_metrics cm_shift;
        CHECK(dijun_rp8_analyze_nv12_cpu_stride(padded, bsz, w, vh, sb, vh, &cm_shift) == 0 &&
              cm_shift.valid && cm_shift.uv_vert_edges_checked >= 4u &&
              cm_shift.uv_vert_shift_luma_px >= (int32_t)((ch - vh) * 2u - 2u),
              "MOD04-R4 NEGATIVE: align16-padded UV read at vis_h triggers uv_vert_shift_luma_px >= 10px");

        struct dijun_rp8_stride_gate_input gbad = gin;
        gbad.cpu_nv12 = cm_shift;
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
              strstr(rsn, "cpu_uv_vert_shift") != NULL,
              "MOD04-R4 NEGATIVE: gate strictly rejects vertical UV offset mismatch");

        /* 3. NEGATIVE: Browser BufferHandle->height == coded_h (!= vis_h) must be rejected */
        gbad = gin;
        gbad.actual_bh_height = (int32_t)ch;
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
              strstr(rsn, "bh_height_mismatch") != NULL,
              "MOD04-R4 NEGATIVE: gate strictly rejects BufferHandle->height != vis_h (browser regression)");

        /* 4. NEGATIVE: Missing/uncaptured bh_height (0) and missing uv_vert_edges_checked (0) MUST NOT bypass! */
        gbad = gin;
        gbad.actual_bh_height = 0;
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
              strstr(rsn, "bh_height_mismatch") != NULL,
              "MOD04-R4 NEGATIVE: gate strictly rejects uncaptured bh_height == 0 (no silent bypass)");

        gbad = gin;
        gbad.cpu_nv12.uv_vert_edges_checked = 0u;
        memset(rsn, 0, sizeof(rsn));
        CHECK(dijun_rp8_eval_stride_subcase(&gbad, rsn, sizeof(rsn)) == 0 &&
              strstr(rsn, "cpu_uv_vert_shift") != NULL,
              "MOD04-R4 NEGATIVE: gate strictly rejects uv_vert_edges_checked == 0 (no silent bypass)");

        printf("  [MOD04-R4-UV-VERT] %s: compact_shift=%dpx (chk=%u) | r3b_padded_shift=%dpx (rejected)\n",
               k_cases[ci].tag, cm_ok.uv_vert_shift_luma_px, cm_ok.uv_vert_edges_checked,
               cm_shift.uv_vert_shift_luma_px);
        free(compact);
        free(padded);
        free(rgba);
    }
}

int main(int argc, char **argv)
{
    const char *streams_dir    = (argc >= 2) ? argv[1] : ".";
    const char *json_out       = (argc >= 3) ? argv[2] : NULL;
    const char *rp_streams_dir = (argc >= 4) ? argv[3] : NULL;

    int fd_start = dijun_bench_count_open_fds();

    test_psnr_math();
    test_frame_quality_rejection();
    test_hdr_vivid_bitstream_audit(streams_dir);
    test_all_11_streams_and_refs(streams_dir);
    test_irqs_diag_and_five_gates();
    test_f3_honest_split_track_gates();
    test_f6_vdi_more_output_drain();
    test_r3_1_oh_eos_output_accounting();
    test_r3_4_vdi_pipelined_prefetch_and_eos_drain();
    test_r3p1_dmabuf_uncached_first_alloc();
    test_r3p1_layer_b_defensive_read_sync();
    test_r3p1_venc_surface_warmup_cycle();
    test_r3p2_afbc_hw_surf_contract_and_gates();
    test_r3p4_realplayer_suite(rp_streams_dir);
    test_r3p6_realplayer_seek_suite(rp_streams_dir);
    test_r3p7_realplayer_non128_stride_suite(rp_streams_dir);
    test_mod04_r2_rp8_omx_pool_and_reconfig();
    test_mod04_r2_eos_tail_bitstream_filter();
    test_mod04_r3b_nal_counts_and_avc_sps_dpb_audit();
    test_mod04_r4_cpu_uv_vertical_shift_and_bh_height_gate();
    test_concurrent_6workers_and_json(streams_dir, json_out);

    int fd_end = dijun_bench_count_open_fds();
    int fd_delta = fd_end - fd_start;
    CHECK(fd_delta == 0, "overall test process fd_delta == 0");

    printf("HOST_VPU_BENCH_UNIT_TEST: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return (g_failed == 0 && fd_delta == 0) ? 0 : 1;
}
