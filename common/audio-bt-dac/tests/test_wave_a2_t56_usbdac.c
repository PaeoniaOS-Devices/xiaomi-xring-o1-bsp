/* SPDX-License-Identifier: Apache-2.0
 * test_wave_a2_t56_usbdac.c - Wave A2-FIX (R1 hardened) T56 USB-DAC Bit-Perfect & DoP DSD suite:
 *   1. Bit-Perfect PCM across 44.1k / 48k / 96k / 192k / 384kHz (S16_LE / S24_3LE / S24_LE / S32_LE)
 *      with byte-exact CRC32, zero resampling, zero soft-gain (even volume_q20=250000),
 *      zero SpatialDap/outdoor boost pollution.
 *   2. [P0-1] Left-aligned S32_LE -> ALSA right-aligned sign-extended S24_LE (>>8) byte-level
 *      MSB verification (both direct helper and end-to-end PATH A Bit-Perfect wire CRC32),
 *      plus xr_usb_dac_detect_dop_marker_fmt() exact stride checks (S24_3LE 6B vs S24_LE/S32_LE 8B).
 *   3. DoP DSD64 (176.4k) / DSD128 (352.8k) / DSD256 (705.6k) alternating 0x05/0xFA marker
 *      detection (both polarities) + end-to-end backend open/commit/telemetry.
 *   4. [P0-2] Strict 705.6kHz DoP gate (requires ch==2 && bw>=24 && USB_DOP_DSD) and
 *      unconditional Fail-Closed protection against migrating ANY >384kHz stream onto card0
 *      (even if unplugged BEFORE the first DoP marker frame arrives).
 *   5. Same-clock-family fallback, Native DSD64..512, hotplug unplug/replug FSM, fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xr_audio_backend.h"
#include "xr_usb_dac.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static uint32_t calc_crc32(const uint8_t *buf, size_t len) {
    uint32_t c = ~0u;
    for (size_t i = 0; i < len; i++) {
        c ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t m = (uint32_t)(-(int32_t)(c & 1u));
            c = (c >> 1) ^ (0xEDB88320u & m);
        }
    }
    return ~c;
}

static void write_file(const char *path, const char *txt) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, txt, strlen(txt));
        (void)w;
        close(fd);
    }
}

static void mk_dir(const char *path) {
    (void)mkdir(path, 0755);
}

static void build_mock_dac_sysroot_fmt(const char *root, bool with_705k, bool with_native_dsd, bool s24le_only) {
    char p[512];
    snprintf(p, sizeof(p), "%s/proc", root); mk_dir(p);
    snprintf(p, sizeof(p), "%s/proc/asound", root); mk_dir(p);
    snprintf(p, sizeof(p), "%s/proc/asound/card2", root); mk_dir(p);
    snprintf(p, sizeof(p), "%s/dev", root); mk_dir(p);
    snprintf(p, sizeof(p), "%s/dev/snd", root); mk_dir(p);

    snprintf(p, sizeof(p), "%s/proc/asound/cards", root);
    write_file(p,
               " 0 [xring]: xring - xring-o1\n"
               " 1 [DPAudio]: DP-Audio - xring-dp\n"
               " 2 [HiResDAC]: USB-Audio - Flagship USB DAC\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card2/usbid", root);
    write_file(p, "2972:0047\n");

    char s0[1024];
    if (s24le_only) {
        snprintf(s0, sizeof(s0),
                 "S24_LE Only DAC\n"
                 "Playback:\n"
                 "  Interface 1\n"
                 "    Altset 1\n"
                 "    Format: S24_LE\n"
                 "    Channels: 2\n"
                 "    Rates: 44100, 48000, 96000, 176400, 192000%s\n",
                 with_705k ? ", 352800, 705600" : "");
    } else {
        snprintf(s0, sizeof(s0),
                 "Flagship USB DAC at usb-xhci\n"
                 "Playback:\n"
                 "  Interface 1\n"
                 "    Altset 1\n"
                 "    Format: S16_LE\n"
                 "    Channels: 2\n"
                 "    Rates: 44100, 48000, 88200, 96000\n"
                 "  Interface 1\n"
                 "    Altset 2\n"
                 "    Format: S24_3LE\n"
                 "    Channels: 2\n"
                 "    Rates: 44100, 48000, 88200, 96000, 176400, 192000%s\n"
                 "  Interface 1\n"
                 "    Altset 3\n"
                 "    Format: S32_LE\n"
                 "    Channels: 2\n"
                 "    Rates: %s (continuous)\n"
                 "%s",
                 with_705k ? ", 352800, 705600" : ", 352800",
                 with_705k ? "44100 - 768000" : "44100 - 384000",
                 with_native_dsd
                     ? "  Interface 1\n    Altset 4\n    Format: SPECIAL DSD_U32_BE\n    Channels: 2\n    Rates: 88200, 176400, 352800, 705600\n"
                     : "");
    }
    snprintf(p, sizeof(p), "%s/proc/asound/card2/stream0", root);
    write_file(p, s0);
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC2D0p", root);
    write_file(p, "");
}

static void build_mock_dac_sysroot(const char *root, bool with_705k, bool with_native_dsd) {
    build_mock_dac_sysroot_fmt(root, with_705k, with_native_dsd, false);
}

static void fill_dop_fmt(uint8_t *dst, size_t frames, uint32_t sample_fmt, uint8_t start_mk) {
    uint32_t sb = (sample_fmt == DIJUN_ALSA_FMT_S24_3LE) ? 3u : 4u;
    uint32_t bpf = sb * 2u;
    uint32_t msb = (sample_fmt == DIJUN_ALSA_FMT_S32_LE) ? 3u : 2u;
    for (size_t f = 0; f < frames; f++) {
        uint8_t mk = (f & 1u) ? (uint8_t)(start_mk ^ 0xFFu) : start_mk;
        for (uint32_t c = 0; c < 2u; c++) {
            size_t off = f * bpf + c * sb;
            memset(dst + off, 0, sb);
            if (sample_fmt == DIJUN_ALSA_FMT_S24_3LE) {
                dst[off + 0u] = (uint8_t)((f * 13u + c * 7u + 1u) & 0xFFu);
                dst[off + 1u] = (uint8_t)((f * 17u + c * 5u + 2u) & 0xFFu);
                dst[off + 2u] = mk;
            } else if (sample_fmt == DIJUN_ALSA_FMT_S24_LE) {
                dst[off + 0u] = (uint8_t)((f * 13u + c * 7u + 1u) & 0xFFu);
                dst[off + 1u] = (uint8_t)((f * 17u + c * 5u + 2u) & 0xFFu);
                dst[off + 2u] = mk;
                dst[off + 3u] = (mk & 0x80u) ? 0xFFu : 0x00u; /* sign-ext */
            } else {
                dst[off + 0u] = 0x00u;
                dst[off + 1u] = (uint8_t)((f * 13u + c * 7u + 1u) & 0xFFu);
                dst[off + 2u] = (uint8_t)((f * 17u + c * 5u + 2u) & 0xFFu);
                dst[off + msb] = mk;
            }
        }
    }
}

static void test_planner_s24le_pack_and_dop_markers(const char *root) {
    /* Direct byte-level verification of UB-free left-aligned S32_LE -> right-aligned S24_LE (>>8) */
    const int32_t samples_in[4] = { 0x05123400, (int32_t)0xFA567800u, 0x7FFFFF00, (int32_t)0x80000000u };
    const uint8_t expect_out[16] = {
        0x34u, 0x12u, 0x05u, 0x00u, /* +0x051234 */
        0x78u, 0x56u, 0xFAu, 0xFFu, /* sign-extended 0xFFFA5678 */
        0xFFu, 0xFFu, 0x7Fu, 0x00u, /* +8388607 */
        0x00u, 0x00u, 0x80u, 0xFFu, /* -8388608 */
    };
    uint8_t packed_out[16];
    memset(packed_out, 0, sizeof(packed_out));
    xr_usb_dac_pack_s32_to_s24_le((const uint8_t *)samples_in, packed_out, 4u);
    CHECK(memcmp(packed_out, expect_out, sizeof(expect_out)) == 0,
          "S32_LE -> S24_LE (>>8) preserves MSB and sign-extension byte-for-byte");

    /* 1. DAC supporting up to 705.6kHz / 768kHz + Native DSD */
    build_mock_dac_sysroot(root, true, true);
    struct xr_usb_dac_caps caps;
    CHECK(xr_usb_dac_probe_caps(root, &caps) == 0, "probe 705k/DSD caps");
    CHECK(caps.connected && caps.card_idx == 2, "card2 detected");
    CHECK((caps.supported_fmt_mask & DIJUN_DAC_FMT_DOP_DSD) != 0u, "DOP_DSD advertised");
    CHECK((caps.supported_rate_mask & DIJUN_DAC_RATE_705600) != 0u, "705600 rate advertised");

    /* 705.6kHz-only DoP DSD256 capability advertisement */
    struct xr_usb_dac_caps only705 = {
        .connected = true,
        .card_idx = 2,
        .supported_rate_mask = DIJUN_DAC_RATE_705600,
        .supported_fmt_mask = DIJUN_DAC_FMT_S32_LE,
        .max_rate_hz = 705600u,
        .max_channels = 2u,
    };
    struct xr_usb_dac_hw_plan pl;
    CHECK(xr_usb_dac_plan_hw_params(&only705, 705600u, 2u, 32u, true, true, &pl) == 0 &&
          pl.rate_hz == 705600u && pl.dop_dsd_rate == 256u && pl.bit_perfect,
          "DoP DSD256 planned at 705600/32b");

    /* S24_LE-only DAC with 32-bit request must NOT truncate to 16-bit */
    struct xr_usb_dac_caps s24only = {
        .connected = true,
        .card_idx = 2,
        .supported_rate_mask = DIJUN_DAC_RATE_96000 | DIJUN_DAC_RATE_705600,
        .supported_fmt_mask = DIJUN_DAC_FMT_S24_LE | DIJUN_DAC_FMT_S16_LE,
        .max_rate_hz = 705600u,
        .max_channels = 2u,
    };
    CHECK(xr_usb_dac_plan_hw_params(&s24only, 96000u, 2u, 32u, true, false, &pl) == 0 &&
          pl.alsa_fmt == DIJUN_ALSA_FMT_S24_LE && pl.bit_width == 24u && pl.bytes_per_frame == 8u,
          "bw=32 falls back to S24_LE before S16_LE");

    /* Same-family clock fallback */
    struct xr_usb_dac_caps no705 = {
        .connected = true,
        .card_idx = 2,
        .supported_rate_mask = DIJUN_DAC_RATE_44100 | DIJUN_DAC_RATE_352800 |
                               DIJUN_DAC_RATE_48000 | DIJUN_DAC_RATE_384000,
        .supported_fmt_mask = DIJUN_DAC_FMT_S32_LE,
        .max_rate_hz = 384000u,
        .max_channels = 2u,
    };
    CHECK(xr_usb_dac_plan_hw_params(&no705, 705600u, 2u, 32u, true, true, &pl) == 0 &&
          pl.rate_hz == 352800u && pl.dop_dsd_rate == 128u,
          "705.6k falls back cleanly to 352.8k (44.1k family)");
    CHECK(xr_usb_dac_plan_hw_params(&no705, 768000u, 2u, 32u, true, false, &pl) == 0 &&
          pl.rate_hz == 384000u,
          "768k falls back cleanly to 384k (48k family)");
    CHECK(xr_usb_dac_plan_hw_params(&only705, 44100u, 2u, 32u, true, false, &pl) == 0 &&
          pl.rate_hz == 705600u,
          "44.1k stays in 44.1k family when only 705.6k present");

    /* Native DSD64 / 128 / 256 / 512 */
    const uint32_t nd_rates[4] = { 88200u, 176400u, 352800u, 705600u };
    const uint32_t nd_mults[4] = { 64u, 128u, 256u, 512u };
    for (int i = 0; i < 4; i++) {
        CHECK(xr_usb_dac_plan_native_dsd_hw_params(&caps, nd_rates[i], 2u, 32u, &pl) == 0 &&
              pl.alsa_fmt == DIJUN_ALSA_FMT_DSD_U32_BE && pl.dop_dsd_rate == nd_mults[i],
              "Native DSD%u planned at %uHz", nd_mults[i], nd_rates[i]);
    }
    CHECK(xr_usb_dac_plan_native_dsd_hw_params(&no705, 176400u, 2u, 32u, &pl) == -ENOTSUP,
          "Native DSD fails closed without DSD_U32_BE");

    /* Exact format-aware DoP marker matrix: S24_3LE (6B), S24_LE (8B), S32_LE (8B) */
    uint8_t buf[32u * 8u];
    const uint32_t dr[3] = { 176400u, 352800u, 705600u };
    const uint32_t dm[3] = { 64u, 128u, 256u };
    const uint32_t fmts[3] = { DIJUN_ALSA_FMT_S24_3LE, DIJUN_ALSA_FMT_S24_LE, DIJUN_ALSA_FMT_S32_LE };
    const uint32_t bws[3]  = { 24u, 24u, 32u };
    const uint32_t bpfs[3] = { 6u,  8u,  8u  };
    const uint8_t  mk[2]   = { 0x05u, 0xFAu };
    for (int r = 0; r < 3; r++) {
        for (int f = 0; f < 3; f++) {
            for (int m = 0; m < 2; m++) {
                fill_dop_fmt(buf, 16u, fmts[f], mk[m]);
                CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * bpfs[f], dr[r], bws[f], 2u, fmts[f]) == dm[r],
                      "DoP DSD%u detected fmt=%u start=0x%02X", dm[r], fmts[f], mk[m]);
            }
        }
    }
    /* Prove legacy 6B mis-stride rejects S24_LE 8B buffer, while _fmt detects it cleanly */
    fill_dop_fmt(buf, 16u, DIJUN_ALSA_FMT_S24_LE, 0x05u);
    CHECK(xr_usb_dac_detect_dop_marker(buf, 16u * 8u, 705600u, 24u, 2u) == 0u,
          "legacy wrapper (6B S24_3LE) does not misread 8B S24_LE buffer");
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 8u, 705600u, 24u, 2u, DIJUN_ALSA_FMT_S24_LE) == 256u,
          "format-aware detector handles 8B S24_LE stride correctly");

    /* Negative DoP marker checks */
    fill_dop_fmt(buf, 16u, DIJUN_ALSA_FMT_S24_3LE, 0x05u);
    buf[5u * 6u + 5u] = 0x05u;
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 6u, 705600u, 24u, 2u, DIJUN_ALSA_FMT_S24_3LE) == 0u,
          "reject R-channel mismatch");
    fill_dop_fmt(buf, 16u, DIJUN_ALSA_FMT_S24_3LE, 0x05u);
    buf[2u] = 0x00u;
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 6u, 176400u, 24u, 2u, DIJUN_ALSA_FMT_S24_3LE) == 0u,
          "reject non-DoP MSB");
    fill_dop_fmt(buf, 7u, DIJUN_ALSA_FMT_S24_3LE, 0x05u);
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 7u * 6u, 176400u, 24u, 2u, DIJUN_ALSA_FMT_S24_3LE) == 0u,
          "reject <8 frames");
    fill_dop_fmt(buf, 16u, DIJUN_ALSA_FMT_S24_3LE, 0x05u);
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 6u, 96000u, 24u, 2u, DIJUN_ALSA_FMT_S24_3LE) == 0u,
          "reject 96kHz rate");
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 6u, 384000u, 24u, 2u, DIJUN_ALSA_FMT_S24_3LE) == 0u,
          "reject 384kHz rate");
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 6u, 176400u, 16u, 2u, DIJUN_ALSA_FMT_S16_LE) == 0u,
          "reject S16_LE");
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 6u, 176400u, 24u, 1u, DIJUN_ALSA_FMT_S24_3LE) == 0u,
          "reject mono");
    CHECK(xr_usb_dac_detect_dop_marker_fmt(buf, 16u * 8u, 705600u, 32u, 2u, DIJUN_ALSA_FMT_DSD_U32_BE) == 0u,
          "reject DSD_U32_BE in DoP marker detector");
}

static void test_end_to_end_bit_perfect_s24le_and_hotplug(const char *root) {
    int fd_before = count_open_fds();
    build_mock_dac_sysroot(root, true, true);
    setenv("DIJUN_USB_DAC_SYSROOT", root, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "init backend");
    struct dijun_audio_profile_cfg prof;
    xr_audio_get_profile(&ctx, &prof);
    prof.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    prof.outdoor_boost_200 = 1u;
    prof.usb_dac_bit_perfect = 1u;
    prof.usb_dac_dop_dsd = 1u;
    CHECK(xr_audio_set_profile(&ctx, &prof) == 0, "enable SpatialDap + outdoor + BP + DoP");

    /* Sweep all 5 Bit-Perfect PCM rates: 44.1k / 48k / 96k / 192k / 384kHz with soft-gain=25% */
    const uint32_t rates[5] = { 44100u, 48000u, 96000u, 192000u, 384000u };
    const uint32_t bits[5]  = { 16u,    24u,    24u,    32u,     32u };
    const uint32_t bpfs[5]  = { 4u,     6u,     6u,     8u,      8u };
    for (int k = 0; k < 5; k++) {
        struct dijun_audio_open_req oreq = {
            .sample_rate = rates[k],
            .channels = 2u,
            .bit_width = bits[k],
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
            .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0,
              "open BP %uHz/%ub", rates[k], bits[k]);
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_SET_VOLUME, oresp.stream_id, 250000u) == 0,
              "set soft volume 25%% (must NOT touch BP bytes)");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0,
              "start BP stream");
        struct dijun_audio_shm_ring *ring = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        CHECK(ring != MAP_FAILED && ring->bytes_per_frame == bpfs[k], "ring bpf=%u", bpfs[k]);

        uint8_t pcm[64u * 8u];
        for (size_t i = 0; i < 64u * bpfs[k]; i++) {
            pcm[i] = (uint8_t)((i * 37u + k * 53u + 19u) & 0xFFu);
        }
        uint32_t exp_crc = calc_crc32(pcm, 64u * bpfs[k]);
        memcpy((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES, pcm, 64u * bpfs[k]);
        __atomic_store_n(&ring->write_frames, 64ull, __ATOMIC_RELEASE);

        struct dijun_audio_xfer_resp xresp;
        CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 64u, &xresp) == 0 && xresp.processed_frames == 64u,
              "commit 64 BP frames");
        CHECK(ctx.streams[0].bit_perfect_crc32 == exp_crc,
              "BP %uHz/%ub byte-exact CRC32 zero soft-gain/SpatialDap pollution", rates[k], bits[k]);

        munmap(ring, oresp.ring_bytes);
        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "close BP stream");
    }

    /* [P0-1] End-to-end S24_LE-only DAC Bit-Perfect wire conversion (left-aligned S32_LE -> right-aligned S24_LE) */
    build_mock_dac_sysroot_fmt(root, true, false, true);
    {
        struct dijun_audio_open_req oreq = {
            .sample_rate = 705600u,
            .channels = 2u,
            .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
            .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "open S24_LE-only 705.6k DoP");
        CHECK(ctx.streams[0].usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_LE &&
              ctx.streams[0].ring_sample_fmt == DIJUN_ALSA_FMT_S32_LE &&
              ctx.streams[0].bytes_per_frame == 8u,
              "S24_LE-only PATH A uses S32_LE ring -> S24_LE wire format (8B/frame)");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "start S24_LE DoP");
        struct dijun_audio_shm_ring *ring = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        uint8_t s32_in[32u * 8u];
        uint8_t s24_exp[32u * 8u];
        fill_dop_fmt(s32_in, 32u, DIJUN_ALSA_FMT_S32_LE, 0x05u);
        xr_usb_dac_pack_s32_to_s24_le(s32_in, s24_exp, 64u);
        uint32_t exp_wire_crc = calc_crc32(s24_exp, sizeof(s24_exp));
        uint32_t raw_crc = calc_crc32(s32_in, sizeof(s32_in));
        CHECK(exp_wire_crc != raw_crc, "packed S24_LE CRC differs from unshifted S32_LE CRC");

        memcpy((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES, s32_in, sizeof(s32_in));
        __atomic_store_n(&ring->write_frames, 32ull, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp xresp;
        CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 32u, &xresp) == 0, "commit S24_LE DoP");
        CHECK(ctx.streams[0].dop_dsd_rate == 256u, "S24_LE-only DoP DSD256 detected via S32_LE ring stride");
        CHECK(ctx.streams[0].bit_perfect_crc32 == exp_wire_crc,
              "S24_LE-only PATH A CRC32 matches right-aligned sign-extended wire bytes");

        munmap(ring, oresp.ring_bytes);
        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "close S24_LE DoP");
    }

    /* Restore flagship DAC caps for P0-2 gates & hotplug tests */
    build_mock_dac_sysroot(root, true, true);

    /* [P0-2] Strict 705.6kHz admission gates */
    {
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        struct dijun_audio_open_req no_dop = {
            .sample_rate = 705600u, .channels = 2u, .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT, /* missing USB_DOP_DSD! */
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        CHECK(xr_audio_open_stream(&ctx, false, &no_dop, &oresp, &sfd, &efd) == -ENOTSUP,
              "705.6kHz rejected without USB_DOP_DSD");

        struct dijun_audio_open_req mono_705 = {
            .sample_rate = 705600u, .channels = 1u, .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        CHECK(xr_audio_open_stream(&ctx, false, &mono_705, &oresp, &sfd, &efd) == -ENOTSUP,
              "705.6kHz rejected when ch != 2");

        struct dijun_audio_open_req b16_705 = {
            .sample_rate = 705600u, .channels = 2u, .bit_width = 16u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        CHECK(xr_audio_open_stream(&ctx, false, &b16_705, &oresp, &sfd, &efd) == -ENOTSUP,
              "705.6kHz rejected when bw < 24");
    }

    /* End-to-end DoP DSD256 (705600Hz / 32-bit) auto-detection & telemetry */
    {
        struct dijun_audio_open_req oreq = {
            .sample_rate = 705600u,
            .channels = 2u,
            .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
            .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "open DoP DSD256 705.6k/32b");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "start DoP256");
        struct dijun_audio_shm_ring *ring = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        uint8_t dop256[32u * 8u];
        fill_dop_fmt(dop256, 32u, DIJUN_ALSA_FMT_S32_LE, 0xFAu);
        uint32_t exp_crc = calc_crc32(dop256, sizeof(dop256));
        memcpy((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES, dop256, sizeof(dop256));
        __atomic_store_n(&ring->write_frames, 32ull, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp xresp;
        CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 32u, &xresp) == 0, "commit DoP256");
        CHECK(ctx.streams[0].dop_dsd_rate == 256u && ctx.streams[0].bit_perfect_crc32 == exp_crc,
              "DoP DSD256 CRC32 exact & rate==256");
        struct dijun_usb_dac_state_resp ds;
        CHECK(xr_audio_get_usb_dac_state(&ctx, &ds) == 0 &&
              ds.dop_dsd_active == 256u && ds.active_rate_hz == 705600u && ds.active_bits == 32u,
              "telemetry reports DoP DSD256 @ 705600/32b");
        munmap(ring, oresp.ring_bytes);
        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "close DoP256");
    }

    /* [P0-2] Pre-DoP unplug of 705.6kHz stream MUST fail-closed (never migrate to card0!) */
    {
        struct dijun_audio_open_req oreq = {
            .sample_rate = 705600u, .channels = 2u, .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "open 705k pre-DoP unplug");
        /* Simulate missing DoP flag/rate right before unplug */
        ctx.streams[0].dop_dsd_rate = 0u;
        ctx.streams[0].stream_flags &= ~(DIJUN_AUDIO_FLAG_USB_DOP_DSD | DIJUN_AUDIO_FLAG_USB_NATIVE_DSD);
        char cards_p[512];
        snprintf(cards_p, sizeof(cards_p), "%s/proc/asound/cards", root);
        write_file(cards_p, " 0 [xring]: xring - xring-o1\n");
        CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "route -> SPEAKER on >384k unplug");
        CHECK(ctx.streams[0].usb_dac_card_idx < 1 && !ctx.streams[0].bit_perfect_active &&
              ctx.streams[0].tinyalsa_pcm == NULL && ctx.streams[0].hw_sample_rate != 48000u,
              ">384kHz stream stayed fail-closed and NEVER migrated to card0 48kHz");
        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "close 705k unplug stream");
        build_mock_dac_sysroot(root, true, true);
    }

    /* Fail-closed when DAC lacks 705.6kHz */
    build_mock_dac_sysroot(root, false, false);
    {
        struct dijun_audio_open_req oreq = {
            .sample_rate = 705600u, .channels = 2u, .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == -ENOTSUP,
              "705.6kHz DoP rejected -ENOTSUP when DAC lacks 705.6kHz");
    }

    /* Hotplug unplug -> fallback SPEAKER -> replug -> migrate back to USB_HEADSET */
    build_mock_dac_sysroot(root, true, true);
    {
        struct dijun_audio_open_req oreq = {
            .sample_rate = 192000u, .channels = 2u, .bit_width = 24u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "open hotplug 192k/24b");
        CHECK(ctx.streams[0].usb_dac_card_idx == 2 && ctx.streams[0].bit_perfect_active, "initially on card2 BP");

        char cards_p[512];
        snprintf(cards_p, sizeof(cards_p), "%s/proc/asound/cards", root);
        write_file(cards_p, " 0 [xring]: xring - xring-o1\n");
        CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "unplug -> SPEAKER");
        CHECK(ctx.streams[0].usb_dac_card_idx < 1 && !ctx.streams[0].bit_perfect_active,
              "stream migrated off USB to SPEAKER");

        build_mock_dac_sysroot(root, true, true);
        CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "replug -> USB_HEADSET");
        CHECK(ctx.streams[0].usb_dac_card_idx == 2 && ctx.streams[0].bit_perfect_active &&
              ctx.streams[0].hw_sample_rate == 192000u,
              "stream migrated back to card2 BP 192kHz");

        write_file(cards_p, " 0 [xring]: xring - xring-o1\n");
        struct dijun_audio_open_req bad705 = {
            .sample_rate = 705600u, .channels = 2u, .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 1024u,
        };
        int bsfd = -1, befd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &bad705, &oresp, &bsfd, &befd) == -ENOTSUP,
              "705.6kHz DoP rejected -ENOTSUP when unplugged");

        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, ctx.streams[0].stream_id) == 0, "close hotplug stream");
    }

    xr_audio_deinit(&ctx);
    unsetenv("DIJUN_USB_DAC_SYSROOT");
    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "fd_delta == 0 (%d -> %d)", fd_before, fd_after);
}

int main(void) {
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *home = getenv("HOME");
    char root_tpl[512];
    if (base_tmp && base_tmp[0]) {
        snprintf(root_tpl, sizeof(root_tpl), "%s/wave_a2_t56_XXXXXX", base_tmp);
    } else if (home && home[0]) {
        snprintf(root_tpl, sizeof(root_tpl), "%s/.cache/paeonia-tmp/wave_a2_t56_XXXXXX", home);
    } else {
        snprintf(root_tpl, sizeof(root_tpl), "/tmp/wave_a2_t56_XXXXXX");
    }
    char *root = mkdtemp(root_tpl);
    CHECK(root != NULL, "mkdtemp sysroot (%s)", root_tpl);
    if (root) {
        test_planner_s24le_pack_and_dop_markers(root);
        test_end_to_end_bit_perfect_s24le_and_hotplug(root);
        char p[640];
        snprintf(p, sizeof(p), "%s/dev/snd/pcmC2D0p", root); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/dev/snd", root); (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/dev", root); (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/proc/asound/card2/stream0", root); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/proc/asound/card2/usbid", root); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/proc/asound/card2", root); (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/proc/asound/cards", root); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/proc/asound", root); (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/proc", root); (void)rmdir(p);
        (void)rmdir(root);
    }
    printf("[WAVE_A2_T56] passed=%d failed=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
