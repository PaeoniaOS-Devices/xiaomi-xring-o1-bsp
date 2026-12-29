/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_acoustics_spatial_dap_dac.c - Comprehensive 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * offline verification suite for Pillar 1 (Full-Power Dual-Speaker Acoustics,
 * 200% Outdoor Vocal Boost, Landscape 180-deg Pre-Crossover L/R Swap, Original/SpatialDap Dual Engine),
 * Pillar 3 (Zero-Pop 15ms Mute-Ramp & External USB DAC Bit-Perfect 44.1..384kHz + DoP DSD64/128),
 * Track D ADSP silent incall-rec (pcmC0D15c) compatibility, and Audio VDI end-to-end IPC.
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#include "dijun_speaker_dsp.h"
#include "xr_spatial_dap_dap.h"
#include "xr_usb_dac.h"
#include "iaudio_manager_vdi.h"

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static uint32_t calc_crc32(const uint8_t *buf, size_t len) {
    uint32_t c = ~0u;
    for (size_t i = 0; i < len; i++) {
        c ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(c & 1u));
            c = (c >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~c;
}

static double calc_rms_ch(const int16_t *buf, size_t frames, uint32_t ch, uint32_t idx) {
    double acc = 0.0;
    for (size_t f = 0; f < frames; f++) {
        double v = (double)buf[f * ch + idx];
        acc += v * v;
    }
    return sqrt(acc / (double)frames);
}

static void mk_dir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_text_file(const char *path, const char *txt) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, txt, strlen(txt));
        close(fd);
    }
}

/* --- Test 1: Full-Power 18dB/409 + CAL_R Gating + Fail-Safe Redline --- */
static void test_full_power_and_calr_gating(const char *tmpdir) {
    char calr_path[256];
    snprintf(calr_path, sizeof(calr_path), "%s/crus_calr.bin", tmpdir);
    int32_t calr_vals[2] = { 8200, 8150 }; /* Top=8200, Bot=8150 valid [6500..14000] */
    int fd = open(calr_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0, "create mock crus_calr.bin");
    if (fd >= 0) {
        (void)write(fd, calr_vals, sizeof(calr_vals));
        close(fd);
    }
    setenv("DIJUN_SMARTPA_CALR_PATH", calr_path, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "xr_audio_init mock");
    /* Unprotected fail-safe check: !smartpa_protected -> Amp Gain <= 10 */
    ctx.smartpa_protected = false;
    xr_audio_compute_speaker_hw_gains(&ctx);
    CHECK(ctx.eff_b_amp_gain == 10u && ctx.eff_t_amp_gain == 10u, "unprotected redline Amp Gain == 10");

    /* Protected + valid CAL_R + full_power=1 -> b000030 T3 18/18 dB & 397/389 (-3.00/-5.00 dB). */
    ctx.smartpa_protected = true;
    xr_audio_compute_speaker_hw_gains(&ctx);
    CHECK(ctx.calr_valid, "CAL_R loaded & verified in [6500..14000]");
    CHECK(ctx.eff_b_amp_gain == 18u && ctx.eff_t_amp_gain == 18u, "full-power Amp Gain == 18/18");
    CHECK(ctx.eff_b_dig_vol == 397u && ctx.eff_t_dig_vol == 389u, "b000030 Digital PCM Vol == 397/389 (-3/-5 dB)");

    /* Protected + invalid CAL_R -> baseline-T4 strict Fail-Safe 10/10 dB & 401/397 (AGENTS.md Rule 8) */
    ctx.calr_b = 0;
    ctx.calr_t = 0;
    xr_audio_compute_speaker_hw_gains(&ctx);
    CHECK(!ctx.calr_valid, "invalid CAL_R detected");
    CHECK(ctx.eff_b_amp_gain == 10u && ctx.eff_t_amp_gain == 10u, "missing CAL_R strict fail-safe gain 10/10");
    CHECK(ctx.eff_b_dig_vol == 401u && ctx.eff_t_dig_vol == 397u, "missing CAL_R strict fail-safe dig vol 401/397");

    /* Restore valid CAL_R but disable full_power -> safe 15/13 */
    ctx.calr_b = 8150;
    ctx.calr_t = 8200;
    struct dijun_audio_profile_cfg p;
    xr_audio_get_profile(&ctx, &p);
    p.speaker_full_power = 0u;
    CHECK(xr_audio_set_profile(&ctx, &p) == 0, "set speaker_full_power=0");
    CHECK(ctx.eff_b_amp_gain == 15u && ctx.eff_t_amp_gain == 13u, "full_power=0 reverts to 15/13");

    xr_audio_deinit(&ctx);
    unsetenv("DIJUN_SMARTPA_CALR_PATH");
}

/* --- Test 2: Single-Layer Volume Identity, Top -1 dBFS Lookahead Safeguard, Bottom Bit-Transparent --- */
static void test_speaker_dsp_fullpower_sweep_and_volume(void) {
    /* 15-step linear volume ramp monotonicity & identity pass-through (zero double -42 dB curve) */
    CHECK(dijun_spk_volume_step_to_q20(0u) == 0u, "vol step 0 == mute");
    CHECK(dijun_spk_volume_step_to_q20(15u) == 1000000u, "vol step 15 == unity");
    for (uint32_t s = 1u; s <= 15u; s++) {
        CHECK(dijun_spk_volume_step_to_q20(s) > dijun_spk_volume_step_to_q20(s - 1u),
              "15-step linear volume strictly monotonic");
    }
    CHECK(dijun_spk_calibrate_volume_q20(0u) == 0u, "calibrate vol 0");
    CHECK(dijun_spk_calibrate_volume_q20(250000u) == 250000u, "calibrate vol identity 0.25");
    CHECK(dijun_spk_calibrate_volume_q20(670000u) == 670000u, "calibrate vol identity 0.67");
    CHECK(dijun_spk_calibrate_volume_q20(1000000u) == 1000000u, "calibrate vol unity");
    CHECK(dijun_spk_calibrate_volume_q20(1500000u) == 1000000u, "calibrate vol clamp >1.0");
    CHECK(fabsf(DIJUN_SPK_BOT_PRETRIM_GAIN - 0.595662f) < 1e-5f &&
          fabsf(DIJUN_SPK_TOP_PRETRIM_GAIN - 0.501187f) < 1e-5f,
          "b000029 restores Pre-DSP1 trim (-4.50 / -6.00 dB)");
    CHECK(DIJUN_SPK_HW_DIG_VOL_BASE_0DB == 409u &&
          DIJUN_SPK_HW_DIG_VOL_BOT_TARGET == 397u &&
          DIJUN_SPK_HW_DIG_VOL_TOP_TARGET == 389u,
          "CS35L43 Digital PCM Volume target constants 409 / 397(-3dB) / 389(-5dB)");

    /* Full-scale 0 dBFS 1 kHz sine: Top capped <= 10362 (-10.00 dBFS), Bottom <= 13819 (-7.50 dBFS) */
    struct dijun_spk_dsp_state st;
    memset(&st, 0, sizeof(st));
    dijun_spk_dsp_reset(&st, 48000u, 2u);
    const size_t N = 2400u;
    int16_t pcm[2400u * 2u];
    for (size_t i = 0; i < N; i++) {
        int16_t v = (int16_t)(32000.0 * sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / 48000.0));
        pcm[i * 2u] = v;
        pcm[i * 2u + 1u] = v;
    }
    dijun_spk_apply_hpf_and_trim_s16(&st, pcm, N, 48000u, 2u);
    dijun_spk_apply_dyn_peq_s16(&st, pcm, N, 48000u, 2u);
    CHECK(st.dyn_eq_depth > 0.55f, "b000030 dyn_peq active at 0 dBFS 1kHz post-cavity-EQ");
    uint32_t peak = 0u;
    (void)dijun_spk_apply_lookahead_limiter_s16(&st, pcm, N, 48000u, 2u, true, &peak);

    uint32_t top_max = 0u, bot_max = 0u;
    uint32_t flat_clips = 0u;
    for (size_t i = 200u; i < N; i++) {
        uint32_t a0 = (uint32_t)abs(pcm[i * 2u]);
        uint32_t a1 = (uint32_t)abs(pcm[i * 2u + 1u]);
        if (a0 > top_max) top_max = a0;
        if (a1 > bot_max) bot_max = a1;
        if (a0 >= 32767u || a1 >= 32767u) flat_clips++;
    }
    CHECK(flat_clips == 0u, "zero flat-top clipped samples on 32000 1kHz");
    CHECK(top_max <= DIJUN_SPK_TOP_SOFT_CEIL_S16 && top_max >= 5500u,
          "Top 1kHz cavity-EQ + lookahead bounded <= 10362 (-10.00 dBFS)");
    CHECK(bot_max <= DIJUN_SPK_SOFT_CEIL_S16 && bot_max >= 9500u,
          "Bottom 1kHz cavity-EQ + lookahead bounded <= 13819 (-7.50 dBFS)");

    /* Log-frequency sweep 20 Hz .. 20 kHz: verify zero flat-top clips & dual pre-DSP1 ceilings */
    dijun_spk_dsp_reset(&st, 48000u, 2u);
    uint32_t sweep_clips = 0u, sweep_top_max = 0u, sweep_bot_max = 0u;
    double phase = 0.0;
    for (int blk = 0; blk < 20; blk++) {
        for (size_t i = 0; i < 480u; i++) {
            double t = (double)(blk * 480 + (int)i) / (20.0 * 480.0);
            double freq = 20.0 * pow(1000.0, t); /* 20 Hz -> 20 kHz */
            phase += 2.0 * 3.14159265358979323846 * freq / 48000.0;
            int16_t v = (int16_t)(32700.0 * sin(phase));
            pcm[i * 2u] = v;
            pcm[i * 2u + 1u] = v;
        }
        dijun_spk_apply_hpf_and_trim_s16(&st, pcm, 480u, 48000u, 2u);
        dijun_spk_apply_dyn_peq_s16(&st, pcm, 480u, 48000u, 2u);
        (void)dijun_spk_apply_lookahead_limiter_s16(&st, pcm, 480u, 48000u, 2u, true, &peak);
        for (size_t i = 0; i < 480u; i++) {
            uint32_t a0 = (uint32_t)abs(pcm[i * 2u]);
            uint32_t a1 = (uint32_t)abs(pcm[i * 2u + 1u]);
            if (a0 > sweep_top_max) sweep_top_max = a0;
            if (a1 > sweep_bot_max) sweep_bot_max = a1;
            if (a0 >= 32767u || a1 >= 32767u) sweep_clips++;
        }
    }
    CHECK(sweep_clips == 0u, "20Hz..20kHz full-scale sweep zero flat-top clips");
    CHECK(sweep_top_max <= DIJUN_SPK_TOP_SOFT_CEIL_S16, "20Hz..20kHz sweep Top <= 10362 (-10.00 dBFS)");
    CHECK(sweep_bot_max <= DIJUN_SPK_SOFT_CEIL_S16 && sweep_bot_max >= 11000u, "20Hz..20kHz sweep Bot <= 13819 (-7.50 dBFS)");
}

/* --- Test 3: Landscape 180-deg Pre-Crossover L/R Swap & 200% Outdoor Vocal Boost --- */
static void test_landscape_swap_and_outdoor_boost(void) {
    struct dijun_spk_dsp_state st;
    memset(&st, 0, sizeof(st));
    dijun_spk_dsp_reset(&st, 48000u, 2u);

    /* Feed 140 Hz signal ONLY on Left (input Ch0) and 1000 Hz ONLY on Right (input Ch1).
     * Under ROTATION_270 (swap=true), pre-crossover swap sends 140 Hz (Left) to physical Bottom Ch1
     * (115 Hz HPF -> passes cleanly!) and 1000 Hz (Right) to physical Top Ch0 (220 Hz HPF + 18860 ceiling). */
    const size_t N = 2048u;
    int16_t pcm[2048u * 2u];
    for (size_t i = 0; i < N; i++) {
        pcm[i * 2u]      = (int16_t)(28000.0 * sin(2.0 * 3.14159265358979323846 * 140.0 * (double)i / 48000.0));
        pcm[i * 2u + 1u] = (int16_t)(28000.0 * sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / 48000.0));
    }
    dijun_spk_apply_lr_swap_s16(&st, pcm, N, 48000u, 2u, true);
    dijun_spk_apply_hpf_and_trim_s16(&st, pcm, N, 48000u, 2u);
    (void)dijun_spk_apply_lookahead_limiter_s16(&st, pcm, N, 48000u, 2u, true, NULL);

    uint32_t top_max = 0u, bot_max = 0u;
    for (size_t i = 512u; i < N; i++) {
        uint32_t a0 = (uint32_t)abs(pcm[i * 2u]);
        uint32_t a1 = (uint32_t)abs(pcm[i * 2u + 1u]);
        if (a0 > top_max) top_max = a0;
        if (a1 > bot_max) bot_max = a1;
    }
    /* Physical Top Ch0 respects 10362 (-10.00 dBFS) ceiling; physical Bottom Ch1 routes
     * Left 140Hz (-4.50 dB pre-trim) safely under 13819 (-7.50 dBFS). */
    CHECK(top_max <= DIJUN_SPK_TOP_SOFT_CEIL_S16, "swapped ROTATION_270 keeps physical Top Ch0 <= 10362");
    CHECK(bot_max >= 9500u && bot_max <= DIJUN_SPK_SOFT_CEIL_S16,
          "swapped ROTATION_270 routes Left 140Hz at -4.5dB trim to Bottom Ch1");

    /* 200% Outdoor Vocal Boost: mid-level 1.5 kHz speech lifts significantly while respecting limiter ceiling */
    int16_t norm_pcm[1024u * 2u], boost_pcm[1024u * 2u];
    for (size_t i = 0; i < 1024u; i++) {
        int16_t v = (int16_t)(6000.0 * sin(2.0 * 3.14159265358979323846 * 1500.0 * (double)i / 48000.0));
        norm_pcm[i * 2u] = boost_pcm[i * 2u] = v;
        norm_pcm[i * 2u + 1u] = boost_pcm[i * 2u + 1u] = v;
    }
    struct dijun_spk_dsp_state st_n, st_b;
    memset(&st_n, 0, sizeof(st_n));
    memset(&st_b, 0, sizeof(st_b));
    dijun_spk_dsp_reset(&st_n, 48000u, 2u);
    dijun_spk_dsp_reset(&st_b, 48000u, 2u);

    dijun_spk_apply_hpf_and_trim_s16(&st_n, norm_pcm, 1024u, 48000u, 2u);
    (void)dijun_spk_apply_lookahead_limiter_s16(&st_n, norm_pcm, 1024u, 48000u, 2u, true, NULL);

    dijun_spk_apply_outdoor_vocal_boost_s16(&st_b, boost_pcm, 1024u, 48000u, 2u);
    dijun_spk_apply_hpf_and_trim_s16(&st_b, boost_pcm, 1024u, 48000u, 2u);
    uint32_t b_peak = 0u;
    (void)dijun_spk_apply_lookahead_limiter_s16(&st_b, boost_pcm, 1024u, 48000u, 2u, true, &b_peak);

    double rms_n = calc_rms_ch(norm_pcm + 256u * 2u, 768u, 2u, 1u);
    double rms_b = calc_rms_ch(boost_pcm + 256u * 2u, 768u, 2u, 1u);
    CHECK(rms_b > rms_n * 1.75, "200% outdoor vocal boost lifts 1.5kHz energy by >= +4.8 dB");
    CHECK(b_peak <= DIJUN_SPK_SOFT_CEIL_S16, "200% outdoor boost bounded safely by limiter ceiling");
}

/* --- Test 4: Original Pure Hi-Fi vs HyperOS SpatialDap Spatial (Real dlopen mock_swdap.so + Fallback) --- */
static void test_spatial_dap_dual_engine(void) {
    int16_t orig[512u * 2u], buf[512u * 2u];
    for (size_t i = 0; i < 512u; i++) {
        orig[i * 2u]      = (int16_t)(12000.0 * sin(2.0 * 3.14159265358979323846 * 440.0 * (double)i / 48000.0));
        orig[i * 2u + 1u] = (int16_t)(8000.0 * cos(2.0 * 3.14159265358979323846 * 440.0 * (double)i / 48000.0));
    }

    /* 4a. Real dlopen against mock_swdap.so */
    struct xr_spatial_dap_ctx dctx;
    CHECK(xr_spatial_dap_init(&dctx, false) == 0, "xr_spatial_dap_init with DIJUN_SPATIAL_DAP_LIB_PATH");
    CHECK(xr_spatial_dap_get_engine_state(&dctx) == XR_SPATIAL_DAP_ENGINE_BYPASS, "default sound_mode=original bypass");

    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&dctx, buf, 512u, 48000u, 2u, false);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "original mode is 100% bit-transparent");

    CHECK(xr_spatial_dap_set_mode(&dctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "switch to SpatialDap mode");
    CHECK(xr_spatial_dap_get_engine_state(&dctx) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL, "libswdapaidl mock loaded & active");
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&dctx, buf, 512u, 48000u, 2u, false);
    CHECK(memcmp(buf, orig, sizeof(orig)) != 0, "SpatialDap libswdapaidl processes audio");

    /* Route bypass (e.g. USB DAC Bit-Perfect or DP-1) must stay bit-transparent even when SpatialDap is ON */
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&dctx, buf, 512u, 48000u, 2u, true);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "bypass_route keeps Bit-Perfect/DP-1 untouched in SpatialDap mode");
    xr_spatial_dap_deinit(&dctx);

    /* 4b. Safe zero-pop bit-exact pass-through fallback when library absent (R4P10-W2: no 3-band biquad fake) */
    struct xr_spatial_dap_ctx fb;
    CHECK(xr_spatial_dap_init(&fb, true) == 0, "xr_spatial_dap_init passthrough fallback");
    CHECK(xr_spatial_dap_set_mode(&fb, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "enable SpatialDap passthrough fallback");
    CHECK(xr_spatial_dap_get_engine_state(&fb) == XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK,
          "passthrough fallback active when lib absent");
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&fb, buf, 512u, 48000u, 2u, false);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "passthrough fallback stays zero-pop bit-exact");
    xr_spatial_dap_deinit(&fb);
}

/* --- Test 5: 15ms Zero-Pop Anti-Pop Mute Ramp Across 20 Cycles --- */
static void test_zero_pop_mute_ramp(void) {
    struct dijun_mute_ramp_state mr;
    dijun_mute_ramp_init(&mr);
    int16_t pcm[720u * 2u]; /* 15 ms @ 48 kHz = 720 frames */
    for (int cyc = 0; cyc < 20; cyc++) {
        for (size_t i = 0; i < 720u * 2u; i++) pcm[i] = 20000;
        dijun_mute_ramp_trigger(&mr, true, 15u, 48000u);
        dijun_mute_ramp_apply_s16(&mr, pcm, 720u, 2u);
        CHECK(abs(pcm[0]) >= 19500 && abs(pcm[719u * 2u]) == 0, "15ms mute-down ramps smoothly to zero");

        /* Check max step discontinuity <= 40 S16 (< -58 dBFS, zero pop!) */
        int max_step = 0;
        for (size_t f = 1; f < 720u; f++) {
            int d = abs(pcm[f * 2u] - pcm[(f - 1u) * 2u]);
            if (d > max_step) max_step = d;
        }
        CHECK(max_step <= 40, "zero-pop mute-down slope smooth");

        for (size_t i = 0; i < 720u * 2u; i++) pcm[i] = 20000;
        dijun_mute_ramp_trigger(&mr, false, 15u, 48000u);
        dijun_mute_ramp_apply_s16(&mr, pcm, 720u, 2u);
        CHECK(abs(pcm[0]) <= 40 && abs(pcm[719u * 2u]) >= 19900, "15ms unmute fade-in ramps smoothly to full");
    }
    CHECK(mr.total_ramps == 40u, "20 plug/unplug cycles = 40 ramps");
}

/* --- Test 6: External USB DAC Bit-Perfect (44.1..384kHz, 16/24/32b, DoP DSD64/128, Byte-Exact CRC) --- */
static void test_usb_dac_bit_perfect_and_dop(const char *tmpdir) {
    char root[256], dir[320], fpath[384];
    snprintf(root, sizeof(root), "%s/usb_dac_root", tmpdir);
    snprintf(dir, sizeof(dir), "%s/proc/asound/card2", root);
    mk_dir_p(dir);
    snprintf(dir, sizeof(dir), "%s/dev/snd", root);
    mk_dir_p(dir);

    snprintf(fpath, sizeof(fpath), "%s/proc/asound/cards", root);
    write_text_file(fpath,
                    " 0 [xringaudio     ]: xring-audio - xring-audio\n"
                    " 1 [xringdp        ]: xring-dp - DisplayPort Audio\n"
                    " 2 [CS43131        ]: USB-Audio - HiFi CS43131 DAC\n");
    snprintf(fpath, sizeof(fpath), "%s/proc/asound/card2/usbid", root);
    write_text_file(fpath, "2972:0047\n");
    snprintf(fpath, sizeof(fpath), "%s/proc/asound/card2/stream0", root);
    write_text_file(fpath,
                    "HiFi CS43131 DAC at usb-0000:01:00.0-1, high speed : USB Audio\n"
                    "\n"
                    "Playback:\n"
                    "  Status: Stop\n"
                    "  Interface 1\n"
                    "    Altset 1\n"
                    "    Format: S16_LE\n"
                    "    Channels: 2\n"
                    "    Rates: 44100, 48000, 88200, 96000, 176400, 192000\n"
                    "  Interface 1\n"
                    "    Altset 2\n"
                    "    Format: S24_3LE\n"
                    "    Channels: 2\n"
                    "    Rates: 44100, 48000, 88200, 96000, 176400, 192000\n"
                    "  Interface 1\n"
                    "    Altset 3\n"
                    "    Format: S32_LE\n"
                    "    Channels: 2\n"
                    "    Rates: 44100 - 384000 (continuous)\n"
                    "  Interface 1\n"
                    "    Altset 4\n"
                    "    Format: SPECIAL DSD_U32_BE\n"
                    "    Channels: 2\n"
                    "    Rates: 44100, 88200, 176400, 352800\n");
    snprintf(fpath, sizeof(fpath), "%s/dev/snd/pcmC2D0p", root);
    write_text_file(fpath, "");

    setenv("DIJUN_USB_DAC_SYSROOT", root, 1);

    struct xr_usb_dac_caps caps;
    CHECK(xr_usb_dac_probe_caps(root, &caps) == 0, "probe USB DAC caps");
    CHECK(caps.connected && caps.card_idx == 2, "detected USB DAC card2 (ignored DP card1)");
    CHECK(caps.max_rate_hz == 384000u, "parsed 384kHz max rate");
    CHECK((caps.supported_fmt_mask & DIJUN_DAC_FMT_S24_3LE) != 0u, "parsed S24_3LE");
    CHECK((caps.supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) != 0u, "parsed S32_LE");
    CHECK((caps.supported_fmt_mask & DIJUN_DAC_FMT_DSD_U32_BE) != 0u, "parsed DSD_U32_BE");

    /* Verify Bit-Perfect planner across all standard Hi-Res rates: 44.1 / 96 / 192 / 384 kHz */
    const uint32_t rates[4] = { 44100u, 96000u, 192000u, 384000u };
    const uint32_t bits[4]  = { 16u,    24u,    24u,     32u };
    for (int k = 0; k < 4; k++) {
        struct xr_usb_dac_hw_plan plan;
        CHECK(xr_usb_dac_plan_hw_params(&caps, rates[k], 2u, bits[k], true, true, &plan) == 0,
              "plan Bit-Perfect rate");
        CHECK(plan.bit_perfect && plan.rate_hz == rates[k], "native rate preserved without 48kHz resample");
        CHECK(plan.bit_width == bits[k], "native bit depth preserved");
    }

    /* End-to-end zero-copy Bit-Perfect byte-exact CRC + DoP DSD64 detection through xr_audio_backend */
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "init backend with USB DAC sysroot");
    /* Enable SpatialDap to prove Bit-Perfect completely bypasses SpatialDap & speaker DSP! */
    struct dijun_audio_profile_cfg p;
    xr_audio_get_profile(&ctx, &p);
    p.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    p.outdoor_boost_200 = 1u;
    CHECK(xr_audio_set_profile(&ctx, &p) == 0, "enable SpatialDap + outdoor boost during USB DAC test");

    struct dijun_audio_open_req oreq = {
        .sample_rate = 176400u,
        .channels = 2u,
        .bit_width = 24u,
        .stream_flags = DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        .ring_frames = 1024u,
    };
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0, "open 176.4kHz/24b USB DAC");
    CHECK((oresp.stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u, "Bit-Perfect flag granted");
    CHECK(oresp.pcm_device_id == (XR_AUDIO_PCM_DEV_USB_DAC_BASE + 2u), "routed directly to USB DAC card2");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0) == 0, "start USB DAC stream");

    struct dijun_audio_shm_ring *ring = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    CHECK(ring != MAP_FAILED, "mmap USB DAC ring");
    CHECK(ring->bytes_per_frame == 6u, "24-bit S24_3LE stereo = 6 bytes/frame");

    /* Construct 64 frames of valid DoP DSD64 (alternating 0x05 / 0xFA marker in MSB byte[2] of each 3-byte S24_3LE sample) */
    uint8_t dop_buf[64u * 6u];
    for (uint32_t f = 0; f < 64u; f++) {
        uint8_t mk = (f & 1u) ? 0xFAu : 0x05u;
        dop_buf[f * 6u + 0u] = (uint8_t)(f * 3u + 1u);
        dop_buf[f * 6u + 1u] = (uint8_t)(f * 5u + 2u);
        dop_buf[f * 6u + 2u] = mk;
        dop_buf[f * 6u + 3u] = (uint8_t)(f * 7u + 3u);
        dop_buf[f * 6u + 4u] = (uint8_t)(f * 11u + 4u);
        dop_buf[f * 6u + 5u] = mk;
    }
    uint32_t exp_crc = calc_crc32(dop_buf, sizeof(dop_buf));
    memcpy((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES, dop_buf, sizeof(dop_buf));
    __atomic_store_n(&ring->write_frames, 64ull, __ATOMIC_RELEASE);

    struct dijun_audio_xfer_resp xresp;
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 64u, &xresp) == 0, "commit 64 DoP frames");
    CHECK(xresp.processed_frames == 64u, "processed 64 frames");
    CHECK(ctx.streams[0].bit_perfect_crc32 == exp_crc, "USB DAC Bit-Perfect byte-exact CRC32 == 100% match");
    CHECK(ctx.streams[0].dop_dsd_rate == 64u, "DoP DSD64 marker auto-detected");

    struct dijun_usb_dac_state_resp dstate;
    CHECK(xr_audio_get_usb_dac_state(&ctx, &dstate) == 0, "query USB DAC telemetry");
    CHECK(dstate.connected == 1u && dstate.bit_perfect_active == 1u &&
          dstate.active_rate_hz == 176400u && dstate.active_bits == 24u && dstate.dop_dsd_active == 64u,
          "USB DAC telemetry matches active 176.4kHz/24b/DSD64 stream");

    munmap(ring, oresp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "close USB DAC stream");
    xr_audio_deinit(&ctx);
    unsetenv("DIJUN_USB_DAC_SYSROOT");
}

/* --- Test 7: Full Sidecar Bridge + Audio VDI E2E + Track D Incall-Rec + 8-Thread TSan Stress --- */
struct srv_thread_ctx {
    struct dijun_bridge_server *srv;
    volatile int stop;
};

static void *srv_loop(void *arg) {
    struct srv_thread_ctx *tc = (struct srv_thread_ctx *)arg;
    while (!__atomic_load_n(&tc->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(tc->srv, 10);
    }
    return NULL;
}

struct tsan_worker_arg {
    struct xr_spatial_dap_ctx *spatial_dap;
    int tid;
};

static void *tsan_spatial_dap_worker(void *arg) {
    struct tsan_worker_arg *wa = (struct tsan_worker_arg *)arg;
    int16_t pcm[128u * 2u];
    for (int iter = 0; iter < 50; iter++) {
        for (size_t i = 0; i < 128u * 2u; i++) pcm[i] = (int16_t)((iter * 31 + wa->tid * 17 + (int)i) & 0x3FFF);
        if ((iter % 10) == 0) {
            (void)xr_spatial_dap_set_mode(wa->spatial_dap, (iter % 20 == 0) ? DIJUN_SOUND_MODE_SPATIAL_DAP : DIJUN_SOUND_MODE_ORIGINAL);
        }
        xr_spatial_dap_process_s16(wa->spatial_dap, pcm, 128u, 48000u, 2u, false);
    }
    return NULL;
}

static void test_bridge_vdi_incall_and_tsan(const char *tmpdir) {
    char sock_dir[256], sock_path[320], diag_vdi[320], diag_br[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock_e2e", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi.log", tmpdir);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge.log", tmpdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = sock_dir,
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "bridge init");
    srv.audio.smartpa_protected = true;
    srv.audio.calr_b = 8100;
    srv.audio.calr_t = 8200;
    xr_audio_compute_speaker_hw_gains(&srv.audio);

    struct srv_thread_ctx tc = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_loop, &tc) == 0, "start bridge thread");

    /* Audio VDI E2E: render + 15-step vol + extra params (SpatialDap/Outdoor/Rotation) + Track D incall-rec */
    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc = {0};
    uint32_t dlen = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dlen) == 0 && dlen == 1u, "GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter");

    /* Verify GetPortCapability exposes 16/24/32-bit/float & <=48kHz on primary (no 96kHz lie per BUG-AUD-1D) */
    struct AudioPortCapabilityVdi pcap;
    CHECK(adp->GetPortCapability(adp, &desc.ports[0], &pcap) == 0, "GetPortCapability out");
    CHECK(pcap.formatsLen == 4u && pcap.formats[1] == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT &&
          pcap.formats[3] == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT &&
          (pcap.sampleRateMasks & AUDIO_VDI_SAMPLE_RATE_MASK_48000) != 0u &&
          (pcap.sampleRateMasks & AUDIO_VDI_SAMPLE_RATE_MASK_96000) == 0u,
          "GetPortCapability exposes 16/24/32/float & honest 48kHz primary mask");
    free(pcap.formats);
    free(pcap.subPorts[0].desc);
    free(pcap.subPorts);
    free(pcap.supportSampleFormats);

    /* Forward Post-W48 profile params via SetExtraParams */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "",
                              "dijun_sound_mode=spatial_dap;dijun_outdoor_200=1;dijun_rotation_deg=270;") == 0,
          "VDI SetExtraParams updates audio profile");

    /* Render 480 frames stereo S16 on Speaker */
    struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
    struct AudioSampleAttributesVdi rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.type = AUDIO_VDI_IN_MEDIA;
    rattr.interleaved = true;
    rattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    rattr.sampleRate = 48000u;
    rattr.channelCount = 2u;
    struct IAudioRenderVdi *ren = NULL;
    CHECK(adp->CreateRender(adp, &rdev, &rattr, &ren) == 0 && ren != NULL, "CreateRender speaker");
    CHECK(ren->Start(ren) == 0, "Render Start");
    CHECK(ren->SetVolume(ren, 0.8f) == 0, "Render SetVolume 0.8 calibrated");
    int16_t spk_pcm[480u * 2u];
    for (size_t i = 0; i < 480u * 2u; i++) spk_pcm[i] = (int16_t)(16000.0 * sin((double)i * 0.1));
    uint64_t rbytes = 0;
    CHECK(ren->RenderFrame(ren, (const int8_t *)spk_pcm, sizeof(spk_pcm), &rbytes) == 0 &&
          rbytes == sizeof(spk_pcm), "RenderFrame 480 stereo frames ok");
    CHECK(ren->Stop(ren) == 0, "Render Stop");
    CHECK(adp->DestroyRender(adp, ren) == 0, "DestroyRender");

    /* Track D regression: ADSP bidirectional silent incall-rec (SOURCE_TYPE_VOICE_CALL=4 -> pcmC0D15c) */
    struct AudioDeviceDescriptorVdi cdev = { .portId = 1, .pins = PIN_VDI_IN_MIC, .desc = "" };
    struct AudioSampleAttributesVdi cattr;
    memset(&cattr, 0, sizeof(cattr));
    cattr.type = AUDIO_VDI_IN_CALL;
    cattr.interleaved = true;
    cattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    cattr.sampleRate = 16000u;
    cattr.channelCount = 2u;
    cattr.sourceType = 4; /* OHOS SOURCE_TYPE_VOICE_CALL */
    struct IAudioCaptureVdi *cap = NULL;
    CHECK(adp->CreateCapture(adp, &cdev, &cattr, &cap) == 0 && cap != NULL, "CreateCapture incall-rec");
    CHECK(cap->Start(cap) == 0, "Capture Start incall-rec");
    int16_t cap_pcm[320u * 2u];
    uint32_t flen = sizeof(cap_pcm);
    uint64_t cbytes = 0;
    CHECK(cap->CaptureFrame(cap, (int8_t *)cap_pcm, &flen, &cbytes) == 0 && cbytes == sizeof(cap_pcm),
          "CaptureFrame bidirectional incall-rec");
    CHECK(cap->Stop(cap) == 0, "Capture Stop incall-rec");
    CHECK(adp->DestroyCapture(adp, cap) == 0, "DestroyCapture incall-rec");

    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter");
    free(desc.adapterName);
    free(desc.ports[0].portName);
    free(desc.ports[1].portName);
    free(desc.ports);

    /* 8-thread TSan concurrency stress on SpatialDap dual engine */
    pthread_t workers[8];
    struct tsan_worker_arg wargs[8];
    for (int i = 0; i < 8; i++) {
        wargs[i].spatial_dap = &srv.audio.spatial_dap;
        wargs[i].tid = i;
        CHECK(pthread_create(&workers[i], NULL, tsan_spatial_dap_worker, &wargs[i]) == 0, "spawn TSan worker");
    }
    for (int i = 0; i < 8; i++) pthread_join(workers[i], NULL);

    __atomic_store_n(&tc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    CHECK(srv.audio.stat_incall_rec_frames == 320ull, "Track D incall-rec recorded 320 frames on pcmC0D15c");
    dijun_bridge_shutdown(&srv);
}

int main(void) {
    int fd0 = count_open_fds();
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmp_tmpl[256];
    snprintf(tmp_tmpl, sizeof(tmp_tmpl), "%s/postw48_acoustics_XXXXXX", base_tmp);
    char *tmpdir = mkdtemp(tmp_tmpl);
    CHECK(tmpdir != NULL, "mkdtemp");
    if (!tmpdir) return 1;

    test_full_power_and_calr_gating(tmpdir);
    test_speaker_dsp_fullpower_sweep_and_volume();
    test_landscape_swap_and_outdoor_boost();
    test_spatial_dap_dual_engine();
    test_zero_pop_mute_ramp();
    test_usb_dac_bit_perfect_and_dop(tmpdir);
    test_bridge_vdi_incall_and_tsan(tmpdir);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK(fd_delta == 0, "zero fd leak");
    printf("SUMMARY_ACOUSTICS_SPATIAL_DAP_DAC pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
