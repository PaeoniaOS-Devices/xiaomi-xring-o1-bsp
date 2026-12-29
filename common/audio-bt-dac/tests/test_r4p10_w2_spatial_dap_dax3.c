/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w2_spatial_dap_dax3.c - Comprehensive R4P10-W2 host unit tests for:
 *   1. Exact OS4 libswdapaidl.so dap_cpdp_* ABI (64B init_info / 32B dlb_buffer / 40B metadata return)
 *   2. Real Xiaomi OS4.0.5.0 dax-default.xml parsing (4 profiles x 3 endpoints + hw tuning)
 *      plus missing / truncated / malformed / symlink / oversized XML fail-safe fallback
 *   3. 256-frame fast path & arbitrary ALSA frame sizes (480 / 960 / 192 / 333) carry-FIFO path,
 *      sample-rate switching (48000 -> 44100 -> 32000 -> 48000), and zero-pop pass-through fallback
 *   4. Strict preservation of #531 Type-C 15ms mute ramp, USB DAC Bit-Perfect bypass,
 *      VOICE_CALL bypass, and zero forced 200% speaker volume boost
 *   5. .130 Histen/HVS mutual exclusion in dijun_audio_vdi.c + audio_effect_config.xml validation
 *   6. 8-thread TSan concurrency stress + strict fd_delta == 0 check
 */
#define _GNU_SOURCE
#include "iaudio_manager_vdi.h"
#include "dijun_r4p10_contracts.h"
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include "xr_audio_backend.h"
#include "xr_spatial_dap_dap.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static void fill_stereo_tone(int16_t *pcm, size_t frames, uint32_t sr)
{
    for (size_t i = 0u; i < frames; i++) {
        double t = (double)i / (double)sr;
        double sl = 0.28 * sin(2.0 * 3.14159265358979323846 * 440.0 * t) +
                    0.16 * sin(2.0 * 3.14159265358979323846 * 2600.0 * t);
        double sr_s = 0.22 * cos(2.0 * 3.14159265358979323846 * 440.0 * t) +
                      0.12 * sin(2.0 * 3.14159265358979323846 * 1800.0 * t);
        pcm[i * 2u]      = (int16_t)(sl * 32767.0);
        pcm[i * 2u + 1u] = (int16_t)(sr_s * 32767.0);
    }
}

static double rms_s16(const int16_t *pcm, size_t n)
{
    double acc = 0.0;
    for (size_t i = 0u; i < n; i++) {
        double v = (double)pcm[i];
        acc += v * v;
    }
    return n ? sqrt(acc / (double)n) : 0.0;
}

static double rms_diff_s16(const int16_t *a, const int16_t *b, size_t n)
{
    double acc = 0.0;
    for (size_t i = 0u; i < n; i++) {
        double d = (double)a[i] - (double)b[i];
        acc += d * d;
    }
    return n ? sqrt(acc / (double)n) : 0.0;
}

/* --- Test 1: ABI sizes & Real dlopen of mock_swdap.so exact dap_cpdp_* flow --- */
static void test_cpdp_abi_and_processing(void)
{
    CHECK(sizeof(struct xr_dap_cpdp_init_info) == 0x40u, "xr_dap_cpdp_init_info == 64 B");
    CHECK(sizeof(struct xr_dlb_buffer) == 0x20u, "xr_dlb_buffer == 32 B");
    CHECK(sizeof(struct xr_dap_cpdp_metadata) == 0x28u, "xr_dap_cpdp_metadata == 40 B");

    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "xr_spatial_dap_init(mock_mode=false)");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_BYPASS, "starts in original bypass");

    int16_t orig[512u * 2u], buf[512u * 2u];
    fill_stereo_tone(orig, 512u, 48000u);
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 512u, 48000u, 2u, false);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "original mode bit-exact pass-through");

    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "switch to SpatialDap DAX3 mode");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL, "libswdapaidl CPDP active");
    CHECK(ctx.dap_state != NULL && ctx.dap_raw_mem != NULL && ctx.dap_state != ctx.dap_raw_mem,
          "aligned dap_state handle tracked independently from dap_raw_mem");

    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 512u, 48000u, 2u, false);
    double diff_dyn = rms_diff_s16(orig, buf, 512u * 2u);
    CHECK(diff_dyn > 500.0 && rms_s16(buf, 512u * 2u) > 1000.0,
          "DAX3 CPDP Dynamic profile produces measurable PCM transformation");

    /* Switch profile to Voice & Headphone endpoint and confirm output changes deterministically */
    CHECK(xr_spatial_dap_set_profile(&ctx, XR_SPATIAL_DAP_PROFILE_VOICE) == 0, "switch profile to Voice");
    CHECK(xr_spatial_dap_set_endpoint(&ctx, XR_SPATIAL_DAP_ENDPOINT_HEADPHONE) == 0, "switch endpoint to Headphone");
    int16_t buf_voice[512u * 2u];
    memcpy(buf_voice, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf_voice, 512u, 48000u, 2u, false);
    CHECK(memcmp(buf, buf_voice, sizeof(buf)) != 0, "profile/endpoint tuning updates live CPDP output");

    /* Sample rate switch: 48000 -> 44100 -> 32000 -> 48000 */
    const uint32_t rates[3] = { 44100u, 32000u, 48000u };
    for (int i = 0; i < 3; i++) {
        fill_stereo_tone(orig, 512u, rates[i]);
        memcpy(buf, orig, sizeof(orig));
        xr_spatial_dap_process_s16(&ctx, buf, 512u, rates[i], 2u, false);
        struct xr_spatial_dap_stats st;
        xr_spatial_dap_get_stats(&ctx, &st);
        CHECK(st.active_sample_rate == rates[i] && st.engine_kind == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL,
              "live sample-rate re-init succeeds cleanly");
        CHECK(rms_diff_s16(orig, buf, 512u * 2u) > 200.0, "re-inited rate processes PCM");
    }

    /* Route bypass (USB Bit-Perfect / VOICE_CALL / DP-1) MUST stay 100% bit-exact */
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 512u, 48000u, 2u, true);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "bypass_route is 100% bit-exact in SpatialDap mode");

    /* Hi-res 96kHz unsupported by CPDP -> graceful transparent pass-through without faulting engine */
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 512u, 96000u, 2u, false);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "96kHz transparent pass-through without crash");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL,
          "96kHz pass-through keeps CPDP engine healthy for 48kHz streams");

    xr_spatial_dap_deinit(&ctx);
}

/* --- Test 2: Arbitrary ALSA period sizes (480 / 960 / 192 / 333) carry-FIFO path --- */
static void test_arbitrary_frame_sizes_fifo(void)
{
    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "fifo test init");
    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "fifo test enable spatial_dap");

    const size_t sizes[5] = { 960u, 480u, 192u, 333u, 960u };
    int16_t orig[960u * 2u], buf[960u * 2u];
    uint64_t prev_cpdp = 0u;
    for (int k = 0; k < 5; k++) {
        size_t n = sizes[k];
        fill_stereo_tone(orig, n, 48000u);
        memcpy(buf, orig, n * 2u * sizeof(int16_t));
        xr_spatial_dap_process_s16(&ctx, buf, n, 48000u, 2u, false);
        CHECK(rms_s16(buf, n * 2u) > 500.0, "arbitrary period output remains continuous non-silent");
    }
    struct xr_spatial_dap_stats st;
    xr_spatial_dap_get_stats(&ctx, &st);
    CHECK(st.frames_processed_cpdp > prev_cpdp && st.cpdp_calls >= 10u && st.cpdp_errors == 0u,
          "carry-FIFO processed all 256-frame blocks across arbitrary ALSA periods with 0 errors");

    xr_spatial_dap_reset_filters(&ctx, 48000u);
    CHECK(ctx.fifo_in_frames == 0u && ctx.fifo_out_frames == 0u, "reset_filters clears carry FIFOs");
    xr_spatial_dap_deinit(&ctx);
}

/* --- Test 2b: W2 P1-10 Strict Sample Conservation & Atomic Multi-Block Rollback --- */
static void verify_conservation_sequence(const size_t *periods, size_t n_periods, const char *label)
{
    setenv("DIJUN_MOCK_SWDAP_IDENTITY", "1", 1);
    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "conservation init");
    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "conservation spatial_dap on");

    size_t total_frames = 0u;
    for (size_t p = 0u; p < n_periods; p++) total_frames += periods[p];
    int16_t *in_seq = (int16_t *)calloc(total_frames * 2u, sizeof(int16_t));
    int16_t *out_seq = (int16_t *)calloc(total_frames * 2u, sizeof(int16_t));
    CHECK(in_seq != NULL && out_seq != NULL, "alloc conservation buffers");

    for (size_t t = 0u; t < total_frames; t++) {
        in_seq[t * 2u + 0u] = (int16_t)(1 + (int)(t % 30000u));
        in_seq[t * 2u + 1u] = (int16_t)(-1 - (int)(t % 30000u));
    }

    size_t off = 0u;
    for (size_t p = 0u; p < n_periods; p++) {
        size_t n = periods[p];
        memcpy(out_seq + off * 2u, in_seq + off * 2u, n * 2u * sizeof(int16_t));
        xr_spatial_dap_process_s16(&ctx, out_seq + off * 2u, n, 48000u, 2u, false);
        off += n;
    }

    size_t mismatches = 0u;
    for (size_t t = 0u; t < total_frames; t++) {
        int16_t exp_l = (t < 256u) ? 0 : in_seq[(t - 256u) * 2u + 0u];
        int16_t exp_r = (t < 256u) ? 0 : in_seq[(t - 256u) * 2u + 1u];
        if (out_seq[t * 2u + 0u] != exp_l || out_seq[t * 2u + 1u] != exp_r) {
            mismatches++;
        }
    }
    CHECK(mismatches == 0u, label);

    free(in_seq);
    free(out_seq);
    xr_spatial_dap_deinit(&ctx);
    unsetenv("DIJUN_MOCK_SWDAP_IDENTITY");
}

static void test_w2_p1_10_sample_conservation_and_atomic_rollback(void)
{
    const size_t p480[12] = { 480u, 480u, 480u, 480u, 480u, 480u, 480u, 480u, 480u, 480u, 480u, 480u };
    const size_t p960[6]  = { 960u, 960u, 960u, 960u, 960u, 960u };
    const size_t pmix[9]  = { 480u, 960u, 192u, 333u, 512u, 480u, 777u, 256u, 480u };
    verify_conservation_sequence(p480, 12u, "W2 P1-10: 480f x 12 exact sample conservation (0 repeated/dropped)");
    verify_conservation_sequence(p960, 6u,  "W2 P1-10: 960f x 6 exact sample conservation (0 repeated/dropped)");
    verify_conservation_sequence(pmix, 9u,  "W2 P1-10: mixed periods exact sample conservation (0 repeated/dropped)");

    /* Mid-packet failure on block #2 of a 960f multi-block call MUST atomically roll back entire packet */
    setenv("DIJUN_MOCK_SWDAP_FAIL_PREPARE_AFTER", "1", 1);
    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "atomic rollback init");
    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "atomic rollback spatial_dap on");
    int16_t orig[960u * 2u], buf[960u * 2u];
    fill_stereo_tone(orig, 960u, 48000u);
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 960u, 48000u, 2u, false);
    unsetenv("DIJUN_MOCK_SWDAP_FAIL_PREPARE_AFTER");

    CHECK(memcmp(buf, orig, sizeof(orig)) == 0,
          "W2 P1-10: mid-packet multi-block failure rolls back full 960f buffer without half-packet corruption");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK,
          "W2 P1-10: mid-packet failure cleanly enters PASSTHROUGH_FALLBACK");
    xr_spatial_dap_deinit(&ctx);
}

/* --- Test 3: OS4 dax-default.xml parsing + corrupted/missing/symlink fail-safe --- */
static void test_xml_loading_and_failsafes(const char *tmpdir, const char *os4_xml_path)
{
    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "xml test init");

    if (os4_xml_path && os4_xml_path[0] != '\0') {
        CHECK(xr_spatial_dap_load_xml_config(&ctx, os4_xml_path) == 0,
              "load real OS4.0.5.0 odm/etc/spatial_dap/dax-default.xml (62,733 B)");
        struct xr_spatial_dap_stats st;
        xr_spatial_dap_get_stats(&ctx, &st);
        CHECK(st.xml_loaded && st.xml_parsed_profiles == 4u && st.xml_parsed_tunings == 3u,
              "parsed all 4 profiles (Dynamic/Movie/Music/Voice) and 3 endpoint tunings");
        CHECK(ctx.xml_cfg.format_major == 3u && ctx.xml_cfg.format_minor == 9u,
              "parsed format_version 3.9.0");
        CHECK(ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].volmax_boost == 80 &&
              ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].de_enable == 1 &&
              ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].de_amount == 4 &&
              ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].vl_amount == 0 &&
              ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].virtual_bass_process_enable == 1,
              "Dynamic/speaker tuning matches OS4 dax-default.xml verbatim");
        CHECK(ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_HEADPHONE].surround_boost == 96 &&
              ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_MUSIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].ieq_enable == 1 &&
              ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_VOICE][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].de_amount == 8 &&
              ctx.xml_cfg.hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].audio_optimizer_enable == 1 &&
              ctx.xml_cfg.hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].virtual_bass_mode == 4,
              "Movie/Music/Voice/Headphone & speaker_landscape hw tuning match OS4 XML verbatim");
    }

    /* Missing XML -> graceful fallback to safe defaults, zero crash */
    char bad_path[320];
    snprintf(bad_path, sizeof(bad_path), "%s/nonexistent_dax.xml", tmpdir);
    CHECK(xr_spatial_dap_load_xml_config(&ctx, bad_path) < 0, "missing XML returns error");
    CHECK(!ctx.xml_cfg.loaded &&
          ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].volmax_boost <= XR_SPATIAL_DAP_DAP_VOLMAX_SAFE_CAP,
          "missing XML falls back safely to bounded OS4 defaults");

    /* Truncated / malformed XML -> rejected & safe defaults kept */
    snprintf(bad_path, sizeof(bad_path), "%s/corrupt_dax.xml", tmpdir);
    FILE *fp = fopen(bad_path, "wb");
    CHECK(fp != NULL, "create corrupt XML fixture");
    if (fp) {
        fputs("<device_data><profile id=\"0\"><endpoint_type id=\"speaker\"><volmax-boost value=\"9999\"", fp);
        fclose(fp);
    }
    CHECK(xr_spatial_dap_load_xml_config(&ctx, bad_path) < 0, "truncated XML rejected safely");
    CHECK(!ctx.xml_cfg.loaded, "corrupt XML does not mark xml_loaded=true");

    /* Symlink XML -> O_NOFOLLOW rejects safely */
    char sym_path[320];
    snprintf(sym_path, sizeof(sym_path), "%s/symlink_dax.xml", tmpdir);
    unlink(sym_path);
    if (os4_xml_path && symlink(os4_xml_path, sym_path) == 0) {
        CHECK(xr_spatial_dap_load_xml_config(&ctx, sym_path) < 0, "symlink XML rejected by O_NOFOLLOW");
        unlink(sym_path);
    }
    unlink(bad_path);
    xr_spatial_dap_deinit(&ctx);
}

/* --- Test 4: Runtime prepare failure & missing .so graceful pass-through fallback --- */
static void test_runtime_fault_and_missing_lib_fallback(void)
{
    int16_t orig[512u * 2u], buf[512u * 2u];
    fill_stereo_tone(orig, 512u, 48000u);

    /* 4a: Runtime prepare error -> zero-pop bit-exact pass-through fallback */
    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "fault test init");
    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "fault test spatial_dap on");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL, "fault test starts active");

    setenv("DIJUN_MOCK_SWDAP_FAIL_PREPARE", "1", 1);
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 512u, 48000u, 2u, false);
    unsetenv("DIJUN_MOCK_SWDAP_FAIL_PREPARE");

    CHECK(memcmp(buf, orig, sizeof(orig)) == 0,
          "runtime dap_cpdp_prepare fault falls back cleanly to bit-exact pass-through (zero noise/pop)");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK,
          "engine state transitions to PASSTHROUGH_FALLBACK");
    struct xr_spatial_dap_stats st;
    xr_spatial_dap_get_stats(&ctx, &st);
    CHECK(st.cpdp_errors == 1u && st.fallback_count >= 1u, "fault telemetry recorded");
    xr_spatial_dap_deinit(&ctx);

    /* 4b: Missing .so path -> graceful pass-through fallback */
    const char *saved_lib = getenv("DIJUN_SPATIAL_DAP_LIB_PATH");
    char saved_copy[512];
    saved_copy[0] = '\0';
    if (saved_lib) snprintf(saved_copy, sizeof(saved_copy), "%s", saved_lib);

    setenv("DIJUN_SPATIAL_DAP_LIB_PATH", "/nonexistent/libswdapaidl.so", 1);
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "missing lib init");
    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "missing lib set spatial_dap");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK,
          "missing .so enters PASSTHROUGH_FALLBACK safely");
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 512u, 48000u, 2u, false);
    CHECK(memcmp(buf, orig, sizeof(orig)) == 0, "missing .so stays bit-exact pass-through");
    xr_spatial_dap_deinit(&ctx);

    if (saved_copy[0]) setenv("DIJUN_SPATIAL_DAP_LIB_PATH", saved_copy, 1);
    else unsetenv("DIJUN_SPATIAL_DAP_LIB_PATH");
}

/* --- Test 5: Histen/HVS mutual exclusion in dijun_audio_vdi & no 200% boost default --- */
struct vdi_srv_ctx {
    struct dijun_bridge_server *srv;
    int stop;
};

static void *vdi_srv_loop(void *arg)
{
    struct vdi_srv_ctx *tc = (struct vdi_srv_ctx *)arg;
    while (!__atomic_load_n(&tc->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(tc->srv, 10);
    }
    return NULL;
}

static void test_vdi_histen_hvs_mutex_and_no_200_boost(const char *tmpdir)
{
    char sock_dir[256], sock_path[320], diag_path[320], br_diag[320], prof_path[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/dax3_vdi_sock", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_path, sizeof(diag_path), "%s/dax3_vdi.log", tmpdir);
    snprintf(br_diag, sizeof(br_diag), "%s/dax3_bridge.log", tmpdir);
    snprintf(prof_path, sizeof(prof_path), "%s/audio_profile.conf", tmpdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_path, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", br_diag, 1);
    setenv("DIJUN_AUDIO_PROFILE_PATH", prof_path, 1);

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
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "bridge init for VDI mutex E2E");
    struct dijun_audio_profile_cfg p;
    xr_audio_get_profile(&srv.audio, &p);
    CHECK(p.outdoor_boost_200 == 0u, "default audio profile has outdoor_boost_200 == 0 (no 200% boost)");

    struct vdi_srv_ctx tc = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, vdi_srv_loop, &tc) == 0, "start bridge thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance non-null");
    struct AudioAdapterDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    uint32_t dcnt = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dcnt) == 0 && dcnt >= 1u, "GetAllAdapters ok");

    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter primary ok");
    if (!adp) {
        __atomic_store_n(&tc.stop, 1, __ATOMIC_RELEASE);
        pthread_join(th, NULL);
        dijun_bridge_shutdown(&srv);
        return;
    }

    char qbuf[512];
    memset(qbuf, 0, sizeof(qbuf));
    /* Default: Original mode, spatial_dap_dax3=0, histen_muted=0 */
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", qbuf, sizeof(qbuf)) == 0,
          "GetExtraParams(spatial_dap) default ok");
    CHECK(strstr(qbuf, "spatial_dap_dax3=0;") != NULL && strstr(qbuf, "histen_muted=0;") != NULL,
          "default state: spatial_dap_dax3=0 and histen_muted=0");

    /* Deprecated legacy key MUST be rejected Fail-Closed with -EINVAL */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                              "dijun_spatial_dap_profile=movie;") == -EINVAL,
          "W2 P1-11: deprecated dijun_spatial_dap_profile key strictly rejected (-EINVAL)");

    /* Pre-SpatialDap HVS active (hvs_bypass=0) -> test all 5 Contract B profiles 0..4 and hvs_bypass restore */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "histen",
                              "hvs_bypass=0;") == 0,
          "enable HVS before SpatialDap (hvs_bypass=0)");
    memset(qbuf, 0, sizeof(qbuf));
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "histen", qbuf, sizeof(qbuf)) == 0 &&
          strstr(qbuf, "hvs_bypass=0;") != NULL,
          "pre-SpatialDap HVS state is active (hvs_bypass=0)");

    for (uint32_t ui_prof = 1u; ui_prof <= 4u; ui_prof++) {
        char kv_set[64], kv_exp_ui[64], kv_exp_dsp[64];
        snprintf(kv_set, sizeof(kv_set), "%s=%u;", DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, ui_prof);
        snprintf(kv_exp_ui, sizeof(kv_exp_ui), "%s=%u;", DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE, ui_prof);
        uint32_t exp_dsp = dijun_r4p10_dax3_ui_to_dsp(ui_prof);
        snprintf(kv_exp_dsp, sizeof(kv_exp_dsp), "spatial_dap_profile=%u;", exp_dsp);
        CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", kv_set) == 0,
              "Contract B SetExtraParams spatial_dap_dax3_profile=1..4 ok");
        xr_audio_get_profile(&srv.audio, &p);
        struct xr_spatial_dap_stats dst;
        xr_spatial_dap_get_stats(&srv.audio.spatial_dap, &dst);
        CHECK(p.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP &&
              p.spatial_dap_dax3_profile == ui_prof &&
              p.outdoor_boost_200 == 0u &&
              dst.profile_id == exp_dsp,
              "Contract B spatial_dap_dax3_profile propagated through RPC to xr_spatial_dap_set_profile()");
        memset(qbuf, 0, sizeof(qbuf));
        CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", qbuf, sizeof(qbuf)) == 0 &&
              strstr(qbuf, kv_exp_ui) != NULL &&
              strstr(qbuf, kv_exp_dsp) != NULL &&
              strstr(qbuf, "spatial_dap_dax3=1;") != NULL &&
              strstr(qbuf, "histen_muted=1;") != NULL &&
              strstr(qbuf, "hvs_muted=1;") != NULL &&
              strstr(qbuf, "hvs_bypass=1;") != NULL,
              "Contract B profile active enforces histen_muted=1 & hvs_bypass=1");
    }

    /* Send Histen / HVS update while SpatialDap is active -> stays bypassed & muted */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "histen",
                              "update_audio_effect_type=1;update_audio_effect_hvs_type=2;") == 0,
          "SetExtraParams histen/hvs while SpatialDap active returns 0");
    memset(qbuf, 0, sizeof(qbuf));
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "histen", qbuf, sizeof(qbuf)) == 0,
          "GetExtraParams(histen) ok");
    CHECK(strstr(qbuf, "spatial_dap_dax3=1;") != NULL &&
          strstr(qbuf, "spatial_dap_dax3_profile=4;") != NULL &&
          strstr(qbuf, "histen_muted=1;") != NULL &&
          strstr(qbuf, "hvs_muted=1;") != NULL &&
          strstr(qbuf, "hvs_bypass=1;") != NULL,
          "SpatialDap ON strictly enforces histen_muted=1 & hvs_muted=1 mutual exclusion");

    /* Switch back to OFF (spatial_dap_dax3_profile=0) -> restores pre-SpatialDap hvs_bypass=0 cleanly */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "spatial_dap_dax3_profile=0;") == 0,
          "Contract B SetExtraParams spatial_dap_dax3_profile=0 ok");
    memset(qbuf, 0, sizeof(qbuf));
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", qbuf, sizeof(qbuf)) == 0,
          "GetExtraParams after spatial_dap_dax3_profile=0 ok");
    CHECK(strstr(qbuf, "spatial_dap_dax3=0;") != NULL &&
          strstr(qbuf, "spatial_dap_dax3_profile=0;") != NULL &&
          strstr(qbuf, "histen_muted=0;") != NULL &&
          strstr(qbuf, "hvs_muted=0;") != NULL &&
          strstr(qbuf, "hvs_bypass=0;") != NULL,
          "W2 P1-11: exiting SpatialDap restores pre-SpatialDap hvs_bypass=0 state cleanly");

    /* Also verify when pre-SpatialDap hvs_bypass==1, entering & exiting SpatialDap restores hvs_bypass=1 */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "histen",
                              "update_audio_effect_type=0;update_audio_effect_hvs_type=0;") == 0,
          "disable HVS (hvs_bypass=1)");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "spatial_dap_dax3_profile=2;") == 0,
          "enter SpatialDap Movie with pre-SpatialDap hvs_bypass=1");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "spatial_dap_dax3_profile=0;") == 0,
          "exit SpatialDap Movie");
    memset(qbuf, 0, sizeof(qbuf));
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "spatial_dap", qbuf, sizeof(qbuf)) == 0 &&
          strstr(qbuf, "hvs_bypass=1;") != NULL && strstr(qbuf, "spatial_dap_dax3=0;") != NULL,
          "W2 P1-11: exiting SpatialDap restores pre-SpatialDap hvs_bypass=1 state accurately");

    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter ok");
    free(desc.adapterName);
    for (uint32_t i = 0; i < desc.portsLen; i++) {
        free(desc.ports[i].portName);
    }
    free(desc.ports);

    __atomic_store_n(&tc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(&srv);
    unlink(diag_path);
    unlink(br_diag);
    unlink(prof_path);
}

static void test_audio_effect_config_xml(const char *cfg_path)
{
    if (!cfg_path || !cfg_path[0]) return;
    FILE *fp = fopen(cfg_path, "rb");
    CHECK(fp != NULL, "open audio_effect_config.xml");
    if (!fp) return;
    char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf) - 1u, fp);
    fclose(fp);
    buf[n] = '\0';
    CHECK(n > 200u, "audio_effect_config.xml non-empty");
    CHECK(strstr(buf, "EFFECT_DEFAULT") != NULL &&
          strstr(buf, "EFFECT_NONE") != NULL &&
          strstr(buf, "EFFECTCHAIN_SPATIAL_DAP_PASSTHROUGH") != NULL,
          "audio_effect_config.xml declares EFFECT_DEFAULT/EFFECT_NONE/SPATIAL_DAP_PASSTHROUGH mutex");
    CHECK(strstr(buf, "outdoor_boost") == NULL && strstr(buf, "volume_boost") == NULL,
          "audio_effect_config.xml declares no forced speaker volume boost effect");
    /* R8-r10 Stage 3D: XRING O1 has no Kirin HiFi DSP; omit hvs library/apply to stop
     * 354x audio_host/integration_hvs_dsp_process errors while preserving BT spatialization
     * + headtracking advertisement and speaker/SpatialDap spatial audio effect chains intact. */
    CHECK(strstr(buf, "libaudio_integration_hvs.z.so") == NULL &&
          strstr(buf, "<apply effect=\"hvs\"/>") == NULL &&
          strstr(buf, "<effect name=\"hvs\"") == NULL,
          "audio_effect_config.xml omits Kirin HiFi libaudio_integration_hvs.z.so");
    CHECK(strstr(buf, "<effectChain name=\"EFFECTCHAIN_BT_MUSIC\" label=\"PERSONALIZED_SPATIALIZATION_AND_HEADTRACKING\"/>") != NULL,
          "audio_effect_config.xml preserves EFFECTCHAIN_BT_MUSIC spatialization+headtracking label");
    CHECK(strstr(buf, "EFFECTCHAIN_SPK_MUSIC") != NULL &&
          strstr(buf, "libaudio_integration.z.so") != NULL,
          "audio_effect_config.xml preserves speaker chain");
}

/* --- Test 6: 8-thread TSan concurrency stress --- */
struct stress_arg {
    struct xr_spatial_dap_ctx *ctx;
    int tid;
};

static void *stress_worker(void *arg)
{
    struct stress_arg *sa = (struct stress_arg *)arg;
    int16_t buf[512u * 2u];
    for (int i = 0; i < 64; i++) {
        if ((sa->tid & 1) == 0) {
            fill_stereo_tone(buf, (i & 1) ? 512u : 480u, 48000u);
            xr_spatial_dap_process_s16(sa->ctx, buf, (i & 1) ? 512u : 480u, 48000u, 2u, (i % 7 == 0));
        } else {
            (void)xr_spatial_dap_set_profile(sa->ctx, (uint32_t)(i % XR_SPATIAL_DAP_PROFILE_COUNT));
            (void)xr_spatial_dap_set_mode(sa->ctx, (i % 5 == 0) ? DIJUN_SOUND_MODE_ORIGINAL : DIJUN_SOUND_MODE_SPATIAL_DAP);
            struct xr_spatial_dap_stats st;
            xr_spatial_dap_get_stats(sa->ctx, &st);
        }
    }
    return NULL;
}

static void test_tsan_concurrency(void)
{
    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "tsan init");
    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "tsan spatial_dap on");

    pthread_t th[8];
    struct stress_arg args[8];
    for (int t = 0; t < 8; t++) {
        args[t].ctx = &ctx;
        args[t].tid = t;
        CHECK(pthread_create(&th[t], NULL, stress_worker, &args[t]) == 0, "spawn tsan thread");
    }
    for (int t = 0; t < 8; t++) {
        pthread_join(th[t], NULL);
    }
    struct xr_spatial_dap_stats st;
    xr_spatial_dap_get_stats(&ctx, &st);
    CHECK(st.frames_processed_spatial_dap > 0u && st.cpdp_errors == 0u, "8-thread TSan stress 0 errors");
    xr_spatial_dap_deinit(&ctx);
}

int main(int argc, char **argv)
{
    const char *tmpdir = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *os4_xml = (argc > 2) ? argv[2] : getenv("DIJUN_TEST_OS4_DAX_XML");
    const char *eff_xml = (argc > 3) ? argv[3] : getenv("DIJUN_TEST_EFFECT_XML");

    int fd_before = count_open_fds();
    test_cpdp_abi_and_processing();
    test_arbitrary_frame_sizes_fifo();
    test_w2_p1_10_sample_conservation_and_atomic_rollback();
    test_xml_loading_and_failsafes(tmpdir, os4_xml);
    test_runtime_fault_and_missing_lib_fallback();
    test_vdi_histen_hvs_mutex_and_no_200_boost(tmpdir);
    test_audio_effect_config_xml(eff_xml);
    test_tsan_concurrency();
    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "strict fd_delta == 0");

    printf("test_r4p10_w2_spatial_dap_dax3: pass=%d fail=%d fd_before=%d fd_after=%d\n",
           g_pass, g_fail, fd_before, fd_after);
    return (g_fail == 0) ? 0 : 1;
}
