/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t3_cal_ambient_and_flags.c - b000030 T3 backend integration & regression suite:
 *   1. CAL_AMBIENT=25 injection on cs_dsp.running (calr_init > 0), zero injection when calr_init == 0,
 *      partial failure stays cal_ambient_set=0, and audio_runtime.state records cal_ambient_set=1
 *      + b_dig_vol=397 / t_dig_vol=389 / b_amp_gain=18 / t_amp_gain=18.
 *   2. pcm_open flags=0x2202 lag fix: when refresh_smartpa_status() initially sees idle DSP
 *      and apply_xml_route_out_for_fe() -> sync_alsa_out_controls() activates CS35L43,
 *      pcm_open ok MUST log flags=0x2102 smartpa=1 (ZERO flags=0x2202 smartpa=1) and
 *      oresp.stream_flags / ring->stream_flags MUST carry DIJUN_AUDIO_FLAG_SMARTPA_OK.
 *   3. Permanent cavity anti-resonance EQ active even in sound_mode=original (SpatialDap bypassed).
 *   4. Non-speaker path isolation (DP_AUX non-bit-exact stereo, WIRED_HEADPHN, EARPIECE):
 *      zero cavity EQ, zero speaker pre-trim, zero speaker limiter attenuation.
 */
#define _GNU_SOURCE
#include "xr_audio_backend.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PI_D 3.14159265358979323846

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

struct mock_ctl {
    char name[64];
    int  type;
    int  val;
    int  write_cnt;
    int  fail_write;
    char enum_val[32];
};

struct mock_hw {
    struct mock_ctl ctls[32];
    size_t          n_ctls;
    bool            activate_brings_dsp_online;
    int             target_calr_b;
    int             target_calr_t;
    int             pcm_open_cnt;
    int16_t         captured[8192];
    size_t          captured_samples;
};

static struct mock_hw g_hw;
static int g_dummy_mixer = 1;
static int g_dummy_pcm = 2;
static int g_dummy_ar = 3;

static struct mock_ctl *find_ctl(const char *name) {
    for (size_t i = 0; i < g_hw.n_ctls; i++) {
        if (strcmp(g_hw.ctls[i].name, name) == 0) return &g_hw.ctls[i];
    }
    return NULL;
}

static struct mock_ctl *add_ctl(const char *name, int type, int val, const char *eval) {
    struct mock_ctl *c = &g_hw.ctls[g_hw.n_ctls++];
    memset(c, 0, sizeof(*c));
    snprintf(c->name, sizeof(c->name), "%s", name);
    c->type = type;
    c->val = val;
    if (eval) snprintf(c->enum_val, sizeof(c->enum_val), "%s", eval);
    return c;
}

static void mock_hw_init(bool start_online, bool activate_online, bool include_t_amb, bool fail_t_amb) {
    memset(&g_hw, 0, sizeof(g_hw));
    g_hw.activate_brings_dsp_online = activate_online;
    g_hw.target_calr_b = 9732;
    g_hw.target_calr_t = 9367;

    add_ctl("B DSP1 Firmware", XR_MIXER_CTL_TYPE_ENUM, 0, "Protection");
    add_ctl("T DSP1 Firmware", XR_MIXER_CTL_TYPE_ENUM, 0, "Protection");
    add_ctl("B DSP1 Preload Switch", XR_MIXER_CTL_TYPE_INT, 1, NULL);
    add_ctl("T DSP1 Preload Switch", XR_MIXER_CTL_TYPE_INT, 1, NULL);
    add_ctl("B Delta Select", XR_MIXER_CTL_TYPE_ENUM, 0, "music");
    add_ctl("T Delta Select", XR_MIXER_CTL_TYPE_ENUM, 0, "music");
    add_ctl("B Boost Class-H Tracking Enable", XR_MIXER_CTL_TYPE_INT, 1, NULL);
    add_ctl("T Boost Class-H Tracking Enable", XR_MIXER_CTL_TYPE_INT, 1, NULL);
    add_ctl("B PCM Source", XR_MIXER_CTL_TYPE_ENUM, 0, start_online ? "DSP" : "ASPRX1");
    add_ctl("T PCM Source", XR_MIXER_CTL_TYPE_ENUM, 0, start_online ? "DSP" : "ASPRX1");
    add_ctl("B DSP Mode", XR_MIXER_CTL_TYPE_INT, start_online ? 1 : 0, NULL);
    add_ctl("T DSP Mode", XR_MIXER_CTL_TYPE_INT, start_online ? 1 : 0, NULL);
    add_ctl("B DSP Get CAL_R", XR_MIXER_CTL_TYPE_INT, 0, NULL);
    add_ctl("T DSP Get CAL_R", XR_MIXER_CTL_TYPE_INT, 0, NULL);
    add_ctl("B DSP Set CAL_R", XR_MIXER_CTL_TYPE_INT, start_online ? 9732 : 0, NULL);
    add_ctl("T DSP Set CAL_R", XR_MIXER_CTL_TYPE_INT, start_online ? 9367 : 0, NULL);
    add_ctl("B DSP Set CAL_AMBIENT", XR_MIXER_CTL_TYPE_INT, 0, NULL);
    if (include_t_amb) {
        struct mock_ctl *tc = add_ctl("T DSP Set CAL_AMBIENT", XR_MIXER_CTL_TYPE_INT, 0, NULL);
        tc->fail_write = fail_t_amb ? 1 : 0;
    }
    add_ctl("B Amp Gain", XR_MIXER_CTL_TYPE_INT, 10, NULL);
    add_ctl("T Amp Gain", XR_MIXER_CTL_TYPE_INT, 10, NULL);
    add_ctl("B Digital PCM Volume", XR_MIXER_CTL_TYPE_INT, 401, NULL);
    add_ctl("T Digital PCM Volume", XR_MIXER_CTL_TYPE_INT, 397, NULL);
    add_ctl("B AMP Enable Switch", XR_MIXER_CTL_TYPE_INT, 0, NULL);
    add_ctl("T AMP Enable Switch", XR_MIXER_CTL_TYPE_INT, 0, NULL);
    add_ctl("T Enable RCV Pin Control", XR_MIXER_CTL_TYPE_INT, 1, NULL);
    add_ctl("FK_XR_MI2S0_RX", XR_MIXER_CTL_TYPE_INT, 0, NULL);
}

static void *m_mixer_open(unsigned int card) {
    (void)card;
    return &g_dummy_mixer;
}
static void m_mixer_close(void *mx) { (void)mx; }
static void *m_mixer_get_ctl(void *mx, const char *name) {
    (void)mx;
    return find_ctl(name);
}
static int m_ctl_get_val(void *ctl, unsigned int id) {
    (void)id;
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    if (!c) return -1;
    /* Match real kernel cs35l43.c: "B/T DSP Set CAL_R" GET returns 0 when !cs_dsp.running (DSP Mode != 1). */
    if (strcmp(c->name, "B DSP Set CAL_R") == 0) {
        struct mock_ctl *mb = find_ctl("B DSP Mode");
        if (!mb || mb->val != 1) return 0;
    } else if (strcmp(c->name, "T DSP Set CAL_R") == 0) {
        struct mock_ctl *mt = find_ctl("T DSP Mode");
        if (!mt || mt->val != 1) return 0;
    }
    return c->val;
}
static int m_ctl_set_val(void *ctl, unsigned int id, int val) {
    (void)id;
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    if (!c) return -1;
    if (c->fail_write) return -1;
    c->val = val;
    c->write_cnt++;
    return 0;
}
static int m_ctl_set_enum(void *ctl, const char *s) {
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    if (!c || !s) return -1;
    snprintf(c->enum_val, sizeof(c->enum_val), "%s", s);
    c->write_cnt++;
    /* Simulate DAPM / CS35L43 Halo DSP coming online when attempt_activate switches PCM Source to DSP */
    if (g_hw.activate_brings_dsp_online && strcmp(s, "DSP") == 0 &&
        (strcmp(c->name, "B PCM Source") == 0 || strcmp(c->name, "T PCM Source") == 0)) {
        struct mock_ctl *mb = find_ctl("B DSP Mode");
        struct mock_ctl *mt = find_ctl("T DSP Mode");
        struct mock_ctl *cb = find_ctl("B DSP Set CAL_R");
        struct mock_ctl *ct = find_ctl("T DSP Set CAL_R");
        if (mb) mb->val = 1;
        if (mt) mt->val = 1;
        if (cb) cb->val = g_hw.target_calr_b;
        if (ct) ct->val = g_hw.target_calr_t;
    }
    return 0;
}
static const char *m_ctl_get_enum(void *ctl, unsigned int id) {
    (void)id;
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    return c ? c->enum_val : NULL;
}
static unsigned int m_ctl_get_num_enums(void *ctl) {
    (void)ctl;
    return 1u;
}
static int m_ctl_set_array(void *ctl, const void *arr, size_t cnt) {
    (void)ctl; (void)arr; (void)cnt;
    return 0;
}

static int m_ar_apply(void *ar, const char *name) { (void)ar; (void)name; return 0; }
static int m_ar_reset(void *ar, const char *name) { (void)ar; (void)name; return 0; }

static void *m_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *cfg) {
    (void)card; (void)dev; (void)flags; (void)cfg;
    g_hw.pcm_open_cnt++;
    return &g_dummy_pcm;
}
static int m_pcm_is_ready(const void *pcm) { return pcm != NULL; }
static int m_pcm_close(void *pcm) { (void)pcm; return 0; }
static int m_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    (void)pcm;
    const int16_t *s16 = (const int16_t *)data;
    size_t n = (size_t)frames * 2u;
    size_t room = (sizeof(g_hw.captured) / sizeof(g_hw.captured[0])) - g_hw.captured_samples;
    if (n > room) n = room;
    if (n > 0u) {
        memcpy(g_hw.captured + g_hw.captured_samples, s16, n * sizeof(int16_t));
        g_hw.captured_samples += n;
    }
    return (int)frames;
}

static void attach_mock_hw(struct xr_audio_ctx *ctx) {
    ctx->mock_mode = false;
    ctx->ar_handle = &g_dummy_ar;
    ctx->fn_ar_apply_and_update = m_ar_apply;
    ctx->fn_ar_reset_and_update = m_ar_reset;
    ctx->fn_mixer_open = m_mixer_open;
    ctx->fn_mixer_close = m_mixer_close;
    ctx->fn_mixer_get_ctl_by_name = m_mixer_get_ctl;
    ctx->fn_mixer_ctl_get_value = m_ctl_get_val;
    ctx->fn_mixer_ctl_set_value = m_ctl_set_val;
    ctx->fn_mixer_ctl_set_enum_by_string = m_ctl_set_enum;
    ctx->fn_mixer_ctl_get_enum_string = m_ctl_get_enum;
    ctx->fn_mixer_ctl_get_num_enums = m_ctl_get_num_enums;
    ctx->fn_mixer_ctl_set_array = m_ctl_set_array;
    ctx->fn_pcm_open = m_pcm_open;
    ctx->fn_pcm_is_ready = m_pcm_is_ready;
    ctx->fn_pcm_close = m_pcm_close;
    ctx->fn_pcm_writei = m_pcm_writei;
}

static void write_calr_bin(const char *path, int32_t t_val, int32_t b_val) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        int32_t vals[2] = { t_val, b_val };
        (void)write(fd, vals, sizeof(vals));
        close(fd);
    }
}

static bool read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return false;
    buf[n] = '\0';
    return true;
}

static double calc_rms_ch(const int16_t *buf, size_t start, size_t frames, uint32_t ch) {
    double acc = 0.0;
    for (size_t i = 0; i < frames; i++) {
        double v = (double)buf[(start + i) * 2u + ch];
        acc += v * v;
    }
    return sqrt(acc / (double)frames);
}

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

static void test_pre_pmu_no_ambient_and_flags_0x2202(const char *tmpdir) {
    char calr_p[256], diag_p[256], rt_p[256], prof_p[256];
    snprintf(calr_p, sizeof(calr_p), "%s/calr_pre.bin", tmpdir);
    snprintf(diag_p, sizeof(diag_p), "%s/diag_pre.log", tmpdir);
    snprintf(rt_p, sizeof(rt_p), "%s/rt_pre.state", tmpdir);
    snprintf(prof_p, sizeof(prof_p), "%s/prof_pre.conf", tmpdir);
    write_calr_bin(calr_p, 9367, 9732);
    setenv("DIJUN_SMARTPA_CALR_PATH", calr_p, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_p, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_p, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);

    mock_hw_init(false /* start_online */, false /* activate_online */, true, false);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "pre-pmu init");
    attach_mock_hw(&ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 4096u;
    req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    req.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;

    struct dijun_audio_open_resp resp;
    memset(&resp, 0, sizeof(resp));
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &req, &resp, &sfd, &efd) == 0, "pre-pmu open stream");

    struct mock_ctl *ba = find_ctl("B DSP Set CAL_AMBIENT");
    struct mock_ctl *ta = find_ctl("T DSP Set CAL_AMBIENT");
    CHECK(ba && ba->write_cnt == 0 && ta && ta->write_cnt == 0,
          "pre-pmu calr_init==0 MUST NOT inject CAL_AMBIENT");
    CHECK((resp.stream_flags & DIJUN_AUDIO_FLAG_LIMITER_12DB) != 0u &&
          (resp.stream_flags & DIJUN_AUDIO_FLAG_SMARTPA_OK) == 0u,
          "pre-pmu stream_flags carries LIMITER_12DB (0x2202)");

    char buf[8192];
    CHECK(read_file_str(rt_p, buf, sizeof(buf)) && strstr(buf, "cal_ambient_set=0\n") != NULL,
          "pre-pmu audio_runtime.state records cal_ambient_set=0");
    CHECK(read_file_str(diag_p, buf, sizeof(buf)) && strstr(buf, "flags=0x2202 smartpa=0") != NULL,
          "pre-pmu pcm_open logs consistent flags=0x2202 smartpa=0");

    close(sfd);
    close(efd);
    CHECK(xr_audio_close_stream(&ctx, resp.stream_id) == 0, "pre-pmu close");
    xr_audio_deinit(&ctx);
}

static void test_activate_ambient_25_and_flags_lag_fix(const char *tmpdir) {
    char calr_p[256], diag_p[256], rt_p[256], prof_p[256];
    snprintf(calr_p, sizeof(calr_p), "%s/calr_ok.bin", tmpdir);
    snprintf(diag_p, sizeof(diag_p), "%s/diag_ok.log", tmpdir);
    snprintf(rt_p, sizeof(rt_p), "%s/rt_ok.state", tmpdir);
    snprintf(prof_p, sizeof(prof_p), "%s/prof_ok.conf", tmpdir);
    write_calr_bin(calr_p, 9367, 9732);
    setenv("DIJUN_SMARTPA_CALR_PATH", calr_p, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_p, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_p, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);

    /* Reproduce b000029 live bug: CS35L43 starts idle (refresh_smartpa_status sees smartpa=0),
     * then apply_xml_route_out_for_fe -> sync_alsa_out_controls brings DSP online (calr_init>0)! */
    mock_hw_init(false /* start_online */, true /* activate_online */, true, false);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "activate init");
    attach_mock_hw(&ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 4096u;
    req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    req.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;

    struct dijun_audio_open_resp resp;
    memset(&resp, 0, sizeof(resp));
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &req, &resp, &sfd, &efd) == 0, "activate open stream");

    struct mock_ctl *ba = find_ctl("B DSP Set CAL_AMBIENT");
    struct mock_ctl *ta = find_ctl("T DSP Set CAL_AMBIENT");
    struct mock_ctl *bv = find_ctl("B Digital PCM Volume");
    struct mock_ctl *tv = find_ctl("T Digital PCM Volume");
    struct mock_ctl *bg = find_ctl("B Amp Gain");
    struct mock_ctl *tg = find_ctl("T Amp Gain");
    CHECK(ba && ba->write_cnt >= 1 && ba->val == 25, "B DSP Set CAL_AMBIENT injected == 25");
    CHECK(ta && ta->write_cnt >= 1 && ta->val == 25, "T DSP Set CAL_AMBIENT injected == 25");
    CHECK(bv && bv->val == 397 && tv && tv->val == 389, "Digital PCM Volume applied == 397/389");
    CHECK(bg && bg->val == 18 && tg && tg->val == 18, "Amp Gain preserved == 18/18");

    /* Verify flags lag fix: resp, ring, and pcm_open log ALL show 0x2102 (SMARTPA_OK), ZERO 0x2202! */
    CHECK(resp.stream_flags == (DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP |
                                DIJUN_AUDIO_FLAG_SMARTPA_OK),
          "open_resp stream_flags refreshed to 0x2102 (SMARTPA_OK)");
    struct dijun_audio_shm_ring *ring = mmap(NULL, resp.ring_bytes, PROT_READ | PROT_WRITE,
                                             MAP_SHARED, sfd, 0);
    CHECK(ring != MAP_FAILED, "mmap ring");
    if (ring != MAP_FAILED) {
        CHECK(ring->stream_flags == resp.stream_flags, "ring->stream_flags matches 0x2102");

        /* Also verify permanent cavity anti-resonance EQ is active in sound_mode=original! */
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(&ctx, &prof);
        prof.sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
        prof.outdoor_boost_200 = 0u;
        CHECK(xr_audio_set_profile(&ctx, &prof) == 0, "set sound_mode=original");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp.stream_id, 0u) == 0,
              "START_RENDER speaker");

        int16_t *dst = (int16_t *)((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
        const uint32_t N = 2400u;
        for (uint32_t i = 0; i < N; i++) {
            /* Top Ch0 gets 950 Hz (cavity notch -5.5 dB + -6 dB trim -> ~-12.3 dB),
             * Bot Ch1 gets 550 Hz (cavity notch -5.5 dB + -4.5 dB trim -> ~-10.5 dB). */
            dst[i * 2u]      = (int16_t)lrint(12000.0 * sin(2.0 * PI_D * 950.0 * (double)i / 48000.0));
            dst[i * 2u + 1u] = (int16_t)lrint(12000.0 * sin(2.0 * PI_D * 550.0 * (double)i / 48000.0));
        }
        __atomic_store_n(&ring->write_frames, N, __ATOMIC_RELEASE);
        g_hw.captured_samples = 0u;
        struct dijun_audio_xfer_resp xresp;
        memset(&xresp, 0, sizeof(xresp));
        CHECK(xr_audio_commit_render(&ctx, resp.stream_id, N, &xresp) == 0, "commit speaker original mode");
        CHECK(g_hw.captured_samples >= (size_t)N * 2u, "captured speaker PCM");
        double in_rms = 12000.0 / sqrt(2.0);
        double out_top_db = 20.0 * log10(calc_rms_ch(g_hw.captured, 800u, 1200u, 0u) / in_rms);
        double out_bot_db = 20.0 * log10(calc_rms_ch(g_hw.captured, 800u, 1200u, 1u) / in_rms);
        CHECK(out_top_db <= -11.0 && out_top_db >= -13.5,
              "sound_mode=original keeps permanent Top 950 Hz cavity EQ active (~-12.3 dB)");
        CHECK(out_bot_db <= -9.5 && out_bot_db >= -11.8,
              "sound_mode=original keeps permanent Bottom 550 Hz cavity EQ active (~-10.5 dB)");

        munmap(ring, resp.ring_bytes);
    }

    char buf[8192];
    CHECK(read_file_str(rt_p, buf, sizeof(buf)) &&
          strstr(buf, "cal_ambient_set=1\n") != NULL &&
          strstr(buf, "b_dig_vol=397\n") != NULL &&
          strstr(buf, "t_dig_vol=389\n") != NULL &&
          strstr(buf, "b_amp_gain=18\n") != NULL &&
          strstr(buf, "t_amp_gain=18\n") != NULL,
          "audio_runtime.state records cal_ambient_set=1, 397/389, 18/18");
    CHECK(read_file_str(diag_p, buf, sizeof(buf)) &&
          strstr(buf, "flags=0x2102 smartpa=1") != NULL &&
          strstr(buf, "flags=0x2202 smartpa=1") == NULL,
          "pcm_open ok logs flags=0x2102 smartpa=1 with ZERO stale 0x2202 mismatch");

    close(sfd);
    close(efd);
    CHECK(xr_audio_close_stream(&ctx, resp.stream_id) == 0, "activate close");
    xr_audio_deinit(&ctx);
}

static void test_partial_ambient_failure_stays_zero(const char *tmpdir) {
    char calr_p[256], rt_p[256], prof_p[256];
    snprintf(calr_p, sizeof(calr_p), "%s/calr_part.bin", tmpdir);
    snprintf(rt_p, sizeof(rt_p), "%s/rt_part.state", tmpdir);
    snprintf(prof_p, sizeof(prof_p), "%s/prof_part.conf", tmpdir);
    write_calr_bin(calr_p, 9367, 9732);
    setenv("DIJUN_SMARTPA_CALR_PATH", calr_p, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_p, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);

    mock_hw_init(true, true, true, true /* fail_t_amb */);
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "partial init");
    attach_mock_hw(&ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 4096u;
    req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    req.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;

    struct dijun_audio_open_resp resp;
    memset(&resp, 0, sizeof(resp));
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &req, &resp, &sfd, &efd) == 0, "partial open");

    char buf[4096];
    CHECK(read_file_str(rt_p, buf, sizeof(buf)) && strstr(buf, "cal_ambient_set=0\n") != NULL,
          "partial T CAL_AMBIENT failure reports cal_ambient_set=0");

    close(sfd);
    close(efd);
    CHECK(xr_audio_close_stream(&ctx, resp.stream_id) == 0, "partial close");
    xr_audio_deinit(&ctx);
}

static void test_non_speaker_paths_zero_attenuation(const char *tmpdir) {
    char calr_p[256], rt_p[256], prof_p[256], dp_pol_p[256];
    snprintf(calr_p, sizeof(calr_p), "%s/calr_iso.bin", tmpdir);
    snprintf(rt_p, sizeof(rt_p), "%s/rt_iso.state", tmpdir);
    snprintf(prof_p, sizeof(prof_p), "%s/prof_iso.conf", tmpdir);
    snprintf(dp_pol_p, sizeof(dp_pol_p), "%s/dp_pol.conf", tmpdir);
    write_calr_bin(calr_p, 9367, 9732);
    {
        int fd = open(dp_pol_p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            const char *txt = "dp_bit_exact_lpcm=0\n";
            (void)write(fd, txt, strlen(txt));
            close(fd);
        }
    }
    setenv("DIJUN_SMARTPA_CALR_PATH", calr_p, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_p, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p, 1);
    setenv("DIJUN_DP_AUDIO_POLICY_PATH", dp_pol_p, 1);

    const uint32_t routes[3] = {
        DIJUN_AUDIO_ROUTE_DP_AUX,
        DIJUN_AUDIO_ROUTE_WIRED_HEADPHN,
        DIJUN_AUDIO_ROUTE_EARPIECE,
    };
    const char *rnames[3] = { "DP_AUX(non-bit-exact)", "WIRED_HEADPHN", "EARPIECE" };

    for (size_t ri = 0; ri < 3u; ri++) {
        mock_hw_init(true, true, true, false);
        struct xr_audio_ctx ctx;
        CHECK(xr_audio_init(&ctx, true) == 0, rnames[ri]);
        attach_mock_hw(&ctx);

        struct dijun_audio_open_req req;
        memset(&req, 0, sizeof(req));
        req.sample_rate = 48000u;
        req.channels = 2u;
        req.bit_width = 16u;
        req.ring_frames = 4096u;
        req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
        req.initial_route = routes[ri];

        struct dijun_audio_open_resp resp;
        memset(&resp, 0, sizeof(resp));
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &req, &resp, &sfd, &efd) == 0, rnames[ri]);
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp.stream_id, 0u) == 0, rnames[ri]);

        struct dijun_audio_shm_ring *ring = mmap(NULL, resp.ring_bytes, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED, sfd, 0);
        CHECK(ring != MAP_FAILED, rnames[ri]);
        if (ring != MAP_FAILED) {
            int16_t *dst = (int16_t *)((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
            const uint32_t N = 1920u;
            /* Use 950 Hz (Ch0) & 550 Hz (Ch1) at full scale 31000 — speaker cavity EQ + limiter
             * would crush these by >10 dB, so bit-exact pass-through proves 100% isolation! */
            for (uint32_t i = 0; i < N; i++) {
                dst[i * 2u]      = (int16_t)lrint(31000.0 * sin(2.0 * PI_D * 950.0 * (double)i / 48000.0));
                dst[i * 2u + 1u] = (int16_t)lrint(31000.0 * sin(2.0 * PI_D * 550.0 * (double)i / 48000.0));
            }
            __atomic_store_n(&ring->write_frames, N, __ATOMIC_RELEASE);
            g_hw.captured_samples = 0u;
            struct dijun_audio_xfer_resp xresp;
            memset(&xresp, 0, sizeof(xresp));
            CHECK(xr_audio_commit_render(&ctx, resp.stream_id, N, &xresp) == 0, rnames[ri]);
            CHECK(g_hw.captured_samples == (size_t)N * 2u, rnames[ri]);
            CHECK(memcmp(g_hw.captured, dst, (size_t)N * 2u * sizeof(int16_t)) == 0,
                  "non-speaker path is 100% bit-exact (zero cavity EQ / pre-trim / limiter)");
            CHECK(ctx.stat_soft_limited_samples == 0u,
                  "non-speaker path incurs 0 speaker limiter hits");
            munmap(ring, resp.ring_bytes);
        }
        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, resp.stream_id) == 0, rnames[ri]);
        xr_audio_deinit(&ctx);
    }
    unsetenv("DIJUN_DP_AUDIO_POLICY_PATH");
}

int main(void) {
    int fd0 = count_open_fds();
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/b000030_t3_amb_XXXXXX", base_tmp);
    char *tmpdir = mkdtemp(tmpl);
    CHECK(tmpdir != NULL, "mkdtemp");
    if (!tmpdir) return 1;

    test_pre_pmu_no_ambient_and_flags_0x2202(tmpdir);
    test_activate_ambient_25_and_flags_lag_fix(tmpdir);
    test_partial_ambient_failure_stays_zero(tmpdir);
    test_non_speaker_paths_zero_attenuation(tmpdir);

    unsetenv("DIJUN_SMARTPA_CALR_PATH");
    unsetenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG");
    unsetenv("DIJUN_AUDIO_RUNTIME_STATE");
    unsetenv("DIJUN_AUDIO_PROFILE_CONF");

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK(fd_delta == 0, "zero fd leak");
    printf("SUMMARY_B000030_T3_CAL_AMBIENT_FLAGS pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
