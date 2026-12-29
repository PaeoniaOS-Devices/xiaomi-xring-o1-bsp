/* SPDX-License-Identifier: Apache-2.0
 * test_wave_a2_p1_4_shutter_drain.c - Wave A2-FIX (P0-3) end-to-end 20-40ms short-pulse
 * VDI -> Sidecar Bridge -> Backend regression test:
 *   1. Pushes a 30ms screenshot.ogg-like burst (10ms lead-in + 20ms peak burst at SYSTEM idx=7
 *      gain -21.96 dB) through Audio VDI RenderFrame() and immediately calls TurnStandbyMode()
 *      (and separately Stop()).
 *   2. Proves render_drain_short_tail_locked() flushes 100% of unread SHM frames to ALSA
 *      BEFORE CLOSE_RENDER destroys the ring (zero dropped frames, non-zero effective output energy).
 *   3. Verifies TurnStandbyMode() still closes tinyalsa_pcm (#10B deep sleep preserved).
 *   4. Verifies spk_amp_soft_pending=true delays with 20ms zero pre-roll and ramps WITHOUT
 *      overwriting/swallowing the 30ms shutter payload.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "iaudio_manager_vdi.h"
#include "xr_audio_backend.h"

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#include <dirent.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PI_D 3.14159265358979323846

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

struct mock_ctl { const char *name; int val; const char *eval; };
static struct mock_ctl g_ctls[] = {
    { "B DSP1 Firmware", 0, "Protection" }, { "T DSP1 Firmware", 0, "Protection" },
    { "B DSP1 Preload Switch", 1, NULL },   { "T DSP1 Preload Switch", 1, NULL },
    { "B Delta Select", 0, "music" },       { "T Delta Select", 0, "music" },
    { "B Boost Class-H Tracking Enable", 1, NULL }, { "T Boost Class-H Tracking Enable", 1, NULL },
    { "B PCM Source", 0, "DSP" },           { "T PCM Source", 0, "DSP" },
    { "B DSP Mode", 1, NULL },              { "T DSP Mode", 1, NULL },
    { "B DSP Get CAL_R", 9732, NULL },      { "T DSP Get CAL_R", 9367, NULL },
    { "B DSP Set CAL_R", 9732, NULL },      { "T DSP Set CAL_R", 9367, NULL },
    { "B DSP Set CAL_AMBIENT", 25, NULL },  { "T DSP Set CAL_AMBIENT", 25, NULL },
    { "B Amp Gain", 18, NULL },             { "T Amp Gain", 18, NULL },
    { "B Digital PCM Volume", 397, NULL },  { "T Digital PCM Volume", 389, NULL },
    { "B AMP Enable Switch", 1, NULL },     { "T AMP Enable Switch", 1, NULL },
    { "T Enable RCV Pin Control", 1, NULL },
};
static int g_dummy_mixer = 0x42;
static void *mx_open(unsigned int card) { (void)card; return &g_dummy_mixer; }
static void mx_close(void *mx) { (void)mx; }
static void *mx_get_ctl(void *mx, const char *name) {
    (void)mx;
    for (size_t i = 0; i < sizeof(g_ctls) / sizeof(g_ctls[0]); i++) {
        if (strcmp(g_ctls[i].name, name) == 0) return &g_ctls[i];
    }
    return NULL;
}
static int mx_get_type(const void *ctl) { return ((const struct mock_ctl *)ctl)->eval ? XR_MIXER_CTL_TYPE_ENUM : XR_MIXER_CTL_TYPE_INT; }
static int mx_get_val(void *ctl, unsigned int id) { (void)id; return ((struct mock_ctl *)ctl)->val; }
static int mx_set_val(void *ctl, unsigned int id, int v) { (void)id; ((struct mock_ctl *)ctl)->val = v; return 0; }
static const char *mx_get_enum(void *ctl, unsigned int id) { (void)id; return ((struct mock_ctl *)ctl)->eval; }
static int mx_set_enum(void *ctl, const char *s) { (void)ctl; (void)s; return 0; }
static unsigned int mx_num_enums(void *ctl) { (void)ctl; return 1u; }
static int mx_set_arr(void *ctl, const void *a, size_t n) { (void)ctl; (void)a; (void)n; return 0; }

static pthread_mutex_t g_cap_mu = PTHREAD_MUTEX_INITIALIZER;
static int16_t g_cap_buf[8192u * 2u];
static size_t g_cap_frames = 0u;
static int g_pcm_open_cnt = 0;
static int g_pcm_close_cnt = 0;
static int g_dummy_pcm = 0x33;

static void *sh_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *cfg) {
    (void)card; (void)dev; (void)flags; (void)cfg;
    pthread_mutex_lock(&g_cap_mu);
    g_pcm_open_cnt++;
    pthread_mutex_unlock(&g_cap_mu);
    return &g_dummy_pcm;
}
static int sh_pcm_is_ready(const void *pcm) { return pcm != NULL; }
static int sh_pcm_close(void *pcm) {
    (void)pcm;
    pthread_mutex_lock(&g_cap_mu);
    g_pcm_close_cnt++;
    pthread_mutex_unlock(&g_cap_mu);
    return 0;
}
static int sh_pcm_prepare(void *pcm) { (void)pcm; return 0; }
static int sh_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    (void)pcm;
    const int16_t *s16 = (const int16_t *)data;
    pthread_mutex_lock(&g_cap_mu);
    size_t room = 8192u - g_cap_frames;
    size_t take = (frames < room) ? frames : room;
    if (take > 0u) {
        memcpy(g_cap_buf + g_cap_frames * 2u, s16, take * 2u * sizeof(int16_t));
        g_cap_frames += take;
    }
    pthread_mutex_unlock(&g_cap_mu);
    return (int)frames;
}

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

struct srv_ctx {
    struct dijun_bridge_server *srv;
    int stop;
};

static void *srv_loop(void *arg) {
    struct srv_ctx *sc = (struct srv_ctx *)arg;
    while (!__atomic_load_n(&sc->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(sc->srv, 10);
    }
    return NULL;
}

static void fill_shutter_burst(int16_t *dst, size_t frames) {
    /* Mimic screenshot.ogg: 10ms quiet lead-in + 20ms burst peaking at -8.8 dBFS (11945) */
    for (size_t i = 0; i < frames; i++) {
        double env = (i < 480u) ? 0.10 : 1.00;
        double s = sin(2.0 * PI_D * 1800.0 * ((double)i / 48000.0));
        int16_t v = (int16_t)llround(s * 11945.0 * env);
        dst[i * 2u + 0u] = v;
        dst[i * 2u + 1u] = v;
    }
}

static void measure_capture(size_t *out_frames, int32_t *out_peak, double *out_rms) {
    pthread_mutex_lock(&g_cap_mu);
    *out_frames = g_cap_frames;
    int32_t pk = 0;
    double sq = 0.0;
    for (size_t i = 0; i < g_cap_frames * 2u; i++) {
        int32_t a = abs((int)g_cap_buf[i]);
        if (a > pk) pk = a;
        sq += (double)g_cap_buf[i] * (double)g_cap_buf[i];
    }
    *out_peak = pk;
    *out_rms = (g_cap_frames > 0u) ? sqrt(sq / (double)(g_cap_frames * 2u)) : 0.0;
    pthread_mutex_unlock(&g_cap_mu);
}

static void run_shutter_tests(const char *tmpdir) {
    char sock_dir[256], sock_path[320], diag_vdi[320], diag_br[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock_sh", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi.log", tmpdir);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge.log", tmpdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", "/nonexistent/wave_a2_sh_prof.conf", 1);

    int fd_before = count_open_fds();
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
    srv.audio.mock_mode = false;
    srv.audio.fn_mixer_open = mx_open;
    srv.audio.fn_mixer_close = mx_close;
    srv.audio.fn_mixer_get_ctl_by_name = mx_get_ctl;
    srv.audio.fn_mixer_ctl_get_type = mx_get_type;
    srv.audio.fn_mixer_ctl_get_value = mx_get_val;
    srv.audio.fn_mixer_ctl_set_value = mx_set_val;
    srv.audio.fn_mixer_ctl_get_enum_string = mx_get_enum;
    srv.audio.fn_mixer_ctl_set_enum_by_string = mx_set_enum;
    srv.audio.fn_mixer_ctl_get_num_enums = mx_num_enums;
    srv.audio.fn_mixer_ctl_set_array = mx_set_arr;
    srv.audio.smartpa_protected = true;
    srv.audio.dsp_hw_verified = true;
    srv.audio.calr_b = 9732;
    srv.audio.calr_t = 9367;
    srv.audio.fn_pcm_open = sh_pcm_open;
    srv.audio.fn_pcm_is_ready = sh_pcm_is_ready;
    srv.audio.fn_pcm_close = sh_pcm_close;
    srv.audio.fn_pcm_prepare = sh_pcm_prepare;
    srv.audio.fn_pcm_writei = sh_pcm_writei;
    xr_audio_compute_speaker_hw_gains(&srv.audio);

    struct srv_ctx sc = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_loop, &sc) == 0, "start bridge thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc = {0};
    uint32_t dlen = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dlen) == 0, "GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter");

    struct AudioDeviceDescriptorVdi dev = {
        .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = (char *)"speaker",
    };
    struct AudioSampleAttributesVdi attrs = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT, .sampleRate = 48000u,
        .channelCount = 2u, .period = 20u, .frameSize = 4u, .channelLayout = 3u,
    };
    struct IAudioRenderVdi *ren = NULL;
    CHECK(adp->CreateRender(adp, &dev, &attrs, &ren) == 0 && ren != NULL, "CreateRender");
    /* SYSTEM defaultidx=7 (-21.96 dB linear ~ 0.0798) */
    const float sys_idx7_lin = (float)pow(10.0, -21.96 / 20.0);
    CHECK(ren->SetVolume(ren, sys_idx7_lin) == 0, "SetVolume SYSTEM idx=7");

    int16_t burst[1440u * 2u]; /* 30 ms @ 48 kHz */
    fill_shutter_burst(burst, 1440u);

    /* Case 1: RenderFrame(30ms) -> immediate TurnStandbyMode() (no explicit DrainBuffer) */
    pthread_mutex_lock(&g_cap_mu);
    g_cap_frames = 0u;
    pthread_mutex_unlock(&g_cap_mu);
    CHECK(ren->Start(ren) == 0, "case1 Start");
    uint64_t rep = 0u;
    CHECK(ren->RenderFrame(ren, (const int8_t *)burst, (uint32_t)sizeof(burst), &rep) == 0,
          "case1 RenderFrame 30ms burst");
    CHECK(ren->TurnStandbyMode(ren) == 0, "case1 TurnStandbyMode drains short tail then closes");
    size_t nf = 0u; int32_t pk = 0; double rms = 0.0;
    measure_capture(&nf, &pk, &rms);
    CHECK(nf == 1440u, "case1 drained ALL 1440 frames (got %zu)", nf);
    CHECK(pk >= 350 && rms >= 120.0, "case1 non-zero shutter energy intact (pk=%d rms=%.1f)", pk, rms);

    /* Case 2: Cold reopen from standby -> RenderFrame(30ms) -> immediate Stop() */
    pthread_mutex_lock(&g_cap_mu);
    g_cap_frames = 0u;
    pthread_mutex_unlock(&g_cap_mu);
    CHECK(ren->Start(ren) == 0, "case2 cold Start from standby");
    CHECK(ren->RenderFrame(ren, (const int8_t *)burst, (uint32_t)sizeof(burst), &rep) == 0,
          "case2 RenderFrame 30ms burst");
    CHECK(ren->Stop(ren) == 0, "case2 Stop drains short tail then closes");
    measure_capture(&nf, &pk, &rms);
    CHECK(nf == 1440u, "case2 drained ALL 1440 frames on Stop (got %zu)", nf);
    CHECK(pk >= 350 && rms >= 120.0, "case2 non-zero shutter energy intact (pk=%d rms=%.1f)", pk, rms);

    /* Case 3: Short 20ms burst under spk_amp_soft_pending=true MUST NOT overwrite payload */
    pthread_mutex_lock(&g_cap_mu);
    g_cap_frames = 0u;
    pthread_mutex_unlock(&g_cap_mu);
    CHECK(ren->Start(ren) == 0, "case3 Start");
    pthread_mutex_lock(&srv.audio.stream_lock);
    srv.audio.spk_amp_soft_pending = true;
    pthread_mutex_unlock(&srv.audio.stream_lock);
    CHECK(ren->RenderFrame(ren, (const int8_t *)burst, 960u * 4u, &rep) == 0, "case3 RenderFrame 20ms");
    CHECK(ren->TurnStandbyMode(ren) == 0, "case3 TurnStandbyMode");
    measure_capture(&nf, &pk, &rms);
    /* Under spk_amp_soft_pending=true, backend emits 960 zero pre-roll frames first, then ramps
     * amp gain back to 397/389 & 18/18 dB, and THEN writes all 960 shutter frames intact. */
    CHECK(nf == 1920u, "case3 960 zero pre-roll + 960 shutter frames preserved (got %zu)", nf);
    CHECK(pk >= 80 && !srv.audio.spk_amp_soft_pending,
          "case3 non-zero energy preserved and soft ramp cleared (pk=%d rms=%.1f)", pk, rms);
    CHECK(g_pcm_close_cnt >= 3 && g_pcm_open_cnt >= 3,
          "TurnStandbyMode/Stop still closes tinyalsa_pcm for #10B deep sleep (open=%d close=%d)",
          g_pcm_open_cnt, g_pcm_close_cnt);

    CHECK(adp->DestroyRender(adp, ren) == 0, "DestroyRender");
    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter");
    for (uint32_t pi = 0; pi < desc.portsLen; pi++) {
        free(desc.ports[pi].portName);
    }
    free(desc.ports);
    free(desc.adapterName);
    __atomic_store_n(&sc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(&srv);

    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "fd_delta == 0 (%d -> %d)", fd_before, fd_after);
}

int main(void) {
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *home = getenv("HOME");
    char tpl[512];
    if (base_tmp && base_tmp[0]) {
        snprintf(tpl, sizeof(tpl), "%s/wave_a2_sh_XXXXXX", base_tmp);
    } else if (home && home[0]) {
        snprintf(tpl, sizeof(tpl), "%s/.cache/paeonia-tmp/wave_a2_sh_XXXXXX", home);
    } else {
        snprintf(tpl, sizeof(tpl), "/tmp/wave_a2_sh_XXXXXX");
    }
    char *td = mkdtemp(tpl);
    CHECK(td != NULL, "mkdtemp");
    if (td) {
        run_shutter_tests(td);
        char p[640];
        snprintf(p, sizeof(p), "%s/sock_sh/audio.v1", td); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/sock_sh", td); (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/vdi.log", td); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/bridge.log", td); (void)unlink(p);
        (void)rmdir(td);
    }
    printf("[WAVE_A2_P1_4_SHUTTER_DRAIN] passed=%d failed=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
