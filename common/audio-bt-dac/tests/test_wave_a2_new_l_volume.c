/* SPDX-License-Identifier: Apache-2.0
 * test_wave_a2_new_l_volume.c - Wave A2-FIX (R1 hardened) NEW-L end-to-end regression suite:
 *   1. Dynamically parses the REAL bsp/audio-bt-dac/configs/audio_volume_config.xml
 *      (zero hardcoded curve tables).
 *   2. Drives the REAL production VDI -> Sidecar Bridge -> xr_audio_commit_render pipeline
 *      (AudioManagerCreateIfInstance -> LoadAdapter -> CreateRender -> SetVolume -> RenderFrame
 *      -> DrainBuffer -> fn_pcm_writei capture) across 70/73/75/80/86/93/100% speaker volume levels.
 *   3. Verifies worst-case +8.0 dB CS35L43 DSP1 peak -> post-DSP1 Digital PCM Vol 397/389 yields
 *      strictly 0/0 clipping, monotonic RMS growth, and zero brute-force dynamics crushing.
 *   4. Verifies SetVolume NaN / <0 / >1 rejection, SetVolumeWithRamp, browser APP x MUSIC curve
 *      monotonicity from real XML, route-switch volume_q20 preservation, and fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "dijun_speaker_dsp.h"
#include "iaudio_manager_vdi.h"
#include "xr_audio_backend.h"

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PI_D 3.14159265358979323846
#define CS35L43_DSP1_WORST_PEAK_GAIN 2.5118864315095801 /* +8.00 dB */
#define MAX_PTS 32

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

struct curve_pt {
    double idx;
    double db;
};

struct xml_curve {
    struct curve_pt pts[MAX_PTS];
    size_t n;
    int defaultidx;
    int maxidx;
};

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

static double db_to_lin(double db) {
    return pow(10.0, db / 20.0);
}

static double interp_db(const struct xml_curve *c, double idx) {
    if (idx <= c->pts[0].idx) return c->pts[0].db;
    if (idx >= c->pts[c->n - 1u].idx) return c->pts[c->n - 1u].db;
    for (size_t i = 0; i + 1u < c->n; i++) {
        if (idx >= c->pts[i].idx && idx <= c->pts[i + 1u].idx) {
            double t = (idx - c->pts[i].idx) / (c->pts[i + 1u].idx - c->pts[i].idx);
            return c->pts[i].db + t * (c->pts[i + 1u].db - c->pts[i].db);
        }
    }
    return c->pts[c->n - 1u].db;
}

static bool parse_attr_int(const char *line, const char *key, int *out) {
    const char *p = strstr(line, key);
    if (!p) return false;
    p += strlen(key);
    if (*p != '=') return false;
    p++;
    if (*p != '"' && *p != '\'') return false;
    p++;
    char *ep = NULL;
    long v = strtol(p, &ep, 10);
    if (ep == p) return false;
    *out = (int)v;
    return true;
}

static bool load_xml_speaker_curve(const char *xml_path, const char *stream_type, struct xml_curve *out) {
    memset(out, 0, sizeof(*out));
    FILE *fp = fopen(xml_path, "r");
    if (!fp) return false;
    char want_type[64];
    snprintf(want_type, sizeof(want_type), "type=\"%s\"", stream_type);
    char line[512];
    bool in_type = false;
    bool in_spk = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "<volume_type ") != NULL) {
            in_type = (strstr(line, want_type) != NULL);
            in_spk = false;
            if (in_type) {
                (void)parse_attr_int(line, "defaultidx", &out->defaultidx);
                (void)parse_attr_int(line, "maxidx", &out->maxidx);
            }
        } else if (in_type && strstr(line, "</volume_type>") != NULL) {
            break;
        } else if (in_type && strstr(line, "<volumecurve ") != NULL) {
            in_spk = (strstr(line, "deviceClass=\"speaker\"") != NULL);
        } else if (in_type && in_spk && strstr(line, "</volumecurve>") != NULL) {
            break;
        } else if (in_type && in_spk && strstr(line, "<point ") != NULL) {
            int ix = 0, db_x100 = 0;
            if (parse_attr_int(line, "idx", &ix) && parse_attr_int(line, "decibel", &db_x100) &&
                out->n < MAX_PTS) {
                out->pts[out->n].idx = (double)ix;
                out->pts[out->n].db = (double)db_x100 / 100.0;
                out->n++;
            }
        }
    }
    fclose(fp);
    return out->n >= 4u && out->maxidx > 0;
}

/* Mock CS35L43 mixer + PCM capture hooked into real non-mock xr_audio_backend render output */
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
static int g_dummy_mixer = 0x41;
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
static int16_t g_cap_buf[24000u * 2u];
static size_t g_cap_frames = 0u;
static int g_dummy_pcm = 0x5A;

static void *cap_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *cfg) {
    (void)card; (void)dev; (void)flags; (void)cfg;
    return &g_dummy_pcm;
}
static int cap_pcm_is_ready(const void *pcm) { return pcm != NULL; }
static int cap_pcm_close(void *pcm) { (void)pcm; return 0; }
static int cap_pcm_prepare(void *pcm) { (void)pcm; return 0; }
static int cap_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    (void)pcm;
    const int16_t *s16 = (const int16_t *)data;
    pthread_mutex_lock(&g_cap_mu);
    size_t room = 24000u - g_cap_frames;
    size_t take = (frames < room) ? frames : room;
    if (take > 0u) {
        memcpy(g_cap_buf + g_cap_frames * 2u, s16, take * 2u * sizeof(int16_t));
        g_cap_frames += take;
    }
    pthread_mutex_unlock(&g_cap_mu);
    return (int)frames;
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

static void run_vdi_volume_pipeline_test(const char *xml_path, const char *tmpdir) {
    struct xml_curve music_c, app_c;
    CHECK(load_xml_speaker_curve(xml_path, "MUSIC", &music_c), "parse MUSIC/speaker from %s", xml_path);
    CHECK(load_xml_speaker_curve(xml_path, "APP", &app_c), "parse APP/speaker from %s", xml_path);
    CHECK(app_c.defaultidx == 100 && fabs(interp_db(&app_c, 100.0)) < 1e-6,
          "APP defaultidx=100 is 0.00 dB from real XML");

    /* Browser HTML5 audio multiplies real XML MUSIC * APP curve */
    double prev_db = -999.0;
    for (int step = 0; step <= music_c.maxidx; step++) {
        double pct = (step * 100.0) / (double)music_c.maxidx;
        double eff_db = interp_db(&music_c, pct) + interp_db(&app_c, (double)app_c.defaultidx);
        CHECK(eff_db > prev_db, "browser MUSIC*APP step %d monotonic (%.2f > %.2f)", step, eff_db, prev_db);
        prev_db = eff_db;
    }

    CHECK(XR_SPEAKER_B_DIG_VOL_PROTECTED == 397u && XR_SPEAKER_T_DIG_VOL_PROTECTED == 389u,
          "protected digital volumes stay 397/389");
    CHECK(XR_SPEAKER_CAL_AMBIENT_DEFAULT == 25, "CAL_AMBIENT stays 25 degC");

    char sock_dir[256], sock_path[320], diag_vdi[320], diag_br[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock_newl", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi.log", tmpdir);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge.log", tmpdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", "/nonexistent/wave_a2_prof.conf", 1);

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
    srv.audio.fn_pcm_open = cap_pcm_open;
    srv.audio.fn_pcm_is_ready = cap_pcm_is_ready;
    srv.audio.fn_pcm_close = cap_pcm_close;
    srv.audio.fn_pcm_prepare = cap_pcm_prepare;
    srv.audio.fn_pcm_writei = cap_pcm_writei;
    xr_audio_compute_speaker_hw_gains(&srv.audio);

    struct srv_ctx sc = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_loop, &sc) == 0, "start bridge thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc = {0};
    uint32_t dlen = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dlen) == 0 && dlen == 1u, "GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter");

    struct AudioDeviceDescriptorVdi dev = {
        .portId = 0,
        .pins = PIN_VDI_OUT_SPEAKER,
        .desc = (char *)"speaker",
    };
    struct AudioSampleAttributesVdi attrs = {
        .type = AUDIO_VDI_IN_MEDIA,
        .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 48000u,
        .channelCount = 2u,
        .period = 20u,
        .frameSize = 4u,
        .channelLayout = 3u,
    };
    struct IAudioRenderVdi *ren = NULL;
    CHECK(adp->CreateRender(adp, &dev, &attrs, &ren) == 0 && ren != NULL, "CreateRender");

    /* NaN / negative / >1.0 rejection and SetVolumeWithRamp */
    CHECK(ren->SetVolume(ren, NAN) == -EINVAL, "SetVolume rejects NaN");
    CHECK(ren->SetVolume(ren, -0.05f) == -EINVAL, "SetVolume rejects <0");
    CHECK(ren->SetVolume(ren, 1.05f) == -EINVAL, "SetVolume rejects >1");
    CHECK(ren->SetVolumeWithRamp(ren, 0.73f, 20u) == 0, "SetVolumeWithRamp succeeds");
    float got_v = 0.0f;
    CHECK(ren->GetVolume(ren, &got_v) == 0 && fabsf(got_v - 0.73f) < 1e-4f, "GetVolume returns 0.73");
    CHECK(ren->Start(ren) == 0, "render Start");

    const double b_hw_gain = db_to_lin(((double)XR_SPEAKER_B_DIG_VOL_PROTECTED - 409.0) * 0.25);
    const double t_hw_gain = db_to_lin(((double)XR_SPEAKER_T_DIG_VOL_PROTECTED - 409.0) * 0.25);
    static const double test_pcts[] = { 70.0, 73.0, 75.0, 80.0, 86.0, 93.0, 100.0 };
    double rms_70 = 0.0, rms_80 = 0.0, rms_100 = 0.0;

    for (size_t pi = 0; pi < sizeof(test_pcts) / sizeof(test_pcts[0]); pi++) {
        double pct = test_pcts[pi];
        float vol_lin = (float)db_to_lin(interp_db(&music_c, pct));
        CHECK(ren->SetVolume(ren, vol_lin) == 0, "SetVolume pct=%.0f lin=%.4f", pct, vol_lin);

        const size_t frames = 3840u; /* 80 ms */
        int16_t in_pcm[3840u * 2u];
        for (size_t i = 0; i < frames; i++) {
            double t = (double)i / 48000.0;
            double s = sin(2.0 * PI_D * 1000.0 * t);
            int16_t v = (int16_t)llround(s * 32767.0);
            in_pcm[i * 2u + 0u] = v;
            in_pcm[i * 2u + 1u] = v;
        }

        pthread_mutex_lock(&g_cap_mu);
        g_cap_frames = 0u;
        pthread_mutex_unlock(&g_cap_mu);

        uint64_t rep = 0u;
        CHECK(ren->RenderFrame(ren, (const int8_t *)in_pcm, (uint32_t)sizeof(in_pcm), &rep) == 0 &&
              rep == sizeof(in_pcm), "RenderFrame pct=%.0f", pct);
        enum AudioDrainNotifyTypeVdi dt = (enum AudioDrainNotifyTypeVdi)0;
        CHECK(ren->DrainBuffer(ren, &dt) == 0, "DrainBuffer pct=%.0f", pct);

        pthread_mutex_lock(&g_cap_mu);
        size_t n_got = g_cap_frames;
        uint32_t clip_t = 0u, clip_b = 0u;
        double sum_sq_b = 0.0;
        size_t cnt_b = 0u;
        for (size_t i = 0; i < n_got; i++) {
            double post_t = (double)g_cap_buf[i * 2u + 0u] * CS35L43_DSP1_WORST_PEAK_GAIN * t_hw_gain;
            double post_b = (double)g_cap_buf[i * 2u + 1u] * CS35L43_DSP1_WORST_PEAK_GAIN * b_hw_gain;
            if (fabs(post_t) > 32767.0) clip_t++;
            if (fabs(post_b) > 32767.0) clip_b++;
            if (i >= 960u) {
                sum_sq_b += post_b * post_b;
                cnt_b++;
            }
        }
        pthread_mutex_unlock(&g_cap_mu);

        CHECK(n_got == frames, "captured %zu/%zu frames at pct=%.0f", n_got, frames, pct);
        CHECK(clip_t == 0u && clip_b == 0u,
              "zero post-DSP1 clipping at pct=%.0f (clip_t=%u clip_b=%u)", pct, clip_t, clip_b);
        if (cnt_b > 0u) {
            double rms = sqrt(sum_sq_b / (double)cnt_b);
            if (pct == 70.0) rms_70 = rms;
            if (pct == 80.0) rms_80 = rms;
            if (pct == 100.0) rms_100 = rms;
        }
    }
    CHECK(rms_70 > 1500.0, "70%% 1kHz stays audible (rms_70=%.1f)", rms_70);
    CHECK(rms_80 > rms_70 * 1.30, "80%% > 70%% * 1.30 (rms_80=%.1f rms_70=%.1f)", rms_80, rms_70);
    CHECK(rms_100 > rms_80 * 1.40, "100%% > 80%% * 1.40 (rms_100=%.1f rms_80=%.1f)", rms_100, rms_80);

    /* Route switch preserves volume_q20 end-to-end */
    CHECK(ren->SetVolume(ren, 0.735f) == 0, "SetVolume 0.735");
    CHECK(xr_audio_set_route(&srv.audio, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "route -> USB");
    CHECK(xr_audio_set_route(&srv.audio, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "route -> SPEAKER");
    CHECK(srv.audio.streams[0].volume_q20 == 735000u, "volume_q20=735000 preserved across route switches");

    CHECK(ren->Stop(ren) == 0, "render Stop");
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

int main(int argc, char **argv) {
    char default_xml[512];
    const char *xml_path = getenv("DIJUN_AUDIO_VOLUME_XML");
    if (argc > 1 && argv[1][0]) {
        xml_path = argv[1];
    } else if (!xml_path || !xml_path[0]) {
        snprintf(default_xml, sizeof(default_xml), "%s", __FILE__);
        char *sl = strrchr(default_xml, '/');
        if (sl) {
            *sl = '\0';
            strcat(default_xml, "/../configs/audio_volume_config.xml");
            xml_path = default_xml;
        }
    }

    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *home = getenv("HOME");
    char tpl[512];
    if (base_tmp && base_tmp[0]) {
        snprintf(tpl, sizeof(tpl), "%s/wave_a2_newl_XXXXXX", base_tmp);
    } else if (home && home[0]) {
        snprintf(tpl, sizeof(tpl), "%s/.cache/paeonia-tmp/wave_a2_newl_XXXXXX", home);
    } else {
        snprintf(tpl, sizeof(tpl), "/tmp/wave_a2_newl_XXXXXX");
    }
    char *td = mkdtemp(tpl);
    CHECK(td != NULL && xml_path != NULL, "setup tmpdir and XML path");
    if (td && xml_path) {
        run_vdi_volume_pipeline_test(xml_path, td);
        char p[640];
        snprintf(p, sizeof(p), "%s/sock_newl/audio.v1", td); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/sock_newl", td); (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/vdi.log", td); (void)unlink(p);
        snprintf(p, sizeof(p), "%s/bridge.log", td); (void)unlink(p);
        (void)rmdir(td);
    }
    printf("[WAVE_A2_NEW_L] passed=%d failed=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
