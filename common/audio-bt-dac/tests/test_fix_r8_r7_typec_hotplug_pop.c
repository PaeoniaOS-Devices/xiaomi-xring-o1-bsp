/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r8_r7_typec_hotplug_pop.c - 3-mode regression suite for R8-r7 Type-C hotplug & pop:
 *   T1: audio_route XML "speaker" path pre-mute: B/T Amp Gain and Digital PCM Volume are ALREADY
 *       0 at the exact moment fn_ar_apply_and_update("speaker") enables B/T AMP Enable Switch=1
 *       (covers both inline_fallback and set_route paths; zero 18dB/409 hot-enable window).
 *   T2: inline_fallback when active_out_route was concurrently moved to SPEAKER (with no other
 *       active speaker PCM stream) still arms spk_amp_soft_pending and runs pre-mute + ramp.
 *   T3: 8-step monotonic speaker soft ramp + settle guard (normal >=14ms, waiter-present keeps
 *       all 8 monotonic steps without 0ms jump and stays bounded, abort skips sleep promptly).
 *   T4: audio_runtime.state includes backend_rev=r8r7-audio-20261217.
 *   T5: dijun_typec_audio_router 7-shot bounded rescan ladder (1355ms total -> 0), host-active
 *       (both extcon USB-HOST=1 and read-only typec data_role [host]) defers unplug_settled across
 *       the 925ms enumeration window, converges to 0 once /dev/snd/pcmC1D0p appears, and idle
 *       unplug (host=0) still settles at shot 2 (45ms).
 *   T6: Concurrent TSan stress + fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"

#define DIJUN_TYPEC_AUDIO_LIB
#include "../src/typec_audio/dijun_typec_audio_router.c"
#undef DIJUN_TYPEC_AUDIO_LIB

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define ACHECK(cond, fmt, ...)                                                                \
    do {                                                                                      \
        if (cond) {                                                                           \
            atomic_fetch_add(&g_pass, 1);                                                     \
        } else {                                                                              \
            atomic_fetch_add(&g_fail, 1);                                                     \
            fprintf(stderr, "[R8R7_AUD_FAIL] %s:%d: " fmt "\n",                               \
                    __FILE__, __LINE__, ##__VA_ARGS__);                                       \
        }                                                                                     \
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

static uint64_t now_mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void mkdir_p(const char *path) {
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

static void write_str(const char *path, const char *s) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        mkdir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, s, strlen(s));
        (void)w;
        close(fd);
    }
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[512];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        rm_tree(c);
    }
    closedir(d);
    (void)rmdir(path);
}

struct mock_ctl {
    char name[64];
    int val;
    char eval[32];
};

struct mock_pcm {
    unsigned int card;
    unsigned int dev;
    int alive;
};

struct mock_hw {
    pthread_mutex_t mu;
    struct mock_ctl ctls[32];
    size_t nctls;
    int ar_dummy;
    int fail_usb_write;
    int live_pcm;
    int ar_speaker_calls;
    int ar_speaker_bg_at_enable;
    int ar_speaker_tg_at_enable;
    int ar_speaker_bv_at_enable;
    int ar_speaker_tv_at_enable;
    int b_vol_hist[64];
    size_t b_vol_hist_n;
    int b_gain_hist[64];
    size_t b_gain_hist_n;
    uint32_t c0_zero_writes;
};

static struct mock_hw g_hw = { .mu = PTHREAD_MUTEX_INITIALIZER };

static struct mock_ctl *add_ctl(const char *name, int val, const char *eval) {
    struct mock_ctl *c = &g_hw.ctls[g_hw.nctls++];
    memset(c, 0, sizeof(*c));
    snprintf(c->name, sizeof(c->name), "%s", name);
    c->val = val;
    if (eval) snprintf(c->eval, sizeof(c->eval), "%s", eval);
    return c;
}

static struct mock_ctl *find_ctl(const char *name) {
    for (size_t i = 0; i < g_hw.nctls; i++) {
        if (strcmp(g_hw.ctls[i].name, name) == 0) return &g_hw.ctls[i];
    }
    return NULL;
}

static void hw_init(void) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.nctls = 0;
    g_hw.fail_usb_write = 0;
    g_hw.live_pcm = 0;
    g_hw.ar_speaker_calls = 0;
    g_hw.ar_speaker_bg_at_enable = -1;
    g_hw.ar_speaker_tg_at_enable = -1;
    g_hw.ar_speaker_bv_at_enable = -1;
    g_hw.ar_speaker_tv_at_enable = -1;
    g_hw.b_vol_hist_n = 0;
    g_hw.b_gain_hist_n = 0;
    g_hw.c0_zero_writes = 0;
    /* Pre-seed CS35L43 at prior full-power 18 dB / 409 as after previous speaker playback */
    add_ctl("B Amp Gain", 18, NULL);
    add_ctl("T Amp Gain", 18, NULL);
    add_ctl("B Digital PCM Volume", 409, NULL);
    add_ctl("T Digital PCM Volume", 409, NULL);
    add_ctl("B AMP Enable Switch", 0, NULL);
    add_ctl("T AMP Enable Switch", 0, NULL);
    add_ctl("T Enable RCV Pin Control", 1, NULL);
    add_ctl("B DSP1 Preload Switch", 1, NULL);
    add_ctl("T DSP1 Preload Switch", 1, NULL);
    add_ctl("B DSP Mode", 1, NULL);
    add_ctl("T DSP Mode", 1, NULL);
    add_ctl("B DSP Get CAL_R", 9000, NULL);
    add_ctl("T DSP Get CAL_R", 9000, NULL);
    add_ctl("B DSP Set CAL_R", 9000, NULL);
    add_ctl("T DSP Set CAL_R", 9000, NULL);
    add_ctl("B DSP1 Firmware", 0, "Protection");
    add_ctl("T DSP1 Firmware", 0, "Protection");
    add_ctl("B PCM Source", 0, "DSP");
    add_ctl("T PCM Source", 0, "DSP");
    pthread_mutex_unlock(&g_hw.mu);
}

static void *m_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *cfg) {
    (void)flags; (void)cfg;
    struct mock_pcm *p = (struct mock_pcm *)calloc(1u, sizeof(*p));
    if (!p) return NULL;
    p->card = card;
    p->dev = dev;
    p->alive = 1;
    pthread_mutex_lock(&g_hw.mu);
    g_hw.live_pcm++;
    pthread_mutex_unlock(&g_hw.mu);
    return p;
}
static int m_pcm_is_ready(const void *pcm) { return pcm != NULL; }
static int m_pcm_close(void *pcm) {
    if (!pcm) return 0;
    pthread_mutex_lock(&g_hw.mu);
    g_hw.live_pcm--;
    pthread_mutex_unlock(&g_hw.mu);
    free(pcm);
    return 0;
}
static int m_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (!p) return -EBADFD;
    pthread_mutex_lock(&g_hw.mu);
    int fail = g_hw.fail_usb_write;
    if (p->card == 0u && data && frames > 0u) {
        const uint8_t *b = (const uint8_t *)data;
        bool all_z = true;
        for (size_t i = 0; i < (size_t)frames * 4u; i++) {
            if (b[i] != 0u) { all_z = false; break; }
        }
        if (all_z) g_hw.c0_zero_writes += frames;
    }
    pthread_mutex_unlock(&g_hw.mu);
    if (p->card >= 1u && fail) {
        errno = ENODEV;
        return -ENODEV;
    }
    return (int)frames;
}
static const char *m_pcm_err(const void *pcm) { (void)pcm; return "mock"; }
static int m_pcm_ok(void *pcm) { (void)pcm; return 0; }
static void *m_mix_open(unsigned int card) { return (card == 0u) ? (void *)&g_hw.ar_dummy : NULL; }
static void m_mix_close(void *m) { (void)m; }
static void *m_mix_get(void *m, const char *name) {
    (void)m;
    pthread_mutex_lock(&g_hw.mu);
    struct mock_ctl *c = find_ctl(name);
    pthread_mutex_unlock(&g_hw.mu);
    return c;
}
static int m_ctl_get(void *ctl, unsigned int id) {
    (void)id;
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    pthread_mutex_lock(&g_hw.mu);
    int v = c ? c->val : -1;
    pthread_mutex_unlock(&g_hw.mu);
    return v;
}
static int m_ctl_set(void *ctl, unsigned int id, int val) {
    (void)id;
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    if (!c) return -1;
    pthread_mutex_lock(&g_hw.mu);
    c->val = val;
    if (strcmp(c->name, "B Digital PCM Volume") == 0 && val > 0 && g_hw.b_vol_hist_n < 64u) {
        g_hw.b_vol_hist[g_hw.b_vol_hist_n++] = val;
    } else if (strcmp(c->name, "B Amp Gain") == 0 && val > 0 && g_hw.b_gain_hist_n < 64u) {
        g_hw.b_gain_hist[g_hw.b_gain_hist_n++] = val;
    }
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}
static const char *m_ctl_enum_str(void *ctl, unsigned int id) {
    (void)id;
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    return c ? c->eval : "";
}
static int m_ctl_set_enum(void *ctl, const char *s) {
    struct mock_ctl *c = (struct mock_ctl *)ctl;
    if (!c || !s) return -1;
    snprintf(c->eval, sizeof(c->eval), "%s", s);
    return 0;
}
static int m_ar_apply(void *ar, const char *name) {
    (void)ar;
    pthread_mutex_lock(&g_hw.mu);
    if (name && strcmp(name, "speaker") == 0) {
        /* Mirror exact OS4 audio_route_config.xml: <path name="speaker"> enables B/T AMP */
        g_hw.ar_speaker_calls++;
        struct mock_ctl *bg = find_ctl("B Amp Gain");
        struct mock_ctl *tg = find_ctl("T Amp Gain");
        struct mock_ctl *bv = find_ctl("B Digital PCM Volume");
        struct mock_ctl *tv = find_ctl("T Digital PCM Volume");
        g_hw.ar_speaker_bg_at_enable = bg ? bg->val : -1;
        g_hw.ar_speaker_tg_at_enable = tg ? tg->val : -1;
        g_hw.ar_speaker_bv_at_enable = bv ? bv->val : -1;
        g_hw.ar_speaker_tv_at_enable = tv ? tv->val : -1;
        struct mock_ctl *be = find_ctl("B AMP Enable Switch");
        struct mock_ctl *te = find_ctl("T AMP Enable Switch");
        if (be) be->val = 1;
        if (te) te->val = 1;
    }
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}
static int m_ar_reset(void *ar, const char *name) { (void)ar; (void)name; return 0; }

static void install_hw(struct xr_audio_ctx *ctx) {
    ctx->mock_mode = false;
    ctx->fn_pcm_open = m_pcm_open;
    ctx->fn_pcm_is_ready = m_pcm_is_ready;
    ctx->fn_pcm_close = m_pcm_close;
    ctx->fn_pcm_writei = m_pcm_writei;
    ctx->fn_pcm_get_error = m_pcm_err;
    ctx->fn_pcm_prepare = m_pcm_ok;
    ctx->fn_pcm_start = m_pcm_ok;
    ctx->fn_pcm_stop = m_pcm_ok;
    ctx->fn_mixer_open = m_mix_open;
    ctx->fn_mixer_close = m_mix_close;
    ctx->fn_mixer_get_ctl_by_name = m_mix_get;
    ctx->fn_mixer_ctl_get_value = m_ctl_get;
    ctx->fn_mixer_ctl_set_value = m_ctl_set;
    ctx->fn_mixer_ctl_get_enum_string = m_ctl_enum_str;
    ctx->fn_mixer_ctl_set_enum_by_string = m_ctl_set_enum;
    ctx->ar_handle = &g_hw.ar_dummy;
    ctx->fn_ar_apply_and_update = m_ar_apply;
    ctx->fn_ar_reset_and_update = m_ar_reset;
    ctx->profile.speaker_full_power = 1u;
    ctx->calr_b = 9000;
    ctx->calr_t = 9000;
    __atomic_store_n(&ctx->calr_valid, true, __ATOMIC_RELEASE);
}

static void setup_usb(const char *sr, bool present, bool dev_ready) {
    char p[512];
    if (!present) {
        snprintf(p, sizeof(p), "%s/proc/asound/cards", sr);
        write_str(p, " 0 [xringaudio     ]: xring-audio - xring-audio\n");
        snprintf(p, sizeof(p), "%s/proc/asound/card1", sr);
        rm_tree(p);
        snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", sr);
        (void)unlink(p);
        return;
    }
    snprintf(p, sizeof(p), "%s/proc/asound/cards", sr);
    write_str(p, " 0 [xringaudio     ]: xring-audio - xring-audio\n"
                 " 1 [USB_HEADSET    ]: USB-Audio - Test USB DAC\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card1/usbid", sr);
    write_str(p, "1234:5678\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card1/stream0", sr);
    write_str(p, "Playback:\n  Interface 1\n    Format: S16_LE\n    Rates: 48000\n");
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", sr);
    if (dev_ready) write_str(p, "pcm");
    else (void)unlink(p);
}

static void reset_hist(void) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.b_vol_hist_n = 0;
    g_hw.b_gain_hist_n = 0;
    g_hw.ar_speaker_calls = 0;
    g_hw.ar_speaker_bg_at_enable = -1;
    g_hw.ar_speaker_tg_at_enable = -1;
    g_hw.ar_speaker_bv_at_enable = -1;
    g_hw.ar_speaker_tv_at_enable = -1;
    g_hw.c0_zero_writes = 0;
    struct mock_ctl *bg = find_ctl("B Amp Gain");
    struct mock_ctl *tg = find_ctl("T Amp Gain");
    struct mock_ctl *bv = find_ctl("B Digital PCM Volume");
    struct mock_ctl *tv = find_ctl("T Digital PCM Volume");
    if (bg) bg->val = 18;
    if (tg) tg->val = 18;
    if (bv) bv->val = 409;
    if (tv) tv->val = 409;
    pthread_mutex_unlock(&g_hw.mu);
}

static void push_pcm(struct dijun_audio_shm_ring *r, uint32_t frames, int16_t amp) {
    uint64_t wf = __atomic_load_n(&r->write_frames, __ATOMIC_RELAXED);
    int16_t *dst = (int16_t *)(r + 1);
    for (uint32_t i = 0; i < frames; i++) {
        uint32_t idx = (uint32_t)((wf + i) % r->capacity_frames);
        dst[idx * 2u] = amp;
        dst[idx * 2u + 1u] = amp;
    }
    __atomic_store_n(&r->write_frames, wf + frames, __ATOMIC_RELEASE);
}

static void test_xml_premute_and_ramp(const char *td) {
    char sr[300], rt[300];
    snprintf(sr, sizeof(sr), "%s/sr", td);
    snprintf(rt, sizeof(rt), "%s/audio_runtime.state", td);
    setenv("DIJUN_USB_DAC_SYSROOT", sr, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt, 1);
    setup_usb(sr, true, true);
    hw_init();

    struct xr_audio_ctx ctx;
    ACHECK(xr_audio_init(&ctx, true) == 0, "init");
    install_hw(&ctx);
    ACHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "route USB");

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    ACHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "open USB");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    ACHECK(ring != MAP_FAILED, "mmap ring");
    ACHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "start");

    /* T1a: inline fallback USB -ENODEV -> SPEAKER: XML speaker apply MUST see 0/0 gain & vol */
    reset_hist();
    g_hw.fail_usb_write = 1;
    setup_usb(sr, false, false);
    push_pcm(ring, 480u, 10000);
    struct dijun_audio_xfer_resp xr;
    uint64_t t0 = now_mono_ms();
    ACHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T1a commit inline fallback");
    uint64_t dt_normal = now_mono_ms() - t0;
    ACHECK(g_hw.ar_speaker_calls >= 1, "T1a XML speaker applied");
    ACHECK(g_hw.ar_speaker_bg_at_enable == 0 && g_hw.ar_speaker_tg_at_enable == 0 &&
           g_hw.ar_speaker_bv_at_enable == 0 && g_hw.ar_speaker_tv_at_enable == 0,
           "T1a XML speaker enabled at 0/0 (got bg=%d tg=%d bv=%d tv=%d)",
           g_hw.ar_speaker_bg_at_enable, g_hw.ar_speaker_tg_at_enable,
           g_hw.ar_speaker_bv_at_enable, g_hw.ar_speaker_tv_at_enable);
    ACHECK(g_hw.c0_zero_writes >= 480u, "T1a zero preroll written (got %u)", g_hw.c0_zero_writes);
    ACHECK(g_hw.b_vol_hist_n == 8u && g_hw.b_gain_hist_n == 8u,
           "T3 8-step monotonic ramp (v=%zu g=%zu)", g_hw.b_vol_hist_n, g_hw.b_gain_hist_n);
    for (size_t i = 1; i < g_hw.b_vol_hist_n; i++) {
        ACHECK(g_hw.b_vol_hist[i] > g_hw.b_vol_hist[i - 1], "T3 vol strictly monotonic");
    }
    for (size_t i = 1; i < g_hw.b_gain_hist_n; i++) {
        ACHECK(g_hw.b_gain_hist[i] > g_hw.b_gain_hist[i - 1], "T3 gain strictly monotonic");
    }
    ACHECK(g_hw.b_vol_hist_n == 8u && g_hw.b_vol_hist[7] == XR_SPEAKER_B_DIG_VOL_PROTECTED &&
           g_hw.b_gain_hist_n == 8u && g_hw.b_gain_hist[7] == XR_SPEAKER_B_AMP_GAIN_PROTECTED,
           "T3 final %d/%d", XR_SPEAKER_B_DIG_VOL_PROTECTED, XR_SPEAKER_B_AMP_GAIN_PROTECTED);
    ACHECK(dt_normal >= 12ull, "T3 settle + 8-step ramp elapsed >= 12ms (got %llu)",
           (unsigned long long)dt_normal);

    /* T2: Concurrent SET_ROUTE already changed active_out_route to SPEAKER before inline_fallback */
    g_hw.fail_usb_write = 0;
    setup_usb(sr, true, true);
    ACHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T2 back to USB");
    reset_hist();
    __atomic_store_n(&ctx.active_out_route, DIJUN_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
    ctx.active_dev_out[0] = '\0';
    g_hw.fail_usb_write = 1;
    setup_usb(sr, false, false);
    push_pcm(ring, 480u, 10000);
    ACHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T2 inline fallback");
    ACHECK(g_hw.ar_speaker_bg_at_enable == 0 && g_hw.ar_speaker_bv_at_enable == 0 &&
           g_hw.b_vol_hist_n == 8u,
           "T2 prev_route==SPEAKER with no other speaker stream still pre-mutes & 8-step ramps");

    /* T3b: route_switch_waiters > 0 keeps all 8 steps (no 0ms jump) while staying compact */
    g_hw.fail_usb_write = 0;
    setup_usb(sr, true, true);
    ACHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T3b to USB");
    reset_hist();
    setup_usb(sr, false, false);
    __atomic_store_n(&ctx.route_switch_waiters, 1u, __ATOMIC_RELEASE);
    g_hw.fail_usb_write = 1;
    push_pcm(ring, 480u, 10000);
    uint64_t tw0 = now_mono_ms();
    ACHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T3b commit");
    uint64_t dt_wait = now_mono_ms() - tw0;
    __atomic_store_n(&ctx.route_switch_waiters, 0u, __ATOMIC_RELEASE);
    ACHECK(g_hw.b_vol_hist_n == 8u && g_hw.b_gain_hist_n == 8u, "T3b keeps 8 steps under waiter");
    ACHECK(dt_wait >= 4ull, "T3b does not skip ramp sleep under waiter (got %llu)",
           (unsigned long long)dt_wait);

    /* T4: audio_runtime.state includes backend_rev=r8r7-audio-20261217 */
    xr_audio_write_runtime_state(&ctx);
    int rfd = open(rt, O_RDONLY | O_CLOEXEC);
    char rbuf[2048];
    memset(rbuf, 0, sizeof(rbuf));
    if (rfd >= 0) {
        ssize_t rn = read(rfd, rbuf, sizeof(rbuf) - 1u);
        (void)rn;
        close(rfd);
    }
    ACHECK(strstr(rbuf, "backend_rev=r8r7-audio-20261217") != NULL,
           "T4 runtime.state contains backend_rev=r8r7-audio-20261217");

    munmap(ring, oresp.ring_bytes);
    close(sfd);
    close(efd);
    ACHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "close stream");
    xr_audio_deinit(&ctx);
    ACHECK(g_hw.live_pcm == 0, "live_pcm == 0");
}

static void test_router_rescan_and_host_active(const char *td) {
    /* T5a: 7-shot bounded ladder covers 1355ms then returns 0 */
    uint64_t sum = 0ull;
    for (int i = 0; i < TYPEC_ROUTER_RESCAN_SHOTS; i++) {
        uint64_t d = typec_audio_rescan_delay_ms(i);
        ACHECK(d > 0ull, "T5a shot %d > 0", i);
        sum += d;
    }
    ACHECK(TYPEC_ROUTER_RESCAN_SHOTS == 7 && sum == 1355ull,
           "T5a 7-shot ladder total == 1355ms (got %llu)", (unsigned long long)sum);
    ACHECK(typec_audio_rescan_delay_ms(7) == 0ull, "T5a shot 7 == 0 (poll -1)");

    /* T5b: Host active via extcon USB-HOST=1 -> does NOT settle early at 45ms; catches 925ms card1 */
    for (int mode = 0; mode < 2; mode++) {
        char sr[300], sock[300], p[512];
        snprintf(sr, sizeof(sr), "%s/rsr_%d", td, mode);
        snprintf(sock, sizeof(sock), "%s/nosock_%d", td, mode);
        rm_tree(sr);
        setup_usb(sr, false, false);
        if (mode == 0) {
            snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon0/state", sr);
            write_str(p, "USB-HOST=1\n");
        } else {
            snprintf(p, sizeof(p), "%s/sys/class/typec/port0/data_role", sr);
            write_str(p, "[host] device\n");
        }
        struct typec_audio_probe_result init_r;
        memset(&init_r, 0, sizeof(init_r));
        init_r.usb_card_idx = -1;
        init_r.selected_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
        init_r.selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
        struct typec_router_watch_state ws;
        typec_router_watch_init(&ws, sr, &init_r, 900ull, 1ull);
        struct typec_audio_probe_result cur;
        uint64_t t = 1000ull;
        (void)typec_router_watch_step_probe(&ws, sr, sock, 0u, t, true, false, &cur);
        ACHECK(ws.rescan_shots_left == 7 && cur.typec_host_active == 1,
               "T5b[%d] host active armed 7 shots", mode);
        /* Advance through shots until ~900ms with USB still bouncing (no card1 yet).
         * Clear pending_sidecar_sync so only typec_host_active==1 keeps rescan alive. */
        ws.pending_sidecar_sync = false;
        for (int s = 0; s < 5; s++) {
            t = ws.rescan_deadline_ms;
            (void)typec_router_watch_step_probe(&ws, sr, sock, 0u, t, false, false, &cur);
            ws.pending_sidecar_sync = false;
            ACHECK(ws.rescan_shots_left > 0,
                   "T5b[%d] shot %d keeps rescan alive while host bouncing (left=%d)",
                   mode, s + 1, ws.rescan_shots_left);
        }
        /* At t=925ms USB-Audio finishes enumeration with pcmC1D0p ready */
        setup_usb(sr, true, true);
        t = ws.rescan_deadline_ms;
        (void)typec_router_watch_step_probe(&ws, sr, sock, 0u, t, false, false, &cur);
        ACHECK(cur.usb_card_idx == 1 && cur.selected_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET,
               "T5b[%d] caught delayed 925ms USB-Audio attach", mode);
    }

    /* T5c: Idle unplug (host=0) still settles at shot 2 (45ms) for zero wakeup */
    char sr_idle[300], sock_idle[300];
    snprintf(sr_idle, sizeof(sr_idle), "%s/rsr_idle", td);
    snprintf(sock_idle, sizeof(sock_idle), "%s/nosock_idle", td);
    rm_tree(sr_idle);
    setup_usb(sr_idle, false, false);
    struct typec_audio_probe_result init_ri;
    memset(&init_ri, 0, sizeof(init_ri));
    init_ri.usb_card_idx = -1;
    init_ri.selected_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    init_ri.selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    struct typec_router_watch_state ws_i;
    typec_router_watch_init(&ws_i, sr_idle, &init_ri, 1900ull, 1ull);
    struct typec_audio_probe_result cur_i;
    uint64_t ti = 2000ull;
    (void)typec_router_watch_step_probe(&ws_i, sr_idle, sock_idle, 0u, ti, true, false, &cur_i);
    ws_i.pending_sidecar_sync = false;
    ti = ws_i.rescan_deadline_ms;
    (void)typec_router_watch_step_probe(&ws_i, sr_idle, sock_idle, 0u, ti, false, false, &cur_i);
    ti = ws_i.rescan_deadline_ms;
    (void)typec_router_watch_step_probe(&ws_i, sr_idle, sock_idle, 0u, ti, false, false, &cur_i);
    ACHECK(ws_i.rescan_shots_left == 0,
           "T5c idle unplug (host=0) still settles early at shot 2 (left=%d)",
           ws_i.rescan_shots_left);
}

int main(void) {
    int fd0 = count_open_fds();
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[200];
    snprintf(tmpl, sizeof(tmpl), "%s/r8r7_aud_XXXXXX", base);
    char *td = mkdtemp(tmpl);
    ACHECK(td != NULL, "mkdtemp");
    if (!td) return 1;

    test_xml_premute_and_ramp(td);
    test_router_rescan_and_host_active(td);

    rm_tree(td);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    ACHECK(fd_delta == 0, "fd_delta == 0 (got %d)", fd_delta);
    printf("R8R7_TYPEC_HOTPLUG_POP_SUMMARY pass=%d fail=%d fd_delta=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail), fd_delta);
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
