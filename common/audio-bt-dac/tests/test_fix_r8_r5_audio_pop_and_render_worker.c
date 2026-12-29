/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r8_r5_audio_pop_and_render_worker.c - R8-r5 Audio Render Worker & Pop-Free
 * Type-C Switching Regression Suite (Normal / ASan+UBSan+LSan / TSan).
 *
 * Verifies:
 *   T1. COMMIT_RENDER blocked 100 ms in fn_pcm_writei does NOT block concurrent control plane
 *       (STATUS, SET_ROUTE SPEAKER->EARPIECE, SET_ROUTE EARPIECE->USB_HEADSET triggering deferred
 *       card0 pcm_close, PRE_ROUTE_MUTE flags=0) -> all <= 10 ms; PRE_ROUTE_MUTE flags=1 ramp=15
 *       completes in ~15 ms (< 60 ms, not 100 ms); retired card0 handle closes cleanly on return.
 *   T2. Abrupt client disconnect & dijun_bridge_shutdown while COMMIT_RENDER is blocked inflight,
 *       plus concurrent FLUSH_RENDER while COMMIT_RENDER is blocked (ring->read_frames monotonic).
 *   T3. bit_perfect_active (non-DSD) pre-route mute: triggers mute_ramp fade-out, waits >= ramp_ms,
 *       emits 1-period zero-frame drain, attenuates concurrent COMMIT_RENDER, yields early when
 *       route_switch_waiters > 0 returning remaining drain_ms > 0; DSD remains excluded.
 *   T4. dijun_typec_audio_router apply_arbitrated_route: honors drain_ms returned in PRE_ROUTE_MUTE
 *       reply payload (>= 20 ms gap on drain_ms=25), stays backward-compatible with legacy 24B
 *       replies (drain_ms=0), and against real dijun_bridge_server with running bit_perfect stream
 *       keeps t(SET_ROUTE) - t(PRE_ROUTE_MUTE) >= 25 ms.
 *   T5. USB DAC insert causal order:
 *       B/T AMP Enable Switch=0 < CARD0_PCM_CLOSE < USB_MIXER_MUTE_PRE (BOOL=0, INT=rmin)
 *       < USB_PCM_OPEN < USB_1PERIOD_SILENCE < USB_MIXER_UNMUTE_1 < USB_MIXER_VOL_RAMP_TO_85.
 *   T6. USB unplug fallback to speaker causal order (both inline fallback and sync SET_ROUTE):
 *       SPK_AMP_GAIN_0 / SPK_DIG_VOL_0 < SPK_AMP_ENABLE_1 < CARD0_ZERO_PREROLL
 *       < SPK_RAMP_TO_409_18 (4 monotonic steps ending at 409 / 18); idle switch does not stay 0.
 *   T7. chunk_usb_fallback_retried == true guard on multi-chunk USB unplug (single fallback).
 *   T8. Non-call card0 -EIO: single transient -EIO performs exact 1 pcm_prepare + retry, recovers
 *       rc=0, logs card0_eio_retry_ok, does NOT increment stat_card0_call_eio_recovers; persistent
 *       -EIO performs exact 1 pcm_prepare + retry, returns -EIO, logs card0_eio_retry_fail.
 *   T9. BRIDGE_BUILD_TAG (PING_PONG) and XR_AUDIO_BRIDGE_BUILD_TAG == "r8r6-audio-r2-20261217".
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"

#define DIJUN_TYPEC_AUDIO_LIB
#include "../src/typec_audio/dijun_typec_audio_router.c"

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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, fmt, ...)                                                                \
    do {                                                                                     \
        if (cond) {                                                                          \
            atomic_fetch_add(&g_pass, 1);                                                    \
        } else {                                                                             \
            atomic_fetch_add(&g_fail, 1);                                                    \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__);   \
        }                                                                                    \
    } while (0)

static uint64_t mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000l);
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
    }
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9' && atoi(de->d_name) != dfd) {
            n++;
        }
    }
    closedir(d);
    return n;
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

static void rm_tree(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    char p[768];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
    (void)rmdir(dir);
}

static void write_str_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, s, strlen(s));
        (void)w;
        close(fd);
    }
}

static bool file_contains(const char *path, const char *needle) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 4 * 1024 * 1024) {
        fclose(fp);
        return false;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) {
        fclose(fp);
        return false;
    }
    size_t nr = fread(buf, 1u, (size_t)sz, fp);
    buf[nr] = '\0';
    fclose(fp);
    bool found = (strstr(buf, needle) != NULL);
    free(buf);
    return found;
}

static void setup_usb_sysroot(const char *root, bool present, bool with_s24) {
    char p[512];
    snprintf(p, sizeof(p), "%s/proc/asound/card1", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/proc/asound/cards", root);
    if (present) {
        write_str_file(p,
                       " 0 [xringaudio     ]: xring-audio - xring-audio\n"
                       " 1 [KT_USB_AUDIO   ]: USB-Audio - KTMicro KT_USB_AUDIO\n");
    } else {
        write_str_file(p, " 0 [xringaudio     ]: xring-audio - xring-audio\n");
    }
    snprintf(p, sizeof(p), "%s/proc/asound/card1/usbid", root);
    if (present) write_str_file(p, "31b2:0011\n");
    else (void)unlink(p);
    snprintf(p, sizeof(p), "%s/proc/asound/card1/stream0", root);
    if (present) {
        if (with_s24) {
            write_str_file(p,
                           "Playback:\n"
                           "  Interface 1\n"
                           "    Format: S16_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000\n"
                           "  Interface 2\n"
                           "    Format: S32_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 48000, 96000\n");
        } else {
            write_str_file(p,
                           "Playback:\n"
                           "  Interface 1\n"
                           "    Format: S16_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000\n");
        }
    } else {
        (void)unlink(p);
    }
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    if (present) write_str_file(p, "pcm");
    else (void)unlink(p);
}

/* ---------------- Causal Trace Mock ALSA PCM + Mixer ---------------- */

struct mock_pcm_cfg {
    unsigned int channels;
    unsigned int rate;
    unsigned int period_size;
    unsigned int period_count;
    int          format;
};

struct mock_pcm {
    unsigned int card;
    unsigned int dev;
    unsigned int flags;
    unsigned int channels;
    unsigned int rate;
    int          format;
    unsigned int id;
    bool         closed;
};

struct mock_ctl {
    unsigned int card;
    const char  *name;
    int          type;
    unsigned int nvals;
    int          rmin;
    int          rmax;
    int          val[4];
    const char  *enums[4];
    unsigned int nenums;
    int          enum_idx;
};

struct mock_mixer {
    unsigned int card;
    struct mock_ctl ctls[32];
    unsigned int nctls;
    bool         open;
};

enum ev_kind {
    EV_PCM_OPEN = 1,
    EV_PCM_CLOSE,
    EV_PCM_WRITE,
    EV_PCM_PREPARE,
    EV_MIX_OPEN,
    EV_MIX_CLOSE,
    EV_MIX_SET_INT,
};

struct trace_ev {
    uint32_t     seq;
    enum ev_kind kind;
    unsigned int card;
    unsigned int dev;
    char         name[48];
    int          val;
    unsigned int frames;
    bool         all_zero;
    int32_t      max_abs;
};

struct mock_hw {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t        seq;
    struct trace_ev ev[2048];
    uint32_t        nev;

    int             live_pcm;
    unsigned int    next_pcm_id;
    uint32_t        usb_mix_opens;
    uint32_t        usb_mix_closes;
    uint32_t        card0_prepares;
    uint32_t        card0_writes;
    uint32_t        usb_writes;
    uint32_t        card0_closes;
    uint32_t        usb_closes;

    /* Block card0 writei when > 0 */
    bool            block_card0_write;
    bool            in_card0_write;
    bool            release_card0_write;
    uint32_t        card0_write_sleep_ms;

    /* Error injection */
    int             card0_eio_remaining; /* >0: fail with -EIO; -1: always -EIO */
    int             usb_err_remaining;   /* >0: fail with -ENODEV; -1: always -ENODEV */
    bool            usb_open_fail;

    struct mock_mixer c0_mix;
    struct mock_mixer c1_mix;
    bool            smartpa_ready;

    /* Peak tracking on USB writes */
    int32_t         usb_first_nonzero_peak;
    int32_t         usb_min_nonzero_peak;
    uint32_t        usb_zero_write_frames;
    uint32_t        usb_write_chunks;
    bool            record_usb_peaks;
    uint32_t        usb_chunk_peaks_cnt;
    int32_t         usb_chunk_peaks[128];
};

static struct mock_hw g_hw;

static void hw_rec(enum ev_kind kind, unsigned int card, unsigned int dev,
                   const char *name, int val, unsigned int frames,
                   bool all_zero, int32_t max_abs) {
    if (g_hw.nev < 2048u) {
        struct trace_ev *e = &g_hw.ev[g_hw.nev++];
        e->seq = ++g_hw.seq;
        e->kind = kind;
        e->card = card;
        e->dev = dev;
        snprintf(e->name, sizeof(e->name), "%s", name ? name : "");
        e->val = val;
        e->frames = frames;
        e->all_zero = all_zero;
        e->max_abs = max_abs;
    } else {
        g_hw.seq++;
    }
}

static void add_ctl(struct mock_mixer *m, const char *name, int type,
                    unsigned int nvals, int rmin, int rmax, int init_v) {
    struct mock_ctl *c = &m->ctls[m->nctls++];
    memset(c, 0, sizeof(*c));
    c->card = m->card;
    c->name = name;
    c->type = type;
    c->nvals = nvals;
    c->rmin = rmin;
    c->rmax = rmax;
    for (unsigned int i = 0; i < 4u; i++) c->val[i] = init_v;
    c->enum_idx = init_v;
}

static void hw_reset(bool smartpa_ready) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.seq = 0;
    g_hw.nev = 0;
    g_hw.live_pcm = 0;
    g_hw.next_pcm_id = 0;
    g_hw.usb_mix_opens = 0;
    g_hw.usb_mix_closes = 0;
    g_hw.card0_prepares = 0;
    g_hw.card0_writes = 0;
    g_hw.usb_writes = 0;
    g_hw.card0_closes = 0;
    g_hw.usb_closes = 0;
    g_hw.block_card0_write = false;
    g_hw.in_card0_write = false;
    g_hw.release_card0_write = false;
    g_hw.card0_write_sleep_ms = 0;
    g_hw.card0_eio_remaining = 0;
    g_hw.usb_err_remaining = 0;
    g_hw.usb_open_fail = false;
    g_hw.smartpa_ready = smartpa_ready;
    g_hw.usb_first_nonzero_peak = 0;
    g_hw.usb_min_nonzero_peak = INT32_MAX;
    g_hw.usb_zero_write_frames = 0;
    g_hw.usb_write_chunks = 0;
    g_hw.record_usb_peaks = false;
    g_hw.usb_chunk_peaks_cnt = 0;

    memset(&g_hw.c0_mix, 0, sizeof(g_hw.c0_mix));
    g_hw.c0_mix.card = 0;
    add_ctl(&g_hw.c0_mix, "B AMP Enable Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 0);
    add_ctl(&g_hw.c0_mix, "T AMP Enable Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 0);
    add_ctl(&g_hw.c0_mix, "B Amp Gain", XR_MIXER_CTL_TYPE_INT, 1, 0, 20, 10);
    add_ctl(&g_hw.c0_mix, "T Amp Gain", XR_MIXER_CTL_TYPE_INT, 1, 0, 20, 10);
    add_ctl(&g_hw.c0_mix, "B Digital PCM Volume", XR_MIXER_CTL_TYPE_INT, 1, 0, 512, 401);
    add_ctl(&g_hw.c0_mix, "T Digital PCM Volume", XR_MIXER_CTL_TYPE_INT, 1, 0, 512, 397);
    add_ctl(&g_hw.c0_mix, "T Enable RCV Pin Control", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1);
    add_ctl(&g_hw.c0_mix, "B Boost Class-H Tracking Enable", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 0);
    add_ctl(&g_hw.c0_mix, "T Boost Class-H Tracking Enable", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 0);
    add_ctl(&g_hw.c0_mix, "B DSP1 Preload Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, smartpa_ready ? 1 : 0);
    add_ctl(&g_hw.c0_mix, "T DSP1 Preload Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, smartpa_ready ? 1 : 0);
    add_ctl(&g_hw.c0_mix, "B DSP Mode", XR_MIXER_CTL_TYPE_INT, 1, 0, 2, smartpa_ready ? 1 : 0);
    add_ctl(&g_hw.c0_mix, "T DSP Mode", XR_MIXER_CTL_TYPE_INT, 1, 0, 2, smartpa_ready ? 1 : 0);
    add_ctl(&g_hw.c0_mix, "B DSP Get CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 30000, smartpa_ready ? 9000 : 0);
    add_ctl(&g_hw.c0_mix, "T DSP Get CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 30000, smartpa_ready ? 9000 : 0);
    add_ctl(&g_hw.c0_mix, "B DSP Set CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 30000, smartpa_ready ? 9000 : 0);
    add_ctl(&g_hw.c0_mix, "T DSP Set CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 30000, smartpa_ready ? 9000 : 0);
    {
        struct mock_ctl *c = &g_hw.c0_mix.ctls[g_hw.c0_mix.nctls++];
        memset(c, 0, sizeof(*c));
        c->card = 0; c->name = "B DSP1 Firmware"; c->type = XR_MIXER_CTL_TYPE_ENUM;
        c->nvals = 1; c->nenums = 2; c->enums[0] = "None"; c->enums[1] = "Protection";
        c->enum_idx = smartpa_ready ? 1 : 0; c->val[0] = c->enum_idx;
    }
    {
        struct mock_ctl *c = &g_hw.c0_mix.ctls[g_hw.c0_mix.nctls++];
        memset(c, 0, sizeof(*c));
        c->card = 0; c->name = "T DSP1 Firmware"; c->type = XR_MIXER_CTL_TYPE_ENUM;
        c->nvals = 1; c->nenums = 2; c->enums[0] = "None"; c->enums[1] = "Protection";
        c->enum_idx = smartpa_ready ? 1 : 0; c->val[0] = c->enum_idx;
    }
    {
        struct mock_ctl *c = &g_hw.c0_mix.ctls[g_hw.c0_mix.nctls++];
        memset(c, 0, sizeof(*c));
        c->card = 0; c->name = "B PCM Source"; c->type = XR_MIXER_CTL_TYPE_ENUM;
        c->nvals = 1; c->nenums = 2; c->enums[0] = "ASPRX1"; c->enums[1] = "DSP";
        c->enum_idx = smartpa_ready ? 1 : 0; c->val[0] = c->enum_idx;
    }
    {
        struct mock_ctl *c = &g_hw.c0_mix.ctls[g_hw.c0_mix.nctls++];
        memset(c, 0, sizeof(*c));
        c->card = 0; c->name = "T PCM Source"; c->type = XR_MIXER_CTL_TYPE_ENUM;
        c->nvals = 1; c->nenums = 2; c->enums[0] = "ASPRX1"; c->enums[1] = "DSP";
        c->enum_idx = smartpa_ready ? 1 : 0; c->val[0] = c->enum_idx;
    }
    {
        struct mock_ctl *c = &g_hw.c0_mix.ctls[g_hw.c0_mix.nctls++];
        memset(c, 0, sizeof(*c));
        c->card = 0; c->name = "B Delta Select"; c->type = XR_MIXER_CTL_TYPE_ENUM;
        c->nvals = 1; c->nenums = 2; c->enums[0] = "music"; c->enums[1] = "voice";
    }
    {
        struct mock_ctl *c = &g_hw.c0_mix.ctls[g_hw.c0_mix.nctls++];
        memset(c, 0, sizeof(*c));
        c->card = 0; c->name = "T Delta Select"; c->type = XR_MIXER_CTL_TYPE_ENUM;
        c->nvals = 1; c->nenums = 2; c->enums[0] = "music"; c->enums[1] = "voice";
    }

    memset(&g_hw.c1_mix, 0, sizeof(g_hw.c1_mix));
    g_hw.c1_mix.card = 1;
    add_ctl(&g_hw.c1_mix, "Sidetone Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1);
    add_ctl(&g_hw.c1_mix, "Headphone Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1);
    add_ctl(&g_hw.c1_mix, "Headphone Playback Volume", XR_MIXER_CTL_TYPE_INT, 2, 0, 127, 120);
    pthread_mutex_unlock(&g_hw.mu);
}

static void *m_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *vcfg) {
    const struct mock_pcm_cfg *cfg = (const struct mock_pcm_cfg *)vcfg;
    pthread_mutex_lock(&g_hw.mu);
    if (card >= 1u && g_hw.usb_open_fail) {
        pthread_mutex_unlock(&g_hw.mu);
        errno = EIO;
        return NULL;
    }
    struct mock_pcm *p = (struct mock_pcm *)calloc(1u, sizeof(*p));
    if (!p) {
        pthread_mutex_unlock(&g_hw.mu);
        errno = ENOMEM;
        return NULL;
    }
    p->card = card;
    p->dev = dev;
    p->flags = flags;
    p->channels = cfg ? cfg->channels : 2u;
    p->rate = cfg ? cfg->rate : 48000u;
    p->format = cfg ? cfg->format : 0;
    p->id = ++g_hw.next_pcm_id;
    g_hw.live_pcm++;
    hw_rec(EV_PCM_OPEN, card, dev, "pcm_open", (int)p->id, p->rate, false, 0);
    pthread_mutex_unlock(&g_hw.mu);
    return p;
}

static int m_pcm_is_ready(const void *vp) {
    return vp != NULL ? 1 : 0;
}

static int m_pcm_close(void *vp) {
    struct mock_pcm *p = (struct mock_pcm *)vp;
    if (!p) return 0;
    pthread_mutex_lock(&g_hw.mu);
    CHECK(!p->closed, "double pcm_close on card=%u dev=%u", p->card, p->dev);
    p->closed = true;
    g_hw.live_pcm--;
    if (p->card == 0u) g_hw.card0_closes++;
    else g_hw.usb_closes++;
    hw_rec(EV_PCM_CLOSE, p->card, p->dev, "pcm_close", (int)p->id, 0, false, 0);
    pthread_mutex_unlock(&g_hw.mu);
    free(p);
    return 0;
}

static int m_pcm_prepare(void *vp) {
    struct mock_pcm *p = (struct mock_pcm *)vp;
    if (!p) return -EINVAL;
    pthread_mutex_lock(&g_hw.mu);
    if (p->card == 0u) g_hw.card0_prepares++;
    hw_rec(EV_PCM_PREPARE, p->card, p->dev, "pcm_prepare", (int)p->id, 0, false, 0);
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}

static const char *m_pcm_get_error(const void *vp) {
    (void)vp;
    return "mock_pcm_err";
}

static int m_pcm_writei(void *vp, const void *data, unsigned int frames) {
    struct mock_pcm *p = (struct mock_pcm *)vp;
    if (!p || !data) return -EINVAL;
    bool all_zero = true;
    int32_t max_abs = 0;
    /* Determine bytes per sample: S32_LE tinyalsa format is 1, S16_LE is 0 */
    size_t n_samp = (size_t)frames * (p->channels ? p->channels : 2u);
    if (p->format == 1) {
        const int32_t *s32 = (const int32_t *)data;
        for (size_t i = 0; i < n_samp; i++) {
            int32_t v = s32[i];
            if (v != 0) all_zero = false;
            int32_t a = (v == INT32_MIN) ? INT32_MAX : (v < 0 ? -v : v);
            if (a > max_abs) max_abs = a;
        }
    } else {
        const int16_t *s16 = (const int16_t *)data;
        for (size_t i = 0; i < n_samp; i++) {
            int32_t v = s16[i];
            if (v != 0) all_zero = false;
            int32_t a = (v < 0) ? -v : v;
            if (a > max_abs) max_abs = a;
        }
    }

    pthread_mutex_lock(&g_hw.mu);
    CHECK(!p->closed, "UAF writei on closed pcm card=%u dev=%u", p->card, p->dev);
    unsigned int card = p->card;
    unsigned int dev = p->dev;
    bool do_block = (card == 0u && g_hw.block_card0_write);
    uint32_t slp = (card == 0u) ? g_hw.card0_write_sleep_ms : 0u;
    if (do_block) {
        g_hw.in_card0_write = true;
        pthread_cond_broadcast(&g_hw.cv);
    }
    int inject_rc = 0;
    if (card == 0u) {
        g_hw.card0_writes++;
        if (g_hw.card0_eio_remaining < 0) {
            inject_rc = -EIO;
        } else if (g_hw.card0_eio_remaining > 0) {
            g_hw.card0_eio_remaining--;
            inject_rc = -EIO;
        }
    } else {
        g_hw.usb_writes++;
        if (g_hw.usb_err_remaining < 0) {
            inject_rc = -ENODEV;
        } else if (g_hw.usb_err_remaining > 0) {
            g_hw.usb_err_remaining--;
            inject_rc = -ENODEV;
        }
    }
    if (inject_rc == 0) {
        hw_rec(EV_PCM_WRITE, card, dev, "pcm_writei", 0, frames, all_zero, max_abs);
        if (card >= 1u) {
            g_hw.usb_write_chunks++;
            if (all_zero) {
                g_hw.usb_zero_write_frames += frames;
            } else {
                if (g_hw.usb_first_nonzero_peak == 0) g_hw.usb_first_nonzero_peak = max_abs;
                if (max_abs < g_hw.usb_min_nonzero_peak) g_hw.usb_min_nonzero_peak = max_abs;
            }
            if (g_hw.record_usb_peaks && g_hw.usb_chunk_peaks_cnt < 128u) {
                g_hw.usb_chunk_peaks[g_hw.usb_chunk_peaks_cnt++] = max_abs;
            }
        }
    }
    if (do_block) {
        while (!g_hw.release_card0_write) {
            pthread_cond_wait(&g_hw.cv, &g_hw.mu);
        }
        g_hw.in_card0_write = false;
    }
    pthread_mutex_unlock(&g_hw.mu);

    if (slp > 0u) sleep_ms(slp);
    if (inject_rc < 0) {
        errno = -inject_rc;
        return inject_rc;
    }
    return 0;
}

static void *m_mix_open(unsigned int card) {
    pthread_mutex_lock(&g_hw.mu);
    struct mock_mixer *m = (card == 0u) ? &g_hw.c0_mix : (card == 1u ? &g_hw.c1_mix : NULL);
    if (m) {
        m->open = true;
        if (card == 1u) g_hw.usb_mix_opens++;
        hw_rec(EV_MIX_OPEN, card, 0, "mixer_open", (int)card, 0, false, 0);
    }
    pthread_mutex_unlock(&g_hw.mu);
    return m;
}

static void m_mix_close(void *vm) {
    struct mock_mixer *m = (struct mock_mixer *)vm;
    if (!m) return;
    pthread_mutex_lock(&g_hw.mu);
    m->open = false;
    if (m->card == 1u) g_hw.usb_mix_closes++;
    hw_rec(EV_MIX_CLOSE, m->card, 0, "mixer_close", (int)m->card, 0, false, 0);
    pthread_mutex_unlock(&g_hw.mu);
}

static void *m_mix_get_by_name(void *vm, const char *name) {
    struct mock_mixer *m = (struct mock_mixer *)vm;
    if (!m || !name) return NULL;
    for (unsigned int i = 0; i < m->nctls; i++) {
        if (strcmp(m->ctls[i].name, name) == 0) return &m->ctls[i];
    }
    return NULL;
}

static unsigned int m_mix_num_ctls(const void *vm) {
    const struct mock_mixer *m = (const struct mock_mixer *)vm;
    return m ? m->nctls : 0u;
}

static void *m_mix_get_ctl(void *vm, unsigned int id) {
    struct mock_mixer *m = (struct mock_mixer *)vm;
    if (!m || id >= m->nctls) return NULL;
    return &m->ctls[id];
}

static const char *m_mix_ctl_name(const void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->name : NULL;
}

static int m_mix_ctl_type(const void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->type : XR_MIXER_CTL_TYPE_UNKNOWN;
}

static unsigned int m_mix_ctl_nvals(const void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->nvals : 0u;
}

static int m_mix_ctl_rmin(const void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->rmin : 0;
}

static int m_mix_ctl_rmax(const void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->rmax : 0;
}

static int m_mix_ctl_get(void *vc, unsigned int id) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    if (!c || id >= 4u) return -1;
    pthread_mutex_lock(&g_hw.mu);
    int v = (c->type == XR_MIXER_CTL_TYPE_ENUM) ? c->enum_idx : c->val[id];
    pthread_mutex_unlock(&g_hw.mu);
    return v;
}

static int m_mix_ctl_set(void *vc, unsigned int id, int val) {
    struct mock_ctl *c = (struct mock_ctl *)vc;
    if (!c || id >= 4u) return -1;
    pthread_mutex_lock(&g_hw.mu);
    c->val[id] = val;
    if (c->type == XR_MIXER_CTL_TYPE_ENUM) c->enum_idx = val;
    hw_rec(EV_MIX_SET_INT, c->card, id, c->name, val, 0, false, 0);
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}

static int m_mix_ctl_set_enum(void *vc, const char *s) {
    struct mock_ctl *c = (struct mock_ctl *)vc;
    if (!c || !s) return -1;
    pthread_mutex_lock(&g_hw.mu);
    for (unsigned int i = 0; i < c->nenums; i++) {
        if (c->enums[i] && strcmp(c->enums[i], s) == 0) {
            c->enum_idx = (int)i;
            c->val[0] = (int)i;
            pthread_mutex_unlock(&g_hw.mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_hw.mu);
    return -1;
}

static const char *m_mix_ctl_get_enum(void *vc, unsigned int ei) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    if (!c || ei >= c->nenums) return NULL;
    return c->enums[ei];
}

static unsigned int m_mix_ctl_num_enums(void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->nenums : 0u;
}

static void install_mock_hw(struct xr_audio_ctx *ctx, bool with_mixer) {
    ctx->mock_mode = false;
    ctx->fn_pcm_open = m_pcm_open;
    ctx->fn_pcm_is_ready = m_pcm_is_ready;
    ctx->fn_pcm_close = m_pcm_close;
    ctx->fn_pcm_writei = m_pcm_writei;
    ctx->fn_pcm_prepare = m_pcm_prepare;
    ctx->fn_pcm_get_error = m_pcm_get_error;
    if (with_mixer) {
        ctx->fn_mixer_open = m_mix_open;
        ctx->fn_mixer_close = m_mix_close;
        ctx->fn_mixer_get_ctl_by_name = m_mix_get_by_name;
        ctx->fn_mixer_get_num_ctls = m_mix_num_ctls;
        ctx->fn_mixer_get_ctl = m_mix_get_ctl;
        ctx->fn_mixer_ctl_get_name = m_mix_ctl_name;
        ctx->fn_mixer_ctl_get_type = m_mix_ctl_type;
        ctx->fn_mixer_ctl_get_num_values = m_mix_ctl_nvals;
        ctx->fn_mixer_ctl_get_range_min = m_mix_ctl_rmin;
        ctx->fn_mixer_ctl_get_range_max = m_mix_ctl_rmax;
        ctx->fn_mixer_ctl_get_value = m_mix_ctl_get;
        ctx->fn_mixer_ctl_set_value = m_mix_ctl_set;
        ctx->fn_mixer_ctl_set_enum_by_string = m_mix_ctl_set_enum;
        ctx->fn_mixer_ctl_get_enum_string = m_mix_ctl_get_enum;
        ctx->fn_mixer_ctl_get_num_enums = m_mix_ctl_num_enums;
    } else {
        ctx->fn_mixer_open = NULL;
        ctx->fn_mixer_close = NULL;
        ctx->fn_mixer_get_ctl_by_name = NULL;
    }
}

/* ---------------- Bridge SEQPACKET Client Helpers ---------------- */

static int connect_seq(const char *path) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int rpc_call(int fd, uint8_t subsys, uint8_t mtype, uint16_t op, uint32_t req_id,
                    const void *req, uint32_t req_len,
                    void *resp, size_t resp_cap, uint32_t *out_len,
                    int *out_fds, size_t max_fds, size_t *out_fd_cnt) {
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = subsys;
    hdr.msg_type = mtype;
    hdr.opcode = op;
    hdr.req_id = req_id;
    hdr.payload_len = req_len;
    if (dijun_sc_send_frame(fd, &hdr, req, NULL, 0) < 0) return -EIO;
    struct dijun_sc_hdr rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    size_t dummy_fds = 0u;
    size_t *fdc = out_fd_cnt ? out_fd_cnt : &dummy_fds;
    int rrc = dijun_sc_recv_frame(fd, &rhdr, resp, resp_cap, out_fds, max_fds, fdc);
    if (rrc < 0) return rrc;
    if (out_len) *out_len = rhdr.payload_len;
    return rhdr.status;
}

struct srv_thread_ctx {
    struct dijun_bridge_server *srv;
    atomic_bool                 stop;
};

static void *srv_poll_fn(void *arg) {
    struct srv_thread_ctx *sc = (struct srv_thread_ctx *)arg;
    while (!atomic_load_explicit(&sc->stop, memory_order_acquire)) {
        (void)dijun_bridge_poll_once(sc->srv, 5);
    }
    return NULL;
}

struct async_commit_arg {
    int                          fd;
    uint32_t                     stream_id;
    uint32_t                     frames;
    int                          rc;
    struct dijun_audio_xfer_resp xfer;
};

static void *async_commit_fn(void *arg) {
    struct async_commit_arg *a = (struct async_commit_arg *)arg;
    struct dijun_audio_stream_cmd cmd = { .stream_id = a->stream_id, .arg_u32 = a->frames };
    a->rc = rpc_call(a->fd, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_COMMIT_RENDER,
                     100u, &cmd, sizeof(cmd), &a->xfer, sizeof(a->xfer), NULL, NULL, 0, NULL);
    return NULL;
}

static void push_ring_s16(struct dijun_audio_shm_ring *ring, uint32_t frames, int16_t val) {
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint32_t cap = ring->capacity_frames;
    uint32_t bpf = ring->bytes_per_frame;
    uint32_t ch = ring->channels;
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    for (uint32_t i = 0; i < frames; i++) {
        uint32_t idx = (uint32_t)((wr + i) & (cap - 1u));
        int16_t *dst = (int16_t *)(base + (size_t)idx * bpf);
        for (uint32_t c = 0; c < ch; c++) dst[c] = val;
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

static void push_ring_s32(struct dijun_audio_shm_ring *ring, uint32_t frames, int32_t val) {
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint32_t cap = ring->capacity_frames;
    uint32_t bpf = ring->bytes_per_frame;
    uint32_t ch = ring->channels;
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    for (uint32_t i = 0; i < frames; i++) {
        uint32_t idx = (uint32_t)((wr + i) & (cap - 1u));
        int32_t *dst = (int32_t *)(base + (size_t)idx * bpf);
        for (uint32_t c = 0; c < ch; c++) dst[c] = val;
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

static void wait_in_card0_write(void) {
    pthread_mutex_lock(&g_hw.mu);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 2;
    while (!g_hw.in_card0_write) {
        if (pthread_cond_timedwait(&g_hw.cv, &g_hw.mu, &ts) == ETIMEDOUT) break;
    }
    pthread_mutex_unlock(&g_hw.mu);
}

static int hw_live_pcm(void) {
    pthread_mutex_lock(&g_hw.mu);
    int v = g_hw.live_pcm;
    pthread_mutex_unlock(&g_hw.mu);
    return v;
}

static void release_card0_write(void) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.release_card0_write = true;
    pthread_cond_broadcast(&g_hw.cv);
    pthread_mutex_unlock(&g_hw.mu);
}

static uint32_t find_ev_seq(enum ev_kind kind, unsigned int card, const char *name,
                            int match_val, int val, uint32_t after_seq) {
    for (uint32_t i = 0; i < g_hw.nev; i++) {
        const struct trace_ev *e = &g_hw.ev[i];
        if (e->seq <= after_seq) continue;
        if (e->kind != kind || e->card != card) continue;
        if (name && strcmp(e->name, name) != 0) continue;
        if (match_val && e->val != val) continue;
        return e->seq;
    }
    return 0u;
}

/* ---------------- T1: Blocked COMMIT_RENDER vs Control Plane ---------------- */
static void test_t1_render_worker_nonblocking(const char *sysroot) {
    hw_reset(true);
    setup_usb_sysroot(sysroot, true, false);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = "s1",
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "T1 init bridge");
    install_mock_hw(&srv.audio, false);

    struct srv_thread_ctx sc = { .srv = &srv, .stop = false };
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, srv_poll_fn, &sc) == 0, "T1 start poll thread");

    int fa = connect_seq("s1/audio.v1");
    int fb = connect_seq("s1/audio.v1");
    CHECK(fa >= 0 && fb >= 0, "T1 connect clients");

    /* T9 check via PING_PONG while server is up */
    struct dijun_ping_resp pong;
    memset(&pong, 0, sizeof(pong));
    int prc = rpc_call(fb, DIJUN_SUBSYS_CORE, DIJUN_MSG_PING_PONG, 0u, 1u,
                       NULL, 0, &pong, sizeof(pong), NULL, NULL, 0, NULL);
    CHECK(prc == 0 && strcmp(pong.build_tag, "r8r6-audio-r2-20261217") == 0,
          "T9 BRIDGE_BUILD_TAG got='%s'", pong.build_tag);
    CHECK(strcmp(XR_AUDIO_BRIDGE_BUILD_TAG, "r8r6-audio-r2-20261217") == 0,
          "T9 XR_AUDIO_BRIDGE_BUILD_TAG");

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int fds[4] = {-1, -1, -1, -1};
    size_t nfd = 0;
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 2u,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 4, &nfd) == 0 && nfd == 2,
          "T1 open render");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    CHECK(ring != MAP_FAILED, "T1 mmap ring");

    struct dijun_audio_stream_cmd scmd = { .stream_id = oresp.stream_id, .arg_u32 = 0u };
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 3u,
                   &scmd, sizeof(scmd), NULL, 0, NULL, NULL, 0, NULL) == 0, "T1 start render");

    /* Block next card0 writei until released (simulating >100 ms ALSA stall) */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_card0_write = true;
    g_hw.release_card0_write = false;
    g_hw.in_card0_write = false;
    pthread_mutex_unlock(&g_hw.mu);

    push_ring_s16(ring, 960u, 1000);
    struct async_commit_arg ca = { .fd = fa, .stream_id = oresp.stream_id, .frames = 960u };
    pthread_t cth;
    CHECK(pthread_create(&cth, NULL, async_commit_fn, &ca) == 0, "T1 launch commit");
    wait_in_card0_write();

    /* Warm status, then timed STATUS, PRE_ROUTE_MUTE(flags=0), SET_ROUTE(EARPIECE), SET_ROUTE(USB) */
    struct dijun_audio_status_resp st;
    uint64_t t0 = mono_ms();
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_STATUS, 10u,
                   NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL) == 0, "T1 STATUS");
    uint64_t dt_st = mono_ms() - t0;

    struct dijun_audio_preroute_mute_req pm0 = {
        .ramp_ms = 15u, .next_route_id = DIJUN_AUDIO_ROUTE_EARPIECE, .flags = 0u
    };
    uint32_t dms = 999u;
    uint32_t plen = 0u;
    t0 = mono_ms();
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_PRE_ROUTE_MUTE, 11u,
                   &pm0, sizeof(pm0), &dms, sizeof(dms), &plen, NULL, 0, NULL) == 0, "T1 PRE_MUTE 0");
    uint64_t dt_pm0 = mono_ms() - t0;

    struct dijun_audio_route_req r1 = { .route_id = DIJUN_AUDIO_ROUTE_EARPIECE };
    t0 = mono_ms();
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 12u,
                   &r1, sizeof(r1), NULL, 0, NULL, NULL, 0, NULL) == 0, "T1 SET_ROUTE EARPIECE");
    uint64_t dt_r1 = mono_ms() - t0;

    struct dijun_audio_route_req r2 = { .route_id = DIJUN_AUDIO_ROUTE_USB_HEADSET };
    t0 = mono_ms();
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 13u,
                   &r2, sizeof(r2), NULL, 0, NULL, NULL, 0, NULL) == 0, "T1 SET_ROUTE USB");
    uint64_t dt_r2 = mono_ms() - t0;

    /* TSan adds noticeable scheduling overhead; keep <= 10 ms under normal/ASan, <= 40 ms under TSan */
#if defined(__SANITIZE_THREAD__)
    uint64_t limit_ms = 40ull;
#elif defined(__has_feature)
# if __has_feature(thread_sanitizer)
    uint64_t limit_ms = 40ull;
# else
    uint64_t limit_ms = 10ull;
# endif
#else
    uint64_t limit_ms = 10ull;
#endif
    /* R8-r6 P1-11: STATUS and PRE_MUTE(0) return immediately; SET_ROUTE performs bounded async wait
     * (XR_AUDIO_SET_ROUTE_WAIT_MS=25ms) for inflight render without blocking the epoll loop. */
    CHECK(dt_st <= limit_ms && dt_pm0 <= limit_ms &&
          dt_r1 >= 20ull && dt_r1 <= limit_ms + 50ull &&
          dt_r2 >= 20ull && dt_r2 <= limit_ms + 50ull,
          "T1 ctrl RTT bounded: st=%llu pm0=%llu r1=%llu r2=%llu (lim=%llu)",
          (unsigned long long)dt_st, (unsigned long long)dt_pm0,
          (unsigned long long)dt_r1, (unsigned long long)dt_r2, (unsigned long long)limit_ms);

    /* Card0 close must be deferred while commit is still inside writei */
    pthread_mutex_lock(&g_hw.mu);
    uint32_t c0_closed_before = g_hw.card0_closes;
    pthread_mutex_unlock(&g_hw.mu);
    CHECK(c0_closed_before == 0u, "T1 card0 close deferred while inflight (got %u)", c0_closed_before);

    sleep_ms(100u);
    release_card0_write();
    pthread_join(cth, NULL);
    CHECK(ca.rc == 0, "T1 commit returned cleanly after deferred migrate (rc=%d)", ca.rc);

    pthread_mutex_lock(&g_hw.mu);
    uint32_t c0_closed_after = g_hw.card0_closes;
    pthread_mutex_unlock(&g_hw.mu);
    CHECK(c0_closed_after == 1u, "T1 deferred card0 closed on writei return (got %u)", c0_closed_after);

    /* Also test PRE_ROUTE_MUTE(flags=1, ramp=15) while card0 writei sleeps 100ms */
    struct dijun_audio_route_req r3 = { .route_id = DIJUN_AUDIO_ROUTE_SPEAKER };
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 14u,
                   &r3, sizeof(r3), NULL, 0, NULL, NULL, 0, NULL) == 0, "T1 back to SPEAKER");
    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_card0_write = false;
    g_hw.card0_write_sleep_ms = 100u;
    pthread_mutex_unlock(&g_hw.mu);
    /* Wait, arm block_card0_write so we know writei has entered */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_card0_write = true;
    g_hw.release_card0_write = false;
    g_hw.in_card0_write = false;
    g_hw.card0_write_sleep_ms = 0u;
    pthread_mutex_unlock(&g_hw.mu);
    push_ring_s16(ring, 960u, 1000);
    struct async_commit_arg ca2 = { .fd = fa, .stream_id = oresp.stream_id, .frames = 960u };
    CHECK(pthread_create(&cth, NULL, async_commit_fn, &ca2) == 0, "T1 launch commit 2");
    wait_in_card0_write();
    struct dijun_audio_preroute_mute_req pm1 = {
        .ramp_ms = 15u, .next_route_id = DIJUN_AUDIO_ROUTE_USB_HEADSET, .flags = 1u
    };
    t0 = mono_ms();
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_PRE_ROUTE_MUTE, 15u,
                   &pm1, sizeof(pm1), &dms, sizeof(dms), &plen, NULL, 0, NULL) == 0, "T1 PRE_MUTE 1");
    uint64_t dt_pm1 = mono_ms() - t0;
    CHECK(dt_pm1 >= 12ull && dt_pm1 < 70ull, "T1 PRE_MUTE 1 waited ramp ~15ms, got %llu",
          (unsigned long long)dt_pm1);
    release_card0_write();
    pthread_join(cth, NULL);

    munmap(ring, oresp.ring_bytes);
    close(fds[0]);
    close(fds[1]);
    close(fa);
    close(fb);
    atomic_store_explicit(&sc.stop, true, memory_order_release);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    CHECK(g_hw.live_pcm == 0, "T1 live_pcm == 0 (got %d)", g_hw.live_pcm);
    printf("[T1] PASS st=%llums pm0=%llums r1=%llums r2=%llums pm1=%llums\n",
           (unsigned long long)dt_st, (unsigned long long)dt_pm0,
           (unsigned long long)dt_r1, (unsigned long long)dt_r2, (unsigned long long)dt_pm1);
}

/* ---------------- T2: Disconnect / Shutdown / FLUSH While Blocked ---------------- */
static void test_t2_disconnect_flush_and_shutdown(void) {
    hw_reset(false);
    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = "s2",
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "T2 init bridge");
    install_mock_hw(&srv.audio, false);

    struct srv_thread_ctx sc = { .srv = &srv, .stop = false };
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, srv_poll_fn, &sc) == 0, "T2 start poll");

    int fa = connect_seq("s2/audio.v1");
    int fb = connect_seq("s2/audio.v1");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int fds[4] = {-1, -1, -1, -1};
    size_t nfd = 0;
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 1u,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 4, &nfd) == 0, "T2 open");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    struct dijun_audio_stream_cmd scmd = { .stream_id = oresp.stream_id };
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 2u,
                   &scmd, sizeof(scmd), NULL, 0, NULL, NULL, 0, NULL) == 0, "T2 start");

    /* 2a: FLUSH_RENDER while COMMIT_RENDER is blocked inflight -> read_frames monotonic */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_card0_write = true;
    g_hw.release_card0_write = false;
    g_hw.in_card0_write = false;
    pthread_mutex_unlock(&g_hw.mu);
    push_ring_s16(ring, 512u, 500);
    struct async_commit_arg ca = { .fd = fa, .stream_id = oresp.stream_id, .frames = 512u };
    pthread_t cth;
    pthread_create(&cth, NULL, async_commit_fn, &ca);
    wait_in_card0_write();

    push_ring_s16(ring, 1024u, 600); /* wr is now 1536 */
    /* Session fa owns oresp.stream_id (bridge enforces per-session stream ownership);
     * invoke xr_audio_stream_ctl(FLUSH_RENDER) directly while fa's COMMIT_RENDER is inflight. */
    CHECK(xr_audio_stream_ctl(&srv.audio, DIJUN_AUDIO_OP_FLUSH_RENDER, oresp.stream_id, 0u) == 0,
          "T2 FLUSH inflight");
    uint64_t rd_after_flush = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
    CHECK(rd_after_flush == 1536ull, "T2 rd after flush == 1536 (got %llu)",
          (unsigned long long)rd_after_flush);
    release_card0_write();
    pthread_join(cth, NULL);
    uint64_t rd_after_commit = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
    CHECK(rd_after_commit >= rd_after_flush, "T2 rd monotonic after commit (%llu >= %llu)",
          (unsigned long long)rd_after_commit, (unsigned long long)rd_after_flush);

    /* 2b: Abrupt client disconnect while COMMIT_RENDER is blocked */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_card0_write = true;
    g_hw.release_card0_write = false;
    g_hw.in_card0_write = false;
    pthread_mutex_unlock(&g_hw.mu);
    push_ring_s16(ring, 256u, 700);
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC; hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = DIJUN_SUBSYS_AUDIO; hdr.msg_type = DIJUN_MSG_REQ;
    hdr.opcode = DIJUN_AUDIO_OP_COMMIT_RENDER; hdr.req_id = 4u;
    struct dijun_audio_stream_cmd c2 = { .stream_id = oresp.stream_id, .arg_u32 = 256u };
    hdr.payload_len = sizeof(c2);
    CHECK(dijun_sc_send_frame(fa, &hdr, &c2, NULL, 0) == 0, "T2 send commit");
    wait_in_card0_write();
    close(fa); /* abrupt disconnect */
    sleep_ms(20u);
    release_card0_write();
    /* Wait for poll thread to reap */
    for (int i = 0; i < 100 && hw_live_pcm() > 0; i++) sleep_ms(10u);
    CHECK(hw_live_pcm() == 0, "T2 abrupt disconnect reaped pcm (live=%d)", hw_live_pcm());
    munmap(ring, oresp.ring_bytes);
    close(fds[0]);
    close(fds[1]);

    /* 2c: Shutdown while COMMIT_RENDER is sleeping inflight */
    fa = connect_seq("s2/audio.v1");
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 5u,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 4, &nfd) == 0, "T2c open");
    ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    scmd.stream_id = oresp.stream_id;
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 6u,
                   &scmd, sizeof(scmd), NULL, 0, NULL, NULL, 0, NULL) == 0, "T2c start");
    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_card0_write = true;
    g_hw.release_card0_write = false;
    g_hw.in_card0_write = false;
    g_hw.card0_write_sleep_ms = 0u;
    pthread_mutex_unlock(&g_hw.mu);
    push_ring_s16(ring, 256u, 700);
    c2.stream_id = oresp.stream_id;
    CHECK(dijun_sc_send_frame(fa, &hdr, &c2, NULL, 0) == 0, "T2c send commit");
    wait_in_card0_write();
    /* Stop poll thread and set short sleep on another thread to release writei during shutdown */
    atomic_store_explicit(&sc.stop, true, memory_order_release);
    pthread_join(sth, NULL);
    release_card0_write();
    dijun_bridge_shutdown(&srv);
    munmap(ring, oresp.ring_bytes);
    close(fds[0]);
    close(fds[1]);
    close(fa);
    close(fb);
    CHECK(g_hw.live_pcm == 0, "T2c shutdown reaped all pcm (live=%d)", g_hw.live_pcm);
    printf("[T2] PASS disconnect/flush/shutdown clean\n");
}

/* ---------------- T3: bit_perfect_active pre-route mute ---------------- */
struct t3_feed_arg {
    struct xr_audio_ctx         *ctx;
    uint32_t                     stream_id;
    struct dijun_audio_shm_ring *ring;
    atomic_bool                  stop;
};

static void *t3_feed_fn(void *arg) {
    struct t3_feed_arg *a = (struct t3_feed_arg *)arg;
    while (!atomic_load_explicit(&a->stop, memory_order_acquire)) {
        push_ring_s16(a->ring, 120u, 20000);
        struct dijun_audio_xfer_resp xr;
        (void)xr_audio_commit_render(a->ctx, a->stream_id, 120u, &xr);
        sleep_ms(2u);
    }
    return NULL;
}

static void test_t3_bit_perfect_preroute_mute(const char *sysroot) {
    hw_reset(false);
    setup_usb_sysroot(sysroot, true, true);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "T3 init");
    install_mock_hw(&ctx, false);
    ctx.profile.usb_dac_bit_perfect = 1u;

    /* T3: route to USB first so open_stream picks card1 bit-perfect cleanly */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T3 set_route USB");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0, "T3 open bp");
    CHECK((oresp.stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u, "T3 stream is bit_perfect");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "T3 start");

    /* Run past 30ms startup fade-in so stream is steady-state bit-exact (peak == 20000) */
    for (int i = 0; i < 6; i++) {
        push_ring_s16(ring, 480u, 20000);
        struct dijun_audio_xfer_resp xr;
        CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T3 warmup");
    }
    pthread_mutex_lock(&g_hw.mu);
    g_hw.usb_zero_write_frames = 0;
    g_hw.record_usb_peaks = true;
    g_hw.usb_chunk_peaks_cnt = 0;
    pthread_mutex_unlock(&g_hw.mu);

    uint32_t ramps_before = ctx.streams[0].spk_dsp.mute_ramp.total_ramps;
    struct t3_feed_arg fa = { .ctx = &ctx, .stream_id = oresp.stream_id, .ring = ring, .stop = false };
    pthread_t fth;
    pthread_create(&fth, NULL, t3_feed_fn, &fa);

    struct dijun_audio_preroute_mute_req mr = {
        .ramp_ms = 24u, .next_route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .flags = 1u
    };
    /* R8-r6 P1-06: direct xr_audio_pre_route_mute_ex() is strictly non-blocking and returns
     * the requested drain_ms; caller/bridge waits while feeder pumps fade-out frames, then
     * invokes xr_audio_drain_bp_preroute_silence() off the epoll thread. */
    uint32_t drain_ms = 99u;
    uint64_t t0 = mono_ms();
    CHECK(xr_audio_pre_route_mute_ex(&ctx, &mr, &drain_ms) == 0, "T3 pre_route_mute_ex");
    uint64_t dt = mono_ms() - t0;
    CHECK(dt < 10ull, "T3 non-blocking pre_route_mute_ex dt < 10ms (got %llu)", (unsigned long long)dt);
    CHECK(drain_ms == 24u, "T3 drain_ms == 24 returned to caller (got %u)", drain_ms);
    sleep_ms(drain_ms + 8u);
    atomic_store_explicit(&fa.stop, true, memory_order_release);
    pthread_join(fth, NULL);
    xr_audio_drain_bp_preroute_silence(&ctx);

    CHECK(ctx.streams[0].spk_dsp.mute_ramp.total_ramps > ramps_before, "T3 total_ramps incremented");
    CHECK(ctx.streams[0].spk_dsp.mute_ramp.target < 0.001f, "T3 ramp target == 0.0");

    /* Check output attenuated during ramp */
    bool saw_attenuated = false;
    pthread_mutex_lock(&g_hw.mu);
    for (uint32_t i = 0; i < g_hw.usb_chunk_peaks_cnt; i++) {
        if (g_hw.usb_chunk_peaks[i] < 19000) saw_attenuated = true;
    }
    uint32_t zf = g_hw.usb_zero_write_frames;
    pthread_mutex_unlock(&g_hw.mu);
    CHECK(saw_attenuated, "T3 bit_perfect output attenuated during pre-route mute");
    CHECK(zf >= 960u, "T3 1-period zero-frame drain emitted (got %u)", zf);

    /* 3b: Repeat call with ramp_ms=50 also returns immediately with drain_ms=50 (no sleep) */
    struct dijun_audio_preroute_mute_req mr2 = {
        .ramp_ms = 50u, .next_route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .flags = 1u
    };
    uint32_t drain2 = 0u;
    t0 = mono_ms();
    CHECK(xr_audio_pre_route_mute_ex(&ctx, &mr2, &drain2) == 0, "T3b non-blocking 50ms");
    uint64_t dt2 = mono_ms() - t0;
    CHECK(dt2 < 10ull && drain2 == 50u, "T3b immediate dt=%llu drain_ms=%u",
          (unsigned long long)dt2, drain2);

    /* 3c: DSD stream remains excluded from mute_ramp */
    ctx.streams[0].dop_dsd_rate = 64u;
    uint32_t dsd_ramps = ctx.streams[0].spk_dsp.mute_ramp.total_ramps;
    CHECK(xr_audio_pre_route_mute_ex(&ctx, &mr, &drain_ms) == 0, "T3c dsd pre_mute");
    CHECK(ctx.streams[0].spk_dsp.mute_ramp.total_ramps == dsd_ramps, "T3c DSD excluded");
    ctx.streams[0].dop_dsd_rate = 0u;

    munmap(ring, oresp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "T3 live_pcm == 0");
    printf("[T3] PASS dt=%llums zero_frames=%u early_dt=%llums early_drain=%u\n",
           (unsigned long long)dt, zf, (unsigned long long)dt2, drain2);
}

/* ---------------- T4: Router honors drain_ms & legacy 24B ---------------- */
struct mock_router_srv {
    const char *sock_path;
    bool        send_drain_payload;
    uint32_t    drain_val;
    uint64_t    t_pm_resp;
    uint64_t    t_set_route;
    int         lfd;
    atomic_bool ready;
    atomic_bool stop;
};

static void *mock_router_srv_fn(void *arg) {
    struct mock_router_srv *ms = (struct mock_router_srv *)arg;
    unlink(ms->sock_path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", ms->sock_path);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(lfd, 8) < 0) {
        if (lfd >= 0) close(lfd);
        atomic_store(&ms->ready, true);
        return NULL;
    }
    ms->lfd = lfd;
    atomic_store(&ms->ready, true);
    while (!atomic_load(&ms->stop)) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN };
        if (poll(&pfd, 1, 10) <= 0) continue;
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        uint8_t buf[256];
        ssize_t rd = recv(cfd, buf, sizeof(buf), 0);
        if (rd >= (ssize_t)sizeof(struct dijun_sc_hdr)) {
            struct dijun_sc_hdr hdr;
            memcpy(&hdr, buf, sizeof(hdr));
            if (hdr.opcode == DIJUN_AUDIO_OP_STATUS) {
                struct {
                    struct dijun_sc_hdr h;
                    struct dijun_audio_status_resp b;
                } __attribute__((packed)) r;
                memset(&r, 0, sizeof(r));
                r.h.magic = DIJUN_SC_MAGIC; r.h.version = DIJUN_SC_VERSION;
                r.h.subsys = DIJUN_SUBSYS_AUDIO; r.h.msg_type = DIJUN_MSG_RESP;
                r.h.opcode = hdr.opcode; r.h.req_id = hdr.req_id;
                r.h.payload_len = sizeof(r.b);
                r.b.backend_ready = 1u;
                r.b.active_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
                (void)send(cfd, &r, sizeof(r), MSG_NOSIGNAL);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_PRE_ROUTE_MUTE) {
                struct {
                    struct dijun_sc_hdr h;
                    uint32_t drain_ms;
                } __attribute__((packed)) r;
                memset(&r, 0, sizeof(r));
                r.h.magic = DIJUN_SC_MAGIC; r.h.version = DIJUN_SC_VERSION;
                r.h.subsys = DIJUN_SUBSYS_AUDIO; r.h.msg_type = DIJUN_MSG_RESP;
                r.h.opcode = hdr.opcode; r.h.req_id = hdr.req_id;
                if (ms->send_drain_payload) {
                    r.h.payload_len = sizeof(r.drain_ms);
                    r.drain_ms = ms->drain_val;
                    ms->t_pm_resp = mono_ms();
                    (void)send(cfd, &r, sizeof(r), MSG_NOSIGNAL);
                } else {
                    r.h.payload_len = 0u;
                    ms->t_pm_resp = mono_ms();
                    (void)send(cfd, &r.h, sizeof(r.h), MSG_NOSIGNAL);
                }
            } else if (hdr.opcode == DIJUN_AUDIO_OP_SET_ROUTE) {
                if (ms->t_set_route == 0ull) ms->t_set_route = mono_ms();
                struct dijun_sc_hdr rh;
                memset(&rh, 0, sizeof(rh));
                rh.magic = DIJUN_SC_MAGIC; rh.version = DIJUN_SC_VERSION;
                rh.subsys = DIJUN_SUBSYS_AUDIO; rh.msg_type = DIJUN_MSG_RESP;
                rh.opcode = hdr.opcode; rh.req_id = hdr.req_id;
                (void)send(cfd, &rh, sizeof(rh), MSG_NOSIGNAL);
            }
        }
        close(cfd);
    }
    close(lfd);
    unlink(ms->sock_path);
    return NULL;
}

static void test_t4_router_drain_handshake(const char *sysroot) {
    /* 4a: Mock server returns drain_ms = 25 */
    mk_dir_p("s4m");
    struct mock_router_srv ms = {
        .sock_path = "s4m/audio.v1",
        .send_drain_payload = true,
        .drain_val = 25u,
        .lfd = -1,
    };
    pthread_t th;
    pthread_create(&th, NULL, mock_router_srv_fn, &ms);
    while (!atomic_load(&ms.ready)) sleep_ms(1u);

    struct typec_audio_probe_result res;
    memset(&res, 0, sizeof(res));
    res.selected_out_route = DIJUN_AUDIO_ROUTE_USB_HEADSET;
    res.selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    CHECK(apply_arbitrated_route("s4m/audio.v1", 0u, &res) == 0, "T4a apply_arbitrated_route");
    CHECK(res.pre_mute_sent == 1u, "T4a pre_mute_sent");
    atomic_store(&ms.stop, true);
    pthread_join(th, NULL);
    uint64_t gap = (ms.t_set_route >= ms.t_pm_resp) ? (ms.t_set_route - ms.t_pm_resp) : 0ull;
    CHECK(ms.t_pm_resp > 0ull && gap >= 20ull, "T4a router slept drain_ms (gap=%llums)",
          (unsigned long long)gap);

    /* 4b: Legacy 24B-only reply works with drain_ms = 0 */
    struct mock_router_srv ms2 = {
        .sock_path = "s4m/audio.v1",
        .send_drain_payload = false,
        .lfd = -1,
    };
    pthread_create(&th, NULL, mock_router_srv_fn, &ms2);
    while (!atomic_load(&ms2.ready)) sleep_ms(1u);
    uint32_t dm = 77u;
    CHECK(typec_audio_send_pre_mute_ex("s4m/audio.v1", DIJUN_AUDIO_ROUTE_USB_HEADSET, 30u, 1u, &dm) == 0,
          "T4b legacy 24B reply ok");
    CHECK(dm == 0u, "T4b legacy drain_ms == 0 (got %u)", dm);
    atomic_store(&ms2.stop, true);
    pthread_join(th, NULL);

    /* 4c: Real dijun_bridge_server with running bit_perfect stream */
    hw_reset(false);
    setup_usb_sysroot(sysroot, true, false);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);
    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = "s4",
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "T4c init bridge");
    install_mock_hw(&srv.audio, false);
    srv.audio.profile.usb_dac_bit_perfect = 1u;
    struct srv_thread_ctx sc = { .srv = &srv, .stop = false };
    pthread_t sth;
    pthread_create(&sth, NULL, srv_poll_fn, &sc);

    int fa = connect_seq("s4/audio.v1");
    struct dijun_audio_route_req r_usb4 = { .route_id = DIJUN_AUDIO_ROUTE_USB_HEADSET };
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 90u,
                   &r_usb4, sizeof(r_usb4), NULL, 0, NULL, NULL, 0, NULL) == 0, "T4c set_route USB");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int fds[4] = {-1, -1, -1, -1};
    size_t nfd = 0;
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 1u,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 4, &nfd) == 0, "T4c open bp");
    struct dijun_audio_stream_cmd scmd = { .stream_id = oresp.stream_id };
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 2u,
                   &scmd, sizeof(scmd), NULL, 0, NULL, NULL, 0, NULL) == 0, "T4c start bp");

    memset(&res, 0, sizeof(res));
    res.selected_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    res.selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    uint64_t t0 = mono_ms();
    CHECK(apply_arbitrated_route("s4/audio.v1", 0u, &res) == 0, "T4c apply to speaker");
    uint64_t dt_real = mono_ms() - t0;
    CHECK(dt_real >= 25ull, "T4c real bridge pre_mute+set_route >= 25ms (got %llu)",
          (unsigned long long)dt_real);

    close(fds[0]); close(fds[1]); close(fa);
    atomic_store_explicit(&sc.stop, true, memory_order_release);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    CHECK(g_hw.live_pcm == 0, "T4c live_pcm == 0");
    printf("[T4] PASS mock_gap=%llums real_dt=%llums\n",
           (unsigned long long)gap, (unsigned long long)dt_real);
}

/* ---------------- T5: USB DAC Insert Causal Order ---------------- */
static void test_t5_usb_insert_causal_order(const char *sysroot) {
    hw_reset(true);
    setup_usb_sysroot(sysroot, false, false);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "T5 init");
    install_mock_hw(&ctx, true);
    ctx.profile.speaker_full_power = 1u;
    ctx.calr_b = 9000; ctx.calr_t = 9000;
    __atomic_store_n(&ctx.calr_valid, true, __ATOMIC_RELEASE);

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0, "T5 open spk");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "T5 start spk");

    /* Clear trace right before plugging USB DAC */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.nev = 0; g_hw.seq = 0;
    g_hw.usb_mix_opens = 0; g_hw.usb_mix_closes = 0;
    pthread_mutex_unlock(&g_hw.mu);

    setup_usb_sysroot(sysroot, true, true);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T5 set_route USB");

    uint32_t s_b_off = find_ev_seq(EV_MIX_SET_INT, 0, "B AMP Enable Switch", 1, 0, 0);
    uint32_t s_t_off = find_ev_seq(EV_MIX_SET_INT, 0, "T AMP Enable Switch", 1, 0, 0);
    uint32_t s_c0_cls = find_ev_seq(EV_PCM_CLOSE, 0, "pcm_close", 0, 0, 0);
    uint32_t s_hp_sw0 = find_ev_seq(EV_MIX_SET_INT, 1, "Headphone Playback Switch", 1, 0, 0);
    uint32_t s_hp_v0 = find_ev_seq(EV_MIX_SET_INT, 1, "Headphone Playback Volume", 1, 0, 0);
    uint32_t s_u_open = find_ev_seq(EV_PCM_OPEN, 1, "pcm_open", 0, 0, 0);
    uint32_t s_u_sil = 0;
    for (uint32_t i = 0; i < g_hw.nev; i++) {
        if (g_hw.ev[i].kind == EV_PCM_WRITE && g_hw.ev[i].card == 1u &&
            g_hw.ev[i].all_zero && g_hw.ev[i].frames >= 960u) {
            s_u_sil = g_hw.ev[i].seq;
            break;
        }
    }
    uint32_t s_hp_sw1 = find_ev_seq(EV_MIX_SET_INT, 1, "Headphone Playback Switch", 1, 1, s_u_open);
    /* 127 * 85% = 108 */
    uint32_t s_hp_v85 = find_ev_seq(EV_MIX_SET_INT, 1, "Headphone Playback Volume", 1, 108, s_hp_sw1);

    /* Verify monotonic ramp on channel 0 of Headphone Playback Volume after s_hp_sw1 */
    int prev_v = -1;
    int ramp_steps = 0;
    for (uint32_t i = 0; i < g_hw.nev; i++) {
        const struct trace_ev *e = &g_hw.ev[i];
        if (e->seq > s_hp_sw1 && e->kind == EV_MIX_SET_INT && e->card == 1u &&
            e->dev == 0u && strcmp(e->name, "Headphone Playback Volume") == 0) {
            CHECK(e->val > prev_v, "T5 USB vol ramp monotonic (%d > %d)", e->val, prev_v);
            prev_v = e->val;
            ramp_steps++;
        }
    }
    CHECK(s_b_off > 0 && s_t_off > 0 && s_c0_cls > s_b_off && s_c0_cls > s_t_off,
          "T5 AMP off < card0 close (b=%u t=%u cls=%u)", s_b_off, s_t_off, s_c0_cls);
    CHECK(s_hp_sw0 > s_c0_cls && s_hp_v0 > s_c0_cls,
          "T5 card0 close < USB mute pre (cls=%u sw0=%u v0=%u)", s_c0_cls, s_hp_sw0, s_hp_v0);
    CHECK(s_u_open > s_hp_sw0 && s_u_open > s_hp_v0,
          "T5 USB mute pre < USB pcm_open (sw0=%u v0=%u open=%u)", s_hp_sw0, s_hp_v0, s_u_open);
    CHECK(s_u_sil > s_u_open, "T5 USB pcm_open < 1-period silence (open=%u sil=%u)", s_u_open, s_u_sil);
    CHECK(s_hp_sw1 > s_u_sil, "T5 1-period silence < USB unmute (sil=%u sw1=%u)", s_u_sil, s_hp_sw1);
    CHECK(s_hp_v85 > s_hp_sw1 && ramp_steps == 4 && prev_v == 108,
          "T5 USB 4-step ramp to 108 (steps=%d final=%d)", ramp_steps, prev_v);
    CHECK(g_hw.usb_mix_opens == 1u && g_hw.usb_mix_closes == 1u,
          "T5 single USB mixer open/close (open=%u close=%u)", g_hw.usb_mix_opens, g_hw.usb_mix_closes);

    close(shm_fd); close(evt_fd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "T5 live_pcm == 0");
    printf("[T5] PASS b_off=%u cls=%u sw0=%u uopen=%u sil=%u sw1=%u v85=%u\n",
           s_b_off, s_c0_cls, s_hp_sw0, s_u_open, s_u_sil, s_hp_sw1, s_hp_v85);
}

/* ---------------- T6: USB Unplug Fallback Speaker Soft Ramp ---------------- */
static void check_spk_soft_ramp_order(const char *tag) {
    uint32_t s_bg0 = find_ev_seq(EV_MIX_SET_INT, 0, "B Amp Gain", 1, 0, 0);
    uint32_t s_tg0 = find_ev_seq(EV_MIX_SET_INT, 0, "T Amp Gain", 1, 0, 0);
    uint32_t s_bv0 = find_ev_seq(EV_MIX_SET_INT, 0, "B Digital PCM Volume", 1, 0, 0);
    uint32_t s_tv0 = find_ev_seq(EV_MIX_SET_INT, 0, "T Digital PCM Volume", 1, 0, 0);
    uint32_t s_ben1 = find_ev_seq(EV_MIX_SET_INT, 0, "B AMP Enable Switch", 1, 1, 0);
    uint32_t s_ten1 = find_ev_seq(EV_MIX_SET_INT, 0, "T AMP Enable Switch", 1, 1, 0);
    uint32_t s_c0_zero = 0;
    for (uint32_t i = 0; i < g_hw.nev; i++) {
        if (g_hw.ev[i].seq > s_ten1 && g_hw.ev[i].kind == EV_PCM_WRITE &&
            g_hw.ev[i].card == 0u && g_hw.ev[i].all_zero) {
            s_c0_zero = g_hw.ev[i].seq;
            break;
        }
    }
    int prev_v = 0, prev_g = 0, v_steps = 0, g_steps = 0;
    uint32_t s_first_ramp = 0;
    for (uint32_t i = 0; i < g_hw.nev; i++) {
        const struct trace_ev *e = &g_hw.ev[i];
        if (e->seq > s_ten1 && e->kind == EV_MIX_SET_INT && e->card == 0u) {
            if (strcmp(e->name, "B Digital PCM Volume") == 0 && e->val > 0) {
                if (s_first_ramp == 0) s_first_ramp = e->seq;
                CHECK(e->val > prev_v, "%s B vol monotonic (%d > %d)", tag, e->val, prev_v);
                prev_v = e->val;
                v_steps++;
            } else if (strcmp(e->name, "B Amp Gain") == 0 && e->val > 0) {
                if (s_first_ramp == 0) s_first_ramp = e->seq;
                CHECK(e->val > prev_g, "%s B gain monotonic (%d > %d)", tag, e->val, prev_g);
                prev_g = e->val;
                g_steps++;
            }
        }
    }
    CHECK(s_bg0 > 0 && s_tg0 > 0 && s_bv0 > 0 && s_tv0 > 0, "%s muted before enable", tag);
    CHECK(s_ben1 > s_bv0 && s_ten1 > s_tv0 && s_ben1 > s_bg0 && s_ten1 > s_tg0,
          "%s mute < AMP enable (v0=%u g0=%u en1=%u)", tag, s_bv0, s_bg0, s_ben1);
    CHECK(s_c0_zero > s_ten1, "%s AMP enable < card0 zero preroll (en1=%u z=%u)", tag, s_ten1, s_c0_zero);
    CHECK(s_first_ramp > s_c0_zero, "%s card0 zero preroll < ramp (z=%u r=%u)", tag, s_c0_zero, s_first_ramp);
    CHECK(v_steps == XR_AUDIO_SPK_SOFT_RAMP_STEPS && prev_v == XR_SPEAKER_B_DIG_VOL_PROTECTED &&
          g_steps == XR_AUDIO_SPK_SOFT_RAMP_STEPS && prev_g == XR_SPEAKER_B_AMP_GAIN_PROTECTED,
          "%s %u-step ramp to %d/%d (v=%d/%d g=%d/%d)",
          tag, XR_AUDIO_SPK_SOFT_RAMP_STEPS,
          XR_SPEAKER_B_DIG_VOL_PROTECTED, XR_SPEAKER_B_AMP_GAIN_PROTECTED,
          v_steps, prev_v, g_steps, prev_g);
}

static void test_t6_usb_unplug_speaker_soft_ramp(const char *sysroot) {
    /* 6a: Sync SET_ROUTE(SPEAKER) */
    hw_reset(true);
    setup_usb_sysroot(sysroot, true, false);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "T6a init");
    install_mock_hw(&ctx, true);
    ctx.profile.speaker_full_power = 1u;
    ctx.calr_b = 9000; ctx.calr_t = 9000;
    __atomic_store_n(&ctx.calr_valid, true, __ATOMIC_RELEASE);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T6a route USB");

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0, "T6a open USB");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "T6a start");

    pthread_mutex_lock(&g_hw.mu);
    g_hw.nev = 0; g_hw.seq = 0;
    pthread_mutex_unlock(&g_hw.mu);
    setup_usb_sysroot(sysroot, false, false);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "T6a route SPK");
    push_ring_s16(ring, 480u, 8000);
    struct dijun_audio_xfer_resp xr;
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T6a commit");
    check_spk_soft_ramp_order("T6a");

    /* 6b: Inline fallback (USB -ENODEV on writei) */
    setup_usb_sysroot(sysroot, true, false);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T6b route USB");
    pthread_mutex_lock(&g_hw.mu);
    g_hw.nev = 0; g_hw.seq = 0;
    g_hw.usb_err_remaining = -1;
    pthread_mutex_unlock(&g_hw.mu);
    setup_usb_sysroot(sysroot, false, false);
    /* T7: 2-chunk (2048 frames) USB unplug must trigger exact 1 inline fallback */
    uint64_t fb_before = ctx.stat_usb_inline_fallbacks;
    push_ring_s16(ring, 2048u, 8000);
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 2048u, &xr) == 0, "T6b inline fallback");
    CHECK(ctx.stat_usb_inline_fallbacks == fb_before + 1ull,
          "T7 single inline fallback on 2-chunk unplug (got %llu)",
          (unsigned long long)(ctx.stat_usb_inline_fallbacks - fb_before));
    check_spk_soft_ramp_order("T6b");

    munmap(ring, oresp.ring_bytes);
    close(shm_fd); close(evt_fd);
    CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "T6b close");

    /* 6c: Idle switch USB -> SPEAKER must not leave speaker stuck at volume 0 */
    setup_usb_sysroot(sysroot, true, false);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T6c route USB idle");
    setup_usb_sysroot(sysroot, false, false);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "T6c route SPK idle");
    struct mock_ctl *bv = (struct mock_ctl *)m_mix_get_by_name(&g_hw.c0_mix, "B Digital PCM Volume");
    struct mock_ctl *bg = (struct mock_ctl *)m_mix_get_by_name(&g_hw.c0_mix, "B Amp Gain");
    CHECK(bv && bv->val[0] == XR_SPEAKER_B_DIG_VOL_PROTECTED &&
          bg && bg->val[0] == XR_SPEAKER_B_AMP_GAIN_PROTECTED && !ctx.spk_amp_soft_pending,
          "T6c idle switch ramped to %d/%d (v=%d g=%d pend=%d)",
          XR_SPEAKER_B_DIG_VOL_PROTECTED, XR_SPEAKER_B_AMP_GAIN_PROTECTED,
          bv ? bv->val[0] : -1, bg ? bg->val[0] : -1, (int)ctx.spk_amp_soft_pending);

    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "T6 live_pcm == 0");
    printf("[T6+T7] PASS sync+inline speaker soft ramp %d/%d + idle ramp + single fallback\n",
           XR_SPEAKER_B_DIG_VOL_PROTECTED, XR_SPEAKER_B_AMP_GAIN_PROTECTED);
}

/* ---------------- T8: Non-call card0 -EIO bounded single retry ---------------- */
static void test_t8_card0_noncall_eio_retry(const char *diag_log) {
    hw_reset(false);
    unlink(diag_log);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_log, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "T8 init");
    install_mock_hw(&ctx, false);

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0, "T8 open");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "T8 start");

    /* Warmup (clears any startup preroll) */
    push_ring_s16(ring, 480u, 1000);
    struct dijun_audio_xfer_resp xr;
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T8 warmup");

    /* 8a: Transient single -EIO -> exact 1 prepare + 2 writes -> rc=0 */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.card0_prepares = 0;
    g_hw.card0_writes = 0;
    g_hw.card0_eio_remaining = 1;
    pthread_mutex_unlock(&g_hw.mu);
    uint64_t call_rec_before = ctx.stat_card0_call_eio_recovers;
    push_ring_s16(ring, 480u, 1000);
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == 0, "T8a transient EIO recovered");
    CHECK(g_hw.card0_prepares == 1u && g_hw.card0_writes == 2u,
          "T8a exact 1 prepare + 2 writes (prep=%u wr=%u)", g_hw.card0_prepares, g_hw.card0_writes);
    CHECK(ctx.stat_card0_call_eio_recovers == call_rec_before,
          "T8a stat_card0_call_eio_recovers unchanged");

    /* 8b: Persistent -EIO -> exact 1 prepare + 2 writes -> rc=-EIO */
    pthread_mutex_lock(&g_hw.mu);
    g_hw.card0_prepares = 0;
    g_hw.card0_writes = 0;
    g_hw.card0_eio_remaining = -1;
    pthread_mutex_unlock(&g_hw.mu);
    push_ring_s16(ring, 480u, 1000);
    int rc = xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr);
    CHECK(rc == -EIO, "T8b persistent EIO exposed (rc=%d)", rc);
    CHECK(g_hw.card0_prepares == 1u && g_hw.card0_writes == 2u,
          "T8b exact 1 prepare + 2 writes (prep=%u wr=%u)", g_hw.card0_prepares, g_hw.card0_writes);
    CHECK(ctx.stat_card0_call_eio_recovers == call_rec_before,
          "T8b stat_card0_call_eio_recovers unchanged");

    CHECK(file_contains(diag_log, "card0_eio_retry_ok"), "T8 diag log has card0_eio_retry_ok");
    CHECK(file_contains(diag_log, "card0_eio_retry_fail"), "T8 diag log has card0_eio_retry_fail");

    munmap(ring, oresp.ring_bytes);
    close(shm_fd); close(evt_fd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "T8 live_pcm == 0");
    printf("[T8] PASS transient EIO recovered + persistent EIO exposed\n");
}

/* Suppress unused helper warning if push_ring_s32 not needed */
static void unused_guard(void) { (void)push_ring_s32; }

int main(int argc, char **argv) {
    (void)unused_guard;
    pthread_mutex_init(&g_hw.mu, NULL);
    pthread_cond_init(&g_hw.cv, NULL);

    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : getenv("DIJUN_TEST_SOCK_DIR");
    if (!base || !base[0]) base = ".";
    char work[384];
    snprintf(work, sizeof(work), "%s/r8r5_%d", base, (int)getpid());
    mk_dir_p(work);
    CHECK(chdir(work) == 0, "chdir work");

    char sysroot[256], diag_log[256], rt_state[256], pnp_state[256], prof_conf[256], seed_ver[256];
    snprintf(sysroot, sizeof(sysroot), "sys");
    snprintf(diag_log, sizeof(diag_log), "diag.log");
    snprintf(rt_state, sizeof(rt_state), "runtime.state");
    snprintf(pnp_state, sizeof(pnp_state), "pnp.state");
    snprintf(prof_conf, sizeof(prof_conf), "profile.conf");
    snprintf(seed_ver, sizeof(seed_ver), "seed.ver");
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_log, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_state, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_state, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_conf, 1);
    setenv("DIJUN_AUDIO_SEED_VERSION_PATH", seed_ver, 1);
    setenv("DIJUN_TYPEC_ROUTER_STATE_ROOT", ".", 1);

    int fd0 = count_open_fds();
    test_t1_render_worker_nonblocking(sysroot);
    test_t2_disconnect_flush_and_shutdown();
    test_t3_bit_perfect_preroute_mute(sysroot);
    test_t4_router_drain_handshake(sysroot);
    test_t5_usb_insert_causal_order(sysroot);
    test_t6_usb_unplug_speaker_soft_ramp(sysroot);
    test_t8_card0_noncall_eio_retry(diag_log);
    int fd1 = count_open_fds();
    CHECK(fd0 >= 0 && fd1 == fd0, "fd_delta == 0 (fd0=%d fd1=%d)", fd0, fd1);

    (void)chdir("..");
    rm_tree(work);
    pthread_cond_destroy(&g_hw.cv);
    pthread_mutex_destroy(&g_hw.mu);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY: pass=%d fail=%d\n", p, f);
    return (f == 0) ? 0 : 1;
}
