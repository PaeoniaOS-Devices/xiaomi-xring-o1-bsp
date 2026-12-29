/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r8_r6_audio_fixes.c - R8-r6 Audio & Type-C Audit Remediation Regression Suite
 * (Normal / ASan+UBSan+LSan / TSan / GCC FORTIFY=3).
 *
 * Covers:
 *   R1 (P0-3): USB mixer rollback on open failure (incl. S32/S16 fallback) & dual USB stream
 *              -EBUSY leaving active stream 1 mixer completely untouched.
 *   R2 (P1-06): Non-blocking PRE_ROUTE_MUTE via timerfd + render_worker: epoll STATUS/PING RTT
 *               < 5 ms (normal/ASan) while 60 ms mute ramp is active, feeder pumps fade-out
 *               frames + 1-period zero drain, SET_ROUTE & flags=0 preempt cleanly.
 *   R3 (P1-07): USB open/migrate failure restores B/T AMP Enable Switch (and never mutes when
 *               a sibling speaker stream exists); inflight rollback reclaims pinned handle
 *               without -EBUSY; fast SPEAKER->USB->SPEAKER skips pinned dev=1 to avoid -EBUSY.
 *   R4 (P1-08): 8ch S32_LE (bpf=32) with preroll_emitted=0 chunks k_xr_pop_guard_zero[8192]
 *               to <= 256 frames/call (0 OOB reads under ASan) and ramps CS35L43.
 *   R5 (P1-10): spk_amp_soft_pending ramps/clears when only running stream has
 *               tinyalsa_pcm == NULL or dp_bit_exact_active, when inline fallback fails,
 *               and on PAUSE_RENDER / STOP_RENDER.
 *   R6 (P1-11): SET_ROUTE waits for short (8 ms) inflight pcm_writei before toggling PA,
 *               bounds wait on long (120 ms) writei while epoll STATUS stays < 5 ms, and
 *               dijun_bridge_shutdown invokes fn_pcm_stop to unblock stuck writei (< 100 ms).
 *   R7 (P2):    192/384 kHz USB pre-unmute silence writes full period (>=3840 / >=7680 frames);
 *               >64 (72) USB main mixer controls all handled, ramped, rolled back & warned;
 *               dijun_typec_audio_router SOCK_SEQPACKET MSG_TRUNC + exact frame length checks.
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
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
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
#include <sys/wait.h>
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
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__);   \
        }                                                                                    \
    } while (0)

#if defined(__SANITIZE_THREAD__)
# define IS_TSAN 1
#elif defined(__has_feature)
# if __has_feature(thread_sanitizer)
#  define IS_TSAN 1
# else
#  define IS_TSAN 0
# endif
#else
# define IS_TSAN 0
#endif

static uint64_t now_ms(void) {
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void sleep_ms(uint32_t ms) {
    struct timespec ts = { (time_t)(ms / 1000u), (long)((ms % 1000u) * 1000000l) };
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {}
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

static void write_str_file(const char *path, const char *s) {
    FILE *f = fopen(path, "wb");
    if (!f) return;
    (void)fwrite(s, 1, strlen(s), f);
    fclose(f);
}

static bool file_contains(const char *path, const char *needle) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    (void)fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || sz > 4 * 1024 * 1024) {
        fclose(f);
        return false;
    }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) {
        fclose(f);
        return false;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    bool found = (strstr(buf, needle) != NULL);
    free(buf);
    return found;
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[1024];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                rm_tree(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void setup_usb_sysroot_rates(const char *root, bool present, const char *rates_s16, const char *rates_s32) {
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
        char body[1024];
        if (rates_s32 && rates_s32[0]) {
            snprintf(body, sizeof(body),
                     "Playback:\n"
                     "  Interface 1\n"
                     "    Format: S16_LE\n"
                     "    Channels: 2\n"
                     "    Rates: %s\n"
                     "  Interface 2\n"
                     "    Format: S32_LE\n"
                     "    Channels: 2\n"
                     "    Rates: %s\n",
                     rates_s16 ? rates_s16 : "48000", rates_s32);
        } else {
            snprintf(body, sizeof(body),
                     "Playback:\n"
                     "  Interface 1\n"
                     "    Format: S16_LE\n"
                     "    Channels: 2\n"
                     "    Rates: %s\n",
                     rates_s16 ? rates_s16 : "48000");
        }
        write_str_file(p, body);
    } else {
        (void)unlink(p);
    }
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    if (present) write_str_file(p, "pcm");
    else (void)unlink(p);
}

/* ---------------- Mock Hardware ---------------- */

struct mock_pcm {
    unsigned int card;
    unsigned int dev;
    unsigned int channels;
    unsigned int rate;
    unsigned int format;
    bool         closed;
};

struct mock_ctl {
    unsigned int card;
    char         name[64];
    int          type;
    unsigned int nvals;
    int          rmin;
    int          rmax;
    int          val[4];
    const char  *enums[4];
    unsigned int nenums;
};

#define MOCK_MAX_CTLS 280u
struct mock_mixer {
    unsigned int card;
    struct mock_ctl ctls[MOCK_MAX_CTLS];
    unsigned int nctls;
};

static struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    struct mock_mixer c0_mx;
    struct mock_mixer c1_mx;
    bool         has_c1_mx;
    int          live_pcm;
    int          c0_dev_open_cnt[8];
    int          c1_open_cnt;
    bool         enforce_c0_exclusive;
    bool         fail_all_c0_open;
    bool         fail_all_c1_open;
    bool         enforce_c1_single;
    int          c0_open_ebusy_hits;
    int          c0_open_calls;
    int          c1_open_calls;
    uint32_t     c1_mx_opens;
    uint32_t     c1_mx_writes;
    bool         c0_amp_ever_zero;
    bool         block_c0_write;
    bool         release_c0_write;
    bool         in_c0_write;
    uint32_t     c0_write_sleep_ms;
    uint32_t     seq;
    uint32_t     seq_c0_write_exit;
    uint32_t     seq_c0_amp_set;
    uint32_t     pcm_stop_calls;
    bool         stop_ignores_write;
    bool         block_c0_stop;
    bool         in_c0_stop;
    bool         release_c0_stop;
    void        *pinned_stop_pcm;
    bool         saw_close_while_in_stop;
    uint32_t     c1_zero_frames;
    uint32_t     c0_zero_frames;
    uint32_t     max_write_bytes;
    bool         touch_every_write_byte;
    uint32_t     force_write_bpf;
    bool         record_c1_peaks;
    uint32_t     c1_peak_cnt;
    uint16_t     c1_peaks[256];
    bool         c1_write_fail_enodev;
    struct xr_audio_ctx *check_unlocked_ctx;
    bool         saw_stream_lock_held_in_write;
} g_hw;

static uint32_t next_seq_locked(void) { return ++g_hw.seq; }

static void add_ctl(struct mock_mixer *mx, const char *name, int type,
                    unsigned int nvals, int rmin, int rmax, int v0, int v1) {
    if (mx->nctls >= MOCK_MAX_CTLS) return;
    struct mock_ctl *c = &mx->ctls[mx->nctls++];
    memset(c, 0, sizeof(*c));
    c->card = mx->card;
    snprintf(c->name, sizeof(c->name), "%s", name);
    c->type = type;
    c->nvals = nvals;
    c->rmin = rmin;
    c->rmax = rmax;
    c->val[0] = v0;
    c->val[1] = v1;
}

static struct mock_ctl *find_ctl_locked(struct mock_mixer *mx, const char *name) {
    for (unsigned int i = 0; i < mx->nctls; i++) {
        if (strcmp(mx->ctls[i].name, name) == 0) return &mx->ctls[i];
    }
    return NULL;
}

static int get_ctl_val(unsigned int card, const char *name, unsigned int vi) {
    pthread_mutex_lock(&g_hw.mu);
    struct mock_mixer *mx = (card == 0u) ? &g_hw.c0_mx : &g_hw.c1_mx;
    struct mock_ctl *c = find_ctl_locked(mx, name);
    int v = (c && vi < 4u) ? c->val[vi] : -9999;
    pthread_mutex_unlock(&g_hw.mu);
    return v;
}

static void hw_reset(bool with_c1_mx) {
    pthread_mutex_lock(&g_hw.mu);
    memset(&g_hw.c0_mx, 0, sizeof(g_hw.c0_mx));
    memset(&g_hw.c1_mx, 0, sizeof(g_hw.c1_mx));
    g_hw.c0_mx.card = 0u;
    g_hw.c1_mx.card = 1u;
    g_hw.has_c1_mx = with_c1_mx;
    g_hw.live_pcm = 0;
    memset(g_hw.c0_dev_open_cnt, 0, sizeof(g_hw.c0_dev_open_cnt));
    g_hw.c1_open_cnt = 0;
    g_hw.enforce_c0_exclusive = false;
    g_hw.fail_all_c0_open = false;
    g_hw.fail_all_c1_open = false;
    g_hw.enforce_c1_single = false;
    g_hw.c0_open_ebusy_hits = 0;
    g_hw.c0_open_calls = 0;
    g_hw.c1_open_calls = 0;
    g_hw.c1_mx_opens = 0;
    g_hw.c1_mx_writes = 0;
    g_hw.c0_amp_ever_zero = false;
    g_hw.block_c0_write = false;
    g_hw.release_c0_write = false;
    g_hw.in_c0_write = false;
    g_hw.c0_write_sleep_ms = 0;
    g_hw.seq = 0;
    g_hw.seq_c0_write_exit = 0;
    g_hw.seq_c0_amp_set = 0;
    g_hw.pcm_stop_calls = 0;
    g_hw.stop_ignores_write = false;
    g_hw.block_c0_stop = false;
    g_hw.in_c0_stop = false;
    g_hw.release_c0_stop = false;
    g_hw.pinned_stop_pcm = NULL;
    g_hw.saw_close_while_in_stop = false;
    g_hw.c1_zero_frames = 0;
    g_hw.c0_zero_frames = 0;
    g_hw.max_write_bytes = 0;
    g_hw.touch_every_write_byte = false;
    g_hw.force_write_bpf = 0;
    g_hw.record_c1_peaks = false;
    g_hw.c1_peak_cnt = 0;
    g_hw.c1_write_fail_enodev = false;
    g_hw.check_unlocked_ctx = NULL;
    g_hw.saw_stream_lock_held_in_write = false;

    /* Card 0 CS35L43 controls (Halo DSP verified) */
    add_ctl(&g_hw.c0_mx, "B DSP1 Preload Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1, 0);
    add_ctl(&g_hw.c0_mx, "T DSP1 Preload Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1, 0);
    add_ctl(&g_hw.c0_mx, "B DSP Mode", XR_MIXER_CTL_TYPE_INT, 1, 0, 2, 1, 0);
    add_ctl(&g_hw.c0_mx, "T DSP Mode", XR_MIXER_CTL_TYPE_INT, 1, 0, 2, 1, 0);
    add_ctl(&g_hw.c0_mx, "B DSP Get CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 20000, 9000, 0);
    add_ctl(&g_hw.c0_mx, "T DSP Get CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 20000, 9000, 0);
    add_ctl(&g_hw.c0_mx, "B DSP Set CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 20000, 9000, 0);
    add_ctl(&g_hw.c0_mx, "T DSP Set CAL_R", XR_MIXER_CTL_TYPE_INT, 1, 0, 20000, 9000, 0);
    add_ctl(&g_hw.c0_mx, "B Amp Gain", XR_MIXER_CTL_TYPE_INT, 1, 0, 18, 18, 0);
    add_ctl(&g_hw.c0_mx, "T Amp Gain", XR_MIXER_CTL_TYPE_INT, 1, 0, 18, 18, 0);
    add_ctl(&g_hw.c0_mx, "B Digital PCM Volume", XR_MIXER_CTL_TYPE_INT, 1, 0, 409, 409, 0);
    add_ctl(&g_hw.c0_mx, "T Digital PCM Volume", XR_MIXER_CTL_TYPE_INT, 1, 0, 409, 409, 0);
    add_ctl(&g_hw.c0_mx, "T Enable RCV Pin Control", XR_MIXER_CTL_TYPE_INT, 1, 0, 1, 1, 0);
    add_ctl(&g_hw.c0_mx, "B AMP Enable Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1, 0);
    add_ctl(&g_hw.c0_mx, "T AMP Enable Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1, 0);
    struct mock_ctl *c;
    add_ctl(&g_hw.c0_mx, "B DSP1 Firmware", XR_MIXER_CTL_TYPE_ENUM, 1, 0, 1, 0, 0);
    c = &g_hw.c0_mx.ctls[g_hw.c0_mx.nctls - 1]; c->enums[0] = "Protection"; c->nenums = 1;
    add_ctl(&g_hw.c0_mx, "T DSP1 Firmware", XR_MIXER_CTL_TYPE_ENUM, 1, 0, 1, 0, 0);
    c = &g_hw.c0_mx.ctls[g_hw.c0_mx.nctls - 1]; c->enums[0] = "Protection"; c->nenums = 1;
    add_ctl(&g_hw.c0_mx, "B PCM Source", XR_MIXER_CTL_TYPE_ENUM, 1, 0, 1, 0, 0);
    c = &g_hw.c0_mx.ctls[g_hw.c0_mx.nctls - 1]; c->enums[0] = "DSP"; c->enums[1] = "ASPRX1"; c->nenums = 2;
    add_ctl(&g_hw.c0_mx, "T PCM Source", XR_MIXER_CTL_TYPE_ENUM, 1, 0, 1, 0, 0);
    c = &g_hw.c0_mx.ctls[g_hw.c0_mx.nctls - 1]; c->enums[0] = "DSP"; c->enums[1] = "ASPRX1"; c->nenums = 2;

    if (with_c1_mx) {
        add_ctl(&g_hw.c1_mx, "Headphone Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1, 0);
        add_ctl(&g_hw.c1_mx, "Headphone Playback Volume", XR_MIXER_CTL_TYPE_INT, 2, 0, 127, 73, 91);
        add_ctl(&g_hw.c1_mx, "Sidetone Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1, 0, 1, 1, 0);
        add_ctl(&g_hw.c1_mx, "Mic Sidetone Volume", XR_MIXER_CTL_TYPE_INT, 1, -20, 40, 12, 0);
        add_ctl(&g_hw.c1_mx, "Loopback Source", XR_MIXER_CTL_TYPE_ENUM, 1, 0, 2, 1, 0);
        c = &g_hw.c1_mx.ctls[g_hw.c1_mx.nctls - 1];
        c->enums[0] = "Off"; c->enums[1] = "Mic"; c->enums[2] = "Line"; c->nenums = 3;
    }
    pthread_mutex_unlock(&g_hw.mu);
}

static void *m_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *vcfg) {
    (void)flags;
    const struct tinyalsa_pcm_config *cfg = (const struct tinyalsa_pcm_config *)vcfg;
    pthread_mutex_lock(&g_hw.mu);
    if (card == 0u) {
        g_hw.c0_open_calls++;
        if (g_hw.fail_all_c0_open) {
            g_hw.c0_open_ebusy_hits++;
            pthread_mutex_unlock(&g_hw.mu);
            errno = EBUSY;
            return NULL;
        }
        if (g_hw.enforce_c0_exclusive && dev < 8u && g_hw.c0_dev_open_cnt[dev] > 0) {
            g_hw.c0_open_ebusy_hits++;
            pthread_mutex_unlock(&g_hw.mu);
            errno = EBUSY;
            return NULL;
        }
    } else if (card == 1u) {
        g_hw.c1_open_calls++;
        if (g_hw.fail_all_c1_open || (g_hw.enforce_c1_single && g_hw.c1_open_cnt > 0)) {
            pthread_mutex_unlock(&g_hw.mu);
            errno = EBUSY;
            return NULL;
        }
    }
    struct mock_pcm *p = (struct mock_pcm *)calloc(1u, sizeof(*p));
    p->card = card;
    p->dev = dev;
    p->channels = cfg ? cfg->channels : 2u;
    p->rate = cfg ? cfg->rate : 48000u;
    p->format = cfg ? cfg->format : TINYALSA_PCM_FORMAT_S16;
    g_hw.live_pcm++;
    if (card == 0u && dev < 8u) g_hw.c0_dev_open_cnt[dev]++;
    if (card == 1u) g_hw.c1_open_cnt++;
    pthread_mutex_unlock(&g_hw.mu);
    return p;
}

static int m_pcm_is_ready(const void *vp) {
    const struct mock_pcm *p = (const struct mock_pcm *)vp;
    return (p && !p->closed) ? 1 : 0;
}

static int m_pcm_close(void *vp) {
    struct mock_pcm *p = (struct mock_pcm *)vp;
    if (!p) return 0;
    pthread_mutex_lock(&g_hw.mu);
    if (g_hw.in_c0_stop && vp == g_hw.pinned_stop_pcm)
        g_hw.saw_close_while_in_stop = true;
    p->closed = true;
    g_hw.live_pcm--;
    if (p->card == 0u && p->dev < 8u && g_hw.c0_dev_open_cnt[p->dev] > 0) g_hw.c0_dev_open_cnt[p->dev]--;
    if (p->card == 1u && g_hw.c1_open_cnt > 0) g_hw.c1_open_cnt--;
    pthread_mutex_unlock(&g_hw.mu);
    free(p);
    return 0;
}

static int m_pcm_stop(void *vp) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.pcm_stop_calls++;
    if (!g_hw.stop_ignores_write) {
        g_hw.release_c0_write = true;
        pthread_cond_broadcast(&g_hw.cv);
    }
    if (g_hw.block_c0_stop) {
        g_hw.in_c0_stop = true;
        pthread_cond_broadcast(&g_hw.cv);
        while (!g_hw.release_c0_stop) {
            pthread_cond_wait(&g_hw.cv, &g_hw.mu);
        }
        if (vp && !g_hw.saw_close_while_in_stop && ((struct mock_pcm *)vp)->closed)
            g_hw.saw_close_while_in_stop = true;
        g_hw.in_c0_stop = false;
        pthread_cond_broadcast(&g_hw.cv);
    }
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}

static int m_pcm_prepare(void *vp) { (void)vp; return 0; }
static const char *m_pcm_get_error(const void *vp) { (void)vp; return "mock_err"; }

static int m_pcm_writei(void *vp, const void *data, unsigned int frames) {
    struct mock_pcm *p = (struct mock_pcm *)vp;
    if (!p) return -EINVAL;
    pthread_mutex_lock(&g_hw.mu);
    struct xr_audio_ctx *chk = g_hw.check_unlocked_ctx;
    uint32_t bpf = g_hw.force_write_bpf;
    if (bpf == 0u) {
        uint32_t bps = (p->format == TINYALSA_PCM_FORMAT_S32 || p->format == TINYALSA_PCM_FORMAT_S24_LE)
                           ? 4u
                           : ((p->format == TINYALSA_PCM_FORMAT_S24_3LE) ? 3u : 2u);
        bpf = p->channels * bps;
    }
    bool touch = g_hw.touch_every_write_byte;
    bool rec_peaks = (p->card == 1u && g_hw.record_c1_peaks);
    bool fail_enodev = (p->card == 1u && g_hw.c1_write_fail_enodev);
    bool should_block = (p->card == 0u && g_hw.block_c0_write);
    uint32_t slp = (p->card == 0u) ? g_hw.c0_write_sleep_ms : 0u;
    if (frames * bpf > g_hw.max_write_bytes) g_hw.max_write_bytes = frames * bpf;
    pthread_mutex_unlock(&g_hw.mu);

    if (chk) {
        if (pthread_mutex_trylock(&chk->stream_lock) == 0) {
            pthread_mutex_unlock(&chk->stream_lock);
        } else {
            pthread_mutex_lock(&g_hw.mu);
            g_hw.saw_stream_lock_held_in_write = true;
            pthread_mutex_unlock(&g_hw.mu);
        }
    }

    size_t nbytes = (size_t)frames * bpf;
    bool all_zero = true;
    if (data && nbytes > 0u) {
        const volatile uint8_t *b = (const volatile uint8_t *)data;
        if (touch) {
            uint8_t acc = 0;
            for (size_t i = 0; i < nbytes; i++) acc |= b[i];
            all_zero = (acc == 0);
        } else {
            for (size_t i = 0; i < nbytes; i++) {
                if (b[i] != 0) { all_zero = false; break; }
            }
        }
        if (rec_peaks && p->format == TINYALSA_PCM_FORMAT_S16) {
            const int16_t *s16 = (const int16_t *)data;
            uint16_t pk = 0;
            for (size_t i = 0; i < (size_t)frames * p->channels; i++) {
                int v = s16[i] < 0 ? -s16[i] : s16[i];
                if ((uint16_t)v > pk) pk = (uint16_t)v;
            }
            pthread_mutex_lock(&g_hw.mu);
            if (g_hw.c1_peak_cnt < 256u) g_hw.c1_peaks[g_hw.c1_peak_cnt++] = pk;
            pthread_mutex_unlock(&g_hw.mu);
        }
    }

    if (should_block) {
        pthread_mutex_lock(&g_hw.mu);
        g_hw.in_c0_write = true;
        pthread_cond_broadcast(&g_hw.cv);
        while (!g_hw.release_c0_write) {
            pthread_cond_wait(&g_hw.cv, &g_hw.mu);
        }
        g_hw.in_c0_write = false;
        g_hw.seq_c0_write_exit = next_seq_locked();
        pthread_cond_broadcast(&g_hw.cv);
        pthread_mutex_unlock(&g_hw.mu);
    } else if (slp > 0u) {
        sleep_ms(slp);
        pthread_mutex_lock(&g_hw.mu);
        g_hw.seq_c0_write_exit = next_seq_locked();
        pthread_mutex_unlock(&g_hw.mu);
    }

    if (fail_enodev) {
        errno = ENODEV;
        return -ENODEV;
    }
    if (all_zero) {
        pthread_mutex_lock(&g_hw.mu);
        if (p->card == 1u) g_hw.c1_zero_frames += frames;
        else g_hw.c0_zero_frames += frames;
        pthread_mutex_unlock(&g_hw.mu);
    }
    return 0;
}

static void *m_mix_open(unsigned int card) {
    pthread_mutex_lock(&g_hw.mu);
    void *res = NULL;
    if (card == 0u) res = &g_hw.c0_mx;
    else if (card == 1u && g_hw.has_c1_mx) { g_hw.c1_mx_opens++; res = &g_hw.c1_mx; }
    pthread_mutex_unlock(&g_hw.mu);
    return res;
}
static void m_mix_close(void *vm) { (void)vm; }
static void *m_mix_get_by_name(void *vm, const char *nm) {
    struct mock_mixer *mx = (struct mock_mixer *)vm;
    pthread_mutex_lock(&g_hw.mu);
    void *r = find_ctl_locked(mx, nm);
    pthread_mutex_unlock(&g_hw.mu);
    return r;
}
static unsigned int m_mix_num_ctls(const void *vm) {
    const struct mock_mixer *mx = (const struct mock_mixer *)vm;
    return mx ? mx->nctls : 0u;
}
static void *m_mix_get_ctl(void *vm, unsigned int id) {
    struct mock_mixer *mx = (struct mock_mixer *)vm;
    return (mx && id < mx->nctls) ? &mx->ctls[id] : NULL;
}
static const char *m_mix_ctl_name(const void *vc) { return vc ? ((const struct mock_ctl *)vc)->name : NULL; }
static int m_mix_ctl_type(const void *vc) { return vc ? ((const struct mock_ctl *)vc)->type : XR_MIXER_CTL_TYPE_UNKNOWN; }
static unsigned int m_mix_ctl_nvals(const void *vc) { return vc ? ((const struct mock_ctl *)vc)->nvals : 0u; }
static int m_mix_ctl_rmin(const void *vc) { return vc ? ((const struct mock_ctl *)vc)->rmin : 0; }
static int m_mix_ctl_rmax(const void *vc) { return vc ? ((const struct mock_ctl *)vc)->rmax : 0; }
static int m_mix_ctl_get(void *vc, unsigned int vi) {
    struct mock_ctl *c = (struct mock_ctl *)vc;
    if (!c || vi >= 4u) return -1;
    pthread_mutex_lock(&g_hw.mu);
    int v = c->val[vi];
    pthread_mutex_unlock(&g_hw.mu);
    return v;
}
static int m_mix_ctl_set(void *vc, unsigned int vi, int val) {
    struct mock_ctl *c = (struct mock_ctl *)vc;
    if (!c || vi >= 4u) return -1;
    pthread_mutex_lock(&g_hw.mu);
    c->val[vi] = val;
    if (c->card == 1u) g_hw.c1_mx_writes++;
    if (c->card == 0u &&
        (strcmp(c->name, "B AMP Enable Switch") == 0 || strcmp(c->name, "T AMP Enable Switch") == 0)) {
        if (val == 0) g_hw.c0_amp_ever_zero = true;
        if (g_hw.seq_c0_amp_set == 0u) g_hw.seq_c0_amp_set = next_seq_locked();
    }
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}
static int m_mix_ctl_set_enum(void *vc, const char *s) {
    struct mock_ctl *c = (struct mock_ctl *)vc;
    if (!c || !s) return -1;
    pthread_mutex_lock(&g_hw.mu);
    int rc = -1;
    for (unsigned int i = 0; i < c->nenums; i++) {
        if (c->enums[i] && strcmp(c->enums[i], s) == 0) {
            c->val[0] = (int)i;
            if (c->card == 1u) g_hw.c1_mx_writes++;
            rc = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_hw.mu);
    return rc;
}
static const char *m_mix_ctl_get_enum(void *vc, unsigned int ei) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return (c && ei < c->nenums) ? c->enums[ei] : NULL;
}
static unsigned int m_mix_ctl_num_enums(void *vc) {
    const struct mock_ctl *c = (const struct mock_ctl *)vc;
    return c ? c->nenums : 0u;
}

static void install_hw(struct xr_audio_ctx *ctx, bool with_stop) {
    ctx->mock_mode = false;
    ctx->fn_pcm_open = m_pcm_open;
    ctx->fn_pcm_is_ready = m_pcm_is_ready;
    ctx->fn_pcm_close = m_pcm_close;
    ctx->fn_pcm_writei = m_pcm_writei;
    ctx->fn_pcm_prepare = m_pcm_prepare;
    ctx->fn_pcm_get_error = m_pcm_get_error;
    ctx->fn_pcm_stop = with_stop ? m_pcm_stop : NULL;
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
    ctx->profile.speaker_full_power = 1u;
    ctx->calr_b = 9000;
    ctx->calr_t = 9000;
    __atomic_store_n(&ctx->calr_valid, true, __ATOMIC_RELEASE);
}

static void push_ring_s16(struct dijun_audio_shm_ring *ring, uint32_t frames, int16_t val) {
    uint32_t cap = ring->capacity_frames;
    uint32_t ch = ring->channels;
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    int16_t *base = (int16_t *)((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
    for (uint32_t f = 0; f < frames; f++) {
        uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
        for (uint32_t c = 0; c < ch; c++) base[idx * ch + c] = val;
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

static void wait_in_c0_write(void) {
    pthread_mutex_lock(&g_hw.mu);
    while (!g_hw.in_c0_write) pthread_cond_wait(&g_hw.cv, &g_hw.mu);
    pthread_mutex_unlock(&g_hw.mu);
}

static void release_c0_write(void) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.release_c0_write = true;
    pthread_cond_broadcast(&g_hw.cv);
    pthread_mutex_unlock(&g_hw.mu);
}

/* ---------------- Bridge IPC Helpers ---------------- */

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
    int src = dijun_sc_send_frame(fd, &hdr, req, NULL, 0);
    if (src != 0) return src;
    struct dijun_sc_hdr rh;
    size_t got_fds = 0;
    int rrc = dijun_sc_recv_frame(fd, &rh, resp, resp_cap, out_fds, max_fds, &got_fds);
    if (rrc != 0) return rrc;
    if (out_len) *out_len = rh.payload_len;
    if (out_fd_cnt) *out_fd_cnt = got_fds;
    return rh.status;
}

struct srv_arg {
    struct dijun_bridge_server *srv;
    atomic_bool stop;
};

static void *srv_poll_fn(void *arg) {
    struct srv_arg *a = (struct srv_arg *)arg;
    while (!atomic_load_explicit(&a->stop, memory_order_acquire)) {
        (void)dijun_bridge_poll_once(a->srv, 5);
    }
    return NULL;
}

/* ---------------- R1: P0-3 USB Mixer Rollback & Dual Stream ---------------- */
static void test_r1_p0_3_usb_mixer(const char *sysroot) {
    /* R1a: Single USB stream open failure (incl. S32/S16 fallback) rolls back all ctls */
    hw_reset(true);
    setup_usb_sysroot_rates(sysroot, true, "48000", "48000");
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);
    g_hw.fail_all_c1_open = true;

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "R1a init");
    install_hw(&ctx, true);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "R1a route USB");

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 32u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    int rc = xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd);
    CHECK(rc != 0, "R1a open fails when USB EBUSY");
    CHECK(g_hw.c1_open_calls >= 2, "R1a tried fallback formats (calls=%d)", g_hw.c1_open_calls);
    CHECK(get_ctl_val(1, "Headphone Playback Switch", 0) == 1, "R1a HP switch restored=1");
    CHECK(get_ctl_val(1, "Headphone Playback Volume", 0) == 73 &&
          get_ctl_val(1, "Headphone Playback Volume", 1) == 91, "R1a HP vol restored=[73,91]");
    CHECK(get_ctl_val(1, "Sidetone Playback Switch", 0) == 1, "R1a sidetone switch restored=1");
    CHECK(get_ctl_val(1, "Mic Sidetone Volume", 0) == 12, "R1a sidetone vol restored=12");
    CHECK(get_ctl_val(1, "Loopback Source", 0) == 1, "R1a loopback enum restored=Mic(1)");
    CHECK(ctx.stat_usb_mixer_muted_ctls == 0 && ctx.stat_usb_mixer_norm_ctls == 0,
          "R1a stats not bumped on rollback");

    /* R1b: Dual USB stream -EBUSY does NOT touch/mute active stream 1 mixer */
    g_hw.fail_all_c1_open = false;
    g_hw.enforce_c1_single = true;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R1b open s1");
    CHECK(get_ctl_val(1, "Headphone Playback Switch", 0) == 1, "R1b s1 switch=1");
    CHECK(get_ctl_val(1, "Headphone Playback Volume", 0) == 108, "R1b s1 vol=108");
    uint32_t opens_before = g_hw.c1_mx_opens;
    uint32_t writes_before = g_hw.c1_mx_writes;
    struct dijun_audio_open_resp oresp2;
    int sfd2 = -1, efd2 = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp2, &sfd2, &efd2) != 0, "R1b s2 fails EBUSY");
    CHECK(g_hw.c1_mx_opens == opens_before && g_hw.c1_mx_writes == writes_before,
          "R1b s2 EBUSY did NOT open/write card1 mixer (opens=%u->%u wr=%u->%u)",
          opens_before, g_hw.c1_mx_opens, writes_before, g_hw.c1_mx_writes);
    CHECK(get_ctl_val(1, "Headphone Playback Switch", 0) == 1 &&
          get_ctl_val(1, "Headphone Playback Volume", 0) == 108, "R1b s1 still unmuted 108");

    close(sfd); close(efd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "R1 live_pcm == 0");
}

/* ---------------- R2: P1-06 Non-Blocking PRE_ROUTE_MUTE ---------------- */
struct pm_req_arg {
    int fd;
    uint32_t ramp_ms;
    uint32_t req_id;
    int rc;
    uint32_t drain_ms;
    uint64_t dt_ms;
};

static void *pm_req_fn(void *arg) {
    struct pm_req_arg *a = (struct pm_req_arg *)arg;
    struct dijun_audio_preroute_mute_req req = {
        .ramp_ms = a->ramp_ms, .next_route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .flags = 1u
    };
    uint32_t dms = 999u, plen = 0u;
    uint64_t t0 = now_ms();
    a->rc = rpc_call(a->fd, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_PRE_ROUTE_MUTE,
                     a->req_id, &req, sizeof(req), &dms, sizeof(dms), &plen, NULL, 0, NULL);
    a->dt_ms = now_ms() - t0;
    a->drain_ms = dms;
    return NULL;
}

struct r2_feed_arg {
    int fd;
    uint32_t sid;
    struct dijun_audio_shm_ring *ring;
    atomic_bool stop;
    atomic_int commits;
};

static void *r2_feed_fn(void *arg) {
    struct r2_feed_arg *a = (struct r2_feed_arg *)arg;
    uint32_t rid = 100u;
    while (!atomic_load_explicit(&a->stop, memory_order_acquire)) {
        push_ring_s16(a->ring, 240u, 20000);
        struct dijun_audio_stream_cmd cmd = { .stream_id = a->sid, .arg_u32 = 240u };
        struct dijun_audio_xfer_resp xr;
        if (rpc_call(a->fd, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_COMMIT_RENDER,
                     rid++, &cmd, sizeof(cmd), &xr, sizeof(xr), NULL, NULL, 0, NULL) == 0) {
            atomic_fetch_add(&a->commits, 1);
        }
        sleep_ms(3u);
    }
    return NULL;
}

static void test_r2_p1_06_nonblocking_pm(const char *sysroot) {
    hw_reset(true);
    setup_usb_sysroot_rates(sysroot, true, "48000", NULL);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = "r2s", .stage_mask = 0x1Fu, .audio_only = false, .mock_audio = true,
        .enable_extra_uid = true, .extra_allowed_uid = getuid(), .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "R2 init bridge");
    install_hw(&srv.audio, true);
    srv.audio.profile.usb_dac_bit_perfect = 1u;

    struct srv_arg sa = { .srv = &srv, .stop = false };
    pthread_t sth;
    pthread_create(&sth, NULL, srv_poll_fn, &sa);

    int fa = connect_seq("r2s/audio.v1");
    int fb = connect_seq("r2s/audio.v1");
    int fc = connect_seq("r2s/audio.v1");
    int fkm = connect_seq("r2s/keymint.v1");
    struct dijun_audio_route_req ru = { .route_id = DIJUN_AUDIO_ROUTE_USB_HEADSET };
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 1u,
                   &ru, sizeof(ru), NULL, 0, NULL, NULL, 0, NULL) == 0, "R2 route USB");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int fds[2] = { -1, -1 }; size_t nfd = 0;
    CHECK(rpc_call(fc, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 2u,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfd) == 0, "R2 open bp");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    struct dijun_audio_stream_cmd sc = { .stream_id = oresp.stream_id };
    CHECK(rpc_call(fc, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 3u,
                   &sc, sizeof(sc), NULL, 0, NULL, NULL, 0, NULL) == 0, "R2 start");
    /* Warm past 30 ms fade-in */
    for (int i = 0; i < 6; i++) {
        push_ring_s16(ring, 480u, 20000);
        sc.arg_u32 = 480u;
        struct dijun_audio_xfer_resp xr;
        (void)rpc_call(fc, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_COMMIT_RENDER,
                       (uint32_t)(10 + i), &sc, sizeof(sc), &xr, sizeof(xr), NULL, NULL, 0, NULL);
    }

    pthread_mutex_lock(&g_hw.mu);
    g_hw.c1_zero_frames = 0;
    g_hw.record_c1_peaks = true;
    g_hw.c1_peak_cnt = 0;
    g_hw.check_unlocked_ctx = &srv.audio;
    pthread_mutex_unlock(&g_hw.mu);

    struct r2_feed_arg rfa = { .fd = fc, .sid = oresp.stream_id, .ring = ring, .stop = false, .commits = 0 };
    pthread_t fth;
    pthread_create(&fth, NULL, r2_feed_fn, &rfa);

    struct pm_req_arg pma = { .fd = fa, .ramp_ms = 60u, .req_id = 50u };
    pthread_t pmth;
    pthread_create(&pmth, NULL, pm_req_fn, &pma);
    sleep_ms(5u);

    uint64_t max_rtt = 0;
    for (int i = 0; i < 5; i++) {
        struct dijun_audio_status_resp st;
        uint64_t t0 = now_ms();
        CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_STATUS,
                       (uint32_t)(60 + i), NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL) == 0, "R2 STATUS");
        uint64_t dt = now_ms() - t0;
        if (dt > max_rtt) max_rtt = dt;
        struct dijun_ping_resp pong;
        t0 = now_ms();
        CHECK(rpc_call(fkm, DIJUN_SUBSYS_KM, DIJUN_MSG_PING_PONG, 0u, (uint32_t)(70 + i),
                       NULL, 0, &pong, sizeof(pong), NULL, NULL, 0, NULL) == 0, "R2 KM PING");
        dt = now_ms() - t0;
        if (dt > max_rtt) max_rtt = dt;
        sleep_ms(5u);
    }
    pthread_join(pmth, NULL);
    atomic_store_explicit(&rfa.stop, true, memory_order_release);
    pthread_join(fth, NULL);

    uint64_t rtt_lim = IS_TSAN ? 35ull : 5ull;
    CHECK(max_rtt <= rtt_lim, "R2 epoll RTT <= %llums during 60ms PRE_MUTE (max=%llums)",
          (unsigned long long)rtt_lim, (unsigned long long)max_rtt);
    CHECK(pma.rc == 0 && pma.drain_ms == 0u && pma.dt_ms >= 50ull,
          "R2 PM completed async rc=%d drain=%u dt=%llu", pma.rc, pma.drain_ms, (unsigned long long)pma.dt_ms);
    CHECK(!g_hw.saw_stream_lock_held_in_write, "R2 stream_lock NEVER held during pcm_writei");
    CHECK(atomic_load(&rfa.commits) >= 3, "R2 feeder kept committing during PM (%d)", atomic_load(&rfa.commits));
    bool saw_atten = false;
    for (uint32_t i = 0; i < g_hw.c1_peak_cnt; i++) {
        if (g_hw.c1_peaks[i] < 19000) saw_atten = true;
    }
    CHECK(saw_atten && g_hw.c1_zero_frames >= 960u,
          "R2 attenuated=%d zero_drain=%u", (int)saw_atten, g_hw.c1_zero_frames);

    /* R2b: SET_ROUTE preempts in-flight 80 ms PRE_ROUTE_MUTE returning drain_ms > 0 */
    struct pm_req_arg pmb = { .fd = fa, .ramp_ms = 80u, .req_id = 80u };
    pthread_create(&pmth, NULL, pm_req_fn, &pmb);
    sleep_ms(10u);
    struct dijun_audio_route_req rs = { .route_id = DIJUN_AUDIO_ROUTE_SPEAKER };
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 81u,
                   &rs, sizeof(rs), NULL, 0, NULL, NULL, 0, NULL) == 0, "R2b SET_ROUTE");
    pthread_join(pmth, NULL);
    CHECK(pmb.rc == 0 && pmb.drain_ms >= 20u && pmb.dt_ms < 55ull,
          "R2b preempted early drain=%u dt=%llu", pmb.drain_ms, (unsigned long long)pmb.dt_ms);

    /* R2c: PRE_ROUTE_MUTE(flags=0) preempts in-flight PRE_ROUTE_MUTE(flags=1) with drain_ms=0 */
    struct pm_req_arg pmc = { .fd = fa, .ramp_ms = 80u, .req_id = 82u };
    pthread_create(&pmth, NULL, pm_req_fn, &pmc);
    sleep_ms(10u);
    struct dijun_audio_preroute_mute_req pm0 = {
        .ramp_ms = 15u, .next_route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .flags = 0u
    };
    uint32_t dm0 = 99u;
    CHECK(rpc_call(fb, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_PRE_ROUTE_MUTE, 83u,
                   &pm0, sizeof(pm0), &dm0, sizeof(dm0), NULL, NULL, 0, NULL) == 0 && dm0 == 0u, "R2c flags=0");
    pthread_join(pmth, NULL);
    CHECK(pmc.rc == 0 && pmc.drain_ms == 0u && pmc.dt_ms < 55ull,
          "R2c unmute preempted drain=%u dt=%llu", pmc.drain_ms, (unsigned long long)pmc.dt_ms);

    g_hw.check_unlocked_ctx = NULL;
    munmap(ring, oresp.ring_bytes);
    close(fds[0]); close(fds[1]); close(fa); close(fb); close(fc); close(fkm);
    atomic_store_explicit(&sa.stop, true, memory_order_release);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    CHECK(g_hw.live_pcm == 0, "R2 live_pcm == 0");
    printf("[R2] PASS max_epoll_rtt=%llums (lim=%llu)\n", (unsigned long long)max_rtt, (unsigned long long)rtt_lim);
}

/* ---------------- R3: P1-07 PA Restore & Reclaim / Fast Switch ---------------- */
struct r3_commit_arg {
    struct xr_audio_ctx *ctx;
    uint32_t sid;
    uint32_t frames;
};
static void *r3_commit_fn(void *arg) {
    struct r3_commit_arg *a = (struct r3_commit_arg *)arg;
    struct dijun_audio_xfer_resp xr;
    (void)xr_audio_commit_render(a->ctx, a->sid, a->frames, &xr);
    return NULL;
}

static void test_r3_p1_07_pa_and_ebusy(const char *sysroot) {
    /* R3a: USB open fail restores B/T AMP Enable Switch = 1/1 */
    hw_reset(true);
    setup_usb_sysroot_rates(sysroot, true, "48000", NULL);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);
    g_hw.fail_all_c1_open = true;

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "R3a init");
    install_hw(&ctx, true);
    snprintf(ctx.active_dev_out, sizeof(ctx.active_dev_out), "speaker");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) != 0, "R3a USB open fail");
    CHECK(get_ctl_val(0, "B AMP Enable Switch", 0) == 1 &&
          get_ctl_val(0, "T AMP Enable Switch", 0) == 1, "R3a PA restored 1/1");

    /* R3b: Sibling speaker stream present -> PA never dropped to 0 on USB open fail */
    struct dijun_audio_open_req sreq = oreq;
    sreq.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    struct dijun_audio_open_resp sresp;
    int ssfd = -1, sefd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &sreq, &sresp, &ssfd, &sefd) == 0, "R3b open spk");
    snprintf(ctx.active_dev_out, sizeof(ctx.active_dev_out), "speaker");
    g_hw.c0_amp_ever_zero = false;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) != 0, "R3b USB open fail");
    CHECK(!g_hw.c0_amp_ever_zero, "R3b sibling speaker PA never muted");
    CHECK(__atomic_load_n(&ctx.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
          "R3b active_out_route stays SPEAKER after USB open fail");

    /* R3c: Migration fail while inflight -> PA restored & pinned handle reclaimed without EBUSY */
    g_hw.enforce_c0_exclusive = true;
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, sresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, ssfd, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, sresp.stream_id, 0u) == 0, "R3c start");
    g_hw.block_c0_write = true; g_hw.release_c0_write = false; g_hw.in_c0_write = false;
    push_ring_s16(ring, 480u, 1000);
    struct r3_commit_arg ca = { .ctx = &ctx, .sid = sresp.stream_id, .frames = 480u };
    pthread_t cth;
    pthread_create(&cth, NULL, r3_commit_fn, &ca);
    wait_in_c0_write();

    void *orig_pcm = ctx.streams[0].tinyalsa_pcm;
    CHECK(xr_audio_set_route_ex(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET, 0u) == 0, "R3c set_route USB");
    CHECK(ctx.streams[0].tinyalsa_pcm == orig_pcm, "R3c pinned pcm reclaimed directly (no EBUSY)");
    CHECK(g_hw.c0_open_ebusy_hits == 0, "R3c 0 card0 EBUSY hits");
    CHECK(get_ctl_val(0, "B AMP Enable Switch", 0) == 1 &&
          get_ctl_val(0, "T AMP Enable Switch", 0) == 1,
          "R3c PA kept 1/1 after mig fail (b=%d t=%d)",
          get_ctl_val(0, "B AMP Enable Switch", 0),
          get_ctl_val(0, "T AMP Enable Switch", 0));

    /* R3d: Fast SPEAKER -> USB -> SPEAKER while old card0 dev=1 handle is STILL inflight */
    g_hw.fail_all_c1_open = false;
    CHECK(xr_audio_set_route_ex(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER, 0u) == 0, "R3d back SPK");
    CHECK(xr_audio_set_route_ex(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET, 0u) == 0, "R3d to USB ok");
    CHECK(ctx.streams[0].usb_dac_card_idx == 1, "R3d now on USB");
    CHECK(xr_audio_set_route_ex(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER, 0u) == 0, "R3d fast back SPK");
    CHECK(ctx.streams[0].tinyalsa_pcm != NULL && ctx.streams[0].tinyalsa_pcm != orig_pcm &&
          ctx.streams[0].pcm_device_id != 1u,
          "R3d picked free FE dev=%u (avoided pinned dev=1)", ctx.streams[0].pcm_device_id);
    CHECK(g_hw.c0_open_ebusy_hits == 0, "R3d 0 card0 EBUSY hits (got %d)", g_hw.c0_open_ebusy_hits);

    release_c0_write();
    pthread_join(cth, NULL);
    CHECK(g_hw.live_pcm == 1, "R3d old dev=1 closed after writei return (live=%d)", g_hw.live_pcm);

    munmap(ring, sresp.ring_bytes);
    close(ssfd); close(sefd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "R3 live_pcm == 0");
}

/* ---------------- R4: P1-08 8ch S32_LE k_xr_pop_guard_zero ---------------- */
static void test_r4_p1_08_zero_buf_oob(void) {
    hw_reset(false);
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "R4 init");
    install_hw(&ctx, true);

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R4 open");
    CHECK(oresp.ring_bytes == DIJUN_AUDIO_SHM_HEADER_BYTES + 512u * 32u,
          "R4 ring_bytes matches 8ch S32 shm (got %u)", oresp.ring_bytes);
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    /* Configure as 8ch S32_LE (bpf=32) dp_bit_exact stream with preroll_emitted=0 & soft_pending */
    struct xr_audio_stream *s = &ctx.streams[0];
    CHECK(s->shm_bytes == oresp.ring_bytes, "R4 shm_bytes matches mmap");
    s->dp_bit_exact_active = true;
    s->channels = 8u;
    s->bit_width = 32u;
    s->bytes_per_frame = 32u;
    s->ring_sample_fmt = DIJUN_ALSA_FMT_S32_LE;
    s->pop_guard_preroll_frames = 0u;
    ring->capacity_frames = 512u;
    ring->channels = 8u;
    ring->bytes_per_frame = 32u;
    __atomic_store_n(&ring->write_frames, 64u, __ATOMIC_RELEASE);
    ((struct mock_pcm *)s->tinyalsa_pcm)->channels = 8u;
    ((struct mock_pcm *)s->tinyalsa_pcm)->format = TINYALSA_PCM_FORMAT_S32;
    ctx.spk_amp_soft_pending = true;
    __atomic_store_n(&ctx.active_out_route, DIJUN_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
    __atomic_store_n(&s->running, true, __ATOMIC_RELEASE);

    g_hw.touch_every_write_byte = true;
    g_hw.force_write_bpf = 32u;
    g_hw.c0_zero_frames = 0;
    g_hw.max_write_bytes = 0;
    struct dijun_audio_xfer_resp xr;
    CHECK(xr_audio_commit_render(&ctx, s->stream_id, 64u, &xr) == 0, "R4 commit 8ch S32");
    CHECK(g_hw.max_write_bytes <= 8192u, "R4 max write <= 8192B (got %u)", g_hw.max_write_bytes);
    CHECK(g_hw.c0_zero_frames >= 960u, "R4 wrote >= 960 zero frames (got %u)", g_hw.c0_zero_frames);
    CHECK(!ctx.spk_amp_soft_pending, "R4 spk_amp_soft_pending ramped & cleared");

    munmap(ring, oresp.ring_bytes);
    close(sfd); close(efd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "R4 live_pcm == 0");
}

/* ---------------- R5: P1-10 spk_amp_soft_pending Stuck Muted ---------------- */
static void test_r5_p1_10_soft_pending(const char *sysroot) {
    hw_reset(false);
    setup_usb_sysroot_rates(sysroot, false, "48000", NULL);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "R5 init");
    install_hw(&ctx, true);

    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R5 open");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "R5 start");

    /* R5a: only running stream has tinyalsa_pcm == NULL */
    void *saved_pcm = ctx.streams[0].tinyalsa_pcm;
    ctx.streams[0].tinyalsa_pcm = NULL;
    g_hw.fail_all_c0_open = true;
    __atomic_store_n(&ctx.active_out_route, DIJUN_AUDIO_ROUTE_USB_HEADSET, __ATOMIC_RELEASE);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "R5a set_route SPK");
    CHECK(!ctx.spk_amp_soft_pending && get_ctl_val(0, "B Digital PCM Volume", 0) == XR_SPEAKER_B_DIG_VOL_PROTECTED,
          "R5a ramped when tinyalsa_pcm==NULL (pend=%d vol=%d)",
          (int)ctx.spk_amp_soft_pending, get_ctl_val(0, "B Digital PCM Volume", 0));
    g_hw.fail_all_c0_open = false;
    ctx.streams[0].tinyalsa_pcm = saved_pcm;

    /* R5b: only running stream is dp_bit_exact_active */
    ctx.streams[0].dp_bit_exact_active = true;
    __atomic_store_n(&ctx.active_out_route, DIJUN_AUDIO_ROUTE_DP_AUX, __ATOMIC_RELEASE);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "R5b set_route SPK");
    CHECK(!ctx.spk_amp_soft_pending && get_ctl_val(0, "B Amp Gain", 0) == XR_SPEAKER_B_AMP_GAIN_PROTECTED,
          "R5b ramped when only stream is dp_bit_exact_active");
    ctx.streams[0].dp_bit_exact_active = false;

    /* R5c: inline fallback USB->SPK fails with all card0 EBUSY -> still ramps up (not 0/0) */
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    setup_usb_sysroot_rates(sysroot, true, "48000", NULL);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "R5c to USB");
    g_hw.c1_write_fail_enodev = true;
    g_hw.fail_all_c0_open = true;
    setup_usb_sysroot_rates(sysroot, false, "48000", NULL);
    push_ring_s16(ring, 480u, 1000);
    struct dijun_audio_xfer_resp xr;
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 480u, &xr) == -ENODEV, "R5c commit -ENODEV");
    CHECK(!ctx.spk_amp_soft_pending && get_ctl_val(0, "B Digital PCM Volume", 0) == XR_SPEAKER_B_DIG_VOL_PROTECTED,
          "R5c inline fallback fail ramped CS35L43 (pend=%d vol=%d)",
          (int)ctx.spk_amp_soft_pending, get_ctl_val(0, "B Digital PCM Volume", 0));

    /* R5d: PAUSE_RENDER and STOP_RENDER flush spk_amp_soft_pending */
    g_hw.fail_all_c0_open = false;
    g_hw.c1_write_fail_enodev = false;
    CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "R5d close");
    munmap(ring, oresp.ring_bytes); close(sfd); close(efd);
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R5d reopen");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "R5d start");
    ctx.spk_amp_soft_pending = true;
    m_mix_ctl_set(m_mix_get_by_name(&g_hw.c0_mx, "B Digital PCM Volume"), 0, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_PAUSE_RENDER, oresp.stream_id, 0u) == 0, "R5d pause");
    CHECK(!ctx.spk_amp_soft_pending && get_ctl_val(0, "B Digital PCM Volume", 0) == XR_SPEAKER_B_DIG_VOL_PROTECTED, "R5d pause flushed");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_RESUME_RENDER, oresp.stream_id, 0u) == 0, "R5d resume");
    ctx.spk_amp_soft_pending = true;
    m_mix_ctl_set(m_mix_get_by_name(&g_hw.c0_mx, "B Digital PCM Volume"), 0, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_RENDER, oresp.stream_id, 0u) == 0, "R5d stop");
    CHECK(!ctx.spk_amp_soft_pending && get_ctl_val(0, "B Digital PCM Volume", 0) == XR_SPEAKER_B_DIG_VOL_PROTECTED, "R5d stop flushed");

    close(sfd); close(efd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "R5 live_pcm == 0");
}

/* ---------------- R6: P1-11 SET_ROUTE Sync & Shutdown Interrupt ---------------- */
struct r6_route_arg {
    int fd;
    uint32_t route_id;
    int rc;
    uint64_t dt_ms;
};
static void *r6_route_fn(void *arg) {
    struct r6_route_arg *a = (struct r6_route_arg *)arg;
    struct dijun_audio_route_req r = { .route_id = a->route_id };
    uint64_t t0 = now_ms();
    a->rc = rpc_call(a->fd, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_SET_ROUTE, 200u,
                     &r, sizeof(r), NULL, 0, NULL, NULL, 0, NULL);
    a->dt_ms = now_ms() - t0;
    return NULL;
}

static void test_r6_p1_11_route_sync_and_shutdown(void) {
    hw_reset(false);
    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg = {
        .sock_dir = "r6s", .stage_mask = 0x1Fu, .audio_only = true, .mock_audio = true,
        .enable_extra_uid = true, .extra_allowed_uid = getuid(), .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "R6 init");
    install_hw(&srv.audio, true);
    struct srv_arg sa = { .srv = &srv, .stop = false };
    pthread_t sth;
    pthread_create(&sth, NULL, srv_poll_fn, &sa);

    int fa = connect_seq("r6s/audio.v1");
    int fb = connect_seq("r6s/audio.v1");
    int fc = connect_seq("r6s/audio.v1");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int fds[2] = { -1, -1 }; size_t nfd = 0;
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 1u,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfd) == 0, "R6 open");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    struct dijun_audio_stream_cmd sc = { .stream_id = oresp.stream_id };
    CHECK(rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 2u,
                   &sc, sizeof(sc), NULL, 0, NULL, NULL, 0, NULL) == 0, "R6 start");

    /* R6a: Short (8 ms) inflight writei finishes BEFORE SET_ROUTE toggles AMP */
    g_hw.block_c0_write = true; g_hw.release_c0_write = false; g_hw.in_c0_write = false;
    g_hw.seq_c0_write_exit = 0; g_hw.seq_c0_amp_set = 0;
    push_ring_s16(ring, 480u, 1000);
    struct dijun_sc_hdr ch = {
        .magic = DIJUN_SC_MAGIC, .version = DIJUN_SC_VERSION, .subsys = DIJUN_SUBSYS_AUDIO,
        .msg_type = DIJUN_MSG_REQ, .opcode = DIJUN_AUDIO_OP_COMMIT_RENDER, .req_id = 3u,
        .payload_len = sizeof(sc),
    };
    sc.arg_u32 = 480u;
    CHECK(dijun_sc_send_frame(fa, &ch, &sc, NULL, 0) == 0, "R6a send commit");
    wait_in_c0_write();
    struct r6_route_arg ra = { .fd = fb, .route_id = DIJUN_AUDIO_ROUTE_EARPIECE };
    pthread_t rth;
    pthread_create(&rth, NULL, r6_route_fn, &ra);
    sleep_ms(8u);
    release_c0_write();
    pthread_join(rth, NULL);
    /* Drain commit reply */
    struct dijun_audio_xfer_resp xr;
    size_t dfd = 0;
    CHECK(dijun_sc_recv_frame(fa, &ch, &xr, sizeof(xr), NULL, 0, &dfd) == 0, "R6a recv commit");
    CHECK(ra.rc == 0 && g_hw.seq_c0_write_exit > 0 && g_hw.seq_c0_amp_set > g_hw.seq_c0_write_exit,
          "R6a writei exited (%u) before AMP toggled (%u)", g_hw.seq_c0_write_exit, g_hw.seq_c0_amp_set);

    /* R6b: Long blocked writei -> SET_ROUTE bounded ~25 ms while STATUS stays < 5 ms */
    g_hw.block_c0_write = true; g_hw.release_c0_write = false; g_hw.in_c0_write = false;
    push_ring_s16(ring, 480u, 1000);
    ch.msg_type = DIJUN_MSG_REQ; ch.opcode = DIJUN_AUDIO_OP_COMMIT_RENDER;
    ch.req_id = 4u; ch.payload_len = sizeof(sc); ch.status = 0; ch.fd_count = 0;
    CHECK(dijun_sc_send_frame(fa, &ch, &sc, NULL, 0) == 0, "R6b send commit");
    wait_in_c0_write();
    struct r6_route_arg rb = { .fd = fb, .route_id = DIJUN_AUDIO_ROUTE_SPEAKER };
    pthread_create(&rth, NULL, r6_route_fn, &rb);
    sleep_ms(5u);
    struct dijun_audio_status_resp st;
    uint64_t t0 = now_ms();
    CHECK(rpc_call(fc, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_STATUS, 201u,
                   NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL) == 0, "R6b STATUS");
    uint64_t dt_st = now_ms() - t0;
    pthread_join(rth, NULL);
    uint64_t lim = IS_TSAN ? 35ull : 5ull;
    CHECK(dt_st <= lim, "R6b STATUS <= %llums while SET_ROUTE parked (got %llu)",
          (unsigned long long)lim, (unsigned long long)dt_st);
    CHECK(rb.rc == 0 && rb.dt_ms >= 20ull && rb.dt_ms < (IS_TSAN ? 120ull : 70ull),
          "R6b SET_ROUTE bounded wait dt=%llu", (unsigned long long)rb.dt_ms);

    /* R6c: Shutdown while writei is stuck indefinitely -> fn_pcm_stop unblocks in < 100 ms */
    atomic_store_explicit(&sa.stop, true, memory_order_release);
    pthread_join(sth, NULL);
    t0 = now_ms();
    bool r6c_stuck = dijun_bridge_shutdown(&srv);
    uint64_t dt_sd = now_ms() - t0;
    CHECK(!r6c_stuck, "R6c normal shutdown returns stuck=false");
    CHECK(g_hw.pcm_stop_calls >= 1u, "R6c fn_pcm_stop invoked (%u)", g_hw.pcm_stop_calls);
    CHECK(dt_sd < (IS_TSAN ? 300ull : 100ull), "R6c shutdown completed in %llums", (unsigned long long)dt_sd);
    munmap(ring, oresp.ring_bytes);
    close(fds[0]); close(fds[1]); close(fa); close(fb); close(fc);
    CHECK(g_hw.live_pcm == 0, "R6c live_pcm == 0 (got %d)", g_hw.live_pcm);
    printf("[R6] PASS st_rtt=%llums route_dt=%llums shutdown=%llums stop_calls=%u\n",
           (unsigned long long)dt_st, (unsigned long long)rb.dt_ms,
           (unsigned long long)dt_sd, g_hw.pcm_stop_calls);
}

/* ---------------- R7: P2 192/384k Silence, >64 Mixer Ctls, SEQPACKET ---------------- */
struct r7_srv_arg {
    const char *path;
    uint8_t     reply[64];
    size_t      reply_len;
    bool        close_eof;
    atomic_bool ready;
};
static void *r7_one_srv(void *arg) {
    struct r7_srv_arg *a = (struct r7_srv_arg *)arg;
    unlink(a->path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", a->path);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(lfd, 2) == 0) {
        atomic_store(&a->ready, true);
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd >= 0) {
            uint8_t buf[128];
            (void)recv(cfd, buf, sizeof(buf), 0);
            if (!a->close_eof) (void)send(cfd, a->reply, a->reply_len, MSG_NOSIGNAL);
            close(cfd);
        }
    } else {
        atomic_store(&a->ready, true);
    }
    close(lfd);
    unlink(a->path);
    return NULL;
}

static int run_router_case(const char *path, const void *rep, size_t rlen, bool eof, uint32_t *out_dm) {
    struct r7_srv_arg a;
    memset(&a, 0, sizeof(a));
    a.path = path;
    if (rep && rlen <= sizeof(a.reply)) memcpy(a.reply, rep, rlen);
    a.reply_len = rlen;
    a.close_eof = eof;
    atomic_store(&a.ready, false);
    pthread_t th;
    pthread_create(&th, NULL, r7_one_srv, &a);
    while (!atomic_load(&a.ready)) sleep_ms(1u);
    int rc = typec_audio_send_pre_mute_ex(path, DIJUN_AUDIO_ROUTE_USB_HEADSET, 20u, 1u, out_dm);
    pthread_join(th, NULL);
    return rc;
}

static void test_r7_p2_checks(const char *sysroot, const char *diag_log) {
    /* R7a: 192 kHz & 384 kHz USB pre-unmute silence writes full period */
    const uint32_t rates[2] = { 192000u, 384000u };
    for (int ri = 0; ri < 2; ri++) {
        hw_reset(true);
        setup_usb_sysroot_rates(sysroot, true, "48000", "48000, 192000, 384000");
        setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);
        g_hw.touch_every_write_byte = true;
        struct xr_audio_ctx ctx;
        CHECK(xr_audio_init(&ctx, true) == 0, "R7a init");
        install_hw(&ctx, true);
        ctx.profile.usb_dac_bit_perfect = 1u;
        CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "R7a route");
        struct dijun_audio_open_req oreq = {
            .sample_rate = rates[ri], .channels = 2u, .bit_width = 32u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 16384u,
        };
        struct dijun_audio_open_resp oresp;
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R7a open %u", rates[ri]);
        CHECK(g_hw.c1_zero_frames >= rates[ri] / 50u,
              "R7a %uHz silence >= %u (got %u)", rates[ri], rates[ri] / 50u, g_hw.c1_zero_frames);
        CHECK(g_hw.max_write_bytes <= 8192u, "R7a %uHz chunk <= 8192B (got %u)", rates[ri], g_hw.max_write_bytes);
        close(sfd); close(efd);
        xr_audio_deinit(&ctx);
    }

    /* R7b: 72 main USB mixer controls (> 64) all tracked, rolled back on fail, ramped on ok, warned */
    hw_reset(false);
    g_hw.has_c1_mx = true;
    for (int i = 0; i < 72; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "Speaker Playback Volume %02d", i);
        add_ctl(&g_hw.c1_mx, nm, XR_MIXER_CTL_TYPE_INT, 1, 0, 100, 30 + (i % 40), 0);
    }
    setup_usb_sysroot_rates(sysroot, true, "48000", NULL);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);
    g_hw.fail_all_c1_open = true;
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "R7b init");
    install_hw(&ctx, true);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "R7b route");
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) != 0, "R7b fail open");
    bool all_restored = true;
    for (int i = 0; i < 72; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "Speaker Playback Volume %02d", i);
        if (get_ctl_val(1, nm, 0) != 30 + (i % 40)) all_restored = false;
    }
    CHECK(all_restored, "R7b all 72 main mixer ctls rolled back");
    g_hw.fail_all_c1_open = false;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R7b ok open");
    bool all_85 = true;
    for (int i = 0; i < 72; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "Speaker Playback Volume %02d", i);
        if (get_ctl_val(1, nm, 0) != 85) all_85 = false;
    }
    CHECK(all_85, "R7b all 72 main mixer ctls ramped to 85");
    CHECK(file_contains(diag_log, "main_ctls=72"), "R7b diag log warned main_ctls=72");
    close(sfd); close(efd);
    xr_audio_deinit(&ctx);

    /* R7c: Router SOCK_SEQPACKET MSG_TRUNC & exact 28B/24B validation */
    struct {
        struct dijun_sc_hdr h;
        uint32_t dm;
        uint32_t extra;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.h.magic = DIJUN_SC_MAGIC; pkt.h.version = DIJUN_SC_VERSION;
    pkt.h.subsys = DIJUN_SUBSYS_AUDIO; pkt.h.msg_type = DIJUN_MSG_RESP;
    pkt.h.opcode = DIJUN_AUDIO_OP_PRE_ROUTE_MUTE; pkt.h.req_id = 1u;
    uint32_t dm = 0;
    pkt.h.payload_len = 0u;
    CHECK(run_router_case("r7.sock", &pkt.h, 24u, false, &dm) == 0 && dm == 0u, "R7c 24B legacy ok");
    pkt.h.payload_len = 4u; pkt.dm = 33u;
    CHECK(run_router_case("r7.sock", &pkt, 28u, false, &dm) == 0 && dm == 33u, "R7c 28B exact ok");
    pkt.h.payload_len = 4u;
    CHECK(run_router_case("r7.sock", &pkt, 26u, false, &dm) == -EPROTO, "R7c 26B short rejected");
    pkt.h.payload_len = 2u;
    CHECK(run_router_case("r7.sock", &pkt, 26u, false, &dm) == -EPROTO, "R7c 26B payload_len=2 rejected");
    pkt.h.payload_len = 4u;
    CHECK(run_router_case("r7.sock", &pkt.h, 24u, false, &dm) == -EPROTO, "R7c 24B claiming 4B rejected");
    pkt.h.payload_len = 4u;
    CHECK(run_router_case("r7.sock", &pkt, 32u, false, &dm) == -EPROTO, "R7c 32B oversized rejected");
    CHECK(run_router_case("r7.sock", NULL, 0u, true, &dm) == -ECONNRESET, "R7c EOF -> -ECONNRESET");
}

/* ---------------- R8: P0-E1 Stuck Worker Shutdown & P1-E4 Pin Ordering ---------------- */
struct r8a_child_res {
    int      init_ok;
    int      stuck;
    uint64_t dt_ms;
    uint32_t stop_calls;
    uint32_t reaped_before;
    uint32_t reaped_after;
    uint32_t active_before;
    uint32_t active_after;
    int      live_before;
    int      live_after;
    int      sock_unlinked;
    int      client_still_open;
};

static void *r8b_interrupt_fn(void *arg) {
    xr_audio_interrupt_render_io((struct xr_audio_ctx *)arg);
    return NULL;
}

static void test_r8_p0_e1_stuck_worker_and_p1_e4_pin(const char *sysroot) {
    /* R8a (P0-E1): fork() child where fn_pcm_writei ignores fn_pcm_stop forever.
     * Verify dijun_bridge_shutdown returns stuck=true in ~2000 ms, skips reap_session
     * (no deadlock on render_inflight_cv, client_fd/pcm kept open for OS exit),
     * unlinks listen socket path, and child terminates safely via _exit(0). */
    int pfd[2] = { -1, -1 };
    CHECK(pipe(pfd) == 0, "R8a pipe");
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        struct r8a_child_res res;
        memset(&res, 0, sizeof(res));
        hw_reset(false);
        g_hw.stop_ignores_write = true;
        g_hw.block_c0_write = true;
        struct dijun_bridge_server srv;
        struct dijun_bridge_cfg cfg = {
            .sock_dir = "r8s", .stage_mask = 0x1Fu, .audio_only = true, .mock_audio = true,
            .enable_extra_uid = true, .extra_allowed_uid = getuid(), .deny_endpoint_subsys = -1,
        };
        if (dijun_bridge_init(&srv, &cfg) == 0) {
            install_hw(&srv.audio, true);
            struct srv_arg sa = { .srv = &srv, .stop = false };
            pthread_t sth;
            if (pthread_create(&sth, NULL, srv_poll_fn, &sa) == 0) {
                int fa = connect_seq("r8s/audio.v1");
                struct dijun_audio_open_req oreq = {
                    .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
                    .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
                    .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
                };
                struct dijun_audio_open_resp oresp;
                int fds[2] = { -1, -1 };
                size_t nfd = 0;
                if (fa >= 0 &&
                    rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_OPEN_RENDER, 1u,
                             &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfd) == 0) {
                    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
                        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
                    struct dijun_audio_stream_cmd sc = { .stream_id = oresp.stream_id };
                    if (ring != MAP_FAILED &&
                        rpc_call(fa, DIJUN_SUBSYS_AUDIO, DIJUN_MSG_REQ, DIJUN_AUDIO_OP_START_RENDER, 2u,
                                 &sc, sizeof(sc), NULL, 0, NULL, NULL, 0, NULL) == 0) {
                        push_ring_s16(ring, 480u, 1000);
                        struct dijun_sc_hdr ch = {
                            .magic = DIJUN_SC_MAGIC, .version = DIJUN_SC_VERSION,
                            .subsys = DIJUN_SUBSYS_AUDIO, .msg_type = DIJUN_MSG_REQ,
                            .opcode = DIJUN_AUDIO_OP_COMMIT_RENDER, .req_id = 3u,
                            .payload_len = sizeof(sc),
                        };
                        sc.arg_u32 = 480u;
                        if (dijun_sc_send_frame(fa, &ch, &sc, NULL, 0) == 0) {
                            wait_in_c0_write();
                            res.init_ok = 1;
                            res.reaped_before = srv.reaped_sessions;
                            res.active_before = srv.active_sessions;
                            pthread_mutex_lock(&g_hw.mu);
                            res.live_before = g_hw.live_pcm;
                            pthread_mutex_unlock(&g_hw.mu);

                            atomic_store_explicit(&sa.stop, true, memory_order_release);
                            pthread_join(sth, NULL);

                            uint64_t t0 = now_ms();
                            bool stuck = dijun_bridge_shutdown(&srv);
                            res.dt_ms = now_ms() - t0;
                            res.stuck = stuck ? 1 : 0;
                            res.reaped_after = srv.reaped_sessions;
                            res.active_after = srv.active_sessions;
                            pthread_mutex_lock(&g_hw.mu);
                            res.stop_calls = g_hw.pcm_stop_calls;
                            res.live_after = g_hw.live_pcm;
                            pthread_mutex_unlock(&g_hw.mu);

                            struct stat st;
                            res.sock_unlinked = (lstat("r8s/audio.v1", &st) != 0 && errno == ENOENT) ? 1 : 0;
                            struct pollfd pf = { .fd = fa, .events = POLLIN | POLLHUP };
                            int prc = poll(&pf, 1, 0);
                            res.client_still_open = (prc == 0 || !(pf.revents & (POLLHUP | POLLERR | POLLNVAL))) ? 1 : 0;
                        }
                    }
                }
            }
        }
        ssize_t wr = write(pfd[1], &res, sizeof(res));
        (void)wr;
        close(pfd[1]);
        fflush(NULL);
        _exit(0);
    }
    close(pfd[1]);
    CHECK(pid > 0, "R8a fork ok (pid=%d)", (int)pid);
    struct r8a_child_res res;
    memset(&res, 0, sizeof(res));
    bool child_exited = false;
    int status = 0;
    if (pid > 0) {
        uint64_t deadline = now_ms() + 10000ull;
        while (now_ms() < deadline) {
            pid_t wp = waitpid(pid, &status, WNOHANG);
            if (wp == pid) { child_exited = true; break; }
            sleep_ms(10u);
        }
        if (!child_exited) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
        }
        ssize_t rd = read(pfd[0], &res, sizeof(res));
        (void)rd;
    }
    close(pfd[0]);
    rm_tree("r8s");
    uint64_t dt_max = IS_TSAN ? 5000ull : 3500ull;
    CHECK(child_exited && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "R8a child exited cleanly (exited=%d status=0x%x)", (int)child_exited, status);
    CHECK(res.init_ok == 1, "R8a child initialized stuck render worker");
    CHECK(res.stuck == 1, "R8a dijun_bridge_shutdown returned stuck=true");
    CHECK(res.dt_ms >= 1800ull && res.dt_ms <= dt_max,
          "R8a shutdown bounded ~2000ms (got %llums, max=%llu)",
          (unsigned long long)res.dt_ms, (unsigned long long)dt_max);
    CHECK(res.stop_calls >= 1u, "R8a fn_pcm_stop called (%u)", res.stop_calls);
    CHECK(res.reaped_after == res.reaped_before && res.active_before == 1u && res.active_after == 1u,
          "R8a reap_session skipped (reaped %u->%u active %u->%u)",
          res.reaped_before, res.reaped_after, res.active_before, res.active_after);
    CHECK(res.live_before == 1 && res.live_after == 1,
          "R8a pcm kept open for OS exit (%d->%d)", res.live_before, res.live_after);
    CHECK(res.sock_unlinked == 1, "R8a listen socket path unlinked");
    CHECK(res.client_still_open == 1, "R8a client_fd not closed while worker stuck");

    /* R8b (P1-E4): render_io_pin_cnt > 0 concurrent detach must NOT prematurely close PCM */
    hw_reset(true);
    setup_usb_sysroot_rates(sysroot, true, "48000", NULL);
    setenv("DIJUN_USB_DAC_SYSROOT", sysroot, 1);
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "R8b init");
    install_hw(&ctx, true);
    struct dijun_audio_open_req oreq = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "R8b open");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "R8b start");
    void *orig_pcm = ctx.streams[0].tinyalsa_pcm;
    uint32_t orig_dev = ctx.streams[0].pcm_device_id;

    g_hw.block_c0_write = true;
    g_hw.release_c0_write = false;
    g_hw.in_c0_write = false;
    push_ring_s16(ring, 480u, 1000);
    struct r3_commit_arg ca = { .ctx = &ctx, .sid = oresp.stream_id, .frames = 480u };
    pthread_t wth, ith;
    pthread_create(&wth, NULL, r3_commit_fn, &ca);
    wait_in_c0_write();

    pthread_mutex_lock(&g_hw.mu);
    g_hw.block_c0_stop = true;
    g_hw.release_c0_stop = false;
    g_hw.in_c0_stop = false;
    g_hw.pinned_stop_pcm = orig_pcm;
    pthread_mutex_unlock(&g_hw.mu);
    pthread_create(&ith, NULL, r8b_interrupt_fn, &ctx);

    pthread_mutex_lock(&g_hw.mu);
    while (!g_hw.in_c0_stop || g_hw.in_c0_write) {
        pthread_cond_wait(&g_hw.cv, &g_hw.mu);
    }
    pthread_mutex_unlock(&g_hw.mu);
    sleep_ms(15u);

    pthread_mutex_lock(&ctx.stream_lock);
    uint32_t pin_now = ctx.streams[0].render_io_pin_cnt;
    void *io_pcm_now = ctx.streams[0].render_io_pcm;
    pthread_mutex_unlock(&ctx.stream_lock);
    CHECK(pin_now == 1u && io_pcm_now == orig_pcm,
          "R8b render_io_pcm stays pinned while render_io_pin_cnt=%u", pin_now);

    CHECK(xr_audio_set_route_ex(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET, 0u) == 0, "R8b route USB");
    pthread_mutex_lock(&ctx.stream_lock);
    bool close_pend = ctx.streams[0].render_io_pcm_close_pending;
    void *cur_pcm = ctx.streams[0].tinyalsa_pcm;
    pthread_mutex_unlock(&ctx.stream_lock);
    pthread_mutex_lock(&g_hw.mu);
    bool closed_early = g_hw.saw_close_while_in_stop;
    int dev_cnt_during = (orig_dev < 8u) ? g_hw.c0_dev_open_cnt[orig_dev] : -1;
    g_hw.release_c0_stop = true;
    pthread_cond_broadcast(&g_hw.cv);
    pthread_mutex_unlock(&g_hw.mu);
    CHECK(!closed_early && dev_cnt_during == 1 && close_pend && cur_pcm != orig_pcm,
          "R8b detach deferred close while pin_cnt>0 (early=%d dev_cnt=%d pend=%d)",
          (int)closed_early, dev_cnt_during, (int)close_pend);

    pthread_join(ith, NULL);
    pthread_join(wth, NULL);
    pthread_mutex_lock(&g_hw.mu);
    int dev_cnt_after = (orig_dev < 8u) ? g_hw.c0_dev_open_cnt[orig_dev] : -1;
    bool closed_early_after = g_hw.saw_close_while_in_stop;
    pthread_mutex_unlock(&g_hw.mu);
    CHECK(!closed_early_after && dev_cnt_after == 0,
          "R8b orig pcm closed cleanly after pin released (early=%d dev_cnt=%d)",
          (int)closed_early_after, dev_cnt_after);

    munmap(ring, oresp.ring_bytes);
    close(sfd); close(efd);
    xr_audio_deinit(&ctx);
    CHECK(g_hw.live_pcm == 0, "R8b live_pcm == 0");
    printf("[R8] PASS stuck_dt=%llums pin_defer=ok\n", (unsigned long long)res.dt_ms);
}

int main(int argc, char **argv) {
    pthread_mutex_init(&g_hw.mu, NULL);
    pthread_cond_init(&g_hw.cv, NULL);

    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : getenv("DIJUN_TEST_SOCK_DIR");
    if (!base || !base[0]) base = ".";
    char work[384];
    snprintf(work, sizeof(work), "%s/r8r6_%d", base, (int)getpid());
    mk_dir_p(work);
    CHECK(chdir(work) == 0, "chdir work");

    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", "diag.log", 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", "runtime.state", 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", "pnp.state", 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", "profile.conf", 1);
    setenv("DIJUN_AUDIO_SEED_VERSION_PATH", "seed.ver", 1);
    setenv("DIJUN_TYPEC_ROUTER_STATE_ROOT", ".", 1);

    int fd0 = count_open_fds();
    test_r1_p0_3_usb_mixer("sys");
    test_r2_p1_06_nonblocking_pm("sys");
    test_r3_p1_07_pa_and_ebusy("sys");
    test_r4_p1_08_zero_buf_oob();
    test_r5_p1_10_soft_pending("sys");
    test_r6_p1_11_route_sync_and_shutdown();
    test_r7_p2_checks("sys", "diag.log");
    test_r8_p0_e1_stuck_worker_and_p1_e4_pin("sys");
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -99;
    CHECK(fd_delta == 0, "fd_delta == 0 (fd0=%d fd1=%d)", fd0, fd1);

    (void)chdir("..");
    rm_tree(work);
    pthread_cond_destroy(&g_hw.cv);
    pthread_mutex_destroy(&g_hw.mu);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY: pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0) ? 0 : 1;
}
