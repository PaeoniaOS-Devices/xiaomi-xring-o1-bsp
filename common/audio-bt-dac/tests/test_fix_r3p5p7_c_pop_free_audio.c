/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p7_c_pop_free_audio.c - R3.5.7-C Flagship Waveform, Causal Order,
 * Latency & Concurrency Anti-Pop Regression Suite (3a + 3b + 1b boundary).
 *
 * Verifies in 3 modes (GCC -O2 -D_FORTIFY_SOURCE=3 -Werror, Clang ASan+UBSan+LSan, Clang TSan):
 *   W1. Deferred USB insert (10ms throttle, S16_LE & S32_LE-only single-open fast path,
 *       sound_mode=spatial_dap): 30ms zero pre-roll, SpatialDap IIR zeroed, first non-zero sample <= 40 LSB,
 *       smooth >=30ms fade-in.
 *   W2. Sync SET_ROUTE(USB): PATH B (spatial_dap + 30ms zero pre-roll + 30ms linear fade-in) & PATH A
 *       (Bit-Perfect 16/24/32-bit 30ms zero pre-roll + <=40 LSB linear fade-in + 100% bit-exact
 *       steady-state passthrough post-fade and on initial open).
 *   W3. Inline unplug fallback (USB -> SPEAKER across usb_dac_fd & tinyalsa_pcm unplug errors):
 *       strict causal timeline (USB_CLOSE < SPATIAL_DAP_ZERO_AT_XML < AR_APPLY_SPEAKER < CARD0_OPEN <
 *       40ms zero pre-roll), interrupted sentinel chunk DROPPED (never replayed on card0),
 *       cached audio_runtime.state usb_dac_connected=0 + usb_inline_fallbacks=1 preserved,
 *       USB_MIC->BUILTIN_MIC demotion, zero FE1 leak on ULL, DSD+PCM peer count, and smooth fade.
 *   W4. Sync SET_ROUTE (USB -> SPEAKER + usb_dac_caps refresh, SPEAKER -> EARPIECE/WIRED_HEADSET,
 *       redundant late SET_ROUTE idempotence, SET_CALL_MODE preserving armed mute_ramp, 1b guard).
 *   W5. E2E VDI Ring 3 reopen, standard VDI SetExtraParams route reconciliation pop guard (W5b),
 *       and mid-play hotplug -> Ring 2 EBUSY -> Ring 3 was_on_usb preservation (W5c).
 *   W6. Native DSD & DoP DSD Fail-Closed (including W6c VDI SetExtraParams/SelectScene + auto-resume):
 *       zero PCM pre-roll, zero ramp, zero card0 writes, zero speaker XML wake.
 *   W7. Production typec_router_watch_* FSM + real bridge socket: 15/30/60/200ms ladder -> poll(-1),
 *       <10ms unplug hint, USB_MIC & DP coexistence sync, 250ms suppression vs power_supply/extcon add,
 *       sound ACTION=add rapid replug, and sidecar_bridge restart counter self-heal.
 *   W8. 4-thread TSan concurrency torture with pop guard + SpatialDap active (fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "iaudio_manager_vdi.h"
extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include "xr_audio_backend.h"
#include "xr_spatial_dap_dap.h"
#include "xr_usb_dac.h"

#define DIJUN_TYPEC_AUDIO_LIB 1
#include "dijun_typec_audio_router.c"
#undef DIJUN_TYPEC_AUDIO_LIB

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_W(cond, fmt, ...)                                                        \
    do {                                                                               \
        if (cond) {                                                                    \
            atomic_fetch_add(&g_pass, 1);                                              \
        } else {                                                                       \
            atomic_fetch_add(&g_fail, 1);                                              \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        }                                                                              \
    } while (0)

/* TinyALSA ABI mirror matching xr_audio_backend.c */
#define TINYALSA_PCM_OUT        0x00000000u
#define TINYALSA_PCM_FORMAT_S16 0u
#define TINYALSA_PCM_FORMAT_S32_LE 1u
struct test_tinyalsa_cfg {
    unsigned int channels;
    unsigned int rate;
    unsigned int period_size;
    unsigned int period_count;
    unsigned int format;
    unsigned int start_threshold;
    unsigned int stop_threshold;
    unsigned int silence_threshold;
    unsigned int silence_size;
    int avail_min;
};

struct test_alsa_xferi {
    long result;
    void *buf;
    unsigned long frames;
};
#define TEST_SNDRV_PCM_IOCTL_PREPARE       _IO('A', 0x40)
#define TEST_SNDRV_PCM_IOCTL_WRITEI_FRAMES _IOWR('A', 0x50, struct test_alsa_xferi)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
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

static void write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(s);
        ssize_t w = write(fd, s, len);
        (void)w;
        close(fd);
    }
}

static void setup_usb_sysroot(const char *root, bool present, bool has_dev_node, bool s32_only) {
    char p[512];
    snprintf(p, sizeof(p), "%s/proc/asound/card1", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", root);
    mk_dir_p(p);

    snprintf(p, sizeof(p), "%s/proc/asound/cards", root);
    if (present) {
        write_file_str(p,
                       " 0 [xringaudio     ]: xring-audio - xring-audio\n"
                       " 1 [KT_USB_AUDIO   ]: USB-Audio - KTMicro KT_USB_AUDIO\n");
    } else {
        write_file_str(p, " 0 [xringaudio     ]: xring-audio - xring-audio\n");
    }

    snprintf(p, sizeof(p), "%s/proc/asound/card1/usbid", root);
    if (present) write_file_str(p, "31b2:0011\n");
    else (void)unlink(p);

    snprintf(p, sizeof(p), "%s/proc/asound/card1/stream0", root);
    if (present) {
        if (s32_only) {
            write_file_str(p,
                           "KTMicro KT_USB_AUDIO at usb-xhci, full speed : USB Audio\n\n"
                           "Playback:\n"
                           "  Status: Stop\n"
                           "  Interface 1\n"
                           "    Altset 1\n"
                           "    Format: S32_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000, 96000\n");
        } else {
            write_file_str(p,
                           "KTMicro KT_USB_AUDIO at usb-xhci, full speed : USB Audio\n\n"
                           "Playback:\n"
                           "  Status: Stop\n"
                           "  Interface 1\n"
                           "    Altset 1\n"
                           "    Format: S16_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000\n"
                           "  Interface 1\n"
                           "    Altset 2\n"
                           "    Format: S24_3LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000, 96000, 176400\n"
                           "  Interface 1\n"
                           "    Altset 3\n"
                           "    Format: S32_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000, 96000, 176400\n"
                           "  Interface 1\n"
                           "    Altset 4\n"
                           "    Format: SPECIAL DSD_U32_BE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 88200, 176400\n");
        }
    } else {
        (void)unlink(p);
    }

    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    if (present && has_dev_node) write_file_str(p, "pcm");
    else (void)unlink(p);
}

static void write_pnp_state(const char *pnp_path, int ev_type, uint32_t route_id,
                            int has_mic, int card_idx, uint64_t seq) {
    char buf[512];
    int pnp_dev = (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 8 : 0;
    int ohos_dev = (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 22 : 2;
    snprintf(buf, sizeof(buf),
             "event_type=%d\n"
             "pnp_device_type=%d\n"
             "ohos_device_type=%d\n"
             "has_mic=%d\n"
             "card_idx=%d\n"
             "dev_idx=0\n"
             "route_id=%u\n"
             "in_route_id=%u\n"
             "seq=%llu\n"
             "name=%s\n",
             ev_type, pnp_dev, ohos_dev, has_mic, card_idx, route_id,
             (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET && has_mic)
                 ? DIJUN_AUDIO_ROUTE_USB_MIC
                 : DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
             (unsigned long long)seq,
             (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? "usb_headset" : "speaker");
    write_file_str(pnp_path, buf);
}

/* ---------------- Waveform & Causal Timeline Capture Mock ---------------- */

#define CAP_MAX_FRAMES 16384u

struct wave_cap {
    int16_t  s16[CAP_MAX_FRAMES * 2u]; /* normalized S16 (S32>>16 for S32_LE USB) */
    uint32_t frames;
    uint32_t writes;
};

struct mock_pcm_h {
    unsigned int card;
    unsigned int device;
    unsigned int rate;
    unsigned int channels;
    unsigned int format;
    atomic_int closed;
};

static pthread_mutex_t g_cap_mu = PTHREAD_MUTEX_INITIALIZER;
static struct wave_cap g_card0_cap;
static struct wave_cap g_usb_cap;
static struct xr_audio_ctx *g_observed_ctx = NULL;

static atomic_int  g_seq_gen = 0;
static atomic_int  g_seq_usb_close = 0;
static atomic_int  g_seq_ar_speaker = 0;
static atomic_int  g_seq_card0_open = 0;
static atomic_int  g_seq_card0_first_write = 0;
static atomic_int  g_ar_speaker_calls = 0;
static atomic_int  g_spatial_dap_nonzero_at_ar_speaker = -1;
static atomic_int  g_usb_open_attempts = 0;
static atomic_int  g_live_pcm_handles = 0;

static atomic_int  g_inject_usb_pcm_open_fail = 0;
static atomic_int  g_inject_usb_s32_only = 0;
static atomic_int  g_inject_usb_pcm_write_errno = 0;
static atomic_int  g_inject_usb_ioctl_err = 0;
static atomic_int  g_inject_card0_open_fail_once = 0;
static atomic_int  g_inject_card0_epipe_once = 0;
static atomic_int  g_card0_prepare_cnt = 0;

static bool is_spatial_dap_spatial_zero(const struct xr_spatial_dap_ctx *d) {
    if (!d) return true;
    const struct xr_spatial_dap_spatial_state *sp = &d->spatial;
    for (int c = 0; c < 2; c++) {
        if (sp->z1_bass[c] != 0.0 || sp->z2_bass[c] != 0.0 ||
            sp->z1_pres[c] != 0.0 || sp->z2_pres[c] != 0.0 ||
            sp->z1_air[c]  != 0.0 || sp->z2_air[c]  != 0.0) {
            return false;
        }
    }
    for (int i = 0; i < 24; i++) {
        if (sp->xtalk_buf[i][0] != 0 || sp->xtalk_buf[i][1] != 0) return false;
    }
    return true;
}

static void harness_reset(struct xr_audio_ctx *obs_ctx) {
    pthread_mutex_lock(&g_cap_mu);
    memset(&g_card0_cap, 0, sizeof(g_card0_cap));
    memset(&g_usb_cap, 0, sizeof(g_usb_cap));
    g_observed_ctx = obs_ctx;
    pthread_mutex_unlock(&g_cap_mu);
    atomic_store(&g_seq_gen, 0);
    atomic_store(&g_seq_usb_close, 0);
    atomic_store(&g_seq_ar_speaker, 0);
    atomic_store(&g_seq_card0_open, 0);
    atomic_store(&g_seq_card0_first_write, 0);
    atomic_store(&g_ar_speaker_calls, 0);
    atomic_store(&g_spatial_dap_nonzero_at_ar_speaker, -1);
    atomic_store(&g_usb_open_attempts, 0);
    atomic_store(&g_inject_usb_pcm_open_fail, 0);
    atomic_store(&g_inject_usb_s32_only, 0);
    atomic_store(&g_inject_usb_pcm_write_errno, 0);
    atomic_store(&g_inject_usb_ioctl_err, 0);
    atomic_store(&g_inject_card0_open_fail_once, 0);
    atomic_store(&g_inject_card0_epipe_once, 0);
    atomic_store(&g_card0_prepare_cnt, 0);
}

static void harness_clear_waves(void) {
    pthread_mutex_lock(&g_cap_mu);
    memset(&g_card0_cap, 0, sizeof(g_card0_cap));
    memset(&g_usb_cap, 0, sizeof(g_usb_cap));
    pthread_mutex_unlock(&g_cap_mu);
    atomic_store(&g_seq_card0_first_write, 0);
}

static void record_wave(struct wave_cap *cap, const void *data, unsigned int frames,
                        unsigned int ch, unsigned int fmt) {
    if (!cap || !data || frames == 0u) return;
    if (ch < 1u || ch > 2u) ch = 2u;
    pthread_mutex_lock(&g_cap_mu);
    cap->writes++;
    for (unsigned int f = 0; f < frames && cap->frames < CAP_MAX_FRAMES; f++) {
        int16_t l = 0, r = 0;
        if (fmt == TINYALSA_PCM_FORMAT_S32_LE) {
            const int32_t *p32 = (const int32_t *)data;
            l = (int16_t)(p32[f * ch + 0u] >> 16);
            r = (ch == 2u) ? (int16_t)(p32[f * ch + 1u] >> 16) : l;
        } else if (fmt == TINYALSA_PCM_FORMAT_S24_3LE) {
            const uint8_t *b = (const uint8_t *)data + (size_t)f * ch * 3u;
            uint16_t ul = (uint16_t)b[1] | ((uint16_t)b[2] << 8u);
            memcpy(&l, &ul, sizeof(l));
            if (ch == 2u) {
                uint16_t ur = (uint16_t)b[4] | ((uint16_t)b[5] << 8u);
                memcpy(&r, &ur, sizeof(r));
            } else {
                r = l;
            }
        } else if (fmt == TINYALSA_PCM_FORMAT_S24_LE) {
            const int32_t *p32 = (const int32_t *)data;
            l = (int16_t)((p32[f * ch + 0u] >> 8) & 0xFFFF);
            r = (ch == 2u) ? (int16_t)((p32[f * ch + 1u] >> 8) & 0xFFFF) : l;
        } else {
            const int16_t *p16 = (const int16_t *)data;
            l = p16[f * ch + 0u];
            r = (ch == 2u) ? p16[f * ch + 1u] : l;
        }
        cap->s16[cap->frames * 2u + 0u] = l;
        cap->s16[cap->frames * 2u + 1u] = r;
        cap->frames++;
    }
    pthread_mutex_unlock(&g_cap_mu);
}

static int mock_ar_apply(void *ar, const char *name) {
    (void)ar;
    if (name && strcmp(name, "speaker") == 0) {
        int seq = atomic_fetch_add(&g_seq_gen, 1) + 1;
        atomic_fetch_add(&g_ar_speaker_calls, 1);
        atomic_store(&g_seq_ar_speaker, seq);
        pthread_mutex_lock(&g_cap_mu);
        struct xr_audio_ctx *obs = g_observed_ctx;
        pthread_mutex_unlock(&g_cap_mu);
        if (obs) {
            bool z = is_spatial_dap_spatial_zero(&obs->spatial_dap);
            atomic_store(&g_spatial_dap_nonzero_at_ar_speaker, z ? 0 : 1);
        }
    }
    return 0;
}

static int mock_ar_reset(void *ar, const char *name) {
    (void)ar;
    (void)name;
    return 0;
}

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg_raw) {
    (void)flags;
    const struct test_tinyalsa_cfg *cfg = (const struct test_tinyalsa_cfg *)cfg_raw;
    if (card >= 1u) {
        atomic_fetch_add(&g_usb_open_attempts, 1);
        if (atomic_load(&g_inject_usb_pcm_open_fail)) {
            errno = ENODEV;
            return NULL;
        }
        if (atomic_load(&g_inject_usb_s32_only) && cfg && cfg->format != TINYALSA_PCM_FORMAT_S32_LE) {
            errno = EINVAL;
            return NULL;
        }
    } else {
        if (atomic_exchange(&g_inject_card0_open_fail_once, 0) != 0) {
            errno = EBUSY;
            return NULL;
        }
        int seq = atomic_fetch_add(&g_seq_gen, 1) + 1;
        atomic_store(&g_seq_card0_open, seq);
    }
    struct mock_pcm_h *h = (struct mock_pcm_h *)calloc(1, sizeof(*h));
    if (!h) return NULL;
    h->card = card;
    h->device = device;
    h->rate = cfg ? cfg->rate : 48000u;
    h->channels = cfg ? cfg->channels : 2u;
    h->format = cfg ? cfg->format : TINYALSA_PCM_FORMAT_S16;
    atomic_store(&h->closed, 0);
    atomic_fetch_add(&g_live_pcm_handles, 1);
    return h;
}

static int mock_pcm_is_ready(const void *pcm) {
    const struct mock_pcm_h *h = (const struct mock_pcm_h *)pcm;
    return (h && atomic_load(&h->closed) == 0) ? 1 : 0;
}

static int mock_pcm_close(void *pcm) {
    struct mock_pcm_h *h = (struct mock_pcm_h *)pcm;
    if (!h) return 0;
    if (atomic_exchange(&h->closed, 1) != 0) {
        atomic_fetch_add(&g_fail, 1);
        return -EBADF;
    }
    if (h->card >= 1u) {
        int seq = atomic_fetch_add(&g_seq_gen, 1) + 1;
        atomic_store(&g_seq_usb_close, seq);
    }
    atomic_fetch_sub(&g_live_pcm_handles, 1);
    free(h);
    return 0;
}

static int mock_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    struct mock_pcm_h *h = (struct mock_pcm_h *)pcm;
    if (!h || atomic_load(&h->closed) != 0) {
        errno = EBADFD;
        return -1;
    }
    if (h->card >= 1u) {
        int e = atomic_load(&g_inject_usb_pcm_write_errno);
        if (e != 0) {
            errno = e;
            return -1;
        }
        record_wave(&g_usb_cap, data, frames, h->channels, h->format);
        return (int)frames;
    }
    if (atomic_exchange(&g_inject_card0_epipe_once, 0) != 0) {
        errno = EPIPE;
        return -1;
    }
    int prev = 0;
    if (atomic_compare_exchange_strong(&g_seq_card0_first_write, &prev, 1)) {
        int seq = atomic_fetch_add(&g_seq_gen, 1) + 1;
        atomic_store(&g_seq_card0_first_write, seq);
    }
    record_wave(&g_card0_cap, data, frames, h->channels, h->format);
    return (int)frames;
}

static int mock_pcm_prepare(void *pcm) {
    struct mock_pcm_h *h = (struct mock_pcm_h *)pcm;
    if (!h || atomic_load(&h->closed) != 0) return -EBADFD;
    if (h->card == 0u) atomic_fetch_add(&g_card0_prepare_cnt, 1);
    return 0;
}

static const char *mock_pcm_get_error(const void *pcm) {
    (void)pcm;
    return "mock_pcm_err";
}

static int mock_usb_ioctl(int fd, unsigned long req, void *arg) {
    if (fd < 0) { errno = EBADF; return -1; }
    if (req == TEST_SNDRV_PCM_IOCTL_PREPARE) return 0;
    if (req == TEST_SNDRV_PCM_IOCTL_WRITEI_FRAMES && arg) {
        int err = atomic_load(&g_inject_usb_ioctl_err);
        if (err < 0) {
            errno = -err;
            return -1;
        }
        struct test_alsa_xferi *xf = (struct test_alsa_xferi *)arg;
        xf->result = (long)xf->frames;
        record_wave(&g_usb_cap, xf->buf, (unsigned int)xf->frames, 2u, TINYALSA_PCM_FORMAT_S16);
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static struct xr_audio_ctx *alloc_ctx(void) {
    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)calloc(1, sizeof(*ctx));
    CHECK_W(ctx != NULL, "calloc xr_audio_ctx");
    CHECK_W(xr_audio_init(ctx, true) == 0, "xr_audio_init");
    ctx->mock_mode = false;
    ctx->smartpa_protected = true;
    ctx->dsp_hw_verified = true;
    __atomic_store_n(&ctx->calr_valid, true, __ATOMIC_RELEASE);
    ctx->ar_handle = (void *)(uintptr_t)0x1234u;
    ctx->fn_ar_apply_and_update = mock_ar_apply;
    ctx->fn_ar_reset_and_update = mock_ar_reset;
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_writei = mock_pcm_writei;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
    ctx->fn_usb_ioctl = mock_usb_ioctl;
    /* Match live device default: sound_mode=spatial_dap, usb_dac_bit_perfect=0, ramp=15 (floor->30) */
    struct dijun_audio_profile_cfg prof;
    xr_audio_get_profile(ctx, &prof);
    prof.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    prof.usb_dac_bit_perfect = 0u;
    prof.headset_mute_ramp_ms = 15u;
    CHECK_W(xr_audio_set_profile(ctx, &prof) == 0, "enable spatial_dap default profile");
    return ctx;
}

static void free_ctx(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    xr_audio_deinit(ctx);
    free(ctx);
}

static int open_mapped(struct xr_audio_ctx *ctx, const struct dijun_audio_open_req *req,
                       struct dijun_audio_open_resp *resp, struct dijun_audio_shm_ring **out_ring,
                       int *out_sfd, int *out_efd) {
    int sfd = -1, efd = -1;
    int rc = xr_audio_open_stream(ctx, false, req, resp, &sfd, &efd);
    if (rc != 0) return rc;
    /* Restore simulated SmartPA protection after refresh_smartpa_status() (host has no mixer kctls). */
    ctx->smartpa_protected = true;
    ctx->dsp_hw_verified = true;
    __atomic_store_n(&ctx->calr_valid, true, __ATOMIC_RELEASE);
    void *m = mmap(NULL, resp->ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    if (m == MAP_FAILED) {
        close(sfd); close(efd);
        (void)xr_audio_close_stream(ctx, resp->stream_id);
        return -ENOMEM;
    }
    *out_ring = (struct dijun_audio_shm_ring *)m;
    *out_sfd = sfd;
    *out_efd = efd;
    rc = xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_RENDER, resp->stream_id, 0);
    return rc;
}

static void close_mapped(struct xr_audio_ctx *ctx, uint32_t sid,
                         struct dijun_audio_shm_ring *ring, uint32_t rbytes, int sfd, int efd) {
    (void)xr_audio_close_stream(ctx, sid);
    if (ring) munmap(ring, rbytes);
    if (sfd >= 0) close(sfd);
    if (efd >= 0) close(efd);
}

static struct xr_audio_stream *find_s(struct xr_audio_ctx *ctx, uint32_t sid) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use && ctx->streams[i].stream_id == sid) return &ctx->streams[i];
    }
    return NULL;
}

/* Push a loud constant-envelope 1kHz-like alternating wave (excites HPF + SpatialDap IIR strongly). */
static void push_s16_tone(struct dijun_audio_shm_ring *ring, uint32_t frames, int16_t amp) {
    uint32_t cap = ring->capacity_frames;
    uint32_t bpf = ring->bytes_per_frame;
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    for (uint32_t f = 0; f < frames; f++) {
        uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
        /* 1 kHz sine @ 48 kHz with non-zero starting phase so f=0 is already at peak! */
        double ang = 2.0 * 3.14159265358979323846 * (double)f / 48.0 + 1.5707963267948966;
        int16_t vl = (int16_t)((double)amp * cos(ang));
        int16_t vr = (int16_t)((double)amp * sin(ang));
        if (f == 0u) { vl = amp; vr = -amp; } /* worst-case full-amplitude step at frame 0 */
        int16_t *p = (int16_t *)(void *)(base + (size_t)idx * bpf);
        p[0] = vl;
        p[1] = vr;
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

/* Push constant DC level (ideal for USB headset slope inspection where no HPF runs). */
static void push_s16_dc(struct dijun_audio_shm_ring *ring, uint32_t frames, int16_t amp) {
    uint32_t cap = ring->capacity_frames;
    uint32_t bpf = ring->bytes_per_frame;
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    for (uint32_t f = 0; f < frames; f++) {
        uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
        int16_t *p = (int16_t *)(void *)(base + (size_t)idx * bpf);
        p[0] = amp;
        p[1] = -amp;
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

/* Analyze captured waveform: leading zero count, first non-zero sample magnitude, max ramp step. */
struct wave_stats {
    uint32_t total_frames;
    uint32_t leading_zero_frames;
    int32_t  first_nonzero_abs;
    int32_t  early_10ms_peak;
    int32_t  late_steady_peak;
};

static struct wave_stats inspect_wave(const struct wave_cap *cap) {
    struct wave_stats st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_lock(&g_cap_mu);
    st.total_frames = cap->frames;
    bool seen_nz = false;
    uint32_t first_nz_idx = cap->frames;
    for (uint32_t f = 0; f < cap->frames; f++) {
        int32_t al = abs((int)cap->s16[f * 2u + 0u]);
        int32_t ar = abs((int)cap->s16[f * 2u + 1u]);
        int32_t m = (al > ar) ? al : ar;
        if (!seen_nz) {
            if (m == 0) {
                st.leading_zero_frames++;
            } else {
                seen_nz = true;
                first_nz_idx = f;
                st.first_nonzero_abs = m;
            }
        }
        if (seen_nz) {
            uint32_t rel = f - first_nz_idx;
            if (rel < 480u && m > st.early_10ms_peak) st.early_10ms_peak = m;
            if (rel >= 1440u && m > st.late_steady_peak) st.late_steady_peak = m;
        }
    }
    pthread_mutex_unlock(&g_cap_mu);
    return st;
}

/* ---------------- W1: Deferred USB Insert (S16_LE & S32_LE-only) ---------------- */

static void test_w1_deferred_usb_insert(const char *dac_root, const char *pnp_path) {
    for (int mode = 0; mode < 2; mode++) {
        bool s32_only = (mode == 1);
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        atomic_store(&g_inject_usb_s32_only, s32_only ? 1 : 0);
        setup_usb_sysroot(dac_root, false, false, s32_only);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 10ull + (uint64_t)mode);

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W1 open speaker m=%d", mode);
        struct xr_audio_stream *s = find_s(ctx, resp.stream_id);
        struct dijun_audio_xfer_resp xresp = {0};

        /* Prime SpatialDap IIR + xtalk buffer with loud audio on speaker */
        push_s16_tone(ring, 960u, 22000);
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 960u, &xresp) == 0, "W1 prime speaker m=%d", mode);
        CHECK_W(!is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W1 spatial_dap IIR non-zero before plug m=%d", mode);

        /* Early SET_ROUTE(USB) before pcmC1D0p exists */
        atomic_store(&g_inject_usb_pcm_open_fail, 1);
        setup_usb_sysroot(dac_root, true, false, s32_only);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W1 early SET_ROUTE m=%d", mode);
        CHECK_W(s->usb_dac_card_idx == -1, "W1 still on card0 before pcmC1D0p m=%d", mode);

        push_s16_tone(ring, 480u, 22000);
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W1 keep playing m=%d", mode);

        /* Wait 14ms (>10ms new throttle, <35ms old throttle!) and expose pcmC1D0p */
        atomic_store(&g_inject_usb_pcm_open_fail, 0);
        atomic_store(&g_usb_open_attempts, 0);
        setup_usb_sysroot(dac_root, true, true, s32_only);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 14000000L };
        (void)nanosleep(&ts, NULL);

        harness_clear_waves();
        uint64_t spatial_dap_resets_before = ctx->stat_pop_guard_spatial_dap_resets;
        for (int k = 0; k < 5; k++) {
            push_s16_dc(ring, 480u, 20000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0,
                    "W1 post-plug USB frame %d m=%d", k, mode);
        }
        CHECK_W(s->usb_dac_card_idx == 1, "W1 deferred attach succeeded within 14ms m=%d", mode);
        if (s32_only) {
            CHECK_W(atomic_load(&g_usb_open_attempts) == 1,
                    "W1 S32_LE-only fast path used 1 open attempt (got %d)",
                    atomic_load(&g_usb_open_attempts));
        }
        CHECK_W(ctx->stat_pop_guard_spatial_dap_resets > spatial_dap_resets_before,
                "W1 deferred attach reset SpatialDap IIR m=%d", mode);

        struct wave_stats ws = inspect_wave(&g_usb_cap);
        CHECK_W(ws.leading_zero_frames == 1440u,
                "W1 USB leading zero pre-roll == 1440 (30ms) m=%d (got %u)", mode, ws.leading_zero_frames);
        CHECK_W(ws.first_nonzero_abs > 0 && ws.first_nonzero_abs <= 40,
                "W1 USB first non-zero sample <= 40 LSB m=%d (got %d)", mode, ws.first_nonzero_abs);
        CHECK_W(ws.early_10ms_peak < ws.late_steady_peak / 2 && ws.late_steady_peak >= 16000,
                "W1 USB 30ms fade-in ramp smooth m=%d (early10ms=%d steady=%d)",
                mode, ws.early_10ms_peak, ws.late_steady_peak);

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
        CHECK_W(atomic_load(&g_live_pcm_handles) == 0, "W1 zero handle leak m=%d", mode);
    }
}

/* ---------------- W2: Sync SET_ROUTE(USB) PATH B & PATH A Bit-Perfect ---------------- */

static void test_w2_sync_usb_insert(const char *dac_root, const char *pnp_path) {
    /* W2a: PATH B (usb_dac_bit_perfect=0, sound_mode=spatial_dap) */
    {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        setup_usb_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 20ull);

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W2a open");
        struct dijun_audio_xfer_resp xresp = {0};
        push_s16_tone(ring, 960u, 22000);
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 960u, &xresp) == 0, "W2a prime spatial_dap");
        CHECK_W(!is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W2a spatial_dap primed");

        setup_usb_sysroot(dac_root, true, true, false);
        harness_clear_waves();
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W2a SET_ROUTE USB");
        CHECK_W(is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W2a spatial_dap IIR zeroed by sync SET_ROUTE(USB)");

        for (int k = 0; k < 5; k++) {
            push_s16_dc(ring, 480u, 20000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W2a USB frame %d", k);
        }
        struct wave_stats ws = inspect_wave(&g_usb_cap);
        CHECK_W(ws.leading_zero_frames == 1440u, "W2a 30ms zero pre-roll on sync USB (got %u)", ws.leading_zero_frames);
        CHECK_W(ws.first_nonzero_abs > 0 && ws.first_nonzero_abs <= 40,
                "W2a first non-zero <= 40 LSB (got %d)", ws.first_nonzero_abs);
        CHECK_W(ws.early_10ms_peak < ws.late_steady_peak / 2 && ws.late_steady_peak >= 16000,
                "W2a 30ms ramp verified (early=%d steady=%d)", ws.early_10ms_peak, ws.late_steady_peak);

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
    }

    /* W2b (R2 P0-2): PATH A Bit-Perfect (usb_dac_bit_perfect=1, 32-bit/96kHz) -> 30ms pre-roll +
     * smooth >=30ms 32-bit linear fade-in (first non-zero normalized <= 40 LSB) + byte-exact
     * steady-state passthrough once the 30ms transition completes. */
    {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(ctx, &prof);
        prof.usb_dac_bit_perfect = 1u;
        CHECK_W(xr_audio_set_profile(ctx, &prof) == 0, "W2b enable bit_perfect");

        setup_usb_sysroot(dac_root, true, true, false);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W2b set USB");
        struct dijun_audio_open_req req = {
            .sample_rate = 96000u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W2b open 32b/96k");
        struct xr_audio_stream *s = find_s(ctx, resp.stream_id);
        CHECK_W(s && s->bit_perfect_active, "W2b initially bit-perfect");

        /* Steady-state open (no pop_guard_reopen): first frame must be 100% bit-exact untouched! */
        uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
        uint32_t cap = ring->capacity_frames;
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
        for (uint32_t f = 0; f < 240u; f++) {
            uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
            int32_t *p32 = (int32_t *)(void *)(base + (size_t)idx * 8u);
            p32[0] = 0x40001234;
            p32[1] = -0x40001234;
        }
        __atomic_store_n(&ring->write_frames, wr + 240u, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 240u, &xresp) == 0, "W2b steady commit");
        CHECK_W(g_usb_cap.frames == 240u && g_usb_cap.s16[0] == (int16_t)(0x40001234 >> 16),
                "W2b steady-state open is 100%% bit-exact untouched (s0=%d)", g_usb_cap.s16[0]);

        /* Unplug to card0, then replug to USB -> triggers migrate_to_usb PATH A with 30ms pre-roll + 30ms fade */
        setup_usb_sysroot(dac_root, false, false, false);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W2b unplug to speaker");
        setup_usb_sysroot(dac_root, true, true, false);
        harness_clear_waves();
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W2b replug USB BP");
        CHECK_W(s->bit_perfect_active && s->pop_guard_preroll_frames == 2880u,
                "W2b PATH A armed 30ms@96k=2880 pre-roll (got %u)", s->pop_guard_preroll_frames);

        /* Push 8x 480 = 3840 frames (2880 transition + 960 steady-state) */
        uint64_t bytes_before = s->bit_perfect_bytes_tx;
        for (int k = 0; k < 8; k++) {
            wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
            for (uint32_t f = 0; f < 480u; f++) {
                uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
                int32_t *p32 = (int32_t *)(void *)(base + (size_t)idx * 8u);
                p32[0] = 0x50000000;
                p32[1] = -0x50000000;
            }
            __atomic_store_n(&ring->write_frames, wr + 480u, __ATOMIC_RELEASE);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W2b commit %d", k);
        }
        CHECK_W(s->bit_perfect_bytes_tx - bytes_before == 3840ull * 8ull,
                "W2b PATH A bytes track user PCM only (not pre-roll)");
        struct wave_stats ws = inspect_wave(&g_usb_cap);
        CHECK_W(ws.leading_zero_frames == 2880u && ws.total_frames == 2880u + 3840u,
                "W2b PATH A emitted 2880 zeros + 3840 frames (z=%u tot=%u)",
                ws.leading_zero_frames, ws.total_frames);
        CHECK_W(ws.first_nonzero_abs > 0 && ws.first_nonzero_abs <= 40,
                "W2b PATH A 32-bit first non-zero normalized <= 40 LSB (got %d)", ws.first_nonzero_abs);
        /* Frame index 2880 + 2880 + 100 is strictly past the 30ms fade -> 100% bit-exact */
        int16_t steady_l = g_usb_cap.s16[(2880u + 2880u + 100u) * 2u + 0u];
        CHECK_W(steady_l == (int16_t)(0x50000000 >> 16),
                "W2b PATH A 32-bit returns to 100%% bit-exact post-fade (got 0x%04x)",
                (unsigned)(uint16_t)steady_l);

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
    }

    /* W2c (R2 P0-2): Default usb_dac_bit_perfect=1 on 16-bit/48kHz (mid-play plug from speaker)
     * & 24-bit S24_3LE/48kHz (wide SHM ring unplug -> replug) PATH A linear fade-in + steady-state bit-exact */
    for (int fmt_case = 0; fmt_case < 2; fmt_case++) {
        uint32_t bw = (fmt_case == 0) ? 16u : 24u;
        uint32_t bpf = (fmt_case == 0) ? 4u : 6u;
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        /* Restore xr_audio_init default (usb_dac_bit_perfect=1) */
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(ctx, &prof);
        prof.usb_dac_bit_perfect = 1u;
        CHECK_W(xr_audio_set_profile(ctx, &prof) == 0, "W2c enable default bp=1 c=%d", fmt_case);

        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        if (fmt_case == 0) {
            setup_usb_sysroot(dac_root, false, false, false);
            CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W2c init spk c=0");
            struct dijun_audio_open_req req = {
                .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
                .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
                .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
            };
            CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W2c open 16b spk");
        } else {
            /* Open 24-bit S24_3LE wide ring on USB first, then move to speaker, then replug USB */
            setup_usb_sysroot(dac_root, true, true, false);
            CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W2c init usb c=1");
            struct dijun_audio_open_req req = {
                .sample_rate = 48000u, .channels = 2u, .bit_width = 24u, .ring_frames = 4096u,
                .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                                DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
                .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
            };
            CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W2c open 24b S24_3LE");
            setup_usb_sysroot(dac_root, false, false, false);
            CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W2c unplug 24b to spk");
        }

        setup_usb_sysroot(dac_root, true, true, false);
        harness_clear_waves();
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W2c hotplug USB c=%d", fmt_case);
        struct xr_audio_stream *s = find_s(ctx, resp.stream_id);
        CHECK_W(s && s->bit_perfect_active && s->bytes_per_frame == bpf &&
                s->pop_guard_preroll_frames == 1440u,
                "W2c default bp=1 entered PATH A with 30ms pre-roll c=%d (bp=%d bpf=%u pre=%u)",
                fmt_case, s ? (int)s->bit_perfect_active : 0,
                s ? s->bytes_per_frame : 0u, s ? s->pop_guard_preroll_frames : 0u);

        uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
        uint32_t cap = ring->capacity_frames;
        struct dijun_audio_xfer_resp xresp = {0};
        for (int k = 0; k < 5; k++) {
            uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
            for (uint32_t f = 0; f < 480u; f++) {
                uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
                uint8_t *dst = base + (size_t)idx * bpf;
                if (fmt_case == 0) {
                    int16_t v = 22000;
                    int16_t nv = -22000;
                    memcpy(dst + 0u, &v, 2u);
                    memcpy(dst + 2u, &nv, 2u);
                } else {
                    /* S24_3LE: +0x550000 (~+21760 in S16), -0x550000 */
                    dst[0] = 0x00u; dst[1] = 0x00u; dst[2] = 0x55u;
                    dst[3] = 0x00u; dst[4] = 0x00u; dst[5] = 0xABu;
                }
            }
            __atomic_store_n(&ring->write_frames, wr + 480u, __ATOMIC_RELEASE);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W2c commit %d c=%d", k, fmt_case);
        }
        struct wave_stats ws = inspect_wave(&g_usb_cap);
        CHECK_W(ws.leading_zero_frames == 1440u, "W2c PATH A 30ms zero pre-roll c=%d (z=%u)",
                fmt_case, ws.leading_zero_frames);
        CHECK_W(ws.first_nonzero_abs > 0 && ws.first_nonzero_abs <= 40,
                "W2c PATH A %u-bit first non-zero <= 40 LSB c=%d (got %d)",
                bw, fmt_case, ws.first_nonzero_abs);
        CHECK_W(ws.early_10ms_peak < ws.late_steady_peak / 2 && ws.late_steady_peak >= 20000,
                "W2c PATH A %u-bit smooth 30ms fade-in + steady full scale c=%d (early=%d steady=%d)",
                bw, fmt_case, ws.early_10ms_peak, ws.late_steady_peak);

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
    }
}

/* ---------------- W3: Inline Unplug Fallback (Causal Order + Pre-roll + Drop) ---------------- */

static void test_w3_inline_unplug_causal_and_waveform(const char *dac_root, const char *pnp_path,
                                                      const char *rt_path) {
    /* Test both tinyalsa_pcm USB (mode=0) and usb_dac_fd ioctl USB (mode=1) */
    for (int mode = 0; mode < 2; mode++) {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        setup_usb_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 30ull + (uint64_t)mode);
        setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_path, 1);

        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W3 set USB m=%d", mode);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_MIC) == 0, "W3 set USB_MIC m=%d", mode);
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W3 open USB m=%d", mode);
        struct xr_audio_stream *s = find_s(ctx, resp.stream_id);
        CHECK_W(s && s->usb_dac_card_idx == 1, "W3 active on USB m=%d", mode);

        if (mode == 1) {
            if (s->tinyalsa_pcm) {
                void *old = s->tinyalsa_pcm;
                s->tinyalsa_pcm = NULL;
                ctx->fn_pcm_close(old);
            }
            s->usb_dac_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            CHECK_W(s->usb_dac_fd >= 0, "W3 attach fake usb_dac_fd");
        }

        /* Frame 1 on USB: R4-A2 Fix 1 guarantees USB_HEADSET unconditionally bypasses SpatialDap;
         * verify SpatialDap stayed zero on USB, then prime speaker-path residual IIR to keep the
         * strict causal unplug SpatialDap-reset-before-AR_APPLY(speaker) invariant intact. */
        struct dijun_audio_xfer_resp xresp = {0};
        push_s16_tone(ring, 960u, 24000);
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 960u, &xresp) == 0, "W3 USB frame1 m=%d", mode);
        CHECK_W(is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W3 R4-A2 USB bypassed SpatialDap IIR m=%d", mode);
        {
            int16_t spk_prime[256u * 2u];
            for (size_t i = 0u; i < 256u; i++) {
                spk_prime[i * 2u + 0u] = (int16_t)((i & 4u) ? 20000 : -20000);
                spk_prime[i * 2u + 1u] = (int16_t)((i & 2u) ? -18000 : 18000);
            }
            xr_spatial_dap_process_s16(&ctx->spatial_dap, spk_prime, 256u, 48000u, 2u, false);
        }
        CHECK_W(!is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W3 SpatialDap IIR primed non-zero before unplug m=%d", mode);

        /* Reset timeline & inject unplug error (keep procfs STILL listing card1 to simulate 60ms lag!) */
        harness_reset(ctx);
        /* Also test transient -EPIPE recovery during card0 pre-roll on mode 0! */
        if (mode == 0) {
            atomic_store(&g_inject_card0_epipe_once, 1);
            atomic_store(&g_inject_usb_pcm_write_errno, ENODEV);
        } else {
            atomic_store(&g_inject_usb_ioctl_err, -EBADFD);
        }

        /* Frame 2: distinctive full-scale interrupted sentinel chunk that MUST BE DROPPED */
        push_s16_tone(ring, 480u, 27777);
        int rc2 = xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp);
        CHECK_W(rc2 == 0 && xresp.processed_frames == 480u,
                "W3 unplug fallback rc=0 processed=480 m=%d (rc=%d proc=%u)",
                mode, rc2, xresp.processed_frames);

        /* 1. Verify STRICT causal order: (USB close) -> (SpatialDap zeroed) -> (XML speaker) -> (card0 open) -> (card0 pre-roll) */
        int seq_ar = atomic_load(&g_seq_ar_speaker);
        int seq_c0 = atomic_load(&g_seq_card0_open);
        int seq_w0 = atomic_load(&g_seq_card0_first_write);
        if (mode == 0) {
            int seq_uc = atomic_load(&g_seq_usb_close);
            CHECK_W(seq_uc > 0 && seq_ar > seq_uc && seq_c0 > seq_ar && seq_w0 > seq_c0,
                    "W3 strict causal order USB_CLOSE(%d) < AR_SPK(%d) < CARD0_OPEN(%d) < PREROLL(%d)",
                    seq_uc, seq_ar, seq_c0, seq_w0);
            CHECK_W(atomic_load(&g_card0_prepare_cnt) == 1,
                    "W3 pre-roll recovered transient -EPIPE via PREPARE once");
        } else {
            CHECK_W(seq_ar > 0 && seq_c0 > seq_ar && seq_w0 > seq_c0,
                    "W3 fd causal order AR_SPK(%d) < CARD0_OPEN(%d) < PREROLL(%d)",
                    seq_ar, seq_c0, seq_w0);
        }
        CHECK_W(atomic_load(&g_spatial_dap_nonzero_at_ar_speaker) == 0,
                "W3 SpatialDap IIR was ALREADY zeroed before AR_APPLY(speaker) m=%d", mode);

        /* 2. Verify 40ms (1920 frames) pure digital zero pre-roll & interrupted frame DROPPED */
        struct wave_stats ws0 = inspect_wave(&g_card0_cap);
        CHECK_W(ws0.total_frames == 1920u && ws0.leading_zero_frames == 1920u,
                "W3 card0 received ONLY 1920 zero pre-roll frames (interrupted chunk dropped) m=%d (tot=%u z=%u)",
                mode, ws0.total_frames, ws0.leading_zero_frames);
        CHECK_W(s->pop_guard_dropped_frames == 480ull && ctx->stat_pop_guard_dropped_frames == 480ull,
                "W3 dropped frame counter == 480 m=%d", mode);

        /* 3. Verify audio_runtime.state preserved usb_dac_connected=0 + usb_inline_fallbacks=1 despite lagging procfs! */
        uint64_t rt_fb = 0ull;
        int rt_conn = 1;
        uint32_t rt_route = 0u;
        char rt_root[384];
        snprintf(rt_root, sizeof(rt_root), "%s", dac_root);
        char rt_in_root[512];
        snprintf(rt_in_root, sizeof(rt_in_root), "%s/data/vendor/dijun/audio_runtime.state", rt_root);
        mk_dir_p(rt_root);
        {
            char ddir[512];
            snprintf(ddir, sizeof(ddir), "%s/data/vendor/dijun", rt_root);
            mk_dir_p(ddir);
            char rbuf[2048];
            int rfd = open(rt_path, O_RDONLY | O_CLOEXEC);
            CHECK_W(rfd >= 0, "W3 audio_runtime.state created m=%d", mode);
            if (rfd >= 0) {
                ssize_t nr = read(rfd, rbuf, sizeof(rbuf) - 1u);
                close(rfd);
                if (nr > 0) {
                    rbuf[nr] = '\0';
                    write_file_str(rt_in_root, rbuf);
                }
            }
        }
        CHECK_W(typec_audio_parse_runtime_unplug_hint(rt_root, &rt_fb, &rt_conn, &rt_route) &&
                rt_fb == 1ull && rt_conn == 0 && rt_route == DIJUN_AUDIO_ROUTE_SPEAKER,
                "W3 audio_runtime.state reports fb=%llu conn=%d route=%u despite lagging procfs m=%d",
                (unsigned long long)rt_fb, rt_conn, rt_route, mode);
        /* R2 P0-3 sidecar check: active_in_route demoted from USB_MIC(104) -> BUILTIN_MIC(101) */
        CHECK_W(__atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_BUILTIN_MIC &&
                ctx->active_path_in[0] == '\0',
                "W3 sidecar demoted USB_MIC -> BUILTIN_MIC & cleared stale usb path m=%d (in=%u path='%s')",
                mode, __atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE), ctx->active_path_in);

        /* 4. Frames 3..7 on card0 speaker: verify 1ms lookahead zero-hold + <=40 LSB first sample + 30ms fade */
        for (int k = 0; k < 5; k++) {
            push_s16_tone(ring, 480u, 18000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0,
                    "W3 card0 post-unplug frame %d m=%d", k, mode);
        }
        struct wave_stats ws1 = inspect_wave(&g_card0_cap);
        CHECK_W(ws1.leading_zero_frames >= 1920u + 48u,
                "W3 card0 40ms pre-roll + 48-frame lookahead zero-hold contiguous m=%d (z=%u)",
                mode, ws1.leading_zero_frames);
        CHECK_W(ws1.first_nonzero_abs > 0 && ws1.first_nonzero_abs <= 40,
                "W3 card0 first non-zero sample <= 40 LSB (zero step jump) m=%d (got %d)",
                mode, ws1.first_nonzero_abs);
        CHECK_W(ws1.early_10ms_peak < ws1.late_steady_peak / 2 && ws1.late_steady_peak >= 8000,
                "W3 card0 30ms smooth fade-in verified m=%d (early=%d steady=%d)",
                mode, ws1.early_10ms_peak, ws1.late_steady_peak);

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
        CHECK_W(atomic_load(&g_live_pcm_handles) == 0, "W3 zero handle leak m=%d", mode);
    }

    /* W3b (R2 P1-7): ULL (dev=0) inline unplug must NOT leak active_fe_path_out[1];
     * and DSD trigger + PCM peer on same dead USB card still increments stat_usb_inline_fallbacks. */
    {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        setup_usb_sysroot(dac_root, true, true, false);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W3b set USB");
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_LOW_LATENCY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W3b open ULL USB");
        harness_reset(ctx);
        atomic_store(&g_inject_usb_pcm_write_errno, ENODEV);
        push_s16_tone(ring, 480u, 15000);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W3b ULL fallback ok");
        struct xr_audio_stream *s = find_s(ctx, resp.stream_id);
        CHECK_W(s && s->pcm_device_id == 0u && ctx->active_fe_path_out[1][0] == '\0' &&
                ctx->active_fe_path_out[0][0] != '\0',
                "W3b ULL migrated to dev=0 with ZERO active_fe_path_out[1] leak (dev=%u fe1='%s')",
                s ? s->pcm_device_id : 99u, ctx->active_fe_path_out[1]);
        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);

        /* Same-card Native DSD (trigger, fail-closed) + PCM peer (migrates ok) */
        ctx = alloc_ctx();
        harness_reset(ctx);
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(ctx, &prof);
        prof.usb_dac_bit_perfect = 1u;
        CHECK_W(xr_audio_set_profile(ctx, &prof) == 0, "W3b2 enable bp");
        setup_usb_sysroot(dac_root, true, true, false);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W3b2 set USB");
        struct dijun_audio_open_req r_pcm = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp_p = {0};
        struct dijun_audio_shm_ring *ring_p = NULL;
        int sfd_p = -1, efd_p = -1;
        CHECK_W(open_mapped(ctx, &r_pcm, &resp_p, &ring_p, &sfd_p, &efd_p) == 0, "W3b2 open PCM peer");

        struct dijun_audio_open_req r_dsd = {
            .sample_rate = 176400u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                            DIJUN_AUDIO_FLAG_USB_NATIVE_DSD,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp_d = {0};
        struct dijun_audio_shm_ring *ring_d = NULL;
        int sfd_d = -1, efd_d = -1;
        ctx->mock_mode = true;
        int drc = open_mapped(ctx, &r_dsd, &resp_d, &ring_d, &sfd_d, &efd_d);
        ctx->mock_mode = false;
        CHECK_W(drc == 0 && ring_d != NULL, "W3b2 open DSD trigger");
        struct xr_audio_stream *sd = find_s(ctx, resp_d.stream_id);
        struct xr_audio_stream *sp = find_s(ctx, resp_p.stream_id);
        if (sd && sp) {
            sd->usb_dac_card_idx = 1;
            sd->usb_dac_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            harness_reset(ctx);
            atomic_store(&g_inject_usb_ioctl_err, -ENODEV);
            __atomic_store_n(&ring_d->write_frames, 64ull, __ATOMIC_RELEASE);
            struct dijun_audio_xfer_resp xrd = {0};
            int rc_d = xr_audio_commit_render(ctx, resp_d.stream_id, 64u, &xrd);
            CHECK_W(rc_d == -ENODEV, "W3b2 DSD trigger fails-closed");
            CHECK_W(sp->usb_dac_card_idx < 1 && sp->pop_guard_preroll_emitted >= 1920ull &&
                    __atomic_load_n(&ctx->stat_usb_inline_fallbacks, __ATOMIC_ACQUIRE) == 1ull,
                    "W3b2 PCM peer migrated + 40ms preroll + stat_usb_inline_fallbacks==1 (fb=%llu pre=%llu)",
                    (unsigned long long)__atomic_load_n(&ctx->stat_usb_inline_fallbacks, __ATOMIC_ACQUIRE),
                    (unsigned long long)sp->pop_guard_preroll_emitted);
        }
        if (drc == 0) close_mapped(ctx, resp_d.stream_id, ring_d, resp_d.ring_bytes, sfd_d, efd_d);
        close_mapped(ctx, resp_p.stream_id, ring_p, resp_p.ring_bytes, sfd_p, efd_p);
        free_ctx(ctx);
    }
}

/* ---------------- W4: Sync SET_ROUTE & 1b In-Call Card0 Toggle ---------------- */

static void test_w4_sync_set_route_and_1b_boundary(const char *dac_root, const char *pnp_path) {
    /* W4a: Sync SET_ROUTE(USB -> SPEAKER) causal order + 40ms pre-roll + SpatialDap reset + 30ms fade */
    {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        setup_usb_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 40ull);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W4a set USB");

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W4a open USB");
        struct dijun_audio_xfer_resp xresp = {0};
        push_s16_tone(ring, 960u, 22000);
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 960u, &xresp) == 0, "W4a prime USB spatial_dap");
        CHECK_W(is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W4a R4-A2 USB bypassed SpatialDap IIR");
        {
            int16_t spk_prime[256u * 2u];
            for (size_t i = 0u; i < 256u; i++) {
                spk_prime[i * 2u + 0u] = (int16_t)((i & 4u) ? 20000 : -20000);
                spk_prime[i * 2u + 1u] = (int16_t)((i & 2u) ? -18000 : 18000);
            }
            xr_spatial_dap_process_s16(&ctx->spatial_dap, spk_prime, 256u, 48000u, 2u, false);
        }
        CHECK_W(!is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W4a spatial_dap primed");

        harness_reset(ctx);
        setup_usb_sysroot(dac_root, false, false, false);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W4a sync SET_ROUTE SPEAKER");
        /* R2 P1-4: Leaving USB via sync SET_ROUTE refreshes cached usb_dac_caps -> connected=0 */
        pthread_mutex_lock(&ctx->profile_lock);
        bool usb_conn_after = ctx->usb_dac_caps.connected;
        int32_t usb_card_after = ctx->usb_dac_caps.card_idx;
        pthread_mutex_unlock(&ctx->profile_lock);
        CHECK_W(!usb_conn_after && usb_card_after < 0,
                "W4a P1-4 sync SET_ROUTE leaving USB cleared cached usb_dac_caps (conn=%d card=%d)",
                (int)usb_conn_after, usb_card_after);
        int seq_uc = atomic_load(&g_seq_usb_close);
        int seq_ar = atomic_load(&g_seq_ar_speaker);
        int seq_c0 = atomic_load(&g_seq_card0_open);
        CHECK_W(seq_uc > 0 && seq_ar > seq_uc && seq_c0 > seq_ar,
                "W4a sync SET_ROUTE strict order USB_CLOSE(%d) < AR_SPK(%d) < CARD0_OPEN(%d)",
                seq_uc, seq_ar, seq_c0);
        CHECK_W(atomic_load(&g_spatial_dap_nonzero_at_ar_speaker) == 0,
                "W4a SpatialDap IIR zeroed before AR_APPLY(speaker)");

        /* Redundant late SET_ROUTE(SPEAKER) MUST NOT re-apply speaker XML or re-arm pop guard */
        int ar_before = atomic_load(&g_ar_speaker_calls);
        uint64_t arms_before = ctx->stat_pop_guard_arms;
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W4a idempotent late SET_ROUTE");
        CHECK_W(atomic_load(&g_ar_speaker_calls) == ar_before && ctx->stat_pop_guard_arms == arms_before,
                "W4a idempotent SET_ROUTE skipped duplicate XML/pop-guard (ar=%d/%d arms=%llu/%llu)",
                atomic_load(&g_ar_speaker_calls), ar_before,
                (unsigned long long)ctx->stat_pop_guard_arms, (unsigned long long)arms_before);

        for (int k = 0; k < 5; k++) {
            push_s16_tone(ring, 480u, 18000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W4a frame %d", k);
        }
        struct wave_stats ws = inspect_wave(&g_card0_cap);
        CHECK_W(ws.leading_zero_frames >= 1920u + 48u && ws.first_nonzero_abs > 0 && ws.first_nonzero_abs <= 40,
                "W4a sync SPEAKER pre-roll=%u first_nz=%d", ws.leading_zero_frames, ws.first_nonzero_abs);

        /* W4b: Sync card0 -> card0 route changes (SPEAKER -> WIRED_HEADSET -> EARPIECE) */
        harness_clear_waves();
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_WIRED_HEADSET) == 0, "W4b SET_ROUTE WIRED_HS");
        CHECK_W(is_spatial_dap_spatial_zero(&ctx->spatial_dap), "W4b spatial_dap reset on WIRED_HS");
        for (int k = 0; k < 5; k++) {
            push_s16_dc(ring, 480u, 18000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W4b frame %d", k);
        }
        struct wave_stats wh = inspect_wave(&g_card0_cap);
        CHECK_W(wh.leading_zero_frames == 1440u && wh.first_nonzero_abs > 0 && wh.first_nonzero_abs <= 40,
                "W4b WIRED_HS 30ms pre-roll=%u first_nz=%d", wh.leading_zero_frames, wh.first_nonzero_abs);

        harness_clear_waves();
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_EARPIECE) == 0, "W4b SET_ROUTE EARPIECE");
        for (int k = 0; k < 5; k++) {
            push_s16_dc(ring, 480u, 18000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W4b ear frame %d", k);
        }
        struct wave_stats we = inspect_wave(&g_card0_cap);
        CHECK_W(we.leading_zero_frames == 1920u && we.first_nonzero_abs > 0 && we.first_nonzero_abs <= 40,
                "W4b EARPIECE 40ms pre-roll=%u first_nz=%d", we.leading_zero_frames, we.first_nonzero_abs);

        /* W4c (1b guard): In-call EARPIECE -> SPEAKER toggle skips blocking pre-roll on background
         * primary media stream while keeping 30ms fade-in armed. */
        CHECK_W(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_IN_CALL) == 0, "W4c enter IN_CALL");
        struct xr_audio_stream *s = find_s(ctx, resp.stream_id);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W4c in-call EARPIECE->SPEAKER");
        CHECK_W(s && s->pop_guard_preroll_frames == 0u && s->pop_guard_fade_ms >= 30u,
                "W4c 1b in-call toggle avoids blocking pre-roll on primary stream (pre=%u fade=%u)",
                s ? s->pop_guard_preroll_frames : 99u, s ? s->pop_guard_fade_ms : 0u);
        CHECK_W(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "W4c leave IN_CALL");

        /* W4d (R2 P1-5): SET_ROUTE followed immediately by SET_CALL_MODE MUST preserve armed
         * pop-guard fade-in and lookahead hold frames (render_select_scene ordering). */
        harness_clear_waves();
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_WIRED_HEADSET) == 0, "W4d prep WIRED");
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W4d SET_ROUTE SPEAKER");
        CHECK_W(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_IN_COMMUNICATION) == 0,
                "W4d immediate SET_CALL_MODE(IN_COMMUNICATION)");
        CHECK_W(s && s->spk_dsp.mute_ramp.rem_frames > 0u && s->spk_dsp.mute_ramp.gain < 0.01f &&
                s->pop_guard_ramp_hold_frames == s->spk_dsp.la_len,
                "W4d P1-5 SET_CALL_MODE preserved mute_ramp & lookahead hold (rem=%u hold=%u la=%u)",
                s ? s->spk_dsp.mute_ramp.rem_frames : 0u,
                s ? s->pop_guard_ramp_hold_frames : 0u,
                s ? s->spk_dsp.la_len : 0u);
        for (int k = 0; k < 5; k++) {
            push_s16_tone(ring, 480u, 18000);
            CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "W4d frame %d", k);
        }
        struct wave_stats w4d = inspect_wave(&g_card0_cap);
        CHECK_W(w4d.leading_zero_frames >= 1920u + 48u &&
                w4d.first_nonzero_abs > 0 && w4d.first_nonzero_abs <= 40,
                "W4d P1-5 post SET_CALL_MODE smooth fade preserved (z=%u first_nz=%d)",
                w4d.leading_zero_frames, w4d.first_nonzero_abs);
        CHECK_W(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "W4d back NORMAL");

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
    }
}

/* ---------------- W5: E2E Ring 3 VDI open_stream Reopen ---------------- */

struct srv_loop_arg {
    struct dijun_bridge_server *srv;
    atomic_int stop;
};

static void *srv_loop_fn(void *arg) {
    struct srv_loop_arg *a = (struct srv_loop_arg *)arg;
    while (!atomic_load(&a->stop)) {
        (void)dijun_bridge_poll_once(a->srv, 5);
    }
    return NULL;
}

static void test_w5_ring3_vdi_reopen(const char *dac_root, const char *pnp_path) {
    setup_usb_sysroot(dac_root, true, true, false);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 50ull);

    char sdir[64], spath[96];
    snprintf(sdir, sizeof(sdir), "./w5s_%d", (int)getpid());
    (void)mkdir(sdir, 0755);
    snprintf(spath, sizeof(spath), "%s/audio.v1", sdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", spath, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);

    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = sdir;
    bcfg.audio_only = true;
    bcfg.mock_audio = true;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = getuid();
    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1, sizeof(*srv));
    CHECK_W(srv != NULL && dijun_bridge_init(srv, &bcfg) == 0, "W5 bridge init");
    srv->audio.mock_mode = false;
    srv->audio.smartpa_protected = true;
    srv->audio.dsp_hw_verified = true;
    __atomic_store_n(&srv->audio.calr_valid, true, __ATOMIC_RELEASE);
    srv->audio.ar_handle = (void *)(uintptr_t)0x5678u;
    srv->audio.fn_ar_apply_and_update = mock_ar_apply;
    srv->audio.fn_ar_reset_and_update = mock_ar_reset;
    srv->audio.fn_pcm_open = mock_pcm_open;
    srv->audio.fn_pcm_is_ready = mock_pcm_is_ready;
    srv->audio.fn_pcm_close = mock_pcm_close;
    srv->audio.fn_pcm_writei = mock_pcm_writei;
    srv->audio.fn_pcm_prepare = mock_pcm_prepare;
    srv->audio.fn_pcm_get_error = mock_pcm_get_error;
    srv->audio.fn_usb_ioctl = mock_usb_ioctl;
    struct dijun_audio_profile_cfg prof;
    xr_audio_get_profile(&srv->audio, &prof);
    prof.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    prof.usb_dac_bit_perfect = 0u;
    CHECK_W(xr_audio_set_profile(&srv->audio, &prof) == 0, "W5 enable spatial_dap");
    harness_reset(&srv->audio);

    struct srv_loop_arg sa = { .srv = srv, .stop = 0 };
    pthread_t th;
    CHECK_W(pthread_create(&th, NULL, srv_loop_fn, &sa) == 0, "W5 start bridge thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi adesc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_W(mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "W5 LoadAdapter");

    struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
    struct AudioSampleAttributesVdi attrs = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT, .sampleRate = 48000u, .channelCount = 2u,
    };
    struct IAudioRenderVdi *ren = NULL;
    CHECK_W(adp->CreateRender(adp, &rdev, &attrs, &ren) == 0 && ren != NULL, "W5 CreateRender");
    CHECK_W(ren->Start(ren) == 0, "W5 Start");

    int16_t tone[480u * 2u];
    for (uint32_t f = 0; f < 480u; f++) {
        double ang = 2.0 * 3.14159265358979323846 * (double)f / 48.0 + 1.5707963267948966;
        tone[f * 2u + 0u] = (f == 0u) ? 20000 : (int16_t)(20000.0 * cos(ang));
        tone[f * 2u + 1u] = (f == 0u) ? -20000 : (int16_t)(20000.0 * sin(ang));
    }
    uint64_t rep = 0;
    CHECK_W(ren->RenderFrame(ren, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0 &&
            rep == sizeof(tone), "W5 frame1 on USB");

    /* Force Ring 2 inline_fallback's card0 pcm_open to fail ONCE (EBUSY) so commit returns -ENODEV
     * to VDI -> VDI Ring 3 recovery runs close -> SET_ROUTE(SPEAKER) -> OPEN_RENDER(POP_GUARD_REOPEN)
     * -> START_RENDER (emits 40ms zero pre-roll) -> drops interrupted USB chunk! */
    harness_clear_waves();
    atomic_store(&g_inject_card0_open_fail_once, 1);
    atomic_store(&g_inject_usb_pcm_write_errno, ENODEV);
    setup_usb_sysroot(dac_root, false, false, false);
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 51ull);

    int16_t sentinel[480u * 2u];
    for (size_t i = 0; i < 480u * 2u; i++) sentinel[i] = (i & 1u) ? -29999 : 29999;
    rep = 0;
    CHECK_W(ren->RenderFrame(ren, (const int8_t *)sentinel, (uint32_t)sizeof(sentinel), &rep) == 0 &&
            rep == sizeof(sentinel), "W5 Ring 3 recovered & accounted interrupted sentinel frame");

    /* Verify card0 got ONLY the 1920-frame (40ms) zero pre-roll on reopen (sentinel DROPPED!) */
    struct wave_stats ws_reopen = inspect_wave(&g_card0_cap);
    CHECK_W(ws_reopen.total_frames == 1920u && ws_reopen.leading_zero_frames == 1920u,
            "W5 Ring 3 emitted 40ms zero pre-roll & dropped sentinel (tot=%u z=%u)",
            ws_reopen.total_frames, ws_reopen.leading_zero_frames);

    /* Verify DIJUN_AUDIO_FLAG_POP_GUARD_REOPEN is NEVER echoed in active stream ring->stream_flags */
    pthread_mutex_lock(&srv->audio.stream_lock);
    bool echoed = false;
    bool found_active = false;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (srv->audio.streams[i].in_use && !srv->audio.streams[i].is_capture) {
            found_active = true;
            uint32_t rf = srv->audio.streams[i].ring
                              ? __atomic_load_n(&srv->audio.streams[i].ring->stream_flags, __ATOMIC_ACQUIRE)
                              : 0u;
            if (((srv->audio.streams[i].stream_flags | rf) & DIJUN_AUDIO_FLAG_POP_GUARD_REOPEN) != 0u) {
                echoed = true;
            }
        }
    }
    pthread_mutex_unlock(&srv->audio.stream_lock);
    CHECK_W(found_active && !echoed, "W5 POP_GUARD_REOPEN one-shot flag never echoed");

    /* Next 5 RenderFrame calls fade in cleanly from <= 40 LSB over 30ms */
    for (int k = 0; k < 5; k++) {
        rep = 0;
        CHECK_W(ren->RenderFrame(ren, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0 &&
                rep == sizeof(tone), "W5 post-reopen frame %d", k);
    }
    struct wave_stats ws_after = inspect_wave(&g_card0_cap);
    CHECK_W(ws_after.leading_zero_frames >= 1920u + 48u &&
            ws_after.first_nonzero_abs > 0 && ws_after.first_nonzero_abs <= 40,
            "W5 Ring 3 post-reopen zero-jump fade (z=%u first_nz=%d)",
            ws_after.leading_zero_frames, ws_after.first_nonzero_abs);
    CHECK_W(ws_after.early_10ms_peak < ws_after.late_steady_peak / 2 && ws_after.late_steady_peak >= 8000,
            "W5 Ring 3 30ms fade-in verified (early=%d steady=%d)",
            ws_after.early_10ms_peak, ws_after.late_steady_peak);

    CHECK_W(adp->DestroyRender(adp, ren) == 0, "W5 DestroyRender");

    /* W5b (R2 P0-1): Standard OHOS VDI SetExtraParams("attr-route=...") SPEAKER -> USB -> SPEAKER
     * triggers render_reconcile_backend_for_route_locked() (close old + reopen new).
     * Verify BOTH directions pass one-shot POP_GUARD_REOPEN, emit 30ms/40ms zero pre-roll,
     * and smoothly ramp from <= 40 LSB! */
    {
        harness_reset(&srv->audio);
        setup_usb_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 52ull);
        CHECK_W(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W5b init spk");
        struct IAudioRenderVdi *ren2 = NULL;
        CHECK_W(adp->CreateRender(adp, &rdev, &attrs, &ren2) == 0 && ren2 != NULL, "W5b CreateRender");
        CHECK_W(ren2->Start(ren2) == 0, "W5b Start");
        rep = 0;
        CHECK_W(ren2->RenderFrame(ren2, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0,
                "W5b prime speaker");

        /* Plug USB and route via VDI SetExtraParams("attr-route=usb;") -> USB_HEADSET */
        setup_usb_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 53ull);
        harness_clear_waves();
        CHECK_W(ren2->SetExtraParams(ren2, "attr-route=usb;") == 0,
                "W5b P0-1 VDI SetExtraParams -> USB_HEADSET");
        for (int k = 0; k < 5; k++) {
            rep = 0;
            CHECK_W(ren2->RenderFrame(ren2, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0,
                    "W5b USB frame %d", k);
        }
        struct wave_stats w5b_usb = inspect_wave(&g_usb_cap);
        CHECK_W(w5b_usb.leading_zero_frames == 1440u &&
                w5b_usb.first_nonzero_abs > 0 && w5b_usb.first_nonzero_abs <= 40,
                "W5b P0-1 VDI reconcile->USB armed 30ms preroll + <=40 LSB fade (z=%u first_nz=%d)",
                w5b_usb.leading_zero_frames, w5b_usb.first_nonzero_abs);

        /* Unplug USB and route back via VDI SetExtraParams("attr-route=speaker;") -> SPEAKER */
        setup_usb_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 54ull);
        harness_clear_waves();
        CHECK_W(ren2->SetExtraParams(ren2, "attr-route=speaker;") == 0,
                "W5b P0-1 VDI SetExtraParams -> SPEAKER");
        for (int k = 0; k < 5; k++) {
            rep = 0;
            CHECK_W(ren2->RenderFrame(ren2, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0,
                    "W5b SPK frame %d", k);
        }
        struct wave_stats w5b_spk = inspect_wave(&g_card0_cap);
        CHECK_W(w5b_spk.leading_zero_frames >= 1920u + 48u &&
                w5b_spk.first_nonzero_abs > 0 && w5b_spk.first_nonzero_abs <= 40,
                "W5b P0-1 VDI reconcile->SPK armed 40ms preroll + <=40 LSB fade (z=%u first_nz=%d)",
                w5b_spk.leading_zero_frames, w5b_spk.first_nonzero_abs);
        CHECK_W(adp->DestroyRender(adp, ren2) == 0, "W5b DestroyRender");
    }

    /* W5c (R2 P1-1): Start on SPEAKER (VDI r->last_route_id=SPEAKER) -> mid-play hotplug USB via
     * sidecar SET_ROUTE(USB) -> unplug with Ring 2 card0 open failing once -> Ring 3 must STILL
     * see ring->route_id==USB_HEADSET (was_on_usb=true), demote even with lagging PnP, and DROP
     * the interrupted sentinel chunk instead of replaying it! */
    {
        harness_reset(&srv->audio);
        setup_usb_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 55ull);
        CHECK_W(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "W5c init spk");
        struct IAudioRenderVdi *ren3 = NULL;
        CHECK_W(adp->CreateRender(adp, &rdev, &attrs, &ren3) == 0 && ren3 != NULL, "W5c CreateRender");
        CHECK_W(ren3->Start(ren3) == 0, "W5c Start on SPEAKER");
        rep = 0;
        CHECK_W(ren3->RenderFrame(ren3, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0,
                "W5c speaker frame1");

        /* Mid-playback USB plug via router SET_ROUTE (VDI r->last_route_id remains SPEAKER!) */
        setup_usb_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 56ull);
        CHECK_W(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W5c hotplug USB");
        rep = 0;
        CHECK_W(ren3->RenderFrame(ren3, (const int8_t *)tone, (uint32_t)sizeof(tone), &rep) == 0,
                "W5c migrated USB frame");

        /* Unplug USB while audio_pnp.state STILL lags at USB_HEADSET AND Ring 2 card0 open fails once! */
        harness_clear_waves();
        atomic_store(&g_inject_card0_open_fail_once, 1);
        atomic_store(&g_inject_usb_pcm_write_errno, ENODEV);
        setup_usb_sysroot(dac_root, false, false, false);
        rep = 0;
        CHECK_W(ren3->RenderFrame(ren3, (const int8_t *)sentinel, (uint32_t)sizeof(sentinel), &rep) == 0 &&
                rep == sizeof(sentinel), "W5c P1-1 Ring 3 demoted despite lagging PnP & dropped sentinel");
        struct wave_stats w5c_reopen = inspect_wave(&g_card0_cap);
        CHECK_W(w5c_reopen.total_frames == 1920u && w5c_reopen.leading_zero_frames == 1920u,
                "W5c P1-1 Ring 3 observed was_on_usb=true -> 40ms preroll ONLY, sentinel dropped (tot=%u z=%u)",
                w5c_reopen.total_frames, w5c_reopen.leading_zero_frames);
        CHECK_W(adp->DestroyRender(adp, ren3) == 0, "W5c DestroyRender");
    }

    mgr->UnloadAdapter(mgr, adp);
    atomic_store(&sa.stop, 1);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(srv);
    free(srv);
    (void)unlink(spath);
    (void)rmdir(sdir);
    CHECK_W(atomic_load(&g_live_pcm_handles) == 0, "W5 zero handle leak");
}

/* ---------------- W6: DSD Native & DoP Fail-Closed (Zero PCM Pre-roll/Noise) ---------------- */

static void test_w6_dsd_fail_closed(const char *dac_root, const char *pnp_path) {
    /* W6a: Native DSD_U32_BE */
    {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(ctx, &prof);
        prof.usb_dac_bit_perfect = 1u;
        CHECK_W(xr_audio_set_profile(ctx, &prof) == 0, "W6a enable bp");
        setup_usb_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 60ull);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W6a set USB");

        struct dijun_audio_open_req req = {
            .sample_rate = 176400u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                            DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_POP_GUARD_REOPEN,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        ctx->mock_mode = true;
        int orc = open_mapped(ctx, &req, &resp, &ring, &sfd, &efd);
        ctx->mock_mode = false;
        CHECK_W(orc == 0 && ring != NULL, "W6a open Native DSD (rc=%d)", orc);
        struct xr_audio_stream *s = (orc == 0) ? find_s(ctx, resp.stream_id) : NULL;
        CHECK_W(s && s->pop_guard_preroll_frames == 0u && s->pop_guard_preroll_emitted == 0ull,
                "W6a Native DSD NEVER arms PCM zero pre-roll");
        if (s && ring) {
            if (s->tinyalsa_pcm) {
                void *old = s->tinyalsa_pcm;
                s->tinyalsa_pcm = NULL;
                ctx->fn_pcm_close(old);
            }
            s->usb_dac_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            CHECK_W(s->usb_dac_fd >= 0, "W6a attach fake usb_dac_fd");

            /* Unplug Native DSD -> must fail-closed, ZERO card0 frames, ZERO speaker XML wake */
            harness_reset(ctx);
            atomic_store(&g_inject_usb_ioctl_err, -ENODEV);
            setup_usb_sysroot(dac_root, false, false, false);
            __atomic_store_n(&ring->write_frames, 64ull, __ATOMIC_RELEASE);
            struct dijun_audio_xfer_resp xresp = {0};
            int rc = xr_audio_commit_render(ctx, resp.stream_id, 64u, &xresp);
            CHECK_W(rc == -ENODEV, "W6a Native DSD unplug fails-closed (-ENODEV, got %d)", rc);
            CHECK_W(g_card0_cap.frames == 0u && atomic_load(&g_ar_speaker_calls) == 0,
                    "W6a ZERO card0 frames & ZERO speaker XML wake (f=%u ar=%d)",
                    g_card0_cap.frames, atomic_load(&g_ar_speaker_calls));
        }

        if (orc == 0) close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
    }

    /* W6b: Runtime DoP DSD (0x05/0xFA) */
    {
        struct xr_audio_ctx *ctx = alloc_ctx();
        harness_reset(ctx);
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(ctx, &prof);
        prof.usb_dac_bit_perfect = 1u;
        prof.usb_dac_dop_dsd = 1u;
        CHECK_W(xr_audio_set_profile(ctx, &prof) == 0, "W6b enable bp+dop");
        setup_usb_sysroot(dac_root, true, true, false);
        CHECK_W(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W6b set USB");

        struct dijun_audio_open_req req = {
            .sample_rate = 176400u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W6b open DoP");
        uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
        for (uint32_t f = 0; f < 64u; f++) {
            uint8_t m = (f & 1u) ? 0xFAu : 0x05u;
            base[f * 8u + 0u] = 0x00u; base[f * 8u + 1u] = 0xAAu; base[f * 8u + 2u] = 0x55u; base[f * 8u + 3u] = m;
            base[f * 8u + 4u] = 0x00u; base[f * 8u + 5u] = 0xAAu; base[f * 8u + 6u] = 0x55u; base[f * 8u + 7u] = m;
        }
        __atomic_store_n(&ring->write_frames, 64ull, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_W(xr_audio_commit_render(ctx, resp.stream_id, 64u, &xresp) == 0, "W6b detect DoP on frame1");

        harness_reset(ctx);
        atomic_store(&g_inject_usb_pcm_write_errno, ENODEV);
        setup_usb_sysroot(dac_root, false, false, false);
        __atomic_store_n(&ring->write_frames, 128ull, __ATOMIC_RELEASE);
        int rc = xr_audio_commit_render(ctx, resp.stream_id, 64u, &xresp);
        CHECK_W(rc == -ENODEV && g_card0_cap.frames == 0u && atomic_load(&g_ar_speaker_calls) == 0,
                "W6b DoP unplug fails-closed ZERO card0/speaker wake (rc=%d f=%u ar=%d)",
                rc, g_card0_cap.frames, atomic_load(&g_ar_speaker_calls));

        close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_ctx(ctx);
    }

    /* W6c (R2 P0-1): E2E VDI DoP DSD64 (32-bit/176.4kHz) routed via SetExtraParams("attr-route=speaker;")
     * and SelectScene(SPEAKER) MUST fail-closed (-ENODEV), emit ZERO card0 PCM frames / speaker XML wake,
     * and keep rejecting subsequent RenderFrame() auto-resume attempts! */
    {
        setup_usb_sysroot(dac_root, true, true, false);
        setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 61ull);

        char sdir[64], spath[96];
        snprintf(sdir, sizeof(sdir), "./w6cs_%d", (int)getpid());
        (void)mkdir(sdir, 0755);
        snprintf(spath, sizeof(spath), "%s/audio.v1", sdir);
        setenv("DIJUN_AUDIO_SOCK_PATH", spath, 1);
        setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);

        struct dijun_bridge_cfg bcfg;
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.sock_dir = sdir;
        bcfg.audio_only = true;
        bcfg.mock_audio = true;
        bcfg.enable_extra_uid = true;
        bcfg.extra_allowed_uid = getuid();
        struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1, sizeof(*srv));
        CHECK_W(srv != NULL && dijun_bridge_init(srv, &bcfg) == 0, "W6c bridge init");
        srv->audio.mock_mode = false;
        srv->audio.smartpa_protected = true;
        srv->audio.dsp_hw_verified = true;
        __atomic_store_n(&srv->audio.calr_valid, true, __ATOMIC_RELEASE);
        srv->audio.ar_handle = (void *)(uintptr_t)0x6789u;
        srv->audio.fn_ar_apply_and_update = mock_ar_apply;
        srv->audio.fn_ar_reset_and_update = mock_ar_reset;
        srv->audio.fn_pcm_open = mock_pcm_open;
        srv->audio.fn_pcm_is_ready = mock_pcm_is_ready;
        srv->audio.fn_pcm_close = mock_pcm_close;
        srv->audio.fn_pcm_writei = mock_pcm_writei;
        srv->audio.fn_pcm_prepare = mock_pcm_prepare;
        srv->audio.fn_pcm_get_error = mock_pcm_get_error;
        srv->audio.fn_usb_ioctl = mock_usb_ioctl;
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(&srv->audio, &prof);
        prof.usb_dac_bit_perfect = 1u;
        prof.usb_dac_dop_dsd = 1u;
        CHECK_W(xr_audio_set_profile(&srv->audio, &prof) == 0, "W6c enable bp+dop");
        harness_reset(&srv->audio);

        struct srv_loop_arg sa = { .srv = srv, .stop = 0 };
        pthread_t th;
        CHECK_W(pthread_create(&th, NULL, srv_loop_fn, &sa) == 0, "W6c spawn bridge");

        struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
        struct AudioAdapterDescriptorVdi adesc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
        struct IAudioAdapterVdi *adp = NULL;
        CHECK_W(mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "W6c LoadAdapter");

        struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_USB_HEADSET, .desc = "" };
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, .sampleRate = 176400u, .channelCount = 2u,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK_W(adp->CreateRender(adp, &rdev, &attrs, &ren) == 0 && ren != NULL, "W6c CreateRender DoP");
        CHECK_W(ren->Start(ren) == 0, "W6c Start DoP");

        /* Feed 64 frames of valid DoP DSD64 (0x05/0xFA markers) on USB so ring->stream_flags latches DOP_DSD */
        uint8_t dop_buf[64u * 8u];
        for (uint32_t f = 0; f < 64u; f++) {
            uint8_t m = (f & 1u) ? 0xFAu : 0x05u;
            dop_buf[f * 8u + 0u] = 0x00u; dop_buf[f * 8u + 1u] = 0xAAu; dop_buf[f * 8u + 2u] = 0x55u; dop_buf[f * 8u + 3u] = m;
            dop_buf[f * 8u + 4u] = 0x00u; dop_buf[f * 8u + 5u] = 0xAAu; dop_buf[f * 8u + 6u] = 0x55u; dop_buf[f * 8u + 7u] = m;
        }
        uint64_t rep = 0;
        CHECK_W(ren->RenderFrame(ren, (const int8_t *)dop_buf, (uint32_t)sizeof(dop_buf), &rep) == 0 &&
                rep == sizeof(dop_buf), "W6c DoP frame1 latches DOP_DSD on ring");

        /* Unplug USB and invoke standard OHOS SetExtraParams("attr-route=speaker;") */
        harness_reset(&srv->audio);
        setup_usb_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 62ull);
        int rc_ep = ren->SetExtraParams(ren, "attr-route=speaker;");
        CHECK_W(rc_ep == -ENODEV && g_card0_cap.frames == 0u && atomic_load(&g_ar_speaker_calls) == 0,
                "W6c P0-1 SetExtraParams(speaker) on active DoP fails-closed ZERO card0/speaker wake (rc=%d f=%u ar=%d)",
                rc_ep, g_card0_cap.frames, atomic_load(&g_ar_speaker_calls));

        /* Calling SelectScene(SPEAKER) on the already-closed DoP render handle MUST still fail-closed */
        struct AudioSceneDescriptorVdi sc_spk = {
            .scene = { .id = AUDIO_VDI_IN_MEDIA },
            .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" },
        };
        int rc_sc = ren->SelectScene(ren, &sc_spk);
        CHECK_W(rc_sc == -ENODEV && g_card0_cap.frames == 0u,
                "W6c P0-1 SelectScene(speaker) on closed DoP fails-closed ZERO card0 frames (rc=%d f=%u)",
                rc_sc, g_card0_cap.frames);

        /* Even if caller ignores errors and keeps pushing DoP frames, auto-resume MUST stay fail-closed! */
        atomic_store(&g_ar_speaker_calls, 0);
        rep = 0;
        int rc_rf = ren->RenderFrame(ren, (const int8_t *)dop_buf, (uint32_t)sizeof(dop_buf), &rep);
        CHECK_W(rc_rf == -ENODEV && g_card0_cap.frames == 0u && atomic_load(&g_ar_speaker_calls) == 0,
                "W6c P0-1 post-route RenderFrame stays fail-closed ZERO card0/speaker wake (rc=%d f=%u ar=%d)",
                rc_rf, g_card0_cap.frames, atomic_load(&g_ar_speaker_calls));

        CHECK_W(adp->DestroyRender(adp, ren) == 0, "W6c DestroyRender");

        /* Also verify direct SelectScene(SPEAKER) on a fresh active DoP stream -> -ENODEV, f=0, ar=0 */
        setup_usb_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 63ull);
        CHECK_W(xr_audio_set_route(&srv->audio, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "W6c2 set USB");
        struct IAudioRenderVdi *ren_sc = NULL;
        CHECK_W(adp->CreateRender(adp, &rdev, &attrs, &ren_sc) == 0 && ren_sc != NULL, "W6c2 CreateRender");
        CHECK_W(ren_sc->Start(ren_sc) == 0, "W6c2 Start");
        rep = 0;
        CHECK_W(ren_sc->RenderFrame(ren_sc, (const int8_t *)dop_buf, (uint32_t)sizeof(dop_buf), &rep) == 0,
                "W6c2 latch DoP");
        harness_reset(&srv->audio);
        setup_usb_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 64ull);
        int rc_sc2 = ren_sc->SelectScene(ren_sc, &sc_spk);
        CHECK_W(rc_sc2 == -ENODEV && g_card0_cap.frames == 0u && atomic_load(&g_ar_speaker_calls) == 0,
                "W6c2 P0-1 direct SelectScene(speaker) on active DoP fails-closed ZERO card0/speaker wake (rc=%d f=%u ar=%d)",
                rc_sc2, g_card0_cap.frames, atomic_load(&g_ar_speaker_calls));
        CHECK_W(adp->DestroyRender(adp, ren_sc) == 0, "W6c2 DestroyRender");
        mgr->UnloadAdapter(mgr, adp);
        atomic_store(&sa.stop, 1);
        pthread_join(th, NULL);
        dijun_bridge_shutdown(srv);
        free(srv);
        (void)unlink(spath);
        (void)rmdir(sdir);
        CHECK_W(atomic_load(&g_live_pcm_handles) == 0, "W6c zero handle leak");
    }
}

/* ---------------- W7: Router 3a Latency, Production FSM & Socket Sync ---------------- */

static void setup_w7_usb_sysroot(const char *root, bool usb_present, bool has_mic, bool dp_present) {
    char p[512];
    snprintf(p, sizeof(p), "%s/proc/asound/card1", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", root);
    mk_dir_p(p);

    snprintf(p, sizeof(p), "%s/proc/asound/cards", root);
    if (usb_present) {
        write_file_str(p,
                       " 0 [xringaudio     ]: xring-audio - xring-audio\n"
                       " 1 [KT_USB_AUDIO   ]: USB-Audio - KTMicro KT_USB_AUDIO\n");
    } else {
        write_file_str(p, " 0 [xringaudio     ]: xring-audio - xring-audio\n");
    }
    snprintf(p, sizeof(p), "%s/proc/asound/card1/usbid", root);
    if (usb_present) write_file_str(p, "31b2:0011\n");
    else (void)unlink(p);
    snprintf(p, sizeof(p), "%s/proc/asound/card1/stream0", root);
    if (usb_present) {
        write_file_str(p, has_mic
                              ? "Playback:\n  Interface 1\n    Format: S16_LE\n    Rates: 48000\n"
                                "Capture:\n  Interface 2\n    Format: S16_LE\n    Rates: 48000\n"
                              : "Playback:\n  Interface 1\n    Format: S16_LE\n    Rates: 48000\n");
    } else {
        (void)unlink(p);
    }
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    if (usb_present) write_file_str(p, "pcm");
    else (void)unlink(p);
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0c", root);
    if (usb_present && has_mic) write_file_str(p, "pcm");
    else (void)unlink(p);

    snprintf(p, sizeof(p), "%s/data/vendor/dijun/dp_audio.state", root);
    if (dp_present) {
        write_file_str(p, "connected=1\naudio_sink=1\nmax_rate=48000\nmax_ch=2\n");
    } else {
        write_file_str(p, "connected=0\naudio_sink=0\n");
    }
}

static void test_w7_router_latency_and_unplug_hint(const char *work) {
    /* W7a: Rescan ladder constants + strict USB/sound-only ACTION=add classification (R2 P1-3) */
    CHECK_W(typec_audio_rescan_delay_ms(0) == 15ull, "W7a shot0 == 15ms");
    CHECK_W(typec_audio_rescan_delay_ms(1) == 30ull, "W7a shot1 == 30ms");
    CHECK_W(typec_audio_rescan_delay_ms(2) == 60ull, "W7a shot2 == 60ms");
    CHECK_W(typec_audio_rescan_delay_ms(3) == 200ull, "W7a shot3 == 200ms");
    CHECK_W(typec_audio_rescan_delay_ms(4) == 250ull, "W7a shot4 == 250ms");
    CHECK_W(typec_audio_rescan_delay_ms(5) == 350ull, "W7a shot5 == 350ms");
    CHECK_W(typec_audio_rescan_delay_ms(6) == 450ull, "W7a shot6 == 450ms");
    CHECK_W(typec_audio_rescan_delay_ms(7) == 0ull, "W7a strictly bounded -> poll(-1)");
    CHECK_W(typec_audio_rescan_delay_ms(0) + typec_audio_rescan_delay_ms(1) == 45ull,
            "W7a first two shots 45ms (<50ms)");
    CHECK_W(TYPEC_ROUTER_I2C_THROTTLE_MS == 40ull, "W7a I2C throttle == 40ms");
    CHECK_W(DIJUN_HEADSET_MUTE_RAMP_MS == 30u, "W7a router pre-mute ramp == 30ms");

    const char uev_snd_add[] = "ACTION=add\0SUBSYSTEM=sound\0DEVNAME=snd/pcmC1D0p\0";
    const char uev_usb_add[] = "ACTION=add\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0";
    const char uev_snd_rem[] = "ACTION=remove\0SUBSYSTEM=sound\0DEVNAME=snd/pcmC1D0p\0";
    const char uev_psy_add[] = "ACTION=add\0SUBSYSTEM=power_supply\0NAME=usb\0";
    const char uev_ext_add[] = "ACTION=add\0SUBSYSTEM=extcon\0NAME=extcon0\0";
    const char uev_tpc_add[] = "ACTION=add\0SUBSYSTEM=typec\0NAME=port0-partner\0";
    const char uev_drm_add[] = "ACTION=add\0SUBSYSTEM=drm\0DEVNAME=dri/card0\0";
    CHECK_W(typec_audio_uevent_is_usb_audio_add(uev_snd_add, sizeof(uev_snd_add) - 1u), "W7a sound add");
    CHECK_W(typec_audio_uevent_is_usb_audio_add(uev_usb_add, sizeof(uev_usb_add) - 1u), "W7a usb add");
    CHECK_W(!typec_audio_uevent_is_usb_audio_add(uev_snd_rem, sizeof(uev_snd_rem) - 1u), "W7a sound remove");
    CHECK_W(!typec_audio_uevent_is_usb_audio_add(uev_psy_add, sizeof(uev_psy_add) - 1u), "W7a P1-3 ignore power_supply add");
    CHECK_W(!typec_audio_uevent_is_usb_audio_add(uev_ext_add, sizeof(uev_ext_add) - 1u), "W7a P1-3 ignore extcon add");
    CHECK_W(!typec_audio_uevent_is_usb_audio_add(uev_tpc_add, sizeof(uev_tpc_add) - 1u), "W7a P1-3 ignore typec add");
    CHECK_W(!typec_audio_uevent_is_usb_audio_add(uev_drm_add, sizeof(uev_drm_add) - 1u), "W7a P1-3 ignore drm add");

    /* Start a real dijun_bridge_server socket so W7b..W7f exercise real router -> sidecar IPC! */
    char sdir[64], spath[96], rroot[320], rt_file[448];
    snprintf(sdir, sizeof(sdir), "./w7s_%d", (int)getpid());
    (void)mkdir(sdir, 0755);
    snprintf(spath, sizeof(spath), "%s/audio.v1", sdir);
    snprintf(rroot, sizeof(rroot), "%s/w7_sys", work);
    setup_w7_usb_sysroot(rroot, true, true, false);
    snprintf(rt_file, sizeof(rt_file), "%s/data/vendor/dijun/audio_runtime.state", rroot);

    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = sdir;
    bcfg.audio_only = true;
    bcfg.mock_audio = true;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = getuid();
    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1, sizeof(*srv));
    CHECK_W(srv != NULL && dijun_bridge_init(srv, &bcfg) == 0, "W7 bridge init");
    struct srv_loop_arg sa = { .srv = srv, .stop = 0 };
    pthread_t th;
    CHECK_W(pthread_create(&th, NULL, srv_loop_fn, &sa) == 0, "W7 spawn bridge");

    /* W7b (R2 P0-3 + P1-6): Fast unplug with USB mic syncs BUILTIN_MIC to sidecar (no USB_MIC lockup) */
    write_file_str(rt_file, "active_out_route=5\nusb_dac_connected=1\nusb_inline_fallbacks=0\n");
    struct typec_audio_probe_result init_res;
    memset(&init_res, 0, sizeof(init_res));
    CHECK_W(typec_audio_apply_auto_debounced(rroot, spath, 0u, NULL, 1000ull, &init_res) == 0,
            "W7b initial apply USB+MIC");
    CHECK_W(init_res.selected_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET &&
            init_res.selected_in_route == DIJUN_AUDIO_ROUTE_USB_MIC,
            "W7b initial USB+MIC routes ok");
    CHECK_W(__atomic_load_n(&srv->audio.active_in_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_MIC,
            "W7b sidecar active_in_route == USB_MIC(104)");

    struct typec_router_watch_state ws;
    typec_router_watch_init(&ws, rroot, &init_res, 1000ull, 2ull);
    CHECK_W(typec_router_watch_next_timeout_ms(&ws, 1000ull, false, 0) == -1,
            "W7b steady state blocks in poll(-1)");

    /* Simulate inline unplug (sidecar flipped out->SPEAKER, left procfs card1 lagging, fb=1) */
    __atomic_store_n(&srv->audio.active_out_route, DIJUN_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
    /* Intentionally keep sidecar active_in_route=USB_MIC to prove router fast-path syncs it! */
    write_file_str(rt_file, "active_out_route=1\nusb_dac_connected=0\nusb_inline_fallbacks=1\n");
    struct typec_audio_probe_result cur;
    CHECK_W(typec_router_watch_handle_runtime_unplug(&ws, rroot, spath, 0u, 1005ull, &cur),
            "W7b P0-3 fast unplug triggered in <10ms despite lagging procfs");
    CHECK_W(cur.selected_out_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
            cur.selected_in_route == DIJUN_AUDIO_ROUTE_BUILTIN_MIC &&
            ws.detached_usb_card == 1 && !ws.pending_sidecar_sync,
            "W7b P0-3 router switched out=SPEAKER in=BUILTIN_MIC detached=1 synced");
    CHECK_W(__atomic_load_n(&srv->audio.active_in_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
            "W7b P0-3 sidecar active_in_route synced to BUILTIN_MIC(101) (got %u)",
            __atomic_load_n(&srv->audio.active_in_route, __ATOMIC_ACQUIRE));

    /* W7d (R2 P1-3): During 250ms suppression window with lagging card1, unrelated power_supply/extcon
     * ACTION=add MUST NOT break suppression or cause USB bounce-back; USB/sound ACTION=add DOES! */
    bool trig = false, need_i2c = false;
    typec_router_watch_on_uevent(&ws, uev_psy_add, sizeof(uev_psy_add) - 1u, &trig, &need_i2c);
    typec_router_watch_on_uevent(&ws, uev_ext_add, sizeof(uev_ext_add) - 1u, &trig, &need_i2c);
    CHECK_W(trig && ws.detached_usb_card == 1,
            "W7d P1-3 unrelated ACTION=add kept detached_usb_card=1 suppression intact");
    (void)typec_router_watch_step_probe(&ws, rroot, spath, 0u, 1060ull, true, false, &cur);
    CHECK_W(ws.last_out == DIJUN_AUDIO_ROUTE_SPEAKER && ws.last_usb_card < 1,
            "W7d P1-3 lagging card1 suppressed (zero bounce-back to USB)");

    /* Real rapid replug at t=1100ms via SUBSYSTEM=sound ACTION=add clears suppression immediately! */
    trig = false;
    typec_router_watch_on_uevent(&ws, uev_snd_add, sizeof(uev_snd_add) - 1u, &trig, &need_i2c);
    CHECK_W(trig && ws.detached_usb_card == -1, "W7d sound ACTION=add cleared suppression");
    CHECK_W(typec_router_watch_step_probe(&ws, rroot, spath, 0u, 1100ull, true, false, &cur),
            "W7d rapid replug immediately re-attached USB");
    CHECK_W(ws.last_out == DIJUN_AUDIO_ROUTE_USB_HEADSET && ws.last_usb_card == 1,
            "W7d back on USB_HEADSET card=1");

    /* W7c (R2 P0-3 DP coexistence): USB + DP monitor connected; unplug USB -> router syncs sidecar to DP_AUX! */
    setup_w7_usb_sysroot(rroot, true, true, true);
    /* Prime debouncer with DP connected so DP is steady */
    ws.db.initialized = true;
    ws.db.committed_ready = true;
    ws.db.pending_active = false;
    __atomic_store_n(&srv->audio.active_out_route, DIJUN_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
    write_file_str(rt_file, "active_out_route=1\nusb_dac_connected=0\nusb_inline_fallbacks=2\n");
    CHECK_W(typec_router_watch_handle_runtime_unplug(&ws, rroot, spath, 0u, 1200ull, &cur),
            "W7c P0-3 DP coexistence fast unplug triggered");
    CHECK_W(cur.selected_out_route == DIJUN_AUDIO_ROUTE_DP_AUX &&
            __atomic_load_n(&srv->audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_DP_AUX,
            "W7c P0-3 DP coexistence synced sidecar to DP_AUX(8) (got %u)",
            __atomic_load_n(&srv->audio.active_out_route, __ATOMIC_ACQUIRE));

    /* W7e (R2 P1-2): sidecar_bridge restart resets usb_inline_fallbacks -> 0; router self-heals! */
    setup_w7_usb_sysroot(rroot, true, false, false);
    ws.db.initialized = true;
    ws.db.committed_ready = false;
    ws.db.pending_active = false;
    ws.detached_usb_card = -1;
    ws.last_seen_fb = 5ull;
    write_file_str(rt_file, "active_out_route=5\nusb_dac_connected=1\nusb_inline_fallbacks=0\n");
    CHECK_W(typec_router_watch_step_probe(&ws, rroot, spath, 0u, 2000ull, true, false, &cur),
            "W7e re-attach USB after sidecar restart");
    CHECK_W(ws.last_seen_fb == 0ull, "W7e P1-2 fresh USB attach adopted reset fb baseline=0");

    /* Case B: sidecar restarts WHILE USB is already attached (last_seen_fb=5 -> cur_fb=0 then 1;
     * and direct jump 5 -> 1 skipping 0). */
    ws.last_seen_fb = 5ull;
    write_file_str(rt_file, "active_out_route=5\nusb_dac_connected=1\nusb_inline_fallbacks=0\n");
    CHECK_W(!typec_router_watch_handle_runtime_unplug(&ws, rroot, spath, 0u, 2100ull, &cur) &&
            ws.last_seen_fb == 0ull,
            "W7e P1-2 restart cur_fb=0 resets baseline without false trigger");
    write_file_str(rt_file, "active_out_route=1\nusb_dac_connected=0\nusb_inline_fallbacks=1\n");
    CHECK_W(typec_router_watch_handle_runtime_unplug(&ws, rroot, spath, 0u, 2110ull, &cur),
            "W7e P1-2 subsequent cur_fb=1 fires fast unplug immediately");

    /* Direct jump: last_seen_fb=5 -> cur_fb=1 (missed intermediate 0) */
    ws.last_usb_card = 1;
    ws.last_out = DIJUN_AUDIO_ROUTE_USB_HEADSET;
    ws.detached_usb_card = -1;
    ws.last_seen_fb = 5ull;
    write_file_str(rt_file, "active_out_route=1\nusb_dac_connected=0\nusb_inline_fallbacks=1\n");
    CHECK_W(typec_router_watch_handle_runtime_unplug(&ws, rroot, spath, 0u, 2200ull, &cur) &&
            ws.last_seen_fb == 1ull,
            "W7e P1-2 direct jump 5->1 after sidecar restart self-heals & fires immediately");

    /* W7f (#10B deep sleep): Bounded 4-shot rescan + unplug settle strictly converges back to poll(-1) */
    setup_w7_usb_sysroot(rroot, false, false, false);
    ws.detached_usb_card = -1;
    ws.pending_sidecar_sync = false;
    (void)typec_router_watch_step_probe(&ws, rroot, spath, 0u, 3000ull, true, false, &cur);
    uint64_t t = 3000ull;
    int steps = 0;
    while (typec_router_watch_next_timeout_ms(&ws, t, false, 0) > 0 && steps < 10) {
        int dt = typec_router_watch_next_timeout_ms(&ws, t, false, 0);
        t += (uint64_t)dt;
        (void)typec_router_watch_step_probe(&ws, rroot, spath, 0u, t, false, false, &cur);
        steps++;
    }
    CHECK_W(steps <= 4 && typec_router_watch_next_timeout_ms(&ws, t, false, 0) == -1,
            "W7f #10B deep sleep: bounded rescan converged back to poll(-1) in %d steps (to=%d)",
            steps, typec_router_watch_next_timeout_ms(&ws, t, false, 0));

    atomic_store(&sa.stop, 1);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(srv);
    free(srv);
    (void)unlink(spath);
    (void)rmdir(sdir);
}

/* ---------------- W8: 4-Thread TSan Concurrency Torture ---------------- */

struct w8_shared {
    struct xr_audio_ctx *ctx;
    uint32_t sid;
    struct dijun_audio_shm_ring *ring;
    atomic_int stop;
};

static void *w8_render_th(void *arg) {
    struct w8_shared *sh = (struct w8_shared *)arg;
    struct dijun_audio_xfer_resp xresp = {0};
    for (int i = 0; i < 80; i++) {
        push_s16_tone(sh->ring, 240u, 16000);
        (void)xr_audio_commit_render(sh->ctx, sh->sid, 240u, &xresp);
    }
    return NULL;
}

static void *w8_route_th(void *arg) {
    struct w8_shared *sh = (struct w8_shared *)arg;
    static const uint32_t k_r[4] = {
        DIJUN_AUDIO_ROUTE_USB_HEADSET, DIJUN_AUDIO_ROUTE_SPEAKER,
        DIJUN_AUDIO_ROUTE_EARPIECE, DIJUN_AUDIO_ROUTE_SPEAKER,
    };
    for (int i = 0; i < 60 && !atomic_load(&sh->stop); i++) {
        atomic_store(&g_inject_usb_pcm_write_errno, (i % 5 == 0) ? ENODEV : 0);
        (void)xr_audio_set_route(sh->ctx, k_r[i & 3]);
    }
    atomic_store(&g_inject_usb_pcm_write_errno, 0);
    return NULL;
}

static void *w8_profile_th(void *arg) {
    struct w8_shared *sh = (struct w8_shared *)arg;
    for (int i = 0; i < 40 && !atomic_load(&sh->stop); i++) {
        struct dijun_audio_profile_cfg p;
        xr_audio_get_profile(sh->ctx, &p);
        p.sound_mode = (i & 1) ? DIJUN_SOUND_MODE_SPATIAL_DAP : DIJUN_SOUND_MODE_ORIGINAL;
        (void)xr_audio_set_profile(sh->ctx, &p);
    }
    return NULL;
}

static void test_w8_tsan_torture(const char *dac_root, const char *pnp_path) {
    struct xr_audio_ctx *ctx = alloc_ctx();
    harness_reset(ctx);
    setup_usb_sysroot(dac_root, true, true, false);
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 80ull);

    struct dijun_audio_open_req req = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
    };
    struct dijun_audio_open_resp resp = {0};
    struct dijun_audio_shm_ring *ring = NULL;
    int sfd = -1, efd = -1;
    CHECK_W(open_mapped(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "W8 open");

    struct w8_shared sh = { .ctx = ctx, .sid = resp.stream_id, .ring = ring, .stop = 0 };
    pthread_t t1, t2, t3;
    CHECK_W(pthread_create(&t1, NULL, w8_render_th, &sh) == 0, "W8 spawn render");
    CHECK_W(pthread_create(&t2, NULL, w8_route_th, &sh) == 0, "W8 spawn route");
    CHECK_W(pthread_create(&t3, NULL, w8_profile_th, &sh) == 0, "W8 spawn profile");
    pthread_join(t1, NULL);
    atomic_store(&sh.stop, 1);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    CHECK_W(ctx->stat_pop_guard_arms > 0ull && ctx->stat_pop_guard_spatial_dap_resets > 0ull,
            "W8 torture exercised pop guard & spatial_dap resets (arms=%llu spatial_dap=%llu)",
            (unsigned long long)ctx->stat_pop_guard_arms,
            (unsigned long long)ctx->stat_pop_guard_spatial_dap_resets);

    close_mapped(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
    free_ctx(ctx);
    CHECK_W(atomic_load(&g_live_pcm_handles) == 0, "W8 zero handle leak");
}

int main(void) {
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = ".";

    char work[256];
    snprintf(work, sizeof(work), "%s/r3p5p7c_pop_%d", base_tmp, (int)getpid());
    mk_dir_p(work);

    char dac_root[320], pnp_path[320], rt_path[320], prof_path[320], diag_path[320];
    snprintf(dac_root, sizeof(dac_root), "%s/usb_sysroot", work);
    snprintf(pnp_path, sizeof(pnp_path), "%s/audio_pnp.state", work);
    snprintf(rt_path, sizeof(rt_path), "%s/audio_runtime.state", work);
    snprintf(prof_path, sizeof(prof_path), "%s/audio_profile.conf", work);
    snprintf(diag_path, sizeof(diag_path), "%s/audio_diag.log", work);

    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_path, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_path, 1);
    setenv("DIJUN_AUDIO_DIAG_LOG", diag_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_path, 1);
    setenv("DIJUN_SWDAP_LIB_PATH", "NONE", 1);

    int fd0 = count_open_fds();

    test_w1_deferred_usb_insert(dac_root, pnp_path);
    test_w2_sync_usb_insert(dac_root, pnp_path);
    test_w3_inline_unplug_causal_and_waveform(dac_root, pnp_path, rt_path);
    test_w4_sync_set_route_and_1b_boundary(dac_root, pnp_path);
    test_w5_ring3_vdi_reopen(dac_root, pnp_path);
    test_w6_dsd_fail_closed(dac_root, pnp_path);
    test_w7_router_latency_and_unplug_hint(work);
    test_w8_tsan_torture(dac_root, pnp_path);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK_W(fd_delta == 0, "zero fd leak (fd0=%d fd1=%d delta=%d)", fd0, fd1, fd_delta);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("TEST_FIX_R3P5P7_C_POP_FREE passed=%d failed=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
