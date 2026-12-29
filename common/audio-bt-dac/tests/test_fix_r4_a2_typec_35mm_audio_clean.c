/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r4_a2_typec_35mm_audio_clean.c - Alpha R4-A2 (R4-10) Type-C to 3.5mm
 * Headset Noise/Distortion Full Userspace Fix Flagship 3-Mode Regression Suite.
 *
 * Verifies under 3 modes (GCC -O2 -D_FORTIFY_SOURCE=3 -Werror, Clang ASan+UBSan+LSan, Clang TSan):
 *   A1 (Fix 1): Unconditional SpatialDap/speaker-DSP bypass on ALL headset routes
 *       (USB_HEADSET with bit_perfect=0 & 1, WIRED_HEADSET, WIRED_HEADPHN):
 *       bit-exact sample-by-sample equality with asymmetric stereo input and
 *       frames_processed_spatial_dap == 0, while built-in dual-speaker (SPEAKER)
 *       keeps SpatialDap Spatial + speaker DSP active (frames_processed_spatial_dap > 0).
 *   A2 (Fix 2): USB card >= 1 ALSA mixer sanitization BEFORE PCM open:
 *       mutes/zeros Sidetone / Mic Playback / Monitor / Auto Gain Control / AGC
 *       (BOOL, INT range-min, ENUM off/mute), leaves Mic Capture & PCM Filter
 *       controls untouched, unmutes and normalizes main outputs (PCM / Headphone /
 *       Headset / DAC0) to 85%, verifies causal order (mixer_open < pcm_open),
 *       first-attach diag logging, non-spam on repeat open, replug re-logging,
 *       and Fail-Soft when mixer_open==NULL / num_ctls==0 / symbols absent.
 *   A3 (Fix 3): Direct ALSA USB WRITEI_FRAMES bounded poll(POLLOUT) -EAGAIN retry:
 *       transient -EAGAIN recovery (0 dropped frames), partial-write stitching,
 *       instant POLLHUP unplug abort via real kernel socketpair() triggering
 *       R3.5.7-C inline fallback in <25ms, and bounded timeout <=65ms on
 *       permanently blocked fd (never deadlocks route switches).
 *   A4 (Fix 4): PATH B native S24_3LE/S32_LE + period_count=6 (with 6->4 fallback),
 *       zero-truncation native 24-bit PATH B & S16->S24_3LE widening;
 *       VDI spatialDeviceType==0 & integration_hvs_dsp_process clean bypass
 *       (0 sidecar IPC across 200x burst, single diag log, exact GetExtraParams).
 *   A5 (Fix 5): Q5 preserve-/data one-shot idempotent audio_seed_version=2 migration:
 *       upgrades legacy usb_dac_bit_perfect=0/usb_dac_bitperfect=0 -> 1 and
 *       headset_mute_ramp_ms=15 -> 30, preserves >=30 & user keys/comments,
 *       strict zero-write idempotence (inode/mtime unchanged), respects later
 *       manual user edits even after simulated dijun_ctrl_agent rewrite stripping
 *       audio_seed_version, Fail-Closed on symlink/dir/oversized (>=4096B),
 *       no-op when absent, and E2E xr_audio_init() trigger.
 *   A6 (Concurrency): 4-thread TSan stress across render/-EAGAIN/mixer/VDI
 *       spatialDeviceType==0 + strict fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "iaudio_manager_vdi.h"
extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);
extern int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *mgr);

#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "xr_audio_backend.h"
#include "xr_spatial_dap_dap.h"
#include "xr_usb_dac.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_A(cond, fmt, ...)                                                        \
    do {                                                                               \
        if (cond) {                                                                    \
            atomic_fetch_add(&g_pass, 1);                                              \
        } else {                                                                       \
            atomic_fetch_add(&g_fail, 1);                                              \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        }                                                                              \
    } while (0)

/* TinyALSA ABI mirror matching xr_audio_backend.c */
#ifndef TINYALSA_PCM_OUT
#define TINYALSA_PCM_OUT            0x00000000u
#endif
#ifndef TINYALSA_PCM_FORMAT_S16
#define TINYALSA_PCM_FORMAT_S16     0u
#endif
#ifndef TINYALSA_PCM_FORMAT_S32_LE
#define TINYALSA_PCM_FORMAT_S32_LE  1u
#endif
#ifndef TINYALSA_PCM_FORMAT_S24_LE
#define TINYALSA_PCM_FORMAT_S24_LE  3u
#endif
#ifndef TINYALSA_PCM_FORMAT_S24_3LE
#define TINYALSA_PCM_FORMAT_S24_3LE 4u
#endif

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

static uint64_t now_mono_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            if (atoi(de->d_name) == dfd) continue;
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

static void rm_tree_shallow(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de = NULL;
    char p[768];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
    (void)rmdir(dir);
}

static void write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, s, strlen(s));
        (void)w;
        close(fd);
    }
}

static bool read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t r = read(fd, buf + off, cap - 1u - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    return true;
}

static void setup_usb_sysroot_mode(const char *root, bool present, int fmt_mode) {
    /* fmt_mode: 0 = S16+S24_3LE+S32_LE, 1 = S16_LE only (UAC1), 2 = S32_LE only */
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
        if (fmt_mode == 1) {
            write_file_str(p,
                           "KTMicro KT_USB_AUDIO at usb-xhci, full speed : USB Audio\n\n"
                           "Playback:\n"
                           "  Interface 1\n"
                           "    Altset 1\n"
                           "    Format: S16_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000\n");
        } else if (fmt_mode == 2) {
            write_file_str(p,
                           "KTMicro KT_USB_AUDIO at usb-xhci, full speed : USB Audio\n\n"
                           "Playback:\n"
                           "  Interface 1\n"
                           "    Altset 1\n"
                           "    Format: S32_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000, 96000\n");
        } else {
            write_file_str(p,
                           "KTMicro KT_USB_AUDIO at usb-xhci, full speed : USB Audio\n\n"
                           "Playback:\n"
                           "  Interface 1\n"
                           "    Altset 1\n"
                           "    Format: S16_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000\n"
                           "  Interface 1\n"
                           "    Altset 2\n"
                           "    Format: S24_3LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000, 96000\n"
                           "  Interface 1\n"
                           "    Altset 3\n"
                           "    Format: S32_LE\n"
                           "    Channels: 2\n"
                           "    Rates: 44100, 48000, 96000\n");
        }
    } else {
        (void)unlink(p);
    }

    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    if (present) write_file_str(p, "pcm");
    else (void)unlink(p);
}

/* ==================== Mock TinyALSA PCM & Mixer Harness ==================== */

struct mock_pcm_obj {
    unsigned int card;
    unsigned int device;
    unsigned int rate;
    unsigned int channels;
    unsigned int format;
    unsigned int period_count;
};

#define MAX_WIRE_BYTES (65536u)
static pthread_mutex_t g_io_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t  g_card0_wire[MAX_WIRE_BYTES];
static size_t   g_card0_wire_len = 0u;
static uint8_t  g_usb_wire[MAX_WIRE_BYTES];
static size_t   g_usb_wire_len = 0u;
static unsigned int g_last_usb_pcm_pcount = 0u;
static unsigned int g_last_usb_pcm_fmt = 999u;
static bool     g_reject_pcount6 = false;
static bool     g_reject_s24_3le = false;
static uint32_t g_usb_pcm_open_attempts = 0u;
static uint64_t g_seq_clock = 0ull;
static uint64_t g_seq_mixer_open = 0ull;
static uint64_t g_seq_pcm_open_usb = 0ull;

/* Mock USB ioctl / poll fault injection */
static int      g_eagain_remaining = 0;
static int      g_eintr_remaining = 0;
static int      g_zero_res_remaining = 0;
static int      g_neg_res_once = 0;
static bool     g_always_eagain = false;
static uint32_t g_partial_split_frames = 0u;
static bool     g_partial_eagain_after_first = false;
static bool     g_partial_always_eagain_after_first = false;
static int      g_ioctl_call_count = 0;
static int      g_poll_call_count = 0;
static bool     g_poll_always_timeout = false;
static short    g_poll_forced_revents = POLLOUT;

static void reset_io_harness(void) {
    pthread_mutex_lock(&g_io_mu);
    g_card0_wire_len = 0u;
    g_usb_wire_len = 0u;
    g_last_usb_pcm_pcount = 0u;
    g_last_usb_pcm_fmt = 999u;
    g_reject_pcount6 = false;
    g_reject_s24_3le = false;
    g_usb_pcm_open_attempts = 0u;
    g_seq_clock = 0ull;
    g_seq_mixer_open = 0ull;
    g_seq_pcm_open_usb = 0ull;
    g_eagain_remaining = 0;
    g_eintr_remaining = 0;
    g_zero_res_remaining = 0;
    g_neg_res_once = 0;
    g_always_eagain = false;
    g_partial_split_frames = 0u;
    g_partial_eagain_after_first = false;
    g_partial_always_eagain_after_first = false;
    g_ioctl_call_count = 0;
    g_poll_call_count = 0;
    g_poll_always_timeout = false;
    g_poll_forced_revents = POLLOUT;
    pthread_mutex_unlock(&g_io_mu);
}

static uint32_t tinyalsa_fmt_bpf(unsigned int fmt, unsigned int ch) {
    if (fmt == TINYALSA_PCM_FORMAT_S24_3LE) return ch * 3u;
    if (fmt == TINYALSA_PCM_FORMAT_S32_LE || fmt == TINYALSA_PCM_FORMAT_S24_LE) return ch * 4u;
    return ch * 2u;
}

static void *mock_pcm_open(unsigned int card, unsigned int device,
                           unsigned int flags, const void *config) {
    (void)flags;
    const struct test_tinyalsa_cfg *cfg = (const struct test_tinyalsa_cfg *)config;
    pthread_mutex_lock(&g_io_mu);
    if (card >= 1u) {
        g_usb_pcm_open_attempts++;
        if (g_seq_pcm_open_usb == 0ull) g_seq_pcm_open_usb = ++g_seq_clock;
        if (g_reject_s24_3le && cfg && cfg->format == TINYALSA_PCM_FORMAT_S24_3LE) {
            pthread_mutex_unlock(&g_io_mu);
            errno = EINVAL;
            return NULL;
        }
        if (g_reject_pcount6 && cfg && cfg->period_count == 6u) {
            pthread_mutex_unlock(&g_io_mu);
            errno = EINVAL;
            return NULL;
        }
        if (cfg) {
            g_last_usb_pcm_pcount = cfg->period_count;
            g_last_usb_pcm_fmt = cfg->format;
        }
    }
    pthread_mutex_unlock(&g_io_mu);
    struct mock_pcm_obj *h = (struct mock_pcm_obj *)calloc(1u, sizeof(*h));
    if (!h) return NULL;
    h->card = card;
    h->device = device;
    h->rate = cfg ? cfg->rate : 48000u;
    h->channels = cfg ? cfg->channels : 2u;
    h->format = cfg ? cfg->format : TINYALSA_PCM_FORMAT_S16;
    h->period_count = cfg ? cfg->period_count : 4u;
    return h;
}

static int mock_pcm_is_ready(const void *pcm) {
    return pcm != NULL ? 1 : 0;
}

static int mock_pcm_close(void *pcm) {
    free(pcm);
    return 0;
}

static int mock_pcm_prepare(void *pcm) {
    (void)pcm;
    return 0;
}

static const char *mock_pcm_get_error(const void *pcm) {
    (void)pcm;
    return "mock_ok";
}

static int mock_pcm_writei(void *pcm, const void *data, unsigned int frame_count) {
    struct mock_pcm_obj *h = (struct mock_pcm_obj *)pcm;
    if (!h || !data) return -EINVAL;
    size_t nb = (size_t)frame_count * tinyalsa_fmt_bpf(h->format, h->channels);
    pthread_mutex_lock(&g_io_mu);
    uint8_t *dst = (h->card >= 1u) ? g_usb_wire : g_card0_wire;
    size_t *dlen = (h->card >= 1u) ? &g_usb_wire_len : &g_card0_wire_len;
    if (*dlen < MAX_WIRE_BYTES) {
        size_t cp = nb;
        if (*dlen + cp > MAX_WIRE_BYTES) cp = MAX_WIRE_BYTES - *dlen;
        memcpy(dst + *dlen, data, cp);
        *dlen += cp;
    }
    pthread_mutex_unlock(&g_io_mu);
    return (int)frame_count;
}

static int mock_usb_ioctl(int fd, unsigned long req, void *arg) {
    (void)fd;
    if (req == TEST_SNDRV_PCM_IOCTL_PREPARE) return 0;
    if (req != TEST_SNDRV_PCM_IOCTL_WRITEI_FRAMES || !arg) return 0;
    struct test_alsa_xferi *xf = (struct test_alsa_xferi *)arg;
    pthread_mutex_lock(&g_io_mu);
    g_ioctl_call_count++;
    if (g_eintr_remaining > 0) {
        g_eintr_remaining--;
        pthread_mutex_unlock(&g_io_mu);
        errno = EINTR;
        return -1;
    }
    if (g_zero_res_remaining > 0) {
        g_zero_res_remaining--;
        xf->result = 0;
        pthread_mutex_unlock(&g_io_mu);
        return 0;
    }
    if (g_neg_res_once != 0) {
        xf->result = g_neg_res_once;
        g_neg_res_once = 0;
        pthread_mutex_unlock(&g_io_mu);
        return 0;
    }
    if (g_always_eagain) {
        pthread_mutex_unlock(&g_io_mu);
        errno = EAGAIN;
        return -1;
    }
    if (g_eagain_remaining > 0) {
        g_eagain_remaining--;
        pthread_mutex_unlock(&g_io_mu);
        errno = EAGAIN;
        return -1;
    }
    unsigned long accept_frames = xf->frames;
    if (g_partial_split_frames > 0u && accept_frames > g_partial_split_frames) {
        accept_frames = g_partial_split_frames;
        if (g_partial_always_eagain_after_first) {
            g_partial_always_eagain_after_first = false;
            g_always_eagain = true;
        } else if (g_partial_eagain_after_first) {
            g_partial_eagain_after_first = false;
            g_eagain_remaining = 1;
        }
    }
    /* Wire bytes per frame is determined by caller test setup; for A3 tests S16 stereo = 4B/frame */
    size_t nb = (size_t)accept_frames * 4u;
    if (g_usb_wire_len < MAX_WIRE_BYTES && xf->buf) {
        size_t cp = nb;
        if (g_usb_wire_len + cp > MAX_WIRE_BYTES) cp = MAX_WIRE_BYTES - g_usb_wire_len;
        memcpy(g_usb_wire + g_usb_wire_len, xf->buf, cp);
        g_usb_wire_len += cp;
    }
    xf->result = (long)accept_frames;
    pthread_mutex_unlock(&g_io_mu);
    return 0;
}

static int mock_usb_poll(int fd, short events, int timeout_ms, short *out_revents) {
    (void)fd;
    (void)events;
    pthread_mutex_lock(&g_io_mu);
    g_poll_call_count++;
    bool to = g_poll_always_timeout;
    short rev = g_poll_forced_revents;
    pthread_mutex_unlock(&g_io_mu);
    if (to) {
        if (timeout_ms > 0) {
            struct timespec ts;
            ts.tv_sec = timeout_ms / 1000;
            ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000l;
            nanosleep(&ts, NULL);
        }
        if (out_revents) *out_revents = 0;
        return 0;
    }
    if (out_revents) *out_revents = rev;
    return 1;
}

/* ==================== Mock USB Card ALSA Mixer Harness ==================== */

struct mock_mixer_ctl {
    const char *name;
    int type;
    unsigned int num_values;
    int range_min;
    int range_max;
    int values[4];
    char enum_val[32];
    const char *allowed_enum_off;
    int pct_set;
    bool fail_set;
    bool get_val_called;
    unsigned int num_enums;
    const char *enum_items[4];
};

struct mock_mixer_card {
    unsigned int card;
    bool open_fail;
    bool force_zero_ctls;
    int open_count;
    int close_count;
    unsigned int num_ctls;
    struct mock_mixer_ctl ctls[32];
};

static struct mock_mixer_card g_mx_card;

static void init_mock_usb_mixer_card(void) {
    memset(&g_mx_card, 0, sizeof(g_mx_card));
    g_mx_card.card = 1u;
    struct mock_mixer_ctl *c = g_mx_card.ctls;
    unsigned int n = 0u;

    /* 7 noise / sidetone / monitor / AGC controls */
    c[n++] = (struct mock_mixer_ctl){ "Sidetone Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Sidetone Playback Volume", XR_MIXER_CTL_TYPE_INT, 2u, -30, 10, {5,5,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Mic Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Mic Playback Volume", XR_MIXER_CTL_TYPE_INT, 1u, 0, 64, {40,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Headset Monitor Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Auto Gain Control", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Mic AGC Mode", XR_MIXER_CTL_TYPE_ENUM, 1u, 0, 2, {2,0,0,0}, "High", "Mute", -1, false, false, 0u, {NULL} };

    /* 3 controls that MUST NOT be touched */
    c[n++] = (struct mock_mixer_ctl){ "Mic Capture Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Mic Capture Volume", XR_MIXER_CTL_TYPE_INT, 1u, 0, 50, {37,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "PCM Filter Mode", XR_MIXER_CTL_TYPE_INT, 1u, 0, 3, {2,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };

    /* 4 main output controls to unmute + normalize to 85% */
    c[n++] = (struct mock_mixer_ctl){ "PCM Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 2u, 0, 1, {0,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Headphone Playback Volume", XR_MIXER_CTL_TYPE_INT, 2u, 0, 127, {127,127,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "DAC0 Playback Volume", XR_MIXER_CTL_TYPE_INT, 1u, 0, 100, {100,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
    c[n++] = (struct mock_mixer_ctl){ "Headset Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {0,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };

    g_mx_card.num_ctls = n;
}

static void *mock_mixer_open(unsigned int card) {
    pthread_mutex_lock(&g_io_mu);
    if (card >= 1u && g_seq_mixer_open == 0ull) g_seq_mixer_open = ++g_seq_clock;
    g_mx_card.open_count++;
    bool fail = g_mx_card.open_fail || (card != g_mx_card.card);
    pthread_mutex_unlock(&g_io_mu);
    if (fail) return NULL;
    return &g_mx_card;
}

static void mock_mixer_close(void *mx) {
    if (!mx) return;
    pthread_mutex_lock(&g_io_mu);
    g_mx_card.close_count++;
    pthread_mutex_unlock(&g_io_mu);
}

static unsigned int mock_mixer_get_num_ctls(const void *mx) {
    const struct mock_mixer_card *m = (const struct mock_mixer_card *)mx;
    return (!m || m->force_zero_ctls) ? 0u : m->num_ctls;
}

static void *mock_mixer_get_ctl(void *mx, unsigned int id) {
    struct mock_mixer_card *m = (struct mock_mixer_card *)mx;
    if (!m || id >= m->num_ctls) return NULL;
    return &m->ctls[id];
}

static const char *mock_mixer_ctl_get_name(const void *ctl) {
    return ((const struct mock_mixer_ctl *)ctl)->name;
}

static int mock_mixer_ctl_get_type(const void *ctl) {
    return ((const struct mock_mixer_ctl *)ctl)->type;
}

static unsigned int mock_mixer_ctl_get_num_values(const void *ctl) {
    return ((const struct mock_mixer_ctl *)ctl)->num_values;
}

static int mock_mixer_ctl_get_range_min(const void *ctl) {
    return ((const struct mock_mixer_ctl *)ctl)->range_min;
}

static int mock_mixer_ctl_get_range_max(const void *ctl) {
    return ((const struct mock_mixer_ctl *)ctl)->range_max;
}

static int mock_mixer_ctl_get_value(void *ctl, unsigned int id) {
    struct mock_mixer_ctl *c = (struct mock_mixer_ctl *)ctl;
    if (!c || id >= 4u) return 0;
    c->get_val_called = true;
    return c->values[id];
}

static int mock_mixer_ctl_set_value(void *ctl, unsigned int id, int val) {
    struct mock_mixer_ctl *c = (struct mock_mixer_ctl *)ctl;
    if (!c || id >= 4u) return -EINVAL;
    if (c->fail_set) return -EPERM;
    c->values[id] = val;
    return 0;
}

static int mock_mixer_ctl_set_percent(void *ctl, unsigned int id, int pct) {
    (void)id;
    struct mock_mixer_ctl *c = (struct mock_mixer_ctl *)ctl;
    if (!c) return -EINVAL;
    if (c->fail_set) return -EPERM;
    c->pct_set = pct;
    return 0;
}

static unsigned int mock_mixer_ctl_get_num_enums(void *ctl) {
    struct mock_mixer_ctl *c = (struct mock_mixer_ctl *)ctl;
    return c ? c->num_enums : 0u;
}

static const char *mock_mixer_ctl_get_enum_string(void *ctl, unsigned int eid) {
    struct mock_mixer_ctl *c = (struct mock_mixer_ctl *)ctl;
    if (!c || eid >= c->num_enums || eid >= 4u) return NULL;
    return c->enum_items[eid];
}

static int mock_mixer_ctl_set_enum_by_string(void *ctl, const char *s) {
    struct mock_mixer_ctl *c = (struct mock_mixer_ctl *)ctl;
    if (!c || !s || !c->allowed_enum_off) return -EINVAL;
    if (c->fail_set) return -EPERM;
    if (strcmp(s, c->allowed_enum_off) == 0) {
        snprintf(c->enum_val, sizeof(c->enum_val), "%s", s);
        return 0;
    }
    return -EINVAL;
}

static void install_mock_ops(struct xr_audio_ctx *ctx, bool with_mixer) {
    ctx->mock_mode = false;
    ctx->dsp_hw_verified = true;
    ctx->smartpa_protected = true;
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_writei = mock_pcm_writei;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
    ctx->fn_usb_ioctl = mock_usb_ioctl;
    ctx->fn_usb_poll = mock_usb_poll;
    if (with_mixer) {
        ctx->fn_mixer_open = mock_mixer_open;
        ctx->fn_mixer_close = mock_mixer_close;
        ctx->fn_mixer_get_num_ctls = mock_mixer_get_num_ctls;
        ctx->fn_mixer_get_ctl = mock_mixer_get_ctl;
        ctx->fn_mixer_ctl_get_name = mock_mixer_ctl_get_name;
        ctx->fn_mixer_ctl_get_type = mock_mixer_ctl_get_type;
        ctx->fn_mixer_ctl_get_num_values = mock_mixer_ctl_get_num_values;
        ctx->fn_mixer_ctl_get_range_min = mock_mixer_ctl_get_range_min;
        ctx->fn_mixer_ctl_get_range_max = mock_mixer_ctl_get_range_max;
        ctx->fn_mixer_ctl_get_value = mock_mixer_ctl_get_value;
        ctx->fn_mixer_ctl_set_value = mock_mixer_ctl_set_value;
        ctx->fn_mixer_ctl_set_percent = mock_mixer_ctl_set_percent;
        ctx->fn_mixer_ctl_set_enum_by_string = mock_mixer_ctl_set_enum_by_string;
        ctx->fn_mixer_ctl_get_num_enums = mock_mixer_ctl_get_num_enums;
        ctx->fn_mixer_ctl_get_enum_string = mock_mixer_ctl_get_enum_string;
    } else {
        ctx->fn_mixer_open = NULL;
        ctx->fn_mixer_close = NULL;
    }
}

static int open_render_helper(struct xr_audio_ctx *ctx, uint32_t rate, uint32_t ch,
                              uint32_t bits, uint32_t route_id,
                              uint32_t *out_id, struct dijun_audio_shm_ring **out_ring,
                              size_t *out_bytes, int *out_shm, int *out_evt) {
    struct dijun_audio_open_req req;
    struct dijun_audio_open_resp resp;
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.sample_rate = rate;
    req.channels = ch;
    req.bit_width = bits;
    req.initial_route = route_id;
    req.ring_frames = 4096u;
    int shm_fd = -1, evt_fd = -1;
    int rc = xr_audio_open_stream(ctx, false, &req, &resp, &shm_fd, &evt_fd);
    if (rc != 0) return rc;
    rc = xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_RENDER, resp.stream_id, 0u);
    if (rc != 0) {
        close(shm_fd);
        close(evt_fd);
        (void)xr_audio_close_stream(ctx, resp.stream_id);
        return rc;
    }
    size_t nb = (size_t)resp.ring_bytes;
    void *m = mmap(NULL, nb, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (m == MAP_FAILED) {
        close(shm_fd);
        close(evt_fd);
        xr_audio_close_stream(ctx, resp.stream_id);
        return -errno;
    }
    *out_id = resp.stream_id;
    *out_ring = (struct dijun_audio_shm_ring *)m;
    *out_bytes = nb;
    *out_shm = shm_fd;
    *out_evt = evt_fd;
    return 0;
}

static void close_render_helper(struct xr_audio_ctx *ctx, uint32_t sid,
                                struct dijun_audio_shm_ring *ring, size_t rbytes,
                                int shm_fd, int evt_fd) {
    if (ring && rbytes) munmap(ring, rbytes);
    if (shm_fd >= 0) close(shm_fd);
    if (evt_fd >= 0) close(evt_fd);
    if (sid) (void)xr_audio_close_stream(ctx, sid);
}

static int commit_raw_frames(struct xr_audio_ctx *ctx, uint32_t sid,
                             struct dijun_audio_shm_ring *ring,
                             const void *src, uint32_t frames, uint32_t bpf) {
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
    uint32_t cap = ring->capacity_frames;
    uint8_t *base = (uint8_t *)ring + sizeof(struct dijun_audio_shm_ring);
    uint32_t idx = (uint32_t)(wr & (cap - 1u));
    uint32_t first = cap - idx;
    if (first > frames) first = frames;
    memcpy(base + (size_t)idx * bpf, src, (size_t)first * bpf);
    if (first < frames) {
        memcpy(base, (const uint8_t *)src + (size_t)first * bpf, (size_t)(frames - first) * bpf);
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
    struct dijun_audio_xfer_resp cresp;
    memset(&cresp, 0, sizeof(cresp));
    return xr_audio_commit_render(ctx, sid, frames, &cresp);
}

static void fill_asym_stereo_s16(int16_t *buf, uint32_t frames) {
    for (uint32_t i = 0u; i < frames; i++) {
        /* Distinct L (440 Hz) and R (1320 Hz, inverted) so SpatialDap stereo widener
         * and crosstalk cancellation would immediately alter L/R if NOT bypassed. */
        double l = 14000.0 * sin(2.0 * 3.141592653589793 * 440.0 * (double)i / 48000.0);
        double r = -12000.0 * sin(2.0 * 3.141592653589793 * 1320.0 * (double)i / 48000.0);
        buf[i * 2u + 0u] = (int16_t)l;
        buf[i * 2u + 1u] = (int16_t)r;
    }
}

/* ==================== A1: Fix 1 Unconditional Headset Bypass ==================== */

static void activate_spatial_dap_fixture_if_configured(struct xr_audio_ctx *ctx) {
    const char *lib = getenv("DIJUN_SWDAP_LIB_PATH");
    if (!lib || !lib[0]) lib = getenv("DIJUN_SPATIAL_DAP_LIB_PATH");
    if (lib && lib[0] && strcmp(lib, "NONE") != 0) {
        /* xr_audio_init(&ctx, true) skips mobile libtinyalsav2/libaudioroute dlopen
         * on host, which also puts ctx.spatial_dap in mock_mode=true. Re-init ctx.spatial_dap
         * with mock_mode=false so real spatial audio effect CPDP (mock_swdap.so + dax-default.xml)
         * runs identically to production while keeping mock ALSA ops intact. */
        xr_spatial_dap_deinit(&ctx->spatial_dap);
        CHECK_A(xr_spatial_dap_init(&ctx->spatial_dap, false) == 0,
                "spatial_dap fixture re-init with DIJUN_SPATIAL_DAP_LIB_PATH=%s", lib);
    }
}

static void test_a1_unconditional_headset_spatial_dap_bypass(const char *work) {
    char dac_root[320];
    snprintf(dac_root, sizeof(dac_root), "%s/a1_dac", work);
    /* UAC1 S16_LE-only so USB wire samples are directly S16_LE for 1:1 bit compare */
    setup_usb_sysroot_mode(dac_root, true, 1);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);

    int16_t in_s16[480 * 2];
    fill_asym_stereo_s16(in_s16, 480u);

    /* Case 1 & 2: USB_HEADSET with bit_perfect=0 (PATH B) and bit_perfect=1 (PATH A) */
    for (uint32_t bp = 0u; bp <= 1u; bp++) {
        reset_io_harness();
        struct xr_audio_ctx ctx;
        CHECK_A(xr_audio_init(&ctx, true) == 0, "A1 usb bp=%u init", bp);
        activate_spatial_dap_fixture_if_configured(&ctx);
        install_mock_ops(&ctx, false);
        ctx.profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
        ctx.profile.usb_dac_bit_perfect = bp;
        xr_spatial_dap_set_mode(&ctx.spatial_dap, DIJUN_SOUND_MODE_SPATIAL_DAP);
        ctx.spatial_dap.frames_processed_spatial_dap = 0u;
        ctx.spatial_dap.frames_bypassed = 0u;
        (void)xr_usb_dac_probe_caps(dac_root, &ctx.usb_dac_caps);
        CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A1 route USB bp=%u", bp);

        uint32_t sid = 0u;
        struct dijun_audio_shm_ring *ring = NULL;
        size_t rbytes = 0u;
        int shm_fd = -1, evt_fd = -1;
        CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                                   &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A1 open USB bp=%u", bp);
        CHECK_A(commit_raw_frames(&ctx, sid, ring, in_s16, 480u, 4u) == 0, "A1 commit USB bp=%u", bp);

        CHECK_A(ctx.spatial_dap.frames_processed_spatial_dap == 0u,
                "A1 USB bp=%u: SpatialDap MUST NOT process headset (got=%llu)",
                bp, (unsigned long long)ctx.spatial_dap.frames_processed_spatial_dap);
        if (bp == 0u) {
            CHECK_A(ctx.spatial_dap.frames_bypassed >= 480u,
                    "A1 USB bp=0: bypass counter incremented (%llu)",
                    (unsigned long long)ctx.spatial_dap.frames_bypassed);
        }
        pthread_mutex_lock(&g_io_mu);
        CHECK_A(g_usb_wire_len == sizeof(in_s16),
                "A1 USB bp=%u: wire len=%zu expected=%zu", bp, g_usb_wire_len, sizeof(in_s16));
        int diffs = 0;
        const int16_t *out_s16 = (const int16_t *)g_usb_wire;
        for (size_t i = 0u; i < 480u * 2u; i++) {
            if (out_s16[i] != in_s16[i]) diffs++;
        }
        pthread_mutex_unlock(&g_io_mu);
        CHECK_A(diffs == 0, "A1 USB bp=%u: 100%% bit-exact sample match (diffs=%d)", bp, diffs);

        close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
        xr_audio_deinit(&ctx);
    }

    /* Case 3 & 4: WIRED_HEADSET & WIRED_HEADPHN (card0) */
    const uint32_t wired_routes[2] = { DIJUN_AUDIO_ROUTE_WIRED_HEADSET, DIJUN_AUDIO_ROUTE_WIRED_HEADPHN };
    setup_usb_sysroot_mode(dac_root, false, 1);
    for (size_t ri = 0u; ri < 2u; ri++) {
        reset_io_harness();
        struct xr_audio_ctx ctx;
        CHECK_A(xr_audio_init(&ctx, true) == 0, "A1 wired ri=%zu init", ri);
        activate_spatial_dap_fixture_if_configured(&ctx);
        install_mock_ops(&ctx, false);
        ctx.profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
        ctx.profile.usb_dac_bit_perfect = 0u;
        xr_spatial_dap_set_mode(&ctx.spatial_dap, DIJUN_SOUND_MODE_SPATIAL_DAP);
        ctx.spatial_dap.frames_processed_spatial_dap = 0u;
        ctx.spatial_dap.frames_bypassed = 0u;
        CHECK_A(xr_audio_set_route(&ctx, wired_routes[ri]) == 0, "A1 route wired ri=%zu", ri);

        uint32_t sid = 0u;
        struct dijun_audio_shm_ring *ring = NULL;
        size_t rbytes = 0u;
        int shm_fd = -1, evt_fd = -1;
        CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, wired_routes[ri],
                                   &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A1 open wired ri=%zu", ri);
        CHECK_A(commit_raw_frames(&ctx, sid, ring, in_s16, 480u, 4u) == 0, "A1 commit wired ri=%zu", ri);
        CHECK_A(ctx.spatial_dap.frames_processed_spatial_dap == 0u,
                "A1 wired ri=%zu: SpatialDap bypassed (got=%llu)",
                ri, (unsigned long long)ctx.spatial_dap.frames_processed_spatial_dap);
        CHECK_A(ctx.spatial_dap.frames_bypassed >= 480u,
                "A1 wired ri=%zu: bypass count >= 480 (%llu)",
                ri, (unsigned long long)ctx.spatial_dap.frames_bypassed);
        pthread_mutex_lock(&g_io_mu);
        CHECK_A(g_card0_wire_len == sizeof(in_s16), "A1 wired ri=%zu wire_len=%zu", ri, g_card0_wire_len);
        int diffs = 0;
        const int16_t *out_s16 = (const int16_t *)g_card0_wire;
        for (size_t i = 0u; i < 480u * 2u; i++) {
            if (out_s16[i] != in_s16[i]) diffs++;
        }
        pthread_mutex_unlock(&g_io_mu);
        CHECK_A(diffs == 0, "A1 wired ri=%zu: 100%% bit-exact sample match (diffs=%d)", ri, diffs);

        close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
        xr_audio_deinit(&ctx);
    }

    /* Case 5 (Positive Control): Built-in SPEAKER retains SpatialDap + speaker DSP! */
    reset_io_harness();
    struct xr_audio_ctx ctx;
    CHECK_A(xr_audio_init(&ctx, true) == 0, "A1 speaker init");
    activate_spatial_dap_fixture_if_configured(&ctx);
    install_mock_ops(&ctx, false);
    ctx.profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    xr_spatial_dap_set_mode(&ctx.spatial_dap, DIJUN_SOUND_MODE_SPATIAL_DAP);
    CHECK_A(xr_spatial_dap_get_engine_state(&ctx.spatial_dap) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL,
            "A1 speaker: SpatialDap DAX3 CPDP engine active (state=%u)",
            xr_spatial_dap_get_engine_state(&ctx.spatial_dap));
    ctx.spatial_dap.frames_processed_spatial_dap = 0u;
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "A1 route speaker");
    uint32_t sid = 0u;
    struct dijun_audio_shm_ring *ring = NULL;
    size_t rbytes = 0u;
    int shm_fd = -1, evt_fd = -1;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_SPEAKER,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A1 open speaker");
    /* Simulate verified CS35L43 SmartPA DSP active on card 0 for protected speaker path */
    ctx.dsp_hw_verified = true;
    ctx.smartpa_protected = true;
    CHECK_A(commit_raw_frames(&ctx, sid, ring, in_s16, 480u, 4u) == 0, "A1 commit speaker");
    CHECK_A(ctx.spatial_dap.frames_processed_spatial_dap >= 480u,
            "A1 speaker: SpatialDap STILL processes dual-speaker (%llu)",
            (unsigned long long)ctx.spatial_dap.frames_processed_spatial_dap);
    pthread_mutex_lock(&g_io_mu);
    int spk_diffs = 0;
    const int16_t *spk_out = (const int16_t *)g_card0_wire;
    for (size_t i = 0u; i < 480u * 2u; i++) {
        if (spk_out[i] != in_s16[i]) spk_diffs++;
    }
    pthread_mutex_unlock(&g_io_mu);
    CHECK_A(spk_diffs > 100, "A1 speaker: output shaped by dual-speaker DSP (diffs=%d)", spk_diffs);
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    xr_audio_deinit(&ctx);
}

/* ==================== A2: Fix 2 USB ALSA Mixer Sanitization ==================== */

static void test_a2_usb_mixer_sanitization_and_failsoft(const char *work) {
    char dac_root[320], diag_log[320];
    snprintf(dac_root, sizeof(dac_root), "%s/a2_dac", work);
    snprintf(diag_log, sizeof(diag_log), "%s/a2_diag.log", work);
    (void)unlink(diag_log);
    setup_usb_sysroot_mode(dac_root, true, 0);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_log, 1);

    reset_io_harness();
    init_mock_usb_mixer_card();

    struct xr_audio_ctx ctx;
    CHECK_A(xr_audio_init(&ctx, true) == 0, "A2 init");
    install_mock_ops(&ctx, true);
    ctx.profile.usb_dac_bit_perfect = 1u;
    (void)xr_usb_dac_probe_caps(dac_root, &ctx.usb_dac_caps);
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A2 route USB");

    uint32_t sid = 0u;
    struct dijun_audio_shm_ring *ring = NULL;
    size_t rbytes = 0u;
    int shm_fd = -1, evt_fd = -1;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A2 open USB");

    /* Causal order: mixer_open(1) strictly BEFORE pcm_open(1, ...) */
    CHECK_A(g_seq_mixer_open > 0ull && g_seq_pcm_open_usb > g_seq_mixer_open,
            "A2 causal order mixer_open(%llu) < pcm_open(%llu)",
            (unsigned long long)g_seq_mixer_open, (unsigned long long)g_seq_pcm_open_usb);
    CHECK_A(g_mx_card.open_count == 1 && g_mx_card.close_count == 1,
            "A2 mixer balanced open/close (%d/%d)", g_mx_card.open_count, g_mx_card.close_count);
    CHECK_A(ctx.stat_usb_mixer_inits == 1ull, "A2 stat_usb_mixer_inits=%llu",
            (unsigned long long)ctx.stat_usb_mixer_inits);
    CHECK_A(ctx.stat_usb_mixer_muted_ctls == 7ull, "A2 muted_ctls=%llu (expected 7)",
            (unsigned long long)ctx.stat_usb_mixer_muted_ctls);
    CHECK_A(ctx.stat_usb_mixer_norm_ctls == 4ull, "A2 norm_ctls=%llu (expected 4)",
            (unsigned long long)ctx.stat_usb_mixer_norm_ctls);

    /* Verify exact final mixer control values */
    CHECK_A(g_mx_card.ctls[0].values[0] == 0, "A2 Sidetone Playback Switch muted");
    CHECK_A(g_mx_card.ctls[1].values[0] == -30 && g_mx_card.ctls[1].values[1] == -30,
            "A2 Sidetone Playback Volume zeroed to range_min=-30");
    CHECK_A(g_mx_card.ctls[2].values[0] == 0, "A2 Mic Playback Switch muted");
    CHECK_A(g_mx_card.ctls[3].values[0] == 0, "A2 Mic Playback Volume zeroed");
    CHECK_A(g_mx_card.ctls[4].values[0] == 0, "A2 Headset Monitor Switch muted");
    CHECK_A(g_mx_card.ctls[5].values[0] == 0, "A2 Auto Gain Control muted");
    CHECK_A(strcmp(g_mx_card.ctls[6].enum_val, "Mute") == 0, "A2 Mic AGC Mode enum set to Mute");

    /* Verify Capture & Filter controls strictly UNTOUCHED */
    CHECK_A(g_mx_card.ctls[7].values[0] == 1, "A2 Mic Capture Switch untouched");
    CHECK_A(g_mx_card.ctls[8].values[0] == 37, "A2 Mic Capture Volume untouched");
    CHECK_A(g_mx_card.ctls[9].values[0] == 2, "A2 PCM Filter Mode untouched");

    /* Verify main outputs unmuted & normalized to 85% */
    CHECK_A(g_mx_card.ctls[10].values[0] == 1 && g_mx_card.ctls[10].values[1] == 1,
            "A2 PCM Playback Switch unmuted");
    CHECK_A(g_mx_card.ctls[11].values[0] == 108 && g_mx_card.ctls[11].values[1] == 108,
            "A2 Headphone Playback Volume normalized to 85%% (108/127, got %d)",
            g_mx_card.ctls[11].values[0]);
    CHECK_A(g_mx_card.ctls[12].values[0] == 85, "A2 DAC0 Playback Volume normalized to 85");
    CHECK_A(g_mx_card.ctls[13].values[0] == 1, "A2 Headset Playback Switch unmuted");

    /* Verify first-attach diag log captured control names & initial values */
    char logbuf[16384];
    CHECK_A(read_file_str(diag_log, logbuf, sizeof(logbuf)), "A2 read diag log");
    CHECK_A(strstr(logbuf, "usb_mixer card=1 ctl[0]=Sidetone Playback Switch") != NULL,
            "A2 diag log contains Sidetone control enumeration");
    CHECK_A(strstr(logbuf, "usb_mixer_init card=1 ctls=14 muted=7 norm=4 first=1") != NULL,
            "A2 diag log contains summary with first=1");

    /* Close + re-open same card without unplug: first=0 (no per-control log spam) */
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A2 reopen same card");
    CHECK_A(read_file_str(diag_log, logbuf, sizeof(logbuf)), "A2 read diag log 2");
    CHECK_A(strstr(logbuf, "usb_mixer_init card=1 ctls=14 muted=7 norm=4 first=0") != NULL,
            "A2 second open logs first=0 (no control spam)");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);

    /* Unplug -> replug resets usb_mixer_logged_card so replug re-logs first=1 */
    setup_usb_sysroot_mode(dac_root, false, 0);
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "A2 unplug -> speaker");
    CHECK_A(ctx.usb_mixer_logged_card == -1, "A2 unplug resets usb_mixer_logged_card");
    setup_usb_sysroot_mode(dac_root, true, 0);
    (void)xr_usb_dac_probe_caps(dac_root, &ctx.usb_dac_caps);
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A2 replug -> USB");
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A2 open after replug");
    CHECK_A(ctx.usb_mixer_logged_card == 1, "A2 replug re-latched card=1");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);

    /* Fail-Soft 1: mixer_open returns NULL */
    g_mx_card.open_fail = true;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0,
            "A2 fail-soft when mixer_open returns NULL");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    g_mx_card.open_fail = false;

    /* Fail-Soft 2: num_ctls == 0 */
    g_mx_card.force_zero_ctls = true;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0,
            "A2 fail-soft when num_ctls == 0");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    g_mx_card.force_zero_ctls = false;

    /* Fail-Soft 3: fn_mixer_get_ctl == NULL (partial symbols) -> must close mixer & succeed */
    int closes_before = g_mx_card.close_count;
    ctx.fn_mixer_get_ctl = NULL;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0,
            "A2 fail-soft when fn_mixer_get_ctl == NULL");
    CHECK_A(g_mx_card.close_count == closes_before + 1,
            "A2 partial-symbol fail-soft still closed mixer handle");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    xr_audio_deinit(&ctx);
}

/* ==================== A3: Fix 3 -EAGAIN poll(POLLOUT) & POLLHUP Abort ==================== */

static void test_a3_usb_eagain_poll_and_hup_abort(const char *work) {
    char dac_root[320];
    snprintf(dac_root, sizeof(dac_root), "%s/a3_dac", work);
    setup_usb_sysroot_mode(dac_root, true, 1);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);

    int16_t in_s16[1024 * 2];
    fill_asym_stereo_s16(in_s16, 1024u);

    /* Case 1: Transient -EAGAIN x3 + partial write (256 + EAGAIN + 256 + 512) -> 0 dropped frames */
    reset_io_harness();
    struct xr_audio_ctx ctx;
    CHECK_A(xr_audio_init(&ctx, true) == 0, "A3 init");
    install_mock_ops(&ctx, false);
    ctx.profile.usb_dac_bit_perfect = 1u;
    (void)xr_usb_dac_probe_caps(dac_root, &ctx.usb_dac_caps);
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A3 route USB");

    uint32_t sid = 0u;
    struct dijun_audio_shm_ring *ring = NULL;
    size_t rbytes = 0u;
    int shm_fd = -1, evt_fd = -1;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A3 open USB");

    /* Attach direct ALSA fd path on the opened USB stream */
    int dummy_pipe[2] = { -1, -1 };
    CHECK_A(pipe2(dummy_pipe, O_CLOEXEC | O_NONBLOCK) == 0, "A3 dummy pipe");
    pthread_mutex_lock(&ctx.stream_lock);
    struct xr_audio_stream *s = NULL;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx.streams[i].in_use && ctx.streams[i].stream_id == sid) { s = &ctx.streams[i]; break; }
    }
    CHECK_A(s != NULL, "A3 locate stream");
    if (s) {
        if (s->tinyalsa_pcm) { ctx.fn_pcm_close(s->tinyalsa_pcm); s->tinyalsa_pcm = NULL; }
        s->usb_dac_fd = dummy_pipe[1];
        dummy_pipe[1] = -1;
        s->usb_dac_alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
    }
    pthread_mutex_unlock(&ctx.stream_lock);

    g_eagain_remaining = 3;
    g_partial_split_frames = 256u;
    g_partial_eagain_after_first = true;
    g_poll_forced_revents = POLLOUT;

    CHECK_A(commit_raw_frames(&ctx, sid, ring, in_s16, 1024u, 4u) == 0,
            "A3 transient -EAGAIN + partial write succeeds with rc=0");
    CHECK_A(ctx.stat_usb_eagain_retries == 4ull,
            "A3 exact 4 -EAGAIN retries recorded (got=%llu)",
            (unsigned long long)ctx.stat_usb_eagain_retries);
    CHECK_A(g_poll_call_count == 4 && g_ioctl_call_count >= 7,
            "A3 poll called 4 times & ioctl called >=7 times (poll=%d ioctl=%d)",
            g_poll_call_count, g_ioctl_call_count);
    pthread_mutex_lock(&g_io_mu);
    CHECK_A(g_usb_wire_len == sizeof(in_s16),
            "A3 full 1024 frames stitched (wire_len=%zu expected=%zu)", g_usb_wire_len, sizeof(in_s16));
    CHECK_A(memcmp(g_usb_wire, in_s16, sizeof(in_s16)) == 0,
            "A3 stitched PCM payload 100%% bit-exact (zero dropped/corrupted frames)");
    pthread_mutex_unlock(&g_io_mu);

    /* Case 2: Bounded timeout on permanently full fd -> returns -EAGAIN in <= 65ms (never hangs!) */
    g_always_eagain = true;
    g_poll_always_timeout = true;
    uint64_t t0 = now_mono_ms();
    int rc_sat = commit_raw_frames(&ctx, sid, ring, in_s16, 480u, 4u);
    uint64_t dt_sat = now_mono_ms() - t0;
    CHECK_A(rc_sat == -EAGAIN, "A3 permanently full returns -EAGAIN (got=%d)", rc_sat);
    CHECK_A(dt_sat >= 30ull && dt_sat <= 80ull,
            "A3 bounded saturation timeout in [30..80]ms (got=%llums)", (unsigned long long)dt_sat);

    /* Case 3: Real kernel poll() + peer-closed socketpair POLLHUP -> instant -ENODEV & inline fallback */
    int sv[2] = { -1, -1 };
    CHECK_A(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) == 0, "A3 socketpair");
    close(sv[1]); /* Immediately induces POLLHUP on sv[0] in real Linux kernel poll()! */
    pthread_mutex_lock(&ctx.stream_lock);
    if (s) {
        if (s->usb_dac_fd >= 0) close(s->usb_dac_fd);
        s->usb_dac_fd = sv[0];
        sv[0] = -1;
    }
    pthread_mutex_unlock(&ctx.stream_lock);
    ctx.fn_usb_poll = NULL; /* Exercise REAL kernel poll() syscall! */
    g_always_eagain = true;
    g_poll_always_timeout = false;
    setup_usb_sysroot_mode(dac_root, false, 1);

    uint64_t h0 = now_mono_ms();
    int rc_hup = commit_raw_frames(&ctx, sid, ring, in_s16, 480u, 4u);
    uint64_t dt_hup = now_mono_ms() - h0;
    CHECK_A(rc_hup == 0, "A3 POLLHUP triggers R3.5.7-C inline fallback cleanly (rc=%d)", rc_hup);
    CHECK_A(dt_hup <= 25ull, "A3 POLLHUP aborts & falls back fast <=25ms (got=%llums)",
            (unsigned long long)dt_hup);
    CHECK_A(ctx.stat_usb_poll_hup_aborts >= 1ull, "A3 stat_usb_poll_hup_aborts=%llu",
            (unsigned long long)ctx.stat_usb_poll_hup_aborts);
    CHECK_A(ctx.stat_usb_inline_fallbacks >= 1ull, "A3 R3.5.7-C inline fallback fired (%llu)",
            (unsigned long long)ctx.stat_usb_inline_fallbacks);
    CHECK_A(__atomic_load_n(&ctx.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
            "A3 route fell back cleanly to SPEAKER");

    if (dummy_pipe[0] >= 0) close(dummy_pipe[0]);
    if (dummy_pipe[1] >= 0) close(dummy_pipe[1]);
    if (sv[0] >= 0) close(sv[0]);
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    xr_audio_deinit(&ctx);
}

/* ==================== A4: Fix 4 PATH B High-Res/pcount=6 + VDI HVS Bypass ==================== */

struct mock_vdi_sc_srv {
    int lfd;
    char sock_path[104];
    pthread_t thr;
    atomic_bool stop;
    atomic_uint rpc_count;
};

static void *mock_vdi_sc_thread(void *arg) {
    struct mock_vdi_sc_srv *srv = (struct mock_vdi_sc_srv *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd = { .fd = srv->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 20) <= 0) continue;
        int cfd = accept4(srv->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        while (!atomic_load(&srv->stop)) {
            struct pollfd cpfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
            int pr = poll(&cpfd, 1, 20);
            if (pr <= 0) continue;
            if (cpfd.revents & (POLLHUP | POLLERR)) break;
            uint8_t reqbuf[512];
            ssize_t nr = recv(cfd, reqbuf, sizeof(reqbuf), 0);
            if (nr <= 0) break;
            atomic_fetch_add(&srv->rpc_count, 1u);
            struct dijun_sc_hdr hdr;
            memset(&hdr, 0, sizeof(hdr));
            if ((size_t)nr >= sizeof(hdr)) memcpy(&hdr, reqbuf, sizeof(hdr));
            uint8_t rspbuf[128];
            memset(rspbuf, 0, sizeof(rspbuf));
            struct dijun_sc_hdr rhdr = hdr;
            rhdr.status = 0;
            rhdr.payload_len = 0;
            if (hdr.msg_type == DIJUN_MSG_PING_PONG) {
                struct dijun_ping_resp pong;
                memset(&pong, 0, sizeof(pong));
                pong.uptime_ms = 1234u;
                snprintf(pong.build_tag, sizeof(pong.build_tag), "mock-r4-a2");
                rhdr.payload_len = sizeof(pong);
                memcpy(rspbuf, &rhdr, sizeof(rhdr));
                memcpy(rspbuf + sizeof(rhdr), &pong, sizeof(pong));
                (void)send(cfd, rspbuf, sizeof(rhdr) + sizeof(pong), MSG_NOSIGNAL);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_STATUS) {
                struct dijun_audio_status_resp st;
                memset(&st, 0, sizeof(st));
                st.backend_ready = 1u;
                st.smartpa_protected = 1u;
                rhdr.payload_len = sizeof(st);
                memcpy(rspbuf, &rhdr, sizeof(rhdr));
                memcpy(rspbuf + sizeof(rhdr), &st, sizeof(st));
                (void)send(cfd, rspbuf, sizeof(rhdr) + sizeof(st), MSG_NOSIGNAL);
            } else {
                memcpy(rspbuf, &rhdr, sizeof(rhdr));
                (void)send(cfd, rspbuf, sizeof(rhdr), MSG_NOSIGNAL);
            }
        }
        close(cfd);
    }
    return NULL;
}

static void test_a4_path_b_hires_pcount6_and_vdi_hvs_bypass(const char *work) {
    char dac_root[320];
    snprintf(dac_root, sizeof(dac_root), "%s/a4_dac", work);
    setup_usb_sysroot_mode(dac_root, true, 0); /* S16 + S24_3LE + S32_LE */
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);

    /* A4a: xr_usb_dac_plan_hw_params(!want_bit_perfect) selects native S24_3LE / S32_LE */
    struct xr_usb_dac_caps caps;
    CHECK_A(xr_usb_dac_probe_caps(dac_root, &caps) == 0 && caps.connected, "A4a probe multi-fmt DAC");
    struct xr_usb_dac_hw_plan plan;
    CHECK_A(xr_usb_dac_plan_hw_params(&caps, 48000u, 2u, 24u, 0u, false, &plan) == 0, "A4a plan PATH B 24b");
    CHECK_A(plan.alsa_fmt == DIJUN_ALSA_FMT_S24_3LE && !plan.bit_perfect,
            "A4a PATH B 24b picks native S24_3LE (fmt=%u)", plan.alsa_fmt);
    CHECK_A(xr_usb_dac_plan_hw_params(&caps, 48000u, 2u, 32u, 0u, false, &plan) == 0, "A4a plan PATH B 32b");
    CHECK_A(plan.alsa_fmt == DIJUN_ALSA_FMT_S32_LE && !plan.bit_perfect,
            "A4a PATH B 32b picks native S32_LE (fmt=%u)", plan.alsa_fmt);
    CHECK_A(xr_usb_dac_plan_hw_params(&caps, 48000u, 2u, 16u, 0u, false, &plan) == 0, "A4a plan PATH B 16b");
    CHECK_A(plan.alsa_fmt == DIJUN_ALSA_FMT_S24_3LE && !plan.bit_perfect,
            "A4a PATH B 16b upgrades to native S24_3LE on capable DAC (fmt=%u)", plan.alsa_fmt);

    /* UAC1 S16-only DAC falls back cleanly to S16_LE */
    char uac1_root[320];
    snprintf(uac1_root, sizeof(uac1_root), "%s/a4_uac1", work);
    setup_usb_sysroot_mode(uac1_root, true, 1);
    struct xr_usb_dac_caps uac1_caps;
    CHECK_A(xr_usb_dac_probe_caps(uac1_root, &uac1_caps) == 0, "A4a probe UAC1");
    CHECK_A(xr_usb_dac_plan_hw_params(&uac1_caps, 48000u, 2u, 16u, 0u, false, &plan) == 0, "A4a plan UAC1");
    CHECK_A(plan.alsa_fmt == DIJUN_ALSA_FMT_S16_LE, "A4a UAC1 fallback S16_LE (fmt=%u)", plan.alsa_fmt);

    /* A4b: period_count=6 primary + 6->4 fallback + PATH B native 24-bit zero-truncation */
    reset_io_harness();
    struct xr_audio_ctx ctx;
    CHECK_A(xr_audio_init(&ctx, true) == 0, "A4b init");
    activate_spatial_dap_fixture_if_configured(&ctx);
    install_mock_ops(&ctx, false);
    ctx.profile.usb_dac_bit_perfect = 0u; /* PATH B! */
    ctx.profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    xr_spatial_dap_set_mode(&ctx.spatial_dap, DIJUN_SOUND_MODE_SPATIAL_DAP);
    (void)xr_usb_dac_probe_caps(dac_root, &ctx.usb_dac_caps);
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A4b route USB");

    uint32_t sid = 0u;
    struct dijun_audio_shm_ring *ring = NULL;
    size_t rbytes = 0u;
    int shm_fd = -1, evt_fd = -1;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 24u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A4b open PATH B 24b");
    CHECK_A(g_last_usb_pcm_pcount == 6u, "A4b USB PCM opened with period_count=6 (got=%u)", g_last_usb_pcm_pcount);
    CHECK_A(g_last_usb_pcm_fmt == TINYALSA_PCM_FORMAT_S24_3LE,
            "A4b USB PCM opened with S24_3LE (got=%u)", g_last_usb_pcm_fmt);

    /* 24-bit samples with distinct non-zero LSB byte (0x5A, 0xA5) -> MUST NOT truncate to 16-bit! */
    uint8_t in24[64u * 6u];
    for (uint32_t i = 0u; i < 64u; i++) {
        /* Left: +0x12345A (LE: 5A 34 12), Right: -0x12345B (LE: A5 CB ED) */
        in24[i * 6u + 0u] = 0x5Au;
        in24[i * 6u + 1u] = 0x34u;
        in24[i * 6u + 2u] = 0x12u;
        in24[i * 6u + 3u] = 0xA5u;
        in24[i * 6u + 4u] = 0xCBu;
        in24[i * 6u + 5u] = 0xEDu;
    }
    CHECK_A(commit_raw_frames(&ctx, sid, ring, in24, 64u, 6u) == 0, "A4b commit PATH B 24b");
    CHECK_A(ctx.spatial_dap.frames_processed_spatial_dap == 0u, "A4b PATH B 24b bypasses SpatialDap");
    pthread_mutex_lock(&g_io_mu);
    CHECK_A(g_usb_wire_len == sizeof(in24), "A4b 24b wire len=%zu", g_usb_wire_len);
    CHECK_A(memcmp(g_usb_wire, in24, sizeof(in24)) == 0,
            "A4b PATH B 24b preserves ALL 24 bits incl. low byte 0x5A/0xA5 (zero 16-bit truncation!)");
    pthread_mutex_unlock(&g_io_mu);
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);

    /* Test period_count 6 -> 4 fallback when hardware rejects period_count=6 */
    reset_io_harness();
    g_reject_pcount6 = true;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A4b open with pcount 6->4 fallback");
    CHECK_A(g_usb_pcm_open_attempts == 2u && g_last_usb_pcm_pcount == 4u,
            "A4b pcount 6->4 fallback succeeded in 2 attempts (att=%u pc=%u)",
            g_usb_pcm_open_attempts, g_last_usb_pcm_pcount);
    /* Also verify S16 -> S24_3LE widening puts exact S16 bits in bytes [1..2] and 0x00 in byte [0] */
    int16_t s16_test[8] = { 0x1234, (int16_t)0x8000, 0x7FFF, -1, 0x0102, -321, 0, 12345 };
    CHECK_A(commit_raw_frames(&ctx, sid, ring, s16_test, 4u, 4u) == 0, "A4b S16->S24_3LE commit");
    pthread_mutex_lock(&g_io_mu);
    CHECK_A(g_usb_wire_len == 4u * 6u, "A4b S16->S24_3LE wire len=%zu", g_usb_wire_len);
    int wide_ok = 1;
    for (size_t i = 0u; i < 8u; i++) {
        uint16_t u16 = (uint16_t)s16_test[i];
        if (g_usb_wire[i * 3u + 0u] != 0u ||
            g_usb_wire[i * 3u + 1u] != (uint8_t)(u16 & 0xFFu) ||
            g_usb_wire[i * 3u + 2u] != (uint8_t)((u16 >> 8u) & 0xFFu)) {
            wide_ok = 0;
        }
    }
    pthread_mutex_unlock(&g_io_mu);
    CHECK_A(wide_ok == 1, "A4b S16->S24_3LE widening bit-exact");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    xr_audio_deinit(&ctx);

    /* A4c: VDI spatialDeviceType==0 & integration_hvs_dsp_process clean bypass (0 sidecar IPC) */
    char sdir[88];
    snprintf(sdir, sizeof(sdir), "%.72s/a4_sock", work);
    mk_dir_p(sdir);
    struct mock_vdi_sc_srv srv;
    memset(&srv, 0, sizeof(srv));
    snprintf(srv.sock_path, sizeof(srv.sock_path), "%s/audio.v1", sdir);
    (void)unlink(srv.sock_path);
    srv.lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK_A(srv.lfd >= 0, "A4c mock socket");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", srv.sock_path);
    CHECK_A(bind(srv.lfd, (struct sockaddr *)&sun, sizeof(sun)) == 0, "A4c bind");
    CHECK_A(listen(srv.lfd, 8) == 0, "A4c listen");
    atomic_store(&srv.stop, false);
    atomic_store(&srv.rpc_count, 0u);
    CHECK_A(pthread_create(&srv.thr, NULL, mock_vdi_sc_thread, &srv) == 0, "A4c thread");

    setenv("DIJUN_AUDIO_SOCK_PATH", srv.sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DISABLE_WARMUP", "1", 1);
    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK_A(mgr != NULL, "A4c create VDI mgr");
    struct AudioAdapterDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    desc.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "A4c LoadAdapter");

    unsigned int rpc_before = atomic_load(&srv.rpc_count);
    for (int i = 0; i < 100; i++) {
        CHECK_A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                                    "spatialDeviceType=0;roomMode=3") == 0,
                "A4c spatialDeviceType=0 iter=%d", i);
        CHECK_A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE,
                                    "integration_hvs_dsp_process",
                                    "spatialDeviceType=0") == 0,
                "A4c integration_hvs_dsp_process iter=%d", i);
    }
    unsigned int rpc_after = atomic_load(&srv.rpc_count);
    CHECK_A(rpc_after == rpc_before,
            "A4c 200x spatialDeviceType=0 / integration_hvs_dsp_process sent ZERO sidecar IPC (%u->%u)",
            rpc_before, rpc_after);

    char out_val[256];
    memset(out_val, 0, sizeof(out_val));
    CHECK_A(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "spatialDeviceType",
                                out_val, (int32_t)sizeof(out_val)) == 0, "A4c GetExtraParams");
    CHECK_A(strstr(out_val, "hvs_bypass=1;") != NULL &&
            strstr(out_val, "spatial_device_type=0;") != NULL &&
            strstr(out_val, "room_mode=3;") != NULL &&
            strstr(out_val, "spatial_dev0_bypass=200;") != NULL &&
            strstr(out_val, "soc_hifi_avail=0;") != NULL,
            "A4c GetExtraParams exact telemetry: %s", out_val);

    /* Non-zero spatialDeviceType=1 updates state without incrementing spatial_dev0_bypass,
     * and a follow-up integration_hvs_dsp_process without spatialDeviceType preserves =1. */
    CHECK_A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                                "spatialDeviceType=1;roomMode=2") == 0, "A4c spatialDeviceType=1");
    CHECK_A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                                "integration_hvs_dsp_process=1") == 0, "A4c hvs follow-up preserves sdt=1");
    memset(out_val, 0, sizeof(out_val));
    CHECK_A(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "integration_hvs_dsp_process",
                                out_val, (int32_t)sizeof(out_val)) == 0, "A4c GetExtraParams 2");
    CHECK_A(strstr(out_val, "spatial_device_type=1;") != NULL &&
            strstr(out_val, "room_mode=2;") != NULL &&
            strstr(out_val, "spatial_dev0_bypass=200;") != NULL,
            "A4c spatialDeviceType=1 preserved dev0 counter: %s", out_val);
    /* Colon syntax spatialDeviceType:0 also cleanly recognized */
    CHECK_A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                                "spatialDeviceType:0;roomMode:0") == 0, "A4c colon spatialDeviceType:0");
    memset(out_val, 0, sizeof(out_val));
    CHECK_A(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "spatialDeviceType",
                                out_val, (int32_t)sizeof(out_val)) == 0, "A4c GetExtraParams 3");
    CHECK_A(strstr(out_val, "spatial_device_type=0;") != NULL &&
            strstr(out_val, "spatial_dev0_bypass=201;") != NULL,
            "A4c colon form incremented dev0 counter: %s", out_val);
    CHECK_A(atomic_load(&srv.rpc_count) == rpc_before, "A4c still zero sidecar IPC");

    CHECK_A(mgr->UnloadAdapter(mgr, adp) == 0, "A4c UnloadAdapter");
    CHECK_A(AudioManagerDestroyIfInstance(mgr) == 0, "A4c DestroyMgr");

    atomic_store(&srv.stop, true);
    pthread_join(srv.thr, NULL);
    close(srv.lfd);
    (void)unlink(srv.sock_path);
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
}

/* ==================== A5: Fix 5 Versioned Config Migration ==================== */

static void test_a5_versioned_data_migration_idempotence_and_failclosed(const char *work) {
    char mdir[320], prof[360], fx[360], mk[360], buf[4096];
    snprintf(mdir, sizeof(mdir), "%s/a5_mig", work);
    mk_dir_p(mdir);
    snprintf(prof, sizeof(prof), "%s/audio_profile.conf", mdir);
    snprintf(fx, sizeof(fx), "%s/audio_effects.conf", mdir);
    snprintf(mk, sizeof(mk), "%s/audio_seed.version", mdir);

    /* A5a: Absent files -> no-op (creates nothing!) */
    CHECK_A(xr_audio_migrate_legacy_confs_once(prof, fx, mk) == 0, "A5a absent no-op");
    struct stat st;
    CHECK_A(lstat(prof, &st) != 0 && lstat(fx, &st) != 0 && lstat(mk, &st) != 0,
            "A5a absent creates no files");

    /* A5b: Legacy dirty upgrade (bit_perfect=0 -> 1, ramp=15 -> 30, preserves comments/keys) */
    write_file_str(prof,
                   "# legacy comment\n"
                   "sound_mode=spatial_dap\n"
                   "outdoor_boost_200=1\n"
                   "usb_dac_bit_perfect=0\n"
                   "headset_mute_ramp_ms=15\n");
    write_file_str(fx,
                   "dual_spk_vocal_200=1\n"
                   "spatial_audio_on=1\n"
                   "usb_dac_bitperfect=0\n");
    CHECK_A(xr_audio_migrate_legacy_confs_once(prof, fx, mk) == 0, "A5b migrate legacy");

    CHECK_A(read_file_str(prof, buf, sizeof(buf)), "A5b read prof");
    CHECK_A(strstr(buf, "# legacy comment\n") != NULL &&
            strstr(buf, "sound_mode=spatial_dap\n") != NULL &&
            strstr(buf, "outdoor_boost_200=1\n") != NULL &&
            strstr(buf, "usb_dac_bit_perfect=1\n") != NULL &&
            strstr(buf, "headset_mute_ramp_ms=30\n") != NULL &&
            strstr(buf, "audio_seed_version=2\n") != NULL,
            "A5b migrated profile content exact:\n%s", buf);

    CHECK_A(read_file_str(fx, buf, sizeof(buf)), "A5b read fx");
    CHECK_A(strstr(buf, "dual_spk_vocal_200=1\n") != NULL &&
            strstr(buf, "spatial_audio_on=1\n") != NULL &&
            strstr(buf, "usb_dac_bitperfect=1\n") != NULL &&
            strstr(buf, "audio_seed_version") == NULL,
            "A5b migrated effects content exact & no unknown keys:\n%s", buf);

    CHECK_A(read_file_str(mk, buf, sizeof(buf)), "A5b read marker");
    CHECK_A(strcmp(buf, "audio_seed_version=2\n") == 0, "A5b sibling marker exact: %s", buf);

    /* A5c: Second run is strictly ZERO-WRITE idempotent (same inode + mtime) */
    struct stat st_p1, st_f1;
    CHECK_A(stat(prof, &st_p1) == 0 && stat(fx, &st_f1) == 0, "A5c stat before");
    CHECK_A(xr_audio_migrate_legacy_confs_once(prof, fx, mk) == 0, "A5c second run");
    struct stat st_p2, st_f2;
    CHECK_A(stat(prof, &st_p2) == 0 && stat(fx, &st_f2) == 0, "A5c stat after");
    CHECK_A(st_p1.st_ino == st_p2.st_ino &&
            st_p1.st_mtim.tv_sec == st_p2.st_mtim.tv_sec &&
            st_p1.st_mtim.tv_nsec == st_p2.st_mtim.tv_nsec,
            "A5c profile zero-write idempotent");
    CHECK_A(st_f1.st_ino == st_f2.st_ino &&
            st_f1.st_mtim.tv_sec == st_f2.st_mtim.tv_sec &&
            st_f1.st_mtim.tv_nsec == st_f2.st_mtim.tv_nsec,
            "A5c effects zero-write idempotent");

    /* A5d: User manually toggles usb_dac_bitperfect=0 via simulated dijun_ctrl_agent rewrite
     * (which strips audio_seed_version from audio_profile.conf!) -> MUST NOT overwrite user! */
    write_file_str(prof,
                   "sound_mode=spatial_dap\n"
                   "usb_dac_bit_perfect=0\n"
                   "headset_mute_ramp_ms=20\n");
    write_file_str(fx,
                   "dual_spk_vocal_200=0\n"
                   "spatial_audio_on=1\n"
                   "usb_dac_bitperfect=0\n");
    CHECK_A(xr_audio_migrate_legacy_confs_once(prof, fx, mk) == 0, "A5d post-user-edit run");
    CHECK_A(read_file_str(prof, buf, sizeof(buf)) && strstr(buf, "usb_dac_bit_perfect=0\n") != NULL &&
            strstr(buf, "headset_mute_ramp_ms=20\n") != NULL,
            "A5d user manual edit in profile preserved despite stripped audio_seed_version");
    CHECK_A(read_file_str(fx, buf, sizeof(buf)) && strstr(buf, "usb_dac_bitperfect=0\n") != NULL,
            "A5d user manual edit in effects preserved");

    /* A5e: Preserve headset_mute_ramp_ms >= 30 (e.g. 45 -> stays 45) */
    (void)unlink(mk);
    write_file_str(prof, "usb_dac_bit_perfect=0\nheadset_mute_ramp_ms=45\n");
    CHECK_A(xr_audio_migrate_legacy_confs_once(prof, fx, mk) == 0, "A5e migrate ramp=45");
    CHECK_A(read_file_str(prof, buf, sizeof(buf)) &&
            strstr(buf, "headset_mute_ramp_ms=45\n") != NULL &&
            strstr(buf, "usb_dac_bit_perfect=1\n") != NULL,
            "A5e ramp=45 preserved without downgrade");

    /* A5f: Fail-Closed on symlink, directory, and oversized >=4096B with ZERO partial mutation */
    char fdir[320], fp[360], ff[360], fm[360], target[360];
    snprintf(fdir, sizeof(fdir), "%s/a5_failclosed", work);
    mk_dir_p(fdir);
    snprintf(fp, sizeof(fp), "%s/audio_profile.conf", fdir);
    snprintf(ff, sizeof(ff), "%s/audio_effects.conf", fdir);
    snprintf(fm, sizeof(fm), "%s/audio_seed.version", fdir);
    snprintf(target, sizeof(target), "%s/real_target.conf", fdir);
    write_file_str(target, "usb_dac_bit_perfect=0\n");
    write_file_str(ff, "usb_dac_bitperfect=0\n");
    CHECK_A(symlink(target, fp) == 0, "A5f create symlink");
    CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == -ELOOP, "A5f reject symlink (-ELOOP)");
    CHECK_A(read_file_str(ff, buf, sizeof(buf)) && strstr(buf, "usb_dac_bitperfect=0\n") != NULL,
            "A5f symlink failure did not partially mutate effects.conf");
    CHECK_A(lstat(fm, &st) != 0, "A5f symlink failure did not create marker");
    (void)unlink(fp);

    /* Directory at effects path -> -EISDIR, zero partial mutation of profile */
    write_file_str(fp, "usb_dac_bit_perfect=0\nheadset_mute_ramp_ms=15\n");
    (void)unlink(ff);
    CHECK_A(mkdir(ff, 0755) == 0, "A5f mkdir effects");
    CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == -EISDIR, "A5f reject dir (-EISDIR)");
    CHECK_A(read_file_str(fp, buf, sizeof(buf)) && strstr(buf, "usb_dac_bit_perfect=0\n") != NULL,
            "A5f dir failure did not partially mutate profile.conf");
    (void)rmdir(ff);

    /* Oversized >=4096B -> -EFBIG */
    char big[4200];
    memset(big, 'a', sizeof(big) - 1u);
    big[sizeof(big) - 1u] = '\0';
    write_file_str(ff, big);
    CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == -EFBIG, "A5f reject oversized (-EFBIG)");
    CHECK_A(read_file_str(fp, buf, sizeof(buf)) && strstr(buf, "usb_dac_bit_perfect=0\n") != NULL,
            "A5f oversized failure did not partially mutate profile.conf");

    /* A5g: End-to-end xr_audio_init() triggers migration & loads upgraded profile values! */
    char e2edir[320], e2e_prof[360], e2e_fx[360];
    snprintf(e2edir, sizeof(e2edir), "%s/a5_e2e", work);
    mk_dir_p(e2edir);
    snprintf(e2e_prof, sizeof(e2e_prof), "%s/audio_profile.conf", e2edir);
    snprintf(e2e_fx, sizeof(e2e_fx), "%s/audio_effects.conf", e2edir);
    write_file_str(e2e_prof, "sound_mode=spatial_dap\nusb_dac_bit_perfect=0\nheadset_mute_ramp_ms=15\n");
    write_file_str(e2e_fx, "usb_dac_bitperfect=0\n");
    setenv("DIJUN_AUDIO_PROFILE_CONF", e2e_prof, 1);
    unsetenv("DIJUN_AUDIO_EFFECTS_CONF");
    unsetenv("DIJUN_AUDIO_SEED_VERSION_PATH");

    struct xr_audio_ctx ctx;
    CHECK_A(xr_audio_init(&ctx, true) == 0, "A5g E2E xr_audio_init");
    CHECK_A(ctx.profile.usb_dac_bit_perfect == 1u,
            "A5g E2E loaded upgraded usb_dac_bit_perfect=1 (got=%u)", ctx.profile.usb_dac_bit_perfect);
    CHECK_A(ctx.profile.headset_mute_ramp_ms == 30u,
            "A5g E2E loaded upgraded headset_mute_ramp_ms=30 (got=%u)", ctx.profile.headset_mute_ramp_ms);
    CHECK_A(ctx.audio_seed_version == 2u,
            "A5g E2E loaded audio_seed_version=2 (got=%u)", ctx.audio_seed_version);
    CHECK_A(read_file_str(e2e_fx, buf, sizeof(buf)) && strstr(buf, "usb_dac_bitperfect=1\n") != NULL,
            "A5g E2E upgraded sibling audio_effects.conf");
    xr_audio_deinit(&ctx);
    unsetenv("DIJUN_AUDIO_PROFILE_CONF");
}

/* ==================== A6: 4-Thread TSan Concurrency Torture ==================== */

struct tsan_ctx {
    struct xr_audio_ctx *audio;
    uint32_t sid;
    struct dijun_audio_shm_ring *ring;
    atomic_bool stop;
    atomic_uint renders;
};

static void *tsan_render_worker(void *arg) {
    struct tsan_ctx *tc = (struct tsan_ctx *)arg;
    int16_t pcm[240 * 2];
    fill_asym_stereo_s16(pcm, 240u);
    for (int i = 0; i < 60 && !atomic_load(&tc->stop); i++) {
        (void)commit_raw_frames(tc->audio, tc->sid, tc->ring, pcm, 240u, 4u);
        atomic_fetch_add(&tc->renders, 1u);
    }
    return NULL;
}

static void *tsan_route_worker(void *arg) {
    struct tsan_ctx *tc = (struct tsan_ctx *)arg;
    for (int i = 0; i < 30 && !atomic_load(&tc->stop); i++) {
        uint32_t r = (i & 1) ? DIJUN_AUDIO_ROUTE_USB_HEADSET : DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
        (void)xr_audio_set_route(tc->audio, r);
        xr_audio_reload_profile_conf(tc->audio, true);
    }
    return NULL;
}

static void *tsan_vdi_worker(void *arg) {
    struct IAudioAdapterVdi *adp = (struct IAudioAdapterVdi *)arg;
    char out[192];
    for (int i = 0; i < 80; i++) {
        (void)adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                                  (i & 1) ? "spatialDeviceType=0;roomMode=2"
                                          : "integration_hvs_dsp_process=0");
        (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "spatialDeviceType",
                                  out, (int32_t)sizeof(out));
    }
    return NULL;
}

static void test_a6_tsan_concurrency_and_zero_leak(const char *work) {
    char dac_root[320];
    snprintf(dac_root, sizeof(dac_root), "%s/a6_dac", work);
    setup_usb_sysroot_mode(dac_root, true, 1);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);

    reset_io_harness();
    init_mock_usb_mixer_card();
    struct xr_audio_ctx ctx;
    CHECK_A(xr_audio_init(&ctx, true) == 0, "A6 init");
    activate_spatial_dap_fixture_if_configured(&ctx);
    install_mock_ops(&ctx, true);
    ctx.profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    ctx.profile.usb_dac_bit_perfect = 0u;
    xr_spatial_dap_set_mode(&ctx.spatial_dap, DIJUN_SOUND_MODE_SPATIAL_DAP);
    (void)xr_usb_dac_probe_caps(dac_root, &ctx.usb_dac_caps);
    CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A6 route USB");

    uint32_t sid = 0u;
    struct dijun_audio_shm_ring *ring = NULL;
    size_t rbytes = 0u;
    int shm_fd = -1, evt_fd = -1;
    CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                               &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A6 open");

    char sdir6[88];
    snprintf(sdir6, sizeof(sdir6), "%.72s/a6_sock", work);
    mk_dir_p(sdir6);
    struct mock_vdi_sc_srv srv6;
    memset(&srv6, 0, sizeof(srv6));
    snprintf(srv6.sock_path, sizeof(srv6.sock_path), "%s/audio.v1", sdir6);
    (void)unlink(srv6.sock_path);
    srv6.lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sun6;
    memset(&sun6, 0, sizeof(sun6));
    sun6.sun_family = AF_UNIX;
    snprintf(sun6.sun_path, sizeof(sun6.sun_path), "%s", srv6.sock_path);
    CHECK_A(srv6.lfd >= 0 && bind(srv6.lfd, (struct sockaddr *)&sun6, sizeof(sun6)) == 0 &&
            listen(srv6.lfd, 8) == 0, "A6 mock sock");
    atomic_store(&srv6.stop, false);
    CHECK_A(pthread_create(&srv6.thr, NULL, mock_vdi_sc_thread, &srv6) == 0, "A6 mock thr");
    setenv("DIJUN_AUDIO_SOCK_PATH", srv6.sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DISABLE_WARMUP", "1", 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi desc6;
    memset(&desc6, 0, sizeof(desc6));
    desc6.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A(mgr && mgr->LoadAdapter(mgr, &desc6, &adp) == 0 && adp != NULL, "A6 load VDI");

    struct tsan_ctx tc = { .audio = &ctx, .sid = sid, .ring = ring };
    atomic_store(&tc.stop, false);
    atomic_store(&tc.renders, 0u);

    pthread_t t1, t2, t3, t4;
    CHECK_A(pthread_create(&t1, NULL, tsan_render_worker, &tc) == 0, "A6 t1");
    CHECK_A(pthread_create(&t2, NULL, tsan_route_worker, &tc) == 0, "A6 t2");
    CHECK_A(pthread_create(&t3, NULL, tsan_vdi_worker, adp) == 0, "A6 t3");
    CHECK_A(pthread_create(&t4, NULL, tsan_vdi_worker, adp) == 0, "A6 t4");
    pthread_join(t1, NULL);
    atomic_store(&tc.stop, true);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    pthread_join(t4, NULL);

    CHECK_A(atomic_load(&tc.renders) == 60u, "A6 completed 60 concurrent renders");
    CHECK_A(ctx.spatial_dap.frames_processed_spatial_dap == 0u,
            "A6 zero SpatialDap speaker processing across concurrent USB<->WIRED_HEADSET flips");

    CHECK_A(mgr->UnloadAdapter(mgr, adp) == 0, "A6 unload VDI");
    CHECK_A(AudioManagerDestroyIfInstance(mgr) == 0, "A6 destroy VDI");
    atomic_store(&srv6.stop, true);
    pthread_join(srv6.thr, NULL);
    close(srv6.lfd);
    (void)unlink(srv6.sock_path);
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
    close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
    xr_audio_deinit(&ctx);
}

/* ==================== A7: R2 Red-Team Adversarial Edge-Case Regressions ==================== */

struct a7_route_preempt_arg {
    struct xr_audio_ctx *ctx;
    uint64_t rtt_ms;
    int rc;
};

static void *a7_route_preempt_thr(void *arg) {
    struct a7_route_preempt_arg *a = (struct a7_route_preempt_arg *)arg;
    struct timespec ts = { 0, 3000000l }; /* 3ms after commit enters -EAGAIN poll */
    nanosleep(&ts, NULL);
    uint64_t t0 = now_mono_ms();
    a->rc = xr_audio_set_route(a->ctx, DIJUN_AUDIO_ROUTE_SPEAKER);
    a->rtt_ms = now_mono_ms() - t0;
    return NULL;
}

static void setup_usb_sysroot_custom_stream0(const char *root, const char *stream0) {
    char p[512];
    snprintf(p, sizeof(p), "%s/proc/asound/card1", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/proc/asound/cards", root);
    write_file_str(p,
                   " 0 [xringaudio     ]: xring-audio - xring-audio\n"
                   " 1 [KT_USB_AUDIO   ]: USB-Audio - KTMicro KT_USB_AUDIO\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card1/usbid", root);
    write_file_str(p, "31b2:0011\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card1/stream0", root);
    write_file_str(p, stream0);
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    write_file_str(p, "pcm");
}

static void test_a7_r2_redteam_regression_fixes(const char *work) {
    /* A7a: S24_LE VDI left-aligned S32_LE ring alignment (zero MSB chop) + S24_3LE->S32_LE fallback */
    {
        /* Subcase 1: DAC with S24_LE + S16_LE prefers S16_LE on PATH B over S24_LE */
        char dr1[320];
        snprintf(dr1, sizeof(dr1), "%s/a7_s24le_s16", work);
        setup_usb_sysroot_custom_stream0(
            dr1,
            "Playback:\n  Interface 1\n    Altset 1\n    Format: S24_LE\n    Channels: 2\n    Rates: 48000\n"
            "  Interface 1\n    Altset 2\n    Format: S16_LE\n    Channels: 2\n    Rates: 48000\n");
        struct xr_usb_dac_caps c1;
        struct xr_usb_dac_hw_plan p1;
        CHECK_A(xr_usb_dac_probe_caps(dr1, &c1) == 0, "A7a probe S24_LE+S16");
        CHECK_A(xr_usb_dac_plan_hw_params(&c1, 48000u, 2u, 24u, false, false, &p1) == 0 &&
                p1.alsa_fmt == DIJUN_ALSA_FMT_S16_LE,
                "A7a PATH B prefers S16_LE over S24_LE when S24_3LE/S32_LE absent (fmt=%u)", p1.alsa_fmt);

        /* Subcase 2: Rare S24_LE-only DAC -> ring is left-aligned S32_LE, backend shifts >>8 UB-free! */
        char dr2[320];
        snprintf(dr2, sizeof(dr2), "%s/a7_s24le_only", work);
        setup_usb_sysroot_custom_stream0(
            dr2,
            "Playback:\n  Interface 1\n    Altset 1\n    Format: S24_LE\n    Channels: 2\n    Rates: 48000\n");
        setenv("DIJUN_USB_DAC_SYSROOT", dr2, 1);
        reset_io_harness();
        struct xr_audio_ctx ctx;
        CHECK_A(xr_audio_init(&ctx, true) == 0, "A7a2 init");
        install_mock_ops(&ctx, false);
        ctx.profile.usb_dac_bit_perfect = 0u;
        CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A7a2 route USB");
        uint32_t sid = 0u;
        struct dijun_audio_shm_ring *ring = NULL;
        size_t rbytes = 0u;
        int shm_fd = -1, evt_fd = -1;
        CHECK_A(open_render_helper(&ctx, 48000u, 2u, 24u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                                   &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A7a2 open S24_LE-only");
        CHECK_A(g_last_usb_pcm_fmt == TINYALSA_PCM_FORMAT_S24_LE && ring->bytes_per_frame == 8u,
                "A7a2 opened S24_LE with 8B ring (fmt=%u bpf=%u)", g_last_usb_pcm_fmt, ring->bytes_per_frame);
        CHECK_A(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_SET_VOLUME, sid, 500000u) == 0, "A7a2 set 50%% vol");
        /* VDI writes left-aligned S32_LE into any 4B/sample ring: +0.5 FS = 0x40000000, -0.5 FS = 0xC0000000 */
        int32_t vdi_s32[2] = { (int32_t)0x40000000, (int32_t)0xC0000000 };
        CHECK_A(commit_raw_frames(&ctx, sid, ring, vdi_s32, 1u, 8u) == 0, "A7a2 commit S32->S24_LE");
        pthread_mutex_lock(&g_io_mu);
        int32_t w_l = 0, w_r = 0;
        if (g_usb_wire_len >= 8u) {
            memcpy(&w_l, g_usb_wire + 0u, 4u);
            memcpy(&w_r, g_usb_wire + 4u, 4u);
        }
        pthread_mutex_unlock(&g_io_mu);
        CHECK_A(w_l == 0x00200000 && w_r == (int32_t)0xFFE00000,
                "A7a2 S24_LE wire exact +0x00200000/-0x00200000 (got L=0x%08x R=0x%08x)",
                (unsigned)w_l, (unsigned)w_r);
        close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
        xr_audio_deinit(&ctx);

        /* Subcase 3: Hardware rejects S24_3LE -> falls back to S32_LE keeping all 24 bits & 1x mixer_open */
        char dr3[320];
        snprintf(dr3, sizeof(dr3), "%s/a7_fb_s32", work);
        setup_usb_sysroot_mode(dr3, true, 0);
        setenv("DIJUN_USB_DAC_SYSROOT", dr3, 1);
        reset_io_harness();
        init_mock_usb_mixer_card();
        g_reject_s24_3le = true;
        CHECK_A(xr_audio_init(&ctx, true) == 0, "A7a3 init");
        install_mock_ops(&ctx, true);
        ctx.profile.usb_dac_bit_perfect = 0u;
        CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A7a3 route USB");
        CHECK_A(open_render_helper(&ctx, 48000u, 2u, 24u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                                   &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A7a3 open S24_3LE->S32_LE fb");
        CHECK_A(g_last_usb_pcm_fmt == TINYALSA_PCM_FORMAT_S32_LE, "A7a3 fell back to S32_LE");
        CHECK_A(g_mx_card.open_count == 1, "A7a3 mixer sanitized ONCE across format fallback (opens=%d)",
                g_mx_card.open_count);
        uint8_t in24_1[6] = { 0x5Au, 0x34u, 0x12u, 0xA5u, 0xCBu, 0xEDu };
        CHECK_A(commit_raw_frames(&ctx, sid, ring, in24_1, 1u, 6u) == 0, "A7a3 commit 24b->S32_LE");
        pthread_mutex_lock(&g_io_mu);
        /* R8-r5 Fix 3 emits 1 period (960 frames @ 48kHz, 8B/frame) of digital silence before unmuting USB mixer. */
        const size_t exp_pre_bytes = 960u * 8u;
        bool pre_all_zero = (g_usb_wire_len == exp_pre_bytes + 8u);
        if (pre_all_zero) {
            for (size_t zi = 0u; zi < exp_pre_bytes; zi++) {
                if (g_usb_wire[zi] != 0u) {
                    pre_all_zero = false;
                    break;
                }
            }
        }
        uint32_t u_l = 0u, u_r = 0u;
        if (g_usb_wire_len == exp_pre_bytes + 8u) {
            memcpy(&u_l, g_usb_wire + exp_pre_bytes + 0u, 4u);
            memcpy(&u_r, g_usb_wire + exp_pre_bytes + 4u, 4u);
        }
        pthread_mutex_unlock(&g_io_mu);
        CHECK_A(pre_all_zero,
                "A7a3 emitted 1-period (960fr) silence before unmuting USB mixer (len=%zu exp=%zu)",
                g_usb_wire_len, exp_pre_bytes + 8u);
        CHECK_A(u_l == 0x12345A00u && u_r == 0xEDCBA500u,
                "A7a3 S24_3LE->S32_LE fallback preserved low byte 0x5A/0xA5 (L=0x%08x R=0x%08x)", u_l, u_r);
        close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
        xr_audio_deinit(&ctx);
    }

    /* A7b: Real snd-usb-audio mixer safety (chmap/loudness/bass/automute untouched; Mic1/Loopback muted;
     * zero-span rmin==rmax safe; -EPERM not miscounted; case-insensitive ENUM; BYTE skips get_value) */
    {
        char dr[320];
        snprintf(dr, sizeof(dr), "%s/a7_mx", work);
        setup_usb_sysroot_mode(dr, true, 1);
        setenv("DIJUN_USB_DAC_SYSROOT", dr, 1);
        reset_io_harness();
        memset(&g_mx_card, 0, sizeof(g_mx_card));
        g_mx_card.card = 1u;
        unsigned int n = 0u;
        struct mock_mixer_ctl *c = g_mx_card.ctls;
        /* Protected non-volume/non-switch snd-usb-audio controls (MUST stay untouched) */
        c[n++] = (struct mock_mixer_ctl){ "PCM Playback Channel Map", XR_MIXER_CTL_TYPE_INT, 2u, 0, 36, {3,4,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "Headphone Playback Loudness", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {0,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "PCM Playback Bass", XR_MIXER_CTL_TYPE_INT, 1u, 0, 100, {50,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "Headphone Playback Treble", XR_MIXER_CTL_TYPE_INT, 1u, 0, 100, {42,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "DAC Auto Mute Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {0,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "PCM Playback Volume", XR_MIXER_CTL_TYPE_INT, 1u, 0, 0, {0,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} }; /* zero-span */
        c[n++] = (struct mock_mixer_ctl){ "Vendor TLV Blob", XR_MIXER_CTL_TYPE_BYTE, 4u, 0, 0, {0,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        /* Numbered mic playback, loopback, case-insensitive ENUM, and read-only noise ctl */
        c[n++] = (struct mock_mixer_ctl){ "Mic1 Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "Headset Mic1 Playback Volume", XR_MIXER_CTL_TYPE_INT, 1u, 0, 64, {50,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "DMIC Playback Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "Analog Loopback Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        c[n++] = (struct mock_mixer_ctl){ "Sidetone Mode", XR_MIXER_CTL_TYPE_ENUM, 1u, 0, 2, {1,0,0,0}, "Active", "OFF (0dB)", -1, false, false, 2u, {"Active", "OFF (0dB)", NULL, NULL} };
        c[n++] = (struct mock_mixer_ctl){ "Sidetone RO Switch", XR_MIXER_CTL_TYPE_BOOL, 1u, 0, 1, {1,0,0,0}, "", NULL, -1, true, false, 0u, {NULL} };
        /* "Dynamic" contains substring "mic" -> MUST NOT be misclassified as Mic Playback! */
        c[n++] = (struct mock_mixer_ctl){ "PCM Dynamic Playback Volume", XR_MIXER_CTL_TYPE_INT, 1u, 0, 100, {100,0,0,0}, "", NULL, -1, false, false, 0u, {NULL} };
        g_mx_card.num_ctls = n;

        struct xr_audio_ctx ctx;
        CHECK_A(xr_audio_init(&ctx, true) == 0, "A7b init");
        install_mock_ops(&ctx, true);
        CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A7b route USB");
        uint32_t sid = 0u;
        struct dijun_audio_shm_ring *ring = NULL;
        size_t rbytes = 0u;
        int shm_fd = -1, evt_fd = -1;
        CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                                   &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A7b open");
        CHECK_A(c[0].values[0] == 3 && c[0].values[1] == 4, "A7b Channel Map strictly untouched");
        CHECK_A(c[1].values[0] == 0, "A7b Headphone Playback Loudness strictly untouched");
        CHECK_A(c[2].values[0] == 50 && c[3].values[0] == 42, "A7b Bass & Treble strictly untouched");
        CHECK_A(c[4].values[0] == 0, "A7b DAC Auto Mute Switch strictly untouched");
        CHECK_A(c[5].pct_set == -1, "A7b zero-span rmin==rmax did NOT call set_percent");
        CHECK_A(!c[6].get_val_called, "A7b BYTE control skipped mixer_ctl_get_value");
        CHECK_A(c[7].values[0] == 0 && c[8].values[0] == 0 && c[9].values[0] == 0 && c[10].values[0] == 0,
                "A7b Mic1/DMIC Playback & Loopback ALL muted/zeroed");
        CHECK_A(strcmp(c[11].enum_val, "OFF (0dB)") == 0, "A7b ENUM matched 'OFF (0dB)' via enum list");
        CHECK_A(ctx.stat_usb_mixer_muted_ctls == 5ull,
                "A7b failed -EPERM control not miscounted (muted=%llu exp 5)",
                (unsigned long long)ctx.stat_usb_mixer_muted_ctls);
        CHECK_A(c[13].values[0] == 85 && ctx.stat_usb_mixer_norm_ctls == 1ull,
                "A7b 'PCM Dynamic Playback Volume' normalized to 85 (not falsely muted as mic)");
        close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
        xr_audio_deinit(&ctx);
    }

    /* A7c: Direct ALSA xf.result==0 no-drop, xf.result<0 err, -EINTR retry, partial+EAGAIN no-dup,
     * and concurrent SET_ROUTE immediate preemption (<20ms instead of 40ms stall) */
    {
        char dr[320];
        snprintf(dr, sizeof(dr), "%s/a7_alsa", work);
        setup_usb_sysroot_mode(dr, true, 1);
        setenv("DIJUN_USB_DAC_SYSROOT", dr, 1);
        reset_io_harness();
        struct xr_audio_ctx ctx;
        CHECK_A(xr_audio_init(&ctx, true) == 0, "A7c init");
        install_mock_ops(&ctx, false);
        ctx.profile.usb_dac_bit_perfect = 1u;
        CHECK_A(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "A7c route USB");
        uint32_t sid = 0u;
        struct dijun_audio_shm_ring *ring = NULL;
        size_t rbytes = 0u;
        int shm_fd = -1, evt_fd = -1;
        CHECK_A(open_render_helper(&ctx, 48000u, 2u, 16u, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                                   &sid, &ring, &rbytes, &shm_fd, &evt_fd) == 0, "A7c open");
        int pp[2] = { -1, -1 };
        CHECK_A(pipe2(pp, O_CLOEXEC | O_NONBLOCK) == 0, "A7c pipe");
        pthread_mutex_lock(&ctx.stream_lock);
        struct xr_audio_stream *s = NULL;
        for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx.streams[i].in_use && ctx.streams[i].stream_id == sid) { s = &ctx.streams[i]; break; }
        }
        if (s) {
            if (s->tinyalsa_pcm) { ctx.fn_pcm_close(s->tinyalsa_pcm); s->tinyalsa_pcm = NULL; }
            s->usb_dac_fd = pp[1];
            pp[1] = -1;
        }
        pthread_mutex_unlock(&ctx.stream_lock);

        int16_t pcm480[480 * 2];
        fill_asym_stereo_s16(pcm480, 480u);

        /* xf.result == 0 x2 -> poll retry -> 0 dropped frames */
        g_usb_wire_len = 0u;
        g_zero_res_remaining = 2;
        g_poll_forced_revents = POLLOUT;
        CHECK_A(commit_raw_frames(&ctx, sid, ring, pcm480, 480u, 4u) == 0 &&
                g_usb_wire_len == sizeof(pcm480) && memcmp(g_usb_wire, pcm480, sizeof(pcm480)) == 0,
                "A7c xf.result==0 retried cleanly with zero dropped frames (len=%zu)", g_usb_wire_len);

        /* -EINTR x2 -> retry cleanly */
        g_usb_wire_len = 0u;
        g_eintr_remaining = 2;
        CHECK_A(commit_raw_frames(&ctx, sid, ring, pcm480, 480u, 4u) == 0 &&
                g_usb_wire_len == sizeof(pcm480),
                "A7c -EINTR x2 retried cleanly (len=%zu)", g_usb_wire_len);

        /* xf.result < 0 (-ENOTTY) -> never returns 0 */
        g_neg_res_once = -ENOTTY;
        CHECK_A(commit_raw_frames(&ctx, sid, ring, pcm480, 480u, 4u) == -ENOTTY,
                "A7c negative xf.result propagates error instead of silent 0");
        /* Drain unconsumed 480 frames before partial test */
        {
            struct dijun_audio_xfer_resp drsp;
            memset(&drsp, 0, sizeof(drsp));
            CHECK_A(xr_audio_commit_render(&ctx, sid, 480u, &drsp) == 0, "A7c drain after neg_res");
        }

        /* Partial 256 + permanent -EAGAIN -> ring->read_frames advances exactly 256 (zero duplicate replay!) */
        g_usb_wire_len = 0u;
        g_partial_split_frames = 256u;
        g_partial_always_eagain_after_first = true;
        g_poll_always_timeout = true;
        uint64_t rd0 = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
        int rc_part = commit_raw_frames(&ctx, sid, ring, pcm480, 480u, 4u);
        uint64_t rd1 = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
        CHECK_A(rc_part == -EAGAIN && (rd1 - rd0) == 256ull,
                "A7c partial256+EAGAIN committed exact 256fr (rc=%d adv=%llu)",
                rc_part, (unsigned long long)(rd1 - rd0));
        /* Now clear EAGAIN and commit remaining 224 frames -> wire has EXACT 480 frames with zero duplication! */
        g_always_eagain = false;
        g_partial_split_frames = 0u;
        g_poll_always_timeout = false;
        struct dijun_audio_xfer_resp rem_resp;
        memset(&rem_resp, 0, sizeof(rem_resp));
        CHECK_A(xr_audio_commit_render(&ctx, sid, 480u, &rem_resp) == 0 && rem_resp.processed_frames == 224u,
                "A7c follow-up commit sent exact remaining 224 frames (got=%u)", rem_resp.processed_frames);
        CHECK_A(g_usb_wire_len == sizeof(pcm480) && memcmp(g_usb_wire, pcm480, sizeof(pcm480)) == 0,
                "A7c stitched 256+224 PCM 100%% bit-exact with ZERO duplicate replay (len=%zu)", g_usb_wire_len);

        /* Concurrent SET_ROUTE preempts stalled -EAGAIN poll well below 40ms (<= 20ms) */
        g_always_eagain = true;
        g_poll_always_timeout = true;
        struct a7_route_preempt_arg rpa = { .ctx = &ctx, .rtt_ms = 0ull, .rc = -1 };
        pthread_t rthr;
        CHECK_A(pthread_create(&rthr, NULL, a7_route_preempt_thr, &rpa) == 0, "A7c spawn preempt thr");
        (void)commit_raw_frames(&ctx, sid, ring, pcm480, 480u, 4u);
        pthread_join(rthr, NULL);
        CHECK_A(rpa.rc == 0 && rpa.rtt_ms <= 20ull,
                "A7c concurrent SET_ROUTE preempted stalled -EAGAIN fast (rc=%d rtt=%llums <=20ms)",
                rpa.rc, (unsigned long long)rpa.rtt_ms);

        if (pp[0] >= 0) close(pp[0]);
        if (pp[1] >= 0) close(pp[1]);
        close_render_helper(&ctx, sid, ring, rbytes, shm_fd, evt_fd);
        xr_audio_deinit(&ctx);
    }

    /* A7d: Migration edge cases: fresh-seed-v2 + dirty effects.conf, umask(0077)->0644,
     * duplicate ramp last-value-wins + usb_dac_bitperfect in profile, 4050B success, NUL fail-closed */
    {
        char d7[320], fp[360], ff[360], fm[360], buf[4608];
        snprintf(d7, sizeof(d7), "%s/a7_mig", work);
        mk_dir_p(d7);
        snprintf(fp, sizeof(fp), "%s/audio_profile.conf", d7);
        snprintf(ff, sizeof(ff), "%s/audio_effects.conf", d7);
        snprintf(fm, sizeof(fm), "%s/audio_seed.version", d7);

        /* 1. Fresh seeded profile (v2) + legacy dirty effects.conf (=0) + no marker -> MUST upgrade effects! */
        write_file_str(fp, "usb_dac_bit_perfect=1\nheadset_mute_ramp_ms=30\naudio_seed_version=2\n");
        write_file_str(ff, "spatial_audio_on=1\nusb_dac_bitperfect=0\n");
        struct stat stp0;
        CHECK_A(stat(fp, &stp0) == 0, "A7d1 stat prof");
        CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == 0, "A7d1 migrate");
        struct stat stp1;
        CHECK_A(stat(fp, &stp1) == 0 && stp0.st_ino == stp1.st_ino,
                "A7d1 fresh v2 profile not needlessly rewritten");
        CHECK_A(read_file_str(ff, buf, sizeof(buf)) && strstr(buf, "usb_dac_bitperfect=1\n") != NULL,
                "A7d1 legacy effects.conf upgraded to =1 even when profile already v2");
        /* Second run is strictly zero-write on effects too */
        struct stat stf0;
        CHECK_A(stat(ff, &stf0) == 0 && xr_audio_migrate_legacy_confs_once(fp, ff, fm) == 0, "A7d1 2nd run");
        struct stat stf1;
        CHECK_A(stat(ff, &stf1) == 0 && stf0.st_ino == stf1.st_ino, "A7d1 2nd run zero-write");

        /* 2. Restrictive umask(0077) STILL produces 0644 readable configs (zero fchmod) */
        (void)unlink(fm);
        write_file_str(fp, "usb_dac_bit_perfect=0\nheadset_mute_ramp_ms=15\n");
        write_file_str(ff, "usb_dac_bitperfect=0\n");
        mode_t prev_um = umask(0077);
        int rc_um = xr_audio_migrate_legacy_confs_once(fp, ff, fm);
        (void)umask(prev_um);
        struct stat st_p, st_f, st_m;
        CHECK_A(rc_um == 0 && stat(fp, &st_p) == 0 && stat(ff, &st_f) == 0 && stat(fm, &st_m) == 0,
                "A7d2 umask(0077) migrate ok");
        CHECK_A((st_p.st_mode & 0777) == 0644 && (st_f.st_mode & 0777) == 0644 &&
                (st_m.st_mode & 0777) == 0644,
                "A7d2 all files 0644 under umask(0077) (got 0%o 0%o 0%o)",
                st_p.st_mode & 0777, st_f.st_mode & 0777, st_m.st_mode & 0777);

        /* 3. Duplicate headset_mute_ramp_ms=15 then =45 preserves 45; usb_dac_bitperfect=0 normalized */
        (void)unlink(fm);
        (void)unlink(ff);
        write_file_str(fp, "usb_dac_bitperfect=0\nheadset_mute_ramp_ms=15\nheadset_mute_ramp_ms=45\n");
        CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == 0, "A7d3 dup ramp migrate");
        CHECK_A(read_file_str(fp, buf, sizeof(buf)) &&
                strstr(buf, "headset_mute_ramp_ms=45\n") != NULL &&
                strstr(buf, "headset_mute_ramp_ms=30") == NULL &&
                strstr(buf, "usb_dac_bitperfect=0") == NULL &&
                strstr(buf, "usb_dac_bit_perfect=1\n") != NULL,
                "A7d3 dup ramp preserved 45 & normalized usb_dac_bitperfect:\n%s", buf);

        /* 4. Valid 4050-byte legacy config migrates cleanly (no spurious -ENOSPC) */
        (void)unlink(fm);
        char big4050[4060];
        memset(big4050, '#', 4049u);
        big4050[4049u] = '\n';
        big4050[4050u] = '\0';
        write_file_str(fp, big4050);
        CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == 0, "A7d4 4050B legacy migrates cleanly");
        CHECK_A(read_file_str(fp, buf, sizeof(buf)) && strstr(buf, "audio_seed_version=2\n") != NULL,
                "A7d4 4050B file received audio_seed_version=2");

        /* 5. Embedded NUL byte rejected fail-closed with -EINVAL */
        (void)unlink(fm);
        int nfd = open(fp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHECK_A(nfd >= 0, "A7d5 open nul file");
        if (nfd >= 0) {
            const char nul_data[16] = "sound_mode=1\0xx";
            ssize_t nw = write(nfd, nul_data, sizeof(nul_data));
            (void)nw;
            close(nfd);
        }
        CHECK_A(xr_audio_migrate_legacy_confs_once(fp, ff, fm) == -EINVAL,
                "A7d5 embedded NUL byte rejected fail-closed (-EINVAL)");
    }

    /* A7e: VDI parse_int_after_token_ci decimal parsing (roomMode=08 -> 8, not octal 0) */
    {
        char sdir7[88];
        snprintf(sdir7, sizeof(sdir7), "%.72s/a7_sock", work);
        mk_dir_p(sdir7);
        struct mock_vdi_sc_srv srv7;
        memset(&srv7, 0, sizeof(srv7));
        snprintf(srv7.sock_path, sizeof(srv7.sock_path), "%s/audio.v1", sdir7);
        (void)unlink(srv7.sock_path);
        srv7.lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        struct sockaddr_un sun7;
        memset(&sun7, 0, sizeof(sun7));
        sun7.sun_family = AF_UNIX;
        snprintf(sun7.sun_path, sizeof(sun7.sun_path), "%s", srv7.sock_path);
        CHECK_A(srv7.lfd >= 0 && bind(srv7.lfd, (struct sockaddr *)&sun7, sizeof(sun7)) == 0 &&
                listen(srv7.lfd, 8) == 0, "A7e sock");
        atomic_store(&srv7.stop, false);
        CHECK_A(pthread_create(&srv7.thr, NULL, mock_vdi_sc_thread, &srv7) == 0, "A7e thr");
        setenv("DIJUN_AUDIO_SOCK_PATH", srv7.sock_path, 1);
        setenv("DIJUN_AUDIO_VDI_DISABLE_WARMUP", "1", 1);
        struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
        struct AudioAdapterDescriptorVdi d7;
        memset(&d7, 0, sizeof(d7));
        d7.adapterName = (char *)"primary";
        struct IAudioAdapterVdi *adp = NULL;
        CHECK_A(mgr && mgr->LoadAdapter(mgr, &d7, &adp) == 0 && adp != NULL, "A7e LoadAdapter");
        CHECK_A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
                                    "spatialDeviceType=0;roomMode=08") == 0, "A7e roomMode=08");
        char out7[256];
        memset(out7, 0, sizeof(out7));
        CHECK_A(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "spatialDeviceType",
                                    out7, (int32_t)sizeof(out7)) == 0 &&
                strstr(out7, "room_mode=8;") != NULL,
                "A7e roomMode=08 parsed as decimal 8 (got: %s)", out7);
        CHECK_A(mgr->UnloadAdapter(mgr, adp) == 0 && AudioManagerDestroyIfInstance(mgr) == 0, "A7e teardown");
        atomic_store(&srv7.stop, true);
        pthread_join(srv7.thr, NULL);
        close(srv7.lfd);
        (void)unlink(srv7.sock_path);
        unsetenv("DIJUN_AUDIO_SOCK_PATH");
    }
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1] && argv[1][0]) {
        setenv("DIJUN_SPATIAL_DAP_LIB_PATH", argv[1], 1);
    }
    if (argc > 2 && argv[2] && argv[2][0]) {
        setenv("DIJUN_SPATIAL_DAP_XML_PATH", argv[2], 1);
    }

    const char *tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!tmp || !tmp[0]) tmp = ".";
    char work[256];
    snprintf(work, sizeof(work), "%s/r4a2_ut_%d", tmp, (int)getpid());
    mk_dir_p(work);

    char rt_state[320], diag_br[320], diag_vdi[320], empty_prof[320];
    snprintf(rt_state, sizeof(rt_state), "%s/audio_runtime.state", work);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge_diag.log", work);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi_diag.log", work);
    snprintf(empty_prof, sizeof(empty_prof), "%s/nonexistent_profile.conf", work);

    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_state, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", empty_prof, 1);

    const char *spatial_dap_lib = getenv("DIJUN_SPATIAL_DAP_LIB_PATH");
    const char *swdap_lib = getenv("DIJUN_SWDAP_LIB_PATH");
    if (spatial_dap_lib && spatial_dap_lib[0] && strcmp(spatial_dap_lib, "NONE") != 0) {
        /* Clear stale DIJUN_SWDAP_LIB_PATH=NONE so DIJUN_SPATIAL_DAP_LIB_PATH takes effect */
        if (!swdap_lib || !swdap_lib[0] || strcmp(swdap_lib, "NONE") == 0) {
            unsetenv("DIJUN_SWDAP_LIB_PATH");
        }
    } else if (!swdap_lib || !swdap_lib[0]) {
        setenv("DIJUN_SWDAP_LIB_PATH", "NONE", 1);
    }

    int fd0 = count_open_fds();

    test_a1_unconditional_headset_spatial_dap_bypass(work);
    test_a2_usb_mixer_sanitization_and_failsoft(work);
    test_a3_usb_eagain_poll_and_hup_abort(work);
    test_a4_path_b_hires_pcount6_and_vdi_hvs_bypass(work);
    test_a5_versioned_data_migration_idempotence_and_failclosed(work);
    test_a6_tsan_concurrency_and_zero_leak(work);
    test_a7_r2_redteam_regression_fixes(work);

    rm_tree_shallow(work);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK_A(fd_delta == 0, "A6 zero fd leak (fd0=%d fd1=%d delta=%d)", fd0, fd1, fd_delta);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY_R4_A2_TYPEC_35MM_AUDIO_CLEAN passed=%d failed=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
