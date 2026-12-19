/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p7_h_call_audio_isolation.c - R3.5.7-H Flagship Call Audio Route Switch
 * & Background Music Isolation Regression Suite (1b).
 *
 * Verifies under 3 modes (GCC -O2 -D_FORTIFY_SOURCE=3 -Werror, Clang ASan+UBSan+LSan, Clang TSan):
 *   H1. 150ms slow telephony AIDL RPC decoupling: active 44.1kHz stereo music stream with
 *       SpatialDap continuously commits frames while rapid-fire IN_CALL + EARPIECE <-> SPEAKER
 *       toggles run; asserts render max RTT < 20ms, ctrl RPC < 20ms, rapid burst coalescing,
 *       direct initial EARPIECE patch (route_id preserved), exact final route convergence,
 *       and preservation of R3.5.7-C pop-guard invariants (preroll=0, fade>=30ms, SpatialDap reset).
 *   H2. E2E VDI route state machine regression:
 *       - SelectScene(IN_CALL, EARPIECE) -> UpdateAudioRoute(SPEAKER) -> SelectScene(IN_CALL, SPEAKER)
 *         stays SPEAKER (never snapped back to EARPIECE) with zero duplicate patch RPC;
 *       - SelectScene(IN_CALL) -> RenderSetExtraParams("attr-route=1;") -> SelectScene(IN_CALL, SPEAKER);
 *       - SetPhoneCallScene(1) -> ReleaseAudioRoute(0) -> SelectScene(IN_CALL, SPEAKER);
 *       - Pre-plugged USB headset keeps priority on initial call entry, yet explicit mid-call
 *         UpdateAudioRoute(SPEAKER) + SelectScene(IN_CALL, SPEAKER) switches cleanly to SPEAKER;
 *       - Call exit restores media XML routes so background music plays seamlessly.
 *   H3. Three-way live SOCK_SEQPACKET concurrency isolation:
 *       60ms slow blocking PULL_CAPTURE + active 44.1kHz COMMIT_RENDER + 150ms slow AIDL SET_ROUTE;
 *       asserts render & route RPC stay < 25ms, capture delivers valid frames, and mid-capture
 *       disconnect/close is UAF-free and leak-free.
 *   H4. Card0 in-call transient -EIO single pcm_prepare recovery (zero Ring-3 teardown),
 *       USB DAC -EIO unplug fallback zero-regression, AIDL failure -> ALSA dev=6 fallback,
 *       and quick-hangup TOCTOU guard (stale AIDL failure after NORMAL never opens dev=6).
 *   H5. Same-route sink_cfg dedup skip, async SET_VOICE_VOL / SET_MIC_MUTE, and 4-thread TSan
 *       concurrency torture + clean shutdown with zero live PCM handles and fd_delta == 0.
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

#define CHECK_H(cond, fmt, ...)                                                        \
    do {                                                                               \
        if (cond) {                                                                    \
            atomic_fetch_add(&g_pass, 1);                                              \
        } else {                                                                       \
            atomic_fetch_add(&g_fail, 1);                                              \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        }                                                                              \
    } while (0)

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

static void setup_usb_sysroot(const char *root, bool present) {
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
        write_file_str(p,
                       "Playback:\n"
                       "  Interface 1\n"
                       "    Format: S16_LE\n"
                       "    Channels: 2\n"
                       "    Rates: 44100, 48000\n");
    } else {
        (void)unlink(p);
    }
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    if (present) write_file_str(p, "pcm");
    else (void)unlink(p);
}

/* ---------------- Mock Slow AIDL Ops ---------------- */

struct slow_bndk_harness {
    pthread_mutex_t mu;
    uint32_t delay_ms;
    bool     fail_ensure;
    bool     fail_patch;
    uint32_t fail_patch_only_route; /* if non-zero, fail ONLY when route_id matches */
    bool     fail_mode;
    uint32_t ensure_calls;
    uint32_t patch_calls;
    uint32_t reset_calls;
    uint32_t mode_calls;
    uint32_t vol_calls;
    uint32_t mute_calls;
    uint32_t first_patch_route;
    uint32_t last_patch_route;
    int32_t  last_mode;
    float    last_vol;
    bool     last_mute;
    uint32_t patch_history[64];
    uint32_t patch_history_len;
};

static void slow_bndk_init(struct slow_bndk_harness *h, uint32_t delay_ms) {
    memset(h, 0, sizeof(*h));
    pthread_mutex_init(&h->mu, NULL);
    h->delay_ms = delay_ms;
    h->last_mode = -1;
    h->last_vol = -1.0f;
}

static void slow_bndk_destroy(struct slow_bndk_harness *h) {
    pthread_mutex_destroy(&h->mu);
}

static void slow_sleep_ms(uint32_t ms) {
    if (ms == 0u) return;
    struct timespec ts = { .tv_sec = (time_t)(ms / 1000u), .tv_nsec = (long)((ms % 1000u) * 1000000u) };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static bool mock_bndk_ensure(struct xr_audio_ctx *ctx, void *ud) {
    (void)ctx;
    struct slow_bndk_harness *h = (struct slow_bndk_harness *)ud;
    pthread_mutex_lock(&h->mu);
    h->ensure_calls++;
    bool fail = h->fail_ensure;
    uint32_t d = h->delay_ms / 5u;
    pthread_mutex_unlock(&h->mu);
    if (d > 0u) slow_sleep_ms(d);
    return !fail;
}

static int mock_bndk_set_patch(struct xr_audio_ctx *ctx, uint32_t route_id, void *ud) {
    (void)ctx;
    struct slow_bndk_harness *h = (struct slow_bndk_harness *)ud;
    pthread_mutex_lock(&h->mu);
    uint32_t d = h->delay_ms;
    bool fail = h->fail_patch ||
                (h->fail_patch_only_route != 0u && h->fail_patch_only_route == route_id);
    pthread_mutex_unlock(&h->mu);
    slow_sleep_ms(d);
    pthread_mutex_lock(&h->mu);
    h->patch_calls++;
    if (h->first_patch_route == 0u) h->first_patch_route = route_id;
    h->last_patch_route = route_id;
    if (h->patch_history_len < 64u) {
        h->patch_history[h->patch_history_len++] = route_id;
    }
    pthread_mutex_unlock(&h->mu);
    return fail ? -EIO : 0;
}

static int mock_bndk_reset_patch(struct xr_audio_ctx *ctx, void *ud) {
    (void)ctx;
    struct slow_bndk_harness *h = (struct slow_bndk_harness *)ud;
    pthread_mutex_lock(&h->mu);
    uint32_t d = h->delay_ms / 4u;
    pthread_mutex_unlock(&h->mu);
    if (d > 0u) slow_sleep_ms(d);
    pthread_mutex_lock(&h->mu);
    h->reset_calls++;
    pthread_mutex_unlock(&h->mu);
    return 0;
}

static int mock_bndk_switch_mode(struct xr_audio_ctx *ctx, int32_t mode, void *ud) {
    (void)ctx;
    struct slow_bndk_harness *h = (struct slow_bndk_harness *)ud;
    pthread_mutex_lock(&h->mu);
    uint32_t d = h->delay_ms / 3u;
    bool fail = h->fail_mode;
    pthread_mutex_unlock(&h->mu);
    if (d > 0u) slow_sleep_ms(d);
    pthread_mutex_lock(&h->mu);
    h->mode_calls++;
    h->last_mode = mode;
    pthread_mutex_unlock(&h->mu);
    return fail ? -EIO : 0;
}

static int mock_bndk_set_vol(struct xr_audio_ctx *ctx, float vol, void *ud) {
    (void)ctx;
    struct slow_bndk_harness *h = (struct slow_bndk_harness *)ud;
    pthread_mutex_lock(&h->mu);
    uint32_t d = h->delay_ms / 5u;
    pthread_mutex_unlock(&h->mu);
    if (d > 0u) slow_sleep_ms(d);
    pthread_mutex_lock(&h->mu);
    h->vol_calls++;
    h->last_vol = vol;
    pthread_mutex_unlock(&h->mu);
    return 0;
}

static int mock_bndk_set_mute(struct xr_audio_ctx *ctx, bool muted, void *ud) {
    (void)ctx;
    struct slow_bndk_harness *h = (struct slow_bndk_harness *)ud;
    pthread_mutex_lock(&h->mu);
    uint32_t d = h->delay_ms / 5u;
    pthread_mutex_unlock(&h->mu);
    if (d > 0u) slow_sleep_ms(d);
    pthread_mutex_lock(&h->mu);
    h->mute_calls++;
    h->last_mute = muted;
    pthread_mutex_unlock(&h->mu);
    return 0;
}

static struct xr_bndk_ops make_bndk_ops(struct slow_bndk_harness *h) {
    struct xr_bndk_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.user_ctx = h;
    ops.ensure_ready = mock_bndk_ensure;
    ops.set_telephony_patch = mock_bndk_set_patch;
    ops.reset_telephony_patch = mock_bndk_reset_patch;
    ops.switch_audio_mode = mock_bndk_switch_mode;
    ops.set_voice_volume = mock_bndk_set_vol;
    ops.set_mic_mute = mock_bndk_set_mute;
    return ops;
}

/* ---------------- Mock TinyALSA + AudioRoute Harness ---------------- */

struct mock_pcm {
    unsigned int card;
    unsigned int device;
    unsigned int flags;
    unsigned int rate;
    unsigned int channels;
    atomic_int   closed;
    atomic_int   state;
};

static atomic_int g_live_pcm = 0;
static atomic_int g_card0_write_calls = 0;
static atomic_int g_card0_prepare_calls = 0;
static atomic_int g_inject_card0_eio_once = 0;
static atomic_int g_inject_usb_eio_once = 0;
static atomic_int g_cap_wait_ms = 0;
static atomic_int g_cap_read_calls = 0;
static atomic_int g_cap_fail_countdown = 0;
static atomic_int g_ar_media_apply_calls = 0;

static void reset_hw_mocks(void) {
    atomic_store(&g_card0_write_calls, 0);
    atomic_store(&g_card0_prepare_calls, 0);
    atomic_store(&g_inject_card0_eio_once, 0);
    atomic_store(&g_inject_usb_eio_once, 0);
    atomic_store(&g_cap_wait_ms, 0);
    atomic_store(&g_cap_read_calls, 0);
    atomic_store(&g_cap_fail_countdown, 0);
    atomic_store(&g_ar_media_apply_calls, 0);
}

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg_raw) {
    const struct tinyalsa_pcm_config *cfg = (const struct tinyalsa_pcm_config *)cfg_raw;
    struct mock_pcm *p = (struct mock_pcm *)calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->card = card;
    p->device = device;
    p->flags = flags;
    p->rate = cfg ? cfg->rate : 48000u;
    p->channels = cfg ? cfg->channels : 2u;
    atomic_store(&p->closed, 0);
    atomic_store(&p->state, 2); /* PREPARED */
    atomic_fetch_add(&g_live_pcm, 1);
    return p;
}

static int mock_pcm_is_ready(const void *pcm) {
    const struct mock_pcm *p = (const struct mock_pcm *)pcm;
    return (p && atomic_load(&p->closed) == 0) ? 1 : 0;
}

static int mock_pcm_close(void *pcm) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (!p) return 0;
    if (atomic_exchange(&p->closed, 1) == 0) {
        atomic_fetch_sub(&g_live_pcm, 1);
    }
    free(p);
    return 0;
}

static int mock_pcm_prepare(void *pcm) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (!p) return -EINVAL;
    atomic_store(&p->state, 2);
    if (p->card == 0u && p->flags == TINYALSA_PCM_OUT) {
        atomic_fetch_add(&g_card0_prepare_calls, 1);
    }
    return 0;
}

static int mock_pcm_state(void *pcm) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    return p ? atomic_load(&p->state) : -1;
}

static int mock_pcm_start(void *pcm) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (!p) return -EINVAL;
    atomic_store(&p->state, 3);
    return 0;
}

static int mock_pcm_wait(void *pcm, int timeout_ms) {
    (void)pcm;
    (void)timeout_ms;
    int d = atomic_load(&g_cap_wait_ms);
    if (d > 0) slow_sleep_ms((uint32_t)d);
    return 1;
}

static int mock_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    (void)data;
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (!p || atomic_load(&p->closed)) {
        errno = EBADFD;
        return -EBADFD;
    }
    if (p->card >= 1u) {
        if (atomic_exchange(&g_inject_usb_eio_once, 0) != 0) {
            errno = EIO;
            return -EIO;
        }
        return (int)frames;
    }
    atomic_fetch_add(&g_card0_write_calls, 1);
    if (atomic_exchange(&g_inject_card0_eio_once, 0) != 0) {
        errno = EIO;
        return -EIO;
    }
    return (int)frames;
}

static int mock_pcm_readi(void *pcm, void *data, unsigned int frames) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (!p || atomic_load(&p->closed)) {
        errno = EBADFD;
        return -EBADFD;
    }
    atomic_fetch_add(&g_cap_read_calls, 1);
    int rem = atomic_load(&g_cap_fail_countdown);
    while (rem > 0) {
        if (atomic_compare_exchange_weak(&g_cap_fail_countdown, &rem, rem - 1)) {
            errno = EIO;
            return -EIO;
        }
    }
    int16_t *dst = (int16_t *)data;
    unsigned int ch = (p->channels >= 1u && p->channels <= 2u) ? p->channels : 2u;
    for (unsigned int i = 0; i < frames * ch; i++) {
        dst[i] = (int16_t)((i & 1u) ? 1234 : -1234);
    }
    return (int)frames;
}

static const char *mock_pcm_get_error(const void *pcm) {
    (void)pcm;
    return "mock_pcm_err";
}

static int mock_ar_apply(void *ar, const char *name) {
    (void)ar;
    if (name && (strcmp(name, "speaker") == 0 || strcmp(name, "playback media1") == 0)) {
        atomic_fetch_add(&g_ar_media_apply_calls, 1);
    }
    return 0;
}

static int mock_ar_reset(void *ar, const char *name) {
    (void)ar;
    (void)name;
    return 0;
}

static void attach_hw_mocks(struct xr_audio_ctx *ctx) {
    pthread_mutex_lock(&ctx->stream_lock);
    ctx->mock_mode = false;
    ctx->dsp_hw_verified = true;
    ctx->smartpa_protected = true;
    ctx->ar_handle = (void *)(uintptr_t)0x1;
    ctx->fn_ar_apply_and_update = mock_ar_apply;
    ctx->fn_ar_reset_and_update = mock_ar_reset;
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_writei = mock_pcm_writei;
    ctx->fn_pcm_readi = mock_pcm_readi;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
    ctx->fn_pcm_state = mock_pcm_state;
    ctx->fn_pcm_start = mock_pcm_start;
    ctx->fn_pcm_wait = mock_pcm_wait;
    pthread_mutex_unlock(&ctx->stream_lock);
}

/* ---------------- Bridge Client Helpers ---------------- */

struct srv_loop_arg {
    struct dijun_bridge_server *srv;
    atomic_int stop;
};

static void *srv_poll_thread(void *arg) {
    struct srv_loop_arg *sa = (struct srv_loop_arg *)arg;
    while (!atomic_load(&sa->stop)) {
        (void)dijun_bridge_poll_once(sa->srv, 5);
    }
    return NULL;
}

static int connect_audio_sock(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int client_rpc(int fd, uint32_t *seq, uint16_t op,
                      const void *req, size_t req_len,
                      void *resp, size_t resp_cap,
                      int *out_fds, size_t max_fds, size_t *out_fd_cnt) {
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = DIJUN_SUBSYS_AUDIO;
    hdr.msg_type = DIJUN_MSG_REQ;
    hdr.opcode = op;
    hdr.req_id = ++(*seq);
    hdr.payload_len = (uint32_t)req_len;
    int rc = dijun_sc_send_frame(fd, &hdr, req, NULL, 0);
    if (rc != 0) return rc;

    struct dijun_sc_hdr rhdr;
    size_t got_fds = 0;
    rc = dijun_sc_recv_frame(fd, &rhdr, resp, resp_cap, out_fds, max_fds, &got_fds);
    if (rc != 0) return rc;
    if (out_fd_cnt) *out_fd_cnt = got_fds;
    return rhdr.status;
}

static void push_ring_s16(struct dijun_audio_shm_ring *ring, uint32_t frames, int16_t amp) {
    uint32_t cap = __atomic_load_n(&ring->capacity_frames, __ATOMIC_RELAXED);
    uint32_t bpf = __atomic_load_n(&ring->bytes_per_frame, __ATOMIC_RELAXED);
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    for (uint32_t i = 0; i < frames; i++) {
        uint32_t idx = (uint32_t)((wr + i) & (cap - 1u));
        int16_t s[2] = { amp, (int16_t)-amp };
        memcpy(base + (size_t)idx * bpf, s, bpf <= 4u ? bpf : 4u);
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

/* ---------------- H1: 150ms Slow AIDL + 44.1kHz Music Isolation ---------------- */

struct h1_render_arg {
    const char *sock_path;
    atomic_int  stop;
    atomic_int  ready;
    uint32_t    frames_ok;
    uint32_t    errors;
    uint64_t    max_rtt_ms;
    uint32_t    stream_id;
};

static void *h1_music_render_thread(void *arg) {
    struct h1_render_arg *a = (struct h1_render_arg *)arg;
    int fd = connect_audio_sock(a->sock_path);
    if (fd < 0) {
        a->errors++;
        atomic_store(&a->ready, 1);
        return NULL;
    }
    uint32_t seq = 0;
    struct dijun_audio_open_req oreq;
    memset(&oreq, 0, sizeof(oreq));
    oreq.sample_rate = 44100u;
    oreq.channels = 2u;
    oreq.bit_width = 16u;
    oreq.ring_frames = 4096u;
    oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;

    struct dijun_audio_open_resp oresp;
    memset(&oresp, 0, sizeof(oresp));
    int fds[2] = { -1, -1 };
    size_t fcnt = 0;
    int rc = client_rpc(fd, &seq, DIJUN_AUDIO_OP_OPEN_RENDER,
                        &oreq, sizeof(oreq), &oresp, sizeof(oresp), fds, 2, &fcnt);
    if (rc != 0 || fcnt != 2) {
        a->errors++;
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        close(fd);
        atomic_store(&a->ready, 1);
        return NULL;
    }
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)
        mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (ring == MAP_FAILED) {
        a->errors++;
        close(fds[0]);
        close(fds[1]);
        close(fd);
        atomic_store(&a->ready, 1);
        return NULL;
    }
    a->stream_id = oresp.stream_id;
    struct dijun_audio_stream_cmd scmd = { .stream_id = oresp.stream_id, .arg_u32 = 0u };
    if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_START_RENDER, &scmd, sizeof(scmd),
                   NULL, 0, NULL, 0, NULL) != 0) {
        a->errors++;
    }
    atomic_store(&a->ready, 1);

    while (!atomic_load(&a->stop)) {
        push_ring_s16(ring, 441u, 14000);
        struct dijun_audio_stream_cmd ccmd = { .stream_id = oresp.stream_id, .arg_u32 = 441u };
        struct dijun_audio_xfer_resp xresp;
        memset(&xresp, 0, sizeof(xresp));
        uint64_t t0 = now_mono_ms();
        int crc = client_rpc(fd, &seq, DIJUN_AUDIO_OP_COMMIT_RENDER,
                             &ccmd, sizeof(ccmd), &xresp, sizeof(xresp), NULL, 0, NULL);
        uint64_t dt = now_mono_ms() - t0;
        if (dt > a->max_rtt_ms) a->max_rtt_ms = dt;
        if (crc == 0 && xresp.processed_frames == 441u) {
            a->frames_ok++;
        } else {
            a->errors++;
        }
        slow_sleep_ms(8u);
    }

    (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_STOP_RENDER, &scmd, sizeof(scmd), NULL, 0, NULL, 0, NULL);
    (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_CLOSE_RENDER, &scmd, sizeof(scmd), NULL, 0, NULL, 0, NULL);
    munmap(ring, oresp.ring_bytes);
    close(fds[0]);
    close(fds[1]);
    close(fd);
    return NULL;
}

static void test_h1_slow_aidl_and_44k_music_isolation(const char *work_dir) {
    char sock_dir[256], sock_path[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/h1", work_dir);
    mk_dir_p(sock_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);

    reset_hw_mocks();
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 150u);
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.stage_mask = 0x1Fu;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;
    CHECK_H(dijun_bridge_init(&srv, &cfg) == 0, "H1 bridge init");
    attach_hw_mocks(&srv.audio);
    xr_audio_set_bndk_ops(&srv.audio, &bops);

    /* Enable SpatialDap to verify R3.5.7-C pop-guard invariants remain intact during H1 */
    struct dijun_audio_profile_cfg pcfg;
    xr_audio_get_profile(&srv.audio, &pcfg);
    pcfg.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
    CHECK_H(xr_audio_set_profile(&srv.audio, &pcfg) == 0, "H1 enable SpatialDap");

    struct srv_loop_arg sa = { .srv = &srv };
    atomic_init(&sa.stop, 0);
    pthread_t sth;
    CHECK_H(pthread_create(&sth, NULL, srv_poll_thread, &sa) == 0, "H1 spawn epoll thread");

    struct h1_render_arg ra;
    memset(&ra, 0, sizeof(ra));
    ra.sock_path = sock_path;
    atomic_init(&ra.stop, 0);
    atomic_init(&ra.ready, 0);
    pthread_t rth;
    CHECK_H(pthread_create(&rth, NULL, h1_music_render_thread, &ra) == 0, "H1 spawn 44.1kHz music thread");
    while (!atomic_load(&ra.ready)) slow_sleep_ms(2u);
    slow_sleep_ms(30u);

    int cfd = connect_audio_sock(sock_path);
    CHECK_H(cfd >= 0, "H1 ctrl connect");
    uint32_t cseq = 0;
    uint64_t max_ctrl_ms = 0;

    uint64_t preroll_before_h1 = 0ull;
    uint64_t spatial_dap_resets_before_h1 = 0ull;
    pthread_mutex_lock(&srv.audio.stream_lock);
    preroll_before_h1 = srv.audio.stat_pop_guard_preroll_frames;
    spatial_dap_resets_before_h1 = srv.audio.stat_pop_guard_spatial_dap_resets;
    pthread_mutex_unlock(&srv.audio.stream_lock);

    /* Phase 1: Enter IN_CALL directly targeting EARPIECE (rreq.route_id MUST be honored!)
     * while 44.1kHz music thread renders continuously through the 150ms+ AIDL setup window. */
    struct dijun_audio_route_req cm_in = {
        .route_id = DIJUN_AUDIO_ROUTE_EARPIECE,
        .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
    };
    uint64_t t0 = now_mono_ms();
    CHECK_H(client_rpc(cfd, &cseq, DIJUN_AUDIO_OP_SET_CALL_MODE, &cm_in, sizeof(cm_in),
                       NULL, 0, NULL, 0, NULL) == 0, "H1 SET_CALL_MODE(IN_CALL, EARPIECE)");
    uint64_t dt = now_mono_ms() - t0;
    if (dt > max_ctrl_ms) max_ctrl_ms = dt;
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 5000u) == 0, "H1 initial IN_CALL setup idle");

    pthread_mutex_lock(&srv.audio.stream_lock);
    uint64_t spatial_dap_resets_after_p1 = srv.audio.stat_pop_guard_spatial_dap_resets;
    pthread_mutex_unlock(&srv.audio.stream_lock);
    CHECK_H(spatial_dap_resets_after_p1 > spatial_dap_resets_before_h1,
            "H1 Phase1 direct SET_CALL_MODE(IN_CALL, EARPIECE) reset SpatialDap IIR (%llu -> %llu)",
            (unsigned long long)spatial_dap_resets_before_h1, (unsigned long long)spatial_dap_resets_after_p1);

    /* Phase 2: Rapid-fire EARPIECE <-> SPEAKER burst (12 toggles, final target SPEAKER) */
    for (int i = 0; i < 12; i++) {
        uint32_t rt = (i % 2 == 0) ? DIJUN_AUDIO_ROUTE_SPEAKER : DIJUN_AUDIO_ROUTE_EARPIECE;
        if (i == 11) rt = DIJUN_AUDIO_ROUTE_SPEAKER;
        struct dijun_audio_route_req rr = { .route_id = rt, .call_mode = DIJUN_AUDIO_MODE_IN_CALL };
        uint64_t ts = now_mono_ms();
        CHECK_H(client_rpc(cfd, &cseq, DIJUN_AUDIO_OP_SET_ROUTE, &rr, sizeof(rr),
                           NULL, 0, NULL, 0, NULL) == 0, "H1 rapid SET_ROUTE #%d", i);
        uint64_t d = now_mono_ms() - ts;
        if (d > max_ctrl_ms) max_ctrl_ms = d;
        if (i == 3 || i == 7) slow_sleep_ms(25u);
    }

    /* Wait for async bndk_worker to drain and converge while 44.1kHz music keeps rendering */
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 5000u) == 0, "H1 bndk_worker converged within 5s");

    /* Verify R3.5.7-C 1b guard via cumulative counter (zero race false-positive!) */
    pthread_mutex_lock(&srv.audio.stream_lock);
    uint64_t preroll_after_h1 = srv.audio.stat_pop_guard_preroll_frames;
    uint32_t bg_fade = 0u;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (srv.audio.streams[i].in_use && srv.audio.streams[i].stream_id == ra.stream_id) {
            bg_fade = srv.audio.streams[i].pop_guard_fade_ms;
        }
    }
    pthread_mutex_unlock(&srv.audio.stream_lock);
    CHECK_H(preroll_after_h1 == preroll_before_h1 && bg_fade >= 30u,
            "H1 preserved R3.5.7-C 1b guard (preroll_delta=%llu fade=%u)",
            (unsigned long long)(preroll_after_h1 - preroll_before_h1), bg_fade);

    /* Exit call cleanly */
    struct dijun_audio_route_req cm_out = { .route_id = 0u, .call_mode = DIJUN_AUDIO_MODE_NORMAL };
    t0 = now_mono_ms();
    CHECK_H(client_rpc(cfd, &cseq, DIJUN_AUDIO_OP_SET_CALL_MODE, &cm_out, sizeof(cm_out),
                       NULL, 0, NULL, 0, NULL) == 0, "H1 SET_CALL_MODE(NORMAL)");
    dt = now_mono_ms() - t0;
    if (dt > max_ctrl_ms) max_ctrl_ms = dt;
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 5000u) == 0, "H1 exit call bndk idle");

    atomic_store(&ra.stop, 1);
    pthread_join(rth, NULL);
    close(cfd);

    pthread_mutex_lock(&bh.mu);
    uint32_t first_rt = bh.first_patch_route;
    uint32_t last_rt = bh.last_patch_route;
    uint32_t p_calls = bh.patch_calls;
    uint32_t r_calls = bh.reset_calls;
    int32_t  last_m = bh.last_mode;
    pthread_mutex_unlock(&bh.mu);

    uint64_t coalesced = __atomic_load_n(&srv.audio.stat_bndk_coalesced, __ATOMIC_RELAXED);
    uint64_t max_bndk_ms = __atomic_load_n(&srv.audio.stat_bndk_max_rpc_ms, __ATOMIC_RELAXED);

    CHECK_H(ra.errors == 0u && ra.frames_ok >= 20u,
            "H1 44.1kHz music zero errors during 150ms AIDL (ok=%u err=%u)", ra.frames_ok, ra.errors);
    CHECK_H(ra.max_rtt_ms < 20ull,
            "H1 44.1kHz COMMIT_RENDER unblocked by 150ms AIDL (max_rtt=%llums)",
            (unsigned long long)ra.max_rtt_ms);
    CHECK_H(max_ctrl_ms < 20ull,
            "H1 control RPC SET_CALL_MODE/SET_ROUTE < 20ms (max=%llums)",
            (unsigned long long)max_ctrl_ms);
    CHECK_H(first_rt == DIJUN_AUDIO_ROUTE_EARPIECE,
            "H1 initial IN_CALL patch honored route_id=EARPIECE directly (got=%u)", first_rt);
    CHECK_H(last_rt == DIJUN_AUDIO_ROUTE_SPEAKER,
            "H1 final converged AIDL patch == SPEAKER (got=%u)", last_rt);
    CHECK_H(coalesced > 0ull && p_calls < 13u,
            "H1 rapid burst coalesced stale toggles (coalesced=%llu patch_calls=%u)",
            (unsigned long long)coalesced, p_calls);
    CHECK_H(r_calls >= 1u && last_m == DIJUN_AUDIO_MODE_NORMAL && max_bndk_ms >= 120ull,
            "H1 slow AIDL really ran off-thread & exited cleanly (resets=%u mode=%d max_rpc=%llums)",
            r_calls, last_m, (unsigned long long)max_bndk_ms);

    atomic_store(&sa.stop, 1);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H1 zero leaked mock PCM handles (%d)", atomic_load(&g_live_pcm));
    printf("  [H1] render_max_ms=%llu ctrl_max_ms=%llu bndk_max_ms=%llu coalesced=%llu patch_calls=%u\n",
           (unsigned long long)ra.max_rtt_ms, (unsigned long long)max_ctrl_ms,
           (unsigned long long)max_bndk_ms, (unsigned long long)coalesced, p_calls);
}

/* ---------------- H2: E2E VDI Route State Machine Regression ---------------- */

static void test_h2_vdi_route_state_machine(const char *work_dir) {
    char sock_dir[256], sock_path[320], pnp_path[320], vdi_log[320], br_log[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/h2", work_dir);
    mk_dir_p(sock_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(pnp_path, sizeof(pnp_path), "%s/audio_pnp.state", sock_dir);
    snprintf(vdi_log, sizeof(vdi_log), "%s/vdi.log", sock_dir);
    snprintf(br_log, sizeof(br_log), "%s/br.log", sock_dir);

    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 1ull);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", vdi_log, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", br_log, 1);

    reset_hw_mocks();
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 40u);
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.stage_mask = 0x1Fu;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;
    CHECK_H(dijun_bridge_init(&srv, &cfg) == 0, "H2 bridge init");
    attach_hw_mocks(&srv.audio);
    xr_audio_set_bndk_ops(&srv.audio, &bops);

    struct srv_loop_arg sa = { .srv = &srv };
    atomic_init(&sa.stop, 0);
    pthread_t sth;
    CHECK_H(pthread_create(&sth, NULL, srv_poll_thread, &sa) == 0, "H2 spawn epoll");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK_H(mgr != NULL, "H2 AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_H(mgr && mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "H2 LoadAdapter");

    /* Wait for one-shot call warmup to settle */
    slow_sleep_ms(60u);
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2 warmup idle");

    struct AudioDeviceDescriptorVdi spk_dev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "Speaker" };
    struct AudioSampleAttributesVdi attr = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 48000u, .channelCount = 2u, .frameSize = 4u,
    };
    struct IAudioRenderVdi *ren = NULL;
    CHECK_H(adp->CreateRender(adp, &spk_dev, &attr, &ren) == 0 && ren != NULL, "H2 CreateRender");
    CHECK_H(ren->Start(ren) == 0, "H2 Start render");

    /* H2a: Reproduce the exact real-device bug:
     * SelectScene(IN_CALL, EARPIECE) [without SetPhoneCallScene] -> UpdateAudioRoute(SPEAKER)
     * -> SelectScene(IN_CALL, SPEAKER). MUST stay SPEAKER and NOT snap back to EARPIECE! */
    struct AudioSceneDescriptorVdi sc_ear = {
        .scene = { .id = AUDIO_VDI_IN_CALL },
        .desc = { .portId = 0, .pins = PIN_VDI_OUT_EARPIECE, .desc = "" },
    };
    struct AudioSceneDescriptorVdi sc_spk = {
        .scene = { .id = AUDIO_VDI_IN_CALL },
        .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" },
    };
    struct AudioSceneDescriptorVdi sc_media = {
        .scene = { .id = AUDIO_VDI_IN_MEDIA },
        .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" },
    };
    struct AudioRouteNodeVdi spk_node = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_SPEAKER, .desc = "" },
    };
    struct AudioRouteNodeVdi ear_node = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_EARPIECE, .desc = "" },
    };
    struct AudioRouteVdi rt_spk = { .sources = NULL, .sourcesLen = 0, .sinks = &spk_node, .sinksLen = 1 };
    struct AudioRouteVdi rt_ear = { .sources = NULL, .sourcesLen = 0, .sinks = &ear_node, .sinksLen = 1 };
    int32_t rh = 0;

    CHECK_H(ren->SelectScene(ren, &sc_ear) == 0, "H2a SelectScene(IN_CALL, EARPIECE)");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2a wait EARPIECE");
    CHECK_H(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
            "H2a sidecar route == EARPIECE");

    CHECK_H(adp->UpdateAudioRoute(adp, &rt_spk, &rh) == 0, "H2a UpdateAudioRoute(SPEAKER)");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2a wait UpdateAudioRoute SPEAKER");
    pthread_mutex_lock(&bh.mu);
    uint32_t patches_after_upd = bh.patch_calls;
    pthread_mutex_unlock(&bh.mu);

    CHECK_H(ren->SelectScene(ren, &sc_spk) == 0, "H2a SelectScene(IN_CALL, SPEAKER)");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2a wait SelectScene SPEAKER");
    pthread_mutex_lock(&bh.mu);
    uint32_t patches_after_sel = bh.patch_calls;
    uint32_t final_h2a_rt = bh.last_patch_route;
    pthread_mutex_unlock(&bh.mu);

    CHECK_H(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER &&
            final_h2a_rt == DIJUN_AUDIO_ROUTE_SPEAKER,
            "H2a SPEAKER NOT snapped back to EARPIECE (active=%u aidl=%u)",
            __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE), final_h2a_rt);
    CHECK_H(patches_after_sel == patches_after_upd,
            "H2a SelectScene(IN_CALL, SPEAKER) deduped zero duplicate AIDL patch (%u == %u)",
            patches_after_sel, patches_after_upd);

    /* Switch back to EARPIECE, then H2b via RenderSetExtraParams("attr-route=1;") */
    CHECK_H(adp->UpdateAudioRoute(adp, &rt_ear, &rh) == 0, "H2b back to EARPIECE");
    CHECK_H(ren->SelectScene(ren, &sc_ear) == 0, "H2b SelectScene EARPIECE");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2b wait EARPIECE");
    CHECK_H(ren->SetExtraParams(ren, "attr-route=1;") == 0, "H2b RenderSetExtraParams SPEAKER");
    CHECK_H(ren->SelectScene(ren, &sc_spk) == 0, "H2b SelectScene SPEAKER after SetExtraParams");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2b wait SPEAKER");
    pthread_mutex_lock(&bh.mu);
    uint32_t h2b_rt = bh.last_patch_route;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(h2b_rt == DIJUN_AUDIO_ROUTE_SPEAKER, "H2b stays SPEAKER (got=%u)", h2b_rt);

    /* H2c: ReleaseAudioRoute clears explicit route -> mid-call SelectScene(IN_CALL, SPEAKER) without USB */
    CHECK_H(adp->UpdateAudioRoute(adp, &rt_ear, &rh) == 0, "H2c switch EARPIECE");
    CHECK_H(ren->SelectScene(ren, &sc_ear) == 0, "H2c SelectScene EARPIECE");
    CHECK_H(adp->ReleaseAudioRoute(adp, rh) == 0, "H2c ReleaseAudioRoute");
    CHECK_H(ren->SelectScene(ren, &sc_spk) == 0, "H2c mid-call SelectScene SPEAKER after Release");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2c wait SPEAKER");
    pthread_mutex_lock(&bh.mu);
    uint32_t h2c_rt = bh.last_patch_route;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(h2c_rt == DIJUN_AUDIO_ROUTE_SPEAKER, "H2c stays SPEAKER after ReleaseAudioRoute (got=%u)", h2c_rt);

    /* H2e: Exit call via SelectScene(IN_MEDIA) -> restores media XML route */
    int media_ar_before = atomic_load(&g_ar_media_apply_calls);
    CHECK_H(ren->SelectScene(ren, &sc_media) == 0, "H2e SelectScene(IN_MEDIA) exit call");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2e wait exit call idle");
    CHECK_H(!__atomic_load_n(&srv.audio.aidl_incall_active, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&srv.audio.fk_incall_active, __ATOMIC_ACQUIRE),
            "H2e call flags cleared cleanly");
    pthread_mutex_lock(&srv.audio.stream_lock);
    int media_streams = 0;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (srv.audio.streams[i].in_use && !srv.audio.streams[i].is_capture) media_streams++;
    }
    char cur_dev[64];
    snprintf(cur_dev, sizeof(cur_dev), "%s", srv.audio.active_dev_out);
    uint32_t cur_rt = __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(&srv.audio.stream_lock);
    CHECK_H(atomic_load(&g_ar_media_apply_calls) > media_ar_before,
            "H2e post-call media XML route restored for active playback stream (ar=%d->%d streams=%d rt=%u dev=%s)",
            media_ar_before, atomic_load(&g_ar_media_apply_calls), media_streams, cur_rt, cur_dev);

    /* H2d: Pre-plugged USB headset keeps priority on initial call entry, yet explicit mid-call
     * UpdateAudioRoute(SPEAKER) + SelectScene(IN_CALL, SPEAKER) still overrides to SPEAKER! */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 2ull);
    CHECK_H(ren->SelectScene(ren, &sc_spk) == 0, "H2d initial call entry with USB plugged");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2d wait USB call entry");
    pthread_mutex_lock(&bh.mu);
    uint32_t h2d_entry_rt = bh.last_patch_route;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(h2d_entry_rt == DIJUN_AUDIO_ROUTE_USB_HEADSET,
            "H2d pre-plugged USB headset preserved on initial call entry (got=%u)", h2d_entry_rt);

    CHECK_H(adp->UpdateAudioRoute(adp, &rt_spk, &rh) == 0, "H2d explicit speakerphone toggle over USB");
    CHECK_H(ren->SelectScene(ren, &sc_spk) == 0, "H2d follow-up SelectScene SPEAKER over USB");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2d wait SPEAKER over USB");
    pthread_mutex_lock(&bh.mu);
    uint32_t h2d_spk_rt = bh.last_patch_route;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(h2d_spk_rt == DIJUN_AUDIO_ROUTE_SPEAKER,
            "H2d explicit speakerphone overrides USB headset mid-call (got=%u)", h2d_spk_rt);

    CHECK_H(adp->SetPhoneCallScene(adp, 0) == 0, "H2 final SetPhoneCallScene(0)");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H2 final idle");
    CHECK_H(ren->Stop(ren) == 0, "H2 Stop");
    CHECK_H(adp->DestroyRender(adp, ren) == 0, "H2 DestroyRender");
    CHECK_H(mgr->UnloadAdapter(mgr, adp) == 0, "H2 UnloadAdapter");
    CHECK_H(AudioManagerDestroyIfInstance(mgr) == 0, "H2 DestroyManager");

    atomic_store(&sa.stop, 1);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H2 zero leaked mock PCM handles (%d)", atomic_load(&g_live_pcm));
}

/* ---------------- H3: 3-Way Concurrent Slow Capture + 44.1kHz Render + Slow AIDL ---------------- */

struct h3_cap_arg {
    const char *sock_path;
    uint32_t    pulls_ok;
    uint32_t    errors;
    bool        non_zero_audio;
};

static void *h3_slow_capture_thread(void *arg) {
    struct h3_cap_arg *a = (struct h3_cap_arg *)arg;
    int fd = connect_audio_sock(a->sock_path);
    if (fd < 0) {
        a->errors++;
        return NULL;
    }
    uint32_t seq = 0;
    struct dijun_audio_open_req oreq;
    memset(&oreq, 0, sizeof(oreq));
    oreq.sample_rate = 16000u;
    oreq.channels = 1u;
    oreq.bit_width = 16u;
    oreq.ring_frames = 2048u;
    oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;

    struct dijun_audio_open_resp oresp;
    memset(&oresp, 0, sizeof(oresp));
    int fds[2] = { -1, -1 };
    size_t fcnt = 0;
    if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_OPEN_CAPTURE,
                   &oreq, sizeof(oreq), &oresp, sizeof(oresp), fds, 2, &fcnt) != 0 || fcnt != 2) {
        a->errors++;
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        close(fd);
        return NULL;
    }
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)
        mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (ring == MAP_FAILED) {
        a->errors++;
        close(fds[0]);
        close(fds[1]);
        close(fd);
        return NULL;
    }
    struct dijun_audio_stream_cmd scmd = { .stream_id = oresp.stream_id, .arg_u32 = 0u };
    if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_START_CAPTURE, &scmd, sizeof(scmd),
                   NULL, 0, NULL, 0, NULL) != 0) {
        a->errors++;
    }
    for (int i = 0; i < 8; i++) {
        struct dijun_audio_stream_cmd pcmd = { .stream_id = oresp.stream_id, .arg_u32 = 320u };
        struct dijun_audio_xfer_resp xresp;
        memset(&xresp, 0, sizeof(xresp));
        if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_PULL_CAPTURE,
                       &pcmd, sizeof(pcmd), &xresp, sizeof(xresp), NULL, 0, NULL) == 0 &&
            xresp.processed_frames == 320u) {
            a->pulls_ok++;
            uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
            const int16_t *pcm = (const int16_t *)((const uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
            for (uint32_t k = 0; k < 64u; k++) {
                if (pcm[k] != 0) a->non_zero_audio = true;
            }
            __atomic_store_n(&ring->read_frames, wr, __ATOMIC_RELEASE);
        } else {
            a->errors++;
        }
    }
    (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_STOP_CAPTURE, &scmd, sizeof(scmd), NULL, 0, NULL, 0, NULL);
    (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_CLOSE_CAPTURE, &scmd, sizeof(scmd), NULL, 0, NULL, 0, NULL);
    munmap(ring, oresp.ring_bytes);
    close(fds[0]);
    close(fds[1]);
    close(fd);
    return NULL;
}

static void test_h3_three_way_capture_render_aidl_isolation(const char *work_dir) {
    char sock_dir[256], sock_path[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/h3", work_dir);
    mk_dir_p(sock_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);

    reset_hw_mocks();
    atomic_store(&g_cap_wait_ms, 60); /* 60ms slow blocking capture DMA wait */
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 150u);
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.stage_mask = 0x1Fu;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;
    CHECK_H(dijun_bridge_init(&srv, &cfg) == 0, "H3 bridge init");
    attach_hw_mocks(&srv.audio);
    xr_audio_set_bndk_ops(&srv.audio, &bops);

    struct srv_loop_arg sa = { .srv = &srv };
    atomic_init(&sa.stop, 0);
    pthread_t sth;
    CHECK_H(pthread_create(&sth, NULL, srv_poll_thread, &sa) == 0, "H3 spawn epoll");

    struct h1_render_arg ra;
    memset(&ra, 0, sizeof(ra));
    ra.sock_path = sock_path;
    atomic_init(&ra.stop, 0);
    atomic_init(&ra.ready, 0);
    pthread_t rth;
    CHECK_H(pthread_create(&rth, NULL, h1_music_render_thread, &ra) == 0, "H3 spawn 44.1kHz render");
    while (!atomic_load(&ra.ready)) slow_sleep_ms(2u);

    struct h3_cap_arg ca;
    memset(&ca, 0, sizeof(ca));
    ca.sock_path = sock_path;
    pthread_t cth;
    CHECK_H(pthread_create(&cth, NULL, h3_slow_capture_thread, &ca) == 0, "H3 spawn 60ms slow capture");

    int ctrl_fd = connect_audio_sock(sock_path);
    CHECK_H(ctrl_fd >= 0, "H3 ctrl connect");
    uint32_t cseq = 0;
    uint64_t max_ctrl_ms = 0;
    struct dijun_audio_route_req cm_in = {
        .route_id = DIJUN_AUDIO_ROUTE_EARPIECE, .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
    };
    CHECK_H(client_rpc(ctrl_fd, &cseq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                       &cm_in, sizeof(cm_in), NULL, 0, NULL, 0, NULL) == 0, "H3 enter IN_CALL");
    for (int i = 0; i < 6; i++) {
        struct dijun_audio_route_req rr = {
            .route_id = (i % 2 == 0) ? DIJUN_AUDIO_ROUTE_SPEAKER : DIJUN_AUDIO_ROUTE_EARPIECE,
            .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
        };
        uint64_t t0 = now_mono_ms();
        CHECK_H(client_rpc(ctrl_fd, &cseq, DIJUN_AUDIO_OP_SET_ROUTE,
                           &rr, sizeof(rr), NULL, 0, NULL, 0, NULL) == 0, "H3 toggle #%d", i);
        uint64_t d = now_mono_ms() - t0;
        if (d > max_ctrl_ms) max_ctrl_ms = d;
        slow_sleep_ms(40u);
    }

    pthread_join(cth, NULL);
    struct dijun_audio_route_req cm_out = { .route_id = 0u, .call_mode = DIJUN_AUDIO_MODE_NORMAL };
    CHECK_H(client_rpc(ctrl_fd, &cseq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                       &cm_out, sizeof(cm_out), NULL, 0, NULL, 0, NULL) == 0, "H3 exit IN_CALL");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 5000u) == 0, "H3 bndk idle");

    /* Abrupt client disconnect mid-inflight PULL_CAPTURE (verify zero UAF / zero fd leak) */
    int drop_fd = connect_audio_sock(sock_path);
    CHECK_H(drop_fd >= 0, "H3 drop client connect");
    if (drop_fd >= 0) {
        uint32_t dseq = 0;
        struct dijun_audio_open_req oreq;
        memset(&oreq, 0, sizeof(oreq));
        oreq.sample_rate = 16000u; oreq.channels = 1u; oreq.bit_width = 16u;
        oreq.ring_frames = 2048u; oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
        struct dijun_audio_open_resp oresp;
        memset(&oresp, 0, sizeof(oresp));
        int dfds[2] = { -1, -1 };
        size_t dfc = 0;
        CHECK_H(client_rpc(drop_fd, &dseq, DIJUN_AUDIO_OP_OPEN_CAPTURE,
                           &oreq, sizeof(oreq), &oresp, sizeof(oresp), dfds, 2, &dfc) == 0 && dfc == 2,
                "H3 drop client open capture");
        struct dijun_audio_stream_cmd scmd = { .stream_id = oresp.stream_id, .arg_u32 = 0u };
        CHECK_H(client_rpc(drop_fd, &dseq, DIJUN_AUDIO_OP_START_CAPTURE,
                           &scmd, sizeof(scmd), NULL, 0, NULL, 0, NULL) == 0, "H3 drop client start");
        struct dijun_sc_hdr phdr;
        memset(&phdr, 0, sizeof(phdr));
        phdr.magic = DIJUN_SC_MAGIC; phdr.version = DIJUN_SC_VERSION;
        phdr.subsys = DIJUN_SUBSYS_AUDIO; phdr.msg_type = DIJUN_MSG_REQ;
        phdr.opcode = DIJUN_AUDIO_OP_PULL_CAPTURE; phdr.req_id = ++dseq;
        phdr.payload_len = sizeof(scmd);
        scmd.arg_u32 = 320u;
        CHECK_H(dijun_sc_send_frame(drop_fd, &phdr, &scmd, NULL, 0) == 0, "H3 send inflight PULL");
        slow_sleep_ms(10u);
        close(drop_fd); /* abrupt hangup while cap_worker is sleeping in 60ms pcm_wait */
        if (dfds[0] >= 0) close(dfds[0]);
        if (dfds[1] >= 0) close(dfds[1]);
        slow_sleep_ms(90u);
    }

    atomic_store(&ra.stop, 1);
    pthread_join(rth, NULL);
    close(ctrl_fd);

    CHECK_H(ra.errors == 0u && ra.frames_ok >= 30u,
            "H3 render clean during 60ms capture + 150ms AIDL (ok=%u err=%u)", ra.frames_ok, ra.errors);
    CHECK_H(ra.max_rtt_ms < 25ull,
            "H3 render max RTT < 25ms despite 60ms capture & 150ms AIDL (max=%llums)",
            (unsigned long long)ra.max_rtt_ms);
    CHECK_H(max_ctrl_ms < 25ull,
            "H3 ctrl max RTT < 25ms despite 60ms capture & 150ms AIDL (max=%llums)",
            (unsigned long long)max_ctrl_ms);
    CHECK_H(ca.errors == 0u && ca.pulls_ok == 8u && ca.non_zero_audio,
            "H3 capture 8/8 valid audio frames (ok=%u err=%u nz=%d)",
            ca.pulls_ok, ca.errors, (int)ca.non_zero_audio);

    atomic_store(&sa.stop, 1);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H3 zero leaked mock PCM handles (%d)", atomic_load(&g_live_pcm));
    printf("  [H3] 3-way render_max_ms=%llu ctrl_max_ms=%llu cap_pulls=%u\n",
           (unsigned long long)ra.max_rtt_ms, (unsigned long long)max_ctrl_ms, ca.pulls_ok);
}

/* ---------------- H4: Card0 Transient -EIO Recovery, USB Regression & TOCTOU ---------------- */

static void test_h4_eio_recovery_and_fallback_toctou(const char *work_dir) {
    char dac_root[256];
    snprintf(dac_root, sizeof(dac_root), "%s/h4_dac", work_dir);
    mk_dir_p(dac_root);
    setup_usb_sysroot(dac_root, false);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);

    reset_hw_mocks();
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 30u);
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)calloc(1, sizeof(*ctx));
    CHECK_H(ctx != NULL && xr_audio_init(ctx, true) == 0, "H4 xr_audio_init");
    attach_hw_mocks(ctx);
    xr_audio_set_bndk_ops(ctx, &bops);

    /* H4a: Card0 in-call transient -EIO single pcm_prepare self-heal */
    struct dijun_audio_open_req oreq;
    memset(&oreq, 0, sizeof(oreq));
    oreq.sample_rate = 44100u; oreq.channels = 2u; oreq.bit_width = 16u;
    oreq.ring_frames = 4096u;
    oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    struct dijun_audio_open_resp oresp;
    memset(&oresp, 0, sizeof(oresp));
    int sfd = -1, efd = -1;
    CHECK_H(xr_audio_open_stream(ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "H4a open card0 44.1k");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)
        mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK_H(ring != MAP_FAILED, "H4a mmap ring");
    CHECK_H(xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "H4a start");
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_EARPIECE) == 0,
            "H4a enter IN_CALL");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H4a wait IN_CALL");

    int prep_before = atomic_load(&g_card0_prepare_calls);
    atomic_store(&g_inject_card0_eio_once, 1);
    push_ring_s16(ring, 441u, 10000);
    struct dijun_audio_xfer_resp xresp;
    memset(&xresp, 0, sizeof(xresp));
    CHECK_H(xr_audio_commit_render(ctx, oresp.stream_id, 441u, &xresp) == 0 &&
            xresp.processed_frames == 441u,
            "H4a card0 in-call transient -EIO recovered inline without failing commit");
    CHECK_H(atomic_load(&g_card0_prepare_calls) > prep_before &&
            __atomic_load_n(&ctx->stat_card0_call_eio_recovers, __ATOMIC_RELAXED) >= 1ull,
            "H4a pcm_prepare called & stat_card0_call_eio_recovers incremented");

    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H4a exit IN_CALL");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H4a wait exit");
    CHECK_H(xr_audio_close_stream(ctx, oresp.stream_id) == 0, "H4a close card0 stream");
    munmap(ring, oresp.ring_bytes);
    close(sfd);
    close(efd);

    /* H4b: USB DAC -EIO MUST still trigger R3.5.7-C inline unplug fallback (zero regression!) */
    setup_usb_sysroot(dac_root, true);
    CHECK_H(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "H4b route USB");
    oreq.sample_rate = 48000u;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET;
    sfd = -1; efd = -1;
    CHECK_H(xr_audio_open_stream(ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "H4b open USB stream");
    ring = (struct dijun_audio_shm_ring *)
        mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK_H(xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "H4b start USB");
    setup_usb_sysroot(dac_root, false); /* unplug USB DAC */
    atomic_store(&g_inject_usb_eio_once, 1);
    push_ring_s16(ring, 480u, 12000);
    uint64_t fb_before = ctx->stat_usb_inline_fallbacks;
    CHECK_H(xr_audio_commit_render(ctx, oresp.stream_id, 480u, &xresp) == 0 &&
            ctx->stat_usb_inline_fallbacks == fb_before + 1ull,
            "H4b USB DAC -EIO still triggers inline unplug fallback immediately");
    CHECK_H(xr_audio_close_stream(ctx, oresp.stream_id) == 0, "H4b close");
    munmap(ring, oresp.ring_bytes);
    close(sfd);
    close(efd);

    /* H4c1: AIDL patch failure while STILL in call -> clean fallback to ALSA dev=6 */
    pthread_mutex_lock(&bh.mu);
    bh.delay_ms = 60u;
    bh.fail_patch = true;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_EARPIECE) == 0,
            "H4c1 enter IN_CALL with failing AIDL");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H4c1 wait fallback");
    pthread_mutex_lock(&ctx->stream_lock);
    bool fb_active = __atomic_load_n(&ctx->fk_incall_active, __ATOMIC_ACQUIRE) &&
                     !__atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) &&
                     ctx->incall_rx_pcm != NULL && ctx->incall_tx_pcm != NULL;
    pthread_mutex_unlock(&ctx->stream_lock);
    CHECK_H(fb_active, "H4c1 AIDL patch failure fell back cleanly to ALSA dev=6");
    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H4c1 leave fallback call");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H4c1 wait idle");
    pthread_mutex_lock(&ctx->stream_lock);
    bool fb_cleaned = (ctx->incall_rx_pcm == NULL && ctx->incall_tx_pcm == NULL &&
                       !__atomic_load_n(&ctx->fk_incall_active, __ATOMIC_ACQUIRE));
    pthread_mutex_unlock(&ctx->stream_lock);
    CHECK_H(fb_cleaned, "H4c1 ALSA dev=6 handles closed cleanly on exit");

    /* H4c2: Quick-hangup TOCTOU guard: enter IN_CALL -> hang up 15ms later -> slow 80ms AIDL fails
     * -> MUST NOT open ALSA dev=6 after call already returned to NORMAL! */
    pthread_mutex_lock(&bh.mu);
    bh.delay_ms = 80u;
    bh.fail_patch = true;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_EARPIECE) == 0,
            "H4c2 enter IN_CALL");
    slow_sleep_ms(15u);
    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H4c2 quick hangup NORMAL");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 3000u) == 0, "H4c2 wait idle after quick hangup");
    pthread_mutex_lock(&ctx->stream_lock);
    bool toctou_ok = (ctx->incall_rx_pcm == NULL && ctx->incall_tx_pcm == NULL &&
                      !__atomic_load_n(&ctx->fk_incall_active, __ATOMIC_ACQUIRE) &&
                      !__atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE));
    pthread_mutex_unlock(&ctx->stream_lock);
    CHECK_H(toctou_ok, "H4c2 TOCTOU guard prevented stale ALSA dev=6 open after hangup");

    xr_audio_deinit(ctx);
    free(ctx);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H4 zero leaked mock PCM handles (%d)", atomic_load(&g_live_pcm));
}

/* ---------------- H5: Dedup Skip, Async Vol/Mute & 4-Thread TSan Torture ---------------- */

struct h5_worker_arg {
    const char *sock_path;
    int         role;
    atomic_int *stop;
    atomic_int *errs;
};

static void *h5_stress_worker(void *arg) {
    struct h5_worker_arg *w = (struct h5_worker_arg *)arg;
    int fd = connect_audio_sock(w->sock_path);
    if (fd < 0) {
        atomic_fetch_add(w->errs, 1);
        return NULL;
    }
    uint32_t seq = 0;
    if (w->role == 0) {
        /* 44.1kHz continuous render */
        struct dijun_audio_open_req oreq;
        memset(&oreq, 0, sizeof(oreq));
        oreq.sample_rate = 44100u; oreq.channels = 2u; oreq.bit_width = 16u;
        oreq.ring_frames = 4096u; oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
        struct dijun_audio_open_resp oresp;
        memset(&oresp, 0, sizeof(oresp));
        int fds[2] = { -1, -1 }; size_t fc = 0;
        if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_OPEN_RENDER, &oreq, sizeof(oreq),
                       &oresp, sizeof(oresp), fds, 2, &fc) == 0 && fc == 2) {
            struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)
                mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
            struct dijun_audio_stream_cmd sc = { .stream_id = oresp.stream_id, .arg_u32 = 0u };
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_START_RENDER, &sc, sizeof(sc), NULL, 0, NULL, 0, NULL);
            while (!atomic_load(w->stop)) {
                push_ring_s16(ring, 441u, 8000);
                sc.arg_u32 = 441u;
                struct dijun_audio_xfer_resp xr;
                if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_COMMIT_RENDER, &sc, sizeof(sc),
                               &xr, sizeof(xr), NULL, 0, NULL) != 0) {
                    atomic_fetch_add(w->errs, 1);
                }
                slow_sleep_ms(3u);
            }
            sc.arg_u32 = 0u;
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_STOP_RENDER, &sc, sizeof(sc), NULL, 0, NULL, 0, NULL);
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_CLOSE_RENDER, &sc, sizeof(sc), NULL, 0, NULL, 0, NULL);
            munmap(ring, oresp.ring_bytes);
            close(fds[0]); close(fds[1]);
        } else {
            atomic_fetch_add(w->errs, 1);
        }
    } else if (w->role == 1) {
        /* Call mode + route + vol + mute storm */
        for (int i = 0; i < 30 && !atomic_load(w->stop); i++) {
            struct dijun_audio_route_req cm = {
                .route_id = DIJUN_AUDIO_ROUTE_EARPIECE,
                .call_mode = (i % 5 == 4) ? DIJUN_AUDIO_MODE_NORMAL : DIJUN_AUDIO_MODE_IN_CALL,
            };
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_SET_CALL_MODE, &cm, sizeof(cm), NULL, 0, NULL, 0, NULL);
            struct dijun_audio_route_req rr = {
                .route_id = (i % 2 == 0) ? DIJUN_AUDIO_ROUTE_SPEAKER : DIJUN_AUDIO_ROUTE_EARPIECE,
                .call_mode = cm.call_mode,
            };
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_SET_ROUTE, &rr, sizeof(rr), NULL, 0, NULL, 0, NULL);
            struct dijun_audio_stream_cmd vc = { .stream_id = 0u, .arg_u32 = (uint32_t)((i % 10) * 100000u) };
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_SET_VOICE_VOL, &vc, sizeof(vc), NULL, 0, NULL, 0, NULL);
            struct dijun_audio_stream_cmd mc = { .stream_id = 0u, .arg_u32 = (uint32_t)(i & 1) };
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_SET_MIC_MUTE, &mc, sizeof(mc), NULL, 0, NULL, 0, NULL);
            slow_sleep_ms(6u);
        }
    } else if (w->role == 2) {
        /* Concurrent capture pulls */
        struct dijun_audio_open_req oreq;
        memset(&oreq, 0, sizeof(oreq));
        oreq.sample_rate = 16000u; oreq.channels = 1u; oreq.bit_width = 16u;
        oreq.ring_frames = 2048u; oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
        struct dijun_audio_open_resp oresp;
        memset(&oresp, 0, sizeof(oresp));
        int fds[2] = { -1, -1 }; size_t fc = 0;
        if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_OPEN_CAPTURE, &oreq, sizeof(oreq),
                       &oresp, sizeof(oresp), fds, 2, &fc) == 0 && fc == 2) {
            struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)
                mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
            struct dijun_audio_stream_cmd sc = { .stream_id = oresp.stream_id, .arg_u32 = 0u };
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_START_CAPTURE, &sc, sizeof(sc), NULL, 0, NULL, 0, NULL);
            while (!atomic_load(w->stop)) {
                sc.arg_u32 = 320u;
                struct dijun_audio_xfer_resp xr;
                if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_PULL_CAPTURE, &sc, sizeof(sc),
                               &xr, sizeof(xr), NULL, 0, NULL) == 0) {
                    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
                    __atomic_store_n(&ring->read_frames, wr, __ATOMIC_RELEASE);
                } else {
                    atomic_fetch_add(w->errs, 1);
                }
            }
            sc.arg_u32 = 0u;
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_STOP_CAPTURE, &sc, sizeof(sc), NULL, 0, NULL, 0, NULL);
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_CLOSE_CAPTURE, &sc, sizeof(sc), NULL, 0, NULL, 0, NULL);
            munmap(ring, oresp.ring_bytes);
            close(fds[0]); close(fds[1]);
        } else {
            atomic_fetch_add(w->errs, 1);
        }
    } else {
        /* STATUS & GET_MIC_MUTE observer */
        while (!atomic_load(w->stop)) {
            struct dijun_audio_status_resp st;
            if (client_rpc(fd, &seq, DIJUN_AUDIO_OP_STATUS, NULL, 0,
                           &st, sizeof(st), NULL, 0, NULL) != 0) {
                atomic_fetch_add(w->errs, 1);
            }
            uint32_t m = 0;
            (void)client_rpc(fd, &seq, DIJUN_AUDIO_OP_GET_MIC_MUTE, NULL, 0,
                             &m, sizeof(m), NULL, 0, NULL);
            slow_sleep_ms(5u);
        }
    }
    close(fd);
    return NULL;
}

static void test_h5_dedup_async_vol_mute_and_tsan_torture(const char *work_dir) {
    char sock_dir[256], sock_path[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/h5", work_dir);
    mk_dir_p(sock_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);

    reset_hw_mocks();
    atomic_store(&g_cap_wait_ms, 15);
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 25u);
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.stage_mask = 0x1Fu;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;
    CHECK_H(dijun_bridge_init(&srv, &cfg) == 0, "H5 bridge init");
    attach_hw_mocks(&srv.audio);
    xr_audio_set_bndk_ops(&srv.audio, &bops);

    struct srv_loop_arg sa = { .srv = &srv };
    atomic_init(&sa.stop, 0);
    pthread_t sth;
    CHECK_H(pthread_create(&sth, NULL, srv_poll_thread, &sa) == 0, "H5 spawn epoll");

    /* Part A: Same-route dedup skip + async SET_VOICE_VOL / SET_MIC_MUTE */
    int cfd = connect_audio_sock(sock_path);
    CHECK_H(cfd >= 0, "H5 ctrl connect");
    uint32_t seq = 0;
    struct dijun_audio_route_req cm_in = {
        .route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
    };
    CHECK_H(client_rpc(cfd, &seq, DIJUN_AUDIO_OP_SET_CALL_MODE, &cm_in, sizeof(cm_in),
                       NULL, 0, NULL, 0, NULL) == 0, "H5 enter IN_CALL SPEAKER");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H5 wait enter idle");
    pthread_mutex_lock(&bh.mu);
    uint32_t p_before = bh.patch_calls;
    pthread_mutex_unlock(&bh.mu);

    struct dijun_audio_route_req rr_same = {
        .route_id = DIJUN_AUDIO_ROUTE_SPEAKER, .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
    };
    CHECK_H(client_rpc(cfd, &seq, DIJUN_AUDIO_OP_SET_ROUTE, &rr_same, sizeof(rr_same),
                       NULL, 0, NULL, 0, NULL) == 0, "H5 duplicate SET_ROUTE SPEAKER");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H5 wait dedup idle");
    pthread_mutex_lock(&bh.mu);
    uint32_t p_after = bh.patch_calls;
    pthread_mutex_unlock(&bh.mu);
    uint64_t dedups = __atomic_load_n(&srv.audio.stat_bndk_dedup_skips, __ATOMIC_RELAXED);
    CHECK_H(p_after == p_before && dedups >= 1ull,
            "H5 same-route patch skipped idempotently (calls=%u/%u dedups=%llu)",
            p_before, p_after, (unsigned long long)dedups);

    struct dijun_audio_stream_cmd vcmd = { .stream_id = 0u, .arg_u32 = 650000u };
    struct dijun_audio_stream_cmd mcmd = { .stream_id = 0u, .arg_u32 = 1u };
    uint64_t t0 = now_mono_ms();
    CHECK_H(client_rpc(cfd, &seq, DIJUN_AUDIO_OP_SET_VOICE_VOL, &vcmd, sizeof(vcmd),
                       NULL, 0, NULL, 0, NULL) == 0, "H5 async SET_VOICE_VOL");
    CHECK_H(client_rpc(cfd, &seq, DIJUN_AUDIO_OP_SET_MIC_MUTE, &mcmd, sizeof(mcmd),
                       NULL, 0, NULL, 0, NULL) == 0, "H5 async SET_MIC_MUTE");
    CHECK_H((now_mono_ms() - t0) < 20ull, "H5 vol+mute RPC < 20ms");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H5 wait vol/mute idle");
    pthread_mutex_lock(&bh.mu);
    bool vm_ok = (bh.vol_calls >= 2u && bh.last_vol > 0.60f && bh.last_vol < 0.70f &&
                  bh.mute_calls >= 1u && bh.last_mute);
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(vm_ok, "H5 async voice vol & mic mute delivered to AIDL");

    struct dijun_audio_route_req cm_out = { .route_id = 0u, .call_mode = DIJUN_AUDIO_MODE_NORMAL };
    CHECK_H(client_rpc(cfd, &seq, DIJUN_AUDIO_OP_SET_CALL_MODE, &cm_out, sizeof(cm_out),
                       NULL, 0, NULL, 0, NULL) == 0, "H5 back NORMAL");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H5 normal idle");
    close(cfd);

    /* Part B: 4-thread TSan concurrency torture */
    atomic_int w_stop = 0;
    atomic_int w_errs = 0;
    pthread_t wths[4];
    struct h5_worker_arg wargs[4];
    for (int i = 0; i < 4; i++) {
        wargs[i].sock_path = sock_path;
        wargs[i].role = i;
        wargs[i].stop = &w_stop;
        wargs[i].errs = &w_errs;
        CHECK_H(pthread_create(&wths[i], NULL, h5_stress_worker, &wargs[i]) == 0, "H5 spawn worker %d", i);
    }
    pthread_join(wths[1], NULL);
    atomic_store(&w_stop, 1);
    pthread_join(wths[0], NULL);
    pthread_join(wths[2], NULL);
    pthread_join(wths[3], NULL);
    CHECK_H(atomic_load(&w_errs) == 0, "H5 4-thread TSan torture zero errors (errs=%d)", atomic_load(&w_errs));

    /* Clean shutdown while bndk_worker may still be draining */
    atomic_store(&sa.stop, 1);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H5 zero leaked mock PCM handles (%d)", atomic_load(&g_live_pcm));
}

/* ---------------- H6 (R2 P0-1): Background Music / Notification Stream Isolation ---------------- */

static void test_h6_bg_music_and_notif_stream_isolation(const char *work_dir) {
    char sock_dir[256], sock_path[320], pnp_path[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/h6", work_dir);
    mk_dir_p(sock_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(pnp_path, sizeof(pnp_path), "%s/audio_pnp.state", sock_dir);
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 1ull);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);

    reset_hw_mocks();
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 25u);
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct dijun_bridge_server srv;
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.stage_mask = 0x1Fu;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;
    CHECK_H(dijun_bridge_init(&srv, &cfg) == 0, "H6 bridge init");
    attach_hw_mocks(&srv.audio);
    xr_audio_set_bndk_ops(&srv.audio, &bops);

    struct srv_loop_arg sa = { .srv = &srv };
    atomic_init(&sa.stop, 0);
    pthread_t sth;
    CHECK_H(pthread_create(&sth, NULL, srv_poll_thread, &sa) == 0, "H6 spawn epoll");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi desc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_H(mgr && mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "H6 LoadAdapter");
    slow_sleep_ms(40u);
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H6 warmup idle");

    /* 1. Pre-existing background 44.1kHz music stream */
    struct AudioDeviceDescriptorVdi spk_dev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "Speaker" };
    struct AudioSampleAttributesVdi music_attr = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 44100u, .channelCount = 2u, .frameSize = 4u,
    };
    struct IAudioRenderVdi *r_music = NULL;
    CHECK_H(adp->CreateRender(adp, &spk_dev, &music_attr, &r_music) == 0 && r_music != NULL, "H6 CreateRender music");
    CHECK_H(r_music->Start(r_music) == 0, "H6 Start music");

    /* 2. Active cellular voice call via SetPhoneCallScene(1) + call render stream */
    CHECK_H(adp->SetPhoneCallScene(adp, 1) == 0, "H6 SetPhoneCallScene(1)");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H6 call active idle");
    CHECK_H(__atomic_load_n(&srv.audio.call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL &&
            __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
            "H6 cellular call active on EARPIECE");

    /* 3a. Pre-existing background music calls SelectScene(IN_MEDIA, SPEAKER) mid-call */
    struct AudioSceneDescriptorVdi sc_media = {
        .scene = { .id = AUDIO_VDI_IN_MEDIA },
        .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" },
    };
    CHECK_H(r_music->SelectScene(r_music, &sc_media) == 0, "H6a bg music SelectScene(MEDIA) returns 0");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H6a idle");
    CHECK_H(__atomic_load_n(&srv.audio.call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL &&
            __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE &&
            __atomic_load_n(&srv.audio.aidl_incall_active, __ATOMIC_ACQUIRE),
            "H6a bg music MUST NOT hijack EARPIECE or tear down IN_CALL");

    /* 3b. Newly created notification stream mid-call calls SelectScene(IN_MEDIA, SPEAKER) */
    struct AudioSampleAttributesVdi notif_attr = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 48000u, .channelCount = 2u, .frameSize = 4u,
    };
    struct IAudioRenderVdi *r_notif = NULL;
    CHECK_H(adp->CreateRender(adp, &spk_dev, &notif_attr, &r_notif) == 0 && r_notif != NULL, "H6b CreateRender notif");
    CHECK_H(r_notif->SelectScene(r_notif, &sc_media) == 0, "H6b notif SelectScene(MEDIA) returns 0");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H6b idle");
    CHECK_H(__atomic_load_n(&srv.audio.call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL &&
            __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE &&
            __atomic_load_n(&srv.audio.aidl_incall_active, __ATOMIC_ACQUIRE),
            "H6b new notif stream MUST NOT tear down IN_CALL or hijack EARPIECE");

    /* 4. Mid-call speaker toggle still works cleanly after bg/notif isolation */
    struct AudioRouteNodeVdi spk_node = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_SPEAKER, .desc = "" },
    };
    struct AudioRouteVdi rt_spk = { .sources = NULL, .sourcesLen = 0, .sinks = &spk_node, .sinksLen = 1 };
    int32_t rh = 0;
    CHECK_H(adp->UpdateAudioRoute(adp, &rt_spk, &rh) == 0, "H6c mid-call UpdateAudioRoute(SPEAKER)");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H6c wait SPEAKER");
    CHECK_H(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
            "H6c mid-call SPEAKER toggle works after bg isolation");

    CHECK_H(adp->SetPhoneCallScene(adp, 0) == 0, "H6 exit call");
    CHECK_H(xr_audio_wait_bndk_idle(&srv.audio, 2000u) == 0, "H6 exit idle");
    CHECK_H(adp->DestroyRender(adp, r_notif) == 0, "H6 DestroyRender notif");
    CHECK_H(r_music->Stop(r_music) == 0, "H6 Stop music");
    CHECK_H(adp->DestroyRender(adp, r_music) == 0, "H6 DestroyRender music");
    CHECK_H(mgr->UnloadAdapter(mgr, adp) == 0, "H6 UnloadAdapter");
    CHECK_H(AudioManagerDestroyIfInstance(mgr) == 0, "H6 DestroyManager");

    atomic_store(&sa.stop, 1);
    pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H6 zero leaked PCM (%d)", atomic_load(&g_live_pcm));
}

/* ---------------- H7 (R2 P0-2): Delayed audio.service-aidl Startup Recovery ---------------- */

static void test_h7_delayed_aidl_service_recovery(void) {
    reset_hw_mocks();
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 20u);
    bh.fail_ensure = true; /* Simulate cold-boot before audio.service-aidl registers */
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)calloc(1, sizeof(*ctx));
    CHECK_H(ctx != NULL && xr_audio_init(ctx, true) == 0, "H7 init");
    attach_hw_mocks(ctx);
    xr_audio_set_bndk_ops(ctx, &bops);

    /* Cold-boot warmup attempt while audio.service-aidl is not yet registered */
    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_RINGTONE) == 0, "H7 warmup RINGTONE");
    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H7 warmup NORMAL");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H7 warmup idle");

    /* Now audio.service-aidl finishes starting up! */
    pthread_mutex_lock(&bh.mu);
    bh.fail_ensure = false;
    pthread_mutex_unlock(&bh.mu);

    /* Real cellular call MUST NOT be permanently locked out of AIDL! */
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_EARPIECE) == 0,
            "H7 enter IN_CALL after service ready");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H7 wait IN_CALL idle");
    CHECK_H(__atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE),
            "H7 recovered AIDL call cleanly after cold-boot miss");

    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H7 exit call");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H7 exit idle");
    xr_audio_deinit(ctx);
    free(ctx);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H7 zero leaked PCM (%d)", atomic_load(&g_live_pcm));
}

/* ---------------- H8 (R2 P0-3): Concurrent Shared Capture Recovery & Monotonic Ring ---------------- */

struct h8_cap_worker_arg {
    struct xr_audio_ctx         *ctx;
    uint32_t                     stream_id;
    struct dijun_audio_shm_ring *ring;
    atomic_int                  *stop;
    atomic_int                  *rollbacks;
    uint32_t                     ok_cnt;
};

static void *h8_shared_cap_worker(void *arg) {
    struct h8_cap_worker_arg *a = (struct h8_cap_worker_arg *)arg;
    uint64_t prev_wr = 0ull;
    while (!atomic_load(a->stop)) {
        struct dijun_audio_xfer_resp xr;
        memset(&xr, 0, sizeof(xr));
        int rc = xr_audio_pull_capture(a->ctx, a->stream_id, 640u, &xr);
        uint64_t wr = __atomic_load_n(&a->ring->write_frames, __ATOMIC_ACQUIRE);
        if (wr < prev_wr) {
            atomic_fetch_add(a->rollbacks, 1);
        }
        prev_wr = wr;
        if (rc == 0) {
            a->ok_cnt++;
            __atomic_store_n(&a->ring->read_frames, wr, __ATOMIC_RELEASE);
        }
        slow_sleep_ms(1u);
    }
    return NULL;
}

static void test_h8_shared_capture_recovery_no_uaf_no_rollback(void) {
    reset_hw_mocks();
    atomic_store(&g_cap_wait_ms, 5);
    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)calloc(1, sizeof(*ctx));
    CHECK_H(ctx != NULL && xr_audio_init(ctx, true) == 0, "H8 init");
    attach_hw_mocks(ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 16000u; req.channels = 2u; req.bit_width = 16u;
    req.ring_frames = 2048u; req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    req.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;

    struct dijun_audio_open_resp r1 = {0}, r2 = {0};
    int sfd1 = -1, efd1 = -1, sfd2 = -1, efd2 = -1;
    CHECK_H(xr_audio_open_stream(ctx, true, &req, &r1, &sfd1, &efd1) == 0, "H8 open shared cap 1");
    CHECK_H(xr_audio_open_stream(ctx, true, &req, &r2, &sfd2, &efd2) == 0, "H8 open shared cap 2");
    struct dijun_audio_shm_ring *ring1 = (struct dijun_audio_shm_ring *)
        mmap(NULL, r1.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd1, 0);
    struct dijun_audio_shm_ring *ring2 = (struct dijun_audio_shm_ring *)
        mmap(NULL, r2.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd2, 0);
    CHECK_H(ring1 != MAP_FAILED && ring2 != MAP_FAILED, "H8 mmap shared rings");
    CHECK_H(xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_CAPTURE, r1.stream_id, 0u) == 0, "H8 start cap 1");
    CHECK_H(xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_CAPTURE, r2.stream_id, 0u) == 0, "H8 start cap 2");

    /* Trigger 4 consecutive read errors -> forces xr_audio_recover_capture_pcm_locked() to close P1
     * and reopen P2 while sibling thread is concurrently calling xr_audio_pull_capture()! */
    atomic_store(&g_cap_fail_countdown, 4);

    atomic_int stop = 0, rollbacks = 0;
    struct h8_cap_worker_arg a1 = { .ctx = ctx, .stream_id = r1.stream_id, .ring = ring1, .stop = &stop, .rollbacks = &rollbacks };
    struct h8_cap_worker_arg a2 = { .ctx = ctx, .stream_id = r2.stream_id, .ring = ring2, .stop = &stop, .rollbacks = &rollbacks };
    pthread_t t1, t2;
    CHECK_H(pthread_create(&t1, NULL, h8_shared_cap_worker, &a1) == 0, "H8 spawn cap worker 1");
    CHECK_H(pthread_create(&t2, NULL, h8_shared_cap_worker, &a2) == 0, "H8 spawn cap worker 2");
    slow_sleep_ms(260u);
    atomic_store(&stop, 1);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    CHECK_H(atomic_load(&rollbacks) == 0 && a1.ok_cnt >= 3u && a2.ok_cnt >= 3u &&
            (a1.ok_cnt + a2.ok_cnt) >= 15u,
            "H8 shared capture recovery zero UAF & zero write_frames rollback (rb=%d ok1=%u ok2=%u)",
            atomic_load(&rollbacks), a1.ok_cnt, a2.ok_cnt);

    CHECK_H(xr_audio_close_stream(ctx, r1.stream_id) == 0, "H8 close cap 1");
    CHECK_H(xr_audio_close_stream(ctx, r2.stream_id) == 0, "H8 close cap 2");
    munmap(ring1, r1.ring_bytes);
    munmap(ring2, r2.ring_bytes);
    close(sfd1); close(efd1); close(sfd2); close(efd2);
    xr_audio_deinit(ctx);
    free(ctx);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H8 zero leaked PCM (%d)", atomic_load(&g_live_pcm));
}

/* ---------------- H9 (R2 P1-1 & P1-2): Superseded Fallback Guard & ALSA Fallback Route ---------------- */

static void test_h9_superseded_fallback_and_alsa_route(void) {
    reset_hw_mocks();
    struct slow_bndk_harness bh;
    slow_bndk_init(&bh, 60u);
    bh.fail_patch_only_route = DIJUN_AUDIO_ROUTE_EARPIECE; /* EARPIECE fails, SPEAKER succeeds */
    struct xr_bndk_ops bops = make_bndk_ops(&bh);

    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)calloc(1, sizeof(*ctx));
    CHECK_H(ctx != NULL && xr_audio_init(ctx, true) == 0, "H9 init");
    attach_hw_mocks(ctx);
    xr_audio_set_bndk_ops(ctx, &bops);

    /* P1-1: Start IN_CALL(EARPIECE) which will fail in 60ms; after 15ms switch to SPEAKER ->
     * worker MUST skip stale ALSA dev=6 fallback and succeed on AIDL SPEAKER with zero dev=6 leak! */
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_EARPIECE) == 0,
            "H9a enter IN_CALL EARPIECE");
    slow_sleep_ms(15u);
    CHECK_H(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "H9a supersede with SPEAKER");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 3000u) == 0, "H9a wait idle");
    pthread_mutex_lock(&ctx->stream_lock);
    bool no_dual_engine = __atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) &&
                          !__atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE) &&
                          ctx->incall_rx_pcm == NULL && ctx->incall_tx_pcm == NULL;
    pthread_mutex_unlock(&ctx->stream_lock);
    CHECK_H(no_dual_engine, "H9a superseded failed route skipped ALSA dev=6 & converged cleanly to AIDL SPEAKER");

    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H9a exit call");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H9a exit idle");

    /* P1-2: In ALSA dev=6 fallback mode, SET_CALL_MODE(IN_CALL, SPEAKER) applies voice XML route */
    pthread_mutex_lock(&bh.mu);
    bh.delay_ms = 10u;
    bh.fail_patch_only_route = 0u;
    bh.fail_patch = true;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_EARPIECE) == 0,
            "H9b enter ALSA fallback IN_CALL EARPIECE");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H9b wait ALSA fallback");
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_SPEAKER) == 0,
            "H9b ALSA fallback SET_CALL_MODE(IN_CALL, SPEAKER)");
    pthread_mutex_lock(&ctx->stream_lock);
    bool alsa_spk_ok = (strcmp(ctx->active_voice_dev_out, "speaker") == 0 &&
                        __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER);
    pthread_mutex_unlock(&ctx->stream_lock);
    CHECK_H(alsa_spk_ok, "H9b ALSA fallback SET_CALL_MODE updated voice XML route to speaker");

    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H9b exit call");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H9b exit idle");

    /* H9c (R2-2 P1-R2-1): Active AIDL call -> mid-call failing SET_ROUTE(EARPIECE) superseded
     * by slow SET_ROUTE(SPEAKER) -> hang up SET_CALL_MODE(NORMAL) during SPEAKER retry window
     * MUST NOT drop AIDL ownership or leave a zombie IN_CALL hardware state! */
    pthread_mutex_lock(&bh.mu);
    bh.delay_ms = 20u;
    bh.fail_patch = false;
    bh.fail_patch_only_route = 0u;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(xr_audio_set_call_mode_with_route(ctx, DIJUN_AUDIO_MODE_IN_CALL, DIJUN_AUDIO_ROUTE_SPEAKER) == 0,
            "H9c establish active AIDL call on SPEAKER");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 2000u) == 0, "H9c wait active AIDL call");
    CHECK_H(__atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&ctx->bndk_incall_pending, __ATOMIC_ACQUIRE),
            "H9c active AIDL call established with pending=0");

    pthread_mutex_lock(&bh.mu);
    bh.delay_ms = 60u;
    bh.fail_patch_only_route = DIJUN_AUDIO_ROUTE_EARPIECE;
    pthread_mutex_unlock(&bh.mu);
    CHECK_H(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_EARPIECE) == 0, "H9c mid-call failing EARPIECE");
    slow_sleep_ms(15u);
    CHECK_H(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "H9c supersede with slow SPEAKER");
    /* Wait until EARPIECE fails (~60ms + 20ms reset) and worker enters slow SPEAKER retry window */
    slow_sleep_ms(85u);
    CHECK_H(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "H9c hangup during superseded retry");
    CHECK_H(xr_audio_wait_bndk_idle(ctx, 4000u) == 0, "H9c wait final NORMAL idle");
    pthread_mutex_lock(&bh.mu);
    int32_t h9c_last_mode = bh.last_mode;
    pthread_mutex_unlock(&bh.mu);
    pthread_mutex_lock(&ctx->stream_lock);
    bool no_zombie = !__atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) &&
                     !__atomic_load_n(&ctx->bndk_incall_pending, __ATOMIC_ACQUIRE) &&
                     !__atomic_load_n(&ctx->fk_incall_active, __ATOMIC_ACQUIRE) &&
                     !__atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE) &&
                     ctx->incall_rx_pcm == NULL && ctx->incall_tx_pcm == NULL &&
                     h9c_last_mode == DIJUN_AUDIO_MODE_NORMAL;
    pthread_mutex_unlock(&ctx->stream_lock);
    CHECK_H(no_zombie, "H9c hangup during superseded retry left ZERO zombie IN_CALL (mode=%d)", h9c_last_mode);

    xr_audio_deinit(ctx);
    free(ctx);
    slow_bndk_destroy(&bh);
    CHECK_H(atomic_load(&g_live_pcm) == 0, "H9 zero leaked PCM (%d)", atomic_load(&g_live_pcm));
}

int main(void) {
    int fd0 = count_open_fds();
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = ".";

    char work[192];
    snprintf(work, sizeof(work), "%s/h1b_%d", base_tmp, (int)getpid());
    mk_dir_p(work);

    char rt_state[256], prof_conf[256], diag_br[256], empty_dac[256];
    snprintf(rt_state, sizeof(rt_state), "%s/audio_runtime.state", work);
    snprintf(prof_conf, sizeof(prof_conf), "%s/audio_profile.conf", work);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge_diag.log", work);
    snprintf(empty_dac, sizeof(empty_dac), "%s/empty_dac", work);
    setup_usb_sysroot(empty_dac, false);
    setenv("DIJUN_USB_DAC_SYSROOT", empty_dac, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_state, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", prof_conf, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    test_h1_slow_aidl_and_44k_music_isolation(work);
    struct stat st_rt;
    CHECK_H(stat(rt_state, &st_rt) == 0 && st_rt.st_size > 0,
            "isolated DIJUN_AUDIO_RUNTIME_STATE materialized in temp dir");
    test_h2_vdi_route_state_machine(work);
    test_h3_three_way_capture_render_aidl_isolation(work);
    test_h4_eio_recovery_and_fallback_toctou(work);
    setenv("DIJUN_USB_DAC_SYSROOT", empty_dac, 1);
    test_h5_dedup_async_vol_mute_and_tsan_torture(work);
    test_h6_bg_music_and_notif_stream_isolation(work);
    test_h7_delayed_aidl_service_recovery();
    test_h8_shared_capture_recovery_no_uaf_no_rollback();
    test_h9_superseded_fallback_and_alsa_route();

    rm_tree_shallow(work);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK_H(fd_delta == 0, "zero fd leak (before=%d after=%d delta=%d)", fd0, fd1, fd_delta);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY_R3P5P7_H_CALL_AUDIO_ISOLATION passed=%d failed=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
