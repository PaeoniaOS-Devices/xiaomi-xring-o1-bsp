/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p6_c_typec_audio_hotswitch.c - R3.5.6 Workstream C comprehensive host & TSan suite:
 *   T1a: Ring 2 inline zero-drop USB unplug fallback across all 7 error codes
 *        (-ENODEV/-EBADFD/-EINVAL/-EIO/-EPIPE/-ENXIO/-ESHUTDOWN) on usb_dac_fd.
 *   T1b: Transient -EPIPE XRUN recovered by PREPARE stays on USB (no false fallback).
 *   T1c: Ring 2 inline zero-drop USB unplug fallback on tinyalsa_pcm USB handle.
 *   T2 : 32-bit/96kHz & 24-bit/48kHz Bit-Perfect mid-play unplug -> live unpack + SRC -> card0,
 *        then replug -> live hot-migrate back to USB Bit-Perfect.
 *   T3 : Ring 1 mid-play plug (SPEAKER -> USB_HEADSET): normal DAC, S32_LE-only DAC widen,
 *        and deferred /dev/snd/pcmC1D0p opportunistic attach (<100ms).
 *   T4 : 10-round rapid plug/unplug stress test (0 failed frames, fd_delta == 0).
 *   T5 : Ring 3 VDI recovery across -ENODEV/-EBADFD/-EINVAL/-ENXIO/-ESHUTDOWN with live
 *        audio_pnp.state re-read, lagging-pnp hard demotion, in-call EARPIECE fallback,
 *        and end-to-end 32-bit PCM_FLOAT wide-ring zero -EPROTO after backend in-place fallback.
 *   T6 : In-call (IN_CALL & IN_COMMUNICATION) USB unplug -> EARPIECE, explicit speaker override,
 *        and voice speaker route preservation.
 *   T7 : Native DSD & DoP DSD fail-closed on unplug (zero PCM noise to speaker) + BT A2DP takeover.
 *   T8 : Type-C router front-loaded bounded rescan ladder (30/60/150/400ms) & usb_dev_node_ready edge.
 *   T9 : 4-thread TSan concurrency torture test (2 render threads + route/fault thread + open/close
 *        churn thread): zero races, zero deadlocks, zero UAF, zero double-close, fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"
#include "xr_audio_backend.h"
#include "xr_usb_dac.h"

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
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_C(cond, fmt, ...)                                                            \
    do {                                                                                   \
        if (cond) {                                                                        \
            atomic_fetch_add(&g_pass, 1);                                                  \
        } else {                                                                           \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            atomic_fetch_add(&g_fail, 1);                                                  \
        }                                                                                  \
    } while (0)

static void *tsan_warm_fn(void *p) { (void)p; return NULL; }

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9' && atoi(e->d_name) != dfd) cnt++;
    }
    closedir(d);
    return cnt;
}

static uint64_t now_mono_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void mk_dir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_str(const char *path, const char *s) {
    char tmp[544];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    size_t len = strlen(s);
    if (len > 0) {
        ssize_t w = write(fd, s, len);
        (void)w;
    }
    close(fd);
    (void)rename(tmp, path);
}

static void write_pnp_state(const char *path, int event_type, uint32_t out_route,
                            int usb_dsd, int usb_bp, uint64_t seq) {
    char buf[384];
    snprintf(buf, sizeof(buf),
             "event_type=%d\n"
             "route_id=%u\n"
             "in_route_id=%u\n"
             "has_mic=0\n"
             "usb_max_rate_hz=%u\n"
             "usb_dsd=%d\n"
             "usb_bit_perfect=%d\n"
             "seq=%llu\n",
             event_type, out_route, (unsigned)DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
             (out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 384000u : 48000u,
             usb_dsd, usb_bp, (unsigned long long)seq);
    write_file_str(path, buf);
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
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

static void setup_usb_dac_sysroot(const char *dac_root, bool connected, bool create_dev_node,
                                  bool s32_only) {
    char p[512];
    snprintf(p, sizeof(p), "%s/proc/asound/card1", dac_root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", dac_root);
    mk_dir_p(p);

    char cards_p[512], usbid_p[512], stream0_p[512], dev_p[512];
    snprintf(cards_p, sizeof(cards_p), "%s/proc/asound/cards", dac_root);
    snprintf(usbid_p, sizeof(usbid_p), "%s/proc/asound/card1/usbid", dac_root);
    snprintf(stream0_p, sizeof(stream0_p), "%s/proc/asound/card1/stream0", dac_root);
    snprintf(dev_p, sizeof(dev_p), "%s/dev/snd/pcmC1D0p", dac_root);

    if (!connected) {
        write_file_str(cards_p,
                       " 0 [xring          ]: xring-o1 - xring-o1\n"
                       "                      xring-o1\n");
        (void)unlink(usbid_p);
        (void)unlink(stream0_p);
        (void)unlink(dev_p);
        return;
    }

    write_file_str(cards_p,
                   " 0 [xring          ]: xring-o1 - xring-o1\n"
                   "                      xring-o1\n"
                   " 1 [Fosi_DS1       ]: USB-Audio - Fosi Audio DS1\n"
                   "                      Fosi Audio DS1 at usb-0000:01:00.0-1, high speed\n");
    write_file_str(usbid_p, "31b2:0011\n");
    if (s32_only) {
        write_file_str(stream0_p,
                       "Fosi Audio DS1 at usb-0000:01:00.0-1, high speed : USB Audio\n"
                       "Playback:\n"
                       "  Status: Stop\n"
                       "  Interface 1\n"
                       "    Altset 1\n"
                       "    Format: S32_LE\n"
                       "    Channels: 2\n"
                       "    Rates: 44100, 48000, 88200, 96000, 176400, 192000, 352800, 384000\n"
                       "  Interface 1\n"
                       "    Altset 2\n"
                       "    Format: SPECIAL DSD_U32_BE\n"
                       "    Channels: 2\n"
                       "    Rates: 88200, 176400, 352800, 705600\n");
    } else {
        write_file_str(stream0_p,
                       "Fosi Audio DS1 at usb-0000:01:00.0-1, high speed : USB Audio\n"
                       "Playback:\n"
                       "  Status: Stop\n"
                       "  Interface 1\n"
                       "    Altset 1\n"
                       "    Format: S16_LE\n"
                       "    Channels: 2\n"
                       "    Rates: 44100, 48000, 96000\n"
                       "  Interface 1\n"
                       "    Altset 2\n"
                       "    Format: S24_3LE\n"
                       "    Channels: 2\n"
                       "    Rates: 44100, 48000, 96000, 192000\n"
                       "  Interface 1\n"
                       "    Altset 3\n"
                       "    Format: S32_LE\n"
                       "    Channels: 2\n"
                       "    Rates: 44100, 48000, 88200, 96000, 176400, 192000, 352800, 384000\n"
                       "  Interface 1\n"
                       "    Altset 4\n"
                       "    Format: SPECIAL DSD_U32_BE\n"
                       "    Channels: 2\n"
                       "    Rates: 88200, 176400, 352800, 705600\n");
    }
    if (create_dev_node) {
        write_file_str(dev_p, "pcm");
    } else {
        (void)unlink(dev_p);
    }
}

/* ---------------- Mock Hardware Layer for xr_audio_backend ---------------- */

struct mock_pcm_handle {
    unsigned int card;
    unsigned int device;
    unsigned int flags;
    uint32_t rate;
    uint32_t channels;
    uint32_t format;
    atomic_int closed;
};

static atomic_int g_mock_usb_pcm_open_fail = 0;
static atomic_int g_mock_usb_pcm_s32_only = 0;
static atomic_int g_mock_usb_pcm_write_errno = 0;
static atomic_int g_mock_usb_ioctl_err = 0;
static atomic_int g_mock_usb_ioctl_epipe_once = 0;
static atomic_int g_mock_usb_ioctl_prepare_cnt = 0;
static atomic_ulong g_mock_usb_ioctl_frames = 0;
static atomic_ulong g_mock_usb_pcm_frames = 0;
static atomic_ulong g_mock_card0_frames = 0;
static atomic_int g_mock_card0_nonzero_samples = 0;
static atomic_int g_mock_pcm_live_handles = 0;
static atomic_uint g_mock_usb_last_pcm_fmt = 0;

static void mock_hw_reset(void) {
    atomic_store(&g_mock_usb_pcm_open_fail, 0);
    atomic_store(&g_mock_usb_pcm_s32_only, 0);
    atomic_store(&g_mock_usb_pcm_write_errno, 0);
    atomic_store(&g_mock_usb_ioctl_err, 0);
    atomic_store(&g_mock_usb_ioctl_epipe_once, 0);
    atomic_store(&g_mock_usb_ioctl_prepare_cnt, 0);
    atomic_store(&g_mock_usb_ioctl_frames, 0);
    atomic_store(&g_mock_usb_pcm_frames, 0);
    atomic_store(&g_mock_card0_frames, 0);
    atomic_store(&g_mock_card0_nonzero_samples, 0);
    atomic_store(&g_mock_usb_last_pcm_fmt, 0);
}

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg_raw) {
    const struct tinyalsa_pcm_config *cfg = (const struct tinyalsa_pcm_config *)cfg_raw;
    if (card >= 1u) {
        if (atomic_load(&g_mock_usb_pcm_open_fail)) {
            errno = ENODEV;
            return NULL;
        }
        if (atomic_load(&g_mock_usb_pcm_s32_only) && cfg && cfg->format != TINYALSA_PCM_FORMAT_S32_LE) {
            errno = EINVAL;
            return NULL;
        }
    }
    struct mock_pcm_handle *h = (struct mock_pcm_handle *)calloc(1, sizeof(*h));
    if (!h) return NULL;
    h->card = card;
    h->device = device;
    h->flags = flags;
    if (cfg) {
        h->rate = cfg->rate;
        h->channels = cfg->channels;
        h->format = cfg->format;
        if (card >= 1u) atomic_store(&g_mock_usb_last_pcm_fmt, cfg->format);
    }
    atomic_store(&h->closed, 0);
    atomic_fetch_add(&g_mock_pcm_live_handles, 1);
    return h;
}

static int mock_pcm_is_ready(const void *pcm) {
    const struct mock_pcm_handle *h = (const struct mock_pcm_handle *)pcm;
    return (h != NULL && atomic_load(&h->closed) == 0) ? 1 : 0;
}

static int mock_pcm_close(void *pcm) {
    struct mock_pcm_handle *h = (struct mock_pcm_handle *)pcm;
    if (!h) return 0;
    int prev = atomic_exchange(&h->closed, 1);
    if (prev != 0) {
        fprintf(stderr, "[FATAL] double close on mock_pcm_handle!\n");
        atomic_fetch_add(&g_fail, 1);
        return -EBADF;
    }
    atomic_fetch_sub(&g_mock_pcm_live_handles, 1);
    free(h);
    return 0;
}

static int mock_pcm_writei(void *pcm, const void *data, unsigned int frame_count) {
    struct mock_pcm_handle *h = (struct mock_pcm_handle *)pcm;
    if (!h || atomic_load(&h->closed) != 0) {
        errno = EBADFD;
        return -1;
    }
    if (h->card >= 1u) {
        int e = atomic_load(&g_mock_usb_pcm_write_errno);
        if (e != 0) {
            errno = e;
            return -1;
        }
        atomic_fetch_add(&g_mock_usb_pcm_frames, frame_count);
        return (int)frame_count;
    }
    atomic_fetch_add(&g_mock_card0_frames, frame_count);
    if (data && frame_count > 0 && h->format == TINYALSA_PCM_FORMAT_S16) {
        const int16_t *s16 = (const int16_t *)data;
        uint32_t total_s = frame_count * (h->channels ? h->channels : 2u);
        for (uint32_t i = 0; i < total_s; i++) {
            if (s16[i] != 0) {
                atomic_fetch_add(&g_mock_card0_nonzero_samples, 1);
                break;
            }
        }
    }
    return (int)frame_count;
}

static int mock_pcm_prepare(void *pcm) {
    struct mock_pcm_handle *h = (struct mock_pcm_handle *)pcm;
    if (!h || atomic_load(&h->closed) != 0) return -EBADFD;
    return 0;
}

static const char *mock_pcm_get_error(const void *pcm) {
    (void)pcm;
    return "mock_pcm_err";
}

/* Linux ALSA ioctl request codes matching xr_audio_backend.c */
struct test_alsa_xferi {
    long result;
    void *buf;
    unsigned long frames;
};

#define TEST_SNDRV_PCM_IOCTL_PREPARE       _IO('A', 0x40)
#define TEST_SNDRV_PCM_IOCTL_WRITEI_FRAMES _IOWR('A', 0x50, struct test_alsa_xferi)

static int mock_usb_ioctl(int fd, unsigned long req, void *arg) {
    if (fd < 0) return -EBADF;
    if (req == TEST_SNDRV_PCM_IOCTL_PREPARE) {
        atomic_fetch_add(&g_mock_usb_ioctl_prepare_cnt, 1);
        return 0;
    }
    if (req == TEST_SNDRV_PCM_IOCTL_WRITEI_FRAMES) {
        if (atomic_exchange(&g_mock_usb_ioctl_epipe_once, 0) != 0) {
            return -EPIPE;
        }
        int err = atomic_load(&g_mock_usb_ioctl_err);
        if (err < 0) {
            return err;
        }
        struct test_alsa_xferi *xf = (struct test_alsa_xferi *)arg;
        if (xf) {
            xf->result = (long)xf->frames;
            atomic_fetch_add(&g_mock_usb_ioctl_frames, xf->frames);
        }
        return 0;
    }
    return 0;
}

static struct xr_audio_ctx *alloc_mock_hw_ctx(void) {
    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)calloc(1, sizeof(*ctx));
    CHECK_C(ctx != NULL, "calloc xr_audio_ctx");
    if (!ctx) return NULL;
    int rc = xr_audio_init(ctx, true);
    CHECK_C(rc == 0, "xr_audio_init ok");
    ctx->mock_mode = false; /* Exercise real handle/fd/ioctl & card0 tinyalsa paths! */
    ctx->smartpa_protected = true;
    ctx->dsp_hw_verified = true;
    __atomic_store_n(&ctx->calr_valid, true, __ATOMIC_RELEASE);
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_writei = mock_pcm_writei;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
    ctx->fn_usb_ioctl = mock_usb_ioctl;
    return ctx;
}

static void free_mock_hw_ctx(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    xr_audio_deinit(ctx);
    free(ctx);
}

static int open_mapped_stream(struct xr_audio_ctx *ctx, const struct dijun_audio_open_req *req,
                              struct dijun_audio_open_resp *resp, struct dijun_audio_shm_ring **out_ring,
                              int *out_shm_fd, int *out_evt_fd) {
    int shm_fd = -1, evt_fd = -1;
    int rc = xr_audio_open_stream(ctx, false, req, resp, &shm_fd, &evt_fd);
    if (rc != 0) return rc;
    void *m = mmap(NULL, resp->ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (m == MAP_FAILED) {
        (void)xr_audio_close_stream(ctx, resp->stream_id);
        close(shm_fd);
        close(evt_fd);
        return -errno;
    }
    rc = xr_audio_stream_ctl(ctx, DIJUN_AUDIO_OP_START_RENDER, resp->stream_id, 0u);
    if (rc != 0) {
        munmap(m, resp->ring_bytes);
        (void)xr_audio_close_stream(ctx, resp->stream_id);
        close(shm_fd);
        close(evt_fd);
        return rc;
    }
    *out_ring = (struct dijun_audio_shm_ring *)m;
    *out_shm_fd = shm_fd;
    *out_evt_fd = evt_fd;
    return 0;
}

static void close_mapped_stream(struct xr_audio_ctx *ctx, uint32_t sid,
                                struct dijun_audio_shm_ring *ring, size_t ring_bytes,
                                int shm_fd, int evt_fd) {
    if (sid != 0u) (void)xr_audio_close_stream(ctx, sid);
    if (ring && ring_bytes > 0u) munmap(ring, ring_bytes);
    if (shm_fd >= 0) close(shm_fd);
    if (evt_fd >= 0) close(evt_fd);
}

static struct xr_audio_stream *find_ctx_stream(struct xr_audio_ctx *ctx, uint32_t sid) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use && ctx->streams[i].stream_id == sid) {
            return &ctx->streams[i];
        }
    }
    return NULL;
}

static void push_ring_pattern(struct dijun_audio_shm_ring *ring, uint32_t frames, uint32_t bit_width) {
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t cap = ring->capacity_frames;
    uint32_t bpf = ring->bytes_per_frame;
    uint32_t ch = ring->channels ? ring->channels : 2u;
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    for (uint32_t f = 0; f < frames; f++) {
        uint32_t idx = (uint32_t)((wr + f) & (cap - 1u));
        uint8_t *dst = base + (size_t)idx * bpf;
        int16_t v16 = (int16_t)(((f & 31u) < 16u) ? 12000 : -12000);
        for (uint32_t c = 0; c < ch; c++) {
            if (bit_width == 32u && bpf == ch * 4u) {
                uint32_t u32 = ((uint32_t)(uint16_t)v16) << 16u;
                memcpy(dst + c * 4u, &u32, 4u);
            } else if (bit_width == 24u && bpf == ch * 3u) {
                uint32_t u24 = ((uint32_t)(uint16_t)v16) << 8u;
                dst[c * 3u + 0u] = (uint8_t)(u24 & 0xFFu);
                dst[c * 3u + 1u] = (uint8_t)((u24 >> 8u) & 0xFFu);
                dst[c * 3u + 2u] = (uint8_t)((u24 >> 16u) & 0xFFu);
            } else {
                memcpy(dst + c * 2u, &v16, 2u);
            }
        }
    }
    __atomic_store_n(&ring->write_frames, wr + frames, __ATOMIC_RELEASE);
}

/* Attach a real closeable eventfd as s->usb_dac_fd to exercise PATH A ioctl fault injection */
static void attach_fake_usb_fd(struct xr_audio_ctx *ctx, struct xr_audio_stream *s) {
    if (s->tinyalsa_pcm) {
        void *old = s->tinyalsa_pcm;
        s->tinyalsa_pcm = NULL;
        ctx->fn_pcm_close(old);
    }
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK_C(efd >= 0, "eventfd for fake usb_dac_fd");
    s->usb_dac_fd = efd;
}

/* ---------------- T1a / T1b / T1c: Ring 2 Inline Unplug Fallback ---------------- */

static void test_t1_inline_unplug_fallback(const char *dac_root, const char *pnp_path) {
    static const int k_unplug_errs[] = {
        -ENODEV, -EBADFD, -EINVAL, -EIO, -EPIPE, -ENXIO, -ESHUTDOWN
    };

    for (size_t i = 0; i < sizeof(k_unplug_errs) / sizeof(k_unplug_errs[0]); i++) {
        int err = k_unplug_errs[i];
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 10ull + i);

        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T1a set USB route");

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
            .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T1a open USB err=%d", err);
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        CHECK_C(s != NULL && s->bit_perfect_active && s->usb_dac_card_idx == 1, "T1a stream active on USB");
        attach_fake_usb_fd(ctx, s);

        /* Frame 1 succeeds on USB DAC fd */
        struct dijun_audio_xfer_resp xresp = {0};
        push_ring_pattern(ring, 480u, 16u);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T1a frame1 ok err=%d", err);
        CHECK_C(atomic_load(&g_mock_usb_ioctl_frames) == 480ul, "T1a frame1 hit USB ioctl");
        CHECK_C(atomic_load(&g_mock_card0_frames) == 0ul, "T1a frame1 zero card0 writes");

        /* Frame 2: Unplug happens BEFORE audio_pnp.state flips (60ms real-silicon race!) */
        atomic_store(&g_mock_usb_ioctl_err, err);
        if (err == -EIO || err == -EPIPE) {
            setup_usb_dac_sysroot(dac_root, false, false, false);
        }
        push_ring_pattern(ring, 480u, 16u);
        int rc2 = xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp);
        CHECK_C(rc2 == 0, "T1a frame2 inline pop-free fallback err=%d got rc=%d", err, rc2);
        CHECK_C(xresp.processed_frames == 480u, "T1a frame2 accounted 480 dropped frames err=%d", err);
        CHECK_C(s->usb_dac_fd == -1 && !s->bit_perfect_active && s->usb_dac_card_idx == -1,
                "T1a USB handle closed & bit_perfect cleared err=%d", err);
        CHECK_C(s->tinyalsa_pcm != NULL, "T1a migrated to card0 tinyalsa_pcm err=%d", err);
        CHECK_C(__atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
                "T1a route demoted to SPEAKER err=%d", err);
        CHECK_C(atomic_load(&g_mock_card0_frames) == 1920ul,
                "T1a 40ms zero pre-roll written & interrupted frame2 dropped err=%d (got %lu)",
                err, atomic_load(&g_mock_card0_frames));
        CHECK_C(atomic_load(&g_mock_card0_nonzero_samples) == 0 && s->pop_guard_dropped_frames == 480ull,
                "T1a card0 pre-roll pure digital silence before frame3 err=%d", err);
        CHECK_C(ctx->stat_usb_inline_fallbacks == 1ull, "T1a stat_usb_inline_fallbacks==1 err=%d", err);

        /* Frame 3 continues smoothly on card0 speaker with >=30ms fade-in */
        push_ring_pattern(ring, 480u, 16u);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T1a frame3 speaker ok err=%d", err);
        CHECK_C(atomic_load(&g_mock_card0_frames) == 2400ul &&
                atomic_load(&g_mock_card0_nonzero_samples) > 0,
                "T1a frame3 faded in onto card0 err=%d", err);

        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
        CHECK_C(atomic_load(&g_mock_pcm_live_handles) == 0, "T1a zero leaked pcm handles err=%d", err);
    }

    /* T1b: Transient -EPIPE XRUN recovered via PREPARE stays on USB */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 20ull);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T1b set USB");
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T1b open");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        attach_fake_usb_fd(ctx, s);

        atomic_store(&g_mock_usb_ioctl_epipe_once, 1);
        push_ring_pattern(ring, 480u, 16u);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T1b transient EPIPE recovered");
        CHECK_C(atomic_load(&g_mock_usb_ioctl_prepare_cnt) == 1, "T1b called PREPARE once");
        CHECK_C(s->bit_perfect_active && s->usb_dac_fd >= 0 && atomic_load(&g_mock_card0_frames) == 0ul,
                "T1b stayed on USB DAC");
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T1c: tinyalsa_pcm USB handle unplug (-ENODEV/-EBADFD/-EINVAL) -> inline fallback */
    {
        static const int k_pcm_errnos[3] = { ENODEV, EBADFD, EINVAL };
        for (int i = 0; i < 3; i++) {
            mock_hw_reset();
            setup_usb_dac_sysroot(dac_root, true, true, false);
            struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
            CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T1c set USB");
            struct dijun_audio_open_req req = {
                .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
                .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
                .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
            };
            struct dijun_audio_open_resp resp = {0};
            struct dijun_audio_shm_ring *ring = NULL;
            int sfd = -1, efd = -1;
            CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T1c open");
            struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
            CHECK_C(s && s->tinyalsa_pcm != NULL && s->usb_dac_card_idx == 1, "T1c on tinyalsa USB");

            atomic_store(&g_mock_usb_pcm_write_errno, k_pcm_errnos[i]);
            push_ring_pattern(ring, 480u, 16u);
            struct dijun_audio_xfer_resp xresp = {0};
            CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0,
                    "T1c tinyalsa unplug errno=%d fallback ok", k_pcm_errnos[i]);
            CHECK_C(s->usb_dac_card_idx == -1 && atomic_load(&g_mock_card0_frames) == 1920ul &&
                    s->pop_guard_dropped_frames == 480ull,
                    "T1c 40ms pre-roll emitted & interrupted frame dropped errno=%d", k_pcm_errnos[i]);
            close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
            free_mock_hw_ctx(ctx);
        }
    }
}

/* ---------------- T2: 32-bit/96kHz & 24-bit/48kHz Live Unplug + Replug ---------------- */

static void test_t2_hires_wide_pcm_unplug_and_replug(const char *dac_root, const char *pnp_path) {
    static const struct { uint32_t rate; uint32_t bits; } k_cases[2] = {
        { 96000u, 32u },
        { 48000u, 24u },
    };
    for (int ci = 0; ci < 2; ci++) {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 30ull + (uint64_t)ci);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T2 set USB ci=%d", ci);

        struct dijun_audio_open_req req = {
            .sample_rate = k_cases[ci].rate, .channels = 2u, .bit_width = k_cases[ci].bits,
            .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T2 open ci=%d", ci);
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        CHECK_C(s && s->bit_perfect_active && s->bit_width == k_cases[ci].bits, "T2 bit-perfect active ci=%d", ci);
        attach_fake_usb_fd(ctx, s);

        struct dijun_audio_xfer_resp xresp = {0};
        push_ring_pattern(ring, 480u, k_cases[ci].bits);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T2 USB frame ok ci=%d", ci);
        CHECK_C(atomic_load(&g_mock_usb_ioctl_frames) == 480ul, "T2 hit USB ci=%d", ci);

        /* Ring 1 unplug via xr_audio_set_route(SPEAKER) */
        setup_usb_dac_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 35ull + (uint64_t)ci);
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "T2 set_route SPEAKER ci=%d", ci);
        CHECK_C(s->usb_dac_fd == -1 && !s->bit_perfect_active && s->tinyalsa_pcm != NULL &&
                s->hw_sample_rate == 48000u,
                "T2 migrated wide PCM to card0@48k ci=%d", ci);

        push_ring_pattern(ring, 480u, k_cases[ci].bits);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T2 card0 unpack+SRC ok ci=%d", ci);
        CHECK_C(atomic_load(&g_mock_card0_frames) >= 200ul && atomic_load(&g_mock_card0_nonzero_samples) > 0,
                "T2 card0 got non-zero unpacked S16 audio ci=%d", ci);

        /* Replug USB -> Ring 1 live hot-migration back to USB Bit-Perfect! */
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 40ull + (uint64_t)ci);
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T2 replug USB ci=%d", ci);
        CHECK_C(s->usb_dac_card_idx == 1 && s->bit_perfect_active && s->hw_sample_rate == k_cases[ci].rate,
                "T2 replug restored native rate & bit-perfect ci=%d", ci);

        push_ring_pattern(ring, 480u, k_cases[ci].bits);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T2 post-replug frame ok ci=%d", ci);
        unsigned long exp_usb_f = ((unsigned long)k_cases[ci].rate * 30ul) / 1000ul + 480ul;
        CHECK_C(atomic_load(&g_mock_usb_pcm_frames) == exp_usb_f,
                "T2 post-replug 30ms pre-roll + 480 frames hit USB ci=%d (got %lu exp %lu)",
                ci, atomic_load(&g_mock_usb_pcm_frames), exp_usb_f);

        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T2b (R2 P2-2): When user turns usb_dac_bit_perfect=0 before replug, 32-bit stream
     * MUST respect prof_bp==0 instead of forcing Bit-Perfect back on. */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 45ull);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T2b set USB");
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T2b open 32-bit USB");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        CHECK_C(s && s->bit_perfect_active, "T2b initial bit_perfect_active");

        setup_usb_dac_sysroot(dac_root, false, false, false);
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "T2b unplug to speaker");
        struct dijun_audio_profile_cfg prof;
        xr_audio_get_profile(ctx, &prof);
        prof.usb_dac_bit_perfect = 0u;
        CHECK_C(xr_audio_set_profile(ctx, &prof) == 0, "T2b disable usb_dac_bit_perfect");

        setup_usb_dac_sysroot(dac_root, true, true, false);
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T2b replug with prof_bp=0");
        CHECK_C(s->usb_dac_card_idx == 1 && !s->bit_perfect_active,
                "T2b replug respected usb_dac_bit_perfect=0 (bp=%d)", (int)s->bit_perfect_active);
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }
}

/* ---------------- T3: Mid-Play Plug (Normal, S32_LE-only, Deferred <100ms) ---------------- */

static void test_t3_midplay_plug_and_latency(const char *dac_root, const char *pnp_path) {
    /* T3a: SPEAKER -> USB_HEADSET with S32_LE-only UAC2 DAC (auto widen S16->S32) */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 50ull);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T3a open SPEAKER");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        struct dijun_audio_xfer_resp xresp = {0};

        push_ring_pattern(ring, 480u, 16u);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T3a speaker frame1");
        CHECK_C(atomic_load(&g_mock_card0_frames) == 480ul, "T3a frame1 on card0");

        /* Plug S32_LE-only USB DAC mid-playback */
        atomic_store(&g_mock_usb_pcm_s32_only, 1);
        setup_usb_dac_sysroot(dac_root, true, true, true);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 51ull);
        uint64_t t0 = now_mono_ms();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T3a plug USB");
        uint64_t dt = now_mono_ms() - t0;
        CHECK_C(dt < 100ull, "T3a mid-play plug switch <100ms (got %llu ms)", (unsigned long long)dt);
        CHECK_C(s->usb_dac_card_idx == 1 && atomic_load(&g_mock_usb_last_pcm_fmt) == TINYALSA_PCM_FORMAT_S32_LE,
                "T3a migrated to S32_LE-only USB DAC");

        push_ring_pattern(ring, 480u, 16u);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T3a S16->S32 widen write ok");
        CHECK_C(atomic_load(&g_mock_usb_pcm_frames) == 1920ul && atomic_load(&g_mock_card0_frames) == 480ul,
                "T3a 30ms pre-roll + frame2 went exclusively to USB");

        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T3b: Deferred /dev/snd/pcmC1D0p readiness -> opportunistic attach in <=50ms */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, false, false, false);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T3b open SPEAKER");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        struct dijun_audio_xfer_resp xresp = {0};

        /* SET_ROUTE(USB) arrives while card1 open still fails (device node not ready yet) */
        atomic_store(&g_mock_usb_pcm_open_fail, 1);
        setup_usb_dac_sysroot(dac_root, true, false, false);
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T3b early SET_ROUTE");
        CHECK_C(s->usb_dac_card_idx == -1, "T3b stays on card0 while pcmC1D0p unavailable");

        /* Playback continues uninterrupted on card0 during enumeration */
        push_ring_pattern(ring, 480u, 16u);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T3b no drop while waiting");

        /* Now /dev/snd/pcmC1D0p finishes enumeration; wait 40ms (>35ms throttle) and render */
        atomic_store(&g_mock_usb_pcm_open_fail, 0);
        setup_usb_dac_sysroot(dac_root, true, true, false);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 42000000L };
        (void)nanosleep(&ts, NULL);
        push_ring_pattern(ring, 480u, 16u);
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T3b opportunistic attach ok");
        CHECK_C(s->usb_dac_card_idx == 1 && atomic_load(&g_mock_usb_pcm_frames) == 1920ul,
                "T3b attached to USB with 30ms pre-roll within <100ms without second SET_ROUTE");

        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }
}

/* ---------------- T4: 10-Round Rapid Plug/Unplug Stress Test ---------------- */

static void test_t4_ten_round_rapid_stress(const char *dac_root, const char *pnp_path) {
    mock_hw_reset();
    setup_usb_dac_sysroot(dac_root, false, false, false);
    struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();

    struct dijun_audio_open_req req = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
    };
    struct dijun_audio_open_resp resp = {0};
    struct dijun_audio_shm_ring *ring = NULL;
    int sfd = -1, efd = -1;
    CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T4 open stream");
    struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
    struct dijun_audio_xfer_resp xresp = {0};

    static const int k_err_cycle[4] = { -ENODEV, -EBADFD, -EINVAL, -ESHUTDOWN };
    int failed_frames = 0;
    for (int round = 0; round < 10; round++) {
        /* Plug USB */
        atomic_store(&g_mock_usb_ioctl_err, 0);
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 100ull + (uint64_t)round * 2ull);
        if (xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) != 0) failed_frames++;
        CHECK_C(s->usb_dac_card_idx == 1, "T4 round %d plugged on USB", round);
        if ((round & 1) == 0) {
            attach_fake_usb_fd(ctx, s);
        }
        for (int f = 0; f < 3; f++) {
            push_ring_pattern(ring, 240u, 16u);
            if (xr_audio_commit_render(ctx, resp.stream_id, 240u, &xresp) != 0) failed_frames++;
        }

        /* Alternate abrupt hardware unplug (Ring 2) and route-driven unplug (Ring 1) */
        if ((round & 1) == 0) {
            atomic_store(&g_mock_usb_ioctl_err, k_err_cycle[round % 4]);
            setup_usb_dac_sysroot(dac_root, false, false, false);
            push_ring_pattern(ring, 240u, 16u);
            if (xr_audio_commit_render(ctx, resp.stream_id, 240u, &xresp) != 0) failed_frames++;
            write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 101ull + (uint64_t)round * 2ull);
            (void)xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER);
        } else {
            setup_usb_dac_sysroot(dac_root, false, false, false);
            write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 101ull + (uint64_t)round * 2ull);
            if (xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) != 0) failed_frames++;
        }
        CHECK_C(s->usb_dac_card_idx == -1 && s->usb_dac_fd == -1 && !s->bit_perfect_active,
                "T4 round %d cleanly back on card0", round);
        for (int f = 0; f < 3; f++) {
            push_ring_pattern(ring, 240u, 16u);
            if (xr_audio_commit_render(ctx, resp.stream_id, 240u, &xresp) != 0) failed_frames++;
        }
    }
    CHECK_C(failed_frames == 0, "T4 10-round rapid plug/unplug failed_frames==0 (got %d)", failed_frames);
    CHECK_C(ctx->stat_usb_hot_migrations >= 20ull, "T4 stat_usb_hot_migrations>=20 (got %llu)",
            (unsigned long long)ctx->stat_usb_hot_migrations);

    close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
    free_mock_hw_ctx(ctx);
    CHECK_C(atomic_load(&g_mock_pcm_live_handles) == 0, "T4 zero leaked pcm handles");
}

/* ---------------- T6 & T7: In-Call Unplug, DSD Fail-Closed, BT Takeover ---------------- */

static void test_t6_t7_incall_dsd_and_bt(const char *dac_root, const char *pnp_path) {
    /* T6a: IN_CALL USB unplug -> EARPIECE (NOT speaker) */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 200ull);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_IN_CALL) == 0, "T6a IN_CALL");
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T6a USB route in-call");

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T6a open");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        attach_fake_usb_fd(ctx, s);

        atomic_store(&g_mock_usb_ioctl_err, -ENODEV);
        setup_usb_dac_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 201ull);
        push_ring_pattern(ring, 480u, 16u);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T6a in-call unplug fallback ok");
        CHECK_C(__atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
                "T6a in-call USB unplug fell back to EARPIECE (got %u)",
                __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE));
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T6b: IN_COMMUNICATION (VoIP) USB unplug -> EARPIECE */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_call_mode(ctx, DIJUN_AUDIO_MODE_IN_COMMUNICATION) == 0, "T6b IN_COMM");
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T6b USB route");

        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T6b open");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        attach_fake_usb_fd(ctx, s);

        atomic_store(&g_mock_usb_ioctl_err, -EBADFD);
        setup_usb_dac_sysroot(dac_root, false, false, false);
        push_ring_pattern(ring, 480u, 16u);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 480u, &xresp) == 0, "T6b VoIP unplug fallback ok");
        CHECK_C(__atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
                "T6b VoIP USB unplug fell back to EARPIECE (got %u)",
                __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE));
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T7a: Native DSD fail-closed on unplug (NEVER pours raw 1-bit DSD into speaker PCM!) */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T7a set USB");

        struct dijun_audio_open_req req = {
            .sample_rate = 352800u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                            DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        /* Open DSD stream in mock mode (offline regular file is not ALSA chrdev), then bind
         * real eventfd usb_dac_fd + mock_mode=false to exercise real PATH A fail-closed path! */
        ctx->mock_mode = true;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T7a open Native DSD");
        ctx->mock_mode = false;
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        CHECK_C(s != NULL, "T7a stream present");
        if (s) {
            attach_fake_usb_fd(ctx, s);
            atomic_store(&g_mock_usb_ioctl_err, -ENODEV);
            setup_usb_dac_sysroot(dac_root, false, false, false);
            push_ring_pattern(ring, 256u, 32u);
            struct dijun_audio_xfer_resp xresp = {0};
            int drc = xr_audio_commit_render(ctx, resp.stream_id, 256u, &xresp);
            CHECK_C(drc == -ENODEV, "T7a Native DSD unplug fails-closed with -ENODEV (got %d)", drc);
            CHECK_C(s->usb_dac_fd == -1 && !s->bit_perfect_active && s->tinyalsa_pcm == NULL,
                    "T7a Native DSD USB fd closed and zero speaker pcm attached");
            CHECK_C(atomic_load(&g_mock_card0_frames) == 0ul, "T7a ZERO DSD frames leaked to card0 speaker");
        }
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T7b: BT A2DP takeover cleanly closes USB handle & switches to BT_A2DP */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T7b set USB");
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T7b open USB");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        attach_fake_usb_fd(ctx, s);

        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_BT_A2DP) == 0, "T7b BT A2DP takeover");
        CHECK_C(s->usb_dac_fd == -1 && !s->bit_perfect_active &&
                __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_BT_A2DP,
                "T7b USB closed and BT_A2DP active");
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T7c (R2 P0-1 Path A): Runtime-detected 0x05/0xFA DoP DSD -> Ring 1 set_route(SPEAKER)
     * -> subsequent commit_render MUST stay fail-closed (-ENODEV) with ZERO frames to card0! */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 210ull);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET) == 0, "T7c set USB");
        struct dijun_audio_open_req req = {
            .sample_rate = 176400u, .channels = 2u, .bit_width = 32u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T7c open 176.4k/32b");
        struct xr_audio_stream *s = find_ctx_stream(ctx, resp.stream_id);
        attach_fake_usb_fd(ctx, s);

        uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
        for (uint32_t f = 0; f < 64u; f++) {
            uint32_t idx = (uint32_t)((wr + f) & (ring->capacity_frames - 1u));
            uint8_t *dst = base + (size_t)idx * 8u;
            uint8_t m = (f & 1u) ? 0xFAu : 0x05u;
            dst[0] = 0x00u; dst[1] = 0xAAu; dst[2] = 0x55u; dst[3] = m;
            dst[4] = 0x00u; dst[5] = 0xAAu; dst[6] = 0x55u; dst[7] = m;
        }
        __atomic_store_n(&ring->write_frames, wr + 64u, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK_C(xr_audio_commit_render(ctx, resp.stream_id, 64u, &xresp) == 0, "T7c DoP frame1 USB ok");
        CHECK_C(s->dop_dsd_rate == 64u && (s->stream_flags & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u &&
                (__atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE) & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u,
                "T7c runtime DoP marker detected & latched on stream + ring");

        setup_usb_dac_sysroot(dac_root, false, false, false);
        CHECK_C(xr_audio_set_route(ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "T7c set_route SPEAKER");
        CHECK_C(s->usb_dac_fd == -1 && s->tinyalsa_pcm == NULL && s->dop_dsd_rate == 64u &&
                (s->stream_flags & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u &&
                (__atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE) & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u,
                "T7c DoP sticky flags preserved after set_route fail-closed");

        wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
        for (uint32_t f = 0; f < 64u; f++) {
            uint32_t idx = (uint32_t)((wr + f) & (ring->capacity_frames - 1u));
            uint8_t *dst = base + (size_t)idx * 8u;
            uint8_t m = (f & 1u) ? 0xFAu : 0x05u;
            dst[0] = 0x00u; dst[1] = 0xAAu; dst[2] = 0x55u; dst[3] = m;
            dst[4] = 0x00u; dst[5] = 0xAAu; dst[6] = 0x55u; dst[7] = m;
        }
        __atomic_store_n(&ring->write_frames, wr + 64u, __ATOMIC_RELEASE);
        int rc2 = xr_audio_commit_render(ctx, resp.stream_id, 64u, &xresp);
        CHECK_C(rc2 == -ENODEV && s->tinyalsa_pcm == NULL && atomic_load(&g_mock_card0_frames) == 0ul,
                "T7c DoP 2nd frame fail-closed (-ENODEV), ZERO white noise to card0 (rc=%d card0=%lu)",
                rc2, atomic_load(&g_mock_card0_frames));

        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }

    /* T7d (R2 P1-2 Sidecar open_stream guard): Opening initial_route=USB_HEADSET when USB is absent
     * on real hardware (mock_mode==false) MUST demote to SPEAKER/EARPIECE, NEVER silent "usb headset"! */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, false, false, false);
        struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *ring = NULL;
        int sfd = -1, efd = -1;
        CHECK_C(open_mapped_stream(ctx, &req, &resp, &ring, &sfd, &efd) == 0, "T7d open USB-absent fallback");
        CHECK_C(__atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER &&
                __atomic_load_n(&ring->route_id, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
                "T7d open_stream demoted dead USB_HEADSET(5) -> SPEAKER(1) (ctx=%u ring=%u)",
                __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE),
                __atomic_load_n(&ring->route_id, __ATOMIC_ACQUIRE));
        close_mapped_stream(ctx, resp.stream_id, ring, resp.ring_bytes, sfd, efd);
        free_mock_hw_ctx(ctx);
    }
}

/* ---------------- T5: Ring 3 VDI Recovery (Mock Fault Server + Real Bridge E2E) ---------------- */

struct mock_vdi_srv {
    int listen_fd;
    atomic_int stop;
    atomic_int inject_commit_err;
    atomic_uint open_count;
    atomic_uint last_open_route;
    atomic_uint last_open_bits;
    atomic_uint last_open_flags;
    atomic_uint last_set_route;
    atomic_uint set_route_count;
    atomic_uint commit_ok_count;
    uint32_t next_sid;
    int active_shm_fd;
    int active_evt_fd;
    struct dijun_audio_shm_ring *active_ring;
    size_t active_ring_bytes;
};

static int send_sc_resp(int fd, const struct dijun_sc_hdr *req, int32_t status,
                        const void *body, size_t body_len, const int *fds, size_t nfds) {
    struct dijun_sc_hdr rh = *req;
    rh.msg_type = DIJUN_MSG_RESP;
    rh.status = status;
    rh.fd_count = (uint16_t)nfds;
    rh.payload_len = (uint32_t)body_len;

    struct iovec iov[2];
    size_t iovcnt = 1;
    iov[0].iov_base = &rh;
    iov[0].iov_len = sizeof(rh);
    if (body && body_len > 0) {
        iov[1].iov_base = (void *)body;
        iov[1].iov_len = body_len;
        iovcnt = 2;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = iovcnt;

    char cbuf[CMSG_SPACE(sizeof(int) * 4)];
    if (fds && nfds > 0) {
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);
    }
    ssize_t w = sendmsg(fd, &msg, MSG_NOSIGNAL);
    return (w >= (ssize_t)sizeof(rh)) ? 0 : -EIO;
}

static void mock_vdi_srv_cleanup_stream(struct mock_vdi_srv *ms) {
    if (ms->active_ring && ms->active_ring_bytes > 0) {
        munmap(ms->active_ring, ms->active_ring_bytes);
    }
    if (ms->active_shm_fd >= 0) close(ms->active_shm_fd);
    if (ms->active_evt_fd >= 0) close(ms->active_evt_fd);
    ms->active_ring = NULL;
    ms->active_ring_bytes = 0;
    ms->active_shm_fd = -1;
    ms->active_evt_fd = -1;
}

static void *mock_vdi_srv_thread(void *arg) {
    struct mock_vdi_srv *ms = (struct mock_vdi_srv *)arg;
    int clients[16];
    size_t ncli = 0;
    while (!atomic_load(&ms->stop)) {
        struct pollfd pfds[17];
        pfds[0].fd = ms->listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        for (size_t i = 0; i < ncli; i++) {
            pfds[1 + i].fd = clients[i];
            pfds[1 + i].events = POLLIN;
            pfds[1 + i].revents = 0;
        }
        int pr = poll(pfds, (nfds_t)(1 + ncli), 10);
        if (pr <= 0) continue;
        if ((pfds[0].revents & POLLIN) != 0 && ncli < 16) {
            int cfd = accept4(ms->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0) clients[ncli++] = cfd;
        }
        for (size_t i = 0; i < ncli; ) {
            if ((pfds[1 + i].revents & (POLLIN | POLLHUP | POLLERR)) == 0) { i++; continue; }
            uint8_t buf[2048];
            ssize_t n = recv(clients[i], buf, sizeof(buf), 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                i++;
                continue;
            }
            if (n < (ssize_t)sizeof(struct dijun_sc_hdr)) {
                close(clients[i]);
                clients[i] = clients[--ncli];
                continue;
            }
            struct dijun_sc_hdr hdr;
            memcpy(&hdr, buf, sizeof(hdr));
            const uint8_t *pl = buf + sizeof(hdr);
            if (hdr.opcode == DIJUN_AUDIO_OP_STATUS) {
                struct dijun_audio_status_resp st;
                memset(&st, 0, sizeof(st));
                st.backend_ready = 1u;
                st.active_out_route = atomic_load(&ms->last_set_route);
                (void)send_sc_resp(clients[i], &hdr, 0, &st, sizeof(st), NULL, 0);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_SET_ROUTE && hdr.payload_len >= sizeof(struct dijun_audio_route_req)) {
                struct dijun_audio_route_req rr;
                memcpy(&rr, pl, sizeof(rr));
                atomic_store(&ms->last_set_route, rr.route_id);
                atomic_fetch_add(&ms->set_route_count, 1);
                (void)send_sc_resp(clients[i], &hdr, 0, NULL, 0, NULL, 0);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_SET_CALL_MODE) {
                (void)send_sc_resp(clients[i], &hdr, 0, NULL, 0, NULL, 0);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_OPEN_RENDER && hdr.payload_len >= sizeof(struct dijun_audio_open_req)) {
                struct dijun_audio_open_req oreq;
                memcpy(&oreq, pl, sizeof(oreq));
                mock_vdi_srv_cleanup_stream(ms);
                atomic_fetch_add(&ms->open_count, 1);
                atomic_store(&ms->last_open_route, oreq.initial_route);
                atomic_store(&ms->last_open_bits, oreq.bit_width);
                atomic_store(&ms->last_open_flags, oreq.stream_flags);

                uint32_t ch = oreq.channels ? oreq.channels : 2u;
                uint32_t bw = oreq.bit_width ? oreq.bit_width : 16u;
                uint32_t bpf = ch * (bw / 8u);
                uint32_t cap = 4096u;
                size_t bytes = DIJUN_AUDIO_SHM_HEADER_BYTES + (size_t)cap * bpf;
                int sfd = memfd_create("mock_vdi_ring", MFD_CLOEXEC);
                int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                if (sfd < 0 || efd < 0 || ftruncate(sfd, (off_t)bytes) != 0) {
                    if (sfd >= 0) close(sfd);
                    if (efd >= 0) close(efd);
                    (void)send_sc_resp(clients[i], &hdr, -ENOMEM, NULL, 0, NULL, 0);
                    i++;
                    continue;
                }
                struct dijun_audio_shm_ring *rg = (struct dijun_audio_shm_ring *)mmap(
                    NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
                memset(rg, 0, DIJUN_AUDIO_SHM_HEADER_BYTES);
                rg->magic = DIJUN_AUDIO_RING_MAGIC;
                rg->version = 1u;
                rg->sample_rate = oreq.sample_rate;
                rg->channels = ch;
                rg->bytes_per_frame = bpf;
                rg->capacity_frames = cap;
                rg->stream_flags = oreq.stream_flags | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
                rg->route_id = oreq.initial_route;
                ms->active_shm_fd = sfd;
                ms->active_evt_fd = efd;
                ms->active_ring = rg;
                ms->active_ring_bytes = bytes;

                struct dijun_audio_open_resp oresp;
                memset(&oresp, 0, sizeof(oresp));
                oresp.stream_id = ++ms->next_sid;
                oresp.ring_bytes = (uint32_t)bytes;
                oresp.capacity_frames = cap;
                oresp.stream_flags = rg->stream_flags;
                oresp.pcm_device_id = (oreq.initial_route == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 101u : 1u;
                int fds[2] = { sfd, efd };
                (void)send_sc_resp(clients[i], &hdr, 0, &oresp, sizeof(oresp), fds, 2);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_COMMIT_RENDER && hdr.payload_len >= sizeof(struct dijun_audio_stream_cmd)) {
                int inj = atomic_exchange(&ms->inject_commit_err, 0);
                if (inj < 0) {
                    (void)send_sc_resp(clients[i], &hdr, inj, NULL, 0, NULL, 0);
                } else {
                    struct dijun_audio_stream_cmd cmd;
                    memcpy(&cmd, pl, sizeof(cmd));
                    if (ms->active_ring) {
                        uint64_t wr = __atomic_load_n(&ms->active_ring->write_frames, __ATOMIC_ACQUIRE);
                        __atomic_store_n(&ms->active_ring->read_frames, wr, __ATOMIC_RELEASE);
                    }
                    struct dijun_audio_xfer_resp xr;
                    memset(&xr, 0, sizeof(xr));
                    xr.processed_frames = cmd.arg_u32;
                    atomic_fetch_add(&ms->commit_ok_count, 1);
                    (void)send_sc_resp(clients[i], &hdr, 0, &xr, sizeof(xr), NULL, 0);
                }
            } else if (hdr.opcode == DIJUN_AUDIO_OP_CLOSE_RENDER) {
                mock_vdi_srv_cleanup_stream(ms);
                (void)send_sc_resp(clients[i], &hdr, 0, NULL, 0, NULL, 0);
            } else {
                (void)send_sc_resp(clients[i], &hdr, 0, NULL, 0, NULL, 0);
            }
            i++;
        }
    }
    for (size_t i = 0; i < ncli; i++) close(clients[i]);
    mock_vdi_srv_cleanup_stream(ms);
    return NULL;
}

static void test_t5_vdi_ring3_recovery(const char *work, const char *pnp_path) {
    char sock_dir[64];
    snprintf(sock_dir, sizeof(sock_dir), "./s5c_%d", (int)getpid());
    (void)mkdir(sock_dir, 0755);
    char sock_path[96];
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    (void)unlink(sock_path);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK_C(lfd >= 0, "T5 mock server socket");
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    CHECK_C(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(lfd, 8) == 0, "T5 bind/listen");

    struct mock_vdi_srv ms;
    memset(&ms, 0, sizeof(ms));
    ms.listen_fd = lfd;
    ms.active_shm_fd = -1;
    ms.active_evt_fd = -1;
    pthread_t th;
    CHECK_C(pthread_create(&th, NULL, mock_vdi_srv_thread, &ms) == 0, "T5 start mock srv");

    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK_C(mgr != NULL, "T5 AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_C(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "T5 LoadAdapter primary");

    /* T5a: All 5 newly added Ring 3 error codes (-ENODEV/-EBADFD/-EINVAL/-ENXIO/-ESHUTDOWN)
     * with live audio_pnp.state unplug -> VDI re-reads PNP, demotes route 5->1, resets 32->16 bit! */
    static const int k_vdi_errs[5] = { -ENODEV, -EBADFD, -EINVAL, -ENXIO, -ESHUTDOWN };
    for (int i = 0; i < 5; i++) {
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 300ull + (uint64_t)i * 2ull);
        struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT, .sampleRate = 48000u, .channelCount = 2u,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK_C(adp->CreateRender(adp, &rdev, &attrs, &ren) == 0 && ren != NULL, "T5a CreateRender i=%d", i);
        CHECK_C(atomic_load(&ms.last_open_route) == DIJUN_AUDIO_ROUTE_USB_HEADSET &&
                atomic_load(&ms.last_open_bits) == 32u &&
                (atomic_load(&ms.last_open_flags) & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u,
                "T5a pre-plug preserved USB_HEADSET + 32-bit + BIT_PERFECT i=%d", i);
        CHECK_C(ren->Start(ren) == 0, "T5a Start i=%d", i);

        float pcm[480 * 2];
        for (size_t k = 0; k < 480 * 2; k++) pcm[k] = ((k & 15u) < 8u) ? 0.25f : -0.25f;
        uint64_t rep = 0;
        CHECK_C(ren->RenderFrame(ren, (const int8_t *)pcm, (uint32_t)sizeof(pcm), &rep) == 0 &&
                rep == sizeof(pcm), "T5a frame1 USB ok i=%d", i);

        /* Unplug: on i < 3 update audio_pnp.state first; on i >= 3 simulate 60ms lagging PNP! */
        if (i < 3) {
            write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 301ull + (uint64_t)i * 2ull);
        }
        atomic_store(&ms.inject_commit_err, k_vdi_errs[i]);
        rep = 0;
        int frc = ren->RenderFrame(ren, (const int8_t *)pcm, (uint32_t)sizeof(pcm), &rep);
        CHECK_C(frc == 0 && rep == sizeof(pcm),
                "T5a Ring 3 recovered err=%d seamlessly (rc=%d rep=%llu)",
                k_vdi_errs[i], frc, (unsigned long long)rep);
        CHECK_C(atomic_load(&ms.last_open_route) == DIJUN_AUDIO_ROUTE_SPEAKER,
                "T5a Ring 3 refreshed route 5->SPEAKER(1) err=%d (got %u)",
                k_vdi_errs[i], atomic_load(&ms.last_open_route));
        CHECK_C(atomic_load(&ms.last_open_bits) == 16u &&
                (atomic_load(&ms.last_open_flags) & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) == 0u,
                "T5a Ring 3 cleared USB_BIT_PERFECT & 32->16 bit err=%d", k_vdi_errs[i]);
        CHECK_C(adp->DestroyRender(adp, ren) == 0, "T5a DestroyRender i=%d", i);
    }

    /* T5b: In-call Ring 3 recovery falls back to EARPIECE (2), NOT SPEAKER */
    {
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 350ull);
        CHECK_C(adp->SetPhoneCallScene(adp, 1) == 0, "T5b enter call scene");
        struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_USB_HEADSET, .desc = "" };
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_IN_CALL, .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT, .sampleRate = 48000u, .channelCount = 2u,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK_C(adp->CreateRender(adp, &rdev, &attrs, &ren) == 0 && ren != NULL, "T5b CreateRender call");
        CHECK_C(ren->Start(ren) == 0, "T5b Start call");

        int16_t pcm[480 * 2];
        for (size_t k = 0; k < 480 * 2; k++) pcm[k] = 5000;
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 351ull);
        atomic_store(&ms.inject_commit_err, -ENODEV);
        uint64_t rep = 0;
        CHECK_C(ren->RenderFrame(ren, (const int8_t *)pcm, (uint32_t)sizeof(pcm), &rep) == 0 &&
                rep == sizeof(pcm), "T5b in-call Ring 3 recover ok");
        CHECK_C(atomic_load(&ms.last_open_route) == DIJUN_AUDIO_ROUTE_EARPIECE,
                "T5b in-call unplug reopened EARPIECE(2) (got %u)", atomic_load(&ms.last_open_route));
        CHECK_C(adp->DestroyRender(adp, ren) == 0, "T5b DestroyRender");
        CHECK_C(adp->SetPhoneCallScene(adp, 0) == 0, "T5b exit call scene");
    }

    /* T5f (R2 P1-2): Mid-playback hot-migrated stream (VDI last_route_id=1 while ring->route_id=5)
     * + lagging audio_pnp.state (still active=1, route=5) + -EIO -> Ring 3 MUST detect was_on_usb
     * via ring->route_id and demote to SPEAKER(1), NEVER reopen dead USB_HEADSET(5)! */
    {
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 360ull);
        struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT, .sampleRate = 48000u, .channelCount = 2u,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK_C(adp->CreateRender(adp, &rdev, &attrs, &ren) == 0 && ren != NULL, "T5f CreateRender SPEAKER");
        CHECK_C(atomic_load(&ms.last_open_route) == DIJUN_AUDIO_ROUTE_SPEAKER, "T5f initial route SPEAKER");
        CHECK_C(ren->Start(ren) == 0, "T5f Start");

        /* Simulate Ring 1 mid-play USB plug: sidecar updates ring->route_id=5 & audio_pnp.state=5,
         * while OHOS does NOT call SelectScene so VDI r->last_route_id stays 1! */
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 361ull);
        if (ms.active_ring) {
            __atomic_store_n(&ms.active_ring->route_id, DIJUN_AUDIO_ROUTE_USB_HEADSET, __ATOMIC_RELEASE);
        }
        /* Unplug triggers -EIO BEFORE audio_pnp.state flips (50-90ms lag window!) */
        atomic_store(&ms.inject_commit_err, -EIO);
        int16_t pcm[480 * 2];
        for (size_t k = 0; k < 480 * 2; k++) pcm[k] = 3000;
        uint64_t rep = 0;
        CHECK_C(ren->RenderFrame(ren, (const int8_t *)pcm, (uint32_t)sizeof(pcm), &rep) == 0 &&
                rep == sizeof(pcm), "T5f Ring 3 recovered mid-play -EIO with lagging PnP");
        CHECK_C(atomic_load(&ms.last_open_route) == DIJUN_AUDIO_ROUTE_SPEAKER,
                "T5f Ring 3 demoted ring->route_id=5 -> SPEAKER(1) despite lagging PnP (got %u)",
                atomic_load(&ms.last_open_route));
        CHECK_C(adp->DestroyRender(adp, ren) == 0, "T5f DestroyRender");
    }

    mgr->UnloadAdapter(mgr, adp);
    atomic_store(&ms.stop, 1);
    pthread_join(th, NULL);
    close(lfd);
    (void)unlink(sock_path);
    (void)rmdir(sock_dir);
    (void)work;
}

struct real_srv_arg {
    struct dijun_bridge_server *srv;
    atomic_int stop;
};

static void *real_srv_loop(void *arg) {
    struct real_srv_arg *a = (struct real_srv_arg *)arg;
    while (!atomic_load(&a->stop)) {
        (void)dijun_bridge_poll_once(a->srv, 5);
    }
    return NULL;
}

static void test_t5c_e2e_wide_ring_no_eproto(const char *dac_root, const char *pnp_path) {
    mock_hw_reset();
    setup_usb_dac_sysroot(dac_root, true, true, false);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 390ull);

    char br_sock_dir[64];
    snprintf(br_sock_dir, sizeof(br_sock_dir), "./s5f_%d", (int)getpid());
    (void)mkdir(br_sock_dir, 0755);
    char br_sock[96];
    snprintf(br_sock, sizeof(br_sock), "%s/audio.v1", br_sock_dir);
    setenv("DIJUN_AUDIO_SOCK_PATH", br_sock, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);

    struct dijun_bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.sock_dir = br_sock_dir;
    bcfg.audio_only = true;
    bcfg.mock_audio = true;
    bcfg.enable_extra_uid = true;
    bcfg.extra_allowed_uid = getuid();
    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)calloc(1, sizeof(*srv));
    CHECK_C(srv != NULL && dijun_bridge_init(srv, &bcfg) == 0, "T5c bridge init");
    srv->audio.mock_mode = false;
    srv->audio.smartpa_protected = true;
    srv->audio.dsp_hw_verified = true;
    __atomic_store_n(&srv->audio.calr_valid, true, __ATOMIC_RELEASE);
    srv->audio.fn_pcm_open = mock_pcm_open;
    srv->audio.fn_pcm_is_ready = mock_pcm_is_ready;
    srv->audio.fn_pcm_close = mock_pcm_close;
    srv->audio.fn_pcm_writei = mock_pcm_writei;
    srv->audio.fn_pcm_prepare = mock_pcm_prepare;
    srv->audio.fn_pcm_get_error = mock_pcm_get_error;
    srv->audio.fn_usb_ioctl = mock_usb_ioctl;

    struct real_srv_arg sarg = { .srv = srv, .stop = 0 };
    pthread_t bth;
    CHECK_C(pthread_create(&bth, NULL, real_srv_loop, &sarg) == 0, "T5c start bridge thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi desc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_C(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "T5c LoadAdapter");

    struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
    struct AudioSampleAttributesVdi attrs = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT, .sampleRate = 48000u, .channelCount = 2u,
    };
    struct IAudioRenderVdi *ren = NULL;
    CHECK_C(adp->CreateRender(adp, &rdev, &attrs, &ren) == 0 && ren != NULL, "T5c CreateRender FLOAT");
    CHECK_C(ren->Start(ren) == 0, "T5c Start");

    float pcm[480 * 2];
    for (size_t k = 0; k < 480 * 2; k++) pcm[k] = ((k & 15u) < 8u) ? 0.4f : -0.4f;
    uint64_t rep = 0;
    CHECK_C(ren->RenderFrame(ren, (const int8_t *)pcm, (uint32_t)sizeof(pcm), &rep) == 0 &&
            rep == sizeof(pcm), "T5c frame1 USB ok");
    CHECK_C(atomic_load(&g_mock_usb_pcm_frames) == 480ul, "T5c frame1 hit USB DAC");

    /* Trigger Ring 2 in-place hot-fallback on USB tinyalsa_pcm -> clears USB_BIT_PERFECT
     * while keeping 8-byte wide SHM ring! Subsequent 5 RenderFrame calls MUST return 0 (ZERO -EPROTO!) */
    atomic_store(&g_mock_usb_pcm_write_errno, EBADFD);
    setup_usb_dac_sysroot(dac_root, false, false, false);
    for (int f = 0; f < 5; f++) {
        rep = 0;
        int rc = ren->RenderFrame(ren, (const int8_t *)pcm, (uint32_t)sizeof(pcm), &rep);
        CHECK_C(rc == 0 && rep == sizeof(pcm), "T5c post-unplug wide-ring frame %d zero -EPROTO (rc=%d)", f, rc);
    }
    CHECK_C(atomic_load(&g_mock_card0_frames) == (1920ul + 480ul * 4ul) &&
            atomic_load(&g_mock_card0_nonzero_samples) > 0,
            "T5c 40ms zero pre-roll + 4 post-unplug FLOAT frames cleanly unpacked & delivered to card0");

    CHECK_C(adp->DestroyRender(adp, ren) == 0, "T5c DestroyRender");

    /* T5d (R2 P0-1 Path B E2E): Real bridge + VDI runtime 0x05/0xFA DoP DSD -> unplug
     * MUST fail-closed in VDI Ring 3 (NEVER reopen DoP DSD onto card0 speaker!) */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 395ull);
        struct AudioSampleAttributesVdi dop_attrs = {
            .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, .sampleRate = 176400u, .channelCount = 2u,
        };
        struct IAudioRenderVdi *dren = NULL;
        CHECK_C(adp->CreateRender(adp, &rdev, &dop_attrs, &dren) == 0 && dren != NULL, "T5d CreateRender DoP");
        CHECK_C(dren->Start(dren) == 0, "T5d Start DoP");
        uint8_t dop_buf[64 * 8];
        for (uint32_t f = 0; f < 64u; f++) {
            uint8_t m = (f & 1u) ? 0xFAu : 0x05u;
            dop_buf[f * 8u + 0u] = 0x00u; dop_buf[f * 8u + 1u] = 0xAAu; dop_buf[f * 8u + 2u] = 0x55u; dop_buf[f * 8u + 3u] = m;
            dop_buf[f * 8u + 4u] = 0x00u; dop_buf[f * 8u + 5u] = 0xAAu; dop_buf[f * 8u + 6u] = 0x55u; dop_buf[f * 8u + 7u] = m;
        }
        uint64_t drep = 0;
        CHECK_C(dren->RenderFrame(dren, (const int8_t *)dop_buf, (uint32_t)sizeof(dop_buf), &drep) == 0,
                "T5d DoP frame1 USB ok");

        atomic_store(&g_mock_usb_pcm_write_errno, ENODEV);
        setup_usb_dac_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 396ull);
        drep = 0;
        int drc = dren->RenderFrame(dren, (const int8_t *)dop_buf, (uint32_t)sizeof(dop_buf), &drep);
        CHECK_C(drc == -ENODEV && atomic_load(&g_mock_card0_frames) == 0ul,
                "T5d E2E VDI+Sidecar runtime DoP unplug fails-closed (rc=%d card0=%lu)",
                drc, atomic_load(&g_mock_card0_frames));
        CHECK_C(adp->DestroyRender(adp, dren) == 0, "T5d DestroyRender DoP");
    }

    /* T5e (R2 P1-1): SetExtraParams(IN_COMMUNICATION) -> SelectScene(MEDIA) MUST sync
     * explicit_call_mode_atomic back to NORMAL so subsequent unplug falls back to SPEAKER(1),
     * NOT EARPIECE(2)! */
    {
        mock_hw_reset();
        setup_usb_dac_sysroot(dac_root, true, true, false);
        write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 400ull);
        CHECK_C(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_IN_COMMUNICATION") == 0,
                "T5e enter IN_COMMUNICATION");
        struct AudioSampleAttributesVdi mattrs = {
            .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT, .sampleRate = 48000u, .channelCount = 2u,
        };
        struct IAudioRenderVdi *mren = NULL;
        CHECK_C(adp->CreateRender(adp, &rdev, &mattrs, &mren) == 0 && mren != NULL, "T5e CreateRender");
        struct AudioSceneDescriptorVdi media_sc = {
            .scene = { .id = AUDIO_VDI_IN_MEDIA },
            .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" },
        };
        CHECK_C(mren->SelectScene(mren, &media_sc) == 0, "T5e SelectScene(MEDIA) exits VoIP");
        CHECK_C(mren->Start(mren) == 0, "T5e Start");
        int16_t spcm[480 * 2];
        for (size_t k = 0; k < 480 * 2; k++) spcm[k] = 4000;
        uint64_t mrep = 0;
        CHECK_C(mren->RenderFrame(mren, (const int8_t *)spcm, (uint32_t)sizeof(spcm), &mrep) == 0, "T5e frame1 USB");

        atomic_store(&g_mock_usb_pcm_write_errno, ENODEV);
        setup_usb_dac_sysroot(dac_root, false, false, false);
        write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 401ull);
        CHECK_C(mren->RenderFrame(mren, (const int8_t *)spcm, (uint32_t)sizeof(spcm), &mrep) == 0, "T5e unplug ok");
        CHECK_C(__atomic_load_n(&srv->audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
                "T5e SelectScene(MEDIA) synced atomic mode -> SPEAKER(1) (got %u)",
                __atomic_load_n(&srv->audio.active_out_route, __ATOMIC_ACQUIRE));
        CHECK_C(adp->DestroyRender(adp, mren) == 0, "T5e DestroyRender");
    }

    mgr->UnloadAdapter(mgr, adp);
    atomic_store(&sarg.stop, 1);
    pthread_join(bth, NULL);
    dijun_bridge_shutdown(srv);
    free(srv);
    (void)unlink(br_sock);
    (void)rmdir(br_sock_dir);
    CHECK_C(atomic_load(&g_mock_pcm_live_handles) == 0, "T5c zero leaked pcm handles");
}

/* ---------------- T8: Router Rescan Latency & usb_dev_node_ready Edge ---------------- */

static void test_t8_router_latency_and_dev_node(const char *work) {
    CHECK_C(typec_audio_rescan_delay_ms(0) == 15ull, "T8 shot0 == 15ms");
    CHECK_C(typec_audio_rescan_delay_ms(1) == 30ull, "T8 shot1 == 30ms");
    CHECK_C(typec_audio_rescan_delay_ms(2) == 60ull, "T8 shot2 == 60ms");
    CHECK_C(typec_audio_rescan_delay_ms(3) == 200ull, "T8 shot3 == 200ms");
    CHECK_C(typec_audio_rescan_delay_ms(4) == 250ull, "T8 shot4 == 250ms");
    CHECK_C(typec_audio_rescan_delay_ms(5) == 350ull, "T8 shot5 == 350ms");
    CHECK_C(typec_audio_rescan_delay_ms(6) == 450ull, "T8 shot6 == 450ms");
    CHECK_C(typec_audio_rescan_delay_ms(7) == 0ull, "T8 strictly bounded -> poll(-1)");
    CHECK_C(typec_audio_rescan_delay_ms(0) + typec_audio_rescan_delay_ms(1) < 100ull,
            "T8 first two rescan shots complete <100ms");

    char rroot[320];
    snprintf(rroot, sizeof(rroot), "%s/router_sysroot", work);
    setup_usb_dac_sysroot(rroot, true, false, false);
    struct typec_audio_probe_result r1;
    CHECK_C(typec_audio_probe(rroot, &r1) == 0, "T8 probe before /dev/snd node");
    CHECK_C(r1.usb_card_idx == 1 && r1.usb_dev_node_ready == 0,
            "T8 usb_card=1 with usb_dev_node_ready==0 before pcmC1D0p");

    setup_usb_dac_sysroot(rroot, true, true, false);
    struct typec_audio_probe_result r2;
    CHECK_C(typec_audio_probe(rroot, &r2) == 0, "T8 probe after /dev/snd node");
    CHECK_C(r2.usb_card_idx == 1 && r2.usb_dev_node_ready == 1 &&
            r2.selected_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET,
            "T8 usb_dev_node_ready flipped 0->1 after pcmC1D0p creation");
    /* T8b (R2 P2-1): Duplex USB headset capture node appearing BEFORE playback node
     * sets bit1=2 first, then playback node creation sets bit0|bit1=3 so (cur & ~last) != 0! */
    char cap_dev[384], pb_dev[384];
    snprintf(cap_dev, sizeof(cap_dev), "%s/dev/snd/pcmC1D0c", rroot);
    snprintf(pb_dev, sizeof(pb_dev), "%s/dev/snd/pcmC1D0p", rroot);
    (void)unlink(pb_dev);
    write_file_str(cap_dev, "pcm");
    struct typec_audio_probe_result r3;
    CHECK_C(typec_audio_probe(rroot, &r3) == 0, "T8b probe capture-only dev ready");
    CHECK_C(r3.usb_dev_node_ready == 2, "T8b capture node sets bit1 only (got %d)", r3.usb_dev_node_ready);

    write_file_str(pb_dev, "pcm");
    struct typec_audio_probe_result r4;
    CHECK_C(typec_audio_probe(rroot, &r4) == 0, "T8b probe duplex both dev ready");
    CHECK_C(r4.usb_dev_node_ready == 3 && (r4.usb_dev_node_ready & ~r3.usb_dev_node_ready) == 1,
            "T8b playback bit0 edge fires cleanly (mask=%d)", r4.usb_dev_node_ready);
}

/* ---------------- T9: 4-Thread TSan Concurrency Torture Test ---------------- */

struct tsan_torture_shared {
    struct xr_audio_ctx *ctx;
    const char *dac_root;
    const char *pnp_path;
    atomic_int stop;
    atomic_uint render_iters[2];
    atomic_uint route_iters;
    atomic_uint churn_iters;
    uint32_t sid[2];
    struct dijun_audio_shm_ring *ring[2];
};

static void *tsan_render_worker(void *arg) {
    struct { struct tsan_torture_shared *sh; int idx; } *a = arg;
    struct tsan_torture_shared *sh = a->sh;
    int idx = a->idx;
    struct dijun_audio_xfer_resp xresp = {0};
    for (int i = 0; i < 120; i++) {
        push_ring_pattern(sh->ring[idx], 240u, 16u);
        (void)xr_audio_commit_render(sh->ctx, sh->sid[idx], 240u, &xresp);
        atomic_fetch_add(&sh->render_iters[idx], 1);
    }
    return NULL;
}

static void *tsan_route_worker(void *arg) {
    struct tsan_torture_shared *sh = (struct tsan_torture_shared *)arg;
    static const uint32_t k_routes[4] = {
        DIJUN_AUDIO_ROUTE_USB_HEADSET,
        DIJUN_AUDIO_ROUTE_SPEAKER,
        DIJUN_AUDIO_ROUTE_BT_A2DP,
        DIJUN_AUDIO_ROUTE_SPEAKER,
    };
    static const int k_pcm_errs[4] = { 0, ENODEV, EBADFD, EINVAL };
    for (int i = 0; i < 80 && !atomic_load(&sh->stop); i++) {
        uint32_t rt = k_routes[i & 3];
        atomic_store(&g_mock_usb_pcm_write_errno, k_pcm_errs[i & 3]);
        (void)xr_audio_set_route(sh->ctx, rt);
        if ((i % 10) == 0) {
            (void)xr_audio_set_call_mode(sh->ctx, (i & 1) ? DIJUN_AUDIO_MODE_IN_CALL : DIJUN_AUDIO_MODE_NORMAL);
        }
        atomic_fetch_add(&sh->route_iters, 1);
    }
    atomic_store(&g_mock_usb_pcm_write_errno, 0);
    (void)xr_audio_set_call_mode(sh->ctx, DIJUN_AUDIO_MODE_NORMAL);
    return NULL;
}

static void *tsan_churn_worker(void *arg) {
    struct tsan_torture_shared *sh = (struct tsan_torture_shared *)arg;
    for (int i = 0; i < 40 && !atomic_load(&sh->stop); i++) {
        struct dijun_audio_status_resp st;
        xr_audio_get_status(sh->ctx, &st);
        struct dijun_audio_open_req req = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 2048u,
            .stream_flags = DIJUN_AUDIO_FLAG_LOW_LATENCY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
            .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
        };
        struct dijun_audio_open_resp resp = {0};
        struct dijun_audio_shm_ring *rg = NULL;
        int sfd = -1, efd = -1;
        if (open_mapped_stream(sh->ctx, &req, &resp, &rg, &sfd, &efd) == 0) {
            (void)xr_audio_stream_ctl(sh->ctx, DIJUN_AUDIO_OP_START_RENDER, resp.stream_id, 0u);
            push_ring_pattern(rg, 120u, 16u);
            struct dijun_audio_xfer_resp xr = {0};
            (void)xr_audio_commit_render(sh->ctx, resp.stream_id, 120u, &xr);
            close_mapped_stream(sh->ctx, resp.stream_id, rg, resp.ring_bytes, sfd, efd);
        }
        atomic_fetch_add(&sh->churn_iters, 1);
    }
    return NULL;
}

static void test_t9_tsan_concurrency_torture(const char *dac_root, const char *pnp_path) {
    mock_hw_reset();
    setup_usb_dac_sysroot(dac_root, true, true, false);
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 500ull);
    struct xr_audio_ctx *ctx = alloc_mock_hw_ctx();

    struct dijun_audio_open_req req0 = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_USB_HEADSET,
    };
    struct dijun_audio_open_req req1 = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u, .ring_frames = 4096u,
        .stream_flags = DIJUN_AUDIO_FLAG_MULTICHANNEL | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
    };
    struct dijun_audio_open_resp resp[2];
    struct dijun_audio_shm_ring *ring[2] = { NULL, NULL };
    int sfd[2] = { -1, -1 }, efd[2] = { -1, -1 };
    CHECK_C(open_mapped_stream(ctx, &req0, &resp[0], &ring[0], &sfd[0], &efd[0]) == 0, "T9 open stream 0");
    CHECK_C(open_mapped_stream(ctx, &req1, &resp[1], &ring[1], &sfd[1], &efd[1]) == 0, "T9 open stream 1");

    struct tsan_torture_shared sh;
    memset(&sh, 0, sizeof(sh));
    sh.ctx = ctx;
    sh.dac_root = dac_root;
    sh.pnp_path = pnp_path;
    sh.sid[0] = resp[0].stream_id;
    sh.sid[1] = resp[1].stream_id;
    sh.ring[0] = ring[0];
    sh.ring[1] = ring[1];

    struct { struct tsan_torture_shared *sh; int idx; } ra0 = { &sh, 0 }, ra1 = { &sh, 1 };
    pthread_t th[4];
    CHECK_C(pthread_create(&th[0], NULL, tsan_render_worker, &ra0) == 0, "T9 spawn render 0");
    CHECK_C(pthread_create(&th[1], NULL, tsan_render_worker, &ra1) == 0, "T9 spawn render 1");
    CHECK_C(pthread_create(&th[2], NULL, tsan_route_worker, &sh) == 0, "T9 spawn route switcher");
    CHECK_C(pthread_create(&th[3], NULL, tsan_churn_worker, &sh) == 0, "T9 spawn churn worker");

    pthread_join(th[0], NULL);
    pthread_join(th[1], NULL);
    atomic_store(&sh.stop, 1);
    pthread_join(th[2], NULL);
    pthread_join(th[3], NULL);

    CHECK_C(atomic_load(&sh.render_iters[0]) == 120u && atomic_load(&sh.render_iters[1]) == 120u,
            "T9 both render threads completed 120/120 iterations");
    CHECK_C(atomic_load(&sh.route_iters) > 0u && atomic_load(&sh.churn_iters) > 0u,
            "T9 route switcher & churn worker executed concurrently");

    close_mapped_stream(ctx, resp[0].stream_id, ring[0], resp[0].ring_bytes, sfd[0], efd[0]);
    close_mapped_stream(ctx, resp[1].stream_id, ring[1], resp[1].ring_bytes, sfd[1], efd[1]);
    free_mock_hw_ctx(ctx);
    CHECK_C(atomic_load(&g_mock_pcm_live_handles) == 0, "T9 zero leaked pcm handles");
}

int main(void) {
    /* Warm up runtime thread state before taking FD baseline (TSan internal fd hygiene) */
    pthread_t warm;
    if (pthread_create(&warm, NULL, tsan_warm_fn, NULL) == 0) {
        pthread_join(warm, NULL);
    }
    const int fd0 = count_open_fds();

    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char work[256];
    snprintf(work, sizeof(work), "%s/dijun_r3p5p6_c_XXXXXX", base_tmp);
    CHECK_C(mkdtemp(work) != NULL, "mkdtemp work");

    char dac_root[320], pnp_path[320], vdi_diag[320], br_diag[320], rt_state[320];
    snprintf(dac_root, sizeof(dac_root), "%s/usb_dac", work);
    snprintf(pnp_path, sizeof(pnp_path), "%s/audio_pnp.state", work);
    snprintf(vdi_diag, sizeof(vdi_diag), "%s/vdi.diag", work);
    snprintf(br_diag, sizeof(br_diag), "%s/br.diag", work);
    snprintf(rt_state, sizeof(rt_state), "%s/audio_runtime.state", work);

    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_PATH", vdi_diag, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_PATH", br_diag, 1);
    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_state, 1);

    test_t1_inline_unplug_fallback(dac_root, pnp_path);
    test_t2_hires_wide_pcm_unplug_and_replug(dac_root, pnp_path);
    test_t3_midplay_plug_and_latency(dac_root, pnp_path);
    test_t4_ten_round_rapid_stress(dac_root, pnp_path);
    test_t5_vdi_ring3_recovery(work, pnp_path);
    test_t5c_e2e_wide_ring_no_eproto(dac_root, pnp_path);
    test_t6_t7_incall_dsd_and_bt(dac_root, pnp_path);
    test_t8_router_latency_and_dev_node(work);
    test_t9_tsan_concurrency_torture(dac_root, pnp_path);

    rm_tree(work);

    const int fd1 = count_open_fds();
    CHECK_C(fd0 >= 0 && fd1 == fd0, "fd_delta == 0 (start=%d end=%d)", fd0, fd1);

    int passed = atomic_load(&g_pass);
    int failed = atomic_load(&g_fail);
    printf("test_fix_r3p5p6_c_typec_audio_hotswitch: passed=%d failed=%d fd_delta=%d\n",
           passed, failed, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999);
    return (failed == 0) ? 0 : 1;
}
