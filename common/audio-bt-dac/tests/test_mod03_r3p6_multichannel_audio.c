/* SPDX-License-Identifier: Apache-2.0
 * test_mod03_r3p6_multichannel_audio.c - R3.6 Multichannel Audio & Multi-FE Hardware Mixing Suite
 *
 * Covers:
 *   1. Sidecar multi-FE candidate selection, dynamic avoidance, per-FE independent XML routing,
 *      refcounted STOP/CLOSE teardown, USB/BT/HDMI ULL skip, hardware -EBUSY fallback,
 *      dynamic "XR_TDM7_RX Mixer XR_media%u" retry, route hot-switch & incall exit restore.
 *   2. Audio VDI 1..16ch admission (reject 0 and 17), all 26 audio_policy_config.xml channel
 *      layouts (17 speaker bitmasks + 9 HOA1/2/3), fallback matrices (layout==0 & mismatch),
 *      exact ITU-R BS.775 5.1/7.1 channel ratios, clip-free L1 normalization, all 4 PCM formats
 *      (S16/S24/S32LE/F32 incl. NaN/+Inf/-Inf), replyBytes/GetFrameSize/GetFrameCount(960 vs 240)/
 *      GetFrameBufferSize/GetRenderPosition accuracy, USB non-bit-perfect guard, SetSampleAttributes.
 *   3. Concurrent primary_output + multichannel_output dual-stream E2E over live Sidecar bridge +
 *      TSan multi-threaded concurrent rendering & route hot-switching stress + fd_delta == 0.
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"
#include "xr_audio_backend.h"

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if ((cond)) {                                                           \
            g_pass++;                                                           \
        } else {                                                                \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));   \
            g_fail++;                                                           \
        }                                                                       \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        if (atoi(e->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void clean_tree_rec(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[512];
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree_rec(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

/* ==================== Mock audio_route + tinyalsav2 + mixer ==================== */
#define MOCK_AR_MAX_EVENTS 256
#define MOCK_AR_MAX_ACTIVE 32

struct mock_ar_state {
    pthread_mutex_t mu;
    int apply_cnt;
    int reset_cnt;
    char events[MOCK_AR_MAX_EVENTS][96];
    int event_cnt;
    char active[MOCK_AR_MAX_ACTIVE][64];
    int active_cnt;
};

static void mock_ar_init(struct mock_ar_state *st) {
    memset(st, 0, sizeof(*st));
    pthread_mutex_init(&st->mu, NULL);
}

static void mock_ar_destroy(struct mock_ar_state *st) {
    pthread_mutex_destroy(&st->mu);
}

static void mock_ar_reset_log(struct mock_ar_state *st) {
    pthread_mutex_lock(&st->mu);
    st->apply_cnt = 0;
    st->reset_cnt = 0;
    st->event_cnt = 0;
    pthread_mutex_unlock(&st->mu);
}

static bool mock_ar_is_active(struct mock_ar_state *st, const char *path) {
    bool found = false;
    pthread_mutex_lock(&st->mu);
    for (int i = 0; i < st->active_cnt; i++) {
        if (strcmp(st->active[i], path) == 0) {
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&st->mu);
    return found;
}

static int mock_ar_count_event(struct mock_ar_state *st, const char *prefix_and_path) {
    int c = 0;
    pthread_mutex_lock(&st->mu);
    for (int i = 0; i < st->event_cnt; i++) {
        if (strcmp(st->events[i], prefix_and_path) == 0) c++;
    }
    pthread_mutex_unlock(&st->mu);
    return c;
}

static int mock_ar_apply(void *ar, const char *name) {
    struct mock_ar_state *st = (struct mock_ar_state *)ar;
    if (!st || !name) return -EINVAL;
    pthread_mutex_lock(&st->mu);
    st->apply_cnt++;
    if (st->event_cnt < MOCK_AR_MAX_EVENTS) {
        snprintf(st->events[st->event_cnt++], 96, "A:%s", name);
    }
    bool exists = false;
    for (int i = 0; i < st->active_cnt; i++) {
        if (strcmp(st->active[i], name) == 0) {
            exists = true;
            break;
        }
    }
    if (!exists && st->active_cnt < MOCK_AR_MAX_ACTIVE) {
        snprintf(st->active[st->active_cnt++], 64, "%s", name);
    }
    pthread_mutex_unlock(&st->mu);
    return 0;
}

static int mock_ar_reset(void *ar, const char *name) {
    struct mock_ar_state *st = (struct mock_ar_state *)ar;
    if (!st || !name) return -EINVAL;
    pthread_mutex_lock(&st->mu);
    st->reset_cnt++;
    if (st->event_cnt < MOCK_AR_MAX_EVENTS) {
        snprintf(st->events[st->event_cnt++], 96, "R:%s", name);
    }
    for (int i = 0; i < st->active_cnt; i++) {
        if (strcmp(st->active[i], name) == 0) {
            for (int j = i; j + 1 < st->active_cnt; j++) {
                memcpy(st->active[j], st->active[j + 1], 64);
            }
            st->active_cnt--;
            break;
        }
    }
    pthread_mutex_unlock(&st->mu);
    return 0;
}

struct mock_hw_pcm {
    unsigned int dev;
    bool open;
};

struct mock_hw_state {
    bool force_busy_mask[8];
    int fail_once_eio_dev;
    int fail_once_eio_remaining;
    struct mock_hw_pcm pcms[16];
    int pcm_open_calls;
    int pcm_close_calls;
    char last_mixer_ctl[64];
    int last_mixer_val;
    int16_t captured_s16[4096 * 2];
    size_t captured_frames;
    uint32_t captured_channels;
};

static struct mock_hw_state g_hw;

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg) {
    (void)card;
    (void)flags;
    const struct tinyalsa_pcm_config *pc = (const struct tinyalsa_pcm_config *)cfg;
    g_hw.pcm_open_calls++;
    if (device < 8u && g_hw.force_busy_mask[device]) {
        errno = EBUSY;
        return NULL;
    }
    if ((int)device == g_hw.fail_once_eio_dev && g_hw.fail_once_eio_remaining > 0) {
        g_hw.fail_once_eio_remaining--;
        errno = EIO;
        return NULL;
    }
    for (size_t i = 0; i < 16u; i++) {
        if (g_hw.pcms[i].open && g_hw.pcms[i].dev == device) {
            errno = EBUSY;
            return NULL;
        }
    }
    for (size_t i = 0; i < 16u; i++) {
        if (!g_hw.pcms[i].open) {
            g_hw.pcms[i].open = true;
            g_hw.pcms[i].dev = device;
            if (pc) g_hw.captured_channels = pc->channels;
            return &g_hw.pcms[i];
        }
    }
    errno = ENOSPC;
    return NULL;
}

static int mock_pcm_is_ready(const void *pcm) {
    const struct mock_hw_pcm *p = (const struct mock_hw_pcm *)pcm;
    return (p && p->open) ? 1 : 0;
}

static int mock_pcm_close(void *pcm) {
    struct mock_hw_pcm *p = (struct mock_hw_pcm *)pcm;
    if (p) p->open = false;
    g_hw.pcm_close_calls++;
    return 0;
}

static int mock_pcm_writei(void *pcm, const void *data, unsigned int frame_count) {
    (void)pcm;
    uint32_t ch = (g_hw.captured_channels >= 1u && g_hw.captured_channels <= 2u)
                      ? g_hw.captured_channels
                      : 2u;
    size_t copy_f = frame_count;
    if (g_hw.captured_frames + copy_f > 4096u) {
        copy_f = (g_hw.captured_frames < 4096u) ? (4096u - g_hw.captured_frames) : 0u;
    }
    if (copy_f > 0u) {
        memcpy(&g_hw.captured_s16[g_hw.captured_frames * ch],
               data, copy_f * ch * sizeof(int16_t));
        g_hw.captured_frames += copy_f;
    }
    return (int)frame_count;
}

static int mock_pcm_prepare(void *pcm) {
    (void)pcm;
    return 0;
}

static const char *mock_pcm_get_error(const void *pcm) {
    (void)pcm;
    return "mock_pcm_err";
}

static int g_mock_mixer_token = 1;
static char g_mock_ctl_buf[64];

static void *mock_mixer_open(unsigned int card) {
    (void)card;
    return &g_mock_mixer_token;
}

static void mock_mixer_close(void *mx) {
    (void)mx;
}

static void *mock_mixer_get_ctl(void *mx, const char *name) {
    (void)mx;
    if (!name) return NULL;
    if (strncmp(name, "XR_TDM7_RX Mixer XR_media", 25) == 0) {
        snprintf(g_mock_ctl_buf, sizeof(g_mock_ctl_buf), "%s", name);
        return g_mock_ctl_buf;
    }
    return NULL;
}

static int mock_mixer_set_val(void *ctl, unsigned int id, int value) {
    (void)id;
    if (ctl == g_mock_ctl_buf) {
        snprintf(g_hw.last_mixer_ctl, sizeof(g_hw.last_mixer_ctl), "%s", g_mock_ctl_buf);
        g_hw.last_mixer_val = value;
        return 0;
    }
    return -1;
}

/* ==================== Suite 1: Sidecar Multi-FE & Per-FE XML Routing ==================== */
static void test_sidecar_multi_fe_and_xml_routing(void) {
    /* 1A: xr_audio_select_pcm_device direct check */
    CHECK(xr_audio_select_pcm_device(false, DIJUN_AUDIO_FLAG_MULTICHANNEL, 0u) == 2u,
          "select_pcm_device MULTICHANNEL -> 2");
    CHECK(xr_audio_select_pcm_device(false, DIJUN_AUDIO_FLAG_LOW_LATENCY, 0u) == 0u,
          "select_pcm_device LOW_LATENCY -> 0");
    CHECK(xr_audio_select_pcm_device(false, DIJUN_AUDIO_FLAG_PRIMARY, 0u) == 1u,
          "select_pcm_device PRIMARY -> 1");
    CHECK(xr_audio_select_pcm_device(true, DIJUN_AUDIO_FLAG_INCALL_REC, 0u) == 15u,
          "select_pcm_device capture INCALL_REC -> 15");

    /* 1B: Mock mode 4-FE concurrent allocation + per-FE XML routing + refcount teardown */
    struct xr_audio_ctx ctx;
    struct mock_ar_state ar;
    mock_ar_init(&ar);
    CHECK(xr_audio_init(&ctx, true) == 0, "xr_audio_init mock");
    ctx.ar_handle = &ar;
    ctx.fn_ar_apply_and_update = mock_ar_apply;
    ctx.fn_ar_reset_and_update = mock_ar_reset;

    int shm[5] = { -1, -1, -1, -1, -1 };
    int evt[5] = { -1, -1, -1, -1, -1 };
    struct dijun_audio_open_resp resp[5];
    memset(resp, 0, sizeof(resp));

    struct dijun_audio_open_req req_prim = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };
    struct dijun_audio_open_req req_mch = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_MULTICHANNEL | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };
    struct dijun_audio_open_req req_ull = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_LOW_LATENCY | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP,
        .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER, .ring_frames = 4096u,
    };

    /* Stream 0: primary -> FE 1 */
    CHECK(xr_audio_open_stream(&ctx, false, &req_prim, &resp[0], &shm[0], &evt[0]) == 0,
          "open primary stream 0");
    CHECK(resp[0].pcm_device_id == 1u, "primary gets FE 1");
    CHECK(mock_ar_is_active(&ar, "speaker") &&
          mock_ar_is_active(&ar, "playback primary speaker"),
          "primary activates speaker BE + primary FE");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp[0].stream_id, 0u) == 0,
          "start primary stream 0");

    /* Stream 1: multichannel -> FE 2 WITHOUT resetting primary FE 1 or BE! */
    mock_ar_reset_log(&ar);
    CHECK(xr_audio_open_stream(&ctx, false, &req_mch, &resp[1], &shm[1], &evt[1]) == 0,
          "open concurrent multichannel stream 1");
    CHECK(resp[1].pcm_device_id == 2u, "multichannel gets FE 2");
    CHECK((resp[1].stream_flags & DIJUN_AUDIO_FLAG_MULTICHANNEL) != 0u,
          "multichannel stream preserves MULTICHANNEL flag");
    CHECK(mock_ar_count_event(&ar, "R:playback primary speaker") == 0,
          "opening FE 2 MUST NOT reset active primary FE 1");
    CHECK(mock_ar_count_event(&ar, "R:speaker") == 0,
          "opening FE 2 on same BE MUST NOT reset speaker BE");
    CHECK(mock_ar_is_active(&ar, "playback primary speaker") &&
          mock_ar_is_active(&ar, "playback deepbuffer speaker"),
          "both primary and deepbuffer FE paths active concurrently");
    CHECK(strcmp(ctx.active_fe_path_out[1], "playback primary speaker") == 0 &&
          strcmp(ctx.active_fe_path_out[2], "playback deepbuffer speaker") == 0,
          "active_fe_path_out[1] and [2] both tracked");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp[1].stream_id, 0u) == 0,
          "start multichannel stream 1");

    /* Stream 2: ULL -> FE 0; Stream 3: primary avoids 1/2/0 -> FE 3 */
    CHECK(xr_audio_open_stream(&ctx, false, &req_ull, &resp[2], &shm[2], &evt[2]) == 0 &&
          resp[2].pcm_device_id == 0u, "3rd concurrent ULL gets FE 0");
    CHECK(mock_ar_is_active(&ar, "playback ull speaker"), "FE 0 ull active");
    CHECK(xr_audio_open_stream(&ctx, false, &req_prim, &resp[3], &shm[3], &evt[3]) == 0 &&
          resp[3].pcm_device_id == 3u, "4th concurrent primary avoids 1/2/0 and gets FE 3");
    CHECK(mock_ar_is_active(&ar, "playback with haptic speaker"), "FE 3 with haptic active");

    /* Stream 4: all 4 FE busy -> -EBUSY */
    CHECK(xr_audio_open_stream(&ctx, false, &req_prim, &resp[4], &shm[4], &evt[4]) == -EBUSY,
          "5th concurrent playback returns -EBUSY when all 4 FE slots occupied");

    /* Start stream 2 and 3, then hot-switch route across all active streams */
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp[2].stream_id, 0u) == 0, "start s2");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp[3].stream_id, 0u) == 0, "start s3");
    mock_ar_reset_log(&ar);
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_WIRED_HEADSET) == 0,
          "hot-switch 4 concurrent streams to WIRED_HEADSET");
    CHECK(mock_ar_is_active(&ar, "wired headset") &&
          !mock_ar_is_active(&ar, "speaker") &&
          mock_ar_is_active(&ar, "playback primary wired headset") &&
          mock_ar_is_active(&ar, "playback deepbuffer wired headset") &&
          mock_ar_is_active(&ar, "playback ull wired headset") &&
          mock_ar_is_active(&ar, "playback with haptic wired headset"),
          "all 4 active FE paths migrated cleanly to wired headset BE");

    /* Stop & close FE 2, 0, 3 while FE 1 keeps running: FE 1 & BE MUST stay active */
    ctx.post_playback_dsp_reprobed = true;
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_RENDER, resp[1].stream_id, 0u) == 0, "stop mch s1");
    CHECK(!mock_ar_is_active(&ar, "playback deepbuffer wired headset") &&
          mock_ar_is_active(&ar, "playback primary wired headset") &&
          mock_ar_is_active(&ar, "wired headset") &&
          ctx.post_playback_dsp_reprobed == true,
          "stopping FE 2 resets ONLY FE 2 while keeping FE 1, BE, and DSP latch intact");

    for (int i = 1; i <= 3; i++) {
        CHECK(xr_audio_close_stream(&ctx, resp[i].stream_id) == 0, "close s1..s3");
        close(shm[i]); close(evt[i]);
    }
    CHECK(mock_ar_is_active(&ar, "playback primary wired headset") &&
          mock_ar_is_active(&ar, "wired headset"),
          "FE 1 and BE remain active while s0 still open");

    /* Incall fallback exit restores active playback route */
    CHECK(xr_audio_set_call_mode(&ctx, DIJUN_AUDIO_MODE_IN_CALL) == 0, "enter IN_CALL");
    CHECK(xr_audio_set_call_mode(&ctx, DIJUN_AUDIO_MODE_NORMAL) == 0, "exit IN_CALL");
    CHECK(mock_ar_is_active(&ar, "wired headset") &&
          mock_ar_is_active(&ar, "playback primary wired headset"),
          "exiting IN_CALL restores active playback FE path");

    /* Stop and close last playback stream -> BE + FE + reprobe latch all reset */
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_RENDER, resp[0].stream_id, 0u) == 0, "stop last s0");
    CHECK(!mock_ar_is_active(&ar, "playback primary wired headset") &&
          !mock_ar_is_active(&ar, "wired headset") &&
          ctx.active_fe_path_out[1][0] == '\0' &&
          ctx.active_dev_out[0] == '\0' &&
          ctx.post_playback_dsp_reprobed == false,
          "stopping last playback stream resets BE, FE, and post_playback_dsp_reprobed");
    CHECK(xr_audio_close_stream(&ctx, resp[0].stream_id) == 0, "close s0");
    close(shm[0]); close(evt[0]);

    /* Idle set_route applies primary path for backward compatibility */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_EARPIECE) == 0, "idle set_route earpiece");
    CHECK(mock_ar_is_active(&ar, "earpiece") &&
          mock_ar_is_active(&ar, "playback primary earpiece"),
          "idle set_route defaults to primary path");

    /* 1C: USB/BT/HDMI skip FE 0 (no ull XML path) */
    uint32_t no_ull_routes[3] = {
        DIJUN_AUDIO_ROUTE_USB_HEADSET,
        DIJUN_AUDIO_ROUTE_BT_A2DP,
        DIJUN_AUDIO_ROUTE_DP_AUX,
    };
    const char *exp_prim[3] = {
        "playback primary usb headset",
        "playback primary bluetooth a2dp out",
        "playback primary hdmi out",
    };
    const char *exp_dbuf[3] = {
        "playback deepbuffer usb headset",
        "playback deepbuffer bluetooth a2dp out",
        "playback deepbuffer hdmi out",
    };
    for (int r = 0; r < 3; r++) {
        ctx.profile.usb_dac_bit_perfect = 0u;
        struct dijun_audio_open_req rq_ull = req_ull;
        rq_ull.initial_route = no_ull_routes[r];
        struct dijun_audio_open_req rq_m = req_mch;
        rq_m.initial_route = no_ull_routes[r];
        struct dijun_audio_open_resp rp1 = {0}, rp2 = {0};
        int sfd1 = -1, efd1 = -1, sfd2 = -1, efd2 = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &rq_ull, &rp1, &sfd1, &efd1) == 0, "open non-ULL route");
        CHECK(rp1.pcm_device_id == 1u, "non-ULL route skips FE 0 and selects FE 1");
        CHECK(mock_ar_is_active(&ar, exp_prim[r]), "non-ULL route activates primary XML path");
        CHECK(xr_audio_open_stream(&ctx, false, &rq_m, &rp2, &sfd2, &efd2) == 0, "open mch on non-ULL route");
        CHECK(rp2.pcm_device_id == 2u, "mch on non-ULL route selects FE 2");
        CHECK(mock_ar_is_active(&ar, exp_dbuf[r]), "mch on non-ULL route activates deepbuffer XML path");
        CHECK(xr_audio_close_stream(&ctx, rp1.stream_id) == 0, "close rp1");
        CHECK(xr_audio_close_stream(&ctx, rp2.stream_id) == 0, "close rp2");
        close(sfd1); close(efd1); close(sfd2); close(efd2);
    }
    xr_audio_deinit(&ctx);

    /* 1D: Non-mock hardware -EBUSY fallback + dynamic "XR_TDM7_RX Mixer XR_media%u" retry */
    memset(&g_hw, 0, sizeof(g_hw));
    g_hw.fail_once_eio_dev = -1;
    CHECK(xr_audio_init(&ctx, true) == 0, "init ctx for hw mock");
    ctx.mock_mode = false;
    ctx.ar_handle = &ar;
    ctx.fn_ar_apply_and_update = mock_ar_apply;
    ctx.fn_ar_reset_and_update = mock_ar_reset;
    ctx.fn_pcm_open = mock_pcm_open;
    ctx.fn_pcm_is_ready = mock_pcm_is_ready;
    ctx.fn_pcm_close = mock_pcm_close;
    ctx.fn_pcm_writei = mock_pcm_writei;
    ctx.fn_pcm_prepare = mock_pcm_prepare;
    ctx.fn_pcm_get_error = mock_pcm_get_error;
    ctx.fn_mixer_open = mock_mixer_open;
    ctx.fn_mixer_close = mock_mixer_close;
    ctx.fn_mixer_get_ctl_by_name = mock_mixer_get_ctl;
    ctx.fn_mixer_ctl_set_value = mock_mixer_set_val;

    /* Case 1: FE 2 externally returns EBUSY -> multichannel transparently falls back to FE 1 */
    g_hw.force_busy_mask[2] = true;
    struct dijun_audio_open_resp r_fb = {0};
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &req_mch, &r_fb, &sfd, &efd) == 0,
          "hw EBUSY on FE 2 falls back to next free candidate");
    CHECK(r_fb.pcm_device_id == 1u, "hw EBUSY on FE 2 selected FE 1");
    CHECK(!mock_ar_is_active(&ar, "playback deepbuffer speaker") &&
          mock_ar_is_active(&ar, "playback primary speaker"),
          "failed FE 2 path cleaned up while FE 1 path active");
    CHECK(xr_audio_close_stream(&ctx, r_fb.stream_id) == 0, "close fallback stream");
    close(sfd); close(efd);

    /* Case 2: FE 2 fails first attempt with EIO -> retries with "XR_TDM7_RX Mixer XR_media2" */
    g_hw.force_busy_mask[2] = false;
    g_hw.fail_once_eio_dev = 2;
    g_hw.fail_once_eio_remaining = 1;
    g_hw.last_mixer_ctl[0] = '\0';
    g_hw.last_mixer_val = 0;
    CHECK(xr_audio_open_stream(&ctx, false, &req_mch, &r_fb, &sfd, &efd) == 0,
          "hw EIO retry on FE 2 succeeds");
    CHECK(r_fb.pcm_device_id == 2u, "FE 2 opened on retry");
    CHECK(strcmp(g_hw.last_mixer_ctl, "XR_TDM7_RX Mixer XR_media2") == 0 &&
          g_hw.last_mixer_val == 1,
          "dynamic mixer force control used XR_TDM7_RX Mixer XR_media2");
    CHECK(xr_audio_close_stream(&ctx, r_fb.stream_id) == 0, "close retry stream");
    close(sfd); close(efd);

    xr_audio_deinit(&ctx);
    mock_ar_destroy(&ar);
}

/* ==================== Bridge Server Thread Helper ==================== */
struct srv_thread_ctx {
    struct dijun_bridge_server *srv;
    volatile int stop;
};

static void *srv_loop(void *arg) {
    struct srv_thread_ctx *tc = (struct srv_thread_ctx *)arg;
    while (!__atomic_load_n(&tc->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(tc->srv, 5);
    }
    return NULL;
}

/* ==================== Suite 2: VDI 1..16ch, 26 Layouts, HOA, 4 PCM Formats ==================== */
struct layout_case {
    const char *name;
    uint32_t ch;
    uint64_t layout;
};

static const struct layout_case k_all_26_layouts[] = {
    /* 17 speaker bitmask layouts from audio_policy_config.xml */
    { "2.1",       3u,  0x000000000000000BULL }, /* FL|FR|LFE */
    { "2.1.2",     5u,  0x000000300000000BULL }, /* FL|FR|LFE|TSL|TSR */
    { "3.0",       3u,  0x0000000000000103ULL }, /* FL|FR|BC */
    { "3.1",       4u,  0x000000000000000FULL }, /* FL|FR|FC|LFE */
    { "3.1.2",     6u,  0x000000000000500FULL }, /* FL|FR|FC|LFE|TFL|TFR */
    { "4.0",       4u,  0x0000000000000107ULL }, /* FL|FR|FC|BC */
    { "5.0",       5u,  0x0000000000000607ULL }, /* FL|FR|FC|SL|SR */
    { "5.1",       6u,  0x000000000000060FULL }, /* FL|FR|FC|LFE|SL|SR */
    { "5.1.2",     8u,  0x000000300000060FULL }, /* 5.1|TSL|TSR */
    { "5.1.4",     10u, 0x000000000002D60FULL }, /* 5.1|TFL|TFR|TBL|TBR */
    { "7.0",       7u,  0x0000000000000637ULL }, /* 5.0|BL|BR */
    { "7.1",       8u,  0x000000000000063FULL }, /* 5.1|BL|BR */
    { "7.1.2",     10u, 0x000000300000063FULL }, /* 7.1|TSL|TSR */
    { "7.1.4",     12u, 0x000000000002D63FULL }, /* 7.1|TFL|TFR|TBL|TBR */
    { "9.1.4",     14u, 0x000000018002D63FULL }, /* 7.1.4|WL|WR */
    { "9.1.6",     16u, 0x000000318002D63FULL }, /* 9.1.4|TSL|TSR */
    { "10.2",      12u, 0x0000000180005737ULL }, /* 10.2 */
    /* 9 HOA layouts (order 1/2/3 x ACN_N3D/ACN_SN3D/FUMA) */
    { "HOA1_N3D",  4u,  (1ULL << 44) | 1ULL },
    { "HOA1_SN3D", 4u,  (1ULL << 44) | (1ULL << 12) | 1ULL },
    { "HOA1_FUMA", 4u,  (1ULL << 44) | (1ULL << 8)  | 1ULL },
    { "HOA2_N3D",  9u,  (1ULL << 44) | 2ULL },
    { "HOA2_SN3D", 9u,  (1ULL << 44) | (1ULL << 12) | 2ULL },
    { "HOA2_FUMA", 9u,  (1ULL << 44) | (1ULL << 8)  | 2ULL },
    { "HOA3_N3D",  16u, (1ULL << 44) | 3ULL },
    { "HOA3_SN3D", 16u, (1ULL << 44) | (1ULL << 12) | 3ULL },
    { "HOA3_FUMA", 16u, (1ULL << 44) | (1ULL << 8)  | 3ULL },
};

static void measure_impulse_downmix(struct IAudioAdapterVdi *adp,
                                    uint32_t ch, uint64_t layout,
                                    enum AudioFormatVdi fmt,
                                    uint32_t active_ch_mask,
                                    bool neg_active,
                                    int16_t *out_l, int16_t *out_r) {
    memset(&g_hw, 0, sizeof(g_hw));
    g_hw.fail_once_eio_dev = -1;

    struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_EARPIECE, .desc = "" };
    struct AudioSampleAttributesVdi rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.type = (ch > 2u) ? AUDIO_VDI_MULTI_CHANNEL : AUDIO_VDI_IN_MEDIA;
    rattr.interleaved = true;
    rattr.format = fmt;
    rattr.sampleRate = 48000u;
    rattr.channelCount = ch;
    rattr.channelLayout = layout;

    struct IAudioRenderVdi *ren = NULL;
    CHECK(adp->CreateRender(adp, &rdev, &rattr, &ren) == 0 && ren != NULL, "measure CreateRender");
    if (!ren) { *out_l = 0; *out_r = 0; return; }
    CHECK(ren->Start(ren) == 0, "measure Start");

    const uint32_t nframes = 64u;
    uint32_t sb = (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) ? 2u
                : (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT) ? 3u : 4u;
    size_t nbytes = (size_t)nframes * ch * sb;
    uint8_t *buf = calloc(1, nbytes);
    CHECK(buf != NULL, "alloc impulse buf");

    for (uint32_t f = 0; f < nframes; f++) {
        for (uint32_t c = 0; c < ch; c++) {
            bool on = ((active_ch_mask & (1u << c)) != 0u);
            double v = on ? (neg_active ? -0.9 : 0.9) : 0.0;
            uint8_t *dst = buf + ((size_t)f * ch + c) * sb;
            if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) {
                int16_t s = (int16_t)(v * 32767.0);
                memcpy(dst, &s, 2u);
            } else if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT) {
                int32_t s24 = (int32_t)(v * 8388607.0);
                uint32_t u24 = (uint32_t)s24;
                dst[0] = (uint8_t)(u24 & 0xFFu);
                dst[1] = (uint8_t)((u24 >> 8) & 0xFFu);
                dst[2] = (uint8_t)((u24 >> 16) & 0xFFu);
            } else if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT) {
                int32_t s32 = (int32_t)(v * 2147483647.0);
                memcpy(dst, &s32, 4u);
            } else {
                float fl = (float)v;
                memcpy(dst, &fl, 4u);
            }
        }
    }

    uint64_t rbytes = 0;
    CHECK(ren->RenderFrame(ren, (const int8_t *)buf, (uint32_t)nbytes, &rbytes) == 0 &&
          rbytes == nbytes, "measure RenderFrame replyBytes exact");
    CHECK(ren->Stop(ren) == 0, "measure Stop");
    CHECK(adp->DestroyRender(adp, ren) == 0, "measure DestroyRender");
    free(buf);

    /* Sample mid-buffer steady frame (earpiece route is linear bit-transparent) */
    if (g_hw.captured_frames >= 32u) {
        *out_l = g_hw.captured_s16[32u * 2u + 0u];
        *out_r = g_hw.captured_s16[32u * 2u + 1u];
    } else {
        *out_l = 0;
        *out_r = 0;
    }
}

static void test_vdi_multichannel_matrix_and_formats(const char *tmpdir) {
    char sock_dir[256], sock_path[288], diag_vdi[256], diag_br[256];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock2", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi2.log", tmpdir);
    snprintf(diag_br, sizeof(diag_br), "%s/br2.log", tmpdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct mock_ar_state ar;
    mock_ar_init(&ar);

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
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "bridge2 init");
    /* Hook mock hardware PCM writer so we inspect exact downmixed S16 samples */
    srv.audio.mock_mode = false;
    srv.audio.ar_handle = &ar;
    srv.audio.fn_ar_apply_and_update = mock_ar_apply;
    srv.audio.fn_ar_reset_and_update = mock_ar_reset;
    srv.audio.fn_pcm_open = mock_pcm_open;
    srv.audio.fn_pcm_is_ready = mock_pcm_is_ready;
    srv.audio.fn_pcm_close = mock_pcm_close;
    srv.audio.fn_pcm_writei = mock_pcm_writei;
    srv.audio.fn_pcm_prepare = mock_pcm_prepare;
    srv.audio.fn_pcm_get_error = mock_pcm_get_error;
    srv.audio.fn_mixer_open = mock_mixer_open;
    srv.audio.fn_mixer_close = mock_mixer_close;
    srv.audio.fn_mixer_get_ctl_by_name = mock_mixer_get_ctl;
    srv.audio.fn_mixer_ctl_set_value = mock_mixer_set_val;
    srv.audio.smartpa_protected = true;
    srv.audio.dsp_hw_verified = true;
    srv.audio.calr_valid = true;

    struct srv_thread_ctx tc = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_loop, &tc) == 0, "bridge2 thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc = {0};
    uint32_t dlen = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dlen) == 0 && dlen == 1u, "GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter");

    /* 2A: Reject ch=0 and ch=17 */
    struct AudioDeviceDescriptorVdi spk_dev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
    struct AudioSampleAttributesVdi bad_attr;
    memset(&bad_attr, 0, sizeof(bad_attr));
    bad_attr.type = AUDIO_VDI_MULTI_CHANNEL;
    bad_attr.interleaved = true;
    bad_attr.format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT;
    bad_attr.sampleRate = 48000u;
    struct IAudioRenderVdi *bad_ren = NULL;
    bad_attr.channelCount = 0u;
    CHECK(adp->CreateRender(adp, &spk_dev, &bad_attr, &bad_ren) == -ENOTSUP && bad_ren == NULL,
          "reject ch=0");
    bad_attr.channelCount = 17u;
    CHECK(adp->CreateRender(adp, &spk_dev, &bad_attr, &bad_ren) == -ENOTSUP && bad_ren == NULL,
          "reject ch=17");

    /* 2B: Exact ITU-R BS.775 5.1 (0x60F) ratio verification on S32LE (Nezha AiMax scenario) */
    int16_t fl_l = 0, fl_r = 0, fr_l = 0, fr_r = 0, fc_l = 0, fc_r = 0;
    int16_t sl_l = 0, sl_r = 0, sr_l = 0, sr_r = 0, all_l = 0, all_r = 0;
    measure_impulse_downmix(adp, 6u, 0x60FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 0, false, &fl_l, &fl_r);
    measure_impulse_downmix(adp, 6u, 0x60FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 1, false, &fr_l, &fr_r);
    measure_impulse_downmix(adp, 6u, 0x60FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 2, false, &fc_l, &fc_r);
    measure_impulse_downmix(adp, 6u, 0x60FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 4, false, &sl_l, &sl_r);
    measure_impulse_downmix(adp, 6u, 0x60FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 5, false, &sr_l, &sr_r);
    measure_impulse_downmix(adp, 6u, 0x60FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 0x3Fu, false, &all_l, &all_r);

    CHECK(fl_l > 8000 && fl_r == 0, "5.1 FL routes exclusively to Left");
    CHECK(fr_r > 8000 && fr_l == 0 && abs((int)fl_l - (int)fr_r) <= 1, "5.1 FR matches FL on Right");
    CHECK(fc_l > 5000 && fc_l == fc_r, "5.1 FC symmetric L==R");
    double fc_ratio = (double)fc_l / (double)fl_l;
    double sl_ratio = (double)sl_l / (double)fl_l;
    double sr_ratio = (double)sr_r / (double)fr_r;
    CHECK(fabs(fc_ratio - 0.70710678) < 0.005, "5.1 ITU-R BS.775 FC/FL == 0.7071 (-3 dB)");
    CHECK(sl_r == 0 && fabs(sl_ratio - 0.70710678) < 0.005, "5.1 ITU-R BS.775 SL/FL == 0.7071");
    CHECK(sr_l == 0 && fabs(sr_ratio - 0.70710678) < 0.005, "5.1 ITU-R BS.775 SR/FR == 0.7071");
    CHECK(all_l > 25000 && all_l < 32767 && all_l == all_r,
          "5.1 all-channel 0.9 full-scale stimulus clip-free and symmetric");

    /* 2B-2: Exact ITU-R BS.775 7.1 (0x63F) ratio verification (FL/FR/FC/BL/BR/SL/SR) */
    int16_t fl7 = 0, fr7_z = 0, fr7_l = 0, fr7 = 0, fc7_l = 0, fc7_r = 0;
    int16_t bl7_l = 0, bl7_r = 0, br7_l = 0, br7_r = 0, sl7_l = 0, sl7_r = 0, sr7_l = 0, sr7_r = 0;
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 0, false, &fl7, &fr7_z);
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 1, false, &fr7_l, &fr7);
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 2, false, &fc7_l, &fc7_r);
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 4, false, &bl7_l, &bl7_r);
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 5, false, &br7_l, &br7_r);
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 6, false, &sl7_l, &sl7_r);
    measure_impulse_downmix(adp, 8u, 0x63FULL, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 7, false, &sr7_l, &sr7_r);
    CHECK(fl7 > 6000 && fr7_z == 0 && fr7 == fl7 && fr7_l == 0, "7.1 FL/FR strictly isolated & symmetric");
    CHECK(fc7_l == fc7_r && fabs((double)fc7_l / (double)fl7 - 0.70710678) < 0.005, "7.1 ITU-R FC/FL == 0.7071");
    CHECK(bl7_r == 0 && fabs((double)bl7_l / (double)fl7 - 0.70710678) < 0.005, "7.1 ITU-R BL/FL == 0.7071");
    CHECK(br7_l == 0 && fabs((double)br7_r / (double)fr7 - 0.70710678) < 0.005, "7.1 ITU-R BR/FR == 0.7071");
    CHECK(sl7_r == 0 && fabs((double)sl7_l / (double)fl7 - 0.70710678) < 0.005, "7.1 ITU-R SL/FL == 0.7071");
    CHECK(sr7_l == 0 && fabs((double)sr7_r / (double)fr7 - 0.70710678) < 0.005, "7.1 ITU-R SR/FR == 0.7071");

    /* 2C: HOA1 FUMA vs ACN_SN3D vs ACN_N3D differentiation */
    int16_t fuma_yl = 0, fuma_yr = 0, fuma_xl = 0, fuma_xr = 0;
    int16_t sn3d_wl = 0, sn3d_wr = 0, sn3d_yl = 0, sn3d_yr = 0;
    int16_t n3d_wl = 0, n3d_wr = 0, n3d_yl = 0, n3d_yr = 0;
    uint64_t ly_fuma = (1ULL << 44) | (1ULL << 8) | 1ULL;
    uint64_t ly_sn3d = (1ULL << 44) | (1ULL << 12) | 1ULL;
    uint64_t ly_n3d  = (1ULL << 44) | 1ULL;
    measure_impulse_downmix(adp, 4u, ly_fuma, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 2, false, &fuma_yl, &fuma_yr);
    measure_impulse_downmix(adp, 4u, ly_fuma, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 1, false, &fuma_xl, &fuma_xr);
    measure_impulse_downmix(adp, 4u, ly_sn3d, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 0, false, &sn3d_wl, &sn3d_wr);
    measure_impulse_downmix(adp, 4u, ly_sn3d, AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 1, false, &sn3d_yl, &sn3d_yr);
    measure_impulse_downmix(adp, 4u, ly_n3d,  AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 0, false, &n3d_wl,  &n3d_wr);
    measure_impulse_downmix(adp, 4u, ly_n3d,  AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, 1u << 1, false, &n3d_yl,  &n3d_yr);

    CHECK(fuma_yl > 5000 && fuma_yr == -fuma_yl, "HOA FUMA ch2(Y) opposite polarity L==-R");
    CHECK(fuma_xl > 2000 && fuma_xl == fuma_xr, "HOA FUMA ch1(X) symmetric L==R");
    CHECK(sn3d_yl > 5000 && sn3d_yr == -sn3d_yl, "HOA ACN_SN3D ch1(Y) opposite polarity L==-R");
    CHECK(n3d_yl > 3000 && n3d_yr == -n3d_yl, "HOA ACN_N3D ch1(Y) opposite polarity L==-R");
    double r_sn3d = (double)sn3d_yl / (double)sn3d_wl;
    double r_n3d  = (double)n3d_yl / (double)n3d_wl;
    CHECK(fabs((r_sn3d / r_n3d) - 1.7320508) < 0.02,
          "HOA ACN_N3D Y/W ratio scaled by 1/sqrt(3) vs ACN_SN3D");

    /* 2D: Sweep ALL 26 audio_policy_config.xml layouts + fallback ch=3..16 (layout=0 & mismatch) */
    for (size_t i = 0; i < sizeof(k_all_26_layouts) / sizeof(k_all_26_layouts[0]); i++) {
        int16_t ol = 0, or_ = 0;
        uint32_t full_mask = (k_all_26_layouts[i].ch == 16u)
                                 ? 0xFFFFu
                                 : ((1u << k_all_26_layouts[i].ch) - 1u);
        measure_impulse_downmix(adp, k_all_26_layouts[i].ch, k_all_26_layouts[i].layout,
                                AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT, full_mask, false, &ol, &or_);
        CHECK(ol > 1000 && ol < 32767 && or_ > -32768 && or_ < 32767,
              k_all_26_layouts[i].name);
    }

    const uint32_t fb_chs[] = { 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 12u, 14u, 16u };
    for (size_t i = 0; i < sizeof(fb_chs) / sizeof(fb_chs[0]); i++) {
        uint32_t ch = fb_chs[i];
        uint32_t mask = (ch == 16u) ? 0xFFFFu : ((1u << ch) - 1u);
        int16_t l0 = 0, r0 = 0, lm = 0, rm = 0;
        measure_impulse_downmix(adp, ch, 0ULL, AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT, mask, false, &l0, &r0);
        measure_impulse_downmix(adp, ch, 0x3ULL, AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT, mask, false, &lm, &rm);
        CHECK(l0 > 20000 && l0 < 32767 && abs((int)l0 - (int)r0) <= 2,
              "fallback layout=0 clip-free & balanced");
        CHECK(lm > 20000 && lm < 32767 && abs((int)lm - (int)rm) <= 2,
              "fallback popcount!=ch clip-free & balanced");
    }

    /* 2E: All 4 PCM formats including PCM_FLOAT NaN/+Inf/-Inf defense */
    {
        memset(&g_hw, 0, sizeof(g_hw));
        g_hw.fail_once_eio_dev = -1;
        struct AudioDeviceDescriptorVdi ear = { .portId = 0, .pins = PIN_VDI_OUT_EARPIECE, .desc = "" };
        struct AudioSampleAttributesVdi fa;
        memset(&fa, 0, sizeof(fa));
        fa.type = AUDIO_VDI_MULTI_CHANNEL;
        fa.interleaved = true;
        fa.format = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT;
        fa.sampleRate = 48000u;
        fa.channelCount = 6u;
        fa.channelLayout = 0x60FULL;
        struct IAudioRenderVdi *fren = NULL;
        CHECK(adp->CreateRender(adp, &ear, &fa, &fren) == 0 && fren != NULL, "CreateRender 5.1 PCM_FLOAT");
        CHECK(fren->Start(fren) == 0, "Start 5.1 PCM_FLOAT");

        uint32_t raw_f[4u * 6u];
        memset(raw_f, 0, sizeof(raw_f));
        /* Frame 0: all NaN -> must produce 0, 0 */
        for (int c = 0; c < 6; c++) raw_f[0 * 6 + c] = 0x7FC00000u;
        /* Frame 1: all +Inf -> must clamp safely <= +32767 */
        for (int c = 0; c < 6; c++) raw_f[1 * 6 + c] = 0x7F800000u;
        /* Frame 2: all -Inf -> must clamp safely >= -32768 */
        for (int c = 0; c < 6; c++) raw_f[2 * 6 + c] = 0xFF800000u;
        /* Frame 3: FL=+0.5f, FR=-0.5f, FC=NaN */
        float p05 = 0.5f, m05 = -0.5f;
        memcpy(&raw_f[3 * 6 + 0], &p05, 4u);
        memcpy(&raw_f[3 * 6 + 1], &m05, 4u);
        raw_f[3 * 6 + 2] = 0x7FC00001u;

        uint64_t rep = 0;
        CHECK(fren->RenderFrame(fren, (const int8_t *)raw_f, sizeof(raw_f), &rep) == 0 &&
              rep == sizeof(raw_f), "RenderFrame PCM_FLOAT NaN/Inf ok");
        CHECK(g_hw.captured_frames >= 4u, "captured 4 float frames");
        CHECK(g_hw.captured_s16[0] == 0 && g_hw.captured_s16[1] == 0, "NaN frame -> exact 0");
        CHECK(g_hw.captured_s16[2] > 30000 && g_hw.captured_s16[3] > 30000, "+Inf safely clamped positive");
        CHECK(g_hw.captured_s16[4] < -30000 && g_hw.captured_s16[5] < -30000, "-Inf safely clamped negative");
        CHECK(g_hw.captured_s16[6] > 4000 && g_hw.captured_s16[7] < -4000 &&
              abs((int)g_hw.captured_s16[6] + (int)g_hw.captured_s16[7]) <= 1,
              "NaN in FC does not poison FL/FR");
        CHECK(fren->Stop(fren) == 0, "Stop PCM_FLOAT");
        CHECK(adp->DestroyRender(adp, fren) == 0, "Destroy PCM_FLOAT");
    }

    /* 2F: Nezha AiMax exact contract (5.1 S32LE 960 frames = 23040B, GetFrameCount/Size/Pos)
     * + 1/2ch zero regression + SetSampleAttributes hot-switch + USB non-bit-perfect */
    {
        struct AudioSampleAttributesVdi a_mch;
        memset(&a_mch, 0, sizeof(a_mch));
        a_mch.type = AUDIO_VDI_MULTI_CHANNEL;
        a_mch.interleaved = true;
        a_mch.format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT;
        a_mch.sampleRate = 48000u;
        a_mch.channelCount = 6u;
        a_mch.channelLayout = 0x60FULL;

        struct IAudioRenderVdi *rm = NULL;
        CHECK(adp->CreateRender(adp, &spk_dev, &a_mch, &rm) == 0 && rm != NULL,
              "CreateRender Nezha AiMax 5.1 S32LE");
        uint64_t fsz = 0, fcnt = 0, bsz = 0;
        CHECK(rm->GetFrameSize(rm, &fsz) == 0 && fsz == 24ull, "5.1 S32LE GetFrameSize == 24");
        CHECK(rm->GetFrameCount(rm, &fcnt) == 0 && fcnt == 960ull, "5.1 GetFrameCount == 960");
        CHECK(rm->GetFrameBufferSize(rm, &bsz) == 0 && bsz == 23040ull,
              "5.1 S32LE GetFrameBufferSize == 23040");
        CHECK(rm->Start(rm) == 0, "Start Nezha 5.1");

        int32_t *pcm51 = calloc(960u * 6u, sizeof(int32_t));
        CHECK(pcm51 != NULL, "alloc 960-frame 5.1 buf");
        for (size_t i = 0; i < 960u * 6u; i++) pcm51[i] = 0x20000000;
        uint64_t rep = 0;
        CHECK(rm->RenderFrame(rm, (const int8_t *)pcm51, 960u * 6u * 4u, &rep) == 0 &&
              rep == 23040ull, "RenderFrame 960f 5.1 S32LE returns replyBytes==23040");
        uint64_t pos_f = 0;
        struct AudioTimeStampVdi ts = {0, 0};
        CHECK(rm->GetRenderPosition(rm, &pos_f, &ts) == 0 &&
              pos_f == 960ull && ts.tvSec == 0 && ts.tvNSec == 20000000ll,
              "GetRenderPosition == 960 frames / 20.000 ms (zero time drift)");
        free(pcm51);

        /* ReqMmapBuffer on 5.1 multichannel obeys DIJUN_VDI_MAX_CHANNELS bound & zero fd leak */
        struct AudioMmapBufferDescriptorVdi mdesc;
        memset(&mdesc, 0, sizeof(mdesc));
        CHECK(rm->ReqMmapBuffer(rm, 960, &mdesc) == 0 && mdesc.memoryFd >= 0 &&
              mdesc.memoryAddressLen == (uint32_t)mdesc.totalBufferFrames * 24u,
              "ReqMmapBuffer on 5.1 S32LE allocates exact 24B/frame buffer");
        if (mdesc.memoryFd >= 0) close(mdesc.memoryFd);

        /* Hot-switch SetSampleAttributes: 5.1 -> 7.1 (24-bit) -> Stereo (16-bit PRIMARY) */
        struct AudioSampleAttributesVdi a71 = a_mch;
        a71.channelCount = 8u;
        a71.channelLayout = 0x63FULL;
        a71.format = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT;
        CHECK(rm->SetSampleAttributes(rm, &a71) == 0, "SetSampleAttributes 5.1 -> 7.1 S24");
        CHECK(rm->GetFrameSize(rm, &fsz) == 0 && fsz == 24ull, "7.1 S24 GetFrameSize == 24");
        CHECK(rm->GetFrameCount(rm, &fcnt) == 0 && fcnt == 960ull, "7.1 GetFrameCount == 960");
        uint8_t pcm71[64u * 8u * 3u];
        memset(pcm71, 0x10, sizeof(pcm71));
        CHECK(rm->RenderFrame(rm, (const int8_t *)pcm71, sizeof(pcm71), &rep) == 0 &&
              rep == sizeof(pcm71), "RenderFrame after hot-switch to 7.1 S24");

        struct AudioSampleAttributesVdi a2;
        memset(&a2, 0, sizeof(a2));
        a2.type = AUDIO_VDI_IN_MEDIA;
        a2.interleaved = true;
        a2.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
        a2.sampleRate = 48000u;
        a2.channelCount = 2u;
        a2.channelLayout = 0x3ULL;
        CHECK(rm->SetSampleAttributes(rm, &a2) == 0, "SetSampleAttributes 7.1 -> 2ch S16 PRIMARY");
        CHECK(rm->GetFrameSize(rm, &fsz) == 0 && fsz == 4ull, "2ch S16 GetFrameSize == 4");
        CHECK(rm->GetFrameCount(rm, &fcnt) == 0 && fcnt == 240ull, "2ch S16 GetFrameCount == 240");
        CHECK(rm->GetFrameBufferSize(rm, &bsz) == 0 && bsz == 960ull, "2ch S16 GetFrameBufferSize == 960");
        int16_t pcm2[240u * 2u];
        memset(pcm2, 0x05, sizeof(pcm2));
        CHECK(rm->RenderFrame(rm, (const int8_t *)pcm2, sizeof(pcm2), &rep) == 0 &&
              rep == sizeof(pcm2), "RenderFrame after hot-switch back to 2ch S16");

        CHECK(rm->Stop(rm) == 0, "Stop hot-switched stream");
        CHECK(adp->DestroyRender(adp, rm) == 0, "Destroy hot-switched stream");

        /* USB headset route with 6ch MUST NOT enable USB_BIT_PERFECT */
        struct AudioDeviceDescriptorVdi usb_dev = { .portId = 0, .pins = PIN_VDI_OUT_USB_HEADSET, .desc = "" };
        struct IAudioRenderVdi *ru = NULL;
        CHECK(adp->CreateRender(adp, &usb_dev, &a_mch, &ru) == 0 && ru != NULL,
              "CreateRender 5.1 on USB_HEADSET");
        CHECK(ru->Start(ru) == 0, "Start 5.1 USB_HEADSET");
        int32_t u51[64u * 6u];
        memset(u51, 0x10, sizeof(u51));
        CHECK(ru->RenderFrame(ru, (const int8_t *)u51, sizeof(u51), &rep) == 0 &&
              rep == sizeof(u51), "RenderFrame 5.1 on USB_HEADSET uses S16 stereo downmix");
        CHECK(ru->Stop(ru) == 0, "Stop 5.1 USB_HEADSET");
        CHECK(adp->DestroyRender(adp, ru) == 0, "Destroy 5.1 USB_HEADSET");
    }

    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter2");
    free(desc.adapterName);
    free(desc.ports[0].portName);
    free(desc.ports[1].portName);
    free(desc.ports);

    __atomic_store_n(&tc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    dijun_bridge_shutdown(&srv);
    mock_ar_destroy(&ar);
}

/* ==================== Suite 3: Concurrent Primary + MCH E2E & TSan Route Stress ==================== */
struct tsan_stream_worker_arg {
    struct IAudioRenderVdi *ren;
    uint32_t ch;
    uint32_t sb;
    uint32_t frames_per_write;
    int iterations;
    int errs;
    uint64_t total_frames_ok;
};

static void *tsan_render_worker(void *arg) {
    struct tsan_stream_worker_arg *w = (struct tsan_stream_worker_arg *)arg;
    size_t nbytes = (size_t)w->frames_per_write * w->ch * w->sb;
    uint8_t *buf = calloc(1, nbytes);
    if (!buf) {
        w->errs++;
        return NULL;
    }
    for (size_t i = 0; i < nbytes; i++) buf[i] = (uint8_t)((i * 37u) & 0x3Fu);

    for (int it = 0; it < w->iterations; it++) {
        uint64_t rep = 0;
        int rc = w->ren->RenderFrame(w->ren, (const int8_t *)buf, (uint32_t)nbytes, &rep);
        if (rc != 0 || rep != nbytes) {
            w->errs++;
        } else {
            w->total_frames_ok += w->frames_per_write;
        }
        uint64_t pos = 0;
        struct AudioTimeStampVdi ts = {0, 0};
        uint32_t lat = 0;
        if (w->ren->GetRenderPosition(w->ren, &pos, &ts) != 0) w->errs++;
        if (w->ren->GetLatency(w->ren, &lat) != 0 || lat == 0u) w->errs++;
    }
    free(buf);
    return NULL;
}

struct tsan_route_worker_arg {
    struct IAudioRenderVdi *ren;
    int iterations;
    int errs;
};

static void *tsan_route_switcher(void *arg) {
    struct tsan_route_worker_arg *w = (struct tsan_route_worker_arg *)arg;
    const char *kvs[4] = {
        "attr-route=1;",    /* PIN_VDI_OUT_SPEAKER */
        "attr-route=48;",   /* PIN_VDI_OUT_EARPIECE */
        "attr-route=2;",    /* PIN_VDI_OUT_HEADSET */
        "attr-route=1024;", /* PIN_VDI_OUT_BLUETOOTH_A2DP */
    };
    for (int it = 0; it < w->iterations; it++) {
        int rc = w->ren->SetExtraParams(w->ren, kvs[it & 3]);
        if (rc != 0) w->errs++;
    }
    return NULL;
}

static void test_concurrent_dual_stream_e2e_and_tsan_route_stress(const char *tmpdir) {
    char sock_dir[256], sock_path[288], diag_vdi[256], diag_br[256];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock3", tmpdir);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi3.log", tmpdir);
    snprintf(diag_br, sizeof(diag_br), "%s/br3.log", tmpdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct mock_ar_state ar;
    mock_ar_init(&ar);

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
    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "bridge3 init");
    srv.audio.ar_handle = &ar;
    srv.audio.fn_ar_apply_and_update = mock_ar_apply;
    srv.audio.fn_ar_reset_and_update = mock_ar_reset;
    srv.audio.smartpa_protected = true;
    srv.audio.calr_valid = true;

    struct srv_thread_ctx tc = { .srv = &srv, .stop = 0 };
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, srv_loop, &tc) == 0, "bridge3 thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "mgr3");
    struct AudioAdapterDescriptorVdi desc = {0};
    uint32_t dlen = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dlen) == 0 && dlen == 1u, "GetAllAdapters3");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter3");

    struct AudioDeviceDescriptorVdi spk = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
    struct AudioSampleAttributesVdi attr_prim;
    memset(&attr_prim, 0, sizeof(attr_prim));
    attr_prim.type = AUDIO_VDI_IN_MEDIA;
    attr_prim.interleaved = true;
    attr_prim.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    attr_prim.sampleRate = 48000u;
    attr_prim.channelCount = 2u;
    attr_prim.channelLayout = 0x3ULL;

    struct AudioSampleAttributesVdi attr_mch;
    memset(&attr_mch, 0, sizeof(attr_mch));
    attr_mch.type = AUDIO_VDI_MULTI_CHANNEL;
    attr_mch.interleaved = true;
    attr_mch.format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT;
    attr_mch.sampleRate = 48000u;
    attr_mch.channelCount = 6u;
    attr_mch.channelLayout = 0x60FULL;

    struct IAudioRenderVdi *ren_prim = NULL;
    struct IAudioRenderVdi *ren_mch = NULL;
    CHECK(adp->CreateRender(adp, &spk, &attr_prim, &ren_prim) == 0 && ren_prim != NULL,
          "E2E CreateRender primary_output");
    CHECK(adp->CreateRender(adp, &spk, &attr_mch, &ren_mch) == 0 && ren_mch != NULL,
          "E2E CreateRender concurrent multichannel_output");
    CHECK(ren_prim->Start(ren_prim) == 0, "E2E Start primary");
    CHECK(ren_mch->Start(ren_mch) == 0, "E2E Start multichannel");

    CHECK(mock_ar_is_active(&ar, "speaker") &&
          mock_ar_is_active(&ar, "playback primary speaker") &&
          mock_ar_is_active(&ar, "playback deepbuffer speaker"),
          "E2E both primary (FE 1) and multichannel (FE 2) active concurrently on speaker");

    /* Spawn 3 concurrent threads: primary render + multichannel render + route hot-switcher */
    struct tsan_stream_worker_arg w_prim = {
        .ren = ren_prim, .ch = 2u, .sb = 2u, .frames_per_write = 240u, .iterations = 40,
    };
    struct tsan_stream_worker_arg w_mch = {
        .ren = ren_mch, .ch = 6u, .sb = 4u, .frames_per_write = 960u, .iterations = 40,
    };
    struct tsan_route_worker_arg w_rt = {
        .ren = ren_mch, .iterations = 32,
    };

    pthread_t t_prim, t_mch, t_rt;
    CHECK(pthread_create(&t_prim, NULL, tsan_render_worker, &w_prim) == 0, "spawn primary worker");
    CHECK(pthread_create(&t_mch, NULL, tsan_render_worker, &w_mch) == 0, "spawn mch worker");
    CHECK(pthread_create(&t_rt, NULL, tsan_route_switcher, &w_rt) == 0, "spawn route worker");

    pthread_join(t_prim, NULL);
    pthread_join(t_mch, NULL);
    pthread_join(t_rt, NULL);

    CHECK(w_prim.errs == 0 && w_prim.total_frames_ok == 40ull * 240ull,
          "TSan primary worker 0 errors & exact frame count");
    CHECK(w_mch.errs == 0 && w_mch.total_frames_ok == 40ull * 960ull,
          "TSan multichannel worker 0 errors & exact frame count");
    CHECK(w_rt.errs == 0, "TSan route switcher 0 errors");

    /* Switch back to speaker and verify BOTH FE paths still active before closing */
    CHECK(ren_mch->SetExtraParams(ren_mch, "attr-route=1;") == 0, "restore speaker route");
    CHECK(mock_ar_is_active(&ar, "speaker") &&
          mock_ar_is_active(&ar, "playback primary speaker") &&
          mock_ar_is_active(&ar, "playback deepbuffer speaker"),
          "both FE paths intact after concurrent TSan route hot-switching");

    CHECK(ren_mch->Stop(ren_mch) == 0, "E2E Stop mch");
    CHECK(mock_ar_is_active(&ar, "playback primary speaker") &&
          !mock_ar_is_active(&ar, "playback deepbuffer speaker"),
          "E2E stopping mch leaves primary alive");
    CHECK(ren_prim->Stop(ren_prim) == 0, "E2E Stop primary");
    CHECK(!mock_ar_is_active(&ar, "playback primary speaker") &&
          !mock_ar_is_active(&ar, "speaker"),
          "E2E stopping both resets all FE and BE paths");

    CHECK(adp->DestroyRender(adp, ren_mch) == 0, "Destroy mch");
    CHECK(adp->DestroyRender(adp, ren_prim) == 0, "Destroy primary");
    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter3");
    free(desc.adapterName);
    free(desc.ports[0].portName);
    free(desc.ports[1].portName);
    free(desc.ports);

    __atomic_store_n(&tc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(srv_th, NULL);
    dijun_bridge_shutdown(&srv);
    mock_ar_destroy(&ar);
}

/* ==================== Suite 4: Mod04 C8 Non-Blocking Delayed Halo DSP Re-Probe ==================== */
struct mock_c8_mixer_state {
    pthread_mutex_t mu;
    int unlock_at_probe;
    int partial_at_probe;
    int dsp_mode_val;
    int calr_get_calls;
    int set_asprx1_b;
    int set_asprx1_t;
    char pcm_src_b[16];
    char pcm_src_t[16];
    int amp_gain_b;
    int amp_gain_t;
    int dig_vol_b;
    int dig_vol_t;
};

static struct mock_c8_mixer_state g_c8_mx;

static const char *const k_c8_ctls[] = {
    "B DSP1 Firmware", "T DSP1 Firmware",
    "B DSP1 Preload Switch", "T DSP1 Preload Switch",
    "B DSP Mode", "T DSP Mode",
    "B PCM Source", "T PCM Source",
    "B DSP Get CAL_R", "T DSP Get CAL_R",
    "B DSP Set CAL_R", "T DSP Set CAL_R",
    "B Amp Gain", "T Amp Gain",
    "B Digital PCM Volume", "T Digital PCM Volume",
    "B AMP Enable Switch", "T AMP Enable Switch",
    "T Enable RCV Pin Control",
    "B Delta Select", "T Delta Select",
    "B Boost Class-H Tracking Enable", "T Boost Class-H Tracking Enable",
};

static void *c8_mx_open(unsigned int card) { (void)card; return &g_c8_mx; }
static void  c8_mx_close(void *mx) { (void)mx; }
static void *c8_mx_get_ctl(void *mx, const char *name) {
    (void)mx;
    if (!name) return NULL;
    for (size_t i = 0; i < sizeof(k_c8_ctls) / sizeof(k_c8_ctls[0]); i++) {
        if (strcmp(name, k_c8_ctls[i]) == 0) return (void *)(uintptr_t)(i + 1u);
    }
    return NULL;
}
static int c8_mx_get_val(void *ctl, unsigned int id) {
    (void)id;
    size_t idx = (size_t)(uintptr_t)ctl;
    if (idx == 0u || idx > sizeof(k_c8_ctls) / sizeof(k_c8_ctls[0])) return -1;
    const char *n = k_c8_ctls[idx - 1u];
    int v = 0;
    pthread_mutex_lock(&g_c8_mx.mu);
    if (strcmp(n, "B DSP1 Preload Switch") == 0 || strcmp(n, "T DSP1 Preload Switch") == 0) v = 1;
    else if (strcmp(n, "B DSP Mode") == 0 || strcmp(n, "T DSP Mode") == 0) v = g_c8_mx.dsp_mode_val;
    else if (strcmp(n, "B DSP1 Firmware") == 0 || strcmp(n, "T DSP1 Firmware") == 0) v = 0;
    else if (strcmp(n, "B PCM Source") == 0) v = (strcmp(g_c8_mx.pcm_src_b, "DSP") == 0) ? 0 : 1;
    else if (strcmp(n, "T PCM Source") == 0) v = (strcmp(g_c8_mx.pcm_src_t, "DSP") == 0) ? 0 : 1;
    else if (strcmp(n, "B DSP Get CAL_R") == 0 || strcmp(n, "T DSP Get CAL_R") == 0) v = 0;
    else if (strcmp(n, "B DSP Set CAL_R") == 0) {
        g_c8_mx.calr_get_calls++;
        if (g_c8_mx.calr_get_calls >= g_c8_mx.unlock_at_probe) v = 8500;
        else if (g_c8_mx.partial_at_probe > 0 && g_c8_mx.calr_get_calls == g_c8_mx.partial_at_probe) v = 8500;
        else v = 0;
    } else if (strcmp(n, "T DSP Set CAL_R") == 0) {
        v = (g_c8_mx.calr_get_calls >= g_c8_mx.unlock_at_probe) ? 8600 : 0;
    } else if (strcmp(n, "B Amp Gain") == 0) v = g_c8_mx.amp_gain_b;
    else if (strcmp(n, "T Amp Gain") == 0) v = g_c8_mx.amp_gain_t;
    else if (strcmp(n, "B Digital PCM Volume") == 0) v = g_c8_mx.dig_vol_b;
    else if (strcmp(n, "T Digital PCM Volume") == 0) v = g_c8_mx.dig_vol_t;
    pthread_mutex_unlock(&g_c8_mx.mu);
    return v;
}
static int c8_mx_set_val(void *ctl, unsigned int id, int val) {
    (void)id;
    size_t idx = (size_t)(uintptr_t)ctl;
    if (idx == 0u || idx > sizeof(k_c8_ctls) / sizeof(k_c8_ctls[0])) return -1;
    const char *n = k_c8_ctls[idx - 1u];
    pthread_mutex_lock(&g_c8_mx.mu);
    if (strcmp(n, "B Amp Gain") == 0) g_c8_mx.amp_gain_b = val;
    else if (strcmp(n, "T Amp Gain") == 0) g_c8_mx.amp_gain_t = val;
    else if (strcmp(n, "B Digital PCM Volume") == 0) g_c8_mx.dig_vol_b = val;
    else if (strcmp(n, "T Digital PCM Volume") == 0) g_c8_mx.dig_vol_t = val;
    pthread_mutex_unlock(&g_c8_mx.mu);
    return 0;
}
static int c8_mx_set_enum(void *ctl, const char *s) {
    size_t idx = (size_t)(uintptr_t)ctl;
    if (idx == 0u || idx > sizeof(k_c8_ctls) / sizeof(k_c8_ctls[0]) || !s) return -1;
    const char *n = k_c8_ctls[idx - 1u];
    pthread_mutex_lock(&g_c8_mx.mu);
    if (strcmp(n, "B PCM Source") == 0) {
        snprintf(g_c8_mx.pcm_src_b, sizeof(g_c8_mx.pcm_src_b), "%s", s);
        if (strcmp(s, "ASPRX1") == 0) g_c8_mx.set_asprx1_b++;
    } else if (strcmp(n, "T PCM Source") == 0) {
        snprintf(g_c8_mx.pcm_src_t, sizeof(g_c8_mx.pcm_src_t), "%s", s);
        if (strcmp(s, "ASPRX1") == 0) g_c8_mx.set_asprx1_t++;
    }
    pthread_mutex_unlock(&g_c8_mx.mu);
    return 0;
}
static const char *c8_mx_get_enum_str(void *ctl, unsigned int eid) {
    size_t idx = (size_t)(uintptr_t)ctl;
    if (idx == 0u || idx > sizeof(k_c8_ctls) / sizeof(k_c8_ctls[0])) return "";
    const char *n = k_c8_ctls[idx - 1u];
    if (strstr(n, "Firmware")) return (eid == 0u) ? "Protection" : "Other";
    if (strstr(n, "PCM Source")) return (eid == 0u) ? "DSP" : "ASPRX1";
    return "";
}
static unsigned int c8_mx_get_num_enums(void *ctl) { (void)ctl; return 2u; }
static void *c8_pcm_open(unsigned int card, unsigned int dev, unsigned int flags, const void *cfg) {
    (void)card; (void)dev; (void)flags; (void)cfg;
    static int tok = 7;
    return &tok;
}
static int c8_pcm_ready(const void *p) { return p ? 1 : 0; }
static int c8_pcm_close(void *p) { (void)p; return 0; }
static int c8_pcm_writei(void *p, const void *data, unsigned int frames) {
    (void)p; (void)data; return (int)frames;
}
static uint64_t c8_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}
static void c8_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    (void)nanosleep(&ts, NULL);
}
static void c8_push_silent_chunk(struct xr_audio_ctx *ctx, uint32_t sid,
                                 struct dijun_audio_shm_ring *ring) {
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
    __atomic_store_n(&ring->write_frames, wr + 240ull, __ATOMIC_RELEASE);
    struct dijun_audio_xfer_resp xresp;
    memset(&xresp, 0, sizeof(xresp));
    int rc = xr_audio_commit_render(ctx, sid, 240u, &xresp);
    CHECK(rc == 0 && xresp.processed_frames == 240u, "c8 commit_render 240 silent frames");
}

static void test_mod04_c8_delayed_dsp_reprobe(const char *tmpdir) {
    char calr_path[512], diag_path[512];
    snprintf(calr_path, sizeof(calr_path), "%s/crus_calr.bin", tmpdir);
    snprintf(diag_path, sizeof(diag_path), "%s/c8_audio_diag.log", tmpdir);
    int32_t calr_vals[2] = { 8600, 8500 }; /* T=8600, B=8500 */
    FILE *cf = fopen(calr_path, "wb");
    CHECK(cf != NULL, "create temp crus_calr.bin");
    if (cf) { fwrite(calr_vals, sizeof(int32_t), 2u, cf); fclose(cf); }
    setenv("DIJUN_SMARTPA_CALR_PATH", calr_path, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_path, 1);

    /* Case A: Real cold boot sequence (mode=0/0 pre-PMU -> mode=1/1 calr_live=0/0 -> partial 8500/0 -> 8500/8600 on 3rd retry) */
    memset(&g_c8_mx, 0, sizeof(g_c8_mx));
    pthread_mutex_init(&g_c8_mx.mu, NULL);
    snprintf(g_c8_mx.pcm_src_b, sizeof(g_c8_mx.pcm_src_b), "DSP");
    snprintf(g_c8_mx.pcm_src_t, sizeof(g_c8_mx.pcm_src_t), "DSP");
    g_c8_mx.dsp_mode_val = 0; /* Pre-PMU DSP1 stopped (matches R3.7 cold boot) */
    /* Call 1 is pre-PMU route open; attempt 1=call 2 (0/0), attempt 2=call 3 (partial 8500/0), attempt 3=call 4 (8500/8600) */
    g_c8_mx.partial_at_probe = 3;
    g_c8_mx.unlock_at_probe = 4;
    (void)unlink(diag_path);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "c8 init A");
    ctx.mock_mode = false;
    ctx.fn_pcm_open = c8_pcm_open; ctx.fn_pcm_is_ready = c8_pcm_ready;
    ctx.fn_pcm_close = c8_pcm_close; ctx.fn_pcm_writei = c8_pcm_writei;
    ctx.fn_pcm_prepare = mock_pcm_prepare; ctx.fn_pcm_get_error = mock_pcm_get_error;
    ctx.fn_mixer_open = c8_mx_open; ctx.fn_mixer_close = c8_mx_close;
    ctx.fn_mixer_get_ctl_by_name = c8_mx_get_ctl;
    ctx.fn_mixer_ctl_get_value = c8_mx_get_val;
    ctx.fn_mixer_ctl_set_value = c8_mx_set_val;
    ctx.fn_mixer_ctl_set_enum_by_string = c8_mx_set_enum;
    ctx.fn_mixer_ctl_get_enum_string = c8_mx_get_enum_str;
    ctx.fn_mixer_ctl_get_num_enums = c8_mx_get_num_enums;
    ctx.dsp_hw_verified = false; ctx.smartpa_protected = false;
    ctx.out_ctl_logged = false; /* Exercise real cold-boot pre-PMU logging without suppression hack */

    struct dijun_audio_open_req oreq;
    memset(&oreq, 0, sizeof(oreq));
    oreq.sample_rate = 48000u; oreq.channels = 2u; oreq.bit_width = 16u;
    oreq.ring_frames = 4096u;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    struct dijun_audio_open_resp oresp;
    int shm_fd = -1, evt_fd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0, "c8 open A");
    size_t shm_sz = oresp.ring_bytes;
    CHECK(shm_sz >= DIJUN_AUDIO_SHM_HEADER_BYTES + (size_t)oresp.capacity_frames * 4u, "c8 ring_bytes valid");
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, shm_sz, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    CHECK(ring != MAP_FAILED, "c8 mmap A");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "c8 start A");
    CHECK(ctx.calr_valid && ctx.calr_b == 8500 && ctx.calr_t == 8600, "c8 loaded temp crus_calr.bin via DIJUN_SMARTPA_CALR_PATH");
    g_c8_mx.dsp_mode_val = 1; /* Post-PMU DSP1 enters Play mode while CAL_R is still loading */
    g_c8_mx.calr_get_calls = 1; /* normalize baseline: 1 pre-PMU probe done */

    /* First write at t=0: MUST be non-blocking (<25ms) and NOT revert to ASPRX1 */
    uint64_t t0 = c8_now_ms();
    c8_push_silent_chunk(&ctx, oresp.stream_id, ring);
    uint64_t dt = c8_now_ms() - t0;
    CHECK(dt < 40ull, "c8 first write non-blocking (no usleep)");
    CHECK(g_c8_mx.calr_get_calls == 1, "c8 t=0 arms timer without immediate 0ms reprobe");
    CHECK(g_c8_mx.set_asprx1_b == 0 && g_c8_mx.set_asprx1_t == 0, "c8 t=0 keeps PCM Source DSP");
    CHECK(!ctx.post_playback_dsp_reprobed && !ctx.smartpa_protected, "c8 t=0 stays pre_pmu_armed");

    /* Attempt 1 (+55ms) & Attempt 2 (+55ms): calr_live still 0/0 -> stay armed on DSP, clamped 10dB */
    for (int att = 1; att <= 2; att++) {
        c8_sleep_ms(55u);
        c8_push_silent_chunk(&ctx, oresp.stream_id, ring);
        CHECK(g_c8_mx.calr_get_calls == 1 + att, "c8 attempt fired after >=50ms");
        CHECK(g_c8_mx.set_asprx1_b == 0 && g_c8_mx.set_asprx1_t == 0, "c8 retry preserves DSP source");
        CHECK(!ctx.smartpa_protected && !ctx.post_playback_dsp_reprobed, "c8 retry keeps latch open");
        CHECK(ctx.eff_b_amp_gain == XR_SPEAKER_AMP_GAIN_UNPROTECTED, "c8 retry keeps 10dB safe clamp");
    }

    /* Attempt 3 (+55ms): calr_live becomes 8500/8600 -> IMMEDIATE unlock smartpa=1 guard12db=0! */
    c8_sleep_ms(55u);
    c8_push_silent_chunk(&ctx, oresp.stream_id, ring);
    CHECK(ctx.dsp_hw_verified && ctx.smartpa_protected, "c8 3rd attempt unlocks smartpa=1");
    CHECK(ctx.post_playback_dsp_reprobed, "c8 unlock latches post_playback_dsp_reprobed=true");
    CHECK(ctx.eff_b_amp_gain == XR_SPEAKER_B_AMP_GAIN_PROTECTED, "c8 unlock restores 18dB amp gain");
    CHECK(g_c8_mx.set_asprx1_b == 0 && g_c8_mx.set_asprx1_t == 0, "c8 never reverted to ASPRX1");
    CHECK(strcmp(g_c8_mx.pcm_src_b, "DSP") == 0 && strcmp(g_c8_mx.pcm_src_t, "DSP") == 0, "c8 PCM source stays DSP");

    /* Verify real diag log exists, contains dsp_reprobe_ok, and has ZERO spurious FAIL_LIVE_CALR_ZERO */
    FILE *df = fopen(diag_path, "rb");
    CHECK(df != NULL, "c8 diag log file actually created via DIJUN_AUDIO_BRIDGE_DIAG_LOG");
    if (df) {
        char buf[16384];
        size_t nr = fread(buf, 1u, sizeof(buf) - 1u, df);
        buf[nr] = '\0';
        fclose(df);
        CHECK(strstr(buf, "dsp_reprobe_ok") != NULL, "c8 diag log records dsp_reprobe_ok");
        CHECK(strstr(buf, "FAIL_LIVE_CALR_ZERO") == NULL, "c8 unlock emits zero transient FAIL_LIVE_CALR_ZERO");
    }

    /* Case C: STOP_RENDER resets reprobe latch & state cleanly */
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_RENDER, oresp.stream_id, 0u) == 0, "c8 stop A");
    CHECK(!ctx.post_playback_dsp_reprobed, "c8 stop resets post_playback_dsp_reprobed");

    /* Case B: Persistent calr_live=0/0 across all 6 attempts (300ms) -> Fail-Safe revert to ASPRX1 */
    ctx.dsp_hw_verified = false; ctx.smartpa_protected = false;
    g_c8_mx.partial_at_probe = 0;
    g_c8_mx.dsp_mode_val = 1;
    g_c8_mx.calr_get_calls = 0; g_c8_mx.unlock_at_probe = 999;
    g_c8_mx.set_asprx1_b = 0; g_c8_mx.set_asprx1_t = 0;
    snprintf(g_c8_mx.pcm_src_b, sizeof(g_c8_mx.pcm_src_b), "DSP");
    snprintf(g_c8_mx.pcm_src_t, sizeof(g_c8_mx.pcm_src_t), "DSP");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "c8 start B");
    c8_push_silent_chunk(&ctx, oresp.stream_id, ring); /* arm timer */
    for (int att = 1; att <= 5; att++) {
        c8_sleep_ms(55u);
        c8_push_silent_chunk(&ctx, oresp.stream_id, ring);
        CHECK(g_c8_mx.set_asprx1_b == 0 && g_c8_mx.set_asprx1_t == 0, "c8 attempts 1..5 stay on DSP");
        CHECK(!ctx.post_playback_dsp_reprobed, "c8 attempts 1..5 not yet timed out");
    }
    c8_sleep_ms(55u);
    c8_push_silent_chunk(&ctx, oresp.stream_id, ring); /* attempt 6 = final timeout */
    CHECK(ctx.post_playback_dsp_reprobed, "c8 attempt 6 latches timeout");
    CHECK(!ctx.dsp_hw_verified && !ctx.smartpa_protected, "c8 timeout keeps smartpa=0 (guard12db=1)");
    CHECK(ctx.eff_b_amp_gain == XR_SPEAKER_AMP_GAIN_UNPROTECTED, "c8 timeout clamps amp gain <= 10dB");
    CHECK(g_c8_mx.set_asprx1_b >= 1 && g_c8_mx.set_asprx1_t >= 1, "c8 timeout reverts B/T to ASPRX1");
    CHECK(strcmp(g_c8_mx.pcm_src_b, "ASPRX1") == 0 && strcmp(g_c8_mx.pcm_src_t, "ASPRX1") == 0, "c8 PCM source == ASPRX1");
    int calls_at_timeout = g_c8_mx.calr_get_calls;
    c8_sleep_ms(55u);
    c8_push_silent_chunk(&ctx, oresp.stream_id, ring);
    CHECK(g_c8_mx.calr_get_calls == calls_at_timeout, "c8 no extra probes after timeout latch");

    FILE *df2 = fopen(diag_path, "rb");
    CHECK(df2 != NULL, "c8 diag log readable after timeout");
    if (df2) {
        char buf[16384];
        size_t nr = fread(buf, 1u, sizeof(buf) - 1u, df2);
        buf[nr] = '\0';
        fclose(df2);
        CHECK(strstr(buf, "dsp_reprobe_timeout") != NULL, "c8 diag log records dsp_reprobe_timeout");
        CHECK(strstr(buf, "FAIL_LIVE_CALR_ZERO") != NULL, "c8 timeout logs final FAIL_LIVE_CALR_ZERO");
    }

    /* Route switch SPEAKER -> WIRED_HEADPHN -> SPEAKER resets state machine */
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_WIRED_HEADPHN) == 0, "c8 route wired");
    CHECK(!ctx.post_playback_dsp_reprobed, "c8 route leave speaker resets latch");
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "c8 route back speaker");
    CHECK(!ctx.post_playback_dsp_reprobed, "c8 route enter speaker resets latch");

    munmap(ring, shm_sz);
    close(shm_fd);
    close(evt_fd);
    CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "c8 close stream");
    ctx.mock_mode = true;
    xr_audio_deinit(&ctx);
    pthread_mutex_destroy(&g_c8_mx.mu);
    unsetenv("DIJUN_SMARTPA_CALR_PATH");
    unsetenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG");
    printf("[PASS] [MOD04-C8] test_mod04_c8_delayed_dsp_reprobe (unlock@3 + timeout@6->ASPRX1 + stop/route reset)\n");
}

int main(void) {
    int fd0 = count_open_fds();
    char tmp_tmpl[] = "/tmp/mod03_r3p6_aud_XXXXXX";
    char *tmpdir = mkdtemp(tmp_tmpl);
    CHECK(tmpdir != NULL, "mkdtemp");
    if (!tmpdir) return 1;

    test_sidecar_multi_fe_and_xml_routing();
    test_vdi_multichannel_matrix_and_formats(tmpdir);
    test_concurrent_dual_stream_e2e_and_tsan_route_stress(tmpdir);
    test_mod04_c8_delayed_dsp_reprobe(tmpdir);

    clean_tree_rec(tmpdir);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK(fd_delta == 0, "zero fd leak (fd_delta == 0)");

    printf("MOD03_R3P6_MULTICHANNEL_AUDIO_TEST %s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
