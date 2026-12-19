/* SPDX-License-Identifier: Apache-2.0
 * R4P8-A1 R2 Audio Capture Latency & Stale Sequence 3-Mode Host Test Suite
 * Runs under: GCC (-O2 -D_FORTIFY_SOURCE=3), Clang ASan+UBSan+LSan, Clang TSan.
 *
 * Covers:
 *   A1-T1: CreateCapture fast path (<30ms with slow card0 mixer mock, persistent mixer
 *          cache, in_ctl_synced skip + read-before-write diff, 16k->48k rate cache,
 *          elapsed_ms VDI diag log, route invalidation resync).
 *   A1-T2: Lock-free shared_cap reuse & non-last close while cap_hw_lock is held
 *          inside 60ms pcm_wait (<20ms), plus route_switch_waiters pull preemption.
 *   A1-T3: Capture epoch fencing (single-stream & peer_epochs shared fanout),
 *          START_CAPTURE prepare failure fail-closed, VDI capture_stop/pause
 *          -ETIMEDOUT & -EIO split-brain safety, concurrent CaptureFrame + Stop
 *          deadlock-free ring drain, and mmap actual-frame progression.
 *   A1-T4: sc_rpc_timed 32-bit wraparound (0xFFFFFFFE->0xFFFFFFFF->0->1), <=16 stale
 *          drain with SCM_RIGHTS FD cleanup, >16 stale / future req_id -> -EPROTO,
 *          poll -ETIMEDOUT, and dijun_bridge_server session_gen slot reuse immunity.
 *   A1-T5: Concurrent 16k->48k capture + Speaker -> Type-C 3.5mm -> USB DAC 96kHz
 *          -> Speaker playback hot-switch with zero errors and fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);
extern int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *mgr);

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_A1(cond, fmt, ...)                                                   \
    do {                                                                           \
        if (cond) {                                                                \
            atomic_fetch_add(&g_pass, 1);                                          \
        } else {                                                                   \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,         \
                    ##__VA_ARGS__);                                                \
            atomic_fetch_add(&g_fail, 1);                                          \
        }                                                                          \
    } while (0)

static uint64_t a1_mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void a1_sleep_ms(uint32_t ms) {
    struct timespec ts = {
        .tv_sec = (time_t)(ms / 1000u),
        .tv_nsec = (long)(ms % 1000u) * 1000000l,
    };
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
    }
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
    char tmp[256];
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
    char p[512];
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

static void write_str_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t off = 0u, len = strlen(s);
        while (off < len) {
            ssize_t w = write(fd, s + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
    }
}

static bool read_str_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t r = read(fd, buf + off, cap - 1u - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    return true;
}

/* ---------------- Mock TinyALSA & AudioRoute Harness ---------------- */

struct mock_pcm {
    unsigned int card;
    unsigned int dev;
    unsigned int dir;
    unsigned int rate;
    unsigned int channels;
    int state;
};

struct mock_ctl_entry {
    char name[48];
    bool is_enum;
    int int_val;
    int enum_idx;
    const char *enums[4];
    int enum_cnt;
};

struct mock_mixer {
    unsigned int card;
};

static pthread_mutex_t g_mx_mu = PTHREAD_MUTEX_INITIALIZER;
static struct mock_ctl_entry g_ctls[24];
static size_t g_num_ctls = 0u;
static struct mock_mixer g_mx0 = { .card = 0u };

static atomic_uint g_mx_open_delay_ms = 0;
static atomic_uint g_mx_write_delay_ms = 0;
static atomic_uint g_mx_open_calls = 0;
static atomic_uint g_mx_close_calls = 0;
static atomic_uint g_mx_write_calls = 0;

static atomic_bool g_fixed_48k_cap = false;
static atomic_uint g_pcm_open_16k_calls = 0;
static atomic_uint g_pcm_open_48k_calls = 0;
static atomic_uint g_pcm_wait_delay_ms = 0;
static atomic_int  g_in_pcm_wait = 0;
static atomic_int  g_pcm_wait_entered_cnt = 0;
static atomic_int  g_pcm_prepare_rc = 0;
static atomic_uint g_pcm_phase = 0;

static void reset_mock_hw(void) {
    pthread_mutex_lock(&g_mx_mu);
    memset(g_ctls, 0, sizeof(g_ctls));
    g_num_ctls = 0u;
    pthread_mutex_unlock(&g_mx_mu);
    atomic_store(&g_mx_open_delay_ms, 0u);
    atomic_store(&g_mx_write_delay_ms, 0u);
    atomic_store(&g_mx_open_calls, 0u);
    atomic_store(&g_mx_close_calls, 0u);
    atomic_store(&g_mx_write_calls, 0u);
    atomic_store(&g_fixed_48k_cap, false);
    atomic_store(&g_pcm_open_16k_calls, 0u);
    atomic_store(&g_pcm_open_48k_calls, 0u);
    atomic_store(&g_pcm_wait_delay_ms, 0u);
    atomic_store(&g_in_pcm_wait, 0);
    atomic_store(&g_pcm_wait_entered_cnt, 0);
    atomic_store(&g_pcm_prepare_rc, 0);
    atomic_store(&g_pcm_phase, 0u);
}

static void *mock_ar_apply(void *ar, const char *name) {
    (void)ar;
    (void)name;
    return NULL;
}

static int mock_ar_apply_i(void *ar, const char *name) {
    (void)ar;
    (void)name;
    return 0;
}

static int mock_ar_reset_i(void *ar, const char *name) {
    (void)ar;
    (void)name;
    return 0;
}

static void *mock_mixer_open(unsigned int card) {
    atomic_fetch_add(&g_mx_open_calls, 1u);
    uint32_t d = atomic_load(&g_mx_open_delay_ms);
    if (d > 0u) a1_sleep_ms(d);
    if (card != 0u) return NULL;
    return &g_mx0;
}

static void mock_mixer_close(void *mx) {
    (void)mx;
    atomic_fetch_add(&g_mx_close_calls, 1u);
}

static void *mock_mixer_get_ctl_by_name(void *mx, const char *name) {
    if (!mx || !name) return NULL;
    pthread_mutex_lock(&g_mx_mu);
    for (size_t i = 0u; i < g_num_ctls; i++) {
        if (strcmp(g_ctls[i].name, name) == 0) {
            void *p = &g_ctls[i];
            pthread_mutex_unlock(&g_mx_mu);
            return p;
        }
    }
    if (g_num_ctls < 24u) {
        struct mock_ctl_entry *c = &g_ctls[g_num_ctls++];
        memset(c, 0, sizeof(*c));
        snprintf(c->name, sizeof(c->name), "%s", name);
        if (strcmp(name, "Codec Fll1 Clock") == 0) {
            c->is_enum = true;
            c->enums[0] = "OFF";
            c->enums[1] = "FLL1";
            c->enum_cnt = 2;
        } else if (strcmp(name, "DMIC Supply Mux") == 0) {
            c->is_enum = true;
            c->enums[0] = "ON";
            c->enums[1] = "OFF";
            c->enum_cnt = 2;
        } else if (strncmp(name, "IN", 2) == 0 && strstr(name, " Mode") != NULL) {
            c->is_enum = true;
            c->enums[0] = "Digital";
            c->enums[1] = "Analog";
            c->enum_cnt = 2;
        } else if (strcmp(name, "B PCM Source") == 0 || strcmp(name, "T PCM Source") == 0) {
            c->is_enum = true;
            c->enums[0] = "ASP";
            c->enums[1] = "DSP";
            c->enum_cnt = 2;
            c->enum_idx = 1;
        }
        pthread_mutex_unlock(&g_mx_mu);
        return c;
    }
    pthread_mutex_unlock(&g_mx_mu);
    return NULL;
}

static int mock_mixer_ctl_get_value(void *ctl, unsigned int id) {
    (void)id;
    struct mock_ctl_entry *c = (struct mock_ctl_entry *)ctl;
    if (!c) return -1;
    pthread_mutex_lock(&g_mx_mu);
    int v = c->is_enum ? c->enum_idx : c->int_val;
    pthread_mutex_unlock(&g_mx_mu);
    return v;
}

static int mock_mixer_ctl_set_value(void *ctl, unsigned int id, int val) {
    (void)id;
    struct mock_ctl_entry *c = (struct mock_ctl_entry *)ctl;
    if (!c) return -1;
    atomic_fetch_add(&g_mx_write_calls, 1u);
    uint32_t d = atomic_load(&g_mx_write_delay_ms);
    if (d > 0u) a1_sleep_ms(d);
    pthread_mutex_lock(&g_mx_mu);
    c->int_val = val;
    pthread_mutex_unlock(&g_mx_mu);
    return 0;
}

static const char *mock_mixer_ctl_get_enum_string(void *ctl, unsigned int eid) {
    struct mock_ctl_entry *c = (struct mock_ctl_entry *)ctl;
    if (!c) return NULL;
    pthread_mutex_lock(&g_mx_mu);
    const char *s = (c->is_enum && (int)eid < c->enum_cnt) ? c->enums[eid] : NULL;
    pthread_mutex_unlock(&g_mx_mu);
    return s;
}

static int mock_mixer_ctl_set_enum_by_string(void *ctl, const char *str) {
    struct mock_ctl_entry *c = (struct mock_ctl_entry *)ctl;
    if (!c || !str) return -1;
    atomic_fetch_add(&g_mx_write_calls, 1u);
    uint32_t d = atomic_load(&g_mx_write_delay_ms);
    if (d > 0u) a1_sleep_ms(d);
    pthread_mutex_lock(&g_mx_mu);
    if (c->is_enum) {
        for (int i = 0; i < c->enum_cnt; i++) {
            if (strcmp(c->enums[i], str) == 0) {
                c->enum_idx = i;
                pthread_mutex_unlock(&g_mx_mu);
                return 0;
            }
        }
    }
    pthread_mutex_unlock(&g_mx_mu);
    return 0;
}

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg) {
    const struct tinyalsa_pcm_config *pcfg = (const struct tinyalsa_pcm_config *)cfg;
    if (!pcfg) { errno = EINVAL; return NULL; }
    if ((flags & TINYALSA_PCM_IN) != 0u && card == 0u) {
        if (pcfg->rate == 16000u) atomic_fetch_add(&g_pcm_open_16k_calls, 1u);
        else if (pcfg->rate == 48000u) atomic_fetch_add(&g_pcm_open_48k_calls, 1u);
        if (atomic_load(&g_fixed_48k_cap) && device <= 2u && pcfg->rate != 48000u) {
            errno = EINVAL;
            return NULL;
        }
    }
    struct mock_pcm *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->card = card;
    p->dev = device;
    p->dir = flags;
    p->rate = pcfg->rate;
    p->channels = pcfg->channels;
    p->state = 2; /* PREPARED */
    return p;
}

static int mock_pcm_is_ready(const void *pcm) {
    return pcm ? 1 : 0;
}

static int mock_pcm_close(void *pcm) {
    free(pcm);
    return 0;
}

static const char *mock_pcm_get_error(const void *pcm) {
    (void)pcm;
    return "mock_pcm_err";
}

static int mock_pcm_state(void *pcm) {
    const struct mock_pcm *p = (const struct mock_pcm *)pcm;
    return p ? p->state : 0;
}

static int mock_pcm_start(void *pcm) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (p) p->state = 3;
    return 0;
}

static int mock_pcm_prepare(void *pcm) {
    int rc = atomic_load(&g_pcm_prepare_rc);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    if (p) p->state = 2;
    return 0;
}

static int mock_pcm_wait(void *pcm, int timeout_ms) {
    (void)pcm;
    (void)timeout_ms;
    uint32_t d = atomic_load(&g_pcm_wait_delay_ms);
    if (d > 0u) {
        atomic_store(&g_in_pcm_wait, 1);
        atomic_fetch_add(&g_pcm_wait_entered_cnt, 1);
        a1_sleep_ms(d);
        atomic_store(&g_in_pcm_wait, 0);
    }
    return 1;
}

static int mock_pcm_writei(void *pcm, const void *data, unsigned int frames) {
    (void)pcm;
    (void)data;
    return (int)frames;
}

static int mock_pcm_readi(void *pcm, void *data, unsigned int frames) {
    struct mock_pcm *p = (struct mock_pcm *)pcm;
    uint32_t ch = (p && p->channels > 0u) ? p->channels : 2u;
    int16_t *out = (int16_t *)data;
    static const int16_t k_pat[8] = { 600, 1400, 2100, 1400, -600, -1400, -2100, -1400 };
    uint32_t base = atomic_fetch_add(&g_pcm_phase, frames);
    for (unsigned int f = 0u; f < frames; f++) {
        int16_t s = k_pat[(base + f) & 7u];
        for (uint32_t c = 0u; c < ch; c++) {
            out[f * ch + c] = s;
        }
    }
    return (int)frames;
}

static void wire_mock_hw(struct xr_audio_ctx *ctx) {
    pthread_mutex_lock(&ctx->stream_lock);
    ctx->mock_mode = false;
    ctx->dsp_hw_verified = true;
    ctx->smartpa_protected = true;
    ctx->ar_handle = (void *)(uintptr_t)0x1;
    ctx->fn_ar_apply_and_update = mock_ar_apply_i;
    ctx->fn_ar_reset_and_update = mock_ar_reset_i;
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
    ctx->fn_mixer_open = mock_mixer_open;
    ctx->fn_mixer_close = mock_mixer_close;
    ctx->fn_mixer_get_ctl_by_name = mock_mixer_get_ctl_by_name;
    ctx->fn_mixer_ctl_get_value = mock_mixer_ctl_get_value;
    ctx->fn_mixer_ctl_set_value = mock_mixer_ctl_set_value;
    ctx->fn_mixer_ctl_get_enum_string = mock_mixer_ctl_get_enum_string;
    ctx->fn_mixer_ctl_set_enum_by_string = mock_mixer_ctl_set_enum_by_string;
    pthread_mutex_unlock(&ctx->stream_lock);
    (void)mock_ar_apply;
}

struct bridge_thr_arg {
    struct dijun_bridge_server *srv;
    atomic_int stop;
};

static void *bridge_poll_thr(void *arg) {
    struct bridge_thr_arg *ba = (struct bridge_thr_arg *)arg;
    while (atomic_load(&ba->stop) == 0) {
        (void)dijun_bridge_poll_once(ba->srv, 5);
    }
    return NULL;
}

static void fill_cap_attrs(struct AudioDeviceDescriptorVdi *desc,
                           struct AudioSampleAttributesVdi *attrs,
                           uint32_t rate, uint32_t ch) {
    memset(desc, 0, sizeof(*desc));
    desc->portId = 1u;
    desc->pins = PIN_VDI_IN_MIC;
    desc->desc = "Builtin_Mic_In";
    memset(attrs, 0, sizeof(*attrs));
    attrs->type = AUDIO_VDI_IN_MEDIA;
    attrs->interleaved = true;
    attrs->format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    attrs->sampleRate = rate;
    attrs->channelCount = ch;
    attrs->period = 1024u;
    attrs->frameSize = ch * 2u;
    attrs->isBigEndian = false;
    attrs->sourceType = 1;
}

/* ---------------- A1-T1: CreateCapture Fast Path & Caches ---------------- */

static void test_a1_t1_create_capture_fast_path(const char *work) {
    reset_mock_hw();
    atomic_store(&g_mx_open_delay_ms, 25u);
    atomic_store(&g_mx_write_delay_ms, 8u);
    atomic_store(&g_fixed_48k_cap, true);

    char sdir[96], apath[128];
    snprintf(sdir, sizeof(sdir), "%.64s/a1t1", work);
    mk_dir_p(sdir);
    snprintf(apath, sizeof(apath), "%s/audio.v1", sdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", apath, 1);

    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.stage_mask = 1u;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;

    struct dijun_bridge_server srv;
    CHECK_A1(dijun_bridge_init(&srv, &cfg) == 0, "T1 bridge_init");
    wire_mock_hw(&srv.audio);

    struct bridge_thr_arg ba = { .srv = &srv, .stop = 0 };
    pthread_t bthr;
    CHECK_A1(pthread_create(&bthr, NULL, bridge_poll_thr, &ba) == 0, "T1 poll_thr");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK_A1(mgr != NULL, "T1 AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi adesc;
    memset(&adesc, 0, sizeof(adesc));
    adesc.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A1(mgr && mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "T1 LoadAdapter");

    struct AudioDeviceDescriptorVdi cdesc;
    struct AudioSampleAttributesVdi cattrs;
    fill_cap_attrs(&cdesc, &cattrs, 16000u, 2u);

    /* Open #1 primes card0 mixer cache, input ctl cache, and 16k->48k rate cache */
    struct IAudioCaptureVdi *cap1 = NULL;
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap1) == 0 && cap1 != NULL, "T1 CreateCapture #1");
    CHECK_A1(atomic_load(&g_pcm_open_16k_calls) == 2u, "T1 #1 attempted 16k before 48k fallback");
    CHECK_A1(atomic_load(&g_pcm_open_48k_calls) == 1u, "T1 #1 opened 48k fallback");
    if (cap1) CHECK_A1(adp->DestroyCapture(adp, cap1) == 0, "T1 DestroyCapture #1");

    uint32_t opens_after_1 = atomic_load(&g_mx_open_calls);
    uint32_t writes_after_1 = atomic_load(&g_mx_write_calls);
    uint32_t opens_16k_after_1 = atomic_load(&g_pcm_open_16k_calls);
    CHECK_A1(opens_after_1 == 1u, "T1 cached card0 mixer opened once (%u)", opens_after_1);

    /* Open #2 & #3 under slow mixer mock must skip slow mixer/16k retry and finish <30ms */
    for (int iter = 2; iter <= 4; iter++) {
        uint64_t t0 = a1_mono_ms();
        struct IAudioCaptureVdi *cap = NULL;
        int32_t rc = adp->CreateCapture(adp, &cdesc, &cattrs, &cap);
        uint64_t elapsed = a1_mono_ms() - t0;
        CHECK_A1(rc == 0 && cap != NULL, "T1 CreateCapture #%d rc=%d", iter, rc);
        CHECK_A1(elapsed < 30ull, "T1 CreateCapture #%d elapsed=%llums < 30ms",
                 iter, (unsigned long long)elapsed);
        if (cap) {
            CHECK_A1(cap->Start(cap) == 0, "T1 Start #%d", iter);
            int8_t buf[640];
            uint32_t flen = sizeof(buf);
            uint64_t rbytes = 0u;
            CHECK_A1(cap->CaptureFrame(cap, buf, &flen, &rbytes) == 0 && rbytes == sizeof(buf),
                     "T1 CaptureFrame #%d", iter);
            CHECK_A1(cap->Stop(cap) == 0, "T1 Stop #%d", iter);
            CHECK_A1(adp->DestroyCapture(adp, cap) == 0, "T1 Destroy #%d", iter);
        }
    }

    CHECK_A1(atomic_load(&g_mx_open_calls) == opens_after_1, "T1 zero new card0 mixer opens");
    CHECK_A1(atomic_load(&g_mx_write_calls) == writes_after_1, "T1 zero redundant mixer writes");
    CHECK_A1(atomic_load(&g_pcm_open_16k_calls) == opens_16k_after_1, "T1 zero 16k retries after rate cache");

    /* Route change invalidates in_ctl_synced -> #5 reinforces FLL1/clock once without new mixer_open, #6 fast-skips */
    CHECK_A1(xr_audio_set_route(&srv.audio, DIJUN_AUDIO_ROUTE_WIRED_HEADSET) == 0, "T1 route wired");
    CHECK_A1(srv.audio.in_ctl_synced == false, "T1 wired headset invalidated in_ctl_synced");
    uint32_t w_before_resync = atomic_load(&g_mx_write_calls);
    struct IAudioCaptureVdi *cap5 = NULL;
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap5) == 0 && cap5 != NULL, "T1 CreateCapture #5");
    uint32_t w_after_5 = atomic_load(&g_mx_write_calls);
    CHECK_A1(w_after_5 > w_before_resync,
             "T1 post-route-invalidation reinforces Bug 2E input ctls (%u > %u)",
             w_after_5, w_before_resync);
    CHECK_A1(atomic_load(&g_mx_open_calls) == opens_after_1, "T1 #5 reused cached card0 mixer");
    CHECK_A1(srv.audio.in_ctl_synced == true, "T1 #5 restored in_ctl_synced");
    if (cap5) CHECK_A1(adp->DestroyCapture(adp, cap5) == 0, "T1 Destroy #5");

    struct IAudioCaptureVdi *cap6 = NULL;
    uint64_t t6 = a1_mono_ms();
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap6) == 0 && cap6 != NULL, "T1 CreateCapture #6");
    uint64_t e6 = a1_mono_ms() - t6;
    CHECK_A1(e6 < 30ull, "T1 CreateCapture #6 post-resync cached fast (<30ms, got %llu)",
             (unsigned long long)e6);
    CHECK_A1(atomic_load(&g_mx_write_calls) == w_after_5,
             "T1 #6 fast-skipped all input ctl writes (%u == %u)",
             atomic_load(&g_mx_write_calls), w_after_5);
    if (cap6) CHECK_A1(adp->DestroyCapture(adp, cap6) == 0, "T1 Destroy #6");

    CHECK_A1(mgr->UnloadAdapter(mgr, adp) == 0 && AudioManagerDestroyIfInstance(mgr) == 0, "T1 teardown");

    atomic_store(&ba.stop, 1);
    pthread_join(bthr, NULL);
    CHECK_A1(srv.audio.stat_card0_mixer_opens == 1ull, "T1 stat_card0_mixer_opens==1");
    CHECK_A1(srv.audio.stat_in_ctl_skips >= 3ull, "T1 stat_in_ctl_skips>=3 (%llu)",
             (unsigned long long)srv.audio.stat_in_ctl_skips);
    dijun_bridge_shutdown(&srv);
    unsetenv("DIJUN_AUDIO_SOCK_PATH");

    const char *dlog = getenv("DIJUN_AUDIO_VDI_DIAG_LOG");
    char logbuf[4096];
    CHECK_A1(dlog && read_str_file(dlog, logbuf, sizeof(logbuf)) &&
             strstr(logbuf, "elapsed_ms=") != NULL,
             "T1 vdi diag contains elapsed_ms=");
}

/* ---------------- A1-T2: Lock-Free Shared Reuse & Preemption ---------------- */

struct cap_worker_arg {
    struct IAudioCaptureVdi *cap;
    int32_t rc;
    uint64_t rbytes;
    uint32_t frame_bytes;
};

static void *cap_frame_worker(void *arg) {
    struct cap_worker_arg *ca = (struct cap_worker_arg *)arg;
    int8_t *buf = calloc(1, ca->frame_bytes);
    uint32_t flen = ca->frame_bytes;
    ca->rc = ca->cap->CaptureFrame(ca->cap, buf, &flen, &ca->rbytes);
    free(buf);
    return NULL;
}

struct pull_preempt_arg {
    struct xr_audio_ctx *ctx;
    uint32_t sid;
    uint32_t req_frames;
    int rc;
    struct dijun_audio_xfer_resp resp;
};

static void *direct_pull_thr(void *arg) {
    struct pull_preempt_arg *pa = (struct pull_preempt_arg *)arg;
    pa->rc = xr_audio_pull_capture(pa->ctx, pa->sid, pa->req_frames, &pa->resp);
    return NULL;
}

static void test_a1_t2_lockfree_shared_reuse_and_preemption(const char *work) {
    reset_mock_hw();

    char sdir[96], apath[128];
    snprintf(sdir, sizeof(sdir), "%.64s/a1t2", work);
    mk_dir_p(sdir);
    snprintf(apath, sizeof(apath), "%s/audio.v1", sdir);
    setenv("DIJUN_AUDIO_SOCK_PATH", apath, 1);

    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.stage_mask = 1u;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;

    struct dijun_bridge_server srv;
    CHECK_A1(dijun_bridge_init(&srv, &cfg) == 0, "T2 bridge_init");
    wire_mock_hw(&srv.audio);

    struct bridge_thr_arg ba = { .srv = &srv, .stop = 0 };
    pthread_t bthr;
    CHECK_A1(pthread_create(&bthr, NULL, bridge_poll_thr, &ba) == 0, "T2 poll_thr");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi adesc;
    memset(&adesc, 0, sizeof(adesc));
    adesc.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A1(mgr && mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "T2 LoadAdapter");

    struct AudioDeviceDescriptorVdi cdesc;
    struct AudioSampleAttributesVdi a48, a16;
    fill_cap_attrs(&cdesc, &a48, 48000u, 2u);
    fill_cap_attrs(&cdesc, &a16, 16000u, 2u);

    struct IAudioCaptureVdi *cap1 = NULL;
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &a48, &cap1) == 0 && cap1 != NULL, "T2 CreateCapture #1 48k");
    CHECK_A1(cap1 && cap1->Start(cap1) == 0, "T2 Start #1");

    /* Arm 60ms blocking pcm_wait on Capture #1 while holding cap_hw_lock */
    atomic_store(&g_in_pcm_wait, 0);
    atomic_store(&g_pcm_wait_entered_cnt, 0);
    atomic_store(&g_pcm_wait_delay_ms, 60u);

    struct cap_worker_arg cwa = { .cap = cap1, .rc = -1, .rbytes = 0u, .frame_bytes = 3840u };
    pthread_t cthr;
    CHECK_A1(pthread_create(&cthr, NULL, cap_frame_worker, &cwa) == 0, "T2 cap_frame_worker #1");
    for (int i = 0; i < 200 && atomic_load(&g_pcm_wait_entered_cnt) == 0; i++) {
        a1_sleep_ms(1u);
    }
    CHECK_A1(atomic_load(&g_pcm_wait_entered_cnt) >= 1, "T2 #1 holding cap_hw_lock in pcm_wait");

    /* CreateCapture #2 (16k reusing 48k shared_cap_pcm) must NOT wait on cap_hw_lock (<20ms) */
    struct IAudioCaptureVdi *cap2 = NULL;
    uint64_t t_open2 = a1_mono_ms();
    int32_t rc2 = adp->CreateCapture(adp, &cdesc, &a16, &cap2);
    uint64_t dt_open2 = a1_mono_ms() - t_open2;
    CHECK_A1(rc2 == 0 && cap2 != NULL, "T2 CreateCapture #2 16k shared reuse");
    CHECK_A1(dt_open2 < 20ull, "T2 lock-free shared reuse open dt=%llums < 20ms",
             (unsigned long long)dt_open2);
    pthread_join(cthr, NULL);
    CHECK_A1(cwa.rc == 0 && cwa.rbytes == 3840u, "T2 Capture #1 worker succeeded rc=%d", cwa.rc);

    /* Arm another 60ms pcm_wait on Capture #1 and verify non-last DestroyCapture #2 is <20ms */
    atomic_store(&g_pcm_wait_entered_cnt, 0);
    struct cap_worker_arg cwa2 = { .cap = cap1, .rc = -1, .rbytes = 0u, .frame_bytes = 3840u };
    CHECK_A1(pthread_create(&cthr, NULL, cap_frame_worker, &cwa2) == 0, "T2 cap_frame_worker #2");
    for (int i = 0; i < 200 && atomic_load(&g_pcm_wait_entered_cnt) == 0; i++) {
        a1_sleep_ms(1u);
    }
    CHECK_A1(atomic_load(&g_pcm_wait_entered_cnt) >= 1, "T2 #1 re-entered pcm_wait");

    uint64_t t_cls2 = a1_mono_ms();
    int32_t rc_cls2 = adp->DestroyCapture(adp, cap2);
    uint64_t dt_cls2 = a1_mono_ms() - t_cls2;
    CHECK_A1(rc_cls2 == 0, "T2 non-last DestroyCapture #2");
    CHECK_A1(dt_cls2 < 20ull, "T2 lock-free non-last close dt=%llums < 20ms",
             (unsigned long long)dt_cls2);
    pthread_join(cthr, NULL);

    CHECK_A1(cap1->Stop(cap1) == 0, "T2 Stop #1");
    CHECK_A1(adp->DestroyCapture(adp, cap1) == 0, "T2 Destroy #1");
    CHECK_A1(mgr->UnloadAdapter(mgr, adp) == 0 && AudioManagerDestroyIfInstance(mgr) == 0, "T2 VDI teardown");

    atomic_store(&ba.stop, 1);
    pthread_join(bthr, NULL);

    /* Direct test of non-blocking set_route during Phase 2 AND route_switch_waiters preemption */
    atomic_store(&g_pcm_wait_delay_ms, 50u);
    atomic_store(&g_pcm_wait_entered_cnt, 0);
    struct dijun_audio_open_req oreq;
    memset(&oreq, 0, sizeof(oreq));
    oreq.sample_rate = 48000u;
    oreq.channels = 2u;
    oreq.bit_width = 16u;
    oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    oreq.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    oreq.ring_frames = 4096u;
    struct dijun_audio_open_resp oresp;
    int sfd = -1, efd = -1;
    CHECK_A1(xr_audio_open_stream(&srv.audio, true, &oreq, &oresp, &sfd, &efd) == 0, "T2 direct open");
    if (sfd >= 0) close(sfd);
    if (efd >= 0) close(efd);
    CHECK_A1(xr_audio_stream_ctl(&srv.audio, DIJUN_AUDIO_OP_START_CAPTURE, oresp.stream_id, 0u) == 0,
             "T2 direct start");

    struct pull_preempt_arg ppa = { .ctx = &srv.audio, .sid = oresp.stream_id, .req_frames = 3840u, .rc = -1 };
    memset(&ppa.resp, 0, sizeof(ppa.resp));
    pthread_t pthr;
    CHECK_A1(pthread_create(&pthr, NULL, direct_pull_thr, &ppa) == 0, "T2 pull thr");
    for (int i = 0; i < 200 && atomic_load(&g_pcm_wait_entered_cnt) == 0; i++) {
        a1_sleep_ms(1u);
    }
    CHECK_A1(atomic_load(&g_pcm_wait_entered_cnt) >= 1, "T2 direct pull entered Phase 2");
    uint64_t t_sr = a1_mono_ms();
    CHECK_A1(xr_audio_set_route(&srv.audio, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "T2 non-blocking set_route");
    uint64_t dt_sr = a1_mono_ms() - t_sr;
    CHECK_A1(dt_sr < 20ull, "T2 set_route did not block on 50ms Phase 2 (dt=%llums)",
             (unsigned long long)dt_sr);
    __atomic_fetch_add(&srv.audio.route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_join(pthr, NULL);
    __atomic_fetch_sub(&srv.audio.route_switch_waiters, 1u, __ATOMIC_RELEASE);
    CHECK_A1(ppa.rc == 0 && ppa.resp.processed_frames > 0u && ppa.resp.processed_frames < 3840u,
             "T2 pull preempted cleanly (processed=%u < 3840)", ppa.resp.processed_frames);

    CHECK_A1(xr_audio_close_stream(&srv.audio, oresp.stream_id) == 0, "T2 direct close");
    dijun_bridge_shutdown(&srv);
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
}

/* ---------------- A1-T3: Epoch Fencing & Split-Brain Matrix ---------------- */

struct slow_ctl_thr_arg {
    struct xr_audio_ctx *ctx;
    uint32_t sid;
    int rc_stop;
    int rc_start;
};

static void *mid_pull_stop_start_thr(void *arg) {
    struct slow_ctl_thr_arg *sa = (struct slow_ctl_thr_arg *)arg;
    sa->rc_stop = xr_audio_stream_ctl(sa->ctx, DIJUN_AUDIO_OP_STOP_CAPTURE, sa->sid, 0u);
    sa->rc_start = xr_audio_stream_ctl(sa->ctx, DIJUN_AUDIO_OP_START_CAPTURE, sa->sid, 0u);
    return NULL;
}

/* Custom mock server for A1-T3b (VDI split-brain) & A1-T4a (sc_rpc_timed wraparound) */
struct custom_sc_mock {
    char sock_path[108];
    int lfd;
    atomic_int stop;
    atomic_int hang_stop_once;
    atomic_int err_stop_once;
    atomic_int pull_delay_ms;
    atomic_int inject_stale_n;
    atomic_int send_future_seq;
    atomic_int stall_all_replies;
    atomic_int err_pull_epipe;
    atomic_uint cap_bpf;
    atomic_bool attach_stale_fds;
    int cap_memfd;
    int cap_evtfd;
    struct dijun_audio_shm_ring *cap_ring;
    size_t cap_bytes;
    pthread_t thr;
};

static void *custom_sc_mock_loop(void *arg) {
    struct custom_sc_mock *m = (struct custom_sc_mock *)arg;
    int cfds[8];
    for (size_t i = 0u; i < 8u; i++) cfds[i] = -1;

    while (atomic_load(&m->stop) == 0) {
        struct pollfd pfds[9];
        int pmap[9];
        nfds_t nfds = 0u;
        pfds[nfds].fd = m->lfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pmap[nfds] = -1;
        nfds++;
        for (size_t i = 0u; i < 8u; i++) {
            if (cfds[i] >= 0) {
                pfds[nfds].fd = cfds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                pmap[nfds] = (int)i;
                nfds++;
            }
        }
        int pr = poll(pfds, nfds, 10);
        if (pr <= 0) continue;

        if ((pfds[0].revents & POLLIN) != 0) {
            int nfd = accept4(m->lfd, NULL, NULL, SOCK_CLOEXEC);
            if (nfd >= 0) {
                bool placed = false;
                for (size_t i = 0u; i < 8u; i++) {
                    if (cfds[i] < 0) { cfds[i] = nfd; placed = true; break; }
                }
                if (!placed) close(nfd);
            }
        }

        for (nfds_t pi = 1u; pi < nfds; pi++) {
            if (pfds[pi].revents == 0) continue;
            int idx = pmap[pi];
            int cfd = cfds[idx];
            if (cfd < 0) continue;

            struct dijun_sc_hdr hdr;
            uint8_t payload[512];
            int infds[DIJUN_SC_MAX_FDS];
            size_t infd_n = 0u;
            int rrc = dijun_sc_recv_frame(cfd, &hdr, payload, sizeof(payload), infds, DIJUN_SC_MAX_FDS, &infd_n);
            for (size_t i = 0u; i < infd_n; i++) close(infds[i]);
            if (rrc != 0) {
                close(cfd);
                cfds[idx] = -1;
                continue;
            }

            if (atomic_load(&m->stall_all_replies) != 0) {
                a1_sleep_ms(140u);
                continue;
            }

            /* Optionally inject stale responses (with SCM_RIGHTS FDs) before valid reply */
            int nstale = atomic_exchange(&m->inject_stale_n, 0);
            if (nstale > 0) {
                bool with_fds = atomic_load(&m->attach_stale_fds);
                for (int si = 0; si < nstale; si++) {
                    struct dijun_sc_hdr sh = {
                        .magic = DIJUN_SC_MAGIC,
                        .version = DIJUN_SC_VERSION,
                        .subsys = DIJUN_SUBSYS_AUDIO,
                        .msg_type = DIJUN_MSG_RESP,
                        .opcode = (si & 1) ? DIJUN_AUDIO_OP_STOP_CAPTURE : hdr.opcode,
                        .fd_count = 0u,
                        .req_id = hdr.req_id - (uint32_t)(nstale - si),
                        .payload_len = 0u,
                        .status = 0,
                    };
                    int pfd[2] = { -1, -1 };
                    size_t s_fds = 0u;
                    if (with_fds && pipe2(pfd, O_CLOEXEC) == 0) {
                        sh.fd_count = 1u;
                        s_fds = 1u;
                        close(pfd[1]);
                    }
                    (void)dijun_sc_send_frame(cfd, &sh, NULL, s_fds ? &pfd[0] : NULL, s_fds);
                    if (s_fds > 0u) close(pfd[0]);
                }
            }

            if (atomic_exchange(&m->send_future_seq, 0) != 0) {
                struct dijun_sc_hdr fh = {
                    .magic = DIJUN_SC_MAGIC,
                    .version = DIJUN_SC_VERSION,
                    .subsys = DIJUN_SUBSYS_AUDIO,
                    .msg_type = DIJUN_MSG_RESP,
                    .opcode = hdr.opcode,
                    .fd_count = 0u,
                    .req_id = hdr.req_id + 1u,
                    .payload_len = 0u,
                    .status = 0,
                };
                (void)dijun_sc_send_frame(cfd, &fh, NULL, NULL, 0u);
                continue;
            }

            struct dijun_sc_hdr rh = {
                .magic = DIJUN_SC_MAGIC,
                .version = DIJUN_SC_VERSION,
                .subsys = DIJUN_SUBSYS_AUDIO,
                .msg_type = DIJUN_MSG_RESP,
                .opcode = hdr.opcode,
                .fd_count = 0u,
                .req_id = hdr.req_id,
                .payload_len = 0u,
                .status = 0,
            };

            if (hdr.opcode == DIJUN_AUDIO_OP_STATUS) {
                struct dijun_audio_status_resp st;
                memset(&st, 0, sizeof(st));
                st.backend_ready = 1u;
                st.smartpa_protected = 1u;
                st.capture_ready = 1u;
                st.active_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
                st.active_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
                rh.payload_len = sizeof(st);
                (void)dijun_sc_send_frame(cfd, &rh, &st, NULL, 0u);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_OPEN_CAPTURE &&
                       hdr.payload_len == sizeof(struct dijun_audio_open_req)) {
                struct dijun_audio_open_req oreq;
                memcpy(&oreq, payload, sizeof(oreq));
                uint32_t capf = 4096u;
                uint32_t ch = oreq.channels ? oreq.channels : 2u;
                uint32_t bpf = ch * 2u;
                atomic_store(&m->cap_bpf, bpf);
                size_t bytes = DIJUN_AUDIO_SHM_HEADER_BYTES + (size_t)capf * bpf;
                int mfd = memfd_create("a1_mock_cap", MFD_CLOEXEC);
                int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                if (mfd >= 0 && efd >= 0 && ftruncate(mfd, (off_t)bytes) == 0) {
                    void *mp = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
                    if (mp != MAP_FAILED) {
                        if (m->cap_ring && m->cap_bytes > 0u) munmap(m->cap_ring, m->cap_bytes);
                        if (m->cap_memfd >= 0) close(m->cap_memfd);
                        if (m->cap_evtfd >= 0) close(m->cap_evtfd);
                        m->cap_ring = (struct dijun_audio_shm_ring *)mp;
                        m->cap_bytes = bytes;
                        m->cap_memfd = mfd;
                        m->cap_evtfd = efd;
                        memset(m->cap_ring, 0, bytes);
                        m->cap_ring->magic = DIJUN_AUDIO_RING_MAGIC;
                        m->cap_ring->version = 1u;
                        m->cap_ring->sample_rate = oreq.sample_rate;
                        m->cap_ring->channels = ch;
                        m->cap_ring->bytes_per_frame = bpf;
                        m->cap_ring->capacity_frames = capf;
                        m->cap_ring->stream_flags = oreq.stream_flags;
                        m->cap_ring->route_id = oreq.initial_route;

                        struct dijun_audio_open_resp oresp;
                        memset(&oresp, 0, sizeof(oresp));
                        oresp.stream_id = 77u;
                        oresp.pcm_device_id = 2u;
                        oresp.ring_bytes = (uint32_t)bytes;
                        oresp.capacity_frames = capf;
                        oresp.stream_flags = oreq.stream_flags;
                        int sfds[2] = { mfd, efd };
                        rh.fd_count = 2u;
                        rh.payload_len = sizeof(oresp);
                        (void)dijun_sc_send_frame(cfd, &rh, &oresp, sfds, 2u);
                        continue;
                    }
                }
                if (mfd >= 0) close(mfd);
                if (efd >= 0) close(efd);
                rh.status = -ENOMEM;
                (void)dijun_sc_send_frame(cfd, &rh, NULL, NULL, 0u);
            } else if (hdr.opcode == DIJUN_AUDIO_OP_STOP_CAPTURE) {
                if (atomic_exchange(&m->hang_stop_once, 0) != 0) {
                    a1_sleep_ms(100u);
                    (void)dijun_sc_send_frame(cfd, &rh, NULL, NULL, 0u);
                } else if (atomic_exchange(&m->err_stop_once, 0) != 0) {
                    rh.status = -EIO;
                    (void)dijun_sc_send_frame(cfd, &rh, NULL, NULL, 0u);
                } else {
                    (void)dijun_sc_send_frame(cfd, &rh, NULL, NULL, 0u);
                }
            } else if (hdr.opcode == DIJUN_AUDIO_OP_PULL_CAPTURE &&
                       hdr.payload_len == sizeof(struct dijun_audio_stream_cmd)) {
                struct dijun_audio_stream_cmd cmd;
                memcpy(&cmd, payload, sizeof(cmd));
                uint32_t dms = (uint32_t)atomic_load(&m->pull_delay_ms);
                if (dms > 0u) a1_sleep_ms(dms);
                if (atomic_load(&m->err_pull_epipe) != 0) {
                    rh.status = -EPIPE;
                    (void)dijun_sc_send_frame(cfd, &rh, NULL, NULL, 0u);
                    continue;
                }
                struct dijun_audio_xfer_resp xresp;
                memset(&xresp, 0, sizeof(xresp));
                if (m->cap_ring) {
                    uint32_t capf = m->cap_ring->capacity_frames;
                    uint32_t bpf = atomic_load(&m->cap_bpf);
                    uint32_t prod = cmd.arg_u32 ? cmd.arg_u32 : 160u;
                    if (prod > capf / 2u) prod = capf / 2u;
                    uint64_t wr = __atomic_load_n(&m->cap_ring->write_frames, __ATOMIC_RELAXED);
                    uint8_t *base = (uint8_t *)m->cap_ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
                    for (uint32_t f = 0u; f < prod; f++) {
                        uint32_t idx = (uint32_t)((wr + f) & (capf - 1u));
                        int16_t val = 1024;
                        for (uint32_t bi = 0u; bi < bpf; bi += 2u) {
                            memcpy(base + (size_t)idx * bpf + bi, &val, 2u);
                        }
                    }
                    __atomic_store_n(&m->cap_ring->write_frames, wr + prod, __ATOMIC_RELEASE);
                    xresp.processed_frames = prod;
                    xresp.avail_frames = prod;
                    xresp.total_frames = wr + prod;
                }
                rh.payload_len = sizeof(xresp);
                (void)dijun_sc_send_frame(cfd, &rh, &xresp, NULL, 0u);
            } else {
                (void)dijun_sc_send_frame(cfd, &rh, NULL, NULL, 0u);
            }
        }
    }
    for (size_t i = 0u; i < 8u; i++) {
        if (cfds[i] >= 0) close(cfds[i]);
    }
    if (m->cap_ring && m->cap_bytes > 0u) { munmap(m->cap_ring, m->cap_bytes); m->cap_ring = NULL; }
    if (m->cap_memfd >= 0) { close(m->cap_memfd); m->cap_memfd = -1; }
    if (m->cap_evtfd >= 0) { close(m->cap_evtfd); m->cap_evtfd = -1; }
    return NULL;
}

static void start_custom_mock(struct custom_sc_mock *m, const char *sdir) {
    memset(m, 0, sizeof(*m));
    m->cap_memfd = -1;
    m->cap_evtfd = -1;
    mk_dir_p(sdir);
    snprintf(m->sock_path, sizeof(m->sock_path), "%.96s/audio.v1", sdir);
    (void)unlink(m->sock_path);
    m->lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", m->sock_path);
    CHECK_A1(m->lfd >= 0 && bind(m->lfd, (struct sockaddr *)&sun, sizeof(sun)) == 0 &&
             listen(m->lfd, 8) == 0, "custom_mock bind/listen");
    atomic_store(&m->stop, 0);
    CHECK_A1(pthread_create(&m->thr, NULL, custom_sc_mock_loop, m) == 0, "custom_mock thr");
}

static void stop_custom_mock(struct custom_sc_mock *m) {
    atomic_store(&m->stop, 1);
    pthread_join(m->thr, NULL);
    if (m->lfd >= 0) close(m->lfd);
    (void)unlink(m->sock_path);
}

static void test_a1_t3_epoch_fencing_and_split_brain(const char *work) {
    /* 3a: Sidecar backend single-stream epoch drop, peer_epochs fanout drop, prepare fail */
    reset_mock_hw();
    struct xr_audio_ctx ctx;
    CHECK_A1(xr_audio_init(&ctx, true) == 0, "T3a xr_audio_init");
    wire_mock_hw(&ctx);

    struct dijun_audio_open_req r1 = {
        .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
        .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY, .initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
        .ring_frames = 4096u,
    };
    struct dijun_audio_open_req r2 = r1;
    r2.sample_rate = 16000u;

    struct dijun_audio_open_resp resp1, resp2;
    int sfd1 = -1, efd1 = -1, sfd2 = -1, efd2 = -1;
    CHECK_A1(xr_audio_open_stream(&ctx, true, &r1, &resp1, &sfd1, &efd1) == 0, "T3a open s1");
    CHECK_A1(xr_audio_open_stream(&ctx, true, &r2, &resp2, &sfd2, &efd2) == 0, "T3a open s2");
    if (sfd1 >= 0) close(sfd1);
    if (efd1 >= 0) close(efd1);
    if (sfd2 >= 0) close(sfd2);
    if (efd2 >= 0) close(efd2);

    struct xr_audio_stream *st1 = NULL, *st2 = NULL;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx.streams[i].in_use && ctx.streams[i].stream_id == resp1.stream_id) st1 = &ctx.streams[i];
        if (ctx.streams[i].in_use && ctx.streams[i].stream_id == resp2.stream_id) st2 = &ctx.streams[i];
    }
    CHECK_A1(st1 && st2 && st1->uses_shared_cap && st2->uses_shared_cap, "T3a both shared_cap");
    CHECK_A1(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp1.stream_id, 0u) == 0, "T3a start s1");
    CHECK_A1(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp2.stream_id, 0u) == 0, "T3a start s2");

    /* Peer s2 does STOP->START while s1 holds Phase 2 pcm_wait -> s2 peer_epoch mismatches */
    atomic_store(&g_pcm_wait_delay_ms, 50u);
    atomic_store(&g_pcm_wait_entered_cnt, 0);
    struct pull_preempt_arg pa = { .ctx = &ctx, .sid = resp1.stream_id, .req_frames = 480u, .rc = -1 };
    pthread_t pthr;
    CHECK_A1(pthread_create(&pthr, NULL, direct_pull_thr, &pa) == 0, "T3a pull s1");
    for (int i = 0; i < 200 && atomic_load(&g_pcm_wait_entered_cnt) == 0; i++) a1_sleep_ms(1u);

    struct slow_ctl_thr_arg sa2 = { .ctx = &ctx, .sid = resp2.stream_id };
    mid_pull_stop_start_thr(&sa2);
    CHECK_A1(sa2.rc_stop == 0 && sa2.rc_start == 0, "T3a s2 stop+start while s1 in pcm_wait");
    pthread_join(pthr, NULL);
    CHECK_A1(pa.rc == 0, "T3a s1 pull ok");
    CHECK_A1(ctx.stat_cap_peer_epoch_drops >= 1ull, "T3a stat_cap_peer_epoch_drops>=1 (%llu)",
             (unsigned long long)ctx.stat_cap_peer_epoch_drops);
    if (st2 && st2->ring) {
        uint64_t wr2 = __atomic_load_n(&st2->ring->write_frames, __ATOMIC_ACQUIRE);
        uint64_t rd2 = __atomic_load_n(&st2->ring->read_frames, __ATOMIC_ACQUIRE);
        CHECK_A1(wr2 == rd2, "T3a s2 zero stale fanout frames (wr=%llu rd=%llu)",
                 (unsigned long long)wr2, (unsigned long long)rd2);
    }

    /* Drain s1 ring so pa_self actually enters hardware Phase 2, then STOP+START mid-pull */
    if (st1 && st1->ring) {
        uint64_t wr_cur = __atomic_load_n(&st1->ring->write_frames, __ATOMIC_ACQUIRE);
        __atomic_store_n(&st1->ring->read_frames, wr_cur, __ATOMIC_RELEASE);
    }
    atomic_store(&g_pcm_wait_entered_cnt, 0);
    struct pull_preempt_arg pa_self = { .ctx = &ctx, .sid = resp1.stream_id, .req_frames = 480u, .rc = 0 };
    CHECK_A1(pthread_create(&pthr, NULL, direct_pull_thr, &pa_self) == 0, "T3a pull self");
    for (int i = 0; i < 200 && atomic_load(&g_pcm_wait_entered_cnt) == 0; i++) a1_sleep_ms(1u);
    CHECK_A1(atomic_load(&g_pcm_wait_entered_cnt) >= 1, "T3a s1 entered Phase 2 pcm_wait");

    struct slow_ctl_thr_arg sa1 = { .ctx = &ctx, .sid = resp1.stream_id };
    mid_pull_stop_start_thr(&sa1);
    CHECK_A1(sa1.rc_stop == 0 && sa1.rc_start == 0, "T3a s1 stop+start mid-pull");
    pthread_join(pthr, NULL);
    CHECK_A1(pa_self.rc == -EPIPE, "T3a mid-pull self epoch fenced rc=%d (-EPIPE)", pa_self.rc);
    CHECK_A1(ctx.stat_cap_epoch_drops >= 1ull, "T3a stat_cap_epoch_drops>=1 (%llu)",
             (unsigned long long)ctx.stat_cap_epoch_drops);
    if (st1 && st1->ring) {
        uint64_t wr1 = __atomic_load_n(&st1->ring->write_frames, __ATOMIC_ACQUIRE);
        uint64_t rd1 = __atomic_load_n(&st1->ring->read_frames, __ATOMIC_ACQUIRE);
        CHECK_A1(wr1 == rd1, "T3a s1 ring unpolluted after epoch drop (wr=%llu rd=%llu)",
                 (unsigned long long)wr1, (unsigned long long)rd1);
    }

    /* Fail-closed START_CAPTURE when pcm_prepare fails (stop shared peer s2 first so prepare runs) */
    CHECK_A1(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_CAPTURE, resp2.stream_id, 0u) == 0, "T3a stop s2");
    CHECK_A1(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_CAPTURE, resp1.stream_id, 0u) == 0, "T3a stop s1 prep");
    atomic_store(&g_pcm_prepare_rc, -EIO);
    int prep_fail = xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp1.stream_id, 0u);
    CHECK_A1(prep_fail == -EIO, "T3a START_CAPTURE prepare fail -> -EIO (got %d)", prep_fail);
    CHECK_A1(st1 && !__atomic_load_n(&st1->running, __ATOMIC_ACQUIRE) && st1->cap_needs_prepare,
             "T3a running remains false & cap_needs_prepare remains true");
    atomic_store(&g_pcm_prepare_rc, 0);
    CHECK_A1(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp1.stream_id, 0u) == 0 &&
             st1 && __atomic_load_n(&st1->running, __ATOMIC_ACQUIRE) && !st1->cap_needs_prepare,
             "T3a START_CAPTURE recovers cleanly once prepare succeeds");

    CHECK_A1(xr_audio_close_stream(&ctx, resp1.stream_id) == 0, "T3a close s1");
    CHECK_A1(xr_audio_close_stream(&ctx, resp2.stream_id) == 0, "T3a close s2");
    xr_audio_deinit(&ctx);

    /* 3b: VDI split-brain timeout/error preservation, concurrent stop+frame, mmap actual frames */
    char sdir3b[96];
    snprintf(sdir3b, sizeof(sdir3b), "%.64s/a1t3b", work);
    struct custom_sc_mock mock;
    start_custom_mock(&mock, sdir3b);
    setenv("DIJUN_AUDIO_SOCK_PATH", mock.sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_RPC_TIMEOUT_MS", "70", 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi adesc;
    memset(&adesc, 0, sizeof(adesc));
    adesc.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A1(mgr && mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "T3b LoadAdapter");

    struct AudioDeviceDescriptorVdi cdesc;
    struct AudioSampleAttributesVdi cattrs;
    fill_cap_attrs(&cdesc, &cattrs, 16000u, 2u);
    struct IAudioCaptureVdi *cap = NULL;
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap) == 0 && cap != NULL, "T3b CreateCapture");
    CHECK_A1(cap && cap->Start(cap) == 0, "T3b Start");

    /* Split-brain -ETIMEDOUT on Stop preserves running=true (hang=100ms > 75ms timeout) */
    atomic_store(&mock.hang_stop_once, 1);
    int32_t stop_to_rc = cap->Stop(cap);
    CHECK_A1(stop_to_rc == -ETIMEDOUT, "T3b Stop hang -> -ETIMEDOUT (got %d)", stop_to_rc);
    int8_t tmpf[640];
    uint32_t flen = sizeof(tmpf);
    uint64_t rbytes = 0u;
    CHECK_A1(cap->CaptureFrame(cap, tmpf, &flen, &rbytes) == 0 && rbytes == sizeof(tmpf),
             "T3b CaptureFrame still succeeds after Stop -ETIMEDOUT (split-brain prevented)");

    /* Pause -EIO preserves running=true & stopping_atomic=0 */
    atomic_store(&mock.err_stop_once, 1);
    int32_t pause_err = cap->Pause(cap);
    CHECK_A1(pause_err == -EIO, "T3b Pause -EIO (got %d)", pause_err);
    flen = sizeof(tmpf);
    rbytes = 0u;
    CHECK_A1(cap->CaptureFrame(cap, tmpf, &flen, &rbytes) == 0 && rbytes == sizeof(tmpf),
             "T3b CaptureFrame still works after failed Pause");

    /* Concurrent slow PULL_CAPTURE + Stop() under TSan -> deadlock-free, -EPIPE, drained ring */
    CHECK_A1(cap->Flush(cap) == 0, "T3b Flush");
    atomic_store(&mock.pull_delay_ms, 45);
    struct cap_worker_arg cwa = { .cap = cap, .rc = 0, .rbytes = 0u, .frame_bytes = sizeof(tmpf) };
    pthread_t cthr;
    CHECK_A1(pthread_create(&cthr, NULL, cap_frame_worker, &cwa) == 0, "T3b pull worker");
    a1_sleep_ms(12u);
    int32_t conc_stop = cap->Stop(cap);
    CHECK_A1(conc_stop == 0, "T3b concurrent Stop succeeded (%d)", conc_stop);
    pthread_join(cthr, NULL);
    CHECK_A1(cwa.rc == -EPIPE, "T3b concurrent CaptureFrame fenced rc=%d (-EPIPE)", cwa.rc);
    if (mock.cap_ring) {
        uint64_t wr = __atomic_load_n(&mock.cap_ring->write_frames, __ATOMIC_ACQUIRE);
        uint64_t rd = __atomic_load_n(&mock.cap_ring->read_frames, __ATOMIC_ACQUIRE);
        CHECK_A1(wr == rd, "T3b ring drained after stop (wr=%llu rd=%llu)",
                 (unsigned long long)wr, (unsigned long long)rd);
    }

    CHECK_A1(adp->DestroyCapture(adp, cap) == 0, "T3b DestroyCapture");

    /* Mmap worker on fresh stream: -EPIPE advances 0 frames; valid reads advance strictly by actual frames */
    struct IAudioCaptureVdi *cap_mmap = NULL;
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap_mmap) == 0 && cap_mmap != NULL,
             "T3b CreateCapture mmap");
    atomic_store(&mock.pull_delay_ms, 0);
    struct AudioMmapBufferDescriptorVdi mdesc;
    memset(&mdesc, 0, sizeof(mdesc));
    CHECK_A1(cap_mmap && cap_mmap->ReqMmapBuffer(cap_mmap, 640, &mdesc) == 0, "T3b ReqMmapBuffer");
    if (mdesc.memoryFd >= 0) close(mdesc.memoryFd);
    atomic_store(&mock.err_pull_epipe, 1);
    CHECK_A1(cap_mmap && cap_mmap->Start(cap_mmap) == 0, "T3b mmap Start (epipe)");
    a1_sleep_ms(25u);
    uint64_t mf_err = 999u;
    struct AudioTimeStampVdi mts;
    memset(&mts, 0, sizeof(mts));
    CHECK_A1(cap_mmap && cap_mmap->GetMmapPosition(cap_mmap, &mf_err, &mts) == 0 && mf_err == 0u,
             "T3b mmap position stays 0 on -EPIPE (got %llu)", (unsigned long long)mf_err);
    CHECK_A1(cap_mmap && cap_mmap->Stop(cap_mmap) == 0, "T3b mmap Stop");

    atomic_store(&mock.err_pull_epipe, 0);
    CHECK_A1(cap_mmap && cap_mmap->Start(cap_mmap) == 0, "T3b mmap Start (normal)");
    a1_sleep_ms(30u);
    uint64_t mf_ok = 0u;
    CHECK_A1(cap_mmap && cap_mmap->GetMmapPosition(cap_mmap, &mf_ok, &mts) == 0 && mf_ok > 0u,
             "T3b mmap advances on real frames (got %llu)", (unsigned long long)mf_ok);
    CHECK_A1(cap_mmap && cap_mmap->Stop(cap_mmap) == 0, "T3b mmap Stop #2");
    CHECK_A1(cap_mmap && adp->DestroyCapture(adp, cap_mmap) == 0, "T3b DestroyCapture mmap");

    CHECK_A1(mgr->UnloadAdapter(mgr, adp) == 0 && AudioManagerDestroyIfInstance(mgr) == 0, "T3b VDI teardown");
    unsetenv("DIJUN_AUDIO_VDI_RPC_TIMEOUT_MS");
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
    stop_custom_mock(&mock);
}

/* ---------------- A1-T4: sc_rpc_timed Wraparound & session_gen ---------------- */

static void test_a1_t4_wraparound_stale_drain_and_session_gen(const char *work) {
    /* 4a: 32-bit req_id wraparound + <=16 stale drain with SCM_RIGHTS + >16/future -> -EPROTO + poll timeout */
    int fd_wrap0 = count_open_fds();
    char sdir4a[96];
    snprintf(sdir4a, sizeof(sdir4a), "%.64s/a1t4a", work);
    struct custom_sc_mock mock;
    start_custom_mock(&mock, sdir4a);
    setenv("DIJUN_AUDIO_SOCK_PATH", mock.sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_RPC_TIMEOUT_MS", "60", 1);
    setenv("DIJUN_AUDIO_VDI_INIT_REQ_SEQ", "0xFFFFFFFE", 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi adesc;
    memset(&adesc, 0, sizeof(adesc));
    adesc.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A1(mgr && mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "T4a LoadAdapter");

    struct AudioDeviceDescriptorVdi cdesc;
    struct AudioSampleAttributesVdi cattrs;
    fill_cap_attrs(&cdesc, &cattrs, 16000u, 2u);
    struct IAudioCaptureVdi *cap = NULL;

    /* rid=0xFFFFFFFF: drain 3 stale responses carrying SCM_RIGHTS FDs */
    atomic_store(&mock.attach_stale_fds, true);
    atomic_store(&mock.inject_stale_n, 3);
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap) == 0 && cap != NULL,
             "T4a CreateCapture (rid=0xFFFFFFFF after 3 stale SCM_RIGHTS drains)");
    unsetenv("DIJUN_AUDIO_VDI_INIT_REQ_SEQ");

    /* rid=0x00000000 (wrapped!): drain 16 stale frames across wraparound (0xFFFFFFF0..0xFFFFFFFF) */
    atomic_store(&mock.inject_stale_n, 16);
    CHECK_A1(cap && cap->Start(cap) == 0, "T4a Start (rid=0x00000000 after 16 stale drains)");

    /* rid=0x00000001: >16 stale frames (17) -> must fail closed -EPROTO */
    atomic_store(&mock.inject_stale_n, 17);
    int8_t fbuf[640];
    uint32_t flen = sizeof(fbuf);
    uint64_t rbytes = 0u;
    int32_t over16_rc = cap->CaptureFrame(cap, fbuf, &flen, &rbytes);
    CHECK_A1(over16_rc == -EPROTO, "T4a >16 stale frames rejected -EPROTO (got %d)", over16_rc);

    /* rid=0x00000002: future seq (rid+1) -> must fail closed -EPROTO without treating as stale */
    atomic_store(&mock.send_future_seq, 1);
    int32_t fut_rc = cap->Stop(cap);
    CHECK_A1(fut_rc == -EPROTO, "T4a future req_id rejected -EPROTO (got %d)", fut_rc);

    /* Stalled reply exceeds 60ms deadline -> poll -ETIMEDOUT */
    atomic_store(&mock.stall_all_replies, 1);
    uint64_t t_to = a1_mono_ms();
    int32_t to_rc = cap->Pause(cap);
    uint64_t dt_to = a1_mono_ms() - t_to;
    CHECK_A1(to_rc == -ETIMEDOUT && dt_to >= 40ull && dt_to < 500ull,
             "T4a poll timeout -> -ETIMEDOUT (rc=%d dt=%llums)", to_rc, (unsigned long long)dt_to);
    atomic_store(&mock.stall_all_replies, 0);

    CHECK_A1(adp->DestroyCapture(adp, cap) == 0, "T4a DestroyCapture");
    CHECK_A1(mgr->UnloadAdapter(mgr, adp) == 0 && AudioManagerDestroyIfInstance(mgr) == 0, "T4a VDI teardown");
    unsetenv("DIJUN_AUDIO_VDI_RPC_TIMEOUT_MS");
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
    stop_custom_mock(&mock);

    int fd_wrap1 = count_open_fds();
    CHECK_A1(fd_wrap1 == fd_wrap0, "T4a zero leaked SCM_RIGHTS FDs across stale drains (%d -> %d)",
             fd_wrap0, fd_wrap1);

    /* 4b: dijun_bridge_server session_gen immunity across slot reuse */
    char sdir4b[96], apath4b[108];
    snprintf(sdir4b, sizeof(sdir4b), "%.64s/a1t4b", work);
    mk_dir_p(sdir4b);
    snprintf(apath4b, sizeof(apath4b), "%.96s/audio.v1", sdir4b);
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir4b;
    cfg.stage_mask = 1u;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;

    struct dijun_bridge_server srv;
    CHECK_A1(dijun_bridge_init(&srv, &cfg) == 0, "T4b bridge_init");

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", apath4b);

    int c1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK_A1(c1 >= 0 && connect(c1, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T4b connect c1");
    (void)dijun_bridge_poll_once(&srv, 20);
    uint32_t g1 = srv.sessions[0].session_gen;
    CHECK_A1(srv.sessions[0].active && g1 > 0u, "T4b slot 0 active g1=%u", g1);
    close(c1);
    (void)dijun_bridge_poll_once(&srv, 20);
    CHECK_A1(!srv.sessions[0].active, "T4b c1 reaped on close");

    int c2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK_A1(c2 >= 0 && connect(c2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T4b connect c2");
    (void)dijun_bridge_poll_once(&srv, 20);
    uint32_t g2 = srv.sessions[0].session_gen;
    CHECK_A1(srv.sessions[0].active && g2 != g1 && g2 != 0u,
             "T4b c2 reused slot 0 with new gen g2=%u != g1=%u", g2, g1);

    /* Ensure cap worker eventfd initialized, then inject stale cap_done item for old gen g1 */
    srv.sessions[0].cap_inflight = true;
    if (srv.cap_done_efd < 0) {
        int cefd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        struct epoll_event ev = { .events = EPOLLIN, .data = { .u32 = 0x30000u } };
        if (cefd >= 0 && epoll_ctl(srv.epoll_fd, EPOLL_CTL_ADD, cefd, &ev) == 0) {
            srv.cap_done_efd = cefd;
        } else if (cefd >= 0) {
            close(cefd);
        }
    }
    uint32_t reaped_before = srv.reaped_sessions;
    pthread_mutex_lock(&srv.cap_q_lock);
    srv.cap_done_q[srv.cap_done_tail].slot = 0u;
    srv.cap_done_q[srv.cap_done_tail].session_gen = g1;
    srv.cap_done_q[srv.cap_done_tail].send_rc = -EPIPE;
    srv.cap_done_tail = (srv.cap_done_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
    srv.cap_done_count++;
    pthread_mutex_unlock(&srv.cap_q_lock);
    if (srv.cap_done_efd >= 0) {
        uint64_t one = 1ull;
        ssize_t ew = write(srv.cap_done_efd, &one, sizeof(one));
        (void)ew;
    }
    (void)dijun_bridge_poll_once(&srv, 20);
    CHECK_A1(srv.sessions[0].active && srv.sessions[0].session_gen == g2 &&
             srv.sessions[0].cap_inflight == true && srv.reaped_sessions == reaped_before,
             "T4b stale gen=%u cap_done ignored cleanly (c2 active=%d inflight=%d reaped=%u)",
             g1, (int)srv.sessions[0].active, (int)srv.sessions[0].cap_inflight, srv.reaped_sessions);
    srv.sessions[0].cap_inflight = false;

    close(c2);
    dijun_bridge_shutdown(&srv);
}

/* ---------------- A1-T5: Concurrent Capture + Type-C/USB DAC Regression ---------------- */

static void setup_usb96_sysroot(const char *root) {
    char p[256];
    snprintf(p, sizeof(p), "%s/proc/asound/card1", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/dev/snd", root);
    mk_dir_p(p);
    snprintf(p, sizeof(p), "%s/proc/asound/cards", root);
    write_str_file(p, " 0 [xringaudio]: xring\n 1 [USB_DAC]: USB-Audio - Test_DAC\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card1/usbid", root);
    write_str_file(p, "1234:5678\n");
    snprintf(p, sizeof(p), "%s/proc/asound/card1/stream0", root);
    write_str_file(p,
                   "Test_DAC at usb-xhci\n\nPlayback:\n  Interface 1\n"
                   "    Altset 1\n    Format: S32_LE\n    Channels: 2\n    Rates: 48000, 96000\n");
    snprintf(p, sizeof(p), "%s/dev/snd/pcmC1D0p", root);
    write_str_file(p, "pcm");
}

static void test_a1_t5_typec_35mm_dac_speaker_concurrency(const char *work) {
    reset_mock_hw();

    char sdir[96], apath[128], usys[128];
    snprintf(sdir, sizeof(sdir), "%.64s/a1t5", work);
    mk_dir_p(sdir);
    snprintf(apath, sizeof(apath), "%s/audio.v1", sdir);
    snprintf(usys, sizeof(usys), "%.64s/usb96", work);
    setup_usb96_sysroot(usys);
    setenv("DIJUN_AUDIO_SOCK_PATH", apath, 1);
    setenv("DIJUN_USB_DAC_SYSROOT", usys, 1);

    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.stage_mask = 1u;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;

    struct dijun_bridge_server srv;
    CHECK_A1(dijun_bridge_init(&srv, &cfg) == 0, "T5 bridge_init");
    wire_mock_hw(&srv.audio);

    struct bridge_thr_arg ba = { .srv = &srv, .stop = 0 };
    pthread_t bthr;
    CHECK_A1(pthread_create(&bthr, NULL, bridge_poll_thr, &ba) == 0, "T5 poll_thr");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi adesc;
    memset(&adesc, 0, sizeof(adesc));
    adesc.adapterName = (char *)"primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A1(mgr && mgr->LoadAdapter(mgr, &adesc, &adp) == 0 && adp != NULL, "T5 LoadAdapter");

    struct AudioDeviceDescriptorVdi rdesc = { .portId = 0u, .pins = PIN_VDI_OUT_SPEAKER, .desc = (char *)"Speaker" };
    struct AudioSampleAttributesVdi rattrs;
    memset(&rattrs, 0, sizeof(rattrs));
    rattrs.type = AUDIO_VDI_IN_MEDIA;
    rattrs.interleaved = true;
    rattrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    rattrs.sampleRate = 48000u;
    rattrs.channelCount = 2u;
    rattrs.frameSize = 4u;

    struct IAudioRenderVdi *ren = NULL;
    CHECK_A1(adp->CreateRender(adp, &rdesc, &rattrs, &ren) == 0 && ren != NULL, "T5 CreateRender spk");
    CHECK_A1(ren && ren->Start(ren) == 0, "T5 Start render");

    struct AudioDeviceDescriptorVdi cdesc;
    struct AudioSampleAttributesVdi cattrs;
    fill_cap_attrs(&cdesc, &cattrs, 16000u, 2u);
    struct IAudioCaptureVdi *cap = NULL;
    CHECK_A1(adp->CreateCapture(adp, &cdesc, &cattrs, &cap) == 0 && cap != NULL, "T5 CreateCapture 16k");
    CHECK_A1(cap && cap->Start(cap) == 0, "T5 Start capture");

    int8_t capbuf[640];
    int16_t ren_pcm[960 * 2];
    for (size_t i = 0; i < 960u * 2u; i++) ren_pcm[i] = 1200;

    static const uint32_t k_routes[4] = {
        DIJUN_AUDIO_ROUTE_SPEAKER,
        DIJUN_AUDIO_ROUTE_WIRED_HEADSET,
        DIJUN_AUDIO_ROUTE_USB_HEADSET,
        DIJUN_AUDIO_ROUTE_SPEAKER,
    };
    for (size_t step = 0u; step < 4u; step++) {
        CHECK_A1(xr_audio_set_route(&srv.audio, k_routes[step]) == 0, "T5 set_route[%zu]=%u", step, k_routes[step]);
        uint64_t wbytes = 0u;
        CHECK_A1(ren->RenderFrame(ren, (const int8_t *)ren_pcm, sizeof(ren_pcm), &wbytes) == 0,
                 "T5 RenderFrame[%zu]", step);
        uint32_t flen = sizeof(capbuf);
        uint64_t rbytes = 0u;
        CHECK_A1(cap->CaptureFrame(cap, capbuf, &flen, &rbytes) == 0 && rbytes == sizeof(capbuf),
                 "T5 CaptureFrame[%zu]", step);
        int nonzero = 0;
        const int16_t *s16 = (const int16_t *)capbuf;
        for (size_t k = 0u; k < sizeof(capbuf) / sizeof(int16_t); k++) {
            if (s16[k] != 0) { nonzero = 1; break; }
        }
        CHECK_A1(nonzero == 1, "T5 capture non-zero samples[%zu]", step);
    }

    CHECK_A1(cap->Stop(cap) == 0 && adp->DestroyCapture(adp, cap) == 0, "T5 teardown cap");
    CHECK_A1(ren->Stop(ren) == 0 && adp->DestroyRender(adp, ren) == 0, "T5 teardown ren");
    CHECK_A1(mgr->UnloadAdapter(mgr, adp) == 0 && AudioManagerDestroyIfInstance(mgr) == 0, "T5 VDI teardown");

    atomic_store(&ba.stop, 1);
    pthread_join(bthr, NULL);
    dijun_bridge_shutdown(&srv);
    unsetenv("DIJUN_USB_DAC_SYSROOT");
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
}

int main(void) {
    const char *tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!tmp || !tmp[0]) tmp = ".";
    char work[96];
    snprintf(work, sizeof(work), "%.50s/a1r2_%d", tmp, (int)getpid());
    mk_dir_p(work);

    char rt_state[160], diag_br[160], diag_vdi[160], empty_prof[160];
    snprintf(rt_state, sizeof(rt_state), "%s/audio_runtime.state", work);
    snprintf(diag_br, sizeof(diag_br), "%s/bridge_diag.log", work);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi_diag.log", work);
    snprintf(empty_prof, sizeof(empty_prof), "%s/nonexistent_profile.conf", work);

    setenv("DIJUN_AUDIO_RUNTIME_STATE", rt_state, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_PROFILE_CONF", empty_prof, 1);
    setenv("DIJUN_SWDAP_LIB_PATH", "NONE", 1);
    setenv("DIJUN_AUDIO_VDI_DISABLE_WARMUP", "1", 1);

    int fd0 = count_open_fds();

    test_a1_t1_create_capture_fast_path(work);
    test_a1_t2_lockfree_shared_reuse_and_preemption(work);
    test_a1_t3_epoch_fencing_and_split_brain(work);
    test_a1_t4_wraparound_stale_drain_and_session_gen(work);
    test_a1_t5_typec_35mm_dac_speaker_concurrency(work);

    rm_tree_shallow(work);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK_A1(fd_delta == 0, "A1 zero fd leak (fd0=%d fd1=%d delta=%d)", fd0, fd1, fd_delta);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY_R4P8_A1_CAPTURE_LATENCY_AND_STALE_SEQ passed=%d failed=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
