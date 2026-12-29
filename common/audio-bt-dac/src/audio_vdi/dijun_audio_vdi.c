/* SPDX-License-Identifier: Apache-2.0
 * dijun_audio_vdi.c - Pure OHOS musl Audio VDI 1.0 client for HarmonyOS 207.0.0.115.
 * Connects to Bionic Sidecar /dev/unix/socket/dijun/audio.v1 via 24B SOCK_SEQPACKET
 * + SCM_RIGHTS (zero-copy memfd SPSC ring + eventfd).
 *
 * Upgrades:
 *   - Unified single-stage speaker DSP ownership in Sidecar bridge (DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP)
 *     so zero double attenuation / zero double limiting occurs between VDI and Bridge.
 *   - Calibrated 15-step logarithmic HarmonyOS volume curve mapping.
 *   - Bit-Perfect USB DAC 44.1..384 kHz & raw 16/24/32-bit passthrough into memfd ring (zero down-convert).
 *   - Extra-param hooks for sound_mode (original/spatial_dap), outdoor_boost_200, and rotation_deg.
 *   - Preserves 100% of .115 vtable _Static_asserts and Track D silent ADSP incall-rec (pcmC0D15c).
 *
 * Strict VDI discipline: ZERO abort(), assert(), exit(), fchmod().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "iaudio_manager_vdi.h"
#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include "xr_spatializer_engine.h"
#include "xr_head_tracker.h"
#if defined(__has_include)
#  if __has_include("dijun_misound_dsp.h")
#    include "dijun_misound_dsp.h"
#  else
#    include "../../include/dijun_misound_dsp.h"
#  endif
#  if __has_include("dijun_capture_dsp.h")
#    include "dijun_capture_dsp.h"
#  else
#    include "../../include/dijun_capture_dsp.h"
#  endif
#else
#  include "../../include/dijun_misound_dsp.h"
#  include "../../include/dijun_capture_dsp.h"
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

_Static_assert(offsetof(struct IAudioAdapterVdi, GetPortCapability) == 40, "115 capability slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, UpdateAudioRoute) == 72, "115 route slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, SetExtraParams) == 112, "115 adapter set extra params slot 0x70");
_Static_assert(offsetof(struct IAudioAdapterVdi, GetExtraParams) == 120, "115 adapter get extra params slot 0x78");
_Static_assert(offsetof(struct IAudioAdapterVdi, CreateCallTransfer) == 160, "115 call transfer slot 0xa0");
_Static_assert(offsetof(struct IAudioAdapterVdi, SetPhoneCallScene) == 168, "115 phone call scene slot 0xa8");
_Static_assert(sizeof(struct IAudioAdapterVdi) == 176, "115 adapter vtable size 0xb0");
_Static_assert(offsetof(struct IAudioRenderVdi, RenderFrame) == 8, "115 render frame slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetVolume) == 112, "115 set volume slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetVolumeWithRamp) == 120, "115 ramp slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetExtraParams) == 200, "115 render set extra params slot 0xc8");
_Static_assert(offsetof(struct IAudioRenderVdi, Start) == 256, "115 render start slot");
_Static_assert(sizeof(struct IAudioRenderVdi) == 328, "115 render vtable size 0x148");
_Static_assert(offsetof(struct IAudioCaptureVdi, CaptureFrame) == 0, "115 capture frame slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, SetMute) == 40, "115 capture mute slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, SetExtraParams) == 136, "115 capture set extra params slot 0x88");
_Static_assert(offsetof(struct IAudioCaptureVdi, GetExtraParams) == 144, "115 capture get extra params slot 0x90");
_Static_assert(offsetof(struct IAudioCaptureVdi, Start) == 192, "115 capture start slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, Stop) == 200, "115 capture stop slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, RegCallback) == 256, "115 capture RegCallback slot 0x100");
_Static_assert(sizeof(struct IAudioCaptureVdi) == 264, "115 capture vtable size 0x108");
_Static_assert(sizeof(struct AudioAdapterDescriptorVdi) == 24, "115 adapter descriptor size");
_Static_assert(sizeof(struct AudioSampleAttributesVdi) == 168, "115 sample attributes size");

#define DIJUN_VDI_BUILD_TAG        "r4p8-s1-a1-r2-audio-vdi-20261213"
#define DIJUN_VDI_MAX_CHANNELS     16u
#define DIJUN_AUDIO_DIAG_LOG_PATH  "/data/vendor/audio_vdi_diag.log"
#define DIJUN_AUDIO_DIAG_CAP_BYTES (256u * 1024u)

static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_diag_capped = false;
static bool g_diag_id_logged = false;
static char g_diag_path_cached[256] = {0};
static char g_diag_boot_id[48] = {0};

static uint64_t vdi_mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static uint64_t vdi_mono_ns(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int vdi_capture_rpc_timeout_ms(void) {
    const char *env = getenv("DIJUN_AUDIO_VDI_RPC_TIMEOUT_MS");
    if (env && env[0] != '\0') {
        char *endp = NULL;
        long val = strtol(env, &endp, 10);
        if (endp != env && *endp == '\0' && val >= 10L && val <= 30000L) {
            return (int)val;
        }
    }
    return 1500;
}

static void vdi_write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
}

static void vdi_read_boot_id_locked(void) {
    if (g_diag_boot_id[0] != '\0') return;
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t nr = read(fd, g_diag_boot_id, sizeof(g_diag_boot_id) - 1u);
        close(fd);
        if (nr > 0) {
            g_diag_boot_id[nr] = '\0';
            for (ssize_t i = 0; i < nr; i++) {
                if (g_diag_boot_id[i] == '\n' || g_diag_boot_id[i] == '\r') {
                    g_diag_boot_id[i] = '\0';
                    break;
                }
            }
            if (g_diag_boot_id[0] != '\0') return;
        }
    }
    snprintf(g_diag_boot_id, sizeof(g_diag_boot_id), "unknown");
}

static const char *vdi_resolve_diag_path(void) {
    const char *env = getenv("DIJUN_AUDIO_VDI_DIAG_LOG");
    if (env && env[0] != '\0') return env;
    return DIJUN_AUDIO_DIAG_LOG_PATH;
}

static void vdi_diag_write_line_fd_locked(int fd, const char *body) {
    if (fd < 0 || g_diag_capped || !body) return;
    char line[512];
    int n = snprintf(line, sizeof(line), "[audio-vdi] mono_ms=%llu pid=%d uid=%u %s\n",
                     (unsigned long long)vdi_mono_ms(),
                     (int)getpid(), (unsigned)getuid(), body);
    if (n <= 0) return;
    size_t ulen = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1u);

    struct stat sb;
    size_t cur_sz = 0;
    if (fstat(fd, &sb) == 0 && sb.st_size > 0) {
        cur_sz = (size_t)sb.st_size;
    }
    const size_t cap_reserve = 112u;
    if (cur_sz + ulen + cap_reserve <= DIJUN_AUDIO_DIAG_CAP_BYTES) {
        vdi_write_all(fd, line, ulen);
        return;
    }
    g_diag_capped = true;
    char cap_line[112];
    int cn = snprintf(cap_line, sizeof(cap_line),
                      "[audio-vdi] mono_ms=%llu pid=%d log-cap-reached bytes=%zu limit=%u capped=1\n",
                      (unsigned long long)vdi_mono_ms(), (int)getpid(),
                      cur_sz, (unsigned)DIJUN_AUDIO_DIAG_CAP_BYTES);
    if (cn > 0) {
        size_t culen = ((size_t)cn < sizeof(cap_line)) ? (size_t)cn : (sizeof(cap_line) - 1u);
        if (cur_sz + culen <= DIJUN_AUDIO_DIAG_CAP_BYTES) {
            vdi_write_all(fd, cap_line, culen);
        }
    }
}

static int vdi_diag_open_and_init_locked(void) {
    const char *path = vdi_resolve_diag_path();
    if (strcmp(g_diag_path_cached, path) != 0) {
        g_diag_capped = false;
        g_diag_id_logged = false;
        snprintf(g_diag_path_cached, sizeof(g_diag_path_cached), "%s", path);
    }
    vdi_read_boot_id_locked();
    int fd = -1;
    if (!g_diag_capped || !g_diag_id_logged) {
        fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
        if (fd >= 0) {
            struct stat sb;
            if (fstat(fd, &sb) == 0 && (size_t)sb.st_size >= DIJUN_AUDIO_DIAG_CAP_BYTES) {
                g_diag_capped = true;
            }
        }
    }
    if (!g_diag_id_logged) {
        g_diag_id_logged = true;
        char id_body[256];
        snprintf(id_body, sizeof(id_body),
                 "vdi-build component=audio-vdi tag=%s boot=%s capped=%d",
                 DIJUN_VDI_BUILD_TAG, g_diag_boot_id, g_diag_capped ? 1 : 0);
        vdi_diag_write_line_fd_locked(fd, id_body);

        int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
        if (kfd >= 0) {
            char kline[320];
            int kn = snprintf(kline, sizeof(kline),
                              "<6>dijun_audio_vdi: %s pid=%d uid=%u\n",
                              id_body, (int)getpid(), (unsigned)getuid());
            if (kn > 0) {
                size_t uk = ((size_t)kn < sizeof(kline)) ? (size_t)kn : (sizeof(kline) - 1u);
                vdi_write_all(kfd, kline, uk);
            }
            close(kfd);
        }
    }
    return fd;
}

static void vdi_diag_logf(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static void vdi_diag_logf(const char *fmt, ...) {
    if (!fmt) return;
    char body[384];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    body[sizeof(body) - 1u] = '\0';

    pthread_mutex_lock(&g_diag_mu);
    int fd = vdi_diag_open_and_init_locked();
    if (fd >= 0) {
        vdi_diag_write_line_fd_locked(fd, body);
        close(fd);
    }
    pthread_mutex_unlock(&g_diag_mu);
}

/* Optional runtime-dlopen'd HiLog warning logger (zero hard DT_NEEDED dep). */
typedef int (*vdi_oh_log_print_fn)(int type, int level, unsigned int domain,
                                   const char *tag, const char *fmt, ...);
static pthread_once_t g_vdi_hilog_once = PTHREAD_ONCE_INIT;
static vdi_oh_log_print_fn g_vdi_oh_log_print = NULL;

static void vdi_init_hilog_once(void) {
    void *h = dlopen("/system/lib64/ndk/libhilog_ndk.z.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) {
        h = dlopen("libhilog_ndk.z.so", RTLD_LAZY | RTLD_LOCAL);
    }
    if (h) {
        void *sym = dlsym(h, "OH_LOG_Print");
        memcpy(&g_vdi_oh_log_print, &sym, sizeof(g_vdi_oh_log_print));
    }
}

static void vdi_log_warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void vdi_log_warn(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    vdi_diag_logf("W %s", buf);
    pthread_once(&g_vdi_hilog_once, vdi_init_hilog_once);
    if (g_vdi_oh_log_print) {
        (void)g_vdi_oh_log_print(0 /* LOG_APP */, 5 /* LOG_WARN */,
                                 0xD002B87u, "DIJUN_AUDIO_VDI", "%{public}s", buf);
    }
}

static const char *vdi_usage_name(enum AudioCategoryVdi cat) {
    switch (cat) {
    case AUDIO_VDI_IN_MEDIA:         return "MEDIA";
    case AUDIO_VDI_IN_COMMUNICATION: return "COMM";
    case AUDIO_VDI_IN_RINGTONE:      return "RINGTONE";
    case AUDIO_VDI_IN_CALL:          return "CALL";
    case AUDIO_VDI_MMAP_NOIRQ:       return "MMAP_NOIRQ";
    case AUDIO_VDI_OFFLOAD:          return "OFFLOAD";
    case AUDIO_VDI_MULTI_CHANNEL:    return "MCH";
    case AUDIO_VDI_DP:               return "DP";
    case AUDIO_VDI_MMAP_VOIP:        return "MMAP_VOIP";
    case AUDIO_VDI_IN_NAVIGATION:    return "NAV";
    case AUDIO_VDI_DIRECT:           return "DIRECT";
    default:                         return "OTHER";
    }
}

struct vdi_vol_log_snap {
    bool     emit;
    bool     is_open;
    uint32_t sid;
    uint32_t usage;
    uint32_t raw_q20;
    uint32_t cal_q20;
    uint32_t route;
    int      reopen;
    int      rc;
};

static void vdi_vol_log_emit(const struct vdi_vol_log_snap *sn) {
    if (!sn || !sn->emit) return;
    if (sn->is_open) {
        vdi_log_warn("render_open sid=%u usage=%u(%s) raw_q20=%u cal_q20=%u route=%u reopen=%d rc=%d",
                     sn->sid, sn->usage, vdi_usage_name((enum AudioCategoryVdi)sn->usage),
                     sn->raw_q20, sn->cal_q20, sn->route, sn->reopen, sn->rc);
    } else {
        vdi_log_warn("render_set_volume sid=%u usage=%u(%s) raw_q20=%u cal_q20=%u route=%u rc=%d",
                     sn->sid, sn->usage, vdi_usage_name((enum AudioCategoryVdi)sn->usage),
                     sn->raw_q20, sn->cal_q20, sn->route, sn->rc);
    }
}

static void vdi_vol_log_emit_batch(const struct vdi_vol_log_snap *snaps, size_t count) {
    for (size_t i = 0; i < count; i++) {
        vdi_vol_log_emit(&snaps[i]);
    }
}

struct vdi_adapter;

enum vdi_mmap_state {
    VDI_MMAP_IDLE     = 0,
    VDI_MMAP_RUNNING  = 1,
    VDI_MMAP_STOPPING = 2,
};

struct vdi_render {
    struct IAudioRenderVdi api;
    struct vdi_adapter *adapter;
    pthread_mutex_t lock;
    int      sock_fd;
    int      shm_fd;
    int      evt_fd;
    size_t   shm_bytes;
    struct dijun_audio_shm_ring *ring;
    uint32_t stream_id;
    uint32_t req_seq;
    bool     running;
    bool     paused;
    bool     standby;
    bool     muted;
    bool     call_mode_known;
    bool     first_frame_logged;
    uint32_t err_log_count;
    int32_t  last_err_logged;
    uint32_t consecutive_recover_fails;
    int32_t  last_recover_rc;
    uint32_t last_call_mode;
    float    volume;
    bool     vol_log_emitted;
    uint32_t last_vol_log_raw_q20;
    uint32_t last_vol_log_route;
    uint64_t last_vol_log_ms;
    struct vdi_vol_log_snap pending_vol_logs[2];
    size_t   pending_vol_log_count;
    uint64_t frames_written;
    uint64_t frames_written_atomic; /* (DEF-16): lock-free render_get_pos() mirror */
    uint32_t sample_rate_atomic;    /* (DEF-16): lock-free sampleRate mirror */
    uint32_t latency_ms_atomic;     /* (DEF-16): lock-free render_get_latency() mirror */
    uint32_t last_route_id;
    struct dijun_audio_open_req open_req;
    struct AudioSampleAttributesVdi attrs;
    uint32_t backend_channels;
    bool     downmix_active;
    float    downmix_l[DIJUN_VDI_MAX_CHANNELS];
    float    downmix_r[DIJUN_VDI_MAX_CHANNELS];
    struct dijun_spk_dsp_state spk_dsp;
    /* Wave H4 B-11 Track A: zero-alloc MiSound DSP (bypassed on Bit-Perfect/DSD/DP exact) */
    struct dijun_misound_ctx   misound;
    uint32_t                   misound_seen_gen;
    RenderCallbackVdi reg_cb;
    void             *reg_cb_cookie;
    int               mmap_fd;
    uint8_t          *mmap_addr;
    size_t            mmap_bytes;
    uint32_t          mmap_total_frames;
    uint32_t          mmap_xfer_frames;
    uint64_t          mmap_frames_atomic;
    uint32_t          mmap_stop_atomic;
    uint32_t          stopping_atomic;
    bool              mmap_thread_alive;
    enum vdi_mmap_state mmap_state;
    uint32_t          mmap_gen;
    pthread_cond_t    mmap_state_cv;
    pthread_t         mmap_tid;
    /* W6 P1-01: Dedicated BT spatializer.v1 PCM submission channel + backoff telemetry */
    int               spat_pcm_fd;
    uint32_t          spat_pcm_seq;
    uint64_t          spat_pcm_fail_until_ms;
    uint64_t          spat_frames_submitted;
    uint64_t          spat_frames_fallback;
};

struct vdi_az_hpf_biquad {
    uint32_t sample_rate;
    bool     active;
    double   b0;
    double   b1;
    double   b2;
    double   a1;
    double   a2;
    double   z1[2];
    double   z2[2];
};

struct vdi_capture {
    struct IAudioCaptureVdi api;
    struct vdi_adapter *adapter;
    pthread_mutex_t lock;
    pthread_mutex_t rpc_lock; /* R4P8-A1 R2: serializes sock_fd/req_seq (lock order: lock -> rpc_lock) */
    int      sock_fd;
    int      shm_fd;
    int      evt_fd;
    size_t   shm_bytes;
    struct dijun_audio_shm_ring *ring;
    uint32_t stream_id;
    uint32_t req_seq;
    uint32_t cap_epoch;
    uint32_t stopping_atomic;
    uint32_t backend_channels;
    uint32_t last_route_id;
    bool     running;
    bool     paused;
    bool     muted;
    bool     state_uncertain;
    bool     is_incall_rec;
    bool     is_voice_comm;
    float    volume;
    float    gain;
    uint64_t frames_read;
    struct vdi_az_hpf_biquad az_hpf;
    /* Wave H4 B-11 Track A: 2-mic OZO beamformer + coherence WNR + Wiener denoiser fallback */
    struct dijun_capture_dsp_ctx cap_dsp;
    /* Lock-free control->RT capture config seqlock staging (0 locks, 0 races in capture_frame) */
    uint32_t                     b11_cap_seq;
    uint32_t                     b11_cap_seen_seq;
    uint32_t                     b11_cap_words[(sizeof(struct dijun_ozo_cfg_v1) + sizeof(struct dijun_seaaudio_cfg_v1)) / sizeof(uint32_t)];
    struct AudioSampleAttributesVdi attrs;
    CaptureCallbackVdi reg_cb;
    void              *reg_cb_cookie;
    int                mmap_fd;
    uint8_t           *mmap_addr;
    size_t             mmap_bytes;
    uint32_t           mmap_total_frames;
    uint32_t           mmap_xfer_frames;
    uint64_t           mmap_frames_atomic;
    uint32_t           mmap_stop_atomic;
    bool               mmap_thread_alive;
    enum vdi_mmap_state mmap_state;
    uint32_t           mmap_gen;
    pthread_cond_t     mmap_state_cv;
    pthread_t          mmap_tid;
};

struct vdi_adapter {
    struct IAudioAdapterVdi api;
    pthread_mutex_t lock;
    int      ctrl_fd;
    uint32_t req_seq;
    uint32_t active_renders;
    uint32_t active_captures;
    int32_t  next_route_handle;
    int32_t  last_out_route_handle;
    bool     explicit_in_call;
    uint32_t explicit_in_call_atomic;    /* R3.5.6-C: lock-free mirror for render_commit_with_recover_locked */
    uint32_t explicit_call_mode;
    uint32_t explicit_call_mode_atomic;  /* R3.5.6-C: lock-free mirror for render_commit_with_recover_locked */
    bool     has_explicit_out_route;
    bool     explicit_out_in_call;
    uint32_t explicit_out_route;
    bool     has_explicit_in_route;
    uint32_t explicit_in_route;
    bool     hvs_bypass;
    bool     hvs_bypass_pre_spatial_dap;
    bool     spatial_dap_dax3_active;
    uint32_t spatial_dap_dax3_ui_profile;       /* Contract B authoritative 0..4 */
    bool     dax3_spatial_bypass;
    bool     bt_spatial_active;
    uint32_t bt_spatial_active_atomic;    /* Lock-free mirror for render_frame BT spatializer submit */
    bool     bt_ht_active;
    uint32_t bt_spatial_codec;
    uint32_t bt_ht_recenter_seq;          /* Contract B monotonic recenter sequence */
    uint32_t bt_ht_recenter_count;
    int      spat_ctrl_fd;                /* Authoritative control link to spatializer.v1 */
    uint32_t spat_req_seq;
    int      ht_ctrl_fd;                  /* Authoritative control link to headtracker.v1 */
    uint32_t ht_req_seq;
    bool     histen_muted_by_spatial_dap;
    bool     hvs_muted_by_spatial_dap;
    uint32_t spatial_dap_profile_id;
    uint32_t effect_mutex_switches;
    int32_t  last_effect_type;
    int32_t  last_hvs_type;
    int32_t  last_spatial_device_type;
    int32_t  last_room_mode;
    int32_t  last_speaker_vol_index;
    uint32_t effect_param_ack_count;
    uint32_t code19_ack_count;
    uint32_t spatial_dev0_bypass_count;
    uint64_t audio_zoom_atomic;
    uint32_t audio_zoom_ack_count;
    /* R3P3-B: USB adapter mode, idempotent route/call_mode RPC dedup & one-shot cold call warmup */
    bool     is_usb_adapter;
    bool     rpc_out_route_known;
    uint32_t rpc_last_out_route;
    uint32_t rpc_last_out_cmode;
    uint64_t rpc_out_pnp_seq;
    uint64_t rpc_out_mono_ms;
    bool     rpc_in_route_known;
    uint32_t rpc_last_in_route;
    uint32_t rpc_last_in_cmode;
    uint64_t rpc_in_pnp_seq;
    uint64_t rpc_in_mono_ms;
    bool     rpc_call_mode_known;
    uint32_t rpc_last_call_mode;
    uint32_t call_state_touched_atomic;
    uint32_t warmup_cancel_atomic;
    bool     warmup_thread_started;
    pthread_t warmup_tid;
    uint32_t extra_unknown_log_cnt;
    /* Wave H4 B-11 leaf-locked configuration snapshot & active stream registries (control plane ONLY;
     * RT render_frame/capture_frame NEVER acquire b11_mu and NEVER compile SOS coefficients) */
    pthread_mutex_t              b11_mu;
    uint32_t                     b11_ms_gen;
    uint32_t                     b11_cap_gen;
    struct dijun_misound_cfg_v1  b11_ms_cfg;
    struct dijun_ozo_cfg_v1      b11_ozo_cfg;
    struct dijun_seaaudio_cfg_v1 b11_sea_cfg;
    struct vdi_render           *b11_renders[16];
    struct vdi_capture          *b11_captures[16];
};

static void b11_cap_publish_locked(struct vdi_capture *c,
                                   const struct dijun_ozo_cfg_v1 *ocfg,
                                   const struct dijun_seaaudio_cfg_v1 *scfg) {
    unsigned char buf[sizeof(*ocfg) + sizeof(*scfg)];
    memcpy(buf, ocfg, sizeof(*ocfg));
    memcpy(buf + sizeof(*ocfg), scfg, sizeof(*scfg));
    const size_t nwords = sizeof(buf) / sizeof(uint32_t);
    uint32_t s = __atomic_load_n(&c->b11_cap_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&c->b11_cap_seq, s + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (size_t i = 0u; i < nwords; i++) {
        uint32_t w = 0u;
        memcpy(&w, buf + i * sizeof(uint32_t), sizeof(w));
        __atomic_store_n(&c->b11_cap_words[i], w, __ATOMIC_RELAXED);
    }
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&c->b11_cap_seq, s + 2u, __ATOMIC_RELEASE);
}

static void b11_cap_rt_poll(struct vdi_capture *c) {
    uint32_t s1 = __atomic_load_n(&c->b11_cap_seq, __ATOMIC_ACQUIRE);
    if (s1 == c->b11_cap_seen_seq || (s1 & 1u) != 0u) return;
    unsigned char buf[sizeof(struct dijun_ozo_cfg_v1) + sizeof(struct dijun_seaaudio_cfg_v1)];
    const size_t nwords = sizeof(buf) / sizeof(uint32_t);
    for (size_t i = 0u; i < nwords; i++) {
        uint32_t w = __atomic_load_n(&c->b11_cap_words[i], __ATOMIC_RELAXED);
        memcpy(buf + i * sizeof(uint32_t), &w, sizeof(w));
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    uint32_t s2 = __atomic_load_n(&c->b11_cap_seq, __ATOMIC_ACQUIRE);
    if (s2 != s1) return;
    struct dijun_ozo_cfg_v1 ocfg;
    struct dijun_seaaudio_cfg_v1 scfg;
    memcpy(&ocfg, buf, sizeof(ocfg));
    memcpy(&scfg, buf + sizeof(ocfg), sizeof(scfg));
    dijun_capture_dsp_apply_ozo_cfg(&c->cap_dsp, &ocfg);
    c->cap_dsp.sea.enabled = (scfg.enable != 0u) &&
                             (scfg.track_mode != DIJUN_B11_TRACK_FORCE_SEED);
    c->b11_cap_seen_seq = s1;
}

/* P1-1 (R2): Single-point locked setters keeping atomic mirrors 100% in sync */
static inline void vdi_adapter_set_explicit_in_call_locked(struct vdi_adapter *a, bool in_call) {
    a->explicit_in_call = in_call;
    __atomic_store_n(&a->explicit_in_call_atomic, in_call ? 1u : 0u, __ATOMIC_RELEASE);
}

static inline void vdi_adapter_set_explicit_call_mode_locked(struct vdi_adapter *a, uint32_t mode) {
    a->explicit_call_mode = mode;
    __atomic_store_n(&a->explicit_call_mode_atomic, mode, __ATOMIC_RELEASE);
}

static inline bool vdi_adapter_is_in_call_locked(const struct vdi_adapter *a) {
    return a->explicit_in_call ||
           a->explicit_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
           a->explicit_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION;
}

static inline uint32_t vdi_adapter_effective_call_mode_locked(const struct vdi_adapter *a) {
    if (a->explicit_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
        a->explicit_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION) {
        return a->explicit_call_mode;
    }
    return a->explicit_in_call ? DIJUN_AUDIO_MODE_IN_CALL : DIJUN_AUDIO_MODE_NORMAL;
}

static int vdi_unsupported(void *self, ...) {
    (void)self;
    return -ENOTSUP;
}

static const char *resolve_audio_sock_path(void) {
    const char *env = getenv("DIJUN_AUDIO_SOCK_PATH");
    if (env && env[0] != '\0') return env;
    return DIJUN_SC_SOCK_DIR "/audio.v1";
}

static void resolve_sibling_sock_path(const char *override_env, const char *leaf_name,
                                      const char *default_path, char *out, size_t out_cap) {
    const char *env = override_env ? getenv(override_env) : NULL;
    if (env && env[0] != '\0') {
        snprintf(out, out_cap, "%s", env);
        return;
    }
    const char *audio_env = getenv("DIJUN_AUDIO_SOCK_PATH");
    if (audio_env && audio_env[0] != '\0') {
        const char *slash = strrchr(audio_env, '/');
        if (slash && slash > audio_env) {
            size_t dlen = (size_t)(slash - audio_env);
            if (dlen + 1u + strlen(leaf_name) < out_cap) {
                memcpy(out, audio_env, dlen);
                snprintf(out + dlen, out_cap - dlen, "/%s", leaf_name);
                return;
            }
        }
    }
    snprintf(out, out_cap, "%s", default_path);
}

static int connect_seqpacket_path_timed(const char *path, int timeout_ms) {
    if (!path || path[0] == '\0') return -ENOENT;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    memcpy(addr.sun_path, path, plen + 1u);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int vdi_spat_rpc_fd(int *pfd, uint32_t *seq, uint16_t op,
                           const void *pay, uint32_t plen,
                           void *resp_buf, size_t resp_cap, uint32_t *out_rlen,
                           int timeout_ms) {
    if (!pfd) return -EINVAL;
    if (out_rlen) *out_rlen = 0u;
    if (*pfd < 0) {
        char spath[256];
        resolve_sibling_sock_path("DIJUN_SPATIALIZER_SOCK_PATH", "spatializer.v1",
                                  XR_SPAT_SOCK_DEFAULT, spath, sizeof(spath));
        int fd = connect_seqpacket_path_timed(spath, timeout_ms);
        if (fd < 0) return fd;
        *pfd = fd;
    }

    struct dijun_spat_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SPAT_IPC_MAGIC;
    hdr.version = DIJUN_SPAT_IPC_VERSION;
    hdr.opcode = op;
    hdr.req_id = seq ? ++(*seq) : 1u;
    hdr.payload_len = plen;

    struct iovec siov[2];
    int siov_cnt = 1;
    siov[0].iov_base = &hdr;
    siov[0].iov_len = sizeof(hdr);
    if (plen > 0u && pay) {
        siov[1].iov_base = (void *)pay;
        siov[1].iov_len = plen;
        siov_cnt = 2;
    }
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = (size_t)siov_cnt;
    ssize_t sn = sendmsg(*pfd, &smsg, MSG_NOSIGNAL);
    if (sn != (ssize_t)(sizeof(hdr) + plen)) {
        int e = (sn < 0) ? -errno : -EIO;
        close(*pfd);
        *pfd = -1;
        return e;
    }

    struct pollfd pfd_ev = { .fd = *pfd, .events = POLLIN, .revents = 0 };
    int prc = poll(&pfd_ev, 1, timeout_ms);
    if (prc <= 0) {
        int e = (prc == 0) ? -ETIMEDOUT : -errno;
        close(*pfd);
        *pfd = -1;
        return e;
    }

    struct dijun_spat_ipc_hdr rh;
    memset(&rh, 0, sizeof(rh));
    struct iovec riov[2];
    int riov_cnt = 1;
    riov[0].iov_base = &rh;
    riov[0].iov_len = sizeof(rh);
    if (resp_buf && resp_cap > 0u) {
        riov[1].iov_base = resp_buf;
        riov[1].iov_len = resp_cap;
        riov_cnt = 2;
    }
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = riov;
    rmsg.msg_iovlen = (size_t)riov_cnt;
    ssize_t rn = recvmsg(*pfd, &rmsg, 0);
    if (rn < (ssize_t)sizeof(rh) || rh.magic != DIJUN_SPAT_IPC_MAGIC ||
        rh.version != DIJUN_SPAT_IPC_VERSION || rh.req_id != hdr.req_id) {
        close(*pfd);
        *pfd = -1;
        return -EPROTO;
    }
    if (out_rlen) *out_rlen = rh.payload_len;
    return rh.status;
}

static int vdi_ht_rpc_fd(int *pfd, uint32_t *seq, uint16_t op,
                         const void *pay, uint32_t plen,
                         void *resp_buf, size_t resp_cap, uint32_t *out_rlen,
                         int timeout_ms) {
    if (!pfd) return -EINVAL;
    if (out_rlen) *out_rlen = 0u;
    if (*pfd < 0) {
        char hpath[256];
        resolve_sibling_sock_path("DIJUN_HT_SOCK_PATH", "headtracker.v1",
                                  DIJUN_HT_SOCK_DEFAULT, hpath, sizeof(hpath));
        int fd = connect_seqpacket_path_timed(hpath, timeout_ms);
        if (fd < 0) return fd;
        *pfd = fd;
    }

    struct dijun_ht_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_HT_IPC_MAGIC;
    hdr.version = DIJUN_HT_IPC_VER;
    hdr.opcode = op;
    hdr.req_id = seq ? ++(*seq) : 1u;
    hdr.payload_len = plen;

    struct iovec siov[2];
    int siov_cnt = 1;
    siov[0].iov_base = &hdr;
    siov[0].iov_len = sizeof(hdr);
    if (plen > 0u && pay) {
        siov[1].iov_base = (void *)pay;
        siov[1].iov_len = plen;
        siov_cnt = 2;
    }
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = (size_t)siov_cnt;
    ssize_t sn = sendmsg(*pfd, &smsg, MSG_NOSIGNAL);
    if (sn != (ssize_t)(sizeof(hdr) + plen)) {
        int e = (sn < 0) ? -errno : -EIO;
        close(*pfd);
        *pfd = -1;
        return e;
    }

    struct pollfd pfd_ev = { .fd = *pfd, .events = POLLIN, .revents = 0 };
    int prc = poll(&pfd_ev, 1, timeout_ms);
    if (prc <= 0) {
        int e = (prc == 0) ? -ETIMEDOUT : -errno;
        close(*pfd);
        *pfd = -1;
        return e;
    }

    struct dijun_ht_ipc_hdr rh;
    memset(&rh, 0, sizeof(rh));
    struct iovec riov[2];
    int riov_cnt = 1;
    riov[0].iov_base = &rh;
    riov[0].iov_len = sizeof(rh);
    if (resp_buf && resp_cap > 0u) {
        riov[1].iov_base = resp_buf;
        riov[1].iov_len = resp_cap;
        riov_cnt = 2;
    }
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = riov;
    rmsg.msg_iovlen = (size_t)riov_cnt;
    ssize_t rn = recvmsg(*pfd, &rmsg, 0);
    if (rn < (ssize_t)sizeof(rh) || rh.magic != DIJUN_HT_IPC_MAGIC ||
        rh.version != DIJUN_HT_IPC_VER || rh.req_id != hdr.req_id) {
        close(*pfd);
        *pfd = -1;
        return -EPROTO;
    }
    if (out_rlen) *out_rlen = rh.payload_len;
    return rh.status;
}

static int connect_audio_bridge(void) {
    const char *path = resolve_audio_sock_path();
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    memcpy(addr.sun_path, path, plen + 1u);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        int err = errno;
        if ((err == EINTR || err == EAGAIN) && attempt < 3) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 5000000L };
            (void)nanosleep(&ts, NULL);
            continue;
        }
        close(fd);
        return -err;
    }
    close(fd);
    return -EAGAIN;
}

static int sc_rpc_timed(int fd, uint32_t *seq, uint16_t opcode,
                        const void *req, uint32_t req_len,
                        void *resp, uint32_t resp_cap, uint32_t *out_resp_len,
                        int *out_fds, size_t max_fds, size_t *out_fd_cnt,
                        int timeout_ms) {
    if (fd < 0) return -EBADF;
    uint32_t rid = seq ? ++(*seq) : 1u;
    struct dijun_sc_hdr hdr = {
        .magic = DIJUN_SC_MAGIC,
        .version = DIJUN_SC_VERSION,
        .subsys = DIJUN_SUBSYS_AUDIO,
        .msg_type = DIJUN_MSG_REQ,
        .opcode = opcode,
        .fd_count = 0,
        .req_id = rid,
        .payload_len = req_len,
        .status = 0,
    };

    if (timeout_ms > 0) {
        struct timeval tv = {
            .tv_sec = timeout_ms / 1000,
            .tv_usec = (suseconds_t)(timeout_ms % 1000) * 1000,
        };
        if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0 &&
            errno != ENOPROTOOPT && errno != EINVAL) {
            return -errno;
        }
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 &&
            errno != ENOPROTOOPT && errno != EINVAL) {
            return -errno;
        }
    }

    struct iovec siov[2] = {
        { .iov_base = &hdr, .iov_len = sizeof(hdr) },
        { .iov_base = (void *)req, .iov_len = req_len },
    };
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = req_len ? 2 : 1;

    ssize_t sn;
    do {
        sn = sendmsg(fd, &smsg, MSG_NOSIGNAL);
    } while (sn < 0 && errno == EINTR);
    if (sn != (ssize_t)(sizeof(hdr) + req_len)) {
        if (sn < 0) {
            return (errno == EAGAIN || errno == EWOULDBLOCK) ? -ETIMEDOUT : -errno;
        }
        return -EIO;
    }

    uint64_t deadline_ns = (timeout_ms > 0)
                               ? (vdi_mono_ns() + (uint64_t)timeout_ms * 1000000ull)
                               : 0ull;

    for (int drains = 0; drains <= 16; drains++) {
        if (timeout_ms > 0) {
            uint64_t now_ns = vdi_mono_ns();
            if (now_ns >= deadline_ns) return -ETIMEDOUT;
            uint64_t rem_ns = deadline_ns - now_ns;
            int rem_ms = (int)((rem_ns + 999999ull) / 1000000ull);
            if (rem_ms < 1) rem_ms = 1;
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int prc;
            do {
                prc = poll(&pfd, 1, rem_ms);
            } while (prc < 0 && errno == EINTR);
            if (prc == 0) return -ETIMEDOUT;
            if (prc < 0) return -errno;
        }

        uint8_t rbuf[sizeof(struct dijun_sc_hdr) + 512];
        struct iovec riov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
        union {
            struct cmsghdr align;
            char buf[CMSG_SPACE(sizeof(int) * DIJUN_SC_MAX_FDS)];
        } cmsg_u;
        memset(&cmsg_u, 0, sizeof(cmsg_u));

        struct msghdr rmsg;
        memset(&rmsg, 0, sizeof(rmsg));
        rmsg.msg_iov = &riov;
        rmsg.msg_iovlen = 1;
        rmsg.msg_control = cmsg_u.buf;
        rmsg.msg_controllen = sizeof(cmsg_u.buf);

        ssize_t rn;
        do {
            rn = recvmsg(fd, &rmsg, MSG_CMSG_CLOEXEC | MSG_TRUNC);
        } while (rn < 0 && errno == EINTR);
        if (rn <= 0) {
            if (rn == 0) return -ECONNRESET;
            return (errno == EAGAIN || errno == EWOULDBLOCK) ? -ETIMEDOUT : -errno;
        }

        int got_fds[DIJUN_SC_MAX_FDS];
        size_t n_fds = 0;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&rmsg); cm != NULL; cm = CMSG_NXTHDR(&rmsg, cm)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                const int *arr = (const int *)CMSG_DATA(cm);
                for (size_t i = 0; i < cnt; i++) {
                    if (n_fds < DIJUN_SC_MAX_FDS) got_fds[n_fds++] = arr[i];
                    else close(arr[i]);
                }
            }
        }

        if ((rmsg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
            (size_t)rn < sizeof(struct dijun_sc_hdr)) {
            for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
            return -EPROTO;
        }

        struct dijun_sc_hdr rhdr;
        memcpy(&rhdr, rbuf, sizeof(rhdr));
        if (rhdr.magic != DIJUN_SC_MAGIC ||
            (size_t)rn != sizeof(rhdr) + rhdr.payload_len ||
            rhdr.fd_count != n_fds) {
            for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
            return -EPROTO;
        }

        int32_t seq_diff = (int32_t)(rhdr.req_id - rid);
        if (seq_diff < 0) {
            for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
            if (drains < 16) continue;
            return -EPROTO;
        }
        if (seq_diff > 0 || rhdr.opcode != opcode || n_fds > max_fds) {
            for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
            return -EPROTO;
        }

        if (rhdr.status != 0) {
            for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
            return rhdr.status;
        }

        if (rhdr.payload_len > 0 && resp && resp_cap >= rhdr.payload_len) {
            memcpy(resp, rbuf + sizeof(rhdr), rhdr.payload_len);
        }
        if (out_resp_len) *out_resp_len = rhdr.payload_len;
        if (out_fd_cnt) *out_fd_cnt = n_fds;
        if (n_fds > 0 && out_fds) {
            memcpy(out_fds, got_fds, sizeof(int) * n_fds);
        } else {
            for (size_t i = 0; i < n_fds; i++) close(got_fds[i]);
        }
        return 0;
    }
    return -EPROTO;
}

static int sc_rpc(int fd, uint32_t *seq, uint16_t opcode,
                  const void *req, uint32_t req_len,
                  void *resp, uint32_t resp_cap, uint32_t *out_resp_len,
                  int *out_fds, size_t max_fds, size_t *out_fd_cnt) {
    return sc_rpc_timed(fd, seq, opcode, req, req_len, resp, resp_cap,
                        out_resp_len, out_fds, max_fds, out_fd_cnt, 0);
}

static bool sample_rate_supported(uint32_t sr, bool allow_hires) {
    switch (sr) {
    case 8000u:
    case 16000u:
    case 24000u:
    case 32000u:
    case 44100u:
    case 48000u:
        return true;
    case 88200u:
    case 96000u:
    case 176400u:
    case 192000u:
    case 352800u:
    case 384000u:
    case 705600u:
    case 768000u:
        return allow_hires;
    default:
        return false;
    }
}

static bool is_in_pin(enum AudioPortPinVdi pin) {
    return ((uint32_t)pin & (uint32_t)PIN_VDI_IN_MIC) == (uint32_t)PIN_VDI_IN_MIC ||
           pin == PIN_VDI_IN_HS_MIC || pin == PIN_VDI_IN_LINEIN ||
           pin == PIN_VDI_IN_USB_EXT || pin == PIN_VDI_IN_BLUETOOTH_SCO_HEADSET ||
           pin == PIN_VDI_IN_DAUDIO_DEFAULT || pin == PIN_VDI_IN_USB_HEADSET ||
           pin == PIN_VDI_IN_PENCIL || pin == PIN_VDI_IN_UWB || pin == PIN_VDI_IN_NEARLINK;
}

static uint32_t out_pin_to_route_id(enum AudioPortPinVdi pin) {
    switch (pin) {
    case PIN_VDI_OUT_EARPIECE:      return DIJUN_AUDIO_ROUTE_EARPIECE;
    case PIN_VDI_OUT_HEADSET:       return DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
    case PIN_VDI_OUT_HEADPHONE:     return DIJUN_AUDIO_ROUTE_WIRED_HEADPHN;
    case PIN_VDI_OUT_USB:
    case PIN_VDI_OUT_USB_EXT:
    case PIN_VDI_OUT_USB_HEADSET:   return DIJUN_AUDIO_ROUTE_USB_HEADSET;
    case PIN_VDI_OUT_BLUETOOTH_SCO: return DIJUN_AUDIO_ROUTE_BT_SCO;
    case PIN_VDI_OUT_BLUETOOTH_A2DP:return DIJUN_AUDIO_ROUTE_BT_A2DP;
    case PIN_VDI_OUT_DP:
    case PIN_VDI_OUT_HDMI:          return DIJUN_AUDIO_ROUTE_DP_AUX;
    default:                        return DIJUN_AUDIO_ROUTE_SPEAKER;
    }
}

static uint32_t in_pin_to_route_id(enum AudioPortPinVdi pin) {
    switch (pin) {
    case PIN_VDI_IN_HS_MIC:                return DIJUN_AUDIO_ROUTE_HEADSET_MIC;
    case PIN_VDI_IN_USB_EXT:
    case PIN_VDI_IN_USB_HEADSET:           return DIJUN_AUDIO_ROUTE_USB_MIC;
    case PIN_VDI_IN_BLUETOOTH_SCO_HEADSET: return DIJUN_AUDIO_ROUTE_BT_SCO_MIC;
    case PIN_VDI_IN_MIC:
    default:                               return DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    }
}

static unsigned format_sample_bytes(enum AudioFormatVdi fmt) {
    switch (fmt) {
    case AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT: return 2;
    case AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT: return 3;
    case AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT: return 4;
    case AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT:  return 4;
    default: return 0;
    }
}

static int16_t vdi_float32_to_s16(const uint8_t *src) {
    uint32_t u = 0u;
    memcpy(&u, src, 4u);
    /* IEEE-754 NaN -> 0, +Inf -> +32767, -Inf -> -32768 */
    if ((u & 0x7F800000u) == 0x7F800000u) {
        if ((u & 0x007FFFFFu) != 0u) return 0;
        return (u & 0x80000000u) ? (int16_t)-32768 : (int16_t)32767;
    }
    float f = 0.0f;
    memcpy(&f, &u, 4u);
    if (f >= 1.0f) return 32767;
    if (f <= -1.0f) return (int16_t)-32768;
    float scaled = f * 32767.0f;
    int32_t v = (int32_t)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
    if (v > 32767) v = 32767;
    if (v < -32768) v = -32768;
    return (int16_t)v;
}

static int32_t vdi_float32_to_s32(const uint8_t *src) {
    uint32_t u = 0u;
    memcpy(&u, src, 4u);
    if ((u & 0x7F800000u) == 0x7F800000u) {
        if ((u & 0x007FFFFFu) != 0u) return 0;
        return (u & 0x80000000u) ? (-2147483647 - 1) : 2147483647;
    }
    float f = 0.0f;
    memcpy(&f, &u, 4u);
    if (f >= 1.0f) return 2147483647;
    if (f <= -1.0f) return (-2147483647 - 1);
    double scaled = (double)f * 2147483647.0;
    int64_t v = (int64_t)(scaled >= 0.0 ? (scaled + 0.5) : (scaled - 0.5));
    if (v > 2147483647ll) v = 2147483647ll;
    if (v < -2147483648ll) v = -2147483648ll;
    return (int32_t)v;
}

static inline float vdi_fabsf(float x) {
    return (x < 0.0f) ? -x : x;
}

static uint32_t vdi_backend_channels(uint32_t ch) {
    if (ch > 2u) return 2u;
    return (ch >= 1u) ? ch : 2u;
}

static uint32_t vdi_backend_channels_for_route(uint32_t ch, uint32_t route_id) {
    if (route_id == DIJUN_AUDIO_ROUTE_DP_AUX && ch >= 1u && ch <= 8u) {
        return ch;
    }
    return vdi_backend_channels(ch);
}

static int32_t vdi_sample_to_s32(const uint8_t *src, enum AudioFormatVdi fmt, unsigned sb) {
    if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
        return vdi_float32_to_s32(src);
    }
    if (sb == 4u) {
        int32_t s32 = 0;
        memcpy(&s32, src, 4u);
        return s32;
    }
    if (sb == 3u) {
        uint32_t u24 = (uint32_t)src[0] | ((uint32_t)src[1] << 8) | ((uint32_t)src[2] << 16);
        uint32_t u32 = u24 << 8;
        int32_t s32 = 0;
        memcpy(&s32, &u32, 4u);
        return s32;
    }
    int16_t s16 = 0;
    memcpy(&s16, src, 2u);
    return (int32_t)((uint32_t)(int32_t)s16 << 16);
}

static double vdi_float32_to_unit_double(const uint8_t *src) {
    uint32_t u = 0u;
    memcpy(&u, src, 4u);
    /* IEEE-754 NaN -> 0.0, +Inf -> +1.0, -Inf -> -1.0 */
    if ((u & 0x7F800000u) == 0x7F800000u) {
        if ((u & 0x007FFFFFu) != 0u) return 0.0;
        return (u & 0x80000000u) ? -1.0 : 1.0;
    }
    float f = 0.0f;
    memcpy(&f, &u, 4u);
    if (f > 1.0f) return 1.0;
    if (f < -1.0f) return -1.0;
    return (double)f;
}

static int16_t vdi_unit_double_to_s16(double x) {
    if (x >= 1.0) return 32767;
    if (x <= -1.0) return (int16_t)-32768;
    double scaled = x * 32767.0;
    int32_t v = (int32_t)(scaled >= 0.0 ? (scaled + 0.5) : (scaled - 0.5));
    if (v > 32767) v = 32767;
    if (v < -32768) v = -32768;
    return (int16_t)v;
}

static void vdi_speaker_bit_weights(unsigned bit, float *wl, float *wr) {
    /* Pure scalar ITU-R BS.775 / OH_AudioChannelSet speaker-to-stereo downmix coefficients (zero libm) */
    static const float k_inv_sqrt2   = 0.70710678f; /* -3.01 dB */
    static const float k_sqrt3_half  = 0.86602540f; /* cos(30 deg) */
    static const float k_half        = 0.50000000f; /* -6.02 dB */
    static const float k_quarter_rt2 = 0.35355339f; /* -9.03 dB */
    switch (bit) {
    case 0u:  *wl = 1.0f;          *wr = 0.0f;          break; /* FL */
    case 1u:  *wl = 0.0f;          *wr = 1.0f;          break; /* FR */
    case 2u:  *wl = k_inv_sqrt2;   *wr = k_inv_sqrt2;   break; /* FC */
    case 3u:  *wl = k_half;        *wr = k_half;        break; /* LFE */
    case 4u:  *wl = k_inv_sqrt2;   *wr = 0.0f;          break; /* BL */
    case 5u:  *wl = 0.0f;          *wr = k_inv_sqrt2;   break; /* BR */
    case 6u:  *wl = k_sqrt3_half;  *wr = k_half;        break; /* FLC */
    case 7u:  *wl = k_half;        *wr = k_sqrt3_half;  break; /* FRC */
    case 8u:  *wl = k_half;        *wr = k_half;        break; /* BC */
    case 9u:  *wl = k_inv_sqrt2;   *wr = 0.0f;          break; /* SL */
    case 10u: *wl = 0.0f;          *wr = k_inv_sqrt2;   break; /* SR */
    case 11u: *wl = k_half;        *wr = k_half;        break; /* TC */
    case 12u: *wl = k_inv_sqrt2;   *wr = 0.0f;          break; /* TFL */
    case 13u: *wl = k_half;        *wr = k_half;        break; /* TFC */
    case 14u: *wl = 0.0f;          *wr = k_inv_sqrt2;   break; /* TFR */
    case 15u: *wl = k_half;        *wr = 0.0f;          break; /* TBL */
    case 16u: *wl = k_quarter_rt2; *wr = k_quarter_rt2; break; /* TBC */
    case 17u: *wl = 0.0f;          *wr = k_half;        break; /* TBR */
    case 29u: *wl = 1.0f;          *wr = 0.0f;          break; /* STEREO_L */
    case 30u: *wl = 0.0f;          *wr = 1.0f;          break; /* STEREO_R */
    case 31u: *wl = k_sqrt3_half;  *wr = 0.0f;          break; /* WL */
    case 32u: *wl = 0.0f;          *wr = k_sqrt3_half;  break; /* WR */
    case 33u: *wl = k_inv_sqrt2;   *wr = 0.0f;          break; /* SDL */
    case 34u: *wl = 0.0f;          *wr = k_inv_sqrt2;   break; /* SDR */
    case 35u: *wl = k_half;        *wr = k_half;        break; /* LFE2 */
    case 36u: *wl = k_inv_sqrt2;   *wr = 0.0f;          break; /* TSL */
    case 37u: *wl = 0.0f;          *wr = k_inv_sqrt2;   break; /* TSR */
    case 38u: *wl = k_half;        *wr = k_half;        break; /* BFC */
    case 39u: *wl = k_inv_sqrt2;   *wr = 0.0f;          break; /* BFL */
    case 40u: *wl = 0.0f;          *wr = k_inv_sqrt2;   break; /* BFR */
    default:  *wl = k_half;        *wr = k_half;        break;
    }
}

static void vdi_build_downmix_table(struct vdi_render *r, uint32_t ch, uint64_t layout) {
    if (!r) return;
    for (uint32_t i = 0; i < DIJUN_VDI_MAX_CHANNELS; i++) {
        r->downmix_l[i] = 0.0f;
        r->downmix_r[i] = 0.0f;
    }
    if (ch == 0u || ch > DIJUN_VDI_MAX_CHANNELS) return;

    static const float k_inv_sqrt2 = 0.70710678f;
    static const float k_inv_sqrt3 = 0.57735027f;
    static const float k_half      = 0.50000000f;

    if ((layout & (1ULL << 44)) != 0ULL) {
        /* Branch 1: Higher-Order Ambisonics (HOA1/2/3: FUMA vs ACN_SN3D vs ACN_N3D) */
        bool is_fuma = ((layout & (1ULL << 8)) != 0ULL);
        bool is_sn3d = ((layout & (1ULL << 12)) != 0ULL);
        if (is_fuma) {
            /* FuMa ordering: [0]=W (-3 dB relative to X/Y/Z), [1]=X, [2]=Y, [3]=Z */
            r->downmix_l[0] = k_inv_sqrt2;
            r->downmix_r[0] = k_inv_sqrt2;
            if (ch > 1u) {
                r->downmix_l[1] = 0.17677670f;
                r->downmix_r[1] = 0.17677670f;
            }
            if (ch > 2u) {
                r->downmix_l[2] = k_half;
                r->downmix_r[2] = -k_half;
            }
        } else if (is_sn3d) {
            /* ACN_SN3D ordering: [0]=W, [1]=Y, [2]=Z, [3]=X */
            r->downmix_l[0] = k_half;
            r->downmix_r[0] = k_half;
            if (ch > 1u) {
                r->downmix_l[1] = k_half;
                r->downmix_r[1] = -k_half;
            }
            if (ch > 3u) {
                r->downmix_l[3] = 0.15000000f;
                r->downmix_r[3] = 0.15000000f;
            }
        } else {
            /* ACN_N3D ordering: [0]=W, [1]=Y*sqrt(3), [2]=Z*sqrt(3), [3]=X*sqrt(3) */
            r->downmix_l[0] = k_half;
            r->downmix_r[0] = k_half;
            if (ch > 1u) {
                r->downmix_l[1] = k_half * k_inv_sqrt3;
                r->downmix_r[1] = -k_half * k_inv_sqrt3;
            }
            if (ch > 3u) {
                r->downmix_l[3] = 0.15000000f * k_inv_sqrt3;
                r->downmix_r[3] = 0.15000000f * k_inv_sqrt3;
            }
        }
    } else {
        /* Branch 2: Standard 64-bit speaker layout bitmask (bits 0..40) when popcount == ch */
        uint32_t pop = 0u;
        for (unsigned bit = 0u; bit <= 40u; bit++) {
            if ((layout & (1ULL << bit)) != 0ULL) pop++;
        }
        if (layout != 0ULL && pop == ch) {
            uint32_t idx = 0u;
            for (unsigned bit = 0u; bit <= 40u && idx < ch; bit++) {
                if ((layout & (1ULL << bit)) != 0ULL) {
                    vdi_speaker_bit_weights(bit, &r->downmix_l[idx], &r->downmix_r[idx]);
                    idx++;
                }
            }
        } else {
            /* Branch 3: Fallback default matrix when layout==0 or popcount!=ch (ch=1..16) */
            switch (ch) {
            case 1u:
                r->downmix_l[0] = 1.0f; r->downmix_r[0] = 1.0f;
                break;
            case 2u:
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                break;
            case 3u: /* FL, FR, FC/LFE */
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                r->downmix_l[2] = k_inv_sqrt2; r->downmix_r[2] = k_inv_sqrt2;
                break;
            case 4u: /* Quad: FL, FR, BL, BR */
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                r->downmix_l[2] = k_inv_sqrt2; r->downmix_r[3] = k_inv_sqrt2;
                break;
            case 5u: /* 5.0: FL, FR, FC, SL, SR */
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                r->downmix_l[2] = k_inv_sqrt2; r->downmix_r[2] = k_inv_sqrt2;
                r->downmix_l[3] = k_inv_sqrt2; r->downmix_r[4] = k_inv_sqrt2;
                break;
            case 6u: /* 5.1 ITU-R BS.775: FL, FR, FC, LFE, SL, SR */
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                r->downmix_l[2] = k_inv_sqrt2; r->downmix_r[2] = k_inv_sqrt2;
                r->downmix_l[3] = k_half;      r->downmix_r[3] = k_half;
                r->downmix_l[4] = k_inv_sqrt2; r->downmix_r[5] = k_inv_sqrt2;
                break;
            case 7u: /* 6.1: FL, FR, FC, LFE, BC, SL, SR */
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                r->downmix_l[2] = k_inv_sqrt2; r->downmix_r[2] = k_inv_sqrt2;
                r->downmix_l[3] = k_half;      r->downmix_r[3] = k_half;
                r->downmix_l[4] = k_half;      r->downmix_r[4] = k_half;
                r->downmix_l[5] = k_inv_sqrt2; r->downmix_r[6] = k_inv_sqrt2;
                break;
            default: /* 7.1 (ch==8) and extended 9..16ch */
                r->downmix_l[0] = 1.0f; r->downmix_r[1] = 1.0f;
                r->downmix_l[2] = k_inv_sqrt2; r->downmix_r[2] = k_inv_sqrt2;
                r->downmix_l[3] = k_half;      r->downmix_r[3] = k_half;
                r->downmix_l[4] = k_inv_sqrt2; r->downmix_r[5] = k_inv_sqrt2;
                r->downmix_l[6] = k_inv_sqrt2; r->downmix_r[7] = k_inv_sqrt2;
                for (uint32_t i = 8u; i < ch; i++) {
                    if ((ch & 1u) != 0u && i == ch - 1u) {
                        r->downmix_l[i] = k_half;
                        r->downmix_r[i] = k_half;
                    } else if ((i & 1u) == 0u) {
                        r->downmix_l[i] = k_half;
                    } else {
                        r->downmix_r[i] = k_half;
                    }
                }
                break;
            }
        }
    }

    /* Unified L1-norm clip-free normalization (zero libm) */
    float sum_l = 0.0f;
    float sum_r = 0.0f;
    for (uint32_t i = 0; i < ch; i++) {
        sum_l += vdi_fabsf(r->downmix_l[i]);
        sum_r += vdi_fabsf(r->downmix_r[i]);
    }
    float norm = (sum_l > sum_r) ? sum_l : sum_r;
    if (norm > 1.0f) {
        float inv = 1.0f / norm;
        for (uint32_t i = 0; i < ch; i++) {
            r->downmix_l[i] *= inv;
            r->downmix_r[i] *= inv;
        }
    }
}

struct vdi_pnp_state_info {
    uint32_t out_route;
    uint32_t in_route;
    uint32_t usb_max_rate_hz;
    int      usb_dsd;
    int      usb_bit_perfect;
    uint64_t seq;
    bool     active;
};

static void read_pnp_state_ex(struct vdi_pnp_state_info *info) {
    if (!info) return;
    memset(info, 0, sizeof(*info));
    const char *path = getenv("DIJUN_AUDIO_PNP_STATE_PATH");
    if (!path || path[0] == '\0') path = "/data/vendor/dijun/audio_pnp.state";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    uint32_t et = 0u, rt = 0u, irt = 0u, hmic = 0u, umax = 0u;
    int udsd = 0, ubp = 0;
    uint64_t seq = 0ull;
    char *sp = NULL;
    for (char *ln = strtok_r(buf, "\r\n", &sp); ln != NULL; ln = strtok_r(NULL, "\r\n", &sp)) {
        if (strncmp(ln, "event_type=", 11) == 0) et = (uint32_t)strtoul(ln + 11, NULL, 10);
        else if (strncmp(ln, "route_id=", 9) == 0) rt = (uint32_t)strtoul(ln + 9, NULL, 10);
        else if (strncmp(ln, "in_route_id=", 12) == 0) irt = (uint32_t)strtoul(ln + 12, NULL, 10);
        else if (strncmp(ln, "has_mic=", 8) == 0) hmic = (uint32_t)strtoul(ln + 8, NULL, 10);
        else if (strncmp(ln, "seq=", 4) == 0) seq = (uint64_t)strtoull(ln + 4, NULL, 10);
        else if (strncmp(ln, "usb_max_rate_hz=", 16) == 0) umax = (uint32_t)strtoul(ln + 16, NULL, 10);
        else if (strncmp(ln, "usb_dsd=", 8) == 0) udsd = (int)strtol(ln + 8, NULL, 10);
        else if (strncmp(ln, "usb_bit_perfect=", 16) == 0) ubp = (int)strtol(ln + 16, NULL, 10);
    }
    info->seq = seq;
    if (et == 1u) {
        info->active = true;
        if (rt >= 1u && rt <= DIJUN_AUDIO_ROUTE_DP_AUX) info->out_route = rt;
        if (hmic != 0u && irt >= DIJUN_AUDIO_ROUTE_BUILTIN_MIC && irt <= DIJUN_AUDIO_ROUTE_BT_SCO_MIC) {
            info->in_route = irt;
        }
        info->usb_max_rate_hz = umax;
        info->usb_dsd = udsd;
        info->usb_bit_perfect = ubp;
    }
}

static void read_pnp_state_routes(uint32_t *out_route, uint32_t *in_route) {
    struct vdi_pnp_state_info info;
    read_pnp_state_ex(&info);
    if (out_route) *out_route = info.out_route;
    if (in_route)  *in_route  = info.in_route;
}

static bool vdi_is_pnp_headset_route(uint32_t rt) {
    return (rt == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
            rt == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
            rt == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN);
}

/* Unified playback route arbitrator for Type-C USB/DSD/analog headsets:
 * When OHOS AudioUsbManager fails to register USB_HEADSET (e.g. missing kernel
 * CONFIG_SND_VERBOSE_PROCFS), upper layers issue PIN_VDI_OUT_SPEAKER at playback start.
 * Preserve the actively plugged headset from audio_pnp.state while strictly respecting
 * explicit BT A2DP/SCO, DP, EARPIECE, and in-call speakerphone toggles. */
static uint32_t vdi_resolve_pnp_out_route(uint32_t requested_route,
                                          bool is_voice_scene,
                                          bool explicit_in_call,
                                          bool is_explicit_speaker_override,
                                          const struct vdi_pnp_state_info *pnp) {
    const bool pnp_headset = (pnp != NULL && pnp->active && vdi_is_pnp_headset_route(pnp->out_route));
    if (requested_route != 0u && requested_route != DIJUN_AUDIO_ROUTE_SPEAKER) {
        return requested_route;
    }
    if (is_voice_scene || explicit_in_call) {
        if (is_explicit_speaker_override && requested_route == DIJUN_AUDIO_ROUTE_SPEAKER) {
            return DIJUN_AUDIO_ROUTE_SPEAKER;
        }
        return pnp_headset ? pnp->out_route : DIJUN_AUDIO_ROUTE_EARPIECE;
    }
    if (pnp_headset) {
        return pnp->out_route;
    }
    return (requested_route != 0u) ? requested_route : DIJUN_AUDIO_ROUTE_SPEAKER;
}

static void vdi_sync_render_usb_open_flags_locked(struct vdi_render *r, uint32_t route_id) {
    if (!r) return;
    r->open_req.initial_route = route_id;
    bool dp_native = (route_id == DIJUN_AUDIO_ROUTE_DP_AUX) &&
                     (r->attrs.channelCount >= 1u && r->attrs.channelCount <= 8u);
    bool downmix_active = (!dp_native) && (r->attrs.channelCount > 2u);
    r->open_req.stream_flags &= ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_DP_BIT_EXACT);
    if (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET && !downmix_active) {
        r->open_req.stream_flags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    } else if (dp_native) {
        r->open_req.stream_flags |= DIJUN_AUDIO_FLAG_DP_BIT_EXACT;
    }
    if (!downmix_active && r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
        r->open_req.bit_width = (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET || dp_native) ? 32u : 16u;
    }
}

static uint32_t route_id_to_out_pin(uint32_t rt) {
    switch (rt) {
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return (uint32_t)PIN_VDI_OUT_EARPIECE;
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return (uint32_t)PIN_VDI_OUT_HEADSET;
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return (uint32_t)PIN_VDI_OUT_HEADPHONE;
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return (uint32_t)PIN_VDI_OUT_USB_HEADSET;
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return (uint32_t)PIN_VDI_OUT_BLUETOOTH_SCO;
    case DIJUN_AUDIO_ROUTE_BT_A2DP:       return (uint32_t)PIN_VDI_OUT_BLUETOOTH_A2DP;
    case DIJUN_AUDIO_ROUTE_DP_AUX:        return (uint32_t)PIN_VDI_OUT_DP;
    default:                              return (uint32_t)PIN_VDI_OUT_SPEAKER;
    }
}

static uint64_t vdi_now_mono_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ull;
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

/* Idempotent route/call_mode RPC deduplication helpers (must be called with a->lock held).
 * R2-hardened key: (route_id, call_mode, pnp_seq) + 1500ms freshness window so burst
 * duplicates during call/device switches collapse to 1 RPC while external BT/stream/call_mode
 * transitions NEVER suffer stale cache hits. */
#define DIJUN_VDI_ROUTE_DEDUP_WINDOW_MS 1500ull

static int adapter_send_route_dedup_locked(struct vdi_adapter *a, uint32_t route_id,
                                           uint32_t call_mode, bool is_in) {
    struct vdi_pnp_state_info pnp;
    read_pnp_state_ex(&pnp);
    uint64_t now_ms = vdi_now_mono_ms();
    if (is_in) {
        if (a->rpc_in_route_known &&
            a->rpc_last_in_route == route_id &&
            a->rpc_last_in_cmode == call_mode &&
            a->rpc_in_pnp_seq == pnp.seq &&
            now_ms >= a->rpc_in_mono_ms &&
            (now_ms - a->rpc_in_mono_ms) <= DIJUN_VDI_ROUTE_DEDUP_WINDOW_MS) {
            return 0;
        }
    } else {
        if (a->rpc_out_route_known &&
            a->rpc_last_out_route == route_id &&
            a->rpc_last_out_cmode == call_mode &&
            a->rpc_out_pnp_seq == pnp.seq &&
            now_ms >= a->rpc_out_mono_ms &&
            (now_ms - a->rpc_out_mono_ms) <= DIJUN_VDI_ROUTE_DEDUP_WINDOW_MS) {
            return 0;
        }
    }
    struct dijun_audio_route_req rreq = {
        .route_id = route_id,
        .call_mode = call_mode,
    };
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
    if (rc == 0) {
        if (is_in) {
            a->rpc_in_route_known = true;
            a->rpc_last_in_route = route_id;
            a->rpc_last_in_cmode = call_mode;
            a->rpc_in_pnp_seq = pnp.seq;
            a->rpc_in_mono_ms = now_ms;
        } else {
            a->rpc_out_route_known = true;
            a->rpc_last_out_route = route_id;
            a->rpc_last_out_cmode = call_mode;
            a->rpc_out_pnp_seq = pnp.seq;
            a->rpc_out_mono_ms = now_ms;
        }
    }
    return rc;
}

static int adapter_send_call_mode_dedup_locked(struct vdi_adapter *a, uint32_t route_id,
                                               uint32_t call_mode) {
    __atomic_store_n(&a->call_state_touched_atomic, 1u, __ATOMIC_RELEASE);
    if (a->rpc_call_mode_known && a->rpc_last_call_mode == call_mode) {
        return 0;
    }
    struct dijun_audio_route_req rreq = {
        .route_id = route_id,
        .call_mode = call_mode,
    };
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
    if (rc == 0) {
        a->rpc_call_mode_known = true;
        a->rpc_last_call_mode = call_mode;
        bool sidecar_applied_route = (call_mode == DIJUN_AUDIO_MODE_IN_CALL &&
                                      route_id >= DIJUN_AUDIO_ROUTE_SPEAKER &&
                                      route_id < DIJUN_AUDIO_ROUTE_DP_AUX &&
                                      route_id != DIJUN_AUDIO_ROUTE_USB_HEADSET &&
                                      !(a->rpc_out_route_known &&
                                        a->rpc_last_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET));
        if (sidecar_applied_route) {
            struct vdi_pnp_state_info pnp_cm;
            read_pnp_state_ex(&pnp_cm);
            a->rpc_out_route_known = true;
            a->rpc_last_out_route = route_id;
            a->rpc_last_out_cmode = call_mode;
            a->rpc_out_pnp_seq = pnp_cm.seq;
            a->rpc_out_mono_ms = vdi_now_mono_ms();
        } else {
            /* Sidecar call_mode exit or USB/DP route does not apply route_id atomically */
            a->rpc_out_route_known = false;
        }
        a->rpc_in_route_known = false;
    }
    return rc;
}

/* ---------------- IAudioRenderVdi Methods ---------------- */

static int render_ctl(struct vdi_render *r, uint16_t op, uint32_t arg) {
    struct dijun_audio_stream_cmd cmd = { .stream_id = r->stream_id, .arg_u32 = arg };
    return sc_rpc(r->sock_fd, &r->req_seq, op, &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
}

static int render_close_backend_locked(struct vdi_render *r) {
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_ctl(r, DIJUN_AUDIO_OP_CLOSE_RENDER, 0);
    }
    if (r->ring && r->shm_bytes > 0) {
        munmap(r->ring, r->shm_bytes);
    }
    if (r->evt_fd >= 0) close(r->evt_fd);
    if (r->shm_fd >= 0) close(r->shm_fd);
    r->ring = NULL;
    r->shm_bytes = 0;
    r->evt_fd = -1;
    r->shm_fd = -1;
    r->stream_id = 0;
    r->first_frame_logged = false;
    return rc;
}

static void vdi_pending_vol_log_push_locked(struct vdi_render *r,
                                            const struct vdi_vol_log_snap *sn) {
    if (!r || !sn || !sn->emit) return;
    if (r->pending_vol_log_count < 2u) {
        r->pending_vol_logs[r->pending_vol_log_count++] = *sn;
    } else {
        r->pending_vol_logs[0] = r->pending_vol_logs[1];
        r->pending_vol_logs[1] = *sn;
    }
}

static void vdi_pending_vol_log_drain_locked(struct vdi_render *r,
                                             struct vdi_vol_log_snap out[2],
                                             size_t *out_count) {
    if (!out_count) return;
    *out_count = 0u;
    if (!r || !out) return;
    size_t n = r->pending_vol_log_count;
    if (n > 2u) n = 2u;
    for (size_t i = 0; i < n; i++) {
        out[i] = r->pending_vol_logs[i];
    }
    r->pending_vol_log_count = 0u;
    *out_count = n;
}

static int render_ensure_backend_ex_locked(struct vdi_render *r, bool bypass_pnp_usb_promote,
                                           bool arm_pop_guard) {
    if (r->stream_id != 0 && r->ring != NULL) return 0;
    struct vdi_pnp_state_info pnp_now;
    read_pnp_state_ex(&pnp_now);
    bool adp_in_call = false;
    uint32_t adp_cmode = DIJUN_AUDIO_MODE_NORMAL;
    if (r->adapter) {
        adp_in_call = (__atomic_load_n(&r->adapter->explicit_in_call_atomic, __ATOMIC_ACQUIRE) != 0u);
        adp_cmode = __atomic_load_n(&r->adapter->explicit_call_mode_atomic, __ATOMIC_ACQUIRE);
    }
    bool in_call = adp_in_call ||
                   (adp_cmode == DIJUN_AUDIO_MODE_IN_CALL || adp_cmode == DIJUN_AUDIO_MODE_IN_COMMUNICATION) ||
                   (r->call_mode_known &&
                    (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                     r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION));
    uint32_t eff_rt = (r->last_route_id != 0u) ? r->last_route_id : r->open_req.initial_route;
    if (!bypass_pnp_usb_promote && !in_call && eff_rt == DIJUN_AUDIO_ROUTE_SPEAKER) {
        eff_rt = vdi_resolve_pnp_out_route(eff_rt, false, false, false, &pnp_now);
    } else if (vdi_is_pnp_headset_route(eff_rt) && pnp_now.seq > 0ull && !pnp_now.active &&
               (!r->adapter || !r->adapter->is_usb_adapter)) {
        eff_rt = in_call ? DIJUN_AUDIO_ROUTE_EARPIECE : DIJUN_AUDIO_ROUTE_SPEAKER;
    } else if (!bypass_pnp_usb_promote && vdi_is_pnp_headset_route(eff_rt) && pnp_now.seq > 0ull &&
               pnp_now.active && vdi_is_pnp_headset_route(pnp_now.out_route) &&
               (!r->adapter || !r->adapter->is_usb_adapter)) {
        eff_rt = pnp_now.out_route;
    }
    if (eff_rt != 0u) {
        vdi_sync_render_usb_open_flags_locked(r, eff_rt);
        r->last_route_id = eff_rt;
    }
    struct dijun_audio_open_req oreq = r->open_req;
    if (r->last_route_id != 0) {
        oreq.initial_route = r->last_route_id;
    }
    /* R3.5.7-C (R2 P0-1): Defense-in-depth Fail-Closed guard: NEVER open a Native or DoP DSD
     * stream on any non-USB output route (prevents auto-resume from feeding 1-bit DSD noise to card0). */
    if (((oreq.stream_flags & (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD)) != 0u) &&
        oreq.initial_route != DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        return -ENODEV;
    }
    if (arm_pop_guard &&
        ((oreq.stream_flags & (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD)) == 0u)) {
        /* R3.5.7-C (Ring 3 reopen): one-shot flag instructing sidecar to reset SpatialDap IIR,
         * emit 30-40ms digital-zero pre-roll, and arm >=30ms fade-in on the reopened handle. */
        oreq.stream_flags |= DIJUN_AUDIO_FLAG_POP_GUARD_REOPEN;
    }
    struct dijun_audio_open_resp oresp = {0};
    int fds[2] = { -1, -1 };
    size_t nfds = 0;
    int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_OPEN_RENDER,
                    &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfds);
    if (rc != 0 || nfds != 2) {
        for (size_t i = 0; i < nfds; i++) close(fds[i]);
        return rc ? rc : -EPROTO;
    }
    void *map = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (map == MAP_FAILED) {
        int e = -errno;
        struct dijun_audio_stream_cmd ccmd = { .stream_id = oresp.stream_id, .arg_u32 = 0 };
        (void)sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_CLOSE_RENDER,
                     &ccmd, sizeof(ccmd), NULL, 0, NULL, NULL, 0, NULL);
        close(fds[0]);
        close(fds[1]);
        return e;
    }
    r->shm_fd = fds[0];
    r->evt_fd = fds[1];
    r->shm_bytes = oresp.ring_bytes;
    r->ring = (struct dijun_audio_shm_ring *)map;
    r->stream_id = oresp.stream_id;
    r->first_frame_logged = false;
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
    {
        uint32_t raw_q20 = (uint32_t)(r->volume * 1000000.0f + 0.5f);
        if (raw_q20 > 1000000u) raw_q20 = 1000000u;
        /* b000029 Track-3: Single-layer volume control (system XML owns dB curve; identity pass-through). */
        uint32_t cal_q20 = dijun_spk_calibrate_volume_q20(raw_q20);
        int vrc = render_ctl(r, DIJUN_AUDIO_OP_SET_VOLUME, cal_q20);
        r->vol_log_emitted = true;
        r->last_vol_log_raw_q20 = raw_q20;
        r->last_vol_log_route = r->last_route_id;
        r->last_vol_log_ms = vdi_mono_ms();
        struct vdi_vol_log_snap sn = {
            .emit = true,
            .is_open = true,
            .sid = r->stream_id,
            .usage = (uint32_t)r->attrs.type,
            .raw_q20 = raw_q20,
            .cal_q20 = cal_q20,
            .route = r->last_route_id,
            .reopen = 1,
            .rc = vrc,
        };
        vdi_pending_vol_log_push_locked(r, &sn);
    }
    if (r->muted) {
        (void)render_ctl(r, DIJUN_AUDIO_OP_SET_MUTE, 1u);
    }
    return 0;
}

static int render_ensure_backend_locked(struct vdi_render *r) {
    return render_ensure_backend_ex_locked(r, false, false);
}

static int32_t render_frame(struct IAudioRenderVdi *self, const int8_t *frame,
                            uint32_t frameLen, uint64_t *replyBytes);

static void *render_mmap_worker(void *arg) {
    struct vdi_render *r = (struct vdi_render *)arg;
    pthread_mutex_lock(&r->lock);
    uint32_t total_f = r->mmap_total_frames;
    uint32_t xfer_f = r->mmap_xfer_frames;
    uint32_t sr = (r->attrs.sampleRate >= 8000u) ? r->attrs.sampleRate : 48000u;
    unsigned sb = format_sample_bytes(r->attrs.format);
    if (sb == 0) sb = 2u;
    uint32_t ch = (r->attrs.channelCount >= 1u && r->attrs.channelCount <= DIJUN_VDI_MAX_CHANNELS)
                      ? r->attrs.channelCount
                      : 2u;
    uint32_t bpf = ch * sb;
    uint8_t *base = r->mmap_addr;
    pthread_mutex_unlock(&r->lock);

    if (!base || total_f == 0u || xfer_f == 0u || bpf == 0u) return NULL;
    uint64_t sleep_ns = ((uint64_t)xfer_f * 1000000000ull) / (uint64_t)sr;
    if (sleep_ns < 1000000ull) sleep_ns = 5000000ull;

    while (__atomic_load_n(&r->mmap_stop_atomic, __ATOMIC_ACQUIRE) == 0u) {
        uint64_t cur = __atomic_load_n(&r->mmap_frames_atomic, __ATOMIC_ACQUIRE);
        uint32_t idx = (uint32_t)(cur % (uint64_t)total_f);
        uint32_t first = total_f - idx;
        if (first > xfer_f) first = xfer_f;
        uint64_t rep = 0;
        if (render_frame(&r->api, (const int8_t *)(base + (size_t)idx * bpf), first * bpf, &rep) == 0 &&
            first < xfer_f) {
            (void)render_frame(&r->api, (const int8_t *)base, (xfer_f - first) * bpf, &rep);
        }
        __atomic_store_n(&r->mmap_frames_atomic, cur + xfer_f, __ATOMIC_RELEASE);
        struct timespec req_ts = {
            .tv_sec = (time_t)(sleep_ns / 1000000000ull),
            .tv_nsec = (long)(sleep_ns % 1000000000ull),
        };
        nanosleep(&req_ts, NULL);
    }
    return NULL;
}

static void render_mmap_maybe_start_locked(struct vdi_render *r) {
    if (!r || !r->mmap_addr) return;
    /* Prev-2 P1-10: forbid concurrent start while previous worker is RUNNING or STOPPING */
    if (r->mmap_state != VDI_MMAP_IDLE || r->mmap_thread_alive) return;
    uint32_t next_gen = r->mmap_gen + 1u;
    if (next_gen == 0u) next_gen = 1u;
    r->mmap_gen = next_gen;
    __atomic_store_n(&r->mmap_stop_atomic, 0u, __ATOMIC_RELEASE);
    if (pthread_create(&r->mmap_tid, NULL, render_mmap_worker, r) == 0) {
        r->mmap_thread_alive = true;
        r->mmap_state = VDI_MMAP_RUNNING;
    }
}

/* P1-10: Keep VDI_MMAP_STOPPING continuously held across mmap thread join,
 * backend close/stop, and state commit so concurrent Start/Resume/RenderFrame
 * cannot interleave into an unlocked IDLE window. Caller holds r->lock on entry
 * and exit; must call render_mmap_stop_end_locked(r) after state commit. */
static void render_mmap_stop_begin_locked(struct vdi_render *r) {
    if (!r) return;
    while (r->mmap_state == VDI_MMAP_STOPPING) {
        pthread_cond_wait(&r->mmap_state_cv, &r->lock);
    }
    bool need_join = (r->mmap_state == VDI_MMAP_RUNNING && r->mmap_thread_alive);
    pthread_t tid = r->mmap_tid;
    r->mmap_state = VDI_MMAP_STOPPING;
    __atomic_store_n(&r->stopping_atomic, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&r->mmap_stop_atomic, 1u, __ATOMIC_RELEASE);
    if (need_join) {
        pthread_mutex_unlock(&r->lock);
        (void)pthread_join(tid, NULL);
        pthread_mutex_lock(&r->lock);
        r->mmap_thread_alive = false;
    }
}

static void render_mmap_stop_end_locked(struct vdi_render *r) {
    if (!r) return;
    r->mmap_state = VDI_MMAP_IDLE;
    __atomic_store_n(&r->stopping_atomic, 0u, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&r->mmap_state_cv);
}

static int32_t render_start_ex_locked(struct vdi_render *r, bool bypass_pnp_usb_promote,
                                      bool arm_pop_guard) {
    if (r->mmap_state == VDI_MMAP_STOPPING ||
        __atomic_load_n(&r->stopping_atomic, __ATOMIC_ACQUIRE) != 0u) {
        return -EBUSY;
    }
    int rc = render_ensure_backend_ex_locked(r, bypass_pnp_usb_promote, arm_pop_guard);
    if (rc != 0) return rc;
    /* Control plane: ensure precompiled MiSound SOS bank matches active sample rate before RT starts */
    if (r->adapter && r->attrs.sampleRate >= 8000u) {
        uint32_t cur_sr = __atomic_load_n(&r->misound.sample_rate, __ATOMIC_RELAXED);
        if (cur_sr != r->attrs.sampleRate) {
            struct dijun_misound_cfg_v1 mcfg;
            pthread_mutex_lock(&r->adapter->b11_mu);
            mcfg = r->adapter->b11_ms_cfg;
            pthread_mutex_unlock(&r->adapter->b11_mu);
            (void)dijun_misound_configure(&r->misound, &mcfg, r->attrs.sampleRate);
        }
    }
    rc = render_ctl(r, DIJUN_AUDIO_OP_START_RENDER, 0);
    if (rc == 0) {
        r->running = true;
        r->paused = false;
        r->standby = false;
        render_mmap_maybe_start_locked(r);
    }
    return rc;
}

static int32_t render_start_locked(struct vdi_render *r) {
    return render_start_ex_locked(r, false, false);
}

static int32_t render_start(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    struct vdi_vol_log_snap vlogs[2];
    size_t nvlogs = 0u;
    pthread_mutex_lock(&r->lock);
    int rc = render_start_locked(r);
    vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
    pthread_mutex_unlock(&r->lock);
    vdi_vol_log_emit_batch(vlogs, nvlogs);
    return rc;
}

static void render_drain_short_tail_locked(struct vdi_render *r, bool in_call) {
    /* Wave A2-FIX (P0-3): Drain bounded <=100ms unread tail (e.g. 20-40ms screenshot shutter
     * sound from SoundPool) before Stop/TurnStandbyMode closes the SHM ring and tinyalsa_pcm.
     * Preserves #10B deep sleep (tinyalsa_pcm is still closed right after) and never blocks
     * on stalled/large media buffers or DSD/in-call streams. */
    if (!r || in_call || r->stream_id == 0 || !r->ring || !r->running || r->paused || r->muted) {
        return;
    }
    if (r->attrs.type == AUDIO_VDI_IN_CALL || r->attrs.type == AUDIO_VDI_IN_COMMUNICATION ||
        r->attrs.type == AUDIO_VDI_MMAP_VOIP) {
        return;
    }
    uint32_t ring_flags = __atomic_load_n(&r->ring->stream_flags, __ATOMIC_ACQUIRE);
    if (((r->open_req.stream_flags | ring_flags) &
         (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD)) != 0u) {
        return;
    }
    uint32_t sr = (r->attrs.sampleRate >= 8000u && r->attrs.sampleRate <= 384000u)
                      ? r->attrs.sampleRate
                      : 48000u;
    uint32_t max_short_frames = sr / 10u; /* <= 100 ms */
    uint64_t wr = __atomic_load_n(&r->ring->write_frames, __ATOMIC_RELAXED);
    uint64_t rd = __atomic_load_n(&r->ring->read_frames, __ATOMIC_ACQUIRE);
    if (wr <= rd) return;
    uint64_t pending = wr - rd;
    if (pending > (uint64_t)max_short_frames) return;
    struct dijun_audio_stream_cmd ccmd = {
        .stream_id = r->stream_id,
        .arg_u32 = (uint32_t)pending,
    };
    struct dijun_audio_xfer_resp xresp = {0};
    (void)sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_COMMIT_RENDER,
                 &ccmd, sizeof(ccmd), &xresp, sizeof(xresp), NULL, NULL, 0, NULL);
}

static int32_t render_stop(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    bool in_call = false;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        in_call = (r->adapter->explicit_in_call ||
                   r->adapter->explicit_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                   r->adapter->explicit_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        pthread_mutex_unlock(&r->adapter->lock);
    }
    pthread_mutex_lock(&r->lock);
    render_mmap_stop_begin_locked(r);
    render_drain_short_tail_locked(r, in_call);
    uint32_t old_sid = r->stream_id;
    int rc = render_close_backend_locked(r);
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
    r->running = false;
    r->paused = false;
    r->standby = false;
    render_mmap_stop_end_locked(r);
    pthread_mutex_unlock(&r->lock);
    if (old_sid != 0) {
        vdi_diag_logf("Stop sid=%u closed_backend=1 rc=%d", old_sid, rc);
    }
    return rc;
}

static int32_t render_standby(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    bool keep_warm_call = false;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        keep_warm_call = (r->adapter->explicit_in_call ||
                          r->adapter->explicit_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                          r->adapter->explicit_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        pthread_mutex_unlock(&r->adapter->lock);
    }
    pthread_mutex_lock(&r->lock);
    render_mmap_stop_begin_locked(r);
    bool was_running = r->running;
    bool was_paused = r->paused;
    uint32_t sid = r->stream_id;
    int rc = 0;
    bool closed_backend = false;
    if (r->stream_id != 0) {
        if (keep_warm_call &&
            (r->attrs.type == AUDIO_VDI_IN_CALL ||
             r->attrs.type == AUDIO_VDI_IN_COMMUNICATION ||
             r->attrs.type == AUDIO_VDI_MMAP_VOIP)) {
            /* Keep voice ring open across brief call-route switch standby to avoid
             * cold OPEN_RENDER + mmap latency spikes on next voice frame. */
            rc = render_ctl(r, DIJUN_AUDIO_OP_STOP_RENDER, 0);
        } else {
            /* Drain <=100ms unread tail (e.g. screenshot shutter) then close tinyalsa_pcm
             * to preserve #10B deep sleep. */
            render_drain_short_tail_locked(r, keep_warm_call);
            rc = render_close_backend_locked(r);
            closed_backend = true;
        }
    }
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
    if (rc == 0) {
        r->running = false;
        r->paused = false;
        r->standby = true;
    }
    render_mmap_stop_end_locked(r);
    pthread_mutex_unlock(&r->lock);
    vdi_diag_logf("TurnStandbyMode sid=%u was_running=%d was_paused=%d closed_backend=%d rc=%d",
                  sid, (int)was_running, (int)was_paused, closed_backend ? 1 : 0, rc);
    return rc;
}

static int32_t render_pause(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    render_mmap_stop_begin_locked(r);
    if (r->stream_id == 0) {
        render_mmap_stop_end_locked(r);
        pthread_mutex_unlock(&r->lock);
        return -EINVAL;
    }
    int rc = render_ctl(r, DIJUN_AUDIO_OP_PAUSE_RENDER, 0);
    if (rc == 0) r->paused = true;
    render_mmap_stop_end_locked(r);
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_resume(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    struct vdi_vol_log_snap vlogs[2];
    size_t nvlogs = 0u;
    pthread_mutex_lock(&r->lock);
    if (r->mmap_state == VDI_MMAP_STOPPING ||
        __atomic_load_n(&r->stopping_atomic, __ATOMIC_ACQUIRE) != 0u) {
        pthread_mutex_unlock(&r->lock);
        return -EBUSY;
    }
    int rc = (r->stream_id == 0)
                 ? render_start_locked(r)
                 : render_ctl(r, DIJUN_AUDIO_OP_RESUME_RENDER, 0);
    if (rc == 0) {
        r->paused = false;
        r->running = true;
        r->standby = false;
        render_mmap_maybe_start_locked(r);
    }
    vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
    pthread_mutex_unlock(&r->lock);
    vdi_vol_log_emit_batch(vlogs, nvlogs);
    return rc;
}

static int32_t render_flush(struct IAudioRenderVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
    if (r->stream_id == 0) {
        pthread_mutex_unlock(&r->lock);
        return 0;
    }
    int rc = render_ctl(r, DIJUN_AUDIO_OP_FLUSH_RENDER, 0);
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_set_volume(struct IAudioRenderVdi *self, float volume) {
    if (!self || !(volume >= 0.0f && volume <= 1.0f)) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    struct vdi_vol_log_snap vol_sn;
    memset(&vol_sn, 0, sizeof(vol_sn));
    pthread_mutex_lock(&r->lock);
    uint32_t raw_q20 = (uint32_t)(volume * 1000000.0f + 0.5f);
    if (raw_q20 > 1000000u) raw_q20 = 1000000u;
    /* b000029 Track-3: Single-layer volume control (system XML owns dB curve; identity pass-through). */
    uint32_t cal_q20 = dijun_spk_calibrate_volume_q20(raw_q20);
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_ctl(r, DIJUN_AUDIO_OP_SET_VOLUME, cal_q20);
    }
    if (rc == 0) r->volume = volume;
    uint64_t now_ms = vdi_mono_ms();
    uint32_t diff = (raw_q20 >= r->last_vol_log_raw_q20)
                        ? (raw_q20 - r->last_vol_log_raw_q20)
                        : (r->last_vol_log_raw_q20 - raw_q20);
    bool edge_changed = ((raw_q20 == 0u || raw_q20 == 1000000u) &&
                         (r->last_vol_log_raw_q20 != raw_q20));
    bool should_log = (!r->vol_log_emitted) || (rc != 0) ||
                      (r->last_vol_log_route != r->last_route_id) ||
                      edge_changed ||
                      (diff >= 10000u) ||
                      (now_ms >= r->last_vol_log_ms && (now_ms - r->last_vol_log_ms) >= 500ull);
    if (should_log) {
        r->vol_log_emitted = true;
        r->last_vol_log_raw_q20 = raw_q20;
        r->last_vol_log_route = r->last_route_id;
        r->last_vol_log_ms = now_ms;
        vol_sn.emit = true;
        vol_sn.is_open = false;
        vol_sn.sid = r->stream_id;
        vol_sn.usage = (uint32_t)r->attrs.type;
        vol_sn.raw_q20 = raw_q20;
        vol_sn.cal_q20 = cal_q20;
        vol_sn.route = r->last_route_id;
        vol_sn.rc = rc;
    }
    pthread_mutex_unlock(&r->lock);
    vdi_vol_log_emit(&vol_sn);
    return rc;
}

static int32_t render_set_volume_ramp(struct IAudioRenderVdi *self, float volume, uint32_t duration) {
    (void)duration;
    return render_set_volume(self, volume);
}

static int32_t render_get_volume(struct IAudioRenderVdi *self, float *volume) {
    if (!self || !volume) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *volume = r->volume;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_set_mute(struct IAudioRenderVdi *self, bool mute) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    int rc = 0;
    if (r->stream_id != 0) {
        rc = render_ctl(r, DIJUN_AUDIO_OP_SET_MUTE, mute ? 1u : 0u);
    }
    if (rc == 0) {
        if (r->muted != mute) {
            dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
        }
        r->muted = mute;
    }
    pthread_mutex_unlock(&r->lock);
    return rc;
}

static int32_t render_get_mute(struct IAudioRenderVdi *self, bool *mute) {
    if (!self || !mute) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *mute = r->muted;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static inline bool vdi_is_recoverable_commit_err(int rc) {
    return (rc == -EIO || rc == -EPIPE ||
            rc == -ENODEV || rc == -EBADFD ||
            rc == -EINVAL || rc == -ENXIO ||
            rc == -ESHUTDOWN);
}

static int render_commit_with_recover_locked(struct vdi_render *r, uint32_t frames,
                                             bool *did_recover, uint32_t *out_old_sid,
                                             int *out_orig_rc, int *out_reopen_rc) {
    struct dijun_audio_stream_cmd ccmd = { .stream_id = r->stream_id, .arg_u32 = frames };
    struct dijun_audio_xfer_resp xresp = {0};
    int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_COMMIT_RENDER,
                    &ccmd, sizeof(ccmd), &xresp, sizeof(xresp), NULL, NULL, 0, NULL);
    if (vdi_is_recoverable_commit_err(rc) && did_recover && !*did_recover &&
        r->consecutive_recover_fails < 1u) {
        uint32_t ring_flags = r->ring
                                  ? __atomic_load_n(&r->ring->stream_flags, __ATOMIC_ACQUIRE)
                                  : 0u;
        uint32_t ring_route = r->ring
                                  ? __atomic_load_n(&r->ring->route_id, __ATOMIC_ACQUIRE)
                                  : 0u;
        bool is_dsd = (((r->open_req.stream_flags | ring_flags) &
                        (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD)) != 0u);
        uint32_t prev_route = (r->last_route_id != 0u) ? r->last_route_id : r->open_req.initial_route;
        bool was_on_usb = (prev_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                           ring_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                           (ring_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u);
        bool adp_in_call = false;
        uint32_t adp_cmode = DIJUN_AUDIO_MODE_NORMAL;
        if (r->adapter) {
            adp_in_call = (__atomic_load_n(&r->adapter->explicit_in_call_atomic, __ATOMIC_ACQUIRE) != 0u);
            adp_cmode = __atomic_load_n(&r->adapter->explicit_call_mode_atomic, __ATOMIC_ACQUIRE);
        }
        bool in_call = adp_in_call ||
                       (adp_cmode == DIJUN_AUDIO_MODE_IN_CALL || adp_cmode == DIJUN_AUDIO_MODE_IN_COMMUNICATION) ||
                       (r->call_mode_known &&
                        (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                         r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION)) ||
                       (r->attrs.type == AUDIO_VDI_IN_CALL ||
                        r->attrs.type == AUDIO_VDI_IN_COMMUNICATION ||
                        r->attrs.type == AUDIO_VDI_MMAP_VOIP);
        uint32_t eff_cmode = DIJUN_AUDIO_MODE_NORMAL;
        if (adp_cmode == DIJUN_AUDIO_MODE_IN_CALL || adp_cmode == DIJUN_AUDIO_MODE_IN_COMMUNICATION) {
            eff_cmode = adp_cmode;
        } else if (r->call_mode_known &&
                   (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                    r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION)) {
            eff_cmode = r->last_call_mode;
        } else if (in_call) {
            eff_cmode = DIJUN_AUDIO_MODE_IN_CALL;
        }

        /* Ring 3 (R3.5.6-C + R2 P1-2): Always re-read live audio_pnp.state via
         * vdi_resolve_pnp_out_route() before reopening backend; also inspect live ring->route_id
         * (catching mid-playback hot-migrated streams where r->last_route_id was still SPEAKER)
         * and demote on all USB unplug error codes including -EIO/-EPIPE during the 50-90ms
         * audio_pnp.state lag window! */
        struct vdi_pnp_state_info pnp_now;
        read_pnp_state_ex(&pnp_now);

        uint32_t req_base = (was_on_usb || vdi_is_pnp_headset_route(prev_route))
                                ? DIJUN_AUDIO_ROUTE_SPEAKER
                                : prev_route;
        bool is_explicit_spk = (in_call && !was_on_usb && prev_route == DIJUN_AUDIO_ROUTE_SPEAKER);
        uint32_t fresh_route = vdi_resolve_pnp_out_route(req_base, in_call, in_call, is_explicit_spk, &pnp_now);
        bool usb_unplug_demote = was_on_usb &&
                                 (rc == -ENODEV || rc == -EBADFD || rc == -ENXIO ||
                                  rc == -ESHUTDOWN || rc == -EINVAL ||
                                  rc == -EIO || rc == -EPIPE);
        if (usb_unplug_demote && fresh_route == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
            fresh_route = in_call ? DIJUN_AUDIO_ROUTE_EARPIECE : DIJUN_AUDIO_ROUTE_SPEAKER;
        }

        /* Fail-closed: never reopen raw Native DSD or DoP DSD onto speaker/earpiece PCM.
         * Latch detected ring DSD flags into open_req.stream_flags so later calls stay fail-closed. */
        if (is_dsd && fresh_route != DIJUN_AUDIO_ROUTE_USB_HEADSET) {
            r->open_req.stream_flags |= (ring_flags &
                                         (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD));
            r->last_recover_rc = rc;
            return rc;
        }

        *did_recover = true;
        if (out_old_sid) *out_old_sid = r->stream_id;
        if (out_orig_rc) *out_orig_rc = rc;
        (void)render_close_backend_locked(r);

        bool bypass_usb_promote = (was_on_usb && fresh_route != DIJUN_AUDIO_ROUTE_USB_HEADSET);
        r->last_route_id = fresh_route;
        vdi_sync_render_usb_open_flags_locked(r, fresh_route);
        if (fresh_route != 0u && (fresh_route != prev_route || fresh_route != ring_route)) {
            struct dijun_audio_route_req rreq = {
                .route_id = fresh_route,
                .call_mode = eff_cmode,
            };
            (void)sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                         &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        }
        int rrc = render_start_ex_locked(r, bypass_usb_promote, !is_dsd);
        if (rrc != 0 && fresh_route == DIJUN_AUDIO_ROUTE_USB_HEADSET && !is_dsd) {
            uint32_t fb_route = in_call ? DIJUN_AUDIO_ROUTE_EARPIECE : DIJUN_AUDIO_ROUTE_SPEAKER;
            r->last_route_id = fb_route;
            vdi_sync_render_usb_open_flags_locked(r, fb_route);
            struct dijun_audio_route_req rreq = {
                .route_id = fb_route,
                .call_mode = eff_cmode,
            };
            (void)sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                         &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
            rrc = render_start_ex_locked(r, true, true);
        } else if (rrc == 0 && r->ring) {
            /* Keep r->last_route_id aligned with actual opened backend ring route */
            uint32_t actual_rt = __atomic_load_n(&r->ring->route_id, __ATOMIC_ACQUIRE);
            if (actual_rt >= DIJUN_AUDIO_ROUTE_SPEAKER && actual_rt <= DIJUN_AUDIO_ROUTE_DP_AUX) {
                r->last_route_id = actual_rt;
            }
        }
        if (out_reopen_rc) *out_reopen_rc = rrc;
        r->last_recover_rc = rrc;
        if (rrc == 0) {
            r->consecutive_recover_fails = 0u;
        } else {
            r->consecutive_recover_fails++;
        }
        /* Return 2 on USB unplug reopen so render_frame() drops the interrupted USB chunk
         * instead of replaying it full-scale onto the newly opened speaker handle. */
        if (rrc == 0) {
            return was_on_usb ? 2 : 1;
        }
        return rrc;
    }
    return rc;
}

static inline int16_t vdi_s24_3le_to_s16_rounded(const uint8_t *p) {
    uint32_t u24 = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
    if ((u24 & 0x00800000u) != 0u) u24 |= 0xFF000000u;
    int32_t s24 = 0;
    memcpy(&s24, &u24, 4u);
    int32_t rounded = (s24 >= 0) ? ((s24 + 128) >> 8) : ((s24 - 128) >> 8);
    if (rounded > 32767) rounded = 32767;
    if (rounded < -32768) rounded = -32768;
    return (int16_t)rounded;
}

static inline int16_t vdi_s32_to_s16_rounded(const uint8_t *p) {
    int32_t s32 = 0;
    memcpy(&s32, p, 4u);
    int64_t rounded = ((int64_t)s32 + ((s32 >= 0) ? 32768ll : -32768ll)) >> 16;
    if (rounded > 32767ll) rounded = 32767ll;
    if (rounded < -32768ll) rounded = -32768ll;
    return (int16_t)rounded;
}

/* W6 P1-01: Production BT PCM submission path to isolated spatializer.v1 worker.
 * Preserves full 2ch/5.1ch S16/S24/S32/F32 fidelity with rounded conversion and
 * zero-pop transparent pass-through fallback on timeout, IPC fault, or engine fallback. */
static bool vdi_render_try_bt_spatialize_s16_locked(struct vdi_render *r,
                                                    const int8_t *frame,
                                                    uint32_t pushed,
                                                    uint32_t chunk,
                                                    unsigned sb,
                                                    unsigned ch,
                                                    unsigned bch,
                                                    uint32_t cur_route,
                                                    int16_t *stage_s16_out) {
    if (!r || !r->adapter || !frame || !stage_s16_out || chunk == 0u || chunk > 1024u) {
        return false;
    }
    if (cur_route != DIJUN_AUDIO_ROUTE_BT_A2DP || bch != 2u || (ch != 2u && ch != 6u)) {
        return false;
    }
    if (__atomic_load_n(&r->adapter->bt_spatial_active_atomic, __ATOMIC_ACQUIRE) == 0u) {
        return false;
    }
    uint32_t sr = r->attrs.sampleRate;
    if (sr != 44100u && sr != 48000u && sr != 96000u) {
        return false;
    }
    uint64_t now_ms = vdi_mono_ms();
    if (r->spat_pcm_fail_until_ms != 0ull && now_ms < r->spat_pcm_fail_until_ms) {
        r->spat_frames_fallback += chunk;
        return false;
    }

    struct {
        struct dijun_spat_pcm_req_hdr h;
        int16_t pcm[1024u * XR_SPAT_MAX_CHANNELS];
    } sreq;
    sreq.h.frames = chunk;
    sreq.h.input_channels = ch;
    sreq.h.sample_rate_hz = sr;
    sreq.h.flags = 0u;

    uint32_t in_bpf = sb * ch;
    for (uint32_t f = 0u; f < chunk; f++) {
        const uint8_t *src = (const uint8_t *)frame + (size_t)(pushed + f) * in_bpf;
        int16_t *dst = &sreq.pcm[(size_t)f * ch];
        for (unsigned c = 0u; c < ch; c++) {
            if (r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
                dst[c] = vdi_float32_to_s16(src + (size_t)c * 4u);
            } else if (sb == 2u) {
                memcpy(&dst[c], src + (size_t)c * 2u, 2u);
            } else if (sb == 3u) {
                dst[c] = vdi_s24_3le_to_s16_rounded(src + (size_t)c * 3u);
            } else {
                dst[c] = vdi_s32_to_s16_rounded(src + (size_t)c * 4u);
            }
        }
    }

    struct {
        struct dijun_spat_pcm_resp_hdr h;
        int16_t pcm[1024u * 2u];
    } sresp;
    uint32_t req_bytes = (uint32_t)(sizeof(sreq.h) + (size_t)chunk * ch * sizeof(int16_t));
    uint32_t expect_resp_bytes = (uint32_t)(sizeof(sresp.h) + (size_t)chunk * 2u * sizeof(int16_t));
    uint32_t got_rlen = 0u;
    int rc = vdi_spat_rpc_fd(&r->spat_pcm_fd, &r->spat_pcm_seq, DIJUN_SPAT_OP_PROCESS_PCM,
                             &sreq, req_bytes, &sresp, sizeof(sresp), &got_rlen, 15);
    if (rc == 0 &&
        got_rlen == expect_resp_bytes &&
        sresp.h.frames == chunk &&
        sresp.h.output_channels == 2u &&
        sresp.h.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL) {
        memcpy(stage_s16_out, sresp.pcm, (size_t)chunk * 2u * sizeof(int16_t));
        r->spat_frames_submitted += chunk;
        r->spat_pcm_fail_until_ms = 0ull;
        return true;
    }

    /* Fail-Closed zero-pop fallback: bypass spatializer for 200ms backoff window */
    if (r->spat_pcm_fd >= 0) {
        close(r->spat_pcm_fd);
        r->spat_pcm_fd = -1;
    }
    r->spat_pcm_fail_until_ms = now_ms + 200ull;
    r->spat_frames_fallback += chunk;
    return false;
}

static int32_t render_frame(struct IAudioRenderVdi *self, const int8_t *frame,
                            uint32_t frameLen, uint64_t *replyBytes) {
    if (!self || !frame || !replyBytes) return -EINVAL;
    *replyBytes = 0;
    struct vdi_render *r = (struct vdi_render *)self;
    bool did_auto_resume = false;
    bool was_standby = false;
    int  auto_resume_rc = 0;
    bool did_io_recover = false;
    uint32_t recover_old_sid = 0;
    int recover_orig_rc = 0;
    int recover_reopen_rc = 0;
    bool log_first_ok = false;
    bool log_err = false;
    uint32_t sid = 0;
    struct vdi_vol_log_snap vlogs[2];
    size_t nvlogs = 0u;

    pthread_mutex_lock(&r->lock);
    unsigned sb = format_sample_bytes(r->attrs.format);
    unsigned ch = r->attrs.channelCount;
    unsigned bch = r->backend_channels;
    if (sb == 0 || ch < 1u || ch > DIJUN_VDI_MAX_CHANNELS ||
        bch < 1u || bch > 8u || (frameLen % (sb * ch)) != 0) {
        pthread_mutex_unlock(&r->lock);
        return -EINVAL;
    }
    uint32_t total_in_frames = frameLen / (sb * ch);
    sid = r->stream_id;
    /* P1-10: Never revive or write to backend while render is in STOPPING transition */
    if (r->mmap_state == VDI_MMAP_STOPPING ||
        __atomic_load_n(&r->stopping_atomic, __ATOMIC_ACQUIRE) != 0u) {
        pthread_mutex_unlock(&r->lock);
        return -EPIPE;
    }
    if (r->paused) {
        if (r->err_log_count < 16u || r->last_err_logged != -EPIPE) {
            r->err_log_count++;
            r->last_err_logged = -EPIPE;
            log_err = true;
        }
        pthread_mutex_unlock(&r->lock);
        if (log_err) {
            vdi_diag_logf("RenderFrame reject sid=%u paused=1 has_ring=%d rc=-EPIPE",
                          sid, (int)(r->ring != NULL));
        }
        return -EPIPE;
    }

    if (!r->running || !r->ring) {
        did_auto_resume = true;
        was_standby = r->standby;
        auto_resume_rc = render_start_locked(r);
        sid = r->stream_id;
        if (auto_resume_rc != 0) {
            vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
            pthread_mutex_unlock(&r->lock);
            vdi_vol_log_emit_batch(vlogs, nvlogs);
            vdi_diag_logf("RenderFrame auto-resume sid=%u was_standby=%d rc=%d",
                          sid, (int)was_standby, auto_resume_rc);
            return auto_resume_rc;
        }
    }

    struct dijun_audio_shm_ring *ring = r->ring;
    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t cap = ring->capacity_frames;
    uint32_t ring_bpf = ring->bytes_per_frame;
    uint32_t in_bpf = sb * ch;

    uint32_t pushed = 0;
    int rc = 0;
    while (pushed < total_in_frames) {
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
        uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
        uint32_t used = (wr >= rd) ? (uint32_t)(wr - rd) : 0u;
        uint32_t free_f = (used < cap) ? (cap - used) : 0u;
        if (free_f == 0) {
            rc = render_commit_with_recover_locked(r, cap, &did_io_recover,
                                                   &recover_old_sid, &recover_orig_rc,
                                                   &recover_reopen_rc);
            if (rc == 1 || rc == 2) {
                ring = r->ring;
                ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
                cap = ring->capacity_frames;
                ring_bpf = ring->bytes_per_frame;
                sid = r->stream_id;
                rc = 0;
                continue;
            }
            if (rc != 0) break;
            rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
            free_f = (wr - rd < cap) ? (uint32_t)(cap - (wr - rd)) : 0u;
            if (free_f == 0) { rc = -ENOSPC; break; }
        }

        uint32_t chunk = total_in_frames - pushed;
        if (chunk > free_f) chunk = free_f;
        /* (DEF-16): Raise per-RPC chunk from 512 to 1024 frames (matching xr_audio_backend
         * raw_stage[1024*2]) so standard 20ms OHOS 960-frame writes complete in 1 RPC instead of 2. */
        if (chunk > 1024u) chunk = 1024u;

        uint32_t cur_flags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
        uint32_t ring_ch = __atomic_load_n(&ring->channels, __ATOMIC_ACQUIRE);
        uint32_t ring_sr = __atomic_load_n(&ring->sample_rate, __ATOMIC_ACQUIRE);
        /* R3.5.6-C: Keep 24/32-bit SHM ring writes compatible when sidecar hot-migrates
         * an active USB Bit-Perfect stream in-place to card0 (clearing USB_BIT_PERFECT
         * while preserving ring_bpf=6/8 for backend unpack->S16). */
        bool ring_wide_pcm = (!r->downmix_active) && (ch == bch) && (ring_ch == ch) &&
                             (ring_bpf > bch * 2u) && ((ring_bpf % ring_ch) == 0u);
        bool bit_exact_mode = (!r->downmix_active) && (ch == bch) &&
                              (ring_sr == 0u || ring_sr == r->attrs.sampleRate) &&
                              (((cur_flags & DIJUN_AUDIO_BIT_EXACT_BYPASS_MASK) != 0u) ||
                               ring_wide_pcm);
        bool bit_exact_raw_copy = bit_exact_mode && (ring_ch == ch) && (ring_bpf == in_bpf) &&
                                  (r->attrs.format != AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT);

        if (bit_exact_mode && !bit_exact_raw_copy) {
            /* Clamp chunk strictly to 8192B staging buffer (e.g. 8ch 32-bit -> <= 256 frames/iter) */
            uint32_t max_conv = (ring_bpf > 0u) ? (uint32_t)(8192u / ring_bpf) : 0u;
            if (max_conv == 0u) {
                rc = -EPROTO;
                break;
            }
            if (chunk > max_conv) chunk = max_conv;
        }

        uint32_t dst_idx = (uint32_t)(wr & (cap - 1u));
        uint32_t first = cap - dst_idx;
        if (first > chunk) first = chunk;

        if (bit_exact_raw_copy) {
            /* Bit-Perfect USB DAC or DP-1 MI2S0 integer PCM (s16/s24/s32, up to 8ch): zero-conversion copy */
            const uint8_t *src_raw = (const uint8_t *)frame + (size_t)pushed * in_bpf;
            memcpy(ring_base + (size_t)dst_idx * ring_bpf, src_raw, (size_t)first * ring_bpf);
            if (first < chunk) {
                memcpy(ring_base, src_raw + (size_t)first * ring_bpf, (size_t)(chunk - first) * ring_bpf);
            }
        } else if (bit_exact_mode) {
            /* Bit-Perfect USB DAC / DP-1 MI2S0 format-bridged & EDID-clamped copy
             * (e.g. float->s32/s24/s16, s32->s24/s16, or 8ch->6ch/2ch EDID sink clamp). */
            if (ring_ch < 1u || ring_ch > 8u || (ring_bpf % ring_ch) != 0u) {
                rc = -EPROTO;
                break;
            }
            uint32_t ring_sb = ring_bpf / ring_ch;
            if (ring_sb != 2u && ring_sb != 3u && ring_sb != 4u) {
                rc = -EPROTO;
                break;
            }
            uint8_t conv_raw[8192];
            for (uint32_t f = 0; f < chunk; f++) {
                const uint8_t *src = (const uint8_t *)frame + (size_t)(pushed + f) * in_bpf;
                uint8_t *dst_u = conv_raw + (size_t)f * ring_bpf;
                for (unsigned c = 0; c < ring_ch; c++) {
                    int32_t s32 = (c < ch) ? vdi_sample_to_s32(src + (size_t)c * sb, r->attrs.format, sb) : 0;
                    if (ring_sb == 4u) {
                        memcpy(dst_u + (size_t)c * 4u, &s32, 4u);
                    } else if (ring_sb == 3u) {
                        uint32_t u24 = (uint32_t)(s32 >> 8);
                        dst_u[(size_t)c * 3u + 0u] = (uint8_t)(u24 & 0xFFu);
                        dst_u[(size_t)c * 3u + 1u] = (uint8_t)((u24 >> 8) & 0xFFu);
                        dst_u[(size_t)c * 3u + 2u] = (uint8_t)((u24 >> 16) & 0xFFu);
                    } else {
                        int16_t s16 = (int16_t)(s32 >> 16);
                        memcpy(dst_u + (size_t)c * 2u, &s16, 2u);
                    }
                }
            }
            memcpy(ring_base + (size_t)dst_idx * ring_bpf, conv_raw, (size_t)first * ring_bpf);
            if (first < chunk) {
                memcpy(ring_base, conv_raw + (size_t)first * ring_bpf, (size_t)(chunk - first) * ring_bpf);
            }
        } else {
            uint32_t bpf_s16 = bch * 2u;
            if (bch > 2u || ring_bpf != bpf_s16) {
                rc = -EPROTO;
                break;
            }
            int16_t stage_s16[1024 * 2];
            uint32_t cur_route_for_spat = __atomic_load_n(&ring->route_id, __ATOMIC_RELAXED);
            if (cur_route_for_spat == 0u) cur_route_for_spat = r->last_route_id;
            bool bt_spat_rendered = vdi_render_try_bt_spatialize_s16_locked(
                r, frame, pushed, chunk, sb, ch, bch, cur_route_for_spat, stage_s16);
            if (bt_spat_rendered) {
                /* Already binaurally rendered to stereo S16 by isolated spatializer.v1 */
            } else if (r->downmix_active) {
                for (uint32_t f = 0; f < chunk; f++) {
                    const uint8_t *src = (const uint8_t *)frame + (size_t)(pushed + f) * in_bpf;
                    double acc_l = 0.0;
                    double acc_r = 0.0;
                    for (unsigned c = 0; c < ch; c++) {
                        double norm_s = 0.0;
                        if (r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
                            norm_s = vdi_float32_to_unit_double(src + c * 4u);
                        } else if (sb == 2u) {
                            int16_t s16 = 0;
                            memcpy(&s16, src + c * 2u, 2u);
                            norm_s = (double)s16 / 32768.0;
                        } else if (sb == 3u) {
                            uint32_t u24 = (uint32_t)src[c * 3u + 0u] |
                                           ((uint32_t)src[c * 3u + 1u] << 8) |
                                           ((uint32_t)src[c * 3u + 2u] << 16);
                            if ((u24 & 0x00800000u) != 0u) u24 |= 0xFF000000u;
                            int32_t s24 = 0;
                            memcpy(&s24, &u24, 4u);
                            norm_s = (double)s24 / 8388608.0;
                        } else {
                            int32_t s32 = 0;
                            memcpy(&s32, src + c * 4u, 4u);
                            norm_s = (double)s32 / 2147483648.0;
                        }
                        acc_l += norm_s * (double)r->downmix_l[c];
                        acc_r += norm_s * (double)r->downmix_r[c];
                    }
                    stage_s16[f * 2u + 0u] = vdi_unit_double_to_s16(acc_l);
                    stage_s16[f * 2u + 1u] = vdi_unit_double_to_s16(acc_r);
                }
            } else {
                for (uint32_t f = 0; f < chunk; f++) {
                    int16_t *dst_s16 = &stage_s16[f * bch];
                    const uint8_t *src = (const uint8_t *)frame + (size_t)(pushed + f) * in_bpf;
                    for (unsigned c = 0; c < bch; c++) {
                        if (r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {
                            dst_s16[c] = vdi_float32_to_s16(src + c * 4u);
                        } else if (sb == 2) {
                            memcpy(&dst_s16[c], src + c * 2u, 2u);
                        } else if (sb == 3) {
                            dst_s16[c] = (int16_t)((uint16_t)src[c * 3u + 1u] |
                                                   ((uint16_t)src[c * 3u + 2u] << 8));
                        } else {
                            dst_s16[c] = (int16_t)((uint16_t)src[c * 4u + 2u] |
                                                   ((uint16_t)src[c * 4u + 3u] << 8));
                        }
                    }
                }
            }

            /* Wave H4 B-11 Track A: zero-alloc, zero-lock, zero-SOS-compile MiSound DSP
             * (hard-bypassed on Bit-Perfect/DoP/Native DSD/DP Bit-Exact). Control plane
             * precompiles SOS coefficients and publishes them via wait-free seqlock. */
            if (!bt_spat_rendered && !r->muted && !dijun_misound_should_bypass(cur_flags)) {
                dijun_misound_process_s16(&r->misound, stage_s16, chunk, bch, cur_flags);
            }

            /* Post-W48: When BRIDGE_SINGLE_DSP is set, Sidecar Bridge owns the unified
             * single-stage speaker chain (rotation swap -> SpatialDap -> outdoor -> HPF -> limiter -> ramp)
             * with zero double attenuation. Fall back to local VDI DSP only on legacy bridges. */
            if ((cur_flags & DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP) == 0u) {
                uint32_t cur_route = __atomic_load_n(&ring->route_id, __ATOMIC_RELAXED);
                if (cur_route == 0u) cur_route = r->last_route_id;
                bool spk_hpf_en = (cur_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                                  ((cur_flags & DIJUN_AUDIO_FLAG_LIMITER_12DB) == 0u) &&
                                  (!r->muted);
                if (spk_hpf_en) {
                    dijun_spk_apply_hpf_and_trim_s16(&r->spk_dsp, stage_s16, chunk,
                                                     r->attrs.sampleRate, bch);
                    /* b000029 Track-3: Legacy fallback keeps Pre-DSP1 trim (-4.5/-6.0 dB),
                     * dynamic PEQ (-2/-3 dB), and dual-speaker lookahead soft limiter
                     * (-1.5/-2.5 dB rel => -6.0/-8.5 dBFS abs). */
                    if (r->volume > 0.0f) {
                        dijun_spk_apply_dyn_peq_s16(&r->spk_dsp, stage_s16, chunk,
                                                    r->attrs.sampleRate, bch);
                        (void)dijun_spk_apply_lookahead_limiter_s16(&r->spk_dsp, stage_s16, chunk,
                                                                    r->attrs.sampleRate, bch, true, NULL);
                        __atomic_fetch_or(&ring->stream_flags,
                                          DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF | DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND,
                                          __ATOMIC_RELEASE);
                    } else {
                        __atomic_fetch_and(&ring->stream_flags, ~DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND,
                                           __ATOMIC_RELEASE);
                        __atomic_fetch_or(&ring->stream_flags, DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF,
                                          __ATOMIC_RELEASE);
                    }
                }
            }

            memcpy(ring_base + (size_t)dst_idx * bpf_s16, stage_s16, (size_t)first * bpf_s16);
            if (first < chunk) {
                memcpy(ring_base, (const uint8_t *)stage_s16 + (size_t)first * bpf_s16,
                       (size_t)(chunk - first) * bpf_s16);
            }
        }

        __atomic_store_n(&ring->write_frames, wr + chunk, __ATOMIC_RELEASE);
        rc = render_commit_with_recover_locked(r, chunk, &did_io_recover,
                                               &recover_old_sid, &recover_orig_rc,
                                               &recover_reopen_rc);
        if (rc == 1 || rc == 2) {
            bool drop_interrupted = (rc == 2);
            ring = r->ring;
            ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
            cap = ring->capacity_frames;
            ring_bpf = ring->bytes_per_frame;
            sid = r->stream_id;
            rc = 0;
            if (drop_interrupted) {
                /* R3.5.7-C (3b Ring 3): Drop the interrupted USB chunk; pre-roll was already
                 * emitted during START_RENDER and the next chunk will fade in smoothly. */
                pushed += chunk;
                __atomic_store_n(&r->frames_written_atomic, r->frames_written + pushed, __ATOMIC_RELEASE);
            }
            continue;
        }
        if (rc != 0) break;
        pushed += chunk;
        __atomic_store_n(&r->frames_written_atomic, r->frames_written + pushed, __ATOMIC_RELEASE);
    }

    r->frames_written += pushed;
    __atomic_store_n(&r->frames_written_atomic, r->frames_written, __ATOMIC_RELEASE);
    *replyBytes = (uint64_t)pushed * in_bpf;
    if (rc == 0 && pushed > 0) {
        r->consecutive_recover_fails = 0u;
    }
    if (rc == 0 && pushed > 0 && !r->first_frame_logged) {
        r->first_frame_logged = true;
        log_first_ok = true;
    } else if (rc != 0 && (r->err_log_count < 16u || r->last_err_logged != rc)) {
        r->err_log_count++;
        r->last_err_logged = rc;
        log_err = true;
    }
    uint32_t rec_new_route = r->last_route_id;
    vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
    pthread_mutex_unlock(&r->lock);
    vdi_vol_log_emit_batch(vlogs, nvlogs);

    if (did_io_recover && recover_reopen_rc == 0 && r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        if (r->adapter->has_explicit_out_route &&
            vdi_is_pnp_headset_route(r->adapter->explicit_out_route) &&
            !vdi_is_pnp_headset_route(rec_new_route)) {
            r->adapter->has_explicit_out_route = false;
            r->adapter->explicit_out_in_call = false;
        }
        r->adapter->rpc_out_route_known = false;
        pthread_mutex_unlock(&r->adapter->lock);
    }

    if (did_io_recover) {
        vdi_diag_logf("RenderFrame recover_reopen old_sid=%u new_sid=%u route=%u err=%d rc=%d",
                      recover_old_sid, sid, rec_new_route, recover_orig_rc, recover_reopen_rc);
    }
    if (did_auto_resume) {
        vdi_diag_logf("RenderFrame auto-resume sid=%u was_standby=%d rc=%d",
                      sid, (int)was_standby, auto_resume_rc);
    }
    if (log_first_ok) {
        vdi_diag_logf("RenderFrame first_ok sid=%u in_bytes=%u frames=%u",
                      sid, frameLen, pushed);
    } else if (log_err) {
        vdi_diag_logf("RenderFrame err sid=%u in_bytes=%u pushed=%u rc=%d",
                      sid, frameLen, pushed, rc);
    }
    return rc;
}

static int32_t render_get_frame_size(struct IAudioRenderVdi *self, uint64_t *size) {
    if (!self || !size) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *size = (uint64_t)format_sample_bytes(r->attrs.format) * r->attrs.channelCount;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_frame_count(struct IAudioRenderVdi *self, uint64_t *count) {
    if (!self || !count) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    bool is_mch = (r->attrs.type == AUDIO_VDI_MULTI_CHANNEL) || (r->attrs.channelCount > 2u);
    pthread_mutex_unlock(&r->lock);
    *count = is_mch ? 960ull : 240ull;
    return 0;
}

static int32_t render_get_buf_size(struct IAudioRenderVdi *self, uint64_t *bufferSize) {
    if (!self || !bufferSize) return -EINVAL;
    uint64_t fs = 0;
    uint64_t fc = 0;
    int rc = render_get_frame_size(self, &fs);
    if (rc == 0) rc = render_get_frame_count(self, &fc);
    if (rc == 0) *bufferSize = fs * fc;
    return rc;
}

static int32_t render_set_sample_attributes(struct IAudioRenderVdi *self,
                                            const struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    unsigned sb = format_sample_bytes(attrs->format);
    if (sb == 0 || attrs->channelCount < 1u || attrs->channelCount > DIJUN_VDI_MAX_CHANNELS ||
        attrs->isBigEndian || !sample_rate_supported(attrs->sampleRate, true)) {
        return -EINVAL;
    }
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    render_mmap_stop_begin_locked(r);
    bool new_dp_native = (r->last_route_id == DIJUN_AUDIO_ROUTE_DP_AUX) &&
                         (attrs->channelCount >= 1u && attrs->channelCount <= 8u);
    uint32_t new_bch = vdi_backend_channels_for_route(attrs->channelCount, r->last_route_id);
    bool new_downmix = (!new_dp_native) && (attrs->channelCount > 2u);
    bool new_mch = (attrs->type == AUDIO_VDI_MULTI_CHANNEL) || (attrs->channelCount > 2u);
    uint32_t new_bw = new_downmix
                          ? 16u
                          : ((attrs->format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT)
                                 ? ((r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET || new_dp_native) ? 32u : 16u)
                                 : (sb * 8u));
    uint32_t new_flags = new_mch
                             ? DIJUN_AUDIO_FLAG_MULTICHANNEL
                             : ((attrs->type == AUDIO_VDI_MMAP_NOIRQ)
                                    ? DIJUN_AUDIO_FLAG_LOW_LATENCY
                                    : DIJUN_AUDIO_FLAG_PRIMARY);
    new_flags |= DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    if (r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET && !new_downmix) {
        new_flags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    } else if (new_dp_native) {
        new_flags |= DIJUN_AUDIO_FLAG_DP_BIT_EXACT;
    }
    bool backend_changed = (r->open_req.sample_rate != attrs->sampleRate) ||
                           (r->open_req.channels != new_bch) ||
                           (r->open_req.bit_width != new_bw) ||
                           (r->open_req.stream_flags != new_flags);

    r->attrs = *attrs;
    r->backend_channels = new_bch;
    r->downmix_active = new_downmix;
    vdi_build_downmix_table(r, attrs->channelCount, attrs->channelLayout);
    __atomic_store_n(&r->sample_rate_atomic,
                     (attrs->sampleRate >= 8000u) ? attrs->sampleRate : 48000u,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&r->latency_ms_atomic,
                     (attrs->type == AUDIO_VDI_MMAP_NOIRQ) ? 5u : 20u,
                     __ATOMIC_RELEASE);
    r->open_req.sample_rate = attrs->sampleRate;
    r->open_req.channels = new_bch;
    r->open_req.bit_width = new_bw;
    r->open_req.stream_flags = new_flags;
    dijun_spk_dsp_reset(&r->spk_dsp, attrs->sampleRate, r->backend_channels);

    int rc = 0;
    struct vdi_vol_log_snap vlogs[2];
    size_t nvlogs = 0u;
    if (backend_changed && r->stream_id != 0) {
        bool was_running = r->running;
        (void)render_close_backend_locked(r);
        r->running = false;
        r->paused = false;
        render_mmap_stop_end_locked(r);
        if (was_running) {
            rc = render_start_locked(r);
        } else {
            rc = render_ensure_backend_locked(r);
        }
    } else {
        render_mmap_stop_end_locked(r);
        if (r->running && !r->paused) {
            render_mmap_maybe_start_locked(r);
        }
    }
    vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
    pthread_mutex_unlock(&r->lock);
    vdi_vol_log_emit_batch(vlogs, nvlogs);
    return rc;
}

static int32_t render_get_attrs(struct IAudioRenderVdi *self, struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    *attrs = r->attrs;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_latency(struct IAudioRenderVdi *self, uint32_t *ms) {
    if (!self || !ms) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    /* (DEF-16): Lock-free atomic read avoids blocking media_service during render_frame */
    uint32_t lat = __atomic_load_n(&r->latency_ms_atomic, __ATOMIC_ACQUIRE);
    *ms = (lat > 0u) ? lat : 20u;
    return 0;
}

static int32_t render_get_pos(struct IAudioRenderVdi *self, uint64_t *frames, struct AudioTimeStampVdi *ts) {
    if (!self || !frames || !ts) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    /* (DEF-16): 100% Lock-free GetRenderPosition eliminates the 20-21 ms mutex stall
     * while render_frame() executes synchronous Sidecar pcm_writei RPC, preventing MediasyncManager
     * 114-176 ms lag and AudioSink buffer queue underrun pops. */
    uint64_t fw = __atomic_load_n(&r->frames_written_atomic, __ATOMIC_ACQUIRE);
    uint32_t sr32 = __atomic_load_n(&r->sample_rate_atomic, __ATOMIC_ACQUIRE);
    uint64_t sr = (sr32 >= 8000u) ? (uint64_t)sr32 : 48000ull;
    *frames = fw;
    ts->tvSec = (int64_t)(fw / sr);
    ts->tvNSec = (int64_t)(((fw % sr) * 1000000000ull) / sr);
    return 0;
}

static int32_t render_drain_buffer(struct IAudioRenderVdi *self, enum AudioDrainNotifyTypeVdi *type) {
    (void)type;
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    struct vdi_vol_log_snap vlogs[2];
    size_t nvlogs = 0u;
    pthread_mutex_lock(&r->lock);
    int rc = 0;
    if (r->stream_id != 0 && r->ring != NULL && r->running && !r->paused) {
        uint64_t wr = __atomic_load_n(&r->ring->write_frames, __ATOMIC_RELAXED);
        uint64_t rd = __atomic_load_n(&r->ring->read_frames, __ATOMIC_ACQUIRE);
        if (wr > rd) {
            bool did_rec = false;
            rc = render_commit_with_recover_locked(r, (uint32_t)(wr - rd), &did_rec, NULL, NULL, NULL);
            if (rc == 1 || rc == 2) rc = 0;
        }
    }
    vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
    pthread_mutex_unlock(&r->lock);
    vdi_vol_log_emit_batch(vlogs, nvlogs);
    return rc;
}

static int32_t render_supports_drain(struct IAudioRenderVdi *self, bool *support) {
    (void)self;
    if (!support) return -EINVAL;
    *support = true;
    return 0;
}

static int32_t render_supports_pause(struct IAudioRenderVdi *self, bool *p, bool *res) {
    (void)self;
    if (!p || !res) return -EINVAL;
    *p = true;
    *res = true;
    return 0;
}

static int32_t render_check_scene(struct IAudioRenderVdi *self,
                                  const struct AudioSceneDescriptorVdi *scene, bool *supported) {
    (void)self;
    if (!scene || !supported) return -EINVAL;
    *supported = true;
    return 0;
}

static bool parse_extra_route_value(const char *kv, uint32_t *out_route) {
    if (!kv || !out_route) return false;
    const char *p = strstr(kv, "attr-route=");
    if (p) p += 11;
    else {
        p = strstr(kv, "route=");
        if (p) p += 6;
        else {
            p = strstr(kv, "ROUTING=");
            if (p) p += 8;
        }
    }
    if (!p) return false;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "earpiece", 8) == 0 || strncmp(p, "EARPIECE", 8) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
        return true;
    }
    if (strncmp(p, "speaker", 7) == 0 || strncmp(p, "SPEAKER", 7) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
        return true;
    }
    if (strncmp(p, "headset", 7) == 0 || strncmp(p, "HEADSET", 7) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
        return true;
    }
    if (strncmp(p, "headphone", 9) == 0 || strncmp(p, "HEADPHONE", 9) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_WIRED_HEADPHN;
        return true;
    }
    if (strncmp(p, "usb", 3) == 0 || strncmp(p, "USB", 3) == 0) {
        *out_route = DIJUN_AUDIO_ROUTE_USB_HEADSET;
        return true;
    }
    char *endp = NULL;
    unsigned long v = strtoul(p, &endp, 0);
    if (endp == p || v == 0u) return false;
    *out_route = out_pin_to_route_id((enum AudioPortPinVdi)v);
    return true;
}

static bool parse_int_after_token(const char *s, const char *tok, int32_t *out_val) {
    if (!s || !tok || !out_val) return false;
    const char *p = strstr(s, tok);
    if (!p) return false;
    p += strlen(tok);
    while (*p == ' ' || *p == '\t') p++;
    char *endp = NULL;
    long v = strtol(p, &endp, 0);
    if (endp == p) return false;
    *out_val = (int32_t)v;
    return true;
}

static inline unsigned char vdi_ascii_tolower(unsigned char c);
static bool vdi_str_icontains(const char *hay, const char *needle);

static bool parse_int_after_token_ci(const char *s, const char *tok, int32_t *out_val) {
    if (!s || !tok || !out_val) return false;
    size_t tlen = strlen(tok);
    if (tlen == 0u) return false;
    for (const char *p = s; *p; p++) {
        if (p > s) {
            unsigned char prev = (unsigned char)p[-1];
            bool prev_alnum = (prev >= '0' && prev <= '9') ||
                              (prev >= 'A' && prev <= 'Z') ||
                              (prev >= 'a' && prev <= 'z') || prev == '_';
            if (prev_alnum) continue;
        }
        size_t i = 0u;
        while (i < tlen && p[i] != '\0' &&
               vdi_ascii_tolower((unsigned char)p[i]) == vdi_ascii_tolower((unsigned char)tok[i])) {
            i++;
        }
        if (i == tlen) {
            const char *q = p + tlen;
            while (*q == ' ' || *q == '\t') q++;
            if (tok[tlen - 1u] != '=' && tok[tlen - 1u] != ':') {
                if (*q != '=' && *q != ':') continue;
                q++;
            }
            while (*q == ' ' || *q == '\t') q++;
            char *endp = NULL;
            long v = strtol(q, &endp, 10);
            if (endp != q) {
                *out_val = (int32_t)v;
                return true;
            }
        }
    }
    return false;
}

static bool handle_hvs_effect_param_locked(struct vdi_adapter *a,
                                           enum AudioExtParamKeyVdi key,
                                           const char *condition,
                                           const char *value,
                                           bool *out_should_log) {
    if (!a || !value) return false;
    bool is_hvs_dsp = (condition && (vdi_str_icontains(condition, "spatialdevicetype") ||
                                     vdi_str_icontains(condition, "spatial_device_type") ||
                                     vdi_str_icontains(condition, "integration_hvs") ||
                                     vdi_str_icontains(condition, "hvs_dsp"))) ||
                      vdi_str_icontains(value, "spatialdevicetype") ||
                      vdi_str_icontains(value, "spatial_device_type") ||
                      vdi_str_icontains(value, "integration_hvs") ||
                      vdi_str_icontains(value, "hvs_dsp");
    bool is_effect = is_hvs_dsp ||
                     (key == AUDIO_VDI_EXT_PARAM_KEY_EFFECT) ||
                     (condition && (vdi_str_icontains(condition, "effect") ||
                                    vdi_str_icontains(condition, "histen") ||
                                    vdi_str_icontains(condition, "hvs") ||
                                    vdi_str_icontains(condition, "spatial") ||
                                    vdi_str_icontains(condition, "roommode") ||
                                    vdi_str_icontains(condition, "room_mode") ||
                                    strstr(condition, "code=19") != NULL ||
                                    strstr(condition, "code:19") != NULL)) ||
                     (strstr(value, "update_audio_effect_type=") != NULL) ||
                     (strstr(value, "update_audio_effect_hvs_type=") != NULL) ||
                     vdi_str_icontains(value, "audio_effect") ||
                     vdi_str_icontains(value, "histen") ||
                     vdi_str_icontains(value, "hvs") ||
                     vdi_str_icontains(value, "spatial") ||
                     vdi_str_icontains(value, "roommode") ||
                     vdi_str_icontains(value, "room_mode") ||
                     vdi_str_icontains(value, "effect_bypass") ||
                     vdi_str_icontains(value, "hvs_bypass") ||
                     (strstr(value, "code=19") != NULL) ||
                     (strstr(value, "code:19") != NULL) ||
                     (strstr(value, "param_code=19") != NULL) ||
                     (strstr(value, "speaker_volume_index=") != NULL) ||
                     (strstr(value, "sws_volume=") != NULL);
    if (!is_effect) return false;

    /* R4P10-W2 / S2: Mutual exclusion between Sidecar SpatialDap / spatial audio effect backend and .130 histen/hvs.
     * Preserve pre-SpatialDap hvs_bypass state when caller explicitly toggles hvs_bypass=0/1. */
    int32_t explicit_hvs_bp = -1;
    if (parse_int_after_token(value, "hvs_bypass=", &explicit_hvs_bp)) {
        bool want_bp = (explicit_hvs_bp != 0);
        a->hvs_bypass_pre_spatial_dap = want_bp;
        if (!a->spatial_dap_dax3_active) {
            a->hvs_bypass = want_bp;
        }
    } else if (!a->spatial_dap_dax3_active) {
        a->hvs_bypass = true;
        a->hvs_bypass_pre_spatial_dap = true;
    }
    if (a->spatial_dap_dax3_active) {
        a->hvs_bypass = true;
        a->histen_muted_by_spatial_dap = true;
        a->hvs_muted_by_spatial_dap = true;
    }
    int32_t parsed = 0;
    bool got_sdt = false;
    if (parse_int_after_token_ci(value, "spatialDeviceType", &parsed) ||
        parse_int_after_token_ci(value, "spatial_device_type", &parsed) ||
        (condition && (parse_int_after_token_ci(condition, "spatialDeviceType", &parsed) ||
                       parse_int_after_token_ci(condition, "spatial_device_type", &parsed)))) {
        a->last_spatial_device_type = parsed;
        got_sdt = true;
    }
    if (parse_int_after_token_ci(value, "roomMode", &parsed) ||
        parse_int_after_token_ci(value, "room_mode", &parsed) ||
        (condition && (parse_int_after_token_ci(condition, "roomMode", &parsed) ||
                       parse_int_after_token_ci(condition, "room_mode", &parsed)))) {
        a->last_room_mode = parsed;
    }
    if (parse_int_after_token(value, "update_audio_effect_type=", &parsed)) {
        a->last_effect_type = parsed;
    }
    if (parse_int_after_token(value, "update_audio_effect_hvs_type=", &parsed)) {
        a->last_hvs_type = parsed;
        a->code19_ack_count++;
    } else if (strstr(value, "code=19") != NULL || strstr(value, "code:19") != NULL ||
               strstr(value, "param_code=19") != NULL ||
               (condition && (strstr(condition, "code=19") != NULL || strstr(condition, "code:19") != NULL))) {
        a->code19_ack_count++;
    }
    if (parse_int_after_token(value, "speaker_volume_index=", &parsed)) {
        a->last_speaker_vol_index = parsed;
    }
    a->effect_param_ack_count++;

    /* R4-A2 (R4-10 Fix 4): Cleanly short-circuit spatialDeviceType==0 / integration_hvs_dsp_process
     * with zero sidecar IPC and single-shot diagnostic log to eliminate audio_host log/sched jitter.
     * Preserve an explicitly positive last_spatial_device_type when a follow-up HVS call omits it. */
    bool is_spatial_dev0 = (got_sdt && a->last_spatial_device_type == 0) ||
                           (is_hvs_dsp && !got_sdt && a->last_spatial_device_type <= 0);
    if (is_spatial_dev0) {
        if (!got_sdt && a->last_spatial_device_type < 0) a->last_spatial_device_type = 0;
        a->spatial_dev0_bypass_count++;
        if (out_should_log) {
            *out_should_log = (a->spatial_dev0_bypass_count == 1u);
        }
        return true;
    }
    if (out_should_log) {
        *out_should_log = (a->effect_param_ack_count <= 16u);
    }
    return true;
}

static void vdi_sync_spatial_state_from_bridge_locked(struct vdi_adapter *a) {
    if (!a || a->ctrl_fd < 0) return;
    struct dijun_audio_spatial_mutex_cfg sm;
    memset(&sm, 0, sizeof(sm));
    if (sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_GET_SPATIAL_MUTEX,
               NULL, 0, &sm, sizeof(sm), NULL, NULL, 0, NULL) == 0) {
        bool prev_bp = a->dax3_spatial_bypass;
        bool next_bp = (sm.dax3_spatial_bypass != 0u);
        a->dax3_spatial_bypass = next_bp;
        a->bt_spatial_active = (sm.spatial_active != 0u) && next_bp;
        a->bt_ht_active = (sm.head_tracking_active != 0u) && a->bt_spatial_active;
        if (sm.bt_codec_type != DIJUN_BT_CODEC_UNKNOWN) {
            a->bt_spatial_codec = sm.bt_codec_type;
        }
        if (prev_bp != next_bp) {
            a->effect_mutex_switches++;
        }
        __atomic_store_n(&a->bt_spatial_active_atomic, a->bt_spatial_active ? 1u : 0u, __ATOMIC_RELEASE);
    }
}

static bool vdi_parse_contract_b_dax3_profile(const char *value, uint32_t *out_ui_prof) {
    if (!value || !out_ui_prof) return false;
    const char *tok = strstr(value, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=");
    if (!tok) return false;
    const char *p = tok + strlen(DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=");
    while (*p == ' ' || *p == '\t') p++;
    const char *end = p;
    while (*end && *end != ';' && *end != ',' && *end != '\n' && *end != '\r' && *end != ' ') end++;
    size_t len = (size_t)(end - p);
    if (len == 0u) return false;

    if (len == 1u && p[0] >= '0' && p[0] <= '4') {
        *out_ui_prof = (uint32_t)(p[0] - '0');
        return true;
    }
    if (len == 3u && strncasecmp(p, "off", 3u) == 0) {
        *out_ui_prof = DIJUN_R4P10_DAX3_UI_OFF;
        return true;
    }
    if (len == 7u && strncasecmp(p, "dynamic", 7u) == 0) {
        *out_ui_prof = DIJUN_R4P10_DAX3_UI_DYNAMIC;
        return true;
    }
    if (len == 5u && strncasecmp(p, "movie", 5u) == 0) {
        *out_ui_prof = DIJUN_R4P10_DAX3_UI_MOVIE;
        return true;
    }
    if (len == 5u && strncasecmp(p, "music", 5u) == 0) {
        *out_ui_prof = DIJUN_R4P10_DAX3_UI_MUSIC;
        return true;
    }
    if (len == 5u && strncasecmp(p, "voice", 5u) == 0) {
        *out_ui_prof = DIJUN_R4P10_DAX3_UI_VOICE;
        return true;
    }
    return false;
}

static int vdi_parse_b11_extra_locked(struct vdi_adapter *a, const char *value) {
    if (!a || !value) return 0;
    bool hit_ms = false, hit_ozo = false, hit_sea = false;
    struct dijun_misound_cfg_v1 mcfg;
    struct dijun_ozo_cfg_v1 ocfg;
    struct dijun_seaaudio_cfg_v1 scfg;
    pthread_mutex_lock(&a->b11_mu);
    mcfg = a->b11_ms_cfg;
    ocfg = a->b11_ozo_cfg;
    scfg = a->b11_sea_cfg;
    pthread_mutex_unlock(&a->b11_mu);
    mcfg.version = 1u;
    ocfg.version = 1u;
    scfg.version = 1u;

    int32_t iv = 0;
    if (strstr(value, "dijun_misound_enable_mask=") != NULL) {
        if (!parse_int_after_token(value, "dijun_misound_enable_mask=", &iv) || iv < 0) return -EINVAL;
        mcfg.enable_mask = (uint32_t)iv;
        hit_ms = true;
    }
    if (strstr(value, "dijun_misound_age_preset=") != NULL) {
        if (!parse_int_after_token(value, "dijun_misound_age_preset=", &iv) || iv < 0 || iv > 3) return -EINVAL;
        mcfg.age_preset = (uint32_t)iv;
        hit_ms = true;
    }
    if (strstr(value, "dijun_ozo_enable=") != NULL) {
        if (!parse_int_after_token(value, "dijun_ozo_enable=", &iv) || (iv != 0 && iv != 1)) return -EINVAL;
        if (iv) ocfg.flags |= DIJUN_OZO_FLAG_ENABLE;
        else ocfg.flags &= ~DIJUN_OZO_FLAG_ENABLE;
        hit_ozo = true;
    }
    if (strstr(value, "dijun_ozo_wnr=") != NULL) {
        if (!parse_int_after_token(value, "dijun_ozo_wnr=", &iv) || (iv != 0 && iv != 1)) return -EINVAL;
        if (iv) ocfg.flags |= DIJUN_OZO_FLAG_WNR;
        else ocfg.flags &= ~DIJUN_OZO_FLAG_WNR;
        hit_ozo = true;
    }
    if (strstr(value, "dijun_ozo_track_mode=") != NULL) {
        if (!parse_int_after_token(value, "dijun_ozo_track_mode=", &iv) || iv < 0 || iv > 2) return -EINVAL;
        ocfg.track_mode = (uint32_t)iv;
        hit_ozo = true;
    }
    {
        const char *zp = strstr(value, "dijun_ozo_zoom=");
        if (zp) {
            char *ep = NULL;
            double zv = strtod(zp + 15, &ep);
            if (ep != zp + 15 && dijun_ms_isfinite_d(zv)) {
                if (zv < 0.0) zv = 0.0;
                if (zv > 5.0) zv = 5.0;
                ocfg.zoom_gain = (float)zv;
                if (zv > 0.01) ocfg.flags |= DIJUN_OZO_FLAG_FOCUS;
                hit_ozo = true;
            }
        }
    }
    if (strstr(value, "dijun_seaaudio_enable=") != NULL) {
        if (!parse_int_after_token(value, "dijun_seaaudio_enable=", &iv) || (iv != 0 && iv != 1)) return -EINVAL;
        scfg.enable = (uint32_t)iv;
        if (scfg.sample_rate == 0u) scfg.sample_rate = 48000u;
        if (scfg.channels == 0u) scfg.channels = 1u;
        if (scfg.bit_width_flags == 0u) scfg.bit_width_flags = 16u;
        hit_sea = true;
    }
    if (strstr(value, "dijun_seaaudio_track_mode=") != NULL) {
        if (!parse_int_after_token(value, "dijun_seaaudio_track_mode=", &iv) || iv < 0 || iv > 2) return -EINVAL;
        scfg.track_mode = (uint32_t)iv;
        hit_sea = true;
    }
    if (!hit_ms && !hit_ozo && !hit_sea) return 0;

    pthread_mutex_lock(&a->b11_mu);
    if (hit_ms) {
        a->b11_ms_cfg = mcfg;
        __atomic_fetch_add(&a->b11_ms_gen, 1u, __ATOMIC_RELEASE);
        /* Control plane: precompile SOS banks for all registered active render streams */
        for (size_t i = 0u; i < 16u; i++) {
            struct vdi_render *rr = a->b11_renders[i];
            if (rr) {
                uint32_t sr = __atomic_load_n(&rr->misound.sample_rate, __ATOMIC_RELAXED);
                if (sr < 8000u) sr = 48000u;
                (void)dijun_misound_configure(&rr->misound, &mcfg, sr);
            }
        }
    }
    if (hit_ozo || hit_sea) {
        if (hit_ozo) a->b11_ozo_cfg = ocfg;
        if (hit_sea) a->b11_sea_cfg = scfg;
        __atomic_fetch_add(&a->b11_cap_gen, 1u, __ATOMIC_RELEASE);
        for (size_t i = 0u; i < 16u; i++) {
            struct vdi_capture *cc = a->b11_captures[i];
            if (cc) {
                b11_cap_publish_locked(cc, &a->b11_ozo_cfg, &a->b11_sea_cfg);
            }
        }
    }
    pthread_mutex_unlock(&a->b11_mu);

    if (a->ctrl_fd >= 0) {
        if (hit_ms) {
            (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_MISOUND_SET_CFG,
                         &mcfg, sizeof(mcfg), NULL, 0, NULL, NULL, 0, NULL);
        }
        if (hit_ozo) {
            (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_OZO_SET_CFG,
                         &ocfg, sizeof(ocfg), NULL, 0, NULL, NULL, 0, NULL);
        }
        if (hit_sea) {
            (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG,
                         &scfg, sizeof(scfg), NULL, 0, NULL, NULL, 0, NULL);
        }
    }
    return 1;
}

/* Returns: 0 = not matched, 1 = matched & applied after RPC readback confirmation, <0 = Fail-Closed error. */
static int handle_dijun_profile_extra_locked(struct vdi_adapter *a, const char *value) {
    if (!a || !value) return 0;

    /* Contract B: reject deprecated mismatched keys explicitly (never silently mutate production state) */
    bool has_deprecated =
        (strstr(value, DIJUN_R4P10_AUDIO_DEPRECATED_SPATIAL_DAP_PROFILE "=") != NULL ||
         strstr(value, DIJUN_R4P10_AUDIO_DEPRECATED_BT_SPATIAL "=") != NULL ||
         strstr(value, DIJUN_R4P10_AUDIO_DEPRECATED_BT_HEAD_TRACK "=") != NULL);
    if (has_deprecated) {
        return -EINVAL;
    }

    int b11_rc = vdi_parse_b11_extra_locked(a, value);
    if (b11_rc < 0) return b11_rc;
    bool hit_b11 = (b11_rc > 0);

    bool has_spatial_dap_prof_key = (strstr(value, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=") != NULL);
    bool has_bt_spatial_key = (strstr(value, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE "=") != NULL);
    bool has_bt_ht_key      = (strstr(value, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE "=") != NULL);
    bool has_recenter_key   = (strstr(value, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ "=") != NULL);
    bool has_codec_key      = (strstr(value, "dijun_bt_spatial_codec=") != NULL);

    bool hit = (has_spatial_dap_prof_key || has_bt_spatial_key || has_bt_ht_key ||
                has_recenter_key || has_codec_key ||
                strstr(value, "dijun_sound_mode=") != NULL ||
                strstr(value, "dijun_outdoor_200=") != NULL ||
                strstr(value, "dijun_rotation_deg=") != NULL ||
                strstr(value, "dijun_usb_bit_perfect=") != NULL);
    if (!hit) {
        return hit_b11 ? 1 : 0;
    }

    int final_rc = 1;

    /* 1. Contract B Bluetooth Spatial Audio + Head Tracker + Recenter Seq (authoritative RPC readback) */
    bool want_bt_cfg = false;
    bool next_bt_spatial = a->bt_spatial_active;
    bool next_bt_ht = a->bt_ht_active;
    uint32_t next_bt_codec = a->bt_spatial_codec ? a->bt_spatial_codec : DIJUN_BT_CODEC_LDAC;
    int32_t sv = 0;
    if (has_bt_spatial_key) {
        if (!parse_int_after_token(value, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE "=", &sv) ||
            (sv != 0 && sv != 1)) {
            return -EINVAL;
        }
        want_bt_cfg = true;
        next_bt_spatial = (sv != 0);
        if (!next_bt_spatial) next_bt_ht = false;
    }
    if (has_bt_ht_key) {
        if (!parse_int_after_token(value, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE "=", &sv) ||
            (sv != 0 && sv != 1)) {
            return -EINVAL;
        }
        want_bt_cfg = true;
        /* Fail-Closed per Contract B: head tracker MUST be 0 when spatial is 0 */
        next_bt_ht = (sv != 0) && next_bt_spatial;
    }
    if (has_codec_key) {
        if (strstr(value, "dijun_bt_spatial_codec=lhdcv5") != NULL ||
            strstr(value, "dijun_bt_spatial_codec=14") != NULL) {
            want_bt_cfg = true;
            next_bt_codec = DIJUN_BT_CODEC_LHDC_V5;
        } else if (strstr(value, "dijun_bt_spatial_codec=ldac") != NULL ||
                   strstr(value, "dijun_bt_spatial_codec=5") != NULL) {
            want_bt_cfg = true;
            next_bt_codec = DIJUN_BT_CODEC_LDAC;
        } else if (strstr(value, "dijun_bt_spatial_codec=aac") != NULL ||
                   strstr(value, "dijun_bt_spatial_codec=2") != NULL) {
            want_bt_cfg = true;
            next_bt_codec = DIJUN_BT_CODEC_AAC;
        } else if (strstr(value, "dijun_bt_spatial_codec=sbc") != NULL ||
                   strstr(value, "dijun_bt_spatial_codec=1") != NULL) {
            want_bt_cfg = true;
            next_bt_codec = DIJUN_BT_CODEC_SBC;
        } else {
            return -EINVAL;
        }
    }
    if (want_bt_cfg) {
        /* Single authoritative spatial audio effect mutex owner: configure isolated spatializer.v1 worker first,
         * then read back authoritative mutex state from audio.v1 BEFORE publishing UI state. */
        struct dijun_spat_cfg_req scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.sample_rate_hz = 48000u;
        scfg.input_channels = 2u;
        scfg.bt_codec_type = next_bt_codec;
        scfg.enable_spatial = next_bt_spatial ? 1u : 0u;
        scfg.enable_head_track = next_bt_ht ? 1u : 0u;

        struct dijun_spat_state_resp sp_st;
        memset(&sp_st, 0, sizeof(sp_st));
        uint32_t sp_rlen = 0u;
        int sp_rc = vdi_spat_rpc_fd(&a->spat_ctrl_fd, &a->spat_req_seq, DIJUN_SPAT_OP_CONFIGURE,
                                    &scfg, sizeof(scfg), &sp_st, sizeof(sp_st), &sp_rlen, 150);
        if (!next_bt_spatial && sp_rc != 0 && a->ctrl_fd >= 0) {
            /* Teardown fallback if spatializer worker already exited: force-clear on audio.v1 */
            struct dijun_audio_spatial_mutex_cfg sm;
            memset(&sm, 0, sizeof(sm));
            sm.flags = DIJUN_SPAT_MUTEX_FLAG_FORCE_CLEAR;
            (void)sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX,
                         &sm, sizeof(sm), &sm, sizeof(sm), NULL, NULL, 0, NULL);
        }
        vdi_sync_spatial_state_from_bridge_locked(a);
        if (next_bt_spatial) {
            if (sp_rc != 0 || sp_rlen != sizeof(sp_st) ||
                sp_st.engine_state != XR_SPAT_STATE_LIBSWSPATIALIZERAIDL ||
                !a->dax3_spatial_bypass || !a->bt_spatial_active) {
                /* Fail-Closed: worker missing, fallback, or non-BT route rejected bypass */
                final_rc = (sp_rc < 0) ? sp_rc : -ENODEV;
            }
        }
    }

    if (has_recenter_key) {
        int32_t rseq_raw = -1;
        if (!parse_int_after_token(value, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ "=", &rseq_raw) ||
            rseq_raw < 0) {
            return -EINVAL;
        }
        uint32_t incoming_seq = (uint32_t)rseq_raw;
        if (dijun_r4p10_bt_recenter_should_trigger(a->bt_spatial_active, a->bt_ht_active,
                                                   incoming_seq, a->bt_ht_recenter_seq)) {
            int rrc = vdi_ht_rpc_fd(&a->ht_ctrl_fd, &a->ht_req_seq, DIJUN_HT_OP_RECENTER,
                                    NULL, 0u, NULL, 0u, NULL, 150);
            if (rrc != 0) {
                rrc = vdi_spat_rpc_fd(&a->spat_ctrl_fd, &a->spat_req_seq, DIJUN_SPAT_OP_RECENTER,
                                      NULL, 0u, NULL, 0u, NULL, 150);
            }
            if (rrc == 0) {
                a->bt_ht_recenter_seq = incoming_seq;
                a->bt_ht_recenter_count++;
            } else {
                final_rc = rrc;
            }
        }
    }

    /* 2. Contract B SpatialDap / spatial audio effect backend 5-profile control (0=OFF, 1..4=DYNAMIC..VOICE -> dsp 0..3) */
    bool want_mode_change = false;
    bool want_profile_rpc = false;
    uint32_t want_sound_mode = a->spatial_dap_dax3_active ? DIJUN_SOUND_MODE_SPATIAL_DAP : DIJUN_SOUND_MODE_ORIGINAL;
    uint32_t want_ui_profile = a->spatial_dap_dax3_ui_profile;

    if (strstr(value, "dijun_sound_mode=spatial_dap") != NULL || strstr(value, "dijun_sound_mode=1") != NULL) {
        want_mode_change = true;
        want_profile_rpc = true;
        want_sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
        if (want_ui_profile == DIJUN_R4P10_DAX3_UI_OFF) {
            want_ui_profile = DIJUN_R4P10_DAX3_UI_DYNAMIC;
        }
    } else if (strstr(value, "dijun_sound_mode=original") != NULL || strstr(value, "dijun_sound_mode=0") != NULL) {
        want_mode_change = true;
        want_profile_rpc = true;
        want_sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
        want_ui_profile = DIJUN_R4P10_DAX3_UI_OFF;
    }

    if (has_spatial_dap_prof_key) {
        uint32_t parsed_ui = DIJUN_R4P10_DAX3_UI_OFF;
        if (!vdi_parse_contract_b_dax3_profile(value, &parsed_ui)) {
            return -EINVAL;
        }
        want_mode_change = true;
        want_profile_rpc = true;
        want_ui_profile = parsed_ui;
        want_sound_mode = dijun_r4p10_dax3_ui_is_enabled(parsed_ui)
                              ? DIJUN_SOUND_MODE_SPATIAL_DAP
                              : DIJUN_SOUND_MODE_ORIGINAL;
    }

    int32_t v = 0;
    bool has_outdoor = parse_int_after_token(value, "dijun_outdoor_200=", &v);
    int32_t rot_v = 0;
    bool has_rot = parse_int_after_token(value, "dijun_rotation_deg=", &rot_v);
    int32_t bp_v = 0;
    bool has_usb_bp = parse_int_after_token(value, "dijun_usb_bit_perfect=", &bp_v);
    if (has_outdoor || has_rot || has_usb_bp) {
        want_profile_rpc = true;
    }

    if (want_profile_rpc) {
        if (a->ctrl_fd < 0) return -ENOTCONN;
        struct dijun_audio_profile_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        int grc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_GET_AUDIO_PROFILE,
                         NULL, 0, &cfg, sizeof(cfg), NULL, NULL, 0, NULL);
        if (grc != 0) return grc;

        if (want_mode_change) {
            cfg.sound_mode = want_sound_mode;
            cfg.spatial_dap_dax3_profile = want_ui_profile;
            /* Respect user policy: activating SpatialDap NEVER forces 200% speaker volume boost */
            if (want_sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP && !has_outdoor) {
                cfg.outdoor_boost_200 = 0u;
            }
        }
        if (has_outdoor) {
            cfg.outdoor_boost_200 = (v != 0) ? 1u : 0u;
        }
        if (has_rot) {
            if (rot_v == 0 || rot_v == 90 || rot_v == 180 || rot_v == 270) {
                cfg.rotation_deg = (uint32_t)rot_v;
            } else {
                return -EINVAL;
            }
        }
        if (has_usb_bp) {
            cfg.usb_dac_bit_perfect = (bp_v != 0) ? 1u : 0u;
        }

        struct dijun_audio_profile_cfg readback;
        memset(&readback, 0, sizeof(readback));
        int src = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_AUDIO_PROFILE,
                         &cfg, sizeof(cfg), &readback, sizeof(readback), NULL, NULL, 0, NULL);
        if (src != 0) return src;

        /* Publish UI state STRICTLY after RPC confirmation + readback (W6 P1-05) */
        bool next_spatial_dap = (readback.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP);
        bool prev_spatial_dap = a->spatial_dap_dax3_active;
        if (!prev_spatial_dap && next_spatial_dap) {
            a->hvs_bypass_pre_spatial_dap = a->hvs_bypass;
            a->hvs_bypass = true;
            a->effect_mutex_switches++;
        } else if (prev_spatial_dap && !next_spatial_dap) {
            /* W2 P1-11: Restore exact pre-SpatialDap hvs_bypass state upon exiting SpatialDap */
            a->hvs_bypass = a->hvs_bypass_pre_spatial_dap;
            a->effect_mutex_switches++;
        } else if (next_spatial_dap) {
            a->hvs_bypass = true;
        }
        a->spatial_dap_dax3_active = next_spatial_dap;
        a->spatial_dap_dax3_ui_profile = readback.spatial_dap_dax3_profile;
        int32_t confirmed_dsp = dijun_r4p10_dax3_ui_to_dsp(readback.spatial_dap_dax3_profile);
        a->spatial_dap_profile_id = (confirmed_dsp >= 0) ? (uint32_t)confirmed_dsp : 0u;
        a->histen_muted_by_spatial_dap = next_spatial_dap;
        a->hvs_muted_by_spatial_dap = next_spatial_dap;
    }

    return final_rc;
}

/* ---------------- MOD05 AudioZoom + 120 Hz Butterworth HPF (lock-free, zero-malloc) ----------------
 * Packed 64-bit atomic word in vdi_adapter::audio_zoom_atomic:
 *   [ 0.. 3] level             : 0=off, 1=mild/on, 2=strong, 3=max
 *   [ 4.. 5] wind_mode         : 0=auto (follows level>0), 1=force_off, 2=force_on
 *   [ 6]     has_explicit_gain : 1 iff audio_zoom_gain= was explicitly set
 *   [ 7]     has_zoom_ratio    : 1 iff zoom_ratio > 1.0x was explicitly set
 *   [ 8..23] zoom_x100         : 100..12000 (1.00x..120.00x)
 *   [24..39] gain_q12          : 4096..16384 (1.00x..4.00x)
 */
#define VDI_AZ_WIND_AUTO       0u
#define VDI_AZ_WIND_FORCE_OFF  1u
#define VDI_AZ_WIND_FORCE_ON   2u
#define VDI_AZ_MAX_LEVEL       3u
#define VDI_AZ_ZOOM_MIN_X100   100u
#define VDI_AZ_ZOOM_MAX_X100   12000u
#define VDI_AZ_GAIN_MIN_Q12    4096u
#define VDI_AZ_GAIN_MAX_Q12    16384u
#define VDI_AZ_SCAN_MAX_BYTES  4096u
#define VDI_AZ_HPF_CUTOFF_HZ   120.0
#define VDI_AZ_DENORM_EPS      1.0e-24

static inline uint64_t vdi_az_pack(uint32_t level, uint32_t wind_mode, bool has_gain,
                                   bool has_ratio, bool ratio_driven,
                                   uint32_t zoom_x100, uint32_t gain_q12) {
    if (level > VDI_AZ_MAX_LEVEL) level = VDI_AZ_MAX_LEVEL;
    if (wind_mode > VDI_AZ_WIND_FORCE_ON) wind_mode = VDI_AZ_WIND_AUTO;
    if (zoom_x100 < VDI_AZ_ZOOM_MIN_X100) zoom_x100 = VDI_AZ_ZOOM_MIN_X100;
    if (zoom_x100 > VDI_AZ_ZOOM_MAX_X100) zoom_x100 = VDI_AZ_ZOOM_MAX_X100;
    if (gain_q12 < VDI_AZ_GAIN_MIN_Q12) gain_q12 = VDI_AZ_GAIN_MIN_Q12;
    if (gain_q12 > VDI_AZ_GAIN_MAX_Q12) gain_q12 = VDI_AZ_GAIN_MAX_Q12;
    return ((uint64_t)(level & 0xFu)) |
           (((uint64_t)(wind_mode & 0x3u)) << 4u) |
           ((has_gain ? 1ull : 0ull) << 6u) |
           ((has_ratio ? 1ull : 0ull) << 7u) |
           (((uint64_t)(zoom_x100 & 0xFFFFu)) << 8u) |
           (((uint64_t)(gain_q12 & 0xFFFFu)) << 24u) |
           ((ratio_driven ? 1ull : 0ull) << 40u);
}

static inline uint32_t vdi_az_level(uint64_t p) { return (uint32_t)(p & 0xFu); }
static inline uint32_t vdi_az_wind_mode(uint64_t p) { return (uint32_t)((p >> 4u) & 0x3u); }
static inline bool     vdi_az_has_gain(uint64_t p) { return ((p >> 6u) & 1ull) != 0ull; }
static inline bool     vdi_az_has_ratio(uint64_t p) { return ((p >> 7u) & 1ull) != 0ull; }
static inline bool     vdi_az_ratio_driven(uint64_t p) { return ((p >> 40u) & 1ull) != 0ull; }
static inline uint32_t vdi_az_zoom_x100(uint64_t p) {
    uint32_t z = (uint32_t)((p >> 8u) & 0xFFFFu);
    if (z < VDI_AZ_ZOOM_MIN_X100) return VDI_AZ_ZOOM_MIN_X100;
    if (z > VDI_AZ_ZOOM_MAX_X100) return VDI_AZ_ZOOM_MAX_X100;
    return z;
}
static inline uint32_t vdi_az_gain_q12(uint64_t p) {
    uint32_t g = (uint32_t)((p >> 24u) & 0xFFFFu);
    if (g < VDI_AZ_GAIN_MIN_Q12) return VDI_AZ_GAIN_MIN_Q12;
    if (g > VDI_AZ_GAIN_MAX_Q12) return VDI_AZ_GAIN_MAX_Q12;
    return g;
}

static inline unsigned char vdi_ascii_tolower(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ? (unsigned char)(c + 32u) : c;
}

static inline bool vdi_ascii_isspace(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool vdi_slice_ieq(const char *s, size_t n, const char *lit) {
    size_t i = 0u;
    for (; i < n && lit[i] != '\0'; i++) {
        if (vdi_ascii_tolower((unsigned char)s[i]) != vdi_ascii_tolower((unsigned char)lit[i])) {
            return false;
        }
    }
    return (i == n) && (lit[i] == '\0');
}

static bool vdi_str_icontains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    size_t hlen = strnlen(hay, VDI_AZ_SCAN_MAX_BYTES);
    if (nlen > hlen) return false;
    for (size_t i = 0u; i + nlen <= hlen; i++) {
        size_t j = 0u;
        for (; j < nlen; j++) {
            if (vdi_ascii_tolower((unsigned char)hay[i + j]) !=
                vdi_ascii_tolower((unsigned char)needle[j])) {
                break;
            }
        }
        if (j == nlen) return true;
    }
    return false;
}

static void vdi_trim_slice(const char **p, size_t *len) {
    const char *s = *p;
    size_t n = *len;
    while (n > 0u && vdi_ascii_isspace((unsigned char)s[0])) { s++; n--; }
    while (n > 0u && vdi_ascii_isspace((unsigned char)s[n - 1u])) { n--; }
    *p = s;
    *len = n;
}

static inline bool vdi_is_finite_double(double d) {
    return (d == d) && ((d - d) == 0.0);
}

static bool vdi_parse_finite_double(const char *s, size_t len, double *out) {
    if (!s || !out) return false;
    vdi_trim_slice(&s, &len);
    if (len == 0u || len >= 64u) return false;
    char buf[64];
    bool has_digit = false;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 'x' || c == 'X' || c == 'p' || c == 'P') return false; /* reject hex floats */
        if (c >= '0' && c <= '9') has_digit = true;
        buf[i] = (char)c;
    }
    if (!has_digit) return false;
    buf[len] = '\0';
    errno = 0;
    char *ep = NULL;
    double v = strtod(buf, &ep);
    if (ep != buf + len || errno == ERANGE || !vdi_is_finite_double(v)) {
        return false;
    }
    *out = v;
    return true;
}

static bool vdi_parse_nonneg_int_slice(const char *s, size_t len, unsigned long *out) {
    if (!s || !out) return false;
    vdi_trim_slice(&s, &len);
    if (len == 0u || len >= 32u) return false;
    if (s[0] == '-') return false;
    size_t start = (s[0] == '+') ? 1u : 0u;
    if (start >= len) return false;
    unsigned long acc = 0ul;
    for (size_t i = start; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return false;
        unsigned long d = (unsigned long)(c - '0');
        if (acc > 1000000ul) {
            acc = 1000000ul;
        } else {
            acc = acc * 10ul + d;
        }
    }
    *out = acc;
    return true;
}

static bool vdi_parse_zoom_level_val(const char *v, size_t vlen, uint32_t *out_level) {
    vdi_trim_slice(&v, &vlen);
    if (vlen == 0u) return false;
    if (vdi_slice_ieq(v, vlen, "off") || vdi_slice_ieq(v, vlen, "false") ||
        vdi_slice_ieq(v, vlen, "disable") || vdi_slice_ieq(v, vlen, "disabled") ||
        vdi_slice_ieq(v, vlen, "none") || vdi_slice_ieq(v, vlen, "audio_zoom_0") ||
        vdi_slice_ieq(v, vlen, "audio_zoom_off") || vdi_slice_ieq(v, vlen, "video_audio_zoom_off")) {
        *out_level = 0u;
        return true;
    }
    if (vdi_slice_ieq(v, vlen, "on") || vdi_slice_ieq(v, vlen, "true") ||
        vdi_slice_ieq(v, vlen, "enable") || vdi_slice_ieq(v, vlen, "enabled") ||
        vdi_slice_ieq(v, vlen, "audio_zoom_1") || vdi_slice_ieq(v, vlen, "audio_zoom_on") ||
        vdi_slice_ieq(v, vlen, "video_audio_zoom_on")) {
        *out_level = 1u;
        return true;
    }
    if (vdi_slice_ieq(v, vlen, "audio_zoom_2")) {
        *out_level = 2u;
        return true;
    }
    if (vdi_slice_ieq(v, vlen, "audio_zoom_3")) {
        *out_level = 3u;
        return true;
    }
    unsigned long ul = 0ul;
    if (vdi_parse_nonneg_int_slice(v, vlen, &ul)) {
        *out_level = (ul > VDI_AZ_MAX_LEVEL) ? VDI_AZ_MAX_LEVEL : (uint32_t)ul;
        return true;
    }
    return false;
}

static bool vdi_parse_wind_mode_val(const char *v, size_t vlen, uint32_t *out_wm) {
    vdi_trim_slice(&v, &vlen);
    if (vlen == 0u) return false;
    if (vdi_slice_ieq(v, vlen, "auto")) {
        *out_wm = VDI_AZ_WIND_AUTO;
        return true;
    }
    if (vdi_slice_ieq(v, vlen, "0") || vdi_slice_ieq(v, vlen, "off") ||
        vdi_slice_ieq(v, vlen, "false") || vdi_slice_ieq(v, vlen, "disable") ||
        vdi_slice_ieq(v, vlen, "disabled") || vdi_slice_ieq(v, vlen, "wind_noise_off")) {
        *out_wm = VDI_AZ_WIND_FORCE_OFF;
        return true;
    }
    if (vdi_slice_ieq(v, vlen, "1") || vdi_slice_ieq(v, vlen, "2") ||
        vdi_slice_ieq(v, vlen, "on") || vdi_slice_ieq(v, vlen, "true") ||
        vdi_slice_ieq(v, vlen, "enable") || vdi_slice_ieq(v, vlen, "enabled") ||
        vdi_slice_ieq(v, vlen, "wind_noise_on")) {
        *out_wm = VDI_AZ_WIND_FORCE_ON;
        return true;
    }
    return false;
}

static bool vdi_is_az_level_key(const char *k, size_t klen) {
    return vdi_slice_ieq(k, klen, "audio_zoom") ||
           vdi_slice_ieq(k, klen, "video_audio_zoom") ||
           vdi_slice_ieq(k, klen, "audio_zoom_level") ||
           vdi_slice_ieq(k, klen, "audio_zoom_mode") ||
           vdi_slice_ieq(k, klen, "audio_zoom_state") ||
           vdi_slice_ieq(k, klen, "audio_zoom_enable") ||
           vdi_slice_ieq(k, klen, "setaudiozoomextra");
}

static bool vdi_is_az_ratio_key(const char *k, size_t klen) {
    return vdi_slice_ieq(k, klen, "zoom_ratio") ||
           vdi_slice_ieq(k, klen, "audio_zoom_ratio");
}

static bool vdi_is_az_gain_key(const char *k, size_t klen) {
    return vdi_slice_ieq(k, klen, "audio_zoom_gain") ||
           vdi_slice_ieq(k, klen, "audio_zoom_mid_gain");
}

static bool vdi_is_wind_key(const char *k, size_t klen) {
    return vdi_slice_ieq(k, klen, "wind_noise") ||
           vdi_slice_ieq(k, klen, "wind_noise_suppression") ||
           vdi_slice_ieq(k, klen, "set_wind_noise_suppression") ||
           vdi_slice_ieq(k, klen, "setwindnoisesuppression") ||
           vdi_slice_ieq(k, klen, "wind_noise_filter") ||
           vdi_slice_ieq(k, klen, "audio_wind_noise");
}

static bool vdi_is_az_ignored_key(const char *k, size_t klen) {
    return vdi_slice_ieq(k, klen, "audio_zoom_timestamp") ||
           vdi_slice_ieq(k, klen, "audio_zoom_three_toast") ||
           vdi_slice_ieq(k, klen, "audio_zoom_popup_hide") ||
           vdi_slice_ieq(k, klen, "audio_zoom_popup_show") ||
           vdi_slice_ieq(k, klen, "wind_noise_suppression_report");
}

static bool vdi_parse_audio_zoom_params(const char *condition, const char *value,
                                        uint64_t cur_packed, uint64_t *out_packed,
                                        bool *out_zoom_activate_req) {
    if (!value || !out_packed) return false;
    if (out_zoom_activate_req) *out_zoom_activate_req = false;
    uint32_t level = vdi_az_level(cur_packed);
    uint32_t wind_mode = vdi_az_wind_mode(cur_packed);
    bool has_gain = vdi_az_has_gain(cur_packed);
    bool has_ratio = vdi_az_has_ratio(cur_packed);
    bool ratio_driven = vdi_az_ratio_driven(cur_packed);
    uint32_t zoom_x100 = vdi_az_zoom_x100(cur_packed);
    uint32_t gain_q12 = vdi_az_gain_q12(cur_packed);
    bool matched = false;
    bool explicit_off = false;
    bool explicit_on = false;
    bool ratio_in_call = false;
    bool gain_in_call = false;
    bool zoom_activate_req = false;

    const char *ck = condition ? condition : "";
    size_t ck_len = strnlen(ck, 128u);
    vdi_trim_slice(&ck, &ck_len);

    size_t vtotal = strnlen(value, VDI_AZ_SCAN_MAX_BYTES);
    bool tail_truncated = (vtotal == VDI_AZ_SCAN_MAX_BYTES &&
                           value[vtotal] != '\0' &&
                           value[vtotal] != ';' &&
                           value[vtotal] != ',');
    size_t pos = 0u;
    while (pos < vtotal) {
        size_t start = pos;
        while (pos < vtotal && value[pos] != ';' && value[pos] != ',') {
            pos++;
        }
        if (tail_truncated && pos == vtotal) {
            break; /* drop trailing token cut in half by VDI_AZ_SCAN_MAX_BYTES */
        }
        const char *tok = value + start;
        size_t tlen = pos - start;
        if (pos < vtotal) pos++;
        vdi_trim_slice(&tok, &tlen);
        if (tlen == 0u) continue;

        /* Find '=' (or ':' only if no '=' present) */
        const char *sep = memchr(tok, '=', tlen);
        if (!sep) {
            const char *col = memchr(tok, ':', tlen);
            if (col) {
                const char *pk = tok;
                size_t pk_len = (size_t)(col - tok);
                vdi_trim_slice(&pk, &pk_len);
                if (vdi_is_az_level_key(pk, pk_len) || vdi_is_az_ratio_key(pk, pk_len) ||
                    vdi_is_az_gain_key(pk, pk_len) || vdi_is_wind_key(pk, pk_len) ||
                    vdi_is_az_ignored_key(pk, pk_len)) {
                    sep = col;
                }
            }
        }

        if (sep) {
            const char *k = tok;
            size_t klen = (size_t)(sep - tok);
            const char *v = sep + 1;
            size_t vlen = tlen - (size_t)(sep - tok) - 1u;
            vdi_trim_slice(&k, &klen);
            vdi_trim_slice(&v, &vlen);
            if (klen == 0u) continue;

            if (vdi_is_az_ignored_key(k, klen)) {
                matched = true;
            } else if (vdi_is_az_level_key(k, klen)) {
                matched = true;
                uint32_t nl = 0u;
                if (vdi_parse_zoom_level_val(v, vlen, &nl)) {
                    level = nl;
                    ratio_driven = false;
                    if (nl == 0u) {
                        explicit_off = true;
                        explicit_on = false;
                        ratio_in_call = false;
                        gain_in_call = false;
                        zoom_activate_req = false;
                        has_ratio = false;
                        has_gain = false;
                        zoom_x100 = VDI_AZ_ZOOM_MIN_X100;
                        gain_q12 = VDI_AZ_GAIN_MIN_Q12;
                    } else {
                        explicit_on = true;
                        explicit_off = false;
                        zoom_activate_req = true;
                        if (!ratio_in_call) {
                            has_ratio = false;
                            zoom_x100 = VDI_AZ_ZOOM_MIN_X100;
                        }
                        if (!gain_in_call) {
                            has_gain = false;
                            gain_q12 = VDI_AZ_GAIN_MIN_Q12;
                        }
                    }
                }
            } else if (vdi_is_az_ratio_key(k, klen)) {
                matched = true;
                double r = 0.0;
                if (vdi_parse_finite_double(v, vlen, &r) && r > 0.0) {
                    if (r < 1.0) r = 1.0;
                    if (r > 120.0) r = 120.0;
                    uint32_t zx = (uint32_t)(r * 100.0 + 0.5);
                    if (zx < VDI_AZ_ZOOM_MIN_X100) zx = VDI_AZ_ZOOM_MIN_X100;
                    if (zx > VDI_AZ_ZOOM_MAX_X100) zx = VDI_AZ_ZOOM_MAX_X100;
                    if (!explicit_off) {
                        ratio_in_call = true;
                        zoom_x100 = zx;
                        has_ratio = (zx > VDI_AZ_ZOOM_MIN_X100);
                        if (has_ratio) {
                            zoom_activate_req = true;
                        }
                        if (!explicit_on && (level == 0u || ratio_driven)) {
                            if (has_ratio) {
                                level = (zx >= 1000u) ? 3u : ((zx >= 300u) ? 2u : 1u);
                                ratio_driven = true;
                            } else if (ratio_driven) {
                                level = 0u;
                                ratio_driven = false;
                                has_gain = false;
                                gain_q12 = VDI_AZ_GAIN_MIN_Q12;
                            }
                        }
                    }
                }
            } else if (vdi_is_az_gain_key(k, klen)) {
                matched = true;
                double g = 0.0;
                if (vdi_parse_finite_double(v, vlen, &g) && g > 0.0) {
                    if (g < 1.0) g = 1.0;
                    if (g > 4.0) g = 4.0;
                    uint32_t gq = (uint32_t)(g * 4096.0 + 0.5);
                    if (!explicit_off) {
                        gain_in_call = true;
                        gain_q12 = gq;
                        has_gain = true;
                    }
                }
            } else if (vdi_is_wind_key(k, klen)) {
                matched = true;
                uint32_t wm = VDI_AZ_WIND_AUTO;
                if (vdi_parse_wind_mode_val(v, vlen, &wm)) {
                    wind_mode = wm;
                }
            }
        } else {
            /* Bare token */
            if (vdi_is_az_ignored_key(tok, tlen)) {
                matched = true;
            } else if (vdi_slice_ieq(tok, tlen, "audio_zoom_0") ||
                       vdi_slice_ieq(tok, tlen, "audio_zoom_off") ||
                       vdi_slice_ieq(tok, tlen, "video_audio_zoom_off")) {
                matched = true;
                level = 0u;
                ratio_driven = false;
                explicit_off = true;
                explicit_on = false;
                ratio_in_call = false;
                gain_in_call = false;
                zoom_activate_req = false;
                has_ratio = false;
                has_gain = false;
                zoom_x100 = VDI_AZ_ZOOM_MIN_X100;
                gain_q12 = VDI_AZ_GAIN_MIN_Q12;
            } else if (vdi_slice_ieq(tok, tlen, "audio_zoom_1") ||
                       vdi_slice_ieq(tok, tlen, "audio_zoom_on") ||
                       vdi_slice_ieq(tok, tlen, "video_audio_zoom_on")) {
                matched = true;
                level = 1u;
                ratio_driven = false;
                explicit_on = true;
                explicit_off = false;
                zoom_activate_req = true;
                if (!ratio_in_call) { has_ratio = false; zoom_x100 = VDI_AZ_ZOOM_MIN_X100; }
                if (!gain_in_call) { has_gain = false; gain_q12 = VDI_AZ_GAIN_MIN_Q12; }
            } else if (vdi_slice_ieq(tok, tlen, "audio_zoom_2")) {
                matched = true;
                level = 2u;
                ratio_driven = false;
                explicit_on = true;
                explicit_off = false;
                zoom_activate_req = true;
                if (!ratio_in_call) { has_ratio = false; zoom_x100 = VDI_AZ_ZOOM_MIN_X100; }
                if (!gain_in_call) { has_gain = false; gain_q12 = VDI_AZ_GAIN_MIN_Q12; }
            } else if (vdi_slice_ieq(tok, tlen, "audio_zoom_3")) {
                matched = true;
                level = 3u;
                ratio_driven = false;
                explicit_on = true;
                explicit_off = false;
                zoom_activate_req = true;
                if (!ratio_in_call) { has_ratio = false; zoom_x100 = VDI_AZ_ZOOM_MIN_X100; }
                if (!gain_in_call) { has_gain = false; gain_q12 = VDI_AZ_GAIN_MIN_Q12; }
            } else if (vdi_slice_ieq(tok, tlen, "wind_noise_on") ||
                       vdi_slice_ieq(tok, tlen, "wind_noise_suppression_on")) {
                matched = true;
                wind_mode = VDI_AZ_WIND_FORCE_ON;
            } else if (vdi_slice_ieq(tok, tlen, "wind_noise_off") ||
                       vdi_slice_ieq(tok, tlen, "wind_noise_suppression_off")) {
                matched = true;
                wind_mode = VDI_AZ_WIND_FORCE_OFF;
            } else if (ck_len > 0u) {
                if (vdi_is_az_level_key(ck, ck_len)) {
                    matched = true;
                    uint32_t nl = 0u;
                    if (vdi_parse_zoom_level_val(tok, tlen, &nl)) {
                        level = nl;
                        ratio_driven = false;
                        if (nl == 0u) {
                            explicit_off = true;
                            explicit_on = false;
                            ratio_in_call = false;
                            gain_in_call = false;
                            zoom_activate_req = false;
                            has_ratio = false;
                            has_gain = false;
                            zoom_x100 = VDI_AZ_ZOOM_MIN_X100;
                            gain_q12 = VDI_AZ_GAIN_MIN_Q12;
                        } else {
                            explicit_on = true;
                            explicit_off = false;
                            zoom_activate_req = true;
                            if (!ratio_in_call) { has_ratio = false; zoom_x100 = VDI_AZ_ZOOM_MIN_X100; }
                            if (!gain_in_call) { has_gain = false; gain_q12 = VDI_AZ_GAIN_MIN_Q12; }
                        }
                    }
                } else if (vdi_is_wind_key(ck, ck_len)) {
                    matched = true;
                    uint32_t wm = VDI_AZ_WIND_AUTO;
                    if (vdi_parse_wind_mode_val(tok, tlen, &wm)) {
                        wind_mode = wm;
                    }
                } else if (vdi_is_az_ratio_key(ck, ck_len)) {
                    matched = true;
                    double r = 0.0;
                    if (vdi_parse_finite_double(tok, tlen, &r) && r > 0.0) {
                        if (r < 1.0) r = 1.0;
                        if (r > 120.0) r = 120.0;
                        uint32_t zx = (uint32_t)(r * 100.0 + 0.5);
                        if (zx < VDI_AZ_ZOOM_MIN_X100) zx = VDI_AZ_ZOOM_MIN_X100;
                        if (zx > VDI_AZ_ZOOM_MAX_X100) zx = VDI_AZ_ZOOM_MAX_X100;
                        if (!explicit_off) {
                            ratio_in_call = true;
                            zoom_x100 = zx;
                            has_ratio = (zx > VDI_AZ_ZOOM_MIN_X100);
                            if (has_ratio) {
                                zoom_activate_req = true;
                            }
                            if (!explicit_on && (level == 0u || ratio_driven)) {
                                if (has_ratio) {
                                    level = (zx >= 1000u) ? 3u : ((zx >= 300u) ? 2u : 1u);
                                    ratio_driven = true;
                                } else if (ratio_driven) {
                                    level = 0u;
                                    ratio_driven = false;
                                    has_gain = false;
                                    gain_q12 = VDI_AZ_GAIN_MIN_Q12;
                                }
                            }
                        }
                    }
                } else if (vdi_is_az_gain_key(ck, ck_len)) {
                    matched = true;
                    double g = 0.0;
                    if (vdi_parse_finite_double(tok, tlen, &g) && g > 0.0) {
                        if (g < 1.0) g = 1.0;
                        if (g > 4.0) g = 4.0;
                        if (!explicit_off) {
                            gain_in_call = true;
                            gain_q12 = (uint32_t)(g * 4096.0 + 0.5);
                            has_gain = true;
                        }
                    }
                }
            }
        }
    }

    if (!matched) {
        return false;
    }
    if (level == 0u) {
        has_gain = false;
        gain_q12 = VDI_AZ_GAIN_MIN_Q12;
        has_ratio = false;
        zoom_x100 = VDI_AZ_ZOOM_MIN_X100;
        ratio_driven = false;
    }
    *out_packed = vdi_az_pack(level, wind_mode, has_gain, has_ratio, ratio_driven, zoom_x100, gain_q12);
    if (out_zoom_activate_req) {
        *out_zoom_activate_req = (zoom_activate_req && level > 0u);
    }
    return true;
}

static void vdi_az_hpf_reset(struct vdi_az_hpf_biquad *h) {
    if (!h) return;
    h->z1[0] = 0.0; h->z1[1] = 0.0;
    h->z2[0] = 0.0; h->z2[1] = 0.0;
    h->active = false;
}

/* 2nd-order Butterworth HPF (Q = 1/sqrt(2)) at 120 Hz using bilinear transform.
 * Uses 3-term Maclaurin tan(x) = x + x^3/3 + 2x^5/15 (x <= 0.04712 @ 8kHz, rel err < 1.7e-8)
 * to preserve zero libm dependency in OHOS musl DSO. */
static inline uint32_t vdi_az_clamp_sr(uint32_t sr) {
    if (sr < 8000u) return 48000u;
    if (sr > 384000u) return 384000u;
    return sr;
}

static void vdi_az_hpf_recalc(struct vdi_az_hpf_biquad *h, uint32_t sr) {
    if (!h) return;
    sr = vdi_az_clamp_sr(sr);
    const double pi = 3.14159265358979323846;
    const double sqrt2 = 1.41421356237309504880;
    double x = pi * VDI_AZ_HPF_CUTOFF_HZ / (double)sr;
    double x2 = x * x;
    double k = x * (1.0 + x2 * ((1.0 / 3.0) + x2 * (2.0 / 15.0)));
    double k2 = k * k;
    double norm = 1.0 / (1.0 + sqrt2 * k + k2);
    h->b0 = norm;
    h->b1 = -2.0 * norm;
    h->b2 = norm;
    h->a1 = 2.0 * (k2 - 1.0) * norm;
    h->a2 = (1.0 - sqrt2 * k + k2) * norm;
    h->z1[0] = 0.0; h->z1[1] = 0.0;
    h->z2[0] = 0.0; h->z2[1] = 0.0;
    h->sample_rate = sr;
    h->active = true;
}

static inline double vdi_az_hpf_step(struct vdi_az_hpf_biquad *h, unsigned ch, double x) {
    double y = h->b0 * x + h->z1[ch];
    double nz1 = h->b1 * x - h->a1 * y + h->z2[ch];
    double nz2 = h->b2 * x - h->a2 * y;
    if (!vdi_is_finite_double(y) || !vdi_is_finite_double(nz1) || !vdi_is_finite_double(nz2)) {
        h->z1[ch] = 0.0;
        h->z2[ch] = 0.0;
        return 0.0;
    }
    if (nz1 > -VDI_AZ_DENORM_EPS && nz1 < VDI_AZ_DENORM_EPS) nz1 = 0.0;
    if (nz2 > -VDI_AZ_DENORM_EPS && nz2 < VDI_AZ_DENORM_EPS) nz2 = 0.0;
    h->z1[ch] = nz1;
    h->z2[ch] = nz2;
    return y;
}

static inline int16_t vdi_double_to_s16_sat(double v) {
    if (!(v == v)) return 0;
    if (v >= 32767.0) return 32767;
    if (v <= -32768.0) return -32768;
    return (int16_t)(v >= 0.0 ? (v + 0.5) : (v - 0.5));
}

static void vdi_az_compute_gains(uint64_t az_packed, double *out_mid, double *out_side) {
    uint32_t level = vdi_az_level(az_packed);
    if (level == 0u) {
        *out_mid = 1.0;
        *out_side = 1.0;
        return;
    }
    double mid = 1.25;
    double side = 0.50;
    if (level == 2u) {
        mid = 1.55;
        side = 0.25;
    } else if (level >= 3u) {
        mid = 1.85;
        side = 0.15;
    }
    if (vdi_az_has_ratio(az_packed)) {
        uint32_t zx = vdi_az_zoom_x100(az_packed);
        if (zx > VDI_AZ_ZOOM_MIN_X100) {
            double zr = (double)zx / 100.0;
            double t = (zr - 1.0) / 9.0;
            if (t > 1.0) t = 1.0;
            double t_hi = (zr > 10.0) ? ((zr - 10.0) / 110.0) : 0.0;
            if (t_hi > 1.0) t_hi = 1.0;
            double r_mid = 1.15 + 0.65 * t + 0.20 * t_hi;
            double r_side = 0.65 - 0.45 * t - 0.05 * t_hi;
            if (vdi_az_ratio_driven(az_packed)) {
                mid = r_mid;
                side = r_side;
            } else {
                if (r_mid > mid) mid = r_mid;
                if (r_side < side) side = r_side;
            }
        }
    }
    if (vdi_az_has_gain(az_packed)) {
        mid = (double)vdi_az_gain_q12(az_packed) / 4096.0;
    }
    if (mid < 1.0) mid = 1.0;
    if (mid > 4.0) mid = 4.0;
    if (side < 0.10) side = 0.10;
    if (side > 1.0) side = 1.0;
    *out_mid = mid;
    *out_side = side;
}

static void vdi_capture_apply_audio_zoom_s16(struct vdi_capture *c, int16_t *buf,
                                             uint32_t frames, uint32_t ch,
                                             uint32_t sr, uint64_t az_packed) {
    if (!c || !buf || frames == 0u || ch == 0u || ch > 2u || c->is_incall_rec || c->is_voice_comm) return;
    uint32_t level = vdi_az_level(az_packed);
    uint32_t wm = vdi_az_wind_mode(az_packed);
    bool ms_on = (level > 0u);
    bool hpf_on = (wm == VDI_AZ_WIND_FORCE_ON) || (wm == VDI_AZ_WIND_AUTO && ms_on);
    if (!ms_on && !hpf_on) {
        if (c->az_hpf.active) {
            vdi_az_hpf_reset(&c->az_hpf);
        }
        return; /* Bit-exact bypass when AudioZoom & WindNoise HPF are off */
    }
    if (hpf_on) {
        uint32_t eff_sr = vdi_az_clamp_sr(sr);
        if (!c->az_hpf.active || c->az_hpf.sample_rate != eff_sr) {
            vdi_az_hpf_recalc(&c->az_hpf, eff_sr);
        }
    } else if (c->az_hpf.active) {
        vdi_az_hpf_reset(&c->az_hpf);
    }

    double mid_g = 1.0;
    double side_g = 1.0;
    if (ms_on) {
        vdi_az_compute_gains(az_packed, &mid_g, &side_g);
    }

    if (ch == 2u) {
        for (uint32_t f = 0u; f < frames; f++) {
            double l = (double)buf[f * 2u];
            double r = (double)buf[f * 2u + 1u];
            if (hpf_on) {
                l = vdi_az_hpf_step(&c->az_hpf, 0u, l);
                r = vdi_az_hpf_step(&c->az_hpf, 1u, r);
            }
            if (ms_on) {
                double m = 0.5 * (l + r);
                double s = 0.5 * (l - r);
                l = m * mid_g + s * side_g;
                r = m * mid_g - s * side_g;
            }
            buf[f * 2u] = vdi_double_to_s16_sat(l);
            buf[f * 2u + 1u] = vdi_double_to_s16_sat(r);
        }
    } else {
        for (uint32_t f = 0u; f < frames; f++) {
            double x = (double)buf[f];
            if (hpf_on) {
                x = vdi_az_hpf_step(&c->az_hpf, 0u, x);
            }
            if (ms_on) {
                x *= mid_g;
            }
            buf[f] = vdi_double_to_s16_sat(x);
        }
    }
}

static bool handle_audio_zoom_param_locked(struct vdi_adapter *a, const char *condition,
                                           const char *value, uint64_t *out_new_packed,
                                           bool *out_need_back_mic, bool *out_zoom_activate_req) {
    if (!a || !value) return false;
    uint64_t cur = __atomic_load_n(&a->audio_zoom_atomic, __ATOMIC_ACQUIRE);
    uint64_t nxt = cur;
    bool zoom_act = false;
    if (!vdi_parse_audio_zoom_params(condition, value, cur, &nxt, &zoom_act)) {
        return false;
    }
    __atomic_store_n(&a->audio_zoom_atomic, nxt, __ATOMIC_RELEASE);
    a->audio_zoom_ack_count++;
    if (out_new_packed) *out_new_packed = nxt;
    if (out_zoom_activate_req) *out_zoom_activate_req = zoom_act;
    if (out_need_back_mic) {
        bool turning_on = (vdi_az_level(cur) == 0u && vdi_az_level(nxt) > 0u);
        bool ext_mic = a->has_explicit_in_route &&
                       (a->explicit_in_route == DIJUN_AUDIO_ROUTE_HEADSET_MIC ||
                        a->explicit_in_route == DIJUN_AUDIO_ROUTE_USB_MIC ||
                        a->explicit_in_route == DIJUN_AUDIO_ROUTE_BT_SCO_MIC);
        bool in_call = a->explicit_in_call ||
                       (a->explicit_call_mode == DIJUN_AUDIO_MODE_IN_CALL) ||
                       (a->explicit_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        *out_need_back_mic = (turning_on && a->active_captures > 0u && !ext_mic && !in_call);
    }
    return true;
}

static int32_t render_add_audio_effect(struct IAudioRenderVdi *self, uint64_t effectid) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        r->adapter->hvs_bypass = true;
        r->adapter->effect_param_ack_count++;
        bool do_log = (r->adapter->effect_param_ack_count <= 16u);
        pthread_mutex_unlock(&r->adapter->lock);
        if (do_log) {
            vdi_diag_logf("RenderAddAudioEffect effectid=%llu -> hvs_bypass=1 rc=0",
                          (unsigned long long)effectid);
        }
    }
    return 0;
}

static int32_t render_remove_audio_effect(struct IAudioRenderVdi *self, uint64_t effectid) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        r->adapter->hvs_bypass = true;
        pthread_mutex_unlock(&r->adapter->lock);
    }
    (void)effectid;
    return 0;
}

static int render_reconcile_backend_for_route_locked(struct vdi_render *r, uint32_t prev_route) {
    if (!r) return -EINVAL;
    /* R3.5.7-C (R2 P0-1): Sample Native/DoP DSD flags from BOTH open_req and live ring->stream_flags
     * BEFORE mutating open_req.stream_flags or unmapping r->ring in render_close_backend_locked(). */
    uint32_t old_ring_flags = r->ring
                                  ? __atomic_load_n(&r->ring->stream_flags, __ATOMIC_ACQUIRE)
                                  : 0u;
    uint32_t dsd_bits = (r->open_req.stream_flags | old_ring_flags) &
                        (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD);
    bool is_dsd = (dsd_bits != 0u);
    if (is_dsd) {
        r->open_req.stream_flags |= dsd_bits;
        if (r->last_route_id != DIJUN_AUDIO_ROUTE_USB_HEADSET) {
            r->open_req.initial_route = r->last_route_id;
            render_mmap_stop_begin_locked(r);
            if (r->stream_id != 0u) {
                (void)render_close_backend_locked(r);
            }
            r->running = false;
            r->paused = false;
            render_mmap_stop_end_locked(r);
            /* Fail-closed: NEVER reopen Native/DoP DSD onto card0 speaker/earpiece/DP PCM. */
            return -ENODEV;
        }
    }
    if (r->stream_id == 0u) {
        vdi_sync_render_usb_open_flags_locked(r, r->last_route_id);
        return 0;
    }
    bool involves_special = (prev_route == DIJUN_AUDIO_ROUTE_DP_AUX ||
                             r->last_route_id == DIJUN_AUDIO_ROUTE_DP_AUX ||
                             prev_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                             r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                             (r->open_req.stream_flags &
                              (DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_DP_BIT_EXACT)) != 0u);
    if (!involves_special) {
        r->open_req.initial_route = r->last_route_id;
        return 0;
    }
    unsigned sb = format_sample_bytes(r->attrs.format);
    if (sb == 0u) sb = 2u;
    bool new_dp_native = (r->last_route_id == DIJUN_AUDIO_ROUTE_DP_AUX) &&
                         (r->attrs.channelCount >= 1u && r->attrs.channelCount <= 8u);
    uint32_t new_bch = vdi_backend_channels_for_route(r->attrs.channelCount, r->last_route_id);
    bool new_downmix = (!new_dp_native) && (r->attrs.channelCount > 2u);
    bool new_mch = (r->attrs.type == AUDIO_VDI_MULTI_CHANNEL) || (r->attrs.channelCount > 2u);
    uint32_t new_bw = new_downmix
                          ? 16u
                          : ((r->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT)
                                 ? ((r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET || new_dp_native) ? 32u : 16u)
                                 : (sb * 8u));
    uint32_t new_flags = new_mch
                             ? DIJUN_AUDIO_FLAG_MULTICHANNEL
                             : ((r->attrs.type == AUDIO_VDI_MMAP_NOIRQ)
                                    ? DIJUN_AUDIO_FLAG_LOW_LATENCY
                                    : DIJUN_AUDIO_FLAG_PRIMARY);
    new_flags |= DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP | dsd_bits;
    if (r->last_route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET && !new_downmix) {
        new_flags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    } else if (new_dp_native) {
        new_flags |= DIJUN_AUDIO_FLAG_DP_BIT_EXACT;
    }
    bool backend_changed = (r->open_req.channels != new_bch) ||
                           (r->open_req.bit_width != new_bw) ||
                           (r->open_req.stream_flags != new_flags);
    r->backend_channels = new_bch;
    r->downmix_active = new_downmix;
    r->open_req.channels = new_bch;
    r->open_req.bit_width = new_bw;
    r->open_req.stream_flags = new_flags;
    r->open_req.initial_route = r->last_route_id;
    if (!backend_changed) {
        return 0;
    }
    bool was_running = r->running;
    /* Stop active mmap worker thread cleanly BEFORE munmap(shm_ring) in close_backend! */
    render_mmap_stop_begin_locked(r);
    if (r->stream_id != 0u) {
        (void)render_close_backend_locked(r);
    }
    r->running = false;
    r->paused = false;
    render_mmap_stop_end_locked(r);
    return was_running
               ? render_start_ex_locked(r, false, !is_dsd)
               : render_ensure_backend_ex_locked(r, false, !is_dsd);
}

static int32_t render_set_extra_params(struct IAudioRenderVdi *self, const char *keyValueList) {
    if (!self || !keyValueList) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    uint32_t raw_route = 0u;
    if (parse_extra_route_value(keyValueList, &raw_route)) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        uint32_t cmode = DIJUN_AUDIO_MODE_NORMAL;
        bool in_call_state = false;
        if (r->adapter) {
            pthread_mutex_lock(&r->adapter->lock);
            in_call_state = vdi_adapter_is_in_call_locked(r->adapter);
            cmode = vdi_adapter_effective_call_mode_locked(r->adapter);
            pthread_mutex_unlock(&r->adapter->lock);
        }
        pthread_mutex_lock(&r->lock);
        if (r->call_mode_known &&
            (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
             r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION)) {
            in_call_state = true;
            cmode = r->last_call_mode;
        } else if (in_call_state && cmode == DIJUN_AUDIO_MODE_NORMAL) {
            cmode = DIJUN_AUDIO_MODE_IN_CALL;
        }
        uint32_t target_route = vdi_resolve_pnp_out_route(
            raw_route, in_call_state, in_call_state,
            in_call_state && (raw_route == DIJUN_AUDIO_ROUTE_SPEAKER), &pnp);
        bool pnp_preserved = (raw_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
                              target_route != DIJUN_AUDIO_ROUTE_SPEAKER);
        uint32_t prev_route = r->last_route_id;
        struct dijun_audio_route_req rreq = {
            .route_id = target_route,
            .call_mode = cmode,
        };
        int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            if (prev_route != target_route) {
                dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
            }
            r->last_route_id = target_route;
            rc = render_reconcile_backend_for_route_locked(r, prev_route);
        }
        uint32_t sid = r->stream_id;
        struct vdi_vol_log_snap vlogs[2];
        size_t nvlogs = 0u;
        vdi_pending_vol_log_drain_locked(r, vlogs, &nvlogs);
        pthread_mutex_unlock(&r->lock);
        vdi_vol_log_emit_batch(vlogs, nvlogs);
        if (r->adapter) {
            uint64_t now_ms = vdi_now_mono_ms();
            pthread_mutex_lock(&r->adapter->lock);
            if (pnp_preserved) {
                r->adapter->has_explicit_out_route = false;
                r->adapter->explicit_out_in_call = false;
            } else {
                r->adapter->has_explicit_out_route = true;
                r->adapter->explicit_out_route = target_route;
                r->adapter->explicit_out_in_call = vdi_adapter_is_in_call_locked(r->adapter) || in_call_state;
            }
            if (rc == 0) {
                r->adapter->rpc_out_route_known = true;
                r->adapter->rpc_last_out_route = target_route;
                r->adapter->rpc_last_out_cmode = cmode;
                r->adapter->rpc_out_pnp_seq = pnp.seq;
                r->adapter->rpc_out_mono_ms = now_ms;
            }
            pthread_mutex_unlock(&r->adapter->lock);
        }
        vdi_diag_logf("RenderSetExtraParams sid=%u kv=%s raw=%u route=%u pnp_keep=%d cmode=%u rc=%d",
                      sid, keyValueList, raw_route, target_route, pnp_preserved ? 1 : 0, cmode, rc);
        return rc;
    }
    if (r->adapter) {
        bool do_log = false;
        pthread_mutex_lock(&r->adapter->lock);
        int prof_rc = handle_dijun_profile_extra_locked(r->adapter, keyValueList);
        if (prof_rc < 0) {
            pthread_mutex_unlock(&r->adapter->lock);
            return prof_rc;
        }
        bool handled = (prof_rc == 0) && handle_hvs_effect_param_locked(
            r->adapter, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, NULL, keyValueList, &do_log);
        int32_t eff_t = r->adapter->last_effect_type;
        int32_t hvs_t = r->adapter->last_hvs_type;
        int32_t sdt = r->adapter->last_spatial_device_type;
        int32_t rmode = r->adapter->last_room_mode;
        uint32_t sd0 = r->adapter->spatial_dev0_bypass_count;
        pthread_mutex_unlock(&r->adapter->lock);
        if (handled && do_log) {
            vdi_diag_logf("RenderSetExtraParams effect_bypass kv=%s eff=%d hvs=%d sdt=%d rmode=%d sd0=%u bypass=1 rc=0",
                          keyValueList, eff_t, hvs_t, sdt, rmode, sd0);
        }
    }
    return 0;
}

static int32_t render_get_extra_params(struct IAudioRenderVdi *self, char *keyValueList, uint32_t listLenth) {
    if (!self || !keyValueList || listLenth == 0) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    struct vdi_pnp_state_info pnp;
    read_pnp_state_ex(&pnp);
    uint32_t rt = 0;
    bool in_call = false;
    if (r->adapter) {
        pthread_mutex_lock(&r->adapter->lock);
        in_call = vdi_adapter_is_in_call_locked(r->adapter);
        if (r->adapter->has_explicit_out_route) rt = r->adapter->explicit_out_route;
        pthread_mutex_unlock(&r->adapter->lock);
    }
    if (rt == 0) {
        pthread_mutex_lock(&r->lock);
        rt = r->last_route_id;
        if (r->call_mode_known &&
            (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
             r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION)) {
            in_call = true;
        }
        pthread_mutex_unlock(&r->lock);
    }
    if (vdi_is_pnp_headset_route(rt) && pnp.seq > 0ull && !pnp.active &&
        (!r->adapter || !r->adapter->is_usb_adapter)) {
        rt = in_call ? DIJUN_AUDIO_ROUTE_EARPIECE : DIJUN_AUDIO_ROUTE_SPEAKER;
    }
    uint32_t pin = route_id_to_out_pin(rt);
    snprintf(keyValueList, listLenth, "attr-route=%u;", pin);
    return 0;
}

static int32_t render_select_scene(struct IAudioRenderVdi *self,
                                   const struct AudioSceneDescriptorVdi *scene) {
    if (!self || !scene) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    uint32_t target_mode = DIJUN_AUDIO_MODE_NORMAL;
    if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_CALL) {
        target_mode = DIJUN_AUDIO_MODE_IN_CALL;
    } else if (scene->scene.id == (uint32_t)AUDIO_VDI_IN_COMMUNICATION ||
               scene->scene.id == (uint32_t)AUDIO_VDI_MMAP_VOIP) {
        target_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
    }
    bool is_voice_scene = (target_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                           target_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
    bool has_exp_out = false;
    bool exp_in_call = false;
    bool adp_in_call = false;
    bool adp_explicit_in_call = false;
    uint32_t adp_explicit_cmode = DIJUN_AUDIO_MODE_NORMAL;
    uint32_t exp_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    bool rpc_out_known = false;
    uint32_t rpc_out_route = 0u;
    uint32_t rpc_out_cmode = DIJUN_AUDIO_MODE_NORMAL;
    uint64_t rpc_out_seq = 0ull;
    uint64_t rpc_out_ts = 0ull;
    bool rpc_mode_known = false;
    uint32_t rpc_mode_val = DIJUN_AUDIO_MODE_NORMAL;
    struct vdi_pnp_state_info pnp_now;
    read_pnp_state_ex(&pnp_now);
    uint64_t now_ms = vdi_now_mono_ms();
    if (r->adapter) {
        __atomic_store_n(&r->adapter->call_state_touched_atomic, 1u, __ATOMIC_RELEASE);
        pthread_mutex_lock(&r->adapter->lock);
        has_exp_out = r->adapter->has_explicit_out_route;
        exp_in_call = r->adapter->explicit_out_in_call;
        adp_in_call = vdi_adapter_is_in_call_locked(r->adapter);
        adp_explicit_in_call = r->adapter->explicit_in_call;
        adp_explicit_cmode = r->adapter->explicit_call_mode;
        exp_out_route = r->adapter->explicit_out_route;
        rpc_out_known = r->adapter->rpc_out_route_known;
        rpc_out_route = r->adapter->rpc_last_out_route;
        rpc_out_cmode = r->adapter->rpc_last_out_cmode;
        rpc_out_seq = r->adapter->rpc_out_pnp_seq;
        rpc_out_ts = r->adapter->rpc_out_mono_ms;
        rpc_mode_known = r->adapter->rpc_call_mode_known;
        rpc_mode_val = r->adapter->rpc_last_call_mode;
        pthread_mutex_unlock(&r->adapter->lock);
    }

    pthread_mutex_lock(&r->lock);
    bool stream_was_in_voice =
        (r->call_mode_known &&
         (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
          r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION)) ||
        (r->attrs.type == AUDIO_VDI_IN_CALL ||
         r->attrs.type == AUDIO_VDI_IN_COMMUNICATION ||
         r->attrs.type == AUDIO_VDI_MMAP_VOIP);
    bool active_cellular_call = adp_explicit_in_call &&
                                (adp_explicit_cmode == DIJUN_AUDIO_MODE_IN_CALL);
    if (!is_voice_scene && !stream_was_in_voice && active_cellular_call) {
        /* R3.5.7-H (R2 P0-1): Background music or newly created notification render streams
         * MUST NOT hijack active cellular call routing (EARPIECE) or send SET_CALL_MODE(NORMAL)
         * when OHOS calls SelectScene(IN_MEDIA, SPEAKER) during an active cellular voice call. */
        uint32_t keep_rt = has_exp_out ? exp_out_route
                                       : vdi_resolve_pnp_out_route(0u, true, true, false, &pnp_now);
        r->last_route_id = keep_rt;
        uint32_t sid_bg = r->stream_id;
        pthread_mutex_unlock(&r->lock);
        vdi_diag_logf("SelectScene bg_media_isolated sid=%u scene_id=%u pins=0x%x keep_call_route=%u rc=0",
                      sid_bg, (unsigned)scene->scene.id, (unsigned)scene->desc.pins, keep_rt);
        return 0;
    }
    bool is_placeholder = (scene->desc.desc != NULL && strcmp(scene->desc.desc, "placeholder") == 0);
    uint32_t eff_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    bool preserve_exp_out = false;
    bool pnp_keep = false;
    bool exp_headset_valid = (!vdi_is_pnp_headset_route(exp_out_route) ||
                              pnp_now.active || pnp_now.seq == 0ull);

    if (is_placeholder && has_exp_out && exp_out_route != DIJUN_AUDIO_ROUTE_SPEAKER &&
        exp_headset_valid) {
        eff_route = exp_out_route;
        preserve_exp_out = true;
    } else if ((uint32_t)scene->desc.pins != 0u) {
        uint32_t req_rt = out_pin_to_route_id(scene->desc.pins);
        bool pnp_hs_now = (pnp_now.active && vdi_is_pnp_headset_route(pnp_now.out_route));
        bool already_in_voice = adp_in_call ||
                                (r->call_mode_known &&
                                 (r->last_call_mode == DIJUN_AUDIO_MODE_IN_CALL ||
                                  r->last_call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION));
        bool mid_call_explicit_spk = already_in_voice && !pnp_hs_now &&
                                     (r->last_route_id == DIJUN_AUDIO_ROUTE_EARPIECE ||
                                      (has_exp_out && exp_out_route == DIJUN_AUDIO_ROUTE_EARPIECE));
        bool call_spk_override = is_voice_scene && (req_rt == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                                 ((has_exp_out && exp_in_call && exp_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) ||
                                  mid_call_explicit_spk);
        eff_route = vdi_resolve_pnp_out_route(req_rt, is_voice_scene,
                                              is_voice_scene && (exp_in_call || adp_in_call),
                                              call_spk_override, &pnp_now);
        pnp_keep = (req_rt == DIJUN_AUDIO_ROUTE_SPEAKER && vdi_is_pnp_headset_route(eff_route));
    } else if (is_voice_scene) {
        if (has_exp_out && (exp_in_call || exp_out_route != DIJUN_AUDIO_ROUTE_SPEAKER) &&
            exp_headset_valid) {
            eff_route = exp_out_route;
        } else {
            eff_route = vdi_resolve_pnp_out_route(0u, true, exp_in_call, false, &pnp_now);
            pnp_keep = vdi_is_pnp_headset_route(eff_route);
        }
    } else {
        if (has_exp_out && exp_out_route != DIJUN_AUDIO_ROUTE_SPEAKER &&
            !vdi_is_pnp_headset_route(exp_out_route)) {
            eff_route = exp_out_route;
        } else {
            eff_route = vdi_resolve_pnp_out_route(DIJUN_AUDIO_ROUTE_SPEAKER, false, false, false, &pnp_now);
            pnp_keep = vdi_is_pnp_headset_route(eff_route);
        }
    }

    struct dijun_audio_route_req rreq = {
        .route_id = eff_route,
        .call_mode = target_mode,
    };
    uint32_t sid = r->stream_id;
    uint32_t prev_route = r->last_route_id;
    bool prev_mode_known = r->call_mode_known;
    uint32_t prev_mode = r->last_call_mode;
    int rc = 0;
    bool sent_route_rpc = false;
    bool sent_mode_rpc = false;
    if (!preserve_exp_out) {
        bool need_route_rpc = !(rpc_out_known && rpc_out_route == eff_route &&
                                rpc_out_cmode == target_mode &&
                                rpc_out_seq == pnp_now.seq &&
                                now_ms >= rpc_out_ts &&
                                (now_ms - rpc_out_ts) <= DIJUN_VDI_ROUTE_DEDUP_WINDOW_MS &&
                                r->last_route_id == eff_route);
        if (need_route_rpc) {
            rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                        &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
            if (rc == 0) {
                r->last_route_id = eff_route;
                sent_route_rpc = true;
            }
        } else {
            r->last_route_id = eff_route;
        }
    }
    bool need_mode_rpc = (!r->call_mode_known || r->last_call_mode != target_mode) &&
                         !(rpc_mode_known && rpc_mode_val == target_mode);
    if (rc == 0 && need_mode_rpc) {
        rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                    &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL);
        if (rc == 0) {
            r->call_mode_known = true;
            r->last_call_mode = target_mode;
            sent_mode_rpc = true;
        }
    } else if (rc == 0 && rpc_mode_known && rpc_mode_val == target_mode) {
        r->call_mode_known = true;
        r->last_call_mode = target_mode;
    }
    if (rc == 0) {
        if (r->stream_id == 0u || r->last_route_id != prev_route ||
            r->open_req.initial_route != r->last_route_id) {
            rc = render_reconcile_backend_for_route_locked(r, prev_route);
        }
        if (rc == 0 &&
            (r->last_route_id != prev_route || !prev_mode_known || r->last_call_mode != prev_mode)) {
            dijun_spk_dsp_reset(&r->spk_dsp, r->attrs.sampleRate, r->backend_channels);
        }
    }
    pthread_mutex_unlock(&r->lock);

    if (rc == 0 && r->adapter && !preserve_exp_out) {
        pthread_mutex_lock(&r->adapter->lock);
        vdi_adapter_set_explicit_in_call_locked(r->adapter, is_voice_scene);
        vdi_adapter_set_explicit_call_mode_locked(r->adapter, target_mode);
        if (pnp_keep) {
            r->adapter->has_explicit_out_route = false;
            r->adapter->explicit_out_in_call = false;
        } else {
            r->adapter->has_explicit_out_route = true;
            r->adapter->explicit_out_route = eff_route;
            r->adapter->explicit_out_in_call = is_voice_scene;
        }
        if (sent_route_rpc) {
            r->adapter->rpc_out_route_known = true;
            r->adapter->rpc_last_out_route = eff_route;
            r->adapter->rpc_last_out_cmode = target_mode;
            r->adapter->rpc_out_pnp_seq = pnp_now.seq;
            r->adapter->rpc_out_mono_ms = now_ms;
        }
        if (sent_mode_rpc) {
            r->adapter->rpc_call_mode_known = true;
            r->adapter->rpc_last_call_mode = target_mode;
            bool sidecar_applied_route = (target_mode == DIJUN_AUDIO_MODE_IN_CALL &&
                                          eff_route >= DIJUN_AUDIO_ROUTE_SPEAKER &&
                                          eff_route < DIJUN_AUDIO_ROUTE_DP_AUX &&
                                          eff_route != DIJUN_AUDIO_ROUTE_USB_HEADSET &&
                                          prev_route != DIJUN_AUDIO_ROUTE_USB_HEADSET);
            if (sidecar_applied_route) {
                r->adapter->rpc_out_route_known = true;
                r->adapter->rpc_last_out_route = eff_route;
                r->adapter->rpc_last_out_cmode = target_mode;
                r->adapter->rpc_out_pnp_seq = pnp_now.seq;
                r->adapter->rpc_out_mono_ms = now_ms;
            } else {
                r->adapter->rpc_out_route_known = false;
            }
            r->adapter->rpc_in_route_known = false;
        }
        pthread_mutex_unlock(&r->adapter->lock);
    }

    vdi_diag_logf("SelectScene sid=%u scene_id=%u pins=0x%x route=%u target_mode=%u preserved_exp=%d rc=%d",
                  sid, (unsigned)scene->scene.id, (unsigned)scene->desc.pins,
                  rreq.route_id, target_mode, (int)preserve_exp_out, rc);
    return rc;
}

static int32_t render_reg_callback(struct IAudioRenderVdi *self, RenderCallbackVdi audioCallback, void *cookie) {
    if (!self) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    r->reg_cb = audioCallback;
    r->reg_cb_cookie = cookie;
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_req_mmap_buffer(struct IAudioRenderVdi *self, int32_t reqSize,
                                      struct AudioMmapBufferDescriptorVdi *desc) {
    if (!self || !desc) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    pthread_mutex_lock(&r->lock);
    uint32_t sr = (r->attrs.sampleRate >= 8000u) ? r->attrs.sampleRate : 48000u;
    unsigned sb = format_sample_bytes(r->attrs.format);
    if (sb == 0) sb = 2u;
    uint32_t ch = (r->attrs.channelCount >= 1u && r->attrs.channelCount <= DIJUN_VDI_MAX_CHANNELS)
                      ? r->attrs.channelCount
                      : 2u;
    uint32_t bpf = ch * sb;
    uint32_t xfer = sr / 200u; /* 5 ms fast period (240 frames @ 48 kHz) */
    if (xfer < 40u) xfer = 40u;
    uint32_t total = (reqSize > 0) ? (uint32_t)reqSize : (xfer * 8u);
    if (total < xfer * 4u) total = xfer * 4u;
    if ((total % xfer) != 0u) total = ((total + xfer - 1u) / xfer) * xfer;
    if (total > 65536u) total = 65536u;
    size_t map_sz = (size_t)total * bpf;

    /* Prev-2 P1-09: NEVER munmap or mutate mmap geometry while worker thread is RUNNING or STOPPING */
    if (r->mmap_state != VDI_MMAP_IDLE || r->mmap_thread_alive) {
        pthread_mutex_unlock(&r->lock);
        return -EBUSY;
    }

    if (!r->mmap_addr || r->mmap_bytes < map_sz) {
        if (r->mmap_addr && r->mmap_bytes > 0) {
            munmap(r->mmap_addr, r->mmap_bytes);
            r->mmap_addr = NULL;
        }
        if (r->mmap_fd >= 0) {
            close(r->mmap_fd);
            r->mmap_fd = -1;
        }
        int mfd = memfd_create("dijun_vdi_ren_mmap", MFD_CLOEXEC);
        if (mfd < 0) {
            int e = -errno;
            pthread_mutex_unlock(&r->lock);
            return e;
        }
        if (ftruncate(mfd, (off_t)map_sz) != 0) {
            int e = -errno;
            close(mfd);
            pthread_mutex_unlock(&r->lock);
            return e;
        }
        void *addr = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (addr == MAP_FAILED) {
            int e = -errno;
            close(mfd);
            pthread_mutex_unlock(&r->lock);
            return e;
        }
        r->mmap_fd = mfd;
        r->mmap_addr = (uint8_t *)addr;
        r->mmap_bytes = map_sz;
    }
    r->mmap_total_frames = total;
    r->mmap_xfer_frames = xfer;
    __atomic_store_n(&r->mmap_frames_atomic, 0ull, __ATOMIC_RELEASE);

    /* AudioRenderReqMmapBufferVdi takes ownership of desc->memoryFd without dup() */
    int dup_fd = fcntl(r->mmap_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        int e = -errno;
        pthread_mutex_unlock(&r->lock);
        return e;
    }
    memset(desc, 0, sizeof(*desc));
    desc->memoryAddress = (int8_t *)r->mmap_addr;
    desc->memoryAddressLen = (uint32_t)r->mmap_bytes;
    desc->memoryFd = dup_fd;
    desc->totalBufferFrames = (int32_t)total;
    desc->transferFrameSize = (int32_t)xfer;
    desc->isShareable = 1;
    desc->offset = 0u;
    desc->filePath = "";
    desc->syncInfoSize = 0u;
    if (r->running && !r->paused) {
        render_mmap_maybe_start_locked(r);
    }
    pthread_mutex_unlock(&r->lock);
    return 0;
}

static int32_t render_get_mmap_pos(struct IAudioRenderVdi *self, uint64_t *frames,
                                   struct AudioTimeStampVdi *ts) {
    if (!self || !frames || !ts) return -EINVAL;
    struct vdi_render *r = (struct vdi_render *)self;
    uint64_t mf = __atomic_load_n(&r->mmap_frames_atomic, __ATOMIC_ACQUIRE);
    uint64_t fw = __atomic_load_n(&r->frames_written_atomic, __ATOMIC_ACQUIRE);
    *frames = (mf > fw) ? mf : fw;
    struct timespec mono = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &mono) == 0) {
        ts->tvSec = (int64_t)mono.tv_sec;
        ts->tvNSec = (int64_t)mono.tv_nsec;
    } else {
        uint32_t sr32 = __atomic_load_n(&r->sample_rate_atomic, __ATOMIC_ACQUIRE);
        uint64_t sr = (sr32 >= 8000u) ? (uint64_t)sr32 : 48000ull;
        ts->tvSec = (int64_t)(*frames / sr);
        ts->tvNSec = (int64_t)(((*frames % sr) * 1000000000ull) / sr);
    }
    return 0;
}

/* ---------------- IAudioCaptureVdi Methods ---------------- */

static int32_t capture_frame(struct IAudioCaptureVdi *self, int8_t *frame,
                             uint32_t *frameLen, uint64_t *replyBytes);

static void *capture_mmap_worker(void *arg) {
    struct vdi_capture *c = (struct vdi_capture *)arg;
    pthread_mutex_lock(&c->lock);
    uint32_t total_f = c->mmap_total_frames;
    uint32_t xfer_f = c->mmap_xfer_frames;
    uint32_t sr = (c->attrs.sampleRate >= 8000u) ? c->attrs.sampleRate : 48000u;
    unsigned sb = format_sample_bytes(c->attrs.format);
    if (sb == 0) sb = 2u;
    uint32_t bpf = c->attrs.channelCount * sb;
    uint8_t *base = c->mmap_addr;
    pthread_mutex_unlock(&c->lock);

    if (!base || total_f == 0u || xfer_f == 0u || bpf == 0u) return NULL;
    uint64_t sleep_ns = ((uint64_t)xfer_f * 1000000000ull) / (uint64_t)sr;
    if (sleep_ns < 1000000ull) sleep_ns = 5000000ull;

    while (__atomic_load_n(&c->mmap_stop_atomic, __ATOMIC_ACQUIRE) == 0u) {
        uint64_t cur = __atomic_load_n(&c->mmap_frames_atomic, __ATOMIC_ACQUIRE);
        uint32_t idx = (uint32_t)(cur % (uint64_t)total_f);
        uint32_t first = total_f - idx;
        if (first > xfer_f) first = xfer_f;
        uint32_t flen1 = first * bpf;
        uint64_t rep1 = 0;
        uint64_t got_f = 0;
        int rc1 = capture_frame(&c->api, (int8_t *)(base + (size_t)idx * bpf), &flen1, &rep1);
        if (rc1 == 0) {
            got_f += (uint64_t)(rep1 / bpf);
            if (first < xfer_f && (rep1 / bpf) == first &&
                __atomic_load_n(&c->mmap_stop_atomic, __ATOMIC_ACQUIRE) == 0u) {
                uint32_t flen2 = (xfer_f - first) * bpf;
                uint64_t rep2 = 0;
                int rc2 = capture_frame(&c->api, (int8_t *)base, &flen2, &rep2);
                if (rc2 == 0) {
                    got_f += (uint64_t)(rep2 / bpf);
                }
            }
        }
        if (got_f > 0u) {
            __atomic_store_n(&c->mmap_frames_atomic, cur + got_f, __ATOMIC_RELEASE);
        }
        struct timespec req_ts = {
            .tv_sec = (time_t)(sleep_ns / 1000000000ull),
            .tv_nsec = (long)(sleep_ns % 1000000000ull),
        };
        nanosleep(&req_ts, NULL);
    }
    return NULL;
}

static void capture_mmap_maybe_start_locked(struct vdi_capture *c) {
    if (!c || !c->mmap_addr) return;
    /* Prev-2 P1-10: forbid concurrent start while previous worker is RUNNING or STOPPING */
    if (c->mmap_state != VDI_MMAP_IDLE || c->mmap_thread_alive) return;
    uint32_t next_gen = c->mmap_gen + 1u;
    if (next_gen == 0u) next_gen = 1u;
    c->mmap_gen = next_gen;
    __atomic_store_n(&c->mmap_stop_atomic, 0u, __ATOMIC_RELEASE);
    if (pthread_create(&c->mmap_tid, NULL, capture_mmap_worker, c) == 0) {
        c->mmap_thread_alive = true;
        c->mmap_state = VDI_MMAP_RUNNING;
    }
}

/* P1-10: Keep capture VDI_MMAP_STOPPING continuously held across mmap thread join,
 * STOP_CAPTURE RPC, and state commit so concurrent capture_start/resume/ReqMmapBuffer
 * cannot interleave into an unlocked IDLE window. */
static void capture_mmap_stop_begin_locked(struct vdi_capture *c) {
    if (!c) return;
    while (c->mmap_state == VDI_MMAP_STOPPING) {
        pthread_cond_wait(&c->mmap_state_cv, &c->lock);
    }
    bool need_join = (c->mmap_state == VDI_MMAP_RUNNING && c->mmap_thread_alive);
    pthread_t tid = c->mmap_tid;
    c->mmap_state = VDI_MMAP_STOPPING;
    __atomic_store_n(&c->stopping_atomic, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&c->mmap_stop_atomic, 1u, __ATOMIC_RELEASE);
    if (need_join) {
        pthread_mutex_unlock(&c->lock);
        (void)pthread_join(tid, NULL);
        pthread_mutex_lock(&c->lock);
        c->mmap_thread_alive = false;
    }
}

static void capture_mmap_stop_end_locked(struct vdi_capture *c, bool keep_stopping_flag) {
    if (!c) return;
    c->mmap_state = VDI_MMAP_IDLE;
    if (!keep_stopping_flag) {
        __atomic_store_n(&c->stopping_atomic, 0u, __ATOMIC_RELEASE);
    }
    pthread_cond_broadcast(&c->mmap_state_cv);
}

static void capture_drain_ring_locked(struct vdi_capture *c) {
    if (!c) return;
    if (c->ring) {
        uint64_t wr = __atomic_load_n(&c->ring->write_frames, __ATOMIC_ACQUIRE);
        __atomic_store_n(&c->ring->read_frames, wr, __ATOMIC_RELEASE);
    }
    vdi_az_hpf_reset(&c->az_hpf);
}

static int capture_ctl(struct vdi_capture *c, uint16_t op, uint32_t arg) {
    struct dijun_audio_stream_cmd cmd = { .stream_id = c->stream_id, .arg_u32 = arg };
    pthread_mutex_lock(&c->rpc_lock);
    int rc = sc_rpc_timed(c->sock_fd, &c->req_seq, op, &cmd, sizeof(cmd),
                          NULL, 0, NULL, NULL, 0, NULL, vdi_capture_rpc_timeout_ms());
    pthread_mutex_unlock(&c->rpc_lock);
    return rc;
}

static int32_t capture_start(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    if (c->mmap_state == VDI_MMAP_STOPPING) {
        pthread_mutex_unlock(&c->lock);
        return -EBUSY;
    }
    __atomic_store_n(&c->stopping_atomic, 0u, __ATOMIC_RELEASE);
    capture_drain_ring_locked(c);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_START_CAPTURE, 0);
    if (rc == 0) {
        c->cap_epoch++;
        if (c->cap_epoch == 0u) c->cap_epoch = 1u;
        capture_drain_ring_locked(c);
        c->running = true;
        c->paused = false;
        c->state_uncertain = false;
        capture_mmap_maybe_start_locked(c);
    } else if (rc == -ETIMEDOUT) {
        c->state_uncertain = true;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_stop(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    capture_mmap_stop_begin_locked(c);
    bool prev_running = c->running;
    bool prev_paused = c->paused;
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_STOP_CAPTURE, 0);
    if (rc == 0) {
        c->cap_epoch++;
        if (c->cap_epoch == 0u) c->cap_epoch = 1u;
        c->running = false;
        c->paused = false;
        c->state_uncertain = false;
        capture_drain_ring_locked(c);
        capture_mmap_stop_end_locked(c, true);
    } else if (rc == -ETIMEDOUT) {
        c->state_uncertain = true;
        c->running = prev_running;
        c->paused = prev_paused;
        capture_mmap_stop_end_locked(c, !prev_running);
    } else {
        c->running = prev_running;
        c->paused = prev_paused;
        capture_mmap_stop_end_locked(c, !prev_running);
        if (prev_running) {
            capture_mmap_maybe_start_locked(c);
        }
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_set_mute(struct IAudioCaptureVdi *self, bool mute) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_SET_MIC_MUTE, mute ? 1u : 0u);
    if (rc == 0) c->muted = mute;
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_get_mute(struct IAudioCaptureVdi *self, bool *mute) {
    if (!self || !mute) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t m = 0;
    pthread_mutex_lock(&c->rpc_lock);
    int rc = sc_rpc_timed(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_GET_MIC_MUTE,
                          NULL, 0, &m, sizeof(m), NULL, NULL, 0, NULL, vdi_capture_rpc_timeout_ms());
    pthread_mutex_unlock(&c->rpc_lock);
    if (rc == 0) { c->muted = (m != 0); *mute = c->muted; }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static void capture_pack_from_s16(const int16_t *src_s16,
                                  uint32_t frames,
                                  uint32_t backend_ch,
                                  uint32_t out_ch,
                                  enum AudioFormatVdi out_fmt,
                                  float scale,
                                  uint8_t *dst) {
    unsigned out_sb = format_sample_bytes(out_fmt);
    uint32_t out_bpf = out_ch * out_sb;
    bool unity = (scale >= 0.9999f && scale <= 1.0001f);

    if (unity && out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT && backend_ch == out_ch) {
        memcpy(dst, src_s16, (size_t)frames * out_bpf);
        return;
    }

    for (uint32_t f = 0; f < frames; f++) {
        int16_t l = src_s16[f * backend_ch];
        int16_t r = (backend_ch >= 2u) ? src_s16[f * backend_ch + 1u] : l;
        if (!unity) {
            float fl = (float)l * scale;
            float fr = (float)r * scale;
            int32_t il = (int32_t)(fl >= 0.0f ? (fl + 0.5f) : (fl - 0.5f));
            int32_t ir = (int32_t)(fr >= 0.0f ? (fr + 0.5f) : (fr - 0.5f));
            if (il > 32767) il = 32767;
            if (il < -32768) il = -32768;
            if (ir > 32767) ir = 32767;
            if (ir < -32768) ir = -32768;
            l = (int16_t)il;
            r = (int16_t)ir;
        }
        int16_t ch_vals[4] = { l, r, l, r };
        if (out_ch == 1u) ch_vals[0] = (int16_t)(((int32_t)l + (int32_t)r) / 2);

        uint8_t *dfr = dst + (size_t)f * out_bpf;
        for (uint32_t c = 0; c < out_ch && c < 4u; c++) {
            int16_t s = ch_vals[c];
            if (out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) {
                memcpy(dfr + c * 2u, &s, 2u);
            } else if (out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT) {
                uint32_t u24 = (uint32_t)(int32_t)s << 8u;
                dfr[c * 3u + 0u] = (uint8_t)(u24 & 0xFFu);
                dfr[c * 3u + 1u] = (uint8_t)((u24 >> 8u) & 0xFFu);
                dfr[c * 3u + 2u] = (uint8_t)((u24 >> 16u) & 0xFFu);
            } else if (out_fmt == AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT) {
                uint32_t u32 = (uint32_t)(int32_t)s << 16u;
                memcpy(dfr + c * 4u, &u32, 4u);
            } else {
                float fv = (float)s / 32768.0f;
                memcpy(dfr + c * 4u, &fv, 4u);
            }
        }
    }
}

static int32_t capture_frame(struct IAudioCaptureVdi *self, int8_t *frame,
                             uint32_t *frameLen, uint64_t *replyBytes) {
    if (!self || !frame || !frameLen || !replyBytes) return -EINVAL;
    uint32_t cap_bytes = *frameLen;
    *frameLen = 0;
    *replyBytes = 0;

    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    unsigned sb = format_sample_bytes(c->attrs.format);
    uint32_t out_ch = c->attrs.channelCount;
    uint32_t out_bpf = out_ch * sb;
    if (out_bpf == 0 || cap_bytes < out_bpf || (cap_bytes % out_bpf) != 0) {
        pthread_mutex_unlock(&c->lock);
        return -EINVAL;
    }
    uint32_t want_frames = cap_bytes / out_bpf;
    if (!c->running || !c->ring || c->mmap_state == VDI_MMAP_STOPPING ||
        __atomic_load_n(&c->stopping_atomic, __ATOMIC_ACQUIRE) != 0u) {
        pthread_mutex_unlock(&c->lock);
        return -EPIPE;
    }

    struct dijun_audio_shm_ring *ring = c->ring;
    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t rcap = ring->capacity_frames;
    uint32_t ring_ch = c->backend_channels ? c->backend_channels : 2u;
    if (ring_ch > 2u) ring_ch = 2u;
    uint32_t ring_bpf = ring_ch * 2u;
    float scale = c->volume * (c->gain > 0.0f ? c->gain : 1.0f);
    uint64_t az_packed = c->adapter ? __atomic_load_n(&c->adapter->audio_zoom_atomic, __ATOMIC_ACQUIRE) : 0ull;
    int16_t tmp_s16[512 * 2];

    uint32_t got_frames = 0;
    int rc = 0;
    while (got_frames < want_frames) {
        if (!c->running || !c->ring || c->mmap_state == VDI_MMAP_STOPPING ||
            __atomic_load_n(&c->stopping_atomic, __ATOMIC_ACQUIRE) != 0u) {
            capture_drain_ring_locked(c);
            rc = -EPIPE;
            got_frames = 0;
            break;
        }
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
        uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_RELAXED);
        uint32_t avail = (wr > rd) ? (uint32_t)(wr - rd) : 0u;
        if (avail == 0) {
            uint32_t ask = want_frames - got_frames;
            if (ask > rcap) ask = rcap;
            uint32_t my_epoch = c->cap_epoch;
            struct dijun_audio_stream_cmd pcmd = { .stream_id = c->stream_id, .arg_u32 = ask };
            struct dijun_audio_xfer_resp xresp = {0};
            int sfd = c->sock_fd;
            uint32_t *seqp = &c->req_seq;
            pthread_mutex_unlock(&c->lock);
            pthread_mutex_lock(&c->rpc_lock);
            rc = sc_rpc_timed(sfd, seqp, DIJUN_AUDIO_OP_PULL_CAPTURE,
                              &pcmd, sizeof(pcmd), &xresp, sizeof(xresp), NULL, NULL, 0, NULL,
                              vdi_capture_rpc_timeout_ms());
            pthread_mutex_unlock(&c->rpc_lock);
            pthread_mutex_lock(&c->lock);
            if (!c->running || !c->ring || c->mmap_state == VDI_MMAP_STOPPING ||
                __atomic_load_n(&c->stopping_atomic, __ATOMIC_ACQUIRE) != 0u ||
                c->cap_epoch != my_epoch) {
                capture_drain_ring_locked(c);
                rc = -EPIPE;
                got_frames = 0;
                break;
            }
            if (rc != 0) break;
            wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
            rd = __atomic_load_n(&ring->read_frames, __ATOMIC_RELAXED);
            avail = (wr > rd) ? (uint32_t)(wr - rd) : 0u;
            if (avail == 0) break;
        }

        uint32_t chunk = want_frames - got_frames;
        if (chunk > avail) chunk = avail;
        if (chunk > 512u) chunk = 512u;
        uint32_t idx = (uint32_t)(rd & (rcap - 1u));
        uint32_t first = rcap - idx;
        if (first > chunk) first = chunk;

        memcpy(tmp_s16, ring_base + (size_t)idx * ring_bpf, (size_t)first * ring_bpf);
        if (first < chunk) {
            memcpy((uint8_t *)tmp_s16 + (size_t)first * ring_bpf, ring_base,
                   (size_t)(chunk - first) * ring_bpf);
        }
        __atomic_store_n(&ring->read_frames, rd + chunk, __ATOMIC_RELEASE);

        vdi_capture_apply_audio_zoom_s16(c, tmp_s16, chunk, ring_ch, c->attrs.sampleRate, az_packed);
        /* Wave H4 B-11 Track A: lock-free OZO beamformer + WNR + Wiener denoiser (bit-exact when off) */
        if (!c->is_incall_rec && !c->is_voice_comm) {
            b11_cap_rt_poll(c);
            if (c->cap_dsp.ozo.enabled || c->cap_dsp.sea.enabled) {
                dijun_capture_dsp_process_s16(&c->cap_dsp, tmp_s16, chunk, ring_ch);
            }
        }
        uint8_t *dst = (uint8_t *)frame + (size_t)got_frames * out_bpf;
        capture_pack_from_s16(tmp_s16, chunk, ring_ch, out_ch, c->attrs.format, scale, dst);
        got_frames += chunk;
    }

    if (rc == 0) {
        c->frames_read += got_frames;
        *frameLen = got_frames * out_bpf;
        *replyBytes = (uint64_t)got_frames * out_bpf;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_frame_ec(struct IAudioCaptureVdi *self, struct AudioCaptureFrameInfoVdi *info) {
    if (!self || !info || !info->frame) return -EINVAL;
    int32_t rc = capture_frame(self, info->frame, &info->frameLen, &info->replyBytes);
    if (rc == 0 && info->frameEc && info->frameEcLen > 0u) {
        memset(info->frameEc, 0, info->frameEcLen);
        info->replyBytesEc = info->frameEcLen;
    } else if (info) {
        info->replyBytesEc = 0;
    }
    return rc;
}

static int32_t capture_get_pos(struct IAudioCaptureVdi *self, uint64_t *frames, struct AudioTimeStampVdi *ts) {
    if (!self || !frames || !ts) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint64_t sr = (c->attrs.sampleRate >= 8000u) ? (uint64_t)c->attrs.sampleRate : 48000ull;
    *frames = c->frames_read;
    struct timespec mono = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &mono) == 0) {
        ts->tvSec = (int64_t)mono.tv_sec;
        ts->tvNSec = (int64_t)mono.tv_nsec;
    } else {
        ts->tvSec = (int64_t)(c->frames_read / sr);
        ts->tvNSec = (int64_t)(((c->frames_read % sr) * 1000000000ull) / sr);
    }
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_volume(struct IAudioCaptureVdi *self, float volume) {
    if (!self || !(volume >= 0.0f && volume <= 1.0f)) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    c->volume = volume;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_volume(struct IAudioCaptureVdi *self, float *volume) {
    if (!self || !volume) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    *volume = c->volume;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_gain_threshold(struct IAudioCaptureVdi *self, float *min, float *max) {
    if (!self || !min || !max) return -EINVAL;
    *min = 0.0f;
    *max = 15.0f;
    return 0;
}

static int32_t capture_get_gain(struct IAudioCaptureVdi *self, float *gain) {
    if (!self || !gain) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    *gain = c->gain;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_gain(struct IAudioCaptureVdi *self, float gain) {
    if (!self || !(gain >= 0.0f && gain <= 15.0f)) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    c->gain = gain;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_sample_attributes(struct IAudioCaptureVdi *self,
                                             const struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    unsigned sb = format_sample_bytes(attrs->format);
    if (sb == 0 || !sample_rate_supported(attrs->sampleRate, false) ||
        (attrs->channelCount != 1u && attrs->channelCount != 2u && attrs->channelCount != 4u)) {
        return -EINVAL;
    }
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    if (c->attrs.sampleRate != attrs->sampleRate) {
        vdi_az_hpf_reset(&c->az_hpf);
    }
    c->attrs = *attrs;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_current_channel_id(struct IAudioCaptureVdi *self, uint32_t *channelId) {
    if (!self || !channelId) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    *channelId = c->stream_id;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_set_extra_params(struct IAudioCaptureVdi *self, const char *keyValueList) {
    if (!self || !keyValueList) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    bool az_active_req = false;
    if (c->adapter) {
        pthread_mutex_lock(&c->adapter->lock);
        uint64_t az_new = 0ull;
        bool zact = false;
        if (handle_audio_zoom_param_locked(c->adapter, NULL, keyValueList, &az_new, NULL, &zact)) {
            az_active_req = zact;
        }
        pthread_mutex_unlock(&c->adapter->lock);
    }
    pthread_mutex_lock(&c->lock);
    uint32_t target_in = 0u;
    const char *p = strstr(keyValueList, "attr-route=");
    if (p) {
        char *ep = NULL;
        unsigned long v = strtoul(p + 11, &ep, 0);
        if (ep != p + 11 && is_in_pin((enum AudioPortPinVdi)v)) {
            target_in = in_pin_to_route_id((enum AudioPortPinVdi)v);
        }
    } else if (!c->is_incall_rec && !c->is_voice_comm &&
               (az_active_req || vdi_str_icontains(keyValueList, "camcorder"))) {
        uint32_t pnp_in = 0u;
        read_pnp_state_routes(NULL, &pnp_in);
        if (c->last_route_id != DIJUN_AUDIO_ROUTE_HEADSET_MIC &&
            c->last_route_id != DIJUN_AUDIO_ROUTE_USB_MIC &&
            c->last_route_id != DIJUN_AUDIO_ROUTE_BT_SCO_MIC &&
            pnp_in != DIJUN_AUDIO_ROUTE_HEADSET_MIC &&
            pnp_in != DIJUN_AUDIO_ROUTE_USB_MIC &&
            pnp_in != DIJUN_AUDIO_ROUTE_BT_SCO_MIC) {
            target_in = DIJUN_AUDIO_ROUTE_BACK_MIC;
        }
    }
    int rc = 0;
    if (target_in >= DIJUN_AUDIO_ROUTE_BUILTIN_MIC && target_in != c->last_route_id) {
        struct dijun_audio_route_req rreq = { .route_id = target_in, .call_mode = 0u };
        pthread_mutex_lock(&c->rpc_lock);
        rc = sc_rpc_timed(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                          &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL,
                          vdi_capture_rpc_timeout_ms());
        pthread_mutex_unlock(&c->rpc_lock);
        if (rc == 0) c->last_route_id = target_in;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_get_extra_params(struct IAudioCaptureVdi *self, char *keyValueList, uint32_t listLen) {
    if (!self || !keyValueList || listLen == 0) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t rt = c->last_route_id;
    pthread_mutex_unlock(&c->lock);
    uint32_t pin = (uint32_t)PIN_VDI_IN_MIC;
    if (rt == DIJUN_AUDIO_ROUTE_HEADSET_MIC) pin = (uint32_t)PIN_VDI_IN_HS_MIC;
    else if (rt == DIJUN_AUDIO_ROUTE_USB_MIC) pin = (uint32_t)PIN_VDI_IN_USB_HEADSET;
    else if (rt == DIJUN_AUDIO_ROUTE_BT_SCO_MIC) pin = (uint32_t)PIN_VDI_IN_BLUETOOTH_SCO_HEADSET;
    snprintf(keyValueList, listLen, "attr-route=%u;", pin);
    return 0;
}

static int32_t capture_add_audio_effect(struct IAudioCaptureVdi *self, uint64_t effectid) {
    (void)effectid;
    return self ? 0 : -EINVAL;
}

static int32_t capture_remove_audio_effect(struct IAudioCaptureVdi *self, uint64_t effectid) {
    (void)effectid;
    return self ? 0 : -EINVAL;
}

static int32_t capture_dev_dump(struct IAudioCaptureVdi *self, int32_t range, int32_t fd) {
    (void)range;
    (void)fd;
    return self ? 0 : -EINVAL;
}

static int32_t capture_get_frame_size(struct IAudioCaptureVdi *self, uint64_t *size) {
    if (!self || !size) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    unsigned sb = format_sample_bytes(c->attrs.format);
    if (sb == 0) sb = 2u;
    *size = (uint64_t)c->attrs.channelCount * (uint64_t)sb;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_frame_count(struct IAudioCaptureVdi *self, uint64_t *count) {
    if (!self || !count) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t sr = c->attrs.sampleRate ? c->attrs.sampleRate : 48000u;
    /* CAM-AUD-02: 20 ms period (960 frames @ 48kHz) matching HpaeNodeCommon & tinyalsa */
    *count = (uint64_t)(sr / 50u);
    if (*count < 160ull) *count = 960ull;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_buf_size(struct IAudioCaptureVdi *self, uint64_t *bufferSize) {
    if (!self || !bufferSize) return -EINVAL;
    uint64_t fs = 0, fc = 0;
    int rc = capture_get_frame_size(self, &fs);
    if (rc == 0) rc = capture_get_frame_count(self, &fc);
    if (rc == 0) *bufferSize = fs * fc;
    return rc;
}

static int32_t capture_get_attrs(struct IAudioCaptureVdi *self, struct AudioSampleAttributesVdi *attrs) {
    if (!self || !attrs) return -EINVAL;
    *attrs = ((struct vdi_capture *)self)->attrs;
    return 0;
}

static int32_t capture_supports_pause(struct IAudioCaptureVdi *self, bool *p, bool *res) {
    (void)self;
    if (!p || !res) return -EINVAL;
    *p = true;
    *res = true;
    return 0;
}

static int32_t capture_check_scene(struct IAudioCaptureVdi *self,
                                   const struct AudioSceneDescriptorVdi *scene,
                                   bool *supported) {
    (void)self;
    if (!scene || !supported) return -EINVAL;
    *supported = true;
    return 0;
}

static int32_t capture_select_scene(struct IAudioCaptureVdi *self,
                                    const struct AudioSceneDescriptorVdi *scene) {
    if (!self || !scene) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    int rc = 0;
    if (is_in_pin(scene->desc.pins)) {
        uint32_t target_in = in_pin_to_route_id(scene->desc.pins);
        struct vdi_pnp_state_info pnp_now;
        read_pnp_state_ex(&pnp_now);
        uint64_t now_ms = vdi_now_mono_ms();
        bool skip_rpc = false;
        if (c->adapter) {
            pthread_mutex_lock(&c->adapter->lock);
            if (c->adapter->rpc_in_route_known &&
                c->adapter->rpc_last_in_route == target_in &&
                c->adapter->rpc_last_in_cmode == 0u &&
                c->adapter->rpc_in_pnp_seq == pnp_now.seq &&
                now_ms >= c->adapter->rpc_in_mono_ms &&
                (now_ms - c->adapter->rpc_in_mono_ms) <= DIJUN_VDI_ROUTE_DEDUP_WINDOW_MS) {
                skip_rpc = true;
            }
            pthread_mutex_unlock(&c->adapter->lock);
        }
        pthread_mutex_lock(&c->lock);
        if (!skip_rpc || c->last_route_id != target_in) {
            struct dijun_audio_route_req rreq = {
                .route_id = target_in,
                .call_mode = 0,
            };
            pthread_mutex_lock(&c->rpc_lock);
            rc = sc_rpc_timed(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                              &rreq, sizeof(rreq), NULL, 0, NULL, NULL, 0, NULL,
                              vdi_capture_rpc_timeout_ms());
            pthread_mutex_unlock(&c->rpc_lock);
            if (rc == 0) {
                c->last_route_id = target_in;
            }
        }
        pthread_mutex_unlock(&c->lock);
        if (rc == 0 && c->adapter) {
            pthread_mutex_lock(&c->adapter->lock);
            c->adapter->rpc_in_route_known = true;
            c->adapter->rpc_last_in_route = target_in;
            c->adapter->rpc_last_in_cmode = 0u;
            c->adapter->rpc_in_pnp_seq = pnp_now.seq;
            c->adapter->rpc_in_mono_ms = now_ms;
            pthread_mutex_unlock(&c->adapter->lock);
        }
    }
    return rc;
}

static int32_t capture_pause(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    capture_mmap_stop_begin_locked(c);
    bool prev_running = c->running;
    bool prev_paused = c->paused;
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_STOP_CAPTURE, 0);
    if (rc == 0) {
        c->cap_epoch++;
        if (c->cap_epoch == 0u) c->cap_epoch = 1u;
        c->paused = true;
        c->running = false;
        c->state_uncertain = false;
        capture_drain_ring_locked(c);
        capture_mmap_stop_end_locked(c, true);
    } else if (rc == -ETIMEDOUT) {
        c->state_uncertain = true;
        c->running = prev_running;
        c->paused = prev_paused;
        capture_mmap_stop_end_locked(c, !prev_running);
    } else {
        c->running = prev_running;
        c->paused = prev_paused;
        capture_mmap_stop_end_locked(c, !prev_running);
        if (prev_running) {
            capture_mmap_maybe_start_locked(c);
        }
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_resume(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    if (c->mmap_state == VDI_MMAP_STOPPING) {
        pthread_mutex_unlock(&c->lock);
        return -EBUSY;
    }
    __atomic_store_n(&c->stopping_atomic, 0u, __ATOMIC_RELEASE);
    capture_drain_ring_locked(c);
    int rc = capture_ctl(c, DIJUN_AUDIO_OP_START_CAPTURE, 0);
    if (rc == 0) {
        c->cap_epoch++;
        if (c->cap_epoch == 0u) c->cap_epoch = 1u;
        capture_drain_ring_locked(c);
        c->paused = false;
        c->running = true;
        c->state_uncertain = false;
        capture_mmap_maybe_start_locked(c);
    } else if (rc == -ETIMEDOUT) {
        c->state_uncertain = true;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

static int32_t capture_flush(struct IAudioCaptureVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    if (c->ring) {
        uint64_t wr = __atomic_load_n(&c->ring->write_frames, __ATOMIC_ACQUIRE);
        __atomic_store_n(&c->ring->read_frames, wr, __ATOMIC_RELEASE);
    }
    vdi_az_hpf_reset(&c->az_hpf);
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_reg_callback(struct IAudioCaptureVdi *self,
                                    CaptureCallbackVdi audioCallback, void *cookie) {
    if (!self) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    c->reg_cb = audioCallback;
    c->reg_cb_cookie = cookie;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_req_mmap_buffer(struct IAudioCaptureVdi *self, int32_t reqSize,
                                       struct AudioMmapBufferDescriptorVdi *desc) {
    if (!self || !desc) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint32_t sr = (c->attrs.sampleRate >= 8000u) ? c->attrs.sampleRate : 48000u;
    unsigned sb = format_sample_bytes(c->attrs.format);
    if (sb == 0) sb = 2u;
    uint32_t ch = (c->attrs.channelCount >= 1u) ? c->attrs.channelCount : 2u;
    uint32_t bpf = ch * sb;
    uint32_t xfer = sr / 200u; /* 5 ms fast VOIP period (240 frames @ 48 kHz, 80 @ 16 kHz) */
    if (xfer < 40u) xfer = 40u;
    uint32_t total = (reqSize > 0) ? (uint32_t)reqSize : (xfer * 8u);
    if (total < xfer * 4u) total = xfer * 4u;
    if ((total % xfer) != 0u) total = ((total + xfer - 1u) / xfer) * xfer;
    if (total > 65536u) total = 65536u;
    size_t map_sz = (size_t)total * bpf;

    /* Prev-2 P1-09: NEVER munmap or mutate mmap geometry while worker thread is RUNNING or STOPPING */
    if (c->mmap_state != VDI_MMAP_IDLE || c->mmap_thread_alive) {
        pthread_mutex_unlock(&c->lock);
        return -EBUSY;
    }

    if (!c->mmap_addr || c->mmap_bytes < map_sz) {
        if (c->mmap_addr && c->mmap_bytes > 0) {
            munmap(c->mmap_addr, c->mmap_bytes);
            c->mmap_addr = NULL;
        }
        if (c->mmap_fd >= 0) {
            close(c->mmap_fd);
            c->mmap_fd = -1;
        }
        int mfd = memfd_create("dijun_vdi_cap_mmap", MFD_CLOEXEC);
        if (mfd < 0) {
            int e = -errno;
            pthread_mutex_unlock(&c->lock);
            return e;
        }
        if (ftruncate(mfd, (off_t)map_sz) != 0) {
            int e = -errno;
            close(mfd);
            pthread_mutex_unlock(&c->lock);
            return e;
        }
        void *addr = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (addr == MAP_FAILED) {
            int e = -errno;
            close(mfd);
            pthread_mutex_unlock(&c->lock);
            return e;
        }
        c->mmap_fd = mfd;
        c->mmap_addr = (uint8_t *)addr;
        c->mmap_bytes = map_sz;
    }
    c->mmap_total_frames = total;
    c->mmap_xfer_frames = xfer;
    __atomic_store_n(&c->mmap_frames_atomic, 0ull, __ATOMIC_RELEASE);

    /* AudioCaptureReqMmapBufferVdi takes ownership of desc->memoryFd without dup() */
    int dup_fd = fcntl(c->mmap_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        int e = -errno;
        pthread_mutex_unlock(&c->lock);
        return e;
    }
    memset(desc, 0, sizeof(*desc));
    desc->memoryAddress = (int8_t *)c->mmap_addr;
    desc->memoryAddressLen = (uint32_t)c->mmap_bytes;
    desc->memoryFd = dup_fd;
    desc->totalBufferFrames = (int32_t)total;
    desc->transferFrameSize = (int32_t)xfer;
    desc->isShareable = 1;
    desc->offset = 0u;
    desc->filePath = "";
    desc->syncInfoSize = 0u;
    if (c->running && !c->paused) {
        capture_mmap_maybe_start_locked(c);
    }
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int32_t capture_get_mmap_pos(struct IAudioCaptureVdi *self, uint64_t *frames,
                                    struct AudioTimeStampVdi *ts) {
    if (!self || !frames || !ts) return -EINVAL;
    struct vdi_capture *c = (struct vdi_capture *)self;
    pthread_mutex_lock(&c->lock);
    uint64_t mf = __atomic_load_n(&c->mmap_frames_atomic, __ATOMIC_ACQUIRE);
    uint64_t fr = (mf > c->frames_read) ? mf : c->frames_read;
    uint64_t sr = (c->attrs.sampleRate >= 8000u) ? (uint64_t)c->attrs.sampleRate : 48000ull;
    pthread_mutex_unlock(&c->lock);
    *frames = fr;
    struct timespec mono = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &mono) == 0) {
        ts->tvSec = (int64_t)mono.tv_sec;
        ts->tvNSec = (int64_t)mono.tv_nsec;
    } else {
        ts->tvSec = (int64_t)(fr / sr);
        ts->tvNSec = (int64_t)(((fr % sr) * 1000000000ull) / sr);
    }
    return 0;
}

/* ---------------- IAudioAdapterVdi Methods ---------------- */

static int32_t adapter_init_ports(struct IAudioAdapterVdi *self) {
    if (!self) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct dijun_audio_status_resp st = {0};
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_STATUS,
                    NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_create_render(struct IAudioAdapterVdi *self,
                                     const struct AudioDeviceDescriptorVdi *desc,
                                     const struct AudioSampleAttributesVdi *attrs,
                                     struct IAudioRenderVdi **out) {
    if (!self || !desc || !attrs || !out) return -EINVAL;
    *out = NULL;

    struct vdi_adapter *a = (struct vdi_adapter *)self;
    bool is_voice_cat = (attrs->type == AUDIO_VDI_IN_CALL ||
                         attrs->type == AUDIO_VDI_IN_COMMUNICATION ||
                         attrs->type == AUDIO_VDI_MMAP_VOIP);
    if (is_voice_cat) {
        __atomic_store_n(&a->call_state_touched_atomic, 1u, __ATOMIC_RELEASE);
    }
    struct vdi_pnp_state_info pnp_init;
    read_pnp_state_ex(&pnp_init);
    pthread_mutex_lock(&a->lock);
    bool keep_explicit_incall = a->explicit_in_call || (a->explicit_call_mode != DIJUN_AUDIO_MODE_NORMAL);
    bool usb_adp = a->is_usb_adapter;
    bool rpc_mode_known = a->rpc_call_mode_known;
    uint32_t rpc_mode_val = a->rpc_last_call_mode;
    uint32_t route_init;
    if ((uint32_t)desc->pins != 0u && desc->pins != PIN_VDI_OUT_SPEAKER) {
        route_init = out_pin_to_route_id(desc->pins);
    } else if (usb_adp) {
        route_init = DIJUN_AUDIO_ROUTE_USB_HEADSET;
    } else if (is_voice_cat) {
        if (a->has_explicit_out_route &&
            (a->explicit_out_in_call || a->explicit_out_route != DIJUN_AUDIO_ROUTE_SPEAKER) &&
            (!vdi_is_pnp_headset_route(a->explicit_out_route) || pnp_init.active)) {
            route_init = a->explicit_out_route;
        } else if ((uint32_t)desc->pins == (uint32_t)PIN_VDI_OUT_SPEAKER && a->explicit_out_in_call) {
            route_init = DIJUN_AUDIO_ROUTE_SPEAKER;
        } else {
            route_init = vdi_resolve_pnp_out_route(0u, true, a->explicit_in_call, false, &pnp_init);
        }
    } else if (a->has_explicit_out_route &&
               a->explicit_out_route != DIJUN_AUDIO_ROUTE_SPEAKER &&
               !vdi_is_pnp_headset_route(a->explicit_out_route)) {
        route_init = a->explicit_out_route;
    } else {
        uint32_t req_rt = ((uint32_t)desc->pins != 0u) ? out_pin_to_route_id(desc->pins) : DIJUN_AUDIO_ROUTE_SPEAKER;
        route_init = vdi_resolve_pnp_out_route(req_rt, false, false, false, &pnp_init);
    }
    pthread_mutex_unlock(&a->lock);

    unsigned sb = format_sample_bytes(attrs->format);
    if (!sample_rate_supported(attrs->sampleRate, true) ||
        attrs->channelCount < 1u || attrs->channelCount > DIJUN_VDI_MAX_CHANNELS ||
        attrs->isBigEndian || sb == 0) {
        vdi_diag_logf("CreateRender reject rate=%u ch=%u layout=0x%llx fmt=%u type=%u pins=0x%x rc=-ENOTSUP",
                      attrs->sampleRate, attrs->channelCount,
                      (unsigned long long)attrs->channelLayout,
                      (unsigned)attrs->format, (unsigned)attrs->type, (unsigned)desc->pins);
        return -ENOTSUP;
    }

    struct vdi_render *r = calloc(1, sizeof(*r));
    if (!r) return -ENOMEM;
    r->sock_fd = connect_audio_bridge();
    if (r->sock_fd < 0) {
        int e = r->sock_fd;
        free(r);
        vdi_diag_logf("CreateRender connect_err rate=%u ch=%u fmt=%u type=%u pins=0x%x rc=%d",
                      attrs->sampleRate, attrs->channelCount, (unsigned)attrs->format,
                      (unsigned)attrs->type, (unsigned)desc->pins, e);
        return e;
    }

    bool dp_native = (route_init == DIJUN_AUDIO_ROUTE_DP_AUX) &&
                     (attrs->channelCount >= 1u && attrs->channelCount <= 8u);
    uint32_t bch = vdi_backend_channels_for_route(attrs->channelCount, route_init);
    bool downmix_active = (!dp_native) && (attrs->channelCount > 2u);
    bool is_mch = (attrs->type == AUDIO_VDI_MULTI_CHANNEL) || (attrs->channelCount > 2u);
    uint32_t sflags = is_mch
                          ? DIJUN_AUDIO_FLAG_MULTICHANNEL
                          : ((attrs->type == AUDIO_VDI_MMAP_NOIRQ)
                                 ? DIJUN_AUDIO_FLAG_LOW_LATENCY
                                 : DIJUN_AUDIO_FLAG_PRIMARY);
    sflags |= DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    if (route_init == DIJUN_AUDIO_ROUTE_USB_HEADSET && !downmix_active) {
        sflags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
    } else if (dp_native) {
        sflags |= DIJUN_AUDIO_FLAG_DP_BIT_EXACT;
    }

    struct dijun_audio_open_req oreq = {
        .sample_rate = attrs->sampleRate,
        .channels = bch,
        .bit_width = downmix_active
                         ? 16u
                         : ((attrs->format == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT)
                                ? ((route_init == DIJUN_AUDIO_ROUTE_USB_HEADSET || dp_native) ? 32u : 16u)
                                : (sb * 8u)),
        .stream_flags = sflags,
        .initial_route = route_init,
        .ring_frames = DIJUN_AUDIO_DEFAULT_RING_FRAMES,
    };
    struct dijun_audio_open_resp oresp = {0};
    int fds[2] = { -1, -1 };
    size_t nfds = 0;

    if (attrs->type == AUDIO_VDI_IN_CALL) {
        if (rpc_mode_known && rpc_mode_val == DIJUN_AUDIO_MODE_IN_CALL) {
            r->call_mode_known = true;
            r->last_call_mode = DIJUN_AUDIO_MODE_IN_CALL;
        } else {
            struct dijun_audio_route_req creq = {
                .route_id = oreq.initial_route,
                .call_mode = DIJUN_AUDIO_MODE_IN_CALL,
            };
            if (sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                       &creq, sizeof(creq), NULL, 0, NULL, NULL, 0, NULL) == 0) {
                r->call_mode_known = true;
                r->last_call_mode = DIJUN_AUDIO_MODE_IN_CALL;
                pthread_mutex_lock(&a->lock);
                a->rpc_call_mode_known = true;
                a->rpc_last_call_mode = DIJUN_AUDIO_MODE_IN_CALL;
                pthread_mutex_unlock(&a->lock);
            }
        }
    } else if (attrs->type == AUDIO_VDI_IN_COMMUNICATION || attrs->type == AUDIO_VDI_MMAP_VOIP) {
        if (rpc_mode_known && rpc_mode_val == DIJUN_AUDIO_MODE_IN_COMMUNICATION) {
            r->call_mode_known = true;
            r->last_call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
        } else {
            struct dijun_audio_route_req creq = {
                .route_id = oreq.initial_route,
                .call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION,
            };
            if (sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                       &creq, sizeof(creq), NULL, 0, NULL, NULL, 0, NULL) == 0) {
                r->call_mode_known = true;
                r->last_call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
                pthread_mutex_lock(&a->lock);
                a->rpc_call_mode_known = true;
                a->rpc_last_call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION;
                pthread_mutex_unlock(&a->lock);
            }
        }
    } else if (!keep_explicit_incall) {
        if (rpc_mode_known && rpc_mode_val == DIJUN_AUDIO_MODE_NORMAL) {
            r->call_mode_known = true;
            r->last_call_mode = DIJUN_AUDIO_MODE_NORMAL;
        } else {
            struct dijun_audio_route_req creq = {
                .route_id = oreq.initial_route,
                .call_mode = DIJUN_AUDIO_MODE_NORMAL,
            };
            if (sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                       &creq, sizeof(creq), NULL, 0, NULL, NULL, 0, NULL) == 0) {
                r->call_mode_known = true;
                r->last_call_mode = DIJUN_AUDIO_MODE_NORMAL;
                pthread_mutex_lock(&a->lock);
                a->rpc_call_mode_known = true;
                a->rpc_last_call_mode = DIJUN_AUDIO_MODE_NORMAL;
                pthread_mutex_unlock(&a->lock);
            }
        }
    }

    int rc = sc_rpc(r->sock_fd, &r->req_seq, DIJUN_AUDIO_OP_OPEN_RENDER,
                    &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfds);
    if (rc != 0 || nfds != 2) {
        int out_rc = rc ? rc : -EPROTO;
        for (size_t i = 0; i < nfds; i++) close(fds[i]);
        close(r->sock_fd);
        free(r);
        vdi_diag_logf("CreateRender open_err rate=%u ch=%u fmt=%u type=%u pins=0x%x route=%u rc=%d",
                      attrs->sampleRate, attrs->channelCount, (unsigned)attrs->format,
                      (unsigned)attrs->type, (unsigned)desc->pins, oreq.initial_route, out_rc);
        return out_rc;
    }

    void *map = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (map == MAP_FAILED) {
        int e = -errno;
        close(fds[0]);
        close(fds[1]);
        close(r->sock_fd);
        free(r);
        vdi_diag_logf("CreateRender mmap_err sid=%u rc=%d", oresp.stream_id, e);
        return e;
    }

    pthread_mutex_init(&r->lock, NULL);
    pthread_cond_init(&r->mmap_state_cv, NULL);
    r->adapter = a;
    r->shm_fd = fds[0];
    r->evt_fd = fds[1];
    r->mmap_fd = -1;
    r->mmap_state = VDI_MMAP_IDLE;
    r->spat_pcm_fd = -1;
    r->shm_bytes = oresp.ring_bytes;
    r->ring = (struct dijun_audio_shm_ring *)map;
    r->stream_id = oresp.stream_id;
    r->volume = 1.0f;
    r->last_route_id = oreq.initial_route;
    r->open_req = oreq;
    r->attrs = *attrs;
    r->backend_channels = bch;
    r->downmix_active = downmix_active;
    vdi_build_downmix_table(r, attrs->channelCount, attrs->channelLayout);
    __atomic_store_n(&r->frames_written_atomic, 0ull, __ATOMIC_RELEASE);
    __atomic_store_n(&r->sample_rate_atomic,
                     (attrs->sampleRate >= 8000u) ? attrs->sampleRate : 48000u,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&r->latency_ms_atomic,
                     (attrs->type == AUDIO_VDI_MMAP_NOIRQ) ? 5u : 20u,
                     __ATOMIC_RELEASE);
    dijun_spk_dsp_reset(&r->spk_dsp, attrs->sampleRate, r->backend_channels);
    dijun_misound_init(&r->misound, attrs->sampleRate);
    {
        pthread_mutex_lock(&a->b11_mu);
        for (size_t i = 0u; i < 16u; i++) {
            if (!a->b11_renders[i]) {
                a->b11_renders[i] = r;
                break;
            }
        }
        uint32_t mg = __atomic_load_n(&a->b11_ms_gen, __ATOMIC_RELAXED);
        if (mg != 0u) {
            (void)dijun_misound_configure(&r->misound, &a->b11_ms_cfg, attrs->sampleRate);
            r->misound_seen_gen = mg;
        }
        pthread_mutex_unlock(&a->b11_mu);
    }
    /* b000027 Track-4 (NEW-L): Always explicitly synchronize calibrated volume on initial
     * open even when r->volume == 1.0f, and emit low-frequency W diagnostics. */
    {
        uint32_t raw_q20 = (uint32_t)(r->volume * 1000000.0f + 0.5f);
        if (raw_q20 > 1000000u) raw_q20 = 1000000u;
        /* b000029 Track-3: Single-layer volume control (system XML owns dB curve; identity pass-through). */
        uint32_t cal_q20 = dijun_spk_calibrate_volume_q20(raw_q20);
        int vrc = render_ctl(r, DIJUN_AUDIO_OP_SET_VOLUME, cal_q20);
        r->vol_log_emitted = true;
        r->last_vol_log_raw_q20 = raw_q20;
        r->last_vol_log_route = r->last_route_id;
        r->last_vol_log_ms = vdi_mono_ms();
        struct vdi_vol_log_snap sn = {
            .emit = true,
            .is_open = true,
            .sid = r->stream_id,
            .usage = (uint32_t)r->attrs.type,
            .raw_q20 = raw_q20,
            .cal_q20 = cal_q20,
            .route = r->last_route_id,
            .reopen = 0,
            .rc = vrc,
        };
        vdi_vol_log_emit(&sn);
    }

#define OPT(f) r->api.f = (__typeof__(r->api.f))vdi_unsupported
    OPT(SetRenderSpeed); OPT(GetRenderSpeed); OPT(SetChannelMode); OPT(GetChannelMode);
    OPT(GetGainThreshold); OPT(GetGain); OPT(SetGain);
    OPT(GetCurrentChannelId);
    OPT(AudioDevDump); OPT(SetBufferSize);
#undef OPT
    r->api.RegCallback = render_reg_callback;
    r->api.ReqMmapBuffer = render_req_mmap_buffer;
    r->api.GetMmapPosition = render_get_mmap_pos;
    r->api.DrainBuffer = render_drain_buffer;
    r->api.SetSampleAttributes = render_set_sample_attributes;
    r->api.AddAudioEffect = render_add_audio_effect;
    r->api.RemoveAudioEffect = render_remove_audio_effect;
    r->api.SetExtraParams = render_set_extra_params;
    r->api.GetExtraParams = render_get_extra_params;
    r->api.GetLatency = render_get_latency;
    r->api.RenderFrame = render_frame;
    r->api.GetRenderPosition = render_get_pos;
    r->api.IsSupportsDrain = render_supports_drain;
    r->api.CheckSceneCapability = render_check_scene;
    r->api.SelectScene = render_select_scene;
    r->api.SetMute = render_set_mute;
    r->api.GetMute = render_get_mute;
    r->api.SetVolume = render_set_volume;
    r->api.SetVolumeWithRamp = render_set_volume_ramp;
    r->api.GetVolume = render_get_volume;
    r->api.GetFrameSize = render_get_frame_size;
    r->api.GetFrameCount = render_get_frame_count;
    r->api.GetSampleAttributes = render_get_attrs;
    r->api.GetFrameBufferSize = render_get_buf_size;
    r->api.Start = render_start;
    r->api.Stop = render_stop;
    r->api.Pause = render_pause;
    r->api.Resume = render_resume;
    r->api.Flush = render_flush;
    r->api.TurnStandbyMode = render_standby;
    r->api.IsSupportsPauseAndResume = render_supports_pause;

    pthread_mutex_lock(&a->lock);
    a->active_renders++;
    /* OPEN_RENDER applies initial_route inside sidecar -> invalidate stale route dedup cache */
    a->rpc_out_route_known = false;
    pthread_mutex_unlock(&a->lock);

    vdi_diag_logf("CreateRender ok rate=%u ch=%u layout=0x%llx bch=%u fmt=%u type=%u pins=0x%x route=%u sid=%u pcm_dev=%u flags=0x%x",
                  attrs->sampleRate, attrs->channelCount,
                  (unsigned long long)attrs->channelLayout, bch,
                  (unsigned)attrs->format, (unsigned)attrs->type, (unsigned)desc->pins,
                  oreq.initial_route, oresp.stream_id, oresp.pcm_device_id, oresp.stream_flags);

    *out = &r->api;
    return 0;
}

static int32_t adapter_destroy_render(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render) {
    if (!self || !render) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct vdi_render *r = (struct vdi_render *)render;
    /* Unregister from B-11 control-plane broadcast BEFORE freeing r */
    pthread_mutex_lock(&a->b11_mu);
    for (size_t i = 0u; i < 16u; i++) {
        if (a->b11_renders[i] == r) a->b11_renders[i] = NULL;
    }
    pthread_mutex_unlock(&a->b11_mu);
    pthread_mutex_lock(&r->lock);
    render_mmap_stop_begin_locked(r);
    (void)render_close_backend_locked(r);
    if (r->mmap_addr && r->mmap_bytes > 0) munmap(r->mmap_addr, r->mmap_bytes);
    if (r->mmap_fd >= 0) close(r->mmap_fd);
    if (r->spat_pcm_fd >= 0) close(r->spat_pcm_fd);
    if (r->sock_fd >= 0) close(r->sock_fd);
    render_mmap_stop_end_locked(r);
    pthread_mutex_unlock(&r->lock);
    pthread_cond_destroy(&r->mmap_state_cv);
    pthread_mutex_destroy(&r->lock);
    free(r);

    pthread_mutex_lock(&a->lock);
    if (a->active_renders > 0) a->active_renders--;
    pthread_mutex_unlock(&a->lock);
    return 0;
}

static bool capture_is_voice_call_source(const struct AudioSampleAttributesVdi *attrs) {
    if (!attrs) return false;
    if (attrs->type == AUDIO_VDI_IN_CALL) return true;
    /* NOTE: AUDIO_VDI_INPUT_VOICE_COMMUNICATION_TYPE == (1 << 2) == 4 is uplink mic
     * (SOURCE_TYPE_VOICE_COMMUNICATION / captureId 4097), NOT ADSP bidirectional incall-rec!
     * Also accept OHOS SOURCE_TYPE_VIRTUAL_CAPTURE (9) used by CallManager PlaySoundtone. */
    if (attrs->sourceType == AUDIO_VDI_INPUT_VOICE_CALL_TYPE ||
        attrs->sourceType == AUDIO_VDI_INPUT_VOICE_UPLINK_TYPE ||
        attrs->sourceType == AUDIO_VDI_INPUT_VOICE_DOWNLINK_TYPE ||
        attrs->sourceType == 9) {
        return true;
    }
    return false;
}

static bool capture_is_voice_comm_source(const struct AudioSampleAttributesVdi *attrs) {
    if (!attrs) return false;
    if (attrs->type == AUDIO_VDI_IN_COMMUNICATION || attrs->type == AUDIO_VDI_MMAP_VOIP) {
        return true;
    }
    return (attrs->sourceType == AUDIO_VDI_INPUT_VOICE_COMMUNICATION_TYPE || /* 4 */
            attrs->sourceType == 7); /* OHOS SOURCE_TYPE_VOICE_COMMUNICATION */
}

static bool capture_is_camcorder_or_raw_source(const struct AudioSampleAttributesVdi *attrs) {
    if (!attrs) return false;
    return (attrs->sourceType == AUDIO_VDI_INPUT_CAMCORDER_TYPE || /* 128 */
            attrs->sourceType == AUDIO_VDI_INPUT_RAW_TYPE ||       /* 1024 */
            attrs->sourceType == 13 ||                             /* OHOS SOURCE_TYPE_CAMCORDER */
            attrs->sourceType == 14);                              /* OHOS SOURCE_TYPE_UNPROCESSED */
}

static int32_t adapter_create_capture(struct IAudioAdapterVdi *self,
                                      const struct AudioDeviceDescriptorVdi *desc,
                                      const struct AudioSampleAttributesVdi *attrs,
                                      struct IAudioCaptureVdi **out) {
    if (!self || !desc || !attrs || !out) return -EINVAL;
    uint64_t create_t0_ms = vdi_mono_ms();
    *out = NULL;
    unsigned sb = format_sample_bytes(attrs->format);
    if (!sample_rate_supported(attrs->sampleRate, false) ||
        (attrs->channelCount != 1u && attrs->channelCount != 2u && attrs->channelCount != 4u) ||
        sb == 0 || attrs->isBigEndian) {
        return -ENOTSUP;
    }

    struct vdi_adapter *a = (struct vdi_adapter *)self;
    bool is_incall_rec = capture_is_voice_call_source(attrs);
    bool is_voice_comm = (!is_incall_rec) && capture_is_voice_comm_source(attrs);
    uint32_t init_in_route = in_pin_to_route_id(desc->pins);
    if (init_in_route == DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
        pthread_mutex_lock(&a->lock);
        bool usb_adp = a->is_usb_adapter;
        bool has_exp_in = a->has_explicit_in_route;
        uint32_t exp_in = a->explicit_in_route;
        bool has_exp_out = a->has_explicit_out_route;
        uint32_t exp_out = a->explicit_out_route;
        pthread_mutex_unlock(&a->lock);
        uint32_t pnp_in = 0u;
        read_pnp_state_routes(NULL, &pnp_in);
        if (usb_adp) {
            init_in_route = DIJUN_AUDIO_ROUTE_USB_MIC;
        } else if (has_exp_in && exp_in != DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
            init_in_route = exp_in;
        } else if (pnp_in == DIJUN_AUDIO_ROUTE_HEADSET_MIC || pnp_in == DIJUN_AUDIO_ROUTE_USB_MIC) {
            init_in_route = pnp_in;
        } else if (is_voice_comm && has_exp_out && exp_out == DIJUN_AUDIO_ROUTE_BT_SCO) {
            init_in_route = DIJUN_AUDIO_ROUTE_BT_SCO_MIC;
        } else if (is_voice_comm && has_exp_out && exp_out == DIJUN_AUDIO_ROUTE_SPEAKER) {
            init_in_route = DIJUN_AUDIO_ROUTE_BACK_MIC;
        } else if (capture_is_camcorder_or_raw_source(attrs) ||
                   (!is_incall_rec && !is_voice_comm &&
                    vdi_az_level(__atomic_load_n(&a->audio_zoom_atomic, __ATOMIC_ACQUIRE)) > 0u)) {
            init_in_route = DIJUN_AUDIO_ROUTE_BACK_MIC;
        }
    }

    struct vdi_capture *c = calloc(1, sizeof(*c));
    if (!c) return -ENOMEM;
    {
        const char *init_seq = getenv("DIJUN_AUDIO_VDI_INIT_REQ_SEQ");
        if (init_seq && init_seq[0] != '\0') {
            char *endp = NULL;
            unsigned long v = strtoul(init_seq, &endp, 0);
            if (endp != init_seq && *endp == '\0') {
                c->req_seq = (uint32_t)v;
            }
        }
    }
    c->sock_fd = connect_audio_bridge();
    if (c->sock_fd < 0) {
        int e = c->sock_fd;
        free(c);
        return e;
    }

    /* Synchronize downlink voice route & call_mode when opening SOURCE_TYPE_VOICE_COMMUNICATION (4097)
     * unless an active cellular IN_CALL session already owns call_mode. */
    if (is_voice_comm) {
        uint32_t sync_out_route = 0u;
        bool need_comm_mode = false;
        pthread_mutex_lock(&a->lock);
        if (!a->explicit_in_call && a->explicit_call_mode != DIJUN_AUDIO_MODE_IN_CALL) {
            if (!a->has_explicit_out_route ||
                (!a->explicit_out_in_call && a->explicit_out_route == DIJUN_AUDIO_ROUTE_SPEAKER)) {
                a->has_explicit_out_route = true;
                a->explicit_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
                a->explicit_out_in_call = true;
            }
            sync_out_route = a->explicit_out_route;
            if (a->explicit_call_mode != DIJUN_AUDIO_MODE_IN_COMMUNICATION) {
                vdi_adapter_set_explicit_call_mode_locked(a, DIJUN_AUDIO_MODE_IN_COMMUNICATION);
                need_comm_mode = true;
            }
        }
        pthread_mutex_unlock(&a->lock);
        if (sync_out_route != 0u) {
            struct dijun_audio_route_req out_rreq = {
                .route_id = sync_out_route,
                .call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION,
            };
            (void)sc_rpc_timed(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                               &out_rreq, sizeof(out_rreq), NULL, 0, NULL, NULL, 0, NULL,
                               vdi_capture_rpc_timeout_ms());
        }
        if (need_comm_mode) {
            struct dijun_audio_route_req mreq = {
                .route_id = sync_out_route,
                .call_mode = DIJUN_AUDIO_MODE_IN_COMMUNICATION,
            };
            (void)sc_rpc_timed(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                               &mreq, sizeof(mreq), NULL, 0, NULL, NULL, 0, NULL,
                               vdi_capture_rpc_timeout_ms());
        }
    }

    uint32_t cap_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    if (is_incall_rec) {
        cap_flags |= DIJUN_AUDIO_FLAG_INCALL_REC | DIJUN_AUDIO_FLAG_INCALL_SILENT;
    } else if (is_voice_comm || attrs->type == AUDIO_VDI_MMAP_NOIRQ) {
        cap_flags = DIJUN_AUDIO_FLAG_LOW_LATENCY | (is_voice_comm ? DIJUN_AUDIO_FLAG_VOICE_COMM : 0u);
    }
    uint32_t backend_ch = (attrs->channelCount >= 2u) ? 2u : 1u;

    struct dijun_audio_open_req oreq = {
        .sample_rate = attrs->sampleRate,
        .channels = backend_ch,
        .bit_width = 16u,
        .stream_flags = cap_flags,
        .initial_route = init_in_route,
        .ring_frames = DIJUN_AUDIO_DEFAULT_RING_FRAMES,
    };
    struct dijun_audio_open_resp oresp = {0};
    int fds[2] = { -1, -1 };
    size_t nfds = 0;

    int rc = sc_rpc_timed(c->sock_fd, &c->req_seq, DIJUN_AUDIO_OP_OPEN_CAPTURE,
                          &oreq, sizeof(oreq), &oresp, sizeof(oresp), NULL, fds, 2, &nfds,
                          vdi_capture_rpc_timeout_ms());
    if (rc != 0 || nfds != 2) {
        for (size_t i = 0; i < nfds; i++) close(fds[i]);
        close(c->sock_fd);
        free(c);
        return rc ? rc : -EPROTO;
    }
    uint64_t create_elapsed_ms = vdi_mono_ms() - create_t0_ms;
    vdi_diag_logf("CreateCapture ok rate=%u ch=%u hw_ch=%u src=%d route=%u type=%u incall_rec=%d voice_comm=%d pcm_dev=%u sid=%u flags=0x%x elapsed_ms=%llu",
                  attrs->sampleRate, attrs->channelCount, backend_ch, attrs->sourceType,
                  init_in_route, (unsigned)attrs->type, is_incall_rec ? 1 : 0, is_voice_comm ? 1 : 0,
                  oresp.pcm_device_id, oresp.stream_id, oresp.stream_flags,
                  (unsigned long long)create_elapsed_ms);

    void *map = mmap(NULL, oresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
    if (map == MAP_FAILED) {
        int e = -errno;
        close(fds[0]);
        close(fds[1]);
        close(c->sock_fd);
        free(c);
        return e;
    }

    pthread_mutex_init(&c->lock, NULL);
    pthread_mutex_init(&c->rpc_lock, NULL);
    pthread_cond_init(&c->mmap_state_cv, NULL);
    c->adapter = a;
    c->shm_fd = fds[0];
    c->evt_fd = fds[1];
    c->mmap_fd = -1;
    c->mmap_state = VDI_MMAP_IDLE;
    c->shm_bytes = oresp.ring_bytes;
    c->ring = (struct dijun_audio_shm_ring *)map;
    c->stream_id = oresp.stream_id;
    c->cap_epoch = 1u;
    c->backend_channels = backend_ch;
    c->last_route_id = init_in_route;
    c->is_incall_rec = is_incall_rec;
    c->is_voice_comm = is_voice_comm;
    c->volume = 1.0f;
    c->gain = 1.0f;
    c->attrs = *attrs;
    dijun_capture_dsp_init(&c->cap_dsp, attrs->sampleRate);
    {
        pthread_mutex_lock(&a->b11_mu);
        for (size_t i = 0u; i < 16u; i++) {
            if (!a->b11_captures[i]) {
                a->b11_captures[i] = c;
                break;
            }
        }
        if (__atomic_load_n(&a->b11_cap_gen, __ATOMIC_RELAXED) != 0u) {
            b11_cap_publish_locked(c, &a->b11_ozo_cfg, &a->b11_sea_cfg);
        }
        pthread_mutex_unlock(&a->b11_mu);
    }

    c->api.CaptureFrame = capture_frame;
    c->api.CaptureFrameEc = capture_frame_ec;
    c->api.GetCapturePosition = capture_get_pos;
    c->api.CheckSceneCapability = capture_check_scene;
    c->api.SelectScene = capture_select_scene;
    c->api.SetMute = capture_set_mute;
    c->api.GetMute = capture_get_mute;
    c->api.SetVolume = capture_set_volume;
    c->api.GetVolume = capture_get_volume;
    c->api.GetGainThreshold = capture_get_gain_threshold;
    c->api.GetGain = capture_get_gain;
    c->api.SetGain = capture_set_gain;
    c->api.GetFrameSize = capture_get_frame_size;
    c->api.GetFrameCount = capture_get_frame_count;
    c->api.SetSampleAttributes = capture_set_sample_attributes;
    c->api.GetSampleAttributes = capture_get_attrs;
    c->api.GetCurrentChannelId = capture_get_current_channel_id;
    c->api.SetExtraParams = capture_set_extra_params;
    c->api.GetExtraParams = capture_get_extra_params;
    c->api.ReqMmapBuffer = capture_req_mmap_buffer;
    c->api.GetMmapPosition = capture_get_mmap_pos;
    c->api.AddAudioEffect = capture_add_audio_effect;
    c->api.RemoveAudioEffect = capture_remove_audio_effect;
    c->api.GetFrameBufferSize = capture_get_buf_size;
    c->api.Start = capture_start;
    c->api.Stop = capture_stop;
    c->api.Pause = capture_pause;
    c->api.Resume = capture_resume;
    c->api.Flush = capture_flush;
    c->api.TurnStandbyMode = capture_stop;
    c->api.AudioDevDump = capture_dev_dump;
    c->api.IsSupportsPauseAndResume = capture_supports_pause;
    c->api.RegCallback = capture_reg_callback;

    pthread_mutex_lock(&a->lock);
    a->active_captures++;
    /* OPEN_CAPTURE applies initial_route inside sidecar -> invalidate stale in-route dedup cache */
    a->rpc_in_route_known = false;
    pthread_mutex_unlock(&a->lock);

    *out = &c->api;
    return 0;
}

static int32_t adapter_destroy_capture(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *cap) {
    if (!self || !cap) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct vdi_capture *c = (struct vdi_capture *)cap;
    /* Unregister from B-11 control-plane broadcast BEFORE freeing c */
    pthread_mutex_lock(&a->b11_mu);
    for (size_t i = 0u; i < 16u; i++) {
        if (a->b11_captures[i] == c) a->b11_captures[i] = NULL;
    }
    pthread_mutex_unlock(&a->b11_mu);
    pthread_mutex_lock(&c->lock);
    capture_mmap_stop_begin_locked(c);
    (void)capture_ctl(c, DIJUN_AUDIO_OP_CLOSE_CAPTURE, 0);
    if (c->mmap_addr && c->mmap_bytes > 0) munmap(c->mmap_addr, c->mmap_bytes);
    if (c->mmap_fd >= 0) close(c->mmap_fd);
    if (c->ring && c->shm_bytes > 0) munmap(c->ring, c->shm_bytes);
    if (c->evt_fd >= 0) close(c->evt_fd);
    if (c->shm_fd >= 0) close(c->shm_fd);
    if (c->sock_fd >= 0) close(c->sock_fd);
    capture_mmap_stop_end_locked(c, true);
    pthread_mutex_unlock(&c->lock);
    pthread_cond_destroy(&c->mmap_state_cv);
    pthread_mutex_destroy(&c->rpc_lock);
    pthread_mutex_destroy(&c->lock);
    free(c);

    pthread_mutex_lock(&a->lock);
    if (a->active_captures > 0) a->active_captures--;
    pthread_mutex_unlock(&a->lock);
    return 0;
}

static int32_t adapter_get_port_capability(struct IAudioAdapterVdi *self,
                                           const struct AudioPortVdi *port,
                                           struct AudioPortCapabilityVdi *cap) {
    if (!self || !port || !cap) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    memset(cap, 0, sizeof(*cap));

    bool is_in = (port->dir == PORT_VDI_IN);
    uint32_t fmt_cnt = is_in ? 1u : 4u;

    cap->formats = calloc(fmt_cnt, sizeof(*cap->formats));
    cap->subPorts = calloc(1, sizeof(*cap->subPorts));
    cap->supportSampleFormats = calloc(fmt_cnt, sizeof(*cap->supportSampleFormats));
    if (!cap->formats || !cap->subPorts || !cap->supportSampleFormats) goto oom;
    cap->subPorts[0].desc = strdup(is_in ? "XRING O1 microphone" : "XRING O1 speaker / USB DAC");
    if (!cap->subPorts[0].desc) goto oom;

    cap->deviceId = port->portId;
    cap->hardwareMode = true;
    cap->formatNum = fmt_cnt;
    cap->formatsLen = fmt_cnt;
    cap->formats[0] = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    if (!is_in) {
        cap->formats[1] = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT;
        cap->formats[2] = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT;
        cap->formats[3] = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT;
    }

    /* BUG-AUD-1D: Built-in speaker strictly reports honest <=48kHz; advertise 64k/96k+
     * masks ONLY for USB/HiFi ports or when an active USB DAC reports high-rate PCM. */
    cap->sampleRateMasks = AUDIO_VDI_SAMPLE_RATE_MASK_8000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_16000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_24000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_32000 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_44100 |
                           AUDIO_VDI_SAMPLE_RATE_MASK_48000;
    if (!is_in) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        bool is_usb_port = a->is_usb_adapter ||
                           (port->portName && (vdi_str_icontains(port->portName, "usb") ||
                                               vdi_str_icontains(port->portName, "hifi"))) ||
                           (pnp.active && pnp.out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET);
        if (is_usb_port) {
            uint32_t max_hz = pnp.usb_max_rate_hz ? pnp.usb_max_rate_hz : (a->is_usb_adapter ? 384000u : 48000u);
            if (max_hz >= 64000u) cap->sampleRateMasks |= AUDIO_VDI_SAMPLE_RATE_MASK_64000;
            if (max_hz >= 96000u) cap->sampleRateMasks |= AUDIO_VDI_SAMPLE_RATE_MASK_96000;
        }
    }
    if (is_in) {
        cap->channelMasks = (enum AudioChannelMaskVdi)(AUDIO_VDI_CHANNEL_MONO |
                                                       AUDIO_VDI_CHANNEL_STEREO |
                                                       AUDIO_VDI_CHANNEL_QUAD |
                                                       AUDIO_VDI_CHANNEL_4POINT0);
        cap->channelCount = 4u;
    } else {
        cap->channelMasks = AUDIO_VDI_CHANNEL_MONO | AUDIO_VDI_CHANNEL_STEREO;
        cap->channelCount = 2u;
    }
    cap->subPortsLen = 1u;
    cap->subPorts[0].portId = port->portId;
    cap->subPorts[0].mask = PORT_VDI_PASSTHROUGH_LPCM;
    cap->supportSampleFormatsLen = fmt_cnt;
    cap->supportSampleFormats[0] = AUDIO_VDI_SAMPLE_FORMAT_S16;
    if (!is_in) {
        cap->supportSampleFormats[1] = AUDIO_VDI_SAMPLE_FORMAT_S24;
        cap->supportSampleFormats[2] = AUDIO_VDI_SAMPLE_FORMAT_S32;
        cap->supportSampleFormats[3] = AUDIO_VDI_SAMPLE_FORMAT_F32;
    }
    return 0;

oom:
    free(cap->formats);
    free(cap->subPorts);
    free(cap->supportSampleFormats);
    memset(cap, 0, sizeof(*cap));
    return -ENOMEM;
}

static int32_t adapter_update_route(struct IAudioAdapterVdi *self,
                                    const struct AudioRouteVdi *route,
                                    int32_t *routeHandle) {
    if (!self || !route) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct vdi_pnp_state_info pnp;
    read_pnp_state_ex(&pnp);
    pthread_mutex_lock(&a->lock);
    int rc = 0;
    int32_t assigned_handle = ++a->next_route_handle;
    if (assigned_handle <= 0) {
        a->next_route_handle = 1;
        assigned_handle = 1;
    }
    bool adp_in_call = vdi_adapter_is_in_call_locked(a);
    uint32_t cur_cmode = vdi_adapter_effective_call_mode_locked(a);
    for (uint32_t i = 0; i < route->sinksLen; i++) {
        if (route->sinks[i].type == AUDIO_VDI_PORT_DEVICE_TYPE) {
            enum AudioPortPinVdi pin = route->sinks[i].ext.device.type;
            if (!is_in_pin(pin)) {
                uint32_t raw_rid = out_pin_to_route_id(pin);
                uint32_t rid = vdi_resolve_pnp_out_route(
                    raw_rid, adp_in_call, adp_in_call,
                    adp_in_call && (raw_rid == DIJUN_AUDIO_ROUTE_SPEAKER), &pnp);
                bool pnp_keep = (raw_rid == DIJUN_AUDIO_ROUTE_SPEAKER && rid != DIJUN_AUDIO_ROUTE_SPEAKER);
                if (pnp_keep) {
                    a->has_explicit_out_route = false;
                    a->explicit_out_in_call = false;
                } else {
                    a->has_explicit_out_route = true;
                    a->explicit_out_route = rid;
                    a->explicit_out_in_call = adp_in_call;
                }
                a->last_out_route_handle = assigned_handle;
                rc = adapter_send_route_dedup_locked(a, rid, cur_cmode, false);
                if (rid != DIJUN_AUDIO_ROUTE_BT_A2DP && (a->dax3_spatial_bypass || a->bt_spatial_active)) {
                    uint32_t bypass_on = 1u;
                    (void)vdi_spat_rpc_fd(&a->spat_ctrl_fd, &a->spat_req_seq, DIJUN_SPAT_OP_SET_BYPASS,
                                          &bypass_on, sizeof(bypass_on), NULL, 0u, NULL, 100);
                    vdi_sync_spatial_state_from_bridge_locked(a);
                }
                vdi_diag_logf("UpdateAudioRoute out pin=0x%x raw=%u route=%u pnp_keep=%d in_call=%d rc=%d",
                              (unsigned)pin, raw_rid, rid, pnp_keep ? 1 : 0, (int)adp_in_call, rc);
            }
        }
    }
    for (uint32_t i = 0; i < route->sourcesLen; i++) {
        if (route->sources[i].type == AUDIO_VDI_PORT_DEVICE_TYPE) {
            enum AudioPortPinVdi pin = route->sources[i].ext.device.type;
            if (is_in_pin(pin)) {
                uint32_t rid = in_pin_to_route_id(pin);
                a->has_explicit_in_route = true;
                a->explicit_in_route = rid;
                rc = adapter_send_route_dedup_locked(a, rid, cur_cmode, true);
                vdi_diag_logf("UpdateAudioRoute in pin=0x%x route=%u in_call=%d rc=%d",
                              (unsigned)pin, rid, (int)adp_in_call, rc);
            }
        }
    }
    if (routeHandle) *routeHandle = assigned_handle;
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_release_route(struct IAudioAdapterVdi *self, int32_t routeHandle) {
    if (!self) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    pthread_mutex_lock(&a->lock);
    if (routeHandle <= 0 || routeHandle == a->last_out_route_handle) {
        a->has_explicit_out_route = false;
        a->explicit_out_in_call = false;
    }
    pthread_mutex_unlock(&a->lock);
    return 0;
}

static int32_t adapter_set_mic_mute(struct IAudioAdapterVdi *self, bool mute) {
    if (!self) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct dijun_audio_stream_cmd cmd = { .stream_id = 0, .arg_u32 = mute ? 1u : 0u };
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_MIC_MUTE,
                    &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static int32_t adapter_get_mic_mute(struct IAudioAdapterVdi *self, bool *mute) {
    if (!self || !mute) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    uint32_t m = 0;
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_GET_MIC_MUTE,
                    NULL, 0, &m, sizeof(m), NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    if (rc == 0) *mute = (m != 0);
    return rc;
}

static int32_t adapter_set_voice_vol(struct IAudioAdapterVdi *self, float volume) {
    if (!self || !(volume >= 0.0f && volume <= 1.0f)) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    struct dijun_audio_stream_cmd cmd = {
        .stream_id = 0,
        .arg_u32 = (uint32_t)(volume * 1000000.0f + 0.5f),
    };
    pthread_mutex_lock(&a->lock);
    int rc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_VOICE_VOL,
                    &cmd, sizeof(cmd), NULL, 0, NULL, NULL, 0, NULL);
    pthread_mutex_unlock(&a->lock);
    return rc;
}

static uint32_t adapter_choose_call_entry_route_locked(struct vdi_adapter *a,
                                                       const struct vdi_pnp_state_info *pnp,
                                                       uint32_t call_mode) {
    if (a->has_explicit_out_route && vdi_is_pnp_headset_route(a->explicit_out_route) &&
        pnp != NULL && pnp->seq > 0ull && !pnp->active) {
        a->has_explicit_out_route = false;
        a->explicit_out_in_call = false;
    }
    uint32_t chosen_route;
    if (a->has_explicit_out_route &&
        (a->explicit_out_in_call || a->explicit_out_route != DIJUN_AUDIO_ROUTE_SPEAKER)) {
        chosen_route = a->explicit_out_route;
        a->explicit_out_in_call = true;
    } else {
        chosen_route = vdi_resolve_pnp_out_route(0u, true, true, false, pnp);
        if (vdi_is_pnp_headset_route(chosen_route)) {
            a->has_explicit_out_route = false;
            a->explicit_out_in_call = false;
        } else {
            a->has_explicit_out_route = true;
            a->explicit_out_route = chosen_route;
            a->explicit_out_in_call = true;
        }
    }
    (void)adapter_send_route_dedup_locked(a, chosen_route, call_mode, false);
    return chosen_route;
}

static int32_t adapter_set_extra_params(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,
                                        const char *condition, const char *value) {
    if (!self || !value) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    uint32_t raw_route = 0u;
    if (parse_extra_route_value(value, &raw_route) && raw_route != 0u) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        pthread_mutex_lock(&a->lock);
        bool adp_in_call = vdi_adapter_is_in_call_locked(a);
        uint32_t target_route = vdi_resolve_pnp_out_route(
            raw_route, adp_in_call, adp_in_call,
            adp_in_call && (raw_route == DIJUN_AUDIO_ROUTE_SPEAKER), &pnp);
        bool pnp_keep = (raw_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
                         target_route != DIJUN_AUDIO_ROUTE_SPEAKER);
        if (pnp_keep) {
            a->has_explicit_out_route = false;
            a->explicit_out_in_call = false;
        } else {
            a->has_explicit_out_route = true;
            a->explicit_out_route = target_route;
            a->explicit_out_in_call = adp_in_call;
        }
        uint32_t cmode = vdi_adapter_effective_call_mode_locked(a);
        int rc = adapter_send_route_dedup_locked(a, target_route, cmode, false);
        pthread_mutex_unlock(&a->lock);
        vdi_diag_logf("AdapterSetExtraParams route val=%s raw=%u route=%u pnp_keep=%d rc=%d",
                      value, raw_route, target_route, pnp_keep ? 1 : 0, rc);
        return rc;
    }
    if (strstr(value, "AUDIO_MODE_IN_CALL") || strstr(value, "call_state=2") ||
        (key == AUDIO_VDI_EXT_PARAM_KEY_STATUS && strstr(value, "incall=1"))) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        pthread_mutex_lock(&a->lock);
        uint32_t call_rt = adapter_choose_call_entry_route_locked(a, &pnp, DIJUN_AUDIO_MODE_IN_CALL);
        int rc = adapter_send_call_mode_dedup_locked(a, call_rt, DIJUN_AUDIO_MODE_IN_CALL);
        if (rc == 0) {
            vdi_adapter_set_explicit_in_call_locked(a, true);
            vdi_adapter_set_explicit_call_mode_locked(a, DIJUN_AUDIO_MODE_IN_CALL);
        }
        pthread_mutex_unlock(&a->lock);
        return rc;
    }
    if (strstr(value, "AUDIO_MODE_IN_COMMUNICATION") || strstr(value, "call_state=3") ||
        strstr(value, "voip=1") || strstr(value, "in_communication=1")) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        pthread_mutex_lock(&a->lock);
        uint32_t comm_rt = adapter_choose_call_entry_route_locked(a, &pnp, DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        int rc = adapter_send_call_mode_dedup_locked(a, comm_rt, DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        if (rc == 0) {
            vdi_adapter_set_explicit_call_mode_locked(a, DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        }
        pthread_mutex_unlock(&a->lock);
        return rc;
    }
    if (strstr(value, "AUDIO_MODE_NORMAL") || strstr(value, "call_state=0") ||
        strstr(value, "incall=0") || strstr(value, "voip=0")) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        pthread_mutex_lock(&a->lock);
        int rc = adapter_send_call_mode_dedup_locked(a, 0u, DIJUN_AUDIO_MODE_NORMAL);
        if (rc == 0) {
            vdi_adapter_set_explicit_in_call_locked(a, false);
            vdi_adapter_set_explicit_call_mode_locked(a, DIJUN_AUDIO_MODE_NORMAL);
            a->explicit_out_in_call = false;
            if (a->has_explicit_out_route && vdi_is_pnp_headset_route(a->explicit_out_route) &&
                pnp.seq > 0ull && !pnp.active) {
                a->has_explicit_out_route = false;
            }
            if (a->has_explicit_out_route && a->explicit_out_route == DIJUN_AUDIO_ROUTE_EARPIECE) {
                uint32_t exit_rt = vdi_resolve_pnp_out_route(
                    DIJUN_AUDIO_ROUTE_SPEAKER, false, false, false, &pnp);
                if (vdi_is_pnp_headset_route(exit_rt)) {
                    a->has_explicit_out_route = false;
                } else {
                    a->explicit_out_route = exit_rt;
                }
                (void)adapter_send_route_dedup_locked(a, exit_rt, DIJUN_AUDIO_MODE_NORMAL, false);
            }
        }
        pthread_mutex_unlock(&a->lock);
        return rc;
    }
    {
        bool do_log = false;
        bool az_hit = false;
        bool az_need_back_mic = false;
        bool az_back_mic_sent = false;
        uint64_t az_new = 0ull;
        pthread_mutex_lock(&a->lock);
        int prof_rc = handle_dijun_profile_extra_locked(a, value);
        if (prof_rc < 0) {
            pthread_mutex_unlock(&a->lock);
            return prof_rc;
        }
        az_hit = handle_audio_zoom_param_locked(a, condition, value, &az_new, &az_need_back_mic, NULL);
        if (az_hit && az_need_back_mic && a->ctrl_fd >= 0) {
            uint32_t pnp_in = 0u;
            read_pnp_state_routes(NULL, &pnp_in);
            if (pnp_in != DIJUN_AUDIO_ROUTE_HEADSET_MIC &&
                pnp_in != DIJUN_AUDIO_ROUTE_USB_MIC &&
                pnp_in != DIJUN_AUDIO_ROUTE_BT_SCO_MIC) {
                struct dijun_audio_route_req breq = { .route_id = DIJUN_AUDIO_ROUTE_BACK_MIC, .call_mode = 0u };
                int brc = sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_SET_ROUTE,
                                 &breq, sizeof(breq), NULL, 0, NULL, NULL, 0, NULL);
                az_back_mic_sent = (brc == 0);
            }
        }
        bool handled = (prof_rc == 0) && handle_hvs_effect_param_locked(a, key, condition, value, &do_log);
        int32_t eff_t = a->last_effect_type;
        int32_t hvs_t = a->last_hvs_type;
        int32_t sdt = a->last_spatial_device_type;
        int32_t rmode = a->last_room_mode;
        uint32_t c19 = a->code19_ack_count;
        uint32_t sd0 = a->spatial_dev0_bypass_count;
        pthread_mutex_unlock(&a->lock);
        if (az_hit) {
            uint32_t az_lv = vdi_az_level(az_new);
            uint32_t az_wm = vdi_az_wind_mode(az_new);
            uint32_t az_zx = vdi_az_zoom_x100(az_new);
            vdi_diag_logf("AdapterSetExtraParams audio_zoom cond=%s val=%.96s lv=%u wm=%u zx100=%u gq12=%u backmic=%d",
                          condition ? condition : "", value, az_lv, az_wm, az_zx,
                          vdi_az_gain_q12(az_new), az_back_mic_sent ? 1 : 0);
        }
        if (handled && do_log) {
            vdi_diag_logf("AdapterSetExtraParams effect_bypass key=%d cond=%s val=%s eff=%d hvs=%d c19=%u sdt=%d rmode=%d sd0=%u bypass=1 rc=0",
                          (int)key, condition ? condition : "", value, eff_t, hvs_t, c19, sdt, rmode, sd0);
        }
    }
    return 0;
}

static int32_t adapter_get_extra_params(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,
                                        const char *condition, char *value, uint32_t valueLen) {
    if (!self || !value || valueLen == 0) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    if (condition && (vdi_str_icontains(condition, "systemAudioZoomSupport") ||
                      vdi_str_icontains(condition, "audio_zoom_support"))) {
        snprintf(value, valueLen, "true");
        return 0;
    }
    if (condition && (vdi_str_icontains(condition, "audio_zoom") ||
                      vdi_str_icontains(condition, "wind_noise") ||
                      vdi_str_icontains(condition, "zoom_ratio"))) {
        uint64_t az = __atomic_load_n(&a->audio_zoom_atomic, __ATOMIC_ACQUIRE);
        uint32_t lv = vdi_az_level(az);
        uint32_t wm = vdi_az_wind_mode(az);
        uint32_t hpf = (wm == VDI_AZ_WIND_FORCE_ON || (wm == VDI_AZ_WIND_AUTO && lv > 0u)) ? 1u : 0u;
        double mid_g = 1.0, side_g = 1.0;
        vdi_az_compute_gains(az, &mid_g, &side_g);
        snprintf(value, valueLen,
                 "audio_zoom=%u;wind_noise=%u;wind_mode=%u;zoom_ratio=%.2f;mid_gain=%.3f;side_gain=%.3f;",
                 lv, hpf, wm, (double)vdi_az_zoom_x100(az) / 100.0, mid_g, side_g);
        return 0;
    }
    bool q_effect = (key == AUDIO_VDI_EXT_PARAM_KEY_EFFECT) ||
                    (condition && (vdi_str_icontains(condition, "effect") ||
                                   vdi_str_icontains(condition, "histen") ||
                                   vdi_str_icontains(condition, "spatial_dap") ||
                                   vdi_str_icontains(condition, "hvs") ||
                                   vdi_str_icontains(condition, "spatial") ||
                                   vdi_str_icontains(condition, "spatialdevicetype") ||
                                   vdi_str_icontains(condition, "spatial_device_type") ||
                                   vdi_str_icontains(condition, "integration_hvs") ||
                                   vdi_str_icontains(condition, "bypass") ||
                                   strstr(condition, "code=19") != NULL ||
                                   strstr(condition, "code:19") != NULL ||
                                   vdi_str_icontains(condition, "roommode") ||
                                   vdi_str_icontains(condition, "room_mode")));
    if (q_effect) {
        bool q_local_hvs_only = (condition != NULL &&
            (vdi_str_icontains(condition, "spatialdevicetype") ||
             vdi_str_icontains(condition, "spatial_device_type") ||
             vdi_str_icontains(condition, "integration_hvs") ||
             vdi_str_icontains(condition, "roommode") ||
             vdi_str_icontains(condition, "room_mode")) &&
            !vdi_str_icontains(condition, "spatial_dap") &&
            !vdi_str_icontains(condition, "bt_spatial") &&
            !vdi_str_icontains(condition, "head_tracker"));
        pthread_mutex_lock(&a->lock);
        if (!q_local_hvs_only && a->ctrl_fd >= 0) {
            struct dijun_audio_profile_cfg live_p;
            memset(&live_p, 0, sizeof(live_p));
            if (sc_rpc(a->ctrl_fd, &a->req_seq, DIJUN_AUDIO_OP_GET_AUDIO_PROFILE,
                       NULL, 0, &live_p, sizeof(live_p), NULL, NULL, 0, NULL) == 0) {
                a->spatial_dap_dax3_active = (live_p.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP);
                a->spatial_dap_dax3_ui_profile = live_p.spatial_dap_dax3_profile;
                int32_t dsp_p = dijun_r4p10_dax3_ui_to_dsp(live_p.spatial_dap_dax3_profile);
                a->spatial_dap_profile_id = (dsp_p >= 0) ? (uint32_t)dsp_p : 0u;
            }
            vdi_sync_spatial_state_from_bridge_locked(a);
        }
        bool bypass = a->hvs_bypass;
        bool dax3_on = a->spatial_dap_dax3_active;
        uint32_t dax3_ui_prof = a->spatial_dap_dax3_ui_profile;
        bool dax3_sp_bypass = a->dax3_spatial_bypass;
        bool bt_sp_on = a->bt_spatial_active;
        bool bt_ht_on = a->bt_ht_active;
        uint32_t bt_sp_codec = a->bt_spatial_codec;
        uint32_t bt_rseq = a->bt_ht_recenter_seq;
        uint32_t bt_rcnt = a->bt_ht_recenter_count;
        bool histen_muted = a->histen_muted_by_spatial_dap;
        bool hvs_muted = a->hvs_muted_by_spatial_dap;
        uint32_t dprof = a->spatial_dap_profile_id;
        uint32_t msw = a->effect_mutex_switches;
        int32_t eff_t = a->last_effect_type;
        int32_t hvs_t = a->last_hvs_type;
        int32_t sdt = a->last_spatial_device_type;
        int32_t rmode = a->last_room_mode;
        uint32_t c19 = a->code19_ack_count;
        uint32_t sd0 = a->spatial_dev0_bypass_count;
        pthread_mutex_unlock(&a->lock);
        if (q_local_hvs_only) {
            snprintf(value, valueLen,
                     "hvs_bypass=%d;spatial_bypass=1;effect_bypass=1;"
                     "spatial_device_type=%d;room_mode=%d;spatial_dev0_bypass=%u;soc_hifi_avail=0;"
                     "spatial_dap_dax3=%d;spatial_dap_dax3_profile=%u;bt_spatial=%d;bt_ht=%d;",
                     bypass ? 1 : 0, sdt, rmode, sd0,
                     dax3_on ? 1 : 0, dax3_ui_prof, bt_sp_on ? 1 : 0, bt_ht_on ? 1 : 0);
            return 0;
        }
        snprintf(value, valueLen,
                 "hvs_bypass=%d;spatial_bypass=1;effect_bypass=1;spatial_dap_dax3=%d;"
                 "spatial_dap_dax3_profile=%u;dax3_spatial_bypass=%d;"
                 "bt_spatial_audio_enable=%d;bt_head_tracker_enable=%d;"
                 "bt_head_tracker_recenter_seq=%u;bt_ht_recenter_cnt=%u;"
                 "bt_spatial=%d;bt_ht=%d;bt_spatial_codec=%u;spatial_dap_profile=%u;"
                 "histen_muted=%d;hvs_muted=%d;effect_mutex_sw=%u;effect_type=%d;hvs_type=%d;"
                 "code19_ack=%u;spatial_device_type=%d;room_mode=%d;spatial_dev0_bypass=%u;soc_hifi_avail=0;",
                 bypass ? 1 : 0, dax3_on ? 1 : 0, dax3_ui_prof, dax3_sp_bypass ? 1 : 0,
                 bt_sp_on ? 1 : 0, bt_ht_on ? 1 : 0, bt_rseq, bt_rcnt,
                 bt_sp_on ? 1 : 0, bt_ht_on ? 1 : 0, bt_sp_codec, dprof,
                 histen_muted ? 1 : 0, hvs_muted ? 1 : 0, msw,
                 eff_t, hvs_t, c19, sdt, rmode, sd0);
        return 0;
    }
    if (condition && (strstr(condition, "premium_notification") != NULL ||
                      strstr(condition, "coolingcase") != NULL ||
                      strstr(condition, "COOLINGCASE") != NULL ||
                      strstr(condition, "voice_hall_state") != NULL ||
                      strstr(condition, "hall") != NULL)) {
        /* Disables Huawei flip-cover Hall (bit 8=0) & cooling-case thermal poll (bit 9=0) cleanly */
        snprintf(value, valueLen, "0");
        return 0;
    }
    if (condition && strstr(condition, "audio_record_4_plus_2_channel") != NULL) {
        snprintf(value, valueLen, "false");
        return 0;
    }
    if (condition && (strstr(condition, "mic_num") != NULL || strstr(condition, "hardware_info") != NULL)) {
        snprintf(value, valueLen, "2");
        return 0;
    }
    if (condition && (strstr(condition, "route") != NULL || strstr(condition, "speaker_volume_index") != NULL)) {
        pthread_mutex_lock(&a->lock);
        uint32_t rt = a->has_explicit_out_route ? a->explicit_out_route : DIJUN_AUDIO_ROUTE_SPEAKER;
        int32_t vidx = a->last_speaker_vol_index;
        pthread_mutex_unlock(&a->lock);
        uint32_t pin = route_id_to_out_pin(rt);
        snprintf(value, valueLen, "attr-route=%u;speaker_volume_index=%d;", pin, vidx);
        return 0;
    }
    /* R3P3-B: Eliminate repeated AudioGetExtraParamsVdi ret=-95 storms on OHOS 7.0 audio_server */
    if (condition && (vdi_str_icontains(condition, "record_algo_first_ts") ||
                      vdi_str_icontains(condition, "first_ts") ||
                      vdi_str_icontains(condition, "SMARTPA_LOWPOWER") ||
                      vdi_str_icontains(condition, "smartpa"))) {
        snprintf(value, valueLen, "0");
        return 0;
    }
    if (condition && (vdi_str_icontains(condition, "usb_headset") ||
                      vdi_str_icontains(condition, "usb_dac") ||
                      vdi_str_icontains(condition, "bit_perfect") ||
                      vdi_str_icontains(condition, "hifi"))) {
        struct vdi_pnp_state_info pnp;
        read_pnp_state_ex(&pnp);
        int conn = (pnp.active && pnp.out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 1 : 0;
        snprintf(value, valueLen, "connected=%d;max_rate_hz=%u;dsd=%d;bit_perfect=%d;",
                 conn, conn ? pnp.usb_max_rate_hz : 0u,
                 conn ? (pnp.usb_dsd ? 1 : 0) : 0,
                 conn ? (pnp.usb_bit_perfect ? 1 : 0) : 0);
        return 0;
    }
    if (condition && (vdi_str_icontains(condition, "offload") ||
                      vdi_str_icontains(condition, "ultra_fast") ||
                      vdi_str_icontains(condition, "head_track") ||
                      vdi_str_icontains(condition, "wakeup"))) {
        snprintf(value, valueLen, "false");
        return 0;
    }
    if (condition && (vdi_str_icontains(condition, "call_status") ||
                      vdi_str_icontains(condition, "voice_call") ||
                      vdi_str_icontains(condition, "audio_mode"))) {
        pthread_mutex_lock(&a->lock);
        uint32_t cm = a->explicit_call_mode;
        pthread_mutex_unlock(&a->lock);
        snprintf(value, valueLen, "call_mode=%u;", cm);
        return 0;
    }
    if (condition && (vdi_str_icontains(condition, "abs_vol") ||
                      vdi_str_icontains(condition, "volume_group") ||
                      vdi_str_icontains(condition, "low_latency") ||
                      vdi_str_icontains(condition, "scene_support"))) {
        snprintf(value, valueLen, "0");
        return 0;
    }
    pthread_mutex_lock(&a->lock);
    bool log_unk = (a->extra_unknown_log_cnt < 16u);
    if (log_unk) a->extra_unknown_log_cnt++;
    pthread_mutex_unlock(&a->lock);
    if (log_unk) {
        vdi_diag_logf("GetExtraParams unsupported key=%d cond=%.96s",
                      (int)key, condition ? condition : "");
    }
    value[0] = '\0';
    return -ENOTSUP;
}

static int32_t adapter_create_call_transfer(struct IAudioAdapterVdi *self) {
    if (!self) return -EINVAL;
    vdi_diag_logf("CreateCallTransfer ok");
    return 0;
}

static int32_t adapter_set_phone_call_scene(struct IAudioAdapterVdi *self, int32_t scene) {
    struct vdi_adapter *a = (struct vdi_adapter *)self;
    if (!a) return -EINVAL;
    bool enter_call = (scene != 0);
    uint32_t target_mode = enter_call ? DIJUN_AUDIO_MODE_IN_CALL : DIJUN_AUDIO_MODE_NORMAL;
    uint32_t chosen_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    struct vdi_pnp_state_info pnp;
    read_pnp_state_ex(&pnp);

    pthread_mutex_lock(&a->lock);
    if (enter_call) {
        chosen_route = adapter_choose_call_entry_route_locked(a, &pnp, DIJUN_AUDIO_MODE_IN_CALL);
    }
    int rc = adapter_send_call_mode_dedup_locked(a, enter_call ? chosen_route : 0u, target_mode);
    if (rc == 0) {
        vdi_adapter_set_explicit_in_call_locked(a, enter_call);
        vdi_adapter_set_explicit_call_mode_locked(a, target_mode);
        if (!enter_call) {
            a->explicit_out_in_call = false;
            if (a->has_explicit_out_route && vdi_is_pnp_headset_route(a->explicit_out_route) &&
                pnp.seq > 0ull && !pnp.active) {
                a->has_explicit_out_route = false;
            }
            if (a->has_explicit_out_route && a->explicit_out_route == DIJUN_AUDIO_ROUTE_EARPIECE) {
                chosen_route = vdi_resolve_pnp_out_route(
                    DIJUN_AUDIO_ROUTE_SPEAKER, false, false, false, &pnp);
                if (vdi_is_pnp_headset_route(chosen_route)) {
                    a->has_explicit_out_route = false;
                } else {
                    a->explicit_out_route = chosen_route;
                }
                (void)adapter_send_route_dedup_locked(a, chosen_route, DIJUN_AUDIO_MODE_NORMAL, false);
            } else {
                chosen_route = a->has_explicit_out_route
                                   ? a->explicit_out_route
                                   : vdi_resolve_pnp_out_route(
                                         DIJUN_AUDIO_ROUTE_SPEAKER, false, false, false, &pnp);
            }
        }
    }
    pthread_mutex_unlock(&a->lock);
    vdi_diag_logf("SetPhoneCallScene scene=%d target_mode=%u route=%u rc=%d",
                  scene, target_mode, chosen_route, rc);
    return rc;
}

/* ---------------- IAudioManagerVdi Methods ---------------- */

static int32_t manager_get_all_adapters(struct IAudioManagerVdi *self,
                                        struct AudioAdapterDescriptorVdi *descs,
                                        uint32_t *descsLen) {
    (void)self;
    if (!descs || !descsLen || *descsLen == 0) return -EINVAL;
    int fd = connect_audio_bridge();
    if (fd < 0) { *descsLen = 0; return fd; }
    struct dijun_audio_status_resp st = {0};
    uint32_t seq = 0;
    int rc = sc_rpc(fd, &seq, DIJUN_AUDIO_OP_STATUS, NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL);
    close(fd);
    if (rc != 0 || !st.backend_ready) { *descsLen = 0; return rc ? rc : -ENODEV; }

    char *aname = strdup("primary");
    char *p_spk = strdup("speaker");
    char *p_mic = strdup("microphone");
    struct AudioPortVdi *ports = calloc(2, sizeof(*ports));
    if (!aname || !p_spk || !p_mic || !ports) {
        free(aname); free(p_spk); free(p_mic); free(ports);
        *descsLen = 0u;
        return -ENOMEM;
    }
    ports[0] = (struct AudioPortVdi){ .dir = PORT_VDI_OUT, .portId = 0u, .portName = p_spk };
    ports[1] = (struct AudioPortVdi){ .dir = PORT_VDI_IN,  .portId = 1u, .portName = p_mic };
    descs[0] = (struct AudioAdapterDescriptorVdi){ .adapterName = aname, .ports = ports, .portsLen = 2u };

    /* GAP-L3-P0-2: Expose "usb" adapter alongside "primary" when caller buffer holds >= 2
     * descriptors so OHOS AudioManagerVendorFindAdapterPos("usb") succeeds instead of
     * failing LoadAdapter("usb") with rc=20 ("can not find adapterName(usb) pos"). */
    if (*descsLen >= 2u) {
        char *uname = strdup("usb");
        char *u_spk = strdup("Usb_arm_speaker");
        char *u_mic = strdup("Usb_arm_mic");
        struct AudioPortVdi *uports = calloc(2, sizeof(*uports));
        if (!uname || !u_spk || !u_mic || !uports) {
            free(uname); free(u_spk); free(u_mic); free(uports);
            free(aname); free(p_spk); free(p_mic); free(ports);
            memset(&descs[0], 0, sizeof(descs[0]));
            *descsLen = 0u;
            return -ENOMEM;
        }
        uports[0] = (struct AudioPortVdi){ .dir = PORT_VDI_OUT, .portId = 0u, .portName = u_spk };
        uports[1] = (struct AudioPortVdi){ .dir = PORT_VDI_IN,  .portId = 1u, .portName = u_mic };
        descs[1] = (struct AudioAdapterDescriptorVdi){ .adapterName = uname, .ports = uports, .portsLen = 2u };
        *descsLen = 2u;
    } else {
        *descsLen = 1u;
    }
    return 0;
}

/* R3P3-B 2B: One-shot background AIDL call-path pre-warmer.
 * Triggers xr_bndk_ensure_ready() inside sidecar via a brief RINGTONE -> NORMAL
 * transition right after LoadAdapter("primary") so Call #1 avoids the 200ms+ cold
 * dlopen(libbinder_ndk.so) + AIDL port discovery stall.
 * Exits immediately after one shot: ZERO persistent threads, ZERO periodic wakeups,
 * ZERO ALSA PCM opens, ZERO deep-sleep drain. Aborts restoring NORMAL if a real call
 * arrives concurrently (TOCTOU-free via a->lock check before NORMAL). */
static void *adapter_call_warmup_worker(void *arg) {
    struct vdi_adapter *a = (struct vdi_adapter *)arg;
    if (!a) return NULL;
    if (__atomic_load_n(&a->warmup_cancel_atomic, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&a->call_state_touched_atomic, __ATOMIC_ACQUIRE) != 0u) {
        return NULL;
    }
    int wfd = connect_audio_bridge();
    if (wfd < 0) return NULL;
    struct timeval wtv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(wfd, SOL_SOCKET, SO_RCVTIMEO, &wtv, sizeof(wtv));
    (void)setsockopt(wfd, SOL_SOCKET, SO_SNDTIMEO, &wtv, sizeof(wtv));

    uint32_t seq = 0u;
    struct dijun_audio_status_resp st = {0};
    int rc = sc_rpc(wfd, &seq, DIJUN_AUDIO_OP_STATUS, NULL, 0, &st, sizeof(st), NULL, NULL, 0, NULL);
    if (rc != 0 || !st.backend_ready || st.call_mode != DIJUN_AUDIO_MODE_NORMAL || st.fk_incall_active != 0u) {
        close(wfd);
        return NULL;
    }
    if (__atomic_load_n(&a->warmup_cancel_atomic, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&a->call_state_touched_atomic, __ATOMIC_ACQUIRE) != 0u) {
        close(wfd);
        return NULL;
    }

    struct dijun_audio_route_req wreq = {
        .route_id = DIJUN_AUDIO_ROUTE_SPEAKER,
        .call_mode = DIJUN_AUDIO_MODE_RINGTONE,
    };
    int wrc = sc_rpc(wfd, &seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                     &wreq, sizeof(wreq), NULL, 0, NULL, NULL, 0, NULL);
    if (wrc == 0) {
        pthread_mutex_lock(&a->lock);
        bool still_idle = (__atomic_load_n(&a->call_state_touched_atomic, __ATOMIC_ACQUIRE) == 0u &&
                           !a->explicit_in_call &&
                           a->explicit_call_mode == DIJUN_AUDIO_MODE_NORMAL);
        if (still_idle) {
            struct dijun_audio_route_req nreq = {
                .route_id = DIJUN_AUDIO_ROUTE_SPEAKER,
                .call_mode = DIJUN_AUDIO_MODE_NORMAL,
            };
            int nrc = sc_rpc(wfd, &seq, DIJUN_AUDIO_OP_SET_CALL_MODE,
                             &nreq, sizeof(nreq), NULL, 0, NULL, NULL, 0, NULL);
            if (nrc == 0) {
                a->rpc_call_mode_known = true;
                a->rpc_last_call_mode = DIJUN_AUDIO_MODE_NORMAL;
            }
        }
        pthread_mutex_unlock(&a->lock);
    }
    close(wfd);
    vdi_diag_logf("CallWarmup done wrc=%d", wrc);
    return NULL;
}

static int32_t manager_load_adapter(struct IAudioManagerVdi *self,
                                    const struct AudioAdapterDescriptorVdi *desc,
                                    struct IAudioAdapterVdi **out) {
    (void)self;
    if (!desc || !desc->adapterName || !out) return -EINVAL;
    bool is_primary = (strcmp(desc->adapterName, "primary") == 0);
    bool is_usb = (strcmp(desc->adapterName, "usb") == 0);
    if (!is_primary && !is_usb) return -EINVAL;
    *out = NULL;

    int fd = connect_audio_bridge();
    if (fd < 0) return fd;

    struct vdi_adapter *a = calloc(1, sizeof(*a));
    if (!a) { close(fd); return -ENOMEM; }
    pthread_mutex_init(&a->lock, NULL);
    pthread_mutex_init(&a->b11_mu, NULL);
    a->b11_ms_cfg.version = 1u;
    a->b11_ozo_cfg.version = 1u;
    a->b11_sea_cfg.version = 1u;
    a->ctrl_fd = fd;
    a->spat_ctrl_fd = -1;
    a->ht_ctrl_fd = -1;
    a->is_usb_adapter = is_usb;
    a->hvs_bypass = true;
    a->hvs_bypass_pre_spatial_dap = true;
    a->last_spatial_device_type = -1;
    a->last_room_mode = -1;
    a->last_speaker_vol_index = -1;
    __atomic_store_n(&a->audio_zoom_atomic,
                     vdi_az_pack(0u, VDI_AZ_WIND_AUTO, false, false, false,
                                 VDI_AZ_ZOOM_MIN_X100, VDI_AZ_GAIN_MIN_Q12),
                     __ATOMIC_RELEASE);

    a->api.InitAllPorts = adapter_init_ports;
    a->api.CreateRender = adapter_create_render;
    a->api.DestroyRender = adapter_destroy_render;
    a->api.CreateCapture = adapter_create_capture;
    a->api.DestroyCapture = adapter_destroy_capture;
    a->api.GetPortCapability = adapter_get_port_capability;
    a->api.SetPassthroughMode = (__typeof__(a->api.SetPassthroughMode))vdi_unsupported;
    a->api.GetPassthroughMode = (__typeof__(a->api.GetPassthroughMode))vdi_unsupported;
    a->api.GetDeviceStatus = (__typeof__(a->api.GetDeviceStatus))vdi_unsupported;
    a->api.UpdateAudioRoute = adapter_update_route;
    a->api.ReleaseAudioRoute = adapter_release_route;
    a->api.SetMicMute = adapter_set_mic_mute;
    a->api.GetMicMute = adapter_get_mic_mute;
    a->api.SetVoiceVolume = adapter_set_voice_vol;
    a->api.SetExtraParams = adapter_set_extra_params;
    a->api.GetExtraParams = adapter_get_extra_params;
    for (size_t i = 0; i < 4; i++) a->api.donorExtensions[i] = vdi_unsupported;
    a->api.CreateCallTransfer = adapter_create_call_transfer;
    a->api.SetPhoneCallScene = adapter_set_phone_call_scene;

    if (is_primary) {
        const char *no_warm = getenv("DIJUN_AUDIO_VDI_DISABLE_WARMUP");
        if (!no_warm || strcmp(no_warm, "1") != 0) {
            if (pthread_create(&a->warmup_tid, NULL, adapter_call_warmup_worker, a) == 0) {
                a->warmup_thread_started = true;
            }
        }
    }

    *out = &a->api;
    return 0;
}

static int32_t manager_unload_adapter(struct IAudioManagerVdi *self, struct IAudioAdapterVdi *adapter) {
    (void)self;
    if (!adapter) return -EINVAL;
    struct vdi_adapter *a = (struct vdi_adapter *)adapter;
    bool join_warm = false;
    pthread_t wtid = 0;
    pthread_mutex_lock(&a->lock);
    if (a->active_renders > 0 || a->active_captures > 0) {
        pthread_mutex_unlock(&a->lock);
        return -EBUSY;
    }
    __atomic_store_n(&a->warmup_cancel_atomic, 1u, __ATOMIC_RELEASE);
    if (a->warmup_thread_started) {
        wtid = a->warmup_tid;
        a->warmup_thread_started = false;
        join_warm = true;
    }
    pthread_mutex_unlock(&a->lock);

    if (join_warm) {
        (void)pthread_join(wtid, NULL);
    }

    pthread_mutex_lock(&a->lock);
    if (a->spat_ctrl_fd >= 0) { close(a->spat_ctrl_fd); a->spat_ctrl_fd = -1; }
    if (a->ht_ctrl_fd >= 0) { close(a->ht_ctrl_fd); a->ht_ctrl_fd = -1; }
    if (a->ctrl_fd >= 0) { close(a->ctrl_fd); a->ctrl_fd = -1; }
    pthread_mutex_unlock(&a->lock);
    pthread_mutex_destroy(&a->b11_mu);
    pthread_mutex_destroy(&a->lock);
    free(a);
    return 0;
}

static int32_t manager_release(struct IAudioManagerVdi *self) {
    (void)self;
    return 0;
}

static void log_vdi_identity_once(void) {
    pthread_mutex_lock(&g_diag_mu);
    int fd = vdi_diag_open_and_init_locked();
    if (fd >= 0) close(fd);
    pthread_mutex_unlock(&g_diag_mu);
}

struct IAudioManagerVdi *AudioManagerCreateIfInstance(void) {
    log_vdi_identity_once();
    static struct IAudioManagerVdi g_manager = {
        .GetAllAdapters = manager_get_all_adapters,
        .LoadAdapter = manager_load_adapter,
        .UnloadAdapter = manager_unload_adapter,
        .ReleaseAudioManagerObject = manager_release,
    };
    return &g_manager;
}

int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *manager) {
    (void)manager;
    return 0;
}
