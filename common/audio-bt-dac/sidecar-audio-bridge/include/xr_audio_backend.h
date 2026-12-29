/* SPDX-License-Identifier: Apache-2.0
 * xr_audio_backend.h - Bionic [vendor] namespace XRING O1 Stage B audio backend
 * Full-Power Dual-Speaker Acoustics (18dB/409 + CAL_R gating + 200% vocal boost
 * + landscape 180-deg pre-crossover L/R swap + Original/SpatialDap dual sound effect backend),
 * W47 BT Audio Grand Slam (LHDC V5 + LDAC + L2HC + LC3 + ASHA + AAC + SBC),
 * Track D ADSP bidirectional silent incall-rec (pcmC0D15c), and
 * Type-C zero-pop mute-ramp + external USB DAC Bit-Perfect hardware sample-rate passthrough.
 */
#ifndef XR_AUDIO_BACKEND_H
#define XR_AUDIO_BACKEND_H

#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include "xr_spatial_dap_dap.h"
#include "xr_usb_dac.h"
#include "xr_btaudio_offload.h"
#include "xr_btaudio_lhdcv5.h"
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XR_MAX_AUDIO_STREAMS 16
#define XR_AUDIO_PLAYBACK_FE_SLOTS 4u

#define XR_AUDIO_ROUTE_XML_ODM          "/odm/etc/audio/sku_xring/audio_route_config.xml"
#define XR_AUDIO_ROUTE_XML_VENDOR       "/vendor/etc/audio/phone/audio_route_config.xml"
#define XR_AUDIO_BRIDGE_BUILD_TAG       "r8r6-audio-r2-20261217"
#define XR_AUDIO_BACKEND_REV            "r8r7-audio-20261217"
#define XR_AUDIO_SPK_SOFT_SETTLE_MS     10u
#define XR_AUDIO_SPK_SOFT_RAMP_STEPS    8u
#define XR_AUDIO_SET_ROUTE_WAIT_MS      25u
#define XR_AUDIO_DIAG_LOG_DEFAULT       "/data/vendor/audio_vdi_diag.log"
#define XR_DP_AUDIO_POLICY_DEFAULT      "/data/vendor/dijun/dp_audio_policy.conf"
#define XR_DP_AUDIO_STATE_DEFAULT       "/data/vendor/dijun/dp_audio.state"
#define XR_AUDIO_DP_MAX_CH              8u
#define XR_AUDIO_PROFILE_CONF_DEFAULT   "/data/vendor/dijun/audio_profile.conf"
#define XR_AUDIO_EFFECTS_CONF_DEFAULT   "/data/vendor/dijun/audio_effects.conf"
#define XR_AUDIO_SEED_VERSION_DEFAULT   "/data/vendor/dijun/audio_seed.version"
#define XR_AUDIO_SEED_VERSION           2u
#define XR_AUDIO_RUNTIME_STATE_DEFAULT  "/data/vendor/dijun/audio_runtime.state"
#define XR_AUDIO_BACKEND_ACK_DEFAULT    "/data/vendor/dijun/audio_backend_ack.state"
#define XR_AUDIO_PNP_STATE_DEFAULT      "/data/vendor/dijun/audio_pnp.state"
#define XR_AUDIO_DIAG_CAP_BYTES         (256u * 1024u)
#define XR_AUDIO_PCM_DEV_INCALL_REC     15u /* audio_resource_config.xml:33 <device name="record incall" id="15"/> */
#define XR_AUDIO_PCM_DEV_USB_DAC_BASE   0x100u
#define XR_AUDIO_USB_PCM_PERIOD_COUNT   6u  /* R4-A2: 6 periods (120ms @ 20ms) steady-state USB jitter cushion */

/* OS4 libtinyalsav2.so mixer_ctl_get_type() enum ABI (verified via disassembly: kernel type - 1) */
#define XR_MIXER_CTL_TYPE_BOOL          0
#define XR_MIXER_CTL_TYPE_INT           1
#define XR_MIXER_CTL_TYPE_ENUM          2
#define XR_MIXER_CTL_TYPE_BYTE          3
#define XR_MIXER_CTL_TYPE_IEC958        4
#define XR_MIXER_CTL_TYPE_INT64         5
#define XR_MIXER_CTL_TYPE_UNKNOWN       6

/* R3.5.7-C pop-free Type-C switching & latency tuning (3a/3b):
 * - zero pre-roll lets CS35L43 SmartPA (speaker/earpiece, 40ms) or a freshly powered USB DAC
 *   charge pump (30ms) reach steady state before the first non-zero sample;
 * - fade-in is a linear 0.0 -> 1.0 ramp (>=30ms) applied after SpatialDap + speaker DSP;
 * - deferred USB attach throttle compressed from 35ms -> 10ms. */
#define XR_AUDIO_POP_GUARD_PREROLL_SPK_MS        40u
#define XR_AUDIO_POP_GUARD_PREROLL_USB_MS        30u
#define XR_AUDIO_POP_GUARD_FADE_MS               30u
#define XR_AUDIO_USB_DEFERRED_ATTACH_THROTTLE_MS 10ull

/* b000030 T3: OS4.0.5.0 dual CS35L43 hardware Amp Gain (18 / 18 dB) paired with
 * post-DSP1 Digital PCM Volume (cs35l43.c:2413 confirms 0.25 dB/step volume sits AFTER DSP1,
 * 409 = 0.00 dB) aligned to zero-clipping acoustic budget alongside permanent cavity EQ and
 * lowered dyn_peq/lookahead protection in dijun_speaker_dsp.h:
 *   - Bottom main speaker: 397 (-3.00 dB) — OS4 Multi-Band DRC + RDL + Protect Lite + NLC ON.
 *   - Top micro-speaker:   389 (-5.00 dB) — OS4 DRC/NLC bypassed, extra margin for micro-cavity.
 * Unlocked STRICTLY AND ONLY when BOTH real factory persist CAL_R ([6500..14000] from
 * /mnt/vendor/persist/audio/crus_calr.{bin,txt}) AND live ALSA card0 CS35L43 Halo DSP Protection
 * (DSP Mode==1 Play + PCM Source==DSP + live CAL_R > 0) are verified active. */
#define XR_SPEAKER_AMP_GAIN_MAX_PROTECTED 18
#define XR_SPEAKER_B_AMP_GAIN_PROTECTED   18
#define XR_SPEAKER_T_AMP_GAIN_MEDIA       18
#define XR_SPEAKER_T_AMP_GAIN_VOICE       13
#define XR_SPEAKER_B_DIG_VOL_PROTECTED    397 /* -3.00 dB b000030 Bottom post-DSP1 headroom */
#define XR_SPEAKER_T_DIG_VOL_PROTECTED    389 /* -5.00 dB b000030 Top post-DSP1 headroom */
#define XR_SPEAKER_CAL_AMBIENT_DEFAULT    25  /* 25 degC nominal ambient temp for Protect Lite */

/* Conservative margin when Halo DSP + CAL_R verified but speaker_full_power explicitly set to 0 */
#define XR_SPEAKER_B_AMP_GAIN_SAFE        15
#define XR_SPEAKER_T_AMP_GAIN_SAFE        13
#define XR_SPEAKER_B_DIG_VOL_SAFE         401 /* -2.0 dB */
#define XR_SPEAKER_T_DIG_VOL_SAFE         393 /* -4.0 dB */

/* Unprotected fail-safe redline when Halo DSP is NOT verified running on ALSA card 0
 * (matches OS4 audio_route_config.xml nominal Amp Gain = 10 + ASPRX1 + soft coil guard) */
#define XR_SPEAKER_AMP_GAIN_UNPROTECTED   10
#define XR_SPEAKER_B_DIG_VOL_UNPROTECTED  401 /* -2.0 dB fail-safe */
#define XR_SPEAKER_T_DIG_VOL_UNPROTECTED  397 /* -3.0 dB fail-safe */

#define XR_SPEAKER_SOFT_LIMIT_KNEE_S16    DIJUN_SPK_SOFT_KNEE_S16
#define XR_SPEAKER_SOFT_LIMIT_CEIL_S16    DIJUN_SPK_SOFT_CEIL_S16

/* Real ALSA card 0 CS35L43 Halo DSP hardware verification snapshot (cs35l43.c kcontrols) */
struct xr_cs35l43_dsp_probe {
    int  preload_b;       /* "B DSP1 Preload Switch" (1 == preloaded) */
    int  preload_t;       /* "T DSP1 Preload Switch" (1 == preloaded) */
    int  dsp_mode_b;      /* "B DSP Mode" (0=Stop/Bypass, 1=Play running, 2=Calib) */
    int  dsp_mode_t;      /* "T DSP Mode" (0=Stop/Bypass, 1=Play running, 2=Calib) */
    bool fw_prot_b;       /* "B DSP1 Firmware" == "Protection" */
    bool fw_prot_t;       /* "T DSP1 Firmware" == "Protection" */
    bool pcm_src_dsp_b;   /* "B PCM Source" == "DSP" or "DSP FS2" */
    bool pcm_src_dsp_t;   /* "T PCM Source" == "DSP" or "DSP FS2" */
    int  live_calr_b;     /* Effective live XM CAL_R (Get CAL_R or Set CAL_R/CAL_R_INIT; >0 iff cs_dsp.running) */
    int  live_calr_t;     /* Effective live XM CAL_R (Get CAL_R or Set CAL_R/CAL_R_INIT; >0 iff cs_dsp.running) */
    int  calr_get_b;      /* Raw "B DSP Get CAL_R" (CAL_R calibration output register) */
    int  calr_get_t;      /* Raw "T DSP Get CAL_R" (CAL_R calibration output register) */
    int  calr_init_b;     /* Live "B DSP Set CAL_R" readback (be32_to_cpu(CAL_R_INIT); 0 when !cs_dsp.running) */
    int  calr_init_t;     /* Live "T DSP Set CAL_R" readback (be32_to_cpu(CAL_R_INIT); 0 when !cs_dsp.running) */
    bool persist_calr_ok; /* Persisted factory CAL_R valid in [6500..14000] */
    bool cal_ambient_set; /* b000030 T3: true iff B/T "DSP Set CAL_AMBIENT"=25 succeeded with cs_dsp.running */
};

/* tinyalsav2 PCM flags & 64-bit config ABI (OS4.0.5.0 libtinyalsav2.so & kernel fk-dai-be.h) */
#define TINYALSA_PCM_OUT        0x00000000u
#define TINYALSA_PCM_IN         0x10000000u
#define TINYALSA_PCM_FORMAT_S16     0u /* PCM_FORMAT_S16_LE */
#define TINYALSA_PCM_FORMAT_S32     1u /* PCM_FORMAT_S32_LE */
#define TINYALSA_PCM_FORMAT_S24_LE  3u /* PCM_FORMAT_S24_LE (24-in-32) */
#define TINYALSA_PCM_FORMAT_S24_3LE 4u /* PCM_FORMAT_S24_3LE (packed 3B) */

struct tinyalsa_pcm_config {
    unsigned int  channels;
    unsigned int  rate;
    unsigned int  period_size;
    unsigned int  period_count;
    unsigned int  format;
    unsigned int  _pad0;
    unsigned long start_threshold;
    unsigned long stop_threshold;
    unsigned long silence_threshold;
    unsigned long silence_size;
    int           avail_min;
    int           _pad1;
};

#ifndef __cplusplus
_Static_assert(sizeof(struct tinyalsa_pcm_config) == 64,
               "tinyalsa_pcm_config must be 64 bytes for 64-bit OS4.0.5.0 libtinyalsav2.so ABI");
_Static_assert(offsetof(struct tinyalsa_pcm_config, start_threshold) == 0x18,
               "tinyalsa_pcm_config.start_threshold must be at +0x18");
_Static_assert(offsetof(struct tinyalsa_pcm_config, stop_threshold) == 0x20,
               "tinyalsa_pcm_config.stop_threshold must be at +0x20");
_Static_assert(offsetof(struct tinyalsa_pcm_config, avail_min) == 0x38,
               "tinyalsa_pcm_config.avail_min must be at +0x38");
#endif

struct xr_audio_stream {
    bool     in_use;
    bool     is_capture;
    bool     is_incall_rec;       /* true iff XRING ADSP bidirectional silent incall-rec (pcmC0D15c) */
    bool     bit_perfect_active;  /* true iff USB DAC Bit-Perfect raw passthrough active */
    bool     dp_bit_exact_active; /* MOD11-W5: true iff DP-1 MI2S0 raw s16/s24/s32 & up to 8ch LPCM passthrough */
    bool     dp_mi2s0_active;     /* MOD11-W5: true for ANY DP_AUX render stream so FK_XR_MI2S0_RX is always programmed/reset */
    uint32_t dp_be_rate_hz;       /* Negotiated FK_XR_MI2S0_RX BE rate (32000..192000) */
    uint32_t dp_be_bits;          /* Negotiated FK_XR_MI2S0_RX BE bit_width (strictly 16 or 24 per dp_hw_ctrl) */
    uint32_t dp_be_ch;            /* Negotiated FK_XR_MI2S0_RX BE channels (1..8) */
    uint32_t dp_be_pcm_fmt;       /* Negotiated FK_XR_MI2S0_RX enum pcm_format (0/1/3/4) */
    bool     uses_shared_cap;     /* true iff multiplexed over ctx->shared_cap_pcm (pcmC0D2c) */
    bool     cap_needs_prepare;   /* true only after STOP_CAPTURE so fresh opens keep R2 first-read prepare */
    bool     cap_inflight;        /* R3.5.7-H: true while pull_capture holds hardware outside stream_lock */
    bool     render_inflight;     /* R8-r5: true while commit_render runs blocking HW write outside stream_lock */
    bool     render_needs_prepare;/* R8-r5: deferred pcm_prepare/DROP from FLUSH/START while render_inflight */
    bool     render_io_pcm_close_pending; /* true iff tinyalsa_pcm was detached while render_inflight */
    bool     render_io_usb_fd_close_pending; /* true iff usb_dac_fd was detached while render_inflight */
    uint32_t render_epoch;        /* R8-r5: incremented on route/handle/stop/flush/close to fence stale writes */
    void    *render_io_pcm;       /* pinned tinyalsa handle during unlocked write (closed on return if detached) */
    int      render_io_usb_fd;    /* pinned usb_dac_fd during unlocked write (-1 if none) */
    bool     render_io_is_card0;  /* R8-r6: true while render_io_pcm occupies a card0 playback FE (until close done) */
    uint32_t render_io_card0_dev; /* R8-r6: card0 playback FE device id pinned by render_io_pcm */
    uint32_t render_io_pin_cnt;   /* R8-r6: protects render_io_pcm/usb_fd during concurrent interrupt_render_io */
    bool     render_io_abort;     /* R8-r6: atomic abort flag for in-flight shutdown interrupt */
    bool     bp_preroute_drain_pending; /* R8-r6: emit 1-period zero drain once pre-route fade completes */
    bool     running;
    bool     paused;
    bool     muted;
    uint32_t stream_id;
    uint32_t pcm_device_id;
    uint32_t sample_rate;         /* client/ring nominal sample rate (8000..384000) */
    uint32_t hw_sample_rate;      /* hardware PCM rate (48000 on card0 XR_media1) */
    uint32_t channels;
    uint32_t bit_width;           /* 16 / 24 / 32 */
    uint32_t bytes_per_frame;     /* 2 / 4 / 6 / 8 */
    uint32_t stream_flags;
    uint32_t volume_q20;          /* 0..1000000 (1.0 == 1000000) */
    int      shm_fd;              /* memfd shared with HMOS audio_host */
    int      evt_fd;              /* eventfd shared with HMOS audio_host */
    size_t   shm_bytes;
    struct dijun_audio_shm_ring *ring;
    void    *tinyalsa_pcm;        /* struct pcm * when real tinyalsav2 is active */
    int32_t  usb_dac_card_idx;    /* >= 1 when routed directly to external USB DAC card */
    int      usb_dac_fd;          /* direct /dev/snd/pcmC<N>D0p fd when opened via ioctl */
    uint32_t usb_dac_alsa_fmt;    /* DIJUN_ALSA_FMT_* */
    uint32_t ring_sample_fmt;     /* immutable SHM ring container format (DIJUN_ALSA_FMT_*) */
    uint32_t dop_dsd_rate;        /* 0=PCM, 64=DSD64 DoP/Native, 128=DSD128 DoP/Native, 256=DSD256 DoP/Native, 512=Native DSD512 */
    uint64_t usb_migrate_last_try_ms; /* rate-limiter for deferred USB card1+ attach */
    int32_t  usb_adc_card_idx;    /* >= 1 when capturing from external USB headset mic pcmC<N>D0c */
    int      usb_adc_fd;          /* direct /dev/snd/pcmC<N>D0c fd */
    uint32_t usb_adc_hw_rate;     /* USB mic hardware capture rate (48000 / 44100 / 16000) */
    uint32_t usb_adc_hw_ch;       /* USB mic hardware channels (1 or 2) */
    uint32_t usb_adc_hw_bits;     /* USB mic hardware bit depth (16 / 24 / 32) */
    uint64_t total_frames;
    uint64_t bit_perfect_bytes_tx;
    uint32_t bit_perfect_crc32;   /* running IEEE CRC32 of raw passthrough bytes */
    uint32_t capture_phase;
    bool     first_write_logged;
    uint32_t write_err_log_count;
    int32_t  last_write_err;
    uint32_t cap_err_streak;
    uint32_t cap_epoch;           /* R4P8-A1 R2: incremented on START/STOP/CLOSE to fence stale pulls */
    uint32_t cap_period_frames;   /* opened ALSA period_size for bounded single-period pcm_readi */
    uint64_t cap_last_err_log_ms;
    uint64_t cap_last_reopen_ms;
    float    limiter_env_gain;    /* per-stream smooth peak envelope gain [0.0..1.0] */
    struct dijun_spk_dsp_state spk_dsp;
    struct dijun_src48_state   src48;
    /* R3.5.7-C unified pop guard: pending digital-zero pre-roll frames on the active output
     * handle + lookahead sync hold so the first emerging non-zero sample ramps cleanly from 0. */
    uint32_t pop_guard_preroll_frames;
    uint32_t pop_guard_ramp_hold_frames;
    uint32_t pop_guard_fade_ms;
    uint32_t pop_guard_last_preroll_ms;
    uint64_t pop_guard_arms;
    uint64_t pop_guard_preroll_emitted;
    uint64_t pop_guard_dropped_frames;
};

struct xr_audio_ctx;

/* Optional telephony AIDL transport hooks (NULL in production -> built-in libbinder_ndk;
 * injectable in offline host tests to reproduce slow 150ms+ Binder RPCs under TSan). */
struct xr_bndk_ops {
    void *user_ctx;
    bool (*ensure_ready)(struct xr_audio_ctx *ctx, void *user_ctx);
    int  (*set_telephony_patch)(struct xr_audio_ctx *ctx, uint32_t route_id, void *user_ctx);
    int  (*reset_telephony_patch)(struct xr_audio_ctx *ctx, void *user_ctx);
    int  (*switch_audio_mode)(struct xr_audio_ctx *ctx, int32_t mode, void *user_ctx);
    int  (*set_voice_volume)(struct xr_audio_ctx *ctx, float vol, void *user_ctx);
    int  (*set_mic_mute)(struct xr_audio_ctx *ctx, bool muted, void *user_ctx);
    void (*release)(struct xr_audio_ctx *ctx, void *user_ctx);
};

struct xr_audio_ctx {
    bool     initialized;
    bool     mock_mode;
    bool     smartpa_protected;   /* true ONLY when libaudioserviceimpl + libcrussp active */
    bool     mic_muted;
    uint32_t call_mode;           /* enum dijun_audio_call_mode (accessed atomically) */
    uint32_t active_out_route;    /* enum dijun_audio_route_id */
    uint32_t active_in_route;     /* enum dijun_audio_route_id */
    bool     fk_incall_active;
    uint32_t voice_vol_q20;
    uint32_t next_stream_id;

    /* Dynamic Bionic [vendor] handles */
    void    *dl_tinyalsa;
    void    *dl_audioroute;
    void    *dl_crussp;
    void    *dl_binder_ndk;
    void    *ar_handle;           /* struct audio_route * */
    char     loaded_route_xml[256];
    char     active_path_out[64];
    char     active_fe_path_out[XR_AUDIO_PLAYBACK_FE_SLOTS][64];
    char     active_path_in[64];
    char     active_dev_out[64];
    char     active_dev_in[64];
    char     active_voice_path_out[64];
    char     active_voice_dev_out[64];
    char     active_voice_path_in[64];
    char     active_voice_dev_in[64];
    void    *incall_tx_pcm;
    void    *incall_rx_pcm;

    /* IModule/default + ITelephony AIDL call-audio coordinator state */
    bool     bndk_attempted;
    bool     aidl_incall_active;
    void    *bndk_cls_module;
    void    *bndk_cls_telephony;
    void    *bndk_module;
    void    *bndk_telephony;
    int32_t  cfg_tel_rx;
    int32_t  cfg_earpiece;
    int32_t  cfg_speaker;
    int32_t  cfg_wired_hs;
    int32_t  cfg_wired_hp;
    int32_t  cfg_usb_hs;
    int32_t  cfg_bt_sco;
    int32_t  active_tel_patch_id;

    /* R3.5.7-H async telephony AIDL worker: runs slow Binder RPCs holding ZERO locks so
     * COMMIT_RENDER / SET_ROUTE / SET_CALL_MODE never stall on 150-200ms Binder IPC.
     * Strict global lock order:
     *   stream_lock -> profile_lock -> cap_hw_lock -> bt_*.lock -> bndk_lock -> g_dsp_reprobe_mu -> g_br_diag_mu */
    const struct xr_bndk_ops *bndk_ops;
    pthread_mutex_t bndk_lock;
    pthread_cond_t  bndk_cv;
    pthread_cond_t  bndk_idle_cv;
    pthread_t       bndk_tid;
    bool            bndk_worker_started;
    bool            bndk_stop;
    bool            bndk_busy;
    bool            bndk_incall_pending;      /* atomic: async IN_CALL setup in flight */
    bool            bndk_stopping;            /* atomic: set in deinit prior to worker join */
    bool            bndk_lib_missing;         /* atomic: true ONLY when libbinder_ndk.so / symbols absent */
    bool            alsa_fallback_active;     /* atomic: true while ALSA dev=6 incall handles/routes active */
    bool            bndk_worker_in_call;      /* worker-private */
    bool            bndk_worker_patch_active; /* worker-private */
    bool            bndk_worker_ready_once;   /* worker-private */
    uint64_t        bndk_last_probe_fail_ms;  /* worker-private: bounded retry backoff for checkService */
    uint32_t        bndk_worker_applied_mode; /* worker-private */
    uint32_t        bndk_worker_applied_route;/* worker-private */
    uint32_t        bndk_dirty_flags;         /* protected by bndk_lock */
    uint64_t        bndk_desired_gen;         /* protected by bndk_lock */
    uint64_t        bndk_applied_gen;         /* protected by bndk_lock */
    uint32_t        bndk_desired_mode;        /* protected by bndk_lock */
    uint32_t        bndk_desired_route;       /* protected by bndk_lock */
    uint32_t        bndk_desired_voice_vol_q20; /* protected by bndk_lock */
    bool            bndk_desired_mic_muted;   /* protected by bndk_lock */
    uint32_t        bndk_applied_mode;        /* protected by bndk_lock (read/write under bndk_lock) */
    uint32_t        bndk_applied_route;       /* protected by bndk_lock (read/write under bndk_lock) */
    int32_t         bndk_applied_sink_cfg;    /* worker-private */
    uint32_t        bndk_applied_voice_vol_q20; /* worker-private */
    bool            bndk_applied_mic_muted;   /* worker-private */

    /* Function pointers from libtinyalsav2.so, libaudioroute.so & libbinder_ndk.so */
    void *(*fn_chk_svc)(const char *instance);
    void *(*fn_pcm_open)(unsigned int card, unsigned int device, unsigned int flags, const void *cfg);
    int   (*fn_pcm_is_ready)(const void *pcm);
    int   (*fn_pcm_close)(void *pcm);
    int   (*fn_pcm_writei)(void *pcm, const void *data, unsigned int frame_count);
    int   (*fn_pcm_readi)(void *pcm, void *data, unsigned int frame_count);
    const char *(*fn_pcm_get_error)(const void *pcm);
    int   (*fn_pcm_prepare)(void *pcm);
    int   (*fn_pcm_state)(void *pcm);
    int   (*fn_pcm_start)(void *pcm);
    int   (*fn_pcm_stop)(void *pcm);
    int   (*fn_pcm_wait)(void *pcm, int timeout_ms);

    void *(*fn_mixer_open)(unsigned int card);
    void  (*fn_mixer_close)(void *mixer);
    void *(*fn_mixer_get_ctl_by_name)(void *mixer, const char *name);
    unsigned int (*fn_mixer_get_num_ctls)(const void *mixer);
    void *(*fn_mixer_get_ctl)(void *mixer, unsigned int id);
    const char *(*fn_mixer_ctl_get_name)(const void *ctl);
    int   (*fn_mixer_ctl_get_type)(const void *ctl);
    unsigned int (*fn_mixer_ctl_get_num_values)(const void *ctl);
    int   (*fn_mixer_ctl_get_range_min)(const void *ctl);
    int   (*fn_mixer_ctl_get_range_max)(const void *ctl);
    int   (*fn_mixer_ctl_set_percent)(void *ctl, unsigned int id, int percent);
    int   (*fn_mixer_ctl_get_value)(void *ctl, unsigned int id);
    int   (*fn_mixer_ctl_set_value)(void *ctl, unsigned int id, int value);
    int   (*fn_mixer_ctl_set_array)(void *ctl, const void *array, size_t count);
    int   (*fn_mixer_ctl_set_enum_by_string)(void *ctl, const char *string);
    const char *(*fn_mixer_ctl_get_enum_string)(void *ctl, unsigned int enum_id);
    unsigned int (*fn_mixer_ctl_get_num_enums)(void *ctl);

    void *(*fn_ar_init)(unsigned int card, const char *xml_path);
    void  (*fn_ar_free)(void *ar);
    int   (*fn_ar_apply_and_update)(void *ar, const char *name);
    int   (*fn_ar_reset_and_update)(void *ar, const char *name);
    int   (*fn_usb_ioctl)(int fd, unsigned long req, void *arg);
    int   (*fn_usb_poll)(int fd, short events, int timeout_ms, short *out_revents);

    /* Top-level serialization lock for ctx->streams[], active routes, and USB/card0 handles.
     * Strict global lock order:
     *   stream_lock -> profile_lock -> cap_hw_lock -> bt_*.lock -> bndk_lock -> g_dsp_reprobe_mu -> g_br_diag_mu */
    pthread_mutex_t stream_lock;
    pthread_cond_t  cap_inflight_cv;    /* paired with stream_lock */
    pthread_cond_t  render_inflight_cv; /* paired with stream_lock (CLOCK_MONOTONIC) */
    bool            render_io_abort_all;/* R8-r6: atomic shutdown abort latch checked under stream_lock */
    bool            spk_amp_soft_pending; /* R8-r5: CS35L43 enabled muted; ramp to target after 1st zero period */
    uint64_t        spk_amp_soft_armed_ms; /* R8-r7: monotonic ms when CS35L43 was enabled muted for settle guard */
    struct xr_audio_stream streams[XR_MAX_AUDIO_STREAMS];

    /* Diagnostic & verification counters */
    uint64_t stat_rendered_frames;
    uint64_t stat_captured_frames;
    uint64_t stat_incall_rec_frames;
    uint64_t stat_bit_perfect_frames;
    uint64_t stat_usb_inline_fallbacks;
    uint64_t stat_usb_hot_migrations;
    uint64_t stat_pop_guard_arms;
    uint64_t stat_pop_guard_preroll_frames;
    uint64_t stat_pop_guard_dropped_frames;
    uint64_t stat_pop_guard_spatial_dap_resets;
    uint64_t stat_bndk_enqueued;
    uint64_t stat_bndk_coalesced;
    uint64_t stat_bndk_executed;
    uint64_t stat_bndk_dedup_skips;
    uint64_t stat_bndk_max_rpc_ms;
    uint64_t stat_card0_call_eio_recovers;
    uint64_t stat_usb_mixer_inits;
    uint64_t stat_usb_mixer_muted_ctls;
    uint64_t stat_usb_mixer_norm_ctls;
    uint64_t stat_usb_eagain_retries;
    uint64_t stat_usb_poll_hup_aborts;
    int32_t  usb_mixer_logged_card;
    uint32_t audio_seed_version;
    uint32_t route_switch_waiters; /* atomic: preempts -EAGAIN poll so SET_ROUTE/CLOSE never stalls */
    uint64_t stat_clipped_samples;
    uint64_t stat_soft_limited_samples;
    uint32_t stat_max_speaker_peak;
    uint32_t stat_preroute_mutes;
    uint32_t incall_rec_active_count;
    bool     active_incall_rec_path;
    bool     out_ctl_logged;
    bool     post_playback_dsp_reprobed;
    bool     calr_checked;
    bool     calr_valid;
    uint64_t calr_last_probe_ms;
    char     calr_env_cached[192];
    char     calr_source_path[192];
    bool     dsp_hw_verified;     /* true ONLY when ALSA card0 CS35L43 Halo DSP verified running */
    bool     cal_ambient_set;     /* atomic: true iff B/T DSP Set CAL_AMBIENT=25 injected when cs_dsp.running */
    struct xr_cs35l43_dsp_probe dsp_probe;
    char     smartpa_mode_reason[64];
    int32_t  calr_b;
    int32_t  calr_t;
    uint32_t eff_b_amp_gain;
    uint32_t eff_t_amp_gain;
    uint32_t eff_b_dig_vol;
    uint32_t eff_t_dig_vol;

    bool     dp_bit_exact_lpcm;
    bool     dp_policy_present;
    uint64_t dp_policy_last_stat_ms;
    int64_t  dp_policy_mtime_sec;
    int64_t  dp_policy_mtime_nsec;
    bool     dp_edid_present;
    bool     dp_edid_connected;
    bool     dp_edid_audio_sink;
    uint32_t dp_edid_rates_mask;  /* CEA-861 SAD rate bitmask (0=unspecified; bit0=32k..bit6=192k) */
    uint32_t dp_edid_max_rate_hz;
    uint32_t dp_edid_max_ch;
    uint32_t dp_edid_max_bits;
    long     last_dp_mi2s0_cfg[4]; /* Last written FK_XR_MI2S0_RX [rate, bits, ch, pcm_fmt] */
    uint32_t dp_mi2s0_cfg_count;

    /* Post-W48 Full-Power Acoustics, SpatialDap Spatial & USB DAC Bit-Perfect state */
    pthread_mutex_t                profile_lock;
    struct dijun_audio_profile_cfg profile;
    bool                           profile_file_present;
    uint64_t                       profile_last_stat_ms;
    int64_t                        profile_mtime_sec;
    int64_t                        profile_mtime_nsec;
    uint64_t                       profile_ino;
    int64_t                        profile_size;
    bool                           pre_route_mute_armed;
    struct xr_spatial_dap_ctx            spatial_dap;
    struct xr_usb_dac_caps         usb_dac_caps;
    struct xr_usb_dac_hw_plan      active_dac_plan;

    /* Shared card0 capture handle (CAM-AUD-01/02: prevents pcmC0D2c -EBUSY re-entry storms) */
    pthread_mutex_t                cap_hw_lock;
    void                          *shared_cap_pcm;
    uint32_t                       shared_cap_dev;
    uint32_t                       shared_cap_rate;
    uint32_t                       shared_cap_ch;
    uint32_t                       shared_cap_refs;
    uint32_t                       shared_cap_period_frames;
    uint32_t                       shared_cap_err_streak;
    uint64_t                       shared_cap_last_err_log_ms;
    uint64_t                       shared_cap_last_reopen_ms;

    /* R4P8-A1 R2: Persistent card0 mixer cache, input ctl skip/diff, fixed-rate cache & epoch stats */
    pthread_mutex_t                card0_mixer_lock; /* lock order: cap_hw_lock -> bt_*.lock -> card0_mixer_lock -> bndk_lock */
    void                          *card0_mixer;
    void                        *(*card0_mixer_opened_by)(unsigned int);
    void                         (*card0_mixer_closer)(void *);
    bool                           in_ctl_synced;
    bool                           in_ctl_force_resync;
    uint32_t                       in_ctl_route;
    uint32_t                       in_ctl_dev;
    uint32_t                       cap_hw_rate_cached[4];
    uint64_t                       stat_card0_mixer_opens;
    uint64_t                       stat_in_ctl_skips;
    uint64_t                       stat_cap_epoch_drops;
    uint64_t                       stat_cap_peer_epoch_drops;

    /* W47 BT Audio Offload + LHDC V5 Grand Slam contexts */
    struct xr_btaudio_offload_ctx   bt_offload;
    struct xr_btaudio_lhdcv5_ctx    bt_lhdcv5;
    bool                            bt_offload_suspended_by_call;
    bool                            bt_lhdcv5_suspended_by_call;
    struct dijun_bt_lhdcv5_open_req saved_lhdcv5_open_req;

    /* R4P10-W6 / S2: Single authoritative BT Spatializer <-> spatial audio effect mutex state (connection token + epoch) */
    struct dijun_audio_spatial_mutex_cfg spatial_mutex;
    uint64_t                             spatial_mutex_owner_token;
    uint32_t                             spatial_mutex_epoch;

    /* Wave S2-BT-Spatial: Contract B BT Spatial Audio + Head Tracker + Recenter Seq & ACK sync.
     * Strict lock order: ... -> bndk_lock -> bt_spat_lock (leaf lock; never held across IPC/file I/O). */
    bool                           bt_spat_lock_inited;
    bool                           bt_spat_async_enabled;
    bool                           bt_spat_worker_started;
    bool                           bt_spat_stop;
    bool                           bt_spat_dirty;
    bool                           bt_spat_inflight;
    bool                           bt_spat_need_retry;
    bool                           bt_spat_has_profile_keys;
    bool                           bt_spat_ack_written_once;
    uint32_t                       bt_spat_retry_count;
    uint64_t                       bt_spat_last_try_ms;
    pthread_mutex_t                bt_spat_lock;
    pthread_cond_t                 bt_spat_cv;
    pthread_t                      bt_spat_tid;
    char                           bt_spat_sock_path[256];
    char                           bt_ht_sock_path[256];
    char                           bt_ack_path_override[256];
    char                           bt_prof_path_snapshot[256];
    uint32_t                       bt_spat_desired_enable;
    uint32_t                       bt_spat_desired_ht;
    uint32_t                       bt_spat_desired_recenter_seq;
    uint32_t                       bt_spat_desired_dax3_ui;
    uint32_t                       bt_spat_desired_codec;
    int32_t                        bt_spat_desired_spatial_dap_rc;
    uint64_t                       bt_spat_desired_gen;
    uint32_t                       bt_spat_applied_enable;
    uint32_t                       bt_spat_applied_ht;
    uint32_t                       bt_spat_applied_recenter_seq;
    uint32_t                       bt_spat_applied_dax3_ui;
    uint64_t                       bt_spat_applied_gen;
    int32_t                        bt_spat_last_rc;
    uint32_t                       bt_spat_last_route_seen;
    uint32_t                       bt_spat_last_cmode_seen;
    uint32_t                       bt_spat_last_route_atomic;
    uint32_t                       bt_spat_last_cmode_atomic;
    bool                           bt_spat_route_revoked_pending;
};

uint32_t xr_audio_select_pcm_device(bool is_capture, uint32_t stream_flags, uint32_t call_mode);

uint64_t xr_audio_apply_speaker_soft_limiter_s16(struct xr_audio_stream *s,
                                                 int16_t *samples,
                                                 size_t frames,
                                                 uint32_t channels,
                                                 uint32_t *out_peak);

bool xr_audio_parse_smartpa_calr_blob(const uint8_t *raw, size_t len,
                                      int32_t *out_t, int32_t *out_b);
bool xr_audio_eval_cs35l43_protection(const struct xr_cs35l43_dsp_probe *probe,
                                      char *reason_out, size_t reason_cap);
void xr_audio_compute_speaker_hw_gains(struct xr_audio_ctx *ctx);
void xr_audio_load_dp_edid_state(struct xr_audio_ctx *ctx);
int  xr_audio_write_dp_mi2s0_kctl(struct xr_audio_ctx *ctx,
                                  uint32_t rate_hz, uint32_t bit_width,
                                  uint32_t channels, uint32_t pcm_fmt);
int  xr_audio_configure_dp_mi2s0_be(struct xr_audio_ctx *ctx,
                                    uint32_t req_rate, uint32_t req_bits, uint32_t req_ch,
                                    uint32_t *out_rate, uint32_t *out_bits,
                                    uint32_t *out_ch, uint32_t *out_pcm_fmt);
void xr_audio_reload_profile_conf(struct xr_audio_ctx *ctx, bool force);
void xr_audio_write_runtime_state(struct xr_audio_ctx *ctx);
int  xr_audio_migrate_legacy_confs_once(const char *profile_path,
                                        const char *effects_path,
                                        const char *marker_path);

int  xr_audio_init(struct xr_audio_ctx *ctx, bool mock_mode);
void xr_audio_deinit(struct xr_audio_ctx *ctx);
void *xr_audio_load_route_xml(struct xr_audio_ctx *ctx,
                              const char *odm_path, const char *vendor_path);
void xr_audio_get_status(struct xr_audio_ctx *ctx, struct dijun_audio_status_resp *out);

int  xr_audio_open_stream(struct xr_audio_ctx *ctx, bool is_capture,
                          const struct dijun_audio_open_req *req,
                          struct dijun_audio_open_resp *resp,
                          int *out_dup_shm_fd, int *out_dup_evt_fd);
int  xr_audio_close_stream(struct xr_audio_ctx *ctx, uint32_t stream_id);
int  xr_audio_stream_ctl(struct xr_audio_ctx *ctx, uint16_t opcode,
                         uint32_t stream_id, uint32_t arg_u32);
int  xr_audio_commit_render(struct xr_audio_ctx *ctx, uint32_t stream_id,
                            uint32_t max_frames, struct dijun_audio_xfer_resp *resp);
int  xr_audio_pull_capture(struct xr_audio_ctx *ctx, uint32_t stream_id,
                           uint32_t req_frames, struct dijun_audio_xfer_resp *resp);
int  xr_audio_set_route(struct xr_audio_ctx *ctx, uint32_t route_id);
int  xr_audio_set_route_ex(struct xr_audio_ctx *ctx, uint32_t route_id, uint32_t wait_inflight_ms);
bool xr_audio_has_render_inflight(struct xr_audio_ctx *ctx);
void xr_audio_preempt_render_for_route(struct xr_audio_ctx *ctx);
bool xr_audio_has_bp_preroute_drain(struct xr_audio_ctx *ctx);
void xr_audio_drain_bp_preroute_silence(struct xr_audio_ctx *ctx);
void xr_audio_interrupt_render_io(struct xr_audio_ctx *ctx);
int  xr_audio_set_call_mode(struct xr_audio_ctx *ctx, uint32_t call_mode);
int  xr_audio_set_call_mode_with_route(struct xr_audio_ctx *ctx, uint32_t call_mode, uint32_t route_id);
void xr_audio_set_bndk_ops(struct xr_audio_ctx *ctx, const struct xr_bndk_ops *ops);
int  xr_audio_wait_bndk_idle(struct xr_audio_ctx *ctx, uint32_t timeout_ms);

/* Post-W48 Audio Profile, Anti-Pop Pre-Route Mute & USB DAC Bit-Perfect APIs */
int  xr_audio_set_profile(struct xr_audio_ctx *ctx, const struct dijun_audio_profile_cfg *cfg);
void xr_audio_get_profile(struct xr_audio_ctx *ctx, struct dijun_audio_profile_cfg *out);
int  xr_audio_pre_route_mute(struct xr_audio_ctx *ctx, const struct dijun_audio_preroute_mute_req *req);
int  xr_audio_pre_route_mute_ex(struct xr_audio_ctx *ctx,
                                const struct dijun_audio_preroute_mute_req *req,
                                uint32_t *out_drain_ms);
int  xr_audio_get_usb_dac_state(struct xr_audio_ctx *ctx, struct dijun_usb_dac_state_resp *out);

/* R4P10-W6 / S2: Single authoritative BT Spatializer <-> spatial audio effect acoustic mutex */
int  xr_audio_set_spatial_mutex_owned(struct xr_audio_ctx *ctx,
                                      const struct dijun_audio_spatial_mutex_cfg *req,
                                      uint32_t peer_pid,
                                      uint64_t owner_token,
                                      struct dijun_audio_spatial_mutex_cfg *out);
int  xr_audio_set_spatial_mutex(struct xr_audio_ctx *ctx,
                                const struct dijun_audio_spatial_mutex_cfg *req,
                                uint32_t peer_pid,
                                struct dijun_audio_spatial_mutex_cfg *out);
void xr_audio_get_spatial_mutex(struct xr_audio_ctx *ctx,
                                struct dijun_audio_spatial_mutex_cfg *out);
void xr_audio_release_spatial_mutex_by_token(struct xr_audio_ctx *ctx, uint64_t owner_token);
void xr_audio_release_spatial_mutex_on_reap(struct xr_audio_ctx *ctx, uint32_t peer_pid);

/* Wave S2-BT-Spatial: Contract B async bridge control & telemetry */
void xr_audio_enable_bt_spat_async(struct xr_audio_ctx *ctx, const char *sock_dir);
void xr_audio_stop_bt_spat_worker(struct xr_audio_ctx *ctx);
int  xr_audio_get_bt_spat_state(struct xr_audio_ctx *ctx,
                                uint32_t *out_enable,
                                uint32_t *out_ht,
                                uint32_t *out_recenter_seq,
                                uint32_t *out_applied_enable,
                                uint32_t *out_applied_ht,
                                uint32_t *out_applied_recenter_seq,
                                int32_t  *out_last_rc);

#ifdef __cplusplus
}
#endif

#endif /* XR_AUDIO_BACKEND_H */
