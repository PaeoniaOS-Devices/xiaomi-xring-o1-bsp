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
#define XR_AUDIO_BRIDGE_BUILD_TAG       "mod11-w5-audio-dp-mi2s0-20261206"
#define XR_AUDIO_DIAG_LOG_DEFAULT       "/data/vendor/audio_vdi_diag.log"
#define XR_DP_AUDIO_POLICY_DEFAULT      "/data/vendor/dijun/dp_audio_policy.conf"
#define XR_DP_AUDIO_STATE_DEFAULT       "/data/vendor/dijun/dp_audio.state"
#define XR_AUDIO_DP_MAX_CH              8u
#define XR_AUDIO_PROFILE_CONF_DEFAULT   "/data/vendor/dijun/audio_profile.conf"
#define XR_AUDIO_RUNTIME_STATE_DEFAULT  "/data/vendor/dijun/audio_runtime.state"
#define XR_AUDIO_DIAG_CAP_BYTES         (256u * 1024u)
#define XR_AUDIO_PCM_DEV_INCALL_REC     15u /* audio_resource_config.xml:33 <device name="record incall" id="15"/> */
#define XR_AUDIO_PCM_DEV_USB_DAC_BASE   0x100u

/* baseline-T4: Stock Xiaomi OS4.0.5.0 dual CS35L43 hardware gains (18 / 18 dB, 409 / 409 == 0.00 dB),
 * unlocked STRICTLY AND ONLY when BOTH real factory persist CAL_R ([6500..14000] from
 * /mnt/vendor/persist/audio/crus_calr.{bin,txt}) AND live ALSA card0 CS35L43 Halo DSP Protection
 * (DSP Mode==1 Play + PCM Source==DSP + live CAL_R > 0) are verified active. */
#define XR_SPEAKER_AMP_GAIN_MAX_PROTECTED 18
#define XR_SPEAKER_B_AMP_GAIN_PROTECTED   18
#define XR_SPEAKER_T_AMP_GAIN_MEDIA       18
#define XR_SPEAKER_T_AMP_GAIN_VOICE       13
#define XR_SPEAKER_B_DIG_VOL_PROTECTED    409 /* 0.00 dB stock OS4.0.5.0 */
#define XR_SPEAKER_T_DIG_VOL_PROTECTED    409 /* 0.00 dB stock OS4.0.5.0 */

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
    uint32_t dop_dsd_rate;        /* 0=PCM, 64=DSD64 DoP, 128=DSD128 DoP, 256=Native DSD */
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
    float    limiter_env_gain;    /* per-stream smooth peak envelope gain [0.0..1.0] */
    struct dijun_spk_dsp_state spk_dsp;
    struct dijun_src48_state   src48;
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

    /* Function pointers from libtinyalsav2.so, libaudioroute.so & libbinder_ndk.so */
    void *(*fn_chk_svc)(const char *instance);
    void *(*fn_pcm_open)(unsigned int card, unsigned int device, unsigned int flags, const void *cfg);
    int   (*fn_pcm_is_ready)(const void *pcm);
    int   (*fn_pcm_close)(void *pcm);
    int   (*fn_pcm_writei)(void *pcm, const void *data, unsigned int frame_count);
    int   (*fn_pcm_readi)(void *pcm, void *data, unsigned int frame_count);
    const char *(*fn_pcm_get_error)(const void *pcm);
    int   (*fn_pcm_prepare)(void *pcm);

    void *(*fn_mixer_open)(unsigned int card);
    void  (*fn_mixer_close)(void *mixer);
    void *(*fn_mixer_get_ctl_by_name)(void *mixer, const char *name);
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

    struct xr_audio_stream streams[XR_MAX_AUDIO_STREAMS];

    /* Diagnostic & verification counters */
    uint64_t stat_rendered_frames;
    uint64_t stat_captured_frames;
    uint64_t stat_incall_rec_frames;
    uint64_t stat_bit_perfect_frames;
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

    /* W47 BT Audio Offload + LHDC V5 Grand Slam contexts */
    struct xr_btaudio_offload_ctx   bt_offload;
    struct xr_btaudio_lhdcv5_ctx    bt_lhdcv5;
    bool                            bt_offload_suspended_by_call;
    bool                            bt_lhdcv5_suspended_by_call;
    struct dijun_bt_lhdcv5_open_req saved_lhdcv5_open_req;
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
int  xr_audio_set_call_mode(struct xr_audio_ctx *ctx, uint32_t call_mode);

/* Post-W48 Audio Profile, Anti-Pop Pre-Route Mute & USB DAC Bit-Perfect APIs */
int  xr_audio_set_profile(struct xr_audio_ctx *ctx, const struct dijun_audio_profile_cfg *cfg);
void xr_audio_get_profile(struct xr_audio_ctx *ctx, struct dijun_audio_profile_cfg *out);
int  xr_audio_pre_route_mute(struct xr_audio_ctx *ctx, const struct dijun_audio_preroute_mute_req *req);
int  xr_audio_get_usb_dac_state(struct xr_audio_ctx *ctx, struct dijun_usb_dac_state_resp *out);

#ifdef __cplusplus
}
#endif

#endif /* XR_AUDIO_BACKEND_H */
