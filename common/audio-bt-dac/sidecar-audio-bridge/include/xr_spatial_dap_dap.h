/* SPDX-License-Identifier: Apache-2.0
 * xr_spatial_dap_dap.h - Real SpatialDap Atmos DAX3 (DAX3_3.12.0.8_r1 / MOBILE v2.5.0) pure-C CPDP engine.
 * Directly loads OS4.0.5.0 /vendor/lib64/soundfx/libswdapaidl.so (zero MiTEE/Keybox/DMS needed),
 * parses /odm/etc/spatial_dap/dax-default.xml tuning, and executes verified dap_cpdp_* ABI with
 * graceful zero-pop pass-through fallback on missing/faulted library or config.
 */
#ifndef XR_SPATIAL_DAP_DAP_H
#define XR_SPATIAL_DAP_DAP_H

#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XR_SPATIAL_DAP_LIB_PRIMARY           "/vendor/lib64/soundfx/libswdapaidl.so"
#define XR_SPATIAL_DAP_LIB_FALLBACK          "/vendor/lib64/soundfx/libswdap.so"
#define XR_SPATIAL_DAP_XML_PRIMARY           "/odm/etc/spatial_dap/dax-default.xml"
#define XR_SPATIAL_DAP_XML_FALLBACK          "/vendor/etc/spatial_dap/dax-default.xml"
#define XR_SPATIAL_DAP_XML_MAX_BYTES         (256u * 1024u)

#define XR_SPATIAL_DAP_DAP_BLOCK_FRAMES      256u
#define XR_SPATIAL_DAP_DAP_MAX_BLOCKS        8u
#define XR_SPATIAL_DAP_DAP_MAX_CHUNK_FRAMES  (XR_SPATIAL_DAP_DAP_BLOCK_FRAMES * XR_SPATIAL_DAP_DAP_MAX_BLOCKS)
#define XR_SPATIAL_DAP_DAP_DLB_TYPE_S16      4
#define XR_SPATIAL_DAP_DAP_DLB_TYPE_S32      5
#define XR_SPATIAL_DAP_DAP_DLB_TYPE_F32      7
#define XR_SPATIAL_DAP_DAP_IN_FMT_STEREO     0x22
#define XR_SPATIAL_DAP_DAP_OUT_MODE_STEREO   1
#define XR_SPATIAL_DAP_DAP_OUT_MODE_HEADPHN  2
#define XR_SPATIAL_DAP_DAP_LICENSE_STR       "full\n3608723181,0\n"
#define XR_SPATIAL_DAP_DAP_VOLMAX_SAFE_CAP   80   /* Q4 dB (+5.0 dB max; never forces 200% boost) */

enum xr_spatial_dap_engine_kind {
    XR_SPATIAL_DAP_ENGINE_BYPASS               = 0, /* Original pure Hi-Fi pass-through */
    XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL         = 1, /* OS4 libswdapaidl.so real dap_cpdp_* active */
    XR_SPATIAL_DAP_ENGINE_BUILTIN_SPATIAL      = 2, /* Legacy mock-mode builtin spatial DSP */
    XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK = 3, /* Safe zero-pop pass-through on lib/ABI fault */
};

enum xr_spatial_dap_profile_id {
    XR_SPATIAL_DAP_PROFILE_DYNAMIC = 0,
    XR_SPATIAL_DAP_PROFILE_MOVIE   = 1,
    XR_SPATIAL_DAP_PROFILE_MUSIC   = 2,
    XR_SPATIAL_DAP_PROFILE_VOICE   = 3,
    XR_SPATIAL_DAP_PROFILE_COUNT   = 4,
};

enum xr_spatial_dap_endpoint_id {
    XR_SPATIAL_DAP_ENDPOINT_SPEAKER   = 0,
    XR_SPATIAL_DAP_ENDPOINT_HEADPHONE = 1,
    XR_SPATIAL_DAP_ENDPOINT_OTHER     = 2,
    XR_SPATIAL_DAP_ENDPOINT_COUNT     = 3,
};

/* Verified 64-byte dap_cpdp_init_info layout from OS4 libswdapaidl.so (Dap2Process::open) */
struct xr_dap_cpdp_init_info {
    int64_t     sample_rate; /* +0x00: 32000, 44100, or 48000 */
    uint32_t    mode;        /* +0x08: 0 = speaker, 1 = headphone */
    uint32_t    field_0c;    /* +0x0c: 0 */
    uint32_t    field_10;    /* +0x10: 19 */
    uint32_t    field_14;    /* +0x14: 0 */
    const char *license_str; /* +0x18: "full\n3608723181,0\n" */
    uint64_t    field_20;    /* +0x20: 0 */
    uint32_t    field_28;    /* +0x28: 0 */
    uint32_t    mode_dup;    /* +0x2c: mirrors mode */
    uint32_t    virt_flag;   /* +0x30: 0 */
    uint32_t    field_34;    /* +0x34: 12 */
    uint32_t    field_38;    /* +0x38: 0 */
    uint32_t    field_3c;    /* +0x3c: 0 */
};

/* Verified 32-byte dlb_buffer layout from BufferProvider::setConfig / DlbBufferProvider::configure */
struct xr_dlb_buffer {
    unsigned int nchannel;   /* +0x00 */
    uint32_t     pad0;       /* +0x04 */
    ptrdiff_t    nstride;    /* +0x08: interleaved stride in samples (= nchannel) */
    int          data_type;  /* +0x10: 4=SHORT_16, 5=LONG_32, 7=FLOAT */
    uint32_t     pad1;       /* +0x14 */
    void       **ppdata;     /* +0x18: array of nchannel channel base pointers */
};

/* Verified 40-byte by-value AAPCS64 indirect-x8 return struct from dap_cpdp_process */
struct xr_dap_cpdp_metadata {
    uint64_t words[5];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct xr_dap_cpdp_init_info) == 0x40u, "xr_dap_cpdp_init_info must be 64B");
_Static_assert(sizeof(struct xr_dlb_buffer) == 0x20u, "xr_dlb_buffer must be 32B");
_Static_assert(sizeof(struct xr_dap_cpdp_metadata) == 0x28u, "xr_dap_cpdp_metadata must be 40B");
#endif

/* Exact verified pure-C SpatialDap CPDP ABI bindings from OS4.0.5.0 libswdapaidl.so */
typedef const char *(*fn_dap_get_version_t)(void);
typedef size_t (*fn_dap_query_mem_t)(const struct xr_dap_cpdp_init_info *init_info);
typedef void *(*fn_dap_init_t)(const struct xr_dap_cpdp_init_info *init_info, void *mem);
typedef void (*fn_dap_shutdown_t)(void *state);
typedef void (*fn_dap_clear_t)(void *state);
typedef void (*fn_dap_output_mode_set_t)(void *state, int output_mode,
                                         unsigned int nb_output_channels,
                                         const int *mix_matrix);
typedef void (*fn_dap_set_i32_t)(void *state, int val);
typedef int (*fn_dap_prepare_t)(void *state,
                                unsigned int num_blocks,
                                const struct xr_dlb_buffer *in_buf,
                                int in_format,
                                const void *oamd,
                                const void *mi_meta,
                                const void *downmix,
                                const void *ht_param,
                                const void *arg8_null,
                                int arg9_zero,
                                int arg10_zero);
typedef struct xr_dap_cpdp_metadata (*fn_dap_process_t)(void *state,
                                                        const struct xr_dlb_buffer *out_buf,
                                                        void *scratch);

struct xr_spatial_dap_syms {
    fn_dap_get_version_t     get_version;
    fn_dap_query_mem_t       query_memory;
    fn_dap_query_mem_t       query_scratch;
    fn_dap_init_t            init;
    fn_dap_shutdown_t        shutdown;
    fn_dap_clear_t           clear;
    fn_dap_prepare_t         prepare;
    fn_dap_process_t         process;
    fn_dap_output_mode_set_t output_mode_set;
    fn_dap_set_i32_t         surround_boost_set;
    fn_dap_set_i32_t         surround_decoder_enable_set;
    fn_dap_set_i32_t         de_enable_set;
    fn_dap_set_i32_t         de_amount_set;
    fn_dap_set_i32_t         vl_enable_set;
    fn_dap_set_i32_t         vl_amount_set;
    fn_dap_set_i32_t         vl_in_target_set;
    fn_dap_set_i32_t         vl_out_target_set;
    fn_dap_set_i32_t         volmax_boost_set;
    fn_dap_set_i32_t         calibration_boost_set;
    fn_dap_set_i32_t         ieq_enable_set;
    fn_dap_set_i32_t         ieq_amount_set;
    fn_dap_set_i32_t         bass_enable_set;
    fn_dap_set_i32_t         bass_boost_set;
    fn_dap_set_i32_t         bass_cutoff_set;
    fn_dap_set_i32_t         virtual_bass_mode_set;
    fn_dap_set_i32_t         regulator_enable_set;
    fn_dap_set_i32_t         audio_optimizer_enable_set;
};

struct xr_spatial_dap_endpoint_tuning {
    int ieq_enable;
    int ieq_amount;
    int calibration_boost;
    int de_enable;
    int de_amount;
    int surround_decoder_enable;
    int surround_boost;
    int volmax_boost;
    int vl_enable;
    int vl_amount;
    int vl_in_target;
    int vl_out_target;
    int geq_enable;
    int virtualizer_enable;
    int bass_enhancer_enable;
    int virtual_bass_process_enable;
};

struct xr_spatial_dap_hw_tuning {
    int audio_optimizer_enable;
    int regulator_enable;
    int bass_enhancer_boost;
    int bass_enhancer_cutoff_hz;
    int virtual_bass_mode;
};

struct xr_spatial_dap_xml_config {
    bool     loaded;
    uint32_t format_major;
    uint32_t format_minor;
    uint32_t parsed_profiles;
    uint32_t parsed_tunings;
    char     loaded_path[256];
    struct xr_spatial_dap_endpoint_tuning profiles[XR_SPATIAL_DAP_PROFILE_COUNT][XR_SPATIAL_DAP_ENDPOINT_COUNT];
    struct xr_spatial_dap_hw_tuning       hw_tuning[XR_SPATIAL_DAP_ENDPOINT_COUNT];
};

struct xr_spatial_dap_spatial_state {
    uint32_t sample_rate;
    bool     initialized;
    struct dijun_biquad_coeff bass_bp;   /* 145 Hz warm low-end contour */
    struct dijun_biquad_coeff pres_bp;   /* 2900 Hz dialog/presence clarity */
    struct dijun_biquad_coeff air_bp;    /* 9500 Hz spatial air sheen */
    double z1_bass[2], z2_bass[2];
    double z1_pres[2], z2_pres[2];
    double z1_air[2],  z2_air[2];
    int16_t xtalk_buf[24][2];
    uint32_t xtalk_pos;
    uint32_t xtalk_len;
};

struct xr_spatial_dap_stats {
    uint32_t engine_kind;
    uint32_t sound_mode;
    uint32_t profile_id;
    uint32_t endpoint_id;
    uint32_t active_sample_rate;
    bool     xml_loaded;
    uint32_t xml_parsed_profiles;
    uint32_t xml_parsed_tunings;
    uint64_t frames_processed_spatial_dap;
    uint64_t frames_processed_cpdp;
    uint64_t frames_bypassed;
    uint64_t cpdp_calls;
    uint64_t cpdp_errors;
    uint32_t fallback_count;
    bool     spatial_bypass;
    uint32_t spatial_bypass_switches;
    char     dap_version[64];
};

struct xr_spatial_dap_ctx {
    pthread_mutex_t lock;
    bool            initialized;
    bool            mock_mode;
    uint32_t        sound_mode;       /* DIJUN_SOUND_MODE_ORIGINAL / SPATIAL_DAP */
    uint32_t        engine_kind;      /* enum xr_spatial_dap_engine_kind */
    uint32_t        profile_id;       /* enum xr_spatial_dap_profile_id */
    uint32_t        endpoint_id;      /* enum xr_spatial_dap_endpoint_id */
    void           *dl_handle;
    char            loaded_path[256];
    char            dap_version[64];
    struct xr_spatial_dap_syms       syms;
    struct xr_spatial_dap_xml_config xml_cfg;
    void           *dap_raw_mem;      /* posix_memalign base pointer to free() */
    void           *dap_state;        /* aligned handle returned by dap_cpdp_init() */
    size_t          dap_state_bytes;
    void           *dap_scratch_mem;
    size_t          dap_scratch_bytes;
    uint32_t        dap_active_sr;
    uint32_t        dap_active_mode;
    /* Block-aligned 256-frame sample-conserving carry FIFOs for arbitrary ALSA periods */
    int16_t         fifo_in[XR_SPATIAL_DAP_DAP_BLOCK_FRAMES * 2u];
    int16_t         fifo_out[XR_SPATIAL_DAP_DAP_BLOCK_FRAMES * 2u];
    uint32_t        fifo_in_frames;
    uint32_t        fifo_out_frames;
    uint32_t        fifo_out_pos;
    bool            fifo_primed;
    int16_t         stage_out[XR_SPATIAL_DAP_DAP_MAX_CHUNK_FRAMES * 2u];
    struct xr_spatial_dap_spatial_state spatial;
    uint64_t        frames_processed_spatial_dap;
    uint64_t        frames_processed_cpdp;
    uint64_t        frames_bypassed;
    uint64_t        cpdp_calls;
    uint64_t        cpdp_errors;
    uint32_t        fallback_count;
    bool            spatial_bypass;          /* R4P10-W6: 1 when isolated BT spatializer owns binaural render */
    uint32_t        spatial_bypass_switches; /* R4P10-W6: monotonic toggle count */
};

int      xr_spatial_dap_init(struct xr_spatial_dap_ctx *ctx, bool mock_mode);
void     xr_spatial_dap_deinit(struct xr_spatial_dap_ctx *ctx);
int      xr_spatial_dap_set_mode(struct xr_spatial_dap_ctx *ctx, uint32_t sound_mode);
int      xr_spatial_dap_set_profile(struct xr_spatial_dap_ctx *ctx, uint32_t profile_id);
int      xr_spatial_dap_set_endpoint(struct xr_spatial_dap_ctx *ctx, uint32_t endpoint_id);
int      xr_spatial_dap_set_spatial_bypass(struct xr_spatial_dap_ctx *ctx, bool bypass);
bool     xr_spatial_dap_get_spatial_bypass(struct xr_spatial_dap_ctx *ctx);
int      xr_spatial_dap_load_xml_config(struct xr_spatial_dap_ctx *ctx, const char *xml_path);
int      xr_spatial_dap_parse_xml_buffer(const char *buf, size_t len, struct xr_spatial_dap_xml_config *out);
uint32_t xr_spatial_dap_get_engine_state(struct xr_spatial_dap_ctx *ctx);
void     xr_spatial_dap_get_stats(struct xr_spatial_dap_ctx *ctx, struct xr_spatial_dap_stats *out);
void     xr_spatial_dap_reset_filters(struct xr_spatial_dap_ctx *ctx, uint32_t sample_rate);
void     xr_spatial_dap_process_s16(struct xr_spatial_dap_ctx *ctx,
                              int16_t *samples,
                              size_t frames,
                              uint32_t sample_rate,
                              uint32_t channels,
                              bool bypass_route);

#ifdef __cplusplus
}
#endif

#endif /* XR_SPATIAL_DAP_DAP_H */
