/* SPDX-License-Identifier: Apache-2.0
 * xr_btaudio_lhdcv5.h - Pure C11 Sidecar Bionic LHDC V5 software encoder bridge
 * wrapping OS4.0.5.0 liblhdcv5.so (built-in /vendor/etc/sidecar/bt-codecs/liblhdcv5.so,
 * Sidecar /system/lib64/liblhdcv5.so, or legacy /data/dijun-ext/bt-codecs/liblhdcv5.so)
 * with strict IN_CALL guard & seamless fallback to LDAC/AAC/SBC on any error.
 */
#ifndef XR_BTAUDIO_LHDCV5_H
#define XR_BTAUDIO_LHDCV5_H

#include "dijun_sidecar_protocol.h"
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct xr_audio_ctx;

/* Disassembled OS4.0.5.0 liblhdcv5.so C ABI (VA 0xce584..0xd31a8) */
typedef int (*fn_lhdcv5_get_mem_req_t)(int32_t version, uint32_t *mem_req_bytes);
typedef int (*fn_lhdcv5_get_handle_t)(int32_t version, void *mem_buf, uint32_t mem_size);
typedef int (*fn_lhdcv5_free_handle_t)(void *handle);
typedef int (*fn_lhdcv5_init_encoder_t)(void *handle,
                                        uint32_t sample_rate,
                                        uint32_t bits_per_sample,
                                        uint32_t bitrate_inx,
                                        uint32_t frame_duration,
                                        uint32_t mtu,
                                        uint32_t interval,
                                        uint32_t lossless_enable);
typedef int (*fn_lhdcv5_get_block_size_t)(void *handle, uint32_t *samples_per_frame);
typedef int (*fn_lhdcv5_enc_process_t)(void *handle,
                                       void *pcm_in,
                                       uint32_t pcm_bytes,
                                       uint8_t *out_buf,
                                       uint32_t out_buf_bytes,
                                       uint32_t *out_bytes_written,
                                       uint32_t *out_frame_count);
typedef int (*fn_lhdcv5_set_target_br_t)(void *handle,
                                         uint32_t bitrate_inx,
                                         uint32_t *out_actual_inx,
                                         uint32_t set_user_target);
typedef int (*fn_lhdcv5_set_max_br_t)(void *handle, uint32_t max_inx, uint32_t *out_max_inx);
typedef int (*fn_lhdcv5_set_min_br_t)(void *handle, uint32_t min_inx, uint32_t *out_min_inx);
typedef int (*fn_lhdcv5_get_bitrate_t)(uint32_t bitrate_inx, uint32_t *out_kbps);
typedef int (*fn_lhdcv5_set_lossless_t)(void *handle, uint32_t enable);
typedef int (*fn_lhdcv5_get_lossless_t)(void *handle, uint32_t *out_enable);

struct xr_btaudio_lhdcv5_syms {
    fn_lhdcv5_get_mem_req_t   get_mem_req;
    fn_lhdcv5_get_handle_t    get_handle;
    fn_lhdcv5_free_handle_t   free_handle;
    fn_lhdcv5_init_encoder_t  init_encoder;
    fn_lhdcv5_get_block_size_t get_block_size;
    fn_lhdcv5_enc_process_t   enc_process;
    fn_lhdcv5_set_target_br_t set_target_bitrate_inx;
    fn_lhdcv5_set_max_br_t    set_max_bitrate_inx;
    fn_lhdcv5_set_min_br_t    set_min_bitrate_inx;
    fn_lhdcv5_get_bitrate_t   get_bitrate;
    fn_lhdcv5_set_lossless_t  set_lossless_enabled;
    fn_lhdcv5_get_lossless_t  get_lossless_enabled;
};

struct xr_btaudio_lhdcv5_ctx {
    pthread_mutex_t lock;
    bool            initialized;
    bool            mock_mode;

    void           *dl_handle;
    bool            lib_loaded;
    char            loaded_lib_path[256];
    struct xr_btaudio_lhdcv5_syms syms;

    void           *enc_mem;
    uint32_t        enc_mem_size;
    bool            active;

    struct dijun_bt_offload_lhdcv5_cfg cfg;
    uint32_t        samples_per_frame;
    uint32_t        target_bitrate_inx;
    uint32_t        effective_bitrate_kbps;
    uint32_t        lossless_enabled;

    bool            fallback_engaged;
    uint32_t        fallback_reason;
    uint32_t        fallback_target_codec;
    int32_t         last_err;

    uint32_t        frames_encoded;
    uint32_t        bytes_encoded;
    uint32_t        encode_errors;
    uint32_t        fallback_count;
};

int  xr_btaudio_lhdcv5_init(struct xr_btaudio_lhdcv5_ctx *ctx, bool mock_mode);
void xr_btaudio_lhdcv5_deinit(struct xr_btaudio_lhdcv5_ctx *ctx);

int  xr_btaudio_lhdcv5_validate_cfg(const struct dijun_bt_offload_lhdcv5_cfg *cfg);

int  xr_btaudio_lhdcv5_open(struct xr_btaudio_lhdcv5_ctx *ctx,
                            struct xr_audio_ctx *audio,
                            const struct dijun_bt_lhdcv5_open_req *req,
                            struct dijun_bt_lhdcv5_state_resp *out_state);

int  xr_btaudio_lhdcv5_encode(struct xr_btaudio_lhdcv5_ctx *ctx,
                              struct xr_audio_ctx *audio,
                              const void *pcm_in,
                              uint32_t pcm_bytes,
                              uint8_t *out_buf,
                              uint32_t out_cap,
                              struct dijun_bt_lhdcv5_encode_resp_hdr *out_hdr);

int  xr_btaudio_lhdcv5_set_bitrate(struct xr_btaudio_lhdcv5_ctx *ctx,
                                   const struct dijun_bt_lhdcv5_bitrate_req *req,
                                   struct dijun_bt_lhdcv5_state_resp *out_state);

int  xr_btaudio_lhdcv5_close(struct xr_btaudio_lhdcv5_ctx *ctx,
                             bool from_reaper,
                             struct dijun_bt_lhdcv5_state_resp *out_state);

void xr_btaudio_lhdcv5_on_call_mode_change(struct xr_btaudio_lhdcv5_ctx *ctx,
                                           uint32_t new_call_mode);

void xr_btaudio_lhdcv5_get_state(struct xr_btaudio_lhdcv5_ctx *ctx,
                                 struct dijun_bt_lhdcv5_state_resp *out_state);

#ifdef __cplusplus
}
#endif

#endif /* XR_BTAUDIO_LHDCV5_H */
