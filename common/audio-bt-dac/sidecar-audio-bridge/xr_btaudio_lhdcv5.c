/* SPDX-License-Identifier: Apache-2.0
 * xr_btaudio_lhdcv5.c - Pure C11 Sidecar Bionic LHDC V5 software encoder bridge.
 * Wraps OS4.0.5.0 liblhdcv5.so (built-in /vendor/etc/sidecar/bt-codecs/liblhdcv5.so,
 * Sidecar /system/lib64/liblhdcv5.so, or legacy /data/dijun-ext/bt-codecs/liblhdcv5.so)
 * via dlopen/dlsym with strict IN_CALL guard, TSan-clean mutex locking, and SW fallback.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xr_btaudio_lhdcv5.h"
#include "xr_audio_backend.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t lhdcv5_lookup_kbps(uint32_t sample_rate_hz, uint32_t inx) {
    static const uint32_t k_48k[14] = {
        64u, 128u, 192u, 256u, 320u, 400u, 500u,
        900u, 1000u, 1100u, 1200u, 1300u, 1400u, 99999u
    };
    static const uint32_t k_44k[14] = {
        64u, 128u, 192u, 240u, 320u, 400u, 480u,
        900u, 1000u, 1100u, 1200u, 1300u, 1400u, 99999u
    };
    if (inx > DIJUN_BT_LHDCV5_MAX_BITRATE_INX) return 0u;
    return (sample_rate_hz == 44100u) ? k_44k[inx] : k_48k[inx];
}

static void lhdcv5_fill_state_locked(const struct xr_btaudio_lhdcv5_ctx *ctx,
                                     struct dijun_bt_lhdcv5_state_resp *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->abi_ver                = DIJUN_BT_LHDCV5_ABI_VER;
    out->active                 = ctx->active ? 1u : 0u;
    out->lib_loaded             = ctx->lib_loaded ? 1u : 0u;
    out->fallback_engaged       = ctx->fallback_engaged ? 1u : 0u;
    out->fallback_reason        = ctx->fallback_reason;
    out->fallback_target_codec  = ctx->fallback_target_codec;
    out->sample_rate_hz         = ctx->cfg.sample_rate_hz;
    out->bits_per_sample        = ctx->cfg.bits_per_sample;
    out->samples_per_frame      = ctx->samples_per_frame;
    out->target_bitrate_inx     = ctx->target_bitrate_inx;
    out->effective_bitrate_kbps = ctx->effective_bitrate_kbps;
    out->lossless_enabled       = ctx->lossless_enabled;
    out->peer_mtu               = ctx->cfg.peer_mtu;
    out->interval_ms            = ctx->cfg.interval_ms;
    out->frames_encoded         = ctx->frames_encoded;
    out->bytes_encoded          = ctx->bytes_encoded;
    out->encode_errors          = ctx->encode_errors;
    out->fallback_count         = ctx->fallback_count;
    out->last_err               = ctx->last_err;
}

static void lhdcv5_teardown_handle_locked(struct xr_btaudio_lhdcv5_ctx *ctx) {
    if (ctx->enc_mem) {
        if (ctx->lib_loaded && ctx->syms.free_handle) {
            (void)ctx->syms.free_handle(ctx->enc_mem);
        }
        free(ctx->enc_mem);
        ctx->enc_mem = NULL;
    }
    ctx->enc_mem_size = 0u;
    ctx->active = false;
    ctx->samples_per_frame = 0u;
}

static void lhdcv5_unload_lib_locked(struct xr_btaudio_lhdcv5_ctx *ctx) {
    lhdcv5_teardown_handle_locked(ctx);
    if (ctx->dl_handle) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    memset(&ctx->syms, 0, sizeof(ctx->syms));
    ctx->lib_loaded = false;
    ctx->loaded_lib_path[0] = '\0';
}

static void lhdcv5_engage_fallback_locked(struct xr_btaudio_lhdcv5_ctx *ctx,
                                          uint32_t reason,
                                          uint32_t target_codec,
                                          int32_t err_code) {
    lhdcv5_teardown_handle_locked(ctx);
    ctx->fallback_engaged = true;
    ctx->fallback_reason = reason;
    ctx->fallback_target_codec = target_codec ? target_codec : DIJUN_BT_CODEC_LDAC;
    ctx->last_err = err_code;
    ctx->fallback_count++;
}

static bool lhdcv5_try_load_path_locked(struct xr_btaudio_lhdcv5_ctx *ctx, const char *path) {
    if (!path || path[0] == '\0') return false;
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) return false;

    struct xr_btaudio_lhdcv5_syms s;
    memset(&s, 0, sizeof(s));
    s.get_mem_req            = (fn_lhdcv5_get_mem_req_t)dlsym(h, "lhdcv5_util_get_mem_req");
    s.get_handle             = (fn_lhdcv5_get_handle_t)dlsym(h, "lhdcv5_util_get_handle");
    s.free_handle            = (fn_lhdcv5_free_handle_t)dlsym(h, "lhdcv5_util_free_handle");
    s.init_encoder           = (fn_lhdcv5_init_encoder_t)dlsym(h, "lhdcv5_util_init_encoder");
    s.get_block_size         = (fn_lhdcv5_get_block_size_t)dlsym(h, "lhdcv5_util_get_block_Size");
    s.enc_process            = (fn_lhdcv5_enc_process_t)dlsym(h, "lhdcv5_util_enc_process");
    s.set_target_bitrate_inx = (fn_lhdcv5_set_target_br_t)dlsym(h, "lhdcv5_util_set_target_bitrate_inx");
    s.set_max_bitrate_inx    = (fn_lhdcv5_set_max_br_t)dlsym(h, "lhdcv5_util_set_max_bitrate_inx");
    s.set_min_bitrate_inx    = (fn_lhdcv5_set_min_br_t)dlsym(h, "lhdcv5_util_set_min_bitrate_inx");
    s.get_bitrate            = (fn_lhdcv5_get_bitrate_t)dlsym(h, "lhdcv5_util_get_bitrate");
    s.set_lossless_enabled   = (fn_lhdcv5_set_lossless_t)dlsym(h, "lhdcv5_util_set_lossless_enabled");
    s.get_lossless_enabled   = (fn_lhdcv5_get_lossless_t)dlsym(h, "lhdcv5_util_get_lossless_enabled");

    if (!s.get_mem_req || !s.get_handle || !s.free_handle ||
        !s.init_encoder || !s.get_block_size || !s.enc_process ||
        !s.set_target_bitrate_inx || !s.get_bitrate) {
        dlclose(h);
        return false;
    }

    ctx->dl_handle = h;
    ctx->syms = s;
    ctx->lib_loaded = true;
    snprintf(ctx->loaded_lib_path, sizeof(ctx->loaded_lib_path), "%s", path);
    return true;
}

static bool lhdcv5_ensure_lib_locked(struct xr_btaudio_lhdcv5_ctx *ctx) {
    const char *env_path = getenv("DIJUN_LHDCV5_LIB_PATH");
    if (env_path && env_path[0] != '\0') {
        if (ctx->lib_loaded && strcmp(ctx->loaded_lib_path, env_path) == 0) {
            return true;
        }
        if (ctx->lib_loaded) {
            lhdcv5_unload_lib_locked(ctx);
        }
        if (strcmp(env_path, "NONE") == 0) {
            return false;
        }
        return lhdcv5_try_load_path_locked(ctx, env_path);
    }
    if (ctx->lib_loaded) return true;
    if (lhdcv5_try_load_path_locked(ctx, DIJUN_BT_LHDCV5_LIB_DEFAULT_VENDOR)) return true;
    if (lhdcv5_try_load_path_locked(ctx, DIJUN_BT_LHDCV5_LIB_DEFAULT_SYS)) return true;
    if (lhdcv5_try_load_path_locked(ctx, DIJUN_BT_LHDCV5_LIB_DEFAULT_EXT)) return true;
    return false;
}

int xr_btaudio_lhdcv5_validate_cfg(const struct dijun_bt_offload_lhdcv5_cfg *cfg) {
    if (!cfg) return -EINVAL;
    bool sr_ok = (cfg->sample_rate_hz == 44100u || cfg->sample_rate_hz == 48000u ||
                  cfg->sample_rate_hz == 96000u || cfg->sample_rate_hz == 192000u);
    bool bps_ok = (cfg->bits_per_sample == 16u || cfg->bits_per_sample == 24u ||
                   cfg->bits_per_sample == 32u);
    uint8_t dur = cfg->frame_dur_01ms ? cfg->frame_dur_01ms : DIJUN_BT_LHDCV5_FRAME_DUR_5MS;
    uint8_t iv  = cfg->interval_ms ? cfg->interval_ms : 20u;
    uint16_t mtu = cfg->peer_mtu ? cfg->peer_mtu : 990u;
    uint16_t ver = cfg->version ? cfg->version : DIJUN_BT_LHDCV5_VERSION_1;
    uint8_t max_br = cfg->max_bitrate_inx ? cfg->max_bitrate_inx : 12u;
    uint8_t min_br = cfg->min_bitrate_inx;

    if (!sr_ok || !bps_ok) return -EINVAL;
    if (cfg->bitrate_inx > DIJUN_BT_LHDCV5_MAX_BITRATE_INX) return -EINVAL;
    if (max_br < 4u || max_br > 12u) return -EINVAL;
    if (min_br > 5u || min_br > max_br) return -EINVAL;
    if (dur != DIJUN_BT_LHDCV5_FRAME_DUR_5MS) return -EINVAL;
    if (iv != 10u && iv != 20u) return -EINVAL;
    if (mtu < 300u || mtu > 4096u) return -EINVAL;
    if (ver != DIJUN_BT_LHDCV5_VERSION_1) return -EINVAL;
    if (cfg->lossless_enable > 1u) return -EINVAL;
    return 0;
}

int xr_btaudio_lhdcv5_init(struct xr_btaudio_lhdcv5_ctx *ctx, bool mock_mode) {
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    ctx->mock_mode = mock_mode;
    ctx->fallback_target_codec = DIJUN_BT_CODEC_LDAC;
    ctx->initialized = true;
    return 0;
}

void xr_btaudio_lhdcv5_deinit(struct xr_btaudio_lhdcv5_ctx *ctx) {
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    lhdcv5_unload_lib_locked(ctx);
    ctx->initialized = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

static bool lhdcv5_is_call_or_voip_mode(uint32_t cm) {
    return (cm == DIJUN_AUDIO_MODE_IN_CALL || cm == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
}

int xr_btaudio_lhdcv5_open(struct xr_btaudio_lhdcv5_ctx *ctx,
                           struct xr_audio_ctx *audio,
                           const struct dijun_bt_lhdcv5_open_req *req,
                           struct dijun_bt_lhdcv5_state_resp *out_state) {
    if (!ctx || !ctx->initialized || !req) return -EINVAL;

    uint32_t fb_codec = req->fallback_codec_hint ? req->fallback_codec_hint : DIJUN_BT_CODEC_LDAC;
    if (fb_codec != DIJUN_BT_CODEC_LDAC && fb_codec != DIJUN_BT_CODEC_AAC &&
        fb_codec != DIJUN_BT_CODEC_SBC) {
        fb_codec = DIJUN_BT_CODEC_LDAC;
    }

    pthread_mutex_lock(&ctx->lock);

    if (audio && lhdcv5_is_call_or_voip_mode(__atomic_load_n(&audio->call_mode, __ATOMIC_ACQUIRE))) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_IN_CALL_BUSY, fb_codec, -EBUSY);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    int vrc = xr_btaudio_lhdcv5_validate_cfg(&req->cfg);
    if (vrc != 0) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_INVALID_CODEC, fb_codec, vrc);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return vrc;
    }

    if (!lhdcv5_ensure_lib_locked(ctx)) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR, fb_codec, -ENOENT);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -ENOENT;
    }

    /* Tear down any previous handle cleanly before re-opening */
    lhdcv5_teardown_handle_locked(ctx);

    struct dijun_bt_offload_lhdcv5_cfg norm = req->cfg;
    if (norm.frame_dur_01ms == 0u) norm.frame_dur_01ms = DIJUN_BT_LHDCV5_FRAME_DUR_5MS;
    if (norm.interval_ms == 0u)    norm.interval_ms    = 20u;
    if (norm.peer_mtu == 0u)       norm.peer_mtu       = 990u;
    if (norm.version == 0u)        norm.version        = DIJUN_BT_LHDCV5_VERSION_1;
    if (norm.max_bitrate_inx == 0u) norm.max_bitrate_inx = 12u;

    uint32_t mem_req = 0u;
    int rc = ctx->syms.get_mem_req((int32_t)norm.version, &mem_req);
    if (rc != 0 || mem_req < 32u || mem_req > (16u * 1024u * 1024u)) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR, fb_codec, -EIO);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    void *mem = calloc(1u, mem_req);
    if (!mem) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR, fb_codec, -ENOMEM);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -ENOMEM;
    }

    rc = ctx->syms.get_handle((int32_t)norm.version, mem, mem_req);
    if (rc != 0) {
        free(mem);
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR, fb_codec, -EIO);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    ctx->enc_mem = mem;
    ctx->enc_mem_size = mem_req;

    rc = ctx->syms.init_encoder(ctx->enc_mem,
                                norm.sample_rate_hz,
                                norm.bits_per_sample,
                                norm.bitrate_inx,
                                norm.frame_dur_01ms,
                                norm.peer_mtu,
                                norm.interval_ms,
                                norm.lossless_enable);
    if (rc != 0) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR, fb_codec, -EIO);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    if (ctx->syms.set_max_bitrate_inx) {
        uint32_t out_max = 0u;
        (void)ctx->syms.set_max_bitrate_inx(ctx->enc_mem, norm.max_bitrate_inx, &out_max);
    }
    if (ctx->syms.set_min_bitrate_inx) {
        uint32_t out_min = 0u;
        (void)ctx->syms.set_min_bitrate_inx(ctx->enc_mem, norm.min_bitrate_inx, &out_min);
    }

    uint32_t spf = 0u;
    rc = ctx->syms.get_block_size(ctx->enc_mem, &spf);
    if (rc != 0 || spf == 0u || spf > 4096u) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR, fb_codec, -EIO);
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    uint32_t eff_kbps = lhdcv5_lookup_kbps(norm.sample_rate_hz, norm.bitrate_inx);
    if (ctx->syms.get_bitrate) {
        uint32_t q_kbps = 0u;
        if (ctx->syms.get_bitrate(norm.bitrate_inx, &q_kbps) == 0 && q_kbps > 0u) {
            eff_kbps = q_kbps;
        }
    }

    uint32_t ll_state = norm.lossless_enable;
    if (ctx->syms.get_lossless_enabled) {
        uint32_t q_ll = 0u;
        if (ctx->syms.get_lossless_enabled(ctx->enc_mem, &q_ll) == 0) {
            ll_state = q_ll ? 1u : 0u;
        }
    }

    ctx->cfg = norm;
    if (audio) {
        audio->saved_lhdcv5_open_req = *req;
        audio->saved_lhdcv5_open_req.cfg = norm;
        audio->bt_lhdcv5_suspended_by_call = false;
    }
    ctx->active = true;
    ctx->samples_per_frame = spf;
    ctx->target_bitrate_inx = norm.bitrate_inx;
    ctx->effective_bitrate_kbps = eff_kbps;
    ctx->lossless_enabled = ll_state;
    ctx->fallback_engaged = false;
    ctx->fallback_reason = DIJUN_BT_FALLBACK_NONE;
    ctx->fallback_target_codec = fb_codec;
    ctx->last_err = 0;

    lhdcv5_fill_state_locked(ctx, out_state);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_btaudio_lhdcv5_encode(struct xr_btaudio_lhdcv5_ctx *ctx,
                             struct xr_audio_ctx *audio,
                             const void *pcm_in,
                             uint32_t pcm_bytes,
                             uint8_t *out_buf,
                             uint32_t out_cap,
                             struct dijun_bt_lhdcv5_encode_resp_hdr *out_hdr) {
    if (!ctx || !ctx->initialized || !pcm_in || !out_buf || !out_hdr) return -EINVAL;
    memset(out_hdr, 0, sizeof(*out_hdr));

    if (pcm_bytes == 0u || pcm_bytes > DIJUN_BT_LHDCV5_MAX_PCM_BYTES || out_cap == 0u) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    if (audio && lhdcv5_is_call_or_voip_mode(__atomic_load_n(&audio->call_mode, __ATOMIC_ACQUIRE))) {
        if (ctx->active) audio->bt_lhdcv5_suspended_by_call = true;
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_IN_CALL_BUSY,
                                      ctx->fallback_target_codec, -EBUSY);
        out_hdr->fallback_engaged = 1u;
        out_hdr->fallback_reason = ctx->fallback_reason;
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }
    if (!ctx->active || !ctx->enc_mem || !ctx->lib_loaded || !ctx->syms.enc_process) {
        out_hdr->fallback_engaged = ctx->fallback_engaged ? 1u : 0u;
        out_hdr->fallback_reason = ctx->fallback_reason;
        pthread_mutex_unlock(&ctx->lock);
        return -ENODEV;
    }

    uint32_t bytes_written = 0u;
    uint32_t frame_cnt = 0u;
    int rc = ctx->syms.enc_process(ctx->enc_mem, (void *)pcm_in, pcm_bytes,
                                   out_buf, out_cap, &bytes_written, &frame_cnt);
    if (rc != 0 || bytes_written > out_cap) {
        ctx->encode_errors++;
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_LHDCV5_ERR,
                                      ctx->fallback_target_codec, -EIO);
        out_hdr->fallback_engaged = 1u;
        out_hdr->fallback_reason = DIJUN_BT_FALLBACK_LHDCV5_ERR;
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    ctx->frames_encoded += frame_cnt;
    ctx->bytes_encoded += bytes_written;

    out_hdr->encoded_bytes          = bytes_written;
    out_hdr->encoded_frames         = frame_cnt;
    out_hdr->effective_bitrate_kbps = ctx->effective_bitrate_kbps;
    out_hdr->lossless_active        = ctx->lossless_enabled;
    out_hdr->samples_per_frame      = ctx->samples_per_frame;
    out_hdr->fallback_engaged       = 0u;
    out_hdr->fallback_reason        = DIJUN_BT_FALLBACK_NONE;

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_btaudio_lhdcv5_set_bitrate(struct xr_btaudio_lhdcv5_ctx *ctx,
                                  const struct dijun_bt_lhdcv5_bitrate_req *req,
                                  struct dijun_bt_lhdcv5_state_resp *out_state) {
    if (!ctx || !ctx->initialized || !req) return -EINVAL;
    if (req->bitrate_inx > DIJUN_BT_LHDCV5_MAX_BITRATE_INX) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);
    if (!ctx->active || !ctx->enc_mem || !ctx->lib_loaded || !ctx->syms.set_target_bitrate_inx) {
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -ENODEV;
    }

    uint32_t actual_inx = req->bitrate_inx;
    int rc = ctx->syms.set_target_bitrate_inx(ctx->enc_mem, req->bitrate_inx,
                                              &actual_inx, req->set_user_target ? 1u : 0u);
    if (rc != 0) {
        ctx->last_err = -EIO;
        lhdcv5_fill_state_locked(ctx, out_state);
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    if (req->lossless_enable <= 1u && ctx->syms.set_lossless_enabled) {
        if (ctx->syms.set_lossless_enabled(ctx->enc_mem, req->lossless_enable) == 0) {
            ctx->lossless_enabled = req->lossless_enable;
            ctx->cfg.lossless_enable = (uint8_t)req->lossless_enable;
        }
    }

    ctx->target_bitrate_inx = actual_inx;
    ctx->cfg.bitrate_inx = (uint8_t)actual_inx;
    uint32_t kbps = lhdcv5_lookup_kbps(ctx->cfg.sample_rate_hz, actual_inx);
    if (ctx->syms.get_bitrate) {
        uint32_t q_kbps = 0u;
        if (ctx->syms.get_bitrate(actual_inx, &q_kbps) == 0 && q_kbps > 0u) {
            kbps = q_kbps;
        }
    }
    ctx->effective_bitrate_kbps = kbps;
    ctx->last_err = 0;

    lhdcv5_fill_state_locked(ctx, out_state);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_btaudio_lhdcv5_close(struct xr_btaudio_lhdcv5_ctx *ctx,
                            bool from_reaper,
                            struct dijun_bt_lhdcv5_state_resp *out_state) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    if (from_reaper && ctx->active) {
        lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_CLIENT_DISCONNECT,
                                      ctx->fallback_target_codec, 0);
    } else {
        lhdcv5_teardown_handle_locked(ctx);
        ctx->fallback_engaged = false;
        ctx->fallback_reason = DIJUN_BT_FALLBACK_NONE;
    }
    lhdcv5_fill_state_locked(ctx, out_state);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

void xr_btaudio_lhdcv5_on_call_mode_change(struct xr_btaudio_lhdcv5_ctx *ctx,
                                           uint32_t new_call_mode) {
    if (!ctx || !ctx->initialized) return;
    if (lhdcv5_is_call_or_voip_mode(new_call_mode)) {
        pthread_mutex_lock(&ctx->lock);
        if (ctx->active) {
            lhdcv5_engage_fallback_locked(ctx, DIJUN_BT_FALLBACK_IN_CALL_BUSY,
                                          ctx->fallback_target_codec, -EBUSY);
        }
        pthread_mutex_unlock(&ctx->lock);
    }
}

void xr_btaudio_lhdcv5_get_state(struct xr_btaudio_lhdcv5_ctx *ctx,
                                 struct dijun_bt_lhdcv5_state_resp *out_state) {
    if (!out_state) return;
    memset(out_state, 0, sizeof(*out_state));
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    lhdcv5_fill_state_locked(ctx, out_state);
    pthread_mutex_unlock(&ctx->lock);
}
