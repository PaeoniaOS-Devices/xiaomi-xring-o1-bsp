/* SPDX-License-Identifier: Apache-2.0
 * xr_spatial_dap_dap.c - Real SpatialDap Atmos DAX3 (DAX3_3.12.0.8_r1 / MOBILE v2.5.0) Engine.
 * Dynamically loads OS4.0.5.0 /vendor/lib64/soundfx/libswdapaidl.so (zero MiTEE/Keybox/DMS),
 * parses /odm/etc/spatial_dap/dax-default.xml (62,733 B) tuning parameters, and invokes exact verified
 * dap_cpdp_query_memory / dap_cpdp_query_scratch / dap_cpdp_init / dap_cpdp_prepare /
 * dap_cpdp_process / dap_cpdp_shutdown pure-C ABI with zero-pop pass-through fallback.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xr_spatial_dap_dap.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int clamp_i32(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static bool dap_rate_supported(uint32_t sr)
{
    return (sr == 32000u || sr == 44100u || sr == 48000u);
}

/* Seed defaults matching Xiaomi OS4.0.5.0 odm.img:/etc/spatial_dap/dax-default.xml (v3.9.0) */
static void spatial_dap_xml_seed_defaults(struct xr_spatial_dap_xml_config *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->format_major = 3u;
    cfg->format_minor = 9u;

    for (uint32_t p = 0u; p < XR_SPATIAL_DAP_PROFILE_COUNT; p++) {
        for (uint32_t e = 0u; e < XR_SPATIAL_DAP_ENDPOINT_COUNT; e++) {
            struct xr_spatial_dap_endpoint_tuning *t = &cfg->profiles[p][e];
            t->ieq_enable                  = (p == XR_SPATIAL_DAP_PROFILE_MUSIC) ? 1 : 0;
            t->ieq_amount                  = 6;
            t->calibration_boost           = 0;
            t->de_enable                   = (p == XR_SPATIAL_DAP_PROFILE_MUSIC) ? 0 : 1;
            t->de_amount                   = (p == XR_SPATIAL_DAP_PROFILE_VOICE) ? 8 :
                                             (e == XR_SPATIAL_DAP_ENDPOINT_HEADPHONE && p == XR_SPATIAL_DAP_PROFILE_DYNAMIC) ? 1 : 4;
            t->surround_decoder_enable     = 1;
            t->surround_boost              = (e == XR_SPATIAL_DAP_ENDPOINT_HEADPHONE && p == XR_SPATIAL_DAP_PROFILE_DYNAMIC) ? 96 :
                                             (e == XR_SPATIAL_DAP_ENDPOINT_HEADPHONE && p == XR_SPATIAL_DAP_PROFILE_MOVIE) ? 40 : 0;
            t->volmax_boost                = (p == XR_SPATIAL_DAP_PROFILE_DYNAMIC && e == XR_SPATIAL_DAP_ENDPOINT_SPEAKER) ? 80 : 32;
            t->vl_enable                   = 1;
            t->vl_amount                   = 0;
            t->vl_in_target                = -256;
            t->vl_out_target               = -256;
            t->geq_enable                  = 1;
            t->virtualizer_enable          = (p == XR_SPATIAL_DAP_PROFILE_MOVIE && e == XR_SPATIAL_DAP_ENDPOINT_SPEAKER) ? 1 : 0;
            t->bass_enhancer_enable        = 0;
            t->virtual_bass_process_enable = (p == XR_SPATIAL_DAP_PROFILE_DYNAMIC && e == XR_SPATIAL_DAP_ENDPOINT_SPEAKER) ? 1 : 0;
        }
    }

    /* Speaker hardware tuning (speaker_landscape baseline) */
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].audio_optimizer_enable  = 1;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].regulator_enable        = 1;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].bass_enhancer_boost     = 192;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].bass_enhancer_cutoff_hz = 200;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].virtual_bass_mode       = 4;

    /* Headphone hardware tuning */
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_HEADPHONE].audio_optimizer_enable  = 0;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_HEADPHONE].regulator_enable        = 1;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_HEADPHONE].bass_enhancer_boost     = 96;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_HEADPHONE].bass_enhancer_cutoff_hz = 160;
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_HEADPHONE].virtual_bass_mode       = 4;

    /* Other endpoint hardware tuning */
    cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_OTHER] = cfg->hw_tuning[XR_SPATIAL_DAP_ENDPOINT_HEADPHONE];
}

static bool xml_extract_attr(const char *tag, size_t tag_len, const char *attr_name,
                             char *val_out, size_t val_cap)
{
    if (!tag || !attr_name || !val_out || val_cap < 2u) return false;
    size_t alen = strlen(attr_name);
    const char *p = tag;
    const char *end = tag + tag_len;
    while (p + alen + 2u < end) {
        if (memcmp(p, attr_name, alen) == 0 &&
            (p == tag || isspace((unsigned char)p[-1])) &&
            p[alen] == '=') {
            const char *q = p + alen + 1u;
            if (q >= end || (*q != '"' && *q != '\'')) {
                p++;
                continue;
            }
            char quote = *q++;
            const char *vstart = q;
            while (q < end && *q != quote) q++;
            if (q >= end) return false;
            size_t vlen = (size_t)(q - vstart);
            if (vlen >= val_cap) vlen = val_cap - 1u;
            memcpy(val_out, vstart, vlen);
            val_out[vlen] = '\0';
            return true;
        }
        p++;
    }
    return false;
}

static bool xml_parse_bool(const char *s, int *out)
{
    if (!s || !out) return false;
    if (strcmp(s, "true") == 0 || strcmp(s, "1") == 0) {
        *out = 1;
        return true;
    }
    if (strcmp(s, "false") == 0 || strcmp(s, "0") == 0) {
        *out = 0;
        return true;
    }
    return false;
}

static bool xml_parse_int(const char *s, int *out)
{
    if (!s || !s[0] || !out) return false;
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') return false;
    if (v < INT_MIN || v > INT_MAX) return false;
    *out = (int)v;
    return true;
}

int xr_spatial_dap_parse_xml_buffer(const char *buf, size_t len, struct xr_spatial_dap_xml_config *out)
{
    if (!buf || len == 0u || len > XR_SPATIAL_DAP_XML_MAX_BYTES || !out) {
        return -EINVAL;
    }
    if (memchr(buf, '\0', len) != NULL) {
        return -EINVAL;
    }

    struct xr_spatial_dap_xml_config tmp;
    spatial_dap_xml_seed_defaults(&tmp);

    bool seen_device_data = false;
    bool seen_close_device_data = false;
    int cur_profile = -1;
    int cur_ep = -1;
    int cur_tuning_ep = -1;
    bool cur_tuning_skip = false;
    uint32_t profile_mask = 0u;
    uint32_t tuning_mask = 0u;

    const char *p = buf;
    const char *end = buf + len;

    while (p < end) {
        const char *lt = (const char *)memchr(p, '<', (size_t)(end - p));
        if (!lt) break;
        /* Skip XML comments <!-- ... --> */
        if (lt + 4 <= end && memcmp(lt, "<!--", 4) == 0) {
            const char *cend = lt + 4;
            bool closed = false;
            while (cend + 3 <= end) {
                if (cend[0] == '-' && cend[1] == '-' && cend[2] == '>') {
                    p = cend + 3;
                    closed = true;
                    break;
                }
                cend++;
            }
            if (!closed) return -EINVAL;
            continue;
        }
        const char *gt = (const char *)memchr(lt + 1, '>', (size_t)(end - (lt + 1)));
        if (!gt) return -EINVAL;

        const char *t = lt + 1;
        size_t tlen = (size_t)(gt - t);
        p = gt + 1;

        if (tlen == 0u || t[0] == '?' || t[0] == '!') continue;

        /* Extract tag name */
        bool is_close = false;
        if (t[0] == '/') {
            is_close = true;
            t++;
            tlen--;
        }
        size_t nlen = 0u;
        while (nlen < tlen && !isspace((unsigned char)t[nlen]) && t[nlen] != '/') {
            nlen++;
        }
        if (nlen == 0u || nlen >= 64u) continue;
        char tag[64];
        memcpy(tag, t, nlen);
        tag[nlen] = '\0';

        if (is_close) {
            if (strcmp(tag, "device_data") == 0) {
                seen_close_device_data = true;
            } else if (strcmp(tag, "endpoint_type") == 0) {
                cur_ep = -1;
            } else if (strcmp(tag, "profile") == 0) {
                cur_profile = -1;
                cur_ep = -1;
            } else if (strcmp(tag, "tuning") == 0) {
                cur_tuning_ep = -1;
                cur_tuning_skip = false;
            }
            continue;
        }

        char val[128];
        if (strcmp(tag, "device_data") == 0) {
            seen_device_data = true;
            continue;
        }
        if (strcmp(tag, "format_version") == 0) {
            int maj = 0, min = 0;
            if (xml_extract_attr(t, tlen, "major", val, sizeof(val)) && xml_parse_int(val, &maj)) {
                tmp.format_major = (maj >= 0) ? (uint32_t)maj : 0u;
            }
            if (xml_extract_attr(t, tlen, "minor", val, sizeof(val)) && xml_parse_int(val, &min)) {
                tmp.format_minor = (min >= 0) ? (uint32_t)min : 0u;
            }
            continue;
        }
        if (strcmp(tag, "profile") == 0) {
            int pid = -1;
            if (xml_extract_attr(t, tlen, "id", val, sizeof(val)) && xml_parse_int(val, &pid) &&
                pid >= 0 && pid < (int)XR_SPATIAL_DAP_PROFILE_COUNT) {
                cur_profile = pid;
                profile_mask |= (1u << (uint32_t)pid);
            } else {
                cur_profile = -1;
            }
            cur_ep = -1;
            continue;
        }
        if (strcmp(tag, "endpoint_type") == 0 && cur_profile >= 0) {
            if (xml_extract_attr(t, tlen, "id", val, sizeof(val))) {
                if (strcmp(val, "speaker") == 0)        cur_ep = XR_SPATIAL_DAP_ENDPOINT_SPEAKER;
                else if (strcmp(val, "headphone") == 0) cur_ep = XR_SPATIAL_DAP_ENDPOINT_HEADPHONE;
                else if (strcmp(val, "other") == 0)     cur_ep = XR_SPATIAL_DAP_ENDPOINT_OTHER;
                else cur_ep = -1;
            }
            continue;
        }
        if (strcmp(tag, "tuning") == 0) {
            char tname[64];
            char tep[64];
            tname[0] = '\0';
            tep[0] = '\0';
            (void)xml_extract_attr(t, tlen, "name", tname, sizeof(tname));
            (void)xml_extract_attr(t, tlen, "endpoint_type", tep, sizeof(tep));
            cur_tuning_skip = false;
            if (strcmp(tep, "speaker") == 0) {
                /* Prefer speaker_landscape (default_internal_speaker); do not overwrite with portrait */
                if (strcmp(tname, "speaker_portrait") == 0 &&
                    (tuning_mask & (1u << XR_SPATIAL_DAP_ENDPOINT_SPEAKER)) != 0u) {
                    cur_tuning_ep = -1;
                    cur_tuning_skip = true;
                } else {
                    cur_tuning_ep = XR_SPATIAL_DAP_ENDPOINT_SPEAKER;
                    tuning_mask |= (1u << XR_SPATIAL_DAP_ENDPOINT_SPEAKER);
                }
            } else if (strcmp(tep, "headphone") == 0) {
                cur_tuning_ep = XR_SPATIAL_DAP_ENDPOINT_HEADPHONE;
                tuning_mask |= (1u << XR_SPATIAL_DAP_ENDPOINT_HEADPHONE);
            } else if (strcmp(tep, "other") == 0) {
                cur_tuning_ep = XR_SPATIAL_DAP_ENDPOINT_OTHER;
                tuning_mask |= (1u << XR_SPATIAL_DAP_ENDPOINT_OTHER);
            } else {
                cur_tuning_ep = -1;
            }
            continue;
        }

        if (cur_profile >= 0 && cur_ep >= 0) {
            if (!xml_extract_attr(t, tlen, "value", val, sizeof(val))) continue;
            struct xr_spatial_dap_endpoint_tuning *et = &tmp.profiles[cur_profile][cur_ep];
            int bv = 0, iv = 0;
            if (strcmp(tag, "ieq-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->ieq_enable = bv;
            } else if (strcmp(tag, "ieq-amount") == 0 && xml_parse_int(val, &iv)) {
                et->ieq_amount = clamp_i32(iv, 0, 16);
            } else if (strcmp(tag, "calibration-boost") == 0 && xml_parse_int(val, &iv)) {
                et->calibration_boost = clamp_i32(iv, 0, 192);
            } else if (strcmp(tag, "dialog-enhancer-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->de_enable = bv;
            } else if (strcmp(tag, "dialog-enhancer-amount") == 0 && xml_parse_int(val, &iv)) {
                et->de_amount = clamp_i32(iv, 0, 16);
            } else if (strcmp(tag, "surround-decoder-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->surround_decoder_enable = bv;
            } else if (strcmp(tag, "surround-boost") == 0 && xml_parse_int(val, &iv)) {
                et->surround_boost = clamp_i32(iv, 0, 96);
            } else if (strcmp(tag, "volmax-boost") == 0 && xml_parse_int(val, &iv)) {
                /* Clamp to safe OS4 ceiling (<= +5.0 dB / 80 Q4); never force 200% speaker boost */
                et->volmax_boost = clamp_i32(iv, 0, XR_SPATIAL_DAP_DAP_VOLMAX_SAFE_CAP);
            } else if (strcmp(tag, "volume-leveler-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->vl_enable = bv;
            } else if (strcmp(tag, "volume-leveler-amount") == 0 && xml_parse_int(val, &iv)) {
                et->vl_amount = clamp_i32(iv, 0, 10);
            } else if (strcmp(tag, "volume-leveler-in-target") == 0 && xml_parse_int(val, &iv)) {
                et->vl_in_target = clamp_i32(iv, -640, 0);
            } else if (strcmp(tag, "volume-leveler-out-target") == 0 && xml_parse_int(val, &iv)) {
                et->vl_out_target = clamp_i32(iv, -640, 0);
            } else if (strcmp(tag, "graphic-equalizer-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->geq_enable = bv;
            } else if (strcmp(tag, "virtualizer-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->virtualizer_enable = bv;
            } else if (strcmp(tag, "bass-enhancer-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->bass_enhancer_enable = bv;
            } else if (strcmp(tag, "virtual-bass-process-enable") == 0 && xml_parse_bool(val, &bv)) {
                et->virtual_bass_process_enable = bv;
            }
            continue;
        }

        if (cur_tuning_ep >= 0 && !cur_tuning_skip) {
            if (!xml_extract_attr(t, tlen, "value", val, sizeof(val))) continue;
            struct xr_spatial_dap_hw_tuning *ht = &tmp.hw_tuning[cur_tuning_ep];
            int bv = 0, iv = 0;
            if (strcmp(tag, "audio-optimizer-enable") == 0 && xml_parse_bool(val, &bv)) {
                ht->audio_optimizer_enable = bv;
            } else if (strcmp(tag, "regulator-enable") == 0 && xml_parse_bool(val, &bv)) {
                ht->regulator_enable = bv;
            } else if (strcmp(tag, "bass-enhancer-boost") == 0 && xml_parse_int(val, &iv)) {
                ht->bass_enhancer_boost = clamp_i32(iv, 0, 384);
            } else if (strcmp(tag, "bass-enhancer-cutoff-frequency") == 0 && xml_parse_int(val, &iv)) {
                ht->bass_enhancer_cutoff_hz = clamp_i32(iv, 20, 2000);
            } else if (strcmp(tag, "virtual-bass-mode") == 0 && xml_parse_int(val, &iv)) {
                ht->virtual_bass_mode = clamp_i32(iv, 0, 4);
            }
        }
    }

    uint32_t np = 0u, nt = 0u;
    for (uint32_t i = 0u; i < XR_SPATIAL_DAP_PROFILE_COUNT; i++) {
        if ((profile_mask & (1u << i)) != 0u) np++;
    }
    for (uint32_t i = 0u; i < XR_SPATIAL_DAP_ENDPOINT_COUNT; i++) {
        if ((tuning_mask & (1u << i)) != 0u) nt++;
    }
    if (!seen_device_data || !seen_close_device_data || np == 0u) {
        return -EINVAL;
    }

    tmp.loaded = true;
    tmp.parsed_profiles = np;
    tmp.parsed_tunings = nt;
    *out = tmp;
    return 0;
}

static int spatial_dap_load_xml_file_locked(struct xr_spatial_dap_ctx *ctx, const char *path)
{
    if (!ctx || !path || path[0] == '\0') return -EINVAL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)XR_SPATIAL_DAP_XML_MAX_BYTES) {
        close(fd);
        return -EINVAL;
    }

    size_t fsz = (size_t)st.st_size;
    char *buf = (char *)malloc(fsz + 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    size_t got = 0u;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, fsz - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);

    if (got != fsz) {
        free(buf);
        return -EIO;
    }
    buf[fsz] = '\0';

    struct xr_spatial_dap_xml_config parsed;
    int rc = xr_spatial_dap_parse_xml_buffer(buf, fsz, &parsed);
    free(buf);
    if (rc != 0) return rc;

    snprintf(parsed.loaded_path, sizeof(parsed.loaded_path), "%s", path);
    ctx->xml_cfg = parsed;
    return 0;
}

static void spatial_dap_try_autoload_xml_locked(struct xr_spatial_dap_ctx *ctx)
{
    const char *env_xml = getenv("DIJUN_SPATIAL_DAP_XML_PATH");
    if (env_xml && env_xml[0] != '\0') {
        if (strcmp(env_xml, "NONE") == 0) {
            spatial_dap_xml_seed_defaults(&ctx->xml_cfg);
            return;
        }
        if (spatial_dap_load_xml_file_locked(ctx, env_xml) == 0) {
            return;
        }
        spatial_dap_xml_seed_defaults(&ctx->xml_cfg);
        return;
    }
    if (spatial_dap_load_xml_file_locked(ctx, XR_SPATIAL_DAP_XML_PRIMARY) == 0) return;
    if (spatial_dap_load_xml_file_locked(ctx, XR_SPATIAL_DAP_XML_FALLBACK) == 0) return;
    spatial_dap_xml_seed_defaults(&ctx->xml_cfg);
}

static void spatial_dap_reset_fifos_locked(struct xr_spatial_dap_ctx *ctx)
{
    memset(ctx->fifo_in, 0, sizeof(ctx->fifo_in));
    memset(ctx->fifo_out, 0, sizeof(ctx->fifo_out));
    ctx->fifo_in_frames = 0u;
    ctx->fifo_out_frames = 0u;
    ctx->fifo_out_pos = 0u;
    ctx->fifo_primed = false;
}

static void spatial_dap_cpdp_teardown_instance_locked(struct xr_spatial_dap_ctx *ctx)
{
    if (ctx->dap_state) {
        if (ctx->syms.shutdown) {
            ctx->syms.shutdown(ctx->dap_state);
        }
        ctx->dap_state = NULL;
    }
    if (ctx->dap_raw_mem) {
        free(ctx->dap_raw_mem);
        ctx->dap_raw_mem = NULL;
    }
    if (ctx->dap_scratch_mem) {
        free(ctx->dap_scratch_mem);
        ctx->dap_scratch_mem = NULL;
    }
    ctx->dap_state_bytes = 0u;
    ctx->dap_scratch_bytes = 0u;
    ctx->dap_active_sr = 0u;
    ctx->dap_active_mode = 0u;
    spatial_dap_reset_fifos_locked(ctx);
}

static void spatial_dap_unload_locked(struct xr_spatial_dap_ctx *ctx)
{
    spatial_dap_cpdp_teardown_instance_locked(ctx);
    if (ctx->dl_handle) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    memset(&ctx->syms, 0, sizeof(ctx->syms));
    ctx->loaded_path[0] = '\0';
    ctx->dap_version[0] = '\0';
}

static void spatial_dap_cpdp_apply_tuning_locked(struct xr_spatial_dap_ctx *ctx)
{
    if (!ctx || !ctx->dap_state) return;
    uint32_t pid = (ctx->profile_id < XR_SPATIAL_DAP_PROFILE_COUNT) ? ctx->profile_id : XR_SPATIAL_DAP_PROFILE_DYNAMIC;
    uint32_t eid = (ctx->endpoint_id < XR_SPATIAL_DAP_ENDPOINT_COUNT) ? ctx->endpoint_id : XR_SPATIAL_DAP_ENDPOINT_SPEAKER;
    const struct xr_spatial_dap_endpoint_tuning *et = &ctx->xml_cfg.profiles[pid][eid];
    const struct xr_spatial_dap_hw_tuning *ht = &ctx->xml_cfg.hw_tuning[eid];
    void *st = ctx->dap_state;

    static const int k_mix_identity_2x2[4] = { 16384, 0, 0, 16384 };
    int out_mode = (eid == XR_SPATIAL_DAP_ENDPOINT_HEADPHONE) ?
                   XR_SPATIAL_DAP_DAP_OUT_MODE_HEADPHN : XR_SPATIAL_DAP_DAP_OUT_MODE_STEREO;
    if (ctx->syms.output_mode_set) {
        ctx->syms.output_mode_set(st, out_mode, 2u, k_mix_identity_2x2);
    }
    if (ctx->syms.surround_decoder_enable_set) {
        ctx->syms.surround_decoder_enable_set(st, et->surround_decoder_enable);
    }
    if (ctx->syms.surround_boost_set) {
        ctx->syms.surround_boost_set(st, clamp_i32(et->surround_boost, 0, 96));
    }
    if (ctx->syms.de_enable_set) {
        ctx->syms.de_enable_set(st, et->de_enable);
    }
    if (ctx->syms.de_amount_set) {
        ctx->syms.de_amount_set(st, clamp_i32(et->de_amount, 0, 16));
    }
    if (ctx->syms.vl_enable_set) {
        ctx->syms.vl_enable_set(st, et->vl_enable);
    }
    if (ctx->syms.vl_amount_set) {
        ctx->syms.vl_amount_set(st, clamp_i32(et->vl_amount, 0, 10));
    }
    if (ctx->syms.vl_in_target_set) {
        ctx->syms.vl_in_target_set(st, clamp_i32(et->vl_in_target, -640, 0));
    }
    if (ctx->syms.vl_out_target_set) {
        ctx->syms.vl_out_target_set(st, clamp_i32(et->vl_out_target, -640, 0));
    }
    if (ctx->syms.volmax_boost_set) {
        ctx->syms.volmax_boost_set(st, clamp_i32(et->volmax_boost, 0, XR_SPATIAL_DAP_DAP_VOLMAX_SAFE_CAP));
    }
    if (ctx->syms.calibration_boost_set) {
        ctx->syms.calibration_boost_set(st, clamp_i32(et->calibration_boost, 0, 192));
    }
    if (ctx->syms.ieq_enable_set) {
        ctx->syms.ieq_enable_set(st, et->ieq_enable);
    }
    if (ctx->syms.ieq_amount_set) {
        ctx->syms.ieq_amount_set(st, clamp_i32(et->ieq_amount, 0, 16));
    }
    if (ctx->syms.bass_enable_set) {
        ctx->syms.bass_enable_set(st, et->bass_enhancer_enable);
    }
    if (ctx->syms.bass_boost_set) {
        ctx->syms.bass_boost_set(st, clamp_i32(ht->bass_enhancer_boost, 0, 384));
    }
    if (ctx->syms.bass_cutoff_set) {
        ctx->syms.bass_cutoff_set(st, clamp_i32(ht->bass_enhancer_cutoff_hz, 20, 2000));
    }
    if (ctx->syms.virtual_bass_mode_set) {
        int vbm = et->virtual_bass_process_enable ? clamp_i32(ht->virtual_bass_mode, 0, 4) : 0;
        ctx->syms.virtual_bass_mode_set(st, vbm);
    }
    if (ctx->syms.audio_optimizer_enable_set) {
        ctx->syms.audio_optimizer_enable_set(st, ht->audio_optimizer_enable);
    }
    if (ctx->syms.regulator_enable_set) {
        ctx->syms.regulator_enable_set(st, ht->regulator_enable);
    }
}

static bool spatial_dap_cpdp_ensure_instance_locked(struct xr_spatial_dap_ctx *ctx, uint32_t sr)
{
    if (!ctx || !ctx->dl_handle || !dap_rate_supported(sr)) return false;
    if (!ctx->syms.query_memory || !ctx->syms.query_scratch ||
        !ctx->syms.init || !ctx->syms.shutdown ||
        !ctx->syms.prepare || !ctx->syms.process) {
        return false;
    }

    uint32_t want_mode = (ctx->endpoint_id == XR_SPATIAL_DAP_ENDPOINT_HEADPHONE) ? 1u : 0u;
    if (ctx->dap_state && ctx->dap_active_sr == sr && ctx->dap_active_mode == want_mode) {
        return true;
    }

    spatial_dap_cpdp_teardown_instance_locked(ctx);

    struct xr_dap_cpdp_init_info cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sample_rate = (int64_t)sr;
    cfg.mode        = want_mode;
    cfg.field_10    = 19u;
    cfg.license_str = XR_SPATIAL_DAP_DAP_LICENSE_STR;
    cfg.mode_dup    = want_mode;
    cfg.virt_flag   = 0u;
    cfg.field_34    = 12u;

    size_t mem_sz = ctx->syms.query_memory(&cfg);
    size_t scr_sz = ctx->syms.query_scratch(&cfg);
    if (mem_sz < 16u || mem_sz > (16u * 1024u * 1024u) ||
        scr_sz < 16u || scr_sz > (4u * 1024u * 1024u)) {
        return false;
    }

    void *raw_mem = NULL;
    void *scr_mem = NULL;
    if (posix_memalign(&raw_mem, 64u, mem_sz) != 0 || !raw_mem) {
        return false;
    }
    if (posix_memalign(&scr_mem, 64u, scr_sz) != 0 || !scr_mem) {
        free(raw_mem);
        return false;
    }
    memset(raw_mem, 0, mem_sz);
    memset(scr_mem, 0, scr_sz);

    void *st = ctx->syms.init(&cfg, raw_mem);
    if (!st) {
        free(scr_mem);
        free(raw_mem);
        return false;
    }

    ctx->dap_raw_mem       = raw_mem;
    ctx->dap_state         = st;
    ctx->dap_state_bytes   = mem_sz;
    ctx->dap_scratch_mem   = scr_mem;
    ctx->dap_scratch_bytes = scr_sz;
    ctx->dap_active_sr     = sr;
    ctx->dap_active_mode   = want_mode;

    spatial_dap_cpdp_apply_tuning_locked(ctx);
    return true;
}

static bool spatial_dap_try_dlopen_locked(struct xr_spatial_dap_ctx *ctx, const char *path)
{
    if (!path || path[0] == '\0') return false;
#ifdef __ANDROID__
    /* Android Bionic libswdapaidl.so transitively pulls liblog/libcutils constructors that
     * open a process-wide log socket; RTLD_NODELETE prevents repeated reload socket leaks. */
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
#else
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
    if (!h) return false;

    struct xr_spatial_dap_syms s;
    memset(&s, 0, sizeof(s));
    s.get_version                 = (fn_dap_get_version_t)dlsym(h, "dap_cpdp_get_version");
    s.query_memory                = (fn_dap_query_mem_t)dlsym(h, "dap_cpdp_query_memory");
    s.query_scratch               = (fn_dap_query_mem_t)dlsym(h, "dap_cpdp_query_scratch");
    s.init                        = (fn_dap_init_t)dlsym(h, "dap_cpdp_init");
    s.shutdown                    = (fn_dap_shutdown_t)dlsym(h, "dap_cpdp_shutdown");
    s.clear                       = (fn_dap_clear_t)dlsym(h, "dap_cpdp_clear");
    s.prepare                     = (fn_dap_prepare_t)dlsym(h, "dap_cpdp_prepare");
    s.process                     = (fn_dap_process_t)dlsym(h, "dap_cpdp_process");
    s.output_mode_set             = (fn_dap_output_mode_set_t)dlsym(h, "dap_cpdp_output_mode_set");
    s.surround_boost_set          = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_surround_boost_set");
    s.surround_decoder_enable_set = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_surround_decoder_enable_set");
    s.de_enable_set               = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_de_enable_set");
    s.de_amount_set               = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_de_amount_set");
    s.vl_enable_set               = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_enable_set");
    s.vl_amount_set               = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_amount_set");
    s.vl_in_target_set            = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_in_target_set");
    s.vl_out_target_set           = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_out_target_set");
    s.volmax_boost_set            = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_volmax_boost_set");
    s.calibration_boost_set       = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_calibration_boost_set");
    s.ieq_enable_set              = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_ieq_enable_set");
    s.ieq_amount_set              = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_ieq_amount_set");
    s.bass_enable_set             = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_bass_enhancer_enable_set");
    s.bass_boost_set              = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_bass_enhancer_boost_set");
    s.bass_cutoff_set             = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_bass_enhancer_cutoff_frequency_set");
    s.virtual_bass_mode_set       = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_virtual_bass_mode_set");
    s.regulator_enable_set        = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_regulator_enable_set");
    s.audio_optimizer_enable_set  = (fn_dap_set_i32_t)dlsym(h, "dap_cpdp_audio_optimizer_enable_set");

    /* Require the real pure-C CPDP lifecycle symbols */
    if (!s.query_memory || !s.query_scratch || !s.init || !s.shutdown || !s.prepare || !s.process) {
        dlclose(h);
        return false;
    }

    ctx->dl_handle = h;
    ctx->syms = s;
    snprintf(ctx->loaded_path, sizeof(ctx->loaded_path), "%s", path);
    if (s.get_version) {
        const char *ver = s.get_version();
        if (ver && ver[0]) {
            snprintf(ctx->dap_version, sizeof(ctx->dap_version), "%s", ver);
        }
    }

    if (!spatial_dap_cpdp_ensure_instance_locked(ctx, 48000u)) {
        spatial_dap_unload_locked(ctx);
        return false;
    }
    return true;
}

static void spatial_dap_refresh_engine_locked(struct xr_spatial_dap_ctx *ctx)
{
    if (ctx->sound_mode != DIJUN_SOUND_MODE_SPATIAL_DAP) {
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BYPASS;
        return;
    }

    if (ctx->mock_mode) {
        if (ctx->dl_handle) spatial_dap_unload_locked(ctx);
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK;
        ctx->fallback_count++;
        return;
    }

    const char *env_path = getenv("DIJUN_SWDAP_LIB_PATH");
    if (!env_path || env_path[0] == '\0') env_path = getenv("DIJUN_SPATIAL_DAP_LIB_PATH");

    if (env_path && env_path[0] != '\0') {
        if (strcmp(env_path, "NONE") == 0) {
            if (ctx->dl_handle) spatial_dap_unload_locked(ctx);
            ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK;
            ctx->fallback_count++;
            return;
        }
        if (!ctx->dl_handle || strcmp(ctx->loaded_path, env_path) != 0) {
            spatial_dap_unload_locked(ctx);
            (void)spatial_dap_try_dlopen_locked(ctx, env_path);
        }
    } else if (!ctx->dl_handle) {
        if (!spatial_dap_try_dlopen_locked(ctx, XR_SPATIAL_DAP_LIB_PRIMARY)) {
            (void)spatial_dap_try_dlopen_locked(ctx, XR_SPATIAL_DAP_LIB_FALLBACK);
        }
    }

    if (ctx->dl_handle && ctx->dap_state) {
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL;
    } else {
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK;
        ctx->fallback_count++;
    }
}

int xr_spatial_dap_init(struct xr_spatial_dap_ctx *ctx, bool mock_mode)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    ctx->mock_mode   = mock_mode;
    ctx->sound_mode  = DIJUN_SOUND_MODE_ORIGINAL;
    ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_BYPASS;
    ctx->profile_id  = XR_SPATIAL_DAP_PROFILE_DYNAMIC;
    ctx->endpoint_id = XR_SPATIAL_DAP_ENDPOINT_SPEAKER;
    spatial_dap_xml_seed_defaults(&ctx->xml_cfg);
    if (!mock_mode) {
        spatial_dap_try_autoload_xml_locked(ctx);
    }
    ctx->initialized = true;
    return 0;
}

void xr_spatial_dap_deinit(struct xr_spatial_dap_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    spatial_dap_unload_locked(ctx);
    ctx->initialized = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

int xr_spatial_dap_set_mode(struct xr_spatial_dap_ctx *ctx, uint32_t sound_mode)
{
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (sound_mode != DIJUN_SOUND_MODE_ORIGINAL && sound_mode != DIJUN_SOUND_MODE_SPATIAL_DAP) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->sound_mode != sound_mode) {
        ctx->sound_mode = sound_mode;
        spatial_dap_reset_fifos_locked(ctx);
        if (ctx->dap_state && ctx->syms.clear) {
            ctx->syms.clear(ctx->dap_state);
        }
    }
    spatial_dap_refresh_engine_locked(ctx);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_spatial_dap_set_profile(struct xr_spatial_dap_ctx *ctx, uint32_t profile_id)
{
    if (!ctx || !ctx->initialized || profile_id >= XR_SPATIAL_DAP_PROFILE_COUNT) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    ctx->profile_id = profile_id;
    if (ctx->dap_state) {
        spatial_dap_cpdp_apply_tuning_locked(ctx);
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_spatial_dap_set_endpoint(struct xr_spatial_dap_ctx *ctx, uint32_t endpoint_id)
{
    if (!ctx || !ctx->initialized || endpoint_id >= XR_SPATIAL_DAP_ENDPOINT_COUNT) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    if (ctx->endpoint_id != endpoint_id) {
        ctx->endpoint_id = endpoint_id;
        spatial_dap_reset_fifos_locked(ctx);
        if (ctx->dl_handle && ctx->sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP) {
            uint32_t sr = dap_rate_supported(ctx->dap_active_sr) ? ctx->dap_active_sr : 48000u;
            if (!spatial_dap_cpdp_ensure_instance_locked(ctx, sr)) {
                ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK;
                ctx->fallback_count++;
            }
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_spatial_dap_load_xml_config(struct xr_spatial_dap_ctx *ctx, const char *xml_path)
{
    if (!ctx || !ctx->initialized || !xml_path || xml_path[0] == '\0') return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    int rc = spatial_dap_load_xml_file_locked(ctx, xml_path);
    if (rc != 0) {
        /* Graceful fallback: preserve valid OS4 baseline defaults with xml_loaded = false */
        spatial_dap_xml_seed_defaults(&ctx->xml_cfg);
    }
    if (ctx->dap_state) {
        spatial_dap_cpdp_apply_tuning_locked(ctx);
    }
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int xr_spatial_dap_set_spatial_bypass(struct xr_spatial_dap_ctx *ctx, bool bypass)
{
    if (!ctx || !ctx->initialized) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    if (ctx->spatial_bypass != bypass) {
        ctx->spatial_bypass = bypass;
        ctx->spatial_bypass_switches++;
        spatial_dap_reset_fifos_locked(ctx);
        if (ctx->dap_state && ctx->syms.clear) {
            ctx->syms.clear(ctx->dap_state);
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

bool xr_spatial_dap_get_spatial_bypass(struct xr_spatial_dap_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return false;
    pthread_mutex_lock(&ctx->lock);
    bool b = ctx->spatial_bypass;
    pthread_mutex_unlock(&ctx->lock);
    return b;
}

uint32_t xr_spatial_dap_get_engine_state(struct xr_spatial_dap_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return XR_SPATIAL_DAP_ENGINE_BYPASS;
    pthread_mutex_lock(&ctx->lock);
    uint32_t k = ctx->spatial_bypass ? XR_SPATIAL_DAP_ENGINE_BYPASS : ctx->engine_kind;
    pthread_mutex_unlock(&ctx->lock);
    return k;
}

void xr_spatial_dap_get_stats(struct xr_spatial_dap_ctx *ctx, struct xr_spatial_dap_stats *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    out->engine_kind            = ctx->engine_kind;
    out->sound_mode             = ctx->sound_mode;
    out->profile_id             = ctx->profile_id;
    out->endpoint_id            = ctx->endpoint_id;
    out->active_sample_rate     = ctx->dap_active_sr;
    out->xml_loaded             = ctx->xml_cfg.loaded;
    out->xml_parsed_profiles    = ctx->xml_cfg.parsed_profiles;
    out->xml_parsed_tunings     = ctx->xml_cfg.parsed_tunings;
    out->frames_processed_spatial_dap = ctx->frames_processed_spatial_dap;
    out->frames_processed_cpdp  = ctx->frames_processed_cpdp;
    out->frames_bypassed        = ctx->frames_bypassed;
    out->cpdp_calls             = ctx->cpdp_calls;
    out->cpdp_errors             = ctx->cpdp_errors;
    out->fallback_count          = ctx->fallback_count;
    out->spatial_bypass          = ctx->spatial_bypass;
    out->spatial_bypass_switches = ctx->spatial_bypass_switches;
    snprintf(out->dap_version, sizeof(out->dap_version), "%s", ctx->dap_version);
    pthread_mutex_unlock(&ctx->lock);
}

void xr_spatial_dap_reset_filters(struct xr_spatial_dap_ctx *ctx, uint32_t sample_rate)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    spatial_dap_reset_fifos_locked(ctx);
    if (ctx->dap_state && ctx->syms.clear) {
        ctx->syms.clear(ctx->dap_state);
    }
    if (ctx->engine_kind == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL &&
        dap_rate_supported(sample_rate) && sample_rate != ctx->dap_active_sr) {
        if (!spatial_dap_cpdp_ensure_instance_locked(ctx, sample_rate)) {
            ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK;
            ctx->fallback_count++;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
}

static bool spatial_dap_cpdp_run_blocks_locked(struct xr_spatial_dap_ctx *ctx,
                                         const int16_t *in_s16,
                                         int16_t *out_s16,
                                         uint32_t num_blocks)
{
    if (!ctx || !ctx->dap_state || !ctx->dap_scratch_mem ||
        !in_s16 || !out_s16 || num_blocks == 0u || num_blocks > XR_SPATIAL_DAP_DAP_MAX_BLOCKS) {
        return false;
    }

    void *in_ptrs[2]  = { (void *)&in_s16[0],  (void *)&in_s16[1] };
    void *out_ptrs[2] = { (void *)&out_s16[0], (void *)&out_s16[1] };

    struct xr_dlb_buffer in_buf;
    in_buf.nchannel  = 2u;
    in_buf.pad0      = 0u;
    in_buf.nstride   = 2;
    in_buf.data_type = XR_SPATIAL_DAP_DAP_DLB_TYPE_S16;
    in_buf.pad1      = 0u;
    in_buf.ppdata    = in_ptrs;

    struct xr_dlb_buffer out_buf;
    out_buf.nchannel  = 2u;
    out_buf.pad0      = 0u;
    out_buf.nstride   = 2;
    out_buf.data_type = XR_SPATIAL_DAP_DAP_DLB_TYPE_S16;
    out_buf.pad1      = 0u;
    out_buf.ppdata    = out_ptrs;

    int prep_rc = ctx->syms.prepare(ctx->dap_state,
                                    num_blocks,
                                    &in_buf,
                                    XR_SPATIAL_DAP_DAP_IN_FMT_STEREO,
                                    NULL, NULL, NULL, NULL, NULL,
                                    0, 0);
    if (prep_rc != 2) {
        ctx->cpdp_errors++;
        return false;
    }

    (void)ctx->syms.process(ctx->dap_state, &out_buf, ctx->dap_scratch_mem);
    return true;
}

static bool spatial_dap_cpdp_process_stream_locked(struct xr_spatial_dap_ctx *ctx,
                                             int16_t *samples,
                                             size_t frames,
                                             uint32_t sample_rate,
                                             uint32_t channels)
{
    if (channels != 2u || !dap_rate_supported(sample_rate)) {
        /* Unsupported layout/rate: transparent pass-through without faulting engine */
        ctx->frames_bypassed += frames;
        return true;
    }

    if (frames > (SIZE_MAX / (2u * sizeof(int16_t)))) {
        return false;
    }

    if (ctx->dap_active_sr != sample_rate) {
        if (!spatial_dap_cpdp_ensure_instance_locked(ctx, sample_rate)) {
            return false;
        }
    }

    int16_t *heap_out = NULL;
    int16_t *tx_out = ctx->stage_out;
    if (frames > XR_SPATIAL_DAP_DAP_MAX_CHUNK_FRAMES) {
        heap_out = (int16_t *)malloc(frames * 2u * sizeof(int16_t));
        if (!heap_out) {
            return false;
        }
        tx_out = heap_out;
    }

    uint64_t pending_calls = 0u;
    uint64_t pending_cpdp_frames = 0u;

    /* Zero-latency direct path only when FIFO is not primed and frames is a multiple of 256.
     * Transactional: all blocks write to tx_out first; samples[] is committed only if every block succeeds. */
    if (!ctx->fifo_primed && ctx->fifo_in_frames == 0u && ctx->fifo_out_frames == 0u &&
        (frames % XR_SPATIAL_DAP_DAP_BLOCK_FRAMES) == 0u) {
        size_t done = 0u;
        while (done < frames) {
            size_t rem = frames - done;
            uint32_t chunk_blocks = (uint32_t)(rem / XR_SPATIAL_DAP_DAP_BLOCK_FRAMES);
            if (chunk_blocks > XR_SPATIAL_DAP_DAP_MAX_BLOCKS) {
                chunk_blocks = XR_SPATIAL_DAP_DAP_MAX_BLOCKS;
            }
            size_t chunk_frames = (size_t)chunk_blocks * XR_SPATIAL_DAP_DAP_BLOCK_FRAMES;
            if (!spatial_dap_cpdp_run_blocks_locked(ctx,
                                              samples + done * 2u,
                                              tx_out + done * 2u,
                                              chunk_blocks)) {
                free(heap_out);
                return false;
            }
            pending_calls++;
            pending_cpdp_frames += (uint64_t)chunk_frames;
            done += chunk_frames;
        }
        memcpy(samples, tx_out, frames * 2u * sizeof(int16_t));
        ctx->cpdp_calls += pending_calls;
        ctx->frames_processed_cpdp += pending_cpdp_frames;
        free(heap_out);
        return true;
    }

    /* Fixed-latency (256-frame), strictly sample-conserving carry FIFO for arbitrary periods
     * (480 / 960 / 192 / 333 / mixed). Invariant once primed:
     *   sh_in_frames + (sh_out_frames - sh_out_pos) == XR_SPATIAL_DAP_DAP_BLOCK_FRAMES (256).
     * Every input sample enters CPDP exactly once and exits tx_out exactly once at constant
     * 256-frame delay; mid-packet failure leaves samples[] and ctx->fifo_* untouched. */
    int16_t sh_in[XR_SPATIAL_DAP_DAP_BLOCK_FRAMES * 2u];
    int16_t sh_out[XR_SPATIAL_DAP_DAP_BLOCK_FRAMES * 2u];
    uint32_t sh_in_frames = 0u;
    uint32_t sh_out_frames = 0u;
    uint32_t sh_out_pos = 0u;

    if (!ctx->fifo_primed) {
        memset(sh_in, 0, sizeof(sh_in));
        memset(sh_out, 0, sizeof(sh_out));
        sh_in_frames = 0u;
        sh_out_pos = 0u;
        sh_out_frames = XR_SPATIAL_DAP_DAP_BLOCK_FRAMES;
    } else {
        memcpy(sh_in, ctx->fifo_in, sizeof(sh_in));
        memcpy(sh_out, ctx->fifo_out, sizeof(sh_out));
        sh_in_frames = ctx->fifo_in_frames;
        sh_out_frames = ctx->fifo_out_frames;
        sh_out_pos = ctx->fifo_out_pos;
        uint32_t avail_check = (sh_out_frames >= sh_out_pos) ? (sh_out_frames - sh_out_pos) : 0u;
        if (sh_in_frames >= XR_SPATIAL_DAP_DAP_BLOCK_FRAMES ||
            sh_out_frames > XR_SPATIAL_DAP_DAP_BLOCK_FRAMES ||
            (sh_in_frames + avail_check) != XR_SPATIAL_DAP_DAP_BLOCK_FRAMES) {
            memset(sh_in, 0, sizeof(sh_in));
            memset(sh_out, 0, sizeof(sh_out));
            sh_in_frames = 0u;
            sh_out_pos = 0u;
            sh_out_frames = XR_SPATIAL_DAP_DAP_BLOCK_FRAMES;
        }
    }

    size_t pos = 0u;
    while (pos < frames) {
        uint32_t space_in = XR_SPATIAL_DAP_DAP_BLOCK_FRAMES - sh_in_frames;
        uint32_t avail_out = sh_out_frames - sh_out_pos;
        size_t take = frames - pos;
        if (take > (size_t)space_in) take = (size_t)space_in;
        if (take > (size_t)avail_out) take = (size_t)avail_out;
        if (take == 0u) {
            free(heap_out);
            return false;
        }

        memcpy(tx_out + pos * 2u,
               sh_out + sh_out_pos * 2u,
               take * 2u * sizeof(int16_t));
        sh_out_pos += (uint32_t)take;
        if (sh_out_pos >= sh_out_frames) {
            sh_out_pos = 0u;
            sh_out_frames = 0u;
        }

        memcpy(sh_in + sh_in_frames * 2u,
               samples + pos * 2u,
               take * 2u * sizeof(int16_t));
        sh_in_frames += (uint32_t)take;

        if (sh_in_frames == XR_SPATIAL_DAP_DAP_BLOCK_FRAMES) {
            int16_t block_out[XR_SPATIAL_DAP_DAP_BLOCK_FRAMES * 2u];
            if (!spatial_dap_cpdp_run_blocks_locked(ctx, sh_in, block_out, 1u)) {
                free(heap_out);
                return false;
            }
            pending_calls++;
            pending_cpdp_frames += XR_SPATIAL_DAP_DAP_BLOCK_FRAMES;
            sh_in_frames = 0u;
            memcpy(sh_out, block_out, sizeof(sh_out));
            sh_out_pos = 0u;
            sh_out_frames = XR_SPATIAL_DAP_DAP_BLOCK_FRAMES;
        }
        pos += take;
    }

    /* Commit transaction atomically after every CPDP block succeeded */
    memcpy(samples, tx_out, frames * 2u * sizeof(int16_t));
    memcpy(ctx->fifo_in, sh_in, sizeof(ctx->fifo_in));
    memcpy(ctx->fifo_out, sh_out, sizeof(ctx->fifo_out));
    ctx->fifo_in_frames = sh_in_frames;
    ctx->fifo_out_frames = sh_out_frames;
    ctx->fifo_out_pos = sh_out_pos;
    ctx->fifo_primed = true;
    ctx->cpdp_calls += pending_calls;
    ctx->frames_processed_cpdp += pending_cpdp_frames;
    free(heap_out);
    return true;
}

void xr_spatial_dap_process_s16(struct xr_spatial_dap_ctx *ctx,
                          int16_t *samples,
                          size_t frames,
                          uint32_t sample_rate,
                          uint32_t channels,
                          bool bypass_route)
{
    if (!ctx || !ctx->initialized || !samples || frames == 0u || channels == 0u) return;
    pthread_mutex_lock(&ctx->lock);
    if (bypass_route || ctx->spatial_bypass || ctx->sound_mode != DIJUN_SOUND_MODE_SPATIAL_DAP) {
        ctx->frames_bypassed += frames;
        pthread_mutex_unlock(&ctx->lock);
        return;
    }

    if (ctx->engine_kind == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL && ctx->dap_state) {
        if (spatial_dap_cpdp_process_stream_locked(ctx, samples, frames, sample_rate, channels)) {
            ctx->frames_processed_spatial_dap += frames;
            pthread_mutex_unlock(&ctx->lock);
            return;
        }
        /* Graceful fallback to clean pass-through (zero noise, zero pop, zero crash) */
        spatial_dap_reset_fifos_locked(ctx);
        ctx->engine_kind = XR_SPATIAL_DAP_ENGINE_PASSTHROUGH_FALLBACK;
        ctx->fallback_count++;
        ctx->frames_bypassed += frames;
        pthread_mutex_unlock(&ctx->lock);
        return;
    }

    /* R4P10-W2: Safe zero-pop bit-exact pass-through fallback (legacy 3-band biquad retired) */
    ctx->frames_bypassed += frames;
    pthread_mutex_unlock(&ctx->lock);
}
