/* SPDX-License-Identifier: Apache-2.0
 * dijun_spatial_dap_audio_dec.h - R4P10-W2 SpatialDap Audio Bitstream Decoder Bridge Protocol & ABI.
 * Connects OHOS av_codec decoder plugin (libmedia_plugin_DijunSpatialDapAudioDecoders.z.so)
 * to Bionic Sidecar worker loading Xiaomi OS4.0.5.0:
 *   - libcodec2_soft_ddpdec.so (AC-3 6ch / E-AC-3 8ch / E-AC-3 JOC 16ch spatial audio, ddpi_udc_*)
 *   - libcodec2_soft_ac4dec.so (AC-4 21ch, dlb_ac4dec_v2_*, strictly read-only unmodified
 *     to preserve Arxan anti-tamper self-check)
 */
#ifndef DIJUN_SPATIAL_DAP_AUDIO_DEC_H
#define DIJUN_SPATIAL_DAP_AUDIO_DEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SPATIAL_DAP_DEC_MAGIC           0x44444543u /* 'DDEC' */
#define DIJUN_SPATIAL_DAP_DEC_PROTO_VER       1u
#define DIJUN_SPATIAL_DAP_DEC_SOCK_DEFAULT    "/dev/socket/dijun_spatial_dap_dec.v1"

#define DIJUN_SPATIAL_DAP_DDPDEC_LIB_PRIMARY  "/vendor/lib64/libcodec2_soft_ddpdec.so"
#define DIJUN_SPATIAL_DAP_DDPDEC_LIB_FALLBACK "/sidecar/vendor/lib64/libcodec2_soft_ddpdec.so"
#define DIJUN_SPATIAL_DAP_AC4DEC_LIB_PRIMARY  "/vendor/lib64/libcodec2_soft_ac4dec.so"
#define DIJUN_SPATIAL_DAP_AC4DEC_LIB_FALLBACK "/sidecar/vendor/lib64/libcodec2_soft_ac4dec.so"

#define DIJUN_SPATIAL_DAP_DEC_MAX_IN_BYTES    16384u
#define DIJUN_SPATIAL_DAP_DEC_MAX_OUT_FRAMES  2048u
#define DIJUN_SPATIAL_DAP_DEC_MAX_CHANNELS    21u
#define DIJUN_SPATIAL_DAP_DEC_MAX_SESSIONS    16u

/* Codec format IDs */
#define DIJUN_SPATIAL_DAP_CODEC_NONE          0u
#define DIJUN_SPATIAL_DAP_CODEC_AC3           1u
#define DIJUN_SPATIAL_DAP_CODEC_EAC3          2u
#define DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC      3u
#define DIJUN_SPATIAL_DAP_CODEC_AC4           4u

/* IPC opcodes */
#define DIJUN_SPATIAL_DAP_DEC_OP_PROBE        1u
#define DIJUN_SPATIAL_DAP_DEC_OP_OPEN         2u
#define DIJUN_SPATIAL_DAP_DEC_OP_DECODE       3u
#define DIJUN_SPATIAL_DAP_DEC_OP_FLUSH        4u
#define DIJUN_SPATIAL_DAP_DEC_OP_CLOSE        5u

/* Capability flags returned by PROBE */
#define DIJUN_SPATIAL_DAP_CAP_DDPDEC_LOADED       (1u << 0)
#define DIJUN_SPATIAL_DAP_CAP_DDPDEC_JOC_16CH     (1u << 1)
#define DIJUN_SPATIAL_DAP_CAP_AC4DEC_LOADED       (1u << 2)
#define DIJUN_SPATIAL_DAP_CAP_AC4_READONLY_OK     (1u << 3)
#define DIJUN_SPATIAL_DAP_CAP_ZERO_DMS_VERIF      (1u << 4)
#define DIJUN_SPATIAL_DAP_CAP_DDPDEC_PCM_VERIFIED (1u << 5)
#define DIJUN_SPATIAL_DAP_CAP_AC4DEC_PCM_VERIFIED (1u << 6)

struct dijun_spatial_dap_dec_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint32_t session_id;
    int32_t  status;
    uint32_t payload_bytes;
    uint32_t flags;
};

struct dijun_spatial_dap_dec_probe_resp {
    uint32_t caps_mask;
    uint32_t ddp_max_channels;
    uint32_t ac4_max_channels;
    uint32_t ddp_license_type;
    uint64_t ddp_static_mem_bytes;
    uint64_t ddp_scratch_mem_bytes;
    uint32_t ac4_readonly_verified;
    uint32_t reserved;
};

struct dijun_spatial_dap_dec_open_req {
    uint32_t codec_id;
    uint32_t sample_rate;
    uint32_t out_channels;   /* 2=stereo downmix, 6=5.1, 8=7.1, 16=JOC, 21=AC4 max */
    uint32_t joc_enable;     /* 1=request 16ch JOC spatial audio objects if present */
};

struct dijun_spatial_dap_dec_open_resp {
    uint32_t session_id;
    uint32_t codec_id;
    uint32_t negotiated_channels;
    uint32_t negotiated_sample_rate;
    uint32_t frame_samples;
    uint32_t reserved;
};

struct dijun_spatial_dap_dec_frame_req {
    uint32_t in_bytes;
    uint32_t flags;
    int64_t  pts_us;
    uint8_t  data[DIJUN_SPATIAL_DAP_DEC_MAX_IN_BYTES];
};

struct dijun_spatial_dap_dec_frame_resp {
    uint32_t out_frames;
    uint32_t out_channels;
    uint32_t sample_rate;
    uint32_t is_atmos_joc;
    int64_t  pts_us;
    uint32_t pcm_bytes;
    uint32_t reserved;
    /* Followed immediately by pcm_bytes of interleaved S16LE PCM */
};

struct dijun_spatial_dap_bitstream_info {
    uint32_t codec_id;
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t frame_bytes;
    uint32_t frame_samples;
    uint8_t  bsid;
    bool     has_joc_hint;
    bool     has_crc;
};

/* Pure C frame header parser (AC-3 0x0B77 / E-AC-3 bsid 11..16 / AC-4 0xAC40 & 0xAC41) */
static inline int dijun_spatial_dap_parse_frame_header(const uint8_t *buf, size_t len,
                                                 struct dijun_spatial_dap_bitstream_info *out)
{
    if (!buf || !out || len < 7u) return -1;
    out->codec_id = DIJUN_SPATIAL_DAP_CODEC_NONE;
    out->sample_rate = 0u;
    out->channels = 0u;
    out->frame_bytes = 0u;
    out->frame_samples = 0u;
    out->bsid = 0u;
    out->has_joc_hint = false;
    out->has_crc = false;

    uint16_t sync = (uint16_t)(((uint16_t)buf[0] << 8) | (uint16_t)buf[1]);
    if (sync == 0x0B77u) {
        static const uint32_t k_ac3_sr[4] = { 48000u, 44100u, 32000u, 0u };
        uint8_t bsid = (uint8_t)((buf[5] >> 3) & 0x1Fu);
        out->bsid = bsid;
        if (bsid <= 10u) {
            /* Standard AC-3 */
            uint8_t fscod = (uint8_t)((buf[4] >> 6) & 0x03u);
            uint8_t frmsizcod = (uint8_t)(buf[4] & 0x3Fu);
            if (fscod >= 3u || frmsizcod >= 38u) return -1;
            uint8_t acmod = (uint8_t)((buf[6] >> 5) & 0x07u);
            static const uint32_t k_acmod_ch[8] = { 2u, 1u, 2u, 3u, 3u, 4u, 4u, 5u };
            out->codec_id = DIJUN_SPATIAL_DAP_CODEC_AC3;
            out->sample_rate = k_ac3_sr[fscod];
            out->channels = k_acmod_ch[acmod] + 1u; /* assume +LFE upper bound when present */
            if (out->channels > 6u) out->channels = 6u;
            out->frame_bytes = (uint32_t)len;
            out->frame_samples = 1536u;
            return 0;
        }
        if (bsid >= 11u && bsid <= 16u) {
            /* E-AC-3 (DD+) and E-AC-3 JOC (spatial audio) */
            uint32_t frmsiz = (((uint32_t)(buf[2] & 0x07u) << 8) | (uint32_t)buf[3]) + 1u;
            uint32_t frame_bytes = frmsiz * 2u;
            if (frame_bytes < 8u || frame_bytes > DIJUN_SPATIAL_DAP_DEC_MAX_IN_BYTES) return -1;
            uint8_t fscod = (uint8_t)((buf[4] >> 6) & 0x03u);
            uint8_t numblkscod = (uint8_t)((buf[4] >> 4) & 0x03u);
            uint32_t sr = (fscod < 3u) ? k_ac3_sr[fscod] : 48000u;
            static const uint32_t k_nblks[4] = { 1u, 2u, 3u, 6u };
            uint32_t nblks = (fscod == 3u) ? 6u : k_nblks[numblkscod];
            uint8_t acmod = (uint8_t)((buf[4] >> 1) & 0x07u);
            uint8_t lfeon = (uint8_t)(buf[4] & 0x01u);
            static const uint32_t k_acmod_ch[8] = { 2u, 1u, 2u, 3u, 3u, 4u, 4u, 5u };
            /* Detect EMDF/JOC extension marker (0x5838) anywhere after header */
            bool joc = false;
            for (size_t i = 6u; i + 1u < len; i++) {
                if (buf[i] == 0x58u && buf[i + 1u] == 0x38u) {
                    joc = true;
                    break;
                }
            }
            out->codec_id = joc ? DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC : DIJUN_SPATIAL_DAP_CODEC_EAC3;
            out->sample_rate = sr;
            out->channels = joc ? 16u : (k_acmod_ch[acmod] + lfeon);
            out->frame_bytes = frame_bytes;
            out->frame_samples = nblks * 256u;
            out->has_joc_hint = joc;
            return 0;
        }
        return -1;
    }

    if (sync == 0xAC40u || sync == 0xAC41u) {
        /* ETSI TS 103 190 AC-4 transport sync frame */
        uint32_t raw_sz = ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
        size_t hdr_len = 4u;
        if (raw_sz == 0xFFFFu) {
            if (len < 7u) return -1;
            raw_sz = ((uint32_t)buf[4] << 16) | ((uint32_t)buf[5] << 8) | (uint32_t)buf[6];
            hdr_len = 7u;
        }
        size_t crc_len = (sync == 0xAC41u) ? 2u : 0u;
        if (raw_sz == 0u || hdr_len + raw_sz + crc_len > len) return -1;
        out->codec_id = DIJUN_SPATIAL_DAP_CODEC_AC4;
        out->sample_rate = 48000u;
        out->channels = 6u;
        out->frame_bytes = (uint32_t)(hdr_len + raw_sz + crc_len);
        out->frame_samples = 1024u;
        out->has_crc = (sync == 0xAC41u);
        return 0;
    }
    return -1;
}

/* Sidecar server API (compiled into dijun_spatial_dap_dec_sidecar.c) */
struct dijun_spatial_dap_dec_server;
struct dijun_spatial_dap_dec_server *dijun_spatial_dap_dec_server_create(const char *ddp_lib_path,
                                                             const char *ac4_lib_path);
void dijun_spatial_dap_dec_server_destroy(struct dijun_spatial_dap_dec_server *srv);
int  dijun_spatial_dap_dec_server_probe(struct dijun_spatial_dap_dec_server *srv,
                                  struct dijun_spatial_dap_dec_probe_resp *out);
uint32_t dijun_spatial_dap_dec_server_active_sessions(struct dijun_spatial_dap_dec_server *srv);
int  dijun_spatial_dap_dec_server_handle_fd(struct dijun_spatial_dap_dec_server *srv, int conn_fd);
int  dijun_spatial_dap_dec_server_serve_sock(struct dijun_spatial_dap_dec_server *srv,
                                       const char *sock_path,
                                       volatile int *stop_flag);

/* OHOS av_codec plugin bridge C API (compiled into libmedia_plugin_DijunSpatialDapAudioDecoders.z.so) */
struct dijun_spatial_dap_ohos_dec;

struct dijun_spatial_dap_codec_cap {
    const char *codec_name;
    const char *mime_type;
    uint32_t    codec_id;
    uint32_t    max_channels;
    uint32_t    min_bitrate;
    uint32_t    max_bitrate;
    bool        is_vendor;
};

int  DijunSpatialDapAudioDecGetCaps(const struct dijun_spatial_dap_codec_cap **out_caps, uint32_t *out_count);
void DijunSpatialDapAudioDecSetSocketOverride(const char *sock_path);
int  DijunSpatialDapAudioDecProbeSidecar(struct dijun_spatial_dap_dec_probe_resp *out);
struct dijun_spatial_dap_ohos_dec *DijunSpatialDapAudioDecCreate(const char *mime_type);
int  DijunSpatialDapAudioDecConfigure(struct dijun_spatial_dap_ohos_dec *dec,
                                 uint32_t sample_rate,
                                 uint32_t out_channels,
                                 bool joc_enable);
int  DijunSpatialDapAudioDecProcess(struct dijun_spatial_dap_ohos_dec *dec,
                               const uint8_t *in_data,
                               size_t in_bytes,
                               int64_t pts_us,
                               int16_t *out_pcm,
                               size_t out_pcm_cap_bytes,
                               struct dijun_spatial_dap_dec_frame_resp *out_meta);
int  DijunSpatialDapAudioDecFlush(struct dijun_spatial_dap_ohos_dec *dec);
void DijunSpatialDapAudioDecDestroy(struct dijun_spatial_dap_ohos_dec *dec);

#ifdef __cplusplus
}
#endif
#endif /* DIJUN_SPATIAL_DAP_AUDIO_DEC_H */
