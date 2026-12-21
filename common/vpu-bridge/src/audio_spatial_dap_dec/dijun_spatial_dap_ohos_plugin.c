/* SPDX-License-Identifier: Apache-2.0
 * dijun_spatial_dap_ohos_plugin.c - OHOS musl av_codec SpatialDap Audio Decoder Bridge Plugin
 * (libmedia_plugin_DijunSpatialDapAudioDecoders.z.so).
 * Connects over UNIX SOCK_SEQPACKET to Bionic Sidecar dijun_spatial_dap_dec_worker so
 * HarmonyOS apps can decode E-AC-3 JOC (16ch spatial audio) and AC-4 (21ch) seamlessly,
 * while standard AC-3 / E-AC-3 also works directly through .130 built-in FFmpeg.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_spatial_dap_audio_dec.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static const char g_build_tag[] __attribute__((used)) =
    "dijun-spatial_dap-audio-dec-ohos-r4p10-w2-20261214";

#if defined(__aarch64__)
__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag;
}
#endif

static pthread_mutex_t g_sock_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_sock_override[108] = { 0 };

static const struct dijun_spatial_dap_codec_cap g_spatial_dap_caps[] = {
    {
        .codec_name  = "OH.Media.Codec.Decoder.Audio.AC3",
        .mime_type   = "audio/ac3",
        .codec_id    = DIJUN_SPATIAL_DAP_CODEC_AC3,
        .max_channels = 6u,
        .min_bitrate = 32000u,
        .max_bitrate = 640000u,
        .is_vendor   = false,
    },
    {
        .codec_name  = "OH.Media.Codec.Decoder.Audio.EAC3",
        .mime_type   = "audio/eac3",
        .codec_id    = DIJUN_SPATIAL_DAP_CODEC_EAC3,
        .max_channels = 8u,
        .min_bitrate = 32000u,
        .max_bitrate = 6144000u,
        .is_vendor   = false,
    },
    {
        .codec_name  = "OH.Media.Codec.Decoder.Audio.SpatialDap.EAC3",
        .mime_type   = "audio/eac3",
        .codec_id    = DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC,
        .max_channels = 16u,
        .min_bitrate = 32000u,
        .max_bitrate = 6144000u,
        .is_vendor   = true,
    },
    {
        .codec_name  = "OH.Media.Codec.Decoder.Audio.SpatialDap.EAC3.JOC",
        .mime_type   = "audio/eac3-joc",
        .codec_id    = DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC,
        .max_channels = 16u,
        .min_bitrate = 32000u,
        .max_bitrate = 6144000u,
        .is_vendor   = true,
    },
    {
        .codec_name  = "OH.Media.Codec.Decoder.Audio.SpatialDap.AC4",
        .mime_type   = "audio/ac4",
        .codec_id    = DIJUN_SPATIAL_DAP_CODEC_AC4,
        .max_channels = 21u,
        .min_bitrate = 16000u,
        .max_bitrate = 2688000u,
        .is_vendor   = true,
    },
};

struct dijun_spatial_dap_ohos_dec {
    pthread_mutex_t lock;
    int             sock_fd;
    uint32_t        codec_id;
    uint32_t        session_id;
    uint32_t        sample_rate;
    uint32_t        out_channels;
    bool            joc_enable;
    bool            configured;
};

static void resolve_sock_path(char *out, size_t cap)
{
    pthread_mutex_lock(&g_sock_lock);
    if (g_sock_override[0] != '\0') {
        snprintf(out, cap, "%s", g_sock_override);
        pthread_mutex_unlock(&g_sock_lock);
        return;
    }
    pthread_mutex_unlock(&g_sock_lock);

    const char *env = getenv("DIJUN_SPATIAL_DAP_DEC_SOCK");
    if (env && env[0] != '\0') {
        snprintf(out, cap, "%s", env);
        return;
    }
    snprintf(out, cap, "%s", DIJUN_SPATIAL_DAP_DEC_SOCK_DEFAULT);
}

static int connect_sidecar_sock(void)
{
    char path[108];
    resolve_sock_path(path, sizeof(path));
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int rpc_call(int fd,
                    uint16_t op,
                    uint32_t sid,
                    const void *req_payload,
                    size_t req_len,
                    void *rsp_payload,
                    size_t rsp_cap,
                    size_t *rsp_len_out,
                    struct dijun_spatial_dap_dec_hdr *rsp_hdr_out)
{
    if (fd < 0) return -EBADF;
    size_t total_req = sizeof(struct dijun_spatial_dap_dec_hdr) + req_len;
    uint8_t *tx = (uint8_t *)malloc(total_req);
    if (!tx) return -ENOMEM;

    struct dijun_spatial_dap_dec_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic         = DIJUN_SPATIAL_DAP_DEC_MAGIC;
    hdr.version       = DIJUN_SPATIAL_DAP_DEC_PROTO_VER;
    hdr.op            = op;
    hdr.session_id    = sid;
    hdr.payload_bytes = (uint32_t)req_len;
    memcpy(tx, &hdr, sizeof(hdr));
    if (req_len > 0u && req_payload) {
        memcpy(tx + sizeof(hdr), req_payload, req_len);
    }

    ssize_t sn = send(fd, tx, total_req, MSG_NOSIGNAL);
    free(tx);
    if (sn != (ssize_t)total_req) return (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? -ETIMEDOUT : -EIO;

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, 500);
    if (pr == 0) return -ETIMEDOUT;
    if (pr < 0) return -errno;
    if (pfd.revents & (POLLERR | POLLNVAL)) return -EIO;

    size_t total_rsp_cap = sizeof(struct dijun_spatial_dap_dec_hdr) + rsp_cap;
    uint8_t *rx = (uint8_t *)malloc(total_rsp_cap);
    if (!rx) return -ENOMEM;

    ssize_t rn = recv(fd, rx, total_rsp_cap, 0);
    if (rn < (ssize_t)sizeof(struct dijun_spatial_dap_dec_hdr)) {
        int e = (rn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? -ETIMEDOUT : -EIO;
        free(rx);
        return e;
    }

    struct dijun_spatial_dap_dec_hdr rh;
    memcpy(&rh, rx, sizeof(rh));
    if (rh.magic != DIJUN_SPATIAL_DAP_DEC_MAGIC || rh.version != DIJUN_SPATIAL_DAP_DEC_PROTO_VER || rh.op != op) {
        free(rx);
        return -EPROTO;
    }
    size_t got_payload = (size_t)rn - sizeof(rh);
    if (rh.payload_bytes > got_payload || rh.payload_bytes > rsp_cap) {
        free(rx);
        return -EPROTO;
    }
    if (rh.payload_bytes > 0u && rsp_payload) {
        memcpy(rsp_payload, rx + sizeof(rh), rh.payload_bytes);
    }
    if (rsp_len_out) *rsp_len_out = rh.payload_bytes;
    if (rsp_hdr_out) *rsp_hdr_out = rh;
    free(rx);
    return rh.status;
}

int DijunSpatialDapAudioDecGetCaps(const struct dijun_spatial_dap_codec_cap **out_caps, uint32_t *out_count)
{
    if (!out_caps || !out_count) return -EINVAL;
    *out_caps  = g_spatial_dap_caps;
    *out_count = (uint32_t)(sizeof(g_spatial_dap_caps) / sizeof(g_spatial_dap_caps[0]));
    return 0;
}

void DijunSpatialDapAudioDecSetSocketOverride(const char *sock_path)
{
    pthread_mutex_lock(&g_sock_lock);
    if (sock_path && sock_path[0]) {
        snprintf(g_sock_override, sizeof(g_sock_override), "%s", sock_path);
    } else {
        g_sock_override[0] = '\0';
    }
    pthread_mutex_unlock(&g_sock_lock);
}

int DijunSpatialDapAudioDecProbeSidecar(struct dijun_spatial_dap_dec_probe_resp *out)
{
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    int fd = connect_sidecar_sock();
    if (fd < 0) return fd;
    size_t rlen = 0u;
    int rc = rpc_call(fd, DIJUN_SPATIAL_DAP_DEC_OP_PROBE, 0u, NULL, 0u, out, sizeof(*out), &rlen, NULL);
    close(fd);
    if (rc != 0) return rc;
    return (rlen == sizeof(*out)) ? 0 : -EPROTO;
}

struct dijun_spatial_dap_ohos_dec *DijunSpatialDapAudioDecCreate(const char *mime_type)
{
    if (!mime_type) return NULL;
    uint32_t cid = DIJUN_SPATIAL_DAP_CODEC_NONE;
    if (strcmp(mime_type, "audio/ac3") == 0) {
        cid = DIJUN_SPATIAL_DAP_CODEC_AC3;
    } else if (strcmp(mime_type, "audio/eac3") == 0) {
        cid = DIJUN_SPATIAL_DAP_CODEC_EAC3;
    } else if (strcmp(mime_type, "audio/eac3-joc") == 0) {
        cid = DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC;
    } else if (strcmp(mime_type, "audio/ac4") == 0) {
        cid = DIJUN_SPATIAL_DAP_CODEC_AC4;
    } else {
        return NULL;
    }

    struct dijun_spatial_dap_ohos_dec *dec = (struct dijun_spatial_dap_ohos_dec *)calloc(1u, sizeof(*dec));
    if (!dec) return NULL;
    pthread_mutex_init(&dec->lock, NULL);
    dec->sock_fd  = -1;
    dec->codec_id = cid;
    dec->sample_rate  = 48000u;
    dec->out_channels = (cid == DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC) ? 16u : 2u;
    dec->joc_enable   = (cid == DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC || cid == DIJUN_SPATIAL_DAP_CODEC_EAC3);
    return dec;
}

int DijunSpatialDapAudioDecConfigure(struct dijun_spatial_dap_ohos_dec *dec,
                                uint32_t sample_rate,
                                uint32_t out_channels,
                                bool joc_enable)
{
    if (!dec) return -EINVAL;
    pthread_mutex_lock(&dec->lock);
    if (dec->sock_fd >= 0 && dec->session_id != 0u) {
        (void)rpc_call(dec->sock_fd, DIJUN_SPATIAL_DAP_DEC_OP_CLOSE, dec->session_id,
                       NULL, 0u, NULL, 0u, NULL, NULL);
        dec->session_id = 0u;
    }
    if (dec->sock_fd < 0) {
        dec->sock_fd = connect_sidecar_sock();
        if (dec->sock_fd < 0) {
            int e = dec->sock_fd;
            pthread_mutex_unlock(&dec->lock);
            return e;
        }
    }

    struct dijun_spatial_dap_dec_open_req oreq;
    memset(&oreq, 0, sizeof(oreq));
    oreq.codec_id     = dec->codec_id;
    oreq.sample_rate  = sample_rate ? sample_rate : 48000u;
    oreq.out_channels = out_channels ? out_channels : 2u;
    oreq.joc_enable   = joc_enable ? 1u : 0u;

    struct dijun_spatial_dap_dec_open_resp orsp;
    memset(&orsp, 0, sizeof(orsp));
    size_t rlen = 0u;
    int rc = rpc_call(dec->sock_fd, DIJUN_SPATIAL_DAP_DEC_OP_OPEN, 0u,
                      &oreq, sizeof(oreq), &orsp, sizeof(orsp), &rlen, NULL);
    if (rc != 0 || rlen != sizeof(orsp)) {
        close(dec->sock_fd);
        dec->sock_fd = -1;
        pthread_mutex_unlock(&dec->lock);
        return (rc != 0) ? rc : -EPROTO;
    }

    dec->session_id   = orsp.session_id;
    dec->sample_rate  = orsp.negotiated_sample_rate;
    dec->out_channels = orsp.negotiated_channels;
    dec->joc_enable   = joc_enable;
    dec->configured   = true;
    pthread_mutex_unlock(&dec->lock);
    return 0;
}

int DijunSpatialDapAudioDecProcess(struct dijun_spatial_dap_ohos_dec *dec,
                              const uint8_t *in_data,
                              size_t in_bytes,
                              int64_t pts_us,
                              int16_t *out_pcm,
                              size_t out_pcm_cap_bytes,
                              struct dijun_spatial_dap_dec_frame_resp *out_meta)
{
    if (!dec || !in_data || !out_pcm || !out_meta || in_bytes == 0u ||
        in_bytes > DIJUN_SPATIAL_DAP_DEC_MAX_IN_BYTES) {
        return -EINVAL;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    pthread_mutex_lock(&dec->lock);
    if (!dec->configured || dec->sock_fd < 0 || dec->session_id == 0u) {
        pthread_mutex_unlock(&dec->lock);
        return -EINVAL;
    }

    size_t req_sz = offsetof(struct dijun_spatial_dap_dec_frame_req, data) + in_bytes;
    struct dijun_spatial_dap_dec_frame_req *freq = (struct dijun_spatial_dap_dec_frame_req *)malloc(req_sz);
    if (!freq) {
        pthread_mutex_unlock(&dec->lock);
        return -ENOMEM;
    }
    freq->in_bytes = (uint32_t)in_bytes;
    freq->flags    = 0u;
    freq->pts_us   = pts_us;
    memcpy(freq->data, in_data, in_bytes);

    size_t rsp_cap = sizeof(struct dijun_spatial_dap_dec_frame_resp) + out_pcm_cap_bytes;
    uint8_t *rsp_buf = (uint8_t *)malloc(rsp_cap);
    if (!rsp_buf) {
        free(freq);
        pthread_mutex_unlock(&dec->lock);
        return -ENOMEM;
    }

    size_t rlen = 0u;
    int rc = rpc_call(dec->sock_fd, DIJUN_SPATIAL_DAP_DEC_OP_DECODE, dec->session_id,
                      freq, req_sz, rsp_buf, rsp_cap, &rlen, NULL);
    free(freq);
    if (rc != 0) {
        free(rsp_buf);
        pthread_mutex_unlock(&dec->lock);
        return rc;
    }
    if (rlen < sizeof(struct dijun_spatial_dap_dec_frame_resp)) {
        free(rsp_buf);
        pthread_mutex_unlock(&dec->lock);
        return -EPROTO;
    }

    memcpy(out_meta, rsp_buf, sizeof(*out_meta));
    if (out_meta->pcm_bytes > out_pcm_cap_bytes ||
        sizeof(*out_meta) + out_meta->pcm_bytes > rlen) {
        free(rsp_buf);
        pthread_mutex_unlock(&dec->lock);
        return -EPROTO;
    }
    if (out_meta->pcm_bytes > 0u) {
        memcpy(out_pcm, rsp_buf + sizeof(*out_meta), out_meta->pcm_bytes);
    }
    free(rsp_buf);
    pthread_mutex_unlock(&dec->lock);
    return 0;
}

int DijunSpatialDapAudioDecFlush(struct dijun_spatial_dap_ohos_dec *dec)
{
    if (!dec) return -EINVAL;
    pthread_mutex_lock(&dec->lock);
    if (!dec->configured || dec->sock_fd < 0 || dec->session_id == 0u) {
        pthread_mutex_unlock(&dec->lock);
        return -EINVAL;
    }
    int rc = rpc_call(dec->sock_fd, DIJUN_SPATIAL_DAP_DEC_OP_FLUSH, dec->session_id,
                      NULL, 0u, NULL, 0u, NULL, NULL);
    pthread_mutex_unlock(&dec->lock);
    return rc;
}

void DijunSpatialDapAudioDecDestroy(struct dijun_spatial_dap_ohos_dec *dec)
{
    if (!dec) return;
    pthread_mutex_lock(&dec->lock);
    if (dec->sock_fd >= 0) {
        if (dec->session_id != 0u) {
            (void)rpc_call(dec->sock_fd, DIJUN_SPATIAL_DAP_DEC_OP_CLOSE, dec->session_id,
                           NULL, 0u, NULL, 0u, NULL, NULL);
            dec->session_id = 0u;
        }
        close(dec->sock_fd);
        dec->sock_fd = -1;
    }
    dec->configured = false;
    pthread_mutex_unlock(&dec->lock);
    pthread_mutex_destroy(&dec->lock);
    free(dec);
}
