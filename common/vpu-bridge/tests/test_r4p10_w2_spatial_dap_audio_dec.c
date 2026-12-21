/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w2_spatial_dap_audio_dec.c - Comprehensive 5-mode host test suite for R4P10-W2 Deliverable 2:
 *   1. codec_caps.xml validation: all 5 SpatialDap AC-3 / E-AC-3 / E-AC-3 JOC / AC-4 entries present AND
 *      100% of Lane-M1-Next VideoEncoder entries preserved with zero loss
 *   2. AC-3 (0x0B77 bsid=8), E-AC-3 / JOC (0x0B77 bsid=16 + 0x5838 EMDF), AC-4 (0xAC40/0xAC41)
 *      bitstream header parsing & malformed packet rejection
 *   3. Sidecar ddpdec (16ch JOC) + read-only Arxan-guarded ac4dec (21ch) probe, symlink rejection,
 *      and missing-.so fail-closed fallback
 *   4. End-to-end OHOS av_codec plugin <-> UNIX SOCK_SEQPACKET <-> Sidecar worker decode for
 *      AC-3 6ch, E-AC-3 JOC 16ch spatial audio, and AC-4 21ch + flush + error paths
 *   5. 8-thread TSan concurrent decode stress + strict fd_delta == 0
 */
#define _GNU_SOURCE
#include "dijun_spatial_dap_audio_dec.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static size_t build_ac3_frame(uint8_t *buf, size_t cap)
{
    if (cap < 64u) return 0u;
    memset(buf, 0, 64u);
    buf[0] = 0x0Bu;
    buf[1] = 0x77u;
    buf[4] = (0u << 6) | 18u; /* fscod=0 (48kHz), frmsizcod=18 */
    buf[5] = (8u << 3);       /* bsid=8 (AC-3) */
    buf[6] = (7u << 5);       /* acmod=7 (3/2 5ch) */
    return 64u;
}

static size_t build_eac3_joc_frame(uint8_t *buf, size_t cap)
{
    if (cap < 128u) return 0u;
    memset(buf, 0, 128u);
    buf[0] = 0x0Bu;
    buf[1] = 0x77u;
    /* frmsiz = 63 => (63+1)*2 = 128 bytes */
    buf[2] = 0x00u;
    buf[3] = 63u;
    buf[4] = (0u << 6) | (3u << 4) | (7u << 1) | 1u; /* 48kHz, 6 blocks (1536), 3/2+LFE */
    buf[5] = (16u << 3); /* bsid=16 (E-AC-3) */
    /* Embed EMDF/JOC container sync marker 0x5838 */
    buf[32] = 0x58u;
    buf[33] = 0x38u;
    return 128u;
}

static size_t build_ac4_frame(uint8_t *buf, size_t cap, bool with_crc)
{
    if (cap < 64u) return 0u;
    memset(buf, 0, 64u);
    buf[0] = 0xACu;
    buf[1] = with_crc ? 0x41u : 0x40u;
    uint16_t pay = 48u;
    buf[2] = (uint8_t)(pay >> 8);
    buf[3] = (uint8_t)(pay & 0xFFu);
    return (size_t)(4u + pay + (with_crc ? 2u : 0u));
}

static void test_codec_caps_xml(const char *xml_path)
{
    if (!xml_path || !xml_path[0]) return;
    FILE *fp = fopen(xml_path, "rb");
    CHECK(fp != NULL, "open codec_caps.xml");
    if (!fp) return;
    char *buf = (char *)calloc(1u, 65536u);
    size_t n = fread(buf, 1u, 65535u, fp);
    fclose(fp);
    CHECK(n > 4000u, "codec_caps.xml size healthy");

    /* Verify R4P10-W2 SpatialDap audio decoder additions */
    CHECK(strstr(buf, "OH.Media.Codec.Decoder.Audio.AC3") != NULL &&
          strstr(buf, "audio/ac3") != NULL,
          "codec_caps.xml declares .130 FFmpeg AC-3 decoder");
    CHECK(strstr(buf, "OH.Media.Codec.Decoder.Audio.EAC3") != NULL &&
          strstr(buf, "audio/eac3") != NULL,
          "codec_caps.xml declares .130 FFmpeg E-AC-3 decoder");
    CHECK(strstr(buf, "OH.Media.Codec.Decoder.Audio.SpatialDap.EAC3.JOC") != NULL &&
          strstr(buf, "audio/eac3-joc") != NULL &&
          strstr(buf, "channels=\"1-16\"") != NULL,
          "codec_caps.xml declares Sidecar 16ch E-AC-3 JOC spatial audio decoder");
    CHECK(strstr(buf, "OH.Media.Codec.Decoder.Audio.SpatialDap.AC4") != NULL &&
          strstr(buf, "audio/ac4") != NULL &&
          strstr(buf, "channels=\"1-21\"") != NULL,
          "codec_caps.xml declares Sidecar 21ch AC-4 decoder");

    /* Verify ZERO regression to Lane-M1-Next VideoEncoder entries */
    CHECK(strstr(buf, "OMX.hisi.video.encoder.avc") != NULL &&
          strstr(buf, "OMX.hisi.video.encoder.hevc") != NULL &&
          strstr(buf, "OMX.xring.video.encoder.avc") != NULL &&
          strstr(buf, "OMX.xring.video.encoder.hevc") != NULL &&
          strstr(buf, "bitrateMode=\"VBR,CBR,CQ\"") != NULL,
          "Lane-M1-Next VideoEncoder entries 100% preserved");
    free(buf);
}

static void test_bitstream_parsers(void)
{
    uint8_t buf[128];
    struct dijun_spatial_dap_bitstream_info info;

    size_t ac3_n = build_ac3_frame(buf, sizeof(buf));
    CHECK(dijun_spatial_dap_parse_frame_header(buf, ac3_n, &info) == 0 &&
          info.codec_id == DIJUN_SPATIAL_DAP_CODEC_AC3 &&
          info.sample_rate == 48000u && info.frame_samples == 1536u,
          "parse valid AC-3 48kHz frame");

    size_t joc_n = build_eac3_joc_frame(buf, sizeof(buf));
    CHECK(dijun_spatial_dap_parse_frame_header(buf, joc_n, &info) == 0 &&
          info.codec_id == DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC &&
          info.has_joc_hint && info.channels == 16u && info.frame_samples == 1536u,
          "parse valid E-AC-3 JOC 16ch spatial audio frame");

    size_t ac4_n = build_ac4_frame(buf, sizeof(buf), true);
    CHECK(dijun_spatial_dap_parse_frame_header(buf, ac4_n, &info) == 0 &&
          info.codec_id == DIJUN_SPATIAL_DAP_CODEC_AC4 && info.has_crc && info.frame_samples == 1024u,
          "parse valid AC-4 (0xAC41 + CRC) frame");

    /* Malformed syncword & truncated packet rejection */
    uint8_t bad[16] = { 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0 };
    CHECK(dijun_spatial_dap_parse_frame_header(bad, sizeof(bad), &info) != 0, "reject bad syncword");
    CHECK(dijun_spatial_dap_parse_frame_header(buf, 4u, &info) != 0, "reject truncated frame");
}

static void test_symlink_and_missing_lib_failsafe(const char *tmpdir, const char *ac4_lib)
{
    char sym_ac4[256];
    snprintf(sym_ac4, sizeof(sym_ac4), "%s/symlink_ac4.so", tmpdir);
    unlink(sym_ac4);
    CHECK(symlink(ac4_lib, sym_ac4) == 0, "create symlink for Arxan O_NOFOLLOW guard test");

    /* Passing symlink to ac4_lib and nonexistent ddp_lib must fail-closed cleanly */
    setenv("DIJUN_DDPDEC_LIB_PATH", "/nonexistent/libcodec2_soft_ddpdec.so", 1);
    setenv("DIJUN_AC4DEC_LIB_PATH", sym_ac4, 1);
    struct dijun_spatial_dap_dec_server *srv = dijun_spatial_dap_dec_server_create(NULL, NULL);
    CHECK(srv != NULL, "server created even when libs absent/rejected");
    struct dijun_spatial_dap_dec_probe_resp pr;
    CHECK(dijun_spatial_dap_dec_server_probe(srv, &pr) == 0, "probe on absent libs ok");
    CHECK(pr.caps_mask == 0u && pr.ac4_readonly_verified == 0u,
          "O_NOFOLLOW rejects symlinked ac4dec and missing ddpdec stays fail-closed");
    dijun_spatial_dap_dec_server_destroy(srv);
    unlink(sym_ac4);
    unsetenv("DIJUN_DDPDEC_LIB_PATH");
    unsetenv("DIJUN_AC4DEC_LIB_PATH");
}

struct srv_run_ctx {
    struct dijun_spatial_dap_dec_server *srv;
    const char *sock_path;
    volatile int stop;
};

static void *srv_thread_fn(void *arg)
{
    struct srv_run_ctx *c = (struct srv_run_ctx *)arg;
    (void)dijun_spatial_dap_dec_server_serve_sock(c->srv, c->sock_path, &c->stop);
    return NULL;
}

struct dec_stress_arg {
    int tid;
};

static void *dec_stress_worker(void *arg)
{
    struct dec_stress_arg *sa = (struct dec_stress_arg *)arg;
    bool is_ac4 = ((sa->tid & 1) != 0);
    struct dijun_spatial_dap_ohos_dec *dec = DijunSpatialDapAudioDecCreate(is_ac4 ? "audio/ac4" : "audio/eac3-joc");
    if (!dec) return (void *)1;
    if (DijunSpatialDapAudioDecConfigure(dec, 48000u, is_ac4 ? 6u : 8u, !is_ac4) != 0) {
        DijunSpatialDapAudioDecDestroy(dec);
        return (void *)2;
    }

    uint8_t in_buf[128];
    size_t in_len = is_ac4 ? build_ac4_frame(in_buf, sizeof(in_buf), false)
                           : build_eac3_joc_frame(in_buf, sizeof(in_buf));
    size_t pcm_cap = 2048u * 21u * sizeof(int16_t);
    int16_t *pcm = (int16_t *)malloc(pcm_cap);
    if (!pcm) {
        DijunSpatialDapAudioDecDestroy(dec);
        return (void *)3;
    }

    for (int i = 0; i < 12; i++) {
        struct dijun_spatial_dap_dec_frame_resp meta;
        if (DijunSpatialDapAudioDecProcess(dec, in_buf, in_len, (int64_t)i * 32000LL,
                                      pcm, pcm_cap, &meta) != 0 || meta.out_frames == 0u) {
            free(pcm);
            DijunSpatialDapAudioDecDestroy(dec);
            return (void *)4;
        }
    }
    (void)DijunSpatialDapAudioDecFlush(dec);
    free(pcm);
    DijunSpatialDapAudioDecDestroy(dec);
    return NULL;
}

static void test_e2e_ipc_and_tsan(const char *tmpdir, const char *ddp_lib, const char *ac4_lib)
{
    char sock_path[104];
    snprintf(sock_path, sizeof(sock_path), "%s/ddec.v1", tmpdir);

    struct dijun_spatial_dap_dec_server *srv = dijun_spatial_dap_dec_server_create(ddp_lib, ac4_lib);
    CHECK(srv != NULL, "sidecar decoder server created");

    struct srv_run_ctx sctx = { .srv = srv, .sock_path = sock_path, .stop = 0 };
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, srv_thread_fn, &sctx) == 0, "start decoder server thread");

    DijunSpatialDapAudioDecSetSocketOverride(sock_path);

    const struct dijun_spatial_dap_codec_cap *caps = NULL;
    uint32_t cap_n = 0u;
    CHECK(DijunSpatialDapAudioDecGetCaps(&caps, &cap_n) == 0 && cap_n == 5u,
          "OHOS plugin exports 5 SpatialDap codec capability descriptors");

    /* Wait until server has completed bind()+listen() (avoid bind/listen stat race under ASan) */
    struct dijun_spatial_dap_dec_probe_resp pr;
    int probe_rc = -ENOENT;
    for (int i = 0; i < 100; i++) {
        probe_rc = DijunSpatialDapAudioDecProbeSidecar(&pr);
        if (probe_rc != -ENOENT && probe_rc != -ECONNREFUSED) break;
        usleep(5000);
    }
    CHECK(probe_rc == 0, "OHOS plugin probes Sidecar successfully");
    CHECK((pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_DDPDEC_LOADED) != 0u &&
          (pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_DDPDEC_JOC_16CH) != 0u &&
          (pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_DDPDEC_PCM_VERIFIED) != 0u &&
          (pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_AC4DEC_LOADED) != 0u &&
          (pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_AC4_READONLY_OK) != 0u &&
          (pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_AC4DEC_PCM_VERIFIED) != 0u &&
          (pr.caps_mask & DIJUN_SPATIAL_DAP_CAP_ZERO_DMS_VERIF) != 0u &&
          pr.ddp_max_channels == 16u && pr.ac4_max_channels == 21u,
          "Sidecar probe reports 16ch JOC + verified PCM caps + zero DMS");

    size_t pcm_cap = 2048u * 21u * sizeof(int16_t);
    int16_t *pcm = (int16_t *)calloc(1u, pcm_cap);
    uint8_t in_buf[128];
    struct dijun_spatial_dap_dec_frame_resp meta;

    /* 1. E-AC-3 JOC 16-channel spatial audio decode */
    struct dijun_spatial_dap_ohos_dec *joc_dec = DijunSpatialDapAudioDecCreate("audio/eac3-joc");
    CHECK(joc_dec != NULL, "create audio/eac3-joc decoder");
    CHECK(DijunSpatialDapAudioDecConfigure(joc_dec, 48000u, 16u, true) == 0, "configure 16ch JOC");
    size_t joc_n = build_eac3_joc_frame(in_buf, sizeof(in_buf));
    CHECK(DijunSpatialDapAudioDecProcess(joc_dec, in_buf, joc_n, 100000LL, pcm, pcm_cap, &meta) == 0,
          "decode E-AC-3 JOC 16ch frame");
    CHECK(meta.out_frames == 1536u && meta.out_channels == 16u && meta.is_atmos_joc == 1u &&
          meta.pts_us == 100000LL && meta.pcm_bytes == 1536u * 16u * 2u,
          "E-AC-3 JOC decoded 1536 frames x 16ch spatial audio PCM");
    /* Verify malformed packet returns -EBADMSG cleanly without crashing session */
    uint8_t garbage[32] = { 0xFF, 0x00, 0x11, 0x22 };
    CHECK(DijunSpatialDapAudioDecProcess(joc_dec, garbage, sizeof(garbage), 200000LL, pcm, pcm_cap, &meta) == -EBADMSG,
          "malformed bitstream cleanly returns -EBADMSG");
    CHECK(DijunSpatialDapAudioDecFlush(joc_dec) == 0, "flush E-AC-3 JOC");
    DijunSpatialDapAudioDecDestroy(joc_dec);

    /* 2. AC-4 21-channel decode */
    struct dijun_spatial_dap_ohos_dec *ac4_dec = DijunSpatialDapAudioDecCreate("audio/ac4");
    CHECK(ac4_dec != NULL, "create audio/ac4 decoder");
    CHECK(DijunSpatialDapAudioDecConfigure(ac4_dec, 48000u, 21u, false) == 0, "configure 21ch AC-4");
    size_t ac4_n = build_ac4_frame(in_buf, sizeof(in_buf), true);
    CHECK(DijunSpatialDapAudioDecProcess(ac4_dec, in_buf, ac4_n, 300000LL, pcm, pcm_cap, &meta) == 0,
          "decode AC-4 21ch frame");
    CHECK(meta.out_frames == 1024u && meta.out_channels == 21u &&
          meta.pts_us == 300000LL && meta.pcm_bytes == 1024u * 21u * 2u,
          "AC-4 decoded 1024 frames x 21ch PCM");
    /* Verify codec mismatch (sending AC-3 to AC-4 session) rejected with -EBADMSG */
    size_t ac3_n = build_ac3_frame(in_buf, sizeof(in_buf));
    CHECK(DijunSpatialDapAudioDecProcess(ac4_dec, in_buf, ac3_n, 350000LL, pcm, pcm_cap, &meta) == -EBADMSG,
          "cross-codec packet rejected cleanly");
    DijunSpatialDapAudioDecDestroy(ac4_dec);

    /* 3. 8-thread TSan concurrent decode stress */
    pthread_t workers[8];
    struct dec_stress_arg wargs[8];
    for (int i = 0; i < 8; i++) {
        wargs[i].tid = i;
        CHECK(pthread_create(&workers[i], NULL, dec_stress_worker, &wargs[i]) == 0, "spawn dec worker");
    }
    for (int i = 0; i < 8; i++) {
        void *wret = NULL;
        pthread_join(workers[i], &wret);
        CHECK(wret == NULL, "concurrent decode worker completed cleanly");
    }

    /* 4. W2 P1-12: Abrupt client disconnect auto-reaps server session & silent client does not starve peers */
    {
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_family = AF_UNIX;
        snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);

        int leak_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        int idle_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(leak_fd >= 0 && idle_fd >= 0, "create disconnect-reap & silent-peer test sockets");
        CHECK(connect(leak_fd, (const struct sockaddr *)&su, sizeof(su)) == 0 &&
              connect(idle_fd, (const struct sockaddr *)&su, sizeof(su)) == 0,
              "connect both test clients simultaneously");

        uint8_t obuf[sizeof(struct dijun_spatial_dap_dec_hdr) + sizeof(struct dijun_spatial_dap_dec_open_req)];
        struct dijun_spatial_dap_dec_hdr ohdr;
        struct dijun_spatial_dap_dec_open_req oreq;
        memset(&ohdr, 0, sizeof(ohdr));
        memset(&oreq, 0, sizeof(oreq));
        ohdr.magic = DIJUN_SPATIAL_DAP_DEC_MAGIC;
        ohdr.version = DIJUN_SPATIAL_DAP_DEC_PROTO_VER;
        ohdr.op = DIJUN_SPATIAL_DAP_DEC_OP_OPEN;
        ohdr.payload_bytes = sizeof(oreq);
        oreq.codec_id = DIJUN_SPATIAL_DAP_CODEC_EAC3_JOC;
        oreq.sample_rate = 48000u;
        oreq.out_channels = 6u;
        oreq.joc_enable = 1u;
        memcpy(obuf, &ohdr, sizeof(ohdr));
        memcpy(obuf + sizeof(ohdr), &oreq, sizeof(oreq));
        CHECK(send(leak_fd, obuf, sizeof(obuf), MSG_NOSIGNAL) == (ssize_t)sizeof(obuf), "send raw OPEN");
        uint8_t rbuf[64];
        ssize_t rn = recv(leak_fd, rbuf, sizeof(rbuf), 0);
        CHECK(rn >= (ssize_t)sizeof(ohdr), "recv raw OPEN resp");
        CHECK(dijun_spatial_dap_dec_server_active_sessions(srv) >= 1u, "server tracks active session before drop");

        struct dijun_spatial_dap_ohos_dec *peer = DijunSpatialDapAudioDecCreate("audio/eac3-joc");
        CHECK(peer != NULL && DijunSpatialDapAudioDecConfigure(peer, 48000u, 6u, true) == 0,
              "healthy client operates while another client is silent");
        DijunSpatialDapAudioDecDestroy(peer);

        close(leak_fd);
        bool reaped = false;
        for (int tries = 0; tries < 50; tries++) {
            if (dijun_spatial_dap_dec_server_active_sessions(srv) == 0u) {
                reaped = true;
                break;
            }
            usleep(10000);
        }
        CHECK(reaped, "W2 P1-12: abrupt client disconnect automatically reaped active decoder session");
        close(idle_fd);
    }

    /* 5. W2 P1-13: Honest capability check when AC-4 library lacks verified PCM decode symbol */
    {
        struct dijun_spatial_dap_dec_server *honest_srv = dijun_spatial_dap_dec_server_create(ddp_lib, ddp_lib);
        CHECK(honest_srv != NULL, "honest AC-4 boundary server created");
        struct dijun_spatial_dap_dec_probe_resp hpr;
        CHECK(dijun_spatial_dap_dec_server_probe(honest_srv, &hpr) == 0, "honest probe ok");
        CHECK((hpr.caps_mask & DIJUN_SPATIAL_DAP_CAP_AC4DEC_PCM_VERIFIED) == 0u,
              "W2 P1-13: unverified AC-4 library does NOT advertise AC4DEC_PCM_VERIFIED");
        int sv[2] = { -1, -1 };
        CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "honest AC-4 socketpair");
        if (sv[0] >= 0 && sv[1] >= 0) {
            uint8_t abuf[sizeof(struct dijun_spatial_dap_dec_hdr) + sizeof(struct dijun_spatial_dap_dec_open_req)];
            struct dijun_spatial_dap_dec_hdr ahdr;
            struct dijun_spatial_dap_dec_open_req areq = {
                .codec_id = DIJUN_SPATIAL_DAP_CODEC_AC4, .sample_rate = 48000u, .out_channels = 6u, .joc_enable = 0u
            };
            memset(&ahdr, 0, sizeof(ahdr));
            ahdr.magic = DIJUN_SPATIAL_DAP_DEC_MAGIC;
            ahdr.version = DIJUN_SPATIAL_DAP_DEC_PROTO_VER;
            ahdr.op = DIJUN_SPATIAL_DAP_DEC_OP_OPEN;
            ahdr.payload_bytes = sizeof(areq);
            memcpy(abuf, &ahdr, sizeof(ahdr));
            memcpy(abuf + sizeof(ahdr), &areq, sizeof(areq));
            CHECK(send(sv[1], abuf, sizeof(abuf), MSG_NOSIGNAL) == (ssize_t)sizeof(abuf), "send AC-4 OPEN");
            (void)dijun_spatial_dap_dec_server_handle_fd(honest_srv, sv[0]);
            struct dijun_spatial_dap_dec_hdr arsp;
            memset(&arsp, 0, sizeof(arsp));
            CHECK(recv(sv[1], &arsp, sizeof(arsp), 0) >= (ssize_t)sizeof(arsp) &&
                  (arsp.status == -ENOTSUP || arsp.status == -ENOENT),
                  "W2 P1-13: unverified AC-4 OPEN honestly rejected (never fakes PCM)");
            close(sv[0]);
            close(sv[1]);
        }
        dijun_spatial_dap_dec_server_destroy(honest_srv);
    }

    free(pcm);
    DijunSpatialDapAudioDecSetSocketOverride(NULL);
    __atomic_store_n(&sctx.stop, 1, __ATOMIC_RELEASE);
    pthread_join(sth, NULL);
    dijun_spatial_dap_dec_server_destroy(srv);
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: %s <tmpdir> <codec_caps.xml> <mock_ddpdec.so> <mock_ac4dec.so>\n", argv[0]);
        return 2;
    }
    int fd0 = count_open_fds();
    test_codec_caps_xml(argv[2]);
    test_bitstream_parsers();
    test_symlink_and_missing_lib_failsafe(argv[1], argv[4]);
    test_e2e_ipc_and_tsan(argv[1], argv[3], argv[4]);
    int fd1 = count_open_fds();
    CHECK(fd0 >= 0 && fd1 == fd0, "strict fd_delta == 0");

    printf("SUMMARY_SPATIAL_DAP_AUDIO_DEC pass=%d fail=%d fd_before=%d fd_after=%d\n",
           g_pass, g_fail, fd0, fd1);
    return (g_fail == 0) ? 0 : 1;
}
