/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p3_1b_vpu_oss_bridge.c - Real-source unit, integration, adversarial,
 * and TSan concurrency test suite for P3-1B (bsp/vpu-bridge <-> libxring_vpu_vcmd).
 *
 * Usage:
 *   test_p3_1b_vpu_oss_bridge <libxring_vpu_vcmd.so> <bad_abi.so> <missing_sym.so> <work_dir> <repo_vpu_conf>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/codec_vdi/dijun_vpu_codec_vdi.h"
#include "../src/vpu_hw_core/dijun_vpu_hw_core.h"
#include "../src/vpu_oss_bridge/dijun_vpu_oss_bridge.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed); \
    } else { \
        atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed); \
        fprintf(stderr, "[P3-1B FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

static int write_text_file(const char *path, const char *txt, size_t len, mode_t mode)
{
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, txt + off, len - off);
        if (w <= 0) { close(fd); return -EIO; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

struct synth_api {
    void *dl;
    int (*h264_enc_synth)(uint32_t, uint32_t, uint32_t, uint8_t *, size_t, size_t *);
    int (*hevc_enc_synth)(uint32_t, uint32_t, enum xring_vpu_hevc_enc_pix_fmt, uint32_t, uint8_t *, size_t, size_t *);
    int (*h264_dec_synth)(uint32_t, uint32_t, uint8_t *, size_t, size_t *);
    int (*hevc_dec_synth)(uint32_t, uint32_t, bool, uint8_t *, size_t, size_t *);
    int (*jpeg_parse)(const uint8_t *, size_t, bool, struct xring_vpu_jpeg_frame_info *);
    int (*heif_parse)(const uint8_t *, size_t, struct xring_vpu_heif_doc *);
    int (*hevc_parse_strict)(const uint8_t *, size_t, struct xring_vpu_hevc_frame *);
};

static int load_synth_api(const char *so_path, struct synth_api *api)
{
    memset(api, 0, sizeof(*api));
    api->dl = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!api->dl) return -1;
    api->h264_enc_synth = (int (*)(uint32_t, uint32_t, uint32_t, uint8_t *, size_t, size_t *))
        dlsym(api->dl, "xring_vpu_h264_enc_synth_nv12_pattern");
    api->hevc_enc_synth = (int (*)(uint32_t, uint32_t, enum xring_vpu_hevc_enc_pix_fmt, uint32_t, uint8_t *, size_t, size_t *))
        dlsym(api->dl, "xring_vpu_hevc_enc_synth_input_pattern");
    api->h264_dec_synth = (int (*)(uint32_t, uint32_t, uint8_t *, size_t, size_t *))
        dlsym(api->dl, "xring_vpu_h264_synth_test_idr");
    api->hevc_dec_synth = (int (*)(uint32_t, uint32_t, bool, uint8_t *, size_t, size_t *))
        dlsym(api->dl, "xring_vpu_hevc_synth_test_idr");
    api->jpeg_parse = (int (*)(const uint8_t *, size_t, bool, struct xring_vpu_jpeg_frame_info *))
        dlsym(api->dl, "xring_vpu_jpeg_parse");
    api->heif_parse = (int (*)(const uint8_t *, size_t, struct xring_vpu_heif_doc *))
        dlsym(api->dl, "xring_vpu_heif_parse");
    api->hevc_parse_strict = (int (*)(const uint8_t *, size_t, struct xring_vpu_hevc_frame *))
        dlsym(api->dl, "xring_vpu_hevc_parse_frame_strict");
    return (api->h264_enc_synth && api->hevc_enc_synth && api->h264_dec_synth &&
            api->hevc_dec_synth && api->jpeg_parse && api->heif_parse &&
            api->hevc_parse_strict) ? 0 : -1;
}

static void clear_vpu_env(void)
{
    unsetenv("DIJUN_VPU_ENC_ENGINE");
    unsetenv("DIJUN_VPU_DEC_ENGINE");
    unsetenv("DIJUN_VPU_STILL_ENGINE");
    unsetenv("DIJUN_VPU_FALLBACK_STOCK");
    unsetenv("DIJUN_VPU_ENC_QP_MIN");
    unsetenv("DIJUN_VPU_ENC_QP_MAX");
    unsetenv("DIJUN_VPU_ENC_RC_MODE");
    unsetenv("DIJUN_VPU_OSS_LIB_PATH");
    unsetenv("DIJUN_VPU_STATUS_PATH");
}

static void test_1_config_matrix_and_security(const char *work_dir, const char *repo_conf)
{
    int fd0 = count_open_fds();
    clear_vpu_env();

    /* 1a. Default config == all stock */
    struct dijun_vpu_engine_config def = dijun_vpu_engine_config_default();
    CHECK(def.enc_engine == DIJUN_VPU_ENC_SEL_STOCK, "default enc == stock");
    CHECK(def.dec_engine == DIJUN_VPU_DEC_SEL_STOCK, "default dec == stock");
    CHECK(def.still_engine == DIJUN_VPU_STILL_SEL_STOCK, "default still == stock");
    CHECK(def.fallback_stock == 1u, "default fallback_stock == 1");
    CHECK(def.enc_qp_min == 10u && def.enc_qp_max == 51u, "default qp range 10..51");

    /* 1b. Repo shipped configs/vpu_engine.conf parses cleanly & defaults to stock */
    struct dijun_vpu_engine_config rcfg;
    CHECK(dijun_vpu_engine_config_load_file(repo_conf, &rcfg) == 0, "load repo vpu_engine.conf");
    CHECK(rcfg.enc_engine == DIJUN_VPU_ENC_SEL_STOCK &&
          rcfg.dec_engine == DIJUN_VPU_DEC_SEL_STOCK &&
          rcfg.still_engine == DIJUN_VPU_STILL_SEL_STOCK &&
          rcfg.fallback_stock == 1u, "repo conf strictly defaults to stock");

    /* 1c. All 2 x 4 x 2 = 16 combinations + per-format decoder routing */
    const char *encs[2] = { "stock", "oss" };
    const char *decs[4] = { "stock", "oss", "oss-h264", "oss-hevc" };
    const char *stills[2] = { "stock", "oss" };
    for (int ei = 0; ei < 2; ei++) {
        for (int di = 0; di < 4; di++) {
            for (int si = 0; si < 2; si++) {
                char buf[256];
                int n = snprintf(buf, sizeof(buf),
                                 "DIJUN_VPU_ENC_ENGINE=%s\n"
                                 "DIJUN_VPU_DEC_ENGINE=%s\n"
                                 "DIJUN_VPU_STILL_ENGINE=%s\n",
                                 encs[ei], decs[di], stills[si]);
                struct dijun_vpu_engine_config c;
                CHECK(n > 0 && dijun_vpu_engine_config_parse_buffer(buf, (size_t)n, &c) == 0,
                      "16-combo parse");
                CHECK((int)c.enc_engine == ei && (int)c.dec_engine == di && (int)c.still_engine == si,
                      "16-combo exact enum match");
                CHECK(dijun_vpu_oss_select_enc_route(&c) ==
                      (ei == 1 ? DIJUN_VPU_ROUTE_OSS : DIJUN_VPU_ROUTE_STOCK), "enc route");
                CHECK(dijun_vpu_oss_select_still_route(&c) ==
                      (si == 1 ? DIJUN_VPU_ROUTE_OSS : DIJUN_VPU_ROUTE_STOCK), "still route");
                CHECK(dijun_vpu_oss_select_dec_route(&c, DIJUN_VPU_OSS_CODEC_AVC) ==
                      ((di == 1 || di == 2) ? DIJUN_VPU_ROUTE_OSS : DIJUN_VPU_ROUTE_STOCK),
                      "dec AVC granularity");
                CHECK(dijun_vpu_oss_select_dec_route(&c, DIJUN_VPU_OSS_CODEC_HEVC) ==
                      ((di == 1 || di == 3) ? DIJUN_VPU_ROUTE_OSS : DIJUN_VPU_ROUTE_STOCK),
                      "dec HEVC granularity");
                CHECK(dijun_vpu_oss_select_dec_route(&c, DIJUN_VPU_OSS_CODEC_VP9) ==
                      DIJUN_VPU_ROUTE_STOCK, "VP9 stays stock");
                CHECK(dijun_vpu_oss_select_dec_route(&c, DIJUN_VPU_OSS_CODEC_AV1) ==
                      DIJUN_VPU_ROUTE_STOCK, "AV1 stays stock");
            }
        }
    }

    /* 1d. Env override precedence + invalid env Fail-Closed */
    setenv("DIJUN_VPU_ENC_ENGINE", "oss", 1);
    setenv("DIJUN_VPU_DEC_ENGINE", "oss-hevc", 1);
    setenv("DIJUN_VPU_STILL_ENGINE", "oss", 1);
    setenv("DIJUN_VPU_ENC_QP_MIN", "12", 1);
    setenv("DIJUN_VPU_ENC_RC_MODE", "low_latency", 1);
    struct dijun_vpu_engine_config ecfg;
    CHECK(dijun_vpu_engine_config_resolve(repo_conf, &ecfg) == 0, "env overrides repo conf");
    CHECK(ecfg.enc_engine == DIJUN_VPU_ENC_SEL_OSS &&
          ecfg.dec_engine == DIJUN_VPU_DEC_SEL_OSS_HEVC &&
          ecfg.still_engine == DIJUN_VPU_STILL_SEL_OSS &&
          ecfg.enc_qp_min == 12u &&
          ecfg.enc_rc_mode == DIJUN_VPU_OSS_RC_LOW_LATENCY, "env override values exact");
    setenv("DIJUN_VPU_DEC_ENGINE", "invalid_engine", 1);
    CHECK(dijun_vpu_engine_config_resolve(repo_conf, &ecfg) == -EINVAL, "invalid env rejected");
    clear_vpu_env();

    /* 1e. Adversarial config parsers & files */
    const char *bad_dup = "DIJUN_VPU_ENC_ENGINE=oss\nDIJUN_VPU_ENC_ENGINE=stock\n";
    const char *bad_unk = "UNKNOWN_KEY=1\n";
    const char *bad_qp  = "DIJUN_VPU_ENC_QP_MIN=35\nDIJUN_VPU_ENC_QP_MAX=20\n";
    const char *bad_rel = "DIJUN_VPU_OSS_LIB_PATH=relative/lib.so\n";
    const char *bad_dot = "DIJUN_VPU_OSS_LIB_PATH=/vendor/../evil.so\n";
    const char bad_nul[] = "DIJUN_VPU_ENC_ENGINE=oss\0extra";
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_dup, strlen(bad_dup), &rcfg) == -EINVAL, "dup key");
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_unk, strlen(bad_unk), &rcfg) == -EINVAL, "unknown key");
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_qp, strlen(bad_qp), &rcfg) == -EINVAL, "qp_min>max");
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_rel, strlen(bad_rel), &rcfg) == -EINVAL, "rel path");
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_dot, strlen(bad_dot), &rcfg) == -EINVAL, ".. path");
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_nul, sizeof(bad_nul) - 1u, &rcfg) == -EINVAL, "nul byte");

    char big[DIJUN_VPU_ENGINE_CONF_MAX_BYTES + 8u];
    memset(big, '#', sizeof(big));
    CHECK(dijun_vpu_engine_config_parse_buffer(big, sizeof(big), &rcfg) == -EFBIG, "oversized conf");

    char sym_p[256], fifo_p[256], ww_p[256], good_p[256];
    snprintf(good_p, sizeof(good_p), "%s/good.conf", work_dir);
    snprintf(sym_p, sizeof(sym_p), "%s/sym.conf", work_dir);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo.conf", work_dir);
    snprintf(ww_p, sizeof(ww_p), "%s/ww.conf", work_dir);
    const char *gc = "DIJUN_VPU_ENC_ENGINE=oss\n";
    CHECK(write_text_file(good_p, gc, strlen(gc), 0644) == 0, "write good.conf");
    (void)unlink(sym_p);
    CHECK(symlink(good_p, sym_p) == 0, "symlink");
    CHECK(dijun_vpu_engine_config_load_file(sym_p, &rcfg) == -ELOOP, "symlink conf rejected");
    (void)unlink(fifo_p);
    CHECK(mkfifo(fifo_p, 0600) == 0, "mkfifo");
    CHECK(dijun_vpu_engine_config_load_file(fifo_p, &rcfg) == -EINVAL, "fifo conf rejected");
    CHECK(write_text_file(ww_p, gc, strlen(gc), 0644) == 0, "write ww.conf");
    CHECK(chmod(ww_p, 0666) == 0, "chmod 0666");
    CHECK(dijun_vpu_engine_config_load_file(ww_p, &rcfg) == -EPERM, "world-writable conf rejected");

    /* Default VDI stock gates stay disabled / stubbed */
    struct CodecJpegHwi *jhwi = GetCodecJpegHwi();
    CHECK(jhwi != NULL && jhwi->DoDecode(NULL, NULL, NULL) == DIJUN_HDF_ERR_NOT_SUPPORT,
          "default stock CodecJpegHwi returns NOT_SUPPORT");
    uint8_t *dummy = NULL;
    size_t dlen = 0u;
    struct dijun_vpu_oss_jpeg_dec_req jdreq;
    memset(&jdreq, 0, sizeof(jdreq));
    CHECK(dijun_vpu_vdi_still_jpeg_decode((const uint8_t *)"\xff\xd8", 2u, &jdreq, &dummy, &dlen, NULL) == -ENOTSUP,
          "VDI still jpeg decode disabled in default stock mode");
    char stbuf[2048];
    CHECK(dijun_vpu_vdi_get_engine_status(stbuf, sizeof(stbuf)) == 0 &&
          strstr(stbuf, "enc_engine_cfg=stock") != NULL &&
          strstr(stbuf, "dec_engine_cfg=stock") != NULL &&
          strstr(stbuf, "still_engine_cfg=stock") != NULL, "VDI status reports default stock");

    CHECK(count_open_fds() == fd0, "test_1 fd_delta == 0");
}

static void test_2_missing_lib_and_bad_abi_fallback(const char *bad_abi_so,
                                                    const char *missing_sym_so,
                                                    const char *work_dir)
{
    int fd0 = count_open_fds();
    struct dijun_vpu_engine_config cfg = dijun_vpu_engine_config_default();
    cfg.enc_engine = DIJUN_VPU_ENC_SEL_OSS;
    cfg.dec_engine = DIJUN_VPU_DEC_SEL_OSS;
    cfg.still_engine = DIJUN_VPU_STILL_SEL_OSS;
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s/does_not_exist.so", work_dir);

    dijun_vpu_oss_ctx_t *ctx = NULL;
    CHECK(dijun_vpu_oss_ctx_create(&cfg, &ctx) == 0 && ctx != NULL, "create ctx missing lib");
    CHECK(dijun_vpu_oss_ctx_ensure_loaded(ctx) == -ENOENT, "missing lib returns -ENOENT");
    CHECK(!dijun_vpu_oss_ctx_is_loaded(ctx), "not loaded");
    CHECK(dijun_vpu_oss_is_fallback_eligible(-ENOENT), "-ENOENT fallback eligible");
    CHECK(!dijun_vpu_oss_is_fallback_eligible(-EINVAL), "-EINVAL NOT fallback eligible");
    CHECK(!dijun_vpu_oss_is_fallback_eligible(-ENOMEM), "-ENOMEM NOT fallback eligible");
    CHECK(!dijun_vpu_oss_is_fallback_eligible(-EBADMSG), "-EBADMSG NOT fallback eligible");

    struct dijun_vpu_oss_telemetry tel;
    CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &tel) == 0 &&
          strcmp(tel.last_fallback_reason, "oss_lib_missing") == 0, "reason oss_lib_missing");

    /* Strict Fail-Closed hw_core session create when fallback_stock=0 and no stock HW */
    struct dijun_vpu_hw_ctx hw;
    memset(&hw, 0, sizeof(hw));
    pthread_mutex_init(&hw.vdec_lifecycle_mu, NULL);
    pthread_mutex_init(&hw.venc_lifecycle_mu, NULL);
    cfg.fallback_stock = 0u;
    CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "set strict fallback=0");
    hw.oss_ctx = ctx;
    struct dijun_vpu_hw_session sess;
    memset(&sess, 0, sizeof(sess));
    sess.codec_type = DIJUN_VPU_CODEC_HEVC;
    sess.width = 64u;
    sess.height = 64u;
    sess.bitrate = 2000000u;
    sess.fps = 30u;
    sess.gop = 15u;
    CHECK(dijun_vpu_hw_enc_init_session(&hw, &sess) == -ENOENT,
          "strict fallback=0 fails closed with -ENOENT");
    CHECK(dijun_vpu_hw_dec_init_session(&hw, &sess) == -ENOENT,
          "strict dec fallback=0 fails closed with -ENOENT");
    CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &tel) == 0 &&
          tel.fallback_count == 0u && tel.fail_closed_rejects == 2u,
          "fallback_stock=0 does NOT increment fallback_count");

    /* Fallback enabled -> falls through to stock (exact 1 count per session, no double count) */
    cfg.fallback_stock = 1u;
    CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "set fallback=1");
    CHECK(dijun_vpu_hw_enc_init_session(&hw, &sess) == -ENODEV,
          "fallback=1 cleanly falls through to stock init");
    CHECK(dijun_vpu_hw_dec_init_session(&hw, &sess) == -ENODEV,
          "dec fallback=1 cleanly falls through to stock init");
    CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &tel) == 0 && tel.fallback_count == 2u,
          "fallback_count exact == 2 (no double count)");
    pthread_mutex_destroy(&hw.venc_lifecycle_mu);
    pthread_mutex_destroy(&hw.vdec_lifecycle_mu);

    /* Relative paths rejected by both ctx_set_config and ctx_create (P1-3) */
    {
        struct dijun_vpu_engine_config rel = dijun_vpu_engine_config_default();
        snprintf(rel.oss_lib_path, sizeof(rel.oss_lib_path), "relative/lib.so");
        CHECK(dijun_vpu_oss_ctx_set_config(ctx, &rel) == -EINVAL,
              "set_config rejects relative oss_lib_path");
        dijun_vpu_oss_ctx_t *bad_ctx = NULL;
        CHECK(dijun_vpu_oss_ctx_create(&rel, &bad_ctx) == -EINVAL && bad_ctx == NULL,
              "ctx_create rejects relative oss_lib_path");
        rel = dijun_vpu_engine_config_default();
        snprintf(rel.status_path, sizeof(rel.status_path), "relative/status.txt");
        CHECK(dijun_vpu_oss_ctx_set_config(ctx, &rel) == -EINVAL,
              "set_config rejects relative status_path");
        CHECK(dijun_vpu_oss_ctx_create(&rel, &bad_ctx) == -EINVAL && bad_ctx == NULL,
              "ctx_create rejects relative status_path");
    }

    /* Real wrong-ABI .so */
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", bad_abi_so);
    CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "set bad_abi_so");
    CHECK(dijun_vpu_oss_ctx_ensure_loaded(ctx) == -EPROTO, "bad ABI returns -EPROTO");
    CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &tel) == 0 &&
          strcmp(tel.last_fallback_reason, "oss_abi_mismatch") == 0, "reason oss_abi_mismatch");

    /* Real missing-symbol .so */
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", missing_sym_so);
    CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "set missing_sym_so");
    CHECK(dijun_vpu_oss_ctx_ensure_loaded(ctx) == -EPROTO, "missing sym returns -EPROTO");
    CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &tel) == 0 &&
          strcmp(tel.last_fallback_reason, "oss_sym_missing") == 0, "reason oss_sym_missing");

    dijun_vpu_oss_ctx_destroy(ctx);
    CHECK(count_open_fds() == fd0, "test_2 fd_delta == 0");
}

static void test_3_real_oss_encoder_decoder_still_and_status(const char *oss_so,
                                                             const struct synth_api *api,
                                                             const char *work_dir)
{
    int fd0 = count_open_fds();
    struct dijun_vpu_engine_config cfg = dijun_vpu_engine_config_default();
    cfg.enc_engine = DIJUN_VPU_ENC_SEL_OSS;
    cfg.dec_engine = DIJUN_VPU_DEC_SEL_OSS;
    cfg.still_engine = DIJUN_VPU_STILL_SEL_OSS;
    cfg.enc_qp_min = 10u;
    cfg.enc_qp_max = 46u;
    cfg.enc_rc_mode = DIJUN_VPU_OSS_RC_LOW_LATENCY;
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", oss_so);
    snprintf(cfg.status_path, sizeof(cfg.status_path), "%s/vpu_vendor_status.txt", work_dir);

    dijun_vpu_oss_ctx_t *ctx = NULL;
    CHECK(dijun_vpu_oss_ctx_create(&cfg, &ctx) == 0 && ctx != NULL, "create real OSS ctx");
    CHECK(dijun_vpu_oss_ctx_ensure_loaded(ctx) == 0 && dijun_vpu_oss_ctx_is_loaded(ctx),
          "dlopen real libxring_vpu_vcmd.so");

    /* 3a. Synthesize real NV12 & P010 64x64 inputs */
    uint8_t in_nv12[64u * 64u * 3u / 2u];
    uint8_t in_p010[64u * 64u * 3u];
    size_t nv12_len = 0u, p010_len = 0u;
    CHECK(api->h264_enc_synth(64u, 64u, 7u, in_nv12, sizeof(in_nv12), &nv12_len) == 0,
          "synth NV12");
    CHECK(api->hevc_enc_synth(64u, 64u, XRING_VPU_HEVC_ENC_FMT_P010, 11u, in_p010, sizeof(in_p010), &p010_len) == 0,
          "synth P010");

    /* 3b. Real OSS Encoder: H.264 NV12 CBR, HEVC NV12 VBR, HEVC P010 LOW_LATENCY, QP < 26 */
    struct {
        uint32_t codec;
        uint32_t fmt;
        enum dijun_vpu_oss_hdr_mode hdr;
        enum dijun_vpu_oss_rc_mode rc;
        const uint8_t *buf;
        size_t len;
    } ecases[3] = {
        { DIJUN_VPU_OSS_CODEC_AVC,  DIJUN_VPU_OSS_FMT_NV12, DIJUN_VPU_OSS_HDR_SDR_BT709,
          DIJUN_VPU_OSS_RC_CBR, in_nv12, nv12_len },
        { DIJUN_VPU_OSS_CODEC_HEVC, DIJUN_VPU_OSS_FMT_NV12, DIJUN_VPU_OSS_HDR_SDR_BT709,
          DIJUN_VPU_OSS_RC_VBR, in_nv12, nv12_len },
        { DIJUN_VPU_OSS_CODEC_HEVC, DIJUN_VPU_OSS_FMT_P010, DIJUN_VPU_OSS_HDR_HDR10_PQ,
          DIJUN_VPU_OSS_RC_LOW_LATENCY, in_p010, p010_len },
    };

    for (size_t i = 0u; i < 3u; i++) {
        struct dijun_vpu_oss_enc_cfg ec;
        memset(&ec, 0, sizeof(ec));
        ec.codec_type = ecases[i].codec;
        ec.pix_fmt = ecases[i].fmt;
        ec.hdr_mode = ecases[i].hdr;
        ec.width = 64u;
        ec.height = 64u;
        ec.target_bitrate_bps = 20000000u;
        ec.fps_num = 30u;
        ec.fps_den = 1u;
        ec.gop_size = 4u;
        ec.rc_mode = ecases[i].rc;
        ec.qp_min = 10u;
        ec.qp_max = 46u;
        ec.init_qp = 16u;
        ec.verify_loopback = (ecases[i].codec == DIJUN_VPU_OSS_CODEC_HEVC);
        ec.mock_mode = true;

        dijun_vpu_oss_enc_session_t *es = NULL;
        CHECK(dijun_vpu_oss_enc_open(ctx, &ec, &es) == 0 && es != NULL, "oss enc open");
        if (!es) continue;

        for (uint64_t f = 0u; f < 4u; f++) {
            struct dijun_vpu_oss_enc_pkt pkt;
            CHECK(dijun_vpu_oss_enc_encode(es, ecases[i].buf, ecases[i].len,
                                           f * 33333u, false, 0u, &pkt) == 0, "oss enc frame");
            CHECK(pkt.mock_audit_passed && pkt.len > 4u, "enc audit pass");
            if (f == 0u) CHECK(pkt.qp_used < 26u, "QP < 26 unlocked");
            if (ecases[i].codec == DIJUN_VPU_OSS_CODEC_HEVC) {
                struct xring_vpu_hevc_frame sfr;
                CHECK(((pkt.swreg5 >> 8) & 3u) == 0u, "HEVC swreg[5][9:8]==00");
                CHECK(pkt.loopback_passed, "HEVC loopback pass");
                CHECK(api->hevc_parse_strict(pkt.data, pkt.len, &sfr) == 0, "HEVC strict parse");
            }
            dijun_vpu_oss_enc_pkt_free_ctx(ctx, &pkt);
        }

        /* force_idr + dynamic RC reconfig */
        CHECK(dijun_vpu_oss_enc_force_idr(es) == 0, "force_idr");
        struct dijun_vpu_oss_enc_rc_update upd;
        memset(&upd, 0, sizeof(upd));
        upd.target_bitrate_bps = 12000000u;
        upd.fps_num = 60u;
        upd.fps_den = 1u;
        upd.gop_size = 8u;
        upd.rc_mode = DIJUN_VPU_OSS_RC_LOW_LATENCY;
        upd.qp_min = 12u;
        upd.qp_max = 44u;
        upd.init_qp = 14u;
        CHECK(dijun_vpu_oss_enc_reconfigure_rc(es, &upd) == 0, "dynamic rc reconfig");

        struct dijun_vpu_oss_enc_pkt pkt2;
        CHECK(dijun_vpu_oss_enc_encode(es, ecases[i].buf, ecases[i].len,
                                       500000u, false, 0u, &pkt2) == 0 && pkt2.is_idr,
              "post-reconfig IDR");
        dijun_vpu_oss_enc_pkt_free_ctx(ctx, &pkt2);

        struct dijun_vpu_oss_enc_stats est;
        CHECK(dijun_vpu_oss_enc_get_stats(es, &est) == 0 &&
              est.frames_coded == 5u && est.reconfig_count == 1u && est.min_qp_seen < 26u,
              "enc stats exact");
        CHECK(dijun_vpu_oss_enc_reset(es) == 0, "enc reset");
        dijun_vpu_oss_enc_close(es);
    }

    /* Encoder negative validation (Fail-Closed) */
    {
        struct dijun_vpu_oss_enc_cfg bad;
        memset(&bad, 0, sizeof(bad));
        bad.codec_type = DIJUN_VPU_OSS_CODEC_AVC;
        bad.pix_fmt = DIJUN_VPU_OSS_FMT_P010;
        bad.width = 64u; bad.height = 64u;
        bad.target_bitrate_bps = 4000000u;
        bad.qp_min = 10u; bad.qp_max = 51u;
        dijun_vpu_oss_enc_session_t *es = NULL;
        CHECK(dijun_vpu_oss_enc_open(ctx, &bad, &es) == -EINVAL && es == NULL,
              "H.264 + P010 rejected");
    }

    /* 3c. Real OSS Decoder: H.264 + HEVC + two-phase T6-aligned DRC FSM */
    {
        uint8_t h264_idr[16384], hevc_idr[16384];
        size_t h264_len = 0u, hevc_len = 0u;
        CHECK(api->h264_dec_synth(64u, 64u, h264_idr, sizeof(h264_idr), &h264_len) == 0,
              "synth H.264 IDR");
        CHECK(api->hevc_dec_synth(64u, 64u, false, hevc_idr, sizeof(hevc_idr), &hevc_len) == 0,
              "synth HEVC IDR");

        struct dijun_vpu_oss_dec_cfg dc;
        memset(&dc, 0, sizeof(dc));
        dc.codec_type = DIJUN_VPU_OSS_CODEC_AVC;
        dc.width = 64u; dc.height = 64u;
        dc.pp0_stride_align = 128u;
        dc.enable_drc = true;
        dc.mock_mode = true;
        dijun_vpu_oss_dec_session_t *ds = NULL;
        CHECK(dijun_vpu_oss_dec_open(ctx, &dc, &ds) == 0 && ds != NULL, "oss dec open h264");
        if (ds) {
            struct dijun_vpu_oss_dec_result dres;
            CHECK(dijun_vpu_oss_dec_decode_stream(ds, h264_idr, h264_len, NULL, NULL, &dres) == 0 &&
                  dres.frames_decoded >= 1u && dres.out_stride_bytes == 128u &&
                  dres.all_mock_audits_passed, "oss h264 decode pass");
            dijun_vpu_oss_dec_close(ds);
        }

        dc.codec_type = DIJUN_VPU_OSS_CODEC_HEVC;
        ds = NULL;
        CHECK(dijun_vpu_oss_dec_open(ctx, &dc, &ds) == 0 && ds != NULL, "oss dec open hevc");
        if (ds) {
            struct dijun_vpu_oss_dec_result dres;
            CHECK(dijun_vpu_oss_dec_decode_stream(ds, hevc_idr, hevc_len, NULL, NULL, &dres) == 0 &&
                  dres.frames_decoded >= 1u && dres.out_stride_bytes == 128u &&
                  dres.all_mock_audits_passed, "oss hevc decode pass");

            /* Two-phase T6-aligned DRC upscale (1280x720 -> 1920x1080) & downscale (1920x1080 -> 1280x720) */
            dijun_vpu_oss_dec_reset(ds);
            struct dijun_vpu_oss_dec_geom g720 = { 1280u, 720u, 1280u, 720u, 0u, 0u, 0u, 0u, 8u, 1u, 4u };
            struct dijun_vpu_oss_dec_geom g1080 = { 1920u, 1080u, 1920u, 1080u, 0u, 0u, 0u, 0u, 8u, 1u, 4u };
            struct dijun_vpu_oss_dec_geom gbad = { 8194u, 64u, 8194u, 64u, 0u, 0u, 0u, 0u, 8u, 1u, 4u };
            struct dijun_vpu_oss_dec_geom gcur;
            enum dijun_vpu_oss_drc_phase ph = DIJUN_VPU_OSS_DRC_IDLE;
            uint32_t dsw = 0u;
            bool rchg = false;
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &g720, 0u, 0u, true, 0, &rchg) == 0, "DRC start 720p");
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &gbad, 0u, 0u, true, 0, &rchg) == -EINVAL, "DRC reject 8194x64");
            /* Active ref > 0 MUST fail closed before realloc! */
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &g1080, 1u, 1u, true, 0, &rchg) == -EBUSY,
                  "DRC reject active_refs=1");
            dijun_vpu_oss_dec_reset(ds);
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &g720, 0u, 0u, true, 0, &rchg) == 0, "DRC restart 720p");
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &g1080, 2u, 0u, true, 0, &rchg) == 0 && rchg,
                  "DRC upscale 720p->1080p");
            CHECK(dijun_vpu_oss_dec_get_geom(ds, &gcur, &ph, &dsw) == 0 &&
                  gcur.display_width == 1920u && gcur.display_height == 1080u &&
                  gcur.stride_bytes == 1920u && gcur.slice_height == 1080u &&
                  ph == DIJUN_VPU_OSS_DRC_RUNNING && dsw == 1u, "DRC 1080p T6 stride=1920");
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &g720, 2u, 0u, true, 0, &rchg) == 0 && rchg,
                  "DRC downscale 1080p->720p");
            CHECK(dijun_vpu_oss_dec_get_geom(ds, &gcur, &ph, &dsw) == 0 &&
                  gcur.stride_bytes == 1280u && gcur.slice_height == 720u && dsw == 2u,
                  "DRC 720p T6 stride=1280");
            /* Fault transition on alloc failure */
            CHECK(dijun_vpu_oss_dec_step_drc(ds, &g1080, 1u, 0u, false, -ENOMEM, &rchg) == -ENOMEM,
                  "DRC alloc fail returns -ENOMEM");
            CHECK(dijun_vpu_oss_dec_get_geom(ds, &gcur, &ph, &dsw) == 0 &&
                  ph == DIJUN_VPU_OSS_DRC_FAULT, "DRC entered FAULT state");
            dijun_vpu_oss_dec_close(ds);
        }

        /* Layer A hw_core direct dispatch with memfd_create (ENC=oss, DEC=oss-hevc) */
        struct dijun_vpu_hw_ctx hw;
        memset(&hw, 0, sizeof(hw));
        pthread_mutex_init(&hw.vdec_lifecycle_mu, NULL);
        pthread_mutex_init(&hw.venc_lifecycle_mu, NULL);
        hw.in_process_preflight = 1;
        hw.oss_ctx = ctx;

        struct dijun_vpu_hw_session esess;
        memset(&esess, 0, sizeof(esess));
        pthread_mutex_init(&esess.op_mu, NULL);
        pthread_mutex_init(&esess.buf_mu, NULL);
        esess.ctx = &hw;
        esess.is_encoder = 1u;
        esess.codec_type = DIJUN_VPU_CODEC_HEVC;
        esess.width = 64u; esess.height = 64u;
        esess.stride_bytes = 64u; esess.slice_height = 64u;
        esess.color_format = DIJUN_VPU_FMT_NV12;
        esess.bit_depth = 8u;
        esess.bitrate = 10000000u; esess.fps = 30u; esess.gop = 4u;
        esess.memmap_fd = -1;
        CHECK(dijun_vpu_hw_enc_init_session(&hw, &esess) == 0 &&
              esess.enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD, "hw_core enc routes to OSS_VCMD");
        int in_fd = memfd_create("p31b_in", MFD_CLOEXEC);
        int out_fd = memfd_create("p31b_out", MFD_CLOEXEC);
        CHECK(in_fd >= 0 && out_fd >= 0, "memfd_create enc");
        if (in_fd >= 0 && out_fd >= 0) {
            CHECK(ftruncate(out_fd, 65536) == 0, "ftruncate out");
            CHECK(pwrite(in_fd, in_nv12, nv12_len, 0) == (ssize_t)nv12_len, "write nv12");
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr));
            pr.width = 64u; pr.height = 64u;
            pr.in_bytes_used = (uint32_t)nv12_len;
            pr.out_capacity = 65536u;
            CHECK(dijun_vpu_hw_enc_process_frame(&esess, &pr, in_fd, out_fd, &resp) == 0 &&
                  resp.backend_used == DIJUN_VPU_BACKEND_OSS_VCMD &&
                  resp.out_bytes_written > 4u &&
                  (resp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) != 0u, "hw_core enc OSS frame pass");
            close(in_fd);
            close(out_fd);
        }
        dijun_vpu_hw_enc_release_session(&hw, &esess);
        dijun_vpu_hw_mem_close_session(&esess);
        pthread_mutex_destroy(&esess.buf_mu);
        pthread_mutex_destroy(&esess.op_mu);

        /* DEC=oss-hevc routes HEVC to OSS_VCMD, keeps AVC on stock (returns -ENODEV without stock ops) */
        cfg.dec_engine = DIJUN_VPU_DEC_SEL_OSS_HEVC;
        CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "set dec=oss-hevc");
        struct dijun_vpu_hw_session dsess;
        memset(&dsess, 0, sizeof(dsess));
        pthread_mutex_init(&dsess.op_mu, NULL);
        pthread_mutex_init(&dsess.buf_mu, NULL);
        dsess.ctx = &hw;
        dsess.codec_type = DIJUN_VPU_CODEC_AVC;
        dsess.width = 64u; dsess.height = 64u; dsess.memmap_fd = -1;
        CHECK(dijun_vpu_hw_dec_init_session(&hw, &dsess) == -ENODEV &&
              dsess.dec_engine != DIJUN_DEC_ENGINE_OSS_VCMD, "oss-hevc skips AVC");
        dsess.codec_type = DIJUN_VPU_CODEC_HEVC;
        dsess.stride_bytes = 128u; dsess.slice_height = 64u; dsess.bit_depth = 8u;
        CHECK(dijun_vpu_hw_dec_init_session(&hw, &dsess) == 0 &&
              dsess.dec_engine == DIJUN_DEC_ENGINE_OSS_VCMD, "oss-hevc takes HEVC");
        int din_fd = memfd_create("p31b_din", MFD_CLOEXEC);
        int dout_fd = memfd_create("p31b_dout", MFD_CLOEXEC);
        if (din_fd >= 0 && dout_fd >= 0) {
            CHECK(ftruncate(dout_fd, 65536) == 0, "ftruncate dout");
            CHECK(pwrite(din_fd, hevc_idr, hevc_len, 0) == (ssize_t)hevc_len, "write hevc_idr");
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr));
            pr.width = 64u; pr.height = 64u;
            pr.in_bytes_used = (uint32_t)hevc_len;
            pr.out_capacity = 65536u;
            CHECK(dijun_vpu_hw_dec_process_frame(&dsess, &pr, din_fd, dout_fd, &resp) == 0 &&
                  resp.backend_used == DIJUN_VPU_BACKEND_OSS_VCMD &&
                  resp.out_width == 64u && resp.out_height == 64u &&
                  resp.out_stride_bytes == 128u &&
                  resp.out_slice_height == 64u &&
                  resp.out_bytes_written == 12288u, "hw_core dec OSS HEVC pass");
            close(din_fd);
            close(dout_fd);
        }
        dijun_vpu_hw_dec_release_session(&hw, &dsess);
        dijun_vpu_hw_mem_close_session(&dsess);
        pthread_mutex_destroy(&dsess.buf_mu);
        pthread_mutex_destroy(&dsess.op_mu);
        pthread_mutex_destroy(&hw.venc_lifecycle_mu);
        pthread_mutex_destroy(&hw.vdec_lifecycle_mu);
    }

    /* 3d. Real OSS Still-Image JPEG & HEIF Round-Trips + Fail-Closed Checks */
    {
        uint8_t img_nv12[128u * 128u * 3u / 2u];
        uint8_t img_p010[128u * 128u * 3u];
        size_t s8 = 0u, s10 = 0u;
        CHECK(api->hevc_enc_synth(128u, 128u, XRING_VPU_HEVC_ENC_FMT_NV12, 3u, img_nv12, sizeof(img_nv12), &s8) == 0, "synth 128 nv12");
        CHECK(api->hevc_enc_synth(128u, 128u, XRING_VPU_HEVC_ENC_FMT_P010, 5u, img_p010, sizeof(img_p010), &s10) == 0, "synth 128 p010");

        struct dijun_vpu_oss_jpeg_enc_req jereq;
        struct dijun_vpu_oss_jpeg_enc_meta jemeta;
        uint8_t *jpeg = NULL;
        size_t jpeg_len = 0u;
        memset(&jereq, 0, sizeof(jereq));
        jereq.width = 128u; jereq.height = 128u; jereq.quality = 85u;
        jereq.input_fmt = DIJUN_VPU_OSS_FMT_NV12;
        jereq.write_jfif = true;
        jereq.mock_mode = true;
        CHECK(dijun_vpu_oss_jpeg_encode(ctx, img_nv12, s8, &jereq, &jpeg, &jpeg_len, &jemeta) == 0 &&
              jemeta.mock_audit_passed &&
              jemeta.dmabufs_allocated == jemeta.dmabufs_freed &&
              jpeg_len > 64u, "OSS JPEG encode pass & zero DMA leak");
        if (jpeg) {
            struct xring_vpu_jpeg_frame_info parsed;
            CHECK(api->jpeg_parse(jpeg, jpeg_len, false, &parsed) == 0 &&
                  parsed.width == 128u && parsed.height == 128u, "JPEG strict parse roundtrip");

            struct dijun_vpu_oss_jpeg_dec_req jdreq;
            struct dijun_vpu_oss_jpeg_dec_meta jdmeta;
            uint8_t *pix = NULL;
            size_t pix_len = 0u;
            memset(&jdreq, 0, sizeof(jdreq));
            jdreq.out_fmt = DIJUN_VPU_OSS_FMT_NV12;
            jdreq.stride_align = 128u;
            jdreq.mock_mode = true;
            CHECK(dijun_vpu_oss_jpeg_decode(ctx, jpeg, jpeg_len, &jdreq, &pix, &pix_len, &jdmeta) == 0 &&
                  jdmeta.mock_audit_passed && jdmeta.ystride == 128u &&
                  jdmeta.dmabufs_allocated == jdmeta.dmabufs_freed,
                  "OSS JPEG decode pass & zero DMA leak");
            dijun_vpu_oss_buffer_free(pix);
            dijun_vpu_oss_buffer_free(jpeg);
        }

        /* JPEG negative checks (Fail-Closed) */
        uint8_t *bad_out = NULL;
        size_t bad_len = 0u;
        jereq.quality = 0u;
        CHECK(dijun_vpu_oss_jpeg_encode(ctx, img_nv12, s8, &jereq, &bad_out, &bad_len, NULL) == -EINVAL &&
              bad_out == NULL, "JPEG quality=0 rejected");
        struct dijun_vpu_oss_jpeg_dec_req bad_jdr;
        memset(&bad_jdr, 0, sizeof(bad_jdr));
        bad_jdr.out_fmt = 99u;
        bad_jdr.mock_mode = true;
        CHECK(dijun_vpu_oss_jpeg_decode(ctx, (const uint8_t *)"BAD!", 4u, &bad_jdr, &bad_out, &bad_len, NULL) == -EINVAL,
              "JPEG bad out_fmt rejected");

        /* HEIF single 8-bit + 2x2 Grid 10-bit round-trip */
        struct dijun_vpu_oss_heif_enc_req hereq;
        struct dijun_vpu_oss_heif_enc_meta hemeta;
        uint8_t *heif = NULL;
        size_t heif_len = 0u;
        memset(&hereq, 0, sizeof(hereq));
        hereq.width = 128u; hereq.height = 128u; hereq.qp = 22u;
        hereq.pix_fmt = DIJUN_VPU_OSS_FMT_P010;
        hereq.hdr_mode = DIJUN_VPU_OSS_HDR_HDR10_PQ;
        hereq.tile_cols = 2u; hereq.tile_rows = 2u;
        hereq.mock_mode = true;
        CHECK(dijun_vpu_oss_heif_encode(ctx, img_p010, s10, &hereq, &heif, &heif_len, &hemeta) == 0 &&
              hemeta.tiles_encoded == 4u && hemeta.all_mock_audits_passed,
              "OSS HEIF 2x2 grid 10b encode pass");
        if (heif) {
            struct xring_vpu_heif_doc doc;
            CHECK(api->heif_parse(heif, heif_len, &doc) == 0 && doc.grid.active && doc.grid.tile_count == 4u,
                  "HEIF grid parse pass");
            struct dijun_vpu_oss_heif_dec_req hdreq;
            struct dijun_vpu_oss_heif_dec_meta hdmeta;
            uint8_t *pix = NULL;
            size_t pix_len = 0u;
            memset(&hdreq, 0, sizeof(hdreq));
            hdreq.out_fmt = DIJUN_VPU_OSS_FMT_P010;
            hdreq.mock_mode = true;
            CHECK(dijun_vpu_oss_heif_decode(ctx, heif, heif_len, &hdreq, &pix, &pix_len, &hdmeta) == 0 &&
                  hdmeta.tiles_decoded == 4u && hdmeta.out_fmt == DIJUN_VPU_OSS_FMT_P010 &&
                  hdmeta.all_mock_audits_passed && pix_len == s10,
                  "OSS HEIF 2x2 grid 10b decode pass");
            dijun_vpu_oss_buffer_free(pix);
            dijun_vpu_oss_buffer_free(heif);
        }

        hereq.rotation_ccw_deg = 45u;
        CHECK(dijun_vpu_oss_heif_encode(ctx, img_p010, s10, &hereq, &bad_out, &bad_len, NULL) == -EINVAL &&
              bad_out == NULL, "HEIF rotation=45 rejected");
    }

    /* 3e. Sanitized vpu_vendor_status.txt verification (0 host paths, 0 U+00B7) */
    CHECK(dijun_vpu_oss_write_status_file(ctx, NULL) == 0, "write vpu_vendor_status.txt");
    {
        FILE *fp = fopen(cfg.status_path, "rb");
        CHECK(fp != NULL, "open vpu_vendor_status.txt");
        if (fp) {
            char sb[2048];
            size_t n = fread(sb, 1u, sizeof(sb) - 1u, fp);
            fclose(fp);
            sb[n] = '\0';
            CHECK(strstr(sb, "enc_engine_active=oss") != NULL, "status enc active=oss");
            CHECK(strstr(sb, "dec_engine_active=oss-hevc") != NULL, "status dec active=oss-hevc");
            CHECK(strstr(sb, "still_engine_active=oss") != NULL, "status still active=oss");
            CHECK(strstr(sb, "oss_lib_loaded=1") != NULL, "status lib loaded=1");
            CHECK(strstr(sb, "enc_low_qp_frames=") != NULL &&
                  strstr(sb, "enc_low_qp_frames=0\n") == NULL, "status proves low QP frames > 0");
            CHECK(strstr(sb, "dec_drc_switches=2\n") != NULL, "status records 2 DRC switches");
            CHECK(strstr(sb, "still_jpeg_enc_ok=1\n") != NULL, "status jpeg_enc_ok=1");
            CHECK(strstr(sb, "still_heif_enc_ok=1\n") != NULL, "status heif_enc_ok=1");
            CHECK(strstr(sb, "/home/") == NULL, "status zero /home/ leak");
            CHECK(strstr(sb, "\xc2\xb7") == NULL, "status zero U+00B7");
        }
    }

    dijun_vpu_oss_ctx_destroy(ctx);
    CHECK(count_open_fds() == fd0, "test_3 fd_delta == 0");
}

struct mt_shared {
    dijun_vpu_oss_ctx_t    *ctx;
    const struct synth_api *api;
    const char             *oss_so;
    const char             *conf_path;
    const uint8_t          *in_nv12;
    size_t                  nv12_len;
    const uint8_t          *hevc_idr;
    size_t                  hevc_len;
    atomic_int              errors;
};

static void *mt_worker_cfg(void *arg)
{
    struct mt_shared *sh = (struct mt_shared *)arg;
    const char *decs[4] = { "stock", "oss", "oss-h264", "oss-hevc" };
    for (int i = 0; i < 40; i++) {
        struct dijun_vpu_engine_config c = dijun_vpu_engine_config_default();
        c.enc_engine = (i & 1) ? DIJUN_VPU_ENC_SEL_OSS : DIJUN_VPU_ENC_SEL_STOCK;
        c.dec_engine = (enum dijun_vpu_dec_engine_sel)(i & 3);
        c.still_engine = (i & 1) ? DIJUN_VPU_STILL_SEL_OSS : DIJUN_VPU_STILL_SEL_STOCK;
        snprintf(c.oss_lib_path, sizeof(c.oss_lib_path), "%s", sh->oss_so);
        snprintf(c.status_path, sizeof(c.status_path), "%s.status", sh->conf_path);
        (void)decs[i & 3];
        if (dijun_vpu_oss_ctx_set_config(sh->ctx, &c) != 0) atomic_fetch_add(&sh->errors, 1);
        struct dijun_vpu_oss_telemetry tel;
        if (dijun_vpu_oss_ctx_get_telemetry(sh->ctx, &tel) != 0) atomic_fetch_add(&sh->errors, 1);
        char sb[2048];
        if (dijun_vpu_oss_format_status(&tel, sb, sizeof(sb), NULL) != 0) atomic_fetch_add(&sh->errors, 1);
    }
    return NULL;
}

static void *mt_worker_enc(void *arg)
{
    struct mt_shared *sh = (struct mt_shared *)arg;
    for (int i = 0; i < 6; i++) {
        struct dijun_vpu_oss_enc_cfg ec;
        memset(&ec, 0, sizeof(ec));
        ec.codec_type = (i & 1) ? DIJUN_VPU_OSS_CODEC_HEVC : DIJUN_VPU_OSS_CODEC_AVC;
        ec.pix_fmt = DIJUN_VPU_OSS_FMT_NV12;
        ec.hdr_mode = DIJUN_VPU_OSS_HDR_SDR_BT709;
        ec.width = 64u; ec.height = 64u;
        ec.target_bitrate_bps = 10000000u;
        ec.fps_num = 30u; ec.fps_den = 1u; ec.gop_size = 4u;
        ec.rc_mode = DIJUN_VPU_OSS_RC_CBR;
        ec.qp_min = 10u; ec.qp_max = 46u; ec.init_qp = 18u;
        ec.mock_mode = true;
        dijun_vpu_oss_enc_session_t *es = NULL;
        if (dijun_vpu_oss_enc_open(sh->ctx, &ec, &es) != 0 || !es) {
            atomic_fetch_add(&sh->errors, 1);
            continue;
        }
        struct dijun_vpu_oss_enc_pkt pkt;
        if (dijun_vpu_oss_enc_encode(es, sh->in_nv12, sh->nv12_len, (uint64_t)i * 33333u, false, 0u, &pkt) != 0) {
            atomic_fetch_add(&sh->errors, 1);
        } else {
            dijun_vpu_oss_enc_pkt_free_ctx(sh->ctx, &pkt);
        }
        dijun_vpu_oss_enc_close(es);
    }
    return NULL;
}

static void *mt_worker_dec(void *arg)
{
    struct mt_shared *sh = (struct mt_shared *)arg;
    for (int i = 0; i < 6; i++) {
        struct dijun_vpu_oss_dec_cfg dc;
        memset(&dc, 0, sizeof(dc));
        dc.codec_type = DIJUN_VPU_OSS_CODEC_HEVC;
        dc.width = 64u; dc.height = 64u;
        dc.pp0_stride_align = 128u;
        dc.enable_drc = true;
        dc.mock_mode = true;
        dijun_vpu_oss_dec_session_t *ds = NULL;
        if (dijun_vpu_oss_dec_open(sh->ctx, &dc, &ds) != 0 || !ds) {
            atomic_fetch_add(&sh->errors, 1);
            continue;
        }
        struct dijun_vpu_oss_dec_result dr;
        if (dijun_vpu_oss_dec_decode_stream(ds, sh->hevc_idr, sh->hevc_len, NULL, NULL, &dr) != 0) {
            atomic_fetch_add(&sh->errors, 1);
        }
        struct dijun_vpu_oss_dec_geom g2 = { 1280u, 720u, 1280u, 720u, 0u, 0u, 0u, 0u, 8u, 1u, 4u };
        bool rchg = false;
        (void)dijun_vpu_oss_dec_step_drc(ds, &g2, 1u, 0u, true, 0, &rchg);
        dijun_vpu_oss_dec_close(ds);
    }
    return NULL;
}

static void *mt_worker_still(void *arg)
{
    struct mt_shared *sh = (struct mt_shared *)arg;
    for (int i = 0; i < 5; i++) {
        struct dijun_vpu_oss_jpeg_enc_req req;
        memset(&req, 0, sizeof(req));
        req.width = 64u; req.height = 64u; req.quality = 80u;
        req.input_fmt = DIJUN_VPU_OSS_FMT_NV12;
        req.write_jfif = true;
        req.mock_mode = true;
        uint8_t *jpg = NULL;
        size_t jlen = 0u;
        if (dijun_vpu_oss_jpeg_encode(sh->ctx, sh->in_nv12, sh->nv12_len, &req, &jpg, &jlen, NULL) != 0 || !jpg) {
            atomic_fetch_add(&sh->errors, 1);
            continue;
        }
        struct dijun_vpu_oss_jpeg_dec_req dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.out_fmt = DIJUN_VPU_OSS_FMT_NV12;
        dreq.mock_mode = true;
        uint8_t *pix = NULL;
        size_t plen = 0u;
        if (dijun_vpu_oss_jpeg_decode(sh->ctx, jpg, jlen, &dreq, &pix, &plen, NULL) != 0) {
            atomic_fetch_add(&sh->errors, 1);
        }
        dijun_vpu_oss_buffer_free(pix);
        dijun_vpu_oss_buffer_free(jpg);
    }
    return NULL;
}

static void test_4_multithread_concurrency(const char *oss_so,
                                           const struct synth_api *api,
                                           const char *work_dir)
{
    int fd0 = count_open_fds();
    uint8_t in_nv12[64u * 64u * 3u / 2u];
    uint8_t hevc_idr[16384];
    size_t nv12_len = 0u, hevc_len = 0u;
    CHECK(api->h264_enc_synth(64u, 64u, 19u, in_nv12, sizeof(in_nv12), &nv12_len) == 0, "mt synth nv12");
    CHECK(api->hevc_dec_synth(64u, 64u, false, hevc_idr, sizeof(hevc_idr), &hevc_len) == 0, "mt synth hevc");

    struct dijun_vpu_engine_config cfg = dijun_vpu_engine_config_default();
    cfg.enc_engine = DIJUN_VPU_ENC_SEL_OSS;
    cfg.dec_engine = DIJUN_VPU_DEC_SEL_OSS;
    cfg.still_engine = DIJUN_VPU_STILL_SEL_OSS;
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", oss_so);

    dijun_vpu_oss_ctx_t *ctx = NULL;
    CHECK(dijun_vpu_oss_ctx_create(&cfg, &ctx) == 0 && ctx != NULL, "mt ctx create");
    CHECK(dijun_vpu_oss_ctx_ensure_loaded(ctx) == 0, "mt preload");

    char conf_p[256];
    snprintf(conf_p, sizeof(conf_p), "%s/mt.conf", work_dir);
    struct mt_shared sh;
    memset(&sh, 0, sizeof(sh));
    sh.ctx = ctx;
    sh.api = api;
    sh.oss_so = oss_so;
    sh.conf_path = conf_p;
    sh.in_nv12 = in_nv12;
    sh.nv12_len = nv12_len;
    sh.hevc_idr = hevc_idr;
    sh.hevc_len = hevc_len;
    atomic_init(&sh.errors, 0);

    pthread_t th[8];
    CHECK(pthread_create(&th[0], NULL, mt_worker_cfg, &sh) == 0, "create thr 0");
    CHECK(pthread_create(&th[1], NULL, mt_worker_cfg, &sh) == 0, "create thr 1");
    CHECK(pthread_create(&th[2], NULL, mt_worker_enc, &sh) == 0, "create thr 2");
    CHECK(pthread_create(&th[3], NULL, mt_worker_enc, &sh) == 0, "create thr 3");
    CHECK(pthread_create(&th[4], NULL, mt_worker_dec, &sh) == 0, "create thr 4");
    CHECK(pthread_create(&th[5], NULL, mt_worker_dec, &sh) == 0, "create thr 5");
    CHECK(pthread_create(&th[6], NULL, mt_worker_still, &sh) == 0, "create thr 6");
    CHECK(pthread_create(&th[7], NULL, mt_worker_still, &sh) == 0, "create thr 7");
    for (int i = 0; i < 8; i++) pthread_join(th[i], NULL);

    CHECK(atomic_load(&sh.errors) == 0, "8-thread concurrency 0 errors");
    dijun_vpu_oss_ctx_destroy(ctx);
    CHECK(count_open_fds() == fd0, "test_4 fd_delta == 0");
}

struct spy_snapshot {
    uint32_t open_calls;
    uint32_t last_open_pix_fmt;
    uint32_t last_open_hdr_mode;
    uint32_t last_open_width;
    uint32_t last_open_height;
    uint32_t enc_calls;
    uint32_t last_enc_force_idr;
    size_t   last_enc_in_len;
    size_t   last_enc_poison_a5;
    size_t   last_enc_low6_nz;
    uint16_t last_enc_y0_u16;
    uint16_t last_enc_u0_u16;
    uint16_t last_enc_v0_u16;
    uint8_t  last_enc_y0_u8;
    uint8_t  last_enc_u0_u8;
    uint8_t  last_enc_v0_u8;
    uint32_t reconfig_calls;
    uint32_t pkt_free_calls;
};

struct r1_bw {
    uint8_t *buf;
    size_t   cap;
    size_t   bits;
};

static void r1_bw_put(struct r1_bw *bw, uint32_t val, uint32_t nbits)
{
    for (int i = (int)nbits - 1; i >= 0; i--) {
        size_t bpos = bw->bits >> 3;
        if (bpos < bw->cap) {
            if ((bw->bits & 7u) == 0u) bw->buf[bpos] = 0u;
            if ((val >> i) & 1u) bw->buf[bpos] |= (uint8_t)(1u << (7u - (bw->bits & 7u)));
        }
        bw->bits++;
    }
}

static void r1_bw_ue(struct r1_bw *bw, uint32_t v)
{
    uint32_t code = v + 1u;
    uint32_t len = 0u;
    for (uint32_t t = code; t > 0u; t >>= 1) len++;
    for (uint32_t z = 0u; z + 1u < len; z++) r1_bw_put(bw, 0u, 1u);
    r1_bw_put(bw, code, len);
}

static size_t r1_patch_h264_sps_crop_854x480(const uint8_t *src, size_t src_len,
                                              uint8_t *dst, size_t dst_cap)
{
    /* Locate end of NAL #0 (SPS) in synth output from 864x480 */
    if (src_len < 10u || src[0] != 0u || src[1] != 0u || src[2] != 0u || src[3] != 1u) return 0u;
    size_t next_sc = 0u;
    for (size_t i = 4u; i + 4u <= src_len; i++) {
        if (src[i] == 0u && src[i + 1u] == 0u && src[i + 2u] == 0u && src[i + 3u] == 1u) {
            next_sc = i;
            break;
        }
    }
    if (next_sc == 0u) return 0u;

    uint8_t rbsp[64];
    memset(rbsp, 0, sizeof(rbsp));
    struct r1_bw bw = { rbsp, sizeof(rbsp), 0u };
    r1_bw_put(&bw, 66u, 8u);     /* Baseline */
    r1_bw_put(&bw, 0xC0u, 8u);   /* constraint flags */
    r1_bw_put(&bw, 31u, 8u);     /* level 3.1 */
    r1_bw_ue(&bw, 0u);           /* sps_id */
    r1_bw_ue(&bw, 0u);           /* log2_max_frame_num_minus4 */
    r1_bw_ue(&bw, 2u);           /* poc_type = 2 */
    r1_bw_ue(&bw, 1u);           /* max_num_ref_frames = 1 */
    r1_bw_put(&bw, 0u, 1u);      /* gaps_in_frame_num_allowed */
    r1_bw_ue(&bw, 53u);          /* 54 MBs = 864 */
    r1_bw_ue(&bw, 29u);          /* 30 MBs = 480 */
    r1_bw_put(&bw, 1u, 1u);      /* frame_mbs_only */
    r1_bw_put(&bw, 1u, 1u);      /* direct_8x8_inference */
    r1_bw_put(&bw, 1u, 1u);      /* frame_cropping_flag = 1 */
    r1_bw_ue(&bw, 0u);           /* crop_left */
    r1_bw_ue(&bw, 5u);           /* crop_right = 5 -> 864 - 10 = 854 */
    r1_bw_ue(&bw, 0u);           /* crop_top */
    r1_bw_ue(&bw, 0u);           /* crop_bottom */
    r1_bw_put(&bw, 0u, 1u);      /* vui_present = 0 */
    r1_bw_put(&bw, 1u, 1u);      /* rbsp_stop_one_bit */
    while (bw.bits & 7u) r1_bw_put(&bw, 0u, 1u);
    size_t rlen = bw.bits >> 3;

    size_t pos = 0u;
    if (pos + 5u > dst_cap) return 0u;
    dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 1u;
    dst[pos++] = 0x67u;
    uint32_t z = 0u;
    for (size_t i = 0u; i < rlen; i++) {
        uint8_t b = rbsp[i];
        if (z >= 2u && b <= 3u) {
            if (pos >= dst_cap) return 0u;
            dst[pos++] = 0x03u;
            z = 0u;
        }
        if (pos >= dst_cap) return 0u;
        dst[pos++] = b;
        z = (b == 0u) ? (z + 1u) : 0u;
    }
    size_t tail_len = src_len - next_sc;
    if (pos + tail_len > dst_cap) return 0u;
    memcpy(dst + pos, src + next_sc, tail_len);
    return pos + tail_len;
}

static size_t r1_find_h264_nal_end(const uint8_t *buf, size_t len, size_t start)
{
    for (size_t i = start + 4u; i + 4u <= len; i++) {
        if (buf[i] == 0u && buf[i + 1u] == 0u && buf[i + 2u] == 0u && buf[i + 3u] == 1u) {
            return i;
        }
    }
    return len;
}

static void r1_run_enc_case(struct dijun_vpu_hw_ctx *hw,
                            void (*spy_reset)(void),
                            void (*spy_get)(struct spy_snapshot *),
                            uint32_t codec, uint32_t fmt, uint32_t bd,
                            uint32_t create_flags,
                            const uint8_t *in_buf, size_t in_len,
                            uint32_t exp_open_fmt, uint32_t exp_hdr_mode,
                            const struct spy_snapshot *exp_pix,
                            bool check_p010, bool check_vivid_out,
                            const char *label)
{
    spy_reset();
    struct dijun_vpu_hw_session es;
    memset(&es, 0, sizeof(es));
    pthread_mutex_init(&es.op_mu, NULL);
    pthread_mutex_init(&es.buf_mu, NULL);
    es.ctx = hw;
    es.is_encoder = 1u;
    es.codec_type = codec;
    es.color_format = fmt;
    es.bit_depth = bd;
    es.create_flags = create_flags;
    es.width = 64u; es.height = 64u;
    es.stride_bytes = (bd == 10u) ? 128u : 64u;
    es.slice_height = 64u;
    es.bitrate = 12000000u; es.fps = 30u; es.gop = 4u;
    es.memmap_fd = -1;

    CHECK(dijun_vpu_hw_enc_init_session(hw, &es) == 0 &&
          es.enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD, label);
    int in_fd = memfd_create("r1_ein", MFD_CLOEXEC);
    int out_fd = memfd_create("r1_eout", MFD_CLOEXEC);
    CHECK(in_fd >= 0 && out_fd >= 0, "r1 memfd enc");
    if (in_fd >= 0 && out_fd >= 0 && es.oss_enc) {
        CHECK(ftruncate(out_fd, 65536) == 0, "r1 ftruncate eout");
        CHECK(pwrite(in_fd, in_buf, in_len, 0) == (ssize_t)in_len, "r1 write ein");
        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 resp;
        memset(&pr, 0, sizeof(pr));
        pr.width = 64u; pr.height = 64u;
        pr.in_bytes_used = (uint32_t)in_len;
        pr.out_capacity = 65536u;
        CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == 0 &&
              resp.backend_used == DIJUN_VPU_BACKEND_OSS_VCMD &&
              resp.out_bytes_written > 4u, label);
        struct spy_snapshot sn;
        spy_get(&sn);
        CHECK(sn.last_open_pix_fmt == exp_open_fmt, "spy canonical open pix_fmt");
        CHECK(sn.last_open_hdr_mode == exp_hdr_mode, "spy open hdr_mode");
        CHECK(sn.last_enc_in_len == in_len, "spy exact input len");
        CHECK(sn.last_enc_poison_a5 == 0u, "spy zero 0xA5 uninit bytes");
        CHECK(sn.pkt_free_calls >= 1u, "spy real xring_vpu_enc_packet_free called");
        if (check_p010) {
            CHECK(sn.last_enc_low6_nz == 0u, "spy P010 low6 == 0");
            CHECK(sn.last_enc_y0_u16 == exp_pix->last_enc_y0_u16 &&
                  sn.last_enc_u0_u16 == exp_pix->last_enc_u0_u16 &&
                  sn.last_enc_v0_u16 == exp_pix->last_enc_v0_u16,
                  "spy P010 10-bit Y & single UV swap exact");
        } else {
            CHECK(sn.last_enc_y0_u8 == exp_pix->last_enc_y0_u8 &&
                  sn.last_enc_u0_u8 == exp_pix->last_enc_u0_u8 &&
                  sn.last_enc_v0_u8 == exp_pix->last_enc_v0_u8,
                  "spy NV12 Y & single UV swap exact");
        }
        if (check_vivid_out) {
            CHECK((resp.out_flags & DIJUN_VPU_FLAG_HDR_VIVID) != 0u &&
                  ((resp.out_flags & (DIJUN_VPU_FLAG_HDR_PQ | DIJUN_VPU_FLAG_HDR_HLG)) != 0u),
                  "resp out_flags carries HDR + HDR_VIVID");
        }
        close(in_fd);
        close(out_fd);
    }
    dijun_vpu_hw_enc_release_session(hw, &es);
    dijun_vpu_hw_mem_close_session(&es);
    pthread_mutex_destroy(&es.buf_mu);
    pthread_mutex_destroy(&es.op_mu);
}

static void test_5_r1_audit_regressions(const char *oss_so,
                                        const char *spy_so,
                                        const char *bad_abi_so,
                                        const struct synth_api *api,
                                        const char *work_dir)
{
    int fd0 = count_open_fds();
    void *spy_dl = dlopen(spy_so, RTLD_NOW | RTLD_LOCAL);
    CHECK(spy_dl != NULL, "dlopen real-forwarding spy_so");
    if (!spy_dl) return;
    void (*spy_reset)(void) = NULL;
    void (*spy_get)(struct spy_snapshot *) = NULL;
    void (*spy_reconfig_err)(int) = NULL;
    void (*spy_override_qp)(int, uint8_t) = NULL;
    {
        void *p;
        p = dlsym(spy_dl, "spy_reset"); memcpy(&spy_reset, &p, sizeof(p));
        p = dlsym(spy_dl, "spy_get_state"); memcpy(&spy_get, &p, sizeof(p));
        p = dlsym(spy_dl, "spy_set_reconfig_err"); memcpy(&spy_reconfig_err, &p, sizeof(p));
        p = dlsym(spy_dl, "spy_set_override_qp"); memcpy(&spy_override_qp, &p, sizeof(p));
    }
    CHECK(spy_reset && spy_get && spy_reconfig_err && spy_override_qp, "spy control syms loaded");

    /* P0-1 direct packer check: P010 & P010_VU, 0xA5 poison, dirty low6, 10-bit MSB preserved */
    {
        const uint32_t w = 64u, h = 64u;
        const size_t bytes = (size_t)w * 2u * (size_t)h * 3u / 2u;
        uint8_t src_p010[64u * 64u * 3u], dst_p010[64u * 64u * 3u];
        for (size_t i = 0u; i < bytes; i += 2u) {
            uint16_t v = (i < w * 2u * h) ? 0x9240u | 0x003Fu /* 10-bit Y=0x249, dirty low6 */
                       : (((i - w * 2u * h) & 2u) == 0u ? (0x2200u | 0x002Au) : (0xDD00u | 0x0015u));
            src_p010[i] = (uint8_t)(v & 0xFFu);
            src_p010[i + 1u] = (uint8_t)(v >> 8);
        }
        memset(dst_p010, 0xA5, sizeof(dst_p010));
        CHECK(dijun_vpu_normalize_p010_to_p010(src_p010, bytes, w, h, w * 2u, h, 0, dst_p010, NULL) == 0,
              "normalize_p010_to_p010 P010");
        size_t a5_cnt = 0u, l6_nz = 0u;
        for (size_t i = 0u; i < bytes; i++) if (dst_p010[i] == 0xA5u) a5_cnt++;
        for (size_t i = 0u; i < bytes; i += 2u) {
            uint16_t v = (uint16_t)dst_p010[i] | ((uint16_t)dst_p010[i + 1u] << 8);
            if ((v & 0x003Fu) != 0u) l6_nz++;
        }
        uint16_t y0 = (uint16_t)dst_p010[0] | ((uint16_t)dst_p010[1] << 8);
        uint16_t u0 = (uint16_t)dst_p010[w * 2u * h] | ((uint16_t)dst_p010[w * 2u * h + 1u] << 8);
        uint16_t v0 = (uint16_t)dst_p010[w * 2u * h + 2u] | ((uint16_t)dst_p010[w * 2u * h + 3u] << 8);
        CHECK(a5_cnt == 0u && l6_nz == 0u && y0 == 0x9240u && u0 == 0x2200u && v0 == 0xDD00u,
              "P010 full write + 10-bit preserved + low6==0");

        /* P010_VU -> canonical P010 swaps U/V once */
        memset(dst_p010, 0xA5, sizeof(dst_p010));
        CHECK(dijun_vpu_normalize_p010_to_p010(src_p010, bytes, w, h, w * 2u, h, 1, dst_p010, NULL) == 0,
              "normalize_p010_to_p010 P010_VU");
        u0 = (uint16_t)dst_p010[w * 2u * h] | ((uint16_t)dst_p010[w * 2u * h + 1u] << 8);
        v0 = (uint16_t)dst_p010[w * 2u * h + 2u] | ((uint16_t)dst_p010[w * 2u * h + 3u] << 8);
        CHECK(u0 == 0xDD00u && v0 == 0x2200u, "P010_VU swapped once to P010");
    }

    /* Setup context pointing to spy_so and a fresh auto_prod_status.txt (NEVER written manually!) */
    char auto_status[256];
    snprintf(auto_status, sizeof(auto_status), "%s/auto_prod_status.txt", work_dir);
    (void)unlink(auto_status);
    struct dijun_vpu_engine_config cfg = dijun_vpu_engine_config_default();
    cfg.enc_engine = DIJUN_VPU_ENC_SEL_OSS;
    cfg.dec_engine = DIJUN_VPU_DEC_SEL_OSS;
    cfg.still_engine = DIJUN_VPU_STILL_SEL_OSS;
    cfg.fallback_stock = 1u;
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", spy_so);
    snprintf(cfg.status_path, sizeof(cfg.status_path), "%s", auto_status);

    dijun_vpu_oss_ctx_t *ctx = NULL;
    CHECK(dijun_vpu_oss_ctx_create(&cfg, &ctx) == 0 && ctx != NULL, "r1 ctx create");
    struct dijun_vpu_hw_ctx hw;
    memset(&hw, 0, sizeof(hw));
    pthread_mutex_init(&hw.vdec_lifecycle_mu, NULL);
    pthread_mutex_init(&hw.venc_lifecycle_mu, NULL);
    hw.in_process_preflight = 1;
    hw.oss_ctx = ctx;

    /* P1-4: pure OSS probe reports DIJUN_VPU_BACKEND_OSS_VCMD and real caps */
    {
        struct dijun_vpu_probe_resp_v2 prb;
        hw.fuses_probed = 1;
        CHECK(dijun_vpu_hw_probe(&hw, &prb) == 0 &&
              prb.base.backend_flags == DIJUN_VPU_BACKEND_OSS_VCMD &&
              (prb.enc_caps_mask & (DIJUN_VPU_CAP_ENC_H264 | DIJUN_VPU_CAP_ENC_HEVC |
                                    DIJUN_VPU_CAP_ENC_10BIT_P010 | DIJUN_VPU_CAP_ENC_VBR)) ==
                  (DIJUN_VPU_CAP_ENC_H264 | DIJUN_VPU_CAP_ENC_HEVC |
                   DIJUN_VPU_CAP_ENC_10BIT_P010 | DIJUN_VPU_CAP_ENC_VBR) &&
              (prb.dec_caps_mask & (DIJUN_VPU_CAP_DEC_H264 | DIJUN_VPU_CAP_DEC_HEVC |
                                    DIJUN_VPU_CAP_DEC_10BIT_P010)) ==
                  (DIJUN_VPU_CAP_DEC_H264 | DIJUN_VPU_CAP_DEC_HEVC |
                   DIJUN_VPU_CAP_DEC_10BIT_P010) &&
              strstr(prb.base.backend_desc, "oss_vcmd=1") != NULL,
              "P1-4 pure OSS probe reports OSS_VCMD and caps");
    }

    /* P0-1 end-to-end through hw_core + spy_so + real libxring_vpu_vcmd.so */
    uint8_t p010_uv[64u * 64u * 3u], nv21_vu[64u * 64u * 3u / 2u];
    for (size_t i = 0u; i < sizeof(p010_uv); i += 2u) {
        uint16_t v = (i < 64u * 2u * 64u) ? (0x84C0u | 0x001Fu)
                   : (((i - 64u * 2u * 64u) & 2u) == 0u ? (0x2200u | 0x0011u) : (0xDD00u | 0x0022u));
        p010_uv[i] = (uint8_t)(v & 0xFFu);
        p010_uv[i + 1u] = (uint8_t)(v >> 8);
    }
    for (size_t i = 0u; i < 64u * 64u; i++) nv21_vu[i] = 0x70u;
    for (size_t i = 64u * 64u; i < sizeof(nv21_vu); i += 2u) {
        nv21_vu[i] = 0x22u;      /* V */
        nv21_vu[i + 1u] = 0xDDu; /* U */
    }
    struct spy_snapshot exp10 = { 0 }; exp10.last_enc_y0_u16 = 0x84C0u; exp10.last_enc_u0_u16 = 0x2200u; exp10.last_enc_v0_u16 = 0xDD00u;
    struct spy_snapshot exp10vu = { 0 }; exp10vu.last_enc_y0_u16 = 0x84C0u; exp10vu.last_enc_u0_u16 = 0xDD00u; exp10vu.last_enc_v0_u16 = 0x2200u;
    struct spy_snapshot exp8vu = { 0 }; exp8vu.last_enc_y0_u8 = 0x70u; exp8vu.last_enc_u0_u8 = 0xDDu; exp8vu.last_enc_v0_u8 = 0x22u;

    r1_run_enc_case(&hw, spy_reset, spy_get, DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                    DIJUN_VPU_FLAG_HDR_PQ | DIJUN_VPU_FLAG_HDR_VIVID,
                    p010_uv, sizeof(p010_uv), XRING_VPU_HEVC_ENC_FMT_P010,
                    DIJUN_VPU_OSS_HDR_VIVID_PQ, &exp10, true, true, "P0-1/P1-2 HEVC P010 VIVID_PQ");
    r1_run_enc_case(&hw, spy_reset, spy_get, DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010_VU, 10u,
                    DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_VIVID,
                    p010_uv, sizeof(p010_uv), XRING_VPU_HEVC_ENC_FMT_P010,
                    DIJUN_VPU_OSS_HDR_VIVID_HLG, &exp10vu, true, true, "P0-1/P1-2 HEVC P010_VU VIVID_HLG");
    r1_run_enc_case(&hw, spy_reset, spy_get, DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_NV21, 8u,
                    0u, nv21_vu, sizeof(nv21_vu), XRING_VPU_HEVC_ENC_FMT_NV12,
                    DIJUN_VPU_OSS_HDR_SDR_BT709, &exp8vu, false, false, "P0-1 HEVC NV21 single swap");
    r1_run_enc_case(&hw, spy_reset, spy_get, DIJUN_VPU_CODEC_AVC, DIJUN_VPU_FMT_NV21, 8u,
                    0u, nv21_vu, sizeof(nv21_vu), XRING_VPU_HEVC_ENC_FMT_NV12,
                    DIJUN_VPU_OSS_HDR_SDR_BT709, &exp8vu, false, false, "P0-1 H.264 NV21 succeeds via single swap");

    /* P0-2 overflow & mismatch + P1-2 empty EOS / reconfig fail / flush force_idr + P1-3 QP=0 sentinel */
    {
        spy_reset();
        struct dijun_vpu_hw_session es;
        memset(&es, 0, sizeof(es));
        pthread_mutex_init(&es.op_mu, NULL);
        pthread_mutex_init(&es.buf_mu, NULL);
        es.ctx = &hw; es.is_encoder = 1u; es.codec_type = DIJUN_VPU_CODEC_AVC;
        es.color_format = DIJUN_VPU_FMT_NV12; es.bit_depth = 8u;
        es.width = 64u; es.height = 64u; es.stride_bytes = 64u; es.slice_height = 64u;
        es.bitrate = 8000000u; es.fps = 30u; es.gop = 4u; es.memmap_fd = -1;
        CHECK(dijun_vpu_hw_enc_init_session(&hw, &es) == 0, "P0-2/P1-2 init enc");

        int in_fd = memfd_create("r1_ov_in", MFD_CLOEXEC);
        int out_fd = memfd_create("r1_ov_out", MFD_CLOEXEC);
        CHECK(in_fd >= 0 && out_fd >= 0, "r1 ov memfd");
        if (in_fd >= 0 && out_fd >= 0) {
            CHECK(ftruncate(out_fd, 65536) == 0, "r1 ov fout");
            CHECK(pwrite(in_fd, nv21_vu, sizeof(nv21_vu), 0) == (ssize_t)sizeof(nv21_vu), "r1 ov win");
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;

            /* P0-2: 64-bit multiplication wraparound dimensions (0x99082510 x 0x8ec011d8) */
            memset(&pr, 0, sizeof(pr));
            pr.width = 0x99082510u; pr.height = 0x8ec011d8u;
            pr.in_bytes_used = 64u; pr.out_capacity = 65536u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == -EINVAL,
                  "P0-2 overflow dims rejected -EINVAL without crash");
            pr.width = 128u; pr.height = 64u; pr.in_bytes_used = (uint32_t)sizeof(nv21_vu);
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == -EINVAL,
                  "P0-2 mismatched dims rejected -EINVAL");
            pr.width = 64u; pr.height = 64u; pr.in_offset = 0xFFFFFF00u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == -EINVAL,
                  "P0-2 huge in_offset rejected -EINVAL");
            pr.in_offset = 0u; pr.in_bytes_used = 16u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == -EINVAL,
                  "P0-2 short in_bytes_used rejected -EINVAL");
            pr.in_bytes_used = (uint32_t)sizeof(nv21_vu);
            pr.reserved = 0x80000000u | ((uint32_t)DIJUN_VPU_FMT_I420 << 24) | 64u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == -ENOTSUP,
                  "P0-1 I420 rejected -ENOTSUP");
            pr.reserved = 0x80000000u | ((uint32_t)DIJUN_VPU_FMT_P010 << 24) | 128u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == -EINVAL,
                  "P0-1 P010 on 8-bit session rejected -EINVAL");

            /* P1-2: empty EOS reports DIJUN_VPU_BACKEND_OSS_VCMD */
            memset(&pr, 0, sizeof(pr));
            pr.width = 64u; pr.height = 64u; pr.flags = DIJUN_VPU_FLAG_EOS; pr.in_bytes_used = 0u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, -1, -1, &resp) == 0 &&
                  resp.backend_used == DIJUN_VPU_BACKEND_OSS_VCMD &&
                  (resp.out_flags & DIJUN_VPU_FLAG_EOS) != 0u,
                  "P1-2 empty EOS reports OSS_VCMD");

            /* P1-2: failed reconfigure_rc does NOT overwrite sess->bitrate/fps */
            spy_reconfig_err(-EINVAL);
            memset(&pr, 0, sizeof(pr));
            pr.width = 64u; pr.height = 64u; pr.in_bytes_used = (uint32_t)sizeof(nv21_vu);
            pr.out_capacity = 65536u; pr.target_bitrate = 5000000u; pr.target_fps = 60u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == 0 &&
                  es.bitrate == 8000000u && es.fps == 30u,
                  "P1-2 failed reconfigure_rc preserves bitrate/fps");

            /* P1-2: flush sets hw_force_next_idr -> consumed & cleared on next OSS frame */
            dijun_vpu_hw_enc_flush(&es);
            CHECK(es.hw_force_next_idr == 1, "flush sets hw_force_next_idr");
            spy_override_qp(1, 0u); /* Also test P1-3 QP=0 sentinel on frame 0 */
            memset(&pr, 0, sizeof(pr));
            pr.width = 64u; pr.height = 64u; pr.in_bytes_used = (uint32_t)sizeof(nv21_vu);
            pr.out_capacity = 65536u;
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == 0 &&
                  es.hw_force_next_idr == 0,
                  "P1-2 hw_force_next_idr consumed & cleared");
            struct spy_snapshot sn;
            spy_get(&sn);
            CHECK(sn.last_enc_force_idr == 1u, "spy saw force_idr==1 after flush");

            /* Frame 1 with QP=20 MUST NOT overwrite tel.enc_min_qp==0 (P1-3) */
            spy_override_qp(1, 20u);
            CHECK(dijun_vpu_hw_enc_process_frame(&es, &pr, in_fd, out_fd, &resp) == 0, "QP=20 frame");
            struct dijun_vpu_oss_telemetry tel;
            CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &tel) == 0 && tel.enc_min_qp == 0u,
                  "P1-3 enc_min_qp preserves valid QP=0");
            close(in_fd);
            close(out_fd);
        }
        dijun_vpu_hw_enc_release_session(&hw, &es);
        dijun_vpu_hw_mem_close_session(&es);
        pthread_mutex_destroy(&es.buf_mu);
        pthread_mutex_destroy(&es.op_mu);
    }

    /* P1-1: auto_prod_status.txt written by production lifecycle without manual call! */
    {
        FILE *fp = fopen(auto_status, "rb");
        CHECK(fp != NULL, "P1-1 production path auto-wrote status file");
        if (fp) {
            char buf[2048];
            size_t n = fread(buf, 1u, sizeof(buf) - 1u, fp);
            fclose(fp);
            buf[n] = '\0';
            CHECK(strstr(buf, "enc_engine_active=oss") != NULL &&
                  strstr(buf, "/home/") == NULL,
                  "P1-1 auto status contains enc_engine_active=oss and 0 /home/");
        }
    }

    /* P0-3 (192x128 & 854x480 strided output honesty) + P0-4 (ext_pool / split CSD / avcC / P-slice / multi-frame) */
    {
        /* P0-4A: ext_pool_mode=1 rejects at init time */
        struct dijun_vpu_hw_session ds;
        memset(&ds, 0, sizeof(ds));
        pthread_mutex_init(&ds.op_mu, NULL);
        pthread_mutex_init(&ds.buf_mu, NULL);
        ds.ctx = &hw; ds.codec_type = DIJUN_VPU_CODEC_AVC;
        ds.width = 192u; ds.height = 128u; ds.ext_pool_mode = 1; ds.memmap_fd = -1;
        struct dijun_vpu_oss_telemetry t0, t1, t2;
        CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &t0) == 0, "tel before ext_pool");
        CHECK(dijun_vpu_hw_dec_init_session(&hw, &ds) == -ENODEV &&
              ds.dec_engine != DIJUN_DEC_ENGINE_OSS_VCMD,
              "P0-4 ext_pool fallback_stock=1 falls back at init");
        CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &t1) == 0 &&
              t1.fallback_count == t0.fallback_count + 1u,
              "P0-4 ext_pool fallback increments fallback_count by 1");
        cfg.fallback_stock = 0u;
        CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "set fallback=0 for ext_pool");
        CHECK(dijun_vpu_hw_dec_init_session(&hw, &ds) == -ENOTSUP &&
              ds.dec_engine != DIJUN_DEC_ENGINE_OSS_VCMD,
              "P0-4 ext_pool fallback_stock=0 fails closed -ENOTSUP at init");
        CHECK(dijun_vpu_oss_ctx_get_telemetry(ctx, &t2) == 0 &&
              t2.fallback_count == t1.fallback_count,
              "P0-4 ext_pool fallback_stock=0 does NOT increment fallback_count");
        cfg.fallback_stock = 1u;
        CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0, "restore fallback=1");
        ds.ext_pool_mode = 0;

        /* P0-3A: 192x128 (non-128B width) strided output honesty & zero padding */
        uint8_t h192[16384];
        size_t h192_len = 0u;
        CHECK(api->h264_dec_synth(192u, 128u, h192, sizeof(h192), &h192_len) == 0, "synth 192x128");
        CHECK(dijun_vpu_hw_dec_init_session(&hw, &ds) == 0 &&
              ds.dec_engine == DIJUN_DEC_ENGINE_OSS_VCMD, "init 192x128 OSS dec");
        int din = memfd_create("r1_d192_in", MFD_CLOEXEC);
        int dout = memfd_create("r1_d192_out", MFD_CLOEXEC);
        if (din >= 0 && dout >= 0) {
            uint8_t poison[65536];
            memset(poison, 0xCC, sizeof(poison));
            CHECK(pwrite(dout, poison, sizeof(poison), 0) == (ssize_t)sizeof(poison), "poison 192 dout");
            CHECK(pwrite(din, h192, h192_len, 0) == (ssize_t)h192_len, "write 192 din");
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.in_bytes_used = (uint32_t)h192_len;
            pr.out_capacity = (uint32_t)sizeof(poison);
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, dout, &resp) == 0 &&
                  resp.out_width == 192u && resp.out_height == 128u &&
                  resp.out_stride_bytes == 256u && resp.out_slice_height == 128u &&
                  resp.out_bytes_written == 49152u,
                  "P0-3 192x128 exact stride=256 bytes_written=49152");
            uint8_t got[49152];
            CHECK(pread(dout, got, sizeof(got), 0) == (ssize_t)sizeof(got), "read 192 out");
            size_t bad_pad = 0u;
            for (uint32_t y = 0u; y < 128u + 64u; y++) {
                for (uint32_t x = 192u; x < 256u; x++) {
                    if (got[(size_t)y * 256u + x] != 0u) bad_pad++;
                }
            }
            CHECK(bad_pad == 0u, "P0-3 192x128 row padding [192..255] all zero");

            /* P0-4B: Split Annex-B CODECCFG (out_fd=-1) + bare IDR */
            size_t e_sps = r1_find_h264_nal_end(h192, h192_len, 0u);
            size_t e_pps = r1_find_h264_nal_end(h192, h192_len, e_sps);
            CHECK(e_sps > 4u && e_pps > e_sps && e_pps < h192_len, "split h192 SPS/PPS/IDR");
            CHECK(ftruncate(din, 0) == 0 && pwrite(din, h192, e_pps, 0) == (ssize_t)e_pps, "write CSD");
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.flags = DIJUN_VPU_FLAG_CODECCFG;
            pr.in_bytes_used = (uint32_t)e_pps;
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, -1, &resp) == 0 &&
                  (resp.out_flags & (DIJUN_VPU_FLAG_HDRS_ONLY | DIJUN_VPU_FLAG_NEED_MORE_INPUT)) ==
                      (DIJUN_VPU_FLAG_HDRS_ONLY | DIJUN_VPU_FLAG_NEED_MORE_INPUT) &&
                  resp.out_bytes_written == 0u, "P0-4 split Annex-B CODECCFG ok");
            size_t idr_len = h192_len - e_pps;
            CHECK(ftruncate(din, 0) == 0 && pwrite(din, h192 + e_pps, idr_len, 0) == (ssize_t)idr_len, "write bare IDR");
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.in_bytes_used = (uint32_t)idr_len;
            pr.out_capacity = (uint32_t)sizeof(poison);
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, dout, &resp) == 0 &&
                  resp.out_bytes_written == 49152u, "P0-4 bare IDR decodes using cached CSD");

            /* P0-4C: Split avcC (0x01) config box + 4-byte length-prefixed AVCC IDR */
            uint8_t avcc[256];
            size_t sps_sz = e_sps - 4u, pps_sz = e_pps - e_sps - 4u;
            size_t ap = 0u;
            avcc[ap++] = 0x01u; avcc[ap++] = h192[5]; avcc[ap++] = h192[6]; avcc[ap++] = h192[7];
            avcc[ap++] = 0xFFu; avcc[ap++] = 0xE1u;
            avcc[ap++] = (uint8_t)(sps_sz >> 8); avcc[ap++] = (uint8_t)(sps_sz & 0xFFu);
            memcpy(avcc + ap, h192 + 4u, sps_sz); ap += sps_sz;
            avcc[ap++] = 0x01u;
            avcc[ap++] = (uint8_t)(pps_sz >> 8); avcc[ap++] = (uint8_t)(pps_sz & 0xFFu);
            memcpy(avcc + ap, h192 + e_sps + 4u, pps_sz); ap += pps_sz;
            CHECK(ftruncate(din, 0) == 0 && pwrite(din, avcc, ap, 0) == (ssize_t)ap, "write avcC");
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.flags = DIJUN_VPU_FLAG_CODECCFG;
            pr.in_bytes_used = (uint32_t)ap;
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, -1, &resp) == 0, "P0-4 avcC CODECCFG ok");
            uint8_t avcc_idr[16384];
            size_t idr_rb = idr_len - 4u;
            avcc_idr[0] = (uint8_t)(idr_rb >> 24); avcc_idr[1] = (uint8_t)(idr_rb >> 16);
            avcc_idr[2] = (uint8_t)(idr_rb >> 8);  avcc_idr[3] = (uint8_t)(idr_rb & 0xFFu);
            memcpy(avcc_idr + 4u, h192 + e_pps + 4u, idr_rb);
            CHECK(ftruncate(din, 0) == 0 && pwrite(din, avcc_idr, idr_len, 0) == (ssize_t)idr_len, "write AVCC IDR");
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.in_bytes_used = (uint32_t)idr_len;
            pr.out_capacity = (uint32_t)sizeof(poison);
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, dout, &resp) == 0 &&
                  resp.out_bytes_written == 49152u, "P0-4 AVCC bare IDR ok");

            /* P0-4D: Standalone non-IDR P-slice AU returns -ENOTSUP honestly (never -74) */
            const uint8_t p_au[9] = { 0u, 0u, 0u, 1u, 0x41u, 0x9Au, 0x22u, 0x11u, 0x00u };
            CHECK(ftruncate(din, 0) == 0 && pwrite(din, p_au, sizeof(p_au), 0) == (ssize_t)sizeof(p_au), "write P AU");
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.in_bytes_used = (uint32_t)sizeof(p_au);
            pr.out_capacity = (uint32_t)sizeof(poison);
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, dout, &resp) == -ENOTSUP,
                  "P0-4 standalone P-slice returns -ENOTSUP");

            /* P0-4E: Multi-frame packet returns -ENOTSUP (zero silent overwrite/drop) */
            uint8_t mf[32768];
            memcpy(mf, h192, h192_len);
            memcpy(mf + h192_len, h192 + e_pps, idr_len);
            size_t mf_len = h192_len + idr_len;
            CHECK(ftruncate(din, 0) == 0 && pwrite(din, mf, mf_len, 0) == (ssize_t)mf_len, "write MF AU");
            memset(&pr, 0, sizeof(pr));
            pr.width = 192u; pr.height = 128u; pr.in_bytes_used = (uint32_t)mf_len;
            pr.out_capacity = (uint32_t)sizeof(poison);
            CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, dout, &resp) == -ENOTSUP,
                  "P0-4 multi-frame AU returns -ENOTSUP");
            close(din);
            close(dout);
        }
        dijun_vpu_hw_dec_release_session(&hw, &ds);
        dijun_vpu_hw_mem_close_session(&ds);
        pthread_mutex_destroy(&ds.buf_mu);
        pthread_mutex_destroy(&ds.op_mu);

        /* P0-3B: 854x480 cropped H.264 stream (non-128B width) -> stride=896, bytes_written=645120 */
        uint8_t h864[16384], h854[16384];
        size_t h864_len = 0u, h854_len = 0u;
        CHECK(api->h264_dec_synth(864u, 480u, h864, sizeof(h864), &h864_len) == 0, "synth 864x480");
        h854_len = r1_patch_h264_sps_crop_854x480(h864, h864_len, h854, sizeof(h854));
        CHECK(h854_len > 0u, "patch SPS crop to 854x480");
        memset(&ds, 0, sizeof(ds));
        pthread_mutex_init(&ds.op_mu, NULL);
        pthread_mutex_init(&ds.buf_mu, NULL);
        ds.ctx = &hw; ds.codec_type = DIJUN_VPU_CODEC_AVC;
        ds.width = 854u; ds.height = 480u; ds.memmap_fd = -1;
        CHECK(dijun_vpu_hw_dec_init_session(&hw, &ds) == 0, "init 854x480 OSS dec");
        din = memfd_create("r1_d854_in", MFD_CLOEXEC);
        dout = memfd_create("r1_d854_out", MFD_CLOEXEC);
        if (din >= 0 && dout >= 0 && h854_len > 0u) {
            const size_t exp_sz = 896u * 480u * 3u / 2u; /* 645120 */
            uint8_t *buf = (uint8_t *)malloc(exp_sz);
            CHECK(buf != NULL, "alloc 854 verify buf");
            if (buf) {
                memset(buf, 0xCC, exp_sz);
                CHECK(pwrite(dout, buf, exp_sz, 0) == (ssize_t)exp_sz, "poison 854 dout");
                CHECK(pwrite(din, h854, h854_len, 0) == (ssize_t)h854_len, "write 854 din");
                struct dijun_vpu_process_req_v2 pr;
                struct dijun_vpu_process_resp_v2 resp;
                memset(&pr, 0, sizeof(pr));
                pr.width = 854u; pr.height = 480u; pr.in_bytes_used = (uint32_t)h854_len;
                pr.out_capacity = (uint32_t)exp_sz;
                CHECK(dijun_vpu_hw_dec_process_frame(&ds, &pr, din, dout, &resp) == 0 &&
                      resp.out_width == 854u && resp.out_height == 480u &&
                      resp.out_stride_bytes == 896u && resp.out_slice_height == 480u &&
                      resp.out_bytes_written == (uint32_t)exp_sz,
                      "P0-3 854x480 exact stride=896 bytes_written=645120");
                CHECK(pread(dout, buf, exp_sz, 0) == (ssize_t)exp_sz, "read 854 out");
                size_t bad_pad = 0u;
                for (uint32_t y = 0u; y < 480u + 240u; y++) {
                    for (uint32_t x = 854u; x < 896u; x++) {
                        if (buf[(size_t)y * 896u + x] != 0u) bad_pad++;
                    }
                }
                CHECK(bad_pad == 0u, "P0-3 854x480 row padding [854..895] all zero");
                free(buf);
            }
            close(din);
            close(dout);
        }
        dijun_vpu_hw_dec_release_session(&hw, &ds);
        dijun_vpu_hw_mem_close_session(&ds);
        pthread_mutex_destroy(&ds.buf_mu);
        pthread_mutex_destroy(&ds.op_mu);
    }

    /* P1-3: switching from loaded good .so to bad_abi.so clears lib_loaded=false */
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", oss_so);
    CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0 &&
          dijun_vpu_oss_ctx_ensure_loaded(ctx) == 0 &&
          dijun_vpu_oss_ctx_is_loaded(ctx), "load good oss_so");
    snprintf(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), "%s", bad_abi_so);
    CHECK(dijun_vpu_oss_ctx_set_config(ctx, &cfg) == 0 &&
          dijun_vpu_oss_ctx_ensure_loaded(ctx) == -EPROTO &&
          !dijun_vpu_oss_ctx_is_loaded(ctx),
          "P1-3 switch to bad_abi clears lib_loaded=false");

    pthread_mutex_destroy(&hw.venc_lifecycle_mu);
    pthread_mutex_destroy(&hw.vdec_lifecycle_mu);
    dijun_vpu_oss_ctx_destroy(ctx);
    dlclose(spy_dl);
    CHECK(count_open_fds() == fd0, "test_5 fd_delta == 0");
}

int main(int argc, char **argv)
{
    if (argc < 7) {
        fprintf(stderr, "Usage: %s <libxring_vpu_vcmd.so> <bad_abi.so> <missing_sym.so> <work_dir> <repo_vpu_conf> <spy_so>\n", argv[0]);
        return 2;
    }
    const char *oss_so = argv[1];
    const char *bad_abi_so = argv[2];
    const char *missing_sym_so = argv[3];
    const char *work_dir = argv[4];
    const char *repo_conf = argv[5];
    const char *spy_so = argv[6];

    struct synth_api api;
    CHECK(load_synth_api(oss_so, &api) == 0, "load synth API from real libxring_vpu_vcmd.so");
    if (api.dl) {
        test_1_config_matrix_and_security(work_dir, repo_conf);
        test_2_missing_lib_and_bad_abi_fallback(bad_abi_so, missing_sym_so, work_dir);
        test_3_real_oss_encoder_decoder_still_and_status(oss_so, &api, work_dir);
        test_4_multithread_concurrency(oss_so, &api, work_dir);
        test_5_r1_audit_regressions(oss_so, spy_so, bad_abi_so, &api, work_dir);
        dlclose(api.dl);
    }

    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("SUMMARY_P3_1B_VPU_OSS_BRIDGE pass=%d fail=%d\n", pass, fail);
    return (fail == 0) ? 0 : 1;
}
