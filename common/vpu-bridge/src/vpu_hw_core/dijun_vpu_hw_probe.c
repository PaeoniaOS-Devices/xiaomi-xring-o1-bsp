/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_probe.c - VCMD 56B/24B Probe, Dynamic Hardware Fuse Discovery,
 *                        Thread-Local DmabufInit(1), & Session Lifecycle
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 * Zero socket/IPC symbols; zero abort/assert/exit/fchmod/chmod/emutls.
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <dlfcn.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>

void dijun_vpu_hw_logf(struct dijun_vpu_hw_ctx *ctx, const char *fmt, ...)
{
    if (!ctx || !ctx->log_fn || !fmt) return;
    char buf[384];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        buf[sizeof(buf) - 1u] = '\0';
        ctx->log_fn(buf);
    }
}

int dijun_vpu_hw_thread_attach(struct dijun_vpu_hw_ctx *ctx)
{
    if (!ctx || !ctx->hw_ops.dmabuf_init) return 0;
    /* SPEC §4.1: Force DmabufInit(1) per worker thread so each worker owns an
     * isolated thread-local buf_list without racing on libvpucommon inst->buf_list! */
    return (ctx->hw_ops.dmabuf_init(1) != NULL) ? 1 : 0;
}

void dijun_vpu_hw_thread_detach(struct dijun_vpu_hw_ctx *ctx)
{
    if (!ctx || !ctx->hw_ops.dmabuf_exit) return;
    ctx->hw_ops.dmabuf_exit(pthread_self(), getpid());
}

static uint32_t read_u32_le(const uint8_t *p, size_t off)
{
    uint32_t v = 0u;
    memcpy(&v, p + off, 4u);
    return v;
}

/* Dynamic VC8000D + VC8000E fuse table discovery (SPEC §5.1) */
static void probe_dynamic_hw_fuses(struct dijun_vpu_hw_ctx *ctx,
                                   struct dijun_vpu_probe_resp_v2 *caps)
{
    const struct dijun_vpu_hw_ops *hw = &ctx->hw_ops;
    caps->max_ext_out_bufs = DIJUN_VPU_MAX_EXT_OUT_BUFS;
    int attached = dijun_vpu_hw_thread_attach(ctx);

    /* 1. VC8000D fuses via DWLReadCoreHwBuildID + DWLGetReleaseHwFeaturesByClientType */
    if (ctx->hw_vdec_usable && hw->dwl_init && hw->dwl_release) {
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        static const char k_vdec_dev[] = "/dev/xring_vdec";
        const char *dev_ptr = k_vdec_dev;
        uint8_t dwl_param[32];
        memset(dwl_param, 0, sizeof(dwl_param));
        uint32_t ctype_hevc = DIJUN_DWL_CLIENT_TYPE_HEVC_DEC;
        memcpy(dwl_param + 0x00u, &ctype_hevc, 4u);
        memcpy(dwl_param + 0x08u, &dev_ptr, sizeof(dev_ptr));

        void *dwl = hw->dwl_init(dwl_param);
        if (dwl) {
            if (hw->dwl_read_hw_build_id) {
                caps->dec_hw_build_id = hw->dwl_read_hw_build_id(dwl, 0u);
            }
            static const uint32_t k_dec_clients[4] = {
                DIJUN_DWL_CLIENT_TYPE_H264_DEC,
                DIJUN_DWL_CLIENT_TYPE_VP9_DEC,
                DIJUN_DWL_CLIENT_TYPE_HEVC_DEC,
                DIJUN_DWL_CLIENT_TYPE_AV1_DEC
            };
            for (size_t i = 0u; i < 4u; i++) {
                const void *feat_ptr = NULL;
                if (!hw->dwl_get_hw_features ||
                    hw->dwl_get_hw_features(dwl, k_dec_clients[i], &feat_ptr) != 0 ||
                    !feat_ptr) {
                    continue;
                }
                const uint8_t *f = (const uint8_t *)feat_ptr;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_H264) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_H264;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_HEVC) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_HEVC;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_VP9) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_VP9;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_AV1) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_AV1;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_FMT_P010) != 0u ||
                    read_u32_le(f, DIJUN_DEC_FEAT_OFF_HEVC_MAIN10) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_10BIT_P010;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_PP0_COMP) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_PP0_AFBC;
                if (read_u32_le(f, DIJUN_DEC_FEAT_OFF_RFC) != 0u)
                    caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_RFC;

                uint32_t mw = read_u32_le(f, DIJUN_DEC_FEAT_OFF_HEVC_MAX_W);
                uint32_t mh = read_u32_le(f, DIJUN_DEC_FEAT_OFF_HEVC_MAX_H);
                uint32_t aw = read_u32_le(f, DIJUN_DEC_FEAT_OFF_AV1_MAX_W);
                uint32_t ah = read_u32_le(f, DIJUN_DEC_FEAT_OFF_AV1_MAX_H);
                if (aw > mw) mw = aw;
                if (ah > mh) mh = ah;
                if (mw > caps->dec_max_width) caps->dec_max_width = mw;
                if (mh > caps->dec_max_height) caps->dec_max_height = mh;
            }
            (void)hw->dwl_release(dwl);
        }
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
    }

    if (ctx->hw_vdec_usable) {
        if (caps->dec_caps_mask == 0u) {
            caps->dec_caps_mask = DIJUN_VPU_CAP_DEC_H264 | DIJUN_VPU_CAP_DEC_HEVC |
                                  DIJUN_VPU_CAP_DEC_VP9  | DIJUN_VPU_CAP_DEC_10BIT_P010;
        }
        if (caps->dec_max_width == 0u) caps->dec_max_width = 8192u;
        if (caps->dec_max_height == 0u) caps->dec_max_height = 8192u;
        if (caps->dec_max_width >= 7680u) caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_8K;
    }

    /* 2. VC8000E fuses via EncAsicGetAsicConfig + VCEncGetMaxWidth */
    if (ctx->hw_venc_usable) {
        caps->enc_caps_mask |= DIJUN_VPU_CAP_ENC_H264 | DIJUN_VPU_CAP_ENC_HEVC |
                               DIJUN_VPU_CAP_ENC_10BIT_P010 | DIJUN_VPU_CAP_ENC_UFBC_IN |
                               DIJUN_VPU_CAP_ENC_4K60;
        caps->enc_max_width = 4096u;
        caps->enc_max_height = 4096u;

        if (hw->ewl_init && hw->ewl_release && hw->enc_asic_get_cfg) {
            pthread_mutex_lock(&ctx->venc_lifecycle_mu);
            uint8_t ewl_param[48];
            memset(ewl_param, 0, sizeof(ewl_param));
            uint32_t ctype = hw->vcenc_get_client_type
                                 ? hw->vcenc_get_client_type((int)DIJUN_VCENC_CODEC_HEVC)
                                 : dijun_vcenc_default_client_type(DIJUN_VCENC_CODEC_HEVC);
            uint32_t slice_idx = 1u;
            memcpy(ewl_param + 0x00u, &ctype, 4u);
            memcpy(ewl_param + 0x28u, &slice_idx, 4u);
            void *ewl = hw->ewl_init(ewl_param);
            if (ewl) {
                const uint8_t *acfg = (const uint8_t *)hw->enc_asic_get_cfg(ctype, ewl);
                if (acfg) {
                    uint32_t mw_hevc = hw->vcenc_get_max_width
                                           ? hw->vcenc_get_max_width(acfg, DIJUN_VCENC_CODEC_HEVC)
                                           : read_u32_le(acfg, 0x00u);
                    if (mw_hevc >= 3840u && mw_hevc <= 16384u) {
                        caps->enc_max_width = (mw_hevc > 7680u) ? 7680u : mw_hevc;
                        caps->enc_max_height = 4320u;
                    }
                }
                (void)hw->ewl_release(ewl);
            }
            pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
        }
        if (caps->enc_max_width >= 7680u) {
            caps->enc_caps_mask |= DIJUN_VPU_CAP_ENC_8K30 |
                                   DIJUN_VPU_CAP_ENC_VBR |
                                   DIJUN_VPU_CAP_ENC_RGB_NEON;
        }
    }
    if (attached) dijun_vpu_hw_thread_detach(ctx);
}

static int g_smoke_child_pipe_fd = -1;

static void smoke_child_pipe_log(const char *msg)
{
    int fd = g_smoke_child_pipe_fd;
    if (fd < 0 || !msg) return;
    size_t len = strlen(msg);
    if (len == 0u) return;
    if (len > 300u) len = 300u;
    char line[304];
    memcpy(line, msg, len);
    line[len] = '\n';
    size_t total = len + 1u;
    size_t off = 0u;
    while (off < total) {
        ssize_t w = write(fd, line + off, total - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static void drain_smoke_pipe(int rfd, char *buf, size_t cap, size_t *io_len)
{
    if (rfd < 0 || !buf || !io_len || cap < 2u) return;
    while (*io_len + 1u < cap) {
        ssize_t n = read(rfd, buf + *io_len, cap - 1u - *io_len);
        if (n > 0) {
            *io_len += (size_t)n;
            buf[*io_len] = '\0';
        } else {
            break;
        }
    }
}

static void flush_smoke_pipe_lines(struct dijun_vpu_hw_ctx *ctx, char *buf, size_t len)
{
    if (!ctx || !buf || len == 0u) return;
    buf[len] = '\0';
    char *p = buf;
    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (*p != '\0') {
            dijun_vpu_hw_logf(ctx, "%s", p);
        }
        if (!nl) break;
        p = nl + 1;
    }
}

static int run_forked_smoke(struct dijun_vpu_hw_ctx *ctx, int is_enc)
{
    if (ctx->in_process_preflight) {
        int attached = dijun_vpu_hw_thread_attach(ctx);
        int ok = is_enc ? dijun_vpu_hw_enc_smoke_once_diag(&ctx->hw_ops, ctx->log_fn)
                        : dijun_vpu_hw_dec_smoke_once_diag(&ctx->hw_ops, ctx->log_fn);
        if (attached) dijun_vpu_hw_thread_detach(ctx);
        dijun_vpu_hw_logf(ctx, "smoke_child: is_enc=%d exited=%d sig=0",
                          is_enc ? 1 : 0, ok ? 0 : 1);
        return ok;
    }

    int pfd[2] = { -1, -1 };
    int has_pipe = (pipe(pfd) == 0) ? 1 : 0;
    if (has_pipe) {
        (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
        int fl = fcntl(pfd[0], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    }

    pid_t pid = fork();
    if (pid == 0) {
        /* W44-HOTFIX #2: Restore SIG_DFL immediately in smoke child so it can NEVER
         * invoke parent crash handlers or unlink any parent socket! */
        struct sigaction dsa;
        memset(&dsa, 0, sizeof(dsa));
        dsa.sa_handler = SIG_DFL;
        (void)sigaction(SIGSEGV, &dsa, NULL);
        (void)sigaction(SIGBUS,  &dsa, NULL);
        (void)sigaction(SIGILL,  &dsa, NULL);
        (void)sigaction(SIGFPE,  &dsa, NULL);
        (void)sigaction(SIGABRT, &dsa, NULL);

        if (has_pipe) {
            close(pfd[0]);
            g_smoke_child_pipe_fd = pfd[1];
        } else {
            g_smoke_child_pipe_fd = -1;
        }
        dijun_vpu_log_fn child_log = has_pipe ? smoke_child_pipe_log : NULL;

        int attached = dijun_vpu_hw_thread_attach(ctx);
        int ok = is_enc ? dijun_vpu_hw_enc_smoke_once_diag(&ctx->hw_ops, child_log)
                        : dijun_vpu_hw_dec_smoke_once_diag(&ctx->hw_ops, child_log);
        if (attached) dijun_vpu_hw_thread_detach(ctx);
        if (has_pipe) {
            close(pfd[1]);
            g_smoke_child_pipe_fd = -1;
        }
        (void)syscall(SYS_exit_group, ok ? 0L : 1L);
        for (;;) (void)syscall(SYS_exit, ok ? 0L : 1L);
    }
    if (pid < 0) {
        if (has_pipe) {
            close(pfd[0]);
            close(pfd[1]);
        }
        dijun_vpu_hw_logf(ctx, "smoke_child: is_enc=%d exited=-1 sig=0", is_enc ? 1 : 0);
        return 0;
    }

    if (has_pipe) {
        close(pfd[1]);
    }

    char pipe_buf[2048];
    size_t pipe_len = 0u;
    pipe_buf[0] = '\0';

    int ok = 0;
    int status = 0;
    int exited_code = -1;
    int term_sig = 0;
    for (int iter = 0; iter < 60; iter++) {
        if (has_pipe) drain_smoke_pipe(pfd[0], pipe_buf, sizeof(pipe_buf), &pipe_len);
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                exited_code = WEXITSTATUS(status);
                if (exited_code == 0) ok = 1;
            } else if (WIFSIGNALED(status)) {
                term_sig = WTERMSIG(status);
            }
            pid = -1;
            break;
        }
        if (w < 0 && errno != EINTR) break;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
        nanosleep(&ts, NULL);
    }
    if (pid > 0) {
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
        exited_code = -1;
        term_sig = SIGKILL;
    }
    if (has_pipe) {
        drain_smoke_pipe(pfd[0], pipe_buf, sizeof(pipe_buf), &pipe_len);
        close(pfd[0]);
        flush_smoke_pipe_lines(ctx, pipe_buf, pipe_len);
    }
    dijun_vpu_hw_logf(ctx, "smoke_child: is_enc=%d exited=%d sig=%d",
                      is_enc ? 1 : 0, exited_code, term_sig);
    return ok;
}

static int overlay_oss_probe_caps(struct dijun_vpu_hw_ctx *ctx,
                                  struct dijun_vpu_probe_resp_v2 *caps);

static void ensure_os4_and_fuses_probed(struct dijun_vpu_hw_ctx *ctx)
{
    if (!ctx) return;
    if (!ctx->os4_loaded) {
        ctx->os4_loaded = 1;
        static const char *const k_dirs[] = { "/vendor/lib64/", "" };
        for (size_t i = 0u; i < 2u; i++) {
            char p_common[128], p_dec[128], p_enc[128], p_sdk[128];
            snprintf(p_common, sizeof(p_common), "%slibvpucommon.so", k_dirs[i]);
            snprintf(p_dec, sizeof(p_dec), "%slibvpudec.so", k_dirs[i]);
            snprintf(p_enc, sizeof(p_enc), "%slibvpuenc.so", k_dirs[i]);
            snprintf(p_sdk, sizeof(p_sdk), "%slibvpusdk.so", k_dirs[i]);

            if (!ctx->dl_common) ctx->dl_common = dlopen(p_common, RTLD_NOW | RTLD_LOCAL);
            if (!ctx->dl_dec)    ctx->dl_dec    = dlopen(p_dec, RTLD_NOW | RTLD_LOCAL);
            if (!ctx->dl_enc)    ctx->dl_enc    = dlopen(p_enc, RTLD_NOW | RTLD_LOCAL);
            if (!ctx->dl_sdk)    ctx->dl_sdk    = dlopen(p_sdk, RTLD_NOW | RTLD_LOCAL);
            if (ctx->dl_common && (ctx->dl_dec || ctx->dl_enc)) break;
        }

        if (ctx->dl_common) {
            ctx->hw_ops.dmabuf_init = (void *(*)(int))dlsym(ctx->dl_common, "DmabufInit");
            ctx->hw_ops.dmabuf_exit = (void (*)(pthread_t, pid_t))dlsym(ctx->dl_common, "DmabufExit");
            ctx->hw_ops.dmabuf_map_iova =
                (int (*)(int, int, size_t, uint64_t *, const char *))dlsym(ctx->dl_common, "DmabufMapIova");
            ctx->hw_ops.dmabuf_unmap_iova = (int (*)(int, int))dlsym(ctx->dl_common, "DmabufUnmapIova");
        }
        if (ctx->dl_sdk) {
            ctx->hw_ops.init_gop_configs =
                (int32_t (*)(int, uint8_t *, void *, uint8_t *, int))dlsym(ctx->dl_sdk, "InitGopConfigs");
        }
        if (ctx->dl_dec) {
            ctx->hw_ops.vcdec_cores = (int (*)(void))dlsym(ctx->dl_dec, "VCDecMCGetCoreCount");
            ctx->hw_ops.dwl_init = (void *(*)(const void *))dlsym(ctx->dl_dec, "DWLInit");
            ctx->hw_ops.dwl_release = (int32_t (*)(const void *))dlsym(ctx->dl_dec, "DWLRelease");
            ctx->hw_ops.dwl_read_hw_build_id =
                (uint32_t (*)(const void *, uint32_t))dlsym(ctx->dl_dec, "DWLReadCoreHwBuildID");
            ctx->hw_ops.dwl_get_hw_features =
                (int32_t (*)(const void *, uint32_t, const void **))dlsym(ctx->dl_dec, "DWLGetReleaseHwFeaturesByClientType");
            ctx->hw_ops.dwl_malloc_linear =
                (int32_t (*)(const void *, uint32_t, struct dijun_dwl_linear_mem *))dlsym(ctx->dl_dec, "DWLMallocLinear");
            ctx->hw_ops.dwl_free_linear =
                (void (*)(const void *, struct dijun_dwl_linear_mem *))dlsym(ctx->dl_dec, "DWLFreeLinear");
            ctx->hw_ops.vcdec_init = (int32_t (*)(void **, const void *))dlsym(ctx->dl_dec, "VCDecInit");
            ctx->hw_ops.vcdec_release = (void (*)(void *))dlsym(ctx->dl_dec, "VCDecRelease");
            ctx->hw_ops.vcdec_decode = (int32_t (*)(void *, void *, const void *))dlsym(ctx->dl_dec, "VCDecDecode");
            ctx->hw_ops.vcdec_get_info = (int32_t (*)(void *, void *))dlsym(ctx->dl_dec, "VCDecGetInfo");
            ctx->hw_ops.vcdec_set_info = (int32_t (*)(void *, const void *))dlsym(ctx->dl_dec, "VCDecSetInfo");
            ctx->hw_ops.vcdec_set_out_buf_info =
                (int32_t (*)(void *, struct dijun_dwl_linear_mem *, const void *))dlsym(ctx->dl_dec, "VCDecSetOutBufInfo");
            ctx->hw_ops.vcdec_get_buf_info = (int32_t (*)(void *, void *))dlsym(ctx->dl_dec, "VCDecGetBufferInfo");
            ctx->hw_ops.vcdec_add_buffer =
                (int32_t (*)(void *, struct dijun_dwl_linear_mem *))dlsym(ctx->dl_dec, "VCDecAddBuffer");
            ctx->hw_ops.vcdec_next_picture =
                (int32_t (*)(void *, void *, uint32_t))dlsym(ctx->dl_dec, "VCDecNextPicture");
            ctx->hw_ops.vcdec_pic_consumed =
                (int32_t (*)(void *, void *))dlsym(ctx->dl_dec, "VCDecPictureConsumed");
            ctx->hw_ops.vcdec_abort = (int32_t (*)(void *))dlsym(ctx->dl_dec, "VCDecAbort");
            ctx->hw_ops.vcdec_abort_after = (int32_t (*)(void *))dlsym(ctx->dl_dec, "VCDecAbortAfter");
            ctx->hw_ops.vcdec_end_of_stream = (int32_t (*)(void *))dlsym(ctx->dl_dec, "VCDecEndOfStream");
            ctx->hw_ops.dwl_reserve_cmdbuf =
                (int32_t (*)(const void *, const void *, uint32_t *))dlsym(ctx->dl_dec, "DWLReserveCmdBuf");
            ctx->hw_ops.dwl_release_cmdbuf =
                (int32_t (*)(const void *, uint32_t))dlsym(ctx->dl_dec, "DWLReleaseCmdBuf");
            ctx->hw_ops.dwl_cmdbuf_required = 1;
        }
        if (ctx->dl_enc) {
            ctx->hw_ops.vcenc_get_client_type = (uint32_t (*)(int))dlsym(ctx->dl_enc, "VCEncGetClientType");
            ctx->hw_ops.enc_asic_get_hw_id =
                (uint32_t (*)(uint32_t, const void *))dlsym(ctx->dl_enc, "EncAsicGetAsicHWid");
            ctx->hw_ops.enc_asic_get_cfg =
                (const void *(*)(uint32_t, const void *))dlsym(ctx->dl_enc, "EncAsicGetAsicConfig");
            ctx->hw_ops.vcenc_get_max_width =
                (uint32_t (*)(const void *, uint32_t))dlsym(ctx->dl_enc, "VCEncGetMaxWidth");
            ctx->hw_ops.ewl_init = (void *(*)(const void *))dlsym(ctx->dl_enc, "EWLInit");
            ctx->hw_ops.ewl_release = (int32_t (*)(const void *))dlsym(ctx->dl_enc, "EWLRelease");
            ctx->hw_ops.ewl_malloc_linear =
                (int32_t (*)(const void *, uint32_t, uint32_t, void *))dlsym(ctx->dl_enc, "EWLMallocLinear");
            ctx->hw_ops.ewl_free_linear = (void (*)(const void *, void *))dlsym(ctx->dl_enc, "EWLFreeLinear");
            ctx->hw_ops.vcenc_init = (int32_t (*)(const void *, void **, const void *))dlsym(ctx->dl_enc, "VCEncInit");
            ctx->hw_ops.vcenc_release = (int32_t (*)(void *))dlsym(ctx->dl_enc, "VCEncRelease");
            ctx->hw_ops.vcenc_get_coding = (int32_t (*)(void *, void *))dlsym(ctx->dl_enc, "VCEncGetCodingCtrl");
            ctx->hw_ops.vcenc_set_coding = (int32_t (*)(void *, const void *))dlsym(ctx->dl_enc, "VCEncSetCodingCtrl");
            ctx->hw_ops.vcenc_get_rc = (int32_t (*)(void *, void *))dlsym(ctx->dl_enc, "VCEncGetRateCtrl");
            ctx->hw_ops.vcenc_set_rc = (int32_t (*)(void *, const void *))dlsym(ctx->dl_enc, "VCEncSetRateCtrl");
            ctx->hw_ops.vcenc_get_preproc = (int32_t (*)(void *, void *))dlsym(ctx->dl_enc, "VCEncGetPreProcessing");
            ctx->hw_ops.vcenc_set_preproc = (int32_t (*)(void *, const void *))dlsym(ctx->dl_enc, "VCEncSetPreProcessing");
            ctx->hw_ops.vcenc_strm_start = (int32_t (*)(void *, const void *, void *))dlsym(ctx->dl_enc, "VCEncStrmStart");
            ctx->hw_ops.vcenc_strm_encode =
                (int32_t (*)(void *, const void *, void *, void *, void *))dlsym(ctx->dl_enc, "VCEncStrmEncode");
            ctx->hw_ops.vcenc_strm_end = (int32_t (*)(void *, void *, void *))dlsym(ctx->dl_enc, "VCEncStrmEnd");
        }
    }

    if (!ctx->fuses_probed) {
        ctx->fuses_probed = 1;
        int vfd = ctx->sys_ops.open_fn("/dev/xring_venc", O_RDWR | O_CLOEXEC);
        if (vfd >= 0) {
            ctx->sys_ops.close_fn(vfd);
            ctx->hw_venc_usable = run_forked_smoke(ctx, 1);
        }
        int dfd = ctx->sys_ops.open_fn("/dev/xring_vdec", O_RDWR | O_CLOEXEC);
        if (dfd >= 0) {
            ctx->sys_ops.close_fn(dfd);
            ctx->hw_vdec_usable = run_forked_smoke(ctx, 0);
        }

        struct dijun_vpu_probe_resp_v2 caps;
        memset(&caps, 0, sizeof(caps));
        (void)dijun_vpu_probe_hw(&ctx->sys_ops, &caps.base);

        if (ctx->hw_ops.vcdec_cores && caps.base.dec_mc_cores == 0u) {
            int c = ctx->hw_ops.vcdec_cores();
            if (c > 0) caps.base.dec_mc_cores = (uint32_t)c;
        }
        if (ctx->in_process_preflight) {
            int att = dijun_vpu_hw_thread_attach(ctx);
            probe_dynamic_hw_fuses(ctx, &caps);
            if (att) dijun_vpu_hw_thread_detach(ctx);
        } else {
            int att = dijun_vpu_hw_thread_attach(ctx);
            probe_dynamic_hw_fuses(ctx, &caps);
            if (att) dijun_vpu_hw_thread_detach(ctx);
        }

        int has_os4 = (ctx->hw_venc_usable || ctx->hw_vdec_usable ||
                       (ctx->dl_common && (ctx->dl_dec || ctx->dl_enc))) ? 1 : 0;
        if (has_os4) {
            caps.base.os4_vpusdk_ready = (ctx->hw_venc_usable || ctx->hw_vdec_usable) ? 1u : 0u;
            caps.base.backend_flags = (ctx->hw_venc_usable || ctx->hw_vdec_usable)
                                          ? DIJUN_VPU_BACKEND_OS4_HW
                                          : DIJUN_VPU_BACKEND_VCMD_SW_CODEC;
            /* W44-HOTFIX #4: Fit full 8-hex d=43421001 e=43421500 within 63B (62B, 0 truncation) */
            snprintf(caps.base.backend_desc, sizeof(caps.base.backend_desc),
                     "hw_vdec=%d hw_venc=%d zc=1 repack=1 dpb=34 d=%llx e=%llx",
                     ctx->hw_vdec_usable, ctx->hw_venc_usable,
                     (unsigned long long)(caps.base.dec_asic_id & 0xFFFFFFFFULL),
                     (unsigned long long)(caps.base.enc_asic_id & 0xFFFFFFFFULL));
        } else {
            size_t dlen = strlen(caps.base.backend_desc);
            if (dlen + 21u < sizeof(caps.base.backend_desc)) {
                snprintf(caps.base.backend_desc + dlen,
                         sizeof(caps.base.backend_desc) - dlen, " zc=1 repack=1 dpb=34");
            }
        }
        (void)overlay_oss_probe_caps(ctx, &caps);
        ctx->cached_caps = caps;
        dijun_vpu_hw_logf(ctx,
                          "hw_probe_v2: hw_vdec=%d hw_venc=%d dec_caps=0x%x enc_caps=0x%x max_dec=%ux%u d=0x%llx e=0x%llx",
                          ctx->hw_vdec_usable, ctx->hw_venc_usable,
                          caps.dec_caps_mask, caps.enc_caps_mask,
                          caps.dec_max_width, caps.dec_max_height,
                          (unsigned long long)caps.base.dec_asic_id,
                          (unsigned long long)caps.base.enc_asic_id);
    }
}

int dijun_vpu_hw_ctx_init(struct dijun_vpu_hw_ctx *ctx,
                          const struct dijun_vpu_sys_ops *sys_ops,
                          const struct dijun_vpu_hw_ops *hw_ops,
                          dijun_vpu_log_fn log_fn,
                          int in_process_preflight)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->vdec_lifecycle_mu, NULL);
    pthread_mutex_init(&ctx->venc_lifecycle_mu, NULL);
    pthread_mutex_init(&ctx->thermal_mu, NULL);
    snprintf(ctx->thermal_ceiling_path, sizeof(ctx->thermal_ceiling_path), "%s",
             DIJUN_VPU_THERMAL_CEILING_DEFAULT);
    ctx->log_fn = log_fn;
    ctx->in_process_preflight = in_process_preflight ? 1 : 0;

    if (sys_ops && sys_ops->open_fn && sys_ops->ioctl_fn && sys_ops->close_fn) {
        ctx->sys_ops = *sys_ops;
    } else {
        dijun_vpu_fill_default_ops(&ctx->sys_ops);
    }

    if (hw_ops) {
        ctx->hw_ops = *hw_ops;
        ctx->os4_loaded = 1;
    }
    (void)dijun_vpu_oss_ctx_create(NULL, &ctx->oss_ctx);
    if (ctx->oss_ctx) {
        struct dijun_vpu_engine_config ecfg;
        if (dijun_vpu_oss_ctx_get_config(ctx->oss_ctx, &ecfg) == 0 &&
            (strcmp(ecfg.thermal_ceiling_path, DIJUN_VPU_THERMAL_CEILING_DEFAULT) == 0 ||
             strcmp(ecfg.thermal_ceiling_path, DIJUN_VPU_THERMAL_CEILING_MIRROR) == 0)) {
            snprintf(ctx->thermal_ceiling_path, sizeof(ctx->thermal_ceiling_path),
                     "%s", ecfg.thermal_ceiling_path);
        }
    }
    ensure_os4_and_fuses_probed(ctx);
    if (ctx->oss_ctx) {
        dijun_vpu_oss_ctx_maybe_write_status(ctx->oss_ctx, true);
    }
    return 0;
}

void dijun_vpu_hw_ctx_destroy(struct dijun_vpu_hw_ctx *ctx)
{
    if (!ctx) return;
    if (ctx->oss_ctx) {
        dijun_vpu_oss_ctx_destroy(ctx->oss_ctx);
        ctx->oss_ctx = NULL;
    }
    if (ctx->dl_sdk)    { dlclose(ctx->dl_sdk); ctx->dl_sdk = NULL; }
    if (ctx->dl_enc)    { dlclose(ctx->dl_enc); ctx->dl_enc = NULL; }
    if (ctx->dl_dec)    { dlclose(ctx->dl_dec); ctx->dl_dec = NULL; }
    if (ctx->dl_common) { dlclose(ctx->dl_common); ctx->dl_common = NULL; }
    pthread_mutex_destroy(&ctx->thermal_mu);
    pthread_mutex_destroy(&ctx->venc_lifecycle_mu);
    pthread_mutex_destroy(&ctx->vdec_lifecycle_mu);
}

static int overlay_oss_probe_caps(struct dijun_vpu_hw_ctx *ctx,
                                  struct dijun_vpu_probe_resp_v2 *caps)
{
    if (!ctx || !ctx->oss_ctx || !caps) return 0;
    struct dijun_vpu_engine_config ecfg;
    if (dijun_vpu_oss_ctx_get_config(ctx->oss_ctx, &ecfg) != 0) return 0;

    int oss_enc = (dijun_vpu_oss_select_enc_route(&ecfg) == DIJUN_VPU_ROUTE_OSS) ? 1 : 0;
    int oss_dh264 = (dijun_vpu_oss_select_dec_route(&ecfg, DIJUN_VPU_CODEC_AVC) == DIJUN_VPU_ROUTE_OSS) ? 1 : 0;
    int oss_dhevc = (dijun_vpu_oss_select_dec_route(&ecfg, DIJUN_VPU_CODEC_HEVC) == DIJUN_VPU_ROUTE_OSS) ? 1 : 0;
    if (!oss_enc && !oss_dh264 && !oss_dhevc) return 0;

    if (dijun_vpu_oss_ctx_ensure_loaded(ctx->oss_ctx) != 0 ||
        !dijun_vpu_oss_ctx_is_loaded(ctx->oss_ctx)) {
        return 0;
    }

    if (oss_enc) {
        caps->enc_caps_mask |= DIJUN_VPU_CAP_ENC_H264 |
                               DIJUN_VPU_CAP_ENC_HEVC |
                               DIJUN_VPU_CAP_ENC_10BIT_P010 |
                               DIJUN_VPU_CAP_ENC_VBR;
        if (caps->enc_max_width < 4096u) caps->enc_max_width = 4096u;
        if (caps->enc_max_height < 4096u) caps->enc_max_height = 4096u;
    }
    if (oss_dh264) {
        caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_H264;
    }
    if (oss_dhevc) {
        caps->dec_caps_mask |= DIJUN_VPU_CAP_DEC_HEVC |
                               DIJUN_VPU_CAP_DEC_10BIT_P010;
    }
    if (oss_dh264 || oss_dhevc) {
        if (caps->dec_max_width < 4096u) caps->dec_max_width = 4096u;
        if (caps->dec_max_height < 4096u) caps->dec_max_height = 4096u;
    }
    if (!ctx->hw_venc_usable && !ctx->hw_vdec_usable) {
        caps->base.backend_flags = DIJUN_VPU_BACKEND_OSS_VCMD;
    }
    if (strstr(caps->base.backend_desc, "oss_vcmd=1") == NULL) {
        size_t dlen = strlen(caps->base.backend_desc);
        if (dlen + 12u < sizeof(caps->base.backend_desc)) {
            snprintf(caps->base.backend_desc + dlen,
                     sizeof(caps->base.backend_desc) - dlen,
                     "%soss_vcmd=1", dlen ? " " : "");
        }
    }
    return 1;
}

int dijun_vpu_hw_probe(struct dijun_vpu_hw_ctx *ctx,
                       struct dijun_vpu_probe_resp_v2 *out)
{
    if (!ctx || !out) return -EINVAL;
    ensure_os4_and_fuses_probed(ctx);
    *out = ctx->cached_caps;
    (void)overlay_oss_probe_caps(ctx, out);
    return 0;
}

int dijun_vpu_hw_session_create(struct dijun_vpu_hw_ctx *ctx,
                                const struct dijun_vpu_create_req_v2 *req,
                                struct dijun_vpu_hw_session **out_sess,
                                struct dijun_vpu_create_resp_v2 *resp)
{
    if (!ctx || !req || !out_sess || !resp) return -EINVAL;
    *out_sess = NULL;
    memset(resp, 0, sizeof(*resp));

    ensure_os4_and_fuses_probed(ctx);

    uint32_t max_w = req->is_encoder
                         ? (ctx->cached_caps.enc_max_width ? ctx->cached_caps.enc_max_width : 4096u)
                         : (ctx->cached_caps.dec_max_width ? ctx->cached_caps.dec_max_width : 8192u);
    uint32_t max_h = req->is_encoder
                         ? (ctx->cached_caps.enc_max_height ? ctx->cached_caps.enc_max_height : 4096u)
                         : (ctx->cached_caps.dec_max_height ? ctx->cached_caps.dec_max_height : 8192u);

    uint32_t req_long = (req->width >= req->height) ? req->width : req->height;
    uint32_t req_short = (req->width <= req->height) ? req->width : req->height;
    uint32_t cap_long = (max_w >= max_h) ? max_w : max_h;
    uint32_t cap_short = (max_w <= max_h) ? max_w : max_h;
    if (req->is_encoder && cap_long >= 7680u) {
        /* 8K-fused encoder accepts both 8192x4320 landscape and 4320x8192/4320x7680 portrait. */
        cap_long = DIJUN_VPU_ENC_MAX_WIDTH;
        cap_short = DIJUN_VPU_ENC_MAX_HEIGHT;
    }
    if (req->width < 16u || req->height < 16u ||
        req_long > cap_long || req_short > cap_short ||
        (uint64_t)req->width * (uint64_t)req->height > 8192ULL * 4320ULL) {
        return -EINVAL;
    }
    if (req->fps > DIJUN_VPU_ENC_MAX_FPS) {
        return -EINVAL;
    }
    if (req->is_encoder && req->bitrate > DIJUN_VPU_MAX_BITRATE_BPS_V2) {
        return -EINVAL;
    }
    if (req->is_encoder && req->bitrate > 0u && req->bitrate < DIJUN_VPU_MIN_BITRATE_BPS) {
        return -EINVAL;
    }
    if (req->codec_type != DIJUN_VPU_CODEC_AVC &&
        req->codec_type != DIJUN_VPU_CODEC_HEVC &&
        req->codec_type != DIJUN_VPU_CODEC_JPEG &&
        req->codec_type != DIJUN_VPU_CODEC_VP9 &&
        req->codec_type != DIJUN_VPU_CODEC_AV1) {
        return -EINVAL;
    }
    if (req->is_encoder &&
        req->codec_type != DIJUN_VPU_CODEC_AVC &&
        req->codec_type != DIJUN_VPU_CODEC_HEVC) {
        return -ENODEV;
    }

    struct dijun_vpu_hw_session *sess =
        (struct dijun_vpu_hw_session *)calloc(1u, sizeof(*sess));
    if (!sess) return -ENOMEM;

    pthread_mutex_init(&sess->op_mu, NULL);
    pthread_mutex_init(&sess->buf_mu, NULL);
    sess->ctx = ctx;
    sess->memmap_fd = -1;
    sess->bound_tid = pthread_self();
    sess->bound_tid_set = 1;
    sess->codec_type = req->codec_type;
    sess->is_encoder = req->is_encoder ? 1u : 0u;
    sess->width = req->width;
    sess->height = req->height;
    sess->color_format = req->color_format;
    sess->bit_depth = (req->bit_depth == 10u || dijun_vpu_fmt_is_p010(req->color_format)) ? 10u : 8u;
    sess->stride_bytes = dijun_vpu_aligned_stride_bytes(req->width, req->color_format);
    sess->stride_pixels = dijun_vpu_aligned_stride_pixels(req->width, req->color_format);
    sess->slice_height = (req->height + 15u) & ~15u;
    sess->fps = (req->fps >= 1u) ? req->fps : 30u;
    uint32_t max_dim = (req->width >= req->height) ? req->width : req->height;
    sess->bitrate = (req->bitrate == 0u)
                        ? dijun_vpu_clamp_bitrate_ex(0u, max_dim, sess->fps)
                        : (req->is_encoder ? req->bitrate
                                           : dijun_vpu_clamp_bitrate_ex(req->bitrate, max_dim, sess->fps));
    sess->target_req_fps = sess->fps;
    sess->target_req_bitrate = sess->bitrate;
    uint32_t eff_gop = (req->profile >> 16) & 0xFFFFu;
    if (eff_gop == 0u) eff_gop = sess->fps;
    else if (eff_gop > 300u) eff_gop = 300u;
    sess->gop = eff_gop;
    sess->create_flags = req->flags;
    {
        uint8_t vp = 0u, vt = 0u, vm = 0u, vfr = 0u, vhm = 0u;
        if (dijun_vpu_unpack_vui_u32(req->reserved_v2, &vp, &vt, &vm, &vfr, &vhm)) {
            sess->hw_vui_present = 1u;
            sess->hw_vui_primaries = vp;
            sess->hw_vui_transfer = vt;
            sess->hw_vui_matrix = vm;
            sess->hw_vui_full_range = vfr;
            if (vhm == 2u) sess->hw_hdr_vivid = 1u;
        }
        uint8_t dv_prof = dijun_vpu_unpack_dyn_hdr_profile_u32(req->reserved_v2);
        if (sess->is_encoder && dv_prof != DIJUN_DYN_HDR_ENC_PROFILE_NONE) {
            sess->hw_dyn_hdr_profile = dv_prof;
        } else if (sess->is_encoder && (req->flags & DIJUN_VPU_FLAG_RPU_ATTACHED)) {
            /* Match OS4.0.5.0 libspatial_dapottcameracontrol.so:0x18304f (default Profile 8.4 HLG, or 8.1 if PQ) */
            if ((req->flags & DIJUN_VPU_FLAG_HDR_PQ) ||
                (sess->hw_vui_present && sess->hw_vui_transfer == 16u)) {
                sess->hw_dyn_hdr_profile = DIJUN_DYN_HDR_ENC_PROFILE_8_1;
            } else {
                sess->hw_dyn_hdr_profile = DIJUN_DYN_HDR_ENC_PROFILE_8_4;
            }
        }
        if (req->flags & DIJUN_VPU_FLAG_HDR_VIVID) {
            sess->hw_hdr_vivid = 1u;
        }
        if (req->flags & DIJUN_VPU_FLAG_HDR_HLG) {
            if (!sess->hw_vui_present) {
                sess->hw_vui_present = 1u;
                sess->hw_vui_primaries = 9u;
                sess->hw_vui_transfer = 18u;
                sess->hw_vui_matrix = 9u;
                sess->hw_vui_full_range = 0u;
            }
        } else if (req->flags & DIJUN_VPU_FLAG_HDR_PQ) {
            if (!sess->hw_vui_present) {
                sess->hw_vui_present = 1u;
                sess->hw_vui_primaries = 9u;
                sess->hw_vui_transfer = 16u;
                sess->hw_vui_matrix = 9u;
                sess->hw_vui_full_range = 0u;
            }
        } else if (sess->is_encoder && sess->hw_dyn_hdr_profile != DIJUN_DYN_HDR_ENC_PROFILE_NONE &&
                   sess->hw_dyn_hdr_profile != 0xFFu && !sess->hw_vui_present) {
            sess->hw_vui_present = 1u;
            sess->hw_vui_primaries = 9u;
            sess->hw_vui_transfer = (sess->hw_dyn_hdr_profile == DIJUN_DYN_HDR_ENC_PROFILE_8_1) ? 16u : 18u;
            sess->hw_vui_matrix = 9u;
            sess->hw_vui_full_range = 0u;
        }
    }
    sess->ext_pool_mode = (!sess->is_encoder && (req->flags & DIJUN_VPU_FLAG_EXT_POOL_MODE)) ? 1 : 0;
    sess->ext_afbc_active = (!sess->is_encoder && (req->flags & DIJUN_VPU_FLAG_AFBC_OUT) &&
                             (ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_PP0_AFBC)) ? 1 : 0;

    (void)dijun_vpu_hw_mem_open_session(sess);

    int err = 0;
    if (sess->is_encoder) {
        int strict_hw_enc = dijun_vpu_strict_hw_enc_enabled();
        if (!strict_hw_enc &&
            sess->codec_type == DIJUN_VPU_CODEC_AVC && sess->width <= 4096u && sess->height <= 4096u) {
            if (dijun_h264_sw_ctx_init(&sess->sw_h264, sess->width, sess->height,
                                       sess->fps, sess->bitrate, sess->gop) != 0) {
                err = -ENOMEM;
            }
        }
        if (err == 0) {
            int enc_err = dijun_vpu_hw_enc_init_session(ctx, sess);
            if (strict_hw_enc &&
                (enc_err != 0 ||
                 (sess->enc_engine != DIJUN_ENC_ENGINE_HW_VC8000E &&
                  sess->enc_engine != DIJUN_ENC_ENGINE_OSS_VCMD))) {
                err = (enc_err != 0) ? enc_err : -ENODEV;
            }
        }
    } else {
        err = dijun_vpu_hw_dec_init_session(ctx, sess);
        /* Anti-Gray Contract: NEVER create a silent SW fallback decoder session! */
        if (err != 0 ||
            (sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D &&
             sess->dec_engine != DIJUN_DEC_ENGINE_OSS_VCMD)) {
            err = (err != 0) ? err : -ENODEV;
        }
    }

    if (err != 0) {
        dijun_vpu_hw_session_destroy(ctx, sess);
        return err;
    }

    uint64_t yuv_sz64 = (uint64_t)sess->stride_bytes * (uint64_t)sess->slice_height * 3ULL / 2ULL;
    uint32_t yuv_sz = (yuv_sz64 > 0x7FFFFFFFULL) ? 0x7FFFFFFFu : (uint32_t)yuv_sz64;
    uint32_t bs_sz = sess->is_encoder
                         ? DIJUN_VPU_MAX_PKT_BYTES_V2
                         : dijun_vpu_dec_in_buf_bytes(sess->width, sess->height);

    resp->in_buf_size = sess->is_encoder ? yuv_sz : bs_sz;
    resp->out_buf_size = sess->is_encoder ? bs_sz : yuv_sz;
    resp->hw_session_active = (sess->enc_engine == DIJUN_ENC_ENGINE_HW_VC8000E ||
                               sess->enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD ||
                               sess->dec_engine == DIJUN_DEC_ENGINE_HW_VC8000D ||
                               sess->dec_engine == DIJUN_DEC_ENGINE_OSS_VCMD) ? 1u : 0u;
    resp->stride = sess->stride_bytes;
    resp->slice_height = sess->slice_height;
    resp->min_out_bufs = sess->is_encoder ? 2u : 8u;
    resp->active_flags = (sess->ext_pool_mode ? DIJUN_VPU_FLAG_EXT_POOL_MODE : 0u) |
                         (sess->ext_afbc_active ? DIJUN_VPU_FLAG_AFBC_OUT : 0u);

    if (!sess->is_encoder) {
        __atomic_add_fetch(&ctx->active_dec_sessions, 1u, __ATOMIC_ACQ_REL);
        sess->dec_count_tracked = 1u;
    }

    *out_sess = sess;
    return 0;
}

void dijun_vpu_hw_session_destroy(struct dijun_vpu_hw_ctx *ctx,
                                  struct dijun_vpu_hw_session *sess)
{
    if (!sess) return;
    if (!ctx) ctx = sess->ctx;

    if (ctx && sess->dec_count_tracked) {
        sess->dec_count_tracked = 0u;
        __atomic_sub_fetch(&ctx->active_dec_sessions, 1u, __ATOMIC_ACQ_REL);
    }

    pthread_mutex_lock(&sess->op_mu);
    dijun_h264_sw_ctx_free(&sess->sw_h264);
    dijun_vpu_sw_dec_ctx_free(&sess->sw_dec);
    dijun_vpu_pts_rpu_clear(sess);
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;

    /* 1. Stop & release hardware engines FIRST so VCMD ceases all DMA! */
    if (ctx) {
        dijun_vpu_hw_enc_release_session(ctx, sess);
        dijun_vpu_hw_dec_release_session(ctx, sess);
    }

    /* 2. Unmap all external IOVAs, close dup'd DMA-BUF fds, and close private memmap_fd */
    dijun_vpu_hw_mem_close_session(sess);
    pthread_mutex_unlock(&sess->op_mu);

    pthread_mutex_destroy(&sess->buf_mu);
    pthread_mutex_destroy(&sess->op_mu);
    free(sess);
}

int dijun_vpu_hw_process_frame(struct dijun_vpu_hw_session *sess,
                               const struct dijun_vpu_process_req_v2 *req,
                               int in_fd, int out_fd,
                               struct dijun_vpu_process_resp_v2 *resp)
{
    if (!sess || !req || !resp) return -EINVAL;
    pthread_mutex_lock(&sess->op_mu);
    sess->last_out_rpu_len = 0u;
    int rc = sess->is_encoder
                 ? dijun_vpu_hw_enc_process_frame(sess, req, in_fd, out_fd, resp)
                 : dijun_vpu_hw_dec_process_frame(sess, req, in_fd, out_fd, resp);
    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

int dijun_vpu_hw_flush(struct dijun_vpu_hw_session *sess, uint32_t port_mask)
{
    if (!sess) return -EINVAL;
    pthread_mutex_lock(&sess->op_mu);
    if (sess->is_encoder) {
        dijun_vpu_hw_enc_flush(sess);
    } else {
        dijun_vpu_hw_dec_flush(sess, port_mask);
    }
    pthread_mutex_unlock(&sess->op_mu);
    return 0;
}

int dijun_vpu_hw_drain_eos_fd(struct dijun_vpu_hw_session *sess,
                              const struct dijun_vpu_process_req_v2 *req,
                              int out_fd,
                              struct dijun_vpu_process_resp_v2 *resp)
{
    if (!sess || !resp) return -EINVAL;
    pthread_mutex_lock(&sess->op_mu);
    sess->last_out_rpu_len = 0u;
    struct dijun_vpu_process_req_v2 def_req;
    if (!req) {
        memset(&def_req, 0, sizeof(def_req));
        def_req.session_id = sess->session_id;
        def_req.flags = DIJUN_VPU_FLAG_EOS;
        def_req.width = sess->width;
        def_req.height = sess->height;
        req = &def_req;
    }
    int rc = sess->is_encoder
                 ? dijun_vpu_hw_enc_drain_eos(sess, req, out_fd, resp)
                 : dijun_vpu_hw_dec_drain_eos(sess, req, out_fd, resp);
    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

int dijun_vpu_hw_drain_eos(struct dijun_vpu_hw_session *sess,
                           struct dijun_vpu_process_resp_v2 *resp)
{
    return dijun_vpu_hw_drain_eos_fd(sess, NULL, -1, resp);
}
