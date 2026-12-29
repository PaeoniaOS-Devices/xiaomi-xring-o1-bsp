/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p2_3b_vpp_xplayer.c - Host Normal/ASan+UBSan+LSan/TSan unit tests for
 * dijun_vpp_router and dijun_xplayer_wfd (P2-3B).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_vpp_router.h"
#include "dijun_xplayer_wfd.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        return 1; \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static bool write_bytes(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t n = write(fd, data, len);
    int crc = close(fd);
    return (n == (ssize_t)len) && (crc == 0);
}

static dijun_vpp_dmabuf_desc_t make_desc(uint32_t w, uint32_t h)
{
    uint32_t stride = (w + 127u) & ~127u;
    uint64_t sz = (uint64_t)stride * (uint64_t)h * 2u;
    dijun_vpp_dmabuf_desc_t d = {
        .fd = 10,
        .width = w,
        .height = h,
        .stride_bytes = stride,
        .fourcc = 0x3231564Eu, /* NV12 */
        .offset = 0u,
        .size = sz,
        .alloc_size = sz,
        .is_afbc = false,
    };
    return d;
}

static int test_vpp_router(const char *tmp_dir)
{
    /* Config parsing (mixed with vpu_engine.conf keys) */
    static const char k_conf[] =
        "# shared config\n"
        "DIJUN_VPU_ENC_ENGINE=stock\n"
        "DIJUN_VPP_CSC_ENGINE=auto\n"
        "DIJUN_VPP_FRC_POLICY=oss-fallback\n"
        "DIJUN_VPP_RS_POLICY=stock\n"
        "DIJUN_VPP_AIE_POLICY=opencl\n"
        "DIJUN_VPP_DYN_HDR_POLICY=cb1_24\n";
    dijun_vpp_config_t cfg;
    CHECK(dijun_vpp_config_parse_buffer(k_conf, strlen(k_conf), &cfg) == 0, "parse conf");
    CHECK(cfg.frc_policy == DIJUN_VPP_NPU_OSS_FALLBACK &&
              cfg.rs_policy == DIJUN_VPP_NPU_STOCK &&
              cfg.aie_policy == DIJUN_VPP_AIE_OPENCL &&
              cfg.dyn_hdr_policy == DIJUN_VPP_DYN_HDR_CB1_24,
          "parsed policies");
    CHECK(dijun_vpp_config_parse_buffer("DIJUN_VPP_FRC_POLICY=bogus\n", 27u, &cfg) == -EINVAL,
          "reject bad frc policy");

    /* P1-5: dijun_vpp_router_create() MUST reject path traversal with NULL + errno=EINVAL */
    dijun_vpp_config_t evil_cfg;
    dijun_vpp_config_default(&evil_cfg);
    (void)snprintf(evil_cfg.opencl_loader_lib, sizeof(evil_cfg.opencl_loader_lib), "%s", "/vendor/../../../evil_cl.so");
    errno = 0;
    CHECK(dijun_vpp_router_create(&evil_cfg) == NULL && errno == EINVAL, "create rejects traversal opencl");
    dijun_vpp_config_default(&evil_cfg);
    (void)snprintf(evil_cfg.npu_nnrt_lib, sizeof(evil_cfg.npu_nnrt_lib), "%s", "../evil_nnrt.so");
    errno = 0;
    CHECK(dijun_vpp_router_create(&evil_cfg) == NULL && errno == EINVAL, "create rejects traversal nnrt");

    /* Default safe router (all optional off) */
    dijun_vpp_router_t *r = dijun_vpp_router_create(NULL);
    CHECK(r != NULL, "router create");
    dijun_vpp_dmabuf_desc_t src = make_desc(1920u, 1080u);
    dijun_vpp_dmabuf_desc_t dst = make_desc(1920u, 1080u);
    dijun_vpp_decision_t dec;
    CHECK(dijun_vpp_route_frc(r, &src, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS &&
              dec.reason == DIJUN_VPP_REASON_DISABLED && !dec.vdsp_required, "frc default off");
    CHECK(dijun_vpp_route_rs(r, &src, 2u, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS, "rs default off");
    CHECK(dijun_vpp_route_aie(r, &src, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS, "aie default off");
    CHECK(dijun_vpp_route_dyn_hdr(r, &src, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS, "dyn_hdr default off");

    /* CSC priority: PP0 -> RCH_V -> VEU (even only) -> GPU */
    dijun_vpp_csc_caps_t c_pp0 = {true, true, true, true};
    CHECK(dijun_vpp_route_csc(r, &src, &dst, &c_pp0, &dec) == 0 &&
              dec.engine == DIJUN_VPP_ENGINE_VC9000D_PP0 && dec.zero_copy, "csc pp0");
    dijun_vpp_csc_caps_t c_rch = {false, true, true, true};
    CHECK(dijun_vpp_route_csc(r, &src, &dst, &c_rch, &dec) == 0 &&
              dec.engine == DIJUN_VPP_ENGINE_DPU_RCH_V, "csc rch_v");
    dijun_vpp_csc_caps_t c_veu = {false, false, true, true};
    CHECK(dijun_vpp_route_csc(r, &src, &dst, &c_veu, &dec) == 0 &&
              dec.engine == DIJUN_VPP_ENGINE_DPU_VEU_2D && !dec.rejected_odd_veu, "csc veu even");

    /* Odd width or height MUST refuse VEU and fall back to Mali GPU */
    dijun_vpp_dmabuf_desc_t odd_w = make_desc(1921u, 1080u);
    dijun_vpp_dmabuf_desc_t odd_h = make_desc(1920u, 1081u);
    CHECK(dijun_vpp_route_csc(r, &odd_w, &dst, &c_veu, &dec) == 0 &&
              dec.engine == DIJUN_VPP_ENGINE_MALI_GPU && dec.rejected_odd_veu &&
              dec.reason == DIJUN_VPP_REASON_ODD_VEU_FALLBACK &&
              strcmp(dec.hook_target, "PanVK/ANGLE") == 0,
          "odd width refuses veu -> gpu");
    CHECK(dijun_vpp_route_csc(r, &src, &odd_h, &c_veu, &dec) == 0 &&
              dec.engine == DIJUN_VPP_ENGINE_MALI_GPU && dec.rejected_odd_veu,
          "odd dst height refuses veu -> gpu");

    /* P2-1: Odd resolution rejecting VEU without Mali GPU MUST fall back to CPU without bumping csc_gpu_fallback */
    dijun_vpp_stats_t st_b, st_a;
    CHECK(dijun_vpp_router_get_stats(r, &st_b) == 0, "stats before nogpu");
    dijun_vpp_csc_caps_t c_veu_nogpu = {false, false, true, false};
    CHECK(dijun_vpp_route_csc(r, &odd_w, &dst, &c_veu_nogpu, &dec) == 0 &&
              dec.engine == DIJUN_VPP_ENGINE_CPU && dec.rejected_odd_veu, "odd veu nogpu -> cpu");
    CHECK(dijun_vpp_router_get_stats(r, &st_a) == 0 &&
              st_a.csc_gpu_fallback == st_b.csc_gpu_fallback &&
              st_a.csc_odd_veu_rejected == st_b.csc_odd_veu_rejected + 1u,
          "nogpu fallback does not bump csc_gpu_fallback");

    /* Invalid DMA-BUF descriptor overflow check */
    dijun_vpp_dmabuf_desc_t bad_ovf = src;
    bad_ovf.offset = UINT64_MAX - 8u;
    bad_ovf.size = 32u;
    CHECK(dijun_vpp_route_csc(r, &bad_ovf, &dst, &c_pp0, &dec) == -EINVAL &&
              dec.reason == DIJUN_VPP_REASON_INVALID_DESC, "overflow dmabuf rejected");

    /* FRC 4-tier whitelist & VPMN header verification */
    CHECK(dijun_vpp_frc_res_supported(1920u, 1088u) && dijun_vpp_frc_res_supported(1088u, 1920u) &&
              dijun_vpp_frc_res_supported(1280u, 736u) && dijun_vpp_frc_res_supported(736u, 1280u) &&
              !dijun_vpp_frc_res_supported(1920u, 1080u), "frc whitelist exact");
    CHECK(dijun_vpp_rs_res_supported(1280u, 720u, 2u) && dijun_vpp_rs_res_supported(720u, 1280u, 2u) &&
              dijun_vpp_rs_res_supported(960u, 544u, 2u) && dijun_vpp_rs_res_supported(544u, 960u, 2u) &&
              dijun_vpp_rs_res_supported(640u, 368u, 3u) && dijun_vpp_rs_res_supported(368u, 640u, 3u) &&
              !dijun_vpp_rs_res_supported(1280u, 720u, 3u) && !dijun_vpp_rs_res_supported(640u, 368u, 2u),
          "rs whitelist exact");

    dijun_vpp_config_default(&cfg);
    cfg.frc_policy = DIJUN_VPP_NPU_STOCK;
    cfg.rs_policy = DIJUN_VPP_NPU_OSS_FALLBACK;
    cfg.aie_policy = DIJUN_VPP_AIE_OPENCL;
    cfg.opencl_loader_available = true;
    cfg.dyn_hdr_policy = DIJUN_VPP_DYN_HDR_CB1_24;
    cfg.cb1_24_available = true;
    (void)snprintf(cfg.npu_model_dir, sizeof(cfg.npu_model_dir), "%s", tmp_dir);
    CHECK(dijun_vpp_router_set_config(r, &cfg) == 0, "set cfg");

    /* Missing files -> safe bypass */
    dijun_vpp_dmabuf_desc_t f1088 = make_desc(1920u, 1088u);
    CHECK(dijun_vpp_route_frc(r, &f1088, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS &&
              dec.reason == DIJUN_VPP_REASON_MODEL_MISSING && dec.degraded_bypass, "missing nb bypass");

    /* Unsupported resolution -> safe bypass */
    CHECK(dijun_vpp_route_frc(r, &src, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS &&
              dec.reason == DIJUN_VPP_REASON_UNSUPPORTED_RES, "unsupported frc res");

    /* Synthetic VPMN files for FRC (me/mc_<H>x<W>.nb) with real 64B header floor + non-zero version */
    uint8_t vpmn_stub[64];
    memset(vpmn_stub, 0, sizeof(vpmn_stub));
    vpmn_stub[0] = 'V'; vpmn_stub[1] = 'P'; vpmn_stub[2] = 'M'; vpmn_stub[3] = 'N';
    vpmn_stub[4] = 0x20u; vpmn_stub[5] = 0x00u; vpmn_stub[6] = 0x01u; vpmn_stub[7] = 0x00u;
    uint8_t vpmn_trunc4[4] = {'V', 'P', 'M', 'N'};
    uint8_t vpmn_ver0[64];
    memset(vpmn_ver0, 0, sizeof(vpmn_ver0));
    vpmn_ver0[0] = 'V'; vpmn_ver0[1] = 'P'; vpmn_ver0[2] = 'M'; vpmn_ver0[3] = 'N';
    uint8_t bad_magic[64];
    memset(bad_magic, 0, sizeof(bad_magic));
    bad_magic[0] = 'N'; bad_magic[1] = 'O'; bad_magic[2] = 'P'; bad_magic[3] = 'E';
    bad_magic[4] = 1u;
    char p_me[320], p_mc[320], p_sy[320], p_suv[320];
    (void)snprintf(p_me, sizeof(p_me), "%s/me_1088x1920.nb", tmp_dir);
    (void)snprintf(p_mc, sizeof(p_mc), "%s/mc_1088x1920.nb", tmp_dir);
    (void)snprintf(p_sy, sizeof(p_sy), "%s/sr_2x_y1280x720.nb", tmp_dir);
    (void)snprintf(p_suv, sizeof(p_suv), "%s/sr_2x_uv1280x720.nb", tmp_dir);

    /* P1-4: 4-byte truncated VPMN and 64-byte zero-version VPMN MUST be rejected */
    CHECK(write_bytes(p_me, vpmn_trunc4, sizeof(vpmn_trunc4)), "write trunc4 me");
    CHECK(write_bytes(p_mc, vpmn_trunc4, sizeof(vpmn_trunc4)), "write trunc4 mc");
    CHECK(dijun_vpp_route_frc(r, &f1088, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS &&
              dec.reason == DIJUN_VPP_REASON_MODEL_BAD_MAGIC && !dec.stage0.valid_vpmn,
          "trunc4 vpmn rejected");
    CHECK(write_bytes(p_me, vpmn_ver0, sizeof(vpmn_ver0)), "write ver0 me");
    CHECK(write_bytes(p_mc, vpmn_stub, sizeof(vpmn_stub)), "write good mc");
    CHECK(dijun_vpp_route_frc(r, &f1088, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS &&
              dec.reason == DIJUN_VPP_REASON_MODEL_BAD_MAGIC,
          "zero-version vpmn rejected");

    CHECK(write_bytes(p_me, vpmn_stub, sizeof(vpmn_stub)), "write me");
    CHECK(write_bytes(p_mc, bad_magic, sizeof(bad_magic)), "write bad mc");
    CHECK(dijun_vpp_route_frc(r, &f1088, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_BYPASS &&
              dec.reason == DIJUN_VPP_REASON_MODEL_BAD_MAGIC, "bad magic bypass");

    CHECK(write_bytes(p_mc, vpmn_stub, sizeof(vpmn_stub)), "write good mc");
    CHECK(dijun_vpp_route_frc(r, &f1088, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_VIP9000_NPU &&
              dec.stage0.valid_vpmn && dec.stage0.power_mode == 1u && dec.stage0.max_jobs == 1u &&
              dec.stage1.valid_vpmn && dec.stage1.power_mode == 2u && dec.stage1.max_jobs == 2u &&
              !dec.vdsp_required, "frc active valid vpmn");

    /* RS oss-fallback with oss unavailable -> VIP9000 stock; available -> oss_npu_nnrt */
    CHECK(write_bytes(p_sy, vpmn_stub, sizeof(vpmn_stub)), "write sr y");
    CHECK(write_bytes(p_suv, vpmn_stub, sizeof(vpmn_stub)), "write sr uv");
    dijun_vpp_dmabuf_desc_t r720 = make_desc(1280u, 720u);
    CHECK(dijun_vpp_route_rs(r, &r720, 2u, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_VIP9000_NPU &&
              dec.reason == DIJUN_VPP_REASON_OSS_UNAVAILABLE, "rs oss fallback");
    cfg.oss_npu_nnrt_available = true;
    CHECK(dijun_vpp_router_set_config(r, &cfg) == 0, "set oss avail");
    CHECK(dijun_vpp_route_rs(r, &r720, 2u, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_OSS_NPU_NNRT &&
              dec.reason == DIJUN_VPP_REASON_OK && !dec.vdsp_required, "rs oss active");

    /* AIE & SpatialDap slots */
    CHECK(dijun_vpp_route_aie(r, &src, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_OPENCL_SLOT &&
              !dec.vdsp_required, "aie opencl slot");
    CHECK(dijun_vpp_route_dyn_hdr(r, &src, &dec) == 0 && dec.engine == DIJUN_VPP_ENGINE_CB1_24_SLOT &&
              !dec.vdsp_required, "dyn_hdr cb1 slot");

    dijun_vpp_router_destroy(r);
    return 0;
}

/* Mock /dev/xplayer ops with real pipe() fds for genuine fd_delta verification. */
struct mock_xp {
    pthread_mutex_t mu;
    bool open_busy;
    bool dev_open;
    int  dev_fd;
    uint32_t last_init_flags;
    uint32_t present_idx;
    uint32_t deinit_count;
    int  inject_eintr_once;
    uint8_t read_buf[256];
    size_t read_len;
    size_t read_pos;
    size_t max_chunk;
};

static int mock_open(void *u, const char *path, int flags)
{
    (void)path;
    struct mock_xp *m = (struct mock_xp *)u;
    if ((flags & O_CLOEXEC) == 0) return -EINVAL;
    pthread_mutex_lock(&m->mu);
    if (m->open_busy || m->dev_open) {
        pthread_mutex_unlock(&m->mu);
        return -EBUSY;
    }
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) {
        int e = -errno;
        pthread_mutex_unlock(&m->mu);
        return e;
    }
    close(fds[1]);
    m->dev_open = true;
    m->dev_fd = fds[0];
    pthread_mutex_unlock(&m->mu);
    return fds[0];
}

static int mock_close(void *u, int fd)
{
    struct mock_xp *m = (struct mock_xp *)u;
    pthread_mutex_lock(&m->mu);
    if (m->dev_open && fd == m->dev_fd) {
        m->dev_open = false;
        m->dev_fd = -1;
    }
    pthread_mutex_unlock(&m->mu);
    return (close(fd) == 0) ? 0 : -errno;
}

static int mock_ioctl(void *u, int fd, unsigned long req, void *arg)
{
    (void)fd;
    struct mock_xp *m = (struct mock_xp *)u;
    pthread_mutex_lock(&m->mu);
    int rc = 0;
    if (req == (unsigned long)DIJUN_XPLAYER_SLICE_INIT) {
        uint32_t fl = (uint32_t)(uintptr_t)arg;
        if (fl == 0u || (fl & ~DIJUN_XPLAYER_VALID_FLAGS) != 0u ||
            ((fl & DIJUN_XPLAYER_FLAG_SINK) && (fl & DIJUN_XPLAYER_FLAG_SOURCE))) {
            rc = -EINVAL;
        } else {
            m->last_init_flags = fl;
        }
    } else if (req == (unsigned long)DIJUN_XPLAYER_SLICE_DEINIT) {
        m->deinit_count++;
    } else if (req == (unsigned long)DIJUN_XPLAYER_SLICE_PRESENT_INDEX) {
        m->present_idx = (uint32_t)(uintptr_t)arg;
    } else {
        rc = -ENOTTY;
    }
    pthread_mutex_unlock(&m->mu);
    return rc;
}

static int mock_poll(void *u, struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
    (void)timeout_ms;
    struct mock_xp *m = (struct mock_xp *)u;
    pthread_mutex_lock(&m->mu);
    if (m->inject_eintr_once > 0) {
        m->inject_eintr_once--;
        pthread_mutex_unlock(&m->mu);
        return -EINTR;
    }
    bool ready = (m->read_pos < m->read_len);
    pthread_mutex_unlock(&m->mu);
    if (nfds > 0u) fds[0].revents = ready ? POLLIN : 0;
    return ready ? 1 : 0;
}

static ssize_t mock_read(void *u, int fd, void *buf, size_t len)
{
    (void)fd;
    struct mock_xp *m = (struct mock_xp *)u;
    pthread_mutex_lock(&m->mu);
    if (m->read_pos >= m->read_len) {
        pthread_mutex_unlock(&m->mu);
        return 0;
    }
    size_t avail = m->read_len - m->read_pos;
    size_t take = (len < avail) ? len : avail;
    if (m->max_chunk > 0u && take > m->max_chunk) take = m->max_chunk;
    memcpy(buf, m->read_buf + m->read_pos, take);
    m->read_pos += take;
    pthread_mutex_unlock(&m->mu);
    return (ssize_t)take;
}

static int make_real_fd(void)
{
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) return -1;
    close(fds[1]);
    return fds[0];
}

static int test_xplayer_wfd(void)
{
    /* Default OFF */
    dijun_xplayer_client_t *off = dijun_xplayer_client_create(false, NULL, NULL);
    CHECK(off != NULL, "create off");
    dijun_xplayer_source_cfg_t scfg = {1920u, 1080u, 4u, 0u, 0u, 100};
    uint32_t slice_sz = 0u;
    CHECK(dijun_xplayer_init_source(off, &scfg, &slice_sz) == -ENOTSUP, "off returns -ENOTSUP");
    dijun_xplayer_client_destroy(off);

    /* Slice size math */
    CHECK(dijun_xplayer_calc_slice_size(1080u, 4u, &slice_sz) == 0 && slice_sz == 320u, "ALIGN(1080/4,64)=320");
    CHECK(dijun_xplayer_calc_slice_size(2160u, 4u, &slice_sz) == 0 && slice_sz == 576u, "ALIGN(2160/4,64)=576");
    CHECK(dijun_xplayer_calc_slice_size(1080u, 0u, &slice_sz) == -EINVAL, "slice_num 0");
    CHECK(dijun_xplayer_calc_slice_size(1080u, 5u, &slice_sz) == -EINVAL, "slice_num 5");

    /* 16B DPU 0xC104 TLB cmdlist payload */
    struct dijun_xplayer_cmdlist_config tlb;
    uint64_t pa = 0x0000000123456000ULL;
    CHECK(dijun_xplayer_build_tlb_cmdlist_config(pa, &tlb) == 0, "build tlb");
    CHECK(tlb.write_value[0] == ((0xC104u >> 2) | (0xFFFu << 19)) &&
              tlb.write_value[1] == 0x23456000u &&
              tlb.write_value[2] == 0x00000001u &&
              tlb.write_value[3] == 0x23456000u,
          "tlb exact words");
    CHECK(dijun_xplayer_verify_tlb_cmdlist_config(&tlb, pa), "verify tlb ok");
    CHECK(!dijun_xplayer_verify_tlb_cmdlist_config(&tlb, pa + 0x1000ULL), "verify tlb mismatch");
    CHECK(dijun_xplayer_build_tlb_cmdlist_config(0u, &tlb) == -EINVAL, "tlb zero rejected");
    CHECK(dijun_xplayer_build_tlb_cmdlist_config(0x1234ULL, &tlb) == -EINVAL, "tlb unaligned rejected");

    /* Source lifecycle + rotation/flip reject + -EBUSY + short-read + EINTR + fd_delta==0 */
    struct mock_xp mx;
    memset(&mx, 0, sizeof(mx));
    pthread_mutex_init(&mx.mu, NULL);
    dijun_xplayer_ops_t ops = {&mx, mock_open, mock_close, mock_ioctl, mock_read, mock_poll};

    dijun_xplayer_client_t *cli = dijun_xplayer_client_create(true, "/dev/mock_xp", &ops);
    CHECK(cli != NULL, "create cli");

    dijun_xplayer_source_cfg_t bad_rot = scfg;
    bad_rot.rotation = 90u;
    CHECK(dijun_xplayer_init_source(cli, &bad_rot, &slice_sz) == -EINVAL, "rot rejected");
    dijun_xplayer_source_cfg_t bad_flip = scfg;
    bad_flip.flip = 1u;
    CHECK(dijun_xplayer_init_source(cli, &bad_flip, &slice_sz) == -EINVAL, "flip rejected");

    mx.open_busy = true;
    CHECK(dijun_xplayer_init_source(cli, &scfg, &slice_sz) == -EBUSY, "-EBUSY reported");
    mx.open_busy = false;

    CHECK(dijun_xplayer_init_source(cli, &scfg, &slice_sz) == 0 && slice_sz == 320u &&
              mx.last_init_flags == 0x6u && dijun_xplayer_get_role(cli) == DIJUN_XPLAYER_ROLE_SOURCE,
          "init source 0x6");

    /* Valid ENC_SLICE delivered with 11-byte short reads + EINTR retry */
    int fd_ok = make_real_fd();
    CHECK(fd_ok >= 0, "pipe fd_ok");
    struct dijun_xplayer_info ev1;
    memset(&ev1, 0, sizeof(ev1));
    ev1.type = DIJUN_XPLAYER_INFO_ENC_SLICE;
    ev1.slice_info.fd = fd_ok;
    ev1.slice_info.offset = 0;
    ev1.slice_info.length = 4096;
    ev1.slice_info.slice_index = 2;
    ev1.slice_info.pts = 12345678LL;

    /* Invalid slice_index=9 with real fd -> MUST auto-close fd inside poll_event */
    int fd_bad = make_real_fd();
    CHECK(fd_bad >= 0, "pipe fd_bad");
    struct dijun_xplayer_info ev2;
    memset(&ev2, 0, sizeof(ev2));
    ev2.type = DIJUN_XPLAYER_INFO_ENC_SLICE;
    ev2.slice_info.fd = fd_bad;
    ev2.slice_info.offset = 0;
    ev2.slice_info.length = 2048;
    ev2.slice_info.slice_index = 9;

    /* P1-6: offset + length signed int32 overflow with real fd -> MUST reject and close fd */
    int fd_ovf = make_real_fd();
    CHECK(fd_ovf >= 0, "pipe fd_ovf");
    struct dijun_xplayer_info ev3;
    memset(&ev3, 0, sizeof(ev3));
    ev3.type = DIJUN_XPLAYER_INFO_ENC_SLICE;
    ev3.slice_info.fd = fd_ovf;
    ev3.slice_info.offset = INT32_MAX - 10;
    ev3.slice_info.length = 100;
    ev3.slice_info.slice_index = 1;

    memcpy(mx.read_buf, &ev1, 32u);
    memcpy(mx.read_buf + 32u, &ev2, 32u);
    memcpy(mx.read_buf + 64u, &ev3, 32u);
    mx.read_len = 96u;
    mx.read_pos = 0u;
    mx.max_chunk = 11u;
    mx.inject_eintr_once = 1;

    struct dijun_xplayer_info out_ev;
    CHECK(dijun_xplayer_poll_event(cli, 100, &out_ev) == 32 &&
              out_ev.type == DIJUN_XPLAYER_INFO_ENC_SLICE &&
              out_ev.slice_info.fd == fd_ok &&
              out_ev.slice_info.slice_index == 2 &&
              out_ev.slice_info.pts == 12345678LL,
          "poll valid short-read enc_slice");
    CHECK(dijun_xplayer_release_slice(cli, &out_ev) == 0 && out_ev.slice_info.fd == -1, "release slice");

    CHECK(dijun_xplayer_poll_event(cli, 100, &out_ev) == -EBADMSG, "invalid slice rejected and closed");
    CHECK(dijun_xplayer_poll_event(cli, 100, &out_ev) == -EBADMSG, "overflow slice rejected and closed");
    CHECK(dijun_xplayer_poll_event(cli, 100, &out_ev) == -ETIMEDOUT, "empty queue timeout");

    dijun_xplayer_stats_t st;
    CHECK(dijun_xplayer_get_stats(cli, &st) == 0 &&
              st.short_reads_continued >= 4u &&
              st.eintr_retries == 1u &&
              st.enc_slices_received == 1u &&
              st.enc_slices_released == 1u &&
              st.enc_slices_rejected_closed == 2u,
          "source stats exact");
    CHECK(dijun_xplayer_deinit(cli) == 0 && mx.deinit_count == 1u, "deinit called");

    /* Sink lifecycle & PRESENT_INDEX bounds + P1-6 ENC_SLICE rejected on SINK role */
    dijun_xplayer_sink_cfg_t kcfg = {4u, 100};
    CHECK(dijun_xplayer_init_sink(cli, &kcfg) == 0 && mx.last_init_flags == 0x5u &&
              dijun_xplayer_get_role(cli) == DIJUN_XPLAYER_ROLE_SINK, "init sink 0x5");
    CHECK(dijun_xplayer_set_present_index(cli, 3u) == 0 && mx.present_idx == 3u, "present idx 3 ok");
    CHECK(dijun_xplayer_set_present_index(cli, 4u) == -EINVAL, "present idx 4 rejected");
    int fd_sink_bad = make_real_fd();
    CHECK(fd_sink_bad >= 0, "pipe fd_sink_bad");
    struct dijun_xplayer_info ev_sink;
    memset(&ev_sink, 0, sizeof(ev_sink));
    ev_sink.type = DIJUN_XPLAYER_INFO_ENC_SLICE;
    ev_sink.slice_info.fd = fd_sink_bad;
    ev_sink.slice_info.offset = 0;
    ev_sink.slice_info.length = 128;
    ev_sink.slice_info.slice_index = 0;
    memcpy(mx.read_buf, &ev_sink, 32u);
    mx.read_len = 32u;
    mx.read_pos = 0u;
    mx.max_chunk = 32u;
    CHECK(dijun_xplayer_poll_event(cli, 100, &out_ev) == -EBADMSG, "sink rejects ENC_SLICE and closes fd");
    dijun_xplayer_client_destroy(cli);
    CHECK(mx.deinit_count == 2u && !mx.dev_open, "destroy deinits and closes");
    pthread_mutex_destroy(&mx.mu);
    return 0;
}

struct mt_vpp_arg {
    dijun_vpp_router_t *r;
    int tid;
    int failed;
};

static void *mt_vpp_worker(void *arg)
{
    struct mt_vpp_arg *a = (struct mt_vpp_arg *)arg;
    dijun_vpp_csc_caps_t caps = {false, false, true, true};
    for (int i = 0; i < 200; i++) {
        dijun_vpp_dmabuf_desc_t s = make_desc(((i + a->tid) & 1) ? 1921u : 1920u, 1080u);
        dijun_vpp_dmabuf_desc_t d = make_desc(1920u, 1080u);
        dijun_vpp_decision_t dec;
        if (dijun_vpp_route_csc(a->r, &s, &d, &caps, &dec) != 0) {
            a->failed = 1;
            return NULL;
        }
        if (((i + a->tid) & 1) && dec.engine != DIJUN_VPP_ENGINE_MALI_GPU) {
            a->failed = 1;
            return NULL;
        }
        if (!((i + a->tid) & 1) && dec.engine != DIJUN_VPP_ENGINE_DPU_VEU_2D) {
            a->failed = 1;
            return NULL;
        }
    }
    return NULL;
}

struct mt_xp_arg {
    dijun_xplayer_client_t *cli;
    int failed;
};

static void *mt_xp_worker(void *arg)
{
    struct mt_xp_arg *a = (struct mt_xp_arg *)arg;
    for (int i = 0; i < 200; i++) {
        int rc = dijun_xplayer_set_present_index(a->cli, (uint8_t)(i % 4));
        if (rc != 0) {
            a->failed = 1;
            return NULL;
        }
        struct dijun_xplayer_cmdlist_config c;
        uint64_t pa = 0x10000000ULL + (uint64_t)i * 0x1000ULL;
        if (dijun_xplayer_build_tlb_cmdlist_config(pa, &c) != 0 ||
            !dijun_xplayer_verify_tlb_cmdlist_config(&c, pa)) {
            a->failed = 1;
            return NULL;
        }
    }
    return NULL;
}

static int test_tsan_concurrency(void)
{
    dijun_vpp_router_t *r = dijun_vpp_router_create(NULL);
    CHECK(r != NULL, "router create mt");
    pthread_t vt[4];
    struct mt_vpp_arg va[4];
    for (int i = 0; i < 4; i++) {
        va[i] = (struct mt_vpp_arg){r, i, 0};
        CHECK(pthread_create(&vt[i], NULL, mt_vpp_worker, &va[i]) == 0, "vt create");
    }
    for (int i = 0; i < 4; i++) {
        CHECK(pthread_join(vt[i], NULL) == 0 && va[i].failed == 0, "vt join");
    }
    dijun_vpp_stats_t vs;
    CHECK(dijun_vpp_router_get_stats(r, &vs) == 0 && vs.csc_requests == 800u &&
              vs.csc_odd_veu_rejected == 400u && vs.csc_veu == 400u, "vpp mt stats");
    dijun_vpp_router_destroy(r);

    struct mock_xp mx;
    memset(&mx, 0, sizeof(mx));
    pthread_mutex_init(&mx.mu, NULL);
    dijun_xplayer_ops_t ops = {&mx, mock_open, mock_close, mock_ioctl, mock_read, mock_poll};
    dijun_xplayer_client_t *cli = dijun_xplayer_client_create(true, "/dev/mock_xp", &ops);
    dijun_xplayer_sink_cfg_t kcfg = {4u, 50};
    CHECK(cli != NULL && dijun_xplayer_init_sink(cli, &kcfg) == 0, "sink init mt");

    pthread_t xt[4];
    struct mt_xp_arg xa[4];
    for (int i = 0; i < 4; i++) {
        xa[i] = (struct mt_xp_arg){cli, 0};
        CHECK(pthread_create(&xt[i], NULL, mt_xp_worker, &xa[i]) == 0, "xt create");
    }
    for (int i = 0; i < 4; i++) {
        CHECK(pthread_join(xt[i], NULL) == 0 && xa[i].failed == 0, "xt join");
    }
    dijun_xplayer_stats_t xs;
    CHECK(dijun_xplayer_get_stats(cli, &xs) == 0 && xs.present_index_updates == 800u, "xp mt stats");
    dijun_xplayer_client_destroy(cli);
    pthread_mutex_destroy(&mx.mu);
    return 0;
}

/* P0-3: Faithful simulation of kernel xring_xplayer_drv.c (fops.poll == NULL -> POLLIN immediately,
 * read() sleeps in wait_event_interruptible until XPLAYER_SLICE_DEINIT sets released=1 and wakes). */
struct sim_drv {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool dev_open;
    int  dev_fd;
    bool read_entered;
    bool deinited;
    int  deinit_count;
};

static int sim_open(void *u, const char *path, int flags)
{
    (void)path; (void)flags;
    struct sim_drv *d = (struct sim_drv *)u;
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) return -errno;
    close(fds[1]);
    pthread_mutex_lock(&d->mu);
    d->dev_open = true;
    d->dev_fd = fds[0];
    d->read_entered = false;
    d->deinited = false;
    pthread_mutex_unlock(&d->mu);
    return fds[0];
}

static int sim_close(void *u, int fd)
{
    struct sim_drv *d = (struct sim_drv *)u;
    pthread_mutex_lock(&d->mu);
    if (d->dev_open && fd == d->dev_fd) { d->dev_open = false; d->dev_fd = -1; }
    pthread_mutex_unlock(&d->mu);
    return (close(fd) == 0) ? 0 : -errno;
}

static int sim_ioctl(void *u, int fd, unsigned long req, void *arg)
{
    (void)fd; (void)arg;
    struct sim_drv *d = (struct sim_drv *)u;
    if (req == (unsigned long)DIJUN_XPLAYER_SLICE_INIT) return 0;
    if (req == (unsigned long)DIJUN_XPLAYER_SLICE_DEINIT) {
        pthread_mutex_lock(&d->mu);
        d->deinited = true;
        d->deinit_count++;
        pthread_cond_broadcast(&d->cv);
        pthread_mutex_unlock(&d->mu);
        return 0;
    }
    return 0;
}

static int sim_poll(void *u, struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
    (void)u; (void)timeout_ms;
    /* Kernel xplayer_fops.poll == NULL returns DEFAULT_POLLMASK with POLLIN immediately */
    if (nfds > 0u) fds[0].revents = POLLIN;
    return 1;
}

static ssize_t sim_read(void *u, int fd, void *buf, size_t len)
{
    (void)fd; (void)buf; (void)len;
    struct sim_drv *d = (struct sim_drv *)u;
    pthread_mutex_lock(&d->mu);
    d->read_entered = true;
    pthread_cond_broadcast(&d->cv);
    while (!d->deinited) {
        pthread_cond_wait(&d->cv, &d->mu);
    }
    pthread_mutex_unlock(&d->mu);
    return 0; /* EOF after DEINIT wake */
}

struct reader_arg {
    dijun_xplayer_client_t *cli;
    int rc;
};

static void *sim_reader_fn(void *arg)
{
    struct reader_arg *ra = (struct reader_arg *)arg;
    struct dijun_xplayer_info ev;
    ra->rc = dijun_xplayer_poll_event(ra->cli, 500, &ev);
    return NULL;
}

static int test_p0_3_no_deadlock(void)
{
    struct sim_drv sd;
    memset(&sd, 0, sizeof(sd));
    pthread_mutex_init(&sd.mu, NULL);
    pthread_cond_init(&sd.cv, NULL);
    dijun_xplayer_ops_t ops = {&sd, sim_open, sim_close, sim_ioctl, sim_read, sim_poll};

    for (int mode = 0; mode < 2; mode++) {
        dijun_xplayer_client_t *cli = dijun_xplayer_client_create(true, "/dev/sim_xp", &ops);
        CHECK(cli != NULL, "sim create");
        dijun_xplayer_source_cfg_t scfg = {1920u, 1080u, 4u, 0u, 0u, 500};
        uint32_t ssz = 0u;
        CHECK(dijun_xplayer_init_source(cli, &scfg, &ssz) == 0, "sim init");

        struct reader_arg ra = {cli, -999};
        pthread_t rt;
        CHECK(pthread_create(&rt, NULL, sim_reader_fn, &ra) == 0, "sim reader create");

        /* Wait until reader is actually blocked inside sim_read() */
        pthread_mutex_lock(&sd.mu);
        while (!sd.read_entered) {
            pthread_cond_wait(&sd.cv, &sd.mu);
        }
        pthread_mutex_unlock(&sd.mu);

        if (mode == 0) {
            CHECK(dijun_xplayer_deinit(cli) == 0, "deinit wakes reader");
            CHECK(pthread_join(rt, NULL) == 0 && ra.rc == 0, "reader exited cleanly on deinit");
            CHECK(sd.deinit_count == 1 && !sd.dev_open, "single deinit & closed");
            dijun_xplayer_client_destroy(cli);
        } else {
            dijun_xplayer_client_destroy(cli);
            CHECK(pthread_join(rt, NULL) == 0 && ra.rc == 0, "reader exited cleanly on destroy");
            CHECK(sd.deinit_count == 2 && !sd.dev_open, "destroy single deinit & closed");
        }
    }
    pthread_cond_destroy(&sd.cv);
    pthread_mutex_destroy(&sd.mu);
    return 0;
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc > 1) ? argv[1] : getenv("DIJUN_P2_3B_TMP_DIR");
    CHECK(tmp_dir != NULL && tmp_dir[0] != '\0', "tmp_dir required (must not use /tmp)");
    if (mkdir(tmp_dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "FAIL: cannot create tmp_dir\n");
        return 1;
    }

    int fd0 = count_open_fds();
    if (test_vpp_router(tmp_dir) != 0) return 1;
    if (test_xplayer_wfd() != 0) return 1;
    if (test_tsan_concurrency() != 0) return 1;
    if (test_p0_3_no_deadlock() != 0) return 1;
    int fd1 = count_open_fds();
    CHECK(fd0 == fd1, "fd leak detected: before=%d after=%d", fd0, fd1);

    printf("SUMMARY_P2_3B_VPP_XPLAYER pass=1 tsan_threads=4 p0_3_deadlock_check=OK fd_delta=%d fail=0\n", fd1 - fd0);
    return 0;
}
