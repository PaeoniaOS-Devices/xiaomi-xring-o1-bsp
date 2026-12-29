/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_cam_wave_c2_omx_ipc_e2e.c
 * Wave C2 (CAM-S4) End-to-End OMX IL + Real AF_UNIX SOCK_SEQPACKET IPC Closure Test:
 *   - Verifies "c2.xring.spatial_dap.encoder" registration via OMX_ComponentNameEnum/OMX_GetHandle
 *   - Verifies OMX_IndexExtDijunSpatialDapEncConfig & OMX_IndexExtDijunThermalState over IPC
 *   - Verifies DIJUN_VPU_OP_SET_DYN_HDR_RPU (12) & DIJUN_VPU_OP_QUERY_THERMAL (13)
 *   - Verifies Frame 0..1 splits CSD (24B CODECCONFIG) and VCL (SYNCFRAME + NAL_UNSPEC62 P8.4 RPU
 *     with complete rpu_data_mapping() + valid MPEG-2 CRC32)
 *   - Verifies L4 overheat returns -ESHUTDOWN across IPC while preserving
 *     DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP in OMX LastFrameFlags
 *
 * Usage: test_cam_wave_c2_omx_ipc_e2e <work_dir>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_VPU_BRIDGE_EMBED 1
#include "../src/vpu_ipc/dijun_vpu_ipc_server.c"
#include "../src/codec_vdi/dijun_vpu_codec_vdi.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed); \
    } else { \
        atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed); \
        fprintf(stderr, "[WAVE-C2-E2E FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

/* Minimal mock VC8000E silicon matching Wave C2 specs */
struct e2e_ewl {
    uint32_t magic;
    atomic_uint_fast64_t next_bus;
};
struct e2e_vcenc {
    uint32_t width;
    uint32_t height;
    uint32_t codec;
    uint32_t profile;
    uint32_t bit_depth;
    uint32_t fps;
    uint32_t bitrate;
};
struct e2e_state {
    struct e2e_ewl ewl;
    atomic_uint_fast32_t init_profile;
    atomic_uint_fast32_t init_bit_depth;
    atomic_uint_fast32_t init_codec;
};
static struct e2e_state g_e2e;

static int e2e_open(const char *path, int flags, ...)
{
    (void)flags;
    if (path && strcmp(path, "/dev/xring_venc") == 0) return 9101;
    errno = ENOENT;
    return -1;
}
static int e2e_ioctl(int fd, unsigned long req, void *arg)
{
    if (fd == 9101 && arg) {
        if (req == DIJUN_VENC_IOCH_GET_VCMD_ENABLE) {
            uint64_t en = 1u;
            memcpy(arg, &en, sizeof(en));
            return 0;
        }
        if (req == DIJUN_VENC_IOCH_GET_VCMD_PARAMETER) {
            struct dijun_venc_vcmd_cfg_param_v2 p;
            memset(&p, 0, sizeof(p));
            p.module_type = DIJUN_VCMD_MODULE_ENCODER;
            p.vcmd_core_num = 2u;
            p.vcmd_hw_version_id = (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1;
            memcpy(arg, &p, sizeof(p));
            return 0;
        }
    }
    errno = ENOTTY;
    return -1;
}
static int e2e_close(int fd)
{
    if (fd == 9101) return 0;
    return (fd >= 0) ? close(fd) : 0;
}
static void *e2e_dmabuf_init(int sec) { (void)sec; return &g_e2e.ewl; }
static void e2e_dmabuf_exit(pthread_t tid, pid_t pid) { (void)tid; (void)pid; }
static int e2e_map_iova(int fd, int flag, size_t sz, uint64_t *out, const char *n)
{
    (void)fd; (void)flag; (void)sz; (void)n;
    *out = atomic_fetch_add(&g_e2e.ewl.next_bus, 0x1000000ULL);
    return 0;
}
static int e2e_unmap_iova(int fd, int flag) { (void)fd; (void)flag; return 0; }
static uint32_t e2e_get_client_type(int fmt) { return dijun_vcenc_default_client_type((uint32_t)fmt); }
static uint32_t e2e_get_hw_id(uint32_t ct, const void *e) { (void)ct; (void)e; return DIJUN_VCENC_DEFAULT_HW_BUILD_ID; }
static const void *e2e_get_cfg(uint32_t ct, const void *e)
{
    static const uint32_t k_cfg[4] = { 7680u, 4320u, 0u, 0u };
    (void)ct; (void)e;
    return k_cfg;
}
static uint32_t e2e_get_max_w(const void *c, uint32_t f) { (void)c; (void)f; return 7680u; }
static void *e2e_ewl_init(const void *p) { (void)p; g_e2e.ewl.magic = 0xE2E1u; return &g_e2e.ewl; }
static int32_t e2e_ewl_release(const void *e) { (void)e; return 0; }
static int32_t e2e_ewl_malloc(const void *e, uint32_t sz, uint32_t align, void *info)
{
    (void)e; (void)align;
    struct dijun_ewl_linear_mem *m = (struct dijun_ewl_linear_mem *)info;
    memset(m, 0, sizeof(*m));
    void *buf = calloc(1u, sz ? sz : 4096u);
    if (!buf) return -1;
    m->virtualAddress = (uint32_t *)buf;
    m->allocVirtualAddr = (uint32_t *)buf;
    m->busAddress = atomic_fetch_add(&g_e2e.ewl.next_bus, 0x2000000ULL);
    m->allocBusAddr = m->busAddress;
    m->size = sz; m->total_size = sz; m->dma_buf_fd = -1;
    return 0;
}
static void e2e_ewl_free(const void *e, void *info)
{
    (void)e;
    struct dijun_ewl_linear_mem *m = (struct dijun_ewl_linear_mem *)info;
    free(m->virtualAddress);
    memset(m, 0, sizeof(*m));
}
static int32_t e2e_init_gop(int gs, uint8_t *cml, void *gc, uint8_t *off, int qp)
{
    (void)gs; (void)cml; (void)gc; (void)off; (void)qp; return 0;
}
static int32_t e2e_vcenc_init(const void *cfg, void **inst, const void *ewl)
{
    (void)ewl;
    const uint8_t *c = (const uint8_t *)cfg;
    struct e2e_vcenc *ve = (struct e2e_vcenc *)calloc(1u, sizeof(*ve));
    if (!ve) return -1;
    memcpy(&ve->profile, c + 0x08u, 4u);
    memcpy(&ve->width, c + 0x14u, 4u);
    memcpy(&ve->height, c + 0x18u, 4u);
    memcpy(&ve->fps, c + 0x1cu, 4u);
    memcpy(&ve->bit_depth, c + 0x34u, 4u);
    memcpy(&ve->codec, c + 0x5cu, 4u);
    if (ve->bit_depth == 0u) ve->bit_depth = (ve->profile == 2u) ? 10u : 8u;
    atomic_store(&g_e2e.init_codec, ve->codec);
    atomic_store(&g_e2e.init_profile, ve->profile);
    atomic_store(&g_e2e.init_bit_depth, ve->bit_depth);
    *inst = ve;
    return 0;
}
static int32_t e2e_vcenc_release(void *i) { free(i); return 0; }
static int32_t e2e_vcenc_get_coding(void *i, void *c) { (void)i; memset(c, 0, DIJUN_VCENC_CODING_ALLOC_BYTES); return 0; }
static int32_t e2e_vcenc_set_coding(void *i, const void *c) { (void)i; (void)c; return 0; }
static int32_t e2e_vcenc_get_rc(void *i, void *c) { (void)i; memset(c, 0, DIJUN_VCENC_RC_ALLOC_BYTES); return 0; }
static int32_t e2e_vcenc_set_rc(void *i, const void *c)
{
    struct e2e_vcenc *ve = (struct e2e_vcenc *)i;
    const uint8_t *r = (const uint8_t *)c;
    memcpy(&ve->bitrate, r + 0x28u, 4u);
    memcpy(&ve->fps, r + 0xa8u, 4u);
    return 0;
}
static int32_t e2e_vcenc_get_preproc(void *i, void *c) { (void)i; memset(c, 0, DIJUN_VCENC_PREPROC_ALLOC_BYTES); return 0; }
static int32_t e2e_vcenc_set_preproc(void *i, const void *c) { (void)i; (void)c; return 0; }
static const uint8_t k_e2e_hdr[] = {
    0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
    0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 'D', 'J', 'V', '2', 0x00, 0x80, 0x00, 0x80, 10u, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc1, 0x72,
};
static int32_t e2e_vcenc_strm_start(void *i, const void *in, void *out)
{
    (void)i;
    const uint8_t *p = (const uint8_t *)in;
    uint8_t *va = NULL;
    uint32_t cap = 0u;
    memcpy(&va, p + 0x40u, sizeof(va));
    memcpy(&cap, p + 0x60u, 4u);
    if (!va || cap < sizeof(k_e2e_hdr)) return -1;
    memcpy(va, k_e2e_hdr, sizeof(k_e2e_hdr));
    uint32_t sz = (uint32_t)sizeof(k_e2e_hdr);
    uint8_t *o = (uint8_t *)out;
    memset(o, 0, 128u);
    memcpy(o + 0x04u, &sz, 4u);
    return 0;
}
static int32_t e2e_vcenc_strm_encode(void *i, const void *in, void *out, void *cb1, void *cb2)
{
    (void)i; (void)cb1; (void)cb2;
    const uint8_t *p = (const uint8_t *)in;
    uint8_t *va = NULL;
    uint32_t cap = 0u, ct = DIJUN_VCENC_INTRA_FRAME;
    memcpy(&va, p + 0x40u, sizeof(va));
    memcpy(&cap, p + 0x60u, 4u);
    memcpy(&ct, p + 0x78u, 4u);
    static const uint8_t k_vcl[] = { 0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaa, 0xbb, 0xcc, 0xdd };
    if (!va || cap < sizeof(k_vcl)) return -1;
    memcpy(va, k_vcl, sizeof(k_vcl));
    uint32_t sz = (uint32_t)sizeof(k_vcl);
    uint8_t *o = (uint8_t *)out;
    memset(o, 0, 128u);
    memcpy(o + 0x00u, &ct, 4u);
    memcpy(o + 0x04u, &sz, 4u);
    return 1;
}
static int32_t e2e_vcenc_strm_end(void *i, void *in, void *out)
{
    (void)i; (void)in; memset(out, 0, 128u); return 0;
}

struct e2e_srv {
    struct dijun_vpu_server_state srv;
    int lfd;
    pthread_t accept_tid;
    atomic_int stop;
    char sock_path[128];
};

struct e2e_cli_arg {
    struct dijun_vpu_server_state *srv;
    int cfd;
};

static void *e2e_client_main(void *arg)
{
    struct e2e_cli_arg *ca = (struct e2e_cli_arg *)arg;
    struct dijun_vpu_server_state *srv = ca->srv;
    int cfd = ca->cfd;
    free(ca);
    while (vpu_dispatch_client_once(srv, cfd) == 0) {}
    (void)vpu_reap_client_sessions(srv, cfd);
    close(cfd);
    return NULL;
}

static void *e2e_accept_main(void *arg)
{
    struct e2e_srv *h = (struct e2e_srv *)arg;
    while (!atomic_load(&h->stop)) {
        int cfd = accept4(h->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) break;
        struct e2e_cli_arg *ca = (struct e2e_cli_arg *)malloc(sizeof(*ca));
        if (!ca) { close(cfd); break; }
        ca->srv = &h->srv; ca->cfd = cfd;
        pthread_t tid;
        if (pthread_create(&tid, NULL, e2e_client_main, ca) == 0) {
            pthread_detach(tid);
        } else {
            free(ca); close(cfd);
        }
    }
    return NULL;
}

struct e2e_cb_state {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t cmd_done;
    uint32_t err_seen;
    uint32_t ebd_cnt;
    uint32_t fbd_cnt;
    uint32_t fbd_flags[8];
    uint32_t fbd_len[8];
    uint8_t  fbd_data[8][256];
};

static OMX_U32 cb_evt(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev, OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)d2; (void)ed;
    struct e2e_cb_state *cs = (struct e2e_cb_state *)app;
    pthread_mutex_lock(&cs->mu);
    if (ev == OMX_EventCmdComplete) cs->cmd_done++;
    else if (ev == OMX_EventError) cs->err_seen = d1 ? d1 : 1u;
    pthread_cond_broadcast(&cs->cv);
    pthread_mutex_unlock(&cs->mu);
    return OMX_ErrorNone;
}
static OMX_U32 cb_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR buf)
{
    (void)h; (void)buf;
    struct e2e_cb_state *cs = (struct e2e_cb_state *)app;
    pthread_mutex_lock(&cs->mu);
    cs->ebd_cnt++;
    pthread_cond_broadcast(&cs->cv);
    pthread_mutex_unlock(&cs->mu);
    return OMX_ErrorNone;
}
static OMX_U32 cb_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR buf)
{
    (void)h;
    struct e2e_cb_state *cs = (struct e2e_cb_state *)app;
    OMX_BUFFERHEADERTYPE *bh = (OMX_BUFFERHEADERTYPE *)buf;
    pthread_mutex_lock(&cs->mu);
    if (cs->fbd_cnt < 8u) {
        uint32_t idx = cs->fbd_cnt;
        cs->fbd_flags[idx] = bh->nFlags;
        cs->fbd_len[idx] = bh->nFilledLen;
        uint32_t cpy = (bh->nFilledLen <= 256u) ? bh->nFilledLen : 256u;
        if (bh->pBuffer && cpy > 0u) memcpy(cs->fbd_data[idx], bh->pBuffer + bh->nOffset, cpy);
    }
    cs->fbd_cnt++;
    pthread_cond_broadcast(&cs->cv);
    pthread_mutex_unlock(&cs->mu);
    return OMX_ErrorNone;
}

int main(int argc, char **argv)
{
    const char *work_dir = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    memset(&g_e2e, 0, sizeof(g_e2e));
    atomic_init(&g_e2e.ewl.next_bus, 0x10000000ULL);

    struct dijun_vpu_sys_ops sops = { .open_fn = e2e_open, .ioctl_fn = e2e_ioctl, .close_fn = e2e_close };
    struct dijun_vpu_hw_ops hops;
    memset(&hops, 0, sizeof(hops));
    hops.dmabuf_init = e2e_dmabuf_init;
    hops.dmabuf_exit = e2e_dmabuf_exit;
    hops.dmabuf_map_iova = e2e_map_iova;
    hops.dmabuf_unmap_iova = e2e_unmap_iova;
    hops.vcenc_get_client_type = e2e_get_client_type;
    hops.enc_asic_get_hw_id = e2e_get_hw_id;
    hops.enc_asic_get_cfg = e2e_get_cfg;
    hops.vcenc_get_max_width = e2e_get_max_w;
    hops.ewl_init = e2e_ewl_init;
    hops.ewl_release = e2e_ewl_release;
    hops.ewl_malloc_linear = e2e_ewl_malloc;
    hops.ewl_free_linear = e2e_ewl_free;
    hops.init_gop_configs = e2e_init_gop;
    hops.vcenc_init = e2e_vcenc_init;
    hops.vcenc_release = e2e_vcenc_release;
    hops.vcenc_get_coding = e2e_vcenc_get_coding;
    hops.vcenc_set_coding = e2e_vcenc_set_coding;
    hops.vcenc_get_rc = e2e_vcenc_get_rc;
    hops.vcenc_set_rc = e2e_vcenc_set_rc;
    hops.vcenc_get_preproc = e2e_vcenc_get_preproc;
    hops.vcenc_set_preproc = e2e_vcenc_set_preproc;
    hops.vcenc_strm_start = e2e_vcenc_strm_start;
    hops.vcenc_strm_encode = e2e_vcenc_strm_encode;
    hops.vcenc_strm_end = e2e_vcenc_strm_end;

    struct e2e_srv srv;
    memset(&srv, 0, sizeof(srv));
    snprintf(srv.sock_path, sizeof(srv.sock_path), "%s/wave_c2_e2e_%d.sock", work_dir, (int)getpid());
    (void)unlink(srv.sock_path);
    vpu_server_init_ext(&srv.srv, &sops, &hops);
    srv.srv.hw.in_process_preflight = 1;
    CHECK(dijun_vpu_hw_thermal_set_path(&srv.srv.hw, "/nonexistent/wave_c2_e2e_no_therm.conf") == 0,
          "set absent thermal path on E2E server");

    srv.lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(srv.lfd >= 0, "create AF_UNIX SOCK_SEQPACKET listen fd");
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", srv.sock_path);
    CHECK(bind(srv.lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(srv.lfd, 8) == 0,
          "bind+listen E2E IPC socket");
    CHECK(pthread_create(&srv.accept_tid, NULL, e2e_accept_main, &srv) == 0, "start accept thread");

    dijun_vpu_set_socket_override(srv.sock_path);

    /* Direct IPC RPC test for OP_QUERY_THERMAL (session_id == 0) */
    struct dijun_vpu_client dcli;
    CHECK(dijun_vpu_client_connect(&dcli, srv.sock_path) == 0, "connect direct IPC client");
    struct dijun_vpu_thermal_state_resp tstate;
    CHECK(dijun_vpu_client_query_thermal(&dcli, 0u, &tstate) == 0 &&
          tstate.action == DIJUN_VPU_THERM_ACTION_NONE,
          "OP_QUERY_THERMAL sid=0 returns NONE at cool state");
    /* R2 P1-1: Direct OP_SET_DYN_HDR_RPU returns worker-captured profile/rpu_len (zero race) */
    {
        struct dijun_vpu_create_req_v2 crd;
        struct dijun_vpu_create_resp_v2 crsp;
        memset(&crd, 0, sizeof(crd));
        crd.codec_type = DIJUN_VPU_CODEC_HEVC; crd.is_encoder = 1u;
        crd.width = 128u; crd.height = 128u; crd.fps = 60u; crd.bitrate = 20000000u;
        crd.color_format = DIJUN_VPU_FMT_P010; crd.bit_depth = 10u;
        crd.flags = DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_HDR_HLG;
        crd.reserved_v2 = dijun_vpu_pack_vui_dyn_hdr_u32(9u, 18u, 9u, 0u, 0u, DIJUN_DYN_HDR_ENC_PROFILE_8_4);
        CHECK(dijun_vpu_client_create_session_v2(&dcli, &crd, &crsp) == 0 && crsp.session_id != 0u,
              "direct P8.4 session create for OP_SET_DYN_HDR_RPU");
        uint8_t rbuf[128];
        size_t rln = 0u;
        CHECK(dijun_vpu_rpu_build_profile8_passthrough_nal(DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                                           rbuf, sizeof(rbuf), &rln) == 0,
              "build P8.4 RPU for direct OP_SET_DYN_HDR_RPU");
        struct dijun_vpu_set_dyn_hdr_rpu_resp srsp;
        memset(&srsp, 0, sizeof(srsp));
        CHECK(dijun_vpu_client_set_dyn_hdr_rpu(&dcli, crsp.session_id, 84u, 1, rbuf, (uint32_t)rln, &srsp) == 0 &&
              srsp.accepted == 1u && srsp.profile == 84u && srsp.rpu_len == (uint32_t)rln,
              "OP_SET_DYN_HDR_RPU returns worker-captured profile=84 & rpu_len without racing hw_sess");
        (void)dijun_vpu_client_destroy_session(&dcli, crsp.session_id);
    }
    dijun_vpu_client_close(&dcli);

    /* OMX component enumeration & handle creation for c2.xring.spatial_dap.encoder */
    CHECK(OMX_Init() == OMX_ErrorNone, "OMX_Init");
    char cname[128];
    int found_dyn_hdr = 0;
    for (OMX_U32 idx = 0u; OMX_ComponentNameEnum(cname, sizeof(cname), idx) == OMX_ErrorNone; idx++) {
        if (strcmp(cname, "c2.xring.spatial_dap.encoder") == 0) found_dyn_hdr = 1;
    }
    CHECK(found_dyn_hdr == 1, "c2.xring.spatial_dap.encoder visible in OMX_ComponentNameEnum");

    struct e2e_cb_state cs;
    memset(&cs, 0, sizeof(cs));
    pthread_mutex_init(&cs.mu, NULL);
    pthread_cond_init(&cs.cv, NULL);
    OMX_CALLBACKTYPE cbs = { .EventHandler = cb_evt, .EmptyBufferDone = cb_ebd, .FillBufferDone = cb_fbd };
    OMX_HANDLETYPE h = NULL;
    CHECK(OMX_GetHandle(&h, (OMX_STRING)"c2.xring.spatial_dap.encoder", &cs, &cbs) == OMX_ErrorNone && h != NULL,
          "OMX_GetHandle(c2.xring.spatial_dap.encoder) succeeds");

    if (h) {
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_U32 idx_dv = 0u, idx_th = 0u;
        CHECK(comp->GetExtensionIndex(h, (OMX_STRING)"OMX.dijun.SpatialDapEncConfig", &idx_dv) == OMX_ErrorNone &&
              idx_dv == OMX_IndexExtDijunSpatialDapEncConfig, "GetExtensionIndex SpatialDapEncConfig");
        CHECK(comp->GetExtensionIndex(h, (OMX_STRING)"OMX.dijun.ThermalState", &idx_th) == OMX_ErrorNone &&
              idx_th == OMX_IndexExtDijunThermalState, "GetExtensionIndex ThermalState");

        /* Configure 128x128 (compact P010 for fast ASan/TSan) */
        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0));
        pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        CHECK(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone &&
              pd0.video.eColorFormat == OMX_COLOR_FormatVendorP010,
              "c2.xring.spatial_dap.encoder defaults to P010 10-bit input");
        pd0.video.nFrameWidth = 128u;
        pd0.video.nFrameHeight = 128u;
        pd0.video.xFramerate = (60u << 16);
        pd0.video.nBitrate = 20000000u;
        pd0.video.nStride = (OMX_S32)dijun_vpu_aligned_stride_bytes(128u, DIJUN_VPU_FMT_P010);
        pd0.video.nSliceHeight = 128u;
        pd0.nBufferSize = (OMX_U32)pd0.video.nStride * 128u * 3u / 2u;
        CHECK(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone,
              "SetParameter port 0 128x128 P010");

        /* Build compliant P8.4 RPU (with complete rpu_data_mapping() + CRC32) & push via SetConfig */
        OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG dv;
        memset(&dv, 0, sizeof(dv));
        dv.nSize = sizeof(dv);
        dv.nPortIndex = 0u;
        dv.dyn_hdrProfile = DIJUN_DYN_HDR_ENC_PROFILE_8_4;
        dv.verifyCrc = 1u;
        size_t rlen = 0u;
        CHECK(dijun_vpu_rpu_build_profile8_passthrough_nal(DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                                           dv.rpuData, sizeof(dv.rpuData), &rlen) == 0,
              "build compliant P8.4 RPU for OMX");
        dv.rpuLen = (uint32_t)rlen;
        CHECK(comp->SetConfig(h, OMX_IndexExtDijunSpatialDapEncConfig, &dv) == OMX_ErrorNone,
              "SetConfig(OMX_IndexExtDijunSpatialDapEncConfig) with P8.4 RPU");

        /* Transition Loaded -> Idle -> Executing */
        size_t in_sz = (size_t)pd0.video.nStride * 128u * 3u / 2u;
        uint8_t *in_buf = (uint8_t *)calloc(1u, in_sz);
        uint8_t *out_buf0 = (uint8_t *)calloc(1u, 65536u);
        uint8_t *out_buf1 = (uint8_t *)calloc(1u, 65536u);
        OMX_BUFFERHEADERTYPE *ih = NULL, *oh0 = NULL, *oh1 = NULL;
        CHECK(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "cmd Idle");
        CHECK(comp->UseBuffer(h, &ih, 0u, NULL, (OMX_U32)in_sz, in_buf) == OMX_ErrorNone, "UseBuffer in");
        CHECK(comp->UseBuffer(h, &oh0, 1u, NULL, 65536u, out_buf0) == OMX_ErrorNone, "UseBuffer out0");
        CHECK(comp->UseBuffer(h, &oh1, 1u, NULL, 65536u, out_buf1) == OMX_ErrorNone, "UseBuffer out1");
        pthread_mutex_lock(&cs.mu);
        while (cs.cmd_done < 1u && !cs.err_seen) pthread_cond_wait(&cs.cv, &cs.mu);
        pthread_mutex_unlock(&cs.mu);
        CHECK(cs.cmd_done >= 1u && !cs.err_seen, "Idle transition completed");

        CHECK(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone, "cmd Executing");
        pthread_mutex_lock(&cs.mu);
        while (cs.cmd_done < 2u && !cs.err_seen) pthread_cond_wait(&cs.cv, &cs.mu);
        pthread_mutex_unlock(&cs.mu);
        CHECK(cs.cmd_done >= 2u && !cs.err_seen, "Executing transition completed");

        /* Submit 1 frame -> expect CSD (FBD #0) + VCL with embedded P8.4 RPU (FBD #1) */
        ih->nOffset = 0u; ih->nFilledLen = (OMX_U32)in_sz; ih->nTimeStamp = 0; ih->nFlags = 0u;
        CHECK(comp->FillThisBuffer(h, oh0) == OMX_ErrorNone, "FTB out0");
        CHECK(comp->FillThisBuffer(h, oh1) == OMX_ErrorNone, "FTB out1");
        CHECK(comp->EmptyThisBuffer(h, ih) == OMX_ErrorNone, "ETB frame 0");
        pthread_mutex_lock(&cs.mu);
        while (cs.fbd_cnt < 2u && !cs.err_seen) pthread_cond_wait(&cs.cv, &cs.mu);
        pthread_mutex_unlock(&cs.mu);

        CHECK(cs.err_seen == 0u && cs.fbd_cnt >= 2u, "received split CSD + VCL FBDs with zero error");
        CHECK(atomic_load(&g_e2e.init_codec) == DIJUN_VCENC_CODEC_HEVC &&
              atomic_load(&g_e2e.init_profile) == 2u &&
              atomic_load(&g_e2e.init_bit_depth) == 10u,
              "VC8000E initialized as HEVC Main10 10-bit via OMX+IPC");

        /* Check FBD #0 = CSD (CODECCONFIG) and FBD #1 = VCL (SYNCFRAME + NAL_UNSPEC62 RPU) */
        CHECK((cs.fbd_flags[0] & OMX_BUFFERFLAG_CODECCONFIG) != 0u && cs.fbd_len[0] == 32u,
              "FBD #0 carries standalone HEVC CSD (32B)");
        struct dijun_vpu_bs_scan_info scan;
        dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_HEVC, cs.fbd_data[1], cs.fbd_len[1], &scan);
        struct dijun_vpu_dyn_hdr_rpu_info rinfo;
        CHECK((cs.fbd_flags[1] & OMX_BUFFERFLAG_SYNCFRAME) != 0u &&
              scan.rpu_len == (uint32_t)rlen &&
              dijun_vpu_rpu_validate_and_parse(cs.fbd_data[1] + scan.rpu_offset, scan.rpu_len, 1, &rinfo) == 0 &&
              rinfo.detected_profile == 84u && rinfo.crc_ok == 1u,
              "FBD #1 VCL carries valid CRC32 P8.4 NAL_UNSPEC62 RPU over real OMX+IPC");

        OMX_PARAM_U32TYPE lf = { .nSize = sizeof(lf), .nVersion = 0x01010002u, .nPortIndex = 1u };
        CHECK(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &lf) == OMX_ErrorNone &&
              (lf.nU32 & (DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_BT2020 | DIJUN_VPU_FLAG_HDR_HLG)) ==
              (DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_BT2020 | DIJUN_VPU_FLAG_HDR_HLG),
              "LastFrameFlags confirms RPU_ATTACHED|BT2020|HDR_HLG");

        /* Inject L3 -> query ThermalState over OMX+IPC */
        struct dijun_vpu_thermal_snapshot sn;
        memset(&sn, 0, sizeof(sn));
        sn.proto_version = 1u; sn.thermd_alive = 1u; sn.overall_level = 3; sn.soc_temp_mc = 84000;
        CHECK(dijun_vpu_hw_thermal_set_snapshot(&srv.srv.hw, &sn) == 0, "inject L3 overheat");
        OMX_EXT_DIJUN_THERMAL_STATE th;
        memset(&th, 0, sizeof(th));
        th.nSize = sizeof(th); th.nPortIndex = 1u;
        CHECK(comp->GetParameter(h, OMX_IndexExtDijunThermalState, &th) == OMX_ErrorNone &&
              th.state.action == DIJUN_VPU_THERM_ACTION_THROTTLE_FPS &&
              th.state.overall_level == 3 &&
              (th.state.flags & DIJUN_VPU_FLAG_THERMAL_THROTTLED) != 0u,
              "OMX_IndexExtDijunThermalState reads live L3 THROTTLE_FPS over IPC");

        /* Inject L4 -> send frame 1 -> verify IPC -ESHUTDOWN preserves EOS | THERMAL_STOP */
        sn.overall_level = 4; sn.soc_temp_mc = 92000;
        CHECK(dijun_vpu_hw_thermal_set_snapshot(&srv.srv.hw, &sn) == 0, "inject L4 critical overheat");
        ih->nOffset = 0u; ih->nFilledLen = (OMX_U32)in_sz; ih->nTimeStamp = 16667; ih->nFlags = 0u;
        CHECK(comp->FillThisBuffer(h, oh0) == OMX_ErrorNone, "FTB out0 for L4");
        CHECK(comp->EmptyThisBuffer(h, ih) == OMX_ErrorNone, "ETB frame 1 under L4");
        pthread_mutex_lock(&cs.mu);
        while (!cs.err_seen) pthread_cond_wait(&cs.cv, &cs.mu);
        pthread_mutex_unlock(&cs.mu);
        CHECK(cs.err_seen != 0u, "OMX emitted EventError on L4 overheat");
        CHECK(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &lf) == OMX_ErrorNone &&
              (lf.nU32 & (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP)) ==
              (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP),
              "IPC -ESHUTDOWN preserved DIJUN_VPU_FLAG_EOS|DIJUN_VPU_FLAG_THERMAL_STOP");

        CHECK(OMX_FreeHandle(h) == OMX_ErrorNone, "OMX_FreeHandle");
        free(in_buf); free(out_buf0); free(out_buf1);
    }

    CHECK(OMX_Deinit() == OMX_ErrorNone, "OMX_Deinit");
    pthread_cond_destroy(&cs.cv);
    pthread_mutex_destroy(&cs.mu);

    atomic_store(&srv.stop, 1);
    shutdown(srv.lfd, SHUT_RDWR);
    close(srv.lfd);
    pthread_join(srv.accept_tid, NULL);
    (void)unlink(srv.sock_path);
    vpu_server_destroy(&srv.srv);

    printf("SUMMARY_WAVE_C2_OMX_IPC_E2E pass=%d fail=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail));
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
