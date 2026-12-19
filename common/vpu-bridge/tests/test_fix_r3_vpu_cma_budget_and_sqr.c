/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_vpu_cma_budget_and_sqr.c - Host adversarial regression suite for R3-M:
 *   1. Global decoder CMA / DMA-BUF budget & FIFO queue under 20x 4K HEVC 10-bit burst
 *      (calibrated to real-silicon #252 idle snapshot: CmaTotal=901120 kB, CmaFree=61772 kB).
 *   2. Zero degradation for single/dual 4K60 10-bit P010 & single 8K 10-bit playback,
 *      and zero blocking of concurrent encoder sessions (camera 4K60 + screen record).
 *   3. Timeout graceful -EBUSY -> OMX_ErrorInsufficientResources, same-cfd anti-deadlock
 *      fast-reject, immediate release on unreg_out_pool(0xFFFFFFFFu), abrupt disconnect reap.
 *   4. Real-time /proc/meminfo low-CmaFree (<16 MiB) backpressure and dynamic recovery.
 *   5. Optional idle zero-emitted zombie decoder reaping without harming paused playback.
 *   6. OMX Port 1 adaptive slot convergence (16 -> 12 for 4K P010 & concurrent decoders)
 *      and concurrent hdrs_rdy headroom (+8 single -> +4 concurrent heavy).
 *   7. OMX_IndexParamControlRateSQR (0x6FA00024, 28B) end-to-end 4K 35 Mbps / 1080p 19 Mbps
 *      bitrate, level_idc (153 / 123), dynamic SetConfig, stale 8M guard, and ABI edge cases.
 */

#define _GNU_SOURCE
#define DIJUN_VPU_BRIDGE_EMBED 1

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "../src/vpu_ipc/dijun_vpu_ipc_server.c"
#include "../src/codec_vdi/dijun_vpu_codec_vdi.h"

static int g_checks = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        int n = atoi(de->d_name);
        if (n == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static uint64_t now_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {}
}

static int make_sparse_fd(size_t sz)
{
#ifdef __NR_memfd_create
    int fd = (int)syscall(__NR_memfd_create, "r3m_vpu_buf", 1u);
    if (fd >= 0) {
        if (ftruncate(fd, (off_t)sz) == 0) return fd;
        close(fd);
    }
#endif
    return -1;
}

static int write_text_atomic(const char *path, const char *content)
{
    char tmp[320];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t len = strlen(content);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, content + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* ---- Deterministic mock sys_ops & hw_ops ---- */
static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_mock_next_iova = 0x20000000ULL;
static uint32_t g_mock_live_dec = 0u;
static uint32_t g_mock_peak_dec = 0u;
static uint32_t g_mock_live_enc = 0u;
static uint32_t g_mock_last_enc_bps = 0u;
static uint32_t g_mock_last_enc_cpb_max = 0u;
static uint32_t g_mock_last_enc_hrd = 99u;
static uint32_t g_mock_last_enc_vbr = 99u;
static uint32_t g_mock_last_enc_rc_mode = 99u;
static int32_t  g_mock_last_enc_init_qp = -99;
static uint32_t g_mock_last_enc_level = 0u;
static uint32_t g_mock_last_enc_fps = 0u;
static uint32_t g_mock_set_rc_calls = 0u;
static uint32_t g_mock_dec_req_bufs = 2u;
static uint32_t g_mock_dec_hdr_w = 3840u;
static uint32_t g_mock_dec_hdr_h = 2160u;

struct mock_dec_inst {
    int hdrs_done;
    int pic_pending;
    uint32_t width;
    uint32_t height;
    uint32_t stride_b;
    uint32_t fmt;
    uint32_t bit_depth;
    uint64_t first_bus;
    uint8_t *first_va;
};

struct mock_enc_inst {
    uint32_t width;
    uint32_t height;
    uint32_t codec;
    uint32_t fps;
    uint32_t level;
    uint32_t bps;
    uint8_t  rc_shadow[DIJUN_VCENC_RC_ALLOC_BYTES];
    uint8_t  pre_shadow[DIJUN_VCENC_PREPROC_ALLOC_BYTES];
};

static uint32_t g_mock_dec_feat[256];
_Static_assert(sizeof(g_mock_dec_feat) >= DIJUN_DEC_FEAT_OFF_PP0_COMP + 4u,
               "g_mock_dec_feat must cover all DIJUN_DEC_FEAT_OFF_* offsets");

static void mock_reset_stats(void)
{
    pthread_mutex_lock(&g_mock_mu);
    g_mock_next_iova = 0x20000000ULL;
    g_mock_live_dec = 0u;
    g_mock_peak_dec = 0u;
    g_mock_live_enc = 0u;
    g_mock_last_enc_bps = 0u;
    g_mock_last_enc_cpb_max = 0u;
    g_mock_last_enc_hrd = 99u;
    g_mock_last_enc_vbr = 99u;
    g_mock_last_enc_rc_mode = 99u;
    g_mock_last_enc_init_qp = -99;
    g_mock_last_enc_level = 0u;
    g_mock_last_enc_fps = 0u;
    g_mock_set_rc_calls = 0u;
    g_mock_dec_req_bufs = 2u;
    g_mock_dec_hdr_w = 3840u;
    g_mock_dec_hdr_h = 2160u;
    memset(g_mock_dec_feat, 0, sizeof(g_mock_dec_feat));
    g_mock_dec_feat[0] = 0x00000001u;
    uint32_t h8k = 8192u, w8k = 8192u;
    memcpy((uint8_t *)g_mock_dec_feat + DIJUN_DEC_FEAT_OFF_HEVC_MAX_H, &h8k, 4u);
    memcpy((uint8_t *)g_mock_dec_feat + DIJUN_DEC_FEAT_OFF_H264_MAX_W, &w8k, 4u);
    pthread_mutex_unlock(&g_mock_mu);
}

static int mock_open(const char *path, int flags, ...)
{
    (void)flags;
    if (!path) { errno = EINVAL; return -1; }
    if (strstr(path, "xring_vdec") || strstr(path, "xring_venc") ||
        strstr(path, "memmap") || strstr(path, "dma_heap") ||
        strstr(path, "dmabuf")) {
        return make_sparse_fd(4096u);
    }
    errno = ENOENT;
    return -1;
}

static int mock_close(int fd)
{
    return close(fd);
}

static int mock_ioctl(int fd, unsigned long req, void *arg)
{
    (void)fd;
    if (req == DIJUN_DMA_HEAP_IOCTL_ALLOC && arg) {
        struct dijun_dma_heap_allocation_data *ad =
            (struct dijun_dma_heap_allocation_data *)arg;
        size_t sz = (size_t)ad->len;
        if (sz == 0u || sz > 256u * 1024u * 1024u) { errno = EINVAL; return -1; }
        int nfd = make_sparse_fd(sz);
        if (nfd < 0) { errno = ENOMEM; return -1; }
        ad->fd = (uint32_t)nfd;
        return 0;
    }
    if (req == DIJUN_DMA_BUF_IOCTL_SYNC) return 0;
    if (req == DIJUN_VPU_MEMMAP_IOVA && arg) {
        struct dijun_vpu_dma_buf *db = (struct dijun_vpu_dma_buf *)arg;
        pthread_mutex_lock(&g_mock_mu);
        uint64_t va = g_mock_next_iova;
        g_mock_next_iova += 0x04000000ULL;
        pthread_mutex_unlock(&g_mock_mu);
        db->iova = va;
        return 0;
    }
    if (req == DIJUN_VPU_MEMUNMAP_IOVA) return 0;
    if (req == DIJUN_HANTRODEC_IOC_MC_CORES && arg) {
        *(uint32_t *)arg = 2u;
        return 0;
    }
    if (req == DIJUN_HANTRODEC_IOX_ASIC_ID && arg) {
        *(uint64_t *)arg = DIJUN_VPU_DEC_ASIC_ID_XRING_O1_ALT;
        return 0;
    }
    if (req == DIJUN_VENC_IOCH_GET_VCMD_ENABLE && arg) {
        *(uint32_t *)arg = 1u;
        return 0;
    }
    if (req == DIJUN_VDEC_IOCH_GET_VCMD_PARAMETER && arg) {
        struct dijun_vdec_vcmd_cfg_param *p = (struct dijun_vdec_vcmd_cfg_param *)arg;
        p->vcmd_core_num = 2u;
        p->submodule_main_addr = 0x1000u;
        p->vcmd_hw_version_id = (uint32_t)DIJUN_VPU_DEC_ASIC_ID_XRING_O1_ALT;
        return 0;
    }
    if (req == DIJUN_VENC_IOCH_GET_VCMD_PARAMETER && arg) {
        struct dijun_venc_vcmd_cfg_param_v2 *p = (struct dijun_venc_vcmd_cfg_param_v2 *)arg;
        p->vcmd_core_num = 1u;
        p->submodule_main_addr = 0x1000u;
        p->vcmd_hw_version_id = (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1;
        return 0;
    }
    return 0;
}

static void *mock_dwl_init(const void *param)
{
    (void)param;
    return calloc(1u, 16u);
}

static int32_t mock_dwl_release(const void *inst)
{
    free((void *)(uintptr_t)inst);
    return 0;
}

static uint32_t mock_dwl_read_build_id(const void *inst, uint32_t core_id)
{
    (void)inst; (void)core_id;
    return 0x90002020u;
}

static int32_t mock_dwl_get_hw_features(const void *inst, uint32_t client_type, const void **out_feat)
{
    (void)inst; (void)client_type;
    if (out_feat) *out_feat = g_mock_dec_feat;
    return 0;
}

static int32_t mock_dwl_malloc_linear(const void *inst, uint32_t size, struct dijun_dwl_linear_mem *info)
{
    (void)inst;
    if (!info || size == 0u) return -1;
    void *p = calloc(1u, (size > 65536u) ? 65536u : size);
    if (!p) return -1;
    info->virtual_address = (uint32_t *)p;
    pthread_mutex_lock(&g_mock_mu);
    info->bus_address = g_mock_next_iova;
    g_mock_next_iova += 0x01000000ULL;
    pthread_mutex_unlock(&g_mock_mu);
    info->size = size;
    info->logical_size = size;
    return 0;
}

static void mock_dwl_free_linear(const void *inst, struct dijun_dwl_linear_mem *info)
{
    (void)inst;
    if (!info) return;
    free(info->virtual_address);
    info->virtual_address = NULL;
    info->bus_address = 0ULL;
    info->size = 0u;
}

static int32_t mock_vcdec_init(void **inst_out, const void *cfg)
{
    (void)cfg;
    struct mock_dec_inst *m = (struct mock_dec_inst *)calloc(1u, sizeof(*m));
    if (!m) return -1;
    pthread_mutex_lock(&g_mock_mu);
    m->width = g_mock_dec_hdr_w;
    m->height = g_mock_dec_hdr_h;
    m->bit_depth = 10u;
    g_mock_live_dec++;
    if (g_mock_live_dec > g_mock_peak_dec) g_mock_peak_dec = g_mock_live_dec;
    pthread_mutex_unlock(&g_mock_mu);
    *inst_out = m;
    return 0;
}

static void mock_vcdec_release(void *inst)
{
    if (!inst) return;
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_live_dec > 0u) g_mock_live_dec--;
    pthread_mutex_unlock(&g_mock_mu);
    free(inst);
}

static int32_t mock_vcdec_set_info(void *inst, const void *cfg)
{
    (void)inst; (void)cfg;
    return 0;
}

static int32_t mock_vcdec_get_info(void *inst, void *info)
{
    struct mock_dec_inst *m = (struct mock_dec_inst *)inst;
    uint8_t *b = (uint8_t *)info;
    memset(b, 0, 0x500u);
    uint32_t w = m ? m->width : 3840u;
    uint32_t h = m ? m->height : 2160u;
    uint32_t bd = m ? m->bit_depth : 10u;
    memcpy(b + 0x18u, &w, 4u);
    memcpy(b + 0x1cu, &h, 4u);
    memcpy(b + 0x20u, &bd, 4u);
    memcpy(b + 0x24u, &bd, 4u);
    return 0;
}

static int32_t mock_vcdec_get_buf_info(void *inst, void *buf_info)
{
    struct mock_dec_inst *m = (struct mock_dec_inst *)inst;
    uint8_t *b = (uint8_t *)buf_info;
    memset(b, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
    uint32_t w = m ? m->width : 3840u;
    uint32_t h = m ? m->height : 2160u;
    uint32_t sb = dijun_vpu_aligned_stride_bytes(w, DIJUN_VPU_FMT_P010);
    uint32_t need_sz = sb * h * 3u / 2u;
    pthread_mutex_lock(&g_mock_mu);
    uint32_t rnum = g_mock_dec_req_bufs;
    pthread_mutex_unlock(&g_mock_mu);
    uint32_t zero = 0u;
    memcpy(b + 0x00u, &zero, 4u);    /* release_buffer = 0 */
    memcpy(b + 0x04u, &need_sz, 4u); /* next_buf_size */
    memcpy(b + 0x08u, &rnum, 4u);    /* buf_num */
    return 0;
}

static int32_t mock_vcdec_add_buffer(void *inst, struct dijun_dwl_linear_mem *lm)
{
    struct mock_dec_inst *m = (struct mock_dec_inst *)inst;
    if (m && lm && m->first_bus == 0ULL) {
        m->first_bus = lm->bus_address;
        m->first_va = (uint8_t *)lm->virtual_address;
    }
    return 0;
}

static int32_t mock_vcdec_decode(void *inst, void *out, const void *in)
{
    struct mock_dec_inst *m = (struct mock_dec_inst *)inst;
    (void)in;
    memset(out, 0, 256u);
    if (!m->hdrs_done) {
        m->hdrs_done = 1;
        return DIJUN_VCDEC_HDRS_RDY;
    }
    m->pic_pending = 1;
    return DIJUN_VCDEC_PIC_DECODED;
}

static int32_t mock_vcdec_next_picture(void *inst, void *pic, uint32_t flags)
{
    (void)flags;
    struct mock_dec_inst *m = (struct mock_dec_inst *)inst;
    if (!m || !m->pic_pending) return 0;
    m->pic_pending = 0;
    memset(pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
    uint32_t w = m->width, h = m->height;
    uint32_t sb = dijun_vpu_aligned_stride_bytes(w, DIJUN_VPU_FMT_P010);
    memcpy((uint8_t *)pic + 0x08u, &m->first_bus, 8u);
    memcpy((uint8_t *)pic + 0x38u, &w, 4u);
    memcpy((uint8_t *)pic + 0x3cu, &h, 4u);
    memcpy((uint8_t *)pic + 0x40u, &sb, 4u);
    return DIJUN_VCDEC_PIC_RDY;
}

static int32_t mock_vcdec_pic_consumed(void *inst, void *pic)
{
    (void)inst; (void)pic;
    return 0;
}

static int32_t mock_vcdec_eos(void *inst)
{
    (void)inst;
    return 0;
}

static int32_t mock_vcdec_abort(void *inst) { (void)inst; return 0; }
static int32_t mock_vcdec_abort_after(void *inst) { (void)inst; return 0; }

static int32_t mock_vcenc_init(const void *cfg, void **inst_out, const void *ext)
{
    (void)ext;
    const uint8_t *cb = (const uint8_t *)cfg;
    struct mock_enc_inst *e = (struct mock_enc_inst *)calloc(1u, sizeof(*e));
    if (!e) return -1;
    memcpy(&e->level, cb + 0x0cu, 4u);
    memcpy(&e->width, cb + 0x14u, 4u);
    memcpy(&e->height, cb + 0x18u, 4u);
    memcpy(&e->fps, cb + 0x1cu, 4u);
    memcpy(&e->codec, cb + 0x5cu, 4u);
    uint32_t def_win = e->fps ? e->fps : 30u;
    uint32_t def_mon = (def_win < 3u) ? 3u : def_win;
    uint32_t def_qpmax = 51u;
    memcpy(e->rc_shadow + 0x1cu, &def_qpmax, 4u);
    memcpy(e->rc_shadow + 0x24u, &def_qpmax, 4u);
    memcpy(e->rc_shadow + 0x3cu, &def_win, 4u);
    memcpy(e->rc_shadow + 0x58u, &def_mon, 4u);

    pthread_mutex_lock(&g_mock_mu);
    g_mock_live_enc++;
    g_mock_last_enc_level = e->level;
    g_mock_last_enc_fps = e->fps;
    pthread_mutex_unlock(&g_mock_mu);
    *inst_out = e;
    return 0;
}

static int32_t mock_vcenc_release(void *inst)
{
    if (!inst) return 0;
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_live_enc > 0u) g_mock_live_enc--;
    pthread_mutex_unlock(&g_mock_mu);
    free(inst);
    return 0;
}

static int32_t mock_vcenc_get_coding(void *inst, void *ctrl)
{
    (void)inst;
    memset(ctrl, 0, 256u);
    return 0;
}

static int32_t mock_vcenc_set_coding(void *inst, const void *ctrl)
{
    (void)inst; (void)ctrl;
    return 0;
}

static int32_t mock_vcenc_get_rc(void *inst, void *ctrl)
{
    struct mock_enc_inst *e = (struct mock_enc_inst *)inst;
    memcpy(ctrl, e->rc_shadow, 0x100u);
    return 0;
}

static int32_t mock_vcenc_set_rc(void *inst, const void *ctrl)
{
    struct mock_enc_inst *e = (struct mock_enc_inst *)inst;
    const uint8_t *rb = (const uint8_t *)ctrl;
    memcpy(e->rc_shadow, rb, 0x100u);
    uint32_t bps = 0u, cpb_max = 0u, hrd = 0u, vbr = 0u, rc_mode = 0u, fps = 0u;
    int32_t qp_hdr = -1;
    memcpy(&qp_hdr, rb + 0x14u, 4u);
    memcpy(&bps, rb + 0x28u, 4u);
    memcpy(&cpb_max, rb + 0x2cu, 4u);
    memcpy(&hrd, rb + 0x34u, 4u);
    memcpy(&vbr, rb + 0x7cu, 4u);
    memcpy(&rc_mode, rb + 0x80u, 4u);
    memcpy(&fps, rb + 0xa8u, 4u);
    e->bps = bps;
    pthread_mutex_lock(&g_mock_mu);
    g_mock_last_enc_bps = bps;
    g_mock_last_enc_cpb_max = cpb_max;
    g_mock_last_enc_hrd = hrd;
    g_mock_last_enc_vbr = vbr;
    g_mock_last_enc_rc_mode = rc_mode;
    g_mock_last_enc_init_qp = qp_hdr;
    g_mock_last_enc_fps = fps;
    g_mock_set_rc_calls++;
    pthread_mutex_unlock(&g_mock_mu);
    return 0;
}

static int32_t mock_vcenc_get_preproc(void *inst, void *ctrl)
{
    struct mock_enc_inst *e = (struct mock_enc_inst *)inst;
    memcpy(ctrl, e->pre_shadow, 0x100u);
    return 0;
}

static int32_t mock_vcenc_set_preproc(void *inst, const void *ctrl)
{
    struct mock_enc_inst *e = (struct mock_enc_inst *)inst;
    memcpy(e->pre_shadow, ctrl, 0x100u);
    return 0;
}

static int32_t mock_init_gop_configs(int gop_size, uint8_t *cml, void *gop_cfg, uint8_t *gop_off, int r)
{
    (void)gop_size; (void)cml; (void)gop_cfg; (void)gop_off; (void)r;
    return 0;
}

static int32_t mock_ewl_malloc_linear(const void *inst, uint32_t size, uint32_t align, void *info)
{
    (void)inst; (void)align;
    struct dijun_ewl_linear_mem *em = (struct dijun_ewl_linear_mem *)info;
    size_t cap = (size > 1048576u) ? 1048576u : size;
    if (cap < 4096u) cap = 4096u;
    void *p = calloc(1u, cap);
    if (!p) return -1;
    em->virtualAddress = (uint32_t *)p;
    pthread_mutex_lock(&g_mock_mu);
    em->busAddress = g_mock_next_iova;
    g_mock_next_iova += 0x01000000ULL;
    pthread_mutex_unlock(&g_mock_mu);
    em->size = size;
    return 0;
}

static void mock_ewl_free_linear(const void *inst, void *info)
{
    (void)inst;
    struct dijun_ewl_linear_mem *em = (struct dijun_ewl_linear_mem *)info;
    if (!em) return;
    free(em->virtualAddress);
    em->virtualAddress = NULL;
    em->busAddress = 0ULL;
    em->size = 0u;
}

static int32_t mock_vcenc_strm_start(void *inst, const void *in, void *out)
{
    (void)inst;
    const uint8_t *ib = (const uint8_t *)in;
    uint8_t *ob = (uint8_t *)out;
    uint8_t *p_out = NULL;
    memcpy(&p_out, ib + 0x40u, sizeof(void *));
    static const uint8_t k_hevc_hdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x02,
        0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc1, 0x72,
    };
    if (p_out) memcpy(p_out, k_hevc_hdr, sizeof(k_hevc_hdr));
    uint32_t sz = (uint32_t)sizeof(k_hevc_hdr);
    memcpy(ob + 0x04u, &sz, 4u);
    return 0;
}

static int32_t mock_vcenc_strm_encode(void *inst, const void *in, void *out, void *cb, void *arg)
{
    (void)inst; (void)cb; (void)arg;
    const uint8_t *ib = (const uint8_t *)in;
    uint8_t *ob = (uint8_t *)out;
    uint8_t *p_out = NULL;
    memcpy(&p_out, ib + 0x40u, sizeof(void *));
    static const uint8_t k_idr[] = {
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf, 0x08, 0x11, 0x22, 0x33, 0x44
    };
    if (p_out) memcpy(p_out, k_idr, sizeof(k_idr));
    uint32_t ct = 0u; /* INTRA */
    uint32_t sz = (uint32_t)sizeof(k_idr);
    memcpy(ob + 0x00u, &ct, 4u);
    memcpy(ob + 0x04u, &sz, 4u);
    return 1; /* FRAME_READY */
}

static int32_t mock_vcenc_strm_end(void *inst, void *in, void *out)
{
    (void)inst; (void)in;
    uint32_t zero = 0u;
    memcpy((uint8_t *)out + 0x04u, &zero, 4u);
    return 0;
}

static void fill_mock_ops(struct dijun_vpu_sys_ops *sops, struct dijun_vpu_hw_ops *hops)
{
    memset(sops, 0, sizeof(*sops));
    sops->open_fn = mock_open;
    sops->close_fn = mock_close;
    sops->ioctl_fn = mock_ioctl;

    memset(hops, 0, sizeof(*hops));
    hops->dwl_init = mock_dwl_init;
    hops->dwl_release = mock_dwl_release;
    hops->dwl_read_hw_build_id = mock_dwl_read_build_id;
    hops->dwl_get_hw_features = mock_dwl_get_hw_features;
    hops->dwl_malloc_linear = mock_dwl_malloc_linear;
    hops->dwl_free_linear = mock_dwl_free_linear;
    hops->vcdec_init = mock_vcdec_init;
    hops->vcdec_release = mock_vcdec_release;
    hops->vcdec_set_info = mock_vcdec_set_info;
    hops->vcdec_get_info = mock_vcdec_get_info;
    hops->vcdec_get_buf_info = mock_vcdec_get_buf_info;
    hops->vcdec_add_buffer = mock_vcdec_add_buffer;
    hops->vcdec_decode = mock_vcdec_decode;
    hops->vcdec_next_picture = mock_vcdec_next_picture;
    hops->vcdec_pic_consumed = mock_vcdec_pic_consumed;
    hops->vcdec_end_of_stream = mock_vcdec_eos;
    hops->vcdec_abort = mock_vcdec_abort;
    hops->vcdec_abort_after = mock_vcdec_abort_after;

    hops->vcenc_init = mock_vcenc_init;
    hops->vcenc_release = mock_vcenc_release;
    hops->vcenc_get_coding = mock_vcenc_get_coding;
    hops->vcenc_set_coding = mock_vcenc_set_coding;
    hops->vcenc_get_rc = mock_vcenc_get_rc;
    hops->vcenc_set_rc = mock_vcenc_set_rc;
    hops->vcenc_get_preproc = mock_vcenc_get_preproc;
    hops->vcenc_set_preproc = mock_vcenc_set_preproc;
    hops->init_gop_configs = mock_init_gop_configs;
    hops->ewl_malloc_linear = mock_ewl_malloc_linear;
    hops->ewl_free_linear = mock_ewl_free_linear;
    hops->vcenc_strm_start = mock_vcenc_strm_start;
    hops->vcenc_strm_encode = mock_vcenc_strm_encode;
    hops->vcenc_strm_end = mock_vcenc_strm_end;
}

/* ---- Embedded multi-client SEQPACKET test server harness ---- */
struct test_srv {
    struct dijun_vpu_server_state srv;
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    int lfd;
    volatile int stop;
    pthread_t accept_tid;
    char sock_path[104];
    pthread_mutex_t cli_mu;
    pthread_t cli_tids[128];
    size_t cli_cnt;
};

struct test_cli_arg {
    struct test_srv *ts;
    int cfd;
};

static void *test_cli_thread(void *arg)
{
    struct test_cli_arg *ca = (struct test_cli_arg *)arg;
    struct test_srv *ts = ca->ts;
    int cfd = ca->cfd;
    free(ca);
    while (!__atomic_load_n(&ts->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 50);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;
        if (vpu_dispatch_client_once(&ts->srv, cfd) != 0) break;
    }
    (void)vpu_reap_client_sessions(&ts->srv, cfd);
    close(cfd);
    return NULL;
}

static void *test_accept_thread(void *arg)
{
    struct test_srv *ts = (struct test_srv *)arg;
    while (!__atomic_load_n(&ts->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { .fd = ts->lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 50);
        if (prc <= 0) continue;
        int cfd = accept4(ts->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        struct test_cli_arg *ca = (struct test_cli_arg *)malloc(sizeof(*ca));
        if (!ca) { close(cfd); continue; }
        ca->ts = ts;
        ca->cfd = cfd;
        pthread_t tid;
        if (pthread_create(&tid, NULL, test_cli_thread, ca) == 0) {
            pthread_mutex_lock(&ts->cli_mu);
            if (ts->cli_cnt < 128u) {
                ts->cli_tids[ts->cli_cnt++] = tid;
            } else {
                pthread_detach(tid);
            }
            pthread_mutex_unlock(&ts->cli_mu);
        } else {
            free(ca);
            close(cfd);
        }
    }
    return NULL;
}

static int test_srv_start(struct test_srv *ts, const char *sock_path)
{
    memset(ts, 0, sizeof(*ts));
    ts->lfd = -1;
    pthread_mutex_init(&ts->cli_mu, NULL);
    int n = snprintf(ts->sock_path, sizeof(ts->sock_path), "%s", sock_path);
    if (n <= 0 || (size_t)n >= sizeof(ts->sock_path)) return -1;
    fill_mock_ops(&ts->sops, &ts->hops);
    vpu_server_init_ext(&ts->srv, &ts->sops, &ts->hops);
    ts->srv.hw.hw_vdec_usable = 1;
    ts->srv.hw.hw_venc_usable = 1;
    ts->srv.hw.fuses_probed = 1;
    ts->srv.hw.cached_caps.base.os4_vpusdk_ready = 1u;
    ts->srv.hw.cached_caps.base.backend_flags = DIJUN_VPU_BACKEND_OS4_HW;
    ts->srv.hw.cached_caps.base.dec_mc_cores = 2u;
    ts->srv.hw.cached_caps.base.enc_mc_cores = 1u;
    snprintf(ts->srv.hw.cached_caps.base.backend_desc,
             sizeof(ts->srv.hw.cached_caps.base.backend_desc),
             "hw_vdec=1 hw_venc=1 zc=1 repack=1 dpb=34 d=43421500 e=43421500");
    ts->srv.hw.cached_caps.dec_caps_mask = 0xffu;
    ts->srv.hw.cached_caps.enc_caps_mask = 0xffu;
    ts->srv.hw.cached_caps.dec_max_width = 8192u;
    ts->srv.hw.cached_caps.dec_max_height = 8192u;
    ts->srv.hw.cached_caps.enc_max_width = 8192u;
    ts->srv.hw.cached_caps.enc_max_height = 8192u;

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    unlink(sock_path);
    if (bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(lfd, DIJUN_VPU_LISTEN_BACKLOG) != 0) {
        close(lfd);
        return -1;
    }
    ts->lfd = lfd;
    if (pthread_create(&ts->accept_tid, NULL, test_accept_thread, ts) != 0) {
        close(lfd);
        unlink(sock_path);
        return -1;
    }
    return 0;
}

static void test_srv_stop(struct test_srv *ts)
{
    __atomic_store_n(&ts->stop, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ts->srv.mu);
    ts->srv.shutting_down = 1;
    pthread_cond_broadcast(&ts->srv.sess_cv);
    pthread_mutex_unlock(&ts->srv.mu);
    pthread_join(ts->accept_tid, NULL);
    if (ts->lfd >= 0) { close(ts->lfd); ts->lfd = -1; }
    pthread_mutex_lock(&ts->cli_mu);
    size_t cnt = ts->cli_cnt;
    pthread_mutex_unlock(&ts->cli_mu);
    for (size_t i = 0u; i < cnt; i++) {
        pthread_join(ts->cli_tids[i], NULL);
    }
    unlink(ts->sock_path);
    vpu_server_destroy(&ts->srv);
    pthread_mutex_destroy(&ts->cli_mu);
}

/* ---- T1: 20x concurrent 4K HEVC 10-bit Gallery burst ---- */
struct burst_worker_arg {
    const char *sock;
    int idx;
    uint32_t hold_ms;
    pthread_barrier_t *bar;
    int rc;
    uint32_t sid;
    uint64_t admit_ms;
    int reg_ok;
};

static uint32_t g_t1_cur_active = 0u;
static uint32_t g_t1_max_active = 0u;

static void *burst_4k_thread(void *arg)
{
    struct burst_worker_arg *a = (struct burst_worker_arg *)arg;
    struct dijun_vpu_client cli;
    a->rc = -1;
    a->reg_ok = 0;

    pthread_barrier_wait(a->bar);
    int crc = dijun_vpu_client_connect(&cli, a->sock);
    if (crc != 0) { a->rc = crc; return NULL; }

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = 0u;
    cr.width = 3840u;
    cr.height = 2160u;
    cr.fps = 30u;
    cr.color_format = DIJUN_VPU_FMT_P010;
    cr.bit_depth = 10u;
    cr.profile = (30u << 16) | 2u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;

    struct dijun_vpu_create_resp_v2 resp;
    memset(&resp, 0, sizeof(resp));
    int src = dijun_vpu_client_create_session_v2(&cli, &cr, &resp);
    if (src != 0) {
        a->rc = src;
        dijun_vpu_client_close(&cli);
        return NULL;
    }
    a->sid = resp.session_id;
    a->admit_ms = now_mono_ms();

    uint32_t cur = __atomic_add_fetch(&g_t1_cur_active, 1u, __ATOMIC_ACQ_REL);
    uint32_t prev_max = __atomic_load_n(&g_t1_max_active, __ATOMIC_ACQUIRE);
    while (cur > prev_max &&
           !__atomic_compare_exchange_n(&g_t1_max_active, &prev_max, cur,
                                        1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}

    /* Register 12 sparse 24.88 MB P010 slots (zero physical RSS on tmpfs/memfd!) */
    const uint32_t slot_sz = 7680u * 2160u * 3u / 2u; /* 24,883,200 B */
    int reg_all_ok = 1;
    for (uint32_t bi = 1u; bi <= 12u; bi++) {
        int bfd = make_sparse_fd(slot_sz);
        if (bfd < 0) { reg_all_ok = 0; break; }
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.session_id = resp.session_id;
        rr.pool_gen = 0u;
        rr.buf_id = bi;
        rr.size = slot_sz;
        rr.stride_bytes = 7680u;
        rr.chroma_stride = 7680u;
        rr.slice_height = 2160u;
        rr.color_format = DIJUN_VPU_FMT_P010;
        int rrc = dijun_vpu_client_reg_out_buf(&cli, &rr, bfd, NULL);
        close(bfd);
        if (rrc != 0) { reg_all_ok = 0; break; }
    }
    a->reg_ok = reg_all_ok;

    sleep_ms(a->hold_ms);

    __atomic_sub_fetch(&g_t1_cur_active, 1u, __ATOMIC_ACQ_REL);
    (void)dijun_vpu_client_unreg_out_pool(&cli, resp.session_id, 0xFFFFFFFFu, NULL);
    (void)dijun_vpu_client_destroy_session(&cli, resp.session_id);
    dijun_vpu_client_close(&cli);
    a->rc = 0;
    return NULL;
}

static int run_t1_20x_4k_burst(const char *tmp_dir)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t1", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t1.sock", tmp_dir);
    /* Exact #252 real-silicon cold-boot idle snapshot */
    CHECK(write_text_atomic(meminfo_p,
        "MemTotal:       15988676 kB\n"
        "MemAvailable:   12090820 kB\n"
        "CmaTotal:         901120 kB\n"
        "CmaFree:           61772 kB\n") == 0, "write meminfo_t1");

    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    unsetenv("DIJUN_VPU_DEC_BUDGET_MB");
    unsetenv("DIJUN_VPU_CMA_FREE_FLOOR_MB");
    unsetenv("DIJUN_VPU_MAX_4K_DEC");
    unsetenv("DIJUN_VPU_MAX_8K_DEC");
    unsetenv("DIJUN_VPU_MAX_CONCURRENT_DEC");
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "4000", 1);
    unsetenv("DIJUN_VPU_DEC_IDLE_REAP_MS");

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t1 srv start");
    CHECK(ts.srv.dec_budget_bytes == 660ULL * 1024ULL * 1024ULL, "auto 75% of 880 MiB == 660 MiB");
    CHECK(ts.srv.cma_free_floor_bytes == 16ULL * 1024ULL * 1024ULL, "default CmaFree floor == 16 MiB");
    CHECK(ts.srv.max_concurrent_4k_dec == 2u, "default max_4k == 2");

    __atomic_store_n(&g_t1_cur_active, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t1_max_active, 0u, __ATOMIC_RELEASE);

    const int N = 20;
    pthread_t tids[20];
    struct burst_worker_arg args[20];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, (unsigned)N);

    for (int i = 0; i < N; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].sock = sock_p;
        args[i].idx = i;
        args[i].hold_ms = 25u;
        args[i].bar = &bar;
        CHECK(pthread_create(&tids[i], NULL, burst_4k_thread, &args[i]) == 0, "spawn burst thread");
    }
    for (int i = 0; i < N; i++) {
        pthread_join(tids[i], NULL);
        CHECK(args[i].rc == 0, "all 20 burst 4K HEVC 10-bit sessions must succeed via FIFO queue");
        CHECK(args[i].reg_ok == 1, "all 20 sessions register 12x 24.88 MB P010 slots cleanly");
    }
    pthread_barrier_destroy(&bar);

    pthread_mutex_lock(&ts.srv.mu);
    uint64_t peak_b = ts.srv.stat_dec_peak_bytes;
    uint32_t peak_4k = ts.srv.stat_dec_peak_4k;
    uint64_t queued = ts.srv.stat_dec_queued;
    uint64_t timeouts = ts.srv.stat_dec_queue_timeout;
    uint64_t cma_waits = ts.srv.stat_dec_cma_low_waits;
    uint32_t rem_act = 0u;
    uint64_t rem_b = 0ULL;
    vpu_snapshot_dec_usage_locked(&ts.srv, -1, &rem_act, NULL, NULL, &rem_b, NULL, NULL);
    int wait_empty = (ts.srv.wait_head == NULL && ts.srv.wait_tail == NULL);
    pthread_mutex_unlock(&ts.srv.mu);

    uint32_t obs_max = __atomic_load_n(&g_t1_max_active, __ATOMIC_ACQUIRE);
    CHECK(peak_4k == 2u, "peak concurrent 4K sessions == 2 (dual full concurrency, capped at 2)");
    CHECK(obs_max <= 2u && obs_max >= 2u, "client-observed peak active 4K == 2");
    CHECK(peak_b <= 660ULL * 1024ULL * 1024ULL, "peak decoder bytes strictly <= 660 MiB budget");
    CHECK(queued >= 18ULL, "at least 18 of 20 burst sessions queued in FIFO");
    CHECK(timeouts == 0ULL, "zero queue timeouts under normal 25ms thumbnail burst");
    CHECK(cma_waits == 0ULL, "idle CmaFree=60.3 MiB must NOT falsely trigger cma_low_wait");
    CHECK(rem_act == 0u && rem_b == 0ULL, "all decoder budget reclaimed to zero after teardown");
    CHECK(wait_empty == 1, "FIFO waiter queue empty after completion");

    printf("PASS [T1] 20x 4K HEVC 10-bit burst: 20/20 ok, peak_4k=%u, peak_mib=%.1f/660.0, queued=%llu, cma_waits=%llu\n",
           peak_4k, (double)peak_b / (1024.0 * 1024.0),
           (unsigned long long)queued, (unsigned long long)cma_waits);

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T2: Single 8K + Dual 4K60 10-bit zero degradation + Encoders unblocked ---- */
static int run_t2_single_8k_dual_4k_and_enc(const char *tmp_dir)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t2", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t2.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p,
        "CmaTotal:         901120 kB\n"
        "CmaFree:           61772 kB\n") == 0, "write meminfo_t2");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "120", 1);

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t2 srv start");

    /* 2a: Single 8K 10-bit (est > 1100 MiB > 660 MiB) MUST be admitted immediately */
    struct dijun_vpu_client c8a, c8b;
    CHECK(dijun_vpu_client_connect(&c8a, sock_p) == 0, "c8a connect");
    CHECK(dijun_vpu_client_connect(&c8b, sock_p) == 0, "c8b connect");
    struct dijun_vpu_create_req_v2 cr8;
    memset(&cr8, 0, sizeof(cr8));
    cr8.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr8.width = 7680u; cr8.height = 4320u; cr8.fps = 30u;
    cr8.color_format = DIJUN_VPU_FMT_P010; cr8.bit_depth = 10u;
    cr8.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 r8a, r8b;
    CHECK(dijun_vpu_client_create_session_v2(&c8a, &cr8, &r8a) == 0 && r8a.session_id != 0u,
          "single 8K 10-bit admitted with active_dec==0 exemption");
    /* 2nd 8K while 1st active must backpressure with -EBUSY */
    CHECK(dijun_vpu_client_create_session_v2(&c8b, &cr8, &r8b) == -EBUSY,
          "2nd concurrent 8K rejected with -EBUSY on timeout");
    CHECK(dijun_vpu_client_destroy_session(&c8a, r8a.session_id) == 0, "destroy 8K a");
    dijun_vpu_client_close(&c8a);
    dijun_vpu_client_close(&c8b);

    /* 2b: Dual 4K60 10-bit P010 admitted immediately with 0 queue waits */
    struct dijun_vpu_client c4a, c4b, ce1, ce2;
    CHECK(dijun_vpu_client_connect(&c4a, sock_p) == 0, "c4a connect");
    CHECK(dijun_vpu_client_connect(&c4b, sock_p) == 0, "c4b connect");
    struct dijun_vpu_create_req_v2 cr4;
    memset(&cr4, 0, sizeof(cr4));
    cr4.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr4.width = 3840u; cr4.height = 2160u; cr4.fps = 60u;
    cr4.color_format = DIJUN_VPU_FMT_P010; cr4.bit_depth = 10u;
    cr4.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 r4a, r4b;
    uint64_t q_before = 0ULL;
    pthread_mutex_lock(&ts.srv.mu); q_before = ts.srv.stat_dec_queued; pthread_mutex_unlock(&ts.srv.mu);
    CHECK(dijun_vpu_client_create_session_v2(&c4a, &cr4, &r4a) == 0, "1st 4K60 P010 admitted");
    CHECK(dijun_vpu_client_create_session_v2(&c4b, &cr4, &r4b) == 0, "2nd 4K60 P010 admitted");
    uint64_t q_after = 0ULL;
    pthread_mutex_lock(&ts.srv.mu); q_after = ts.srv.stat_dec_queued; pthread_mutex_unlock(&ts.srv.mu);
    CHECK(q_after == q_before, "dual 4K60 10-bit admitted with zero queuing");

    /* 2c: Dual concurrent encoders (screenrec + camera 4K60) bypass full decoder budget */
    CHECK(dijun_vpu_client_connect(&ce1, sock_p) == 0, "ce1 connect");
    CHECK(dijun_vpu_client_connect(&ce2, sock_p) == 0, "ce2 connect");
    struct dijun_vpu_create_req_v2 cre;
    memset(&cre, 0, sizeof(cre));
    cre.codec_type = DIJUN_VPU_CODEC_AVC; cre.is_encoder = 1u;
    cre.width = 864u; cre.height = 1920u; cre.fps = 60u; cre.bitrate = 8000000u;
    struct dijun_vpu_create_resp_v2 re1, re2;
    uint64_t t0 = now_mono_ms();
    CHECK(dijun_vpu_client_create_session_v2(&ce1, &cre, &re1) == 0, "screenrec enc admitted");
    cre.codec_type = DIJUN_VPU_CODEC_HEVC;
    cre.width = 3840u; cre.height = 2160u; cre.fps = 60u; cre.bitrate = 45000000u;
    cre.color_format = DIJUN_VPU_FMT_P010; cre.bit_depth = 10u;
    CHECK(dijun_vpu_client_create_session_v2(&ce2, &cre, &re2) == 0, "4K60 cam enc admitted");
    CHECK((now_mono_ms() - t0) < 100ULL, "encoders never wait behind full decoder budget");
    CHECK(re1.affinity_worker != re2.affinity_worker, "dual encoders isolated to separate workers");

    (void)dijun_vpu_client_destroy_session(&ce1, re1.session_id);
    (void)dijun_vpu_client_destroy_session(&ce2, re2.session_id);
    (void)dijun_vpu_client_destroy_session(&c4a, r4a.session_id);
    (void)dijun_vpu_client_destroy_session(&c4b, r4b.session_id);
    dijun_vpu_client_close(&ce1);
    dijun_vpu_client_close(&ce2);
    dijun_vpu_client_close(&c4a);
    dijun_vpu_client_close(&c4b);

    printf("PASS [T2] single 8K ok, 2nd 8K -EBUSY, dual 4K60 P010 zero-wait, dual encoders unblocked (w=%u,%u)\n",
           re1.affinity_worker, re2.affinity_worker);

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T3: Same-cfd fast-reject, unreg_out_pool early release, abrupt disconnect reap ---- */
struct waiter_arg {
    const char *sock;
    int rc;
    uint32_t sid;
    uint64_t elapsed_ms;
};

static void *single_4k_waiter_fn(void *arg)
{
    struct waiter_arg *w = (struct waiter_arg *)arg;
    struct dijun_vpu_client cli;
    if (dijun_vpu_client_connect(&cli, w->sock) != 0) { w->rc = -ECONNREFUSED; return NULL; }
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.width = 3840u; cr.height = 2160u; cr.fps = 30u;
    cr.color_format = DIJUN_VPU_FMT_P010; cr.bit_depth = 10u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 resp;
    uint64_t t0 = now_mono_ms();
    w->rc = dijun_vpu_client_create_session_v2(&cli, &cr, &resp);
    w->elapsed_ms = now_mono_ms() - t0;
    if (w->rc == 0) {
        w->sid = resp.session_id;
        (void)dijun_vpu_client_destroy_session(&cli, resp.session_id);
    }
    dijun_vpu_client_close(&cli);
    return NULL;
}

static int run_t3_fast_reject_and_wakeup(const char *tmp_dir)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t3", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t3.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0, "write meminfo_t3");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "2000", 1);

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t3 srv start");

    /* 3a: Same-cfd holding 2x 4K -> 3rd 4K MUST fast-reject in <100ms (never stall 2000ms) */
    struct dijun_vpu_client csame;
    CHECK(dijun_vpu_client_connect(&csame, sock_p) == 0, "csame connect");
    struct dijun_vpu_create_req_v2 cr4;
    memset(&cr4, 0, sizeof(cr4));
    cr4.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr4.width = 3840u; cr4.height = 2160u; cr4.fps = 30u;
    cr4.color_format = DIJUN_VPU_FMT_P010; cr4.bit_depth = 10u;
    cr4.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 ra, rb, rc3;
    CHECK(dijun_vpu_client_create_session_v2(&csame, &cr4, &ra) == 0, "same cfd 4K #1");
    CHECK(dijun_vpu_client_create_session_v2(&csame, &cr4, &rb) == 0, "same cfd 4K #2");
    uint64_t t0 = now_mono_ms();
    CHECK(dijun_vpu_client_create_session_v2(&csame, &cr4, &rc3) == -EBUSY, "same cfd 4K #3 -EBUSY");
    uint64_t dt_fast = now_mono_ms() - t0;
    CHECK(dt_fast < 150ULL, "same-cfd fast-reject avoids 2000ms self-deadlock");

    /* 3b: unreg_out_pool(0xFFFFFFFFu) wakes queued waiter BEFORE destroy_session */
    struct waiter_arg wa = { .sock = sock_p, .rc = -1, .sid = 0u, .elapsed_ms = 0ULL };
    pthread_t wt;
    CHECK(pthread_create(&wt, NULL, single_4k_waiter_fn, &wa) == 0, "spawn unreg waiter");
    sleep_ms(40u);
    CHECK(dijun_vpu_client_unreg_out_pool(&csame, ra.session_id, 0xFFFFFFFFu, NULL) == 0,
          "full teardown unreg_out_pool succeeds");
    pthread_join(wt, NULL);
    CHECK(wa.rc == 0 && wa.elapsed_ms < 500ULL, "waiter awakened immediately by unreg_out_pool(0xFFFFFFFFu)");
    (void)dijun_vpu_client_destroy_session(&csame, ra.session_id);
    (void)dijun_vpu_client_destroy_session(&csame, rb.session_id);
    dijun_vpu_client_close(&csame);

    /* 3c: Abrupt client disconnect (close without destroy) wakes queued waiter */
    struct dijun_vpu_client ccrash1, ccrash2;
    CHECK(dijun_vpu_client_connect(&ccrash1, sock_p) == 0, "ccrash1");
    CHECK(dijun_vpu_client_connect(&ccrash2, sock_p) == 0, "ccrash2");
    CHECK(dijun_vpu_client_create_session_v2(&ccrash1, &cr4, &ra) == 0, "crash1 4K");
    CHECK(dijun_vpu_client_create_session_v2(&ccrash2, &cr4, &rb) == 0, "crash2 4K");
    struct waiter_arg wb = { .sock = sock_p, .rc = -1, .sid = 0u, .elapsed_ms = 0ULL };
    CHECK(pthread_create(&wt, NULL, single_4k_waiter_fn, &wb) == 0, "spawn crash waiter");
    sleep_ms(40u);
    dijun_vpu_client_close(&ccrash1); /* Abrupt disconnect! */
    pthread_join(wt, NULL);
    CHECK(wb.rc == 0 && wb.elapsed_ms < 500ULL, "waiter awakened immediately on abrupt client disconnect");
    (void)dijun_vpu_client_destroy_session(&ccrash2, rb.session_id);
    dijun_vpu_client_close(&ccrash2);

    pthread_mutex_lock(&ts.srv.mu);
    uint64_t frej = ts.srv.stat_dec_fast_reject;
    pthread_mutex_unlock(&ts.srv.mu);
    CHECK(frej >= 1ULL, "stat_dec_fast_reject recorded");
    printf("PASS [T3] same-cfd fast_reject=%llums, unreg wakeup=%llums, crash reap wakeup=%llums\n",
           (unsigned long long)dt_fast, (unsigned long long)wa.elapsed_ms,
           (unsigned long long)wb.elapsed_ms);

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T4: Low CmaFree (<16 MiB) live backpressure & dynamic recovery ---- */
static int run_t4_low_cma_recovery(const char *tmp_dir)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t4", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t4.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 0 kB\n") == 0, "write CmaFree=0");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "2000", 1);
    unsetenv("DIJUN_VPU_CMA_FREE_FLOOR_MB");

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t4 srv start");

    /* First decoder still admitted even when CmaFree==0 (never starve sole playback) */
    struct dijun_vpu_client c1;
    CHECK(dijun_vpu_client_connect(&c1, sock_p) == 0, "c1 connect");
    struct dijun_vpu_create_req_v2 cr1080;
    memset(&cr1080, 0, sizeof(cr1080));
    cr1080.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr1080.width = 1920u; cr1080.height = 1080u; cr1080.fps = 30u;
    cr1080.color_format = DIJUN_VPU_FMT_NV12; cr1080.bit_depth = 8u;
    cr1080.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 r1;
    CHECK(dijun_vpu_client_create_session_v2(&c1, &cr1080, &r1) == 0, "1st decoder exempt even at CmaFree=0");

    /* 2nd heavy decoder waits until CmaFree climbs back >= 16 MiB */
    struct waiter_arg w = { .sock = sock_p, .rc = -1, .sid = 0u, .elapsed_ms = 0ULL };
    pthread_t wt;
    CHECK(pthread_create(&wt, NULL, single_4k_waiter_fn, &w) == 0, "spawn low-cma waiter");
    sleep_ms(90u);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0, "restore CmaFree");
    pthread_join(wt, NULL);
    CHECK(w.rc == 0, "2nd heavy decoder recovers once CmaFree rises above 16 MiB");
    CHECK(w.elapsed_ms >= 70ULL && w.elapsed_ms < 1000ULL, "actually waited for CmaFree recovery");

    pthread_mutex_lock(&ts.srv.mu);
    uint64_t cw = ts.srv.stat_dec_cma_low_waits;
    pthread_mutex_unlock(&ts.srv.mu);
    CHECK(cw >= 1ULL, "stat_dec_cma_low_waits >= 1");

    (void)dijun_vpu_client_destroy_session(&c1, r1.session_id);
    dijun_vpu_client_close(&c1);
    printf("PASS [T4] low CmaFree=0 backpressure held %llums and recovered at CmaFree=60.3 MiB (waits=%llu)\n",
           (unsigned long long)w.elapsed_ms, (unsigned long long)cw);

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T5: Optional zombie zero-emitted idle reaping (protects paused playback) ---- */
static int run_t5_idle_zombie_reap(const char *tmp_dir)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t5", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t5.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0, "write meminfo_t5");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "120", 1);
    setenv("DIJUN_VPU_DEC_IDLE_REAP_MS", "60", 1);

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t5 srv start");

    struct dijun_vpu_client c1, c2, c3, c4;
    CHECK(dijun_vpu_client_connect(&c1, sock_p) == 0, "c1");
    CHECK(dijun_vpu_client_connect(&c2, sock_p) == 0, "c2");
    CHECK(dijun_vpu_client_connect(&c3, sock_p) == 0, "c3");
    CHECK(dijun_vpu_client_connect(&c4, sock_p) == 0, "c4");

    struct dijun_vpu_create_req_v2 cr4;
    memset(&cr4, 0, sizeof(cr4));
    cr4.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr4.width = 3840u; cr4.height = 2160u; cr4.fps = 30u;
    cr4.color_format = DIJUN_VPU_FMT_P010; cr4.bit_depth = 10u;
    cr4.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 r1, r2, r3, r4;
    CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4, &r1) == 0, "zombie c1");
    CHECK(dijun_vpu_client_create_session_v2(&c2, &cr4, &r2) == 0, "paused c2");

    /* Mark c2 as having already emitted 5 pictures (paused user playback) */
    pthread_mutex_lock(&ts.srv.mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (ts.srv.sessions[i].in_use && ts.srv.sessions[i].id == r2.session_id &&
            ts.srv.sessions[i].hw_sess) {
            __atomic_store_n(&ts.srv.sessions[i].hw_sess->dec_pics_emitted, 5ULL, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&ts.srv.mu);

    sleep_ms(80u);
    /* c3 should reap zombie c1 (emitted==0) and succeed */
    CHECK(dijun_vpu_client_create_session_v2(&c3, &cr4, &r3) == 0, "c3 succeeds by reaping zombie c1");
    /* Mark c3 as emitted too; now both c2 & c3 are paused playback -> c4 MUST NOT kill them! */
    pthread_mutex_lock(&ts.srv.mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (ts.srv.sessions[i].in_use && ts.srv.sessions[i].id == r3.session_id &&
            ts.srv.sessions[i].hw_sess) {
            __atomic_store_n(&ts.srv.sessions[i].hw_sess->dec_pics_emitted, 3ULL, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&ts.srv.mu);

    sleep_ms(80u);
    CHECK(dijun_vpu_client_create_session_v2(&c4, &cr4, &r4) == -EBUSY,
          "c4 must NOT reap paused playback sessions with emitted>0");

    pthread_mutex_lock(&ts.srv.mu);
    uint64_t reaped = ts.srv.stat_dec_idle_reaped;
    pthread_mutex_unlock(&ts.srv.mu);
    CHECK(reaped == 1ULL, "exactly 1 zero-emitted zombie reaped");

    (void)dijun_vpu_client_destroy_session(&c2, r2.session_id);
    (void)dijun_vpu_client_destroy_session(&c3, r3.session_id);
    dijun_vpu_client_close(&c1);
    dijun_vpu_client_close(&c2);
    dijun_vpu_client_close(&c3);
    dijun_vpu_client_close(&c4);
    unsetenv("DIJUN_VPU_DEC_IDLE_REAP_MS");
    printf("PASS [T5] idle zombie (emitted=0) reaped=%llu, paused playback (emitted>0) untouched\n",
           (unsigned long long)reaped);

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- OMX Callback helper ---- */
struct omx_cb_state {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    OMX_U32 cur_state;
    OMX_U32 last_err;
    int port_changed;
    int ebd_cnt;
    int fbd_cnt;
};

static OMX_U32 on_omx_evt(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev, OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)ed;
    struct omx_cb_state *st = (struct omx_cb_state *)app;
    pthread_mutex_lock(&st->mu);
    if (ev == OMX_EventCmdComplete && d1 == OMX_CommandStateSet) {
        st->cur_state = d2;
    } else if (ev == OMX_EventError) {
        st->last_err = d1;
    } else if (ev == OMX_EventPortSettingsChanged) {
        st->port_changed++;
    }
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return OMX_ErrorNone;
}

static OMX_U32 on_omx_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR b)
{
    (void)h; (void)b;
    struct omx_cb_state *st = (struct omx_cb_state *)app;
    pthread_mutex_lock(&st->mu);
    st->ebd_cnt++;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return OMX_ErrorNone;
}

static OMX_U32 on_omx_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR b)
{
    (void)h; (void)b;
    struct omx_cb_state *st = (struct omx_cb_state *)app;
    pthread_mutex_lock(&st->mu);
    st->fbd_cnt++;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return OMX_ErrorNone;
}

static int wait_omx_state_or_err(struct omx_cb_state *st, OMX_U32 want_state, uint32_t timeout_ms)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    uint64_t ns = (uint64_t)dl.tv_nsec + (uint64_t)timeout_ms * 1000000ULL;
    dl.tv_sec += (time_t)(ns / 1000000000ULL);
    dl.tv_nsec = (long)(ns % 1000000000ULL);
    pthread_mutex_lock(&st->mu);
    while (st->cur_state != want_state && st->last_err == OMX_ErrorNone) {
        if (pthread_cond_timedwait(&st->cv, &st->mu, &dl) == ETIMEDOUT) break;
    }
    int ok = (st->cur_state == want_state) ? 1 : 0;
    pthread_mutex_unlock(&st->mu);
    return ok;
}

static int wait_omx_fbd(struct omx_cb_state *st, int want_cnt, uint32_t timeout_ms)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    uint64_t ns = (uint64_t)dl.tv_nsec + (uint64_t)timeout_ms * 1000000ULL;
    dl.tv_sec += (time_t)(ns / 1000000000ULL);
    dl.tv_nsec = (long)(ns % 1000000000ULL);
    pthread_mutex_lock(&st->mu);
    while (st->fbd_cnt < want_cnt && st->last_err == OMX_ErrorNone) {
        if (pthread_cond_timedwait(&st->cv, &st->mu, &dl) == ETIMEDOUT) break;
    }
    int ok = (st->fbd_cnt >= want_cnt) ? 1 : 0;
    pthread_mutex_unlock(&st->mu);
    return ok;
}

typedef OMX_U32 (*fn_omx_init_t)(void);
typedef OMX_U32 (*fn_omx_deinit_t)(void);
typedef OMX_U32 (*fn_omx_get_handle_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
typedef OMX_U32 (*fn_omx_free_handle_t)(OMX_HANDLETYPE);

/* ---- T6: OMX adaptive slot convergence (16 -> 12) + hw_dec headroom (+8 -> +4) ---- */
static int run_t6_omx_slots_and_headroom(const char *tmp_dir, const char *omx_so)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t6", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t6.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0, "write meminfo_t6");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "150", 1);
    setenv("DIJUN_VPU_SOCKET", sock_p, 1);

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t6 srv start");

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    CHECK(dl != NULL, "dlopen libOMX_Core.so");
    fn_omx_init_t pInit = (fn_omx_init_t)dlsym(dl, "OMX_Init");
    fn_omx_deinit_t pDeinit = (fn_omx_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_omx_get_handle_t pGet = (fn_omx_get_handle_t)dlsym(dl, "OMX_GetHandle");
    fn_omx_free_handle_t pFree = (fn_omx_free_handle_t)dlsym(dl, "OMX_FreeHandle");
    CHECK(pInit && pDeinit && pGet && pFree, "resolve OMX symbols");
    CHECK(pInit() == OMX_ErrorNone, "OMX_Init");

    OMX_CALLBACKTYPE cbs = { on_omx_evt, on_omx_ebd, on_omx_fbd };
    struct omx_cb_state s1, s2, s3;
    memset(&s1, 0, sizeof(s1)); memset(&s2, 0, sizeof(s2)); memset(&s3, 0, sizeof(s3));
    pthread_mutex_init(&s1.mu, NULL); pthread_cond_init(&s1.cv, NULL);
    pthread_mutex_init(&s2.mu, NULL); pthread_cond_init(&s2.cv, NULL);
    pthread_mutex_init(&s3.mu, NULL); pthread_cond_init(&s3.cv, NULL);

    OMX_HANDLETYPE h1 = NULL, h2 = NULL, h3 = NULL;
    CHECK(pGet(&h1, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &s1, &cbs) == OMX_ErrorNone, "get h1");
    OMX_COMPONENTTYPE *c1 = (OMX_COMPONENTTYPE *)h1;

    OMX_PARAM_PORTDEFINITIONTYPE pd0, pd1;
    memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
    memset(&pd1, 0, sizeof(pd1)); pd1.nSize = sizeof(pd1); pd1.nPortIndex = 1u;
    CHECK(c1->GetParameter(h1, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "get pd0");
    pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
    CHECK(c1->SetParameter(h1, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "set 4K 8-bit");
    CHECK(c1->GetParameter(h1, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "get pd1 4K 8-bit");
    CHECK(pd1.nBufferCountActual == 16u && pd1.nBufferCountMin == 12u, "single 4K 8-bit stays 16/12");

    /* Switch single 4K to 10-bit P010 -> must converge 16 -> 12 (saves 99.5 MB = 25%) */
    OMX_VIDEO_PARAM_PORTFORMATTYPE vpf;
    memset(&vpf, 0, sizeof(vpf)); vpf.nSize = sizeof(vpf); vpf.nPortIndex = 1u;
    vpf.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
    CHECK(c1->SetParameter(h1, OMX_IndexParamVideoPortFormat, &vpf) == OMX_ErrorNone, "set P010");
    CHECK(c1->GetParameter(h1, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "get pd1 4K P010");
    CHECK(pd1.nBufferCountActual == 12u && pd1.nBufferCountMin == 12u, "single 4K P010 converges to 12 slots");

    /* Open 2nd concurrent decoder: 4K 8-bit and 1080p P010 both converge to 12 */
    CHECK(pGet(&h2, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &s2, &cbs) == OMX_ErrorNone, "get h2");
    OMX_COMPONENTTYPE *c2 = (OMX_COMPONENTTYPE *)h2;
    memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
    CHECK(c2->GetParameter(h2, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h2 get pd0");
    pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
    CHECK(c2->SetParameter(h2, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h2 set 4K 8-bit");
    CHECK(c2->GetParameter(h2, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h2 get pd1");
    CHECK(pd1.nBufferCountActual == 12u, "2nd concurrent 4K 8-bit converges to 12 slots");

    pd0.video.nFrameWidth = 1920u; pd0.video.nFrameHeight = 1080u;
    CHECK(c2->SetParameter(h2, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h2 set 1080p 8-bit");
    CHECK(c2->GetParameter(h2, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h2 get pd1 1080p 8b");
    CHECK(pd1.nBufferCountActual == 16u, "2nd concurrent 1080p 8-bit keeps 16 slots");
    CHECK(c2->SetParameter(h2, OMX_IndexParamVideoPortFormat, &vpf) == OMX_ErrorNone, "h2 set 1080p P010");
    CHECK(c2->GetParameter(h2, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h2 get pd1 1080p P010");
    CHECK(pd1.nBufferCountActual == 12u, "2nd concurrent 1080p P010 converges to 12 slots");

    /* Open 3rd concurrent decoder: 1080p 8-bit converges to 12 */
    CHECK(pGet(&h3, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &s3, &cbs) == OMX_ErrorNone, "get h3");
    OMX_COMPONENTTYPE *c3 = (OMX_COMPONENTTYPE *)h3;
    memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
    CHECK(c3->GetParameter(h3, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h3 get pd0");
    pd0.video.nFrameWidth = 1920u; pd0.video.nFrameHeight = 1080u;
    CHECK(c3->SetParameter(h3, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h3 set 1080p 8-bit");
    CHECK(c3->GetParameter(h3, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h3 get pd1 1080p 8b");
    CHECK(pd1.nBufferCountActual == 12u, "3rd concurrent 1080p 8-bit converges to 12 slots");

    /* Explicit user override 16 is still respected; 4 is still clamped to 12 */
    pd1.nBufferCountActual = 16u;
    CHECK(c3->SetParameter(h3, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h3 explicit 16");
    CHECK(c3->GetParameter(h3, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h3 get explicit 16");
    CHECK(pd1.nBufferCountActual == 16u, "explicit user nBufferCountActual=16 respected");
    pd1.nBufferCountActual = 4u;
    CHECK(c3->SetParameter(h3, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h3 clamp 4");
    CHECK(c3->GetParameter(h3, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "h3 get clamped");
    CHECK(pd1.nBufferCountActual == 12u, "nBufferCountActual=4 clamped to min 12");

    /* Verify OMX-level 3rd 4K session maps server -EBUSY to OMX_ErrorInsufficientResources */
    pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
    CHECK(c2->SetParameter(h2, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h2 4K P010");
    CHECK(c3->SetParameter(h3, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "h3 4K");
    CHECK(c1->SendCommand(h1, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "h1 Idle");
    CHECK(wait_omx_state_or_err(&s1, OMX_StateIdle, 1000u), "h1 reached Idle");
    CHECK(c2->SendCommand(h2, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "h2 Idle");
    CHECK(wait_omx_state_or_err(&s2, OMX_StateIdle, 1000u), "h2 reached Idle");
    CHECK(c3->SendCommand(h3, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "h3 Idle cmd");
    CHECK(!wait_omx_state_or_err(&s3, OMX_StateIdle, 1000u), "h3 3rd 4K must NOT reach Idle");
    CHECK(s3.last_err == OMX_ErrorInsufficientResources, "3rd 4K maps -EBUSY -> OMX_ErrorInsufficientResources");

    pFree(h3);
    pFree(h2);
    pFree(h1);

    /* After freeing all, single 4K 8-bit must return to 16 slots (zero counter leak!)
     * Also verify real-silicon gallery path: 4K NV12 (16 slots) -> HDRS_RDY P010
     * (req=2, sugg_bufs=10) -> OMX_EventPortSettingsChanged auto-converges 16 -> 12! */
    pthread_mutex_lock(&g_mock_mu);
    g_mock_dec_req_bufs = 2u;
    g_mock_dec_hdr_w = 3840u;
    g_mock_dec_hdr_h = 2160u;
    pthread_mutex_unlock(&g_mock_mu);
    pthread_cond_destroy(&s1.cv); pthread_mutex_destroy(&s1.mu);
    memset(&s1, 0, sizeof(s1));
    pthread_mutex_init(&s1.mu, NULL); pthread_cond_init(&s1.cv, NULL);
    CHECK(pGet(&h1, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &s1, &cbs) == OMX_ErrorNone, "re-get h1");
    c1 = (OMX_COMPONENTTYPE *)h1;
    memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
    CHECK(c1->GetParameter(h1, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "re-get pd0");
    pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
    CHECK(c1->SetParameter(h1, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "re-set 4K 8b");
    CHECK(c1->GetParameter(h1, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "re-get pd1");
    CHECK(pd1.nBufferCountActual == 16u, "single 4K 8-bit restored to 16 after FreeHandle");
    /* Simulate hcodec reading pd1 (16) and writing back unchanged count before HDRS_RDY */
    CHECK(c1->SetParameter(h1, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "echo pd1 unchanged 16");
    ohos_buffer_handle_full nv12_bhs[16];
    const uint32_t nv12_4k = (pd1.nBufferSize >= 3840u * 2176u * 3u / 2u)
                                 ? pd1.nBufferSize : (3840u * 2176u * 3u / 2u);
    memset(nv12_bhs, 0, sizeof(nv12_bhs));
    for (int i = 0; i < 16; i++) {
        nv12_bhs[i].fd = make_sparse_fd(nv12_4k);
        CHECK(nv12_bhs[i].fd >= 0, "nv12 sparse fd");
        nv12_bhs[i].width = 3840; nv12_bhs[i].stride = (int32_t)pd1.video.nStride; nv12_bhs[i].height = 2160;
        nv12_bhs[i].size = (int32_t)nv12_4k;
        nv12_bhs[i].format = OHOS_PIXEL_FMT_YCBCR_420_SP;
        nv12_bhs[i].usage = 0x8408ULL;
    }
    OMX_BUFFERHEADERTYPE *rc_in = NULL, *rc_out[16];
    memset(rc_out, 0, sizeof(rc_out));
    CHECK(c1->SendCommand(h1, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "rc Idle");
    CHECK(c1->AllocateBuffer(h1, &rc_in, 0u, NULL, 4096u) == OMX_ErrorNone, "rc alloc in");
    for (int i = 0; i < 16; i++) {
        CHECK(c1->UseBuffer(h1, &rc_out[i], 1u, NULL, (OMX_U32)sizeof(nv12_bhs[i]),
                            (OMX_U8 *)&nv12_bhs[i]) == OMX_ErrorNone, "rc use out");
    }
    CHECK(wait_omx_state_or_err(&s1, OMX_StateIdle, 1000u), "rc reached Idle");
    CHECK(c1->SendCommand(h1, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone, "rc Exec");
    CHECK(wait_omx_state_or_err(&s1, OMX_StateExecuting, 1000u), "rc reached Exec");
    for (int i = 0; i < 16; i++) {
        rc_out[i]->nFilledLen = 0u;
        CHECK(c1->FillThisBuffer(h1, rc_out[i]) == OMX_ErrorNone, "rc FTB");
    }
    static const uint8_t k_hevc_main10_au[] = {
        0,0,0,1, 0x40,0x01, 0x0c,0x01,
        0,0,0,1, 0x42,0x01, 'D','J','V','2', 0x0f,0x00, 0x08,0x70, 10u, 0u,
        0,0,0,1, 0x44,0x01, 0xc1,0x72,
        0,0,0,1, 0x26,0x01, 0xaf,0x08, 0x11,0x22,0x33,0x44
    };
    memcpy(rc_in->pBuffer, k_hevc_main10_au, sizeof(k_hevc_main10_au));
    rc_in->nFilledLen = (OMX_U32)sizeof(k_hevc_main10_au);
    rc_in->nOffset = 0u;
    rc_in->nFlags = 0u;
    CHECK(c1->EmptyThisBuffer(h1, rc_in) == OMX_ErrorNone, "rc ETB");
    {
        struct timespec dl;
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += 1;
        pthread_mutex_lock(&s1.mu);
        while (s1.port_changed == 0 && s1.last_err == OMX_ErrorNone) {
            if (pthread_cond_timedwait(&s1.cv, &s1.mu, &dl) == ETIMEDOUT) break;
        }
        int pc = s1.port_changed;
        OMX_U32 le = s1.last_err;
        int ebd = s1.ebd_cnt, fbd = s1.fbd_cnt;
        pthread_mutex_unlock(&s1.mu);
        if (pc < 1) {
            fprintf(stderr, "T6-6b diag: pc=%d last_err=0x%08x ebd=%d fbd=%d\n", pc, le, ebd, fbd);
        }
        CHECK(pc >= 1, "4K NV12->P010 HDRS_RDY emitted OMX_EventPortSettingsChanged");
    }
    CHECK(c1->GetParameter(h1, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "rc get pd1 after P010");
    CHECK(pd1.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010, "pd1 switched to P010");
    CHECK(pd1.nBufferCountActual == 12u, "NV12(16)->P010(req=2,sugg=10) RES_CHANGED converges to 12 slots!");
    CHECK(pd1.nBufferSize >= 7680u * 2160u * 3u / 2u, "pd1 P010 nBufferSize >= 24.88 MB");
    CHECK(c1->FreeBuffer(h1, 0u, rc_in) == OMX_ErrorNone, "rc free in");
    for (int i = 0; i < 16; i++) {
        CHECK(c1->FreeBuffer(h1, 1u, rc_out[i]) == OMX_ErrorNone, "rc free out");
        close(nv12_bhs[i].fd);
    }
    pFree(h1);

    /* Direct hw_dec headroom check: single 4K P010 (+8 -> 20) vs concurrent (+4 -> 16) */
    pthread_mutex_lock(&g_mock_mu);
    g_mock_dec_req_bufs = 12u;
    g_mock_dec_hdr_w = 3840u;
    g_mock_dec_hdr_h = 2160u;
    pthread_mutex_unlock(&g_mock_mu);
    struct dijun_vpu_hw_ctx hctx;
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    CHECK(dijun_vpu_hw_ctx_init(&hctx, &sops, &hops, NULL, 1) == 0, "hctx init");
    hctx.hw_vdec_usable = 1;
    hctx.cached_caps.dec_caps_mask = 0xffu;
    hctx.cached_caps.dec_max_width = 8192u;
    hctx.cached_caps.dec_max_height = 8192u;
    struct dijun_vpu_create_req_v2 dreq;
    memset(&dreq, 0, sizeof(dreq));
    dreq.codec_type = DIJUN_VPU_CODEC_HEVC;
    dreq.width = 3840u; dreq.height = 2160u; dreq.fps = 30u;
    dreq.color_format = DIJUN_VPU_FMT_P010; dreq.bit_depth = 10u;
    dreq.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
    struct dijun_vpu_create_resp_v2 dresp;
    struct dijun_vpu_hw_session *ds1 = NULL, *ds2 = NULL;
    CHECK(dijun_vpu_hw_session_create(&hctx, &dreq, &ds1, &dresp) == 0, "ds1 create");
    CHECK(__atomic_load_n(&hctx.active_dec_sessions, __ATOMIC_ACQUIRE) == 1u, "active_dec==1");
    int in_fd = make_sparse_fd(4096u);
    CHECK(in_fd >= 0, "in_fd");
    static const uint8_t k_au[16] = { 0,0,0,1, 0x26,0x01, 0xaf,0x08, 1,2,3,4, 5,6,7,8 };
    CHECK(write(in_fd, k_au, sizeof(k_au)) == (ssize_t)sizeof(k_au), "write au");
    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));
    pr.in_bytes_used = sizeof(k_au);
    pr.width = 3840u; pr.height = 2160u;
    pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
    struct dijun_vpu_process_resp_v2 presp;
    memset(&presp, 0, sizeof(presp));
    /* Single 4K P010: register 12 slots -> req=12 + headroom 8 = 20 */
    const uint32_t p010_4k = 7680u * 2160u * 3u / 2u;
    for (uint32_t bi = 1u; bi <= 12u; bi++) {
        int bfd = make_sparse_fd(p010_4k);
        struct dijun_vpu_reg_buf_req rr = {
            .session_id = 1u, .pool_gen = 0u, .buf_id = bi, .size = p010_4k,
            .stride_bytes = 7680u, .chroma_stride = 7680u, .slice_height = 2160u,
            .color_format = DIJUN_VPU_FMT_P010, .flags = 0u
        };
        CHECK(dijun_vpu_hw_reg_out_buf(ds1, &rr, bfd) == 0, "ds1 reg");
        close(bfd);
    }
    CHECK(dijun_vpu_hw_process_frame(ds1, &pr, in_fd, -1, &presp) == 0, "ds1 hdrs");
    CHECK((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u, "ds1 res_chg");
    CHECK(dijun_vpu_unpack_res_chg_min_bufs(&presp) == 20u, "single 4K P010 headroom 12+8=20");

    /* Concurrent 2nd 4K P010: active_dec==2 -> req=12 + headroom 4 = 16 */
    CHECK(dijun_vpu_hw_session_create(&hctx, &dreq, &ds2, &dresp) == 0, "ds2 create");
    CHECK(__atomic_load_n(&hctx.active_dec_sessions, __ATOMIC_ACQUIRE) == 2u, "active_dec==2");
    for (uint32_t bi = 1u; bi <= 12u; bi++) {
        int bfd = make_sparse_fd(p010_4k);
        struct dijun_vpu_reg_buf_req rr = {
            .session_id = 2u, .pool_gen = 0u, .buf_id = bi, .size = p010_4k,
            .stride_bytes = 7680u, .chroma_stride = 7680u, .slice_height = 2160u,
            .color_format = DIJUN_VPU_FMT_P010, .flags = 0u
        };
        CHECK(dijun_vpu_hw_reg_out_buf(ds2, &rr, bfd) == 0, "ds2 reg");
        close(bfd);
    }
    memset(&presp, 0, sizeof(presp));
    CHECK(dijun_vpu_hw_process_frame(ds2, &pr, in_fd, -1, &presp) == 0, "ds2 hdrs");
    CHECK((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u, "ds2 res_chg");
    CHECK(dijun_vpu_unpack_res_chg_min_bufs(&presp) == 16u, "concurrent 4K P010 headroom 12+4=16");
    close(in_fd);
    dijun_vpu_hw_session_destroy(&hctx, ds2);
    dijun_vpu_hw_session_destroy(&hctx, ds1);
    CHECK(__atomic_load_n(&hctx.active_dec_sessions, __ATOMIC_ACQUIRE) == 0u, "active_dec back to 0");
    dijun_vpu_hw_ctx_destroy(&hctx);

    pthread_cond_destroy(&s1.cv); pthread_mutex_destroy(&s1.mu);
    pthread_cond_destroy(&s2.cv); pthread_mutex_destroy(&s2.mu);
    pthread_cond_destroy(&s3.cv); pthread_mutex_destroy(&s3.mu);
    pDeinit();
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [T6] OMX adaptive slots (single 4K 8b=16, 4K P010=12, conc=12) + headroom (20 single / 16 conc)\n");

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T7: OMX_IndexParamControlRateSQR (0x6FA00024, 28B) encoder bitrate tests ---- */
static int run_t7_sqr_encoder_bitrate(const char *tmp_dir, const char *omx_so)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t7", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t7.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0, "write meminfo_t7");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_SOCKET", sock_p, 1);

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t7 srv start");

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    CHECK(dl != NULL, "dlopen omx t7");
    fn_omx_init_t pInit = (fn_omx_init_t)dlsym(dl, "OMX_Init");
    fn_omx_deinit_t pDeinit = (fn_omx_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_omx_get_handle_t pGet = (fn_omx_get_handle_t)dlsym(dl, "OMX_GetHandle");
    fn_omx_free_handle_t pFree = (fn_omx_free_handle_t)dlsym(dl, "OMX_FreeHandle");
    CHECK(pInit() == OMX_ErrorNone, "OMX_Init t7");
    OMX_CALLBACKTYPE cbs = { on_omx_evt, on_omx_ebd, on_omx_fbd };

    /* 7a: Exact VID_1796615839_002.mp4 4K HLG 35 Mbps SQR scenario */
    {
        struct omx_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL); pthread_cond_init(&st.cv, NULL);
        OMX_HANDLETYPE h = NULL;
        CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &st, &cbs) == OMX_ErrorNone, "get hevc enc");
        OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)h;

        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        CHECK(c->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "get pd0");
        OMX_PARAM_PORTDEFINITIONTYPE stale_pd = pd0; /* Captures default nBitrate = 8000000 */
        pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
        pd0.video.xFramerate = (30u << 16);
        pd0.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        pd0.video.nBitrate = 0u;
        CHECK(c->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "set 4K P010 enc");

        /* Step 1: HEncoder::SetSQRMode calls GetParameter(0x6FA00024) */
        OMX_EXT_VIDEO_PARAM_SQR sq;
        memset(&sq, 0xAA, sizeof(sq));
        sq.nSize = (OMX_U32)sizeof(sq);
        sq.nVersion = 0x00000001u;
        sq.nPortIndex = 1u;
        CHECK(c->GetParameter(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "get SQR");
        CHECK(sq.useTargetBitrate <= 1u, "bool CFI invariant: useTargetBitrate in {0,1}");
        CHECK(sq.targetBitrate == 0u, "unconfigured SQR targetBitrate does not leak placeholder 8M");

        /* Bad size / bad portIndex checks */
        OMX_EXT_VIDEO_PARAM_SQR bad_sq = sq;
        bad_sq.nSize = 20u;
        CHECK(c->SetParameter(h, OMX_IndexParamControlRateSQR, &bad_sq) == OMX_ErrorBadParameter, "short SQR rejected");
        bad_sq.nSize = sizeof(bad_sq); bad_sq.nPortIndex = 2u;
        CHECK(c->SetParameter(h, OMX_IndexParamControlRateSQR, &bad_sq) == OMX_ErrorBadParameter, "port 2 SQR rejected");

        /* Step 2: Set 35 Mbps SQR with useTargetBitrate = 1 (exact libhcodec SetSQRMode path) */
        sq.sqrFactor = 24u;
        sq.maxBitrate = 0u;
        sq.targetBitrate = 35000000u;
        sq.useTargetBitrate = 1u;
        CHECK(c->SetParameter(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "set SQR 35M");

        /* Stale PortDefinition carrying constructor default 8 Mbps MUST NOT clobber 35 Mbps */
        stale_pd.video.nFrameWidth = 3840u; stale_pd.video.nFrameHeight = 2160u;
        stale_pd.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        CHECK(stale_pd.video.nBitrate == 8000000u, "stale_pd has default 8M");
        CHECK(c->SetParameter(h, OMX_IndexParamPortDefinition, &stale_pd) == OMX_ErrorNone, "stale pd set");

        OMX_VIDEO_PARAM_BITRATETYPE bt;
        memset(&bt, 0, sizeof(bt)); bt.nSize = sizeof(bt); bt.nPortIndex = 1u;
        CHECK(c->GetParameter(h, OMX_IndexParamVideoBitrate, &bt) == OMX_ErrorNone, "get bitrate");
        CHECK(bt.nTargetBitrate == 35000000u && bt.eControlRate == 1u, "bitrate==35M VBR after SQR + stale pd");

        /* Allocate 4K input & output via AllocateBuffer and transition to Executing */
        const uint32_t yuv4k_sz = 7680u * 2160u * 3u / 2u;
        OMX_BUFFERHEADERTYPE *ih = NULL, *oh = NULL;
        mock_reset_stats();
        CHECK(c->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "enc Idle");
        CHECK(c->AllocateBuffer(h, &ih, 0u, NULL, yuv4k_sz) == OMX_ErrorNone, "alloc in");
        CHECK(c->AllocateBuffer(h, &oh, 1u, NULL, 262144u) == OMX_ErrorNone, "alloc out");
        CHECK(wait_omx_state_or_err(&st, OMX_StateIdle, 1000u), "enc reached Idle");
        CHECK(c->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone, "enc Exec");
        CHECK(wait_omx_state_or_err(&st, OMX_StateExecuting, 1000u), "enc reached Exec");

        pthread_mutex_lock(&g_mock_mu);
        CHECK(g_mock_last_enc_bps == 35000000u, "VCEncSetRateCtrl received 35,000,000 bps");
        CHECK(g_mock_last_enc_cpb_max == 35000000u, "cpbMaxRate == 35,000,000 bps");
        CHECK(g_mock_last_enc_hrd == 0u, "hrd == 0 for VBR/SQR");
        CHECK(g_mock_last_enc_vbr == 1u && g_mock_last_enc_rc_mode == 2u, "SQR maps to VBR rcMode=2");
        CHECK(g_mock_last_enc_level == 153u, "4K30 35 Mbps selects HEVC Level 5.1 (153, NOT 150!)");
        CHECK(g_mock_last_enc_init_qp == 26, "4K30 35 Mbps bpp=140 -> init_qp_hdr=26");
        CHECK(g_mock_last_enc_fps == 30u, "4K30 SQR fps == 30");
        uint32_t rc_calls_before = g_mock_set_rc_calls;
        CHECK(rc_calls_before >= 1u, "VCEncSetRateCtrl invoked during 4K30 Idle");
        pthread_mutex_unlock(&g_mock_mu);

        /* Dynamic SetConfig(0x6FA00024) -> 50 Mbps + bool normalization (7 -> 1) + factor clamp (99 -> 51) */
        sq.sqrFactor = 99u;
        sq.targetBitrate = 50000000u;
        sq.useTargetBitrate = 7u;
        CHECK(c->SetConfig(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "dynamic SetConfig SQR 50M");
        OMX_EXT_VIDEO_PARAM_SQR sq_rb;
        memset(&sq_rb, 0, sizeof(sq_rb)); sq_rb.nSize = sizeof(sq_rb); sq_rb.nPortIndex = 1u;
        CHECK(c->GetConfig(h, OMX_IndexParamControlRateSQR, &sq_rb) == OMX_ErrorNone, "GetConfig SQR");
        CHECK(sq_rb.sqrFactor == 51u && sq_rb.useTargetBitrate == 1u && sq_rb.targetBitrate == 50000000u,
              "SQR factor clamped to 51 and bool normalized to 1");

        /* Submit 1 frame to verify dynamic 50 Mbps reaches VCEncSetRateCtrl */
        ih->nFilledLen = 7680u * 2160u * 3u / 2u;
        ih->nTimeStamp = 33333;
        CHECK(c->FillThisBuffer(h, oh) == OMX_ErrorNone, "FTB enc");
        CHECK(c->EmptyThisBuffer(h, ih) == OMX_ErrorNone, "ETB enc");
        CHECK(wait_omx_fbd(&st, 1, 1000u), "enc frame 0 produced");
        pthread_mutex_lock(&g_mock_mu);
        CHECK(g_mock_last_enc_bps == 50000000u, "dynamic SetConfig SQR updated live VCEnc bps to 50M");
        CHECK(g_mock_set_rc_calls > rc_calls_before, "dynamic SetConfig SQR re-invoked VCEncSetRateCtrl");
        pthread_mutex_unlock(&g_mock_mu);

        /* Explicit OMX_IndexParamVideoBitrate(8M) MUST still be allowed */
        bt.eControlRate = 2u; bt.nTargetBitrate = 8000000u;
        CHECK(c->SetParameter(h, OMX_IndexParamVideoBitrate, &bt) == OMX_ErrorNone, "explicit 8M CBR");
        CHECK(c->GetParameter(h, OMX_IndexParamVideoBitrate, &bt) == OMX_ErrorNone, "get explicit 8M");
        CHECK(bt.nTargetBitrate == 8000000u && bt.eControlRate == 2u, "explicit 8M CBR honored");

        CHECK(c->FreeBuffer(h, 0u, ih) == OMX_ErrorNone, "free enc in");
        CHECK(c->FreeBuffer(h, 1u, oh) == OMX_ErrorNone, "free enc out");
        pFree(h);
        pthread_cond_destroy(&st.cv); pthread_mutex_destroy(&st.mu);
    }

    /* 7b: Exact VID_1796615826_001.mp4 1080p HLG 19 Mbps SQR -> HEVC Level 4.1 (123) */
    {
        struct omx_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL); pthread_cond_init(&st.cv, NULL);
        OMX_HANDLETYPE h = NULL;
        CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &st, &cbs) == OMX_ErrorNone, "get 1080p enc");
        OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        CHECK(c->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "1080p get pd0");
        pd0.video.nFrameWidth = 1920u; pd0.video.nFrameHeight = 1080u;
        pd0.video.xFramerate = (30u << 16);
        pd0.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        CHECK(c->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "1080p set pd0");
        OMX_EXT_VIDEO_PARAM_SQR sq = { sizeof(sq), 1u, 1u, 22u, 0u, 19000000u, 1u, {0,0,0} };
        CHECK(c->SetParameter(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "1080p SQR 19M");
        mock_reset_stats();
        CHECK(c->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "1080p Idle");
        CHECK(wait_omx_state_or_err(&st, OMX_StateIdle, 1000u), "1080p reached Idle");
        pthread_mutex_lock(&g_mock_mu);
        CHECK(g_mock_last_enc_bps == 19000000u, "1080p SQR bps == 19,000,000");
        CHECK(g_mock_last_enc_level == 123u, "1080p30 19 Mbps selects HEVC Level 4.1 (123, NOT 120!)");
        CHECK(g_mock_last_enc_init_qp == 22, "1080p30 19 Mbps bpp=305 -> init_qp_hdr=22");
        pthread_mutex_unlock(&g_mock_mu);
        pFree(h);
        pthread_cond_destroy(&st.cv); pthread_mutex_destroy(&st.mu);
    }

    /* 7c: SQR maxBitrate mode (useTargetBitrate=0) -> 45 Mbps */
    {
        struct omx_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL); pthread_cond_init(&st.cv, NULL);
        OMX_HANDLETYPE h = NULL;
        CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &st, &cbs) == OMX_ErrorNone, "get maxbr enc");
        OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        CHECK(c->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "maxbr get pd0");
        pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
        pd0.video.xFramerate = (60u << 16);
        CHECK(c->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "maxbr set 4K60");
        OMX_EXT_VIDEO_PARAM_SQR sq = { sizeof(sq), 1u, 1u, 25u, 45000000u, 0u, 0u, {0,0,0} };
        CHECK(c->SetParameter(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "set maxBitrate 45M");
        mock_reset_stats();
        CHECK(c->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "maxbr Idle");
        CHECK(wait_omx_state_or_err(&st, OMX_StateIdle, 1000u), "maxbr reached Idle");
        pthread_mutex_lock(&g_mock_mu);
        CHECK(g_mock_last_enc_bps == 45000000u, "SQR maxBitrate mode passes 45,000,000 bps");
        pthread_mutex_unlock(&g_mock_mu);
        pFree(h);
        pthread_cond_destroy(&st.cv); pthread_mutex_destroy(&st.mu);
    }

    /* 7d: SQR with only sqrFactor (no bitrate / no maxBitrate) at 4K60 -> defaults to 45M (NOT 8M!) */
    {
        struct omx_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL); pthread_cond_init(&st.cv, NULL);
        OMX_HANDLETYPE h = NULL;
        CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &st, &cbs) == OMX_ErrorNone, "get fac-only enc");
        OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        CHECK(c->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "fac get pd0");
        pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
        pd0.video.xFramerate = (60u << 16);
        CHECK(c->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "fac set 4K60");
        OMX_EXT_VIDEO_PARAM_SQR sq = { sizeof(sq), 1u, 1u, 0u, 0u, 0u, 0u, {0,0,0} };
        CHECK(c->GetParameter(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "fac get SQR");
        sq.sqrFactor = 20u;
        CHECK(c->SetParameter(h, OMX_IndexParamControlRateSQR, &sq) == OMX_ErrorNone, "fac-only set SQR");
        mock_reset_stats();
        CHECK(c->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone, "fac Idle");
        CHECK(wait_omx_state_or_err(&st, OMX_StateIdle, 1000u), "fac reached Idle");
        pthread_mutex_lock(&g_mock_mu);
        CHECK(g_mock_last_enc_bps == 45000000u, "4K60 factor-only SQR upgrades to 45M (not placeholder 8M)");
        pthread_mutex_unlock(&g_mock_mu);
        pFree(h);
        pthread_cond_destroy(&st.cv); pthread_mutex_destroy(&st.mu);
    }

    pDeinit();
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [T7] OMX_IndexParamControlRateSQR: 4K30 35M(L5.1=153,qp=26), dyn 50M, 1080p 19M(L4.1=123), maxBR 45M, factor-only 45M\n");

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T8: 12-thread mixed OMX decoder + SQR encoder concurrency stress (TSan) ---- */
struct t8_worker_arg {
    fn_omx_get_handle_t pGet;
    fn_omx_free_handle_t pFree;
    int idx;
    int is_enc;
    int ok;
    pthread_barrier_t *bar;
};

static void *t8_mixed_omx_fn(void *arg)
{
    struct t8_worker_arg *a = (struct t8_worker_arg *)arg;
    OMX_CALLBACKTYPE cbs = { on_omx_evt, on_omx_ebd, on_omx_fbd };
    a->ok = 1;
    pthread_barrier_wait(a->bar);
    for (int it = 0; it < 3; it++) {
        struct omx_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL);
        pthread_cond_init(&st.cv, NULL);
        OMX_HANDLETYPE h = NULL;
        const char *name = a->is_enc ? "OMX.hisi.video.encoder.hevc" : "OMX.hisi.video.decoder.hevc";
        if (a->pGet(&h, (OMX_STRING)name, &st, &cbs) != OMX_ErrorNone || !h) {
            a->ok = 0;
            pthread_cond_destroy(&st.cv); pthread_mutex_destroy(&st.mu);
            break;
        }
        OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        if (c->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) != OMX_ErrorNone) a->ok = 0;
        pd0.video.nFrameWidth = 3840u;
        pd0.video.nFrameHeight = 2160u;
        pd0.video.xFramerate = (30u << 16);
        if (c->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) != OMX_ErrorNone) a->ok = 0;
        if (a->is_enc) {
            OMX_EXT_VIDEO_PARAM_SQR sq = {
                sizeof(sq), 1u, 1u, (OMX_U32)(20 + it), 0u,
                (OMX_U32)(35000000u + (OMX_U32)it * 5000000u), 1u, {0,0,0}
            };
            if (c->SetParameter(h, OMX_IndexParamControlRateSQR, &sq) != OMX_ErrorNone) a->ok = 0;
            OMX_EXT_VIDEO_PARAM_SQR rb;
            memset(&rb, 0, sizeof(rb)); rb.nSize = sizeof(rb); rb.nPortIndex = 1u;
            if (c->GetParameter(h, OMX_IndexParamControlRateSQR, &rb) != OMX_ErrorNone ||
                rb.targetBitrate != sq.targetBitrate || rb.useTargetBitrate != 1u) {
                a->ok = 0;
            }
            sq.targetBitrate += 1000000u;
            if (c->SetConfig(h, OMX_IndexParamControlRateSQR, &sq) != OMX_ErrorNone) a->ok = 0;
        } else {
            OMX_PARAM_PORTDEFINITIONTYPE pd1;
            memset(&pd1, 0, sizeof(pd1)); pd1.nSize = sizeof(pd1); pd1.nPortIndex = 1u;
            if (c->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) != OMX_ErrorNone ||
                (pd1.nBufferCountActual != 12u && pd1.nBufferCountActual != 16u)) {
                a->ok = 0;
            }
            OMX_VIDEO_PARAM_PORTFORMATTYPE vpf;
            memset(&vpf, 0, sizeof(vpf)); vpf.nSize = sizeof(vpf); vpf.nPortIndex = 1u;
            vpf.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
            if (c->SetParameter(h, OMX_IndexParamVideoPortFormat, &vpf) != OMX_ErrorNone) a->ok = 0;
            if (c->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) != OMX_ErrorNone ||
                pd1.nBufferCountActual != 12u) {
                a->ok = 0;
            }
        }
        a->pFree(h);
        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
    }
    return NULL;
}

static int run_t8_mixed_omx_tsan_stress(const char *tmp_dir, const char *omx_so)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t8", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t8.sock", tmp_dir);
    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0, "write meminfo_t8");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_SOCKET", sock_p, 1);

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t8 srv start");

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    CHECK(dl != NULL, "dlopen omx t8");
    fn_omx_init_t pInit = (fn_omx_init_t)dlsym(dl, "OMX_Init");
    fn_omx_deinit_t pDeinit = (fn_omx_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_omx_get_handle_t pGet = (fn_omx_get_handle_t)dlsym(dl, "OMX_GetHandle");
    fn_omx_free_handle_t pFree = (fn_omx_free_handle_t)dlsym(dl, "OMX_FreeHandle");
    CHECK(pInit() == OMX_ErrorNone, "OMX_Init t8");

    const int N = 12;
    pthread_t tids[12];
    struct t8_worker_arg args[12];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, (unsigned)N);
    for (int i = 0; i < N; i++) {
        args[i].pGet = pGet;
        args[i].pFree = pFree;
        args[i].idx = i;
        args[i].is_enc = (i % 3 == 0) ? 1 : 0; /* 4 encoders + 8 decoders */
        args[i].ok = 0;
        args[i].bar = &bar;
        CHECK(pthread_create(&tids[i], NULL, t8_mixed_omx_fn, &args[i]) == 0, "t8 spawn");
    }
    for (int i = 0; i < N; i++) {
        pthread_join(tids[i], NULL);
        CHECK(args[i].ok == 1, "t8 worker completed cleanly with zero race/mismatch");
    }
    pthread_barrier_destroy(&bar);

    /* Confirm g_omx_active_dec_handles returned to 0 -> single 4K 8-bit == 16 slots */
    OMX_CALLBACKTYPE cbs = { on_omx_evt, on_omx_ebd, on_omx_fbd };
    struct omx_cb_state st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL); pthread_cond_init(&st.cv, NULL);
    OMX_HANDLETYPE h = NULL;
    CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &st, &cbs) == OMX_ErrorNone, "t8 check h");
    OMX_COMPONENTTYPE *c = (OMX_COMPONENTTYPE *)h;
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd)); pd.nSize = sizeof(pd); pd.nPortIndex = 0u;
    CHECK(c->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone, "t8 get pd0");
    pd.video.nFrameWidth = 3840u; pd.video.nFrameHeight = 2160u;
    CHECK(c->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone, "t8 set 4K");
    pd.nPortIndex = 1u;
    CHECK(c->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone, "t8 get pd1");
    CHECK(pd.nBufferCountActual == 16u, "t8 active_dec counter back to 0 (single 4K 8b == 16)");
    pFree(h);
    pthread_cond_destroy(&st.cv); pthread_mutex_destroy(&st.mu);

    pDeinit();
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [T8] 12-thread mixed OMX (8 dec + 4 SQR enc x3 iters): 36/36 ok, active_dec leak=0\n");

    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T9: Adversarial Review Regressions (Portrait 4K, AB-BA, Closing CMA, Fallback, Dead Waiter, Upgrades, Stale Echo, Env/Meminfo, 8K->4K HoL) ---- */
static int g_t9_live_hw = 0;
static int g_t9_peak_hw = 0;
static int g_t9_abort_delay_ms = 0;
static int g_t9_init_calls = 0;
static int32_t (*g_t9_orig_init)(void **, const void *) = NULL;
static void (*g_t9_orig_rel)(void *) = NULL;
static int32_t (*g_t9_orig_abort)(void *) = NULL;

static int32_t t9_wrap_init(void **inst, const void *cfg)
{
    int32_t r = g_t9_orig_init(inst, cfg);
    if (r == 0) {
        __atomic_add_fetch(&g_t9_init_calls, 1, __ATOMIC_SEQ_CST);
        int cur = __atomic_add_fetch(&g_t9_live_hw, 1, __ATOMIC_SEQ_CST);
        int prev = __atomic_load_n(&g_t9_peak_hw, __ATOMIC_SEQ_CST);
        while (cur > prev &&
               !__atomic_compare_exchange_n(&g_t9_peak_hw, &prev, cur, 0,
                                            __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        }
    }
    return r;
}

static int32_t t9_wrap_abort(void *inst)
{
    int d = __atomic_load_n(&g_t9_abort_delay_ms, __ATOMIC_ACQUIRE);
    if (d > 0) sleep_ms((uint32_t)d);
    return g_t9_orig_abort ? g_t9_orig_abort(inst) : 0;
}

static void t9_wrap_rel(void *inst)
{
    __atomic_sub_fetch(&g_t9_live_hw, 1, __ATOMIC_SEQ_CST);
    g_t9_orig_rel(inst);
}

struct t9_destroy_arg {
    struct dijun_vpu_client *cli;
    uint32_t sid;
};

static void *t9_destroy_thread(void *arg)
{
    struct t9_destroy_arg *da = (struct t9_destroy_arg *)arg;
    (void)dijun_vpu_client_destroy_session(da->cli, da->sid);
    return NULL;
}

static int run_t9_review_adversarial_regressions(const char *tmp_dir, const char *omx_so)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t9", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t9.sock", tmp_dir);

    /* 9a: Orientation-symmetric 4K classification (portrait 1280x2340/1080x2400/1440x3200 != 4K; 2160x3840 == 4K) */
    {
        struct { uint32_t w; uint32_t h; int exp4k; } cases[5] = {
            { 1280u, 2340u, 0 },
            { 1080u, 2400u, 0 },
            { 1440u, 3200u, 0 },
            { 2160u, 3840u, 1 },
            { 3840u, 2160u, 1 },
        };
        for (size_t i = 0u; i < 5u; i++) {
            struct dijun_vpu_create_req_v2 cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC;
            cr.width = cases[i].w;
            cr.height = cases[i].h;
            cr.fps = 30u;
            cr.color_format = DIJUN_VPU_FMT_NV12;
            cr.bit_depth = 8u;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            int i4 = -1, i8 = -1, ih = -1;
            uint64_t est = 0ULL;
            vpu_classify_dec_req(&cr, &i4, &i8, &ih, &est);
            CHECK(i4 == cases[i].exp4k && i8 == 0, "t9 symmetric 4k classification");
        }
    }

    /* 9b: Negative / signed env values must be rejected (never wrap via strtoull) */
    {
        uint64_t ev = 42ULL;
        setenv("DIJUN_VPU_CMA_FREE_FLOOR_MB", "-1", 1);
        CHECK(vpu_parse_env_u64("DIJUN_VPU_CMA_FREE_FLOOR_MB", &ev) == 0 && ev == 42ULL,
              "t9 reject negative floor env");
        setenv("DIJUN_VPU_MAX_4K_DEC", "+4", 1);
        CHECK(vpu_parse_env_u64("DIJUN_VPU_MAX_4K_DEC", &ev) == 0,
              "t9 reject leading plus env");
        setenv("DIJUN_VPU_DEC_BUDGET_MB", " 512", 1);
        CHECK(vpu_parse_env_u64("DIJUN_VPU_DEC_BUDGET_MB", &ev) == 0,
              "t9 reject leading space env");
        unsetenv("DIJUN_VPU_CMA_FREE_FLOOR_MB");
        unsetenv("DIJUN_VPU_MAX_4K_DEC");
        unsetenv("DIJUN_VPU_DEC_BUDGET_MB");
    }

    /* 9c: meminfo with CmaTotal but missing CmaFree must NOT falsely trigger CmaFree==0 */
    {
        CHECK(write_text_atomic(meminfo_p, "MemTotal: 15988676 kB\nCmaTotal: 901120 kB\n") == 0,
              "t9 write meminfo no CmaFree");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        uint64_t ct = 0ULL, cf = 99ULL;
        int has_free = 1;
        CHECK(vpu_read_meminfo_cma_bytes_ex(&ct, &cf, &has_free) == 1, "t9 parse CmaTotal ok");
        CHECK(ct == 901120ULL * 1024ULL && has_free == 0 && cf == 0ULL, "t9 has_free==0 when CmaFree absent");
        CHECK(vpu_read_meminfo_cma_bytes(&ct, &cf) == 0, "t9 legacy reader returns 0 when CmaFree absent");
        CHECK(vpu_read_meminfo_cma_bytes(&ct, NULL) == 1, "t9 legacy reader returns 1 when free ignored");
        /* Live server admission with CmaFree absent: 2nd 4K P010 MUST admit zero-wait (no false CmaFree==0) */
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "200", 1);
        struct test_srv ts_nf;
        CHECK(test_srv_start(&ts_nf, sock_p) == 0, "t9 no-cmafree srv start");
        CHECK(ts_nf.srv.dec_budget_bytes == 660ULL * DIJUN_VPU_MIB, "t9 no-cmafree auto budget 660 MiB");
        struct dijun_vpu_client nf1, nf2;
        struct dijun_vpu_create_req_v2 ncr;
        memset(&ncr, 0, sizeof(ncr));
        ncr.codec_type = DIJUN_VPU_CODEC_HEVC;
        ncr.width = 3840u; ncr.height = 2160u; ncr.fps = 30u;
        ncr.color_format = DIJUN_VPU_FMT_P010; ncr.bit_depth = 10u;
        ncr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 nr1, nr2;
        CHECK(dijun_vpu_client_connect(&nf1, sock_p) == 0 && dijun_vpu_client_connect(&nf2, sock_p) == 0, "t9 nf connect");
        CHECK(dijun_vpu_client_create_session_v2(&nf1, &ncr, &nr1) == 0, "t9 nf 1st 4K");
        uint64_t t_nf = now_mono_ms();
        CHECK(dijun_vpu_client_create_session_v2(&nf2, &ncr, &nr2) == 0, "t9 nf 2nd 4K admits without false cma_low");
        CHECK((now_mono_ms() - t_nf) < 100ULL && ts_nf.srv.stat_dec_cma_low_waits == 0ULL, "t9 nf zero cma_low wait");
        (void)dijun_vpu_client_destroy_session(&nf1, nr1.session_id);
        (void)dijun_vpu_client_destroy_session(&nf2, nr2.session_id);
        dijun_vpu_client_close(&nf1);
        dijun_vpu_client_close(&nf2);
        test_srv_stop(&ts_nf);
    }

    CHECK(write_text_atomic(meminfo_p, "CmaTotal: 901120 kB\nCmaFree: 61772 kB\n") == 0,
          "t9 write meminfo normal");
    setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "500", 1);
    unsetenv("DIJUN_VPU_DEC_IDLE_REAP_MS");

    struct test_srv ts;
    CHECK(test_srv_start(&ts, sock_p) == 0, "t9 srv start");
    g_t9_orig_init = ts.srv.hw.hw_ops.vcdec_init;
    g_t9_orig_rel = ts.srv.hw.hw_ops.vcdec_release;
    g_t9_orig_abort = ts.srv.hw.hw_ops.vcdec_abort;
    ts.srv.hw.hw_ops.vcdec_init = t9_wrap_init;
    ts.srv.hw.hw_ops.vcdec_release = t9_wrap_rel;
    ts.srv.hw.hw_ops.vcdec_abort = t9_wrap_abort;

    struct dijun_vpu_create_req_v2 cr4;
    memset(&cr4, 0, sizeof(cr4));
    cr4.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr4.width = 3840u; cr4.height = 2160u; cr4.fps = 30u;
    cr4.color_format = DIJUN_VPU_FMT_P010; cr4.bit_depth = 10u;
    cr4.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;

    /* 9d: 3 concurrent portrait 1280x2340 8-bit screen recordings admit concurrently (not capped at max_4k=2) */
    {
        struct dijun_vpu_create_req_v2 crp;
        memset(&crp, 0, sizeof(crp));
        crp.codec_type = DIJUN_VPU_CODEC_AVC;
        crp.width = 1280u; crp.height = 2340u; crp.fps = 30u;
        crp.color_format = DIJUN_VPU_FMT_NV12; crp.bit_depth = 8u;
        crp.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_client cp[3];
        struct dijun_vpu_create_resp_v2 rp[3];
        for (int i = 0; i < 3; i++) {
            CHECK(dijun_vpu_client_connect(&cp[i], sock_p) == 0, "t9 portrait connect");
            CHECK(dijun_vpu_client_create_session_v2(&cp[i], &crp, &rp[i]) == 0, "t9 3x portrait 1280x2340 admit");
        }
        uint32_t act4 = 99u;
        pthread_mutex_lock(&ts.srv.mu);
        vpu_snapshot_dec_usage_locked(&ts.srv, -1, NULL, &act4, NULL, NULL, NULL, NULL);
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(act4 == 0u, "t9 portrait 1280x2340 act_4k == 0");
        for (int i = 0; i < 3; i++) {
            (void)dijun_vpu_client_destroy_session(&cp[i], rp[i].session_id);
            dijun_vpu_client_close(&cp[i]);
        }
    }

    /* 9e: Same-cfd fast-reject with unrelated 480p peer AND AB-BA deadlock prevention when peer waits */
    {
        struct dijun_vpu_client c1, c2;
        struct dijun_vpu_create_req_v2 cr_lo;
        memset(&cr_lo, 0, sizeof(cr_lo));
        cr_lo.codec_type = DIJUN_VPU_CODEC_AVC;
        cr_lo.width = 640u; cr_lo.height = 480u; cr_lo.fps = 30u;
        cr_lo.color_format = DIJUN_VPU_FMT_NV12; cr_lo.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 r1, r2, r3, rlo;
        CHECK(dijun_vpu_client_connect(&c1, sock_p) == 0, "t9 c1");
        CHECK(dijun_vpu_client_connect(&c2, sock_p) == 0, "t9 c2");
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4, &r1) == 0, "t9 c1 4k #1");
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4, &r2) == 0, "t9 c1 4k #2");
        CHECK(dijun_vpu_client_create_session_v2(&c2, &cr_lo, &rlo) == 0, "t9 c2 480p");
        uint64_t t0 = now_mono_ms();
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4, &r3) == -EBUSY, "t9 c1 3rd 4k -EBUSY");
        CHECK((now_mono_ms() - t0) < 120ULL, "t9 fast-reject despite unrelated 480p peer");
        (void)dijun_vpu_client_destroy_session(&c2, rlo.session_id);
        dijun_vpu_client_close(&c2);

        struct waiter_arg wa = { .sock = sock_p, .rc = -1, .sid = 0u, .elapsed_ms = 0ULL };
        pthread_t wt;
        CHECK(pthread_create(&wt, NULL, single_4k_waiter_fn, &wa) == 0, "t9 spawn c3 waiter");
        sleep_ms(30u);
        t0 = now_mono_ms();
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4, &r3) == -EBUSY, "t9 AB-BA c1 fast-reject");
        CHECK((now_mono_ms() - t0) < 120ULL, "t9 AB-BA c1 did not stall behind c3");
        (void)dijun_vpu_client_destroy_session(&c1, r1.session_id);
        (void)dijun_vpu_client_destroy_session(&c1, r2.session_id);
        pthread_join(wt, NULL);
        CHECK(wa.rc == 0 && wa.elapsed_ms < 250ULL, "t9 AB-BA c3 admitted immediately after c1 releases");
        dijun_vpu_client_close(&c1);
    }

    /* 9f: In-flight VPU_JOB_DESTROY_SESSION (closing==1) keeps CMA accounted -> peak live HW 4K <= 2 */
    {
        __atomic_store_n(&g_t9_live_hw, 0, __ATOMIC_SEQ_CST);
        __atomic_store_n(&g_t9_peak_hw, 0, __ATOMIC_SEQ_CST);
        struct dijun_vpu_client d1, d2;
        struct dijun_vpu_create_resp_v2 r1, r2;
        CHECK(dijun_vpu_client_connect(&d1, sock_p) == 0, "t9 d1");
        CHECK(dijun_vpu_client_connect(&d2, sock_p) == 0, "t9 d2");
        CHECK(dijun_vpu_client_create_session_v2(&d1, &cr4, &r1) == 0, "t9 d1 4k");
        CHECK(dijun_vpu_client_create_session_v2(&d2, &cr4, &r2) == 0, "t9 d2 4k");
        __atomic_store_n(&g_t9_abort_delay_ms, 140, __ATOMIC_RELEASE);
        struct t9_destroy_arg da = { .cli = &d1, .sid = r1.session_id };
        pthread_t dt, wt;
        CHECK(pthread_create(&dt, NULL, t9_destroy_thread, &da) == 0, "t9 spawn destroy");
        sleep_ms(30u);
        struct waiter_arg wb = { .sock = sock_p, .rc = -1, .sid = 0u, .elapsed_ms = 0ULL };
        CHECK(pthread_create(&wt, NULL, single_4k_waiter_fn, &wb) == 0, "t9 spawn fresh waiter");
        pthread_join(dt, NULL);
        pthread_join(wt, NULL);
        __atomic_store_n(&g_t9_abort_delay_ms, 0, __ATOMIC_RELEASE);
        CHECK(wb.rc == 0, "t9 waiter admitted after destroy finishes");
        CHECK(__atomic_load_n(&g_t9_peak_hw, __ATOMIC_SEQ_CST) <= 2,
              "t9 peak live HW 4K never exceeds 2 during destroy");
        (void)dijun_vpu_client_destroy_session(&d2, r2.session_id);
        dijun_vpu_client_close(&d1);
        dijun_vpu_client_close(&d2);
    }

    /* 9g: ext_fallback_active full teardown unreg_out_pool(0xFFFFFFFFu) releases hw_dec_inst & dwl */
    {
        struct dijun_vpu_client d1;
        struct dijun_vpu_create_resp_v2 r1;
        CHECK(dijun_vpu_client_connect(&d1, sock_p) == 0, "t9 fb connect");
        CHECK(dijun_vpu_client_create_session_v2(&d1, &cr4, &r1) == 0, "t9 fb create");
        struct dijun_vpu_hw_session *hs1 = NULL;
        pthread_mutex_lock(&ts.srv.mu);
        for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
            if (ts.srv.sessions[i].in_use && ts.srv.sessions[i].id == r1.session_id) {
                hs1 = ts.srv.sessions[i].hw_sess;
                hs1->ext_fallback_active = 1;
            }
        }
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(hs1 != NULL, "t9 fb hs1 found");
        CHECK(dijun_vpu_client_unreg_out_pool(&d1, r1.session_id, 0xFFFFFFFFu, NULL) == 0,
              "t9 fb unreg 0xFFFFFFFF");
        pthread_mutex_lock(&hs1->op_mu);
        int inst_gone = (hs1->hw_dec_inst == NULL && hs1->hw_dwl_inst == NULL) ? 1 : 0;
        pthread_mutex_unlock(&hs1->op_mu);
        uint32_t act4 = 99u;
        pthread_mutex_lock(&ts.srv.mu);
        vpu_snapshot_dec_usage_locked(&ts.srv, -1, NULL, &act4, NULL, NULL, NULL, NULL);
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(inst_gone == 1 && act4 == 0u, "t9 fb full teardown freed HW and budget together");
        (void)dijun_vpu_client_destroy_session(&d1, r1.session_id);
        dijun_vpu_client_close(&d1);
    }

    /* 9h: Disconnected queued waiter is evicted WITHOUT calling vcdec_init */
    {
        struct dijun_vpu_client d1, d2, dead;
        struct dijun_vpu_create_resp_v2 r1, r2;
        CHECK(dijun_vpu_client_connect(&d1, sock_p) == 0, "t9 dead d1");
        CHECK(dijun_vpu_client_connect(&d2, sock_p) == 0, "t9 dead d2");
        CHECK(dijun_vpu_client_create_session_v2(&d1, &cr4, &r1) == 0, "t9 dead r1");
        CHECK(dijun_vpu_client_create_session_v2(&d2, &cr4, &r2) == 0, "t9 dead r2");
        int init_before = __atomic_load_n(&g_t9_init_calls, __ATOMIC_SEQ_CST);
        CHECK(dijun_vpu_client_connect(&dead, sock_p) == 0, "t9 dead connect");
        struct dijun_vpu_hdr hh;
        dijun_vpu_hdr_init_ver(&hh, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_MSG_REQ,
                               DIJUN_VPU_OP_CREATE_SESSION, 99u, 0u, sizeof(cr4), 0);
        CHECK(dijun_vpu_send_msg(dead.sock_fd, &hh, &cr4, NULL, 0u) == 0, "t9 dead send req");
        sleep_ms(30u);
        dijun_vpu_client_close(&dead);
        sleep_ms(30u);
        (void)dijun_vpu_client_destroy_session(&d1, r1.session_id);
        sleep_ms(60u);
        int init_after = __atomic_load_n(&g_t9_init_calls, __ATOMIC_SEQ_CST);
        CHECK(init_after == init_before, "t9 disconnected waiter zero wasted vcdec_init");
        (void)dijun_vpu_client_destroy_session(&d2, r2.session_id);
        dijun_vpu_client_close(&d1);
        dijun_vpu_client_close(&d2);
    }

    /* 9i: Dynamic 720p NV12 -> 4K P010 upgrade via reg_out_buf + pool_torn_down re-reg budget restore */
    {
        struct dijun_vpu_client d1;
        struct dijun_vpu_create_req_v2 cr_sm;
        memset(&cr_sm, 0, sizeof(cr_sm));
        cr_sm.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr_sm.width = 1280u; cr_sm.height = 720u; cr_sm.fps = 30u;
        cr_sm.color_format = DIJUN_VPU_FMT_NV12; cr_sm.bit_depth = 8u;
        cr_sm.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 r1;
        CHECK(dijun_vpu_client_connect(&d1, sock_p) == 0, "t9 upg connect");
        CHECK(dijun_vpu_client_create_session_v2(&d1, &cr_sm, &r1) == 0, "t9 upg 720p create");
        int bfd = make_sparse_fd(24883200u);
        CHECK(bfd >= 0, "t9 upg sparse fd");
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.session_id = r1.session_id; rr.pool_gen = 1u; rr.buf_id = 1u;
        rr.size = 24883200u; rr.stride_bytes = 7680u; rr.slice_height = 2160u;
        rr.color_format = DIJUN_VPU_FMT_P010;
        struct dijun_vpu_reg_buf_resp rrp;
        CHECK(dijun_vpu_client_reg_out_buf(&d1, &rr, bfd, &rrp) == 0, "t9 upg reg 4k p010 buf");
        uint32_t act4 = 0u;
        uint64_t used_b = 0ULL;
        pthread_mutex_lock(&ts.srv.mu);
        vpu_snapshot_dec_usage_locked(&ts.srv, -1, NULL, &act4, NULL, &used_b, NULL, NULL);
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(act4 == 1u && used_b >= 300ULL * DIJUN_VPU_MIB,
              "t9 720p->4K P010 reg_out_buf updates act_4k=1 and full reserved bytes");
        CHECK(dijun_vpu_client_unreg_out_pool(&d1, r1.session_id, 0xFFFFFFFFu, NULL) == 0,
              "t9 upg full unreg");
        rr.pool_gen = 2u; rr.buf_id = 2u;
        CHECK(dijun_vpu_client_reg_out_buf(&d1, &rr, bfd, &rrp) == 0, "t9 upg re-reg after teardown");
        close(bfd);
        pthread_mutex_lock(&ts.srv.mu);
        vpu_snapshot_dec_usage_locked(&ts.srv, -1, NULL, &act4, NULL, &used_b, NULL, NULL);
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(act4 == 1u && used_b >= 300ULL * DIJUN_VPU_MIB,
              "t9 re-reg after pool_torn_down restores full reserved budget");
        (void)dijun_vpu_client_destroy_session(&d1, r1.session_id);
        dijun_vpu_client_close(&d1);
    }

    /* 9j: Portrait 4K encoder default bitrate == 35 Mbps (not 12 Mbps) & 8K waiter does not block 4K */
    {
        struct dijun_vpu_create_req_v2 ep;
        memset(&ep, 0, sizeof(ep));
        ep.codec_type = DIJUN_VPU_CODEC_HEVC; ep.is_encoder = 1u;
        ep.width = 2160u; ep.height = 3840u; ep.fps = 30u; ep.bitrate = 0u;
        ep.color_format = DIJUN_VPU_FMT_NV12;
        struct dijun_vpu_create_resp_v2 erp;
        struct dijun_vpu_hw_session *es = NULL;
        CHECK(dijun_vpu_hw_session_create(&ts.srv.hw, &ep, &es, &erp) == 0 && es != NULL,
              "t9 portrait 4k enc create");
        CHECK(es->bitrate == 35000000u, "t9 portrait 4k30 enc default bitrate == 35M");
        dijun_vpu_hw_session_destroy(&ts.srv.hw, es);

        struct vpu_dec_waiter w8;
        memset(&w8, 0, sizeof(w8));
        w8.ticket = 1ULL; w8.est_bytes = 800ULL * DIJUN_VPU_MIB; w8.is_4k = 1; w8.is_8k = 1;
        pthread_mutex_lock(&ts.srv.mu);
        ts.srv.wait_head = &w8; ts.srv.wait_tail = &w8;
        int blk = vpu_waiter_has_earlier_peer_locked(&ts.srv, NULL, 1, 0,
                                                     302ULL * DIJUN_VPU_MIB, 1u, 1u);
        ts.srv.wait_head = NULL; ts.srv.wait_tail = NULL;
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(blk == 0, "t9 8K waiter blocked on max_8k does not block 4K waiter");
    }

    /* 9k: OMX stale GetParameter(pd1)->16 echo preserves auto-tuned 12; portrait 1280x2340 P010 keeps 16; Main10 profile converges 4K to 12 */
    {
        setenv("DIJUN_VPU_SOCKET", sock_p, 1);
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        CHECK(dl != NULL, "t9 dlopen omx");
        typedef OMX_U32 (*fn_void_t)(void);
        typedef OMX_U32 (*fn_get_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
        typedef OMX_U32 (*fn_free_t)(OMX_HANDLETYPE);
        fn_void_t pInit = (fn_void_t)dlsym(dl, "OMX_Init");
        fn_void_t pDeinit = (fn_void_t)dlsym(dl, "OMX_Deinit");
        fn_get_t pGet = (fn_get_t)dlsym(dl, "OMX_GetHandle");
        fn_free_t pFree = (fn_free_t)dlsym(dl, "OMX_FreeHandle");
        CHECK(pInit && pDeinit && pGet && pFree, "t9 omx syms");
        CHECK(pInit() == OMX_ErrorNone, "t9 OMX_Init");

        struct omx_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL);
        pthread_cond_init(&st.cv, NULL);
        OMX_CALLBACKTYPE cbs = { .EventHandler = on_omx_evt, .EmptyBufferDone = on_omx_ebd, .FillBufferDone = on_omx_fbd };
        OMX_HANDLETYPE h = NULL;
        CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &st, &cbs) == OMX_ErrorNone, "t9 get h");
        OMX_COMPONENTTYPE *cp = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd0, pd1;
        memset(&pd0, 0, sizeof(pd0)); pd0.nSize = sizeof(pd0); pd0.nPortIndex = 0u;
        memset(&pd1, 0, sizeof(pd1)); pd1.nSize = sizeof(pd1); pd1.nPortIndex = 1u;
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 get stale pd1=16");
        CHECK(pd1.nBufferCountActual == 16u, "t9 initial pd1 == 16");
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "t9 get pd0");
        pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
        CHECK(cp->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "t9 set 4K pd0");
        OMX_VIDEO_PARAM_PORTFORMATTYPE vpf;
        memset(&vpf, 0, sizeof(vpf)); vpf.nSize = sizeof(vpf); vpf.nPortIndex = 1u;
        vpf.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        CHECK(cp->SetParameter(h, OMX_IndexParamVideoPortFormat, &vpf) == OMX_ErrorNone, "t9 set P010");
        /* Echo stale pd1 carrying nBufferCountActual==16 from before P010 auto-shrink */
        pd1.video.nFrameWidth = 3840u; pd1.video.nFrameHeight = 2160u;
        pd1.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        CHECK(cp->SetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 set stale pd1");
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 re-get pd1");
        CHECK(pd1.nBufferCountActual == 12u, "t9 stale GetParameter echo stayed at 12");
        /* Single portrait 1280x2340 P010 is NOT 4K -> stays 16 */
        pd0.video.nFrameWidth = 1280u; pd0.video.nFrameHeight = 2340u;
        CHECK(cp->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "t9 set portrait P010");
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 get portrait P010");
        CHECK(pd1.nBufferCountActual == 16u, "t9 single portrait 1280x2340 P010 stays 16");
        /* Now explicit override AFTER seeing 12 must still work */
        pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
        CHECK(cp->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "t9 back to 4K");
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 get 12");
        CHECK(pd1.nBufferCountActual == 12u, "t9 back to 12");
        pd1.nBufferCountActual = 16u;
        CHECK(cp->SetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 explicit 16");
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 verify explicit 16");
        CHECK(pd1.nBufferCountActual == 16u, "t9 explicit override to 16 still honored");
        pFree(h);

        /* HEVC Main10 profile set on 4K NV12 decoder converges port 1 to 12 upfront */
        h = NULL;
        CHECK(pGet(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &st, &cbs) == OMX_ErrorNone, "t9 get h2");
        cp = (OMX_COMPONENTTYPE *)h;
        pd0.video.nFrameWidth = 3840u; pd0.video.nFrameHeight = 2160u;
        CHECK(cp->SetParameter(h, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone, "t9 h2 4K");
        OMX_EXT_CODEC_PARAM_HEVC hv;
        memset(&hv, 0, sizeof(hv)); hv.nSize = sizeof(hv); hv.nPortIndex = 0u; hv.profile = 2u;
        CHECK(cp->SetParameter(h, OMX_IndexExtCodecVideoHevc, &hv) == OMX_ErrorNone, "t9 h2 Main10");
        CHECK(cp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone, "t9 h2 pd1");
        CHECK(pd1.nBufferCountActual == 12u, "t9 HEVC Main10 profile converges 4K upfront to 12");
        pFree(h);

        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
        pDeinit();
        dlclose(dl);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    printf("PASS [T9] review adversarial regressions (portrait4K, negEnv, noCmaFree, AB-BA, closingPeak<=2, fallbackTeardown, deadWaiter=0, dynUpgrade, staleEcho=12, portraitEnc35M, 8K->4K HoL=0)\n");
    test_srv_stop(&ts);
    unlink(meminfo_p);
    return 0;
}

/* ---- T10: R3.1-F2 narrow cma_low + MemAvailable dual-check + -ENOMEM backoff + long_idle_dec ---- */
struct t10_log_cap {
    pthread_mutex_t mu;
    size_t          count;
    char            lines[64][512];
};

static void t10_log_sink(const char *line, void *ud)
{
    struct t10_log_cap *cap = (struct t10_log_cap *)ud;
    if (!cap || !line) return;
    pthread_mutex_lock(&cap->mu);
    if (cap->count < 64u) {
        snprintf(cap->lines[cap->count], sizeof(cap->lines[0]), "%s", line);
        cap->count++;
    }
    pthread_mutex_unlock(&cap->mu);
}

static void t10_log_clear(struct t10_log_cap *cap)
{
    pthread_mutex_lock(&cap->mu);
    cap->count = 0u;
    pthread_mutex_unlock(&cap->mu);
}

static size_t t10_log_count_matching(struct t10_log_cap *cap, const char *s1, const char *s2, const char *s3)
{
    size_t hits = 0u;
    pthread_mutex_lock(&cap->mu);
    for (size_t i = 0u; i < cap->count; i++) {
        const char *ln = cap->lines[i];
        if (s1 && !strstr(ln, s1)) continue;
        if (s2 && !strstr(ln, s2)) continue;
        if (s3 && !strstr(ln, s3)) continue;
        hits++;
    }
    pthread_mutex_unlock(&cap->mu);
    return hits;
}

struct t10_waiter_req_arg {
    const char *sock;
    struct dijun_vpu_create_req_v2 cr;
    int rc;
    uint32_t sid;
    uint64_t elapsed_ms;
};

static void *t10_create_waiter_fn(void *arg)
{
    struct t10_waiter_req_arg *a = (struct t10_waiter_req_arg *)arg;
    struct dijun_vpu_client cli;
    if (dijun_vpu_client_connect(&cli, a->sock) != 0) {
        a->rc = -ECONNREFUSED;
        return NULL;
    }
    struct dijun_vpu_create_resp_v2 resp;
    memset(&resp, 0, sizeof(resp));
    uint64_t t0 = now_mono_ms();
    a->rc = dijun_vpu_client_create_session_v2(&cli, &a->cr, &resp);
    a->elapsed_ms = now_mono_ms() - t0;
    a->sid = resp.session_id;
    if (a->rc == 0) {
        (void)dijun_vpu_client_destroy_session(&cli, resp.session_id);
    }
    dijun_vpu_client_close(&cli);
    return NULL;
}

static int32_t (*g_t10_orig_dwl_malloc)(const void *, uint32_t, struct dijun_dwl_linear_mem *) = NULL;
static int g_t10_fail_dwl_malloc = 0;
static uint32_t g_t10_dwl_malloc_calls = 0u;

static int32_t t10_wrap_dwl_malloc(const void *inst, uint32_t size, struct dijun_dwl_linear_mem *info)
{
    __atomic_fetch_add(&g_t10_dwl_malloc_calls, 1u, __ATOMIC_RELAXED);
    if (__atomic_load_n(&g_t10_fail_dwl_malloc, __ATOMIC_ACQUIRE) != 0) {
        return -1;
    }
    return g_t10_orig_dwl_malloc(inst, size, info);
}

static int run_t10_r3p1_f2_cma_memavail_backoff_and_idle(const char *tmp_dir)
{
    mock_reset_stats();
    char meminfo_p[256], sock_p[104];
    snprintf(meminfo_p, sizeof(meminfo_p), "%s/meminfo_t10", tmp_dir);
    snprintf(sock_p, sizeof(sock_p), "%s/vpu_t10.sock", tmp_dir);

    struct t10_log_cap cap;
    memset(&cap, 0, sizeof(cap));
    pthread_mutex_init(&cap.mu, NULL);
    vpu_embed_set_diag_sink(t10_log_sink, &cap);

    /* T10a-1: Classification narrow gate: only 4K / 8K / 10-bit P010 are cma_low-gated (is_heavy==1) */
    {
        struct {
            uint32_t codec; uint32_t w; uint32_t h; uint32_t fmt; uint32_t bd; uint32_t prof; int exp_heavy;
        } cls_cases[] = {
            { DIJUN_VPU_CODEC_AVC,  1920u, 1080u, DIJUN_VPU_FMT_NV12, 8u,  0u, 0 },
            { DIJUN_VPU_CODEC_HEVC,  864u, 1920u, DIJUN_VPU_FMT_NV12, 8u,  1u, 0 },
            { DIJUN_VPU_CODEC_AVC,  1080u, 2340u, DIJUN_VPU_FMT_NV12, 8u,  0u, 0 },
            { DIJUN_VPU_CODEC_AVC,  1440u, 3200u, DIJUN_VPU_FMT_NV12, 8u,  0u, 0 },
            { DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, DIJUN_VPU_FMT_P010, 10u, 2u, 1 },
            { DIJUN_VPU_CODEC_HEVC, 1280u,  720u, DIJUN_VPU_FMT_NV12, 8u,  2u, 1 }, /* Main10 preset */
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, DIJUN_VPU_FMT_NV12, 8u,  1u, 1 },
            { DIJUN_VPU_CODEC_HEVC, 2160u, 3840u, DIJUN_VPU_FMT_NV12, 8u,  1u, 1 },
            { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, DIJUN_VPU_FMT_NV12, 8u,  1u, 1 },
        };
        for (size_t i = 0u; i < sizeof(cls_cases) / sizeof(cls_cases[0]); i++) {
            struct dijun_vpu_create_req_v2 cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = cls_cases[i].codec;
            cr.width = cls_cases[i].w;
            cr.height = cls_cases[i].h;
            cr.fps = 30u;
            cr.color_format = cls_cases[i].fmt;
            cr.bit_depth = cls_cases[i].bd;
            cr.profile = cls_cases[i].prof;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            int i4 = -1, i8 = -1, ih = -1;
            uint64_t est = 0ULL;
            vpu_classify_dec_req(&cr, &i4, &i8, &ih, &est);
            CHECK(ih == cls_cases[i].exp_heavy, "t10a narrow heavy/cma_gated classification");
        }
    }

    /* T10a-2: CmaFree=4 MiB + MemAvailable=10 GiB -> 3 concurrent 8-bit 1080p / 864x1920 / 1080x2340
     * decoders admit with 0 rejects, 0 ms wait, 0 cma_low_waits; dual 4K P010 also 0 rejects / 0 wait. */
    {
        CHECK(write_text_atomic(meminfo_p,
                                "MemTotal:       15988676 kB\n"
                                "MemAvailable:   10485760 kB\n"
                                "CmaTotal:         901120 kB\n"
                                "CmaFree:            4096 kB\n") == 0,
              "t10a write meminfo 4M/10G");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "500", 1);
        unsetenv("DIJUN_VPU_CMA_FREE_FLOOR_MB");
        unsetenv("DIJUN_VPU_MEM_AVAIL_FLOOR_MB");
        unsetenv("DIJUN_VPU_ENOMEM_BACKOFF_MS");
        unsetenv("DIJUN_VPU_LONG_IDLE_DEC_MS");

        struct test_srv ts;
        CHECK(test_srv_start(&ts, sock_p) == 0, "t10a srv start");
        CHECK(ts.srv.mem_avail_floor_bytes == (uint64_t)DIJUN_VPU_DEFAULT_MEM_AVAIL_FLOOR_MB * DIJUN_VPU_MIB,
              "t10a default mem_avail_floor == 1536 MiB");
        CHECK(ts.srv.dec_long_idle_log_ms == 120000u, "t10a default long_idle_dec == 120000 ms");

        uint32_t dims[3][2] = { { 1920u, 1080u }, { 864u, 1920u }, { 1080u, 2340u } };
        struct dijun_vpu_client cli[3];
        struct dijun_vpu_create_resp_v2 resp[3];
        uint64_t t0 = now_mono_ms();
        for (int i = 0; i < 3; i++) {
            CHECK(dijun_vpu_client_connect(&cli[i], sock_p) == 0, "t10a connect 8bit");
            struct dijun_vpu_create_req_v2 cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC;
            cr.width = dims[i][0];
            cr.height = dims[i][1];
            cr.fps = 30u;
            cr.color_format = DIJUN_VPU_FMT_NV12;
            cr.bit_depth = 8u;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            CHECK(dijun_vpu_client_create_session_v2(&cli[i], &cr, &resp[i]) == 0,
                  "t10a 3x 8bit 1080p/864x1920/1080x2340 admit at CmaFree=4M MemAvail=10G");
        }
        uint64_t dt_8b = now_mono_ms() - t0;
        CHECK(dt_8b < 150ULL, "t10a 3x 8bit zero wait (<150ms)");
        pthread_mutex_lock(&ts.srv.mu);
        uint64_t q0 = ts.srv.stat_dec_queued;
        uint64_t cw0 = ts.srv.stat_dec_cma_low_waits;
        uint64_t to0 = ts.srv.stat_dec_queue_timeout;
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(q0 == 0ULL && cw0 == 0ULL && to0 == 0ULL, "t10a zero queued/cma_wait/timeout");
        for (int i = 0; i < 3; i++) {
            (void)dijun_vpu_client_destroy_session(&cli[i], resp[i].session_id);
            dijun_vpu_client_close(&cli[i]);
        }

        /* Also dual 4K P010 at CmaFree=4 MiB + MemAvailable=10 GiB admits zero-wait (MIGRATE_CMA reclaimable) */
        struct dijun_vpu_client c4k[2];
        struct dijun_vpu_create_resp_v2 r4k[2];
        struct dijun_vpu_create_req_v2 cr4k;
        memset(&cr4k, 0, sizeof(cr4k));
        cr4k.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr4k.width = 3840u; cr4k.height = 2160u; cr4k.fps = 30u;
        cr4k.color_format = DIJUN_VPU_FMT_P010; cr4k.bit_depth = 10u;
        cr4k.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        t0 = now_mono_ms();
        for (int i = 0; i < 2; i++) {
            CHECK(dijun_vpu_client_connect(&c4k[i], sock_p) == 0, "t10a connect 4k");
            CHECK(dijun_vpu_client_create_session_v2(&c4k[i], &cr4k, &r4k[i]) == 0,
                  "t10a dual 4K P010 admit when MemAvailable=10G despite CmaFree=4M");
        }
        CHECK((now_mono_ms() - t0) < 150ULL && ts.srv.stat_dec_cma_low_waits == 0ULL,
              "t10a dual 4K P010 zero cma_low wait with abundant MemAvailable");
        for (int i = 0; i < 2; i++) {
            (void)dijun_vpu_client_destroy_session(&c4k[i], r4k[i].session_id);
            dijun_vpu_client_close(&c4k[i]);
        }
        test_srv_stop(&ts);
    }

    /* T10b: CmaFree=4 MiB + MemAvailable=512 MiB -> 2nd 4K / 10-bit P010 triggers cma_low queueing
     * AND recovers when MemAvailable rises to 2048 MiB (even while CmaFree stays 4 MiB!);
     * also verifies 720p P010 cma_low waiter does NOT HoL-block an 8-bit 1080p decoder,
     * and logs carry exact cma_free_mb=4 mem_avail_mb=512. */
    {
        t10_log_clear(&cap);
        CHECK(write_text_atomic(meminfo_p,
                                "MemTotal:       15988676 kB\n"
                                "MemAvailable:     524288 kB\n"
                                "CmaTotal:         901120 kB\n"
                                "CmaFree:            4096 kB\n") == 0,
              "t10b write meminfo 4M/512M");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "800", 1);

        struct test_srv ts;
        CHECK(test_srv_start(&ts, sock_p) == 0, "t10b srv start");

        struct dijun_vpu_client c1, c8b;
        CHECK(dijun_vpu_client_connect(&c1, sock_p) == 0, "t10b c1 connect");
        CHECK(dijun_vpu_client_connect(&c8b, sock_p) == 0, "t10b c8b connect");
        struct dijun_vpu_create_req_v2 cr4k, cr720p10, cr1080_8b;
        memset(&cr4k, 0, sizeof(cr4k));
        cr4k.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr4k.width = 3840u; cr4k.height = 2160u; cr4k.fps = 30u;
        cr4k.color_format = DIJUN_VPU_FMT_P010; cr4k.bit_depth = 10u;
        cr4k.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        memset(&cr720p10, 0, sizeof(cr720p10));
        cr720p10.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr720p10.width = 1280u; cr720p10.height = 720u; cr720p10.fps = 30u;
        cr720p10.color_format = DIJUN_VPU_FMT_P010; cr720p10.bit_depth = 10u;
        cr720p10.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        memset(&cr1080_8b, 0, sizeof(cr1080_8b));
        cr1080_8b.codec_type = DIJUN_VPU_CODEC_AVC;
        cr1080_8b.width = 1920u; cr1080_8b.height = 1080u; cr1080_8b.fps = 30u;
        cr1080_8b.color_format = DIJUN_VPU_FMT_NV12; cr1080_8b.bit_depth = 8u;
        cr1080_8b.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;

        struct dijun_vpu_create_resp_v2 r1, r8b;
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4k, &r1) == 0, "t10b 1st 4K exempt");

        /* Spawn 720p P010 waiter blocked by cma_low, plus a 4K P010 waiter */
        struct t10_waiter_req_arg w_p10 = { .sock = sock_p, .cr = cr720p10, .rc = -1 };
        struct t10_waiter_req_arg w_4k  = { .sock = sock_p, .cr = cr4k,     .rc = -1 };
        pthread_t tp10, t4k;
        CHECK(pthread_create(&tp10, NULL, t10_create_waiter_fn, &w_p10) == 0, "t10b spawn 720p P010");
        CHECK(pthread_create(&t4k,  NULL, t10_create_waiter_fn, &w_4k) == 0,  "t10b spawn 4K P010");
        sleep_ms(90u);

        /* While 720p P010 & 4K P010 are waiting on cma_low, 8-bit 1080p MUST NOT be HoL-blocked! */
        uint64_t t_8b = now_mono_ms();
        CHECK(dijun_vpu_client_create_session_v2(&c8b, &cr1080_8b, &r8b) == 0,
              "t10b 8-bit 1080p bypasses cma_low waiter with zero HoL");
        CHECK((now_mono_ms() - t_8b) < 80ULL, "t10b 8-bit 1080p admitted immediately");
        (void)dijun_vpu_client_destroy_session(&c8b, r8b.session_id);

        /* Raise MemAvailable to 2048 MiB while keeping CmaFree at 4 MiB -> both waiters recover! */
        CHECK(write_text_atomic(meminfo_p,
                                "MemTotal:       15988676 kB\n"
                                "MemAvailable:    2097152 kB\n"
                                "CmaTotal:         901120 kB\n"
                                "CmaFree:            4096 kB\n") == 0,
              "t10b raise MemAvailable=2048M keep CmaFree=4M");
        pthread_join(tp10, NULL);
        pthread_join(t4k, NULL);
        CHECK(w_p10.rc == 0 && w_p10.elapsed_ms >= 60ULL && w_p10.elapsed_ms < 750ULL,
              "t10b 720p P010 waited on cma_low and recovered via MemAvailable");
        CHECK(w_4k.rc == 0 && w_4k.elapsed_ms >= 60ULL && w_4k.elapsed_ms < 750ULL,
              "t10b 4K P010 waited on cma_low and recovered via MemAvailable");
        CHECK(t10_log_count_matching(&cap, "dec_budget_wait:", "cma_free_mb=4", "mem_avail_mb=512") >= 2u,
              "t10b dec_budget_wait logs carry cma_free_mb=4 mem_avail_mb=512");

        /* Also verify timeout reject log carries cma_free_mb=4 mem_avail_mb=512 */
        t10_log_clear(&cap);
        CHECK(write_text_atomic(meminfo_p,
                                "MemTotal:       15988676 kB\n"
                                "MemAvailable:     524288 kB\n"
                                "CmaTotal:         901120 kB\n"
                                "CmaFree:            4096 kB\n") == 0,
              "t10b restore 4M/512M");
        pthread_mutex_lock(&ts.srv.mu);
        ts.srv.dec_queue_wait_ms = 120u;
        pthread_mutex_unlock(&ts.srv.mu);
        struct dijun_vpu_client c_to;
        struct dijun_vpu_create_resp_v2 r_to;
        CHECK(dijun_vpu_client_connect(&c_to, sock_p) == 0, "t10b c_to connect");
        CHECK(dijun_vpu_client_create_session_v2(&c_to, &cr4k, &r_to) == -EBUSY,
              "t10b 4K P010 times out when CmaFree=4M && MemAvail=512M persists");
        CHECK(t10_log_count_matching(&cap, "dec_budget_reject: reason=timeout", "cma_free_mb=4", "mem_avail_mb=512") >= 1u,
              "t10b dec_budget_reject(timeout) logs cma_free_mb=4 mem_avail_mb=512");

        /* And verify self_cfd fast-reject log carries cma_free_mb & mem_avail_mb */
        t10_log_clear(&cap);
        struct dijun_vpu_create_req_v2 cr8k;
        memset(&cr8k, 0, sizeof(cr8k));
        cr8k.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr8k.width = 7680u; cr8k.height = 4320u; cr8k.fps = 30u;
        cr8k.color_format = DIJUN_VPU_FMT_NV12; cr8k.bit_depth = 8u;
        cr8k.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 r_self;
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr8k, &r_self) == -EBUSY,
              "t10b self_cfd over_budget fast-reject");
        CHECK(t10_log_count_matching(&cap, "dec_budget_reject: reason=self_cfd", "cma_free_mb=4", "mem_avail_mb=512") >= 1u,
              "t10b dec_budget_reject(self_cfd) logs cma_free_mb=4 mem_avail_mb=512");

        dijun_vpu_client_close(&c_to);
        (void)dijun_vpu_client_destroy_session(&c1, r1.session_id);
        dijun_vpu_client_close(&c1);
        dijun_vpu_client_close(&c8b);
        test_srv_stop(&ts);
    }

    /* T10c: Missing MemAvailable line -> Fail-Closed triggers cma_low and logs mem_avail_mb=-1 */
    {
        t10_log_clear(&cap);
        CHECK(write_text_atomic(meminfo_p,
                                "MemTotal:       15988676 kB\n"
                                "CmaTotal:         901120 kB\n"
                                "CmaFree:            4096 kB\n") == 0,
              "t10c write meminfo missing MemAvailable");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "120", 1);

        struct test_srv ts;
        CHECK(test_srv_start(&ts, sock_p) == 0, "t10c srv start");
        struct dijun_vpu_client c1, c2;
        CHECK(dijun_vpu_client_connect(&c1, sock_p) == 0 && dijun_vpu_client_connect(&c2, sock_p) == 0,
              "t10c connect");
        struct dijun_vpu_create_req_v2 cr4k;
        memset(&cr4k, 0, sizeof(cr4k));
        cr4k.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr4k.width = 3840u; cr4k.height = 2160u; cr4k.fps = 30u;
        cr4k.color_format = DIJUN_VPU_FMT_P010; cr4k.bit_depth = 10u;
        cr4k.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 r1, r2;
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr4k, &r1) == 0, "t10c 1st 4K");
        CHECK(dijun_vpu_client_create_session_v2(&c2, &cr4k, &r2) == -EBUSY,
              "t10c missing MemAvailable fails closed into cma_low");
        CHECK(ts.srv.stat_dec_cma_low_waits >= 1ULL, "t10c cma_low_waits >= 1");
        CHECK(t10_log_count_matching(&cap, "dec_budget_wait:", "cma_free_mb=4", "mem_avail_mb=-1") >= 1u,
              "t10c dec_budget_wait prints mem_avail_mb=-1 when absent");
        CHECK(t10_log_count_matching(&cap, "dec_budget_reject: reason=timeout", "cma_free_mb=4", "mem_avail_mb=-1") >= 1u,
              "t10c dec_budget_reject prints mem_avail_mb=-1 when absent");
        (void)dijun_vpu_client_destroy_session(&c1, r1.session_id);
        dijun_vpu_client_close(&c1);
        dijun_vpu_client_close(&c2);
        test_srv_stop(&ts);
    }

    /* T10d: Meminfo parser malformed/overflow/truncation checks + MEM_AVAIL_FLOOR_MB env bounds */
    {
        struct vpu_meminfo_snap sn;
        /* Malformed lines (suffix junk, wrong unit, negative, u64*1024 overflow) fail closed */
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 123abc kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 4096 kB\n") == 0,
              "t10d malformed MemAvailable 123abc");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        CHECK(vpu_read_meminfo_snapshot(&sn) == 1 && sn.has_cma_total == 1 &&
              sn.has_cma_free == 1 && sn.has_mem_avail == 0,
              "t10d reject 123abc MemAvailable fail-closed");

        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 512 MB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: -10 kB\n") == 0,
              "t10d wrong unit MB and negative CmaFree");
        CHECK(vpu_read_meminfo_snapshot(&sn) == 1 && sn.has_cma_total == 1 &&
              sn.has_cma_free == 0 && sn.has_mem_avail == 0,
              "t10d reject wrong unit and negative values");

        /* UINT64_MAX / 1024 + 1 = 18014398509481984 -> kB*1024 overflows uint64_t */
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 18014398509481984 kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 4096 kB\n") == 0,
              "t10d u64*1024 overflow MemAvailable");
        CHECK(vpu_read_meminfo_snapshot(&sn) == 1 && sn.has_mem_avail == 0 &&
              sn.has_cma_total == 1 && sn.has_cma_free == 1,
              "t10d reject u64*1024 overflow fail-closed");

        /* >8191 byte file: truncated partial trailing line must NOT be misparsed */
        char *big = (char *)malloc(9000u);
        CHECK(big != NULL, "t10d alloc big meminfo");
        size_t pos = (size_t)snprintf(big, 9000u, "CmaTotal: 901120 kB\nCmaFree: 4096 kB\n");
        while (pos + 24u < 8185u) {
            int n = snprintf(big + pos, 9000u - pos, "PaddingLine%04zu: 1 kB\n", pos);
            if (n <= 0) break;
            pos += (size_t)n;
        }
        /* Put MemAvailable right across the 8191-byte cut so it gets truncated mid-number */
        (void)snprintf(big + pos, 9000u - pos, "MemAvailable: 12090820 kB\nTailLine: 99 kB\n");
        CHECK(write_text_atomic(meminfo_p, big) == 0, "t10d write >8K meminfo");
        free(big);
        CHECK(vpu_read_meminfo_snapshot(&sn) == 1 && sn.has_cma_total == 1 &&
              sn.has_cma_free == 1 && sn.has_mem_avail == 0,
              "t10d truncated trailing MemAvailable dropped safely");

        /* Reject directory path (non-S_ISREG) fail-closed */
        setenv("DIJUN_VPU_MEMINFO_PATH", tmp_dir, 1);
        CHECK(vpu_read_meminfo_snapshot(&sn) == 0 && sn.has_cma_total == 0 &&
              sn.has_cma_free == 0 && sn.has_mem_avail == 0,
              "t10d reject non-regular directory path fail-closed");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);

        /* Env bounds for DIJUN_VPU_MEM_AVAIL_FLOOR_MB */
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 10485760 kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 61772 kB\n") == 0,
              "t10d restore normal meminfo");
        struct { const char *val; uint64_t exp_mb; } env_cases[] = {
            { NULL,                     1536ULL },
            { "0",                      1536ULL }, /* invalid 0 -> keep default */
            { "-1",                     1536ULL }, /* invalid negative -> keep default */
            { "+2048",                  1536ULL }, /* invalid plus -> keep default */
            { " 2048",                  1536ULL }, /* invalid space -> keep default */
            { "abc",                    1536ULL }, /* invalid non-digit -> keep default */
            { "9999999999999999999999", 1536ULL }, /* ERANGE overflow -> keep default */
            { "32",                       64ULL }, /* clamp to min 64 MiB */
            { "2048",                   2048ULL }, /* exact valid override */
            { "18446744073709551615",  65536ULL }, /* UINT64_MAX clamped to 65536 MiB safely */
        };
        struct dijun_vpu_server_state tmp_srv;
        for (size_t i = 0u; i < sizeof(env_cases) / sizeof(env_cases[0]); i++) {
            if (env_cases[i].val) {
                setenv("DIJUN_VPU_MEM_AVAIL_FLOOR_MB", env_cases[i].val, 1);
            } else {
                unsetenv("DIJUN_VPU_MEM_AVAIL_FLOOR_MB");
            }
            memset(&tmp_srv, 0, sizeof(tmp_srv));
            vpu_server_init_budget_config(&tmp_srv);
            CHECK(tmp_srv.mem_avail_floor_bytes == env_cases[i].exp_mb * DIJUN_VPU_MIB,
                  "t10d DIJUN_VPU_MEM_AVAIL_FLOOR_MB bound check");
        }
        unsetenv("DIJUN_VPU_MEM_AVAIL_FLOOR_MB");

        /* Env bounds for DIJUN_VPU_ENOMEM_BACKOFF_MS and DIJUN_VPU_LONG_IDLE_DEC_MS */
        setenv("DIJUN_VPU_ENOMEM_BACKOFF_MS", "-5", 1);
        setenv("DIJUN_VPU_LONG_IDLE_DEC_MS", "9999999999999999999999", 1);
        memset(&tmp_srv, 0, sizeof(tmp_srv));
        vpu_server_init_budget_config(&tmp_srv);
        CHECK(tmp_srv.dec_enomem_backoff_ms == DIJUN_VPU_DEFAULT_ENOMEM_BACKOFF_MS &&
              tmp_srv.dec_long_idle_log_ms == DIJUN_VPU_DEFAULT_LONG_IDLE_DEC_MS,
              "t10d reject negative/ERANGE backoff & long_idle envs");

        setenv("DIJUN_VPU_ENOMEM_BACKOFF_MS", "18446744073709551615", 1);
        setenv("DIJUN_VPU_LONG_IDLE_DEC_MS", "18446744073709551615", 1);
        memset(&tmp_srv, 0, sizeof(tmp_srv));
        vpu_server_init_budget_config(&tmp_srv);
        CHECK(tmp_srv.dec_enomem_backoff_ms == DIJUN_VPU_MAX_ENOMEM_BACKOFF_MS &&
              tmp_srv.dec_long_idle_log_ms == DIJUN_VPU_MAX_LONG_IDLE_DEC_MS,
              "t10d clamp UINT64_MAX backoff & long_idle envs without 64->32 truncation");

        setenv("DIJUN_VPU_ENOMEM_BACKOFF_MS", "0", 1);
        setenv("DIJUN_VPU_LONG_IDLE_DEC_MS", "0", 1);
        memset(&tmp_srv, 0, sizeof(tmp_srv));
        vpu_server_init_budget_config(&tmp_srv);
        CHECK(tmp_srv.dec_enomem_backoff_ms == 0u && tmp_srv.dec_long_idle_log_ms == 0u,
              "t10d explicit 0 disables backoff & long_idle cleanly");
        unsetenv("DIJUN_VPU_ENOMEM_BACKOFF_MS");
        unsetenv("DIJUN_VPU_LONG_IDLE_DEC_MS");

        /* Live test with overridden DIJUN_VPU_MEM_AVAIL_FLOOR_MB=2048 at MemAvailable=1800 MiB -> triggers cma_low */
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 1843200 kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 4096 kB\n") == 0,
              "t10d write 4M/1800M");
        setenv("DIJUN_VPU_MEM_AVAIL_FLOOR_MB", "2048", 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "100", 1);
        struct test_srv ts_ov;
        CHECK(test_srv_start(&ts_ov, sock_p) == 0, "t10d ov srv start");
        struct dijun_vpu_client o1, o2;
        struct dijun_vpu_create_req_v2 cr4;
        memset(&cr4, 0, sizeof(cr4));
        cr4.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr4.width = 3840u; cr4.height = 2160u; cr4.fps = 30u;
        cr4.color_format = DIJUN_VPU_FMT_P010; cr4.bit_depth = 10u;
        cr4.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 or1, or2;
        CHECK(dijun_vpu_client_connect(&o1, sock_p) == 0 && dijun_vpu_client_connect(&o2, sock_p) == 0,
              "t10d ov connect");
        CHECK(dijun_vpu_client_create_session_v2(&o1, &cr4, &or1) == 0, "t10d ov 1st");
        CHECK(dijun_vpu_client_create_session_v2(&o2, &cr4, &or2) == -EBUSY,
              "t10d 2048M override blocks 1800M MemAvailable");
        CHECK(ts_ov.srv.stat_dec_cma_low_waits >= 1ULL, "t10d ov cma_low_waits >= 1");
        (void)dijun_vpu_client_destroy_session(&o1, or1.session_id);
        dijun_vpu_client_close(&o1);
        dijun_vpu_client_close(&o2);
        test_srv_stop(&ts_ov);
        unsetenv("DIJUN_VPU_MEM_AVAIL_FLOOR_MB");
    }

    /* T10e: Real hardware DWLMallocLinear -ENOMEM short-term backoff + wraparound guard + recovery */
    {
        t10_log_clear(&cap);
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 10485760 kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 61772 kB\n") == 0,
              "t10e write meminfo");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        setenv("DIJUN_VPU_ENOMEM_BACKOFF_MS", "160", 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "600", 1);

        struct test_srv ts;
        CHECK(test_srv_start(&ts, sock_p) == 0, "t10e srv start");
        CHECK(ts.srv.dec_enomem_backoff_ms == 160u, "t10e backoff env == 160ms");

        g_t10_orig_dwl_malloc = ts.srv.hw.hw_ops.dwl_malloc_linear;
        ts.srv.hw.hw_ops.dwl_malloc_linear = t10_wrap_dwl_malloc;
        __atomic_store_n(&g_t10_dwl_malloc_calls, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t10_fail_dwl_malloc, 1, __ATOMIC_RELEASE);

        struct dijun_vpu_client c1, c2, c3;
        CHECK(dijun_vpu_client_connect(&c1, sock_p) == 0 &&
              dijun_vpu_client_connect(&c2, sock_p) == 0 &&
              dijun_vpu_client_connect(&c3, sock_p) == 0, "t10e connect");
        struct dijun_vpu_create_req_v2 cr1080;
        memset(&cr1080, 0, sizeof(cr1080));
        cr1080.codec_type = DIJUN_VPU_CODEC_AVC;
        cr1080.width = 1920u; cr1080.height = 1080u; cr1080.fps = 30u;
        cr1080.color_format = DIJUN_VPU_FMT_NV12; cr1080.bit_depth = 8u;
        cr1080.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 r1, r2, r3;

        /* 1st request triggers real DWLMallocLinear failure -> -ENOMEM & arms 160ms backoff */
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr1080, &r1) == -ENOMEM,
              "t10e DWLMallocLinear failure returns -ENOMEM fail-closed");
        uint32_t calls_after_oom = __atomic_load_n(&g_t10_dwl_malloc_calls, __ATOMIC_ACQUIRE);
        CHECK(calls_after_oom >= 1u, "t10e dwl_malloc invoked at least once");
        CHECK(t10_log_count_matching(&cap, "dec_hw_enomem_backoff:", "stage=create_session", "rc=-12") >= 1u,
              "t10e dec_hw_enomem_backoff logged with rc=-ENOMEM");

        /* Restore mock allocator immediately; 2nd request must STILL honor the 160ms backoff first,
         * then automatically recover once backoff expires! */
        __atomic_store_n(&g_t10_fail_dwl_malloc, 0, __ATOMIC_RELEASE);
        uint64_t t_bo = now_mono_ms();
        CHECK(dijun_vpu_client_create_session_v2(&c2, &cr1080, &r2) == 0,
              "t10e 2nd request recovers after short backoff");
        uint64_t dt_bo = now_mono_ms() - t_bo;
        CHECK(dt_bo >= 110ULL && dt_bo < 550ULL, "t10e actually backed off ~160ms before retrying HW");
        CHECK(ts.srv.stat_dec_hw_enomem_events == 1ULL && ts.srv.stat_dec_enomem_backoff_waits >= 1ULL,
              "t10e backoff telemetry counters incremented");
        CHECK(t10_log_count_matching(&cap, "dec_budget_wait:", "enomem_backoff=1", "cma_free_mb=60") >= 1u,
              "t10e dec_budget_wait records enomem_backoff=1");

        /* Verify short queue wait < backoff fails closed with -EBUSY and zero extra DWLMallocLinear calls */
        __atomic_store_n(&g_t10_fail_dwl_malloc, 1, __ATOMIC_RELEASE);
        CHECK(dijun_vpu_client_create_session_v2(&c1, &cr1080, &r1) == -ENOMEM,
              "t10e re-arm backoff via -ENOMEM");
        uint32_t calls_before_rej = __atomic_load_n(&g_t10_dwl_malloc_calls, __ATOMIC_ACQUIRE);
        pthread_mutex_lock(&ts.srv.mu);
        ts.srv.dec_queue_wait_ms = 50u;
        pthread_mutex_unlock(&ts.srv.mu);
        CHECK(dijun_vpu_client_create_session_v2(&c3, &cr1080, &r3) == -EBUSY,
              "t10e request with wait_ms < backoff_ms fails closed -EBUSY");
        CHECK(__atomic_load_n(&g_t10_dwl_malloc_calls, __ATOMIC_ACQUIRE) == calls_before_rej,
              "t10e zero extra DWLMallocLinear hammering during active backoff");
        CHECK(t10_log_count_matching(&cap, "dec_budget_reject: reason=timeout", "enomem_backoff=1", "mem_avail_mb=10240") >= 1u,
              "t10e reject log carries enomem_backoff=1 and mem_avail_mb=10240");

        /* Verify clock wraparound / regression & UINT64_MAX saturation guards clear backoff cleanly */
        pthread_mutex_lock(&ts.srv.mu);
        vpu_arm_enomem_backoff_locked(&ts.srv, 10000ULL);
        CHECK(vpu_enomem_backoff_rem_ms_locked(&ts.srv, 10050ULL) == 110ULL, "t10e rem_ms normal");
        CHECK(vpu_enomem_backoff_rem_ms_locked(&ts.srv, 9999ULL) == 0ULL &&
              ts.srv.hw_enomem_backoff_active == 0,
              "t10e clock regression clears backoff instead of wedging");
        vpu_arm_enomem_backoff_locked(&ts.srv, UINT64_MAX - 10ULL);
        CHECK(ts.srv.hw_enomem_backoff_active == 1 && ts.srv.hw_enomem_backoff_until_ms == UINT64_MAX,
              "t10e UINT64_MAX saturation arm");
        CHECK(vpu_enomem_backoff_rem_ms_locked(&ts.srv, UINT64_MAX - 5ULL) == 5ULL,
              "t10e bounded rem_ms near UINT64_MAX");
        CHECK(vpu_enomem_backoff_rem_ms_locked(&ts.srv, 0ULL) == 0ULL &&
              ts.srv.hw_enomem_backoff_active == 0,
              "t10e wraparound to 0 clears backoff cleanly");
        pthread_mutex_unlock(&ts.srv.mu);

        __atomic_store_n(&g_t10_fail_dwl_malloc, 0, __ATOMIC_RELEASE);
        (void)dijun_vpu_client_destroy_session(&c2, r2.session_id);
        dijun_vpu_client_close(&c1);
        dijun_vpu_client_close(&c2);
        dijun_vpu_client_close(&c3);
        test_srv_stop(&ts);
        unsetenv("DIJUN_VPU_ENOMEM_BACKOFF_MS");
    }

    /* T10f: One-shot long_idle_dec diagnostic log (>=120s default; 80ms via env in test)
     * without EVER killing paused playback sessions, and respecting active_ops/in_flight/emitted guards. */
    {
        t10_log_clear(&cap);
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 10485760 kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 61772 kB\n") == 0,
              "t10f write meminfo");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        setenv("DIJUN_VPU_LONG_IDLE_DEC_MS", "80", 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "400", 1);

        struct test_srv ts;
        CHECK(test_srv_start(&ts, sock_p) == 0, "t10f srv start");
        CHECK(ts.srv.dec_long_idle_log_ms == 80u, "t10f long_idle env == 80ms");

        struct dijun_vpu_client c_paused, c_zero, c_inflight, c_trig;
        CHECK(dijun_vpu_client_connect(&c_paused, sock_p) == 0 &&
              dijun_vpu_client_connect(&c_zero, sock_p) == 0 &&
              dijun_vpu_client_connect(&c_inflight, sock_p) == 0 &&
              dijun_vpu_client_connect(&c_trig, sock_p) == 0, "t10f connect");

        struct dijun_vpu_create_req_v2 cr1080;
        memset(&cr1080, 0, sizeof(cr1080));
        cr1080.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr1080.width = 1920u; cr1080.height = 1080u; cr1080.fps = 30u;
        cr1080.color_format = DIJUN_VPU_FMT_NV12; cr1080.bit_depth = 8u;
        cr1080.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 rp, rz, ri, rt;
        CHECK(dijun_vpu_client_create_session_v2(&c_paused, &cr1080, &rp) == 0, "t10f paused create");
        CHECK(dijun_vpu_client_create_session_v2(&c_zero, &cr1080, &rz) == 0, "t10f zero-emit create");
        CHECK(dijun_vpu_client_create_session_v2(&c_inflight, &cr1080, &ri) == 0, "t10f inflight create");

        /* Configure states under srv->mu:
         * - c_paused: emitted=5, hw_dec_in_flight=0 -> MUST log long_idle_dec ONCE
         * - c_zero: emitted=0, hw_dec_in_flight=0 -> MUST NOT log long_idle_dec
         * - c_inflight: emitted=5, hw_dec_in_flight=2 -> MUST NOT log long_idle_dec */
        pthread_mutex_lock(&ts.srv.mu);
        for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
            struct vpu_ipc_session_slot *sl = &ts.srv.sessions[i];
            if (!sl->in_use || !sl->hw_sess) continue;
            if (sl->id == rp.session_id) {
                __atomic_store_n(&sl->hw_sess->dec_pics_emitted, 5ULL, __ATOMIC_RELEASE);
                sl->hw_sess->hw_dec_in_flight = 0u;
            } else if (sl->id == rz.session_id) {
                __atomic_store_n(&sl->hw_sess->dec_pics_emitted, 0ULL, __ATOMIC_RELEASE);
                sl->hw_sess->hw_dec_in_flight = 0u;
            } else if (sl->id == ri.session_id) {
                __atomic_store_n(&sl->hw_sess->dec_pics_emitted, 5ULL, __ATOMIC_RELEASE);
                sl->hw_sess->hw_dec_in_flight = 2u;
            }
        }
        pthread_mutex_unlock(&ts.srv.mu);

        /* Before 80ms elapses: zero long_idle_dec logs */
        CHECK(vpu_scan_log_long_idle_decoders(&ts.srv, now_mono_ms()) == 0u,
              "t10f zero long_idle_dec before threshold");
        sleep_ms(100u);

        /* Trigger via new decoder creation + repeated manual scans: MUST log strictly ONCE */
        CHECK(dijun_vpu_client_create_session_v2(&c_trig, &cr1080, &rt) == 0, "t10f trigger create");
        CHECK(vpu_scan_log_long_idle_decoders(&ts.srv, now_mono_ms()) == 0u,
              "t10f 2nd scan emits zero duplicate logs");
        CHECK(vpu_scan_log_long_idle_decoders(&ts.srv, now_mono_ms() + 500000ULL) == 0u,
              "t10f later scan emits zero duplicate logs");
        CHECK(ts.srv.stat_dec_long_idle_logged == 1ULL, "t10f stat_dec_long_idle_logged == 1");

        char sid_tok[32];
        snprintf(sid_tok, sizeof(sid_tok), "sid=%u", rp.session_id);
        CHECK(t10_log_count_matching(&cap, "long_idle_dec:", sid_tok, "emitted=5") == 1u,
              "t10f strictly 1 long_idle_dec line for paused session");
        CHECK(t10_log_count_matching(&cap, "long_idle_dec:", NULL, NULL) == 1u,
              "t10f zero long_idle_dec for emitted==0 or hw_dec_in_flight>0");

        /* Paused playback session MUST remain completely alive and usable (flush & destroy succeed) */
        CHECK(dijun_vpu_client_flush_session(&c_paused, rp.session_id, 0xFFFFFFFFu) == 0,
              "t10f paused session NOT killed: flush still succeeds");
        CHECK(dijun_vpu_client_destroy_session(&c_paused, rp.session_id) == 0,
              "t10f paused session NOT killed: destroy still succeeds");
        CHECK(dijun_vpu_client_destroy_session(&c_zero, rz.session_id) == 0, "t10f destroy zero");
        CHECK(dijun_vpu_client_destroy_session(&c_inflight, ri.session_id) == 0, "t10f destroy inflight");
        CHECK(dijun_vpu_client_destroy_session(&c_trig, rt.session_id) == 0, "t10f destroy trig");

        dijun_vpu_client_close(&c_paused);
        dijun_vpu_client_close(&c_zero);
        dijun_vpu_client_close(&c_inflight);
        dijun_vpu_client_close(&c_trig);
        test_srv_stop(&ts);
        unsetenv("DIJUN_VPU_LONG_IDLE_DEC_MS");
    }

    /* T10g: Multi-thread TSan concurrency stress over -ENOMEM backoff toggle + long_idle_dec scan */
    {
        t10_log_clear(&cap);
        CHECK(write_text_atomic(meminfo_p,
                                "MemAvailable: 10485760 kB\n"
                                "CmaTotal: 901120 kB\n"
                                "CmaFree: 4096 kB\n") == 0,
              "t10g write meminfo");
        setenv("DIJUN_VPU_MEMINFO_PATH", meminfo_p, 1);
        setenv("DIJUN_VPU_ENOMEM_BACKOFF_MS", "60", 1);
        setenv("DIJUN_VPU_LONG_IDLE_DEC_MS", "30", 1);
        setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "400", 1);

        struct test_srv ts;
        CHECK(test_srv_start(&ts, sock_p) == 0, "t10g srv start");
        g_t10_orig_dwl_malloc = ts.srv.hw.hw_ops.dwl_malloc_linear;
        ts.srv.hw.hw_ops.dwl_malloc_linear = t10_wrap_dwl_malloc;
        __atomic_store_n(&g_t10_fail_dwl_malloc, 1, __ATOMIC_RELEASE);

        struct dijun_vpu_create_req_v2 cr1080;
        memset(&cr1080, 0, sizeof(cr1080));
        cr1080.codec_type = DIJUN_VPU_CODEC_AVC;
        cr1080.width = 1920u; cr1080.height = 1080u; cr1080.fps = 30u;
        cr1080.color_format = DIJUN_VPU_FMT_NV12; cr1080.bit_depth = 8u;
        cr1080.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;

        /* 3 threads trigger concurrent -ENOMEM and arm the 60ms backoff */
        struct t10_waiter_req_arg w1[3];
        pthread_t th1[3];
        for (int i = 0; i < 3; i++) {
            memset(&w1[i], 0, sizeof(w1[i]));
            w1[i].sock = sock_p;
            w1[i].cr = cr1080;
            w1[i].rc = -999;
            CHECK(pthread_create(&th1[i], NULL, t10_create_waiter_fn, &w1[i]) == 0, "t10g spawn w1");
        }
        for (int spin = 0; spin < 100; spin++) {
            pthread_mutex_lock(&ts.srv.mu);
            uint64_t ev = ts.srv.stat_dec_hw_enomem_events;
            pthread_mutex_unlock(&ts.srv.mu);
            if (ev >= 1ULL) break;
            sleep_ms(5u);
        }
        /* Restore allocator and immediately launch (4 threads) into active backoff */
        __atomic_store_n(&g_t10_fail_dwl_malloc, 0, __ATOMIC_RELEASE);
        struct t10_waiter_req_arg w2[4];
        pthread_t th2[4];
        for (int i = 0; i < 4; i++) {
            memset(&w2[i], 0, sizeof(w2[i]));
            w2[i].sock = sock_p;
            w2[i].cr = cr1080;
            w2[i].rc = -999;
            CHECK(pthread_create(&th2[i], NULL, t10_create_waiter_fn, &w2[i]) == 0, "t10g spawn w2");
        }
        for (int k = 0; k < 4; k++) {
            (void)vpu_scan_log_long_idle_decoders(&ts.srv, now_mono_ms());
            sleep_ms(15u);
        }
        for (int i = 0; i < 3; i++) {
            pthread_join(th1[i], NULL);
            CHECK(w1[i].rc == 0 || w1[i].rc == -ENOMEM || w1[i].rc == -EBUSY,
                  "t10g w1 worker returned clean rc");
        }
        int ok_cnt = 0;
        for (int i = 0; i < 4; i++) {
            pthread_join(th2[i], NULL);
            CHECK(w2[i].rc == 0, "t10g w2 worker recovered cleanly after backoff");
            if (w2[i].rc == 0) ok_cnt++;
        }
        CHECK(ok_cnt == 4, "t10g all 4 wave-2 threads succeeded after -ENOMEM cleared");
        test_srv_stop(&ts);
        unsetenv("DIJUN_VPU_ENOMEM_BACKOFF_MS");
        unsetenv("DIJUN_VPU_LONG_IDLE_DEC_MS");
    }

    vpu_embed_set_diag_sink(NULL, NULL);
    pthread_mutex_destroy(&cap.mu);
    unsetenv("DIJUN_VPU_MEMINFO_PATH");
    unsetenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS");
    unlink(meminfo_p);
    printf("PASS [T10] R3.1-F2 narrow cma_low + MemAvailable dual-check + -ENOMEM backoff + one-shot long_idle_dec\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path/to/libOMX_Core.so> [short_tmp_dir]\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    const char *base_tmp = (argc >= 3 && argv[2][0]) ? argv[2] : ".";
    char work_dir[96];
    int wn = snprintf(work_dir, sizeof(work_dir), "%s/r3v_%d", base_tmp, (int)getpid());
    if (wn <= 0 || (size_t)wn >= sizeof(work_dir) - 24u) {
        fprintf(stderr, "FAIL: temp dir path too long for AF_UNIX sun_path: %s\n", base_tmp);
        return 2;
    }
    if (mkdir(work_dir, 0700) != 0 && errno != EEXIST) {
        perror("mkdir");
        return 2;
    }

    int fd0 = count_open_fds();
    int rc = 0;
    if (rc == 0) rc = run_t1_20x_4k_burst(work_dir);
    if (rc == 0) rc = run_t2_single_8k_dual_4k_and_enc(work_dir);
    if (rc == 0) rc = run_t3_fast_reject_and_wakeup(work_dir);
    if (rc == 0) rc = run_t4_low_cma_recovery(work_dir);
    if (rc == 0) rc = run_t5_idle_zombie_reap(work_dir);
    if (rc == 0) rc = run_t6_omx_slots_and_headroom(work_dir, omx_so);
    if (rc == 0) rc = run_t7_sqr_encoder_bitrate(work_dir, omx_so);
    if (rc == 0) rc = run_t8_mixed_omx_tsan_stress(work_dir, omx_so);
    if (rc == 0) rc = run_t9_review_adversarial_regressions(work_dir, omx_so);
    if (rc == 0) rc = run_t10_r3p1_f2_cma_memavail_backoff_and_idle(work_dir);
    rmdir(work_dir);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    if (rc == 0 && fd_delta != 0) {
        fprintf(stderr, "FAIL: fd_delta=%d (before=%d after=%d)\n", fd_delta, fd0, fd1);
        return 1;
    }
    if (rc == 0) {
        printf("ALL PASS [test_fix_r3_vpu_cma_budget_and_sqr]: checks=%d fd_delta=%d\n",
               g_checks, fd_delta);
    }
    return rc;
}
