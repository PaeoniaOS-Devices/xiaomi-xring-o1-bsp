/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_w44_vpu_v2_suite.c - Host ASan+UBSan+LSan & TSan Full-Throttle Gate Suite
 *
 * Task: W44-VPU-V2-IMPL (SPEC-VPU-V2-FULL-THROTTLE §7.2)
 *
 * Covers 100% of mandatory V2 invariants:
 *   1. All 7 `BUG-VENC-0..6` register/struct/ABI assertions (56B cfg_param_v2
 *      reading `+0x24`, 72B EWLLinearMem, `bBatchMode=0`, `tiles_enabled=0`,
 *      `codedChromaIdc=1`, `streamType=0`, `origWidth/Height @ +0x00/+0x04` +
 *      `tileExtra @ +0xf90 == NULL`, `InitGopConfigs` @ `VCEncIn+0x98/+0xa8/+0xd4`,
 *      `client_type={1,0,7,2}`, 4K60 NV12/NV21/P010 `MEMMAP_IOVA flag=1`).
 *   2. External DMA-BUF Zero-Copy Pool (`SwCheckBufferValid` with `va == NULL`,
 *      ZERO Sidecar CPU mmap) & strict 4-step `RESOLUTION_CHANGED` drain order
 *      (premature `MEMUNMAP_IOVA` before `InputQueueReset` fails immediately!).
 *   3. Abrupt client `close(sock)` fault injection (`open_fd_delta == 0`,
 *      `active_iova_count == 0`, `session_affinity_violations == 0`).
 *   4. AV1 OBU parser, PP0 `HW_AFBC` admission, & HEVC `NAL_UNSPEC62` SpatialDap
 *      Vision RPU B-frame display-order reorder `[0, 3, 1, 2] -> [0, 1, 2, 3]`.
 *   5. 4 VDEC + 2 VENC concurrent 500+ frame stress (`0` TSan data races,
 *      `100%` `pthread_self()` session affinity, `>80%` VDEC/VENC wall-clock
 *      concurrency overlap proving global `st->hw_mu` is completely eliminated!).
 *   6. Full OMX Anti-Gray regressions (`0x80001000` disconnected, `0x80001009`
 *      when `hw_vdec=0`, mid-stream disconnect `OMX_EventError` with 0 gray).
 *   7. `--serve-only <sock_path> <ready_file>` live Mock Silicon server mode
 *      for `vpu_codec_probe` E2E verification under ASan & TSan.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_VPU_BRIDGE_EMBED 1
#include "../src/vpu_ipc/dijun_vpu_ipc_server.c"
#include "../src/codec_vdi/dijun_vpu_codec_vdi.h"
#include "../src/codec_vdi/dijun_vpu_test_vectors.h"

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <math.h>

/* ---- Cycle & ABI-Accurate Mock Silicon State ---- */

#define MOCK_FD_VDEC    19001
#define MOCK_FD_VENC    19002
#define MOCK_FD_HELPER  19003
#define MOCK_FD_MEMMAP0 20000
#define MOCK_MAX_IOVAS  256
#define MOCK_MAX_THRS   64

struct mock_iova_entry {
    int      in_use;
    int      memmap_fd;
    int      dmabuf_fd;
    ino_t    dmabuf_ino;
    int      flag;
    uint64_t iova;
    size_t   file_sz;
    int      in_hw_input_queue; /* 1 while VC8000D InputQueue holds this IOVA */
};

struct mock_thr_dmabuf {
    int       active;
    pthread_t tid;
    pid_t     pid;
};

static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static struct mock_iova_entry g_iovas[MOCK_MAX_IOVAS];
static struct mock_thr_dmabuf g_thr_nodes[MOCK_MAX_THRS];
static int      g_memmap_open_tbl[64];
static uint64_t g_next_iova_gen = 0x20000000ULL;

static int      g_force_hw_vdec_fail = 0;
static int      g_sim_real_null_deref = 0;
static uint32_t g_mock_enc_hw_ver_id = (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1; /* 0x43421500 real silicon */
static uint32_t g_sim_hw_delay_us = 0u;
static uint64_t g_premature_unmap_errors = 0u;
static uint64_t g_close_before_unmap_errors = 0u;
static uint64_t g_affinity_violations = 0u;
static uint64_t g_dmabuf_init_missing = 0u;
static uint64_t g_venc_bug_violations = 0u;
static uint64_t g_iq_reset_calls = 0u;

/* W48-P2 Mock fault-injection & telemetry hooks (atomic for TSan 0-race) */
static uint64_t g_mock_hdrs_override_min_sz = 0u;
static uint32_t g_mock_hdrs_override_buf_num = 0u;
static int32_t  g_mock_inject_dec_err_ext = 0;
static int32_t  g_mock_inject_dec_err_all = 0;
static int      g_mock_require_param_on_fresh_inst = 0;
static int      g_mock_hdrs_coded_h_pad64 = 0;
static uint64_t g_mock_vcdec_init_cnt = 0u;
static uint64_t g_mock_vcdec_release_cnt = 0u;

/* Concurrency overlap telemetry */
static uint32_t g_active_vdec_hw = 0u;
static uint32_t g_active_venc_hw = 0u;
static uint64_t g_vdec_samples = 0u;
static uint64_t g_vdec_with_venc_overlap_samples = 0u;

static void mock_reset_counters(void)
{
    pthread_mutex_lock(&g_mock_mu);
    g_force_hw_vdec_fail = 0;
    g_sim_real_null_deref = 0;
    g_mock_enc_hw_ver_id = (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1;
    g_sim_hw_delay_us = 0u;
    g_premature_unmap_errors = 0u;
    g_close_before_unmap_errors = 0u;
    g_affinity_violations = 0u;
    g_dmabuf_init_missing = 0u;
    g_venc_bug_violations = 0u;
    g_iq_reset_calls = 0u;
    __atomic_store_n(&g_mock_hdrs_override_min_sz, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_inject_dec_err_ext, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_inject_dec_err_all, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_require_param_on_fresh_inst, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_vcdec_init_cnt, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_vcdec_release_cnt, 0u, __ATOMIC_RELEASE);
    g_active_vdec_hw = 0u;
    g_active_venc_hw = 0u;
    g_vdec_samples = 0u;
    g_vdec_with_venc_overlap_samples = 0u;
    pthread_mutex_unlock(&g_mock_mu);
}

static uint32_t mock_active_iova_count(void)
{
    uint32_t c = 0u;
    pthread_mutex_lock(&g_mock_mu);
    for (size_t i = 0u; i < MOCK_MAX_IOVAS; i++) {
        if (g_iovas[i].in_use) c++;
    }
    pthread_mutex_unlock(&g_mock_mu);
    return c;
}

static uint32_t mock_open_memmap_count(void)
{
    uint32_t c = 0u;
    pthread_mutex_lock(&g_mock_mu);
    for (size_t i = 0u; i < 64u; i++) {
        if (g_memmap_open_tbl[i]) c++;
    }
    pthread_mutex_unlock(&g_mock_mu);
    return c;
}

static int mock_check_thread_dmabuf_attached(void)
{
    pthread_t self = pthread_self();
    pid_t pid = getpid();
    int found = 0;
    pthread_mutex_lock(&g_mock_mu);
    for (size_t i = 0u; i < MOCK_MAX_THRS; i++) {
        if (g_thr_nodes[i].active && g_thr_nodes[i].pid == pid &&
            pthread_equal(g_thr_nodes[i].tid, self)) {
            found = 1;
            break;
        }
    }
    if (!found) g_dmabuf_init_missing++;
    pthread_mutex_unlock(&g_mock_mu);
    return found;
}

/* ---- Mock Kernel Syscall Ops (`open_fn` / `ioctl_fn` / `close_fn`) ---- */

static int mock_sys_open(const char *path, int flags, ...)
{
    (void)flags;
    if (!path) { errno = EINVAL; return -1; }
    if (strcmp(path, "/dev/xring_vdec") == 0) {
        if (g_force_hw_vdec_fail) { errno = ENODEV; return -1; }
        return MOCK_FD_VDEC;
    }
    if (strcmp(path, "/dev/xring_venc") == 0) return MOCK_FD_VENC;
    if (strcmp(path, "/dev/dmabuf_helper") == 0) return MOCK_FD_HELPER;
    if (strcmp(path, "/dev/xring_vpu_memmap") == 0) {
        pthread_mutex_lock(&g_mock_mu);
        for (int i = 0; i < 64; i++) {
            if (!g_memmap_open_tbl[i]) {
                g_memmap_open_tbl[i] = 1;
                pthread_mutex_unlock(&g_mock_mu);
                return MOCK_FD_MEMMAP0 + i;
            }
        }
        pthread_mutex_unlock(&g_mock_mu);
        errno = EMFILE;
        return -1;
    }
    /* Let `/dev/dma_heap` nodes fall back cleanly to `memfd_create` on Host */
    errno = ENOENT;
    return -1;
}

static int mock_sys_close(int fd)
{
    if (fd == MOCK_FD_VDEC || fd == MOCK_FD_VENC || fd == MOCK_FD_HELPER) return 0;
    if (fd >= MOCK_FD_MEMMAP0 && fd < MOCK_FD_MEMMAP0 + 64) {
        int idx = fd - MOCK_FD_MEMMAP0;
        pthread_mutex_lock(&g_mock_mu);
        g_memmap_open_tbl[idx] = 0;
        pthread_mutex_unlock(&g_mock_mu);
        return 0;
    }
    return close(fd);
}

static int mock_sys_ioctl(int fd, unsigned long req, void *arg)
{
    if (fd == MOCK_FD_VDEC) {
        if (req == DIJUN_VDEC_IOCH_GET_VCMD_PARAMETER && arg) {
            struct dijun_vdec_vcmd_cfg_param *p = (struct dijun_vdec_vcmd_cfg_param *)arg;
            if (p->module_type != DIJUN_VCMD_MODULE_DECODER) { errno = EINVAL; return -1; }
            p->vcmd_core_num = 2u;
            p->submodule_main_addr = 0x1000u;
            p->vcmd_hw_version_id = 0x43421001u;
            return 0;
        }
        if (req == DIJUN_HANTRODEC_IOC_MC_CORES && arg) {
            *(uint32_t *)arg = 2u;
            return 0;
        }
    }
    if (fd == MOCK_FD_VENC) {
        if (req == DIJUN_VENC_IOCH_GET_VCMD_ENABLE && arg) {
            *(uint32_t *)arg = 1u;
            return 0;
        }
        if (req == DIJUN_VENC_IOCH_GET_VCMD_PARAMETER && arg) {
            /* BUG-VENC-0 CHECK: Populate +0x1c with axife 0x08c0 and +0x24 with TRUE silicon 0x43421500 / 0x43421102! */
            struct dijun_venc_vcmd_cfg_param_v2 *p = (struct dijun_venc_vcmd_cfg_param_v2 *)arg;
            if (p->module_type != DIJUN_VCMD_MODULE_ENCODER) { errno = EINVAL; return -1; }
            p->vcmd_core_num = 1u;
            p->submodule_main_addr = 0x1000u;
            p->status_axife_addr[0] = 0x08c0u;
            p->submodule_ufbc_addr = 0x1c00u;
            p->vcmd_hw_version_id = __atomic_load_n(&g_mock_enc_hw_ver_id, __ATOMIC_RELAXED);
            return 0;
        }
    }
    if (fd >= MOCK_FD_MEMMAP0 && fd < MOCK_FD_MEMMAP0 + 64 && arg) {
        int m_idx = fd - MOCK_FD_MEMMAP0;
        struct dijun_vpu_dma_buf *db = (struct dijun_vpu_dma_buf *)arg;
        if (req == DIJUN_VPU_MEMMAP_IOVA) {
            struct stat sb;
            if (db->fd < 0 || fstat(db->fd, &sb) != 0 ||
                (db->flag != DIJUN_VPU_MEMMAP_FLAG_ENC && db->flag != DIJUN_VPU_MEMMAP_FLAG_DEC)) {
                errno = EINVAL;
                return -1;
            }
            pthread_mutex_lock(&g_mock_mu);
            if (!g_memmap_open_tbl[m_idx]) {
                pthread_mutex_unlock(&g_mock_mu);
                errno = EBADF;
                return -1;
            }
            int slot = -1;
            for (int i = 0; i < MOCK_MAX_IOVAS; i++) {
                if (!g_iovas[i].in_use) { slot = i; break; }
            }
            if (slot < 0) {
                pthread_mutex_unlock(&g_mock_mu);
                errno = ENOSPC;
                return -1;
            }
            uint64_t iova = g_next_iova_gen;
            g_next_iova_gen += 0x04000000ULL; /* 64 MiB spacing, 64B-aligned */
            g_iovas[slot].in_use = 1;
            g_iovas[slot].memmap_fd = fd;
            g_iovas[slot].dmabuf_fd = db->fd;
            g_iovas[slot].dmabuf_ino = sb.st_ino;
            g_iovas[slot].flag = db->flag;
            g_iovas[slot].iova = iova;
            g_iovas[slot].file_sz = (size_t)sb.st_size;
            g_iovas[slot].in_hw_input_queue = 0;
            db->iova = iova;
            pthread_mutex_unlock(&g_mock_mu);
            return 0;
        }
        if (req == DIJUN_VPU_MEMUNMAP_IOVA) {
            struct stat sb;
            int fd_valid = (db->fd >= 0 && fstat(db->fd, &sb) == 0) ? 1 : 0;
            pthread_mutex_lock(&g_mock_mu);
            for (int i = 0; i < MOCK_MAX_IOVAS; i++) {
                if (g_iovas[i].in_use && g_iovas[i].memmap_fd == fd &&
                    g_iovas[i].iova == db->iova && g_iovas[i].flag == db->flag) {
                    if (!fd_valid || sb.st_ino != g_iovas[i].dmabuf_ino) {
                        g_close_before_unmap_errors++;
                        pthread_mutex_unlock(&g_mock_mu);
                        errno = EBADF;
                        return -1;
                    }
                    if (g_iovas[i].in_hw_input_queue) {
                        /* SPEC §7.2: Premature unmap BEFORE Step 3 InputQueueReset MUST FAIL! */
                        g_premature_unmap_errors++;
                        pthread_mutex_unlock(&g_mock_mu);
                        errno = EBUSY;
                        return -1;
                    }
                    memset(&g_iovas[i], 0, sizeof(g_iovas[i]));
                    pthread_mutex_unlock(&g_mock_mu);
                    return 0;
                }
            }
            pthread_mutex_unlock(&g_mock_mu);
            errno = ENOENT;
            return -1;
        }
    }
    errno = ENOTTY;
    return -1;
}

static int mock_lookup_iova_fd(uint64_t addr, int exp_flag, int *out_fd, size_t *out_off, size_t *out_sz)
{
    int rc = -1;
    pthread_mutex_lock(&g_mock_mu);
    for (int i = 0; i < MOCK_MAX_IOVAS; i++) {
        if (!g_iovas[i].in_use || g_iovas[i].flag != exp_flag) continue;
        uint64_t base = g_iovas[i].iova;
        uint64_t end  = base + (uint64_t)g_iovas[i].file_sz;
        if (addr >= base && addr < end) {
            *out_fd = g_iovas[i].dmabuf_fd;
            *out_off = (size_t)(addr - base);
            *out_sz = g_iovas[i].file_sz;
            rc = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_mock_mu);
    return rc;
}

/* ---- Mock OS4 Userspace VPU Libraries (`libvpucommon` / `libvpuenc` / `libvpudec`) ---- */

static void *mock_dmabuf_init(int sec_mode)
{
    if (sec_mode != 1) {
        __atomic_fetch_add(&g_dmabuf_init_missing, 1u, __ATOMIC_RELAXED);
        return NULL;
    }
    pthread_t self = pthread_self();
    pid_t pid = getpid();
    void *ret = NULL;
    pthread_mutex_lock(&g_mock_mu);
    for (size_t i = 0u; i < MOCK_MAX_THRS; i++) {
        if (g_thr_nodes[i].active && g_thr_nodes[i].pid == pid &&
            pthread_equal(g_thr_nodes[i].tid, self)) {
            ret = &g_thr_nodes[i];
            break;
        }
    }
    if (!ret) {
        for (size_t i = 0u; i < MOCK_MAX_THRS; i++) {
            if (!g_thr_nodes[i].active) {
                g_thr_nodes[i].active = 1;
                g_thr_nodes[i].tid = self;
                g_thr_nodes[i].pid = pid;
                ret = &g_thr_nodes[i];
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_mock_mu);
    return ret;
}

static void mock_dmabuf_exit(pthread_t tid, pid_t pid)
{
    pthread_mutex_lock(&g_mock_mu);
    for (size_t i = 0u; i < MOCK_MAX_THRS; i++) {
        if (g_thr_nodes[i].active && g_thr_nodes[i].pid == pid &&
            pthread_equal(g_thr_nodes[i].tid, tid)) {
            g_thr_nodes[i].active = 0;
        }
    }
    pthread_mutex_unlock(&g_mock_mu);
}

/* Mock VC8000E */
struct mock_ewl_inst {
    pthread_t owner_tid;
    uint32_t  client_type;
    uint8_t   asic_cfg[64];
};

struct mock_vcenc_inst {
    void     *ewl; /* MUST be @ +0x00 per *(void**)vc_inst */
    pthread_t owner_tid;
    uint32_t  codec_fmt;
    uint32_t  bit_depth;
    uint32_t  width;
    uint32_t  height;
    uint32_t  fps;
    uint32_t  bitrate;
    uint32_t  in_type;
    uint32_t  orig_w;
    uint32_t  orig_h;
    int       preproc_ok;
};

static uint32_t mock_vcenc_get_client_type(int codec_fmt)
{
    return dijun_vcenc_default_client_type((uint32_t)codec_fmt);
}

static uint32_t g_mock_enc_max_width = 4096u;

static void *mock_ewl_init(const void *param)
{
    (void)mock_check_thread_dmabuf_attached();
    if (!param) return NULL;
    uint32_t ctype = 0u, slice_idx = 0u;
    memcpy(&ctype, (const uint8_t *)param + 0x00u, 4u);
    memcpy(&slice_idx, (const uint8_t *)param + 0x28u, 4u);
    if (slice_idx != 1u || (ctype != 0u && ctype != 1u)) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return NULL;
    }
    struct mock_ewl_inst *e = (struct mock_ewl_inst *)calloc(1u, sizeof(*e));
    if (!e) return NULL;
    e->owner_tid = pthread_self();
    e->client_type = ctype;
    uint32_t mw = __atomic_load_n(&g_mock_enc_max_width, __ATOMIC_RELAXED);
    memcpy(e->asic_cfg + 0x00u, &mw, 4u);
    memcpy(e->asic_cfg + 0x28u, &mw, 4u);
    e->asic_cfg[0x20u] = 0x44u;
    return e;
}

static int32_t mock_ewl_release(const void *inst)
{
    if (!inst) return 0;
    const struct mock_ewl_inst *e = (const struct mock_ewl_inst *)inst;
    if (!pthread_equal(e->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    free((void *)(uintptr_t)inst);
    return 0;
}

static const void *mock_enc_asic_get_cfg(uint32_t client_type, const void *ewl)
{
    (void)client_type;
    if (!ewl) return NULL;
    const struct mock_ewl_inst *e = (const struct mock_ewl_inst *)ewl;
    return e->asic_cfg;
}

static uint32_t mock_enc_asic_get_hw_id(uint32_t client_type, const void *ewl)
{
    if (!ewl || client_type > 15u) return 0u;
    const struct mock_ewl_inst *e = (const struct mock_ewl_inst *)ewl;
    if (!pthread_equal(e->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    return 0x80006200u; /* Matches XRING O1 VC8000E EncAsicGetAsicHWid >= 0x80006010u */
}

static uint32_t mock_vcenc_get_max_width(const void *asic_cfg, uint32_t codec_fmt)
{
    if (!asic_cfg) return 0u;
    uint32_t mw = 0u;
    memcpy(&mw, (const uint8_t *)asic_cfg + ((codec_fmt == 0u) ? 0x00u : 0x28u), 4u);
    return mw;
}

static int32_t mock_ewl_malloc_linear(const void *inst, uint32_t size, uint32_t align, void *info)
{
    (void)align;
    (void)mock_check_thread_dmabuf_attached();
    if (!inst || !info || size == 0u) return -1;
    const struct mock_ewl_inst *e = (const struct mock_ewl_inst *)inst;
    if (!pthread_equal(e->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    /* BUG-VENC-6 CHECK: Exact 72B EWLLinearMem! */
    struct dijun_ewl_linear_mem *m = (struct dijun_ewl_linear_mem *)info;
    size_t aligned = (size + 4095u) & ~4095u;
    void *va = calloc(1u, aligned);
    if (!va) return -1;
    memset(m, 0, sizeof(*m));
    m->virtualAddress = (uint32_t *)va;
    m->allocVirtualAddr = (uint32_t *)va;
    pthread_mutex_lock(&g_mock_mu);
    m->busAddress = g_next_iova_gen;
    m->allocBusAddr = g_next_iova_gen;
    g_next_iova_gen += 0x01000000ULL;
    pthread_mutex_unlock(&g_mock_mu);
    m->size = size;
    m->total_size = aligned;
    m->mem_type = 0x00020000u;
    m->dma_buf_fd = 7777; /* Sentinel @ +0x40 verified in mock_ewl_free_linear */
    return 0;
}

static void mock_ewl_free_linear(const void *inst, void *info)
{
    if (!inst || !info) return;
    const struct mock_ewl_inst *e = (const struct mock_ewl_inst *)inst;
    if (!pthread_equal(e->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    struct dijun_ewl_linear_mem *m = (struct dijun_ewl_linear_mem *)info;
    if (m->dma_buf_fd != 7777) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
    }
    free(m->allocVirtualAddr);
    memset(m, 0, sizeof(*m));
}

/* W44-HOTFIX #1: Exact simulation of OS4 libvpusdk.so::InitGopConfigs @ 0x306ec..0x31c90.
 * Unconditionally dereferences x1 (cml) at +0x00, +0x2c, +0x5388, +0x53e4, +0x53fc,
 * +0x5400, +0x5408 (read+write!), +0x540c, +0x5418, +0x55dc, +0x5978, +0x5b58, +0x5b60,
 * and writes x2 (gop_cfg) up to +0x76 and x3 (gop_cfg_offset) up to +0x08! */
static int32_t mock_init_gop_configs(int gop_size, uint8_t *cml, void *gop_cfg,
                                     uint8_t *gop_cfg_offset, int b_frame_qp_delta)
{
    (void)b_frame_qp_delta;
    if (!cml) {
        if (__atomic_load_n(&g_sim_real_null_deref, __ATOMIC_RELAXED)) {
            /* Mirror 0x30728: ldr w8, [x1] -> immediate SIGSEGV @ 0x0 on NULL x1! */
            volatile const uint32_t *null_x1 = (volatile const uint32_t *)cml;
            (void)*null_x1;
        }
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }
    if (gop_size < 1 || gop_size > 16 || !gop_cfg || !gop_cfg_offset) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }

    uint32_t vc_codec = 0u, hw_build_id = 0u, interlaced = 0u, lt_gap = 0u;
    uint32_t gop_lowdelay = 0u, gop_skip = 0u, svct_lvl = 0u;
    int32_t  b_qp_delta = 0, ltr_int = 0, ltr_opt = 0, lowdelay_b = 0;
    const char *gop_file = NULL;
    uint8_t  rps_lp = 0u;

    memcpy(&vc_codec,     cml + 0x0000u, 4u); /* 0x30728: ldr w8, [x1] */
    memcpy(&hw_build_id,  cml + 0x002cu, 4u); /* 0x30740 & 0x30e18: ldr w8, [x1, #0x2c] */
    memcpy(&b_qp_delta,   cml + 0x5388u, 4u); /* 0x30e74: ldr w8, [x25, #0x388] */
    memcpy(&interlaced,   cml + 0x53e4u, 4u); /* 0x3095c: ldr w8, [x25, #0x3e4] */
    memcpy(&lt_gap,       cml + 0x53fcu, 4u); /* 0x30d10: ldr w9, [x25, #0x3fc] */
    memcpy(&gop_file,     cml + 0x5400u, sizeof(void *)); /* 0x307fc: ldr x22, [x1, #0x5400] */
    memcpy(&gop_lowdelay, cml + 0x5408u, 4u); /* 0x30784: ldr w10, [x25, #0x408] */
    memcpy(&ltr_int,      cml + 0x540cu, 4u);
    memcpy(&ltr_opt,      cml + 0x5418u, 4u); /* 0x30cfc: ldr w9, [x25, #0x418]; cmn w9, #0xff */
    memcpy(&gop_skip,     cml + 0x55dcu, 4u); /* 0x30810: ldr w8, [x25, #0x5dc] */
    memcpy(&svct_lvl,     cml + 0x5978u, 4u); /* 0x308e4: ldr w8, [x25, #0x978] */
    memcpy(&lowdelay_b,   cml + 0x5b58u, 4u); /* 0x30874: ldr w9, [x25, #0xb58] */
    rps_lp = cml[0x5b60u];                    /* 0x30a88 & 0x30b60: ldrb w8, [x25, #0xb60] */

    if (vc_codec > 1u || hw_build_id < DIJUN_VCENC_DEFAULT_HW_BUILD_ID ||
        gop_file != NULL || interlaced != 0u || gop_skip != 0u || svct_lvl > 5u ||
        lowdelay_b != 0 || rps_lp != 0u || b_qp_delta >= 0 || ltr_int != -255) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }
    /* Exact 0x30cfc..0x30d18 LTR check: if [cml+0x5418] != -255 and lt_gap != 1 -> FAIL -1! */
    if (ltr_opt != -255 && lt_gap != 1u) {
        return -1;
    }
    (void)gop_lowdelay;

    uint8_t *blob = (uint8_t *)gop_cfg;
    void *pic_cfg = NULL, *spec_cfg = NULL;
    memcpy(&pic_cfg, blob + 0x00u, sizeof(void *));
    memcpy(&spec_cfg, blob + 0x10u, sizeof(void *));
    if (!pic_cfg || !spec_cfg) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }

    /* Exact writes performed by InitGopConfigs on x2 (gop_cfg), x3 (gop_cfg_offset), & x1 (cml) */
    uint8_t sz_u8 = (uint8_t)gop_size;
    blob[0x08u] = sz_u8;
    blob[0x0bu] = 0u;
    blob[0x18u] = 0u;
    blob[0x75u] = 0u;    /* 0x30ab4: strb w8, [x19, #0x75] -> catches <118B gop_blob! */
    blob[0x76u] = sz_u8; /* 0x30b78: strb w9, [x19, #0x76] */
    gop_cfg_offset[1] = 0u;
    gop_cfg_offset[6] = sz_u8;
    gop_cfg_offset[8] = sz_u8;

    if (gop_size == 1) {
        /* 0x30ed0: str w8, [x25, #0x408] -> mutates cml + 0x5408 = 1! */
        uint32_t one = 1u;
        memcpy(cml + 0x5408u, &one, 4u);
    }
    return 0;
}

static int32_t mock_vcenc_init(const void *cfg_ptr, void **out_inst, const void *ext_ewl)
{
    (void)mock_check_thread_dmabuf_attached();
    if (!cfg_ptr || !out_inst) return -1;
    const uint8_t *cfg = (const uint8_t *)cfg_ptr;

    /* Enforce BUG-VENC-1..3 + R2-Bug #3 + R3-Bug #1 (tile_width/height non-NULL CTU/MB)
     * + R4 cfg+0x150 (XringReEncodeCurrentFrame callback == NULL)
     * + R5 P0 (R4-Bug #1: cfg+0xb4 == 0xffffffffu) + R5 P1 (cfg+0x88 == 16u, cfg+0x8c == 12u) strictly! */
    uint8_t  b_batch = cfg[0x00u];
    uint32_t strm_type = 99u, level = 0u, w = 0u, h = 0u, fps = 0u, vc_codec = 99u;
    uint32_t align_in = 99u, align_ref = 99u, align_ch = 99u;
    uint32_t sps_88 = 0u, sps_8c = 0u, cu_info_ver = 0u;
    uint32_t par_cores = 0u, chroma_idc = 0u, write_recon = 0u, tiles_en = 99u;
    uint32_t num_tile_cols = 0u, num_tile_rows = 0u;
    uint32_t slice_idx = 0u, fixed_freq = 99u;
    uint64_t axi_fe = 0u;
    uint32_t axi_fe2 = 0u;
    const uint32_t *tw = NULL, *th = NULL;
    void *reencode_cb = (void *)1;
    const char *vpu_dev = (const char *)1, *mem_dev = (const char *)1;
    memcpy(&strm_type, cfg + 0x04u, 4u);
    memcpy(&level, cfg + 0x0cu, 4u);
    memcpy(&w, cfg + 0x14u, 4u);
    memcpy(&h, cfg + 0x18u, 4u);
    memcpy(&fps, cfg + 0x1cu, 4u);
    memcpy(&vc_codec, cfg + 0x5cu, 4u);
    memcpy(&align_in, cfg + 0x64u, 4u);
    memcpy(&align_ref, cfg + 0x68u, 4u);
    memcpy(&align_ch, cfg + 0x6cu, 4u);
    memcpy(&sps_88, cfg + 0x88u, 4u);
    memcpy(&sps_8c, cfg + 0x8cu, 4u);
    memcpy(&par_cores, cfg + 0xa0u, 4u);
    memcpy(&cu_info_ver, cfg + 0xb4u, 4u);
    memcpy(&axi_fe, cfg + 0xe0u, 8u);
    memcpy(&axi_fe2, cfg + 0xe8u, 4u);
    memcpy(&chroma_idc, cfg + 0xf4u, 4u);
    memcpy(&write_recon, cfg + 0xfcu, 4u);
    memcpy(&tiles_en, cfg + 0x120u, 4u);
    memcpy(&num_tile_cols, cfg + 0x124u, 4u);
    memcpy(&num_tile_rows, cfg + 0x128u, 4u);
    memcpy(&tw, cfg + 0x130u, sizeof(void *));
    memcpy(&th, cfg + 0x138u, sizeof(void *));
    memcpy(&reencode_cb, cfg + 0x150u, sizeof(void *));
    memcpy(&vpu_dev, cfg + 0x188u, sizeof(void *));
    memcpy(&mem_dev, cfg + 0x190u, sizeof(void *));
    memcpy(&slice_idx, cfg + 0x198u, 4u);
    memcpy(&fixed_freq, cfg + 0x19cu, 4u);

    /* R3-Bug #1 permanent ASan+UBSan guard mirroring VCEncInit @ 0x66518..0x66530:
     * When num_tile_columns != 0, OS4 libvpuenc.so unconditionally dereferences
     * tile_width[0] at cfg+0x130 regardless of tiles_enabled_flag==0! */
    if (num_tile_cols != 0u && tw == NULL) {
        if (__atomic_load_n(&g_sim_real_null_deref, __ATOMIC_RELAXED)) {
            volatile const uint32_t *null_tw = (volatile const uint32_t *)tw;
            (void)*null_tw; /* Mirror 0x66528: ldr w14, [x14] -> SIGSEGV */
        }
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }

    uint32_t ctu_shift = (vc_codec == DIJUN_VCENC_CODEC_H264) ? 4u : 6u;
    uint32_t ctu_mask  = (1u << ctu_shift) - 1u;
    uint32_t exp_tw = (w + ctu_mask) >> ctu_shift;
    uint32_t exp_th = (h + ctu_mask) >> ctu_shift;
    if (exp_tw == 0u) exp_tw = 1u;
    if (exp_th == 0u) exp_th = 1u;

    /* VCEncCheckCfg @ 0x68dac..0x68df0 + VCEncInit @ 0x66518..0x66530 + cfg+0x150 contract */
    if ((b_batch & 0x02u) != 0u || par_cores != 1u ||
        strm_type != DIJUN_VCENC_BYTE_STREAM ||
        chroma_idc != DIJUN_VCENC_CHROMA_IDC_420 ||
        write_recon == 0u ||
        (align_in != 0u && align_in < 4u) ||
        (align_ref != 0u && align_ref < 4u) ||
        (align_ch != 0u && align_ch < 4u) ||
        axi_fe != UINT64_MAX || axi_fe2 != UINT32_MAX ||
        tiles_en != 0u || num_tile_cols != 1u || num_tile_rows != 1u ||
        tw == NULL || th == NULL ||
        tw[0] == 0u || th[0] == 0u ||
        tw[0] != exp_tw || th[0] != exp_th ||
        reencode_cb != NULL ||
        vpu_dev != NULL || mem_dev != NULL ||
        slice_idx != 1u || fixed_freq != 0u ||
        vc_codec > 1u || w < 16u || h < 16u ||
        /* Mirror ITU-T H.265 Table A.8 & libvpuenc.so::SetParameter (@0x69408..0x69690)
         * VCEncMaxPicSizeHevc[9]=8,912,896 (Level 5.2 ceiling): 7680x4320 / 4096x2304 require >=L6.0(180),
         * while portrait 1440x3200 (4.61MP, 3200^2 <= 8*8,912,896) is true ITU-T Level 5.1(153)! */
        (((uint64_t)w * (uint64_t)h > 8912896ULL ||
          (uint64_t)w * (uint64_t)w > 8912896ULL * 8ULL ||
          (uint64_t)h * (uint64_t)h > 8912896ULL * 8ULL) &&
         vc_codec == DIJUN_VCENC_CODEC_HEVC && level < 180u)) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }

    /* R5 P0 (R4-Bug #1) permanent ASan+UBSan guard mirroring VCEncInit @ 0x65ec8 ->
     * SetParameter @ 0x6933c..0x69388: when asic_cfg->cuInfoVersion > 0 (real XRING O1),
     * cfg+0xb4 == 0 returns -3 (VCENC_INVALID_ARGUMENT) with non-NULL stale *out_inst! */
    if (cu_info_ver != DIJUN_VCENC_CU_INFO_VER_AUTO) {
        *out_inst = (void *)(uintptr_t)0xdead00b4ULL;
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -3;
    }

    /* R5 P1 permanent ASan+UBSan guard mirroring SetParameter @ 0x69d64..0x69d8c (sub #4):
     * cfg+0x88 must be 16u and cfg+0x8c must be 12u to avoid 0 - 4 = -4 SPS underflow! */
    if (sps_88 != DIJUN_VCENC_SPS_DEFAULT_88 || sps_8c != DIJUN_VCENC_SPS_DEFAULT_8C) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -3;
    }

    void *ewl = (void *)(uintptr_t)ext_ewl;
    if (!ewl) {
        uint8_t ep[48];
        memset(ep, 0, sizeof(ep));
        uint32_t ct = dijun_vcenc_default_client_type(vc_codec);
        uint32_t s1 = 1u;
        memcpy(ep + 0x00u, &ct, 4u);
        memcpy(ep + 0x28u, &s1, 4u);
        ewl = mock_ewl_init(ep);
        if (!ewl) return -3;
    }

    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)calloc(1u, sizeof(*vi));
    if (!vi) return -4;
    uint32_t bd_luma = 8u;
    memcpy(&bd_luma, cfg + 0x34u, 4u);
    vi->ewl = ewl;
    vi->owner_tid = pthread_self();
    vi->codec_fmt = vc_codec;
    vi->bit_depth = (bd_luma == 10u) ? 10u : 8u;
    vi->width = w;
    vi->height = h;
    vi->fps = fps;
    *out_inst = vi;
    return 0;
}

static int32_t mock_vcenc_release(void *inst)
{
    if (!inst) return 0;
    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)inst;
    if (!pthread_equal(vi->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    if (vi->ewl) (void)mock_ewl_release(vi->ewl);
    free(vi);
    return 0;
}

static int32_t mock_vcenc_get_coding(void *inst, void *cfg)
{
    if (!inst || !cfg) return -1;
    memset(cfg, 0, 256u);
    return 0;
}
static int32_t mock_vcenc_set_coding(void *inst, const void *cfg)
{
    return (inst && cfg) ? 0 : -1;
}
static int32_t mock_vcenc_get_rc(void *inst, void *cfg)
{
    if (!inst || !cfg) return -1;
    memset(cfg, 0, 256u);
    /* Mirror real VCEncGetRateCtrl defaults so dynamic updates preserve valid ranges */
    int32_t neg_one = -1, qp_dmin = -10, qp_dmax = 10;
    uint32_t gop_win = 30u, mon_frames = 30u, fps_num = 30u, fps_den = 1u;
    memcpy((uint8_t *)cfg + 0x00u, &neg_one, 4u);   /* crf = -1 */
    memcpy((uint8_t *)cfg + 0x3cu, &gop_win, 4u);   /* bitrateWindow */
    memcpy((uint8_t *)cfg + 0x58u, &mon_frames, 4u);/* monitorFrames */
    memcpy((uint8_t *)cfg + 0x70u, &qp_dmin, 4u);   /* picQpDeltaMin */
    memcpy((uint8_t *)cfg + 0x74u, &qp_dmax, 4u);   /* picQpDeltaMax */
    memcpy((uint8_t *)cfg + 0xa8u, &fps_num, 4u);   /* frameRateNum */
    memcpy((uint8_t *)cfg + 0xacu, &fps_den, 4u);   /* frameRateDenom */
    memcpy((uint8_t *)cfg + 0xb0u, &neg_one, 4u);   /* frameRateUpdatePicCnt = -1 */
    return 0;
}
static int32_t mock_vcenc_set_rc(void *inst, const void *cfg)
{
    if (!inst || !cfg) return -1;
    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)inst;
    const uint8_t *p = (const uint8_t *)cfg;
    int32_t crf = 0, fps_upd_cnt = 0;
    uint32_t bps = 0u, hrd = 0u, gop_win = 0u, mon_frames = 0u, vbr = 0u;
    uint32_t fps_num = 0u, fps_den = 0u;
    memcpy(&crf, p + 0x00u, 4u);
    memcpy(&bps, p + 0x28u, 4u);
    memcpy(&hrd, p + 0x34u, 4u);
    memcpy(&gop_win, p + 0x3cu, 4u);
    memcpy(&mon_frames, p + 0x58u, 4u);
    memcpy(&vbr, p + 0x7cu, 4u);
    memcpy(&fps_num, p + 0xa8u, 4u);
    memcpy(&fps_den, p + 0xacu, 4u);
    memcpy(&fps_upd_cnt, p + 0xb0u, 4u);
    /* Mirror OS4 EncCheckRateCtrlParam @ 0x94894..0x95204! */
    if (crf >= 0 || bps < DIJUN_VPU_MIN_BITRATE_BPS || bps > DIJUN_VPU_MAX_BITRATE_BPS_V2 ||
        gop_win < 1u || gop_win > 300u || mon_frames < 3u || mon_frames > 120u ||
        (hrd != 0u && vbr != 0u) || fps_num == 0u || fps_den == 0u || fps_upd_cnt >= 0) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -3;
    }
    vi->bitrate = bps;
    return 0;
}
static int32_t mock_vcenc_get_preproc(void *inst, void *cfg)
{
    if (!inst || !cfg) return -1;
    memset(cfg, 0, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
    return 0;
}
static int32_t mock_vcenc_set_preproc(void *inst, const void *cfg)
{
    if (!inst || !cfg) return -1;
    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)inst;
    const uint8_t *p = (const uint8_t *)cfg;
    uint32_t orig_w = 0u, orig_h = 0u, orig_w2 = 0u, orig_h2 = 0u, in_type = 0u;
    void *tile_extra = (void *)1;
    memcpy(&orig_w, p + 0x00u, 4u);
    memcpy(&orig_h, p + 0x04u, 4u);
    memcpy(&orig_w2, p + 0x10u, 4u);
    memcpy(&orig_h2, p + 0x14u, 4u);
    memcpy(&in_type, p + 0x18u, 4u);
    memcpy(&tile_extra, p + 0xf90u, sizeof(void *));

    /* BUG-VENC-4 + R5 full-chain audit + W49F BUG-CAM-04 silicon format check:
     * origWidth/origHeight @ +0x00/+0x04 AND +0x10/+0x14 (vce_set_prp @ 0x2e6a0..0x2e6b4);
     * tileExtra @ +0xf90 MUST BE NULL;
     * when bitDepthLuma == 10, in_type MUST be 16 (P010 UV) or 54 (P010 VU), NEVER 37 (YV12 8-bit)! */
    if (orig_w < vi->width || orig_h < vi->height ||
        orig_w2 != orig_w || orig_h2 != orig_h || tile_extra != NULL ||
        (vi->bit_depth == 10u &&
         in_type != DIJUN_VCENC_YUV420_PLANAR_10BIT_P010 &&
         in_type != DIJUN_VCENC_YUV420_PLANAR_10BIT_P010_VU)) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -2;
    }
    vi->orig_w = orig_w;
    vi->orig_h = orig_h;
    vi->in_type = in_type;
    vi->preproc_ok = 1;
    return 0;
}

static int mock_validate_vcenc_in(const struct mock_vcenc_inst *vi, const uint8_t *enc_in,
                                  uint8_t **out_va, uint32_t *out_cap)
{
    if (!vi->preproc_ok) return -1;
    uint64_t bus_y = 0u, bus_uv = 0u, bus_out = 0u, qpf_bits = 0u;
    uint8_t *va = NULL;
    uint32_t cap = 0u, intra_rate = 0u, gdr = 99u;
    int32_t gcp_ct = 0, gcp_qp = 0, gcp_nref = 0;
    void *gop_pic = NULL, *gop_spec = NULL;

    memcpy(&bus_y, enc_in + 0x00u, 8u);
    memcpy(&bus_uv, enc_in + 0x08u, 8u);
    memcpy(&va, enc_in + 0x40u, sizeof(void *));
    memcpy(&bus_out, enc_in + 0x50u, 8u);
    memcpy(&cap, enc_in + 0x60u, 4u);
    memcpy(&gop_pic, enc_in + 0x98u, sizeof(void *));
    memcpy(&gop_spec, enc_in + 0xa8u, sizeof(void *));
    memcpy(&intra_rate, enc_in + 0xd4u, 4u);
    memcpy(&gdr, enc_in + 0xe0u, 4u);
    memcpy(&gcp_ct, enc_in + 0x1e0u, 4u);
    memcpy(&gcp_qp, enc_in + 0x1e4u, 4u);
    memcpy(&qpf_bits, enc_in + 0x1e8u, 8u);
    memcpy(&gcp_nref, enc_in + 0x1f4u, 4u);

    int ltr_ok = (enc_in[0x300u] == 0xffu) ? 1 : 0;
    for (uint32_t i = 0u; i < 8u && ltr_ok; i++) {
        int32_t ltr_poc = 0;
        memcpy(&ltr_poc, enc_in + 0x2a0u + i * 4u, 4u);
        if (ltr_poc != -1) ltr_ok = 0;
    }

    /* BUG-VENC-5 + R5 full-chain static audit CHECK:
     *   - outBufSize >= 11264 B (VCEncStrmStart @ 0x76da8 & StrmEncodeCheckPara @ 0x89970)
     *   - gopCurrPicConfig (+0x1e0..0x23f), unused LTR POC slots (+0x2a0..0x2bf == -1),
     *     and gopConfig override (+0x300 == 0xff) match stock vce_start_video @ 0x2ac80 */
    if (bus_y == 0u || bus_uv <= bus_y || !va || bus_out == 0u ||
        cap < DIJUN_VCENC_MIN_OUTBUF_BYTES || !gop_pic || !gop_spec ||
        intra_rate == 0u || gdr != 0u ||
        gcp_ct != -1 || gcp_qp != -255 || qpf_bits != 0xc06fe00000000000ULL ||
        gcp_nref != -255 || !ltr_ok) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -3;
    }
    *out_va = va;
    *out_cap = cap;
    return 0;
}

static int32_t mock_vcenc_strm_start(void *inst, const void *in_ptr, void *out_ptr)
{
    if (!inst || !in_ptr || !out_ptr) return -1;
    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)inst;
    if (!pthread_equal(vi->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    uint8_t *va = NULL;
    uint32_t cap = 0u;
    if (mock_validate_vcenc_in(vi, (const uint8_t *)in_ptr, &va, &cap) != 0) return -2;

    static const uint8_t k_hevc_hdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc0, 0xf2
    };
    static const uint8_t k_h264_hdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x34,
        0x00, 0x00, 0x00, 0x01, 0x68, 0xeb, 0xe3, 0xcb
    };
    const uint8_t *hdr = (vi->codec_fmt == DIJUN_VCENC_CODEC_HEVC) ? k_hevc_hdr : k_h264_hdr;
    uint32_t hsz = (uint32_t)((vi->codec_fmt == DIJUN_VCENC_CODEC_HEVC) ? sizeof(k_hevc_hdr) : sizeof(k_h264_hdr));
    memcpy(va, hdr, hsz);
    memset(out_ptr, 0, 64u);
    memcpy((uint8_t *)out_ptr + 0x04u, &hsz, 4u);
    return 0;
}

static int32_t mock_vcenc_strm_encode(void *inst, const void *in_ptr, void *out_ptr, void *cb1, void *cb2)
{
    (void)cb1; (void)cb2;
    if (!inst || !in_ptr || !out_ptr) return -1;
    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)inst;
    if (!pthread_equal(vi->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    uint8_t *va = NULL;
    uint32_t cap = 0u;
    if (mock_validate_vcenc_in(vi, (const uint8_t *)in_ptr, &va, &cap) != 0) return -2;

    uint32_t delay_us = __atomic_load_n(&g_sim_hw_delay_us, __ATOMIC_RELAXED);
    if (delay_us > 0u) {
        __atomic_fetch_add(&g_active_venc_hw, 1u, __ATOMIC_ACQ_REL);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)delay_us * 1000L };
        nanosleep(&ts, NULL);
        __atomic_fetch_sub(&g_active_venc_hw, 1u, __ATOMIC_ACQ_REL);
    }

    uint32_t ct = 0u, b_is_idr = 0u;
    memcpy(&ct, (const uint8_t *)in_ptr + 0x78u, 4u);
    memcpy(&b_is_idr, (const uint8_t *)in_ptr + 0x1d0u, 4u);
    if (ct > DIJUN_VCENC_NOTCODED_FRAME) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -3;
    }
    /* MOD04-R3B: Mirror OS4 libvpuenc.so::SetPictureCfgToJob @ 0x96468: bIsIDR(+0x1d0)==1 forces INTRA(0)! */
    uint32_t eff_ct = (b_is_idr != 0u) ? DIJUN_VCENC_INTRA_FRAME : ct;
    uint8_t slice_nal[64];
    memset(slice_nal, 0x5Au, sizeof(slice_nal));
    slice_nal[0] = 0x00u; slice_nal[1] = 0x00u; slice_nal[2] = 0x00u; slice_nal[3] = 0x01u;
    if (vi->codec_fmt == DIJUN_VCENC_CODEC_HEVC) {
        slice_nal[4] = (eff_ct == DIJUN_VCENC_INTRA_FRAME) ? 0x26u : 0x02u;
        slice_nal[5] = 0x01u;
    } else {
        slice_nal[4] = (eff_ct == DIJUN_VCENC_INTRA_FRAME) ? 0x65u : 0x41u;
    }
    uint32_t ssz = (uint32_t)sizeof(slice_nal);
    memcpy(va, slice_nal, ssz);
    memset(out_ptr, 0, 64u);
    memcpy((uint8_t *)out_ptr + 0x00u, &eff_ct, 4u);
    memcpy((uint8_t *)out_ptr + 0x04u, &ssz, 4u);
    return 1;
}

static int32_t mock_vcenc_strm_end(void *inst, void *in_ptr, void *out_ptr)
{
    if (!inst || !in_ptr || !out_ptr) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -1;
    }
    struct mock_vcenc_inst *vi = (struct mock_vcenc_inst *)inst;
    if (!pthread_equal(vi->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    /* VCEncStrmEnd @ 0x87484..0x874d4 writes EOS NAL into pOutBuf(+0x40) */
    uint8_t *eos_va = NULL;
    uint32_t eos_cap = 0u;
    memcpy(&eos_va, (const uint8_t *)in_ptr + 0x40u, sizeof(void *));
    memcpy(&eos_cap, (const uint8_t *)in_ptr + 0x60u, 4u);
    if (!eos_va || eos_cap < 16u) {
        __atomic_fetch_add(&g_venc_bug_violations, 1u, __ATOMIC_RELAXED);
        return -2;
    }
    static const uint8_t k_eos_nal[5] = { 0x00u, 0x00u, 0x00u, 0x01u, 0x0Au };
    memcpy(eos_va, k_eos_nal, sizeof(k_eos_nal));
    memset(out_ptr, 0, 32u);
    uint32_t eos_sz = 5u;
    memcpy((uint8_t *)out_ptr + 0x04u, &eos_sz, 4u);
    return 0;
}

/* Mock VC8000D */
struct mock_dwl_inst {
    pthread_t owner_tid;
    uint32_t  client_type;
};

struct mock_dec_buf_item {
    int                         in_use;
    int                         in_use_by_pic;
    struct dijun_dwl_linear_mem desc;
};

struct mock_dec_ready_pic {
    int      valid;
    uint32_t pic_id;
    uint32_t disp_order;
    uint32_t is_idr;
    uint32_t w;
    uint32_t h;
    uint32_t stride_y;
    uint32_t stride_uv;
    uint64_t luma_ba;
    void    *luma_va;
    void    *chroma_va;
};

struct mock_vcdec_inst {
    struct mock_dwl_inst *dwl;
    pthread_t owner_tid;
    uint32_t  vc_codec;
    uint32_t  seq_w;
    uint32_t  seq_h;
    int       hdrs_reported;
    int       info_set;
    uint32_t  pp_tiled;
    uint32_t  pp_tiled_mode;
    uint32_t  pp_cr_first;
    uint32_t  pp_ystride;
    uint32_t  pp_cstride;
    uint32_t  pp_out_p010;
    uint32_t  pp_comp;

    struct mock_dec_buf_item iq[DIJUN_VPU_MAX_EXT_OUT_BUFS];
    uint32_t iq_cnt;

    struct mock_dec_ready_pic ready[16];
    uint32_t ready_cnt;
    uint32_t reorder_hold_target;
};

static uint8_t g_mock_dec_features[DIJUN_DEC_FEAT_BYTES];
static pthread_once_t g_feat_once = PTHREAD_ONCE_INIT;

static void init_mock_dec_features(void)
{
    memset(g_mock_dec_features, 0, sizeof(g_mock_dec_features));
    uint32_t u1 = 1u, max_w = 8192u, max_h = 4320u;
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_HEVC, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_HEVC_MAIN10, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_VP9, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_VP9_PROFILE2, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_H264, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_H264_HIGH10, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_AV1, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_AV1_MAX_W, &max_w, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_AV1_MAX_H, &max_h, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_HEVC_MAX_W, &max_w, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_HEVC_MAX_H, &max_h, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_VP9_MAX_W, &max_w, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_VP9_MAX_H, &max_h, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_H264_MAX_W, &max_w, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_H264_MAX_H, &max_h, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_ADDR64, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_RFC, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_FMT_P010, &u1, 4u);
    memcpy(g_mock_dec_features + DIJUN_DEC_FEAT_OFF_PP0_COMP, &u1, 4u);
}

static int mock_vcdec_cores(void) { return 2; }

static void *mock_dwl_init(const void *param)
{
    if (__atomic_load_n(&g_force_hw_vdec_fail, __ATOMIC_ACQUIRE)) return NULL;
    (void)mock_check_thread_dmabuf_attached();
    if (!param) return NULL;
    struct mock_dwl_inst *d = (struct mock_dwl_inst *)calloc(1u, sizeof(*d));
    if (!d) return NULL;
    d->owner_tid = pthread_self();
    memcpy(&d->client_type, param, 4u);
    return d;
}

static void mock_release_iq_hw_refs(struct mock_vcdec_inst *di)
{
    pthread_mutex_lock(&g_mock_mu);
    for (uint32_t i = 0u; i < di->iq_cnt; i++) {
        if (!di->iq[i].in_use) continue;
        uint64_t ba = di->iq[i].desc.bus_address;
        for (int k = 0; k < MOCK_MAX_IOVAS; k++) {
            if (g_iovas[k].in_use && g_iovas[k].iova == ba) {
                g_iovas[k].in_hw_input_queue = 0;
            }
        }
    }
    pthread_mutex_unlock(&g_mock_mu);
    memset(di->iq, 0, sizeof(di->iq));
    di->iq_cnt = 0u;
}

static int32_t mock_dwl_release(const void *inst)
{
    if (!inst) return 0;
    const struct mock_dwl_inst *d = (const struct mock_dwl_inst *)inst;
    if (!pthread_equal(d->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    free((void *)(uintptr_t)inst);
    return 0;
}

static uint32_t mock_dwl_read_hw_build_id(const void *inst, uint32_t core_id)
{
    (void)inst; (void)core_id;
    return 0x1fdeu; /* Matches XRING O1 VC8000D DWLReadCoreHwBuildID */
}

static int32_t mock_dwl_get_hw_features(const void *inst, uint32_t client_type, const void **out_feat)
{
    (void)inst; (void)client_type;
    pthread_once(&g_feat_once, init_mock_dec_features);
    if (!out_feat) return -1;
    *out_feat = g_mock_dec_features;
    return 0;
}

static int32_t mock_dwl_malloc_linear(const void *inst, uint32_t size, struct dijun_dwl_linear_mem *info)
{
    (void)mock_check_thread_dmabuf_attached();
    if (!inst || !info || size == 0u) return -1;
    const struct mock_dwl_inst *d = (const struct mock_dwl_inst *)inst;
    if (!pthread_equal(d->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    size_t aligned = (size + 4095u) & ~4095u;
    void *va = calloc(1u, aligned);
    if (!va) return -1;
    info->virtual_address = (uint32_t *)va;
    pthread_mutex_lock(&g_mock_mu);
    info->bus_address = g_next_iova_gen;
    g_next_iova_gen += 0x02000000ULL;
    pthread_mutex_unlock(&g_mock_mu);
    info->size = aligned;
    info->logical_size = size;
    info->dma_buf_fd = 8888;
    return 0;
}

static void mock_dwl_free_linear(const void *inst, struct dijun_dwl_linear_mem *info)
{
    if (!inst || !info) return;
    const struct mock_dwl_inst *d = (const struct mock_dwl_inst *)inst;
    if (!pthread_equal(d->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    free(info->virtual_address);
    memset(info, 0, sizeof(*info));
}

static int32_t mock_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    if (!out_inst || !cfg_ptr) return -1;
    const uint8_t *cfg = (const uint8_t *)cfg_ptr;
    struct mock_dwl_inst *dwl = NULL;
    uint32_t vc_codec = 0u;
    memcpy(&dwl, cfg + 0x00u, sizeof(void *));
    memcpy(&vc_codec, cfg + 0x08u, 4u);
    if (!dwl) return -2;
    if (!pthread_equal(dwl->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)calloc(1u, sizeof(*di));
    if (!di) return -3;
    di->dwl = dwl;
    di->owner_tid = pthread_self();
    di->vc_codec = vc_codec;
    *out_inst = di;
    __atomic_fetch_add(&g_mock_vcdec_init_cnt, 1u, __ATOMIC_RELAXED);
    return 0;
}

static void mock_vcdec_release(void *inst)
{
    if (!inst) return;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!pthread_equal(di->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    mock_release_iq_hw_refs(di);
    free(di);
    __atomic_fetch_add(&g_mock_vcdec_release_cnt, 1u, __ATOMIC_RELAXED);
}

static int32_t mock_vcdec_get_info(void *inst, void *info)
{
    if (!inst || !info) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    memset(info, 0, 0x100u);
    memcpy((uint8_t *)info + 0x18u, &di->seq_w, 4u);
    memcpy((uint8_t *)info + 0x1cu, &di->seq_h, 4u);
    return 0;
}

static int32_t mock_vcdec_set_info(void *inst, const void *cfg_ptr)
{
    if (!inst || !cfg_ptr) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!di->hdrs_reported) {
        fprintf(stderr, "FATAL: mock_vcdec_set_info called without hdrs_reported (codec=%u)\n",
                di->vc_codec);
        abort();
    }
    const uint8_t *sc = (const uint8_t *)cfg_ptr;
    uint32_t pp_en = 0u, sep_pp = 0u, crop_en = 0u;
    memcpy(&pp_en, sc + DIJUN_VCDEC_SET_OFF_PPU0_EN, 4u);
    memcpy(&crop_en, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_EN, 4u);
    memcpy(&di->pp_tiled, sc + DIJUN_VCDEC_SET_OFF_PPU0_TILED_E, 4u);
    memcpy(&di->pp_tiled_mode, sc + DIJUN_VCDEC_SET_OFF_PPU0_TILED_MODE, 4u);
    memcpy(&di->pp_cr_first, sc + DIJUN_VCDEC_SET_OFF_PPU0_CR1ST, 4u);
    memcpy(&di->pp_ystride, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
    memcpy(&di->pp_cstride, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
    memcpy(&di->pp_out_p010, sc + DIJUN_VCDEC_SET_OFF_PPU0_OUT_P010, 4u);
    memcpy(&di->pp_comp, sc + DIJUN_VCDEC_SET_OFF_PPU0_COMP, 4u);
    memcpy(&sep_pp, sc + DIJUN_VCDEC_SET_OFF_SEP_PP, 4u);
    if (pp_en != 1u || sep_pp != 1u) return -2;
    /* Mirror OS4 libvpudec.so::CheckPpUnitConfig @ 0x666ec..0x667c8 */
    if (di->pp_comp != 0u) {
        if (di->pp_tiled != 1u || crop_en != 0u ||
            (di->pp_tiled_mode != DIJUN_PP_TILED_16X16 && di->pp_tiled_mode != DIJUN_PP_TILED_32X8) ||
            di->pp_ystride != 0u || di->pp_cstride != 0u) {
            return -1;
        }
        if ((di->seq_w & 7u) != 0u || (di->seq_h & 7u) != 0u) {
            return -1;
        }
    } else if (di->pp_tiled != 0u && di->pp_tiled != 1u) {
        return -1;
    }
    di->info_set = 1;
    return 0;
}

static int32_t mock_vcdec_set_out_buf_info(void *inst, struct dijun_dwl_linear_mem *buf, const void *fmt_info)
{
    (void)fmt_info;
    return (inst && buf) ? 0 : -1;
}

static int32_t mock_vcdec_get_buf_info(void *inst, void *buf_info)
{
    if (!inst || !buf_info) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    /* Simulates OS4 libvpudec.so VCDecGetBufferInfo -> InputQueueReset on reconfig! */
    if (di->iq_cnt > 0u) {
        mock_release_iq_hw_refs(di);
        __atomic_fetch_add(&g_iq_reset_calls, 1u, __ATOMIC_RELAXED);
    }
    uint32_t bpp = di->pp_out_p010 ? 2u : 1u;
    uint32_t sb = di->pp_ystride ? di->pp_ystride : (((di->seq_w * bpp) + 63u) & ~63u);
    int pad64 = __atomic_load_n(&g_mock_hdrs_coded_h_pad64, __ATOMIC_ACQUIRE);
    uint32_t sh = (pad64 && di->vc_codec != DIJUN_VCDEC_CODEC_H264)
                      ? ((di->seq_h + 63u) & ~63u)
                      : ((di->seq_h + 15u) & ~15u);
    uint64_t next_sz = (uint64_t)sb * (uint64_t)sh * 3ULL / 2ULL;
    uint64_t ov_sz = __atomic_load_n(&g_mock_hdrs_override_min_sz, __ATOMIC_ACQUIRE);
    if (ov_sz > 0u) next_sz = ov_sz;
    uint32_t buf_num = 4u;
    uint32_t ov_bn = __atomic_load_n(&g_mock_hdrs_override_buf_num, __ATOMIC_ACQUIRE);
    if (ov_bn > 0u) buf_num = ov_bn;
    uint32_t buf_added = di->iq_cnt;
    /* R2-Bug #1 permanent ASan+UBSan regression trap:
     * Mirror OS4 libvpudec.so::{Hevc,H264,Av1}DecGetBufferInfo exact 0x3f0 B (1008 B) clear! */
    memset(buf_info, 0, 0x3f0u);
    memcpy((uint8_t *)buf_info + 0x00u, &next_sz, 8u);
    memcpy((uint8_t *)buf_info + 0x08u, &buf_num, 4u);
    memcpy((uint8_t *)buf_info + 0x0cu, &buf_added, 4u);
    return 0;
}

static int32_t mock_vcdec_add_buffer(void *inst, struct dijun_dwl_linear_mem *buf)
{
    if (!inst || !buf) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!pthread_equal(di->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    /* SwCheckBufferValid @ 0x5ed70: virtual_address MAY be NULL; check bus_address >= 0x40 & 16B-aligned! */
    if (buf->bus_address < 0x40u || (buf->bus_address & 0xfu) != 0u || buf->size == 0u) {
        return -2;
    }
    if (di->iq_cnt >= DIJUN_VPU_MAX_EXT_OUT_BUFS) return -3;

    /* If external DMA-BUF (va == NULL), mark in_hw_input_queue = 1 in Mock SMMU! */
    if (buf->virtual_address == NULL) {
        int found_iova = 0;
        pthread_mutex_lock(&g_mock_mu);
        for (int k = 0; k < MOCK_MAX_IOVAS; k++) {
            if (g_iovas[k].in_use && g_iovas[k].iova == buf->bus_address &&
                g_iovas[k].flag == DIJUN_VPU_MEMMAP_FLAG_DEC) {
                g_iovas[k].in_hw_input_queue = 1;
                found_iova = 1;
                break;
            }
        }
        pthread_mutex_unlock(&g_mock_mu);
        if (!found_iova) return -4;
    }

    di->iq[di->iq_cnt].in_use = 1;
    di->iq[di->iq_cnt].in_use_by_pic = 0;
    di->iq[di->iq_cnt].desc = *buf;
    di->iq_cnt++;
    /* R5-Bug #3 permanent silicon-accurate guard mirroring OS4 libvpudec.so:
     * Vp9DecAddBuffer @ 0xf3e1c..0xf3e2c & Av1DecAddBuffer return DEC_WAITING_FOR_BUFFER (12)
     * whenever added buffer count < min_buffer_num (8 ref slots + 1 = 9)! */
    if ((di->vc_codec == DIJUN_VCDEC_CODEC_VP9 || di->vc_codec == DIJUN_VCDEC_CODEC_AV1) &&
        di->iq_cnt < 9u) {
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }
    return 0;
}

/* Strict AV1 Section 5 raw OBU & sequence_header_obu trailing_one_bit validator
 * mirroring libvpudec.so::Av1DecodeObuHeaders + av1dec_check_trailing_bits @ 0x89d30. */
static int validate_av1_obu_strict(const uint8_t *bs, size_t len,
                                   uint32_t *out_w, uint32_t *out_h, uint32_t *out_bd)
{
    if (!bs || len < 4u) return -1;
    size_t pos = 0u;
    int seen_seq = 0;
    int seen_keyframe = 0;
    uint32_t parsed_w = 0u, parsed_h = 0u, parsed_bd = 8u;

    while (pos < len) {
        uint8_t hdr = bs[pos];
        if ((hdr & 0x80u) != 0u || (hdr & 0x01u) != 0u) return -2; /* forbidden/reserved must be 0 */
        uint32_t obu_type = (hdr >> 3) & 0x0fu;
        uint32_t has_ext = (hdr >> 2) & 0x01u;
        uint32_t has_sz = (hdr >> 1) & 0x01u;
        size_t hlen = 1u + (has_ext ? 1u : 0u);
        if (pos + hlen > len) return -3;

        uint64_t obu_sz = 0u;
        if (has_sz) {
            size_t lb = 0u;
            int done = 0;
            for (; lb < 8u && pos + hlen + lb < len; lb++) {
                uint8_t b = bs[pos + hlen + lb];
                obu_sz |= ((uint64_t)(b & 0x7fu)) << (lb * 7u);
                if ((b & 0x80u) == 0u) { lb++; done = 1; break; }
            }
            if (!done) return -4;
            hlen += lb;
        } else {
            obu_sz = (uint64_t)(len - (pos + hlen));
        }
        if (obu_sz > (uint64_t)(len - (pos + hlen))) return -5;
        const uint8_t *pl = bs + pos + hlen;

        if (obu_type == 1u) { /* OBU_SEQUENCE_HEADER */
            if (obu_sz < 4u) return -6;
            struct dijun_br br = { pl, (size_t)obu_sz, 0u, 0 };
            uint32_t seq_profile = br_get_bits(&br, 3);
            uint32_t still_pic = br_get_bit(&br);
            uint32_t reduced_still = br_get_bit(&br);
            (void)still_pic;
            if (seq_profile > 2u) return -7;
            if (reduced_still) {
                (void)br_get_bits(&br, 5);
            } else {
                uint32_t timing_present = br_get_bit(&br);
                if (timing_present) return -8;
                uint32_t init_disp = br_get_bit(&br);
                uint32_t op_cnt_m1 = br_get_bits(&br, 5);
                for (uint32_t i = 0u; i <= op_cnt_m1; i++) {
                    (void)br_get_bits(&br, 12);
                    uint32_t lvl = br_get_bits(&br, 5);
                    if (lvl > 7u) (void)br_get_bit(&br);
                    if (init_disp) {
                        if (br_get_bit(&br)) (void)br_get_bits(&br, 4);
                    }
                }
            }
            uint32_t fw_bits = br_get_bits(&br, 4) + 1u;
            uint32_t fh_bits = br_get_bits(&br, 4) + 1u;
            uint32_t max_w = br_get_bits(&br, (int)fw_bits) + 1u;
            uint32_t max_h = br_get_bits(&br, (int)fh_bits) + 1u;
            if (!reduced_still) {
                if (br_get_bit(&br)) {
                    (void)br_get_bits(&br, 4);
                    (void)br_get_bits(&br, 3);
                }
            }
            (void)br_get_bit(&br); /* use_128x128_superblock */
            (void)br_get_bit(&br); /* enable_filter_intra */
            (void)br_get_bit(&br); /* enable_intra_edge_filter */
            if (!reduced_still) {
                (void)br_get_bit(&br); /* enable_interintra_compound */
                (void)br_get_bit(&br); /* enable_masked_compound */
                (void)br_get_bit(&br); /* enable_warped_motion */
                (void)br_get_bit(&br); /* enable_dual_filter */
                uint32_t en_oh = br_get_bit(&br);
                if (en_oh) {
                    (void)br_get_bit(&br); /* enable_jnt_comp */
                    (void)br_get_bit(&br); /* enable_ref_frame_mvs */
                }
                uint32_t choose_sc = br_get_bit(&br);
                uint32_t force_sc = choose_sc ? 2u : br_get_bit(&br);
                if (force_sc > 0u) {
                    if (!br_get_bit(&br)) (void)br_get_bit(&br);
                }
                if (en_oh) (void)br_get_bits(&br, 3);
            }
            (void)br_get_bits(&br, 3); /* superres, cdef, restoration */

            /* color_config() per AV1 Section 5.5.2 */
            uint32_t high_bd = br_get_bit(&br);
            uint32_t bd = 8u;
            if (seq_profile == 2u && high_bd) bd = br_get_bit(&br) ? 12u : 10u;
            else if (seq_profile <= 2u) bd = high_bd ? 10u : 8u;
            uint32_t mono = (seq_profile == 1u) ? 0u : br_get_bit(&br);
            uint32_t cp = 2u, tc = 2u, mc = 2u;
            if (br_get_bit(&br)) { /* color_description_present_flag */
                cp = br_get_bits(&br, 8);
                tc = br_get_bits(&br, 8);
                mc = br_get_bits(&br, 8);
            }
            if (mono) {
                (void)br_get_bit(&br); /* color_range */
            } else if (cp == 1u && tc == 13u && mc == 0u) {
                /* sRGB: no extra bits */
            } else {
                (void)br_get_bit(&br); /* color_range */
                uint32_t sub_x = 1u, sub_y = 1u;
                if (seq_profile == 0u) {
                    sub_x = 1u; sub_y = 1u;
                } else if (seq_profile == 1u) {
                    sub_x = 0u; sub_y = 0u;
                } else {
                    if (bd == 12u) {
                        sub_x = br_get_bit(&br);
                        sub_y = sub_x ? br_get_bit(&br) : 0u;
                    } else {
                        sub_x = 1u; sub_y = 0u;
                    }
                }
                if (sub_x && sub_y) (void)br_get_bits(&br, 2); /* chroma_sample_position */
            }
            if (!mono) (void)br_get_bit(&br); /* separate_uv_delta_q */
            (void)br_get_bit(&br); /* film_grain_params_present */

            /* AV1 Section 5.3.4 trailing_bits(): MUST have trailing_one_bit == 1,
             * followed strictly by zero bits up to exact end of OBU payload! */
            size_t cur_bit = br.byte_pos * 8u + (size_t)br.bit_pos;
            if (cur_bit >= (size_t)obu_sz * 8u) return -9;
            uint32_t trailing_one = br_get_bit(&br);
            if (trailing_one != 1u) return -10;
            size_t after_one = br.byte_pos * 8u + (size_t)br.bit_pos;
            size_t rem_bits = ((size_t)obu_sz * 8u) - after_one;
            if (rem_bits >= 8u) return -11; /* Extra unused trailing bytes */
            for (size_t z = 0u; z < rem_bits; z++) {
                if (br_get_bit(&br) != 0u) return -12;
            }
            if (br.byte_pos != (size_t)obu_sz || br.bit_pos != 0) return -13;
            seen_seq = 1;
            parsed_w = max_w;
            parsed_h = max_h;
            parsed_bd = bd;
        } else if (obu_type == 6u) { /* OBU_FRAME */
            if (obu_sz < 16u) return -14;
            if ((pl[0] & 0x80u) == 0u && ((pl[0] >> 5) & 0x03u) == 0u) {
                seen_keyframe = 1;
            }
        }
        pos += hlen + (size_t)obu_sz;
        if (!has_sz) break;
    }

    if (pos != len || !seen_seq || !seen_keyframe || parsed_w < 16u || parsed_h < 16u) {
        return -15;
    }
    if (out_w) *out_w = parsed_w;
    if (out_h) *out_h = parsed_h;
    if (out_bd) *out_bd = parsed_bd;
    return 0;
}

/* Mock DMA write: writes high-variance decoded pixels directly to SMMU IOVA backing fd or internal DPB VA */
static int mock_dma_write_decoded_surface(const struct mock_vcdec_inst *di,
                                          struct mock_dec_buf_item *slot,
                                          uint32_t w, uint32_t h, uint32_t seed,
                                          uint32_t *out_sy, uint32_t *out_suv,
                                          void **out_y_va, void **out_uv_va)
{
    uint32_t bpp = di->pp_out_p010 ? 2u : 1u;
    uint32_t sy = (di->pp_ystride >= w * bpp) ? di->pp_ystride : (((w * bpp) + 63u) & ~63u);
    uint32_t suv = (di->pp_cstride >= w * bpp) ? di->pp_cstride : sy;
    *out_sy = sy;
    *out_suv = suv;

    uint8_t *dst = (uint8_t *)slot->desc.virtual_address;
    void *ext_map = NULL;
    size_t ext_sz = 0u;
    if (!dst) {
        int dmabuf_fd = -1;
        size_t off = 0u;
        if (mock_lookup_iova_fd(slot->desc.bus_address, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                &dmabuf_fd, &off, &ext_sz) != 0 || dmabuf_fd < 0) {
            return -1;
        }
        ext_map = mmap(NULL, ext_sz, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0);
        if (ext_map == MAP_FAILED) return -1;
        dst = (uint8_t *)ext_map + off;
    }

    uint32_t fill_h = (h > 64u) ? 64u : h; /* Fast high-variance fill even for 8K */
    if (h <= 1080u) fill_h = h;

    if (di->pp_out_p010) {
        for (uint32_t y = 0u; y < h; y++) {
            uint16_t *row = (uint16_t *)(void *)(dst + (size_t)y * sy);
            uint32_t py = y % fill_h;
            for (uint32_t x = 0u; x < w; x++) {
                uint16_t c10 = (uint16_t)(80u + (((x * 13u + py * 19u + seed * 37u)) & 0x37fu));
                row[x] = (uint16_t)(c10 << 6);
            }
        }
        uint8_t *uv = dst + (size_t)sy * h;
        for (uint32_t y = 0u; y < (h + 1u) / 2u; y++) {
            uint16_t *row = (uint16_t *)(void *)(uv + (size_t)y * suv);
            for (uint32_t x = 0u; x + 1u < w; x += 2u) {
                row[x]      = (uint16_t)(440u << 6);
                row[x + 1u] = (uint16_t)(560u << 6);
            }
        }
    } else {
        for (uint32_t y = 0u; y < h; y++) {
            uint8_t *row = dst + (size_t)y * sy;
            if (y < fill_h) {
                for (uint32_t x = 0u; x < w; x++) {
                    row[x] = (uint8_t)(24u + ((x * 11u + y * 17u + seed * 29u) % 210u));
                }
            } else {
                memcpy(row, dst + (size_t)(y % fill_h) * sy, w);
            }
        }
        uint8_t *uv = dst + (size_t)sy * h;
        for (uint32_t y = 0u; y < (h + 1u) / 2u; y++) {
            uint8_t *row = uv + (size_t)y * suv;
            for (uint32_t x = 0u; x + 1u < w; x += 2u) {
                row[x]      = di->pp_cr_first ? 148u : 108u;
                row[x + 1u] = di->pp_cr_first ? 108u : 148u;
            }
        }
    }

    if (ext_map) {
        munmap(ext_map, ext_sz);
        *out_y_va = NULL;
        *out_uv_va = NULL;
    } else {
        *out_y_va = dst;
        *out_uv_va = dst + (size_t)sy * h;
    }
    return 0;
}

static void parse_mock_stream_geometry(struct mock_vcdec_inst *di, const uint8_t *bs, size_t len,
                                       uint32_t *out_w, uint32_t *out_h,
                                       int *out_has_b_reorder, uint32_t *out_disp_ord)
{
    *out_w = di->seq_w ? di->seq_w : 256u;
    *out_h = di->seq_h ? di->seq_h : 144u;
    *out_has_b_reorder = 0;
    *out_disp_ord = 0u;

    /* Optional explicit B-frame reorder / 8K test marker in synthetic AU: `'D' 'J' 'V' '2' ...` */
    for (size_t i = 0u; i + 10u < len; i++) {
        if (bs[i] == 'D' && bs[i + 1u] == 'J' && bs[i + 2u] == 'V' && bs[i + 3u] == '2') {
            uint32_t mw = ((uint32_t)bs[i + 4u] << 8) | bs[i + 5u];
            uint32_t mh = ((uint32_t)bs[i + 6u] << 8) | bs[i + 7u];
            if (mw >= 16u && mh >= 16u) { *out_w = mw; *out_h = mh; }
            if (bs[i + 8u] == 1u) {
                *out_has_b_reorder = 1;
                *out_disp_ord = bs[i + 9u];
                di->reorder_hold_target = bs[i + 10u];
            }
            return;
        }
    }

    struct dijun_vpu_bs_scan_info sc;
    uint32_t dij_c = DIJUN_VPU_CODEC_AVC;
    if (di->vc_codec == DIJUN_VCDEC_CODEC_HEVC) dij_c = DIJUN_VPU_CODEC_HEVC;
    else if (di->vc_codec == DIJUN_VCDEC_CODEC_VP9) dij_c = DIJUN_VPU_CODEC_VP9;
    else if (di->vc_codec == DIJUN_VCDEC_CODEC_AV1) dij_c = DIJUN_VPU_CODEC_AV1;

    dijun_vpu_scan_bitstream(dij_c, bs, len, &sc);
    if (sc.parsed_w >= 16u && sc.parsed_h >= 16u) {
        *out_w = sc.parsed_w;
        *out_h = sc.parsed_h;
        return;
    }
    if (dij_c == DIJUN_VPU_CODEC_AVC || dij_c == DIJUN_VPU_CODEC_HEVC) {
        struct dijun_vpu_sw_dec_ctx sw;
        memset(&sw, 0, sizeof(sw));
        uint32_t pw = *out_w, ph = *out_h;
        size_t wr = 0u;
        int ho = 0;
        (void)dijun_sw_decode_annexb_ctx(&sw, dij_c, bs, len, pw, ph,
                                         DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw, &ph, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        if (pw >= 16u && ph >= 16u) { *out_w = pw; *out_h = ph; }
    }
}

static int32_t mock_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    if (!inst || !out_ptr || !in_ptr) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!pthread_equal(di->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }

    const uint8_t *din = (const uint8_t *)in_ptr;
    uint8_t *dout = (uint8_t *)out_ptr;
    uint32_t pic_id = 0u, dlen = 0u;
    const uint8_t *cur_va = NULL;
    uint64_t cur_ba = 0u;
    memcpy(&pic_id, din + 0x00u, 4u);
    memcpy(&cur_va, din + 0x10u, sizeof(void *));
    memcpy(&dlen, din + 0x18u, 4u);
    memcpy(&cur_ba, din + 0x20u, 8u);
    if (!cur_va || dlen == 0u) return -2;
    if (di->vc_codec == DIJUN_VCDEC_CODEC_AV1) {
        uint32_t av1_frame_len = 0u;
        memcpy(&av1_frame_len, din + 0x154u, 4u);
        if (av1_frame_len == 0u || av1_frame_len > 0x3fffffffu) return -1;
    }

    /* R5-Bug #2 permanent silicon-accurate guard mirroring Av1DecodeObuHeaders @ 0x89d70:
     * reject malformed AV1 OBU bitstreams (e.g. bad trailing_one_bit) with -5! */
    if (di->vc_codec == DIJUN_VCDEC_CODEC_AV1 &&
        validate_av1_obu_strict(cur_va, dlen, NULL, NULL, NULL) != 0) {
        return -5;
    }

    if (!di->hdrs_reported &&
        __atomic_load_n(&g_mock_require_param_on_fresh_inst, __ATOMIC_ACQUIRE) &&
        (di->vc_codec == DIJUN_VCDEC_CODEC_HEVC || di->vc_codec == DIJUN_VCDEC_CODEC_H264)) {
        struct dijun_vpu_bs_scan_info fsc;
        uint32_t dij_c = (di->vc_codec == DIJUN_VCDEC_CODEC_HEVC) ? DIJUN_VPU_CODEC_HEVC : DIJUN_VPU_CODEC_AVC;
        dijun_vpu_scan_bitstream(dij_c, cur_va, dlen, &fsc);
        if (!fsc.has_param) return -5;
    }

    uint32_t pw = 0u, ph = 0u, disp_ord = pic_id;
    int has_reorder = 0;
    parse_mock_stream_geometry(di, cur_va, dlen, &pw, &ph, &has_reorder, &disp_ord);

    if (!di->hdrs_reported) {
        di->seq_w = pw;
        di->seq_h = ph;
        di->hdrs_reported = 1;
        memcpy(dout + 0x00u, &cur_va, sizeof(void *));
        memcpy(dout + 0x08u, &cur_ba, 8u);
        memcpy(dout + 0x10u, &dlen, 4u);
        return DIJUN_VCDEC_HDRS_RDY;
    }

    if (pw != di->seq_w || ph != di->seq_h) {
        di->seq_w = pw;
        di->seq_h = ph;
        di->info_set = 0;
        memcpy(dout + 0x00u, &cur_va, sizeof(void *));
        memcpy(dout + 0x08u, &cur_ba, 8u);
        memcpy(dout + 0x10u, &dlen, 4u);
        return DIJUN_VCDEC_RESOLUTION_CHANGED;
    }

    if (!di->info_set) return -3;

    /* W48-P2 fault-injection hooks for runtime negative vcdec_decode (e.g. dret=-99) */
    int32_t inj_all = __atomic_load_n(&g_mock_inject_dec_err_all, __ATOMIC_ACQUIRE);
    if (inj_all < 0) return inj_all;
    int32_t inj_ext = __atomic_load_n(&g_mock_inject_dec_err_ext, __ATOMIC_ACQUIRE);
    if (inj_ext < 0 && di->iq_cnt > 0u && di->iq[0].desc.virtual_address == NULL) {
        return inj_ext;
    }

    /* R5-Bug #3 permanent silicon-accurate guard mirroring Vp9DecDecode/Av1DecDecode:
     * refuse to decode until >= 9 reference+output buffers have been added! */
    if ((di->vc_codec == DIJUN_VCDEC_CODEC_VP9 || di->vc_codec == DIJUN_VCDEC_CODEC_AV1) &&
        di->iq_cnt < 9u) {
        memcpy(dout + 0x00u, &cur_va, sizeof(void *));
        memcpy(dout + 0x08u, &cur_ba, 8u);
        memcpy(dout + 0x10u, &dlen, 4u);
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }

    struct mock_dec_buf_item *free_sl = NULL;
    for (uint32_t i = 0u; i < di->iq_cnt; i++) {
        if (di->iq[i].in_use && !di->iq[i].in_use_by_pic) {
            free_sl = &di->iq[i];
            break;
        }
    }
    if (!free_sl) {
        memcpy(dout + 0x00u, &cur_va, sizeof(void *));
        memcpy(dout + 0x08u, &cur_ba, 8u);
        memcpy(dout + 0x10u, &dlen, 4u);
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }

    uint32_t delay_us = __atomic_load_n(&g_sim_hw_delay_us, __ATOMIC_RELAXED);
    if (delay_us > 0u) {
        __atomic_fetch_add(&g_active_vdec_hw, 1u, __ATOMIC_ACQ_REL);
        for (int slp = 0; slp < 4; slp++) {
            uint32_t venc_now = __atomic_load_n(&g_active_venc_hw, __ATOMIC_ACQUIRE);
            __atomic_fetch_add(&g_vdec_samples, 1u, __ATOMIC_RELAXED);
            if (venc_now > 0u) {
                __atomic_fetch_add(&g_vdec_with_venc_overlap_samples, 1u, __ATOMIC_RELAXED);
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)(delay_us * 250u) };
            nanosleep(&ts, NULL);
        }
        __atomic_fetch_sub(&g_active_vdec_hw, 1u, __ATOMIC_ACQ_REL);
    }

    uint32_t sy = 0u, suv = 0u;
    void *y_va = NULL, *uv_va = NULL;
    uint32_t out_pic_h = di->seq_h;
    if (__atomic_load_n(&g_mock_hdrs_coded_h_pad64, __ATOMIC_ACQUIRE) &&
        di->vc_codec != DIJUN_VCDEC_CODEC_H264 &&
        free_sl->desc.virtual_address != NULL) {
        out_pic_h = (di->seq_h + 63u) & ~63u;
    }
    if (mock_dma_write_decoded_surface(di, free_sl, di->seq_w, out_pic_h,
                                       has_reorder ? disp_ord : pic_id,
                                       &sy, &suv, &y_va, &uv_va) != 0) {
        return -4;
    }
    free_sl->in_use_by_pic = 1;

    if (di->ready_cnt < 16u) {
        struct dijun_vpu_bs_scan_info idr_sc;
        uint32_t dij_c_idr = DIJUN_VPU_CODEC_AVC;
        if (di->vc_codec == DIJUN_VCDEC_CODEC_HEVC) dij_c_idr = DIJUN_VPU_CODEC_HEVC;
        else if (di->vc_codec == DIJUN_VCDEC_CODEC_VP9) dij_c_idr = DIJUN_VPU_CODEC_VP9;
        else if (di->vc_codec == DIJUN_VCDEC_CODEC_AV1) dij_c_idr = DIJUN_VPU_CODEC_AV1;
        dijun_vpu_scan_bitstream(dij_c_idr, cur_va, dlen, &idr_sc);

        struct mock_dec_ready_pic rp;
        memset(&rp, 0, sizeof(rp));
        rp.valid = 1;
        rp.pic_id = pic_id;
        rp.disp_order = has_reorder ? disp_ord : pic_id;
        rp.is_idr = idr_sc.has_idr ? 1u : 0u;
        rp.w = di->seq_w;
        rp.h = out_pic_h;
        rp.stride_y = sy;
        rp.stride_uv = suv;
        rp.luma_ba = free_sl->desc.bus_address;
        rp.luma_va = y_va;
        rp.chroma_va = uv_va;

        /* Insert sorted by disp_order to accurately model B-frame DPB display reordering! */
        uint32_t ins = di->ready_cnt;
        while (ins > 0u && di->ready[ins - 1u].disp_order > rp.disp_order) {
            di->ready[ins] = di->ready[ins - 1u];
            ins--;
        }
        di->ready[ins] = rp;
        di->ready_cnt++;
    }

    uint32_t zero_left = 0u;
    const uint8_t *end_va = cur_va + dlen;
    uint64_t end_ba = cur_ba + dlen;
    memcpy(dout + 0x00u, &end_va, sizeof(void *));
    memcpy(dout + 0x08u, &end_ba, 8u);
    memcpy(dout + 0x10u, &zero_left, 4u);
    return DIJUN_VCDEC_PIC_DECODED;
}

static int32_t mock_vcdec_next_picture(void *inst, void *pic_ptr, uint32_t end_of_stream)
{
    if (!inst || !pic_ptr) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (di->ready_cnt == 0u) return end_of_stream ? DIJUN_VCDEC_END_OF_STREAM : DIJUN_VCDEC_OK;

    if (!end_of_stream && di->reorder_hold_target > 0u &&
        di->ready_cnt < di->reorder_hold_target) {
        return DIJUN_VCDEC_OK;
    }
    di->reorder_hold_target = 0u;

    struct mock_dec_ready_pic rp = di->ready[0];
    memmove(&di->ready[0], &di->ready[1], (di->ready_cnt - 1u) * sizeof(rp));
    di->ready_cnt--;

    uint8_t *p = (uint8_t *)pic_ptr;
    memset(p, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
    uint32_t zero = 0u;
    uint32_t coding_type = rp.is_idr ? 0u : 1u;
    uint64_t chroma_ba = rp.luma_ba + (uint64_t)rp.stride_y * (uint64_t)rp.h;
    memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &rp.w, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &rp.h, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &zero, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &rp.w, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &zero, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &rp.h, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_VA, &rp.luma_va, sizeof(void *));
    memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, &rp.luma_ba, 8u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, &rp.chroma_va, sizeof(void *));
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &chroma_ba, 8u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_ID, &rp.pic_id, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_CODING_TYPE, &coding_type, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_IS_IDR, &rp.is_idr, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &rp.w, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &rp.h, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE, &rp.stride_y, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, &rp.stride_uv, 4u);
    return DIJUN_VCDEC_PIC_RDY;
}

static int32_t mock_vcdec_pic_consumed(void *inst, void *pic_ptr)
{
    if (!inst || !pic_ptr) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!pthread_equal(di->owner_tid, pthread_self())) {
        __atomic_fetch_add(&g_affinity_violations, 1u, __ATOMIC_RELAXED);
    }
    uint64_t luma_ba = 0u;
    memcpy(&luma_ba, (const uint8_t *)pic_ptr + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
    for (uint32_t i = 0u; i < di->iq_cnt; i++) {
        if (di->iq[i].in_use && di->iq[i].desc.bus_address == luma_ba) {
            di->iq[i].in_use_by_pic = 0;
            break;
        }
    }
    return 0;
}

static int32_t mock_vcdec_abort(void *inst)
{
    if (!inst) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    di->ready_cnt = 0u;
    for (uint32_t i = 0u; i < di->iq_cnt; i++) di->iq[i].in_use_by_pic = 0;
    return 0;
}

static int32_t mock_vcdec_abort_after(void *inst)
{
    if (!inst) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    mock_release_iq_hw_refs(di);
    if (di->vc_codec == DIJUN_VCDEC_CODEC_HEVC) {
        di->hdrs_reported = 0;
        di->info_set = 0;
    }
    return 0;
}
static int32_t mock_vcdec_end_of_stream(void *inst) { return inst ? 0 : -1; }

static void fill_mock_ops(struct dijun_vpu_sys_ops *sops, struct dijun_vpu_hw_ops *hops)
{
    memset(sops, 0, sizeof(*sops));
    sops->open_fn = mock_sys_open;
    sops->ioctl_fn = mock_sys_ioctl;
    sops->close_fn = mock_sys_close;

    memset(hops, 0, sizeof(*hops));
    hops->dmabuf_init = mock_dmabuf_init;
    hops->dmabuf_exit = mock_dmabuf_exit;

    hops->vcenc_get_client_type = mock_vcenc_get_client_type;
    hops->enc_asic_get_hw_id = mock_enc_asic_get_hw_id;
    hops->enc_asic_get_cfg = mock_enc_asic_get_cfg;
    hops->vcenc_get_max_width = mock_vcenc_get_max_width;
    hops->ewl_init = mock_ewl_init;
    hops->ewl_release = mock_ewl_release;
    hops->ewl_malloc_linear = mock_ewl_malloc_linear;
    hops->ewl_free_linear = mock_ewl_free_linear;
    hops->init_gop_configs = mock_init_gop_configs;
    hops->vcenc_init = mock_vcenc_init;
    hops->vcenc_release = mock_vcenc_release;
    hops->vcenc_get_coding = mock_vcenc_get_coding;
    hops->vcenc_set_coding = mock_vcenc_set_coding;
    hops->vcenc_get_rc = mock_vcenc_get_rc;
    hops->vcenc_set_rc = mock_vcenc_set_rc;
    hops->vcenc_get_preproc = mock_vcenc_get_preproc;
    hops->vcenc_set_preproc = mock_vcenc_set_preproc;
    hops->vcenc_strm_start = mock_vcenc_strm_start;
    hops->vcenc_strm_encode = mock_vcenc_strm_encode;
    hops->vcenc_strm_end = mock_vcenc_strm_end;

    hops->vcdec_cores = mock_vcdec_cores;
    hops->dwl_init = mock_dwl_init;
    hops->dwl_release = mock_dwl_release;
    hops->dwl_read_hw_build_id = mock_dwl_read_hw_build_id;
    hops->dwl_get_hw_features = mock_dwl_get_hw_features;
    hops->dwl_malloc_linear = mock_dwl_malloc_linear;
    hops->dwl_free_linear = mock_dwl_free_linear;
    hops->vcdec_init = mock_vcdec_init;
    hops->vcdec_release = mock_vcdec_release;
    hops->vcdec_decode = mock_vcdec_decode;
    hops->vcdec_get_info = mock_vcdec_get_info;
    hops->vcdec_set_info = mock_vcdec_set_info;
    hops->vcdec_set_out_buf_info = mock_vcdec_set_out_buf_info;
    hops->vcdec_get_buf_info = mock_vcdec_get_buf_info;
    hops->vcdec_add_buffer = mock_vcdec_add_buffer;
    hops->vcdec_next_picture = mock_vcdec_next_picture;
    hops->vcdec_pic_consumed = mock_vcdec_pic_consumed;
    hops->vcdec_abort = mock_vcdec_abort;
    hops->vcdec_abort_after = mock_vcdec_abort_after;
    hops->vcdec_end_of_stream = mock_vcdec_end_of_stream;
}

/* ---- Embedded Live Unix Socket Test Server ---- */

struct live_srv_handle {
    struct dijun_vpu_server_state srv;
    char          sock_path[128];
    int           lfd;
    int           stop;
    uint32_t      active_cli_threads;
    pthread_t     accept_tid;
};

struct live_cli_arg {
    struct live_srv_handle *h;
    int cfd;
};

static void *live_cli_main(void *arg)
{
    struct live_cli_arg *ca = (struct live_cli_arg *)arg;
    struct live_srv_handle *h = ca->h;
    int cfd = ca->cfd;
    free(ca);

    while (!__atomic_load_n(&h->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (vpu_dispatch_client_once(&h->srv, cfd) != 0) break;
    }
    (void)vpu_reap_client_sessions(&h->srv, cfd);
    close(cfd);
    __atomic_fetch_sub(&h->active_cli_threads, 1u, __ATOMIC_ACQ_REL);
    return NULL;
}

static void *live_accept_main(void *arg)
{
    struct live_srv_handle *h = (struct live_srv_handle *)arg;
    while (!__atomic_load_n(&h->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { .fd = h->lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        int cfd = accept4(h->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        struct live_cli_arg *ca = (struct live_cli_arg *)malloc(sizeof(*ca));
        assert(ca != NULL);
        ca->h = h;
        ca->cfd = cfd;
        __atomic_fetch_add(&h->active_cli_threads, 1u, __ATOMIC_ACQ_REL);
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, DIJUN_VPU_WORKER_STACK);
        assert(pthread_create(&th, &attr, live_cli_main, ca) == 0);
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

static void start_live_mock_server(struct live_srv_handle *h, const char *sock_path)
{
    memset(h, 0, sizeof(*h));
    snprintf(h->sock_path, sizeof(h->sock_path), "%s", sock_path);
    unlink(sock_path);

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    vpu_server_init_ext(&h->srv, &sops, &hops);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(lfd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    assert(bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 32) == 0);
    h->lfd = lfd;
    assert(pthread_create(&h->accept_tid, NULL, live_accept_main, h) == 0);
}

static void stop_live_mock_server(struct live_srv_handle *h)
{
    __atomic_store_n(&h->stop, 1, __ATOMIC_RELEASE);
    pthread_join(h->accept_tid, NULL);
    close(h->lfd);
    unlink(h->sock_path);
    while (__atomic_load_n(&h->active_cli_threads, __ATOMIC_ACQUIRE) > 0u) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
        nanosleep(&ts, NULL);
    }
    vpu_server_destroy(&h->srv);
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    assert(d != NULL);
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        int f = atoi(de->d_name);
        if (f != dfd) cnt++;
    }
    closedir(d);
    return cnt;
}

/* Negative callback simulating a crashing OS4 symbol inside run_forked_smoke() child */
static int32_t mock_crashing_init_gop_configs(int gop_size, uint8_t *cml, void *gop_cfg,
                                              uint8_t *gop_cfg_offset, int b_frame_qp_delta)
{
    (void)gop_size; (void)cml; (void)gop_cfg; (void)gop_cfg_offset; (void)b_frame_qp_delta;
    int dn = open("/dev/null", O_WRONLY);
    if (dn >= 0) {
        (void)dup2(dn, STDERR_FILENO);
        close(dn);
    }
    (void)kill(getpid(), SIGSEGV);
    return -1;
}

/* ---- Test 1: All 7 BUG-VENC-0..6 Hardware & ABI Checks ---- */

static void test_bug_venc_0_to_6_all_7_checks(const char *sock_path)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);

    /* BUG-VENC-0 + Silicon 0x43421500 & 0x43421102 dual compatibility + backend_desc <=63B check! */
    static const uint32_t k_enc_ids[2] = {
        (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1,    /* 0x43421500 real silicon */
        (uint32_t)DIJUN_VPU_ENC_ASIC_ID_VC8000E_ALT, /* 0x43421102 reference */
    };
    for (size_t ei = 0u; ei < 2u; ei++) {
        __atomic_store_n(&g_mock_enc_hw_ver_id, k_enc_ids[ei], __ATOMIC_RELEASE);
        struct dijun_vpu_probe_resp pr;
        assert(dijun_vpu_probe_hw(&sops, &pr) == 0);
        assert(pr.enc_asic_id == (uint64_t)k_enc_ids[ei]);
        assert(dijun_vpu_is_known_enc_asic_id(pr.enc_asic_id) == 1);
        assert(pr.dec_asic_id == DIJUN_VPU_DEC_ASIC_ID_XRING_O1);

        struct dijun_vpu_hw_ctx pctx;
        struct dijun_vpu_probe_resp_v2 caps;
        assert(dijun_vpu_hw_ctx_init(&pctx, &sops, &hops, NULL, 1) == 0);
        assert(dijun_vpu_hw_probe(&pctx, &caps) == 0);
        assert(pctx.hw_venc_usable == 1 && pctx.hw_vdec_usable == 1);
        assert(caps.enc_caps_mask == (DIJUN_VPU_CAP_ENC_H264 | DIJUN_VPU_CAP_ENC_HEVC |
                                      DIJUN_VPU_CAP_ENC_10BIT_P010 | DIJUN_VPU_CAP_ENC_UFBC_IN |
                                      DIJUN_VPU_CAP_ENC_4K60));
        assert(caps.enc_max_width == 4096u && caps.enc_max_height == 4320u);
        size_t dlen = strlen(caps.base.backend_desc);
        assert(dlen > 0u && dlen <= 63u);
        assert(strstr(caps.base.backend_desc, "hw_vdec=1") != NULL);
        assert(strstr(caps.base.backend_desc, "hw_venc=1") != NULL);
        assert(strstr(caps.base.backend_desc, "zc=1") != NULL);
        assert(strstr(caps.base.backend_desc, "repack=1") != NULL);
        assert(strstr(caps.base.backend_desc, "dpb=34") != NULL);
        assert(strstr(caps.base.backend_desc, "d=43421001") != NULL);
        char exp_e[24];
        snprintf(exp_e, sizeof(exp_e), "e=%08x", k_enc_ids[ei]);
        assert(strstr(caps.base.backend_desc, exp_e) != NULL);
        dijun_vpu_hw_ctx_destroy(&pctx);
    }
    __atomic_store_n(&g_mock_enc_hw_ver_id, (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1, __ATOMIC_RELEASE);

    /* W44-HOTFIX #1 REGRESSION:
     *   (a) Passing NULL x1 to InitGopConfigs MUST crash with SIGSEGV in real-deref mode!
     *   (b) Passing uninitialized cml (+0x5418 == 0 instead of -255) MUST fail (-1)!
     *   (c) Passing dijun_vcenc_init_cml_v2 MUST succeed (0) and mutate +0x5408 to 1! */
    {
        uint8_t pic_b[DIJUN_VCENC_GOP_PIC_CFG_BYTES];
        uint8_t spc_b[DIJUN_VCENC_GOP_SPECIAL_CFG_BYTES];
        uint8_t gblob[DIJUN_VCENC_GOP_BLOB_BYTES];
        memset(pic_b, 0, sizeof(pic_b));
        memset(spc_b, 0, sizeof(spc_b));
        memset(gblob, 0, sizeof(gblob));
        void *pp = pic_b, *ps = spc_b;
        memcpy(gblob + 0x00u, &pp, sizeof(void *));
        memcpy(gblob + 0x10u, &ps, sizeof(void *));

        pid_t cpid = fork();
        assert(cpid >= 0);
        if (cpid == 0) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) {
                (void)dup2(dn, STDERR_FILENO);
                close(dn);
            }
            struct sigaction dsa;
            memset(&dsa, 0, sizeof(dsa));
            dsa.sa_handler = SIG_DFL;
            (void)sigaction(SIGSEGV, &dsa, NULL);
            __atomic_store_n(&g_sim_real_null_deref, 1, __ATOMIC_RELAXED);
            (void)mock_init_gop_configs(1, NULL, gblob, gblob + DIJUN_VCENC_GOP_CFG_OFFSET_OFF, 0);
            _exit(0);
        }
        int cst = 0;
        assert(waitpid(cpid, &cst, 0) == cpid);
        assert((WIFSIGNALED(cst) && WTERMSIG(cst) == SIGSEGV) ||
               (WIFEXITED(cst) && WEXITSTATUS(cst) != 0));

        /* W44-HOTFIX #2 REGRESSION: Verify run_forked_smoke() child SIGSEGV is contained
         * (hw_venc_usable=0, parent survives, and active sock_path is NOT unlinked!) */
        struct dijun_vpu_hw_ops crash_hops = hops;
        crash_hops.init_gop_configs = mock_crashing_init_gop_configs;
        {
            struct dijun_vpu_hw_ctx fctx_bad, fctx_ok;
            assert(access(sock_path, F_OK) == 0);
            assert(dijun_vpu_hw_ctx_init(&fctx_bad, &sops, &crash_hops, NULL, 0) == 0);
            assert(fctx_bad.hw_venc_usable == 0 && fctx_bad.hw_vdec_usable == 1);
            assert(access(sock_path, F_OK) == 0);
            dijun_vpu_hw_ctx_destroy(&fctx_bad);

            assert(dijun_vpu_hw_ctx_init(&fctx_ok, &sops, &hops, NULL, 0) == 0);
            assert(fctx_ok.hw_venc_usable == 1 && fctx_ok.hw_vdec_usable == 1);
            assert(access(sock_path, F_OK) == 0);
            dijun_vpu_hw_ctx_destroy(&fctx_ok);
        }

        uint8_t *bad_cml = (uint8_t *)calloc(1u, DIJUN_VCENC_CML_ALLOC_BYTES);
        assert(bad_cml != NULL);
        uint32_t hw_id = DIJUN_VCENC_DEFAULT_HW_BUILD_ID;
        int32_t neg1 = -1, neg255 = -255;
        memcpy(bad_cml + 0x002cu, &hw_id, 4u);
        memcpy(bad_cml + 0x5388u, &neg1, 4u);
        memcpy(bad_cml + 0x540cu, &neg255, 4u);
        /* Leave +0x5418 == 0 -> LTR check at 0x30cfc MUST reject with -1! */
        assert(mock_init_gop_configs(1, bad_cml, gblob, gblob + DIJUN_VCENC_GOP_CFG_OFFSET_OFF, 0) == -1);

        dijun_vcenc_init_cml_v2(bad_cml, DIJUN_VCENC_CODEC_HEVC, 0x80006200u);
        assert(mock_init_gop_configs(1, bad_cml, gblob, gblob + DIJUN_VCENC_GOP_CFG_OFFSET_OFF, 0) == 0);
        uint32_t mutated_ld = 0u;
        memcpy(&mutated_ld, bad_cml + 0x5408u, 4u);
        assert(mutated_ld == 1u);
        assert(gblob[0x76u] == 1u);
        free(bad_cml);
    }

    /* Negative verification: Mock VC8000E strictly rejects W43's broken flags/offsets,
     * R3-Bug #1 (tile_width/height NULL), and R4 cfg+0x150 non-NULL reEncodeCb! */
    (void)mock_dmabuf_init(1);
    {
        uint8_t bad_cfg[DIJUN_VCENC_CFG_ALLOC_BYTES];
        void *bad_inst = NULL;
        uint64_t prev_viol = g_venc_bug_violations;

        /* (a) W43 broken bBatchMode=1 */
        memset(bad_cfg, 0, sizeof(bad_cfg));
        bad_cfg[0x00u] = 0x02u;
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) < 0);
        assert(g_venc_bug_violations == prev_viol + 1u);

        /* (b) R3-Bug #1: valid cfg except tile_width(+0x130) == NULL -> rejected AND SIGSEGV in real-deref mode */
        uint32_t tw_ok[1] = { 20u }, th_ok[1] = { 15u };
        uint32_t u_one = 1u, u_zero = 0u, u_6 = 6u, u_w = 320u, u_h = 240u, u_fps = 30u, u_h264 = DIJUN_VCENC_CODEC_H264;
        uint32_t sps_88 = DIJUN_VCENC_SPS_DEFAULT_88, sps_8c = DIJUN_VCENC_SPS_DEFAULT_8C;
        uint32_t cu_auto = DIJUN_VCENC_CU_INFO_VER_AUTO;
        uint64_t axi64 = UINT64_MAX;
        uint32_t axi32 = UINT32_MAX;
        void *p_null = NULL;
        uint32_t *p_tw = tw_ok, *p_th = th_ok;

        memset(bad_cfg, 0, sizeof(bad_cfg));
        memcpy(bad_cfg + 0x04u, &u_zero, 4u);
        memcpy(bad_cfg + 0x14u, &u_w, 4u);
        memcpy(bad_cfg + 0x18u, &u_h, 4u);
        memcpy(bad_cfg + 0x1cu, &u_fps, 4u);
        memcpy(bad_cfg + 0x5cu, &u_h264, 4u);
        memcpy(bad_cfg + 0x64u, &u_6, 4u);
        memcpy(bad_cfg + 0x68u, &u_6, 4u);
        memcpy(bad_cfg + 0x6cu, &u_6, 4u);
        memcpy(bad_cfg + 0x88u, &sps_88, 4u);
        memcpy(bad_cfg + 0x8cu, &sps_8c, 4u);
        memcpy(bad_cfg + 0xa0u, &u_one, 4u);
        memcpy(bad_cfg + 0xb4u, &cu_auto, 4u);
        memcpy(bad_cfg + 0xe0u, &axi64, 8u);
        memcpy(bad_cfg + 0xe8u, &axi32, 4u);
        memcpy(bad_cfg + 0xf4u, &u_one, 4u);
        memcpy(bad_cfg + 0xfcu, &u_one, 4u);
        memcpy(bad_cfg + 0x120u, &u_zero, 4u);
        memcpy(bad_cfg + 0x124u, &u_one, 4u);
        memcpy(bad_cfg + 0x128u, &u_one, 4u);
        memcpy(bad_cfg + 0x130u, &p_null, sizeof(void *)); /* NULL tile_width */
        memcpy(bad_cfg + 0x138u, &p_th, sizeof(void *));
        memcpy(bad_cfg + 0x150u, &p_null, sizeof(void *));
        memcpy(bad_cfg + 0x198u, &u_one, 4u);
        memcpy(bad_cfg + 0x19cu, &u_zero, 4u);

        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) < 0);
        assert(g_venc_bug_violations == prev_viol + 2u);

        pid_t tpid = fork();
        assert(tpid >= 0);
        if (tpid == 0) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) {
                (void)dup2(dn, STDERR_FILENO);
                close(dn);
            }
            struct sigaction dsa;
            memset(&dsa, 0, sizeof(dsa));
            dsa.sa_handler = SIG_DFL;
            (void)sigaction(SIGSEGV, &dsa, NULL);
            __atomic_store_n(&g_sim_real_null_deref, 1, __ATOMIC_RELAXED);
            (void)mock_vcenc_init(bad_cfg, &bad_inst, NULL);
            _exit(0);
        }
        int tst = 0;
        assert(waitpid(tpid, &tst, 0) == tpid);
        assert((WIFSIGNALED(tst) && WTERMSIG(tst) == SIGSEGV) ||
               (WIFEXITED(tst) && WEXITSTATUS(tst) != 0));

        /* (c) R3-Bug #1: tile_height(+0x138) == NULL -> rejected */
        memcpy(bad_cfg + 0x130u, &p_tw, sizeof(void *));
        memcpy(bad_cfg + 0x138u, &p_null, sizeof(void *));
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) < 0);
        assert(g_venc_bug_violations == prev_viol + 3u);

        /* (d) R4 cfg+0x150 contract: non-NULL pointer in XringReEncodeCurrentFrame slot -> rejected */
        void *bogus_ewl = (void *)(uintptr_t)0xdeadbeefULL;
        memcpy(bad_cfg + 0x138u, &p_th, sizeof(void *));
        memcpy(bad_cfg + 0x150u, &bogus_ewl, sizeof(void *));
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) < 0);
        assert(g_venc_bug_violations == prev_viol + 4u);
        memcpy(bad_cfg + 0x150u, &p_null, sizeof(void *));

        /* (e) R5 P0 (R4-Bug #1) REGRESSION: cfg+0xb4 (cuInfoVersion) == 0 MUST return -3
         * with non-NULL stale *out_inst (reproducing SetParameter @ 0x69340..0x69388)! */
        bad_inst = NULL;
        memcpy(bad_cfg + 0xb4u, &u_zero, 4u);
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) == -3);
        assert(bad_inst == (void *)(uintptr_t)0xdead00b4ULL);
        assert(g_venc_bug_violations == prev_viol + 5u);
        memcpy(bad_cfg + 0xb4u, &cu_auto, 4u);

        /* (f) R5 P1 REGRESSION: cfg+0x88 == 0 or cfg+0x8c == 0 (sub #4 -> -4 underflow) MUST return -3! */
        bad_inst = NULL;
        memcpy(bad_cfg + 0x88u, &u_zero, 4u);
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) == -3);
        assert(g_venc_bug_violations == prev_viol + 6u);
        memcpy(bad_cfg + 0x88u, &sps_88, 4u);

        memcpy(bad_cfg + 0x8cu, &u_zero, 4u);
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) == -3);
        assert(g_venc_bug_violations == prev_viol + 7u);
        memcpy(bad_cfg + 0x8cu, &sps_8c, 4u);

        /* (g) Restore valid cfg -> passes, then verify R5 full-chain preproc & VCEncIn guards */
        bad_inst = NULL;
        assert(mock_vcenc_init(bad_cfg, &bad_inst, NULL) == 0 && bad_inst != NULL);
        {
            uint8_t *pre_b = (uint8_t *)calloc(1u, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
            uint8_t *in_b  = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
            uint8_t *out_b = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
            uint8_t *bs_b  = (uint8_t *)calloc(1u, 16384u);
            assert(pre_b && in_b && out_b && bs_b);
            uint32_t in_nv12 = DIJUN_VCENC_YUV420_SEMIPLANAR;
            memcpy(pre_b + 0x00u, &u_w, 4u);
            memcpy(pre_b + 0x04u, &u_h, 4u);
            memcpy(pre_b + 0x18u, &in_nv12, 4u);
            /* Missing +0x10/+0x14 -> rejected */
            assert(mock_vcenc_set_preproc(bad_inst, pre_b) < 0);
            memcpy(pre_b + 0x10u, &u_w, 4u);
            memcpy(pre_b + 0x14u, &u_h, 4u);
            assert(mock_vcenc_set_preproc(bad_inst, pre_b) == 0);

            /* outBufSize == 10241 (< 11264) -> rejected; missing LTR -1 -> rejected; 11264 + sentinels -> OK */
            uint64_t by = 0x100000ULL, buv = 0x120000ULL, bo = 0x200000ULL;
            uint64_t qpf_def = 0xc06fe00000000000ULL;
            uint32_t cap_small = 10241u, cap_min = DIJUN_VCENC_MIN_OUTBUF_BYTES, ir = 30u;
            int32_t n1 = -1, n255 = -255;
            void *dummy_p = pre_b;
            memcpy(in_b + 0x00u, &by, 8u);
            memcpy(in_b + 0x08u, &buv, 8u);
            memcpy(in_b + 0x40u, &bs_b, sizeof(void *));
            memcpy(in_b + 0x50u, &bo, 8u);
            memcpy(in_b + 0x60u, &cap_small, 4u);
            memcpy(in_b + 0x98u, &dummy_p, sizeof(void *));
            memcpy(in_b + 0xa8u, &dummy_p, sizeof(void *));
            memcpy(in_b + 0xd4u, &ir, 4u);
            memcpy(in_b + 0x1e0u, &n1, 4u);
            memcpy(in_b + 0x1e4u, &n255, 4u);
            memcpy(in_b + 0x1e8u, &qpf_def, 8u);
            memcpy(in_b + 0x1f4u, &n255, 4u);
            for (uint32_t k = 0u; k < 8u; k++) memcpy(in_b + 0x2a0u + k * 4u, &n1, 4u);
            in_b[0x300u] = 0xffu;
            assert(mock_vcenc_strm_start(bad_inst, in_b, out_b) < 0);

            memcpy(in_b + 0x60u, &cap_min, 4u);
            memcpy(in_b + 0x2a0u, &u_zero, 4u); /* LTR[0] == 0 trap -> rejected */
            assert(mock_vcenc_strm_start(bad_inst, in_b, out_b) < 0);

            memcpy(in_b + 0x2a0u, &n1, 4u);
            assert(mock_vcenc_strm_start(bad_inst, in_b, out_b) == 0);
            free(bs_b);
            free(out_b);
            free(in_b);
            free(pre_b);
        }
        assert(mock_vcenc_release(bad_inst) == 0);

        g_venc_bug_violations = prev_viol;
    }
    mock_dmabuf_exit(pthread_self(), getpid());

    /* Positive E2E: 4K60 NV12, NV21, and 10-bit P010 zero-copy encode via Wire v2 */
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    static const uint32_t k_fmts[3] = { DIJUN_VPU_FMT_NV12, DIJUN_VPU_FMT_NV21, DIJUN_VPU_FMT_P010 };
    for (size_t fi = 0u; fi < 3u; fi++) {
        uint32_t fmt = k_fmts[fi];
        uint32_t W = 3840u, H = 2160u;
        uint32_t sb = dijun_vpu_aligned_stride_bytes(W, fmt);
        uint32_t yuv_sz = sb * H * 3u / 2u;
        uint32_t bs_sz = DIJUN_VPU_MAX_PKT_BYTES_V2;

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = (fi == 1u) ? DIJUN_VPU_CODEC_AVC : DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u;
        cr.width = W;
        cr.height = H;
        cr.fps = 60u;
        cr.bitrate = 250000000u; /* Wave C2 P1-3: >240 Mbps strictly rejected with -EINVAL */
        cr.color_format = fmt;
        cr.bit_depth = (fmt == DIJUN_VPU_FMT_P010) ? 10u : 8u;

        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == -EINVAL);
        cr.bitrate = 240000000u;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);
        assert(cresp.hw_session_active == 1u);

        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, yuv_sz, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, bs_sz, &out_fd) == 0);

        for (uint32_t f = 0u; f < 3u; f++) {
            struct dijun_vpu_process_req_v2 preq;
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id;
            preq.in_bytes_used = yuv_sz;
            preq.out_capacity = bs_sz;
            preq.width = W;
            preq.height = H;
            preq.reserved = 0x80000000u | ((fmt & 0x7Fu) << 24) | (sb & 0x00FFFFFFu);
            preq.timestamp_us = (int64_t)f * 16666;
            preq.target_bitrate = (f == 2u) ? 95000000u : 0u;
            preq.target_fps = 60u;

            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
            assert(presp.backend_used == DIJUN_VPU_BACKEND_OS4_HW);
            assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
            assert(presp.out_bytes_written > 4u && presp.out_bytes_written <= DIJUN_VPU_MAX_PKT_BYTES_V2);
        }

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    dijun_vpu_client_close(&cli);
    assert(g_venc_bug_violations == 0u);
    assert(g_affinity_violations == 0u);
    printf("PASS [1/6] All 7 BUG-VENC-0..6 checks + 4K60 NV12/NV21/P010 zero-copy HW encode\n");
}

/* Helper to build a synthetic DJV2 stream packet for resolution / B-frame reorder tests */
static size_t build_djv2_hevc_au(uint8_t *dst, uint32_t w, uint32_t h,
                                 int b_reorder, uint8_t disp_ord, uint8_t hold_cnt,
                                 const uint8_t *rpu, size_t rpu_len)
{
    static const uint8_t pfx[] = {
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, 0x11,
        'D', 'J', 'V', '2'
    };
    size_t n = 0u;
    memcpy(dst + n, pfx, sizeof(pfx)); n += sizeof(pfx);
    dst[n++] = (uint8_t)((w >> 8) & 0xFFu);
    dst[n++] = (uint8_t)(w & 0xFFu);
    dst[n++] = (uint8_t)((h >> 8) & 0xFFu);
    dst[n++] = (uint8_t)(h & 0xFFu);
    dst[n++] = (uint8_t)(b_reorder ? 1u : 0u);
    dst[n++] = disp_ord;
    dst[n++] = hold_cnt;
    dst[n++] = 0xEEu;
    dst[n++] = 0x55u;
    dst[n++] = 0xAAu;
    if (rpu && rpu_len > 0u) {
        memcpy(dst + n, rpu, rpu_len);
        n += rpu_len;
    }
    return n;
}

/* ---- Test 2: External DMA-BUF Zero-Copy Pool & 4-Step RESOLUTION_CHANGED Drain ---- */

static void test_ext_pool_zerocopy_and_4step_res_change(const char *sock_path)
{
    /* 2a. Negative unit check: premature MEMUNMAP_IOVA while in_hw_input_queue==1 MUST fail! */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        int mfd = mock_sys_open("/dev/xring_vpu_memmap", O_RDWR);
        assert(mfd >= MOCK_FD_MEMMAP0);
        int dfd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 65536u, &dfd, NULL) == 0);
        uint64_t iova = 0u;
        assert(dijun_vpu_memmap_iova_with_ops(&sops, mfd, dfd, DIJUN_VPU_MEMMAP_FLAG_DEC, &iova) == 0);

        /* Mark in_hw_input_queue = 1 and prove premature unmap fails with EBUSY */
        pthread_mutex_lock(&g_mock_mu);
        for (int i = 0; i < MOCK_MAX_IOVAS; i++) {
            if (g_iovas[i].in_use && g_iovas[i].iova == iova) g_iovas[i].in_hw_input_queue = 1;
        }
        pthread_mutex_unlock(&g_mock_mu);

        uint64_t prev_err = g_premature_unmap_errors;
        assert(dijun_vpu_memunmap_iova_with_ops(&sops, mfd, dfd, DIJUN_VPU_MEMMAP_FLAG_DEC, iova) == -EBUSY);
        assert(g_premature_unmap_errors == prev_err + 1u);
        g_premature_unmap_errors = prev_err;

        pthread_mutex_lock(&g_mock_mu);
        for (int i = 0; i < MOCK_MAX_IOVAS; i++) {
            if (g_iovas[i].in_use && g_iovas[i].iova == iova) g_iovas[i].in_hw_input_queue = 0;
        }
        pthread_mutex_unlock(&g_mock_mu);
        assert(dijun_vpu_memunmap_iova_with_ops(&sops, mfd, dfd, DIJUN_VPU_MEMMAP_FLAG_DEC, iova) == 0);
        close(dfd);
        mock_sys_close(mfd);
    }

    /* 2b. Full live 4-step RESOLUTION_CHANGED sequence (1280x720 -> 1920x1080) */
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.width = 1280u;
    cr.height = 720u;
    cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12;
    cr.bit_depth = 8u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;

    struct dijun_vpu_create_resp_v2 cresp;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);
    assert((cresp.active_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);

    int in_fd = -1;
    assert(dijun_vpu_client_alloc_dmabuf(&cli, 131072u, &in_fd) == 0);
    uint8_t *in_map = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    assert(in_map != MAP_FAILED);

    /* Register 4 x 720p external DMA-BUFs (pool_gen = 0) */
    int gen0_fds[4] = { -1, -1, -1, -1 };
    const uint32_t SZ_720P = 1280u * 720u * 3u / 2u;
    for (uint32_t i = 0u; i < 4u; i++) {
        assert(dijun_vpu_client_alloc_dmabuf(&cli, SZ_720P, &gen0_fds[i]) == 0);
        struct dijun_vpu_reg_buf_req rr = {
            .session_id = cresp.session_id,
            .pool_gen = 0u,
            .buf_id = i + 1u,
            .size = SZ_720P,
            .stride_bytes = 1280u,
            .chroma_stride = 1280u,
            .slice_height = 720u,
            .color_format = DIJUN_VPU_FMT_NV12,
            .flags = 0u,
        };
        struct dijun_vpu_reg_buf_resp rresp;
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr, gen0_fds[i], &rresp) == 0);
        assert(rresp.iova >= 0x40u);
    }

    /* Decode 2 frames @ 1280x720 */
    uint32_t held_buf_id = 0u;
    for (int f = 0; f < 2; f++) {
        size_t n = build_djv2_hevc_au(in_map, 1280u, 720u, 0, 0u, 0u, NULL, 0u);
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)n;
        preq.width = 1280u;
        preq.height = 720u;
        preq.timestamp_us = (f + 1) * 16666;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        assert(presp.out_width == 1280u && presp.out_height == 720u);
        assert(presp.out_pool_gen == 0u && presp.out_buf_id >= 1u && presp.out_buf_id <= 4u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
        /* Return frame 0 immediately; hold frame 1 in client across RESOLUTION_CHANGED! */
        if (f == 0) {
            assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
        } else {
            held_buf_id = presp.out_buf_id;
        }
    }

    /* Inject 1920x1088 mid-stream RESOLUTION_CHANGED packet! */
    uint64_t iq_resets_before = g_iq_reset_calls;
    size_t n1080 = build_djv2_hevc_au(in_map, 1920u, 1088u, 0, 0u, 0u, NULL, 0u);
    struct dijun_vpu_process_req_v2 rchg_req;
    memset(&rchg_req, 0, sizeof(rchg_req));
    rchg_req.session_id = cresp.session_id;
    rchg_req.in_bytes_used = (uint32_t)n1080;
    rchg_req.width = 1280u;
    rchg_req.height = 720u;
    rchg_req.timestamp_us = 50000;
    struct dijun_vpu_process_resp_v2 rchg_resp;
    assert(dijun_vpu_client_process_frame_v2(&cli, &rchg_req, in_fd, -1, &rchg_resp, NULL, 0u) == 0);
    assert((rchg_resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
    assert(rchg_resp.out_width == 1920u && rchg_resp.out_height == 1088u);
    /* Step 1 MUST NOT have unmapped gen 0 IOVAs yet! */
    assert(mock_active_iova_count() == 4u);

    /* Step 2 + Step 3 + Step 4: Return held gen-0 frame & call OP_UNREG_OUT_POOL(0) */
    assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, held_buf_id) == 0);
    struct dijun_vpu_unreg_pool_resp uresp;
    assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, 0u, &uresp) == 0);
    assert(uresp.unmapped_count == 4u);
    assert(uresp.active_pool_gen == 1u);
    assert(g_iq_reset_calls > iq_resets_before);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(mock_active_iova_count() == 0u);

    for (int i = 0; i < 4; i++) close(gen0_fds[i]);

    /* Register 4 x 1920x1088 external DMA-BUFs (pool_gen = 1) & drain replayed 1920x1088 IDR! */
    int gen1_fds[4] = { -1, -1, -1, -1 };
    const uint32_t SZ_1080P = 1920u * 1088u * 3u / 2u;
    for (uint32_t i = 0u; i < 4u; i++) {
        assert(dijun_vpu_client_alloc_dmabuf(&cli, SZ_1080P, &gen1_fds[i]) == 0);
        struct dijun_vpu_reg_buf_req rr = {
            .session_id = cresp.session_id,
            .pool_gen = 1u,
            .buf_id = 10u + i,
            .size = SZ_1080P,
            .stride_bytes = 1920u,
            .chroma_stride = 1920u,
            .slice_height = 1088u,
            .color_format = DIJUN_VPU_FMT_NV12,
            .flags = 0u,
        };
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr, gen1_fds[i], NULL) == 0);
    }

    struct dijun_vpu_process_req_v2 dreq;
    memset(&dreq, 0, sizeof(dreq));
    dreq.session_id = cresp.session_id;
    dreq.width = 1920u;
    dreq.height = 1088u;
    dreq.timestamp_us = 50000;
    struct dijun_vpu_process_resp_v2 dresp;
    assert(dijun_vpu_client_drain_eos_v2(&cli, &dreq, -1, &dresp, NULL, 0u) == 0);
    assert(dresp.out_pool_gen == 1u && dresp.out_buf_id >= 10u);
    assert(dresp.out_width == 1920u && dresp.out_height == 1088u);
    assert(dresp.timestamp_us == 50000);

    for (int i = 0; i < 4; i++) close(gen1_fds[i]);
    munmap(in_map, 131072u);
    close(in_fd);
    assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    dijun_vpu_client_close(&cli);
    assert(mock_active_iova_count() == 0u);
    printf("PASS [2/6] External DMA-BUF zero-copy pool + strict 4-step RESOLUTION_CHANGED drain\n");
}

static size_t build_djv2_codec_au(uint32_t codec, uint8_t *dst, uint32_t w, uint32_t h)
{
    if (codec == DIJUN_VPU_CODEC_HEVC) {
        return build_djv2_hevc_au(dst, w, h, 0, 0u, 0u, NULL, 0u);
    }
    static const uint8_t avc_pfx[] = {
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21,
        'D', 'J', 'V', '2'
    };
    size_t n = 0u;
    memcpy(dst + n, avc_pfx, sizeof(avc_pfx)); n += sizeof(avc_pfx);
    dst[n++] = (uint8_t)((w >> 8) & 0xFFu);
    dst[n++] = (uint8_t)(w & 0xFFu);
    dst[n++] = (uint8_t)((h >> 8) & 0xFFu);
    dst[n++] = (uint8_t)(h & 0xFFu);
    dst[n++] = 0u;
    dst[n++] = 0u;
    dst[n++] = 0u;
    dst[n++] = 0xEEu;
    dst[n++] = 0x55u;
    dst[n++] = 0xAAu;
    return n;
}

static void test_pre_hdrs_and_post_flush_unreg_out_pool(const char *sock_path)
{
    static const uint32_t k_codecs[2] = { DIJUN_VPU_CODEC_AVC, DIJUN_VPU_CODEC_HEVC };
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    for (size_t ci = 0u; ci < 2u; ci++) {
        uint32_t codec = k_codecs[ci];

        /* (a) Pre-HDRS_RDY OP_UNREG_OUT_POOL: never call vcdec_set_info when hw_dec_hdrs_ready==0 */
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = codec;
        cr.width = 3840u;
        cr.height = 2160u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int fds4k[4] = { -1, -1, -1, -1 };
        const uint32_t SZ_4K = 3840u * 2160u * 3u / 2u;
        for (uint32_t i = 0u; i < 4u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, SZ_4K, &fds4k[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id,
                .pool_gen = 0u,
                .buf_id = i + 1u,
                .size = SZ_4K,
                .stride_bytes = 3840u,
                .chroma_stride = 3840u,
                .slice_height = 2160u,
                .color_format = DIJUN_VPU_FMT_NV12,
                .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, fds4k[i], NULL) == 0);
        }

        struct dijun_vpu_unreg_pool_resp uresp;
        assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, 0u, &uresp) == 0);
        assert(uresp.unmapped_count == 4u);
        assert(mock_active_iova_count() == 0u);
        for (int i = 0; i < 4; i++) close(fds4k[i]);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);

        /* (b) Decode 1 frame (HDRS_RDY) -> return -> flush (clears activeSps/hw_dec_hdrs_ready) -> OP_UNREG_OUT_POOL */
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = codec;
        cr.width = 1280u;
        cr.height = 720u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        uint8_t *in_map = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(in_map != MAP_FAILED);

        int fds720[4] = { -1, -1, -1, -1 };
        const uint32_t SZ_720 = 1280u * 720u * 3u / 2u;
        for (uint32_t i = 0u; i < 4u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, SZ_720, &fds720[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id,
                .pool_gen = 0u,
                .buf_id = 10u + i,
                .size = SZ_720,
                .stride_bytes = 1280u,
                .chroma_stride = 1280u,
                .slice_height = 720u,
                .color_format = DIJUN_VPU_FMT_NV12,
                .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, fds720[i], NULL) == 0);
        }

        size_t n = build_djv2_codec_au(codec, in_map, 1280u, 720u);
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)n;
        preq.width = 1280u;
        preq.height = 720u;
        preq.timestamp_us = 16666;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);

        assert(dijun_vpu_client_flush_session(&cli, cresp.session_id, 0xFFFFFFFFu) == 0);
        assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, 0u, &uresp) == 0);
        assert(uresp.unmapped_count == 4u);
        assert(g_premature_unmap_errors == 0u);
        assert(mock_active_iova_count() == 0u);

        for (int i = 0; i < 4; i++) close(fds720[i]);
        munmap(in_map, 65536u);
        close(in_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    dijun_vpu_client_close(&cli);
    assert(mock_active_iova_count() == 0u);
    printf("PASS [HF2] Pre-HDRS_RDY and post-flush OP_UNREG_OUT_POOL safe for AVC + HEVC\n");
}

/* ---- Test 3: Abrupt Client `close(sock)` Fault Injection (0 fd / 0 IOVA Leak) ---- */

static void test_abrupt_client_disconnect_zero_leak(const char *sock_path)
{
    /* Wait briefly for any prior client cleanup to settle, then record FD & IOVA baseline */
    struct timespec settle = { .tv_sec = 0, .tv_nsec = 80000000L };
    nanosleep(&settle, NULL);
    int base_fds = count_open_fds();
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);

    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    /* Create 1 zero-copy VDEC session + 1 4K60 VENC session on this client connection */
    struct dijun_vpu_create_req_v2 cr_dec;
    memset(&cr_dec, 0, sizeof(cr_dec));
    cr_dec.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr_dec.width = 1280u;
    cr_dec.height = 720u;
    cr_dec.fps = 60u;
    cr_dec.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 resp_dec;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr_dec, &resp_dec) == 0);

    struct dijun_vpu_create_req_v2 cr_enc;
    memset(&cr_enc, 0, sizeof(cr_enc));
    cr_enc.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr_enc.is_encoder = 1u;
    cr_enc.width = 1920u;
    cr_enc.height = 1080u;
    cr_enc.fps = 60u;
    struct dijun_vpu_create_resp_v2 resp_enc;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr_enc, &resp_enc) == 0);

    int in_fd = -1;
    assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
    uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    assert(im != MAP_FAILED);
    size_t n = build_djv2_hevc_au(im, 1280u, 720u, 0, 0u, 0u, NULL, 0u);
    munmap(im, 65536u);

    const uint32_t SZ = 1280u * 720u * 3u / 2u;
    for (uint32_t i = 0u; i < 6u; i++) {
        int ofd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, SZ, &ofd) == 0);
        struct dijun_vpu_reg_buf_req rr = {
            .session_id = resp_dec.session_id,
            .pool_gen = 0u,
            .buf_id = i + 1u,
            .size = SZ,
            .stride_bytes = 1280u,
            .chroma_stride = 1280u,
            .slice_height = 720u,
            .color_format = DIJUN_VPU_FMT_NV12,
        };
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr, ofd, NULL) == 0);
        close(ofd); /* Close client's copy immediately; Sidecar holds dup'd local_fd + IOVA! */
    }
    assert(mock_active_iova_count() == 6u);
    assert(mock_open_memmap_count() == 2u);

    /* Decode 1 frame and leave it OWNED_BY_CLIENT without returning! */
    struct dijun_vpu_process_req_v2 preq;
    memset(&preq, 0, sizeof(preq));
    preq.session_id = resp_dec.session_id;
    preq.in_bytes_used = (uint32_t)n;
    preq.width = 1280u;
    preq.height = 720u;
    struct dijun_vpu_process_resp_v2 presp;
    assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
    close(in_fd);

    /* ABRUPT DISCONNECT: close(sock_fd) directly without UNREG_OUT_POOL or DESTROY_SESSION! */
    dijun_vpu_client_close(&cli);

    /* Wait for server client_thread to detect EOF and reap both sessions on their bound workers */
    for (int w = 0; w < 50; w++) {
        if (mock_active_iova_count() == 0u && mock_open_memmap_count() == 0u &&
            count_open_fds() == base_fds) {
            break;
        }
        nanosleep(&settle, NULL);
    }

    int after_fds = count_open_fds();
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);
    assert(after_fds == base_fds);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(g_affinity_violations == 0u);
    printf("PASS [3/6] Abrupt close(sock) fault injection: open_fd_delta=0 active_iova=0 affinity_err=0\n");
}

/* ---- Test 4: AV1 OBU, PP0 HW_AFBC Admission, & SpatialDap Vision RPU B-Frame Reorder ---- */

static void test_av1_afbc_and_spatial_dap_rpu_reorder(const char *sock_path)
{
    /* 4a. AV1 OBU scanner check using real libaom-av1 256x144 Section 5 raw OBU vector */
    struct dijun_vpu_bs_scan_info av1_sc;
    dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_AV1, k_dijun_vec_av1_256x144,
                             sizeof(k_dijun_vec_av1_256x144), &av1_sc);
    assert(av1_sc.has_param == 1 && av1_sc.has_vcl == 1 && av1_sc.has_idr == 1);
    assert(av1_sc.parsed_w == 256u && av1_sc.parsed_h == 144u && av1_sc.bit_depth == 8u);

    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    /* 4b. PP0 HW_AFBC admission check: 1920x1080 valid AFBC PASS; non-8-aligned 1922x1080 REJECTED */
    {
        struct dijun_vpu_create_req_v2 cr_afbc;
        memset(&cr_afbc, 0, sizeof(cr_afbc));
        cr_afbc.codec_type = DIJUN_VPU_CODEC_AV1;
        cr_afbc.width = 1920u;
        cr_afbc.height = 1080u;
        cr_afbc.fps = 60u;
        cr_afbc.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 r_afbc;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr_afbc, &r_afbc) == 0);
        assert((r_afbc.active_flags & DIJUN_VPU_FLAG_AFBC_OUT) != 0u);

        uint64_t min_afbc = dijun_vpu_calc_afbc_min_bytes(1920u, 1080u, 0, NULL, NULL);
        int small_fd = -1, ok_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &small_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, (uint32_t)min_afbc, &ok_fd) == 0);

        struct dijun_vpu_reg_buf_req rr_bad = {
            .session_id = r_afbc.session_id,
            .pool_gen = 0u,
            .buf_id = 1u,
            .size = 65536u, /* Undersized AFBC -> must return -ENOSPC */
            .flags = DIJUN_VPU_FLAG_AFBC_OUT,
        };
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr_bad, small_fd, NULL) == -ENOSPC);

        struct dijun_vpu_reg_buf_req rr_ok = rr_bad;
        rr_ok.size = (uint32_t)min_afbc;
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr_ok, ok_fd, NULL) == 0);

        close(small_fd);
        close(ok_fd);
        assert(dijun_vpu_client_destroy_session(&cli, r_afbc.session_id) == 0);
    }

    /* 4c. 4-Frame HEVC B-Frame Reorder [decode order: 0(I), 3(P), 1(B), 2(B)] + NAL_UNSPEC62 RPU */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 24u;
        cr.color_format = DIJUN_VPU_FMT_P010;
        cr.bit_depth = 10u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);

        int out_fds[6];
        const uint32_t OUT_SZ = 512u * 144u * 3u / 2u;
        for (uint32_t i = 0u; i < 6u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, OUT_SZ, &out_fds[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id,
                .pool_gen = 0u,
                .buf_id = i + 1u,
                .size = OUT_SZ,
                .stride_bytes = 512u,
                .chroma_stride = 512u,
                .slice_height = 144u,
                .color_format = DIJUN_VPU_FMT_P010,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
        }

        /* Decode order: disp_ord = {1, 4, 2, 3} with PTS = {1000, 4000, 2000, 3000} and RPUs {0xA1, 0xA4, 0xA2, 0xA3} */
        static const uint8_t k_dec_disp[4] = { 1u, 4u, 2u, 3u };
        int64_t got_pts[4] = { 0, 0, 0, 0 };
        uint8_t got_rpu_tag[4] = { 0, 0, 0, 0 };
        int got_cnt = 0;

        for (int i = 0; i < 4; i++) {
            uint8_t rpu_nal[12] = {
                0x00u, 0x00u, 0x00u, 0x01u, 0x7Cu, 0x01u,
                0x19u, (uint8_t)(0xA0u + k_dec_disp[i]), 'R', 'P', 'U', k_dec_disp[i]
            };
            /* Hold DPB output until 3 frames queued so P-frame(4) waits behind B-frames(2,3)! */
            uint8_t hold = (i < 2) ? 3u : 0u;
            size_t n = build_djv2_hevc_au(im, 256u, 144u, 1, k_dec_disp[i], hold, rpu_nal, sizeof(rpu_nal));

            struct dijun_vpu_process_req_v2 preq;
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id;
            preq.in_bytes_used = (uint32_t)n;
            preq.flags = (i == 3) ? DIJUN_VPU_FLAG_EOS : 0u;
            preq.width = 256u;
            preq.height = 144u;
            preq.timestamp_us = (int64_t)k_dec_disp[i] * 1000;

            struct dijun_vpu_process_resp_v2 presp;
            uint8_t rpu_rx[64];
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1,
                                                     &presp, rpu_rx, sizeof(rpu_rx)) == 0);
            if (presp.out_bytes_written > 0u) {
                assert(presp.rpu_len == 12u);
                got_pts[got_cnt] = presp.timestamp_us;
                got_rpu_tag[got_cnt] = rpu_rx[7];
                got_cnt++;
                assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
            }
        }

        while (got_cnt < 4) {
            struct dijun_vpu_process_req_v2 dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.session_id = cresp.session_id;
            dreq.flags = DIJUN_VPU_FLAG_EOS;
            dreq.width = 256u;
            dreq.height = 144u;
            struct dijun_vpu_process_resp_v2 dresp;
            uint8_t rpu_rx[64];
            assert(dijun_vpu_client_drain_eos_v2(&cli, &dreq, -1, &dresp, rpu_rx, sizeof(rpu_rx)) == 0);
            assert(dresp.out_bytes_written > 0u && dresp.rpu_len == 12u);
            got_pts[got_cnt] = dresp.timestamp_us;
            got_rpu_tag[got_cnt] = rpu_rx[7];
            got_cnt++;
            assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, dresp.out_buf_id) == 0);
        }

        /* Verify exact monotonic display order: 1000(0xA1), 2000(0xA2), 3000(0xA3), 4000(0xA4)! */
        for (int i = 0; i < 4; i++) {
            assert(got_pts[i] == (int64_t)(i + 1) * 1000);
            assert(got_rpu_tag[i] == (uint8_t)(0xA1u + (uint32_t)i));
        }

        for (int i = 0; i < 6; i++) close(out_fds[i]);
        munmap(im, 65536u);
        close(in_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    }

    dijun_vpu_client_close(&cli);
    printf("PASS [4/6] AV1 OBU + PP0 HW_AFBC admission + SpatialDap Vision RPU B-frame reorder [1,4,2,3]->[1,2,3,4]\n");
}

/* ---- Test 5: 4 VDEC + 2 VENC Concurrent 500+ Frame Stress (>80% Overlap, 0 Race) ---- */

struct stress_worker_arg {
    const char *sock_path;
    int         is_enc;
    uint32_t    frames;
    pthread_barrier_t *bar;
};

static void *stress_worker_main(void *arg)
{
    struct stress_worker_arg *sa = (struct stress_worker_arg *)arg;
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sa->sock_path) == 0);

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = sa->is_enc ? 1u : 0u;
    cr.width = 256u;
    cr.height = 144u;
    cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12;
    cr.flags = sa->is_enc ? 0u : DIJUN_VPU_FLAG_EXT_POOL_MODE;

    struct dijun_vpu_create_resp_v2 cresp;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

    int in_fd = -1, out_fd = -1;
    if (sa->is_enc) {
        uint32_t yuv_sz = 256u * 144u * 3u / 2u;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, yuv_sz, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &out_fd) == 0);
    } else {
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        size_t n = build_djv2_hevc_au(im, 256u, 144u, 0, 0u, 0u, NULL, 0u);
        assert(n < 1024u);
        munmap(im, 65536u);

        uint32_t osz = 256u * 144u * 3u / 2u;
        for (uint32_t b = 0u; b < 4u; b++) {
            int pfd = -1;
            assert(dijun_vpu_client_alloc_dmabuf(&cli, osz, &pfd) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id,
                .pool_gen = 0u,
                .buf_id = b + 1u,
                .size = osz,
                .stride_bytes = 256u,
                .chroma_stride = 256u,
                .slice_height = 144u,
                .color_format = DIJUN_VPU_FMT_NV12,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, pfd, NULL) == 0);
            close(pfd);
        }
    }

    pthread_barrier_wait(sa->bar);

    for (uint32_t f = 0u; f < sa->frames; f++) {
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = sa->is_enc ? (256u * 144u * 3u / 2u) : 64u;
        preq.out_capacity = sa->is_enc ? 65536u : 0u;
        preq.width = cr.width;
        preq.height = cr.height;
        preq.timestamp_us = (int64_t)f * 16666;

        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd,
                                                 sa->is_enc ? out_fd : -1,
                                                 &presp, NULL, 0u) == 0);
        if (!sa->is_enc && presp.out_bytes_written > 0u) {
            assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
        }
    }

    if (in_fd >= 0) close(in_fd);
    if (out_fd >= 0) close(out_fd);
    assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    dijun_vpu_client_close(&cli);
    return NULL;
}

static void test_concurrency_4vdec_2venc_500_frames(const char *sock_path)
{
    __atomic_store_n(&g_sim_hw_delay_us, 2000u, __ATOMIC_RELEASE); /* 2.0ms simulated HW VCMD per frame */
    __atomic_store_n(&g_vdec_samples, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vdec_with_venc_overlap_samples, 0u, __ATOMIC_RELEASE);

    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 6u);

    pthread_t ths[6];
    struct stress_worker_arg args[6];
    /* 4 VDEC x 85 frames (340) + 2 VENC x 105 frames (210) = 550 >= 500 concurrent frames! */
    for (int i = 0; i < 6; i++) {
        args[i].sock_path = sock_path;
        args[i].is_enc = (i >= 4) ? 1 : 0;
        args[i].frames = (i >= 4) ? 105u : 85u;
        args[i].bar = &bar;
        assert(pthread_create(&ths[i], NULL, stress_worker_main, &args[i]) == 0);
    }
    for (int i = 0; i < 6; i++) {
        pthread_join(ths[i], NULL);
    }
    pthread_barrier_destroy(&bar);
    __atomic_store_n(&g_sim_hw_delay_us, 0u, __ATOMIC_RELEASE);

    uint64_t tot_s = __atomic_load_n(&g_vdec_samples, __ATOMIC_ACQUIRE);
    uint64_t ovl_s = __atomic_load_n(&g_vdec_with_venc_overlap_samples, __ATOMIC_ACQUIRE);
    double overlap_pct = (tot_s > 0u) ? (100.0 * (double)ovl_s / (double)tot_s) : 0.0;

    assert(tot_s > 0u);
    assert(overlap_pct > 80.0);
    assert(g_affinity_violations == 0u);
    assert(g_dmabuf_init_missing == 0u);
    assert(mock_active_iova_count() == 0u);
    printf("PASS [5/6] 4 VDEC + 2 VENC concurrent 520 frames: overlap=%.1f%% (>80%%) affinity=100%% races=0\n",
           overlap_pct);
}

/* ---- Test 6: OMX Anti-Gray Regressions (Disconnected, hw_vdec=0, Mid-Stream Drop) ---- */

struct omx_test_cb {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int cmd_done;
    int err_seen;
    int fbd_count;
    OMX_U32 last_err;
};

static OMX_U32 t6_event(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev, OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)d2; (void)ed;
    struct omx_test_cb *c = (struct omx_test_cb *)app;
    pthread_mutex_lock(&c->mu);
    if (ev == OMX_EventCmdComplete && d1 == OMX_CommandStateSet) c->cmd_done = 1;
    else if (ev == OMX_EventError) { c->err_seen = 1; c->last_err = d1; }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}
static OMX_U32 t6_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR b) { (void)h; (void)app; (void)b; return 0u; }
static OMX_U32 t6_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR b)
{
    (void)h; (void)b;
    struct omx_test_cb *c = (struct omx_test_cb *)app;
    pthread_mutex_lock(&c->mu);
    c->fbd_count++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return 0u;
}

static void test_omx_antigray_regressions(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle);
    assert(pInit() == OMX_ErrorNone);

    struct omx_test_cb cb;
    memset(&cb, 0, sizeof(cb));
    pthread_mutex_init(&cb.mu, NULL);
    pthread_cond_init(&cb.cv, NULL);
    OMX_CALLBACKTYPE cbs = { t6_event, t6_ebd, t6_fbd };

    /* 6a. Bridge online with hw_vdec=0 -> MUST return OMX_ErrorHardware (0x80001009)! */
    char sock_hw0[128];
    snprintf(sock_hw0, sizeof(sock_hw0), "/tmp/w44_hw0_%d.v1", (int)getpid());
    __atomic_store_n(&g_force_hw_vdec_fail, 1, __ATOMIC_RELEASE);
    struct live_srv_handle srv_hw0;
    start_live_mock_server(&srv_hw0, sock_hw0);
    setenv("DIJUN_VPU_SOCKET", sock_hw0, 1);

    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &cb, &cbs) == OMX_ErrorHardware);
    assert(h == NULL);
    assert(pGetHandle(&h, (OMX_STRING)"OMX.dijun.video.decoder.av1", &cb, &cbs) == OMX_ErrorHardware);
    assert(h == NULL);

    stop_live_mock_server(&srv_hw0);
    __atomic_store_n(&g_force_hw_vdec_fail, 0, __ATOMIC_RELEASE);

    /* 6b. Mid-stream bridge kill -> MUST emit OMX_EventError with 0 FillBufferDone gray frames! */
    char sock_drop[128];
    snprintf(sock_drop, sizeof(sock_drop), "/tmp/w44_drop_%d.v1", (int)getpid());
    struct live_srv_handle srv_drop;
    start_live_mock_server(&srv_drop, sock_drop);
    setenv("DIJUN_VPU_SOCKET", sock_drop, 1);

    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &cb, &cbs) == OMX_ErrorNone && h != NULL);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
    int32_t in_fd = -1, out_fd = -1;
    OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdr = NULL;
    assert(comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, 65536u) == OMX_ErrorNone);
    assert(comp->AllocateBuffer(h, &out_hdr, 1u, &out_fd, 1280u * 720u * 3u / 2u) == OMX_ErrorNone);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);

    /* Kill Sidecar server mid-stream BEFORE submitting frame! */
    stop_live_mock_server(&srv_drop);

    in_hdr->nFilledLen = 128u;
    in_hdr->nFlags = OMX_BUFFERFLAG_EOS;
    comp->FillThisBuffer(h, out_hdr);
    comp->EmptyThisBuffer(h, in_hdr);

    pthread_mutex_lock(&cb.mu);
    while (!cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(cb.fbd_count == 0); /* ZERO fake gray frames emitted! */
    assert(cb.last_err == OMX_ErrorInsufficientResources || cb.last_err == OMX_ErrorHardware);
    pthread_mutex_unlock(&cb.mu);

    comp->FreeBuffer(h, 0u, in_hdr);
    comp->FreeBuffer(h, 1u, out_hdr);
    pFreeHandle(h);
    unsetenv("DIJUN_VPU_SOCKET");
    pDeinit();
    pthread_cond_destroy(&cb.cv);
    pthread_mutex_destroy(&cb.mu);
    dlclose(dl);
    printf("PASS [6/6] OMX Anti-Gray regressions (hw_vdec=0 -> 0x80001009, mid-stream drop -> 0 gray frames)\n");
}

static char g_r3_diag_buf[8192];
static size_t g_r3_diag_len = 0u;

static void r3_capture_log_cb(const char *msg)
{
    if (!msg) return;
    size_t n = strlen(msg);
    if (g_r3_diag_len + n + 2u < sizeof(g_r3_diag_buf)) {
        memcpy(g_r3_diag_buf + g_r3_diag_len, msg, n);
        g_r3_diag_len += n;
        g_r3_diag_buf[g_r3_diag_len++] = '\n';
        g_r3_diag_buf[g_r3_diag_len] = '\0';
    }
}

static int32_t mock_vcenc_init_fail_rc1(const void *cfg_ptr, void **out_inst, const void *ext_ewl)
{
    (void)cfg_ptr; (void)out_inst; (void)ext_ewl;
    return -1;
}

static int32_t mock_vcenc_init_crash_sigsegv(const void *cfg_ptr, void **out_inst, const void *ext_ewl)
{
    (void)cfg_ptr; (void)out_inst; (void)ext_ewl;
    (void)raise(SIGSEGV);
    return -1;
}

static int32_t mock_vcenc_init_r4_cuinfo_zero_neg3(const void *cfg_ptr, void **out_inst, const void *ext_ewl)
{
    uint8_t patched[DIJUN_VCENC_CFG_ALLOC_BYTES];
    memcpy(patched, cfg_ptr, sizeof(patched));
    /* First verify production caller actually supplied R5 values (+0xb4==-1, +0x88==16, +0x8c==12) */
    uint32_t got_88 = 0u, got_8c = 0u, got_b4 = 0u;
    memcpy(&got_88, patched + 0x88u, 4u);
    memcpy(&got_8c, patched + 0x8cu, 4u);
    memcpy(&got_b4, patched + 0xb4u, 4u);
    assert(got_88 == DIJUN_VCENC_SPS_DEFAULT_88);
    assert(got_8c == DIJUN_VCENC_SPS_DEFAULT_8C);
    assert(got_b4 == DIJUN_VCENC_CU_INFO_VER_AUTO);
    /* Inject R4-Bug #1 (cuInfoVersion == 0) -> must return -3 with non-NULL stale *out_inst! */
    uint32_t zero = 0u;
    memcpy(patched + 0xb4u, &zero, 4u);
    return mock_vcenc_init(patched, out_inst, ext_ewl);
}

static int32_t mock_vcenc_strm_start_crash_sigill(void *inst, const void *in_ptr, void *out_ptr)
{
    (void)inst; (void)in_ptr; (void)out_ptr;
    (void)raise(SIGILL);
    return -3;
}

static void test_r3_smoke_diagnostics_and_pipe_forwarding(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);

    /* 1. Forked smoke (single-threaded before server threads start -> safe under Normal/ASan/TSan!) */
    g_r3_diag_len = 0u;
    g_r3_diag_buf[0] = '\0';
    struct dijun_vpu_hw_ctx hw_ok;
    assert(dijun_vpu_hw_ctx_init(&hw_ok, &sops, &hops, r3_capture_log_cb, 0) == 0);
    assert(hw_ok.hw_venc_usable == 1);
    assert(hw_ok.hw_vdec_usable == 1);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init_enter ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=strm_start ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=strm_encode ret=1 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=ok ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "smoke_child: is_enc=1 exited=0 sig=0") != NULL);
    assert(strstr(g_r3_diag_buf, "smoke_child: is_enc=0 exited=0 sig=0") != NULL);
    dijun_vpu_hw_ctx_destroy(&hw_ok);

    /* 2. Injected VCEncInit failure -> must emit vcenc_init_enter + ret=-1 & exited=1 sig=0 */
    g_r3_diag_len = 0u;
    g_r3_diag_buf[0] = '\0';
    struct dijun_vpu_hw_ops hops_fail = hops;
    hops_fail.vcenc_init = mock_vcenc_init_fail_rc1;
    struct dijun_vpu_hw_ctx hw_fail;
    assert(dijun_vpu_hw_ctx_init(&hw_fail, &sops, &hops_fail, r3_capture_log_cb, 0) == 0);
    assert(hw_fail.hw_venc_usable == 0);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init_enter ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init ret=-1 ") != NULL);
    assert(strstr(g_r3_diag_buf, "smoke_child: is_enc=1 exited=1 sig=0") != NULL);
    dijun_vpu_hw_ctx_destroy(&hw_fail);

    /* 3. Simulated mid-smoke SIGILL crash in child -> parent pipe still gets prior step AND sig=4! */
    g_r3_diag_len = 0u;
    g_r3_diag_buf[0] = '\0';
    struct dijun_vpu_hw_ops hops_sig = hops;
    hops_sig.vcenc_strm_start = mock_vcenc_strm_start_crash_sigill;
    struct dijun_vpu_hw_ctx hw_sig;
    assert(dijun_vpu_hw_ctx_init(&hw_sig, &sops, &hops_sig, r3_capture_log_cb, 0) == 0);
    assert(hw_sig.hw_venc_usable == 0);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init_enter ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "smoke_child: is_enc=1 exited=-1 sig=4") != NULL);
    dijun_vpu_hw_ctx_destroy(&hw_sig);

    /* 4. R4 pre-init observability: SIGSEGV inside VCEncInit still logs vcenc_init_enter + sig=11! */
    g_r3_diag_len = 0u;
    g_r3_diag_buf[0] = '\0';
    struct dijun_vpu_hw_ops hops_segv = hops;
    hops_segv.vcenc_init = mock_vcenc_init_crash_sigsegv;
    struct dijun_vpu_hw_ctx hw_segv;
    assert(dijun_vpu_hw_ctx_init(&hw_segv, &sops, &hops_segv, r3_capture_log_cb, 0) == 0);
    assert(hw_segv.hw_venc_usable == 0);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init_enter ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "smoke_child: is_enc=1 exited=-1 sig=11") != NULL);
    dijun_vpu_hw_ctx_destroy(&hw_segv);

    /* 5. R5 (R4-Bug #1) regression: injecting cuInfoVersion==0 triggers ret=-3 with non-NULL vc_inst! */
    g_r3_diag_len = 0u;
    g_r3_diag_buf[0] = '\0';
    struct dijun_vpu_hw_ops hops_cu0 = hops;
    hops_cu0.vcenc_init = mock_vcenc_init_r4_cuinfo_zero_neg3;
    struct dijun_vpu_hw_ctx hw_cu0;
    assert(dijun_vpu_hw_ctx_init(&hw_cu0, &sops, &hops_cu0, r3_capture_log_cb, 0) == 0);
    assert(hw_cu0.hw_venc_usable == 0);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init_enter ret=0 ") != NULL);
    assert(strstr(g_r3_diag_buf, "enc_smoke: step=vcenc_init ret=-3 vc_inst=0xdead00b4 ") != NULL);
    assert(strstr(g_r3_diag_buf, "smoke_child: is_enc=1 exited=1 sig=0") != NULL);
    dijun_vpu_hw_ctx_destroy(&hw_cu0);

    printf("PASS [0/7] R6 forked smoke pipe diagnostics (vcenc_init_enter + ok + ret=-1 + R4-Bug#1 cuInfoVersion=0 ret=-3 + SIGILL sig=4 + SIGSEGV sig=11) & cfg+0xb4/+0x88/+0x8c/tile_w/h/cfg+0x150/0x3f0/11264B/LTR ASan guards\n");
}

/* ---- Test 7: R6 Three-Bug Anti-Regression Gate (R5-Bug #1, #2, #3) ---- */

struct r6_omx_cb {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             cmd_done;
    int             flush_done_cnt;
    int             ebd_done;
    int             fbd_done;
    int             err_seen;
    OMX_U32         last_err;
    OMX_U32         filled_len;
    OMX_U32         out_flags;
    OMX_BUFFERHEADERTYPE *last_fbd_hdr;
};

static OMX_U32 r6_event(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev, OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)d2; (void)ed;
    struct r6_omx_cb *c = (struct r6_omx_cb *)app;
    pthread_mutex_lock(&c->mu);
    if (ev == OMX_EventCmdComplete && d1 == OMX_CommandStateSet) c->cmd_done = 1;
    else if (ev == OMX_EventCmdComplete && d1 == OMX_CommandFlush) c->flush_done_cnt++;
    else if (ev == OMX_EventError) { c->err_seen = 1; c->last_err = d1; }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}

static OMX_U32 r6_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR b)
{
    (void)h; (void)b;
    struct r6_omx_cb *c = (struct r6_omx_cb *)app;
    pthread_mutex_lock(&c->mu);
    c->ebd_done = 1;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}

static OMX_U32 r6_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR b)
{
    (void)h;
    struct r6_omx_cb *c = (struct r6_omx_cb *)app;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)b;
    pthread_mutex_lock(&c->mu);
    c->filled_len = hdr ? hdr->nFilledLen : 0u;
    c->out_flags = hdr ? hdr->nFlags : 0u;
    c->last_fbd_hdr = hdr;
    c->fbd_done = 1;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}

static double r6_calc_y_stddev(const uint8_t *y_ptr, uint32_t w, uint32_t h, uint32_t stride)
{
    double sum = 0.0, sum2 = 0.0;
    size_t n = 0u;
    for (uint32_t y = 0u; y < h; y++) {
        const uint8_t *row = y_ptr + (size_t)y * stride;
        for (uint32_t x = 0u; x < w; x++) {
            double v = (double)row[x];
            sum += v;
            sum2 += v * v;
            n++;
        }
    }
    if (n == 0u) return 0.0;
    double mean = sum / (double)n;
    double var = (sum2 / (double)n) - mean * mean;
    return (var > 0.0) ? sqrt(var) : 0.0;
}

static void r6_check_surface_codec_dmta(void *dl, const char *comp_name,
                                        uint32_t W, uint32_t H,
                                        const uint8_t *vec_bs, size_t vec_len,
                                        size_t vcl_off, uint32_t out_buf_cnt,
                                        int expect_ext_pool)
{
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pGetHandle && pFreeHandle && out_buf_cnt >= 1u && out_buf_cnt <= 16u);

    struct r6_omx_cb cb;
    memset(&cb, 0, sizeof(cb));
    pthread_mutex_init(&cb.mu, NULL);
    pthread_cond_init(&cb.cv, NULL);
    OMX_CALLBACKTYPE cbs = { r6_event, r6_ebd, r6_fbd };

    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)comp_name, &cb, &cbs) == OMX_ErrorNone && h != NULL);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    OMX_EXT_CODEC_VIDEO_PORT_FORMAT cfmt = { sizeof(cfmt), 0x01010002u, 1u, 0u, 0u, OHOS_PIXEL_FMT_YCBCR_420_SP, (60u << 16) };
    assert(comp->SetParameter(h, OMX_IndexExtCodecVideoPortFormat, &cfmt) == OMX_ErrorNone);

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd);
        pd.nVersion = 0x01010002u;
        pd.nPortIndex = pidx;
        comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
        pd.nBufferCountActual = (pidx == 1u) ? out_buf_cnt : 4u;
        pd.video.nFrameWidth = W;
        pd.video.nFrameHeight = H;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
    }

    OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
    assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(!cb.err_seen);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);

    const uint32_t BS_CAP = 512u * 1024u;
    uint32_t exp_stride = (W + 127u) & ~127u;
    uint32_t exp_reserve_h = (H + 63u) & ~63u;
    uint32_t exp_compact_pixels = exp_stride * H * 3u / 2u;
    uint32_t exp_alloc_pixels = exp_stride * exp_reserve_h * 3u / 2u;
    uint32_t exp_aligned = (exp_alloc_pixels + 4095u) & ~4095u;
    uint32_t exp_total = exp_aligned + 4096u;

    OMX_BUFFERHEADERTYPE *in_hdrs[4] = { NULL, NULL, NULL, NULL };
    OMX_BUFFERHEADERTYPE *out_hdrs[16];
    int32_t in_fds[4] = { -1, -1, -1, -1 };
    int cloned_fds[16];
    for (uint32_t i = 0u; i < 16u; i++) { out_hdrs[i] = NULL; cloned_fds[i] = -1; }

    for (uint32_t i = 0u; i < 4u; i++) {
        assert(comp->AllocateBuffer(h, &in_hdrs[i], 0u, &in_fds[i], BS_CAP) == OMX_ErrorNone && in_fds[i] >= 0);
    }
    for (uint32_t i = 0u; i < out_buf_cnt; i++) {
        uint64_t app_priv_dummy[2] = { 0xCAFEBABE11223344ULL, 0x5566778899AABBCCULL };
        assert(comp->AllocateBuffer(h, &out_hdrs[i], 1u, app_priv_dummy, 0u) == OMX_ErrorNone);
        ohos_buffer_handle_full bh;
        memcpy(&bh, out_hdrs[i]->pBuffer, sizeof(bh));
        assert(bh.size == (int32_t)exp_total && out_hdrs[i]->nAllocLen == exp_aligned);
        cloned_fds[i] = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
        assert(cloned_fds[i] >= 0);
    }

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(!cb.err_seen);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);

    if (vcl_off > 0u && vcl_off < vec_len) {
        uint8_t *cfg_map = (uint8_t *)mmap(NULL, BS_CAP, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[0], 0);
        assert(cfg_map != MAP_FAILED);
        memcpy(cfg_map, vec_bs, vcl_off);
        munmap(cfg_map, BS_CAP);
        in_hdrs[0]->nOffset = 0u;
        in_hdrs[0]->nFilledLen = (OMX_U32)vcl_off;
        in_hdrs[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        comp->EmptyThisBuffer(h, in_hdrs[0]);
        pthread_mutex_lock(&cb.mu);
        while (!cb.ebd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
        assert(!cb.err_seen && cb.fbd_done == 0);
        cb.ebd_done = 0;
        pthread_mutex_unlock(&cb.mu);
    }

    const uint8_t *vcl_ptr = (vcl_off > 0u && vcl_off < vec_len) ? (vec_bs + vcl_off) : vec_bs;
    size_t vcl_len = (vcl_off > 0u && vcl_off < vec_len) ? (vec_len - vcl_off) : vec_len;

    uint8_t *in_map = (uint8_t *)mmap(NULL, BS_CAP, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[1], 0);
    assert(in_map != MAP_FAILED);
    memcpy(in_map, vcl_ptr, vcl_len);
    munmap(in_map, BS_CAP);
    in_hdrs[1]->nOffset = 0u;
    in_hdrs[1]->nFilledLen = (OMX_U32)vcl_len;
    in_hdrs[1]->nTimeStamp = 33333;
    in_hdrs[1]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
    for (uint32_t i = 0u; i < out_buf_cnt; i++) {
        out_hdrs[i]->nOffset = 0u;
        out_hdrs[i]->nFilledLen = 0u;
        comp->FillThisBuffer(h, out_hdrs[i]);
    }
    comp->EmptyThisBuffer(h, in_hdrs[1]);
    pthread_mutex_lock(&cb.mu);
    while ((!cb.ebd_done || !cb.fbd_done) && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(!cb.err_seen && cb.filled_len > 0u);
    if (!expect_ext_pool) {
        assert(cb.filled_len == exp_compact_pixels);
    }
    OMX_BUFFERHEADERTYPE *fbd_h = cb.last_fbd_hdr;
    pthread_mutex_unlock(&cb.mu);

    int out_idx = -1;
    for (uint32_t i = 0u; i < out_buf_cnt; i++) {
        if (out_hdrs[i] == fbd_h) { out_idx = (int)i; break; }
    }
    assert(out_idx >= 0);

    OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
    assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
    if (expect_ext_pool) {
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
    } else {
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) == 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
    }

    const uint8_t *dec_map = (const uint8_t *)mmap(NULL, exp_total, PROT_READ, MAP_SHARED, cloned_fds[out_idx], 0);
    assert(dec_map != MAP_FAILED);
    const uint32_t *tail = (const uint32_t *)(const void *)(dec_map + (exp_total - 4096u));
    assert(tail[0] == 0x444D5441u && tail[1] == 4u); /* DMTA v4 footer MUST remain 100% intact! */
    double std_y = r6_calc_y_stddev(dec_map, W, H, exp_stride);
    munmap((void *)(uintptr_t)dec_map, exp_total);
    assert(std_y > 15.0);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
    pthread_mutex_unlock(&cb.mu);

    for (uint32_t i = 0u; i < 4u; i++) {
        comp->FreeBuffer(h, 0u, in_hdrs[i]);
    }
    for (uint32_t i = 0u; i < out_buf_cnt; i++) {
        comp->FreeBuffer(h, 1u, out_hdrs[i]);
        close(cloned_fds[i]);
    }
    pFreeHandle(h);
    pthread_cond_destroy(&cb.cv);
    pthread_mutex_destroy(&cb.mu);
}

static void r6_check_surface_hevc_dmta(void *dl, uint32_t W, uint32_t H,
                                       const uint8_t *vec_bs, size_t vec_len,
                                       size_t vcl_off, uint32_t out_buf_cnt,
                                       int expect_ext_pool)
{
    r6_check_surface_codec_dmta(dl, "OMX.hisi.video.decoder.hevc", W, H,
                                vec_bs, vec_len, vcl_off, out_buf_cnt, expect_ext_pool);
}

static void r6_check_omx_vp9_av1_buf_policy(void *dl, const char *comp_name,
                                            const uint8_t *vec_bs, size_t vec_len,
                                            uint32_t cfg_out_cnt, uint32_t alloc_out_cnt,
                                            int expect_ext_pool)
{
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pGetHandle && pFreeHandle && alloc_out_cnt >= 1u && alloc_out_cnt <= 12u);

    struct r6_omx_cb cb;
    memset(&cb, 0, sizeof(cb));
    pthread_mutex_init(&cb.mu, NULL);
    pthread_cond_init(&cb.cv, NULL);
    OMX_CALLBACKTYPE cbs = { r6_event, r6_ebd, r6_fbd };

    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)comp_name, &cb, &cbs) == OMX_ErrorNone && h != NULL);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    const uint32_t W = 256u, H = 144u, YUV_SZ = W * H * 3u / 2u, BS_SZ = 65536u;
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 0u;
    comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = W;
    pd.video.nFrameHeight = H;
    pd.nBufferSize = BS_SZ;
    assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

    pd.nPortIndex = 1u;
    comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = W;
    pd.video.nFrameHeight = H;
    pd.nBufferCountActual = cfg_out_cnt;
    pd.nBufferSize = YUV_SZ;
    assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

    int32_t in_fd = -1;
    int32_t out_fds[12];
    OMX_BUFFERHEADERTYPE *in_hdr = NULL;
    OMX_BUFFERHEADERTYPE *out_hdrs[12];
    for (uint32_t i = 0u; i < 12u; i++) { out_fds[i] = -1; out_hdrs[i] = NULL; }

    assert(comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, BS_SZ) == OMX_ErrorNone && in_fd >= 0);
    for (uint32_t i = 0u; i < alloc_out_cnt; i++) {
        assert(comp->AllocateBuffer(h, &out_hdrs[i], 1u, &out_fds[i], YUV_SZ) == OMX_ErrorNone && out_fds[i] >= 0);
    }

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(!cb.err_seen);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(!cb.err_seen);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);

    uint8_t *im = (uint8_t *)mmap(NULL, BS_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    assert(im != MAP_FAILED);
    memcpy(im, vec_bs, vec_len);
    munmap(im, BS_SZ);

    in_hdr->nOffset = 0u;
    in_hdr->nFilledLen = (OMX_U32)vec_len;
    in_hdr->nTimeStamp = 33333;
    in_hdr->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;

    for (uint32_t i = 0u; i < alloc_out_cnt; i++) {
        out_hdrs[i]->nOffset = 0u;
        out_hdrs[i]->nFilledLen = 0u;
        comp->FillThisBuffer(h, out_hdrs[i]);
    }
    comp->EmptyThisBuffer(h, in_hdr);

    pthread_mutex_lock(&cb.mu);
    while ((!cb.ebd_done || !cb.fbd_done) && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
    assert(!cb.err_seen && cb.filled_len == YUV_SZ);
    OMX_BUFFERHEADERTYPE *emitted = cb.last_fbd_hdr;
    pthread_mutex_unlock(&cb.mu);

    int emitted_fd = -1;
    for (uint32_t i = 0u; i < alloc_out_cnt; i++) {
        if (out_hdrs[i] == emitted) { emitted_fd = out_fds[i]; break; }
    }
    assert(emitted_fd >= 0);

    OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
    assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
    if (expect_ext_pool) {
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
    } else {
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) == 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
    }

    const uint8_t *om = (const uint8_t *)mmap(NULL, YUV_SZ, PROT_READ, MAP_SHARED, emitted_fd, 0);
    assert(om != MAP_FAILED);
    double std_y = r6_calc_y_stddev(om, W, H, W);
    munmap((void *)(uintptr_t)om, YUV_SZ);
    assert(std_y > 15.0);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
    cb.cmd_done = 0;
    pthread_mutex_unlock(&cb.mu);
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    pthread_mutex_lock(&cb.mu);
    while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
    pthread_mutex_unlock(&cb.mu);

    comp->FreeBuffer(h, 0u, in_hdr);
    for (uint32_t i = 0u; i < alloc_out_cnt; i++) {
        comp->FreeBuffer(h, 1u, out_hdrs[i]);
    }
    pFreeHandle(h);
    pthread_cond_destroy(&cb.cv);
    pthread_mutex_destroy(&cb.mu);
}

static void test_r6_three_bug_regressions(const char *sock_path, const char *omx_so)
{
    /* R6-Reg #1a: Defense-in-depth linear capacity floor hw_sh=(ref_h+15)&~15 in dijun_vpu_hw_reg_out_buf */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1920u;
        cr.height = 1080u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t TIGHT_1080P = 3112960u;          /* exp_aligned for 1920x1080 Surface (pre-DMTA) */
        const uint32_t FULL_1088P  = 1920u * 1088u * 3u / 2u; /* 3,133,440 B required by VC8000D PP0 */
        int tight_fd = -1, full_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, TIGHT_1080P, &tight_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, FULL_1088P, &full_fd) == 0);

        struct dijun_vpu_reg_buf_req rr_tight = {
            .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = 1u,
            .size = TIGHT_1080P, .stride_bytes = 1920u, .chroma_stride = 1920u,
            .slice_height = 1080u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
        };
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr_tight, tight_fd, NULL) == -ENOSPC);

        struct dijun_vpu_reg_buf_req rr_full = rr_tight;
        rr_full.size = FULL_1088P;
        rr_full.slice_height = 1088u;
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr_full, full_fd, NULL) == 0);

        close(tight_fd);
        close(full_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* R6-Reg #2: Strict AV1 Section 5 OBU syntax + trailing_one_bit gate on k_dijun_vec_av1_256x144 */
    {
        /* Negative: old R5 hand-written 42B bogus OBU MUST fail trailing_one_bit check! */
        static const uint8_t k_r5_bad_av1[] = {
            0x0Au, 0x06u, 0x09u, 0x21u, 0xDFu, 0xF1u, 0xEDu, 0x20u,
            0x32u, 0x20u,
            0x10u, 0x5Au, 0xC3u, 0x7Eu, 0x91u, 0x24u, 0xDBu, 0x68u,
            0x3Cu, 0xA5u, 0x19u, 0xF0u, 0x4Bu, 0x82u, 0xE7u, 0x5Du,
            0x73u, 0x1Eu, 0xB4u, 0x69u, 0xD2u, 0x0Fu, 0x8Cu, 0x47u,
            0xA1u, 0x56u, 0xEBu, 0x38u, 0x9Du, 0xC4u, 0x2Au, 0x7Fu
        };
        assert(validate_av1_obu_strict(k_r5_bad_av1, sizeof(k_r5_bad_av1), NULL, NULL, NULL) != 0);

        /* Positive: real ffmpeg/libaom-av1 256x144 Section 5 OBU MUST pass strict validator + scanner! */
        uint32_t av1_w = 0u, av1_h = 0u, av1_bd = 0u;
        assert(validate_av1_obu_strict(k_dijun_vec_av1_256x144, sizeof(k_dijun_vec_av1_256x144),
                                       &av1_w, &av1_h, &av1_bd) == 0);
        assert(av1_w == 256u && av1_h == 144u && av1_bd == 8u);

        struct dijun_vpu_bs_scan_info sc;
        dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_AV1, k_dijun_vec_av1_256x144,
                                 sizeof(k_dijun_vec_av1_256x144), &sc);
        assert(sc.has_param == 1 && sc.has_vcl == 1 && sc.has_idr == 1);
        assert(sc.parsed_w == 256u && sc.parsed_h == 144u && sc.bit_depth == 8u);
    }

    /* R6-Reg #3a-1: Direct Sidecar 1-buf VP9 ext_pool_mode now auto-heals via W48-P2 HDRS_RDY fallback! */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1, out_fd = -1;
        const uint32_t YUV_SZ = 256u * 144u * 3u / 2u;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fd) == 0);
        uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memcpy(im, k_dijun_vec_vp9_256x144, sizeof(k_dijun_vec_vp9_256x144));
        munmap(im, 65536u);

        struct dijun_vpu_reg_buf_req rr = {
            .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = 1u,
            .size = YUV_SZ, .stride_bytes = 256u, .chroma_stride = 256u,
            .slice_height = 144u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
        };
        assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fd, NULL) == 0);

        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)sizeof(k_dijun_vec_vp9_256x144);
        preq.flags = DIJUN_VPU_FLAG_EOS;
        preq.width = 256u;
        preq.height = 144u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(dijun_vpu_unpack_res_chg_min_bufs(&presp) == 4u);

        uint32_t cur_gen = 0u;
        for (int attempt = 0; attempt < 3; attempt++) {
            struct dijun_vpu_unreg_pool_resp ur_tmp;
            assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, cur_gen, &ur_tmp) == 0);
            cur_gen = ur_tmp.active_pool_gen;
            struct dijun_vpu_reg_buf_req rr_retry = {
                .session_id = cresp.session_id, .pool_gen = cur_gen, .buf_id = 1u,
                .size = YUV_SZ, .stride_bytes = 256u, .chroma_stride = 256u,
                .slice_height = 144u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr_retry, out_fd, NULL) == 0);
            struct dijun_vpu_process_req_v2 dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.session_id = cresp.session_id;
            dreq.width = 256u; dreq.height = 144u;
            assert(dijun_vpu_client_drain_eos_v2(&cli, &dreq, -1, &presp, NULL, 0u) == 0);
            if (attempt < 2) {
                assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
                assert(presp.out_bytes_written == 0u);
            }
        }
        assert(presp.out_bytes_written == YUV_SZ && presp.out_buf_id == 1u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) == 0u);
        assert(mock_active_iova_count() == 0u);
        assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, cur_gen, presp.out_buf_id) == 0);

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* R6-Reg #3a-2: When all 4/4 ext_pool slots are held by client, 5th frame still reports EXT_BUF_MISS */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 192u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        int in_fd = -1, out_fds[4] = { -1, -1, -1, -1 };
        const uint32_t YUV_SZ = 256u * 192u * 3u / 2u;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        size_t au_n = build_djv2_hevc_au(im, 256u, 192u, 0, 0u, 0u, NULL, 0u);
        munmap(im, 65536u);
        for (uint32_t i = 0u; i < 4u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fds[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = i + 1u,
                .size = YUV_SZ, .stride_bytes = 256u, .chroma_stride = 256u,
                .slice_height = 192u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
        }
        uint32_t held_ids[4] = { 0u, 0u, 0u, 0u };
        for (int f = 0; f < 4; f++) {
            struct dijun_vpu_process_req_v2 preq;
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id; preq.in_bytes_used = (uint32_t)au_n;
            preq.width = 256u; preq.height = 192u; preq.timestamp_us = (f + 1) * 16666;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
            assert(presp.out_bytes_written > 0u && (presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
            held_ids[f] = presp.out_buf_id;
        }
        struct dijun_vpu_process_req_v2 preq5;
        memset(&preq5, 0, sizeof(preq5));
        preq5.session_id = cresp.session_id; preq5.in_bytes_used = (uint32_t)au_n;
        preq5.width = 256u; preq5.height = 192u; preq5.timestamp_us = 99999;
        struct dijun_vpu_process_resp_v2 presp5;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq5, in_fd, -1, &presp5, NULL, 0u) == 0);
        assert(presp5.out_bytes_written == 0u && (presp5.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
        for (int f = 0; f < 4; f++) {
            assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, held_ids[f]) == 0);
        }
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* B2 Regression: Post-Flush decode without resending SPS/PPS (internal + ext_pool) & OMX error clear */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        for (int use_ext = 0; use_ext <= 1; use_ext++) {
            struct dijun_vpu_create_req_v2 cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_HEVC;
            cr.width = 1280u;
            cr.height = 720u;
            cr.fps = 60u;
            cr.color_format = DIJUN_VPU_FMT_NV12;
            cr.bit_depth = 8u;
            cr.flags = use_ext ? DIJUN_VPU_FLAG_EXT_POOL_MODE : 0u;
            struct dijun_vpu_create_resp_v2 cresp;
            assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

            int in_fd = -1, out_fd = -1;
            const uint32_t YUV_SZ = 1280u * 720u * 3u / 2u;
            assert(dijun_vpu_client_alloc_dmabuf(&cli, 131072u, &in_fd) == 0);
            uint8_t *im = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            assert(im != MAP_FAILED);

            int ext_fds[4] = { -1, -1, -1, -1 };
            if (use_ext) {
                for (uint32_t i = 0u; i < 4u; i++) {
                    assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &ext_fds[i]) == 0);
                    struct dijun_vpu_reg_buf_req rr = {
                        .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = 50u + i,
                        .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                        .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
                    };
                    assert(dijun_vpu_client_reg_out_buf(&cli, &rr, ext_fds[i], NULL) == 0);
                }
            } else {
                assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fd) == 0);
            }

            /* 1) Send standalone VPS/SPS/PPS header once */
            memcpy(im, k_dijun_vec_hevc_720p, DIJUN_VEC_HEVC_720P_VCL_OFF);
            struct dijun_vpu_process_req_v2 preq;
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id;
            preq.in_bytes_used = (uint32_t)DIJUN_VEC_HEVC_720P_VCL_OFF;
            preq.flags = DIJUN_VPU_FLAG_CODECCFG;
            preq.width = 1280u;
            preq.height = 720u;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);

            /* 2) Decode pre-flush AU without param set (relies on hdr_cache prepend) */
            size_t au_len = build_djv2_hevc_au(im, 1280u, 720u, 0, 0u, 0u, NULL, 0u);
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id;
            preq.in_bytes_used = (uint32_t)au_len;
            preq.out_capacity = YUV_SZ;
            preq.width = 1280u;
            preq.height = 720u;
            preq.timestamp_us = 16666;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
            assert(presp.out_bytes_written == YUV_SZ);
            if (use_ext) {
                assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
            }

            /* 3) Flush session, then decode AGAIN without resending SPS/PPS! */
            assert(dijun_vpu_client_flush_session(&cli, cresp.session_id, 0xFFFFFFFFu) == 0);
            au_len = build_djv2_hevc_au(im, 1280u, 720u, 0, 0u, 0u, NULL, 0u);
            im[4] = 0x02u; /* Non-IDR TRAIL_R VCL slice, zero SPS/PPS! */
            preq.in_bytes_used = (uint32_t)au_len;
            preq.timestamp_us = 33333;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
            assert(presp.out_bytes_written == YUV_SZ && presp.timestamp_us == 33333);
            if (use_ext) {
                struct dijun_vpu_unreg_pool_resp uresp;
                assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
                assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, 0u, &uresp) == 0);
                assert(uresp.unmapped_count == 4u);
                for (int i = 0; i < 4; i++) close(ext_fds[i]);
            } else {
                close(out_fd);
            }
            munmap(im, 131072u);
            close(in_fd);
            assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        }
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* R6-Reg #1b & #3b/c: Full OMX E2E verification through libOMX_Core_host.so */
    {
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        assert(pInit && pDeinit && pInit() == OMX_ErrorNone);
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);

        /* MOD03-R2 F2-B Contract: calc_surface_handle_layout now reserves align(h,64) rows
         * with 128B NV12 stride (matching dijun_buffer_vdi), so 4-buf HEVC (< min 12 bufs)
         * safely uses internal DWL DPB while 12-buf HEVC 720p and 12-buf AVC 720p BOTH run
         * 100% zero-copy EXT_POOL_MODE with DMTA v4 intact! */
        r6_check_surface_hevc_dmta(dl, DIJUN_VEC_HEVC_1080P_WIDTH, DIJUN_VEC_HEVC_1080P_HEIGHT,
                                   k_dijun_vec_hevc_1080p, sizeof(k_dijun_vec_hevc_1080p),
                                   DIJUN_VEC_HEVC_1080P_VCL_OFF, 4u, 0);
        r6_check_surface_hevc_dmta(dl, DIJUN_VEC_HEVC_720P_WIDTH, DIJUN_VEC_HEVC_720P_HEIGHT,
                                   k_dijun_vec_hevc_720p, sizeof(k_dijun_vec_hevc_720p),
                                   DIJUN_VEC_HEVC_720P_VCL_OFF, 4u, 0);
        r6_check_surface_hevc_dmta(dl, DIJUN_VEC_HEVC_720P_WIDTH, DIJUN_VEC_HEVC_720P_HEIGHT,
                                   k_dijun_vec_hevc_720p, sizeof(k_dijun_vec_hevc_720p),
                                   DIJUN_VEC_HEVC_720P_VCL_OFF, 12u, 1);
        r6_check_surface_codec_dmta(dl, "OMX.hisi.video.decoder.avc",
                                    DIJUN_VEC_AVC_720P_WIDTH, DIJUN_VEC_AVC_720P_HEIGHT,
                                    k_dijun_vec_avc_720p, sizeof(k_dijun_vec_avc_720p),
                                    DIJUN_VEC_AVC_720P_VCL_OFF, 12u, 1);

        /* B2 OMX Contract: Error -> OMX_CommandFlush clears hw_fatal_err -> next frame decodes cleanly */
        {
            OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
                (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
            OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
            struct r6_omx_cb cb;
            memset(&cb, 0, sizeof(cb));
            pthread_mutex_init(&cb.mu, NULL);
            pthread_cond_init(&cb.cv, NULL);
            OMX_CALLBACKTYPE cbs = { r6_event, r6_ebd, r6_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)"OMX.dijun.video.decoder.av1", &cb, &cbs) == OMX_ErrorNone);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
            const uint32_t W = 256u, H = 144u, YUV_SZ = W * H * 3u / 2u, BS_SZ = 65536u;
            OMX_PARAM_PORTDEFINITIONTYPE pd;
            memset(&pd, 0, sizeof(pd)); pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
            comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = W; pd.video.nFrameHeight = H; pd.nBufferSize = BS_SZ;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.nPortIndex = 1u; comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = W; pd.video.nFrameHeight = H; pd.nBufferSize = YUV_SZ; pd.nBufferCountActual = 4u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            int32_t in_fd = -1, out_fds[4] = { -1, -1, -1, -1 };
            OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdrs[4] = { NULL, NULL, NULL, NULL };
            assert(comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, BS_SZ) == OMX_ErrorNone);
            for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &out_hdrs[i], 1u, &out_fds[i], YUV_SZ) == OMX_ErrorNone);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);

            static const uint8_t k_bad_av1[] = {
                0x0Au, 0x06u, 0x09u, 0x21u, 0xDFu, 0xF1u, 0xEDu, 0x20u,
                0x32u, 0x20u, 0x10u, 0x5Au, 0xC3u, 0x7Eu, 0x91u, 0x24u
            };
            uint8_t *im = (uint8_t *)mmap(NULL, BS_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            assert(im != MAP_FAILED);
            memcpy(im, k_bad_av1, sizeof(k_bad_av1));
            in_hdr->nOffset = 0u; in_hdr->nFilledLen = sizeof(k_bad_av1); in_hdr->nFlags = 0u;
            out_hdrs[0]->nOffset = 0u; out_hdrs[0]->nFilledLen = 0u;
            comp->FillThisBuffer(h, out_hdrs[0]);
            comp->EmptyThisBuffer(h, in_hdr);
            pthread_mutex_lock(&cb.mu);
            while (!cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
            assert(cb.last_err == OMX_ErrorHardware);
            pthread_mutex_unlock(&cb.mu);

            /* Before Flush, sticky hw_fatal_err rejects new buffers */
            assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorHardware);

            /* Flush resets hw_fatal_err so subsequent valid stream decodes cleanly */
            comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL);
            pthread_mutex_lock(&cb.mu);
            while (cb.flush_done_cnt < 2) pthread_cond_wait(&cb.cv, &cb.mu);
            cb.flush_done_cnt = 0; cb.err_seen = 0; cb.ebd_done = 0; cb.fbd_done = 0;
            pthread_mutex_unlock(&cb.mu);

            memcpy(im, k_dijun_vec_av1_256x144, sizeof(k_dijun_vec_av1_256x144));
            munmap(im, BS_SZ);
            in_hdr->nOffset = 0u; in_hdr->nFilledLen = sizeof(k_dijun_vec_av1_256x144);
            in_hdr->nTimeStamp = 66666; in_hdr->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
            for (int i = 0; i < 4; i++) {
                out_hdrs[i]->nOffset = 0u; out_hdrs[i]->nFilledLen = 0u;
                assert(comp->FillThisBuffer(h, out_hdrs[i]) == OMX_ErrorNone);
            }
            assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorNone);
            pthread_mutex_lock(&cb.mu);
            while ((!cb.ebd_done || !cb.fbd_done) && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
            assert(!cb.err_seen && cb.filled_len == YUV_SZ);
            pthread_mutex_unlock(&cb.mu);

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); pthread_mutex_unlock(&cb.mu);
            comp->FreeBuffer(h, 0u, in_hdr);
            for (int i = 0; i < 4; i++) comp->FreeBuffer(h, 1u, out_hdrs[i]);
            pFreeHandle(h);
            pthread_cond_destroy(&cb.cv); pthread_mutex_destroy(&cb.mu);
        }

        /* R5-Bug #3b: Single-buffer VP9 & AV1 OMX clients auto-fallback to internal DWL DPB (>=9 bufs)
         * and decode cleanly (both default nBufferCountActual=4 and mismatch cfg=10/alloc=1)! */
        r6_check_omx_vp9_av1_buf_policy(dl, "OMX.xring.video.decoder.vp9",
                                        k_dijun_vec_vp9_256x144, sizeof(k_dijun_vec_vp9_256x144),
                                        4u, 1u, 0);
        r6_check_omx_vp9_av1_buf_policy(dl, "OMX.dijun.video.decoder.av1",
                                        k_dijun_vec_av1_256x144, sizeof(k_dijun_vec_av1_256x144),
                                        4u, 1u, 0);
        r6_check_omx_vp9_av1_buf_policy(dl, "OMX.xring.video.decoder.vp9",
                                        k_dijun_vec_vp9_256x144, sizeof(k_dijun_vec_vp9_256x144),
                                        10u, 1u, 0);
        /* W48-P2: VP9 256x144 (144%64!=0) rejects ext_pool even with 10 bufs; 256x192 (192%64==0) keeps ext_pool! */
        r6_check_omx_vp9_av1_buf_policy(dl, "OMX.xring.video.decoder.vp9",
                                        k_dijun_vec_vp9_256x144, sizeof(k_dijun_vec_vp9_256x144),
                                        10u, 10u, 0);

        /* Auto-recommend >=12/14 output buffers for aligned >=1280 HCodec streams unless explicitly overridden:
         * AVC uses 16-row alignment (1280x720 -> 14, 7680x4320 -> 12);
         * HEVC uses 64-row CTU alignment (3840x2176 -> 14, 7680x4352 -> 12, 4096x1712 / 1920x1080 / 1280x720 -> 4). */
        {
            OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
                (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
            OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
            assert(pGetHandle && pFreeHandle);

            struct r6_omx_cb cb_rec;
            memset(&cb_rec, 0, sizeof(cb_rec));
            pthread_mutex_init(&cb_rec.mu, NULL);
            pthread_cond_init(&cb_rec.cv, NULL);
            OMX_CALLBACKTYPE cbs_rec = { r6_event, r6_ebd, r6_fbd };
            OMX_HANDLETYPE h_rec = NULL;
            assert(pGetHandle(&h_rec, (OMX_STRING)"OMX.hisi.video.decoder.avc", &cb_rec, &cbs_rec) == OMX_ErrorNone && h_rec != NULL);
            OMX_COMPONENTTYPE *c_rec = (OMX_COMPONENTTYPE *)h_rec;

            OMX_PARAM_PORTDEFINITIONTYPE pd0, pd1;
            memset(&pd0, 0, sizeof(pd0));
            pd0.nSize = sizeof(pd0);
            pd0.nVersion = 0x01010002u;
            pd0.nPortIndex = 0u;
            assert(c_rec->GetParameter(h_rec, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
            pd0.video.nFrameWidth = 1280u;
            pd0.video.nFrameHeight = 720u;
            assert(c_rec->SetParameter(h_rec, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);

            memset(&pd1, 0, sizeof(pd1));
            pd1.nSize = sizeof(pd1);
            pd1.nVersion = 0x01010002u;
            pd1.nPortIndex = 1u;
            assert(c_rec->GetParameter(h_rec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(pd1.nBufferCountActual == 16u && pd1.nBufferCountMin == 12u);

            pd0.video.nFrameWidth = 7680u;
            pd0.video.nFrameHeight = 4320u;
            assert(c_rec->SetParameter(h_rec, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
            assert(c_rec->GetParameter(h_rec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(pd1.nBufferCountActual == 12u);

            pd1.nBufferCountActual = 4u; /* VPU-BUG-10: clamped to nBufferCountMin == 12u */
            assert(c_rec->SetParameter(h_rec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(c_rec->GetParameter(h_rec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(pd1.nBufferCountActual == 12u);

            pd1.nBufferCountActual = 14u;
            assert(c_rec->SetParameter(h_rec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            pd0.video.nFrameWidth = 3840u;
            pd0.video.nFrameHeight = 2160u;
            assert(c_rec->SetParameter(h_rec, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
            assert(c_rec->GetParameter(h_rec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(pd1.nBufferCountActual == 14u);

            pFreeHandle(h_rec);
            pthread_cond_destroy(&cb_rec.cv);
            pthread_mutex_destroy(&cb_rec.mu);

            struct r6_omx_cb cb_hevc;
            memset(&cb_hevc, 0, sizeof(cb_hevc));
            pthread_mutex_init(&cb_hevc.mu, NULL);
            pthread_cond_init(&cb_hevc.cv, NULL);
            OMX_HANDLETYPE h_hevc = NULL;
            assert(pGetHandle(&h_hevc, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &cb_hevc, &cbs_rec) == OMX_ErrorNone && h_hevc != NULL);
            OMX_COMPONENTTYPE *c_hevc = (OMX_COMPONENTTYPE *)h_hevc;
            memset(&pd0, 0, sizeof(pd0));
            pd0.nSize = sizeof(pd0); pd0.nVersion = 0x01010002u; pd0.nPortIndex = 0u;
            assert(c_hevc->GetParameter(h_hevc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
            pd0.video.nFrameWidth = 4096u;
            pd0.video.nFrameHeight = 1712u; /* 16 output buffers default for <=4K */
            assert(c_hevc->SetParameter(h_hevc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
            memset(&pd1, 0, sizeof(pd1));
            pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
            assert(c_hevc->GetParameter(h_hevc, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(pd1.nBufferCountActual == 16u && pd1.nBufferCountMin == 12u);

            pd0.video.nFrameWidth = 3840u;
            pd0.video.nFrameHeight = 2176u;
            assert(c_hevc->SetParameter(h_hevc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
            assert(c_hevc->GetParameter(h_hevc, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
            assert(pd1.nBufferCountActual == 16u);

            pFreeHandle(h_hevc);
            pthread_cond_destroy(&cb_hevc.cv);
            pthread_mutex_destroy(&cb_hevc.mu);
        }

        unsetenv("DIJUN_VPU_SOCKET");
        pDeinit();
        dlclose(dl);
    }

    /* Helper test: UseBuffer BufferHandle modifier lockstep (AFBC <-> LINEAR auto-alignment + Fail-Closed) */
    {
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle);
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);

        struct wire_bh_afbc {
            ohos_buffer_handle_full h;
            int32_t reserve[4];
        };
        const uint32_t W = 1280u, H = 768u; /* 64-row CTU aligned for HEVC ext_pool LINEAR + AFBC */
        const uint32_t AFBC_SZ = 1540096u; /* 1280x768 AFBC16x16 NV12 (1536000) + 4K DMTA */
        const uint64_t AFBC_MOD = 0x0800000000000101ULL;

        for (int pass = 0; pass < 3; pass++) {
            /* pass 0: mode=afbc + 12x LINEAR UseBuffer -> downgrades want_afbc_out=0, decodes ext_pool LINEAR
             * pass 1: mode="" + 12x AFBC UseBuffer -> upgrades want_afbc_out=1, decodes ext_pool AFBC
             * pass 2: mode="" + 4x AFBC UseBuffer -> internal DPB cannot copy LINEAR into AFBC -> Fail-Closed */
            if (pass == 0) setenv("DIJUN_HWCODEC_MODE", "afbc", 1);
            else unsetenv("DIJUN_HWCODEC_MODE");
            assert(pInit() == OMX_ErrorNone);

            struct r6_omx_cb cb;
            memset(&cb, 0, sizeof(cb));
            pthread_mutex_init(&cb.mu, NULL);
            pthread_cond_init(&cb.cv, NULL);
            OMX_CALLBACKTYPE cbs = { r6_event, r6_ebd, r6_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &cb, &cbs) == OMX_ErrorNone && h != NULL);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

            OMX_EXT_CODEC_VIDEO_PORT_FORMAT cfmt = { sizeof(cfmt), 0x01010002u, 1u, 0u, 0u, OHOS_PIXEL_FMT_YCBCR_420_SP, (60u << 16) };
            assert(comp->SetParameter(h, OMX_IndexExtCodecVideoPortFormat, &cfmt) == OMX_ErrorNone);
            uint32_t nout = (pass == 2) ? 4u : 12u;
            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
                comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
                pd.nBufferCountActual = (pidx == 1u) ? nout : 4u;
                pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
                assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            }
            OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
            assert(comp->SetParameter(h, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu);
            while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
            assert(!cb.err_seen);
            cb.cmd_done = 0;
            pthread_mutex_unlock(&cb.mu);

            OMX_BUFFERHEADERTYPE *in_hdrs[4] = { NULL, NULL, NULL, NULL };
            int32_t in_fds[4] = { -1, -1, -1, -1 };
            for (uint32_t i = 0u; i < 4u; i++) {
                assert(comp->AllocateBuffer(h, &in_hdrs[i], 0u, &in_fds[i], 524288u) == OMX_ErrorNone);
            }
            struct wire_bh_afbc bhs[12];
            OMX_BUFFERHEADERTYPE *out_hdrs[12];
            int m_fds[12];
            memset(bhs, 0, sizeof(bhs));
            for (uint32_t i = 0u; i < nout; i++) {
                m_fds[i] = memfd_create("omx_ub_lockstep", MFD_CLOEXEC);
                assert(m_fds[i] >= 0 && ftruncate(m_fds[i], (off_t)AFBC_SZ) == 0);
                bhs[i].h.fd = m_fds[i];
                bhs[i].h.width = (int32_t)W;
                bhs[i].h.height = (int32_t)H;
                bhs[i].h.stride = (int32_t)W;
                bhs[i].h.size = (int32_t)AFBC_SZ;
                bhs[i].h.format = OHOS_PIXEL_FMT_YCBCR_420_SP;
                if (pass == 0) {
                    bhs[i].h.reserveInts = 0u;
                } else {
                    bhs[i].h.reserveFds = 0u;
                    bhs[i].h.reserveInts = 4u;
                    bhs[i].reserve[0] = 0x444A4D44;
                    bhs[i].reserve[1] = (int32_t)(AFBC_MOD & 0xffffffffULL);
                    bhs[i].reserve[2] = (int32_t)(AFBC_MOD >> 32);
                    bhs[i].reserve[3] = 61440;
                }
                assert(comp->UseBuffer(h, &out_hdrs[i], 1u, NULL, (OMX_U32)sizeof(bhs[i]),
                                      (OMX_U8 *)&bhs[i]) == OMX_ErrorNone);
            }

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            pthread_mutex_lock(&cb.mu);
            while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
            if (pass == 2) {
                assert(cb.err_seen && cb.last_err == OMX_ErrorHardware);
                pthread_mutex_unlock(&cb.mu);
            } else {
                assert(!cb.err_seen);
                cb.cmd_done = 0;
                pthread_mutex_unlock(&cb.mu);

                OMX_PARAM_U32TYPE aparam = { sizeof(aparam), 0x01010002u, 1u, 99u };
                assert(comp->GetParameter(h, OMX_IndexExtDijunEnableAfbc, &aparam) == OMX_ErrorNone);
                assert(aparam.nU32 == (pass == 0 ? 0u : 1u));

                uint8_t *im1 = (uint8_t *)mmap(NULL, 524288u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[1], 0);
                assert(im1 != MAP_FAILED);
                size_t au768 = build_djv2_hevc_au(im1, W, H, 0, 0u, 0u, NULL, 0u);
                munmap(im1, 524288u);
                in_hdrs[1]->nOffset = 0u;
                in_hdrs[1]->nFilledLen = (OMX_U32)au768;
                in_hdrs[1]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
                for (uint32_t i = 0u; i < nout; i++) {
                    out_hdrs[i]->nOffset = 0u; out_hdrs[i]->nFilledLen = 0u;
                    comp->FillThisBuffer(h, out_hdrs[i]);
                }
                comp->EmptyThisBuffer(h, in_hdrs[1]);
                pthread_mutex_lock(&cb.mu);
                while ((!cb.ebd_done || !cb.fbd_done) && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu);
                assert(!cb.err_seen && cb.filled_len > 0u);
                pthread_mutex_unlock(&cb.mu);

                OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
                assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
                assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
                if (pass == 0) assert((fflg.nU32 & DIJUN_VPU_FLAG_AFBC_OUT) == 0u);
                else assert((fflg.nU32 & DIJUN_VPU_FLAG_AFBC_OUT) != 0u);

                comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
                pthread_mutex_lock(&cb.mu);
                while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
                cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            }

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            for (uint32_t i = 0u; i < 4u; i++) comp->FreeBuffer(h, 0u, in_hdrs[i]);
            for (uint32_t i = 0u; i < nout; i++) {
                comp->FreeBuffer(h, 1u, out_hdrs[i]);
                close(m_fds[i]);
            }
            pthread_mutex_lock(&cb.mu);
            while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu);
            cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            pFreeHandle(h);
            pthread_cond_destroy(&cb.cv);
            pthread_mutex_destroy(&cb.mu);
            pDeinit();
        }
        unsetenv("DIJUN_HWCODEC_MODE");
        unsetenv("DIJUN_VPU_SOCKET");
        dlclose(dl);
    }

    assert(mock_active_iova_count() == 0u);
    printf("PASS [7/7] R6 + B1/B2 regressions: 4-buf HEVC internal fallback + AVC zero-copy + Post-Flush decode without SPS/PPS + OMX error clear + UseBuffer AFBC lockstep\n");
}

static void test_r7_av1_frame_len_regression(const char *sock_path)
{
    /* Negative direct mock check: AV1 dec_in+0x154 == 0 MUST fail with -1; valid frame_len returns HDRS_RDY */
    uint8_t dwl_p[32];
    memset(dwl_p, 0, sizeof(dwl_p));
    uint32_t ct = DIJUN_DWL_CLIENT_TYPE_AV1_DEC;
    memcpy(dwl_p, &ct, 4u);
    (void)mock_dmabuf_init(1);
    void *dwl = mock_dwl_init(dwl_p);
    assert(dwl != NULL);
    uint8_t *cfg = (uint8_t *)calloc(1u, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    assert(cfg != NULL);
    uint32_t vc_av1 = DIJUN_VCDEC_CODEC_AV1;
    memcpy(cfg + 0x00u, &dwl, sizeof(dwl));
    memcpy(cfg + 0x08u, &vc_av1, 4u);
    void *di = NULL;
    assert(mock_vcdec_init(&di, cfg) == 0 && di != NULL);

    uint8_t din[1024], dout[256];
    memset(din, 0, sizeof(din));
    memset(dout, 0, sizeof(dout));
    const uint8_t *va = k_dijun_vec_av1_256x144;
    uint32_t dlen = (uint32_t)sizeof(k_dijun_vec_av1_256x144);
    uint64_t ba = 0x20000000ULL;
    memcpy(din + 0x10u, &va, sizeof(va));
    memcpy(din + 0x18u, &dlen, 4u);
    memcpy(din + 0x20u, &ba, 8u);
    /* Missing +0x154 -> MUST return -1 */
    assert(mock_vcdec_decode(di, dout, din) == -1);
    /* Overflow +0x154 > 0x3fffffff -> MUST return -1 */
    uint32_t bad_len = 0x40000000u;
    memcpy(din + 0x154u, &bad_len, 4u);
    assert(mock_vcdec_decode(di, dout, din) == -1);
    /* Valid +0x154 -> MUST return HDRS_RDY */
    memcpy(din + 0x154u, &dlen, 4u);
    assert(mock_vcdec_decode(di, dout, din) == DIJUN_VCDEC_HDRS_RDY);

    mock_vcdec_release(di);
    (void)mock_dwl_release(dwl);
    free(cfg);
    mock_dmabuf_exit(pthread_self(), getpid());

    /* Positive E2E AV1 decode through live Sidecar ensuring +0x154 is populated by dijun_vpu_hw_dec.c */
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AV1;
    cr.width = 256u; cr.height = 144u; cr.fps = 30u;
    cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    struct dijun_vpu_create_resp_v2 cresp;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

    int in_fd = -1, out_fd = -1;
    const uint32_t YUV_SZ = 256u * 144u * 3u / 2u;
    assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
    assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fd) == 0);
    uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    assert(im != MAP_FAILED);
    memcpy(im, k_dijun_vec_av1_256x144, sizeof(k_dijun_vec_av1_256x144));
    munmap(im, 65536u);

    struct dijun_vpu_process_req_v2 preq;
    memset(&preq, 0, sizeof(preq));
    preq.session_id = cresp.session_id;
    preq.in_bytes_used = (uint32_t)sizeof(k_dijun_vec_av1_256x144);
    preq.out_capacity = YUV_SZ;
    preq.flags = DIJUN_VPU_FLAG_EOS;
    preq.width = 256u; preq.height = 144u;
    struct dijun_vpu_process_resp_v2 presp;
    assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
    assert(presp.out_bytes_written == YUV_SZ);

    close(in_fd);
    close(out_fd);
    assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    dijun_vpu_client_close(&cli);
    printf("PASS [R7] AV1 frame_len (+0x154) negative/positive regression preserved\n");
}

static void test_w48_p2_hevc_ext_pool_and_fallback(const char *sock_path, const char *omx_so)
{
    struct timespec settle = { .tv_sec = 0, .tv_nsec = 60000000L };
    nanosleep(&settle, NULL);
    int base_fds = count_open_fds();
    assert(mock_active_iova_count() == 0u);

    /* (a) OMX 64-row CTU/SuperBlock admission matrix + 64-row crop repack */
    {
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);

        __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 1, __ATOMIC_RELEASE);

        /* a1. 4096x1712 HEVC (F2-B reserves align(1712,64)=1728 rows -> safe zero-copy EXT_POOL + DMTA v4 intact!) */
        uint8_t au_buf[128];
        size_t n_hevc_uw = build_djv2_hevc_au(au_buf, 4096u, 1712u, 0, 0u, 0u, NULL, 0u);
        r6_check_surface_codec_dmta(dl, "OMX.hisi.video.decoder.hevc", 4096u, 1712u,
                                    au_buf, n_hevc_uw, 0u, 12u, 1);

        /* a2. 4096x1712 VP9 (F2-B reserves 1728 rows -> safe zero-copy EXT_POOL + DMTA v4 intact!) */
        uint8_t vp9_uw[64];
        memset(vp9_uw, 0, sizeof(vp9_uw));
        vp9_uw[0] = 0x82u; vp9_uw[1] = 0x49u; vp9_uw[2] = 0x83u; vp9_uw[3] = 0x42u;
        vp9_uw[4] = 'D'; vp9_uw[5] = 'J'; vp9_uw[6] = 'V'; vp9_uw[7] = '2';
        vp9_uw[8] = (uint8_t)(4096u >> 8); vp9_uw[9] = (uint8_t)(4096u & 0xFFu);
        vp9_uw[10] = (uint8_t)(1712u >> 8); vp9_uw[11] = (uint8_t)(1712u & 0xFFu);
        r6_check_surface_codec_dmta(dl, "OMX.xring.video.decoder.vp9", 4096u, 1712u,
                                    vp9_uw, 32u, 0u, 12u, 1);

        /* a3. 4096x1712 AV1 (12 F2-B HANDLE buffers reserve align(1712,64)=1728 rows -> safe zero-copy EXT_POOL!) */
        {
            struct r6_omx_cb cb;
            memset(&cb, 0, sizeof(cb));
            pthread_mutex_init(&cb.mu, NULL);
            pthread_cond_init(&cb.cv, NULL);
            OMX_CALLBACKTYPE cbs = { r6_event, r6_ebd, r6_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)"OMX.dijun.video.decoder.av1", &cb, &cbs) == OMX_ErrorNone && h != NULL);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
            OMX_EXT_CODEC_VIDEO_PORT_FORMAT cfmt = { sizeof(cfmt), 0x01010002u, 1u, 0u, 0u, OHOS_PIXEL_FMT_YCBCR_420_SP, (60u << 16) };
            assert(comp->SetParameter(h, OMX_IndexExtCodecVideoPortFormat, &cfmt) == OMX_ErrorNone);
            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
                comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
                pd.nBufferCountActual = (pidx == 1u) ? 12u : 4u;
                pd.video.nFrameWidth = 4096u; pd.video.nFrameHeight = 1712u;
                assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            }
            OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
            assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu); assert(!cb.err_seen); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);

            OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12];
            int32_t in_fd = -1;
            for (int i = 0; i < 12; i++) out_h[i] = NULL;
            assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
            for (int i = 0; i < 12; i++) {
                uint64_t app_priv[2] = { 0x11223344ULL, (uint64_t)i };
                assert(comp->AllocateBuffer(h, &out_h[i], 1u, app_priv, 0u) == OMX_ErrorNone);
            }
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu); assert(!cb.err_seen); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);

            uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            assert(im != MAP_FAILED);
            memcpy(im, k_dijun_vec_av1_256x144, sizeof(k_dijun_vec_av1_256x144));
            munmap(im, 65536u);
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)sizeof(k_dijun_vec_av1_256x144);
            in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
            for (int i = 0; i < 12; i++) { out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u; comp->FillThisBuffer(h, out_h[i]); }
            comp->EmptyThisBuffer(h, in_h);
            pthread_mutex_lock(&cb.mu); while ((!cb.ebd_done || !cb.fbd_done) && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu); assert(!cb.err_seen && cb.filled_len > 0u); pthread_mutex_unlock(&cb.mu);

            OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
            assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
            assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
            assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); pthread_mutex_unlock(&cb.mu);
            comp->FreeBuffer(h, 0u, in_h);
            for (int i = 0; i < 12; i++) comp->FreeBuffer(h, 1u, out_h[i]);
            pFreeHandle(h);
            pthread_cond_destroy(&cb.cv); pthread_mutex_destroy(&cb.mu);
        }

        /* a4. 3840x2176 HEVC (2176%64==0): MUST allow ext_pool zero-copy! */
        size_t n_hevc_4k64 = build_djv2_hevc_au(au_buf, 3840u, 2176u, 0, 0u, 0u, NULL, 0u);
        r6_check_surface_codec_dmta(dl, "OMX.hisi.video.decoder.hevc", 3840u, 2176u,
                                    au_buf, n_hevc_4k64, 0u, 12u, 1);

        /* a5. 4096x1712 AVC (1712%16==0): preserves AVC 16-row alignment -> ext_pool zero-copy! */
        size_t n_avc_uw = build_djv2_codec_au(DIJUN_VPU_CODEC_AVC, au_buf, 4096u, 1712u);
        r6_check_surface_codec_dmta(dl, "OMX.hisi.video.decoder.avc", 4096u, 1712u,
                                    au_buf, n_avc_uw, 0u, 12u, 1);

        /* a6. Non-HANDLE linear path: 256x192 VP9 (192%64==0) ALLOWS ext_pool; 4096x1712 HEVC REJECTS ext_pool! */
        {
            uint8_t vp9_192[64];
            memset(vp9_192, 0, sizeof(vp9_192));
            vp9_192[0] = 0x82u; vp9_192[1] = 0x49u; vp9_192[2] = 0x83u; vp9_192[3] = 0x42u;
            vp9_192[4] = 'D'; vp9_192[5] = 'J'; vp9_192[6] = 'V'; vp9_192[7] = '2';
            vp9_192[8] = (uint8_t)(256u >> 8); vp9_192[9] = (uint8_t)(256u & 0xFFu);
            vp9_192[10] = (uint8_t)(192u >> 8); vp9_192[11] = (uint8_t)(192u & 0xFFu);

            struct r6_omx_cb cb;
            memset(&cb, 0, sizeof(cb));
            pthread_mutex_init(&cb.mu, NULL);
            pthread_cond_init(&cb.cv, NULL);
            OMX_CALLBACKTYPE cbs = { r6_event, r6_ebd, r6_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)"OMX.xring.video.decoder.vp9", &cb, &cbs) == OMX_ErrorNone && h != NULL);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
            const uint32_t W = 256u, H = 192u, YUV_SZ = W * H * 3u / 2u;
            OMX_PARAM_PORTDEFINITIONTYPE pd;
            memset(&pd, 0, sizeof(pd)); pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
            comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = W; pd.video.nFrameHeight = H; pd.nBufferSize = 65536u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.nPortIndex = 1u; comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = W; pd.video.nFrameHeight = H; pd.nBufferCountActual = 12u; pd.nBufferSize = YUV_SZ;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            int32_t in_fd = -1, out_fds[12];
            OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12];
            assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
            for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, &out_fds[i], YUV_SZ) == OMX_ErrorNone);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            assert(im != MAP_FAILED); memcpy(im, vp9_192, 32u); munmap(im, 65536u);
            in_h->nOffset = 0u; in_h->nFilledLen = 32u; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
            for (int i = 0; i < 12; i++) { out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u; comp->FillThisBuffer(h, out_h[i]); }
            comp->EmptyThisBuffer(h, in_h);
            pthread_mutex_lock(&cb.mu); while ((!cb.ebd_done || !cb.fbd_done) && !cb.err_seen) pthread_cond_wait(&cb.cv, &cb.mu); assert(!cb.err_seen && cb.filled_len == YUV_SZ); pthread_mutex_unlock(&cb.mu);
            OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
            assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
            assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
            assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); cb.cmd_done = 0; pthread_mutex_unlock(&cb.mu);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            pthread_mutex_lock(&cb.mu); while (!cb.cmd_done) pthread_cond_wait(&cb.cv, &cb.mu); pthread_mutex_unlock(&cb.mu);
            comp->FreeBuffer(h, 0u, in_h);
            for (int i = 0; i < 12; i++) comp->FreeBuffer(h, 1u, out_h[i]);
            pFreeHandle(h);
            pthread_cond_destroy(&cb.cv); pthread_mutex_destroy(&cb.mu);
        }

        __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 0, __ATOMIC_RELEASE);
        unsetenv("DIJUN_VPU_SOCKET");
        pDeinit();
        dlclose(dl);
    }

    /* (b) HDRS_RDY undersized external slot (sl->size < next_buf_size) -> auto hot-fallback & replay! */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        uint64_t init0 = __atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE);
        uint64_t rel0 = __atomic_load_n(&g_mock_vcdec_release_cnt, __ATOMIC_ACQUIRE);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u; cr.height = 720u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t YUV_SZ = 1280u * 720u * 3u / 2u; /* 1,382,400 B */
        const uint64_t NEED_64 = 1280ULL * 768ULL * 3ULL / 2ULL; /* 1,474,560 B > sl->size */
        int in_fd = -1, out_fds[4] = { -1, -1, -1, -1 };
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 131072u, &in_fd) == 0);
        for (uint32_t i = 0u; i < 4u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fds[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = i + 1u,
                .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
        }
        assert(mock_active_iova_count() == 4u);

        uint8_t *im = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);

        /* Send standalone VPS/SPS/PPS first */
        memcpy(im, k_dijun_vec_hevc_720p, DIJUN_VEC_HEVC_720P_VCL_OFF);
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)DIJUN_VEC_HEVC_720P_VCL_OFF;
        preq.flags = DIJUN_VPU_FLAG_CODECCFG;
        preq.width = 1280u; preq.height = 720u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);

        /* Inject HDRS_RDY next_buf_size > sl->size + require param set on fresh instance!
         * R3.2-F6 prioritizes ext_pool expansion reconfig (up to 3 attempts), then falls back
         * cleanly to W48-P2 internal DWL DPB when client refuses to enlarge the pool! */
        __atomic_store_n(&g_mock_hdrs_override_min_sz, NEED_64, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 1, __ATOMIC_RELEASE);

        size_t vcl_len = sizeof(k_dijun_vec_hevc_720p) - DIJUN_VEC_HEVC_720P_VCL_OFF;
        memcpy(im, k_dijun_vec_hevc_720p + DIJUN_VEC_HEVC_720P_VCL_OFF, vcl_len);
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)vcl_len;
        preq.width = 1280u; preq.height = 720u; preq.timestamp_us = 16666;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(presp.out_bytes_written == 0u && presp.out_slice_height == 768u);

        uint32_t cur_gen = 0u;
        for (int attempt = 0; attempt < 3; attempt++) {
            struct dijun_vpu_unreg_pool_resp ur_tmp;
            assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, cur_gen, &ur_tmp) == 0);
            cur_gen = ur_tmp.active_pool_gen;
            for (uint32_t i = 0u; i < 4u; i++) {
                struct dijun_vpu_reg_buf_req rr = {
                    .session_id = cresp.session_id, .pool_gen = cur_gen, .buf_id = i + 1u,
                    .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                    .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
                };
                assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
            }
            struct dijun_vpu_process_req_v2 dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.session_id = cresp.session_id;
            dreq.width = 1280u; dreq.height = 720u; dreq.timestamp_us = 16666;
            assert(dijun_vpu_client_drain_eos_v2(&cli, &dreq, -1, &presp, NULL, 0u) == 0);
            if (attempt < 2) {
                assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
                assert(presp.out_bytes_written == 0u);
            }
        }

        __atomic_store_n(&g_mock_hdrs_override_min_sz, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 0, __ATOMIC_RELEASE);

        assert(presp.out_bytes_written == YUV_SZ);
        assert(presp.out_pool_gen == cur_gen && presp.out_buf_id >= 1u && presp.out_buf_id <= 4u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) == 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) == 0u);
        assert(mock_active_iova_count() == 0u);
        assert(__atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE) == init0 + 2u);
        assert(__atomic_load_n(&g_mock_vcdec_release_cnt, __ATOMIC_ACQUIRE) == rel0 + 1u);

        const uint8_t *om = (const uint8_t *)mmap(NULL, YUV_SZ, PROT_READ, MAP_SHARED, out_fds[presp.out_buf_id - 1u], 0);
        assert(om != MAP_FAILED);
        assert(r6_calc_y_stddev(om, 1280u, 720u, 1280u) > 15.0);
        munmap((void *)(uintptr_t)om, YUV_SZ);

        /* Return slot & decode a 2nd VCL-only frame seamlessly on the healed internal DPB session */
        assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, cur_gen, presp.out_buf_id) == 0);
        preq.timestamp_us = 33333;
        preq.flags = DIJUN_VPU_FLAG_EOS;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        assert(presp.out_bytes_written == YUV_SZ && presp.timestamp_us == 33333);
        assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, cur_gen, presp.out_buf_id) == 0);

        struct dijun_vpu_unreg_pool_resp uresp;
        assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, cur_gen, &uresp) == 0);
        assert(uresp.unmapped_count == 4u);
        munmap(im, 131072u);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* (c) HDRS_RDY insufficient slot count (2 < buf_num=6) -> auto hot-fallback & replay! */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u; cr.height = 720u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t YUV_SZ = 1280u * 720u * 3u / 2u;
        int in_fd = -1, out_fds[2] = { -1, -1 };
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 131072u, &in_fd) == 0);
        for (uint32_t i = 0u; i < 2u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fds[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = i + 1u,
                .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
        }
        uint8_t *im = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memcpy(im, k_dijun_vec_hevc_720p, sizeof(k_dijun_vec_hevc_720p));
        munmap(im, 131072u);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)sizeof(k_dijun_vec_hevc_720p);
        preq.flags = DIJUN_VPU_FLAG_EOS;
        preq.width = 1280u; preq.height = 720u; preq.timestamp_us = 22222;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(dijun_vpu_unpack_res_chg_min_bufs(&presp) == 6u);

        uint32_t cur_gen = 0u;
        for (int attempt = 0; attempt < 3; attempt++) {
            struct dijun_vpu_unreg_pool_resp ur_tmp;
            assert(dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, cur_gen, &ur_tmp) == 0);
            cur_gen = ur_tmp.active_pool_gen;
            for (uint32_t i = 0u; i < 2u; i++) {
                struct dijun_vpu_reg_buf_req rr = {
                    .session_id = cresp.session_id, .pool_gen = cur_gen, .buf_id = i + 1u,
                    .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                    .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
                };
                assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
            }
            struct dijun_vpu_process_req_v2 dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.session_id = cresp.session_id;
            dreq.width = 1280u; dreq.height = 720u; dreq.timestamp_us = 22222;
            assert(dijun_vpu_client_drain_eos_v2(&cli, &dreq, -1, &presp, NULL, 0u) == 0);
            if (attempt < 2) {
                assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
                assert(presp.out_bytes_written == 0u);
            }
        }
        __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);

        assert(presp.out_bytes_written == YUV_SZ);
        assert((presp.out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) == 0u);
        assert(mock_active_iova_count() == 0u);

        close(in_fd);
        for (int i = 0; i < 2; i++) close(out_fds[i]);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* (d) Runtime vcdec_decode dret=-99 -> auto hot-fallback + rebuild + hdr_cache + current frame replay!
     *     d1: split CODECCONFIG + VCL frame 1 hits -99
     *     d2: combined VPS/SPS/PPS+IDR frame 1 succeeds in ext_pool, VCL-only frame 2 hits -99 */
    for (int sub = 0; sub < 2; sub++) {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u; cr.height = 720u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t YUV_SZ = 1280u * 720u * 3u / 2u;
        int in_fd = -1, out_fds[4] = { -1, -1, -1, -1 };
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 131072u, &in_fd) == 0);
        for (uint32_t i = 0u; i < 4u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fds[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = i + 1u,
                .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
        }
        uint8_t *im = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);

        struct dijun_vpu_process_req_v2 preq;
        struct dijun_vpu_process_resp_v2 presp;
        if (sub == 0) {
            /* d1: send standalone CODECCONFIG first */
            memcpy(im, k_dijun_vec_hevc_720p, DIJUN_VEC_HEVC_720P_VCL_OFF);
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id;
            preq.in_bytes_used = (uint32_t)DIJUN_VEC_HEVC_720P_VCL_OFF;
            preq.flags = DIJUN_VPU_FLAG_CODECCFG;
            preq.width = 1280u; preq.height = 720u;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
        } else {
            /* d2: frame 1 is combined VPS/SPS/PPS+IDR -> succeeds in ext_pool AND populates hdr_cache prefix! */
            memcpy(im, k_dijun_vec_hevc_720p, sizeof(k_dijun_vec_hevc_720p));
            memset(&preq, 0, sizeof(preq));
            preq.session_id = cresp.session_id;
            preq.in_bytes_used = (uint32_t)sizeof(k_dijun_vec_hevc_720p);
            preq.width = 1280u; preq.height = 720u; preq.timestamp_us = 16666;
            assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);
            assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
            assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
        }

        uint64_t init_before = __atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE);
        uint64_t rel_before = __atomic_load_n(&g_mock_vcdec_release_cnt, __ATOMIC_ACQUIRE);

        /* Inject dret=-99 on ext_pool instance AND require fresh rebuilt instance to receive hdr_cache! */
        __atomic_store_n(&g_mock_inject_dec_err_ext, -99, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 1, __ATOMIC_RELEASE);

        size_t vcl_len = sizeof(k_dijun_vec_hevc_720p) - DIJUN_VEC_HEVC_720P_VCL_OFF;
        memcpy(im, k_dijun_vec_hevc_720p + DIJUN_VEC_HEVC_720P_VCL_OFF, vcl_len);
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)vcl_len;
        preq.flags = DIJUN_VPU_FLAG_EOS;
        preq.width = 1280u; preq.height = 720u; preq.timestamp_us = 49998;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) == 0);

        __atomic_store_n(&g_mock_inject_dec_err_ext, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 0, __ATOMIC_RELEASE);

        assert(__atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE) == init_before + 1u);
        assert(__atomic_load_n(&g_mock_vcdec_release_cnt, __ATOMIC_ACQUIRE) == rel_before + 1u);
        assert(presp.out_bytes_written == YUV_SZ && presp.timestamp_us == 49998);
        assert(presp.out_buf_id >= 1u && presp.out_buf_id <= 4u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) == 0u);
        assert(mock_active_iova_count() == 0u);

        const uint8_t *om = (const uint8_t *)mmap(NULL, YUV_SZ, PROT_READ, MAP_SHARED, out_fds[presp.out_buf_id - 1u], 0);
        assert(om != MAP_FAILED);
        assert(r6_calc_y_stddev(om, 1280u, 720u, 1280u) > 15.0);
        munmap((void *)(uintptr_t)om, YUV_SZ);

        assert(dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id) == 0);
        munmap(im, 131072u);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    /* (e) Single-shot fallback guard against infinite retry loop when BOTH ext_pool & internal return -99 */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u; cr.height = 720u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t YUV_SZ = 1280u * 720u * 3u / 2u;
        int in_fd = -1, out_fds[4] = { -1, -1, -1, -1 };
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 131072u, &in_fd) == 0);
        for (uint32_t i = 0u; i < 4u; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&cli, YUV_SZ, &out_fds[i]) == 0);
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id, .pool_gen = 0u, .buf_id = i + 1u,
                .size = YUV_SZ, .stride_bytes = 1280u, .chroma_stride = 1280u,
                .slice_height = 720u, .color_format = DIJUN_VPU_FMT_NV12, .flags = 0u,
            };
            assert(dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) == 0);
        }
        uint8_t *im = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memcpy(im, k_dijun_vec_hevc_720p, sizeof(k_dijun_vec_hevc_720p));
        munmap(im, 131072u);

        uint64_t init_before = __atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE);
        uint64_t rel_before = __atomic_load_n(&g_mock_vcdec_release_cnt, __ATOMIC_ACQUIRE);
        __atomic_store_n(&g_mock_inject_dec_err_all, -99, __ATOMIC_RELEASE);

        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)sizeof(k_dijun_vec_hevc_720p);
        preq.width = 1280u; preq.height = 720u; preq.timestamp_us = 16666;
        struct dijun_vpu_process_resp_v2 presp;
        /* Call 1: attempts fallback EXACTLY ONCE (+1 init, +1 release), then returns -EIO cleanly */
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) < 0);
        assert(__atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE) == init_before + 1u);
        assert(__atomic_load_n(&g_mock_vcdec_release_cnt, __ATOMIC_ACQUIRE) == rel_before + 1u);
        assert(mock_active_iova_count() == 0u);

        /* Call 2: single-shot guard MUST prevent any second fallback rebuild (+0 init)! */
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, -1, &presp, NULL, 0u) < 0);
        assert(__atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE) == init_before + 1u);

        __atomic_store_n(&g_mock_inject_dec_err_all, 0, __ATOMIC_RELEASE);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
        assert(mock_active_iova_count() == 0u);
    }

    for (int w = 0; w < 40; w++) {
        if (mock_active_iova_count() == 0u && mock_open_memmap_count() == 0u &&
            count_open_fds() == base_fds) {
            break;
        }
        nanosleep(&settle, NULL);
    }
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);
    assert(count_open_fds() == base_fds);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(g_affinity_violations == 0u);
    printf("PASS [W48-P2] 4096x1712 HEVC/VP9/AV1 ext_pool reject + 3840x2176 HEVC & 4096x1712 AVC ext_pool allow + HDRS_RDY size/count & dret=-99 auto-fallback + single-shot guard (fd_delta=0, iova=0)\n");
}

static volatile sig_atomic_t g_serve_stop = 0;
static void on_serve_sig(int sig) { (void)sig; g_serve_stop = 1; }

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--serve-only") == 0) {
        const char *sock_path = argv[2];
        const char *ready_path = argv[3];
        mock_reset_counters();
        signal(SIGTERM, on_serve_sig);
        signal(SIGINT, on_serve_sig);

        struct live_srv_handle srv;
        start_live_mock_server(&srv, sock_path);
        FILE *rf = fopen(ready_path, "w");
        if (rf) { fprintf(rf, "READY\n"); fclose(rf); }

        while (!g_serve_stop) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
            nanosleep(&ts, NULL);
        }
        stop_live_mock_server(&srv);

        if (g_venc_bug_violations != 0u || g_premature_unmap_errors != 0u ||
            g_close_before_unmap_errors != 0u || g_affinity_violations != 0u ||
            mock_active_iova_count() != 0u) {
            fprintf(stderr, "MOCK_INVARIANT_FAIL venc=%llu unmap=%llu close=%llu aff=%llu iova=%u\n",
                    (unsigned long long)g_venc_bug_violations,
                    (unsigned long long)g_premature_unmap_errors,
                    (unsigned long long)g_close_before_unmap_errors,
                    (unsigned long long)g_affinity_violations,
                    mock_active_iova_count());
            return 3;
        }
        printf("MOCK_SERVER_CLEAN_EXIT zc_enc=%llu zc_dec=%llu repack_dec=%llu\n",
               (unsigned long long)srv.srv.hw.zerocopy_enc_frames,
               (unsigned long long)srv.srv.hw.zerocopy_dec_frames,
               (unsigned long long)srv.srv.hw.repack_dec_frames);
        return 0;
    }

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path_to_libOMX_Core_host.so>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    mock_reset_counters();

    test_r3_smoke_diagnostics_and_pipe_forwarding();
    mock_reset_counters();

    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/w44_v2_suite_%d.v1", (int)getpid());
    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    test_bug_venc_0_to_6_all_7_checks(sock_path);
    test_ext_pool_zerocopy_and_4step_res_change(sock_path);
    test_abrupt_client_disconnect_zero_leak(sock_path);
    test_av1_afbc_and_spatial_dap_rpu_reorder(sock_path);
    test_concurrency_4vdec_2venc_500_frames(sock_path);
    test_r6_three_bug_regressions(sock_path, omx_so);
    test_r7_av1_frame_len_regression(sock_path);
    test_w48_p2_hevc_ext_pool_and_fallback(sock_path, omx_so);
    test_pre_hdrs_and_post_flush_unreg_out_pool(sock_path);

    stop_live_mock_server(&srv);

    test_omx_antigray_regressions(omx_so);

    assert(g_venc_bug_violations == 0u);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(g_affinity_violations == 0u);
    assert(g_dmabuf_init_missing == 0u);
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);

    printf("ALL_W44_VPU_V2_SUITE_TESTS_PASS\n");
    return 0;
}
