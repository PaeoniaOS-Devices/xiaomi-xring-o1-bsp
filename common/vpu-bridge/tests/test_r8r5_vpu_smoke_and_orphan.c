/* SPDX-License-Identifier: Apache-2.0
 * test_r8r5_vpu_smoke_and_orphan.c - Host 3-mode adversarial tests for R8-r5 VPU fixes:
 *   (f1) dec_smoke cmdbuf reserve/release probe (distinct IDs, 40B ABI alias detection,
 *        legacy core_id=0xFFFF release failure, missing required symbol, out-of-range ID).
 *   (f2) Stuck decoder worker timeout + finite consec_timeouts orphan marking: act_dec
 *        drops to 0 so act cap is never permanently exhausted, new session routes to a
 *        non-stuck worker, abrupt disconnect does not hang, clean shutdown after unblock.
 *   (f3) Idle reap strictly reaps emitted==0 zombies and never kills paused playback
 *        sessions with dec_pics_emitted > 0.
 */
#define _GNU_SOURCE
#define DIJUN_VPU_BRIDGE_EMBED 1

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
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

static int g_pass = 0;
static int g_fail = 0;

#define VEXPECT(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "[R8R5_VPU_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define VCHECK(cond, msg) do { \
    int _dijun_ok = (cond); \
    VEXPECT(_dijun_ok, msg); \
    if (!_dijun_ok) return; \
} while (0)

static uint64_t mono_ms_v(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_v(uint32_t ms)
{
    uint64_t end = mono_ms_v() + (uint64_t)ms;
    for (;;) {
        uint64_t now = mono_ms_v();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)((rem % 1000ULL) * 1000000ULL);
        (void)nanosleep(&ts, NULL);
    }
}

static int count_open_fds_v(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int make_memfd_v(size_t sz)
{
    int fd = (int)syscall(__NR_memfd_create, "r8r5_vpu", 1u);
    if (fd >= 0 && ftruncate(fd, (off_t)sz) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int write_txt_v(const char *path, const char *txt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    ssize_t w = write(fd, txt, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

/* ---- Mock sys_ops & hw_ops ---- */
static pthread_mutex_t g_vmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_vcv = PTHREAD_COND_INITIALIZER;
static uint64_t g_next_iova = 0x30000000ULL;
static int g_cmdbuf_mode = 0; /* 0=ok(0,1), 1=alias(0,0), 2=rel_fail, 3=oob(0x100) */
static uint32_t g_cmdbuf_seq = 0u;
static int g_cmdbuf_reserved = 0;
static int g_cmdbuf_released = 0;
static int g_block_decode = 0;
static int g_in_decode = 0;
static int g_release_decode = 0;
static uint32_t g_dec_feat[256];

static int v_open(const char *p, int f, ...)
{
    (void)f;
    if (p && (strstr(p, "xring_vdec") || strstr(p, "xring_venc") ||
              strstr(p, "memmap") || strstr(p, "dma_heap") || strstr(p, "dmabuf"))) {
        return make_memfd_v(4096u);
    }
    errno = ENOENT;
    return -1;
}
static int v_close(int fd) { return close(fd); }
static int v_ioctl(int fd, unsigned long req, void *arg)
{
    (void)fd;
    if (req == DIJUN_DMA_HEAP_IOCTL_ALLOC && arg) {
        struct dijun_dma_heap_allocation_data *ad = (struct dijun_dma_heap_allocation_data *)arg;
        int nfd = make_memfd_v((size_t)ad->len);
        if (nfd < 0) { errno = ENOMEM; return -1; }
        ad->fd = (uint32_t)nfd;
        return 0;
    }
    if (req == DIJUN_VPU_MEMMAP_IOVA && arg) {
        struct dijun_vpu_dma_buf *db = (struct dijun_vpu_dma_buf *)arg;
        pthread_mutex_lock(&g_vmu);
        db->iova = g_next_iova;
        g_next_iova += 0x02000000ULL;
        pthread_mutex_unlock(&g_vmu);
        return 0;
    }
    return 0;
}

static void *v_dwl_init(const void *p) { (void)p; return calloc(1u, 16u); }
static int32_t v_dwl_rel(const void *inst) { free((void *)(uintptr_t)inst); return 0; }
static uint32_t v_dwl_bid(const void *inst, uint32_t c) { (void)inst; (void)c; return 0x90002020u; }
static int32_t v_dwl_feat(const void *inst, uint32_t ct, const void **out) {
    (void)inst; (void)ct; if (out) *out = g_dec_feat; return 0;
}
static int32_t v_dwl_malloc(const void *inst, uint32_t sz, struct dijun_dwl_linear_mem *info)
{
    (void)inst;
    void *p = calloc(1u, sz > 65536u ? 65536u : (sz ? sz : 16u));
    if (!p) return -1;
    info->virtual_address = (uint32_t *)p;
    pthread_mutex_lock(&g_vmu);
    info->bus_address = g_next_iova;
    g_next_iova += 0x01000000ULL;
    pthread_mutex_unlock(&g_vmu);
    info->size = sz;
    info->logical_size = sz;
    return 0;
}
static void v_dwl_free(const void *inst, struct dijun_dwl_linear_mem *info)
{
    (void)inst;
    if (!info) return;
    free(info->virtual_address);
    info->virtual_address = NULL;
}
static int32_t v_dwl_reserve(const void *inst, const void *ci, uint32_t *id_out)
{
    (void)inst; (void)ci;
    if (!id_out) return -1;
    g_cmdbuf_reserved++;
    if (g_cmdbuf_mode == 1) { *id_out = 0u; return 0; }
    if (g_cmdbuf_mode == 3) { *id_out = (g_cmdbuf_seq++ == 0u) ? 0x100u : 1u; return 0; }
    *id_out = g_cmdbuf_seq++;
    return 0;
}
static int32_t v_dwl_release_cb(const void *inst, uint32_t id)
{
    (void)inst; (void)id;
    g_cmdbuf_released++;
    return (g_cmdbuf_mode == 2) ? -1 : 0;
}

static int32_t v_dec_init(void **out, const void *cfg)
{
    (void)cfg;
    *out = calloc(1u, 16u);
    return *out ? 0 : -1;
}
static void v_dec_rel(void *inst) { free(inst); }
static int32_t v_dec_set_info(void *i, const void *c) { (void)i; (void)c; return 0; }
static int32_t v_dec_get_info(void *i, void *info)
{
    (void)i;
    uint8_t *b = (uint8_t *)info;
    memset(b, 0, 0x500u);
    uint32_t w = 320u, h = 240u, bd = 8u;
    memcpy(b + 0x18u, &w, 4u);
    memcpy(b + 0x1cu, &h, 4u);
    memcpy(b + 0x20u, &bd, 4u);
    memcpy(b + 0x24u, &bd, 4u);
    return 0;
}
static int32_t v_dec_get_buf(void *i, void *bi)
{
    (void)i;
    uint8_t *b = (uint8_t *)bi;
    memset(b, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
    uint32_t sz = 320u * 240u * 3u / 2u, n = 2u;
    memcpy(b + 0x04u, &sz, 4u);
    memcpy(b + 0x08u, &n, 4u);
    return 0;
}
static int32_t v_dec_add_buf(void *i, struct dijun_dwl_linear_mem *lm) { (void)i; (void)lm; return 0; }
static int32_t v_dec_decode(void *i, void *out, const void *in)
{
    (void)i; (void)in;
    memset(out, 0, 256u);
    pthread_mutex_lock(&g_vmu);
    if (g_block_decode) {
        g_in_decode = 1;
        pthread_cond_broadcast(&g_vcv);
        while (!g_release_decode) pthread_cond_wait(&g_vcv, &g_vmu);
        g_in_decode = 0;
    }
    pthread_mutex_unlock(&g_vmu);
    return DIJUN_VCDEC_HDRS_RDY;
}
static int32_t v_dec_next_pic(void *i, void *p, uint32_t f) { (void)i; (void)p; (void)f; return 0; }
static int32_t v_dec_consumed(void *i, void *p) { (void)i; (void)p; return 0; }
static int32_t v_dec_eos(void *i) { (void)i; return 0; }
static int32_t v_dec_abort(void *i) { (void)i; return 0; }
static int32_t v_dec_abort_after(void *i) { (void)i; return 0; }

static void fill_ops_v(struct dijun_vpu_sys_ops *s, struct dijun_vpu_hw_ops *h)
{
    memset(g_dec_feat, 0, sizeof(g_dec_feat));
    g_dec_feat[0] = 1u;
    uint32_t m = 8192u;
    memcpy((uint8_t *)g_dec_feat + DIJUN_DEC_FEAT_OFF_HEVC_MAX_H, &m, 4u);
    memcpy((uint8_t *)g_dec_feat + DIJUN_DEC_FEAT_OFF_H264_MAX_W, &m, 4u);

    memset(s, 0, sizeof(*s));
    s->open_fn = v_open;
    s->close_fn = v_close;
    s->ioctl_fn = v_ioctl;

    memset(h, 0, sizeof(*h));
    h->dwl_init = v_dwl_init;
    h->dwl_release = v_dwl_rel;
    h->dwl_read_hw_build_id = v_dwl_bid;
    h->dwl_get_hw_features = v_dwl_feat;
    h->dwl_malloc_linear = v_dwl_malloc;
    h->dwl_free_linear = v_dwl_free;
    h->dwl_reserve_cmdbuf = v_dwl_reserve;
    h->dwl_release_cmdbuf = v_dwl_release_cb;
    h->dwl_cmdbuf_required = 1;
    h->vcdec_init = v_dec_init;
    h->vcdec_release = v_dec_rel;
    h->vcdec_set_info = v_dec_set_info;
    h->vcdec_get_info = v_dec_get_info;
    h->vcdec_get_buf_info = v_dec_get_buf;
    h->vcdec_add_buffer = v_dec_add_buf;
    h->vcdec_decode = v_dec_decode;
    h->vcdec_next_picture = v_dec_next_pic;
    h->vcdec_pic_consumed = v_dec_consumed;
    h->vcdec_end_of_stream = v_dec_eos;
    h->vcdec_abort = v_dec_abort;
    h->vcdec_abort_after = v_dec_abort_after;
}

static char g_smoke_log[1024];
static void smoke_log_cb(const char *msg)
{
    if (!msg) return;
    size_t cur = strlen(g_smoke_log);
    if (cur + 2u < sizeof(g_smoke_log)) {
        snprintf(g_smoke_log + cur, sizeof(g_smoke_log) - cur, "%s\n", msg);
    }
}

static void test_f1_dec_smoke_cmdbuf(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_ops_v(&sops, &hops);

    /* Distinct IDs 0, 1 -> pass */
    g_cmdbuf_mode = 0; g_cmdbuf_seq = 0u; g_cmdbuf_reserved = 0; g_cmdbuf_released = 0;
    g_smoke_log[0] = '\0';
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, smoke_log_cb) == 1, "f1: distinct cmdbuf IDs pass");
    VEXPECT(g_cmdbuf_reserved == 2 && g_cmdbuf_released == 2, "f1: both cmdbufs reserved and released");
    VEXPECT(strstr(g_smoke_log, "ok") != NULL, "f1: smoke emitted ok log");

    /* 40B ABI alias (id1 == id2 == 0) -> fail, still balanced release */
    g_cmdbuf_mode = 1; g_cmdbuf_seq = 0u; g_cmdbuf_reserved = 0; g_cmdbuf_released = 0;
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, NULL) == 0, "f1: aliased cmdbuf IDs fail");
    VEXPECT(g_cmdbuf_released >= 1, "f1: aliased cmdbuf released on cleanup");

    /* Legacy core_id=0xFFFF release returns -1 -> fail */
    g_cmdbuf_mode = 2; g_cmdbuf_seq = 0u; g_cmdbuf_reserved = 0; g_cmdbuf_released = 0;
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, NULL) == 0, "f1: DWLReleaseCmdBuf -1 fails");

    /* Out-of-range ID 0x100 -> fail */
    g_cmdbuf_mode = 3; g_cmdbuf_seq = 0u; g_cmdbuf_reserved = 0; g_cmdbuf_released = 0;
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, NULL) == 0, "f1: out-of-range cmdbuf ID 0x100 fails");

    /* Missing symbols when required -> fail */
    hops.dwl_reserve_cmdbuf = NULL;
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, NULL) == 0, "f1: NULL dwl_reserve_cmdbuf fails when required");
    hops.dwl_reserve_cmdbuf = v_dwl_reserve;
    hops.dwl_release_cmdbuf = NULL;
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, NULL) == 0, "f1: NULL dwl_release_cmdbuf fails when required");

    /* Backward compat: required==0 with NULL pointers -> pass */
    hops.dwl_reserve_cmdbuf = NULL;
    hops.dwl_release_cmdbuf = NULL;
    hops.dwl_cmdbuf_required = 0;
    VEXPECT(dijun_vpu_hw_dec_smoke_once_diag(&hops, NULL) == 1, "f1: required=0 NULL cmdbuf ops pass");
}

struct mini_srv {
    struct dijun_vpu_server_state srv;
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    int lfd;
    volatile int stop;
    pthread_t atid;
    char spath[104];
    pthread_mutex_t cmu;
    pthread_t ctids[16];
    size_t ccnt;
};
struct cli_arg { struct mini_srv *ms; int cfd; };

static void *cli_thr_v(void *vp)
{
    struct cli_arg *ca = (struct cli_arg *)vp;
    struct mini_srv *ms = ca->ms;
    int cfd = ca->cfd;
    free(ca);
    while (!__atomic_load_n(&ms->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, 30);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) break;
        if (r == 0) continue;
        if (vpu_dispatch_client_once(&ms->srv, cfd) != 0) break;
    }
    (void)vpu_reap_client_sessions(&ms->srv, cfd);
    close(cfd);
    return NULL;
}

static void *acc_thr_v(void *vp)
{
    struct mini_srv *ms = (struct mini_srv *)vp;
    while (!__atomic_load_n(&ms->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = ms->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 30) <= 0) continue;
        int cfd = accept4(ms->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        struct cli_arg *ca = (struct cli_arg *)malloc(sizeof(*ca));
        if (!ca) { close(cfd); continue; }
        ca->ms = ms; ca->cfd = cfd;
        pthread_t t;
        if (pthread_create(&t, NULL, cli_thr_v, ca) == 0) {
            pthread_mutex_lock(&ms->cmu);
            if (ms->ccnt < 16u) ms->ctids[ms->ccnt++] = t;
            else pthread_detach(t);
            pthread_mutex_unlock(&ms->cmu);
        } else { free(ca); close(cfd); }
    }
    return NULL;
}

static int mini_srv_start(struct mini_srv *ms, const char *sp)
{
    memset(ms, 0, sizeof(*ms));
    ms->lfd = -1;
    pthread_mutex_init(&ms->cmu, NULL);
    snprintf(ms->spath, sizeof(ms->spath), "%s", sp);
    fill_ops_v(&ms->sops, &ms->hops);
    g_cmdbuf_mode = 0; g_cmdbuf_seq = 0u;
    vpu_server_init_ext(&ms->srv, &ms->sops, &ms->hops);
    ms->srv.hw.hw_vdec_usable = 1;
    ms->srv.hw.fuses_probed = 1;
    ms->srv.hw.cached_caps.base.os4_vpusdk_ready = 1u;
    ms->srv.hw.cached_caps.base.backend_flags = DIJUN_VPU_BACKEND_OS4_HW;
    ms->srv.hw.cached_caps.base.dec_mc_cores = 2u;
    ms->srv.hw.cached_caps.dec_caps_mask = 0xffu;
    ms->srv.hw.cached_caps.dec_max_width = 8192u;
    ms->srv.hw.cached_caps.dec_max_height = 8192u;

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sp);
    unlink(sp);
    if (bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 16) != 0) {
        close(lfd);
        return -1;
    }
    ms->lfd = lfd;
    return pthread_create(&ms->atid, NULL, acc_thr_v, ms);
}

static void mini_srv_stop(struct mini_srv *ms)
{
    __atomic_store_n(&ms->stop, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ms->srv.mu);
    ms->srv.shutting_down = 1;
    pthread_cond_broadcast(&ms->srv.sess_cv);
    pthread_mutex_unlock(&ms->srv.mu);
    pthread_join(ms->atid, NULL);
    if (ms->lfd >= 0) { close(ms->lfd); ms->lfd = -1; }
    for (size_t i = 0; i < ms->ccnt; ++i) pthread_join(ms->ctids[i], NULL);
    unlink(ms->spath);
    vpu_server_destroy(&ms->srv);
    pthread_mutex_destroy(&ms->cmu);
}

static void test_f2_stuck_worker_orphan_and_f3_paused_reap(const char *base)
{
    char mi[128], sp[104];
    snprintf(mi, sizeof(mi), "%s/meminfo_f2", base);
    snprintf(sp, sizeof(sp), "%s/vpu_f2.sock", base);
    VCHECK(write_txt_v(mi,
        "MemTotal: 15988676 kB\nMemAvailable: 12000000 kB\n"
        "CmaTotal: 901120 kB\nCmaFree: 400000 kB\n") == 0, "f2: write meminfo");

    setenv("DIJUN_VPU_MEMINFO_PATH", mi, 1);
    setenv("DIJUN_VPU_MAX_CONCURRENT_DEC", "1", 1);
    setenv("DIJUN_VPU_JOB_TIMEOUT_MS", "80", 1);
    setenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT", "2", 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "200", 1);
    setenv("DIJUN_VPU_DEC_IDLE_REAP_MS", "0", 1);

    pthread_mutex_lock(&g_vmu);
    g_block_decode = 0; g_in_decode = 0; g_release_decode = 0;
    pthread_mutex_unlock(&g_vmu);

    struct mini_srv ms;
    VCHECK(mini_srv_start(&ms, sp) == 0, "f2: start server");

    struct dijun_vpu_client c1, c2;
    VCHECK(dijun_vpu_client_connect(&c1, sp) == 0, "f2: connect c1");
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC;
    cr.width = 320u; cr.height = 240u; cr.fps = 30u;
    cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    struct dijun_vpu_create_resp_v2 r1;
    VCHECK(dijun_vpu_client_create_session_v2(&c1, &cr, &r1) == 0, "f2: create s1");

    uint32_t w1 = 99u;
    pthread_mutex_lock(&ms.srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == r1.session_id) {
            w1 = ms.srv.sessions[i].worker_idx;
        }
    }
    pthread_mutex_unlock(&ms.srv.mu);
    VCHECK(w1 < DIJUN_VPU_DEC_WORKERS, "f2: s1 assigned to a VDEC worker");

    /* Block worker inside vcdec_decode */
    pthread_mutex_lock(&g_vmu);
    g_block_decode = 1;
    pthread_mutex_unlock(&g_vmu);

    int infd = make_memfd_v(4096u);
    int outfd = make_memfd_v(320u * 240u * 3u / 2u);
    VCHECK(infd >= 0 && outfd >= 0, "f2: memfds");

    struct dijun_vpu_process_req pr;
    memset(&pr, 0, sizeof(pr));
    pr.session_id = r1.session_id;
    pr.in_bytes_used = 16u;
    pr.out_capacity = 320u * 240u * 3u / 2u;
    pr.width = 320u; pr.height = 240u;
    struct dijun_vpu_process_resp presp;

    uint64_t t0 = mono_ms_v();
    int rc1 = dijun_vpu_client_process_frame(&c1, &pr, infd, outfd, &presp);
    uint64_t dt1 = mono_ms_v() - t0;
    VEXPECT(rc1 == -ETIMEDOUT && dt1 >= 50ULL && dt1 <= 600ULL, "f2: frame 1 timed out near 80ms");

    t0 = mono_ms_v();
    int rc2 = dijun_vpu_client_process_frame(&c1, &pr, infd, outfd, &presp);
    uint64_t dt2 = mono_ms_v() - t0;
    VEXPECT(rc2 == -ETIMEDOUT && dt2 <= 600ULL, "f2: frame 2 timed out promptly");
    close(infd);
    close(outfd);

    int s1_orphaned = 0, w1_stuck = 0;
    uint64_t stat_orph = 0ULL;
    uint32_t act_dec = 99u, a4 = 0, a8 = 0, oo = 0, co = 0;
    uint64_t ub = 0ULL;
    pthread_mutex_lock(&ms.srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == r1.session_id) {
            s1_orphaned = ms.srv.sessions[i].orphaned;
        }
    }
    stat_orph = ms.srv.stat_dec_orphaned;
    w1_stuck = __atomic_load_n(&ms.srv.workers[w1].stuck, __ATOMIC_ACQUIRE);
    vpu_snapshot_dec_usage_locked(&ms.srv, -1, &act_dec, &a4, &a8, &ub, &oo, &co);
    pthread_mutex_unlock(&ms.srv.mu);
    VEXPECT(s1_orphaned == 1 && stat_orph >= 1ULL && w1_stuck != 0, "f2: s1 marked orphaned & worker stuck");
    VEXPECT(act_dec == 0u, "f2: act_dec dropped to 0 despite orphaned s1 (cap=1 freed)");

    /* New session on c2 must succeed despite MAX_CONCURRENT_DEC=1 and route to a DIFFERENT worker */
    VCHECK(dijun_vpu_client_connect(&c2, sp) == 0, "f2: connect c2");
    struct dijun_vpu_create_resp_v2 r2;
    VEXPECT(dijun_vpu_client_create_session_v2(&c2, &cr, &r2) == 0, "f2: c2 admitted after s1 orphaned");
    uint32_t w2 = 99u;
    pthread_mutex_lock(&ms.srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == r2.session_id) {
            w2 = ms.srv.sessions[i].worker_idx;
        }
    }
    pthread_mutex_unlock(&ms.srv.mu);
    VEXPECT(w2 < DIJUN_VPU_DEC_WORKERS && w2 != w1, "f2: s2 routed away from stuck worker");

    /* Abrupt disconnect of c1 must reap without hanging */
    dijun_vpu_client_close(&c1);
    (void)dijun_vpu_client_destroy_session(&c2, r2.session_id);
    dijun_vpu_client_close(&c2);
    sleep_ms_v(50u);

    /* Unblock stuck mock worker before server destroy so join exits cleanly */
    pthread_mutex_lock(&g_vmu);
    VEXPECT(g_in_decode == 1, "f2: mock worker was indeed still blocked in vcdec_decode");
    g_block_decode = 0;
    g_release_decode = 1;
    pthread_cond_broadcast(&g_vcv);
    pthread_mutex_unlock(&g_vmu);
    mini_srv_stop(&ms);

    /* ---- f3: Paused normal playback protection ---- */
    snprintf(sp, sizeof(sp), "%s/vpu_f3.sock", base);
    setenv("DIJUN_VPU_MAX_CONCURRENT_DEC", "2", 1);
    setenv("DIJUN_VPU_DEC_IDLE_REAP_MS", "50", 1);
    VCHECK(mini_srv_start(&ms, sp) == 0, "f3: start server");

    struct dijun_vpu_client ca, cb;
    VCHECK(dijun_vpu_client_connect(&ca, sp) == 0 && dijun_vpu_client_connect(&cb, sp) == 0, "f3: connect");
    struct dijun_vpu_create_resp_v2 ra, rb;
    VCHECK(dijun_vpu_client_create_session_v2(&ca, &cr, &ra) == 0 &&
           dijun_vpu_client_create_session_v2(&cb, &cr, &rb) == 0, "f3: create A and B");

    /* Mark A as paused playback (emitted=1), leave B as zombie (emitted=0) */
    pthread_mutex_lock(&ms.srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == ra.session_id && ms.srv.sessions[i].hw_sess) {
            __atomic_store_n(&ms.srv.sessions[i].hw_sess->dec_pics_emitted, 1ULL, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&ms.srv.mu);

    sleep_ms_v(90u);
    int reaped1 = vpu_try_reap_one_idle_decoder(&ms.srv, vpu_monotonic_ms());
    VEXPECT(reaped1 == 1, "f3: zero-emitted zombie B reaped");

    sleep_ms_v(100u);
    int reaped2 = vpu_try_reap_one_idle_decoder(&ms.srv, vpu_monotonic_ms());
    VEXPECT(reaped2 == 0, "f3: paused playback A (emitted=1) NOT reaped");

    int a_alive = 0, b_alive = 0;
    pthread_mutex_lock(&ms.srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == ra.session_id) a_alive = 1;
        if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == rb.session_id) b_alive = 1;
    }
    pthread_mutex_unlock(&ms.srv.mu);
    VEXPECT(a_alive == 1 && b_alive == 0, "f3: A still alive and B gone");

    (void)dijun_vpu_client_destroy_session(&ca, ra.session_id);
    dijun_vpu_client_close(&ca);
    dijun_vpu_client_close(&cb);
    mini_srv_stop(&ms);

    unsetenv("DIJUN_VPU_MEMINFO_PATH");
    unsetenv("DIJUN_VPU_MAX_CONCURRENT_DEC");
    unsetenv("DIJUN_VPU_JOB_TIMEOUT_MS");
    unsetenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT");
    unsetenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS");
    unsetenv("DIJUN_VPU_DEC_IDLE_REAP_MS");
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    signal(SIGPIPE, SIG_IGN);
    int fd0 = count_open_fds_v();

    test_f1_dec_smoke_cmdbuf();
    test_f2_stuck_worker_orphan_and_f3_paused_reap(base);

    int fd1 = count_open_fds_v();
    int fd_delta = fd1 - fd0;
    VEXPECT(fd_delta == 0, "fd_delta == 0");

    printf("TEST_R8R5_VPU_SMOKE_AND_ORPHAN pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
