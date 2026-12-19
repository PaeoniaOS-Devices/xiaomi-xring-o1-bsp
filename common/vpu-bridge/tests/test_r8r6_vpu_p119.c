/* SPDX-License-Identifier: Apache-2.0
 * test_r8r6_vpu_p119.c - Host 3-mode concurrent regression tests for R8-r6 P1-19:
 *   P1-19a: Orphaned decoder CMA budget retained across slot orphan & client close
 *           (orphan_pending_bytes) until deferred destroy finishes, while act_dec==0.
 *   P1-19b: Global active orphan cap triggers fast-reject -EBUSY (circuit open).
 *   P1-19c: All-workers-stuck fast-reject -EBUSY for both decoder and encoder pools.
 *   P1-19d: w->stuck race stress (serialized via w->q_mu + last_done_id; never wedged).
 *   P1-19e: enqueue_destroy_async_ex OOM fallback ring frees hw_sess with zero leak.
 *   P1-19f: vpu_server_destroy returns within bounded join timeout on stuck worker
 *           by detaching it (followed by test-only unblock & clean teardown for LSan).
 */
#define _GNU_SOURCE
#define DIJUN_VPU_BRIDGE_EMBED 1
#define DIJUN_VPU_BRIDGE_EMBED_DAEMON 1

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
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

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define EXPECT_V(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[R8R6_VPU_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define CHECK_V(cond, msg) do { \
    int _ok = (cond); \
    EXPECT_V(_ok, msg); \
    if (!_ok) return; \
} while (0)

static uint64_t mono_ms_v6(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_v6(uint32_t ms)
{
    uint64_t end = mono_ms_v6() + (uint64_t)ms;
    for (;;) {
        uint64_t now = mono_ms_v6();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)((rem % 1000ULL) * 1000000ULL);
        (void)nanosleep(&ts, NULL);
    }
}

static int count_open_fds_v6(void)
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

static int make_memfd_v6(size_t sz)
{
    int fd = (int)syscall(__NR_memfd_create, "r8r6_vpu", 1u);
    if (fd >= 0 && ftruncate(fd, (off_t)sz) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int write_txt_v6(const char *path, const char *txt)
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
static uint64_t g_next_iova = 0x31000000ULL;
static int g_block_decode = 0;
static int g_release_decode = 0;
static atomic_int g_dec_inited = 0;
static atomic_int g_dec_released = 0;
static atomic_uint g_abort_sleep_us = 0u;
static uint32_t g_dec_feat[256];

struct v6_dec_inst {
    uint32_t magic;
    uint32_t tag;
};
#define V6_DEC_MAGIC_ALIVE 0xD110A11Fu
#define V6_DEC_MAGIC_DEAD  0xDEADBEEFu
static atomic_uint g_next_dec_tag = 1u;
static atomic_uint g_event_seq = 0u;
static atomic_uint g_target_tag_b = 0u;
static atomic_uint g_target_tag_c = 0u;
static atomic_int  g_tag_b_decode_calls = 0;
static atomic_int  g_tag_b_abort_calls = 0;
static atomic_uint g_tag_b_abort_first_seq = 0u;
static atomic_int  g_tag_b_destroy_calls = 0;
static atomic_uint g_tag_b_destroy_seq = 0u;
static atomic_uint g_tag_c_abort_seq = 0u;
static atomic_int  g_uaf_magic_errors = 0;
static atomic_int  g_decode_entered_cnt = 0;
static pthread_t   g_forbid_destroy_tid;
static atomic_int  g_forbid_destroy_active = 0;
static atomic_int  g_destroy_on_caller_tid = 0;
static pthread_t   g_child_main_tid;
static atomic_int  g_worker_dmabuf_blocked_once = 0;
static char        g_child_atexit_path[160];

static void child_atexit_marker(void)
{
    if (g_child_atexit_path[0]) {
        int fd = open(g_child_atexit_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) close(fd);
    }
}

static void *v6_dmabuf_init_block_once(int sec_mode)
{
    (void)sec_mode;
    if (!pthread_equal(pthread_self(), g_child_main_tid) &&
        atomic_exchange(&g_worker_dmabuf_blocked_once, 1) == 0) {
        sleep_ms_v6(5000u);
    }
    return (void *)(uintptr_t)1u;
}

static int file_contains_v6(const char *path, const char *needle)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (off_t)(4 * 1024 * 1024)) {
        close(fd);
        return 0;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) {
        close(fd);
        return 0;
    }
    size_t off = 0u;
    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    int found = (strstr(buf, needle) != NULL) ? 1 : 0;
    free(buf);
    return found;
}

static int v6_open(const char *p, int f, ...)
{
    (void)f;
    if (p && (strstr(p, "xring_vdec") || strstr(p, "xring_venc") ||
              strstr(p, "memmap") || strstr(p, "dma_heap") || strstr(p, "dmabuf"))) {
        return make_memfd_v6(4096u);
    }
    errno = ENOENT;
    return -1;
}
static int v6_close(int fd) { return close(fd); }
static int v6_ioctl(int fd, unsigned long req, void *arg)
{
    (void)fd;
    if (req == DIJUN_DMA_HEAP_IOCTL_ALLOC && arg) {
        struct dijun_dma_heap_allocation_data *ad = (struct dijun_dma_heap_allocation_data *)arg;
        int nfd = make_memfd_v6((size_t)ad->len);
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

static void *v6_dwl_init(const void *p) { (void)p; return calloc(1u, 16u); }
static int32_t v6_dwl_rel(const void *inst) { free((void *)(uintptr_t)inst); return 0; }
static uint32_t v6_dwl_bid(const void *inst, uint32_t c) { (void)inst; (void)c; return 0x90002020u; }
static int32_t v6_dwl_feat(const void *inst, uint32_t ct, const void **out) {
    (void)inst; (void)ct; if (out) *out = g_dec_feat; return 0;
}
static int32_t v6_dwl_malloc(const void *inst, uint32_t sz, struct dijun_dwl_linear_mem *info)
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
static void v6_dwl_free(const void *inst, struct dijun_dwl_linear_mem *info)
{
    (void)inst;
    if (!info) return;
    free(info->virtual_address);
    info->virtual_address = NULL;
}
static int32_t v6_dwl_reserve(const void *i, const void *c, uint32_t *id)
{
    (void)i; (void)c;
    static atomic_uint seq = 0u;
    if (!id) return -1;
    *id = atomic_fetch_add(&seq, 1u) & 0x3fu;
    return 0;
}
static int32_t v6_dwl_release_cb(const void *i, uint32_t id) { (void)i; (void)id; return 0; }

static int32_t v6_dec_init(void **out, const void *cfg)
{
    (void)cfg;
    struct v6_dec_inst *di = (struct v6_dec_inst *)calloc(1u, sizeof(*di));
    if (di) {
        di->magic = V6_DEC_MAGIC_ALIVE;
        di->tag = atomic_fetch_add(&g_next_dec_tag, 1u);
        atomic_fetch_add(&g_dec_inited, 1);
    }
    *out = di;
    return di ? 0 : -1;
}
static void v6_dec_rel(void *inst)
{
    if (inst) {
        struct v6_dec_inst *di = (struct v6_dec_inst *)inst;
        if (di->magic != V6_DEC_MAGIC_ALIVE) {
            atomic_fetch_add(&g_uaf_magic_errors, 1);
        }
        if (atomic_load(&g_forbid_destroy_active) &&
            pthread_equal(pthread_self(), g_forbid_destroy_tid)) {
            atomic_fetch_add(&g_destroy_on_caller_tid, 1);
        }
        uint32_t tb = atomic_load(&g_target_tag_b);
        if (tb != 0u && di->tag == tb) {
            atomic_fetch_add(&g_tag_b_destroy_calls, 1);
            atomic_store(&g_tag_b_destroy_seq, atomic_fetch_add(&g_event_seq, 1u) + 1u);
        }
        di->magic = V6_DEC_MAGIC_DEAD;
        atomic_fetch_add(&g_dec_released, 1);
    }
    free(inst);
}
static int32_t v6_dec_set_info(void *i, const void *c) { (void)i; (void)c; return 0; }
static int32_t v6_dec_get_info(void *i, void *info)
{
    (void)i;
    uint8_t *b = (uint8_t *)info;
    memset(b, 0, 0x500u);
    uint32_t w = 320u, h = 240u, bd = 8u;
    memcpy(b + 0x18u, &w, 4u); memcpy(b + 0x1cu, &h, 4u);
    memcpy(b + 0x20u, &bd, 4u); memcpy(b + 0x24u, &bd, 4u);
    return 0;
}
static int32_t v6_dec_get_buf(void *i, void *bi)
{
    (void)i;
    uint8_t *b = (uint8_t *)bi;
    memset(b, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
    uint32_t sz = 320u * 240u * 3u / 2u, n = 2u;
    memcpy(b + 0x04u, &sz, 4u); memcpy(b + 0x08u, &n, 4u);
    return 0;
}
static int32_t v6_dec_add_buf(void *i, struct dijun_dwl_linear_mem *lm) { (void)i; (void)lm; return 0; }
static int32_t v6_dec_decode(void *i, void *out, const void *in)
{
    (void)in;
    if (i) {
        struct v6_dec_inst *di = (struct v6_dec_inst *)i;
        if (di->magic != V6_DEC_MAGIC_ALIVE) {
            atomic_fetch_add(&g_uaf_magic_errors, 1);
        }
        uint32_t tb = atomic_load(&g_target_tag_b);
        if (tb != 0u && di->tag == tb) {
            atomic_fetch_add(&g_tag_b_decode_calls, 1);
        }
    }
    atomic_fetch_add(&g_decode_entered_cnt, 1);
    memset(out, 0, 256u);
    pthread_mutex_lock(&g_vmu);
    if (g_block_decode) {
        pthread_cond_broadcast(&g_vcv);
        while (!g_release_decode) pthread_cond_wait(&g_vcv, &g_vmu);
    }
    pthread_mutex_unlock(&g_vmu);
    return DIJUN_VCDEC_HDRS_RDY;
}
static int32_t v6_dec_next_pic(void *i, void *p, uint32_t f) { (void)i; (void)p; (void)f; return 0; }
static int32_t v6_dec_consumed(void *i, void *p) { (void)i; (void)p; return 0; }
static int32_t v6_dec_eos(void *i) { (void)i; return 0; }
static int32_t v6_dec_abort(void *i)
{
    if (i) {
        struct v6_dec_inst *di = (struct v6_dec_inst *)i;
        if (di->magic != V6_DEC_MAGIC_ALIVE) {
            atomic_fetch_add(&g_uaf_magic_errors, 1);
        }
        uint32_t tb = atomic_load(&g_target_tag_b);
        uint32_t tc = atomic_load(&g_target_tag_c);
        if (tb != 0u && di->tag == tb) {
            uint32_t s = atomic_fetch_add(&g_event_seq, 1u) + 1u;
            if (atomic_fetch_add(&g_tag_b_abort_calls, 1) == 0) {
                atomic_store(&g_tag_b_abort_first_seq, s);
            }
        }
        if (tc != 0u && di->tag == tc) {
            atomic_store(&g_tag_c_abort_seq, atomic_fetch_add(&g_event_seq, 1u) + 1u);
        }
    }
    unsigned us = atomic_load(&g_abort_sleep_us);
    if (us > 0u) {
        struct timespec ts = { 0, (long)us * 1000L };
        (void)nanosleep(&ts, NULL);
    }
    return 0;
}
static int32_t v6_dec_abort_after(void *i) { (void)i; return 0; }

static void fill_ops_v6(struct dijun_vpu_sys_ops *s, struct dijun_vpu_hw_ops *h)
{
    memset(g_dec_feat, 0, sizeof(g_dec_feat));
    g_dec_feat[0] = 1u;
    uint32_t m = 8192u;
    memcpy((uint8_t *)g_dec_feat + DIJUN_DEC_FEAT_OFF_HEVC_MAX_H, &m, 4u);
    memcpy((uint8_t *)g_dec_feat + DIJUN_DEC_FEAT_OFF_H264_MAX_W, &m, 4u);
    memset(s, 0, sizeof(*s));
    s->open_fn = v6_open; s->close_fn = v6_close; s->ioctl_fn = v6_ioctl;
    memset(h, 0, sizeof(*h));
    h->dwl_init = v6_dwl_init; h->dwl_release = v6_dwl_rel;
    h->dwl_read_hw_build_id = v6_dwl_bid; h->dwl_get_hw_features = v6_dwl_feat;
    h->dwl_malloc_linear = v6_dwl_malloc; h->dwl_free_linear = v6_dwl_free;
    h->dwl_reserve_cmdbuf = v6_dwl_reserve; h->dwl_release_cmdbuf = v6_dwl_release_cb;
    h->dwl_cmdbuf_required = 1;
    h->vcdec_init = v6_dec_init; h->vcdec_release = v6_dec_rel;
    h->vcdec_set_info = v6_dec_set_info; h->vcdec_get_info = v6_dec_get_info;
    h->vcdec_get_buf_info = v6_dec_get_buf; h->vcdec_add_buffer = v6_dec_add_buf;
    h->vcdec_decode = v6_dec_decode; h->vcdec_next_picture = v6_dec_next_pic;
    h->vcdec_pic_consumed = v6_dec_consumed; h->vcdec_end_of_stream = v6_dec_eos;
    h->vcdec_abort = v6_dec_abort; h->vcdec_abort_after = v6_dec_abort_after;
}

struct mini_srv6 {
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
struct cli_arg6 { struct mini_srv6 *ms; int cfd; };

static void *cli_thr_v6(void *vp)
{
    struct cli_arg6 *ca = (struct cli_arg6 *)vp;
    struct mini_srv6 *ms = ca->ms;
    int cfd = ca->cfd;
    free(ca);
    while (!__atomic_load_n(&ms->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, 20);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) break;
        if (r == 0) continue;
        if (vpu_dispatch_client_once(&ms->srv, cfd) != 0) break;
    }
    (void)vpu_reap_client_sessions(&ms->srv, cfd);
    close(cfd);
    return NULL;
}

static void *acc_thr_v6(void *vp)
{
    struct mini_srv6 *ms = (struct mini_srv6 *)vp;
    while (!__atomic_load_n(&ms->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = ms->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        int cfd = accept4(ms->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        struct cli_arg6 *ca = (struct cli_arg6 *)malloc(sizeof(*ca));
        if (!ca) { close(cfd); continue; }
        ca->ms = ms; ca->cfd = cfd;
        pthread_t t;
        if (pthread_create(&t, NULL, cli_thr_v6, ca) == 0) {
            pthread_mutex_lock(&ms->cmu);
            if (ms->ccnt < 16u) ms->ctids[ms->ccnt++] = t;
            else pthread_detach(t);
            pthread_mutex_unlock(&ms->cmu);
        } else { free(ca); close(cfd); }
    }
    return NULL;
}

static int mini_srv6_start(struct mini_srv6 *ms, const char *sp)
{
    memset(ms, 0, sizeof(*ms));
    ms->lfd = -1;
    pthread_mutex_init(&ms->cmu, NULL);
    snprintf(ms->spath, sizeof(ms->spath), "%s", sp);
    fill_ops_v6(&ms->sops, &ms->hops);
    vpu_server_init_ext(&ms->srv, &ms->sops, &ms->hops);
    ms->srv.hw.hw_vdec_usable = 1;
    ms->srv.hw.hw_venc_usable = 1;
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
    return pthread_create(&ms->atid, NULL, acc_thr_v6, ms);
}

static void mini_srv6_stop_clients(struct mini_srv6 *ms)
{
    __atomic_store_n(&ms->stop, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ms->srv.mu);
    ms->srv.shutting_down = 1;
    pthread_cond_broadcast(&ms->srv.sess_cv);
    pthread_mutex_unlock(&ms->srv.mu);
    pthread_join(ms->atid, NULL);
    if (ms->lfd >= 0) { close(ms->lfd); ms->lfd = -1; }
    for (size_t i = 0; i < ms->ccnt; ++i) pthread_join(ms->ctids[i], NULL);
    ms->ccnt = 0u;
    unlink(ms->spath);
}

static void mini_srv6_stop(struct mini_srv6 *ms)
{
    mini_srv6_stop_clients(ms);
    vpu_server_destroy(&ms->srv);
    pthread_mutex_destroy(&ms->cmu);
}

static void reset_decode_gate(int block)
{
    pthread_mutex_lock(&g_vmu);
    g_block_decode = block;
    g_release_decode = block ? 0 : 1;
    if (!block) pthread_cond_broadcast(&g_vcv);
    pthread_mutex_unlock(&g_vmu);
}

static int trigger_timeout_frame(struct dijun_vpu_client *c, uint32_t sid, uint32_t w, uint32_t h)
{
    int infd = make_memfd_v6(4096u);
    int outfd = make_memfd_v6(4096u);
    if (infd < 0 || outfd < 0) { if (infd >= 0) close(infd); if (outfd >= 0) close(outfd); return -ENOMEM; }
    struct dijun_vpu_process_req pr;
    memset(&pr, 0, sizeof(pr));
    pr.session_id = sid; pr.in_bytes_used = 16u; pr.out_capacity = 4096u;
    pr.width = w; pr.height = h;
    struct dijun_vpu_process_resp resp;
    int rc = dijun_vpu_client_process_frame(c, &pr, infd, outfd, &resp);
    close(infd); close(outfd);
    return rc;
}

static void test_p119a_orphan_cma_retained(const char *base, const char *mi)
{
    int i4 = 0, i8 = 0, ih = 0;
    uint64_t int_b = 0ULL, est_b = 0ULL;
    vpu_estimate_dec_bytes(DIJUN_VPU_CODEC_AVC, 1920u, 1080u, 0, 0, &i4, &i8, &ih, &int_b, &est_b);
    uint64_t est_mb = (est_b + DIJUN_VPU_MIB - 1ULL) / DIJUN_VPU_MIB;
    uint64_t budget_mb = est_mb + (est_mb / 2u);
    char bstr[32];
    snprintf(bstr, sizeof(bstr), "%llu", (unsigned long long)budget_mb);

    setenv("DIJUN_VPU_MEMINFO_PATH", mi, 1);
    setenv("DIJUN_VPU_DEC_BUDGET_MB", bstr, 1);
    setenv("DIJUN_VPU_MAX_CONCURRENT_DEC", "4", 1);
    setenv("DIJUN_VPU_MAX_ORPHANS", "3", 1);
    setenv("DIJUN_VPU_JOB_TIMEOUT_MS", "60", 1);
    setenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT", "1", 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "120", 1);
    setenv("DIJUN_VPU_DEC_IDLE_REAP_MS", "0", 1);
    reset_decode_gate(0);

    char sp[104];
    snprintf(sp, sizeof(sp), "%s/vpu_a.sock", base);
    struct mini_srv6 ms;
    CHECK_V(mini_srv6_start(&ms, sp) == 0, "19a: start");

    struct dijun_vpu_client c1, c2;
    CHECK_V(dijun_vpu_client_connect(&c1, sp) == 0 && dijun_vpu_client_connect(&c2, sp) == 0, "19a: connect");
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 1920u; cr.height = 1080u;
    cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    struct dijun_vpu_create_resp_v2 r1, r2;
    CHECK_V(dijun_vpu_client_create_session_v2(&c1, &cr, &r1) == 0, "19a: create s1");

    reset_decode_gate(1);
    EXPECT_V(trigger_timeout_frame(&c1, r1.session_id, 1920u, 1080u) == -ETIMEDOUT, "19a: s1 timed out");

    uint32_t act_dec = 99u, a4 = 0, a8 = 0, oo = 0, co = 0;
    uint64_t ub = 0ULL;
    pthread_mutex_lock(&ms.srv.mu);
    vpu_snapshot_dec_usage_locked(&ms.srv, -1, &act_dec, &a4, &a8, &ub, &oo, &co);
    pthread_mutex_unlock(&ms.srv.mu);
    EXPECT_V(act_dec == 0u, "19a: act_dec==0 after orphan");
    EXPECT_V(ub >= est_b && est_b > 0ULL, "19a: orphaned CMA bytes retained in used_b");

    EXPECT_V(dijun_vpu_client_create_session_v2(&c2, &cr, &r2) == -EBUSY,
             "19a: 2nd decoder exceeding budget rejected while orphan holds CMA");

    /* Close c1 -> slot cleared, orphan moved to orphan_pending_bytes until worker drains destroy */
    dijun_vpu_client_close(&c1);
    sleep_ms_v6(120u);
    uint32_t op_cnt = 0u;
    uint64_t op_b = 0ULL;
    pthread_mutex_lock(&ms.srv.mu);
    op_cnt = ms.srv.orphan_pending_cnt;
    op_b = ms.srv.orphan_pending_bytes;
    vpu_snapshot_dec_usage_locked(&ms.srv, -1, &act_dec, &a4, &a8, &ub, &oo, &co);
    pthread_mutex_unlock(&ms.srv.mu);
    EXPECT_V(op_cnt >= 1u && op_b >= est_b && ub >= est_b,
             "19a: orphan_pending_bytes retains CMA after client disconnect");

    /* Unblock worker -> deferred destroy completes -> CMA released -> c2 admitted */
    reset_decode_gate(0);
    for (int i = 0; i < 100; ++i) {
        pthread_mutex_lock(&ms.srv.mu);
        op_cnt = ms.srv.orphan_pending_cnt;
        op_b = ms.srv.orphan_pending_bytes;
        pthread_mutex_unlock(&ms.srv.mu);
        if (op_cnt == 0u && op_b == 0ULL) break;
        sleep_ms_v6(10u);
    }
    EXPECT_V(op_cnt == 0u && op_b == 0ULL, "19a: orphan_pending drained after unblock");
    EXPECT_V(dijun_vpu_client_create_session_v2(&c2, &cr, &r2) == 0,
             "19a: c2 admitted once orphan CMA released");
    (void)dijun_vpu_client_destroy_session(&c2, r2.session_id);
    dijun_vpu_client_close(&c2);
    mini_srv6_stop(&ms);
}

static void test_p119bcde_cap_stuck_race_oom(const char *base, const char *mi)
{
    setenv("DIJUN_VPU_MEMINFO_PATH", mi, 1);
    setenv("DIJUN_VPU_DEC_BUDGET_MB", "1024", 1);
    setenv("DIJUN_VPU_MAX_CONCURRENT_DEC", "8", 1);
    setenv("DIJUN_VPU_MAX_ORPHANS", "2", 1);
    setenv("DIJUN_VPU_JOB_TIMEOUT_MS", "60", 1);
    setenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT", "1", 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "2000", 1);
    reset_decode_gate(0);

    char sp[104];
    snprintf(sp, sizeof(sp), "%s/vpu_b.sock", base);
    struct mini_srv6 ms;
    CHECK_V(mini_srv6_start(&ms, sp) == 0, "19b: start");

    struct dijun_vpu_client c1, c2, c3;
    CHECK_V(dijun_vpu_client_connect(&c1, sp) == 0 &&
            dijun_vpu_client_connect(&c2, sp) == 0 &&
            dijun_vpu_client_connect(&c3, sp) == 0, "19b: connect");
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 320u; cr.height = 240u;
    cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    struct dijun_vpu_create_resp_v2 r1, r2, r3;

    /* Orphan 2 decoder sessions on 2 separate workers */
    CHECK_V(dijun_vpu_client_create_session_v2(&c1, &cr, &r1) == 0, "19b: create s1");
    reset_decode_gate(1);
    EXPECT_V(trigger_timeout_frame(&c1, r1.session_id, 320u, 240u) == -ETIMEDOUT, "19b: orphan s1");

    CHECK_V(dijun_vpu_client_create_session_v2(&c2, &cr, &r2) == 0, "19b: create s2");
    EXPECT_V(trigger_timeout_frame(&c2, r2.session_id, 320u, 240u) == -ETIMEDOUT, "19b: orphan s2");

    uint64_t t0 = mono_ms_v6();
    int rc3 = dijun_vpu_client_create_session_v2(&c3, &cr, &r3);
    uint64_t dt3 = mono_ms_v6() - t0;
    uint64_t rej = 0ULL;
    pthread_mutex_lock(&ms.srv.mu);
    rej = ms.srv.stat_circuit_open_rejects;
    pthread_mutex_unlock(&ms.srv.mu);
    EXPECT_V(rc3 == -EBUSY && dt3 < 400ULL && rej >= 1ULL,
             "19b: orphan cap=2 triggered fast-reject -EBUSY (not 2000ms wait)");

    reset_decode_gate(0);
    dijun_vpu_client_close(&c1);
    dijun_vpu_client_close(&c2);
    for (int i = 0; i < 100; ++i) {
        pthread_mutex_lock(&ms.srv.mu);
        uint32_t oc = vpu_count_active_orphans_locked(&ms.srv);
        pthread_mutex_unlock(&ms.srv.mu);
        if (oc == 0u) break;
        sleep_ms_v6(10u);
    }

    /* 19c: all decoder workers stuck -> fast-reject -EBUSY; all encoder workers stuck -> -EBUSY */
    for (uint32_t i = 0u; i < DIJUN_VPU_DEC_WORKERS; ++i) {
        pthread_mutex_lock(&ms.srv.workers[i].q_mu);
        __atomic_store_n(&ms.srv.workers[i].stuck, 1, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&ms.srv.workers[i].q_mu);
    }
    t0 = mono_ms_v6();
    rc3 = dijun_vpu_client_create_session_v2(&c3, &cr, &r3);
    dt3 = mono_ms_v6() - t0;
    EXPECT_V(rc3 == -EBUSY && dt3 < 300ULL, "19c: all DEC workers stuck fast-reject -EBUSY");
    for (uint32_t i = 0u; i < DIJUN_VPU_DEC_WORKERS; ++i) {
        pthread_mutex_lock(&ms.srv.workers[i].q_mu);
        __atomic_store_n(&ms.srv.workers[i].stuck, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&ms.srv.workers[i].q_mu);
    }

    for (uint32_t i = DIJUN_VPU_DEC_WORKERS; i < DIJUN_VPU_TOTAL_WORKERS; ++i) {
        pthread_mutex_lock(&ms.srv.workers[i].q_mu);
        __atomic_store_n(&ms.srv.workers[i].stuck, 1, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&ms.srv.workers[i].q_mu);
    }
    struct dijun_vpu_create_req_v2 ecr = cr;
    ecr.is_encoder = 1u;
    t0 = mono_ms_v6();
    rc3 = dijun_vpu_client_create_session_v2(&c3, &ecr, &r3);
    dt3 = mono_ms_v6() - t0;
    EXPECT_V(rc3 == -EBUSY && dt3 < 300ULL, "19c: all ENC workers stuck fast-reject -EBUSY");
    for (uint32_t i = DIJUN_VPU_DEC_WORKERS; i < DIJUN_VPU_TOTAL_WORKERS; ++i) {
        pthread_mutex_lock(&ms.srv.workers[i].q_mu);
        __atomic_store_n(&ms.srv.workers[i].stuck, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&ms.srv.workers[i].q_mu);
    }

    /* 19d: w->stuck race stress with tight 1ms timeouts */
    struct dijun_vpu_hw_session *hs = NULL;
    struct dijun_vpu_create_resp_v2 hresp;
    CHECK_V(dijun_vpu_hw_session_create(&ms.srv.hw, &cr, &hs, &hresp) == 0 && hs != NULL, "19d: create hs");
    for (int i = 0; i < 60; ++i) {
        atomic_store(&g_abort_sleep_us, (unsigned)((i % 3) * 600u));
        struct vpu_work_job job;
        memset(&job, 0, sizeof(job));
        job.kind = VPU_JOB_FLUSH_SESSION;
        job.hw = &ms.srv.hw;
        job.sess = hs;
        job.port_mask = 3u;
        job.fd0 = -1; job.fd1 = -1;
        (void)submit_job_timed(&ms.srv, 0u, &job, 1u);
    }
    atomic_store(&g_abort_sleep_us, 0u);
    sleep_ms_v6(80u);
    int w0_stuck = __atomic_load_n(&ms.srv.workers[0].stuck, __ATOMIC_ACQUIRE);
    EXPECT_V(w0_stuck == 0, "19d: worker 0 never wedged at stuck=1 after timeout races");

    /* 19e: enqueue_destroy_async_ex OOM fallback ring frees hw_sess */
    int rel_before = atomic_load(&g_dec_released);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 1, __ATOMIC_RELEASE);
    vpu_account_orphan_add(&ms.srv, 4096ULL);
    enqueue_destroy_async_ex(&ms.srv, 0u, hs, 1, 4096ULL);
    for (int i = 0; i < 100 && atomic_load(&g_dec_released) == rel_before; ++i) sleep_ms_v6(10u);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 0, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ms.srv.mu);
    uint32_t oc_after = ms.srv.orphan_pending_cnt;
    uint64_t ob_after = ms.srv.orphan_pending_bytes;
    pthread_mutex_unlock(&ms.srv.mu);
    EXPECT_V(atomic_load(&g_dec_released) == rel_before + 1 && oc_after == 0u && ob_after == 0ULL,
             "19e: OOM fallback ring destroyed hw_sess and cleared orphan accounting");

    dijun_vpu_client_close(&c3);
    mini_srv6_stop(&ms);
}

static void test_p119f_destroy_bounded_on_stuck_worker(const char *base, const char *mi)
{
    setenv("DIJUN_VPU_MEMINFO_PATH", mi, 1);
    setenv("DIJUN_VPU_DEC_BUDGET_MB", "1024", 1);
    setenv("DIJUN_VPU_MAX_CONCURRENT_DEC", "4", 1);
    setenv("DIJUN_VPU_MAX_ORPHANS", "3", 1);
    setenv("DIJUN_VPU_JOB_TIMEOUT_MS", "60", 1);
    setenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT", "1", 1);
    setenv("DIJUN_VPU_JOIN_TIMEOUT_MS", "150", 1);
    reset_decode_gate(0);

    char sp[104];
    snprintf(sp, sizeof(sp), "%s/vpu_f.sock", base);
    struct mini_srv6 *ms = (struct mini_srv6 *)calloc(1u, sizeof(*ms));
    CHECK_V(ms != NULL && mini_srv6_start(ms, sp) == 0, "19f: start");

    struct dijun_vpu_client c1;
    CHECK_V(dijun_vpu_client_connect(&c1, sp) == 0, "19f: connect");
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 320u; cr.height = 240u;
    cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    struct dijun_vpu_create_resp_v2 r1;
    CHECK_V(dijun_vpu_client_create_session_v2(&c1, &cr, &r1) == 0, "19f: create s1");

    uint32_t w1 = 0u;
    pthread_mutex_lock(&ms->srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (ms->srv.sessions[i].in_use && ms->srv.sessions[i].id == r1.session_id) {
            w1 = ms->srv.sessions[i].worker_idx;
        }
    }
    pthread_mutex_unlock(&ms->srv.mu);

    reset_decode_gate(1);
    EXPECT_V(trigger_timeout_frame(&c1, r1.session_id, 320u, 240u) == -ETIMEDOUT, "19f: s1 stuck");
    dijun_vpu_client_close(&c1);
    mini_srv6_stop_clients(ms);

    uint64_t t0 = mono_ms_v6();
    vpu_server_destroy(&ms->srv);
    uint64_t dt = mono_ms_v6() - t0;
    EXPECT_V(dt <= 800ULL && ms->srv.workers_detached_cnt == 1u,
             "19f: vpu_server_destroy returned bounded with 1 detached worker");

    /* Test-only unblock & clean teardown so LSan/TSan verify zero leaks */
    struct vpu_affinity_worker *w = &ms->srv.workers[w1];
    struct dijun_vpu_hw_session *hs_det0 = NULL, *hs_det1 = NULL, *hs_det2 = NULL;
    struct dijun_vpu_create_resp_v2 dresp;
    CHECK_V(dijun_vpu_hw_session_create(&ms->srv.hw, &cr, &hs_det0, &dresp) == 0 &&
            dijun_vpu_hw_session_create(&ms->srv.hw, &cr, &hs_det1, &dresp) == 0 &&
            dijun_vpu_hw_session_create(&ms->srv.hw, &cr, &hs_det2, &dresp) == 0,
            "19f: create detached-guard test sessions");
    int rel_det = atomic_load(&g_dec_released);
    pthread_mutex_lock(&ms->srv.mu);
    uint32_t orph_det0 = ms->srv.orphan_pending_cnt;
    pthread_mutex_unlock(&ms->srv.mu);

    /* !started && detached && !exited */
    vpu_account_orphan_add(&ms->srv, 1024ULL);
    int drc0 = enqueue_destroy_async_ex(&ms->srv, w1, hs_det0, 1, 1024ULL);
    /* F-P2-5: started && detached && !exited (normal calloc=ok and OOM calloc=fail) */
    w->started = 1;
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 0, __ATOMIC_RELEASE);
    vpu_account_orphan_add(&ms->srv, 1024ULL);
    int drc1 = enqueue_destroy_async_ex(&ms->srv, w1, hs_det1, 1, 1024ULL);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 1, __ATOMIC_RELEASE);
    vpu_account_orphan_add(&ms->srv, 1024ULL);
    int drc2 = enqueue_destroy_async_ex(&ms->srv, w1, hs_det2, 1, 1024ULL);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 0, __ATOMIC_RELEASE);
    w->started = 0;

    pthread_mutex_lock(&ms->srv.mu);
    uint32_t orph_det1 = ms->srv.orphan_pending_cnt;
    pthread_mutex_unlock(&ms->srv.mu);
    EXPECT_V(drc0 == -ESHUTDOWN && drc1 == -ESHUTDOWN && drc2 == -ESHUTDOWN,
             "19f: enqueue_destroy_async_ex rejects detached !exited worker (normal & OOM)");
    EXPECT_V(atomic_load(&g_dec_released) == rel_det && orph_det1 == orph_det0 + 3u,
             "19f: detached !exited deferred destroy neither freed concurrently nor dropped orphan cnt");

    reset_decode_gate(0);
    int exited = 0;
    for (int i = 0; i < 200; ++i) {
        pthread_mutex_lock(&w->q_mu);
        exited = w->exited;
        pthread_mutex_unlock(&w->q_mu);
        if (exited) break;
        sleep_ms_v6(10u);
    }
    EXPECT_V(exited == 1, "19f: detached worker exited cleanly after unblock");
    sleep_ms_v6(30u); /* let pthread detach unwind finish */

    /* Once w->exited == 1, enqueue_destroy_async_ex safely destroys synchronously */
    EXPECT_V(enqueue_destroy_async_ex(&ms->srv, w1, hs_det0, 1, 1024ULL) == 0 &&
             enqueue_destroy_async_ex(&ms->srv, w1, hs_det1, 1, 1024ULL) == 0 &&
             enqueue_destroy_async_ex(&ms->srv, w1, hs_det2, 1, 1024ULL) == 0,
             "19f: enqueue_destroy_async_ex synchronously destroys once w->exited==1");

    while (w->head != NULL) {
        struct vpu_work_job *j = w->head;
        w->head = j->next;
        if (j->kind == VPU_JOB_DESTROY_SESSION && j->sess) {
            dijun_vpu_hw_session_destroy(&ms->srv.hw, j->sess);
        }
        vpu_work_job_destroy(j);
    }
    while (w->emerg_cnt > 0u) {
        struct dijun_vpu_hw_session *es = w->emerg_destroy[w->emerg_head];
        w->emerg_head = (w->emerg_head + 1u) % DIJUN_VPU_EMERG_RING_CAP;
        w->emerg_cnt--;
        if (es) dijun_vpu_hw_session_destroy(&ms->srv.hw, es);
    }
    pthread_cond_destroy(&w->q_cv);
    pthread_mutex_destroy(&w->q_mu);
    dijun_vpu_hw_ctx_destroy(&ms->srv.hw);
    pthread_cond_destroy(&ms->srv.client_cv);
    pthread_mutex_destroy(&ms->srv.client_mu);
    pthread_cond_destroy(&ms->srv.sess_cv);
    pthread_mutex_destroy(&ms->srv.mu);
    pthread_mutex_destroy(&ms->cmu);
    free(ms);
}

struct flush_thr_arg {
    struct dijun_vpu_server_state *srv;
    struct dijun_vpu_hw_session *sess;
    int rc;
};

static void *flush_worker_thr(void *vp)
{
    struct flush_thr_arg *fa = (struct flush_thr_arg *)vp;
    struct vpu_work_job job;
    memset(&job, 0, sizeof(job));
    job.kind = VPU_JOB_FLUSH_SESSION;
    job.hw = &fa->srv->hw;
    job.sess = fa->sess;
    job.port_mask = 3u;
    job.fd0 = -1;
    job.fd1 = -1;
    fa->rc = submit_job_timed(fa->srv, 0u, &job, 3000u);
    return NULL;
}

static uint32_t count_worker_queue_len(struct vpu_affinity_worker *w)
{
    uint32_t n = 0u;
    pthread_mutex_lock(&w->q_mu);
    for (struct vpu_work_job *j = w->head; j != NULL; j = j->next) n++;
    pthread_mutex_unlock(&w->q_mu);
    return n;
}

static void test_p119g_p0b_emerg_order_and_ring_full(const char *base, const char *mi)
{
    setenv("DIJUN_VPU_MEMINFO_PATH", mi, 1);
    setenv("DIJUN_VPU_DEC_BUDGET_MB", "1024", 1);
    setenv("DIJUN_VPU_MAX_CONCURRENT_DEC", "16", 1);
    setenv("DIJUN_VPU_MAX_ORPHANS", "8", 1);
    setenv("DIJUN_VPU_JOB_TIMEOUT_MS", "50", 1);
    setenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT", "1", 1);
    setenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS", "200", 1);
    setenv("DIJUN_VPU_DEC_IDLE_REAP_MS", "0", 1);
    reset_decode_gate(0);

    snprintf(g_diag_log_path, sizeof(g_diag_log_path), "%s/diag_p119g.log", base);
    g_diag_mirror_path[0] = '\0';
    unlink(g_diag_log_path);

    char sp[104];
    snprintf(sp, sizeof(sp), "%s/vpu_g.sock", base);
    struct mini_srv6 ms;
    CHECK_V(mini_srv6_start(&ms, sp) == 0, "19g: start");

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 320u; cr.height = 240u;
    cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;

    /* 19g1: Backlog + abandoned PROCESS_FRAME/FLUSH + live FLUSH + OOM emerg_destroy */
    atomic_store(&g_event_seq, 0u);
    atomic_store(&g_target_tag_b, 0u);
    atomic_store(&g_target_tag_c, 0u);
    atomic_store(&g_tag_b_decode_calls, 0);
    atomic_store(&g_tag_b_abort_calls, 0);
    atomic_store(&g_tag_b_abort_first_seq, 0u);
    atomic_store(&g_tag_b_destroy_calls, 0);
    atomic_store(&g_tag_b_destroy_seq, 0u);
    atomic_store(&g_tag_c_abort_seq, 0u);
    atomic_store(&g_uaf_magic_errors, 0);
    atomic_store(&g_destroy_on_caller_tid, 0);
    atomic_store(&g_decode_entered_cnt, 0);

    struct dijun_vpu_client c_pool;
    CHECK_V(dijun_vpu_client_connect(&c_pool, sp) == 0, "19g1: connect pool");
    /* Least-loaded selection across 4 decoder workers guarantees 3 sessions on worker 0
     * within at most 3 * DIJUN_VPU_DEC_WORKERS creations with zero scheduling race. */
    uint32_t w0_sids[3] = { 0u, 0u, 0u };
    uint32_t w0_tags[3] = { 0u, 0u, 0u };
    uint32_t w0_cnt = 0u;
    uint32_t all_sids[12];
    uint32_t all_cnt = 0u;
    for (uint32_t k = 0u; k < 12u && w0_cnt < 3u; ++k) {
        struct dijun_vpu_create_resp_v2 rk;
        uint32_t t_pre = atomic_load(&g_next_dec_tag);
        if (dijun_vpu_client_create_session_v2(&c_pool, &cr, &rk) != 0) break;
        uint32_t t_got = atomic_load(&g_next_dec_tag) - 1u;
        all_sids[all_cnt++] = rk.session_id;
        uint32_t assigned = 99u;
        pthread_mutex_lock(&ms.srv.mu);
        for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
            if (ms.srv.sessions[i].in_use && ms.srv.sessions[i].id == rk.session_id) {
                assigned = ms.srv.sessions[i].worker_idx;
                break;
            }
        }
        pthread_mutex_unlock(&ms.srv.mu);
        if (assigned == 0u && t_got >= t_pre) {
            w0_sids[w0_cnt] = rk.session_id;
            w0_tags[w0_cnt] = t_got;
            w0_cnt++;
        }
    }
    EXPECT_V(w0_cnt == 3u, "19g1: collected 3 sessions pinned to worker 0");
    if (w0_cnt != 3u) {
        dijun_vpu_client_close(&c_pool);
        mini_srv6_stop(&ms);
        return;
    }
    uint32_t sid1 = w0_sids[0], sid2 = w0_sids[1], sid3 = w0_sids[2];
    atomic_store(&g_target_tag_b, w0_tags[1]);
    atomic_store(&g_target_tag_c, w0_tags[2]);

    struct vpu_ipc_session_slot *sl2 = NULL;
    struct dijun_vpu_hw_session *hs2 = NULL, *hs3 = NULL;
    pthread_mutex_lock(&ms.srv.mu);
    for (size_t i = 0; i < MAX_VPU_SESSIONS; ++i) {
        if (!ms.srv.sessions[i].in_use) continue;
        if (ms.srv.sessions[i].id == sid2) {
            sl2 = &ms.srv.sessions[i];
            hs2 = ms.srv.sessions[i].hw_sess;
        }
        if (ms.srv.sessions[i].id == sid3) {
            hs3 = ms.srv.sessions[i].hw_sess;
        }
    }
    pthread_mutex_unlock(&ms.srv.mu);
    EXPECT_V(sl2 != NULL && hs2 != NULL && hs3 != NULL, "19g1: resolved s2/s3 slots");
    if (!sl2 || !hs2 || !hs3) {
        dijun_vpu_client_close(&c_pool);
        mini_srv6_stop(&ms);
        return;
    }

    /* Block worker 0 inside s1 PROCESS_FRAME (job 4) */
    reset_decode_gate(1);
    EXPECT_V(trigger_timeout_frame(&c_pool, sid1, 320u, 240u) == -ETIMEDOUT, "19g1: s1 blocked");
    for (int i = 0; i < 100 && atomic_load(&g_decode_entered_cnt) < 1; ++i) sleep_ms_v6(5u);

    /* Queue s2 abandoned PROCESS_FRAME (with dup'd memfds) + abandoned FLUSH on w0->head */
    int infd = make_memfd_v6(4096u);
    int outfd = make_memfd_v6(4096u);
    CHECK_V(infd >= 0 && outfd >= 0, "19g1: memfds");
    struct vpu_work_job j_pf;
    memset(&j_pf, 0, sizeof(j_pf));
    j_pf.kind = VPU_JOB_PROCESS_FRAME;
    j_pf.hw = &ms.srv.hw;
    j_pf.sess = hs2;
    j_pf.proc_req.session_id = sid2;
    j_pf.proc_req.in_bytes_used = 16u;
    j_pf.proc_req.out_capacity = 4096u;
    j_pf.proc_req.width = 320u;
    j_pf.proc_req.height = 240u;
    j_pf.fd0 = infd;
    j_pf.fd1 = outfd;
    EXPECT_V(submit_job_timed(&ms.srv, 0u, &j_pf, 30u) == -ETIMEDOUT,
             "19g1: s2 PROCESS_FRAME queued and abandoned");
    close(infd);
    close(outfd);

    struct vpu_work_job j_fl;
    memset(&j_fl, 0, sizeof(j_fl));
    j_fl.kind = VPU_JOB_FLUSH_SESSION;
    j_fl.hw = &ms.srv.hw;
    j_fl.sess = hs2;
    j_fl.port_mask = 3u;
    j_fl.fd0 = -1;
    j_fl.fd1 = -1;
    EXPECT_V(submit_job_timed(&ms.srv, 0u, &j_fl, 30u) == -ETIMEDOUT,
             "19g1: s2 FLUSH queued and abandoned");

    /* Queue a live (non-abandoned) s3 FLUSH behind s2's abandoned jobs */
    struct flush_thr_arg fa = { .srv = &ms.srv, .sess = hs3, .rc = -1 };
    pthread_t fth;
    CHECK_V(pthread_create(&fth, NULL, flush_worker_thr, &fa) == 0, "19g1: spawn s3 flush");
    struct vpu_affinity_worker *w0 = &ms.srv.workers[0];
    for (int i = 0; i < 100 && count_worker_queue_len(w0) < 3u; ++i) sleep_ms_v6(5u);
    CHECK_V(count_worker_queue_len(w0) == 3u, "19g1: 3 jobs queued in w0->head");

    /* Inject calloc failure and trigger real release_session_slot -> emerg_destroy for s2 */
    g_forbid_destroy_tid = pthread_self();
    atomic_store(&g_forbid_destroy_active, 1);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ms.srv.mu);
    sl2->closing = 1;
    sl2->orphaned = 1;
    sl2->owner_cfd = -1;
    sl2->active_ops = 1u;
    pthread_mutex_unlock(&ms.srv.mu);
    release_session_slot(&ms.srv, sl2);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 0, __ATOMIC_RELEASE);

    pthread_mutex_lock(&w0->q_mu);
    uint32_t ec = w0->emerg_cnt;
    pthread_mutex_unlock(&w0->q_mu);
    EXPECT_V(ec == 1u && count_worker_queue_len(w0) == 3u,
             "19g1: s2 hw_sess staged in emerg_destroy while 3 jobs remain in w0->head");

    reset_decode_gate(0);
    pthread_join(fth, NULL);
    for (int i = 0; i < 150; ++i) {
        pthread_mutex_lock(&ms.srv.mu);
        uint32_t oc = ms.srv.orphan_pending_cnt;
        pthread_mutex_unlock(&ms.srv.mu);
        if (oc == 0u && count_worker_queue_len(w0) == 0u) break;
        sleep_ms_v6(10u);
    }
    atomic_store(&g_forbid_destroy_active, 0);

    EXPECT_V(fa.rc == 0, "19g1: live s3 flush succeeded");
    EXPECT_V(atomic_load(&g_tag_b_decode_calls) == 0,
             "19g1: abandoned s2 PROCESS_FRAME skipped (0 decode calls)");
    /* Note: dijun_vpu_hw_session_destroy() itself invokes vcdec_abort() once during teardown
     * after w0->head drains; verify zero abort happened prior to s3's flush (abandoned FLUSH skipped). */
    int b_aborts = atomic_load(&g_tag_b_abort_calls);
    uint32_t b_abort_seq = atomic_load(&g_tag_b_abort_first_seq);
    uint32_t c_abort_seq = atomic_load(&g_tag_c_abort_seq);
    EXPECT_V(b_aborts <= 1 && (b_aborts == 0 || (c_abort_seq > 0u && b_abort_seq > c_abort_seq)),
             "19g1: abandoned s2 FLUSH skipped (no vcdec_abort before s3 flush)");
    EXPECT_V(atomic_load(&g_tag_b_destroy_calls) == 1,
             "19g1: s2 hw_sess destroyed exactly once");
    EXPECT_V(c_abort_seq > 0u && atomic_load(&g_tag_b_destroy_seq) > c_abort_seq,
             "19g1: w0->head drained strictly before emerg_destroy");
    EXPECT_V(atomic_load(&g_uaf_magic_errors) == 0 &&
             atomic_load(&g_destroy_on_caller_tid) == 0,
             "19g1: zero UAF magic errors and zero caller-thread destroys");
    atomic_store(&g_target_tag_b, 0u);
    atomic_store(&g_target_tag_c, 0u);

    for (uint32_t k = 0u; k < all_cnt; ++k) {
        if (all_sids[k] != sid2) {
            (void)dijun_vpu_client_destroy_session(&c_pool, all_sids[k]);
        }
    }
    dijun_vpu_client_close(&c_pool);
    for (int i = 0; i < 100; ++i) {
        pthread_mutex_lock(&ms.srv.mu);
        uint32_t oc = vpu_count_active_orphans_locked(&ms.srv);
        pthread_mutex_unlock(&ms.srv.mu);
        if (oc == 0u) break;
        sleep_ms_v6(10u);
    }

    /* 19g2: emerg_destroy ring capacity == 2*MAX_VPU_SESSIONS; overflow never destroys on caller */
    EXPECT_V(DIJUN_VPU_EMERG_RING_CAP == (MAX_VPU_SESSIONS + MAX_VPU_SESSIONS),
             "19g2: DIJUN_VPU_EMERG_RING_CAP == 2 * MAX_VPU_SESSIONS");
    struct dijun_vpu_hw_session *hold = NULL;
    struct dijun_vpu_hw_session *extra[DIJUN_VPU_EMERG_RING_CAP + 1u];
    memset(extra, 0, sizeof(extra));
    struct dijun_vpu_create_resp_v2 hresp;
    CHECK_V(dijun_vpu_hw_session_create(&ms.srv.hw, &cr, &hold, &hresp) == 0 && hold != NULL,
            "19g2: create hold");
    for (uint32_t i = 0u; i <= DIJUN_VPU_EMERG_RING_CAP; ++i) {
        CHECK_V(dijun_vpu_hw_session_create(&ms.srv.hw, &cr, &extra[i], &hresp) == 0 &&
                extra[i] != NULL, "19g2: create extra hw_sess");
    }

    int entered_before = atomic_load(&g_decode_entered_cnt);
    reset_decode_gate(1);
    int h_infd = make_memfd_v6(4096u);
    int h_outfd = make_memfd_v6(4096u);
    CHECK_V(h_infd >= 0 && h_outfd >= 0, "19g2: hold memfds");
    struct vpu_work_job j_hold;
    memset(&j_hold, 0, sizeof(j_hold));
    j_hold.kind = VPU_JOB_PROCESS_FRAME;
    j_hold.hw = &ms.srv.hw;
    j_hold.sess = hold;
    j_hold.proc_req.in_bytes_used = 16u;
    j_hold.proc_req.out_capacity = 4096u;
    j_hold.proc_req.width = 320u;
    j_hold.proc_req.height = 240u;
    j_hold.fd0 = h_infd;
    j_hold.fd1 = h_outfd;
    EXPECT_V(submit_job_timed(&ms.srv, 0u, &j_hold, 30u) == -ETIMEDOUT, "19g2: hold blocked");
    close(h_infd);
    close(h_outfd);
    for (int i = 0; i < 100 && atomic_load(&g_decode_entered_cnt) == entered_before; ++i) {
        sleep_ms_v6(5u);
    }

    int rel0 = atomic_load(&g_dec_released);
    atomic_store(&g_destroy_on_caller_tid, 0);
    g_forbid_destroy_tid = pthread_self();
    atomic_store(&g_forbid_destroy_active, 1);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 1, __ATOMIC_RELEASE);
    uint32_t ok_cnt = 0u;
    for (uint32_t i = 0u; i < DIJUN_VPU_EMERG_RING_CAP; ++i) {
        vpu_account_orphan_add(&ms.srv, 1024ULL);
        if (enqueue_destroy_async_ex(&ms.srv, 0u, extra[i], 1, 1024ULL) == 0) {
            ok_cnt++;
        }
    }
    vpu_account_orphan_add(&ms.srv, 1024ULL);
    int ovf_rc = enqueue_destroy_async_ex(&ms.srv, 0u, extra[DIJUN_VPU_EMERG_RING_CAP], 1, 1024ULL);
    __atomic_store_n(&g_vpu_test_fail_async_destroy_alloc, 0, __ATOMIC_RELEASE);

    pthread_mutex_lock(&ms.srv.mu);
    uint32_t oc_full = ms.srv.orphan_pending_cnt;
    uint64_t ob_full = ms.srv.orphan_pending_bytes;
    pthread_mutex_unlock(&ms.srv.mu);
    uint32_t ovf_cnt = __atomic_load_n(&ms.srv.emerg_overflow_cnt, __ATOMIC_ACQUIRE);

    EXPECT_V(ok_cnt == DIJUN_VPU_EMERG_RING_CAP, "19g2: ring accepted full capacity");
    EXPECT_V(ovf_rc == -ENOSPC && ovf_cnt == 1u,
             "19g2: overflow returned -ENOSPC and incremented emerg_overflow_cnt");
    EXPECT_V(atomic_load(&g_dec_released) == rel0 && atomic_load(&g_destroy_on_caller_tid) == 0,
             "19g2: overflow did NOT destroy hw_sess synchronously on caller thread");
    EXPECT_V(oc_full == DIJUN_VPU_EMERG_RING_CAP + 1u &&
             ob_full == (uint64_t)(DIJUN_VPU_EMERG_RING_CAP + 1u) * 1024ULL,
             "19g2: orphan_pending accounting retained on ring overflow");
    EXPECT_V(file_contains_v6(g_diag_log_path, "vpu_emerg_destroy_deferred"),
             "19g2: diag logged vpu_emerg_destroy_deferred");

    /* Unblock worker 0 -> drains DIJUN_VPU_EMERG_RING_CAP entries on worker thread */
    reset_decode_gate(0);
    for (int i = 0; i < 200; ++i) {
        if (atomic_load(&g_dec_released) >= rel0 + (int)DIJUN_VPU_EMERG_RING_CAP) break;
        sleep_ms_v6(10u);
    }
    EXPECT_V(atomic_load(&g_dec_released) == rel0 + (int)DIJUN_VPU_EMERG_RING_CAP &&
             atomic_load(&g_destroy_on_caller_tid) == 0,
             "19g2: all queued ring entries destroyed exclusively on worker thread");

    /* Clean up overflowed entry and hold session via worker 0 so LSan sees 0 leaks */
    EXPECT_V(enqueue_destroy_async_ex(&ms.srv, 0u, extra[DIJUN_VPU_EMERG_RING_CAP], 1, 1024ULL) == 0,
             "19g2: overflowed session drained after ring cleared");
    EXPECT_V(enqueue_destroy_async_ex(&ms.srv, 0u, hold, 0, 0ULL) == 0,
             "19g2: hold session destroyed via worker");
    for (int i = 0; i < 150; ++i) {
        if (atomic_load(&g_dec_released) == rel0 + (int)DIJUN_VPU_EMERG_RING_CAP + 2) break;
        sleep_ms_v6(10u);
    }
    atomic_store(&g_forbid_destroy_active, 0);
    pthread_mutex_lock(&ms.srv.mu);
    uint32_t oc_end = ms.srv.orphan_pending_cnt;
    pthread_mutex_unlock(&ms.srv.mu);
    EXPECT_V(oc_end == 0u, "19g2: orphan_pending_cnt returned to 0 after cleanup");

    mini_srv6_stop(&ms);
    unlink(g_diag_log_path);
    g_diag_log_path[0] = '\0';
}

static void test_p119h_listen_fail_exits_on_detached(const char *base, const char *mi)
{
    /* Run while single-threaded so fork() is safe across Normal/ASan/TSan. */
    setenv("DIJUN_VPU_MEMINFO_PATH", mi, 1);
    setenv("DIJUN_VPU_JOIN_TIMEOUT_MS", "100", 1);

    char sock_dir[104];
    char lock_path[128];
    char sentinel[128];
    char diag1[128];
    char diag2[128];
    snprintf(sock_dir, sizeof(sock_dir), "%s/blk_sock_h", base);
    snprintf(lock_path, sizeof(lock_path), "%s.lock", sock_dir);
    snprintf(sentinel, sizeof(sentinel), "%s/p119h_atexit", base);
    snprintf(diag1, sizeof(diag1), "%s/diag_p119h_1.log", base);
    snprintf(diag2, sizeof(diag2), "%s/diag_p119h_2.log", base);
    (void)mkdir(sock_dir, 0755);
    unlink(lock_path);
    unlink(sentinel);
    unlink(diag1);
    unlink(diag2);

    /* Mode 0: 1 worker wedged in dmabuf_init -> listen_seqpacket fails -> _exit(1) skips atexit */
    /* Mode 1: 0 workers wedged -> listen_seqpacket fails -> return 1 runs atexit (control) */
    for (int mode = 0; mode < 2; ++mode) {
        unlink(sentinel);
        unlink(lock_path);
        const char *dp = (mode == 0) ? diag1 : diag2;
        unlink(dp);
        uint64_t t0 = mono_ms_v6();
        pid_t pid = fork();
        if (pid == 0) {
            snprintf(g_diag_log_path, sizeof(g_diag_log_path), "%s", dp);
            g_diag_mirror_path[0] = '\0';
            snprintf(g_child_atexit_path, sizeof(g_child_atexit_path), "%s", sentinel);
            atexit(child_atexit_marker);
            g_child_main_tid = pthread_self();
            atomic_store(&g_worker_dmabuf_blocked_once, 0);
            struct dijun_vpu_sys_ops sops;
            struct dijun_vpu_hw_ops hops;
            fill_ops_v6(&sops, &hops);
            if (mode == 0) {
                hops.dmabuf_init = v6_dmabuf_init_block_once;
            }
            int rc = vpu_bridge_worker_main_ext(sock_dir, &sops, &hops);
            exit(rc);
        }
        CHECK_V(pid > 0, mode == 0 ? "19h0: fork" : "19h1: fork");
        int st = 0;
        pid_t wr = 0;
        for (int i = 0; i < 300; ++i) {
            wr = waitpid(pid, &st, WNOHANG);
            if (wr == pid) break;
            sleep_ms_v6(10u);
        }
        if (wr != pid) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &st, 0);
        }
        uint64_t dt = mono_ms_v6() - t0;
        EXPECT_V(wr == pid && WIFEXITED(st) && WEXITSTATUS(st) == 1 && dt < 2000ULL,
                 mode == 0 ? "19h0: child exited with status 1 promptly on listen failure"
                           : "19h1: control child returned 1 cleanly on listen failure");
        if (mode == 0) {
            EXPECT_V(access(sentinel, F_OK) != 0,
                     "19h0: _exit(1) bypassed atexit handlers when det_cnt > 0");
            EXPECT_V(file_contains_v6(dp, "worker_fail_exit: listen_seqpacket detached="),
                     "19h0: diag logged worker_fail_exit with detached count");
        } else {
            EXPECT_V(access(sentinel, F_OK) == 0,
                     "19h1: control atexit handler ran when det_cnt == 0");
        }
        int lfd = open(lock_path, O_RDWR | O_CLOEXEC);
        int lock_ok = (lfd >= 0 && flock(lfd, LOCK_EX | LOCK_NB) == 0) ? 1 : 0;
        if (lfd >= 0) close(lfd);
        EXPECT_V(lock_ok == 1, mode == 0 ? "19h0: instance lock released" : "19h1: instance lock released");
        unlink(lock_path);
        unlink(sentinel);
        unlink(dp);
    }
    (void)rmdir(sock_dir);
    unsetenv("DIJUN_VPU_JOIN_TIMEOUT_MS");
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    signal(SIGPIPE, SIG_IGN);
    int fd0 = count_open_fds_v6();

    char mi[128];
    snprintf(mi, sizeof(mi), "%s/meminfo_r6", base);
    if (write_txt_v6(mi,
            "MemTotal: 15988676 kB\nMemAvailable: 12000000 kB\n"
            "CmaTotal: 901120 kB\nCmaFree: 400000 kB\n") != 0) {
        fprintf(stderr, "[R8R6_VPU_FAIL] write meminfo\n");
        return 1;
    }

    test_p119h_listen_fail_exits_on_detached(base, mi);
    test_p119a_orphan_cma_retained(base, mi);
    test_p119bcde_cap_stuck_race_oom(base, mi);
    test_p119f_destroy_bounded_on_stuck_worker(base, mi);
    test_p119g_p0b_emerg_order_and_ring_full(base, mi);

    unsetenv("DIJUN_VPU_MEMINFO_PATH");
    unsetenv("DIJUN_VPU_DEC_BUDGET_MB");
    unsetenv("DIJUN_VPU_MAX_CONCURRENT_DEC");
    unsetenv("DIJUN_VPU_MAX_ORPHANS");
    unsetenv("DIJUN_VPU_JOB_TIMEOUT_MS");
    unsetenv("DIJUN_VPU_DEC_STUCK_TIMEOUT_LIMIT");
    unsetenv("DIJUN_VPU_DEC_QUEUE_WAIT_MS");
    unsetenv("DIJUN_VPU_DEC_IDLE_REAP_MS");
    unsetenv("DIJUN_VPU_JOIN_TIMEOUT_MS");

    int fd1 = count_open_fds_v6();
    int fd_delta = fd1 - fd0;
    EXPECT_V(fd_delta == 0, "fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("TEST_R8R6_VPU_P119 pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
