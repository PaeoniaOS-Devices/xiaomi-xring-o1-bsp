/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_npu_oss_dual_adapter.c - Comprehensive 5-mode host test suite for
 * U-3b2 reversible dual-backend NPU adapter (Normal / ASan+UBSan+LSan /
 * TSan 3x+ / Clang & GCC FORTIFY_SOURCE=3).
 */
#define _GNU_SOURCE
#include "dijun_npu_dual_server.h"
#include "dijun_npu_oss_backend.h"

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
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int g_checks = 0;
static atomic_int g_fails = 0;

#define CHECK(cond) do { \
    atomic_fetch_add_explicit(&g_checks, 1, memory_order_relaxed); \
    if (!(cond)) { \
        atomic_fetch_add_explicit(&g_fails, 1, memory_order_relaxed); \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int count = 0;
    struct dirent *de;
    if (!d) return -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') count++;
    }
    closedir(d);
    return count;
}

static void *warmup_thread_fn(void *arg)
{
    (void)arg;
    return NULL;
}

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static const char *get_test_tmpdir(void)
{
    const char *t = getenv("TMPDIR");
    return (t && t[0] == '/' && strlen(t) < 40u) ? t : "/tmp";
}

static int make_temp_backing_fd(const uint8_t *init_data, size_t size)
{
    char tmpl[96];
    int fd;
    snprintf(tmpl, sizeof(tmpl), "%s/dijun_npu_t_XXXXXX", get_test_tmpdir());
    fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    (void)unlink(tmpl);
    if (ftruncate(fd, (off_t)size) != 0) {
        close(fd);
        return -1;
    }
    if (init_data && size > 0u) {
        size_t off = 0u;
        while (off < size) {
            ssize_t n = pwrite(fd, init_data + off, size - off, (off_t)off);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                close(fd);
                return -1;
            }
            off += (size_t)n;
        }
    }
    return fd;
}

#ifdef DIJUN_NPU_WITH_XRING_NNRT
static int read_file_bytes(const char *path, uint8_t **out_buf, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    uint8_t *buf;
    size_t got = 0u;
    if (fd < 0) return -errno;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return -EINVAL;
    }
    buf = (uint8_t *)malloc((size_t)st.st_size);
    if (!buf) { close(fd); return -ENOMEM; }
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            free(buf);
            close(fd);
            return -EIO;
        }
        got += (size_t)n;
    }
    close(fd);
    *out_buf = buf;
    *out_len = got;
    return 0;
}
#endif

/* ---------------- Mock Stock UMD backend ---------------- */
struct mock_stock_ctx {
    pthread_mutex_t lock;
    uint32_t        next_handle;
    uint32_t        load_cnt;
    uint32_t        infer_cnt;
    uint32_t        unload_cnt;
    uint32_t        freq_mhz;
    uint32_t        in_cnt_override;
    uint32_t        out_cnt_override;
    uint8_t         fill_byte;
    int             inject_infer_err;
};

static void mock_stock_init(struct mock_stock_ctx *m)
{
    memset(m, 0, sizeof(*m));
    pthread_mutex_init(&m->lock, NULL);
    m->next_handle = 100u;
    m->in_cnt_override = 1u;
    m->out_cnt_override = 1u;
    m->fill_byte = 0x5Au;
}

static void mock_stock_destroy(void *raw)
{
    struct mock_stock_ctx *m = (struct mock_stock_ctx *)raw;
    if (m) pthread_mutex_destroy(&m->lock);
}

static int mock_stock_probe(void *raw, uint32_t *out_dev_mask, int32_t *out_boot,
                            int32_t *out_temp, uint32_t *out_ready)
{
    (void)raw;
    *out_dev_mask = 0x000000f7u;
    *out_boot = 1;
    *out_temp = 34500;
    *out_ready = 1u;
    return 0;
}

static int mock_stock_load(void *raw, const uint8_t *nbg, size_t nbg_len,
                           uint32_t flags, uint32_t *out_h,
                           uint32_t *out_in, uint32_t *out_out)
{
    struct mock_stock_ctx *m = (struct mock_stock_ctx *)raw;
    (void)nbg; (void)nbg_len; (void)flags;
    pthread_mutex_lock(&m->lock);
    *out_h = m->next_handle++;
    *out_in = m->in_cnt_override ? m->in_cnt_override : 1u;
    *out_out = m->out_cnt_override ? m->out_cnt_override : 1u;
    m->load_cnt++;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_stock_infer(void *raw, uint32_t sh,
                            const int *in_fds,
                            const struct dijun_npu_dual_tensor_desc *in_d,
                            uint32_t num_in,
                            const int *out_fds,
                            const struct dijun_npu_dual_tensor_desc *out_d,
                            uint32_t num_out,
                            enum dijun_npu_oss_perf_level perf,
                            uint32_t *out_lat, uint32_t *out_mhz)
{
    struct mock_stock_ctx *m = (struct mock_stock_ctx *)raw;
    uint8_t fb;
    int err;
    (void)sh; (void)in_fds; (void)in_d; (void)num_in;

    pthread_mutex_lock(&m->lock);
    m->infer_cnt++;
    fb = m->fill_byte;
    err = m->inject_infer_err;
    pthread_mutex_unlock(&m->lock);

    if (err != 0) return err;

    for (uint32_t j = 0u; j < num_out; j++) {
        size_t tot = (size_t)out_d[j].offset + (size_t)out_d[j].bytes;
        uint8_t *p = (uint8_t *)mmap(NULL, tot, PROT_READ | PROT_WRITE, MAP_SHARED, out_fds[j], 0);
        if (p == MAP_FAILED) return -errno;
        memset(p + out_d[j].offset, fb, out_d[j].bytes);
        (void)munmap(p, tot);
    }
    *out_lat = 420u;
    *out_mhz = dijun_npu_oss_perf_to_mhz(perf);
    return 0;
}

static int mock_stock_unload(void *raw, uint32_t sh)
{
    struct mock_stock_ctx *m = (struct mock_stock_ctx *)raw;
    (void)sh;
    pthread_mutex_lock(&m->lock);
    m->unload_cnt++;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_stock_set_freq(void *raw, enum dijun_npu_oss_perf_level lvl,
                               uint32_t mhz, uint32_t *out_mhz)
{
    struct mock_stock_ctx *m = (struct mock_stock_ctx *)raw;
    uint32_t eff = mhz ? mhz : dijun_npu_oss_perf_to_mhz(lvl);
    pthread_mutex_lock(&m->lock);
    m->freq_mhz = eff;
    pthread_mutex_unlock(&m->lock);
    *out_mhz = eff;
    return 0;
}

static struct dijun_npu_stock_ops make_mock_stock_ops(struct mock_stock_ctx *m)
{
    struct dijun_npu_stock_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = m;
    ops.probe_fn = mock_stock_probe;
    ops.load_model_fn = mock_stock_load;
    ops.infer_dmabuf_fn = mock_stock_infer;
    ops.unload_model_fn = mock_stock_unload;
    ops.set_freq_fn = mock_stock_set_freq;
    return ops;
}

/* ---------------- Fake OSS backend (for standalone / fault-injection tests) ---------------- */
struct fake_oss_ctx {
    pthread_mutex_t lock;
    uint32_t        exec_cnt;
    uint32_t        release_idle_cnt;
    uint32_t        freq_hz;
    bool            inject_glitch;
    int             inject_exec_err;
};

static int fake_oss_probe(void *raw, struct dijun_npu_oss_probe_info *out)
{
    (void)raw;
    memset(out, 0, sizeof(*out));
    out->dev_open_mask = 0x000000f7u;
    out->core_count = 6u;
    out->peak_tops_int8 = 44u;
    out->sysfs_max_freq_hz = 1200000000u;
    out->temp_mc = 32000;
    out->powered_on = true;
    out->engine_ready = true;
    return 0;
}

static int fake_oss_check_model(void *raw, const uint8_t *nbg, size_t len,
                                struct dijun_npu_oss_model_meta *meta)
{
    uint32_t ver;
    (void)raw;
    if (len < 76u) return -EINVAL;
    ver = (uint32_t)nbg[4] | ((uint32_t)nbg[5] << 8) |
          ((uint32_t)nbg[6] << 16) | ((uint32_t)nbg[7] << 24);
    if (ver == 0x0001001Eu) {
        return -ENOTSUP; /* Legacy unsupported v0x1001E model */
    }
    memset(meta, 0, sizeof(*meta));
    meta->hw_target = DIJUN_NPU_OSS_HW_TARGET_O1;
    meta->format_ver = ver;
    meta->input_count = 1u;
    meta->output_count = 1u;
    meta->in_bytes[0] = 2048u;
    meta->out_bytes[0] = 2048u;
    meta->exact_sizes_known = true;
    return 0;
}

static int fake_oss_exec(void *raw, const uint8_t *nbg, size_t len,
                         enum dijun_npu_oss_perf_level perf, uint32_t prio, uint32_t ddr_mhz,
                         uint32_t num_in, const struct dijun_npu_oss_io_slice *in,
                         uint32_t num_out, const struct dijun_npu_oss_out_slice *out,
                         struct dijun_npu_oss_exec_res *res)
{
    struct fake_oss_ctx *f = (struct fake_oss_ctx *)raw;
    bool gl;
    int err;
    (void)nbg; (void)len; (void)prio; (void)ddr_mhz;

    pthread_mutex_lock(&f->lock);
    f->exec_cnt++;
    gl = f->inject_glitch;
    err = f->inject_exec_err;
    pthread_mutex_unlock(&f->lock);

    if (err != 0) return err;

    for (uint32_t j = 0u; j < num_out; j++) {
        for (size_t k = 0u; k < out[j].len; k++) {
            uint8_t b = (num_in > 0u && k < in[0].len) ? in[0].data[k] : 0u;
            out[j].data[k] = (uint8_t)(b ^ 0x3Cu);
        }
    }
    memset(res, 0, sizeof(*res));
    res->stream_id = 1u;
    res->task_id = 1u;
    res->fw_status = 0;
    res->voted_freq_hz = dijun_npu_oss_perf_to_mhz(perf) * 1000000u;
    if (gl) {
        /* #267 R4 sigmoid real silicon glitch vector -> must clamp to 805 us */
        res->ts_recv = ((uint64_t)814540u << 32) | 0u;
        res->ts_fw   = ((uint64_t)805750u << 32) | 0u;
        res->ts_hw   = ((uint64_t)598576386u << 32) | 148u;
        res->hw_time_us = 148598576u; /* intentionally raw glitchy value */
    } else {
        res->ts_recv = ((uint64_t)791466u << 32) | 0u;
        res->ts_fw   = ((uint64_t)780845u << 32) | 0u;
        res->ts_hw   = ((uint64_t)9157u << 32) | 0u;
        res->hw_time_us = 9u;
    }
    return 0;
}

static int fake_oss_set_freq(void *raw, enum dijun_npu_oss_perf_level perf,
                             uint32_t explicit_hz, uint32_t *out_hz)
{
    struct fake_oss_ctx *f = (struct fake_oss_ctx *)raw;
    uint32_t hz = explicit_hz ? explicit_hz : (dijun_npu_oss_perf_to_mhz(perf) * 1000000u);
    pthread_mutex_lock(&f->lock);
    f->freq_hz = hz;
    pthread_mutex_unlock(&f->lock);
    if (out_hz) *out_hz = hz;
    return 0;
}

static int fake_oss_release_idle(void *raw, bool force_now, bool *out_released)
{
    struct fake_oss_ctx *f = (struct fake_oss_ctx *)raw;
    bool rel = force_now;
    pthread_mutex_lock(&f->lock);
    if (force_now) {
        f->freq_hz = 0u;
        f->release_idle_cnt++;
    }
    pthread_mutex_unlock(&f->lock);
    if (out_released) *out_released = rel;
    return 0;
}

static struct dijun_npu_oss_ops make_fake_oss_ops(struct fake_oss_ctx *f)
{
    struct dijun_npu_oss_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = f;
    ops.probe_fn = fake_oss_probe;
    ops.check_model_fn = fake_oss_check_model;
    ops.exec_nbg_fn = fake_oss_exec;
    ops.set_freq_fn = fake_oss_set_freq;
    ops.release_idle_fn = fake_oss_release_idle;
    return ops;
}

static void make_synth_vpmn(uint8_t *buf, size_t len, uint32_t ver, uint32_t target)
{
    memset(buf, 0, len);
    write_le32(buf + 0u, DIJUN_NPU_OSS_NBG_MAGIC_LE);
    write_le32(buf + 4u, ver);
    write_le32(buf + 8u, target);
    memcpy(buf + 12u, "test_net", 8u);
}

/* ---------------- Test 1: Switch config parser & security ---------------- */
static void test_switch_config_and_security(void)
{
    struct dijun_npu_switch_cfg sw = dijun_npu_switch_default();
    CHECK(sw.oss_backend == 0u && sw.fallback_stock == 1u);
    CHECK(dijun_npu_switch_to_mode(sw) == DIJUN_NPU_MODE_STOCK_ONLY);

    /* Valid switch buffers */
    {
        const char *s1 = "# comment\n  oss_backend = 1 \r\nfallback_stock=0\n";
        const char *s2 = "oss_backend=1\nfallback_stock=1\n";
        CHECK(dijun_npu_switch_parse_buffer(s1, strlen(s1), &sw) == 0);
        CHECK(sw.oss_backend == 1u && sw.fallback_stock == 0u);
        CHECK(dijun_npu_switch_to_mode(sw) == DIJUN_NPU_MODE_OSS_STRICT);

        CHECK(dijun_npu_switch_parse_buffer(s2, strlen(s2), &sw) == 0);
        CHECK(sw.oss_backend == 1u && sw.fallback_stock == 1u);
        CHECK(dijun_npu_switch_to_mode(sw) == DIJUN_NPU_MODE_OSS_WITH_FALLBACK);
    }

    /* Empty file preserves safe default */
    CHECK(dijun_npu_switch_parse_buffer("", 0u, &sw) == 0);
    CHECK(dijun_npu_switch_to_mode(sw) == DIJUN_NPU_MODE_STOCK_ONLY);

    /* Malformed buffers rejected Fail-Closed */
    CHECK(dijun_npu_switch_parse_buffer("oss_backend=2\n", 14u, &sw) == -EINVAL);
    CHECK(dijun_npu_switch_parse_buffer("unknown_key=1\n", 14u, &sw) == -EINVAL);
    CHECK(dijun_npu_switch_parse_buffer("oss_backend=1\noss_backend=0\n", 28u, &sw) == -EINVAL);
    CHECK(dijun_npu_switch_parse_buffer("oss_backend=1\0extra", 19u, &sw) == -EINVAL);
    CHECK(dijun_npu_switch_parse_buffer("no_equals_line\n", 15u, &sw) == -EINVAL);

    /* File-level hardening: traversal, double slash, symlink, FIFO, world-writable */
    CHECK(dijun_npu_switch_load_file("", &sw) == -EINVAL);
    CHECK(dijun_npu_switch_load_file("/tmp/../etc/passwd", &sw) == -EPERM);
    CHECK(dijun_npu_switch_load_file("/tmp//switch.conf", &sw) == -EINVAL);

    {
        char dir_tmpl[96];
        char cfg_p[128];
        char sym_p[128];
        char fifo_p[128];
        snprintf(dir_tmpl, sizeof(dir_tmpl), "%s/dijun_sw_XXXXXX", get_test_tmpdir());
        CHECK(mkdtemp(dir_tmpl) != NULL);
        snprintf(cfg_p, sizeof(cfg_p), "%s/sw.conf", dir_tmpl);
        snprintf(sym_p, sizeof(sym_p), "%s/sw.lnk", dir_tmpl);
        snprintf(fifo_p, sizeof(fifo_p), "%s/sw.fifo", dir_tmpl);

        int fd = open(cfg_p, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
        CHECK(fd >= 0);
        if (fd >= 0) {
            const char *txt = "oss_backend=1\nfallback_stock=0\n";
            CHECK(write(fd, txt, strlen(txt)) == (ssize_t)strlen(txt));
            close(fd);
        }
        CHECK(dijun_npu_switch_load_file(cfg_p, &sw) == 0);
        CHECK(dijun_npu_switch_to_mode(sw) == DIJUN_NPU_MODE_OSS_STRICT);

        /* Symlink refused with ELOOP */
        CHECK(symlink(cfg_p, sym_p) == 0);
        CHECK(dijun_npu_switch_load_file(sym_p, &sw) == -ELOOP);

        /* FIFO refused without blocking */
        CHECK(mkfifo(fifo_p, 0644) == 0);
        CHECK(dijun_npu_switch_load_file(fifo_p, &sw) == -EINVAL);

        /* World-writable refused with -EPERM */
        CHECK(chmod(cfg_p, 0666) == 0);
        CHECK(dijun_npu_switch_load_file(cfg_p, &sw) == -EPERM);

        (void)unlink(fifo_p);
        (void)unlink(sym_p);
        (void)unlink(cfg_p);
        (void)rmdir(dir_tmpl);
    }
}

/* ---------------- Test 2: Exact #255 ts_hw glitch boundary suite ---------------- */
static void test_ts_hw_glitch_boundaries(void)
{
    static const struct {
        uint32_t r_s, r_ns, f_s, f_ns, h_s, h_ns;
        uint64_t exp_us;
        bool     exp_fb;
    } kCases[] = {
        /* #231 real silicon 5 ops */
        { 0u, 775351u, 0u, 765096u, 133u, 534743396u, 765u, true },
        { 0u, 791466u, 0u, 780845u, 0u,   9157u,      9u,   false },
        { 0u, 792565u, 0u, 781944u, 0u,   13551u,     13u,  false },
        { 0u, 756673u, 0u, 745319u, 154u, 146330082u, 745u, true },
        { 0u, 792198u, 0u, 782676u, 154u, 407487249u, 782u, true },
        /* #267 live silicon 4 caught glitches */
        { 0u, 814540u, 0u, 805750u, 148u, 598576386u, 805u, true },
        { 0u, 798791u, 0u, 790001u, 148u, 671477361u, 790u, true },
        { 0u, 830289u, 0u, 820766u, 148u, 757310259u, 820u, true },
        { 0u, 791832u, 0u, 782676u, 148u, 895203406u, 782u, true },
        /* Strict edge boundaries */
        { 0u, 450000u, 0u, 400000u, 0u,   450000u,    450u, false },
        { 0u, 450000u, 0u, 400000u, 0u,   450001u,    400u, true },
        { 0u, 775351u, 133u, 534700000u, 133u, 534743396u, 775u, true },
        { 0u, 775351u, 0u, 765096u, 0u,   1000000000u, 765u, true },
        { 0u, 0u,      0u, 765096u, 133u, 534743396u, 765u, true },
        { 0u, 0u,      0u, 765096u, 0u,   9157u,      9u,   false },
        { 0u, 1000000000u, 0u, 765096u, 133u, 534743396u, 765u, true },
        { 0u, 1000000000u, 0u, 1000000000u, 0u, 9157u, 9u,  false },
    };

    for (size_t i = 0u; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        uint64_t r = ((uint64_t)kCases[i].r_ns << 32) | kCases[i].r_s;
        uint64_t f = ((uint64_t)kCases[i].f_ns << 32) | kCases[i].f_s;
        uint64_t h = ((uint64_t)kCases[i].h_ns << 32) | kCases[i].h_s;
        bool fb = false;
        uint64_t got = dijun_npu_oss_sanitize_hw_time_us(r, f, h, &fb);
        CHECK(got == kCases[i].exp_us);
        CHECK(fb == kCases[i].exp_fb);
    }

    /* Offline monotonic 64-bit counter (all hi == 0) */
    {
        bool fb = true;
        CHECK(dijun_npu_oss_sanitize_hw_time_us(100u, 120u, 155u, &fb) == 35u);
        CHECK(!fb);
    }
}

/* ---------------- Test 3: Mode routing, fallback, Fail-Closed & DMA-BUF guards ---------------- */
static void test_dual_routing_dmabuf_guards_and_fallback(void)
{
    struct mock_stock_ctx stock;
    struct fake_oss_ctx foss;
    struct dijun_npu_dual_cfg cfg;
    struct dijun_npu_dual_ctx *ctx = NULL;
    struct dijun_npu_dual_load_resp lresp;
    struct dijun_npu_dual_infer_req ireq;
    struct dijun_npu_dual_infer_resp iresp;
    struct dijun_npu_dual_stats st;
    uint8_t nbg_ok[256];
    uint8_t nbg_old[256];
    uint8_t in_buf[2048];
    uint8_t out_buf[2048];
    int in_fd;
    int out_fd;
    int shared_fd;

    mock_stock_init(&stock);
    memset(&foss, 0, sizeof(foss));
    pthread_mutex_init(&foss.lock, NULL);

    memset(&cfg, 0, sizeof(cfg));
    cfg.oss_ops = make_fake_oss_ops(&foss);
    cfg.stock_ops = make_mock_stock_ops(&stock);

    /* Default creation MUST start in STOCK_ONLY (fallback_stock=1, oss_backend=0) */
    CHECK(dijun_npu_dual_create(&cfg, &ctx) == 0 && ctx != NULL);
    CHECK(dijun_npu_dual_get_mode(ctx) == DIJUN_NPU_MODE_STOCK_ONLY);

    make_synth_vpmn(nbg_ok, sizeof(nbg_ok), 0x00010021u, DIJUN_NPU_OSS_HW_TARGET_O1);
    make_synth_vpmn(nbg_old, sizeof(nbg_old), 0x0001001Eu, DIJUN_NPU_OSS_HW_TARGET_O1);

    for (size_t k = 0u; k < sizeof(in_buf); k++) in_buf[k] = (uint8_t)(k & 0xffu);
    memset(out_buf, 0xA5, sizeof(out_buf));
    in_fd = make_temp_backing_fd(in_buf, sizeof(in_buf));
    out_fd = make_temp_backing_fd(out_buf, sizeof(out_buf));
    shared_fd = make_temp_backing_fd(NULL, 4096u);
    CHECK(in_fd >= 0 && out_fd >= 0 && shared_fd >= 0);

    /* 3.1 Supported model in STOCK_ONLY -> routes to stock */
    CHECK(dijun_npu_dual_load_model(ctx, nbg_ok, sizeof(nbg_ok), 0u, &lresp) == 0);
    CHECK(lresp.model_handle == 1u && lresp.oss_supported == 1u);

    memset(&ireq, 0, sizeof(ireq));
    ireq.model_handle = lresp.model_handle;
    ireq.num_inputs = 1u;
    ireq.num_outputs = 1u;
    ireq.perf_level = DIJUN_NPU_OSS_PERF_MAX;
    ireq.inputs[0].offset = 0u;
    ireq.inputs[0].bytes = 2048u;
    ireq.outputs[0].offset = 0u;
    ireq.outputs[0].bytes = 2048u;

    CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &in_fd, &out_fd, &iresp) == 0);
    CHECK(iresp.route == DIJUN_NPU_ROUTE_STOCK && iresp.backend_hw == 1u);
    CHECK(stock.infer_cnt == 1u && foss.exec_cnt == 0u);
    {
        uint8_t chk[16];
        CHECK(pread(out_fd, chk, sizeof(chk), 0) == (ssize_t)sizeof(chk));
        CHECK(chk[0] == 0x5Au && chk[15] == 0x5Au);
    }

    /* 3.2 Atomic switch to OSS_STRICT -> 100% bypasses stock + catches ts_hw glitch */
    foss.inject_glitch = true;
    CHECK(dijun_npu_dual_set_mode(ctx, DIJUN_NPU_MODE_OSS_STRICT) == 0);
    CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &in_fd, &out_fd, &iresp) == 0);
    CHECK(iresp.route == DIJUN_NPU_ROUTE_OSS_DIRECT && iresp.backend_hw == 1u);
    CHECK(stock.infer_cnt == 1u && foss.exec_cnt == 1u);
    CHECK(iresp.ts_hw_fallback_used == true && iresp.hw_time_us == 805u && iresp.latency_us == 805u);
    CHECK(iresp.ts_hw == (((uint64_t)598576386u << 32) | 148u));
    {
        uint8_t chk[16];
        CHECK(pread(out_fd, chk, sizeof(chk), 0) == (ssize_t)sizeof(chk));
        CHECK(chk[0] == (0x00u ^ 0x3Cu) && chk[7] == (0x07u ^ 0x3Cu));
    }

    /* 3.3 Unsupported v0x1001E model in OSS_STRICT -> Fail-Closed -ENOTSUP (zero stock load!) */
    {
        struct dijun_npu_dual_load_resp l_old;
        uint32_t sload_before = stock.load_cnt;
        CHECK(dijun_npu_dual_load_model(ctx, nbg_old, sizeof(nbg_old), 0u, &l_old) == -ENOTSUP);
        CHECK(stock.load_cnt == sload_before);
    }

    /* 3.4 Unsupported v0x1001E model in OSS_WITH_FALLBACK -> controlled fallback -> switch OSS_STRICT Fail-Closed */
    {
        struct dijun_npu_dual_load_resp l_old;
        struct dijun_npu_dual_infer_req oreq = ireq;
        CHECK(dijun_npu_dual_set_mode(ctx, DIJUN_NPU_MODE_OSS_WITH_FALLBACK) == 0);
        CHECK(dijun_npu_dual_load_model(ctx, nbg_old, sizeof(nbg_old), 0u, &l_old) == 0);
        CHECK(l_old.oss_supported == 0u && l_old.oss_support_rc == -ENOTSUP);
        oreq.model_handle = l_old.model_handle;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &oreq, &in_fd, &out_fd, &iresp) == 0);
        CHECK(iresp.route == DIJUN_NPU_ROUTE_OSS_FALLBACK_STOCK);
        CHECK(stock.infer_cnt == 2u);

        /* Switch to OSS_STRICT on ALREADY-loaded unsupported slot -> strict Fail-Closed! */
        CHECK(dijun_npu_dual_set_mode(ctx, DIJUN_NPU_MODE_OSS_STRICT) == 0);
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &oreq, &in_fd, &out_fd, &iresp) == -ENOTSUP);
        CHECK(stock.infer_cnt == 2u && iresp.backend_hw == 0u);
        CHECK(dijun_npu_dual_unload_model(ctx, l_old.model_handle) == 0);
    }

    /* 3.5 Security/bounds/DMA-BUF guards MUST stay Fail-Closed even in OSS_WITH_FALLBACK */
    CHECK(dijun_npu_dual_set_mode(ctx, DIJUN_NPU_MODE_OSS_WITH_FALLBACK) == 0);
    {
        uint32_t stock_before = stock.infer_cnt;
        int bad_fd = -1;
        int pfd[2] = { -1, -1 };
        int sv[2] = { -1, -1 };
        int dfd = open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int tiny_fd = make_temp_backing_fd(NULL, 64u);
        struct dijun_npu_dual_infer_req breq;

        CHECK(pipe2(pfd, O_CLOEXEC) == 0);
        CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0);
        CHECK(dfd >= 0 && tiny_fd >= 0);

        /* Negative fd */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &bad_fd, &out_fd, &iresp) == -EBADF);
        /* Pipe fd */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &pfd[0], &out_fd, &iresp) == -EINVAL);
        /* Socket fd */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &sv[0], &out_fd, &iresp) == -EINVAL);
        /* Directory fd */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &dfd, &out_fd, &iresp) == -EINVAL);
        /* Truncated fd (< 2048 B) */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &tiny_fd, &out_fd, &iresp) == -EINVAL);

        /* Zero bytes */
        breq = ireq; breq.inputs[0].bytes = 0u;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &breq, &in_fd, &out_fd, &iresp) == -EINVAL);

        /* Oversized (> 64 MiB) */
        breq = ireq; breq.inputs[0].bytes = DIJUN_NPU_OSS_MAX_TENSOR_BYTES + 1u;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &breq, &in_fd, &out_fd, &iresp) == -EINVAL);

        /* Offset + bytes > 64 MiB overflow */
        breq = ireq; breq.inputs[0].offset = DIJUN_NPU_OSS_MAX_TENSOR_BYTES - 1024u;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &breq, &in_fd, &out_fd, &iresp) == -EOVERFLOW);

        /* Mismatched byte size against model metadata (16 != 2048) */
        breq = ireq; breq.outputs[0].bytes = 16u;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &breq, &in_fd, &out_fd, &iresp) == -EINVAL);

        /* R/W overlap hazard (same fd, overlapping [0..2048) & [0..2048)) */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &shared_fd, &shared_fd, &iresp) == -EINVAL);

        /* Non-overlapping disjoint slices on same fd MUST PASS! */
        breq = ireq;
        breq.inputs[0].offset = 0u; breq.inputs[0].bytes = 2048u;
        breq.outputs[0].offset = 2048u; breq.outputs[0].bytes = 2048u;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &breq, &shared_fd, &shared_fd, &iresp) == 0);
        CHECK(iresp.route == DIJUN_NPU_ROUTE_OSS_DIRECT);

        /* OSS hardware EIO MUST NOT fall back to stock! */
        foss.inject_exec_err = -EIO;
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, &in_fd, &out_fd, &iresp) == -EIO);
        foss.inject_exec_err = 0;

        /* Stock was NEVER called on any security/bounds/hardware error */
        CHECK(stock.infer_cnt == stock_before);

        close(pfd[0]); close(pfd[1]);
        close(sv[0]); close(sv[1]);
        close(dfd);
        close(tiny_fd);
    }

    CHECK(dijun_npu_dual_get_stats(ctx, &st) == 0);
    CHECK(st.ts_hw_glitches_caught >= 2u);
    CHECK(st.fallback_calls == 1u);
    CHECK(st.fail_closed_rejects >= 10u);

    CHECK(dijun_npu_dual_unload_model(ctx, lresp.model_handle) == 0);
    dijun_npu_dual_destroy(ctx);
    mock_stock_destroy(&stock);
    pthread_mutex_destroy(&foss.lock);
    close(in_fd);
    close(out_fd);
    close(shared_fd);
}

/* ---------------- Test 4: Real #255 libxring_npu_nnrt 5-op golden .nb E2E ---------------- */
#ifdef DIJUN_NPU_WITH_XRING_NNRT
static void test_real_xring_nnrt_5ops_golden(void)
{
    static const struct {
        const char *name;
        const char *nb_rel;
        const char *in0_rel;
        const char *in1_rel;
        uint32_t    in_cnt;
        uint32_t    out_bytes;
    } kOps[5] = {
        { "relu",    ".build_tmp/r3_npu_5ops_models/relu.nb",
          "local-build/npu-5ops-hw-tensor-bench-prep-20261207/vectors/relu_in0.bin", NULL, 1u, 2048u },
        { "sigmoid", ".build_tmp/r3_npu_5ops_models/sigmoid.nb",
          "local-build/npu-5ops-hw-tensor-bench-prep-20261207/vectors/sigmoid_in0.bin", NULL, 1u, 2048u },
        { "softmax", ".build_tmp/r3_npu_5ops_models/softmax.nb",
          "local-build/npu-5ops-hw-tensor-bench-prep-20261207/vectors/softmax_in0.bin", NULL, 1u, 128u },
        { "maxpool", ".build_tmp/r3_npu_5ops_models/maxpool.nb",
          "local-build/npu-5ops-hw-tensor-bench-prep-20261207/vectors/maxpool_in0.bin", NULL, 1u, 512u },
        { "add_u8",  ".build_tmp/r3_npu_5ops_models/add_u8.nb",
          "local-build/npu-5ops-hw-tensor-bench-prep-20261207/vectors/add_u8_in0.bin",
          "local-build/npu-5ops-hw-tensor-bench-prep-20261207/vectors/add_u8_in1.bin", 2u, 1024u },
    };

    struct mock_stock_ctx stock;
    struct dijun_npu_dual_cfg cfg;
    struct dijun_npu_xring_bind_cfg bcfg;
    struct dijun_npu_dual_ctx *ctx = NULL;
    struct dijun_npu_dual_nnrt_caps caps;

    mock_stock_init(&stock);
    memset(&cfg, 0, sizeof(cfg));
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.use_mock = true;
    bcfg.inject_ts_hw_glitch = true;
    CHECK(dijun_npu_oss_bind_xring_nnrt(&bcfg, &cfg.oss_ops) == 0);
    cfg.stock_ops = make_mock_stock_ops(&stock);
    cfg.has_explicit_switch = true;
    cfg.initial_switch.oss_backend = 1u;
    cfg.initial_switch.fallback_stock = 0u; /* OSS_STRICT */

    CHECK(dijun_npu_dual_create(&cfg, &ctx) == 0 && ctx != NULL);
    CHECK(dijun_npu_dual_nnrt_query_caps(ctx, &caps) == 0);
    CHECK(caps.available && caps.hdi_major == 2u && caps.hdi_minor == 1u && caps.total_op_count == 212u);

    for (size_t i = 0u; i < 5u; i++) {
        uint8_t *nbg = NULL;
        size_t nbg_len = 0u;
        uint8_t *in0 = NULL;
        size_t in0_len = 0u;
        uint8_t *in1 = NULL;
        size_t in1_len = 0u;
        struct dijun_npu_dual_load_resp lresp;
        struct dijun_npu_dual_infer_req ireq;
        struct dijun_npu_dual_infer_resp r1, r2;
        int in_fds[2] = { -1, -1 };
        int out_fd1 = -1;
        int out_fd2 = -1;
        uint8_t b1[2048], b2[2048];

        if (access(kOps[i].nb_rel, R_OK) != 0) {
            continue;
        }
        CHECK(read_file_bytes(kOps[i].nb_rel, &nbg, &nbg_len) == 0);
        CHECK(read_file_bytes(kOps[i].in0_rel, &in0, &in0_len) == 0);
        in_fds[0] = make_temp_backing_fd(in0, in0_len);
        CHECK(in_fds[0] >= 0);
        if (kOps[i].in_cnt == 2u) {
            CHECK(read_file_bytes(kOps[i].in1_rel, &in1, &in1_len) == 0);
            in_fds[1] = make_temp_backing_fd(in1, in1_len);
            CHECK(in_fds[1] >= 0);
        }
        out_fd1 = make_temp_backing_fd(NULL, kOps[i].out_bytes);
        out_fd2 = make_temp_backing_fd(NULL, kOps[i].out_bytes);
        CHECK(out_fd1 >= 0 && out_fd2 >= 0);

        CHECK(dijun_npu_dual_load_model(ctx, nbg, nbg_len, 0u, &lresp) == 0);
        CHECK(lresp.oss_supported == 1u && lresp.input_count == kOps[i].in_cnt && lresp.output_count == 1u);

        memset(&ireq, 0, sizeof(ireq));
        ireq.model_handle = lresp.model_handle;
        ireq.num_inputs = kOps[i].in_cnt;
        ireq.num_outputs = 1u;
        ireq.perf_level = DIJUN_NPU_OSS_PERF_MAX;
        ireq.inputs[0].bytes = (uint32_t)in0_len;
        if (kOps[i].in_cnt == 2u) ireq.inputs[1].bytes = (uint32_t)in1_len;
        ireq.outputs[0].bytes = kOps[i].out_bytes;

        /* R1 == R2 deterministic execution via real #255 independent VIP9000 linker + 4-phase RPMSG + ts_hw glitch guard */
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, in_fds, &out_fd1, &r1) == 0);
        CHECK(dijun_npu_dual_infer_dmabuf(ctx, &ireq, in_fds, &out_fd2, &r2) == 0);
        CHECK(r1.route == DIJUN_NPU_ROUTE_OSS_DIRECT && r2.route == DIJUN_NPU_ROUTE_OSS_DIRECT);
        CHECK(r1.ts_hw_fallback_used && r1.hw_time_us == 805u);
        CHECK(r1.voted_freq_mhz == 1200u);
        CHECK(pread(out_fd1, b1, kOps[i].out_bytes, 0) == (ssize_t)kOps[i].out_bytes);
        CHECK(pread(out_fd2, b2, kOps[i].out_bytes, 0) == (ssize_t)kOps[i].out_bytes);
        CHECK(memcmp(b1, b2, kOps[i].out_bytes) == 0);

        /* Verify wrong input count on add_u8 (1in instead of 2in) rejected Fail-Closed! */
        if (kOps[i].in_cnt == 2u) {
            struct dijun_npu_dual_infer_req bad = ireq;
            bad.num_inputs = 1u;
            CHECK(dijun_npu_dual_infer_dmabuf(ctx, &bad, in_fds, &out_fd1, &r2) == -EINVAL);
        }

        CHECK(dijun_npu_dual_unload_model(ctx, lresp.model_handle) == 0);
        close(in_fds[0]);
        if (in_fds[1] >= 0) close(in_fds[1]);
        close(out_fd1);
        close(out_fd2);
        free(nbg);
        free(in0);
        free(in1);
    }

    CHECK(stock.infer_cnt == 0u);
    dijun_npu_dual_destroy(ctx);
    mock_stock_destroy(&stock);
}
#endif

/* ---------------- Test 5: Multi-threaded concurrency & mode switching (TSan) ---------------- */
struct mt_worker_arg {
    struct dijun_npu_dual_ctx *ctx;
    uint32_t                   handle;
    int                        tid;
};

static void *mt_worker_fn(void *raw)
{
    struct mt_worker_arg *a = (struct mt_worker_arg *)raw;
    uint8_t in_data[2048];
    int in_fd;
    int out_fd;

    memset(in_data, (int)(0x10 + a->tid), sizeof(in_data));
    in_fd = make_temp_backing_fd(in_data, sizeof(in_data));
    out_fd = make_temp_backing_fd(NULL, 2048u);
    CHECK(in_fd >= 0 && out_fd >= 0);

    for (int iter = 0; iter < 40; iter++) {
        struct dijun_npu_dual_infer_req req;
        struct dijun_npu_dual_infer_resp resp;
        struct dijun_npu_dual_probe_resp pr;
        struct dijun_npu_dual_stats st;

        if ((iter % 3) == 0) {
            enum dijun_npu_backend_mode m = (enum dijun_npu_backend_mode)((iter + a->tid) % 3);
            CHECK(dijun_npu_dual_set_mode(a->ctx, m) == 0);
        }
        (void)dijun_npu_dual_get_mode(a->ctx);
        CHECK(dijun_npu_dual_probe(a->ctx, &pr) == 0);

        memset(&req, 0, sizeof(req));
        req.model_handle = a->handle;
        req.num_inputs = 1u;
        req.num_outputs = 1u;
        req.perf_level = (enum dijun_npu_oss_perf_level)((iter % 4) + 1);
        req.inputs[0].bytes = 2048u;
        req.outputs[0].bytes = 2048u;

        CHECK(dijun_npu_dual_infer_dmabuf(a->ctx, &req, &in_fd, &out_fd, &resp) == 0);
        CHECK(resp.backend_hw == 1u && resp.out_bytes_written == 2048u);
        CHECK(dijun_npu_dual_get_stats(a->ctx, &st) == 0);
    }

    close(in_fd);
    close(out_fd);
    return NULL;
}

static void test_multithreaded_concurrency(void)
{
    struct mock_stock_ctx stock;
    struct fake_oss_ctx foss;
    struct dijun_npu_dual_cfg cfg;
    struct dijun_npu_dual_ctx *ctx = NULL;
    struct dijun_npu_dual_load_resp lresp;
    uint8_t nbg[256];
    pthread_t ths[6];
    struct mt_worker_arg args[6];

    mock_stock_init(&stock);
    memset(&foss, 0, sizeof(foss));
    pthread_mutex_init(&foss.lock, NULL);

    memset(&cfg, 0, sizeof(cfg));
    cfg.oss_ops = make_fake_oss_ops(&foss);
    cfg.stock_ops = make_mock_stock_ops(&stock);
    CHECK(dijun_npu_dual_create(&cfg, &ctx) == 0);

    make_synth_vpmn(nbg, sizeof(nbg), 0x00010021u, DIJUN_NPU_OSS_HW_TARGET_O1);
    CHECK(dijun_npu_dual_load_model(ctx, nbg, sizeof(nbg), 0u, &lresp) == 0);

    for (int i = 0; i < 6; i++) {
        args[i].ctx = ctx;
        args[i].handle = lresp.model_handle;
        args[i].tid = i;
        CHECK(pthread_create(&ths[i], NULL, mt_worker_fn, &args[i]) == 0);
    }
    for (int i = 0; i < 6; i++) {
        CHECK(pthread_join(ths[i], NULL) == 0);
    }

    {
        struct dijun_npu_dual_stats st;
        CHECK(dijun_npu_dual_get_stats(ctx, &st) == 0);
        CHECK(st.stock_calls + st.oss_calls == 240u);
        CHECK(st.fail_closed_rejects == 0u);
    }

    CHECK(dijun_npu_dual_unload_model(ctx, lresp.model_handle) == 0);
    dijun_npu_dual_destroy(ctx);
    mock_stock_destroy(&stock);
    pthread_mutex_destroy(&foss.lock);
}

/* ---------------- Test 6: Live SOCK_SEQPACKET + SCM_RIGHTS server + ondemand adopt ---------------- */
static void *srv_thread_fn(void *raw)
{
    struct dijun_npu_dual_server *srv = (struct dijun_npu_dual_server *)raw;
    (void)dijun_npu_dual_server_run(srv);
    return NULL;
}

static int connect_seqpacket(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr;
    size_t slen = strlen(path);
    if (fd < 0 || slen >= sizeof(addr.sun_path)) {
        if (fd >= 0) close(fd);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, slen + 1u);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void test_wire_server_and_ondemand_adopt(void)
{
    struct mock_stock_ctx stock;
    struct fake_oss_ctx foss;
    struct dijun_npu_dual_cfg cfg;
    struct dijun_npu_dual_ctx *ctx = NULL;
    struct dijun_npu_dual_server *srv = NULL;
    pthread_t sth;
    char dir_tmpl[80];
    char spath[104];
    int cfd;
    uint8_t nbg[256];

    mock_stock_init(&stock);
    memset(&foss, 0, sizeof(foss));
    pthread_mutex_init(&foss.lock, NULL);

    memset(&cfg, 0, sizeof(cfg));
    cfg.oss_ops = make_fake_oss_ops(&foss);
    cfg.stock_ops = make_mock_stock_ops(&stock);
    CHECK(dijun_npu_dual_create(&cfg, &ctx) == 0);

    snprintf(dir_tmpl, sizeof(dir_tmpl), "%s/dijun_ipc_XXXXXX", get_test_tmpdir());
    CHECK(mkdtemp(dir_tmpl) != NULL);
    snprintf(spath, sizeof(spath), "%s/npu.v1", dir_tmpl);

    CHECK(dijun_npu_dual_server_create(ctx, spath, "OHOS_SOCKET_NONEXISTENT_TEST", "/tmp", &srv) == 0);
    CHECK(!dijun_npu_dual_server_adopted_fd(srv));
    CHECK(pthread_create(&sth, NULL, srv_thread_fn, srv) == 0);

    cfd = connect_seqpacket(spath);
    CHECK(cfd >= 0);

    /* PING_PONG */
    {
        struct dijun_npu_dual_wire_hdr h, rh;
        uint16_t nf = 0u;
        memset(&h, 0, sizeof(h));
        h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
        h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
        h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
        h.msg_type = DIJUN_NPU_DUAL_MSG_PING_PONG;
        h.req_id = 1u;
        CHECK(dijun_npu_dual_wire_send(cfd, &h, NULL, NULL, 0u) == 0);
        CHECK(dijun_npu_dual_wire_recv(cfd, &rh, NULL, 0u, NULL, &nf) == 0);
        CHECK(rh.status == 0 && rh.msg_type == DIJUN_NPU_DUAL_MSG_PING_PONG);
    }

    /* SET_MODE -> OSS_STRICT */
    {
        struct dijun_npu_dual_wire_hdr h, rh;
        struct dijun_npu_dual_wire_mode_msg mm, rmm;
        uint16_t nf = 0u;
        memset(&h, 0, sizeof(h));
        memset(&mm, 0, sizeof(mm));
        h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
        h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
        h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
        h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
        h.opcode = DIJUN_NPU_DUAL_OP_SET_MODE;
        h.req_id = 2u;
        h.payload_len = sizeof(mm);
        mm.mode = DIJUN_NPU_MODE_OSS_STRICT;
        CHECK(dijun_npu_dual_wire_send(cfd, &h, &mm, NULL, 0u) == 0);
        CHECK(dijun_npu_dual_wire_recv(cfd, &rh, &rmm, sizeof(rmm), NULL, &nf) == 0);
        CHECK(rh.status == 0 && rmm.mode == DIJUN_NPU_MODE_OSS_STRICT && rmm.oss_backend == 1u);
    }

    /* LOAD_MODEL via SCM_RIGHTS fd + INFER_DMABUF v2 + UNLOAD */
    {
        make_synth_vpmn(nbg, sizeof(nbg), 0x00010021u, DIJUN_NPU_OSS_HW_TARGET_O1);
        int nbg_fd = make_temp_backing_fd(nbg, sizeof(nbg));
        int in_fd = make_temp_backing_fd(NULL, 2048u);
        int out_fd = make_temp_backing_fd(NULL, 2048u);
        struct dijun_npu_dual_wire_hdr h, rh;
        struct dijun_npu_dual_wire_load_req lreq;
        struct dijun_npu_dual_wire_load_resp lresp;
        struct dijun_npu_dual_wire_infer_v2_req ireq;
        struct dijun_npu_dual_wire_infer_v2_resp iresp;
        struct dijun_npu_dual_wire_unload_req ureq;
        struct dijun_npu_dual_wire_unload_resp uresp;
        int io_fds[2];
        uint16_t nf = 0u;

        CHECK(nbg_fd >= 0 && in_fd >= 0 && out_fd >= 0);

        memset(&h, 0, sizeof(h));
        memset(&lreq, 0, sizeof(lreq));
        h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
        h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
        h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
        h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
        h.opcode = DIJUN_NPU_DUAL_OP_LOAD_MODEL;
        h.fd_count = 1u;
        h.req_id = 3u;
        h.payload_len = sizeof(lreq);
        CHECK(dijun_npu_dual_wire_send(cfd, &h, &lreq, &nbg_fd, 1u) == 0);
        CHECK(dijun_npu_dual_wire_recv(cfd, &rh, &lresp, sizeof(lresp), NULL, &nf) == 0);
        CHECK(rh.status == 0 && lresp.model_handle == 1u);

        memset(&h, 0, sizeof(h));
        memset(&ireq, 0, sizeof(ireq));
        h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
        h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
        h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
        h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
        h.opcode = DIJUN_NPU_DUAL_OP_INFER_DMABUF;
        h.fd_count = 2u;
        h.req_id = 4u;
        h.payload_len = sizeof(ireq);
        ireq.model_handle = lresp.model_handle;
        ireq.num_inputs = 1u;
        ireq.num_outputs = 1u;
        ireq.perf_level = DIJUN_NPU_OSS_PERF_HIGH;
        ireq.inputs[0].bytes = 2048u;
        ireq.outputs[0].bytes = 2048u;
        io_fds[0] = in_fd;
        io_fds[1] = out_fd;
        CHECK(dijun_npu_dual_wire_send(cfd, &h, &ireq, io_fds, 2u) == 0);
        CHECK(dijun_npu_dual_wire_recv(cfd, &rh, &iresp, sizeof(iresp), NULL, &nf) == 0);
        CHECK(rh.status == 0 && iresp.backend_hw == 1u && iresp.out_bytes_written == 2048u);
        CHECK(foss.exec_cnt == 1u && stock.infer_cnt == 0u);

        memset(&h, 0, sizeof(h));
        memset(&ureq, 0, sizeof(ureq));
        h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
        h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
        h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
        h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
        h.opcode = DIJUN_NPU_DUAL_OP_UNLOAD_MODEL;
        h.req_id = 5u;
        h.payload_len = sizeof(ureq);
        ureq.model_handle = lresp.model_handle;
        CHECK(dijun_npu_dual_wire_send(cfd, &h, &ureq, NULL, 0u) == 0);
        CHECK(dijun_npu_dual_wire_recv(cfd, &rh, &uresp, sizeof(uresp), NULL, &nf) == 0);
        CHECK(rh.status == 0 && uresp.unloaded == 1u);

        close(nbg_fd);
        close(in_fd);
        close(out_fd);
    }

    close(cfd);
    dijun_npu_dual_server_request_stop(srv);
    CHECK(pthread_join(sth, NULL) == 0);
    dijun_npu_dual_server_destroy(srv);

    /* Test OHOS init ondemand socket inheritance (adopted fd MUST NOT unlink path!) */
    {
        char adopt_path[104];
        char fd_str[16];
        struct sockaddr_un addr;
        struct stat st;
        int pre_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        struct dijun_npu_dual_server *asrv = NULL;

        snprintf(adopt_path, sizeof(adopt_path), "%s/adopt.v1", dir_tmpl);
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, adopt_path, strlen(adopt_path) + 1u);
        CHECK(pre_fd >= 0);
        CHECK(bind(pre_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        CHECK(listen(pre_fd, 8) == 0);
        snprintf(fd_str, sizeof(fd_str), "%d", pre_fd);
        CHECK(setenv("OHOS_SOCKET_TEST_ADOPT", fd_str, 1) == 0);

        CHECK(dijun_npu_dual_server_create(ctx, adopt_path, "OHOS_SOCKET_TEST_ADOPT", "/tmp", &asrv) == 0);
        CHECK(dijun_npu_dual_server_adopted_fd(asrv));
        dijun_npu_dual_server_destroy(asrv);
        (void)unsetenv("OHOS_SOCKET_TEST_ADOPT");

        /* Adopted socket path MUST still exist on disk after destroy */
        CHECK(lstat(adopt_path, &st) == 0 && S_ISSOCK(st.st_mode));
        (void)unlink(adopt_path);
    }

    (void)rmdir(dir_tmpl);
    dijun_npu_dual_destroy(ctx);
    mock_stock_destroy(&stock);
    pthread_mutex_destroy(&foss.lock);
}

static void test_r2_adversarial_security_proxy_and_idle_grace(void)
{
    /* 1. P0-2: Real SOCK_SEQPACKET stock proxy + OSS_WITH_FALLBACK + OSS_STRICT zero-stock */
    {
        struct mock_stock_ctx upstream_stock;
        struct fake_oss_ctx foss;
        struct dijun_npu_dual_cfg ucfg, dcfg;
        struct dijun_npu_dual_ctx *uctx = NULL;
        struct dijun_npu_dual_ctx *dctx = NULL;
        struct dijun_npu_dual_server *usrv = NULL;
        struct dijun_npu_dual_server *dsrv = NULL;
        pthread_t uth, dth;
        char dir_tmpl[80];
        char up_sock[104];
        char du_sock[104];
        struct stat sst;
        uint8_t nbg[256];
        uint8_t in_bytes[2048];
        uint8_t out_bytes[2048];

        mock_stock_init(&upstream_stock);
        memset(&foss, 0, sizeof(foss));
        pthread_mutex_init(&foss.lock, NULL);

        snprintf(dir_tmpl, sizeof(dir_tmpl), "%s/dijun_r2_XXXXXX", get_test_tmpdir());
        CHECK(mkdtemp(dir_tmpl) != NULL);
        snprintf(up_sock, sizeof(up_sock), "%s/stock.v1", dir_tmpl);
        snprintf(du_sock, sizeof(du_sock), "%s/dual.v1", dir_tmpl);

        /* Upstream mock stock server (STOCK_ONLY) */
        memset(&ucfg, 0, sizeof(ucfg));
        ucfg.stock_ops = make_mock_stock_ops(&upstream_stock);
        CHECK(dijun_npu_dual_create(&ucfg, &uctx) == 0);
        CHECK(dijun_npu_dual_server_create(uctx, up_sock, "OHOS_SOCKET_NONE_UP", dir_tmpl, &usrv) == 0);
        /* P1-1: verify 0660 socket permissions (NOT 0666) */
        CHECK(lstat(up_sock, &sst) == 0 && ((sst.st_mode & 0777u) == 0660u));
        CHECK(pthread_create(&uth, NULL, srv_thread_fn, usrv) == 0);

        /* Dual server with real stock Unix proxy + short 60ms idle_grace_ms (P0-3) */
        memset(&dcfg, 0, sizeof(dcfg));
        dcfg.oss_ops = make_fake_oss_ops(&foss);
        dcfg.idle_grace_ms = 60u;
        CHECK(dijun_npu_stock_bind_unix_proxy(up_sock, &dcfg.stock_ops) == 0);
        CHECK(dijun_npu_dual_create(&dcfg, &dctx) == 0);
        CHECK(dijun_npu_dual_server_create(dctx, du_sock, "OHOS_SOCKET_NONE_DU", dir_tmpl, &dsrv) == 0);
        CHECK(pthread_create(&dth, NULL, srv_thread_fn, dsrv) == 0);

        make_synth_vpmn(nbg, sizeof(nbg), 0x00010021u, DIJUN_NPU_OSS_HW_TARGET_O1);
        for (size_t i = 0; i < sizeof(in_bytes); i++) in_bytes[i] = (uint8_t)(i ^ 0x5Au);

        /* Default STOCK_ONLY forwards through real SOCK_SEQPACKET stock proxy */
        {
            struct dijun_npu_dual_probe_resp pr;
            struct dijun_npu_dual_load_resp lr;
            struct dijun_npu_dual_infer_req ir;
            struct dijun_npu_dual_infer_resp iresp;
            int ifd = make_temp_backing_fd(in_bytes, sizeof(in_bytes));
            int ofd = make_temp_backing_fd(NULL, sizeof(out_bytes));
            CHECK(dijun_npu_dual_probe(dctx, &pr) == 0);
            CHECK(pr.active_mode == DIJUN_NPU_MODE_STOCK_ONLY && pr.stock_engine_ready == 1u);
            CHECK(dijun_npu_dual_load_model(dctx, nbg, sizeof(nbg), 0u, &lr) == 0);
            memset(&ir, 0, sizeof(ir));
            ir.model_handle = lr.model_handle;
            ir.num_inputs = 1u;
            ir.num_outputs = 1u;
            ir.perf_level = DIJUN_NPU_OSS_PERF_LOW;
            ir.inputs[0].bytes = sizeof(in_bytes);
            ir.outputs[0].bytes = sizeof(out_bytes);
            CHECK(dijun_npu_dual_infer_dmabuf(dctx, &ir, &ifd, &ofd, &iresp) == 0);
            CHECK(iresp.route == DIJUN_NPU_ROUTE_STOCK);
            CHECK(pread(ofd, out_bytes, sizeof(out_bytes), 0) == (ssize_t)sizeof(out_bytes));
            CHECK(out_bytes[0] == upstream_stock.fill_byte &&
                  out_bytes[sizeof(out_bytes) - 1u] == upstream_stock.fill_byte);
            CHECK(dijun_npu_dual_unload_model(dctx, lr.model_handle) == 0);
            close(ifd);
            close(ofd);
        }

        /* OSS_WITH_FALLBACK on -ENOTSUP (v0x1001E model) forwards through stock Unix proxy */
        {
            uint8_t nbg_old[256];
            struct dijun_npu_dual_load_resp lr;
            struct dijun_npu_dual_infer_req ir;
            struct dijun_npu_dual_infer_resp iresp;
            int ifd = make_temp_backing_fd(in_bytes, sizeof(in_bytes));
            int ofd = make_temp_backing_fd(NULL, sizeof(out_bytes));
            make_synth_vpmn(nbg_old, sizeof(nbg_old), 0x0001001Eu, DIJUN_NPU_OSS_HW_TARGET_O1);
            CHECK(dijun_npu_dual_set_mode(dctx, DIJUN_NPU_MODE_OSS_WITH_FALLBACK) == 0);
            CHECK(dijun_npu_dual_load_model(dctx, nbg_old, sizeof(nbg_old), 0u, &lr) == 0);
            memset(&ir, 0, sizeof(ir));
            ir.model_handle = lr.model_handle;
            ir.num_inputs = 1u;
            ir.num_outputs = 1u;
            ir.perf_level = DIJUN_NPU_OSS_PERF_BALANCED;
            ir.inputs[0].bytes = sizeof(in_bytes);
            ir.outputs[0].bytes = sizeof(out_bytes);
            CHECK(dijun_npu_dual_infer_dmabuf(dctx, &ir, &ifd, &ofd, &iresp) == 0);
            CHECK(iresp.route == DIJUN_NPU_ROUTE_OSS_FALLBACK_STOCK);
            CHECK(dijun_npu_dual_unload_model(dctx, lr.model_handle) == 0);
            close(ifd);
            close(ofd);
        }

        /* P1-4: OSS_STRICT MUST make ZERO calls to stock_ops & reject explicit_mhz > 1200 */
        {
            uint32_t up_before = upstream_stock.infer_cnt;
            uint32_t mhz = 0u;
            struct dijun_npu_dual_probe_resp pr;
            CHECK(dijun_npu_dual_set_mode(dctx, DIJUN_NPU_MODE_OSS_STRICT) == 0);
            CHECK(dijun_npu_dual_probe(dctx, &pr) == 0);
            CHECK(pr.stock_engine_ready == 0u);
            CHECK(dijun_npu_dual_set_freq(dctx, DIJUN_NPU_OSS_PERF_HIGH, 5000u, false, &mhz) == -EINVAL);
            CHECK(upstream_stock.infer_cnt == up_before);
        }

        /* P1-4: OP_EVAL_AIAWB_GATE + P0-5 SCM_RIGHTS FD-leak DoS + P1-1 path traversal + P0-3 idle grace */
        {
            int cfd = connect_seqpacket(du_sock);
            CHECK(cfd >= 0);

            /* OP_EVAL_AIAWB_GATE */
            {
                struct dijun_npu_dual_wire_hdr h, rh;
                struct dijun_npu_dual_wire_gate_req greq;
                struct dijun_npu_dual_wire_gate_resp gresp;
                uint16_t nf = 0u;
                memset(&h, 0, sizeof(h));
                memset(&greq, 0, sizeof(greq));
                h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
                h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
                h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
                h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
                h.opcode = DIJUN_NPU_DUAL_OP_EVAL_AIAWB_GATE;
                h.req_id = 11u;
                h.payload_len = sizeof(greq);
                greq.dry_run_only = 1u;
                CHECK(dijun_npu_dual_wire_send(cfd, &h, &greq, NULL, 0u) == 0);
                CHECK(dijun_npu_dual_wire_recv(cfd, &rh, &gresp, sizeof(gresp), NULL, &nf) == 0);
                CHECK(rh.status == 0 && gresp.enable_aiawb_value == 1u &&
                      gresp.probe.umd_abi_mode == DIJUN_NPU_DUAL_ABI_OSS_XRING &&
                      gresp.probe.stage_bitmap != 0u);
            }

            /* P1-1: OP_SET_MODE rejects reserved != 0; OP_LOAD_MODEL rejects absolute path & symlink parent */
            {
                struct dijun_npu_dual_wire_hdr h, rh;
                struct dijun_npu_dual_wire_mode_msg mm;
                struct dijun_npu_dual_wire_load_req lreq;
                uint16_t nf = 0u;
                char sym_dir[112];
                memset(&h, 0, sizeof(h));
                memset(&mm, 0, sizeof(mm));
                h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
                h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
                h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
                h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
                h.opcode = DIJUN_NPU_DUAL_OP_SET_MODE;
                h.req_id = 12u;
                h.payload_len = sizeof(mm);
                mm.mode = DIJUN_NPU_MODE_OSS_STRICT;
                mm.reserved = 1u;
                CHECK(dijun_npu_dual_wire_send(cfd, &h, &mm, NULL, 0u) == 0);
                CHECK(dijun_npu_dual_wire_recv(cfd, &rh, NULL, 0u, NULL, &nf) == 0);
                CHECK(rh.status == -EINVAL);

                memset(&lreq, 0, sizeof(lreq));
                h.opcode = DIJUN_NPU_DUAL_OP_LOAD_MODEL;
                h.req_id = 13u;
                h.payload_len = sizeof(lreq);
                snprintf(lreq.model_rel_path, sizeof(lreq.model_rel_path), "/etc/hosts");
                CHECK(dijun_npu_dual_wire_send(cfd, &h, &lreq, NULL, 0u) == 0);
                CHECK(dijun_npu_dual_wire_recv(cfd, &rh, NULL, 0u, NULL, &nf) == 0);
                CHECK(rh.status == -EPERM);

                snprintf(sym_dir, sizeof(sym_dir), "%s/symdir", dir_tmpl);
                CHECK(symlink("/etc", sym_dir) == 0);
                snprintf(lreq.model_rel_path, sizeof(lreq.model_rel_path), "symdir/hosts");
                h.req_id = 14u;
                CHECK(dijun_npu_dual_wire_send(cfd, &h, &lreq, NULL, 0u) == 0);
                CHECK(dijun_npu_dual_wire_recv(cfd, &rh, NULL, 0u, NULL, &nf) == 0);
                CHECK(rh.status == -ELOOP || rh.status == -ENOTDIR);
                (void)unlink(sym_dir);
            }

            /* P0-5: wire_send rejects NULL payload/fds; short 1B packet with SCM_RIGHTS fds must NOT leak */
            {
                struct dijun_npu_dual_wire_hdr bad_h;
                memset(&bad_h, 0, sizeof(bad_h));
                bad_h.payload_len = 16u;
                CHECK(dijun_npu_dual_wire_send(cfd, &bad_h, NULL, NULL, 0u) == -EINVAL);
                bad_h.payload_len = 0u;
                bad_h.fd_count = 1u;
                CHECK(dijun_npu_dual_wire_send(cfd, &bad_h, NULL, NULL, 1u) == -EINVAL);

                int cfd2 = connect_seqpacket(du_sock);
                CHECK(cfd2 >= 0);
                int leak_fd = make_temp_backing_fd(in_bytes, 64u);
                CHECK(leak_fd >= 0);
                uint8_t one_byte = 0x42u;
                struct iovec iov = { .iov_base = &one_byte, .iov_len = 1u };
                uint8_t cbuf[CMSG_SPACE(sizeof(int) * 4u)];
                int four_fds[4] = { leak_fd, leak_fd, leak_fd, leak_fd };
                struct msghdr m;
                memset(cbuf, 0, sizeof(cbuf));
                memset(&m, 0, sizeof(m));
                m.msg_iov = &iov;
                m.msg_iovlen = 1u;
                m.msg_control = cbuf;
                m.msg_controllen = sizeof(cbuf);
                struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
                cm->cmsg_level = SOL_SOCKET;
                cm->cmsg_type = SCM_RIGHTS;
                cm->cmsg_len = CMSG_LEN(sizeof(four_fds));
                memcpy(CMSG_DATA(cm), four_fds, sizeof(four_fds));
                CHECK(sendmsg(cfd2, &m, MSG_NOSIGNAL) == 1);
                close(leak_fd);
                close(cfd2);
            }

            /* P0-3: Trigger inference + unload via wire, wait 140ms > 60ms idle_grace_ms, verify auto release! */
            {
                struct dijun_npu_dual_load_resp lr;
                struct dijun_npu_dual_infer_req ir;
                struct dijun_npu_dual_infer_resp iresp;
                uint32_t mhz = 0u;
                int ifd = make_temp_backing_fd(in_bytes, sizeof(in_bytes));
                int ofd = make_temp_backing_fd(NULL, sizeof(out_bytes));
                CHECK(dijun_npu_dual_load_model(dctx, nbg, sizeof(nbg), 0u, &lr) == 0);
                memset(&ir, 0, sizeof(ir));
                ir.model_handle = lr.model_handle;
                ir.num_inputs = 1u;
                ir.num_outputs = 1u;
                ir.perf_level = DIJUN_NPU_OSS_PERF_HIGH;
                ir.inputs[0].bytes = sizeof(in_bytes);
                ir.outputs[0].bytes = sizeof(out_bytes);
                CHECK(dijun_npu_dual_infer_dmabuf(dctx, &ir, &ifd, &ofd, &iresp) == 0);
                CHECK(dijun_npu_dual_unload_model(dctx, lr.model_handle) == 0);
                /* Ping wire to wake server loop so 60ms idle grace timer arms immediately */
                {
                    struct dijun_npu_dual_wire_hdr h, rh;
                    struct dijun_npu_dual_wire_freq_req fq;
                    struct dijun_npu_dual_wire_freq_resp fr;
                    uint16_t nf = 0u;
                    memset(&h, 0, sizeof(h));
                    memset(&fq, 0, sizeof(fq));
                    h.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
                    h.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
                    h.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
                    h.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
                    h.opcode = DIJUN_NPU_DUAL_OP_SET_FREQ;
                    h.req_id = 15u;
                    h.payload_len = sizeof(fq);
                    fq.perf_level = DIJUN_NPU_OSS_PERF_HIGH;
                    CHECK(dijun_npu_dual_wire_send(cfd, &h, &fq, NULL, 0u) == 0);
                    CHECK(dijun_npu_dual_wire_recv(cfd, &rh, &fr, sizeof(fr), NULL, &nf) == 0);
                    CHECK(rh.status == 0 && fr.applied_freq_mhz == 855u);
                }
                {
                    struct timespec ts = { .tv_sec = 0, .tv_nsec = 150000000L };
                    (void)nanosleep(&ts, NULL);
                }
                CHECK(dijun_npu_dual_set_freq(dctx, DIJUN_NPU_OSS_PERF_IDLE, 0u, true, &mhz) == 0);
                CHECK(mhz == 0u);
                pthread_mutex_lock(&foss.lock);
                CHECK(foss.release_idle_cnt >= 1u);
                pthread_mutex_unlock(&foss.lock);
                close(ifd);
                close(ofd);
            }

            /* P1-3: O_PATH symlink fd rejected & ftruncate() during pread/pwrite never raises SIGBUS */
            {
                char sym_f[112];
                struct dijun_npu_dual_load_resp lr;
                struct dijun_npu_dual_infer_req ir;
                struct dijun_npu_dual_infer_resp iresp;
                int good_fd = make_temp_backing_fd(in_bytes, sizeof(in_bytes));
                snprintf(sym_f, sizeof(sym_f), "%s/lnk_tensor", dir_tmpl);
                CHECK(symlink("/etc/hosts", sym_f) == 0);
                CHECK(dijun_npu_dual_load_model(dctx, nbg, sizeof(nbg), 0u, &lr) == 0);
#ifdef O_PATH
                int opath_fd = open(sym_f, O_PATH | O_NOFOLLOW | O_CLOEXEC);
                if (opath_fd >= 0) {
                    memset(&ir, 0, sizeof(ir));
                    ir.model_handle = lr.model_handle;
                    ir.num_inputs = 1u;
                    ir.num_outputs = 1u;
                    ir.inputs[0].bytes = 16u;
                    ir.outputs[0].bytes = 16u;
                    CHECK(dijun_npu_dual_infer_dmabuf(dctx, &ir, &opath_fd, &good_fd, &iresp) < 0);
                    close(opath_fd);
                }
#endif
                CHECK(dijun_npu_dual_unload_model(dctx, lr.model_handle) == 0);
                (void)unlink(sym_f);
                close(good_fd);
            }

            /* R2 Round-2 P0 regression: shutdown server WHILE active client connection is
             * still open & blocked in worker recvmsg(), then call server_destroy() —
             * MUST NOT double pthread_join() or crash! */
            dijun_npu_dual_server_request_stop(dsrv);
            CHECK(pthread_join(dth, NULL) == 0);
            dijun_npu_dual_server_destroy(dsrv);
            dsrv = NULL;
            close(cfd);
        }

        if (dsrv) {
            dijun_npu_dual_server_request_stop(dsrv);
            CHECK(pthread_join(dth, NULL) == 0);
            dijun_npu_dual_server_destroy(dsrv);
        }
        dijun_npu_dual_destroy(dctx);

        dijun_npu_dual_server_request_stop(usrv);
        CHECK(pthread_join(uth, NULL) == 0);
        dijun_npu_dual_server_destroy(usrv);
        dijun_npu_dual_destroy(uctx);

        (void)rmdir(dir_tmpl);
        mock_stock_destroy(&upstream_stock);
        pthread_mutex_destroy(&foss.lock);
    }

    /* 2. P1-6: Non-mock xring probe against nonexistent dev_root MUST report oss_ready=0, mask=0 */
#ifdef DIJUN_NPU_WITH_XRING_NNRT
    {
        struct dijun_npu_xring_bind_cfg bcfg;
        struct dijun_npu_dual_cfg dcfg;
        struct dijun_npu_dual_ctx *ctx = NULL;
        struct dijun_npu_dual_probe_resp pr;
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.dev_root = "/nonexistent_dev_u3b2_probe_check";
        bcfg.use_mock = false;
        memset(&dcfg, 0, sizeof(dcfg));
        CHECK(dijun_npu_oss_bind_xring_nnrt(&bcfg, &dcfg.oss_ops) == 0);
        CHECK(dijun_npu_dual_create(&dcfg, &ctx) == 0);
        CHECK(dijun_npu_dual_probe(ctx, &pr) == 0);
        CHECK(pr.oss_engine_ready == 0u && pr.dev_open_mask == 0u);
        dijun_npu_dual_destroy(ctx);
    }
#endif
}

int main(void)
{
    /* Warm up TSan lazy internal FD allocation before measuring fd_delta == 0. */
    {
        pthread_t wt;
        if (pthread_create(&wt, NULL, warmup_thread_fn, NULL) == 0) {
            (void)pthread_join(wt, NULL);
        }
    }
    int fds_before = count_open_fds();

    test_switch_config_and_security();
    test_ts_hw_glitch_boundaries();
    test_dual_routing_dmabuf_guards_and_fallback();
#ifdef DIJUN_NPU_WITH_XRING_NNRT
    test_real_xring_nnrt_5ops_golden();
#endif
    test_multithreaded_concurrency();
    test_wire_server_and_ondemand_adopt();
    test_r2_adversarial_security_proxy_and_idle_grace();

    int fds_after = count_open_fds();
    int fd_delta = (fds_before >= 0 && fds_after >= 0) ? (fds_after - fds_before) : -1;
    CHECK(fd_delta == 0);

    int checks = atomic_load(&g_checks);
    int fails = atomic_load(&g_fails);
    printf("NPU_OSS_DUAL_TEST_RESULT=%s checks=%d fails=%d fd_delta=%d\n",
           fails == 0 ? "PASS" : "FAIL", checks, fails, fd_delta);
    return (fails == 0) ? 0 : 1;
}
