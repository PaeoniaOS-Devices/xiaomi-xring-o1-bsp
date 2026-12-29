/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p2_1b_fas_prfcnt_dvfs.c -- Comprehensive 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * adversarial & integration test suite for Wave6 P2-1B:
 *   - T1: ENUM_INFO two-stage discovery, overflow/malformed/missing-sentinel rejection, fd_delta==0
 *   - T2: SETUP exact 8-counter G925 v13 enable_mask & multi-instance (16x SC, 4x L2) aggregation
 *   - T3: mmap hostile bounds (OOB, unaligned, missing sentinel, seq mismatch, PROTECTED skip,
 *         UINT64_MAX saturation, 32/64-bit wraparound delta math), PUT_SAMPLE always paired
 *   - T4: Missing /dev/mali0 (ENOENT), EACCES, EAGAIN, EINTR retry, partial-open unwind, fd_delta==0
 *   - T5: fas-rs 5-class bottleneck routing (Shader / DDR-BW / CPU-Frontend / Steady-Slack / OOM+Flush)
 *   - T6: Hard anti-fight thermd ceiling invariants (L0..L4 never +1 Hz over, thermd_alive=false
 *         fail-closed safe caps, shell_frame yield, strict write-path whitelist)
 *   - T7: Real dijun_xring_perf_daemon end-to-end integration (default OFF, hot toggle ON via
 *         fas_dvfs.conf, live sysfs clamping under thermal_ceiling.conf, STANDBY close, rollback OFF)
 *   - T8: TSan high-contention multi-thread toggle + evaluate + telemetry reader stress
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1

#include "../src/perf/dijun_xring_perf_daemon.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) != dfd) n++;
    }
    closedir(d);
    return n;
}

static void mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static void write_file_str(const char *path, const char *s)
{
    char parent[PATH_MAX];
    snprintf(parent, sizeof(parent), "%s", path);
    char *sl = strrchr(parent, '/');
    if (sl && sl != parent) {
        *sl = '\0';
        mkdir_p(parent);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t r = write(fd, s, strlen(s));
        (void)r;
        close(fd);
    }
}

static uint64_t read_u64_path(const char *path)
{
    char buf[128] = {0};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0ULL;
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return 0ULL;
    return (uint64_t)strtoull(buf, NULL, 10);
}

/* ---------- Full-Fidelity Mock /dev/mali0 + KINSTR_PRFCNT Kernel Emulator ---------- */

#define MOCK_RING_BYTES (64U * 1024U)
#define MOCK_SC_INSTS   16U
#define MOCK_L2_INSTS   4U
#define MOCK_VALS_BLK   128U

typedef struct {
    /* Fault injection knobs */
    int  fail_open_errno;
    int  fail_ver_errno;
    int  fail_enum1_errno;
    int  fail_setup_errno;
    bool fail_mmap;
    int  fail_start_errno;
    int  eintr_once_on_sync;
    int  eagain_on_get;
    bool corrupt_enum_bad_count;
    bool corrupt_enum_bad_size;
    bool corrupt_enum_no_sentinel;
    bool corrupt_enum_zero_vals;
    bool corrupt_sample_oob_vals;
    bool corrupt_sample_unaligned_vals;
    bool corrupt_sample_no_sentinel;
    bool corrupt_sample_seq_mismatch;
    uint32_t inject_sample_flags;
    bool inject_sc_protected_half;
    bool inject_uint64_max_sc;

    /* Live simulated counter payloads (per sample) */
    uint64_t top_cycles;
    uint64_t sc_cycles;
    uint64_t fe_gpu_active;
    uint64_t fe_cache_flush;
    uint64_t fe_iter_frag;
    uint64_t fe_iter_tiler;
    uint64_t tiler_oom_stall;
    uint64_t l2_read_per_slice;
    uint64_t l2_write_per_slice;
    uint64_t sc_active_per_core;

    /* Recorded observations */
    int      mali_fd;
    int      prfcnt_fd;
    void    *ring_mem;
    size_t   ring_size;
    uint64_t open_calls;
    uint64_t close_calls;
    uint64_t ver_calls;
    uint64_t set_flags_val;
    uint64_t enum_calls;
    uint64_t setup_calls;
    uint64_t start_calls;
    uint64_t stop_calls;
    uint64_t sync_calls;
    uint64_t get_calls;
    uint64_t put_calls;
    uint64_t sample_seq;
    bool     sample_inflight;
    uint64_t captured_masks[4][2];
    bool     captured_blocks[4];
} mock_mali_t;

static void mock_mali_init(mock_mali_t *m)
{
    memset(m, 0, sizeof(*m));
    m->mali_fd = -1;
    m->prfcnt_fd = -1;
    m->top_cycles = 1000000ULL;
    m->sc_cycles = 1000000ULL;
    m->fe_gpu_active = 850000ULL;
    m->fe_iter_frag = 700000ULL;
    m->fe_iter_tiler = 120000ULL;
    m->fe_cache_flush = 10000ULL;
    m->tiler_oom_stall = 0ULL;
    m->l2_read_per_slice = 30000ULL;
    m->l2_write_per_slice = 20000ULL;
    m->sc_active_per_core = 800000ULL;
}

static void mock_build_sample_ring(mock_mali_t *m, uint64_t seq)
{
    memset(m->ring_mem, 0, m->ring_size);
    uint8_t *base = (uint8_t *)m->ring_mem;
    const size_t md_stride = sizeof(struct dijun_prfcnt_metadata);
    size_t md_off = 0U;

    /* Put counter arrays starting at 4096 B inside ring */
    size_t val_off = 4096U;
    const size_t blk_bytes = MOCK_VALS_BLK * sizeof(uint64_t);

    /* 1. SAMPLE metadata */
    struct dijun_prfcnt_metadata sm;
    memset(&sm, 0, sizeof(sm));
    sm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_SAMPLE;
    sm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    sm.u.sample_md.timestamp_start = 1000000000ULL + seq * 8333333ULL;
    sm.u.sample_md.timestamp_end = sm.u.sample_md.timestamp_start + 8333333ULL;
    sm.u.sample_md.seq = m->corrupt_sample_seq_mismatch ? (seq + 99ULL) : seq;
    sm.u.sample_md.flags = m->inject_sample_flags;
    memcpy(base + md_off, &sm, sizeof(sm));
    md_off += md_stride;

    /* 2. CLOCK metadata */
    struct dijun_prfcnt_metadata cm;
    memset(&cm, 0, sizeof(cm));
    cm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_CLOCK;
    cm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    cm.u.clock_md.num_domains = 2U;
    cm.u.clock_md.cycles[0] = m->top_cycles;
    cm.u.clock_md.cycles[1] = m->sc_cycles;
    memcpy(base + md_off, &cm, sizeof(cm));
    md_off += md_stride;

    /* Helper macro to emit one block metadata + 128 u64 counter array */
    #define EMIT_BLK(btype, bidx, bstate, fill_code) do { \
        struct dijun_prfcnt_metadata bm; \
        memset(&bm, 0, sizeof(bm)); \
        bm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_BLOCK; \
        bm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION; \
        bm.u.block_md.block_type = (uint8_t)(btype); \
        bm.u.block_md.block_idx = (uint8_t)(bidx); \
        bm.u.block_md.set = (uint8_t)DIJUN_PRFCNT_SET_PRIMARY; \
        bm.u.block_md.block_state = (uint32_t)(bstate); \
        bm.u.block_md.values_offset = (uint32_t)val_off; \
        uint64_t vals[MOCK_VALS_BLK]; \
        memset(vals, 0, sizeof(vals)); \
        fill_code; \
        memcpy(base + val_off, vals, blk_bytes); \
        if (m->corrupt_sample_oob_vals && (btype) == DIJUN_PRFCNT_BLOCK_TYPE_FE) { \
            bm.u.block_md.values_offset = (uint32_t)(m->ring_size - 64U); \
        } \
        if (m->corrupt_sample_unaligned_vals && (btype) == DIJUN_PRFCNT_BLOCK_TYPE_FE) { \
            bm.u.block_md.values_offset = (uint32_t)(val_off + 3U); \
        } \
        memcpy(base + md_off, &bm, sizeof(bm)); \
        md_off += md_stride; \
        val_off += blk_bytes; \
    } while (0)

    const uint32_t st_ok = DIJUN_PRFCNT_BLOCK_STATE_ON |
                           DIJUN_PRFCNT_BLOCK_STATE_AVAILABLE |
                           DIJUN_PRFCNT_BLOCK_STATE_NORMAL;

    /* FE (1 instance) */
    EMIT_BLK(DIJUN_PRFCNT_BLOCK_TYPE_FE, 0, st_ok, {
        vals[DIJUN_MALI_G925_IDX_GPU_ACTIVE] = m->fe_gpu_active;
        vals[DIJUN_MALI_G925_IDX_CACHE_FLUSH_CYCLES] = m->fe_cache_flush;
        vals[DIJUN_MALI_G925_IDX_ITER_FRAG_ACTIVE] = m->fe_iter_frag;
        vals[DIJUN_MALI_G925_IDX_ITER_TILER_ACTIVE] = m->fe_iter_tiler;
    });

    /* TILER (1 instance) */
    EMIT_BLK(DIJUN_PRFCNT_BLOCK_TYPE_TILER, 0, st_ok, {
        vals[DIJUN_MALI_G925_IDX_OOM_STALL] = m->tiler_oom_stall;
    });

    /* MEMORY / L2 (4 slices) */
    for (uint32_t i = 0; i < MOCK_L2_INSTS; i++) {
        EMIT_BLK(DIJUN_PRFCNT_BLOCK_TYPE_MEMORY, i, st_ok, {
            vals[DIJUN_MALI_G925_IDX_L2_EXT_READ_BEATS] = m->l2_read_per_slice;
            vals[DIJUN_MALI_G925_IDX_L2_EXT_WRITE_BEATS] = m->l2_write_per_slice;
        });
    }

    /* SHADER_CORE (16 cores on Immortalis-G925) */
    for (uint32_t i = 0; i < MOCK_SC_INSTS; i++) {
        uint32_t st = st_ok;
        if (m->inject_sc_protected_half && (i & 1U) != 0U) {
            st = DIJUN_PRFCNT_BLOCK_STATE_ON | DIJUN_PRFCNT_BLOCK_STATE_PROTECTED;
        }
        uint64_t sc_val = m->inject_uint64_max_sc ? (UINT64_MAX - 10ULL) : m->sc_active_per_core;
        EMIT_BLK(DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE, i, st, {
            vals[DIJUN_MALI_G925_IDX_SHADER_CORE_ACTIVE] = sc_val;
        });
    }
    #undef EMIT_BLK

    /* Sentinel */
    if (!m->corrupt_sample_no_sentinel) {
        struct dijun_prfcnt_metadata end_md;
        memset(&end_md, 0, sizeof(end_md));
        end_md.hdr.item_type = DIJUN_FLEX_LIST_TYPE_NONE;
        end_md.hdr.item_version = 0U;
        memcpy(base + md_off, &end_md, sizeof(end_md));
    } else {
        /* Fill rest of metadata zone with non-zero clock items so sentinel is missing */
        while (md_off + md_stride <= 4096U) {
            struct dijun_prfcnt_metadata junk;
            memset(&junk, 0, sizeof(junk));
            junk.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_CLOCK;
            junk.hdr.item_version = 0U;
            junk.u.clock_md.num_domains = 1U;
            memcpy(base + md_off, &junk, sizeof(junk));
            md_off += md_stride;
        }
    }
}

static int mock_open(const char *path, int flags, void *user)
{
    (void)path;
    (void)flags;
    mock_mali_t *m = (mock_mali_t *)user;
    m->open_calls++;
    if (m->fail_open_errno != 0) {
        errno = m->fail_open_errno;
        return -1;
    }
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    m->mali_fd = fd;
    return fd;
}

static int mock_close(int fd, void *user)
{
    mock_mali_t *m = (mock_mali_t *)user;
    m->close_calls++;
    if (fd == m->mali_fd) m->mali_fd = -1;
    if (fd == m->prfcnt_fd) m->prfcnt_fd = -1;
    return close(fd);
}

static int mock_ioctl(int fd, unsigned long req, void *arg, void *user)
{
    mock_mali_t *m = (mock_mali_t *)user;

    if (fd == m->mali_fd) {
        if (req == DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF) {
            m->ver_calls++;
            if (m->fail_ver_errno != 0) {
                errno = m->fail_ver_errno;
                return -1;
            }
            struct dijun_kbase_ioctl_version_check *v = (struct dijun_kbase_ioctl_version_check *)arg;
            v->major = DIJUN_BASE_UK_VERSION_MAJOR;
            v->minor = DIJUN_BASE_UK_VERSION_MINOR;
            return 0;
        }
        if (req == DIJUN_KBASE_IOCTL_SET_FLAGS) {
            struct dijun_kbase_ioctl_set_flags *sf = (struct dijun_kbase_ioctl_set_flags *)arg;
            m->set_flags_val = sf->create_flags;
            return 0;
        }
        if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO) {
            m->enum_calls++;
            if (m->fail_enum1_errno != 0) {
                errno = m->fail_enum1_errno;
                return -1;
            }
            struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info *ei =
                (struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info *)arg;
            const uint32_t item_cnt = 8U; /* 2 requests + 1 sample_info + 4 blocks + 1 sentinel */
            if (ei->info_list_ptr == 0ULL) {
                ei->info_item_size = m->corrupt_enum_bad_size
                                         ? 8U
                                         : (uint32_t)sizeof(struct dijun_prfcnt_enum_item);
                ei->info_item_count = m->corrupt_enum_bad_count ? 9999U : item_cnt;
                return 0;
            }
            struct dijun_prfcnt_enum_item *arr =
                (struct dijun_prfcnt_enum_item *)(uintptr_t)ei->info_list_ptr;
            memset(arr, 0, item_cnt * sizeof(*arr));

            arr[0].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_REQUEST;
            arr[0].u.request.request_item_type = DIJUN_PRFCNT_REQUEST_MODE;
            arr[0].u.request.versions_mask = 1U;

            arr[1].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_REQUEST;
            arr[1].u.request.request_item_type = DIJUN_PRFCNT_REQUEST_ENABLE;
            arr[1].u.request.versions_mask = 1U;

            arr[2].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_SAMPLE_INFO;
            arr[2].u.sample_info.num_clock_domains = 2U;

            static const struct { uint8_t bt; uint16_t inst; } k_blks[4] = {
                { DIJUN_PRFCNT_BLOCK_TYPE_FE, 1U },
                { DIJUN_PRFCNT_BLOCK_TYPE_TILER, 1U },
                { DIJUN_PRFCNT_BLOCK_TYPE_MEMORY, MOCK_L2_INSTS },
                { DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE, MOCK_SC_INSTS },
            };
            for (size_t i = 0; i < 4U; i++) {
                arr[3U + i].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_BLOCK;
                arr[3U + i].u.block_counter.block_type = k_blks[i].bt;
                arr[3U + i].u.block_counter.set = DIJUN_PRFCNT_SET_PRIMARY;
                arr[3U + i].u.block_counter.num_instances = k_blks[i].inst;
                arr[3U + i].u.block_counter.num_values =
                    (m->corrupt_enum_zero_vals && i == 0U) ? 0U : MOCK_VALS_BLK;
                arr[3U + i].u.block_counter.counter_mask[0] = UINT64_MAX;
                arr[3U + i].u.block_counter.counter_mask[1] = UINT64_MAX;
            }
            if (m->corrupt_enum_no_sentinel) {
                arr[7].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_SAMPLE_INFO;
            } else {
                arr[7].hdr.item_type = DIJUN_FLEX_LIST_TYPE_NONE;
                arr[7].hdr.item_version = 0U;
            }
            return 0;
        }
        if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP) {
            m->setup_calls++;
            if (m->fail_setup_errno != 0) {
                errno = m->fail_setup_errno;
                return -1;
            }
            union dijun_kbase_ioctl_kinstr_prfcnt_setup *su =
                (union dijun_kbase_ioctl_kinstr_prfcnt_setup *)arg;
            const struct dijun_prfcnt_request_item *reqs =
                (const struct dijun_prfcnt_request_item *)(uintptr_t)su->in.requests_ptr;
            if (!reqs || su->in.request_item_count < 2U ||
                reqs[su->in.request_item_count - 1U].hdr.item_type != DIJUN_FLEX_LIST_TYPE_NONE) {
                errno = EINVAL;
                return -1;
            }
            memset(m->captured_masks, 0, sizeof(m->captured_masks));
            memset(m->captured_blocks, 0, sizeof(m->captured_blocks));
            for (uint32_t i = 0; i < su->in.request_item_count - 1U; i++) {
                if (reqs[i].hdr.item_type == DIJUN_PRFCNT_REQUEST_TYPE_ENABLE) {
                    uint8_t bt = reqs[i].u.req_enable.block_type;
                    if (bt < 4U) {
                        m->captured_blocks[bt] = true;
                        m->captured_masks[bt][0] |= reqs[i].u.req_enable.enable_mask[0];
                        m->captured_masks[bt][1] |= reqs[i].u.req_enable.enable_mask[1];
                    }
                }
            }
            int pfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            m->prfcnt_fd = pfd;
            su->out.prfcnt_metadata_item_size = (uint32_t)sizeof(struct dijun_prfcnt_metadata);
            su->out.prfcnt_mmap_size_bytes = MOCK_RING_BYTES;
            return pfd;
        }
    }

    if (fd == m->prfcnt_fd) {
        if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD) {
            struct dijun_prfcnt_control_cmd *c = (struct dijun_prfcnt_control_cmd *)arg;
            if (c->cmd == DIJUN_PRFCNT_CONTROL_CMD_START) {
                m->start_calls++;
                if (m->fail_start_errno != 0) {
                    errno = m->fail_start_errno;
                    return -1;
                }
                return 0;
            }
            if (c->cmd == DIJUN_PRFCNT_CONTROL_CMD_STOP) {
                m->stop_calls++;
                return 0;
            }
            if (c->cmd == DIJUN_PRFCNT_CONTROL_CMD_SAMPLE_SYNC) {
                m->sync_calls++;
                if (m->eintr_once_on_sync > 0) {
                    m->eintr_once_on_sync--;
                    errno = EINTR;
                    return -1;
                }
                mock_build_sample_ring(m, m->sample_seq);
                return 0;
            }
        }
        if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE) {
            m->get_calls++;
            if (m->eagain_on_get > 0) {
                m->eagain_on_get--;
                errno = EAGAIN;
                return -1;
            }
            struct dijun_prfcnt_sample_access *sa = (struct dijun_prfcnt_sample_access *)arg;
            sa->sequence = m->sample_seq;
            sa->sample_offset_bytes = 0ULL;
            m->sample_inflight = true;
            return 0;
        }
        if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE) {
            m->put_calls++;
            struct dijun_prfcnt_sample_access *sa = (struct dijun_prfcnt_sample_access *)arg;
            if (!m->sample_inflight || sa->sequence != m->sample_seq) {
                errno = EINVAL;
                return -1;
            }
            m->sample_inflight = false;
            m->sample_seq++;
            return 0;
        }
    }

    errno = ENOTTY;
    return -1;
}

static void *mock_mmap(void *addr, size_t length, int prot, int flags,
                       int fd, off_t offset, void *user)
{
    (void)addr;
    (void)prot;
    (void)flags;
    (void)fd;
    (void)offset;
    mock_mali_t *m = (mock_mali_t *)user;
    if (m->fail_mmap) {
        errno = ENOMEM;
        return MAP_FAILED;
    }
    void *p = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        m->ring_mem = p;
        m->ring_size = length;
    }
    return p;
}

static int mock_munmap(void *addr, size_t length, void *user)
{
    mock_mali_t *m = (mock_mali_t *)user;
    if (addr == m->ring_mem) {
        m->ring_mem = NULL;
        m->ring_size = 0U;
    }
    return munmap(addr, length);
}

static dijun_mali_prfcnt_ops_t make_mock_ops(mock_mali_t *m)
{
    dijun_mali_prfcnt_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.open_fn = mock_open;
    ops.close_fn = mock_close;
    ops.ioctl_fn = mock_ioctl;
    ops.mmap_fn = mock_mmap;
    ops.munmap_fn = mock_munmap;
    ops.user = m;
    return ops;
}

/* ---------- T1..T4: KINSTR_PRFCNT Collector Tests ---------- */

static void test_t1_t2_t3_t4_mali_prfcnt(void)
{
    int fd_before = count_open_fds();

    /* T1: ENUM_INFO adversarial rejections & zero FD leak */
    {
        mock_mali_t m;
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);

        /* Bad count (overflow / huge) */
        mock_mali_init(&m);
        m.corrupt_enum_bad_count = true;
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.ops = &ops;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -EBADMSG, "T1: reject huge enum count");
        CHECK(count_open_fds() == fd_before, "T1: fd_delta==0 after bad count");

        /* Bad item size */
        mock_mali_init(&m);
        m.corrupt_enum_bad_size = true;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -EBADMSG, "T1: reject undersized enum item");
        CHECK(count_open_fds() == fd_before, "T1: fd_delta==0 after bad size");

        /* Missing sentinel */
        mock_mali_init(&m);
        m.corrupt_enum_no_sentinel = true;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -EBADMSG, "T1: reject missing enum sentinel");
        CHECK(count_open_fds() == fd_before, "T1: fd_delta==0 after missing sentinel");

        /* Zero num_values block */
        mock_mali_init(&m);
        m.corrupt_enum_zero_vals = true;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -EBADMSG, "T1: reject zero num_values block");
        CHECK(count_open_fds() == fd_before, "T1: fd_delta==0 after zero num_values");
        dijun_mali_prfcnt_destroy(&p);
    }

    /* T2: Exact 8-counter G925 v13 enable_mask & 16x SC / 4x L2 multi-instance aggregation */
    {
        mock_mali_t m;
        mock_mali_init(&m);
        dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.ops = &ops;

        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == 0, "T2: open succeeds");
        CHECK(m.set_flags_val == DIJUN_BASE_CONTEXT_SYSTEM_MONITOR_SUBMIT_DIS, "T2: SET_FLAGS exact");
        CHECK(p.uk_major == 1U && p.uk_minor == 30U, "T2: CSF UK 1.30 negotiated");

        /* Verify exact 8-counter enable_masks */
        uint64_t exp_fe0 = (1ULL << 4) | (1ULL << 12) | (1ULL << 48);
        uint64_t exp_fe1 = (1ULL << 0); /* idx 64 -> ITER_TILER_ACTIVE */
        uint64_t exp_tiler1 = (1ULL << 5); /* idx 69 -> OOM_STALL */
        uint64_t exp_mem0 = (1ULL << 32) | (1ULL << 47);
        uint64_t exp_sc0 = (1ULL << 53);
        CHECK(m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_FE][0] == exp_fe0 &&
              m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_FE][1] == exp_fe1,
              "T2: FE 4-counter enable_mask exact");
        CHECK(m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_TILER][0] == 0ULL &&
              m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_TILER][1] == exp_tiler1,
              "T2: TILER OOM_STALL mask exact");
        CHECK(m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_MEMORY][0] == exp_mem0 &&
              m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_MEMORY][1] == 0ULL,
              "T2: MEMORY L2 read/write beats mask exact");
        CHECK(m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE][0] == exp_sc0 &&
              m.captured_masks[DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE][1] == 0ULL,
              "T2: SHADER_CORE active mask exact");

        /* Sample + EINTR retry check */
        m.eintr_once_on_sync = 1;
        m.tiler_oom_stall = 4200ULL;
        dijun_mali_prfcnt_sample_t s;
        CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == 0, "T2: sample succeeds after EINTR");
        CHECK(s.valid, "T2: sample valid");
        CHECK(s.gpu_active == 850000ULL, "T2: GPU_ACTIVE exact");
        CHECK(s.iter_frag_active == 700000ULL, "T2: ITER_FRAG_ACTIVE exact");
        CHECK(s.iter_tiler_active == 120000ULL, "T2: ITER_TILER_ACTIVE exact");
        CHECK(s.cache_flush_cycles == 10000ULL, "T2: CACHE_FLUSH_CYCLES exact");
        CHECK(s.oom_stall == 4200ULL, "T2: OOM_STALL exact");
        CHECK(s.active_l2_instances == MOCK_L2_INSTS, "T2: 4 L2 slices counted");
        CHECK(s.l2_ext_read_beats == 30000ULL * MOCK_L2_INSTS, "T2: L2_EXT_READ_BEATS summed");
        CHECK(s.l2_ext_write_beats == 20000ULL * MOCK_L2_INSTS, "T2: L2_EXT_WRITE_BEATS summed");
        CHECK(s.active_sc_instances == MOCK_SC_INSTS, "T2: 16 shader cores counted");
        CHECK(s.shader_core_active == 800000ULL * MOCK_SC_INSTS, "T2: SHADER_CORE_ACTIVE summed");
        CHECK(s.gpu_active_permille == 850U && s.shader_active_permille == 800U, "T2: permille ratios exact");
        CHECK(m.get_calls == 1ULL && m.put_calls == 1ULL && !m.sample_inflight, "T2: GET/PUT paired");

        /* T3: Hostile mmap metadata & boundary cases (PUT_SAMPLE MUST still be called!) */
        m.corrupt_sample_oob_vals = true;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == -EBADMSG, "T3: reject OOB values_offset");
        CHECK(m.put_calls == 2ULL && !m.sample_inflight, "T3: PUT_SAMPLE paired after OOB");
        m.corrupt_sample_oob_vals = false;

        m.corrupt_sample_unaligned_vals = true;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == -EBADMSG, "T3: reject unaligned values_offset");
        CHECK(m.put_calls == 3ULL, "T3: PUT_SAMPLE paired after unaligned");
        m.corrupt_sample_unaligned_vals = false;

        m.corrupt_sample_no_sentinel = true;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == -EBADMSG, "T3: reject missing sample sentinel");
        CHECK(m.put_calls == 4ULL, "T3: PUT_SAMPLE paired after missing sentinel");
        m.corrupt_sample_no_sentinel = false;

        m.corrupt_sample_seq_mismatch = true;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == -EBADMSG, "T3: reject seq mismatch");
        CHECK(m.put_calls == 5ULL, "T3: PUT_SAMPLE paired after seq mismatch");
        m.corrupt_sample_seq_mismatch = false;

        /* Protected blocks skipped cleanly */
        m.inject_sc_protected_half = true;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == 0, "T3: protected SC half handled");
        CHECK(s.active_sc_instances == 8U && s.skipped_protected_blocks == 8U,
              "T3: skipped 8 protected SC blocks");
        m.inject_sc_protected_half = false;

        /* UINT64_MAX saturating sum across 16 shader cores (no wrap-to-small!) */
        m.inject_uint64_max_sc = true;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == 0, "T3: UINT64_MAX saturation handled");
        CHECK(s.shader_core_active == UINT64_MAX, "T3: saturating u64 sum prevents overflow");
        m.inject_uint64_max_sc = false;

        /* SAMPLE_FLAG_ERROR marks sample invalid while still pairing PUT_SAMPLE */
        m.inject_sample_flags = DIJUN_PRFCNT_SAMPLE_FLAG_ERROR | DIJUN_PRFCNT_SAMPLE_FLAG_OVERFLOW;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == 0 && !s.valid, "T3: error flag marks invalid");
        CHECK(p.samples_overflow == 1ULL && p.samples_error == 1ULL, "T3: overflow+error counted");
        m.inject_sample_flags = 0U;

        /* EAGAIN on GET_SAMPLE */
        m.eagain_on_get = 1;
        CHECK(dijun_mali_prfcnt_sample(&p, 0ULL, &s) == -EAGAIN, "T3: EAGAIN surfaced cleanly");

        dijun_mali_prfcnt_close(&p);
        CHECK(m.stop_calls == 1ULL && m.ring_mem == NULL, "T3: close stops and unmaps cleanly");
        dijun_mali_prfcnt_destroy(&p);
        CHECK(count_open_fds() == fd_before, "T3: fd_delta==0 after full session");
    }

    /* T3b: 32-bit and 64-bit counter wraparound delta math */
    CHECK(dijun_mali_prfcnt_wrap_delta(0xFFFFFFF0ULL, 0x00000010ULL, true) == 0x20ULL,
          "T3b: 32-bit wraparound delta exact");
    CHECK(dijun_mali_prfcnt_wrap_delta(UINT64_MAX - 15ULL, 10ULL, false) == 26ULL,
          "T3b: 64-bit wraparound delta exact");
    CHECK(dijun_mali_prfcnt_add_sat_u64(UINT64_MAX - 5ULL, 100ULL) == UINT64_MAX,
          "T3b: saturating add exact");

    /* T4: ENOENT / EACCES / partial-open unwind -> strict fd_delta==0 */
    {
        mock_mali_t m;
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.ops = &ops;

        mock_mali_init(&m);
        m.fail_open_errno = ENOENT;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -ENOENT, "T4: missing /dev/mali0 -> -ENOENT");
        CHECK(count_open_fds() == fd_before, "T4: fd_delta==0 on ENOENT");

        mock_mali_init(&m);
        m.fail_open_errno = EACCES;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -EACCES, "T4: permission denied -> -EACCES");
        CHECK(count_open_fds() == fd_before, "T4: fd_delta==0 on EACCES");

        mock_mali_init(&m);
        m.fail_mmap = true;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -ENOMEM, "T4: mmap fail unwinds both FDs");
        CHECK(count_open_fds() == fd_before, "T4: fd_delta==0 on mmap fail");

        mock_mali_init(&m);
        m.fail_start_errno = EIO;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == -EIO, "T4: CMD_START fail unwinds mmap+FDs");
        CHECK(m.ring_mem == NULL && count_open_fds() == fd_before, "T4: fd_delta==0 on START fail");
        dijun_mali_prfcnt_destroy(&p);
    }
}

/* ---------- T5 & T6: fas-rs 5-Class Bottleneck & Hard Anti-Fight Thermal Tests ---------- */

static dijun_fas_dvfs_input_t make_base_fas_input(uint64_t now_ms, uint32_t fps, uint64_t frame_ns)
{
    dijun_fas_dvfs_input_t in;
    memset(&in, 0, sizeof(in));
    in.now_ms = now_ms;
    in.screen_on = true;
    in.aod_doze_active = false;
    in.boot_guard_active = false;
    in.frame_valid = true;
    in.frame_time_ns = frame_ns;
    in.target_fps = fps;
    in.perf_mode = 1; /* BALANCE */
    in.thermal.thermd_alive = true;
    in.thermal.overall_level = 0;
    in.thermal.skin_level = 0;
    in.thermal.cpu_ceiling_khz[0] = 1795200ULL;
    in.thermal.cpu_ceiling_khz[1] = 1891200ULL;
    in.thermal.cpu_ceiling_khz[2] = 3398400ULL;
    in.thermal.cpu_ceiling_khz[3] = 3897600ULL;
    in.thermal.gpu_ceiling_hz = 1392000000ULL;
    in.thermal.ddr_ceiling_hz = 9600000000ULL;
    in.thermal.npu_ceiling_hz = 1200000000ULL;
    return in;
}

static void test_t5_t6_fas_dvfs_engine(void)
{
    dijun_fas_dvfs_t eng;
    CHECK(dijun_fas_dvfs_init(&eng) == 0, "T5: init ok");
    CHECK(!dijun_fas_dvfs_is_enabled(&eng), "T5: default OFF");

    /* Default OFF returns active=false */
    dijun_fas_dvfs_input_t in = make_base_fas_input(1000ULL, 120U, 10500000ULL);
    dijun_fas_dvfs_decision_t dec;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && !dec.active, "T5: OFF produces no override");

    /* Enable via conf text */
    CHECK(dijun_fas_dvfs_apply_conf_text(&eng, "mode=fas_dvfs\nprfcnt_enable=1\n"), "T5: enable via conf");
    CHECK(dijun_fas_dvfs_is_enabled(&eng), "T5: now enabled");

    /* 1. Shader compute bottleneck at 120Hz (8.33ms budget, 10.8ms frame) */
    in = make_base_fas_input(1000ULL, 120U, 10800000ULL);
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 920U;
    in.prfcnt.shader_active_permille = 880U;
    in.prfcnt.frag_iter_permille = 800U;
    in.prfcnt.l2_bw_pressure_permille = 140U;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0, "T5.1: shader eval ok");
    CHECK(dec.active && dec.bottleneck == DIJUN_FAS_BN_GPU_SHADER, "T5.1: classified GPU_SHADER");
    CHECK(dec.gpu_min_hz == 672000000ULL, "T5.1: GPU stepped +2 (441.6 -> 672 MHz)");
    CHECK(dec.ddr_min_hz == 2750000000ULL, "T5.1: DDR NOT wasted on shader bottleneck");

    /* 2. DDR / L2 external bandwidth bottleneck at 90Hz (11.11ms budget, 14.5ms frame) */
    dijun_fas_dvfs_set_enabled(&eng, false);
    dijun_fas_dvfs_set_enabled(&eng, true);
    in = make_base_fas_input(2000ULL, 90U, 14500000ULL);
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 780U;
    in.prfcnt.shader_active_permille = 500U;
    in.prfcnt.l2_bw_pressure_permille = 760U;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0, "T5.2: ddr eval ok");
    CHECK(dec.bottleneck == DIJUN_FAS_BN_DDR_BANDWIDTH, "T5.2: classified DDR_BANDWIDTH");
    CHECK(dec.ddr_min_hz == 4200000000ULL, "T5.2: DDR stepped +2 (2750 -> 4200 MHz)");
    CHECK(dec.gpu_min_hz == 441600000ULL, "T5.2: GPU stayed restrained (no blind GPU burn)");

    /* 3. CPU frontend bottleneck at 60Hz (16.67ms budget, 21.5ms frame, low GPU_ACTIVE) */
    dijun_fas_dvfs_set_enabled(&eng, false);
    dijun_fas_dvfs_set_enabled(&eng, true);
    in = make_base_fas_input(3000ULL, 60U, 21500000ULL);
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 190U;
    in.prfcnt.shader_active_permille = 150U;
    in.prfcnt.l2_bw_pressure_permille = 80U;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0, "T5.3: cpu eval ok");
    CHECK(dec.bottleneck == DIJUN_FAS_BN_CPU_FRONTEND, "T5.3: classified CPU_FRONTEND");
    CHECK(dec.cpu_min_khz[2] > 1900800ULL && dec.cpu_min_khz[3] > 2198400ULL,
          "T5.3: CPU big/prime stepped up");
    CHECK(dec.gpu_min_hz <= 334230000ULL, "T5.3: GPU relaxed to save power");

    /* 4. Consecutive steady slack (<80% budget) anti-ping-pong debounce + smooth step-down */
    in = make_base_fas_input(4000ULL, 120U, 10800000ULL);
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 900U;
    in.prfcnt.shader_active_permille = 860U;
    for (int k = 0; k < 2; k++) {
        in.now_ms = 4000ULL + (uint64_t)k * 20ULL;
        (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
    }
    uint64_t peak_gpu = dec.gpu_min_hz;
    CHECK(peak_gpu >= 672000000ULL, "T5.4: ramped GPU before slack test");

    /* Frames 1..5 under 0.80 * budget (5.5ms < 6.66ms): MUST hold (anti-ping-pong) */
    for (unsigned f = 1U; f < DIJUN_FAS_SLACK_DEBOUNCE_FRAMES; f++) {
        in = make_base_fas_input(4200ULL + f * 30ULL, 120U, 5500000ULL);
        in.prfcnt.valid = true;
        (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
        CHECK(dec.gpu_min_hz == peak_gpu, "T5.4: no premature ping-pong step-down");
    }
    /* Frame 6 after cooldown -> smooth -1 OPP step-down */
    in = make_base_fas_input(4500ULL, 120U, 5500000ULL);
    in.prfcnt.valid = true;
    (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
    CHECK(dec.bottleneck == DIJUN_FAS_BN_STEADY_SLACK && dec.gpu_min_hz < peak_gpu,
          "T5.4: smooth debounced step-down after N steady slack frames");

    /* 5. OOM_STALL & CACHE_FLUSH_CYCLES telemetry + no blind GPU max slam */
    dijun_fas_dvfs_set_enabled(&eng, false);
    dijun_fas_dvfs_set_enabled(&eng, true);
    in = make_base_fas_input(5000ULL, 120U, 11000000ULL);
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 700U;
    in.prfcnt.shader_active_permille = 420U;
    in.prfcnt.oom_stall = 35000ULL;
    in.prfcnt.cache_flush_cycles = 220000ULL;
    in.prfcnt.cache_flush_permille = 260U;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0, "T5.5: oom+flush eval ok");
    CHECK(dec.bottleneck == DIJUN_FAS_BN_OOM_OR_CACHE_FLUSH, "T5.5: classified OOM_OR_CACHE_FLUSH");
    CHECK(dec.gpu_min_hz == 441600000ULL, "T5.5: GPU NOT blindly slammed on OOM/CacheFlush");
    dijun_fas_dvfs_telemetry_t telem;
    dijun_fas_dvfs_get_telemetry(&eng, &telem);
    CHECK(telem.oom_stall_events >= 1ULL && telem.cache_flush_spike_events >= 1ULL &&
          telem.max_cache_flush_permille == 260U,
          "T5.5: U-2d A/B telemetry recorded");

    /* T6: Hard anti-fight thermd ceiling invariants (NEVER exceed by 1 Hz!) */
    for (int lvl = 0; lvl < 5; lvl++) {
        static const uint64_t k_gpu_caps[5] = { 1392000000ULL, 960000000ULL, 806400000ULL, 556800000ULL, 441600000ULL };
        static const uint64_t k_ddr_caps[5] = { 9600000000ULL, 8533000000ULL, 6400000000ULL, 4200000000ULL, 2750000000ULL };
        static const uint64_t k_p4_caps[5]  = { 3398400ULL, 2928000ULL, 2380800ULL, 1900800ULL, 1344000ULL };
        static const uint64_t k_p8_caps[5]  = { 3897600ULL, 3398400ULL, 2793600ULL, 2198400ULL, 1891200ULL };
        static const uint64_t k_npu_caps[5] = { 1200000000ULL, 855000000ULL, 538000000ULL, 355000000ULL, 177000000ULL };

        in = make_base_fas_input(6000ULL + (uint64_t)lvl * 100ULL, 120U, 15000000ULL);
        in.jank_streak = 4U;
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = 980U;
        in.prfcnt.shader_active_permille = 950U;
        in.prfcnt.l2_bw_pressure_permille = 900U;
        in.thermal.thermd_alive = true;
        in.thermal.overall_level = lvl;
        in.thermal.gpu_ceiling_hz = k_gpu_caps[lvl];
        in.thermal.ddr_ceiling_hz = k_ddr_caps[lvl];
        in.thermal.cpu_ceiling_khz[2] = k_p4_caps[lvl];
        in.thermal.cpu_ceiling_khz[3] = k_p8_caps[lvl];
        in.thermal.npu_ceiling_hz = k_npu_caps[lvl];

        for (int rep = 0; rep < 6; rep++) {
            in.now_ms += 16ULL;
            (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
            CHECK(dec.gpu_min_hz <= k_gpu_caps[lvl] && dec.gpu_max_hz <= k_gpu_caps[lvl],
                  "T6: GPU strictly <= thermd ceiling");
            CHECK(dec.ddr_min_hz <= k_ddr_caps[lvl] && dec.ddr_max_hz <= k_ddr_caps[lvl],
                  "T6: DDR strictly <= thermd ceiling");
            CHECK(dec.cpu_min_khz[2] <= k_p4_caps[lvl] && dec.cpu_max_khz[2] <= k_p4_caps[lvl],
                  "T6: CPU P4 strictly <= thermd ceiling");
            CHECK(dec.cpu_min_khz[3] <= k_p8_caps[lvl] && dec.cpu_max_khz[3] <= k_p8_caps[lvl],
                  "T6: CPU P8 strictly <= thermd ceiling");
            CHECK(dec.npu_max_hz <= k_npu_caps[lvl], "T6: NPU strictly <= thermd ceiling");
        }
    }

    /* T6b: thermd_alive == false -> mandatory conservative fail-closed caps */
    in = make_base_fas_input(7000ULL, 120U, 15000000ULL);
    in.jank_streak = 5U;
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 990U;
    in.prfcnt.shader_active_permille = 990U;
    in.thermal.thermd_alive = false;
    in.thermal.gpu_ceiling_hz = 0ULL;
    in.thermal.ddr_ceiling_hz = 0ULL;
    for (int rep = 0; rep < 8; rep++) {
        in.now_ms += 16ULL;
        (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
        CHECK(dec.fail_safe_active, "T6b: fail_safe_active when thermd offline");
        CHECK(dec.gpu_max_hz <= 806400000ULL && dec.gpu_min_hz <= 806400000ULL,
              "T6b: fail-closed GPU <= 806.4 MHz");
        CHECK(dec.ddr_max_hz <= 6400000000ULL && dec.ddr_min_hz <= 6400000000ULL,
              "T6b: fail-closed DDR <= 6400 MHz");
        CHECK(dec.cpu_max_khz[3] <= 2793600ULL, "T6b: fail-closed P8 <= 2793.6 MHz");
    }

    /* T6c: shell_frame thermal throttling forces immediate THERMAL_YIELD */
    in = make_base_fas_input(8000ULL, 120U, 15000000ULL);
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 950U;
    in.prfcnt.shader_active_permille = 950U;
    in.thermal.thermd_alive = true;
    in.thermal.shell_frame_active = true;
    in.thermal.skin_level = 2;
    (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
    CHECK(dec.thermal_yield_active && dec.bottleneck == DIJUN_FAS_BN_THERMAL_YIELD,
          "T6c: shell_frame triggers THERMAL_YIELD");
    CHECK(dec.gpu_max_hz <= 556800000ULL && dec.ddr_max_hz <= 4200000000ULL,
          "T6c: shell_frame caps GPU<=556.8MHz DDR<=4200MHz");

    /* T6d: Strict write-path whitelist guard */
    CHECK(dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq"),
          "T6d: allow policy4 scaling_min_freq");
    CHECK(dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/sys/class/devfreq/gpufreq/max_freq"),
          "T6d: allow gpufreq max_freq");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/sys/class/thermal/thermal_zone0/trip_point_0_temp"),
          "T6d: reject thermal_zone write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/sys/class/hw_thermal/temp/shell_frame/temp"),
          "T6d: reject shell_frame write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/data/vendor/dijun/thermal_ceiling.conf"),
          "T6d: reject thermal_ceiling.conf write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/sys/class/devfreq/../../etc/passwd"),
          "T6d: reject .. traversal");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("/tmp_sr",
          "/tmp_sr/sys/class/power_supply/battery/constant_charge_current"),
          "T6d: reject charger/power_supply write");

    dijun_fas_dvfs_destroy(&eng);
}

/* ---------- T7: Real dijun_xring_perf_daemon End-to-End Integration Test ---------- */

static void setup_synthetic_sysroot(const char *root)
{
    char p[PATH_MAX];
    /* Display ON, boot completed */
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);
    write_file_str(p, "1024\n");
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    write_file_str(p, "1024\n");
    snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/bl_power", root);
    write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/proc/uptime", root);
    write_file_str(p, "200.00 100.00\n");

    /* 4 CPU clusters */
    static const struct { int id; const char *cpus; const char *opps; const char *minf; const char *maxf; } k_c[4] = {
        { 0, "0 1", "334230 643200 835200 1036800 1228800 1411200 1603200 1795200\n", "334230\n", "1795200\n" },
        { 2, "2 3", "417790 844800 1017600 1200000 1363200 1536000 1718400 1891200\n", "417790\n", "1891200\n" },
        { 4, "4 5 6 7", "691200 940800 1344000 1555200 1728000 1900800 2083200 2380800 2544000 2812800 2928000 3148800 3398400\n", "691200\n", "3398400\n" },
        { 8, "8 9", "1891200 2198400 2400000 2553600 2793600 3148800 3398400 3552000 3897600\n", "1891200\n", "3897600\n" },
    };
    for (size_t i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/related_cpus", root, k_c[i].id);
        write_file_str(p, k_c[i].cpus);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", root, k_c[i].id);
        write_file_str(p, k_c[i].opps);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", root, k_c[i].id);
        write_file_str(p, k_c[i].minf);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", root, k_c[i].id);
        write_file_str(p, k_c[i].maxf);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", root, k_c[i].id);
        write_file_str(p, k_c[i].minf);
        snprintf(p, sizeof(p), "%s/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", root, k_c[i].id);
        write_file_str(p, k_c[i].maxf);
    }

    /* GPU & DDR devfreq nodes */
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/gpufreq/available_frequencies", root);
    write_file_str(p, "52225000 104450000 156675000 208900000 278530000 334230000 441600000 556800000 672000000 806400000 960000000 1075200000 1200000000 1296000000 1392000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/gpufreq/min_freq", root);
    write_file_str(p, "52225000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/gpufreq/max_freq", root);
    write_file_str(p, "1392000000\n");

    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/available_frequencies", root);
    write_file_str(p, "836000000 1672000000 2133000000 2750000000 3608000000 4200000000 5472000000 6400000000 8533000000 9600000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/available_governors", root);
    write_file_str(p, "powersave performance\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/governor", root);
    write_file_str(p, "powersave\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/min_freq", root);
    write_file_str(p, "836000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/devfreq/ddr_devfreq/max_freq", root);
    write_file_str(p, "9600000000\n");

    /* Cool skin/die thermal zones */
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/type", root);
    write_file_str(p, "quiet_therm\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/temp", root);
    write_file_str(p, "32000\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/type", root);
    write_file_str(p, "battery\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/temp", root);
    write_file_str(p, "30000\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone2/type", root);
    write_file_str(p, "soc-thermal\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone2/temp", root);
    write_file_str(p, "42000\n");

    /* Config dir + thermd ceiling L0 */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/perf_mode.conf", root);
    write_file_str(p, "balance\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    write_file_str(p,
        "proto_version=1\n"
        "thermd_alive=1\n"
        "overall_level=0\n"
        "skin_level=0\n"
        "policy0_ceiling_khz=1795200\n"
        "policy2_ceiling_khz=1891200\n"
        "policy4_ceiling_khz=3398400\n"
        "policy8_ceiling_khz=3897600\n"
        "gpu_ceiling_hz=1392000000\n"
        "ddr_ceiling_hz=9600000000\n"
        "npu_ceiling_hz=1200000000\n");
}

static void write_frame_telemetry_page(const char *root, uint64_t now_ms,
                                       uint64_t frame_ns, uint32_t hz,
                                       uint32_t jank_streak, uint64_t commits)
{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s%s", root, DIJUN_FRAME_TELEMETRY_PATH);
    char parent[PATH_MAX];
    snprintf(parent, sizeof(parent), "%s", p);
    char *sl = strrchr(parent, '/');
    if (sl) { *sl = '\0'; mkdir_p(parent); }

    int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return;
    if (ftruncate(fd, (off_t)DIJUN_FRAME_TELEMETRY_PAGE_BYTES) != 0) {
        close(fd);
        return;
    }
    struct dijun_frame_telemetry_page *pg =
        (struct dijun_frame_telemetry_page *)mmap(NULL, DIJUN_FRAME_TELEMETRY_PAGE_BYTES,
                                                  PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (pg == MAP_FAILED) return;

    struct dijun_frame_telemetry_sample s;
    memset(&s, 0, sizeof(s));
    s.commit_ts_ns = now_ms * 1000000ULL;
    s.present_ts_ns = now_ms * 1000000ULL;
    s.actual_frame_ns = frame_ns;
    s.target_period_ns = 1000000000ULL / (uint64_t)hz;
    s.active_refresh_hz = hz;
    s.jank_streak = jank_streak;
    s.surface_layer_count = 3U;
    s.display_power_on = 1U;
    s.total_commits = commits;
    s.total_janks = jank_streak;
    dijun_frame_telemetry_write(pg, &s);
    munmap(pg, DIJUN_FRAME_TELEMETRY_PAGE_BYTES);
}

static void test_t7_daemon_integration(const char *work_dir)
{
    int fd_before = count_open_fds();
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/daemon_sr", work_dir);
    mkdir_p(root);
    setup_synthetic_sysroot(root);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK(ctx != NULL, "T7: alloc perf_ctx_t");
    if (!ctx) return;

    CHECK(dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "T7: daemon init ok");

    mock_mali_t m;
    mock_mali_init(&m);
    dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);
    dijun_perf_daemon_set_mali_prfcnt_ops(ctx, &ops);

    /* Step 1: Default OFF -> 0 /dev/mali0 opens */
    uint64_t t = 10000ULL;
    write_frame_telemetry_page(root, t, 11000000ULL, 120U, 2U, 1ULL);
    perf_state_t st = dijun_perf_daemon_step(ctx, t, true);
    CHECK(st == PERF_STATE_INTERACTION, "T7: enters INTERACTION");
    CHECK(!dijun_fas_dvfs_is_enabled(&ctx->fas_dvfs), "T7: fas_dvfs default OFF");
    CHECK(m.open_calls == 0ULL, "T7: 0 /dev/mali0 opens when default OFF");

    /* Step 2: Hot-enable via fas_dvfs.conf + Shader bottleneck -> GPU ramps up */
    char conf_p[PATH_MAX], gpu_min_p[PATH_MAX], gpu_max_p[PATH_MAX], ddr_min_p[PATH_MAX], ddr_max_p[PATH_MAX];
    snprintf(conf_p, sizeof(conf_p), "%s/data/vendor/dijun/fas_dvfs.conf", root);
    snprintf(gpu_min_p, sizeof(gpu_min_p), "%s/sys/class/devfreq/gpufreq/min_freq", root);
    snprintf(gpu_max_p, sizeof(gpu_max_p), "%s/sys/class/devfreq/gpufreq/max_freq", root);
    snprintf(ddr_min_p, sizeof(ddr_min_p), "%s/sys/class/devfreq/ddr_devfreq/min_freq", root);
    snprintf(ddr_max_p, sizeof(ddr_max_p), "%s/sys/class/devfreq/ddr_devfreq/max_freq", root);

    write_file_str(conf_p, "mode=fas_dvfs\nprfcnt_enable=1\n");
    m.fe_gpu_active = 940000ULL;
    m.sc_active_per_core = 910000ULL;
    m.l2_read_per_slice = 20000ULL;
    m.l2_write_per_slice = 10000ULL;
    t += 300ULL;
    write_frame_telemetry_page(root, t, 11200000ULL, 120U, 2U, 2ULL);
    st = dijun_perf_daemon_step(ctx, t, true);
    CHECK(st == PERF_STATE_INTERACTION && m.open_calls == 1ULL && m.get_calls >= 1ULL,
          "T7: hot enable opens mali_prfcnt & samples in real step()");
    CHECK(read_u64_path(gpu_min_p) >= 672000000ULL, "T7: shader miss lifts GPU sysfs min_freq");

    /* Step 3: Switch workload to DDR/L2 bandwidth bottleneck -> DDR sysfs rises */
    m.fe_gpu_active = 780000ULL;
    m.sc_active_per_core = 480000ULL;
    m.l2_read_per_slice = 380000ULL;
    m.l2_write_per_slice = 220000ULL;
    t += 300ULL;
    write_frame_telemetry_page(root, t, 11500000ULL, 120U, 2U, 3ULL);
    st = dijun_perf_daemon_step(ctx, t, true);
    CHECK(read_u64_path(ddr_min_p) >= 4200000000ULL, "T7: L2 BW miss lifts DDR sysfs min_freq");

    /* Step 4: thermd drops ceiling to L3 (GPU=556.8MHz, DDR=4200MHz, P8=2198.4MHz) */
    char ceil_p[PATH_MAX], p8_max_p[PATH_MAX], p8_min_p[PATH_MAX];
    snprintf(ceil_p, sizeof(ceil_p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    snprintf(p8_max_p, sizeof(p8_max_p), "%s/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", root);
    snprintf(p8_min_p, sizeof(p8_min_p), "%s/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", root);
    write_file_str(ceil_p,
        "proto_version=1\n"
        "thermd_alive=1\n"
        "overall_level=3\n"
        "skin_level=2\n"
        "policy0_ceiling_khz=1228800\n"
        "policy2_ceiling_khz=1363200\n"
        "policy4_ceiling_khz=1900800\n"
        "policy8_ceiling_khz=2198400\n"
        "gpu_ceiling_hz=556800000\n"
        "ddr_ceiling_hz=4200000000\n"
        "npu_ceiling_hz=355000000\n");
    t += 300ULL;
    write_frame_telemetry_page(root, t, 14000000ULL, 120U, 3U, 4ULL);
    (void)dijun_perf_daemon_step(ctx, t, true);
    CHECK(read_u64_path(gpu_max_p) <= 556800000ULL && read_u64_path(gpu_min_p) <= 556800000ULL,
          "T7: daemon GPU sysfs strictly <= thermd L3 ceiling");
    CHECK(read_u64_path(ddr_max_p) <= 4200000000ULL && read_u64_path(ddr_min_p) <= 4200000000ULL,
          "T7: daemon DDR sysfs strictly <= thermd L3 ceiling");
    CHECK(read_u64_path(p8_max_p) <= 2198400ULL && read_u64_path(p8_min_p) <= 2198400ULL,
          "T7: daemon P8 sysfs strictly <= thermd L3 ceiling");

    /* Verify perf_daemon.status stays compact (< 2900B) AND sibling fas_dvfs.status carries full telemetry */
    char status_buf[8192] = {0};
    int sfd = open(ctx->status_path, O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) {
        ssize_t sn = read(sfd, status_buf, sizeof(status_buf) - 1U);
        (void)sn;
        close(sfd);
    }
    CHECK(strlen(status_buf) > 0U && strlen(status_buf) < 2900U,
          "T7: perf_daemon.status stays compact < 2900B");
    CHECK(strstr(status_buf, "fas_dvfs=1,1,1,") != NULL,
          "T7: perf_daemon.status carries compact fas_dvfs=1,1,1, summary");

    char fas_status_p[PATH_MAX];
    snprintf(fas_status_p, sizeof(fas_status_p), "%s/fas_dvfs.status", root);
    char fas_buf[4096] = {0};
    int ffd = open(fas_status_p, O_RDONLY | O_CLOEXEC);
    if (ffd >= 0) {
        ssize_t fn = read(ffd, fas_buf, sizeof(fas_buf) - 1U);
        (void)fn;
        close(ffd);
    }
    CHECK(strstr(fas_buf, "fas_dvfs_enabled=1\n") != NULL, "T7: fas_dvfs.status shows fas_dvfs_enabled=1");
    CHECK(strstr(fas_buf, "prfcnt_open=1\n") != NULL, "T7: fas_dvfs.status shows prfcnt_open=1");

    /* Step 5: Screen-off STANDBY closes mali_prfcnt cleanly */
    char bl_p[PATH_MAX];
    snprintf(bl_p, sizeof(bl_p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);
    write_file_str(bl_p, "0\n");
    t += 300ULL;
    st = dijun_perf_daemon_step(ctx, t, false);
    CHECK(st == PERF_STATE_STANDBY && !ctx->mali_prfcnt.open_ok,
          "T7: STANDBY closes mali_prfcnt cleanly");

    /* Step 6: Screen back on + hot rollback to stock via fas_dvfs.conf */
    write_file_str(bl_p, "1024\n");
    write_file_str(conf_p, "mode=stock\n");
    (void)unlink(fas_status_p);
    t += 300ULL;
    (void)dijun_perf_daemon_step(ctx, t, true);
    CHECK(!dijun_fas_dvfs_is_enabled(&ctx->fas_dvfs) && !dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt),
          "T7: one-click rollback to stock disables fas_dvfs & keeps prfcnt closed");
    CHECK(access(fas_status_p, F_OK) != 0,
          "T7 (P2-3): rollback to stock stops writing fas_dvfs.status");

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    CHECK(count_open_fds() == fd_before, "T7: strict fd_delta==0 after daemon destroy");
}

/* ---------- T9: P0-3 Ring-Full Recovery & Desync + P1-3 PERIODIC poll_fn Drain ---------- */

#define RING_MOCK_SLOTS       4U
#define RING_MOCK_SLOT_BYTES  (64U * 1024U)
#define RING_MOCK_TOTAL_BYTES (RING_MOCK_SLOTS * RING_MOCK_SLOT_BYTES)

typedef struct {
    pthread_mutex_t mu;
    int mali_fd;
    int prfcnt_fd;
    void *ring_mem;
    size_t ring_size;
    bool periodic_mode;
    bool reject_discard;
    int inject_get_eintr_left;
    bool force_fetch_desync;

    uint32_t write_idx;
    uint32_t read_idx;
    uint32_t fetch_idx;

    uint64_t open_calls;
    uint64_t close_calls;
    uint64_t sync_calls;
    uint64_t sync_ebusy_calls;
    uint64_t discard_calls;
    uint64_t get_calls;
    uint64_t put_calls;
    uint64_t poll_calls;
} ring_mock_t;

static void ring_mock_init(ring_mock_t *rm)
{
    memset(rm, 0, sizeof(*rm));
    pthread_mutex_init(&rm->mu, NULL);
    rm->mali_fd = -1;
    rm->prfcnt_fd = -1;
}

static void ring_mock_destroy(ring_mock_t *rm)
{
    pthread_mutex_destroy(&rm->mu);
}

static void ring_mock_write_slot_locked(ring_mock_t *rm, uint32_t seq)
{
    if (!rm->ring_mem) return;
    uint32_t slot = seq % RING_MOCK_SLOTS;
    size_t base_off = (size_t)slot * RING_MOCK_SLOT_BYTES;
    uint8_t *slot_ptr = (uint8_t *)rm->ring_mem + base_off;
    memset(slot_ptr, 0, RING_MOCK_SLOT_BYTES);

    const size_t md_stride = sizeof(struct dijun_prfcnt_metadata);
    size_t md_off = 0U;
    size_t val_off = base_off + 4096U;
    const size_t blk_bytes = MOCK_VALS_BLK * sizeof(uint64_t);

    struct dijun_prfcnt_metadata sm;
    memset(&sm, 0, sizeof(sm));
    sm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_SAMPLE;
    sm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    sm.u.sample_md.timestamp_start = 1000000000ULL + (uint64_t)seq * 8333333ULL;
    sm.u.sample_md.timestamp_end = sm.u.sample_md.timestamp_start + 8333333ULL;
    sm.u.sample_md.seq = (uint64_t)seq;
    memcpy(slot_ptr + md_off, &sm, sizeof(sm));
    md_off += md_stride;

    struct dijun_prfcnt_metadata cm;
    memset(&cm, 0, sizeof(cm));
    cm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_CLOCK;
    cm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    cm.u.clock_md.num_domains = 2U;
    cm.u.clock_md.cycles[0] = 1000000ULL;
    cm.u.clock_md.cycles[1] = 1000000ULL;
    memcpy(slot_ptr + md_off, &cm, sizeof(cm));
    md_off += md_stride;

    const uint32_t st_ok = DIJUN_PRFCNT_BLOCK_STATE_ON |
                           DIJUN_PRFCNT_BLOCK_STATE_AVAILABLE |
                           DIJUN_PRFCNT_BLOCK_STATE_NORMAL;
    uint64_t vals[MOCK_VALS_BLK];

    /* FE */
    memset(vals, 0, sizeof(vals));
    vals[DIJUN_MALI_G925_IDX_GPU_ACTIVE] = 850000ULL + (uint64_t)seq * 1000ULL;
    vals[DIJUN_MALI_G925_IDX_ITER_FRAG_ACTIVE] = 700000ULL;
    memcpy((uint8_t *)rm->ring_mem + val_off, vals, blk_bytes);
    struct dijun_prfcnt_metadata bm;
    memset(&bm, 0, sizeof(bm));
    bm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_BLOCK;
    bm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    bm.u.block_md.block_type = DIJUN_PRFCNT_BLOCK_TYPE_FE;
    bm.u.block_md.set = DIJUN_PRFCNT_SET_PRIMARY;
    bm.u.block_md.block_state = st_ok;
    bm.u.block_md.values_offset = (uint32_t)val_off;
    memcpy(slot_ptr + md_off, &bm, sizeof(bm));
    md_off += md_stride;
    val_off += blk_bytes;

    /* SHADER_CORE */
    memset(vals, 0, sizeof(vals));
    vals[DIJUN_MALI_G925_IDX_SHADER_CORE_ACTIVE] = 800000ULL;
    memcpy((uint8_t *)rm->ring_mem + val_off, vals, blk_bytes);
    memset(&bm, 0, sizeof(bm));
    bm.hdr.item_type = DIJUN_PRFCNT_SAMPLE_META_TYPE_BLOCK;
    bm.hdr.item_version = DIJUN_PRFCNT_READER_API_VERSION;
    bm.u.block_md.block_type = DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE;
    bm.u.block_md.set = DIJUN_PRFCNT_SET_PRIMARY;
    bm.u.block_md.block_state = st_ok;
    bm.u.block_md.values_offset = (uint32_t)val_off;
    memcpy(slot_ptr + md_off, &bm, sizeof(bm));
    md_off += md_stride;

    /* Sentinel */
    struct dijun_prfcnt_metadata end_md;
    memset(&end_md, 0, sizeof(end_md));
    memcpy(slot_ptr + md_off, &end_md, sizeof(end_md));
}

static int ring_mock_open(const char *path, int flags, void *user)
{
    (void)path;
    (void)flags;
    ring_mock_t *rm = (ring_mock_t *)user;
    pthread_mutex_lock(&rm->mu);
    rm->open_calls++;
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    rm->mali_fd = fd;
    rm->write_idx = 0U;
    rm->read_idx = 0U;
    rm->fetch_idx = 0U;
    pthread_mutex_unlock(&rm->mu);
    return fd;
}

static int ring_mock_close(int fd, void *user)
{
    ring_mock_t *rm = (ring_mock_t *)user;
    pthread_mutex_lock(&rm->mu);
    rm->close_calls++;
    if (fd == rm->mali_fd) rm->mali_fd = -1;
    if (fd == rm->prfcnt_fd) rm->prfcnt_fd = -1;
    pthread_mutex_unlock(&rm->mu);
    return close(fd);
}

static void *ring_mock_mmap(void *addr, size_t length, int prot, int flags,
                            int fd, off_t offset, void *user)
{
    (void)addr; (void)prot; (void)flags; (void)fd; (void)offset;
    ring_mock_t *rm = (ring_mock_t *)user;
    void *p = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        pthread_mutex_lock(&rm->mu);
        rm->ring_mem = p;
        rm->ring_size = length;
        pthread_mutex_unlock(&rm->mu);
    }
    return p;
}

static int ring_mock_munmap(void *addr, size_t length, void *user)
{
    ring_mock_t *rm = (ring_mock_t *)user;
    pthread_mutex_lock(&rm->mu);
    if (addr == rm->ring_mem) {
        rm->ring_mem = NULL;
        rm->ring_size = 0U;
    }
    pthread_mutex_unlock(&rm->mu);
    return munmap(addr, length);
}

static int ring_mock_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms, void *user)
{
    (void)timeout_ms;
    ring_mock_t *rm = (ring_mock_t *)user;
    pthread_mutex_lock(&rm->mu);
    rm->poll_calls++;
    int ready = 0;
    if (nfds >= 1U && fds != NULL) {
        fds[0].revents = 0;
        if (rm->write_idx != rm->read_idx) {
            fds[0].revents = POLLIN;
            ready = 1;
        }
    }
    pthread_mutex_unlock(&rm->mu);
    return ready;
}

static int ring_mock_ioctl(int fd, unsigned long req, void *arg, void *user)
{
    ring_mock_t *rm = (ring_mock_t *)user;
    pthread_mutex_lock(&rm->mu);
    int ret = -1;
    int err = ENOTTY;

    if (fd == rm->mali_fd) {
        if (req == DIJUN_KBASE_IOCTL_VERSION_CHECK_CSF) {
            struct dijun_kbase_ioctl_version_check *v = (struct dijun_kbase_ioctl_version_check *)arg;
            v->major = DIJUN_BASE_UK_VERSION_MAJOR;
            v->minor = DIJUN_BASE_UK_VERSION_MINOR;
            ret = 0;
        } else if (req == DIJUN_KBASE_IOCTL_SET_FLAGS) {
            ret = 0;
        } else if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_ENUM_INFO) {
            struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info *ei =
                (struct dijun_kbase_ioctl_kinstr_prfcnt_enum_info *)arg;
            const uint32_t item_cnt = 6U;
            if (ei->info_list_ptr == 0ULL) {
                ei->info_item_size = (uint32_t)sizeof(struct dijun_prfcnt_enum_item);
                ei->info_item_count = item_cnt;
                ret = 0;
            } else {
                struct dijun_prfcnt_enum_item *arr =
                    (struct dijun_prfcnt_enum_item *)(uintptr_t)ei->info_list_ptr;
                memset(arr, 0, item_cnt * sizeof(*arr));
                arr[0].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_REQUEST;
                arr[0].u.request.request_item_type = DIJUN_PRFCNT_REQUEST_MODE;
                arr[0].u.request.versions_mask = 1U;
                arr[1].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_REQUEST;
                arr[1].u.request.request_item_type = DIJUN_PRFCNT_REQUEST_ENABLE;
                arr[1].u.request.versions_mask = 1U;
                arr[2].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_SAMPLE_INFO;
                arr[2].u.sample_info.num_clock_domains = 2U;
                arr[3].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_BLOCK;
                arr[3].u.block_counter.block_type = DIJUN_PRFCNT_BLOCK_TYPE_FE;
                arr[3].u.block_counter.set = DIJUN_PRFCNT_SET_PRIMARY;
                arr[3].u.block_counter.num_instances = 1U;
                arr[3].u.block_counter.num_values = MOCK_VALS_BLK;
                arr[3].u.block_counter.counter_mask[0] = UINT64_MAX;
                arr[3].u.block_counter.counter_mask[1] = UINT64_MAX;
                arr[4].hdr.item_type = DIJUN_PRFCNT_ENUM_TYPE_BLOCK;
                arr[4].u.block_counter.block_type = DIJUN_PRFCNT_BLOCK_TYPE_SHADER_CORE;
                arr[4].u.block_counter.set = DIJUN_PRFCNT_SET_PRIMARY;
                arr[4].u.block_counter.num_instances = 1U;
                arr[4].u.block_counter.num_values = MOCK_VALS_BLK;
                arr[4].u.block_counter.counter_mask[0] = UINT64_MAX;
                arr[4].u.block_counter.counter_mask[1] = UINT64_MAX;
                arr[5].hdr.item_type = DIJUN_FLEX_LIST_TYPE_NONE;
                ret = 0;
            }
        } else if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_SETUP) {
            union dijun_kbase_ioctl_kinstr_prfcnt_setup *su =
                (union dijun_kbase_ioctl_kinstr_prfcnt_setup *)arg;
            int pfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            rm->prfcnt_fd = pfd;
            su->out.prfcnt_metadata_item_size = (uint32_t)sizeof(struct dijun_prfcnt_metadata);
            su->out.prfcnt_mmap_size_bytes = RING_MOCK_TOTAL_BYTES;
            ret = pfd;
        }
    } else if (fd == rm->prfcnt_fd) {
        if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_CMD) {
            struct dijun_prfcnt_control_cmd *c = (struct dijun_prfcnt_control_cmd *)arg;
            if (c->cmd == DIJUN_PRFCNT_CONTROL_CMD_START || c->cmd == DIJUN_PRFCNT_CONTROL_CMD_STOP) {
                ret = 0;
            } else if (c->cmd == DIJUN_PRFCNT_CONTROL_CMD_SAMPLE_SYNC) {
                rm->sync_calls++;
                /* Mirror mali_kbase_kinstr_prfcnt.c:654-662 (sample_count - 1 available) */
                if ((rm->write_idx - rm->read_idx) >= (RING_MOCK_SLOTS - 1U)) {
                    rm->sync_ebusy_calls++;
                    err = EBUSY;
                } else {
                    ring_mock_write_slot_locked(rm, rm->write_idx);
                    rm->write_idx++;
                    ret = 0;
                }
            } else if (c->cmd == DIJUN_PRFCNT_CONTROL_CMD_DISCARD) {
                rm->discard_calls++;
                if (rm->reject_discard) {
                    err = EOPNOTSUPP;
                } else if (rm->fetch_idx != rm->read_idx) {
                    rm->fetch_idx = rm->write_idx;
                    ret = 0;
                } else {
                    rm->fetch_idx = rm->write_idx;
                    rm->read_idx = rm->write_idx;
                    ret = 0;
                }
            }
        } else if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_GET_SAMPLE) {
            rm->get_calls++;
            if (rm->inject_get_eintr_left > 0) {
                rm->inject_get_eintr_left--;
                err = EINTR;
            } else if (rm->write_idx == rm->read_idx) {
                err = EINVAL;
            } else if (rm->force_fetch_desync || rm->read_idx != rm->fetch_idx) {
                err = EBUSY;
            } else {
                struct dijun_prfcnt_sample_access *sa = (struct dijun_prfcnt_sample_access *)arg;
                uint32_t slot = rm->read_idx % RING_MOCK_SLOTS;
                sa->sequence = (uint64_t)rm->read_idx;
                sa->sample_offset_bytes = (uint64_t)slot * RING_MOCK_SLOT_BYTES;
                rm->fetch_idx++;
                ret = 0;
            }
        } else if (req == DIJUN_KBASE_IOCTL_KINSTR_PRFCNT_PUT_SAMPLE) {
            rm->put_calls++;
            struct dijun_prfcnt_sample_access *sa = (struct dijun_prfcnt_sample_access *)arg;
            if (rm->write_idx == rm->read_idx || sa->sequence != (uint64_t)rm->read_idx) {
                err = EINVAL;
            } else {
                rm->read_idx = rm->fetch_idx;
                ret = 0;
            }
        }
    }

    pthread_mutex_unlock(&rm->mu);
    if (ret < 0) {
        errno = err;
    }
    return ret;
}

static dijun_mali_prfcnt_ops_t make_ring_mock_ops(ring_mock_t *rm)
{
    dijun_mali_prfcnt_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.open_fn = ring_mock_open;
    ops.close_fn = ring_mock_close;
    ops.ioctl_fn = ring_mock_ioctl;
    ops.mmap_fn = ring_mock_mmap;
    ops.munmap_fn = ring_mock_munmap;
    ops.poll_fn = ring_mock_poll;
    ops.user = rm;
    return ops;
}

static void test_t9_ring_recovery_desync_and_periodic(const char *work_dir)
{
    int fd_before = count_open_fds();

    /* T9a-1: MANUAL full-ring livelock prevention via CMD_DISCARD */
    {
        ring_mock_t rm;
        ring_mock_init(&rm);
        dijun_mali_prfcnt_ops_t ops = make_ring_mock_ops(&rm);
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.ops = &ops;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == 0, "T9a: open ring mock ok");

        /* Fill all 3 available slots via 3 failed GET_SAMPLE calls (4 EINTRs each) */
        for (int k = 0; k < 3; k++) {
            rm.inject_get_eintr_left = 4;
            dijun_mali_prfcnt_sample_t s;
            CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == -EINTR, "T9a: transient GET EINTR");
        }
        CHECK(rm.write_idx == 3U && rm.read_idx == 0U, "T9a: ring is now completely full");

        /* Next sample MUST auto-recover on the VERY FIRST call via CMD_DISCARD */
        dijun_mali_prfcnt_sample_t s;
        CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == 0,
              "T9a: full ring auto-recovers in 1 call (zero livelock)");
        CHECK(rm.sync_ebusy_calls == 1ULL && rm.discard_calls == 1ULL && s.seq == 3ULL,
              "T9a: CMD_DISCARD cleared stale slots and returned fresh seq=3");
        CHECK(rm.write_idx == 4U && rm.read_idx == 4U && rm.fetch_idx == 4U,
              "T9a: ring indices fully synchronized after recovery");
        dijun_mali_prfcnt_destroy(&p);
        ring_mock_destroy(&rm);
    }

    /* T9a-2: Fallback GET+PUT drain when CMD_DISCARD is rejected */
    {
        ring_mock_t rm;
        ring_mock_init(&rm);
        rm.reject_discard = true;
        dijun_mali_prfcnt_ops_t ops = make_ring_mock_ops(&rm);
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.ops = &ops;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == 0, "T9a2: open ok");
        for (int k = 0; k < 3; k++) {
            rm.inject_get_eintr_left = 4;
            dijun_mali_prfcnt_sample_t s;
            (void)dijun_mali_prfcnt_sample(&p, 960000000ULL, &s);
        }
        dijun_mali_prfcnt_sample_t s;
        CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == 0 && s.seq == 3ULL,
              "T9a2: fallback GET+PUT drain recovers full ring without CMD_DISCARD");
        CHECK(rm.put_calls == 4ULL && rm.read_idx == rm.write_idx, "T9a2: all 3 stale + 1 fresh PUT paired");
        dijun_mali_prfcnt_destroy(&p);
        ring_mock_destroy(&rm);
    }

    /* T9b: GET_SAMPLE == -EBUSY (read_idx != fetch_idx desync) surfaces -EBUSY & daemon self-heals */
    {
        ring_mock_t rm;
        ring_mock_init(&rm);
        dijun_mali_prfcnt_ops_t ops = make_ring_mock_ops(&rm);
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.ops = &ops;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == 0, "T9b: open ok");
        rm.force_fetch_desync = true;
        dijun_mali_prfcnt_sample_t s;
        CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == -EBUSY,
              "T9b: GET_SAMPLE -EBUSY surfaces verbatim (NOT swallowed as -EAGAIN)");
        dijun_mali_prfcnt_destroy(&p);

        /* Verify daemon closes on -EBUSY and self-heals by reopening on next step */
        char root[PATH_MAX];
        snprintf(root, sizeof(root), "%s/t9b_desync_sr", work_dir);
        mkdir_p(root);
        setup_synthetic_sysroot(root);
        perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
        CHECK(ctx != NULL && dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "T9b: daemon init");
        rm.open_calls = 0ULL;
        rm.force_fetch_desync = true;
        dijun_perf_daemon_set_mali_prfcnt_ops(ctx, &ops);
        dijun_perf_daemon_set_fas_dvfs_enabled(ctx, true);
        uint64_t t = 20000ULL;
        write_frame_telemetry_page(root, t, 11000000ULL, 120U, 2U, 1ULL);
        (void)dijun_perf_daemon_step(ctx, t, true);
        CHECK(rm.open_calls == 1ULL && !dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt),
              "T9b: daemon closes desynced mali_prfcnt immediately on -EBUSY");
        rm.force_fetch_desync = false;
        t += 100ULL;
        write_frame_telemetry_page(root, t, 11000000ULL, 120U, 2U, 2ULL);
        (void)dijun_perf_daemon_step(ctx, t, true);
        CHECK(rm.open_calls == 2ULL && dijun_mali_prfcnt_is_open(&ctx->mali_prfcnt) &&
              ctx->last_prfcnt_sample.valid,
              "T9b: daemon automatically reopens & resumes sampling after -EBUSY");
        dijun_perf_daemon_destroy(ctx);
        free(ctx);
        ring_mock_destroy(&rm);
    }

    /* T9c (P1-3): PERIODIC mode uses ops.poll_fn(timeout=0) and drains 3 queued frames to seq=2 */
    {
        ring_mock_t rm;
        ring_mock_init(&rm);
        rm.periodic_mode = true;
        dijun_mali_prfcnt_ops_t ops = make_ring_mock_ops(&rm);
        dijun_mali_prfcnt_t p;
        dijun_mali_prfcnt_cfg_t cfg;
        dijun_mali_prfcnt_init(&p);
        dijun_mali_prfcnt_cfg_default(&cfg);
        cfg.mode = DIJUN_PRFCNT_MODE_PERIODIC;
        cfg.period_ns = 8000000ULL;
        cfg.ops = &ops;
        CHECK(dijun_mali_prfcnt_open(&p, &cfg) == 0, "T9c: PERIODIC open ok");

        /* Empty queue -> poll_fn returns 0 -> -EAGAIN without GET_SAMPLE */
        dijun_mali_prfcnt_sample_t s;
        CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == -EAGAIN,
              "T9c: empty PERIODIC queue returns -EAGAIN via poll_fn");
        CHECK(rm.poll_calls == 1ULL && rm.get_calls == 0ULL,
              "T9c: poll_fn invoked and avoided unnecessary GET_SAMPLE");

        /* Pre-enqueue 3 periodic samples (seq=0, 1, 2) */
        for (uint32_t seq = 0U; seq < 3U; seq++) {
            ring_mock_write_slot_locked(&rm, seq);
            rm.write_idx++;
        }
        CHECK(dijun_mali_prfcnt_sample(&p, 960000000ULL, &s) == 0,
              "T9c: PERIODIC drain succeeds");
        CHECK(rm.poll_calls > 1ULL && s.seq == 2ULL,
              "T9c: PERIODIC drained queue to latest seq=2 via poll_fn");
        CHECK(rm.get_calls == 3ULL && rm.put_calls == 3ULL && rm.read_idx == 3U,
              "T9c: all 3 drained frames strictly paired GET+PUT");

        dijun_mali_prfcnt_destroy(&p);
        ring_mock_destroy(&rm);
    }

    CHECK(count_open_fds() == fd_before, "T9: strict fd_delta==0");
}

/* ---------- T10: P0-1 Full-Order Sysfs Write Interceptor (0 Transient Overshoot, 0 Ping-Pong) ---------- */

#define MAX_SYSFS_TRACE 128U

typedef struct {
    char     path[PATH_MAX];
    uint64_t val;
} sysfs_write_rec_t;

typedef struct {
    sysfs_write_rec_t recs[MAX_SYSFS_TRACE];
    size_t count;
} sysfs_trace_t;

static void trace_sysfs_write_cb(const char *path, const char *val, void *user)
{
    sysfs_trace_t *tr = (sysfs_trace_t *)user;
    if (!tr || !path || !val) return;
    /* Record only CPU cpufreq & devfreq frequency writes */
    if (!strstr(path, "scaling_min_freq") && !strstr(path, "scaling_max_freq") &&
        !strstr(path, "/min_freq") && !strstr(path, "/max_freq")) {
        return;
    }
    if (tr->count < MAX_SYSFS_TRACE) {
        snprintf(tr->recs[tr->count].path, sizeof(tr->recs[tr->count].path), "%s", path);
        tr->recs[tr->count].val = (uint64_t)strtoull(val, NULL, 10);
        tr->count++;
    }
}

static size_t trace_count_dup_paths(const sysfs_trace_t *tr)
{
    size_t dups = 0U;
    for (size_t i = 0; i < tr->count; i++) {
        for (size_t j = i + 1U; j < tr->count; j++) {
            if (strcmp(tr->recs[i].path, tr->recs[j].path) == 0) {
                dups++;
                break;
            }
        }
    }
    return dups;
}

static void test_t10_p0_1_chronological_sysfs_interceptor(const char *work_dir)
{
    int fd_before = count_open_fds();

    /* T10a: BALANCE + thermd_alive=0 (Fail-Closed) -> 0 transient overshoot, 0 ping-pong, 100% dedup */
    {
        char root[PATH_MAX], ceil_p[PATH_MAX];
        snprintf(root, sizeof(root), "%s/t10a_failclosed", work_dir);
        mkdir_p(root);
        setup_synthetic_sysroot(root);
        /* Remove thermal_ceiling.conf so thermd_alive=0 (Fail-Closed mode) */
        snprintf(ceil_p, sizeof(ceil_p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
        (void)unlink(ceil_p);

        perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
        CHECK(ctx != NULL && dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "T10a: init");
        CHECK(!ctx->thermd_online, "T10a: thermd is offline (Fail-Closed active)");

        mock_mali_t m;
        mock_mali_init(&m);
        m.fe_gpu_active = 940000ULL;
        m.sc_active_per_core = 910000ULL;
        m.l2_read_per_slice = 20000ULL;
        m.l2_write_per_slice = 10000ULL;
        dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);
        dijun_perf_daemon_set_mali_prfcnt_ops(ctx, &ops);
        dijun_perf_daemon_set_fas_dvfs_enabled(ctx, true);

        sysfs_trace_t tr;
        memset(&tr, 0, sizeof(tr));
        ctx->test_sysfs_write_hook = trace_sysfs_write_cb;
        ctx->test_sysfs_write_user = &tr;

        /* Tick 1: thermd_alive=0 (no thermal_ceiling.conf) -> Fail-Closed caps strictly respected */
        uint64_t t = 30000ULL;
        write_frame_telemetry_page(root, t, 10500000ULL, 120U, 1U, 1ULL);
        (void)dijun_perf_daemon_step(ctx, t, true);

        bool any_breach = false;
        for (size_t i = 0; i < tr.count; i++) {
            const char *p = tr.recs[i].path;
            uint64_t v = tr.recs[i].val;
            if (strstr(p, "policy0/") && v > 1411200ULL) any_breach = true;
            if (strstr(p, "policy2/") && v > 1536000ULL) any_breach = true;
            if (strstr(p, "policy4/") && v > 2380800ULL) any_breach = true;
            if (strstr(p, "policy8/") && v > 2793600ULL) any_breach = true;
            if (strstr(p, "gpufreq/") && v > 806400000ULL) any_breach = true;
            if (strstr(p, "ddr_devfreq/") && v > 6400000000ULL) any_breach = true;
        }
        CHECK(!any_breach, "T10a: ZERO transient overshoot above Fail-Closed ceilings in Tick 1");
        CHECK(trace_count_dup_paths(&tr) == 0U, "T10a: ZERO duplicate ping-pong sysfs writes in Tick 1");

        /* Tick 2: Single-domain GPU step (+1 OPP: 556.8 -> 672.0 MHz) -> ONLY gpufreq/min_freq written! */
        memset(&tr, 0, sizeof(tr));
        uint64_t dedup_before = ctx->sysfs_dedup_hits;
        t += 100ULL;
        write_frame_telemetry_page(root, t, 10500000ULL, 120U, 1U, 2ULL);
        (void)dijun_perf_daemon_step(ctx, t, true);
        CHECK(tr.count == 1U && strstr(tr.recs[0].path, "gpufreq/min_freq") != NULL &&
              tr.recs[0].val <= 806400000ULL,
              "T10a: Tick 2 single-domain GPU step writes ONLY gpufreq/min_freq (zero ping-pong)");
        CHECK((ctx->sysfs_dedup_hits - dedup_before) >= 5ULL,
              "T10a: all unchanged CPU(4)+DDR domains 100% hit sysfs_dedup_hits");

        dijun_perf_daemon_destroy(ctx);
        free(ctx);
    }

    /* T10b: MONSTER + shell_frame (skin_level=2) + non-OPP policy4_ceiling_khz=2000000 */
    {
        char root[PATH_MAX];
        snprintf(root, sizeof(root), "%s/t10b_shell_nonopp", work_dir);
        mkdir_p(root);
        setup_synthetic_sysroot(root);

        char pm_p[PATH_MAX], ceil_p[PATH_MAX];
        snprintf(pm_p, sizeof(pm_p), "%s/data/vendor/dijun/perf_mode.conf", root);
        snprintf(ceil_p, sizeof(ceil_p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
        write_file_str(pm_p, "monster\n");
        write_file_str(ceil_p,
            "proto_version=1\n"
            "thermd_alive=1\n"
            "overall_level=2\n"
            "skin_level=2\n"
            "policy0_ceiling_khz=1411200\n"
            "policy2_ceiling_khz=1536000\n"
            "policy4_ceiling_khz=2000000\n"
            "policy8_ceiling_khz=2793600\n"
            "gpu_ceiling_hz=960000000\n"
            "ddr_ceiling_hz=6400000000\n");

        perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
        CHECK(ctx != NULL && dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "T10b: init");

        mock_mali_t m;
        mock_mali_init(&m);
        dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);
        dijun_perf_daemon_set_mali_prfcnt_ops(ctx, &ops);
        dijun_perf_daemon_set_fas_dvfs_enabled(ctx, true);

        sysfs_trace_t tr;
        memset(&tr, 0, sizeof(tr));
        ctx->test_sysfs_write_hook = trace_sysfs_write_cb;
        ctx->test_sysfs_write_user = &tr;

        uint64_t t = 40000ULL;
        write_frame_telemetry_page(root, t, 12000000ULL, 120U, 2U, 1ULL);
        (void)dijun_perf_daemon_step(ctx, t, true);

        bool any_breach = false;
        for (size_t i = 0; i < tr.count; i++) {
            const char *p = tr.recs[i].path;
            uint64_t v = tr.recs[i].val;
            if (strstr(p, "policy4/") && v > 2000000ULL) any_breach = true;
            if (strstr(p, "gpufreq/") && v > 556800000ULL) any_breach = true;
            if (strstr(p, "ddr_devfreq/") && v > 4200000000ULL) any_breach = true;
        }
        CHECK(!any_breach, "T10b: ZERO overshoot above non-OPP 2000000kHz or shell_frame 556.8MHz");
        CHECK(trace_count_dup_paths(&tr) == 0U, "T10b: ZERO duplicate ping-pong writes in MONSTER+shell_frame");

        /* Also verify stock mode (FAS-DVFS OFF) strictly floor-snaps non-OPP policy4_ceiling=2000000 -> 1900800 */
        dijun_perf_daemon_set_fas_dvfs_enabled(ctx, false);
        memset(&tr, 0, sizeof(tr));
        t += 100ULL;
        (void)dijun_perf_daemon_step(ctx, t, true);
        char p4_max_p[PATH_MAX];
        snprintf(p4_max_p, sizeof(p4_max_p), "%s/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq", root);
        CHECK(read_u64_path(p4_max_p) == 1900800ULL,
              "T10b: apply_cluster_bounds floor-snaps non-OPP 2000000kHz -> 1900800kHz (never 2083200)");

        dijun_perf_daemon_destroy(ctx);
        free(ctx);
    }

    CHECK(count_open_fds() == fd_before, "T10: strict fd_delta==0");
}

/* ---------- T11: P1-1 IDLE/No-Stream, P1-2 L2/Min-Cap, P2-1 Cooldown/OOM-Hold, P2-2 Freshness ---------- */

static bool mock_pid_probe(pid_t pid, void *user)
{
    (void)pid;
    return *(const bool *)user;
}

static void test_t11_p1_and_p2_regressions(const char *work_dir)
{
    int fd_before = count_open_fds();

    /* T11a (P1-1): IDLE & ordinary touch without frame stream -> mali open/sample=0 & stock 52.225MHz */
    {
        char root[PATH_MAX];
        snprintf(root, sizeof(root), "%s/t11a_idle", work_dir);
        mkdir_p(root);
        setup_synthetic_sysroot(root);

        perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
        CHECK(ctx != NULL && dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "T11a: init");
        mock_mali_t m;
        mock_mali_init(&m);
        dijun_mali_prfcnt_ops_t ops = make_mock_ops(&m);
        dijun_perf_daemon_set_mali_prfcnt_ops(ctx, &ops);
        dijun_perf_daemon_set_fas_dvfs_enabled(ctx, true);

        /* Screen ON, IDLE (no touch, no frame stream) */
        uint64_t t = 50000ULL;
        perf_state_t st = dijun_perf_daemon_step(ctx, t, false);
        CHECK(st == PERF_STATE_IDLE, "T11a: enters IDLE");
        CHECK(m.open_calls == 0ULL && m.get_calls == 0ULL && !ctx->fas_dvfs_decision_valid,
              "T11a: IDLE performs 0 /dev/mali0 opens/samples and keeps fas_dvfs inactive");

        /* Ordinary touch in BALANCE without active frame telemetry stream */
        t += 100ULL;
        st = dijun_perf_daemon_step(ctx, t, true);
        char gpu_min_p[PATH_MAX];
        snprintf(gpu_min_p, sizeof(gpu_min_p), "%s/sys/class/devfreq/gpufreq/min_freq", root);
        CHECK(st == PERF_STATE_INTERACTION && !ctx->fas_dvfs_decision_valid && m.open_calls == 0ULL,
              "T11a: touch without frame stream keeps fas_dvfs inactive & 0 mali opens");
        CHECK(read_u64_path(gpu_min_p) == 52225000ULL,
              "T11a: BALANCE touch without frame stream preserves 52.225 MHz GPU core-off floor");
        CHECK(dijun_perf_daemon_compute_poll_timeout_ms(ctx, st) == ctx->poll_active_ms,
              "T11a: no frame stream does not clamp poll timeout to 50ms");

        dijun_perf_daemon_destroy(ctx);
        free(ctx);
    }

    /* T11b (P1-2) & T11c (P2-1): overall_level>=2, domain level>=2, thermd_alive=0 min-cap, up-cooldown, OOM hold */
    {
        dijun_fas_dvfs_t eng;
        CHECK(dijun_fas_dvfs_init(&eng) == 0, "T11b: init");
        dijun_fas_dvfs_set_enabled(&eng, true);
        dijun_fas_dvfs_decision_t dec;

        /* P1-1 direct API: frame_valid=false -> active=false */
        dijun_fas_dvfs_input_t in = make_base_fas_input(1000ULL, 120U, 0ULL);
        in.frame_valid = false;
        CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && !dec.active,
              "T11a: evaluate(frame_valid=false) returns active=false");

        /* P1-2: overall_level == 2 -> THERMAL_YIELD (no boost) */
        in = make_base_fas_input(2000ULL, 120U, 12000000ULL);
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = 950U;
        in.prfcnt.shader_active_permille = 950U;
        in.thermal.overall_level = 2;
        in.thermal.skin_level = 0;
        CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0, "T11b: overall_level=2 eval");
        CHECK(dec.thermal_yield_active && dec.bottleneck == DIJUN_FAS_BN_THERMAL_YIELD &&
              dec.gpu_max_hz <= 806400000ULL,
              "T11b: overall_level==2 enforces THERMAL_YIELD & caps GPU <= 806.4 MHz");

        /* P1-2: domain gpu_level == 2 (overall=0) -> THERMAL_YIELD */
        in = make_base_fas_input(2100ULL, 120U, 12000000ULL);
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = 950U;
        in.prfcnt.shader_active_permille = 950U;
        in.thermal.overall_level = 0;
        in.thermal.gpu_level = 2;
        CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
              dec.thermal_yield_active && dec.bottleneck == DIJUN_FAS_BN_THERMAL_YIELD,
              "T11b: per-domain gpu_level>=2 enforces THERMAL_YIELD");

        /* P1-2: thermd_alive == false with tighter caller input_cap (441.6 MHz) -> min(806.4, 441.6) = 441.6 */
        in = make_base_fas_input(2200ULL, 120U, 12000000ULL);
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = 950U;
        in.prfcnt.shader_active_permille = 950U;
        in.thermal.thermd_alive = false;
        in.thermal.gpu_ceiling_hz = 441600000ULL;
        in.thermal.ddr_ceiling_hz = 2750000000ULL;
        in.thermal.cpu_ceiling_khz[2] = 1344000ULL;
        CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.fail_safe_active,
              "T11b: thermd_alive=false enters fail_safe");
        CHECK(dec.gpu_max_hz == 441600000ULL && dec.ddr_max_hz == 2750000000ULL &&
              dec.cpu_max_khz[2] == 1344000ULL,
              "T11b: thermd_alive=false applies min(failsafe, input_cap) strictly (never lifts 441.6->806.4)");

        /* P2-1: DIJUN_FAS_UP_COOLDOWN_MS (16ms) prevents sub-frame double-step on mild miss */
        dijun_fas_dvfs_set_enabled(&eng, false);
        dijun_fas_dvfs_set_enabled(&eng, true);
        in = make_base_fas_input(3000ULL, 120U, 9000000ULL); /* mild miss: 1.08x budget (< 1.25x hard_jank) */
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = 900U;
        in.prfcnt.shader_active_permille = 880U;
        CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.bottleneck == DIJUN_FAS_BN_GPU_SHADER,
              "T11c: first mild miss steps up");
        uint64_t gpu_after_1 = dec.gpu_min_hz;
        in.now_ms = 3008ULL; /* only 8ms later (< 16ms DIJUN_FAS_UP_COOLDOWN_MS) */
        CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.gpu_min_hz == gpu_after_1,
              "T11c: sub-16ms duplicate mild miss held by DIJUN_FAS_UP_COOLDOWN_MS");

        /* P2-1: DIJUN_FAS_OOM_HOLD_FRAMES holds GPU across follow-up frame after OOM stall */
        dijun_fas_dvfs_set_enabled(&eng, false);
        dijun_fas_dvfs_set_enabled(&eng, true);
        in = make_base_fas_input(4000ULL, 120U, 11000000ULL);
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = 700U;
        in.prfcnt.shader_active_permille = 450U;
        in.prfcnt.oom_stall = 12000ULL;
        (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
        CHECK(dec.bottleneck == DIJUN_FAS_BN_OOM_OR_CACHE_FLUSH && dec.gpu_min_hz == 441600000ULL,
              "T11c: OOM stall enters hold window");
        in.now_ms = 4030ULL;
        in.prfcnt.oom_stall = 0ULL;
        in.prfcnt.shader_active_permille = 680U;
        (void)dijun_fas_dvfs_evaluate(&eng, &in, &dec);
        CHECK(dec.bottleneck == DIJUN_FAS_BN_OOM_OR_CACHE_FLUSH && dec.gpu_min_hz == 441600000ULL,
              "T11c: DIJUN_FAS_OOM_HOLD_FRAMES holds GPU steady on next frame");

        dijun_fas_dvfs_destroy(&eng);
    }

    /* T11d (P2-2): thermd_pid + timestamp_ms active freshness vs #10B STANDBY_YIELD immunity */
    {
        char root[PATH_MAX];
        snprintf(root, sizeof(root), "%s/t11d_freshness", work_dir);
        mkdir_p(root);
        setup_synthetic_sysroot(root);

        char ceil_p[PATH_MAX], bl_p[PATH_MAX];
        snprintf(ceil_p, sizeof(ceil_p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
        snprintf(bl_p, sizeof(bl_p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);

        perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
        CHECK(ctx != NULL && dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "T11d: init");
        bool pid_alive = true;
        ctx->thermd_pid_alive_fn = mock_pid_probe;
        ctx->thermd_pid_alive_user = &pid_alive;

        /* Fresh ceiling with live PID */
        write_file_str(ceil_p,
            "proto_version=1\n"
            "thermd_alive=1\n"
            "thermd_pid=4242\n"
            "timestamp_ms=60000\n"
            "owner_mode=COOP_SYNTH\n"
            "gpu_ceiling_hz=1392000000\n");
        (void)dijun_perf_daemon_step(ctx, 61000ULL, false);
        CHECK(ctx->thermd_online, "T11d: fresh ceiling + alive PID -> thermd_online=1");

        /* Simulate dead PID (thermd crashed leaving thermd_alive=1) -> immediate Fail-Closed */
        pid_alive = false;
        (void)dijun_perf_daemon_step(ctx, 62000ULL, false);
        CHECK(!ctx->thermd_online, "T11d: dead thermd_pid immediately trips Fail-Closed");

        /* Recover with live PID + fresh timestamp, then hang > 30s while screen ON -> Fail-Closed */
        pid_alive = true;
        write_file_str(ceil_p,
            "proto_version=1\n"
            "thermd_alive=1\n"
            "thermd_pid=4243\n"
            "timestamp_ms=70000\n"
            "owner_mode=COOP_SYNTH\n"
            "gpu_ceiling_hz=1392000000\n");
        (void)dijun_perf_daemon_step(ctx, 71000ULL, false);
        CHECK(ctx->thermd_online, "T11d: recovered live thermd");
        (void)dijun_perf_daemon_step(ctx, 105000ULL, false); /* 35s stale > 30s */
        CHECK(!ctx->thermd_online, "T11d: >30s stale timestamp while screen-on trips Fail-Closed");

        /* #10B STANDBY_YIELD immunity: screen OFF for 120s without heartbeat MUST stay online */
        write_file_str(bl_p, "0\n");
        write_file_str(ceil_p,
            "proto_version=1\n"
            "thermd_alive=1\n"
            "thermd_pid=4243\n"
            "timestamp_ms=110000\n"
            "owner_mode=STANDBY_YIELD\n"
            "gpu_ceiling_hz=1392000000\n");
        (void)dijun_perf_daemon_step(ctx, 111000ULL, false);
        CHECK(ctx->thermd_online, "T11d: STANDBY_YIELD loads online");
        (void)dijun_perf_daemon_step(ctx, 230000ULL, false); /* +120s screen-off */
        CHECK(ctx->thermd_online, "T11d: #10B screen-off STANDBY_YIELD stays online without heartbeat");

        /* Wake screen -> within 15s wake grace stays online so thermd has time to refresh */
        write_file_str(bl_p, "1024\n");
        (void)dijun_perf_daemon_step(ctx, 231000ULL, true);
        CHECK(ctx->thermd_online, "T11d: post-wake grace prevents false Fail-Closed on wakeup");

        dijun_perf_daemon_destroy(ctx);
        free(ctx);
    }

    CHECK(count_open_fds() == fd_before, "T11: strict fd_delta==0");
}

/* ---------- T12: P0-2 Multi-Thread Concurrent sample + close + reopen TSan/ASan Stress ---------- */

typedef struct {
    dijun_mali_prfcnt_t *p;
    dijun_mali_prfcnt_cfg_t cfg;
    atomic_int stop;
} prfcnt_race_arg_t;

static void *prfcnt_sampler_thread(void *arg)
{
    prfcnt_race_arg_t *a = (prfcnt_race_arg_t *)arg;
    for (int i = 0; i < 600; i++) {
        dijun_mali_prfcnt_sample_t s;
        (void)dijun_mali_prfcnt_sample(a->p, 960000000ULL, &s);
    }
    return NULL;
}

static void *prfcnt_reopener_thread(void *arg)
{
    prfcnt_race_arg_t *a = (prfcnt_race_arg_t *)arg;
    for (int i = 0; i < 150; i++) {
        dijun_mali_prfcnt_close(a->p);
        (void)dijun_mali_prfcnt_open(a->p, &a->cfg);
    }
    return NULL;
}

static void *prfcnt_stats_thread(void *arg)
{
    prfcnt_race_arg_t *a = (prfcnt_race_arg_t *)arg;
    for (int i = 0; i < 600; i++) {
        bool open_ok = false;
        uint64_t ok = 0ULL;
        (void)dijun_mali_prfcnt_is_open(a->p);
        dijun_mali_prfcnt_get_stats(a->p, &open_ok, &ok);
    }
    return NULL;
}

static void test_t12_p0_2_prfcnt_tsan_stress(void)
{
    int fd_before = count_open_fds();
    ring_mock_t rm;
    ring_mock_init(&rm);
    dijun_mali_prfcnt_ops_t ops = make_ring_mock_ops(&rm);

    dijun_mali_prfcnt_t p;
    dijun_mali_prfcnt_init(&p);
    prfcnt_race_arg_t a;
    memset(&a, 0, sizeof(a));
    a.p = &p;
    dijun_mali_prfcnt_cfg_default(&a.cfg);
    a.cfg.ops = &ops;
    CHECK(dijun_mali_prfcnt_open(&p, &a.cfg) == 0, "T12: initial open ok");

    pthread_t th[4];
    CHECK(pthread_create(&th[0], NULL, prfcnt_sampler_thread,  &a) == 0, "T12: spawn sampler 0");
    CHECK(pthread_create(&th[1], NULL, prfcnt_sampler_thread,  &a) == 0, "T12: spawn sampler 1");
    CHECK(pthread_create(&th[2], NULL, prfcnt_reopener_thread, &a) == 0, "T12: spawn close/reopen");
    CHECK(pthread_create(&th[3], NULL, prfcnt_stats_thread,    &a) == 0, "T12: spawn stats reader");

    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
    dijun_mali_prfcnt_destroy(&p);
    ring_mock_destroy(&rm);
    CHECK(count_open_fds() == fd_before, "T12: strict fd_delta==0 after concurrent sample+close+reopen");
}

/* ---------- T8: TSan High-Contention Concurrent Stress Test (>=4 Threads) ---------- */

typedef struct {
    dijun_fas_dvfs_t *eng;
    atomic_int stop;
    int worker_id;
} tsan_arg_t;

static void *tsan_toggler_thread(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < 1500; i++) {
        dijun_fas_dvfs_set_enabled(a->eng, (i & 1) != 0);
        if ((i % 17) == 0) {
            dijun_fas_dvfs_apply_conf_text(a->eng,
                ((i & 2) != 0) ? "mode=fas_dvfs\ntarget_fps=120\n" : "mode=stock\ntarget_fps=60\n");
        }
    }
    return NULL;
}

static void *tsan_eval_thread(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < 1500; i++) {
        dijun_fas_dvfs_input_t in = make_base_fas_input(10000ULL + (uint64_t)i * 8ULL,
                                                        (i & 1) ? 120U : 60U,
                                                        (i % 3 == 0) ? 11000000ULL : 5500000ULL);
        in.prfcnt.valid = true;
        in.prfcnt.gpu_active_permille = (uint32_t)((i * 37) % 1000);
        in.prfcnt.shader_active_permille = (uint32_t)((i * 53) % 1000);
        in.prfcnt.l2_bw_pressure_permille = (uint32_t)((i * 71) % 1000);
        in.thermal.thermd_alive = ((i % 5) != 0);
        in.thermal.gpu_ceiling_hz = (i % 2 == 0) ? 960000000ULL : 556800000ULL;
        in.thermal.ddr_ceiling_hz = (i % 2 == 0) ? 6400000000ULL : 4200000000ULL;
        dijun_fas_dvfs_decision_t dec;
        (void)dijun_fas_dvfs_evaluate(a->eng, &in, &dec);
        if (dec.active && in.thermal.thermd_alive) {
            if (dec.gpu_max_hz > in.thermal.gpu_ceiling_hz ||
                dec.ddr_max_hz > in.thermal.ddr_ceiling_hz) {
                atomic_store(&a->stop, 1);
            }
        }
    }
    return NULL;
}

static void *tsan_reader_thread(void *arg)
{
    tsan_arg_t *a = (tsan_arg_t *)arg;
    for (int i = 0; i < 1500; i++) {
        dijun_fas_dvfs_telemetry_t tm;
        dijun_fas_dvfs_get_telemetry(a->eng, &tm);
        (void)dijun_fas_dvfs_is_enabled(a->eng);
        (void)dijun_fas_dvfs_is_prfcnt_enabled(a->eng);
        (void)dijun_fas_bottleneck_name(tm.last_bottleneck);
    }
    return NULL;
}

static void test_t8_tsan_concurrency(void)
{
    dijun_fas_dvfs_t eng;
    CHECK(dijun_fas_dvfs_init(&eng) == 0, "T8: init ok");

    tsan_arg_t args[6];
    pthread_t th[6];
    for (int i = 0; i < 6; i++) {
        args[i].eng = &eng;
        atomic_init(&args[i].stop, 0);
        args[i].worker_id = i;
    }

    CHECK(pthread_create(&th[0], NULL, tsan_toggler_thread, &args[0]) == 0, "T8: spawn toggler 0");
    CHECK(pthread_create(&th[1], NULL, tsan_toggler_thread, &args[1]) == 0, "T8: spawn toggler 1");
    CHECK(pthread_create(&th[2], NULL, tsan_eval_thread,    &args[2]) == 0, "T8: spawn eval 0");
    CHECK(pthread_create(&th[3], NULL, tsan_eval_thread,    &args[3]) == 0, "T8: spawn eval 1");
    CHECK(pthread_create(&th[4], NULL, tsan_reader_thread,  &args[4]) == 0, "T8: spawn reader 0");
    CHECK(pthread_create(&th[5], NULL, tsan_reader_thread,  &args[5]) == 0, "T8: spawn reader 1");

    for (int i = 0; i < 6; i++) {
        pthread_join(th[i], NULL);
        CHECK(atomic_load(&args[i].stop) == 0, "T8: zero ceiling violations under concurrency");
    }

    dijun_fas_dvfs_telemetry_t tm;
    dijun_fas_dvfs_get_telemetry(&eng, &tm);
    CHECK(tm.eval_count == 3000ULL, "T8: all 3000 concurrent evaluations accounted for");
    dijun_fas_dvfs_destroy(&eng);
}

/* ---------- T13 (R6-2): /proc/<pid>/stat liveness & zero kill(..., 0) regression ---------- */

static bool is_c_ident_char(unsigned char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '_';
}

static bool is_zero_signal_arg(const char *s, size_t len)
{
    size_t b = 0, e = len;
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) b++;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) e--;
    while (e - b >= 2 && s[b] == '(' && s[e - 1] == ')') {
        int depth = 0;
        bool wraps = true;
        for (size_t i = b; i < e - 1; i++) {
            if (s[i] == '(') depth++;
            else if (s[i] == ')') {
                depth--;
                if (depth == 0) {
                    wraps = false;
                    break;
                }
            }
        }
        if (!wraps) break;
        b++;
        e--;
        while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) b++;
        while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) e--;
    }
    if (b >= e) return false;
    char tmp[32];
    size_t n = e - b;
    if (n >= sizeof(tmp)) return false;
    memcpy(tmp, s + b, n);
    tmp[n] = '\0';
    return strcmp(tmp, "0") == 0 || strcmp(tmp, "0U") == 0 || strcmp(tmp, "0u") == 0 ||
           strcmp(tmp, "0L") == 0 || strcmp(tmp, "0l") == 0 || strcmp(tmp, "0UL") == 0 ||
           strcmp(tmp, "0ul") == 0 || strcmp(tmp, "0x0") == 0 || strcmp(tmp, "0X0") == 0;
}

static bool scan_c_source_kill_calls(const char *path, int *out_kill_zero, int *out_kill_nonzero)
{
    *out_kill_zero = 0;
    *out_kill_nonzero = 0;
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 16L * 1024L * 1024L) {
        fclose(fp);
        return false;
    }
    rewind(fp);
    char *raw = (char *)malloc((size_t)sz + 1U);
    char *clean = (char *)malloc((size_t)sz + 1U);
    if (!raw || !clean) {
        free(raw);
        free(clean);
        fclose(fp);
        return false;
    }
    size_t rd = fread(raw, 1U, (size_t)sz, fp);
    fclose(fp);
    if (rd != (size_t)sz) {
        free(raw);
        free(clean);
        return false;
    }
    raw[sz] = '\0';

    /* Strip comments and string/char literals while preserving layout */
    size_t n = (size_t)sz;
    enum { ST_CODE, ST_LINE_CMT, ST_BLK_CMT, ST_STR, ST_CHR } st = ST_CODE;
    for (size_t i = 0; i < n; i++) {
        char c = raw[i];
        char nx = (i + 1U < n) ? raw[i + 1U] : '\0';
        if (st == ST_CODE) {
            if (c == '/' && nx == '/') {
                clean[i] = ' ';
                clean[i + 1U] = ' ';
                i++;
                st = ST_LINE_CMT;
            } else if (c == '/' && nx == '*') {
                clean[i] = ' ';
                clean[i + 1U] = ' ';
                i++;
                st = ST_BLK_CMT;
            } else if (c == '"') {
                clean[i] = ' ';
                st = ST_STR;
            } else if (c == '\'') {
                clean[i] = ' ';
                st = ST_CHR;
            } else {
                clean[i] = c;
            }
        } else if (st == ST_LINE_CMT) {
            clean[i] = (c == '\n') ? '\n' : ' ';
            if (c == '\n') st = ST_CODE;
        } else if (st == ST_BLK_CMT) {
            if (c == '*' && nx == '/') {
                clean[i] = ' ';
                clean[i + 1U] = ' ';
                i++;
                st = ST_CODE;
            } else {
                clean[i] = (c == '\n') ? '\n' : ' ';
            }
        } else if (st == ST_STR || st == ST_CHR) {
            char quote = (st == ST_STR) ? '"' : '\'';
            if (c == '\\' && i + 1U < n) {
                clean[i] = ' ';
                clean[i + 1U] = ' ';
                i++;
            } else {
                clean[i] = ' ';
                if (c == quote) st = ST_CODE;
            }
        }
    }
    clean[n] = '\0';
    free(raw);

    for (size_t i = 0; i + 5U <= n; i++) {
        if (memcmp(clean + i, "kill", 4U) != 0) continue;
        if (i > 0 && (is_c_ident_char((unsigned char)clean[i - 1U]) ||
                      clean[i - 1U] == '.' || clean[i - 1U] == '>')) {
            continue;
        }
        if (is_c_ident_char((unsigned char)clean[i + 4U])) continue;
        size_t p = i + 4U;
        while (p < n && (clean[p] == ' ' || clean[p] == '\t' || clean[p] == '\r' || clean[p] == '\n')) p++;
        if (p >= n || clean[p] != '(') continue;
        p++;
        int depth = 1;
        size_t arg2_start = n;
        size_t arg2_end = n;
        while (p < n && depth > 0) {
            if (clean[p] == '(') depth++;
            else if (clean[p] == ')') {
                depth--;
                if (depth == 0) {
                    if (arg2_start < n) arg2_end = p;
                    break;
                }
            } else if (clean[p] == ',' && depth == 1 && arg2_start == n) {
                arg2_start = p + 1U;
            }
            p++;
        }
        if (arg2_start < arg2_end && arg2_end <= n) {
            if (is_zero_signal_arg(clean + arg2_start, arg2_end - arg2_start)) {
                (*out_kill_zero)++;
            } else {
                (*out_kill_nonzero)++;
            }
        }
    }
    free(clean);
    return true;
}

static void test_t13_thermd_proc_stat_probe(const char *work_dir)
{
    int fd_before = count_open_fds();
    char proc_root[PATH_MAX], pdir[PATH_MAX], pfile[PATH_MAX], lpath[PATH_MAX];
    snprintf(proc_root, sizeof(proc_root), "%s/t13_proc", work_dir);
    mkdir_p(proc_root);

    /* 1. Invalid PIDs <= 0 must always return false */
    CHECK(!proc_pid_stat_is_alive(proc_root, 0), "T13: proc_pid_stat_is_alive(0) == false");
    CHECK(!proc_pid_stat_is_alive(proc_root, -1), "T13: proc_pid_stat_is_alive(-1) == false");
    CHECK(!proc_pid_stat_is_alive(proc_root, -4242), "T13: proc_pid_stat_is_alive(-4242) == false");
    CHECK(!thermd_pid_is_alive(NULL, 0), "T13: thermd_pid_is_alive(NULL, 0) == false");
    CHECK(!thermd_pid_is_alive(NULL, -1), "T13: thermd_pid_is_alive(NULL, -1) == false");
    CHECK(!thermd_pid_is_alive(NULL, -999), "T13: thermd_pid_is_alive(NULL, -999) == false");
    CHECK(!proc_pid_stat_is_alive(NULL, getpid()), "T13: proc_pid_stat_is_alive(NULL, self) == false");

    /* 2. Synthetic /proc/<pid>/stat state parsing (S/R/Z/X/x/malformed/ENOENT/symlink) */
    snprintf(pdir, sizeof(pdir), "%s/4242", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4242 (dijun_thermd) S 1 4242 4242 0 -1 0 0 0 0 0 0 0 0\n");
    CHECK(proc_pid_stat_is_alive(proc_root, 4242), "T13: synthetic S state -> alive");

    snprintf(pdir, sizeof(pdir), "%s/4243", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4243 (my (fake) proc) R 1 4243 4243 0 -1 0\n");
    CHECK(proc_pid_stat_is_alive(proc_root, 4243), "T13: synthetic R state with parens in comm -> alive");

    snprintf(pdir, sizeof(pdir), "%s/4244", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4244 (my (fake) proc) Z 1 4244 4244 0 -1 0\n");
    CHECK(!proc_pid_stat_is_alive(proc_root, 4244), "T13: synthetic Z zombie with parens in comm -> dead");

    snprintf(pdir, sizeof(pdir), "%s/4245", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4245 (dead_x) X 1 4245 4245 0 -1 0\n");
    CHECK(!proc_pid_stat_is_alive(proc_root, 4245), "T13: synthetic X state -> dead");

    snprintf(pdir, sizeof(pdir), "%s/4246", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4246 (dead_lx) x 1 4246 4246 0 -1 0\n");
    CHECK(!proc_pid_stat_is_alive(proc_root, 4246), "T13: synthetic x state -> dead");

    snprintf(pdir, sizeof(pdir), "%s/4247", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4247 (truncated");
    CHECK(!proc_pid_stat_is_alive(proc_root, 4247), "T13: malformed stat without ')' -> dead");

    snprintf(pdir, sizeof(pdir), "%s/4248", proc_root);
    mkdir_p(pdir);
    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    write_file_str(pfile, "4248 (nostate)");
    CHECK(!proc_pid_stat_is_alive(proc_root, 4248), "T13: malformed stat without state -> dead");

    CHECK(!proc_pid_stat_is_alive(proc_root, 4999), "T13: missing PID (ENOENT) -> dead");

    snprintf(pdir, sizeof(pdir), "%s/4249", proc_root);
    mkdir_p(pdir);
    snprintf(lpath, sizeof(lpath), "%s/stat", pdir);
    snprintf(pfile, sizeof(pfile), "%s/4242/stat", proc_root);
    (void)unlink(lpath);
    CHECK(symlink(pfile, lpath) == 0, "T13: create symlink stat fixture");
    CHECK(!proc_pid_stat_is_alive(proc_root, 4249), "T13: O_NOFOLLOW rejects symlink stat");

    if (geteuid() != 0) {
        snprintf(pdir, sizeof(pdir), "%s/4250", proc_root);
        mkdir_p(pdir);
        snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
        write_file_str(pfile, "4250 (dontaudit_sim) S 1 4250 4250 0 -1 0\n");
        CHECK(chmod(pfile, 0000) == 0, "T13: chmod 000 for EACCES simulation");
        CHECK(proc_pid_stat_is_alive(proc_root, 4250),
              "T13: EACCES (SELinux dontaudit on existing PID) -> treated as alive");
        (void)chmod(pfile, 0644);
    }

    /* 3. Real host /proc/<pid>/stat check: self, live child, zombie child, reaped PID */
    CHECK(thermd_pid_is_alive(NULL, getpid()), "T13: thermd_pid_is_alive(self) == true");
    int pfd[2] = {-1, -1};
    CHECK(pipe(pfd) == 0, "T13: create child sync pipe");
    pid_t child = fork();
    CHECK(child >= 0, "T13: fork child ok");
    if (child == 0) {
        char b = 0;
        close(pfd[1]);
        (void)read(pfd[0], &b, 1);
        close(pfd[0]);
        _exit(0);
    }
    close(pfd[0]);
    CHECK(thermd_pid_is_alive(NULL, child), "T13: live child PID -> true");
    close(pfd[1]);
    bool saw_zombie = false;
    for (int i = 0; i < 200; i++) {
        if (!thermd_pid_is_alive(NULL, child)) {
            saw_zombie = true;
            break;
        }
        struct timespec ts = {0, 5000000L}; /* 5 ms */
        (void)nanosleep(&ts, NULL);
    }
    CHECK(saw_zombie, "T13: un-reaped zombie child PID -> false");
    int wst = 0;
    while (waitpid(child, &wst, 0) < 0 && errno == EINTR) {}
    CHECK(!thermd_pid_is_alive(NULL, child), "T13: reaped child PID -> false");

    /* 4. Synthetic sys_root isolation still ignores host PID table */
    {
        perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
        CHECK(ctx != NULL, "T13: alloc ctx");
        if (ctx) {
            snprintf(ctx->sys_root, sizeof(ctx->sys_root), "%s", proc_root);
            CHECK(!thermd_pid_is_alive(ctx, 0), "T13: sys_root ctx still rejects pid<=0");
            CHECK(thermd_pid_is_alive(ctx, 4999), "T13: sys_root ctx without hook stays isolated");
            free(ctx);
        }
    }

    /* 5. Static source regression guard: zero kill(..., 0) calls, preserve SIGKILL */
    {
        char fake_c[PATH_MAX];
        snprintf(fake_c, sizeof(fake_c), "%s/fake_kill_scan.c", proc_root);
        write_file_str(fake_c,
            "/* kill(pid, 0); */\n"
            "// kill(pid, 0U);\n"
            "const char *s = \"kill(pid, 0)\";\n"
            "void f(int pid) { kill(pid, 0); kill(pid, (0U)); kill(pid, SIGKILL); }\n");
        int fz = -1, fnz = -1;
        CHECK(scan_c_source_kill_calls(fake_c, &fz, &fnz) && fz == 2 && fnz == 1,
              "T13: static kill(...,0) scanner self-test catches code and skips comments/strings");

        char daemon_src[PATH_MAX];
        snprintf(daemon_src, sizeof(daemon_src), "%s", __FILE__);
        char *sl = strrchr(daemon_src, '/');
        if (sl) {
            size_t rem = sizeof(daemon_src) - (size_t)((sl + 1) - daemon_src);
            snprintf(sl + 1, rem, "../src/perf/dijun_xring_perf_daemon.c");
        } else {
            snprintf(daemon_src, sizeof(daemon_src), "../src/perf/dijun_xring_perf_daemon.c");
        }
        int kz = -1, knz = -1;
        CHECK(scan_c_source_kill_calls(daemon_src, &kz, &knz),
              "T13: opened dijun_xring_perf_daemon.c for static kill audit");
        CHECK(kz == 0, "T13: ZERO kill(..., 0) liveness probes remain in dijun_xring_perf_daemon.c");
        CHECK(knz == 1, "T13: legitimate kill(pid, SIGKILL) remains intact (count==1)");
    }

    CHECK(count_open_fds() == fd_before, "T13: strict fd_delta==0");
}

/* ---------- T14 (P3-RE): fas-rs v4.9.2 margin_fps, cooler mode, jitter, verify_freq, single-writer ---------- */
static void test_t14_fas_rs_v492_features(void)
{
    int fd_before = count_open_fds();
    dijun_fas_dvfs_t eng;
    CHECK(dijun_fas_dvfs_init(&eng) == 0, "T14: init ok");
    CHECK(!dijun_fas_dvfs_is_cooler_mode(&eng), "T14: cooler_mode default OFF");

    /* 1. Config parser supports cooler_mode, non-zero margin_fps_milli, core_temp_thresh_mc */
    CHECK(dijun_fas_dvfs_apply_conf_text(
              &eng,
              "mode=fas_dvfs\nprfcnt_enable=1\ncooler_mode=1\nmargin_fps_milli=2000\ncore_temp_thresh_mc=85000\n"),
          "T14.1: parse extended fas_dvfs.conf with non-zero margin_fps_milli");
    CHECK(dijun_fas_dvfs_is_enabled(&eng) && dijun_fas_dvfs_is_cooler_mode(&eng),
          "T14.1: cooler_mode enabled via conf");

    /* 2. Cooler full-throughput mode boosts promptly (8ms cooldown) while <= thermd ceiling */
    dijun_fas_dvfs_decision_t dec;
    dijun_fas_dvfs_input_t in = make_base_fas_input(10000ULL, 120U, 8800000ULL);
    in.perf_mode = 1;
    in.prfcnt.valid = true;
    in.prfcnt.gpu_active_permille = 920U;
    in.prfcnt.shader_active_permille = 880U;
    in.core_temp_mc = 70000;
    in.thermal.thermd_alive = true;
    in.thermal.gpu_ceiling_hz = 1075200000ULL;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0, "T14.2: cooler tick 1");
    CHECK(dec.cooler_active && !dec.cooler_revoked_by_thermal, "T14.2: cooler_active == true");
    CHECK(dec.eff_margin_fps_milli == 0U, "T14.2: cooler forces margin_fps == 0");
    CHECK(dec.critical_cluster_mask == (DIJUN_FAS_CRIT_CLUSTER_P4_BIT | DIJUN_FAS_CRIT_CLUSTER_P8_BIT),
          "T14.2: critical cluster mask covers P4+P8");
    uint64_t gpu_t1 = dec.gpu_min_hz;
    CHECK(gpu_t1 == 672000000ULL, "T14.2: cooler steps +2 on mild miss");
    in.now_ms = 10008ULL; /* 8ms >= DIJUN_FAS_COOLER_UP_COOLDOWN_MS */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.gpu_min_hz > gpu_t1 &&
          dec.gpu_min_hz <= 1075200000ULL && dec.gpu_max_hz <= 1075200000ULL,
          "T14.2: cooler 8ms cooldown boost still clamped <= thermd ceiling");

    /* 3. Over-temp & shell_frame & thermd offline immediately revoke cooler mode and restore explicit margin */
    in.now_ms = 11500ULL;
    in.core_temp_mc = 90000; /* > 85000 threshold */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          !dec.cooler_active && dec.cooler_revoked_by_thermal &&
          dec.eff_margin_fps_milli == 4000U &&
          dec.temp_fps_offset_milli == -100 && dec.fps_offset_milli == -100,
          "T14.3a: core_temp_thresh_mc revokes cooler, restores explicit margin=4000m, trims -100m");

    in.now_ms = 11600ULL;
    in.core_temp_mc = 65000;
    in.thermal.shell_frame_active = true;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          !dec.cooler_active && dec.cooler_revoked_by_thermal &&
          dec.thermal_yield_active && dec.gpu_max_hz <= 556800000ULL,
          "T14.3b: shell_frame revokes cooler and clamps <= 556.8MHz");

    in.now_ms = 11700ULL;
    in.thermal.shell_frame_active = false;
    in.thermal.thermd_alive = false;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          !dec.cooler_active && dec.cooler_revoked_by_thermal && dec.fail_safe_active,
          "T14.3c: thermd offline revokes cooler into Fail-Closed");

    /* 4. Default balance margin_fps scales linearly: 60Hz=1.0fps vs 120Hz=2.0fps */
    CHECK(dijun_fas_dvfs_apply_conf_text(&eng, "mode=fas_dvfs\nprfcnt_enable=1\n"), "T14.4: reset default balance");
    in = make_base_fas_input(12000ULL, 60U, 16800000ULL);
    in.perf_mode = 1;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.eff_margin_fps_milli == 1000U && dec.bottleneck == DIJUN_FAS_BN_NONE,
          "T14.4a: 60Hz balance margin_fps=1.0 absorbs 16.8ms (<16.95ms)");
    in = make_base_fas_input(12050ULL, 120U, 8400000ULL);
    in.perf_mode = 1;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.eff_margin_fps_milli == 2000U && dec.bottleneck == DIJUN_FAS_BN_NONE,
          "T14.4b: 120Hz balance margin_fps=2.0 absorbs 8.40ms (<8.47ms)");

    /* 5. util_max_permille hysteresis & verify_freq 3s closed-loop sampling */
    in = make_base_fas_input(13200ULL, 120U, 8300000ULL);
    in.util_max_permille = 450U; /* <= 550 -> -0.1 fps */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.fps_offset_milli == -100,
          "T14.5a: util_max <= 550 trims fps_offset -100m");
    in.now_ms = 14300ULL;
    in.util_max_permille = 750U; /* >= 650 -> +0.1 fps */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.fps_offset_milli == 0,
          "T14.5b: util_max >= 650 recovers fps_offset to 0");
    in.now_ms = 15400ULL;
    in.util_max_permille = 50U; /* <= 100 -> instant reset */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 && dec.fps_offset_milli == 0,
          "T14.5c: util_max <= 100 resets fps_offset");

    CHECK(dijun_fas_dvfs_verify_freq_effect(&eng, 2U, 1900800ULL, 1900800ULL, 16000ULL),
          "T14.5d: verify_freq accepts matching OPP");
    CHECK(dijun_fas_dvfs_verify_freq_effect(&eng, 2U, 1900800ULL, 691200ULL, 17000ULL),
          "T14.5e: verify_freq respects 3s sampling interval");
    CHECK(!dijun_fas_dvfs_verify_freq_effect(&eng, 2U, 1900800ULL, 691200ULL, 19500ULL),
          "T14.5f: verify_freq flags out-of-band mismatch after 3s");

    /* 5g. Independent util_fps_offset_milli & temp_fps_offset_milli under high-load over-temp + low-load reset */
    CHECK(dijun_fas_dvfs_apply_conf_text(
              &eng, "mode=fas_dvfs\nprfcnt_enable=1\ncore_temp_thresh_mc=85000\n"),
          "T14.5g: configure core_temp_thresh_mc=85000");
    in = make_base_fas_input(20000ULL, 120U, 8300000ULL);
    in.util_max_permille = 900U;
    in.core_temp_mc = 90000;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.util_fps_offset_milli == 0 && dec.temp_fps_offset_milli == -100 &&
          dec.fps_offset_milli == -100,
          "T14.5g: tick1 high-load + over-temp does not cancel");
    in.now_ms = 21100ULL;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.util_fps_offset_milli == 0 && dec.temp_fps_offset_milli == -200 &&
          dec.fps_offset_milli == -200,
          "T14.5g: tick2 accumulates temp offset -200m");
    in.now_ms = 22200ULL;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.util_fps_offset_milli == 0 && dec.temp_fps_offset_milli == -300 &&
          dec.fps_offset_milli == -300,
          "T14.5g: tick3 accumulates temp offset -300m");
    in.now_ms = 23300ULL;
    in.util_max_permille = 50U; /* low-load reset MUST NOT wipe thermal offset */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.util_fps_offset_milli == 0 && dec.temp_fps_offset_milli == -400 &&
          dec.fps_offset_milli == -400,
          "T14.5g: util<=100 reset preserves thermal offset");
    in.now_ms = 24400ULL;
    in.util_max_permille = 400U; /* util=-100, still hot -> temp=-500, composite=-600 */
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.util_fps_offset_milli == -100 && dec.temp_fps_offset_milli == -500 &&
          dec.fps_offset_milli == -600,
          "T14.5g: util and temp offsets compose additively");
    in.now_ms = 25500ULL;
    in.core_temp_mc = 70000; /* cooling down recovers temp only */
    in.util_max_permille = 50U;
    CHECK(dijun_fas_dvfs_evaluate(&eng, &in, &dec) == 0 &&
          dec.util_fps_offset_milli == 0 && dec.temp_fps_offset_milli == -400 &&
          dec.fps_offset_milli == -400,
          "T14.5g: cooling recovers temp offset independently");

    /* 5h. Per-cluster independent 3s verify_freq throttling across all 4 CPU clusters at same timestamp */
    dijun_fas_dvfs_telemetry_t tm_before;
    dijun_fas_dvfs_get_telemetry(&eng, &tm_before);
    CHECK(dijun_fas_dvfs_verify_freq_effect(&eng, 0U, 1228800ULL, 1228800ULL, 30000ULL),
          "T14.5h: cluster 0 same-tick ok");
    CHECK(dijun_fas_dvfs_verify_freq_effect(&eng, 1U, 1363200ULL, 1363200ULL, 30000ULL),
          "T14.5h: cluster 1 same-tick ok");
    CHECK(!dijun_fas_dvfs_verify_freq_effect(&eng, 2U, 1900800ULL, 691200ULL, 30000ULL),
          "T14.5h: cluster 2 (P4) independently verified at same tick");
    CHECK(!dijun_fas_dvfs_verify_freq_effect(&eng, 3U, 2198400ULL, 1891200ULL, 30000ULL),
          "T14.5h: cluster 3 (P8) independently verified at same tick");
    /* Verify per-cluster 3s throttle blocks immediate re-sample on P4/P8 */
    CHECK(dijun_fas_dvfs_verify_freq_effect(&eng, 2U, 1900800ULL, 691200ULL, 31000ULL),
          "T14.5h: cluster 2 throttled within 3s");
    CHECK(dijun_fas_dvfs_verify_freq_effect(&eng, 3U, 2198400ULL, 1891200ULL, 31000ULL),
          "T14.5h: cluster 3 throttled within 3s");
    dijun_fas_dvfs_telemetry_t tm_after;
    dijun_fas_dvfs_get_telemetry(&eng, &tm_after);
    CHECK((tm_after.freq_verify_ok_events - tm_before.freq_verify_ok_events) == 2ULL &&
          (tm_after.freq_verify_mismatch_events - tm_before.freq_verify_mismatch_events) == 2ULL,
          "T14.5h: all 4 clusters recorded independent verify counts at identical timestamp");

    /* 6. Single hardware write-authority whitelist assertions */
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("", "/sys/class/thermal/cooling_device0/cur_state"),
          "T14.6: blocks thermal cooling write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("", "/sys/class/hw_thermal/temp/shell_frame/temp"),
          "T14.6: blocks hw_thermal write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("", "/sys/class/power_supply/battery/charge_control_limit"),
          "T14.6: blocks charger write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("", "/sys/class/xm_power/charger/limit"),
          "T14.6: blocks xm_power write");
    CHECK(!dijun_fas_dvfs_is_allowed_write_path("", "/sys/devices/system/cpu/cpufreq/../thermal/temp"),
          "T14.6: blocks .. traversal");
    CHECK(dijun_fas_dvfs_is_allowed_write_path("", "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq"),
          "T14.6: allows policy4 scaling_max_freq");
    CHECK(dijun_fas_dvfs_is_allowed_write_path("", "/sys/class/devfreq/gpufreq/min_freq"),
          "T14.6: allows devfreq gpufreq min_freq");

    dijun_fas_dvfs_telemetry_t tm;
    dijun_fas_dvfs_get_telemetry(&eng, &tm);
    CHECK(tm.cooler_boost_events >= 2ULL && tm.cooler_thermd_revoke_events >= 3ULL &&
          tm.core_temp_throttle_events >= 5ULL && tm.freq_verify_ok_events == 3ULL &&
          tm.freq_verify_mismatch_events == 3ULL && tm.frame_ema_ns > 0ULL,
          "T14.7: telemetry counters populated accurately");

    dijun_fas_dvfs_destroy(&eng);
    CHECK(count_open_fds() == fd_before, "T14: strict fd_delta==0");
}

int main(int argc, char **argv)
{
    const char *work_dir = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : ".";
    int fd_start = count_open_fds();

    test_t1_t2_t3_t4_mali_prfcnt();
    test_t5_t6_fas_dvfs_engine();
    test_t7_daemon_integration(work_dir);
    test_t8_tsan_concurrency();
    test_t9_ring_recovery_desync_and_periodic(work_dir);
    test_t10_p0_1_chronological_sysfs_interceptor(work_dir);
    test_t11_p1_and_p2_regressions(work_dir);
    test_t12_p0_2_prfcnt_tsan_stress();
    test_t13_thermd_proc_stat_probe(work_dir);
    test_t14_fas_rs_v492_features();

    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "GLOBAL: strict fd_delta==0 across entire suite");

    printf("SUMMARY_P2_1B_FAS_PRFCNT_DVFS pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_end - fd_start);
    return (g_fail == 0) ? 0 : 1;
}
