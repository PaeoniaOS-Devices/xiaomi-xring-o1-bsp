/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_w45_npu_v2_suite.c - Host Normal (-O2) + ASan/UBSan/LSan + TSan Gate Suite
 *
 * Task: W45-NPU-FULL-R3 (offline build)
 *
 * Verifies all Tier 2 XRING O1 NPU v2 + Round 2/3 Hotfix requirements:
 *   0. R2 Bug #1 & R3 Bug #3 Anti-Regression Assertions:
 *      - /dev/dma_heap/system + DMA_HEAP_IOCTL_ALLOC (0xc0184800) primary path
 *        with strict Linux dma-heap UAPI validation (len>=4096, fd==0 input,
 *        fd_flags==O_RDWR|O_CLOEXEC, heap_flags==0) and zero heap_fd leak
 *      - Non-root ENOENT fallback to memfd_create + ioctl failure zero-fd-leak
 *      - R3 Bug #3 anti-regression: ops->nbg_init / ops->nbg_destroy MUST NOT be
 *        called manually before Device_Get (calling nbg_linker_init(NULL, ...)
 *        triggers SIGSEGV @ [x19+0x30] and immediately fails the test); lifecycle
 *        is strictly managed by Device_Get / Device_Release!
 *   1. Fix 1 Ordering & dev_mask=0xf5 -> 0xf7:
 *      - /dev/hpc-cdev + ioctl(HDEV_BOOT=0x5800) executes STRICTLY BEFORE /dev/hpc-rpmsg
 *      - 10ms x 15 bounded backoff succeeds after simulated boot latency (3 ENODEV -> OK)
 *      - /dev/hpc-mdr is NEVER opened (mdr_open_calls == 0)
 *      - Exhausting 15 retries fails closed with aiawb_gate_allow=0 & mask=0xf5
 *   2. Fix 1b Single-open per-PID -EIO (-5) Guard:
 *      - Concurrent open count on /dev/hpc-rpmsg never exceeds 1; zero -EIO triggers
 *      - Force-reprobe while UMD holds /dev/hpc-rpmsg skips dup open (rpmsg_eio_hits == 0)
 *   3. Fix 2 Wrapper C ABI (38-sym) Primary + C++ (25-sym) Fallback + Canary Memory_Map:
 *      - Faithful libNPURuntime.so:0xf2e4 mock rejecting flags=0x0 & 0x1 ("need map mcu or npu")
 *      - Canary sweeps {0x1, 0x2, 0x3, 0x7}, selects 0x7, records passed_mask=0x0e
 *      - Per-flag crash injection (SIGABRT on 0x1) is isolated by sub-fork; still selects 0x7
 *      - Device_Get SIGABRT fault injection keeps parent alive, sets gate=0 & state file "0\n"
 *      - C++ 25-symbol fallback mode passes probe + load + multi-infer + unload cleanly
 *   4. Fix 3 Multi-Tensor 8in/8out SCM_RIGHTS + 1200 MHz OPP + 1000 ms Idle Grace:
 *      - Real dijun_npu_client C API over SOCK_SEQPACKET + SCM_RIGHTS (16 fds: 8in + 8out)
 *      - Verifies 4-byte little-endian Hz write to /dev/npu_freq_qos_min (177/538/855/1200 MHz)
 *      - Verifies Task_SetWorkFreq(1200, 1200), non-NULL c_patch_cfg in LaunchTask,
 *        all 8 inputs & 8 outputs mapped with 0x7 & unmapped (active_mapped_mems == 0)
 *      - Verifies legacy v1 1in/1out wire compatibility & deterministic multi-tensor SW fallback
 *      - Verifies REAL 1000 ms idle grace period: warm at t=50 ms (hpc_fd open == 1),
 *        then automatically zeroes freq (0 Hz + close qos_fd) and releases /dev/hpc-cdev
 *        (open_hpc_fds == 0, npu_sys_pm_wksrc = 0) after >= 1000 ms idle!
 *   5. Multi-thread TSan Concurrency + Zero FD Leak + --serve-only for live npu_v2_probe E2E
 * ============================================================================ */

#define _GNU_SOURCE
#define DIJUN_NPU_BRIDGE_EMBED 1

#include "../src/bridge/dijun_npu_bridge.c"
#include "../src/include/dijun_npu_client.h"

#include <dirent.h>
#include <stdatomic.h>
#include <sys/stat.h>

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
            return 1;                                                                \
        }                                                                            \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void remove_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) {
        (void)unlink(path);
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) remove_tree(sub);
        else (void)unlink(sub);
    }
    closedir(d);
    (void)rmdir(path);
}

static int create_memfd_test(size_t bytes, uint8_t fill)
{
    int fd = (int)syscall(SYS_memfd_create, "npu_test_buf", 1u /* MFD_CLOEXEC */);
    if (fd < 0) return -errno;
    if (ftruncate(fd, (off_t)bytes) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint8_t *p = (uint8_t *)mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) {
        memset(p, fill, bytes);
        munmap(p, bytes);
    }
    return fd;
}

static uint8_t mock_hw_expected_byte(uint8_t in0, uint32_t out_idx, uint32_t byte_idx)
{
    return (uint8_t)(0xD0u ^ in0 ^ (uint8_t)(out_idx * 17u) ^ (uint8_t)((byte_idx & 0xffu) * 3u));
}

static int verify_memfd_range_const(int fd, size_t off, size_t len, uint8_t expected)
{
    if (len == 0u) return 1;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return 0;
    int ok = 1;
    ssize_t r = pread(fd, buf, len, (off_t)off);
    if (r != (ssize_t)len) {
        ok = 0;
    } else {
        for (size_t i = 0; i < len; i++) {
            if (buf[i] != expected) {
                ok = 0;
                break;
            }
        }
    }
    free(buf);
    return ok;
}

static int verify_memfd_hw_pattern(int fd, size_t off, size_t len, uint8_t in0, uint32_t out_idx)
{
    if (len == 0u) return 1;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return 0;
    int ok = 1;
    ssize_t r = pread(fd, buf, len, (off_t)off);
    if (r != (ssize_t)len) {
        ok = 0;
    } else {
        for (size_t i = 0; i < len; i++) {
            if (buf[i] != mock_hw_expected_byte(in0, out_idx, (uint32_t)i)) {
                ok = 0;
                break;
            }
        }
    }
    free(buf);
    return ok;
}

#if !defined(DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK) || (DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK == 0)
static int verify_memfd_sentinel(int fd, size_t bytes, uint8_t expected)
{
    return verify_memfd_range_const(fd, 0u, bytes, expected);
}
#endif

#define MOCK_DMA_MODE_FULL                     0
#define MOCK_DMA_MODE_PARTIAL_LAUNCH           1
#define MOCK_DMA_MODE_PARTIAL_LATE_ON_TIMEOUT  2
#define MOCK_DMA_MODE_NONE                     3

#define MOCK_UMD_MEM_MAGIC    0x4D454D31u
#define MOCK_UMD_STREAM_MAGIC 0x53545231u
#define MOCK_STREAM_POOL_CAP  64u

struct mock_umd_mem_obj {
    uint32_t magic;
    uint32_t seq_id;
    int      dup_fd;
    size_t   size;
    uint32_t flags;
};

struct mock_umd_io_binding {
    struct mock_umd_mem_obj *mem;
    uint32_t offset;
    uint32_t size;
    int      bound;
};

struct mock_umd_stream_obj {
    uint32_t magic;
    uint32_t stream_id;
    int      in_use;
};

static pthread_mutex_t g_mock_io_lock = PTHREAD_MUTEX_INITIALIZER;
static struct mock_umd_io_binding g_mock_bound_in[DIJUN_NPU_MAX_IN_TENSORS];
static struct mock_umd_io_binding g_mock_bound_out[DIJUN_NPU_MAX_OUT_TENSORS];
static struct mock_umd_stream_obj g_mock_stream_pool[MOCK_STREAM_POOL_CAP];
static uint32_t g_mock_stream_cursor = 0u;
static uint32_t g_mock_next_stream_id = 0u;
static uint32_t g_mock_next_mem_seq = 0u;
static uint32_t g_mock_map_log_len = 0u;
static uintptr_t g_mock_map_log_ptrs[32];
static uint32_t g_mock_map_log_seqs[32];
static uint32_t g_mock_unmap_log_len = 0u;
static uintptr_t g_mock_unmap_log_ptrs[32];
static uint32_t g_mock_unmap_log_seqs[32];
static uint32_t g_mock_unmap_call_idx = 0u;

/* ============================================================================
 * Faithful XRING O1 Kernel + VIP9000 UMD Mock State (atomic for TSan cleanliness)
 * ============================================================================ */
struct mock_npu_hw_state {
    atomic_int hpc_cdev_open_cnt;
    atomic_int hpc_booted;
    atomic_int rpmsg_fail_before_ready;
    atomic_int rpmsg_attempts_after_boot;
    atomic_int rpmsg_open_before_boot_hits;
    atomic_int rpmsg_concurrent_open;
    atomic_int rpmsg_max_concurrent;
    atomic_int rpmsg_eio_hits;
    atomic_int mdr_open_calls;

    atomic_int qos_open_cnt;
    atomic_uint qos_last_written_hz;
    atomic_uint qos_max_written_hz;
    atomic_int qos_write_calls;

    atomic_int umd_active_mems;
    atomic_int umd_total_maps;
    atomic_int umd_total_unmaps;
    atomic_int umd_cache_start_calls;
    atomic_int umd_cache_end_calls;
    atomic_int umd_set_input_calls;
    atomic_int umd_set_output_calls;
    atomic_uint umd_set_input_mask;
    atomic_uint umd_set_output_mask;
    atomic_int umd_c_task_create_calls;
    atomic_int umd_cpp_task_create_calls;
    atomic_uint umd_task_last_min_mhz;
    atomic_uint umd_task_last_max_mhz;
    atomic_int umd_launch_calls;
    atomic_int umd_launch_null_patch_hits;
    atomic_int umd_sync_calls;
    atomic_int umd_dev_sync_calls;
    atomic_int umd_net_prepare_calls;
    atomic_int umd_net_destroy_calls;
    atomic_int umd_task_destroy_calls;
    atomic_int umd_stream_create_calls;
    atomic_int umd_stream_destroy_calls;
    atomic_uint umd_last_map_flags;

    atomic_uint mock_net_in_cnt;
    atomic_uint mock_net_out_cnt;

    atomic_int canary_abort_dev_get;
    atomic_int canary_abort_on_flag_0x1;
    atomic_int reject_all_mem_maps;
    atomic_int mem_map_fail_rc;
    atomic_int mem_map_fail_after;
    atomic_int net_create_fail_rc;
    atomic_int c_task_create_fail_rc;
    atomic_int cpp_task_create_fail_rc;
    atomic_int stream_create_fail_rc;
    atomic_int net_set_in_fail_rc;
    atomic_int net_set_in_fail_idx;
    atomic_int net_set_out_fail_rc;
    atomic_int net_set_out_fail_idx;
    atomic_int net_prepare_fail_rc;
    atomic_int cache_end_fail_rc;
    atomic_int cache_start_fail_rc;
    atomic_int stream_launch_fail_rc;
    atomic_int stream_sync_fail_rc;
    atomic_int mem_unmap_fail_idx_mask;
    atomic_int mem_unmap_fail_rc;
    atomic_int mem_unmap_fail_rc2;
    atomic_int stream_destroy_fail_rc;
    atomic_int task_destroy_fail_rc;
    atomic_int net_destroy_fail_rc;
    atomic_int dev_release_fail_rc;
    atomic_int qos_open_fail_mode;
    atomic_int qos_write_fail_mode;
    atomic_int qos_write_fail_errno;
    atomic_int task_set_freq_fail_rc;
    atomic_int hw_dma_write_mode;
    atomic_uint umd_last_created_stream_id;
    atomic_uint umd_last_launch_stream_id;
    atomic_uint umd_last_destroyed_stream_id;
    atomic_uint umd_timedout_stream_id;
    atomic_int umd_reused_timedout_stream_hits;
    atomic_int umd_hw_dma_writes;
    atomic_int expect_c_wrapper_patch_nonnull;

    atomic_int trace_len;
    atomic_int trace_events[64];
};

/* Cross-fork shared memory telemetry so parent asserts exact canary child behavior */
struct mock_r2_shared_state {
    atomic_int dma_heap_open_calls;
    atomic_int dma_heap_open_cnt;
    atomic_int dma_heap_ioctl_calls;
    atomic_int dma_heap_bad_req_hits;
    atomic_int dma_heap_alloc_fail_mode;
    atomic_int dma_heap_enoent_mode;
    atomic_int require_dmabuf_magic;

    atomic_int dev_get_calls;
    atomic_int dev_release_calls;
    atomic_int manual_nbg_init_calls;
    atomic_int manual_nbg_init_before_dev;
    atomic_int manual_nbg_init_null_cfg;
    atomic_int manual_nbg_destroy_calls;
};

static struct mock_npu_hw_state g_hw;
static struct mock_r2_shared_state *g_r2 = NULL;

static int mock_r2_init_shared(void)
{
    if (g_r2) return 0;
    void *p = mmap(NULL, sizeof(*g_r2), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
    g_r2 = (struct mock_r2_shared_state *)p;
    return 0;
}

static void mock_r2_fini_shared(void)
{
    if (g_r2) {
        munmap(g_r2, sizeof(*g_r2));
        g_r2 = NULL;
    }
}

static void mock_r2_reset(void)
{
    if (!g_r2) return;
    atomic_store(&g_r2->dma_heap_open_calls, 0);
    atomic_store(&g_r2->dma_heap_open_cnt, 0);
    atomic_store(&g_r2->dma_heap_ioctl_calls, 0);
    atomic_store(&g_r2->dma_heap_bad_req_hits, 0);
    atomic_store(&g_r2->dma_heap_alloc_fail_mode, 0);
    atomic_store(&g_r2->dma_heap_enoent_mode, 0);
    atomic_store(&g_r2->require_dmabuf_magic, 0);
    atomic_store(&g_r2->dev_get_calls, 0);
    atomic_store(&g_r2->dev_release_calls, 0);
    atomic_store(&g_r2->manual_nbg_init_calls, 0);
    atomic_store(&g_r2->manual_nbg_init_before_dev, 0);
    atomic_store(&g_r2->manual_nbg_init_null_cfg, 0);
    atomic_store(&g_r2->manual_nbg_destroy_calls, 0);
}

static void mock_hw_reset(void)
{
    atomic_store(&g_hw.hpc_cdev_open_cnt, 0);
    atomic_store(&g_hw.hpc_booted, 0);
    atomic_store(&g_hw.rpmsg_fail_before_ready, 0);
    atomic_store(&g_hw.rpmsg_attempts_after_boot, 0);
    atomic_store(&g_hw.rpmsg_open_before_boot_hits, 0);
    atomic_store(&g_hw.rpmsg_concurrent_open, 0);
    atomic_store(&g_hw.rpmsg_max_concurrent, 0);
    atomic_store(&g_hw.rpmsg_eio_hits, 0);
    atomic_store(&g_hw.mdr_open_calls, 0);

    atomic_store(&g_hw.qos_open_cnt, 0);
    atomic_store(&g_hw.qos_last_written_hz, 0u);
    atomic_store(&g_hw.qos_max_written_hz, 0u);
    atomic_store(&g_hw.qos_write_calls, 0);

    atomic_store(&g_hw.umd_active_mems, 0);
    atomic_store(&g_hw.umd_total_maps, 0);
    atomic_store(&g_hw.umd_total_unmaps, 0);
    atomic_store(&g_hw.umd_cache_start_calls, 0);
    atomic_store(&g_hw.umd_cache_end_calls, 0);
    atomic_store(&g_hw.umd_set_input_calls, 0);
    atomic_store(&g_hw.umd_set_output_calls, 0);
    atomic_store(&g_hw.umd_set_input_mask, 0u);
    atomic_store(&g_hw.umd_set_output_mask, 0u);
    atomic_store(&g_hw.umd_c_task_create_calls, 0);
    atomic_store(&g_hw.umd_cpp_task_create_calls, 0);
    atomic_store(&g_hw.umd_task_last_min_mhz, 0u);
    atomic_store(&g_hw.umd_task_last_max_mhz, 0u);
    atomic_store(&g_hw.umd_launch_calls, 0);
    atomic_store(&g_hw.umd_launch_null_patch_hits, 0);
    atomic_store(&g_hw.umd_sync_calls, 0);
    atomic_store(&g_hw.umd_dev_sync_calls, 0);
    atomic_store(&g_hw.umd_net_prepare_calls, 0);
    atomic_store(&g_hw.umd_net_destroy_calls, 0);
    atomic_store(&g_hw.umd_task_destroy_calls, 0);
    atomic_store(&g_hw.umd_stream_create_calls, 0);
    atomic_store(&g_hw.umd_stream_destroy_calls, 0);
    atomic_store(&g_hw.umd_last_map_flags, 0u);

    atomic_store(&g_hw.mock_net_in_cnt, 8u);
    atomic_store(&g_hw.mock_net_out_cnt, 8u);

    atomic_store(&g_hw.canary_abort_dev_get, 0);
    atomic_store(&g_hw.canary_abort_on_flag_0x1, 0);
    atomic_store(&g_hw.reject_all_mem_maps, 0);
    atomic_store(&g_hw.mem_map_fail_rc, 0);
    atomic_store(&g_hw.mem_map_fail_after, -1);
    atomic_store(&g_hw.net_create_fail_rc, 0);
    atomic_store(&g_hw.c_task_create_fail_rc, 0);
    atomic_store(&g_hw.cpp_task_create_fail_rc, 0);
    atomic_store(&g_hw.stream_create_fail_rc, 0);
    atomic_store(&g_hw.net_set_in_fail_rc, 0);
    atomic_store(&g_hw.net_set_in_fail_idx, -1);
    atomic_store(&g_hw.net_set_out_fail_rc, 0);
    atomic_store(&g_hw.net_set_out_fail_idx, -1);
    atomic_store(&g_hw.net_prepare_fail_rc, 0);
    atomic_store(&g_hw.cache_end_fail_rc, 0);
    atomic_store(&g_hw.cache_start_fail_rc, 0);
    atomic_store(&g_hw.stream_launch_fail_rc, 0);
    atomic_store(&g_hw.stream_sync_fail_rc, 0);
    atomic_store(&g_hw.mem_unmap_fail_idx_mask, 0);
    atomic_store(&g_hw.mem_unmap_fail_rc, 0);
    atomic_store(&g_hw.mem_unmap_fail_rc2, 0);
    atomic_store(&g_hw.stream_destroy_fail_rc, 0);
    atomic_store(&g_hw.task_destroy_fail_rc, 0);
    atomic_store(&g_hw.net_destroy_fail_rc, 0);
    atomic_store(&g_hw.dev_release_fail_rc, 0);
    atomic_store(&g_hw.qos_open_fail_mode, 0);
    atomic_store(&g_hw.qos_write_fail_mode, 0);
    atomic_store(&g_hw.qos_write_fail_errno, EIO);
    atomic_store(&g_hw.task_set_freq_fail_rc, 0);
    atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_FULL);
    atomic_store(&g_hw.umd_last_created_stream_id, 0u);
    atomic_store(&g_hw.umd_last_launch_stream_id, 0u);
    atomic_store(&g_hw.umd_last_destroyed_stream_id, 0u);
    atomic_store(&g_hw.umd_timedout_stream_id, 0u);
    atomic_store(&g_hw.umd_reused_timedout_stream_hits, 0);
    atomic_store(&g_hw.umd_hw_dma_writes, 0);
    atomic_store(&g_hw.expect_c_wrapper_patch_nonnull, 1);
    atomic_store(&g_hw.trace_len, 0);
    for (int i = 0; i < 64; i++) atomic_store(&g_hw.trace_events[i], 0);

    pthread_mutex_lock(&g_mock_io_lock);
    memset(g_mock_bound_in, 0, sizeof(g_mock_bound_in));
    memset(g_mock_bound_out, 0, sizeof(g_mock_bound_out));
    memset(g_mock_stream_pool, 0, sizeof(g_mock_stream_pool));
    g_mock_stream_cursor = 0u;
    g_mock_next_stream_id = 0u;
    g_mock_next_mem_seq = 0u;
    g_mock_map_log_len = 0u;
    g_mock_unmap_log_len = 0u;
    g_mock_unmap_call_idx = 0u;
    pthread_mutex_unlock(&g_mock_io_lock);

    mock_r2_reset();
}

static void mock_reset_map_unmap_logs(void)
{
    pthread_mutex_lock(&g_mock_io_lock);
    g_mock_map_log_len = 0u;
    g_mock_unmap_log_len = 0u;
    g_mock_unmap_call_idx = 0u;
    memset(g_mock_map_log_ptrs, 0, sizeof(g_mock_map_log_ptrs));
    memset(g_mock_map_log_seqs, 0, sizeof(g_mock_map_log_seqs));
    memset(g_mock_unmap_log_ptrs, 0, sizeof(g_mock_unmap_log_ptrs));
    memset(g_mock_unmap_log_seqs, 0, sizeof(g_mock_unmap_log_seqs));
    pthread_mutex_unlock(&g_mock_io_lock);
}

static int mock_verify_exact_reverse_unmap(uint32_t expected_count)
{
    pthread_mutex_lock(&g_mock_io_lock);
    int ok = (g_mock_map_log_len == expected_count &&
              g_mock_unmap_log_len == expected_count &&
              expected_count <= 32u);
    if (ok) {
        for (uint32_t k = 0; k < expected_count; k++) {
            uint32_t rev = expected_count - 1u - k;
            if (g_mock_unmap_log_ptrs[k] != g_mock_map_log_ptrs[rev] ||
                g_mock_unmap_log_seqs[k] != g_mock_map_log_seqs[rev]) {
                ok = 0;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_mock_io_lock);
    return ok;
}

static void mock_trace_push(int ev)
{
    int idx = atomic_fetch_add(&g_hw.trace_len, 1);
    if (idx >= 0 && idx < 64) {
        atomic_store(&g_hw.trace_events[idx], ev);
    }
}

/* Synthetic fake fd tags in [600..609] so mock syscalls never clash with real fds */
#define MOCK_FD_HPC_CDEV  600
#define MOCK_FD_HPC_RPMSG 601
#define MOCK_FD_FREQ_QOS  602
#define MOCK_FD_OTHER_DEV 603
#define MOCK_FD_DMA_HEAP  604

static int mock_sys_open(const char *path, int flags, ...)
{
    const int accmode = (flags & O_ACCMODE);
    if (strcmp(path, DIJUN_DMA_HEAP_SYSTEM_PATH) == 0) {
        if (accmode != O_RDONLY) {
            errno = EACCES;
            return -1;
        }
        if (g_r2 && atomic_load(&g_r2->dma_heap_enoent_mode)) {
            errno = ENOENT;
            return -1;
        }
        if (g_r2) {
            atomic_fetch_add(&g_r2->dma_heap_open_calls, 1);
            atomic_fetch_add(&g_r2->dma_heap_open_cnt, 1);
        }
        return MOCK_FD_DMA_HEAP;
    }
    if (strcmp(path, "/dev/hpc-mdr") == 0) {
        atomic_fetch_add(&g_hw.mdr_open_calls, 1);
        errno = ENOENT;
        return -1;
    }
    if (strcmp(path, "/dev/hpc-cdev") == 0) {
        /* b000041 Track T4: Enforce stock OS4.0.5.0 0444 system:system DAC strictly!
         * Non-root callers opening /dev/hpc-cdev with O_RDWR/O_WRONLY receive -EACCES. */
        if (accmode != O_RDONLY) {
            errno = EACCES;
            return -1;
        }
        atomic_fetch_add(&g_hw.hpc_cdev_open_cnt, 1);
        return MOCK_FD_HPC_CDEV;
    }
    if (strcmp(path, "/dev/hpc-heap") == 0 || strcmp(path, "/dev/ocm-buf") == 0) {
        /* Stock OS4.0.5.0 0444 system:system ioctl-only nodes: reject O_RDWR/O_WRONLY */
        if (accmode != O_RDONLY) {
            errno = EACCES;
            return -1;
        }
        return MOCK_FD_OTHER_DEV;
    }
    if (strcmp(path, "/dev/hpc-rpmsg") == 0) {
        if (accmode != O_RDWR) {
            errno = EACCES;
            return -1;
        }
        if (!atomic_load(&g_hw.hpc_booted)) {
            atomic_fetch_add(&g_hw.rpmsg_open_before_boot_hits, 1);
            errno = ENODEV;
            return -1;
        }
        /* hpc_rpmsg.ko hrpdev_open:0x1554 returns -EIO (-5) on duplicate same-PID open */
        int cur = atomic_fetch_add(&g_hw.rpmsg_concurrent_open, 1) + 1;
        int prev_max = atomic_load(&g_hw.rpmsg_max_concurrent);
        if (cur > prev_max) atomic_store(&g_hw.rpmsg_max_concurrent, cur);
        if (cur > 1) {
            atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
            atomic_fetch_add(&g_hw.rpmsg_eio_hits, 1);
            errno = EIO;
            return -1;
        }
        int att = atomic_fetch_add(&g_hw.rpmsg_attempts_after_boot, 1);
        if (att < atomic_load(&g_hw.rpmsg_fail_before_ready)) {
            atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
            errno = ENODEV;
            return -1;
        }
        return MOCK_FD_HPC_RPMSG;
    }
    if (strcmp(path, "/dev/npu_freq_qos_min") == 0) {
        if (atomic_load(&g_hw.qos_open_fail_mode)) {
            errno = ENOENT;
            return -1;
        }
        atomic_fetch_add(&g_hw.qos_open_cnt, 1);
        return MOCK_FD_FREQ_QOS;
    }
    if (strncmp(path, "/dev/", 5) == 0) {
        return MOCK_FD_OTHER_DEV;
    }
    return open(path, O_RDONLY | O_CLOEXEC);
}

static int mock_sys_ioctl(int fd, unsigned long req, void *arg)
{
    if (fd == MOCK_FD_DMA_HEAP) {
        if (req != (unsigned long)DIJUN_DMA_HEAP_IOCTL_ALLOC || !arg) {
            if (g_r2) atomic_fetch_add(&g_r2->dma_heap_bad_req_hits, 1);
            errno = EINVAL;
            return -1;
        }
        struct dijun_dma_heap_allocation_data *ad =
            (struct dijun_dma_heap_allocation_data *)arg;
        /* Enforce real Linux drivers/dma-buf/dma-heap.c contract:
         * input fd MUST be 0, len >= 4096, fd_flags == O_RDWR|O_CLOEXEC, heap_flags == 0 */
        if (ad->len < 4096u || ad->fd != 0u ||
            ad->fd_flags != (uint32_t)(O_RDWR | O_CLOEXEC) || ad->heap_flags != 0u) {
            if (g_r2) atomic_fetch_add(&g_r2->dma_heap_bad_req_hits, 1);
            errno = EINVAL;
            return -1;
        }
        if (g_r2) atomic_fetch_add(&g_r2->dma_heap_ioctl_calls, 1);
        if (g_r2 && atomic_load(&g_r2->dma_heap_alloc_fail_mode)) {
            errno = ENOMEM;
            return -1;
        }
        int dmabuf_fd = create_memfd_test((size_t)ad->len, 0xA5u);
        if (dmabuf_fd < 0) {
            errno = ENOMEM;
            return -1;
        }
        static const char tag[9] = "DMABUFOK";
        ssize_t wr = pwrite(dmabuf_fd, tag, 8u, 0);
        if (wr != 8) {
            close(dmabuf_fd);
            errno = EIO;
            return -1;
        }
        ad->fd = (uint32_t)dmabuf_fd;
        return 0;
    }
    if (fd == MOCK_FD_HPC_CDEV) {
        if (req == DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS) {
            return atomic_load(&g_hw.hpc_booted);
        }
        if (req == DIJUN_HPC_IOCTL_BOOT) {
            atomic_store(&g_hw.hpc_booted, 1);
            return 0;
        }
        if (req == DIJUN_HPC_IOCTL_QUERY_TEMP && arg) {
            struct dijun_hpc_tsens_info *ti = (struct dijun_hpc_tsens_info *)arg;
            ti->temp = 36500;
            return 0;
        }
    }
    return 0;
}

static ssize_t mock_sys_write(int fd, const void *buf, size_t count)
{
    if (fd == MOCK_FD_FREQ_QOS) {
        if (count != 4u || !buf) {
            errno = EINVAL;
            return -1;
        }
        if (atomic_load(&g_hw.qos_write_fail_mode)) {
            int we = atomic_load(&g_hw.qos_write_fail_errno);
            errno = (we > 0) ? we : EIO;
            return -1;
        }
        uint32_t hz = 0u;
        memcpy(&hz, buf, sizeof(hz));
        atomic_store(&g_hw.qos_last_written_hz, hz);
        uint32_t prev_max = atomic_load(&g_hw.qos_max_written_hz);
        if (hz > prev_max) atomic_store(&g_hw.qos_max_written_hz, hz);
        atomic_fetch_add(&g_hw.qos_write_calls, 1);
        return 4;
    }
    return write(fd, buf, count);
}

static int mock_sys_close(int fd)
{
    if (fd == MOCK_FD_HPC_CDEV) {
        int rem = atomic_fetch_sub(&g_hw.hpc_cdev_open_cnt, 1) - 1;
        if (rem <= 0) {
            /* Dropping last /dev/hpc-cdev powers down npu_subsys in xring-hpc.ko */
            atomic_store(&g_hw.hpc_booted, 0);
            atomic_store(&g_hw.rpmsg_attempts_after_boot, 0);
        }
        return 0;
    }
    if (fd == MOCK_FD_HPC_RPMSG) {
        atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
        return 0;
    }
    if (fd == MOCK_FD_FREQ_QOS) {
        atomic_fetch_sub(&g_hw.qos_open_cnt, 1);
        return 0;
    }
    if (fd == MOCK_FD_DMA_HEAP) {
        if (g_r2) atomic_fetch_sub(&g_r2->dma_heap_open_cnt, 1);
        return 0;
    }
    if (fd == MOCK_FD_OTHER_DEV) return 0;
    return close(fd);
}

/* ---- Faithful Mock VIP9000 UMD (both Wrapper C ABI & C++ fallback) ---- */
static int mock_umd_dev_get(void **out_dev, uint32_t id, void *dev_cfg)
{
    (void)id;
    if (!out_dev || !dev_cfg) return 1;
    /* Simulate libNPURuntime holding /dev/hpc-rpmsg open while Device is alive */
    int cur = atomic_fetch_add(&g_hw.rpmsg_concurrent_open, 1) + 1;
    int prev_max = atomic_load(&g_hw.rpmsg_max_concurrent);
    if (cur > prev_max) atomic_store(&g_hw.rpmsg_max_concurrent, cur);
    if (cur > 1) {
        atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
        atomic_fetch_add(&g_hw.rpmsg_eio_hits, 1);
        return 5;
    }
    if (g_r2) atomic_fetch_add(&g_r2->dev_get_calls, 1);
    *out_dev = (void *)(uintptr_t)0xCAFE0001u;
    return 0;
}

static int mock_umd_dev_release(void *dev)
{
    if (!dev) return 1;
    if (g_r2) atomic_fetch_add(&g_r2->dev_release_calls, 1);
    atomic_fetch_sub(&g_hw.rpmsg_concurrent_open, 1);
    int frc = atomic_load(&g_hw.dev_release_fail_rc);
    if (frc != 0) return frc;
    return 0;
}

#if !defined(DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK) || (DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK == 0)
static int mock_umd_dev_sync(void *dev)
{
    if (!dev) return 1;
    atomic_fetch_add(&g_hw.umd_dev_sync_calls, 1);
    return 0;
}
#endif

static int mock_umd_mem_map(void *dev, int fd, void *va, size_t size,
                            uint32_t flags, void **out_mem)
{
    (void)va;
    if (!dev || fd < 0 || size == 0u || !out_mem) return 5;
    if (atomic_load(&g_hw.reject_all_mem_maps)) {
        int frc = atomic_load(&g_hw.mem_map_fail_rc);
        return frc ? frc : 5;
    }
    int fail_after = atomic_load(&g_hw.mem_map_fail_after);
    if (fail_after >= 0 && atomic_load(&g_hw.umd_total_maps) >= fail_after) {
        int frc = atomic_load(&g_hw.mem_map_fail_rc);
        return frc ? frc : 5;
    }
    /* Faithful libNPURuntime.so:0xf2e4 check: tst w4, #0x6; b.eq "need map mcu or npu" */
    if ((flags & 0x6u) == 0u) return 5;
    /* Faithful hpc_mem.ko::hpc_dma_buf_fill check during canary: require genuine
     * DMA_HEAP_IOCTL_ALLOC (0xc0184800) fd & verify heap_fd was already closed! */
    if (g_r2 && atomic_load(&g_r2->require_dmabuf_magic)) {
        if (atomic_load(&g_r2->dma_heap_ioctl_calls) <= 0 ||
            atomic_load(&g_r2->dma_heap_open_cnt) != 0) {
            return 5;
        }
        char magic[8] = {0};
        if (pread(fd, magic, sizeof(magic), 0) != (ssize_t)sizeof(magic) ||
            memcmp(magic, "DMABUFOK", sizeof(magic)) != 0) {
            return 5;
        }
    }
    struct mock_umd_mem_obj *obj = (struct mock_umd_mem_obj *)calloc(1u, sizeof(*obj));
    if (!obj) return 5;
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        free(obj);
        return 5;
    }
    obj->magic = MOCK_UMD_MEM_MAGIC;
    obj->dup_fd = dup_fd;
    obj->size = size;
    obj->flags = flags;

    pthread_mutex_lock(&g_mock_io_lock);
    obj->seq_id = ++g_mock_next_mem_seq;
    if (g_mock_map_log_len < 32u) {
        g_mock_map_log_ptrs[g_mock_map_log_len] = (uintptr_t)obj;
        g_mock_map_log_seqs[g_mock_map_log_len] = obj->seq_id;
        g_mock_map_log_len++;
    }
    pthread_mutex_unlock(&g_mock_io_lock);

    atomic_store(&g_hw.umd_last_map_flags, flags);
    atomic_fetch_add(&g_hw.umd_active_mems, 1);
    atomic_fetch_add(&g_hw.umd_total_maps, 1);
    mock_trace_push(4);
    *out_mem = obj;
    return 0;
}

static int mock_umd_mem_unmap(void *mem)
{
    if (!mem) return 1;
    struct mock_umd_mem_obj *obj = (struct mock_umd_mem_obj *)mem;
    int rc = 0;

    pthread_mutex_lock(&g_mock_io_lock);
    uint32_t call_idx = g_mock_unmap_call_idx++;
    if (g_mock_unmap_log_len < 32u) {
        g_mock_unmap_log_ptrs[g_mock_unmap_log_len] = (uintptr_t)obj;
        g_mock_unmap_log_seqs[g_mock_unmap_log_len] =
            (obj->magic == MOCK_UMD_MEM_MAGIC) ? obj->seq_id : 0u;
        g_mock_unmap_log_len++;
    }
    for (uint32_t i = 0; i < DIJUN_NPU_MAX_IN_TENSORS; i++) {
        if (g_mock_bound_in[i].mem == obj) {
            g_mock_bound_in[i].mem = NULL;
            g_mock_bound_in[i].bound = 0;
        }
    }
    for (uint32_t j = 0; j < DIJUN_NPU_MAX_OUT_TENSORS; j++) {
        if (g_mock_bound_out[j].mem == obj) {
            g_mock_bound_out[j].mem = NULL;
            g_mock_bound_out[j].bound = 0;
        }
    }
    pthread_mutex_unlock(&g_mock_io_lock);

    int mask = atomic_load(&g_hw.mem_unmap_fail_idx_mask);
    if (call_idx < 30u && (mask & (1 << (int)call_idx)) != 0) {
        int f1 = atomic_load(&g_hw.mem_unmap_fail_rc);
        int f2 = atomic_load(&g_hw.mem_unmap_fail_rc2);
        /* Count prior failing bits to support distinct 1st vs 2nd cleanup errors */
        int prior_fails = 0;
        for (uint32_t b = 0; b < call_idx; b++) {
            if ((mask & (1 << (int)b)) != 0) prior_fails++;
        }
        if (prior_fails > 0 && f2 != 0) rc = f2;
        else rc = f1 ? f1 : -EIO;
    }

    if (obj->magic == MOCK_UMD_MEM_MAGIC) {
        if (obj->dup_fd >= 0) close(obj->dup_fd);
        obj->dup_fd = -1;
        obj->magic = 0u;
    }
    free(obj);
    atomic_fetch_sub(&g_hw.umd_active_mems, 1);
    atomic_fetch_add(&g_hw.umd_total_unmaps, 1);
    mock_trace_push(9);
    return rc;
}

static int mock_umd_cache_start(void *mem)
{
    if (!mem) return 1;
    atomic_fetch_add(&g_hw.umd_cache_start_calls, 1);
    int frc = atomic_load(&g_hw.cache_start_fail_rc);
    if (frc != 0) return frc;
    return 0;
}

static int mock_umd_cache_end(void *mem)
{
    if (!mem) return 1;
    atomic_fetch_add(&g_hw.umd_cache_end_calls, 1);
    int frc = atomic_load(&g_hw.cache_end_fail_rc);
    if (frc != 0) return frc;
    return 0;
}

static int mock_umd_net_create(void *dev, void *nbg, uint32_t sz, void *cfg, void **out_net)
{
    if (!dev || !nbg || sz < 64u || !cfg || !out_net) return 1;
    int frc = atomic_load(&g_hw.net_create_fail_rc);
    if (frc != 0) return frc;
    mock_trace_push(1);
    *out_net = (void *)(uintptr_t)0xCAFE0002u;
    return 0;
}

static int mock_umd_net_destroy(void *net)
{
    if (!net) return 1;
    atomic_fetch_add(&g_hw.umd_net_destroy_calls, 1);
    int frc = atomic_load(&g_hw.net_destroy_fail_rc);
    if (frc != 0) return frc;
    return 0;
}
static uint32_t mock_umd_net_in_cnt(void *net)
{
    return net ? atomic_load(&g_hw.mock_net_in_cnt) : 0u;
}
static uint32_t mock_umd_net_out_cnt(void *net)
{
    return net ? atomic_load(&g_hw.mock_net_out_cnt) : 0u;
}

static int mock_umd_net_set_in(void *net, uint32_t idx, void *mem, uint32_t off, uint32_t sz)
{
    if (!net || !mem || idx >= DIJUN_NPU_MAX_IN_TENSORS) return 1;
    atomic_fetch_add(&g_hw.umd_set_input_calls, 1);
    if (atomic_load(&g_hw.net_set_in_fail_idx) == (int)idx) {
        int frc = atomic_load(&g_hw.net_set_in_fail_rc);
        return frc ? frc : 1;
    }
    pthread_mutex_lock(&g_mock_io_lock);
    g_mock_bound_in[idx].mem = (struct mock_umd_mem_obj *)mem;
    g_mock_bound_in[idx].offset = off;
    g_mock_bound_in[idx].size = sz;
    g_mock_bound_in[idx].bound = 1;
    pthread_mutex_unlock(&g_mock_io_lock);
    atomic_fetch_or(&g_hw.umd_set_input_mask, (1u << idx));
    mock_trace_push(5);
    return 0;
}

static int mock_umd_net_set_out(void *net, uint32_t idx, void *mem, uint32_t off, uint32_t sz)
{
    if (!net || !mem || idx >= DIJUN_NPU_MAX_OUT_TENSORS) return 1;
    atomic_fetch_add(&g_hw.umd_set_output_calls, 1);
    if (atomic_load(&g_hw.net_set_out_fail_idx) == (int)idx) {
        int frc = atomic_load(&g_hw.net_set_out_fail_rc);
        return frc ? frc : 1;
    }
    pthread_mutex_lock(&g_mock_io_lock);
    g_mock_bound_out[idx].mem = (struct mock_umd_mem_obj *)mem;
    g_mock_bound_out[idx].offset = off;
    g_mock_bound_out[idx].size = sz;
    g_mock_bound_out[idx].bound = 1;
    pthread_mutex_unlock(&g_mock_io_lock);
    atomic_fetch_or(&g_hw.umd_set_output_mask, (1u << idx));
    mock_trace_push(5);
    return 0;
}

static int mock_umd_net_prepare(void *net)
{
    if (!net) return 1;
    atomic_fetch_add(&g_hw.umd_net_prepare_calls, 1);
    int frc = atomic_load(&g_hw.net_prepare_fail_rc);
    if (frc != 0) return frc;
    mock_trace_push(6);
    return 0;
}

static int mock_umd_c_task_create(void **nets, int count, void **out_task)
{
    if (!nets || count < 1 || !out_task) return 1;
    atomic_fetch_add(&g_hw.umd_c_task_create_calls, 1);
    int frc = atomic_load(&g_hw.c_task_create_fail_rc);
    if (frc != 0) return frc;
    mock_trace_push(2);
    *out_task = (void *)(uintptr_t)0xCAFE0003u;
    return 0;
}

static int mock_umd_cpp_task_create(struct dijun_libcxx_ptr_vec *vec, void **out_task)
{
    if (!vec || !vec->begin || vec->end <= vec->begin || !out_task) return 1;
    atomic_fetch_add(&g_hw.umd_cpp_task_create_calls, 1);
    int frc = atomic_load(&g_hw.cpp_task_create_fail_rc);
    if (frc != 0) return frc;
    mock_trace_push(2);
    *out_task = (void *)(uintptr_t)0xCAFE0003u;
    return 0;
}

static int mock_umd_task_destroy(void *task)
{
    if (!task) return 1;
    atomic_fetch_add(&g_hw.umd_task_destroy_calls, 1);
    int frc = atomic_load(&g_hw.task_destroy_fail_rc);
    if (frc != 0) return frc;
    return 0;
}

static int mock_umd_task_set_freq(void *task, uint32_t min_mhz, uint32_t max_mhz)
{
    if (!task) return 1;
    int frc = atomic_load(&g_hw.task_set_freq_fail_rc);
    if (frc != 0) return frc;
    atomic_store(&g_hw.umd_task_last_min_mhz, min_mhz);
    atomic_store(&g_hw.umd_task_last_max_mhz, max_mhz);
    return 0;
}

static int mock_is_pool_stream(const void *stream)
{
    uintptr_t p = (uintptr_t)stream;
    uintptr_t base = (uintptr_t)&g_mock_stream_pool[0];
    uintptr_t end = (uintptr_t)&g_mock_stream_pool[MOCK_STREAM_POOL_CAP];
    return (p >= base && p < end &&
            ((p - base) % sizeof(struct mock_umd_stream_obj)) == 0u);
}

static void mock_hw_dma_write_outputs_locked(int partial_only, int late_out1_only)
{
    uint8_t in0 = 0x5Au;
    if (g_mock_bound_in[0].bound && g_mock_bound_in[0].mem &&
        g_mock_bound_in[0].mem->magic == MOCK_UMD_MEM_MAGIC &&
        g_mock_bound_in[0].mem->dup_fd >= 0) {
        uint8_t b = 0u;
        if (pread(g_mock_bound_in[0].mem->dup_fd, &b, 1u, (off_t)g_mock_bound_in[0].offset) == 1) {
            in0 = b;
        }
    }

    for (uint32_t j = 0; j < DIJUN_NPU_MAX_OUT_TENSORS; j++) {
        if (!g_mock_bound_out[j].bound || !g_mock_bound_out[j].mem) continue;
        struct mock_umd_mem_obj *m = g_mock_bound_out[j].mem;
        if (m->magic != MOCK_UMD_MEM_MAGIC || m->dup_fd < 0) continue;
        if (late_out1_only && j != 1u) continue;
        if (partial_only && j != 0u) continue;

        uint32_t wlen = g_mock_bound_out[j].size;
        if (partial_only || late_out1_only) {
            wlen = (wlen >= 2u) ? (wlen / 2u) : wlen;
        }
        if (wlen == 0u) continue;
        uint8_t *tmp = (uint8_t *)malloc(wlen);
        if (!tmp) continue;
        for (uint32_t k = 0; k < wlen; k++) {
            tmp[k] = mock_hw_expected_byte(in0, j, k);
        }
        ssize_t wr = pwrite(m->dup_fd, tmp, wlen, (off_t)g_mock_bound_out[j].offset);
        if (wr == (ssize_t)wlen) {
            atomic_fetch_add(&g_hw.umd_hw_dma_writes, 1);
        }
        free(tmp);
    }
}

static int mock_umd_stream_create(void *dev, void **out_stream, void *cfg)
{
    if (!dev || !out_stream || !cfg) return 1;
    atomic_fetch_add(&g_hw.umd_stream_create_calls, 1);
    int frc = atomic_load(&g_hw.stream_create_fail_rc);
    if (frc != 0) return frc;

    struct mock_umd_stream_obj *sobj = NULL;
    pthread_mutex_lock(&g_mock_io_lock);
    for (uint32_t i = 0; i < MOCK_STREAM_POOL_CAP; i++) {
        uint32_t idx = (g_mock_stream_cursor + i) % MOCK_STREAM_POOL_CAP;
        if (!g_mock_stream_pool[idx].in_use) {
            sobj = &g_mock_stream_pool[idx];
            sobj->magic = MOCK_UMD_STREAM_MAGIC;
            sobj->stream_id = ++g_mock_next_stream_id;
            sobj->in_use = 1;
            g_mock_stream_cursor = (idx + 1u) % MOCK_STREAM_POOL_CAP;
            atomic_store(&g_hw.umd_last_created_stream_id, sobj->stream_id);
            break;
        }
    }
    pthread_mutex_unlock(&g_mock_io_lock);
    if (!sobj) return -ENOMEM;

    mock_trace_push(3);
    *out_stream = sobj;
    return 0;
}

static int mock_umd_stream_destroy(void *stream)
{
    if (!stream) return 1;
    atomic_fetch_add(&g_hw.umd_stream_destroy_calls, 1);
    pthread_mutex_lock(&g_mock_io_lock);
    if (mock_is_pool_stream(stream)) {
        struct mock_umd_stream_obj *sobj = (struct mock_umd_stream_obj *)stream;
        if (sobj->magic == MOCK_UMD_STREAM_MAGIC) {
            atomic_store(&g_hw.umd_last_destroyed_stream_id, sobj->stream_id);
            sobj->in_use = 0;
            sobj->magic = 0u;
        }
    }
    pthread_mutex_unlock(&g_mock_io_lock);
    int frc = atomic_load(&g_hw.stream_destroy_fail_rc);
    if (frc != 0) return frc;
    return 0;
}

static int mock_umd_stream_launch(void *stream, void *task, void *patch_cfg)
{
    if (!stream || !task) return 1;
    if (atomic_load(&g_hw.expect_c_wrapper_patch_nonnull) && patch_cfg == NULL) {
        atomic_fetch_add(&g_hw.umd_launch_null_patch_hits, 1);
        return 1;
    }
    atomic_fetch_add(&g_hw.umd_launch_calls, 1);

    pthread_mutex_lock(&g_mock_io_lock);
    uint32_t sid = 0u;
    if (mock_is_pool_stream(stream)) {
        struct mock_umd_stream_obj *sobj = (struct mock_umd_stream_obj *)stream;
        if (sobj->magic == MOCK_UMD_STREAM_MAGIC) {
            sid = sobj->stream_id;
        }
    }
    atomic_store(&g_hw.umd_last_launch_stream_id, sid);
    uint32_t tmo_sid = atomic_load(&g_hw.umd_timedout_stream_id);
    if (sid != 0u && tmo_sid != 0u && sid == tmo_sid) {
        atomic_fetch_add(&g_hw.umd_reused_timedout_stream_hits, 1);
    }
    int frc = atomic_load(&g_hw.stream_launch_fail_rc);
    if (frc != 0) {
        pthread_mutex_unlock(&g_mock_io_lock);
        return frc;
    }
    /* Simulate real VIP9000 zero-copy hardware DMA writing directly to bound output memfds */
    int dma_mode = atomic_load(&g_hw.hw_dma_write_mode);
    if (dma_mode == MOCK_DMA_MODE_FULL) {
        mock_hw_dma_write_outputs_locked(0, 0);
    } else if (dma_mode == MOCK_DMA_MODE_PARTIAL_LAUNCH ||
               dma_mode == MOCK_DMA_MODE_PARTIAL_LATE_ON_TIMEOUT) {
        mock_hw_dma_write_outputs_locked(1, 0);
    }
    pthread_mutex_unlock(&g_mock_io_lock);

    mock_trace_push(7);
    return 0;
}

static int mock_umd_stream_sync(void *stream)
{
    if (!stream) return 1;
    atomic_fetch_add(&g_hw.umd_sync_calls, 1);
    int frc = atomic_load(&g_hw.stream_sync_fail_rc);
    if (frc != 0) {
        pthread_mutex_lock(&g_mock_io_lock);
        if (mock_is_pool_stream(stream)) {
            struct mock_umd_stream_obj *sobj = (struct mock_umd_stream_obj *)stream;
            if (sobj->magic == MOCK_UMD_STREAM_MAGIC && frc == -ETIMEDOUT) {
                atomic_store(&g_hw.umd_timedout_stream_id, sobj->stream_id);
            }
        }
        /* Simulate in-flight late DMA write occurring during timeout window */
        if (atomic_load(&g_hw.hw_dma_write_mode) == MOCK_DMA_MODE_PARTIAL_LATE_ON_TIMEOUT) {
            mock_hw_dma_write_outputs_locked(0, 1);
        }
        pthread_mutex_unlock(&g_mock_io_lock);
        return frc;
    }
    mock_trace_push(8);
    return 0;
}

/* R3 Bug #3 anti-regression trap: libNBGlinker.so::0x8014 -> 0x16e70 -> 0x16f9c
 * dereferences [x0 + 0x30] (const struct nbg_hw_cfg *). Device::Get manages it;
 * calling ops->nbg_init manually before dev_get (especially with hw_cfg == NULL)
 * MUST fail immediately! */
static int mock_nbg_linker_init(const void *hw_cfg, uint32_t mode, size_t prealloc_size)
{
    (void)mode;
    (void)prealloc_size;
    if (g_r2) {
        atomic_fetch_add(&g_r2->manual_nbg_init_calls, 1);
        if (atomic_load(&g_r2->dev_get_calls) == 0) {
            atomic_fetch_add(&g_r2->manual_nbg_init_before_dev, 1);
        }
        if (hw_cfg == NULL) {
            atomic_fetch_add(&g_r2->manual_nbg_init_null_cfg, 1);
            /* Mirror real libNBGlinker.so::0x16f9c SEGV_MAPERR @ 0x30 */
            signal(SIGSEGV, SIG_DFL);
            syscall(SYS_kill, getpid(), SIGSEGV);
            return -EFAULT;
        }
    }
    return -EINVAL;
}

static int mock_nbg_linker_destroy(void)
{
    if (g_r2) atomic_fetch_add(&g_r2->manual_nbg_destroy_calls, 1);
    return -EINVAL;
}

static void mock_r3_null_nbg_regression_hook(void)
{
    (void)mock_nbg_linker_init(NULL, 0u, 0u);
}

static void mock_canary_child_hook(void)
{
    if (atomic_load(&g_hw.canary_abort_dev_get)) {
        syscall(SYS_kill, getpid(), SIGABRT);
    }
}

static void mock_canary_flag_hook(uint32_t flag)
{
    if (flag == 0x1u && atomic_load(&g_hw.canary_abort_on_flag_0x1)) {
        syscall(SYS_kill, getpid(), SIGABRT);
    }
}

static void fill_mock_ops(struct dijun_npu_hw_ops *ops, const char *npu_root,
                          const char *proc_mods, uint32_t abi_mode, uint32_t idle_ms)
{
    memset(ops, 0, sizeof(*ops));
    ops->sys.open_fn = mock_sys_open;
    ops->sys.ioctl_fn = mock_sys_ioctl;
    ops->sys.write_fn = mock_sys_write;
    ops->sys.close_fn = mock_sys_close;
    ops->npu_etc_root = npu_root;
    ops->proc_modules_path = proc_mods;
    ops->abi_mode = abi_mode;
    ops->rpmsg_retry_max = DIJUN_NPU_RPMSG_RETRY_MAX;
    ops->rpmsg_retry_delay_us = 10000u; /* real 10 ms backoff */
    ops->idle_grace_ms = idle_ms;

    ops->dev_get = mock_umd_dev_get;
    ops->dev_release = mock_umd_dev_release;
    ops->mem_map = mock_umd_mem_map;
    ops->mem_unmap = mock_umd_mem_unmap;
    ops->mem_cache_start = mock_umd_cache_start;
    ops->mem_cache_end = mock_umd_cache_end;
    ops->net_create = mock_umd_net_create;
    ops->net_destroy = mock_umd_net_destroy;
    ops->net_get_in_cnt = mock_umd_net_in_cnt;
    ops->net_get_out_cnt = mock_umd_net_out_cnt;
    ops->net_set_input = mock_umd_net_set_in;
    ops->net_set_output = mock_umd_net_set_out;
    ops->net_prepare = mock_umd_net_prepare;
    if (abi_mode == DIJUN_NPU_ABI_WRAPPER_C) {
        ops->c_task_create = mock_umd_c_task_create;
    } else {
        ops->task_create = mock_umd_cpp_task_create;
    }
    ops->task_destroy = mock_umd_task_destroy;
    ops->task_set_work_freq = mock_umd_task_set_freq;
    ops->stream_create = mock_umd_stream_create;
    ops->stream_destroy = mock_umd_stream_destroy;
    ops->stream_launch = mock_umd_stream_launch;
    ops->stream_sync = mock_umd_stream_sync;
    ops->nbg_init = mock_nbg_linker_init;
    ops->nbg_destroy = mock_nbg_linker_destroy;
    ops->canary_child_hook = mock_canary_child_hook;
    ops->canary_flag_hook = mock_canary_flag_hook;
}

static void *bridge_thread_fn(void *arg)
{
    (void)dijun_npu_bridge_run_loop((int)(intptr_t)arg);
    return NULL;
}

struct stress_worker_arg {
    const char *sock_path;
    int         worker_id;
    int         iters;
    atomic_int *failures;
};

static void *stress_worker_fn(void *arg)
{
    struct stress_worker_arg *wa = (struct stress_worker_arg *)arg;
    dijun_npu_client_t *cli = NULL;
    if (dijun_npu_client_open(wa->sock_path, &cli) != 0 || !cli) {
        atomic_fetch_add(wa->failures, 1);
        return NULL;
    }

    for (int it = 0; it < wa->iters; it++) {
        struct dijun_npu_probe_resp pr;
        if (dijun_npu_client_probe(cli, 0u, &pr) != 0 || pr.dev_open_mask != 0xf7u) {
            atomic_fetch_add(wa->failures, 1);
            break;
        }

        struct dijun_npu_load_resp lr;
        if (dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) != 0 ||
            lr.model_handle == 0u) {
            atomic_fetch_add(wa->failures, 1);
            break;
        }

        int in_fds[4], out_fds[4];
        struct dijun_npu_tensor_desc idesc[4], odesc[4];
        int ok_alloc = 1;
        for (int k = 0; k < 4; k++) {
            in_fds[k] = create_memfd_test(4096u, (uint8_t)(0x10 + wa->worker_id + k));
            out_fds[k] = create_memfd_test(4096u, 0u);
            if (in_fds[k] < 0 || out_fds[k] < 0) ok_alloc = 0;
            idesc[k].offset = 0u; idesc[k].bytes = 512u;
            odesc[k].offset = 0u; odesc[k].bytes = 256u;
        }

        struct dijun_npu_infer_v2_resp ir;
        uint32_t pl = (uint32_t)((it % 4) + 1); /* cycle 177/538/855/1200 MHz */
        int irc = ok_alloc ? dijun_npu_client_infer_multi_dmabuf(
                                 cli, lr.model_handle,
                                 in_fds, idesc, 4u, out_fds, odesc, 4u, pl, 0u, &ir)
                           : -ENOMEM;

        for (int k = 0; k < 4; k++) {
            if (in_fds[k] >= 0) close(in_fds[k]);
            if (out_fds[k] >= 0) close(out_fds[k]);
        }

        int urc = dijun_npu_client_unload(cli, lr.model_handle);
        if (irc != 0 || urc != 0 || ir.inputs_bound != 4u || ir.outputs_bound != 4u ||
            ir.backend_hw != 1u || ir.mem_map_flags_used != 0x7u) {
            atomic_fetch_add(wa->failures, 1);
            break;
        }
    }

    dijun_npu_client_close(cli);
    return NULL;
}

static void serve_sig_stop(int sig)
{
    (void)sig;
    dijun_npu_bridge_request_stop();
}

static int run_serve_only(const char *npu_etc_root, const char *sock_path, const char *ready_file)
{
    char tmpl[] = "/tmp/w45_npu_srv_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) return 2;

    char proc_mods[256], gate_state[256];
    snprintf(proc_mods, sizeof(proc_mods), "%s/proc_modules", root);
    snprintf(gate_state, sizeof(gate_state), "%s/npu_aiawb_gate.state", root);
    int mfd = open(proc_mods, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (mfd >= 0) {
        const char *txt = "xring_hpc 119128 0\nhpc_cdev 26560 0\nhpc_rpmsg 49928 0\nxring_ocm 48840 0\n";
        ssize_t wr = write(mfd, txt, strlen(txt));
        (void)wr;
        close(mfd);
    }
    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_state, 1);

    if (mock_r2_init_shared() != 0) {
        remove_tree(root);
        return 2;
    }
    mock_hw_reset();
    atomic_store(&g_hw.rpmsg_fail_before_ready, 2);
    struct dijun_npu_hw_ops ops;
    fill_mock_ops(&ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);
    dijun_npu_bridge_set_hw_ops(&ops);

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, serve_sig_stop);
    signal(SIGINT, serve_sig_stop);

    int lfd = dijun_npu_bridge_create_listener(sock_path);
    if (lfd < 0) {
        remove_tree(root);
        return 3;
    }

    pthread_t th;
    if (pthread_create(&th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) != 0) {
        close(lfd);
        remove_tree(root);
        return 4;
    }
    /* Wait briefly for startup probe to finish */
    npu_sleep_us(120000u);

    int rfd = open(ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (rfd >= 0) {
        ssize_t wr = write(rfd, "READY\n", 6u);
        (void)wr;
        close(rfd);
    }

    pthread_join(th, NULL);
    close(lfd);
    (void)unlink(sock_path);
    dijun_npu_bridge_shutdown();

    int inv_ok = (atomic_load(&g_hw.mdr_open_calls) == 0 &&
                  atomic_load(&g_hw.rpmsg_open_before_boot_hits) == 0 &&
                  atomic_load(&g_hw.rpmsg_eio_hits) == 0 &&
                  atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 &&
                  atomic_load(&g_hw.qos_open_cnt) == 0 &&
                  atomic_load(&g_r2->dma_heap_ioctl_calls) >= 1 &&
                  atomic_load(&g_r2->dma_heap_bad_req_hits) == 0 &&
                  atomic_load(&g_r2->dma_heap_open_cnt) == 0 &&
                  atomic_load(&g_r2->dev_get_calls) >= 1 &&
                  atomic_load(&g_r2->dev_release_calls) == atomic_load(&g_r2->dev_get_calls) &&
                  atomic_load(&g_r2->manual_nbg_init_calls) == 0 &&
                  atomic_load(&g_r2->manual_nbg_init_before_dev) == 0 &&
                  atomic_load(&g_r2->manual_nbg_init_null_cfg) == 0 &&
                  atomic_load(&g_r2->manual_nbg_destroy_calls) == 0);
    fprintf(stdout,
            "serve_only_summary: ok=%d mdr_calls=%d preboot_rpmsg=%d eio=%d active_mems=%d "
            "hpc_fds=%d qos_fds=%d dma_heap_ioctls=%d dma_heap_open=%d "
            "dev_get=%d dev_rel=%d manual_nbg_init=%d manual_nbg_null=%d manual_nbg_destroy=%d\n",
            inv_ok, atomic_load(&g_hw.mdr_open_calls),
            atomic_load(&g_hw.rpmsg_open_before_boot_hits),
            atomic_load(&g_hw.rpmsg_eio_hits),
            atomic_load(&g_hw.umd_active_mems),
            atomic_load(&g_hw.hpc_cdev_open_cnt),
            atomic_load(&g_hw.qos_open_cnt),
            atomic_load(&g_r2->dma_heap_ioctl_calls),
            atomic_load(&g_r2->dma_heap_open_cnt),
            atomic_load(&g_r2->dev_get_calls),
            atomic_load(&g_r2->dev_release_calls),
            atomic_load(&g_r2->manual_nbg_init_calls),
            atomic_load(&g_r2->manual_nbg_init_null_cfg),
            atomic_load(&g_r2->manual_nbg_destroy_calls));
    mock_r2_fini_shared();
    remove_tree(root);
    return inv_ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 5 && strcmp(argv[1], "--serve-only") == 0) {
        return run_serve_only(argv[2], argv[3], argv[4]);
    }
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <extracted_vendor_etc_npu_dir>\n", argv[0]);
        return 2;
    }
    const char *npu_etc_root = argv[1];

    int fd_start = count_open_fds();
    CHECK(fd_start >= 0, "count_open_fds failed");
    CHECK(mock_r2_init_shared() == 0, "mock_r2_init_shared failed");

    char tmpl[] = "/tmp/w45_npu_suite_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp failed");

    char sock_path[108], gate_state[256], proc_mods[256], rcam_in[192], rcam_out[192];
    snprintf(sock_path, sizeof(sock_path), "%s/npu.v1", root);
    snprintf(gate_state, sizeof(gate_state), "%s/npu_aiawb_gate.state", root);
    snprintf(proc_mods, sizeof(proc_mods), "%s/proc_modules", root);
    snprintf(rcam_in, sizeof(rcam_in), "%s/RCamControlSettings.in", root);
    snprintf(rcam_out, sizeof(rcam_out), "%s/RCamControlSettings.out", root);

    int mfd = open(proc_mods, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(mfd >= 0, "create proc_modules");
    const char *mods_txt = "xring_hpc 119128 0\nhpc_cdev 26560 0\nhpc_rpmsg 49928 0\nxring_ocm 48840 0\n";
    CHECK(write(mfd, mods_txt, strlen(mods_txt)) == (ssize_t)strlen(mods_txt), "write proc_modules");
    close(mfd);

    int rfd = open(rcam_in, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(rfd >= 0, "create rcam_in");
    const char *rcam_txt = "# RCam\nenabaleAIAwb=0\notherKey=1\n";
    CHECK(write(rfd, rcam_txt, strlen(rcam_txt)) == (ssize_t)strlen(rcam_txt), "write rcam_in");
    close(rfd);

    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_state, 1);

    /* ========================================================================
     * TEST 1: Fix 1 Ordering (HDEV_BOOT -> 10ms x 15 hpc-rpmsg backoff),
     *         zero /dev/hpc-mdr probe, dev_mask=0xf7, Fix 2 Wrapper C ABI &
     *         isolated Memory_Map Canary {0x1,0x2,0x3,0x7} + 0x1 crash isolation
     * ======================================================================== */
    mock_hw_reset();
    atomic_store(&g_r2->require_dmabuf_magic, 1); /* Enforce DMA_HEAP_IOCTL_ALLOC in canary! */
    atomic_store(&g_hw.rpmsg_fail_before_ready, 3); /* 3 ENODEV retries x 10 ms -> pass on 4th */
    atomic_store(&g_hw.canary_abort_on_flag_0x1, 1); /* 0x1 crashes sub-fork; 0x7 still found! */

    struct dijun_npu_hw_ops ops;
    fill_mock_ops(&ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);
    dijun_npu_bridge_set_hw_ops(&ops);

    int lfd = dijun_npu_bridge_create_listener(sock_path);
    CHECK(lfd >= 0, "create listener failed");
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0, "spawn bridge");
    npu_sleep_us(200000u); /* allow 3x10ms retry + canary */

    /* Immediately after cold probe, /dev/hpc-cdev MUST be closed (npu_sys_pm_wksrc = 0) */
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
          "cold probe leaked /dev/hpc-cdev (cnt=%d)", atomic_load(&g_hw.hpc_cdev_open_cnt));
    CHECK(atomic_load(&g_hw.mdr_open_calls) == 0,
          "/dev/hpc-mdr MUST NOT be probed (calls=%d)", atomic_load(&g_hw.mdr_open_calls));
    CHECK(atomic_load(&g_hw.rpmsg_open_before_boot_hits) == 0,
          "/dev/hpc-rpmsg opened BEFORE HDEV_BOOT!");
    CHECK(atomic_load(&g_hw.rpmsg_eio_hits) == 0,
          "same-PID -EIO hit during probe!");
    CHECK(atomic_load(&g_hw.rpmsg_max_concurrent) <= 1,
          "concurrent /dev/hpc-rpmsg opens > 1!");

    dijun_npu_client_t *cli = NULL;
    CHECK(dijun_npu_client_open(sock_path, &cli) == 0 && cli != NULL, "client open");
    CHECK(dijun_npu_client_ping(cli) == 0, "client ping");

    struct dijun_npu_probe_resp pr;
    CHECK(dijun_npu_client_probe(cli, 0u, &pr) == 0, "client probe");
    CHECK(pr.dev_open_mask == 0xf7u, "expected dev_open_mask=0xf7, got 0x%x", pr.dev_open_mask);
    CHECK(pr.hpc_boot_status == 1, "expected boot=1, got %d", pr.hpc_boot_status);
    CHECK(pr.rpmsg_retry_count == 3u, "expected rpmsg_retry_count=3, got %u", pr.rpmsg_retry_count);
    CHECK(pr.rpmsg_open_errno == 0u, "expected rpmsg_open_errno=0, got %u", pr.rpmsg_open_errno);
    CHECK(pr.umd_abi_mode == DIJUN_NPU_ABI_WRAPPER_C, "expected WRAPPER_C mode");
    CHECK(pr.canary_passed == 1u && pr.aiawb_gate_allow == 1u,
          "expected canary=1 gate=1, reason=%s", pr.reason);
    CHECK(pr.mem_map_flags_selected == 0x7u,
          "expected mem_map_flags_selected=0x7, got 0x%x", pr.mem_map_flags_selected);
    CHECK(pr.mem_map_flags_passed_mask == 0x0eu,
          "expected passed_mask=0x0e ({0x2,0x3,0x7}), got 0x%x", pr.mem_map_flags_passed_mask);
    CHECK(pr.hpc_wakelock_held == 0u && pr.current_freq_mhz == 0u, "expected idle wksrc=0 freq=0");
    CHECK(pr.stage_bitmap == 0x1fu, "expected all 5 stage bits (0x1f), got 0x%x", pr.stage_bitmap);

    /* Test query_gate rewriting RCamControlSettings.txt to enabaleAIAwb=1 */
    struct dijun_npu_gate_req greq;
    memset(&greq, 0, sizeof(greq));
    snprintf(greq.rcam_in_path, sizeof(greq.rcam_in_path), "%s", rcam_in);
    snprintf(greq.rcam_out_path, sizeof(greq.rcam_out_path), "%s", rcam_out);
    struct dijun_npu_gate_resp gresp;
    CHECK(dijun_npu_client_query_gate(cli, &greq, &gresp) == 0, "query_gate");
    CHECK(gresp.enable_aiawb_value == 1u && gresp.file_updated == 1u, "gate should write 1");

    /* Strict R2 Bug #1 & R3 Bug #3 cross-fork assertions */
    CHECK(atomic_load(&g_r2->dma_heap_ioctl_calls) >= 1,
          "Bug #1 regression: DMA_HEAP_IOCTL_ALLOC (0xc0184800) was NOT invoked in canary!");
    CHECK(atomic_load(&g_r2->dma_heap_bad_req_hits) == 0,
          "Bug #1 regression: bad dma_heap_allocation_data args (%d hits)",
          atomic_load(&g_r2->dma_heap_bad_req_hits));
    CHECK(atomic_load(&g_r2->dma_heap_open_cnt) == 0,
          "Bug #1 regression: /dev/dma_heap/system fd leaked (open_cnt=%d)",
          atomic_load(&g_r2->dma_heap_open_cnt));
    CHECK(atomic_load(&g_r2->dev_get_calls) >= 1 &&
          atomic_load(&g_r2->dev_release_calls) == atomic_load(&g_r2->dev_get_calls),
          "R3 Bug #3 check: Device_Get/Release balance mismatch (get=%d rel=%d)",
          atomic_load(&g_r2->dev_get_calls), atomic_load(&g_r2->dev_release_calls));
    CHECK(atomic_load(&g_r2->manual_nbg_init_calls) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_before_dev) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_null_cfg) == 0 &&
          atomic_load(&g_r2->manual_nbg_destroy_calls) == 0,
          "R3 Bug #3 regression: ops->nbg_init/destroy manually invoked in canary "
          "(init=%d before_dev=%d null_cfg=%d destroy=%d)",
          atomic_load(&g_r2->manual_nbg_init_calls),
          atomic_load(&g_r2->manual_nbg_init_before_dev),
          atomic_load(&g_r2->manual_nbg_init_null_cfg),
          atomic_load(&g_r2->manual_nbg_destroy_calls));

    /* Allow standard client memfd buffers in TEST 2..5 while keeping canary dma_heap active */
    atomic_store(&g_r2->require_dmabuf_magic, 0);

    fprintf(stdout, "[PASS] TEST 1: Fix1 boot-before-rpmsg (0xf7, retries=3, mdr=0) + Fix2 Wrapper C ABI & Canary 0x7 + R2 Bug#1 DMA_HEAP_IOCTL_ALLOC (0xc0184800) + R3 Bug#3 Device_Get-owned nbg_linker (manual_nbg=0)\n");

    /* ========================================================================
     * TEST 2: Fix 3 Multi-Tensor 8in/8out SCM_RIGHTS + 1200 MHz OPP Voting +
     *         Single-Open PID -EIO Guard on force_reprobe during active session +
     *         REAL 1000 ms Idle Grace Period releasing QoS & /dev/hpc-cdev!
     * ======================================================================== */
    struct dijun_npu_load_resp lr;
    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "load_nbg");
    CHECK(lr.model_handle >= 1u && lr.backend_hw == 1u && lr.hw_target == DIJUN_NBG_HW_TARGET,
          "load_nbg resp invalid");
    CHECK(atomic_load(&g_hw.umd_c_task_create_calls) == 1, "C wrapper Task_Create not called");
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 1, "hpc-cdev should be open during active model");

    /* Force-reprobe while UMD holds /dev/hpc-rpmsg MUST NOT trigger same-PID -EIO! */
    struct dijun_npu_probe_resp pr_active;
    CHECK(dijun_npu_client_probe(cli, 1u, &pr_active) == 0, "reprobe while active");
    CHECK(pr_active.dev_open_mask == 0xf7u && pr_active.rpmsg_open_errno == 0u,
          "reprobe while active failed mask=0x%x err=%u", pr_active.dev_open_mask, pr_active.rpmsg_open_errno);
    CHECK(atomic_load(&g_hw.rpmsg_eio_hits) == 0 && atomic_load(&g_hw.rpmsg_max_concurrent) <= 1,
          "EIO guard failed: eio=%d max_conc=%d",
          atomic_load(&g_hw.rpmsg_eio_hits), atomic_load(&g_hw.rpmsg_max_concurrent));

    /* 8in/8out (16 DMA-BUF fds via SCM_RIGHTS) at perf_level=4 (1200 MHz) */
    int in8[8], out8[8];
    struct dijun_npu_tensor_desc id8[8], od8[8];
    for (int k = 0; k < 8; k++) {
        in8[k] = create_memfd_test(4096u, (uint8_t)(0x20 + k));
        out8[k] = create_memfd_test(4096u, 0u);
        CHECK(in8[k] >= 0 && out8[k] >= 0, "memfd8 alloc");
        id8[k].offset = (uint32_t)(k * 64); id8[k].bytes = 512u;
        od8[k].offset = (uint32_t)(k * 32); od8[k].bytes = 256u;
    }
    struct dijun_npu_infer_v2_resp ir8;
    mock_reset_map_unmap_logs();
    CHECK(dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                              in8, id8, 8u, out8, od8, 8u,
                                              DIJUN_NPU_PERF_MAX, 0u, &ir8) == 0,
          "8in/8out infer failed");
    CHECK(mock_verify_exact_reverse_unmap(16u),
          "TEST 2: 8in/8out mem_unmap handle sequence did not match exact LIFO reverse order!");
    for (int k = 0; k < 8; k++) {
        CHECK(verify_memfd_hw_pattern(out8[k], od8[k].offset, od8[k].bytes, 0x20u, (uint32_t)k),
              "TEST 2: real memfd DMA output[%d] pattern mismatch", k);
        CHECK(verify_memfd_range_const(out8[k], 0u, od8[k].offset, 0u) &&
              verify_memfd_range_const(out8[k], (size_t)od8[k].offset + od8[k].bytes,
                                       4096u - ((size_t)od8[k].offset + od8[k].bytes), 0u),
              "TEST 2: real memfd DMA output[%d] guard region corrupted", k);
        close(in8[k]);
        close(out8[k]);
    }

    CHECK(ir8.backend_hw == 1u && ir8.zerocopy_mapped == 1u, "expected HW zero-copy infer");
    CHECK(ir8.inputs_bound == 8u && ir8.outputs_bound == 8u, "expected 8in/8out bound");
    CHECK(ir8.out_bytes_written == 8u * 256u, "expected 2048 total out bytes");
    CHECK(ir8.voted_freq_mhz == 1200u, "expected 1200 MHz vote, got %u", ir8.voted_freq_mhz);
    CHECK(ir8.mem_map_flags_used == 0x7u, "expected mmap flags 0x7");
    CHECK(atomic_load(&g_hw.qos_last_written_hz) == 1200000000u,
          "expected 1200000000 Hz on /dev/npu_freq_qos_min, got %u",
          atomic_load(&g_hw.qos_last_written_hz));
    CHECK(atomic_load(&g_hw.umd_task_last_min_mhz) == 1200u &&
          atomic_load(&g_hw.umd_task_last_max_mhz) == 1200u, "Task_SetWorkFreq mismatch");
    CHECK(atomic_load(&g_hw.umd_set_input_mask) == 0xffu &&
          atomic_load(&g_hw.umd_set_output_mask) == 0xffu, "all 8in/8out indices must be bound");
    CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "Memory_UnMap leak!");
    CHECK(atomic_load(&g_hw.umd_launch_null_patch_hits) == 0, "LaunchTask passed NULL patch_cfg!");

    /* Explicit set_freq stepping across all OPP tiers: 177 -> 538 -> 855 -> 1200 MHz */
    static const struct { uint32_t pl; uint32_t mhz; } opp_steps[4] = {
        { DIJUN_NPU_PERF_LOW, 177u },
        { DIJUN_NPU_PERF_BALANCED, 538u },
        { DIJUN_NPU_PERF_HIGH, 855u },
        { DIJUN_NPU_PERF_MAX, 1200u },
    };
    for (int s = 0; s < 4; s++) {
        struct dijun_npu_freq_resp fr;
        CHECK(dijun_npu_client_set_freq(cli, opp_steps[s].pl, 0u, 0u, &fr) == 0, "set_freq");
        CHECK(fr.applied_freq_mhz == opp_steps[s].mhz, "expected %u MHz, got %u",
              opp_steps[s].mhz, fr.applied_freq_mhz);
        CHECK(atomic_load(&g_hw.qos_last_written_hz) == opp_steps[s].mhz * 1000000u, "Hz mismatch");
    }

    /* Unload model -> arms REAL 1000 ms grace timer */
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "unload_model");
    npu_sleep_us(50000u); /* 50 ms < 1000 ms: still warm */
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 1,
          "expected hpc-cdev warm during 1000ms grace (at 50ms), got %d",
          atomic_load(&g_hw.hpc_cdev_open_cnt));

    /* Wait 1150 ms (> 1000 ms grace): daemon MUST automatically zero QoS & release /dev/hpc-cdev */
    npu_sleep_us(1150000u);
    CHECK(atomic_load(&g_hw.qos_last_written_hz) == 0u,
          "expected QoS freq zeroed after 1000ms grace, got %u Hz",
          atomic_load(&g_hw.qos_last_written_hz));
    CHECK(atomic_load(&g_hw.qos_open_cnt) == 0,
          "expected /dev/npu_freq_qos_min closed after grace, got %d",
          atomic_load(&g_hw.qos_open_cnt));
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
          "expected /dev/hpc-cdev released after 1000ms grace (npu_sys_pm_wksrc=0), got %d",
          atomic_load(&g_hw.hpc_cdev_open_cnt));

    struct dijun_npu_probe_resp pr_idle;
    CHECK(dijun_npu_client_probe(cli, 0u, &pr_idle) == 0, "probe after grace");
    CHECK(pr_idle.current_freq_mhz == 0u && pr_idle.hpc_wakelock_held == 0u,
          "expected idle telemetry freq=0 wksrc=0");

    fprintf(stdout, "[PASS] TEST 2: 8in/8out SCM_RIGHTS + 177/538/855/1200 MHz OPP + EIO guard + REAL 1000ms idle grace -> wksrc=0\n");

    /* ========================================================================
     * TEST 3: Legacy v1 1in/1out wire compat + TSan 4-thread concurrent stress
     * ======================================================================== */
    atomic_store(&g_hw.mock_net_in_cnt, 1u);
    atomic_store(&g_hw.mock_net_out_cnt, 1u);
    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "v1 load");
    int v1_in = create_memfd_test(4096u, 0x55);
    int v1_out = create_memfd_test(4096u, 0x00);
    int raw_s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un raddr;
    memset(&raddr, 0, sizeof(raddr));
    raddr.sun_family = AF_UNIX;
    snprintf(raddr.sun_path, sizeof(raddr.sun_path), "%s", sock_path);
    CHECK(raw_s >= 0 && connect(raw_s, (struct sockaddr *)&raddr, sizeof(raddr)) == 0, "v1 connect");

    struct dijun_npu_infer_req v1_req = {
        .model_handle = lr.model_handle, .in_bytes = 512u, .in_offset = 0u,
        .out_capacity = 128u, .out_offset = 0u, .flags = 0u,
    };
    struct dijun_npu_hdr v1h;
    dijun_npu_hdr_init(&v1h, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF,
                       99u, 2u, (uint32_t)sizeof(v1_req), 0);
    v1h.version = DIJUN_NPU_PROTO_VER_V1;
    int v1_fds[2] = { v1_in, v1_out };
    CHECK(dijun_npu_send_msg(raw_s, &v1h, &v1_req, v1_fds, 2u) == 0, "v1 send");
    struct dijun_npu_infer_resp v1_resp;
    uint16_t v1_nfds = 0u;
    CHECK(dijun_npu_recv_msg(raw_s, &v1h, &v1_resp, sizeof(v1_resp), NULL, &v1_nfds) == 0 &&
          v1h.status == 0 && v1_resp.backend_hw == 1u && v1_resp.out_bytes_written == 128u,
          "v1 compat infer failed");
    close(raw_s); close(v1_in); close(v1_out);
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "v1 unload");

    /* 4-thread concurrent stress under TSan (4in/4out model contract) */
    atomic_store(&g_hw.mock_net_in_cnt, 4u);
    atomic_store(&g_hw.mock_net_out_cnt, 4u);
    atomic_int stress_fails = 0;
    pthread_t workers[4];
    struct stress_worker_arg wargs[4];
    for (int w = 0; w < 4; w++) {
        wargs[w].sock_path = sock_path;
        wargs[w].worker_id = w;
        wargs[w].iters = 6;
        wargs[w].failures = &stress_fails;
        CHECK(pthread_create(&workers[w], NULL, stress_worker_fn, &wargs[w]) == 0, "spawn stress worker");
    }
    for (int w = 0; w < 4; w++) pthread_join(workers[w], NULL);
    CHECK(atomic_load(&stress_fails) == 0, "stress workers had %d failures", atomic_load(&stress_fails));
    CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "stress leaked mapped mems");
    CHECK(atomic_load(&g_hw.rpmsg_eio_hits) == 0, "stress triggered EIO");

    /* ========================================================================
     * TEST 4: Fault Injection (Canary Device_Get SIGABRT -> gate=0 & state "0\n")
     * ======================================================================== */
    atomic_store(&g_hw.canary_abort_dev_get, 1);
    struct dijun_npu_probe_resp pr_abort;
    CHECK(dijun_npu_client_probe(cli, 1u, &pr_abort) == 0, "reprobe with SIGABRT");
    CHECK(pr_abort.canary_passed == 0u && pr_abort.aiawb_gate_allow == 0u,
          "SIGABRT canary must block gate");
    CHECK(strstr(pr_abort.reason, "canary_signaled_sig") != NULL,
          "expected signaled reason, got %s", pr_abort.reason);
    char gval[8] = {0};
    int gfd = open(gate_state, O_RDONLY | O_CLOEXEC);
    CHECK(gfd >= 0 && read(gfd, gval, sizeof(gval) - 1u) > 0 && gval[0] == '0',
          "gate state file must flip to 0");
    close(gfd);

    dijun_npu_client_close(cli);
    dijun_npu_bridge_request_stop();
    pthread_join(srv_th, NULL);
    close(lfd);
    dijun_npu_bridge_shutdown();
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 && atomic_load(&g_hw.qos_open_cnt) == 0,
          "shutdown leaked hpc/qos fds");

    fprintf(stdout, "[PASS] TEST 3 & 4: v1 compat + 4-thread TSan stress + SIGABRT fail-closed gate\n");

    /* ========================================================================
     * TEST 5: Negative rpmsg Exhaustion (15 retries ENODEV -> mask=0xf5, gate=0)
     *         + C++ 25-sym Fallback Mode + Multi-Tensor SW Fallback
     * ======================================================================== */
    mock_hw_reset();
    atomic_store(&g_hw.rpmsg_fail_before_ready, 100); /* always ENODEV */
    fill_mock_ops(&ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_CPP_FALLBACK, UINT32_MAX);
    ops.rpmsg_retry_delay_us = 1000u; /* fast 1ms x 15 for negative test */
    atomic_store(&g_hw.expect_c_wrapper_patch_nonnull, 0);
    dijun_npu_bridge_set_hw_ops(&ops);

    lfd = dijun_npu_bridge_create_listener(sock_path);
    CHECK(lfd >= 0, "create listener 2");
    CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0, "spawn bridge 2");
    npu_sleep_us(120000u);

    CHECK(dijun_npu_client_open(sock_path, &cli) == 0, "client open 2");
    struct dijun_npu_probe_resp pr_fail;
    CHECK(dijun_npu_client_probe(cli, 0u, &pr_fail) == 0, "probe rpmsg fail");
    CHECK(pr_fail.dev_open_mask == 0xf5u && pr_fail.rpmsg_retry_count == 15u &&
          pr_fail.rpmsg_open_errno == (uint32_t)ENODEV && pr_fail.aiawb_gate_allow == 0u,
          "expected 0xf5/15/ENODEV/allow=0, got mask=0x%x retries=%u err=%u allow=%u",
          pr_fail.dev_open_mask, pr_fail.rpmsg_retry_count,
          pr_fail.rpmsg_open_errno, pr_fail.aiawb_gate_allow);

    /* Now let rpmsg succeed in C++ 25-symbol fallback mode */
    atomic_store(&g_hw.rpmsg_fail_before_ready, 1);
    struct dijun_npu_probe_resp pr_cpp;
    CHECK(dijun_npu_client_probe(cli, 1u, &pr_cpp) == 0, "probe cpp fallback");
    CHECK(pr_cpp.dev_open_mask == 0xf7u && pr_cpp.umd_abi_mode == DIJUN_NPU_ABI_CPP_FALLBACK &&
          pr_cpp.aiawb_gate_allow == 1u && pr_cpp.mem_map_flags_selected == 0x7u,
          "C++ fallback probe failed: mask=0x%x abi=%u allow=%u mmap=0x%x",
          pr_cpp.dev_open_mask, pr_cpp.umd_abi_mode, pr_cpp.aiawb_gate_allow, pr_cpp.mem_map_flags_selected);

    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "cpp load");
    CHECK(atomic_load(&g_hw.umd_cpp_task_create_calls) == 1, "C++ Task::Create not called");
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "cpp unload");
    CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0, "immediate release mode should drop hpc_fd");

    /* Production fail-closed verification (or opt-in synthetic fallback when explicitly built) */
    atomic_store(&g_hw.mock_net_in_cnt, 2u);
    atomic_store(&g_hw.mock_net_out_cnt, 2u);
    atomic_store(&g_hw.reject_all_mem_maps, 1);
    CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0, "sw load");
    int sw_in[2] = { create_memfd_test(4096u, 0x42), create_memfd_test(4096u, 0x42) };
    int sw_out[2] = { create_memfd_test(4096u, 0xA5u), create_memfd_test(4096u, 0x5Cu) };
    struct dijun_npu_tensor_desc sw_id[2] = { {0u, 256u}, {0u, 256u} };
    struct dijun_npu_tensor_desc sw_od[2] = { {0u, 128u}, {0u, 128u} };
    struct dijun_npu_infer_v2_resp sw_ir;
    int sw_rc = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                    sw_in, sw_id, 2u, sw_out, sw_od, 2u,
                                                    DIJUN_NPU_PERF_BALANCED, 0u, &sw_ir);
#if defined(DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK) && (DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK != 0)
    CHECK(sw_rc == 0, "opt-in test synthetic multi-tensor fallback failed (rc=%d)", sw_rc);
    CHECK(sw_ir.backend_hw == 0u && sw_ir.inputs_bound == 2u && sw_ir.outputs_bound == 2u &&
          sw_ir.out_bytes_written == 256u, "sw fallback resp mismatch");
    uint8_t *om = (uint8_t *)mmap(NULL, 4096u, PROT_READ, MAP_SHARED, sw_out[0], 0);
    CHECK(om != MAP_FAILED && om[0] == (uint8_t)(0x42 ^ 0x00 ^ 0x5au), "sw output math mismatch");
    munmap(om, 4096u);
#else
    CHECK(sw_rc == -EIO, "production mem_map fail MUST return -EIO, got %d", sw_rc);
    CHECK(sw_ir.backend_hw == 0u && sw_ir.out_bytes_written == 0u &&
          sw_ir.zerocopy_mapped == 0u && sw_ir.inputs_bound == 0u &&
          sw_ir.outputs_bound == 0u && sw_ir.out_tensor_bytes[0] == 0u &&
          sw_ir.out_tensor_bytes[1] == 0u,
          "production fail-closed resp must zero outputs and backend_hw");
    CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "mem_map failure leaked active mems");
    CHECK(verify_memfd_sentinel(sw_out[0], 4096u, 0xA5u) &&
          verify_memfd_sentinel(sw_out[1], 4096u, 0x5Cu),
          "production fail-closed mutated caller output sentinel bytes!");
#endif
    close(sw_in[0]); close(sw_in[1]); close(sw_out[0]); close(sw_out[1]);
    CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "sw unload");

    dijun_npu_client_close(cli);
    dijun_npu_bridge_request_stop();
    pthread_join(srv_th, NULL);
    close(lfd);
    dijun_npu_bridge_shutdown();
    fprintf(stdout, "[PASS] TEST 5: rpmsg 15x exhaustion (0xf5 fail-closed) + C++ 25-sym fallback + production fail-closed sentinel guard\n");

    /* ========================================================================
     * TEST 6: Direct R2 Unit Coverage of npu_canary_create_test_fd() across
     *   (a) Mock /dev/dma_heap/system + DMA_HEAP_IOCTL_ALLOC (0xc0184800) success
     *   (b) Mock /dev/dma_heap/system ioctl -ENOMEM error -> zero heap_fd leak
     *   (c) Non-root host ENOENT fallback to memfd_create -> valid fd & fd_delta=0
     * ======================================================================== */
    mock_hw_reset();
    struct dijun_npu_hw_ops r2_ops;
    fill_mock_ops(&r2_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);

    int fd_t6 = count_open_fds();
    /* (a) Primary DMA_HEAP_IOCTL_ALLOC 0xc0184800 success path */
    int dfd = npu_canary_create_test_fd(&r2_ops, 4096u);
    CHECK(dfd >= 0, "TEST 6a: dma_heap primary alloc failed");
    CHECK(atomic_load(&g_r2->dma_heap_ioctl_calls) == 1 &&
          atomic_load(&g_r2->dma_heap_bad_req_hits) == 0 &&
          atomic_load(&g_r2->dma_heap_open_cnt) == 0,
          "TEST 6a: dma_heap ioctl/close invariant failed");
    char magic_buf[8] = {0};
    CHECK(pread(dfd, magic_buf, sizeof(magic_buf), 0) == (ssize_t)sizeof(magic_buf) &&
          memcmp(magic_buf, "DMABUFOK", sizeof(magic_buf)) == 0,
          "TEST 6a: returned fd is not from DMA_HEAP_IOCTL_ALLOC");
    close(dfd);
    CHECK(count_open_fds() == fd_t6, "TEST 6a: fd leak");

    /* (b) DMA_HEAP_IOCTL_ALLOC failure -> heap_fd closed, returns -1 (no silent mask) */
    atomic_store(&g_r2->dma_heap_alloc_fail_mode, 1);
    int fail_fd = npu_canary_create_test_fd(&r2_ops, 4096u);
    CHECK(fail_fd < 0, "TEST 6b: expected -1 on dma_heap ioctl failure");
    CHECK(atomic_load(&g_r2->dma_heap_open_cnt) == 0, "TEST 6b: heap_fd leaked on ioctl error");
    CHECK(count_open_fds() == fd_t6, "TEST 6b: fd leak on ioctl error");
    atomic_store(&g_r2->dma_heap_alloc_fail_mode, 0);

    /* (c) Non-root host ENOENT fallback to memfd_create */
    atomic_store(&g_r2->dma_heap_enoent_mode, 1);
    int fb_fd = npu_canary_create_test_fd(&r2_ops, 4096u);
    if (geteuid() != 0) {
        CHECK(fb_fd >= 0, "TEST 6c: non-root host ENOENT memfd fallback failed");
        close(fb_fd);
    } else {
        CHECK(fb_fd < 0, "TEST 6c: root must fail closed when /dev/dma_heap/system absent");
    }
    CHECK(count_open_fds() == fd_t6, "TEST 6c: fd leak on fallback");
    atomic_store(&g_r2->dma_heap_enoent_mode, 0);

    fprintf(stdout, "[PASS] TEST 6: R2 direct dma_heap 0xc0184800 primary + ioctl-err zero-leak + non-root ENOENT memfd fallback (fd_delta=0)\n");

    /* ========================================================================
     * TEST 7: R3 Bug #3 Anti-Regression Gate (nbg_linker_init NULL hw_cfg @ 0x30)
     *   (a) Direct npu_run_fork_canary() MUST NOT call ops->nbg_init/destroy manually
     *       before Device_Get; Device_Get/Release own nbg_linker lifecycle cleanly.
     *   (b) Fault-injected regression calling ops->nbg_init(NULL, 0, 0) before dev_get
     *       MUST immediately fail canary with SIGSEGV (sig 11) and trip anti-regression counters.
     * ======================================================================== */
    mock_hw_reset();
    atomic_store(&g_r2->require_dmabuf_magic, 1);
    struct dijun_npu_hw_ops r3_ops;
    fill_mock_ops(&r3_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, 1000u);

    int fd_t7 = count_open_fds();
    struct npu_canary_result r3_cres;
    char r3_reason[128] = {0};
    int r3_ok = npu_run_fork_canary(&r3_ops, npu_etc_root, &r3_cres, r3_reason, sizeof(r3_reason));
    CHECK(r3_ok == 1, "TEST 7a: direct R3 canary failed: %s", r3_reason);
    CHECK(r3_cres.net_ok == 1u && r3_cres.mem_map_selected_flags == 0x7u &&
          r3_cres.mem_map_passed_mask == 0x0eu,
          "TEST 7a: unexpected canary result net=%u flags=0x%x mask=0x%x",
          r3_cres.net_ok, r3_cres.mem_map_selected_flags, r3_cres.mem_map_passed_mask);
    CHECK(atomic_load(&g_r2->dev_get_calls) == 1 && atomic_load(&g_r2->dev_release_calls) == 1,
          "TEST 7a: expected 1 Device_Get/Release pair, got get=%d rel=%d",
          atomic_load(&g_r2->dev_get_calls), atomic_load(&g_r2->dev_release_calls));
    CHECK(atomic_load(&g_r2->manual_nbg_init_calls) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_before_dev) == 0 &&
          atomic_load(&g_r2->manual_nbg_init_null_cfg) == 0 &&
          atomic_load(&g_r2->manual_nbg_destroy_calls) == 0,
          "TEST 7a: R3 Bug #3 regression detected: manual nbg_init/destroy invoked!");
    CHECK(count_open_fds() == fd_t7, "TEST 7a: fd leak");

    /* (b) Self-verify anti-regression trap catches NULL-first-arg nbg_init before dev_get */
    mock_hw_reset();
    r3_ops.canary_child_hook = mock_r3_null_nbg_regression_hook;
    memset(&r3_cres, 0, sizeof(r3_cres));
    r3_reason[0] = '\0';
    int r3_reg_ok = npu_run_fork_canary(&r3_ops, npu_etc_root, &r3_cres, r3_reason, sizeof(r3_reason));
    CHECK(r3_reg_ok == 0, "TEST 7b: NULL hw_cfg nbg_init before dev_get MUST fail canary!");
    CHECK(strstr(r3_reason, "canary_signaled_sig:11") != NULL,
          "TEST 7b: expected SIGSEGV (sig 11) trap reason, got %s", r3_reason);
    CHECK(atomic_load(&g_r2->manual_nbg_init_calls) == 1 &&
          atomic_load(&g_r2->manual_nbg_init_before_dev) == 1 &&
          atomic_load(&g_r2->manual_nbg_init_null_cfg) == 1 &&
          atomic_load(&g_r2->dev_get_calls) == 0,
          "TEST 7b: anti-regression counters mismatch (init=%d predev=%d null=%d dev_get=%d)",
          atomic_load(&g_r2->manual_nbg_init_calls),
          atomic_load(&g_r2->manual_nbg_init_before_dev),
          atomic_load(&g_r2->manual_nbg_init_null_cfg),
          atomic_load(&g_r2->dev_get_calls));
    CHECK(count_open_fds() == fd_t7, "TEST 7b: fd leak");

    fprintf(stdout, "[PASS] TEST 7: R3 Bug #3 anti-regression (manual_nbg_init=0, dev_get=1/dev_rel=1, NULL-hw_cfg pre-dev_get trap catches SIGSEGV sig:11, fd_delta=0)\n");

#if !defined(DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK) || (DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK == 0)
    /* ========================================================================
     * TEST 8 (ALL-P0-15): Production Fail-Closed Inference Semantics +
     *         Pre-Submit 100% Sentinel Guard + Post-Submit Stream Isolation +
     *         IPC Disconnect Cleanup
     * ======================================================================== */
    {
        int fd_t8 = count_open_fds();
        mock_hw_reset();
        struct dijun_npu_hw_ops p015_ops;
        fill_mock_ops(&p015_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
        dijun_npu_bridge_set_hw_ops(&p015_ops);

        lfd = dijun_npu_bridge_create_listener(sock_path);
        CHECK(lfd >= 0, "TEST 8: create listener");
        CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0,
              "TEST 8: spawn bridge");
        npu_sleep_us(120000u);

        CHECK(dijun_npu_client_open(sock_path, &cli) == 0 && cli != NULL, "TEST 8: client open");

        int p_in[2] = { create_memfd_test(4096u, 0x33u), create_memfd_test(4096u, 0x44u) };
        int p_out[2] = { create_memfd_test(4096u, 0xC3u), create_memfd_test(4096u, 0x96u) };
        CHECK(p_in[0] >= 0 && p_in[1] >= 0 && p_out[0] >= 0 && p_out[1] >= 0, "TEST 8: memfd");
        struct dijun_npu_tensor_desc pid[2] = { {0u, 256u}, {0u, 256u} };
        struct dijun_npu_tensor_desc pod[2] = { {0u, 128u}, {0u, 128u} };
        struct dijun_npu_infer_v2_resp pir;

        /* 8a. Stage 1 net_create failure -> LOAD_MODEL fails cleanly; direct backend_hw=0 -> -ENODEV */
        atomic_store(&g_hw.mock_net_in_cnt, 2u);
        atomic_store(&g_hw.mock_net_out_cnt, 2u);
        atomic_store(&g_hw.net_create_fail_rc, -ENOMEM);
        int rc8a_load = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
        atomic_store(&g_hw.net_create_fail_rc, 0);
        CHECK(rc8a_load == -ENOMEM && lr.backend_hw == 0u && lr.model_handle == 0u,
              "TEST 8a: load net_create failure must return -ENOMEM, got %d", rc8a_load);
        {
            struct dijun_npu_state nst;
            memset(&nst, 0, sizeof(nst));
            nst.hpc_fd = -1;
            nst.freq_qos_fd = -1;
            nst.ops = p015_ops;
            nst.using_custom_ops = 1;
            nst.umd_abi_mode = DIJUN_NPU_ABI_WRAPPER_C;
            nst.slots[0].in_use = 1;
            nst.slots[0].handle = 1u;
            nst.slots[0].input_count = 2u;
            nst.slots[0].output_count = 2u;
            nst.slots[0].backend_hw = 0u;
            struct dijun_npu_infer_v2_req nreq;
            memset(&nreq, 0, sizeof(nreq));
            nreq.model_handle = 1u;
            nreq.num_inputs = 2u;
            nreq.num_outputs = 2u;
            nreq.inputs[0] = pid[0]; nreq.inputs[1] = pid[1];
            nreq.outputs[0] = pod[0]; nreq.outputs[1] = pod[1];
            int nfds_arr[4] = { p_in[0], p_in[1], p_out[0], p_out[1] };
            int rc8a = npu_handle_infer_multi_Locked(&nst, &nreq, nfds_arr, 4u, &pir);
            CHECK(rc8a == -ENODEV, "TEST 8a: expected -ENODEV for backend_hw=0, got %d", rc8a);
            CHECK(pir.backend_hw == 0u && pir.out_bytes_written == 0u &&
                  pir.zerocopy_mapped == 0u && pir.inputs_bound == 0u && pir.outputs_bound == 0u,
                  "TEST 8a: non-zero infer resp on failure");
            CHECK(verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
                  verify_memfd_sentinel(p_out[1], 4096u, 0x96u),
                  "TEST 8a: output sentinel mutated!");
        }

        /* Load a real HW-backed model for 8b..8d */
        CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0 &&
              lr.backend_hw == 1u, "TEST 8: load HW model");

        /* 8b-1. Partial DMA-BUF mem_map failure on 2nd input -> exact -ENOMEM + reverse unmap */
        atomic_store(&g_hw.umd_total_maps, 0);
        atomic_store(&g_hw.mem_map_fail_after, 1);
        atomic_store(&g_hw.mem_map_fail_rc, -ENOMEM);
        int rc8b1 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                        p_in, pid, 2u, p_out, pod, 2u,
                                                        DIJUN_NPU_PERF_HIGH, 0u, &pir);
        atomic_store(&g_hw.mem_map_fail_after, -1);
        atomic_store(&g_hw.mem_map_fail_rc, 0);
        CHECK(rc8b1 == -ENOMEM, "TEST 8b1: expected -ENOMEM, got %d", rc8b1);
        CHECK(pir.backend_hw == 0u && pir.out_bytes_written == 0u, "TEST 8b1: resp must be zeroed");
        CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "TEST 8b1: reverse unmap leak");
        CHECK(verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
              verify_memfd_sentinel(p_out[1], 4096u, 0x96u), "TEST 8b1: sentinel mutated");

        /* 8b-2. Partial DMA-BUF mem_map failure on 2nd output -> exact -EACCES + reverse unmap */
        atomic_store(&g_hw.umd_total_maps, 0);
        atomic_store(&g_hw.mem_map_fail_after, 3);
        atomic_store(&g_hw.mem_map_fail_rc, -EACCES);
        int rc8b2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                        p_in, pid, 2u, p_out, pod, 2u,
                                                        DIJUN_NPU_PERF_HIGH, 0u, &pir);
        atomic_store(&g_hw.mem_map_fail_after, -1);
        atomic_store(&g_hw.mem_map_fail_rc, 0);
        CHECK(rc8b2 == -EACCES, "TEST 8b2: expected -EACCES, got %d", rc8b2);
        CHECK(pir.backend_hw == 0u && pir.out_bytes_written == 0u, "TEST 8b2: resp must be zeroed");
        CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "TEST 8b2: reverse unmap leak");
        CHECK(verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
              verify_memfd_sentinel(p_out[1], 4096u, 0x96u), "TEST 8b2: sentinel mutated");

        /* 8c. stream_launch failure (-EBUSY & positive status 1) -> exact err, no cache_start, sentinel intact */
        atomic_store(&g_hw.umd_cache_start_calls, 0);
        atomic_store(&g_hw.stream_launch_fail_rc, -EBUSY);
        int rc8c1 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                        p_in, pid, 2u, p_out, pod, 2u,
                                                        DIJUN_NPU_PERF_MAX, 0u, &pir);
        CHECK(rc8c1 == -EBUSY && pir.backend_hw == 0u && pir.out_bytes_written == 0u,
              "TEST 8c1: expected -EBUSY, got %d", rc8c1);
        CHECK(atomic_load(&g_hw.umd_cache_start_calls) == 0 && atomic_load(&g_hw.umd_active_mems) == 0,
              "TEST 8c1: cache_start or mem leak on launch failure");
        CHECK(verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
              verify_memfd_sentinel(p_out[1], 4096u, 0x96u), "TEST 8c1: sentinel mutated");

        atomic_store(&g_hw.stream_launch_fail_rc, 1);
        int rc8c2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                        p_in, pid, 2u, p_out, pod, 2u,
                                                        DIJUN_NPU_PERF_MAX, 0u, &pir);
        atomic_store(&g_hw.stream_launch_fail_rc, 0);
        CHECK(rc8c2 == -EIO && pir.backend_hw == 0u && pir.out_bytes_written == 0u,
              "TEST 8c2: positive launch status must map to -EIO, got %d", rc8c2);
        CHECK(verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
              verify_memfd_sentinel(p_out[1], 4096u, 0x96u), "TEST 8c2: sentinel mutated");

        /* 8d. Post-submit stream_sync failure (-ETIMEDOUT & positive status 1):
         *     real hardware DMA already wrote to output memfds; bridge MUST fail closed
         *     (zeroed resp, no cache_start, no CPU synthetic fallback) AND destroy/isolate
         *     the timed-out stream so the next request creates a brand-new stream. */
        {
            int sd_before = atomic_load(&g_hw.umd_stream_destroy_calls);
            atomic_store(&g_hw.umd_cache_start_calls, 0);
            atomic_store(&g_hw.umd_timedout_stream_id, 0u);
            atomic_store(&g_hw.umd_reused_timedout_stream_hits, 0);
            atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_PARTIAL_LATE_ON_TIMEOUT);
            atomic_store(&g_hw.stream_sync_fail_rc, -ETIMEDOUT);
            int rc8d1 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            p_in, pid, 2u, p_out, pod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &pir);
            CHECK(rc8d1 == -ETIMEDOUT && pir.backend_hw == 0u && pir.out_bytes_written == 0u &&
                  pir.zerocopy_mapped == 0u && pir.out_tensor_bytes[0] == 0u &&
                  pir.out_tensor_bytes[1] == 0u,
                  "TEST 8d1: expected -ETIMEDOUT with zeroed resp, got %d", rc8d1);
            CHECK(atomic_load(&g_hw.umd_cache_start_calls) == 0 && atomic_load(&g_hw.umd_active_mems) == 0,
                  "TEST 8d1: cache_start or mem leak on sync failure");
            CHECK(atomic_load(&g_hw.umd_stream_destroy_calls) == sd_before + 1 &&
                  atomic_load(&g_hw.umd_timedout_stream_id) != 0u &&
                  atomic_load(&g_hw.umd_last_destroyed_stream_id) == atomic_load(&g_hw.umd_timedout_stream_id),
                  "TEST 8d1: timed-out stream was NOT destroyed/isolated!");
            /* Prove real memfd received partial + late DMA bytes (not a no-op mock), and NOT synthetic CPU data */
            CHECK(!verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
                  !verify_memfd_sentinel(p_out[1], 4096u, 0x96u),
                  "TEST 8d1: mock hardware DMA did not write real output memfds!");
            CHECK(verify_memfd_hw_pattern(p_out[0], 0u, 64u, 0x33u, 0u) &&
                  verify_memfd_range_const(p_out[0], 64u, 64u, 0xC3u) &&
                  verify_memfd_hw_pattern(p_out[1], 0u, 64u, 0x33u, 1u) &&
                  verify_memfd_range_const(p_out[1], 64u, 64u, 0x96u),
                  "TEST 8d1: real memfd partial/late DMA pattern mismatch!");

            /* Re-arm fresh sentinels for 8d2 and verify timed-out stream is NEVER reused */
            uint8_t s0[128], s1[128];
            memset(s0, 0xC3u, sizeof(s0));
            memset(s1, 0x96u, sizeof(s1));
            CHECK(pwrite(p_out[0], s0, sizeof(s0), 0) == (ssize_t)sizeof(s0) &&
                  pwrite(p_out[1], s1, sizeof(s1), 0) == (ssize_t)sizeof(s1),
                  "TEST 8d2: reset sentinels");
            atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_FULL);
            atomic_store(&g_hw.stream_sync_fail_rc, 1);
            int rc8d2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            p_in, pid, 2u, p_out, pod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &pir);
            atomic_store(&g_hw.stream_sync_fail_rc, 0);
            CHECK(rc8d2 == -EIO && pir.backend_hw == 0u && pir.out_bytes_written == 0u &&
                  pir.zerocopy_mapped == 0u,
                  "TEST 8d2: positive sync status must map to -EIO, got %d", rc8d2);
            CHECK(atomic_load(&g_hw.umd_reused_timedout_stream_hits) == 0 &&
                  atomic_load(&g_hw.umd_stream_destroy_calls) == sd_before + 2,
                  "TEST 8d2: reused timed-out stream or failed to isolate faulted sync stream!");
            /* Restore sentinels for 8e pre-submit test */
            CHECK(pwrite(p_out[0], s0, sizeof(s0), 0) == (ssize_t)sizeof(s0) &&
                  pwrite(p_out[1], s1, sizeof(s1), 0) == (ssize_t)sizeof(s1),
                  "TEST 8d2: restore sentinels");
        }

        CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 8d: unload");

        /* 8e. UMD unavailable (mem_map/mem_unmap NULL) direct check -> -ENOSYS, sentinel intact */
        {
            struct dijun_npu_state ust;
            memset(&ust, 0, sizeof(ust));
            ust.hpc_fd = -1;
            ust.freq_qos_fd = -1;
            ust.slots[0].in_use = 1;
            ust.slots[0].handle = 1u;
            ust.slots[0].input_count = 2u;
            ust.slots[0].output_count = 2u;
            ust.slots[0].backend_hw = 0u;
            struct dijun_npu_infer_v2_req ureq;
            memset(&ureq, 0, sizeof(ureq));
            ureq.model_handle = 1u;
            ureq.num_inputs = 2u;
            ureq.num_outputs = 2u;
            ureq.inputs[0] = pid[0]; ureq.inputs[1] = pid[1];
            ureq.outputs[0] = pod[0]; ureq.outputs[1] = pod[1];
            int ufds[4] = { p_in[0], p_in[1], p_out[0], p_out[1] };
            struct dijun_npu_infer_v2_resp uresp;
            int urc = npu_handle_infer_multi_Locked(&ust, &ureq, ufds, 4u, &uresp);
            CHECK(urc == -ENOSYS && uresp.backend_hw == 0u && uresp.out_bytes_written == 0u,
                  "TEST 8e: expected -ENOSYS when UMD symbols absent, got %d", urc);
            CHECK(verify_memfd_sentinel(p_out[0], 4096u, 0xC3u) &&
                  verify_memfd_sentinel(p_out[1], 4096u, 0x96u), "TEST 8e: sentinel mutated");
        }

        /* 8f. IPC abrupt disconnect cleanup: client loads 2 models and drops without unload */
        {
            dijun_npu_client_t *leaker = NULL;
            CHECK(dijun_npu_client_open(sock_path, &leaker) == 0 && leaker != NULL,
                  "TEST 8f: leaker open");
            struct dijun_npu_load_resp l1, l2;
            int nd_before = atomic_load(&g_hw.umd_net_destroy_calls);
            int td_before = atomic_load(&g_hw.umd_task_destroy_calls);
            CHECK(dijun_npu_client_load_nbg(leaker, "models/aiawb/aiawb_lum.nb", -1, 0u, &l1) == 0 &&
                  dijun_npu_client_load_nbg(leaker, "models/aiawb/aiawb_lum.nb", -1, 0u, &l2) == 0,
                  "TEST 8f: leaker load 2 models");
            CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 1, "TEST 8f: hpc open during leak test");
            /* Abrupt close WITHOUT calling unload */
            dijun_npu_client_close(leaker);
            for (int w = 0; w < 50 && atomic_load(&g_hw.hpc_cdev_open_cnt) != 0; w++) {
                npu_sleep_us(10000u);
            }
            struct dijun_npu_probe_resp pr_clean;
            CHECK(dijun_npu_client_probe(cli, 0u, &pr_clean) == 0, "TEST 8f: probe after disconnect");
            CHECK(pr_clean.active_models == 0u,
                  "TEST 8f: abrupt disconnect leaked %u active model slots!", pr_clean.active_models);
            CHECK(atomic_load(&g_hw.umd_net_destroy_calls) >= nd_before + 2 &&
                  atomic_load(&g_hw.umd_task_destroy_calls) >= td_before + 2,
                  "TEST 8f: disconnect did not destroy UMD net/task (net=%d task=%d)",
                  atomic_load(&g_hw.umd_net_destroy_calls) - nd_before,
                  atomic_load(&g_hw.umd_task_destroy_calls) - td_before);
            CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
                  "TEST 8f: disconnect leaked /dev/hpc-cdev wakelock (cnt=%d)",
                  atomic_load(&g_hw.hpc_cdev_open_cnt));
        }

        close(p_in[0]); close(p_in[1]); close(p_out[0]); close(p_out[1]);
        dijun_npu_client_close(cli);
        dijun_npu_bridge_request_stop();
        pthread_join(srv_th, NULL);
        close(lfd);
        dijun_npu_bridge_shutdown();
        CHECK(count_open_fds() == fd_t8, "TEST 8: fd leak");
        fprintf(stdout, "[PASS] TEST 8: ALL-P0-15 production fail-closed (UMD/backend_hw=0/mem_map/launch/sync) + 100%% output sentinel guard + IPC disconnect cleanup\n");
    }

    /* ========================================================================
     * TEST 9 (ALL-P0-16): Complete 8-Stage Hardware Execution State Machine +
     *         Full Required Symbol Contract + Tensor Count Mismatch +
     *         All-8-Stage Per-Stage Fault Injection + Anti-dev_sync Bypass
     * ======================================================================== */
    {
        int fd_t9 = count_open_fds();

        /* 9A. Missing ANY ONE of 17 WRAPPER_C or CPP task_create required symbols => ready==0 */
        for (int omit = 0; omit < 18; omit++) {
            mock_hw_reset();
            struct dijun_npu_hw_ops sops;
            uint32_t abi = (omit == 17) ? DIJUN_NPU_ABI_CPP_FALLBACK : DIJUN_NPU_ABI_WRAPPER_C;
            fill_mock_ops(&sops, npu_etc_root, proc_mods, abi, UINT32_MAX);
            sops.dev_sync = mock_umd_dev_sync; /* dev_sync present MUST NOT bypass missing symbol */
            switch (omit) {
            case 0:  sops.dev_get = NULL; break;
            case 1:  sops.dev_release = NULL; break;
            case 2:  sops.mem_map = NULL; break;
            case 3:  sops.mem_unmap = NULL; break;
            case 4:  sops.net_create = NULL; break;
            case 5:  sops.net_destroy = NULL; break;
            case 6:  sops.net_get_in_cnt = NULL; break;
            case 7:  sops.net_get_out_cnt = NULL; break;
            case 8:  sops.net_set_input = NULL; break;
            case 9:  sops.net_set_output = NULL; break;
            case 10: sops.net_prepare = NULL; break;
            case 11: sops.c_task_create = NULL; break;
            case 12: sops.task_destroy = NULL; break;
            case 13: sops.stream_create = NULL; break;
            case 14: sops.stream_destroy = NULL; break;
            case 15: sops.stream_launch = NULL; break;
            case 16: sops.stream_sync = NULL; break;
            case 17: sops.task_create = NULL; break;
            }
            struct dijun_npu_state sym_st;
            memset(&sym_st, 0, sizeof(sym_st));
            sym_st.hpc_fd = -1;
            sym_st.freq_qos_fd = -1;
            sym_st.ops = sops;
            sym_st.using_custom_ops = 1;
            int rdy = npu_bind_default_dl_Locked(&sym_st);
            CHECK(rdy == 0 && sym_st.umd_abi_mode == DIJUN_NPU_ABI_NONE,
                  "TEST 9A omit=%d: incomplete UMD ops MUST NOT report ready=1 (rdy=%d abi=%u)",
                  omit, rdy, sym_st.umd_abi_mode);

            struct dijun_npu_probe_resp spr;
            npu_probe_Locked(&sym_st, 1, &spr);
            CHECK(spr.runtime_dl_ready == 0u && spr.aiawb_gate_allow == 0u &&
                  (spr.stage_bitmap & DIJUN_NPU_STAGE_UMD_DL) == 0u,
                  "TEST 9A omit=%d: probe must fail Stage 3 UMD check", omit);

            struct dijun_npu_load_req slreq;
            memset(&slreq, 0, sizeof(slreq));
            snprintf(slreq.model_rel_path, sizeof(slreq.model_rel_path),
                     "models/aiawb/aiawb_lum.nb");
            struct dijun_npu_load_resp slresp;
            int slrc = npu_handle_load_model_Locked(&sym_st, &slreq, NULL, 0u, &slresp);
            CHECK(slrc == -ENOSYS && slresp.backend_hw == 0u && slresp.model_handle == 0u,
                  "TEST 9A omit=%d: load_model must return -ENOSYS, got %d", omit, slrc);
            CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
                  "TEST 9A omit=%d: leaked hpc_fd", omit);
        }

        /* 9B..9E: IPC-driven + direct 8-stage fault injection matrix */
        mock_hw_reset();
        struct dijun_npu_hw_ops s8_ops;
        fill_mock_ops(&s8_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
        s8_ops.dev_sync = mock_umd_dev_sync; /* dev_sync trap active across all tests */
        dijun_npu_bridge_set_hw_ops(&s8_ops);

        lfd = dijun_npu_bridge_create_listener(sock_path);
        CHECK(lfd >= 0, "TEST 9: create listener");
        CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0,
              "TEST 9: spawn bridge");
        npu_sleep_us(120000u);
        CHECK(dijun_npu_client_open(sock_path, &cli) == 0 && cli != NULL, "TEST 9: client open");

        /* 9B-1. Invalid model tensor counts from UMD (0 or >8) rejected cleanly with net_destroy */
        static const uint32_t bad_contracts[4][2] = {
            { 0u, 2u }, { 2u, 0u }, { 9u, 2u }, { 2u, 9u }
        };
        for (int b = 0; b < 4; b++) {
            int nd0 = atomic_load(&g_hw.umd_net_destroy_calls);
            atomic_store(&g_hw.mock_net_in_cnt, bad_contracts[b][0]);
            atomic_store(&g_hw.mock_net_out_cnt, bad_contracts[b][1]);
            struct dijun_npu_load_resp blr;
            int brc = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &blr);
            CHECK(brc == -EINVAL && blr.backend_hw == 0u && blr.model_handle == 0u,
                  "TEST 9B-1[%d]: expected -EINVAL, got %d", b, brc);
            CHECK(atomic_load(&g_hw.umd_net_destroy_calls) == nd0 + 1,
                  "TEST 9B-1[%d]: invalid contract leaked umd_net", b);
            CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
                  "TEST 9B-1[%d]: invalid contract leaked hpc_fd", b);
        }

        /* 9B-2. Tensor count mismatch between request and loaded 3in/2out model */
        int m_in[4], m_out[3];
        struct dijun_npu_tensor_desc mid[4], mod[3];
        for (int i = 0; i < 4; i++) {
            m_in[i] = create_memfd_test(4096u, (uint8_t)(0x11u + i));
            CHECK(m_in[i] >= 0, "TEST 9: in memfd");
            mid[i].offset = 0u; mid[i].bytes = 256u;
        }
        for (int j = 0; j < 3; j++) {
            m_out[j] = create_memfd_test(4096u, (uint8_t)(0xE0u + j));
            CHECK(m_out[j] >= 0, "TEST 9: out memfd");
            mod[j].offset = 0u; mod[j].bytes = 128u;
        }
        atomic_store(&g_hw.mock_net_in_cnt, 3u);
        atomic_store(&g_hw.mock_net_out_cnt, 2u);
        CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0 &&
              lr.backend_hw == 1u && lr.input_count == 3u && lr.output_count == 2u,
              "TEST 9B-2: load 3in/2out");

        static const uint32_t bad_req_counts[4][2] = {
            { 2u, 2u }, { 4u, 2u }, { 3u, 1u }, { 3u, 3u }
        };
        for (int c = 0; c < 4; c++) {
            struct dijun_npu_infer_v2_resp mir;
            int mrc = dijun_npu_client_infer_multi_dmabuf(
                cli, lr.model_handle, m_in, mid, bad_req_counts[c][0],
                m_out, mod, bad_req_counts[c][1], DIJUN_NPU_PERF_HIGH, 0u, &mir);
            CHECK(mrc == -EINVAL && mir.backend_hw == 0u && mir.out_bytes_written == 0u,
                  "TEST 9B-2[%d]: mismatch (%u,%u) vs (3,2) must return -EINVAL, got %d",
                  c, bad_req_counts[c][0], bad_req_counts[c][1], mrc);
            CHECK(verify_memfd_sentinel(m_out[0], 4096u, 0xE0u) &&
                  verify_memfd_sentinel(m_out[1], 4096u, 0xE1u) &&
                  verify_memfd_sentinel(m_out[2], 4096u, 0xE2u),
                  "TEST 9B-2[%d]: sentinel mutated on mismatch!", c);
        }
        /* Matching 3in/2out succeeds with full 8-stage execution and real memfd DMA write */
        {
            struct dijun_npu_infer_v2_resp ok_ir;
            mock_reset_map_unmap_logs();
            CHECK(dijun_npu_client_infer_multi_dmabuf(
                      cli, lr.model_handle, m_in, mid, 3u, m_out, mod, 2u,
                      DIJUN_NPU_PERF_MAX, 0u, &ok_ir) == 0,
                  "TEST 9B-2: matching 3in/2out infer failed");
            CHECK(ok_ir.backend_hw == 1u && ok_ir.inputs_bound == 3u &&
                  ok_ir.outputs_bound == 2u && ok_ir.out_bytes_written == 256u &&
                  mock_verify_exact_reverse_unmap(5u),
                  "TEST 9B-2: matching infer resp or reverse unmap mismatch");
            CHECK(verify_memfd_hw_pattern(m_out[0], 0u, 128u, 0x11u, 0u) &&
                  verify_memfd_hw_pattern(m_out[1], 0u, 128u, 0x11u, 1u),
                  "TEST 9B-2: real memfd DMA outputs mismatch");
            /* Restore clean sentinels in m_out[0..1] before 9C pre-submit fault injection */
            uint8_t s0[128], s1[128];
            memset(s0, 0xE0u, sizeof(s0));
            memset(s1, 0xE1u, sizeof(s1));
            CHECK(pwrite(m_out[0], s0, sizeof(s0), 0) == (ssize_t)sizeof(s0) &&
                  pwrite(m_out[1], s1, sizeof(s1), 0) == (ssize_t)sizeof(s1),
                  "TEST 9B-2: restore sentinels");
        }
        CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 9B-2: unload");
        CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0, "TEST 9B-2: idle hpc release");

        /* 9C. Fault injection at EACH of the 8 stages (Stages 1..8) */
        atomic_store(&g_hw.mock_net_in_cnt, 2u);
        atomic_store(&g_hw.mock_net_out_cnt, 2u);

        /* Stage 1 (net_create) fault injection: -ENOMEM & positive status 5 */
        {
            int tc0 = atomic_load(&g_hw.umd_c_task_create_calls);
            int sc0 = atomic_load(&g_hw.umd_stream_create_calls);
            atomic_store(&g_hw.net_create_fail_rc, -ENOMEM);
            int rc1a = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
            CHECK(rc1a == -ENOMEM && lr.backend_hw == 0u && lr.model_handle == 0u,
                  "TEST 9C-S1a: expected -ENOMEM, got %d", rc1a);
            atomic_store(&g_hw.net_create_fail_rc, 5);
            int rc1b = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
            atomic_store(&g_hw.net_create_fail_rc, 0);
            CHECK(rc1b == -EIO && lr.backend_hw == 0u && lr.model_handle == 0u,
                  "TEST 9C-S1b: expected -EIO, got %d", rc1b);
            CHECK(atomic_load(&g_hw.umd_c_task_create_calls) == tc0 &&
                  atomic_load(&g_hw.umd_stream_create_calls) == sc0 &&
                  atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 &&
                  atomic_load(&g_r2->dev_get_calls) == atomic_load(&g_r2->dev_release_calls),
                  "TEST 9C-S1: downstream called or resource leaked");
        }

        /* Stage 2 (c_task_create) fault injection: -EAGAIN & positive status 1 */
        {
            int nd0 = atomic_load(&g_hw.umd_net_destroy_calls);
            int sc0 = atomic_load(&g_hw.umd_stream_create_calls);
            atomic_store(&g_hw.c_task_create_fail_rc, -EAGAIN);
            int rc2a = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
            CHECK(rc2a == -EAGAIN && lr.backend_hw == 0u && lr.model_handle == 0u,
                  "TEST 9C-S2a: expected -EAGAIN, got %d", rc2a);
            atomic_store(&g_hw.c_task_create_fail_rc, 1);
            int rc2b = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
            atomic_store(&g_hw.c_task_create_fail_rc, 0);
            CHECK(rc2b == -EIO && lr.backend_hw == 0u && lr.model_handle == 0u,
                  "TEST 9C-S2b: expected -EIO, got %d", rc2b);
            CHECK(atomic_load(&g_hw.umd_net_destroy_calls) == nd0 + 2 &&
                  atomic_load(&g_hw.umd_stream_create_calls) == sc0 &&
                  atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 &&
                  atomic_load(&g_r2->dev_get_calls) == atomic_load(&g_r2->dev_release_calls),
                  "TEST 9C-S2: net_destroy reverse cleanup or stream/dev guard failed");
        }

        /* Stage 3 (stream_create) fault injection in LOAD_MODEL: -EBUSY & positive status 1 */
        {
            int td0 = atomic_load(&g_hw.umd_task_destroy_calls);
            int nd0 = atomic_load(&g_hw.umd_net_destroy_calls);
            atomic_store(&g_hw.stream_create_fail_rc, -EBUSY);
            int rc3a = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
            CHECK(rc3a == -EBUSY && lr.backend_hw == 0u && lr.model_handle == 0u,
                  "TEST 9C-S3a: expected -EBUSY, got %d", rc3a);
            atomic_store(&g_hw.stream_create_fail_rc, 1);
            int rc3b = dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr);
            atomic_store(&g_hw.stream_create_fail_rc, 0);
            CHECK(rc3b == -EIO && lr.backend_hw == 0u && lr.model_handle == 0u,
                  "TEST 9C-S3b: expected -EIO, got %d", rc3b);
            CHECK(atomic_load(&g_hw.umd_task_destroy_calls) == td0 + 2 &&
                  atomic_load(&g_hw.umd_net_destroy_calls) == nd0 + 2 &&
                  atomic_load(&g_hw.hpc_cdev_open_cnt) == 0 &&
                  atomic_load(&g_r2->dev_get_calls) == atomic_load(&g_r2->dev_release_calls),
                  "TEST 9C-S3: task/net/dev reverse cleanup failed");
        }

        /* Load clean 2in/2out model for Stages 4..8 fault injection & Stage 9E trace */
        atomic_store(&g_hw.trace_len, 0);
        CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0 &&
              lr.backend_hw == 1u, "TEST 9C: load clean 2in/2out");

        /* Stage 4 (mem_map) fault injection */
        {
            struct dijun_npu_infer_v2_resp r4;
            int si0 = atomic_load(&g_hw.umd_set_input_calls);
            int np0 = atomic_load(&g_hw.umd_net_prepare_calls);
            int lc0 = atomic_load(&g_hw.umd_launch_calls);
            int sy0 = atomic_load(&g_hw.umd_sync_calls);
            atomic_store(&g_hw.umd_total_maps, 0);
            atomic_store(&g_hw.mem_map_fail_after, 2); /* fails on out[0] after 2 inputs mapped */
            atomic_store(&g_hw.mem_map_fail_rc, -ENOMEM);
            int rc4 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                          m_in, mid, 2u, m_out, mod, 2u,
                                                          DIJUN_NPU_PERF_MAX, 0u, &r4);
            atomic_store(&g_hw.mem_map_fail_after, -1);
            atomic_store(&g_hw.mem_map_fail_rc, 0);
            CHECK(rc4 == -ENOMEM && r4.backend_hw == 0u && r4.out_bytes_written == 0u,
                  "TEST 9C-S4: expected -ENOMEM, got %d", rc4);
            CHECK(atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_set_input_calls) == si0 &&
                  atomic_load(&g_hw.umd_net_prepare_calls) == np0 &&
                  atomic_load(&g_hw.umd_launch_calls) == lc0 &&
                  atomic_load(&g_hw.umd_sync_calls) == sy0,
                  "TEST 9C-S4: downstream stage ran or mem leaked");
            CHECK(verify_memfd_sentinel(m_out[0], 4096u, 0xE0u) &&
                  verify_memfd_sentinel(m_out[1], 4096u, 0xE1u),
                  "TEST 9C-S4: sentinel mutated");
        }

        /* Stage 5 (net_set_input, net_set_output, cache_end) fault injection */
        {
            struct dijun_npu_infer_v2_resp r5;
            int np0 = atomic_load(&g_hw.umd_net_prepare_calls);
            int lc0 = atomic_load(&g_hw.umd_launch_calls);
            int sy0 = atomic_load(&g_hw.umd_sync_calls);

            atomic_store(&g_hw.net_set_in_fail_idx, 1);
            atomic_store(&g_hw.net_set_in_fail_rc, -EINVAL);
            int rc5a = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r5);
            CHECK(rc5a == -EINVAL && r5.backend_hw == 0u && r5.out_bytes_written == 0u,
                  "TEST 9C-S5a: set_input fail expected -EINVAL, got %d", rc5a);
            atomic_store(&g_hw.net_set_in_fail_idx, 0);
            atomic_store(&g_hw.net_set_in_fail_rc, 1);
            int rc5a2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            m_in, mid, 2u, m_out, mod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &r5);
            atomic_store(&g_hw.net_set_in_fail_idx, -1);
            atomic_store(&g_hw.net_set_in_fail_rc, 0);
            CHECK(rc5a2 == -EIO && r5.backend_hw == 0u && r5.out_bytes_written == 0u,
                  "TEST 9C-S5a2: positive set_input fail expected -EIO, got %d", rc5a2);

            atomic_store(&g_hw.net_set_out_fail_idx, 1);
            atomic_store(&g_hw.net_set_out_fail_rc, -EFAULT);
            int rc5b = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r5);
            CHECK(rc5b == -EFAULT && r5.backend_hw == 0u && r5.out_bytes_written == 0u,
                  "TEST 9C-S5b: set_output fail expected -EFAULT, got %d", rc5b);
            atomic_store(&g_hw.net_set_out_fail_idx, 0);
            atomic_store(&g_hw.net_set_out_fail_rc, 1);
            int rc5b2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            m_in, mid, 2u, m_out, mod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &r5);
            atomic_store(&g_hw.net_set_out_fail_idx, -1);
            atomic_store(&g_hw.net_set_out_fail_rc, 0);
            CHECK(rc5b2 == -EIO && r5.backend_hw == 0u && r5.out_bytes_written == 0u,
                  "TEST 9C-S5b2: positive set_output fail expected -EIO, got %d", rc5b2);

            atomic_store(&g_hw.cache_end_fail_rc, -EREMOTEIO);
            int rc5c = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r5);
            CHECK(rc5c == -EREMOTEIO && r5.backend_hw == 0u && r5.out_bytes_written == 0u,
                  "TEST 9C-S5c: cache_end fail expected -EREMOTEIO, got %d", rc5c);
            atomic_store(&g_hw.cache_end_fail_rc, 1);
            int rc5c2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            m_in, mid, 2u, m_out, mod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &r5);
            atomic_store(&g_hw.cache_end_fail_rc, 0);
            CHECK(rc5c2 == -EIO && r5.backend_hw == 0u && r5.out_bytes_written == 0u,
                  "TEST 9C-S5c2: positive cache_end fail expected -EIO, got %d", rc5c2);

            CHECK(atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_net_prepare_calls) == np0 &&
                  atomic_load(&g_hw.umd_launch_calls) == lc0 &&
                  atomic_load(&g_hw.umd_sync_calls) == sy0,
                  "TEST 9C-S5: downstream stage ran or mem leaked");
            CHECK(verify_memfd_sentinel(m_out[0], 4096u, 0xE0u) &&
                  verify_memfd_sentinel(m_out[1], 4096u, 0xE1u),
                  "TEST 9C-S5: sentinel mutated");
        }

        /* Stage 6 (net_prepare) fault injection: -ENOEXEC & positive status 1 */
        {
            struct dijun_npu_infer_v2_resp r6;
            int lc0 = atomic_load(&g_hw.umd_launch_calls);
            int sy0 = atomic_load(&g_hw.umd_sync_calls);

            atomic_store(&g_hw.net_prepare_fail_rc, -ENOEXEC);
            int rc6a = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r6);
            CHECK(rc6a == -ENOEXEC && r6.backend_hw == 0u && r6.out_bytes_written == 0u,
                  "TEST 9C-S6a: net_prepare fail expected -ENOEXEC, got %d", rc6a);

            atomic_store(&g_hw.net_prepare_fail_rc, 1);
            int rc6b = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r6);
            atomic_store(&g_hw.net_prepare_fail_rc, 0);
            CHECK(rc6b == -EIO && r6.backend_hw == 0u && r6.out_bytes_written == 0u,
                  "TEST 9C-S6b: positive net_prepare fail expected -EIO, got %d", rc6b);

            CHECK(atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_launch_calls) == lc0 &&
                  atomic_load(&g_hw.umd_sync_calls) == sy0,
                  "TEST 9C-S6: launch/sync ran or mem leaked");
            CHECK(verify_memfd_sentinel(m_out[0], 4096u, 0xE0u) &&
                  verify_memfd_sentinel(m_out[1], 4096u, 0xE1u),
                  "TEST 9C-S6: sentinel mutated");
        }

        /* Stage 7 (stream_launch) fault injection: -EBUSY & positive 1 */
        {
            struct dijun_npu_infer_v2_resp r7;
            int sy0 = atomic_load(&g_hw.umd_sync_calls);
            int cs0 = atomic_load(&g_hw.umd_cache_start_calls);

            atomic_store(&g_hw.stream_launch_fail_rc, -EBUSY);
            int rc7a = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r7);
            CHECK(rc7a == -EBUSY && r7.backend_hw == 0u && r7.out_bytes_written == 0u,
                  "TEST 9C-S7a: stream_launch fail expected -EBUSY, got %d", rc7a);

            atomic_store(&g_hw.stream_launch_fail_rc, 1);
            int rc7b = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                           m_in, mid, 2u, m_out, mod, 2u,
                                                           DIJUN_NPU_PERF_MAX, 0u, &r7);
            atomic_store(&g_hw.stream_launch_fail_rc, 0);
            CHECK(rc7b == -EIO && r7.backend_hw == 0u && r7.out_bytes_written == 0u,
                  "TEST 9C-S7b: positive stream_launch fail expected -EIO, got %d", rc7b);

            CHECK(atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_sync_calls) == sy0 &&
                  atomic_load(&g_hw.umd_cache_start_calls) == cs0 &&
                  atomic_load(&g_hw.umd_dev_sync_calls) == 0,
                  "TEST 9C-S7: sync/cache_start/dev_sync ran or mem leaked");
            CHECK(verify_memfd_sentinel(m_out[0], 4096u, 0xE0u) &&
                  verify_memfd_sentinel(m_out[1], 4096u, 0xE1u),
                  "TEST 9C-S7: sentinel mutated");
        }

        /* Stage 8 (stream_sync + cache_start) post-submit fault injection with real memfd DMA */
        {
            struct dijun_npu_infer_v2_resp r8;
            int cs0 = atomic_load(&g_hw.umd_cache_start_calls);
            int sd0 = atomic_load(&g_hw.umd_stream_destroy_calls);

            atomic_store(&g_hw.stream_sync_fail_rc, -ETIMEDOUT);
            int rc8s1 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            m_in, mid, 2u, m_out, mod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &r8);
            atomic_store(&g_hw.stream_sync_fail_rc, 0);
            CHECK(rc8s1 == -ETIMEDOUT && r8.backend_hw == 0u && r8.out_bytes_written == 0u &&
                  r8.zerocopy_mapped == 0u,
                  "TEST 9C-S8a: stream_sync fail expected -ETIMEDOUT, got %d", rc8s1);
            CHECK(atomic_load(&g_hw.umd_cache_start_calls) == cs0 &&
                  atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_stream_destroy_calls) == sd0 + 1,
                  "TEST 9C-S8a: cache_start ran, mem leaked, or timed-out stream not isolated");

            atomic_store(&g_hw.cache_start_fail_rc, -EIO);
            int rc8s2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            m_in, mid, 2u, m_out, mod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &r8);
            CHECK(rc8s2 == -EIO && r8.backend_hw == 0u && r8.out_bytes_written == 0u &&
                  r8.zerocopy_mapped == 0u,
                  "TEST 9C-S8b: cache_start fail expected -EIO, got %d", rc8s2);
            atomic_store(&g_hw.cache_start_fail_rc, 1);
            int rc8s3 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            m_in, mid, 2u, m_out, mod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &r8);
            atomic_store(&g_hw.cache_start_fail_rc, 0);
            CHECK(rc8s3 == -EIO && r8.backend_hw == 0u && r8.out_bytes_written == 0u &&
                  r8.zerocopy_mapped == 0u,
                  "TEST 9C-S8c: positive cache_start fail expected -EIO, got %d", rc8s3);
            CHECK(atomic_load(&g_hw.umd_active_mems) == 0, "TEST 9C-S8: mem leak");
            /* Restore m_out sentinels before 9E / 9D pre-submit tests */
            uint8_t rs0[128], rs1[128];
            memset(rs0, 0xE0u, sizeof(rs0));
            memset(rs1, 0xE1u, sizeof(rs1));
            CHECK(pwrite(m_out[0], rs0, sizeof(rs0), 0) == (ssize_t)sizeof(rs0) &&
                  pwrite(m_out[1], rs1, sizeof(rs1), 0) == (ssize_t)sizeof(rs1),
                  "TEST 9C-S8: restore sentinels");
        }

        /* 9E. Full 8-stage happy path strict stage ordering verification */
        {
            struct dijun_npu_infer_v2_resp ok8;
            atomic_store(&g_hw.trace_len, 0);
            /* Re-load fresh slot so trace captures Stages 1..3 + 4..8 + 9 end-to-end */
            CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 9E: unload prev");
            CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0 &&
                  lr.backend_hw == 1u, "TEST 9E: fresh load");
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                      m_in, mid, 2u, m_out, mod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &ok8) == 0,
                  "TEST 9E: 8-stage infer failed");
            CHECK(ok8.backend_hw == 1u && ok8.zerocopy_mapped == 1u &&
                  ok8.out_bytes_written == 256u && ok8.inputs_bound == 2u &&
                  ok8.outputs_bound == 2u && atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_dev_sync_calls) == 0,
                  "TEST 9E: unexpected 8-stage success telemetry");
            int tlen = atomic_load(&g_hw.trace_len);
            /* Expect non-decreasing trace containing all stages 1,2,3,4,5,6,7,8,9 */
            uint32_t seen_mask = 0u;
            int prev_ev = 0;
            for (int ti = 0; ti < tlen && ti < 64; ti++) {
                int ev = atomic_load(&g_hw.trace_events[ti]);
                CHECK(ev >= prev_ev, "TEST 9E: out-of-order stage event %d after %d", ev, prev_ev);
                prev_ev = ev;
                if (ev >= 1 && ev <= 9) seen_mask |= (1u << ev);
            }
            CHECK(seen_mask == 0x3feu, "TEST 9E: missing stages in trace mask=0x%x (expected 0x3fe)",
                  seen_mask);
            /* Restore sentinels after 9E real hardware DMA write before 9D pre-submit assertions */
            uint8_t rs0[128], rs1[128];
            memset(rs0, 0xE0u, sizeof(rs0));
            memset(rs1, 0xE1u, sizeof(rs1));
            CHECK(pwrite(m_out[0], rs0, sizeof(rs0), 0) == (ssize_t)sizeof(rs0) &&
                  pwrite(m_out[1], rs1, sizeof(rs1), 0) == (ssize_t)sizeof(rs1),
                  "TEST 9E: restore sentinels before 9D");
            CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 9E: unload");
        }

        dijun_npu_client_close(cli);
        dijun_npu_bridge_request_stop();
        pthread_join(srv_th, NULL);
        close(lfd);
        dijun_npu_bridge_shutdown();

        /* 9D. Direct anti-bypass unit tests (missing umd_task / missing umd_stream + dev_sync trap +
         *     round-local stream_create rollback + CPP task_create failure) */
        {
            struct dijun_npu_state dst;
            memset(&dst, 0, sizeof(dst));
            dst.hpc_fd = -1;
            dst.freq_qos_fd = -1;
            dst.ops = s8_ops;
            dst.using_custom_ops = 1;
            dst.umd_abi_mode = DIJUN_NPU_ABI_WRAPPER_C;
            dst.umd_dev = (void *)(uintptr_t)0xCAFE0001u;
            dst.umd_stream = (void *)(uintptr_t)0xCAFE0004u;
            dst.slots[0].in_use = 1;
            dst.slots[0].handle = 1u;
            dst.slots[0].input_count = 2u;
            dst.slots[0].output_count = 2u;
            dst.slots[0].backend_hw = 1u;
            dst.slots[0].umd_net = (void *)(uintptr_t)0xCAFE0002u;
            dst.slots[0].umd_task = NULL; /* missing Stage 2 task */

            struct dijun_npu_infer_v2_req dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.model_handle = 1u;
            dreq.num_inputs = 2u;
            dreq.num_outputs = 2u;
            dreq.inputs[0] = mid[0]; dreq.inputs[1] = mid[1];
            dreq.outputs[0] = mod[0]; dreq.outputs[1] = mod[1];
            int dfds[4] = { m_in[0], m_in[1], m_out[0], m_out[1] };
            struct dijun_npu_infer_v2_resp dresp;

            atomic_store(&g_hw.umd_dev_sync_calls, 0);
            int drc1 = npu_handle_infer_multi_Locked(&dst, &dreq, dfds, 4u, &dresp);
            CHECK(drc1 == -ENODEV && dresp.backend_hw == 0u && dresp.out_bytes_written == 0u &&
                  atomic_load(&g_hw.umd_dev_sync_calls) == 0,
                  "TEST 9D-1: missing task bypassed via dev_sync or succeeded (rc=%d)", drc1);

            /* Missing stream + stream_create fails -> must NOT fall back to dev_sync */
            dst.slots[0].umd_task = (void *)(uintptr_t)0xCAFE0003u;
            dst.umd_stream = NULL;
            atomic_store(&g_hw.stream_create_fail_rc, -EBUSY);
            int drc2 = npu_handle_infer_multi_Locked(&dst, &dreq, dfds, 4u, &dresp);
            atomic_store(&g_hw.stream_create_fail_rc, 0);
            CHECK(drc2 == -EBUSY && dresp.backend_hw == 0u && dresp.out_bytes_written == 0u &&
                  atomic_load(&g_hw.umd_dev_sync_calls) == 0 && dst.umd_stream == NULL,
                  "TEST 9D-2: failed stream_create bypassed via dev_sync (rc=%d)", drc2);

            /* Round-local stream created at Stage 3, then Stage 6 fails -> stream destroyed in reverse */
            int sd0 = atomic_load(&g_hw.umd_stream_destroy_calls);
            atomic_store(&g_hw.net_prepare_fail_rc, -ENOEXEC);
            int drc3 = npu_handle_infer_multi_Locked(&dst, &dreq, dfds, 4u, &dresp);
            atomic_store(&g_hw.net_prepare_fail_rc, 0);
            CHECK(drc3 == -ENOEXEC && dresp.backend_hw == 0u && dresp.out_bytes_written == 0u &&
                  dst.umd_stream == NULL &&
                  atomic_load(&g_hw.umd_stream_destroy_calls) == sd0 + 1 &&
                  atomic_load(&g_hw.umd_active_mems) == 0,
                  "TEST 9D-3: round-local stream not rolled back on Stage 6 failure (rc=%d)", drc3);
            if (dst.freq_qos_fd >= 0) {
                (void)npu_vote_freq_Locked(&dst, 0u);
            }

            /* Missing stream_launch symbol with dev_sync present -> -ENOSYS */
            dst.umd_stream = (void *)(uintptr_t)0xCAFE0004u;
            dst.ops.stream_launch = NULL;
            int drc4 = npu_handle_infer_multi_Locked(&dst, &dreq, dfds, 4u, &dresp);
            CHECK(drc4 == -ENOSYS && dresp.backend_hw == 0u && dresp.out_bytes_written == 0u &&
                  atomic_load(&g_hw.umd_dev_sync_calls) == 0,
                  "TEST 9D-4: missing stream_launch bypassed via dev_sync (rc=%d)", drc4);

            /* CPP_FALLBACK Stage 2 task_create failure -> exact error + net_destroy */
            mock_hw_reset();
            struct dijun_npu_hw_ops cpp_ops;
            fill_mock_ops(&cpp_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_CPP_FALLBACK, UINT32_MAX);
            struct dijun_npu_state cst;
            memset(&cst, 0, sizeof(cst));
            cst.hpc_fd = -1;
            cst.freq_qos_fd = -1;
            cst.ops = cpp_ops;
            cst.using_custom_ops = 1;
            atomic_store(&g_hw.cpp_task_create_fail_rc, -ENOMEM);
            struct dijun_npu_load_req clreq;
            memset(&clreq, 0, sizeof(clreq));
            snprintf(clreq.model_rel_path, sizeof(clreq.model_rel_path),
                     "models/aiawb/aiawb_lum.nb");
            struct dijun_npu_load_resp clresp;
            int crc = npu_handle_load_model_Locked(&cst, &clreq, NULL, 0u, &clresp);
            atomic_store(&g_hw.cpp_task_create_fail_rc, 0);
            CHECK(crc == -ENOMEM && clresp.backend_hw == 0u && clresp.model_handle == 0u &&
                  atomic_load(&g_hw.umd_net_destroy_calls) == 1 &&
                  atomic_load(&g_hw.hpc_cdev_open_cnt) == 0,
                  "TEST 9D-5: CPP task_create failure rollback failed (rc=%d)", crc);

            CHECK(verify_memfd_sentinel(m_out[0], 4096u, 0xE0u) &&
                  verify_memfd_sentinel(m_out[1], 4096u, 0xE1u),
                  "TEST 9D: sentinel mutated");
        }

        for (int i = 0; i < 4; i++) close(m_in[i]);
        for (int j = 0; j < 3; j++) close(m_out[j]);
        CHECK(count_open_fds() == fd_t9, "TEST 9: fd leak");
        fprintf(stdout, "[PASS] TEST 9: ALL-P0-16 8-stage state machine (18/18 missing-symbol gates + tensor contract mismatch + Stages 1..8 fault injection + zero dev_sync bypass + strict trace 0x3fe)\n");
    }

    /* ========================================================================
     * TEST 10 (Codex P0-01 / P0-02 + 5 Non-Blocking Suggestions Closure):
     *   10A. P0-02: Checked mem_unmap (input/output fail, compound exec+unmap fail,
     *        exact handle-level LIFO reverse unmap order) + checked destroy
     *        (stream/task/net/dev_release faulted non-reusable state & recovery)
     *   10B. P0-01: Real memfd DMA two-phase failure contract (pre-submit 100%
     *        unchanged vs post-submit partial/late DMA on -ETIMEDOUT + cache_start
     *        fail + stream isolation + fresh stream recovery + 1in/1out & 8in/8out)
     *   10C. Non-blocking #2 (optional mem_cache_start/end) & #3 (freq vote
     *        failure warning + accurate effective freq reporting)
     * ======================================================================== */
    {
        int fd_t10 = count_open_fds();
        mock_hw_reset();
        struct dijun_npu_hw_ops c_ops;
        fill_mock_ops(&c_ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
        dijun_npu_bridge_set_hw_ops(&c_ops);

        lfd = dijun_npu_bridge_create_listener(sock_path);
        CHECK(lfd >= 0, "TEST 10: create listener");
        CHECK(pthread_create(&srv_th, NULL, bridge_thread_fn, (void *)(intptr_t)lfd) == 0,
              "TEST 10: spawn bridge");
        npu_sleep_us(120000u);
        CHECK(dijun_npu_client_open(sock_path, &cli) == 0 && cli != NULL, "TEST 10: client open");

        int t_in[2] = { create_memfd_test(4096u, 0x21u), create_memfd_test(4096u, 0x22u) };
        int t_out[2] = { create_memfd_test(4096u, 0xB1u), create_memfd_test(4096u, 0xB2u) };
        CHECK(t_in[0] >= 0 && t_in[1] >= 0 && t_out[0] >= 0 && t_out[1] >= 0, "TEST 10: memfd");
        struct dijun_npu_tensor_desc tid[2] = { {0u, 256u}, {0u, 256u} };
        struct dijun_npu_tensor_desc tod[2] = { {0u, 128u}, {0u, 128u} };
        struct dijun_npu_infer_v2_resp tir;

        atomic_store(&g_hw.mock_net_in_cnt, 2u);
        atomic_store(&g_hw.mock_net_out_cnt, 2u);
        CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0 &&
              lr.backend_hw == 1u, "TEST 10: load 2in/2out");

        /* 10A-1. Main execution succeeds (exec_err==0), INPUT mem_unmap[in1] (3rd unmap, bit 2) fails:
         *        MUST finish unmapping remaining in0 in exact reverse order, fail closed with -EBUSY,
         *        and zero backend_hw / zerocopy_mapped / out_bytes_written! */
        mock_reset_map_unmap_logs();
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, (1 << 2));
        atomic_store(&g_hw.mem_unmap_fail_rc, -EBUSY);
        int rc10a1 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                         t_in, tid, 2u, t_out, tod, 2u,
                                                         DIJUN_NPU_PERF_MAX, 0u, &tir);
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, 0);
        atomic_store(&g_hw.mem_unmap_fail_rc, 0);
        CHECK(rc10a1 == -EBUSY && tir.backend_hw == 0u && tir.zerocopy_mapped == 0u &&
              tir.out_bytes_written == 0u && tir.out_tensor_bytes[0] == 0u &&
              tir.out_tensor_bytes[1] == 0u,
              "TEST 10A-1: input mem_unmap failure MUST fail closed with -EBUSY (got %d)", rc10a1);
        CHECK(atomic_load(&g_hw.umd_active_mems) == 0 && mock_verify_exact_reverse_unmap(4u),
              "TEST 10A-1: remaining handles were NOT unmapped in exact reverse order!");

        /* Also test positive UMD status (5) on input mem_unmap -> normalized -EIO */
        mock_reset_map_unmap_logs();
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, (1 << 3));
        atomic_store(&g_hw.mem_unmap_fail_rc, 5);
        int rc10a1b = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                          t_in, tid, 2u, t_out, tod, 2u,
                                                          DIJUN_NPU_PERF_MAX, 0u, &tir);
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, 0);
        atomic_store(&g_hw.mem_unmap_fail_rc, 0);
        CHECK(rc10a1b == -EIO && tir.backend_hw == 0u && tir.out_bytes_written == 0u &&
              mock_verify_exact_reverse_unmap(4u),
              "TEST 10A-1b: positive mem_unmap status must normalize to -EIO (got %d)", rc10a1b);

        /* 10A-2. Main execution succeeds, BOTH output mem_unmaps fail (out[1]=-EFAULT, out[0]=-EBUSY):
         *        MUST finish all 4 reverse unmaps and propagate FIRST cleanup_err (-EFAULT)! */
        mock_reset_map_unmap_logs();
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, (1 << 0) | (1 << 1));
        atomic_store(&g_hw.mem_unmap_fail_rc, -EFAULT);
        atomic_store(&g_hw.mem_unmap_fail_rc2, -EBUSY);
        int rc10a2 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                         t_in, tid, 2u, t_out, tod, 2u,
                                                         DIJUN_NPU_PERF_MAX, 0u, &tir);
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, 0);
        atomic_store(&g_hw.mem_unmap_fail_rc, 0);
        atomic_store(&g_hw.mem_unmap_fail_rc2, 0);
        CHECK(rc10a2 == -EFAULT && tir.backend_hw == 0u && tir.zerocopy_mapped == 0u &&
              tir.out_bytes_written == 0u,
              "TEST 10A-2: expected first output unmap err -EFAULT, got %d", rc10a2);
        CHECK(atomic_load(&g_hw.umd_active_mems) == 0 && mock_verify_exact_reverse_unmap(4u),
              "TEST 10A-2: exact reverse unmap order failed on double output unmap error!");

        /* 10A-3. Compound error: pre-submit Stage 6 net_prepare (-ENOEXEC) + mem_unmap (-EBUSY):
         *        MUST preserve primary exec_err (-ENOEXEC), complete all 4 reverse unmaps,
         *        and leave caller output sentinels 100% unchanged! */
        uint8_t b1[128], b2[128];
        memset(b1, 0xB1u, sizeof(b1));
        memset(b2, 0xB2u, sizeof(b2));
        CHECK(pwrite(t_out[0], b1, sizeof(b1), 0) == (ssize_t)sizeof(b1) &&
              pwrite(t_out[1], b2, sizeof(b2), 0) == (ssize_t)sizeof(b2), "TEST 10A-3: reset sentinels");
        mock_reset_map_unmap_logs();
        atomic_store(&g_hw.net_prepare_fail_rc, -ENOEXEC);
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, (1 << 0) | (1 << 2));
        atomic_store(&g_hw.mem_unmap_fail_rc, -EBUSY);
        int rc10a3 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                         t_in, tid, 2u, t_out, tod, 2u,
                                                         DIJUN_NPU_PERF_MAX, 0u, &tir);
        atomic_store(&g_hw.net_prepare_fail_rc, 0);
        atomic_store(&g_hw.mem_unmap_fail_idx_mask, 0);
        atomic_store(&g_hw.mem_unmap_fail_rc, 0);
        CHECK(rc10a3 == -ENOEXEC && tir.backend_hw == 0u && tir.out_bytes_written == 0u,
              "TEST 10A-3: compound pre-submit+unmap fail must preserve -ENOEXEC (got %d)", rc10a3);
        CHECK(atomic_load(&g_hw.umd_active_mems) == 0 && mock_verify_exact_reverse_unmap(4u),
              "TEST 10A-3: compound fail did not finish exact reverse unmaps!");
        CHECK(verify_memfd_sentinel(t_out[0], 4096u, 0xB1u) &&
              verify_memfd_sentinel(t_out[1], 4096u, 0xB2u),
              "TEST 10A-3: pre-submit compound fail mutated output sentinels!");

        /* 10A-4. Compound post-submit error: stream_sync (-ETIMEDOUT) + mem_unmap (-EIO):
         *        MUST isolate timed-out stream, finish exact reverse unmaps, and preserve -ETIMEDOUT! */
        {
            int sd0 = atomic_load(&g_hw.umd_stream_destroy_calls);
            mock_reset_map_unmap_logs();
            atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_PARTIAL_LATE_ON_TIMEOUT);
            atomic_store(&g_hw.stream_sync_fail_rc, -ETIMEDOUT);
            atomic_store(&g_hw.mem_unmap_fail_idx_mask, (1 << 1));
            atomic_store(&g_hw.mem_unmap_fail_rc, -EIO);
            int rc10a4 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                             t_in, tid, 2u, t_out, tod, 2u,
                                                             DIJUN_NPU_PERF_MAX, 0u, &tir);
            atomic_store(&g_hw.stream_sync_fail_rc, 0);
            atomic_store(&g_hw.mem_unmap_fail_idx_mask, 0);
            atomic_store(&g_hw.mem_unmap_fail_rc, 0);
            atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_FULL);
            CHECK(rc10a4 == -ETIMEDOUT && tir.backend_hw == 0u && tir.out_bytes_written == 0u &&
                  atomic_load(&g_hw.umd_active_mems) == 0 &&
                  atomic_load(&g_hw.umd_stream_destroy_calls) == sd0 + 1 &&
                  mock_verify_exact_reverse_unmap(4u),
                  "TEST 10A-4: compound post-submit -ETIMEDOUT + unmap fail mismatch (rc=%d)", rc10a4);
        }

        /* 10B-2. Complete post-submit timeout -> late DMA -> stream isolation -> cache_start fail ->
         *        clean recovery on NEW stream! Also pre-fill tir with 0xA5 to verify client zeroes on error. */
        {
            int clean_out[2] = { create_memfd_test(4096u, 0x71u), create_memfd_test(4096u, 0x72u) };
            int cs_out[2] = { create_memfd_test(4096u, 0x81u), create_memfd_test(4096u, 0x82u) };
            CHECK(clean_out[0] >= 0 && clean_out[1] >= 0 && cs_out[0] >= 0 && cs_out[1] >= 0,
                  "TEST 10B-2: out memfd");
            atomic_store(&g_hw.umd_timedout_stream_id, 0u);
            atomic_store(&g_hw.umd_reused_timedout_stream_hits, 0);
            atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_PARTIAL_LATE_ON_TIMEOUT);
            atomic_store(&g_hw.stream_sync_fail_rc, -ETIMEDOUT);
            memset(&tir, 0xA5, sizeof(tir));
            int rc_tmo = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                             t_in, tid, 2u, t_out, tod, 2u,
                                                             DIJUN_NPU_PERF_MAX, 0u, &tir);
            uint32_t bad_sid = atomic_load(&g_hw.umd_timedout_stream_id);
            atomic_store(&g_hw.stream_sync_fail_rc, 0);
            atomic_store(&g_hw.hw_dma_write_mode, MOCK_DMA_MODE_FULL);
            CHECK(rc_tmo == -ETIMEDOUT && bad_sid != 0u &&
                  atomic_load(&g_hw.umd_last_destroyed_stream_id) == bad_sid &&
                  tir.backend_hw == 0u && tir.zerocopy_mapped == 0u &&
                  tir.out_bytes_written == 0u && tir.out_tensor_bytes[0] == 0u &&
                  tir.out_tensor_bytes[1] == 0u,
                  "TEST 10B-2: timeout did not isolate stream %u or zero resp (rc=%d)", bad_sid, rc_tmo);

            /* Post-submit mem_cache_start failure: hardware DMA wrote cs_out, MUST fail closed & NOT report success */
            mock_reset_map_unmap_logs();
            atomic_store(&g_hw.cache_start_fail_rc, -EIO);
            memset(&tir, 0xA5, sizeof(tir));
            int rc_cs = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            t_in, tid, 2u, cs_out, tod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &tir);
            atomic_store(&g_hw.cache_start_fail_rc, 0);
            CHECK(rc_cs == -EIO && tir.backend_hw == 0u && tir.zerocopy_mapped == 0u &&
                  tir.out_bytes_written == 0u && tir.out_tensor_bytes[0] == 0u &&
                  tir.out_tensor_bytes[1] == 0u && mock_verify_exact_reverse_unmap(4u),
                  "TEST 10B-2: post-submit cache_start fail must fail closed with zeroed resp (rc=%d)", rc_cs);
            CHECK(!verify_memfd_sentinel(cs_out[0], 4096u, 0x81u) &&
                  verify_memfd_hw_pattern(cs_out[0], 0u, 128u, 0x21u, 0u),
                  "TEST 10B-2: cache_start fail test did not exercise real hardware DMA write");

            /* Subsequent healthy request MUST allocate a fresh stream (never reusing bad_sid) and write clean DMA */
            mock_reset_map_unmap_logs();
            int rc_rec = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                             t_in, tid, 2u, clean_out, tod, 2u,
                                                             DIJUN_NPU_PERF_MAX, 0u, &tir);
            uint32_t new_sid = atomic_load(&g_hw.umd_last_launch_stream_id);
            CHECK(rc_rec == 0 && tir.backend_hw == 1u && tir.zerocopy_mapped == 1u &&
                  tir.out_bytes_written == 256u && new_sid != 0u && new_sid != bad_sid &&
                  atomic_load(&g_hw.umd_reused_timedout_stream_hits) == 0 &&
                  mock_verify_exact_reverse_unmap(4u),
                  "TEST 10B-2: recovery failed or reused timed-out stream (bad=%u new=%u hits=%d rc=%d)",
                  bad_sid, new_sid, atomic_load(&g_hw.umd_reused_timedout_stream_hits), rc_rec);
            CHECK(verify_memfd_hw_pattern(clean_out[0], 0u, 128u, 0x21u, 0u) &&
                  verify_memfd_hw_pattern(clean_out[1], 0u, 128u, 0x21u, 1u),
                  "TEST 10B-2: recovered inference did not produce valid real memfd DMA outputs!");
            close(cs_out[0]);
            close(cs_out[1]);
            close(clean_out[0]);
            close(clean_out[1]);
        }

        /* 10A-6. Timeout stream_destroy FAILURE marks stream faulted, blocks reuse until UNLOAD rebuild! */
        {
            atomic_store(&g_hw.stream_sync_fail_rc, -ETIMEDOUT);
            atomic_store(&g_hw.stream_destroy_fail_rc, -EIO);
            int rc_df = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            t_in, tid, 2u, t_out, tod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &tir);
            atomic_store(&g_hw.stream_sync_fail_rc, 0);
            atomic_store(&g_hw.stream_destroy_fail_rc, 0);
            CHECK(rc_df == -ETIMEDOUT && tir.backend_hw == 0u && tir.out_bytes_written == 0u,
                  "TEST 10A-6: timeout + stream_destroy fail must preserve -ETIMEDOUT (got %d)", rc_df);

            /* Next infer on same faulted context MUST fail closed (-EIO) without touching output sentinels */
            CHECK(pwrite(t_out[0], b1, sizeof(b1), 0) == (ssize_t)sizeof(b1) &&
                  pwrite(t_out[1], b2, sizeof(b2), 0) == (ssize_t)sizeof(b2), "TEST 10A-6: reset sentinels");
            int sc_before = atomic_load(&g_hw.umd_stream_create_calls);
            int rc_blk = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                             t_in, tid, 2u, t_out, tod, 2u,
                                                             DIJUN_NPU_PERF_MAX, 0u, &tir);
            CHECK(rc_blk == -EIO && tir.backend_hw == 0u && tir.out_bytes_written == 0u &&
                  atomic_load(&g_hw.umd_stream_create_calls) == sc_before &&
                  verify_memfd_sentinel(t_out[0], 4096u, 0xB1u) &&
                  verify_memfd_sentinel(t_out[1], 4096u, 0xB2u),
                  "TEST 10A-6: faulted stream context was NOT blocked (rc=%d)", rc_blk);

            /* Unload triggers immediate teardown of faulted device; reload & infer recover cleanly */
            CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 10A-6: unload faulted slot");
            CHECK(atomic_load(&g_hw.hpc_cdev_open_cnt) == 0, "TEST 10A-6: faulted device not torn down");
            CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0 &&
                  lr.backend_hw == 1u, "TEST 10A-6: reload on fresh device failed");
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                      t_in, tid, 2u, t_out, tod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &tir) == 0 &&
                  tir.backend_hw == 1u && tir.out_bytes_written == 256u,
                  "TEST 10A-6: fresh device recovery infer failed");
        }

        /* 10C-2. Non-blocking #3: Frequency QoS vote failure + Task_SetWorkFreq failure:
         *        MUST log warnings and report ONLY actual effective QoS frequency (NEVER misreport 1200 MHz)! */
        {
            CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 10C-2: unload to reset freq");
            CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0,
                  "TEST 10C-2: reload");
            /* Case A: /dev/npu_freq_qos_min open fails -> effective freq MUST be 0 (not 1200!) */
            atomic_store(&g_hw.qos_open_fail_mode, 1);
            atomic_store(&g_hw.task_set_freq_fail_rc, -EIO);
            int rc_f1 = dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                            t_in, tid, 2u, t_out, tod, 2u,
                                                            DIJUN_NPU_PERF_MAX, 0u, &tir);
            atomic_store(&g_hw.qos_open_fail_mode, 0);
            atomic_store(&g_hw.task_set_freq_fail_rc, 0);
            CHECK(rc_f1 == 0 && tir.backend_hw == 1u && tir.voted_freq_mhz == 0u,
                  "TEST 10C-2a: failed QoS open misreported voted_freq_mhz=%u (expected 0)",
                  tir.voted_freq_mhz);
            CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 10C-2: unload");
        }

        /* 10B-3. Single-output (1in/1out, non-zero offset) real memfd DMA & exact reverse unmap */
        {
            atomic_store(&g_hw.mock_net_in_cnt, 1u);
            atomic_store(&g_hw.mock_net_out_cnt, 1u);
            CHECK(dijun_npu_client_load_nbg(cli, "models/aiawb/aiawb_lum.nb", -1, 0u, &lr) == 0,
                  "TEST 10B-3: load 1in/1out");
            int s_in = create_memfd_test(4096u, 0x67u);
            int s_out = create_memfd_test(4096u, 0x99u);
            CHECK(s_in >= 0 && s_out >= 0, "TEST 10B-3: memfd");
            struct dijun_npu_tensor_desc sid1 = { 128u, 256u };
            struct dijun_npu_tensor_desc sod1 = { 64u, 192u };
            mock_reset_map_unmap_logs();
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, lr.model_handle,
                                                      &s_in, &sid1, 1u, &s_out, &sod1, 1u,
                                                      DIJUN_NPU_PERF_HIGH, 0u, &tir) == 0,
                  "TEST 10B-3: 1in/1out infer failed");
            CHECK(tir.backend_hw == 1u && tir.out_bytes_written == 192u &&
                  tir.voted_freq_mhz == 855u && mock_verify_exact_reverse_unmap(2u),
                  "TEST 10B-3: 1in/1out resp or reverse unmap mismatch");
            CHECK(verify_memfd_range_const(s_out, 0u, 64u, 0x99u) &&
                  verify_memfd_hw_pattern(s_out, 64u, 192u, 0x67u, 0u) &&
                  verify_memfd_range_const(s_out, 256u, 4096u - 256u, 0x99u),
                  "TEST 10B-3: 1in/1out non-zero offset DMA write or guard bytes corrupted!");
            close(s_in);
            close(s_out);
            CHECK(dijun_npu_client_unload(cli, lr.model_handle) == 0, "TEST 10B-3: unload");
        }

        /* 10C-3. Client early-validation zeroing contract: pre-fill out_resp with stale success
         *        sentinels (backend_hw=1, out_bytes_written=64, 0xA5 pattern) and pass invalid
         *        parameters (!cli, model_handle=0, invalid tensor counts, NULL pointers, bad fd/size);
         *        ALL early -EINVAL returns MUST zero every byte of non-NULL out_resp! */
        {
            struct dijun_npu_infer_v2_resp stale_ir, zero_ir;
            memset(&zero_ir, 0, sizeof(zero_ir));
            int bad_fd_arr[2] = { -1, t_in[1] };
            struct dijun_npu_tensor_desc zero_desc[2] = { {0u, 0u}, {0u, 128u} };

            /* Case 1: model_handle == 0 */
            memset(&stale_ir, 0xA5, sizeof(stale_ir));
            stale_ir.backend_hw = 1u;
            stale_ir.zerocopy_mapped = 1u;
            stale_ir.out_bytes_written = 64u;
            stale_ir.out_tensor_bytes[0] = 64u;
            stale_ir.voted_freq_mhz = 1200u;
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, 0u, t_in, tid, 2u, t_out, tod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &stale_ir) == -EINVAL &&
                  stale_ir.backend_hw == 0u && stale_ir.out_bytes_written == 0u &&
                  memcmp(&stale_ir, &zero_ir, sizeof(zero_ir)) == 0,
                  "TEST 10C-3a: model_handle=0 did not zero out_resp");

            /* Case 2: !cli */
            memset(&stale_ir, 0xA5, sizeof(stale_ir));
            stale_ir.backend_hw = 1u;
            stale_ir.out_bytes_written = 64u;
            CHECK(dijun_npu_client_infer_multi_dmabuf(NULL, 1u, t_in, tid, 2u, t_out, tod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &stale_ir) == -EINVAL &&
                  stale_ir.backend_hw == 0u && stale_ir.out_bytes_written == 0u &&
                  memcmp(&stale_ir, &zero_ir, sizeof(zero_ir)) == 0,
                  "TEST 10C-3b: !cli did not zero out_resp");

            /* Case 3: invalid tensor counts (num_inputs=0, >MAX, num_outputs=0, >MAX) */
            const uint32_t bad_io[4][2] = {
                { 0u, 2u },
                { DIJUN_NPU_MAX_IN_TENSORS + 1u, 2u },
                { 2u, 0u },
                { 2u, DIJUN_NPU_MAX_OUT_TENSORS + 1u },
            };
            for (size_t k = 0; k < 4u; k++) {
                memset(&stale_ir, 0xA5, sizeof(stale_ir));
                stale_ir.backend_hw = 1u;
                stale_ir.out_bytes_written = 64u;
                CHECK(dijun_npu_client_infer_multi_dmabuf(cli, 1u, t_in, tid, bad_io[k][0],
                                                          t_out, tod, bad_io[k][1],
                                                          DIJUN_NPU_PERF_MAX, 0u, &stale_ir) == -EINVAL &&
                      stale_ir.backend_hw == 0u && stale_ir.out_bytes_written == 0u &&
                      memcmp(&stale_ir, &zero_ir, sizeof(zero_ir)) == 0,
                      "TEST 10C-3c[%zu]: invalid tensor counts (%u,%u) did not zero out_resp",
                      k, bad_io[k][0], bad_io[k][1]);
            }

            /* Case 4: NULL pointer arg, negative fd, zero-byte tensor, and NULL out_resp safety */
            memset(&stale_ir, 0xA5, sizeof(stale_ir));
            stale_ir.backend_hw = 1u;
            stale_ir.out_bytes_written = 64u;
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, 1u, NULL, tid, 2u, t_out, tod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &stale_ir) == -EINVAL &&
                  memcmp(&stale_ir, &zero_ir, sizeof(zero_ir)) == 0,
                  "TEST 10C-3d: NULL in_fds did not zero out_resp");

            memset(&stale_ir, 0xA5, sizeof(stale_ir));
            stale_ir.backend_hw = 1u;
            stale_ir.out_bytes_written = 64u;
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, 1u, bad_fd_arr, tid, 2u, t_out, tod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &stale_ir) == -EINVAL &&
                  memcmp(&stale_ir, &zero_ir, sizeof(zero_ir)) == 0,
                  "TEST 10C-3e: negative in_fd did not zero out_resp");

            memset(&stale_ir, 0xA5, sizeof(stale_ir));
            stale_ir.backend_hw = 1u;
            stale_ir.out_bytes_written = 64u;
            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, 1u, t_in, tid, 2u, t_out, zero_desc, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, &stale_ir) == -EINVAL &&
                  memcmp(&stale_ir, &zero_ir, sizeof(zero_ir)) == 0,
                  "TEST 10C-3f: zero-byte output desc did not zero out_resp");

            CHECK(dijun_npu_client_infer_multi_dmabuf(cli, 1u, t_in, tid, 2u, t_out, tod, 2u,
                                                      DIJUN_NPU_PERF_MAX, 0u, NULL) == -EINVAL,
                  "TEST 10C-3g: NULL out_resp must return -EINVAL safely");

            /* Case 5: sibling client APIs with out_resp (probe, query_gate, load_nbg, set_freq) */
            struct dijun_npu_probe_resp stale_pr, zero_pr;
            memset(&stale_pr, 0xA5, sizeof(stale_pr));
            memset(&zero_pr, 0, sizeof(zero_pr));
            CHECK(dijun_npu_client_probe(NULL, 0u, &stale_pr) == -EINVAL &&
                  memcmp(&stale_pr, &zero_pr, sizeof(zero_pr)) == 0,
                  "TEST 10C-3h: probe(!cli) did not zero out_resp");

            struct dijun_npu_gate_resp stale_gr, zero_gr;
            memset(&stale_gr, 0xA5, sizeof(stale_gr));
            memset(&zero_gr, 0, sizeof(zero_gr));
            CHECK(dijun_npu_client_query_gate(cli, NULL, &stale_gr) == -EINVAL &&
                  memcmp(&stale_gr, &zero_gr, sizeof(zero_gr)) == 0,
                  "TEST 10C-3i: query_gate(!req) did not zero out_resp");

            struct dijun_npu_load_resp stale_lr, zero_lr;
            memset(&stale_lr, 0xA5, sizeof(stale_lr));
            memset(&zero_lr, 0, sizeof(zero_lr));
            CHECK(dijun_npu_client_load_nbg(cli, NULL, -1, 0u, &stale_lr) == -EINVAL &&
                  memcmp(&stale_lr, &zero_lr, sizeof(zero_lr)) == 0,
                  "TEST 10C-3j: load_nbg(empty path & fd=-1) did not zero out_resp");

            struct dijun_npu_freq_resp stale_fr, zero_fr;
            memset(&stale_fr, 0xA5, sizeof(stale_fr));
            memset(&zero_fr, 0, sizeof(zero_fr));
            CHECK(dijun_npu_client_set_freq(NULL, DIJUN_NPU_PERF_MAX, 0u, 0u, &stale_fr) == -EINVAL &&
                  memcmp(&stale_fr, &zero_fr, sizeof(zero_fr)) == 0,
                  "TEST 10C-3k: set_freq(!cli) did not zero out_resp");
        }

        dijun_npu_client_close(cli);
        dijun_npu_bridge_request_stop();
        pthread_join(srv_th, NULL);
        close(lfd);
        dijun_npu_bridge_shutdown();

        /* Direct unit checks for 10A-5 (temp stream_destroy fail), 10A-7 (load/unload/dev_release
         * destroy failures), and 10C-1 (optional mem_cache_start/end NULL coherency contract) */
        {
            mock_hw_reset();
            atomic_store(&g_hw.mock_net_in_cnt, 2u);
            atomic_store(&g_hw.mock_net_out_cnt, 2u);
            struct dijun_npu_state ust;
            memset(&ust, 0, sizeof(ust));
            ust.hpc_fd = -1;
            ust.freq_qos_fd = -1;
            fill_mock_ops(&ust.ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
            ust.using_custom_ops = 1;
            ust.umd_abi_mode = DIJUN_NPU_ABI_WRAPPER_C;
            ust.umd_dev = (void *)(uintptr_t)0xCAFE0001u;
            ust.umd_stream = NULL;
            ust.slots[0].in_use = 1;
            ust.slots[0].handle = 1u;
            ust.slots[0].input_count = 2u;
            ust.slots[0].output_count = 2u;
            ust.slots[0].backend_hw = 1u;
            ust.slots[0].umd_net = (void *)(uintptr_t)0xCAFE0002u;
            ust.slots[0].umd_task = (void *)(uintptr_t)0xCAFE0003u;

            struct dijun_npu_infer_v2_req ureq;
            memset(&ureq, 0, sizeof(ureq));
            ureq.model_handle = 1u;
            ureq.num_inputs = 2u;
            ureq.num_outputs = 2u;
            ureq.perf_level = DIJUN_NPU_PERF_HIGH;
            ureq.inputs[0] = tid[0]; ureq.inputs[1] = tid[1];
            ureq.outputs[0] = tod[0]; ureq.outputs[1] = tod[1];
            int ufds[4] = { t_in[0], t_in[1], t_out[0], t_out[1] };
            struct dijun_npu_infer_v2_resp uresp;

            /* 10A-5: Temporary stream created at Stage 3, Stage 6 fails (-ENOEXEC),
             *        and stream_destroy fails (-EIO) -> preserves -ENOEXEC, marks stream faulted,
             *        and blocks next infer (-EIO)! */
            mock_reset_map_unmap_logs();
            atomic_store(&g_hw.net_prepare_fail_rc, -ENOEXEC);
            atomic_store(&g_hw.stream_destroy_fail_rc, -EIO);
            int rc5 = npu_handle_infer_multi_Locked(&ust, &ureq, ufds, 4u, &uresp);
            atomic_store(&g_hw.net_prepare_fail_rc, 0);
            atomic_store(&g_hw.stream_destroy_fail_rc, 0);
            CHECK(rc5 == -ENOEXEC && ust.umd_stream == NULL && ust.umd_stream_faulted == 1 &&
                  ust.umd_destroy_fail_count >= 1u && mock_verify_exact_reverse_unmap(4u),
                  "TEST 10A-5: temp stream_destroy fail did not mark stream faulted (rc=%d faulted=%d)",
                  rc5, ust.umd_stream_faulted);
            int rc5_next = npu_handle_infer_multi_Locked(&ust, &ureq, ufds, 4u, &uresp);
            CHECK(rc5_next == -EIO && uresp.backend_hw == 0u && uresp.out_bytes_written == 0u,
                  "TEST 10A-5: subsequent infer on faulted stream must return -EIO (got %d)", rc5_next);
            if (ust.freq_qos_fd >= 0) (void)npu_vote_freq_Locked(&ust, 0u);

            /* 10A-7a: fail_load task_destroy failure still destroys umd_net & marks destroy failure */
            mock_hw_reset();
            atomic_store(&g_hw.mock_net_in_cnt, 2u);
            atomic_store(&g_hw.mock_net_out_cnt, 2u);
            struct dijun_npu_state lst;
            memset(&lst, 0, sizeof(lst));
            lst.hpc_fd = -1;
            lst.freq_qos_fd = -1;
            fill_mock_ops(&lst.ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
            lst.using_custom_ops = 1;
            struct dijun_npu_load_req llreq;
            memset(&llreq, 0, sizeof(llreq));
            snprintf(llreq.model_rel_path, sizeof(llreq.model_rel_path), "models/aiawb/aiawb_lum.nb");
            struct dijun_npu_load_resp llresp;
            atomic_store(&g_hw.stream_create_fail_rc, -EBUSY);
            atomic_store(&g_hw.task_destroy_fail_rc, -EIO);
            int lrc7a = npu_handle_load_model_Locked(&lst, &llreq, NULL, 0u, &llresp);
            atomic_store(&g_hw.stream_create_fail_rc, 0);
            atomic_store(&g_hw.task_destroy_fail_rc, 0);
            CHECK(lrc7a == -EBUSY && llresp.model_handle == 0u &&
                  atomic_load(&g_hw.umd_net_destroy_calls) == 1 &&
                  lst.umd_destroy_fail_count >= 1u && lst.umd_dev == NULL,
                  "TEST 10A-7a: fail_load task_destroy fail did not complete net_destroy + dev teardown (rc=%d)",
                  lrc7a);

            /* 10A-7b: UNLOAD task_destroy failure still calls net_destroy, clears slot, returns -EIO;
             *         dev_release failure leaves umd_dev_faulted=1 persistently across repeated
             *         LOAD_MODEL retries and no-op idle cleanups until explicit context reset! */
            CHECK(npu_handle_load_model_Locked(&lst, &llreq, NULL, 0u, &llresp) == 0 &&
                  llresp.model_handle == 1u, "TEST 10A-7b: load before unload-fail");
            int nd_u0 = atomic_load(&g_hw.umd_net_destroy_calls);
            struct dijun_npu_unload_req ulreq = { .model_handle = llresp.model_handle, .reserved = 0u };
            struct dijun_npu_unload_resp ulresp;
            atomic_store(&g_hw.task_destroy_fail_rc, -EIO);
            atomic_store(&g_hw.dev_release_fail_rc, -EIO);
            int ulrc = npu_handle_unload_model_Locked(&lst, &ulreq, &ulresp);
            atomic_store(&g_hw.task_destroy_fail_rc, 0);
            atomic_store(&g_hw.dev_release_fail_rc, 0);
            CHECK(ulrc == -EIO && ulresp.unloaded == 0u && !lst.slots[0].in_use &&
                  atomic_load(&g_hw.umd_net_destroy_calls) == nd_u0 + 1 &&
                  lst.umd_dev == NULL && lst.umd_dev_faulted == 1,
                  "TEST 10A-7b: unload/dev_release fail did not mark dev faulted or finish net_destroy (rc=%d)",
                  ulrc);

            /* Repeated LOAD_MODEL retries (1st, 2nd, 3rd) MUST ALL fail with -EIO; fail_load's
             * no-op idle cleanup MUST NOT clear persisted umd_dev_faulted! */
            int dg_before = atomic_load(&g_r2->dev_get_calls);
            for (int attempt = 1; attempt <= 3; attempt++) {
                int lrc_blk = npu_handle_load_model_Locked(&lst, &llreq, NULL, 0u, &llresp);
                CHECK(lrc_blk == -EIO && llresp.model_handle == 0u &&
                      lst.umd_dev == NULL && lst.umd_dev_faulted == 1 &&
                      atomic_load(&g_r2->dev_get_calls) == dg_before,
                      "TEST 10A-7b: faulted device retry #%d must stay blocked (rc=%d faulted=%d)",
                      attempt, lrc_blk, lst.umd_dev_faulted);
            }

            /* Explicit no-op idle cleanup MUST preserve umd_dev_faulted=1 (and umd_stream_faulted=1)
             * and keep rejecting subsequent LOAD_MODEL! */
            lst.umd_stream_faulted = 1;
            CHECK(npu_release_idle_hpc_Locked(&lst) == 0 &&
                  lst.umd_dev == NULL && lst.umd_dev_faulted == 1 &&
                  lst.umd_stream_faulted == 1,
                  "TEST 10A-7b: no-op idle cleanup cleared persisted fault latch (dev=%d stream=%d)",
                  lst.umd_dev_faulted, lst.umd_stream_faulted);
            int lrc_after_idle = npu_handle_load_model_Locked(&lst, &llreq, NULL, 0u, &llresp);
            CHECK(lrc_after_idle == -EIO && llresp.model_handle == 0u &&
                  lst.umd_dev_faulted == 1 && atomic_load(&g_r2->dev_get_calls) == dg_before,
                  "TEST 10A-7b: load after explicit no-op idle cleanup must stay blocked (rc=%d)",
                  lrc_after_idle);

            /* Explicit context reset restores clean load -> infer -> unload -> idle release */
            memset(&lst, 0, sizeof(lst));
            lst.hpc_fd = -1;
            lst.freq_qos_fd = -1;
            fill_mock_ops(&lst.ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
            lst.using_custom_ops = 1;
            CHECK(npu_handle_load_model_Locked(&lst, &llreq, NULL, 0u, &llresp) == 0 &&
                  llresp.model_handle == 1u && llresp.backend_hw == 1u &&
                  lst.umd_dev != NULL && lst.umd_dev_faulted == 0,
                  "TEST 10A-7b: explicit context reset did not restore LOAD_MODEL");
            ureq.model_handle = llresp.model_handle;
            mock_reset_map_unmap_logs();
            CHECK(npu_handle_infer_multi_Locked(&lst, &ureq, ufds, 4u, &uresp) == 0 &&
                  uresp.backend_hw == 1u && uresp.out_bytes_written == 256u &&
                  mock_verify_exact_reverse_unmap(4u),
                  "TEST 10A-7b: infer after explicit context reset failed");
            ulreq.model_handle = llresp.model_handle;
            CHECK(npu_handle_unload_model_Locked(&lst, &ulreq, &ulresp) == 0 &&
                  ulresp.unloaded == 1u,
                  "TEST 10A-7b: unload after explicit context reset failed");
            CHECK(npu_release_idle_hpc_Locked(&lst) == 0 &&
                  lst.umd_dev == NULL && lst.umd_stream == NULL &&
                  lst.hpc_fd < 0 && lst.freq_qos_fd < 0,
                  "TEST 10A-7b: final clean idle teardown after reset failed");

            /* 10C-1: Optional mem_cache_start/end == NULL still passes 17-sym contract and HW infer */
            mock_hw_reset();
            atomic_store(&g_hw.mock_net_in_cnt, 2u);
            atomic_store(&g_hw.mock_net_out_cnt, 2u);
            struct dijun_npu_state nchst;
            memset(&nchst, 0, sizeof(nchst));
            nchst.hpc_fd = -1;
            nchst.freq_qos_fd = -1;
            fill_mock_ops(&nchst.ops, npu_etc_root, proc_mods, DIJUN_NPU_ABI_WRAPPER_C, UINT32_MAX);
            nchst.ops.mem_cache_start = NULL;
            nchst.ops.mem_cache_end = NULL;
            nchst.using_custom_ops = 1;
            CHECK(npu_bind_default_dl_Locked(&nchst) == 1 &&
                  nchst.umd_abi_mode == DIJUN_NPU_ABI_WRAPPER_C,
                  "TEST 10C-1: optional cache hooks NULL must still satisfy 17-sym contract");
            CHECK(npu_handle_load_model_Locked(&nchst, &llreq, NULL, 0u, &llresp) == 0 &&
                  llresp.backend_hw == 1u, "TEST 10C-1: load with optional cache hooks NULL");
            ureq.model_handle = llresp.model_handle;
            mock_reset_map_unmap_logs();
            CHECK(npu_handle_infer_multi_Locked(&nchst, &ureq, ufds, 4u, &uresp) == 0 &&
                  uresp.backend_hw == 1u && uresp.out_bytes_written == 256u &&
                  mock_verify_exact_reverse_unmap(4u),
                  "TEST 10C-1: infer with optional cache hooks NULL failed");

            /* 10C-2b (deterministic): vote 538 MHz, then inject QoS write EIO + task_set_work_freq fail ->
             * MUST record fail counts and report actual effective 538 MHz (not requested 1200 MHz);
             * then inject ENODEV -> closes qos_fd and reports actual effective 0 MHz! */
            struct dijun_npu_freq_req freq_538 = {
                .perf_level = DIJUN_NPU_PERF_BALANCED, .freq_mhz = 0u, .flags = 0u, .reserved = 0u
            };
            struct dijun_npu_freq_resp freq_resp_538;
            CHECK(npu_handle_set_freq_Locked(&nchst, &freq_538, &freq_resp_538) == 0 &&
                  freq_resp_538.applied_freq_mhz == 538u, "TEST 10C-2b: direct set 538 MHz");
            ureq.perf_level = DIJUN_NPU_PERF_MAX;
            atomic_store(&g_hw.qos_write_fail_mode, 1);
            atomic_store(&g_hw.qos_write_fail_errno, EIO);
            atomic_store(&g_hw.task_set_freq_fail_rc, -EIO);
            CHECK(npu_handle_infer_multi_Locked(&nchst, &ureq, ufds, 4u, &uresp) == 0 &&
                  uresp.backend_hw == 1u && uresp.voted_freq_mhz == 538u &&
                  nchst.freq_vote_fail_count >= 1u && nchst.task_freq_fail_count >= 1u,
                  "TEST 10C-2b: EIO write fail misreported voted_freq_mhz=%u (expected 538)",
                  uresp.voted_freq_mhz);
            atomic_store(&g_hw.qos_write_fail_errno, ENODEV);
            atomic_store(&g_hw.task_set_freq_fail_rc, 0);
            CHECK(npu_handle_infer_multi_Locked(&nchst, &ureq, ufds, 4u, &uresp) == 0 &&
                  uresp.backend_hw == 1u && uresp.voted_freq_mhz == 0u &&
                  nchst.freq_qos_fd == -1,
                  "TEST 10C-2b: ENODEV write fail misreported voted_freq_mhz=%u (expected 0)",
                  uresp.voted_freq_mhz);
            atomic_store(&g_hw.qos_write_fail_mode, 0);
            atomic_store(&g_hw.qos_write_fail_errno, EIO);

            ulreq.model_handle = llresp.model_handle;
            CHECK(npu_handle_unload_model_Locked(&nchst, &ulreq, &ulresp) == 0,
                  "TEST 10C-1: unload");
        }

        close(t_in[0]); close(t_in[1]); close(t_out[0]); close(t_out[1]);
        CHECK(count_open_fds() == fd_t10, "TEST 10: fd leak");
        fprintf(stdout, "[PASS] TEST 10: Codex P0-01/P0-02 + 5 suggestions closure (checked unmap/destroy + exact LIFO reverse + real memfd DMA two-phase fail + timeout stream isolation + optional cache + honest freq)\n");
    }
#endif

    mock_r2_fini_shared();
    remove_tree(root);
    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "FD leak detected: start=%d end=%d", fd_start, fd_end);

    fprintf(stdout, "ALL_W45_NPU_V2_HOST_TESTS_PASS (fd_delta=0, race=0, leak=0)\n");
    return 0;
}
