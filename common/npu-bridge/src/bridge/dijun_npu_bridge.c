/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_npu_bridge.c - Bionic Sidecar XRING O1 NPU v2 Runtime & AI AWB Daemon
 *
 * Task: W45-NPU-FULL-IMPL (offline build)
 * Silicon: VeriSilicon VIP9000 NanoQI MP6 (PID 0x1000002B, npu_subsys / hpc)
 *
 * v2 Core Fixes & Upgrades:
 *   1. Fix 1 (Eliminate dev_mask=0xf5):
 *      - Strictly open /dev/hpc-cdev -> ioctl(HDEV_BOOT=0x5800) BEFORE opening
 *        /dev/hpc-rpmsg (hpc_rpmsg.ko hrpdev_open returns -ENODEV prior to boot).
 *      - Bounded backoff retry (10 ms x 15) on /dev/hpc-rpmsg after boot >= 1.
 *      - Remove nonexistent /dev/hpc-mdr probe (all 7 real OS4 nodes => 0xf7).
 *      - Single-open per-PID guard to avoid hpc_rpmsg.ko -EIO (-5) on dup open.
 *   2. Fix 2 (Stable 38-symbol C ABI + Isolated Canary for Memory_Map flags):
 *      - Prefer dlopen("libNPURuntime_wrapper.so") official 38-symbol C ABI,
 *        keeping 25-symbol C++ libNPURuntime.so path as automatic fallback.
 *      - fork()-isolated Canary probes Memory_Map flags across {0x1,0x2,0x3,0x7}
 *        (each candidate isolated in a nested sub-fork) to discover valid NPU/MCU
 *        mapping bits (libNPURuntime.so 0xf2e4 requires flags & 0x6 != 0).
 *   3. Fix 3 (8in/8out Multi-Tensor SCM_RIGHTS + 1200 MHz OPP + 1000 ms Idle Grace):
 *      - OP_INFER_DMABUF supports up to 8 input + 8 output DMA-BUF fds (and
 *        remains wire-compatible with v1 1in/1out requests).
 *      - Votes /dev/npu_freq_qos_min (4-byte uint32 Hz: 177/538/855/1200 MHz)
 *        + Task_SetWorkFreq before launch according to perf_level.
 *      - After active tasks reach 0 and 1000 ms grace elapses, zeroes QoS vote
 *        and invokes npu_release_idle_hpc_Locked to release /dev/hpc-cdev
 *        (strictly enforcing npu_sys_pm_wksrc = 0 zero-standby-power redline).
 *
 * Hard Redlines:
 *   - Zero abort / assert / exit / _Thread_local (emutls=0)
 *   - Zero chmod / fchmod (socket permissions controlled via umask)
 *   - Never touch /dev/dri/card0 or /dev/rpmb0
 * ============================================================================ */

#define _GNU_SOURCE
#include "dijun_npu_proto.h"
#include "dijun_npu_sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char g_dijun_npu_bridge_build_tag[] __attribute__((used)) =
    "dijun-npu-bridge-mod10s-v2-r4-20261205 rev=r4";

/* Read-only UAPI alignment locks against open-source Station U-3b (libxring_npu_nnrt)
 * and Station F-2 (libxring_vdsp_xrp) without cross-repo header coupling. */
_Static_assert(DIJUN_NPU_DEV_ALL_OS4_REAL == 0x000000F7u, "U-3b OS4 real devmask mismatch");
_Static_assert(DIJUN_NBG_MAGIC_LE == 0x4E4D5056u, "U-3b VPMN magic mismatch");
_Static_assert(DIJUN_NBG_HW_TARGET == 0x1000002Bu, "U-3b VIP9000 MP6 customerID mismatch");
_Static_assert(DIJUN_HPC_IOCTL_BOOT == 0x00005800u, "U-3b HDEV_BOOT ioctl mismatch");
_Static_assert(DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS == 0x00005801u, "U-3b QUERY_BOOT_STATUS mismatch");
_Static_assert(DIJUN_HPC_IOCTL_QUERY_TEMP == 0xc0085802u, "U-3b QUERY_TEMP ioctl mismatch");
_Static_assert(DIJUN_DMA_HEAP_IOCTL_ALLOC == 0xc0184800u, "U-3b DMA_HEAP_IOCTL_ALLOC mismatch");
_Static_assert(DIJUN_NPU_MEM_MAP_ALL == 0x7u, "U-3b mem map flag mask mismatch");
_Static_assert(DIJUN_NPU_OPP_MAX_MHZ == 1200u, "U-3b max OPP MHz mismatch");
_Static_assert(sizeof(struct dijun_hpc_tsens_info) == 8u, "U-3b tsens_info size mismatch");
_Static_assert(DIJUN_HPC_IOCTL_DMA_BUFF_MAP == 0xC03C5800u, "P1-1 HDEV_DMA_BUFF_MAP mismatch");
_Static_assert(DIJUN_HPC_IOCTL_DMA_BUFF_UNMAP == 0xC03C5801u, "P1-1 HDEV_DMA_BUFF_UNMAP mismatch");
_Static_assert(DIJUN_OCM_IOCTL_ALLOC == 0xC0084F01u, "P1-1 OCM_ALLOC mismatch");
_Static_assert(DIJUN_NPU_OCM_USABLE_PAGE_BYTES == 0x0003F000u, "P1-1 OCM usable pool mismatch");
_Static_assert(sizeof(struct dijun_hpc_rpmsg_mem_info) == 60u, "P1-1 mem_info size mismatch");

/* ---- Verified OS4 libNPURuntime_wrapper.so (C) & libNPURuntime.so (C++) signatures ---- */
typedef int (*fn_umd_dev_get_t)(void **out_dev, uint32_t id, void *dev_cfg);
typedef int (*fn_umd_dev_release_t)(void *dev);
typedef int (*fn_umd_dev_set_pwr_t)(void *dev, uint32_t mode);
typedef int (*fn_umd_dev_get_tsens_t)(void *dev, int *out_temp);
typedef int (*fn_umd_dev_sync_t)(void *dev);

typedef int (*fn_umd_mem_map_t)(void *dev, int fd, void *va, size_t size,
                                uint32_t flags, void **out_mem);
typedef int (*fn_umd_mem_unmap_t)(void *mem);
typedef int (*fn_umd_mem_cache_t)(void *mem);

typedef int (*fn_umd_net_create_t)(void *dev, void *nbg, uint32_t sz,
                                   void *net_cfg, void **out_net);
typedef int (*fn_umd_net_destroy_t)(void *net);
typedef uint32_t (*fn_umd_net_cnt_t)(void *net);
typedef int (*fn_umd_net_set_io_t)(void *net, uint32_t idx, void *mem,
                                   uint32_t offset, uint32_t size);
typedef int (*fn_umd_net_prepare_t)(void *net);

/* libc++ std::__1::vector<Network*> ABI layout (24 bytes on LP64) for C++ fallback */
struct dijun_libcxx_ptr_vec {
    void **begin;
    void **end;
    void **cap;
};

/* C wrapper Task_Create(void **nets, int count, void **out_task) */
typedef int (*fn_umd_c_task_create_t)(void **nets, int count, void **out_task);
/* C++ fallback Task::Create(std::vector<Network*>&, Task**) */
typedef int (*fn_umd_task_create_t)(struct dijun_libcxx_ptr_vec *nets, void **out_task);
typedef int (*fn_umd_task_destroy_t)(void *task);
typedef int (*fn_umd_task_set_freq_t)(void *task, uint32_t min_mhz, uint32_t max_mhz);

typedef int (*fn_umd_stream_create_t)(void *dev, void **out_stream, void *stream_cfg);
typedef int (*fn_umd_stream_destroy_t)(void *stream);
typedef int (*fn_umd_stream_launch_t)(void *stream, void *task, void *patch_cfg);
typedef int (*fn_umd_stream_sync_t)(void *stream);

/* Verified from libNBGlinker.so::0x8014 -> 0x16e70 -> 0x16f9c & libNPURuntime.so::0xc304..0xc334
 * (W45 R3 Bug #3 fix): x0 = const struct nbg_hw_cfg * (52B struct constructed by Device::Get),
 * w1 = mode, x2 = prealloc_size. Never invoke manually with NULL x0; managed by Device_Get/Release. */
typedef int (*fn_nbg_linker_init_t)(const void *hw_cfg, uint32_t mode, size_t prealloc_size);
typedef int (*fn_nbg_linker_destroy_t)(void);
typedef int (*fn_model_zoo_init_t)(void);
typedef int (*fn_model_zoo_deinit_t)(void);

struct dijun_npu_hw_ops {
    struct dijun_npu_sys_ops sys;
    const char *npu_etc_root;
    const char *proc_modules_path;

    uint32_t abi_mode; /* DIJUN_NPU_ABI_WRAPPER_C or DIJUN_NPU_ABI_CPP_FALLBACK */
    uint32_t rpmsg_retry_max;      /* 0 => default 15 */
    uint32_t rpmsg_retry_delay_us; /* 0 => default 10000 us (10 ms) */
    uint32_t idle_grace_ms;        /* 0 => default 1000 ms; UINT32_MAX => immediate 0 ms */

    fn_umd_dev_get_t        dev_get;
    fn_umd_dev_release_t    dev_release;
    fn_umd_dev_set_pwr_t    dev_set_power_mode;
    fn_umd_dev_get_tsens_t  dev_get_tsens;
    fn_umd_dev_sync_t       dev_sync;

    fn_umd_mem_map_t        mem_map;
    fn_umd_mem_unmap_t      mem_unmap;
    fn_umd_mem_cache_t      mem_cache_start;
    fn_umd_mem_cache_t      mem_cache_end;

    fn_umd_net_create_t     net_create;
    fn_umd_net_destroy_t    net_destroy;
    fn_umd_net_cnt_t        net_get_in_cnt;
    fn_umd_net_cnt_t        net_get_out_cnt;
    fn_umd_net_set_io_t     net_set_input;
    fn_umd_net_set_io_t     net_set_output;
    fn_umd_net_prepare_t    net_prepare;

    fn_umd_c_task_create_t  c_task_create;
    fn_umd_task_create_t    task_create;
    fn_umd_task_destroy_t   task_destroy;
    fn_umd_task_set_freq_t  task_set_work_freq;

    fn_umd_stream_create_t  stream_create;
    fn_umd_stream_destroy_t stream_destroy;
    fn_umd_stream_launch_t  stream_launch;
    fn_umd_stream_sync_t    stream_sync;

    fn_nbg_linker_init_t    nbg_init;
    fn_nbg_linker_destroy_t nbg_destroy;
    fn_model_zoo_init_t     mz_init;
    fn_model_zoo_deinit_t   mz_deinit;

    /* Optional hooks for isolated fork() canary testing & negative fault injection */
    void (*canary_child_hook)(void);
    void (*canary_flag_hook)(uint32_t flag);
    int  (*canary_alloc_dmabuf_fd)(size_t bytes);
};

#define DIJUN_NPU_MAX_SLOTS 16u

struct dijun_npu_model_slot {
    int      in_use;
    uint32_t handle;
    uint32_t hw_target;
    uint32_t nbg_bytes;
    uint32_t input_count;
    uint32_t output_count;
    uint32_t backend_hw;
    uint64_t owner_client_id;
    uint8_t *nbg_copy;
    void    *umd_net;
    void    *umd_task;
};

struct dijun_npu_state {
    pthread_mutex_t              lock;
    int                          initialized;
    int                          hpc_fd;
    int                          freq_qos_fd;
    int                          rpmsg_verified_live;
    void                        *dl_wrapper;
    void                        *dl_runtime;
    void                        *dl_nbg;
    void                        *dl_mz;
    struct dijun_npu_hw_ops      ops;
    int                          using_custom_ops;
    uint32_t                     umd_abi_mode;
    uint32_t                     mem_map_flags;
    uint32_t                     mem_map_flags_passed_mask;
    uint32_t                     current_freq_mhz;
    uint32_t                     requested_freq_mhz;
    uint32_t                     active_infers;
    uint64_t                     idle_since_us;
    uint64_t                     freq_idle_since_us;
    void                        *umd_dev;
    void                        *umd_stream;
    int                          umd_dev_faulted;
    int                          umd_stream_faulted;
    uint64_t                     umd_stream_generation;
    uint64_t                     umd_destroy_fail_count;
    uint64_t                     freq_vote_fail_count;
    uint64_t                     task_freq_fail_count;
    struct dijun_npu_probe_resp  cached_probe;
    int                          probe_done;
    uint64_t                     next_client_id;
    struct dijun_npu_model_slot  slots[DIJUN_NPU_MAX_SLOTS];
};

static struct dijun_npu_state g_npu = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .initialized = 0,
    .hpc_fd = -1,
    .freq_qos_fd = -1,
    .rpmsg_verified_live = 0,
};

#define DIJUN_NPU_MAX_ACTIVE_CLIENTS 64

static atomic_int g_npu_stop_flag = 0;
static atomic_int g_npu_active_clients = 0;
static atomic_int g_npu_wake_wfd = -1;
static atomic_uint g_npu_gate_tmp_seq = 0u;
static int g_npu_wake_pipe[2] = { -1, -1 };
static pthread_mutex_t g_npu_cfd_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_npu_active_cfds[DIJUN_NPU_MAX_ACTIVE_CLIENTS];
static int g_npu_cfds_inited = 0;

static void npu_cfds_init_locked(void)
{
    if (!g_npu_cfds_inited) {
        for (int i = 0; i < DIJUN_NPU_MAX_ACTIVE_CLIENTS; i++) {
            g_npu_active_cfds[i] = -1;
        }
        g_npu_cfds_inited = 1;
    }
}

static void npu_shutdown_all_clients(void)
{
    pthread_mutex_lock(&g_npu_cfd_lock);
    npu_cfds_init_locked();
    for (int i = 0; i < DIJUN_NPU_MAX_ACTIVE_CLIENTS; i++) {
        if (g_npu_active_cfds[i] >= 0) {
            (void)shutdown(g_npu_active_cfds[i], SHUT_RDWR);
        }
    }
    pthread_mutex_unlock(&g_npu_cfd_lock);
}

static int npu_validate_path_strict(const char *path, int require_abs)
{
    if (!path || path[0] == '\0') return -EINVAL;
    if (require_abs && path[0] != '/') return -EINVAL;
    size_t len = strlen(path);
    if (len == 0u || len >= 512u) return -EINVAL;
    if (path[len - 1u] == '/') return -EINVAL;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) return -EINVAL;
    }
    const char *p = (path[0] == '/') ? (path + 1) : path;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0u || clen > 255u) return -EINVAL;
        if ((clen == 1u && p[0] == '.') ||
            (clen == 2u && p[0] == '.' && p[1] == '.')) {
            return -EPERM;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return 0;
}

/* Walk ancestor dirs with O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC (0771/0711 safe). */
static int npu_open_parent_dir_opath(const char *path, int require_abs,
                                     char *out_leaf, size_t leaf_cap)
{
    if (!out_leaf || leaf_cap < 2u) return -EINVAL;
    int vrc = npu_validate_path_strict(path, require_abs);
    if (vrc != 0) return vrc;

    int dirfd = (path[0] == '/')
                    ? open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                    : openat(AT_FDCWD, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return -errno;

    const char *p = (path[0] == '/') ? (path + 1) : path;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash) {
            size_t llen = strlen(p);
            if (llen == 0u || llen >= leaf_cap || llen > 255u) {
                close(dirfd);
                return -ENAMETOOLONG;
            }
            memcpy(out_leaf, p, llen + 1u);
            return dirfd;
        }
        size_t clen = (size_t)(slash - p);
        char comp[256];
        if (clen == 0u || clen >= sizeof(comp)) {
            close(dirfd);
            return -EINVAL;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next = openat(dirfd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved_err = errno;
        close(dirfd);
        if (next < 0) return -saved_err;
        dirfd = next;
        p = slash + 1;
    }
}

static int npu_join_root_rel(const char *root, const char *rel, char *out, size_t cap)
{
    if (!root || !root[0] || !rel || !rel[0] || !out || cap < 2u) return -EINVAL;
    size_t rlen = strlen(root);
    while (rlen > 1u && root[rlen - 1u] == '/') {
        rlen--;
    }
    int n = (rlen == 1u && root[0] == '/')
                ? snprintf(out, cap, "/%s", rel)
                : snprintf(out, cap, "%.*s/%s", (int)rlen, root, rel);
    if (n <= 0 || (size_t)n >= cap) return -ENAMETOOLONG;
    return 0;
}

static int npu_open_reg_nofollow_ro(const char *path, int require_abs)
{
    char leaf[256];
    int dirfd = npu_open_parent_dir_opath(path, require_abs, leaf, sizeof(leaf));
    if (dirfd < 0) return dirfd;

    struct stat pre_st;
    if (fstatat(dirfd, leaf, &pre_st, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved_err = errno;
        close(dirfd);
        return -saved_err;
    }
    if (S_ISLNK(pre_st.st_mode)) {
        close(dirfd);
        return -ELOOP;
    }
    if (!S_ISREG(pre_st.st_mode)) {
        close(dirfd);
        return S_ISDIR(pre_st.st_mode) ? -EISDIR : -EINVAL;
    }

    int fd = openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int saved_err = errno;
    close(dirfd);
    if (fd < 0) return -saved_err;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        saved_err = errno;
        close(fd);
        return -saved_err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
    }
    return fd;
}

static uint64_t npu_now_us(void)
{
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000L);
}

static void npu_sleep_us(uint32_t us)
{
    if (us == 0u) return;
    struct timespec req = {
        .tv_sec = (time_t)(us / 1000000u),
        .tv_nsec = (long)((us % 1000000u) * 1000u),
    };
    while (nanosleep(&req, &req) < 0 && errno == EINTR) {}
}

static void npu_wake_loop_signal(void)
{
    int wfd = atomic_load_explicit(&g_npu_wake_wfd, memory_order_acquire);
    if (wfd >= 0) {
        uint8_t b = 1u;
        ssize_t wr = write(wfd, &b, 1u);
        (void)wr;
    }
}

static uint32_t npu_effective_idle_grace_ms(const struct dijun_npu_hw_ops *ops)
{
    if (!ops || ops->idle_grace_ms == 0u) return DIJUN_NPU_IDLE_GRACE_MS;
    if (ops->idle_grace_ms == UINT32_MAX) return 0u;
    return ops->idle_grace_ms;
}

static int default_sys_open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return open(path, flags, mode);
}

static int default_sys_ioctl(int fd, unsigned long req, void *arg)
{
    return ioctl(fd, req, arg);
}

static ssize_t default_sys_write(int fd, const void *buf, size_t count)
{
    ssize_t n;
    do {
        n = write(fd, buf, count);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int default_sys_close(int fd)
{
    return close(fd);
}

static int npu_sys_open(const struct dijun_npu_hw_ops *ops, const char *path, int flags)
{
    errno = 0;
    if (ops && ops->sys.open_fn) return ops->sys.open_fn(path, flags);
    return default_sys_open(path, flags);
}

static int npu_last_open_errno(int fd_rc)
{
    if (fd_rc < -1) return -fd_rc;
    return (errno > 0) ? errno : ENODEV;
}

static int npu_sys_ioctl(const struct dijun_npu_hw_ops *ops, int fd, unsigned long req, void *arg)
{
    if (ops && ops->sys.ioctl_fn) return ops->sys.ioctl_fn(fd, req, arg);
    return default_sys_ioctl(fd, req, arg);
}

static ssize_t npu_sys_write(const struct dijun_npu_hw_ops *ops, int fd,
                             const void *buf, size_t count)
{
    if (ops && ops->sys.write_fn) return ops->sys.write_fn(fd, buf, count);
    return default_sys_write(fd, buf, count);
}

static int npu_sys_close(const struct dijun_npu_hw_ops *ops, int fd)
{
    if (fd < 0) return 0;
    if (ops && ops->sys.close_fn) return ops->sys.close_fn(fd);
    return default_sys_close(fd);
}

static int npu_normalize_umd_err(int umd_rc, int fallback_err)
{
    if (umd_rc < 0) return umd_rc;
    return (fallback_err < 0) ? fallback_err : -EIO;
}

/* Complete required UMD execution symbol contract for 8-stage hardware execution.
 * Optional cache hooks (mem_cache_end / mem_cache_start) are NOT required for
 * readiness when the underlying UMD delegates coherency to kernel DMA-BUF /
 * hpc_mem.ko; however, whenever either symbol is present, Stage 5 / Stage 8
 * invokes it and treats any non-zero return value as a hard execution failure. */
static int npu_umd_ops_complete(const struct dijun_npu_hw_ops *ops, uint32_t abi_mode)
{
    if (!ops) return 0;
    if (!ops->dev_get || !ops->dev_release ||
        !ops->mem_map || !ops->mem_unmap ||
        !ops->net_create || !ops->net_destroy ||
        !ops->net_get_in_cnt || !ops->net_get_out_cnt ||
        !ops->net_set_input || !ops->net_set_output ||
        !ops->net_prepare ||
        !ops->task_destroy ||
        !ops->stream_create || !ops->stream_destroy ||
        !ops->stream_launch || !ops->stream_sync) {
        return 0;
    }
    if (abi_mode == DIJUN_NPU_ABI_WRAPPER_C) {
        return ops->c_task_create != NULL;
    }
    if (abi_mode == DIJUN_NPU_ABI_CPP_FALLBACK) {
        return ops->task_create != NULL;
    }
    return 0;
}

static void npu_clear_umd_fn_ptrs(struct dijun_npu_hw_ops *ops)
{
    ops->dev_get = NULL;
    ops->dev_release = NULL;
    ops->dev_set_power_mode = NULL;
    ops->dev_get_tsens = NULL;
    ops->dev_sync = NULL;
    ops->mem_map = NULL;
    ops->mem_unmap = NULL;
    ops->mem_cache_start = NULL;
    ops->mem_cache_end = NULL;
    ops->net_create = NULL;
    ops->net_destroy = NULL;
    ops->net_get_in_cnt = NULL;
    ops->net_get_out_cnt = NULL;
    ops->net_set_input = NULL;
    ops->net_set_output = NULL;
    ops->net_prepare = NULL;
    ops->c_task_create = NULL;
    ops->task_create = NULL;
    ops->task_destroy = NULL;
    ops->task_set_work_freq = NULL;
    ops->stream_create = NULL;
    ops->stream_destroy = NULL;
    ops->stream_launch = NULL;
    ops->stream_sync = NULL;
}

static int npu_bind_default_dl_Locked(struct dijun_npu_state *st)
{
    if (st->using_custom_ops) {
        uint32_t cand_mode = DIJUN_NPU_ABI_NONE;
        if (st->ops.abi_mode == DIJUN_NPU_ABI_WRAPPER_C) {
            cand_mode = DIJUN_NPU_ABI_WRAPPER_C;
        } else if (st->ops.abi_mode == DIJUN_NPU_ABI_CPP_FALLBACK) {
            cand_mode = DIJUN_NPU_ABI_CPP_FALLBACK;
        } else if (st->ops.c_task_create != NULL) {
            cand_mode = DIJUN_NPU_ABI_WRAPPER_C;
        } else if (st->ops.task_create != NULL) {
            cand_mode = DIJUN_NPU_ABI_CPP_FALLBACK;
        }
        int ready = npu_umd_ops_complete(&st->ops, cand_mode);
        st->umd_abi_mode = ready ? cand_mode : DIJUN_NPU_ABI_NONE;
        return ready;
    }

    const char *env_wrap = getenv("DIJUN_NPU_WRAPPER_SO");
    const char *env_rt = getenv("DIJUN_NPU_RUNTIME_SO");
    int allow_dl = 0;
#if defined(__ANDROID__)
    allow_dl = 1;
#endif
    if ((env_wrap && env_wrap[0]) || (env_rt && env_rt[0])) {
        allow_dl = 1;
    }
    if (!allow_dl) {
        st->umd_abi_mode = DIJUN_NPU_ABI_NONE;
        return 0;
    }

    const char *nbg_paths[] = {
        "/vendor/lib64/libNBGlinker.so",
        "/mnt/vendor/npu_runtime/vendor/lib64/libNBGlinker.so",
        "/data/dijun-ext/npu_runtime/vendor/lib64/libNBGlinker.so",
        "libNBGlinker.so",
        NULL
    };
    const char *wrap_paths[] = {
        (env_wrap && env_wrap[0]) ? env_wrap : "/vendor/lib64/libNPURuntime_wrapper.so",
        "/vendor/lib64/libNPURuntime_wrapper.so",
        "/mnt/vendor/npu_runtime/vendor/lib64/libNPURuntime_wrapper.so",
        "/data/dijun-ext/npu_runtime/vendor/lib64/libNPURuntime_wrapper.so",
        "libNPURuntime_wrapper.so",
        NULL
    };
    const char *rt_paths[] = {
        (env_rt && env_rt[0]) ? env_rt : "/vendor/lib64/libNPURuntime.so",
        "/vendor/lib64/libNPURuntime.so",
        "/mnt/vendor/npu_runtime/vendor/lib64/libNPURuntime.so",
        "/data/dijun-ext/npu_runtime/vendor/lib64/libNPURuntime.so",
        "libNPURuntime.so",
        NULL
    };
    const char *mz_paths[] = {
        "/vendor/lib64/libmodel_zoo.so",
        "/mnt/vendor/npu_runtime/vendor/lib64/libmodel_zoo.so",
        "/data/dijun-ext/npu_runtime/vendor/lib64/libmodel_zoo.so",
        "libmodel_zoo.so",
        NULL
    };

    if (!st->dl_nbg) {
        for (size_t i = 0; nbg_paths[i]; i++) {
            st->dl_nbg = dlopen(nbg_paths[i], RTLD_NOW | RTLD_GLOBAL);
            if (st->dl_nbg) break;
        }
    }
    if (!st->dl_wrapper) {
        for (size_t i = 0; wrap_paths[i]; i++) {
            st->dl_wrapper = dlopen(wrap_paths[i], RTLD_NOW | RTLD_GLOBAL);
            if (st->dl_wrapper) break;
        }
    }
    if (!st->dl_runtime) {
        for (size_t i = 0; rt_paths[i]; i++) {
            st->dl_runtime = dlopen(rt_paths[i], RTLD_NOW | RTLD_GLOBAL);
            if (st->dl_runtime) break;
        }
    }
    if (!st->dl_mz) {
        for (size_t i = 0; mz_paths[i]; i++) {
            st->dl_mz = dlopen(mz_paths[i], RTLD_NOW | RTLD_LOCAL);
            if (st->dl_mz) break;
        }
    }

    fn_umd_net_prepare_t rt_net_prepare = NULL;
    fn_umd_dev_get_tsens_t rt_dev_tsens = NULL;
    fn_umd_dev_sync_t rt_dev_sync = NULL;
    fn_umd_task_set_freq_t rt_task_freq = NULL;
    if (st->dl_runtime) {
        rt_dev_tsens = (fn_umd_dev_get_tsens_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Device8GetTsensERi");
        rt_dev_sync = (fn_umd_dev_sync_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Device11SynchronizeEv");
        rt_net_prepare = (fn_umd_net_prepare_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network7PrepareEv");
        rt_task_freq = (fn_umd_task_set_freq_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd4Task11SetWorkFreqEjj");
    }

    int wrapper_bound = 0;
    if (st->dl_wrapper) {
        struct dijun_npu_hw_ops wops = st->ops;
        npu_clear_umd_fn_ptrs(&wops);
        wops.dev_get = (fn_umd_dev_get_t)dlsym(st->dl_wrapper, "Device_Get");
        wops.dev_release = (fn_umd_dev_release_t)dlsym(st->dl_wrapper, "Release");
        wops.dev_set_power_mode = (fn_umd_dev_set_pwr_t)dlsym(st->dl_wrapper, "Device_SetPowerMode");
        wops.dev_get_tsens = rt_dev_tsens;
        wops.dev_sync = rt_dev_sync;

        wops.mem_map = (fn_umd_mem_map_t)dlsym(st->dl_wrapper, "Memory_Map");
        wops.mem_unmap = (fn_umd_mem_unmap_t)dlsym(st->dl_wrapper, "Memory_UnMap");
        wops.mem_cache_start = (fn_umd_mem_cache_t)dlsym(st->dl_wrapper, "Memory_CacheStart");
        wops.mem_cache_end = (fn_umd_mem_cache_t)dlsym(st->dl_wrapper, "Memory_CacheEnd");

        wops.net_create = (fn_umd_net_create_t)dlsym(st->dl_wrapper, "Network_Create");
        wops.net_destroy = (fn_umd_net_destroy_t)dlsym(st->dl_wrapper, "Network_Destroy");
        wops.net_get_in_cnt = (fn_umd_net_cnt_t)dlsym(st->dl_wrapper, "Network_GetInputCount");
        wops.net_get_out_cnt = (fn_umd_net_cnt_t)dlsym(st->dl_wrapper, "Network_GetOutputCount");
        wops.net_set_input = (fn_umd_net_set_io_t)dlsym(st->dl_wrapper, "Network_SetInput");
        wops.net_set_output = (fn_umd_net_set_io_t)dlsym(st->dl_wrapper, "Network_SetOutput");
        wops.net_prepare = (fn_umd_net_prepare_t)dlsym(st->dl_wrapper, "Network_Prepare");
        if (!wops.net_prepare) {
            wops.net_prepare = (fn_umd_net_prepare_t)dlsym(
                st->dl_wrapper, "_ZN3npu3umd7Network7PrepareEv");
        }
        if (!wops.net_prepare) {
            wops.net_prepare = rt_net_prepare;
        }

        wops.c_task_create = (fn_umd_c_task_create_t)dlsym(st->dl_wrapper, "Task_Create");
        wops.task_destroy = (fn_umd_task_destroy_t)dlsym(st->dl_wrapper, "Task_Destroy");
        wops.task_set_work_freq = (fn_umd_task_set_freq_t)dlsym(st->dl_wrapper, "Task_SetWorkFreq");
        if (!wops.task_set_work_freq) wops.task_set_work_freq = rt_task_freq;

        wops.stream_create = (fn_umd_stream_create_t)dlsym(st->dl_wrapper, "Stream_Create");
        wops.stream_destroy = (fn_umd_stream_destroy_t)dlsym(st->dl_wrapper, "Stream_Destroy");
        wops.stream_launch = (fn_umd_stream_launch_t)dlsym(st->dl_wrapper, "LaunchTask");
        wops.stream_sync = (fn_umd_stream_sync_t)dlsym(st->dl_wrapper, "Stream_Synchronize");

        if (npu_umd_ops_complete(&wops, DIJUN_NPU_ABI_WRAPPER_C)) {
            st->ops = wops;
            wrapper_bound = 1;
            st->umd_abi_mode = DIJUN_NPU_ABI_WRAPPER_C;
        }
    }

    /* Full C++ fallback from libNPURuntime.so only if complete symbol set resolves */
    if (!wrapper_bound && st->dl_runtime) {
        struct dijun_npu_hw_ops cops = st->ops;
        npu_clear_umd_fn_ptrs(&cops);
        cops.dev_get = (fn_umd_dev_get_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Device3GetEPPS1_jPNS0_12DeviceConfigE");
        cops.dev_release = (fn_umd_dev_release_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Device7ReleaseEPS1_");
        cops.dev_set_power_mode = (fn_umd_dev_set_pwr_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Device12SetPowerModeENS0_10power_modeE");
        cops.dev_get_tsens = rt_dev_tsens;
        cops.dev_sync = rt_dev_sync;

        cops.mem_map = (fn_umd_mem_map_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Memory3MapEPNS0_6DeviceEiPvmjPPS1_");
        cops.mem_unmap = (fn_umd_mem_unmap_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Memory5UnMapEPS1_");
        cops.mem_cache_start = (fn_umd_mem_cache_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Memory10CacheStartEv");
        cops.mem_cache_end = (fn_umd_mem_cache_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Memory8CacheEndEv");

        cops.net_create = (fn_umd_net_create_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network6CreateEPNS0_6DeviceEPvjPNS0_14network_configEPPS1_");
        cops.net_destroy = (fn_umd_net_destroy_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network7DestroyEPS1_");
        cops.net_get_in_cnt = (fn_umd_net_cnt_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network13GetInputCountEv");
        cops.net_get_out_cnt = (fn_umd_net_cnt_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network14GetOutputCountEv");
        cops.net_set_input = (fn_umd_net_set_io_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network8SetInputEjPNS0_6MemoryEjj");
        cops.net_set_output = (fn_umd_net_set_io_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd7Network9SetOutputEjPNS0_6MemoryEjj");
        cops.net_prepare = rt_net_prepare;

        cops.task_create = (fn_umd_task_create_t)dlsym(
            st->dl_runtime,
            "_ZN3npu3umd4Task6CreateERNSt3__16vectorIPNS0_7NetworkENS2_9allocatorIS5_EEEEPPS1_");
        cops.task_destroy = (fn_umd_task_destroy_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd4Task7DestroyEPS1_");
        cops.task_set_work_freq = rt_task_freq;

        cops.stream_create = (fn_umd_stream_create_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Stream6CreateEPNS0_6DeviceEPPS1_PNS0_12StreamConfigE");
        cops.stream_destroy = (fn_umd_stream_destroy_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Stream7DestroyEPS1_");
        cops.stream_launch = (fn_umd_stream_launch_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Stream10LaunchTaskEPNS0_4TaskEPNS0_15PatchTaskConfigE");
        cops.stream_sync = (fn_umd_stream_sync_t)dlsym(
            st->dl_runtime, "_ZN3npu3umd6Stream11SynchronizeEv");

        if (npu_umd_ops_complete(&cops, DIJUN_NPU_ABI_CPP_FALLBACK)) {
            st->ops = cops;
            st->umd_abi_mode = DIJUN_NPU_ABI_CPP_FALLBACK;
        }
    }

    if (st->dl_nbg) {
        st->ops.nbg_init = (fn_nbg_linker_init_t)dlsym(st->dl_nbg, "nbg_linker_init");
        st->ops.nbg_destroy = (fn_nbg_linker_destroy_t)dlsym(st->dl_nbg, "nbg_linker_destroy");
    }
    if (st->dl_mz) {
        st->ops.mz_init = (fn_model_zoo_init_t)dlsym(st->dl_mz, "model_zoo_init");
        st->ops.mz_deinit = (fn_model_zoo_deinit_t)dlsym(st->dl_mz, "model_zoo_deinit");
    }

    int ready = npu_umd_ops_complete(&st->ops, st->umd_abi_mode);
    if (!ready) {
        npu_clear_umd_fn_ptrs(&st->ops);
        st->umd_abi_mode = DIJUN_NPU_ABI_NONE;
    }
    return ready;
}

static int npu_check_ko_modules(const struct dijun_npu_hw_ops *ops, uint32_t dev_mask)
{
    if (dev_mask & DIJUN_NPU_DEV_HPC_CDEV) return 1;
    const char *mpath = (ops && ops->proc_modules_path) ? ops->proc_modules_path : "/proc/modules";
    int fd = npu_open_reg_nofollow_ro(mpath, 0);
    if (fd < 0) return 0;

    /* Live dijun kernel carries ~197 modules (~11 KiB > 8 KiB); read bounded up to 128 KiB */
    const size_t max_bytes = 128u * 1024u;
    char *buf = (char *)malloc(max_bytes + 1u);
    if (!buf) {
        close(fd);
        return 0;
    }
    size_t pos = 0u;
    while (pos < max_bytes) {
        ssize_t n = read(fd, buf + pos, max_bytes - pos);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        pos += (size_t)n;
    }
    close(fd);
    if (pos == 0u) {
        free(buf);
        return 0;
    }
    buf[pos] = '\0';
    int has_ocm = (strstr(buf, "ocm ") != NULL || strstr(buf, "xring_ocm") != NULL);
    int has_hpc = (strstr(buf, "xring_hpc") != NULL || strstr(buf, "hpc_cdev") != NULL);
    free(buf);
    return (has_ocm && has_hpc) ? 1 : 0;
}

static int npu_read_file_bytes(const char *path, uint8_t **out_buf, uint32_t *out_len)
{
    if (!path || !out_buf || !out_len) return -EINVAL;
    int fd = npu_open_reg_nofollow_ro(path, 0);
    if (fd < 0) return fd;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > (64 * 1024 * 1024)) {
        close(fd);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t pos = 0u;
    while (pos < sz) {
        ssize_t r = read(fd, buf + pos, sz - pos);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            close(fd);
            return e;
        }
        if (r == 0) break;
        pos += (size_t)r;
    }
    close(fd);
    if (pos != sz) {
        free(buf);
        return -EIO;
    }
    *out_buf = buf;
    *out_len = (uint32_t)sz;
    return 0;
}

static int npu_read_fd_bytes(int fd, uint8_t **out_buf, uint32_t *out_len)
{
    if (fd < 0 || !out_buf || !out_len) return -EINVAL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > (64 * 1024 * 1024)) {
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return -ENOMEM;
    size_t pos = 0u;
    while (pos < sz) {
        ssize_t r = pread(fd, buf + pos, sz - pos, (off_t)pos);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            return e;
        }
        if (r == 0) break;
        pos += (size_t)r;
    }
    if (pos != sz) {
        free(buf);
        return -EIO;
    }
    *out_buf = buf;
    *out_len = (uint32_t)sz;
    return 0;
}

static int npu_canary_create_test_fd(const struct dijun_npu_hw_ops *ops, size_t bytes)
{
    if (bytes == 0u) return -1;
    if (ops && ops->canary_alloc_dmabuf_fd) {
        return ops->canary_alloc_dmabuf_fd(bytes);
    }

    size_t alloc_len = (bytes + 4095u) & ~(size_t)4095u;
    if (alloc_len < 4096u) alloc_len = 4096u;

    /* Primary path (W45 R2 Bug #1 fix): allocate genuine kernel DMA-BUF via
     * /dev/dma_heap/system + DMA_HEAP_IOCTL_ALLOC (0xc0184800). */
    int heap_fd = npu_sys_open(ops, DIJUN_DMA_HEAP_SYSTEM_PATH, O_RDONLY | O_CLOEXEC);
    if (heap_fd >= 0) {
        struct dijun_dma_heap_allocation_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len = (uint64_t)alloc_len;
        alloc.fd = 0u;
        alloc.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
        alloc.heap_flags = 0u;

        int irc = npu_sys_ioctl(ops, heap_fd, DIJUN_DMA_HEAP_IOCTL_ALLOC, &alloc);
        (void)npu_sys_close(ops, heap_fd);
        if (irc == 0 && (int)alloc.fd >= 0) {
            return (int)alloc.fd;
        }
        return -1;
    }

    /* Fallback to memfd_create ONLY when non-root host unit test cannot access /dev/dma_heap/system */
    int open_err = npu_last_open_errno(heap_fd);
    if (geteuid() != 0 && (open_err == ENOENT || open_err == EACCES || open_err == EPERM)) {
        int fd = -1;
#ifdef SYS_memfd_create
        fd = (int)syscall((long)SYS_memfd_create, (long)(uintptr_t)"dijun_npu_canary",
                          (long)1L /* MFD_CLOEXEC */);
#endif
        if (fd < 0) return -1;
        if (ftruncate(fd, (off_t)alloc_len) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    return -1;
}

struct npu_canary_result {
    uint32_t net_ok;
    uint32_t mem_map_passed_mask;
    uint32_t mem_map_selected_flags;
    int32_t  last_err;
};

/* Sub-fork inside canary child to test one Memory_Map flag safely against SIGABRT/SIGSEGV */
static int npu_canary_probe_one_flag(const struct dijun_npu_hw_ops *ops, void *dev,
                                     int test_fd, uint32_t flag)
{
    pid_t cpid = fork();
    if (cpid < 0) return 0;
    if (cpid == 0) {
        struct rlimit rl_zero = { 0, 0 };
        (void)setrlimit(RLIMIT_CORE, &rl_zero);
        if (ops->canary_flag_hook) {
            ops->canary_flag_hook(flag);
        }
        void *mem = NULL;
        int ok = 0;
        if (ops->mem_map && ops->mem_unmap &&
            ops->mem_map(dev, test_fd, NULL, 4096u, flag, &mem) == 0 && mem != NULL) {
            int urc = ops->mem_unmap(mem);
            if (urc == 0) {
                ok = 1;
            } else {
                fprintf(stderr, "dijun_npu_bridge: canary mem_unmap failed flag=0x%x rc=%d\n",
                        flag, urc);
            }
        }
        (void)syscall((long)SYS_exit_group, (long)(ok ? 0 : 1));
        _exit(ok ? 0 : 1);
    }

    uint64_t dl = npu_now_us() + 1000000ull; /* 1000 ms per flag ceiling */
    int wst = 0;
    int reaped = 0;
    while (npu_now_us() < dl) {
        pid_t w = waitpid(cpid, &wst, WNOHANG);
        if (w == cpid) {
            reaped = 1;
            break;
        }
        if (w < 0 && errno != EINTR) break;
        npu_sleep_us(2000u);
    }
    if (!reaped) {
        (void)kill(cpid, SIGKILL);
        while (waitpid(cpid, &wst, 0) < 0 && errno == EINTR) {}
        return 0;
    }
    return (WIFEXITED(wst) && WEXITSTATUS(wst) == 0) ? 1 : 0;
}

/* Stage 4: fork()-isolated 5000 ms timeout canary for:
 *   (a) Device_Get + Network_Create on aiawb_lum.nb
 *   (b) Per-flag isolated Memory_Map sweep over {0x1, 0x2, 0x3, 0x7}
 * Any C++ SIGABRT / SIGSEGV inside child keeps parent alive and fail-closed. */
static int npu_run_fork_canary(const struct dijun_npu_hw_ops *ops, const char *npu_root,
                               struct npu_canary_result *out_res,
                               char *fail_reason, size_t reason_cap)
{
    memset(out_res, 0, sizeof(*out_res));

    char lum_path[384];
    char lum_rel[128];
    snprintf(lum_rel, sizeof(lum_rel), "%s/aiawb_lum.nb", DIJUN_NPU_AIAWB_MODEL_DIR);
    if (npu_join_root_rel((npu_root && npu_root[0]) ? npu_root : DIJUN_NPU_ETC_ROOT,
                          lum_rel, lum_path, sizeof(lum_path)) != 0) {
        snprintf(fail_reason, reason_cap, "canary_lum_path_too_long");
        return 0;
    }

    uint8_t *nbg = NULL;
    uint32_t nbg_sz = 0u;
    int rrc = npu_read_file_bytes(lum_path, &nbg, &nbg_sz);
    if (rrc != 0 || !nbg) {
        snprintf(fail_reason, reason_cap, "canary_read_lum_err:%d", rrc);
        return 0;
    }

    int res_pipe[2] = { -1, -1 };
    if (pipe2(res_pipe, O_CLOEXEC) != 0) {
        free(nbg);
        snprintf(fail_reason, reason_cap, "canary_pipe_err:%d", errno);
        return 0;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(res_pipe[0]);
        close(res_pipe[1]);
        free(nbg);
        snprintf(fail_reason, reason_cap, "canary_fork_err:%d", e);
        return 0;
    }

    if (pid == 0) {
        close(res_pipe[0]);
        struct rlimit rl_zero = { 0, 0 };
        (void)setrlimit(RLIMIT_CORE, &rl_zero);
        if (ops->canary_child_hook) {
            ops->canary_child_hook();
        }

        struct npu_canary_result cres;
        memset(&cres, 0, sizeof(cres));

        void *dev = NULL;
        uint8_t dev_cfg[128];
        uint8_t net_cfg[512];
        memset(dev_cfg, 0, sizeof(dev_cfg));
        memset(net_cfg, 0, sizeof(net_cfg));

        /* R3 Bug #3 fix: nbg_linker_init(&hw_cfg, ...) is managed internally by Device_Get. */
        if (ops->dev_get && ops->dev_get(&dev, 0u, dev_cfg) == 0 && dev != NULL) {
            void *net = NULL;
            if (ops->net_create &&
                ops->net_create(dev, nbg, nbg_sz, net_cfg, &net) == 0 && net != NULL) {
                uint32_t icnt = ops->net_get_in_cnt ? ops->net_get_in_cnt(net) : 0u;
                uint32_t ocnt = ops->net_get_out_cnt ? ops->net_get_out_cnt(net) : 0u;
                if (icnt >= 1u && icnt <= DIJUN_NPU_MAX_IN_TENSORS &&
                    ocnt >= 1u && ocnt <= DIJUN_NPU_MAX_OUT_TENSORS) {
                    cres.net_ok = 1u;
                }
                if (ops->net_destroy) {
                    int drc = ops->net_destroy(net);
                    if (drc != 0) {
                        cres.net_ok = 0u;
                        cres.last_err = npu_normalize_umd_err(drc, -EIO);
                        fprintf(stderr, "dijun_npu_bridge: canary net_destroy failed rc=%d\n", drc);
                    }
                }
            }

            /* Probe Memory_Map flags {0x1, 0x2, 0x3, 0x7} in isolated sub-forks */
            int test_fd = npu_canary_create_test_fd(ops, 4096u);
            if (test_fd >= 0) {
                static const uint32_t cands[4] = { 0x1u, 0x2u, 0x3u, 0x7u };
                for (uint32_t i = 0; i < 4u; i++) {
                    if (npu_canary_probe_one_flag(ops, dev, test_fd, cands[i])) {
                        cres.mem_map_passed_mask |= (1u << i);
                    }
                }
                close(test_fd);

                /* Prefer 0x7 (NPU+MCU+CPU) > 0x3 > 0x2 > 0x1 */
                if (cres.mem_map_passed_mask & (1u << 3)) {
                    cres.mem_map_selected_flags = 0x7u;
                } else if (cres.mem_map_passed_mask & (1u << 2)) {
                    cres.mem_map_selected_flags = 0x3u;
                } else if (cres.mem_map_passed_mask & (1u << 1)) {
                    cres.mem_map_selected_flags = 0x2u;
                } else if (cres.mem_map_passed_mask & (1u << 0)) {
                    cres.mem_map_selected_flags = 0x1u;
                }
            } else {
                cres.last_err = -ENOMEM;
            }

            /* R3 Bug #3 fix: nbg_linker_destroy() is managed internally by Device_Release. */
            if (ops->dev_release) {
                int rrc = ops->dev_release(dev);
                if (rrc != 0) {
                    cres.net_ok = 0u;
                    cres.last_err = npu_normalize_umd_err(rrc, -EIO);
                    fprintf(stderr, "dijun_npu_bridge: canary dev_release failed rc=%d\n", rrc);
                }
            }
        }

        ssize_t wr = write(res_pipe[1], &cres, sizeof(cres));
        (void)wr;
        close(res_pipe[1]);

        int child_ok = (cres.net_ok == 1u && cres.mem_map_selected_flags != 0u) ? 1 : 0;
        (void)syscall((long)SYS_exit_group, (long)(child_ok ? 0 : 2));
        _exit(child_ok ? 0 : 2);
    }

    close(res_pipe[1]);
    free(nbg);

    uint64_t deadline = npu_now_us() + 5000000ull; /* 5000 ms hard ceiling */
    int wstatus = 0;
    int reaped = 0;
    while (npu_now_us() < deadline) {
        pid_t w = waitpid(pid, &wstatus, WNOHANG);
        if (w == pid) {
            reaped = 1;
            break;
        }
        if (w < 0 && errno != EINTR) break;
        npu_sleep_us(5000u);
    }
    if (!reaped) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
        close(res_pipe[0]);
        snprintf(fail_reason, reason_cap, "canary_timeout_5000ms");
        return 0;
    }

    struct npu_canary_result got;
    memset(&got, 0, sizeof(got));
    ssize_t rn = read(res_pipe[0], &got, sizeof(got));
    close(res_pipe[0]);
    if (rn == (ssize_t)sizeof(got)) {
        *out_res = got;
    }

    if (WIFSIGNALED(wstatus)) {
        snprintf(fail_reason, reason_cap, "canary_signaled_sig:%d", WTERMSIG(wstatus));
        return 0;
    }
    if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        if (out_res->net_ok && out_res->mem_map_selected_flags == 0u) {
            snprintf(fail_reason, reason_cap, "canary_mem_map_flags_none_valid:mask=0x%x",
                     out_res->mem_map_passed_mask);
        } else {
            snprintf(fail_reason, reason_cap, "canary_exit_code:%d",
                     WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1);
        }
        return 0;
    }
    return 1;
}

static uint32_t npu_count_active_slots_Locked(const struct dijun_npu_state *st)
{
    uint32_t cnt = 0u;
    for (size_t i = 0; i < DIJUN_NPU_MAX_SLOTS; i++) {
        if (st->slots[i].in_use) cnt++;
    }
    return cnt;
}

/* Vote /dev/npu_freq_qos_min in 4-byte uint32 Hz (verified from npu_freq_qos.ko:0x364
 * and libNPURuntime.so:0x1139c: write(fd, &freq_hz, 4)). mhz == 0 releases vote & closes fd. */
static int npu_vote_freq_Locked(struct dijun_npu_state *st, uint32_t req_mhz)
{
    uint32_t snap = dijun_npu_snap_opp_mhz(req_mhz);
    if (snap == 0u) {
        if (st->freq_qos_fd >= 0) {
            uint32_t zero_hz = 0u;
            (void)npu_sys_write(&st->ops, st->freq_qos_fd, &zero_hz, sizeof(zero_hz));
            npu_sys_close(&st->ops, st->freq_qos_fd);
            st->freq_qos_fd = -1;
        }
        st->current_freq_mhz = 0u;
        return 0;
    }

    if (st->freq_qos_fd < 0) {
        int fd = npu_sys_open(&st->ops, "/dev/npu_freq_qos_min", O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            return -npu_last_open_errno(fd);
        }
        st->freq_qos_fd = fd;
    }

    uint32_t hz = snap * 1000000u;
    ssize_t wr = npu_sys_write(&st->ops, st->freq_qos_fd, &hz, sizeof(hz));
    if (wr != (ssize_t)sizeof(hz)) {
        if (errno == EBADF || errno == ENODEV || errno == EPIPE) {
            npu_sys_close(&st->ops, st->freq_qos_fd);
            st->freq_qos_fd = -1;
            st->current_freq_mhz = 0u;
        }
        return -EIO;
    }
    st->current_freq_mhz = snap;
    return 0;
}

static int npu_acquire_hpc_fd_Locked(struct dijun_npu_state *st)
{
    if (st->hpc_fd < 0) {
        /* b000041 Track T4: Align with stock OS4.0.5.0 libNPURuntime.so (0xf734: mov w1, wzr -> O_RDONLY),
         * kernel hpc_cdev.c (ioctl-only fops, zero FMODE_WRITE check), and ueventd 0444 system:system. */
        st->hpc_fd = npu_sys_open(&st->ops, "/dev/hpc-cdev", O_RDONLY | O_CLOEXEC);
        if (st->hpc_fd < 0) {
            return -ENODEV;
        }
    }
    int bstat = npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS, NULL);
    if (bstat <= 0) {
        (void)npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_BOOT, NULL);
        bstat = npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS, NULL);
    }
    return (bstat >= 1) ? 0 : -EIO;
}

static int npu_release_idle_hpc_Locked(struct dijun_npu_state *st)
{
    if (npu_count_active_slots_Locked(st) != 0u || st->active_infers != 0u) {
        return 0;
    }
    /* Always release /dev/npu_freq_qos_min vote first */
    int freq_rel_rc = npu_vote_freq_Locked(st, 0u);
    if (freq_rel_rc != 0) {
        st->freq_vote_fail_count++;
        fprintf(stderr, "dijun_npu_bridge: idle release freq vote failed rc=%d\n", freq_rel_rc);
    }
    st->requested_freq_mhz = 0u;
    st->freq_idle_since_us = 0u;

    int rel_err = 0;
    int stream_rel_ok = 0;
    int dev_rel_ok = 0;
    if (st->umd_stream && st->ops.stream_destroy) {
        int sd_rc = st->ops.stream_destroy(st->umd_stream);
        st->umd_stream = NULL;
        if (sd_rc != 0) {
            rel_err = npu_normalize_umd_err(sd_rc, -EIO);
            st->umd_stream_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: idle stream_destroy failed rc=%d (stream marked faulted)\n",
                    sd_rc);
        } else {
            stream_rel_ok = 1;
        }
    }
    if (st->umd_dev && st->ops.dev_release) {
        int dr_rc = st->ops.dev_release(st->umd_dev);
        st->umd_dev = NULL;
        if (dr_rc != 0) {
            if (rel_err == 0) rel_err = npu_normalize_umd_err(dr_rc, -EIO);
            st->umd_dev_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: idle dev_release failed rc=%d (device marked faulted)\n",
                    dr_rc);
        } else {
            dev_rel_ok = 1;
        }
    }
    /* Release /dev/hpc-cdev when zero models are active so xring-hpc.ko drops
     * npu_sys_pm_wksrc wakelock cleanly during idle / standby! */
    if (st->hpc_fd >= 0) {
        int crc = npu_sys_close(&st->ops, st->hpc_fd);
        st->hpc_fd = -1;
        if (crc != 0) {
            fprintf(stderr, "dijun_npu_bridge: idle close(/dev/hpc-cdev) failed rc=%d\n", crc);
        }
    }
    if (rel_err == 0) {
        if (dev_rel_ok) {
            /* Actual clean dev_release + power-down completed; clear prior fault flags
             * for fresh rebuild. A no-op idle cleanup (no active dev_release) must NOT
             * clear a persisted umd_dev_faulted latch. */
            st->umd_dev_faulted = 0;
            if (st->umd_stream == NULL) {
                st->umd_stream_faulted = 0;
            }
        } else if (stream_rel_ok && !st->umd_dev_faulted) {
            /* Actual clean stream_destroy completed with no persisted device fault. */
            st->umd_stream_faulted = 0;
        }
    }
    st->idle_since_us = 0u;
    return rel_err;
}

/* Enforce 1000 ms idle grace period:
 *   - If no inference for >= grace_ms: release /dev/npu_freq_qos_min -> 0 MHz.
 *   - If active_slots == 0 && active_infers == 0 for >= grace_ms: release /dev/hpc-cdev.
 * Returns next poll timeout in ms (-1 if completely idle and nothing armed). */
static int npu_check_idle_grace_Locked(struct dijun_npu_state *st, uint64_t now_us)
{
    uint64_t grace_us = (uint64_t)npu_effective_idle_grace_ms(&st->ops) * 1000ull;
    int next_ms = -1;

    if (st->freq_idle_since_us != 0u && st->active_infers == 0u &&
        (st->freq_qos_fd >= 0 || st->current_freq_mhz != 0u)) {
        uint64_t elapsed = (now_us >= st->freq_idle_since_us) ? (now_us - st->freq_idle_since_us) : 0u;
        if (elapsed >= grace_us) {
            int frc = npu_vote_freq_Locked(st, 0u);
            if (frc != 0) {
                st->freq_vote_fail_count++;
                fprintf(stderr, "dijun_npu_bridge: grace-expiry freq release failed rc=%d\n", frc);
            }
            st->freq_idle_since_us = 0u;
        } else {
            uint64_t rem_ms = (grace_us - elapsed + 999ull) / 1000ull;
            if (rem_ms == 0u) rem_ms = 1u;
            if (rem_ms > (uint64_t)INT_MAX) rem_ms = (uint64_t)INT_MAX;
            next_ms = (int)rem_ms;
        }
    }

    if (st->idle_since_us != 0u && npu_count_active_slots_Locked(st) == 0u &&
        st->active_infers == 0u) {
        uint64_t elapsed = (now_us >= st->idle_since_us) ? (now_us - st->idle_since_us) : 0u;
        if (elapsed >= grace_us) {
            npu_release_idle_hpc_Locked(st);
        } else {
            uint64_t rem_ms = (grace_us - elapsed + 999ull) / 1000ull;
            if (rem_ms == 0u) rem_ms = 1u;
            if (rem_ms > (uint64_t)INT_MAX) rem_ms = (uint64_t)INT_MAX;
            if (next_ms < 0 || (int)rem_ms < next_ms) next_ms = (int)rem_ms;
        }
    }
    return next_ms;
}

static void npu_persist_aiawb_gate_marker(uint32_t allow_val)
{
    const char *env_p = getenv("DIJUN_NPU_GATE_STATE_PATH");
    const char *path = (env_p && env_p[0]) ? env_p : "/data/vendor/dijun/npu_aiawb_gate.state";
    char leaf[256];
    int dirfd = npu_open_parent_dir_opath(path, 1, leaf, sizeof(leaf));
    if (dirfd < 0) return;

    unsigned int seq = atomic_fetch_add_explicit(&g_npu_gate_tmp_seq, 1u, memory_order_relaxed);
    char tmp_leaf[256];
    int tn = snprintf(tmp_leaf, sizeof(tmp_leaf), ".%s.tmp.%d.%u", leaf, (int)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_leaf)) {
        close(dirfd);
        return;
    }
    (void)unlinkat(dirfd, tmp_leaf, 0);
    int fd = openat(dirfd, tmp_leaf,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                    0644);
    if (fd < 0) {
        close(dirfd);
        return;
    }
    const char *line = allow_val ? "1\n" : "0\n";
    ssize_t wr = default_sys_write(fd, line, 2u);
    close(fd);
    if (wr == 2) {
        if (renameat(dirfd, tmp_leaf, dirfd, leaf) != 0) {
            (void)unlinkat(dirfd, tmp_leaf, 0);
        }
    } else {
        (void)unlinkat(dirfd, tmp_leaf, 0);
    }
    close(dirfd);
}

/* Hardened RCamControlSettings.txt rewriter (replaces unhardened header inline inside bridge):
 *   - O_PATH ancestor traversal (0771/0711 safe) + fstatat pre-check + O_NOFOLLOW|O_NONBLOCK + S_ISREG
 *   - Rejects FIFOs (no g_npu.lock hang), symlinks (no arbitrary overwrite), and embedded NUL
 *   - Dynamic output buffer growth (no overflow on repeated enabaleAIAwb= lines)
 *   - Atomic O_CREAT|O_EXCL temp file + renameat without mutating global umask() */
static int npu_write_gated_rcam_settings_safe(const char *src_path,
                                              const char *dst_path,
                                              int allow_aiawb)
{
    if (!src_path || !dst_path) return -EINVAL;
    int sfd = npu_open_reg_nofollow_ro(src_path, 0);
    if (sfd < 0) return sfd;

    struct stat st;
    if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > (2 * 1024 * 1024)) {
        close(sfd);
        return -EINVAL;
    }
    size_t slen = (size_t)st.st_size;
    char *in_buf = (char *)malloc(slen + 1u);
    if (!in_buf) {
        close(sfd);
        return -ENOMEM;
    }
    size_t got = 0u;
    while (got < slen) {
        ssize_t n = read(sfd, in_buf + got, slen - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(in_buf);
            close(sfd);
            return e;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(sfd);
    if (got == 0u || memchr(in_buf, '\0', got) != NULL) {
        free(in_buf);
        return -EINVAL;
    }
    in_buf[got] = '\0';

    size_t out_cap = got + 256u;
    char *out_buf = (char *)malloc(out_cap);
    if (!out_buf) {
        free(in_buf);
        return -ENOMEM;
    }
    size_t opos = 0u;
    int replaced = 0;
    const char *p = in_buf;
    const char *end = in_buf + got;
    const char *repl_str = allow_aiawb ? "enabaleAIAwb=1\n" : "enabaleAIAwb=0\n";
    const size_t repl_len = 15u;
    while (p < end) {
        const char *eol = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t l_len = eol ? (size_t)(eol - p + 1) : (size_t)(end - p);
        const char *trim = p;
        while (trim < p + l_len && (*trim == ' ' || *trim == '\t')) trim++;
        int is_key = ((size_t)(p + l_len - trim) >= 13u &&
                      strncmp(trim, "enabaleAIAwb=", 13) == 0);
        size_t add_len = is_key ? repl_len : l_len;
        if (add_len > out_cap - opos) {
            size_t new_cap = out_cap * 2u;
            if (new_cap < opos + add_len + 64u) new_cap = opos + add_len + 64u;
            if (new_cap > (8u * 1024u * 1024u)) {
                free(out_buf);
                free(in_buf);
                return -EFBIG;
            }
            char *nb = (char *)realloc(out_buf, new_cap);
            if (!nb) {
                free(out_buf);
                free(in_buf);
                return -ENOMEM;
            }
            out_buf = nb;
            out_cap = new_cap;
        }
        if (is_key) {
            memcpy(out_buf + opos, repl_str, repl_len);
            opos += repl_len;
            replaced = 1;
        } else {
            memcpy(out_buf + opos, p, l_len);
            opos += l_len;
        }
        p += l_len;
    }
    if (!replaced) {
        const char *app_str = allow_aiawb ? "\nenabaleAIAwb=1\n" : "\nenabaleAIAwb=0\n";
        const size_t app_len = 16u;
        if (app_len > out_cap - opos) {
            char *nb = (char *)realloc(out_buf, opos + app_len);
            if (!nb) {
                free(out_buf);
                free(in_buf);
                return -ENOMEM;
            }
            out_buf = nb;
            out_cap = opos + app_len;
        }
        memcpy(out_buf + opos, app_str, app_len);
        opos += app_len;
    }
    free(in_buf);

    char leaf[256];
    int dirfd = npu_open_parent_dir_opath(dst_path, 0, leaf, sizeof(leaf));
    if (dirfd < 0) {
        free(out_buf);
        return dirfd;
    }
    struct stat dst_st;
    if (fstatat(dirfd, leaf, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            close(dirfd);
            free(out_buf);
            return -ELOOP;
        }
        if (!S_ISREG(dst_st.st_mode)) {
            close(dirfd);
            free(out_buf);
            return S_ISDIR(dst_st.st_mode) ? -EISDIR : -EINVAL;
        }
    } else if (errno != ENOENT) {
        int e = -errno;
        close(dirfd);
        free(out_buf);
        return e;
    }

    unsigned int seq = atomic_fetch_add_explicit(&g_npu_gate_tmp_seq, 1u, memory_order_relaxed);
    char tmp_leaf[256];
    int tn = snprintf(tmp_leaf, sizeof(tmp_leaf), ".%s.tmp.%d.%u", leaf, (int)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_leaf)) {
        close(dirfd);
        free(out_buf);
        return -ENAMETOOLONG;
    }
    (void)unlinkat(dirfd, tmp_leaf, 0);
    int dfd = openat(dirfd, tmp_leaf,
                     O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                     0644);
    if (dfd < 0) {
        int e = -errno;
        close(dirfd);
        free(out_buf);
        return e;
    }
    size_t wpos = 0u;
    int werr = 0;
    while (wpos < opos) {
        ssize_t w = default_sys_write(dfd, out_buf + wpos, opos - wpos);
        if (w <= 0) {
            werr = (w < 0) ? -errno : -EIO;
            break;
        }
        wpos += (size_t)w;
    }
    close(dfd);
    free(out_buf);
    if (werr == 0 && renameat(dirfd, tmp_leaf, dirfd, leaf) != 0) {
        werr = -errno;
    }
    if (werr != 0) {
        (void)unlinkat(dirfd, tmp_leaf, 0);
    }
    close(dirfd);
    return werr;
}

static int npu_ensure_umd_device_Locked(struct dijun_npu_state *st)
{
    st->idle_since_us = 0u;
    if (st->umd_dev_faulted) {
        if (st->umd_dev != NULL && npu_count_active_slots_Locked(st) == 0u &&
            st->active_infers == 0u) {
            npu_release_idle_hpc_Locked(st);
        }
        if (st->umd_dev_faulted) {
            fprintf(stderr,
                    "dijun_npu_bridge: refusing reuse of faulted UMD device context\n");
            return -EIO;
        }
    }
    if (st->umd_dev != NULL) return 0;
    if (!st->ops.dev_get || !st->ops.dev_release) return -ENOSYS;
    if (npu_acquire_hpc_fd_Locked(st) != 0) {
        /* Still allow mock/offline UMD session if kernel node absent in host tests */
    }
    uint8_t dev_cfg[128];
    memset(dev_cfg, 0, sizeof(dev_cfg));
    void *dev = NULL;
    int drc = st->ops.dev_get(&dev, 0u, dev_cfg);
    if (drc != 0 || !dev) {
        if (npu_count_active_slots_Locked(st) == 0u && st->active_infers == 0u) {
            npu_release_idle_hpc_Locked(st);
        }
        return npu_normalize_umd_err(drc, -EIO);
    }
    st->umd_dev = dev;
    return 0;
}

static int npu_ensure_umd_stream_Locked(struct dijun_npu_state *st, int *out_created)
{
    if (out_created) *out_created = 0;
    if (st->umd_dev_faulted || st->umd_stream_faulted) {
        fprintf(stderr,
                "dijun_npu_bridge: refusing reuse/recreate on faulted stream/device "
                "(dev_faulted=%d stream_faulted=%d)\n",
                st->umd_dev_faulted, st->umd_stream_faulted);
        return -EIO;
    }
    if (st->umd_stream != NULL) return 0;
    if (!st->umd_dev) return -ENODEV;
    if (!st->ops.stream_create || !st->ops.stream_destroy) return -ENOSYS;
    uint8_t scfg[128];
    memset(scfg, 0, sizeof(scfg));
    void *stream = NULL;
    int src = st->ops.stream_create(st->umd_dev, &stream, scfg);
    if (src != 0 || !stream) {
        return npu_normalize_umd_err(src, -EIO);
    }
    st->umd_stream = stream;
    st->umd_stream_generation++;
    if (out_created) *out_created = 1;
    return 0;
}

static void npu_fill_dynamic_probe_fields_Locked(const struct dijun_npu_state *st,
                                                 struct dijun_npu_probe_resp *resp)
{
    resp->active_models = npu_count_active_slots_Locked(st);
    resp->abi_version = DIJUN_NPU_PROTO_VER;
    resp->umd_abi_mode = st->umd_abi_mode;
    resp->mem_map_flags_selected = st->mem_map_flags;
    resp->mem_map_flags_passed_mask = st->mem_map_flags_passed_mask;
    resp->current_freq_mhz = st->current_freq_mhz;
    resp->max_freq_mhz = DIJUN_NPU_OPP_MAX_MHZ;
    resp->idle_grace_ms = npu_effective_idle_grace_ms(&st->ops);
    resp->hpc_wakelock_held = (st->hpc_fd >= 0) ? 1u : 0u;
    resp->max_in_tensors = DIJUN_NPU_MAX_IN_TENSORS;
    resp->max_out_tensors = DIJUN_NPU_MAX_OUT_TENSORS;
    resp->rpmsg_eio_guard_active = 1u;
}

static void npu_probe_Locked(struct dijun_npu_state *st, int force_reprobe,
                             struct dijun_npu_probe_resp *out)
{
    (void)npu_check_idle_grace_Locked(st, npu_now_us());
    if (st->probe_done && !force_reprobe) {
        npu_fill_dynamic_probe_fields_Locked(st, &st->cached_probe);
        *out = st->cached_probe;
        return;
    }

    struct dijun_npu_probe_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.hpc_boot_status = -1;
    resp.npu_temp_mc = -1;
    resp.hw_target_pid = DIJUN_NBG_HW_TARGET;

    /* ---- FIX 1: Open /dev/hpc-cdev (O_RDONLY matching 0444 DAC & libNPURuntime.so) and
     *      ioctl(HDEV_BOOT=0x5800) STRICTLY BEFORE /dev/hpc-rpmsg ---- */
    if (st->hpc_fd < 0) {
        int cfd = npu_sys_open(&st->ops, "/dev/hpc-cdev", O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) {
            st->hpc_fd = cfd;
        }
    }
    if (st->hpc_fd >= 0) {
        resp.dev_open_mask |= DIJUN_NPU_DEV_HPC_CDEV;

        int bstat = npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS, NULL);
        if (bstat <= 0) {
            (void)npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_BOOT, NULL);
            bstat = npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS, NULL);
        }
        resp.hpc_boot_status = bstat;

        struct dijun_hpc_tsens_info tinfo = { .sensor_id = 0, .temp = 0 };
        if (npu_sys_ioctl(&st->ops, st->hpc_fd, DIJUN_HPC_IOCTL_QUERY_TEMP, &tinfo) == 0) {
            resp.npu_temp_mc = tinfo.temp;
        }
    }

    /* Probe /dev/hpc-rpmsg ONLY AFTER boot >= 1, with 10ms x 15 bounded backoff
     * and single-open per-PID guard to avoid hpc_rpmsg.ko -EIO (-5). */
    if (resp.hpc_boot_status >= 1) {
        if (st->umd_dev != NULL && st->rpmsg_verified_live) {
            /* UMD session already holds /dev/hpc-rpmsg in this PID; never duplicate-open (-EIO). */
            resp.dev_open_mask |= DIJUN_NPU_DEV_HPC_RPMSG;
            resp.rpmsg_retry_count = 0u;
            resp.rpmsg_open_errno = 0u;
        } else {
            uint32_t max_retries = st->ops.rpmsg_retry_max ? st->ops.rpmsg_retry_max
                                                           : DIJUN_NPU_RPMSG_RETRY_MAX;
            uint32_t delay_us = st->ops.rpmsg_retry_delay_us ? st->ops.rpmsg_retry_delay_us
                                                             : DIJUN_NPU_RPMSG_RETRY_DELAY_US;
            int opened = 0;
            uint32_t attempt = 0u;
            int last_err = 0;
            for (attempt = 0u; attempt <= max_retries; attempt++) {
                int rfd = npu_sys_open(&st->ops, "/dev/hpc-rpmsg", O_RDWR | O_CLOEXEC);
                if (rfd >= 0) {
                    /* Immediately close probe fd so UMD / Canary opens without same-PID -EIO! */
                    npu_sys_close(&st->ops, rfd);
                    resp.dev_open_mask |= DIJUN_NPU_DEV_HPC_RPMSG;
                    st->rpmsg_verified_live = 1;
                    resp.rpmsg_retry_count = attempt;
                    resp.rpmsg_open_errno = 0u;
                    opened = 1;
                    break;
                }
                last_err = npu_last_open_errno(rfd);
                if (last_err == EIO) {
                    /* Same-PID busy guard: do not hammer hpc_rpmsg.ko */
                    resp.rpmsg_retry_count = attempt;
                    resp.rpmsg_open_errno = (uint32_t)last_err;
                    break;
                }
                if (attempt < max_retries) {
                    npu_sleep_us(delay_us);
                }
            }
            if (!opened && resp.rpmsg_open_errno == 0u) {
                resp.rpmsg_retry_count = max_retries;
                resp.rpmsg_open_errno = (uint32_t)(last_err > 0 ? last_err : ENODEV);
            }
        }
    } else {
        resp.rpmsg_open_errno = ENODEV;
    }

    /* Probe remaining real OS4.0.5.0 NPU/DMA devices (/dev/hpc-mdr intentionally removed).
     * Per-device open flags strictly match kernel file_operations and stock OS4.0.5.0 ueventd DAC:
     *   - /dev/hpc-heap, /dev/ocm-buf, /dev/dma_heap/system, /dev/xr_dmabuf_helper: ioctl-only (O_RDONLY, 0444/0666)
     *   - /dev/npu_freq_qos_min: read+write frequency QoS voting (O_RDWR, 0666) */
    static const struct {
        const char *path;
        uint32_t    bit;
        int         open_flags;
    } rest_devs[] = {
        { "/dev/hpc-heap",         DIJUN_NPU_DEV_HPC_HEAP,      O_RDONLY | O_CLOEXEC },
        { "/dev/ocm-buf",          DIJUN_NPU_DEV_OCM_BUF,       O_RDONLY | O_CLOEXEC },
        { "/dev/npu_freq_qos_min", DIJUN_NPU_DEV_FREQ_QOS,      O_RDWR   | O_CLOEXEC },
        { "/dev/dma_heap/system",  DIJUN_NPU_DEV_DMA_HEAP,      O_RDONLY | O_CLOEXEC },
        { "/dev/xr_dmabuf_helper", DIJUN_NPU_DEV_DMABUF_HELPER, O_RDONLY | O_CLOEXEC },
    };
    for (size_t i = 0; i < sizeof(rest_devs) / sizeof(rest_devs[0]); i++) {
        if (rest_devs[i].bit == DIJUN_NPU_DEV_FREQ_QOS && st->freq_qos_fd >= 0) {
            resp.dev_open_mask |= DIJUN_NPU_DEV_FREQ_QOS;
            continue;
        }
        int fd = npu_sys_open(&st->ops, rest_devs[i].path, rest_devs[i].open_flags);
        if (fd >= 0) {
            resp.dev_open_mask |= rest_devs[i].bit;
            npu_sys_close(&st->ops, fd);
        }
    }

    resp.ko_modules_ready = (uint32_t)npu_check_ko_modules(&st->ops, resp.dev_open_mask);

    const char *npu_root = (st->ops.npu_etc_root && st->ops.npu_etc_root[0])
                               ? st->ops.npu_etc_root
                               : DIJUN_NPU_ETC_ROOT;
    int assets_rc = dijun_npu_verify_aiawb_assets(
        npu_root, &resp.yaml_config_valid, &resp.models_valid_count, &resp.models_total_bytes);

    resp.runtime_dl_ready = (uint32_t)npu_bind_default_dl_Locked(st);

    /* Evaluate 4-stage VIP9000 + AI AWB safety gate */
    const uint32_t req_devs = DIJUN_NPU_DEV_HPC_CDEV | DIJUN_NPU_DEV_HPC_RPMSG |
                              DIJUN_NPU_DEV_HPC_HEAP | DIJUN_NPU_DEV_OCM_BUF;
    int stage1_ok = (resp.ko_modules_ready && (resp.dev_open_mask & req_devs) == req_devs &&
                     resp.hpc_boot_status >= 1);
    if (stage1_ok) resp.stage_bitmap |= DIJUN_NPU_STAGE_DEV_BOOT;
    if (assets_rc == 0) resp.stage_bitmap |= DIJUN_NPU_STAGE_ASSETS;
    if (resp.runtime_dl_ready) resp.stage_bitmap |= DIJUN_NPU_STAGE_UMD_DL;

    if (!resp.ko_modules_ready || (resp.dev_open_mask & req_devs) != req_devs) {
        snprintf(resp.reason, sizeof(resp.reason),
                 "stage1_hpc_dev_missing:mask=0x%x,rpmsg_err=%u,retries=%u",
                 resp.dev_open_mask, resp.rpmsg_open_errno, resp.rpmsg_retry_count);
    } else if (resp.hpc_boot_status < 1) {
        snprintf(resp.reason, sizeof(resp.reason),
                 "stage1_hpc_not_booted:status=%d", resp.hpc_boot_status);
    } else if (assets_rc != 0) {
        snprintf(resp.reason, sizeof(resp.reason),
                 "stage2_aiawb_assets_incomplete:yaml=%u,models=%u/%u,bytes=%u",
                 resp.yaml_config_valid, resp.models_valid_count,
                 DIJUN_NPU_AIAWB_MODEL_COUNT, resp.models_total_bytes);
    } else if (!resp.runtime_dl_ready) {
        snprintf(resp.reason, sizeof(resp.reason), "stage3_umd_symbols_unavailable");
    } else {
        char c_err[96] = {0};
        struct npu_canary_result cres;
        if (npu_run_fork_canary(&st->ops, npu_root, &cres, c_err, sizeof(c_err))) {
            st->mem_map_flags = cres.mem_map_selected_flags;
            st->mem_map_flags_passed_mask = cres.mem_map_passed_mask;
            resp.stage_bitmap |= DIJUN_NPU_STAGE_CANARY_NET | DIJUN_NPU_STAGE_CANARY_MMAP;
            resp.canary_passed = 1u;
            resp.aiawb_gate_allow = 1u;
            snprintf(resp.reason, sizeof(resp.reason),
                     "all_4_stages_verified_vip9000_ready:abi=%u,mmap=0x%x",
                     st->umd_abi_mode, st->mem_map_flags);
        } else {
            if (cres.net_ok) resp.stage_bitmap |= DIJUN_NPU_STAGE_CANARY_NET;
            st->mem_map_flags = cres.mem_map_selected_flags;
            st->mem_map_flags_passed_mask = cres.mem_map_passed_mask;
            resp.canary_passed = 0u;
            resp.aiawb_gate_allow = 0u;
            snprintf(resp.reason, sizeof(resp.reason), "stage4_%s", c_err);
        }
    }

    npu_persist_aiawb_gate_marker(resp.aiawb_gate_allow);
    /* Release /dev/hpc-cdev immediately after cold probe when idle (no grace pending) so
     * npu_sys_pm_wksrc = 0 at standby; re-acquired on demand in LOAD_MODEL. */
    if (npu_count_active_slots_Locked(st) == 0u && st->active_infers == 0u &&
        st->idle_since_us == 0u) {
        npu_release_idle_hpc_Locked(st);
    }
    npu_fill_dynamic_probe_fields_Locked(st, &resp);
    st->cached_probe = resp;
    st->probe_done = 1;
    *out = resp;
}

static int npu_handle_load_model_Locked(struct dijun_npu_state *st,
                                        const struct dijun_npu_load_req *req,
                                        const int *fds, uint16_t nfds,
                                        struct dijun_npu_load_resp *resp)
{
    memset(resp, 0, sizeof(*resp));
    int slot_idx = -1;
    for (size_t i = 0; i < DIJUN_NPU_MAX_SLOTS; i++) {
        if (!st->slots[i].in_use) {
            slot_idx = (int)i;
            break;
        }
    }
    if (slot_idx < 0) return -ENOSPC;

    uint8_t *nbg = NULL;
    uint32_t nbg_len = 0u;
    int rc = 0;
    if (nfds >= 1u && fds[0] >= 0) {
        rc = npu_read_fd_bytes(fds[0], &nbg, &nbg_len);
    } else if (req->model_rel_path[0] != '\0') {
        if (npu_validate_path_strict(req->model_rel_path, 0) != 0) return -EPERM;
        const char *root = (st->ops.npu_etc_root && st->ops.npu_etc_root[0])
                               ? st->ops.npu_etc_root
                               : DIJUN_NPU_ETC_ROOT;
        char full[512];
        if (req->model_rel_path[0] == '/') {
            int fn = snprintf(full, sizeof(full), "%s", req->model_rel_path);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) return -ENAMETOOLONG;
        } else {
            int jrc = npu_join_root_rel(root, req->model_rel_path, full, sizeof(full));
            if (jrc != 0) return jrc;
        }
        rc = npu_read_file_bytes(full, &nbg, &nbg_len);
    } else {
        return -EINVAL;
    }
    if (rc != 0 || !nbg) return rc ? rc : -EIO;

    uint32_t hw_target = 0u;
    rc = dijun_npu_verify_nbg_header(nbg, nbg_len, &hw_target);
    if (rc != 0) {
        free(nbg);
        return rc;
    }

    st->idle_since_us = 0u;

    void *umd_net = NULL;
    void *umd_task = NULL;
    uint32_t in_cnt = 0u, out_cnt = 0u;
    uint32_t backend_hw = 0u;
    int created_stream = 0;
    int load_err = -EIO;

    int umd_ready = npu_bind_default_dl_Locked(st);
    if (!umd_ready) {
        load_err = -ENOSYS;
        goto fail_load;
    }

    int drc = npu_ensure_umd_device_Locked(st);
    if (drc != 0 || !st->umd_dev) {
        load_err = (drc < 0) ? drc : -ENODEV;
        goto fail_load;
    }

    /* Stage 1: Model load (Network_Create + tensor count contract) */
    {
        uint8_t net_cfg[512];
        memset(net_cfg, 0, sizeof(net_cfg));
        int nrc = st->ops.net_create(st->umd_dev, nbg, nbg_len, net_cfg, &umd_net);
        if (nrc != 0 || !umd_net) {
            load_err = npu_normalize_umd_err(nrc, -EIO);
            goto fail_load;
        }
        in_cnt = st->ops.net_get_in_cnt(umd_net);
        out_cnt = st->ops.net_get_out_cnt(umd_net);
        if (in_cnt == 0u || in_cnt > DIJUN_NPU_MAX_IN_TENSORS ||
            out_cnt == 0u || out_cnt > DIJUN_NPU_MAX_OUT_TENSORS) {
            load_err = -EINVAL;
            goto fail_load;
        }
    }

    /* Stage 2: Task creation (checked return value and non-NULL handle) */
    {
        void *net_arr[1] = { umd_net };
        int trc = -ENOSYS;
        if (st->umd_abi_mode == DIJUN_NPU_ABI_WRAPPER_C && st->ops.c_task_create) {
            trc = st->ops.c_task_create(net_arr, 1, &umd_task);
        } else if (st->umd_abi_mode == DIJUN_NPU_ABI_CPP_FALLBACK && st->ops.task_create) {
            struct dijun_libcxx_ptr_vec vec = {
                .begin = &net_arr[0],
                .end = &net_arr[1],
                .cap = &net_arr[1]
            };
            trc = st->ops.task_create(&vec, &umd_task);
        }
        if (trc != 0 || !umd_task) {
            load_err = npu_normalize_umd_err(trc, -EIO);
            goto fail_load;
        }
    }

    /* Stage 3: Stream creation (checked return value and non-NULL handle) */
    {
        int src = npu_ensure_umd_stream_Locked(st, &created_stream);
        if (src != 0 || !st->umd_stream) {
            load_err = (src < 0) ? src : -EIO;
            goto fail_load;
        }
    }

    backend_hw = 1u;
    goto commit_slot;

fail_load:
    if (created_stream && st->umd_stream && st->ops.stream_destroy) {
        int sd_rc = st->ops.stream_destroy(st->umd_stream);
        st->umd_stream = NULL;
        if (sd_rc != 0) {
            st->umd_stream_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: fail_load stream_destroy failed rc=%d (stream marked faulted)\n",
                    sd_rc);
        }
    }
    if (umd_task && st->ops.task_destroy) {
        int td_rc = st->ops.task_destroy(umd_task);
        umd_task = NULL;
        if (td_rc != 0) {
            st->umd_dev_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: fail_load task_destroy failed rc=%d (device marked faulted)\n",
                    td_rc);
        }
    }
    if (umd_net && st->ops.net_destroy) {
        int nd_rc = st->ops.net_destroy(umd_net);
        umd_net = NULL;
        if (nd_rc != 0) {
            st->umd_dev_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: fail_load net_destroy failed rc=%d (device marked faulted)\n",
                    nd_rc);
        }
    }
    if (npu_count_active_slots_Locked(st) == 0u && st->active_infers == 0u) {
        npu_release_idle_hpc_Locked(st);
    }
#if defined(DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK) && (DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK != 0)
    (void)load_err;
    in_cnt = 1u;
    out_cnt = 1u;
    backend_hw = 0u;
#else
    free(nbg);
    memset(resp, 0, sizeof(*resp));
    return (load_err < 0) ? load_err : -EIO;
#endif

commit_slot:
    {
        struct dijun_npu_model_slot *sl = &st->slots[slot_idx];
        memset(sl, 0, sizeof(*sl));
        sl->in_use = 1;
        sl->handle = (uint32_t)(slot_idx + 1);
        sl->hw_target = hw_target;
        sl->nbg_bytes = nbg_len;
        sl->input_count = in_cnt;
        sl->output_count = out_cnt;
        sl->backend_hw = backend_hw;
        sl->nbg_copy = nbg;
        sl->umd_net = umd_net;
        sl->umd_task = umd_task;

        resp->model_handle = sl->handle;
        resp->hw_target = sl->hw_target;
        resp->input_count = sl->input_count;
        resp->output_count = sl->output_count;
        resp->nbg_bytes = sl->nbg_bytes;
        resp->backend_hw = sl->backend_hw;
        return 0;
    }
}

enum dijun_npu_exec_stage {
    DIJUN_NPU_STAGE_EXEC_INIT          = 0,
    DIJUN_NPU_STAGE_EXEC_MODEL_LOAD    = 1, /* Stage 1: valid loaded model + umd_net + contract */
    DIJUN_NPU_STAGE_EXEC_TASK_CREATE   = 2, /* Stage 2: valid umd_task */
    DIJUN_NPU_STAGE_EXEC_STREAM_CREATE = 3, /* Stage 3: valid umd_stream */
    DIJUN_NPU_STAGE_EXEC_DMABUF_MAP    = 4, /* Stage 4: input + output DMA-BUF mem_map */
    DIJUN_NPU_STAGE_EXEC_IO_BIND       = 5, /* Stage 5: cache_end + net_set_input/output */
    DIJUN_NPU_STAGE_EXEC_NET_PREPARE   = 6, /* Stage 6: net_prepare */
    DIJUN_NPU_STAGE_EXEC_TASK_LAUNCH   = 7, /* Stage 7: stream_launch */
    DIJUN_NPU_STAGE_EXEC_SYNC          = 8, /* Stage 8: stream_sync + cache_start */
};

static int npu_validate_io_fds(const struct dijun_npu_infer_v2_req *req, const int *fds)
{
    for (uint32_t i = 0; i < req->num_inputs; i++) {
        size_t total = (size_t)req->inputs[i].offset + (size_t)req->inputs[i].bytes;
        struct stat fst;
        if (fstat(fds[i], &fst) != 0) {
            return -errno;
        }
        if (S_ISDIR(fst.st_mode) || S_ISFIFO(fst.st_mode) || S_ISSOCK(fst.st_mode) ||
            (S_ISREG(fst.st_mode) && (fst.st_size < 0 || (uint64_t)fst.st_size < (uint64_t)total)) ||
            (!S_ISREG(fst.st_mode) && fst.st_size > 0 && (uint64_t)fst.st_size < (uint64_t)total)) {
            return -EINVAL;
        }
    }
    for (uint32_t j = 0; j < req->num_outputs; j++) {
        size_t total = (size_t)req->outputs[j].offset + (size_t)req->outputs[j].bytes;
        struct stat fst;
        if (fstat(fds[req->num_inputs + j], &fst) != 0) {
            return -errno;
        }
        if (S_ISDIR(fst.st_mode) || S_ISFIFO(fst.st_mode) || S_ISSOCK(fst.st_mode) ||
            (S_ISREG(fst.st_mode) && (fst.st_size < 0 || (uint64_t)fst.st_size < (uint64_t)total)) ||
            (!S_ISREG(fst.st_mode) && fst.st_size > 0 && (uint64_t)fst.st_size < (uint64_t)total)) {
            return -EINVAL;
        }
    }
    return 0;
}

static int npu_unload_slot_Locked(struct dijun_npu_state *st, struct dijun_npu_model_slot *sl)
{
    if (!sl || !sl->in_use) return 0;
    int destroy_err = 0;
    if (sl->umd_task && st->ops.task_destroy) {
        int td_rc = st->ops.task_destroy(sl->umd_task);
        sl->umd_task = NULL;
        if (td_rc != 0) {
            destroy_err = npu_normalize_umd_err(td_rc, -EIO);
            st->umd_dev_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: unload task_destroy failed rc=%d (device marked faulted)\n",
                    td_rc);
        }
    }
    if (sl->umd_net && st->ops.net_destroy) {
        int nd_rc = st->ops.net_destroy(sl->umd_net);
        sl->umd_net = NULL;
        if (nd_rc != 0) {
            if (destroy_err == 0) destroy_err = npu_normalize_umd_err(nd_rc, -EIO);
            st->umd_dev_faulted = 1;
            st->umd_destroy_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: unload net_destroy failed rc=%d (device marked faulted)\n",
                    nd_rc);
        }
    }
    free(sl->nbg_copy);
    memset(sl, 0, sizeof(*sl));
    return destroy_err;
}

static int npu_on_slots_empty_Locked(struct dijun_npu_state *st)
{
    if (npu_count_active_slots_Locked(st) == 0u && st->active_infers == 0u) {
        if (st->umd_dev_faulted || st->umd_stream_faulted ||
            npu_effective_idle_grace_ms(&st->ops) == 0u) {
            return npu_release_idle_hpc_Locked(st);
        } else {
            /* Start 1000 ms grace period before zeroing freq + releasing /dev/hpc-cdev */
            uint64_t now = npu_now_us();
            st->idle_since_us = now;
            st->freq_idle_since_us = now;
            npu_wake_loop_signal();
        }
    }
    return 0;
}

static void npu_cleanup_client_slots_Locked(struct dijun_npu_state *st, uint64_t client_id)
{
    if (client_id == 0u) return;
    int cleaned = 0;
    for (size_t i = 0; i < DIJUN_NPU_MAX_SLOTS; i++) {
        if (st->slots[i].in_use && st->slots[i].owner_client_id == client_id) {
            int urc = npu_unload_slot_Locked(st, &st->slots[i]);
            if (urc != 0) {
                fprintf(stderr,
                        "dijun_npu_bridge: disconnect cleanup slot[%zu] destroy err=%d\n",
                        i, urc);
            }
            cleaned = 1;
        }
    }
    if (cleaned) {
        npu_on_slots_empty_Locked(st);
    }
}

static int npu_handle_infer_multi_Locked(struct dijun_npu_state *st,
                                         const struct dijun_npu_infer_v2_req *req,
                                         const int *fds, uint16_t nfds,
                                         struct dijun_npu_infer_v2_resp *resp)
{
    memset(resp, 0, sizeof(*resp));
    if (req->model_handle == 0u || req->model_handle > DIJUN_NPU_MAX_SLOTS) return -ENOENT;
    if (req->num_inputs == 0u || req->num_inputs > DIJUN_NPU_MAX_IN_TENSORS) return -EINVAL;
    if (req->num_outputs == 0u || req->num_outputs > DIJUN_NPU_MAX_OUT_TENSORS) return -EINVAL;
    if ((uint32_t)nfds != req->num_inputs + req->num_outputs) return -EINVAL;

    for (uint32_t i = 0; i < req->num_inputs; i++) {
        if (fds[i] < 0 || req->inputs[i].bytes == 0u) return -EINVAL;
        if ((uint64_t)req->inputs[i].offset + (uint64_t)req->inputs[i].bytes > (64ull * 1024ull * 1024ull)) {
            return -EINVAL;
        }
    }
    for (uint32_t j = 0; j < req->num_outputs; j++) {
        if (fds[req->num_inputs + j] < 0 || req->outputs[j].bytes == 0u) return -EINVAL;
        if ((uint64_t)req->outputs[j].offset + (uint64_t)req->outputs[j].bytes > (64ull * 1024ull * 1024ull)) {
            return -EINVAL;
        }
    }

    int fd_rc = npu_validate_io_fds(req, fds);
    if (fd_rc != 0) return fd_rc;

    struct dijun_npu_model_slot *sl = &st->slots[req->model_handle - 1u];
    if (!sl->in_use) return -ENOENT;

    /* Enforce exact input/output tensor count contract against loaded model */
    if (sl->input_count == 0u || sl->output_count == 0u ||
        sl->input_count > DIJUN_NPU_MAX_IN_TENSORS ||
        sl->output_count > DIJUN_NPU_MAX_OUT_TENSORS ||
        req->num_inputs != sl->input_count ||
        req->num_outputs != sl->output_count) {
        return -EINVAL;
    }

    /* Explicit 8-stage hardware execution state machine:
     * NEVER pre-initialize exec_err to 0, NEVER fall back to dev_sync without stream+task launch.
     * Pre-submit failures (Stages 1..6) guarantee output DMA-BUFs are untouched;
     * post-submit failures (Stages 7..8 or teardown) fail closed with zeroed response
     * and isolate/retire faulted or timed-out streams so late DMA cannot pollute reuse. */
    enum dijun_npu_exec_stage stage = DIJUN_NPU_STAGE_EXEC_INIT;
    int exec_err = -EIO;
    int created_stream_this_infer = 0;
    int stream_tainted = 0;
    int infer_counted = 0;
    uint32_t voted_mhz = 0u;
    uint32_t map_flags = st->mem_map_flags ? st->mem_map_flags : DIJUN_NPU_MEM_MAP_ALL;
    void *in_mems[DIJUN_NPU_MAX_IN_TENSORS] = {0};
    void *out_mems[DIJUN_NPU_MAX_OUT_TENSORS] = {0};
    uint64_t t0 = npu_now_us();

    if (!npu_umd_ops_complete(&st->ops, st->umd_abi_mode)) {
        exec_err = -ENOSYS;
        goto infer_hw_done;
    }

    if (st->umd_dev_faulted || st->umd_stream_faulted) {
        fprintf(stderr,
                "dijun_npu_bridge: refusing inference on faulted UMD context "
                "(dev_faulted=%d stream_faulted=%d)\n",
                st->umd_dev_faulted, st->umd_stream_faulted);
        exec_err = -EIO;
        goto infer_hw_done;
    }

    /* Stage 1: Valid hardware-backed model loaded */
    if (!sl->backend_hw || !st->umd_dev || !sl->umd_net) {
        exec_err = -ENODEV;
        goto infer_hw_done;
    }
    stage = DIJUN_NPU_STAGE_EXEC_MODEL_LOAD;

    /* Stage 2: Valid task handle created */
    if (!sl->umd_task) {
        exec_err = -ENODEV;
        goto infer_hw_done;
    }
    stage = DIJUN_NPU_STAGE_EXEC_TASK_CREATE;

    /* Stage 3: Valid execution stream created */
    {
        int src = npu_ensure_umd_stream_Locked(st, &created_stream_this_infer);
        if (src != 0 || !st->umd_stream) {
            exec_err = (src < 0) ? src : -EIO;
            goto infer_hw_done;
        }
    }
    stage = DIJUN_NPU_STAGE_EXEC_STREAM_CREATE;

    st->active_infers++;
    infer_counted = 1;
    st->idle_since_us = 0u;
    st->freq_idle_since_us = 0u;

    /* Determine and vote XRING O1 NPU OPP frequency before hardware launch.
     * Report ONLY the actual effective QoS frequency (never misreport unapplied target). */
    uint32_t target_mhz = dijun_npu_perf_level_to_mhz(req->perf_level);
    if (target_mhz == 0u) {
        target_mhz = st->requested_freq_mhz ? st->requested_freq_mhz : DIJUN_NPU_OPP_LOW_MHZ;
    }
    {
        int freq_rc = npu_vote_freq_Locked(st, target_mhz);
        if (freq_rc != 0) {
            st->freq_vote_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: npu_vote_freq_Locked(target=%u MHz) failed rc=%d "
                    "(effective_freq=%u MHz)\n",
                    target_mhz, freq_rc, st->current_freq_mhz);
        }
    }
    voted_mhz = st->current_freq_mhz;

    /* Stage 4: DMA-BUF mapping for all input and output tensors */
    for (uint32_t i = 0; i < req->num_inputs; i++) {
        size_t msz = (size_t)req->inputs[i].offset + (size_t)req->inputs[i].bytes;
        int mrc = st->ops.mem_map(st->umd_dev, fds[i], NULL, msz, map_flags, &in_mems[i]);
        if (mrc != 0 || !in_mems[i]) {
            exec_err = npu_normalize_umd_err(mrc, -EIO);
            goto infer_hw_done;
        }
    }
    for (uint32_t j = 0; j < req->num_outputs; j++) {
        size_t msz = (size_t)req->outputs[j].offset + (size_t)req->outputs[j].bytes;
        int mrc = st->ops.mem_map(st->umd_dev, fds[req->num_inputs + j], NULL, msz,
                                  map_flags, &out_mems[j]);
        if (mrc != 0 || !out_mems[j]) {
            exec_err = npu_normalize_umd_err(mrc, -EIO);
            goto infer_hw_done;
        }
    }
    stage = DIJUN_NPU_STAGE_EXEC_DMABUF_MAP;

    /* Stage 5: Optional input cache flush (mandatory check when symbol exported) + IO binding */
    for (uint32_t i = 0; i < req->num_inputs; i++) {
        if (st->ops.mem_cache_end) {
            int crc = st->ops.mem_cache_end(in_mems[i]);
            if (crc != 0) {
                exec_err = npu_normalize_umd_err(crc, -EIO);
                goto infer_hw_done;
            }
        }
        int brc = st->ops.net_set_input(sl->umd_net, i, in_mems[i],
                                        req->inputs[i].offset, req->inputs[i].bytes);
        if (brc != 0) {
            exec_err = npu_normalize_umd_err(brc, -EIO);
            goto infer_hw_done;
        }
    }
    for (uint32_t j = 0; j < req->num_outputs; j++) {
        int brc = st->ops.net_set_output(sl->umd_net, j, out_mems[j],
                                         req->outputs[j].offset, req->outputs[j].bytes);
        if (brc != 0) {
            exec_err = npu_normalize_umd_err(brc, -EIO);
            goto infer_hw_done;
        }
    }
    stage = DIJUN_NPU_STAGE_EXEC_IO_BIND;

    /* Stage 6: Network prepare (checked return value) */
    {
        int prc = st->ops.net_prepare(sl->umd_net);
        if (prc != 0) {
            exec_err = npu_normalize_umd_err(prc, -EIO);
            goto infer_hw_done;
        }
    }
    stage = DIJUN_NPU_STAGE_EXEC_NET_PREPARE;

    if (st->ops.task_set_work_freq) {
        int tf_rc = st->ops.task_set_work_freq(sl->umd_task, target_mhz, target_mhz);
        if (tf_rc != 0) {
            st->task_freq_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: task_set_work_freq(%u MHz) failed rc=%d "
                    "(effective_qos=%u MHz)\n",
                    target_mhz, tf_rc, st->current_freq_mhz);
        }
    }

    /* Stage 7: Task submission on verified execution stream (checked return value).
     * Mark stream_tainted across submit->sync so any launch fault or sync timeout
     * immediately destroys and isolates the stream against late DMA writes. */
    stream_tainted = 1;
    {
        int lrc = -EIO;
        if (st->umd_abi_mode == DIJUN_NPU_ABI_WRAPPER_C) {
            /* libNPURuntime_wrapper.so LaunchTask requires non-NULL patch_cfg (0x4ca4) */
            uint8_t c_patch_cfg[64];
            memset(c_patch_cfg, 0, sizeof(c_patch_cfg));
            lrc = st->ops.stream_launch(st->umd_stream, sl->umd_task, c_patch_cfg);
        } else if (st->umd_abi_mode == DIJUN_NPU_ABI_CPP_FALLBACK) {
            lrc = st->ops.stream_launch(st->umd_stream, sl->umd_task, NULL);
        } else {
            lrc = -ENOSYS;
        }
        if (lrc != 0) {
            exec_err = npu_normalize_umd_err(lrc, -EIO);
            goto infer_hw_done;
        }
    }
    stage = DIJUN_NPU_STAGE_EXEC_TASK_LAUNCH;

    /* Stage 8: Hardware stream synchronization & optional output cache sync (mandatory check when exported) */
    {
        int syrc = st->ops.stream_sync(st->umd_stream);
        if (syrc != 0) {
            exec_err = npu_normalize_umd_err(syrc, -EIO);
            goto infer_hw_done;
        }
        /* Hardware stream synchronization succeeded cleanly; no in-flight late DMA remains. */
        stream_tainted = 0;
        for (uint32_t j = 0; j < req->num_outputs; j++) {
            if (st->ops.mem_cache_start) {
                int crc = st->ops.mem_cache_start(out_mems[j]);
                if (crc != 0) {
                    exec_err = npu_normalize_umd_err(crc, -EIO);
                    goto infer_hw_done;
                }
            }
        }
    }
    stage = DIJUN_NPU_STAGE_EXEC_SYNC;
    exec_err = 0;

infer_hw_done:
    {
        int cleanup_err = 0;

        /* Isolate and destroy any stream that failed at Stage 7/8 before unmapping
         * DMA-BUFs so late hardware DMA cannot contaminate reused stream state. */
        if (stream_tainted && st->umd_stream && st->ops.stream_destroy) {
            int sd_rc = st->ops.stream_destroy(st->umd_stream);
            st->umd_stream = NULL;
            if (sd_rc != 0) {
                int sd_err = npu_normalize_umd_err(sd_rc, -EIO);
                st->umd_stream_faulted = 1;
                st->umd_destroy_fail_count++;
                if (cleanup_err == 0) cleanup_err = sd_err;
                fprintf(stderr,
                        "dijun_npu_bridge: post-submit stream_destroy isolation failed "
                        "rc=%d (normalized=%d, stream marked faulted)\n",
                        sd_rc, sd_err);
            }
        }

        /* Reverse-order teardown of all mapped outputs, then all mapped inputs.
         * Continue unmapping every remaining handle even if an earlier unmap fails,
         * and record the first cleanup_err. */
        for (uint32_t j = req->num_outputs; j > 0u; j--) {
            if (out_mems[j - 1u] && st->ops.mem_unmap) {
                int urc = st->ops.mem_unmap(out_mems[j - 1u]);
                out_mems[j - 1u] = NULL;
                if (urc != 0) {
                    int uerr = npu_normalize_umd_err(urc, -EIO);
                    st->umd_destroy_fail_count++;
                    if (cleanup_err == 0) cleanup_err = uerr;
                    fprintf(stderr,
                            "dijun_npu_bridge: mem_unmap(output[%u]) failed rc=%d (normalized=%d)\n",
                            j - 1u, urc, uerr);
                }
            }
        }
        for (uint32_t i = req->num_inputs; i > 0u; i--) {
            if (in_mems[i - 1u] && st->ops.mem_unmap) {
                int urc = st->ops.mem_unmap(in_mems[i - 1u]);
                in_mems[i - 1u] = NULL;
                if (urc != 0) {
                    int uerr = npu_normalize_umd_err(urc, -EIO);
                    st->umd_destroy_fail_count++;
                    if (cleanup_err == 0) cleanup_err = uerr;
                    fprintf(stderr,
                            "dijun_npu_bridge: mem_unmap(input[%u]) failed rc=%d (normalized=%d)\n",
                            i - 1u, urc, uerr);
                }
            }
        }

        /* Reverse-order teardown of round-local temporary stream when execution or cleanup failed. */
        if ((stage != DIJUN_NPU_STAGE_EXEC_SYNC || exec_err != 0 || cleanup_err != 0) &&
            created_stream_this_infer && st->umd_stream && st->ops.stream_destroy) {
            int sd_rc = st->ops.stream_destroy(st->umd_stream);
            st->umd_stream = NULL;
            if (sd_rc != 0) {
                int sd_err = npu_normalize_umd_err(sd_rc, -EIO);
                st->umd_stream_faulted = 1;
                st->umd_destroy_fail_count++;
                if (cleanup_err == 0) cleanup_err = sd_err;
                fprintf(stderr,
                        "dijun_npu_bridge: temporary stream_destroy failed rc=%d "
                        "(normalized=%d, stream marked faulted)\n",
                        sd_rc, sd_err);
            }
        }

        if (stage == DIJUN_NPU_STAGE_EXEC_SYNC && exec_err == 0 && cleanup_err == 0) {
            uint32_t total_out = 0u;
            for (uint32_t j = 0; j < req->num_outputs; j++) {
                resp->out_tensor_bytes[j] = req->outputs[j].bytes;
                total_out += req->outputs[j].bytes;
            }
            resp->out_bytes_written = total_out;
            resp->latency_us = (uint32_t)(npu_now_us() - t0);
            resp->zerocopy_mapped = 1u;
            resp->backend_hw = 1u;
            resp->inputs_bound = req->num_inputs;
            resp->outputs_bound = req->num_outputs;
            resp->voted_freq_mhz = voted_mhz;
            resp->mem_map_flags_used = map_flags;

            if (infer_counted) {
                st->active_infers--;
                st->freq_idle_since_us = npu_now_us();
                npu_wake_loop_signal();
            }
            return 0;
        }

        /* Never report hardware success if cleanup failed; preserve primary exec_err
         * when both main execution and cleanup failed. */
        if (exec_err == 0 && cleanup_err != 0) {
            exec_err = cleanup_err;
        } else if (exec_err != 0 && cleanup_err != 0) {
            fprintf(stderr,
                    "dijun_npu_bridge: infer primary_err=%d compounded with cleanup_err=%d "
                    "(preserving primary_err)\n",
                    exec_err, cleanup_err);
        }
    }

#if defined(DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK) && (DIJUN_NPU_BRIDGE_TEST_SYNTHETIC_FALLBACK != 0)
    (void)exec_err;
    if (!infer_counted) {
        st->active_infers++;
        infer_counted = 1;
        st->idle_since_us = 0u;
        st->freq_idle_since_us = 0u;
        uint32_t fb_mhz = dijun_npu_perf_level_to_mhz(req->perf_level);
        if (fb_mhz == 0u) {
            fb_mhz = st->requested_freq_mhz ? st->requested_freq_mhz : DIJUN_NPU_OPP_LOW_MHZ;
        }
        int fb_freq_rc = npu_vote_freq_Locked(st, fb_mhz);
        if (fb_freq_rc != 0) {
            st->freq_vote_fail_count++;
            fprintf(stderr,
                    "dijun_npu_bridge: test fallback freq vote(%u MHz) failed rc=%d\n",
                    fb_mhz, fb_freq_rc);
        }
        voted_mhz = st->current_freq_mhz;
    }
    /* Test-only deterministic multi-tensor synthetic fallback (disabled in production builds) */
    uint8_t *in_ptrs[DIJUN_NPU_MAX_IN_TENSORS] = {0};
    size_t   in_totals[DIJUN_NPU_MAX_IN_TENSORS] = {0};
    uint8_t *out_ptrs[DIJUN_NPU_MAX_OUT_TENSORS] = {0};
    size_t   out_totals[DIJUN_NPU_MAX_OUT_TENSORS] = {0};
    int mmap_err = 0;

    for (uint32_t i = 0; i < req->num_inputs; i++) {
        in_totals[i] = (size_t)req->inputs[i].offset + (size_t)req->inputs[i].bytes;
        void *p = mmap(NULL, in_totals[i], PROT_READ, MAP_SHARED, fds[i], 0);
        if (p == MAP_FAILED) {
            mmap_err = -errno;
            break;
        }
        in_ptrs[i] = (uint8_t *)p;
    }
    if (mmap_err == 0) {
        for (uint32_t j = 0; j < req->num_outputs; j++) {
            out_totals[j] = (size_t)req->outputs[j].offset + (size_t)req->outputs[j].bytes;
            void *p = mmap(NULL, out_totals[j], PROT_READ | PROT_WRITE, MAP_SHARED,
                           fds[req->num_inputs + j], 0);
            if (p == MAP_FAILED) {
                mmap_err = -errno;
                break;
            }
            out_ptrs[j] = (uint8_t *)p;
        }
    }

    uint32_t total_out = 0u;
    if (mmap_err == 0) {
        uint64_t sum = 0u;
        uint64_t total_in = 0u;
        for (uint32_t i = 0; i < req->num_inputs; i++) {
            const uint8_t *src = in_ptrs[i] + req->inputs[i].offset;
            for (uint32_t k = 0; k < req->inputs[i].bytes; k++) sum += src[k];
            total_in += req->inputs[i].bytes;
        }
        uint8_t mean = total_in ? (uint8_t)(sum / total_in) : 0u;
        for (uint32_t j = 0; j < req->num_outputs; j++) {
            uint8_t *dst = out_ptrs[j] + req->outputs[j].offset;
            for (uint32_t k = 0; k < req->outputs[j].bytes; k++) {
                dst[k] = (uint8_t)(mean ^ (uint8_t)(k & 0xffu) ^ (uint8_t)(0x5au + j));
            }
            resp->out_tensor_bytes[j] = req->outputs[j].bytes;
            total_out += req->outputs[j].bytes;
        }
    }

    for (uint32_t j = 0; j < req->num_outputs; j++) {
        if (out_ptrs[j]) munmap(out_ptrs[j], out_totals[j]);
    }
    for (uint32_t i = 0; i < req->num_inputs; i++) {
        if (in_ptrs[i]) munmap(in_ptrs[i], in_totals[i]);
    }

    st->active_infers--;
    st->freq_idle_since_us = npu_now_us();
    npu_wake_loop_signal();

    if (mmap_err != 0) {
        memset(resp, 0, sizeof(*resp));
        return mmap_err;
    }

    resp->out_bytes_written = total_out;
    resp->latency_us = (uint32_t)(npu_now_us() - t0);
    resp->zerocopy_mapped = 0u;
    resp->backend_hw = 0u;
    resp->inputs_bound = req->num_inputs;
    resp->outputs_bound = req->num_outputs;
    resp->voted_freq_mhz = voted_mhz;
    resp->mem_map_flags_used = 0u;
    return 0;
#else
    /* Production fail-closed path: never synthesize output data.
     * Pre-submit failures leave caller output buffers untouched; post-submit failures
     * return negative errno with zeroed response so callers never consume indeterminate DMA data. */
    if (infer_counted) {
        st->active_infers--;
        st->freq_idle_since_us = npu_now_us();
        npu_wake_loop_signal();
    }
    memset(resp, 0, sizeof(*resp));
    return (exec_err < 0) ? exec_err : -EIO;
#endif
}

static int npu_handle_unload_model_Locked(struct dijun_npu_state *st,
                                          const struct dijun_npu_unload_req *req,
                                          struct dijun_npu_unload_resp *resp)
{
    memset(resp, 0, sizeof(*resp));
    if (req->model_handle == 0u || req->model_handle > DIJUN_NPU_MAX_SLOTS) return -ENOENT;
    struct dijun_npu_model_slot *sl = &st->slots[req->model_handle - 1u];
    if (!sl->in_use) return -ENOENT;

    int destroy_err = npu_unload_slot_Locked(st, sl);
    int rel_err = npu_on_slots_empty_Locked(st);
    if (destroy_err != 0 || rel_err != 0) {
        resp->unloaded = 0u;
        return (destroy_err != 0) ? destroy_err : rel_err;
    }
    resp->unloaded = 1u;
    return 0;
}

static int npu_handle_set_freq_Locked(struct dijun_npu_state *st,
                                      const struct dijun_npu_freq_req *req,
                                      struct dijun_npu_freq_resp *resp)
{
    memset(resp, 0, sizeof(*resp));
    (void)npu_check_idle_grace_Locked(st, npu_now_us());
    if ((req->flags & 1u) == 0u) {
        uint32_t mhz = req->freq_mhz ? req->freq_mhz
                                     : dijun_npu_perf_level_to_mhz(req->perf_level);
        int rc = npu_vote_freq_Locked(st, mhz);
        if (rc != 0) return rc;
        st->requested_freq_mhz = st->current_freq_mhz;
        if (st->current_freq_mhz > 0u && st->active_infers == 0u) {
            st->freq_idle_since_us = npu_now_us();
            npu_wake_loop_signal();
        } else if (st->current_freq_mhz == 0u) {
            st->freq_idle_since_us = 0u;
        }
    }
    resp->applied_freq_mhz = st->current_freq_mhz;
    resp->qos_fd_active = (st->freq_qos_fd >= 0) ? 1u : 0u;
    resp->hpc_wakelock_held = (st->hpc_fd >= 0) ? 1u : 0u;
    return 0;
}

static void npu_close_rx_fds(int *fds, uint16_t nfds)
{
    if (!fds) return;
    for (uint16_t i = 0u; i < nfds && i < DIJUN_NPU_MAX_FDS; i++) {
        if (fds[i] >= 0) {
            close(fds[i]);
            fds[i] = -1;
        }
    }
}

static void npu_serve_client(int cfd)
{
    pthread_mutex_lock(&g_npu.lock);
    uint64_t client_id = ++g_npu.next_client_id;
    if (client_id == 0u) client_id = ++g_npu.next_client_id;
    pthread_mutex_unlock(&g_npu.lock);

    for (;;) {
        struct dijun_npu_hdr req_hdr;
        memset(&req_hdr, 0, sizeof(req_hdr));
        uint8_t req_buf[DIJUN_NPU_MAX_PAYLOAD];
        int fds[DIJUN_NPU_MAX_FDS];
        for (uint16_t i = 0u; i < DIJUN_NPU_MAX_FDS; i++) fds[i] = -1;
        uint16_t nfds = 0u;

        int rrc = dijun_npu_recv_msg(cfd, &req_hdr, req_buf, sizeof(req_buf), fds, &nfds);
        if (rrc != 0) break;

        uint8_t resp_buf[DIJUN_NPU_MAX_PAYLOAD];
        uint32_t resp_len = 0u;
        int32_t status = 0;

        if (req_hdr.msg_type == DIJUN_NPU_MSG_PING_PONG) {
            if (nfds != 0u) {
                status = -EINVAL;
                goto send_and_cleanup;
            }
            struct dijun_npu_hdr pong;
            dijun_npu_hdr_init(&pong, DIJUN_NPU_MSG_PING_PONG, req_hdr.opcode,
                               req_hdr.req_id, 0u, 0u, 0);
            pong.version = req_hdr.version;
            (void)dijun_npu_send_msg(cfd, &pong, NULL, NULL, 0u);
            continue;
        }
        if (req_hdr.msg_type != DIJUN_NPU_MSG_REQ) {
            status = -EPROTO;
            goto send_and_cleanup;
        }

        pthread_mutex_lock(&g_npu.lock);
        switch (req_hdr.opcode) {
        case DIJUN_NPU_OP_PROBE_STATUS: {
            if (nfds != 0u) {
                status = -EINVAL;
                break;
            }
            int force = 0;
            if (req_hdr.payload_len >= sizeof(uint32_t)) {
                uint32_t f = 0u;
                memcpy(&f, req_buf, sizeof(f));
                force = (f != 0u);
            }
            struct dijun_npu_probe_resp presp;
            npu_probe_Locked(&g_npu, force, &presp);
            memcpy(resp_buf, &presp, sizeof(presp));
            resp_len = (uint32_t)sizeof(presp);
            status = 0;
            break;
        }
        case DIJUN_NPU_OP_EVAL_AIAWB_GATE: {
            if (nfds != 0u || req_hdr.payload_len < sizeof(struct dijun_npu_gate_req)) {
                status = -EINVAL;
                break;
            }
            struct dijun_npu_gate_req greq;
            memcpy(&greq, req_buf, sizeof(greq));
            greq.rcam_in_path[sizeof(greq.rcam_in_path) - 1u] = '\0';
            greq.rcam_out_path[sizeof(greq.rcam_out_path) - 1u] = '\0';

            struct dijun_npu_gate_resp gresp;
            memset(&gresp, 0, sizeof(gresp));
            npu_probe_Locked(&g_npu, greq.force_reprobe != 0u, &gresp.probe);
            gresp.enable_aiawb_value = gresp.probe.aiawb_gate_allow ? 1u : 0u;

            if (!greq.dry_run_only && greq.rcam_in_path[0] && greq.rcam_out_path[0]) {
                int wrc = npu_write_gated_rcam_settings_safe(
                    greq.rcam_in_path, greq.rcam_out_path,
                    (int)gresp.enable_aiawb_value);
                if (wrc == 0) {
                    gresp.file_updated = 1u;
                } else {
                    status = wrc;
                }
            }
            memcpy(resp_buf, &gresp, sizeof(gresp));
            resp_len = (uint32_t)sizeof(gresp);
            break;
        }
        case DIJUN_NPU_OP_LOAD_MODEL: {
            if (nfds > 1u || req_hdr.payload_len < sizeof(struct dijun_npu_load_req)) {
                status = -EINVAL;
                break;
            }
            struct dijun_npu_load_req lreq;
            memcpy(&lreq, req_buf, sizeof(lreq));
            lreq.model_rel_path[sizeof(lreq.model_rel_path) - 1u] = '\0';

            struct dijun_npu_load_resp lresp;
            status = npu_handle_load_model_Locked(&g_npu, &lreq, fds, nfds, &lresp);
            if (status == 0 && lresp.model_handle >= 1u &&
                lresp.model_handle <= DIJUN_NPU_MAX_SLOTS) {
                g_npu.slots[lresp.model_handle - 1u].owner_client_id = client_id;
            }
            memcpy(resp_buf, &lresp, sizeof(lresp));
            resp_len = (uint32_t)sizeof(lresp);
            break;
        }
        case DIJUN_NPU_OP_INFER_DMABUF: {
            if (req_hdr.payload_len >= sizeof(struct dijun_npu_infer_v2_req)) {
                struct dijun_npu_infer_v2_req ireq2;
                memcpy(&ireq2, req_buf, sizeof(ireq2));
                struct dijun_npu_infer_v2_resp iresp2;
                status = npu_handle_infer_multi_Locked(&g_npu, &ireq2, fds, nfds, &iresp2);
                memcpy(resp_buf, &iresp2, sizeof(iresp2));
                resp_len = (uint32_t)sizeof(iresp2);
            } else if (req_hdr.payload_len >= sizeof(struct dijun_npu_infer_req)) {
                struct dijun_npu_infer_req ireq1;
                memcpy(&ireq1, req_buf, sizeof(ireq1));
                struct dijun_npu_infer_v2_req ireq2;
                memset(&ireq2, 0, sizeof(ireq2));
                ireq2.model_handle = ireq1.model_handle;
                ireq2.num_inputs = 1u;
                ireq2.num_outputs = 1u;
                ireq2.perf_level = DIJUN_NPU_PERF_LOW;
                ireq2.flags = ireq1.flags;
                ireq2.inputs[0].offset = ireq1.in_offset;
                ireq2.inputs[0].bytes = ireq1.in_bytes;
                ireq2.outputs[0].offset = ireq1.out_offset;
                ireq2.outputs[0].bytes = ireq1.out_capacity;
                struct dijun_npu_infer_v2_resp iresp2;
                status = npu_handle_infer_multi_Locked(&g_npu, &ireq2, fds, nfds, &iresp2);
                struct dijun_npu_infer_resp iresp1 = {
                    .out_bytes_written = iresp2.out_bytes_written,
                    .latency_us = iresp2.latency_us,
                    .zerocopy_mapped = iresp2.zerocopy_mapped,
                    .backend_hw = iresp2.backend_hw,
                };
                memcpy(resp_buf, &iresp1, sizeof(iresp1));
                resp_len = (uint32_t)sizeof(iresp1);
            } else {
                status = -EINVAL;
            }
            break;
        }
        case DIJUN_NPU_OP_UNLOAD_MODEL: {
            if (nfds != 0u || req_hdr.payload_len < sizeof(struct dijun_npu_unload_req)) {
                status = -EINVAL;
                break;
            }
            struct dijun_npu_unload_req ureq;
            memcpy(&ureq, req_buf, sizeof(ureq));

            struct dijun_npu_unload_resp uresp;
            status = npu_handle_unload_model_Locked(&g_npu, &ureq, &uresp);
            memcpy(resp_buf, &uresp, sizeof(uresp));
            resp_len = (uint32_t)sizeof(uresp);
            break;
        }
        case DIJUN_NPU_OP_SET_FREQ: {
            if (nfds != 0u || req_hdr.payload_len < sizeof(struct dijun_npu_freq_req)) {
                status = -EINVAL;
                break;
            }
            struct dijun_npu_freq_req freq_req;
            memcpy(&freq_req, req_buf, sizeof(freq_req));
            struct dijun_npu_freq_resp freq_resp;
            status = npu_handle_set_freq_Locked(&g_npu, &freq_req, &freq_resp);
            memcpy(resp_buf, &freq_resp, sizeof(freq_resp));
            resp_len = (uint32_t)sizeof(freq_resp);
            break;
        }
        default:
            status = -ENOSYS;
            break;
        }
        pthread_mutex_unlock(&g_npu.lock);

send_and_cleanup:
        npu_close_rx_fds(fds, nfds);

        struct dijun_npu_hdr resp_hdr;
        dijun_npu_hdr_init(&resp_hdr, DIJUN_NPU_MSG_RESP, req_hdr.opcode,
                           req_hdr.req_id, 0u, resp_len, status);
        resp_hdr.version = req_hdr.version;
        if (dijun_npu_send_msg(cfd, &resp_hdr, resp_len ? resp_buf : NULL, NULL, 0u) != 0) {
            break;
        }
    }

    pthread_mutex_lock(&g_npu.lock);
    npu_cleanup_client_slots_Locked(&g_npu, client_id);
    pthread_mutex_unlock(&g_npu.lock);
}

struct npu_client_arg {
    int cfd;
    int slot;
};

static void npu_release_client_fd(int cfd, int slot)
{
    /* Clear active table slot under lock BEFORE close(cfd) to prevent fd close-reuse shutdown race */
    if (slot >= 0 && slot < DIJUN_NPU_MAX_ACTIVE_CLIENTS) {
        pthread_mutex_lock(&g_npu_cfd_lock);
        if (g_npu_active_cfds[slot] == cfd) {
            g_npu_active_cfds[slot] = -1;
        }
        pthread_mutex_unlock(&g_npu_cfd_lock);
    }
    if (cfd >= 0) {
        close(cfd);
    }
}

static void *npu_client_thread(void *arg)
{
    struct npu_client_arg *ca = (struct npu_client_arg *)arg;
    int cfd = ca->cfd;
    int slot = ca->slot;
    free(ca);
    npu_serve_client(cfd);
    npu_release_client_fd(cfd, slot);
    atomic_fetch_sub(&g_npu_active_clients, 1);
    return NULL;
}

static void npu_mkdir_parents(const char *sock_path)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", sock_path);
    mode_t prev = umask(0022);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    umask(prev);
}

void dijun_npu_bridge_set_hw_ops(const struct dijun_npu_hw_ops *custom_ops)
{
    pthread_mutex_lock(&g_npu.lock);
    for (size_t i = 0; i < DIJUN_NPU_MAX_SLOTS; i++) {
        if (g_npu.slots[i].in_use) {
            int urc = npu_unload_slot_Locked(&g_npu, &g_npu.slots[i]);
            if (urc != 0) {
                fprintf(stderr,
                        "dijun_npu_bridge: set_hw_ops slot[%zu] teardown err=%d\n",
                        i, urc);
            }
        }
    }
    g_npu.active_infers = 0u;
    npu_release_idle_hpc_Locked(&g_npu);
    g_npu.umd_dev_faulted = 0;
    g_npu.umd_stream_faulted = 0;
    g_npu.umd_stream_generation = 0u;
    g_npu.umd_destroy_fail_count = 0u;
    g_npu.freq_vote_fail_count = 0u;
    g_npu.task_freq_fail_count = 0u;
    g_npu.rpmsg_verified_live = 0;
    g_npu.mem_map_flags = 0u;
    g_npu.mem_map_flags_passed_mask = 0u;
    g_npu.umd_abi_mode = DIJUN_NPU_ABI_NONE;
    if (custom_ops) {
        g_npu.ops = *custom_ops;
        g_npu.using_custom_ops = 1;
    } else {
        memset(&g_npu.ops, 0, sizeof(g_npu.ops));
        g_npu.using_custom_ops = 0;
    }
    g_npu.probe_done = 0;
    pthread_mutex_unlock(&g_npu.lock);
}

void dijun_npu_bridge_shutdown(void)
{
    npu_shutdown_all_clients();
    /* Wait briefly for detached client threads to exit cleanly before tearing down */
    for (int i = 0; i < 200 && atomic_load(&g_npu_active_clients) > 0; i++) {
        npu_sleep_us(5000u);
    }
    int still_busy = atomic_load(&g_npu_active_clients);
    dijun_npu_bridge_set_hw_ops(NULL);
    pthread_mutex_lock(&g_npu.lock);
    atomic_store_explicit(&g_npu_wake_wfd, -1, memory_order_release);
    if (still_busy == 0) {
        if (g_npu_wake_pipe[0] >= 0) { close(g_npu_wake_pipe[0]); g_npu_wake_pipe[0] = -1; }
        if (g_npu_wake_pipe[1] >= 0) { close(g_npu_wake_pipe[1]); g_npu_wake_pipe[1] = -1; }
        if (g_npu.dl_mz) { dlclose(g_npu.dl_mz); g_npu.dl_mz = NULL; }
        if (g_npu.dl_wrapper) { dlclose(g_npu.dl_wrapper); g_npu.dl_wrapper = NULL; }
        if (g_npu.dl_runtime) { dlclose(g_npu.dl_runtime); g_npu.dl_runtime = NULL; }
        if (g_npu.dl_nbg) { dlclose(g_npu.dl_nbg); g_npu.dl_nbg = NULL; }
    }
    pthread_mutex_unlock(&g_npu.lock);
}

int dijun_npu_bridge_create_listener(const char *sock_path)
{
    const char *sp = (sock_path && sock_path[0]) ? sock_path : DIJUN_NPU_SOCKET_PATH;
    if (strlen(sp) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -ENAMETOOLONG;
    if (npu_validate_path_strict(sp, 0) != 0) return -EINVAL;

    npu_mkdir_parents(sp);
    {
        struct stat existing_st;
        if (lstat(sp, &existing_st) == 0) {
            if (!S_ISSOCK(existing_st.st_mode)) return -EEXIST;
            (void)unlink(sp);
        }
    }

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sp);

    mode_t prev = umask(0111);
    int brc = bind(lfd, (struct sockaddr *)&addr, sizeof(addr));
    umask(prev);
    if (brc != 0) {
        int e = -errno;
        close(lfd);
        return e;
    }
    if (listen(lfd, 32) != 0) {
        int e = -errno;
        close(lfd);
        (void)unlink(sp);
        return e;
    }
    return lfd;
}

void dijun_npu_bridge_request_stop(void)
{
    atomic_store(&g_npu_stop_flag, 1);
    npu_wake_loop_signal();
}

int dijun_npu_bridge_run_loop(int lfd)
{
    atomic_store(&g_npu_stop_flag, 0);
    pthread_mutex_lock(&g_npu_cfd_lock);
    npu_cfds_init_locked();
    pthread_mutex_unlock(&g_npu_cfd_lock);

    pthread_mutex_lock(&g_npu.lock);
    if (g_npu_wake_pipe[0] < 0) {
        if (pipe2(g_npu_wake_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
            atomic_store_explicit(&g_npu_wake_wfd, g_npu_wake_pipe[1], memory_order_release);
        }
    }
    struct dijun_npu_probe_resp init_probe;
    npu_probe_Locked(&g_npu, 0, &init_probe);
    pthread_mutex_unlock(&g_npu.lock);

    int accept_backoff_ms = 50;
    while (!atomic_load(&g_npu_stop_flag)) {
        pthread_mutex_lock(&g_npu.lock);
        int grace_timeout_ms = npu_check_idle_grace_Locked(&g_npu, npu_now_us());
        int wake_rfd = g_npu_wake_pipe[0];
        pthread_mutex_unlock(&g_npu.lock);

        struct pollfd pfds[2];
        int nfds = 0;
        pfds[nfds].fd = lfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        if (wake_rfd >= 0) {
            pfds[nfds].fd = wake_rfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }

        /* 0 Hz idle wakeup when wake_pipe is ready and no idle grace timer is armed */
        int poll_ms = (nfds == 2) ? grace_timeout_ms : ((grace_timeout_ms >= 0 && grace_timeout_ms < 500) ? grace_timeout_ms : 500);
        int prc = poll(pfds, (nfds_t)nfds, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (nfds == 2 && (pfds[1].revents & POLLIN) != 0) {
            uint8_t drain[32];
            while (read(wake_rfd, drain, sizeof(drain)) > 0) {}
        }
        if (atomic_load(&g_npu_stop_flag)) break;
        if (prc == 0) {
            /* Idle grace deadline fired: top of loop will release freq + /dev/hpc-cdev */
            continue;
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLIN) == 0) {
            break;
        }
        if (!(pfds[0].revents & POLLIN)) continue;

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            int ae = errno;
            if (ae == EINTR || ae == EAGAIN || ae == EWOULDBLOCK || ae == ECONNABORTED) continue;
            if (ae == EMFILE || ae == ENFILE || ae == ENOBUFS || ae == ENOMEM) {
                if (wake_rfd >= 0) {
                    struct pollfd wp = { .fd = wake_rfd, .events = POLLIN, .revents = 0 };
                    (void)poll(&wp, 1, accept_backoff_ms);
                } else {
                    npu_sleep_us((uint32_t)accept_backoff_ms * 1000u);
                }
                if (accept_backoff_ms < 500) {
                    accept_backoff_ms *= 2;
                    if (accept_backoff_ms > 500) accept_backoff_ms = 500;
                }
                continue;
            }
            break;
        }
        accept_backoff_ms = 50;

        int slot = -1;
        pthread_mutex_lock(&g_npu_cfd_lock);
        for (int i = 0; i < DIJUN_NPU_MAX_ACTIVE_CLIENTS; i++) {
            if (g_npu_active_cfds[i] < 0) {
                g_npu_active_cfds[i] = cfd;
                slot = i;
                break;
            }
        }
        pthread_mutex_unlock(&g_npu_cfd_lock);
        if (slot < 0) {
            close(cfd);
            if (wake_rfd >= 0) {
                struct pollfd wp = { .fd = wake_rfd, .events = POLLIN, .revents = 0 };
                (void)poll(&wp, 1, 20);
            } else {
                npu_sleep_us(20000u);
            }
            continue;
        }

        struct npu_client_arg *ca = (struct npu_client_arg *)malloc(sizeof(*ca));
        if (!ca) {
            npu_release_client_fd(cfd, slot);
            continue;
        }
        ca->cfd = cfd;
        ca->slot = slot;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        atomic_fetch_add(&g_npu_active_clients, 1);
        if (pthread_create(&th, &attr, npu_client_thread, ca) != 0) {
            atomic_fetch_sub(&g_npu_active_clients, 1);
            free(ca);
            npu_serve_client(cfd);
            npu_release_client_fd(cfd, slot);
        }
        pthread_attr_destroy(&attr);
    }

    npu_shutdown_all_clients();
    pthread_mutex_lock(&g_npu.lock);
    npu_release_idle_hpc_Locked(&g_npu);
    pthread_mutex_unlock(&g_npu.lock);
    return 0;
}

#ifndef DIJUN_NPU_BRIDGE_EMBED
static void npu_sig_handler(int sig)
{
    (void)sig;
    dijun_npu_bridge_request_stop();
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_NPU_SOCKET_PATH;
    const char *npu_root = DIJUN_NPU_ETC_ROOT;
    const char *rcam_in = NULL;
    const char *rcam_out = NULL;
    int probe_once = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--npu-root") == 0 && i + 1 < argc) {
            npu_root = argv[++i];
        } else if (strcmp(argv[i], "--gate-rcam") == 0 && i + 2 < argc) {
            rcam_in = argv[++i];
            rcam_out = argv[++i];
        } else if (strcmp(argv[i], "--probe-once") == 0) {
            probe_once = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stdout,
                    "Usage: dijun_npu_bridge [--socket PATH] [--npu-root DIR] "
                    "[--gate-rcam IN OUT] [--probe-once]\n"
                    "Build: %s\n",
                    g_dijun_npu_bridge_build_tag);
            return 0;
        }
    }

    umask(0022);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = npu_sig_handler;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    pthread_mutex_lock(&g_npu.lock);
    g_npu.ops.npu_etc_root = npu_root;
    struct dijun_npu_probe_resp pr;
    npu_probe_Locked(&g_npu, 1, &pr);
    pthread_mutex_unlock(&g_npu.lock);

    fprintf(stdout,
            "dijun_npu_bridge: rev=r4 ko=%u dev_mask=0x%x boot=%d temp_mc=%d yaml=%u models=%u/%u "
            "bytes=%u dl=%u canary=%u aiawb_allow=%u abi=%u rpmsg_retries=%u rpmsg_err=%u "
            "mmap_flags=0x%x mmap_mask=0x%x freq_mhz=%u wksrc_held=%u stage=0x%x reason=%s\n",
            pr.ko_modules_ready, pr.dev_open_mask, pr.hpc_boot_status, pr.npu_temp_mc,
            pr.yaml_config_valid, pr.models_valid_count, DIJUN_NPU_AIAWB_MODEL_COUNT,
            pr.models_total_bytes, pr.runtime_dl_ready, pr.canary_passed,
            pr.aiawb_gate_allow, pr.umd_abi_mode, pr.rpmsg_retry_count, pr.rpmsg_open_errno,
            pr.mem_map_flags_selected, pr.mem_map_flags_passed_mask, pr.current_freq_mhz,
            pr.hpc_wakelock_held, pr.stage_bitmap, pr.reason);
    fflush(stdout);

    if (rcam_in && rcam_out) {
        int wrc = npu_write_gated_rcam_settings_safe(rcam_in, rcam_out, (int)pr.aiawb_gate_allow);
        fprintf(stdout, "dijun_npu_bridge: gate_rcam enable=%u rc=%d out=%s\n",
                pr.aiawb_gate_allow, wrc, rcam_out);
        fflush(stdout);
    }

    if (probe_once) {
        struct sigaction sa_dfl;
        memset(&sa_dfl, 0, sizeof(sa_dfl));
        sa_dfl.sa_handler = SIG_DFL;
        (void)sigaction(SIGTERM, &sa_dfl, NULL);
        (void)sigaction(SIGINT, &sa_dfl, NULL);
        dijun_npu_bridge_shutdown();
        return pr.aiawb_gate_allow ? 0 : 2;
    }

    if (atomic_load(&g_npu_stop_flag)) {
        struct sigaction sa_dfl;
        memset(&sa_dfl, 0, sizeof(sa_dfl));
        sa_dfl.sa_handler = SIG_DFL;
        (void)sigaction(SIGTERM, &sa_dfl, NULL);
        (void)sigaction(SIGINT, &sa_dfl, NULL);
        dijun_npu_bridge_shutdown();
        return 0;
    }

    int lfd = dijun_npu_bridge_create_listener(sock_path);
    if (lfd < 0) {
        fprintf(stderr, "dijun_npu_bridge: bind %s failed (%d)\n", sock_path, lfd);
        struct sigaction sa_dfl;
        memset(&sa_dfl, 0, sizeof(sa_dfl));
        sa_dfl.sa_handler = SIG_DFL;
        (void)sigaction(SIGTERM, &sa_dfl, NULL);
        (void)sigaction(SIGINT, &sa_dfl, NULL);
        dijun_npu_bridge_shutdown();
        return 1;
    }
    struct stat bound_st;
    int has_bound_st = (lstat(sock_path, &bound_st) == 0 && S_ISSOCK(bound_st.st_mode)) ? 1 : 0;

    if (!atomic_load(&g_npu_stop_flag)) {
        (void)dijun_npu_bridge_run_loop(lfd);
    }
    close(lfd);
    if (has_bound_st) {
        struct stat cur_st;
        if (lstat(sock_path, &cur_st) == 0 && S_ISSOCK(cur_st.st_mode) &&
            cur_st.st_dev == bound_st.st_dev && cur_st.st_ino == bound_st.st_ino) {
            (void)unlink(sock_path);
        }
    }
    {
        struct sigaction sa_dfl;
        memset(&sa_dfl, 0, sizeof(sa_dfl));
        sa_dfl.sa_handler = SIG_DFL;
        (void)sigaction(SIGTERM, &sa_dfl, NULL);
        (void)sigaction(SIGINT, &sa_dfl, NULL);
    }
    dijun_npu_bridge_shutdown();
    return 0;
}
#endif /* DIJUN_NPU_BRIDGE_EMBED */
