/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Bionic Sidecar Mali OpenCL RPC Daemon (dijun_mali_cl_daemon).
 *
 * Runs inside the Android Bionic Sidecar namespace on XRING O1 (Immortalis-G925 MC16),
 * dynamically loads OS4 vendor /mnt/mali_drv/lib64/egl/libGLES_mali.so (or
 * /vendor/lib64/egl/libGLES_mali.so), and serves OHOS musl clients over AF_UNIX
 * stream sockets with SCM_RIGHTS zero-copy DMA-BUF / shared-memory fd passing.
 *
 * Hard gates:
 *   - Zero abort / assert / exit / _exit / terminate / fchmod / fchmodat calls.
 *   - Full PAC+BTI (-mbranch-protection=standard), thread-safe handle table,
 *     and per-session automatic resource reaper on client disconnect.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "mali_cl_rpc_wire.h"
#include "../../r3p5-track-e-gallery-cl-avcodec/include/dijun_mali_cl_vpe_compat.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

static int mcl_create_memfd(const char *name)
{
#ifdef __NR_memfd_create
    return (int)syscall((long)__NR_memfd_create, (long)(uintptr_t)name, (long)MFD_CLOEXEC);
#else
    (void)name;
    return -1;
#endif
}

/* Function pointer table resolved via dlsym from OS4 libGLES_mali.so */
#define MCL_PRELOAD_MAX 6
#define MCL_DAEMON_TAG "mod10s-mali-cl-daemon-r3-20261205"

struct mali_cl_dispatch {
    void *dl_handle;
    void *preload_handles[MCL_PRELOAD_MAX];
    size_t preload_count;
    int   dma_heap_fd;
    int   hw_ready;
    uint32_t platform_count;
    uint32_t compute_units;
    char  device_name[64];

    cl_int (*clGetPlatformIDs)(cl_uint, cl_platform_id *, cl_uint *);
    cl_int (*clGetPlatformInfo)(cl_platform_id, cl_platform_info, size_t, void *, size_t *);
    cl_int (*clGetDeviceIDs)(cl_platform_id, cl_device_type, cl_uint, cl_device_id *, cl_uint *);
    cl_int (*clGetDeviceInfo)(cl_device_id, cl_device_info, size_t, void *, size_t *);
    cl_int (*clRetainDevice)(cl_device_id);
    cl_int (*clReleaseDevice)(cl_device_id);

    cl_context (*clCreateContext)(const cl_context_properties *, cl_uint, const cl_device_id *,
                                  void (*)(const char *, const void *, size_t, void *), void *, cl_int *);
    cl_context (*clCreateContextFromType)(const cl_context_properties *, cl_device_type,
                                          void (*)(const char *, const void *, size_t, void *), void *, cl_int *);
    cl_int (*clRetainContext)(cl_context);
    cl_int (*clReleaseContext)(cl_context);
    cl_int (*clGetContextInfo)(cl_context, cl_context_info, size_t, void *, size_t *);

    cl_command_queue (*clCreateCommandQueue)(cl_context, cl_device_id, cl_command_queue_properties, cl_int *);
    cl_command_queue (*clCreateCommandQueueWithProperties)(cl_context, cl_device_id, const cl_queue_properties *, cl_int *);
    cl_int (*clRetainCommandQueue)(cl_command_queue);
    cl_int (*clReleaseCommandQueue)(cl_command_queue);
    cl_int (*clGetCommandQueueInfo)(cl_command_queue, cl_command_queue_info, size_t, void *, size_t *);
    cl_int (*clFlush)(cl_command_queue);
    cl_int (*clFinish)(cl_command_queue);

    cl_mem (*clCreateBuffer)(cl_context, cl_mem_flags, size_t, void *, cl_int *);
    cl_mem (*clImportMemoryARM)(cl_context, cl_mem_flags, const cl_import_properties_arm *, void *, size_t, cl_int *);
    cl_mem (*clCreateImage)(cl_context, cl_mem_flags, const void *, const void *, void *, cl_int *);
    cl_mem (*clCreateImage2D)(cl_context, cl_mem_flags, const void *, size_t, size_t, size_t, void *, cl_int *);
    cl_mem (*clCreateImage3D)(cl_context, cl_mem_flags, const void *, size_t, size_t, size_t, size_t, size_t, void *, cl_int *);
    cl_int (*clRetainMemObject)(cl_mem);
    cl_int (*clReleaseMemObject)(cl_mem);
    cl_int (*clGetImageInfo)(cl_mem, cl_image_info, size_t, void *, size_t *);

    cl_sampler (*clCreateSampler)(cl_context, cl_bool, cl_addressing_mode, cl_filter_mode, cl_int *);
    cl_sampler (*clCreateSamplerWithProperties)(cl_context, const cl_sampler_properties *, cl_int *);
    cl_int (*clRetainSampler)(cl_sampler);
    cl_int (*clReleaseSampler)(cl_sampler);
    cl_int (*clGetSamplerInfo)(cl_sampler, cl_sampler_info, size_t, void *, size_t *);

    cl_int (*clEnqueueReadBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueReadImage)(cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueWriteImage)(cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueCopyImage)(cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueCopyBufferToImage)(cl_command_queue, cl_mem, cl_mem, size_t, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueCopyImageToBuffer)(cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, size_t, cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueFillImage)(cl_command_queue, cl_mem, const void *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);

    cl_program (*clCreateProgramWithSource)(cl_context, cl_uint, const char **, const size_t *, cl_int *);
    cl_program (*clCreateProgramWithBinary)(cl_context, cl_uint, const cl_device_id *, const size_t *, const unsigned char **, cl_int *, cl_int *);
    cl_int (*clRetainProgram)(cl_program);
    cl_int (*clReleaseProgram)(cl_program);
    cl_int (*clBuildProgram)(cl_program, cl_uint, const cl_device_id *, const char *, void (*)(cl_program, void *), void *);
    cl_int (*clGetProgramInfo)(cl_program, cl_program_info, size_t, void *, size_t *);
    cl_int (*clGetProgramBuildInfo)(cl_program, cl_device_id, cl_program_build_info, size_t, void *, size_t *);

    cl_kernel (*clCreateKernel)(cl_program, const char *, cl_int *);
    cl_int (*clRetainKernel)(cl_kernel);
    cl_int (*clReleaseKernel)(cl_kernel);
    cl_int (*clSetKernelArg)(cl_kernel, cl_uint, size_t, const void *);
    cl_int (*clGetKernelWorkGroupInfo)(cl_kernel, cl_device_id, cl_kernel_work_group_info, size_t, void *, size_t *);
    cl_int (*clEnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);

    cl_int (*clWaitForEvents)(cl_uint, const cl_event *);
    cl_int (*clRetainEvent)(cl_event);
    cl_int (*clReleaseEvent)(cl_event);
    cl_int (*clGetEventInfo)(cl_event, cl_event_info, size_t, void *, size_t *);
    cl_int (*clGetEventProfilingInfo)(cl_event, cl_profiling_info, size_t, void *, size_t *);
    void  *(*clGetExtensionFunctionAddress)(const char *);
};

#define MCL_MAX_HANDLES      2048
#define MCL_MAX_QUEUE_HEALS  4u
#ifndef CL_CONTEXT_REFERENCE_COUNT
#define CL_CONTEXT_REFERENCE_COUNT 0x1080u
#endif
#ifndef CL_QUEUE_REFERENCE_COUNT
#define CL_QUEUE_REFERENCE_COUNT   0x1092u
#endif
#ifndef CL_QUEUE_PROPERTIES
#define CL_QUEUE_PROPERTIES        0x1093u
#endif
#ifndef CL_QUEUE_ON_DEVICE
#define CL_QUEUE_ON_DEVICE         (1ull << 2)
#endif

struct mcl_srv_slot {
    uint32_t kind;
    uint32_t gen;
    uint32_t session_id; /* 0 = global persistent (platform/device) */
    uint32_t refcount;
    uint32_t in_flight;
    uint32_t pending_destroy;
    void    *real_ptr;
    /* Extra backing state for MCL_HT_MEM */
    int      shm_fd;
    int      is_zero_copy_dmabuf;
    void    *shm_ptr;
    size_t   shm_map_len;
    size_t   buf_size;
    /* Extra state for MCL_HT_PROGRAM Maleoon VPE compatibility cache (#7B) */
    uint8_t  vpe_compat_flags;
    uint8_t  vpe_cache_key[32];
    /* Queue / Program / Kernel context tracking & bounded -36 CSF queue heal (R4-01) */
    uint64_t ctx_handle;
    uint64_t dev_handle;
    uint32_t q_ctx_slot_idx;
    uint32_t q_ctx_gen;
    uint64_t q_properties;
    uint64_t q_extra_key;
    uint64_t q_extra_val;
    uint32_t q_with_props;
    uint32_t q_prop_words;
    uint64_t q_raw_props[64];
    uint32_t q_heal_count;
    uint32_t q_retired_count;
    void    *q_retired_ptrs[MCL_MAX_QUEUE_HEALS];
};

static uint64_t g_ndrange_diag_seq = 0ull;
static uint64_t g_ndrange_diag_last_ns = 0ull;

static uint64_t mcl_srv_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ull;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ull) + (uint64_t)ts.tv_nsec;
}

static cl_int mcl_invalid_handle_err(uint32_t kind)
{
    switch (kind) {
    case MCL_HT_PLATFORM: return CL_INVALID_PLATFORM;
    case MCL_HT_DEVICE:   return CL_INVALID_DEVICE;
    case MCL_HT_CONTEXT:  return CL_INVALID_CONTEXT;
    case MCL_HT_QUEUE:    return CL_INVALID_COMMAND_QUEUE;
    case MCL_HT_MEM:      return CL_INVALID_MEM_OBJECT;
    case MCL_HT_PROGRAM:  return CL_INVALID_PROGRAM;
    case MCL_HT_KERNEL:   return CL_INVALID_KERNEL;
    case MCL_HT_EVENT:    return CL_INVALID_EVENT;
    case MCL_HT_SAMPLER:  return CL_INVALID_SAMPLER;
    default:              return CL_INVALID_VALUE;
    }
}

static uint64_t mcl_extract_qprops_mask(uint32_t with_props,
                                        uint64_t legacy_props,
                                        const uint64_t *raw_props,
                                        uint32_t prop_words)
{
    if (!with_props) {
        return legacy_props;
    }
    uint64_t mask = 0ull;
    if (raw_props != NULL && prop_words > 0u) {
        for (uint32_t i = 0u; i < prop_words && raw_props[i] != 0ull; i += 2u) {
            if (i + 1u >= prop_words) break;
            if (raw_props[i] == (uint64_t)CL_QUEUE_PROPERTIES) {
                mask |= raw_props[i + 1u];
            }
        }
    }
    return mask;
}

static void mcl_extract_qextra_prop(uint32_t with_props,
                                    const uint64_t *raw_props,
                                    uint32_t prop_words,
                                    uint64_t *out_key,
                                    uint64_t *out_val)
{
    uint64_t k = 0ull, v = 0ull;
    if (with_props && raw_props != NULL && prop_words > 0u) {
        for (uint32_t i = 0u; i < prop_words && raw_props[i] != 0ull; i += 2u) {
            if (i + 1u >= prop_words) break;
            if (raw_props[i] != (uint64_t)CL_QUEUE_PROPERTIES) {
                k = raw_props[i];
                v = raw_props[i + 1u];
                break;
            }
        }
    }
    if (out_key != NULL) *out_key = k;
    if (out_val != NULL) *out_val = v;
}

static void mcl_log_ndrange_diag(uint32_t session_id,
                                 uint64_t qh,
                                 const void *rq,
                                 uint64_t qprops,
                                 uint64_t qext_k,
                                 uint64_t qext_v,
                                 int ctx_match,
                                 cl_int st,
                                 int healed)
{
    uint64_t seq = __atomic_add_fetch(&g_ndrange_diag_seq, 1ull, __ATOMIC_RELAXED);
    uint64_t now = mcl_srv_now_ns();
    uint64_t prev = __atomic_load_n(&g_ndrange_diag_last_ns, __ATOMIC_RELAXED);
    if (seq > 16ull && (seq % 64ull) != 0ull && now >= prev && (now - prev) < 5000000000ull) {
        return;
    }
    __atomic_store_n(&g_ndrange_diag_last_ns, now, __ATOMIC_RELAXED);
    char line[320];
    int n = snprintf(line, sizeof(line),
                     "mali_cl_daemon: ndrange_err session_id=%u qh=0x%llx rq=%p qprops=0x%llx qext=0x%llx:0x%llx ctx_match=%d st=%d healed=%d\n",
                     session_id,
                     (unsigned long long)qh,
                     rq,
                     (unsigned long long)qprops,
                     (unsigned long long)qext_k,
                     (unsigned long long)qext_v,
                     ctx_match,
                     (int)st,
                     healed);
    if (n <= 0) return;
    size_t len = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1u);
    ssize_t w = write(STDERR_FILENO, line, len);
    (void)w;
    const char *dpath = getenv("DIJUN_MALI_CL_DIAG_LOG");
    if (dpath != NULL && dpath[0] == '/' && strstr(dpath, "..") == NULL) {
        int dfd = open(dpath, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0640);
        if (dfd >= 0) {
            struct stat dst;
            if (fstat(dfd, &dst) == 0 && S_ISREG(dst.st_mode)) {
                ssize_t dw = write(dfd, line, len);
                (void)dw;
            }
            close(dfd);
        }
    }
}

static struct mali_cl_dispatch g_cl;
static pthread_mutex_t g_tbl_lock = PTHREAD_MUTEX_INITIALIZER;
static struct mcl_srv_slot g_slots[MCL_MAX_HANDLES];
static uint32_t g_next_gen = 1u;
static int g_stop_flag = 0;
static int g_shutting_down = 0;
static int g_wake_efd = -1;
static int g_wake_pipe[2] = { -1, -1 };
static int g_wake_pipe_wfd = -1;
static int g_active_workers = 0;

static void mcl_wake_signal(void)
{
    int efd = __atomic_load_n(&g_wake_efd, __ATOMIC_ACQUIRE);
    if (efd >= 0) {
        uint64_t one = 1ull;
        ssize_t r = write(efd, &one, sizeof(one));
        (void)r;
        return;
    }
    int pw = __atomic_load_n(&g_wake_pipe_wfd, __ATOMIC_ACQUIRE);
    if (pw >= 0) {
        uint8_t b = 1u;
        ssize_t r = write(pw, &b, 1u);
        (void)r;
    }
}

static int mcl_wake_read_fd(void)
{
    int efd = __atomic_load_n(&g_wake_efd, __ATOMIC_ACQUIRE);
    if (efd >= 0) {
        return efd;
    }
    return __atomic_load_n(&g_wake_pipe[0], __ATOMIC_ACQUIRE);
}

static void mcl_wake_drain(void)
{
    int efd = __atomic_load_n(&g_wake_efd, __ATOMIC_ACQUIRE);
    if (efd >= 0) {
        uint64_t cnt = 0ull;
        while (read(efd, &cnt, sizeof(cnt)) > 0) {}
        return;
    }
    int pr = __atomic_load_n(&g_wake_pipe[0], __ATOMIC_ACQUIRE);
    if (pr >= 0) {
        uint8_t buf[32];
        while (read(pr, buf, sizeof(buf)) > 0) {}
    }
}

static void mcl_wake_init(void)
{
    int efd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd >= 0) {
        __atomic_store_n(&g_wake_efd, efd, __ATOMIC_RELEASE);
        return;
    }
    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0) {
        __atomic_store_n(&g_wake_pipe[0], pfd[0], __ATOMIC_RELEASE);
        g_wake_pipe[1] = pfd[1];
        __atomic_store_n(&g_wake_pipe_wfd, pfd[1], __ATOMIC_RELEASE);
    }
}

static void mcl_wake_close(void)
{
    int efd = __atomic_exchange_n(&g_wake_efd, -1, __ATOMIC_ACQ_REL);
    if (efd >= 0) {
        close(efd);
    }
    int pw = __atomic_exchange_n(&g_wake_pipe_wfd, -1, __ATOMIC_ACQ_REL);
    int pr = __atomic_exchange_n(&g_wake_pipe[0], -1, __ATOMIC_ACQ_REL);
    g_wake_pipe[1] = -1;
    if (pw >= 0) {
        close(pw);
    }
    if (pr >= 0) {
        close(pr);
    }
}

static void mcl_wait_backoff_ms(int backoff_ms)
{
    if (backoff_ms <= 0) return;
    int wrfd = mcl_wake_read_fd();
    struct pollfd pfd;
    if (wrfd >= 0) {
        pfd.fd = wrfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, backoff_ms);
        if (rc > 0 && (pfd.revents & POLLIN) != 0) {
            mcl_wake_drain();
        }
    } else {
        (void)poll(NULL, 0, backoff_ms);
    }
}

static int mcl_validate_sock_path(const char *path, size_t max_len)
{
    if (path == NULL || path[0] == '\0') return -1;
    size_t len = strlen(path);
    if (len == 0u || len >= max_len) return -1;
    if (path[len - 1u] == '/') return -1;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) return -1;
    }
    const char *p = (path[0] == '/') ? (path + 1) : path;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0u || clen > 255u) return -1;
        if ((clen == 1u && p[0] == '.') ||
            (clen == 2u && p[0] == '.' && p[1] == '.')) {
            return -1;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return 0;
}

static void mcl_unload_driver(void)
{
    if (g_cl.dma_heap_fd >= 0) {
        close(g_cl.dma_heap_fd);
        g_cl.dma_heap_fd = -1;
    }
    if (g_cl.dl_handle != NULL) {
        dlclose(g_cl.dl_handle);
        g_cl.dl_handle = NULL;
    }
    while (g_cl.preload_count > 0u) {
        g_cl.preload_count--;
        if (g_cl.preload_handles[g_cl.preload_count] != NULL) {
            dlclose(g_cl.preload_handles[g_cl.preload_count]);
            g_cl.preload_handles[g_cl.preload_count] = NULL;
        }
    }
    g_cl.hw_ready = 0;
}

static void mcl_sig_handler(int sig)
{
    (void)sig;
    __atomic_store_n(&g_stop_flag, 1, __ATOMIC_RELEASE);
    mcl_wake_signal();
}

#define RESOLVE_SYM(dst, name, required) do { \
    void *sym_p = dlsym(g_cl.dl_handle, name); \
    if (sym_p == NULL && g_cl.clGetExtensionFunctionAddress != NULL) { \
        sym_p = g_cl.clGetExtensionFunctionAddress(name); \
    } \
    if (sym_p == NULL && (required)) { \
        fprintf(stderr, "mali_cl_daemon: missing required symbol %s\n", name); \
        mcl_unload_driver(); \
        return -1; \
    } \
    memcpy(&(dst), &sym_p, sizeof(sym_p)); \
} while (0)

static uint64_t mcl_register_or_find_global_locked(uint32_t kind, void *real_ptr)
{
    if (real_ptr == NULL) {
        return 0ull;
    }
    for (uint32_t i = 1u; i < MCL_MAX_HANDLES; i++) {
        if (g_slots[i].kind == kind && g_slots[i].session_id == 0u &&
            g_slots[i].real_ptr == real_ptr) {
            return mcl_make_handle(kind, g_slots[i].gen, i);
        }
    }
    for (uint32_t i = 1u; i < MCL_MAX_HANDLES; i++) {
        if (g_slots[i].kind == MCL_HT_NONE) {
            uint32_t gen = g_next_gen++;
            if (gen == 0u || gen > 0xFFFFFFu) {
                g_next_gen = 1u;
                gen = 1u;
            }
            memset(&g_slots[i], 0, sizeof(g_slots[i]));
            g_slots[i].kind = kind;
            g_slots[i].gen = gen;
            g_slots[i].session_id = 0u;
            g_slots[i].refcount = 1u;
            g_slots[i].real_ptr = real_ptr;
            g_slots[i].shm_fd = -1;
            return mcl_make_handle(kind, gen, i);
        }
    }
    return 0ull;
}

static uint64_t mcl_alloc_session_handle_locked(uint32_t kind, uint32_t session_id, void *real_ptr)
{
    if (real_ptr == NULL) {
        return 0ull;
    }
    for (uint32_t i = 1u; i < MCL_MAX_HANDLES; i++) {
        if (g_slots[i].kind == MCL_HT_NONE) {
            uint32_t gen = g_next_gen++;
            if (gen == 0u || gen > 0xFFFFFFu) {
                g_next_gen = 1u;
                gen = 1u;
            }
            memset(&g_slots[i], 0, sizeof(g_slots[i]));
            g_slots[i].kind = kind;
            g_slots[i].gen = gen;
            g_slots[i].session_id = session_id;
            g_slots[i].refcount = 1u;
            g_slots[i].real_ptr = real_ptr;
            g_slots[i].shm_fd = -1;
            return mcl_make_handle(kind, gen, i);
        }
    }
    return 0ull;
}

static struct mcl_srv_slot *mcl_lookup_slot_locked(uint64_t h, uint32_t expected_kind)
{
    if (!mcl_is_tagged_handle(h, expected_kind)) {
        return NULL;
    }
    uint32_t idx = mcl_handle_slot(h);
    uint32_t gen = mcl_handle_gen(h);
    if (idx == 0u || idx >= MCL_MAX_HANDLES) {
        return NULL;
    }
    struct mcl_srv_slot *s = &g_slots[idx];
    if (s->kind == MCL_HT_NONE || s->gen != gen || s->pending_destroy != 0u) {
        return NULL;
    }
    if (expected_kind != 0u && s->kind != expected_kind) {
        return NULL;
    }
    return s;
}

static struct mcl_srv_slot *mcl_lookup_slot_session_locked(uint64_t h,
                                                           uint32_t expected_kind,
                                                           uint32_t session_id)
{
    struct mcl_srv_slot *s = mcl_lookup_slot_locked(h, expected_kind);
    if (s == NULL) {
        return NULL;
    }
    if (s->session_id != 0u && s->session_id != session_id) {
        return NULL;
    }
    return s;
}

static uint64_t mcl_find_handle_by_real_locked(uint32_t kind, uint32_t session_id, void *real_ptr)
{
    if (real_ptr == NULL) {
        return 0ull;
    }
    for (uint32_t i = 1u; i < MCL_MAX_HANDLES; i++) {
        if (g_slots[i].kind == kind && g_slots[i].real_ptr == real_ptr &&
            (g_slots[i].session_id == 0u || g_slots[i].session_id == session_id)) {
            return mcl_make_handle(kind, g_slots[i].gen, i);
        }
    }
    if (kind == MCL_HT_PLATFORM || kind == MCL_HT_DEVICE) {
        return mcl_register_or_find_global_locked(kind, real_ptr);
    }
    return 0ull;
}

static void mcl_destroy_slot_resources(struct mcl_srv_slot *copy)
{
    if (copy->real_ptr != NULL) {
        switch (copy->kind) {
        case MCL_HT_EVENT:
            if (g_cl.clReleaseEvent != NULL) (void)g_cl.clReleaseEvent(copy->real_ptr);
            break;
        case MCL_HT_KERNEL:
            if (g_cl.clReleaseKernel != NULL) (void)g_cl.clReleaseKernel(copy->real_ptr);
            break;
        case MCL_HT_PROGRAM:
            if (g_cl.clReleaseProgram != NULL) (void)g_cl.clReleaseProgram(copy->real_ptr);
            break;
        case MCL_HT_SAMPLER:
            if (g_cl.clReleaseSampler != NULL) (void)g_cl.clReleaseSampler(copy->real_ptr);
            break;
        case MCL_HT_MEM:
            if (g_cl.clReleaseMemObject != NULL) (void)g_cl.clReleaseMemObject(copy->real_ptr);
            break;
        case MCL_HT_QUEUE:
            if (g_cl.clReleaseCommandQueue != NULL) {
                (void)g_cl.clReleaseCommandQueue(copy->real_ptr);
                for (uint32_t ri = 0u; ri < copy->q_retired_count && ri < MCL_MAX_QUEUE_HEALS; ri++) {
                    if (copy->q_retired_ptrs[ri] != NULL) {
                        (void)g_cl.clReleaseCommandQueue(copy->q_retired_ptrs[ri]);
                    }
                }
            }
            break;
        case MCL_HT_CONTEXT:
            if (g_cl.clReleaseContext != NULL) (void)g_cl.clReleaseContext(copy->real_ptr);
            break;
        default:
            break;
        }
    }
    if (copy->shm_ptr != NULL && copy->shm_ptr != MAP_FAILED) {
        munmap(copy->shm_ptr, copy->shm_map_len);
    }
    if (copy->shm_fd >= 0) {
        close(copy->shm_fd);
    }
}

static void mcl_release_inflight_slot(uint32_t idx, uint32_t gen)
{
    while (idx > 0u && idx < MCL_MAX_HANDLES) {
        struct mcl_srv_slot victim;
        int do_destroy = 0;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *s = &g_slots[idx];
        if (s->kind != MCL_HT_NONE && s->gen == gen) {
            if (s->in_flight > 0u) {
                s->in_flight--;
            }
            if (s->in_flight == 0u && s->pending_destroy != 0u) {
                victim = *s;
                memset(s, 0, sizeof(*s));
                s->shm_fd = -1;
                do_destroy = 1;
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (!do_destroy) {
            break;
        }
        mcl_destroy_slot_resources(&victim);
        if (victim.kind == MCL_HT_QUEUE && victim.q_ctx_slot_idx > 0u) {
            idx = victim.q_ctx_slot_idx;
            gen = victim.q_ctx_gen;
        } else {
            break;
        }
    }
}

static void mcl_destroy_slot_and_parents(struct mcl_srv_slot *copy)
{
    mcl_destroy_slot_resources(copy);
    if (copy->kind == MCL_HT_QUEUE && copy->q_ctx_slot_idx > 0u) {
        mcl_release_inflight_slot(copy->q_ctx_slot_idx, copy->q_ctx_gen);
    }
}

static void mcl_reap_session(uint32_t session_id)
{
    static const uint32_t destroy_order[] = {
        MCL_HT_EVENT, MCL_HT_KERNEL, MCL_HT_PROGRAM,
        MCL_HT_SAMPLER, MCL_HT_MEM, MCL_HT_QUEUE, MCL_HT_CONTEXT
    };
    for (size_t pass = 0; pass < sizeof(destroy_order) / sizeof(destroy_order[0]); pass++) {
        uint32_t target_kind = destroy_order[pass];
        for (uint32_t i = 1u; i < MCL_MAX_HANDLES; i++) {
            struct mcl_srv_slot victim;
            int found = 0;
            pthread_mutex_lock(&g_tbl_lock);
            if (g_slots[i].kind == target_kind && g_slots[i].session_id == session_id) {
                if (g_slots[i].in_flight > 0u) {
                    g_slots[i].refcount = 0u;
                    g_slots[i].pending_destroy = 1u;
                } else {
                    victim = g_slots[i];
                    memset(&g_slots[i], 0, sizeof(g_slots[i]));
                    g_slots[i].shm_fd = -1;
                    found = 1;
                }
            }
            pthread_mutex_unlock(&g_tbl_lock);
            if (found) {
                mcl_destroy_slot_and_parents(&victim);
            }
        }
    }
}

static int mcl_load_mali_driver(const char *explicit_blob)
{
    memset(&g_cl, 0, sizeof(g_cl));
    g_cl.dma_heap_fd = -1;
    for (uint32_t i = 0u; i < MCL_MAX_HANDLES; i++) {
        g_slots[i].shm_fd = -1;
    }

    const char *skip_dev = getenv("DIJUN_MALI_CL_SKIP_DEV_CHECK");
    if (skip_dev == NULL || strcmp(skip_dev, "1") != 0) {
        if (access("/dev/mali0", R_OK | W_OK) != 0) {
            fprintf(stderr, "mali_cl_daemon: /dev/mali0 not accessible (%s)\n", strerror(errno));
            return -1;
        }
    }

    /*
     * R2 Sidecar ABI guard: pin Sidecar /system/lib64 core libraries BEFORE dlopen(libGLES_mali.so)
     * so /vendor/lib64/{libbinder.so,libc++.so,...} can never shadow /system/lib64 libs needed by
     * /system/lib64/libbinder_ndk.so (BBinder::setTransactionCodeMap) and /system/lib64/liblog.so.
     */
    if (skip_dev == NULL || strcmp(skip_dev, "1") != 0) {
        static const char *const k_sys_pin[MCL_PRELOAD_MAX] = {
            "/system/lib64/libc++.so",
            "/system/lib64/libbase.so",
            "/system/lib64/libcutils.so",
            "/system/lib64/libutils.so",
            "/system/lib64/libbinder.so",
            "/system/lib64/libbinder_ndk.so",
        };
        for (size_t pi = 0; pi < MCL_PRELOAD_MAX; pi++) {
            if (access(k_sys_pin[pi], R_OK) == 0) {
                void *ph = dlopen(k_sys_pin[pi], RTLD_NOW | RTLD_GLOBAL);
                if (ph != NULL && g_cl.preload_count < MCL_PRELOAD_MAX) {
                    g_cl.preload_handles[g_cl.preload_count++] = ph;
                } else if (ph == NULL) {
                    fprintf(stderr, "mali_cl_daemon: warn preload %s failed: %s\n",
                            k_sys_pin[pi], dlerror());
                }
            }
        }
    }

    const char *candidates[5];
    size_t ncand = 0;
    if (explicit_blob != NULL && explicit_blob[0] != '\0') {
        candidates[ncand++] = explicit_blob;
    }
    const char *env_blob = getenv("DIJUN_MALI_CL_BLOB");
    if (env_blob != NULL && env_blob[0] != '\0') {
        candidates[ncand++] = env_blob;
    }
    candidates[ncand++] = "/vendor/lib64/mali_hybris/libGLES_mali.so";
    candidates[ncand++] = "/mnt/mali_drv/lib64/egl/libGLES_mali.so";
    candidates[ncand++] = "/vendor/lib64/egl/libGLES_mali.so";

    for (size_t i = 0; i < ncand; i++) {
        g_cl.dl_handle = dlopen(candidates[i], RTLD_NOW | RTLD_LOCAL);
        if (g_cl.dl_handle != NULL) {
            fprintf(stderr, "mali_cl_daemon: loaded OpenCL driver from %s (tag=%s)\n",
                    candidates[i], MCL_DAEMON_TAG);
            break;
        }
        fprintf(stderr, "mali_cl_daemon: candidate[%zu] %s failed: %s\n",
                i, candidates[i], dlerror());
    }
    if (g_cl.dl_handle == NULL) {
        fprintf(stderr, "mali_cl_daemon: all %zu Mali OpenCL driver candidates failed\n", ncand);
        mcl_unload_driver();
        return -1;
    }

    {
        void *ext_fn = dlsym(g_cl.dl_handle, "clGetExtensionFunctionAddress");
        memcpy(&g_cl.clGetExtensionFunctionAddress, &ext_fn, sizeof(ext_fn));
    }

    RESOLVE_SYM(g_cl.clGetPlatformIDs, "clGetPlatformIDs", 1);
    RESOLVE_SYM(g_cl.clGetPlatformInfo, "clGetPlatformInfo", 1);
    RESOLVE_SYM(g_cl.clGetDeviceIDs, "clGetDeviceIDs", 1);
    RESOLVE_SYM(g_cl.clGetDeviceInfo, "clGetDeviceInfo", 1);
    RESOLVE_SYM(g_cl.clRetainDevice, "clRetainDevice", 0);
    RESOLVE_SYM(g_cl.clReleaseDevice, "clReleaseDevice", 0);
    RESOLVE_SYM(g_cl.clCreateContext, "clCreateContext", 1);
    RESOLVE_SYM(g_cl.clCreateContextFromType, "clCreateContextFromType", 1);
    RESOLVE_SYM(g_cl.clRetainContext, "clRetainContext", 1);
    RESOLVE_SYM(g_cl.clReleaseContext, "clReleaseContext", 1);
    RESOLVE_SYM(g_cl.clGetContextInfo, "clGetContextInfo", 1);
    RESOLVE_SYM(g_cl.clCreateCommandQueue, "clCreateCommandQueue", 1);
    RESOLVE_SYM(g_cl.clCreateCommandQueueWithProperties, "clCreateCommandQueueWithProperties", 0);
    RESOLVE_SYM(g_cl.clRetainCommandQueue, "clRetainCommandQueue", 1);
    RESOLVE_SYM(g_cl.clReleaseCommandQueue, "clReleaseCommandQueue", 1);
    RESOLVE_SYM(g_cl.clGetCommandQueueInfo, "clGetCommandQueueInfo", 1);
    RESOLVE_SYM(g_cl.clFlush, "clFlush", 1);
    RESOLVE_SYM(g_cl.clFinish, "clFinish", 1);
    RESOLVE_SYM(g_cl.clCreateBuffer, "clCreateBuffer", 1);
    RESOLVE_SYM(g_cl.clImportMemoryARM, "clImportMemoryARM", 0);
    RESOLVE_SYM(g_cl.clCreateImage, "clCreateImage", 0);
    RESOLVE_SYM(g_cl.clCreateImage2D, "clCreateImage2D", 0);
    RESOLVE_SYM(g_cl.clCreateImage3D, "clCreateImage3D", 0);
    RESOLVE_SYM(g_cl.clRetainMemObject, "clRetainMemObject", 1);
    RESOLVE_SYM(g_cl.clReleaseMemObject, "clReleaseMemObject", 1);
    RESOLVE_SYM(g_cl.clGetImageInfo, "clGetImageInfo", 0);
    RESOLVE_SYM(g_cl.clCreateSampler, "clCreateSampler", 0);
    RESOLVE_SYM(g_cl.clCreateSamplerWithProperties, "clCreateSamplerWithProperties", 0);
    RESOLVE_SYM(g_cl.clRetainSampler, "clRetainSampler", 0);
    RESOLVE_SYM(g_cl.clReleaseSampler, "clReleaseSampler", 0);
    RESOLVE_SYM(g_cl.clGetSamplerInfo, "clGetSamplerInfo", 0);
    RESOLVE_SYM(g_cl.clEnqueueReadBuffer, "clEnqueueReadBuffer", 1);
    RESOLVE_SYM(g_cl.clEnqueueWriteBuffer, "clEnqueueWriteBuffer", 1);
    RESOLVE_SYM(g_cl.clEnqueueReadImage, "clEnqueueReadImage", 0);
    RESOLVE_SYM(g_cl.clEnqueueWriteImage, "clEnqueueWriteImage", 0);
    RESOLVE_SYM(g_cl.clEnqueueCopyImage, "clEnqueueCopyImage", 0);
    RESOLVE_SYM(g_cl.clEnqueueCopyBufferToImage, "clEnqueueCopyBufferToImage", 0);
    RESOLVE_SYM(g_cl.clEnqueueCopyImageToBuffer, "clEnqueueCopyImageToBuffer", 0);
    RESOLVE_SYM(g_cl.clEnqueueFillImage, "clEnqueueFillImage", 0);
    RESOLVE_SYM(g_cl.clCreateProgramWithSource, "clCreateProgramWithSource", 1);
    RESOLVE_SYM(g_cl.clCreateProgramWithBinary, "clCreateProgramWithBinary", 1);
    RESOLVE_SYM(g_cl.clRetainProgram, "clRetainProgram", 1);
    RESOLVE_SYM(g_cl.clReleaseProgram, "clReleaseProgram", 1);
    RESOLVE_SYM(g_cl.clBuildProgram, "clBuildProgram", 1);
    RESOLVE_SYM(g_cl.clGetProgramInfo, "clGetProgramInfo", 1);
    RESOLVE_SYM(g_cl.clGetProgramBuildInfo, "clGetProgramBuildInfo", 1);
    RESOLVE_SYM(g_cl.clCreateKernel, "clCreateKernel", 1);
    RESOLVE_SYM(g_cl.clRetainKernel, "clRetainKernel", 1);
    RESOLVE_SYM(g_cl.clReleaseKernel, "clReleaseKernel", 1);
    RESOLVE_SYM(g_cl.clSetKernelArg, "clSetKernelArg", 1);
    RESOLVE_SYM(g_cl.clGetKernelWorkGroupInfo, "clGetKernelWorkGroupInfo", 1);
    RESOLVE_SYM(g_cl.clEnqueueNDRangeKernel, "clEnqueueNDRangeKernel", 1);
    RESOLVE_SYM(g_cl.clWaitForEvents, "clWaitForEvents", 1);
    RESOLVE_SYM(g_cl.clRetainEvent, "clRetainEvent", 1);
    RESOLVE_SYM(g_cl.clReleaseEvent, "clReleaseEvent", 1);
    RESOLVE_SYM(g_cl.clGetEventInfo, "clGetEventInfo", 1);
    RESOLVE_SYM(g_cl.clGetEventProfilingInfo, "clGetEventProfilingInfo", 1);

    cl_uint nplat = 0u;
    cl_platform_id plat0 = NULL;
    if (g_cl.clGetPlatformIDs(1u, &plat0, &nplat) != CL_SUCCESS || nplat == 0u || plat0 == NULL) {
        fprintf(stderr, "mali_cl_daemon: clGetPlatformIDs returned 0 platforms\n");
        mcl_unload_driver();
        return -1;
    }
    g_cl.platform_count = nplat;

    pthread_mutex_lock(&g_tbl_lock);
    (void)mcl_register_or_find_global_locked(MCL_HT_PLATFORM, plat0);
    pthread_mutex_unlock(&g_tbl_lock);

    cl_device_id dev0 = NULL;
    cl_uint ndev = 0u;
    /* CL_DEVICE_TYPE_ALL = 0xFFFFFFFF */
    if (g_cl.clGetDeviceIDs(plat0, 0xFFFFFFFFull, 1u, &dev0, &ndev) == CL_SUCCESS && dev0 != NULL) {
        pthread_mutex_lock(&g_tbl_lock);
        (void)mcl_register_or_find_global_locked(MCL_HT_DEVICE, dev0);
        pthread_mutex_unlock(&g_tbl_lock);
        /* CL_DEVICE_MAX_COMPUTE_UNITS = 0x1002, CL_DEVICE_NAME = 0x102B */
        cl_uint cu = 0u;
        if (g_cl.clGetDeviceInfo(dev0, 0x1002u, sizeof(cu), &cu, NULL) == CL_SUCCESS) {
            g_cl.compute_units = cu;
        }
        (void)g_cl.clGetDeviceInfo(dev0, 0x102Bu, sizeof(g_cl.device_name) - 1u,
                                   g_cl.device_name, NULL);
    }

    g_cl.dma_heap_fd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    g_cl.hw_ready = 1;
    fprintf(stderr, "mali_cl_daemon: GPU ready (%s, %u CUs, clImportMemoryARM=%d, dma_heap=%d)\n",
            g_cl.device_name[0] ? g_cl.device_name : "Mali-GPU",
            g_cl.compute_units, g_cl.clImportMemoryARM != NULL ? 1 : 0,
            g_cl.dma_heap_fd >= 0 ? 1 : 0);
    return 0;
}

static int srv_send_all(int fd, const void *buf, size_t len, int attach_fd)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    int first_with_fd = (attach_fd >= 0) ? 1 : 0;

    while (sent < len) {
        struct iovec iov;
        iov.iov_base = (void *)(uintptr_t)(p + sent);
        iov.iov_len = len - sent;

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } cmsg_u;

        if (first_with_fd) {
            memset(&cmsg_u, 0, sizeof(cmsg_u));
            msg.msg_control = cmsg_u.buf;
            msg.msg_controllen = sizeof(cmsg_u.buf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &attach_fd, sizeof(int));
        }

        ssize_t n = sendmsg(fd, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                    return -1;
                }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfds[2];
                nfds_t nf = 0;
                pfds[nf].fd = fd;
                pfds[nf].events = POLLOUT;
                pfds[nf].revents = 0;
                nf++;
                int wrfd = mcl_wake_read_fd();
                if (wrfd >= 0) {
                    pfds[nf].fd = wrfd;
                    pfds[nf].events = POLLIN;
                    pfds[nf].revents = 0;
                    nf++;
                }
                int pr = poll(pfds, nf, 5000);
                if (pr < 0) {
                    if (errno == EINTR && !__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                        continue;
                    }
                    return -1;
                }
                if (pr == 0 || __atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                    return -1;
                }
                if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                    (pfds[0].revents & POLLOUT) == 0) {
                    return -1;
                }
                if ((pfds[0].revents & POLLOUT) == 0) {
                    if (nf == 2 && (pfds[1].revents & POLLIN) != 0) {
                        /* Only wake during shutdown; avoid 100% CPU busy-spin on stale eventfd */
                        return -1;
                    }
                }
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        first_with_fd = 0;
        sent += (size_t)n;
    }
    return 0;
}

static int srv_recv_all(int fd, void *buf, size_t len, int *out_fd)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    int captured_fd = -1;

    while (got < len) {
        struct iovec iov;
        iov.iov_base = p + got;
        iov.iov_len = len - got;

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        /* Always provide space to capture and close any extra SCM_RIGHTS fds */
        union {
            char buf[CMSG_SPACE(sizeof(int) * 8u)];
            struct cmsghdr align;
        } cmsg_u;
        memset(&cmsg_u, 0, sizeof(cmsg_u));
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);

        ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) {
                if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                    if (captured_fd >= 0) close(captured_fd);
                    return -1;
                }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfds[2];
                nfds_t nf = 0;
                pfds[nf].fd = fd;
                pfds[nf].events = POLLIN;
                pfds[nf].revents = 0;
                nf++;
                int wrfd = mcl_wake_read_fd();
                if (wrfd >= 0) {
                    pfds[nf].fd = wrfd;
                    pfds[nf].events = POLLIN;
                    pfds[nf].revents = 0;
                    nf++;
                }
                int pr = poll(pfds, nf, (nf == 2) ? -1 : 5000);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    if (captured_fd >= 0) close(captured_fd);
                    return -1;
                }
                if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                    if (captured_fd >= 0) close(captured_fd);
                    return -1;
                }
                if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                    (pfds[0].revents & POLLIN) == 0) {
                    if (captured_fd >= 0) close(captured_fd);
                    return -1;
                }
                if ((pfds[0].revents & POLLIN) == 0 && nf == 2 && (pfds[1].revents & POLLIN) != 0) {
                    if (captured_fd >= 0) close(captured_fd);
                    return -1;
                }
                continue;
            }
            if (captured_fd >= 0) {
                close(captured_fd);
            }
            return -1;
        }

        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                size_t dlen = (size_t)(cm->cmsg_len - CMSG_LEN(0));
                size_t cnt = dlen / sizeof(int);
                const unsigned char *dp = CMSG_DATA(cm);
                for (size_t fi = 0u; fi < cnt; fi++) {
                    int rfd = -1;
                    memcpy(&rfd, dp + fi * sizeof(int), sizeof(int));
                    if (rfd >= 0) {
                        if (n > 0 && (msg.msg_flags & MSG_CTRUNC) == 0 &&
                            out_fd != NULL && captured_fd < 0) {
                            captured_fd = rfd;
                        } else {
                            close(rfd);
                        }
                    }
                }
            }
        }

        if (n == 0 || (msg.msg_flags & MSG_CTRUNC) != 0) {
            if (captured_fd >= 0) {
                close(captured_fd);
            }
            return -1;
        }
        got += (size_t)n;
    }

    if (out_fd != NULL) {
        *out_fd = captured_fd;
    } else if (captured_fd >= 0) {
        close(captured_fd);
    }
    return 0;
}

static int srv_send_reply(int fd, uint16_t opcode, uint32_t req_id, int32_t status,
                          const void *payload, uint32_t payload_len, int attach_fd)
{
    struct mcl_rpc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = MALI_CL_RPC_MAGIC;
    hdr.version = MALI_CL_RPC_VERSION;
    hdr.opcode = opcode;
    hdr.status = status;
    hdr.payload_len = payload_len;
    hdr.flags = (attach_fd >= 0) ? MCL_FLAG_HAS_FD : 0u;
    hdr.req_id = req_id;

    if (srv_send_all(fd, &hdr, sizeof(hdr), attach_fd) != 0) {
        return -1;
    }
    if (payload_len > 0u && payload != NULL) {
        if (srv_send_all(fd, payload, payload_len, -1) != 0) {
            return -1;
        }
    }
    return 0;
}

static void srv_dmabuf_sync(int dmabuf_fd, uint64_t flags)
{
    if (dmabuf_fd < 0) {
        return;
    }
    struct dma_buf_sync s;
    memset(&s, 0, sizeof(s));
    s.flags = flags;
    int r;
    do {
        r = ioctl(dmabuf_fd, DMA_BUF_IOCTL_SYNC, &s);
    } while (r != 0 && (errno == EINTR || errno == EAGAIN));
}

static int mcl_calc_image_bytes(const size_t region[3], size_t elem_sz,
                                uint64_t req_rp, uint64_t req_sp,
                                size_t *out_rp, size_t *out_sp, size_t *out_bytes)
{
    if (region[0] == 0u || region[1] == 0u || region[2] == 0u || elem_sz == 0u) {
        return -1;
    }
    if (region[0] > SIZE_MAX / elem_sz) {
        return -1;
    }
    size_t min_rp = region[0] * elem_sz;
    if (req_rp > (uint64_t)SIZE_MAX) {
        return -1;
    }
    size_t rp = (req_rp != 0ull) ? (size_t)req_rp : min_rp;
    if (rp < min_rp) {
        return -1;
    }
    if (rp > SIZE_MAX / region[1]) {
        return -1;
    }
    size_t min_sp = rp * region[1];
    if (req_sp > (uint64_t)SIZE_MAX) {
        return -1;
    }
    size_t sp = (req_sp != 0ull) ? (size_t)req_sp : min_sp;
    if (sp < min_sp) {
        return -1;
    }
    if (sp > SIZE_MAX / region[2]) {
        return -1;
    }
    size_t dbytes = sp * region[2];
    if (dbytes == 0u) {
        return -1;
    }
    if (out_rp != NULL) *out_rp = rp;
    if (out_sp != NULL) *out_sp = sp;
    if (out_bytes != NULL) *out_bytes = dbytes;
    return 0;
}

static int srv_handle_request(int cfd, uint32_t session_id,
                              const struct mcl_rpc_hdr *hdr,
                              const uint8_t *body, int recv_fd)
{
    uint32_t len = hdr->payload_len;

    switch (hdr->opcode) {
    case MCL_OP_HELLO: {
        struct mcl_hello_resp resp;
        memset(&resp, 0, sizeof(resp));
        resp.hw_ready = (uint32_t)g_cl.hw_ready;
        resp.platform_count = g_cl.platform_count;
        resp.compute_units = g_cl.compute_units;
        resp.has_arm_import_dmabuf = (g_cl.clImportMemoryARM != NULL) ? 1u : 0u;
        memcpy(resp.device_name, g_cl.device_name, sizeof(resp.device_name));
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_GET_PLATFORM_IDS: {
        if (len < sizeof(struct mcl_get_ids_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_get_ids_req *req = (const struct mcl_get_ids_req *)body;
        cl_uint total = 0u;
        cl_platform_id raw_plats[16];
        cl_int st = g_cl.clGetPlatformIDs(16u, raw_plats, &total);
        if (st != CL_SUCCESS || total == 0u) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_PLATFORM_NOT_FOUND_KHR, NULL, 0u, -1);
        }
        uint32_t ret_cnt = (req->max_entries > 0u) ? ((total < req->max_entries) ? total : req->max_entries) : 0u;
        if (ret_cnt > 16u) {
            ret_cnt = 16u;
        }
        size_t rsz = sizeof(struct mcl_get_ids_resp) + (size_t)ret_cnt * sizeof(uint64_t);
        uint8_t *rbuf = (uint8_t *)calloc(1u, rsz);
        if (rbuf == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_get_ids_resp *resp = (struct mcl_get_ids_resp *)rbuf;
        resp->total_count = total;
        resp->returned_count = ret_cnt;
        uint64_t *out_h = (uint64_t *)(rbuf + sizeof(*resp));
        pthread_mutex_lock(&g_tbl_lock);
        for (uint32_t i = 0; i < ret_cnt; i++) {
            out_h[i] = mcl_register_or_find_global_locked(MCL_HT_PLATFORM, raw_plats[i]);
        }
        pthread_mutex_unlock(&g_tbl_lock);
        int rc = srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, rbuf, (uint32_t)rsz, -1);
        free(rbuf);
        return rc;
    }

    case MCL_OP_GET_DEVICE_IDS: {
        if (len < sizeof(struct mcl_get_ids_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_get_ids_req *req = (const struct mcl_get_ids_req *)body;
        cl_platform_id real_plat = NULL;
        if (req->parent_handle != 0ull) {
            pthread_mutex_lock(&g_tbl_lock);
            struct mcl_srv_slot *ps = mcl_lookup_slot_locked(req->parent_handle, MCL_HT_PLATFORM);
            real_plat = (ps != NULL) ? ps->real_ptr : NULL;
            pthread_mutex_unlock(&g_tbl_lock);
            if (real_plat == NULL) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_PLATFORM, NULL, 0u, -1);
            }
        } else {
            cl_uint np = 0u;
            (void)g_cl.clGetPlatformIDs(1u, &real_plat, &np);
        }

        cl_uint total = 0u;
        cl_device_id raw_devs[16];
        cl_int st = g_cl.clGetDeviceIDs(real_plat, req->device_type, 16u, raw_devs, &total);
        if (st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, NULL, 0u, -1);
        }
        uint32_t ret_cnt = (req->max_entries > 0u) ? ((total < req->max_entries) ? total : req->max_entries) : 0u;
        if (ret_cnt > 16u) {
            ret_cnt = 16u;
        }
        size_t rsz = sizeof(struct mcl_get_ids_resp) + (size_t)ret_cnt * sizeof(uint64_t);
        uint8_t *rbuf = (uint8_t *)calloc(1u, rsz);
        if (rbuf == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_get_ids_resp *resp = (struct mcl_get_ids_resp *)rbuf;
        resp->total_count = total;
        resp->returned_count = ret_cnt;
        uint64_t *out_h = (uint64_t *)(rbuf + sizeof(*resp));
        pthread_mutex_lock(&g_tbl_lock);
        for (uint32_t i = 0; i < ret_cnt; i++) {
            out_h[i] = mcl_register_or_find_global_locked(MCL_HT_DEVICE, raw_devs[i]);
        }
        pthread_mutex_unlock(&g_tbl_lock);
        int rc = srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, rbuf, (uint32_t)rsz, -1);
        free(rbuf);
        return rc;
    }

    case MCL_OP_GET_PLATFORM_INFO:
    case MCL_OP_GET_DEVICE_INFO:
    case MCL_OP_GET_OBJECT_INFO:
    case MCL_OP_GET_PROGRAM_BUILD_INFO:
    case MCL_OP_GET_KERNEL_WG_INFO: {
        if (len < sizeof(struct mcl_get_info_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_get_info_req *req = (const struct mcl_get_info_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *s = mcl_lookup_slot_locked(req->handle, req->kind);
        void *real_obj = (s != NULL) ? s->real_ptr : NULL;
        uint32_t slot_refcount = (s != NULL) ? s->refcount : 0u;
        void *real_sub = NULL;
        if (req->sub_handle >= MALI_CL_HANDLE_TAG_VAL) {
            struct mcl_srv_slot *ss = mcl_lookup_slot_locked(req->sub_handle, MCL_HT_DEVICE);
            real_sub = (ss != NULL) ? ss->real_ptr : NULL;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (real_obj == NULL) {
            cl_int err = mcl_invalid_handle_err(req->kind);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, err, NULL, 0u, -1);
        }

        if (hdr->opcode == MCL_OP_GET_OBJECT_INFO &&
            ((req->kind == MCL_HT_SAMPLER && req->param_name == CL_SAMPLER_REFERENCE_COUNT) ||
             (req->kind == MCL_HT_QUEUE && req->param_name == CL_QUEUE_REFERENCE_COUNT) ||
             (req->kind == MCL_HT_CONTEXT && req->param_name == CL_CONTEXT_REFERENCE_COUNT))) {
            cl_uint rc_val = slot_refcount;
            if (req->param_value_size > 0ull && req->param_value_size < sizeof(rc_val)) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
            }
            uint32_t ret_sz = (req->param_value_size > 0ull) ? (uint32_t)sizeof(rc_val) : 0u;
            uint8_t rbuf[sizeof(struct mcl_get_info_resp) + sizeof(rc_val)];
            memset(rbuf, 0, sizeof(rbuf));
            struct mcl_get_info_resp *resp = (struct mcl_get_info_resp *)rbuf;
            resp->actual_size = sizeof(rc_val);
            resp->returned_size = ret_sz;
            if (ret_sz > 0u) {
                memcpy(rbuf + sizeof(*resp), &rc_val, sizeof(rc_val));
            }
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS,
                                  rbuf, (uint32_t)(sizeof(*resp) + ret_sz), -1);
        }

        /* Dedicated handler for CL_PROGRAM_BINARIES (0x1166):
         * OpenCL specifies param_value as unsigned char ** (array of pointers, one per device).
         * Standard callers pass param_value_size == num_devs * sizeof(unsigned char *) (8B for 1 GPU),
         * while Huawei libtextureEncoderCL passes param_value_size == bin_sz. Handle both safely
         * before generic actual_size checks, enforce strict size ceilings, and never fall through
         * into generic clGetProgramInfo(0x1166) with a raw payload buffer. */
        if (hdr->opcode == MCL_OP_GET_OBJECT_INFO && req->kind == MCL_HT_PROGRAM &&
            req->param_name == 0x1166u /* CL_PROGRAM_BINARIES */) {
            if (req->param_value_size == 0ull) {
                size_t ptr_arr_sz = 0u;
                cl_int qst = g_cl.clGetProgramInfo(real_obj, 0x1166u /* CL_PROGRAM_BINARIES */,
                                                   0u, NULL, &ptr_arr_sz);
                if (qst != CL_SUCCESS) {
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, qst, NULL, 0u, -1);
                }
                if (ptr_arr_sz == 0u) {
                    ptr_arr_sz = sizeof(unsigned char *);
                }
                if (ptr_arr_sz > (64u * sizeof(unsigned char *))) {
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                }
                struct mcl_get_info_resp resp;
                memset(&resp, 0, sizeof(resp));
                resp.actual_size = ptr_arr_sz;
                resp.returned_size = 0u;
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS,
                                      &resp, (uint32_t)sizeof(resp), -1);
            }
            if (req->param_value_size < (uint64_t)sizeof(unsigned char *)) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
            }

            size_t sizes_bytes = 0u;
            cl_int bst = g_cl.clGetProgramInfo(real_obj, 0x1165u /* CL_PROGRAM_BINARY_SIZES */,
                                               0u, NULL, &sizes_bytes);
            if (bst != CL_SUCCESS) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, bst, NULL, 0u, -1);
            }
            if (sizes_bytes == 0u) {
                struct mcl_get_info_resp resp;
                memset(&resp, 0, sizeof(resp));
                resp.actual_size = 0u;
                resp.returned_size = 0u;
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS,
                                      &resp, (uint32_t)sizeof(resp), -1);
            }
            if ((sizes_bytes % sizeof(size_t)) != 0u) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
            }
            size_t num_devs = sizes_bytes / sizeof(size_t);
            if (num_devs > 64u) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
            }

            size_t bin_sizes[64];
            memset(bin_sizes, 0, num_devs * sizeof(size_t));
            bst = g_cl.clGetProgramInfo(real_obj, 0x1165u /* CL_PROGRAM_BINARY_SIZES */,
                                        num_devs * sizeof(size_t), bin_sizes, NULL);
            if (bst != CL_SUCCESS) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, bst, NULL, 0u, -1);
            }

            size_t bin_sz = bin_sizes[0];
            const size_t max_bin_sz = (16u * 1024u * 1024u);
            if (bin_sz == 0u) {
                struct mcl_get_info_resp resp;
                memset(&resp, 0, sizeof(resp));
                resp.actual_size = 0u;
                resp.returned_size = 0u;
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS,
                                      &resp, (uint32_t)sizeof(resp), -1);
            }
            if (bin_sz > max_bin_sz ||
                bin_sz > (size_t)MALI_CL_MAX_PAYLOAD - sizeof(struct mcl_get_info_resp)) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
            }

            size_t rsz = sizeof(struct mcl_get_info_resp) + bin_sz;
            uint8_t *rbuf = (uint8_t *)calloc(1u, rsz);
            if (rbuf == NULL) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
            }
            struct mcl_get_info_resp *resp = (struct mcl_get_info_resp *)rbuf;
            resp->actual_size = bin_sz;
            resp->returned_size = (uint32_t)bin_sz;

            unsigned char *ptrs[64];
            memset(ptrs, 0, num_devs * sizeof(ptrs[0]));
            ptrs[0] = rbuf + sizeof(*resp);
            bst = g_cl.clGetProgramInfo(real_obj, 0x1166u /* CL_PROGRAM_BINARIES */,
                                        num_devs * sizeof(ptrs[0]), ptrs, NULL);
            int rc = (bst == CL_SUCCESS)
                ? srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, rbuf, (uint32_t)rsz, -1)
                : srv_send_reply(cfd, hdr->opcode, hdr->req_id, bst, NULL, 0u, -1);
            free(rbuf);
            return rc;
        }

        size_t actual = 0u;
        cl_int st = CL_INVALID_OPERATION;
        if (hdr->opcode == MCL_OP_GET_PLATFORM_INFO) {
            st = g_cl.clGetPlatformInfo(real_obj, req->param_name, 0u, NULL, &actual);
        } else if (hdr->opcode == MCL_OP_GET_DEVICE_INFO) {
            st = g_cl.clGetDeviceInfo(real_obj, req->param_name, 0u, NULL, &actual);
        } else if (hdr->opcode == MCL_OP_GET_PROGRAM_BUILD_INFO) {
            st = g_cl.clGetProgramBuildInfo(real_obj, real_sub, req->param_name, 0u, NULL, &actual);
        } else if (hdr->opcode == MCL_OP_GET_KERNEL_WG_INFO) {
            st = g_cl.clGetKernelWorkGroupInfo(real_obj, real_sub, req->param_name, 0u, NULL, &actual);
        } else {
            if (req->kind == MCL_HT_CONTEXT) {
                st = g_cl.clGetContextInfo(real_obj, req->param_name, 0u, NULL, &actual);
            } else if (req->kind == MCL_HT_QUEUE) {
                st = g_cl.clGetCommandQueueInfo(real_obj, req->param_name, 0u, NULL, &actual);
            } else if (req->kind == MCL_HT_PROGRAM) {
                st = g_cl.clGetProgramInfo(real_obj, req->param_name, 0u, NULL, &actual);
            } else if (req->kind == MCL_HT_MEM && g_cl.clGetImageInfo != NULL) {
                st = g_cl.clGetImageInfo(real_obj, req->param_name, 0u, NULL, &actual);
            } else if (req->kind == MCL_HT_SAMPLER && g_cl.clGetSamplerInfo != NULL) {
                st = g_cl.clGetSamplerInfo(real_obj, req->param_name, 0u, NULL, &actual);
            } else if (req->kind == MCL_HT_EVENT) {
                if (req->sub_handle == 2ull) {
                    st = g_cl.clGetEventProfilingInfo(real_obj, req->param_name, 0u, NULL, &actual);
                } else {
                    st = g_cl.clGetEventInfo(real_obj, req->param_name, 0u, NULL, &actual);
                }
            }
        }
        if (st != CL_SUCCESS || actual > (32u * 1024u * 1024u)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_INVALID_VALUE, NULL, 0u, -1);
        }

        uint32_t ret_sz = (req->param_value_size > 0ull && actual > 0u) ? (uint32_t)actual : 0u;
        if (req->param_value_size > 0ull && req->param_value_size < actual) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }

        size_t rsz = sizeof(struct mcl_get_info_resp) + ret_sz;
        uint8_t *rbuf = (uint8_t *)calloc(1u, rsz);
        if (rbuf == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_get_info_resp *resp = (struct mcl_get_info_resp *)rbuf;
        resp->actual_size = actual;
        resp->returned_size = ret_sz;
        void *dst = rbuf + sizeof(*resp);

        if (ret_sz > 0u) {
            if (hdr->opcode == MCL_OP_GET_PLATFORM_INFO) {
                st = g_cl.clGetPlatformInfo(real_obj, req->param_name, ret_sz, dst, NULL);
            } else if (hdr->opcode == MCL_OP_GET_DEVICE_INFO) {
                st = g_cl.clGetDeviceInfo(real_obj, req->param_name, ret_sz, dst, NULL);
            } else if (hdr->opcode == MCL_OP_GET_PROGRAM_BUILD_INFO) {
                st = g_cl.clGetProgramBuildInfo(real_obj, real_sub, req->param_name, ret_sz, dst, NULL);
            } else if (hdr->opcode == MCL_OP_GET_KERNEL_WG_INFO) {
                st = g_cl.clGetKernelWorkGroupInfo(real_obj, real_sub, req->param_name, ret_sz, dst, NULL);
            } else if (req->kind == MCL_HT_CONTEXT) {
                st = g_cl.clGetContextInfo(real_obj, req->param_name, ret_sz, dst, NULL);
                /* Translate CL_CONTEXT_DEVICES (0x1081) raw pointers to handles */
                if (st == CL_SUCCESS && req->param_name == 0x1081u) {
                    size_t cnt = ret_sz / sizeof(void *);
                    void **ptrs = (void **)dst;
                    pthread_mutex_lock(&g_tbl_lock);
                    for (size_t k = 0; k < cnt; k++) {
                        ptrs[k] = (void *)(uintptr_t)mcl_find_handle_by_real_locked(MCL_HT_DEVICE, session_id, ptrs[k]);
                    }
                    pthread_mutex_unlock(&g_tbl_lock);
                }
            } else if (req->kind == MCL_HT_QUEUE) {
                st = g_cl.clGetCommandQueueInfo(real_obj, req->param_name, ret_sz, dst, NULL);
                if (st == CL_SUCCESS && (req->param_name == 0x1090u || req->param_name == 0x1091u) &&
                    ret_sz == sizeof(void *)) {
                    uint32_t tk = (req->param_name == 0x1090u) ? MCL_HT_CONTEXT : MCL_HT_DEVICE;
                    void *rp = *(void **)dst;
                    pthread_mutex_lock(&g_tbl_lock);
                    *(uint64_t *)dst = mcl_find_handle_by_real_locked(tk, session_id, rp);
                    pthread_mutex_unlock(&g_tbl_lock);
                }
            } else if (req->kind == MCL_HT_PROGRAM) {
                st = g_cl.clGetProgramInfo(real_obj, req->param_name, ret_sz, dst, NULL);
                if (st == CL_SUCCESS && req->param_name == 0x1163u /* CL_PROGRAM_DEVICES */) {
                    size_t cnt = ret_sz / sizeof(void *);
                    void **ptrs = (void **)dst;
                    pthread_mutex_lock(&g_tbl_lock);
                    for (size_t k = 0; k < cnt; k++) {
                        ptrs[k] = (void *)(uintptr_t)mcl_find_handle_by_real_locked(MCL_HT_DEVICE, session_id, ptrs[k]);
                    }
                    pthread_mutex_unlock(&g_tbl_lock);
                }
            } else if (req->kind == MCL_HT_MEM && g_cl.clGetImageInfo != NULL) {
                st = g_cl.clGetImageInfo(real_obj, req->param_name, ret_sz, dst, NULL);
            } else if (req->kind == MCL_HT_SAMPLER && g_cl.clGetSamplerInfo != NULL) {
                st = g_cl.clGetSamplerInfo(real_obj, req->param_name, ret_sz, dst, NULL);
                if (st == CL_SUCCESS && req->param_name == CL_SAMPLER_CONTEXT) {
                    if (ret_sz != sizeof(void *)) {
                        free(rbuf);
                        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                    }
                    void *rp = *(void **)dst;
                    pthread_mutex_lock(&g_tbl_lock);
                    *(uint64_t *)dst = mcl_find_handle_by_real_locked(MCL_HT_CONTEXT, session_id, rp);
                    pthread_mutex_unlock(&g_tbl_lock);
                }
            } else if (req->kind == MCL_HT_EVENT) {
                if (req->sub_handle == 2ull) {
                    st = g_cl.clGetEventProfilingInfo(real_obj, req->param_name, ret_sz, dst, NULL);
                } else {
                    st = g_cl.clGetEventInfo(real_obj, req->param_name, ret_sz, dst, NULL);
                }
            }
        }
        int rc = srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, rbuf, (uint32_t)rsz, -1);
        free(rbuf);
        return rc;
    }

    case MCL_OP_RETAIN_RELEASE: {
        if (len < sizeof(struct mcl_retain_release_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_retain_release_req *req = (const struct mcl_retain_release_req *)body;
        if (req->kind == MCL_HT_DEVICE || req->kind == MCL_HT_PLATFORM) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, NULL, 0u, -1);
        }
        struct mcl_srv_slot victim;
        int do_destroy = 0;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *s = mcl_lookup_slot_session_locked(req->handle, req->kind, session_id);
        if (s == NULL) {
            pthread_mutex_unlock(&g_tbl_lock);
            cl_int err = mcl_invalid_handle_err(req->kind);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, err, NULL, 0u, -1);
        }
        if (!req->is_release) {
            if (s->refcount < UINT32_MAX) {
                s->refcount++;
            }
        } else {
            if (s->refcount > 1u) {
                s->refcount--;
            } else if (s->in_flight > 0u) {
                s->refcount = 0u;
                s->pending_destroy = 1u;
            } else {
                victim = *s;
                memset(s, 0, sizeof(*s));
                s->shm_fd = -1;
                do_destroy = 1;
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (do_destroy) {
            mcl_destroy_slot_and_parents(&victim);
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, NULL, 0u, -1);
    }

    case MCL_OP_CREATE_CONTEXT:
    case MCL_OP_CREATE_CONTEXT_FROM_TYPE: {
        if (len < sizeof(struct mcl_create_ctx_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_ctx_req *req = (const struct mcl_create_ctx_req *)body;
        cl_context_properties props[3] = {0, 0, 0};
        const cl_context_properties *p_arg = NULL;
        if (req->platform_handle != 0ull) {
            pthread_mutex_lock(&g_tbl_lock);
            struct mcl_srv_slot *ps = mcl_lookup_slot_locked(req->platform_handle, MCL_HT_PLATFORM);
            void *rp = (ps != NULL) ? ps->real_ptr : NULL;
            pthread_mutex_unlock(&g_tbl_lock);
            if (rp == NULL) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_PLATFORM, NULL, 0u, -1);
            }
            props[0] = (cl_context_properties)0x1084;
            props[1] = (cl_context_properties)(uintptr_t)rp;
            props[2] = 0;
            p_arg = props;
        }

        cl_int st = CL_INVALID_OPERATION;
        cl_context real_ctx = NULL;
        if (hdr->opcode == MCL_OP_CREATE_CONTEXT_FROM_TYPE) {
            real_ctx = g_cl.clCreateContextFromType(p_arg, req->device_type, NULL, NULL, &st);
        } else {
            if (req->num_devices == 0u || req->num_devices > 16u ||
                (size_t)req->num_devices * sizeof(uint64_t) > (size_t)(len - sizeof(*req))) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
            }
            const uint64_t *dh = (const uint64_t *)(body + sizeof(*req));
            cl_device_id rdevs[16];
            pthread_mutex_lock(&g_tbl_lock);
            for (uint32_t i = 0; i < req->num_devices; i++) {
                struct mcl_srv_slot *ds = mcl_lookup_slot_locked(dh[i], MCL_HT_DEVICE);
                if (ds == NULL) {
                    pthread_mutex_unlock(&g_tbl_lock);
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_DEVICE, NULL, 0u, -1);
                }
                rdevs[i] = ds->real_ptr;
            }
            pthread_mutex_unlock(&g_tbl_lock);
            real_ctx = g_cl.clCreateContext(p_arg, req->num_devices, rdevs, NULL, NULL, &st);
        }
        if (real_ctx == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_OUT_OF_RESOURCES, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t ch = mcl_alloc_session_handle_locked(MCL_HT_CONTEXT, session_id, real_ctx);
        pthread_mutex_unlock(&g_tbl_lock);
        if (ch == 0ull) {
            g_cl.clReleaseContext(real_ctx);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = ch, .extra = 0ull };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_CREATE_COMMAND_QUEUE: {
        if (len < sizeof(struct mcl_create_queue_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_queue_req *req = (const struct mcl_create_queue_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_session_locked(req->ctx_handle, MCL_HT_CONTEXT, session_id);
        struct mcl_srv_slot *ds = mcl_lookup_slot_session_locked(req->dev_handle, MCL_HT_DEVICE, session_id);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        void *rdev = (ds != NULL) ? ds->real_ptr : NULL;
        uint32_t cs_idx = 0u;
        uint32_t cs_gen = 0u;
        if (cs != NULL && ds != NULL) {
            cs->in_flight++;
            cs_idx = (uint32_t)(cs - g_slots);
            cs_gen = cs->gen;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_CONTEXT, NULL, 0u, -1);
        }
        if (rdev == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_DEVICE, NULL, 0u, -1);
        }
        cl_int st = CL_INVALID_OPERATION;
        cl_command_queue rq = NULL;
        cl_queue_properties qprops[64];
        memset(qprops, 0, sizeof(qprops));
        uint32_t saved_pwords = 0u;
        uint32_t used_with_props = 0u;
        if (req->with_props && g_cl.clCreateCommandQueueWithProperties != NULL) {
            const cl_queue_properties *qp = NULL;
            if (req->prop_words > 0u) {
                if (req->prop_words > 64u ||
                    (size_t)req->prop_words > ((size_t)(len - sizeof(*req)) / sizeof(uint64_t))) {
                    mcl_release_inflight_slot(cs_idx, cs_gen);
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                }
                memcpy(qprops, body + sizeof(*req), (size_t)req->prop_words * sizeof(uint64_t));
                /* Verify valid OpenCL (key, val)*, 0 sentinel termination to prevent driver OOB read */
                size_t pi = 0u;
                int term_ok = 0;
                while (pi < (size_t)req->prop_words) {
                    if (qprops[pi] == 0ull) {
                        term_ok = 1;
                        break;
                    }
                    if (pi + 1u >= (size_t)req->prop_words) {
                        break;
                    }
                    pi += 2u;
                }
                if (!term_ok) {
                    mcl_release_inflight_slot(cs_idx, cs_gen);
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                }
                saved_pwords = req->prop_words;
                qp = qprops;
            }
            used_with_props = 1u;
            rq = g_cl.clCreateCommandQueueWithProperties(rctx, rdev, qp, &st);
        } else {
            rq = g_cl.clCreateCommandQueue(rctx, rdev, req->properties, &st);
        }
        if (rq == NULL || st != CL_SUCCESS) {
            mcl_release_inflight_slot(cs_idx, cs_gen);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_OUT_OF_RESOURCES, NULL, 0u, -1);
        }
        uint64_t qprops_mask = mcl_extract_qprops_mask(used_with_props, req->properties, qprops, saved_pwords);
        uint64_t qext_k = 0ull, qext_v = 0ull;
        mcl_extract_qextra_prop(used_with_props, qprops, saved_pwords, &qext_k, &qext_v);
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t qh = mcl_alloc_session_handle_locked(MCL_HT_QUEUE, session_id, rq);
        if (qh != 0ull) {
            struct mcl_srv_slot *nqs = mcl_lookup_slot_locked(qh, MCL_HT_QUEUE);
            if (nqs != NULL) {
                nqs->ctx_handle = req->ctx_handle;
                nqs->dev_handle = req->dev_handle;
                /* Transfer cs in_flight pin to queue slot so rctx stays valid even after clReleaseContext */
                nqs->q_ctx_slot_idx = cs_idx;
                nqs->q_ctx_gen = cs_gen;
                nqs->q_properties = qprops_mask;
                nqs->q_extra_key = qext_k;
                nqs->q_extra_val = qext_v;
                nqs->q_with_props = used_with_props;
                nqs->q_prop_words = saved_pwords;
                if (saved_pwords > 0u) {
                    memcpy(nqs->q_raw_props, qprops, (size_t)saved_pwords * sizeof(uint64_t));
                }
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (qh == 0ull) {
            g_cl.clReleaseCommandQueue(rq);
            mcl_release_inflight_slot(cs_idx, cs_gen);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = qh, .extra = 0ull };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_FLUSH_FINISH: {
        if (len < sizeof(struct mcl_retain_release_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_retain_release_req *req = (const struct mcl_retain_release_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_session_locked(req->handle, MCL_HT_QUEUE, session_id);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        uint32_t qs_idx = 0u, qs_gen = 0u;
        if (qs != NULL) {
            qs->in_flight++;
            qs_idx = (uint32_t)(qs - g_slots);
            qs_gen = qs->gen;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_COMMAND_QUEUE, NULL, 0u, -1);
        }
        cl_int st = req->is_release ? g_cl.clFinish(rq) : g_cl.clFlush(rq);
        mcl_release_inflight_slot(qs_idx, qs_gen);
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, NULL, 0u, -1);
    }

    case MCL_OP_IMPORT_DMABUF_ARM: {
        if (len < sizeof(struct mcl_create_buffer_req) || recv_fd < 0) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_buffer_req *req = (const struct mcl_create_buffer_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_locked(req->ctx_handle, MCL_HT_CONTEXT);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL || g_cl.clImportMemoryARM == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_OPERATION, NULL, 0u, -1);
        }

        const cl_import_properties_arm iprops[3] = {
            CL_IMPORT_TYPE_ARM, CL_IMPORT_TYPE_DMA_BUF_ARM, 0
        };
        cl_int st = CL_INVALID_OPERATION;
        int import_fd = recv_fd;
        cl_mem rmem = g_cl.clImportMemoryARM(rctx, req->flags & 0x7ull, iprops,
                                             &import_fd, (size_t)req->size, &st);
        if (rmem == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_MEM_OBJECT_ALLOCATION_FAILURE, NULL, 0u, -1);
        }

        int dup_fd = fcntl(recv_fd, F_DUPFD_CLOEXEC, 3);
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t mh = mcl_alloc_session_handle_locked(MCL_HT_MEM, session_id, rmem);
        struct mcl_srv_slot *ms = (mh != 0ull) ? mcl_lookup_slot_locked(mh, MCL_HT_MEM) : NULL;
        if (ms != NULL) {
            ms->shm_fd = dup_fd;
            ms->is_zero_copy_dmabuf = 1;
            ms->buf_size = (size_t)req->size;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (mh == 0ull) {
            if (dup_fd >= 0) close(dup_fd);
            g_cl.clReleaseMemObject(rmem);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_create_buffer_resp resp = {
            .mem_handle = mh, .size = req->size, .backed_by_fd = 1u, .reserved = 0u
        };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_CREATE_BUFFER: {
        if (len < sizeof(struct mcl_create_buffer_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_buffer_req *req = (const struct mcl_create_buffer_req *)body;
        if (req->size == 0ull || req->size > (uint64_t)SIZE_MAX) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_BUFFER_SIZE, NULL, 0u, -1);
        }
        size_t bsz = (size_t)req->size;
        if (req->has_initial_data && bsz > len - sizeof(*req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_BUFFER_SIZE, NULL, 0u, -1);
        }
        const void *init_data = req->has_initial_data ? (body + sizeof(*req)) : NULL;

        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_locked(req->ctx_handle, MCL_HT_CONTEXT);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_CONTEXT, NULL, 0u, -1);
        }

        long ps = sysconf(_SC_PAGESIZE);
        size_t page_sz = (ps > 0) ? (size_t)ps : 4096u;
        if (bsz > SIZE_MAX - page_sz) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_BUFFER_SIZE, NULL, 0u, -1);
        }
        size_t map_len = (bsz + page_sz - 1u) & ~(page_sz - 1u);

        int backing_fd = -1;
        void *backing_ptr = NULL;
        int is_zc_dmabuf = 0;
        cl_mem rmem = NULL;
        cl_int st = CL_INVALID_OPERATION;

        /* Path 1: True zero-copy /dev/dma_heap/system + clImportMemoryARM */
        if (req->want_shm_fd && g_cl.dma_heap_fd >= 0 && g_cl.clImportMemoryARM != NULL) {
            struct dma_heap_allocation_data ha;
            memset(&ha, 0, sizeof(ha));
            ha.len = map_len;
            ha.fd_flags = O_RDWR | O_CLOEXEC;
            if (ioctl(g_cl.dma_heap_fd, DMA_HEAP_IOCTL_ALLOC, &ha) == 0 && ha.fd >= 0) {
                void *mp = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, ha.fd, 0);
                if (mp != MAP_FAILED) {
                    if (init_data != NULL) {
                        memcpy(mp, init_data, bsz);
                        srv_dmabuf_sync(ha.fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
                    }
                    const cl_import_properties_arm iprops[3] = {
                        CL_IMPORT_TYPE_ARM, CL_IMPORT_TYPE_DMA_BUF_ARM, 0
                    };
                    int imp_fd = ha.fd;
                    rmem = g_cl.clImportMemoryARM(rctx, req->flags & 0x7ull, iprops,
                                                  &imp_fd, map_len, &st);
                    if (rmem != NULL && st == CL_SUCCESS) {
                        backing_fd = ha.fd;
                        backing_ptr = mp;
                        is_zc_dmabuf = 1;
                    } else {
                        munmap(mp, map_len);
                        close(ha.fd);
                        rmem = NULL;
                    }
                } else {
                    close(ha.fd);
                }
            }
        }

        /* Path 2: Shared memfd page + driver clCreateBuffer */
        if (rmem == NULL) {
            cl_mem_flags cflags = req->flags & ~(CL_MEM_USE_HOST_PTR | CL_MEM_COPY_HOST_PTR);
            if (init_data != NULL) {
                cflags |= CL_MEM_COPY_HOST_PTR;
            }
            rmem = g_cl.clCreateBuffer(rctx, cflags, bsz, (void *)(uintptr_t)init_data, &st);
            if (rmem == NULL || st != CL_SUCCESS) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_MEM_OBJECT_ALLOCATION_FAILURE, NULL, 0u, -1);
            }
            if (req->want_shm_fd) {
                int mfd = mcl_create_memfd("dijun_mali_cl");
                if (mfd >= 0 && ftruncate(mfd, (off_t)map_len) == 0) {
                    void *mp = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
                    if (mp != MAP_FAILED) {
                        if (init_data != NULL) {
                            memcpy(mp, init_data, bsz);
                        }
                        backing_fd = mfd;
                        backing_ptr = mp;
                    } else {
                        close(mfd);
                    }
                } else if (mfd >= 0) {
                    close(mfd);
                }
            }
        }

        pthread_mutex_lock(&g_tbl_lock);
        uint64_t mh = mcl_alloc_session_handle_locked(MCL_HT_MEM, session_id, rmem);
        struct mcl_srv_slot *ms = (mh != 0ull) ? mcl_lookup_slot_locked(mh, MCL_HT_MEM) : NULL;
        if (ms != NULL) {
            ms->shm_fd = backing_fd;
            ms->is_zero_copy_dmabuf = is_zc_dmabuf;
            ms->shm_ptr = backing_ptr;
            ms->shm_map_len = map_len;
            ms->buf_size = bsz;
        }
        pthread_mutex_unlock(&g_tbl_lock);

        if (mh == 0ull) {
            if (backing_ptr != NULL) munmap(backing_ptr, map_len);
            if (backing_fd >= 0) close(backing_fd);
            g_cl.clReleaseMemObject(rmem);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }

        struct mcl_create_buffer_resp resp = {
            .mem_handle = mh,
            .size = bsz,
            .backed_by_fd = (backing_fd >= 0) ? (is_zc_dmabuf ? 1u : 2u) : 0u,
            .reserved = 0u,
        };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), backing_fd);
    }

    case MCL_OP_SYNC_MAP_BUFFER:
    case MCL_OP_SYNC_UNMAP_MEM: {
        if (len < sizeof(struct mcl_map_sync_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_map_sync_req *req = (const struct mcl_map_sync_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *ms = mcl_lookup_slot_locked(req->mem_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *rmem = (ms != NULL) ? ms->real_ptr : NULL;
        void *shm_p = (ms != NULL) ? ms->shm_ptr : NULL;
        size_t bsz = (ms != NULL) ? ms->buf_size : 0u;
        int zc = (ms != NULL) ? ms->is_zero_copy_dmabuf : 0;
        int sfd = (ms != NULL) ? ms->shm_fd : -1;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || rmem == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }

        if (!zc && shm_p != NULL &&
            (req->offset > (uint64_t)bsz || req->size > (uint64_t)bsz - req->offset)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }

        cl_int st = CL_SUCCESS;
        cl_event rev = NULL;
        if (hdr->opcode == MCL_OP_SYNC_MAP_BUFFER) {
            if (zc) {
                st = g_cl.clFinish(rq);
                if ((req->map_flags & CL_MAP_READ) != 0ull) {
                    srv_dmabuf_sync(sfd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
                }
            } else if (shm_p != NULL && (req->map_flags & CL_MAP_READ) != 0ull && req->size > 0ull) {
                st = g_cl.clEnqueueReadBuffer(rq, rmem, 1u, (size_t)req->offset, (size_t)req->size,
                                              (uint8_t *)shm_p + (size_t)req->offset, 0u, NULL,
                                              req->want_event ? &rev : NULL);
            } else {
                st = g_cl.clFinish(rq);
            }
        } else {
            if (zc) {
                if ((req->map_flags & (CL_MAP_WRITE | CL_MAP_WRITE_INVALIDATE_REGION)) != 0ull) {
                    srv_dmabuf_sync(sfd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
                } else {
                    srv_dmabuf_sync(sfd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
                }
            } else if (shm_p != NULL &&
                       (req->map_flags & (CL_MAP_WRITE | CL_MAP_WRITE_INVALIDATE_REGION)) != 0ull &&
                       req->size > 0ull) {
                st = g_cl.clEnqueueWriteBuffer(rq, rmem, 1u, (size_t)req->offset, (size_t)req->size,
                                               (const uint8_t *)shm_p + (size_t)req->offset, 0u, NULL,
                                               req->want_event ? &rev : NULL);
            }
        }

        struct mcl_handle_resp resp = { .handle = 0ull, .extra = 0ull };
        if (st == CL_SUCCESS && req->want_event && rev != NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            resp.handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
            pthread_mutex_unlock(&g_tbl_lock);
            if (resp.handle == 0ull) {
                g_cl.clReleaseEvent(rev);
            }
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, &resp, sizeof(resp), -1);
    }

    case MCL_OP_READ_BUFFER: {
        if (len < sizeof(struct mcl_rw_buffer_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_rw_buffer_req *req = (const struct mcl_rw_buffer_req *)body;
        if (req->size > MALI_CL_MAX_PAYLOAD - sizeof(struct mcl_rw_buffer_resp)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *ms = mcl_lookup_slot_locked(req->mem_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *rmem = (ms != NULL) ? ms->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || rmem == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }

        size_t rsz = sizeof(struct mcl_rw_buffer_resp) + (size_t)req->size;
        uint8_t *rbuf = (uint8_t *)calloc(1u, rsz);
        if (rbuf == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_rw_buffer_resp *resp = (struct mcl_rw_buffer_resp *)rbuf;
        cl_event rev = NULL;
        cl_int st = g_cl.clEnqueueReadBuffer(rq, rmem, 1u, (size_t)req->offset, (size_t)req->size,
                                             rbuf + sizeof(*resp), 0u, NULL,
                                             req->want_event ? &rev : NULL);
        if (st == CL_SUCCESS) {
            resp->bytes = req->size;
            if (req->want_event && rev != NULL) {
                pthread_mutex_lock(&g_tbl_lock);
                resp->event_handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
                pthread_mutex_unlock(&g_tbl_lock);
                if (resp->event_handle == 0ull) g_cl.clReleaseEvent(rev);
            }
        }
        int rc = srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, rbuf,
                                st == CL_SUCCESS ? (uint32_t)rsz : 0u, -1);
        free(rbuf);
        return rc;
    }

    case MCL_OP_WRITE_BUFFER: {
        if (len < sizeof(struct mcl_rw_buffer_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_rw_buffer_req *req = (const struct mcl_rw_buffer_req *)body;
        if (req->size > (uint64_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *ms = mcl_lookup_slot_locked(req->mem_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *rmem = (ms != NULL) ? ms->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || rmem == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }

        cl_event rev = NULL;
        cl_int st = g_cl.clEnqueueWriteBuffer(rq, rmem, 1u, (size_t)req->offset, (size_t)req->size,
                                              body + sizeof(*req), 0u, NULL,
                                              req->want_event ? &rev : NULL);
        struct mcl_rw_buffer_resp resp = { .event_handle = 0ull, .bytes = req->size };
        if (st == CL_SUCCESS && req->want_event && rev != NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            resp.event_handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
            pthread_mutex_unlock(&g_tbl_lock);
            if (resp.event_handle == 0ull) g_cl.clReleaseEvent(rev);
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, &resp, sizeof(resp), -1);
    }

    case MCL_OP_CREATE_IMAGE: {
        if (len < sizeof(struct mcl_create_image_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_image_req *req = (const struct mcl_create_image_req *)body;
        if (req->has_initial_data && req->initial_bytes > (uint64_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_locked(req->ctx_handle, MCL_HT_CONTEXT);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        void *rbuf_mem = NULL;
        if (req->buffer_handle != 0ull) {
            struct mcl_srv_slot *bs = mcl_lookup_slot_locked(req->buffer_handle, MCL_HT_MEM);
            rbuf_mem = (bs != NULL) ? bs->real_ptr : NULL;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL || g_cl.clCreateImage == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_OPERATION, NULL, 0u, -1);
        }

        struct mcl_image_format fmt = {
            .image_channel_order = req->channel_order,
            .image_channel_data_type = req->channel_data_type,
        };
        struct mcl_image_desc desc;
        memset(&desc, 0, sizeof(desc));
        desc.image_type = req->image_type;
        desc.image_width = (size_t)req->width;
        desc.image_height = (size_t)req->height;
        desc.image_depth = (size_t)req->depth;
        desc.image_array_size = (size_t)req->array_size;
        desc.image_row_pitch = (size_t)req->row_pitch;
        desc.image_slice_pitch = (size_t)req->slice_pitch;
        desc.buffer = rbuf_mem;

        const void *init_p = req->has_initial_data ? (body + sizeof(*req)) : NULL;
        cl_mem_flags cflags = req->flags & ~(CL_MEM_USE_HOST_PTR | CL_MEM_COPY_HOST_PTR);
        if (init_p != NULL) {
            cflags |= CL_MEM_COPY_HOST_PTR;
        }
        cl_int st = CL_INVALID_OPERATION;
        cl_mem rimg = g_cl.clCreateImage(rctx, cflags, &fmt, &desc, (void *)(uintptr_t)init_p, &st);
        if (rimg == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_MEM_OBJECT_ALLOCATION_FAILURE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t ih = mcl_alloc_session_handle_locked(MCL_HT_MEM, session_id, rimg);
        pthread_mutex_unlock(&g_tbl_lock);
        if (ih == 0ull) {
            g_cl.clReleaseMemObject(rimg);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = ih, .extra = 0ull };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_READ_IMAGE: {
        if (len < sizeof(struct mcl_rw_image_req) || g_cl.clEnqueueReadImage == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_OPERATION, NULL, 0u, -1);
        }
        const struct mcl_rw_image_req *req = (const struct mcl_rw_image_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *is = mcl_lookup_slot_locked(req->image_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *ri = (is != NULL) ? is->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || ri == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }
        size_t elem_sz = 16u;
        if (g_cl.clGetImageInfo != NULL) {
            /* CL_IMAGE_ELEMENT_SIZE = 0x1111 */
            size_t es = 0u;
            if (g_cl.clGetImageInfo(ri, 0x1111u, sizeof(es), &es, NULL) == CL_SUCCESS && es > 0u) {
                elem_sz = es;
            }
        }
        size_t origin[3] = { (size_t)req->origin[0], (size_t)req->origin[1], (size_t)req->origin[2] };
        size_t region[3] = { (size_t)req->region[0], (size_t)req->region[1], (size_t)req->region[2] };
        size_t rp = 0u, sp = 0u, dbytes = 0u;
        if (mcl_calc_image_bytes(region, elem_sz, req->row_pitch, req->slice_pitch, &rp, &sp, &dbytes) != 0 ||
            dbytes > MALI_CL_MAX_PAYLOAD - sizeof(struct mcl_rw_buffer_resp)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        size_t rsz = sizeof(struct mcl_rw_buffer_resp) + dbytes;
        uint8_t *rbuf = (uint8_t *)calloc(1u, rsz);
        if (rbuf == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_rw_buffer_resp *resp = (struct mcl_rw_buffer_resp *)rbuf;
        cl_event rev = NULL;
        cl_int st = g_cl.clEnqueueReadImage(rq, ri, 1u, origin, region, rp, sp,
                                            rbuf + sizeof(*resp), 0u, NULL,
                                            req->want_event ? &rev : NULL);
        if (st == CL_SUCCESS) {
            resp->bytes = dbytes;
            if (req->want_event && rev != NULL) {
                pthread_mutex_lock(&g_tbl_lock);
                resp->event_handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
                pthread_mutex_unlock(&g_tbl_lock);
                if (resp->event_handle == 0ull) g_cl.clReleaseEvent(rev);
            }
        }
        int rc = srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, rbuf,
                                st == CL_SUCCESS ? (uint32_t)rsz : 0u, -1);
        free(rbuf);
        return rc;
    }

    case MCL_OP_WRITE_IMAGE: {
        if (len < sizeof(struct mcl_rw_image_req) || g_cl.clEnqueueWriteImage == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_OPERATION, NULL, 0u, -1);
        }
        const struct mcl_rw_image_req *req = (const struct mcl_rw_image_req *)body;
        if (req->data_bytes > (uint64_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *is = mcl_lookup_slot_locked(req->image_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *ri = (is != NULL) ? is->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || ri == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }
        size_t origin[3] = { (size_t)req->origin[0], (size_t)req->origin[1], (size_t)req->origin[2] };
        size_t region[3] = { (size_t)req->region[0], (size_t)req->region[1], (size_t)req->region[2] };
        size_t w_elem_sz = 1u;
        if (g_cl.clGetImageInfo != NULL) {
            size_t es = 0u;
            if (g_cl.clGetImageInfo(ri, 0x1111u, sizeof(es), &es, NULL) == CL_SUCCESS && es > 0u) {
                w_elem_sz = es;
            }
        }
        size_t need_bytes = 0u;
        if (mcl_calc_image_bytes(region, w_elem_sz, req->row_pitch, req->slice_pitch,
                                 NULL, NULL, &need_bytes) != 0 ||
            req->data_bytes < (uint64_t)need_bytes) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        cl_event rev = NULL;
        cl_int st = g_cl.clEnqueueWriteImage(rq, ri, 1u, origin, region,
                                             (size_t)req->row_pitch, (size_t)req->slice_pitch,
                                             body + sizeof(*req), 0u, NULL,
                                             req->want_event ? &rev : NULL);
        struct mcl_rw_buffer_resp resp = { .event_handle = 0ull, .bytes = req->data_bytes };
        if (st == CL_SUCCESS && req->want_event && rev != NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            resp.event_handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
            pthread_mutex_unlock(&g_tbl_lock);
            if (resp.event_handle == 0ull) g_cl.clReleaseEvent(rev);
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, &resp, sizeof(resp), -1);
    }

    case MCL_OP_COPY_IMAGE:
    case MCL_OP_COPY_BUFFER_IMAGE: {
        if (len < sizeof(struct mcl_copy_image_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_copy_image_req *req = (const struct mcl_copy_image_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *ss = mcl_lookup_slot_locked(req->src_handle, MCL_HT_MEM);
        struct mcl_srv_slot *ds = mcl_lookup_slot_locked(req->dst_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *rsrc = (ss != NULL) ? ss->real_ptr : NULL;
        void *rdst = (ds != NULL) ? ds->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || rsrc == NULL || rdst == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }
        size_t so[3] = { (size_t)req->src_origin[0], (size_t)req->src_origin[1], (size_t)req->src_origin[2] };
        size_t dsto[3] = { (size_t)req->dst_origin[0], (size_t)req->dst_origin[1], (size_t)req->dst_origin[2] };
        size_t reg[3] = { (size_t)req->region[0], (size_t)req->region[1], (size_t)req->region[2] };
        cl_event rev = NULL;
        cl_int st = CL_INVALID_OPERATION;
        if (req->sub_op == 0u && g_cl.clEnqueueCopyImage != NULL) {
            st = g_cl.clEnqueueCopyImage(rq, rsrc, rdst, so, dsto, reg, 0u, NULL, req->want_event ? &rev : NULL);
        } else if (req->sub_op == 1u && g_cl.clEnqueueCopyBufferToImage != NULL) {
            st = g_cl.clEnqueueCopyBufferToImage(rq, rsrc, rdst, (size_t)req->offset, dsto, reg, 0u, NULL, req->want_event ? &rev : NULL);
        } else if (req->sub_op == 2u && g_cl.clEnqueueCopyImageToBuffer != NULL) {
            st = g_cl.clEnqueueCopyImageToBuffer(rq, rsrc, rdst, so, reg, (size_t)req->offset, 0u, NULL, req->want_event ? &rev : NULL);
        }
        struct mcl_handle_resp resp = { .handle = 0ull, .extra = 0ull };
        if (st == CL_SUCCESS && req->want_event && rev != NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            resp.handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
            pthread_mutex_unlock(&g_tbl_lock);
            if (resp.handle == 0ull) g_cl.clReleaseEvent(rev);
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, &resp, sizeof(resp), -1);
    }

    case MCL_OP_FILL_IMAGE: {
        if (len < sizeof(struct mcl_fill_image_req) || g_cl.clEnqueueFillImage == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_OPERATION, NULL, 0u, -1);
        }
        const struct mcl_fill_image_req *req = (const struct mcl_fill_image_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_locked(req->queue_handle, MCL_HT_QUEUE);
        struct mcl_srv_slot *is = mcl_lookup_slot_locked(req->image_handle, MCL_HT_MEM);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *ri = (is != NULL) ? is->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rq == NULL || ri == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
        }
        size_t org[3] = { (size_t)req->origin[0], (size_t)req->origin[1], (size_t)req->origin[2] };
        size_t reg[3] = { (size_t)req->region[0], (size_t)req->region[1], (size_t)req->region[2] };
        cl_event rev = NULL;
        cl_int st = g_cl.clEnqueueFillImage(rq, ri, req->fill_color, org, reg, 0u, NULL, req->want_event ? &rev : NULL);
        struct mcl_handle_resp resp = { .handle = 0ull, .extra = 0ull };
        if (st == CL_SUCCESS && req->want_event && rev != NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            resp.handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
            pthread_mutex_unlock(&g_tbl_lock);
            if (resp.handle == 0ull) g_cl.clReleaseEvent(rev);
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, &resp, sizeof(resp), -1);
    }

    case MCL_OP_CREATE_PROGRAM_SOURCE: {
        if (len < sizeof(struct mcl_create_prog_src_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_prog_src_req *req = (const struct mcl_create_prog_src_req *)body;
        if (req->total_len > (uint64_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_locked(req->ctx_handle, MCL_HT_CONTEXT);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_CONTEXT, NULL, 0u, -1);
        }
        const char *src_ptr = (const char *)(body + sizeof(*req));
        size_t slen = (size_t)req->total_len;
        cl_int st = CL_INVALID_OPERATION;
        cl_program rp = g_cl.clCreateProgramWithSource(rctx, 1u, &src_ptr, &slen, &st);
        if (rp == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_INVALID_PROGRAM, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t ph = mcl_alloc_session_handle_locked(MCL_HT_PROGRAM, session_id, rp);
        if (ph != 0ull) {
            struct mcl_srv_slot *nps = mcl_lookup_slot_locked(ph, MCL_HT_PROGRAM);
            if (nps != NULL) {
                nps->ctx_handle = req->ctx_handle;
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (ph == 0ull) {
            g_cl.clReleaseProgram(rp);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = ph, .extra = 0ull };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_CREATE_PROGRAM_BINARY: {
        if (len < sizeof(struct mcl_create_prog_bin_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_prog_bin_req *req = (const struct mcl_create_prog_bin_req *)body;
        if (req->bin_len > (uint64_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_locked(req->ctx_handle, MCL_HT_CONTEXT);
        struct mcl_srv_slot *ds = mcl_lookup_slot_locked(req->dev_handle, MCL_HT_DEVICE);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        void *rdev = (ds != NULL) ? ds->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL || rdev == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_CONTEXT, NULL, 0u, -1);
        }
        const unsigned char *bptr = body + sizeof(*req);
        size_t blen = (size_t)req->bin_len;
        cl_int bstat = CL_SUCCESS;
        cl_int st = CL_INVALID_OPERATION;
        cl_device_id dlist[1] = { rdev };
        uint8_t vpe_flags = 0u;
        uint8_t vpe_key[32];
        memset(vpe_key, 0, sizeof(vpe_key));

        /* 1. Native Mali binary always passes through first with zero overhead */
        cl_program rp = g_cl.clCreateProgramWithBinary(rctx, 1u, dlist, &blen, &bptr, &bstat, &st);

        /* 2. #7B: If Mali rejects a verified Maleoon CLCC container (-42), try
         *    cached Mali native binary first (auto-evict on corruption), then
         *    independent OpenCL C source compilation via clCreateProgramWithSource. */
        if ((rp == NULL || st != CL_SUCCESS) &&
            (st == CL_INVALID_BINARY || bstat == CL_INVALID_BINARY)) {
            if (rp != NULL) {
                g_cl.clReleaseProgram(rp);
                rp = NULL;
            }
            enum mcl_vpe_family fam = mcl_vpe_classify_maleoon_binary(bptr, blen);
            if (fam != MCL_VPE_FAM_NONE) {
                mcl_vpe_compute_cache_key(bptr, blen, fam, vpe_key);
                uint8_t *cached_buf = NULL;
                size_t cached_len = 0u;
                if (mcl_vpe_cache_lookup(vpe_key, &cached_buf, &cached_len) == 0 &&
                    cached_buf != NULL && cached_len >= MCL_VPE_MIN_CACHED_BIN) {
                    const unsigned char *cptr = cached_buf;
                    size_t clen = cached_len;
                    cl_int cbstat = CL_SUCCESS;
                    cl_int cst = CL_INVALID_OPERATION;
                    cl_program crp = g_cl.clCreateProgramWithBinary(rctx, 1u, dlist, &clen,
                                                                    &cptr, &cbstat, &cst);
                    free(cached_buf);
                    if (crp != NULL && cst == CL_SUCCESS && cbstat == CL_SUCCESS) {
                        rp = crp;
                        st = CL_SUCCESS;
                        bstat = CL_SUCCESS;
                        vpe_flags = MCL_VPE_SLOT_TRANSLATED;
                    } else {
                        if (crp != NULL) g_cl.clReleaseProgram(crp);
                        /* Corrupted or driver-mismatched cached binary: evict & recompile */
                        mcl_vpe_cache_evict(vpe_key);
                    }
                } else {
                    free(cached_buf);
                }

                if (rp == NULL || st != CL_SUCCESS) {
                    size_t src_len = 0u;
                    const char *src_ptr = mcl_vpe_source_for_family(fam, &src_len);
                    if (src_ptr != NULL && src_len > 0u &&
                        g_cl.clCreateProgramWithSource != NULL) {
                        cl_int sst = CL_INVALID_OPERATION;
                        cl_program srp = g_cl.clCreateProgramWithSource(rctx, 1u, &src_ptr,
                                                                        &src_len, &sst);
                        if (srp != NULL && sst == CL_SUCCESS) {
                            rp = srp;
                            st = CL_SUCCESS;
                            bstat = CL_SUCCESS;
                            vpe_flags = MCL_VPE_SLOT_TRANSLATED | MCL_VPE_SLOT_NEEDS_SAVE;
                        } else {
                            if (srp != NULL) g_cl.clReleaseProgram(srp);
                            st = (sst != CL_SUCCESS) ? sst : CL_INVALID_BINARY;
                            bstat = st;
                        }
                    }
                }
            }
        }

        if (rp == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_INVALID_BINARY, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t ph = mcl_alloc_session_handle_locked(MCL_HT_PROGRAM, session_id, rp);
        if (ph != 0ull) {
            struct mcl_srv_slot *nps = mcl_lookup_slot_locked(ph, MCL_HT_PROGRAM);
            if (nps != NULL) {
                nps->ctx_handle = req->ctx_handle;
                if (vpe_flags != 0u) {
                    nps->vpe_compat_flags = vpe_flags;
                    memcpy(nps->vpe_cache_key, vpe_key, sizeof(vpe_key));
                }
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (ph == 0ull) {
            g_cl.clReleaseProgram(rp);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = ph, .extra = (uint64_t)(uint32_t)bstat };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_BUILD_PROGRAM: {
        if (len < sizeof(struct mcl_build_prog_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_build_prog_req *req = (const struct mcl_build_prog_req *)body;
        size_t ndev_bytes = (size_t)req->num_devices * sizeof(uint64_t);
        if (req->num_devices > 16u || req->options_len == 0u ||
            (size_t)(len - sizeof(*req)) < ndev_bytes ||
            (size_t)req->options_len > (size_t)(len - sizeof(*req)) - ndev_bytes) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const uint64_t *dh = (const uint64_t *)(body + sizeof(*req));
        cl_device_id rdevs[16];
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *ps = mcl_lookup_slot_locked(req->prog_handle, MCL_HT_PROGRAM);
        void *rprog = (ps != NULL) ? ps->real_ptr : NULL;
        uint8_t vpe_flags = (ps != NULL) ? ps->vpe_compat_flags : 0u;
        uint8_t vpe_key[32];
        if (ps != NULL) {
            memcpy(vpe_key, ps->vpe_cache_key, sizeof(vpe_key));
        } else {
            memset(vpe_key, 0, sizeof(vpe_key));
        }
        for (uint32_t i = 0; i < req->num_devices && rprog != NULL; i++) {
            struct mcl_srv_slot *ds = mcl_lookup_slot_locked(dh[i], MCL_HT_DEVICE);
            if (ds == NULL) {
                pthread_mutex_unlock(&g_tbl_lock);
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_DEVICE, NULL, 0u, -1);
            }
            rdevs[i] = ds->real_ptr;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (rprog == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_PROGRAM, NULL, 0u, -1);
        }
        const char *opts = (const char *)(body + sizeof(*req) + (size_t)req->num_devices * sizeof(uint64_t));
        if (opts[req->options_len - 1u] != '\0') {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_BUILD_OPTIONS, NULL, 0u, -1);
        }
        cl_int st = g_cl.clBuildProgram(rprog, req->num_devices,
                                        req->num_devices > 0u ? rdevs : NULL,
                                        opts[0] ? opts : NULL, NULL, NULL);
        if (st == CL_INVALID_BUILD_OPTIONS && (vpe_flags & MCL_VPE_SLOT_TRANSLATED) != 0u &&
            opts[0] != '\0') {
            char clean_opts[512];
            mcl_vpe_sanitize_build_options(opts, clean_opts, sizeof(clean_opts));
            st = g_cl.clBuildProgram(rprog, req->num_devices,
                                     req->num_devices > 0u ? rdevs : NULL,
                                     clean_opts[0] ? clean_opts : NULL, NULL, NULL);
            if (st == CL_INVALID_BUILD_OPTIONS && clean_opts[0] != '\0') {
                st = g_cl.clBuildProgram(rprog, req->num_devices,
                                         req->num_devices > 0u ? rdevs : NULL,
                                         NULL, NULL, NULL);
            }
        }
        /* Persist newly compiled native Mali binary into two-level cache (outside table lock) */
        if (st == CL_SUCCESS && (vpe_flags & MCL_VPE_SLOT_NEEDS_SAVE) != 0u &&
            g_cl.clGetProgramInfo != NULL) {
            size_t bsz_arr[64];
            memset(bsz_arr, 0, sizeof(bsz_arr));
            size_t ret_sz = 0u;
            if (g_cl.clGetProgramInfo(rprog, CL_PROGRAM_BINARY_SIZES,
                                      sizeof(bsz_arr), bsz_arr, &ret_sz) == CL_SUCCESS &&
                ret_sz >= sizeof(size_t) && (ret_sz % sizeof(size_t)) == 0u) {
                size_t ndevs = ret_sz / sizeof(size_t);
                size_t bsz = bsz_arr[0];
                if (ndevs >= 1u && ndevs <= 64u &&
                    bsz >= MCL_VPE_MIN_CACHED_BIN && bsz <= MCL_VPE_MAX_CACHED_BIN) {
                    uint8_t *mbuf = (uint8_t *)malloc(bsz);
                    if (mbuf != NULL) {
                        unsigned char *bptrs[64];
                        memset(bptrs, 0, sizeof(bptrs));
                        bptrs[0] = mbuf;
                        if (g_cl.clGetProgramInfo(rprog, CL_PROGRAM_BINARIES,
                                                  ndevs * sizeof(unsigned char *),
                                                  bptrs, NULL) == CL_SUCCESS) {
                            mcl_vpe_cache_save(vpe_key, mbuf, bsz);
                            pthread_mutex_lock(&g_tbl_lock);
                            struct mcl_srv_slot *ps2 = mcl_lookup_slot_locked(req->prog_handle, MCL_HT_PROGRAM);
                            if (ps2 != NULL && ps2->real_ptr == rprog) {
                                ps2->vpe_compat_flags &= (uint8_t)(~MCL_VPE_SLOT_NEEDS_SAVE);
                            }
                            pthread_mutex_unlock(&g_tbl_lock);
                        }
                        free(mbuf);
                    }
                }
            }
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, NULL, 0u, -1);
    }

    case MCL_OP_CREATE_KERNEL: {
        if (len < sizeof(struct mcl_create_kernel_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_kernel_req *req = (const struct mcl_create_kernel_req *)body;
        if (req->name_len == 0u || (size_t)req->name_len > (size_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const char *kname = (const char *)(body + sizeof(*req));
        if (kname[req->name_len - 1u] != '\0') {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_KERNEL_NAME, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *ps = mcl_lookup_slot_locked(req->prog_handle, MCL_HT_PROGRAM);
        void *rprog = (ps != NULL) ? ps->real_ptr : NULL;
        uint64_t prog_ctx_h = (ps != NULL) ? ps->ctx_handle : 0ull;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rprog == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_PROGRAM, NULL, 0u, -1);
        }
        cl_int st = CL_INVALID_OPERATION;
        cl_kernel rk = g_cl.clCreateKernel(rprog, kname, &st);
        if (rk == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st != CL_SUCCESS ? st : CL_INVALID_KERNEL_NAME, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t kh = mcl_alloc_session_handle_locked(MCL_HT_KERNEL, session_id, rk);
        if (kh != 0ull) {
            struct mcl_srv_slot *nks = mcl_lookup_slot_locked(kh, MCL_HT_KERNEL);
            if (nks != NULL) {
                nks->ctx_handle = prog_ctx_h;
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (kh == 0ull) {
            g_cl.clReleaseKernel(rk);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = kh, .extra = 0ull };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_SET_KERNEL_ARG: {
        if (len < sizeof(struct mcl_set_kernel_arg_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_set_kernel_arg_req *req = (const struct mcl_set_kernel_arg_req *)body;
        if (req->arg_kind > MCL_ARG_KIND_SAMPLER) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_ARG_VALUE, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *ks = mcl_lookup_slot_locked(req->kernel_handle, MCL_HT_KERNEL);
        void *rk = (ks != NULL) ? ks->real_ptr : NULL;
        void *rmem = NULL;
        void *rsampler = NULL;
        if (req->arg_kind == MCL_ARG_KIND_MEM) {
            if (len < sizeof(*req) + sizeof(uint64_t)) {
                pthread_mutex_unlock(&g_tbl_lock);
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_ARG_VALUE, NULL, 0u, -1);
            }
            uint64_t mh = 0ull;
            memcpy(&mh, body + sizeof(*req), sizeof(uint64_t));
            struct mcl_srv_slot *ms = mcl_lookup_slot_locked(mh, MCL_HT_MEM);
            rmem = (ms != NULL) ? ms->real_ptr : NULL;
            if (rmem == NULL) {
                pthread_mutex_unlock(&g_tbl_lock);
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_MEM_OBJECT, NULL, 0u, -1);
            }
        } else if (req->arg_kind == MCL_ARG_KIND_SAMPLER) {
            if (len < sizeof(*req) + sizeof(uint64_t)) {
                pthread_mutex_unlock(&g_tbl_lock);
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_ARG_VALUE, NULL, 0u, -1);
            }
            uint64_t sh = 0ull;
            memcpy(&sh, body + sizeof(*req), sizeof(uint64_t));
            struct mcl_srv_slot *ss = mcl_lookup_slot_locked(sh, MCL_HT_SAMPLER);
            rsampler = (ss != NULL) ? ss->real_ptr : NULL;
            if (rsampler == NULL) {
                pthread_mutex_unlock(&g_tbl_lock);
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_SAMPLER, NULL, 0u, -1);
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
        if (rk == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_KERNEL, NULL, 0u, -1);
        }

        cl_int st = CL_INVALID_OPERATION;
        if (req->arg_kind == MCL_ARG_KIND_LOCAL) {
            st = g_cl.clSetKernelArg(rk, req->arg_index, (size_t)req->arg_size, NULL);
        } else if (req->arg_kind == MCL_ARG_KIND_MEM) {
            st = g_cl.clSetKernelArg(rk, req->arg_index, sizeof(cl_mem), &rmem);
        } else if (req->arg_kind == MCL_ARG_KIND_SAMPLER) {
            st = g_cl.clSetKernelArg(rk, req->arg_index, sizeof(cl_sampler), &rsampler);
        } else {
            if (req->arg_size > (uint64_t)(len - sizeof(*req))) {
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_ARG_SIZE, NULL, 0u, -1);
            }
            st = g_cl.clSetKernelArg(rk, req->arg_index, (size_t)req->arg_size, body + sizeof(*req));
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, NULL, 0u, -1);
    }

    case MCL_OP_CREATE_SAMPLER: {
        if (len < sizeof(struct mcl_create_sampler_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_create_sampler_req *req = (const struct mcl_create_sampler_req *)body;
        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *cs = mcl_lookup_slot_locked(req->ctx_handle, MCL_HT_CONTEXT);
        void *rctx = (cs != NULL) ? cs->real_ptr : NULL;
        pthread_mutex_unlock(&g_tbl_lock);
        if (rctx == NULL) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_CONTEXT, NULL, 0u, -1);
        }

        cl_int st = CL_INVALID_OPERATION;
        cl_sampler rs = NULL;
        if (req->with_props != 0u) {
            cl_sampler_properties sprops[64];
            const cl_sampler_properties *sp = NULL;
            if (req->prop_words > 0u) {
                if (req->prop_words > 64u ||
                    (size_t)req->prop_words > ((size_t)(len - sizeof(*req)) / sizeof(uint64_t))) {
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                }
                memcpy(sprops, body + sizeof(*req), (size_t)req->prop_words * sizeof(uint64_t));
                size_t pi = 0u;
                int term_ok = 0;
                while (pi < (size_t)req->prop_words) {
                    if (sprops[pi] == 0ull) {
                        term_ok = 1;
                        break;
                    }
                    if (pi + 1u >= (size_t)req->prop_words) {
                        break;
                    }
                    pi += 2u;
                }
                if (!term_ok) {
                    return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_PROPERTY, NULL, 0u, -1);
                }
                sp = sprops;
            }
            if (g_cl.clCreateSamplerWithProperties != NULL) {
                rs = g_cl.clCreateSamplerWithProperties(rctx, sp, &st);
            } else if (g_cl.clCreateSampler != NULL) {
                cl_bool norm = 1u;
                cl_addressing_mode addr = CL_ADDRESS_CLAMP;
                cl_filter_mode filt = CL_FILTER_NEAREST;
                int seen_norm = 0, seen_addr = 0, seen_filt = 0;
                if (sp != NULL) {
                    for (size_t i = 0u; sp[i] != 0ull; i += 2u) {
                        uint64_t k = sp[i];
                        uint64_t v = sp[i + 1u];
                        if ((v >> 32) != 0ull) {
                            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                        }
                        if (k == CL_SAMPLER_NORMALIZED_COORDS) {
                            if (seen_norm) return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                            seen_norm = 1;
                            norm = (cl_bool)v;
                        } else if (k == CL_SAMPLER_ADDRESSING_MODE) {
                            if (seen_addr) return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                            seen_addr = 1;
                            addr = (cl_addressing_mode)v;
                        } else if (k == CL_SAMPLER_FILTER_MODE) {
                            if (seen_filt) return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                            seen_filt = 1;
                            filt = (cl_filter_mode)v;
                        } else {
                            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
                        }
                    }
                }
                rs = g_cl.clCreateSampler(rctx, norm, addr, filt, &st);
            }
        } else {
            if (g_cl.clCreateSampler != NULL) {
                rs = g_cl.clCreateSampler(rctx, req->normalized_coords,
                                          req->addressing_mode, req->filter_mode, &st);
            } else if (g_cl.clCreateSamplerWithProperties != NULL) {
                const cl_sampler_properties sprops[7] = {
                    CL_SAMPLER_NORMALIZED_COORDS, (cl_sampler_properties)req->normalized_coords,
                    CL_SAMPLER_ADDRESSING_MODE,   (cl_sampler_properties)req->addressing_mode,
                    CL_SAMPLER_FILTER_MODE,       (cl_sampler_properties)req->filter_mode,
                    0ull
                };
                rs = g_cl.clCreateSamplerWithProperties(rctx, sprops, &st);
            }
        }
        if (rs == NULL || st != CL_SUCCESS) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id,
                                  st != CL_SUCCESS ? st : CL_INVALID_OPERATION, NULL, 0u, -1);
        }
        pthread_mutex_lock(&g_tbl_lock);
        uint64_t sh = mcl_alloc_session_handle_locked(MCL_HT_SAMPLER, session_id, rs);
        pthread_mutex_unlock(&g_tbl_lock);
        if (sh == 0ull) {
            if (g_cl.clReleaseSampler != NULL) {
                (void)g_cl.clReleaseSampler(rs);
            }
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_OUT_OF_HOST_MEMORY, NULL, 0u, -1);
        }
        struct mcl_handle_resp resp = { .handle = sh, .extra = 0ull };
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_SUCCESS, &resp, sizeof(resp), -1);
    }

    case MCL_OP_ENQUEUE_NDRANGE_KERNEL: {
        if (len < sizeof(struct mcl_ndrange_req)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const struct mcl_ndrange_req *req = (const struct mcl_ndrange_req *)body;
        if (req->work_dim < 1u || req->work_dim > 3u || req->num_wait_events > 64u ||
            (size_t)req->num_wait_events * sizeof(uint64_t) > (size_t)(len - sizeof(*req))) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const uint64_t *ev_h = (const uint64_t *)(body + sizeof(*req));
        cl_event wait_evs[64];
        uint32_t ev_idxs[64], ev_gens[64];
        uint32_t ev_pinned = 0u;

        pthread_mutex_lock(&g_tbl_lock);
        struct mcl_srv_slot *qs = mcl_lookup_slot_session_locked(req->queue_handle, MCL_HT_QUEUE, session_id);
        struct mcl_srv_slot *ks = mcl_lookup_slot_session_locked(req->kernel_handle, MCL_HT_KERNEL, session_id);
        void *rq = (qs != NULL) ? qs->real_ptr : NULL;
        void *rk = (ks != NULL) ? ks->real_ptr : NULL;
        uint64_t q_ctx_h = (qs != NULL) ? qs->ctx_handle : 0ull;
        uint64_t k_ctx_h = (ks != NULL) ? ks->ctx_handle : 0ull;
        uint64_t q_dev_h = (qs != NULL) ? qs->dev_handle : 0ull;
        uint32_t q_ctx_slot_idx = (qs != NULL) ? qs->q_ctx_slot_idx : 0u;
        uint32_t q_ctx_gen = (qs != NULL) ? qs->q_ctx_gen : 0u;
        uint64_t q_props = (qs != NULL) ? qs->q_properties : 0ull;
        uint64_t q_ext_k = (qs != NULL) ? qs->q_extra_key : 0ull;
        uint64_t q_ext_v = (qs != NULL) ? qs->q_extra_val : 0ull;
        uint32_t q_with_props = (qs != NULL) ? qs->q_with_props : 0u;
        uint32_t q_prop_words = (qs != NULL) ? qs->q_prop_words : 0u;
        uint32_t q_heal_cnt = (qs != NULL) ? qs->q_heal_count : MCL_MAX_QUEUE_HEALS;
        uint32_t qs_idx = 0u, qs_gen = 0u, ks_idx = 0u, ks_gen = 0u;
        uint64_t q_raw_props[64];
        memset(q_raw_props, 0, sizeof(q_raw_props));
        if (qs != NULL && q_prop_words > 0u && q_prop_words <= 64u) {
            memcpy(q_raw_props, qs->q_raw_props, (size_t)q_prop_words * sizeof(uint64_t));
        }
        int ev_ok = 1;
        for (uint32_t i = 0; i < req->num_wait_events && rq != NULL && rk != NULL; i++) {
            struct mcl_srv_slot *es = mcl_lookup_slot_session_locked(ev_h[i], MCL_HT_EVENT, session_id);
            if (es == NULL) {
                ev_ok = 0;
                break;
            }
            wait_evs[i] = es->real_ptr;
            ev_idxs[i] = (uint32_t)(es - g_slots);
            ev_gens[i] = es->gen;
        }
        int ctx_match = (q_ctx_h != 0ull && k_ctx_h != 0ull) ? ((q_ctx_h == k_ctx_h) ? 1 : 0) : -1;
        if (rq != NULL && rk != NULL && ev_ok && ctx_match != 0) {
            qs->in_flight++;
            qs_idx = (uint32_t)(qs - g_slots);
            qs_gen = qs->gen;
            ks->in_flight++;
            ks_idx = (uint32_t)(ks - g_slots);
            ks_gen = ks->gen;
            for (uint32_t i = 0; i < req->num_wait_events; i++) {
                g_slots[ev_idxs[i]].in_flight++;
            }
            ev_pinned = req->num_wait_events;
        }
        pthread_mutex_unlock(&g_tbl_lock);

        if (rq == NULL) {
            mcl_log_ndrange_diag(session_id, req->queue_handle, NULL, 0ull, 0ull, 0ull, -1, CL_INVALID_COMMAND_QUEUE, 0);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_COMMAND_QUEUE, NULL, 0u, -1);
        }
        if (rk == NULL) {
            mcl_log_ndrange_diag(session_id, req->queue_handle, rq, q_props, q_ext_k, q_ext_v, -1, CL_INVALID_KERNEL, 0);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_KERNEL, NULL, 0u, -1);
        }
        if (!ev_ok) {
            mcl_log_ndrange_diag(session_id, req->queue_handle, rq, q_props, q_ext_k, q_ext_v, ctx_match, CL_INVALID_EVENT, 0);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_EVENT, NULL, 0u, -1);
        }
        if (ctx_match == 0) {
            mcl_log_ndrange_diag(session_id, req->queue_handle, rq, q_props, q_ext_k, q_ext_v, 0, CL_INVALID_CONTEXT, 0);
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_CONTEXT, NULL, 0u, -1);
        }

        size_t gwo[3] = { (size_t)req->global_work_offset[0], (size_t)req->global_work_offset[1], (size_t)req->global_work_offset[2] };
        size_t gws[3] = { (size_t)req->global_work_size[0], (size_t)req->global_work_size[1], (size_t)req->global_work_size[2] };
        size_t lws[3] = { (size_t)req->local_work_size[0], (size_t)req->local_work_size[1], (size_t)req->local_work_size[2] };
        cl_event rev = NULL;
        cl_int st = g_cl.clEnqueueNDRangeKernel(rq, rk, req->work_dim,
                                                req->has_global_offset ? gwo : NULL,
                                                gws,
                                                req->has_local_size ? lws : NULL,
                                                req->num_wait_events,
                                                req->num_wait_events ? wait_evs : NULL,
                                                req->want_event ? &rev : NULL);
        int healed = 0;
        /* Bounded 1-shot CSF fatal-error queue recovery when Mali poisons a host queue (-36).
         * Because qs holds an in_flight pin on its parent context slot (q_ctx_slot_idx), rctx
         * remains live even if the caller already called clReleaseContext(ctx). */
        if (st == CL_INVALID_COMMAND_QUEUE && ctx_match != 0 &&
            (q_props & CL_QUEUE_ON_DEVICE) == 0ull &&
            q_heal_cnt < MCL_MAX_QUEUE_HEALS && q_ctx_h != 0ull && q_dev_h != 0ull) {
            pthread_mutex_lock(&g_tbl_lock);
            void *rctx = NULL;
            if (q_ctx_slot_idx > 0u && q_ctx_slot_idx < MCL_MAX_HANDLES &&
                g_slots[q_ctx_slot_idx].kind == MCL_HT_CONTEXT &&
                g_slots[q_ctx_slot_idx].gen == q_ctx_gen) {
                rctx = g_slots[q_ctx_slot_idx].real_ptr;
            } else {
                struct mcl_srv_slot *cs = mcl_lookup_slot_session_locked(q_ctx_h, MCL_HT_CONTEXT, session_id);
                rctx = (cs != NULL) ? cs->real_ptr : NULL;
            }
            struct mcl_srv_slot *ds = mcl_lookup_slot_locked(q_dev_h, MCL_HT_DEVICE);
            void *rdev = (ds != NULL) ? ds->real_ptr : NULL;
            pthread_mutex_unlock(&g_tbl_lock);
            if (rctx != NULL && rdev != NULL) {
                cl_int cst = CL_INVALID_OPERATION;
                cl_command_queue new_rq = NULL;
                if (q_with_props && g_cl.clCreateCommandQueueWithProperties != NULL) {
                    const cl_queue_properties *qp = (q_prop_words > 0u) ? q_raw_props : NULL;
                    new_rq = g_cl.clCreateCommandQueueWithProperties(rctx, rdev, qp, &cst);
                } else if (g_cl.clCreateCommandQueue != NULL) {
                    new_rq = g_cl.clCreateCommandQueue(rctx, rdev, q_props, &cst);
                }
                if (new_rq != NULL && cst == CL_SUCCESS) {
                    cl_command_queue retry_rq = NULL;
                    cl_command_queue discard_rq = new_rq;
                    pthread_mutex_lock(&g_tbl_lock);
                    struct mcl_srv_slot *qs2 = mcl_lookup_slot_session_locked(req->queue_handle, MCL_HT_QUEUE, session_id);
                    if (qs2 != NULL && qs2->real_ptr == rq &&
                        qs2->q_heal_count < MCL_MAX_QUEUE_HEALS &&
                        qs2->q_retired_count < MCL_MAX_QUEUE_HEALS) {
                        qs2->q_retired_ptrs[qs2->q_retired_count++] = rq;
                        qs2->real_ptr = new_rq;
                        qs2->q_heal_count++;
                        retry_rq = new_rq;
                        discard_rq = NULL;
                    } else if (qs2 != NULL && qs2->real_ptr != rq && qs2->real_ptr != NULL) {
                        /* Another worker already recreated the queue concurrently */
                        retry_rq = qs2->real_ptr;
                    }
                    pthread_mutex_unlock(&g_tbl_lock);
                    if (discard_rq != NULL && g_cl.clReleaseCommandQueue != NULL) {
                        (void)g_cl.clReleaseCommandQueue(discard_rq);
                    }
                    if (retry_rq != NULL) {
                        rev = NULL;
                        st = g_cl.clEnqueueNDRangeKernel(retry_rq, rk, req->work_dim,
                                                         req->has_global_offset ? gwo : NULL,
                                                         gws,
                                                         req->has_local_size ? lws : NULL,
                                                         req->num_wait_events,
                                                         req->num_wait_events ? wait_evs : NULL,
                                                         req->want_event ? &rev : NULL);
                        healed = 1;
                        mcl_log_ndrange_diag(session_id, req->queue_handle, retry_rq, q_props, q_ext_k, q_ext_v, ctx_match, st, healed);
                    }
                }
            }
        }
        if (st != CL_SUCCESS && !healed) {
            mcl_log_ndrange_diag(session_id, req->queue_handle, rq, q_props, q_ext_k, q_ext_v, ctx_match, st, 0);
        }
        for (uint32_t i = 0; i < ev_pinned; i++) {
            mcl_release_inflight_slot(ev_idxs[i], ev_gens[i]);
        }
        mcl_release_inflight_slot(ks_idx, ks_gen);
        mcl_release_inflight_slot(qs_idx, qs_gen);

        struct mcl_handle_resp resp = { .handle = 0ull, .extra = 0ull };
        if (st == CL_SUCCESS && req->want_event && rev != NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            resp.handle = mcl_alloc_session_handle_locked(MCL_HT_EVENT, session_id, rev);
            pthread_mutex_unlock(&g_tbl_lock);
            if (resp.handle == 0ull) g_cl.clReleaseEvent(rev);
        }
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, &resp, sizeof(resp), -1);
    }

    case MCL_OP_WAIT_FOR_EVENTS: {
        uint32_t nevs = len / (uint32_t)sizeof(uint64_t);
        if (nevs == 0u || nevs > 64u || len != nevs * sizeof(uint64_t)) {
            return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_VALUE, NULL, 0u, -1);
        }
        const uint64_t *eh = (const uint64_t *)body;
        cl_event revs[64];
        pthread_mutex_lock(&g_tbl_lock);
        for (uint32_t i = 0; i < nevs; i++) {
            struct mcl_srv_slot *es = mcl_lookup_slot_locked(eh[i], MCL_HT_EVENT);
            if (es == NULL) {
                pthread_mutex_unlock(&g_tbl_lock);
                return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_EVENT, NULL, 0u, -1);
            }
            revs[i] = es->real_ptr;
        }
        pthread_mutex_unlock(&g_tbl_lock);
        cl_int st = g_cl.clWaitForEvents(nevs, revs);
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, st, NULL, 0u, -1);
    }

    default:
        return srv_send_reply(cfd, hdr->opcode, hdr->req_id, CL_INVALID_OPERATION, NULL, 0u, -1);
    }
}

#define MCL_MAX_WORKERS 128

static int g_active_cfds[MCL_MAX_WORKERS];

struct mcl_session_arg {
    int      cfd;
    uint32_t session_id;
    int      worker_slot;
};

static void *mcl_session_worker(void *arg)
{
    struct mcl_session_arg *sa = (struct mcl_session_arg *)arg;
    int cfd = sa->cfd;
    uint32_t session_id = sa->session_id;
    int wslot = sa->worker_slot;
    free(sa);

    while (!__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
        struct mcl_rpc_hdr hdr;
        int rfd = -1;
        if (srv_recv_all(cfd, &hdr, sizeof(hdr), &rfd) != 0) {
            if (rfd >= 0) close(rfd);
            break;
        }
        if (hdr.magic != MALI_CL_RPC_MAGIC || hdr.version != MALI_CL_RPC_VERSION ||
            hdr.payload_len > MALI_CL_MAX_PAYLOAD) {
            if (rfd >= 0) close(rfd);
            break;
        }
        uint8_t *body = NULL;
        if (hdr.payload_len > 0u) {
            body = (uint8_t *)malloc(hdr.payload_len);
            if (body == NULL) {
                if (rfd >= 0) close(rfd);
                break;
            }
            if (srv_recv_all(cfd, body, hdr.payload_len, (rfd < 0) ? &rfd : NULL) != 0) {
                free(body);
                if (rfd >= 0) close(rfd);
                break;
            }
        }

        int rc = srv_handle_request(cfd, session_id, &hdr, body, rfd);
        if (rfd >= 0) {
            close(rfd);
        }
        free(body);
        if (rc != 0) {
            break;
        }
    }

    pthread_mutex_lock(&g_tbl_lock);
    if (wslot >= 0 && wslot < MCL_MAX_WORKERS) {
        g_active_cfds[wslot] = -1;
    }
    pthread_mutex_unlock(&g_tbl_lock);
    close(cfd);
    mcl_reap_session(session_id);
    if (__atomic_sub_fetch(&g_active_workers, 1, __ATOMIC_SEQ_CST) == 0 &&
        __atomic_load_n(&g_shutting_down, __ATOMIC_SEQ_CST) != 0) {
        mcl_wake_signal();
    }
    return NULL;
}

#ifndef DIJUN_MALI_CL_DAEMON_EMBED
int main(int argc, char **argv)
{
    const char *sock_path = NULL;
    const char *blob_path = NULL;
    uint32_t max_clients = 0u;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_mali_cl_daemon tag=%s\n", MCL_DAEMON_TAG);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--blob") == 0 && i + 1 < argc) {
            blob_path = argv[++i];
        } else if (strcmp(argv[i], "--max-clients") == 0 && i + 1 < argc) {
            char *ep = NULL;
            errno = 0;
            long v = strtol(argv[++i], &ep, 10);
            if (errno == 0 && ep != NULL && *ep == '\0' && v > 0 && v < 100000) {
                max_clients = (uint32_t)v;
            }
        }
    }

    if (sock_path == NULL) {
        sock_path = getenv("DIJUN_MALI_CL_SOCK");
    }
    if (sock_path == NULL || sock_path[0] == '\0') {
        sock_path = MALI_CL_DEFAULT_SOCK;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (mcl_validate_sock_path(sock_path, sizeof(addr.sun_path)) != 0) {
        fprintf(stderr, "mali_cl_daemon: invalid socket path\n");
        return 3;
    }
    size_t slen = strlen(sock_path);
    memcpy(addr.sun_path, sock_path, slen + 1u);

    mcl_wake_init();

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = mcl_sig_handler;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (mcl_load_mali_driver(blob_path) != 0) {
        struct sigaction sd;
        memset(&sd, 0, sizeof(sd));
        sd.sa_handler = SIG_DFL;
        (void)sigaction(SIGINT, &sd, NULL);
        (void)sigaction(SIGTERM, &sd, NULL);
        mcl_wake_close();
        return 2;
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        fprintf(stderr, "mali_cl_daemon: socket() failed: %s\n", strerror(errno));
        struct sigaction sd;
        memset(&sd, 0, sizeof(sd));
        sd.sa_handler = SIG_DFL;
        (void)sigaction(SIGINT, &sd, NULL);
        (void)sigaction(SIGTERM, &sd, NULL);
        mcl_unload_driver();
        mcl_wake_close();
        return 4;
    }
    {
        struct stat existing_st;
        if (lstat(sock_path, &existing_st) == 0) {
            if (!S_ISSOCK(existing_st.st_mode)) {
                fprintf(stderr, "mali_cl_daemon: refusing to unlink non-socket path %s\n", sock_path);
                close(lfd);
                struct sigaction sd;
                memset(&sd, 0, sizeof(sd));
                sd.sa_handler = SIG_DFL;
                (void)sigaction(SIGINT, &sd, NULL);
                (void)sigaction(SIGTERM, &sd, NULL);
                mcl_unload_driver();
                mcl_wake_close();
                return 5;
            }
            (void)unlink(sock_path);
        }
    }
    mode_t prev_umask = umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    umask(prev_umask);
    if (brc != 0) {
        fprintf(stderr, "mali_cl_daemon: bind(%s) failed: %s\n", sock_path, strerror(errno));
        close(lfd);
        struct sigaction sd;
        memset(&sd, 0, sizeof(sd));
        sd.sa_handler = SIG_DFL;
        (void)sigaction(SIGINT, &sd, NULL);
        (void)sigaction(SIGTERM, &sd, NULL);
        mcl_unload_driver();
        mcl_wake_close();
        return 5;
    }
    struct stat bound_st;
    int has_bound_st = (lstat(sock_path, &bound_st) == 0 && S_ISSOCK(bound_st.st_mode)) ? 1 : 0;
    if (!has_bound_st || (bound_st.st_mode & 0777) != 0666) {
        (void)chmod(sock_path, 0666);
    }
    if (listen(lfd, 32) != 0) {
        fprintf(stderr, "mali_cl_daemon: listen() failed: %s\n", strerror(errno));
        close(lfd);
        if (has_bound_st) {
            struct stat cur_st;
            if (lstat(sock_path, &cur_st) == 0 && S_ISSOCK(cur_st.st_mode) &&
                cur_st.st_dev == bound_st.st_dev && cur_st.st_ino == bound_st.st_ino) {
                (void)unlink(sock_path);
            }
        }
        struct sigaction sd;
        memset(&sd, 0, sizeof(sd));
        sd.sa_handler = SIG_DFL;
        (void)sigaction(SIGINT, &sd, NULL);
        (void)sigaction(SIGTERM, &sd, NULL);
        mcl_unload_driver();
        mcl_wake_close();
        return 6;
    }

    for (int i = 0; i < MCL_MAX_WORKERS; i++) {
        g_active_cfds[i] = -1;
    }

    pthread_t joined_threads[MCL_MAX_WORKERS];
    size_t joined_cnt = 0u;
    uint32_t next_session = 1u;
    uint32_t accepted_total = 0u;
    int accept_backoff_ms = 50;
    int fatal_loop_err = 0;

    while (!__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
        if (max_clients > 0u && accepted_total >= max_clients) {
            break;
        }
        struct pollfd pfds[2];
        nfds_t nf = 0;
        pfds[nf].fd = lfd;
        pfds[nf].events = POLLIN;
        pfds[nf].revents = 0;
        nf++;
        int wrfd = mcl_wake_read_fd();
        if (wrfd >= 0) {
            pfds[nf].fd = wrfd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            nf++;
        }
        /* Event-driven 0 Hz idle wakeup (deep-sleep friendly with #10B mem suspend) */
        int pr = poll(pfds, nf, (nf == 2) ? -1 : 5000);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "mali_cl_daemon: poll() fatal error: %s\n", strerror(errno));
            fatal_loop_err = 1;
            break;
        }
        if (nf == 2 && (pfds[1].revents & POLLIN) != 0) {
            mcl_wake_drain();
        }
        if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
            break;
        }
        if (pr == 0) {
            continue;
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLIN) == 0) {
            fprintf(stderr, "mali_cl_daemon: listen socket revents=0x%x, stopping\n",
                    (unsigned)pfds[0].revents);
            fatal_loop_err = 1;
            break;
        }
        if ((pfds[0].revents & POLLIN) == 0) {
            continue;
        }

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            int ae = errno;
            if (ae == EINTR || ae == EAGAIN || ae == EWOULDBLOCK || ae == ECONNABORTED) {
                continue;
            }
            if (ae == EMFILE || ae == ENFILE || ae == ENOBUFS || ae == ENOMEM) {
                fprintf(stderr, "mali_cl_daemon: accept4 transient (%s), backoff=%dms\n",
                        strerror(ae), accept_backoff_ms);
                mcl_wait_backoff_ms(accept_backoff_ms);
                if (accept_backoff_ms < 500) {
                    accept_backoff_ms *= 2;
                    if (accept_backoff_ms > 500) accept_backoff_ms = 500;
                }
                continue;
            }
            fprintf(stderr, "mali_cl_daemon: accept4 fatal (%s)\n", strerror(ae));
            fatal_loop_err = 1;
            break;
        }
        accept_backoff_ms = 50;

        int wslot = -1;
        pthread_mutex_lock(&g_tbl_lock);
        for (int i = 0; i < MCL_MAX_WORKERS; i++) {
            if (g_active_cfds[i] < 0) {
                g_active_cfds[i] = cfd;
                wslot = i;
                break;
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);

        if (wslot < 0) {
            fprintf(stderr, "mali_cl_daemon: worker limit (%d) reached, rejecting client\n",
                    MCL_MAX_WORKERS);
            close(cfd);
            mcl_wait_backoff_ms(20);
            continue;
        }

        struct mcl_session_arg *sarg = (struct mcl_session_arg *)calloc(1u, sizeof(*sarg));
        if (sarg == NULL) {
            pthread_mutex_lock(&g_tbl_lock);
            g_active_cfds[wslot] = -1;
            pthread_mutex_unlock(&g_tbl_lock);
            close(cfd);
            mcl_wait_backoff_ms(50);
            continue;
        }
        sarg->cfd = cfd;
        sarg->session_id = next_session++;
        sarg->worker_slot = wslot;
        if (next_session == 0u) {
            next_session = 1u;
        }

        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        int joinable = (max_clients > 0u && joined_cnt < MCL_MAX_WORKERS) ? 1 : 0;
        if (!joinable) {
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        }
        __atomic_add_fetch(&g_active_workers, 1, __ATOMIC_ACQ_REL);
        if (pthread_create(&th, &attr, mcl_session_worker, sarg) != 0) {
            __atomic_sub_fetch(&g_active_workers, 1, __ATOMIC_ACQ_REL);
            pthread_attr_destroy(&attr);
            pthread_mutex_lock(&g_tbl_lock);
            g_active_cfds[wslot] = -1;
            pthread_mutex_unlock(&g_tbl_lock);
            close(cfd);
            free(sarg);
            mcl_wait_backoff_ms(50);
            continue;
        }
        pthread_attr_destroy(&attr);
        if (joinable) {
            joined_threads[joined_cnt++] = th;
        }
        accepted_total++;
    }

    close(lfd);
    if (has_bound_st) {
        struct stat cur_st;
        if (lstat(sock_path, &cur_st) == 0 && S_ISSOCK(cur_st.st_mode) &&
            cur_st.st_dev == bound_st.st_dev && cur_st.st_ino == bound_st.st_ino) {
            (void)unlink(sock_path);
        }
    }

    if (fatal_loop_err) {
        __atomic_store_n(&g_stop_flag, 1, __ATOMIC_RELEASE);
        mcl_wake_signal();
    }
    if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&g_tbl_lock);
        for (int i = 0; i < MCL_MAX_WORKERS; i++) {
            if (g_active_cfds[i] >= 0) {
                (void)shutdown(g_active_cfds[i], SHUT_RDWR);
            }
        }
        pthread_mutex_unlock(&g_tbl_lock);
    }

    for (size_t i = 0; i < joined_cnt; i++) {
        (void)pthread_join(joined_threads[i], NULL);
    }
    /* Bounded wait for detached workers before unloading DSOs (prevent dlclose UAF) */
    __atomic_store_n(&g_shutting_down, 1, __ATOMIC_SEQ_CST);
    for (int w = 0; w < 200 && __atomic_load_n(&g_active_workers, __ATOMIC_SEQ_CST) > 0; w++) {
        mcl_wait_backoff_ms(10);
    }
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    (void)sigaction(SIGINT, &sa_dfl, NULL);
    (void)sigaction(SIGTERM, &sa_dfl, NULL);
    if (__atomic_load_n(&g_active_workers, __ATOMIC_ACQUIRE) == 0) {
        mcl_vpe_cache_reset_mem();
        mcl_unload_driver();
        mcl_wake_close();
    } else {
        fprintf(stderr, "mali_cl_daemon: warn %d worker(s) still busy on exit, skipping dlclose\n",
                __atomic_load_n(&g_active_workers, __ATOMIC_ACQUIRE));
    }
    return 0;
}
#endif /* DIJUN_MALI_CL_DAEMON_EMBED */
