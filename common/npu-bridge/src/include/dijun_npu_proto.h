/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_npu_proto.h - Sidecar <-> HMOS XRING O1 NPU v2 Runtime Protocol & ABI
 *
 * Task: W45-NPU-FULL-R2 (offline build)
 *
 * Silicon: VeriSilicon VIP9000 NanoQI MP6 (PID 0x1000002B, npu_subsys / hpc)
 * Kernel Drivers: rpmsg_ns -> virtio_rpmsg_bus -> xring-ocm -> hpc_mem ->
 *                 hpc_mbox -> xring-hpc -> hpc_cdev -> hpc_rpmsg ->
 *                 hpc_mitee_crypto -> npu_freq_qos -> npu_freq_drv
 * Userspace Runtime: /data/dijun-ext/npu_runtime.erofs -> /vendor/lib64/
 *   Primary C ABI (38 sym): libNPURuntime_wrapper.so
 *   Fallback C++ ABI (25 sym): libNPURuntime.so + libNBGlinker.so + libmodel_zoo.so
 * Wire Socket: /dev/unix/socket/dijun/npu.v1 (SOCK_SEQPACKET + SCM_RIGHTS)
 * ============================================================================ */

#ifndef DIJUN_NPU_PROTO_H
#define DIJUN_NPU_PROTO_H

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NPU_SOCKET_PATH      "/dev/unix/socket/dijun/npu.v1"
#define DIJUN_NPU_ETC_ROOT         "/vendor/etc/npu"
#define DIJUN_NPU_AIAWB_YAML_REL   "config/model_zoo/aiawb.yaml"
#define DIJUN_NPU_COMPILER_CFG_REL "compiler/VIP9000NANOQI_MP6_PID0X1000002B.config"
#define DIJUN_NPU_AON_CFG_REL      "config/aon/config.json"
#define DIJUN_NPU_AIAWB_MODEL_DIR  "models/aiawb"

#define DIJUN_NPU_MAGIC         0x444A5343u /* "DJSC" */
#define DIJUN_NPU_PROTO_VER_V1  0x0001u
#define DIJUN_NPU_PROTO_VER     0x0002u
#define DIJUN_SUBSYS_NPU        8u

#define DIJUN_NPU_MSG_REQ       1u
#define DIJUN_NPU_MSG_RESP      2u
#define DIJUN_NPU_MSG_PING_PONG 5u

#define DIJUN_NPU_OP_PROBE_STATUS    1u
#define DIJUN_NPU_OP_EVAL_AIAWB_GATE 2u
#define DIJUN_NPU_OP_LOAD_MODEL      3u
#define DIJUN_NPU_OP_INFER_DMABUF    4u
#define DIJUN_NPU_OP_UNLOAD_MODEL    5u
#define DIJUN_NPU_OP_SET_FREQ        6u

#define DIJUN_NPU_MAX_IN_TENSORS  8u
#define DIJUN_NPU_MAX_OUT_TENSORS 8u
#define DIJUN_NPU_MAX_FDS         16u /* 8 input + 8 output SCM_RIGHTS DMA-BUF fds */
#define DIJUN_NPU_MAX_PAYLOAD     4096u

/* Verified from xring-modules/drivers/hpc/hrp/hpc_cdev.c & hpc_cdev.ko */
struct dijun_hpc_tsens_info {
    int32_t sensor_id;
    int32_t temp;
};

#define DIJUN_HPC_IOCTL_BOOT              0x00005800u /* _IO('X', 0) */
#define DIJUN_HPC_IOCTL_QUERY_BOOT_STATUS 0x00005801u /* _IO('X', 1) */
#define DIJUN_HPC_IOCTL_QUERY_TEMP        0xc0085802u /* _IOWR('X', 2, struct dijun_hpc_tsens_info) */

/* P1-1 (66d0252e) aligned /dev/hpc-rpmsg & /dev/ocm-buf UAPI contract */
#define DIJUN_NPU_BACKEND_PARAM_NAME      "persist.dijun.npu.backend"
#define DIJUN_NPU_OCM_TOTAL_BYTES         0x00440000u /* 4.25 MiB physical window */
#define DIJUN_NPU_OCM_DPU_CARVEOUT_BYTES  0x00400000u /* 4.00 MiB reserved for DPU */
#define DIJUN_NPU_OCM_USABLE_PAGE_BYTES   0x0003F000u /* 63 * 4 KiB = 252 KiB NPU pool */
#define DIJUN_NPU_OCM_PAGE_SIZE           4096u
#define DIJUN_NPU_OCM_IDR_MIN             1
#define DIJUN_NPU_OCM_IDR_MAX_EXCL        16

#define DIJUN_HPC_MEM_BUF_DMA             0u
#define DIJUN_HPC_MEM_BUF_OCM             1u
#define DIJUN_HPC_IOCTL_DMA_BUFF_MAP      0xC03C5800u /* _IOWR('X', 0, 60B) */
#define DIJUN_HPC_IOCTL_DMA_BUFF_UNMAP    0xC03C5801u /* _IOWR('X', 1, 60B) */
#define DIJUN_OCM_IOCTL_ALLOC             0xC0084F01u /* _IOWR('O', 1, 8B) */
#define DIJUN_OCM_IOCTL_FREQ              0xC0044F02u /* _IOWR('O', 2, 4B) */

enum dijun_npu_route_mode {
    DIJUN_NPU_ROUTE_MODE_STOCK        = 0u,
    DIJUN_NPU_ROUTE_MODE_OSS          = 1u,
    DIJUN_NPU_ROUTE_MODE_OSS_FALLBACK = 2u
};

struct dijun_ocm_buf_info {
    int32_t  fd;
    uint32_t size;
};

struct dijun_hpc_rpmsg_mem_map_info {
    uint8_t  flag;
    uint8_t  flag4k;
    uint8_t  pad[2];
    int32_t  prot;
    int32_t  sid;
    int32_t  ssid;
    uint32_t da;
};

struct dijun_hpc_rpmsg_mem_info {
    int32_t  heap_status;
    int32_t  fd;
    uint32_t size;
    uint32_t type; /* DIJUN_HPC_MEM_BUF_DMA(0) or DIJUN_HPC_MEM_BUF_OCM(1) */
    int32_t  idr;
    struct dijun_hpc_rpmsg_mem_map_info mcu;
    struct dijun_hpc_rpmsg_mem_map_info vip;
};

/* Verified Linux UAPI <linux/dma-heap.h> & libNBGlinker.so::0x1c36c..0x1c390 */
#define DIJUN_DMA_HEAP_SYSTEM_PATH        "/dev/dma_heap/system"
#define DIJUN_DMA_HEAP_IOCTL_ALLOC        0xc0184800u /* _IOWR('H', 0x0, struct dijun_dma_heap_allocation_data) */

struct dijun_dma_heap_allocation_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};

/* Verified VIP9000 NanoQI MP6 NBG Binary Header */
#define DIJUN_NBG_MAGIC_LE  0x4E4D5056u /* "VPMN" */
#define DIJUN_NBG_HW_TARGET 0x1000002Bu /* VIP9000NANOQI_MP6_PID0X1000002B */

struct dijun_nbg_hdr_prefix {
    uint32_t magic;       /* +0x00: "VPMN" (0x4E4D5056 LE) */
    uint32_t format_ver;  /* +0x04: 0x00010020 */
    uint32_t hw_target;   /* +0x08: 0x1000002B */
    char     net_name[64];/* +0x0c */
};

/* Device bitmask in dijun_npu_probe_resp.dev_open_mask.
 * Note: bit 3 (/dev/hpc-mdr) does NOT exist in production OS4.0.5.0 kernel modules
 * and is intentionally NOT probed in v2; all 7 real nodes yield mask 0xf7. */
#define DIJUN_NPU_DEV_HPC_CDEV      (1u << 0) /* /dev/hpc-cdev */
#define DIJUN_NPU_DEV_HPC_RPMSG     (1u << 1) /* /dev/hpc-rpmsg */
#define DIJUN_NPU_DEV_HPC_HEAP      (1u << 2) /* /dev/hpc-heap */
#define DIJUN_NPU_DEV_HPC_MDR_OBS   (1u << 3) /* obsolete, absent in OS4.0.5.0 */
#define DIJUN_NPU_DEV_OCM_BUF       (1u << 4) /* /dev/ocm-buf */
#define DIJUN_NPU_DEV_FREQ_QOS      (1u << 5) /* /dev/npu_freq_qos_min */
#define DIJUN_NPU_DEV_DMA_HEAP      (1u << 6) /* /dev/dma_heap/system */
#define DIJUN_NPU_DEV_DMABUF_HELPER (1u << 7) /* /dev/xr_dmabuf_helper */
#define DIJUN_NPU_DEV_ALL_OS4_REAL  0x000000f7u

/* UMD ABI modes */
#define DIJUN_NPU_ABI_NONE         0u
#define DIJUN_NPU_ABI_WRAPPER_C    1u /* libNPURuntime_wrapper.so 38-sym C ABI */
#define DIJUN_NPU_ABI_CPP_FALLBACK 2u /* libNPURuntime.so 25-sym C++ fallback */

/* Memory_Map flags verified from libNPURuntime.so (0xf2e4: tst w4, #0x6) */
#define DIJUN_NPU_MEM_MAP_CPU  0x1u
#define DIJUN_NPU_MEM_MAP_MCU  0x2u
#define DIJUN_NPU_MEM_MAP_NPU  0x4u
#define DIJUN_NPU_MEM_MAP_ALL  0x7u

/* Stage telemetry bits in probe_resp.stage_bitmap */
#define DIJUN_NPU_STAGE_DEV_BOOT     (1u << 0)
#define DIJUN_NPU_STAGE_ASSETS       (1u << 1)
#define DIJUN_NPU_STAGE_UMD_DL       (1u << 2)
#define DIJUN_NPU_STAGE_CANARY_NET   (1u << 3)
#define DIJUN_NPU_STAGE_CANARY_MMAP  (1u << 4)

/* XRING O1 NPU Devfreq OPP performance levels (O1_npu_freq.dtsi) */
#define DIJUN_NPU_PERF_IDLE     0u /* 0 MHz (release QoS vote / default auto) */
#define DIJUN_NPU_PERF_LOW      1u /* 177 MHz */
#define DIJUN_NPU_PERF_BALANCED 2u /* 538 MHz */
#define DIJUN_NPU_PERF_HIGH     3u /* 855 MHz */
#define DIJUN_NPU_PERF_MAX      4u /* 1200 MHz */

#define DIJUN_NPU_OPP_LOW_MHZ      177u
#define DIJUN_NPU_OPP_MID_LOW_MHZ  355u
#define DIJUN_NPU_OPP_BALANCED_MHZ 538u
#define DIJUN_NPU_OPP_HIGH_MHZ     855u
#define DIJUN_NPU_OPP_MAX_MHZ      1200u

#define DIJUN_NPU_RPMSG_RETRY_MAX      15u
#define DIJUN_NPU_RPMSG_RETRY_DELAY_US 10000u /* 10 ms x 15 bounded backoff */
#define DIJUN_NPU_IDLE_GRACE_MS        1000u  /* 1000 ms grace before releasing QoS + hpc-cdev */

static inline uint32_t dijun_npu_perf_level_to_mhz(uint32_t perf_level)
{
    switch (perf_level) {
    case DIJUN_NPU_PERF_LOW:      return DIJUN_NPU_OPP_LOW_MHZ;
    case DIJUN_NPU_PERF_BALANCED: return DIJUN_NPU_OPP_BALANCED_MHZ;
    case DIJUN_NPU_PERF_HIGH:     return DIJUN_NPU_OPP_HIGH_MHZ;
    case DIJUN_NPU_PERF_MAX:      return DIJUN_NPU_OPP_MAX_MHZ;
    default:                      return 0u;
    }
}

static inline uint32_t dijun_npu_snap_opp_mhz(uint32_t mhz)
{
    if (mhz == 0u) return 0u;
    if (mhz <= DIJUN_NPU_OPP_LOW_MHZ) return DIJUN_NPU_OPP_LOW_MHZ;
    if (mhz <= DIJUN_NPU_OPP_MID_LOW_MHZ) return DIJUN_NPU_OPP_MID_LOW_MHZ;
    if (mhz <= DIJUN_NPU_OPP_BALANCED_MHZ) return DIJUN_NPU_OPP_BALANCED_MHZ;
    if (mhz <= DIJUN_NPU_OPP_HIGH_MHZ) return DIJUN_NPU_OPP_HIGH_MHZ;
    return DIJUN_NPU_OPP_MAX_MHZ;
}

#define DIJUN_NPU_AIAWB_MODEL_COUNT       6u
#define DIJUN_NPU_AIAWB_EXPECTED_BYTES    5416208u

struct dijun_npu_model_spec {
    const char *filename;
    uint32_t    expected_size;
    const char *expected_sha256;
};

static const struct dijun_npu_model_spec g_dijun_aiawb_models[DIJUN_NPU_AIAWB_MODEL_COUNT] = {
    {
        "aiawb_lum.nb",
        765804u,
        "f2f2c91d7c56223d417aa841e9da83c0c685169ce77c188ad13a6cec3b2029a2"
    },
    {
        "aiawb_awb_normal.nb",
        929300u,
        "19e30bebaddf572be02133c2af4e710e2eabb5e0dae59ea527e99b12fffea845"
    },
    {
        "aiawb_awb_tree.nb",
        929300u,
        "19e30bebaddf572be02133c2af4e710e2eabb5e0dae59ea527e99b12fffea845"
    },
    {
        "aiawb_awb_wood.nb",
        929300u,
        "19e30bebaddf572be02133c2af4e710e2eabb5e0dae59ea527e99b12fffea845"
    },
    {
        "aiawb_awb_skin.nb",
        929300u,
        "19e30bebaddf572be02133c2af4e710e2eabb5e0dae59ea527e99b12fffea845"
    },
    {
        "aiawb_awb_unicolor.nb",
        933204u,
        "325adace4331f18353cc7e654f8c1b0aeb6c9477b2845ff856aa1aa96973dce2"
    },
};

struct dijun_npu_hdr {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

/* Preserves all 13 v1 fields at exact head offsets + structured v2 telemetry tail */
struct dijun_npu_probe_resp {
    uint32_t ko_modules_ready;
    uint32_t dev_open_mask;
    int32_t  hpc_boot_status;
    int32_t  npu_temp_mc;
    uint32_t yaml_config_valid;
    uint32_t models_valid_count;
    uint32_t models_total_bytes;
    uint32_t runtime_dl_ready;
    uint32_t canary_passed;
    uint32_t aiawb_gate_allow;
    uint32_t hw_target_pid;
    uint32_t active_models;
    char     reason[128];
    /* ---- v2 structured stage & flags telemetry ---- */
    uint32_t abi_version;
    uint32_t umd_abi_mode;
    uint32_t rpmsg_retry_count;
    uint32_t rpmsg_open_errno;
    uint32_t mem_map_flags_selected;
    uint32_t mem_map_flags_passed_mask;
    uint32_t current_freq_mhz;
    uint32_t max_freq_mhz;
    uint32_t idle_grace_ms;
    uint32_t hpc_wakelock_held;
    uint32_t stage_bitmap;
    uint32_t max_in_tensors;
    uint32_t max_out_tensors;
    uint32_t rpmsg_eio_guard_active;
};

struct dijun_npu_gate_req {
    uint32_t force_reprobe;
    uint32_t dry_run_only;
    char     rcam_in_path[192];
    char     rcam_out_path[192];
};

struct dijun_npu_gate_resp {
    uint32_t enable_aiawb_value;
    uint32_t file_updated;
    struct dijun_npu_probe_resp probe;
};

struct dijun_npu_load_req {
    uint32_t flags;
    uint32_t nbg_bytes;
    char     model_rel_path[192];
};

struct dijun_npu_load_resp {
    uint32_t model_handle;
    uint32_t hw_target;
    uint32_t input_count;
    uint32_t output_count;
    uint32_t nbg_bytes;
    uint32_t backend_hw;
};

/* Legacy v1 single-in/single-out request/response (kept for compatibility) */
struct dijun_npu_infer_req {
    uint32_t model_handle;
    uint32_t in_bytes;
    uint32_t in_offset;
    uint32_t out_capacity;
    uint32_t out_offset;
    uint32_t flags;
};

struct dijun_npu_infer_resp {
    uint32_t out_bytes_written;
    uint32_t latency_us;
    uint32_t zerocopy_mapped;
    uint32_t backend_hw;
};

/* v2 multi-tensor (up to 8 in + 8 out SCM_RIGHTS DMA-BUF fds) + OPP perf_level.
 *
 * Zero-Copy DMA-BUF Two-Phase Failure Semantics & Cache Coherency Contract:
 *   Production dijun_npu_bridge performs strict zero-copy hardware DMA-BUF
 *   execution (zero CPU mmap/munmap copies and zero synthetic output fallback):
 *   1. Pre-submit failures (Stages 1..6: invalid args/fds/bounds, UMD symbols
 *      unavailable [-ENOSYS], model/device/stream unavailable or faulted
 *      [-ENODEV/-EIO], tensor count mismatch [-EINVAL], DMA-BUF mem_map,
 *      optional mem_cache_end, net_set_input/output, or net_prepare failure):
 *      - Zero hardware submission and zero CPU writes.
 *      - Caller output DMA-BUF buffers are guaranteed 100% byte-for-byte
 *        unchanged.
 *      - Response fields are zeroed (backend_hw=0, zerocopy_mapped=0,
 *        out_bytes_written=0, out_tensor_bytes[*]=0) with a negative errno.
 *   2. Post-submit failures (Stage 7 stream_launch fault, Stage 8 stream_sync
 *      timeout/failure, post-sync optional mem_cache_start failure, or
 *      post-execution mem_unmap / teardown failure):
 *      - Because hardware DMA may already have written partial or complete
 *        bytes directly into caller output DMA-BUFs (and hardware DMA cannot
 *        be rolled back in software), output DMA-BUF contents are HARDWARE
 *        INDETERMINATE. Callers MUST NOT consume output buffers whenever the
 *        RPC status is non-zero.
 *      - The bridge NEVER synthesizes CPU data and NEVER reports success:
 *        it returns a negative errno (preserving primary execution error if
 *        both execution and teardown fail, or returning the first teardown
 *        error if execution succeeded but teardown failed) with backend_hw=0,
 *        zerocopy_mapped=0, out_bytes_written=0, and out_tensor_bytes[*]=0.
 *      - Stream isolation on timeout/submit/sync fault: any stream that failed
 *        at Stage 7/8 is immediately destroyed and retired (never returned to
 *        the stream cache for reuse) so in-flight late DMA cannot contaminate
 *        subsequent requests. If stream_destroy itself fails, the stream/device
 *        context is marked faulted and blocked until full teardown/reset.
 *   3. Optional cache maintenance symbols (Memory_CacheEnd / Memory_CacheStart):
 *      - These two hooks are optional for UMD symbol-readiness (when absent,
 *        coherency relies on kernel DMA-BUF / hpc_mem.ko). Whenever exported
 *        by UMD, they are mandatory at Stage 5 (inputs) and Stage 8 (outputs),
 *        and any non-zero return value immediately fails the inference.
 *   4. Frequency reporting:
 *      - voted_freq_mhz reports ONLY the actual effective QoS frequency
 *        applied to /dev/npu_freq_qos_min (0 if QoS voting failed/unapplied),
 *        never an unapplied requested frequency.
 */
struct dijun_npu_tensor_desc {
    uint32_t offset;
    uint32_t bytes;
};

struct dijun_npu_infer_v2_req {
    uint32_t model_handle;
    uint32_t num_inputs;
    uint32_t num_outputs;
    uint32_t perf_level; /* DIJUN_NPU_PERF_* */
    uint32_t flags;
    uint32_t reserved;
    struct dijun_npu_tensor_desc inputs[DIJUN_NPU_MAX_IN_TENSORS];
    struct dijun_npu_tensor_desc outputs[DIJUN_NPU_MAX_OUT_TENSORS];
};

struct dijun_npu_infer_v2_resp {
    uint32_t out_bytes_written;
    uint32_t latency_us;
    uint32_t zerocopy_mapped;
    uint32_t backend_hw;
    uint32_t inputs_bound;
    uint32_t outputs_bound;
    uint32_t voted_freq_mhz;
    uint32_t mem_map_flags_used;
    uint32_t out_tensor_bytes[DIJUN_NPU_MAX_OUT_TENSORS];
};

struct dijun_npu_unload_req {
    uint32_t model_handle;
    uint32_t reserved;
};

struct dijun_npu_unload_resp {
    uint32_t unloaded;
    uint32_t reserved;
};

struct dijun_npu_freq_req {
    uint32_t perf_level; /* 0..4; if freq_mhz != 0, freq_mhz takes precedence */
    uint32_t freq_mhz;   /* 0=release, or 177/355/538/855/1200 */
    uint32_t flags;      /* bit 0: query-only without mutating vote */
    uint32_t reserved;
};

struct dijun_npu_freq_resp {
    uint32_t applied_freq_mhz;
    uint32_t qos_fd_active;
    uint32_t hpc_wakelock_held;
    uint32_t reserved;
};

struct dijun_npu_sys_ops {
    int (*open_fn)(const char *path, int flags, ...);
    int (*ioctl_fn)(int fd, unsigned long req, void *arg);
    ssize_t (*write_fn)(int fd, const void *buf, size_t count);
    int (*close_fn)(int fd);
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_npu_hdr) == 24u, "dijun_npu_hdr must be 24B");
_Static_assert(sizeof(struct dijun_hpc_tsens_info) == 8u, "dijun_hpc_tsens_info == 8B");
_Static_assert(sizeof(struct dijun_dma_heap_allocation_data) == 24u, "dma_heap_allocation_data == 24B");
_Static_assert(sizeof(struct dijun_npu_infer_req) == 24u, "v1 infer_req == 24B");
_Static_assert(sizeof(struct dijun_npu_infer_v2_req) == 152u, "v2 infer_req == 152B");
_Static_assert(sizeof(struct dijun_npu_infer_v2_resp) == 64u, "v2 infer_resp == 64B");
_Static_assert(sizeof(struct dijun_npu_freq_req) == 16u, "freq_req == 16B");
_Static_assert(sizeof(struct dijun_npu_freq_resp) == 16u, "freq_resp == 16B");
_Static_assert(sizeof(struct dijun_ocm_buf_info) == 8u, "ocm_buf_info == 8B");
_Static_assert(sizeof(struct dijun_hpc_rpmsg_mem_map_info) == 20u, "mem_map_info == 20B");
_Static_assert(sizeof(struct dijun_hpc_rpmsg_mem_info) == 60u, "mem_info == 60B");
_Static_assert(offsetof(struct dijun_hpc_rpmsg_mem_info, type) == 0x0Cu, "mem_info.type == 0x0C");
#endif

static inline void dijun_npu_hdr_init(struct dijun_npu_hdr *h, uint8_t msg_type,
                                      uint16_t opcode, uint32_t req_id,
                                      uint16_t fd_count, uint32_t payload_len,
                                      int32_t status)
{
    memset(h, 0, sizeof(*h));
    h->magic = DIJUN_NPU_MAGIC;
    h->version = DIJUN_NPU_PROTO_VER;
    h->subsys = DIJUN_SUBSYS_NPU;
    h->msg_type = msg_type;
    h->opcode = opcode;
    h->fd_count = fd_count;
    h->req_id = req_id;
    h->payload_len = payload_len;
    h->status = status;
}

static inline uint64_t dijun_npu_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static inline int dijun_npu_poll_wait(int sock_fd, short events, int cancel_fd,
                                      int has_deadline, uint64_t deadline_ms)
{
    for (;;) {
        int wait_ms = -1;
        if (has_deadline) {
            uint64_t now = dijun_npu_mono_ms();
            if (now >= deadline_ms) return -ETIMEDOUT;
            uint64_t rem = deadline_ms - now;
            wait_ms = (rem > 60000ULL) ? 60000 : (int)rem;
        }
        struct pollfd pfds[2];
        nfds_t nf = 0u;
        pfds[nf].fd = sock_fd;
        pfds[nf].events = events;
        pfds[nf].revents = 0;
        nf++;
        if (cancel_fd >= 0) {
            pfds[nf].fd = cancel_fd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            nf++;
        }
        int pr = poll(pfds, nf, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) {
            if (has_deadline && dijun_npu_mono_ms() >= deadline_ms) return -ETIMEDOUT;
            continue;
        }
        if (cancel_fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            return -ECANCELED;
        }
        if ((pfds[0].revents & (events | POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return 0;
        }
    }
}

static inline int dijun_npu_send_msg_timed(int sock_fd, const struct dijun_npu_hdr *hdr,
                                           const void *payload, const int *fds, uint16_t nfds,
                                           uint32_t timeout_ms, int cancel_fd)
{
    if (sock_fd < 0 || !hdr || nfds > DIJUN_NPU_MAX_FDS ||
        hdr->payload_len > DIJUN_NPU_MAX_PAYLOAD ||
        hdr->fd_count != nfds ||
        (nfds > 0u && !fds) ||
        (hdr->payload_len > 0u && !payload)) {
        return -EINVAL;
    }
    struct iovec iov[2];
    size_t iov_cnt = 1u;
    iov[0].iov_base = (void *)(uintptr_t)hdr;
    iov[0].iov_len = sizeof(*hdr);
    if (hdr->payload_len > 0u && payload) {
        iov[1].iov_base = (void *)(uintptr_t)payload;
        iov[1].iov_len = hdr->payload_len;
        iov_cnt = 2u;
    }
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * DIJUN_NPU_MAX_FDS)];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = iov_cnt;
    if (nfds > 0u && fds) {
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)nfds);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * (size_t)nfds);
    }

    int use_poll = (timeout_ms > 0u || cancel_fd >= 0) ? 1 : 0;
    int has_deadline = (timeout_ms > 0u) ? 1 : 0;
    uint64_t deadline_ms = has_deadline ? (dijun_npu_mono_ms() + (uint64_t)timeout_ms) : 0ULL;
    int sflags = MSG_NOSIGNAL | (use_poll ? MSG_DONTWAIT : 0);

    ssize_t n;
    for (;;) {
        if (use_poll) {
            int prc = dijun_npu_poll_wait(sock_fd, POLLOUT, cancel_fd, has_deadline, deadline_ms);
            if (prc != 0) return prc;
        }
        n = sendmsg(sock_fd, &msg, sflags);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (use_poll && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return -errno;
        }
        break;
    }
    return ((size_t)n == sizeof(*hdr) + hdr->payload_len) ? 0 : -EIO;
}

static inline int dijun_npu_send_msg(int sock_fd, const struct dijun_npu_hdr *hdr,
                                     const void *payload, const int *fds, uint16_t nfds)
{
    return dijun_npu_send_msg_timed(sock_fd, hdr, payload, fds, nfds, 0u, -1);
}

static inline int dijun_npu_recv_msg_timed_ex(int sock_fd, struct dijun_npu_hdr *hdr,
                                              void *payload, size_t payload_cap,
                                              int *out_fds, uint16_t *out_nfds,
                                              uint32_t timeout_ms, int cancel_fd,
                                              int match_req_id, uint32_t expected_req_id)
{
    if (sock_fd < 0 || !hdr || !out_nfds) return -EINVAL;
    *out_nfds = 0u;

    uint8_t raw[sizeof(*hdr) + DIJUN_NPU_MAX_PAYLOAD];
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * DIJUN_NPU_MAX_FDS)];
    struct iovec iov = { .iov_base = raw, .iov_len = sizeof(raw) };
    struct msghdr msg;

    int use_poll = (timeout_ms > 0u || cancel_fd >= 0) ? 1 : 0;
    int has_deadline = (timeout_ms > 0u) ? 1 : 0;
    uint64_t deadline_ms = has_deadline ? (dijun_npu_mono_ms() + (uint64_t)timeout_ms) : 0ULL;
    int rflags = MSG_CMSG_CLOEXEC | (use_poll ? MSG_DONTWAIT : 0);

    ssize_t n;
    for (;;) {
        if (use_poll) {
            int prc = dijun_npu_poll_wait(sock_fd, POLLIN, cancel_fd, has_deadline, deadline_ms);
            if (prc != 0) return prc;
        }
        memset(&msg, 0, sizeof(msg));
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1u;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        n = recvmsg(sock_fd, &msg, rflags);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (use_poll && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return -errno;
        }
        break;
    }

    /* P1-13: Always take ownership of ALL received SCM_RIGHTS FDs FIRST before any
     * length/header/truncation check so malformed or truncated frames never leak FDs. */
    int recv_fds[DIJUN_NPU_MAX_FDS];
    uint16_t rf_cnt = 0u;
    int fd_overflow = 0;
    if (msg.msg_controllen > 0u) {
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
#ifdef __clang__
#pragma clang diagnostic pop
#endif
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(0)) {
                size_t bytes = (size_t)cm->cmsg_len - (size_t)CMSG_LEN(0);
                size_t cnt = bytes / sizeof(int);
                const uint8_t *cdata = (const uint8_t *)CMSG_DATA(cm);
                for (size_t i = 0u; i < cnt; i++) {
                    int fd_val = -1;
                    memcpy(&fd_val, cdata + i * sizeof(int), sizeof(int));
                    if (rf_cnt < DIJUN_NPU_MAX_FDS) {
                        recv_fds[rf_cnt++] = fd_val;
                    } else {
                        fd_overflow = 1;
                        if (fd_val >= 0) close(fd_val);
                    }
                }
            }
        }
    }

    int err = 0;
    int stale_drained = 0;
    if (n == 0) {
        err = -ECONNRESET;
    } else if ((msg.msg_flags & MSG_CTRUNC) != 0) {
        err = -ENOBUFS;
    } else if ((msg.msg_flags & MSG_TRUNC) != 0 || fd_overflow) {
        err = -EMSGSIZE;
    } else if ((size_t)n < sizeof(*hdr)) {
        err = -EBADMSG;
    } else {
        memcpy(hdr, raw, sizeof(*hdr));
        if (hdr->magic != DIJUN_NPU_MAGIC ||
            (hdr->version != DIJUN_NPU_PROTO_VER && hdr->version != DIJUN_NPU_PROTO_VER_V1) ||
            hdr->subsys != DIJUN_SUBSYS_NPU) {
            err = -EPROTO;
        } else if (hdr->payload_len > DIJUN_NPU_MAX_PAYLOAD ||
                   sizeof(*hdr) + (size_t)hdr->payload_len != (size_t)n) {
            err = -EMSGSIZE;
        } else if (hdr->fd_count != rf_cnt) {
            err = -EPROTO;
        } else if (match_req_id && hdr->req_id != expected_req_id) {
            /* P1-12: Drain stale replies (req_id < expected_req_id) regardless of
             * whether their payload exceeds current caller's payload_cap (e.g. 0B Ping). */
            if ((int32_t)(hdr->req_id - expected_req_id) < 0) {
                stale_drained = 1;
            } else {
                err = -EPROTO;
            }
        } else if (hdr->payload_len > payload_cap || (hdr->payload_len > 0u && !payload)) {
            err = -EMSGSIZE;
        }
    }

    if (stale_drained) {
        for (uint16_t i = 0u; i < rf_cnt; i++) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
        return 1;
    }

    if (err != 0) {
        for (uint16_t i = 0u; i < rf_cnt; i++) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
        memset(hdr, 0, sizeof(*hdr));
        return err;
    }

    if (hdr->payload_len > 0u && payload) {
        memcpy(payload, raw + sizeof(*hdr), hdr->payload_len);
    }
    if (out_fds) {
        for (uint16_t i = 0u; i < rf_cnt; i++) out_fds[i] = recv_fds[i];
        *out_nfds = rf_cnt;
    } else {
        for (uint16_t i = 0u; i < rf_cnt; i++) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
    }
    return 0;
}

static inline int dijun_npu_recv_msg_timed(int sock_fd, struct dijun_npu_hdr *hdr,
                                           void *payload, size_t payload_cap,
                                           int *out_fds, uint16_t *out_nfds,
                                           uint32_t timeout_ms, int cancel_fd)
{
    return dijun_npu_recv_msg_timed_ex(sock_fd, hdr, payload, payload_cap,
                                       out_fds, out_nfds, timeout_ms, cancel_fd,
                                       0, 0u);
}

static inline int dijun_npu_recv_msg(int sock_fd, struct dijun_npu_hdr *hdr,
                                     void *payload, size_t payload_cap,
                                     int *out_fds, uint16_t *out_nfds)
{
    return dijun_npu_recv_msg_timed(sock_fd, hdr, payload, payload_cap,
                                    out_fds, out_nfds, 0u, -1);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NPU_PROTO_H */
