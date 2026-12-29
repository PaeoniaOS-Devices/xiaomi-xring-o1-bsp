/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_oss_backend.h - Independent pure C11 reversible dual-backend
 * adapter between mainline dijun_npu_bridge / OHOS NNRT HDI v2.1 and the
 * zero-closed-source XRING O1 VIP9000 NPU engine (xring-npu-ctl / libxring_npu_nnrt).
 *
 * Hard safety invariants:
 *   1. Default switch state is fallback_stock=1, oss_backend=0 (STOCK_ONLY)
 *      so mainline daily-driver stability incurs zero unrequested changes.
 *   2. When oss_backend=1, inference bypasses closed npu_runtime 100% and
 *      routes directly through open /dev/hpc-* + DMA-BUF + VIP9000 linker.
 *   3. Security / bounds / bad-fd / overlap / OOM errors are ALWAYS strict
 *      Fail-Closed and NEVER silently fall back to stock or CPU emulation.
 *   4. Controlled fallback to stock (OSS_WITH_FALLBACK) triggers ONLY on
 *      explicitly unsupported model/linker errors (-ENOTSUP / -EPROTONOSUPPORT).
 *   5. Exact #255 NuttX ts_hw wall-clock glitch guard preserves raw telemetry
 *      while safely falling back to ts_fw (clamped to ts_recv).
 */
#ifndef DIJUN_NPU_OSS_BACKEND_H
#define DIJUN_NPU_OSS_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NPU_OSS_ADAPTER_VERSION "1.1.0-p2-2"

#define DIJUN_NPU_INFER_F_USE_OCM     (1u << 8)
#define DIJUN_NPU_OSS_OCM_DEFAULT_BYTES 4096u

#define DIJUN_NPU_OSS_MAX_IN_TENSORS   8u
#define DIJUN_NPU_OSS_MAX_OUT_TENSORS  8u
#define DIJUN_NPU_OSS_MAX_SLOTS        16u
#define DIJUN_NPU_OSS_MAX_TENSOR_BYTES (64u * 1024u * 1024u)
#define DIJUN_NPU_OSS_MAX_NBG_BYTES    (64u * 1024u * 1024u)
#define DIJUN_NPU_OSS_MAX_SWITCH_BYTES 4096u

#define DIJUN_NPU_OSS_NBG_MAGIC_LE     0x4E4D5056u /* "VPMN" */
#define DIJUN_NPU_OSS_HW_TARGET_O1     0x1000002Bu /* VIP9000 NanoQI MP6 */

#define DIJUN_NPU_OSS_NNRT_PRIMARY_OPS 203u
#define DIJUN_NPU_OSS_NNRT_CUSTOM_OPS  9u
#define DIJUN_NPU_OSS_NNRT_TOTAL_OPS   212u

#define DIJUN_NPU_OSS_DEFAULT_SWITCH_PATH "/vendor/etc/dijun/npu_backend.conf"
#define DIJUN_NPU_OSS_RUNTIME_SWITCH_PATH "/data/vendor/dijun/npu_oss_switch.conf"

/* OPP levels matching XRING O1 O1_npu_freq.dtsi and dijun_npu_proto.h. */
enum dijun_npu_oss_perf_level {
    DIJUN_NPU_OSS_PERF_IDLE     = 0u, /* 0 MHz */
    DIJUN_NPU_OSS_PERF_LOW      = 1u, /* 177 MHz */
    DIJUN_NPU_OSS_PERF_BALANCED = 2u, /* 538 MHz */
    DIJUN_NPU_OSS_PERF_HIGH     = 3u, /* 855 MHz */
    DIJUN_NPU_OSS_PERF_MAX      = 4u  /* 1200 MHz */
};

/* Reversible dual-backend operating mode. */
enum dijun_npu_backend_mode {
    DIJUN_NPU_MODE_STOCK_ONLY        = 0u, /* oss_backend=0, fallback_stock=1 (default) */
    DIJUN_NPU_MODE_OSS_STRICT        = 1u, /* oss_backend=1, fallback_stock=0 (Fail-Closed) */
    DIJUN_NPU_MODE_OSS_WITH_FALLBACK = 2u  /* oss_backend=1, fallback_stock=1 (fallback on -ENOTSUP) */
};

/* Audited execution route recorded per inference. */
enum dijun_npu_exec_route {
    DIJUN_NPU_ROUTE_NONE               = 0u,
    DIJUN_NPU_ROUTE_STOCK              = 1u,
    DIJUN_NPU_ROUTE_OSS_DIRECT         = 2u,
    DIJUN_NPU_ROUTE_OSS_FALLBACK_STOCK = 3u
};

/* Sanitized structured fallback reason (zero host paths, pointers, or user data). */
enum dijun_npu_fallback_reason {
    DIJUN_NPU_FB_NONE                 = 0u,
    DIJUN_NPU_FB_UNSUPPORTED_OP       = 1u,
    DIJUN_NPU_FB_UNSUPPORTED_NBG_VER  = 2u,
    DIJUN_NPU_FB_ENGINE_UNCOMPILED    = 3u,
    DIJUN_NPU_FB_DEV_NODE_UNAVAILABLE = 4u
};

/* Controlled switch configuration (default: oss_backend=0, fallback_stock=1). */
struct dijun_npu_switch_cfg {
    uint32_t oss_backend;    /* 0 = stock (default), 1 = open-source VIP9000 engine */
    uint32_t fallback_stock; /* 1 = allow stock / controlled fallback (default), 0 = strict Fail-Closed */
};

struct dijun_npu_dual_tensor_desc {
    uint32_t offset;
    uint32_t bytes;
};

struct dijun_npu_oss_io_slice {
    const uint8_t *data;
    size_t         len;
};

struct dijun_npu_oss_out_slice {
    uint8_t *data;
    size_t   len;
};

/* Model descriptor queried from OSS engine or NBG header. */
struct dijun_npu_oss_model_meta {
    uint32_t hw_target;
    uint32_t format_ver;
    uint32_t input_count;
    uint32_t output_count;
    uint64_t in_bytes[DIJUN_NPU_OSS_MAX_IN_TENSORS];
    uint64_t out_bytes[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
    bool     exact_sizes_known;
};

struct dijun_npu_oss_probe_info {
    uint32_t dev_open_mask;
    uint32_t core_count;
    uint32_t peak_tops_int8;
    uint32_t voted_freq_hz;
    uint32_t sysfs_max_freq_hz;
    int32_t  temp_mc;
    bool     powered_on;
    bool     wakelock_held;
    bool     engine_ready;
};

struct dijun_npu_oss_exec_res {
    uint32_t stream_id;
    uint32_t task_id;
    int32_t  fw_status;
    uint32_t voted_freq_hz;
    uint64_t ts_recv;
    uint64_t ts_fw;
    uint64_t ts_hw;
    uint64_t hw_time_us;
};

struct dijun_npu_ocm_pool;
struct dijun_npu_ocm_lease;
struct dijun_vdsp_pil_ctx;

/* Injectable pure open-source VIP9000 engine vtable (bound to libxring_npu_nnrt). */
struct dijun_npu_oss_ops {
    void *ctx;
    int (*probe_fn)(void *ctx, struct dijun_npu_oss_probe_info *out_info);
    int (*check_model_fn)(void *ctx, const uint8_t *nbg_buf, size_t nbg_len,
                          struct dijun_npu_oss_model_meta *out_meta);
    int (*exec_nbg_fn)(void *ctx,
                       const uint8_t *nbg_buf, size_t nbg_len,
                       enum dijun_npu_oss_perf_level perf_level,
                       uint32_t priority,
                       uint32_t ddr_freq_mhz,
                       uint32_t num_inputs,
                       const struct dijun_npu_oss_io_slice *inputs,
                       uint32_t num_outputs,
                       const struct dijun_npu_oss_out_slice *outputs,
                       struct dijun_npu_oss_exec_res *out_res);
    /* Optional real NPU-domain OCM data-plane hooks (required when
     * DIJUN_NPU_INFER_F_USE_OCM is set; avoids dummy rpmsg_fd=-1 churn). */
    int (*get_ocm_ctx_fn)(void *ctx,
                          int32_t *out_rpmsg_fd,
                          int32_t *out_heap_idr,
                          int32_t *out_iommu_prot);
    int (*exec_nbg_ocm_fn)(void *ctx,
                           const uint8_t *nbg_buf, size_t nbg_len,
                           enum dijun_npu_oss_perf_level perf_level,
                           uint32_t priority,
                           uint32_t ddr_freq_mhz,
                           uint32_t num_inputs,
                           const struct dijun_npu_oss_io_slice *inputs,
                           uint32_t num_outputs,
                           const struct dijun_npu_oss_out_slice *outputs,
                           int32_t rpmsg_fd,
                           const struct dijun_npu_ocm_lease *ocm_lease,
                           struct dijun_npu_oss_exec_res *out_res);
    int (*set_freq_fn)(void *ctx, enum dijun_npu_oss_perf_level perf_level,
                       uint32_t explicit_hz, uint32_t *out_applied_hz);
    int (*release_idle_fn)(void *ctx, bool force_now, bool *out_released);
    void (*destroy_fn)(void *ctx);
};

/* Injectable stock backend vtable (hooks mainline dijun_npu_bridge UMD path). */
struct dijun_npu_stock_ops {
    void *ctx;
    int (*probe_fn)(void *ctx, uint32_t *out_dev_mask, int32_t *out_boot_status,
                    int32_t *out_temp_mc, uint32_t *out_ready);
    int (*load_model_fn)(void *ctx, const uint8_t *nbg_buf, size_t nbg_len,
                         uint32_t flags, uint32_t *out_stock_handle,
                         uint32_t *out_in_cnt, uint32_t *out_out_cnt);
    int (*infer_dmabuf_fn)(void *ctx, uint32_t stock_handle,
                           const int *in_fds,
                           const struct dijun_npu_dual_tensor_desc *in_descs,
                           uint32_t num_inputs,
                           const int *out_fds,
                           const struct dijun_npu_dual_tensor_desc *out_descs,
                           uint32_t num_outputs,
                           enum dijun_npu_oss_perf_level perf_level,
                           uint32_t *out_latency_us,
                           uint32_t *out_voted_mhz);
    int (*unload_model_fn)(void *ctx, uint32_t stock_handle);
    int (*set_freq_fn)(void *ctx, enum dijun_npu_oss_perf_level perf_level,
                       uint32_t explicit_mhz, uint32_t *out_applied_mhz);
    int (*release_idle_fn)(void *ctx, bool force_now);
    void (*destroy_fn)(void *ctx);
};

/* Dual-backend adapter creation config. */
struct dijun_npu_dual_cfg {
    struct dijun_npu_switch_cfg initial_switch;
    bool                        has_explicit_switch; /* false -> default STOCK_ONLY */
    struct dijun_npu_oss_ops    oss_ops;
    struct dijun_npu_stock_ops  stock_ops;
    struct dijun_npu_ocm_pool  *ocm_pool;            /* optional borrowed OCM tracker (caller owns) */
    struct dijun_vdsp_pil_ctx  *vdsp_pil;            /* optional borrowed VDSP PIL ctx (caller owns) */
    uint32_t                    idle_grace_ms;       /* 0 -> default 1000 ms */
    bool                        allow_any_hw_target; /* false in production (0x1000002B only) */
};

struct dijun_npu_dual_probe_resp {
    enum dijun_npu_backend_mode active_mode;
    uint32_t                    oss_backend_enabled;
    uint32_t                    fallback_stock_enabled;
    uint32_t                    oss_engine_ready;
    uint32_t                    stock_engine_ready;
    uint32_t                    dev_open_mask;
    int32_t                     hpc_boot_status;
    int32_t                     npu_temp_mc;
    uint32_t                    core_count;
    uint32_t                    peak_tops_int8;
    uint32_t                    current_freq_mhz;
    uint32_t                    max_freq_mhz;
    uint32_t                    active_models;
    bool                        wakelock_held;
};

struct dijun_npu_dual_load_resp {
    uint32_t model_handle;
    uint32_t hw_target;
    uint32_t format_ver;
    uint32_t input_count;
    uint32_t output_count;
    uint32_t nbg_bytes;
    uint32_t backend_hw;
    uint32_t oss_supported;
    int32_t  oss_support_rc;
    enum dijun_npu_fallback_reason fallback_reason;
    char     fallback_reason_tag[64];
};

struct dijun_npu_dual_infer_req {
    uint32_t                          model_handle;
    uint32_t                          num_inputs;
    uint32_t                          num_outputs;
    enum dijun_npu_oss_perf_level     perf_level;
    uint32_t                          priority; /* 0..3 */
    uint32_t                          flags;
    struct dijun_npu_dual_tensor_desc inputs[DIJUN_NPU_OSS_MAX_IN_TENSORS];
    struct dijun_npu_dual_tensor_desc outputs[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
};

struct dijun_npu_dual_infer_resp {
    enum dijun_npu_exec_route route;
    uint32_t                  out_bytes_written;
    uint32_t                  latency_us;
    uint32_t                  zerocopy_mapped;
    uint32_t                  backend_hw;
    uint32_t                  inputs_bound;
    uint32_t                  outputs_bound;
    uint32_t                  voted_freq_mhz;
    uint32_t                  mem_map_flags_used;
    uint32_t                  stream_id;
    uint32_t                  task_id;
    int32_t                   fw_status;
    uint64_t                  ts_recv;
    uint64_t                  ts_fw;
    uint64_t                  ts_hw;
    uint64_t                  hw_time_us;
    bool                      ts_hw_fallback_used;
    uint32_t                  out_tensor_bytes[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
    enum dijun_npu_fallback_reason fallback_reason;
    char                      fallback_reason_tag[64];
    uint32_t                  ocm_idr_used;
    uint64_t                  ocm_alloc_gen;
};

/* Legacy wire-compatible 64 B telemetry struct for OP_GET_STATS (0x0103). */
struct dijun_npu_dual_stats {
    enum dijun_npu_backend_mode current_mode;
    uint64_t                    stock_calls;
    uint64_t                    oss_calls;
    uint64_t                    oss_success;
    uint64_t                    fallback_calls;
    uint64_t                    fail_closed_rejects;
    uint64_t                    ts_hw_glitches_caught;
    uint32_t                    active_models;
    uint32_t                    mode_switches;
};

/* Extended P2-2 telemetry struct served on OP_GET_DUAL_EXT_STATS (0x0104). */
struct dijun_npu_dual_ext_stats {
    uint32_t                       struct_version;
    uint32_t                       struct_size;
    enum dijun_npu_fallback_reason last_fallback_reason_code;
    int32_t                        last_fallback_err;
    uint32_t                       last_fallback_nbg_ver;
    uint32_t                       reserved0;
    char                           last_fallback_reason[96];
    uint32_t                       ocm_active_leases;
    uint32_t                       ocm_used_bytes;
    uint32_t                       ocm_power_votes;
    uint32_t                       ocm_open_fds;
    uint64_t                       ocm_alloc_calls;
    uint64_t                       ocm_return_calls;
    uint64_t                       ocm_aba_rejects;
    uint64_t                       ocm_unaligned_rejects;
    uint64_t                       ocm_collision_rejects;
    uint32_t                       vdsp_pil_active_plugins;
    uint32_t                       vdsp_pil_active_maps;
    uint64_t                       vdsp_pil_load_calls;
    uint64_t                       vdsp_pil_exec_calls;
    uint64_t                       vdsp_pil_unload_calls;
    uint64_t                       vdsp_pil_siblings_retired;
};

#define DIJUN_NPU_DUAL_EXT_STATS_VERSION 1u

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_npu_dual_stats) == 64u, "dual_stats == 64B");
_Static_assert(sizeof(struct dijun_npu_dual_ext_stats) == 216u, "dual_ext_stats == 216B");
#endif

/* OpenHarmony NNRT HDI v2.1 capability summary exposed by the dual adapter. */
struct dijun_npu_dual_nnrt_caps {
    uint32_t                    hdi_major;
    uint32_t                    hdi_minor;
    char                        device_name[64];
    char                        vendor_name[32];
    enum dijun_npu_backend_mode active_mode;
    bool                        available;
    bool                        float16_supported;
    bool                        int4_uint4_supported;
    bool                        model_cache_supported;
    bool                        offline_aot_only;
    uint32_t                    primary_op_count;
    uint32_t                    custom_op_count;
    uint32_t                    total_op_count;
    uint32_t                    core_count;
    uint32_t                    vip_sram_bytes;
    uint32_t                    max_freq_hz;
};

struct dijun_npu_dual_ctx;

/* Controlled switch helpers (default: oss_backend=0, fallback_stock=1). */
struct dijun_npu_switch_cfg dijun_npu_switch_default(void);
enum dijun_npu_backend_mode dijun_npu_switch_to_mode(struct dijun_npu_switch_cfg sw);
struct dijun_npu_switch_cfg dijun_npu_mode_to_switch(enum dijun_npu_backend_mode mode);
const char *dijun_npu_mode_name(enum dijun_npu_backend_mode mode);
const char *dijun_npu_route_name(enum dijun_npu_exec_route route);
const char *dijun_npu_fallback_reason_name(enum dijun_npu_fallback_reason reason);
int dijun_npu_switch_parse_mode_str(const char *s,
                                    enum dijun_npu_backend_mode *out_mode);
int dijun_npu_switch_parse_buffer(const char *buf, size_t len,
                                  struct dijun_npu_switch_cfg *out_sw);
int dijun_npu_switch_load_file(const char *path,
                               struct dijun_npu_switch_cfg *out_sw);
int dijun_npu_switch_resolve(const char *cfg_path,
                             const char *prop_value,
                             struct dijun_npu_switch_cfg *out_sw);

/* OPP & DDR frequency table helpers (aligned to OS4 & #255). */
uint32_t dijun_npu_oss_perf_to_mhz(enum dijun_npu_oss_perf_level lvl);
uint32_t dijun_npu_oss_npu_to_ddr_mhz(uint32_t npu_mhz);

/* Exact #255 NuttX ts_hw wall-clock glitch guard. */
uint64_t dijun_npu_oss_sanitize_hw_time_us(uint64_t ts_recv, uint64_t ts_fw,
                                           uint64_t ts_hw,
                                           bool *out_fallback_used);

/* Standalone W/W and R/W overlap helper. */
bool dijun_npu_oss_ranges_overlap(uint64_t a_start, uint64_t a_len,
                                  uint64_t b_start, uint64_t b_len);

/* Dual-backend adapter lifecycle & thread-safe operations. */
int dijun_npu_dual_create(const struct dijun_npu_dual_cfg *cfg,
                          struct dijun_npu_dual_ctx **out_ctx);
void dijun_npu_dual_destroy(struct dijun_npu_dual_ctx *ctx);

int dijun_npu_dual_set_mode(struct dijun_npu_dual_ctx *ctx,
                            enum dijun_npu_backend_mode mode);
enum dijun_npu_backend_mode dijun_npu_dual_get_mode(const struct dijun_npu_dual_ctx *ctx);
int dijun_npu_dual_reload_switch_file(struct dijun_npu_dual_ctx *ctx,
                                      const char *path);

int dijun_npu_dual_probe(struct dijun_npu_dual_ctx *ctx,
                         struct dijun_npu_dual_probe_resp *out_resp);

int dijun_npu_dual_load_model(struct dijun_npu_dual_ctx *ctx,
                              const uint8_t *nbg_buf, size_t nbg_len,
                              uint32_t flags,
                              struct dijun_npu_dual_load_resp *out_resp);

int dijun_npu_dual_infer_dmabuf(struct dijun_npu_dual_ctx *ctx,
                                const struct dijun_npu_dual_infer_req *req,
                                const int *in_fds,
                                const int *out_fds,
                                struct dijun_npu_dual_infer_resp *out_resp);

int dijun_npu_dual_unload_model(struct dijun_npu_dual_ctx *ctx,
                                uint32_t model_handle);

int dijun_npu_dual_set_freq(struct dijun_npu_dual_ctx *ctx,
                            enum dijun_npu_oss_perf_level perf_level,
                            uint32_t explicit_mhz,
                            bool query_only,
                            uint32_t *out_applied_mhz);

int dijun_npu_dual_release_idle(struct dijun_npu_dual_ctx *ctx,
                                bool force_now,
                                bool *out_released);

/* Returns -1 for 0 Hz poll(-1) idle, or remaining grace ms (1..idle_grace_ms).
 * Automatically powers down NPU + releases wakelock once idle_grace_ms elapses. */
int dijun_npu_dual_idle_grace_timeout_ms(struct dijun_npu_dual_ctx *ctx);

/* Binds stock_ops as a lazy-connect SOCK_SEQPACKET + SCM_RIGHTS proxy to an
 * upstream stock dijun_npu_bridge socket (zero closed .so in this process;
 * never connects while operating in OSS_STRICT mode). */
int dijun_npu_stock_bind_unix_proxy(const char *stock_sock_path,
                                    struct dijun_npu_stock_ops *out_ops);

int dijun_npu_dual_get_stats(struct dijun_npu_dual_ctx *ctx,
                             struct dijun_npu_dual_stats *out_stats);
int dijun_npu_dual_get_ext_stats(struct dijun_npu_dual_ctx *ctx,
                                 struct dijun_npu_dual_ext_stats *out_ext);
bool dijun_npu_dual_is_idle_clean(struct dijun_npu_dual_ctx *ctx);

/* OpenHarmony NNRT HDI v2.1 helpers. */
int dijun_npu_dual_nnrt_query_caps(struct dijun_npu_dual_ctx *ctx,
                                   struct dijun_npu_dual_nnrt_caps *out_caps);
int dijun_npu_dual_nnrt_get_supported_ops(const uint32_t *op_ids,
                                          size_t count,
                                          bool *out_supported);

/* Optional direct binding to real #255 libxring_npu_nnrt (compiled when enabled). */
struct dijun_npu_xring_bind_cfg {
    const char *dev_root;          /* NULL -> "/dev" */
    const char *sysfs_devfreq_dir; /* NULL -> "/sys/class/devfreq/npu_freq" */
    uint32_t    idle_grace_ms;     /* 0 -> default 1000 ms */
    bool        use_mock;          /* true -> built-in virtual /dev/hpc-* mock backend */
    bool        allow_any_target;  /* false -> enforce 0x1000002B */
    bool        inject_ts_hw_glitch; /* mock-only: inject #231/#267 wall-clock glitch */
};

int dijun_npu_oss_bind_xring_nnrt(const struct dijun_npu_xring_bind_cfg *cfg,
                                  struct dijun_npu_oss_ops *out_ops);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NPU_OSS_BACKEND_H */
