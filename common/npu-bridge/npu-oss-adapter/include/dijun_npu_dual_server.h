/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_dual_server.h - Wire-compatible dijun_npu_bridge v1/v2
 * SOCK_SEQPACKET + SCM_RIGHTS server over libdijun_npu_oss_backend.
 *
 * Supports OHOS init ondemand socket inheritance (OHOS_SOCKET_<name>) and
 * zero-wakeup poll(-1) idle loop with guaranteed idle grace release.
 */
#ifndef DIJUN_NPU_DUAL_SERVER_H
#define DIJUN_NPU_DUAL_SERVER_H

#include "dijun_npu_oss_backend.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NPU_DUAL_DEFAULT_SOCK       "/dev/unix/socket/dijun/npu.v1"
#define DIJUN_NPU_DUAL_ONDEMAND_ENV       "OHOS_SOCKET_dijun_npu_dual"
#define DIJUN_NPU_DUAL_PROTO_MAGIC        0x444A5343u /* "DJSC" */
#define DIJUN_NPU_DUAL_PROTO_VER_V1       0x0001u
#define DIJUN_NPU_DUAL_PROTO_VER_V2       0x0002u
#define DIJUN_NPU_DUAL_SUBSYS_NPU         8u

#define DIJUN_NPU_DUAL_MSG_REQ            1u
#define DIJUN_NPU_DUAL_MSG_RESP           2u
#define DIJUN_NPU_DUAL_MSG_PING_PONG      5u

#define DIJUN_NPU_DUAL_OP_PROBE_STATUS    1u
#define DIJUN_NPU_DUAL_OP_EVAL_AIAWB_GATE 2u
#define DIJUN_NPU_DUAL_OP_LOAD_MODEL      3u
#define DIJUN_NPU_DUAL_OP_INFER_DMABUF    4u
#define DIJUN_NPU_DUAL_OP_UNLOAD_MODEL    5u
#define DIJUN_NPU_DUAL_OP_SET_FREQ        6u
/* Extension opcodes (>= 0x100) for controlled reversible mode switch & telemetry */
#define DIJUN_NPU_DUAL_OP_GET_MODE        0x0101u
#define DIJUN_NPU_DUAL_OP_SET_MODE        0x0102u
#define DIJUN_NPU_DUAL_OP_GET_STATS          0x0103u
#define DIJUN_NPU_DUAL_OP_GET_DUAL_EXT_STATS 0x0104u

#define DIJUN_NPU_DUAL_ABI_NONE           0u
#define DIJUN_NPU_DUAL_ABI_STOCK_C        1u
#define DIJUN_NPU_DUAL_ABI_OSS_XRING      3u

#define DIJUN_NPU_DUAL_MAX_FDS            16u
#define DIJUN_NPU_DUAL_MAX_PAYLOAD        4096u

struct dijun_npu_dual_wire_hdr {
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

struct dijun_npu_dual_wire_probe_resp {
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

struct dijun_npu_dual_wire_gate_req {
    uint32_t force_reprobe;
    uint32_t dry_run_only;
    char     rcam_in_path[192];
    char     rcam_out_path[192];
};

struct dijun_npu_dual_wire_gate_resp {
    uint32_t                              enable_aiawb_value;
    uint32_t                              file_updated;
    struct dijun_npu_dual_wire_probe_resp probe;
};

struct dijun_npu_dual_wire_load_req {
    uint32_t flags;
    uint32_t nbg_bytes;
    char     model_rel_path[192];
};

struct dijun_npu_dual_wire_load_resp {
    uint32_t model_handle;
    uint32_t hw_target;
    uint32_t input_count;
    uint32_t output_count;
    uint32_t nbg_bytes;
    uint32_t backend_hw;
};

struct dijun_npu_dual_wire_infer_v2_req {
    uint32_t                          model_handle;
    uint32_t                          num_inputs;
    uint32_t                          num_outputs;
    uint32_t                          perf_level;
    uint32_t                          flags;
    uint32_t                          reserved;
    struct dijun_npu_dual_tensor_desc inputs[DIJUN_NPU_OSS_MAX_IN_TENSORS];
    struct dijun_npu_dual_tensor_desc outputs[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
};

struct dijun_npu_dual_wire_infer_v2_resp {
    uint32_t out_bytes_written;
    uint32_t latency_us;
    uint32_t zerocopy_mapped;
    uint32_t backend_hw;
    uint32_t inputs_bound;
    uint32_t outputs_bound;
    uint32_t voted_freq_mhz;
    uint32_t mem_map_flags_used;
    uint32_t out_tensor_bytes[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
};

struct dijun_npu_dual_wire_unload_req {
    uint32_t model_handle;
    uint32_t reserved;
};

struct dijun_npu_dual_wire_unload_resp {
    uint32_t unloaded;
    uint32_t reserved;
};

struct dijun_npu_dual_wire_freq_req {
    uint32_t perf_level;
    uint32_t freq_mhz;
    uint32_t flags;
    uint32_t reserved;
};

struct dijun_npu_dual_wire_freq_resp {
    uint32_t applied_freq_mhz;
    uint32_t qos_fd_active;
    uint32_t hpc_wakelock_held;
    uint32_t reserved;
};

struct dijun_npu_dual_wire_mode_msg {
    uint32_t mode;
    uint32_t oss_backend;
    uint32_t fallback_stock;
    uint32_t reserved;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_npu_dual_wire_hdr) == 24u, "wire_hdr == 24B");
_Static_assert(sizeof(struct dijun_npu_dual_wire_gate_req) == 392u, "gate_req == 392B");
_Static_assert(sizeof(struct dijun_npu_dual_wire_infer_v2_req) == 152u, "infer_v2_req == 152B");
_Static_assert(sizeof(struct dijun_npu_dual_wire_infer_v2_resp) == 64u, "infer_v2_resp == 64B");
_Static_assert(sizeof(struct dijun_npu_dual_wire_freq_req) == 16u, "freq_req == 16B");
_Static_assert(sizeof(struct dijun_npu_dual_wire_freq_resp) == 16u, "freq_resp == 16B");
_Static_assert(sizeof(struct dijun_npu_dual_wire_mode_msg) == 16u, "mode_msg == 16B");
_Static_assert(sizeof(struct dijun_npu_dual_stats) == 64u, "wire_dual_stats == 64B");
_Static_assert(sizeof(struct dijun_npu_dual_ext_stats) == 216u, "wire_dual_ext_stats == 216B");
#endif

struct dijun_npu_dual_server;

int dijun_npu_dual_wire_send(int sock_fd, const struct dijun_npu_dual_wire_hdr *hdr,
                             const void *payload, const int *fds, uint16_t nfds);
int dijun_npu_dual_wire_recv(int sock_fd, struct dijun_npu_dual_wire_hdr *hdr,
                             void *payload, size_t payload_cap,
                             int *out_fds, uint16_t *out_nfds);

int dijun_npu_dual_server_create(struct dijun_npu_dual_ctx *dual_ctx,
                                 const char *sock_path,
                                 const char *ondemand_env_name,
                                 const char *model_root,
                                 struct dijun_npu_dual_server **out_srv);
int dijun_npu_dual_server_run(struct dijun_npu_dual_server *srv);
void dijun_npu_dual_server_request_stop(struct dijun_npu_dual_server *srv);
int dijun_npu_dual_server_wake_fd(const struct dijun_npu_dual_server *srv);
bool dijun_npu_dual_server_adopted_fd(const struct dijun_npu_dual_server *srv);
void dijun_npu_dual_server_destroy(struct dijun_npu_dual_server *srv);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NPU_DUAL_SERVER_H */
