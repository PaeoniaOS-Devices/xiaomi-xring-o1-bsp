/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_npu_client.h - Pure OHOS Musl ARM64 XRING O1 NPU v2 Client C API
 *
 * Task: W45-NPU-FULL-IMPL (offline build)
 * Style aligned with dijun_vpu_codec_vdi / vpu_client:
 *   - Pure C11 ABI, DT_NEEDED: [libc.so] ONLY
 *   - Zero abort / assert / exit / fchmod / chmod / emutls
 *   - Supports open / probe / query_gate / load_nbg / infer_multi_dmabuf /
 *     unload / set_freq / ping / close over SOCK_SEQPACKET + SCM_RIGHTS
 * ============================================================================ */

#ifndef DIJUN_NPU_CLIENT_H
#define DIJUN_NPU_CLIENT_H

#include "dijun_npu_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dijun_npu_client dijun_npu_client_t;

/* Override default socket path (NULL restores /dev/unix/socket/dijun/npu.v1) */
void dijun_npu_client_set_socket_override(const char *sock_path);

/* Configure default connect deadline in ms (0 restores default 2000ms). */
void dijun_npu_client_set_connect_timeout_ms(uint32_t timeout_ms);

/* Configure per-client RPC deadline in ms (0 restores default 5000ms). */
int dijun_npu_client_set_rpc_timeout_ms(dijun_npu_client_t *cli, uint32_t timeout_ms);

/* Connect to dijun_npu_bridge v2 socket. If sock_path is NULL, uses override or default. */
int dijun_npu_client_open(const char *sock_path, dijun_npu_client_t **out_cli);

/* Cancel in-flight RPCs (safe outside io_lock), wait for completion, close and free handle. */
void dijun_npu_client_close(dijun_npu_client_t *cli);

/* Lightweight PING_PONG liveness check. Returns 0 on success or negative errno. */
int dijun_npu_client_ping(dijun_npu_client_t *cli);

/* Query full v1 + v2 runtime readiness, dev_mask, ABI mode, Memory_Map flags, OPP & wakelock. */
int dijun_npu_client_probe(dijun_npu_client_t *cli, uint32_t force_reprobe,
                           struct dijun_npu_probe_resp *out_resp);

/* Evaluate 4-stage AI AWB safety gate and optionally rewrite RCamControlSettings.txt. */
int dijun_npu_client_query_gate(dijun_npu_client_t *cli,
                                const struct dijun_npu_gate_req *req,
                                struct dijun_npu_gate_resp *out_resp);

/* Load an NBG (.nb) model by path (relative to /vendor/etc/npu or absolute) or by fd (>= 0). */
int dijun_npu_client_load_nbg(dijun_npu_client_t *cli,
                              const char *model_path,
                              int nbg_fd,
                              uint32_t flags,
                              struct dijun_npu_load_resp *out_resp);

/* Zero-copy multi-tensor inference (1..8 inputs + 1..8 outputs via SCM_RIGHTS DMA-BUF fds).
 * perf_level selects XRING O1 OPP: 0=auto, 1=177, 2=538, 3=855, 4=1200 MHz.
 *
 * Failure contract (see dijun_npu_proto.h):
 *   - On any negative return value, out_resp is zeroed (backend_hw=0,
 *     zerocopy_mapped=0, out_bytes_written=0) and callers MUST NOT consume
 *     output DMA-BUF contents (pre-submit failures leave outputs unchanged;
 *     post-submit launch/sync/cache/unmap failures leave outputs hardware
 *     indeterminate). */
int dijun_npu_client_infer_multi_dmabuf(dijun_npu_client_t *cli,
                                        uint32_t model_handle,
                                        const int *in_fds,
                                        const struct dijun_npu_tensor_desc *in_descs,
                                        uint32_t num_inputs,
                                        const int *out_fds,
                                        const struct dijun_npu_tensor_desc *out_descs,
                                        uint32_t num_outputs,
                                        uint32_t perf_level,
                                        uint32_t flags,
                                        struct dijun_npu_infer_v2_resp *out_resp);

/* Unload model handle (starts 1000ms idle grace when active models hit 0). */
int dijun_npu_client_unload(dijun_npu_client_t *cli, uint32_t model_handle);

/* Explicitly vote or query XRING O1 NPU OPP frequency (/dev/npu_freq_qos_min). */
int dijun_npu_client_set_freq(dijun_npu_client_t *cli,
                              uint32_t perf_level,
                              uint32_t freq_mhz,
                              uint32_t query_only,
                              struct dijun_npu_freq_resp *out_resp);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NPU_CLIENT_H */
