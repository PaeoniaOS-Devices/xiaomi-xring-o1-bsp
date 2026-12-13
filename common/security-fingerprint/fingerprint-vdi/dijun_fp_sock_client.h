/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_sock_client.h - Pure OHOS musl SOCK_SEQPACKET client for fp.v1
 */
#ifndef DIJUN_FP_SOCK_CLIENT_H
#define DIJUN_FP_SOCK_CLIENT_H

#include "dijun_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*dijun_fp_evt_cb)(const struct dijun_sc_hdr *hdr,
                                const uint8_t *payload,
                                uint32_t payload_len,
                                void *user_ctx);

int dijun_fp_sock_connect(const char *sock_name);

int dijun_fp_sock_connect_retry(const char *sock_name, int max_wait_ms);

int dijun_fp_sock_send(int fd,
                       uint8_t subsys,
                       uint8_t msg_type,
                       uint16_t opcode,
                       uint32_t req_id,
                       const void *payload,
                       uint32_t payload_len);

int dijun_fp_sock_recv(int fd,
                       struct dijun_sc_hdr *out_hdr,
                       uint8_t *out_payload,
                       uint32_t payload_cap,
                       int timeout_ms);

int32_t dijun_fp_sock_rpc_retry(const char *sock_name,
                                uint8_t subsys,
                                uint16_t opcode,
                                const void *req_payload,
                                uint32_t req_len,
                                uint8_t *resp_payload,
                                uint32_t resp_cap,
                                uint32_t *out_resp_len,
                                dijun_fp_evt_cb evt_cb,
                                void *evt_ctx,
                                int max_wait_ms);

int32_t dijun_fp_sock_rpc(const char *sock_name,
                          uint8_t subsys,
                          uint16_t opcode,
                          const void *req_payload,
                          uint32_t req_len,
                          uint8_t *resp_payload,
                          uint32_t resp_cap,
                          uint32_t *out_resp_len,
                          dijun_fp_evt_cb evt_cb,
                          void *evt_ctx);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FP_SOCK_CLIENT_H */
