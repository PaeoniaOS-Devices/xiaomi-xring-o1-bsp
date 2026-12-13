/* SPDX-License-Identifier: Apache-2.0
 * vdi_sock_client.h — Pure OHOS musl (no-abort) SOCK_SEQPACKET Client for Sidecar W1+W5
 */
#ifndef DIJUN_VDI_SOCK_CLIENT_H
#define DIJUN_VDI_SOCK_CLIENT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "dijun_sec_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*dijun_vdi_evt_cb)(const struct dijun_sc_hdr *hdr,
                                 const uint8_t *payload,
                                 uint32_t payload_len,
                                 void *user_ctx);

/* Open a dedicated connected SOCK_SEQPACKET fd to <sock_dir>/<sock_name>, or negative -errno */
int dijun_vdi_connect(const char *sock_name);

/* Close any cached persistent client fds (e.g. on ModuleDestroy or test teardown) */
void dijun_vdi_close_persistent(void);

/* Send a 24B-header request frame on an open fd */
int dijun_vdi_send(int fd,
                   uint8_t subsys,
                   uint8_t msg_type,
                   uint16_t opcode,
                   uint32_t req_id,
                   const void *payload,
                   uint32_t payload_len);

/* Receive a single 24B-header frame on an open fd */
int dijun_vdi_recv(int fd,
                   struct dijun_sc_hdr *out_hdr,
                   uint8_t *out_payload,
                   uint32_t payload_cap,
                   int timeout_ms);

/* Perform a synchronous request/response RPC over <sock_name>.
 * For DIJUN_SUBSYS_KM (keymint.v1), reuses a mutex-guarded persistent connection per process
 * so multi-stage Init -> Update -> Finish operations remain bound to the process fd while
 * allowing Sidecar SessionReaper to reap leaked sessions immediately if the process crashes!
 */
int32_t dijun_vdi_rpc(const char *sock_name,
                      uint8_t subsys,
                      uint16_t opcode,
                      const void *req_payload,
                      uint32_t req_len,
                      uint8_t *resp_payload,
                      uint32_t resp_cap,
                      uint32_t *out_resp_len,
                      dijun_vdi_evt_cb evt_cb,
                      void *evt_ctx);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VDI_SOCK_CLIENT_H */
