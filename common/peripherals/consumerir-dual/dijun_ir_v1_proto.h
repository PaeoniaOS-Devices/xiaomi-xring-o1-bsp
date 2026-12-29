/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_v1_proto.h - Short-connection UDS protocol for /dev/unix/socket/dijun/ir.v1
 * sharing /dev/ir_spi safely between OHOS Native Smart Remote and OS4 Android 17
 * Container Mi Remote (zero busy-polling, SO_PEERCRED validated, bounded timeouts).
 */
#ifndef DIJUN_IR_V1_PROTO_H
#define DIJUN_IR_V1_PROTO_H

#include "dijun_ir_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_IR_V1_MAGIC           0x444A4952U /* "DJIR" */
#define DIJUN_IR_V1_VERSION         1U
#define DIJUN_IR_V1_TIMEOUT_MS      2500
#define DIJUN_IR_V1_MAX_FREQS       8U

enum dijun_ir_v1_opcode {
    DIJUN_IR_OP_PING             = 1U,
    DIJUN_IR_OP_GET_CARRIER_FREQ = 2U,
    DIJUN_IR_OP_TRANSMIT         = 3U,
    DIJUN_IR_OP_GET_STATS        = 4U,
    DIJUN_IR_OP_GET_CAPABILITIES = 5U,
    DIJUN_IR_OP_TRANSMIT_EX      = 6U,
};

/* 8B extension header preceding pattern[] for DIJUN_IR_OP_TRANSMIT_EX */
struct dijun_ir_v1_tx_ext {
    uint16_t emitter_id; /* enum dijun_ir_emitter_id */
    uint16_t duty_pct;   /* 0 = default (40%); else 30..50 */
    uint32_t timeout_ms; /* 0 = default (2000ms); else <= 5000ms */
} __attribute__((packed));

struct dijun_ir_v1_req_hdr {
    uint32_t magic;         /* DIJUN_IR_V1_MAGIC */
    uint16_t version;       /* DIJUN_IR_V1_VERSION */
    uint16_t opcode;        /* enum dijun_ir_v1_opcode */
    uint32_t seq_id;        /* caller monotonic sequence number */
    uint32_t carrier_hz;    /* for TRANSMIT (30000..60000) */
    uint32_t pattern_count; /* number of int32_t pulses following header (0..4096) */
    uint32_t channel;       /* enum dijun_ir_channel */
} __attribute__((packed));

struct dijun_ir_v1_resp_hdr {
    uint32_t magic;         /* DIJUN_IR_V1_MAGIC */
    uint16_t version;       /* DIJUN_IR_V1_VERSION */
    uint16_t opcode;        /* echoed opcode */
    uint32_t seq_id;        /* echoed seq_id */
    int32_t  status;        /* 0 on success, negative POSIX errno on error */
    uint32_t payload_bytes; /* bytes following resp_hdr */
    uint32_t spi_bytes;     /* encoded SPI transfer bytes (for TRANSMIT) */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_ir_v1_req_hdr) == 24, "dijun_ir_v1_req_hdr must be 24B");
_Static_assert(sizeof(struct dijun_ir_v1_resp_hdr) == 24, "dijun_ir_v1_resp_hdr must be 24B");
_Static_assert(sizeof(struct dijun_ir_v1_tx_ext) == 8, "dijun_ir_v1_tx_ext must be 8B");
#endif

/* Server-side helpers (pure blocking poll/accept, zero busy-wait) */
int dijun_ir_v1_listen_open(const char *sock_path);
int dijun_ir_v1_handle_client_fd(int client_fd);
int dijun_ir_v1_serve_loop(int listen_fd, volatile int *stop_flag);

/* Peer credential gate: allows root(0), system(1000), consumerir_host(5201),
 * shell(2000), and test process UID on host builds. */
bool dijun_ir_v1_peer_uid_allowed(uint32_t uid);

/* Client-side short-connection helpers (used by Android 17 container HAL) */
int dijun_ir_v1_client_ping(const char *sock_path);
int dijun_ir_v1_client_get_freqs(const char *sock_path,
                                 struct dijun_ir_freq_range *out_ranges,
                                 size_t max_ranges, size_t *out_count);
int dijun_ir_v1_client_transmit_chan(const char *sock_path, int carrier_hz,
                                      const int32_t *pattern, int pattern_len,
                                      enum dijun_ir_channel chan,
                                      uint32_t *out_spi_bytes);
int dijun_ir_v1_client_transmit(const char *sock_path, int carrier_hz,
                                const int32_t *pattern, int pattern_len,
                                uint32_t *out_spi_bytes);
int dijun_ir_v1_client_get_stats(const char *sock_path, struct dijun_ir_stats *out_stats);
int dijun_ir_v1_client_get_capabilities(const char *sock_path,
                                        struct dijun_ir_capabilities *out_caps);
int dijun_ir_v1_client_transmit_ex(const char *sock_path, int carrier_hz,
                                   const int32_t *pattern, int pattern_len,
                                   enum dijun_ir_channel chan,
                                   const struct dijun_ir_tx_params *params,
                                   uint32_t *out_spi_bytes);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_IR_V1_PROTO_H */
