/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_remote.h - On-demand ConsumerIR protocol codec, Pronto Hex decoder,
 * and XMRemoteController code-library index adapter for dijun (Xiaomi 15S Pro).
 *
 * Asset boundary:
 *   - Zero closed-source APK/SQLite binaries are bundled in this repository.
 *   - Private XMRemoteController code-library blobs belong strictly to SEEDED
 *     private builds; missing or unverified assets fail closed with explicit errors.
 */
#ifndef DIJUN_IR_REMOTE_H
#define DIJUN_IR_REMOTE_H

#include "dijun_ir_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_IR_REMOTE_ABI_VERSION       1U
#define DIJUN_IR_REMOTE_DJRM_MAGIC        0x4D524A44U /* "DJRM" little-endian */
#define DIJUN_IR_REMOTE_DJRM_VERSION      1U
#define DIJUN_IR_REMOTE_MAX_RECORDS       4096U
#define DIJUN_IR_REMOTE_MAX_CACHE         256U
#define DIJUN_IR_REMOTE_MAX_BLOB_BYTES    (16U * 1024U * 1024U)
#define DIJUN_IR_REMOTE_MAX_LABEL_LEN     64U
#define DIJUN_IR_REMOTE_SHA256_HEX_LEN    64U
#define DIJUN_IR_REMOTE_DEFAULT_IDLE_MS   15000U

enum dijun_ir_protocol {
    DIJUN_IR_PROTO_RAW_PULSE   = 0U,
    DIJUN_IR_PROTO_NEC         = 1U,
    DIJUN_IR_PROTO_NEC_REPEAT  = 2U,
    DIJUN_IR_PROTO_SONY_SIRC12 = 3U,
    DIJUN_IR_PROTO_SONY_SIRC15 = 4U,
    DIJUN_IR_PROTO_SONY_SIRC20 = 5U,
    DIJUN_IR_PROTO_RC5         = 6U,
    DIJUN_IR_PROTO_RC6         = 7U,
    DIJUN_IR_PROTO_SAMSUNG32   = 8U,
    DIJUN_IR_PROTO_PRONTO_HEX  = 9U,
    DIJUN_IR_PROTO_COUNT       = 10U,
};

enum dijun_ir_device_type {
    DIJUN_IR_DEV_UNKNOWN   = 0U,
    DIJUN_IR_DEV_TV        = 1U,
    DIJUN_IR_DEV_AC        = 2U,
    DIJUN_IR_DEV_STB       = 3U,
    DIJUN_IR_DEV_FAN       = 4U,
    DIJUN_IR_DEV_PROJECTOR = 5U,
    DIJUN_IR_DEV_AUDIO     = 6U,
    DIJUN_IR_DEV_LIGHT     = 7U,
    DIJUN_IR_DEV_BOX       = 8U,
};

/* Binary v1 index header (32 bytes exact) */
struct dijun_ir_djrm_header {
    uint32_t magic;        /* DIJUN_IR_REMOTE_DJRM_MAGIC */
    uint16_t version;      /* DIJUN_IR_REMOTE_DJRM_VERSION */
    uint16_t flags;        /* bit0: seeded_private */
    uint32_t record_count; /* number of dijun_ir_djrm_record entries */
    uint32_t pool_bytes;   /* bytes of uint32_t/int32_t pulse pool after records */
    uint32_t crc32;        /* IEEE CRC32 over records + pulse pool */
    uint32_t reserved[3];
} __attribute__((packed));

/* Binary v1 code record (48 bytes exact) */
struct dijun_ir_djrm_record {
    uint32_t brand_id;
    uint16_t device_type;  /* enum dijun_ir_device_type */
    uint16_t protocol;     /* enum dijun_ir_protocol */
    uint32_t remote_id;
    uint32_t key_code;
    uint32_t address;      /* protocol address / device code */
    uint32_t command;      /* protocol command code */
    uint32_t carrier_hz;   /* 30000..60000 */
    uint16_t emitter_hint; /* enum dijun_ir_emitter_id */
    uint16_t duty_pct;     /* 0 = default (40%), else 30..50 */
    uint32_t pulse_offset; /* offset in int32_t elements inside pool */
    uint32_t pulse_count;  /* number of int32_t pulses (0 if encoded protocol) */
    uint32_t flags;        /* bit0: xmremote_mapped, bit1: seeded_private */
    uint32_t reserved;
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_ir_djrm_header) == 32, "djrm_header must be 32B");
_Static_assert(sizeof(struct dijun_ir_djrm_record) == 48, "djrm_record must be 48B");
#endif

struct dijun_ir_waveform {
    int32_t carrier_hz;
    uint32_t duty_pct;
    enum dijun_ir_emitter_id emitter;
    int32_t *pulses; /* heap-allocated, free via dijun_ir_waveform_free() */
    int pulse_count;
};

struct dijun_ir_remote_key {
    uint32_t brand_id;
    uint16_t device_type;
    uint32_t remote_id;
    uint32_t key_code;
};

struct dijun_ir_remote_status {
    uint32_t abi_version;
    uint32_t loaded;
    uint32_t record_count;
    uint32_t cache_entries;
    uint32_t cache_hits;
    uint32_t cache_misses;
    uint32_t unload_count;
    uint32_t seeded_private;
    uint64_t last_access_ms;
    uint32_t idle_unload_ms;
    uint32_t reserved;
};

struct dijun_ir_remote_store;

uint32_t dijun_ir_remote_abi_version(void);
const char *dijun_ir_protocol_name(enum dijun_ir_protocol proto);
int dijun_ir_protocol_parse(const char *name, enum dijun_ir_protocol *out_proto);

/* Pure C11 SHA-256 & CRC-32 helpers (zero OpenSSL dependency) */
void dijun_ir_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]);
void dijun_ir_sha256_hex(const uint8_t digest[32], char out_hex[65]);
uint32_t dijun_ir_crc32(const uint8_t *data, size_t len);

/* Standard protocol encoders -> validated (carrier_hz, pulses[]) */
int dijun_ir_encode_protocol(enum dijun_ir_protocol proto,
                             uint32_t address, uint32_t command,
                             struct dijun_ir_waveform *out_wf);

/* Pronto Hex (0000 raw learned carrier format) decoder */
int dijun_ir_decode_pronto_hex(const char *pronto_str, struct dijun_ir_waveform *out_wf);

/* Parse comma-separated pulse durations into validated waveform */
int dijun_ir_parse_pulse_csv(int32_t carrier_hz, const char *csv,
                             struct dijun_ir_waveform *out_wf);

void dijun_ir_waveform_free(struct dijun_ir_waveform *wf);

/* Build DJRM v1 binary buffer in memory from records + pulse pool (for tools/tests) */
int dijun_ir_djrm_serialize(const struct dijun_ir_djrm_record *records,
                            uint32_t record_count,
                            const int32_t *pulse_pool,
                            uint32_t pool_elems,
                            uint16_t flags,
                            uint8_t **out_buf,
                            size_t *out_len);

/* On-demand lazy code-library store (zero background thread, zero boot residency) */
struct dijun_ir_remote_store *dijun_ir_remote_store_create(const char *index_path,
                                                           const char *expected_sha256_hex,
                                                           uint32_t cache_cap,
                                                           uint32_t idle_unload_ms);
void dijun_ir_remote_store_destroy(struct dijun_ir_remote_store *store);

/* Optional external SEEDED XMRemoteController blob validation gate (Fail-Closed).
 * Verifies canonical non-symlink regular file + size cap + optional SHA-256.
 * Proprietary encrypted SQLite/APK blobs return -ENOTSUP until decoded via authorized adapter. */
int dijun_ir_remote_probe_seeded_blob(const char *blob_path,
                                      const char *expected_sha256_hex);

/* Resolve key lazily (loads index file on first miss, caches in bounded LRU) */
int dijun_ir_remote_lookup_waveform(struct dijun_ir_remote_store *store,
                                    const struct dijun_ir_remote_key *key,
                                    struct dijun_ir_waveform *out_wf);

/* Parse lightweight JSON manifest/index snippet ("seeded_only", "records":[...]) */
int dijun_ir_remote_load_json_index(struct dijun_ir_remote_store *store,
                                    const char *json_path,
                                    const char *expected_sha256_hex);

/* Resolve + transmit over ir.v1 UDS (with optional standalone direct fallback when sock missing) */
int dijun_ir_remote_send_key(struct dijun_ir_remote_store *store,
                             const struct dijun_ir_remote_key *key,
                             const char *sock_path,
                             enum dijun_ir_channel chan,
                             enum dijun_ir_emitter_id emitter_override,
                             uint32_t timeout_ms,
                             int allow_direct_fallback,
                             uint32_t *out_spi_bytes);

/* Free cached index/records when idle >= idle_unload_ms (or immediately via force_unload) */
int dijun_ir_remote_idle_tick(struct dijun_ir_remote_store *store, uint64_t now_ms);
void dijun_ir_remote_force_unload(struct dijun_ir_remote_store *store);
int dijun_ir_remote_get_status(struct dijun_ir_remote_store *store,
                               struct dijun_ir_remote_status *out_status);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_IR_REMOTE_H */
