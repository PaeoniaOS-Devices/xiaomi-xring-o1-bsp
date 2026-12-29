/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_remote_cli.c - On-demand zero-resident CLI for protocol encoding,
 * Pronto Hex decoding, and SEEDED XMRemoteController index lookup/dispatch.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_remote.h"
#include "dijun_ir_v1_proto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_waveform(const struct dijun_ir_waveform *wf)
{
    printf("{\"ok\":true,\"carrier_hz\":%d,\"duty_pct\":%u,\"emitter\":%u,\"pulse_count\":%d,\"pulses\":[",
           wf->carrier_hz, wf->duty_pct, (unsigned int)wf->emitter, wf->pulse_count);
    for (int i = 0; i < wf->pulse_count; ++i) {
        printf("%s%d", (i == 0) ? "" : ",", wf->pulses[i]);
    }
    puts("]}");
}

static int run_self_test(void)
{
    struct dijun_ir_waveform wf;
    int rc = dijun_ir_encode_protocol(DIJUN_IR_PROTO_NEC, 0x00U, 0x45U, &wf);
    if (rc != 0 || wf.pulse_count != 67 || wf.carrier_hz != 38000) {
        dijun_ir_waveform_free(&wf);
        puts("{\"ok\":false,\"stage\":\"nec_encode\"}");
        return 1;
    }
    uint32_t *words = NULL;
    struct dijun_ir_encode_meta meta;
    memset(&meta, 0, sizeof(meta));
    rc = dijun_ir_encode_spi_words_ex(wf.carrier_hz, wf.pulses, wf.pulse_count,
                                      wf.duty_pct, &words, &meta);
    dijun_ir_waveform_free(&wf);
    free(words);
    if (rc != 0 || (meta.byte_len % DIJUN_IR_ALIGN_BYTES) != 0U) {
        puts("{\"ok\":false,\"stage\":\"spi_encode\"}");
        return 1;
    }
    printf("{\"ok\":true,\"abi_version\":%u,\"nec_spi_bytes\":%u,\"duty_pct_x10\":%u}\n",
           dijun_ir_remote_abi_version(), meta.byte_len, meta.duty_pct_x10);
    return 0;
}

int main(int argc, char **argv)
{
    int self_test = 0;
    int probe_blob = 0;
    int send_mode = 0;
    const char *proto_s = NULL;
    const char *pronto_s = NULL;
    const char *index_p = NULL;
    const char *json_p = NULL;
    const char *blob_p = NULL;
    const char *sha_s = NULL;
    const char *sock_p = NULL;
    uint32_t addr = 0U, cmd = 0U;
    uint32_t brand = 0U, remote_id = 0U, key_code = 0U;
    uint16_t dev_type = 0U;
    int has_lookup = 0;
    enum dijun_ir_emitter_id emitter = DIJUN_IR_EMITTER_AUTO;
    uint32_t timeout_ms = 0U;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--encode-proto") == 0 && i + 1 < argc) {
            proto_s = argv[++i];
        } else if (strcmp(argv[i], "--addr") == 0 && i + 1 < argc) {
            addr = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            cmd = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--decode-pronto") == 0 && i + 1 < argc) {
            pronto_s = argv[++i];
        } else if (strcmp(argv[i], "--index") == 0 && i + 1 < argc) {
            index_p = argv[++i];
        } else if (strcmp(argv[i], "--json-index") == 0 && i + 1 < argc) {
            json_p = argv[++i];
        } else if (strcmp(argv[i], "--probe-blob") == 0 && i + 1 < argc) {
            probe_blob = 1;
            blob_p = argv[++i];
        } else if (strcmp(argv[i], "--sha256") == 0 && i + 1 < argc) {
            sha_s = argv[++i];
        } else if (strcmp(argv[i], "--lookup") == 0) {
            has_lookup = 1;
        } else if (strcmp(argv[i], "--send") == 0) {
            send_mode = 1;
        } else if (strcmp(argv[i], "--brand") == 0 && i + 1 < argc) {
            brand = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--dev-type") == 0 && i + 1 < argc) {
            dev_type = (uint16_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--remote-id") == 0 && i + 1 < argc) {
            remote_id = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--key-code") == 0 && i + 1 < argc) {
            key_code = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_p = argv[++i];
        } else if (strcmp(argv[i], "--emitter") == 0 && i + 1 < argc) {
            const char *em = argv[++i];
            if (strcmp(em, "top") == 0) {
                emitter = DIJUN_IR_EMITTER_TOP;
            } else if (strcmp(em, "rear") == 0) {
                emitter = DIJUN_IR_EMITTER_REAR;
            } else if (strcmp(em, "auto") == 0) {
                emitter = DIJUN_IR_EMITTER_AUTO;
            } else {
                fprintf(stderr, "ERR invalid emitter: %s\n", em);
                return 2;
            }
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            puts("Usage: dijun_ir_remote_cli [--self-test | --encode-proto <name> --addr N --cmd N | "
                 "--decode-pronto <hex> | --probe-blob <path> [--sha256 hex] | "
                 "[--index <djrm> | --json-index <json>] [--lookup|--send] "
                 "--brand N --dev-type N --remote-id N --key-code N [--sock path] "
                 "[--emitter auto|top|rear] [--timeout-ms N]]");
            return 0;
        } else {
            fprintf(stderr, "ERR unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (self_test) {
        return run_self_test();
    }
    if (probe_blob) {
        int rc = dijun_ir_remote_probe_seeded_blob(blob_p, sha_s);
        printf("{\"ok\":%s,\"rc\":%d,\"seeded_only\":true}\n", (rc == 0) ? "true" : "false", rc);
        return (rc == 0) ? 0 : 1;
    }
    if (proto_s != NULL) {
        enum dijun_ir_protocol proto = DIJUN_IR_PROTO_NEC;
        int rc = dijun_ir_protocol_parse(proto_s, &proto);
        if (rc != 0) {
            printf("{\"ok\":false,\"rc\":%d,\"error\":\"unknown_protocol\"}\n", rc);
            return 2;
        }
        struct dijun_ir_waveform wf;
        rc = dijun_ir_encode_protocol(proto, addr, cmd, &wf);
        if (rc != 0) {
            printf("{\"ok\":false,\"rc\":%d}\n", rc);
            return 1;
        }
        print_waveform(&wf);
        dijun_ir_waveform_free(&wf);
        return 0;
    }
    if (pronto_s != NULL) {
        struct dijun_ir_waveform wf;
        int rc = dijun_ir_decode_pronto_hex(pronto_s, &wf);
        if (rc != 0) {
            printf("{\"ok\":false,\"rc\":%d}\n", rc);
            return 1;
        }
        print_waveform(&wf);
        dijun_ir_waveform_free(&wf);
        return 0;
    }
    if (has_lookup || send_mode) {
        struct dijun_ir_remote_store *st = dijun_ir_remote_store_create(index_p, sha_s, 32U, 5000U);
        if (st == NULL) {
            puts("{\"ok\":false,\"rc\":-12}");
            return 1;
        }
        int lrc = 0;
        if (json_p != NULL) {
            lrc = dijun_ir_remote_load_json_index(st, json_p, sha_s);
            if (lrc != 0) {
                dijun_ir_remote_store_destroy(st);
                printf("{\"ok\":false,\"rc\":%d,\"stage\":\"load_json\"}\n", lrc);
                return 1;
            }
        }
        struct dijun_ir_remote_key key = { brand, dev_type, remote_id, key_code };
        int rc = 0;
        if (send_mode) {
            uint32_t spi_bytes = 0U;
            rc = dijun_ir_remote_send_key(st, &key, sock_p, DIJUN_IR_CHAN_CLI,
                                          emitter, timeout_ms, 0, &spi_bytes);
            printf("{\"ok\":%s,\"rc\":%d,\"spi_bytes\":%u}\n",
                   (rc == 0) ? "true" : "false", rc, spi_bytes);
        } else {
            struct dijun_ir_waveform wf;
            rc = dijun_ir_remote_lookup_waveform(st, &key, &wf);
            if (rc == 0) {
                print_waveform(&wf);
                dijun_ir_waveform_free(&wf);
            } else {
                printf("{\"ok\":false,\"rc\":%d}\n", rc);
            }
        }
        dijun_ir_remote_force_unload(st);
        dijun_ir_remote_store_destroy(st);
        return (rc == 0) ? 0 : 1;
    }

    fputs("ERR missing mode (use --help)\n", stderr);
    return 2;
}
