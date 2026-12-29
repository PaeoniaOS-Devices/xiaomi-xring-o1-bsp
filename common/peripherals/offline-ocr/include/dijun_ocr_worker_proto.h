/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_worker_proto.h - Local framed binary IPC contract between OHOS musl
 * libdijun_miocr_capi_bridge.so and Bionic Sidecar dijun_ocr_bionic_worker.
 *
 * Transport: anonymous pipe pair (stdin/stdout) or local AF_UNIX stream/seqpacket.
 * Zero network sockets, strict length caps before allocation, little-endian structs.
 */
#ifndef DIJUN_OCR_WORKER_PROTO_H
#define DIJUN_OCR_WORKER_PROTO_H

#include "dijun_offline_ocr.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_OCR_PROTO_MAGIC          0x52434F44U /* 'D','O','C','R' LE */
#define DIJUN_OCR_PROTO_VERSION        1U

#define DIJUN_OCR_MSG_PING             1U
#define DIJUN_OCR_MSG_PONG             2U
#define DIJUN_OCR_MSG_RECOGNIZE_REQ    3U
#define DIJUN_OCR_MSG_RECOGNIZE_RESP   4U
#define DIJUN_OCR_MSG_SHUTDOWN         5U

#define DIJUN_OCR_REQ_FLAG_DO_ORIENTATION (1U << 0)
#define DIJUN_OCR_REQ_FLAG_DO_LAYOUT      DIJUN_OCR_REQ_FLAG_DO_ORIENTATION
#define DIJUN_OCR_REQ_FLAG_PIXELS_MEMFD   (1U << 1)

#define DIJUN_OCR_WIRE_MAX_BLOCKS      256U
#define DIJUN_OCR_WIRE_TEXT_CAP        256U
#define DIJUN_OCR_SEQPACKET_CHUNK_BLOCKS 64U /* 64 * 320B = 20480B per seqpacket frame */

struct dijun_ocr_wire_req_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t msg_type;
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t pixel_format; /* enum dijun_ocr_pixel_format */
    uint32_t flags;
    uint32_t payload_bytes; /* <= DIJUN_OCR_MAX_IMAGE_BYTES */
};

struct dijun_ocr_wire_block {
    float confidence;
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
    int32_t quad[8];
    int32_t line_index;
    int32_t paragraph_index;
    uint16_t text_len;
    uint16_t reserved;
    char text[DIJUN_OCR_WIRE_TEXT_CAP];
};

struct dijun_ocr_wire_resp_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t msg_type;
    int32_t status_code; /* enum dijun_ocr_err */
    uint32_t block_count;
    uint32_t elapsed_ms;
    uint32_t payload_bytes; /* == block_count * sizeof(dijun_ocr_wire_block) */
    char version_str[32];
    char detail[40];
};

#define DIJUN_OCR_WIRE_MAX_RESP_PAYLOAD \
    ((uint32_t)(DIJUN_OCR_WIRE_MAX_BLOCKS * sizeof(struct dijun_ocr_wire_block)))

#if defined(__cplusplus)
static_assert(sizeof(struct dijun_ocr_wire_req_hdr) == 32U, "wire_req_hdr must be 32B");
static_assert(sizeof(struct dijun_ocr_wire_block) == 320U, "wire_block must be 320B");
static_assert(sizeof(struct dijun_ocr_wire_resp_hdr) == 96U, "wire_resp_hdr must be 96B");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_ocr_wire_req_hdr) == 32U, "wire_req_hdr must be 32B");
_Static_assert(sizeof(struct dijun_ocr_wire_block) == 320U, "wire_block must be 320B");
_Static_assert(sizeof(struct dijun_ocr_wire_resp_hdr) == 96U, "wire_resp_hdr must be 96B");
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_OCR_WORKER_PROTO_H */
