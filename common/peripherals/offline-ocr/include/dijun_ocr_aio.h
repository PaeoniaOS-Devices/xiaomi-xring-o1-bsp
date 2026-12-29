/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_aio.h - Plaintext Xiaomi ocr_aio (V0.1.40-240607) container validator.
 *
 * Byte-exact on-disk format verified against OS4.0.5.0 odm.img:/etc/camera/ocr_aio
 * (3,872,141 B, SHA-256 45bd9fd06a6d6d9d9096efa0482e48891cf08a2e40428e22bb3ea65855c20d70):
 *   +0x000  char     file_version[32]      ("V0.1.40-240607\0...")
 *   +0x020  uint8_t  model_num             (1..20; 4 in stock ocr_aio)
 *   +0x021  entry[model_num]               (each 73 bytes packed; total header = 33 + 73 * model_num)
 *     +0x00 uint8_t  model_type            (0=VPMN NBG, 1=MNN FlatBuffer, 2=UTF-8 labels)
 *     +0x01 char     model_version[32]
 *     +0x21 char     model_name[32]
 *     +0x41 uint32_t start_offset          (little-endian byte offset from file start)
 *     +0x45 uint32_t model_size            (little-endian byte length)
 *
 * Plaintext security invariant:
 *   - All NPU VPMN segments must begin with "VPMN" (0x56 0x50 0x4D 0x4E) and NEVER
 *     "ModelHdr" (encrypted TEE path is strictly rejected fail-closed).
 */
#ifndef DIJUN_OCR_AIO_H
#define DIJUN_OCR_AIO_H

#include "dijun_offline_ocr.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_OCR_AIO_VERSION_EXPECTED "V0.1.40-240607"
#define DIJUN_OCR_AIO_MAX_MODELS       20U
#define DIJUN_OCR_AIO_FIXED_HDR_SIZE   33U
#define DIJUN_OCR_AIO_ENTRY_SIZE       73U
#define DIJUN_OCR_AIO_MAX_FILE_BYTES   (64U * 1024U * 1024U)

#define DIJUN_OCR_AIO_TYPE_VPMN        0U
#define DIJUN_OCR_AIO_TYPE_MNN         1U
#define DIJUN_OCR_AIO_TYPE_LABEL       2U

struct dijun_ocr_aio_entry_info {
    uint8_t model_type;
    char model_version[33];
    char model_name[33];
    uint32_t start_offset;
    uint32_t model_size;
};

struct dijun_ocr_aio_info {
    char file_version[33];
    uint8_t model_num;
    uint32_t header_bytes;
    uint64_t file_size;
    uint32_t required_mask; /* bit0=det, bit1=orient, bit2=rec_mnn, bit3=rec_label */
    char sha256_hex[65];
    struct dijun_ocr_aio_entry_info entries[DIJUN_OCR_AIO_MAX_MODELS];
};

/* Pure buffer validator (overflow-safe, verifies VPMN/MNN/UTF-8 plaintext headers). */
int dijun_ocr_aio_validate_buf(const uint8_t *buf, size_t len,
                               struct dijun_ocr_aio_info *out_info);

/* Safe O_NOFOLLOW regular-file reader + validator (ENOENT -> MISSING_MODEL -1005). */
int dijun_ocr_aio_validate_file(const char *path, struct dijun_ocr_aio_info *out_info);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_OCR_AIO_H */
