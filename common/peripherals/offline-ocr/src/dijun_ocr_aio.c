/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_aio.c - Strict plaintext ocr_aio container parser & validator.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ocr_aio.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(DIJUN_OCR_AIO_FIXED_HDR_SIZE == 33U, "ocr_aio fixed header must be 33 bytes");
_Static_assert(DIJUN_OCR_AIO_ENTRY_SIZE == 73U, "ocr_aio entry must be 73 bytes");
_Static_assert(DIJUN_OCR_AIO_FIXED_HDR_SIZE + 4U * DIJUN_OCR_AIO_ENTRY_SIZE == 0x145U,
               "stock 4-model ocr_aio header must equal 0x145 (325) bytes");
#endif

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static int parse_ascii_field(const uint8_t *raw, size_t raw_cap, char *dst, size_t dst_cap)
{
    size_t len = 0U;
    int saw_nul = 0;
    for (size_t i = 0U; i < raw_cap; ++i) {
        if (raw[i] == 0U) {
            saw_nul = 1;
            break;
        }
        if (raw[i] < 0x20U || raw[i] > 0x7EU) {
            return 0;
        }
        len++;
    }
    if (!saw_nul || len == 0U || len >= dst_cap) {
        return 0;
    }
    memcpy(dst, raw, len);
    dst[len] = '\0';
    return 1;
}

static int has_encrypted_modelhdr_magic(const uint8_t *p, size_t sz)
{
    return (sz >= 8U && memcmp(p, "ModelHdr", 8U) == 0) ? 1 : 0;
}

static int validate_mnn_flatbuffer(const uint8_t *p, size_t sz)
{
    if (sz < 16U || has_encrypted_modelhdr_magic(p, sz)) {
        return 0;
    }
    uint32_t root_off = read_le32(p);
    if (root_off < 4U || (uint64_t)root_off > (uint64_t)sz - 4ULL) {
        return 0;
    }
    uint32_t vrel_u = read_le32(p + root_off);
    int32_t vrel = 0;
    memcpy(&vrel, &vrel_u, sizeof(vrel));
    int64_t vtable_off = (int64_t)root_off - (int64_t)vrel;
    if (vtable_off < 4LL || (uint64_t)vtable_off > (uint64_t)sz - 4ULL) {
        return 0;
    }
    uint16_t vt_sz = read_le16(p + (size_t)vtable_off);
    uint16_t obj_sz = read_le16(p + (size_t)vtable_off + 2U);
    if (vt_sz < 4U || (uint64_t)vt_sz > (uint64_t)sz - (uint64_t)vtable_off) {
        return 0;
    }
    if (obj_sz < 4U || (uint64_t)obj_sz > (uint64_t)sz - (uint64_t)root_off) {
        return 0;
    }
    return 1;
}

int dijun_ocr_aio_validate_buf(const uint8_t *buf, size_t len,
                               struct dijun_ocr_aio_info *out_info)
{
    if (buf == NULL || len < DIJUN_OCR_AIO_FIXED_HDR_SIZE) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if (len > DIJUN_OCR_AIO_MAX_FILE_BYTES) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    struct dijun_ocr_aio_info info;
    memset(&info, 0, sizeof(info));
    info.file_size = (uint64_t)len;

    if (!parse_ascii_field(buf, 32U, info.file_version, sizeof(info.file_version))) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if (strcmp(info.file_version, DIJUN_OCR_AIO_VERSION_EXPECTED) != 0) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }

    uint8_t mnum = buf[32];
    if (mnum == 0U || mnum > DIJUN_OCR_AIO_MAX_MODELS) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    info.model_num = mnum;

    uint32_t hdr_bytes = DIJUN_OCR_AIO_FIXED_HDR_SIZE +
                         (uint32_t)mnum * DIJUN_OCR_AIO_ENTRY_SIZE;
    if ((size_t)hdr_bytes >= len) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    info.header_bytes = hdr_bytes;

    for (uint8_t i = 0U; i < mnum; ++i) {
        const uint8_t *ep = buf + DIJUN_OCR_AIO_FIXED_HDR_SIZE +
                            (size_t)i * DIJUN_OCR_AIO_ENTRY_SIZE;
        struct dijun_ocr_aio_entry_info *dst = &info.entries[i];
        dst->model_type = ep[0];
        if (dst->model_type > DIJUN_OCR_AIO_TYPE_LABEL) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        if (!parse_ascii_field(ep + 1U, 32U, dst->model_version, sizeof(dst->model_version)) ||
            !parse_ascii_field(ep + 33U, 32U, dst->model_name, sizeof(dst->model_name))) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        dst->start_offset = read_le32(ep + 65U);
        dst->model_size = read_le32(ep + 69U);

        /* Overflow-safe bounds checks */
        if (dst->start_offset < hdr_bytes || dst->model_size == 0U) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        if ((uint64_t)dst->start_offset > (uint64_t)len ||
            (uint64_t)dst->model_size > (uint64_t)len - (uint64_t)dst->start_offset) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }

        /* Overlap rejection against all prior segments */
        uint64_t a_beg = (uint64_t)dst->start_offset;
        uint64_t a_end = a_beg + (uint64_t)dst->model_size;
        for (uint8_t j = 0U; j < i; ++j) {
            uint64_t b_beg = (uint64_t)info.entries[j].start_offset;
            uint64_t b_end = b_beg + (uint64_t)info.entries[j].model_size;
            if (a_beg < b_end && b_beg < a_end) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
        }

        const uint8_t *payload = buf + dst->start_offset;
        size_t psz = (size_t)dst->model_size;
        if (has_encrypted_modelhdr_magic(payload, psz)) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }

        if (dst->model_type == DIJUN_OCR_AIO_TYPE_VPMN) {
            if (psz < 8U || memcmp(payload, "VPMN", 4U) != 0) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
        } else if (dst->model_type == DIJUN_OCR_AIO_TYPE_MNN) {
            if (!validate_mnn_flatbuffer(payload, psz)) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
        } else {
            if (memchr(payload, '\0', psz) != NULL) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
        }

        if (strcmp(dst->model_name, "ocr_detector_model_small") == 0 &&
            dst->model_type == DIJUN_OCR_AIO_TYPE_VPMN) {
            info.required_mask |= 0x01U;
        } else if (strcmp(dst->model_name, "ocr_orient") == 0 &&
                   dst->model_type == DIJUN_OCR_AIO_TYPE_VPMN) {
            info.required_mask |= 0x02U;
        } else if (strcmp(dst->model_name, "rec_model_data") == 0 &&
                   dst->model_type == DIJUN_OCR_AIO_TYPE_MNN) {
            info.required_mask |= 0x04U;
        } else if (strcmp(dst->model_name, "rec_label_data") == 0 &&
                   dst->model_type == DIJUN_OCR_AIO_TYPE_LABEL) {
            info.required_mask |= 0x08U;
        }
    }

    if (info.required_mask != 0x0FU) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }

    uint8_t dig[32];
    dijun_ocr_sha256_bytes(buf, len, dig);
    dijun_ocr_sha256_hex(dig, info.sha256_hex);

    if (out_info != NULL) {
        *out_info = info;
    }
    return DIJUN_OCR_OK;
}

int dijun_ocr_aio_validate_file(const char *path, struct dijun_ocr_aio_info *out_info)
{
    if (path == NULL || path[0] == '\0') {
        return DIJUN_OCR_ERR_MISSING_MODEL;
    }
    if (!dijun_ocr_path_is_safe(path)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }

    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (lstat(path, &lst) != 0) {
        return (errno == ENOENT || errno == ENOTDIR)
                   ? DIJUN_OCR_ERR_MISSING_MODEL
                   : DIJUN_OCR_ERR_IO_ERROR;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (lst.st_size < (off_t)DIJUN_OCR_AIO_FIXED_HDR_SIZE) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if ((uint64_t)lst.st_size > (uint64_t)DIJUN_OCR_AIO_MAX_FILE_BYTES) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) return DIJUN_OCR_ERR_UNSAFE_PATH;
        if (errno == ENOENT || errno == ENOTDIR) return DIJUN_OCR_ERR_MISSING_MODEL;
        return DIJUN_OCR_ERR_IO_ERROR;
    }

    struct stat fst;
    memset(&fst, 0, sizeof(fst));
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_ino != lst.st_ino || fst.st_dev != lst.st_dev) {
        close(fd);
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (fst.st_size < (off_t)DIJUN_OCR_AIO_FIXED_HDR_SIZE) {
        close(fd);
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if ((uint64_t)fst.st_size > (uint64_t)DIJUN_OCR_AIO_MAX_FILE_BYTES) {
        close(fd);
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    size_t sz = (size_t)fst.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (buf == NULL) {
        close(fd);
        return DIJUN_OCR_ERR_NOMEM;
    }
    size_t got = 0U;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != sz) {
        free(buf);
        return DIJUN_OCR_ERR_IO_ERROR;
    }

    int vrc = dijun_ocr_aio_validate_buf(buf, sz, out_info);
    free(buf);
    return vrc;
}
