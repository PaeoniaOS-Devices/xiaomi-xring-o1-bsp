/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_image.c - Safe regular-file reader, overflow-checked image validator,
 * and zero-dependency PPM(P6)/PGM(P5) parser for offline OCR.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_offline_ocr.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int ocr_strcasecmp(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        ++a; ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

const char *dijun_ocr_fmt_name(enum dijun_ocr_pixel_format fmt)
{
    switch (fmt) {
        case DIJUN_OCR_FMT_RGB888:   return "rgb888";
        case DIJUN_OCR_FMT_RGBA8888: return "rgba8888";
        case DIJUN_OCR_FMT_GRAY8:    return "gray8";
        case DIJUN_OCR_FMT_NV21:     return "nv21";
        case DIJUN_OCR_FMT_PPM_P6:   return "ppm_p6";
        case DIJUN_OCR_FMT_PGM_P5:   return "pgm_p5";
        default:                     return "auto";
    }
}

int dijun_ocr_fmt_parse(const char *name, enum dijun_ocr_pixel_format *out_fmt)
{
    if (name == NULL || out_fmt == NULL) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if (ocr_strcasecmp(name, "auto") == 0) *out_fmt = DIJUN_OCR_FMT_AUTO;
    else if (ocr_strcasecmp(name, "rgb") == 0 || ocr_strcasecmp(name, "rgb888") == 0)
        *out_fmt = DIJUN_OCR_FMT_RGB888;
    else if (ocr_strcasecmp(name, "rgba") == 0 || ocr_strcasecmp(name, "rgba8888") == 0)
        *out_fmt = DIJUN_OCR_FMT_RGBA8888;
    else if (ocr_strcasecmp(name, "gray") == 0 || ocr_strcasecmp(name, "gray8") == 0)
        *out_fmt = DIJUN_OCR_FMT_GRAY8;
    else if (ocr_strcasecmp(name, "nv21") == 0) *out_fmt = DIJUN_OCR_FMT_NV21;
    else if (ocr_strcasecmp(name, "ppm") == 0 || ocr_strcasecmp(name, "ppm_p6") == 0)
        *out_fmt = DIJUN_OCR_FMT_PPM_P6;
    else if (ocr_strcasecmp(name, "pgm") == 0 || ocr_strcasecmp(name, "pgm_p5") == 0)
        *out_fmt = DIJUN_OCR_FMT_PGM_P5;
    else return DIJUN_OCR_ERR_BAD_INPUT;
    return DIJUN_OCR_OK;
}

bool dijun_ocr_path_is_safe(const char *path)
{
    if (path == NULL || path[0] != '/') {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
        ++p;
    }
    return true;
}

int dijun_ocr_read_file_safe(const char *path, size_t max_bytes,
                             uint8_t **out_buf, size_t *out_len)
{
    if (out_buf == NULL || out_len == NULL || max_bytes == 0U) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    *out_buf = NULL;
    *out_len = 0U;
    if (!dijun_ocr_path_is_safe(path)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }

    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (lstat(path, &lst) != 0) {
        return (errno == ENOENT) ? DIJUN_OCR_ERR_MISSING_LIB : DIJUN_OCR_ERR_IO_ERROR;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (lst.st_size < 0 || (uint64_t)lst.st_size > (uint64_t)max_bytes) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) return DIJUN_OCR_ERR_UNSAFE_PATH;
        if (errno == ENOENT) return DIJUN_OCR_ERR_MISSING_LIB;
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    struct stat fst;
    memset(&fst, 0, sizeof(fst));
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_ino != lst.st_ino) {
        close(fd);
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (fst.st_size < 0 || (uint64_t)fst.st_size > (uint64_t)max_bytes) {
        close(fd);
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    size_t sz = (size_t)fst.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz + 1U);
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
    buf[sz] = '\0';
    *out_buf = buf;
    *out_len = sz;
    return DIJUN_OCR_OK;
}

int dijun_ocr_validate_image_view(const struct dijun_ocr_image_view *img)
{
    if (img == NULL || img->data == NULL || img->data_len == 0U) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if (img->data_len > DIJUN_OCR_MAX_IMAGE_BYTES) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    if (img->width == 0U || img->height == 0U) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if (img->width > DIJUN_OCR_MAX_DIM || img->height > DIJUN_OCR_MAX_DIM) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    uint64_t pixels = (uint64_t)img->width * (uint64_t)img->height;
    if (pixels == 0ULL || pixels > DIJUN_OCR_MAX_PIXELS) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }

    uint64_t min_bytes = 0ULL;
    uint32_t min_stride = 0U;
    switch (img->format) {
        case DIJUN_OCR_FMT_RGB888:
        case DIJUN_OCR_FMT_PPM_P6:
            min_stride = img->width * 3U;
            min_bytes = (uint64_t)(img->stride_bytes ? img->stride_bytes : min_stride) * img->height;
            if (img->stride_bytes != 0U && img->stride_bytes < min_stride) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
            break;
        case DIJUN_OCR_FMT_RGBA8888:
            min_stride = img->width * 4U;
            min_bytes = (uint64_t)(img->stride_bytes ? img->stride_bytes : min_stride) * img->height;
            if (img->stride_bytes != 0U && img->stride_bytes < min_stride) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
            break;
        case DIJUN_OCR_FMT_GRAY8:
        case DIJUN_OCR_FMT_PGM_P5:
            min_stride = img->width;
            min_bytes = (uint64_t)(img->stride_bytes ? img->stride_bytes : min_stride) * img->height;
            if (img->stride_bytes != 0U && img->stride_bytes < min_stride) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
            break;
        case DIJUN_OCR_FMT_NV21:
            if ((img->width & 1U) != 0U || (img->height & 1U) != 0U) {
                return DIJUN_OCR_ERR_BAD_INPUT;
            }
            min_bytes = pixels + (pixels / 2ULL);
            break;
        default:
            return DIJUN_OCR_ERR_BAD_INPUT;
    }

    if (min_bytes == 0ULL || min_bytes > DIJUN_OCR_MAX_IMAGE_BYTES) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    if ((uint64_t)img->data_len < min_bytes) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    return DIJUN_OCR_OK;
}

static int pnm_read_token(const uint8_t *raw, size_t len, size_t *pos, uint32_t *out_val)
{
    while (*pos < len) {
        uint8_t c = raw[*pos];
        if (isspace(c)) {
            (*pos)++;
        } else if (c == '#') {
            while (*pos < len && raw[*pos] != '\n') {
                (*pos)++;
            }
        } else {
            break;
        }
    }
    if (*pos >= len || !isdigit(raw[*pos])) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    uint64_t v = 0ULL;
    while (*pos < len && isdigit(raw[*pos])) {
        v = v * 10ULL + (uint64_t)(raw[*pos] - '0');
        if (v > 0xffffffffULL) {
            return DIJUN_OCR_ERR_DIM_LIMIT;
        }
        (*pos)++;
    }
    *out_val = (uint32_t)v;
    return DIJUN_OCR_OK;
}

int dijun_ocr_decode_pnm(const uint8_t *raw, size_t raw_len,
                         enum dijun_ocr_pixel_format hint,
                         uint8_t **out_pixels,
                         struct dijun_ocr_image_view *out_view)
{
    if (raw == NULL || raw_len < 7U || out_pixels == NULL || out_view == NULL) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    *out_pixels = NULL;
    memset(out_view, 0, sizeof(*out_view));

    if (raw[0] != 'P') {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    uint32_t bpp = 0U;
    enum dijun_ocr_pixel_format fmt = DIJUN_OCR_FMT_RGB888;
    if (raw[1] == '6' && (hint == DIJUN_OCR_FMT_AUTO || hint == DIJUN_OCR_FMT_PPM_P6)) {
        bpp = 3U;
        fmt = DIJUN_OCR_FMT_RGB888;
    } else if (raw[1] == '5' && (hint == DIJUN_OCR_FMT_AUTO || hint == DIJUN_OCR_FMT_PGM_P5)) {
        bpp = 1U;
        fmt = DIJUN_OCR_FMT_GRAY8;
    } else {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }

    size_t pos = 2U;
    uint32_t w = 0U, h = 0U, maxval = 0U;
    int rc = pnm_read_token(raw, raw_len, &pos, &w);
    if (rc == DIJUN_OCR_OK) rc = pnm_read_token(raw, raw_len, &pos, &h);
    if (rc == DIJUN_OCR_OK) rc = pnm_read_token(raw, raw_len, &pos, &maxval);
    if (rc != DIJUN_OCR_OK) {
        return rc;
    }
    if (pos >= raw_len || !isspace(raw[pos]) || maxval != 255U) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    pos++;
    if (w == 0U || h == 0U) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    if (w > DIJUN_OCR_MAX_DIM || h > DIJUN_OCR_MAX_DIM) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    uint64_t pixels_cnt = (uint64_t)w * (uint64_t)h;
    if (pixels_cnt > DIJUN_OCR_MAX_PIXELS) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    uint64_t need = pixels_cnt * (uint64_t)bpp;
    if (need > DIJUN_OCR_MAX_IMAGE_BYTES) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    if ((uint64_t)(raw_len - pos) < need) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }

    uint8_t *copy = (uint8_t *)malloc((size_t)need);
    if (copy == NULL) {
        return DIJUN_OCR_ERR_NOMEM;
    }
    memcpy(copy, raw + pos, (size_t)need);
    *out_pixels = copy;
    out_view->width = w;
    out_view->height = h;
    out_view->stride_bytes = w * bpp;
    out_view->format = fmt;
    out_view->data = copy;
    out_view->data_len = (size_t)need;
    return DIJUN_OCR_OK;
}
