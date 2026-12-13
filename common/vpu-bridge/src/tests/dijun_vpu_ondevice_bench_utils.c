/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_ondevice_bench_utils.c - Implementation of Common Pure-C11 Utils
 * for Dijun VPU On-Device Dual-Layer Benchmark Suite
 * (MOD03-VPU-ONDEVICE-BENCH-SUITE)
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_ondevice_bench_utils.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---- Timing & File Helpers ---- */

uint64_t dijun_bench_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int dijun_bench_read_entire_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
    if (!path || !out_buf || !out_len) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        int e = errno ? -errno : -EIO;
        close(fd);
        return e;
    }

    size_t fsz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(fsz > 0u ? fsz : 1u);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    size_t got = 0u;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, fsz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            close(fd);
            return e;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != fsz) {
        free(buf);
        return -EIO;
    }
    *out_buf = buf;
    *out_len = got;
    return 0;
}

int dijun_bench_count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int self_fd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char *endp = NULL;
        long v = strtol(de->d_name, &endp, 10);
        if (endp && *endp == '\0' && v >= 0 && (int)v != self_fd) {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

/* ---- Annex-B & IVF Bitstream Splitters ---- */

static int au_list_push(struct dijun_bitstream_au_list *list,
                        size_t offset, size_t length, int64_t pts_us,
                        int is_key, int is_cfg)
{
    if (list->count >= list->capacity) {
        size_t ncap = (list->capacity == 0u) ? 64u : (list->capacity * 2u);
        struct dijun_au_slice *ni = (struct dijun_au_slice *)realloc(
            list->items, ncap * sizeof(*ni));
        if (!ni) return -ENOMEM;
        list->items = ni;
        list->capacity = ncap;
    }
    struct dijun_au_slice *s = &list->items[list->count++];
    s->offset = offset;
    s->length = length;
    s->pts_us = pts_us;
    s->is_keyframe = is_key;
    s->is_codec_config = is_cfg;
    return 0;
}

static size_t find_next_start_code(const uint8_t *buf, size_t len, size_t pos, size_t *out_sc_len)
{
    for (size_t i = pos; i + 3u < len; i++) {
        if (buf[i] == 0u && buf[i + 1u] == 0u) {
            if (buf[i + 2u] == 1u) {
                if (out_sc_len) *out_sc_len = 3u;
                return i;
            }
            if (i + 3u < len && buf[i + 2u] == 0u && buf[i + 3u] == 1u) {
                if (out_sc_len) *out_sc_len = 4u;
                return i;
            }
        }
    }
    if (out_sc_len) *out_sc_len = 0u;
    return len;
}

int dijun_bench_parse_annexb(const uint8_t *buf, size_t len,
                             enum dijun_bench_codec codec, uint32_t fps,
                             struct dijun_bitstream_au_list *out)
{
    if (!buf || len < 4u || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->fps_num = (fps > 0u) ? fps : 30u;
    out->fps_den = 1u;
    snprintf(out->fourcc, sizeof(out->fourcc), "%s",
             (codec == DIJUN_BENCH_CODEC_HEVC) ? "HEVC" : "H264");

    size_t pos = 0u;
    size_t sc_len = 0u;
    size_t first_sc = find_next_start_code(buf, len, 0u, &sc_len);
    if (first_sc >= len || sc_len == 0u) return -EINVAL;

    int is_hevc = (codec == DIJUN_BENCH_CODEC_HEVC) ? 1 : 0;
    size_t au_start = first_sc;
    int au_has_vcl = 0;
    int au_is_key = 0;

    /* Also capture first parameter set sequence (VPS/SPS/PPS) as standalone codec_cfg */
    size_t cfg_buf_cap = 0u;
    size_t cfg_buf_len = 0u;
    uint8_t *cfg_buf = NULL;
    int seen_first_vcl = 0;

    pos = first_sc;
    while (pos < len) {
        size_t cur_sc_len = 0u;
        size_t cur = find_next_start_code(buf, len, pos, &cur_sc_len);
        if (cur >= len || cur_sc_len == 0u) break;

        size_t nal_body = cur + cur_sc_len;
        if (nal_body >= len) break;
        size_t next_sc_len = 0u;
        size_t next = find_next_start_code(buf, len, nal_body, &next_sc_len);
        size_t nal_total = next - cur;

        uint8_t b0 = buf[nal_body];
        int is_vcl = 0;
        int is_idr = 0;
        int is_param_or_prefix = 0;
        int is_first_slice = 0;

        if (is_hevc) {
            uint8_t nut = (b0 >> 1) & 0x3Fu;
            if (nut <= 31u) {
                is_vcl = 1;
                if (nut >= 16u && nut <= 21u) is_idr = 1;
                if (nal_body + 2u < next) {
                    /* HEVC slice_segment_header: first_slice_segment_in_pic_flag is MSB of byte +2 */
                    is_first_slice = (buf[nal_body + 2u] & 0x80u) ? 1 : 0;
                } else {
                    is_first_slice = 1;
                }
            } else if (nut == 32u || nut == 33u || nut == 34u || nut == 35u || nut == 39u) {
                is_param_or_prefix = 1;
            }
        } else {
            uint8_t nut = b0 & 0x1Fu;
            if (nut >= 1u && nut <= 5u) {
                is_vcl = 1;
                if (nut == 5u) is_idr = 1;
                if (nal_body + 1u < next) {
                    /* H.264 slice_header: first_mb_in_slice == 0 encodes as leading 1 bit (0x80) */
                    is_first_slice = (buf[nal_body + 1u] & 0x80u) ? 1 : 0;
                } else {
                    is_first_slice = 1;
                }
            } else if (nut == 6u || nut == 7u || nut == 8u || nut == 9u) {
                is_param_or_prefix = 1;
            }
        }

        /* Collect initial parameter sets (VPS/SPS/PPS) before first VCL */
        if (!seen_first_vcl && is_param_or_prefix) {
            int is_ps = 0;
            if (is_hevc) {
                uint8_t nut = (b0 >> 1) & 0x3Fu;
                is_ps = (nut == 32u || nut == 33u || nut == 34u);
            } else {
                uint8_t nut = b0 & 0x1Fu;
                is_ps = (nut == 7u || nut == 8u);
            }
            if (is_ps) {
                if (cfg_buf_len + nal_total > cfg_buf_cap) {
                    size_t nc = (cfg_buf_cap == 0u) ? 1024u : (cfg_buf_cap * 2u);
                    while (nc < cfg_buf_len + nal_total) nc *= 2u;
                    uint8_t *nb = (uint8_t *)realloc(cfg_buf, nc);
                    if (nb) {
                        cfg_buf = nb;
                        cfg_buf_cap = nc;
                    }
                }
                if (cfg_buf && cfg_buf_len + nal_total <= cfg_buf_cap) {
                    memcpy(cfg_buf + cfg_buf_len, buf + cur, nal_total);
                    cfg_buf_len += nal_total;
                }
            }
        }

        /* Start of a new Access Unit? */
        int starts_new_au = 0;
        if (au_has_vcl) {
            if (is_param_or_prefix) {
                starts_new_au = 1;
            } else if (is_vcl && is_first_slice) {
                starts_new_au = 1;
            }
        }

        if (starts_new_au) {
            int64_t pts_us = (int64_t)out->count * 1000000LL / (int64_t)out->fps_num;
            if (au_list_push(out, au_start, cur - au_start, pts_us, au_is_key, 0) != 0) {
                free(cfg_buf);
                dijun_bench_free_au_list(out);
                return -ENOMEM;
            }
            au_start = cur;
            au_has_vcl = 0;
            au_is_key = 0;
        }

        if (is_vcl) {
            au_has_vcl = 1;
            seen_first_vcl = 1;
            if (is_idr) au_is_key = 1;
        }

        pos = next;
    }

    if (au_has_vcl && au_start < len) {
        int64_t pts_us = (int64_t)out->count * 1000000LL / (int64_t)out->fps_num;
        if (au_list_push(out, au_start, len - au_start, pts_us, au_is_key, 0) != 0) {
            free(cfg_buf);
            dijun_bench_free_au_list(out);
            return -ENOMEM;
        }
    }

    out->codec_cfg = cfg_buf;
    out->codec_cfg_len = cfg_buf_len;
    return (out->count > 0u) ? 0 : -EINVAL;
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4u) << 32);
}

int dijun_bench_parse_ivf(const uint8_t *buf, size_t len,
                          struct dijun_bitstream_au_list *out)
{
    if (!buf || len < 32u || !out) return -EINVAL;
    if (memcmp(buf, "DKIF", 4u) != 0) return -EINVAL;

    memset(out, 0, sizeof(*out));
    uint16_t hdr_len = rd_le16(buf + 6u);
    if (hdr_len < 32u || (size_t)hdr_len > len) return -EINVAL;

    memcpy(out->fourcc, buf + 8u, 4u);
    out->fourcc[4] = '\0';
    out->width = rd_le16(buf + 12u);
    out->height = rd_le16(buf + 14u);
    out->fps_num = rd_le32(buf + 16u);
    out->fps_den = rd_le32(buf + 20u);
    if (out->fps_num == 0u) out->fps_num = 30u;
    if (out->fps_den == 0u) out->fps_den = 1u;

    size_t pos = hdr_len;
    while (pos + 12u <= len) {
        uint32_t fsz = rd_le32(buf + pos);
        uint64_t pts_ticks = rd_le64(buf + pos + 4u);
        pos += 12u;
        if (fsz == 0u || fsz > len - pos) {
            dijun_bench_free_au_list(out);
            return -EINVAL;
        }
        int64_t pts_us = (int64_t)((pts_ticks * 1000000ULL * (uint64_t)out->fps_den) /
                                   (uint64_t)out->fps_num);
        int is_key = (out->count == 0u) ? 1 : 0;
        if (au_list_push(out, pos, (size_t)fsz, pts_us, is_key, 0) != 0) {
            dijun_bench_free_au_list(out);
            return -ENOMEM;
        }
        pos += fsz;
    }

    return (out->count > 0u) ? 0 : -EINVAL;
}

void dijun_bench_free_au_list(struct dijun_bitstream_au_list *list)
{
    if (!list) return;
    free(list->items);
    free(list->codec_cfg);
    memset(list, 0, sizeof(*list));
}

/* ---- Reference Baseline (.ref) Loading ---- */

int dijun_bench_load_ref_file(const char *path, struct dijun_ref_baseline *out)
{
    if (!path || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int rc = dijun_bench_read_entire_file(path, &raw, &raw_len);
    if (rc != 0) return rc;
    if (raw_len < 48u) {
        free(raw);
        return -EINVAL;
    }

    uint32_t magic = rd_le32(raw + 0u);
    uint32_t ver   = rd_le32(raw + 4u);
    if (magic != DIJUN_BENCH_REF_MAGIC || ver != DIJUN_BENCH_REF_VERSION) {
        free(raw);
        return -EINVAL;
    }

    out->width        = rd_le32(raw + 8u);
    out->height       = rd_le32(raw + 12u);
    out->bit_depth    = rd_le32(raw + 16u);
    out->step_x       = rd_le32(raw + 20u);
    out->step_y       = rd_le32(raw + 24u);
    out->grid_w       = rd_le32(raw + 28u);
    out->grid_h       = rd_le32(raw + 32u);
    out->num_samples  = rd_le32(raw + 36u);
    out->total_frames = rd_le32(raw + 40u);

    if (out->width == 0u || out->height == 0u || out->step_x < 2u || out->step_y < 2u ||
        (out->step_x & 1u) != 0u || (out->step_y & 1u) != 0u ||
        (out->bit_depth != 8u && out->bit_depth != 10u) ||
        out->num_samples == 0u || out->num_samples > 64u) {
        free(raw);
        memset(out, 0, sizeof(*out));
        return -EINVAL;
    }

    out->samples = (struct dijun_ref_frame_sample *)calloc(
        out->num_samples, sizeof(*out->samples));
    if (!out->samples) {
        free(raw);
        memset(out, 0, sizeof(*out));
        return -ENOMEM;
    }

    size_t pos = 48u;
    for (uint32_t i = 0u; i < out->num_samples; i++) {
        if (pos + 24u > raw_len) {
            free(raw);
            dijun_bench_free_ref_file(out);
            return -EINVAL;
        }
        struct dijun_ref_frame_sample *sf = &out->samples[i];
        sf->frame_index = rd_le32(raw + pos + 0u);
        sf->y_bytes     = rd_le32(raw + pos + 4u);
        sf->uv_bytes    = rd_le32(raw + pos + 8u);
        sf->flags       = rd_le32(raw + pos + 12u);
        memcpy(&sf->ref_std_y,  raw + pos + 16u, 4u);
        memcpy(&sf->ref_mean_y, raw + pos + 20u, 4u);
        pos += 24u;

        if ((uint64_t)sf->y_bytes + (uint64_t)sf->uv_bytes > (uint64_t)(raw_len - pos)) {
            free(raw);
            dijun_bench_free_ref_file(out);
            return -EINVAL;
        }
        if (sf->y_bytes > 0u) {
            sf->y_data = (uint8_t *)malloc(sf->y_bytes);
            if (!sf->y_data) {
                free(raw);
                dijun_bench_free_ref_file(out);
                return -ENOMEM;
            }
            memcpy(sf->y_data, raw + pos, sf->y_bytes);
            pos += sf->y_bytes;
        }
        if (sf->uv_bytes > 0u) {
            sf->uv_data = (uint8_t *)malloc(sf->uv_bytes);
            if (!sf->uv_data) {
                free(raw);
                dijun_bench_free_ref_file(out);
                return -ENOMEM;
            }
            memcpy(sf->uv_data, raw + pos, sf->uv_bytes);
            pos += sf->uv_bytes;
        }
    }

    free(raw);
    return 0;
}

void dijun_bench_free_ref_file(struct dijun_ref_baseline *ref)
{
    if (!ref) return;
    if (ref->samples) {
        for (uint32_t i = 0u; i < ref->num_samples; i++) {
            free(ref->samples[i].y_data);
            free(ref->samples[i].uv_data);
        }
        free(ref->samples);
    }
    memset(ref, 0, sizeof(*ref));
}

const struct dijun_ref_frame_sample *dijun_bench_find_ref_sample(
    const struct dijun_ref_baseline *ref, uint32_t frame_index)
{
    if (!ref || !ref->samples) return NULL;
    for (uint32_t i = 0u; i < ref->num_samples; i++) {
        if (ref->samples[i].frame_index == frame_index) {
            return &ref->samples[i];
        }
    }
    return NULL;
}

/* ---- Deterministic Dynamic Motion YUV Frame Generator ---- */

void dijun_bench_gen_yuv_frame(uint8_t *dst, uint32_t w, uint32_t h,
                               uint32_t stride_bytes, uint32_t slice_height,
                               enum dijun_bench_pixfmt fmt, uint32_t frame_idx)
{
    if (!dst || w < 16u || h < 16u) return;
    uint32_t bpp = (fmt == DIJUN_BENCH_FMT_P010) ? 2u : 1u;
    if (stride_bytes < w * bpp) stride_bytes = w * bpp;
    if (slice_height < h) slice_height = h;

    /* Moving bright block + multi-scale diagonal gradient + grid bars */
    uint32_t shift_x = (frame_idx * 23u) % w;
    uint32_t shift_y = (frame_idx * 17u) % h;
    uint32_t box_w = w / 6u;
    uint32_t box_h = h / 6u;
    if (box_w < 16u) box_w = 16u;
    if (box_h < 16u) box_h = 16u;
    uint32_t bx0 = (frame_idx * 37u) % (w > box_w ? (w - box_w) : 1u);
    uint32_t by0 = (frame_idx * 29u) % (h > box_h ? (h - box_h) : 1u);

    if (fmt == DIJUN_BENCH_FMT_NV12) {
        for (uint32_t y = 0u; y < h; y++) {
            uint8_t *row = dst + (size_t)y * stride_bytes;
            int in_by = (y >= by0 && y < by0 + box_h) ? 1 : 0;
            uint32_t gy = ((y + shift_y) >> 5) & 1u;
            uint32_t ybase = 24u + ((y * 160u) / h);
            for (uint32_t x = 0u; x < w; x++) {
                uint32_t gx = ((x + shift_x) >> 5) & 1u;
                uint32_t v = ybase + ((x * 48u) / w);
                if (gx ^ gy) v = (v > 42u) ? (v - 42u) : 16u;
                if (in_by && x >= bx0 && x < bx0 + box_w) {
                    v = 220u - (((x - bx0) ^ (y - by0)) & 0x3Fu);
                }
                if (v < 16u) v = 16u;
                if (v > 235u) v = 235u;
                row[x] = (uint8_t)v;
            }
        }
        uint8_t *uv = dst + (size_t)stride_bytes * slice_height;
        uint32_t uv_h = h / 2u;
        for (uint32_t y = 0u; y < uv_h; y++) {
            uint8_t *row = uv + (size_t)y * stride_bytes;
            uint8_t v_val = (uint8_t)(64u + ((y * 120u) / (uv_h ? uv_h : 1u)));
            for (uint32_t x = 0u; x + 1u < w; x += 2u) {
                uint8_t u_val = (uint8_t)(64u + ((((x + shift_x) % w) * 120u) / w));
                row[x]      = u_val;
                row[x + 1u] = v_val;
            }
        }
    } else {
        /* 10-bit MSB-aligned P010: valid 10-bit code [64..940] shifted left by 6 */
        for (uint32_t y = 0u; y < h; y++) {
            uint16_t *row = (uint16_t *)(void *)(dst + (size_t)y * stride_bytes);
            int in_by = (y >= by0 && y < by0 + box_h) ? 1 : 0;
            uint32_t gy = ((y + shift_y) >> 5) & 1u;
            uint32_t ybase = 96u + ((y * 640u) / h);
            for (uint32_t x = 0u; x < w; x++) {
                uint32_t gx = ((x + shift_x) >> 5) & 1u;
                uint32_t v = ybase + ((x * 192u) / w);
                if (gx ^ gy) v = (v > 168u) ? (v - 168u) : 64u;
                if (in_by && x >= bx0 && x < bx0 + box_w) {
                    v = 880u - ((((x - bx0) ^ (y - by0)) & 0x3Fu) << 2);
                }
                if (v < 64u) v = 64u;
                if (v > 940u) v = 940u;
                row[x] = (uint16_t)(v << 6);
            }
        }
        uint8_t *uv_base = dst + (size_t)stride_bytes * slice_height;
        uint32_t uv_h = h / 2u;
        for (uint32_t y = 0u; y < uv_h; y++) {
            uint16_t *row = (uint16_t *)(void *)(uv_base + (size_t)y * stride_bytes);
            uint16_t v_val = (uint16_t)((256u + ((y * 480u) / (uv_h ? uv_h : 1u))) << 6);
            for (uint32_t x = 0u; x + 1u < w; x += 2u) {
                uint16_t u_val = (uint16_t)((256u + ((((x + shift_x) % w) * 480u) / w)) << 6);
                row[x]      = u_val;
                row[x + 1u] = v_val;
            }
        }
    }
}

/* ---- Frame Quality (Anti-Gray / Anti-Zero / Anti-Green) & PSNR ---- */

int dijun_bench_check_frame_quality(const uint8_t *yuv, size_t yuv_len,
                                    uint32_t w, uint32_t h,
                                    uint32_t stride_bytes, uint32_t slice_height,
                                    enum dijun_bench_pixfmt fmt,
                                    struct dijun_frame_quality *out)
{
    if (!yuv || !out || w < 2u || h < 2u) return -EINVAL;
    memset(out, 0, sizeof(*out));

    uint32_t bpp = (fmt == DIJUN_BENCH_FMT_P010) ? 2u : 1u;
    if (stride_bytes < w * bpp) stride_bytes = w * bpp;
    if (slice_height < h) slice_height = h;

    size_t y_req = (size_t)(h - 1u) * stride_bytes + (size_t)w * bpp;
    size_t uv_off = (size_t)stride_bytes * slice_height;
    size_t uv_req = uv_off + (size_t)(h / 2u - 1u) * stride_bytes + (size_t)w * bpp;
    if (yuv_len < y_req) return -EINVAL;

    uint32_t step_x = (w > 3840u) ? 16u : ((w > 1920u) ? 8u : ((w > 960u) ? 4u : 2u));
    uint32_t step_y = (h > 2160u) ? 16u : ((h > 1080u) ? 8u : ((h > 540u) ? 4u : 2u));

    double sum_y = 0.0, sum_y2 = 0.0;
    uint32_t max_y = 0u;
    size_t ny = 0u;

    if (fmt == DIJUN_BENCH_FMT_NV12) {
        for (uint32_t y = 0u; y < h; y += step_y) {
            const uint8_t *row = yuv + (size_t)y * stride_bytes;
            for (uint32_t x = 0u; x < w; x += step_x) {
                uint32_t v = row[x];
                if (v > max_y) max_y = v;
                sum_y += (double)v;
                sum_y2 += (double)v * (double)v;
                ny++;
            }
        }
    } else {
        uint32_t su16 = stride_bytes / 2u;
        const uint16_t *y16 = (const uint16_t *)(const void *)yuv;
        for (uint32_t y = 0u; y < h; y += step_y) {
            const uint16_t *row = y16 + (size_t)y * su16;
            for (uint32_t x = 0u; x < w; x += step_x) {
                uint32_t v = (row[x] >> 6) & 0x3FFu;
                if (v > max_y) max_y = v;
                sum_y += (double)v;
                sum_y2 += (double)v * (double)v;
                ny++;
            }
        }
    }

    if (ny == 0u) return -EINVAL;
    double mean_y = sum_y / (double)ny;
    double var_y = (sum_y2 / (double)ny) - mean_y * mean_y;
    out->mean_y = mean_y;
    out->std_y = (var_y > 0.0) ? sqrt(var_y) : 0.0;

    /* Check UV plane for green-screen (all-zero UV) */
    size_t nuv = 0u;
    size_t nuv_nz = 0u;
    double sum_u = 0.0, sum_v = 0.0;
    uint32_t uv_step_x = (step_x >= 2u) ? (step_x & ~1u) : 2u;
    uint32_t uv_step_y = (step_y >= 2u) ? (step_y / 2u) : 1u;
    if (yuv_len >= uv_req) {
        if (fmt == DIJUN_BENCH_FMT_NV12) {
            const uint8_t *uv = yuv + uv_off;
            for (uint32_t y = 0u; y < h / 2u; y += uv_step_y) {
                const uint8_t *row = uv + (size_t)y * stride_bytes;
                for (uint32_t x = 0u; x + 1u < w; x += uv_step_x) {
                    uint32_t u = row[x];
                    uint32_t v = row[x + 1u];
                    sum_u += (double)u;
                    sum_v += (double)v;
                    if (u != 0u || v != 0u) nuv_nz++;
                    nuv++;
                }
            }
        } else {
            uint32_t su16 = stride_bytes / 2u;
            const uint16_t *uv16 = (const uint16_t *)(const void *)(yuv + uv_off);
            for (uint32_t y = 0u; y < h / 2u; y += uv_step_y) {
                const uint16_t *row = uv16 + (size_t)y * su16;
                for (uint32_t x = 0u; x + 1u < w; x += uv_step_x) {
                    uint32_t u = (row[x] >> 6) & 0x3FFu;
                    uint32_t v = (row[x + 1u] >> 6) & 0x3FFu;
                    sum_u += (double)u;
                    sum_v += (double)v;
                    if (u != 0u || v != 0u) nuv_nz++;
                    nuv++;
                }
            }
        }
    }

    if (nuv > 0u) {
        out->mean_u = sum_u / (double)nuv;
        out->mean_v = sum_v / (double)nuv;
        out->uv_nonzero_ratio = (double)nuv_nz / (double)nuv;
    }

    double std_floor = (fmt == DIJUN_BENCH_FMT_P010)
                           ? DIJUN_BENCH_MIN_STD_Y_10BIT
                           : DIJUN_BENCH_MIN_STD_Y_8BIT;
    double green_uv_thresh = (fmt == DIJUN_BENCH_FMT_P010) ? 224.0 : 56.0;
    out->is_all_zero = (max_y == 0u && nuv_nz == 0u) ? 1 : 0;
    out->is_flat_gray = (out->std_y < std_floor) ? 1 : 0;
    out->is_all_green = (nuv > 0u &&
                         (out->uv_nonzero_ratio < 0.01 ||
                          (out->mean_u < green_uv_thresh && out->mean_v < green_uv_thresh)))
                            ? 1
                            : 0;
    out->valid = (!out->is_all_zero && !out->is_flat_gray && !out->is_all_green) ? 1 : 0;
    return 0;
}

static double mse_to_psnr(double mse, double max_val)
{
    if (mse <= 1e-12) return 99.99;
    double v = 10.0 * log10((max_val * max_val) / mse);
    if (v > 99.99) v = 99.99;
    if (v < 0.0) v = 0.0;
    return v;
}

int dijun_bench_compute_psnr_vs_ref(const uint8_t *yuv, size_t yuv_len,
                                    uint32_t stride_bytes, uint32_t slice_height,
                                    enum dijun_bench_pixfmt fmt,
                                    const struct dijun_ref_baseline *ref,
                                    uint32_t frame_index,
                                    struct dijun_psnr_result *out)
{
    if (!yuv || !ref || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    const struct dijun_ref_frame_sample *sf = dijun_bench_find_ref_sample(ref, frame_index);
    if (!sf || !sf->y_data) return -ENOENT;

    uint32_t w = ref->width;
    uint32_t h = ref->height;
    int is_10 = (ref->bit_depth == 10u && fmt == DIJUN_BENCH_FMT_P010) ? 1 : 0;
    uint32_t bpp = (fmt == DIJUN_BENCH_FMT_P010) ? 2u : 1u;
    if (stride_bytes < w * bpp) stride_bytes = w * bpp;
    if (slice_height < h) slice_height = h;

    size_t y_req = (size_t)(h - 1u) * stride_bytes + (size_t)w * bpp;
    if (yuv_len < y_req) return -EINVAL;

    double sse_y = 0.0;
    size_t ny = 0u;
    uint32_t sx = ref->step_x;
    uint32_t sy = ref->step_y;
    uint32_t gw = ref->grid_w;
    uint32_t gh = ref->grid_h;

    if (ref->bit_depth == 8u && fmt == DIJUN_BENCH_FMT_NV12) {
        for (uint32_t r = 0u; r < gh; r++) {
            uint32_t y = r * sy;
            if (y >= h) break;
            const uint8_t *row = yuv + (size_t)y * stride_bytes;
            const uint8_t *rrow = sf->y_data + (size_t)r * gw;
            for (uint32_t c = 0u; c < gw; c++) {
                uint32_t x = c * sx;
                if (x >= w) break;
                double d = (double)row[x] - (double)rrow[c];
                sse_y += d * d;
                ny++;
            }
        }
    } else if (is_10) {
        uint32_t su16 = stride_bytes / 2u;
        const uint16_t *y16 = (const uint16_t *)(const void *)yuv;
        const uint16_t *ry16 = (const uint16_t *)(const void *)sf->y_data;
        for (uint32_t r = 0u; r < gh; r++) {
            uint32_t y = r * sy;
            if (y >= h) break;
            const uint16_t *row = y16 + (size_t)y * su16;
            const uint16_t *rrow = ry16 + (size_t)r * gw;
            for (uint32_t c = 0u; c < gw; c++) {
                uint32_t x = c * sx;
                if (x >= w) break;
                double dv = (double)((row[x] >> 6) & 0x3FFu);
                double rv = (double)(rrow[c] & 0x3FFu);
                double d = dv - rv;
                sse_y += d * d;
                ny++;
            }
        }
    } else if (ref->bit_depth == 10u && fmt == DIJUN_BENCH_FMT_NV12) {
        /* 10-bit reference compared against 8-bit downconverted output */
        const uint16_t *ry16 = (const uint16_t *)(const void *)sf->y_data;
        for (uint32_t r = 0u; r < gh; r++) {
            uint32_t y = r * sy;
            if (y >= h) break;
            const uint8_t *row = yuv + (size_t)y * stride_bytes;
            const uint16_t *rrow = ry16 + (size_t)r * gw;
            for (uint32_t c = 0u; c < gw; c++) {
                uint32_t x = c * sx;
                if (x >= w) break;
                double dv = (double)row[x];
                double rv = (double)((rrow[c] & 0x3FFu) >> 2);
                double d = dv - rv;
                sse_y += d * d;
                ny++;
            }
        }
    } else {
        return -EINVAL;
    }

    if (ny == 0u) return -EINVAL;

    double sse_uv = 0.0;
    size_t nuv = 0u;
    size_t uv_off = (size_t)stride_bytes * slice_height;
    size_t uv_req = uv_off + (size_t)(h / 2u - 1u) * stride_bytes + (size_t)w * bpp;
    if (sf->uv_data && yuv_len >= uv_req) {
        uint32_t uvw = w / 2u;
        uint32_t uvh = h / 2u;
        uint32_t usx = sx / 2u;
        uint32_t usy = sy / 2u;
        uint32_t ugw = (uvw + usx - 1u) / usx;
        uint32_t ugh = (uvh + usy - 1u) / usy;
        if (ref->bit_depth == 8u && fmt == DIJUN_BENCH_FMT_NV12) {
            const uint8_t *uv = yuv + uv_off;
            for (uint32_t r = 0u; r < ugh; r++) {
                uint32_t cy = r * usy;
                if (cy >= uvh) break;
                const uint8_t *row = uv + (size_t)cy * stride_bytes;
                const uint8_t *rrow = sf->uv_data + (size_t)r * ugw * 2u;
                for (uint32_t c = 0u; c < ugw; c++) {
                    uint32_t cx = c * usx;
                    if (cx >= uvw) break;
                    double du = (double)row[cx * 2u] - (double)rrow[c * 2u];
                    double dv = (double)row[cx * 2u + 1u] - (double)rrow[c * 2u + 1u];
                    sse_uv += du * du + dv * dv;
                    nuv += 2u;
                }
            }
        } else if (is_10) {
            uint32_t su16 = stride_bytes / 2u;
            const uint16_t *uv16 = (const uint16_t *)(const void *)(yuv + uv_off);
            const uint16_t *ruv16 = (const uint16_t *)(const void *)sf->uv_data;
            for (uint32_t r = 0u; r < ugh; r++) {
                uint32_t cy = r * usy;
                if (cy >= uvh) break;
                const uint16_t *row = uv16 + (size_t)cy * su16;
                const uint16_t *rrow = ruv16 + (size_t)r * ugw * 2u;
                for (uint32_t c = 0u; c < ugw; c++) {
                    uint32_t cx = c * usx;
                    if (cx >= uvw) break;
                    double du = (double)((row[cx * 2u] >> 6) & 0x3FFu) - (double)(rrow[c * 2u] & 0x3FFu);
                    double dv = (double)((row[cx * 2u + 1u] >> 6) & 0x3FFu) - (double)(rrow[c * 2u + 1u] & 0x3FFu);
                    sse_uv += du * du + dv * dv;
                    nuv += 2u;
                }
            }
        }
    }

    double max_val = is_10 ? 1023.0 : 255.0;
    out->mse_y = sse_y / (double)ny;
    out->mse_uv = (nuv > 0u) ? (sse_uv / (double)nuv) : 0.0;
    double mse_all = (sse_y + sse_uv) / (double)(ny + nuv);
    out->psnr_y_db = mse_to_psnr(out->mse_y, max_val);
    out->psnr_uv_db = (nuv > 0u) ? mse_to_psnr(out->mse_uv, max_val) : out->psnr_y_db;
    out->psnr_yuv_db = mse_to_psnr(mse_all, max_val);
    out->compared = 1;
    return 0;
}

int dijun_bench_compute_psnr_frames(const uint8_t *ref_yuv, size_t ref_len,
                                    uint32_t ref_stride, uint32_t ref_slice_h,
                                    const uint8_t *dec_yuv, size_t dec_len,
                                    uint32_t dec_stride, uint32_t dec_slice_h,
                                    uint32_t w, uint32_t h,
                                    enum dijun_bench_pixfmt fmt,
                                    uint32_t step,
                                    struct dijun_psnr_result *out)
{
    if (!ref_yuv || !dec_yuv || !out || w < 2u || h < 2u) return -EINVAL;
    memset(out, 0, sizeof(*out));

    uint32_t bpp = (fmt == DIJUN_BENCH_FMT_P010) ? 2u : 1u;
    if (ref_stride < w * bpp) ref_stride = w * bpp;
    if (dec_stride < w * bpp) dec_stride = w * bpp;
    if (ref_slice_h < h) ref_slice_h = h;
    if (dec_slice_h < h) dec_slice_h = h;
    if (step < 2u) step = 2u;
    step &= ~1u;

    size_t ref_y_req = (size_t)(h - 1u) * ref_stride + (size_t)w * bpp;
    size_t dec_y_req = (size_t)(h - 1u) * dec_stride + (size_t)w * bpp;
    if (ref_len < ref_y_req || dec_len < dec_y_req) return -EINVAL;

    double sse_y = 0.0, sse_uv = 0.0;
    size_t ny = 0u, nuv = 0u;

    if (fmt == DIJUN_BENCH_FMT_NV12) {
        for (uint32_t y = 0u; y < h; y += step) {
            const uint8_t *rr = ref_yuv + (size_t)y * ref_stride;
            const uint8_t *dr = dec_yuv + (size_t)y * dec_stride;
            for (uint32_t x = 0u; x < w; x += step) {
                double d = (double)dr[x] - (double)rr[x];
                sse_y += d * d;
                ny++;
            }
        }
        size_t r_uv_off = (size_t)ref_stride * ref_slice_h;
        size_t d_uv_off = (size_t)dec_stride * dec_slice_h;
        size_t r_uv_req = r_uv_off + (size_t)(h / 2u - 1u) * ref_stride + (size_t)w;
        size_t d_uv_req = d_uv_off + (size_t)(h / 2u - 1u) * dec_stride + (size_t)w;
        if (ref_len >= r_uv_req && dec_len >= d_uv_req) {
            for (uint32_t y = 0u; y < h / 2u; y += step / 2u) {
                const uint8_t *rr = ref_yuv + r_uv_off + (size_t)y * ref_stride;
                const uint8_t *dr = dec_yuv + d_uv_off + (size_t)y * dec_stride;
                for (uint32_t x = 0u; x + 1u < w; x += step) {
                    double du = (double)dr[x] - (double)rr[x];
                    double dv = (double)dr[x + 1u] - (double)rr[x + 1u];
                    sse_uv += du * du + dv * dv;
                    nuv += 2u;
                }
            }
        }
    } else {
        uint32_t rs16 = ref_stride / 2u;
        uint32_t ds16 = dec_stride / 2u;
        const uint16_t *ry = (const uint16_t *)(const void *)ref_yuv;
        const uint16_t *dy = (const uint16_t *)(const void *)dec_yuv;
        for (uint32_t y = 0u; y < h; y += step) {
            const uint16_t *rr = ry + (size_t)y * rs16;
            const uint16_t *dr = dy + (size_t)y * ds16;
            for (uint32_t x = 0u; x < w; x += step) {
                double d = (double)((dr[x] >> 6) & 0x3FFu) - (double)((rr[x] >> 6) & 0x3FFu);
                sse_y += d * d;
                ny++;
            }
        }
        size_t r_uv_off = (size_t)ref_stride * ref_slice_h;
        size_t d_uv_off = (size_t)dec_stride * dec_slice_h;
        size_t r_uv_req = r_uv_off + (size_t)(h / 2u - 1u) * ref_stride + (size_t)w * 2u;
        size_t d_uv_req = d_uv_off + (size_t)(h / 2u - 1u) * dec_stride + (size_t)w * 2u;
        if (ref_len >= r_uv_req && dec_len >= d_uv_req) {
            const uint16_t *ruv = (const uint16_t *)(const void *)(ref_yuv + r_uv_off);
            const uint16_t *duv = (const uint16_t *)(const void *)(dec_yuv + d_uv_off);
            for (uint32_t y = 0u; y < h / 2u; y += step / 2u) {
                const uint16_t *rr = ruv + (size_t)y * rs16;
                const uint16_t *dr = duv + (size_t)y * ds16;
                for (uint32_t x = 0u; x + 1u < w; x += step) {
                    double du = (double)((dr[x] >> 6) & 0x3FFu) - (double)((rr[x] >> 6) & 0x3FFu);
                    double dv = (double)((dr[x + 1u] >> 6) & 0x3FFu) - (double)((rr[x + 1u] >> 6) & 0x3FFu);
                    sse_uv += du * du + dv * dv;
                    nuv += 2u;
                }
            }
        }
    }

    if (ny == 0u) return -EINVAL;
    double max_val = (fmt == DIJUN_BENCH_FMT_P010) ? 1023.0 : 255.0;
    out->mse_y = sse_y / (double)ny;
    out->mse_uv = (nuv > 0u) ? (sse_uv / (double)nuv) : 0.0;
    out->psnr_y_db = mse_to_psnr(out->mse_y, max_val);
    out->psnr_uv_db = (nuv > 0u) ? mse_to_psnr(out->mse_uv, max_val) : out->psnr_y_db;
    out->psnr_yuv_db = mse_to_psnr((sse_y + sse_uv) / (double)(ny + nuv), max_val);
    out->compared = 1;
    return 0;
}

/* ---- Independent HEVC/H.264 SPS VUI & NAL 39 CUVA HDR Vivid SEI Auditor ---- */

struct bench_br {
    const uint8_t *data;
    size_t         len;
    size_t         bitpos;
    int            overflow;
};

static uint32_t br_bit(struct bench_br *br)
{
    if (br->bitpos >= br->len * 8u) {
        br->overflow = 1;
        return 0u;
    }
    uint32_t v = (br->data[br->bitpos >> 3] >> (7u - (br->bitpos & 7u))) & 1u;
    br->bitpos++;
    return v;
}

static uint32_t br_bits(struct bench_br *br, uint32_t n)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n; i++) {
        v = (v << 1) | br_bit(br);
    }
    return v;
}

static void br_skip(struct bench_br *br, uint32_t n)
{
    if (br->bitpos + n > br->len * 8u) {
        br->bitpos = br->len * 8u;
        br->overflow = 1;
        return;
    }
    br->bitpos += n;
}

static uint32_t br_ue(struct bench_br *br)
{
    uint32_t z = 0u;
    while (!br->overflow && br_bit(br) == 0u) {
        z++;
        if (z > 31u) { br->overflow = 1; return 0u; }
    }
    if (z == 0u) return 0u;
    return ((1u << z) - 1u) + br_bits(br, z);
}

static int32_t br_se(struct bench_br *br)
{
    uint32_t code = br_ue(br);
    return (code & 1u) ? (int32_t)((code + 1u) >> 1) : -(int32_t)(code >> 1);
}

static size_t rbsp_unescape(const uint8_t *src, size_t len, uint8_t *dst, size_t cap)
{
    size_t out = 0u;
    uint32_t zeros = 0u;
    for (size_t i = 0u; i < len && out < cap; i++) {
        uint8_t b = src[i];
        if (zeros >= 2u && b == 0x03u) {
            zeros = 0u;
            continue;
        }
        dst[out++] = b;
        zeros = (b == 0u) ? (zeros + 1u) : 0u;
    }
    return out;
}

static void parse_vui_color(struct bench_br *br, struct dijun_bs_hdr_audit *out)
{
    out->vui_present = 1;
    if (br_bit(br)) { /* aspect_ratio_info_present_flag */
        uint32_t idc = br_bits(br, 8u);
        if (idc == 255u) br_skip(br, 32u);
    }
    if (br_bit(br)) (void)br_bit(br); /* overscan_info_present_flag */
    if (br_bit(br)) { /* video_signal_type_present_flag */
        br_skip(br, 3u); /* video_format */
        out->video_full_range = (uint8_t)br_bit(br);
        if (br_bit(br)) { /* colour_description_present_flag */
            out->color_primaries          = (uint8_t)br_bits(br, 8u);
            out->transfer_characteristics = (uint8_t)br_bits(br, 8u);
            out->matrix_coeffs            = (uint8_t)br_bits(br, 8u);
        }
    }
}

static void skip_avc_hrd(struct bench_br *br)
{
    uint32_t cpb_cnt = br_ue(br) + 1u;
    if (br->overflow || cpb_cnt > 32u) {
        br->overflow = 1;
        return;
    }
    br_skip(br, 8u); /* bit_rate_scale(4) + cpb_size_scale(4) */
    for (uint32_t i = 0u; i < cpb_cnt && !br->overflow; i++) {
        (void)br_ue(br);
        (void)br_ue(br);
        (void)br_bit(br);
    }
    br_skip(br, 20u);
}

static void parse_avc_vui_full(struct bench_br *br, struct dijun_bs_hdr_audit *out)
{
    parse_vui_color(br, out);
    if (br->overflow) return;
    if (br_bit(br)) { /* chroma_loc_info_present_flag */
        (void)br_ue(br);
        (void)br_ue(br);
    }
    if (br_bit(br)) { /* timing_info_present_flag */
        br_skip(br, 32u); /* num_units_in_tick */
        br_skip(br, 32u); /* time_scale */
        (void)br_bit(br); /* fixed_frame_rate_flag */
    }
    uint32_t nal_hrd = br_bit(br);
    if (nal_hrd) skip_avc_hrd(br);
    uint32_t vcl_hrd = br_bit(br);
    if (vcl_hrd) skip_avc_hrd(br);
    if (nal_hrd || vcl_hrd) (void)br_bit(br); /* low_delay_hrd_flag */
    (void)br_bit(br); /* pic_struct_present_flag */
    if (!br->overflow && br_bit(br)) { /* bitstream_restriction_flag */
        (void)br_bit(br); /* motion_vectors_over_pic_boundaries_flag */
        (void)br_ue(br);  /* max_bytes_per_pic_denom */
        (void)br_ue(br);  /* max_bits_per_mb_denom */
        (void)br_ue(br);  /* log2_max_mv_length_horizontal */
        (void)br_ue(br);  /* log2_max_mv_length_vertical */
        uint32_t reorder = br_ue(br);
        uint32_t dpb = br_ue(br);
        if (!br->overflow) {
            out->bitstream_restriction_flag = 1;
            out->max_num_reorder_frames = reorder;
            out->max_dec_frame_buffering = dpb;
        }
    }
}

static void skip_hevc_scaling_list(struct bench_br *br)
{
    for (uint32_t size_id = 0u; size_id < 4u && !br->overflow; size_id++) {
        uint32_t step = (size_id == 3u) ? 3u : 1u;
        for (uint32_t mid = 0u; mid < 6u && !br->overflow; mid += step) {
            if (!br_bit(br)) {
                (void)br_ue(br);
            } else {
                uint32_t coef = 1u << (4u + (size_id << 1));
                if (coef > 64u) coef = 64u;
                if (size_id > 1u) (void)br_se(br);
                for (uint32_t i = 0u; i < coef && !br->overflow; i++) {
                    (void)br_se(br);
                }
            }
        }
    }
}

static void parse_hevc_sps(const uint8_t *nal, size_t nal_len, struct dijun_bs_hdr_audit *out)
{
    if (nal_len <= 4u) return;
    uint8_t rbsp[1024];
    size_t rlen = rbsp_unescape(nal + 2u, nal_len - 2u, rbsp, sizeof(rbsp));
    if (rlen < 12u) return;

    struct bench_br br = { rbsp, rlen, 0u, 0 };
    (void)br_bits(&br, 4u); /* sps_video_parameter_set_id */
    uint32_t max_sub = br_bits(&br, 3u);
    (void)br_bit(&br); /* sps_temporal_id_nesting_flag */

    /* profile_tier_level(1, max_sub) */
    br_skip(&br, 2u + 1u); /* general_profile_space + general_tier_flag */
    uint32_t hevc_prof = br_bits(&br, 5u);
    br_skip(&br, 32u + 48u);
    uint32_t hevc_lvl = br_bits(&br, 8u);
    uint8_t sub_p[8], sub_l[8];
    memset(sub_p, 0, sizeof(sub_p));
    memset(sub_l, 0, sizeof(sub_l));
    for (uint32_t i = 0u; i < max_sub && i < 8u; i++) {
        sub_p[i] = (uint8_t)br_bit(&br);
        sub_l[i] = (uint8_t)br_bit(&br);
    }
    if (max_sub > 0u) {
        for (uint32_t i = max_sub; i < 8u; i++) br_skip(&br, 2u);
    }
    for (uint32_t i = 0u; i < max_sub && i < 8u; i++) {
        if (sub_p[i]) br_skip(&br, 88u);
        if (sub_l[i]) br_skip(&br, 8u);
    }
    if (br.overflow) return;

    (void)br_ue(&br); /* sps_seq_parameter_set_id */
    uint32_t chroma_idc = br_ue(&br);
    if (chroma_idc == 3u) (void)br_bit(&br);
    uint32_t w = br_ue(&br);
    uint32_t h = br_ue(&br);
    if (br_bit(&br)) { /* conformance_window_flag */
        uint32_t cl = br_ue(&br), cr = br_ue(&br), ct = br_ue(&br), cb = br_ue(&br);
        uint32_t sub_w = (chroma_idc == 1u || chroma_idc == 2u) ? 2u : 1u;
        uint32_t sub_h = (chroma_idc == 1u) ? 2u : 1u;
        if (sub_w * (cl + cr) < w) w -= sub_w * (cl + cr);
        if (sub_h * (ct + cb) < h) h -= sub_h * (ct + cb);
    }
    uint32_t bd_luma = 8u + br_ue(&br);
    (void)br_ue(&br); /* bit_depth_chroma_minus8 */
    uint32_t log2_poc = br_ue(&br) + 4u;
    if (br.overflow) return;

    out->has_sps = 1;
    out->sps_profile_idc = (uint8_t)hevc_prof;
    out->sps_level_idc = (uint8_t)hevc_lvl;
    out->parsed_w = w;
    out->parsed_h = h;
    out->bit_depth = bd_luma;

    uint32_t sub_ord = br_bit(&br);
    for (uint32_t i = sub_ord ? 0u : max_sub; i <= max_sub && !br.overflow; i++) {
        (void)br_ue(&br); (void)br_ue(&br); (void)br_ue(&br);
    }
    (void)br_ue(&br); (void)br_ue(&br); (void)br_ue(&br);
    (void)br_ue(&br); (void)br_ue(&br); (void)br_ue(&br);

    if (br_bit(&br)) { /* scaling_list_enabled_flag */
        if (br_bit(&br)) skip_hevc_scaling_list(&br);
    }
    (void)br_bit(&br); /* amp_enabled_flag */
    (void)br_bit(&br); /* sao_enabled_flag */
    if (br_bit(&br)) { /* pcm_enabled_flag */
        br_skip(&br, 8u);
        (void)br_ue(&br); (void)br_ue(&br);
        (void)br_bit(&br);
    }

    uint32_t num_st = br_ue(&br);
    if (num_st > 64u) return;
    uint32_t rps_cnt[65];
    memset(rps_cnt, 0, sizeof(rps_cnt));
    for (uint32_t idx = 0u; idx < num_st && !br.overflow; idx++) {
        uint32_t inter = (idx != 0u) ? br_bit(&br) : 0u;
        if (inter) {
            (void)br_bit(&br);
            (void)br_ue(&br);
            uint32_t prev = rps_cnt[idx - 1u];
            uint32_t used = 0u;
            for (uint32_t j = 0u; j <= prev && j < 32u; j++) {
                uint32_t u = br_bit(&br);
                uint32_t d = (!u) ? br_bit(&br) : 1u;
                if (u || d) used++;
            }
            rps_cnt[idx] = used;
        } else {
            uint32_t neg = br_ue(&br);
            uint32_t pos = br_ue(&br);
            if (neg + pos > 32u) return;
            for (uint32_t j = 0u; j < neg; j++) { (void)br_ue(&br); (void)br_bit(&br); }
            for (uint32_t j = 0u; j < pos; j++) { (void)br_ue(&br); (void)br_bit(&br); }
            rps_cnt[idx] = neg + pos;
        }
    }
    if (br_bit(&br)) { /* long_term_ref_pics_present_flag */
        uint32_t nlt = br_ue(&br);
        if (nlt > 32u) return;
        for (uint32_t i = 0u; i < nlt; i++) br_skip(&br, log2_poc + 1u);
    }
    (void)br_bit(&br); /* sps_temporal_mvp_enabled_flag */
    (void)br_bit(&br); /* strong_intra_smoothing_enabled_flag */
    if (!br.overflow && br_bit(&br)) { /* vui_parameters_present_flag */
        parse_vui_color(&br, out);
    }
}

static void skip_avc_scaling(struct bench_br *br, uint32_t sz)
{
    int32_t last = 8, next = 8;
    for (uint32_t j = 0u; j < sz && !br->overflow; j++) {
        if (next != 0) {
            int32_t d = br_se(br);
            next = (last + d + 256) % 256;
        }
        last = (next == 0) ? last : next;
    }
}

static void parse_avc_sps(const uint8_t *nal, size_t nal_len, struct dijun_bs_hdr_audit *out)
{
    if (nal_len <= 4u) return;
    uint8_t rbsp[512];
    size_t rlen = rbsp_unescape(nal + 1u, nal_len - 1u, rbsp, sizeof(rbsp));
    if (rlen < 4u) return;

    struct bench_br br = { rbsp, rlen, 0u, 0 };
    uint32_t profile_idc = br_bits(&br, 8u);
    br_skip(&br, 8u); /* constraint_set_flags + reserved_zero_2bits */
    uint32_t level_idc = br_bits(&br, 8u);
    (void)br_ue(&br);

    uint32_t chroma_idc = 1u;
    uint32_t bd = 8u;
    if (profile_idc == 100u || profile_idc == 110u || profile_idc == 122u ||
        profile_idc == 244u || profile_idc == 44u  || profile_idc == 83u  ||
        profile_idc == 86u  || profile_idc == 118u || profile_idc == 128u ||
        profile_idc == 138u || profile_idc == 139u) {
        chroma_idc = br_ue(&br);
        if (chroma_idc == 3u) (void)br_bit(&br);
        bd = 8u + br_ue(&br);
        (void)br_ue(&br);
        (void)br_bit(&br);
        if (br_bit(&br)) {
            uint32_t cnt = (chroma_idc != 3u) ? 8u : 12u;
            for (uint32_t i = 0u; i < cnt; i++) {
                if (br_bit(&br)) skip_avc_scaling(&br, (i < 6u) ? 16u : 64u);
            }
        }
    }
    if (br.overflow) return;
    (void)br_ue(&br);
    uint32_t poc_type = br_ue(&br);
    if (poc_type == 0u) {
        (void)br_ue(&br);
    } else if (poc_type == 1u) {
        (void)br_bit(&br); (void)br_se(&br); (void)br_se(&br);
        uint32_t nref = br_ue(&br);
        if (nref > 255u) return;
        for (uint32_t i = 0u; i < nref; i++) (void)br_se(&br);
    }
    uint32_t max_ref = br_ue(&br);
    (void)br_bit(&br);
    uint32_t w = (br_ue(&br) + 1u) * 16u;
    uint32_t h_mbs = br_ue(&br) + 1u;
    uint32_t fmo = br_bit(&br);
    if (!fmo) (void)br_bit(&br);
    (void)br_bit(&br);
    uint32_t h = h_mbs * 16u * (fmo ? 1u : 2u);
    if (br_bit(&br)) {
        uint32_t cl = br_ue(&br), cr = br_ue(&br), ct = br_ue(&br), cb = br_ue(&br);
        uint32_t ux = (chroma_idc == 1u || chroma_idc == 2u) ? 2u : 1u;
        uint32_t uy = ((chroma_idc == 1u) ? 2u : 1u) * (fmo ? 1u : 2u);
        if (ux * (cl + cr) < w) w -= ux * (cl + cr);
        if (uy * (ct + cb) < h) h -= uy * (ct + cb);
    }
    if (br.overflow) return;
    out->has_sps = 1;
    out->sps_profile_idc = (uint8_t)profile_idc;
    out->sps_level_idc = (uint8_t)level_idc;
    out->sps_max_num_ref_frames = max_ref;
    out->parsed_w = w;
    out->parsed_h = h;
    out->bit_depth = bd;
    if (br_bit(&br)) parse_avc_vui_full(&br, out);
}

static void parse_sei_nal(const uint8_t *nal, size_t nal_len, size_t hdr_bytes,
                          struct dijun_bs_hdr_audit *out)
{
    if (nal_len <= hdr_bytes + 1u) return;
    uint8_t rbsp[1024];
    size_t rlen = rbsp_unescape(nal + hdr_bytes, nal_len - hdr_bytes, rbsp, sizeof(rbsp));
    size_t pos = 0u;
    while (pos + 2u <= rlen) {
        if (rbsp[pos] == 0x80u && pos + 1u == rlen) break;
        uint32_t ptype = 0u;
        while (pos < rlen && rbsp[pos] == 0xFFu) { ptype += 255u; pos++; }
        if (pos >= rlen) break;
        ptype += rbsp[pos++];

        uint32_t psize = 0u;
        while (pos < rlen && rbsp[pos] == 0xFFu) { psize += 255u; pos++; }
        if (pos >= rlen) break;
        psize += rbsp[pos++];
        if (psize > rlen - pos) break;

        const uint8_t *pl = rbsp + pos;
        if (ptype == 4u && psize >= 5u) {
            /* ITU-T T.35: China 0x26, CUVA 0x0004, HDR Vivid oriented 0x0005 */
            uint16_t provider = ((uint16_t)pl[1] << 8) | pl[2];
            uint16_t oriented = ((uint16_t)pl[3] << 8) | pl[4];
            if (pl[0] == 0x26u && provider == 0x0004u && oriented == 0x0005u) {
                out->has_cuva_hdr_vivid_sei = 1;
                uint32_t cpy = (psize <= sizeof(out->cuva_payload))
                                   ? psize
                                   : (uint32_t)sizeof(out->cuva_payload);
                memcpy(out->cuva_payload, pl, cpy);
                out->cuva_payload_len = cpy;
            }
        } else if (ptype == 137u) {
            out->has_hdr10_mdcv_sei = 1;
        } else if (ptype == 144u) {
            out->has_hdr10_cll_sei = 1;
        }
        pos += psize;
    }
}

int dijun_bench_audit_bitstream_hdr(enum dijun_bench_codec codec,
                                    const uint8_t *data, size_t len,
                                    struct dijun_bs_hdr_audit *out)
{
    if (!data || len < 4u || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    int is_hevc = (codec == DIJUN_BENCH_CODEC_HEVC) ? 1 : 0;

    size_t pos = 0u;
    while (pos < len) {
        size_t sc_len = 0u;
        size_t cur = find_next_start_code(data, len, pos, &sc_len);
        if (cur >= len || sc_len == 0u) break;
        size_t body = cur + sc_len;
        if (body >= len) break;
        size_t next_sc_len = 0u;
        size_t next = find_next_start_code(data, len, body, &next_sc_len);
        size_t nlen = next - body;
        size_t min_hdr = is_hevc ? 2u : 1u;

        if (nlen >= min_hdr && (data[body] & 0x80u) == 0u) {
            if (is_hevc) {
                uint8_t nut = (data[body] >> 1) & 0x3Fu;
                if (nut == 33u) {
                    out->sps_cnt++;
                    parse_hevc_sps(data + body, nlen, out);
                } else if (nut == 34u) {
                    out->pps_cnt++;
                    out->has_pps = 1;
                } else if (nut >= 16u && nut <= 21u) {
                    out->idr_cnt++;
                    out->has_idr = 1;
                } else if (nut <= 15u) {
                    out->non_idr_vcl_cnt++;
                } else if (nut == 39u) {
                    out->has_nal39_prefix_sei = 1;
                    parse_sei_nal(data + body, nlen, 2u, out);
                }
            } else {
                uint8_t nut = data[body] & 0x1Fu;
                if (nut == 7u) {
                    out->sps_cnt++;
                    parse_avc_sps(data + body, nlen, out);
                } else if (nut == 8u) {
                    out->pps_cnt++;
                    out->has_pps = 1;
                } else if (nut == 5u) {
                    out->idr_cnt++;
                    out->has_idr = 1;
                } else if (nut >= 1u && nut <= 4u) {
                    out->non_idr_vcl_cnt++;
                } else if (nut == 6u) {
                    parse_sei_nal(data + body, nlen, 1u, out);
                }
            }
        }
        pos = next;
    }
    return 0;
}

int dijun_bench_count_annexb_nals(enum dijun_bench_codec codec,
                                  const uint8_t *data, size_t len,
                                  uint32_t *out_sps, uint32_t *out_idr,
                                  uint32_t *out_non_idr_vcl)
{
    if (out_sps) *out_sps = 0u;
    if (out_idr) *out_idr = 0u;
    if (out_non_idr_vcl) *out_non_idr_vcl = 0u;
    if (!data || len < 4u) return -EINVAL;
    if (codec != DIJUN_BENCH_CODEC_AVC && codec != DIJUN_BENCH_CODEC_HEVC) return -EINVAL;
    int is_hevc = (codec == DIJUN_BENCH_CODEC_HEVC) ? 1 : 0;
    size_t min_hdr = is_hevc ? 2u : 1u;
    uint32_t sps = 0u, idr = 0u, non_idr = 0u;
    size_t pos = 0u;
    while (pos < len) {
        size_t sc_len = 0u;
        size_t cur = find_next_start_code(data, len, pos, &sc_len);
        if (cur >= len || sc_len == 0u) break;
        size_t body = cur + sc_len;
        if (body >= len) break;
        size_t next_sc_len = 0u;
        size_t next = find_next_start_code(data, len, body, &next_sc_len);
        size_t nlen = next - body;
        if (nlen >= min_hdr && (data[body] & 0x80u) == 0u) {
            if (is_hevc) {
                uint8_t nut = (data[body] >> 1) & 0x3Fu;
                if (nut == 33u) sps++;
                else if (nut >= 16u && nut <= 21u) idr++;
                else if (nut <= 15u) non_idr++;
            } else {
                uint8_t nut = data[body] & 0x1Fu;
                if (nut == 7u) sps++;
                else if (nut == 5u) idr++;
                else if (nut >= 1u && nut <= 4u) non_idr++;
            }
        }
        pos = next;
    }
    if (out_sps) *out_sps = sps;
    if (out_idr) *out_idr = idr;
    if (out_non_idr_vcl) *out_non_idr_vcl = non_idr;
    return 0;
}

/* ---- /proc/interrupts & Bridge Diag Telemetry ---- */

static int str_contains_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0u;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

int dijun_bench_parse_vpu_irqs_text(const char *text, uint64_t *out_total,
                                    uint32_t *out_matched_lines)
{
    if (!text || !out_total) return -EINVAL;
    uint64_t total = 0ULL;
    uint32_t matched = 0u;

    const char *p = text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t l = eol ? (size_t)(eol - p) : strlen(p);
        if (l > 0u && l < 1024u) {
            char line[1024];
            memcpy(line, p, l);
            line[l] = '\0';

            const char *colon = strchr(line, ':');
            if (colon) {
                /* Check if IRQ label mentions XRING O1 VPU/VDEC/VENC/VCMD/Hantro */
                int is_vpu = str_contains_ci(colon + 1, "vdec") ||
                             str_contains_ci(colon + 1, "venc") ||
                             str_contains_ci(colon + 1, "vpu") ||
                             str_contains_ci(colon + 1, "vcmd") ||
                             str_contains_ci(colon + 1, "hantro") ||
                             str_contains_ci(colon + 1, "vc8000");
                if (is_vpu) {
                    matched++;
                    const char *q = colon + 1;
                    while (*q) {
                        while (*q == ' ' || *q == '\t') q++;
                        if (!isdigit((unsigned char)*q)) break;
                        char *ep = NULL;
                        unsigned long long v = strtoull(q, &ep, 10);
                        if (ep == q || (*ep != ' ' && *ep != '\t' && *ep != '\0')) break;
                        total += (uint64_t)v;
                        q = ep;
                    }
                }
            }
        }
        p = eol ? (eol + 1) : (p + l);
    }

    *out_total = total;
    if (out_matched_lines) *out_matched_lines = matched;
    return 0;
}

int dijun_bench_read_vpu_irqs(uint64_t *out_total, uint32_t *out_matched_lines)
{
    if (!out_total) return -EINVAL;
    *out_total = 0ULL;
    if (out_matched_lines) *out_matched_lines = 0u;

    int fd = open("/proc/interrupts", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    size_t cap = 65536u;
    size_t len = 0u;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    for (;;) {
        if (len + 4096u >= cap) {
            size_t ncap = cap * 2u;
            if (ncap > 2u * 1024u * 1024u) break;
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) break;
            buf = nb;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, cap - len - 1u);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = '\0';

    int rc = dijun_bench_parse_vpu_irqs_text(buf, out_total, out_matched_lines);
    free(buf);
    return rc;
}

static int parse_kv_u64(const char *line, const char *key, uint64_t *out)
{
    const char *p = strstr(line, key);
    if (!p) return 0;
    p += strlen(key);
    if (!isdigit((unsigned char)*p)) return 0;
    char *ep = NULL;
    unsigned long long v = strtoull(p, &ep, 10);
    if (ep == p) return 0;
    *out = (uint64_t)v;
    return 1;
}

void dijun_bench_parse_bridge_diag_text(const char *text,
                                        struct dijun_bridge_diag_snapshot *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!text) return;
    out->readable = 1;

    const char *p = text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t l = eol ? (size_t)(eol - p) : strlen(p);
        if (l > 0u && l < 1024u) {
            char line[1024];
            memcpy(line, p, l);
            line[l] = '\0';
            out->lines_scanned++;
            uint64_t tmp = 0ULL;
            if (parse_kv_u64(line, "sw_fallback_frames=", &tmp)) out->sw_fallback_frames = tmp;
            if (parse_kv_u64(line, "zerocopy_dec_frames=", &tmp)) out->zerocopy_dec_frames = tmp;
            if (parse_kv_u64(line, "zerocopy_enc_frames=", &tmp)) out->zerocopy_enc_frames = tmp;
            if (parse_kv_u64(line, "hw_vdec=", &tmp)) out->hw_vdec_usable = (tmp != 0ULL) ? 1 : 0;
            if (parse_kv_u64(line, "hw_venc=", &tmp)) out->hw_venc_usable = (tmp != 0ULL) ? 1 : 0;
        }
        p = eol ? (eol + 1) : (p + l);
    }
}

void dijun_bench_read_bridge_diag(const char *path,
                                  struct dijun_bridge_diag_snapshot *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!path || !path[0]) return;

    uint8_t *raw = NULL;
    size_t len = 0u;
    if (dijun_bench_read_entire_file(path, &raw, &len) != 0) return;

    /* Ensure null-terminated view (cap to last 64 KiB) */
    size_t off = (len > 65536u) ? (len - 65536u) : 0u;
    size_t slen = len - off;
    char *txt = (char *)malloc(slen + 1u);
    if (txt) {
        memcpy(txt, raw + off, slen);
        txt[slen] = '\0';
        dijun_bench_parse_bridge_diag_text(txt, out);
        free(txt);
    }
    free(raw);
}

/* ---- Latency Stats & Five-Fold Anti-Cheat Evaluator ---- */

static int cmp_double_asc(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

void dijun_bench_compute_latency_stats(const double *lat_ms, size_t count,
                                       double *out_p50, double *out_p99,
                                       double *out_avg)
{
    if (out_p50) *out_p50 = 0.0;
    if (out_p99) *out_p99 = 0.0;
    if (out_avg) *out_avg = 0.0;
    if (!lat_ms || count == 0u) return;

    double *cpy = (double *)malloc(count * sizeof(double));
    if (!cpy) return;
    double sum = 0.0;
    for (size_t i = 0u; i < count; i++) {
        cpy[i] = lat_ms[i];
        sum += lat_ms[i];
    }
    qsort(cpy, count, sizeof(double), cmp_double_asc);

    size_t idx50 = (count - 1u) * 50u / 100u;
    size_t idx99 = (count - 1u) * 99u / 100u;
    if (out_p50) *out_p50 = cpy[idx50];
    if (out_p99) *out_p99 = cpy[idx99];
    if (out_avg) *out_avg = sum / (double)count;
    free(cpy);
}

double dijun_bench_hw_fps_floor(uint32_t width, uint32_t height, int is_encoder)
{
    uint64_t px = (uint64_t)width * (uint64_t)height;
    if (width >= 7680u || height >= 4320u || px >= 30000000ULL) {
        return is_encoder ? 24.0 : 30.0;
    }
    if (width >= 3840u || height >= 2160u || px >= 7500000ULL) {
        return 60.0;
    }
    return 120.0;
}

int dijun_bench_name_is_hw_codec(const char *name)
{
    if (!name || !name[0]) return 0;
    /* Reject known OpenHarmony software codec names */
    if (str_contains_ci(name, "ffmpeg") ||
        str_contains_ci(name, ".sw.") ||
        str_contains_ci(name, "soft") ||
        str_contains_ci(name, "OH.Media.Codec.Decoder.Video.AVC") ||
        str_contains_ci(name, "OH.Media.Codec.Decoder.Video.HEVC")) {
        /* Note: OH.Media.Codec.* are FCodec/AV1/VP9 SW codecs unless OMX/xring/hisi/dijun */
        if (!str_contains_ci(name, "OMX.") &&
            !str_contains_ci(name, "xring") &&
            !str_contains_ci(name, "hisi") &&
            !str_contains_ci(name, "dijun")) {
            return 0;
        }
    }
    if (str_contains_ci(name, "OMX.xring.") ||
        str_contains_ci(name, "OMX.hisi.") ||
        str_contains_ci(name, "OMX.dijun.") ||
        str_contains_ci(name, "hw")) {
        return 1;
    }
    return 0;
}

static void append_fail_reason(char *buf, size_t cap, const char *msg)
{
    if (!buf || cap == 0u || !msg || !msg[0]) return;
    size_t cur = strlen(buf);
    if (cur + 2u >= cap) return;
    if (cur > 0u) {
        snprintf(buf + cur, cap - cur, "; %s", msg);
    } else {
        snprintf(buf, cap, "%s", msg);
    }
}

void dijun_bench_evaluate_case(struct dijun_bench_case_result *r, int strict_hw)
{
    if (!r) return;
    if (r->skipped) {
        r->passed = 0;
        return;
    }

    int had_runtime_err = (r->fail_reason[0] != '\0') ? 1 : 0;

    /* F3: Honest split-track boundary exemption is STRICTLY scoped to Layer B
     * non-encoder VP9/AV1 cases that explicitly declare cap_is_hardware==0,
     * mode=="buffer_sw_northbound", and a non-empty upstream_boundary reason.
     * AVC/HEVC and all Layer A cases remain 100% subject to all 5 HW gates. */
    int is_declared_sw_boundary =
        (!r->afbc_hw_surf_mode &&
         r->is_upstream_sw_boundary &&
         strcmp(r->layer, "layer_b") == 0 &&
         !r->is_encoder &&
         strcmp(r->mode, "buffer_sw_northbound") == 0 &&
         (strcmp(r->codec, "vp9") == 0 || strcmp(r->codec, "av1") == 0) &&
         r->cap_is_hardware == 0 &&
         r->upstream_boundary[0] != '\0') ? 1 : 0;

    char tmp[128];
    /* Gate 1: Hardware capability / HW component match */
    r->gate1_hw_cap = 1;
    if (is_declared_sw_boundary) {
        if (!r->component_name[0]) {
            r->gate1_hw_cap = 0;
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), "G1:sw_boundary_missing_comp");
        }
    } else if (strcmp(r->layer, "layer_b") == 0) {
        if (!r->cap_is_hardware || !dijun_bench_name_is_hw_codec(r->component_name)) {
            r->gate1_hw_cap = 0;
            snprintf(tmp, sizeof(tmp), "G1:not_hw_cap(is_hw=%d,comp=%s)",
                     r->cap_is_hardware, r->component_name);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
    } else {
        if (!r->cap_is_hardware) {
            r->gate1_hw_cap = 0;
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), "G1:vpu_hw_unavailable");
        }
    }

    /* Gate 2: VDI/Bridge backend_used == OS4_HW, sw_fallback_frames == 0, zerocopy > 0
     * (and full-frame drain invariant for declared Layer B SW boundary cases) */
    r->gate2_vdi_hw_zc = 1;
    if (strict_hw && r->sw_fallback_frames > 0u) {
        r->gate2_vdi_hw_zc = 0;
        snprintf(tmp, sizeof(tmp), "G2:sw_fallback=%u", r->sw_fallback_frames);
        append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
    }
    if (is_declared_sw_boundary) {
        if (r->in_frames == 0u || r->out_frames != r->in_frames) {
            r->gate2_vdi_hw_zc = 0;
            snprintf(tmp, sizeof(tmp), "G2:sw_northbound_drain=%u/%u", r->out_frames, r->in_frames);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
    }
    if (strcmp(r->layer, "layer_a") == 0) {
        if (r->hw_frames == 0u || (strict_hw && r->hw_frames < r->out_frames)) {
            r->gate2_vdi_hw_zc = 0;
            snprintf(tmp, sizeof(tmp), "G2:hw_frames=%u/%u", r->hw_frames, r->out_frames);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
        if (strcmp(r->mode, "vdi_zc") == 0 && r->zerocopy_frames == 0u) {
            r->gate2_vdi_hw_zc = 0;
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), "G2:zerocopy_frames=0");
        }
    }
    if (r->afbc_hw_surf_mode) {
        if (r->async_err_count > 0u) {
            r->gate2_vdi_hw_zc = 0;
            snprintf(tmp, sizeof(tmp), "G2:async_err=%u(last=0x%08x)",
                     r->async_err_count, (unsigned int)r->last_async_err);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
        if (!dijun_bench_usage_is_pure_hw_afbc(r->surf_req_usage)) {
            r->gate2_vdi_hw_zc = 0;
            snprintf(tmp, sizeof(tmp), "G2:afbc_req_usage_invalid(0x%llx)",
                     (unsigned long long)r->surf_req_usage);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
        if (!r->surf_bh_captured || r->surf_frames_acquired == 0u) {
            r->gate2_vdi_hw_zc = 0;
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), "G2:afbc_no_surf_bh");
        } else if (r->surf_bh_has_cpu_access ||
                   (r->surf_bh_usage & DIJUN_BENCH_USAGE_CPU_ACCESS_MASK) != 0ULL) {
            r->gate2_vdi_hw_zc = 0;
            snprintf(tmp, sizeof(tmp), "G2:afbc_bh_cpu_usage(0x%llx)",
                     (unsigned long long)r->surf_bh_usage);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
    }

    /* Gate 3: /proc/interrupts VPU IRQ delta > 0 (exempted only for declared Layer B SW boundary;
     * for --afbc-hw-surf pure-HW probe, enforce vpu_irq_delta >= expected_frames) */
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before)
                           ? (r->vpu_irq_after - r->vpu_irq_before)
                           : 0ULL;
    r->gate3_irq_delta = 1;
    if (r->afbc_hw_surf_mode) {
        if (r->irq_enforced) {
            uint64_t req_irqs = (r->expected_frames > 0u)
                                    ? (uint64_t)r->expected_frames
                                    : (uint64_t)r->in_frames;
            if (req_irqs == 0ULL) req_irqs = 1ULL;
            if (r->vpu_irq_delta < req_irqs) {
                r->gate3_irq_delta = 0;
                snprintf(tmp, sizeof(tmp), "G3:vpu_irq_delta=%llu<%llu",
                         (unsigned long long)r->vpu_irq_delta,
                         (unsigned long long)req_irqs);
                append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
            }
        }
    } else if (!is_declared_sw_boundary && r->irq_enforced && r->vpu_irq_delta == 0ULL) {
        r->gate3_irq_delta = 0;
        append_fail_reason(r->fail_reason, sizeof(r->fail_reason), "G3:vpu_irq_delta=0");
    }

    /* Gate 4: Pixel variance (anti-zero/gray/green) + PSNR + HDR Vivid metadata
     * (or for --afbc-hw-surf: non-CPU-mapped BufferHandle format/usage/size contract) */
    r->gate4_pixel_psnr = 1;
    if (r->afbc_hw_surf_mode) {
        if (!r->surf_bh_captured || r->surf_bh_size <= 0 || r->surf_bh_format <= 0) {
            r->gate4_pixel_psnr = 0;
            snprintf(tmp, sizeof(tmp), "G4:afbc_bh_invalid(cap=%d,fmt=%d,size=%d)",
                     r->surf_bh_captured, r->surf_bh_format, r->surf_bh_size);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        } else if (r->surf_bh_has_cpu_access ||
                   (r->surf_bh_usage & DIJUN_BENCH_USAGE_CPU_ACCESS_MASK) != 0ULL) {
            r->gate4_pixel_psnr = 0;
            snprintf(tmp, sizeof(tmp), "G4:afbc_bh_has_cpu_access(0x%llx)",
                     (unsigned long long)r->surf_bh_usage);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        } else if (r->bit_depth == 10u &&
                   r->surf_bh_format != 35 && r->surf_bh_format != 36) {
            r->gate4_pixel_psnr = 0;
            snprintf(tmp, sizeof(tmp), "G4:afbc_p010_fmt_mismatch(fmt=%d)",
                     r->surf_bh_format);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        } else if (r->bit_depth == 8u &&
                   r->surf_bh_format != 24 && r->surf_bh_format != 25) {
            r->gate4_pixel_psnr = 0;
            snprintf(tmp, sizeof(tmp), "G4:afbc_nv12_fmt_mismatch(fmt=%d)",
                     r->surf_bh_format);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
    } else {
        if (r->flat_or_green_frames > 0u) {
            r->gate4_pixel_psnr = 0;
            snprintf(tmp, sizeof(tmp), "G4:flat_or_green=%u", r->flat_or_green_frames);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
        if (!r->is_encoder || r->psnr_required) {
            double std_floor = (r->bit_depth == 10u)
                                   ? DIJUN_BENCH_MIN_STD_Y_10BIT
                                   : DIJUN_BENCH_MIN_STD_Y_8BIT;
            if (!r->is_encoder && r->min_std_y > 0.0 && r->min_std_y < std_floor) {
                r->gate4_pixel_psnr = 0;
                snprintf(tmp, sizeof(tmp), "G4:std_y=%.2f<%.1f", r->min_std_y, std_floor);
                append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
            }
        }
        if (r->psnr_required) {
            double floor_db = (r->psnr_floor_db > 0.0)
                                  ? r->psnr_floor_db
                                  : (r->is_encoder ? DIJUN_BENCH_MIN_ENC_PSNR_DB
                                                   : DIJUN_BENCH_MIN_DEC_PSNR_DB);
            if (r->psnr_samples == 0u || r->min_psnr_db < floor_db) {
                r->gate4_pixel_psnr = 0;
                snprintf(tmp, sizeof(tmp), "G4:psnr=%.2fdB<%.1fdB(n=%u)",
                         r->min_psnr_db, floor_db, r->psnr_samples);
                append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
            }
        }
        if (r->hdr_audit_required) {
            const struct dijun_bs_hdr_audit *ha = &r->hdr_audit;
            int vui_ok = ha->vui_present &&
                         ha->color_primaries == 9u &&
                         (ha->transfer_characteristics == 18u || ha->transfer_characteristics == 16u) &&
                         ha->matrix_coeffs == 9u;
            int sei_ok = ha->has_nal39_prefix_sei && ha->has_cuva_hdr_vivid_sei;
            if (!vui_ok || !sei_ok) {
                r->gate4_pixel_psnr = 0;
                snprintf(tmp, sizeof(tmp), "G4:hdr_vivid_fail(vui=%d:%u/%u/%u,nal39=%d,cuva=%d)",
                         ha->vui_present, ha->color_primaries, ha->transfer_characteristics,
                         ha->matrix_coeffs, ha->has_nal39_prefix_sei, ha->has_cuva_hdr_vivid_sei);
                append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
            }
        }
    }

    /* Gate 5: Zero dropped frames (EOS complete drain) + per-case FD hygiene + FPS floor */
    r->dropped_frames = (r->in_frames > r->out_frames) ? (r->in_frames - r->out_frames) : 0u;
    r->gate5_perf_and_drain = 1;
    if (r->afbc_hw_surf_mode) {
        uint32_t exp_f = (r->expected_frames > 0u) ? r->expected_frames : r->in_frames;
        if (r->in_frames == 0u || r->out_frames != r->in_frames ||
            (exp_f > 0u && r->out_frames != exp_f)) {
            r->gate5_perf_and_drain = 0;
            snprintf(tmp, sizeof(tmp), "G5:drain=%u/%u(exp=%u)",
                     r->out_frames, r->in_frames, exp_f);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
        if (r->async_err_count > 0u) {
            r->gate5_perf_and_drain = 0;
            snprintf(tmp, sizeof(tmp), "G5:async_err=%u", r->async_err_count);
            append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
        }
    } else if (r->in_frames == 0u || r->out_frames != r->in_frames) {
        r->gate5_perf_and_drain = 0;
        snprintf(tmp, sizeof(tmp), "G5:drain=%u/%u", r->out_frames, r->in_frames);
        append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
    }
    if (r->fd_checked && r->fd_delta != 0) {
        r->gate5_perf_and_drain = 0;
        snprintf(tmp, sizeof(tmp), "G5:fd_leak_delta=%d", r->fd_delta);
        append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
    }
    if (!is_declared_sw_boundary && r->fps_floor > 0.0 && r->fps < r->fps_floor) {
        r->gate5_perf_and_drain = 0;
        snprintf(tmp, sizeof(tmp), "G5:fps=%.1f<%.1f", r->fps, r->fps_floor);
        append_fail_reason(r->fail_reason, sizeof(r->fail_reason), tmp);
    }

    r->passed = (!had_runtime_err && r->gate1_hw_cap && r->gate2_vdi_hw_zc && r->gate3_irq_delta &&
                 r->gate4_pixel_psnr && r->gate5_perf_and_drain) ? 1 : 0;
}

/* ---- Layer B OH_AVCodec Output Packet Classification (R3-1A / R3-1B) ---- */

enum dijun_oh_out_kind dijun_bench_classify_oh_dec_output(uint32_t flags,
                                                          uint32_t flag_eos,
                                                          int32_t size)
{
    (void)size;
    /* R3-1A: Upstream libvpx/libav1 may leave stale non-zero size on reused buffer
     * when signaling OH_AVCODEC_BUFFER_FLAGS_EOS. Under OHOS contract an EOS
     * decoder callback is always a standalone terminal signal, never a YUV frame. */
    if ((flags & flag_eos) != 0u) {
        return DIJUN_OH_OUT_IGNORE;
    }
    return DIJUN_OH_OUT_FRAME;
}

enum dijun_oh_out_kind dijun_bench_classify_oh_enc_output(uint32_t flags,
                                                          uint32_t flag_eos,
                                                          uint32_t flag_codec_data,
                                                          int32_t size,
                                                          int has_addr,
                                                          int already_have_cfg)
{
    if (!has_addr || size <= 0) {
        return DIJUN_OH_OUT_IGNORE;
    }
    int is_cfg = ((flags & flag_codec_data) != 0u) ? 1 : 0;
    int is_eos = ((flags & flag_eos) != 0u) ? 1 : 0;
    if (is_cfg) {
        return already_have_cfg ? DIJUN_OH_OUT_IGNORE : DIJUN_OH_OUT_CODEC_DATA;
    }
    if (!is_eos) {
        return DIJUN_OH_OUT_FRAME;
    }
    /* R3-1B: Non-empty encoder EOS tail (e.g. 6-10B HEVC/AVC EOS NAL):
     * accumulate bytes only, never increment frame/hw/latency counters. */
    return DIJUN_OH_OUT_EOS_TAIL;
}

/* ---- VDI Zero-Copy Pipeline, MORE_OUTPUT & EOS Drain Helpers (F6-4 / R3-4) ---- */

int dijun_bench_vdi_resp_has_frame(uint32_t out_bytes_written,
                                   uint32_t out_buf_id,
                                   uint32_t out_flags,
                                   int use_ext_pool,
                                   uint32_t flag_need_more_input)
{
    if (out_bytes_written == 0u && (out_flags & flag_need_more_input) != 0u) {
        return 0;
    }
    if (out_bytes_written > 0u) {
        return 1;
    }
    if (use_ext_pool && out_buf_id != 0u && (out_flags & flag_need_more_input) == 0u) {
        return 1;
    }
    return 0;
}

int dijun_bench_drain_pending_outputs(uint32_t initial_out_flags,
                                      int use_ext_pool,
                                      uint32_t flag_more_output,
                                      uint32_t flag_ext_buf_miss,
                                      uint32_t flag_need_more_input,
                                      uint32_t flag_ext_pool_mode,
                                      uint32_t max_iters,
                                      dijun_bench_vdi_drain_fn drain_fn,
                                      dijun_bench_vdi_consume_fn consume_fn,
                                      void *user_data,
                                      uint32_t *out_drained_frames)
{
    if (out_drained_frames) *out_drained_frames = 0u;
    if (!drain_fn) return -EINVAL;

    uint32_t trigger_mask = flag_more_output | flag_ext_buf_miss;
    if ((initial_out_flags & trigger_mask) == 0u) return 0;

    if (max_iters == 0u) max_iters = 32u;
    /* F6-4: Non-EOS intermediate drain sets ONLY flag_ext_pool_mode (when in ext-pool mode)
     * and MUST NEVER set DIJUN_VPU_FLAG_EOS. */
    uint32_t req_flags = use_ext_pool ? flag_ext_pool_mode : 0u;
    uint32_t drained = 0u;

    for (uint32_t iter = 0u; iter < max_iters; iter++) {
        uint32_t out_bytes = 0u;
        uint32_t out_buf_id = 0u;
        uint32_t out_flags = 0u;
        int rc = drain_fn(req_flags, &out_bytes, &out_buf_id, &out_flags, user_data);
        if (rc != 0) {
            if (out_drained_frames) *out_drained_frames = drained;
            return rc;
        }
        int got_frame = dijun_bench_vdi_resp_has_frame(
            out_bytes, out_buf_id, out_flags, use_ext_pool, flag_need_more_input);
        if (!got_frame) break;

        if (consume_fn) consume_fn(user_data);
        drained++;

        if ((out_flags & trigger_mask) == 0u) break;
    }

    if (out_drained_frames) *out_drained_frames = drained;
    return 0;
}

int dijun_bench_drain_eos_outputs(int use_ext_pool,
                                  uint32_t flag_eos,
                                  uint32_t flag_more_output,
                                  uint32_t flag_ext_buf_miss,
                                  uint32_t flag_need_more_input,
                                  uint32_t flag_ext_pool_mode,
                                  uint32_t max_iters,
                                  dijun_bench_vdi_drain_fn drain_fn,
                                  dijun_bench_vdi_consume_fn consume_fn,
                                  void *user_data,
                                  uint32_t *out_drained_frames,
                                  int *out_eos_reached)
{
    if (out_drained_frames) *out_drained_frames = 0u;
    if (out_eos_reached) *out_eos_reached = 0;
    if (!drain_fn) return -EINVAL;

    if (max_iters == 0u) max_iters = 64u;
    uint32_t req_flags = flag_eos | (use_ext_pool ? flag_ext_pool_mode : 0u);
    uint32_t drained = 0u;
    int eos_reached = 0;

    /* R3-4: Continuously drain in-flight / buffered pictures on EOS until the
     * server signals EOS with NO MORE_OUTPUT remaining. */
    for (uint32_t iter = 0u; iter < max_iters; iter++) {
        uint32_t out_bytes = 0u;
        uint32_t out_buf_id = 0u;
        uint32_t out_flags = 0u;
        int rc = drain_fn(req_flags, &out_bytes, &out_buf_id, &out_flags, user_data);
        if (rc != 0) {
            if (out_drained_frames) *out_drained_frames = drained;
            if (out_eos_reached) *out_eos_reached = eos_reached;
            return rc;
        }
        int got_frame = dijun_bench_vdi_resp_has_frame(
            out_bytes, out_buf_id, out_flags, use_ext_pool, flag_need_more_input);
        if (got_frame) {
            if (consume_fn) consume_fn(user_data);
            drained++;
        }
        if ((out_flags & flag_eos) != 0u && (out_flags & flag_more_output) == 0u) {
            eos_reached = 1;
            break;
        }
        if (!got_frame && (out_flags & (flag_more_output | flag_ext_buf_miss)) == 0u) {
            break;
        }
    }

    if (out_drained_frames) *out_drained_frames = drained;
    if (out_eos_reached) *out_eos_reached = eos_reached;
    return 0;
}

/* ---- Terminal Summary Table ---- */

void dijun_bench_print_table(const struct dijun_bench_report *rep)
{
    if (!rep) return;
    printf("\n=====================================================================================================================================\n");
    printf(" DIJUN VPU ON-DEVICE DUAL-LAYER BENCHMARK REPORT (%s) | strict_hw=%d | VPU_IRQ_DELTA=%llu | FD_DELTA=%d | LB_FD_DELTA=%d\n",
           rep->suite_version, rep->strict_hw,
           (unsigned long long)((rep->total_vpu_irq_after >= rep->total_vpu_irq_before)
                                    ? (rep->total_vpu_irq_after - rep->total_vpu_irq_before)
                                    : 0ULL),
           rep->fd_delta, rep->lb_fd_delta);
    printf("=====================================================================================================================================\n");
    printf("%-28s %-7s %-20s %-10s %-6s %-7s %-8s %-7s %-7s %-7s %-7s %-6s %-6s\n",
           "CASE_ID", "LAYER", "MODE", "RES", "IN/OUT", "FPS", "FLOOR", "1STms", "P50ms", "P99ms", "PSNR", "ZC/SW", "STATUS");
    printf("-------------------------------------------------------------------------------------------------------------------------------------\n");
    for (uint32_t i = 0u; i < rep->case_count; i++) {
        const struct dijun_bench_case_result *r = &rep->cases[i];
        char res_s[24], io_s[24], psnr_s[16], zc_s[16];
        snprintf(res_s, sizeof(res_s), "%ux%u", r->width, r->height);
        snprintf(io_s, sizeof(io_s), "%u/%u", r->in_frames, r->out_frames);
        if (r->afbc_hw_surf_mode) snprintf(psnr_s, sizeof(psnr_s), "afbc");
        else if (r->psnr_samples > 0u) snprintf(psnr_s, sizeof(psnr_s), "%.1fdB", r->min_psnr_db);
        else snprintf(psnr_s, sizeof(psnr_s), "n/a");
        snprintf(zc_s, sizeof(zc_s), "%u/%u", r->zerocopy_frames, r->sw_fallback_frames);

        printf("%-28s %-7s %-20s %-10s %-6s %-7.1f %-8.1f %-7.2f %-7.2f %-7.2f %-7s %-6s %s\n",
               r->case_id, r->layer, r->mode, res_s, io_s, r->fps, r->fps_floor,
               r->first_frame_ms, r->p50_ms, r->p99_ms, psnr_s, zc_s,
               r->skipped ? "SKIP" : (r->passed ? "PASS" : "FAIL"));
        if (r->afbc_hw_surf_mode) {
            printf("    -> AFBC_HW_SURF: bh_cap=%d acq=%u/%u afbc_frames=%u fmt=%d usage=0x%llx size=%d (%dx%d stride=%d) mod=0x%016llx hdr=%uB cpu_access=%d async_err=%u irq=%llu\n",
                   r->surf_bh_captured, r->surf_frames_acquired, r->expected_frames,
                   r->surf_afbc_frames, r->surf_bh_format,
                   (unsigned long long)r->surf_bh_usage, r->surf_bh_size,
                   r->surf_bh_width, r->surf_bh_height, r->surf_bh_stride,
                   (unsigned long long)r->surf_bh_modifier, r->surf_bh_afbc_hdr_bytes,
                   r->surf_bh_has_cpu_access, r->async_err_count,
                   (unsigned long long)r->vpu_irq_delta);
        }
        if (r->upstream_boundary[0]) {
            printf("    -> UPSTREAM_BOUNDARY: %s (cap_is_hardware=%d, comp=%s)\n",
                   r->upstream_boundary, r->cap_is_hardware, r->component_name);
        }
        if (!r->passed && r->fail_reason[0]) {
            printf("    -> REASON: %s\n", r->fail_reason);
        }
    }
    if (rep->concurrent.executed) {
        printf("-------------------------------------------------------------------------------------------------------------------------------------\n");
        printf("CONCURRENT (%u VDEC + %u VENC): agg_fps=%.1f wall=%.1fms fd_delta=%d (%d->%d) irq_delta=%llu => %s\n",
               rep->concurrent.vdec_workers, rep->concurrent.venc_workers,
               rep->concurrent.aggregate_fps, rep->concurrent.wall_ms,
               rep->concurrent.fd_delta, rep->concurrent.fd_before, rep->concurrent.fd_after,
               (unsigned long long)rep->concurrent.vpu_irq_delta,
               rep->concurrent.passed ? "PASS" : "FAIL");
        if (!rep->concurrent.passed && rep->concurrent.fail_reason[0]) {
            printf("    -> CONCURRENT REASON: %s\n", rep->concurrent.fail_reason);
        }
    }
    printf("=====================================================================================================================================\n");
    printf("SUMMARY: passed=%u failed=%u skipped=%u overall=%s\n",
           rep->total_passed, rep->total_failed, rep->total_skipped,
           rep->overall_pass ? "PASS" : "FAIL");
    printf("=====================================================================================================================================\n");
}

/* ---- Structured JSON Report Writer ---- */

static void json_write_escaped(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"')       fputs("\\\"", fp);
            else if (c == '\\') fputs("\\\\", fp);
            else if (c == '\b') fputs("\\b", fp);
            else if (c == '\f') fputs("\\f", fp);
            else if (c == '\n') fputs("\\n", fp);
            else if (c == '\r') fputs("\\r", fp);
            else if (c == '\t') fputs("\\t", fp);
            else if (c < 0x20u) fprintf(fp, "\\u%04x", (unsigned)c);
            else                fputc((int)c, fp);
        }
    }
    fputc('"', fp);
}

int dijun_bench_write_json_report(const char *path, const struct dijun_bench_report *rep)
{
    if (!path || !rep) return -EINVAL;
    FILE *fp = fopen(path, "w");
    if (!fp) return -errno;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"suite_version\": "); json_write_escaped(fp, rep->suite_version); fprintf(fp, ",\n");
    fprintf(fp, "  \"streams_dir\": "); json_write_escaped(fp, rep->streams_dir); fprintf(fp, ",\n");
    fprintf(fp, "  \"strict_hw\": %s,\n", rep->strict_hw ? "true" : "false");
    fprintf(fp, "  \"afbc_hw_surf_mode\": %s,\n", rep->afbc_hw_surf_mode ? "true" : "false");
    fprintf(fp, "  \"overall_pass\": %s,\n", rep->overall_pass ? "true" : "false");
    fprintf(fp, "  \"summary\": {\n");
    fprintf(fp, "    \"passed\": %u,\n", rep->total_passed);
    fprintf(fp, "    \"failed\": %u,\n", rep->total_failed);
    fprintf(fp, "    \"skipped\": %u,\n", rep->total_skipped);
    fprintf(fp, "    \"fd_start\": %d,\n", rep->fd_start);
    fprintf(fp, "    \"fd_end\": %d,\n", rep->fd_end);
    fprintf(fp, "    \"fd_delta\": %d,\n", rep->fd_delta);
    fprintf(fp, "    \"lb_fd_base\": %d,\n", rep->lb_fd_base);
    fprintf(fp, "    \"lb_fd_after\": %d,\n", rep->lb_fd_after);
    fprintf(fp, "    \"lb_fd_delta\": %d,\n", rep->lb_fd_delta);
    fprintf(fp, "    \"lb_warmup_fds\": %d,\n", rep->lb_warmup_fds);
    fprintf(fp, "    \"vpu_irq_lines_found\": %u,\n", rep->vpu_irq_lines_found);
    fprintf(fp, "    \"vpu_irq_before\": %llu,\n", (unsigned long long)rep->total_vpu_irq_before);
    fprintf(fp, "    \"vpu_irq_after\": %llu,\n", (unsigned long long)rep->total_vpu_irq_after);
    fprintf(fp, "    \"vpu_irq_delta\": %llu\n",
            (unsigned long long)((rep->total_vpu_irq_after >= rep->total_vpu_irq_before)
                                     ? (rep->total_vpu_irq_after - rep->total_vpu_irq_before)
                                     : 0ULL));
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"vpu_bridge_caps\": {\n");
    fprintf(fp, "    \"probe_ok\": %s,\n", rep->vpu_probe_ok ? "true" : "false");
    fprintf(fp, "    \"os4_vpusdk_ready\": %u,\n", rep->os4_vpusdk_ready);
    fprintf(fp, "    \"dec_caps_mask\": \"0x%x\",\n", rep->dec_caps_mask);
    fprintf(fp, "    \"enc_caps_mask\": \"0x%x\",\n", rep->enc_caps_mask);
    fprintf(fp, "    \"dec_max_width\": %u,\n", rep->dec_max_width);
    fprintf(fp, "    \"dec_max_height\": %u,\n", rep->dec_max_height);
    fprintf(fp, "    \"enc_max_width\": %u,\n", rep->enc_max_width);
    fprintf(fp, "    \"enc_max_height\": %u,\n", rep->enc_max_height);
    fprintf(fp, "    \"max_ext_out_bufs\": %u,\n", rep->max_ext_out_bufs);
    fprintf(fp, "    \"backend_desc\": "); json_write_escaped(fp, rep->backend_desc); fprintf(fp, ",\n");
    fprintf(fp, "    \"diag_sw_fallback_delta\": %llu,\n",
            (unsigned long long)((rep->diag_after.sw_fallback_frames >= rep->diag_before.sw_fallback_frames)
                                     ? (rep->diag_after.sw_fallback_frames - rep->diag_before.sw_fallback_frames)
                                     : 0ULL));
    fprintf(fp, "    \"diag_zerocopy_dec_delta\": %llu,\n",
            (unsigned long long)((rep->diag_after.zerocopy_dec_frames >= rep->diag_before.zerocopy_dec_frames)
                                     ? (rep->diag_after.zerocopy_dec_frames - rep->diag_before.zerocopy_dec_frames)
                                     : 0ULL));
    fprintf(fp, "    \"diag_zerocopy_enc_delta\": %llu\n",
            (unsigned long long)((rep->diag_after.zerocopy_enc_frames >= rep->diag_before.zerocopy_enc_frames)
                                     ? (rep->diag_after.zerocopy_enc_frames - rep->diag_before.zerocopy_enc_frames)
                                     : 0ULL));
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"omx_components\": [");
    for (uint32_t i = 0u; i < rep->omx_component_count; i++) {
        if (i > 0u) fputs(", ", fp);
        json_write_escaped(fp, rep->omx_components[i]);
    }
    fprintf(fp, "],\n");

    fprintf(fp, "  \"oh_avcodec_capabilities\": [\n");
    for (uint32_t i = 0u; i < rep->oh_cap_count; i++) {
        const struct dijun_oh_cap_entry *c = &rep->oh_caps[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"name\": "); json_write_escaped(fp, c->name); fprintf(fp, ",\n");
        fprintf(fp, "      \"mime\": "); json_write_escaped(fp, c->mime); fprintf(fp, ",\n");
        fprintf(fp, "      \"is_encoder\": %s,\n", c->is_encoder ? "true" : "false");
        fprintf(fp, "      \"is_hardware\": %s,\n", c->is_hardware ? "true" : "false");
        fprintf(fp, "      \"is_secure\": %s,\n", c->is_secure ? "true" : "false");
        fprintf(fp, "      \"max_instances\": %d,\n", c->max_instances);
        fprintf(fp, "      \"width_range\": [%d, %d],\n", c->min_width, c->max_width);
        fprintf(fp, "      \"height_range\": [%d, %d],\n", c->min_height, c->max_height);
        fprintf(fp, "      \"fps_range\": [%d, %d],\n", c->min_fps, c->max_fps);
        fprintf(fp, "      \"bitrate_range\": [%d, %d],\n", c->min_bitrate, c->max_bitrate);
        fprintf(fp, "      \"has_nv12\": %s,\n", c->has_nv12 ? "true" : "false");
        fprintf(fp, "      \"has_p010\": %s,\n", c->has_p010 ? "true" : "false");
        fprintf(fp, "      \"pixel_formats\": [");
        for (uint32_t j = 0u; j < c->pixel_format_count; j++) {
            fprintf(fp, "%s%d", (j > 0u) ? ", " : "", c->pixel_formats[j]);
        }
        fprintf(fp, "],\n");
        fprintf(fp, "      \"native_buffer_formats\": [");
        for (uint32_t j = 0u; j < c->native_format_count; j++) {
            fprintf(fp, "%s%d", (j > 0u) ? ", " : "", c->native_formats[j]);
        }
        fprintf(fp, "]\n");
        fprintf(fp, "    }%s\n", (i + 1u < rep->oh_cap_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"cases\": [\n");
    for (uint32_t i = 0u; i < rep->case_count; i++) {
        const struct dijun_bench_case_result *r = &rep->cases[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"case_id\": "); json_write_escaped(fp, r->case_id); fprintf(fp, ",\n");
        fprintf(fp, "      \"layer\": "); json_write_escaped(fp, r->layer); fprintf(fp, ",\n");
        fprintf(fp, "      \"direction\": "); json_write_escaped(fp, r->direction); fprintf(fp, ",\n");
        fprintf(fp, "      \"mode\": "); json_write_escaped(fp, r->mode); fprintf(fp, ",\n");
        fprintf(fp, "      \"codec\": "); json_write_escaped(fp, r->codec); fprintf(fp, ",\n");
        fprintf(fp, "      \"component_name\": "); json_write_escaped(fp, r->component_name); fprintf(fp, ",\n");
        fprintf(fp, "      \"cap_is_hardware\": %d,\n", r->cap_is_hardware);
        if (r->upstream_boundary[0]) {
            fprintf(fp, "      \"upstream_boundary\": "); json_write_escaped(fp, r->upstream_boundary); fprintf(fp, ",\n");
        }
        fprintf(fp, "      \"fd_delta\": %d,\n", r->fd_delta);
        fprintf(fp, "      \"width\": %u, \"height\": %u, \"bit_depth\": %u, \"target_fps\": %u,\n",
                r->width, r->height, r->bit_depth, r->target_fps);
        fprintf(fp, "      \"in_frames\": %u, \"out_frames\": %u, \"dropped_frames\": %u,\n",
                r->in_frames, r->out_frames, r->dropped_frames);
        fprintf(fp, "      \"hw_frames\": %u, \"sw_fallback_frames\": %u, \"zerocopy_frames\": %u,\n",
                r->hw_frames, r->sw_fallback_frames, r->zerocopy_frames);
        fprintf(fp, "      \"total_out_bytes\": %llu,\n", (unsigned long long)r->total_out_bytes);
        fprintf(fp, "      \"elapsed_ms\": %.3f, \"fps\": %.2f, \"fps_floor\": %.2f,\n",
                r->elapsed_ms, r->fps, r->fps_floor);
        fprintf(fp, "      \"first_frame_ms\": %.3f, \"p50_ms\": %.3f, \"p99_ms\": %.3f,\n",
                r->first_frame_ms, r->p50_ms, r->p99_ms);
        fprintf(fp, "      \"min_std_y\": %.2f, \"min_psnr_db\": %.2f, \"avg_psnr_db\": %.2f, \"psnr_samples\": %u,\n",
                r->min_std_y, r->min_psnr_db, r->avg_psnr_db, r->psnr_samples);
        fprintf(fp, "      \"flat_or_green_frames\": %u, \"vpu_irq_delta\": %llu,\n",
                r->flat_or_green_frames, (unsigned long long)r->vpu_irq_delta);
        fprintf(fp, "      \"async_err_count\": %u, \"last_async_err\": %d,\n",
                r->async_err_count, r->last_async_err);
        if (r->afbc_hw_surf_mode) {
            fprintf(fp, "      \"afbc_hw_surf\": {\"expected_frames\": %u, \"requested_usage\": %llu, \"requested_usage_hex\": \"0x%llx\", \"bh_captured\": %s, \"frames_acquired\": %u, \"afbc_frames\": %u, \"format\": %d, \"usage\": %llu, \"usage_hex\": \"0x%llx\", \"size\": %d, \"width\": %d, \"height\": %d, \"stride\": %d, \"modifier\": \"0x%016llx\", \"afbc_header_bytes\": %u, \"has_cpu_access\": %s, \"is_afbc\": %s},\n",
                    r->expected_frames,
                    (unsigned long long)r->surf_req_usage,
                    (unsigned long long)r->surf_req_usage,
                    r->surf_bh_captured ? "true" : "false",
                    r->surf_frames_acquired,
                    r->surf_afbc_frames,
                    r->surf_bh_format,
                    (unsigned long long)r->surf_bh_usage,
                    (unsigned long long)r->surf_bh_usage,
                    r->surf_bh_size,
                    r->surf_bh_width,
                    r->surf_bh_height,
                    r->surf_bh_stride,
                    (unsigned long long)r->surf_bh_modifier,
                    r->surf_bh_afbc_hdr_bytes,
                    r->surf_bh_has_cpu_access ? "true" : "false",
                    r->surf_bh_is_afbc ? "true" : "false");
        }
        if (r->hdr_audit_required) {
            fprintf(fp, "      \"hdr_vivid_audit\": {\"vui_present\": %s, \"primaries\": %u, \"transfer\": %u, \"matrix\": %u, \"nal39_sei\": %s, \"cuva_sei\": %s, \"cuva_len\": %u},\n",
                    r->hdr_audit.vui_present ? "true" : "false",
                    r->hdr_audit.color_primaries,
                    r->hdr_audit.transfer_characteristics,
                    r->hdr_audit.matrix_coeffs,
                    r->hdr_audit.has_nal39_prefix_sei ? "true" : "false",
                    r->hdr_audit.has_cuva_hdr_vivid_sei ? "true" : "false",
                    r->hdr_audit.cuva_payload_len);
        }
        fprintf(fp, "      \"gates\": {\"g1_hw_cap\": %s, \"g2_vdi_hw_zc\": %s, \"g3_irq_delta\": %s, \"g4_pixel_psnr\": %s, \"g5_perf_drain\": %s},\n",
                r->gate1_hw_cap ? "true" : "false",
                r->gate2_vdi_hw_zc ? "true" : "false",
                r->gate3_irq_delta ? "true" : "false",
                r->gate4_pixel_psnr ? "true" : "false",
                r->gate5_perf_and_drain ? "true" : "false");
        fprintf(fp, "      \"skipped\": %s,\n", r->skipped ? "true" : "false");
        fprintf(fp, "      \"passed\": %s,\n", r->passed ? "true" : "false");
        fprintf(fp, "      \"fail_reason\": "); json_write_escaped(fp, r->fail_reason); fprintf(fp, "\n");
        fprintf(fp, "    }%s\n", (i + 1u < rep->case_count) ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"concurrent\": {\n");
    fprintf(fp, "    \"executed\": %s,\n", rep->concurrent.executed ? "true" : "false");
    fprintf(fp, "    \"vdec_workers\": %u,\n", rep->concurrent.vdec_workers);
    fprintf(fp, "    \"venc_workers\": %u,\n", rep->concurrent.venc_workers);
    fprintf(fp, "    \"fd_before\": %d,\n", rep->concurrent.fd_before);
    fprintf(fp, "    \"fd_after\": %d,\n", rep->concurrent.fd_after);
    fprintf(fp, "    \"fd_delta\": %d,\n", rep->concurrent.fd_delta);
    fprintf(fp, "    \"vpu_irq_delta\": %llu,\n", (unsigned long long)rep->concurrent.vpu_irq_delta);
    fprintf(fp, "    \"wall_ms\": %.3f,\n", rep->concurrent.wall_ms);
    fprintf(fp, "    \"aggregate_fps\": %.2f,\n", rep->concurrent.aggregate_fps);
    fprintf(fp, "    \"passed\": %s,\n", rep->concurrent.passed ? "true" : "false");
    fprintf(fp, "    \"fail_reason\": "); json_write_escaped(fp, rep->concurrent.fail_reason); fprintf(fp, ",\n");
    fprintf(fp, "    \"workers\": [\n");
    uint32_t nw = rep->concurrent.vdec_workers + rep->concurrent.venc_workers;
    if (nw > DIJUN_BENCH_MAX_WORKERS) nw = DIJUN_BENCH_MAX_WORKERS;
    for (uint32_t i = 0u; i < nw; i++) {
        const struct dijun_concurrent_worker_stat *w = &rep->concurrent.workers[i];
        fprintf(fp, "      {\"id\": %u, \"role\": ", w->worker_id);
        json_write_escaped(fp, w->role);
        fprintf(fp, ", \"codec\": ");
        json_write_escaped(fp, w->codec);
        fprintf(fp, ", \"res\": \"%ux%u\", \"in_frames\": %u, \"out_frames\": %u, \"hw_frames\": %u, \"sw_fallback\": %u, \"zc_frames\": %u, \"fps\": %.2f, \"min_std_y\": %.2f, \"error_code\": %d, \"passed\": %s}%s\n",
                w->width, w->height, w->in_frames, w->out_frames, w->hw_frames,
                w->sw_fallback_frames, w->zerocopy_frames, w->fps, w->min_std_y,
                w->error_code, w->passed ? "true" : "false",
                (i + 1u < nw) ? "," : "");
    }
    fprintf(fp, "    ]\n");
    fprintf(fp, "  }\n");
    fprintf(fp, "}\n");

    int ferr = ferror(fp);
    fclose(fp);
    return ferr ? -EIO : 0;
}

/* ---- R3.1: Uncached-First DMA-BUF Allocator, Defensive Sync & Surface Enc Warmup ---- */

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_bench_dma_heap_alloc_data) == 24u,
               "dma_heap_allocation_data must be 24B");
_Static_assert(sizeof(struct dijun_bench_dma_buf_sync_arg) == 8u,
               "dma_buf_sync must be 8B");
#endif

static int bench_default_dmabuf_open(const char *path, int flags)
{
    return open(path, flags, 0);
}

static int bench_default_dmabuf_ioctl(int fd, unsigned long req, void *arg)
{
    return ioctl(fd, req, arg);
}

static void bench_fill_default_dmabuf_ops(struct dijun_bench_dmabuf_sys_ops *ops)
{
    ops->open_fn  = bench_default_dmabuf_open;
    ops->ioctl_fn = bench_default_dmabuf_ioctl;
    ops->close_fn = close;
}

int dijun_bench_alloc_dmabuf_with_ops(const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                      uint32_t size, int *out_fd,
                                      uint32_t *out_heap_used)
{
    if (!out_fd || size == 0u || size > (128u * 1024u * 1024u)) {
        if (out_fd) *out_fd = -1;
        if (out_heap_used) *out_heap_used = DIJUN_BENCH_HEAP_NONE;
        return -EINVAL;
    }
    *out_fd = -1;
    if (out_heap_used) *out_heap_used = DIJUN_BENCH_HEAP_NONE;

    struct dijun_bench_dmabuf_sys_ops ops;
    if (ops_in && ops_in->open_fn && ops_in->ioctl_fn && ops_in->close_fn) {
        ops = *ops_in;
    } else {
        bench_fill_default_dmabuf_ops(&ops);
    }

    static const struct {
        const char *path;
        uint32_t    kind;
    } k_heaps[2] = {
        { "/dev/dma_heap/system-uncached", DIJUN_BENCH_HEAP_SYSTEM_UNCACHED },
        { "/dev/dma_heap/system",          DIJUN_BENCH_HEAP_SYSTEM_CACHED   },
    };

    uint32_t aligned = (size + 4095u) & ~4095u;
    int last_err = -ENOENT;

    for (size_t i = 0u; i < 2u; i++) {
        errno = 0;
        int heap_fd = ops.open_fn(k_heaps[i].path, O_RDONLY | O_CLOEXEC);
        if (heap_fd < 0) {
            last_err = (errno > 0) ? -errno : -ENOENT;
            continue;
        }
        struct dijun_bench_dma_heap_alloc_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len        = (uint64_t)aligned;
        alloc.fd_flags   = (uint32_t)(O_RDWR | O_CLOEXEC);
        alloc.heap_flags = 0ULL;
        errno = 0;
        if (ops.ioctl_fn(heap_fd, DIJUN_BENCH_DMA_HEAP_IOCTL_ALLOC, &alloc) == 0 &&
            (int32_t)alloc.fd >= 0) {
            (void)ops.close_fn(heap_fd);
            *out_fd = (int)(int32_t)alloc.fd;
            if (out_heap_used) *out_heap_used = k_heaps[i].kind;
            return 0;
        }
        last_err = (errno > 0) ? -errno : -EIO;
        (void)ops.close_fn(heap_fd);
    }
    return last_err;
}

void dijun_bench_dmabuf_sync_with_ops(const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                      int fd, uint64_t flags)
{
    if (fd < 0) return;
    struct dijun_bench_dma_buf_sync_arg s;
    s.flags = flags;
    if (ops_in && ops_in->ioctl_fn) {
        (void)ops_in->ioctl_fn(fd, DIJUN_BENCH_DMA_BUF_IOCTL_SYNC, &s);
    } else {
        (void)ioctl(fd, DIJUN_BENCH_DMA_BUF_IOCTL_SYNC, &s);
    }
}

void dijun_bench_dmabuf_sync(int fd, uint64_t flags)
{
    dijun_bench_dmabuf_sync_with_ops(NULL, fd, flags);
}

void dijun_bench_lb_read_sync_begin_fd(struct dijun_bench_lb_read_sync_guard *g,
                                       const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                       int fd)
{
    if (!g) return;
    memset(g, 0, sizeof(*g));
    g->sync_fd = -1;
    g->sys_ops = ops_in;
    if (fd >= 0) {
        g->sync_fd = fd;
        dijun_bench_dmabuf_sync_with_ops(
            ops_in, fd, DIJUN_BENCH_DMA_BUF_SYNC_START | DIJUN_BENCH_DMA_BUF_SYNC_READ);
    }
}

void dijun_bench_lb_read_sync_begin_avbuf(struct dijun_bench_lb_read_sync_guard *g,
                                          const struct dijun_bench_dmabuf_sys_ops *ops_in,
                                          void *user_ctx,
                                          void *avbuf,
                                          dijun_bench_avbuf_get_nb_fn get_nb_fn,
                                          dijun_bench_nb_extract_fd_fn extract_fd_fn,
                                          dijun_bench_nb_unref_fn nb_unref_fn)
{
    if (!g) return;
    memset(g, 0, sizeof(*g));
    g->sync_fd = -1;
    g->sys_ops = ops_in;
    /* OH_AVBuffer_GetNativeBuffer increments refcount; require nb_unref_fn to guarantee zero leaks */
    if (!avbuf || !get_nb_fn || !extract_fd_fn || !nb_unref_fn) {
        return;
    }
    void *nb = get_nb_fn(user_ctx, avbuf);
    if (!nb) {
        return;
    }
    g->owned_nb    = nb;
    g->user_ctx    = user_ctx;
    g->nb_unref_fn = nb_unref_fn;
    int32_t fd = extract_fd_fn(user_ctx, nb);
    if (fd >= 0) {
        g->sync_fd = (int)fd;
        dijun_bench_dmabuf_sync_with_ops(
            ops_in, g->sync_fd,
            DIJUN_BENCH_DMA_BUF_SYNC_START | DIJUN_BENCH_DMA_BUF_SYNC_READ);
    }
}

void dijun_bench_lb_read_sync_end(struct dijun_bench_lb_read_sync_guard *g)
{
    if (!g) return;
    if (g->sync_fd >= 0) {
        dijun_bench_dmabuf_sync_with_ops(
            g->sys_ops, g->sync_fd,
            DIJUN_BENCH_DMA_BUF_SYNC_END | DIJUN_BENCH_DMA_BUF_SYNC_READ);
        g->sync_fd = -1;
    }
    if (g->owned_nb && g->nb_unref_fn) {
        (void)g->nb_unref_fn(g->user_ctx, g->owned_nb);
        g->owned_nb    = NULL;
        g->nb_unref_fn = NULL;
        g->user_ctx    = NULL;
    }
}

void dijun_bench_run_venc_surface_warmup(const struct dijun_bench_venc_warmup_ops *ops,
                                         void *ctx,
                                         uint32_t drain_timeout_ms,
                                         struct dijun_bench_venc_warmup_result *out_res)
{
    struct dijun_bench_venc_warmup_result res;
    memset(&res, 0, sizeof(res));
    if (!ops) {
        if (out_res) *out_res = res;
        return;
    }

    if (ops->prepare_fn) {
        (void)ops->prepare_fn(ctx);
    }
    if (ops->start_fn && ops->start_fn(ctx) == 0) {
        res.started = 1;

        if (ops->request_buf_fn && ops->zero_fill_buf_fn && ops->flush_buf_fn) {
            void *nwb = NULL;
            int fence_fd = -1;
            int got_buf = 0;
            for (uint32_t attempt = 0u; attempt < 10u; attempt++) {
                nwb = NULL;
                fence_fd = -1;
                if (ops->request_buf_fn(ctx, &nwb, &fence_fd) == 0 && nwb != NULL) {
                    got_buf = 1;
                    break;
                }
                if (fence_fd >= 0) {
                    if (ops->wait_close_fence_fn) ops->wait_close_fence_fn(ctx, fence_fd);
                    else (void)close(fence_fd);
                    fence_fd = -1;
                }
                struct timespec sl = { 0, 5000000L };
                (void)nanosleep(&sl, NULL);
            }
            if (got_buf) {
                if (fence_fd >= 0) {
                    if (ops->wait_close_fence_fn) ops->wait_close_fence_fn(ctx, fence_fd);
                    else (void)close(fence_fd);
                }
                if (ops->zero_fill_buf_fn(ctx, nwb) == 0 && ops->flush_buf_fn(ctx, nwb) == 0) {
                    res.frame_flushed = 1;
                } else if (ops->abort_buf_fn) {
                    (void)ops->abort_buf_fn(ctx, nwb);
                    res.aborted_buf = 1;
                }
            }
        }

        if (res.frame_flushed) {
            if (ops->notify_eos_fn && ops->notify_eos_fn(ctx) == 0) {
                res.eos_notified = 1;
            }
            if (ops->drain_eos_fn) {
                ops->drain_eos_fn(ctx, drain_timeout_ms, &res.out_bufs_freed, &res.eos_received);
            }
        }
    }

    /* Strict reverse teardown order: stop (only if started) -> destroy_enc -> destroy_win */
    if (res.started && ops->stop_fn) {
        (void)ops->stop_fn(ctx);
        res.stopped = 1;
    }
    if (ops->destroy_enc_fn) {
        ops->destroy_enc_fn(ctx);
    }
    if (ops->destroy_win_fn) {
        ops->destroy_win_fn(ctx);
    }

    if (out_res) *out_res = res;
}

/* ---- R3.2: Pure-Hardware AFBC Surface Probe Contract & BufferHandle Inspector ---- */

static const struct dijun_afbc_hw_surf_case_spec g_afbc_hw_surf_specs[DIJUN_BENCH_AFBC_CASE_COUNT] = {
    {
        "afbc_dec_1080p60_h264_surf",
        "1080p60_h264",
        "h264",
        DIJUN_BENCH_CODEC_AVC,
        DIJUN_BENCH_FMT_NV12,
        1920u,
        1080u,
        60u,
        8u,
        120.0,
        24,
        DIJUN_BENCH_AFBC_HW_SURF_USAGE,
    },
    {
        "afbc_dec_1080p60_hevc_surf",
        "1080p60_hevc",
        "hevc",
        DIJUN_BENCH_CODEC_HEVC,
        DIJUN_BENCH_FMT_NV12,
        1920u,
        1080u,
        60u,
        8u,
        120.0,
        24,
        DIJUN_BENCH_AFBC_HW_SURF_USAGE,
    },
    {
        "afbc_dec_4k60_hevc_8bit_surf",
        "4k60_hevc_8bit",
        "hevc",
        DIJUN_BENCH_CODEC_HEVC,
        DIJUN_BENCH_FMT_NV12,
        3840u,
        2160u,
        60u,
        8u,
        60.0,
        24,
        DIJUN_BENCH_AFBC_HW_SURF_USAGE,
    },
    {
        "afbc_dec_4k60_hevc_p010_surf",
        "4k60_hevc_p010",
        "hevc",
        DIJUN_BENCH_CODEC_HEVC,
        DIJUN_BENCH_FMT_P010,
        3840u,
        2160u,
        60u,
        10u,
        60.0,
        35,
        DIJUN_BENCH_AFBC_HW_SURF_USAGE,
    },
};

const struct dijun_afbc_hw_surf_case_spec *dijun_bench_afbc_hw_surf_specs(size_t *out_count)
{
    if (out_count) *out_count = DIJUN_BENCH_AFBC_CASE_COUNT;
    return g_afbc_hw_surf_specs;
}

uint64_t dijun_bench_afbc_hw_surf_usage(void)
{
    return DIJUN_BENCH_AFBC_HW_SURF_USAGE;
}

int dijun_bench_usage_is_pure_hw_afbc(uint64_t usage)
{
    if ((usage & DIJUN_BENCH_USAGE_CPU_ACCESS_MASK) != 0ULL) return 0;
    if ((usage & (DIJUN_BENCH_USAGE_ASSIGN_SIZE | DIJUN_BENCH_USAGE_NO_AFBC_HINT)) != 0ULL) return 0;
    if ((usage & DIJUN_BENCH_USAGE_VIDEO_DECODER) == 0ULL) return 0;
    if ((usage & DIJUN_BENCH_USAGE_HW_COMPOSER) == 0ULL) return 0;
    return 1;
}

int dijun_bench_modifier_is_afbc(uint64_t modifier)
{
    return ((modifier >> 52) == 0x080ULL) ? 1 : 0;
}

int dijun_bench_extract_bh_modifier(const void *bh_ptr,
                                    size_t bh_base_bytes,
                                    uint32_t reserve_fds,
                                    uint32_t reserve_ints,
                                    uint64_t *out_modifier,
                                    uint32_t *out_hdr_bytes)
{
    if (out_modifier) *out_modifier = 0ULL;
    if (out_hdr_bytes) *out_hdr_bytes = 0u;
    if (!bh_ptr || bh_base_bytes == 0u) return 0;
    if (reserve_fds > 16u || reserve_ints < 3u || reserve_ints > 64u) return 0;

    const uint8_t *base = (const uint8_t *)bh_ptr + bh_base_bytes +
                          (size_t)reserve_fds * sizeof(int32_t);
    int32_t r0 = 0, r1 = 0, r2 = 0, r3 = 0;
    memcpy(&r0, base + 0u * sizeof(int32_t), sizeof(int32_t));
    if ((uint32_t)r0 != DIJUN_BENCH_BH_MOD_MAGIC) return 0;

    memcpy(&r1, base + 1u * sizeof(int32_t), sizeof(int32_t));
    memcpy(&r2, base + 2u * sizeof(int32_t), sizeof(int32_t));
    uint64_t mod = (uint64_t)(uint32_t)r1 | ((uint64_t)(uint32_t)r2 << 32u);
    if (out_modifier) *out_modifier = mod;

    if (reserve_ints >= 4u) {
        memcpy(&r3, base + 3u * sizeof(int32_t), sizeof(int32_t));
        if (r3 > 0 && out_hdr_bytes) *out_hdr_bytes = (uint32_t)r3;
    }
    return 1;
}

void dijun_bench_record_afbc_surf_bh(struct dijun_bench_case_result *r,
                                     int32_t format,
                                     uint64_t usage,
                                     int32_t size,
                                     int32_t width,
                                     int32_t height,
                                     int32_t stride,
                                     uint64_t modifier,
                                     uint32_t afbc_hdr_bytes)
{
    if (!r) return;
    r->surf_frames_acquired++;
    r->surf_bh_captured = 1;
    r->surf_bh_format = format;
    r->surf_bh_usage = usage;
    r->surf_bh_size = size;
    r->surf_bh_width = width;
    r->surf_bh_height = height;
    r->surf_bh_stride = stride;
    r->surf_bh_modifier = modifier;
    r->surf_bh_afbc_hdr_bytes = afbc_hdr_bytes;
    if ((usage & DIJUN_BENCH_USAGE_CPU_ACCESS_MASK) != 0ULL) {
        r->surf_bh_has_cpu_access = 1;
    }
    if (dijun_bench_modifier_is_afbc(modifier)) {
        r->surf_afbc_frames++;
    }
    r->surf_bh_is_afbc = (r->surf_bh_captured &&
                          r->surf_afbc_frames > 0u &&
                          dijun_bench_modifier_is_afbc(r->surf_bh_modifier)) ? 1 : 0;
}

/* ---- MOD04-R2: RP8 OMX Consumer Pool Expansion & Annex-B EOS Tail Filter ---- */

void dijun_rp8_omx_pool_init(struct dijun_rp8_omx_pool *pool)
{
    if (!pool) return;
    memset(pool, 0, sizeof(*pool));
}

static void rp8_close_fence_safe(const struct dijun_rp8_omx_pool_ops *ops, void *uctx, int ffd)
{
    if (ffd < 0) return;
    if (ops && ops->close_fence) ops->close_fence(uctx, ffd);
    else close(ffd);
}

static uint32_t rp8_pull_from_consumer(struct dijun_rp8_omx_pool *pool,
                                       const struct dijun_rp8_omx_pool_ops *ops,
                                       void *uctx, uint32_t ci, uint32_t target_bufs)
{
    uint32_t pulled = 0u;
    void *cw = pool->wins[ci];
    if (!cw || pool->cons_exhausted[ci]) return 0u;
    while (pool->nbuf < target_bufs && pool->cons_req_cnt[ci] < DIJUN_RP8_OMX_PER_CONS_CAP) {
        int ffd = -1;
        void *nbw = NULL;
        pool->cons_req_cnt[ci]++;
        pool->total_req_calls++;
        if (pool->cons_req_cnt[ci] > pool->max_req_per_cons) {
            pool->max_req_per_cons = pool->cons_req_cnt[ci];
        }
        if (ops->nw_request_buf(uctx, cw, &nbw, &ffd) != 0 || !nbw) {
            rp8_close_fence_safe(ops, uctx, ffd);
            pool->cons_exhausted[ci] = 1u;
            break;
        }
        rp8_close_fence_safe(ops, uctx, ffd);
        const void *hnd = ops->nw_get_buf_handle ? ops->nw_get_buf_handle(uctx, nbw) : NULL;
        if (!hnd) {
            if (ops->nw_abort_buf) ops->nw_abort_buf(uctx, cw, nbw);
            pool->cons_exhausted[ci] = 1u;
            break;
        }
        pool->nwbs[pool->nbuf] = nbw;
        pool->nwb_owner[pool->nbuf] = cw;
        pool->bhs[pool->nbuf] = hnd;
        pool->nbuf++;
        pulled++;
    }
    return pulled;
}

uint32_t dijun_rp8_omx_pool_grow(struct dijun_rp8_omx_pool *pool,
                                 const struct dijun_rp8_omx_pool_ops *ops,
                                 void *uctx,
                                 uint32_t target_bufs,
                                 uint32_t width, uint32_t height,
                                 uint64_t usage, int32_t fmt)
{
    if (!pool || !ops || !ops->cs_create || !ops->ni_acquire_win || !ops->nw_request_buf) {
        return pool ? pool->nbuf : 0u;
    }
    if (width < 16u || height < 16u || width > 65536u || height > 65536u) {
        return pool->nbuf;
    }
    if (target_bufs > DIJUN_RP8_OMX_MAX_BUFS) target_bufs = DIJUN_RP8_OMX_MAX_BUFS;
    if (pool->nbuf >= target_bufs) return pool->nbuf;

    /* 1. Top up existing matching-geometry/usage consumers up to PER_CONS_CAP (3) before creating new ones */
    for (uint32_t ci = 0u; ci < pool->ncons && pool->nbuf < target_bufs; ci++) {
        if (pool->cons_exhausted[ci]) continue;
        if (pool->cons_req_cnt[ci] >= DIJUN_RP8_OMX_PER_CONS_CAP) continue;
        if (pool->cons_w[ci] != width || pool->cons_h[ci] != height ||
            pool->cons_usage[ci] != usage || pool->cons_fmt[ci] != fmt) {
            continue;
        }
        (void)rp8_pull_from_consumer(pool, ops, uctx, ci, target_bufs);
    }

    /* 2. Allocate fresh OH_ConsumerSurface instances, strictly capped at 3 requests each */
    while (pool->ncons < DIJUN_RP8_OMX_MAX_CONS && pool->nbuf < target_bufs) {
        void *c = ops->cs_create(uctx);
        if (!c) break;
        uint32_t ci = pool->ncons;
        pool->consumers[ci] = c;
        pool->cons_req_cnt[ci] = 0u;
        pool->cons_w[ci] = width;
        pool->cons_h[ci] = height;
        pool->cons_usage[ci] = usage;
        pool->cons_fmt[ci] = fmt;
        pool->cons_exhausted[ci] = 0u;
        if (ops->cs_set_def_size) ops->cs_set_def_size(uctx, c, (int32_t)width, (int32_t)height);
        if (ops->cs_set_def_usage) ops->cs_set_def_usage(uctx, c, usage);
        void *cw = ops->ni_acquire_win(uctx, c);
        pool->wins[ci] = cw;
        pool->ncons++;
        if (!cw) {
            pool->cons_exhausted[ci] = 1u;
            break;
        }
        if (ops->nw_config) {
            ops->nw_config(uctx, cw, (int32_t)width, (int32_t)height, usage, fmt);
        }
        uint32_t got_this = rp8_pull_from_consumer(pool, ops, uctx, ci, target_bufs);
        if (got_this == 0u) break;
    }
    return pool->nbuf;
}

int dijun_rp8_omx_pool_is_compat(const struct dijun_rp8_omx_pool *pool,
                                 const struct dijun_rp8_omx_pool_ops *ops,
                                 void *uctx,
                                 uint32_t req_w, uint32_t req_h, uint32_t vis_h,
                                 uint32_t min_stride, uint32_t slice_h,
                                 uint32_t min_buf_size, int32_t req_fmt,
                                 uint32_t bit_depth)
{
    if (!pool || !ops || !ops->bh_get_meta || pool->nbuf == 0u || pool->nbuf > DIJUN_RP8_OMX_MAX_BUFS) {
        return 0;
    }
    if (req_w < 16u || req_h < 16u || req_w > 65536u || req_h > 65536u) return 0;
    uint32_t bpp = (bit_depth == 10u) ? 2u : 1u;
    uint64_t eff_min_sb = (uint64_t)req_w * (uint64_t)bpp;
    if ((uint64_t)min_stride > eff_min_sb) eff_min_sb = (uint64_t)min_stride;
    uint32_t hw_sh = (req_h + 15u) & ~15u;
    uint32_t eff_sh = (slice_h >= hw_sh) ? slice_h : hw_sh;
    int32_t ref_w = 0;
    int32_t ref_h = 0;
    int32_t ref_stride = 0;
    int32_t ref_fmt = 0;

    for (uint32_t i = 0u; i < pool->nbuf; i++) {
        if (!pool->bhs[i]) return 0;
        struct dijun_rp8_omx_bh_meta m;
        memset(&m, 0, sizeof(m));
        if (ops->bh_get_meta(uctx, pool->bhs[i], &m) != 0) return 0;
        if (req_fmt != 0 && m.format != req_fmt) return 0;
        if (m.stride <= 0 || ((uint32_t)m.stride % 64u) != 0u ||
            (uint64_t)(uint32_t)m.stride < eff_min_sb) {
            return 0;
        }
        if (m.width <= 0 || (uint32_t)m.width < req_w || m.height <= 0) return 0;
        if (i == 0u) {
            ref_w = m.width;
            ref_h = m.height;
            ref_stride = m.stride;
            ref_fmt = m.format;
        } else if (m.width != ref_w || m.height != ref_h ||
                   m.stride != ref_stride || m.format != ref_fmt) {
            return 0;
        }
        if (vis_h > 0u && (uint32_t)m.height < vis_h) return 0;
        uint32_t mh16 = ((uint32_t)m.height + 15u) & ~15u;
        if (mh16 < req_h) return 0;
        uint64_t geom_sz = (uint64_t)(uint32_t)m.stride * (uint64_t)eff_sh +
                           (uint64_t)(uint32_t)m.stride * (uint64_t)(((uint64_t)eff_sh + 1ULL) / 2ULL);
        uint64_t need_sz = (geom_sz > (uint64_t)min_buf_size) ? geom_sz : (uint64_t)min_buf_size;
        if (m.size <= 0 || (uint64_t)(uint32_t)m.size < need_sz) return 0;
    }
    return 1;
}

void dijun_rp8_omx_pool_cleanup(struct dijun_rp8_omx_pool *pool,
                                const struct dijun_rp8_omx_pool_ops *ops,
                                void *uctx)
{
    if (!pool) return;
    if (ops && ops->nw_abort_buf) {
        uint32_t nb = (pool->nbuf <= DIJUN_RP8_OMX_MAX_BUFS) ? pool->nbuf : DIJUN_RP8_OMX_MAX_BUFS;
        for (uint32_t i = 0u; i < nb; i++) {
            if (pool->nwbs[i] && pool->nwb_owner[i]) {
                ops->nw_abort_buf(uctx, pool->nwb_owner[i], pool->nwbs[i]);
            }
            pool->nwbs[i] = NULL;
            pool->nwb_owner[i] = NULL;
            pool->bhs[i] = NULL;
        }
    }
    if (ops && ops->ni_destroy) {
        uint32_t nc = (pool->ncons <= DIJUN_RP8_OMX_MAX_CONS) ? pool->ncons : DIJUN_RP8_OMX_MAX_CONS;
        for (uint32_t ci = 0u; ci < nc; ci++) {
            if (pool->consumers[ci]) {
                /* Borrowed OHNativeWindow from ni_acquire_win: NEVER destroy separately */
                ops->ni_destroy(uctx, &pool->consumers[ci]);
            }
            pool->wins[ci] = NULL;
        }
    }
    memset(pool, 0, sizeof(*pool));
}

static size_t eos_find_next_start_code(const uint8_t *buf, size_t len, size_t pos,
                                       size_t *out_sc_len)
{
    for (size_t i = pos; i + 2u < len; i++) {
        if (buf[i] == 0u && buf[i + 1u] == 0u) {
            if (buf[i + 2u] == 1u) {
                if (out_sc_len) *out_sc_len = 3u;
                return i;
            }
            if (i + 3u < len && buf[i + 2u] == 0u && buf[i + 3u] == 1u) {
                if (out_sc_len) *out_sc_len = 4u;
                return i;
            }
        }
    }
    if (out_sc_len) *out_sc_len = 0u;
    return len;
}

static int eos_is_all_zero_bytes(const uint8_t *p, size_t n)
{
    for (size_t i = 0u; i < n; i++) {
        if (p[i] != 0u) return 0;
    }
    return 1;
}

static int eos_is_valid_filler_body(const uint8_t *p, size_t n)
{
    /* ITU-T H.264 7.3.2.7 / H.265 7.3.2.8: 0xFF* + 0x80 + optional trailing_zero_8bits (0x00*) */
    size_t i = 0u;
    while (i < n && p[i] == 0xFFu) i++;
    if (i >= n || p[i] != 0x80u) return 0;
    i++;
    return eos_is_all_zero_bytes(p + i, n - i);
}

int dijun_bench_is_eos_only_bitstream(enum dijun_bench_codec codec,
                                      const uint8_t *buf, size_t len,
                                      uint32_t omx_flags, uint32_t eos_flag)
{
    if ((omx_flags & eos_flag) == 0u) return 0;
    if (len == 0u) return 1;
    if (!buf) return 0; /* Non-zero unmapped payload: cannot inspect, keep conservatively */

    if (eos_is_all_zero_bytes(buf, len)) return 1;

    if (codec != DIJUN_BENCH_CODEC_AVC && codec != DIJUN_BENCH_CODEC_HEVC) {
        return 0;
    }
    int is_hevc = (codec == DIJUN_BENCH_CODEC_HEVC) ? 1 : 0;

    size_t first_sc_len = 0u;
    size_t first_sc = eos_find_next_start_code(buf, len, 0u, &first_sc_len);
    if (first_sc >= len || first_sc_len == 0u) {
        return 0; /* Non-empty, non-zero, non-Annex-B payload: keep conservatively */
    }
    if (!eos_is_all_zero_bytes(buf, first_sc)) {
        return 0; /* Leading non-zero bytes before first start code */
    }

    uint32_t nal_count = 0u;
    int has_eos_nal = 0;
    int has_filler_nal = 0;
    int has_aux_nal = 0;
    size_t pos = first_sc;
    while (pos < len) {
        size_t cur_sc_len = 0u;
        size_t cur = eos_find_next_start_code(buf, len, pos, &cur_sc_len);
        if (cur >= len || cur_sc_len == 0u) break;
        size_t nal_body = cur + cur_sc_len;
        if (nal_body >= len) return 0; /* Dangling trailing 3B or 4B start code */
        size_t next_sc_len = 0u;
        size_t next = eos_find_next_start_code(buf, len, nal_body, &next_sc_len);
        if (next <= nal_body) return 0; /* Empty consecutive start code: keep conservatively */
        uint8_t b0 = buf[nal_body];
        if ((b0 & 0x80u) != 0u) return 0; /* Illegal forbidden_zero_bit: keep conservatively */
        nal_count++;
        if (is_hevc) {
            if (nal_body + 1u >= next) return 0; /* Truncated HEVC 2-byte NAL header */
            uint8_t b1 = buf[nal_body + 1u];
            if ((b1 & 0x07u) == 0u) return 0; /* Illegal nuh_temporal_id_plus1 == 0 */
            uint8_t nut = (uint8_t)((b0 >> 1) & 0x3Fu);
            const uint8_t *rbsp = buf + nal_body + 2u;
            size_t rbsp_len = next - (nal_body + 2u);
            if (nut <= 31u) return 0; /* VCL slice: real video frame! */
            if (nut == 36u || nut == 37u) {
                /* H.265 7.3.2.6/7.3.2.7: empty RBSP (+ optional 0x00 trailing bytes) */
                if (!eos_is_all_zero_bytes(rbsp, rbsp_len)) return 0;
                has_eos_nal = 1;      /* EOS_NUT (36) / EOB_NUT (37) */
            } else if (nut == 38u) {
                if (!eos_is_valid_filler_body(rbsp, rbsp_len)) return 0;
                has_filler_nal = 1;   /* FD_NUT (38) */
            } else if (nut == 35u || nut == 39u || nut == 40u) {
                has_aux_nal = 1;      /* AUD / PREFIX_SEI / SUFFIX_SEI */
            } else {
                return 0;             /* VPS/SPS/PPS/reserved: do not treat as pure EOS tail */
            }
        } else {
            uint8_t nut = (uint8_t)(b0 & 0x1Fu);
            const uint8_t *rbsp = buf + nal_body + 1u;
            size_t rbsp_len = next - (nal_body + 1u);
            if (nut >= 1u && nut <= 5u) return 0; /* VCL slice: real video frame! */
            if (nut == 10u || nut == 11u) {
                /* H.264 7.3.2.5/7.3.2.6: empty RBSP (+ optional 0x00 trailing bytes) */
                if (!eos_is_all_zero_bytes(rbsp, rbsp_len)) return 0;
                has_eos_nal = 1;      /* End of sequence (10) / End of stream (11) */
            } else if (nut == 12u) {
                if (!eos_is_valid_filler_body(rbsp, rbsp_len)) return 0;
                has_filler_nal = 1;   /* Filler data (12) */
            } else if (nut == 6u || nut == 9u) {
                has_aux_nal = 1;      /* SEI (6) / AUD (9) */
            } else {
                return 0;             /* SPS/PPS/other: do not treat as pure EOS tail */
            }
        }
        pos = next;
    }

    if (nal_count == 0u) return 0;
    if (has_eos_nal) return 1;
    if (has_filler_nal && !has_aux_nal) return 1;
    return 0;
}
