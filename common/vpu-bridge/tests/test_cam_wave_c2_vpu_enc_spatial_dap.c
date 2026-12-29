/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_cam_wave_c2_vpu_enc_spatial_dap.c
 * Wave C2 (CAM-S4) Offline Regression, Security, Sanitizer & Concurrency Suite:
 *   1. codec_caps.xml contract (4K120 / 1080p240 / 720p240 / 8K30 / 240 Mbps / 7864320 MB/s,
 *      zero decoder/audio regression, zero U+00B7/U+30FB).
 *   2. High-spec spec/budget guard (overflow-safe uint64_t math, 128 MiB DMA-BUF cap,
 *      bitrate clamp, VUI+SpatialDap packed reserved_v2 round-trip).
 *   3. 10-bit SpatialDap Vision Profile 8.4/8.1 config routing, CRC32/MPEG-2 check,
 *      strict EBSP escaping/unescaping, NAL_UNSPEC62 (00 00 00 01 7c 01 19) suffix
 *      injection preserving VPS/SPS/PPS at AU offset 0, and adversarial rejections.
 *   4. DIJUN_VPU_ENC_ENGINE=stock|oss dual-engine negotiation & fallback
 *      (4K120/1080p240/720p240 accepted; 8K30 & SpatialDap RPU -> -ENOTSUP / fallback).
 *   5. dijun_xring_thermd (DTPC-v1) hard thermal protection on BOTH stock and oss
 *      (L2 <=120M, L3 <=60M + fps step-down, L4/critical -> -ESHUTDOWN + THERMAL_STOP,
 *      torn/corrupt write preserves prior valid L4, concurrent TSan safety, fd_delta == 0).
 *
 * Usage:
 *   test_cam_wave_c2_vpu_enc_spatial_dap [codec_caps.xml] [libxring_vpu_vcmd.so] [vpu_engine.conf] [work_dir]
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/codec_vdi/dijun_vpu_codec_vdi.h"
#include "../src/vpu_hw_core/dijun_vpu_hw_core.h"
#include "../src/vpu_oss_bridge/dijun_vpu_oss_bridge.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed); \
    } else { \
        atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed); \
        fprintf(stderr, "[WAVE-C2 FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

static char *read_file_text(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    struct stat st;
    if (fstat(fileno(fp), &st) != 0 || st.st_size <= 0 || st.st_size > 2097152) {
        fclose(fp);
        return NULL;
    }
    char *buf = (char *)calloc(1u, (size_t)st.st_size + 1u);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1u, (size_t)st.st_size, fp);
    fclose(fp);
    buf[n] = '\0';
    if (out_len) *out_len = n;
    return buf;
}

static int write_file_atomic(const char *dir, const char *name, const char *text)
{
    char tmp_path[512], dst_path[512];
    int n1 = snprintf(tmp_path, sizeof(tmp_path), "%s/.%s.tmp.%d", dir, name, (int)getpid());
    int n2 = snprintf(dst_path, sizeof(dst_path), "%s/%s", dir, name);
    if (n1 <= 0 || n1 >= (int)sizeof(tmp_path) || n2 <= 0 || n2 >= (int)sizeof(dst_path)) {
        return -ENAMETOOLONG;
    }
    (void)unlink(tmp_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w <= 0) {
            close(fd);
            (void)unlink(tmp_path);
            return -EIO;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp_path, dst_path) != 0) {
        int err = -errno;
        (void)unlink(tmp_path);
        return err;
    }
    return 0;
}

static int create_memfd_sized(size_t size)
{
#ifdef __NR_memfd_create
    int fd = (int)syscall(__NR_memfd_create, "wave_c2_test", 1u);
#else
    int fd = -1;
#endif
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)size) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ---- Mock Silicon VC8000E + sys_ops for deterministic offline tests ---- */

struct mock_ewl_state {
    uint32_t magic;
    atomic_uint_fast64_t next_bus;
};

struct mock_vcenc_inst {
    void    *ewl;
    uint32_t codec;
    uint32_t width;
    uint32_t height;
    uint32_t profile;
    uint32_t level;
    uint32_t bit_depth;
    uint32_t fps;
    uint32_t bitrate;
};

struct mock_hw_probe_state {
    struct mock_ewl_state ewl;
    pthread_mutex_t mu;
    uint32_t last_init_codec;
    uint32_t last_init_profile;
    uint32_t last_init_level;
    uint32_t last_init_width;
    uint32_t last_init_height;
    uint32_t last_init_bit_depth;
    uint32_t last_rc_bitrate;
    uint32_t last_rc_fps;
    uint32_t rc_set_calls;
    uint32_t next_au_pad_bytes;
    char     last_log[512];
    uint32_t log_count;
};

static struct mock_hw_probe_state g_mock;

static void mock_log_cb(const char *msg)
{
    if (!msg) return;
    pthread_mutex_lock(&g_mock.mu);
    snprintf(g_mock.last_log, sizeof(g_mock.last_log), "%s", msg);
    g_mock.log_count++;
    pthread_mutex_unlock(&g_mock.mu);
}

static int mock_sys_open(const char *path, int flags, ...)
{
    (void)flags;
    if (!path) return -1;
    if (strcmp(path, "/dev/xring_venc") == 0) return 9101;
    if (strcmp(path, "/dev/dma_heap/system") == 0) return 9102;
    return -1;
}

static int mock_sys_ioctl(int fd, unsigned long req, void *arg)
{
    if (fd == 9101 && arg) {
        if (req == DIJUN_VENC_IOCH_GET_VCMD_ENABLE) {
            uint64_t en = 1u;
            memcpy(arg, &en, sizeof(en));
            return 0;
        }
        if (req == DIJUN_VENC_IOCH_GET_VCMD_PARAMETER) {
            struct dijun_venc_vcmd_cfg_param_v2 p;
            memset(&p, 0, sizeof(p));
            p.module_type = DIJUN_VCMD_MODULE_ENCODER;
            p.vcmd_core_num = 2u;
            p.vcmd_hw_version_id = (uint32_t)DIJUN_VPU_ENC_ASIC_ID_XRING_O1;
            memcpy(arg, &p, sizeof(p));
            return 0;
        }
    }
    errno = ENOTTY;
    return -1;
}

static int mock_sys_close(int fd)
{
    if (fd == 9101 || fd == 9102) return 0;
    return close(fd);
}

static uint32_t mock_vcenc_get_client_type(int codec_format)
{
    return dijun_vcenc_default_client_type((uint32_t)codec_format);
}

static uint32_t mock_enc_asic_get_hw_id(uint32_t client_type, const void *ewl)
{
    (void)client_type; (void)ewl;
    return DIJUN_VCENC_DEFAULT_HW_BUILD_ID;
}

static const void *mock_enc_asic_get_cfg(uint32_t client_type, const void *ewl)
{
    static const uint32_t k_cfg_max_w[4] = { 7680u, 4320u, 0u, 0u };
    (void)client_type; (void)ewl;
    return k_cfg_max_w;
}

static uint32_t mock_vcenc_get_max_width(const void *asic_cfg, uint32_t codec_format)
{
    (void)asic_cfg; (void)codec_format;
    return 7680u;
}

static void *mock_ewl_init(const void *param)
{
    (void)param;
    return &g_mock.ewl;
}

static int32_t mock_ewl_release(const void *inst)
{
    (void)inst;
    return 0;
}

static int32_t mock_ewl_malloc_linear(const void *inst, uint32_t size, uint32_t align, void *info)
{
    (void)inst; (void)align;
    struct dijun_ewl_linear_mem *m = (struct dijun_ewl_linear_mem *)info;
    if (!m || size == 0u || size > DIJUN_VPU_ENC_MAX_FRAME_BYTES) return -1;
    void *ptr = calloc(1u, size);
    if (!ptr) return -1;
    uint64_t bus = atomic_fetch_add(&g_mock.ewl.next_bus, ((uint64_t)size + 4095ULL) & ~4095ULL);
    m->virtualAddress = (uint32_t *)ptr;
    m->allocVirtualAddr = (uint32_t *)ptr;
    m->busAddress = bus;
    m->allocBusAddr = bus;
    m->size = size;
    m->total_size = size;
    m->dma_buf_fd = -1;
    return 0;
}

static void mock_ewl_free_linear(const void *inst, void *info)
{
    (void)inst;
    struct dijun_ewl_linear_mem *m = (struct dijun_ewl_linear_mem *)info;
    if (!m) return;
    free(m->virtualAddress);
    memset(m, 0, sizeof(*m));
}

static int32_t mock_vcenc_init(const void *cfg_in, void **inst_out, const void *ewl_in)
{
    (void)ewl_in;
    const uint8_t *cfg = (const uint8_t *)cfg_in;
    struct mock_vcenc_inst *mi = (struct mock_vcenc_inst *)calloc(1u, sizeof(*mi));
    if (!mi) return -1;
    mi->ewl = &g_mock.ewl;
    memcpy(&mi->profile, cfg + 0x08u, 4u);
    memcpy(&mi->level, cfg + 0x0cu, 4u);
    memcpy(&mi->width, cfg + 0x14u, 4u);
    memcpy(&mi->height, cfg + 0x18u, 4u);
    memcpy(&mi->fps, cfg + 0x1cu, 4u);
    memcpy(&mi->bit_depth, cfg + 0x34u, 4u);
    memcpy(&mi->codec, cfg + 0x5cu, 4u);
    pthread_mutex_lock(&g_mock.mu);
    if (mi->width > 320u || mi->height > 240u) {
        g_mock.last_init_codec = mi->codec;
        g_mock.last_init_profile = mi->profile;
        g_mock.last_init_level = mi->level;
        g_mock.last_init_width = mi->width;
        g_mock.last_init_height = mi->height;
        g_mock.last_init_bit_depth = mi->bit_depth;
    }
    pthread_mutex_unlock(&g_mock.mu);
    *inst_out = mi;
    return 0;
}

static int32_t mock_vcenc_release(void *inst)
{
    free(inst);
    return 0;
}

static int32_t mock_vcenc_get_coding(void *inst, void *cfg)
{
    (void)inst;
    memset(cfg, 0, DIJUN_VCENC_CODING_ALLOC_BYTES);
    return 0;
}

static int32_t mock_vcenc_set_coding(void *inst, const void *cfg)
{
    (void)inst; (void)cfg;
    return 0;
}

static int32_t mock_vcenc_get_rc(void *inst, void *cfg_in)
{
    struct mock_vcenc_inst *mi = (struct mock_vcenc_inst *)inst;
    uint8_t *rc = (uint8_t *)cfg_in;
    memset(rc, 0, DIJUN_VCENC_RC_ALLOC_BYTES);
    uint32_t gop = 30u, mon = 30u;
    memcpy(rc + 0x28u, &mi->bitrate, 4u);
    memcpy(rc + 0x3cu, &gop, 4u);
    memcpy(rc + 0x58u, &mon, 4u);
    memcpy(rc + 0xa8u, &mi->fps, 4u);
    return 0;
}

static int32_t mock_vcenc_set_rc(void *inst, const void *cfg_in)
{
    struct mock_vcenc_inst *mi = (struct mock_vcenc_inst *)inst;
    const uint8_t *rc = (const uint8_t *)cfg_in;
    uint32_t bps = 0u, fps = 0u;
    memcpy(&bps, rc + 0x28u, 4u);
    memcpy(&fps, rc + 0xa8u, 4u);
    mi->bitrate = bps;
    mi->fps = fps;
    pthread_mutex_lock(&g_mock.mu);
    g_mock.last_rc_bitrate = bps;
    g_mock.last_rc_fps = fps;
    g_mock.rc_set_calls++;
    pthread_mutex_unlock(&g_mock.mu);
    return 0;
}

static int32_t mock_vcenc_get_preproc(void *inst, void *cfg)
{
    (void)inst;
    memset(cfg, 0, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
    return 0;
}

static int32_t mock_vcenc_set_preproc(void *inst, const void *cfg)
{
    (void)inst; (void)cfg;
    return 0;
}

static int32_t mock_vcenc_strm_start(void *inst, const void *in, void *out)
{
    struct mock_vcenc_inst *mi = (struct mock_vcenc_inst *)inst;
    const uint8_t *ei = (const uint8_t *)in;
    uint8_t *eo = (uint8_t *)out;
    uint8_t *out_va = NULL;
    uint32_t out_cap = 0u;
    memcpy(&out_va, ei + 0x40u, sizeof(void *));
    memcpy(&out_cap, ei + 0x60u, 4u);
    if (!out_va || out_cap < 64u) return -1;
    uint32_t hdr_sz = 0u;
    if (mi->codec == DIJUN_VCENC_CODEC_HEVC) {
        static const uint8_t k_hevc_hdr[] = {
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x02, 0x03, 0x04,
            0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc0, 0xf2,
        };
        memcpy(out_va, k_hevc_hdr, sizeof(k_hevc_hdr));
        hdr_sz = (uint32_t)sizeof(k_hevc_hdr);
    } else {
        static const uint8_t k_avc_hdr[] = {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x2a,
            0x00, 0x00, 0x00, 0x01, 0x68, 0xee, 0x3c, 0x80,
        };
        memcpy(out_va, k_avc_hdr, sizeof(k_avc_hdr));
        hdr_sz = (uint32_t)sizeof(k_avc_hdr);
    }
    memcpy(eo + 0x04u, &hdr_sz, 4u);
    return 0;
}

static int32_t mock_vcenc_strm_encode(void *inst, const void *in, void *out, void *cb1, void *cb2)
{
    (void)cb1; (void)cb2;
    struct mock_vcenc_inst *mi = (struct mock_vcenc_inst *)inst;
    const uint8_t *ei = (const uint8_t *)in;
    uint8_t *eo = (uint8_t *)out;
    uint8_t *out_va = NULL;
    uint32_t out_cap = 0u, ct = 0u;
    memcpy(&out_va, ei + 0x40u, sizeof(void *));
    memcpy(&out_cap, ei + 0x60u, 4u);
    memcpy(&ct, ei + 0x78u, 4u);
    if (!out_va || out_cap < 32u) return -1;
    uint32_t sz = 0u;
    if (mi->codec == DIJUN_VCENC_CODEC_HEVC) {
        static const uint8_t k_hevc_idr[] = { 0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0x88, 0x84, 0x21, 0xa0 };
        static const uint8_t k_hevc_p[]   = { 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0xd0, 0x01, 0x11, 0x22 };
        const uint8_t *s = (ct == DIJUN_VCENC_INTRA_FRAME) ? k_hevc_idr : k_hevc_p;
        sz = 10u;
        memcpy(out_va, s, sz);
    } else {
        static const uint8_t k_avc_idr[] = { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xa0 };
        static const uint8_t k_avc_p[]   = { 0x00, 0x00, 0x00, 0x01, 0x41, 0x9a, 0x22, 0x33, 0x44 };
        const uint8_t *s = (ct == DIJUN_VCENC_INTRA_FRAME) ? k_avc_idr : k_avc_p;
        sz = 9u;
        memcpy(out_va, s, sz);
    }
    uint32_t pad = 0u;
    pthread_mutex_lock(&g_mock.mu);
    pad = g_mock.next_au_pad_bytes;
    pthread_mutex_unlock(&g_mock.mu);
    if (pad > 0u && sz + pad < out_cap) {
        memset(out_va + sz, 0x55, pad);
        sz += pad;
    }
    memcpy(eo + 0x00u, &ct, 4u);
    memcpy(eo + 0x04u, &sz, 4u);
    return 1;
}

static int32_t mock_vcenc_strm_end(void *inst, void *in, void *out)
{
    (void)inst; (void)in;
    uint32_t z = 0u;
    if (out) memcpy((uint8_t *)out + 0x04u, &z, 4u);
    return 0;
}

static void init_mock_ops(struct dijun_vpu_sys_ops *sops, struct dijun_vpu_hw_ops *hops)
{
    memset(&g_mock, 0, sizeof(g_mock));
    pthread_mutex_init(&g_mock.mu, NULL);
    g_mock.ewl.magic = 0x45574C31u;
    atomic_init(&g_mock.ewl.next_bus, 0x20000000ULL);
    memset(sops, 0, sizeof(*sops));
    sops->open_fn = mock_sys_open;
    sops->ioctl_fn = mock_sys_ioctl;
    sops->close_fn = mock_sys_close;
    memset(hops, 0, sizeof(*hops));
    hops->vcenc_get_client_type = mock_vcenc_get_client_type;
    hops->enc_asic_get_hw_id = mock_enc_asic_get_hw_id;
    hops->enc_asic_get_cfg = mock_enc_asic_get_cfg;
    hops->vcenc_get_max_width = mock_vcenc_get_max_width;
    hops->ewl_init = mock_ewl_init;
    hops->ewl_release = mock_ewl_release;
    hops->ewl_malloc_linear = mock_ewl_malloc_linear;
    hops->ewl_free_linear = mock_ewl_free_linear;
    hops->vcenc_init = mock_vcenc_init;
    hops->vcenc_release = mock_vcenc_release;
    hops->vcenc_get_coding = mock_vcenc_get_coding;
    hops->vcenc_set_coding = mock_vcenc_set_coding;
    hops->vcenc_get_rc = mock_vcenc_get_rc;
    hops->vcenc_set_rc = mock_vcenc_set_rc;
    hops->vcenc_get_preproc = mock_vcenc_get_preproc;
    hops->vcenc_set_preproc = mock_vcenc_set_preproc;
    hops->vcenc_strm_start = mock_vcenc_strm_start;
    hops->vcenc_strm_encode = mock_vcenc_strm_encode;
    hops->vcenc_strm_end = mock_vcenc_strm_end;
}

/* ---- Test 1: codec_caps.xml contract & zero regression ---- */

static void check_encoder_block(const char *xml, const char *codec_name, const char *mime)
{
    char needle[128];
    snprintf(needle, sizeof(needle), "codecName=\"%s\"", codec_name);
    const char *p = strstr(xml, needle);
    CHECK(p != NULL, "HW encoder present in codec_caps.xml");
    if (!p) return;
    const char *bs = p;
    while (bs > xml && strncmp(bs, "<VideoEncoder>", 14u) != 0) bs--;
    const char *be = strstr(p, "</VideoEncoder>");
    CHECK(strncmp(bs, "<VideoEncoder>", 14u) == 0 && be != NULL, "VideoEncoder tags balanced");
    if (!be) return;
    size_t blen = (size_t)(be - bs) + 15u;
    char *blk = (char *)calloc(1u, blen + 1u);
    CHECK(blk != NULL, "alloc encoder block");
    if (!blk) return;
    memcpy(blk, bs, blen);

    char mime_attr[96];
    snprintf(mime_attr, sizeof(mime_attr), "mimeType=\"%s\"", mime);
    CHECK(strstr(blk, mime_attr) != NULL, "encoder mimeType exact");
    CHECK(strstr(blk, "width=\"16-8192\"") != NULL, "encoder width 16-8192");
    CHECK(strstr(blk, "height=\"16-4320\"") != NULL, "encoder height 16-4320");
    CHECK(strstr(blk, "bitrate=\"100000-240000000\"") != NULL, "encoder bitrate 240 Mbps");
    CHECK(strstr(blk, "frameRate=\"1-240\"") != NULL, "encoder frameRate 1-240");
    CHECK(strstr(blk, "blockPerFrame=\"1-138240\"") != NULL, "encoder blockPerFrame 138240");
    CHECK(strstr(blk, "blockPerSecond=\"1-7864320\"") != NULL, "encoder blockPerSecond 7864320");
    CHECK(strstr(blk, "measuredFrameRate=\"1280x720@1-240,1920x1080@1-240,3840x2160@1-120,7680x4320@1-30\"") != NULL,
          "encoder measuredFrameRate unsealed for 720p240/1080p240/4K120/8K30");
    CHECK(strstr(blk, "format=\"NV12,NV21,YUVI420,P010\"") != NULL, "encoder P010 intact");
    free(blk);
}

static void test_1_codec_caps_xml(const char *xml_path)
{
    size_t len = 0u;
    char *xml = read_file_text(xml_path, &len);
    CHECK(xml != NULL && len > 2000u, "loaded codec_caps.xml");
    if (!xml) return;

    check_encoder_block(xml, "OMX.hisi.video.encoder.avc", "video/avc");
    check_encoder_block(xml, "OMX.hisi.video.encoder.hevc", "video/hevc");
    check_encoder_block(xml, "OMX.xring.video.encoder.avc", "video/avc");
    check_encoder_block(xml, "OMX.xring.video.encoder.hevc", "video/hevc");

    /* Decoders & honest AC3 preserved */
    CHECK(strstr(xml, "codecName=\"OMX.xring.video.decoder.avc\"") != NULL, "dec avc intact");
    CHECK(strstr(xml, "codecName=\"OMX.xring.video.decoder.hevc\"") != NULL, "dec hevc intact");
    CHECK(strstr(xml, "codecName=\"OMX.xring.video.decoder.vp9\"") != NULL, "dec vp9 intact");
    CHECK(strstr(xml, "codecName=\"OMX.xring.video.decoder.av1\"") != NULL, "dec av1 intact");
    CHECK(strstr(xml, "codecName=\"OH.Media.Codec.Decoder.Audio.AC3\"") != NULL, "ac3 intact");
    CHECK(strstr(xml, "audio/eac3") == NULL && strstr(xml, "audio/ac4") == NULL, "no unbacked eac3/ac4");
    CHECK(strstr(xml, "\xc2\xb7") == NULL && strstr(xml, "\xe3\x83\xbb") == NULL, "zero middot chars");
    free(xml);
}

/* ---- Test 2: Spec, MB/s, 128 MiB DMA-BUF budget & overflow guards ---- */

static void test_2_spec_and_budget_guards(void)
{
    uint64_t fb = 0u;
    CHECK(dijun_vpu_enc_validate_spec_and_budget(1280u, 720u, 240u, 120000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == 0 &&
          fb > 0u && fb <= DIJUN_VPU_ENC_MAX_FRAME_BYTES, "720p@240 NV12 accepted");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(1920u, 1080u, 240u, 180000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == 0, "1080p@240 accepted");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 120u, 240000000u,
                                                 DIJUN_VPU_FMT_P010, 0u, 0u, &fb) == 0, "4K@120 P010 240M accepted");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(7680u, 4320u, 30u, 240000000u,
                                                 DIJUN_VPU_FMT_P010, 0u, 0u, &fb) == 0 &&
          fb <= DIJUN_VPU_ENC_MAX_FRAME_BYTES, "7680x4320@30 P010 240M accepted");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(7680u, 4320u, 60u, 240000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == 0, "7680x4320@60 within 7.86M MB/s");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(8192u, 4320u, 30u, 240000000u,
                                                 DIJUN_VPU_FMT_P010, 0u, 0u, &fb) == 0 &&
          fb == 106168320ULL, "8192x4320@30 P010 == 101.25 MiB");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(4320u, 7680u, 30u, 240000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == 0,
          "portrait 4320x7680@30 accepted");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(513u, 515u, 60u, 24000000u,
                                                 DIJUN_VPU_FMT_RGBA8888, 513u * 4u + 12u, 0u, &fb) == 0,
          "odd RGB32 screen-record frame accepted");

    /* Rejects */
    CHECK(dijun_vpu_enc_validate_spec_and_budget(8192u, 4320u, 60u, 240000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == -ERANGE, "8192x4320@60 > MB/s rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 241u, 100000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == -EINVAL, "fps=241 rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 0u, 100000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == -EINVAL, "fps=0 rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(1921u, 1080u, 60u, 20000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == -EINVAL, "odd width rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(8194u, 4320u, 30u, 100000000u,
                                                 DIJUN_VPU_FMT_NV12, 0u, 0u, &fb) == -EINVAL, "width>8192 rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 60u, 240000001u,
                                                 DIJUN_VPU_FMT_P010, 0u, 0u, &fb) == -EINVAL, "bitrate>240M rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 60u, 100000000u,
                                                 DIJUN_VPU_FMT_P010, 3840u, 2160u, &fb) == -EINVAL, "short stride rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 60u, 100000000u,
                                                 DIJUN_VPU_FMT_NV12, 3840u, 2158u, &fb) == -EINVAL, "short slice_h rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 60u, 100000000u,
                                                 DIJUN_VPU_FMT_P010, UINT32_MAX, UINT32_MAX, &fb) == -EOVERFLOW ||
          dijun_vpu_enc_validate_spec_and_budget(3840u, 2160u, 60u, 100000000u,
                                                 DIJUN_VPU_FMT_P010, UINT32_MAX, UINT32_MAX, &fb) == -ERANGE,
          "UINT32_MAX stride*slice overflow rejected");
    CHECK(dijun_vpu_enc_validate_spec_and_budget(8192u, 4320u, 30u, 240000000u,
                                                 DIJUN_VPU_FMT_P010, 32768u, 4320u, &fb) == -ERANGE,
          ">128 MiB frame budget rejected");

    CHECK(dijun_vpu_clamp_bitrate_ex(240000000u, 3840u, 120u) == 240000000u, "clamp keeps 240M");
    CHECK(dijun_vpu_clamp_bitrate_ex(300000000u, 7680u, 30u) == 240000000u, "clamp caps >240M");

    /* reserved_v2 VUI + SpatialDap profile packing */
    uint32_t p84 = dijun_vpu_pack_vui_dyn_hdr_u32(9u, 18u, 9u, 0u, 0u, DIJUN_DYN_HDR_ENC_PROFILE_8_4);
    uint32_t p81 = dijun_vpu_pack_vui_dyn_hdr_u32(9u, 16u, 9u, 0u, 0u, DIJUN_DYN_HDR_ENC_PROFILE_8_1);
    uint32_t pbad = dijun_vpu_pack_vui_dyn_hdr_u32(9u, 18u, 9u, 0u, 0u, 99u);
    uint8_t vp = 0u, vt = 0u, vm = 0u, vfr = 1u, vhm = 3u;
    CHECK(dijun_vpu_unpack_vui_u32(p84, &vp, &vt, &vm, &vfr, &vhm) == 1 &&
          vp == 9u && vt == 18u && vm == 9u && vfr == 0u &&
          dijun_vpu_unpack_dyn_hdr_profile_u32(p84) == DIJUN_DYN_HDR_ENC_PROFILE_8_4,
          "reserved_v2 packs P8.4 + BT.2020 HLG cleanly");
    CHECK(dijun_vpu_unpack_dyn_hdr_profile_u32(p81) == DIJUN_DYN_HDR_ENC_PROFILE_8_1,
          "reserved_v2 packs P8.1 cleanly");
    CHECK(dijun_vpu_unpack_dyn_hdr_profile_u32(pbad) == 0xFFu,
          "reserved_v2 flags invalid profile");
    CHECK(dijun_vpu_unpack_dyn_hdr_profile_u32(dijun_vpu_pack_vui_u32(9u, 18u, 9u, 0u, 0u)) ==
          DIJUN_DYN_HDR_ENC_PROFILE_NONE, "legacy packed VUI decodes as non-SpatialDap");
}

/* ---- Test 3: SpatialDap Vision 10-bit RPU + CRC32 + escaping + mock VC8000E ---- */

static void test_3_spatial_dap_rpu_and_mock_venc(void)
{
    /* Config validation matrix */
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == 0, "P8.4 HEVC P010 HLG valid");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_1,
                                          9u, 16u, 9u, 0u) == 0, "P8.1 HEVC P010 PQ valid");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_AVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == -ENOTSUP, "SpatialDap on H.264 rejected");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_NV12, 8u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == -EINVAL, "SpatialDap 8-bit NV12 rejected");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 16u, 9u, 0u) == -EINVAL, "P8.4 with PQ rejected");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_1,
                                          9u, 18u, 9u, 0u) == -EINVAL, "P8.1 with HLG rejected");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 1u) == -EINVAL, "SpatialDap full-range rejected");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          3840u, 2160u, 5u,
                                          9u, 18u, 9u, 0u) == -ENOTSUP, "Profile 5 encode rejected");
    /* P0-2: long/short-side 8K & portrait 8K validation */
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          8192u, 4320u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == 0, "8192x4320 SpatialDap valid");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          4320u, 7680u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == 0, "portrait 4320x7680 SpatialDap valid");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          4320u, 8192u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == 0, "portrait 4320x8192 SpatialDap valid");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          8194u, 4320u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == -EINVAL, "8194x4320 SpatialDap rejected");
    CHECK(dijun_vpu_dyn_hdr_validate_enc_cfg(DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u,
                                          4322u, 8192u, DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                          9u, 18u, 9u, 0u) == -EINVAL, "4322x8192 SpatialDap rejected");

    /* Build & verify Profile 8.4 and 8.1 NAL_UNSPEC62 */
    uint8_t rpu84[128], rpu81[128];
    size_t len84 = 0u, len81 = 0u;
    CHECK(dijun_vpu_rpu_build_profile8_passthrough_nal(DIJUN_DYN_HDR_ENC_PROFILE_8_4,
                                                       rpu84, sizeof(rpu84), &len84) == 0,
          "build P8.4 NAL62");
    CHECK(len84 >= 40u &&
          rpu84[0] == 0x00u && rpu84[1] == 0x00u && rpu84[2] == 0x00u && rpu84[3] == 0x01u &&
          rpu84[4] == 0x7Cu && rpu84[5] == 0x01u && rpu84[6] == 0x19u,
          "P8.4 includes complete rpu_data_mapping() and starts with 00 00 00 01 7c 01 19");

    struct dijun_vpu_dyn_hdr_rpu_info info;
    CHECK(dijun_vpu_rpu_validate_and_parse(rpu84, len84, 1, &info) == 0 &&
          info.valid == 1u && info.crc_ok == 1u &&
          info.detected_profile == 84u && info.ext_mapping_idc_0_4 == 4u &&
          info.disable_residual_flag == 1u,
          "P8.4 CRC32/MPEG-2 + profile parse round-trip");

    CHECK(dijun_vpu_rpu_build_profile8_passthrough_nal(DIJUN_DYN_HDR_ENC_PROFILE_8_1,
                                                       rpu81, sizeof(rpu81), &len81) == 0,
          "build P8.1 NAL62");
    CHECK(dijun_vpu_rpu_validate_and_parse(rpu81, len81, 1, &info) == 0 &&
          info.valid == 1u && info.crc_ok == 1u &&
          info.detected_profile == 81u && info.ext_mapping_idc_0_4 == 1u,
          "P8.1 CRC32/MPEG-2 + profile parse round-trip");

    /* Emulation prevention escaping test: embed raw 00 00 00 02 in RBSP */
    uint8_t raw_rbsp[64];
    size_t rpos = 0u;
    memcpy(raw_rbsp, rpu84 + 6u, len84 - 6u - 5u); /* Wait: handle escaped payload if any */
    /* Better: craft clean RBSP with prefix 0x19 + 4 bytes from rpu84 header + zeros + CRC */
    uint8_t esc_in[32];
    memset(esc_in, 0, sizeof(esc_in));
    esc_in[0] = 0x19u;
    /* rpu_type=2 (000010), rpu_fmt=18 (00000010010), vdr_prof=2 (0010), level=0 (0000), seq=0 */
    esc_in[1] = 0x08u; /* 000010 00 */
    esc_in[2] = 0x09u; /* 00001001 */
    esc_in[3] = 0x02u; /* 0 0010 000 */
    esc_in[4] = 0x00u; /* embedded 00 00 00 02 pattern */
    esc_in[5] = 0x00u;
    esc_in[6] = 0x00u;
    esc_in[7] = 0x02u;
    esc_in[8] = 0x00u;
    esc_in[9] = 0x00u;
    esc_in[10] = 0x01u;
    uint32_t ecrc = dijun_vpu_rpu_crc32_mpeg2(esc_in + 1u, 10u);
    esc_in[11] = (uint8_t)(ecrc >> 24);
    esc_in[12] = (uint8_t)(ecrc >> 16);
    esc_in[13] = (uint8_t)(ecrc >> 8);
    esc_in[14] = (uint8_t)(ecrc);
    esc_in[15] = 0x80u;
    rpos = 16u;
    uint8_t esc_out[64];
    size_t esc_out_len = 0u;
    CHECK(dijun_vpu_rpu_encapsulate_nal62(esc_in, rpos, 0u, 1, esc_out, sizeof(esc_out), &esc_out_len) == 0,
          "encapsulate RBSP containing 00 00 00 / 00 00 01");
    int found_unescaped_sc = 0;
    for (size_t i = 6u; i + 2u < esc_out_len; i++) {
        if (esc_out[i] == 0x00u && esc_out[i + 1u] == 0x00u && esc_out[i + 2u] <= 0x01u) {
            found_unescaped_sc = 1;
        }
    }
    CHECK(!found_unescaped_sc && esc_out_len > rpos + 6u, "EBSP inserted 0x03 prevention bytes");
    CHECK(dijun_vpu_rpu_validate_and_parse(esc_out, esc_out_len, 1, &info) == 0 && info.crc_ok == 1u,
          "escaped EBSP round-trips CRC32 check");
    uint8_t framed_unescaped[32];
    framed_unescaped[0] = 0x00u; framed_unescaped[1] = 0x00u;
    framed_unescaped[2] = 0x00u; framed_unescaped[3] = 0x01u;
    framed_unescaped[4] = 0x7Cu; framed_unescaped[5] = 0x01u;
    memcpy(framed_unescaped + 6u, esc_in, rpos);
    CHECK(dijun_vpu_rpu_validate_and_parse(framed_unescaped, 6u + rpos, 1, &info) == -EPROTO,
          "unescaped 00 00 00/01 inside framed NAL_UNSPEC62 rejected");

    /* P0-4: strict EBSP 00 00 02 rejection, HEVC NAL header bit checks, truncated mapping rejection */
    uint8_t bad_ebsp_02[] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x02, 0x00, 0x00, 0x02, 0x80
    };
    CHECK(dijun_vpu_rpu_validate_and_parse(bad_ebsp_02, sizeof(bad_ebsp_02), 0, &info) == -EPROTO,
          "unescaped 00 00 02 inside EBSP rejected per H.265 7.4.1");
    uint8_t bad_forbidden[] = { 0x00, 0x00, 0x00, 0x01, 0xFC, 0x01, 0x19, 0x08, 0x09, 0x02, 0x80 };
    CHECK(dijun_vpu_rpu_validate_and_parse(bad_forbidden, sizeof(bad_forbidden), 0, &info) == -EPROTO,
          "forbidden_zero_bit=1 (0xFC 0x01) rejected");
    uint8_t bad_layer[] = { 0x00, 0x00, 0x00, 0x01, 0x7D, 0x01, 0x19, 0x08, 0x09, 0x02, 0x80 };
    CHECK(dijun_vpu_rpu_validate_and_parse(bad_layer, sizeof(bad_layer), 0, &info) == -EPROTO,
          "nuh_layer_id!=0 (0x7D 0x01) rejected");
    uint8_t bad_tid[] = { 0x00, 0x00, 0x00, 0x01, 0x7C, 0x02, 0x19, 0x08, 0x09, 0x02, 0x80 };
    CHECK(dijun_vpu_rpu_validate_and_parse(bad_tid, sizeof(bad_tid), 0, &info) == -EPROTO,
          "nuh_temporal_id_plus1!=1 (0x7C 0x02) rejected");
    /* Truncated Profile 8 with seq_pres=1, use_prev=0 and missing rpu_data_mapping() */
    uint8_t trunc_map[32];
    memset(trunc_map, 0, sizeof(trunc_map));
    /* Copy NAL header + 0x19 + Profile 8 seq_info header (10 bytes, strictly truncated before mapping) */
    memcpy(trunc_map, rpu84, 16u);
    size_t tr_pay_len = 9u; /* bytes [7..15] */
    uint32_t tcrc = dijun_vpu_rpu_crc32_mpeg2(trunc_map + 7u, tr_pay_len);
    trunc_map[16] = (uint8_t)(tcrc >> 24); trunc_map[17] = (uint8_t)(tcrc >> 16);
    trunc_map[18] = (uint8_t)(tcrc >> 8);  trunc_map[19] = (uint8_t)(tcrc);
    trunc_map[20] = 0x80u;
    CHECK(dijun_vpu_rpu_validate_and_parse(trunc_map, 21u, 1, &info) == -EPROTO,
          "truncated seq_pres=1 use_prev=0 without rpu_data_mapping rejected");

    /* R2 P0 cross-validation: independent SpatialDap Vision vectors generated by dyn_hdr_tool 2.3.4
     * (NOT produced by dijun_vpu_rpu_build_profile8_passthrough_nal):
     *   - ref P8.4 HLG (378B): curve0=7-pivot order-2 Polynomial (no linear_interp_flag),
     *                          curve1/curve2=order-3 MMR (mapping_idc==1), vdr_dm_data + CRC32 0x425f2689
     *   - ref P8.1 PQ  (143B): 3-component identity linear Polynomial + vdr_dm_data + CRC32 0xa3c503f3 */
    static const uint8_t k_dyn_hdr_tool_ref_p84_nal62[378] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x08, 0x40, 0x61, 0x36, 0x50, 0x6e, 0x20,
        0x3f, 0x11, 0x4e, 0x64, 0x01, 0x00, 0x09, 0x41, 0x00, 0x20, 0x07, 0x80, 0x1f, 0xfc, 0x00, 0xff,
        0xfa, 0x7e, 0x6f, 0xec, 0x17, 0xf2, 0x63, 0x73, 0xca, 0x9a, 0x60, 0xa7, 0xf8, 0xbb, 0xc1, 0x4f,
        0x24, 0x2c, 0x2b, 0xba, 0x6c, 0xfa, 0x94, 0x1a, 0x97, 0xd1, 0x75, 0xa0, 0x7c, 0x62, 0x19, 0xaa,
        0x81, 0x64, 0xae, 0x7e, 0x11, 0x62, 0x8b, 0xae, 0x32, 0xbe, 0x73, 0xaf, 0x0b, 0x4a, 0x33, 0x19,
        0x18, 0x30, 0xb8, 0xa1, 0x8d, 0x33, 0x55, 0x03, 0xac, 0x32, 0x64, 0x02, 0x02, 0x59, 0x0a, 0x28,
        0x34, 0xef, 0x60, 0xc0, 0x1e, 0xe8, 0x13, 0x40, 0x04, 0x15, 0x28, 0xc0, 0x28, 0x1c, 0x1d, 0xb7,
        0x00, 0x03, 0xe9, 0x2f, 0xde, 0x00, 0x22, 0x5c, 0xfd, 0xc0, 0x52, 0x23, 0x19, 0xce, 0xc0, 0xaa,
        0x9d, 0x96, 0xf8, 0x5f, 0xd0, 0xb1, 0x39, 0xb8, 0x84, 0x1f, 0x3a, 0x80, 0x2b, 0x21, 0xf1, 0x40,
        0x4a, 0x72, 0x00, 0xc0, 0x66, 0x0f, 0x03, 0x83, 0xfd, 0x4b, 0x02, 0xec, 0x67, 0x0d, 0x99, 0x1b,
        0xb4, 0xe3, 0xdd, 0xf8, 0x94, 0x2c, 0xbe, 0xbb, 0xa0, 0x65, 0xc1, 0x27, 0xc0, 0x24, 0xc2, 0x02,
        0xe0, 0xfe, 0x5a, 0xda, 0xd8, 0xe2, 0xff, 0x96, 0xd8, 0xc4, 0x3c, 0x71, 0x2d, 0x31, 0x1a, 0xe6,
        0x68, 0x0e, 0x9b, 0xf4, 0x98, 0x09, 0xef, 0x95, 0x58, 0x28, 0xb7, 0xe7, 0x40, 0x04, 0x02, 0xf2,
        0x50, 0xd1, 0xed, 0x28, 0x14, 0x9b, 0xd4, 0x70, 0xbe, 0x8d, 0xec, 0x02, 0x2a, 0x93, 0x0d, 0x1a,
        0xfa, 0x51, 0x54, 0xb4, 0xc2, 0xb4, 0x4e, 0x74, 0xc7, 0xc6, 0x9c, 0x97, 0x94, 0x6f, 0x80, 0x0b,
        0x05, 0x23, 0x95, 0x20, 0x30, 0x27, 0xa6, 0x43, 0xad, 0x79, 0xe0, 0x49, 0x96, 0xd6, 0x64, 0x18,
        0xcb, 0xe6, 0xb1, 0x18, 0x44, 0x8a, 0x39, 0x68, 0x18, 0x23, 0xba, 0x40, 0x88, 0xf6, 0x1b, 0x47,
        0x0a, 0x87, 0x68, 0x44, 0xd8, 0x71, 0x4d, 0x12, 0xb3, 0x00, 0x00, 0x1a, 0xf5, 0x12, 0xb3, 0x7c,
        0xfe, 0x75, 0x8e, 0x12, 0xb3, 0x22, 0x65, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x04, 0x00,
        0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0x0e, 0x1b, 0x11, 0x21, 0x80, 0xc3, 0x05, 0x2f,
        0x18, 0x47, 0x02, 0x8a, 0x00, 0x00, 0x03, 0x00, 0xd3, 0x1f, 0x2d, 0x7f, 0xff, 0x80, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x30, 0x10, 0x3e, 0xc0, 0x70, 0xa9, 0x80, 0x10,
        0x0a, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x24, 0x18, 0x0f, 0xa0, 0x00,
        0x04, 0x0f, 0xa0, 0x06, 0x40, 0x42, 0x5f, 0x26, 0x89, 0x80,
    };
    static const uint8_t k_dyn_hdr_tool_ref_p81_nal62[143] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x08, 0x40, 0x61, 0x36, 0x50, 0x6f, 0x00,
        0x3f, 0xf8, 0x01, 0xff, 0xc0, 0x0f, 0xff, 0xd0, 0x00, 0x00, 0x08, 0x00, 0x00, 0x06, 0x80, 0x00,
        0x00, 0x40, 0x00, 0x00, 0x34, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x03, 0x01, 0xa2, 0x56, 0x60,
        0x00, 0x03, 0x5e, 0xa2, 0x56, 0x6f, 0x9f, 0xce, 0xb1, 0xc2, 0x56, 0x64, 0x4c, 0xa0, 0x00, 0x00,
        0x10, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x03, 0x01, 0xc3,
        0x62, 0x24, 0x30, 0x18, 0x60, 0xa5, 0xe3, 0x08, 0xe0, 0x51, 0x40, 0x00, 0x00, 0x1a, 0x63, 0xe5,
        0xaf, 0xff, 0xf0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x06, 0x02, 0x00,
        0xf8, 0x0e, 0x15, 0x30, 0x10, 0x0a, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
        0x24, 0x18, 0x0f, 0xa0, 0x00, 0x04, 0x0f, 0xa0, 0x06, 0x40, 0xa3, 0xc5, 0x03, 0xf3, 0x80,
    };
    static const uint8_t k_bad_interleaved_rpu_nal62[51] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x10, 0x40, 0x61, 0x30, 0x21, 0xb0, 0x4f,
        0x00, 0x3f, 0xfd, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x40, 0x0f, 0xff, 0x40, 0x00, 0x00,
        0x20, 0x00, 0x00, 0x10, 0x03, 0xff, 0xd0, 0x00, 0x00, 0x08, 0x00, 0x00, 0x03, 0x00, 0x61, 0x5b,
        0xaa, 0x7c, 0x80,
    };
    static const uint8_t k_dyn_12b_denom16_poly2_mmr_nal62[73] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x10, 0x40, 0x45, 0x14, 0x08, 0x6c, 0x13,
        0xc0, 0x03, 0xff, 0xe0, 0x01, 0xff, 0xf0, 0x00, 0xff, 0xfe, 0xa0, 0x00, 0x10, 0x00, 0x08, 0x00,
        0x02, 0x20, 0x00, 0x10, 0x00, 0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x80, 0x00,
        0x40, 0x00, 0x11, 0x00, 0x00, 0x80, 0x00, 0x40, 0x00, 0x20, 0x00, 0x10, 0x00, 0x08, 0x00, 0x04,
        0x00, 0x02, 0x00, 0x00, 0x16, 0xdc, 0x64, 0xb3, 0x80,
    };
    static const uint8_t k_dyn_float_rpu_nal62[56] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x10, 0x4a, 0x60, 0x43, 0x60, 0x9e, 0x00,
        0x7f, 0xf0, 0x03, 0xff, 0x80, 0x1f, 0xff, 0x80, 0x00, 0x00, 0x03, 0x00, 0x0f, 0xe0, 0x00, 0x00,
        0x30, 0x00, 0x00, 0x03, 0x00, 0x01, 0xfc, 0x00, 0x00, 0x06, 0x00, 0x00, 0x03, 0x00, 0x00, 0x3f,
        0x80, 0x00, 0x00, 0x67, 0xe5, 0x0c, 0x09, 0x80,
    };
    static const uint8_t k_bad_lin_interp_nal62[51] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x10, 0x40, 0x61, 0x30, 0x21, 0xb0, 0x4f,
        0x00, 0x3f, 0xf8, 0x01, 0xff, 0xc0, 0x0f, 0xff, 0xf0, 0x00, 0x00, 0x08, 0x00, 0x00, 0x06, 0x80,
        0x00, 0x00, 0x40, 0x00, 0x00, 0x34, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x03, 0x00, 0x92, 0x6d,
        0xe7, 0x57, 0x80,
    };
    static const uint8_t k_bad_multipart_nal62[54] = {
        0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x19, 0x08, 0x09, 0x10, 0x40, 0x61, 0x30, 0x21, 0xb0, 0x4f,
        0x00, 0x3f, 0xf8, 0x01, 0xff, 0xc0, 0x0f, 0xfd, 0x74, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x03,
        0x01, 0xa0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x03,
        0x00, 0x74, 0xd2, 0x42, 0x6c, 0x80,
    };
    CHECK(dijun_vpu_rpu_validate_and_parse(k_dyn_hdr_tool_ref_p84_nal62, sizeof(k_dyn_hdr_tool_ref_p84_nal62), 1, &info) == 0 &&
          info.valid == 1u && info.crc_ok == 1u && info.crc32_expected == 0x425f2689u &&
          info.vdr_rpu_profile == 1u && info.disable_residual_flag == 1u,
          "dyn_hdr_tool 2.3.4 ref P8.4 HLG (poly order2 + 2x MMR order3) parses & passes CRC32");
    CHECK(dijun_vpu_rpu_validate_and_parse(k_dyn_hdr_tool_ref_p81_nal62, sizeof(k_dyn_hdr_tool_ref_p81_nal62), 1, &info) == 0 &&
          info.valid == 1u && info.crc_ok == 1u && info.crc32_expected == 0xa3c503f3u &&
          info.vdr_rpu_profile == 1u && info.disable_residual_flag == 1u,
          "dyn_hdr_tool 2.3.4 ref P8.1 PQ (identity linear mapping) parses & passes CRC32");
    CHECK(dijun_vpu_rpu_validate_and_parse(k_dyn_12b_denom16_poly2_mmr_nal62, sizeof(k_dyn_12b_denom16_poly2_mmr_nal62), 1, &info) == 0 &&
          info.valid == 1u && info.crc_ok == 1u && info.detected_profile == 84u,
          "dynamic 12-bit BL + coef_log2_denom=16 + poly2 + MMR parses validly");
    CHECK(dijun_vpu_rpu_validate_and_parse(k_dyn_float_rpu_nal62, sizeof(k_dyn_float_rpu_nal62), 1, &info) == 0 &&
          info.valid == 1u && info.crc_ok == 1u && info.detected_profile == 84u,
          "dynamic coef_data_type=1 (32-bit float) parses validly");
    CHECK(dijun_vpu_rpu_validate_and_parse(k_bad_interleaved_rpu_nal62, sizeof(k_bad_interleaved_rpu_nal62), 1, &info) == -EPROTO,
          "legacy interleaved pivot/coef layout (missing partitions) rejected");
    CHECK(dijun_vpu_rpu_validate_and_parse(k_bad_lin_interp_nal62, sizeof(k_bad_lin_interp_nal62), 1, &info) == -EPROTO,
          "linear_interp_flag=1 rejected per FFmpeg dyn_hdr_rpudec.c");
    CHECK(dijun_vpu_rpu_validate_and_parse(k_bad_multipart_nal62, sizeof(k_bad_multipart_nal62), 1, &info) == -ENOTSUP,
          "multi-partition num_x_partitions_minus1=1 rejected with -ENOTSUP");

    /* Adversarial rejections */
    uint8_t bad_crc[128];
    memcpy(bad_crc, rpu84, len84);
    bad_crc[len84 - 2u] ^= 0x01u;
    CHECK(dijun_vpu_rpu_validate_and_parse(bad_crc, len84, 1, &info) == -EBADMSG, "corrupt CRC rejected");

    uint8_t wrong_nal[] = { 0x00, 0x00, 0x00, 0x01, 0x4e, 0x01, 0x19, 0x08, 0x09, 0x02, 0x80 };
    CHECK(dijun_vpu_rpu_validate_and_parse(wrong_nal, sizeof(wrong_nal), 0, &info) == -EPROTO,
          "non-UNSPEC62 NAL rejected");
    uint8_t no_prefix[] = { 0x00, 0x00, 0x00, 0x01, 0x7c, 0x01, 0x20, 0x08, 0x09, 0x02, 0x80 };
    CHECK(dijun_vpu_rpu_validate_and_parse(no_prefix, sizeof(no_prefix), 0, &info) == -EPROTO,
          "missing 0x19 prefix rejected");
    CHECK(dijun_vpu_rpu_validate_and_parse(rpu84, 4u, 1, &info) == -EINVAL, "truncated RPU rejected");
    CHECK(dijun_vpu_rpu_encapsulate_nal62(rpu84, len84, 81u, 1, esc_out, sizeof(esc_out), &esc_out_len) == -EPROTO,
          "profile mismatch rejected");
    CHECK(dijun_vpu_rpu_encapsulate_nal62(rpu84, len84, 84u, 1, esc_out, 16u, &esc_out_len) == -EMSGSIZE,
          "short out_cap rejected");
    uint8_t big_rpu[DIJUN_VPU_MAX_RPU_BYTES + 16u];
    memset(big_rpu, 0, sizeof(big_rpu));
    CHECK(dijun_vpu_rpu_validate_and_parse(big_rpu, sizeof(big_rpu), 0, &info) == -EINVAL,
          "oversized >4096 RPU rejected");

    /* End-to-end mock VC8000E 4K@60 SpatialDap Vision Profile 8.4 session */
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    init_mock_ops(&sops, &hops);
    struct dijun_vpu_hw_ctx ctx;
    CHECK(dijun_vpu_hw_ctx_init(&ctx, &sops, &hops, mock_log_cb, 1) == 0, "hw_ctx_init for SpatialDap");
    CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "/nonexistent/wave_c2_no_thermal.conf") == 0,
          "set absent thermal path");

    struct dijun_vpu_create_req_v2 creq;
    memset(&creq, 0, sizeof(creq));
    creq.codec_type = DIJUN_VPU_CODEC_HEVC;
    creq.is_encoder = 1u;
    creq.width = 3840u;
    creq.height = 2160u;
    creq.bitrate = 120000000u;
    creq.fps = 60u;
    creq.color_format = DIJUN_VPU_FMT_P010;
    creq.bit_depth = 10u;
    creq.flags = DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_HDR_HLG;
    creq.reserved_v2 = dijun_vpu_pack_vui_dyn_hdr_u32(9u, 18u, 9u, 0u, 0u, DIJUN_DYN_HDR_ENC_PROFILE_8_4);

    struct dijun_vpu_hw_session *sess = NULL;
    struct dijun_vpu_create_resp_v2 cresp;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL,
          "create 4K60 SpatialDap P8.4 session");
    if (sess) {
        CHECK(g_mock.last_init_codec == DIJUN_VCENC_CODEC_HEVC &&
              g_mock.last_init_profile == 2u &&
              g_mock.last_init_bit_depth == 10u &&
              g_mock.last_init_width == 3840u &&
              g_mock.last_init_height == 2160u,
              "VC8000E initialized as HEVC Main10 10-bit 4K");
        CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 81u, rpu81, len81, 1) == -EPROTO,
              "reject P8.1 RPU on P8.4 session");
        CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, rpu84, len84, 1) == 0,
              "stage valid P8.4 RPU");

        size_t in_sz = (size_t)cresp.stride * (size_t)cresp.slice_height * 3u / 2u;
        int in_fd = create_memfd_sized(in_sz);
        int out_fd = create_memfd_sized(DIJUN_VPU_MAX_PKT_BYTES_V2);
        CHECK(in_fd >= 0 && out_fd >= 0, "create memfds for 4K60 P010");
        if (in_fd >= 0 && out_fd >= 0) {
            struct dijun_vpu_process_req_v2 preq;
            struct dijun_vpu_process_resp_v2 presp;
            memset(&preq, 0, sizeof(preq));
            preq.width = 3840u;
            preq.height = 2160u;
            preq.in_bytes_used = (uint32_t)in_sz;
            preq.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
            preq.timestamp_us = 0;

            /* Frame 0: RPU injected as suffix NAL, VPS/SPS/PPS stay at offset 0 */
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0,
                  "encode SpatialDap frame 0");
            CHECK((presp.out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) != 0u &&
                  (presp.out_flags & DIJUN_VPU_FLAG_BT2020) != 0u &&
                  (presp.out_flags & DIJUN_VPU_FLAG_HDR_HLG) != 0u &&
                  presp.rpu_len == 0u,
                  "frame 0 sets RPU_ATTACHED|BT2020|HLG and keeps wire rpu_len==0");
            uint8_t *om = (uint8_t *)mmap(NULL, presp.out_bytes_written, PROT_READ, MAP_SHARED, out_fd, 0);
            if (om != MAP_FAILED) {
                CHECK(om[0] == 0x00u && om[1] == 0x00u && om[2] == 0x00u && om[3] == 0x01u &&
                      ((om[4] >> 1) & 0x3Fu) == 32u,
                      "VPS stays at AU offset 0 for OHOS Mpeg4Muxer");
                struct dijun_vpu_bs_scan_info scan;
                dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_HEVC, om, presp.out_bytes_written, &scan);
                CHECK(scan.vui_present == 1u && scan.color_primaries == 9u &&
                      scan.transfer_char == 18u && scan.matrix_coeffs == 9u &&
                      scan.full_range == 0u && scan.rpu_len == len84,
                      "scanned AU has BT.2020 HLG VUI + exact NAL_UNSPEC62 RPU suffix");
                CHECK(scan.rpu_len > 0u &&
                      dijun_vpu_rpu_validate_and_parse(om + scan.rpu_offset, scan.rpu_len, 1, &info) == 0 &&
                      info.detected_profile == 84u && info.crc_ok == 1u,
                      "AU-embedded RPU passes CRC32/MPEG-2 check");
                munmap(om, presp.out_bytes_written);
            } else {
                CHECK(0, "mmap out_fd failed");
            }

            /* Frame 1: no pending RPU -> MUST NOT falsely claim RPU_ATTACHED */
            preq.timestamp_us = 16667;
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                  (presp.out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) == 0u,
                  "frame 1 without RPU does not claim RPU_ATTACHED");

            /* Stage RPU then flush -> stale RPU cleared */
            CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, rpu84, len84, 1) == 0, "stage RPU before flush");
            CHECK(dijun_vpu_hw_flush(sess, 0x3u) == 0, "flush encoder");
            preq.timestamp_us = 33334;
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                  (presp.out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) == 0u,
                  "flush clears pending RPU");

            /* P1-1: failed set_dyn_hdr_rpu clears previously staged pending RPU */
            CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, rpu84, len84, 1) == 0 &&
                  sess->hw_dyn_hdr_has_pending_rpu == 1u, "stage valid RPU before bad stage");
            CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, bad_crc, len84, 1) == -EBADMSG &&
                  sess->hw_dyn_hdr_has_pending_rpu == 0u && sess->hw_dyn_hdr_pending_rpu_len == 0u,
                  "failed set_dyn_hdr_rpu clears stale pending RPU");

            /* P1-1: RPU injection -ENOSPC clears pending RPU, keeps hw_pic_cnt, arms force_next_idr */
            CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, rpu84, len84, 1) == 0,
                  "stage valid RPU for -ENOSPC check");
            uint32_t pic_before = sess->hw_pic_cnt;
            int out_small_fd = create_memfd_sized(16384u);
            if (out_small_fd >= 0) {
                uint8_t saved_rpu[128];
                memcpy(saved_rpu, rpu84, len84);
                pthread_mutex_lock(&g_mock.mu);
                g_mock.next_au_pad_bytes = 12000u; /* > DIJUN_VCENC_MIN_OUTBUF_BYTES (11264B) */
                pthread_mutex_unlock(&g_mock.mu);
                sess->hw_dyn_hdr_has_pending_rpu = 0u;
                sess->hw_dyn_hdr_pending_rpu_len = 0u;
                preq.out_capacity = 16384u;
                preq.timestamp_us = 40000;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_small_fd, &presp) == 0,
                      "measure base AU size");
                size_t tight_cap = (size_t)presp.out_bytes_written + 8u; /* >=12000, < base+RPU */
                CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, saved_rpu, len84, 1) == 0,
                      "re-stage valid RPU for -ENOSPC");
                pic_before = sess->hw_pic_cnt;
                preq.out_capacity = (uint32_t)tight_cap;
                preq.timestamp_us = 50000;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_small_fd, &presp) == -ENOSPC &&
                      sess->hw_dyn_hdr_has_pending_rpu == 0u &&
                      sess->hw_dyn_hdr_pending_rpu_len == 0u &&
                      sess->hw_pic_cnt == pic_before &&
                      sess->hw_force_next_idr == 1,
                      "RPU inject -ENOSPC clears pending, skips pic_cnt++, sets force_next_idr");
                pthread_mutex_lock(&g_mock.mu);
                g_mock.next_au_pad_bytes = 0u;
                pthread_mutex_unlock(&g_mock.mu);
                preq.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
                close(out_small_fd);
            }
        }
        if (in_fd >= 0) close(in_fd);
        if (out_fd >= 0) close(out_fd);
        dijun_vpu_hw_session_destroy(&ctx, sess);
    }

    /* P0-2 + P1-3: session_create accepts 8192x4320 / 4320x7680 / 4320x8192 and rejects >240fps/>240M/<100k */
    memset(&creq, 0, sizeof(creq));
    creq.codec_type = DIJUN_VPU_CODEC_HEVC; creq.is_encoder = 1u;
    creq.color_format = DIJUN_VPU_FMT_NV12; creq.fps = 30u; creq.bitrate = 120000000u;
    static const uint32_t k_ok_dims[3][2] = { { 8192u, 4320u }, { 4320u, 7680u }, { 4320u, 8192u } };
    for (size_t i = 0u; i < 3u; i++) {
        creq.width = k_ok_dims[i][0]; creq.height = k_ok_dims[i][1];
        sess = NULL;
        CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL,
              "8K landscape/portrait session_create accepted");
        if (sess) dijun_vpu_hw_session_destroy(&ctx, sess);
    }
    creq.width = 8194u; creq.height = 4320u; sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -EINVAL && sess == NULL,
          "8194x4320 session_create rejected");
    creq.width = 4322u; creq.height = 8192u; sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -EINVAL && sess == NULL,
          "4322x8192 session_create rejected");
    creq.width = 3840u; creq.height = 2160u; creq.fps = 241u; creq.bitrate = 120000000u; sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -EINVAL && sess == NULL,
          "fps=241 rejected with -EINVAL (no silent clamp)");
    creq.fps = 60u; creq.bitrate = 240000001u; sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -EINVAL && sess == NULL,
          "bitrate=240000001 rejected with -EINVAL (no silent clamp)");
    creq.fps = 60u; creq.bitrate = 50000u; sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -EINVAL && sess == NULL,
          "bitrate=50000 (<100k) rejected with -EINVAL (no silent clamp)");

    /* Non-SpatialDap SDR session rejects set_dyn_hdr_rpu */
    memset(&creq, 0, sizeof(creq));
    creq.codec_type = DIJUN_VPU_CODEC_HEVC;
    creq.is_encoder = 1u;
    creq.width = 1920u;
    creq.height = 1080u;
    creq.bitrate = 20000000u;
    creq.fps = 60u;
    creq.color_format = DIJUN_VPU_FMT_NV12;
    sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL, "create SDR session");
    if (sess) {
        CHECK(dijun_vpu_hw_enc_set_dyn_hdr_rpu(sess, 84u, rpu84, len84, 1) == -ENOTSUP,
              "SDR session rejects SpatialDap RPU injection");
        dijun_vpu_hw_session_destroy(&ctx, sess);
    }

    /* Reject SpatialDap session with H.264 */
    creq.codec_type = DIJUN_VPU_CODEC_AVC;
    creq.color_format = DIJUN_VPU_FMT_P010;
    creq.bit_depth = 10u;
    creq.flags = DIJUN_VPU_FLAG_RPU_ATTACHED;
    sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -ENOTSUP && sess == NULL,
          "H.264 SpatialDap session rejected fail-closed");

    dijun_vpu_hw_ctx_destroy(&ctx);
    pthread_mutex_destroy(&g_mock.mu);
    (void)raw_rbsp;
}

/* ---- Test 4: stock|oss dual-engine negotiation & live OSS integration ---- */

static void *oss_rc_race_worker(void *arg)
{
    dijun_vpu_oss_enc_session_t *os = (dijun_vpu_oss_enc_session_t *)arg;
    for (int i = 0; i < 120; i++) {
        struct dijun_vpu_oss_enc_rc_update u;
        memset(&u, 0, sizeof(u));
        u.rc_mode = DIJUN_VPU_OSS_RC_CBR;
        u.init_qp = 0xFFu;
        if ((i % 4) == 0) {
            u.target_bitrate_bps = 200000000u; u.fps_num = 120u; u.fps_den = 1u;
            (void)dijun_vpu_oss_enc_reconfigure_rc(os, &u);
        } else if ((i % 4) == 1) {
            u.target_bitrate_bps = 120000000u; u.fps_num = 0u; u.fps_den = 0u; /* reads cur_rc under lock */
            (void)dijun_vpu_oss_enc_reconfigure_rc(os, &u);
        } else if ((i % 4) == 2) {
            u.target_bitrate_bps = 240000001u; u.fps_num = 60u; u.fps_den = 1u;
            (void)dijun_vpu_oss_enc_reconfigure_rc(os, &u);
        } else {
            u.target_bitrate_bps = 100000000u; u.fps_num = 241u; u.fps_den = 1u;
            (void)dijun_vpu_oss_enc_reconfigure_rc(os, &u);
        }
    }
    return NULL;
}

static void test_4_dual_engine_oss(const char *oss_so, const char *repo_conf, const char *work_dir)
{
    struct dijun_vpu_engine_config cfg;
    char repo_conf_abs[4096];
    const char *use_repo_conf = realpath(repo_conf, repo_conf_abs) ? repo_conf_abs : repo_conf;
    CHECK(dijun_vpu_engine_config_load_file(use_repo_conf, &cfg) == 0 &&
          cfg.enc_engine == DIJUN_VPU_ENC_SEL_STOCK && cfg.fallback_stock == 1u &&
          strcmp(cfg.thermal_ceiling_path, DIJUN_VPU_THERMAL_CEILING_DEFAULT) == 0,
          "repo vpu_engine.conf defaults remain stock/fallback=1/default thermal");

    /* P0-3: DIJUN_VPU_THERMAL_CEILING_PATH locked strictly to official dijun_xring_thermd paths */
    const char *good_tconf = "DIJUN_VPU_ENC_ENGINE=oss\nDIJUN_VPU_THERMAL_CEILING_PATH=/data/vendor/thermal/thermal_ceiling.conf\n";
    CHECK(dijun_vpu_engine_config_parse_buffer(good_tconf, strlen(good_tconf), &cfg) == 0 &&
          strcmp(cfg.thermal_ceiling_path, DIJUN_VPU_THERMAL_CEILING_MIRROR) == 0,
          "parse official mirror DIJUN_VPU_THERMAL_CEILING_PATH");
    const char *bad_tconf = "DIJUN_VPU_THERMAL_CEILING_PATH=../escape.conf\n";
    CHECK(dijun_vpu_engine_config_parse_buffer(bad_tconf, strlen(bad_tconf), &cfg) == -EINVAL,
          "reject traversal thermal ceiling path");
    const char *spoof_tconf = "DIJUN_VPU_THERMAL_CEILING_PATH=/data/local/tmp/fake_thermal.conf\n";
    CHECK(dijun_vpu_engine_config_parse_buffer(spoof_tconf, strlen(spoof_tconf), &cfg) == -EINVAL,
          "reject non-official thermal ceiling path bypass");

    /* Pure negotiation matrix */
    enum dijun_vpu_route_decision route = DIJUN_VPU_ROUTE_STOCK;
    char reason[DIJUN_VPU_OSS_REASON_MAX];
    cfg = dijun_vpu_engine_config_default();
    cfg.enc_engine = DIJUN_VPU_ENC_SEL_OSS;
    cfg.fallback_stock = 1u;

    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 3840u, 2160u, 120u,
                                           240000000u, 0u, &route, reason, sizeof(reason)) == 0 &&
          route == DIJUN_VPU_ROUTE_OSS && strcmp(reason, "enc_oss_ok") == 0,
          "oss negotiates 4K@120@240M ok");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 1920u, 1080u, 240u,
                                           180000000u, 0u, &route, reason, sizeof(reason)) == 0 &&
          route == DIJUN_VPU_ROUTE_OSS, "oss negotiates 1080p@240 ok");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 1280u, 720u, 240u,
                                           120000000u, 0u, &route, reason, sizeof(reason)) == 0 &&
          route == DIJUN_VPU_ROUTE_OSS, "oss negotiates 720p@240 ok");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 7680u, 4320u, 30u,
                                           240000000u, 0u, &route, reason, sizeof(reason)) == 0 &&
          route == DIJUN_VPU_ROUTE_FALLBACK_STK && strcmp(reason, "enc_oss_res_gt_4k") == 0,
          "oss 8K30 fallback_stock=1 -> fallback stock");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 3840u, 2160u, 60u,
                                           120000000u, 84u, &route, reason, sizeof(reason)) == 0 &&
          route == DIJUN_VPU_ROUTE_FALLBACK_STK && strcmp(reason, "enc_oss_spatial_dap_unsupported") == 0,
          "oss SpatialDap P8.4 fallback_stock=1 -> fallback stock");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 3840u, 2160u, 60u,
                                           240000001u, 0u, &route, reason, sizeof(reason)) == -EINVAL &&
          strcmp(reason, "enc_oss_bitrate_gt_240m") == 0,
          "oss >240Mbps strictly rejected");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 1920u, 1080u, 241u,
                                           60000000u, 0u, &route, reason, sizeof(reason)) == 0 &&
          route == DIJUN_VPU_ROUTE_FALLBACK_STK && strcmp(reason, "enc_oss_fps_unsupported") == 0,
          "oss >240fps fb=1 -> fallback stock");

    cfg.fallback_stock = 0u;
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 7680u, 4320u, 30u,
                                           240000000u, 0u, &route, reason, sizeof(reason)) == -ENOTSUP &&
          strcmp(reason, "enc_oss_res_gt_4k") == 0,
          "oss 8K30 fb=0 -> strict -ENOTSUP");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 3840u, 2160u, 60u,
                                           120000000u, 84u, &route, reason, sizeof(reason)) == -ENOTSUP &&
          strcmp(reason, "enc_oss_spatial_dap_unsupported") == 0,
          "oss SpatialDap P8.4 fb=0 -> strict -ENOTSUP");
    CHECK(dijun_vpu_oss_enc_negotiate_caps(&cfg, DIJUN_VPU_OSS_CODEC_HEVC, 1920u, 1080u, 241u,
                                           60000000u, 0u, &route, reason, sizeof(reason)) == -ENOTSUP &&
          strcmp(reason, "enc_oss_fps_unsupported") == 0,
          "oss >240fps fb=0 -> strict -ENOTSUP");

    if (!oss_so || !oss_so[0] || !work_dir || !work_dir[0]) return;

    /* Live integration with real libxring_vpu_vcmd.so + mock stock VC8000E */
    char conf_txt[1024];
    snprintf(conf_txt, sizeof(conf_txt),
             "DIJUN_VPU_ENC_ENGINE=oss\n"
             "DIJUN_VPU_DEC_ENGINE=stock\n"
             "DIJUN_VPU_STILL_ENGINE=stock\n"
             "DIJUN_VPU_FALLBACK_STOCK=1\n"
             "DIJUN_VPU_OSS_LIB_PATH=%s\n"
             "DIJUN_VPU_STATUS_PATH=%s/wave_c2_vpu_status.txt\n",
             oss_so, work_dir);
    CHECK(write_file_atomic(work_dir, "wave_c2_oss_fb1.conf", conf_txt) == 0, "write oss fb=1 conf");

    char conf_path[512];
    snprintf(conf_path, sizeof(conf_path), "%s/wave_c2_oss_fb1.conf", work_dir);
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    init_mock_ops(&sops, &hops);
    struct dijun_vpu_hw_ctx ctx;
    CHECK(dijun_vpu_hw_ctx_init(&ctx, &sops, &hops, mock_log_cb, 1) == 0, "ctx_init oss");
    CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "/nonexistent/wave_c2_no_thermal.conf") == 0,
          "oss test absent thermal path");
    CHECK(ctx.oss_ctx != NULL && dijun_vpu_oss_ctx_reload_file(ctx.oss_ctx, conf_path) == 0,
          "reload oss fb=1 conf");

    /* 8K30 -> fallback to stock with exact reason */
    struct dijun_vpu_create_req_v2 creq;
    struct dijun_vpu_create_resp_v2 cresp;
    struct dijun_vpu_hw_session *sess = NULL;
    memset(&creq, 0, sizeof(creq));
    creq.codec_type = DIJUN_VPU_CODEC_HEVC;
    creq.is_encoder = 1u;
    creq.width = 7680u;
    creq.height = 4320u;
    creq.bitrate = 240000000u;
    creq.fps = 30u;
    creq.color_format = DIJUN_VPU_FMT_P010;
    creq.bit_depth = 10u;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL,
          "oss fb=1 8K30 falls back cleanly to stock");
    if (sess) {
        CHECK(sess->enc_engine == DIJUN_ENC_ENGINE_HW_VC8000E, "8K30 routed to stock VC8000E");
        struct dijun_vpu_oss_telemetry tel;
        dijun_vpu_oss_ctx_get_telemetry(ctx.oss_ctx, &tel);
        CHECK(tel.fallback_count == 1u && strcmp(tel.last_fallback_reason, "enc_oss_res_gt_4k") == 0,
              "single fallback recorded with enc_oss_res_gt_4k");
        dijun_vpu_hw_session_destroy(&ctx, sess);
    }

    /* 4K60 SpatialDap P8.4 -> fallback to stock with exact reason */
    creq.width = 3840u; creq.height = 2160u; creq.fps = 60u; creq.bitrate = 120000000u;
    creq.flags = DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_HDR_HLG;
    creq.reserved_v2 = dijun_vpu_pack_vui_dyn_hdr_u32(9u, 18u, 9u, 0u, 0u, DIJUN_DYN_HDR_ENC_PROFILE_8_4);
    sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL,
          "oss fb=1 SpatialDap P8.4 falls back cleanly to stock");
    if (sess) {
        CHECK(sess->enc_engine == DIJUN_ENC_ENGINE_HW_VC8000E, "SpatialDap P8.4 routed to stock VC8000E");
        struct dijun_vpu_oss_telemetry tel;
        dijun_vpu_oss_ctx_get_telemetry(ctx.oss_ctx, &tel);
        CHECK(tel.fallback_count == 2u && strcmp(tel.last_fallback_reason, "enc_oss_spatial_dap_unsupported") == 0,
              "single fallback recorded with enc_oss_spatial_dap_unsupported");
        dijun_vpu_hw_session_destroy(&ctx, sess);
    }

    /* Switch to fallback_stock=0 -> strict -ENOTSUP */
    snprintf(conf_txt, sizeof(conf_txt),
             "DIJUN_VPU_ENC_ENGINE=oss\n"
             "DIJUN_VPU_DEC_ENGINE=stock\n"
             "DIJUN_VPU_STILL_ENGINE=stock\n"
             "DIJUN_VPU_FALLBACK_STOCK=0\n"
             "DIJUN_VPU_OSS_LIB_PATH=%s\n"
             "DIJUN_VPU_STATUS_PATH=%s/wave_c2_vpu_status.txt\n",
             oss_so, work_dir);
    CHECK(write_file_atomic(work_dir, "wave_c2_oss_fb0.conf", conf_txt) == 0, "write oss fb=0 conf");
    snprintf(conf_path, sizeof(conf_path), "%s/wave_c2_oss_fb0.conf", work_dir);
    CHECK(dijun_vpu_oss_ctx_reload_file(ctx.oss_ctx, conf_path) == 0, "reload oss fb=0 conf");

    sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -ENOTSUP && sess == NULL,
          "oss fb=0 SpatialDap P8.4 fails closed with -ENOTSUP");
    creq.flags = 0u; creq.reserved_v2 = 0u;
    creq.width = 7680u; creq.height = 4320u; creq.fps = 30u;
    sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -ENOTSUP && sess == NULL,
          "oss fb=0 8K30 fails closed with -ENOTSUP");

    /* P1-2: High-spec OSS 4K@120 / 240M real open + RC hard-ceiling checks + thermal cooldown restore */
    creq.width = 3840u; creq.height = 2160u; creq.fps = 120u; creq.bitrate = 240000000u;
    creq.color_format = DIJUN_VPU_FMT_NV12; creq.bit_depth = 8u;
    creq.flags = 0u; creq.reserved_v2 = 0u;
    sess = NULL;
    CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL,
          "create real OSS 4K@120 @ 240M encoder session");
    if (sess) {
        CHECK(sess->enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD, "4K@120 routed to OSS VCMD engine");
        struct dijun_vpu_oss_enc_rc_update upd;
        memset(&upd, 0, sizeof(upd));
        upd.rc_mode = DIJUN_VPU_OSS_RC_CBR;
        upd.init_qp = 0xFFu;
        upd.target_bitrate_bps = 240000001u;
        upd.fps_num = 120u; upd.fps_den = 1u;
        CHECK(dijun_vpu_oss_enc_reconfigure_rc(sess->oss_enc, &upd) == -EINVAL,
              "OSS reconfigure_rc rejects >240Mbps");
        upd.target_bitrate_bps = 120000000u;
        upd.fps_num = 241u; upd.fps_den = 1u;
        CHECK(dijun_vpu_oss_enc_reconfigure_rc(sess->oss_enc, &upd) == -ENOTSUP,
              "OSS reconfigure_rc rejects >240fps");
        upd.target_bitrate_bps = 200000000u;
        upd.fps_num = 240u; upd.fps_den = 1u; /* 3840x2160 -> 32400 MB/frame * 240 = 7,776,000 <= 7,864,320; test 4096x2304? */
        /* Note: 3840x2160@240 = 7,776,000 MB/s fits 7,864,320; verify 4096x2304@240 or 200M@120 ok */
        upd.fps_num = 120u;
        CHECK(dijun_vpu_oss_enc_reconfigure_rc(sess->oss_enc, &upd) == 0,
              "OSS reconfigure_rc accepts 4K@120 @ 200Mbps");

        /* R2 P1-2: concurrent reconfigure_rc TSan race check (cur_rc read under sess->lock) */
        pthread_t rct[3];
        for (int k = 0; k < 3; k++) {
            CHECK(pthread_create(&rct[k], NULL, oss_rc_race_worker, sess->oss_enc) == 0,
                  "spawn OSS reconfigure_rc TSan worker");
        }
        for (int k = 0; k < 3; k++) pthread_join(rct[k], NULL);
        upd.target_bitrate_bps = 240000000u; upd.fps_num = 120u; upd.fps_den = 1u;
        CHECK(dijun_vpu_oss_enc_reconfigure_rc(sess->oss_enc, &upd) == 0,
              "OSS reconfigure_rc clean after concurrent TSan stress");

        size_t in_sz = (size_t)cresp.stride * (size_t)cresp.slice_height * 3u / 2u;
        int in_fd = create_memfd_sized(in_sz);
        int out_fd = create_memfd_sized(DIJUN_VPU_MAX_PKT_BYTES_V2);
        if (in_fd >= 0 && out_fd >= 0) {
            struct dijun_vpu_process_req_v2 preq;
            struct dijun_vpu_process_resp_v2 presp;
            memset(&preq, 0, sizeof(preq));
            preq.width = 3840u; preq.height = 2160u;
            preq.in_bytes_used = (uint32_t)in_sz;
            preq.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                  presp.backend_used == DIJUN_VPU_BACKEND_OSS_VCMD,
                  "OSS 4K@120 frame 0 passes at normal temp");

            /* P1-1: L2 -> L3 -> L0 cooldown restores 4K@120 / 240M on OSS */
            struct dijun_vpu_thermal_snapshot sn;
            memset(&sn, 0, sizeof(sn));
            sn.proto_version = 1u; sn.thermd_alive = 1u; sn.overall_level = 3; sn.soc_temp_mc = 84000;
            CHECK(dijun_vpu_hw_thermal_set_snapshot(&ctx, &sn) == 0, "inject L3 on OSS 4K120");
            preq.timestamp_us = 8333;
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                  (presp.out_flags & DIJUN_VPU_FLAG_THERMAL_THROTTLED) != 0u &&
                  sess->fps == 60u && sess->bitrate == 60000000u &&
                  sess->target_req_fps == 120u && sess->target_req_bitrate == 240000000u,
                  "OSS L3 throttles effective rc while preserving target_req");

            sn.overall_level = 0; sn.soc_temp_mc = 55000;
            CHECK(dijun_vpu_hw_thermal_set_snapshot(&ctx, &sn) == 0, "cool OSS 4K120 to L0");
            preq.timestamp_us = 16667;
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                  (presp.out_flags & DIJUN_VPU_FLAG_THERMAL_THROTTLED) == 0u &&
                  sess->fps == 120u && sess->bitrate == 240000000u,
                  "OSS cooldown restores full 4K@120 / 240Mbps");

            /* Inject L4 overheat mid-recording -> MUST stop OSS 4K@120 encoder gracefully */
            sn.overall_level = 4; sn.soc_temp_mc = 92000;
            CHECK(dijun_vpu_hw_thermal_set_snapshot(&ctx, &sn) == 0, "inject L4 on OSS 4K120");
            preq.timestamp_us = 25000;
            CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == -ESHUTDOWN &&
                  (presp.out_flags & (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP)) ==
                  (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP),
                  "OSS 4K@120 encoder halts on L4 overheat with EOS|THERMAL_STOP");
        }
        if (in_fd >= 0) close(in_fd);
        if (out_fd >= 0) close(out_fd);
        dijun_vpu_hw_session_destroy(&ctx, sess);
    }

    /* Check MB/s ceiling in OSS reconfigure_rc on 4096x2160 @ 240fps (34560 * 240 = 8,294,400 > 7,864,320) */
    creq.width = 4096u; creq.height = 2160u; creq.fps = 120u; creq.bitrate = 240000000u;
    dijun_vpu_hw_thermal_clear_snapshot(&ctx);
    CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "/nonexistent/wave_c2_no_thermal.conf") == 0,
          "reset absent thermal path for 4096x2160 OSS");
    sess = NULL;
    if (dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL && sess->oss_enc) {
        struct dijun_vpu_oss_enc_rc_update upd;
        memset(&upd, 0, sizeof(upd));
        upd.rc_mode = DIJUN_VPU_OSS_RC_CBR;
        upd.init_qp = 0xFFu;
        upd.target_bitrate_bps = 120000000u;
        upd.fps_num = 240u; upd.fps_den = 1u;
        CHECK(dijun_vpu_oss_enc_reconfigure_rc(sess->oss_enc, &upd) == -ERANGE,
              "OSS reconfigure_rc rejects 4096x2160@240 (>7,864,320 MB/s)");
        dijun_vpu_hw_session_destroy(&ctx, sess);
    }

    dijun_vpu_hw_ctx_destroy(&ctx);
    pthread_mutex_destroy(&g_mock.mu);
}

/* ---- Test 5: dijun_xring_thermd DTPC-v1 thermal guard + torn file + TSan ---- */

struct therm_race_arg {
    struct dijun_vpu_hw_ctx *ctx;
    atomic_int stop;
};

static void *therm_writer_thread(void *arg)
{
    struct therm_race_arg *ta = (struct therm_race_arg *)arg;
    for (int i = 0; i < 200; i++) {
        struct dijun_vpu_thermal_snapshot s;
        memset(&s, 0, sizeof(s));
        s.proto_version = 1u;
        s.thermd_alive = 1u;
        s.overall_level = i % 5;
        s.seq = (uint64_t)(i + 1);
        (void)dijun_vpu_hw_thermal_set_snapshot(ta->ctx, &s);
    }
    atomic_store(&ta->stop, 1);
    return NULL;
}

static void *therm_reader_thread(void *arg)
{
    struct therm_race_arg *ta = (struct therm_race_arg *)arg;
    uint32_t ef = 0u, eb = 0u;
    int loops = 0;
    while (!atomic_load(&ta->stop) && loops < 400) {
        (void)dijun_vpu_hw_thermal_eval(ta->ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb);
        loops++;
    }
    return NULL;
}

static void test_5_thermal_protection_and_tsan(const char *work_dir)
{
    /* Strict DTPC-v1 parser tests */
    const char *valid_dtpc =
        "proto_version=1\n"
        "thermd_alive=1\n"
        "thermd_pid=1234\n"
        "thermd_build=dijun-xring-thermd-w47-20261127\n"
        "seq=42\n"
        "timestamp_ms=999999\n"
        "owner_mode=THERMAL_ACTIVE\n"
        "overall_level=3\n"
        "soc_temp_mc=83000\n"
        "skin_temp_mc=45500\n"
        "batt_temp_mc=39000\n";
    struct dijun_vpu_thermal_snapshot parsed;
    CHECK(dijun_vpu_hw_thermal_parse_text(valid_dtpc, strlen(valid_dtpc), &parsed) == 0 &&
          parsed.valid == 1u && parsed.thermd_alive == 1u && parsed.overall_level == 3 &&
          parsed.soc_temp_mc == 83000 && parsed.skin_temp_mc == 45500 && parsed.batt_temp_mc == 39000 &&
          parsed.seq == 42u, "parse exact DTPC-v1 payload");

    const char *torn1 = "proto_version=1\n";
    const char *bad_lvl = "proto_version=1\nthermd_alive=1\noverall_level=9\n";
    const char *bad_tmp = "proto_version=1\nthermd_alive=1\noverall_level=1\nsoc_temp_mc=abc\n";
    const char *embed_nul = "proto_version=1\0thermd_alive=1\noverall_level=1\n";
    CHECK(dijun_vpu_hw_thermal_parse_text(torn1, strlen(torn1), &parsed) == -EPROTO, "torn payload rejected");
    CHECK(dijun_vpu_hw_thermal_parse_text(bad_lvl, strlen(bad_lvl), &parsed) == -EPROTO, "level=9 rejected");
    CHECK(dijun_vpu_hw_thermal_parse_text(bad_tmp, strlen(bad_tmp), &parsed) == -EPROTO, "bad temp rejected");
    CHECK(dijun_vpu_hw_thermal_parse_text(embed_nul, 45u, &parsed) == -EPROTO, "embedded NUL rejected");

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    init_mock_ops(&sops, &hops);
    struct dijun_vpu_hw_ctx ctx;
    CHECK(dijun_vpu_hw_ctx_init(&ctx, &sops, &hops, mock_log_cb, 1) == 0, "ctx_init thermal");

    /* P0-3: in_process_preflight == 0 rejects test-hook overrides with -EPERM */
    ctx.in_process_preflight = 0;
    CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "/data/local/tmp/evil.conf") == -EPERM,
          "prod ctx rejects thermal_set_path with -EPERM");
    struct dijun_vpu_thermal_snapshot dummy_s = { .proto_version = 1u, .thermd_alive = 1u, .overall_level = 0 };
    CHECK(dijun_vpu_hw_thermal_set_snapshot(&ctx, &dummy_s) == -EPERM,
          "prod ctx rejects thermal_set_snapshot with -EPERM");
    ctx.in_process_preflight = 1;
    CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "/dev/null") == -EINVAL, "reject /dev/ thermal path");
    CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "/proc/version") == -EINVAL, "reject /proc/ thermal path");

    /* Disk-backed DTPC-v1 + torn overwrite fail-closed test */
    if (work_dir && work_dir[0]) {
        char tpath[512];
        snprintf(tpath, sizeof(tpath), "%s/thermal_ceiling.conf", work_dir);
        CHECK(dijun_vpu_hw_thermal_set_path(&ctx, tpath) == 0, "set custom thermal_ceiling.conf");
        CHECK(dijun_vpu_hw_thermal_set_path(&ctx, "../bad.conf") == -EINVAL, "reject traversal thermal path");

        CHECK(write_file_atomic(work_dir, "thermal_ceiling.conf",
                                "proto_version=1\nthermd_alive=1\noverall_level=0\nsoc_temp_mc=55000\n") == 0,
              "write L0 ceiling");
        uint32_t ef = 0u, eb = 0u;
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_NONE && ef == 120u && eb == 240000000u, "L0 keeps full 4K120@240M");
        /* P0-3: unchanged file hits (st_ino, mtime, size) cache without re-reading disk */
        uint64_t reads_before = ctx.thermal_disk_reads;
        for (int k = 0; k < 10; k++) {
            (void)dijun_vpu_hw_thermal_eval(&ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb);
        }
        CHECK(ctx.thermal_disk_reads == reads_before && reads_before >= 1u,
              "repeated thermal_eval hits inode/mtime/size cache");

        CHECK(write_file_atomic(work_dir, "thermal_ceiling.conf",
                                "proto_version=1\nthermd_alive=1\noverall_level=2\nsoc_temp_mc=76000\n") == 0,
              "write L2 ceiling");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_CLAMP_BITRATE && ef == 120u && eb == 120000000u,
              "L2 clamps bitrate to 120 Mbps");

        CHECK(write_file_atomic(work_dir, "thermal_ceiling.conf",
                                "proto_version=1\nthermd_alive=1\noverall_level=3\nsoc_temp_mc=83000\n") == 0,
              "write L3 ceiling");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 7680u, 4320u, 30u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_THROTTLE_FPS && ef == 24u && eb == 60000000u,
              "L3 caps 8K to 24fps/60Mbps");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 4320u, 7680u, 30u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_THROTTLE_FPS && ef == 24u && eb == 60000000u,
              "L3 caps portrait 8K 4320x7680 to 24fps/60Mbps");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_THROTTLE_FPS && ef == 60u && eb == 60000000u,
              "L3 caps 4K to 60fps/60Mbps");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 2160u, 3840u, 120u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_THROTTLE_FPS && ef == 60u && eb == 60000000u,
              "L3 caps portrait 4K 2160x3840 to 60fps/60Mbps (NOT 8K 24fps)");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 1440u, 3200u, 240u, 180000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_THROTTLE_FPS && ef == 120u && eb == 60000000u,
              "L3 caps 1440x3200 to 120fps/60Mbps (NOT 8K 24fps)");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 1920u, 1080u, 240u, 180000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_THROTTLE_FPS && ef == 120u && eb == 60000000u,
              "L3 caps 1080p to 120fps/60Mbps");

        CHECK(write_file_atomic(work_dir, "thermal_ceiling.conf",
                                "proto_version=1\nthermd_alive=1\noverall_level=4\nsoc_temp_mc=91000\n") == 0,
              "write L4 ceiling");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_STOP_RECORDING && ef == 0u && eb == 0u,
              "L4 triggers STOP_RECORDING");

        /* Torn write after L4 MUST NOT clear L4 */
        CHECK(write_file_atomic(work_dir, "thermal_ceiling.conf", "proto_version=1\n") == 0,
              "write torn file");
        CHECK(dijun_vpu_hw_thermal_eval(&ctx, 3840u, 2160u, 120u, 240000000u, &ef, &eb) ==
              DIJUN_VPU_THERM_ACTION_STOP_RECORDING,
              "torn write preserves prior valid L4 stop");

        /* Stock VC8000E init rejects under L4 */
        struct dijun_vpu_create_req_v2 creq;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        memset(&creq, 0, sizeof(creq));
        creq.codec_type = DIJUN_VPU_CODEC_HEVC; creq.is_encoder = 1u;
        creq.width = 3840u; creq.height = 2160u; creq.fps = 120u; creq.bitrate = 240000000u;
        creq.color_format = DIJUN_VPU_FMT_NV12;
        CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == -ESHUTDOWN && sess == NULL,
              "stock 4K120 session init blocked under L4");

        /* Recover to L0, start session, escalate to L2 -> L3 -> L4 mid-recording */
        CHECK(write_file_atomic(work_dir, "thermal_ceiling.conf",
                                "proto_version=1\nthermd_alive=1\noverall_level=0\nsoc_temp_mc=50000\n") == 0,
              "recover to L0");
        CHECK(dijun_vpu_hw_session_create(&ctx, &creq, &sess, &cresp) == 0 && sess != NULL,
              "stock 4K120 created at L0");
        if (sess) {
            size_t in_sz = (size_t)cresp.stride * (size_t)cresp.slice_height * 3u / 2u;
            int in_fd = create_memfd_sized(in_sz);
            int out_fd = create_memfd_sized(DIJUN_VPU_MAX_PKT_BYTES_V2);
            if (in_fd >= 0 && out_fd >= 0) {
                struct dijun_vpu_process_req_v2 preq;
                struct dijun_vpu_process_resp_v2 presp;
                memset(&preq, 0, sizeof(preq));
                preq.width = 3840u; preq.height = 2160u;
                preq.in_bytes_used = (uint32_t)in_sz;
                preq.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;

                /* L2 mid-recording clamp */
                (void)write_file_atomic(work_dir, "thermal_ceiling.conf",
                                        "proto_version=1\nthermd_alive=1\noverall_level=2\nskin_temp_mc=43500\n");
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                      (presp.out_flags & DIJUN_VPU_FLAG_THERMAL_THROTTLED) != 0u &&
                      g_mock.last_rc_bitrate == 120000000u,
                      "stock mid-recording L2 clamps RC bitrate to 120M");

                /* L3 mid-recording fps + bitrate throttle */
                (void)write_file_atomic(work_dir, "thermal_ceiling.conf",
                                        "proto_version=1\nthermd_alive=1\noverall_level=3\nskin_temp_mc=45500\n");
                preq.timestamp_us = 8333;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                      (presp.out_flags & DIJUN_VPU_FLAG_THERMAL_THROTTLED) != 0u &&
                      g_mock.last_rc_bitrate == 60000000u && g_mock.last_rc_fps == 60u &&
                      sess->target_req_bitrate == 240000000u && sess->target_req_fps == 120u,
                      "stock mid-recording L3 throttles RC to 60M / 60fps preserving target_req");

                /* P1-1: cooldown L3 -> L0 restores full 4K@120 / 240Mbps without caller re-specifying */
                (void)write_file_atomic(work_dir, "thermal_ceiling.conf",
                                        "proto_version=1\nthermd_alive=1\noverall_level=0\nsoc_temp_mc=52000\n");
                preq.timestamp_us = 12000;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == 0 &&
                      (presp.out_flags & DIJUN_VPU_FLAG_THERMAL_THROTTLED) == 0u &&
                      g_mock.last_rc_bitrate == 240000000u && g_mock.last_rc_fps == 120u &&
                      sess->bitrate == 240000000u && sess->fps == 120u,
                      "stock cooldown L3->L0 restores full 4K@120 / 240Mbps");

                /* P1-3: out-of-range runtime target_fps / target_bitrate rejected with -EINVAL */
                preq.target_fps = 241u;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == -EINVAL,
                      "process_frame rejects target_fps=241 with -EINVAL");
                preq.target_fps = 0u; preq.target_bitrate = 240000001u;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == -EINVAL,
                      "process_frame rejects target_bitrate=240000001 with -EINVAL");
                preq.target_bitrate = 50000u;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == -EINVAL,
                      "process_frame rejects target_bitrate=50000 with -EINVAL");
                preq.target_bitrate = 0u;

                /* Critical batt_temp_mc=48500 even if overall_level lags at 1 */
                (void)write_file_atomic(work_dir, "thermal_ceiling.conf",
                                        "proto_version=1\nthermd_alive=1\noverall_level=1\nbatt_temp_mc=48500\n");
                preq.timestamp_us = 16667;
                CHECK(dijun_vpu_hw_process_frame(sess, &preq, in_fd, out_fd, &presp) == -ESHUTDOWN &&
                      (presp.out_flags & (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP)) ==
                      (DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP),
                      "stock mid-recording batt>=48C stops with EOS|THERMAL_STOP");
            }
            if (in_fd >= 0) close(in_fd);
            if (out_fd >= 0) close(out_fd);
            dijun_vpu_hw_session_destroy(&ctx, sess);
        }
    }

    /* Concurrent TSan stress on thermal_mu */
    struct therm_race_arg targ;
    targ.ctx = &ctx;
    atomic_init(&targ.stop, 0);
    pthread_t tw, tr1, tr2;
    CHECK(pthread_create(&tw, NULL, therm_writer_thread, &targ) == 0, "spawn therm writer");
    CHECK(pthread_create(&tr1, NULL, therm_reader_thread, &targ) == 0, "spawn therm reader 1");
    CHECK(pthread_create(&tr2, NULL, therm_reader_thread, &targ) == 0, "spawn therm reader 2");
    pthread_join(tw, NULL);
    pthread_join(tr1, NULL);
    pthread_join(tr2, NULL);
    dijun_vpu_hw_thermal_clear_snapshot(&ctx);
    CHECK(ctx.thermal_snap.valid == 0u, "thermal clear resets snapshot");

    dijun_vpu_hw_ctx_destroy(&ctx);
    pthread_mutex_destroy(&g_mock.mu);
}

int main(int argc, char **argv)
{
    const char *xml_path = (argc > 1 && argv[1][0]) ? argv[1] :
        "bsp/vpu-bridge/configs/codec_caps.xml";
    const char *oss_so = (argc > 2 && argv[2][0]) ? argv[2] : "";
    const char *repo_conf = (argc > 3 && argv[3][0]) ? argv[3] :
        "bsp/vpu-bridge/configs/vpu_engine.conf";
    const char *work_dir = (argc > 4 && argv[4][0]) ? argv[4] : "";

    int fd0 = count_open_fds();
    test_1_codec_caps_xml(xml_path);
    test_2_spec_and_budget_guards();
    test_3_spatial_dap_rpu_and_mock_venc();
    test_4_dual_engine_oss(oss_so, repo_conf, work_dir);
    test_5_thermal_protection_and_tsan(work_dir);
    int fd1 = count_open_fds();

    CHECK(fd0 >= 0 && fd1 == fd0, "fd_delta == 0");
    printf("SUMMARY_WAVE_C2_VPU_ENC_SPATIAL_DAP pass=%d fail=%d fd_delta=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail), fd1 - fd0);
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
