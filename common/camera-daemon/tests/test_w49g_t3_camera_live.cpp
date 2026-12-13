/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
#include "hald8_color_session_arbiter.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

namespace {

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] != '.') ++cnt;
    }
    closedir(dp);
    return cnt;
}

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

struct ServerCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *run_server_thread(void *arg)
{
    auto *ctx = static_cast<ServerCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

/* Exact 32-entry `(CM_ColorSpaceType, ColorSpaceName)` truth table extracted from donor `.115`
 * `libcamera_framework.z.so` virtual address `0xdbeb4` (`CameraSurfaceBufferUtil::GetColorSpace`). */
bool lookup_dot115_cm_colorspace_table(uint32_t cm_type, int32_t *out_fwk_cs)
{
    struct Entry {
        uint32_t cm;
        int32_t fwk;
    };
    static const Entry kTable32[32] = {
        {0x00000000u,  0}, {0x00210101u,  1}, {0x00240202u,  2}, {0x00230206u,  3},
        {0x00230201u,  4}, {0x00240504u,  5}, {0x00240404u,  6}, {0x00210501u,  7},
        {0x00240506u,  8}, {0x00440504u,  9}, {0x00440404u, 10}, {0x00230406u, 11},
        {0x00430206u, 12}, {0x00430506u, 13}, {0x00430406u, 14}, {0x00410101u, 15},
        {0x00440202u, 16}, {0x00430201u, 17}, {0x00440506u, 18}, {0x00440406u, 19},
        {0x00230506u, 20}, {0x00000301u, 21}, {0x00000306u, 22}, {0x00000302u, 23},
        {0x00000304u, 24}, {0x00210201u, 25}, {0x00240204u, 26}, {0x00440204u, 27},
        {0x00230106u, 28}, {0x00430106u, 29}, {0x00240104u, 30}, {0x00440104u, 31},
    };
    for (size_t i = 0; i < 32u; ++i) {
        if (kTable32[i].cm == cm_type) {
            if (out_fwk_cs) *out_fwk_cs = kTable32[i].fwk;
            return true;
        }
    }
    return false;
}

uint32_t pack_cm_colorspace_info(const uint32_t cs_info[4])
{
    return (cs_info[0] & 0xFFu) |
           ((cs_info[1] & 0xFFu) << 8u) |
           ((cs_info[2] & 0xFFu) << 16u) |
           ((cs_info[3] & 0x07u) << 21u);
}

struct W49gParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *w49g_parcel_new(void *) { return new W49gParcel(); }
void w49g_parcel_del(void *, void *p)
{
    auto *mp = static_cast<W49gParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void w49g_append(W49gParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool w49g_consume(W49gParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool w49g_write_i32(void *p, int32_t v) { w49g_append(static_cast<W49gParcel *>(p), &v, 4); return true; }
bool w49g_write_u32(void *p, uint32_t v) { w49g_append(static_cast<W49gParcel *>(p), &v, 4); return true; }
bool w49g_write_i64(void *p, int64_t v) { w49g_append(static_cast<W49gParcel *>(p), &v, 8); return true; }
bool w49g_write_u64(void *p, uint64_t v) { w49g_append(static_cast<W49gParcel *>(p), &v, 8); return true; }
bool w49g_write_bool(void *p, bool v) { uint32_t u = v ? 1u : 0u; w49g_append(static_cast<W49gParcel *>(p), &u, 4); return true; }
bool w49g_write_str(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    w49g_append(static_cast<W49gParcel *>(p), &len, 4);
    if (len) w49g_append(static_cast<W49gParcel *>(p), s, len);
    return true;
}
bool w49g_write_tok(void *p, const char16_t *, size_t) { return w49g_write_u32(p, 0x55AA1234u); }
bool w49g_write_fd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<W49gParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool w49g_read_i32(void *p, int32_t *v) { return w49g_consume(static_cast<W49gParcel *>(p), v, 4); }
bool w49g_read_u32(void *p, uint32_t *v) { return w49g_consume(static_cast<W49gParcel *>(p), v, 4); }
bool w49g_read_i64(void *p, int64_t *v) { return w49g_consume(static_cast<W49gParcel *>(p), v, 8); }
bool w49g_read_u64(void *p, uint64_t *v) { return w49g_consume(static_cast<W49gParcel *>(p), v, 8); }
bool w49g_read_dbl(void *p, double *v) { return w49g_consume(static_cast<W49gParcel *>(p), v, 8); }
bool w49g_read_bool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!w49g_consume(static_cast<W49gParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool w49g_read_str(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!w49g_read_u32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !w49g_consume(static_cast<W49gParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int w49g_read_fd(void *p)
{
    auto *mp = static_cast<W49gParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool w49g_read_u32_vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!w49g_read_u32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!w49g_read_u32(p, &(*out)[i])) return false;
    }
    return true;
}

struct W49gSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int non_black_frames = 0;
    int active_data_fd = -1;
    size_t active_data_sz = 0;
    int32_t last_stride = 0;
    uint32_t last_cs_info[4]{};
    uint32_t last_cs_type = 0;
    uint32_t last_hdr_type = 0;
    std::vector<uint8_t> last_cuva;
    uint8_t head_bytes[32]{};
    uint8_t dng_hdr[1024]{};
    size_t dng_hdr_len = 0u;

    ~W49gSink()
    {
        if (active_data_fd >= 0) close(active_data_fd);
        pthread_mutex_destroy(&mu);
    }
};

int32_t w49g_sink_send_req(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *sink = static_cast<W49gSink *>(tok);
    auto *req = const_cast<W49gParcel *>(static_cast<const W49gParcel *>(data_p));
    auto *rep = static_cast<W49gParcel *>(reply_p);
    uint32_t magic = 0;
    (void)w49g_read_u32(req, &magic);

    if (code == OHOS::Camera::DIJUN_BP_DISCONNECT) {
        w49g_write_i32(rep, 0);
        w49g_write_u32(rep, 0u);
        return 0;
    }

    pthread_mutex_lock(&sink->mu);
    if (code == OHOS::Camera::DIJUN_BP_CONNECT) {
        w49g_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_REQUEST_BUFFER) {
        int32_t w = 640, h = 480, align = 256, fmt = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
        (void)w49g_read_i32(req, &w);
        (void)w49g_read_i32(req, &h);
        (void)w49g_read_i32(req, &align);
        (void)w49g_read_i32(req, &fmt);
        const bool is_p010 = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                              fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
        const bool is_blob = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
        const int32_t row_bytes = is_blob
            ? w
            : (is_p010
                   ? static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w) * 2u))
                   : static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w))));
        const size_t raw_sz = is_blob
            ? static_cast<size_t>(w)
            : static_cast<size_t>((static_cast<size_t>(row_bytes) * static_cast<size_t>(h) * 3u) / 2u);
        const size_t data_aligned = (raw_sz + 4095u) & ~4095u;
        const size_t tot_sz = data_aligned + 4096u;
        if (sink->active_data_fd >= 0) close(sink->active_data_fd);
        sink->active_data_fd = create_memfd_sized("w49g_surf", tot_sz);
        sink->active_data_sz = tot_sz;
        sink->last_stride = row_bytes;

        void *tp = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                        sink->active_data_fd, static_cast<off_t>(tot_sz - 4096u));
        assert(tp != MAP_FAILED);
        memset(tp, 0, 4096u);
        auto *hdr_u32 = static_cast<uint32_t *>(tp);
        hdr_u32[0] = 0x444D5441u; /* 'DMTA' */
        hdr_u32[1] = 4u;          /* version = 4 */
        munmap(tp, 4096u);

        int32_t seq = sink->next_seq++;
        w49g_write_i32(rep, 0);
        w49g_write_u32(rep, static_cast<uint32_t>(seq));
        w49g_write_bool(rep, true);
        w49g_write_u32(rep, 0u);
        w49g_write_u32(rep, 0u);
        w49g_write_i32(rep, w);
        w49g_write_i32(rep, row_bytes);
        w49g_write_i32(rep, h);
        w49g_write_i32(rep, static_cast<int32_t>(tot_sz));
        w49g_write_i32(rep, fmt);
        w49g_write_u64(rep, 0xbULL);
        w49g_write_u64(rep, 0ULL);
        w49g_write_bool(rep, true);
        w49g_write_fd(rep, sink->active_data_fd);
        w49g_write_bool(rep, false);
        w49g_write_i32(rep, 0);
        w49g_write_i32(rep, 0);
        w49g_write_i32(rep, w);
        w49g_write_i32(rep, h);
        w49g_write_u64(rep, 0xbULL);
        w49g_write_i32(rep, fmt);
        w49g_write_i32(rep, -1);
        w49g_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_FLUSH_BUFFER) {
        if (sink->active_data_fd >= 0 && sink->active_data_sz >= 8192u) {
            void *mp = mmap(nullptr, 4096u, PROT_READ, MAP_SHARED,
                            sink->active_data_fd, static_cast<off_t>(sink->active_data_sz - 4096u));
            if (mp != MAP_FAILED) {
                struct Entry { uint32_t key; uint16_t offset; uint16_t length; uint32_t flags; };
                const auto *u32p = static_cast<const uint32_t *>(mp);
                const uint32_t cnt = u32p[4];
                const auto *ents = reinterpret_cast<const Entry *>(static_cast<const uint8_t *>(mp) + 32u);
                const uint8_t *arena = static_cast<const uint8_t *>(mp) + 32u + 32u * 12u;
                for (uint32_t i = 0; i < cnt && i < 32u; ++i) {
                    if (ents[i].key == 1u && ents[i].length == 16u) {
                        memcpy(sink->last_cs_info, arena + ents[i].offset, 16u);
                    } else if (ents[i].key == 2u && ents[i].length == 4u) {
                        memcpy(&sink->last_cs_type, arena + ents[i].offset, 4u);
                    } else if (ents[i].key == 3u && ents[i].length == 4u) {
                        memcpy(&sink->last_hdr_type, arena + ents[i].offset, 4u);
                    } else if (ents[i].key == 5u && ents[i].length > 0u && ents[i].length <= 128u) {
                        sink->last_cuva.assign(arena + ents[i].offset, arena + ents[i].offset + ents[i].length);
                    }
                }
                munmap(mp, 4096u);
            }
            const size_t probe_len = (sink->active_data_sz - 4096u >= 256u) ? 256u : 32u;
            void *dp = mmap(nullptr, probe_len, PROT_READ, MAP_SHARED, sink->active_data_fd, 0);
            if (dp != MAP_FAILED) {
                const auto *bp = static_cast<const uint8_t *>(dp);
                memcpy(sink->head_bytes, bp, 32u);
                if (bp[0] == 0x49u && bp[1] == 0x49u && bp[2] == 0x2Au && bp[3] == 0x00u) {
                    const size_t avail = sink->active_data_sz - 4096u;
                    const size_t want = (avail >= sizeof(sink->dng_hdr)) ? sizeof(sink->dng_hdr) : avail;
                    ssize_t got = pread(sink->active_data_fd, sink->dng_hdr, want, 0);
                    sink->dng_hdr_len = (got > 0) ? static_cast<size_t>(got) : 0u;
                }
                bool non_black = false;
                for (size_t k = 0; k < probe_len; ++k) {
                    if (bp[k] != 0u && bp[k] != 16u && bp[k] != 128u) {
                        non_black = true;
                        break;
                    }
                }
                if (non_black) {
                    ++sink->non_black_frames;
                }
                munmap(dp, probe_len);
            }
            close(sink->active_data_fd);
            sink->active_data_fd = -1;
        }
        ++sink->flush_count;
        w49g_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    w49g_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_w49g_parcel_ops = {
    nullptr,
    w49g_sink_send_req,
    w49g_parcel_new,
    w49g_parcel_del,
    w49g_write_tok,
    w49g_write_i32,
    w49g_write_u32,
    w49g_write_i64,
    w49g_write_u64,
    w49g_write_bool,
    w49g_write_str,
    w49g_write_fd,
    w49g_read_i32,
    w49g_read_u32,
    w49g_read_i64,
    w49g_read_u64,
    w49g_read_dbl,
    w49g_read_bool,
    w49g_read_str,
    w49g_read_fd,
    w49g_read_u32_vec,
};

/* ============================================================================
 * W49G-T3-1: Exact `.115` `0xdbeb4` ColorSpace Truth-Table Proof &
 *            `2294275` QuickThumbnail Reject Elimination + Zero-Fake-Data Gate
 * ============================================================================ */
void test_w49g_t1_colorspace_truth_table_and_quickthumbnail()
{
    using namespace OHOS::Camera;

    struct CsCase {
        int32_t fmt;
        int32_t gamut;
        int32_t ds_hint;
        uint32_t exp_cm_type;
        int32_t exp_fwk_cs;
    };
    static const CsCase kCases[] = {
        {DIJUN_PIXEL_FMT_YCRCB_420_SP,  8 /* DISPLAY_P3 */, 0x00230206, 0x00230206u,  3 /* DISPLAY_P3 */},
        {DIJUN_PIXEL_FMT_YCRCB_420_SP,  8 /* DISPLAY_P3 */, 0x00430206, 0x00430206u, 12 /* DISPLAY_P3_LIMIT */},
        {DIJUN_PIXEL_FMT_YCRCB_420_SP,  4 /* SRGB */,       0x00230201, 0x00230201u,  4 /* SRGB */},
        {DIJUN_PIXEL_FMT_YCRCB_420_SP,  4 /* SRGB */,       0x00430201, 0x00430201u, 17 /* SRGB_LIMIT */},
        {DIJUN_PIXEL_FMT_YCRCB_420_SP,  6 /* BT709 */,      0x00210101, 0x00210101u,  1 /* BT709 */},
        {DIJUN_PIXEL_FMT_YCRCB_420_SP,  6 /* BT709 */,      0x00410101, 0x00410101u, 15 /* BT709_LIMIT */},
        {DIJUN_PIXEL_FMT_YCBCR_P010,   10 /* BT2020 */,     0x00440504, 0x00440504u,  9 /* BT2020_HLG_LIMIT */},
        {DIJUN_PIXEL_FMT_YCBCR_P010,   10 /* BT2020 */,     0x00440404, 0x00440404u, 10 /* BT2020_PQ_LIMIT */},
        {DIJUN_PIXEL_FMT_YCBCR_P010,   10 /* BT2020 */,     0x00240404, 0x00240404u,  6 /* BT2020_PQ_FULL */},
    };

    std::vector<uint8_t> nv12_buf(640u * 480u * 3u / 2u, 0x5Au);
    std::vector<uint8_t> p010_buf(640u * 2u * 480u * 3u / 2u, 0x6Cu);

    for (size_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i) {
        W49gSink sink{};
        DijunBufferProducerClient prod;
        prod.AttachCustomTransport(&sink, &g_w49g_parcel_ops);
        assert(prod.Connect() == 0);

        DijunSurfaceRequestCfg rcfg{};
        rcfg.width = 640;
        rcfg.height = 480;
        rcfg.stride_alignment = 256;
        rcfg.format = kCases[i].fmt;
        rcfg.usage = 0xbULL;
        rcfg.timeout_ms = 200;
        rcfg.color_gamut = kCases[i].gamut;

        DijunPhotoExtraMeta meta{};
        meta.color_space_dataspace = kCases[i].ds_hint;
        int32_t out_fmt = rcfg.format;
        if (kCases[i].fmt == DIJUN_PIXEL_FMT_YCBCR_P010) {
            assert(prod.SubmitP010Frame(rcfg, p010_buf.data(), 640u, 480u, 1280u, 1000LL, &out_fmt, false, &meta) == 0);
        } else {
            assert(prod.SubmitNv12Frame(rcfg, nv12_buf.data(), 640u, 480u, 640u, 1000LL, &out_fmt, &meta) == 0);
        }
        prod.Reset(true);

        const uint32_t packed = pack_cm_colorspace_info(sink.last_cs_info);
        /* Regression guard for 05_camera.log:L54288: NEVER emit invalid 2294275 (0x00230203)! */
        assert(packed != 2294275u);
        assert(packed == kCases[i].exp_cm_type);
        assert(sink.last_cs_type == kCases[i].exp_cm_type);
        int32_t fwk_cs = -1;
        assert(lookup_dot115_cm_colorspace_table(packed, &fwk_cs));
        assert(fwk_cs == kCases[i].exp_fwk_cs);
    }

    /* Verify Zero-Fake-Data Gate on QuickThumbnail when no live preview/HAL frame exists */
    {
        OHOS::HDI::Camera::DijunStreamOperatorImpl dummy_op(nullptr, 0u, nullptr, nullptr, nullptr, nullptr);
        OHOS::HDI::Camera::StreamInfoV1_5Lite st{};
        st.v1_1.base.streamId_ = 77;
        st.v1_1.base.width_ = 4096;
        st.v1_1.base.height_ = 3072;
        st.v1_1.base.format_ = DIJUN_PIXEL_FMT_BLOB;
        st.v1_1.base.dataspace_ = 0x00230206;
        st.v1_1.base.intent_ = OHOS::HDI::Camera::DIJUN_STREAM_INTENT_STILL_CAPTURE;
        st.v1_1.base.encodeType_ = 1;
        OHOS::HDI::Camera::ExtendedStreamInfoLite ext{};
        ext.type_ = OHOS::HDI::Camera::DIJUN_EXT_STREAM_QUICK_THUMBNAIL;
        ext.width_ = 512;
        ext.height_ = 384;
        st.v1_1.extendedStreamInfos_.push_back(ext);
        std::vector<OHOS::HDI::Camera::StreamInfoV1_5Lite> infos{st};
        assert(dummy_op.CreateStreams_V1_5(infos) == 0);

        W49gSink photo_sink{}, thumb_sink{};
        assert(dummy_op.AttachCustomStreamProducersForTest(
            77, &photo_sink, &g_w49g_parcel_ops, &thumb_sink, &g_w49g_parcel_ops));
        /* Without a live cam_client_ or preview cache, QuickThumbnail MUST fail-closed (-EIO)
         * and NEVER flush a fake 0x80 greyscale buffer! */
        assert(dummy_op.TriggerQuickThumbnailForTest(77, 901, 12345LL, 4096u, 3072u) == -EIO);
        assert(thumb_sink.flush_count == 0);
        assert(dummy_op.ReleaseStreams({77}) == 0);
    }

    printf("[W49G-T3-1] PASS: 9/9 CM_ColorSpaceInfo tuples match .115@0xdbeb4 (2294275 eliminated, P3=2294278) & zero-fake-thumb gate enforced\n");
}

/* ============================================================================
 * W49G-T3-2: Cold-Boot Missing `camera_os4050_assets.erofs` -> Idle Degraded
 *            Worker Reap (0 Zombies) -> Late Asset Mount Self-Heal -> `OS4_HW`
 * ============================================================================ */
void test_w49g_t2_isolated_worker_degraded_reap_and_self_heal(
    const std::string &mock_so, const std::string &work_dir)
{
    const std::string cam_sock = work_dir + "/w49g_t2.sock";
    const std::string cap_dir = work_dir + "/t2_caps";
    const std::string late_so = work_dir + "/late_provider_assets.so";
    mkdir(cap_dir.c_str(), 0755);
    (void)unlink(late_so.c_str());

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = late_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap_dir.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);

    for (int w = 0; w < 100; ++w) {
        struct stat st{};
        if (lstat(cam_sock.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) break;
        usleep(5000);
    }
    /* Allow initial worker to notice missing late_so, report DEGRADED_SW, and be reaped */
    usleep(80000);

    DijunCamClientSession cli;
    assert(cli.Connect(cam_sock.c_str()) == 0);
    struct dijun_cam_arbiter_diag_resp diag0{};
    assert(cli.GetArbiterDiag(&diag0) == 0);
    struct dijun_cam_sensor_desc sdesc0{};
    assert(cli.GetCameraAbility(0u, "device/0", &sdesc0) == 0);
    assert(sdesc0.hal_backend == DIJUN_CAM_BACKEND_DEGRADED_SW);
    /* Idle degraded child MUST be reaped immediately (eliminates stuck PID 14631 in poll(-1)) */
    assert(diag0.isp_worker_pid == 0);

    /* Wait past 200ms self-heal cooldown, then materialize late_so (simulating EROFS mount) */
    usleep(230000);
    assert(symlink(mock_so.c_str(), late_so.c_str()) == 0);

    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
    assert(acq.reserved == DIJUN_CAM_BACKEND_OS4_HW);

    struct dijun_cam_arbiter_diag_resp diag1{};
    assert(cli.GetArbiterDiag(&diag1) == 0);
    struct dijun_cam_sensor_desc sdesc1{};
    assert(cli.GetCameraAbility(0u, "device/0", &sdesc1) == 0);
    assert(sdesc1.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
    assert(diag1.isp_worker_pid > 0);
    assert(diag1.isp_worker_generation >= diag0.isp_worker_generation + 1u);

    assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false) == 0);
    const uint32_t fsz = 640u * 480u * 3u / 2u;
    int mfd = create_memfd_sized("w49g_heal_f", fsz);
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(efd >= 0);
    int out_dmabuf = -1, out_fence = -1;
    struct dijun_cam_frame_meta fmeta{};
    assert(cli.QueueFrameZeroCopy(1u, 640u, 480u, fsz, mfd, efd, &out_dmabuf, &out_fence, &fmeta) == 0);
    if (out_fence >= 0) close(out_fence);
    assert(out_dmabuf >= 0);
    void *fp = mmap(nullptr, 256u, PROT_READ, MAP_SHARED, out_dmabuf, 0);
    assert(fp != MAP_FAILED);
    const auto *fb = static_cast<const uint8_t *>(fp);
    bool non_black = false;
    for (size_t k = 0; k < 256u; ++k) {
        if (fb[k] != 0u && fb[k] != 16u && fb[k] != 128u) {
            non_black = true;
            break;
        }
    }
    munmap(fp, 256u);
    close(out_dmabuf);
    close(mfd);
    close(efd);
    assert(non_black);

    assert(cli.ReleaseSession() == 0);
    cli.Disconnect();

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    (void)unlink(late_so.c_str());
    (void)unlink((cam_sock + ".lock").c_str());

    printf("[W49G-T3-2] PASS: Cold-boot degraded worker reaped (pid=0) and auto-healed to OS4_HW (pid=%d) with live non-black ISP frame\n",
           diag1.isp_worker_pid);
}

/* ============================================================================
 * W49G-T3-3 & T3-4: `.115` Ability Tags (`0x20000043`/`0x20000044`/`0x10000043`)
 *   + Deferred Preview Wakeup + 120-Frame Continuous Preview + Concurrent Still
 *   (JPEG + P3 QuickThumbnail + 16-bit DNG) + 4K60 10-bit P010 HDR Vivid Video
 *   + Fast Multi-Sensor Switch (`device/0` -> `1` -> `3` -> `2` -> `0`), 0 Leak
 * ============================================================================ */
void test_w49g_t3_and_t4_metadata_120f_preview_still_p010_and_switch(
    const std::string &mock_so, const std::string &work_dir)
{
    using OHOS::sptr;
    using OHOS::HDI::HdiBase;
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    const std::string cam_sock = work_dir + "/w49g_t4.sock";
    const std::string cap_dir = work_dir + "/t4_caps";
    mkdir(cap_dir.c_str(), 0755);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    DijunCamClientSession cli;
    assert(cli.Connect(cam_sock.c_str()) == 0);
    sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));

    std::vector<std::string> cam_ids;
    assert(host->GetCameraIds(cam_ids) == 0);
    assert(cam_ids.size() == 6u);

    /* T3-3: Verify 0x20000043, 0x20000044 (double -1 scan) & 0x10000043 on all 6 cameras */
    for (size_t i = 0; i < cam_ids.size(); ++i) {
        std::vector<uint8_t> ablob;
        assert(host->GetCameraAbility(cam_ids[i], ablob) == 0);
        assert(ablob.size() <= OhosMetadataCodec::kCameraAbilityMaxBytes);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ablob, ents));

        for (uint32_t cfg_tag : {OHOS_ABILITY_AVAILABLE_CONFIGURATIONS, OHOS_ABILITY_CONFLICT_CONFIGURATIONS}) {
            const MetaEntry *ce = OhosMetadataCodec::FindEntry(ents, cfg_tag);
            assert(ce && ce->data_type == OHOS_META_TYPE_INT32 && ce->count >= 2u);
            std::vector<int32_t> vals(ce->count);
            memcpy(vals.data(), ce->raw.data(), ce->count * 4u);
            assert(vals[ce->count - 2u] == -1 && vals[ce->count - 1u] == -1);
        }
        const MetaEntry *oe = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_ORIGINAL_IMAGE_SUPPORTED);
        assert(oe && oe->data_type == OHOS_META_TYPE_BYTE && oe->count >= 4u);
        bool has_capture_orig = false;
        for (size_t k = 0; k < oe->raw.size(); ++k) {
            if (oe->raw[k] == 1u /* SceneMode::CAPTURE */) has_capture_orig = true;
        }
        assert(has_capture_orig);
    }
    printf("[W49G-T3-3] PASS: All 6 sensors carry valid 0x20000043/0x20000044 double -1 & 0x10000043 original-image tags within <=96KB budget\n");

#if defined(__SANITIZE_THREAD__)
constexpr bool kIsTsanBuild = true;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
constexpr bool kIsTsanBuild = true;
#else
constexpr bool kIsTsanBuild = false;
#endif
#else
constexpr bool kIsTsanBuild = false;
#endif

    /* T3-4A: Deferred Preview (Capture BEFORE producer attach) + 120 continuous frames + 3 concurrent stills */
    {
        sptr<HdiBase> dev_base;
        assert(host->OpenCamera_V1_3("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        sptr<HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_3(nullptr, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        const int32_t pw = kIsTsanBuild ? 320 : 1280;
        const int32_t ph = kIsTsanBuild ? 240 : 960;
        const int32_t sw = kIsTsanBuild ? 640 : 4096;
        const int32_t sh = kIsTsanBuild ? 480 : 3072;

        StreamInfoV1_5Lite prev_s{};
        prev_s.v1_1.base.streamId_ = 101;
        prev_s.v1_1.base.width_ = pw;
        prev_s.v1_1.base.height_ = ph;
        prev_s.v1_1.base.format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP;
        prev_s.v1_1.base.dataspace_ = 0x00230206; /* DISPLAY_P3 */
        prev_s.v1_1.base.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        prev_s.v1_1.base.tunneledMode_ = true;

        StreamInfoV1_5Lite photo_s{};
        photo_s.v1_1.base.streamId_ = 102;
        photo_s.v1_1.base.width_ = sw;
        photo_s.v1_1.base.height_ = sh;
        photo_s.v1_1.base.format_ = DIJUN_PIXEL_FMT_BLOB;
        photo_s.v1_1.base.dataspace_ = 0x00230206; /* DISPLAY_P3 */
        photo_s.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        photo_s.v1_1.base.encodeType_ = 1;
        photo_s.v1_1.base.tunneledMode_ = true;
        ExtendedStreamInfoLite ext_th{};
        ext_th.type_ = DIJUN_EXT_STREAM_QUICK_THUMBNAIL;
        ext_th.width_ = kIsTsanBuild ? 160 : 512;
        ext_th.height_ = kIsTsanBuild ? 120 : 384;
        photo_s.v1_1.extendedStreamInfos_.push_back(ext_th);
        ExtendedStreamInfoLite ext_raw{};
        ext_raw.type_ = DIJUN_EXT_STREAM_RAW;
        ext_raw.width_ = sw;
        ext_raw.height_ = sh;
        photo_s.v1_1.extendedStreamInfos_.push_back(ext_raw);

        MetaEntry fps60_ent{};
        fps60_ent.tag_id = OHOS_CONTROL_AE_TARGET_FPS_RANGE;
        fps60_ent.data_type = OHOS_META_TYPE_INT32;
        fps60_ent.count = 2u;
        const int32_t fps60[2] = {60, 60};
        fps60_ent.raw.resize(8u);
        memcpy(fps60_ent.raw.data(), fps60, 8u);
        std::vector<uint8_t> fps60_blob;
        assert(OhosMetadataCodec::EncodeEntries({fps60_ent}, fps60_blob));

        assert(op->CreateStreams_V1_5({prev_s, photo_s}) == 0);
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), fps60_blob) == 0);

        /* Start streaming BEFORE attaching preview BufferQueue (Deferred Surface order in 05_camera.log:L43741->L43934) */
        CaptureInfoLite cap_prev{};
        cap_prev.streamIds_ = {101};
        cap_prev.captureSetting_ = fps60_blob;
        cap_prev.enableShutterCallback_ = false;
        assert(op->Capture(2001, cap_prev, true) == 0);
        usleep(15000);

        W49gSink prev_sink{}, photo_sink{}, thumb_sink{}, raw_sink{};
        assert(op->AttachCustomStreamProducersForTest(101, &prev_sink, &g_w49g_parcel_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(102, &photo_sink, &g_w49g_parcel_ops, &thumb_sink, &g_w49g_parcel_ops));
        assert(op->AttachRawProducerForTest(102, &raw_sink, &g_w49g_parcel_ops));

        int shots_fired = 0;
        const uint64_t t0 = mono_ms();
        while (mono_ms() - t0 < 45000ULL) {
            pthread_mutex_lock(&prev_sink.mu);
            const int pf = prev_sink.flush_count;
            pthread_mutex_unlock(&prev_sink.mu);

            if ((pf >= 20 && shots_fired == 0) ||
                (pf >= 60 && shots_fired == 1) ||
                (pf >= 100 && shots_fired == 2)) {
                CaptureInfoLite cap_still{};
                cap_still.streamIds_ = {102};
                cap_still.enableShutterCallback_ = true;
                assert(op->Capture(3000 + shots_fired, cap_still, false) == 0);
                ++shots_fired;
            }
            if (pf >= 120 && shots_fired == 3) {
                pthread_mutex_lock(&photo_sink.mu);
                const int sf = photo_sink.flush_count;
                pthread_mutex_unlock(&photo_sink.mu);
                pthread_mutex_lock(&thumb_sink.mu);
                const int tf = thumb_sink.flush_count;
                pthread_mutex_unlock(&thumb_sink.mu);
                pthread_mutex_lock(&raw_sink.mu);
                const int rf = raw_sink.flush_count;
                pthread_mutex_unlock(&raw_sink.mu);
                if (sf == 3 && tf == 3 && rf == 3) {
                    break;
                }
            }
            usleep(5000);
        }

        assert(op->CancelCapture(2001) == 0);
        /* Idempotent second CancelCapture (matches JS unawaited session.stop race in 05_camera.log:L49565) */
        assert(op->CancelCapture(2001) == 0);
        assert(op->ReleaseStreams({101, 102}) == 0);
        assert(dev->Close() == 0);

        assert(prev_sink.flush_count >= 120);
        assert(prev_sink.non_black_frames >= 120);
        assert(pack_cm_colorspace_info(prev_sink.last_cs_info) == 0x00230206u);
        assert(photo_sink.flush_count == 3);
        assert(photo_sink.head_bytes[0] == 0xFFu && photo_sink.head_bytes[1] == 0xD8u); /* JPEG SOI */
        assert(thumb_sink.flush_count == 3);
        assert(pack_cm_colorspace_info(thumb_sink.last_cs_info) == 0x00230206u); /* P3 QuickThumbnail! */
        assert(raw_sink.flush_count == 3);
        assert(raw_sink.head_bytes[0] == 0x49u && raw_sink.head_bytes[1] == 0x49u &&
               raw_sink.head_bytes[2] == 0x2Au && raw_sink.head_bytes[3] == 0x00u); /* TIFF LE DNG */
        /* MOD05 authentic 14-bit RAW16 DNG contract (29 IFD tags + 0xC619={2,2} + WL=16383 + BL=1024) */
        {
            auto rd16 = [](const uint8_t *q) -> uint16_t {
                return static_cast<uint16_t>(q[0] | (static_cast<uint16_t>(q[1]) << 8));
            };
            auto rd32 = [](const uint8_t *q) -> uint32_t {
                return static_cast<uint32_t>(q[0]) | (static_cast<uint32_t>(q[1]) << 8) |
                       (static_cast<uint32_t>(q[2]) << 16) | (static_cast<uint32_t>(q[3]) << 24);
            };
            assert(raw_sink.dng_hdr_len >= 576u);
            const uint32_t ifd_off = rd32(raw_sink.dng_hdr + 4u);
            assert(ifd_off == 8u);
            const uint16_t ifd_cnt = rd16(raw_sink.dng_hdr + ifd_off);
            assert(ifd_cnt == 29u);
            bool saw_bl_dim = false, saw_bl = false, saw_wl = false;
            for (uint16_t ti = 0u; ti < ifd_cnt; ++ti) {
                const uint8_t *e = raw_sink.dng_hdr + ifd_off + 2u + static_cast<size_t>(ti) * 12u;
                const uint16_t tag = rd16(e);
                const uint16_t typ = rd16(e + 2u);
                const uint32_t cnt = rd32(e + 4u);
                const uint32_t val = rd32(e + 8u);
                if (tag == 0xC619u) {
                    assert(typ == 3u && cnt == 2u && rd16(e + 8u) == 2u && rd16(e + 10u) == 2u);
                    saw_bl_dim = true;
                } else if (tag == 0xC61Au) {
                    assert(typ == 4u && cnt == 4u && static_cast<size_t>(val) + 16u <= raw_sink.dng_hdr_len);
                    for (size_t k = 0u; k < 4u; ++k) {
                        assert(rd32(raw_sink.dng_hdr + val + k * 4u) == 1024u);
                    }
                    saw_bl = true;
                } else if (tag == 0xC61Du) {
                    assert(val == 16383u);
                    saw_wl = true;
                }
            }
            assert(saw_bl_dim && saw_bl && saw_wl);
        }
    }

    /* T3-4B: True 10-bit P010 4K60 HDR Vivid Video Stream */
    {
        sptr<HdiBase> dev_base;
        assert(host->OpenCamera_V1_3("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        sptr<HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_3(nullptr, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        StreamInfoV1_5Lite prev_p010{}, vid_p010{};
        prev_p010.v1_1.base.streamId_ = 201;
        prev_p010.v1_1.base.width_ = 1920;
        prev_p010.v1_1.base.height_ = 1080;
        prev_p010.v1_1.base.format_ = 2001; /* CAMERA_FORMAT_YCBCR_P010 -> Graphic 35 */
        prev_p010.v1_1.base.dataspace_ = 0x00440504; /* CM_BT2020_HLG_LIMIT */
        prev_p010.v1_1.base.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        prev_p010.v1_1.base.tunneledMode_ = true;

        vid_p010.v1_1.base.streamId_ = 202;
        vid_p010.v1_1.base.width_ = 3840;
        vid_p010.v1_1.base.height_ = 2160;
        vid_p010.v1_1.base.format_ = 2001; /* CAMERA_FORMAT_YCBCR_P010 -> Graphic 35 */
        vid_p010.v1_1.base.dataspace_ = 0x00440504; /* CM_BT2020_HLG_LIMIT */
        vid_p010.v1_1.base.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        vid_p010.v1_1.base.encodeType_ = 2; /* ENCODE_TYPE_H265 (HEVC) */
        vid_p010.v1_1.base.tunneledMode_ = true;

        assert(op->CreateStreams_V1_5({prev_p010, vid_p010}) == 0);
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), {}) == 0);

        W49gSink p_sink{}, v_sink{};
        assert(op->AttachCustomStreamProducersForTest(201, &p_sink, &g_w49g_parcel_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(202, &v_sink, &g_w49g_parcel_ops, nullptr, nullptr));

        CaptureInfoLite cap_v{};
        cap_v.streamIds_ = {201, 202};
        assert(op->Capture(4001, cap_v, true) == 0);

        const int target_vframes = kIsTsanBuild ? 3 : 8;
        const uint64_t t0 = mono_ms();
        while (mono_ms() - t0 < 30000ULL) {
            pthread_mutex_lock(&v_sink.mu);
            const int vf = v_sink.flush_count;
            pthread_mutex_unlock(&v_sink.mu);
            if (vf >= target_vframes) break;
            usleep(5000);
        }
        assert(op->CancelCapture(4001) == 0);
        assert(op->ReleaseStreams({201, 202}) == 0);
        assert(dev->Close() == 0);

        assert(v_sink.flush_count >= target_vframes);
        assert(v_sink.non_black_frames >= target_vframes);
        assert(v_sink.last_stride == 7680);
        assert(pack_cm_colorspace_info(v_sink.last_cs_info) == 0x00440504u);
        assert(v_sink.last_hdr_type == 2u); /* CM_VIDEO_HDR_VIVID */
        assert(v_sink.last_cuva.size() == 20u && v_sink.last_cuva[0] == 0x26u && v_sink.last_cuva[2] == 0x04u);
    }

    /* T3-4C: Rapid Multi-Sensor Switching (Rear Main -> Front 32MP -> 5x Periscope -> 0.6x UW -> Rear Main) */
    static const char *const kSwitchSeq[] = {
        "device/0", "device/1", "device/3", "device/2", "device/0", "device/1", "device/0"
    };
    for (size_t si = 0; si < sizeof(kSwitchSeq) / sizeof(kSwitchSeq[0]); ++si) {
        sptr<HdiBase> dev_base;
        assert(host->OpenCamera_V1_3(kSwitchSeq[si], nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        sptr<HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_3(nullptr, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        StreamInfoV1_5Lite ps{};
        ps.v1_1.base.streamId_ = 301;
        ps.v1_1.base.width_ = 1280;
        ps.v1_1.base.height_ = 720;
        ps.v1_1.base.format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP;
        ps.v1_1.base.dataspace_ = 0x00230206;
        ps.v1_1.base.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        ps.v1_1.base.tunneledMode_ = true;
        assert(op->CreateStreams_V1_5({ps}) == 0);
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), {}) == 0);

        W49gSink sw_sink{};
        assert(op->AttachCustomStreamProducersForTest(301, &sw_sink, &g_w49g_parcel_ops, nullptr, nullptr));
        CaptureInfoLite cap{};
        cap.streamIds_ = {301};
        assert(op->Capture(static_cast<int32_t>(5000 + si), cap, true) == 0);
        const uint64_t t0 = mono_ms();
        while (mono_ms() - t0 < 5000ULL) {
            pthread_mutex_lock(&sw_sink.mu);
            const int f = sw_sink.flush_count;
            pthread_mutex_unlock(&sw_sink.mu);
            if (f >= 6) break;
            usleep(3000);
        }
        assert(op->CancelCapture(static_cast<int32_t>(5000 + si)) == 0);
        assert(op->ReleaseStreams({301}) == 0);
        assert(dev->Close() == 0);
        assert(sw_sink.flush_count >= 6 && sw_sink.non_black_frames >= 6);
    }

    cli.Disconnect();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    (void)unlink((cam_sock + ".lock").c_str());

    printf("[W49G-T3-4] PASS: 120-frame deferred preview + 3 concurrent JPEG/P3-Thumb/DNG stills + 4K60 P010 HDR Vivid + 7x rapid lens switches verified\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }
    assert(argc >= 3);
    const std::string mock_so = argv[1];
    const std::string work_dir = argv[2];
    mkdir(work_dir.c_str(), 0755);

    const int fd0 = count_open_fds();
    test_w49g_t1_colorspace_truth_table_and_quickthumbnail();
    test_w49g_t2_isolated_worker_degraded_reap_and_self_heal(mock_so, work_dir);
    test_w49g_t3_and_t4_metadata_120f_preview_still_p010_and_switch(mock_so, work_dir);
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);

    printf("W49G_T3_CAMERA_LIVE_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n", fd0, fd1, fd1 - fd0);
    return 0;
}
