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

uint64_t mono_us()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000L);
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

struct W49fMockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *w49f_parcel_new(void *) { return new W49fMockParcel(); }
void w49f_parcel_del(void *, void *p)
{
    auto *mp = static_cast<W49fMockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void w49f_append(W49fMockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool w49f_consume(W49fMockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool w49f_write_i32(void *p, int32_t v) { w49f_append(static_cast<W49fMockParcel *>(p), &v, 4); return true; }
bool w49f_write_u32(void *p, uint32_t v) { w49f_append(static_cast<W49fMockParcel *>(p), &v, 4); return true; }
bool w49f_write_i64(void *p, int64_t v) { w49f_append(static_cast<W49fMockParcel *>(p), &v, 8); return true; }
bool w49f_write_u64(void *p, uint64_t v) { w49f_append(static_cast<W49fMockParcel *>(p), &v, 8); return true; }
bool w49f_write_bool(void *p, bool v) { uint32_t u = v ? 1u : 0u; w49f_append(static_cast<W49fMockParcel *>(p), &u, 4); return true; }
bool w49f_write_str(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    w49f_append(static_cast<W49fMockParcel *>(p), &len, 4);
    if (len) w49f_append(static_cast<W49fMockParcel *>(p), s, len);
    return true;
}
bool w49f_write_tok(void *p, const char16_t *, size_t) { return w49f_write_u32(p, 0x55AA1234u); }
bool w49f_write_fd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<W49fMockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool w49f_read_i32(void *p, int32_t *v) { return w49f_consume(static_cast<W49fMockParcel *>(p), v, 4); }
bool w49f_read_u32(void *p, uint32_t *v) { return w49f_consume(static_cast<W49fMockParcel *>(p), v, 4); }
bool w49f_read_i64(void *p, int64_t *v) { return w49f_consume(static_cast<W49fMockParcel *>(p), v, 8); }
bool w49f_read_u64(void *p, uint64_t *v) { return w49f_consume(static_cast<W49fMockParcel *>(p), v, 8); }
bool w49f_read_dbl(void *p, double *v) { return w49f_consume(static_cast<W49fMockParcel *>(p), v, 8); }
bool w49f_read_bool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!w49f_consume(static_cast<W49fMockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool w49f_read_str(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!w49f_read_u32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !w49f_consume(static_cast<W49fMockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int w49f_read_fd(void *p)
{
    auto *mp = static_cast<W49fMockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool w49f_read_u32_vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!w49f_read_u32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!w49f_read_u32(p, &(*out)[i])) return false;
    }
    return true;
}

struct W49fSurfaceSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int disconnect_count = 0;
    int async_disconnect_count = 0;
    int active_data_fd = -1;
    size_t active_data_sz = 0;
    size_t last_blob_bytes = 0;
    uint8_t blob_head[16]{};
    OHOS::HDI::Camera::DijunStreamOperatorImpl *reentrant_op = nullptr;
    bool stall_sync_disconnect = false;

    ~W49fSurfaceSink()
    {
        if (active_data_fd >= 0) close(active_data_fd);
        pthread_mutex_destroy(&mu);
    }
};

int32_t w49f_sink_send_req(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool async_flag,
    int32_t)
{
    auto *sink = static_cast<W49fSurfaceSink *>(tok);
    auto *req = const_cast<W49fMockParcel *>(static_cast<const W49fMockParcel *>(data_p));
    auto *rep = static_cast<W49fMockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)w49f_read_u32(req, &magic);

    if (code == OHOS::Camera::DIJUN_BP_DISCONNECT) {
        /* Simulate camera_service re-entering streamOperator while handling DISCONNECT:
         * If ClearStreams/ReleaseStreams still held state_lock_, this would deadlock immediately! */
        OHOS::HDI::Camera::DijunStreamOperatorImpl *re_op = nullptr;
        bool stall_sync = false;
        pthread_mutex_lock(&sink->mu);
        ++sink->disconnect_count;
        if (async_flag) ++sink->async_disconnect_count;
        re_op = sink->reentrant_op;
        stall_sync = sink->stall_sync_disconnect;
        pthread_mutex_unlock(&sink->mu);

        if (re_op) {
            std::vector<uint8_t> dummy_attr;
            (void)re_op->GetStreamAttributes(dummy_attr);
            (void)re_op->DetachBufferQueue(-999);
        }
        if (stall_sync && !async_flag) {
            /* Auxiliary ThumbnailBufferConsumer sets stall_sync_disconnect=true to prove
             * thumbnailProducerClient->Reset(true) uses async oneway IPC and NEVER hits this! */
            usleep(200000);
        }
        w49f_write_i32(rep, 0);
        w49f_write_u32(rep, 0u);
        return 0;
    }

    pthread_mutex_lock(&sink->mu);
    if (code == OHOS::Camera::DIJUN_BP_CONNECT) {
        w49f_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_REQUEST_BUFFER) {
        int32_t w = 640, h = 480, align = 256, fmt = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
        (void)w49f_read_i32(req, &w);
        (void)w49f_read_i32(req, &h);
        (void)w49f_read_i32(req, &align);
        (void)w49f_read_i32(req, &fmt);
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
            : static_cast<size_t>((row_bytes * h * 3) / 2);
        const size_t tot_sz = ((raw_sz + 4095u) & ~4095u) + 4096u;
        if (sink->active_data_fd >= 0) close(sink->active_data_fd);
        sink->active_data_fd = create_memfd_sized("w49f_surf", tot_sz);
        sink->active_data_sz = tot_sz;

        int32_t seq = sink->next_seq++;
        w49f_write_i32(rep, 0);
        w49f_write_u32(rep, static_cast<uint32_t>(seq));
        w49f_write_bool(rep, true);
        w49f_write_u32(rep, 0u);
        w49f_write_u32(rep, 0u);
        w49f_write_i32(rep, w);
        w49f_write_i32(rep, row_bytes);
        w49f_write_i32(rep, h);
        w49f_write_i32(rep, static_cast<int32_t>(tot_sz));
        w49f_write_i32(rep, fmt);
        w49f_write_u64(rep, 0xbULL);
        w49f_write_u64(rep, 0ULL);
        w49f_write_bool(rep, true);
        w49f_write_fd(rep, sink->active_data_fd);
        w49f_write_bool(rep, false);
        w49f_write_i32(rep, 0);
        w49f_write_i32(rep, 0);
        w49f_write_i32(rep, w);
        w49f_write_i32(rep, h);
        w49f_write_u64(rep, 0xbULL);
        w49f_write_i32(rep, fmt);
        w49f_write_i32(rep, -1);
        w49f_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_FLUSH_BUFFER) {
        if (sink->active_data_fd >= 0 && sink->active_data_sz >= 16u) {
            void *p = mmap(nullptr, 16u, PROT_READ, MAP_SHARED, sink->active_data_fd, 0);
            if (p != MAP_FAILED) {
                memcpy(sink->blob_head, p, 16u);
                munmap(p, 16u);
            }
            sink->last_blob_bytes = sink->active_data_sz;
            close(sink->active_data_fd);
            sink->active_data_fd = -1;
        }
        ++sink->flush_count;
        w49f_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    w49f_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_w49f_parcel_ops = {
    nullptr,
    w49f_sink_send_req,
    w49f_parcel_new,
    w49f_parcel_del,
    w49f_write_tok,
    w49f_write_i32,
    w49f_write_u32,
    w49f_write_i64,
    w49f_write_u64,
    w49f_write_bool,
    w49f_write_str,
    w49f_write_fd,
    w49f_read_i32,
    w49f_read_u32,
    w49f_read_i64,
    w49f_read_u64,
    w49f_read_dbl,
    w49f_read_bool,
    w49f_read_str,
    w49f_read_fd,
    w49f_read_u32_vec,
};

/* Exact `.115` `ConvertMetaToFwkMode` check (@ 0x17cda0 in `libcamera_framework.z.so`) */
bool is_valid_dot115_op_mode(int32_t op_mode)
{
    static const int32_t kValid21[] = {
        0, 1, 2, 3, 4, 6, 8, 9, 11, 12, 13,
        14, 15, 16, 17, 18, 19, 20, 21, 23, 24,
    };
    for (size_t i = 0; i < sizeof(kValid21) / sizeof(kValid21[0]); ++i) {
        if (kValid21[i] == op_mode) return true;
    }
    return false;
}

struct ParsedExtendSummary {
    size_t mode_blocks = 0;
    size_t invalid_mode_blocks = 0;
    size_t total_preview_profiles = 0;
    size_t total_video_profiles = 0;
    size_t total_photo_profiles = 0;
    bool has_4k60_sdr_video = false;
    bool has_4k60_p010_6 = false;
    bool has_4k60_p010_7 = false;
    bool has_8k_24_video = false;
    bool has_8k_30_video = false;
    bool has_slowmo_240 = false;
    bool has_photo_50mp = false;
    bool has_photo_stitch = false;
    bool has_photo_32mp_front = false;
    bool has_dng = false;
    bool has_front_1080p60 = false;
    bool has_front_4k60 = false;
};

/* Binary-exact simulation of `.115` `CameraManager::ParseExtendCapability` (@ 0x18c814) */
ParsedExtendSummary simulate_dot115_parse_extend_capability(const int32_t *arr, size_t n)
{
    ParsedExtendSummary sum{};
    size_t pos = 0;
    while (pos < n) {
        const int32_t op_mode = arr[pos++];
        if (op_mode == -1) break;
        ++sum.mode_blocks;
        if (!is_valid_dot115_op_mode(op_mode)) {
            ++sum.invalid_mode_blocks;
        }
        while (pos < n) {
            const int32_t stype = arr[pos++];
            if (stype == -1) break;
            assert(stype == 0 || stype == 1 || stype == 2);
            while (pos + 6u < n && arr[pos] != -1) {
                const int32_t fmt = arr[pos + 0];
                const int32_t w = arr[pos + 1];
                const int32_t h = arr[pos + 2];
                const int32_t min_fps = arr[pos + 4];
                const int32_t max_fps = arr[pos + 5];
                const int32_t term = arr[pos + 6];
                assert(term == -1);
                pos += 7u;

                if (stype == 0) {
                    ++sum.total_preview_profiles;
                } else if (stype == 1) {
                    ++sum.total_video_profiles;
                    if (w == 3840 && h == 2160 && max_fps == 60) {
                        if (fmt == 3) {
                            sum.has_4k60_sdr_video = true;
                            sum.has_front_4k60 = true;
                        }
                        if (fmt == 6) sum.has_4k60_p010_6 = true;
                        if (fmt == 7) sum.has_4k60_p010_7 = true;
                    }
                    if (w == 1920 && h == 1080 && max_fps == 60 && fmt == 3) {
                        sum.has_front_1080p60 = true;
                    }
                    if (w == 7680 && h == 4320) {
                        if (max_fps == 24) sum.has_8k_24_video = true;
                        if (max_fps == 30) sum.has_8k_30_video = true;
                    }
                    if (op_mode == 6 && w == 1920 && h == 1080 && min_fps == 240 && max_fps == 240) {
                        sum.has_slowmo_240 = true;
                    }
                } else if (stype == 2) {
                    ++sum.total_photo_profiles;
                    if (fmt == 5 && w == 8192 && h == 6144) sum.has_photo_50mp = true;
                    if (fmt == 5 && w == 8192 && h == 3072) sum.has_photo_stitch = true;
                    if (fmt == 5 && w == 6528 && h == 4896) sum.has_photo_32mp_front = true;
                    if (fmt == 8 && w == 8192 && h == 6144) sum.has_dng = true;
                }
            }
            assert(pos < n && arr[pos] == -1);
            ++pos; /* consume stream type -1 */
        }
    }
    return sum;
}

/* ============================================================================
 * W49F-T3-1: All 6 Cameras <= 96,000 B + Simulated .115 ConvertVecToMetadata
 *            + UpdateCameraAbility Headroom + Full-Tier Zero-Downgrade Proof
 * ============================================================================ */
void test_w49f_t1_ability_96kb_budget_and_full_specs(
    const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    const std::string cam_sock = work_dir + "/w49f_t1.sock";
    const std::string cap_dir = work_dir + "/t1_caps";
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
    DijunCameraHostImpl host(&cli);

    std::vector<std::string> cam_ids;
    assert(host.GetCameraIds(cam_ids) == 0);
    assert(cam_ids.size() == 6u);

    size_t max_ability_bytes = 0u;
    for (size_t i = 0; i < cam_ids.size(); ++i) {
        std::vector<uint8_t> ablob;
        assert(host.GetCameraAbility(cam_ids[i], ablob) == 0);
        assert(!ablob.empty());
        /* Hard gate: <= 96,000 B (and < 47% of 204,800 B MessageParcel limit!) */
        assert(ablob.size() <= OhosMetadataCodec::kCameraAbilityMaxBytes);
        assert(ablob.size() < OhosMetadataCodec::kOhosIpcParcelHardMaxBytes);
        if (ablob.size() > max_ability_bytes) {
            max_ability_bytes = ablob.size();
        }

        /* Verify raw 12B header matches `.115` `ConvertVecToMetadata` @ 0x14bbc..0x14d88 */
        uint32_t hdr_u32[3]{};
        memcpy(hdr_u32, ablob.data(), 12u);
        assert(hdr_u32[0] > 0u && hdr_u32[0] <= OhosMetadataCodec::kMaxMetadataItemCount);
        assert(hdr_u32[1] >= hdr_u32[0] + 256u && hdr_u32[1] <= OhosMetadataCodec::kMaxMetadataItemCapacity);
        assert(hdr_u32[2] >= 65536u && hdr_u32[2] <= OhosMetadataCodec::kMaxMetadataDataCapacity);

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ablob, ents));
        uint32_t aligned_used = 0u;
        for (const auto &e : ents) {
            assert(e.count <= OhosMetadataCodec::kMaxMetadataPerTagCount);
            if (e.raw.size() > 4u) {
                aligned_used += static_cast<uint32_t>((e.raw.size() + 7u) & ~7u);
            }
        }
        /* Prove >= 64 KB spare in-memory capacity remains for camera_service::UpdateCameraAbility */
        assert(hdr_u32[2] >= aligned_used + 65536u);

        /* Simulate camera_service appending 16 extra post-IPC tags -> ZOOM_BEZIER_CURVE_POINT stays intact */
        for (uint32_t extra = 0; extra < 16u; ++extra) {
            MetaEntry add{};
            add.tag_id = 0x50000100u + extra;
            add.data_type = OHOS_META_TYPE_INT32;
            add.count = 8u;
            add.raw.assign(32u, static_cast<uint8_t>(extra));
            ents.push_back(add);
        }
        std::vector<uint8_t> updated_blob;
        assert(OhosMetadataCodec::EncodeEntries(ents, updated_blob));
        std::vector<MetaEntry> re_ents;
        assert(OhosMetadataCodec::DecodeEntries(updated_blob, re_ents));

        const MetaEntry *bez = OhosMetadataCodec::FindEntry(re_ents, OHOS_ABILITY_ZOOM_BEZIER_CURVE_POINT);
        assert(bez && bez->data_type == OHOS_META_TYPE_FLOAT && bez->count == 5u);
        float bez_pts[5]{};
        memcpy(bez_pts, bez->raw.data(), sizeof(bez_pts));
        assert(bez_pts[1] > 0.19f && bez_pts[4] > 0.99f);

        const MetaEntry *ext = OhosMetadataCodec::FindEntry(
            re_ents, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS);
        assert(ext && ext->data_type == OHOS_META_TYPE_INT32 && ext->count <= OhosMetadataCodec::kMaxMetadataPerTagCount);
        std::vector<int32_t> ext_v(ext->count);
        memcpy(ext_v.data(), ext->raw.data(), ext->count * 4u);
        ParsedExtendSummary ps = simulate_dot115_parse_extend_capability(ext_v.data(), ext_v.size());
        assert(ps.mode_blocks == 21u);
        assert(ps.invalid_mode_blocks == 0u);

        const bool is_front = (cam_ids[i] == "device/1" || cam_ids[i] == "device/5");
        if (!is_front) {
            assert(ps.has_4k60_sdr_video && ps.has_4k60_p010_6 && ps.has_4k60_p010_7);
            assert(ps.has_slowmo_240 && ps.has_photo_50mp && ps.has_photo_stitch && ps.has_dng);
            if (cam_ids[i] != "device/2") {
                assert(ps.has_8k_24_video && ps.has_8k_30_video);
            }
            /* BT2020_HLG_LIMIT (4457732) & Flash/Torch & 0.6x..10x SAT */
            const MetaEntry *cs_e = OhosMetadataCodec::FindEntry(re_ents, OHOS_ABILITY_AVAILABLE_COLOR_SPACES);
            assert(cs_e);
            std::vector<int32_t> cs_v(cs_e->count);
            memcpy(cs_v.data(), cs_e->raw.data(), cs_e->count * 4u);
            bool saw_hlg = false;
            for (int32_t v : cs_v) {
                if (v == OHOS_META_COLOR_SPACE_BT2020_HLG_LIMIT) saw_hlg = true;
            }
            assert(saw_hlg);

            const MetaEntry *fl_e = OhosMetadataCodec::FindEntry(re_ents, OHOS_ABILITY_FLASH_AVAILABLE);
            const uint8_t expect_flash = (cam_ids[i] == "device/0" || cam_ids[i] == "device/4") ? 1u : 0u;
            assert(fl_e && fl_e->count == 1u && fl_e->raw[0] == expect_flash);
            if (cam_ids[i] == "device/0") {
                const MetaEntry *zp_e = OhosMetadataCodec::FindEntry(re_ents, OHOS_ABILITY_TYPICAL_SCENE_ZOOM_POINTS);
                assert(zp_e);
                std::vector<int32_t> zp_v(zp_e->count);
                memcpy(zp_v.data(), zp_e->raw.data(), zp_e->count * 4u);
                bool z06 = false, z1 = false, z2 = false, z5 = false, z10 = false;
                for (int32_t v : zp_v) {
                    if (v == 60) z06 = true;
                    if (v == 100) z1 = true;
                    if (v == 200) z2 = true;
                    if (v == 500) z5 = true;
                    if (v == 1000) z10 = true;
                }
                assert(z06 && z1 && z2 && z5 && z10);
            }
        } else {
            /* Front ov32b: frontVideoSize > 0, 1080p60 + 4K60, 32MP, zero 8K, zero DNG */
            assert(ps.total_video_profiles > 0u);
            assert(ps.has_front_1080p60 && ps.has_front_4k60 && ps.has_photo_32mp_front);
            assert(!ps.has_8k_24_video && !ps.has_8k_30_video && !ps.has_dng);
        }

        printf("  [ABILITY] %s: bytes=%zu (<=96000) ext_ints=%u (<=48000) data_cap=%u modes=%zu prev=%zu vid=%zu photo=%zu\n",
               cam_ids[i].c_str(), ablob.size(), ext->count, hdr_u32[2],
               ps.mode_blocks, ps.total_preview_profiles, ps.total_video_profiles, ps.total_photo_profiles);
    }

    cli.Disconnect();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());

    printf("[W49F-T3-1] PASS: 6/6 cameraAbility <= 96KB (max=%zu B), 0 invalid modes, full 8K/4K60-P010/DNG/SAT/Bezier/front-4K60 verified\n",
           max_ability_bytes);
}

struct ConcurrentPokeCtx {
    OHOS::HDI::Camera::DijunCameraDeviceImpl *dev = nullptr;
    volatile int stop = 0;
};

void *concurrent_status_poker(void *arg)
{
    auto *ctx = static_cast<ConcurrentPokeCtx *>(arg);
    std::vector<uint8_t> in_m, out_m;
    while (__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE) == 0) {
        if (ctx->dev) {
            (void)ctx->dev->GetStatus(in_m, out_m);
        }
        usleep(500);
    }
    return nullptr;
}

/* ============================================================================
 * W49F-T3-2: 20x Rapid Front/Rear Flip & Mode Switch (< 60 ms Stop+Release,
 *            Re-entrant DISCONNECT & Stalled-ISP Stress, TSan Clean)
 * ============================================================================ */
void test_w49f_t2_20x_rapid_flip_under_60ms(
    const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    const std::string cam_sock = work_dir + "/w49f_t2.sock";
    const std::string cap_dir = work_dir + "/t2_caps";
    mkdir(cap_dir.c_str(), 0755);

    void *mdl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mdl != nullptr);
    auto fn_set_fault = reinterpret_cast<void (*)(uint32_t, uint32_t, int)>(
        dlsym(mdl, "dijun_mock_w42_set_fault_plan"));
    assert(fn_set_fault != nullptr);

    setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "220", 1);
    setenv("DIJUN_CAM_STEADY_FRAME_TIMEOUT_MS", "180", 1);
    setenv("DIJUN_CAM_RECOVER_WAIT_MS", "200", 1);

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

    DijunCamClientSession hcli;
    assert(hcli.Connect(cam_sock.c_str()) == 0);
    DijunCameraHostImpl host(&hcli);

    uint64_t max_teardown_us = 0ULL;
    for (int iter = 0; iter < 20; ++iter) {
        fn_set_fault(0u, 0u, 0);
        const bool use_front = ((iter & 1) != 0);
        const char *cam_id = use_front ? "device/1" : "device/0";
        const int32_t op_mode = (iter % 3 == 0)
            ? static_cast<int32_t>(OHOS_OP_MODE_VIDEO)
            : ((iter % 3 == 1) ? static_cast<int32_t>(OHOS_OP_MODE_PORTRAIT)
                               : static_cast<int32_t>(OHOS_OP_MODE_CAPTURE));

        OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
        assert(host.OpenCamera_V1_7(cam_id, nullptr, dev_hdi) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
        OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
        assert(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

        W49fSurfaceSink prev_sink{}, aux_sink{}, thumb_sink{};
        prev_sink.reentrant_op = op;
        aux_sink.reentrant_op = op;
        thumb_sink.reentrant_op = op;
        /* Auxiliary ThumbnailBufferConsumer would stall 200ms if synchronous DISCONNECT were used! */
        thumb_sink.stall_sync_disconnect = true;

        StreamInfoV1_1Lite s_prev{};
        s_prev.base.streamId_ = 100 + iter * 2;
        s_prev.base.width_ = 320;
        s_prev.base.height_ = 240;
        s_prev.base.format_ = (!use_front && op_mode == static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) ? 2001 : 1003;
        s_prev.base.dataspace_ = (!use_front && op_mode == static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) ? 4457732 : 0x00230201;
        s_prev.base.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        s_prev.base.tunneledMode_ = true;

        StreamInfoV1_1Lite s_aux{};
        s_aux.base.streamId_ = 101 + iter * 2;
        s_aux.base.width_ = 320;
        s_aux.base.height_ = 240;
        s_aux.base.tunneledMode_ = true;
        if (op_mode == static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) {
            s_aux.base.format_ = use_front ? 1003 : 2001;
            s_aux.base.dataspace_ = use_front ? 0x00230201 : 4457732;
            s_aux.base.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        } else {
            s_aux.base.format_ = 2000;
            s_aux.base.dataspace_ = 0x00230201;
            s_aux.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            s_aux.base.encodeType_ = 3;
            ExtendedStreamInfoLite ext_th{};
            ext_th.type_ = DIJUN_EXT_STREAM_QUICK_THUMBNAIL;
            ext_th.width_ = 160;
            ext_th.height_ = 120;
            ext_th.format_ = 1003;
            s_aux.extendedStreamInfos_.push_back(ext_th);
        }

        assert(op->CreateStreams_V1_1({s_prev, s_aux}) == 0);
        assert(op->AttachCustomStreamProducersForTest(
            s_prev.base.streamId_, &prev_sink, &g_w49f_parcel_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(
            s_aux.base.streamId_, &aux_sink, &g_w49f_parcel_ops,
            (op_mode != static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) ? &thumb_sink : nullptr,
            (op_mode != static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) ? &g_w49f_parcel_ops : nullptr));

        std::vector<uint8_t> empty_m;
        assert(op->CommitStreams_V1_1(op_mode, empty_m) == 0);

        CaptureInfoLite ci{};
        if (op_mode == static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) {
            ci.streamIds_ = {s_prev.base.streamId_, s_aux.base.streamId_};
        } else {
            ci.streamIds_ = {s_prev.base.streamId_};
        }
        assert(op->Capture(500 + iter, ci, true) == 0);

        for (int w = 0; w < 60; ++w) {
            pthread_mutex_lock(&prev_sink.mu);
            int fc = prev_sink.flush_count;
            pthread_mutex_unlock(&prev_sink.mu);
            if (fc >= 1) break;
            usleep(2000);
        }

        if (op_mode != static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) {
            /* Mark thumbnail producer connected so Reset(true) exercises async oneway DISCONNECT */
            assert(op->TriggerQuickThumbnailForTest(
                s_aux.base.streamId_, 900 + iter, 10000 + iter, 320, 240) == 0);
        }

        ConcurrentPokeCtx pctx{dev, 0};
        pthread_t poke_tid = 0;
        assert(pthread_create(&poke_tid, nullptr, concurrent_status_poker, &pctx) == 0);

        /* On every 4th round, inject a hardware frame drop stall right before flipping camera
         * to prove abort_efd_ + SignalStoppingPreLock tears down in << 60 ms instead of 6.4s! */
        if ((iter % 4) == 3) {
            fn_set_fault(0u, 16u, 0);
            usleep(3000);
        }

        const uint64_t t0 = mono_us();
        assert(op->CancelCapture(500 + iter) == 0);
        assert(op->ReleaseStreams({s_prev.base.streamId_, s_aux.base.streamId_}) == 0);
        assert(dev->Close() == 0);
        const uint64_t dt_us = mono_us() - t0;

        __atomic_store_n(&pctx.stop, 1, __ATOMIC_RELEASE);
        pthread_join(poke_tid, nullptr);

        if (dt_us > max_teardown_us) {
            max_teardown_us = dt_us;
        }
        if (op_mode != static_cast<int32_t>(OHOS_OP_MODE_VIDEO)) {
            pthread_mutex_lock(&thumb_sink.mu);
            assert(thumb_sink.async_disconnect_count >= 1);
            pthread_mutex_unlock(&thumb_sink.mu);
        }
        assert(dt_us < 60000ULL); /* Strict < 60 ms gate! */

        /* Exercise both destruction orders: camera_service often drops dev_hdi BEFORE op_hdi! */
        if ((iter & 1) != 0) {
            dev_hdi = nullptr;
            op_hdi = nullptr;
        } else {
            op_hdi = nullptr;
            dev_hdi = nullptr;
        }
    }

    fn_set_fault(0u, 0u, 0);
    hcli.Disconnect();
    dlclose(mdl);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());

    printf("[W49F-T3-2] PASS: 20x rapid front/rear flip + photo/portrait/video switch max_stop_release=%lluus (< 60000us / 60ms), 0 deadlocks\n",
           static_cast<unsigned long long>(max_teardown_us));
}

/* ============================================================================
 * W49F-T3-3: Closed-Loop Gyro OIS (/dev/ois + Persist Cal + Route B Release)
 *            & Steady-State JPEG/DNG Photo + Zero-Colorbar Delivery
 * ============================================================================ */
void test_w49f_t3_closed_loop_ois_and_steady_delivery(
    const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    const std::string ois_node = work_dir + "/mock_dev_ois";
    const std::string shub_node = work_dir + "/mock_app_router_hal";
    const std::string persist_dir = work_dir + "/persist_camera";
    const std::string ois_fw = work_dir + "/tele_ois.prog";
    mkdir(persist_dir.c_str(), 0755);

    /* Populate mock /dev/ois with a 64-bit monotonic gyro sync timestamp */
    {
        int fd = open(ois_node.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
        assert(fd >= 0);
        const uint64_t mock_gyro_ts = 123456789000ULL;
        assert(write(fd, &mock_gyro_ts, sizeof(mock_gyro_ts)) == static_cast<ssize_t>(sizeof(mock_gyro_ts)));
        close(fd);
    }
    {
        int fd = open(shub_node.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
        assert(fd >= 0);
        close(fd);
        fd = open(ois_fw.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
        assert(fd >= 0);
        assert(write(fd, "OISFW", 5) == 5);
        close(fd);
    }

    setenv("DIJUN_OIS_DEV_PATH", ois_node.c_str(), 1);
    setenv("DIJUN_SHUB_ROUTER_PATH", shub_node.c_str(), 1);
    setenv("DIJUN_PERSIST_CAM_DIR", persist_dir.c_str(), 1);
    setenv("DIJUN_OIS_FW_PATH", ois_fw.c_str(), 1);
    unsetenv("DIJUN_CAM_DEBUG_COLORBAR");

    const std::string cam_sock = work_dir + "/w49f_t3.sock";
    const std::string cap_dir = work_dir + "/t3_caps";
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

    /* 1. Rear OIS sensor (device/0 -> sid 0 & device/3 -> sid 3): closed-loop /dev/ois active */
    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
    struct dijun_cam_settings s{};
    s.ae_mode = 1u; s.af_mode = 4u; s.awb_mode = 1u;
    s.fps_min = 60; s.fps_max = 60;
    s.ois_mode = 1u; s.video_stab_mode = 1u;
    s.operation_mode = OHOS_OP_MODE_VIDEO;
    assert(cli.UpdateSettings(s) == 0);
    assert(cli.ConfigureStreams(640u, 360u, 1920u, 1080u, false) == 0);

    struct dijun_os4_hw_diag d0 = srv.hal_bridge().hw_diag();
    assert(d0.ois_supported == 1u);
    assert(d0.ois_fw_present == 1u);
    assert(d0.ois_node_present == 1u);
    assert(d0.ois_closed_loop_active == 1u);
    assert(d0.ois_persist_cal_present == 1u);
    assert(d0.ois_shub_router_present == 1u);
    assert(d0.ois_open_count >= 1u);
    assert(d0.ois_gyro_samples_read >= 1u);
    assert(d0.ois_gyro_sync_ts_ns > 0ULL);

    /* Pump steady-state frames & verify frame_meta carries live closed-loop OIS state */
    const uint32_t stride = dijun_cam_align256(640u);
    const uint32_t fsz = stride * 360u * 3u / 2u;
    int mfd = create_memfd_sized("w49f_ois_frm", fsz);
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(efd >= 0);
    for (uint32_t fn = 1u; fn <= 3u; ++fn) {
        uint64_t one = 1ULL;
        (void)write(efd, &one, sizeof(one));
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta fmeta{};
        assert(cli.QueueFrameZeroCopy(fn, 640u, 360u, fsz, mfd, efd, &out_fd, &rel_fd, &fmeta, stride) == 0);
        if (rel_fd >= 0) close(rel_fd);
        if (out_fd >= 0) close(out_fd);
        assert(fmeta.ois_active == 1u);
        assert(fmeta.ois_gyro_ts_ns > 0ULL);
    }
    close(efd);
    close(mfd);

    /* 2.Steady-state JPEG & DNG still capture verification (real SOI 0xFFD8 & TIFF 'II*\0') */
    const std::string jpg_out = cap_dir + "/w49f_shot.jpg";
    int jpg_fd = -1;
    struct dijun_cam_still_resp st_resp{};
    assert(cli.CaptureStill(1u, 640u, 480u, 92u, true, jpg_out.c_str(), &jpg_fd, &st_resp, 0u) == 0);
    assert(jpg_fd >= 0 && st_resp.jpeg_bytes > 256u);
    uint8_t sig[4]{};
    assert(pread(jpg_fd, sig, sizeof(sig), 0) == 4);
    assert(sig[0] == 0xFFu && sig[1] == 0xD8u);
    close(jpg_fd);
    struct stat jst{};
    assert(stat(jpg_out.c_str(), &jst) == 0 && static_cast<uint32_t>(jst.st_size) == st_resp.jpeg_bytes);
    unlink(jpg_out.c_str());

    int dng_fd = -1;
    struct dijun_cam_still_resp dng_resp{};
    assert(cli.CaptureStill(2u, 640u, 480u, 95u, false, nullptr, &dng_fd, &dng_resp, DIJUN_STILL_FLAG_FORMAT_DNG) == 0);
    assert(dng_fd >= 0 && dng_resp.jpeg_bytes >= 576u + 640u * 480u * 2u);
    uint8_t dng_hdr[1024]{};
    assert(pread(dng_fd, dng_hdr, sizeof(dng_hdr), 0) == static_cast<ssize_t>(sizeof(dng_hdr)));
    assert(dng_hdr[0] == 'I' && dng_hdr[1] == 'I' && dng_hdr[2] == 42u && dng_hdr[3] == 0u);
    {
        auto rd16 = [](const uint8_t *q) -> uint16_t {
            return static_cast<uint16_t>(q[0] | (static_cast<uint16_t>(q[1]) << 8));
        };
        auto rd32 = [](const uint8_t *q) -> uint32_t {
            return static_cast<uint32_t>(q[0]) | (static_cast<uint32_t>(q[1]) << 8) |
                   (static_cast<uint32_t>(q[2]) << 16) | (static_cast<uint32_t>(q[3]) << 24);
        };
        const uint16_t ifd_cnt = rd16(dng_hdr + 8u);
        assert(ifd_cnt == 29u);
        bool saw_bl_dim = false, saw_bl = false, saw_wl = false;
        uint32_t strip_off = 0u;
        for (uint16_t ti = 0u; ti < ifd_cnt; ++ti) {
            const uint8_t *e = dng_hdr + 10u + static_cast<size_t>(ti) * 12u;
            const uint16_t tag = rd16(e);
            const uint16_t typ = rd16(e + 2u);
            const uint32_t cnt = rd32(e + 4u);
            const uint32_t val = rd32(e + 8u);
            if (tag == 0x0111u) strip_off = val;
            if (tag == 0xC619u) {
                assert(typ == 3u && cnt == 2u && rd16(e + 8u) == 2u && rd16(e + 10u) == 2u);
                saw_bl_dim = true;
            }
            if (tag == 0xC61Au) {
                assert(typ == 4u && cnt == 4u && static_cast<size_t>(val) + 16u <= sizeof(dng_hdr));
                for (size_t k = 0u; k < 4u; ++k) {
                    assert(rd32(dng_hdr + val + k * 4u) == 1024u);
                }
                saw_bl = true;
            }
            if (tag == 0xC61Du) {
                assert(val == 16383u);
                saw_wl = true;
            }
        }
        assert(saw_bl_dim && saw_bl && saw_wl && strip_off >= 362u && strip_off < sizeof(dng_hdr) - 8u);
        assert(rd16(dng_hdr + strip_off) == 16383u); /* Authentic 14-bit RAW16 pixel */
    }
    close(dng_fd);

    /* MOD05 Fail-Closed check: injected silent RAW16->NV21 downgrade MUST return -ENOTSUP (zero fake RAW) */
    setenv("DIJUN_MOCK_DOWNGRADE_RAW16", "1", 1);
    int bad_dng_fd = -1;
    struct dijun_cam_still_resp bad_dng_resp{};
    assert(cli.CaptureStill(3u, 640u, 480u, 95u, false, nullptr, &bad_dng_fd, &bad_dng_resp, DIJUN_STILL_FLAG_FORMAT_DNG) == -ENOTSUP);
    assert(bad_dng_fd < 0);
    unsetenv("DIJUN_MOCK_DOWNGRADE_RAW16");

    /* 3. Switch to front camera (device/1): OIS fd must close cleanly (ois_closed_loop_active == 0) */
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &acq) == 0);
    assert(cli.ConfigureStreams(640u, 360u, 1280u, 720u, false) == 0);
    struct dijun_os4_hw_diag d_front = srv.hal_bridge().hw_diag();
    assert(d_front.ois_supported == 0u);
    assert(d_front.ois_closed_loop_active == 0u);
    assert(d_front.colorbar_debug_frames == 0u);

    /* 4. Missing /dev/ois Fail-Closed check: never fake ois_node_present or ois_closed_loop_active! */
    const std::string missing_ois = work_dir + "/nonexistent_dev_ois";
    setenv("DIJUN_OIS_DEV_PATH", missing_ois.c_str(), 1);
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/3", 3u, &acq) == 0);
    assert(cli.ConfigureStreams(640u, 360u, 1920u, 1080u, false) == 0);
    struct dijun_os4_hw_diag d_miss = srv.hal_bridge().hw_diag();
    assert(d_miss.ois_supported == 1u);
    assert(d_miss.ois_node_present == 0u);
    assert(d_miss.ois_closed_loop_active == 0u);

    assert(cli.ReleaseSession(0u) == 0);
    cli.Disconnect();

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());
    unlink(ois_node.c_str());
    unlink(shub_node.c_str());
    unlink(ois_fw.c_str());
    rmdir(persist_dir.c_str());

    unsetenv("DIJUN_OIS_DEV_PATH");
    unsetenv("DIJUN_SHUB_ROUTER_PATH");
    unsetenv("DIJUN_PERSIST_CAM_DIR");
    unsetenv("DIJUN_OIS_FW_PATH");

    printf("[W49F-T3-3] PASS: Closed-loop /dev/ois (samples=%u, opens=%u, Fail-Closed=0 on missing), persist cal, JPEG+DNG & zero-colorbar verified\n",
           d0.ois_gyro_samples_read, d0.ois_open_count);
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
    test_w49f_t1_ability_96kb_budget_and_full_specs(mock_so, work_dir);
    test_w49f_t2_20x_rapid_flip_under_60ms(mock_so, work_dir);
    test_w49f_t3_closed_loop_ois_and_steady_delivery(mock_so, work_dir);
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);

    printf("W49F_T3_CAMERA_FULL_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n", fd0, fd1, fd1 - fd0);
    return 0;
}
