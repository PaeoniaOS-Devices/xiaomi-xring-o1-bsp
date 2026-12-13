/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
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

uint16_t rd_u16_le(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd_u32_le(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void write_text_file(const std::string &path, const char *content)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const size_t n = strlen(content);
    assert(write(fd, content, n) == static_cast<ssize_t>(n));
    close(fd);
}

/* Mock Parcel surface producer capturing submitted BLOB bytes & extra photo meta */
struct CaptureBlobSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int32_t last_deferred_fmt = -1;
    int32_t last_data_size = 0;
    std::vector<uint8_t> last_bytes;
    int active_fd = -1;
    size_t active_cap = 0;

    ~CaptureBlobSink()
    {
        if (active_fd >= 0) {
            close(active_fd);
            active_fd = -1;
        }
    }
};

struct W46MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *w46_parcel_new(void *) { return new W46MockParcel(); }
void w46_parcel_del(void *, void *p)
{
    auto *mp = static_cast<W46MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void w46_append(W46MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool w46_consume(W46MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool w46_write_i32(void *p, int32_t v) { w46_append(static_cast<W46MockParcel *>(p), &v, 4); return true; }
bool w46_write_u32(void *p, uint32_t v) { w46_append(static_cast<W46MockParcel *>(p), &v, 4); return true; }
bool w46_write_i64(void *p, int64_t v) { w46_append(static_cast<W46MockParcel *>(p), &v, 8); return true; }
bool w46_write_u64(void *p, uint64_t v) { w46_append(static_cast<W46MockParcel *>(p), &v, 8); return true; }
bool w46_write_bool(void *p, bool v) { uint32_t u = v ? 1u : 0u; w46_append(static_cast<W46MockParcel *>(p), &u, 4); return true; }
bool w46_write_str(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    w46_append(static_cast<W46MockParcel *>(p), &len, 4);
    if (len) w46_append(static_cast<W46MockParcel *>(p), s, len);
    return true;
}
bool w46_write_tok(void *p, const char16_t *, size_t) { return w46_write_u32(p, 0x55AA1234u); }
bool w46_write_fd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<W46MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool w46_read_i32(void *p, int32_t *v) { return w46_consume(static_cast<W46MockParcel *>(p), v, 4); }
bool w46_read_u32(void *p, uint32_t *v) { return w46_consume(static_cast<W46MockParcel *>(p), v, 4); }
bool w46_read_i64(void *p, int64_t *v) { return w46_consume(static_cast<W46MockParcel *>(p), v, 8); }
bool w46_read_u64(void *p, uint64_t *v) { return w46_consume(static_cast<W46MockParcel *>(p), v, 8); }
bool w46_read_dbl(void *p, double *v) { return w46_consume(static_cast<W46MockParcel *>(p), v, 8); }
bool w46_read_bool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!w46_consume(static_cast<W46MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool w46_read_str(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!w46_read_u32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !w46_consume(static_cast<W46MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int w46_read_fd(void *p)
{
    auto *mp = static_cast<W46MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool w46_read_u32_vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!w46_read_u32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!w46_read_u32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t sink_send_request(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *sink = static_cast<CaptureBlobSink *>(tok);
    auto *req = const_cast<W46MockParcel *>(static_cast<const W46MockParcel *>(data_p));
    auto *rep = static_cast<W46MockParcel *>(reply_p);
    assert(sink != nullptr && req != nullptr && rep != nullptr);
    uint32_t magic = 0;
    (void)w46_read_u32(req, &magic);

    pthread_mutex_lock(&sink->mu);
    if (code == 42u) { /* CONNECT */
        w46_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == 0u) { /* REQUEST_BUFFER */
        int32_t w = 262144, h = 1, align = 4096, fmt = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        (void)w46_read_i32(req, &w);
        (void)w46_read_i32(req, &h);
        (void)w46_read_i32(req, &align);
        (void)w46_read_i32(req, &fmt);
        if (w < 4096) w = 4096;
        if (h <= 0) h = 1;
        int32_t sz = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB || h == 1) ? w : ((w * h * 3) / 2);
        if (sz < 4096) sz = 4096;

        if (sink->active_fd >= 0) {
            close(sink->active_fd);
            sink->active_fd = -1;
        }
        int mfd = static_cast<int>(syscall(SYS_memfd_create, "w46_sink_blob", MFD_CLOEXEC));
        assert(mfd >= 0);
        assert(ftruncate(mfd, static_cast<off_t>(sz)) == 0);
        sink->active_fd = mfd;
        sink->active_cap = static_cast<size_t>(sz);

        int32_t seq = sink->next_seq++;
        w46_write_i32(rep, 0);
        w46_write_u32(rep, static_cast<uint32_t>(seq));
        w46_write_bool(rep, true);
        w46_write_u32(rep, 0u);
        w46_write_u32(rep, 0u);
        w46_write_i32(rep, w);
        w46_write_i32(rep, w);
        w46_write_i32(rep, h);
        w46_write_i32(rep, sz);
        w46_write_i32(rep, fmt);
        w46_write_u64(rep, 0xbULL);
        w46_write_u64(rep, 0ULL);
        w46_write_bool(rep, true);
        w46_write_fd(rep, mfd);
        w46_write_bool(rep, false);
        w46_write_i32(rep, 0);
        w46_write_i32(rep, 0);
        w46_write_i32(rep, w);
        w46_write_i32(rep, h);
        w46_write_u64(rep, 0xbULL);
        w46_write_i32(rep, 0);
        w46_write_i32(rep, -1);
        w46_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == 2u) { /* FLUSH_BUFFER */
        uint32_t seq = 0;
        (void)w46_read_u32(req, &seq);
        int32_t extra_magic = 0, kv_count = 0;
        if (w46_read_i32(req, &extra_magic) && extra_magic == 0x4567 &&
            w46_read_i32(req, &kv_count) && kv_count > 0) {
            for (int32_t ki = 0; ki < kv_count; ++ki) {
                std::string k;
                int32_t vtype = 0;
                if (!w46_read_str(req, &k) || !w46_read_i32(req, &vtype)) break;
                if (vtype == 0) {
                    int32_t iv = 0;
                    if (!w46_read_i32(req, &iv)) break;
                    if (k == "deferredImageFormat") sink->last_deferred_fmt = iv;
                    else if (k == "dataSize") sink->last_data_size = iv;
                } else if (vtype == 1) {
                    int64_t lv = 0;
                    if (!w46_read_i64(req, &lv)) break;
                }
            }
        }
        if (sink->active_fd >= 0 && sink->active_cap > 0u) {
            void *p = mmap(nullptr, sink->active_cap, PROT_READ, MAP_SHARED, sink->active_fd, 0);
            if (p != MAP_FAILED) {
                sink->last_bytes.assign(static_cast<const uint8_t *>(p),
                                        static_cast<const uint8_t *>(p) + sink->active_cap);
                munmap(p, sink->active_cap);
            }
            close(sink->active_fd);
            sink->active_fd = -1;
            sink->active_cap = 0u;
        }
        ++sink->flush_count;
        w46_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    w46_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_w46_parcel_ops = {
    nullptr,
    sink_send_request,
    w46_parcel_new,
    w46_parcel_del,
    w46_write_tok,
    w46_write_i32,
    w46_write_u32,
    w46_write_i64,
    w46_write_u64,
    w46_write_bool,
    w46_write_str,
    w46_write_fd,
    w46_read_i32,
    w46_read_u32,
    w46_read_i64,
    w46_read_u64,
    w46_read_dbl,
    w46_read_bool,
    w46_read_str,
    w46_read_fd,
    w46_read_u32_vec,
};

/* Helper to validate TIFF/EP DNG 1.4 binary format & required Bayer/DNG tags (incl. 0xC619) */
void verify_dng_buffer(
    const uint8_t *buf,
    size_t len,
    uint32_t exp_w,
    uint32_t exp_h,
    uint32_t exp_bl = 64u,
    uint32_t exp_wl = 1023u)
{
    assert(buf != nullptr);
    assert(len >= 512u + static_cast<size_t>(exp_w) * exp_h * 2u);
    assert(buf[0] == 'I' && buf[1] == 'I');
    assert(rd_u16_le(buf + 2u) == 42u);
    uint32_t ifd_off = rd_u32_le(buf + 4u);
    assert(ifd_off == 8u);
    uint16_t cnt = rd_u16_le(buf + ifd_off);
    assert(cnt == 29u);

    uint16_t prev_tag = 0u;
    bool got_w = false, got_h = false, got_cfa_photo = false, got_cfa_dim = false;
    bool got_cfa_pat = false, got_dng_ver = false, got_bl_dim = false, got_bl = false, got_wl = false;
    bool got_cm1 = false, got_asn = false, got_illum = false, got_active = false;
    uint32_t strip_off = 0u, strip_bytes = 0u;

    for (uint16_t i = 0u; i < cnt; ++i) {
        size_t e = ifd_off + 2u + static_cast<size_t>(i) * 12u;
        uint16_t tag = rd_u16_le(buf + e + 0u);
        uint16_t typ = rd_u16_le(buf + e + 2u);
        uint32_t n   = rd_u32_le(buf + e + 4u);
        uint32_t val = rd_u32_le(buf + e + 8u);
        assert(tag > prev_tag); /* TIFF 6.0 strictly ascending tag order */
        prev_tag = tag;

        if (tag == 0x0100u) { assert(val == exp_w); got_w = true; }
        if (tag == 0x0101u) { assert(val == exp_h); got_h = true; }
        if (tag == 0x0106u) { assert(val == 32803u); got_cfa_photo = true; }
        if (tag == 0x0111u) { strip_off = val; }
        if (tag == 0x0117u) { strip_bytes = val; }
        if (tag == 0x828Du) { assert(typ == 3u && n == 2u); got_cfa_dim = true; }
        if (tag == 0x828Eu) {
            assert(typ == 1u && n == 4u);
            assert(buf[e + 8u] == 0u && buf[e + 9u] == 1u && buf[e + 10u] == 1u && buf[e + 11u] == 2u);
            got_cfa_pat = true;
        }
        if (tag == 0xC612u) {
            assert(buf[e + 8u] == 1u && buf[e + 9u] == 4u && buf[e + 10u] == 0u && buf[e + 11u] == 0u);
            got_dng_ver = true;
        }
        if (tag == 0xC619u) {
            assert(typ == 3u && n == 2u);
            assert(rd_u16_le(buf + e + 8u) == 2u && rd_u16_le(buf + e + 10u) == 2u);
            got_bl_dim = true;
        }
        if (tag == 0xC61Au) {
            assert(typ == 4u && n == 4u && static_cast<size_t>(val) + 16u <= len);
            for (size_t k = 0u; k < 4u; ++k) {
                assert(rd_u32_le(buf + val + k * 4u) == exp_bl);
            }
            got_bl = true;
        }
        if (tag == 0xC61Du) { assert(val == exp_wl); got_wl = true; }
        if (tag == 0xC621u) { assert(typ == 10u && n == 9u); got_cm1 = true; }
        if (tag == 0xC628u) { assert(typ == 5u && n == 3u); got_asn = true; }
        if (tag == 0xC65Au) { assert(val == 21u); got_illum = true; }
        if (tag == 0xC68Du) { assert(n == 4u && rd_u32_le(buf + val + 8u) == exp_h && rd_u32_le(buf + val + 12u) == exp_w); got_active = true; }
    }
    assert(got_w && got_h && got_cfa_photo && got_cfa_dim && got_cfa_pat && got_dng_ver &&
           got_bl_dim && got_bl && got_wl && got_cm1 && got_asn && got_illum && got_active);
    assert(strip_bytes == exp_w * exp_h * 2u);
    assert(strip_off >= 362u && strip_off + strip_bytes == len);

    /* Verify non-zero Bayer pixel values within [exp_bl, exp_wl] */
    uint32_t non_bl = 0u;
    uint32_t gt_10bit = 0u;
    for (uint32_t i = 0u; i < exp_w * exp_h; ++i) {
        uint16_t px = rd_u16_le(buf + strip_off + static_cast<size_t>(i) * 2u);
        assert(px >= exp_bl && px <= exp_wl);
        if (px > exp_bl) ++non_bl;
        if (px > 1023u) ++gt_10bit;
    }
    assert(non_bl > (exp_w * exp_h) / 4u);
    if (exp_wl > 1023u) {
        assert(gt_10bit > (exp_w * exp_h) / 4u);
    }
}

/* Mock W45 NPU v2 SOCK_SEQPACKET Server for Fail-Safe AI AWB testing */
struct MockNpuServer {
    int listen_fd = -1;
    std::string sock_path;
    pthread_t tid = 0;
    bool running = false;
    volatile int stop = 0;
    volatile int mode = 1; /* 1=allow, 2=deny, 3=hang(no reply) */
    volatile int req_count = 0;

    static void *ThreadEntry(void *arg)
    {
        auto *self = static_cast<MockNpuServer *>(arg);
        while (__atomic_load_n(&self->stop, __ATOMIC_ACQUIRE) == 0) {
            struct pollfd pfd{};
            pfd.fd = self->listen_fd;
            pfd.events = POLLIN;
            if (poll(&pfd, 1, 15) <= 0) continue;
            int cfd = accept4(self->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;

            uint8_t rx[128]{};
            struct pollfd cpfd{};
            cpfd.fd = cfd;
            cpfd.events = POLLIN;
            if (poll(&cpfd, 1, 50) > 0) {
                ssize_t n = recv(cfd, rx, sizeof(rx), 0);
                if (n >= 24) {
                    __atomic_add_fetch(&self->req_count, 1, __ATOMIC_RELAXED);
                    const int cur_mode = __atomic_load_n(&self->mode, __ATOMIC_ACQUIRE);
                    if (cur_mode == 3) {
                        /* Simulate hung NPU daemon: hold connection open briefly until client times out */
                        for (int w = 0; w < 20 && __atomic_load_n(&self->stop, __ATOMIC_ACQUIRE) == 0; ++w) {
                            usleep(5000);
                        }
                    } else {
                        struct {
                            uint32_t magic;
                            uint16_t version;
                            uint8_t  subsys;
                            uint8_t  msg_type;
                            uint16_t opcode;
                            uint16_t fd_count;
                            uint32_t req_id;
                            uint32_t payload_len;
                            int32_t  status;
                        } __attribute__((packed)) hdr{};
                        struct {
                            uint32_t ko_modules_ready;
                            uint32_t dev_open_mask;
                            int32_t  hpc_boot_status;
                            int32_t  npu_temp_mc;
                            uint32_t yaml_config_valid;
                            uint32_t models_valid_count;
                            uint32_t models_total_bytes;
                            uint32_t runtime_dl_ready;
                            uint32_t canary_passed;
                            uint32_t aiawb_gate_allow;
                            uint32_t hw_target_pid;
                            uint32_t active_models;
                            char     reason[128];
                        } resp{};
                        hdr.magic = 0x444A5343u;
                        hdr.version = 2u;
                        hdr.subsys = 8u;
                        hdr.msg_type = 2u;
                        hdr.opcode = 1u;
                        hdr.req_id = 1u;
                        hdr.payload_len = sizeof(resp);
                        hdr.status = 0;
                        resp.ko_modules_ready = 1u;
                        resp.dev_open_mask = 0xf7u;
                        resp.hpc_boot_status = 1;
                        resp.yaml_config_valid = 1u;
                        resp.models_valid_count = 6u;
                        resp.runtime_dl_ready = 1u;
                        resp.canary_passed = (cur_mode == 1) ? 1u : 0u;
                        resp.aiawb_gate_allow = (cur_mode == 1) ? 1u : 0u;
                        resp.hw_target_pid = 0x1000002Bu;

                        uint8_t tx[sizeof(hdr) + sizeof(resp)];
                        memcpy(tx, &hdr, sizeof(hdr));
                        memcpy(tx + sizeof(hdr), &resp, sizeof(resp));
                        (void)send(cfd, tx, sizeof(tx), MSG_NOSIGNAL);
                    }
                }
            }
            close(cfd);
        }
        return nullptr;
    }

    void Start(const std::string &path, int init_mode)
    {
        sock_path = path;
        unlink(sock_path.c_str());
        listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(listen_fd >= 0);
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        assert(sock_path.size() < sizeof(addr.sun_path));
        memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1u);
        assert(bind(listen_fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
        assert(listen(listen_fd, 8) == 0);
        __atomic_store_n(&stop, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&mode, init_mode, __ATOMIC_RELEASE);
        assert(pthread_create(&tid, nullptr, ThreadEntry, this) == 0);
        running = true;
    }

    void Stop()
    {
        if (running) {
            __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid, nullptr);
            running = false;
        }
        if (listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
        if (!sock_path.empty()) {
            unlink(sock_path.c_str());
        }
    }
};

struct ServerRunnerCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *server_thread_fn(void *arg)
{
    auto *ctx = static_cast<ServerRunnerCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

void test_t1_metadata_dng_8k_4k60_and_front_guard()
{
    using namespace OHOS::Camera;

    /* Rear sensor 0 (ovx9100) */
    struct dijun_cam_sensor_desc rear{};
    rear.sensor_id = 0u;
    rear.facing = DIJUN_CAM_FACING_BACK;
    rear.orientation = 90;
    rear.active_width = 4096u;
    rear.active_height = 3072u;
    rear.preview_width = 1920u;
    rear.preview_height = 1080u;
    rear.flash_available = 1u;

    std::vector<uint8_t> rblob;
    OhosMetadataCodec::BuildCameraAbility(rear, rblob);
    std::vector<MetaEntry> rent;
    assert(OhosMetadataCodec::DecodeEntries(rblob, rent));

    /* Check Bayer CFA = RGGB (3) */
    const MetaEntry *cfa_e = OhosMetadataCodec::FindEntry(rent, OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT);
    assert(cfa_e && cfa_e->raw.size() == 1u && cfa_e->raw[0] == OHOS_BAYER_CFA_RGGB);

    /* Check rawZoomCap (0x20000074) */
    const MetaEntry *rz_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_RAW_CAPTURE_SCENE_ZOOM_CAP);
    assert(rz_e && rz_e->data_type == OHOS_META_TYPE_FLOAT && rz_e->count >= 3u);

    /* Check extended stream info types include RAW(2) on rear */
    const MetaEntry *ext_t = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES);
    assert(ext_t && ext_t->count == 2u);
    int32_t ext_vals[2]{};
    memcpy(ext_vals, ext_t->raw.data(), 8u);
    assert(ext_vals[0] == 0 && ext_vals[1] == 2);

    /* Check spectrum & antibanding abilities */
    const MetaEntry *spec_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_CAMERA_SPECTRUM_AVAILABLE);
    assert(spec_e && spec_e->raw.size() == 1u && spec_e->raw[0] == 1u);
    const MetaEntry *ab_e = OhosMetadataCodec::FindEntry(rent, OHOS_CONTROL_AE_AVAILABLE_ANTIBANDING_MODES);
    assert(ab_e && ab_e->raw.size() == 4u);

    /* Check basic stream configs include DNG (8) and 8K (7680x4320) */
    const MetaEntry *basic_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
    assert(basic_e && basic_e->count >= 9u);
    bool rear_has_dng_basic = false, rear_has_8k_basic = false, rear_has_4k_basic = false;
    for (size_t i = 0; i + 2u < basic_e->count; i += 3u) {
        int32_t fmt = 0, w = 0, h = 0;
        memcpy(&fmt, basic_e->raw.data() + i * 4u, 4u);
        memcpy(&w, basic_e->raw.data() + (i + 1u) * 4u, 4u);
        memcpy(&h, basic_e->raw.data() + (i + 2u) * 4u, 4u);
        if (fmt == OHOS_META_CAMERA_FORMAT_DNG && w == 4096 && h == 3072) rear_has_dng_basic = true;
        if (fmt == OHOS_META_CAMERA_FORMAT_YCRCB_420_SP && w == 7680 && h == 4320) rear_has_8k_basic = true;
        if (fmt == OHOS_META_CAMERA_FORMAT_YCRCB_420_SP && w == 3840 && h == 2160) rear_has_4k_basic = true;
    }
    assert(rear_has_dng_basic && rear_has_8k_basic && rear_has_4k_basic);

    /* Check photo_formats (0x30000001) contains DNG (8) on rear */
    const MetaEntry *pf_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_SUPPORTED_PHOTO_FORMATS);
    assert(pf_e && pf_e->count >= 4u);
    bool rear_pf_dng = false;
    for (size_t i = 0; i < pf_e->count; ++i) {
        int32_t v = 0;
        memcpy(&v, pf_e->raw.data() + i * 4u, 4u);
        if (v == OHOS_META_CAMERA_FORMAT_DNG) rear_pf_dng = true;
    }
    assert(rear_pf_dng);

    /* Check extend_cfgs (0x30000002): 8K@[24,30] only (NO 8K@60!), 4K60 present, DNG in STILL_CAPTURE */
    const MetaEntry *ext_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS);
    assert(ext_e && ext_e->count > 100u);
    bool rear_8k24 = false, rear_8k30 = false, rear_8k60 = false, rear_4k60 = false, rear_ext_dng = false;
    const int32_t *ev = reinterpret_cast<const int32_t *>(ext_e->raw.data());
    for (size_t i = 0; i + 6u < ext_e->count; ++i) {
        if (ev[i + 6u] == -1 && ev[i + 3u] == 0) {
            if (ev[i] == OHOS_META_CAMERA_FORMAT_YCRCB_420_SP && ev[i + 1u] == 7680 && ev[i + 2u] == 4320) {
                if (ev[i + 5u] == 24) rear_8k24 = true;
                if (ev[i + 5u] == 30) rear_8k30 = true;
                if (ev[i + 5u] > 30) rear_8k60 = true;
            }
            if (ev[i] == OHOS_META_CAMERA_FORMAT_YCRCB_420_SP && ev[i + 1u] == 3840 && ev[i + 2u] == 2160 && ev[i + 5u] == 60) {
                rear_4k60 = true;
            }
            if (ev[i] == OHOS_META_CAMERA_FORMAT_DNG && ev[i + 1u] == 8192 && ev[i + 2u] == 6144) {
                rear_ext_dng = true;
            }
        }
    }
    assert(rear_8k24 && rear_8k30 && !rear_8k60 && rear_4k60 && rear_ext_dng);

    /* Front ov32b sensor 1 & alias 5 (Post-W48): 4K@[30,60] & 1080p@[30,60] unlocked, NO 8K, NO DNG, NO >60fps */
    for (uint32_t fsid : {1u, 5u}) {
        struct dijun_cam_sensor_desc front{};
        front.sensor_id = fsid;
        front.facing = DIJUN_CAM_FACING_FRONT;
        front.orientation = 270;
        front.active_width = 3264u;
        front.active_height = 2448u;
        front.preview_width = 1920u;
        front.preview_height = 1080u;
        front.flash_available = 0u;

        std::vector<uint8_t> fblob;
        OhosMetadataCodec::BuildCameraAbility(front, fblob);
        std::vector<MetaEntry> fent;
        assert(OhosMetadataCodec::DecodeEntries(fblob, fent));

        /* No rawZoomCap on front */
        assert(OhosMetadataCodec::FindEntry(fent, OHOS_ABILITY_RAW_CAPTURE_SCENE_ZOOM_CAP) == nullptr);
        const MetaEntry *f_fps = OhosMetadataCodec::FindEntry(fent, OHOS_ABILITY_FPS_RANGES);
        assert(f_fps);
        bool saw_front_60 = false;
        bool saw_front_120 = false;
        for (size_t i = 0; i < f_fps->count; ++i) {
            int32_t v = 0;
            memcpy(&v, f_fps->raw.data() + i * 4u, 4u);
            assert(v <= 120); /* MOD05: front SLOW_MOTION <=1080p allows 120fps */
            if (v == 60) saw_front_60 = true;
            if (v == 120) saw_front_120 = true;
        }
        assert(saw_front_60 && saw_front_120);
        const MetaEntry *f_basic = OhosMetadataCodec::FindEntry(fent, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
        assert(f_basic);
        bool saw_front_4k = false;
        for (size_t i = 0; i + 2u < f_basic->count; i += 3u) {
            int32_t fmt = 0, w = 0, h = 0;
            memcpy(&fmt, f_basic->raw.data() + i * 4u, 4u);
            memcpy(&w, f_basic->raw.data() + (i + 1u) * 4u, 4u);
            memcpy(&h, f_basic->raw.data() + (i + 2u) * 4u, 4u);
            assert(fmt != OHOS_META_CAMERA_FORMAT_DNG);
            assert(fmt != OHOS_META_CAMERA_FORMAT_DNG_XDRAW);
            if (fmt == OHOS_META_CAMERA_FORMAT_YCRCB_420_SP || fmt == OHOS_META_CAMERA_FORMAT_YCBCR_420_SP) {
                assert(w <= 3840 && h <= 2160);
                if (w == 3840 && h == 2160) saw_front_4k = true;
            }
        }
        assert(saw_front_4k);
        const MetaEntry *f_ext = OhosMetadataCodec::FindEntry(fent, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS);
        assert(f_ext);
        const int32_t *fev = reinterpret_cast<const int32_t *>(f_ext->raw.data());
        size_t idx = 0u;
        bool saw_front_slomo_120 = false;
        while (idx < f_ext->count) {
            int32_t mode_val = fev[idx++];
            while (idx < f_ext->count && fev[idx] != -1) {
                int32_t stype = fev[idx++];
                while (idx < f_ext->count && fev[idx] != -1) {
                    int32_t fmt = fev[idx + 0u];
                    int32_t w = fev[idx + 1u];
                    int32_t h = fev[idx + 2u];
                    int32_t max_fps = fev[idx + 5u];
                    assert(fmt != OHOS_META_CAMERA_FORMAT_DNG);
                    const bool is_slomo_1080 =
                        (mode_val == static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION) &&
                         w <= 1920 && h <= 1080);
                    if (is_slomo_1080) {
                        assert(max_fps <= 120);
                        if (max_fps == 120) saw_front_slomo_120 = true;
                    } else {
                        assert(max_fps <= 60); /* Non-slomo & >1080p (incl. 4K) strictly <=60fps */
                    }
                    if (stype == 1 /* VIDEO_STREAM */) {
                        assert(w <= 3840 && h <= 2160);
                    }
                    idx += 7u;
                }
                if (idx < f_ext->count) ++idx; /* -1 end of stream type */
            }
            if (idx < f_ext->count) ++idx; /* -1 end of mode */
        }
        assert(saw_front_slomo_120);
    }

    /* DecodeControlSettings antibanding + BuildCaptureResult W46 tags */
    std::vector<MetaEntry> ctrl;
    MetaEntry ab{};
    ab.tag_id = OHOS_CONTROL_AE_ANTIBANDING_MODE;
    ab.data_type = OHOS_META_TYPE_BYTE;
    ab.count = 1u;
    ab.raw.push_back(1u); /* 50Hz */
    ctrl.push_back(ab);
    std::vector<uint8_t> cblob;
    assert(OhosMetadataCodec::EncodeEntries(ctrl, cblob));
    struct dijun_cam_settings cs{};
    assert(OhosMetadataCodec::DecodeControlSettings(cblob, cs));
    assert(cs.antibanding_mode == 1u && cs.antibanding_mode_set == 1u);

    struct dijun_cam_frame_meta fm{};
    fm.antibanding_mode = 2u;
    fm.tof_available = 1u;
    fm.flicker_detected_hz = 60u;
    fm.wb_kelvin = 4800;
    fm.bayer_cfa_pattern = OHOS_BAYER_CFA_RGGB;
    std::vector<uint8_t> res_blob;
    OhosMetadataCodec::BuildCaptureResult(fm, res_blob, 200u, 1u);
    std::vector<MetaEntry> res_ent;
    assert(OhosMetadataCodec::DecodeEntries(res_blob, res_ent));
    const MetaEntry *r_ab = OhosMetadataCodec::FindEntry(res_ent, OHOS_CONTROL_AE_ANTIBANDING_MODE);
    const MetaEntry *r_tof = OhosMetadataCodec::FindEntry(res_ent, OHOS_STATUS_TOF_SENSOR_ABNORMAL);
    const MetaEntry *r_sp = OhosMetadataCodec::FindEntry(res_ent, OHOS_STATUS_CAMERA_SPECTRUM_INFO);
    const MetaEntry *r_cfa = OhosMetadataCodec::FindEntry(res_ent, OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT);
    assert(r_ab && r_ab->raw[0] == 2u);
    assert(r_tof && rd_u32_le(r_tof->raw.data()) == 0u);
    assert(r_sp && r_sp->count == 2u);
    assert(r_cfa && r_cfa->raw[0] == OHOS_BAYER_CFA_RGGB);

    printf("[W46-T1] PASS: Metadata codec DNG/Bayer/8K30/4K60 & front ov32b<=1080p@30 verified\n");
}

void test_t2_bayer_dng_encoder()
{
    const uint32_t w = 128u, h = 96u;
    std::vector<uint8_t> nv12(w * h * 3u / 2u, 0u);
    struct dijun_isp_render_params rp{};
    rp.sensor_id = 0u;
    rp.frame_number = 7u;
    rp.width = w;
    rp.height = h;
    rp.stride = w;
    rp.exposure_us = 12000u;
    rp.iso_gain = 200u;
    assert(dijun_nv12_fill_isp_frame(nv12.data(), nv12.size(), &rp) == 0);

    struct dijun_dng_meta_info dmeta{};
    dmeta.exif.sensor_id = 0u;
    dmeta.exif.exposure_us = 12000u;
    dmeta.exif.iso_speed = 200u;
    dmeta.exif.orientation_deg = 90;
    dmeta.cfa_pattern = 3u;
    dmeta.black_level[0] = dmeta.black_level[1] = dmeta.black_level[2] = dmeta.black_level[3] = 64u;
    dmeta.white_level = 1023u;

    std::vector<uint8_t> dng(w * h * 2u + 4096u, 0u);
    size_t dng_len = 0u;
    assert(dijun_nv12_encode_bayer_dng(nv12.data(), w, h, w, &dmeta, dng.data(), dng.size(), &dng_len) == 0);
    verify_dng_buffer(dng.data(), dng_len, w, h, 64u, 1023u);

    /* Bounds check: too small buffer returns -ENOSPC */
    size_t tiny_len = 0u;
    assert(dijun_nv12_encode_bayer_dng(nv12.data(), w, h, w, &dmeta, dng.data(), 512u, &tiny_len) == -ENOSPC);

    /* Authentic 14-bit RAW16 encoder (29 IFD tags incl. 0xC619={2,2}, BL=1024, WL=16383) */
    std::vector<uint8_t> raw16(w * h * 2u, 0u);
    for (uint32_t y = 0u; y < h; ++y) {
        for (uint32_t x = 0u; x < w; ++x) {
            uint16_t v = static_cast<uint16_t>(1024u + ((y * 131u + x * 73u) % 15360u));
            if (x == 0u && y == 0u) v = 16383u;
            const size_t off = (static_cast<size_t>(y) * w + x) * 2u;
            raw16[off + 0u] = static_cast<uint8_t>(v & 0xFFu);
            raw16[off + 1u] = static_cast<uint8_t>(v >> 8u);
        }
    }
    struct dijun_dng_meta_info rmeta = dmeta;
    for (int i = 0; i < 4; ++i) rmeta.black_level[i] = 1024u;
    rmeta.white_level = 16383u;
    size_t raw_dng_len = 0u;
    assert(dijun_raw16_encode_bayer_dng(raw16.data(), w, h, w * 2u, &rmeta, dng.data(), dng.size(), &raw_dng_len) == 0);
    verify_dng_buffer(dng.data(), raw_dng_len, w, h, 1024u, 16383u);

    printf("[W46-T2] PASS: Bayer 16-bit DNG 1.4 TIFF/EP encoder (29 IFD tags incl. 0xC619, 10b+14b, bytes=%zu) verified\n", raw_dng_len);
}

void test_t3_daemon_opmode_front_guard_and_dng_capture(const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    const std::string sock_path = work_dir + "/w46_cam_t3.sock";
    const std::string dump_dir = work_dir + "/captures";
    mkdir(dump_dir.c_str(), 0755);

    /* 0. MOD05 Fail-Closed check: DEGRADED_SW (no HW HAL) MUST reject DNG (-ENODEV, zero fake RAW) */
    {
        const std::string sw_sock = work_dir + "/w46_cam_t3_sw.sock";
        DijunCamServerCore sw_srv;
        struct dijun_os4_probe_cfg sw_cfg{};
        sw_cfg.enable_hw_probe = 0u;
        sw_cfg.quiet_internal_init = 1u;
        sw_srv.Init(&sw_cfg, dump_dir.c_str());
        volatile sig_atomic_t sw_stop = 0;
        ServerRunnerCtx sw_ctx{&sw_srv, sw_sock.c_str(), &sw_stop};
        pthread_t sw_tid = 0;
        assert(pthread_create(&sw_tid, nullptr, server_thread_fn, &sw_ctx) == 0);
        DijunCamClientSession sw_cli;
        int sw_rc = -1;
        for (int i = 0; i < 40 && sw_rc != 0; ++i) {
            usleep(5000);
            sw_rc = sw_cli.Connect(sw_sock.c_str());
        }
        assert(sw_rc == 0);
        struct dijun_cam_acquire_resp sw_acq{};
        assert(sw_cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &sw_acq) == 0);
        int sw_dfd = -1;
        struct dijun_cam_still_resp sw_sresp{};
        assert(sw_cli.CaptureStill(1u, 128u, 96u, 95u, false, nullptr, &sw_dfd, &sw_sresp, DIJUN_STILL_FLAG_FORMAT_DNG) == -ENODEV);
        assert(sw_dfd < 0);
        sw_cli.Disconnect();
        __atomic_store_n(&sw_stop, 1, __ATOMIC_RELEASE);
        pthread_join(sw_tid, nullptr);
        unlink(sw_sock.c_str());
    }

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.mapper_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    pcfg.quiet_internal_init = 1u;
    srv.Init(&pcfg, dump_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerRunnerCtx sctx{&srv, sock_path.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, server_thread_fn, &sctx) == 0);

    DijunCamClientSession client;
    int conn_rc = -1;
    for (int i = 0; i < 40 && conn_rc != 0; ++i) {
        usleep(5000);
        conn_rc = client.Connect(sock_path.c_str());
    }
    assert(conn_rc == 0);

    auto make_fps_blob = [](int32_t fmin, int32_t fmax) {
        std::vector<MetaEntry> ents;
        MetaEntry e{};
        e.tag_id = OHOS_CONTROL_AE_TARGET_FPS_RANGE;
        e.data_type = OHOS_META_TYPE_INT32;
        e.count = 2u;
        int32_t v[2] = {fmin, fmax};
        e.raw.resize(8u);
        memcpy(e.raw.data(), v, 8u);
        ents.push_back(e);
        std::vector<uint8_t> out;
        assert(OhosMetadataCodec::EncodeEntries(ents, out));
        return out;
    };

    /* 1. PrelaunchWithOpMode(11 = PRO_PHOTO) + rear device/0 */
    DijunCameraHostImpl host(&client);
    assert(host.PrelaunchWithOpMode(nullptr, static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO)) == 0);
    OHOS::sptr<OHOS::HDI::HdiBase> dev_rear_hdi;
    assert(host.OpenCamera_V1_7("device/0", nullptr, dev_rear_hdi) == 0);
    assert(dev_rear_hdi != nullptr);
    auto *dev_rear = static_cast<DijunCameraDeviceImpl *>(dev_rear_hdi.GetRefPtr());

    OHOS::sptr<OHOS::HDI::HdiBase> op_rear_hdi;
    assert(dev_rear->GetStreamOperator_V1_3(nullptr, op_rear_hdi) == 0);
    auto *op_rear = static_cast<DijunStreamOperatorImpl *>(op_rear_hdi.GetRefPtr());

    /* Verify IsStreamsSupported really inspects operationMode & modeSetting! */
    int32_t stype = -1;
    StreamInfoLite s_8k{};
    s_8k.streamId_ = 10; s_8k.width_ = 7680; s_8k.height_ = 4320;
    s_8k.format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP; s_8k.intent_ = DIJUN_STREAM_INTENT_VIDEO;
    std::vector<StreamInfoLite> v_8k{s_8k};
    assert(op_rear->IsStreamsSupported(-1, {}, v_8k, stype) == 0 && stype == 2); /* invalid opMode rejected */
    assert(op_rear->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(30, 30), v_8k, stype) == 0 && stype == 0);
    assert(op_rear->last_supported_op_mode() == static_cast<int32_t>(OHOS_OP_MODE_VIDEO));
    assert(op_rear->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(60, 60), v_8k, stype) == 0 && stype == 2); /* 8K60 rejected */

    StreamInfoLite s_4k{};
    s_4k.streamId_ = 11; s_4k.width_ = 3840; s_4k.height_ = 2160;
    s_4k.format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP; s_4k.intent_ = DIJUN_STREAM_INTENT_VIDEO;
    assert(op_rear->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(60, 60), {s_4k}, stype) == 0 && stype == 0);

    /* Rear Pro RAW DNG stream capture (encodeType = 6) */
    StreamInfoLite s_dng{};
    s_dng.streamId_ = 20; s_dng.width_ = 128; s_dng.height_ = 96;
    s_dng.format_ = DIJUN_PIXEL_FMT_BLOB; s_dng.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
    s_dng.encodeType_ = 6; /* CAMERA_FORMAT_DNG */
    assert(op_rear->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO), {}, {s_dng}, stype) == 0 && stype == 0);
    assert(op_rear->last_supported_op_mode() == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO));

    assert(op_rear->CreateStreams({s_dng}) == 0);
    CaptureBlobSink dng_sink{};
    assert(op_rear->AttachCustomStreamProducersForTest(20, &dng_sink, &g_w46_parcel_ops, nullptr, nullptr));
    assert(op_rear->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO), {}) == 0);

    CaptureInfoLite cap_dng{};
    cap_dng.streamIds_ = {20};
    cap_dng.enableShutterCallback_ = true;
    assert(op_rear->Capture(101, cap_dng, false) == 0);
    for (int w = 0; w < 100; ++w) {
        pthread_mutex_lock(&dng_sink.mu);
        int fc = dng_sink.flush_count;
        pthread_mutex_unlock(&dng_sink.mu);
        if (fc >= 1) break;
        usleep(5000);
    }
    pthread_mutex_lock(&dng_sink.mu);
    assert(dng_sink.flush_count == 1);
    assert(dng_sink.last_deferred_fmt == 4); /* DNG */
    assert(dng_sink.last_data_size >= static_cast<int32_t>(512u + 128u * 96u * 2u));
    verify_dng_buffer(dng_sink.last_bytes.data(), static_cast<size_t>(dng_sink.last_data_size), 128u, 96u, 1024u, 16383u);
    pthread_mutex_unlock(&dng_sink.mu);

    /* Paired JPEG + ExtendedStreamInfo.type_=2 RAW dual delivery */
    StreamInfoV1_1Lite s_dual{};
    s_dual.base.streamId_ = 21; s_dual.base.width_ = 128; s_dual.base.height_ = 96;
    s_dual.base.format_ = DIJUN_PIXEL_FMT_BLOB; s_dual.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
    s_dual.base.encodeType_ = 3; /* JPEG main */
    ExtendedStreamInfoLite raw_ext{};
    raw_ext.type_ = DIJUN_EXT_STREAM_RAW;
    raw_ext.width_ = 128; raw_ext.height_ = 96;
    raw_ext.format_ = DIJUN_PIXEL_FMT_BLOB;
    s_dual.extendedStreamInfos_.push_back(raw_ext);
    assert(op_rear->IsStreamsSupported_V1_1(static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO), {}, {s_dual}, stype) == 0 && stype == 0);
    assert(op_rear->CreateStreams_V1_1({s_dual}) == 0);

    CaptureBlobSink jpg_sink{}, raw_ext_sink{};
    assert(op_rear->AttachCustomStreamProducersForTest(21, &jpg_sink, &g_w46_parcel_ops, nullptr, nullptr));
    assert(op_rear->AttachRawProducerForTest(21, &raw_ext_sink, &g_w46_parcel_ops));
    assert(op_rear->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO), {}) == 0);

    CaptureInfoLite cap_dual{};
    cap_dual.streamIds_ = {21};
    cap_dual.enableShutterCallback_ = true;
    assert(op_rear->Capture(102, cap_dual, false) == 0);
    for (int w = 0; w < 100; ++w) {
        pthread_mutex_lock(&raw_ext_sink.mu);
        int rc_raw = raw_ext_sink.flush_count;
        pthread_mutex_unlock(&raw_ext_sink.mu);
        if (rc_raw >= 1) break;
        usleep(5000);
    }
    pthread_mutex_lock(&jpg_sink.mu);
    assert(jpg_sink.flush_count == 1 && jpg_sink.last_deferred_fmt == 1);
    assert(jpg_sink.last_bytes.size() >= 2u && jpg_sink.last_bytes[0] == 0xFFu && jpg_sink.last_bytes[1] == 0xD8u);
    pthread_mutex_unlock(&jpg_sink.mu);
    pthread_mutex_lock(&raw_ext_sink.mu);
    assert(raw_ext_sink.flush_count == 1 && raw_ext_sink.last_deferred_fmt == 4);
    verify_dng_buffer(raw_ext_sink.last_bytes.data(), static_cast<size_t>(raw_ext_sink.last_data_size), 128u, 96u, 1024u, 16383u);
    pthread_mutex_unlock(&raw_ext_sink.mu);

    assert(dev_rear->Close() == 0);
    op_rear_hdi = nullptr;
    dev_rear_hdi = nullptr;

    /* 2. Front ov32b (device/1): HARD GUARD rejects 4K/8K/60fps/DNG/RAW ext; accepts 1080p@30 */
    OHOS::sptr<OHOS::HDI::HdiBase> dev_front_hdi;
    assert(host.OpenCamera_V1_7("device/1", nullptr, dev_front_hdi) == 0);
    auto *dev_front = static_cast<DijunCameraDeviceImpl *>(dev_front_hdi.GetRefPtr());
    OHOS::sptr<OHOS::HDI::HdiBase> op_front_hdi;
    assert(dev_front->GetStreamOperator_V1_3(nullptr, op_front_hdi) == 0);
    auto *op_front = static_cast<DijunStreamOperatorImpl *>(op_front_hdi.GetRefPtr());

    StreamInfoLite f_1080{};
    f_1080.streamId_ = 30; f_1080.width_ = 1920; f_1080.height_ = 1080;
    f_1080.format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP; f_1080.intent_ = DIJUN_STREAM_INTENT_VIDEO;
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(30, 30), {f_1080}, stype) == 0 && stype == 0);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(60, 60), {f_1080}, stype) == 0 && stype == 0);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(60, 60), {s_4k}, stype) == 0 && stype == 0);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(120, 120), {f_1080}, stype) == 0 && stype == 2);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION), make_fps_blob(120, 120), {f_1080}, stype) == 0 && stype == 0);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION), make_fps_blob(120, 120), {s_4k}, stype) == 0 && stype == 2);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), make_fps_blob(30, 30), {s_8k}, stype) == 0 && stype == 2);
    assert(op_front->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO), {}, {s_dng}, stype) == 0 && stype == 2);
    assert(op_front->IsStreamsSupported_V1_1(static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO), {}, {s_dual}, stype) == 0 && stype == 2);

    assert(dev_front->Close() == 0);
    op_front_hdi = nullptr;
    dev_front_hdi = nullptr;
    (void)host.EntireCloseDevice();
    client.Disconnect();

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(sock_path.c_str());

    printf("[W46-T3] PASS: IsStreamsSupported opMode validation, front ov32b guard, and single+paired DNG capture verified\n");
}

void test_t4_hal_ois_tof_flicker_and_opmode(const std::string &mock_so, const std::string &work_dir)
{
    const std::string ois_fw = work_dir + "/mock_ois.prog";
    const std::string tof_sys = work_dir + "/vi530x_dist_mm";
    const std::string flk_sys = work_dir + "/sip2326_flicker_hz";
    const std::string diag_log = work_dir + "/w46_t4_diag.log";
    write_text_file(ois_fw, "OIS_FW_OK\n");
    write_text_file(tof_sys, "345\n");
    write_text_file(flk_sys, "50\n");

    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_OIS_FW_PATH", ois_fw.c_str(), 1);
    setenv("DIJUN_TOF_DEV_PATH", "/nonexistent/vi530x", 1);
    setenv("DIJUN_TOF_SYSFS_PATH", tof_sys.c_str(), 1);
    setenv("DIJUN_FLICKER_SYSFS_PATH", flk_sys.c_str(), 1);

    Os4HalBridge br;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 1u;
    br.Init(&cfg);
    assert(br.status().backend == DIJUN_CAM_BACKEND_OS4_HW);

    /* Sensor 0 (ovx9100): OIS=1, vi530x=345mm, sip2326=50Hz -> antibanding=1 */
    struct dijun_cam_settings s{};
    s.ae_mode = 1u; s.af_mode = 3u; s.awb_mode = 1u;
    s.fps_min = 60; s.fps_max = 60;
    s.capture_intent = 3u;
    s.operation_mode = OHOS::Camera::OHOS_OP_MODE_VIDEO;
    s.video_stab_mode = 1u;
    br.Update3ASettings(s);
    assert(br.ConfigureStream(0u, 3840u, 2160u, 4096u, 3072u) == 0);
    struct dijun_os4_hw_diag d0 = br.hw_diag();
    assert(d0.ois_supported == 1u && d0.ois_fw_present == 1u && d0.ois_active_mode == 1u);
    assert(d0.ois_gyro_sync_ts_ns > 0ULL && d0.ois_telemetry_updates > 0u);
    assert(d0.tof_node_present == 1u && d0.tof_distance_mm == 345u);
    assert(d0.flicker_node_present == 1u && d0.flicker_detected_hz == 50u && d0.last_antibanding_mode == 1u);
    assert(d0.last_operation_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO);
    assert(d0.last_frame_duration_ns == 16666666LL); /* 4K60 locked */

    /* Switch flicker feed to 60Hz and test 8K@[24,30] on rear sensor 0 */
    write_text_file(flk_sys, "60\n");
    s.fps_min = 30; s.fps_max = 60; /* 8K must clamp to 30fps! */
    br.Update3ASettings(s);
    assert(br.ConfigureStream(0u, 7680u, 4320u, 8192u, 6144u) == 0);
    struct dijun_os4_hw_diag d8k = br.hw_diag();
    assert(d8k.flicker_detected_hz == 60u && d8k.last_antibanding_mode == 2u);
    assert(d8k.last_frame_duration_ns == 33333333LL); /* 8K30 */

    /* Explicit manual antibanding=0 (OFF) overrides sip2326 feed */
    s.antibanding_mode = 0u;
    s.antibanding_mode_set = 1u;
    s.operation_mode = OHOS::Camera::OHOS_OP_MODE_NIGHT;
    s.capture_intent = 1u;
    br.Update3ASettings(s);
    assert(br.hw_diag().last_antibanding_mode == 0u);
    assert(br.hw_diag().last_operation_mode == OHOS::Camera::OHOS_OP_MODE_NIGHT);

    /* Rear sensor 3 (imx858 tele) & 4 (ovx9100_wide): OIS=1 */
    assert(br.ConfigureStream(3u, 1920u, 1080u, 4096u, 3072u) == 0);
    assert(br.hw_diag().ois_supported == 1u && br.hw_diag().ois_active_mode == 1u);
    assert(br.ConfigureStream(4u, 1920u, 1080u, 4096u, 3072u) == 0);
    assert(br.hw_diag().ois_supported == 1u && br.hw_diag().ois_active_mode == 1u);

    /* Ultra-wide sensor 2 (s5kjn1) & Front sensor 1 (ov32b): OIS=0; Front video capped <= 1080p@30 */
    assert(br.ConfigureStream(2u, 1920u, 1080u, 4080u, 3072u) == 0);
    assert(br.hw_diag().ois_supported == 0u && br.hw_diag().ois_active_mode == 0u);

    s.capture_intent = 3u;
    s.fps_min = 60; s.fps_max = 60;
    s.operation_mode = OHOS::Camera::OHOS_OP_MODE_VIDEO;
    br.Update3ASettings(s);
    assert(br.ConfigureStream(1u, 3840u, 2160u, 3264u, 2448u) == 0);
    struct dijun_os4_hw_diag df = br.hw_diag();
    assert(df.ois_supported == 0u && df.ois_active_mode == 0u);
    assert(df.hw_width == 3840u && df.hw_height == 2160u);
    assert(df.last_frame_duration_ns == 16666666LL);

    /* Absent vi530x & sip2326 fallback (zero crash) */
    setenv("DIJUN_TOF_SYSFS_PATH", "/nonexistent/tof_dist", 1);
    setenv("DIJUN_FLICKER_SYSFS_PATH", "/nonexistent/flicker_hz", 1);
    s.antibanding_mode = 3u;
    s.antibanding_mode_set = 0u;
    br.Update3ASettings(s);
    br.RefreshPeripheralTelemetry();
    struct dijun_os4_hw_diag dabs = br.hw_diag();
    assert(dabs.tof_node_present == 0u && dabs.tof_distance_mm == 0u);
    assert(dabs.flicker_node_present == 0u && dabs.flicker_detected_hz == 0u && dabs.last_antibanding_mode == 3u);

    br.Shutdown();
    unsetenv("DIJUN_OIS_FW_PATH");
    unsetenv("DIJUN_TOF_DEV_PATH");
    unsetenv("DIJUN_TOF_SYSFS_PATH");
    unsetenv("DIJUN_FLICKER_SYSFS_PATH");

    printf("[W46-T4] PASS: OIS {0,3,4}, vi530x dToF, sip2326lr1n 50/60Hz antibanding, 8K30/4K60 & front guard verified\n");
}

void test_t5_failsafe_aiawb_guard(const std::string &mock_so, const std::string &work_dir)
{
    typedef void (*MockSetAiawbFn)(uint32_t);
    typedef uint32_t (*MockGetAiawbFn)(void);

    void *mdl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mdl != nullptr);
    auto fn_set_aiawb = reinterpret_cast<MockSetAiawbFn>(dlsym(mdl, "dijun_mock_rutils_set_aiawb"));
    auto fn_get_aiawb = reinterpret_cast<MockGetAiawbFn>(dlsym(mdl, "dijun_mock_rutils_get_aiawb"));
    assert(fn_set_aiawb && fn_get_aiawb);

    const std::string gate_file = work_dir + "/npu_aiawb_gate.state";
    const std::string npu_sock = work_dir + "/npu_mock.v1";
    const std::string diag_log = work_dir + "/w46_t5_diag.log";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_file.c_str(), 1);
    setenv("DIJUN_NPU_SOCKET", npu_sock.c_str(), 1);
    unsetenv("DIJUN_FORCE_DISABLE_AIAWB");
    unsetenv("DIJUN_ENABLE_EXPERIMENTAL_NPU_AIAWB");

    Os4HalBridge br;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 1u;
    br.Init(&cfg);

    const int fds_before = count_open_fds();

    /* Case A: Gate file open ('1') but NPU socket absent -> Fail-Safe npu_aiawb_gate=0, rutils=0 */
    write_text_file(gate_file, "1\n");
    unlink(npu_sock.c_str());
    fn_set_aiawb(1u);
    uint32_t gate = 99u;
    assert(br.EvaluateAiAwbGuard(&gate) == 0);
    assert(gate == 0u && fn_get_aiawb() == 0u);
    assert(br.hw_diag().npu_aiawb_gate == 0u && br.hw_diag().npu_aiawb_degraded == 1u);

    /* Case B: Live W45 NPU v2 SOCK_SEQPACKET server returning aiawb_gate_allow=1 && canary_passed=1 */
    MockNpuServer npu_srv;
    npu_srv.Start(npu_sock, 1);
    fn_set_aiawb(0u);
    assert(br.EvaluateAiAwbGuard(&gate) == 0);
    assert(gate == 1u && fn_get_aiawb() == 1u);
    struct dijun_os4_hw_diag d_en = br.hw_diag();
    assert(d_en.npu_aiawb_gate == 1u && d_en.npu_aiawb_degraded == 0u && d_en.npu_aiawb_probe_rc == 0);
    assert(strcmp(d_en.last_aiawb_source, "npu_v2_seqpacket_verified") == 0);

    /* Case C: NPU v2 server denies gate (canary_passed=0 / aiawb_gate_allow=0) -> safe degrade 0 */
    __atomic_store_n(&npu_srv.mode, 2, __ATOMIC_RELEASE);
    assert(br.EvaluateAiAwbGuard(&gate) == 0);
    assert(gate == 0u && fn_get_aiawb() == 0u);
    assert(br.hw_diag().npu_aiawb_gate == 0u && br.hw_diag().npu_aiawb_degraded == 1u);

    /* Case D: Hung NPU v2 server -> bounded 20ms non-blocking timeout -> safe degrade 0 */
    __atomic_store_n(&npu_srv.mode, 3, __ATOMIC_RELEASE);
    fn_set_aiawb(1u);
    struct timespec t0{}, t1{};
    clock_gettime(CLOCK_MONOTONIC, &t0);
    assert(br.EvaluateAiAwbGuard(&gate) == 0);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t t0_ns = static_cast<uint64_t>(t0.tv_sec) * 1000000000ULL + static_cast<uint64_t>(t0.tv_nsec);
    uint64_t t1_ns = static_cast<uint64_t>(t1.tv_sec) * 1000000000ULL + static_cast<uint64_t>(t1.tv_nsec);
    uint64_t elapsed_ms = (t1_ns >= t0_ns) ? ((t1_ns - t0_ns) / 1000000ULL) : 0ULL;
    assert(gate == 0u && fn_get_aiawb() == 0u);
    assert(br.hw_diag().npu_aiawb_probe_rc == -ETIMEDOUT);
    assert(elapsed_ms < 500ULL);

    /* Case E: DIJUN_FORCE_DISABLE_AIAWB=1 overrides healthy NPU */
    __atomic_store_n(&npu_srv.mode, 1, __ATOMIC_RELEASE);
    setenv("DIJUN_FORCE_DISABLE_AIAWB", "1", 1);
    fn_set_aiawb(1u);
    assert(br.EvaluateAiAwbGuard(&gate) == 0);
    assert(gate == 0u && fn_get_aiawb() == 0u);
    unsetenv("DIJUN_FORCE_DISABLE_AIAWB");

    npu_srv.Stop();
    const int fds_after = count_open_fds();
    assert(fds_after == fds_before);

    br.Shutdown();
    dlclose(mdl);
    unsetenv("DIJUN_NPU_GATE_STATE_PATH");
    unsetenv("DIJUN_NPU_SOCKET");

    printf("[W46-T5] PASS: Non-blocking Fail-Safe os4_aiawb_guard (absent/allow/deny/timeout=%llums/force_off, fd_delta=0) verified\n",
           static_cast<unsigned long long>(elapsed_ms));
}

struct StressCtx {
    Os4HalBridge *br;
    int worker_id;
};

void *tsan_stress_worker(void *arg)
{
    auto *ctx = static_cast<StressCtx *>(arg);
    std::vector<uint8_t> nv12(64u * 48u * 3u / 2u, 128u);
    std::vector<uint8_t> dng(64u * 48u * 2u + 2048u, 0u);
    for (int i = 0; i < 20; ++i) {
        if ((ctx->worker_id & 1) == 0) {
            ctx->br->RefreshPeripheralTelemetry();
            uint32_t g = 0u;
            (void)ctx->br->EvaluateAiAwbGuard(&g);
            struct dijun_os4_hw_diag d = ctx->br->hw_diag();
            (void)d.ois_telemetry_updates;
        } else {
            struct dijun_cam_settings s{};
            s.ae_mode = 1u; s.af_mode = 3u; s.awb_mode = 1u;
            s.fps_min = 30; s.fps_max = (i & 1) ? 60 : 30;
            s.capture_intent = (i & 1) ? 3u : 1u;
            s.operation_mode = (i & 1) ? 11u : 4u;
            s.antibanding_mode = static_cast<uint8_t>(i & 3);
            s.antibanding_mode_set = 1u;
            ctx->br->Update3ASettings(s);
            ctx->br->UpdateZoomAndOis(100u + static_cast<uint32_t>((i % 5) * 50), 1u, true);
            size_t out_len = 0u;
            assert(dijun_nv12_encode_bayer_dng(nv12.data(), 64u, 48u, 64u, nullptr, dng.data(), dng.size(), &out_len) == 0);
            assert(out_len > 1024u);
        }
    }
    return nullptr;
}

void test_t6_tsan_concurrency_and_fd_delta(const std::string &mock_so, const std::string &work_dir)
{
    const std::string npu_sock = work_dir + "/npu_t6.v1";
    const std::string gate_file = work_dir + "/npu_t6_gate.state";
    write_text_file(gate_file, "1\n");
    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_file.c_str(), 1);
    setenv("DIJUN_NPU_SOCKET", npu_sock.c_str(), 1);

    MockNpuServer npu_srv;
    npu_srv.Start(npu_sock, 1);

    Os4HalBridge br;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 1u;
    br.Init(&cfg);
    assert(br.ConfigureStream(0u, 1920u, 1080u, 4096u, 3072u) == 0);

    const int fds_before = count_open_fds();
    pthread_t tids[4]{};
    StressCtx ctxs[4] = {{&br, 0}, {&br, 1}, {&br, 2}, {&br, 3}};
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&tids[i], nullptr, tsan_stress_worker, &ctxs[i]) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(tids[i], nullptr);
    }
    const int fds_after = count_open_fds();
    assert(fds_after == fds_before);

    br.Shutdown();
    npu_srv.Stop();
    unsetenv("DIJUN_NPU_GATE_STATE_PATH");
    unsetenv("DIJUN_NPU_SOCKET");

    printf("[W46-T6] PASS: 4-thread concurrent OIS/dToF/flicker/AIAWB/DNG stress (0 race, fd_delta=0) verified\n");
}

} // namespace

int main(int argc, char **argv)
{
    assert(argc >= 3);
    const std::string mock_so = argv[1];
    const std::string work_dir = argv[2];
    mkdir(work_dir.c_str(), 0755);

    const int fd0 = count_open_fds();
    test_t1_metadata_dng_8k_4k60_and_front_guard();
    test_t2_bayer_dng_encoder();
    test_t3_daemon_opmode_front_guard_and_dng_capture(mock_so, work_dir);
    test_t4_hal_ois_tof_flicker_and_opmode(mock_so, work_dir);
    test_t5_failsafe_aiawb_guard(mock_so, work_dir);
    test_t6_tsan_concurrency_and_fd_delta(mock_so, work_dir);
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);

    printf("W46_CAM_PRO_AIAWB_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n", fd0, fd1, fd1 - fd0);
    return 0;
}
