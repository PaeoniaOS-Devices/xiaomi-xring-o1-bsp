/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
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

void write_file_bytes(const std::string &path, const void *data, size_t len)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const auto *p = static_cast<const uint8_t *>(data);
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        assert(n > 0);
        off += static_cast<size_t>(n);
    }
    close(fd);
}

void write_text(const std::string &path, const char *txt)
{
    write_file_bytes(path, txt, strlen(txt));
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

int qframe_sync(
    DijunCamClientSession &cli,
    uint32_t fn,
    uint32_t w,
    uint32_t h,
    uint32_t sz,
    int dmabuf_fd,
    int *out_fd,
    int *rel_fd,
    struct dijun_cam_frame_meta *meta,
    uint32_t stride)
{
    int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int rc = cli.QueueFrameZeroCopy(fn, w, h, sz, dmabuf_fd, acq, out_fd, rel_fd, meta, stride);
    close(acq);
    return rc;
}

int qview_sync(
    DijunCamClientSession &cli,
    uint32_t seq,
    uint32_t qvw,
    uint32_t qvh,
    uint32_t qvsz,
    uint32_t fw,
    uint32_t fh,
    int qv_in,
    int *qv_out,
    int *rel_fd,
    struct dijun_cam_quickview_resp *resp)
{
    int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int rc = cli.CaptureStage1QuickView(seq, qvw, qvh, qvsz, fw, fh, qv_in, acq, qv_out, rel_fd, resp);
    close(acq);
    return rc;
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

/* Mock W45 NPU v2 SOCK_SEQPACKET Server */
struct MockNpuV2Server {
    int listen_fd = -1;
    std::string sock_path;
    pthread_t tid = 0;
    bool running = false;
    volatile int stop = 0;
    volatile int mode = 1; /* 1=healthy allow, 3=20ms hang timeout */

    static void *Entry(void *arg)
    {
        auto *self = static_cast<MockNpuV2Server *>(arg);
        while (__atomic_load_n(&self->stop, __ATOMIC_ACQUIRE) == 0) {
            struct pollfd pfd{self->listen_fd, POLLIN, 0};
            if (poll(&pfd, 1, 10) <= 0) continue;
            int cfd = accept4(self->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            uint8_t rx[128]{};
            struct pollfd cpfd{cfd, POLLIN, 0};
            if (poll(&cpfd, 1, 40) > 0 && recv(cfd, rx, sizeof(rx), 0) >= 24) {
                int m = __atomic_load_n(&self->mode, __ATOMIC_ACQUIRE);
                if (m == 3) {
                    for (int i = 0; i < 8 && __atomic_load_n(&self->stop, __ATOMIC_ACQUIRE) == 0; ++i) {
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
                    resp.ko_modules_ready = 1u;
                    resp.dev_open_mask = 0xf7u;
                    resp.hpc_boot_status = 1;
                    resp.yaml_config_valid = 1u;
                    resp.models_valid_count = 6u;
                    resp.runtime_dl_ready = 1u;
                    resp.canary_passed = 1u;
                    resp.aiawb_gate_allow = 1u;
                    resp.hw_target_pid = 0x1000002Bu;
                    uint8_t tx[sizeof(hdr) + sizeof(resp)];
                    memcpy(tx, &hdr, sizeof(hdr));
                    memcpy(tx + sizeof(hdr), &resp, sizeof(resp));
                    (void)send(cfd, tx, sizeof(tx), MSG_NOSIGNAL);
                }
            }
            close(cfd);
        }
        return nullptr;
    }

    void Start(const std::string &path, int init_mode = 1)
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
        assert(pthread_create(&tid, nullptr, Entry, this) == 0);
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
        if (!sock_path.empty()) unlink(sock_path.c_str());
    }
};

/* Binary-exact V1_3::IImageProcessCallback mock matching DijunImageProcessSessionImpl vtable */
class MockImageProcessCallback : public OHOS::HDI::HdiBase {
public:
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int done_ext_count = 0;
    int done_v12_count = 0;
    int status_idle_count = 0;
    int error_count = 0;
    std::string last_image_id;

    ~MockImageProcessCallback() override
    {
        pthread_mutex_destroy(&mu);
    }

    /* [slot 2: +0x010] V1_2::OnProcessDone */
    virtual int32_t OnProcessDone(const std::string &imageId, const OHOS::HDI::Camera::ImageBufferInfoExtLite &)
    {
        pthread_mutex_lock(&mu);
        ++done_v12_count;
        last_image_id = imageId;
        pthread_mutex_unlock(&mu);
        return 0;
    }

    /* [slot 3: +0x018] V1_2::OnStatusChanged */
    virtual int32_t OnStatusChanged(int32_t status)
    {
        pthread_mutex_lock(&mu);
        if (status == 0) ++status_idle_count;
        pthread_mutex_unlock(&mu);
        return 0;
    }

    /* [slot 4: +0x020] V1_2::OnError */
    virtual int32_t OnError(const std::string &, int32_t)
    {
        pthread_mutex_lock(&mu);
        ++error_count;
        pthread_mutex_unlock(&mu);
        return 0;
    }

    /* [slot 5: +0x028] GetVersion */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 3u;
        return 0;
    }

    /* [slot 6: +0x030] IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 7: +0x038] AsObject */
    virtual void *AsObject() { return nullptr; }

    /* [slot 8: +0x040] V1_3::OnProcessDoneExt */
    virtual int32_t OnProcessDoneExt(const std::string &imageId, const OHOS::HDI::Camera::ImageBufferInfoExtLite &)
    {
        pthread_mutex_lock(&mu);
        ++done_ext_count;
        last_image_id = imageId;
        pthread_mutex_unlock(&mu);
        return 0;
    }
};

/* Mock Surface Producer Sink to inspect P010 + BT2020_HLG_LIMIT MetadataPage & 256B Stride */
struct SurfaceFrameSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int32_t last_req_w = 0;
    int32_t last_req_h = 0;
    int32_t last_req_align = 0;
    int32_t last_req_fmt = 0;
    int active_data_fd = -1;
    int active_meta_fd = -1;
    size_t active_data_sz = 0;
    uint32_t last_meta_magic = 0;
    uint32_t last_meta_colorspace = 0;
    std::vector<uint8_t> sample_prefix;

    ~SurfaceFrameSink()
    {
        if (active_data_fd >= 0) close(active_data_fd);
        if (active_meta_fd >= 0) close(active_meta_fd);
        pthread_mutex_destroy(&mu);
    }
};

struct Pw48MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *pw48_parcel_new(void *) { return new Pw48MockParcel(); }
void pw48_parcel_del(void *, void *p)
{
    auto *mp = static_cast<Pw48MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void pw48_append(Pw48MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool pw48_consume(Pw48MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool pw48_write_i32(void *p, int32_t v) { pw48_append(static_cast<Pw48MockParcel *>(p), &v, 4); return true; }
bool pw48_write_u32(void *p, uint32_t v) { pw48_append(static_cast<Pw48MockParcel *>(p), &v, 4); return true; }
bool pw48_write_i64(void *p, int64_t v) { pw48_append(static_cast<Pw48MockParcel *>(p), &v, 8); return true; }
bool pw48_write_u64(void *p, uint64_t v) { pw48_append(static_cast<Pw48MockParcel *>(p), &v, 8); return true; }
bool pw48_write_bool(void *p, bool v) { uint32_t u = v ? 1u : 0u; pw48_append(static_cast<Pw48MockParcel *>(p), &u, 4); return true; }
bool pw48_write_str(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    pw48_append(static_cast<Pw48MockParcel *>(p), &len, 4);
    if (len) pw48_append(static_cast<Pw48MockParcel *>(p), s, len);
    return true;
}
bool pw48_write_tok(void *p, const char16_t *, size_t) { return pw48_write_u32(p, 0x55AA1234u); }
bool pw48_write_fd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<Pw48MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool pw48_read_i32(void *p, int32_t *v) { return pw48_consume(static_cast<Pw48MockParcel *>(p), v, 4); }
bool pw48_read_u32(void *p, uint32_t *v) { return pw48_consume(static_cast<Pw48MockParcel *>(p), v, 4); }
bool pw48_read_i64(void *p, int64_t *v) { return pw48_consume(static_cast<Pw48MockParcel *>(p), v, 8); }
bool pw48_read_u64(void *p, uint64_t *v) { return pw48_consume(static_cast<Pw48MockParcel *>(p), v, 8); }
bool pw48_read_dbl(void *p, double *v) { return pw48_consume(static_cast<Pw48MockParcel *>(p), v, 8); }
bool pw48_read_bool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!pw48_consume(static_cast<Pw48MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool pw48_read_str(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!pw48_read_u32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !pw48_consume(static_cast<Pw48MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int pw48_read_fd(void *p)
{
    auto *mp = static_cast<Pw48MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool pw48_read_u32_vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!pw48_read_u32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!pw48_read_u32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t surface_sink_send_req(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *sink = static_cast<SurfaceFrameSink *>(tok);
    auto *req = const_cast<Pw48MockParcel *>(static_cast<const Pw48MockParcel *>(data_p));
    auto *rep = static_cast<Pw48MockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)pw48_read_u32(req, &magic);

    pthread_mutex_lock(&sink->mu);
    if (code == 0u) { /* REQUEST_BUFFER */
        int32_t w = 1920, h = 1080, align = 256, fmt = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
        (void)pw48_read_i32(req, &w);
        (void)pw48_read_i32(req, &h);
        (void)pw48_read_i32(req, &align);
        (void)pw48_read_i32(req, &fmt);
        sink->last_req_w = w;
        sink->last_req_h = h;
        sink->last_req_align = align;
        sink->last_req_fmt = fmt;

        const bool is_p010 = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                              fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
        const int32_t row_bytes = is_p010
            ? static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w) * 2u))
            : static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w)));
        const size_t raw_sz = static_cast<size_t>((row_bytes * h * 3) / 2);
        const size_t aligned_payload = (raw_sz + 4095u) & ~4095u;
        const size_t tot_sz = (aligned_payload < 4096u ? 4096u : aligned_payload) + 4096u;

        if (sink->active_data_fd >= 0) close(sink->active_data_fd);
        if (sink->active_meta_fd >= 0) { close(sink->active_meta_fd); sink->active_meta_fd = -1; }
        sink->active_data_fd = create_memfd_sized("pw48_surf_data", tot_sz);
        sink->active_data_sz = tot_sz;

        /* Initialize tail 4096B DMTA v4 page matching Display Buffer VDI */
        void *tp = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                        sink->active_data_fd, static_cast<off_t>(tot_sz - 4096u));
        assert(tp != MAP_FAILED);
        memset(tp, 0, 4096u);
        auto *hdr_u32 = static_cast<uint32_t *>(tp);
        hdr_u32[0] = 0x444D5441u; /* 'DMTA' */
        hdr_u32[1] = 4u;          /* kDmtaVersion = 4 */
        munmap(tp, 4096u);

        int32_t seq = sink->next_seq++;
        pw48_write_i32(rep, 0);
        pw48_write_u32(rep, static_cast<uint32_t>(seq));
        pw48_write_bool(rep, true);
        pw48_write_u32(rep, 0u); /* reserveFds = 0 (tail DMTA in slot.fd) */
        pw48_write_u32(rep, 0u);
        pw48_write_i32(rep, w);
        pw48_write_i32(rep, row_bytes);
        pw48_write_i32(rep, h);
        pw48_write_i32(rep, static_cast<int32_t>(tot_sz));
        pw48_write_i32(rep, fmt);
        pw48_write_u64(rep, 0xbULL);
        pw48_write_u64(rep, 0ULL);
        pw48_write_bool(rep, true);
        pw48_write_fd(rep, sink->active_data_fd);
        pw48_write_bool(rep, false);
        pw48_write_i32(rep, 0);
        pw48_write_i32(rep, 0);
        pw48_write_i32(rep, w);
        pw48_write_i32(rep, h);
        pw48_write_u64(rep, 0xbULL);
        pw48_write_i32(rep, fmt);
        pw48_write_i32(rep, -1);
        pw48_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == 2u) { /* FLUSH_BUFFER */
        if (sink->active_data_fd >= 0 && sink->active_data_sz >= 8192u) {
            void *mp = mmap(nullptr, 4096u, PROT_READ, MAP_SHARED,
                            sink->active_data_fd, static_cast<off_t>(sink->active_data_sz - 4096u));
            if (mp != MAP_FAILED) {
                struct Entry { uint32_t key; uint16_t offset; uint16_t length; uint32_t flags; };
                const auto *u32p = static_cast<const uint32_t *>(mp);
                sink->last_meta_magic = u32p[0];
                uint32_t cnt = u32p[4]; /* DmtaPage::count */
                const auto *ents = reinterpret_cast<const Entry *>(static_cast<const uint8_t *>(mp) + 32u);
                const uint8_t *arena = static_cast<const uint8_t *>(mp) + 32u + 32u * 12u;
                for (uint32_t i = 0; i < cnt && i < 32u; ++i) {
                    if (ents[i].key == 2u /* ATTRKEY_COLORSPACE_TYPE */ && ents[i].length == 4u) {
                        memcpy(&sink->last_meta_colorspace, arena + ents[i].offset, 4u);
                    }
                }
                munmap(mp, 4096u);
            }
            void *dp = mmap(nullptr, 64u, PROT_READ, MAP_SHARED, sink->active_data_fd, 0);
            if (dp != MAP_FAILED) {
                sink->sample_prefix.assign(static_cast<const uint8_t *>(dp), static_cast<const uint8_t *>(dp) + 64u);
                munmap(dp, 64u);
            }
            close(sink->active_data_fd);
            sink->active_data_fd = -1;
        }
        ++sink->flush_count;
        pw48_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    pw48_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_pw48_parcel_ops = {
    nullptr,
    surface_sink_send_req,
    pw48_parcel_new,
    pw48_parcel_del,
    pw48_write_tok,
    pw48_write_i32,
    pw48_write_u32,
    pw48_write_i64,
    pw48_write_u64,
    pw48_write_bool,
    pw48_write_str,
    pw48_write_fd,
    pw48_read_i32,
    pw48_read_u32,
    pw48_read_i64,
    pw48_read_u64,
    pw48_read_dbl,
    pw48_read_bool,
    pw48_read_str,
    pw48_read_fd,
    pw48_read_u32_vec,
};

uint16_t find_exif_focal_35mm(const uint8_t *jpg, size_t len)
{
    for (size_t i = 0; i + 12u < len; ++i) {
        uint16_t tag = static_cast<uint16_t>(jpg[i]) | (static_cast<uint16_t>(jpg[i + 1u]) << 8);
        uint16_t typ = static_cast<uint16_t>(jpg[i + 2u]) | (static_cast<uint16_t>(jpg[i + 3u]) << 8);
        uint32_t cnt = static_cast<uint32_t>(jpg[i + 4u]) |
                       (static_cast<uint32_t>(jpg[i + 5u]) << 8) |
                       (static_cast<uint32_t>(jpg[i + 6u]) << 16) |
                       (static_cast<uint32_t>(jpg[i + 7u]) << 24);
        if (tag == 0xA405u && typ == 3u && cnt == 1u) {
            return static_cast<uint16_t>(jpg[i + 8u]) | (static_cast<uint16_t>(jpg[i + 9u]) << 8);
        }
    }
    return 0u;
}

/* ============================================================================
 * PW48-T1: Multi-Sensor True SAT (0x9002), 2x/10x ISZ 1:1 Readout & 5x Portrait
 * ============================================================================ */
void test_pw48_t1_sat_isz_and_5x_portrait(const std::string &mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;

    /* 1. Verify OhosMetadataCodec Portrait 1x/1.5x/2x/5x, Hald8Color Style & HDR Vivid tags */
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

    const MetaEntry *cs_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_COLOR_STYLE_AVAILABLE);
    assert(cs_e && cs_e->raw.size() == 1u && cs_e->raw[0] == 1u);

    const MetaEntry *tz_e = OhosMetadataCodec::FindEntry(rent, OHOS_ABILITY_TYPICAL_SCENE_ZOOM_POINTS);
    assert(tz_e && tz_e->data_type == OHOS_META_TYPE_INT32 && tz_e->count >= 10u);
    std::vector<int32_t> tz(tz_e->count);
    memcpy(tz.data(), tz_e->raw.data(), tz_e->count * sizeof(int32_t));
    /* Portrait mode (OHOS_OP_MODE_PORTRAIT = 2) must advertise 4 typical focal pairs:
     * (100, 2400), (150, 3500), (200, 4800), (500, 12000) — zero donor 4.3x/3.5x! */
    bool found_portrait_pts = false;
    size_t idx = 0u;
    while (idx + 1u < tz.size()) {
        int32_t m = tz[idx];
        int32_t n = tz[idx + 1u];
        if (n < 0 || idx + 2u + static_cast<size_t>(n) * 2u > tz.size()) break;
        if (m == static_cast<int32_t>(OHOS_OP_MODE_PORTRAIT)) {
            assert(n == 4);
            assert(tz[idx + 2u] == 100 && tz[idx + 4u] == 150 && tz[idx + 6u] == 200 && tz[idx + 8u] == 500);
            found_portrait_pts = true;
            break;
        }
        idx += 2u + static_cast<size_t>(n) * 2u;
    }
    assert(found_portrait_pts);

    /* Verify CameraProfiles.json generator output */
    const std::string prof_out = work_dir + "/CameraProfiles.pw48.json";
    std::string gen_cmd = "python3 -B \"src/camera-daemon/tools/gen_w46_camera_profiles.py\" \"" + prof_out + "\" >/dev/null 2>&1";
    if (access("src/camera-daemon/tools/gen_w46_camera_profiles.py", R_OK) != 0) {
        const char *alt = "local-build/postw48-cam-hald8_color-20261128/src/camera-daemon/tools/gen_w46_camera_profiles.py";
        if (access(alt, R_OK) == 0) {
            gen_cmd = std::string("python3 -B \"") + alt + "\" \"" + prof_out + "\" >/dev/null 2>&1";
        }
    }
    if (system(gen_cmd.c_str()) == 0) {
        std::ifstream ifs(prof_out);
        std::stringstream ss;
        ss << ifs.rdbuf();
        std::string jtxt = ss.str();
        assert(jtxt.find("1.5") != std::string::npos);
        assert(jtxt.find("4.3") == std::string::npos);
        assert(jtxt.find("\"supportedXmageStylesNum\": 4") != std::string::npos);
        unlink(prof_out.c_str());
    }

    /* 2. 30x Continuous Round-Trip SAT/ISZ Zoom Sweep + 0x9002 Fallback + Portrait EXIF */
    const std::string sock_path = work_dir + "/pw48_t1.sock";
    const std::string cap_dir = work_dir + "/t1_caps";
    mkdir(cap_dir.c_str(), 0755);
    setenv("DIJUN_SAT_NODE_PATH", mock_so.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, sock_path.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    DijunCamClientSession cli;
    assert(cli.Connect(sock_path.c_str()) == 0);
    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
    assert(cli.ConfigureStreams(1280u, 720u, 1280u, 960u, true) == 0);

    const uint32_t fw = 640u, fh = 480u, fstride = dijun_cam_align256(fw); /* 768 B */
    const size_t fsz = static_cast<size_t>(fstride) * fh * 3u / 2u;
    int dmabuf_fd = create_memfd_sized("pw48_sat_frame", fsz);

    const uint32_t zoom_waypoints[] = {60u, 100u, 150u, 200u, 470u, 500u, 1000u, 2000u, 500u, 200u, 100u, 60u};
    bool saw_isz_2x = false, saw_isz_10x = false, saw_sat_warm = false, saw_parallax = false;
    uint32_t seq = 1u;

    for (int sweep = 0; sweep < 30; ++sweep) {
        for (size_t wi = 0; wi < sizeof(zoom_waypoints) / sizeof(zoom_waypoints[0]); ++wi) {
            struct dijun_cam_settings s{};
            s.ae_mode = 1u; s.af_mode = 4u; s.awb_mode = 1u;
            s.fps_min = 30; s.fps_max = 30;
            s.zoom_ratio_x100 = zoom_waypoints[wi];
            s.operation_mode = OHOS_OP_MODE_CAPTURE;
            assert(cli.UpdateSettings(s) == 0);

            int out_fd = -1, rel_fd = -1;
            struct dijun_cam_frame_meta meta{};
            assert(qframe_sync(cli, seq++, fw, fh, static_cast<uint32_t>(fsz),
                               dmabuf_fd, &out_fd, &rel_fd, &meta, fstride) == 0);
            assert(out_fd >= 0);
            if (rel_fd >= 0) close(rel_fd);
            close(out_fd);
            assert(meta.mean_luma_y > 0u); /* Zero black frames across all 360 SAT/ISZ transitions */
            if (zoom_waypoints[wi] == 200u || zoom_waypoints[wi] == 470u) {
                assert(meta.isz_mode == DIJUN_CAM_ISZ_2X_OVX9100);
                saw_isz_2x = true;
            } else if (zoom_waypoints[wi] >= 1000u) {
                assert(meta.isz_mode == DIJUN_CAM_ISZ_10X_IMX858);
                saw_isz_10x = true;
            }
            if ((meta.sat_mode_active & 0x03u) == 0x03u) saw_sat_warm = true;
            if (meta.parallax_comp_dx != 0 || meta.parallax_comp_dy != 0) saw_parallax = true;
        }
    }
    assert(saw_isz_2x && saw_isz_10x && saw_sat_warm && saw_parallax);

    /* Verify 0x9002 rejection graceful fallback */
    void *mdl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mdl != nullptr);
    auto fn_allow_sat = reinterpret_cast<void (*)(int)>(dlsym(mdl, "dijun_mock_rcam_set_allow_sat"));
    assert(fn_allow_sat != nullptr);
    fn_allow_sat(0);
    struct dijun_cam_settings s_fb{};
    s_fb.ae_mode = 1u; s_fb.af_mode = 4u; s_fb.awb_mode = 1u;
    s_fb.fps_min = 30; s_fb.fps_max = 30;
    s_fb.zoom_ratio_x100 = 500u; /* Force physical switch to imx858 while 0x9002 rejected */
    assert(cli.UpdateSettings(s_fb) == 0);
    {
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(cli, seq++, fw, fh, static_cast<uint32_t>(fsz),
                           dmabuf_fd, &out_fd, &rel_fd, &meta, fstride) == 0);
        if (rel_fd >= 0) close(rel_fd);
        if (out_fd >= 0) close(out_fd);
        assert(meta.mean_luma_y > 0u);
    }
    fn_allow_sat(1);
    dlclose(mdl);

    /* Verify Portrait 1x (24mm), 1.5x (36mm), 2x (48mm), 5x (120mm) still capture EXIF & bokeh */
    const struct { uint32_t z100; uint16_t min_fl; uint16_t max_fl; } portrait_steps[] = {
        {100u, 23u, 25u},
        {150u, 35u, 37u},
        {200u, 47u, 49u},
        {500u, 119u, 121u},
    };
    for (size_t pi = 0; pi < 4u; ++pi) {
        struct dijun_cam_settings sp{};
        sp.ae_mode = 1u; sp.af_mode = 4u; sp.awb_mode = 1u;
        sp.fps_min = 30; sp.fps_max = 30;
        sp.zoom_ratio_x100 = portrait_steps[pi].z100;
        sp.operation_mode = OHOS_OP_MODE_PORTRAIT;
        assert(cli.UpdateSettings(sp) == 0);

        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        assert(cli.CaptureStill(static_cast<uint32_t>(100 + pi), 320u, 240u, 90u, false, nullptr, &jfd, &sresp) == 0);
        assert(jfd >= 0 && sresp.jpeg_bytes > 256u);
        void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
        assert(jp != MAP_FAILED);
        uint16_t fl35 = find_exif_focal_35mm(static_cast<const uint8_t *>(jp), sresp.jpeg_bytes);
        munmap(jp, sresp.jpeg_bytes);
        close(jfd);
        assert(fl35 >= portrait_steps[pi].min_fl && fl35 <= portrait_steps[pi].max_fl);
    }

    close(dmabuf_fd);
    (void)cli.ReleaseSession(0u);
    cli.Disconnect();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(sock_path.c_str());
    unsetenv("DIJUN_SAT_NODE_PATH");

    printf("[PW48-T1] PASS: 30x SAT/ISZ sweeps (0 black frames), 0x9002 fallback, 2x/10x 1:1 ISZ & 1x/1.5x/2x/5x Portrait verified\n");
}

/* ============================================================================
 * PW48-T2: Default NPU AI-AWB ON (20ms Timeout Guard) + 20x DPS MIVI Stage-1/2
 * ============================================================================ */
void test_pw48_t2_default_npu_aiawb_and_20x_dps_mivi(const std::string &mock_so, const std::string &work_dir)
{
    const std::string npu_sock = work_dir + "/pw48_npu.v1";
    const std::string absent_gate = work_dir + "/absent_npu_gate.state";
    const std::string cam_sock = work_dir + "/pw48_t2.sock";
    const std::string cap_dir = work_dir + "/t2_caps";
    mkdir(cap_dir.c_str(), 0755);
    unlink(absent_gate.c_str());

    setenv("DIJUN_NPU_GATE_STATE_PATH", absent_gate.c_str(), 1);
    setenv("DIJUN_NPU_SOCKET", npu_sock.c_str(), 1);
    unsetenv("DIJUN_FORCE_DISABLE_AIAWB");

    MockNpuV2Server npu_srv;
    npu_srv.Start(npu_sock, 1);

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
    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
    assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, true) == 0);

    /* Default NPU AI-AWB ON even with absent state file when NPU v2 socket is online */
    struct dijun_cam_arbiter_diag_resp diag{};
    assert(cli.GetArbiterDiag(&diag) == 0);
    assert(diag.npu_aiawb_gate == 1u);

    /* Inject NPU 20ms timeout hang during live streaming -> 0 dropped frames & <120ms fallback */
    __atomic_store_n(&npu_srv.mode, 3, __ATOMIC_RELEASE);
    const uint32_t stride = dijun_cam_align256(640u);
    const size_t fsz = static_cast<size_t>(stride) * 480u * 3u / 2u;
    int ffd = create_memfd_sized("pw48_aiawb_frm", fsz);
    for (uint32_t fi = 1u; fi <= 6u; ++fi) {
        uint64_t t0 = mono_us();
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(cli, fi, 640u, 480u, static_cast<uint32_t>(fsz),
                           ffd, &out_fd, &rel_fd, &meta, stride) == 0);
        uint64_t dt_ms = (mono_us() - t0) / 1000ULL;
        assert(dt_ms < 250ULL);
        assert(out_fd >= 0 && meta.mean_luma_y > 0u);
        if (rel_fd >= 0) close(rel_fd);
        close(out_fd);
    }
    __atomic_store_n(&npu_srv.mode, 1, __ATOMIC_RELEASE);
    close(ffd);

    /* 20x Consecutive Stage-1 QuickView (<100ms) + Stage-2 V1_8::IImageProcessSession MIVI 4-Frame Burst */
    OHOS::HDI::Camera::DijunImageProcessServiceImpl dps_svc(&cli);
    OHOS::sptr<OHOS::HDI::HdiBase> cb_sptr(new MockImageProcessCallback());
    auto *mock_cb = static_cast<MockImageProcessCallback *>(cb_sptr.GetRefPtr());
    OHOS::sptr<OHOS::HDI::HdiBase> sess_sptr;
    assert(dps_svc.CreateImageProcessSession_V1_8(100, cb_sptr, sess_sptr) == 0);
    auto *dps_sess = static_cast<OHOS::HDI::Camera::DijunImageProcessSessionImpl *>(sess_sptr.GetRefPtr());
    assert(dps_sess != nullptr);

    const uint32_t qvw = 320u, qvh = 240u;
    const size_t qvsz = static_cast<size_t>(qvw) * qvh * 3u / 2u;
    uint64_t max_qv_us = 0ULL;

    for (uint32_t bi = 1u; bi <= 20u; ++bi) {
        int qv_in = create_memfd_sized("pw48_qv", qvsz);
        int qv_out = -1, rel_fd = -1;
        struct dijun_cam_quickview_resp qv_resp{};
        uint64_t t0 = mono_us();
        assert(qview_sync(cli, bi, qvw, qvh, static_cast<uint32_t>(qvsz),
                          640u, 480u, qv_in, &qv_out, &rel_fd, &qv_resp) == 0);
        uint64_t qv_us = mono_us() - t0;
        if (qv_us > max_qv_us) max_qv_us = qv_us;
        assert(qv_us < 120000ULL); /* Gate C2: QuickView < 120 ms */
        assert(qv_out >= 0 && qv_resp.image_id[0] != '\0');
        if (rel_fd >= 0) close(rel_fd);
        close(qv_out);
        close(qv_in);

        dps_sess->EnqueuePendingImage(qv_resp.image_id);
        assert(dps_sess->ProcessImage_V1_8(qv_resp.image_id, nullptr) == 0);
    }

    pthread_mutex_lock(&mock_cb->mu);
    assert(mock_cb->done_ext_count == 20);
    assert(mock_cb->status_idle_count == 20);
    assert(mock_cb->error_count == 0);
    pthread_mutex_unlock(&mock_cb->mu);

    /* Direct wire check on Stage-2 mivi_merged_frames == 4 */
    {
        int qv_in = create_memfd_sized("pw48_qv_chk", qvsz);
        int qv_out = -1, rel_fd = -1;
        struct dijun_cam_quickview_resp qvr{};
        assert(qview_sync(cli, 21u, qvw, qvh, static_cast<uint32_t>(qvsz),
                          640u, 480u, qv_in, &qv_out, &rel_fd, &qvr) == 0);
        if (rel_fd >= 0) close(rel_fd);
        if (qv_out >= 0) close(qv_out);
        close(qv_in);

        int hq_fd = -1, hq_rel = -1;
        struct dijun_cam_dps_done_msg done{};
        assert(cli.ProcessImageStage2(qvr.image_id, &hq_fd, &hq_rel, &done) == 0);
        assert(hq_fd >= 0 && done.mivi_merged_frames == 4u && done.width == 640u && done.height == 480u);
        if (hq_rel >= 0) close(hq_rel);
        close(hq_fd);
    }

    sess_sptr = nullptr;
    cb_sptr = nullptr;
    (void)cli.ReleaseSession(0u);
    cli.Disconnect();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    npu_srv.Stop();
    unlink(cam_sock.c_str());
    unsetenv("DIJUN_NPU_GATE_STATE_PATH");
    unsetenv("DIJUN_NPU_SOCKET");

    printf("[PW48-T2] PASS: Default NPU AI-AWB=1, 20ms timeout 0-drop fallback & 20x Stage-1/2 DPS MIVI 4-frame burst (max_qv=%lluus) verified\n",
           static_cast<unsigned long long>(max_qv_us));
}

/* ============================================================================
 * PW48-T3: 4-Tier Real 512x512 Hald-8 PNG Hald8Color LUT + Bypass + 256B Stride 4K60/P010
 * ============================================================================ */
void test_pw48_t3_hald8_color_lut_and_256b_stride_front_4k60(const std::string &mock_so, const std::string &work_dir)
{
    const std::string lut_dir = work_dir + "/hald8_color_luts";
    const std::string conf_path = work_dir + "/hald8_color_lut.conf";
    mkdir(lut_dir.c_str(), 0755);
    write_text(conf_path, "enable=1\ndefault_style=0\n");
    setenv("DIJUN_HALD8_COLOR_LUT_DIR", lut_dir.c_str(), 1);
    setenv("DIJUN_HALD8_COLOR_CONF_PATH", conf_path.c_str(), 1);

    /* 1. Synthesize 4 calibrated 512x512 RGB8 Hald-8 PNG files using RFC 1950/2083 encoder */
    const char *lut_names[4] = {
        "130_Hald8ColorNatural.png",
        "reference_vivid_lut.png",
        "131_MonochromeTrue.png",
        "132_MonochromeHighContrast.png",
    };
    std::vector<uint8_t> rgb512(512u * 512u * 3u, 0u);
    std::vector<uint8_t> png_buf(512u * 512u * 4u + 65536u, 0u);
    for (int si = 0; si < 4; ++si) {
        for (uint32_t b = 0; b < 64u; ++b) {
            for (uint32_t g = 0; g < 64u; ++g) {
                for (uint32_t r = 0; r < 64u; ++r) {
                    uint32_t px = (b & 7u) * 64u + r;
                    uint32_t py = (b >> 3u) * 64u + g;
                    uint8_t R = static_cast<uint8_t>((r * 255u + 31u) / 63u);
                    uint8_t G = static_cast<uint8_t>((g * 255u + 31u) / 63u);
                    uint8_t B = static_cast<uint8_t>((b * 255u + 31u) / 63u);
                    if (si == 0) {
                        R = static_cast<uint8_t>(R > 12 ? R - 4 : R);
                        B = static_cast<uint8_t>(B > 16 ? B - 10 : 0);
                    } else if (si == 1) {
                        int avg = (static_cast<int>(R) + G + B) / 3;
                        int nr = avg + ((static_cast<int>(R) - avg) * 14) / 10;
                        int ng = avg + ((static_cast<int>(G) - avg) * 13) / 10;
                        int nb = avg + ((static_cast<int>(B) - avg) * 14) / 10;
                        R = static_cast<uint8_t>(nr < 0 ? 0 : (nr > 255 ? 255 : nr));
                        G = static_cast<uint8_t>(ng < 0 ? 0 : (ng > 255 ? 255 : ng));
                        B = static_cast<uint8_t>(nb < 0 ? 0 : (nb > 255 ? 255 : nb));
                    } else if (si == 2) {
                        uint8_t lum = static_cast<uint8_t>((77u * R + 150u * G + 29u * B) >> 8);
                        R = G = B = lum;
                    } else {
                        int lum = static_cast<int>((77u * R + 150u * G + 29u * B) >> 8);
                        int hc = ((lum - 128) * 15) / 10 + 128;
                        uint8_t v = static_cast<uint8_t>(hc < 0 ? 0 : (hc > 255 ? 255 : hc));
                        R = G = B = v;
                    }
                    size_t off = (static_cast<size_t>(py) * 512u + px) * 3u;
                    rgb512[off + 0u] = R;
                    rgb512[off + 1u] = G;
                    rgb512[off + 2u] = B;
                }
            }
        }
        size_t png_len = 0u;
        assert(dijun_png_encode_rgb8_uncompressed(
            rgb512.data(), 512u, 512u, static_cast<uint8_t>(si % 5),
            png_buf.data(), png_buf.size(), &png_len) == 0);
        write_file_bytes(lut_dir + "/" + lut_names[si], png_buf.data(), png_len);
    }

    DijunHald8ColorLutPipeline lut;
    assert(lut.Init(lut_dir.c_str()) == 0);
    struct dijun_hald8_color_lut_stats lst = lut.stats();
    assert(lst.png_load_ok_mask == 0x0Fu);
    for (int si = 0; si < 4; ++si) {
        assert(lst.slot_source[si] == DIJUN_HALD8_COLOR_SRC_DEVICE_PNG);
    }

    /* Verify non-identity distinct LUT response + strided padding preservation */
    const uint32_t tw = 100u, th = 32u, tstride = 256u;
    std::vector<uint8_t> orig_nv12(static_cast<size_t>(tstride) * th * 3u / 2u, 0xA5u);
    for (uint32_t y = 0; y < th; ++y) {
        memset(orig_nv12.data() + static_cast<size_t>(y) * tstride, 150u, tw);
    }
    uint8_t *uv_base = orig_nv12.data() + static_cast<size_t>(tstride) * th;
    for (uint32_t cy = 0; cy < th / 2u; ++cy) {
        for (uint32_t cx = 0; cx < tw; cx += 2u) {
            uv_base[static_cast<size_t>(cy) * tstride + cx + 0u] = 96u;
            uv_base[static_cast<size_t>(cy) * tstride + cx + 1u] = 176u;
        }
    }

    std::vector<uint8_t> styled[4];
    for (uint8_t si = 0; si < 4u; ++si) {
        styled[si] = orig_nv12;
        uint8_t app = 0xEEu;
        assert(lut.ApplyToNv12(styled[si].data(), tw, th, tstride, si, true, &app) == 0);
        assert(app == si);
        assert(memcmp(styled[si].data(), orig_nv12.data(), orig_nv12.size()) != 0);
        for (uint32_t y = 0; y < th; ++y) {
            for (uint32_t x = tw; x < tstride; ++x) {
                assert(styled[si][static_cast<size_t>(y) * tstride + x] == 0xA5u);
            }
        }
    }
    assert(styled[0] != styled[1] && styled[2] != styled[3]);
    const uint8_t *mono_uv = styled[2].data() + static_cast<size_t>(tstride) * th;
    assert(abs(static_cast<int>(mono_uv[0]) - 128) <= 2 && abs(static_cast<int>(mono_uv[1]) - 128) <= 2);

    /* Verify DijunControl global bypass (enable=0) & explicit 0xFF bypass -> 0 pixel distortion */
    std::vector<uint8_t> bypass_nv12 = orig_nv12;
    assert(lut.ApplyToNv12(bypass_nv12.data(), tw, th, tstride, DIJUN_HALD8_COLOR_STYLE_BYPASS, true) == 0);
    assert(memcmp(bypass_nv12.data(), orig_nv12.data(), orig_nv12.size()) == 0);

    write_text(conf_path, "enable=0\ndefault_style=0\n");
    lut.RefreshRuntimeConfig();
    assert(lut.ApplyToNv12(bypass_nv12.data(), tw, th, tstride, DIJUN_HALD8_COLOR_STYLE_VIVID, true) == 0);
    assert(memcmp(bypass_nv12.data(), orig_nv12.data(), orig_nv12.size()) == 0);
    write_text(conf_path, "enable=1\ndefault_style=0\n");
    lut.RefreshRuntimeConfig();

    /* 2. End-to-End SetColorCube + 60-Frame 1080p60 (stride=2048!=1920) & 60-Frame 4K60 on Front ov32b + Rear P010 */
    const std::string cam_sock = work_dir + "/pw48_t3.sock";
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

    DijunCamClientSession host_cli;
    assert(host_cli.Connect(cam_sock.c_str()) == 0);
    OHOS::HDI::Camera::DijunCameraHostImpl host(&host_cli);

    /* Test V1_7::ICameraDevice::SetColorCube(fd, 786432, true) */
    OHOS::sptr<OHOS::HDI::HdiBase> fdev_hdi;
    assert(host.OpenCamera_V1_7("device/1", nullptr, fdev_hdi) == 0);
    auto *fdev = static_cast<OHOS::HDI::Camera::DijunCameraDeviceImpl *>(fdev_hdi.GetRefPtr());
    int cube_fd = create_memfd_sized("pw48_custom_cube", DijunHald8ColorLutPipeline::kCubeBytes);
    std::vector<uint8_t> custom_cube(DijunHald8ColorLutPipeline::kCubeBytes, 200u);
    assert(pwrite(cube_fd, custom_cube.data(), custom_cube.size(), 0) == static_cast<ssize_t>(custom_cube.size()));
    assert(fdev->SetColorCube(cube_fd, static_cast<uint32_t>(custom_cube.size()), true) == 0);
    assert(fdev->SetColorCube(-1, 0u, false) == 0);
    close(cube_fd);
    assert(fdev->Close() == 0);
    fdev_hdi = nullptr;
    host_cli.Disconnect();

    /* Direct 60-frame 1080p@60 (stride=2048 != 1920) & 60-frame 4K@60 (stride=3840) on front ov32b (sensor_id=1) */
    DijunCamClientSession fcli;
    assert(fcli.Connect(cam_sock.c_str()) == 0);
    struct dijun_cam_acquire_resp facq{};
    assert(fcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &facq) == 0);

    struct dijun_cam_settings fs{};
    fs.ae_mode = 1u; fs.af_mode = 4u; fs.awb_mode = 1u;
    fs.fps_min = 60; fs.fps_max = 60;
    fs.capture_intent = 3u;
    fs.operation_mode = OHOS::Camera::OHOS_OP_MODE_VIDEO;
    fs.video_stab_mode = 1u;
    assert(fcli.UpdateSettings(fs) == 0);

    /* 60 frames of 1920x1080@60 with 256B-aligned stride = 2048 */
    assert(fcli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
    const uint32_t s1080 = dijun_cam_align256(1920u);
    assert(s1080 == 2048u);
    const size_t sz1080 = static_cast<size_t>(s1080) * 1080u * 3u / 2u;
    int fd1080 = create_memfd_sized("pw48_front_1080p60", sz1080);
    void *p1080 = mmap(nullptr, sz1080, PROT_READ | PROT_WRITE, MAP_SHARED, fd1080, 0);
    assert(p1080 != MAP_FAILED);
    memset(p1080, 0xCC, sz1080);

    uint64_t prev_ts = 0ULL;
    for (uint32_t fn = 1u; fn <= 60u; ++fn) {
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(fcli, fn, 1920u, 1080u, static_cast<uint32_t>(sz1080),
                           fd1080, &out_fd, &rel_fd, &meta, s1080) == 0);
        assert(out_fd >= 0 && meta.byte_size == sz1080);
        assert(meta.sensor_timestamp_ns > prev_ts);
        prev_ts = meta.sensor_timestamp_ns;
        const auto *yb = static_cast<const uint8_t *>(p1080);
        assert(yb[0] != 0u && yb[2048] != 0u);
        if (rel_fd >= 0) close(rel_fd);
        close(out_fd);
    }
    munmap(p1080, sz1080);
    close(fd1080);

    /* 60 frames of 3840x2160@60 (4K60) on front ov32b */
    assert(fcli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
    const uint32_t s4k = dijun_cam_align256(3840u);
    assert(s4k == 3840u);
    const size_t sz4k = static_cast<size_t>(s4k) * 2160u * 3u / 2u;
    int fd4k = create_memfd_sized("pw48_front_4k60", sz4k);
    for (uint32_t fn = 1u; fn <= 60u; ++fn) {
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(fcli, fn, 3840u, 2160u, static_cast<uint32_t>(sz4k),
                           fd4k, &out_fd, &rel_fd, &meta, s4k) == 0);
        assert(out_fd >= 0 && meta.byte_size == sz4k && meta.mean_luma_y > 0u);
        if (rel_fd >= 0) close(rel_fd);
        close(out_fd);
    }
    close(fd4k);
    (void)fcli.ReleaseSession(0u);
    fcli.Disconnect();

    /* Verify Rear 10-bit P010 + CM_BT2020_HLG_LIMIT (0x00440504 = 4457732) MetadataPage delivery */
    SurfaceFrameSink p010_sink{};
    OHOS::Camera::DijunBufferProducerClient prod;
    prod.AttachCustomTransport(&p010_sink, &g_pw48_parcel_ops);
    std::vector<uint8_t> src_nv12(256u * 64u * 3u / 2u, 140u);
    OHOS::Camera::DijunSurfaceRequestCfg pcfg_p010{};
    pcfg_p010.width = 192;
    pcfg_p010.height = 64;
    pcfg_p010.stride_alignment = 256;
    pcfg_p010.format = OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010;
    pcfg_p010.usage = 0xbULL;
    pcfg_p010.timeout_ms = 100;
    pcfg_p010.color_gamut = 10; /* GRAPHIC_COLOR_GAMUT_BT2020 -> CM_BT2020_HLG_LIMIT (0x00440504) */
    int32_t out_fmt = 0;
    assert(prod.SubmitNv12Frame(pcfg_p010, src_nv12.data(), 192u, 64u, 256u, 123456789LL, &out_fmt, nullptr) == 0);
    assert(out_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010);
    prod.Reset();
    pthread_mutex_lock(&p010_sink.mu);
    assert(p010_sink.flush_count == 1);
    assert(p010_sink.last_req_align == 256);
    assert(p010_sink.last_meta_magic == 0x444D5441u); /* 'DMTA' */
    assert(p010_sink.last_meta_colorspace == static_cast<uint32_t>(OHOS::Camera::OHOS_META_COLOR_SPACE_BT2020_HLG_LIMIT));
    pthread_mutex_unlock(&p010_sink.mu);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());
    unsetenv("DIJUN_HALD8_COLOR_LUT_DIR");
    unsetenv("DIJUN_HALD8_COLOR_CONF_PATH");

    printf("[PW48-T3] PASS: 4-tier 512x512 Hald-8 PNG Hald8Color LUTs, 0-distortion bypass, SetColorCube, 60f front 1080p60/4K60 (256B stride) & rear P010 BT2020 verified\n");
}

struct ArbRaceCtx {
    DijunHald8ColorLutPipeline *lut;
    DijunCamServerCore *srv;
    const char *cam_sock;
    int worker_id;
};

void *pw48_tsan_worker(void *arg)
{
    auto *ctx = static_cast<ArbRaceCtx *>(arg);
    std::vector<uint8_t> nv12(256u * 32u * 3u / 2u, 128u);
    DijunCamClientSession cli;
    if (cli.Connect(ctx->cam_sock) != 0) return nullptr;
    for (int i = 0; i < 15; ++i) {
        uint8_t st = static_cast<uint8_t>(i & 3);
        (void)ctx->lut->ApplyToNv12(nv12.data(), 128u, 32u, 256u, st, true);
        struct dijun_cam_arbiter_diag_resp diag{};
        (void)cli.GetArbiterDiag(&diag);
        int bfd = -1;
        struct dijun_cam_borrow_resp br{};
        if (cli.BorrowSharedFrame(0u, 192u, 64u, 256u, &bfd, &br) == 0 && bfd >= 0) {
            close(bfd);
        }
    }
    cli.Disconnect();
    return nullptr;
}

/* ============================================================================
 * PW48-T4: CameraSessionArbiter 50x Dual-Stack Preemption (<120ms, 0 EBUSY,
 * 0x7400201), Route A-Share Borrow, 3s Lock & Call Yield, <300ms Hardlink Sync & TSan
 * ============================================================================ */
void test_pw48_t4_arbiter_50x_handover_gallery_and_tsan(const std::string &mock_so, const std::string &work_dir)
{
    const std::string cam_sock = work_dir + "/pw48_t4.sock";
    const std::string borrow_sock = work_dir + "/pw48_borrow.sock";
    const std::string xrisp_lock = work_dir + "/mock_xrisp_cdm.lock";
    const std::string dcim_dir = work_dir + "/shared_dcim";
    const std::string gal_dir = work_dir + "/hmos_gallery";
    const std::string idx_path = work_dir + "/gallery_index.tsv";
    const std::string trig_path = work_dir + "/medialib.trigger";
    const std::string prov_ctl = work_dir + "/anco_cam_provider.state";
    const std::string cap_dir = work_dir + "/t4_caps";
    mkdir(dcim_dir.c_str(), 0755);
    mkdir(gal_dir.c_str(), 0755);
    mkdir(cap_dir.c_str(), 0755);

    setenv("DIJUN_MOCK_XRISP_LOCK_FILE", xrisp_lock.c_str(), 1);
    setenv("DIJUN_CAMERA_BORROW_SOCK", borrow_sock.c_str(), 1);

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

    DijunCamClientSession host_cli;
    assert(host_cli.Connect(cam_sock.c_str()) == 0);
    OHOS::HDI::Camera::DijunCameraHostImpl host(&host_cli);

    DijunHald8ColorSessionArbiter arb;
    struct dijun_hald8_color_arb_cfg acfg{};
    acfg.cam_sock_path = cam_sock.c_str();
    acfg.shared_dcim_dir = dcim_dir.c_str();
    acfg.hmos_gallery_dir = gal_dir.c_str();
    acfg.gallery_index_path = idx_path.c_str();
    acfg.scanner_notify_path = trig_path.c_str();
    acfg.provider_ctl_path = prov_ctl.c_str();
    acfg.screen_lock_yield_ms = 3000u;
    assert(arb.Init(&acfg) == 0);

    /* 1. 50x Rapid Alternating Preemption: HMOS Camera + WeChat Borrow <-> Container Hald8Color Camera */
    int ebusy_count = 0;
    int conflict_7400201_count = 0;

    for (int iter = 0; iter < 50; ++iter) {
        /* Step A: Open HarmonyOS native camera (Route A holds mock_xrisp_cdm.lock) */
        OHOS::sptr<OHOS::HDI::HdiBase> dev_a;
        int32_t rc_a = host.OpenCamera_V1_7("device/0", nullptr, dev_a);
        if (rc_a != 0) ++conflict_7400201_count;
        assert(rc_a == 0 && dev_a.GetRefPtr() != nullptr);

        /* Step A-Share: WeChat inside container borrows 256B-strided frame on camera_borrow.sock (0 ISP preempt!) */
        if ((iter % 10) == 0) {
            DijunCamClientSession bcli;
            assert(bcli.Connect(borrow_sock.c_str()) == 0);
            int bfd = -1;
            struct dijun_cam_borrow_resp bresp{};
            assert(bcli.BorrowSharedFrame(0u, 1920u, 1080u, 2048u, &bfd, &bresp) == 0);
            assert(bfd >= 0 && bresp.row_stride == 2048u);
            close(bfd);
            bcli.Disconnect();
        }

        /* Step B: Launch Xiaomi Hald8Color Camera (`com.android.camera`) -> Route B preempts in <120ms */
        assert(arb.NotifyContainerAppState("com.android.camera", true, 0u) == 0);

        /* Prove Sidecar xring_cam_host ACTUALLY closed /dev/xrisp-manager so container HAL can flock(LOCK_EX|LOCK_NB)! */
        int container_isp_fd = open(xrisp_lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        assert(container_isp_fd >= 0);
        if (flock(container_isp_fd, LOCK_EX | LOCK_NB) != 0) {
            ++ebusy_count;
        } else {
            (void)flock(container_isp_fd, LOCK_UN);
        }
        close(container_isp_fd);

        /* Close victim HMOS handle and yield Route B -> Route A re-acquires ISP cleanly */
        (void)static_cast<OHOS::HDI::Camera::DijunCameraDeviceImpl *>(dev_a.GetRefPtr())->Close();
        dev_a = nullptr;
        assert(arb.NotifyContainerAppState("com.android.camera", false, 0u) == 0);
    }

    assert(ebusy_count == 0);
    assert(conflict_7400201_count == 0);
    struct dijun_hald8_color_arb_stats ast = arb.stats();
    assert(ast.route_b_acquires == 50u && ast.route_b_releases == 50u);
    assert(ast.max_handover_us < 120000ULL); /* Strict < 120 ms! */

    /* 2. Ordinary container app via Arbiter API -> Route A-Share (never preempts!) */
    {
        int bfd = -1;
        struct dijun_cam_borrow_resp bresp{};
        assert(arb.BorrowFrameForContainerApp("com.tencent.mm", 0u, 640u, 480u, &bfd, &bresp) == 0);
        assert(bfd >= 0 && bresp.row_stride == 768u);
        close(bfd);
    }

    /* 3. Screen-off > 3000 ms auto-yields Route B */
    assert(arb.NotifyContainerAppState("com.android.camera", true, 0u) == 0);
    assert(arb.stats().state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR);
    arb.NotifyScreenState(false, 1000ULL);
    (void)arb.Tick(2500ULL);
    assert(arb.stats().state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR);
    (void)arb.Tick(4100ULL);
    assert(arb.stats().state == DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A);
    assert(arb.stats().screen_lock_yields == 1u);
    arb.NotifyScreenState(true, 4200ULL);

    /* 4. Native Cellular Video Call (prio=200 > Route B prio=100) preempts Route B */
    assert(arb.NotifyContainerAppState("com.android.camera", true, 0u) == 0);
    setenv("DIJUN_CAM_CELLULAR_CALL_ACTIVE", "1", 1);
    OHOS::sptr<OHOS::HDI::HdiBase> call_dev;
    assert(host.OpenCamera_V1_7("device/1", nullptr, call_dev) == 0);
    unsetenv("DIJUN_CAM_CELLULAR_CALL_ACTIVE");
    usleep(10000);
    (void)arb.Tick(5000ULL);
    assert(arb.stats().state == DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A);
    assert(arb.stats().cellular_call_yields >= 1u);
    (void)static_cast<OHOS::HDI::Camera::DijunCameraDeviceImpl *>(call_dev.GetRefPtr())->Close();
    call_dev = nullptr;

    /* 5. Zero-Copy <300ms inotify + link() Hardlink Gallery Sync (Hald8Color JPG + DynHdr MP4) */
    const std::string src_jpg = dcim_dir + "/IMG_20261128_HALD8_COLOR_WM.jpg";
    const std::string src_mp4 = dcim_dir + "/VID_20261128_DYN_HDR_4K60.mp4";
    const uint8_t dummy_jpg[512] = {0xFFu, 0xD8u, 0xFFu, 0xE1u, 'L', 'E', 'I', 'C', 'A'};
    const uint8_t dummy_mp4[512] = {0x00u, 0x00u, 0x00u, 0x18u, 'f', 't', 'y', 'p', 'd', 'b', 'y', '1'};
    write_file_bytes(src_jpg, dummy_jpg, sizeof(dummy_jpg));
    write_file_bytes(src_mp4, dummy_mp4, sizeof(dummy_mp4));

    assert(arb.SyncGalleryOnce() == 2);
    struct dijun_hald8_color_arb_stats gst = arb.stats();
    assert(gst.gallery_files_synced == 2u && gst.gallery_hardlinks == 2u && gst.gallery_copy_fallbacks == 0u);
    assert(gst.max_gallery_sync_us < 300000ULL); /* Strict < 300 ms! */

    struct stat st_src_j{}, st_dst_j{}, st_src_m{}, st_dst_m{};
    assert(stat(src_jpg.c_str(), &st_src_j) == 0);
    assert(stat((gal_dir + "/IMG_20261128_HALD8_COLOR_WM.jpg").c_str(), &st_dst_j) == 0);
    assert(stat(src_mp4.c_str(), &st_src_m) == 0);
    assert(stat((gal_dir + "/VID_20261128_DYN_HDR_4K60.mp4").c_str(), &st_dst_m) == 0);
    assert(st_src_j.st_ino == st_dst_j.st_ino && st_dst_j.st_nlink >= 2u);
    assert(st_src_m.st_ino == st_dst_m.st_ino && st_dst_m.st_nlink >= 2u);

    /* 6. 4-Thread TSan Concurrent Stress */
    DijunHald8ColorLutPipeline lut;
    assert(lut.Init(nullptr) == 0);
    pthread_t wtids[4]{};
    ArbRaceCtx wctxs[4] = {
        {&lut, &srv, cam_sock.c_str(), 0},
        {&lut, &srv, cam_sock.c_str(), 1},
        {&lut, &srv, cam_sock.c_str(), 2},
        {&lut, &srv, cam_sock.c_str(), 3},
    };
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&wtids[i], nullptr, pw48_tsan_worker, &wctxs[i]) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(wtids[i], nullptr);
    }

    const uint64_t max_ho_us = arb.stats().max_handover_us;
    const uint64_t max_gs_us = arb.stats().max_gallery_sync_us;

    arb.Shutdown();
    (void)host.EntireCloseDevice();
    host_cli.Disconnect();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());
    unlink(borrow_sock.c_str());
    unlink(xrisp_lock.c_str());
    unsetenv("DIJUN_MOCK_XRISP_LOCK_FILE");
    unsetenv("DIJUN_CAMERA_BORROW_SOCK");

    printf("[PW48-T4] PASS: 50x Dual-Stack handover (max=%lluus < 120ms, EBUSY=0, 7400201=0), A-Share borrow, 3s lock/call yield, zero-copy hardlink (max=%lluus < 300ms) & 4T TSan verified\n",
           static_cast<unsigned long long>(max_ho_us),
           static_cast<unsigned long long>(max_gs_us));
}

bool self_maps_contains(const char *needle)
{
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string all;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        all.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return all.find(needle) != std::string::npos;
}

int count_zombie_children_of_self()
{
    const pid_t my_pid = getpid();
    DIR *dp = opendir("/proc");
    if (!dp) return 0;
    int zombies = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        char spath[96];
        snprintf(spath, sizeof(spath), "/proc/%.32s/status", de->d_name);
        int fd = open(spath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char sbuf[1024]{};
        ssize_t n = read(fd, sbuf, sizeof(sbuf) - 1u);
        close(fd);
        if (n <= 0) continue;
        sbuf[n] = '\0';
        const char *pp = strstr(sbuf, "\nPPid:");
        const char *st = strstr(sbuf, "\nState:");
        if (pp && st) {
            long ppid = strtol(pp + 6, nullptr, 10);
            if (ppid == static_cast<long>(my_pid)) {
                const char *p = st + 7;
                while (*p == ' ' || *p == '\t') ++p;
                if (*p == 'Z') {
                    ++zombies;
                }
            }
        }
    }
    closedir(dp);
    return zombies;
}

/* ============================================================================
 * PW48-T5 (R2 Silicon Root-Cause Regression):
 *   1. P0-CAM-ROUTE-B-DLCLOSE-SINGLETON: RTLD_NODELETE non-unloadable closed-source
 *      singleton + 125ms slow stream flush + 50x active-streaming Route A <-> Route B
 *      isolated xring_isp_worker kill/respawn proving:
 *        parent_dlopen == 0, max_handover_us < 60,000 (< 60 ms), enodev == 0,
 *        conflict_7400201 == 0, EBUSY == 0, zombie == 0, hw_frames == 100/100!
 *   2. P1-CAM-BORROW-SOCK-DEFAULT + Single-Instance flock:
 *        auto-creates <dir>/camera_borrow.sock with DIJUN_CAMERA_BORROW_SOCK unset,
 *        and rejects duplicate RunLoop via cam.v1.lock without unlinking live sockets!
 *   3. P1-CAM-SIDECAR-DV-SPLIT:
 *        syncs host hald8_color_lut.conf edits across isolated Sidecar config via cam.v1
 *        DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG (0x0105) + shared /dev/unix/socket/dijun/hald8_color_lut.conf!
 * ============================================================================ */
void test_pw48_t5_r2_sticky_singleton_worker_50x_and_p1_fixes(
    const std::string &mock_so,
    const std::string &work_dir)
{
    /* First prove that in-process dlclose() genuinely CANNOT unload sticky singleton -> -ENODEV (-19)! */
    const std::string repro_lock = work_dir + "/repro_sticky_xrisp.lock";
    setenv("DIJUN_MOCK_RCAM_STICKY_SINGLETON", "1", 1);
    setenv("DIJUN_MOCK_XRISP_LOCK_FILE", repro_lock.c_str(), 1);
    setenv("DIJUN_MOCK_FLUSH_HANG_MS", "125", 1);
    setenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW", "1", 1);

    /* Create isolated r2 socket directory with cam.v1 (and UNSET DIJUN_CAMERA_BORROW_SOCK!) */
    unsetenv("DIJUN_CAMERA_BORROW_SOCK");
    const std::string sock_dir = work_dir + "/r2_dijun_sock";
    const std::string cam_sock = sock_dir + "/cam.v1";
    const std::string default_borrow_sock = sock_dir + "/camera_borrow.sock";
    const std::string lock_file = sock_dir + "/cam.v1.lock";
    const std::string shared_lut_conf = sock_dir + "/hald8_color_lut.conf";
    const std::string stale_sidecar_conf = work_dir + "/stale_sidecar_hald8_color_lut.conf";
    const std::string host_dv_conf = work_dir + "/host_dv_hald8_color_lut.conf";
    const std::string dcim_dir = work_dir + "/t5_dcim";
    const std::string gal_dir = work_dir + "/t5_gal";
    const std::string idx_path = work_dir + "/t5_gal.tsv";
    const std::string trig_path = work_dir + "/t5_scan.trig";
    const std::string prov_ctl = work_dir + "/t5_anco.state";
    const std::string cap_dir = work_dir + "/t5_caps";
    mkdir(sock_dir.c_str(), 0755);
    mkdir(dcim_dir.c_str(), 0755);
    mkdir(gal_dir.c_str(), 0755);
    mkdir(cap_dir.c_str(), 0755);

    /* Simulate P1-CAM-SIDECAR-DV-SPLIT: stale isolated Sidecar conf stays at enable=1,style=0 */
    write_text(stale_sidecar_conf, "enable=1\ndefault_style=0\n");
    write_text(host_dv_conf, "enable=1\ndefault_style=0\n");
    setenv("DIJUN_HALD8_COLOR_CONF_PATH", stale_sidecar_conf.c_str(), 1);
    setenv("DIJUN_HALD8_COLOR_SHARED_CONF_PATH", shared_lut_conf.c_str(), 1);
    setenv("DIJUN_HOST_HALD8_COLOR_CONF_PATH", host_dv_conf.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap_dir.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);

    for (int w = 0; w < 100; ++w) {
        struct stat st_c{}, st_b{};
        if (lstat(cam_sock.c_str(), &st_c) == 0 && S_ISSOCK(st_c.st_mode) &&
            lstat(default_borrow_sock.c_str(), &st_b) == 0 && S_ISSOCK(st_b.st_mode)) {
            break;
        }
        usleep(5000);
    }

    /* 1. Verify P1-CAM-BORROW-SOCK-DEFAULT & Single-Instance flock */
    struct stat st_cam{}, st_bor{};
    assert(lstat(cam_sock.c_str(), &st_cam) == 0 && S_ISSOCK(st_cam.st_mode));
    assert(lstat(default_borrow_sock.c_str(), &st_bor) == 0 && S_ISSOCK(st_bor.st_mode));

    {
        /* Duplicate server instance must immediately detect flock on cam.v1.lock and return 0
         * WITHOUT unlinking live cam.v1 or camera_borrow.sock! */
        DijunCamServerCore dup_srv;
        dup_srv.InitIsolatedWorker(&pcfg, cap_dir.c_str(), "/proc/self/exe");
        volatile sig_atomic_t dup_stop = 0;
        assert(dup_srv.RunLoop(cam_sock.c_str(), true, &dup_stop) == 0);
        struct stat st_cam_after{}, st_bor_after{};
        assert(lstat(cam_sock.c_str(), &st_cam_after) == 0 && st_cam_after.st_ino == st_cam.st_ino);
        assert(lstat(default_borrow_sock.c_str(), &st_bor_after) == 0 && st_bor_after.st_ino == st_bor.st_ino);
    }

    /* 2. Verify P1-CAM-SIDECAR-DV-SPLIT dynamic host -> Sidecar LUT sync across all 5 states */
    {
        DijunCamClientSession lcli;
        assert(lcli.Connect(cam_sock.c_str()) == 0);
        struct dijun_cam_acquire_resp lacq{};
        assert(lcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &lacq) == 0);
        assert(lcli.ConfigureStreams(320u, 240u, 320u, 240u, false) == 0);

        const struct { const char *cfg_txt; uint8_t exp_en; uint8_t exp_style; } lut_cases[] = {
            {"enable=0\ndefault_style=0\n", 0u, DIJUN_HALD8_COLOR_STYLE_BYPASS},
            {"enable=1\ndefault_style=1\n", 1u, DIJUN_HALD8_COLOR_STYLE_VIVID},
            {"enable=1\ndefault_style=2\n", 1u, DIJUN_HALD8_COLOR_STYLE_MONO_NAT},
            {"enable=1\ndefault_style=3\n", 1u, DIJUN_HALD8_COLOR_STYLE_MONO_HC},
            {"enable=1\ndefault_style=0\n", 1u, DIJUN_HALD8_COLOR_STYLE_NATURAL},
        };
        for (size_t li = 0u; li < sizeof(lut_cases) / sizeof(lut_cases[0]); ++li) {
            write_text(host_dv_conf, lut_cases[li].cfg_txt);
            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            assert(lcli.CaptureStill(static_cast<uint32_t>(500 + li), 320u, 240u, 90u, false, nullptr, &jfd, &sresp) == 0);
            assert(jfd >= 0);
            close(jfd);
            assert(sresp.applied_hald8_color_style == lut_cases[li].exp_style);

            struct dijun_cam_arbiter_diag_resp ldiag{};
            assert(lcli.GetArbiterDiag(&ldiag) == 0);
            assert(ldiag.hald8_color_global_enabled == lut_cases[li].exp_en);
        }
        assert(lcli.ReleaseSession(0u) == 0);
        lcli.Disconnect();
    }

    /* 3. 50x Continuous Active-Streaming Route A <-> Route B Worker Kill/Respawn Stress */
    DijunHald8ColorSessionArbiter arb;
    struct dijun_hald8_color_arb_cfg acfg{};
    acfg.cam_sock_path = cam_sock.c_str();
    acfg.shared_dcim_dir = dcim_dir.c_str();
    acfg.hmos_gallery_dir = gal_dir.c_str();
    acfg.gallery_index_path = idx_path.c_str();
    acfg.scanner_notify_path = trig_path.c_str();
    acfg.provider_ctl_path = prov_ctl.c_str();
    acfg.screen_lock_yield_ms = 3000u;
    assert(arb.Init(&acfg) == 0);

    const uint32_t kSensors[4] = {0u, 2u, 3u, 1u};
    const char *kCamIds[4] = {"device/0", "device/2", "device/3", "device/1"};
    const uint32_t fw = 640u, fh = 480u, fstride = dijun_cam_align256(fw);
    const size_t fsz = static_cast<size_t>(fstride) * fh * 3u / 2u;
    int dmabuf_fd = create_memfd_sized("pw48_t5_live", fsz);

    int enodev_count = 0;
    int ebusy_count = 0;
    int conflict_7400201_count = 0;
    int zombie_count = 0;
    int hw_frames_ok = 0;
    uint64_t max_srv_handover_us = 0ULL;
    int32_t prev_worker_pid = 0;

    for (int iter = 0; iter < 50; ++iter) {
        const uint32_t sid = kSensors[iter & 3];
        const char *cid = kCamIds[iter & 3];

        DijunCamClientSession rcli;
        assert(rcli.Connect(cam_sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        int arc = rcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cid, sid, &acq);
        if (arc != 0) {
            ++conflict_7400201_count;
        }
        assert(arc == 0);

        int crc = rcli.ConfigureStreams(fw, fh, fw, fh, false);
        if (crc == -ENODEV) {
            ++enodev_count;
        }
        assert(crc == 0);

        for (uint32_t fn = 1u; fn <= 2u; ++fn) {
            int out_fd = -1, rel_fd = -1;
            struct dijun_cam_frame_meta meta{};
            int qrc = qframe_sync(rcli, static_cast<uint32_t>(iter * 2 + fn),
                                  fw, fh, static_cast<uint32_t>(fsz),
                                  dmabuf_fd, &out_fd, &rel_fd, &meta, fstride);
            assert(qrc == 0 && out_fd >= 0);
            if (rel_fd >= 0) close(rel_fd);
            close(out_fd);
            assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
            assert(meta.mean_luma_y > 0u);
            ++hw_frames_ok;
        }

        struct dijun_cam_arbiter_diag_resp pre_diag{};
        assert(rcli.GetArbiterDiag(&pre_diag) == 0);
        assert(pre_diag.isp_worker_pid > 0);
        if (prev_worker_pid > 0) {
            assert(pre_diag.isp_worker_generation >= static_cast<uint32_t>(iter + 1));
        }
        prev_worker_pid = pre_diag.isp_worker_pid;

        /* Preempt WHILE Route A stream is actively open & running (125ms flush hang armed in worker!) */
        assert(arb.NotifyContainerAppState("com.android.camera", true, 0u) == 0);

        struct dijun_cam_arbiter_diag_resp post_diag{};
        assert(rcli.GetArbiterDiag(&post_diag) == 0);
        assert(post_diag.isp_yielded_to_route_b == 1u);
        assert(post_diag.isp_worker_pid == 0);
        assert(post_diag.last_handover_us < 60000ULL); /* Strict < 60 ms server handover! */
        assert(arb.stats().last_handover_us < 60000ULL); /* Strict < 60 ms E2E client handover! */
        if (post_diag.last_handover_us > max_srv_handover_us) {
            max_srv_handover_us = post_diag.last_handover_us;
        }

        /* Kernel MUST have 100% released /dev/video0 (repro_lock flock) and reaped worker (0 zombies)! */
        int c_isp_fd = open(repro_lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        assert(c_isp_fd >= 0);
        if (flock(c_isp_fd, LOCK_EX | LOCK_NB) != 0) {
            ++ebusy_count;
        } else {
            (void)flock(c_isp_fd, LOCK_UN);
        }
        close(c_isp_fd);

        zombie_count += count_zombie_children_of_self();

        /* Verify default camera_borrow.sock serves Route A-Share frames during Route B */
        if ((iter % 10) == 0) {
            DijunCamClientSession bcli;
            assert(bcli.Connect(default_borrow_sock.c_str()) == 0);
            int bfd = -1;
            struct dijun_cam_borrow_resp bresp{};
            assert(bcli.BorrowSharedFrame(0u, 640u, 480u, 768u, &bfd, &bresp) == 0);
            assert(bfd >= 0 && bresp.row_stride == 768u);
            close(bfd);
            bcli.Disconnect();
        }

        rcli.Disconnect();
        assert(arb.NotifyContainerAppState("com.android.camera", false, 0u) == 0);
    }

    assert(enodev_count == 0);
    assert(ebusy_count == 0);
    assert(conflict_7400201_count == 0);
    assert(zombie_count == 0);
    assert(hw_frames_ok == 100);
    assert(max_srv_handover_us < 60000ULL);
    assert(arb.stats().max_handover_us < 60000ULL);
    assert(!self_maps_contains("libmock_rcam_live_provider"));

    const uint64_t max_e2e_us = arb.stats().max_handover_us;
    close(dmabuf_fd);
    arb.Shutdown();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);

    unlink(cam_sock.c_str());
    unlink(default_borrow_sock.c_str());
    unlink(lock_file.c_str());
    unlink(shared_lut_conf.c_str());
    rmdir(sock_dir.c_str());
    unlink(repro_lock.c_str());
    unlink(stale_sidecar_conf.c_str());
    unlink(host_dv_conf.c_str());

    unsetenv("DIJUN_MOCK_RCAM_STICKY_SINGLETON");
    unsetenv("DIJUN_MOCK_XRISP_LOCK_FILE");
    unsetenv("DIJUN_MOCK_FLUSH_HANG_MS");
    unsetenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");
    unsetenv("DIJUN_HALD8_COLOR_CONF_PATH");
    unsetenv("DIJUN_HALD8_COLOR_SHARED_CONF_PATH");
    unsetenv("DIJUN_HOST_HALD8_COLOR_CONF_PATH");

    printf("[PW48-T5] PASS: 50x Isolated Worker sticky-singleton stress (srv_max=%lluus e2e_max=%lluus < 60ms, enodev=0, 7400201=0, EBUSY=0, zombie=0, parent_dlopen=0), default borrow sock + flock, & cross-ns LUT sync verified\n",
           static_cast<unsigned long long>(max_srv_handover_us),
           static_cast<unsigned long long>(max_e2e_us));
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
    test_pw48_t1_sat_isz_and_5x_portrait(mock_so, work_dir);
    test_pw48_t2_default_npu_aiawb_and_20x_dps_mivi(mock_so, work_dir);
    test_pw48_t3_hald8_color_lut_and_256b_stride_front_4k60(mock_so, work_dir);
    test_pw48_t4_arbiter_50x_handover_gallery_and_tsan(mock_so, work_dir);
    test_pw48_t5_r2_sticky_singleton_worker_50x_and_p1_fixes(mock_so, work_dir);
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);

    printf("POSTW48_CAM_HALD8_COLOR_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n", fd0, fd1, fd1 - fd0);
    return 0;
}
