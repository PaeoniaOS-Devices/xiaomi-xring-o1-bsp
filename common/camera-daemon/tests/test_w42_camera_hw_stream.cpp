/* SPDX-License-Identifier: Apache-2.0
 * Issue #14 Hardware Stream Stability, Zero-Colorbar Auto-Recovery,
 * Portrait (0x8002) 60x Mode-Switch State Machine, Prelaunch & Front Wide Alias Suite.
 */

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace OHOS::HDI::Camera;

typedef void (*MockResetStatsFn)(void);
typedef void (*MockSetAiawbFn)(uint32_t);
typedef uint32_t (*MockGetAiawbFn)(void);
typedef void (*MockW42SetFaultFn)(uint32_t err_dev_Remaining, uint32_t drop_to_remaining, int stall_vendor_op);
typedef void (*MockW42P1SetPlanFn)(
    uint32_t err_req_burst, int custom_uv_enable, uint8_t custom_u, uint8_t custom_v, int flush_emits_err2);
typedef void (*MockW42P1GetChecksFn)(
    uint32_t *cc_mode, uint32_t *shading_mode, uint32_t *scene_mode, uint32_t *awb_mode,
    uint32_t *intent, uint32_t *cfg_calls, uint32_t *flush_calls, int32_t *tmpl);

int CountOpenFds()
{
    DIR *d = opendir("/proc/self/fd");
    assert(d != nullptr);
    int cnt = 0;
    struct dirent *e = nullptr;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] != '.') ++cnt;
    }
    closedir(d);
    return cnt;
}

void WriteFileStr(const std::string &path, const char *s)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    assert(w == static_cast<ssize_t>(n));
    close(fd);
}

std::string ReadFileAll(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        out.append(buf, static_cast<size_t>(r));
    }
    close(fd);
    return out;
}

std::string ReadFileTrim(const std::string &path)
{
    std::string out = ReadFileAll(path);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

/* Exact signature detector for `dijun_nv12_fill_isp_frame()` 4-band vertical diagnostic colorbar
 * (`jpeg_encoder.cpp:549-562`): checks whether all 4 horizontal stripe zones match any sensor's
 * 4 distinct `(Cb, Cr)` pairs across multiple UV rows. */
bool IsFourColorVerticalStripeFrame(const uint8_t *nv12, uint32_t w, uint32_t h)
{
    if (!nv12 || w < 32u || h < 16u) return false;
    static const uint8_t kCb[5][4] = {
        {128, 96, 160, 112},
        {148, 118, 172, 132},
        {104, 144, 88, 168},
        {116, 152, 140, 92},
        {134, 102, 154, 118},
    };
    static const uint8_t kCr[5][4] = {
        {128, 164, 110, 142},
        {112, 146, 98, 130},
        {150, 116, 174, 96},
        {168, 108, 134, 156},
        {124, 158, 114, 138},
    };
    const uint8_t *uv = nv12 + static_cast<size_t>(w) * h;
    const uint32_t uv_h = h >> 1;
    const uint32_t sample_rows[3] = {uv_h / 4u, uv_h / 2u, (uv_h * 3u) / 4u};
    for (int sid = 0; sid < 5; ++sid) {
        bool all_rows_match = true;
        for (int ri = 0; ri < 3; ++ri) {
            const uint32_t ry = sample_rows[ri];
            if (ry >= uv_h) continue;
            const uint8_t *row = uv + static_cast<size_t>(ry) * w;
            uint32_t seen_mask = 0u;
            for (uint32_t b = 0u; b < 4u; ++b) {
                const uint32_t cx = (((b * 2u + 1u) * w) / 8u) & ~1u;
                const uint8_t u = row[cx];
                const uint8_t v = row[cx + 1u];
                for (uint32_t z = 0u; z < 4u; ++z) {
                    if (u == kCb[sid][z] && v == kCr[sid][z]) {
                        seen_mask |= (1u << z);
                        break;
                    }
                }
            }
            if (seen_mask != 0xFu) {
                all_rows_match = false;
                break;
            }
        }
        if (all_rows_match) {
            return true;
        }
    }
    return false;
}

struct ServerThreadCtx {
    DijunCamServerCore core;
    std::string sock_path;
    volatile sig_atomic_t stop_flag = 0;
};

void *ServerThreadMain(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    ctx->core.RunLoop(ctx->sock_path.c_str(), true, &ctx->stop_flag);
    return nullptr;
}

bool WaitForSocketReady(const std::string &path, int timeout_ms)
{
    for (int i = 0; i < timeout_ms; ++i) {
        struct stat st{};
        if (stat(path.c_str(), &st) == 0) {
            int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                struct sockaddr_un addr{};
                addr.sun_family = AF_UNIX;
                snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path.c_str());
                if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0) {
                    close(fd);
                    return true;
                }
                close(fd);
            }
        }
        usleep(1000);
    }
    return false;
}

/* Lightweight mock Surface BufferProducer transport so StreamOperator delivers real frames */
struct MockSurfaceState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    uint32_t flushed_frames = 0u;
    std::vector<int32_t> active_seqs;
};

struct MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *MockParcelNew(void *) { return new MockParcel(); }
void MockParcelDel(void *, void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void MockAppend(MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool MockConsume(MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool MockWriteI32(void *p, int32_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 4); return true; }
bool MockWriteU32(void *p, uint32_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 4); return true; }
bool MockWriteI64(void *p, int64_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 8); return true; }
bool MockWriteU64(void *p, uint64_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 8); return true; }
bool MockWriteBool(void *p, bool v) { uint32_t u = v ? 1u : 0u; MockAppend(static_cast<MockParcel *>(p), &u, 4); return true; }
bool MockWriteStr(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    MockAppend(static_cast<MockParcel *>(p), &len, 4);
    if (len) MockAppend(static_cast<MockParcel *>(p), s, len);
    return true;
}
bool MockWriteTok(void *p, const char16_t *, size_t) { return MockWriteU32(p, 0x55AA1234u); }
bool MockWriteFd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool MockReadI32(void *p, int32_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 4); }
bool MockReadU32(void *p, uint32_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 4); }
bool MockReadI64(void *p, int64_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadU64(void *p, uint64_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadDbl(void *p, double *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadBool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!MockConsume(static_cast<MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool MockReadStr(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!MockReadU32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !MockConsume(static_cast<MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int MockReadFd(void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool MockReadU32Vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!MockReadU32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!MockReadU32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t MockSendRequest(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *st = static_cast<MockSurfaceState *>(tok);
    auto *req = const_cast<MockParcel *>(static_cast<const MockParcel *>(data_p));
    auto *rep = static_cast<MockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)MockReadU32(req, &magic);

    pthread_mutex_lock(&st->mu);
    if (code == 42u) { /* CONNECT */
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 0u) { /* REQUEST_BUFFER */
        int32_t w = 640, h = 480, align = 8, fmt = 24;
        (void)MockReadI32(req, &w);
        (void)MockReadI32(req, &h);
        (void)MockReadI32(req, &align);
        (void)MockReadI32(req, &fmt);
        if (w <= 0) w = 640;
        if (h <= 0) h = 480;
        int32_t seq = st->next_seq++;
        st->active_seqs.push_back(seq);

        int mfd = static_cast<int>(syscall(SYS_memfd_create, "w42_surf_slot", MFD_CLOEXEC));
        assert(mfd >= 0);
        int32_t sz = (w * h * 3) / 2;
        if (sz < 4096) sz = 4096;
        assert(ftruncate(mfd, sz) == 0);

        MockWriteI32(rep, 0);
        MockWriteU32(rep, static_cast<uint32_t>(seq));
        MockWriteBool(rep, true);
        MockWriteU32(rep, 0u);
        MockWriteU32(rep, 0u);
        MockWriteI32(rep, w);
        MockWriteI32(rep, w);
        MockWriteI32(rep, h);
        MockWriteI32(rep, sz);
        MockWriteI32(rep, fmt);
        MockWriteU64(rep, 0xbULL);
        MockWriteU64(rep, 0ULL);
        MockWriteBool(rep, true);
        MockWriteFd(rep, mfd);
        close(mfd);
        MockWriteBool(rep, false);
        MockWriteI32(rep, 0);
        MockWriteI32(rep, 0);
        MockWriteI32(rep, w);
        MockWriteI32(rep, h);
        MockWriteU64(rep, 0xbULL);
        MockWriteI32(rep, 0);
        MockWriteI32(rep, -1);
        MockWriteU32(rep, 0u);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 1u) { /* CANCEL_BUFFER */
        uint32_t seq = 0;
        (void)MockReadU32(req, &seq);
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 2u) { /* FLUSH_BUFFER */
        uint32_t seq = 0;
        (void)MockReadU32(req, &seq);
        st->flushed_frames++;
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    MockWriteI32(rep, 0);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_mock_parcel_ops = {
    nullptr,
    MockSendRequest,
    MockParcelNew,
    MockParcelDel,
    MockWriteTok,
    MockWriteI32,
    MockWriteU32,
    MockWriteI64,
    MockWriteU64,
    MockWriteBool,
    MockWriteStr,
    MockWriteFd,
    MockReadI32,
    MockReadU32,
    MockReadI64,
    MockReadU64,
    MockReadDbl,
    MockReadBool,
    MockReadStr,
    MockReadFd,
    MockReadU32Vec,
};

struct ConcurrentResultCtx {
    DijunCameraDeviceImpl *dev = nullptr;
    int rounds = 200;
};

void *ConcurrentResultWorker(void *arg)
{
    auto *c = static_cast<ConcurrentResultCtx *>(arg);
    std::vector<int32_t> en = {0x1000001Au, 0x1000001Du, 0x10050001u, 0x10040004u};
    std::vector<int32_t> dis = {0x1000001Du, 0x10040004u};
    std::vector<int32_t> snap;
    for (int i = 0; i < c->rounds; ++i) {
        assert(c->dev->EnableResult(en) == 0);
        assert(c->dev->GetEnabledResults(snap) == 0);
        assert(c->dev->DisableResult(dis) == 0);
        if ((i & 7) == 0) {
            std::vector<int32_t> empty;
            assert(c->dev->DisableResult(empty) == 0);
        }
    }
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    assert(argc >= 3);
    const std::string mock_so_path = argv[1];
    const std::string work_dir = argv[2];

    mkdir(work_dir.c_str(), 0755);
    /* AF_UNIX sun_path max is 108 bytes; use short /tmp socket dir and clean up on exit */
    char sock_dir_tmpl[] = "/tmp/w42_cam_ut_XXXXXX";
    char *raw_sdir = mkdtemp(sock_dir_tmpl);
    assert(raw_sdir != nullptr);
    const std::string sock_dir(raw_sdir);

    const std::string flash_dir = work_dir + "/xrisp_flash";
    mkdir(flash_dir.c_str(), 0755);
    WriteFileStr(flash_dir + "/xrisp_flash_power", "0\n");
    WriteFileStr(flash_dir + "/xrisp_flash_torch_curr", "0\n");
    WriteFileStr(flash_dir + "/xrisp_flash_torch_en", "1 0 2 0\n");

    const std::string host_log = work_dir + "/xring_cam_host.log";
    const std::string diag_log = work_dir + "/sidecar_diag.log";
    const std::string status_file = work_dir + "/cam.host.status";
    const std::string gate_file = work_dir + "/npu_aiawb_gate.state";
    const std::string torch_lock = work_dir + "/dijun_torch.lock";
    const std::string torch_log = work_dir + "/torch_diag.log";
    const std::string fake_xrisp = work_dir + "/fake_xrisp_node";
    const std::string fake_fw = work_dir + "/isp_firmware";
    WriteFileStr(fake_xrisp, "ok");
    WriteFileStr(fake_fw, "fw");
    /* Simulate R5 static canary leaving npu_aiawb_gate.state = '1' while NPU is power-collapsed! */
    WriteFileStr(gate_file, "1\n");
    unlink(host_log.c_str());
    unlink(diag_log.c_str());
    unlink(status_file.c_str());

    setenv("DIJUN_TORCH_SYSFS_DIR", flash_dir.c_str(), 1);
    setenv("DIJUN_TORCH_LOCK_PATH", torch_lock.c_str(), 1);
    setenv("DIJUN_TORCH_DIAG_LOG", torch_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", status_file.c_str(), 1);
    setenv("DIJUN_NPU_GATE_STATE_PATH", gate_file.c_str(), 1);
    setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "120", 1);
    setenv("DIJUN_CAM_STEADY_FRAME_TIMEOUT_MS", "80", 1);
    setenv("DIJUN_CAM_RECOVER_WAIT_MS", "120", 1);
    setenv("DIJUN_CAM_RECOVER_COOLDOWN_MS", "0", 1);
    unsetenv("DIJUN_CAM_DEBUG_COLORBAR");
    unsetenv("DIJUN_ENABLE_EXPERIMENTAL_NPU_AIAWB");
    unsetenv("DIJUN_ENABLE_VENDOR_HAL_OPMODE");

    void *mock_dl = dlopen(mock_so_path.c_str(), RTLD_NOW | RTLD_GLOBAL);
    assert(mock_dl != nullptr);
    auto fn_reset = reinterpret_cast<MockResetStatsFn>(dlsym(mock_dl, "dijun_mock_rcam_reset_stats"));
    auto fn_set_aiawb = reinterpret_cast<MockSetAiawbFn>(dlsym(mock_dl, "dijun_mock_rutils_set_aiawb"));
    auto fn_get_aiawb = reinterpret_cast<MockGetAiawbFn>(dlsym(mock_dl, "dijun_mock_rutils_get_aiawb"));
    auto fn_set_fault = reinterpret_cast<MockW42SetFaultFn>(dlsym(mock_dl, "dijun_mock_w42_set_fault_plan"));
    auto fn_p1_plan = reinterpret_cast<MockW42P1SetPlanFn>(dlsym(mock_dl, "dijun_mock_w42p1_set_plan"));
    auto fn_p1_checks = reinterpret_cast<MockW42P1GetChecksFn>(dlsym(mock_dl, "dijun_mock_w42p1_get_checks"));
    assert(fn_reset && fn_set_aiawb && fn_get_aiawb && fn_set_fault && fn_p1_plan && fn_p1_checks);
    fn_reset();
    fn_p1_plan(0u, 0, 128u, 128u, 1 /* flush emits ERROR_REQUEST(2) to verify hw_stopping_ guard */);
    fn_set_aiawb(1u); /* Dirty initial value 1u: must be forced down to 0u despite gate_file=='1'! */
    fn_set_fault(0u, 0u, 1 /* stall if single-stream ever receives 0x8002! */);

    /* Warm up singleton flash controller before FD baseline snapshot */
    DijunInCamFlashController::Instance().ForceOff("warmup");
    const int fd_baseline = CountOpenFds();

    /* ======================================================================
     * W42-T1: Quiet internal fallback init (no bogus reason=hw_probe_disabled)
     *         + OS4_HW bringup + cam.host.status + NPU AIAWB locked to 0u
     * ====================================================================== */
    {
        auto *srv = new ServerThreadCtx();
        srv->sock_path = sock_dir + "/cam_w42.sock";
        unlink(srv->sock_path.c_str());
        setenv("DIJUN_CAM_SOCKET", srv->sock_path.c_str(), 1);

        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so_path.c_str();
        cfg.mapper_so_path = mock_so_path.c_str();
        cfg.xrisp_dev_path = fake_xrisp.c_str();
        cfg.isp_fw_path = fake_fw.c_str();
        cfg.enable_hw_probe = 1u;
        cfg.require_xrisp_dev = 0u; /* regular file in host test */
        cfg.skip_fork_preflight = 1u;
        cfg.preflight_timeout_ms = 2000u;

        srv->core.InitAsync(&cfg, work_dir.c_str());
        /* Before probe thread starts, host_log must NOT contain bogus reason=hw_probe_disabled! */
        std::string early_log = ReadFileAll(host_log);
        assert(early_log.find("reason=hw_probe_disabled") == std::string::npos);

        pthread_t srv_tid{};
        assert(pthread_create(&srv_tid, nullptr, ServerThreadMain, srv) == 0);
        assert(WaitForSocketReady(srv->sock_path, 3000));

        /* Wait until async OS4_HW probe completes and publishes via IPC EnumCameras */
        {
            DijunCamClientSession probe_cli;
            bool hw_ready = false;
            for (int w = 0; w < 200; ++w) {
                struct dijun_cam_enum_resp eresp{};
                if (probe_cli.EnumCameras(&eresp) == 0 && eresp.count > 0u &&
                    eresp.sensors[0].hal_backend == DIJUN_CAM_BACKEND_OS4_HW) {
                    hw_ready = true;
                    break;
                }
                usleep(10000);
            }
            assert(hw_ready);
            assert(srv->core.hal_bridge().status_snapshot().backend == DIJUN_CAM_BACKEND_OS4_HW);
        }
        std::string st_txt = ReadFileAll(status_file);
        assert(st_txt.find("backend=OS4_HW(1)") != std::string::npos);
        assert(ReadFileAll(host_log).find("reason=hw_probe_disabled") == std::string::npos);
        printf("[W42-T1] PASS: OS4_HW active, status_file verified, bogus hw_probe_disabled=0\n");

        /* ==================================================================
         * W42-T2: 1s Stream Drop Reproduction (30 HW frames -> ERROR_DEVICE=1
         *         + Transient Timeout) -> ZERO 4-Color Stripes + Freeze-Last
         *         + Automatic Hardware Stream Reconnect Recovery!
         * ================================================================== */
        {
            DijunCamClientSession cli;
            struct dijun_cam_acquire_resp acq{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
            assert(cli.ConfigureStreams(640u, 480u, 4096u, 3072u, true) == 0);
            /* Verify NPU AIAWB +0xcb0 was forcibly locked to 0u despite gate_file == '1'! */
            assert(fn_get_aiawb() == 0u);

            const uint32_t w = 640u, h = 480u, sz = (w * h * 3u) / 2u;
            int mfd = static_cast<int>(syscall(SYS_memfd_create, "w42_t2_buf", MFD_CLOEXEC));
            int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            assert(mfd >= 0 && efd >= 0 && ftruncate(mfd, sz) == 0);
            uint8_t *px = static_cast<uint8_t *>(mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
            assert(px != MAP_FAILED);

            /* 1) Stream 30 clean hardware frames (~1.0s at 30fps) */
            std::vector<uint8_t> last_good_hw(sz, 0u);
            for (uint32_t f = 1u; f <= 30u; ++f) {
                uint64_t one = 1ULL;
                (void)write(efd, &one, sizeof(one));
                int out_fd = -1, out_fence = -1;
                struct dijun_cam_frame_meta meta{};
                assert(cli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                if (out_fence >= 0) close(out_fence);
                if (out_fd >= 0) close(out_fd);
                assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
                assert(!IsFourColorVerticalStripeFrame(px, w, h));
                if (f == 30u) {
                    memcpy(last_good_hw.data(), px, sz);
                }
            }

            /* 2) Inject ERROR_DEVICE(1) on active stream (after 30 HW frames ~1.0s):
             *    Pump 3 frames to drain the 2 pre-queued ready_ring_ slots and trigger
             *    AttemptStreamRecoveryLocked() clean session rebuild with 0 colorbars! */
            fn_set_fault(1u /* next HAL submit triggers ERROR_DEVICE(1) */, 0u, 1);
            for (uint32_t f = 31u; f <= 33u; ++f) {
                uint64_t one = 1ULL;
                (void)write(efd, &one, sizeof(one));
                int out_fd = -1, out_fence = -1;
                struct dijun_cam_frame_meta meta{};
                assert(cli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                if (out_fence >= 0) close(out_fence);
                if (out_fd >= 0) close(out_fd);
                assert(!IsFourColorVerticalStripeFrame(px, w, h));
                memcpy(last_good_hw.data(), px, sz);
            }
            struct dijun_os4_hw_diag d1 = srv->core.hal_bridge().hw_diag();
            assert(d1.hw_recover_attempts >= 1u);
            assert(d1.hw_recover_successes >= 1u);
            assert(d1.colorbar_debug_frames == 0u);

            /* 3) Inject ERROR_DEVICE(1) + prolonged hardware stall (drop 32 requests so recovery
             *    times out) -> once pre-queued ring drains, bridge MUST hold last valid HW frame
             *    byte-for-byte and NEVER emit 4-color vertical stripes! */
            fn_set_fault(1u, 32u, 1);
            for (uint32_t f = 34u; f <= 36u; ++f) {
                if (f < 36u) {
                    memcpy(last_good_hw.data(), px, sz);
                }
                memset(px, 0xAA, sz); /* Poison buffer beforehand to prove server overwrote it cleanly */
                uint64_t one = 1ULL;
                (void)write(efd, &one, sizeof(one));
                int out_fd = -1, out_fence = -1;
                struct dijun_cam_frame_meta meta{};
                assert(cli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                if (out_fence >= 0) close(out_fence);
                if (out_fd >= 0) close(out_fd);
                assert(!IsFourColorVerticalStripeFrame(px, w, h));
                if (f == 36u) {
                    assert(memcmp(px, last_good_hw.data(), sz) == 0);
                }
            }
            struct dijun_os4_hw_diag d2 = srv->core.hal_bridge().hw_diag();
            assert(d2.hw_hold_frames >= 1u);
            assert(d2.colorbar_debug_frames == 0u);

            /* 4) Clear fault -> stream must auto-recover back to live OS4_HW frames! */
            fn_set_fault(0u, 0u, 1);
            for (uint32_t f = 37u; f <= 44u; ++f) {
                uint64_t one = 1ULL;
                (void)write(efd, &one, sizeof(one));
                int out_fd = -1, out_fence = -1;
                struct dijun_cam_frame_meta meta{};
                assert(cli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                if (out_fence >= 0) close(out_fence);
                if (out_fd >= 0) close(out_fd);
                assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
                assert(!IsFourColorVerticalStripeFrame(px, w, h));
            }
            struct dijun_os4_hw_diag d3 = srv->core.hal_bridge().hw_diag();
            assert(d3.hw_recover_successes >= 2u);
            assert(d3.colorbar_debug_frames == 0u);

            munmap(px, sz);
            close(mfd);
            close(efd);
            assert(cli.ReleaseSession(0) == 0);
            printf("[W42-T2] PASS: 1s ERROR_DEVICE+timeout fault recovered=%llu hold=%llu colorbars=0 aiawb=0\n",
                   static_cast<unsigned long long>(d3.hw_recover_successes),
                   static_cast<unsigned long long>(d3.hw_hold_frames));
        }

        /* Explicit debug switch verification on an isolated SW bridge instance */
        {
            Os4HalBridge dbg_bridge;
            struct dijun_os4_probe_cfg sw_cfg{};
            sw_cfg.enable_hw_probe = 0u;
            sw_cfg.quiet_internal_init = 1u;
            dbg_bridge.Init(&sw_cfg);
            const uint32_t w = 320u, h = 240u, sz = (w * h * 3u) / 2u;
            std::vector<uint8_t> buf(sz, 0u);
            struct dijun_isp_render_params rp{};
            rp.sensor_id = 0u;
            rp.frame_number = 5u;
            rp.width = w;
            rp.height = h;
            rp.stride = w;
            rp.exposure_us = 10000u;
            rp.iso_gain = 100u;

            /* Default (no env): neutral studio-black safe frame (Y=16, UV=128), NOT 4-color stripe! */
            assert(dbg_bridge.RenderOrCaptureFrame(&rp, buf.data(), sz, -1) == 1);
            assert(!IsFourColorVerticalStripeFrame(buf.data(), w, h));
            assert(buf[0] == 16u && buf[w * h] == 128u);

            /* Explicit DIJUN_CAM_DEBUG_COLORBAR=1: diagnostic colorbar enabled only on demand */
            setenv("DIJUN_CAM_DEBUG_COLORBAR", "1", 1);
            assert(dbg_bridge.RenderOrCaptureFrame(&rp, buf.data(), sz, -1) == 1);
            assert(IsFourColorVerticalStripeFrame(buf.data(), w, h));
            unsetenv("DIJUN_CAM_DEBUG_COLORBAR");
        }

        /* ==================================================================
         * W42-T5: Prelaunch (0x00000007 == 1), Front Camera New API (device/5
         *         FRONT + WIDE_ANGLE), and Concurrent DisableResult (TSan)
         * ================================================================== */
        {
            DijunCamClientSession host_cli;
            DijunCameraHostImpl host(&host_cli);
            assert(host.Prelaunch(nullptr) == 0);
            assert(host.PrelaunchWithOpMode(nullptr, 3) == 0);

            std::vector<std::string> ids;
            assert(host.GetCameraIds(ids) == 0);
            bool seen_dev[6] = {false, false, false, false, false, false};
            for (const auto &id : ids) {
                int sid = ParseCameraSensorId(id);
                if (sid >= 0 && sid < 6) seen_dev[sid] = true;
            }
            for (int i = 0; i < 6; ++i) {
                assert(seen_dev[i]);
            }

            /* Validate ability tags for device/0, device/1 (front DEFAULT), and device/5 (front WIDE_ANGLE) */
            for (const char *cid : {"device/0", "device/1", "device/4", "device/5"}) {
                std::vector<uint8_t> ab;
                assert(host.GetCameraAbility(cid, ab) == 0);
                std::vector<OHOS::Camera::MetaEntry> entries;
                assert(OHOS::Camera::OhosMetadataCodec::DecodeEntries(ab, entries));
                const auto *e_pre = OHOS::Camera::OhosMetadataCodec::FindEntry(
                    entries, 0x00000007u /* OHOS_ABILITY_PRELAUNCH_AVAILABLE */);
                assert(e_pre != nullptr && e_pre->data_type == 0u && e_pre->count == 1u && e_pre->raw[0] == 1u);

                const auto *e_pos = OHOS::Camera::OhosMetadataCodec::FindEntry(
                    entries, OHOS::Camera::OHOS_ABILITY_CAMERA_POSITION);
                const auto *e_typ = OHOS::Camera::OhosMetadataCodec::FindEntry(
                    entries, OHOS::Camera::OHOS_ABILITY_CAMERA_TYPE);
                const auto *e_pub = OHOS::Camera::OhosMetadataCodec::FindEntry(
                    entries, OHOS::Camera::OHOS_ABILITY_IS_CAMERA_PUBLIC /* 0x20000073u in .115 */);
                assert(e_pos && e_typ && e_pub && e_pub->data_type == 0u && e_pub->raw[0] == 1u);
                if (strcmp(cid, "device/1") == 0) {
                    assert(e_pos->raw[0] == 0u); /* FRONT */
                    assert(e_typ->raw[0] == OHOS::Camera::OHOS_META_CAMERA_TYPE_UNSPECIFIED);
                } else if (strcmp(cid, "device/5") == 0) {
                    assert(e_pos->raw[0] == 0u); /* FRONT */
                    assert(e_typ->raw[0] == OHOS::Camera::OHOS_META_CAMERA_TYPE_WIDE_ANGLE);
                }
            }

            /* Concurrent EnableResult / DisableResult / GetEnabledResults under TSan */
            OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
            assert(host.OpenCamera_V1_7("device/5", nullptr, dev_base) == 0);
            auto *dev_impl = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
            assert(dev_impl != nullptr);
            ConcurrentResultCtx rctx{dev_impl, 200};
            pthread_t rtids[4]{};
            for (int t = 0; t < 4; ++t) {
                assert(pthread_create(&rtids[t], nullptr, ConcurrentResultWorker, &rctx) == 0);
            }
            for (int t = 0; t < 4; ++t) {
                pthread_join(rtids[t], nullptr);
            }
            assert(dev_impl->Close() == 0);
            dev_base = nullptr;
            printf("[W42-T5] PASS: Prelaunch=1, device/5 FRONT+WIDE_ANGLE verified, 4-thread DisableResult TSan clean\n");
        }

        /* ==================================================================
         * W42-T3: 60-Round Mode-Switch State Machine Gauntlet
         *         (CAPTURE <-> PORTRAIT 0x8002 <-> VIDEO 4K60 <-> NIGHT <-> FRONT)
         *         with Mock stalling if 0x8002 ever leaks to single-stream HAL!
         * ================================================================== */
        {
            fn_set_fault(0u, 0u, 1 /* stall on 0x8002! */);
            DijunCamClientSession host_cli;
            DijunCameraHostImpl host(&host_cli);
            MockSurfaceState surf_state{};

            static const struct {
                const char *cam_id;
                int32_t op_mode;
                int32_t w;
                int32_t h;
                int32_t intent;
            } kSeq[] = {
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE),            1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PORTRAIT),           1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_NIGHT),              1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO),   1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_PHOTO), 1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_VIDEO),              1920, 1080, DIJUN_STREAM_INTENT_VIDEO},
                {"device/0", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PORTRAIT),           1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
                {"device/5", static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PORTRAIT),           1280, 960,  DIJUN_STREAM_INTENT_PREVIEW},
            };

            OHOS::sptr<OHOS::HDI::HdiBase> cur_dev;
            std::string cur_cid;

            for (int iter = 0; iter < 64; ++iter) {
                const auto &m = kSeq[iter % 8];
                if (!cur_dev.GetRefPtr() || cur_cid != m.cam_id) {
                    if (cur_dev.GetRefPtr()) {
                        assert(static_cast<DijunCameraDeviceImpl *>(cur_dev.GetRefPtr())->Close() == 0);
                        cur_dev = nullptr;
                    }
                    assert(host.OpenCamera_V1_7(m.cam_id, nullptr, cur_dev) == 0);
                    cur_cid = m.cam_id;
                } else {
                    /* Same camera mode switch exercises Reset() -> StopStream -> CommitStreams! */
                    assert(static_cast<DijunCameraDeviceImpl *>(cur_dev.GetRefPtr())->Reset() == 0);
                }

                auto *dev_impl = static_cast<DijunCameraDeviceImpl *>(cur_dev.GetRefPtr());
                OHOS::sptr<OHOS::HDI::HdiBase> op_base;
                assert(dev_impl->GetStreamOperator_V1_5(nullptr, op_base) == 0);
                auto *op_impl = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

                StreamInfoLite sinfo{};
                sinfo.streamId_ = 100 + iter;
                sinfo.width_ = m.w;
                sinfo.height_ = m.h;
                sinfo.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
                sinfo.dataspace_ = 0x00230201;
                sinfo.intent_ = m.intent;
                sinfo.tunneledMode_ = true;
                std::vector<StreamInfoLite> sinfos = {sinfo};
                assert(op_impl->CreateStreams(sinfos) == 0);
                assert(op_impl->AttachCustomStreamProducersForTest(
                    sinfo.streamId_, &surf_state, &g_mock_parcel_ops, nullptr, nullptr));

                std::vector<uint8_t> mode_meta;
                assert(op_impl->CommitStreams_V1_1(m.op_mode, mode_meta) == 0);

                pthread_mutex_lock(&surf_state.mu);
                const uint32_t before_flushed = surf_state.flushed_frames;
                pthread_mutex_unlock(&surf_state.mu);

                CaptureInfoLite cinfo{};
                cinfo.streamIds_ = {sinfo.streamId_};
                cinfo.enableShutterCallback_ = false;
                const int32_t cap_id = 1000 + iter;
                assert(op_impl->Capture(cap_id, cinfo, true) == 0);

                /* Wait for >= 2 live frames delivered on this mode (zero 0-FPS hang!) */
                uint32_t delta = 0u;
                for (int w = 0; w < 200; ++w) {
                    pthread_mutex_lock(&surf_state.mu);
                    delta = surf_state.flushed_frames - before_flushed;
                    pthread_mutex_unlock(&surf_state.mu);
                    if (delta >= 2u) break;
                    usleep(5000);
                }
                assert(delta >= 2u);

                assert(op_impl->CancelCapture(cap_id) == 0);
                assert(op_impl->ReleaseStreams({sinfo.streamId_}) == 0);
            }
            if (cur_dev.GetRefPtr()) {
                assert(static_cast<DijunCameraDeviceImpl *>(cur_dev.GetRefPtr())->Close() == 0);
                cur_dev = nullptr;
            }
            struct dijun_os4_hw_diag d_sw = srv->core.hal_bridge().hw_diag();
            assert(d_sw.last_hal_op_mode == 0);
            assert(d_sw.colorbar_debug_frames == 0u);
            printf("[W42-T3] PASS: 64x rapid mode switches (incl. PORTRAIT/NIGHT/QUICK_SHOT/PRO/VIDEO/FRONT) delivered=%u frames, 0 hangs\n",
                   surf_state.flushed_frames);
        }

        /* ==================================================================
         * W42P1-T1: AWB Enum Codec + OS4 HQ CCM/Shading/Scene Metadata +
         *           COLOR_CORRECTION_GAINS Readback
         * ================================================================== */
        {
            auto encode_u8_tag = [](uint32_t tag, uint8_t v) -> std::vector<uint8_t> {
                OHOS::Camera::MetaEntry e{};
                e.tag_id = tag;
                e.data_type = OHOS::Camera::OHOS_META_TYPE_BYTE;
                e.count = 1u;
                e.raw = {v};
                std::vector<uint8_t> out;
                assert(OHOS::Camera::OhosMetadataCodec::EncodeEntries({e}, out));
                return out;
            };
            /* 1) DAYLIGHT (5) on OHOS_CONTROL_WHITE_BALANCE_MODE must NOT be killed to OFF (0)! */
            struct dijun_cam_settings cs{};
            cs.awb_mode = 1u;
            assert(OHOS::Camera::OhosMetadataCodec::DecodeControlSettings(
                encode_u8_tag(OHOS::Camera::OHOS_CONTROL_WHITE_BALANCE_MODE, 5u), cs));
            assert(cs.awb_mode == 5u);
            /* 2) CLOUDY_DAYLIGHT (6) maps safely to 5 (max OS4 SetDataFromMeta value) */
            assert(OHOS::Camera::OhosMetadataCodec::DecodeControlSettings(
                encode_u8_tag(OHOS::Camera::OHOS_CONTROL_WHITE_BALANCE_MODE, 6u), cs));
            assert(cs.awb_mode == 5u);
            /* 3) OFF (0) without manual Kelvin normalizes safely to AUTO (1) */
            assert(OHOS::Camera::OhosMetadataCodec::DecodeControlSettings(
                encode_u8_tag(OHOS::Camera::OHOS_CONTROL_AWB_MODE, 0u), cs));
            assert(cs.awb_mode == 1u);
            /* 4) OFF (0) WITH manual Kelvin (4800K) preserves manual WB mode */
            {
                std::vector<OHOS::Camera::MetaEntry> ents(2);
                ents[0].tag_id = OHOS::Camera::OHOS_CONTROL_AWB_MODE;
                ents[0].data_type = OHOS::Camera::OHOS_META_TYPE_BYTE;
                ents[0].count = 1u;
                ents[0].raw = {0u};
                ents[1].tag_id = OHOS::Camera::OHOS_CONTROL_SENSOR_WB_VALUE;
                ents[1].data_type = OHOS::Camera::OHOS_META_TYPE_INT32;
                ents[1].count = 1u;
                int32_t k4800 = 4800;
                ents[1].raw.resize(4u);
                memcpy(ents[1].raw.data(), &k4800, 4u);
                std::vector<uint8_t> blob;
                assert(OHOS::Camera::OhosMetadataCodec::EncodeEntries(ents, blob));
                struct dijun_cam_settings mcs{};
                assert(OHOS::Camera::OhosMetadataCodec::DecodeControlSettings(blob, mcs));
                assert(mcs.awb_mode == 0u);
                assert(mcs.manual_wb_kelvin == 4800);
                assert((mcs.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_WB) != 0u);
            }

            /* 5) Verify live HAL metadata sent CC=HQ(2), Shading=HQ(2), Scene=DISABLED(0), AWB in 1..5 */
            uint32_t cc_m = 0u, sh_m = 0u, sc_m = 0xFFu, awb_m = 0u, int_m = 0u, cfg_c = 0u, fl_c = 0u;
            int32_t tmpl = 0;
            fn_p1_checks(&cc_m, &sh_m, &sc_m, &awb_m, &int_m, &cfg_c, &fl_c, &tmpl);
            assert(cc_m == 2u);
            assert(sh_m == 2u);
            assert(sc_m == 0u);
            assert(awb_m >= 1u && awb_m <= 5u);
            /* After W42-T3 Close(), StopStreamLocked() must have reset cc_gains_valid to 0 */
            float ccg_closed[4]{};
            uint8_t ccg_closed_ok = 1u;
            srv->core.hal_bridge().GetLatestAwbDiag(ccg_closed, &ccg_closed_ok, nullptr);
            assert(ccg_closed_ok == 0u);
            printf("[W42P1-T1] PASS: AWB enum (5=DAYLIGHT,6->5,0->1 guard), CC=HQ(2), Shading=HQ(2), Scene=0\n");
        }

        /* ==================================================================
         * W42P1-T2: ovx9100 Off-Locus AWB Cast Guard Math + Neutral/Colorful
         *           Zero-False-Positive Shield + End-to-End Still Reuse
         * ================================================================== */
        {
            const uint32_t gw = 160u, gh = 120u, gsz = (gw * gh * 3u) / 2u;
            auto make_uniform_nv12 = [&](uint8_t yv, uint8_t uv, uint8_t vv) -> std::vector<uint8_t> {
                std::vector<uint8_t> b(gsz, yv);
                uint8_t *uvp = b.data() + static_cast<size_t>(gw) * gh;
                for (uint32_t y = 0; y < gh / 2u; ++y) {
                    for (uint32_t x = 0; x < gw; x += 2u) {
                        uvp[y * gw + x] = uv;
                        uvp[y * gw + x + 1u] = vv;
                    }
                }
                return b;
            };
            auto mean_uv = [&](const std::vector<uint8_t> &b, double &mu, double &mv) {
                const uint8_t *uvp = b.data() + static_cast<size_t>(gw) * gh;
                double su = 0.0, sv = 0.0;
                uint64_t n = 0;
                for (uint32_t y = 0; y < gh / 2u; ++y) {
                    for (uint32_t x = 0; x < gw; x += 2u) {
                        su += uvp[y * gw + x];
                        sv += uvp[y * gw + x + 1u];
                        ++n;
                    }
                }
                mu = su / static_cast<double>(n);
                mv = sv / static_cast<double>(n);
            };

            /* 1) Magenta cast (IMG_108/113: dU=0, dV=+20) -> neutralized to |dV| <= 6 */
            {
                auto buf = make_uniform_nv12(132u, 128u, 148u);
                Os4HalBridge::dijun_awb_guard_state st{};
                float du = 0.0f, dv = 0.0f;
                assert(Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, &du, &dv));
                double mu = 0.0, mv = 0.0;
                mean_uv(buf, mu, mv);
                assert(mv >= 126.0 && mv <= 135.0);
                assert(mu >= 125.0 && mu <= 131.0);
            }
            /* 2) Purple AR cast (dU=+13, dV=+13) -> neutralized */
            {
                auto buf = make_uniform_nv12(136u, 141u, 141u);
                Os4HalBridge::dijun_awb_guard_state st{};
                assert(Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, nullptr, nullptr));
                double mu = 0.0, mv = 0.0;
                mean_uv(buf, mu, mv);
                assert(mu >= 127.0 && mu <= 134.0 && mv >= 127.0 && mv <= 134.0);
            }
            /* 3) Warm orange live preview (ev07 Panel 2: dU=-24, dV=+22) -> neutralized */
            {
                auto buf = make_uniform_nv12(134u, 104u, 150u);
                Os4HalBridge::dijun_awb_guard_state st{};
                assert(Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, nullptr, nullptr));
                double mu = 0.0, mv = 0.0;
                mean_uv(buf, mu, mv);
                assert(mu >= 119.0 && mu <= 128.0 && mv >= 128.0 && mv <= 136.0);
            }
            /* 4) Cold cyan 4K video startup (VID_050 0..3s: dU=+17, dV=-18) -> neutralized */
            {
                auto buf = make_uniform_nv12(124u, 145u, 110u);
                Os4HalBridge::dijun_awb_guard_state st{};
                assert(Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, nullptr, nullptr));
                double mu = 0.0, mv = 0.0;
                mean_uv(buf, mu, mv);
                assert(mu >= 128.0 && mu <= 135.0 && mv >= 121.0 && mv <= 128.0);
            }
            /* 5) Healthy neutral frame (IMG_111: dU=-4, dV=+5) -> BIT-EXACT UNTOUCHED! */
            {
                auto buf = make_uniform_nv12(130u, 124u, 133u);
                auto orig = buf;
                Os4HalBridge::dijun_awb_guard_state st{};
                assert(!Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, nullptr, nullptr));
                assert(memcmp(buf.data(), orig.data(), gsz) == 0);
            }
            /* 6) Bipolar colorful scene (top blue sky + bottom red flower) -> BIT-EXACT UNTOUCHED! */
            {
                std::vector<uint8_t> buf(gsz, 130u);
                uint8_t *uvp = buf.data() + static_cast<size_t>(gw) * gh;
                for (uint32_t y = 0; y < gh / 2u; ++y) {
                    const uint8_t u = (y < gh / 4u) ? 163u : 118u;
                    const uint8_t v = (y < gh / 4u) ? 108u : 163u;
                    for (uint32_t x = 0; x < gw; x += 2u) {
                        uvp[y * gw + x] = u;
                        uvp[y * gw + x + 1u] = v;
                    }
                }
                auto orig = buf;
                Os4HalBridge::dijun_awb_guard_state st{};
                assert(!Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, nullptr, nullptr));
                assert(memcmp(buf.data(), orig.data(), gsz) == 0);
            }
            /* 7) Solid saturated red wall (dV=+48 > 42 ceiling) -> BIT-EXACT UNTOUCHED! */
            {
                auto buf = make_uniform_nv12(120u, 116u, 176u);
                auto orig = buf;
                Os4HalBridge::dijun_awb_guard_state st{};
                assert(!Os4HalBridge::ApplyOvx9100AwbCastGuardNv12(buf.data(), gw, gh, gw, &st, nullptr, nullptr));
                assert(memcmp(buf.data(), orig.data(), gsz) == 0);
            }

            /* 8) End-to-end live HAL: magenta ovx9100 preview -> neutralized + non-flash still
             *    CaptureStill(1280x960) reuses warm 640x480 stream with 0 teardown & bilinear upscale! */
            {
                fn_p1_plan(0u, 1 /* custom magenta UV */, 128u, 148u, 1);
                DijunCamClientSession cli;
                struct dijun_cam_acquire_resp acq{};
                assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
                assert(cli.ConfigureStreams(640u, 480u, 1280u, 960u, true) == 0);
                struct dijun_cam_settings st{};
                st.ae_mode = 1u;
                st.af_mode = 3u;
                st.awb_mode = 1u;
                st.fps_min = 15;
                st.fps_max = 30;
                st.jpeg_quality = 90u;
                st.operation_mode = OHOS::Camera::OHOS_OP_MODE_CAPTURE;
                st.capture_intent = 1u;
                assert(cli.UpdateSettings(st) == 0);

                const uint32_t w = 640u, h = 480u, sz = (w * h * 3u) / 2u;
                int mfd = static_cast<int>(syscall(SYS_memfd_create, "w42p1_awb_buf", MFD_CLOEXEC));
                int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
                assert(mfd >= 0 && efd >= 0 && ftruncate(mfd, sz) == 0);
                uint8_t *px = static_cast<uint8_t *>(mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
                assert(px != MAP_FAILED);

                for (uint32_t f = 1u; f <= 5u; ++f) {
                    uint64_t one = 1ULL;
                    (void)write(efd, &one, sizeof(one));
                    int out_fd = -1, out_fence = -1;
                    struct dijun_cam_frame_meta meta{};
                    assert(cli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                    if (out_fence >= 0) close(out_fence);
                    if (out_fd >= 0) close(out_fd);
                    assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
                }
                /* Verify magenta V=148 was pulled cleanly into neutral [128..136] and CC gains read back! */
                const uint8_t *uv = px + static_cast<size_t>(w) * h;
                assert(uv[1] >= 127u && uv[1] <= 136u);
                float ccg[4]{};
                uint8_t ccg_ok = 0u;
                uint64_t gframes = 0ULL;
                srv->core.hal_bridge().GetLatestAwbDiag(ccg, &ccg_ok, &gframes);
                assert(ccg_ok == 1u && ccg[0] > 1.5f && ccg[3] > 1.2f && gframes >= 1ULL);

                uint32_t cfg_before = 0u, fl_before = 0u;
                fn_p1_checks(nullptr, nullptr, nullptr, nullptr, nullptr, &cfg_before, &fl_before, nullptr);
                int jfd = -1;
                struct dijun_cam_still_resp sresp{};
                assert(cli.CaptureStill(77u, 1280u, 960u, 90u, false, nullptr, &jfd, &sresp) == 0);
                if (jfd >= 0) close(jfd);
                assert(sresp.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
                assert(sresp.jpeg_bytes > 1000u);
                uint32_t cfg_after = 0u, fl_after = 0u;
                fn_p1_checks(nullptr, nullptr, nullptr, nullptr, nullptr, &cfg_after, &fl_after, nullptr);
                assert(cfg_after == cfg_before); /* 0 stream teardown on still capture! */
                assert(fl_after == fl_before);

                /* Verify manual Pro Kelvin WB bypasses AWB cast guard (bit-exact V=148 when live LUT off)
                 * AND verify MOD05 Style 0 live preview LUT parity when live LUT is enabled (default). */
                st.awb_mode = 0u;
                st.manual_wb_kelvin = 4500;
                st.pro_manual_flags = DIJUN_PRO_FLAG_MANUAL_WB;
                assert(cli.UpdateSettings(st) == 0);
                {
                    setenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW", "0", 1);
                    uint64_t one = 1ULL;
                    (void)write(efd, &one, sizeof(one));
                    int out_fd = -1, out_fence = -1;
                    struct dijun_cam_frame_meta meta{};
                    assert(cli.QueueFrameZeroCopy(6u, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                    if (out_fence >= 0) close(out_fence);
                    if (out_fd >= 0) close(out_fd);
                    assert(meta.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
                    assert(uv[0] == 128u && uv[1] == 148u); /* Untouched under manual Kelvin! */
                    unsetenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");
                }
                {
                    uint64_t one = 1ULL;
                    (void)write(efd, &one, sizeof(one));
                    int out_fd = -1, out_fence = -1;
                    struct dijun_cam_frame_meta meta{};
                    assert(cli.QueueFrameZeroCopy(7u, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                    if (out_fence >= 0) close(out_fence);
                    if (out_fd >= 0) close(out_fd);
                    assert(meta.applied_hald8_color_style == 0u); /* MOD05 Bug-LUT-2: Style 0 active on preview */
                    bool matched_magenta_lut = false;
                    for (uint32_t k = 0u; k < 60u; ++k) {
                        uint8_t tile[6] = {
                            static_cast<uint8_t>(100u + k),
                            static_cast<uint8_t>(100u + k),
                            static_cast<uint8_t>(100u + ((k + 1u) % 60u)),
                            static_cast<uint8_t>(100u + ((k + 1u) % 60u)),
                            128u,
                            148u,
                        };
                        uint8_t ref_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
                        (void)srv->core.hald8_color_lut().ApplyToNv12(tile, 2u, 2u, 2u, 0u, false, &ref_style);
                        if (ref_style == 0u &&
                            tile[0] == px[0] && tile[2] == px[w] &&
                            tile[4] == uv[0] && tile[5] == uv[1]) {
                            matched_magenta_lut = true;
                            break;
                        }
                    }
                    assert(matched_magenta_lut);
                }

                munmap(px, sz);
                close(mfd);
                close(efd);
                assert(cli.ReleaseSession(0) == 0);
                fn_p1_plan(0u, 0, 128u, 128u, 1);
            }
            printf("[W42P1-T2] PASS: ovx9100 cast guard (magenta/purple/orange/cyan fixed, neutral/bipolar/manual untouched) + still reuse 0-teardown\n");
        }

        /* ==================================================================
         * W42P1-T3: Night -> QuickShot -> Capture -> Portrait -> Pro Zero-Teardown
         *           + Runtime ERROR_REQUEST(code=2) streak=4 Instant Self-Healing
         * ================================================================== */
        {
            fn_set_fault(0u, 0u, 1);
            fn_p1_plan(0u, 0, 128u, 128u, 1);
            DijunCamClientSession host_cli;
            DijunCameraHostImpl host(&host_cli);
            MockSurfaceState surf_state{};

            OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
            assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
            auto *dev_impl = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());

            const int32_t photo_modes[5] = {
                static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE),
                static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_NIGHT),
                static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO),
                static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PORTRAIT),
                static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_PHOTO),
            };
            uint32_t cfg_anchor = 0u;
            for (int mi = 0; mi < 5; ++mi) {
                if (mi > 0) {
                    assert(dev_impl->Reset() == 0);
                }
                OHOS::sptr<OHOS::HDI::HdiBase> op_base;
                assert(dev_impl->GetStreamOperator_V1_5(nullptr, op_base) == 0);
                auto *op_impl = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

                StreamInfoLite sinfo{};
                sinfo.streamId_ = 500 + mi;
                sinfo.width_ = 1280;
                sinfo.height_ = 960;
                sinfo.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
                sinfo.dataspace_ = 0x00230201;
                sinfo.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
                sinfo.tunneledMode_ = true;
                assert(op_impl->CreateStreams({sinfo}) == 0);
                assert(op_impl->AttachCustomStreamProducersForTest(
                    sinfo.streamId_, &surf_state, &g_mock_parcel_ops, nullptr, nullptr));
                std::vector<uint8_t> empty_meta;
                assert(op_impl->CommitStreams_V1_1(photo_modes[mi], empty_meta) == 0);

                pthread_mutex_lock(&surf_state.mu);
                const uint32_t before = surf_state.flushed_frames;
                pthread_mutex_unlock(&surf_state.mu);

                CaptureInfoLite cinfo{};
                cinfo.streamIds_ = {sinfo.streamId_};
                assert(op_impl->Capture(2000 + mi, cinfo, true) == 0);
                uint32_t delta = 0u;
                for (int w = 0; w < 200; ++w) {
                    pthread_mutex_lock(&surf_state.mu);
                    delta = surf_state.flushed_frames - before;
                    pthread_mutex_unlock(&surf_state.mu);
                    if (delta >= 2u) break;
                    usleep(5000);
                }
                assert(delta >= 2u);

                uint32_t int_m = 0u, cfg_c = 0u;
                int32_t tmpl = 0;
                fn_p1_checks(nullptr, nullptr, nullptr, nullptr, &int_m, &cfg_c, nullptr, &tmpl);
                assert(int_m == 1u);  /* NEVER ZSL(5)! */
                assert(tmpl == 1);    /* ALWAYS TEMPLATE_PREVIEW(1)! */
                if (mi == 0) {
                    cfg_anchor = cfg_c;
                } else {
                    assert(cfg_c == cfg_anchor); /* ZERO teardown across NIGHT/QUICK_SHOT/PORTRAIT/PRO! */
                }
                assert(op_impl->CancelCapture(2000 + mi) == 0);
                assert(op_impl->ReleaseStreams({sinfo.streamId_}) == 0);
            }
            assert(dev_impl->Close() == 0);
            dev_base = nullptr;

            /* Inject runtime ERROR_REQUEST(code=2) burst streak=4 on active stream -> instant recovery! */
            {
                DijunCamClientSession rcli;
                struct dijun_cam_acquire_resp acq{};
                assert(rcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
                assert(rcli.ConfigureStreams(640u, 480u, 1280u, 960u, true) == 0);
                const uint32_t w = 640u, h = 480u, sz = (w * h * 3u) / 2u;
                int mfd = static_cast<int>(syscall(SYS_memfd_create, "w42p1_err2_buf", MFD_CLOEXEC));
                int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
                assert(mfd >= 0 && efd >= 0 && ftruncate(mfd, sz) == 0);
                uint8_t *px = static_cast<uint8_t *>(mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
                assert(px != MAP_FAILED);

                for (uint32_t f = 1u; f <= 4u; ++f) {
                    uint64_t one = 1ULL;
                    (void)write(efd, &one, sizeof(one));
                    int out_fd = -1, out_fence = -1;
                    struct dijun_cam_frame_meta meta{};
                    assert(rcli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                    if (out_fence >= 0) close(out_fence);
                    if (out_fd >= 0) close(out_fd);
                    assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
                }
                const struct dijun_os4_hw_diag rec_before = srv->core.hal_bridge().hw_diag();
                /* Inject exact real-device runtime ERROR_REQUEST(code=2) burst streak=4! */
                fn_p1_plan(4u, 0, 128u, 128u, 1);
                for (uint32_t f = 5u; f <= 10u; ++f) {
                    uint64_t one = 1ULL;
                    (void)write(efd, &one, sizeof(one));
                    int out_fd = -1, out_fence = -1;
                    struct dijun_cam_frame_meta meta{};
                    assert(rcli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
                    if (out_fence >= 0) close(out_fence);
                    if (out_fd >= 0) close(out_fd);
                    assert(!IsFourColorVerticalStripeFrame(px, w, h));
                    if (f >= 8u) {
                        assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
                    }
                }
                const struct dijun_os4_hw_diag rec_after = srv->core.hal_bridge().hw_diag();
                assert(rec_after.hw_recover_attempts > rec_before.hw_recover_attempts);
                assert(rec_after.hw_recover_successes > rec_before.hw_recover_successes);
                assert(rec_after.colorbar_debug_frames == 0u);

                munmap(px, sz);
                close(mfd);
                close(efd);
                assert(rcli.ReleaseSession(0) == 0);
            }
            printf("[W42P1-T3] PASS: NIGHT/QUICK_SHOT/CAPTURE/PORTRAIT/PRO 0-teardown (tmpl=1,intent=1) + code=2 streak=4 auto-recovered\n");
        }

        /* ==================================================================
         * W42-T6: 30x Abnormal Client Disconnect (EPOLLHUP) Forces Flash 0 mA
         * ================================================================== */
        {
            for (int r = 0; r < 30; ++r) {
                int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
                assert(cfd >= 0);
                struct sockaddr_un addr{};
                addr.sun_family = AF_UNIX;
                snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", srv->sock_path.c_str());
                assert(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);

                struct dijun_cam_acquire_req areq{};
                areq.route = DIJUN_CAM_ROUTE_HMOS_A;
                areq.priority = 50u;
                areq.client_pid = getpid();
                areq.sensor_id = 0u;
                snprintf(areq.camera_id, sizeof(areq.camera_id), "device/0");

                struct dijun_sc_hdr40 hdr{};
                hdr.subsys = DIJUN_SC_SUBSYS_CAM;
                hdr.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
                hdr.flags = DIJUN_SC_FLAG_REQ;
                hdr.seq_id = static_cast<uint32_t>(100 + r);
                hdr.payload_len = sizeof(areq);
                assert(dijun_sc_send(cfd, &hdr, &areq, nullptr, 0) == 0);

                struct dijun_sc_hdr40 rhdr{};
                struct dijun_cam_acquire_resp aresp{};
                int rxfds[DIJUN_SC_MAX_FDS];
                assert(dijun_sc_recv(cfd, &rhdr, &aresp, sizeof(aresp), rxfds, nullptr) == 0);
                assert(rhdr.status == 0 && aresp.session_id != 0ULL);

                /* Simulate active flash LED (clamped <= 500 mA) then abruptly kill client socket! */
                WriteFileStr(flash_dir + "/xrisp_flash_power", "1\n");
                WriteFileStr(flash_dir + "/xrisp_flash_torch_curr", "320\n");
                WriteFileStr(flash_dir + "/xrisp_flash_torch_en", "1 1 2 1\n");
                close(cfd);

                for (int w = 0; w < 100; ++w) {
                    if (ReadFileTrim(flash_dir + "/xrisp_flash_torch_en") == "1 0 2 0" &&
                        ReadFileTrim(flash_dir + "/xrisp_flash_power") == "0") {
                        break;
                    }
                    usleep(2000);
                }
                assert(ReadFileTrim(flash_dir + "/xrisp_flash_torch_en") == "1 0 2 0");
                assert(ReadFileTrim(flash_dir + "/xrisp_flash_torch_curr") == "320");
                assert(ReadFileTrim(flash_dir + "/xrisp_flash_power") == "0");
            }
            printf("[W42-T6] PASS: 30x abnormal client disconnects forced flash to 0 mA\n");
        }

        __atomic_store_n(&srv->stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(srv_tid, nullptr);
        delete srv;
    }

    /* ======================================================================
     * W42-T4: SOCK_SEQPACKET Stale Late-Reply `seq_id` Desync Immunity Test
     * ====================================================================== */
    {
        const std::string seq_sock = sock_dir + "/seq_test.sock";
        unlink(seq_sock.c_str());
        int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(lfd >= 0);
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", seq_sock.c_str());
        assert(bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
        assert(listen(lfd, 2) == 0);

        pthread_t peer_tid{};
        auto peer_fn = +[](void *arg) -> void * {
            int listen_fd = *static_cast<int *>(arg);
            int sfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            assert(sfd >= 0);
            struct dijun_sc_hdr40 req_hdr{};
            uint8_t buf[512];
            int rxfds[DIJUN_SC_MAX_FDS];
            assert(dijun_sc_recv(sfd, &req_hdr, buf, sizeof(buf), rxfds, nullptr) == 0);
            dijun_close_fds(rxfds, req_hdr.fd_count);

            /* Inject 2 stale late replies with OLD seq_id + attached memfds BEFORE the matching seq_id! */
            for (uint32_t stale_seq : {999901u, 999902u}) {
                int stale_fd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
                assert(stale_fd >= 0);
                struct dijun_sc_hdr40 sh{};
                sh.subsys = DIJUN_SC_SUBSYS_CAM;
                sh.opcode = req_hdr.opcode;
                sh.flags = DIJUN_SC_FLAG_RESP;
                sh.seq_id = stale_seq;
                sh.fd_count = 1u;
                sh.status = -ETIMEDOUT;
                assert(dijun_sc_send(sfd, &sh, nullptr, &stale_fd, 0) == 0);
                close(stale_fd);
            }

            /* Now send the genuine matching reply with exact req_hdr.seq_id */
            struct dijun_cam_acquire_resp good{};
            good.session_id = 0x7742ULL;
            good.granted_route = DIJUN_CAM_ROUTE_HMOS_A;
            good.sensor_mask = 0x1Fu;
            good.isp_hw_version = 0x00010100u;
            struct dijun_sc_hdr40 gh{};
            gh.subsys = DIJUN_SC_SUBSYS_CAM;
            gh.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
            gh.flags = DIJUN_SC_FLAG_RESP;
            gh.seq_id = req_hdr.seq_id;
            gh.payload_len = sizeof(good);
            gh.status = 0;
            assert(dijun_sc_send(sfd, &gh, &good, nullptr, 0) == 0);
            close(sfd);
            return nullptr;
        };
        assert(pthread_create(&peer_tid, nullptr, peer_fn, &lfd) == 0);

        DijunCamClientSession scli;
        assert(scli.Connect(seq_sock.c_str()) == 0);
        struct dijun_cam_acquire_resp got{};
        assert(scli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &got) == 0);
        assert(got.session_id == 0x7742ULL);
        scli.Disconnect();

        pthread_join(peer_tid, nullptr);
        close(lfd);
        unlink(seq_sock.c_str());
        printf("[W42-T4] PASS: Stale late replies + attached fds drained cleanly with 0 seq_id desync\n");
    }

    const int fd_final = CountOpenFds();
    printf("[W42-FD] fd_baseline=%d fd_final=%d fd_delta=%d\n",
           fd_baseline, fd_final, fd_final - fd_baseline);
    assert(fd_final == fd_baseline);

    (void)rmdir(sock_dir.c_str());
    dlclose(mock_dl);
    printf("W42_CAMERA_HW_STREAM_ALL_PASS\n");
    return 0;
}
