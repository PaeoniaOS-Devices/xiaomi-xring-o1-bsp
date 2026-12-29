// SPDX-License-Identifier: Apache-2.0
/*
 * b000028 Track-2 Targeted Regression Suite (Normal + ASan/UBSan/LSan + TSan, fd_delta=0):
 *   D1: Exact b000027 torch deadlock repro:
 *       OpenCamera(S1) -> CommitStreams(-5 / -EIO) -> EnsureSessionActive(true) acquires S2
 *       -> owned_session_id_ atomically updates S1 -> S2 -> Close() releases S2 ->
 *       camera_active.state == "0\n", refcount == 0, Torch SetFlashlight(ON) returns 0 (NOT -16).
 *   D2: Close() / dtor fallback guarantee when owned_session_id_ is stale or cleared while
 *       cam_client_ holds an active session -> still releases active session, state == "0\n".
 *   D3: Concurrent Close() vs EnsureSessionActive(true) race stress under TSan ->
 *       zero leaked sessions, zero races, camera_active.state == "0\n".
 *   D4: OpenCameraInternal() supersede old active_dev_(S1) followed by failed AcquireSession ->
 *       old session cleanly released, camera_active.state == "0\n", Torch unblocked.
 *   D5: Abnormal client crash / abrupt socket disconnect:
 *       - 5a: HMOS_A owner abrupt close -> camera_active.state == "0\n"
 *       - 5b: A_SHARE client (face_auth_host crash) abrupt close -> camera_active.state == "0\n"
 *       - 5c: Dead owner_fd_ racing new client ACQUIRE in HandleAcquire -> stale owner reaped,
 *             new S2 granted & released cleanly -> camera_active.state == "0\n", refcount == 0.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "cam_hal_types.h"

#include "dijun_camera_daemon.cpp"

using OHOS::sptr;

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI;
using namespace OHOS::HDI::Camera;

int g_pass = 0;
int g_fail = 0;

#define DCHECK(cond, msg) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++cnt;
    }
    closedir(dp);
    return cnt;
}

std::string read_text_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return "";
    buf[n] = '\0';
    return std::string(buf);
}

bool wait_state_file_eq(const std::string &path, const char *want, int max_ms = 1000)
{
    for (int elapsed = 0; elapsed <= max_ms; elapsed += 10) {
        if (read_text_file(path) == want) return true;
        usleep(10000);
    }
    return read_text_file(path) == want;
}

bool wait_refcount_eq(DijunCamServerCore *srv, uint32_t want, int max_ms = 1000)
{
    for (int elapsed = 0; elapsed <= max_ms; elapsed += 10) {
        if (srv->camera_active_refcount() == want) return true;
        usleep(10000);
    }
    return srv->camera_active_refcount() == want;
}

/* ==================== Mock AIDL Backend Ops for DijunCamServerCore ==================== */

struct MockAidlState {
    std::atomic<int> configure_rc{-EIO};
    std::atomic<int> configure_calls{0};
    std::atomic<int> stop_calls{0};
};

int aidl_init(void *) { return 0; }
int aidl_init_standby(void *) { return 0; }
int aidl_ensure_ready(void *) { return 0; }
int aidl_release_idle_lease(void *) { return 0; }
void aidl_shutdown(void *) {}

uint32_t aidl_enum_sensors(void *, struct dijun_cam_sensor_desc *out, uint32_t max_descs)
{
    if (!out || max_descs == 0u) return 0u;
    memset(out, 0, sizeof(*out));
    out[0].sensor_id = 0u;
    out[0].facing = 0u;
    out[0].orientation = 90;
    out[0].active_width = 4096u;
    out[0].active_height = 3072u;
    out[0].preview_width = 1280u;
    out[0].preview_height = 960u;
    out[0].hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
    out[0].flash_available = 1u;
    out[0].online = 1u;
    snprintf(out[0].camera_id, sizeof(out[0].camera_id), "device/0");
    snprintf(out[0].sensor_name, sizeof(out[0].sensor_name), "ovx9100");
    return 1u;
}

void aidl_fill_hal_status(void *, struct dijun_os4_hal_status *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->backend = DIJUN_CAM_BACKEND_OS4_HW;
    out->hw_camera_count = 1u;
}

int aidl_configure_stream(
    void *ctx, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
    const struct dijun_cam_settings *)
{
    auto *st = static_cast<MockAidlState *>(ctx);
    st->configure_calls.fetch_add(1, std::memory_order_acq_rel);
    return st->configure_rc.load(std::memory_order_acquire);
}

int aidl_stop_stream(void *ctx)
{
    auto *st = static_cast<MockAidlState *>(ctx);
    st->stop_calls.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}

int aidl_route_zoom(void *, uint32_t z, uint32_t, uint32_t *out_sid, uint32_t *out_z)
{
    if (out_sid) *out_sid = 0u;
    if (out_z) *out_z = z;
    return 0;
}

int aidl_submit_frame(void *, int32_t, const struct dijun_isp_render_params *, int, const struct dijun_cam_settings *)
{
    return -EIO;
}

int aidl_capture_still(
    void *, uint32_t, const struct dijun_isp_render_params *, int, uint8_t *, size_t, uint32_t,
    const struct dijun_cam_settings *, uint32_t *, uint32_t *, uint8_t *, float[4], uint8_t *,
    struct dijun_flash_converge_stats *)
{
    return -EIO;
}

void aidl_get_latest_hw_meta(void *, struct dijun_hw_result_meta *out)
{
    if (out) memset(out, 0, sizeof(*out));
}

void aidl_fill_hw_diag(void *, struct dijun_os4_hw_diag *out)
{
    if (out) memset(out, 0, sizeof(*out));
}

int aidl_yield_route_b(void *, uint32_t, uint64_t *us)
{
    if (us) *us = 100ULL;
    return 0;
}

int aidl_reacquire_route_b(void *) { return 0; }

size_t aidl_format_summary(void *, char *buf, size_t cap)
{
    return static_cast<size_t>(snprintf(buf, cap, "mock_aidl=1"));
}

/* ==================== Torch Mock Reading REAL camera_active.state ==================== */

struct TorchState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int busy_flag = 0;
    std::string active_state_path;
    int on_calls = 0;
    int busy_rejects = 0;
    DijunTorchEvtCb cb = nullptr;
    void *cb_ctx = nullptr;
};

TorchState g_torch;

int mock_torch_set(int en, uint32_t)
{
    pthread_mutex_lock(&g_torch.mu);
    const bool busy_mem = (g_torch.busy_flag != 0);
    const std::string sp = g_torch.active_state_path;
    pthread_mutex_unlock(&g_torch.mu);

    /* Mirror real dijun_torch_bridge step=camera_active check: reject with -EBUSY (-16)
     * whenever camera_active.state reads "1" OR SetCameraBusy(1) is active! */
    if (en != 0) {
        const std::string content = read_text_file(sp);
        if (busy_mem || (!content.empty() && content[0] == '1')) {
            pthread_mutex_lock(&g_torch.mu);
            ++g_torch.busy_rejects;
            pthread_mutex_unlock(&g_torch.mu);
            return -EBUSY; /* -16 */
        }
        pthread_mutex_lock(&g_torch.mu);
        ++g_torch.on_calls;
        pthread_mutex_unlock(&g_torch.mu);
    }
    return 0;
}

int mock_torch_set_level(float level, uint32_t *out_ma)
{
    if (out_ma) *out_ma = (level > 0.0f) ? 59u : 0u;
    return mock_torch_set(level > 0.0f ? 1 : 0, (level > 0.0f) ? 59u : 0u);
}

int mock_torch_set_camera_busy(int busy)
{
    pthread_mutex_lock(&g_torch.mu);
    g_torch.busy_flag = busy ? 1 : 0;
    DijunTorchEvtCb cb = g_torch.cb;
    void *ctx = g_torch.cb_ctx;
    pthread_mutex_unlock(&g_torch.mu);
    if (cb) {
        cb(busy ? 2 : 0, busy ? "camera_active" : "camera_released", ctx);
    }
    return 0;
}

int mock_torch_set_cb(DijunTorchEvtCb cb, void *ctx)
{
    pthread_mutex_lock(&g_torch.mu);
    g_torch.cb = cb;
    g_torch.cb_ctx = ctx;
    pthread_mutex_unlock(&g_torch.mu);
    return 0;
}

struct ServerThreadArg {
    DijunCamServerCore *srv;
    const char *sock;
    volatile sig_atomic_t *stop;
};

void *server_thread_fn(void *arg)
{
    auto *a = static_cast<ServerThreadArg *>(arg);
    (void)a->srv->RunLoop(a->sock, true, a->stop);
    return nullptr;
}

struct RaceArg {
    DijunStreamOperatorImpl *op;
    std::atomic<bool> *go;
};

void *race_ensure_session_fn(void *arg)
{
    auto *ra = static_cast<RaceArg *>(arg);
    while (!ra->go->load(std::memory_order_acquire)) {
        sched_yield();
    }
    ra->op->EnsureSessionActive(true);
    return nullptr;
}

struct CloseRaceArg {
    sptr<HdiBase> dev_holder;
    std::atomic<bool> *go;
};

void *race_close_and_drop_dev_fn(void *arg)
{
    auto *ca = static_cast<CloseRaceArg *>(arg);
    while (!ca->go->load(std::memory_order_acquire)) {
        sched_yield();
    }
    auto *dev = static_cast<DijunCameraDeviceImpl *>(ca->dev_holder.GetRefPtr());
    if (dev) {
        (void)dev->Close();
    }
    ca->dev_holder = nullptr;
    return nullptr;
}

int open_raw_seqpacket_client(const std::string &sock_path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1u);
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int send_raw_acquire(int fd, uint32_t route, uint32_t prio, uint64_t *out_sid)
{
    struct dijun_cam_acquire_req req{};
    req.route = route;
    req.priority = prio;
    req.sensor_id = 0u;
    snprintf(req.camera_id, sizeof(req.camera_id), "device/0");

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = 1u;
    hdr.payload_len = sizeof(req);
    if (dijun_sc_send(fd, &hdr, &req, nullptr, 0) != 0) return -EIO;

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_acquire_resp resp{};
    int fds[DIJUN_SC_MAX_FDS];
    int rc = dijun_sc_recv(fd, &rhdr, &resp, sizeof(resp), fds, nullptr);
    if (rc != 0) return rc;
    dijun_close_fds(fds, rhdr.fd_count);
    if (rhdr.status != 0) return rhdr.status;
    if (out_sid) *out_sid = resp.session_id;
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    const std::string base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    char work_buf[160];
    snprintf(work_buf, sizeof(work_buf), "%s/t2dl_%ld", base.c_str(), (long)getpid());
    const std::string work_dir(work_buf);
    (void)mkdir(work_dir.c_str(), 0755);

    const std::string sock_path = work_dir + "/cam.v1";
    const std::string active_state = work_dir + "/camera_active.state";
    const std::string summary_file = work_dir + "/cam_host_summary.txt";
    const std::string diag_log = work_dir + "/cam_diag.log";
    const std::string torch_conf = work_dir + "/torch_state.conf";

    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", summary_file.c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_TORCH_STATE_CONF_PATH", torch_conf.c_str(), 1);
    setenv("DIJUN_TORCH_RELEASE_DEBOUNCE_MS", "0", 1);
    setenv("DIJUN_CAM_HANDOVER_WAIT_MS", "20", 1);

    {
        pthread_mutex_lock(&g_torch.mu);
        g_torch.active_state_path = active_state;
        g_torch.busy_flag = 0;
        g_torch.on_calls = 0;
        g_torch.busy_rejects = 0;
        pthread_mutex_unlock(&g_torch.mu);
    }
    DijunTorchDynApi::Instance().ConfigureTestHooks(
        mock_torch_set, mock_torch_set_level, mock_torch_set_camera_busy, mock_torch_set_cb);

    const int fd0 = count_open_fds();

    {
        MockAidlState mock_aidl;
        struct DijunCamAidlOps ops{};
        ops.init = aidl_init;
        ops.init_standby = aidl_init_standby;
        ops.ensure_ready = aidl_ensure_ready;
        ops.release_idle_lease = aidl_release_idle_lease;
        ops.shutdown = aidl_shutdown;
        ops.enum_sensors = aidl_enum_sensors;
        ops.fill_hal_status = aidl_fill_hal_status;
        ops.configure_stream = aidl_configure_stream;
        ops.stop_stream = aidl_stop_stream;
        ops.route_zoom = aidl_route_zoom;
        ops.submit_frame = aidl_submit_frame;
        ops.capture_still = aidl_capture_still;
        ops.get_latest_hw_meta = aidl_get_latest_hw_meta;
        ops.fill_hw_diag = aidl_fill_hw_diag;
        ops.yield_for_route_b = aidl_yield_route_b;
        ops.reacquire_after_route_b = aidl_reacquire_route_b;
        ops.format_summary = aidl_format_summary;

        DijunCamServerCore srv;
        DCHECK(srv.InitAidlBackend(&ops, &mock_aidl, work_dir.c_str(), true) == 0, "InitAidlBackend");

        volatile sig_atomic_t stop_srv = 0;
        ServerThreadArg sarg{&srv, sock_path.c_str(), &stop_srv};
        pthread_t srv_th{};
        DCHECK(pthread_create(&srv_th, nullptr, server_thread_fn, &sarg) == 0, "start server thread");

        DijunCamClientSession cli;
        bool connected = false;
        for (int i = 0; i < 100; ++i) {
            if (cli.Connect(sock_path.c_str()) == 0) {
                connected = true;
                break;
            }
            usleep(10000);
        }
        DCHECK(connected, "connect DijunCamClientSession to live DijunCamServerCore");

        /* ====================================================================
         * D1: Exact b000027 deadlock repro:
         *     OpenCamera(S1) -> CommitStreams(-5) -> EnsureSessionActive(S2) -> Close()
         *     Verify owned_session_id_ updated S1->S2, Close() drops S2,
         *     camera_active.state == "0\n", refcount == 0, Torch succeeds (0 != -16)!
         * ==================================================================== */
        {
            mock_aidl.configure_rc.store(-EIO, std::memory_order_release);
            DijunCameraHostImpl host(&cli);
            sptr<HdiBase> dev_base;
            DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0 && dev_base.GetRefPtr() != nullptr,
                   "D1 OpenCamera_V1_7 acquired S1");
            auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
            const uint64_t sid1 = dev->TestOwnedSessionId();
            DCHECK(sid1 != 0ULL && cli.session_id() == sid1, "D1 S1 stored in owned_session_id_");
            DCHECK(wait_state_file_eq(active_state, "1\n"), "D1 camera_active.state == 1 while open");
            DCHECK(srv.camera_active_refcount() == 1u, "D1 refcount == 1 while open");
            /* While camera is active, torch MUST be rejected with -EBUSY (-16) */
            DCHECK(host.SetFlashlight("device/0", true) != 0, "D1 torch blocked while camera active");

            sptr<HdiBase> op_base;
            DCHECK(dev->GetStreamOperator_V1_5(nullptr, op_base) == 0 && op_base.GetRefPtr() != nullptr,
                   "D1 GetStreamOperator_V1_5");
            auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());
            StreamInfoLite si{};
            si.streamId_ = 1;
            si.width_ = 1280;
            si.height_ = 960;
            si.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
            si.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            std::vector<StreamInfoLite> sinfos{si};
            DCHECK(op->CreateStreams(sinfos) == 0, "D1 CreateStreams");

            std::vector<uint8_t> mode_setting;
            const int32_t crc = op->CommitStreams(0, mode_setting);
            DCHECK(crc == -EIO, "D1 CommitStreams fails with -5 (-EIO) and runs reconnect retry");

            const uint64_t sid2 = cli.session_id();
            DCHECK(sid2 != 0ULL && sid2 != sid1, "D1 reconnect swapped session S1 -> S2");
            DCHECK(dev->TestOwnedSessionId() == sid2,
                   "D1 owned_session_id_ atomically updated from S1 to S2 (root cause fixed!)");
            DCHECK(srv.camera_active_refcount() == 1u, "D1 refcount stays strictly 1 (no double-acquire)");

            /* Close() MUST release S2 cleanly and reset camera_active.state -> "0\n"! */
            DCHECK(dev->Close() == 0, "D1 Close() releases S2");
            DCHECK(cli.session_id() == 0ULL, "D1 client session_id cleared to 0");
            DCHECK(dev->TestOwnedSessionId() == 0ULL, "D1 owned_session_id_ cleared to 0");
            DCHECK(wait_refcount_eq(&srv, 0u), "D1 server camera_active_refcount == 0");
            DCHECK(wait_state_file_eq(active_state, "0\n"), "D1 camera_active.state strictly 0 after Close");

            /* Control center torch click & slider MUST succeed (0, NOT -16)! */
            DCHECK(host.SetFlashlight("device/0", true) == 0, "D1 torch ON succeeds (NOT -16 EBUSY!)");
            DCHECK(host.SetFlashlight("device/0", false) == 0, "D1 torch OFF succeeds");
            DCHECK(host.SetFlashlight_V1_2(0.5f) == 0, "D1 torch V1_2 slider succeeds");
            DCHECK(host.SetFlashlight_V1_2(0.0f) == 0, "D1 torch V1_2 OFF succeeds");
        }

        /* ====================================================================
         * D2: Close() fallback guarantee when owned_session_id_ != cli.session_id()
         * ==================================================================== */
        {
            DijunCameraHostImpl host(&cli);
            sptr<HdiBase> dev_base;
            DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0, "D2 OpenCamera");
            auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
            const uint64_t sid_a = cli.session_id();
            /* Simulate out-of-band reconnect creating a newer session on cli without touching dev */
            cli.Disconnect();
            struct dijun_cam_acquire_resp resp{};
            DCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &resp) == 0 &&
                   resp.session_id != sid_a, "D2 out-of-band reconnect acquired new sid");
            DCHECK(wait_state_file_eq(active_state, "1\n"), "D2 state == 1 before Close");
            DCHECK(dev->Close() == 0, "D2 Close() fallback releases active session despite stale owned_sid");
            DCHECK(cli.session_id() == 0ULL, "D2 cli session cleared");
            DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                   "D2 camera_active.state == 0 after fallback Close");
            DCHECK(host.SetFlashlight("device/0", true) == 0 && host.SetFlashlight("device/0", false) == 0,
                   "D2 torch unblocked");
        }

        /* ====================================================================
         * D3: Concurrent Close() vs EnsureSessionActive(true) race under TSan
         * ==================================================================== */
        {
            for (int iter = 0; iter < 12; ++iter) {
                DijunCameraHostImpl host(&cli);
                sptr<HdiBase> dev_base;
                DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0, "D3 OpenCamera");
                auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
                sptr<HdiBase> op_base;
                DCHECK(dev->GetStreamOperator_V1_5(nullptr, op_base) == 0, "D3 GetStreamOperator");
                auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

                std::atomic<bool> go{false};
                RaceArg ra{op, &go};
                pthread_t rth{};
                DCHECK(pthread_create(&rth, nullptr, race_ensure_session_fn, &ra) == 0, "D3 spawn racer");
                go.store(true, std::memory_order_release);
                if (iter % 2 == 1) usleep(200);
                (void)dev->Close();
                pthread_join(rth, nullptr);

                /* Destructor / Close must leave zero leaked sessions on server! */
                dev_base = nullptr;
                op_base = nullptr;
                DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                       "D3 zero leaked camera_active state after concurrent Close vs EnsureSessionActive");
            }
        }

        /* ====================================================================
         * D4: OpenCameraInternal supersede old active_dev_(S1) + new AcquireSession fail
         * ==================================================================== */
        {
            DijunCameraHostImpl host(&cli);
            sptr<HdiBase> dev1;
            DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev1) == 0, "D4 OpenCamera S1");
            DCHECK(wait_state_file_eq(active_state, "1\n"), "D4 S1 active");

            /* Hold higher-prio Route B on a separate client so next OpenCamera returns -EBUSY */
            int blocker_fd = open_raw_seqpacket_client(sock_path);
            DCHECK(blocker_fd >= 0, "D4 open Route B blocker");
            uint64_t b_sid = 0ULL;
            DCHECK(send_raw_acquire(blocker_fd, DIJUN_CAM_ROUTE_ANCO_B, DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B, &b_sid) == 0,
                   "D4 Route B preempts S1");

            sptr<HdiBase> dev2;
            const int32_t orc = host.OpenCamera_V1_7("device/0", nullptr, dev2);
            DCHECK(orc == -EBUSY && dev2.GetRefPtr() == nullptr, "D4 OpenCamera rejected while Route B active");

            /* Release Route B via abrupt close -> neither old dev1 nor failed dev2 leaks active state! */
            close(blocker_fd);
            dev1 = nullptr;
            DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                   "D4 zero leaked state after supersede-then-fail");
            DCHECK(host.SetFlashlight("device/0", true) == 0 && host.SetFlashlight("device/0", false) == 0,
                   "D4 torch unblocked");
        }

        /* ====================================================================
         * D5: Abnormal client crash / abrupt socket close + dead owner_fd_ race
         * ==================================================================== */
        {
            /* 5a: HMOS_A owner abrupt crash */
            int c1 = open_raw_seqpacket_client(sock_path);
            DCHECK(c1 >= 0, "D5a connect HMOS_A raw client");
            uint64_t s1 = 0ULL;
            DCHECK(send_raw_acquire(c1, DIJUN_CAM_ROUTE_HMOS_A, DIJUN_CAM_PRIO_HMOS_A, &s1) == 0 && s1 != 0ULL,
                   "D5a acquire HMOS_A");
            DCHECK(wait_state_file_eq(active_state, "1\n") && srv.camera_active_refcount() == 1u,
                   "D5a state == 1 while alive");
            close(c1); /* simulate abrupt crash */
            DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                   "D5a HMOS_A crash resets camera_active.state == 0");

            /* 5b: A_SHARE client (face_auth_host crash) abrupt close */
            int cf = open_raw_seqpacket_client(sock_path);
            DCHECK(cf >= 0, "D5b connect A_SHARE (face_auth_host)");
            uint64_t sf = 0ULL;
            DCHECK(send_raw_acquire(cf, DIJUN_CAM_ROUTE_A_SHARE, DIJUN_CAM_PRIO_A_SHARE, &sf) == 0 && sf != 0ULL,
                   "D5b acquire A_SHARE");
            DCHECK(wait_state_file_eq(active_state, "1\n") && srv.camera_active_refcount() == 1u,
                   "D5b state == 1 while face_auth_host alive");
            close(cf); /* simulate face_auth_host crash */
            DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                   "D5b face_auth_host crash resets camera_active.state == 0");

            /* 5c: Dead owner_fd_ racing immediate new client ACQUIRE */
            int c_old = open_raw_seqpacket_client(sock_path);
            int c_new = open_raw_seqpacket_client(sock_path);
            DCHECK(c_old >= 0 && c_new >= 0, "D5c open old & new clients");
            uint64_t s_old = 0ULL, s_new = 0ULL;
            DCHECK(send_raw_acquire(c_old, DIJUN_CAM_ROUTE_HMOS_A, DIJUN_CAM_PRIO_HMOS_A, &s_old) == 0,
                   "D5c old client acquires");
            /* Close old owner fd and immediately send ACQUIRE from c_new without sleeping */
            close(c_old);
            DCHECK(send_raw_acquire(c_new, DIJUN_CAM_ROUTE_HMOS_A, DIJUN_CAM_PRIO_HMOS_A, &s_new) == 0 &&
                   s_new != 0ULL && s_new != s_old,
                   "D5c new client acquires cleanly after dead owner_fd_ reaped");
            DCHECK(srv.camera_active_refcount() == 1u && wait_state_file_eq(active_state, "1\n"),
                   "D5c refcount strictly 1 (zero leak from racing old owner)");
            close(c_new);
            DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                   "D5c final camera_active.state == 0 and refcount == 0");

            /* Final torch check */
            DijunCameraHostImpl host(&cli);
            DCHECK(host.SetFlashlight("device/0", true) == 0 && host.SetFlashlight("device/0", false) == 0,
                   "D5 final torch ON/OFF succeeds with zero -16 deadlock");
        }

        /* ====================================================================
         * D6 (P0-1): Heap UAF Regression — dev destroyed FIRST while op runs
         *            EnsureSessionActive(true) concurrently under ASan + TSan!
         * ==================================================================== */
        {
            for (int iter = 0; iter < 12; ++iter) {
                /* Standalone dev owned solely by local sptr so dev_base=nullptr destroys dev
                 * immediately while op_base stays alive and concurrently calls EnsureSessionActive! */
                struct dijun_cam_acquire_resp aresp{};
                DCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0 &&
                       aresp.session_id != 0ULL, "D6 acquire S1");
                sptr<HdiBase> dev_base(new DijunCameraDeviceImpl(&cli, 0u, nullptr, aresp.session_id));
                auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
                sptr<HdiBase> op_base;
                DCHECK(dev->GetStreamOperator_V1_5(nullptr, op_base) == 0 && op_base.GetRefPtr() != nullptr,
                       "D6 GetStreamOperator_V1_5");
                auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

                std::atomic<bool> go{false};
                RaceArg ra{op, &go};
                pthread_t rth{};
                DCHECK(pthread_create(&rth, nullptr, race_ensure_session_fn, &ra) == 0, "D6 spawn op racer");
                go.store(true, std::memory_order_release);
                if (iter % 3 == 1) usleep(150);
                /* Destroy dev WITHOUT calling Close() first -> ~DijunCameraDeviceImpl frees dev
                 * while rth is still inside op->EnsureSessionActive(true)! Zero UAF allowed! */
                dev_base = nullptr;
                pthread_join(rth, nullptr);
                op_base = nullptr;

                DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                       "D6 dev-dtor vs op::EnsureSessionActive: zero UAF and camera_active.state == 0");
            }
        }

        /* ====================================================================
         * D7 (P0-2): Cross-Camera Live Session Protection (NO mis-kill of S2!)
         *   7a: OpenCamera(S1) -> EntireCloseDevice() -> OpenCamera(S2) ->
         *       stale dev1->Close() & ~dev1() MUST NOT kill live S2!
         *   7b: OpenCamera(S1) -> dev1->Close() -> OpenCamera(S2) ->
         *       lingering ~dev1() MUST NOT kill live S2!
         *   7c: Concurrent dev1->Close()+~dev1() racing OpenCamera(S2) under TSan
         *       MUST NEVER kill S2!
         * ==================================================================== */
        {
            /* 7a: EntireCloseDevice() marks dev1 superseded -> S2 stays intact */
            {
                DijunCameraHostImpl host(&cli);
                sptr<HdiBase> dev1_base;
                DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev1_base) == 0, "D7a OpenCamera S1");
                auto *dev1 = static_cast<DijunCameraDeviceImpl *>(dev1_base.GetRefPtr());
                DCHECK(host.EntireCloseDevice() == 0, "D7a EntireCloseDevice");
                DCHECK(dev1->TestIsSuperseded(), "D7a EntireCloseDevice marked dev1 superseded");
                DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                       "D7a EntireCloseDevice released S1 cleanly");

                sptr<HdiBase> dev2_base;
                DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev2_base) == 0, "D7a OpenCamera S2");
                auto *dev2 = static_cast<DijunCameraDeviceImpl *>(dev2_base.GetRefPtr());
                const uint64_t sid2 = dev2->TestOwnedSessionId();
                DCHECK(sid2 != 0ULL && cli.session_id() == sid2, "D7a S2 live");

                /* Stale dev1 Close() and dtor MUST NOT kill S2 or clear camera_busy! */
                DCHECK(dev1->Close() == 0, "D7a stale dev1->Close()");
                dev1_base = nullptr;
                DCHECK(cli.session_id() == sid2, "D7a S2 survived stale dev1 Close+dtor");
                DCHECK(srv.camera_active_refcount() == 1u && wait_state_file_eq(active_state, "1\n"),
                       "D7a camera_active.state remains 1 while S2 live");
                DCHECK(host.SetFlashlight("device/0", true) != 0, "D7a torch still blocked while S2 live");

                DCHECK(dev2->Close() == 0, "D7a dev2->Close()");
                dev2_base = nullptr;
                DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                       "D7a final state == 0 after dev2 Close");
            }

            /* 7b: dev1 closed early -> OpenCamera(S2) -> lingering ~dev1() MUST NOT kill S2 */
            {
                DijunCameraHostImpl host(&cli);
                sptr<HdiBase> dev1_base;
                DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev1_base) == 0, "D7b OpenCamera S1");
                auto *dev1 = static_cast<DijunCameraDeviceImpl *>(dev1_base.GetRefPtr());
                DCHECK(dev1->Close() == 0, "D7b dev1->Close() early");

                sptr<HdiBase> dev2_base;
                DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev2_base) == 0, "D7b OpenCamera S2");
                auto *dev2 = static_cast<DijunCameraDeviceImpl *>(dev2_base.GetRefPtr());
                const uint64_t sid2 = dev2->TestOwnedSessionId();
                DCHECK(sid2 != 0ULL && cli.session_id() == sid2, "D7b S2 live");

                /* Lingering ~dev1() runs while S2 is live -> MUST NOT kill S2! */
                dev1_base = nullptr;
                DCHECK(cli.session_id() == sid2 && srv.camera_active_refcount() == 1u,
                       "D7b lingering ~dev1() did NOT kill live S2");
                DCHECK(dev2->Close() == 0, "D7b dev2->Close()");
                dev2_base = nullptr;
                DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                       "D7b final state == 0");
            }

            /* 7c: Concurrent dev1->Close()+dtor racing host.OpenCamera_V1_7(S2) under TSan */
            {
                DijunCameraHostImpl host(&cli);
                for (int iter = 0; iter < 12; ++iter) {
                    sptr<HdiBase> dev1_base;
                    DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev1_base) == 0, "D7c OpenCamera S1");

                    std::atomic<bool> go{false};
                    CloseRaceArg ca{dev1_base, &go};
                    dev1_base = nullptr;
                    pthread_t cth{};
                    DCHECK(pthread_create(&cth, nullptr, race_close_and_drop_dev_fn, &ca) == 0,
                           "D7c spawn close racer");
                    go.store(true, std::memory_order_release);
                    if (iter % 2 == 1) usleep(100);
                    sptr<HdiBase> dev2_base;
                    DCHECK(host.OpenCamera_V1_7("device/0", nullptr, dev2_base) == 0 &&
                           dev2_base.GetRefPtr() != nullptr, "D7c OpenCamera S2");
                    pthread_join(cth, nullptr);

                    auto *dev2 = static_cast<DijunCameraDeviceImpl *>(dev2_base.GetRefPtr());
                    const uint64_t sid2 = dev2->TestOwnedSessionId();
                    DCHECK(sid2 != 0ULL && cli.session_id() == sid2,
                           "D7c live S2 survived concurrent dev1 Close+dtor race");
                    DCHECK(srv.camera_active_refcount() == 1u && wait_state_file_eq(active_state, "1\n"),
                           "D7c camera_active_refcount == 1 while S2 live");
                    DCHECK(dev2->Close() == 0, "D7c dev2->Close()");
                    dev2_base = nullptr;
                    DCHECK(wait_refcount_eq(&srv, 0u) && wait_state_file_eq(active_state, "0\n"),
                           "D7c clean zero state after dev2 Close");
                }
                DCHECK(host.SetFlashlight("device/0", true) == 0 && host.SetFlashlight("device/0", false) == 0,
                       "D7c final torch ON/OFF succeeds");
            }
        }

        cli.Disconnect();
        __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
        pthread_join(srv_th, nullptr);
    }

    (void)unlink(sock_path.c_str());
    (void)unlink(active_state.c_str());
    (void)unlink(summary_file.c_str());
    (void)unlink(diag_log.c_str());
    (void)unlink(torch_conf.c_str());
    (void)rmdir(work_dir.c_str());

    const int fd1 = count_open_fds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    DCHECK(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_B000028_T2_CAMERA_TORCH_DEADLOCK pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
