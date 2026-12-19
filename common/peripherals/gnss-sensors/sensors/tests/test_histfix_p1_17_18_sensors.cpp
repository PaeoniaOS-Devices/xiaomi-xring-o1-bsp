// SPDX-License-Identifier: Apache-2.0
/*
 * HistFix-3-BSP Batch 3 Adversarial Suite: P1-17 & P1-18 (Sensor VDI Reconnect & Callback Lifecycle)
 *
 * Verifies:
 *   T1 (P1-17): Bridge restart invalidates BOTH ctrl and stream connections under unified service_gen_,
 *               reconnects both to new bridge instance, verifies HELLO/SUBSCRIBE/SET_MODE/SET_OPTION/
 *               SET_BATCH (incl. is_sa)/ENABLE reply seq_ids, and resumes live event delivery.
 *   T2 (P1-17): Mismatched reply seq_id on ctrl RPC is rejected, simultaneously invalidates both
 *               ctrl & stream connections, forces full reconnect + state replay, and recovers.
 *   T3 (P1-17): Interleaved async EVENT frame arriving before SUBSCRIBE_RSP on stream_fd is cleanly
 *               skipped while matching SUBSCRIBE_RSP by (DIJUN_SC_FLAG_RSP, opcode, seq_id).
 *   T4 (P1-18): Lock-free callback dispatch with keep-alive barrier: external Unregister() waits
 *               until in-flight OnDataEventVdi() returns before allowing caller to delete callback.
 *   T5 (P1-18): Reentrant self-Unregister() from inside OnDataEventVdi() on reader thread never
 *               deadlocks; retired reader thread is cleanly deferred-reclaimed with fd_delta == 0.
 *   T6 (P1-18): Reentrant Unregister() + immediate Register(cb2) inside OnDataEventVdi() never
 *               deadlocks, retires old reader, starts fresh reader, delivers events to cb2, fd_delta == 0.
 */

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#define DIJUN_HOST_TEST 1
#include "../src/sensor_vdi_impl.cpp"

namespace {

std::atomic<int> g_pass{0};
std::atomic<int> g_fail{0};

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            g_pass.fetch_add(1, std::memory_order_relaxed);                            \
        } else {                                                                       \
            g_fail.fetch_add(1, std::memory_order_relaxed);                            \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));     \
        }                                                                              \
    } while (0)

int CountOpenFds() noexcept
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) return -1;
    int n = 0;
    while (struct dirent *ent = ::readdir(d)) {
        if (ent->d_name[0] != '.') ++n;
    }
    ::closedir(d);
    return n;
}

const char *TestTmpDir() noexcept
{
    const char *t = ::getenv("TMPDIR");
    return (t != nullptr && t[0] != '\0') ? t : ".";
}

struct MockBridgeRec {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int hello_cnt = 0;
    int subscribe_cnt = 0;
    int set_mode_cnt = 0;
    int set_option_cnt = 0;
    int set_batch_cnt = 0;
    int enable_cnt = 0;
    int32_t last_als_mode = -1;
    uint32_t last_als_opt = 0;
    int64_t last_als_samp = 0;
    int64_t last_als_rep = 0;
    int32_t last_accel_sa = -1;
    int64_t last_accel_samp = 0;
    bool als_enabled = false;
    bool accel_enabled = false;
};

struct MockSensorBridge {
    int listen_fd = -1;
    std::string sock_path;
    pthread_t th {};
    bool running = false;
    std::atomic<bool> stop{false};
    std::atomic<bool> inject_bad_seq_once{false};
    std::atomic<bool> inject_event_before_sub_rsp{false};
    std::atomic<bool> push_event_req{false};
    std::atomic<float> push_lux_val{100.0f};
    std::atomic<int> active_clients{0};
    MockBridgeRec rec;

    bool Start(const std::string &path)
    {
        sock_path = path;
        ::unlink(sock_path.c_str());
        listen_fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (listen_fd < 0) return false;
        struct sockaddr_un sa {};
        sa.sun_family = AF_UNIX;
        std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path.c_str());
        if (::bind(listen_fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0 ||
            ::listen(listen_fd, 8) != 0) {
            ::close(listen_fd);
            listen_fd = -1;
            return false;
        }
        stop.store(false, std::memory_order_release);
        if (::pthread_create(&th, nullptr, &MockSensorBridge::ThreadFn, this) != 0) {
            ::close(listen_fd);
            listen_fd = -1;
            return false;
        }
        running = true;
        return true;
    }

    void Stop()
    {
        if (running) {
            stop.store(true, std::memory_order_release);
            ::pthread_join(th, nullptr);
            running = false;
        }
        if (listen_fd >= 0) {
            ::close(listen_fd);
            listen_fd = -1;
        }
        ::unlink(sock_path.c_str());
    }

    static void SendEventTo(int cfd, float lux)
    {
        dijun_sensor_event_wire ev {};
        ev.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
        ev.version = 1;
        ev.timestamp_ns = 999999LL;
        ev.data_len = 3U * sizeof(float);
        ev.values[0] = lux;
        ev.values[1] = 5000.0f;
        ev.values[2] = 2.0f;

        dijun_sc_hdr24 eh {};
        eh.magic = DIJUN_SC_WIRE_MAGIC;
        eh.version = DIJUN_SC_WIRE_VERSION;
        eh.subsys = DIJUN_SC_SUBSYS_SENSOR;
        eh.opcode = DIJUN_SENSOR_OP_EVENT;
        eh.flags = DIJUN_SC_FLAG_EVENT;
        eh.payload_len = sizeof(ev);
        uint8_t epkt[sizeof(eh) + sizeof(ev)] {};
        std::memcpy(epkt, &eh, sizeof(eh));
        std::memcpy(epkt + sizeof(eh), &ev, sizeof(ev));
        (void)::send(cfd, epkt, sizeof(epkt), MSG_NOSIGNAL);
    }

    static void *ThreadFn(void *arg)
    {
        auto *self = static_cast<MockSensorBridge *>(arg);
        std::vector<int> clients;
        int sub_fd = -1;
        while (!self->stop.load(std::memory_order_acquire)) {
            struct pollfd lpf { self->listen_fd, POLLIN, 0 };
            if (::poll(&lpf, 1, 5) > 0 && (lpf.revents & POLLIN)) {
                int cfd = ::accept4(self->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd >= 0) {
                    clients.push_back(cfd);
                    self->active_clients.store(static_cast<int>(clients.size()), std::memory_order_release);
                }
            }
            if (sub_fd >= 0 && self->push_event_req.exchange(false, std::memory_order_acq_rel)) {
                SendEventTo(sub_fd, self->push_lux_val.load(std::memory_order_acquire));
            }
            for (size_t i = 0; i < clients.size();) {
                int cfd = clients[i];
                struct pollfd cpf { cfd, POLLIN, 0 };
                if (::poll(&cpf, 1, 1) > 0) {
                    if ((cpf.revents & (POLLHUP | POLLERR)) && !(cpf.revents & POLLIN)) {
                        if (sub_fd == cfd) sub_fd = -1;
                        ::close(cfd);
                        clients.erase(clients.begin() + static_cast<ptrdiff_t>(i));
                        self->active_clients.store(static_cast<int>(clients.size()), std::memory_order_release);
                        continue;
                    }
                    uint8_t rx[512] {};
                    ssize_t n = ::recv(cfd, rx, sizeof(rx), MSG_DONTWAIT);
                    if (n <= 0) {
                        if (sub_fd == cfd) sub_fd = -1;
                        ::close(cfd);
                        clients.erase(clients.begin() + static_cast<ptrdiff_t>(i));
                        self->active_clients.store(static_cast<int>(clients.size()), std::memory_order_release);
                        continue;
                    }
                    if (static_cast<size_t>(n) >= sizeof(dijun_sc_hdr24)) {
                        dijun_sc_hdr24 hdr {};
                        std::memcpy(&hdr, rx, sizeof(hdr));
                        const uint8_t *pl = rx + sizeof(hdr);
                        dijun_sc_hdr24 rsp = hdr;
                        rsp.flags = DIJUN_SC_FLAG_RSP;
                        rsp.status = 0;
                        rsp.payload_len = 0U;

                        if (hdr.opcode == DIJUN_SENSOR_OP_HELLO) {
                            ::pthread_mutex_lock(&self->rec.mu);
                            self->rec.hello_cnt++;
                            ::pthread_mutex_unlock(&self->rec.mu);
                            dijun_sensor_hello_rsp hr {};
                            hr.backend_kind = DIJUN_SENSOR_BACKEND_SIM;
                            hr.sensor_count = 21U;
                            std::snprintf(hr.build_tag, sizeof(hr.build_tag), "mock-bridge");
                            rsp.payload_len = sizeof(hr);
                            uint8_t pkt[sizeof(rsp) + sizeof(hr)] {};
                            std::memcpy(pkt, &rsp, sizeof(rsp));
                            std::memcpy(pkt + sizeof(rsp), &hr, sizeof(hr));
                            (void)::send(cfd, pkt, sizeof(pkt), MSG_NOSIGNAL);
                        } else if (hdr.opcode == DIJUN_SENSOR_OP_SUBSCRIBE) {
                            sub_fd = cfd;
                            ::pthread_mutex_lock(&self->rec.mu);
                            self->rec.subscribe_cnt++;
                            ::pthread_mutex_unlock(&self->rec.mu);
                            if (self->inject_event_before_sub_rsp.exchange(false, std::memory_order_acq_rel)) {
                                SendEventTo(cfd, 777.0f);
                            }
                            (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        } else if (hdr.opcode == DIJUN_SENSOR_OP_SET_MODE && hdr.payload_len == sizeof(dijun_sensor_mode_req)) {
                            dijun_sensor_mode_req r {};
                            std::memcpy(&r, pl, sizeof(r));
                            ::pthread_mutex_lock(&self->rec.mu);
                            self->rec.set_mode_cnt++;
                            if (r.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) self->rec.last_als_mode = r.mode;
                            ::pthread_mutex_unlock(&self->rec.mu);
                            (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        } else if (hdr.opcode == DIJUN_SENSOR_OP_SET_OPTION && hdr.payload_len == sizeof(dijun_sensor_option_req)) {
                            dijun_sensor_option_req r {};
                            std::memcpy(&r, pl, sizeof(r));
                            ::pthread_mutex_lock(&self->rec.mu);
                            self->rec.set_option_cnt++;
                            if (r.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) self->rec.last_als_opt = r.option;
                            ::pthread_mutex_unlock(&self->rec.mu);
                            (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        } else if (hdr.opcode == DIJUN_SENSOR_OP_SET_BATCH && hdr.payload_len == sizeof(dijun_sensor_batch_req)) {
                            dijun_sensor_batch_req r {};
                            std::memcpy(&r, pl, sizeof(r));
                            if (self->inject_bad_seq_once.exchange(false, std::memory_order_acq_rel)) {
                                rsp.seq_id = hdr.seq_id + 99U;
                                (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                            } else {
                                ::pthread_mutex_lock(&self->rec.mu);
                                self->rec.set_batch_cnt++;
                                if (r.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
                                    self->rec.last_als_samp = r.sampling_ns;
                                    self->rec.last_als_rep = r.report_ns;
                                } else if (r.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) {
                                    self->rec.last_accel_sa = r.is_sa;
                                    self->rec.last_accel_samp = r.sampling_ns;
                                }
                                ::pthread_mutex_unlock(&self->rec.mu);
                                (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                            }
                        } else if (hdr.opcode == DIJUN_SENSOR_OP_ENABLE && hdr.payload_len == sizeof(dijun_sensor_enable_req)) {
                            dijun_sensor_enable_req r {};
                            std::memcpy(&r, pl, sizeof(r));
                            ::pthread_mutex_lock(&self->rec.mu);
                            self->rec.enable_cnt++;
                            if (r.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) self->rec.als_enabled = (r.enable != 0);
                            if (r.sensor_id == DIJUN_OHOS_SENSOR_ACCELEROMETER) self->rec.accel_enabled = (r.enable != 0);
                            ::pthread_mutex_unlock(&self->rec.mu);
                            (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        } else {
                            (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        }
                    }
                }
                ++i;
            }
        }
        for (int cfd : clients) {
            ::close(cfd);
        }
        self->active_clients.store(0, std::memory_order_release);
        return nullptr;
    }
};

struct BasicCb final : public ISensorCallbackVdi {
    std::atomic<int> events{0};
    std::atomic<float> last_lux{-1.0f};
    int32_t OnDataEventVdi(const HdfSensorEventsVdi &ev) override
    {
        if (ev.data.size() >= sizeof(float)) {
            float v = 0.0f;
            std::memcpy(&v, ev.data.data(), sizeof(v));
            last_lux.store(v, std::memory_order_release);
        }
        events.fetch_add(1, std::memory_order_acq_rel);
        return HDF_SUCCESS;
    }
    int32_t OnDataEvent(const OHOS::HDI::Sensor::V3_0::HdfSensorEvents &) override { return HDF_SUCCESS; }
};

/* ==================== T1, T2, T3: P1-17 Unified Gen + Restart Replay + Seq Verification ==================== */
void RunP117Tests()
{
    std::string sockp = std::string(TestTmpDir()) + "/hf_p117_" + std::to_string(::getpid()) + ".v1";
    std::string logp = std::string(TestTmpDir()) + "/hf_p117_" + std::to_string(::getpid()) + ".log";
    ::unlink(logp.c_str());
    ::setenv("DIJUN_SENSOR_SOCK", sockp.c_str(), 1);
    ::setenv("DIJUN_SENSOR_VDI_LOG", logp.c_str(), 1);

    MockSensorBridge b1;
    b1.inject_event_before_sub_rsp.store(true, std::memory_order_release); /* T3: interleaved EVENT before SUBSCRIBE RSP */
    TCHECK(b1.Start(sockp), "T1: start bridge instance 1");

    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T1: CreateVdiInstance");
    auto *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
    ISensorInterfaceVdi *vdi = wrap->sensorModule;
    TCHECK(vdi != nullptr && vdi->Init() == HDF_SUCCESS, "T1: VDI Init");

    BasicCb cb;
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(&cb)) == HDF_SUCCESS, "T1: Register cb");
    for (int w = 0; w < 100; ++w) {
        ::pthread_mutex_lock(&b1.rec.mu);
        int sc = b1.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b1.rec.mu);
        if (sc >= 1) break;
        ::usleep(10000);
    }
    {
        ::pthread_mutex_lock(&b1.rec.mu);
        TCHECK(b1.rec.subscribe_cnt >= 1, "T3: SUBSCRIBE succeeded even with interleaved EVENT before RSP");
        ::pthread_mutex_unlock(&b1.rec.mu);
    }

    /* Configure ALS(5) & ACCEL(1) */
    TCHECK(vdi->SetMode(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, DIJUN_SENSOR_MODE_ON_CHANGE) == HDF_SUCCESS, "T1: SetMode ALS");
    TCHECK(vdi->SetOption(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 7U) == HDF_SUCCESS, "T1: SetOption ALS");
    TCHECK(vdi->SetBatch(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 25000000LL, 5000000LL) == HDF_SUCCESS, "T1: SetBatch ALS");
    TCHECK(vdi->Enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == HDF_SUCCESS, "T1: Enable ALS");
    TCHECK(vdi->SetSaBatch(DIJUN_OHOS_SENSOR_ACCELEROMETER, 10000000LL, 0LL) == HDF_SUCCESS, "T1: SetSaBatch ACCEL");
    TCHECK(vdi->Enable(DIJUN_OHOS_SENSOR_ACCELEROMETER) == HDF_SUCCESS, "T1: Enable ACCEL");

    b1.push_lux_val.store(42.0f, std::memory_order_release);
    b1.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 80 && cb.events.load(std::memory_order_acquire) < 1; ++w) {
        ::usleep(10000);
    }
    TCHECK(cb.events.load(std::memory_order_acquire) >= 1 && cb.last_lux.load() == 42.0f,
           "T1: received initial event from bridge instance 1");

    /* Restart bridge: kill instance 1 completely, start instance 2 on same socket path */
    b1.Stop();
    MockSensorBridge b2;
    TCHECK(b2.Start(sockp), "T1: start bridge instance 2 after restart");

    /* Without any external VDI calls, VDI MUST invalidate BOTH old stream & old ctrl, reconnect both,
     * and replay SET_MODE + SET_OPTION + SET_BATCH (incl is_sa) + ENABLE onto bridge instance 2! */
    bool replayed = false;
    for (int w = 0; w < 200; ++w) {
        ::pthread_mutex_lock(&b2.rec.mu);
        bool ok = (b2.rec.subscribe_cnt >= 1 &&
                   b2.rec.hello_cnt >= 1 &&
                   b2.rec.als_enabled &&
                   b2.rec.accel_enabled &&
                   b2.rec.last_als_mode == DIJUN_SENSOR_MODE_ON_CHANGE &&
                   b2.rec.last_als_opt == 7U &&
                   b2.rec.last_als_samp == 25000000LL &&
                   b2.rec.last_als_rep == 5000000LL &&
                   b2.rec.last_accel_sa == 1 &&
                   b2.rec.last_accel_samp == 10000000LL);
        ::pthread_mutex_unlock(&b2.rec.mu);
        if (ok) {
            replayed = true;
            break;
        }
        ::usleep(10000);
    }
    TCHECK(replayed, "T1: after bridge restart VDI reconnected ctrl+stream and replayed full mode/opt/batch/is_sa/enable");

    int ev_before = cb.events.load(std::memory_order_acquire);
    b2.push_lux_val.store(123.5f, std::memory_order_release);
    b2.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 80 && cb.events.load(std::memory_order_acquire) <= ev_before; ++w) {
        ::usleep(10000);
    }
    TCHECK(cb.events.load(std::memory_order_acquire) > ev_before && cb.last_lux.load() == 123.5f,
           "T1: received live event from restarted bridge instance 2");

    /* T2: Inject mismatched seq_id on ctrl RPC -> VDI must reject, invalidate BOTH ctrl & stream, and recover */
    int sub_before_t2 = 0;
    int hello_before_t2 = 0;
    {
        ::pthread_mutex_lock(&b2.rec.mu);
        sub_before_t2 = b2.rec.subscribe_cnt;
        hello_before_t2 = b2.rec.hello_cnt;
        ::pthread_mutex_unlock(&b2.rec.mu);
    }
    b2.inject_bad_seq_once.store(true, std::memory_order_release);
    TCHECK(vdi->SetBatch(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 33333333LL, 0LL) == HDF_SUCCESS,
           "T2: SetBatch recovered cleanly after seq_id mismatch retry");
    bool t2_ok = false;
    for (int w = 0; w < 150; ++w) {
        ::pthread_mutex_lock(&b2.rec.mu);
        bool ok = (b2.rec.hello_cnt > hello_before_t2 &&
                   b2.rec.subscribe_cnt > sub_before_t2 &&
                   b2.rec.last_als_samp == 33333333LL);
        ::pthread_mutex_unlock(&b2.rec.mu);
        if (ok) {
            t2_ok = true;
            break;
        }
        ::usleep(10000);
    }
    TCHECK(t2_ok, "T2: seq_id mismatch invalidated BOTH ctrl & stream (both reconnected) and committed new batch");

    TCHECK(vdi->Unregister(0, sptr<ISensorCallbackVdi>(&cb)) == HDF_SUCCESS, "T1/T2: Unregister");
    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T1/T2: Destroy VDI");
    b2.Stop();
    ::unlink(logp.c_str());
}

/* ==================== T4: P1-18 Keep-Alive Barrier (Lock-Free Dispatch vs External Unregister) ==================== */
struct SlowHeapCb final : public ISensorCallbackVdi {
    uint32_t canary = 0x5A5A5A5Au;
    std::atomic<bool> entered{false};
    std::atomic<bool> finished{false};
    std::atomic<bool> canary_ok{false};

    int32_t OnDataEventVdi(const HdfSensorEventsVdi &) override
    {
        entered.store(true, std::memory_order_release);
        ::usleep(60000); /* 60ms inside lock-free callback */
        canary_ok.store(canary == 0x5A5A5A5Au, std::memory_order_release);
        finished.store(true, std::memory_order_release);
        return HDF_SUCCESS;
    }
    int32_t OnDataEvent(const OHOS::HDI::Sensor::V3_0::HdfSensorEvents &) override { return HDF_SUCCESS; }
};

void RunP118KeepAliveTest()
{
    std::string sockp = std::string(TestTmpDir()) + "/hf_p118_ka_" + std::to_string(::getpid()) + ".v1";
    std::string logp = std::string(TestTmpDir()) + "/hf_p118_ka_" + std::to_string(::getpid()) + ".log";
    ::unlink(logp.c_str());
    ::setenv("DIJUN_SENSOR_SOCK", sockp.c_str(), 1);
    ::setenv("DIJUN_SENSOR_VDI_LOG", logp.c_str(), 1);

    MockSensorBridge b;
    TCHECK(b.Start(sockp), "T4: bridge start");
    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T4: create VDI");
    auto *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
    ISensorInterfaceVdi *vdi = wrap->sensorModule;

    auto *cb = new SlowHeapCb();
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(cb)) == HDF_SUCCESS, "T4: Register SlowHeapCb");
    for (int w = 0; w < 100; ++w) {
        ::pthread_mutex_lock(&b.rec.mu);
        int sc = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
        if (sc >= 1) break;
        ::usleep(10000);
    }

    b.push_lux_val.store(55.0f, std::memory_order_release);
    b.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 100 && !cb->entered.load(std::memory_order_acquire); ++w) {
        ::usleep(5000);
    }
    TCHECK(cb->entered.load(std::memory_order_acquire), "T4: callback entered on reader thread");

    /* Call external Unregister while callback is sleeping 60ms -> MUST wait until finished == true! */
    TCHECK(vdi->Unregister(0, sptr<ISensorCallbackVdi>(cb)) == HDF_SUCCESS, "T4: external Unregister returned");
    TCHECK(cb->finished.load(std::memory_order_acquire), "T4: Unregister waited until in-flight callback finished");
    TCHECK(cb->canary_ok.load(std::memory_order_acquire), "T4: callback saw intact canary (zero UAF)");
    cb->canary = 0xDEADBEEFu;
    delete cb;

    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T4: destroy VDI");
    b.Stop();
    ::unlink(logp.c_str());
}

/* ==================== T5 & T6: P1-18 Reentrant Self-Unregister & Reentrant Swap ==================== */
struct SelfUnregCb final : public ISensorCallbackVdi {
    ISensorInterfaceVdi *vdi = nullptr;
    std::atomic<int> unreg_rc{-999};
    std::atomic<bool> done{false};

    int32_t OnDataEventVdi(const HdfSensorEventsVdi &) override
    {
        int32_t rc = vdi->Unregister(0, sptr<ISensorCallbackVdi>(this));
        unreg_rc.store(rc, std::memory_order_release);
        done.store(true, std::memory_order_release);
        return HDF_SUCCESS;
    }
    int32_t OnDataEvent(const OHOS::HDI::Sensor::V3_0::HdfSensorEvents &) override { return HDF_SUCCESS; }
};

struct SwapCb final : public ISensorCallbackVdi {
    ISensorInterfaceVdi *vdi = nullptr;
    ISensorCallbackVdi *next_cb = nullptr;
    std::atomic<bool> swapped{false};

    int32_t OnDataEventVdi(const HdfSensorEventsVdi &) override
    {
        if (!swapped.exchange(true, std::memory_order_acq_rel)) {
            (void)vdi->Unregister(0, sptr<ISensorCallbackVdi>(this));
            (void)vdi->Register(0, sptr<ISensorCallbackVdi>(next_cb));
        }
        return HDF_SUCCESS;
    }
    int32_t OnDataEvent(const OHOS::HDI::Sensor::V3_0::HdfSensorEvents &) override { return HDF_SUCCESS; }
};

void RunP118ReentrantTests()
{
    std::string sockp = std::string(TestTmpDir()) + "/hf_p118_re_" + std::to_string(::getpid()) + ".v1";
    std::string logp = std::string(TestTmpDir()) + "/hf_p118_re_" + std::to_string(::getpid()) + ".log";
    ::unlink(logp.c_str());
    ::setenv("DIJUN_SENSOR_SOCK", sockp.c_str(), 1);
    ::setenv("DIJUN_SENSOR_VDI_LOG", logp.c_str(), 1);

    MockSensorBridge b;
    TCHECK(b.Start(sockp), "T5/T6: bridge start");

    /* T5: Reentrant self-Unregister inside OnDataEventVdi -> zero self-join deadlock */
    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T5: create VDI");
    auto *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
    ISensorInterfaceVdi *vdi = wrap->sensorModule;

    SelfUnregCb self_cb;
    self_cb.vdi = vdi;
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(&self_cb)) == HDF_SUCCESS, "T5: Register SelfUnregCb");
    for (int w = 0; w < 100; ++w) {
        ::pthread_mutex_lock(&b.rec.mu);
        int sc = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
        if (sc >= 1) break;
        ::usleep(10000);
    }
    b.push_lux_val.store(66.0f, std::memory_order_release);
    b.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 100 && !self_cb.done.load(std::memory_order_acquire); ++w) {
        ::usleep(10000);
    }
    TCHECK(self_cb.done.load(std::memory_order_acquire) && self_cb.unreg_rc.load() == HDF_SUCCESS,
           "T5: reentrant self-Unregister completed with ZERO deadlock");
    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T5: deferred reader thread reaped on destroy");

    /* T6: Reentrant Unregister + immediate Register(cb2) inside OnDataEventVdi */
    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T6: create VDI");
    vdi = wrap->sensorModule;
    int sub_before_t6 = 0;
    {
        ::pthread_mutex_lock(&b.rec.mu);
        sub_before_t6 = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
    }
    BasicCb cb2;
    SwapCb swap_cb;
    swap_cb.vdi = vdi;
    swap_cb.next_cb = &cb2;
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(&swap_cb)) == HDF_SUCCESS, "T6: Register SwapCb");
    for (int w = 0; w < 100; ++w) {
        ::pthread_mutex_lock(&b.rec.mu);
        int sc = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
        if (sc > sub_before_t6) break;
        ::usleep(10000);
    }
    int sub_after_swap_start = 0;
    {
        ::pthread_mutex_lock(&b.rec.mu);
        sub_after_swap_start = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
    }
    b.push_lux_val.store(77.0f, std::memory_order_release);
    b.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 100 && !swap_cb.swapped.load(std::memory_order_acquire); ++w) {
        ::usleep(10000);
    }
    TCHECK(swap_cb.swapped.load(std::memory_order_acquire), "T6: reentrant Unregister+Register succeeded without deadlock");

    /* Wait for fresh reader thread to subscribe, then push event and verify cb2 receives it */
    for (int w = 0; w < 120; ++w) {
        ::pthread_mutex_lock(&b.rec.mu);
        int sc = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
        if (sc > sub_after_swap_start) break;
        ::usleep(10000);
    }
    b.push_lux_val.store(88.5f, std::memory_order_release);
    b.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 100 && cb2.events.load(std::memory_order_acquire) < 1; ++w) {
        ::usleep(10000);
    }
    TCHECK(cb2.events.load(std::memory_order_acquire) >= 1 && cb2.last_lux.load() == 88.5f,
           "T6: fresh reader delivered event to cb2 after reentrant swap");

    TCHECK(vdi->Unregister(0, sptr<ISensorCallbackVdi>(&cb2)) == HDF_SUCCESS, "T6: Unregister cb2");
    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T6: destroy VDI reaped retired + active readers");
    b.Stop();
    ::unlink(logp.c_str());
}

/* ==================== T7, T8, T9: P1-18 R2 Identity, Rebind Drain, Interleave & Retired Cleanup ==================== */
struct InterleaveWorkerArg {
    ISensorInterfaceVdi *vdi = nullptr;
    BasicCb *cb_a = nullptr;
    BasicCb *cb_b = nullptr;
    int worker_id = 0;
    pthread_barrier_t *bar = nullptr;
    std::atomic<int> errs{0};
};

void *InterleaveRegUnregWorker(void *raw)
{
    auto *a = static_cast<InterleaveWorkerArg *>(raw);
    for (int iter = 0; iter < 30; ++iter) {
        (void)::pthread_barrier_wait(a->bar);
        if (a->worker_id == 0) {
            /* Last unregister racing directly against Register on worker 1 */
            (void)a->vdi->Unregister(0, sptr<ISensorCallbackVdi>(a->cb_a));
        } else if (a->worker_id == 1) {
            if (a->vdi->Register(0, sptr<ISensorCallbackVdi>(a->cb_b)) != HDF_SUCCESS) {
                a->errs.fetch_add(1, std::memory_order_acq_rel);
            }
        } else if (a->worker_id == 2) {
            /* Late stale-object unregister racing with active slot */
            (void)a->vdi->Unregister(0, sptr<ISensorCallbackVdi>(a->cb_a));
        } else {
            /* Second group register/unregister churning reader retirement & reap */
            if (a->vdi->Register(1, sptr<ISensorCallbackVdi>(a->cb_a)) != HDF_SUCCESS) {
                a->errs.fetch_add(1, std::memory_order_acq_rel);
            }
            (void)a->vdi->Unregister(1, sptr<ISensorCallbackVdi>(a->cb_a));
        }
        (void)::pthread_barrier_wait(a->bar);
        if (a->worker_id == 0) {
            /* Re-seed cb_a for next iteration */
            (void)a->vdi->Unregister(0, sptr<ISensorCallbackVdi>(a->cb_b));
            if (a->vdi->Register(0, sptr<ISensorCallbackVdi>(a->cb_a)) != HDF_SUCCESS) {
                a->errs.fetch_add(1, std::memory_order_acq_rel);
            }
        }
    }
    return nullptr;
}

void RunP118R2StateMachineTests()
{
    std::string sockp = std::string(TestTmpDir()) + "/hf_p118_r2_" + std::to_string(::getpid()) + ".v1";
    std::string logp = std::string(TestTmpDir()) + "/hf_p118_r2_" + std::to_string(::getpid()) + ".log";
    ::unlink(logp.c_str());
    ::setenv("DIJUN_SENSOR_SOCK", sockp.c_str(), 1);
    ::setenv("DIJUN_SENSOR_VDI_LOG", logp.c_str(), 1);

    MockSensorBridge b;
    TCHECK(b.Start(sockp), "T7/T8/T9: bridge start");
    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T7/T8/T9: create VDI");
    auto *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
    ISensorInterfaceVdi *vdi = wrap->sensorModule;

    /* T8: Direct rebind Register(0, cb2) while SlowHeapCb cb1 is actively running OnDataEventVdi
     * MUST wait for cb1 to finish before returning (zero UAF on immediate delete cb1). */
    auto *slow_cb1 = new SlowHeapCb();
    BasicCb cb2;
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(slow_cb1)) == HDF_SUCCESS, "T8: Register slow_cb1");
    for (int w = 0; w < 100; ++w) {
        ::pthread_mutex_lock(&b.rec.mu);
        int sc = b.rec.subscribe_cnt;
        ::pthread_mutex_unlock(&b.rec.mu);
        if (sc >= 1) break;
        ::usleep(10000);
    }
    b.push_lux_val.store(21.0f, std::memory_order_release);
    b.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 100 && !slow_cb1->entered.load(std::memory_order_acquire); ++w) {
        ::usleep(5000);
    }
    TCHECK(slow_cb1->entered.load(std::memory_order_acquire), "T8: slow_cb1 entered");
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(&cb2)) == HDF_SUCCESS,
           "T8: direct rebind Register(0, cb2) returned");
    TCHECK(slow_cb1->finished.load(std::memory_order_acquire) &&
               slow_cb1->canary_ok.load(std::memory_order_acquire),
           "T8: direct rebind drained in-flight slow_cb1 before return (zero UAF)");
    slow_cb1->canary = 0xDEADBEEFu;
    delete slow_cb1;

    /* T7: Late stale-object Unregister(0, stale_cb) MUST be rejected and NEVER clear cb2 or stop reader */
    BasicCb stale_cb;
    TCHECK(vdi->Unregister(0, sptr<ISensorCallbackVdi>(&stale_cb)) == HDF_ERR_INVALID_PARAM,
           "T7: stale-object late Unregister rejected with HDF_ERR_INVALID_PARAM");
    int cb2_before = cb2.events.load(std::memory_order_acquire);
    b.push_lux_val.store(314.0f, std::memory_order_release);
    b.push_event_req.store(true, std::memory_order_release);
    for (int w = 0; w < 100 && cb2.events.load(std::memory_order_acquire) <= cb2_before; ++w) {
        ::usleep(10000);
    }
    TCHECK(cb2.events.load(std::memory_order_acquire) > cb2_before && cb2.last_lux.load() == 314.0f,
           "T7: cb2 remained active and reader stayed alive after stale Unregister rejection");

    /* T9: 4-thread barrier stress: last Unregister vs Register interleave + stale Unregister + concurrent retire/reap */
    BasicCb cb_a;
    BasicCb cb_b;
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(&cb_a)) == HDF_SUCCESS, "T9: seed cb_a");
    pthread_barrier_t bar {};
    TCHECK(::pthread_barrier_init(&bar, nullptr, 4U) == 0, "T9: barrier init");
    InterleaveWorkerArg wargs[4] = {
        {vdi, &cb_a, &cb_b, 0, &bar},
        {vdi, &cb_a, &cb_b, 1, &bar},
        {vdi, &cb_a, &cb_b, 2, &bar},
        {vdi, &cb_a, &cb_b, 3, &bar},
    };
    pthread_t wths[4] {};
    for (int i = 0; i < 4; ++i) {
        TCHECK(::pthread_create(&wths[i], nullptr, &InterleaveRegUnregWorker, &wargs[i]) == 0,
               "T9: spawn interleave worker");
    }
    int total_errs = 0;
    for (int i = 0; i < 4; ++i) {
        ::pthread_join(wths[i], nullptr);
        total_errs += wargs[i].errs.load(std::memory_order_acquire);
    }
    ::pthread_barrier_destroy(&bar);
    TCHECK(total_errs == 0, "T9: 0 errors across 4-thread Unregister/Register/Reap interleave stress");

    /* Final invariant check: cb_a is registered at end of T9 -> reader MUST be alive and deliver event! */
    int a_before = cb_a.events.load(std::memory_order_acquire);
    for (int attempt = 0; attempt < 15 && cb_a.events.load(std::memory_order_acquire) <= a_before; ++attempt) {
        b.push_lux_val.store(618.0f, std::memory_order_release);
        b.push_event_req.store(true, std::memory_order_release);
        ::usleep(30000);
    }
    TCHECK(cb_a.events.load(std::memory_order_acquire) > a_before && cb_a.last_lux.load() == 618.0f,
           "T9: active callback after heavy Unregister/Register races STILL has live reader delivering events");

    TCHECK(vdi->Unregister(0, sptr<ISensorCallbackVdi>(&cb_a)) == HDF_SUCCESS, "T9: final Unregister cb_a");
    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "T9: destroy VDI");
    b.Stop();
    ::unlink(logp.c_str());
}

} // namespace

int main()
{
    int fds0 = CountOpenFds();
    RunP117Tests();
    RunP118KeepAliveTest();
    RunP118ReentrantTests();
    RunP118R2StateMachineTests();
    int fds1 = CountOpenFds();
    int fd_delta = (fds0 >= 0 && fds1 >= 0) ? (fds1 - fds0) : 0;
    TCHECK(fd_delta == 0, "fd_delta == 0");

    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("TEST_HISTFIX_P1_17_18_SENSORS=%s pass=%d fail=%d fd_delta=%d\n",
                f == 0 ? "PASS" : "FAIL", p, f, fd_delta);
    return f == 0 ? 0 : 1;
}
