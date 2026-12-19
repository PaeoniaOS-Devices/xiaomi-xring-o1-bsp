/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r1_sensor_reg.cpp - 3-mode (Normal / ASan+UBSan+LSan / TSan) regression tests for:
 *   1. dijun_sensor_bridge diag mirror (/data/vendor/dijun/sensor_bridge_diag.log) + O_NOFOLLOW + 128KiB cap
 *   2. dijun_sensor_bridge TryLoadXringSubHal() fast-fail when /dev/direct_channel is absent (0s vs 35s hang)
 *   3. dijun_sensor_vib_sync --require-subhal waits past SIM(1) until SUBHAL(2) + bounded non-blocking timeout
 *   4. fd_delta == 0 across all scenarios.
 */
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define DIJUN_SVSYNC_NO_MAIN 1

#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

#undef _GNU_SOURCE
extern "C" {
#include "../src/dijun_sensor_vib_sync.c"
}

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        ++g_fail; \
        return; \
    } \
    ++g_pass; \
} while (0)

static int count_open_fds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = ::readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        ++n;
    }
    ::closedir(d);
    return n - 1;
}

static std::string read_all_str(const std::string &path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return out;
}

static void test_diag_mirror_symlink_and_cap(const std::string &td)
{
    std::string prim = td + "/primary_diag.log";
    std::string mirr = td + "/mirror_diag.log";
    std::string secret = td + "/secret_outside.txt";
    ::unlink(prim.c_str());
    ::unlink(mirr.c_str());
    ::unlink(secret.c_str());

    {
        int sfd = ::open(secret.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        TCHECK(sfd >= 0, "create secret file");
        const char msg[] = "UNTOUCHED_SECRET\n";
        TCHECK(::write(sfd, msg, sizeof(msg) - 1U) == static_cast<ssize_t>(sizeof(msg) - 1U), "write secret");
        ::close(sfd);
    }

    /* 1. Symlink defense on mirror path: must NOT follow symlink or touch secret */
    TCHECK(::symlink(secret.c_str(), mirr.c_str()) == 0, "plant symlink at mirror path");
    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", prim.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG", mirr.c_str(), 1);
    RotateBridgeDiagLogIfCapped();
    BridgeDiagLog("hello_symlink_guard val=%d", 42);

    TCHECK(read_all_str(secret) == "UNTOUCHED_SECRET\n", "mirror O_NOFOLLOW kept symlink target untouched");
    TCHECK(read_all_str(prim).find("hello_symlink_guard val=42") != std::string::npos, "primary log recorded line");

    /* 2. Normal mirror write: both primary and mirror receive identical line */
    ::unlink(mirr.c_str());
    ::unlink(prim.c_str());
    RotateBridgeDiagLogIfCapped();
    BridgeDiagLog("mirror_sync_check token=%s", "OK_R1");
    std::string ptxt = read_all_str(prim);
    std::string mtxt = read_all_str(mirr);
    TCHECK(ptxt.find("mirror_sync_check token=OK_R1") != std::string::npos, "primary received mirror_sync_check");
    TCHECK(mtxt == ptxt, "mirror content byte-identical to primary");

    /* 3. 128 KiB cap enforcement + rotation resets both */
    {
        int pfd = ::open(prim.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        int mfd = ::open(mirr.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        TCHECK(pfd >= 0 && mfd >= 0, "open for cap fill");
        std::string filler(static_cast<size_t>(kMaxBridgeLogBytes), 'A');
        TCHECK(::write(pfd, filler.data(), filler.size()) == kMaxBridgeLogBytes, "fill primary 128KiB");
        TCHECK(::write(mfd, filler.data(), filler.size()) == kMaxBridgeLogBytes, "fill mirror 128KiB");
        ::close(pfd);
        ::close(mfd);
    }
    BridgeDiagLog("after_cap_must_be_dropped");
    TCHECK(read_all_str(prim).find("capped=1") != std::string::npos, "primary capped marker emitted");
    TCHECK(read_all_str(mirr).find("capped=1") != std::string::npos, "mirror capped marker emitted");
    TCHECK(read_all_str(mirr).find("after_cap_must_be_dropped") == std::string::npos, "capped line dropped");

    RotateBridgeDiagLogIfCapped();
    BridgeDiagLog("post_rotate_line");
    TCHECK(read_all_str(prim).find("post_rotate_line") != std::string::npos, "primary resumed after rotate");
    TCHECK(read_all_str(mirr).find("post_rotate_line") != std::string::npos, "mirror resumed after rotate");

    ::unsetenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG");
    ::unsetenv("DIJUN_SENSOR_BRIDGE_LOG");
}

static void test_direct_channel_missing_fast_fail(const std::string &td)
{
    std::string prim = td + "/dc_prim.log";
    std::string mirr = td + "/dc_mirr.log";
    std::string fake_ar = td + "/fake_app_router_hal";
    std::string missing_dc = td + "/missing_direct_channel";
    std::string sock_p = td + "/sensor_dc_test.v1";
    ::unlink(prim.c_str());
    ::unlink(mirr.c_str());
    ::unlink(fake_ar.c_str());
    ::unlink(missing_dc.c_str());
    ::unlink(sock_p.c_str());

    {
        int fd = ::open(fake_ar.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0660);
        TCHECK(fd >= 0, "create accessible fake app_router_hal");
        ::close(fd);
    }

    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", prim.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG", mirr.c_str(), 1);
    ::setenv("DIJUN_SENSOR_APP_ROUTER_DEV", fake_ar.c_str(), 1);
    ::setenv("DIJUN_SENSOR_DIRECT_CH_DEV", missing_dc.c_str(), 1);
    RotateBridgeDiagLogIfCapped();

    BridgeConfig cfg {};
    cfg.sock_path = sock_p.c_str();
    cfg.subhal_path = "/nonexistent/mock_subhal_never_loaded.so";
    cfg.requested_backend = 2; /* SUBHAL requested */
    cfg.quiet = true;

    uint64_t t0 = mono_ms_now();
    SensorBridgeServer srv(cfg);
    srv.InitCatalog();
    bool loaded = srv.TryLoadXringSubHal();
    uint64_t elapsed = mono_ms_now() - t0;
    TCHECK(!loaded, "TryLoadXringSubHal returned false when direct_channel missing");
    TCHECK(elapsed < 1000ULL, "TryLoadXringSubHal fast-failed (<1s) instead of 35s probe hang");

    std::string mlog = read_all_str(mirr);
    TCHECK(mlog.find("subhal skip: open(") != std::string::npos &&
           mlog.find("missing_direct_channel") != std::string::npos,
           "mirror diag log recorded missing direct_channel skip reason");

    /* Also test Bug 1C: when both /dev nodes exist, shub_app_router initstate=coming MUST skip 35s hang! */
    std::string fake_dc = td + "/fake_direct_channel";
    std::string fake_boot_st = td + "/shub_boot_initstate";
    std::string fake_router_st = td + "/shub_router_initstate";
    ::unlink(fake_dc.c_str());
    ::unlink(fake_boot_st.c_str());
    ::unlink(fake_router_st.c_str());
    {
        int f1 = ::open(fake_dc.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0660);
        int f2 = ::open(fake_boot_st.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        int f3 = ::open(fake_router_st.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        TCHECK(f1 >= 0 && f2 >= 0 && f3 >= 0, "create fake dc and shub initstate files");
        TCHECK(::write(f2, "live\n", 5) == 5, "write shub_boot live");
        TCHECK(::write(f3, "coming\n", 7) == 7, "write shub_app_router coming");
        ::close(f1); ::close(f2); ::close(f3);
    }
    ::setenv("DIJUN_SENSOR_DIRECT_CH_DEV", fake_dc.c_str(), 1);
    ::setenv("DIJUN_SENSOR_SHUB_BOOT_INITSTATE", fake_boot_st.c_str(), 1);
    ::setenv("DIJUN_SENSOR_SHUB_ROUTER_INITSTATE", fake_router_st.c_str(), 1);
    uint64_t t1 = mono_ms_now();
    bool loaded_coming = srv.TryLoadXringSubHal();
    uint64_t elapsed_coming = mono_ms_now() - t1;
    TCHECK(!loaded_coming && elapsed_coming < 1000ULL,
           "TryLoadXringSubHal fast-skipped when shub_app_router initstate=coming");
    TCHECK(read_all_str(mirr).find("subhal skip: shub module shub_app_router initstate=coming") != std::string::npos,
           "diag log recorded shub_app_router initstate=coming skip");

    ::unlink(fake_dc.c_str());
    ::unlink(fake_boot_st.c_str());
    ::unlink(fake_router_st.c_str());
    ::unlink(sock_p.c_str());
    ::unsetenv("DIJUN_SENSOR_SHUB_ROUTER_INITSTATE");
    ::unsetenv("DIJUN_SENSOR_SHUB_BOOT_INITSTATE");
    ::unsetenv("DIJUN_SENSOR_DIRECT_CH_DEV");
    ::unsetenv("DIJUN_SENSOR_APP_ROUTER_DEV");
    ::unsetenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG");
    ::unsetenv("DIJUN_SENSOR_BRIDGE_LOG");
}

struct MockHelloServer {
    std::string sock_path;
    std::atomic<uint32_t> backend_kind{DIJUN_SENSOR_BACKEND_SIM};
    std::atomic<bool> stop{false};
    int lfd{-1};
};

static void *mock_hello_server_thread(void *arg)
{
    auto *s = static_cast<MockHelloServer *>(arg);
    while (!s->stop.load(std::memory_order_acquire)) {
        struct pollfd pfd { s->lfd, POLLIN, 0 };
        int pr = ::poll(&pfd, 1, 20);
        if (pr <= 0 || (pfd.revents & POLLIN) == 0) continue;
        int cfd = ::accept4(s->lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        struct dijun_sc_hdr24 req {};
        ssize_t rn = ::recv(cfd, &req, sizeof(req), 0);
        if (rn == static_cast<ssize_t>(sizeof(req)) &&
            req.magic == DIJUN_SC_WIRE_MAGIC &&
            req.subsys == DIJUN_SC_SUBSYS_SENSOR &&
            req.opcode == DIJUN_SENSOR_OP_HELLO) {
            uint8_t tx[sizeof(struct dijun_sc_hdr24) + sizeof(struct dijun_sensor_hello_rsp)];
            std::memset(tx, 0, sizeof(tx));
            struct dijun_sc_hdr24 rsp {};
            rsp.magic = DIJUN_SC_WIRE_MAGIC;
            rsp.version = DIJUN_SC_WIRE_VERSION;
            rsp.subsys = DIJUN_SC_SUBSYS_SENSOR;
            rsp.opcode = DIJUN_SENSOR_OP_HELLO;
            rsp.flags = DIJUN_SC_FLAG_RSP;
            rsp.seq_id = req.seq_id;
            rsp.payload_len = sizeof(struct dijun_sensor_hello_rsp);
            rsp.status = 0;
            struct dijun_sensor_hello_rsp hrsp {};
            hrsp.backend_kind = s->backend_kind.load(std::memory_order_acquire);
            hrsp.sensor_count = DIJUN_SENSOR_CATALOG_COUNT;
            std::snprintf(hrsp.build_tag, sizeof(hrsp.build_tag), "mock-r1");
            std::memcpy(tx, &rsp, sizeof(rsp));
            std::memcpy(tx + sizeof(rsp), &hrsp, sizeof(hrsp));
            (void)::send(cfd, tx, sizeof(tx), MSG_NOSIGNAL);
        }
        ::close(cfd);
    }
    return nullptr;
}

static void *flip_to_subhal_thread(void *arg)
{
    auto *s = static_cast<MockHelloServer *>(arg);
    sleep_ms_bounded(140u);
    s->backend_kind.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    return nullptr;
}

static void test_vib_sync_require_subhal_barrier(const std::string &td)
{
    MockHelloServer ms;
    ms.sock_path = td + "/m.v1";
    ::unlink(ms.sock_path.c_str());

    ms.lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    TCHECK(ms.lfd >= 0, "create mock sensor.v1 socket");
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (ms.sock_path.size() >= sizeof(addr.sun_path)) {
        ::close(ms.lfd);
        TCHECK(false, "mock sensor.v1 path exceeds sun_path");
    }
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ms.sock_path.c_str());
    if (::bind(ms.lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(ms.lfd);
        TCHECK(false, "bind mock sensor.v1");
    }
    if (::listen(ms.lfd, 8) != 0) {
        ::close(ms.lfd);
        TCHECK(false, "listen mock sensor.v1");
    }

    pthread_t srv_th {}, flip_th {};
    TCHECK(::pthread_create(&srv_th, nullptr, mock_hello_server_thread, &ms) == 0, "spawn mock hello server");
    TCHECK(::pthread_create(&flip_th, nullptr, flip_to_subhal_thread, &ms) == 0, "spawn flip-to-subhal thread");

    /* Case 1: require_subhal=true waits past SIM(1) until SUBHAL(2) activates at ~140ms */
    std::string st1 = td + "/rebind_ok.status";
    ::unlink(st1.c_str());
    struct svsync_cfg cfg {};
    cfg.sock_path = ms.sock_path.c_str();
    cfg.status_file = st1.c_str();
    cfg.sensor_wait_ms = 2000u;
    cfg.poll_ms = 25u;
    cfg.settle_ms = 0u;
    cfg.skip_calib = true;
    cfg.skip_sensor = false;
    cfg.require_subhal = true;

    uint64_t t0 = mono_ms_now();
    int rc1 = dijun_sensor_vib_sync_run(&cfg);
    uint64_t dt1 = mono_ms_now() - t0;
    ::pthread_join(flip_th, nullptr);

    TCHECK(rc1 == 0, "svsync require_subhal happy rc == 0");
    TCHECK(dt1 >= 110ULL, "svsync waited past initial SIM phase until SUBHAL ready");
    std::string st1_txt = read_all_str(st1);
    TCHECK(st1_txt.find("status=OK") != std::string::npos &&
           st1_txt.find("backend=2") != std::string::npos,
           "rebind_ok.status recorded status=OK backend=2");

    /* Case 2: Stuck in SIM(1) forever -> bounded timeout, DEGRADED backend=1, still exits 0 (non-blocking) */
    ms.backend_kind.store(DIJUN_SENSOR_BACKEND_SIM, std::memory_order_release);
    std::string st2 = td + "/rebind_degraded.status";
    ::unlink(st2.c_str());
    cfg.status_file = st2.c_str();
    cfg.sensor_wait_ms = 120u;
    int rc2 = dijun_sensor_vib_sync_run(&cfg);
    TCHECK(rc2 == 0, "svsync timeout still exits 0 (non-blocking)");
    std::string st2_txt = read_all_str(st2);
    TCHECK(st2_txt.find("status=DEGRADED") != std::string::npos &&
           st2_txt.find("backend=1") != std::string::npos,
           "rebind_degraded.status recorded DEGRADED backend=1");

    ms.stop.store(true, std::memory_order_release);
    ::pthread_join(srv_th, nullptr);
    ::close(ms.lfd);
    ::unlink(ms.sock_path.c_str());
}

static void test_production_zero_fake_lux_fail_closed(const std::string &td)
{
    std::string prim = td + "/fake_lux_prim.log";
    std::string mirr = td + "/fake_lux_mirr.log";
    std::string sock_p = td + "/fake_lux_test.v1";
    ::unlink(prim.c_str());
    ::unlink(mirr.c_str());
    ::unlink(sock_p.c_str());

    ::setenv("DIJUN_SENSOR_BRIDGE_LOG", prim.c_str(), 1);
    ::setenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG", mirr.c_str(), 1);
    RotateBridgeDiagLogIfCapped();

    /* Production --backend=auto (requested_backend=0) while SubHAL not yet active (active_backend=SIM):
     * Enabling ALS(5), COLOR(14), PROX(12) MUST emit ZERO fake 18.0 lux / color / prox events! */
    int sp[2] = {-1, -1};
    TCHECK(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
           "create seqpacket socketpair for fail-closed fake-lux test");

    BridgeConfig cfg {};
    cfg.sock_path = sock_p.c_str();
    cfg.subhal_path = "/nonexistent/mock_subhal.so";
    cfg.requested_backend = 0; /* auto (production) */
    cfg.quiet = true;

    SensorBridgeServer srv(cfg);
    srv.InitCatalog();
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SIM, std::memory_order_release);
    decltype(srv.clients_)::value_type cc {};
    cc.fd = sp[0];
    cc.subscribed = true;
    cc.group_id = 0;
    srv.clients_.push_back(cc);

    auto send_enable = [&](int32_t sid, uint32_t seq, int32_t en) {
        struct dijun_sc_hdr24 hdr {};
        hdr.magic = DIJUN_SC_WIRE_MAGIC;
        hdr.version = DIJUN_SC_WIRE_VERSION;
        hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
        hdr.opcode = DIJUN_SENSOR_OP_ENABLE;
        hdr.seq_id = seq;
        hdr.payload_len = sizeof(struct dijun_sensor_enable_req);
        struct dijun_sensor_enable_req req {};
        req.sensor_id = sid;
        req.enable = en;
        srv.ProcessCommand(sp[0], hdr, reinterpret_cast<const uint8_t *>(&req), sizeof(req));
    };

    auto drain_frames = [&](int *out_rsp_cnt, int *out_ev_cnt, float *out_last_als_lux) {
        *out_rsp_cnt = 0;
        *out_ev_cnt = 0;
        uint8_t rx[sizeof(struct dijun_sc_hdr24) + sizeof(struct dijun_sensor_event_wire) + 64];
        for (;;) {
            ssize_t n = ::recv(sp[1], rx, sizeof(rx), MSG_DONTWAIT);
            if (n < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) break;
            struct dijun_sc_hdr24 rh {};
            std::memcpy(&rh, rx, sizeof(rh));
            if ((rh.flags & DIJUN_SC_FLAG_RSP) != 0) {
                (*out_rsp_cnt)++;
            } else if ((rh.flags & DIJUN_SC_FLAG_EVENT) != 0 &&
                       rh.payload_len == sizeof(struct dijun_sensor_event_wire)) {
                (*out_ev_cnt)++;
                struct dijun_sensor_event_wire ev {};
                std::memcpy(&ev, rx + sizeof(rh), sizeof(ev));
                if (ev.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT && out_last_als_lux != nullptr) {
                    *out_last_als_lux = ev.values[0];
                }
            }
        }
    };

    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 1u, 1);
    send_enable(DIJUN_OHOS_SENSOR_COLOR, 2u, 1);
    send_enable(DIJUN_OHOS_SENSOR_PROXIMITY, 3u, 1);
    int rsp_c = 0, ev_c = 0;
    float last_lux = -1.0f;
    drain_frames(&rsp_c, &ev_c, &last_lux);
    TCHECK(rsp_c == 3, "received 3 enable RPC responses");
    TCHECK(ev_c == 0, "production auto before SubHAL emitted ZERO fake ALS/COLOR/PROX events");

    /* Even after SubHAL transitions live, before ANY real hardware sample exists, still ZERO fake 18.0 lux! */
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SUBHAL, std::memory_order_release);
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 4u, 0);
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 5u, 1);
    drain_frames(&rsp_c, &ev_c, &last_lux);
    TCHECK(rsp_c == 2 && ev_c == 0, "SubHAL live without real HW sample still emits ZERO fake 18.0 lux");

    /* Bug 1B check: standalone COLOR(14) (ALS disabled, >500ms after color enable) MUST NOT emit fake 18.0 lux
     * via MaybeBuildCompanionColorLocked() and MUST NOT busy-spin SimHasActiveSynthWorkLocked()! */
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 10u, 0);
    drain_frames(&rsp_c, &ev_c, &last_lux);
    {
        std::lock_guard<std::mutex> lk(srv.mu_);
        int64_t now = NowNs(CLOCK_MONOTONIC);
        srv.als_aux_.color_enable_mono_ns = now - 2000000000LL;
        srv.als_aux_.has_emitted = false;
        srv.als_aux_.persistent_front_valid = false;
        struct dijun_sensor_event_wire cev {};
        bool built_fake = srv.MaybeBuildCompanionColorLocked(now, now, now, &cev);
        TCHECK(!built_fake, "standalone COLOR(14) suppressed fake 18.0 lux before real HW ALS");
        bool is_sim = false;
        TCHECK(!srv.SimHasActiveSynthWorkLocked(now, &is_sim),
               "SimHasActiveSynthWorkLocked stays idle (0Hz, zero spin) while COLOR awaits real front lux");
    }

    /* Once a REAL cached hardware ALS sample exists, re-enable emits that real lux immediately! */
    srv.als_aux_.persistent_front_valid = true;
    srv.als_aux_.persistent_front_lux = 245.5f;
    srv.als_aux_.persistent_front_mono_ns = NowNs(CLOCK_MONOTONIC);
    {
        std::lock_guard<std::mutex> lk(srv.mu_);
        int64_t now = NowNs(CLOCK_MONOTONIC);
        struct dijun_sensor_event_wire cev {};
        bool built_real = srv.MaybeBuildCompanionColorLocked(now, now, now, &cev);
        TCHECK(built_real && cev.values[1] > 240.0f && cev.values[1] < 250.0f,
               "standalone COLOR(14) emits real cached front lux=245.5 once available");
    }
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 6u, 0);
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 7u, 1);
    drain_frames(&rsp_c, &ev_c, &last_lux);
    TCHECK(rsp_c == 2 && ev_c >= 1 && last_lux > 240.0f && last_lux < 250.0f,
           "SubHAL live WITH real cached HW lux emits real cached lux=245.5");

    std::string mlog = read_all_str(mirr);
    TCHECK(mlog.find("als-enable-init-suppressed reason=subhal_not_ready") != std::string::npos,
           "diag log recorded als-enable-init-suppressed for subhal_not_ready");
    TCHECK(mlog.find("als-enable-init-suppressed reason=awaiting_first_hw_lux") != std::string::npos,
           "diag log recorded als-enable-init-suppressed for awaiting_first_hw_lux");
    TCHECK(mlog.find("lux=18.00") == std::string::npos,
           "diag log contains ZERO fake lux=18.00 in production auto mode");

    /* Explicit --backend=sim (requested_backend=1) still allows cold-start SIM event for host tests */
    srv.cfg_.requested_backend = 1;
    srv.active_backend_.store(DIJUN_SENSOR_BACKEND_SIM, std::memory_order_release);
    srv.als_aux_.persistent_front_valid = false;
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 8u, 0);
    send_enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 9u, 1);
    last_lux = -1.0f;
    drain_frames(&rsp_c, &ev_c, &last_lux);
    TCHECK(rsp_c == 2 && ev_c >= 1 && last_lux > 17.5f && last_lux < 18.5f,
           "explicit --backend=sim keeps cold-start SIM compatibility");

    srv.clients_.clear();
    ::close(sp[0]);
    ::close(sp[1]);
    ::unlink(sock_p.c_str());
    ::unsetenv("DIJUN_SENSOR_BRIDGE_MIRROR_LOG");
    ::unsetenv("DIJUN_SENSOR_BRIDGE_LOG");
}

int main()
{
    const char *base_tmp = ::getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmpl[512];
    std::snprintf(tmpl, sizeof(tmpl), "%s/t_r1_XXXXXX", base_tmp);
    char *td = ::mkdtemp(tmpl);
    assert(td != nullptr);
    std::string tdir(td);

    int fd_before = count_open_fds();
    test_diag_mirror_symlink_and_cap(tdir);
    test_direct_channel_missing_fast_fail(tdir);
    test_vib_sync_require_subhal_barrier(tdir);
    test_production_zero_fake_lux_fail_closed(tdir);
    int fd_after = count_open_fds();

    /* Clean temp files created in tdir */
    DIR *d = ::opendir(td);
    if (d) {
        struct dirent *de;
        while ((de = ::readdir(d)) != nullptr) {
            if (de->d_name[0] == '.') continue;
            std::string fp = tdir + "/" + de->d_name;
            ::unlink(fp.c_str());
        }
        ::closedir(d);
    }
    ::rmdir(td);

    if (fd_before < 0 || fd_after != fd_before) {
        std::fprintf(stderr, "[FAIL] fd leak: before=%d after=%d\n", fd_before, fd_after);
        return 1;
    }
    if (g_fail != 0) {
        std::fprintf(stderr, "TEST_FIX_R1_SENSOR_REG=FAIL pass=%d fail=%d\n", g_pass, g_fail);
        return 1;
    }
    std::printf("TEST_FIX_R1_SENSOR_REG=PASS checks=%d fd_delta=%d\n", g_pass, fd_after - fd_before);
    return 0;
}
