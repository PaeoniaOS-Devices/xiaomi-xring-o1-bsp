/* SPDX-License-Identifier: Apache-2.0
 * test_r8r5_fp_watchdog_and_sock.cpp - Host 3-mode adversarial tests for:
 *   (a) FP watchdog 3-layer fix (RC-F1 async decoupled 2-stage recovery + 600ms default +
 *       staged reset_session timing logs, RC-F2 op_gen-scoped onError(5) suppression,
 *       RC-F3 post_enroll revoke_challenge / fod_disarm_idle completion logs)
 *   (e) dijun_fp_sock_client monotonic EINTR deadline (timeout_ms > 0 and timeout_ms == -1)
 *       and dijun_fp_sock_rpc_retry unified monotonic total deadline across ASYNC_EVT loop.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fp_crypto.h"
#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "goodix_us_hal_client.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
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
#include <time.h>
#include <unistd.h>
#include <vector>

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define EXPECT_T(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R8R5_FP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define CHECK_T(cond, msg) do { \
    bool _dijun_ok = (cond); \
    EXPECT_T(_dijun_ok, msg); \
    if (!_dijun_ok) return; \
} while (0)

static uint64_t mono_ms_t()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_t(uint32_t ms)
{
    uint64_t end = mono_ms_t() + static_cast<uint64_t>(ms);
    for (;;) {
        uint64_t now = mono_ms_t();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts {};
        ts.tv_sec = static_cast<time_t>(rem / 1000ULL);
        ts.tv_nsec = static_cast<long>((rem % 1000ULL) * 1000000ULL);
        (void)nanosleep(&ts, nullptr);
    }
}

static int count_open_fds_t()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static std::string read_text_t(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string out;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

static int connect_seq_t(const std::string &sock_path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path.c_str());
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void make_hat_t(uint64_t chal, uint8_t salt, uint8_t out_hat[69])
{
    std::memset(out_hat, 0, 69u);
    out_hat[0] = 0u;
    std::memcpy(out_hat + 1u, &chal, 8u);
    uint32_t auth_type = 2u;
    std::memcpy(out_hat + 25u, &auth_type, 4u);
    for (size_t i = 0; i < 32u; ++i) {
        out_hat[37u + i] = static_cast<uint8_t>(0x41u + ((i * 5u + salt) & 0x7fu));
    }
}

/* ==================== Mock HAL Ops ==================== */
struct MockHal {
    std::mutex mu;
    std::condition_variable cv;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> auth_calls{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<int> reset_calls{0};
    std::atomic<int> revoke_calls{0};
    std::atomic<int> cur_recovery{0};
    std::atomic<int> max_concurrent_recovery{0};
    std::atomic<bool> alive{true};
    std::atomic<bool> drop_alive_off_loop{false};
    pthread_t loop_tid{};
    std::atomic<bool> has_loop_tid{false};
    std::atomic<bool> emit_err5_on_cancel{false};
    std::atomic<int> emit_1021_from_auth_n{0}; /* 1-based; 0 = never */
    std::atomic<uint64_t> first_cancel_ms{0};
    std::atomic<bool> block_reset{false};
    bool in_reset = false;
    bool release_reset = false;

    void track_enter()
    {
        int c = cur_recovery.fetch_add(1, std::memory_order_acq_rel) + 1;
        int prev = max_concurrent_recovery.load(std::memory_order_acquire);
        while (c > prev && !max_concurrent_recovery.compare_exchange_weak(prev, c)) {}
    }
    void track_exit()
    {
        cur_recovery.fetch_sub(1, std::memory_order_acq_rel);
    }
    void emit(const struct dijun_goodix_hal_evt &ev)
    {
        dijun_goodix_hal_evt_cb fn = nullptr;
        void *ctx = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu);
            fn = cb;
            ctx = cb_ctx;
        }
        if (fn) fn(ctx, &ev);
    }
};

static int m_open(void *d, dijun_goodix_hal_evt_cb cb, void *c)
{
    auto *m = static_cast<MockHal *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb;
    m->cb_ctx = c;
    return 0;
}
static void m_close(void *d)
{
    auto *m = static_cast<MockHal *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = nullptr;
    m->cb_ctx = nullptr;
}
static int m_enroll(void *, const uint8_t[69], uint32_t, uint32_t) { return 0; }
static int m_auth(void *d, uint64_t, uint32_t)
{
    auto *m = static_cast<MockHal *>(d);
    int n = m->auth_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
    int thr = m->emit_1021_from_auth_n.load(std::memory_order_acquire);
    if (thr > 0 && n >= thr) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = 1021;
        m->emit(ev);
    }
    return 0;
}
static int m_cancel(void *d)
{
    auto *m = static_cast<MockHal *>(d);
    uint64_t zero = 0;
    uint64_t now = mono_ms_t();
    m->first_cancel_ms.compare_exchange_strong(zero, now, std::memory_order_acq_rel);
    m->cancel_calls.fetch_add(1, std::memory_order_acq_rel);
    if (m->emit_err5_on_cancel.load(std::memory_order_acquire)) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ERROR;
        ev.code = 5; /* FINGERPRINT_ERROR_CANCELED */
        m->emit(ev);
    }
    return 0;
}
static int m_remove(void *, const uint32_t *, uint32_t) { return 0; }
static int m_enum(void *) { return 0; }
static int m_pdown(void *, int32_t, int32_t, uint32_t, uint32_t) { return 0; }
static int m_pup(void *) { return 0; }
static bool m_alive(void *d)
{
    auto *m = static_cast<MockHal *>(d);
    if (!m->drop_alive_off_loop.load(std::memory_order_acquire)) {
        if (!m->has_loop_tid.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lk(m->mu);
            if (!m->has_loop_tid.load(std::memory_order_relaxed)) {
                m->loop_tid = pthread_self();
                m->has_loop_tid.store(true, std::memory_order_release);
            }
        }
    } else if (m->has_loop_tid.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(m->mu);
        if (!pthread_equal(pthread_self(), m->loop_tid)) {
            return false;
        }
    }
    return m->alive.load(std::memory_order_acquire);
}
static uint64_t m_gchal(void *) { return 0x1122334455667788ULL; }
static int m_rchal(void *d, uint64_t)
{
    static_cast<MockHal *>(d)->revoke_calls.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}
static int m_mint(void *, uint64_t chal, uint8_t out[69])
{
    make_hat_t(chal, 0x22u, out);
    return 0;
}
static int m_reset(void *d)
{
    auto *m = static_cast<MockHal *>(d);
    m->track_enter();
    m->reset_calls.fetch_add(1, std::memory_order_acq_rel);
    if (m->block_reset.load(std::memory_order_acquire)) {
        std::unique_lock<std::mutex> lk(m->mu);
        m->in_reset = true;
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return m->release_reset; });
        m->in_reset = false;
    }
    m->track_exit();
    return 0;
}

static struct dijun_goodix_hal_test_ops make_ops(MockHal *m)
{
    struct dijun_goodix_hal_test_ops o {};
    o.driver_ctx = m;
    o.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    o.simulated_mfp_pid = static_cast<int32_t>(getpid());
    o.open_hal = m_open;
    o.close_hal = m_close;
    o.enroll = m_enroll;
    o.authenticate = m_auth;
    o.cancel = m_cancel;
    o.remove = m_remove;
    o.enumerate = m_enum;
    o.pointer_down = m_pdown;
    o.pointer_up = m_pup;
    o.is_alive = m_alive;
    o.generate_challenge = m_gchal;
    o.revoke_challenge = m_rchal;
    o.mint_gatekeeper_hat = m_mint;
    o.reset_session = m_reset;
    return o;
}

static bool enroll_one(int cfd, MockHal &m, uint64_t sched, uint32_t fid, uint64_t *out_tid)
{
    struct dijun_fp_enroll_req er {};
    er.schedule_id = sched;
    er.user_id = 100u;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) != 0)
        return false;
    struct dijun_sc_hdr rh {};
    if (dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000) != 0 || rh.status != 0) return false;

    struct dijun_goodix_hal_evt ev {};
    ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
    ev.hw_fid = fid;
    ev.remaining = 0u;
    m.emit(ev);

    struct dijun_fp_async_evt aev {};
    for (int i = 0; i < 6; ++i) {
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), 1000) != 0)
            return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT && aev.result_or_tip_code == 0) {
            *out_tid = aev.template_id;
            return true;
        }
    }
    return false;
}

static bool start_auth_t(int cfd, uint32_t seq, uint64_t sched, uint64_t chal, uint64_t tid, int32_t *out_status = nullptr)
{
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sched;
    ar.challenge = chal;
    ar.template_count = 1u;
    ar.template_ids[0] = tid;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, seq, &ar, sizeof(ar)) != 0)
        return false;
    struct dijun_sc_hdr rh {};
    if (dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000) != 0) return false;
    if (out_status) *out_status = rh.status;
    return rh.status == 0;
}

/* ==================== (a1) & (a2) & (a4) & (a5) Bridge Watchdog Tests ==================== */
static void test_a1_stage1_suppress_err5_and_reauth(const std::string &base)
{
    std::string dir = base + "/a1";
    mkdir(dir.c_str(), 0755);
    std::string sdir = dir + "/st";
    mkdir(sdir.c_str(), 0755);
    std::string dlog = sdir + "/fp_sidecar_diag.log";
    setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

    MockHal m;
    m.emit_err5_on_cancel.store(true);
    m.emit_1021_from_auth_n.store(2); /* 1st auth drops 1021; 2nd auth (stage-1 reauth) emits 1021 */
    auto ops = make_ops(&m);

    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 20u;
    cfg.post_enroll_max_wait_ms = 80u;
    cfg.auth_workmode_watchdog_ms = 80u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_T(br != nullptr && dijun_fp_bridge_start(br) == 0, "a1: start bridge");
    sleep_ms_t(25u);

    int cfd = connect_seq_t(dir + "/fp.v1");
    CHECK_T(cfd >= 0, "a1: connect");

    uint64_t tid = 0;
    const uint32_t kFid = 0x51a01111u;
    CHECK_T(enroll_one(cfd, m, 100ULL, kFid, &tid) && tid != 0, "a1: enroll");
    sleep_ms_t(60u); /* flush post_enroll cleanup */

    const uint64_t kChal = 0xA1000001ULL;
    CHECK_T(start_auth_t(cfd, 2u, 101ULL, kChal, tid), "a1: start auth");

    /* Wait for stage-1 cancel -> reauth (onError(5) fired inside cancel!) */
    for (int i = 0; i < 60 && m.auth_calls.load() < 2; ++i) sleep_ms_t(10u);
    sleep_ms_t(40u);

    EXPECT_T(m.auth_calls.load() == 2, "a1: stage-1 reauth executed (auth_calls==2)");
    EXPECT_T(m.cancel_calls.load() >= 1, "a1: stage-1 cancel executed");
    EXPECT_T(m.reset_calls.load() == 0, "a1: stage-2 reset_session NOT called when stage-1 succeeds");

    /* Confirm NO premature DIJUN_FP_EVT_RESULT (canceled) arrived on cfd */
    {
        struct dijun_sc_hdr rh {};
        uint8_t buf[256];
        int rrc = dijun_fp_sock_recv(cfd, &rh, buf, sizeof(buf), 80);
        EXPECT_T(rrc == -ETIMEDOUT, "a1: onError(5) during recovery was suppressed (no premature RESULT)");
    }

    /* Emit AUTH_SUCCEEDED -> op must still be active and unlock with result=0 */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid;
        ae.has_hat = true;
        make_hat_t(kChal, 0x33u, ae.raw_hat);
        m.emit(ae);

        struct dijun_sc_hdr rh {};
        struct dijun_fp_async_evt aev {};
        bool got_ok = false;
        for (int i = 0; i < 6; ++i) {
            if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), 500) != 0) break;
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT) {
                got_ok = (aev.result_or_tip_code == 0 && aev.template_id == tid);
                break;
            }
        }
        EXPECT_T(got_ok, "a1: AUTH_SUCCEEDED delivered RESULT(0) after suppressed onError(5)");
    }

    close(cfd);
    dijun_fp_bridge_destroy(br);
    std::string log = read_text_t(dlog);
    EXPECT_T(log.find("hal_error_suppressed") != std::string::npos, "a1: diag logged hal_error_suppressed");
    EXPECT_T(log.find("post_enroll_cleanup_done") != std::string::npos, "a1: diag logged post_enroll_cleanup_done");
    EXPECT_T(log.find("revoke_challenge_tx_done") != std::string::npos, "a1: diag logged revoke_challenge_tx_done");
    EXPECT_T(log.find("fod_disarm_idle_done") != std::string::npos, "a1: diag logged fod_disarm_idle_done");
    unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

static void test_a2_stage2_reset_2s_nonblocking_and_no_dup(const std::string &base)
{
    std::string dir = base + "/a2";
    mkdir(dir.c_str(), 0755);
    std::string sdir = dir + "/st";
    mkdir(sdir.c_str(), 0755);

    MockHal m;
    m.emit_1021_from_auth_n.store(0); /* never emit 1021 -> escalates to stage-2 reset_session */
    m.block_reset.store(true);
    auto ops = make_ops(&m);

    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 10u;
    cfg.post_enroll_max_wait_ms = 50u;
    cfg.auth_workmode_watchdog_ms = 60u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_T(br != nullptr && dijun_fp_bridge_start(br) == 0, "a2: start bridge");
    sleep_ms_t(25u);

    int cfd = connect_seq_t(dir + "/fp.v1");
    int pfd = connect_seq_t(dir + "/fp.v1");
    CHECK_T(cfd >= 0 && pfd >= 0, "a2: connect");

    uint64_t tid = 0;
    const uint32_t kFid = 0x51a02222u;
    CHECK_T(enroll_one(cfd, m, 200ULL, kFid, &tid) && tid != 0, "a2: enroll");
    sleep_ms_t(40u);

    const uint64_t kChal = 0xA2000002ULL;
    CHECK_T(start_auth_t(cfd, 2u, 201ULL, kChal, tid), "a2: start auth");

    /* Wait until reset_session is entered on recovery worker thread */
    bool entered = false;
    {
        std::unique_lock<std::mutex> lk(m.mu);
        entered = m.cv.wait_for(lk, std::chrono::milliseconds(2000), [&]() { return m.in_reset; });
    }
    CHECK_T(entered, "a2: recovery worker entered reset_session");

    /* Hold reset_session blocked for 2000ms while repeatedly verifying PING_PONG & GET_PROPERTY < 100ms */
    uint64_t hold_t0 = mono_ms_t();
    int probes = 0;
    bool all_fast = true;
    uint64_t max_dt = 0;
    while (mono_ms_t() - hold_t0 < 2000ULL) {
        uint64_t t0 = mono_ms_t();
        int src = dijun_fp_sock_send(pfd, DIJUN_SUBSYS_FP, DIJUN_MSG_PING_PONG, 0u,
                                     static_cast<uint32_t>(10 + probes), nullptr, 0u);
        struct dijun_sc_hdr rh {};
        uint8_t sink[64];
        int rrc = dijun_fp_sock_recv(pfd, &rh, sink, sizeof(sink), 200);
        uint64_t dt_ping = mono_ms_t() - t0;
        if (src != 0 || rrc != 0 || rh.msg_type != DIJUN_MSG_PING_PONG || dt_ping >= 100ULL) {
            all_fast = false;
        }
        if (dt_ping > max_dt) max_dt = dt_ping;

        struct dijun_fp_prop_req preq {};
        preq.template_count = 1u;
        preq.template_ids[0] = tid;
        struct dijun_fp_prop_resp presp {};
        t0 = mono_ms_t();
        src = dijun_fp_sock_send(pfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_GET_PROPERTY,
                                 static_cast<uint32_t>(100 + probes), &preq, sizeof(preq));
        rrc = dijun_fp_sock_recv(pfd, &rh, reinterpret_cast<uint8_t *>(&presp), sizeof(presp), 200);
        uint64_t dt_prop = mono_ms_t() - t0;
        if (src != 0 || rrc != 0 || rh.status != 0 || dt_prop >= 100ULL) {
            all_fast = false;
        }
        if (dt_prop > max_dt) max_dt = dt_prop;

        probes++;
        sleep_ms_t(150u);
    }
    EXPECT_T(probes >= 8 && all_fast, "a2: PING_PONG & GET_PROPERTY stayed < 100ms across 2s blocked reset_session");
    EXPECT_T(m.max_concurrent_recovery.load() == 1, "a2: zero concurrent duplicate recovery");
    EXPECT_T(m.reset_calls.load() == 1, "a2: exactly 1 reset_session in flight during 2s block");

    /* Concurrent new AUTHENTICATE during recovery returns -EAGAIN immediately */
    {
        int32_t st = 0;
        bool ok = start_auth_t(pfd, 999u, 202ULL, 0xDEADULL, tid, &st);
        EXPECT_T(!ok && st == -EAGAIN, "a2: new AUTHENTICATE during recovery fails fast with -EAGAIN");
    }

    /* Release reset_session and confirm recovery finishes and auth can succeed */
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.release_reset = true;
    }
    m.cv.notify_all();

    for (int i = 0; i < 100 && m.auth_calls.load() < 3; ++i) sleep_ms_t(10u);
    EXPECT_T(m.auth_calls.load() == 3, "a2: stage-2 reauth executed after reset_session unblocked");

    struct dijun_goodix_hal_evt ae {};
    ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
    ae.hw_fid = kFid;
    ae.has_hat = true;
    make_hat_t(kChal, 0x44u, ae.raw_hat);
    m.emit(ae);

    struct dijun_sc_hdr rh {};
    struct dijun_fp_async_evt aev {};
    bool got_ok = false;
    for (int i = 0; i < 6; ++i) {
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), 500) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT) {
            got_ok = (aev.result_or_tip_code == 0);
            break;
        }
    }
    EXPECT_T(got_ok, "a2: auth unlocked after 2s async reset_session");

    close(pfd);
    close(cfd);
    dijun_fp_bridge_destroy(br);
    (void)max_dt;
}

static void test_a4_default_watchdog_600ms_and_a5_dead_escalate(const std::string &base)
{
    std::string dir = base + "/a4";
    mkdir(dir.c_str(), 0755);
    std::string sdir = dir + "/st";
    mkdir(sdir.c_str(), 0755);

    MockHal m;
    m.emit_1021_from_auth_n.store(0);
    auto ops = make_ops(&m);

    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 10u;
    cfg.post_enroll_max_wait_ms = 40u;
    cfg.auth_workmode_watchdog_ms = 0u; /* default 600ms (1000ms first auth post-enroll) */

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_T(br != nullptr && dijun_fp_bridge_start(br) == 0, "a4: start bridge");
    sleep_ms_t(25u);

    int cfd = connect_seq_t(dir + "/fp.v1");
    CHECK_T(cfd >= 0, "a4: connect");

    uint64_t tid = 0;
    CHECK_T(enroll_one(cfd, m, 400ULL, 0x51a04444u, &tid) && tid != 0, "a4: enroll");
    sleep_ms_t(40u);

    /* Consume the 1st post-enroll auth (with immediate 1021 + cancel) so 2nd auth uses 600ms default */
    m.emit_1021_from_auth_n.store(1);
    CHECK_T(start_auth_t(cfd, 1u, 401ULL, 0x1111ULL, tid), "a4: first post-enroll auth");
    sleep_ms_t(20u);
    {
        struct dijun_fp_cancel_req cr { 401ULL };
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_CANCEL, 2u, &cr, sizeof(cr));
        struct dijun_sc_hdr rh {};
        uint8_t sink[256];
        (void)dijun_fp_sock_recv(cfd, &rh, sink, sizeof(sink), 200);
        (void)dijun_fp_sock_recv(cfd, &rh, sink, sizeof(sink), 100);
    }
    /* Wait for serialized hal_work_th to execute auth 401's cancel before measuring auth 402 */
    for (int i = 0; i < 100 && m.cancel_calls.load(std::memory_order_acquire) < 1; ++i) sleep_ms_t(5u);

    m.emit_1021_from_auth_n.store(0);
    m.first_cancel_ms.store(0);
    uint64_t t0 = mono_ms_t();
    CHECK_T(start_auth_t(cfd, 3u, 402ULL, 0x2222ULL, tid), "a4: second auth");
    for (int i = 0; i < 150 && m.first_cancel_ms.load() == 0; ++i) sleep_ms_t(10u);
    uint64_t fc = m.first_cancel_ms.load();
    EXPECT_T(fc > 0 && (fc - t0) >= 520ULL && (fc - t0) <= 1200ULL,
             "a4: default auth_workmode_watchdog_ms is ~600ms (not 350ms)");

    close(cfd);
    dijun_fp_bridge_destroy(br);

    /* a5: isAlive()==false escalates directly to reset_session without cancel */
    std::string dir5 = base + "/a5";
    mkdir(dir5.c_str(), 0755);
    std::string sdir5 = dir5 + "/st";
    mkdir(sdir5.c_str(), 0755);

    MockHal m5;
    m5.alive.store(true);
    m5.emit_1021_from_auth_n.store(0);
    auto ops5 = make_ops(&m5);

    struct dijun_fp_bridge_cfg cfg5 {};
    cfg5.sock_dir = dir5.c_str();
    cfg5.sock_name = "fp.v1";
    cfg5.state_dir = sdir5.c_str();
    cfg5.allow_self_uid = true;
    cfg5.test_hal_ops = &ops5;
    cfg5.post_enroll_settle_ms = 10u;
    cfg5.post_enroll_max_wait_ms = 40u;
    cfg5.auth_workmode_watchdog_ms = 60u;

    struct dijun_fp_bridge *br5 = dijun_fp_bridge_create(&cfg5);
    CHECK_T(br5 != nullptr && dijun_fp_bridge_start(br5) == 0, "a5: start bridge");
    sleep_ms_t(25u);
    int cfd5 = connect_seq_t(dir5 + "/fp.v1");
    CHECK_T(cfd5 >= 0, "a5: connect");
    uint64_t tid5 = 0;
    CHECK_T(enroll_one(cfd5, m5, 500ULL, 0x51a05555u, &tid5) && tid5 != 0, "a5: enroll");
    sleep_ms_t(40u);
    int cancel_before = m5.cancel_calls.load();
    /* Wait briefly until bridge_event_loop records its thread id via is_alive() */
    for (int i = 0; i < 40 && !m5.has_loop_tid.load(); ++i) sleep_ms_t(5u);
    CHECK_T(m5.has_loop_tid.load(), "a5: recorded bridge_event_loop tid");
    m5.drop_alive_off_loop.store(true, std::memory_order_release);
    CHECK_T(start_auth_t(cfd5, 1u, 501ULL, 0x3333ULL, tid5), "a5: start auth");
    for (int i = 0; i < 80 && m5.reset_calls.load() == 0; ++i) sleep_ms_t(10u);
    EXPECT_T(m5.reset_calls.load() == 1 && m5.cancel_calls.load() == cancel_before,
             "a5: dead HAL on recovery worker escalates straight to reset_session without cancel");
    close(cfd5);
    dijun_fp_bridge_destroy(br5);
}

/* ==================== (a3) Direct Mock Binder Staged Timing Logs ==================== */
struct AIBinder { int tag; };
struct AIBinder_Class {
    char name[96];
    void *(*on_create)(void *);
    void (*on_destroy)(void *);
    int32_t (*on_transact)(AIBinder *, uint32_t, const struct AParcel *, struct AParcel *);
};
struct AParcel { uint8_t buf[512]; size_t len; size_t pos; };
struct AStatus { int32_t ex; int32_t svc; };

struct MiniBinder {
    std::mutex mu;
    AIBinder fp{1}, s1{2}, s2{3}, xm{4}, tok{5};
    AIBinder_Class cls[8]{};
    int nc = 0;
    AIBinder *cb_b = nullptr;
    int32_t (*cb_tx)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    int cs = 0;
};
static MiniBinder g_mb;

static void mb_w32(AParcel *p, int32_t v) { std::memcpy(p->buf + p->len, &v, 4u); p->len += 4u; }
static int32_t mb_r32(const AParcel *p, int32_t *v) {
    if (p->pos + 4u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 4u);
    const_cast<AParcel *>(p)->pos += 4u;
    return 0;
}
extern "C" {
static AIBinder *mb_chk(const char *s) {
    if (s && std::strstr(s, "IFingerprint")) return &g_mb.fp;
    if (s && std::strstr(s, "IXiaomiFingerprint")) return &g_mb.xm;
    return nullptr;
}
static void mb_pool(void) {}
static AIBinder_Class *mb_def(const char *n, void *(*oc)(void *), void (*od)(void *),
                              int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *)) {
    std::lock_guard<std::mutex> lk(g_mb.mu);
    auto *c = &g_mb.cls[g_mb.nc < 8 ? g_mb.nc++ : 7];
    std::snprintf(c->name, sizeof(c->name), "%s", n ? n : "");
    c->on_create = oc; c->on_destroy = od; c->on_transact = ot;
    if (n && std::strstr(n, "ISessionCallback")) g_mb.cb_tx = ot;
    return c;
}
static bool mb_assoc(AIBinder *b, const AIBinder_Class *c) { return b && c; }
static void mb_vintf(AIBinder *) {}
static AIBinder *mb_new(const AIBinder_Class *c, void *a) {
    auto *b = new AIBinder{9};
    if (c && c->on_create) (void)c->on_create(a);
    if (c && std::strstr(c->name, "ISessionCallback")) {
        std::lock_guard<std::mutex> lk(g_mb.mu);
        g_mb.cb_b = b;
    }
    return b;
}
static void mb_dec(AIBinder *b) { if (b && b->tag == 9) delete b; }
static int32_t mb_prep(AIBinder *, AParcel **o) { *o = new AParcel{}; return 0; }
static void mb_del(AParcel *p) { delete p; }
static int32_t mb_rst(const AParcel *p, AStatus **o) {
    int32_t e = 0; mb_r32(p, &e); *o = new AStatus{e, 0}; return 0;
}
static int32_t mb_wst(AParcel *p, const AStatus *s) { mb_w32(p, s ? s->ex : 0); return 0; }
static AStatus *mb_sok(void) { return new AStatus{0, 0}; }
static bool mb_sisok(const AStatus *s) { return s && s->ex == 0; }
static int32_t mb_sgs(const AStatus *s) { return s ? s->ex : -1; }
static int32_t mb_sge(const AStatus *s) { return s ? s->ex : -1; }
static int32_t mb_sgv(const AStatus *s) { return s ? s->svc : 0; }
static void mb_sdel(AStatus *s) { delete s; }
static int32_t mb_wi32(AParcel *p, int32_t v) { mb_w32(p, v); return 0; }
static int32_t mb_wi64(AParcel *p, int64_t v) { std::memcpy(p->buf + p->len, &v, 8u); p->len += 8u; return 0; }
static int32_t mb_wf(AParcel *p, float v) { int32_t u = 0; std::memcpy(&u, &v, 4u); mb_w32(p, u); return 0; }
static int32_t mb_wb(AParcel *p, int8_t v) { mb_w32(p, v); return 0; }
static int32_t mb_wba(AParcel *p, const int8_t *a, int32_t l) {
    mb_w32(p, l);
    if (l > 0 && a) { std::memcpy(p->buf + p->len, a, static_cast<size_t>(l)); p->len += static_cast<size_t>(l); }
    return 0;
}
static int32_t mb_wptr(AParcel *p, AIBinder *b) {
    std::memcpy(p->buf + p->len, &b, sizeof(void *)); p->len += sizeof(void *); return 0;
}
static int32_t mb_ri32(const AParcel *p, int32_t *v) { return mb_r32(p, v); }
static int32_t mb_ri64(const AParcel *p, int64_t *v) {
    if (p->pos + 8u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 8u); const_cast<AParcel *>(p)->pos += 8u; return 0;
}
static int32_t mb_rb(const AParcel *p, int8_t *v) {
    int32_t t = 0; if (mb_r32(p, &t) != 0) return -EINVAL; *v = static_cast<int8_t>(t); return 0;
}
static int32_t mb_rba(const AParcel *p, void *c, bool (*al)(void *, int32_t, int8_t **)) {
    int32_t l = 0; if (mb_r32(p, &l) != 0) return -EINVAL;
    int8_t *b = nullptr; if (!al(c, l, &b)) return -ENOMEM;
    if (l > 0) { std::memcpy(b, p->buf + p->pos, static_cast<size_t>(l)); const_cast<AParcel *>(p)->pos += static_cast<size_t>(l); }
    return 0;
}
static int32_t mb_rptr(const AParcel *p, AIBinder **o) {
    if (p->pos + sizeof(void *) > p->len) return -EINVAL;
    std::memcpy(o, p->buf + p->pos, sizeof(void *)); const_cast<AParcel *>(p)->pos += sizeof(void *); return 0;
}
static int32_t mb_gp(const AParcel *p) { return static_cast<int32_t>(p->pos); }
static int32_t mb_sp(const AParcel *p, int32_t pos) { const_cast<AParcel *>(p)->pos = static_cast<size_t>(pos); return 0; }
static bool mb_alive(const AIBinder *b) { return b != nullptr; }
static int32_t mb_tx(AIBinder *b, uint32_t code, AParcel **in, AParcel **out, uint32_t) {
    auto *po = new AParcel{};
    if (b == &g_mb.fp && code == OS4_FP_AIDL_TX_GET_PROPS) {
        mb_w32(po, 0); mb_w32(po, 1); mb_w32(po, 1); mb_w32(po, 32);
        mb_w32(po, 1); mb_w32(po, 12); mb_w32(po, 0); mb_w32(po, 0);
    } else if (b == &g_mb.fp && code == OS4_FP_AIDL_TX_CREATE_SESSION) {
        int n = ++g_mb.cs;
        mb_w32(po, 0);
        mb_wptr(po, n == 1 ? &g_mb.s1 : &g_mb.s2);
    } else if ((b == &g_mb.s1 || b == &g_mb.s2) &&
               (code == OS4_FP_SESS_TX_AUTHENTICATE || code == OS4_FP_SESS_TX_ENROLL)) {
        mb_w32(po, 0); mb_wptr(po, &g_mb.tok);
    } else if (b == &g_mb.xm) {
        mb_w32(po, 0); mb_w32(po, 0);
    } else {
        mb_w32(po, 0);
    }
    if (in && *in) { delete *in; *in = nullptr; }
    if (out) *out = po; else delete po;
    return 0;
}
} /* extern "C" */

static void test_a3_staged_reset_and_revoke_diag_logs(const std::string &base)
{
    std::string dir = base + "/a3";
    mkdir(dir.c_str(), 0755);
    g_mb.nc = 0; g_mb.cs = 0; g_mb.cb_b = nullptr; g_mb.cb_tx = nullptr;
    static const struct dijun_binder_ndk_test_ops kOps = {
        mb_chk, mb_pool, mb_def, mb_assoc, mb_vintf, mb_new, mb_dec,
        mb_prep, mb_tx, mb_del, mb_rst, mb_wst, mb_sok, mb_sisok,
        mb_sgs, mb_sge, mb_sgv, mb_sdel, mb_wi32, mb_wi64, mb_wf,
        mb_wb, mb_wba, mb_wptr, mb_ri32, mb_ri64, mb_rb, mb_rba,
        mb_rptr, mb_gp, mb_sp, mb_alive,
    };
    dijun_goodix_hal_set_test_binder_ndk(&kOps, static_cast<int32_t>(getpid()));

    struct DiagBuf { std::mutex mu; std::string all; } db;
    auto dcb = [](void *c, const char *msg) {
        auto *d = static_cast<DiagBuf *>(c);
        std::lock_guard<std::mutex> lk(d->mu);
        d->all += msg;
        d->all += "\n";
    };
    struct dijun_goodix_hal_cfg hc {};
    hc.store_dir = dir.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, nullptr, nullptr);
    CHECK_T(h != nullptr, "a3: hal open");
    dijun_goodix_hal_set_diag_cb(h, dcb, &db);

    EXPECT_T(dijun_goodix_hal_reset_session(h) == 0, "a3: reset_session ok");
    EXPECT_T(dijun_goodix_hal_revoke_challenge(h) == 0, "a3: revoke_challenge ok");
    if (g_mb.cb_b && g_mb.cb_tx) {
        AParcel in{}, out{};
        mb_wi64(&in, 0x12345678LL);
        (void)g_mb.cb_tx(g_mb.cb_b, OS4_FP_CB_TX_CHALLENGE_REV, &in, &out);
    }

    dijun_goodix_hal_set_diag_cb(h, nullptr, nullptr);
    dijun_goodix_hal_close(h);
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);

    std::lock_guard<std::mutex> lk(db.mu);
    const char *needles[] = {
        "reset_session_stage stage=disarm_fod_idle phase=start",
        "reset_session_stage stage=disarm_fod_idle phase=done",
        "reset_session_stage stage=isession_close phase=start",
        "reset_session_stage stage=isession_close phase=done",
        "reset_session_stage stage=create_session phase=start",
        "reset_session_stage stage=create_session phase=done",
        "reset_session_stage stage=xmfx_ext_cmd phase=start",
        "reset_session_stage stage=xmfx_ext_cmd phase=done",
        "revoke_challenge_tx_done",
        "revoke_challenge_cb_done",
    };
    for (const char *nd : needles) {
        EXPECT_T(db.all.find(nd) != std::string::npos, nd);
    }
}

/* ==================== (e) Socket Client Monotonic EINTR & RPC Total Deadline ==================== */
static volatile sig_atomic_t g_sig_hits = 0;
static void sigusr1_handler(int) { g_sig_hits = g_sig_hits + 1; }

struct KillerArg {
    pthread_t target;
    std::atomic<bool> stop{false};
};
static void *sig_killer_fn(void *raw)
{
    auto *ka = static_cast<KillerArg *>(raw);
    while (!ka->stop.load(std::memory_order_acquire)) {
        (void)pthread_kill(ka->target, SIGUSR1);
        sleep_ms_t(5u);
    }
    return nullptr;
}

struct DelayedSendArg {
    int fd;
    uint32_t delay_ms;
};
static void *delayed_send_fn(void *raw)
{
    auto *da = static_cast<DelayedSendArg *>(raw);
    sleep_ms_t(da->delay_ms);
    uint32_t val = 0x5A5A1234u;
    (void)dijun_fp_sock_send(da->fd, DIJUN_SUBSYS_FP, DIJUN_MSG_RESP, DIJUN_FP_OP_GET_PROPERTY, 42u, &val, sizeof(val));
    return nullptr;
}

struct AsyncSpamArg {
    int lfd;
    std::atomic<bool> stop{false};
};
static void *async_spam_srv_fn(void *raw)
{
    auto *sa = static_cast<AsyncSpamArg *>(raw);
    int cfd = accept(sa->lfd, nullptr, nullptr);
    if (cfd < 0) return nullptr;
    struct dijun_sc_hdr rh {};
    uint8_t buf[64];
    (void)dijun_fp_sock_recv(cfd, &rh, buf, sizeof(buf), 1000);
    struct dijun_fp_async_evt ev {};
    ev.evt_kind = DIJUN_FP_EVT_TIP;
    ev.result_or_tip_code = 1;
    while (!sa->stop.load(std::memory_order_acquire)) {
        if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_ASYNC_EVT, 0u, 0u, &ev, sizeof(ev)) != 0) break;
        sleep_ms_t(40u);
    }
    close(cfd);
    return nullptr;
}

static void test_e_sock_eintr_and_rpc_deadline(const std::string &base)
{
    struct sigaction sa {}, old_sa {};
    sa.sa_handler = sigusr1_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* NO SA_RESTART */
    CHECK_T(sigaction(SIGUSR1, &sa, &old_sa) == 0, "e: install SIGUSR1 handler");

    int sv[2] = { -1, -1 };
    CHECK_T(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "e: socketpair");

    /* e1: timeout_ms=200 under 5ms SIGUSR1 storm -> bounded -ETIMEDOUT */
    g_sig_hits = 0;
    KillerArg ka {};
    ka.target = pthread_self();
    pthread_t kth {};
    CHECK_T(pthread_create(&kth, nullptr, sig_killer_fn, &ka) == 0, "e1: start killer");

    struct dijun_sc_hdr hdr {};
    uint8_t buf[64];
    uint64_t t0 = mono_ms_t();
    int rc1 = dijun_fp_sock_recv(sv[0], &hdr, buf, sizeof(buf), 200);
    uint64_t dt1 = mono_ms_t() - t0;

    ka.stop.store(true, std::memory_order_release);
    pthread_join(kth, nullptr);
    EXPECT_T(rc1 == -ETIMEDOUT, "e1: recv returned -ETIMEDOUT under SIGUSR1 storm");
    EXPECT_T(dt1 >= 180ULL && dt1 <= 500ULL, "e1: recv elapsed strictly bounded near 200ms");
    EXPECT_T(g_sig_hits >= 5, "e1: multiple SIGUSR1 interrupts actually delivered");

    /* e2: timeout_ms=-1 survives SIGUSR1 storm and receives frame sent at ~80ms */
    g_sig_hits = 0;
    ka.stop.store(false, std::memory_order_release);
    CHECK_T(pthread_create(&kth, nullptr, sig_killer_fn, &ka) == 0, "e2: start killer");
    DelayedSendArg da { sv[1], 80u };
    pthread_t sth {};
    CHECK_T(pthread_create(&sth, nullptr, delayed_send_fn, &da) == 0, "e2: start sender");

    uint32_t got = 0;
    t0 = mono_ms_t();
    int rc2 = dijun_fp_sock_recv(sv[0], &hdr, reinterpret_cast<uint8_t *>(&got), sizeof(got), -1);
    uint64_t dt2 = mono_ms_t() - t0;

    ka.stop.store(true, std::memory_order_release);
    pthread_join(kth, nullptr);
    pthread_join(sth, nullptr);
    EXPECT_T(rc2 == 0 && got == 0x5A5A1234u && hdr.req_id == 42u, "e2: timeout_ms=-1 received frame across EINTR");
    EXPECT_T(dt2 >= 50ULL && dt2 <= 1000ULL, "e2: timeout_ms=-1 completed promptly after send");

    close(sv[0]);
    close(sv[1]);
    (void)sigaction(SIGUSR1, &old_sa, nullptr);

    /* e3: dijun_fp_sock_rpc_retry bounded by DIJUN_FP_RPC_TOTAL_TIMEOUT_MS=250 under ASYNC_EVT flood */
    std::string dir = base + "/e3";
    mkdir(dir.c_str(), 0755);
    std::string sp = dir + "/spam.v1";
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK_T(lfd >= 0, "e3: socket");
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sp.c_str());
    CHECK_T(bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0 && listen(lfd, 4) == 0, "e3: bind/listen");

    AsyncSpamArg asa {};
    asa.lfd = lfd;
    pthread_t ath {};
    CHECK_T(pthread_create(&ath, nullptr, async_spam_srv_fn, &asa) == 0, "e3: start spam srv");

    setenv("DIJUN_SIDECAR_SOCK_DIR", dir.c_str(), 1);
    setenv("DIJUN_FP_RPC_TOTAL_TIMEOUT_MS", "250", 1);
    uint32_t out_len = 0;
    uint8_t resp[64];
    t0 = mono_ms_t();
    int32_t rrc = dijun_fp_sock_rpc_retry("spam.v1", DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_PROPERTY,
                                          nullptr, 0u, resp, sizeof(resp), &out_len, nullptr, nullptr, 1000);
    uint64_t dt3 = mono_ms_t() - t0;
    unsetenv("DIJUN_FP_RPC_TOTAL_TIMEOUT_MS");
    unsetenv("DIJUN_SIDECAR_SOCK_DIR");

    asa.stop.store(true, std::memory_order_release);
    pthread_join(ath, nullptr);
    close(lfd);
    unlink(sp.c_str());

    EXPECT_T(rrc == -ETIMEDOUT, "e3: rpc_retry returned -ETIMEDOUT under ASYNC_EVT flood");
    EXPECT_T(dt3 >= 200ULL && dt3 <= 700ULL, "e3: rpc_retry bounded near 250ms total deadline (not 64*40ms)");
}

int main(int argc, char **argv)
{
    std::string base = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    std::signal(SIGPIPE, SIG_IGN);
    int fd0 = count_open_fds_t();

    test_a1_stage1_suppress_err5_and_reauth(base);
    test_a2_stage2_reset_2s_nonblocking_and_no_dup(base);
    test_a3_staged_reset_and_revoke_diag_logs(base);
    test_a4_default_watchdog_600ms_and_a5_dead_escalate(base);
    test_e_sock_eintr_and_rpc_deadline(base);

    int fd1 = count_open_fds_t();
    int fd_delta = fd1 - fd0;
    EXPECT_T(fd_delta == 0, "fd_delta == 0");

    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("TEST_R8R5_FP_WATCHDOG_AND_SOCK pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
