/* SPDX-License-Identifier: Apache-2.0
 * test_r8r8_lane_b_fp.cpp - Host 3-mode regression suite for FIX-R8-R8-LANE-B-BIO-FP-FACE2D-20261217:
 *   R1: DIJUN_FP_BRIDGE_BUILD_TAG == "r8r8-fp-20261217".
 *   R2 (H6-2): Clean wipe SetCachedTemplates([]) with ENOENT fp_state.bin prunes RPMB TA orphan
 *              fids (both pre-enumerated and late-enumerated), while EACCES/corrupt fp_state.bin
 *              and non-empty local_cnt stay strictly Fail-Closed (zero orphan wipe).
 *   R3 (H6-4): Dedicated hal_work_th prevents blocking remove() (380 ms) from stalling 4 concurrent
 *              GetProperty RPCs (all 4 complete well below 200 ms), logs hal_work_slow, and handles
 *              client disconnect cancel + concurrent nl_fd reads cleanly under TSan.
 *   R4 (H6-5): dijun_fp_get_mfp_props sets ro.hardware.fp.anti_auth_inpocket == "false" in both
 *              minimal and full modes.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fp_crypto.h"
#include "dijun_fp_mfp_ctl.h"
#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "goodix_us_hal_client.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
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

#define EXPECT_R8(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R8R8_FP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define CHECK_R8(cond, msg) do { \
    bool _ok = (cond); \
    EXPECT_R8(_ok, msg); \
    if (!_ok) return; \
} while (0)

static uint64_t mono_ms_r8()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_r8(uint32_t ms)
{
    uint64_t end = mono_ms_r8() + ms;
    while (mono_ms_r8() < end) {
        uint64_t rem = end - mono_ms_r8();
        if (rem == 0) break;
        struct timespec ts { static_cast<time_t>(rem / 1000ULL), static_cast<long>((rem % 1000ULL) * 1000000ULL) };
        (void)nanosleep(&ts, nullptr);
    }
}

static int count_open_fds_r8()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static std::string read_text_r8(const std::string &path)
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

static int connect_seq_r8(const std::string &sock_path)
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

static int rpc_seq_r8(int fd, uint16_t op, uint32_t seq, const void *req, uint32_t rlen,
                      void *resp, uint32_t rcap, uint32_t *out_len, int timeout_ms = 2000)
{
    if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, op, seq, req, rlen) != 0) {
        return -EIO;
    }
    for (int i = 0; i < 8; ++i) {
        struct dijun_sc_hdr hdr {};
        uint8_t buf[1024];
        int rc = dijun_fp_sock_recv(fd, &hdr, buf, sizeof(buf), timeout_ms);
        if (rc != 0) return rc;
        if (hdr.msg_type == DIJUN_MSG_RESP && hdr.opcode == op && hdr.req_id == seq) {
            if (resp && hdr.payload_len > 0u) {
                uint32_t cp = hdr.payload_len < rcap ? hdr.payload_len : rcap;
                std::memcpy(resp, buf, cp);
            }
            if (out_len) *out_len = hdr.payload_len;
            return hdr.status;
        }
    }
    return -ETIMEDOUT;
}

struct MockHalR8 {
    std::mutex mu;
    std::condition_variable cv;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::vector<uint32_t> removed_fids;
    std::atomic<int> remove_calls{0};
    std::atomic<int> remove_entered{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<int> reset_lockout_calls{0};
    std::atomic<int> reset_lockout_entered{0};
    std::atomic<bool> reset_lockout_block{false};
    std::atomic<int> auth_calls{0};
    std::atomic<int> auth_entered{0};
    std::atomic<bool> auth_block{false};
    std::atomic<int> auth_rc{0};
    std::atomic<uint64_t> last_auth_op_id{0};
    std::atomic<int> enroll_calls{0};
    std::atomic<int> open_rc{0};
    std::atomic<bool> alive{true};
    std::atomic<int> is_alive_entered{0};
    std::atomic<int> is_alive_exited{0};
    std::atomic<bool> is_alive_block{false};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<int> ptr_down_rc{0};
    std::atomic<uint32_t> remove_delay_ms{0};
    std::atomic<bool> cancel_fail_once{false};
    std::atomic<int> reset_session_entered{0};
    std::atomic<int> reset_session_calls{0};
    std::atomic<bool> reset_session_block{false};
    std::vector<std::string> events;
    std::vector<uint64_t> gen_chals;
    std::vector<uint64_t> revoked_chals;
    size_t gen_chal_idx = 0u;

    void record(const std::string &ev)
    {
        std::lock_guard<std::mutex> lk(mu);
        events.push_back(ev);
    }

    void emit(const struct dijun_goodix_hal_evt &ev)
    {
        dijun_goodix_hal_evt_cb fn = nullptr;
        void *ctx = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu);
            fn = cb; ctx = cb_ctx;
        }
        if (fn) fn(ctx, &ev);
    }

    void emit_enum(const std::vector<uint32_t> &fids)
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENUMERATED;
        ev.enum_count = static_cast<uint32_t>(fids.size() > 16u ? 16u : fids.size());
        for (uint32_t i = 0; i < ev.enum_count; ++i) ev.enum_fids[i] = fids[i];
        emit(ev);
    }
};

static int m8_open(void *d, dijun_goodix_hal_evt_cb cb, void *c)
{
    auto *m = static_cast<MockHalR8 *>(d);
    if (m->open_rc.load(std::memory_order_acquire) != 0) {
        return m->open_rc.load(std::memory_order_acquire);
    }
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb; m->cb_ctx = c;
    return 0;
}
static void m8_close(void *d)
{
    auto *m = static_cast<MockHalR8 *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = nullptr; m->cb_ctx = nullptr;
}
static int m8_enroll(void *d, const uint8_t[69], uint32_t, uint32_t)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        int n = m->enroll_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
        m->events.push_back("enroll:" + std::to_string(n));
    }
    m->cv.notify_all();
    return 0;
}
static int m8_auth(void *d, uint64_t op_id, uint32_t)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::unique_lock<std::mutex> lk(m->mu);
        m->auth_entered.fetch_add(1, std::memory_order_acq_rel);
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return !m->auth_block.load(std::memory_order_acquire); });
    }
    m->last_auth_op_id.store(op_id, std::memory_order_release);
    m->auth_calls.fetch_add(1, std::memory_order_acq_rel);
    m->cv.notify_all();
    return m->auth_rc.load(std::memory_order_acquire);
}
static int m8_reset_lockout(void *d, const uint8_t[69])
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::unique_lock<std::mutex> lk(m->mu);
        m->reset_lockout_entered.fetch_add(1, std::memory_order_acq_rel);
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return !m->reset_lockout_block.load(std::memory_order_acquire); });
        m->reset_lockout_calls.fetch_add(1, std::memory_order_acq_rel);
    }
    m->cv.notify_all();
    return 0;
}
static int m8_ptr_down(void *d, int32_t, int32_t, uint32_t, uint32_t)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        m->ptr_down_calls.fetch_add(1, std::memory_order_acq_rel);
        m->events.emplace_back("ptr_down");
    }
    m->cv.notify_all();
    return m->ptr_down_rc.load(std::memory_order_acquire);
}
static int m8_ptr_up(void *d)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        m->ptr_up_calls.fetch_add(1, std::memory_order_acq_rel);
        m->events.emplace_back("ptr_up");
    }
    m->cv.notify_all();
    return 0;
}
static bool m8_is_alive(void *d)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::unique_lock<std::mutex> lk(m->mu);
        m->is_alive_entered.fetch_add(1, std::memory_order_acq_rel);
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return !m->is_alive_block.load(std::memory_order_acquire); });
    }
    bool a = m->alive.load(std::memory_order_acquire);
    m->is_alive_exited.fetch_add(1, std::memory_order_acq_rel);
    m->cv.notify_all();
    return a;
}
static int m8_cancel(void *d)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        m->cancel_calls.fetch_add(1, std::memory_order_acq_rel);
        m->events.emplace_back("cancel");
    }
    m->cv.notify_all();
    if (m->cancel_fail_once.exchange(false, std::memory_order_acq_rel)) {
        return -EIO;
    }
    return 0;
}
static uint64_t m8_gen_chal(void *d)
{
    auto *m = static_cast<MockHalR8 *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    if (m->gen_chal_idx < m->gen_chals.size()) {
        return m->gen_chals[m->gen_chal_idx++];
    }
    return 0x9000ULL + static_cast<uint64_t>(m->gen_chal_idx++);
}
static int m8_revoke_chal(void *d, uint64_t chal)
{
    auto *m = static_cast<MockHalR8 *>(d);
    char buf[48];
    std::snprintf(buf, sizeof(buf), "revoke:%llx", static_cast<unsigned long long>(chal));
    {
        std::lock_guard<std::mutex> lk(m->mu);
        m->revoked_chals.push_back(chal);
        m->events.emplace_back(buf);
    }
    m->cv.notify_all();
    return 0;
}
static int m8_reset_session(void *d)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::unique_lock<std::mutex> lk(m->mu);
        m->reset_session_entered.fetch_add(1, std::memory_order_acq_rel);
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return !m->reset_session_block.load(std::memory_order_acquire); });
        m->reset_session_calls.fetch_add(1, std::memory_order_acq_rel);
        m->events.emplace_back("reset_session");
    }
    m->cv.notify_all();
    return 0;
}
static int m8_remove(void *d, const uint32_t *fids, uint32_t cnt)
{
    auto *m = static_cast<MockHalR8 *>(d);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        m->remove_entered.fetch_add(1, std::memory_order_acq_rel);
    }
    m->cv.notify_all();
    uint32_t delay = m->remove_delay_ms.load(std::memory_order_acquire);
    if (delay > 0u) sleep_ms_r8(delay);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        for (uint32_t i = 0; i < cnt; ++i) m->removed_fids.push_back(fids[i]);
        m->remove_calls.fetch_add(1, std::memory_order_acq_rel);
    }
    m->cv.notify_all();
    return 0;
}
static int m8_enum(void *) { return 0; }

static struct dijun_goodix_hal_test_ops make_ops(MockHalR8 *m)
{
    struct dijun_goodix_hal_test_ops ops {};
    ops.driver_ctx = m;
    ops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    ops.simulated_mfp_pid = 4639;
    ops.open_hal = m8_open;
    ops.close_hal = m8_close;
    ops.enroll = m8_enroll;
    ops.authenticate = m8_auth;
    ops.cancel = m8_cancel;
    ops.remove = m8_remove;
    ops.reset_lockout = m8_reset_lockout;
    ops.pointer_down = m8_ptr_down;
    ops.pointer_up = m8_ptr_up;
    ops.is_alive = m8_is_alive;
    ops.enumerate = m8_enum;
    return ops;
}

static bool enroll_one_r8(int cfd, MockHalR8 *m, uint32_t seq, uint64_t sched, uint32_t hw_fid, uint64_t *out_tid)
{
    int enroll_before = m->enroll_calls.load(std::memory_order_acquire);
    struct dijun_fp_enroll_req er {};
    er.schedule_id = sched; er.user_id = 100u; er.total_steps = 1u; er.challenge = 0x100ULL + sched;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, seq, &er, sizeof(er)) != 0) {
        return false;
    }
    struct dijun_sc_hdr hdr {};
    uint8_t buf[1024];
    if (dijun_fp_sock_recv(cfd, &hdr, buf, sizeof(buf), 1500) != 0 || hdr.status != 0) return false;
    for (int w = 0; w < 200 && m->enroll_calls.load(std::memory_order_acquire) <= enroll_before; ++w) sleep_ms_r8(5u);
    struct dijun_goodix_hal_evt ev {};
    ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS; ev.hw_fid = hw_fid; ev.remaining = 0u;
    m->emit(ev);
    for (int i = 0; i < 8; ++i) {
        if (dijun_fp_sock_recv(cfd, &hdr, buf, sizeof(buf), 1500) != 0) return false;
        if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT && hdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt aev {};
            std::memcpy(&aev, buf, sizeof(aev));
            if (aev.evt_kind == DIJUN_FP_EVT_RESULT) {
                if (out_tid) *out_tid = aev.template_id;
                return aev.result_or_tip_code == 0 && aev.template_id != 0ULL;
            }
        }
    }
    return false;
}

static void test_r2_h6_2_empty_cached_tmpls(const std::string &base)
{
    /* 2a: Clean wipe (ENOENT fp_state.bin) + pre-enumerated TA orphans -> pruned */
    {
        std::string dir = base + "/r2a", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        std::string dlog = sdir + "/diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R2a: start bridge");
        m.emit_enum({0x1111u, 0x2222u});
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R2a: connect");
        struct dijun_fp_delete_req dr {};
        dr.template_count = 0u;
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr) == 0,
                  "R2a: SetCachedTemplates([]) returns 0");
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ok = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.removed_fids.size() == 2u; });
            EXPECT_R8(ok && m.removed_fids[0] == 0x1111u && m.removed_fids[1] == 0x2222u,
                      "R2a: clean wipe pruned both TA orphan fids");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        std::string log = read_text_r8(dlog);
        EXPECT_R8(log.find("state_missing_clean_boot") != std::string::npos &&
                  log.find("set_cached_tmpls_empty_clean") != std::string::npos,
                  "R2a: diag logged clean boot empty reconcile");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 2b: Clean wipe + SetCachedTemplates([]) BEFORE late ENUMERATED -> pruned */
    {
        std::string dir = base + "/r2b", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R2b: start bridge");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R2b: connect");
        struct dijun_fp_delete_req dr {};
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr) == 0,
                  "R2b: SetCachedTemplates([]) before enum returns 0");
        m.emit_enum({0x3333u});
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ok = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.removed_fids.size() == 1u; });
            EXPECT_R8(ok && m.removed_fids[0] == 0x3333u, "R2b: late TA enum pruned orphan after clean empty sync");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }

    /* 2c: Corrupt fp_state.bin -> Fail-Closed (does NOT prune TA orphan) */
    {
        std::string dir = base + "/r2c", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        std::string stf = sdir + "/fp_state.bin";
        int fd = open(stf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { const char bad[] = "BADSTATE"; (void)write(fd, bad, sizeof(bad)); close(fd); }
        std::string dlog = sdir + "/diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R2c: start bridge");
        m.emit_enum({0x4444u});
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R2c: connect");
        struct dijun_fp_delete_req dr {};
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr) == 0,
                  "R2c: SetCachedTemplates([]) returns 0");
        sleep_ms_r8(80u);
        EXPECT_R8(m.remove_calls.load() == 0, "R2c: corrupt state stayed Fail-Closed (0 removes)");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        std::string log = read_text_r8(dlog);
        EXPECT_R8(log.find("state_ok=0") != std::string::npos, "R2c: diag logged state_ok=0");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 2d: EACCES fp_state.bin (non-root) -> Fail-Closed */
    if (geteuid() != 0) {
        std::string dir = base + "/r2d", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        std::string stf = sdir + "/fp_state.bin";
        int fd = open(stf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0000);
        if (fd >= 0) close(fd);
        (void)chmod(stf.c_str(), 0000);
        std::string dlog = sdir + "/diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R2d: start bridge");
        m.emit_enum({0x5555u});
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R2d: connect");
        struct dijun_fp_delete_req dr {};
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr);
        sleep_ms_r8(80u);
        EXPECT_R8(m.remove_calls.load() == 0, "R2d: EACCES state stayed Fail-Closed (0 removes)");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        (void)chmod(stf.c_str(), 0600);
        std::string log = read_text_r8(dlog);
        EXPECT_R8(log.find("state_open_failed") != std::string::npos &&
                  log.find("state_ok=0") != std::string::npos,
                  "R2d: diag logged state_open_failed and state_ok=0");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 2e: local_cnt > 0 -> anti-wipe guard preserved */
    {
        std::string dir = base + "/r2e", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R2e: start bridge");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R2e: connect");
        uint64_t tid = 0;
        CHECK_R8(enroll_one_r8(cfd, &m, 1u, 10ULL, 0x6666u, &tid), "R2e: enroll one");
        m.emit_enum({0x6666u});
        struct dijun_fp_delete_req dr {};
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 2u, &dr, sizeof(dr), nullptr, 0, nullptr);
        sleep_ms_r8(80u);
        EXPECT_R8(m.remove_calls.load() == 0, "R2e: non-empty local_cnt protected against empty sync");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }
}

struct PropWorkerArg {
    std::string spath;
    uint32_t seq;
    int rc;
    uint64_t elapsed_ms;
};

static void *prop_worker_fn(void *raw)
{
    auto *a = static_cast<PropWorkerArg *>(raw);
    uint64_t t0 = mono_ms_r8();
    int fd = connect_seq_r8(a->spath);
    if (fd < 0) { a->rc = -ECONNREFUSED; a->elapsed_ms = mono_ms_r8() - t0; return nullptr; }
    struct dijun_fp_prop_req pq {};
    struct dijun_fp_prop_resp pr {};
    a->rc = rpc_seq_r8(fd, DIJUN_FP_OP_GET_PROPERTY, a->seq, &pq, sizeof(pq), &pr, sizeof(pr), nullptr);
    close(fd);
    a->elapsed_ms = mono_ms_r8() - t0;
    return nullptr;
}

static void test_r3_h6_4_nonblocking_get_property(const std::string &base)
{
    std::string dir = base + "/r3", sdir = dir + "/st";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
    std::string dlog = sdir + "/diag.log";
    setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
    MockHalR8 m;
    m.remove_delay_ms.store(380u, std::memory_order_release);
    auto ops = make_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R3: start bridge");
    std::string spath = dir + "/fp.v1";
    int cfd = connect_seq_r8(spath);
    CHECK_R8(cfd >= 0, "R3: connect");
    uint64_t tid = 0;
    CHECK_R8(enroll_one_r8(cfd, &m, 1u, 20ULL, 0x7777u, &tid), "R3: enroll one");

    struct dijun_fp_delete_req dr {};
    dr.template_count = 1u; dr.template_ids[0] = tid;
    uint64_t dt0 = mono_ms_r8();
    EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_DELETE, 2u, &dr, sizeof(dr), nullptr, 0, nullptr) == 0,
              "R3: DELETE RPC returns 0 immediately");
    EXPECT_R8(mono_ms_r8() - dt0 < 200u, "R3: DELETE ACK not blocked by slow HAL remove");

    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool entered = m.cv.wait_for(lk, std::chrono::milliseconds(1000),
                                     [&]() { return m.remove_entered.load() >= 1; });
        CHECK_R8(entered, "R3: hal_work_th entered slow remove()");
    }

    /* Fire 4 concurrent GetProperty calls while remove() is sleeping 380 ms */
    pthread_t th[4];
    PropWorkerArg args[4];
    uint64_t pt0 = mono_ms_r8();
    for (int i = 0; i < 4; ++i) {
        args[i] = { spath, static_cast<uint32_t>(100 + i), -1, 0 };
        CHECK_R8(pthread_create(&th[i], nullptr, prop_worker_fn, &args[i]) == 0, "R3: spawn prop worker");
    }
    (void)dijun_fp_bridge_get_nl_fd_for_test(br);
    for (int i = 0; i < 4; ++i) (void)pthread_join(th[i], nullptr);
    uint64_t wall = mono_ms_r8() - pt0;
    bool all_fast = true;
    for (int i = 0; i < 4; ++i) {
        if (args[i].rc != 0 || args[i].elapsed_ms >= 220u) all_fast = false;
    }
    EXPECT_R8(all_fast && wall < 250u,
              "R3: all 4 concurrent GetProperty completed < 220 ms while remove() blocked 380 ms");
    EXPECT_R8(m.remove_calls.load() == 0, "R3: remove() was still blocked when GetProperty returned");

    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool done = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                  [&]() { return m.remove_calls.load() >= 1; });
        EXPECT_R8(done, "R3: slow remove() finished cleanly");
    }

    /* Disconnect cancel offloaded to hal_work_th */
    int afd = connect_seq_r8(spath);
    CHECK_R8(afd >= 0, "R3: connect auth");
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 99ULL; ar.challenge = 0x55AAULL;
    (void)rpc_seq_r8(afd, DIJUN_FP_OP_AUTHENTICATE, 3u, &ar, sizeof(ar), nullptr, 0, nullptr);
    close(afd);
    sleep_ms_r8(80u);

    close(cfd);
    dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    std::string log = read_text_r8(dlog);
    EXPECT_R8(log.find("hal_work_slow kind=def") != std::string::npos, "R3: hal_work_slow diag logged");
    unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

static void test_r4_h6_5_mfp_props()
{
    for (int mode = 0; mode < 2; ++mode) {
        const struct dijun_fp_prop_kv *list = nullptr;
        size_t cnt = 0;
        dijun_fp_get_mfp_props(mode == 0, &list, &cnt);
        bool found_false = false;
        for (size_t i = 0; i < cnt; ++i) {
            if (std::strcmp(list[i].name, "ro.hardware.fp.anti_auth_inpocket") == 0) {
                found_false = (std::strcmp(list[i].value, "false") == 0);
            }
        }
        EXPECT_R8(found_false, mode == 0 ? "R4: minimal anti_auth_inpocket=false" : "R4: full anti_auth_inpocket=false");
    }
}

static bool wait_async_result_r8(int fd, struct dijun_fp_async_evt *out, int timeout_ms = 1500)
{
    uint64_t end = mono_ms_r8() + static_cast<uint64_t>(timeout_ms);
    while (mono_ms_r8() < end) {
        int rem = static_cast<int>(end - mono_ms_r8());
        if (rem <= 0) rem = 1;
        struct dijun_sc_hdr hdr {};
        uint8_t buf[1024];
        if (dijun_fp_sock_recv(fd, &hdr, buf, sizeof(buf), rem) != 0) return false;
        if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT && hdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt aev {};
            std::memcpy(&aev, buf, sizeof(aev));
            if (aev.evt_kind == DIJUN_FP_EVT_RESULT) {
                if (out) *out = aev;
                return true;
            }
        }
    }
    return false;
}

static void test_r5_p1_1_and_p2_5_state_dir_and_symlink(const std::string &base)
{
    /* 5a: Missing state_dir -> Fail-Closed (state_clean_or_loaded=false, no remove, no save) */
    {
        std::string dir = base + "/r5a", missing = dir + "/no_such_dir", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = missing.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R5a: start bridge");
        m.emit_enum({0x9101u});
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R5a: connect");
        struct dijun_fp_delete_req dr {};
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr) == 0,
                  "R5a: empty cached tmpls rpc ok");
        sleep_ms_r8(80u);
        EXPECT_R8(m.remove_calls.load() == 0, "R5a: missing state_dir stayed Fail-Closed (0 removes)");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        std::string log = read_text_r8(dlog);
        EXPECT_R8(log.find("state_missing_unclean") != std::string::npos &&
                  log.find("state_preserve_unclean_skip_save") != std::string::npos &&
                  log.find("state_ok=0") != std::string::npos,
                  "R5a: diag logged missing_unclean + skip_save + state_ok=0");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 5b: Dangling symlink fp_state.bin -> rejected by O_NOFOLLOW/lstat, NOT overwritten */
    {
        std::string dir = base + "/r5b", sdir = dir + "/st", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        std::string stf = sdir + "/fp_state.bin";
        EXPECT_R8(symlink("/nonexistent_dijun_fp_target", stf.c_str()) == 0, "R5b: create dangling symlink");
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R5b: start bridge");
        m.emit_enum({0x9102u});
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R5b: connect");
        struct dijun_fp_delete_req dr {};
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr);
        sleep_ms_r8(80u);
        EXPECT_R8(m.remove_calls.load() == 0, "R5b: dangling symlink stayed Fail-Closed (0 removes)");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        struct stat lst {};
        EXPECT_R8(lstat(stf.c_str(), &lst) == 0 && S_ISLNK(lst.st_mode),
                  "R5b: dangling symlink preserved untouched (not overwritten)");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 5c: P2-5 corrupt fp_state.bin is NOT overwritten across restart -> second boot stays Fail-Closed */
    {
        std::string dir = base + "/r5c", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        std::string stf = sdir + "/fp_state.bin";
        int fd = open(stf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { const char bad[] = "BADSTATE"; (void)write(fd, bad, 8); close(fd); }
        for (int boot = 0; boot < 2; ++boot) {
            MockHalR8 m;
            auto ops = make_ops(&m);
            struct dijun_fp_bridge_cfg cfg {};
            cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
            cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
            struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
            CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R5c: start bridge");
            m.emit_enum({0x9103u});
            int cfd = connect_seq_r8(dir + "/fp.v1");
            CHECK_R8(cfd >= 0, "R5c: connect");
            struct dijun_fp_delete_req dr {};
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr);
            sleep_ms_r8(60u);
            EXPECT_R8(m.remove_calls.load() == 0,
                      boot == 0 ? "R5c: boot1 corrupt state 0 removes" : "R5c: boot2 corrupt state still 0 removes");
            close(cfd);
            dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
            struct stat st {};
            EXPECT_R8(stat(stf.c_str(), &st) == 0 && st.st_size == 8,
                      "R5c: corrupt fp_state.bin preserved (8 B)");
        }
    }

    /* 5d: Clean ENOENT with existing R_OK|X_OK dir -> saved & prunes orphan */
    {
        std::string dir = base + "/r5d", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R5d: start bridge");
        struct stat st {};
        EXPECT_R8(stat((sdir + "/fp_state.bin").c_str(), &st) == 0 && st.st_size > 0,
                  "R5d: clean boot saved initial fp_state.bin");
        m.emit_enum({0x9104u});
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R5d: connect");
        struct dijun_fp_delete_req dr {};
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 1u, &dr, sizeof(dr), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ok = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.removed_fids.size() == 1u; });
            EXPECT_R8(ok && m.removed_fids[0] == 0x9104u, "R5d: clean boot pruned orphan");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }
}

static void test_r6_p1_2_hal_q_overflow_policy(const std::string &base)
{
    /* 6a: Full 32-slot queue of critical RESET_LOCKOUT -> SCREEN/PTR_DOWN/REMOVE/AUTH/ENROLL overflow */
    {
        std::string dir = base + "/r6a", sdir = dir + "/st", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R6a: start bridge");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R6a: connect");
        uint32_t seq = 1u;
        uint64_t tid = 0;
        CHECK_R8(enroll_one_r8(cfd, &m, seq++, 601ULL, 0xAA01u, &tid), "R6a: enroll one");
        /* Enable blind mode so screen-off touch generates DEF_HAL_PTR_DOWN */
        struct dijun_fp_screen_cmd_req bm {};
        bm.command_id = DIJUN_FP_CMD_BLIND_MODE_ON;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &bm, sizeof(bm), nullptr, 0, nullptr);

        /* Hold hal_work_th inside reset_lockout */
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        CHECK_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr) == 0,
                 "R6a: blocker unlock rpc");
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                     [&]() { return m.reset_lockout_entered.load() >= 1; });
            CHECK_R8(ent, "R6a: hal_work_th blocked in reset_lockout");
        }
        /* Fill all 32 ring slots with critical DEF_HAL_RESET_LOCKOUT */
        for (int i = 0; i < 32; ++i) {
            CHECK_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr) == 0,
                     "R6a: fill critical slot");
        }
        /* Overflow 1: SCREEN_OFF -> drop new to pending (must NOT evict any critical slot) */
        struct dijun_fp_screen_cmd_req soff {};
        soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr);
        /* Overflow 2: PTR_DOWN + PTR_UP -> drop new PTR_DOWN cleanly, no orphan PTR_UP */
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        /* Overflow 3: DELETE -> routed to pending_orphan_remove_fids */
        struct dijun_fp_delete_req dr {};
        dr.template_count = 1u; dr.template_ids[0] = tid;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_DELETE, seq++, &dr, sizeof(dr), nullptr, 0, nullptr);
        /* Overflow 4: AUTH -> immediate hal_q_full reject + ACTIVE_OP cleared */
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 602ULL; ar.challenge = 0x602ULL;
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr) == 0,
                  "R6a: overflow auth ack");
        struct dijun_fp_async_evt aev {};
        EXPECT_R8(wait_async_result_r8(cfd, &aev, 1000) && aev.result_or_tip_code != 0 && aev.schedule_id == 602ULL,
                  "R6a: overflow auth rejected immediately");
        struct dijun_fp_hw_status_resp hs {};
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_GET_HW_STATUS, seq++, nullptr, 0, &hs, sizeof(hs), nullptr) == 0 &&
                  (hs.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) == 0u,
                  "R6a: overflow auth cleared ACTIVE_OP");
        /* Overflow 5: ENROLL -> immediate hal_q_full reject + ACTIVE_OP cleared */
        struct dijun_fp_enroll_req er {};
        er.schedule_id = 603ULL; er.user_id = 100u; er.total_steps = 1u; er.challenge = 0x603ULL;
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_ENROLL_START, seq++, &er, sizeof(er), nullptr, 0, nullptr) == 0,
                  "R6a: overflow enroll ack");
        EXPECT_R8(wait_async_result_r8(cfd, &aev, 1000) && aev.result_or_tip_code != 0 && aev.schedule_id == 603ULL,
                  "R6a: overflow enroll rejected immediately");
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_GET_HW_STATUS, seq++, nullptr, 0, &hs, sizeof(hs), nullptr) == 0 &&
                  (hs.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) == 0u,
                  "R6a: overflow enroll cleared ACTIVE_OP");

        /* Release blocker and verify ALL 33 reset_lockout + routed REMOVE executed, 0 orphan PTR_UP */
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 33 && m.removed_fids.size() == 1u; });
            EXPECT_R8(done, "R6a: all 33 reset_lockout AND routed REMOVE completed (0 critical drops)");
        }
        EXPECT_R8(!m.removed_fids.empty() && m.removed_fids[0] == 0xAA01u, "R6a: removed fid matches 0xAA01");
        EXPECT_R8(m.ptr_up_calls.load() <= m.ptr_down_calls.load(), "R6a: zero orphan ptr_up");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        std::string log = read_text_r8(dlog);
        EXPECT_R8(log.find("drop_new_to_pending") != std::string::npos &&
                  log.find("drop_new_sync_sent") != std::string::npos &&
                  log.find("routed=pending_orphan") != std::string::npos &&
                  log.find("reason=hal_q_full") != std::string::npos,
                  "R6a: diag logged all overflow routes");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 6b: Overflow CANCEL routed to pending_q_cancel_hal and executed when worker unblocks */
    {
        std::string dir = base + "/r6b", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R6b: start bridge");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R6b: connect");
        uint32_t seq = 1u;
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 610ULL; ar.challenge = 0x610ULL;
        CHECK_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr) == 0, "R6b: auth");
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool aok = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; });
            CHECK_R8(aok, "R6b: auth active in HAL");
        }
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                     [&]() { return m.reset_lockout_entered.load() >= 1; });
            CHECK_R8(ent, "R6b: worker blocked");
        }
        for (int i = 0; i < 32; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 610ULL;
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr) == 0,
                  "R6b: overflow cancel ack");
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 33 && m.cancel_calls.load() >= 1; });
            EXPECT_R8(done, "R6b: overflow cancel executed AND all 33 reset_lockout preserved");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }

    /* 6c: Stale DEF_HAL_AUTH reclaimed when queue is full */
    {
        std::string dir = base + "/r6c", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R6c: start bridge");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R6c: connect");
        uint32_t seq = 1u;
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                     [&]() { return m.reset_lockout_entered.load() >= 1; });
            CHECK_R8(ent, "R6c: worker blocked");
        }
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 620ULL; ar.challenge = 0x620ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 620ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
        for (int i = 0; i < 31; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 32; });
            EXPECT_R8(done && m.auth_calls.load() == 0, "R6c: stale auth reclaimed without calling HAL");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }
}

static void test_r7_p1_3_blocking_is_alive_nonblocking_loop(const std::string &base)
{
    std::string dir = base + "/r7", sdir = dir + "/st";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
    MockHalR8 m;
    m.is_alive_block.store(true, std::memory_order_release);
    auto ops = make_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R7: start bridge");
    int cfd = connect_seq_r8(dir + "/fp.v1");
    CHECK_R8(cfd >= 0, "R7: connect");
    struct dijun_fp_hw_status_resp hs {};
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_GET_HW_STATUS, 1u, nullptr, 0, &hs, sizeof(hs), nullptr);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                 [&]() { return m.is_alive_entered.load() >= 1; });
        CHECK_R8(ent, "R7: hal_work_th entered blocking is_alive");
    }
    /* While is_alive is blocked, b->mu and bridge_event_loop must stay completely unlocked & fast */
    uint64_t t0 = mono_ms_r8();
    (void)dijun_fp_bridge_get_nl_fd_for_test(br); /* acquires b->mu directly */
    struct dijun_fp_prop_req pq {};
    struct dijun_fp_prop_resp pr {};
    struct dijun_fp_info_resp inf {};
    int r1 = rpc_seq_r8(cfd, DIJUN_FP_OP_GET_PROPERTY, 2u, &pq, sizeof(pq), &pr, sizeof(pr), nullptr, 500);
    int r2 = rpc_seq_r8(cfd, DIJUN_FP_OP_GET_EXECUTOR_INFO, 3u, nullptr, 0, &inf, sizeof(inf), nullptr, 500);
    int r3 = rpc_seq_r8(cfd, DIJUN_FP_OP_GET_HW_STATUS, 4u, nullptr, 0, &hs, sizeof(hs), nullptr, 500);
    uint64_t elapsed = mono_ms_r8() - t0;
    EXPECT_R8(r1 == 0 && r2 == 0 && r3 == 0 && elapsed < 150u && m.is_alive_exited.load() == 0,
              "R7: GetProperty/GetExecutorInfo/GetHwStatus + b->mu lock returned fast while is_alive blocked");

    /* Now report dead and release gate -> bridge clears mfp_aidl_ready */
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.alive.store(false, std::memory_order_release);
        m.open_rc.store(-EIO, std::memory_order_release);
        m.is_alive_block.store(false, std::memory_order_release);
    }
    m.cv.notify_all();
    bool cleared = false;
    for (int w = 0; w < 100; ++w) {
        if (rpc_seq_r8(cfd, DIJUN_FP_OP_GET_HW_STATUS, static_cast<uint32_t>(10 + w),
                       nullptr, 0, &hs, sizeof(hs), nullptr) == 0 && hs.mfp_aidl_ready == 0u) {
            cleared = true;
            break;
        }
        sleep_ms_r8(10u);
    }
    EXPECT_R8(cleared, "R7: dead result from async is_alive cleared mfp_aidl_ready");
    close(cfd);
    dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
}

static void test_r8_p1_4_opgen_nohal_orphan_ptrup_and_stop(const std::string &base)
{
    /* 8a: Queued auth superseded by CANCEL + newer auth -> old op skipped via op_gen guard */
    {
        std::string dir = base + "/r8a", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R8a: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R8a: connect");
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, 1u, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                     [&]() { return m.reset_lockout_entered.load() >= 1; });
            CHECK_R8(ent, "R8a: blocked");
        }
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 810ULL; ar.challenge = 0x810ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0, nullptr);
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 810ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, 3u, &cr, sizeof(cr), nullptr, 0, nullptr);
        ar.schedule_id = 811ULL; ar.challenge = 0x811ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, 4u, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ok = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() >= 1; });
            EXPECT_R8(ok && m.auth_calls.load() == 1 && m.last_auth_op_id.load() == 0x811ULL,
                      "R8a: superseded auth 810 skipped; only auth 811 reached HAL");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }

    /* 8b: Auth enqueued with need_reprobe=false when HAL dies & reprobe fails -> explicit reject */
    {
        std::string dir = base + "/r8b", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R8b: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R8b: connect");
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, 1u, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                     [&]() { return m.reset_lockout_entered.load() >= 1; });
            CHECK_R8(ent, "R8b: blocked");
        }
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 820ULL; ar.challenge = 0x820ULL;
        CHECK_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0, nullptr) == 0,
                 "R8b: auth ack");
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.alive.store(false, std::memory_order_release);
            m.open_rc.store(-EIO, std::memory_order_release);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        struct dijun_fp_async_evt aev {};
        EXPECT_R8(wait_async_result_r8(cfd, &aev, 1500) && aev.result_or_tip_code != 0 && aev.schedule_id == 820ULL,
                  "R8b: auth received explicit reject when HAL became unavailable");
        struct dijun_fp_hw_status_resp hs {};
        EXPECT_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_GET_HW_STATUS, 3u, nullptr, 0, &hs, sizeof(hs), nullptr) == 0 &&
                  (hs.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) == 0u && m.auth_calls.load() == 0,
                  "R8b: ACTIVE_OP cleared and 0 HAL auth calls");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }

    /* 8c: replay_ptr_down + lift before authenticate completes -> 0 orphan onPointerUp */
    {
        std::string dir = base + "/r8c", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockHalR8 m;
        m.auth_block.store(true, std::memory_order_release);
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R8c: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R8c: connect");
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, 1u, &tr, sizeof(tr), nullptr, 0, nullptr);
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 830ULL; ar.challenge = 0x830ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_entered.load() >= 1; });
            CHECK_R8(ent, "R8c: auth entered while finger down");
        }
        /* Lift before replay runs */
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, 3u, &tr, sizeof(tr), nullptr, 0, nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.auth_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; });
            CHECK_R8(done, "R8c: auth finished");
        }
        sleep_ms_r8(50u);
        EXPECT_R8(m.ptr_down_calls.load() == 0 && m.ptr_up_calls.load() == 0,
                  "R8c: replay skipped on lift and 0 orphan onPointerUp emitted");
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
    }

    /* 8d: Concurrent auth failure emission vs dijun_fp_bridge_stop (ASan/TSan fd-lifetime test) */
    {
        std::string dir = base + "/r8d", sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        for (int it = 0; it < 10; ++it) {
            MockHalR8 m;
            m.auth_rc.store(-EIO, std::memory_order_release);
            m.auth_block.store(true, std::memory_order_release);
            auto ops = make_ops(&m);
            struct dijun_fp_bridge_cfg cfg {};
            cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
            cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
            struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
            CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R8d: start");
            int cfd = connect_seq_r8(dir + "/fp.v1");
            CHECK_R8(cfd >= 0, "R8d: connect");
            struct dijun_fp_auth_req ar {};
            ar.schedule_id = 840ULL + static_cast<uint64_t>(it); ar.challenge = 0x840ULL + static_cast<uint64_t>(it);
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar), nullptr, 0, nullptr);
            {
                std::unique_lock<std::mutex> lk(m.mu);
                bool ent = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                         [&]() { return m.auth_entered.load() >= 1; });
                CHECK_R8(ent, "R8d: auth entered");
            }
            auto release_fn = +[](void *raw) -> void * {
                auto *mm = static_cast<MockHalR8 *>(raw);
                sleep_ms_r8(1u);
                {
                    std::lock_guard<std::mutex> lk(mm->mu);
                    mm->auth_block.store(false, std::memory_order_release);
                }
                mm->cv.notify_all();
                return nullptr;
            };
            pthread_t rth;
            CHECK_R8(pthread_create(&rth, nullptr, release_fn, &m) == 0, "R8d: spawn releaser");
            dijun_fp_bridge_stop(br);
            (void)pthread_join(rth, nullptr);
            close(cfd);
            dijun_fp_bridge_destroy(br);
        }
        EXPECT_R8(true, "R8d: 10/10 concurrent auth-fail vs bridge_stop clean under ASan/TSan");
    }
}

struct MockMpaySrvR8 {
    int lfd = -1;
    std::string path;
    pthread_t th {};
    bool started = false;
    std::mutex mu;
    std::condition_variable cv;
    bool stop_req = false;
    int hold_target_idx = 0; /* 0 = never hold, >=1 = hold that 1-based connection until released */
    bool hold_release = false;
    int accepted = 0;

    static void *run(void *raw)
    {
        auto *s = static_cast<MockMpaySrvR8 *>(raw);
        for (;;) {
            {
                std::lock_guard<std::mutex> lk(s->mu);
                if (s->stop_req) break;
            }
            struct pollfd pfd { s->lfd, POLLIN, 0 };
            int pr = poll(&pfd, 1, 2);
            if (pr <= 0 || (pfd.revents & POLLIN) == 0) continue;
            int c = accept4(s->lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) continue;
            std::unique_lock<std::mutex> lk(s->mu);
            s->accepted++;
            int cur = s->accepted;
            s->cv.notify_all();
            if (s->hold_target_idx == cur) {
                s->cv.wait(lk, [&]() { return s->hold_release || s->stop_req; });
                s->hold_release = false;
            }
            lk.unlock();
            close(c);
        }
        return nullptr;
    }

    bool start(const std::string &sock_path)
    {
        path = sock_path;
        unlink(path.c_str());
        lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (lfd < 0) return false;
        struct sockaddr_un sa {};
        sa.sun_family = AF_UNIX;
        std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path.c_str());
        if (bind(lfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0 ||
            listen(lfd, 8) != 0) {
            close(lfd); lfd = -1;
            return false;
        }
        if (pthread_create(&th, nullptr, run, this) != 0) {
            close(lfd); lfd = -1;
            return false;
        }
        started = true;
        return true;
    }

    void stop()
    {
        if (started) {
            {
                std::lock_guard<std::mutex> lk(mu);
                stop_req = true;
                hold_release = true;
            }
            cv.notify_all();
            (void)pthread_join(th, nullptr);
            started = false;
        }
        if (lfd >= 0) { close(lfd); lfd = -1; }
        if (!path.empty()) unlink(path.c_str());
    }
};

static void test_r9_p1_a_overflow_ptrup_not_swallowed_by_cancel(const std::string &base)
{
    std::string dir = base + "/r9", sdir = dir + "/st";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
    MockHalR8 m;
    auto ops = make_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R9: start");
    int cfd = connect_seq_r8(dir + "/fp.v1");
    CHECK_R8(cfd >= 0, "R9: connect");
    uint32_t seq = 1u;
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 901ULL; ar.challenge = 0x901ULL;
    CHECK_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr) == 0, "R9: auth");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; }),
                 "R9: auth active");
    }
    struct dijun_fp_touch_req tr {};
    tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.ptr_down_calls.load() == 1; }),
                 "R9: ptr_down active in HAL");
    }
    m.reset_lockout_block.store(true, std::memory_order_release);
    struct dijun_fp_screen_cmd_req ul {};
    ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                               [&]() { return m.reset_lockout_entered.load() >= 1; }), "R9: blocked");
    }
    for (int i = 0; i < 32; ++i) {
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
    }
    /* PTR_UP overflows into pending_q_ptr_up and clears hal_ptr_down_sent; CANCEL then overflows with need_ptr_up=0 */
    tr.is_down = 0u;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = 901ULL;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.reset_lockout_block.store(false, std::memory_order_release);
    }
    m.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                  [&]() { return m.reset_lockout_calls.load() == 33 &&
                                                 m.ptr_up_calls.load() == 1 && m.cancel_calls.load() == 1; });
        EXPECT_R8(done, "R9: both overflow ptr_up and cancel executed");
        int up_idx = -1, can_idx = -1;
        for (size_t i = 0; i < m.events.size(); ++i) {
            if (m.events[i] == "ptr_up" && up_idx < 0) up_idx = static_cast<int>(i);
            if (m.events[i] == "cancel" && can_idx < 0) can_idx = static_cast<int>(i);
        }
        EXPECT_R8(up_idx >= 0 && can_idx >= 0 && up_idx < can_idx,
                  "R9: overflow ptr_up emitted strictly before cancel");
    }
    close(cfd);
    dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
}

static void test_r10_p1_b_cancel_inversion_op2_and_revoke(const std::string &base)
{
    /* 10a: Stale PTR_DOWN purged on CANCEL, skipped on op end, and screen-off blind prewarm still works */
    {
        std::string dir = base + "/r10a", sdir = dir + "/st", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R10a: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R10a: connect");
        uint32_t seq = 1u;
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 1001ULL; ar.challenge = 0x1001ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; }),
                     "R10a: auth1 active");
        }
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                   [&]() { return m.reset_lockout_entered.load() >= 1; }), "R10a: blocked");
        }
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        for (int i = 0; i < 31; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 1001ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 32 && m.cancel_calls.load() == 1; });
            EXPECT_R8(done && m.ptr_down_calls.load() == 0 && m.ptr_up_calls.load() == 0,
                      "R10a: stale PTR_DOWN purged on cancel (0 ptr_down/ptr_up)");
        }
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);

        /* Also verify execute_deferred_hal skipped_stale_op when op ends without CANCEL */
        ar.schedule_id = 1002ULL; ar.challenge = 0x1002ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 2; }),
                     "R10a: auth2 active");
        }
        m.reset_lockout_block.store(true, std::memory_order_release);
        int rl_ent_before = m.reset_lockout_entered.load();
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                   [&]() { return m.reset_lockout_entered.load() > rl_ent_before; }), "R10a: blocked2");
        }
        tr.is_down = 1u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        struct dijun_goodix_hal_evt fev {};
        fev.type = DIJUN_GHAL_EVT_ERROR; fev.code = 1;
        m.emit(fev);
        struct dijun_fp_async_evt aev {};
        (void)wait_async_result_r8(cfd, &aev, 1000);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        sleep_ms_r8(40u);
        EXPECT_R8(m.ptr_down_calls.load() == 0 && m.ptr_up_calls.load() == 0,
                  "R10a: queued PTR_DOWN skipped after op ended via error");
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);

        /* Screen-off blind-unlock pre-warm must STILL dispatch after op_gen > 0 */
        struct dijun_fp_screen_cmd_req bm {};
        bm.command_id = DIJUN_FP_CMD_BLIND_MODE_ON;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &bm, sizeof(bm), nullptr, 0, nullptr);
        struct dijun_fp_screen_cmd_req soff {};
        soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr);
        tr.is_down = 1u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            EXPECT_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.ptr_down_calls.load() == 1; }),
                      "R10a: screen-off blind-unlock prewarm PTR_DOWN still dispatched when op_gen > 0");
        }
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            EXPECT_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.ptr_up_calls.load() == 1; }),
                      "R10a: blind-unlock prewarm PTR_UP paired");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        std::string log = read_text_r8(dlog);
        EXPECT_R8(log.find("reason=cancel_purge") != std::string::npos &&
                  log.find("reason=skipped_stale_op") != std::string::npos,
                  "R10a: diag logged cancel_purge and skipped_stale_op");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 10b: Overflow CANCEL of enroll op1 flushed while op2 is accepted (in mpay barrier) -> revoke C1, keep C2 */
    {
        std::string dir = base + "/r10b", sdir = dir + "/st", msock = dir + "/mpay.sock";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        MockMpaySrvR8 mpay;
        CHECK_R8(mpay.start(msock), "R10b: start mock mpay");
        MockHalR8 m;
        m.gen_chals = { 0xC1111ULL, 0xC2222ULL };
        auto ops = make_ops(&m);
        ops.generate_challenge = m8_gen_chal;
        ops.revoke_challenge = m8_revoke_chal;
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.mpay_host_ctl_sock = msock.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R10b: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R10b: connect");
        uint32_t seq = 1u;
        struct dijun_fp_enroll_req er {};
        er.schedule_id = 1011ULL; er.user_id = 100u; er.total_steps = 2u; er.challenge = 0x11ULL;
        CHECK_R8(rpc_seq_r8(cfd, DIJUN_FP_OP_ENROLL_START, seq++, &er, sizeof(er), nullptr, 0, nullptr) == 0,
                 "R10b: enroll1 ack");
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.enroll_calls.load() == 1; }),
                     "R10b: enroll1 dispatched");
        }
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                   [&]() { return m.reset_lockout_entered.load() >= 1; }), "R10b: blocked");
        }
        for (int i = 0; i < 32; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 1011ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
        /* Hold op2 inside mpay_send_host_preempt_notify (b->op.active==true, op2 not yet enqueued/dispatched) */
        {
            std::lock_guard<std::mutex> lk(mpay.mu);
            mpay.hold_target_idx = mpay.accepted + 1;
            mpay.hold_release = false;
        }
        er.schedule_id = 1012ULL; er.challenge = 0x22ULL;
        CHECK_R8(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START,
                                    seq++, &er, sizeof(er)) == 0, "R10b: send enroll2");
        {
            std::unique_lock<std::mutex> lk(mpay.mu);
            CHECK_R8(mpay.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                      [&]() { return mpay.accepted >= mpay.hold_target_idx; }),
                     "R10b: enroll2 paused inside mpay barrier with op.active==true");
        }
        /* Release worker while op2 is active in bridge -> drain must immediately flush op1 cancel + revoke C1! */
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        bool flushed_during_op2 = false;
        {
            std::unique_lock<std::mutex> lk(m.mu);
            flushed_during_op2 = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() {
                return m.cancel_calls.load() == 1 && m.revoked_chals.size() == 1u &&
                       m.reset_lockout_calls.load() >= 2;
            });
        }
        {
            std::lock_guard<std::mutex> lk(mpay.mu);
            mpay.hold_release = true;
        }
        mpay.cv.notify_all();
        EXPECT_R8(flushed_during_op2, "R10b: op1 cancel + revoke C1 flushed during op2 pre-dispatch window");
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool e2 = m.cv.wait_for(lk, std::chrono::milliseconds(3000), [&]() {
                return m.enroll_calls.load() == 2 && m.reset_lockout_calls.load() == 33;
            });
            EXPECT_R8(e2, "R10b: enroll2 dispatched after queue drained");
            EXPECT_R8(m.cancel_calls.load() == 1 && m.revoked_chals.size() == 1u &&
                      m.revoked_chals[0] == 0xC1111ULL,
                      "R10b: only C1 revoked and op2 not cancelled");
            int c_idx = -1, r_idx = -1, e2_idx = -1;
            for (size_t i = 0; i < m.events.size(); ++i) {
                if (m.events[i] == "cancel" && c_idx < 0) c_idx = static_cast<int>(i);
                if (m.events[i] == "revoke:c1111" && r_idx < 0) r_idx = static_cast<int>(i);
                if (m.events[i] == "enroll:2" && e2_idx < 0) e2_idx = static_cast<int>(i);
            }
            EXPECT_R8(c_idx >= 0 && r_idx >= 0 && e2_idx >= 0 && c_idx < e2_idx && r_idx < e2_idx,
                      "R10b: cancel and revoke(C1) both ran strictly before enroll2");
        }
        /* Cancel op2 now and verify C2 was still intact until op2 itself cancelled */
        cr.schedule_id = 1012ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool c2 = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                    [&]() { return m.revoked_chals.size() == 2u; });
            EXPECT_R8(c2 && m.revoked_chals[1] == 0xC2222ULL, "R10b: C2 remained intact until op2 cancelled");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        mpay.stop();
    }
}

static void test_r11_p1_c_ptrup_overflow_bounds_and_gen0_reclaim(const std::string &base)
{
    /* 11a: stale_pair_reclaim reclaims op_gen == 0 pair once b->op_gen advances */
    {
        std::string dir = base + "/r11a", sdir = dir + "/st", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R11a: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R11a: connect");
        uint32_t seq = 1u;
        struct dijun_fp_screen_cmd_req bm {};
        bm.command_id = DIJUN_FP_CMD_BLIND_MODE_ON;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &bm, sizeof(bm), nullptr, 0, nullptr);
        struct dijun_fp_screen_cmd_req soff {};
        soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr);
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                   [&]() { return m.reset_lockout_entered.load() >= 1; }), "R11a: blocked");
        }
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        for (int i = 0; i < 30; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 1101ULL; ar.challenge = 0x1101ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 31 && m.auth_calls.load() == 1; });
            EXPECT_R8(done && m.ptr_down_calls.load() == 0 && m.ptr_up_calls.load() == 0,
                      "R11a: op_gen==0 pair reclaimed so AUTH entered without hal_q_full");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        EXPECT_R8(read_text_r8(dlog).find("stale_pair_reclaim") != std::string::npos,
                  "R11a: diag logged stale_pair_reclaim");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 11b: Overflow PTR_UP must NOT cross paired PTR_UP to delete earlier PTR_DOWN */
    {
        std::string dir = base + "/r11b", sdir = dir + "/st", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R11b: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R11b: connect");
        uint32_t seq = 1u;
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 1102ULL; ar.challenge = 0x1102ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; }),
                     "R11b: auth active");
        }
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                   [&]() { return m.reset_lockout_entered.load() >= 1; }), "R11b: blocked");
        }
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        for (int i = 0; i < 30; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        /* Duplicate PTR_UP while op.active==true overflows -> must stop at existing PTR_UP */
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 31 &&
                                                     m.ptr_down_calls.load() == 1 && m.ptr_up_calls.load() == 1; });
            EXPECT_R8(done, "R11b: earlier paired (PTR_DOWN, PTR_UP) preserved intact");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        EXPECT_R8(read_text_r8(dlog).find("act=ptr_up paired_cancel=0") != std::string::npos,
                  "R11b: diag logged paired_cancel=0");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 11c: Overflow PTR_UP skips interleaved RESET_LOCKOUT (op_gen==0) to cancel matching unpaired PTR_DOWN */
    {
        std::string dir = base + "/r11c", sdir = dir + "/st", dlog = dir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        MockHalR8 m;
        auto ops = make_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R11c: start");
        int cfd = connect_seq_r8(dir + "/fp.v1");
        CHECK_R8(cfd >= 0, "R11c: connect");
        uint32_t seq = 1u;
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 1103ULL; ar.challenge = 0x1103ULL;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; }),
                     "R11c: auth active");
        }
        m.reset_lockout_block.store(true, std::memory_order_release);
        struct dijun_fp_screen_cmd_req ul {};
        ul.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                   [&]() { return m.reset_lockout_entered.load() >= 1; }), "R11c: blocked");
        }
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        for (int i = 0; i < 31; ++i) {
            (void)rpc_seq_r8(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul, sizeof(ul), nullptr, 0, nullptr);
        }
        tr.is_down = 0u;
        (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.reset_lockout_block.store(false, std::memory_order_release);
        }
        m.cv.notify_all();
        {
            std::unique_lock<std::mutex> lk(m.mu);
            bool done = m.cv.wait_for(lk, std::chrono::milliseconds(3000),
                                      [&]() { return m.reset_lockout_calls.load() == 32; });
            EXPECT_R8(done && m.ptr_down_calls.load() == 0 && m.ptr_up_calls.load() == 0,
                      "R11c: matching unpaired PTR_DOWN canceled across interleaved RESET_LOCKOUT");
        }
        close(cfd);
        dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
        EXPECT_R8(read_text_r8(dlog).find("act=ptr_up paired_cancel=1") != std::string::npos,
                  "R11c: diag logged paired_cancel=1");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }
}

static void test_r12_p2_b_wd_reset_session_clears_hw_active_when_invalid(const std::string &base)
{
    std::string dir = base + "/r12", sdir = dir + "/st";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
    MockHalR8 m;
    m.cancel_fail_once.store(true, std::memory_order_release);
    m.reset_session_block.store(true, std::memory_order_release);
    auto ops = make_ops(&m);
    ops.reset_session = m8_reset_session;
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    cfg.auth_workmode_watchdog_ms = 80u;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R12: start");
    int cfd = connect_seq_r8(dir + "/fp.v1");
    CHECK_R8(cfd >= 0, "R12: connect");
    uint32_t seq = 1u;
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 1201ULL; ar.challenge = 0x1201ULL;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() == 1; }),
                 "R12: auth active");
    }
    struct dijun_fp_touch_req tr {};
    tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.ptr_down_calls.load() == 1; }),
                 "R12: ptr_down active in HAL before reset_session");
    }
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                               [&]() { return m.reset_session_entered.load() >= 1; }),
                 "R12: watchdog entered stage-2 reset_session");
    }
    /* Cancel while reset_session is in flight -> !still_valid with wd_pending_cancel_ptr_up */
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = 1201ULL;
    (void)rpc_seq_r8(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.reset_session_block.store(false, std::memory_order_release);
    }
    m.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R8(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                               [&]() { return m.reset_session_calls.load() == 1; }),
                 "R12: reset_session completed");
    }
    sleep_ms_r8(40u);
    EXPECT_R8(m.ptr_up_calls.load() == 0, "R12: 0 orphan ptr_up after reset_session succeeded on cancelled op");
    close(cfd);
    dijun_fp_bridge_stop(br); dijun_fp_bridge_destroy(br);
}

static void test_r13_p2_c_handle_client_req_stops_fast_on_shutdown(const std::string &base)
{
    std::string dir = base + "/r13", sdir = dir + "/st", msock = dir + "/mpay.sock";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
    MockMpaySrvR8 mpay;
    CHECK_R8(mpay.start(msock), "R13: start mock mpay");
    MockHalR8 m;
    auto ops = make_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.mpay_host_ctl_sock = msock.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R8(br && dijun_fp_bridge_start(br) == 0, "R13: start");
    int cfd0 = connect_seq_r8(dir + "/fp.v1");
    int cfd1 = connect_seq_r8(dir + "/fp.v1");
    int cfd2 = connect_seq_r8(dir + "/fp.v1");
    CHECK_R8(cfd0 >= 0 && cfd1 >= 0 && cfd2 >= 0, "R13: connect 3 clients");
    struct dijun_fp_info_resp inf {};
    CHECK_R8(rpc_seq_r8(cfd0, DIJUN_FP_OP_GET_EXECUTOR_INFO, 100u, nullptr, 0, &inf, sizeof(inf), nullptr) == 0 &&
             rpc_seq_r8(cfd1, DIJUN_FP_OP_GET_EXECUTOR_INFO, 101u, nullptr, 0, &inf, sizeof(inf), nullptr) == 0 &&
             rpc_seq_r8(cfd2, DIJUN_FP_OP_GET_EXECUTOR_INFO, 102u, nullptr, 0, &inf, sizeof(inf), nullptr) == 0,
             "R13: all 3 clients accepted by bridge_event_loop");
    {
        std::lock_guard<std::mutex> lk(mpay.mu);
        mpay.hold_target_idx = 1;
        mpay.hold_release = false;
    }
    struct dijun_fp_enroll_req er {};
    er.schedule_id = 1300ULL; er.user_id = 100u; er.total_steps = 1u; er.challenge = 0x1300ULL;
    CHECK_R8(dijun_fp_sock_send(cfd0, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) == 0,
             "R13: send cfd0");
    {
        std::unique_lock<std::mutex> lk(mpay.mu);
        CHECK_R8(mpay.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return mpay.accepted == 1; }),
                 "R13: cfd0 paused in mpay");
        mpay.hold_target_idx = 2;
    }
    /* Queue cfd1 and cfd2 while cfd0 holds loop_th so next poll() observes both simultaneously */
    er.schedule_id = 1301ULL;
    CHECK_R8(dijun_fp_sock_send(cfd1, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 2u, &er, sizeof(er)) == 0,
             "R13: send cfd1");
    er.schedule_id = 1302ULL;
    CHECK_R8(dijun_fp_sock_send(cfd2, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 3u, &er, sizeof(er)) == 0,
             "R13: send cfd2");
    {
        std::lock_guard<std::mutex> lk(mpay.mu);
        mpay.hold_release = true;
    }
    mpay.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(mpay.mu);
        CHECK_R8(mpay.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return mpay.accepted == 2; }),
                 "R13: cfd1 paused in mpay");
    }
    auto stop_fn = +[](void *raw) -> void * {
        dijun_fp_bridge_stop(static_cast<struct dijun_fp_bridge *>(raw));
        return nullptr;
    };
    pthread_t sth;
    CHECK_R8(pthread_create(&sth, nullptr, stop_fn, br) == 0, "R13: spawn stop");
    sleep_ms_r8(4u);
    {
        std::lock_guard<std::mutex> lk(mpay.mu);
        mpay.hold_release = true;
    }
    mpay.cv.notify_all();
    (void)pthread_join(sth, nullptr);
    int acc = 0;
    {
        std::lock_guard<std::mutex> lk(mpay.mu);
        acc = mpay.accepted;
    }
    EXPECT_R8(acc == 2, "R13: cfd2 skipped mpay_send_host_preempt_notify on stop_flag");
    struct dijun_sc_hdr rhdr {};
    uint8_t rbuf[64];
    EXPECT_R8(dijun_fp_sock_recv(cfd2, &rhdr, rbuf, sizeof(rbuf), 200) != 0,
              "R13: cfd2 received no response frame after stop_flag");
    close(cfd0); close(cfd1); close(cfd2);
    dijun_fp_bridge_destroy(br);
    mpay.stop();
}

int main(int argc, char **argv)
{
    std::string base = (argc >= 2 && argv[1][0] != '\0') ? std::string(argv[1]) : std::string(".");
    int fd_before = count_open_fds_r8();

    EXPECT_R8(std::strcmp(DIJUN_FP_BRIDGE_BUILD_TAG, "r8r8-fp-20261217") == 0,
              "R1: DIJUN_FP_BRIDGE_BUILD_TAG == r8r8-fp-20261217");
    test_r2_h6_2_empty_cached_tmpls(base);
    test_r3_h6_4_nonblocking_get_property(base);
    test_r4_h6_5_mfp_props();
    test_r5_p1_1_and_p2_5_state_dir_and_symlink(base);
    test_r6_p1_2_hal_q_overflow_policy(base);
    test_r7_p1_3_blocking_is_alive_nonblocking_loop(base);
    test_r8_p1_4_opgen_nohal_orphan_ptrup_and_stop(base);
    test_r9_p1_a_overflow_ptrup_not_swallowed_by_cancel(base);
    test_r10_p1_b_cancel_inversion_op2_and_revoke(base);
    test_r11_p1_c_ptrup_overflow_bounds_and_gen0_reclaim(base);
    test_r12_p2_b_wd_reset_session_clears_hw_active_when_invalid(base);
    test_r13_p2_c_handle_client_req_stops_fast_on_shutdown(base);

    int fd_after = count_open_fds_r8();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    std::printf("TEST_R8R8_LANE_B_FP pass=%d fail=%d fd_delta=%d\n",
                g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0 && fd_delta == 0) ? 0 : 1;
}
