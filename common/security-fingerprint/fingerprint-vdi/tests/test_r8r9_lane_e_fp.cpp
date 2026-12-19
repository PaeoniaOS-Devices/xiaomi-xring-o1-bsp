/* SPDX-License-Identifier: Apache-2.0
 * test_r8r9_lane_e_fp.cpp - Host 3-mode (normal / ASan+UBSan+LSan / TSan) regression suite
 * for FIX-R8-R9-LANE-E-BIO-FACE-FP-20261218:
 *   T1: dijun_fod_should_defer_wakeup, dijun_fod_parse_wakeup_fallback_delay_ms, ABI guard.
 *   T2: Live FIFO & --once-eof dijun_fod_touch_bridge deferred KEY_POWER(116) fallback
 *       (screen-on cancel, lift-keeps-fallback fire, phys pwrkey cancel, delay=0/idle immediate,
 *        unexpired EOF suppress, expired timestamp fire, connect/uinput fail diag).
 *   T3: AUTH_SUCCEEDED dirty-tracked async save_state_locked & mpay_host_unlocked
 *       (clean skip, OnResult(0) before blocked fsync, SCREEN_OFF decoupled from fsync,
 *        stale snapshot skip, stop() flush, R5c corrupt file preservation,
 *        SCREEN_OFF vs async host_unlocked race, multi-threaded TSan stress).
 *   T4: P2-R3-1 drain_pending_cb_hal_cleanup preserves prewarm hal_ptr_down_sent when
 *       pending_q_cancel_op_gen < b->op_gen, while clearing when op_gen == 0 or >= b->op_gen.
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
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

struct dijun_fod_mode_conf_abi_check {
    int32_t blind_unlock;
    int32_t low_bat_cutoff_pct;
    int32_t haptic_ms;
    int32_t haptic_on_enroll_touch;
    int32_t fingerdown_delay_ms;
    bool    has_fingerdown_delay;
};

extern "C" {
int     dijun_fod_parse_mode_conf(const char *conf_path, void *out_conf);
int32_t dijun_fod_parse_wakeup_fallback_delay_ms(const char *conf_path);
bool    dijun_fod_should_defer_wakeup(bool active_op, bool enroll_op, int32_t wakeup_fallback_delay_ms);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define EXPECT_E(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R8R9_LE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define CHECK_E(cond, msg) do { \
    bool _ok = (cond); \
    EXPECT_E(_ok, msg); \
    if (!_ok) return; \
} while (0)

static uint64_t mono_ms_e()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_e(uint32_t ms)
{
    uint64_t end = mono_ms_e() + ms;
    while (mono_ms_e() < end) {
        uint64_t rem = end - mono_ms_e();
        if (rem == 0) break;
        struct timespec ts {
            static_cast<time_t>(rem / 1000ULL),
            static_cast<long>((rem % 1000ULL) * 1000000ULL)
        };
        (void)nanosleep(&ts, nullptr);
    }
}

static int count_open_fds_e()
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

static void mkdir_p_e(const std::string &path)
{
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1u) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    if (!cur.empty()) (void)mkdir(cur.c_str(), 0755);
}

static bool write_bytes_e(const std::string &path, const void *data, size_t len)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return false; }
        off += static_cast<size_t>(w);
    }
    close(fd);
    return true;
}

static bool write_str_e(const std::string &path, const std::string &s)
{
    return write_bytes_e(path, s.data(), s.size());
}

static std::string read_text_e(const std::string &path)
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

static int connect_seq_e(const std::string &sock_path)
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

static int rpc_seq_e(int fd, uint16_t op, uint32_t seq, const void *req, uint32_t rlen,
                     void *resp, uint32_t rcap, uint32_t *out_len, int timeout_ms = 2000)
{
    if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, op, seq, req, rlen) != 0) {
        return -EIO;
    }
    for (int i = 0; i < 16; ++i) {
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

static bool recv_result_e(int fd, uint64_t sched_id, struct dijun_fp_async_evt *out_ev, int timeout_ms = 2000)
{
    uint64_t deadline = mono_ms_e() + static_cast<uint64_t>(timeout_ms);
    while (mono_ms_e() < deadline) {
        int rem = static_cast<int>(deadline - mono_ms_e());
        if (rem < 1) rem = 1;
        struct dijun_sc_hdr hdr {};
        struct dijun_fp_async_evt ev {};
        int rc = dijun_fp_sock_recv(fd, &hdr, reinterpret_cast<uint8_t *>(&ev), sizeof(ev), rem);
        if (rc != 0) return false;
        if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT && ev.evt_kind == DIJUN_FP_EVT_RESULT &&
            (sched_id == 0ULL || ev.schedule_id == sched_id)) {
            if (out_ev) *out_ev = ev;
            return true;
        }
    }
    return false;
}

static void make_hat69_e(uint8_t hat[69], uint64_t chal, uint64_t nonce)
{
    std::memset(hat, 0, 69u);
    hat[0] = 0u;
    std::memcpy(hat + 1u, &chal, sizeof(chal));
    uint64_t uid = 0x0000006400004650ULL;
    std::memcpy(hat + 9u, &uid, sizeof(uid));
    uint64_t aid = 0x1122334455667788ULL;
    std::memcpy(hat + 17u, &aid, sizeof(aid));
    uint32_t atype = 0x02000000u; /* BE HW_AUTH_FINGERPRINT */
    std::memcpy(hat + 25u, &atype, sizeof(atype));
    uint64_t ts = 0x0102030405060708ULL;
    std::memcpy(hat + 29u, &ts, sizeof(ts));
    for (int i = 0; i < 32; ++i) {
        hat[37 + i] = static_cast<uint8_t>((nonce + static_cast<uint64_t>(i * 17 + 5)) & 0xFFu);
    }
    std::memcpy(hat + 37u, &nonce, sizeof(nonce));
    if (hat[37] == 'D' && hat[38] == 'J') hat[37] ^= 0x5Au;
}

struct MockHalE {
    std::mutex mu;
    std::condition_variable cv;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> enroll_calls{0};
    std::atomic<int> auth_calls{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ptr_down_entered{0};
    std::atomic<bool> ptr_down_block{false};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<int> reset_lockout_calls{0};
    std::atomic<int> reset_lockout_entered{0};
    std::atomic<bool> reset_lockout_block{false};
    std::atomic<uint64_t> last_auth_op{0};
    std::atomic<uint64_t> chal_seq{0x1000ULL};
    std::atomic<uint32_t> auto_enroll_fid{0u};
    std::atomic<uint32_t> enroll_steps{1u};
    std::vector<std::thread> bg_threads;

    void spawn_fire(const struct dijun_goodix_hal_evt &ev)
    {
        std::lock_guard<std::mutex> lk(mu);
        bg_threads.emplace_back([this, ev]() { this->fire(ev); });
    }

    void join_all()
    {
        std::vector<std::thread> tmp;
        {
            std::lock_guard<std::mutex> lk(mu);
            tmp.swap(bg_threads);
        }
        for (auto &t : tmp) {
            if (t.joinable()) t.join();
        }
    }

    ~MockHalE() { join_all(); }

    void fire(const struct dijun_goodix_hal_evt &ev)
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

static int mh_open(void *d, dijun_goodix_hal_evt_cb cb, void *ctx)
{
    auto *m = static_cast<MockHalE *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb; m->cb_ctx = ctx;
    return 0;
}
static void mh_close(void *d)
{
    auto *m = static_cast<MockHalE *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = nullptr; m->cb_ctx = nullptr;
}
static int mh_set_group(void *, uint32_t, const char *) { return 0; }
static int mh_enroll(void *d, const uint8_t[69], uint32_t, uint32_t)
{
    auto *m = static_cast<MockHalE *>(d);
    m->enroll_calls.fetch_add(1);
    m->cv.notify_all();
    uint32_t fid = m->auto_enroll_fid.load();
    if (fid != 0u) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = fid;
        ev.remaining = 0u;
        m->spawn_fire(ev);
    }
    return 0;
}
static int mh_auth(void *d, uint64_t op_id, uint32_t)
{
    auto *m = static_cast<MockHalE *>(d);
    m->last_auth_op.store(op_id);
    m->auth_calls.fetch_add(1);
    m->cv.notify_all();
    return 0;
}
static int mh_cancel(void *d)
{
    auto *m = static_cast<MockHalE *>(d);
    m->cancel_calls.fetch_add(1);
    m->cv.notify_all();
    return 0;
}
static int mh_enum(void *) { return 0; }
static int mh_remove(void *, const uint32_t *, uint32_t) { return 0; }
static int mh_reset_lockout(void *d, const uint8_t[69])
{
    auto *m = static_cast<MockHalE *>(d);
    {
        std::unique_lock<std::mutex> lk(m->mu);
        m->reset_lockout_entered.fetch_add(1);
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return !m->reset_lockout_block.load(); });
    }
    m->reset_lockout_calls.fetch_add(1);
    m->cv.notify_all();
    return 0;
}
static int mh_ptr_down(void *d, int32_t, int32_t, uint32_t, uint32_t)
{
    auto *m = static_cast<MockHalE *>(d);
    {
        std::unique_lock<std::mutex> lk(m->mu);
        m->ptr_down_entered.fetch_add(1);
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return !m->ptr_down_block.load(); });
    }
    m->ptr_down_calls.fetch_add(1);
    m->cv.notify_all();
    return 0;
}
static int mh_ptr_up(void *d)
{
    auto *m = static_cast<MockHalE *>(d);
    m->ptr_up_calls.fetch_add(1);
    m->cv.notify_all();
    return 0;
}
static bool mh_alive(void *) { return true; }
static uint64_t mh_gen_chal(void *d)
{
    auto *m = static_cast<MockHalE *>(d);
    return m->chal_seq.fetch_add(1ULL);
}
static int mh_rev_chal(void *, uint64_t) { return 0; }

struct BridgeGuardE {
    struct dijun_fp_bridge **pbr;
    int *pfd;
    MockHalE *m;
    void reset()
    {
        if (pfd && *pfd >= 0) {
            close(*pfd);
            *pfd = -1;
        }
        if (pbr && *pbr) {
            dijun_fp_bridge_test_set_state_io_hook(nullptr, nullptr);
            if (m) {
                std::lock_guard<std::mutex> lk(m->mu);
                m->ptr_down_block.store(false);
                m->reset_lockout_block.store(false);
                m->cv.notify_all();
            }
            dijun_fp_bridge_stop(*pbr);
            if (m) m->join_all();
            dijun_fp_bridge_destroy(*pbr);
            *pbr = nullptr;
        }
    }
    ~BridgeGuardE() { reset(); }
};

static struct dijun_goodix_hal_test_ops make_ops_e(MockHalE *m)
{
    struct dijun_goodix_hal_test_ops ops {};
    ops.driver_ctx = m;
    ops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    ops.simulated_mfp_pid = 4321;
    ops.open_hal = mh_open;
    ops.close_hal = mh_close;
    ops.set_active_group = mh_set_group;
    ops.enroll = mh_enroll;
    ops.authenticate = mh_auth;
    ops.cancel = mh_cancel;
    ops.enumerate = mh_enum;
    ops.remove = mh_remove;
    ops.reset_lockout = mh_reset_lockout;
    ops.pointer_down = mh_ptr_down;
    ops.pointer_up = mh_ptr_up;
    ops.is_alive = mh_alive;
    ops.generate_challenge = mh_gen_chal;
    ops.revoke_challenge = mh_rev_chal;
    ops.mint_gatekeeper_hat = nullptr;
    return ops;
}

static bool enroll_one_e(int cfd, MockHalE &m, uint32_t &seq, uint64_t sched, uint32_t fid, uint64_t *out_tid)
{
    m.auto_enroll_fid.store(fid);
    struct dijun_fp_enroll_req er {};
    er.schedule_id = sched;
    er.user_id = 100u;
    er.total_steps = 1u;
    er.challenge = 0xAA00ULL + fid;
    if (rpc_seq_e(cfd, DIJUN_FP_OP_ENROLL_START, seq++, &er, sizeof(er), nullptr, 0, nullptr) != 0) {
        m.auto_enroll_fid.store(0u);
        return false;
    }
    struct dijun_fp_async_evt ev {};
    bool ok = recv_result_e(cfd, sched, &ev, 2000);
    m.auto_enroll_fid.store(0u);
    if (!ok || ev.result_or_tip_code != 0 || ev.template_id == 0ULL) return false;
    if (out_tid) *out_tid = ev.template_id;
    return true;
}

static bool start_auth_e(int cfd, MockHalE &m, uint32_t &seq, uint64_t sched, uint64_t chal, uint64_t tid)
{
    int prev = m.auth_calls.load();
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sched;
    ar.template_count = 1u;
    ar.template_ids[0] = tid;
    ar.challenge = chal;
    if (rpc_seq_e(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr) != 0) {
        return false;
    }
    std::unique_lock<std::mutex> lk(m.mu);
    return m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.auth_calls.load() > prev; });
}

static int32_t get_remain_attempts_e(int cfd, uint32_t &seq, uint64_t tid)
{
    struct dijun_fp_prop_req pr {};
    pr.template_count = 1u;
    pr.template_ids[0] = tid;
    struct dijun_fp_prop_resp resp {};
    if (rpc_seq_e(cfd, DIJUN_FP_OP_GET_PROPERTY, seq++, &pr, sizeof(pr), &resp, sizeof(resp), nullptr) != 0) {
        return -99;
    }
    return resp.remain_attempts;
}

static void test_t1_fod_helpers_and_abi(const std::string &base)
{
    EXPECT_E(dijun_fod_should_defer_wakeup(true, false, 600), "T1: active_op=1 enroll=0 delay=600 -> defer");
    EXPECT_E(dijun_fod_should_defer_wakeup(true, false, 1), "T1: active_op=1 enroll=0 delay=1 -> defer");
    EXPECT_E(!dijun_fod_should_defer_wakeup(true, false, 0), "T1: delay=0 -> immediate");
    EXPECT_E(!dijun_fod_should_defer_wakeup(true, false, -5), "T1: delay<0 -> immediate");
    EXPECT_E(!dijun_fod_should_defer_wakeup(false, false, 600), "T1: active_op=0 -> immediate");
    EXPECT_E(!dijun_fod_should_defer_wakeup(true, true, 600), "T1: enroll_op=1 -> no defer");

    std::string d = base + "/t1";
    mkdir_p_e(d);
    EXPECT_E(dijun_fod_parse_wakeup_fallback_delay_ms(nullptr) == 600, "T1: null -> 600");
    EXPECT_E(dijun_fod_parse_wakeup_fallback_delay_ms((d + "/missing").c_str()) == 600, "T1: missing -> 600");

    auto chk = [&](const char *name, const std::string &body, int32_t expect) {
        std::string p = d + "/" + name;
        write_str_e(p, body);
        EXPECT_E(dijun_fod_parse_wakeup_fallback_delay_ms(p.c_str()) == expect, name);
    };
    chk("empty", "", 600);
    chk("zero", "wakeup_fallback_delay_ms=0\n", 0);
    chk("mid", "blind_unlock=1\nwakeup_fallback_delay_ms=250\nfingerdown_delay_ms=20\n", 250);
    chk("max", "wakeup_fallback_delay_ms=2000\n", 2000);
    chk("neg", "wakeup_fallback_delay_ms=-1\n", 600);
    chk("over", "wakeup_fallback_delay_ms=2001\n", 600);
    chk("junk", "wakeup_fallback_delay_ms=abc\n", 600);
    std::string nul_p = d + "/nul";
    const char nul_b[] = "wakeup_fallback_delay_ms=100\0\n";
    write_bytes_e(nul_p, nul_b, sizeof(nul_b) - 1u);
    EXPECT_E(dijun_fod_parse_wakeup_fallback_delay_ms(nul_p.c_str()) == 600, "T1: NUL -> 600");
    std::string sym = d + "/sym";
    (void)symlink((d + "/mid").c_str(), sym.c_str());
    EXPECT_E(dijun_fod_parse_wakeup_fallback_delay_ms(sym.c_str()) == 600, "T1: symlink -> 600");

    /* ABI guard: legacy 6-field struct with canary immediately following must not be clobbered */
    struct {
        struct dijun_fod_mode_conf_abi_check mc;
        uint64_t canary;
    } guard {};
    guard.canary = 0xDEADBEEFCAFEBABEULL;
    EXPECT_E(dijun_fod_parse_mode_conf((d + "/mid").c_str(), &guard.mc) == 0, "T1: parse_mode_conf ok");
    EXPECT_E(guard.canary == 0xDEADBEEFCAFEBABEULL, "T1: ABI canary intact (no struct overflow)");
    EXPECT_E(guard.mc.fingerdown_delay_ms == 20 && guard.mc.has_fingerdown_delay, "T1: fields intact");
}

static bool has_key_power_e(const std::string &raw)
{
    size_t n = raw.size() / sizeof(struct input_event);
    bool d = false, u = false;
    for (size_t i = 0; i < n; ++i) {
        struct input_event e {};
        std::memcpy(&e, raw.data() + i * sizeof(e), sizeof(e));
        if (e.type == EV_KEY && e.code == KEY_POWER && e.value == 1) d = true;
        if (e.type == EV_KEY && e.code == KEY_POWER && e.value == 0) u = true;
    }
    return d && u;
}

static void push_ev_e(std::vector<struct input_event> &v, uint64_t ms, uint16_t type, uint16_t code, int32_t val)
{
    struct input_event e {};
    e.input_event_sec = static_cast<time_t>(ms / 1000ULL);
    e.input_event_usec = static_cast<suseconds_t>((ms % 1000ULL) * 1000ULL);
    e.type = type;
    e.code = code;
    e.value = val;
    v.push_back(e);
}

static void append_fod_down_e(std::vector<struct input_event> &v, uint64_t ms, int32_t tid)
{
    push_ev_e(v, ms, EV_ABS, ABS_MT_SLOT, 9);
    push_ev_e(v, ms, EV_ABS, ABS_MT_TRACKING_ID, tid);
    push_ev_e(v, ms, EV_ABS, ABS_MT_POSITION_X, 720);
    push_ev_e(v, ms, EV_ABS, ABS_MT_POSITION_Y, 2502);
    push_ev_e(v, ms, EV_SYN, SYN_REPORT, 0);
}

static void append_fod_up_e(std::vector<struct input_event> &v, uint64_t ms)
{
    push_ev_e(v, ms, EV_ABS, ABS_MT_SLOT, 9);
    push_ev_e(v, ms, EV_ABS, ABS_MT_TRACKING_ID, -1);
    push_ev_e(v, ms, EV_SYN, SYN_REPORT, 0);
}

static void setup_sysfs_e(const std::string &sys, const char *dpms, const char *enabled, const char *bri)
{
    mkdir_p_e(sys + "/class/drm/card0-DSI-1");
    mkdir_p_e(sys + "/class/backlight/panel0-backlight");
    mkdir_p_e(sys + "/class/mi_display/disp-DSI-0");
    write_str_e(sys + "/class/drm/card0-DSI-1/dpms", std::string(dpms) + "\n");
    write_str_e(sys + "/class/drm/card0-DSI-1/enabled", std::string(enabled) + "\n");
    write_str_e(sys + "/class/backlight/panel0-backlight/brightness", std::string(bri) + "\n");
    write_str_e(sys + "/class/backlight/panel0-backlight/bl_power",
                (std::strcmp(dpms, "Off") == 0) ? "4\n" : "0\n");
    write_str_e(sys + "/class/mi_display/disp-DSI-0/doze_brightness", "0\n");
}

static int run_cli_e(const std::string &bin, const std::vector<std::string> &args)
{
    std::vector<char *> argv;
    argv.push_back(const_cast<char *>(bin.c_str()));
    for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        execv(bin.c_str(), argv.data());
        _exit(127);
    }
    if (pid < 0) return -1;
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static pid_t spawn_daemon_e(const std::string &bin, const std::vector<std::string> &args, const std::string &ready_file)
{
    std::vector<char *> argv;
    argv.push_back(const_cast<char *>(bin.c_str()));
    for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        execv(bin.c_str(), argv.data());
        _exit(127);
    }
    if (pid > 0) {
        for (int i = 0; i < 150 && read_text_e(ready_file).find("ready=1") == std::string::npos; ++i) {
            sleep_ms_e(15);
        }
    }
    return pid;
}

static void stop_daemon_e(pid_t pid)
{
    if (pid <= 0) return;
    (void)kill(pid, SIGTERM);
    int st = 0;
    for (int i = 0; i < 150; ++i) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) return;
        sleep_ms_e(15);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &st, 0);
}

static void test_t2_fod_deferred_wakeup(const std::string &base, const std::string &fod_bin)
{
    std::string d = base + "/t2";
    std::string sdir = d + "/st";
    mkdir_p_e(sdir);

    MockHalE m;
    auto ops = make_ops_e(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = d.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    int cfd = -1;
    BridgeGuardE bg{&br, &cfd, &m};
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T2: bridge start");

    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T2: connect");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;
    CHECK_E(enroll_one_e(cfd, m, seq, 2001ULL, 11u, &tid), "T2: enroll");

    struct dijun_fp_screen_cmd_req soff {};
    soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr) == 0,
            "T2: screen off");

    std::string bat = d + "/bat", xm = d + "/xm", aod = d + "/aod", fpress = d + "/fpress";
    write_str_e(bat, "85\n");
    write_str_e(xm, "");
    write_str_e(aod, "touch_raw_resets=0\n");
    write_str_e(fpress, "1\n");

    /* Helper to run a live FIFO daemon scenario with active_op=1 and delay=250ms */
    auto run_live_case = [&](const char *tag, int mode_kind, bool expect_kp, const char *expect_tok) {
        std::string cd = d + "/" + tag;
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nwakeup_fallback_delay_ms=250\n");
        std::string fifo = cd + "/ev.fifo", pkfifo = cd + "/pk.fifo";
        std::string uin = cd + "/uin.bin", diag = cd + "/diag.log", rdy = cd + "/rdy", lck = cd + "/lck";
        (void)mkfifo(fifo.c_str(), 0600);
        (void)mkfifo(pkfifo.c_str(), 0600);
        write_str_e(uin, "");
        int ev_rw = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        int pk_rw = open(pkfifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(ev_rw >= 0 && pk_rw >= 0, tag);

        std::vector<std::string> args = {
            "--evdev=" + fifo, "--pwrkey-evdev=" + pkfifo,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode, "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
            "--ready-file=" + rdy, "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, tag);
        for (int i = 0; i < 60 && read_text_e(diag).find("attached evdev=") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }

        std::vector<struct input_event> evs;
        append_fod_down_e(evs, 0, 1);
        if (mode_kind == 1) {
            append_fod_up_e(evs, 0);
        }
        ssize_t wr = write(ev_rw, evs.data(), evs.size() * sizeof(struct input_event));
        (void)wr;

        for (int i = 0; i < 60 && read_text_e(diag).find("fod_blind_wakeup_deferred ") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        EXPECT_E(read_text_e(uin).empty(), std::string(tag).append(": still empty right after press").c_str());

        if (mode_kind == 0) {
            sleep_ms_e(70);
            EXPECT_E(read_text_e(uin).empty(), "T2a: still empty at t=70ms");
            setup_sysfs_e(sys, "On", "enabled", "120");
            sleep_ms_e(360);
        } else if (mode_kind == 1) {
            sleep_ms_e(70);
            EXPECT_E(read_text_e(uin).empty(), "T2b: still empty at t=70ms after lift");
            for (int i = 0; i < 60 && !has_key_power_e(read_text_e(uin)); ++i) {
                sleep_ms_e(15);
            }
        } else if (mode_kind == 2) {
            sleep_ms_e(60);
            struct input_event pe[2] {};
            pe[0].type = EV_KEY; pe[0].code = KEY_POWER; pe[0].value = 1;
            pe[1].type = EV_KEY; pe[1].code = KEY_POWER; pe[1].value = 0;
            ssize_t pwr = write(pk_rw, pe, sizeof(pe));
            (void)pwr;
            sleep_ms_e(360);
        } else if (mode_kind == 3) {
            sleep_ms_e(60);
            (void)unlink((sys + "/class/drm/card0-DSI-1/dpms").c_str());
            (void)unlink((sys + "/class/drm/card0-DSI-1/enabled").c_str());
            (void)unlink((sys + "/class/backlight/panel0-backlight/brightness").c_str());
            (void)unlink((sys + "/class/backlight/panel0-backlight/bl_power").c_str());
            (void)unlink((sys + "/class/mi_display/disp-DSI-0/doze_brightness").c_str());
            sleep_ms_e(360);
        }

        stop_daemon_e(pid);
        close(ev_rw);
        close(pk_rw);
        EXPECT_E(has_key_power_e(read_text_e(uin)) == expect_kp,
                 (std::string(tag) + ": KEY_POWER expectation").c_str());
        std::string dl = read_text_e(diag);
        EXPECT_E(dl.find("fod_blind_wakeup_deferred ") != std::string::npos,
                 (std::string(tag) + ": logged deferred").c_str());
        EXPECT_E(dl.find(expect_tok) != std::string::npos,
                 (std::string(tag) + ": logged " + expect_tok).c_str());
    };

    CHECK_E(start_auth_e(cfd, m, seq, 2002ULL, 0x2002ULL, tid), "T2: start auth");
    run_live_case("t2a_screen_on_cancel", 0, false, "fod_blind_wakeup_deferred_cancel reason=screen_on");
    run_live_case("t2b_timeout_fire_after_lift", 1, true, "fod_blind_wakeup_deferred_fire ");
    run_live_case("t2c_phys_pwrkey_cancel", 2, false, "fod_blind_wakeup_deferred_cancel reason=phys_pwrkey");
    run_live_case("t2k_disp_unknown_cancel", 3, false, "fod_blind_wakeup_deferred_cancel reason=disp_unknown");

    /* --once-eof matrix */
    auto run_eof_case = [&](const char *tag, int32_t delay_ms, uint64_t tail_syn_ms,
                            bool bad_uinput, bool expect_kp, const char *expect_tok) {
        std::string cd = d + "/" + tag;
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nwakeup_fallback_delay_ms=" +
                    std::to_string(delay_ms) + "\n");
        std::string evp = cd + "/ev.bin", uin = bad_uinput ? (cd + "/no_dir/uin") : (cd + "/uin.bin");
        std::string diag = cd + "/diag.log";
        if (!bad_uinput) write_str_e(uin, "");
        std::vector<struct input_event> evs;
        append_fod_down_e(evs, 10000ULL, 1);
        append_fod_up_e(evs, 10030ULL);
        if (tail_syn_ms > 0ULL) {
            push_ev_e(evs, 10000ULL + tail_syn_ms, EV_SYN, SYN_REPORT, 0);
        }
        write_bytes_e(evp, evs.data(), evs.size() * sizeof(struct input_event));
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evp,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode, "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
        };
        EXPECT_E(run_cli_e(fod_bin, args) == 0, (std::string(tag) + ": cli rc=0").c_str());
        if (!bad_uinput) {
            EXPECT_E(has_key_power_e(read_text_e(uin)) == expect_kp,
                     (std::string(tag) + ": KEY_POWER expectation").c_str());
        }
        if (expect_tok) {
            EXPECT_E(read_text_e(diag).find(expect_tok) != std::string::npos,
                     (std::string(tag) + ": logged " + expect_tok).c_str());
        }
    };

    run_eof_case("t2d_delay0_immediate", 0, 0, false, true, "fod_blind_wakeup KEY_POWER sent=1");
    run_eof_case("t2f_eof_unexpired", 600, 100, false, false, "fod_blind_wakeup_deferred ");
    run_eof_case("t2g_eof_expired", 100, 250, false, true, "fod_blind_wakeup_deferred_fire ");
    run_eof_case("t2h_uinput_open_fail", 0, 0, true, false, "fod_blind_wakeup_uinput_open_fail");

    /* T2i: pre-existing physical KEY_POWER window at FOD down suppresses immediately
     * without spuriously logging fod_blind_wakeup_deferred. */
    {
        std::string cd = d + "/t2i_pre_pwrkey";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nwakeup_fallback_delay_ms=600\n");
        std::string evp = cd + "/ev.bin", pkp = cd + "/pk.bin", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        write_str_e(uin, "");
        std::vector<struct input_event> pks;
        push_ev_e(pks, 9900ULL, EV_KEY, KEY_POWER, 1);
        push_ev_e(pks, 9950ULL, EV_KEY, KEY_POWER, 0);
        write_bytes_e(pkp, pks.data(), pks.size() * sizeof(struct input_event));
        std::vector<struct input_event> evs;
        append_fod_down_e(evs, 10000ULL, 1);
        append_fod_up_e(evs, 10030ULL);
        write_bytes_e(evp, evs.data(), evs.size() * sizeof(struct input_event));
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evp, "--pwrkey-evdev=" + pkp,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode, "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
        };
        EXPECT_E(run_cli_e(fod_bin, args) == 0, "t2i: cli rc=0");
        EXPECT_E(!has_key_power_e(read_text_e(uin)), "t2i: zero KEY_POWER emitted");
        std::string dl = read_text_e(diag);
        EXPECT_E(dl.find("fod_blind_wakeup_suppressed_phys_pwrkey") != std::string::npos,
                 "t2i: logged suppressed_phys_pwrkey");
        EXPECT_E(dl.find("fod_blind_wakeup_deferred ") == std::string::npos,
                 "t2i: did NOT spuriously arm fod_blind_wakeup_deferred");
    }

    /* T2j: transitioning into enroll_op while deferred wakeup is armed cancels with reason=enroll_op */
    {
        std::string cd = d + "/t2j_enroll_cancel";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nwakeup_fallback_delay_ms=500\n");
        std::string fifo = cd + "/ev.fifo", uin = cd + "/uin.bin", diag = cd + "/diag.log", rdy = cd + "/rdy", lck = cd + "/lck";
        (void)mkfifo(fifo.c_str(), 0600);
        write_str_e(uin, "");
        int ev_rw = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(ev_rw >= 0, "t2j: open fifo");
        std::vector<std::string> args = {
            "--evdev=" + fifo, "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode, "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
            "--ready-file=" + rdy, "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, "t2j: spawn");
        for (int i = 0; i < 60 && read_text_e(diag).find("attached evdev=") == std::string::npos; ++i) sleep_ms_e(10);
        std::vector<struct input_event> evs;
        append_fod_down_e(evs, 0, 1);
        ssize_t wr = write(ev_rw, evs.data(), evs.size() * sizeof(struct input_event));
        (void)wr;
        for (int i = 0; i < 60 && read_text_e(diag).find("fod_blind_wakeup_deferred ") == std::string::npos; ++i) sleep_ms_e(10);
        struct dijun_fp_cancel_req cr_j {}; cr_j.schedule_id = 2002ULL;
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr_j, sizeof(cr_j), nullptr, 0, nullptr);
        m.auto_enroll_fid.store(0u);
        struct dijun_fp_enroll_req er_j {}; er_j.schedule_id = 2003ULL; er_j.user_id = 100u; er_j.total_steps = 1u; er_j.challenge = 0x2003ULL;
        CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_ENROLL_START, seq++, &er_j, sizeof(er_j), nullptr, 0, nullptr) == 0,
                "t2j: start enroll");
        for (int i = 0; i < 80 && read_text_e(diag).find("fod_blind_wakeup_deferred_cancel reason=enroll_op") == std::string::npos; ++i) {
            sleep_ms_e(15);
        }
        stop_daemon_e(pid);
        close(ev_rw);
        EXPECT_E(!has_key_power_e(read_text_e(uin)), "t2j: zero KEY_POWER emitted on enroll");
        EXPECT_E(read_text_e(diag).find("fod_blind_wakeup_deferred_cancel reason=enroll_op") != std::string::npos,
                 "t2j: logged cancel reason=enroll_op");
        cr_j.schedule_id = 2003ULL;
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr_j, sizeof(cr_j), nullptr, 0, nullptr);
    }

    /* Idle enrolled -> immediate KEY_POWER even with delay=600 */
    run_eof_case("t2e_idle_immediate", 600, 0, false, true, "fod_blind_wakeup KEY_POWER sent=1");

    bg.reset();
}

struct IoHookCtx {
    std::mutex mu;
    std::condition_variable cv;
    bool block_async_before_lock = false;
    bool block_async_before_fsync = false;
    bool async_at_before_lock = false;
    bool async_at_before_fsync = false;
    int  skipped_stale_cnt = 0;
    int  async_ok_cnt = 0;
    int  async_err_cnt = 0;
    uint64_t last_async_gen = 0ULL;
};

static void state_io_hook_cb(const char *phase, uint64_t gen, bool is_async, void *raw)
{
    auto *c = static_cast<IoHookCtx *>(raw);
    if (!c || !phase) return;
    std::unique_lock<std::mutex> lk(c->mu);
    if (is_async && std::strcmp(phase, "before_lock") == 0) {
        c->async_at_before_lock = true;
        c->last_async_gen = gen;
        c->cv.notify_all();
        c->cv.wait(lk, [&]() { return !c->block_async_before_lock; });
    } else if (is_async && std::strcmp(phase, "before_fsync") == 0) {
        c->async_at_before_fsync = true;
        c->last_async_gen = gen;
        c->cv.notify_all();
        c->cv.wait(lk, [&]() { return !c->block_async_before_fsync; });
    } else if (std::strcmp(phase, "skipped_stale") == 0) {
        c->skipped_stale_cnt++;
        c->cv.notify_all();
    } else if (is_async && std::strcmp(phase, "after_save_ok") == 0) {
        c->async_ok_cnt++;
        c->cv.notify_all();
    } else if (is_async && std::strcmp(phase, "after_save_err") == 0) {
        c->async_err_cnt++;
        c->cv.notify_all();
    }
}

static void test_t3_async_state_save(const std::string &base)
{
    std::string d = base + "/t3";
    std::string sdir = d + "/st", mpdir = d + "/mp/state", pindir = d + "/mp/pin";
    std::string bootid = d + "/boot_id", dlog = d + "/diag.log";
    mkdir_p_e(sdir); mkdir_p_e(mpdir); mkdir_p_e(pindir);
    write_str_e(bootid, "11111111-2222-3333-4444-555555555555\n");
    setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

    MockHalE m;
    auto ops = make_ops_e(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = d.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.mpay_state_dir = mpdir.c_str();
    cfg.mpay_pin_state_dir = pindir.c_str();
    cfg.mpay_proc_boot_id_path = bootid.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    int cfd = -1;
    BridgeGuardE bg{&br, &cfd, &m};
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T3: bridge start");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T3: connect");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;
    CHECK_E(enroll_one_e(cfd, m, seq, 3001ULL, 21u, &tid), "T3: enroll");

    uint64_t w0 = 0, sk0 = 0, aw0 = 0;
    dijun_fp_bridge_test_get_state_save_stats(br, &w0, &sk0, &aw0);
    EXPECT_E(w0 >= 2ULL, "T3: initial create+enroll persisted");

    uint64_t nonce = 1ULL;
    auto fire_auth_ok = [&](uint64_t chal) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ev.hw_fid = 21u;
        ev.has_hat = true;
        make_hat69_e(ev.raw_hat, chal, nonce++);
        m.spawn_fire(ev);
    };
    auto fire_auth_fail = [&]() {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
        m.spawn_fire(ev);
    };

    /* T3a: clean unlock skips fsync & writes host_unlocked=1 asynchronously */
    CHECK_E(start_auth_e(cfd, m, seq, 3002ULL, 0x3002ULL, tid), "T3a: start auth");
    fire_auth_ok(0x3002ULL);
    struct dijun_fp_async_evt res {};
    CHECK_E(recv_result_e(cfd, 3002ULL, &res, 2000) && res.result_or_tip_code == 0, "T3a: OnResult(0)");
    for (int i = 0; i < 60 && read_text_e(mpdir + "/host_unlocked") != "1\n"; ++i) sleep_ms_e(10);
    uint64_t w1 = 0, sk1 = 0, aw1 = 0;
    dijun_fp_bridge_test_get_state_save_stats(br, &w1, &sk1, &aw1);
    EXPECT_E(w1 == w0 && sk1 == sk0 + 1ULL && aw1 == aw0, "T3a: clean unlock skipped fsync");
    EXPECT_E(read_text_e(mpdir + "/host_unlocked") == "1\n", "T3a: host_unlocked=1 written async");
    EXPECT_E(read_text_e(dlog).find("state_save=skip_clean") != std::string::npos, "T3a: diag skip_clean");

    /* T3b: fail (remain=4) then success while async fsync is blocked -> OnResult(0) & SCREEN_OFF do NOT block */
    CHECK_E(start_auth_e(cfd, m, seq, 3003ULL, 0x3003ULL, tid), "T3b: start fail auth");
    fire_auth_fail();
    CHECK_E(recv_result_e(cfd, 3003ULL, &res, 2000) && res.result_or_tip_code == 1, "T3b: OnResult(1)");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 4, "T3b: remain=4");

    IoHookCtx hk;
    hk.block_async_before_fsync = true;
    dijun_fp_bridge_test_set_state_io_hook(state_io_hook_cb, &hk);

    CHECK_E(start_auth_e(cfd, m, seq, 3004ULL, 0x3004ULL, tid), "T3b: start ok auth");
    fire_auth_ok(0x3004ULL);
    CHECK_E(recv_result_e(cfd, 3004ULL, &res, 1000) && res.result_or_tip_code == 0,
            "T3b: OnResult(0) delivered while async fsync is blocked");
    {
        std::unique_lock<std::mutex> lk(hk.mu);
        CHECK_E(hk.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return hk.async_at_before_fsync; }),
                "T3b: async worker entered before_fsync");
    }
    uint64_t t_so0 = mono_ms_e();
    struct dijun_fp_screen_cmd_req soff {};
    soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr, 500) == 0,
            "T3b: SCREEN_OFF succeeded while state_io_mu held");
    uint64_t t_so_ms = mono_ms_e() - t_so0;
    EXPECT_E(t_so_ms < 200ULL, "T3b: SCREEN_OFF decoupled from state_io_mu fsync");
    EXPECT_E(read_text_e(mpdir + "/host_unlocked") == "0\n", "T3b: host_unlocked=0 immediately");
    /* T3b2: back-to-back AUTH_SUCCEEDED while gen=k is in flight in before_fsync must NOT
     * trigger a second redundant fsync after gen=k succeeds. Send AUTHENTICATE RPC directly
     * without waiting for hal_worker_loop (which is intentionally blocked in before_fsync). */
    uint64_t wb2 = 0, skb2 = 0, awb2 = 0;
    dijun_fp_bridge_test_get_state_save_stats(br, &wb2, &skb2, &awb2);
    {
        struct dijun_fp_auth_req ar2 {};
        ar2.schedule_id = 30041ULL;
        ar2.template_count = 1u;
        ar2.template_ids[0] = tid;
        ar2.challenge = 0x30041ULL;
        CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar2, sizeof(ar2), nullptr, 0, nullptr, 1000) == 0,
                "T3b2: enqueue 2nd ok auth while fsync blocked");
    }
    fire_auth_ok(0x30041ULL);
    CHECK_E(recv_result_e(cfd, 30041ULL, &res, 1000) && res.result_or_tip_code == 0,
            "T3b2: 2nd OnResult(0) delivered while 1st fsync blocked");
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr, 500) == 0,
            "T3b2: SCREEN_OFF after 2nd ok auth");
    {
        std::lock_guard<std::mutex> lk(hk.mu);
        hk.block_async_before_fsync = false;
    }
    hk.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(hk.mu);
        EXPECT_E(hk.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return hk.async_ok_cnt >= 1; }),
                 "T3b: async save completed");
    }
    sleep_ms_e(60);
    uint64_t wa2 = 0, ska2 = 0, awa2 = 0;
    dijun_fp_bridge_test_get_state_save_stats(br, &wa2, &ska2, &awa2);
    EXPECT_E(wa2 == wb2 + 1ULL && awa2 == awb2 + 1ULL,
             "T3b2: back-to-back AUTH_SUCCEEDED coalesced to single fsync");
    EXPECT_E(ska2 >= skb2 + 1ULL, "T3b2: redundant second dirty wake counted as skip_clean");
    EXPECT_E(read_text_e(mpdir + "/host_unlocked") == "0\n", "T3b: host_unlocked stayed 0 after async save");

    /* T3c: stale async snapshot skipped when newer sync LOCK_TEMPLATE runs before_lock */
    CHECK_E(start_auth_e(cfd, m, seq, 3005ULL, 0x3005ULL, tid), "T3c: start fail auth");
    fire_auth_fail();
    CHECK_E(recv_result_e(cfd, 3005ULL, &res, 2000) && res.result_or_tip_code == 1, "T3c: OnResult(1)");
    {
        std::lock_guard<std::mutex> lk(hk.mu);
        hk.async_at_before_lock = false;
        hk.block_async_before_lock = true;
    }
    CHECK_E(start_auth_e(cfd, m, seq, 3006ULL, 0x3006ULL, tid), "T3c: start ok auth");
    fire_auth_ok(0x3006ULL);
    CHECK_E(recv_result_e(cfd, 3006ULL, &res, 1000) && res.result_or_tip_code == 0, "T3c: OnResult(0)");
    {
        std::unique_lock<std::mutex> lk(hk.mu);
        CHECK_E(hk.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return hk.async_at_before_lock; }),
                "T3c: async paused at before_lock");
    }
    struct dijun_fp_screen_cmd_req lk_cmd {};
    lk_cmd.command_id = DIJUN_FP_CMD_LOCK_TEMPLATE;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &lk_cmd, sizeof(lk_cmd), nullptr, 0, nullptr) == 0,
            "T3c: sync LOCK_TEMPLATE");
    {
        std::lock_guard<std::mutex> lk(hk.mu);
        hk.block_async_before_lock = false;
    }
    hk.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(hk.mu);
        EXPECT_E(hk.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return hk.skipped_stale_cnt >= 1; }),
                 "T3c: stale async snapshot skipped");
    }
    bg.reset();

    /* Reload and verify LOCK_TEMPLATE survived (remain=0) */
    br = dijun_fp_bridge_create(&cfg);
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T3c: reload start");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T3c: reload connect");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 0, "T3c: LOCK_TEMPLATE preserved on disk");

    /* Unlock template for T3d */
    struct dijun_fp_screen_cmd_req ul_cmd {};
    ul_cmd.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul_cmd, sizeof(ul_cmd), nullptr, 0, nullptr) == 0,
            "T3d: unlock");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 5, "T3d: remain=5");
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr) == 0,
            "T3d: screen off");
    CHECK_E(read_text_e(mpdir + "/host_unlocked") == "0\n", "T3d: host_unlocked=0");

    /* T3d: fail (remain=4), block worker on reset_lockout, auth ok (remain=5), stop bridge -> flushed! */
    CHECK_E(start_auth_e(cfd, m, seq, 3007ULL, 0x3007ULL, tid), "T3d: start fail");
    fire_auth_fail();
    CHECK_E(recv_result_e(cfd, 3007ULL, &res, 2000) && res.result_or_tip_code == 1, "T3d: OnResult(1)");
    CHECK_E(start_auth_e(cfd, m, seq, 3008ULL, 0x3008ULL, tid), "T3d: start ok");
    m.reset_lockout_block.store(true);
    int prev_ent = m.reset_lockout_entered.load();
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul_cmd, sizeof(ul_cmd), nullptr, 0, nullptr) == 0,
            "T3d: trigger reset_lockout");
    /* Wait for worker to enter reset_lockout, then inject auth_fail? No, unlock already reset to 5;
     * start fresh fail+ok using BEFORE_LOCK hook on state_save instead so remain=4 is on disk! */
    {
        std::unique_lock<std::mutex> lk(m.mu);
        (void)m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.reset_lockout_entered.load() > prev_ent; });
        m.reset_lockout_block.store(false);
    }
    m.cv.notify_all();
    fire_auth_fail();
    CHECK_E(recv_result_e(cfd, 3008ULL, &res, 2000) && res.result_or_tip_code == 1, "T3d: remain now 4");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 4, "T3d: verify remain=4");
    IoHookCtx hk2;
    hk2.block_async_before_lock = true;
    dijun_fp_bridge_test_set_state_io_hook(state_io_hook_cb, &hk2);
    CHECK_E(start_auth_e(cfd, m, seq, 3009ULL, 0x3009ULL, tid), "T3d: start ok");
    fire_auth_ok(0x3009ULL);
    CHECK_E(recv_result_e(cfd, 3009ULL, &res, 1000) && res.result_or_tip_code == 0, "T3d: OnResult(0)");
    {
        std::unique_lock<std::mutex> lk(hk2.mu);
        CHECK_E(hk2.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return hk2.async_at_before_lock; }),
                "T3d: paused before async write");
    }
    /* Unblock hook asynchronously slightly after calling stop so stop() waits for worker & flushes */
    std::thread rel_th([&]() {
        sleep_ms_e(40);
        std::lock_guard<std::mutex> lk(hk2.mu);
        hk2.block_async_before_lock = false;
        hk2.cv.notify_all();
    });
    close(cfd);
    cfd = -1;
    dijun_fp_bridge_stop(br);
    rel_th.join();
    m.join_all();
    dijun_fp_bridge_destroy(br);
    br = nullptr;
    dijun_fp_bridge_test_set_state_io_hook(nullptr, nullptr);
    EXPECT_E(read_text_e(mpdir + "/host_unlocked") == "1\n", "T3d: host_unlocked=1 persisted before reload");

    br = dijun_fp_bridge_create(&cfg);
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T3d: reload start");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T3d: reload connect");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 5, "T3d: stop() flushed remain=5");

    /* T3d2: deterministically hold hal_worker_loop on pointer_down so stop() exits worker
     * BEFORE mpay_host_unlocked or state_save runs, proving flush_dirty_state_sync_locked()
     * in dijun_fp_bridge_stop() persists both remain=5 and host_unlocked=1. */
    CHECK_E(start_auth_e(cfd, m, seq, 3010ULL, 0x3010ULL, tid), "T3d2: start fail");
    fire_auth_fail();
    CHECK_E(recv_result_e(cfd, 3010ULL, &res, 2000) && res.result_or_tip_code == 1, "T3d2: remain=4");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 4, "T3d2: verify remain=4");
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr) == 0,
            "T3d2: screen off");
    CHECK_E(start_auth_e(cfd, m, seq, 3011ULL, 0x3011ULL, tid), "T3d2: start ok");
    int prev_pd_ent = m.ptr_down_entered.load();
    m.ptr_down_block.store(true);
    struct dijun_fp_touch_req td2 {};
    td2.is_down = 1u; td2.pos_x = 720; td2.pos_y = 2502;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &td2, sizeof(td2), nullptr, 0, nullptr) == 0,
            "T3d2: send touch down");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                              [&]() { return m.ptr_down_entered.load() > prev_pd_ent; }),
                "T3d2: hal_worker_loop deterministically blocked inside pointer_down");
    }
    uint64_t wd2_0 = 0, skd2_0 = 0, awd2_0 = 0;
    dijun_fp_bridge_test_get_state_save_stats(br, &wd2_0, &skd2_0, &awd2_0);
    fire_auth_ok(0x3011ULL);
    CHECK_E(recv_result_e(cfd, 3011ULL, &res, 1000) && res.result_or_tip_code == 0, "T3d2: OnResult(0)");
    EXPECT_E(read_text_e(mpdir + "/host_unlocked") == "0\n",
             "T3d2: worker blocked so host_unlocked still 0 before stop()");
    std::thread rel_pd([&]() {
        sleep_ms_e(50);
        std::lock_guard<std::mutex> lk(m.mu);
        m.ptr_down_block.store(false);
        m.cv.notify_all();
    });
    close(cfd);
    cfd = -1;
    dijun_fp_bridge_stop(br);
    rel_pd.join();
    uint64_t wd2_1 = 0, skd2_1 = 0, awd2_1 = 0;
    dijun_fp_bridge_test_get_state_save_stats(br, &wd2_1, &skd2_1, &awd2_1);
    EXPECT_E(awd2_1 == awd2_0, "T3d2: worker exited without running async state save");
    EXPECT_E(wd2_1 == wd2_0 + 1ULL, "T3d2: stop() sync flush performed the state write");
    bg.reset();
    EXPECT_E(read_text_e(mpdir + "/host_unlocked") == "1\n", "T3d2: stop() sync flush wrote host_unlocked=1");
    br = dijun_fp_bridge_create(&cfg);
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T3d2: reload start");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T3d2: reload connect");
    EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 5, "T3d2: stop() sync flush persisted remain=5");

    /* T3f + T3g: SCREEN_OFF race + TSan stress */
    bool race_ok = true;
    std::atomic<bool> stress_stop{false};
    std::thread prop_th([&]() {
        int pfd = connect_seq_e(d + "/fp.v1");
        if (pfd < 0) return;
        uint32_t pseq = 1u;
        while (!stress_stop.load()) {
            struct dijun_fp_prop_req pr {};
            pr.template_count = 1u; pr.template_ids[0] = tid;
            struct dijun_fp_prop_resp rp {};
            (void)rpc_seq_e(pfd, DIJUN_FP_OP_GET_PROPERTY, pseq++, &pr, sizeof(pr), &rp, sizeof(rp), nullptr, 500);
        }
        close(pfd);
    });
    for (int i = 0; i < 30; ++i) {
        if ((i % 3) == 0) {
            if (start_auth_e(cfd, m, seq, 4000ULL + i * 2, 0x4000ULL + i * 2, tid)) {
                fire_auth_fail();
                (void)recv_result_e(cfd, 4000ULL + i * 2, &res, 1500);
            }
        }
        if (start_auth_e(cfd, m, seq, 4001ULL + i * 2, 0x4001ULL + i * 2, tid)) {
            fire_auth_ok(0x4001ULL + i * 2);
            (void)recv_result_e(cfd, 4001ULL + i * 2, &res, 1500);
        }
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr, 1500);
        sleep_ms_e(5);
        if (read_text_e(mpdir + "/host_unlocked") != "0\n") {
            race_ok = false;
            break;
        }
    }
    stress_stop.store(true);
    prop_th.join();
    EXPECT_E(race_ok, "T3f/T3g: 30x SCREEN_OFF vs async host_unlocked=1 never reverted to 1");

    /* T3h: transient EACCES preserves existing fp_lockout_until.boot, avoids async spin loop,
     * and stop() retries once after directory write permission recovers. */
    if (geteuid() != 0) {
        IoHookCtx hk_err;
        struct T3hGuard {
            std::string p;
            BridgeGuardE *bg;
            ~T3hGuard() {
                (void)chmod(p.c_str(), 0700);
                dijun_fp_bridge_test_set_state_io_hook(nullptr, nullptr);
                if (bg) bg->reset();
            }
        } t3hg{sdir, &bg};
        std::string marker = sdir + "/fp_lockout_until.boot";
        struct stat mst {};
        CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &lk_cmd, sizeof(lk_cmd), nullptr, 0, nullptr) == 0,
                "T3h: lock template");
        EXPECT_E(lstat(marker.c_str(), &mst) == 0 && S_ISREG(mst.st_mode), "T3h: lockout marker created");
        CHECK_E(chmod(sdir.c_str(), 0500) == 0, "T3h: chmod 0500");
        /* Second LOCK_TEMPLATE under EACCES must keep marker and persisted_lockout_marker_active */
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &lk_cmd, sizeof(lk_cmd), nullptr, 0, nullptr);
        EXPECT_E(lstat(marker.c_str(), &mst) == 0 && S_ISREG(mst.st_mode),
                 "T3h: existing lockout marker retained on lock EACCES");
        /* UNLOCK_TEMPLATE under EACCES must NOT unlink marker when fp_state.bin fails */
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &ul_cmd, sizeof(ul_cmd), nullptr, 0, nullptr);
        EXPECT_E(lstat(marker.c_str(), &mst) == 0 && S_ISREG(mst.st_mode),
                 "T3h: existing lockout marker retained on unlock EACCES");
        /* Async AUTH_SUCCEEDED under EACCES logs single error and must NOT spin-loop */
        dijun_fp_bridge_test_set_state_io_hook(state_io_hook_cb, &hk_err);
        CHECK_E(start_auth_e(cfd, m, seq, 3090ULL, 0x3090ULL, tid), "T3h: start auth ok under EACCES");
        fire_auth_ok(0x3090ULL);
        CHECK_E(recv_result_e(cfd, 3090ULL, &res, 1500) && res.result_or_tip_code == 0, "T3h: OnResult(0)");
        {
            std::unique_lock<std::mutex> lk(hk_err.mu);
            EXPECT_E(hk_err.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return hk_err.async_err_cnt >= 1; }),
                     "T3h: async save reported error under EACCES");
        }
        sleep_ms_e(80);
        {
            std::lock_guard<std::mutex> lk(hk_err.mu);
            EXPECT_E(hk_err.async_err_cnt == 1, "T3h: async save did not spin on transient EACCES");
        }
        CHECK_E(chmod(sdir.c_str(), 0700) == 0, "T3h: restore chmod 0700");
        bg.reset();
        EXPECT_E(lstat(marker.c_str(), &mst) != 0 && errno == ENOENT,
                 "T3h: stop() flush retried after chmod 0700 and removed stale lockout marker");
        br = dijun_fp_bridge_create(&cfg);
        CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T3h: reload start");
        cfd = connect_seq_e(d + "/fp.v1");
        CHECK_E(cfd >= 0, "T3h: reload connect");
        EXPECT_E(get_remain_attempts_e(cfd, seq, tid) == 5, "T3h: reload remain=5 after recovery");
    }

    bg.reset();

    /* T3e: R5c corrupt fp_state.bin preservation */
    std::string cd = base + "/t3e";
    std::string cs = cd + "/st";
    mkdir_p_e(cs);
    std::string corrupt(64, '\xA5');
    write_str_e(cs + "/fp_state.bin", corrupt);
    struct dijun_fp_bridge_cfg ccfg {};
    ccfg.sock_dir = cd.c_str();
    ccfg.sock_name = "fp.v1";
    ccfg.state_dir = cs.c_str();
    ccfg.allow_self_uid = true;
    ccfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *cbr = dijun_fp_bridge_create(&ccfg);
    BridgeGuardE cbg{&cbr, nullptr, &m};
    CHECK_E(cbr && dijun_fp_bridge_start(cbr) == 0, "T3e: start corrupt");
    cbg.reset();
    EXPECT_E(read_text_e(cs + "/fp_state.bin") == corrupt, "T3e: corrupt fp_state.bin preserved");

    unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

static void test_t4_p2_r3_1_prewarm_preserved(const std::string &base)
{
    std::string d = base + "/t4", sdir = d + "/st";
    mkdir_p_e(sdir);
    MockHalE m;
    auto ops = make_ops_e(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = d.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    int cfd = -1;
    BridgeGuardE bg{&br, &cfd, &m};
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T4: start");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T4: connect");
    uint32_t seq = 1u;

    /* Advance op_gen via auth + cancel, set blind mode + screen off */
    struct dijun_fp_screen_cmd_req bm {}; bm.command_id = DIJUN_FP_CMD_BLIND_MODE_ON;
    struct dijun_fp_screen_cmd_req soff {}; soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    (void)rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &bm, sizeof(bm), nullptr, 0, nullptr);
    (void)rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr);
    struct dijun_fp_auth_req ar {}; ar.schedule_id = 4401ULL; ar.challenge = 0x4401ULL;
    (void)rpc_seq_e(cfd, DIJUN_FP_OP_AUTHENTICATE, seq++, &ar, sizeof(ar), nullptr, 0, nullptr);
    struct dijun_fp_cancel_req cr {}; cr.schedule_id = 4401ULL;
    (void)rpc_seq_e(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
    sleep_ms_e(40);
    uint64_t cur_gen = dijun_fp_bridge_test_get_op_gen(br);
    CHECK_E(cur_gen >= 2ULL, "T4: op_gen advanced");

    /* Send prewarm TOUCH_EVENT(down=1) while !op.active */
    struct dijun_fp_touch_req tr {};
    tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
    int prev_pd = m.ptr_down_calls.load();
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4: prewarm down");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.ptr_down_calls.load() > prev_pd; }),
                "T4: prewarm ptr_down dispatched");
    }
    EXPECT_E(dijun_fp_bridge_test_get_hal_ptr_down_sent(br), "T4: hal_ptr_down_sent is true");

    /* Inject stale pending_q_cancel with op_gen = cur_gen - 1 (ptr_up=false) -> must NOT clear! */
    int prev_c = m.cancel_calls.load();
    dijun_fp_bridge_test_inject_pending_q_cancel(br, cur_gen - 1ULL, false, true);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.cancel_calls.load() > prev_c; }),
                "T4: stale cancel flushed");
    }
    EXPECT_E(dijun_fp_bridge_test_get_hal_ptr_down_sent(br),
             "T4 (P2-R3-1): stale pending_q_cancel did NOT clear prewarm hal_ptr_down_sent");

    /* Stale pending_q_cancel with ptr_up=true also preserves hal_ptr_down_sent */
    prev_c = m.cancel_calls.load();
    dijun_fp_bridge_test_inject_pending_q_cancel(br, cur_gen - 1ULL, true, true);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.cancel_calls.load() > prev_c; }),
                "T4: stale cancel (ptr_up=true) flushed");
    }
    EXPECT_E(dijun_fp_bridge_test_get_hal_ptr_down_sent(br),
             "T4 (P2-R3-1): stale pending_q_cancel (ptr_up=true) did NOT clear hal_ptr_down_sent");

    /* Lift must clear hal_ptr_down_sent */
    tr.is_down = 0u;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4: prewarm up");
    EXPECT_E(!dijun_fp_bridge_test_get_hal_ptr_down_sent(br),
             "T4 (P2-R3-1): lift cleared hal_ptr_down_sent after stale cancel");

    /* Inject stale cancel with ptr_up=false again and confirm lift dispatches paired pointer_up */
    tr.is_down = 1u;
    prev_pd = m.ptr_down_calls.load();
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4: prewarm down 2");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.ptr_down_calls.load() > prev_pd; }),
                "T4: prewarm ptr_down 2 dispatched");
    }
    prev_c = m.cancel_calls.load();
    dijun_fp_bridge_test_inject_pending_q_cancel(br, cur_gen - 1ULL, false, true);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.cancel_calls.load() > prev_c; }),
                "T4: stale cancel 2 flushed");
    }
    int prev_pu = m.ptr_up_calls.load();
    tr.is_down = 0u;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4: prewarm up 2");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        EXPECT_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.ptr_up_calls.load() > prev_pu; }),
                 "T4 (P2-R3-1): lift dispatched paired pointer_up");
    }

    /* Inject matching op_gen == cur_gen cancel -> MUST clear hal_ptr_down_sent */
    tr.is_down = 1u;
    prev_pd = m.ptr_down_calls.load();
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4b: prewarm down");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.ptr_down_calls.load() > prev_pd; }),
                "T4b: prewarm ptr_down dispatched");
    }
    EXPECT_E(dijun_fp_bridge_test_get_hal_ptr_down_sent(br), "T4b: hal_ptr_down_sent true");
    prev_c = m.cancel_calls.load();
    dijun_fp_bridge_test_inject_pending_q_cancel(br, cur_gen, false, true);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.cancel_calls.load() > prev_c; }),
                "T4b: same-gen cancel flushed");
    }
    EXPECT_E(!dijun_fp_bridge_test_get_hal_ptr_down_sent(br),
             "T4b: same-gen pending_q_cancel cleared hal_ptr_down_sent");

    /* Release finger so b->finger_down resets before T4c down */
    tr.is_down = 0u;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4b: prewarm up");

    /* Inject op_gen == 0 (unscoped/wildcard) cancel -> MUST clear hal_ptr_down_sent */
    tr.is_down = 1u;
    prev_pd = m.ptr_down_calls.load();
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "T4c: prewarm down");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.ptr_down_calls.load() > prev_pd; }),
                "T4c: prewarm ptr_down dispatched");
    }
    EXPECT_E(dijun_fp_bridge_test_get_hal_ptr_down_sent(br), "T4c: hal_ptr_down_sent true");
    prev_c = m.cancel_calls.load();
    dijun_fp_bridge_test_inject_pending_q_cancel(br, 0ULL, false, true);
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_E(m.cv.wait_for(lk, std::chrono::milliseconds(1000), [&]() { return m.cancel_calls.load() > prev_c; }),
                "T4c: zero-gen cancel flushed");
    }
    EXPECT_E(!dijun_fp_bridge_test_get_hal_ptr_down_sent(br),
             "T4c: zero-gen pending_q_cancel cleared hal_ptr_down_sent");

    bg.reset();
}

int main(int argc, char **argv)
{
    if (argc < 2 || !argv[1][0]) {
        std::fprintf(stderr, "Usage: %s <dijun_fod_touch_bridge_host> [work_dir]\n", argv[0]);
        return 2;
    }
    std::string fod_bin = argv[1];
    std::string base = (argc >= 3 && argv[2][0]) ? std::string(argv[2]) : std::string(".");
    std::string work = base + "/le_w_" + std::to_string(static_cast<long>(getpid()));
    mkdir_p_e(work);

    /* TSan lazy internal FD warmup */
    std::thread([]() {}).join();
    int fd0 = count_open_fds_e();
    test_t1_fod_helpers_and_abi(work);
    test_t2_fod_deferred_wakeup(work, fod_bin);
    test_t3_async_state_save(work);
    test_t4_p2_r3_1_prewarm_preserved(work);
    int fd1 = count_open_fds_e();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;

    std::printf("TEST_R8R9_LANE_E_FP pass=%d fail=%d fd_delta=%d\n",
                g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0 && fd_delta == 0) ? 0 : 1;
}
