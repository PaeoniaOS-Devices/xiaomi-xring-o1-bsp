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
#include "../../display-vdi/src/composer_vdi/dijun_fod_early_preon.h"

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

struct dijun_fod_haptic_ctx_abi {
    int     fd;
    int16_t effect_id;
    int32_t uploaded_ms;
    bool    uploaded;
};

struct dijun_fod_haptic_ops_abi {
    void    *user_ctx;
    int    (*open_fn)(void *user_ctx);
    int    (*ioctl_sff_fn)(void *user_ctx, int fd, struct ff_effect *eff);
    int    (*ioctl_rmff_fn)(void *user_ctx, int fd, int16_t effect_id);
    ssize_t(*write_fn)(void *user_ctx, int fd, const struct input_event *ev, size_t len);
    int    (*close_fn)(void *user_ctx, int fd);
};

struct dijun_fod_haptics_conf_abi {
    bool     muted;
    bool     has_tap_pct;
    int32_t  style;
    uint32_t tap_pct;
    uint32_t peak_pct;
    uint32_t taper_pct;
    bool     has_fod_peak_pct;
    uint32_t fod_peak_pct;
};

struct dijun_fod_haptic_result_abi {
    bool     owt_ok;
    bool     fallback_ram5;
    bool     muted;
    uint32_t peak_pct;
    uint32_t taper_pct;
    bool     ff_gain_applied;
    uint16_t ff_gain_val;
};

struct dijun_fod_up_glitch_state_abi {
    bool     pending;
    uint64_t since_ms;
    uint64_t due_ms;
    int32_t  last_x;
    int32_t  last_y;
    bool     was_from_lpwg;
    uint32_t merged_cnt;
    uint32_t flushed_cnt;
};

struct dijun_fod_haptic_guard_abi {
    bool     has_last_haptic;
    uint64_t last_haptic_mono_ms;
    uint64_t cur_op_gen;
    uint64_t haptic_fired_op_gen;
    bool     await_finger_lift_after_op_end;
    bool     lift_clear_tracking;
    uint64_t lift_clear_since_ms;
    uint32_t suppressed_reentry_cnt;
    uint32_t suppressed_cooldown_cnt;
};

struct dijun_fod_pwle_spec_abi {
    uint32_t atk_qms, taper_qms, brake_qms, base_peak_pct, base_taper_pct, atk_hz, settle_hz;
};

extern "C" {
int      dijun_fod_parse_mode_conf(const char *conf_path, void *out_conf);
int32_t  dijun_fod_parse_wakeup_fallback_delay_ms(const char *conf_path);
int32_t  dijun_fod_parse_haptic_enable(const char *conf_path);
int32_t  dijun_fod_parse_haptic_profile(const char *conf_path);
bool     dijun_fod_should_defer_fod_enable_refresh(int32_t last_xm_fod_en, int32_t want_en,
                                                   bool finger_actively_pressed,
                                                   bool touch_resets_increased,
                                                   bool evdev_reattached);
bool     dijun_fod_should_defer_wakeup(bool active_op, bool enroll_op, int32_t wakeup_fallback_delay_ms);
bool     dijun_fod_should_dispatch_touch(int32_t brightness, const char *conf_path,
                                         const char *bat_cap_path, int32_t *out_haptic_ms);
int32_t  dijun_fod_should_trigger_haptic(int32_t brightness, bool active_op, bool enroll_op,
                                         int32_t haptic_ms, int32_t haptic_on_enroll_touch);
void     dijun_fod_haptic_guard_init(struct dijun_fod_haptic_guard_abi *g);
void     dijun_fod_haptic_guard_on_op_start(struct dijun_fod_haptic_guard_abi *g, bool screen_is_on);
void     dijun_fod_haptic_guard_on_op_end(struct dijun_fod_haptic_guard_abi *g);
bool     dijun_fod_haptic_guard_update_lift(struct dijun_fod_haptic_guard_abi *g,
                                            bool all_phys_slots_clear, uint64_t now_ms);
int32_t  dijun_fod_should_trigger_haptic_guarded(struct dijun_fod_haptic_guard_abi *g,
                                                 int32_t brightness, bool active_op, bool enroll_op,
                                                 int32_t haptic_ms, int32_t haptic_on_enroll_touch,
                                                 uint64_t now_ms, uint64_t op_gen,
                                                 int32_t *out_deny_reason);
void     dijun_fod_haptic_guard_record_fired(struct dijun_fod_haptic_guard_abi *g,
                                             uint64_t now_ms, uint64_t op_gen);
uint32_t dijun_fod_resolve_pwle_peak_pct(bool has_tap_pct, int32_t tap_pct);
uint32_t dijun_fod_resolve_pwle_taper_pct(uint32_t peak_pct);
int      dijun_fod_load_haptics_conf(const char *profile_path, const char *overlay_path,
                                     struct dijun_fod_haptics_conf_abi *out_conf);
int      dijun_fod_build_cs40l26_pwle_effect_spec(const struct dijun_fod_pwle_spec_abi *spec,
                                                  uint32_t peak_pct, int32_t duration_ms,
                                                  struct ff_effect *out_eff, int16_t custom_data[32]);
int      dijun_fod_build_cs40l26_pwle_effect(uint32_t peak_pct, int32_t duration_ms,
                                             struct ff_effect *out_eff, int16_t custom_data[32]);
int      dijun_fod_build_cs40l26_ram_slot_effect(int16_t slot, int32_t duration_ms,
                                                 struct ff_effect *out_eff, int16_t custom_data[2]);
int      dijun_fod_build_safe_cs40l26_effect(int32_t duration_ms, struct ff_effect *out_eff,
                                             int16_t custom_data[2]);
void     dijun_fod_haptic_init(void *ctx);
int      dijun_fod_haptic_trigger_with_ops(void *ctx, const void *ops, int32_t duration_ms);
int      dijun_fod_haptic_trigger_with_ops_ex(void *ctx, const void *ops, int32_t duration_ms,
                                              const char *profile_path, const char *overlay_path);
int      dijun_fod_haptic_trigger_with_ops_v2(void *ctx, const void *ops, int32_t duration_ms,
                                              const char *profile_path, const char *overlay_path,
                                              struct dijun_fod_haptic_result_abi *out_res);
int      dijun_fod_haptic_trigger_with_ops_v3(void *ctx, const void *ops, int32_t duration_ms,
                                              const char *profile_path, const char *overlay_path,
                                              int32_t haptic_profile,
                                              struct dijun_fod_haptic_result_abi *out_res);
void     dijun_fod_haptic_release_with_ops(void *ctx, const void *ops);
int      dijun_fod_scan_cs40l26_evdev(const char *dev_input_dir, const char *sysfs_root,
                                      uint32_t *out_eacces_cnt);
bool     dijun_fod_should_defer_lpwg_glitch_up(bool fod_pressed, bool from_lpwg_slot,
                                               bool screen_is_on, bool allow_defer);
void     dijun_fod_up_glitch_arm(struct dijun_fod_up_glitch_state_abi *ug, uint64_t now_ms,
                                 int32_t last_x, int32_t last_y, bool was_from_lpwg);
bool     dijun_fod_up_glitch_expired(const struct dijun_fod_up_glitch_state_abi *ug, uint64_t now_ms);
bool     dijun_fod_up_glitch_try_merge(struct dijun_fod_up_glitch_state_abi *ug, uint64_t now_ms);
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


static void test_t5_r7_haptics_eacces_waveform_and_low_bat_zero(const std::string &work)
{
    /* 1. Default low_bat_cutoff_pct == 0 disables unnecessary 15% screen-off cutoff while retaining opt-in */
    EXPECT_E(DIJUN_FP_LOW_BAT_CUTOFF_PCT == 0, "T5: DIJUN_FP_LOW_BAT_CUTOFF_PCT defaults to 0");
    std::string conf0 = work + "/t5_fp_mode_zero.conf";
    std::string conf20 = work + "/t5_fp_mode_20.conf";
    std::string bat_low = work + "/t5_bat_low";
    std::string bat_zero = work + "/t5_bat_zero";
    std::string bat_hi = work + "/t5_bat_hi";
    CHECK_E(write_str_e(conf0, "blind_unlock=1\nlow_bat_cutoff_pct=0\nhaptic_ms=12\n"), "T5: write conf0");
    CHECK_E(write_str_e(conf20, "blind_unlock=1\nlow_bat_cutoff_pct=20\nhaptic_ms=12\n"), "T5: write conf20");
    CHECK_E(write_str_e(bat_low, "5\n"), "T5: write bat 5%");
    CHECK_E(write_str_e(bat_zero, "0\n"), "T5: write bat 0%");
    CHECK_E(write_str_e(bat_hi, "30\n"), "T5: write bat 30%");

    dijun_fod_mode_conf_abi_check mc {};
    EXPECT_E(dijun_fod_parse_mode_conf(nullptr, &mc) == 0 && mc.low_bat_cutoff_pct == 0,
             "T5: parse_mode_conf default low_bat_cutoff_pct == 0");
    EXPECT_E(dijun_fod_parse_mode_conf(conf0.c_str(), &mc) == 0 && mc.low_bat_cutoff_pct == 0,
             "T5: parse_mode_conf accepts explicit low_bat_cutoff_pct=0");
    EXPECT_E(dijun_fod_parse_mode_conf(conf20.c_str(), &mc) == 0 && mc.low_bat_cutoff_pct == 20,
             "T5: parse_mode_conf preserves opt-in low_bat_cutoff_pct=20");

    int32_t hms = -1;
    EXPECT_E(dijun_fod_should_dispatch_touch(0, conf0.c_str(), bat_low.c_str(), &hms) && hms == 12,
             "T5: cutoff=0 allows screen-off blind unlock at 5% SOC");
    EXPECT_E(dijun_fod_should_dispatch_touch(0, conf0.c_str(), bat_zero.c_str(), &hms) && hms == 12,
             "T5: cutoff=0 allows screen-off blind unlock at 0% SOC");
    EXPECT_E(!dijun_fod_should_dispatch_touch(0, conf20.c_str(), bat_low.c_str(), &hms),
             "T5: opt-in cutoff=20 blocks screen-off blind unlock at 5% SOC");
    EXPECT_E(dijun_fod_should_dispatch_touch(0, conf20.c_str(), bat_hi.c_str(), &hms),
             "T5: opt-in cutoff=20 allows screen-off blind unlock at 30% SOC");

    struct dijun_fp_mode_state mst {};
    EXPECT_E(dijun_fp_eval_mode_conf(conf0.c_str(), bat_low.c_str(), 0, &mst) == 0 &&
             mst.low_bat_cutoff_pct == 0 && mst.effective_blind_unlock,
             "T5: sidecar eval_mode_conf cutoff=0 allows 5% SOC");
    EXPECT_E(dijun_fp_eval_mode_conf(conf20.c_str(), bat_low.c_str(), 0, &mst) == 0 &&
             mst.low_bat_cutoff_pct == 20 && !mst.effective_blind_unlock,
             "T5: sidecar eval_mode_conf opt-in cutoff=20 blocks 5% SOC");

    /* 2. R12 Cand-1 CrispTick: 64B OWT Bank-2 Type-12 DVL+CLAB PWLE (8.00 ms total,
     *    200->135 Hz ATK 6 qms [1.50 ms] @ 60% VBST [0x04CD], 135 Hz TAPER 4 qms [1.00 ms]
     *    60%->24% [0x01EC] -> 10 qms = 2.50 ms <= kSafePwleMaxDriveQms=11,
     *    30 Hz CLAB brake 22 qms [5.50 ms], replay.length >= 16 ms) */
    auto rd_u24_be = [](const uint8_t *p) -> uint32_t {
        return (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               static_cast<uint32_t>(p[3]);
    };

    struct ff_effect peff {};
    int16_t pdata[32] {};
    EXPECT_E(dijun_fod_build_cs40l26_pwle_effect(60u, 12, &peff, pdata) == 0 &&
             peff.type == FF_PERIODIC && peff.type != FF_RUMBLE &&
             peff.u.periodic.waveform == FF_CUSTOM &&
             peff.u.periodic.custom_len == 32u &&
             peff.replay.length == 16u && /* floored >= 16ms so DSP TIMEOUT_MS never clips 8.00ms CLAB */
             static_cast<uint16_t>(peff.u.periodic.magnitude) <= 0x4000u,
             "T5: Cand-1 CrispTick 64B OWT Type-12 PWLE metadata & replay.length>=16ms");

    uint8_t raw[64] {};
    std::memcpy(raw, pdata, sizeof(raw));
    EXPECT_E(raw[0] == 0x00u && rd_u24_be(&raw[0]) == 0x02000Cu &&
             pdata[1] == 0x0C00 && /* CS40L26_WT_TYPE12_IDENTIFIER on little-endian */
             raw[4] == 0x00u && rd_u24_be(&raw[4]) == 0x000003u &&
             raw[8] == 0x00u && rd_u24_be(&raw[8]) == 0x00000Du,
             "T5: PWLE header word0=0x02000C (DVL on, s16[1]==0x0C00), offset=3, payload_words=13");
    EXPECT_E(raw[12] == 0x00u && rd_u24_be(&raw[12]) == 0x800040u &&
             raw[16] == 0x00u && rd_u24_be(&raw[16]) == 0x000000u &&
             raw[60] == 0x00u && rd_u24_be(&raw[60]) == 0x000000u,
             "T5: Cand-1 CrispTick PWLE wlen=64 samples@8kHz (32 qms = 8.00ms) + zero meta/terminator");

    /* Decode all 5 Cand-1 PWLE segments and verify exact frequency, qms <= 11 drive, level12, flags */
    uint32_t total_qms = 0u;
    const uint32_t exp_hdr[5]   = { 5u, 0u, 0u, 0u, 0u };
    const uint32_t exp_qms[5]   = { 0u, 6u, 4u, 0u, 22u };
    const uint32_t exp_lv[5]    = { 0x04CCu, 0x04CCu, 0x01EBu, 0u, 0u }; /* 60% (0x04CC) & 24% (0x01EB) VBST */
    const uint32_t exp_fq[5]    = { 200u * 4u, 135u * 4u, 135u * 4u, 30u * 4u, 30u * 4u };
    const uint32_t exp_flags[5] = { 0x01u, 0x09u, 0x01u, 0x05u, 0x05u };
    bool segs_exact = true;
    for (size_t si = 0u; si < 5u; ++si) {
        size_t off = 20u + si * 8u;
        if (raw[off] != 0x00u || raw[off + 4u] != 0x00u) segs_exact = false;
        uint32_t hi = rd_u24_be(&raw[off]);
        uint32_t lo = rd_u24_be(&raw[off + 4u]);
        uint32_t hdr4  = (hi >> 20) & 0x0Fu;
        uint32_t qms   = (hi >> 4) & 0xFFFFu;
        uint32_t lv12  = ((hi & 0x0Fu) << 8) | ((lo >> 16) & 0xFFu);
        uint32_t fq    = (lo >> 4) & 0x0FFFu;
        uint32_t flg4  = lo & 0x0Fu;
        total_qms += qms;
        if (hdr4 != exp_hdr[si] || qms != exp_qms[si] || lv12 != exp_lv[si] ||
            fq != exp_fq[si] || flg4 != exp_flags[si]) {
            segs_exact = false;
        }
    }
    EXPECT_E(segs_exact && (exp_qms[1] + exp_qms[2]) <= 11u && total_qms == 32u,
             "T5: Cand-1 PWLE 5 segments exact (200->135Hz, 6+4=10<=11 qms=2.50ms, 22 qms CLAB, 60%/24%)");

    /* Hard crisp drive ceiling <= 11 qms: 7+4=11 allowed; 8+4=12, 7+5=12, 22+9=31 MUST reject (-EINVAL) */
    {
        dijun_fod_pwle_spec_abi s_ok11 { 7u, 4u, 22u, 60u, 24u, 200u, 135u };
        dijun_fod_pwle_spec_abi s_bad12a { 8u, 4u, 22u, 60u, 24u, 200u, 135u };
        dijun_fod_pwle_spec_abi s_bad12b { 7u, 5u, 22u, 60u, 24u, 200u, 135u };
        dijun_fod_pwle_spec_abi s_old_r11 { 22u, 9u, 26u, 64u, 24u, 140u, 130u };
        struct ff_effect teff {};
        int16_t tdat[32] {};
        EXPECT_E(dijun_fod_build_cs40l26_pwle_effect_spec(&s_ok11, 60u, 12, &teff, tdat) == 0 &&
                 dijun_fod_build_cs40l26_pwle_effect_spec(&s_bad12a, 60u, 12, &teff, tdat) == -EINVAL &&
                 dijun_fod_build_cs40l26_pwle_effect_spec(&s_bad12b, 60u, 12, &teff, tdat) == -EINVAL &&
                 dijun_fod_build_cs40l26_pwle_effect_spec(&s_old_r11, 64u, 12, &teff, tdat) == -EINVAL,
                 "T5: PWLE drive ceiling strictly enforces <= 11 qms (rejects 12 qms and R11 31 qms with -EINVAL)");
    }

    /* Optional blue_switch PWLE spec (215->140Hz, 5+3=8 qms=2.00ms, 58%/22%, 21 qms CLAB, wlen=58) */
    {
        dijun_fod_pwle_spec_abi s_bs { 5u, 3u, 21u, 58u, 22u, 215u, 140u };
        struct ff_effect bseff {};
        int16_t bsdat[32] {};
        EXPECT_E(dijun_fod_build_cs40l26_pwle_effect_spec(&s_bs, 58u, 12, &bseff, bsdat) == 0 &&
                 bseff.replay.length == 16u && bsdat[1] == 0x0C00,
                 "T5: blue_switch PWLE builds cleanly (replay>=16ms)");
        uint8_t braw[64] {};
        std::memcpy(braw, bsdat, sizeof(braw));
        uint32_t b_lv = ((rd_u24_be(&braw[20]) & 0x0Fu) << 8) | ((rd_u24_be(&braw[24]) >> 16) & 0xFFu);
        EXPECT_E(rd_u24_be(&braw[12]) == 0x80003Au && b_lv == 0x04A3u,
                 "T5: blue_switch PWLE exact wlen=58 (29 qms = 7.25ms) & 58% VBST (0x04A3)");
    }

    /* Optional Bank-0 RAM[7] slot builder & unsafe RAM[1]/RAM[3] rejection */
    {
        struct ff_effect r7eff {};
        int16_t r7dat[2] = { -1, -1 };
        EXPECT_E(dijun_fod_build_cs40l26_ram_slot_effect(7, 12, &r7eff, r7dat) == 0 &&
                 r7dat[0] == 0 && r7dat[1] == 7 && r7eff.u.periodic.custom_len == 2u &&
                 dijun_fod_build_cs40l26_ram_slot_effect(1, 12, &r7eff, r7dat) == -EINVAL &&
                 dijun_fod_build_cs40l26_ram_slot_effect(3, 12, &r7eff, r7dat) == -EINVAL,
                 "T5: Bank-0 RAM[7] builder ok & strictly rejects unsafe RAM[1]/RAM[3]");
    }

    /* fp_mode.conf fod_haptic_profile parser: off (-1, default), crisp (0), blue_switch (1), ram7 (2), invalid->off */
    {
        std::string po = work + "/t5_prof_off.conf";
        std::string pc = work + "/t5_prof_crisp.conf";
        std::string pb = work + "/t5_prof_bs.conf";
        std::string pr = work + "/t5_prof_ram7.conf";
        std::string px = work + "/t5_prof_bad.conf";
        CHECK_E(write_str_e(po, "fod_haptic_profile=off\n"), "T5: write off conf");
        CHECK_E(write_str_e(pc, "fod_haptic_profile=crisp\n"), "T5: write crisp conf");
        CHECK_E(write_str_e(pb, "fod_haptic_profile=blue_switch # mech\n"), "T5: write blue_switch conf");
        CHECK_E(write_str_e(pr, "fod_haptic_profile=ram7\n"), "T5: write ram7 conf");
        CHECK_E(write_str_e(px, "fod_haptic_profile=ram1\n"), "T5: write invalid prof conf");
        EXPECT_E(dijun_fod_parse_haptic_profile(nullptr) == -1 &&
                 dijun_fod_parse_haptic_profile((work + "/t5_prof_missing.conf").c_str()) == -1 &&
                 dijun_fod_parse_haptic_profile(po.c_str()) == -1 &&
                 dijun_fod_parse_haptic_profile(pc.c_str()) == 0 &&
                 dijun_fod_parse_haptic_profile(pb.c_str()) == 1 &&
                 dijun_fod_parse_haptic_profile(pr.c_str()) == 2 &&
                 dijun_fod_parse_haptic_profile(px.c_str()) == -1,
                 "T5: fp_mode.conf fod_haptic_profile parses off(-1)/crisp(0)/blue_switch(1)/ram7(2) & defaults missing/invalid->-1");
    }

    /* Hard VBST clamp guards: <= 64% (0x051E) ceiling & >= 36% (0x02E1) floor */
    struct ff_effect peff_hi {}, peff_lo {};
    int16_t pdata_hi[32] {}, pdata_lo[32] {};
    EXPECT_E(dijun_fod_build_cs40l26_pwle_effect(99u, 12, &peff_hi, pdata_hi) == 0 &&
             dijun_fod_build_cs40l26_pwle_effect(5u, 12, &peff_lo, pdata_lo) == 0,
             "T5: PWLE builder accepts out-of-range inputs and clamps safely");
    uint8_t rhi[64] {}, rlo[64] {};
    std::memcpy(rhi, pdata_hi, sizeof(rhi));
    std::memcpy(rlo, pdata_lo, sizeof(rlo));
    uint32_t hi_lv = ((rd_u24_be(&rhi[20]) & 0x0Fu) << 8) | ((rd_u24_be(&rhi[24]) >> 16) & 0xFFu);
    uint32_t lo_lv = ((rd_u24_be(&rlo[20]) & 0x0Fu) << 8) | ((rd_u24_be(&rlo[24]) >> 16) & 0xFFu);
    EXPECT_E(hi_lv == 0x051Eu && lo_lv == 0x02E1u,
             "T5: PWLE lvl12 hard-clamped to [36% (0x02E1), 64% (0x051E)] VBST");

    /* Bank-0 fallback effect MUST be smooth RAM[5] (NEVER RAM[1], NEVER RAM[3], NEVER FF_RUMBLE) */
    struct ff_effect fb_eff {};
    int16_t cdata[2] = { -1, -1 };
    EXPECT_E(dijun_fod_build_safe_cs40l26_effect(14, &fb_eff, cdata) == 0 &&
             fb_eff.type == FF_PERIODIC && fb_eff.type != FF_RUMBLE &&
             fb_eff.u.periodic.waveform == FF_CUSTOM &&
             fb_eff.u.periodic.custom_len == 2u &&
             fb_eff.replay.length == 14u &&
             cdata[0] == 0 && cdata[1] == 5 && cdata[1] != 1 && cdata[1] != 3 &&
             static_cast<uint16_t>(fb_eff.u.periodic.magnitude) <= 0x4000u,
             "T5: Bank-0 fallback effect is strictly RAM[5] 14ms (never RAM[1]/RAM[3] or FF_RUMBLE)");

    /* 3. haptics_profile.conf + haptics_cs40l26.conf parsing: Cand-1 defaults 60%/24% VBST
     *    even when UI tap_pct=52 is set; honors style=7 mute and optional fod_peak_pct [36%,64%]. */
    dijun_fod_haptics_conf_abi hc {};
    EXPECT_E(dijun_fod_load_haptics_conf((work + "/no_prof.conf").c_str(),
                                         (work + "/no_ov.conf").c_str(), &hc) == 0 &&
             !hc.muted && hc.peak_pct == 60u && hc.taper_pct == 24u,
             "T5: missing haptics conf uses Cand-1 60%/24% default (unmuted)");

    std::string hprof = work + "/t5_haptics_profile.conf";
    std::string hov   = work + "/t5_haptics_cs40l26.conf";
    std::string hfod  = work + "/t5_haptics_fod52.conf";
    CHECK_E(write_str_e(hprof, "style=0\ntap_pct=60\n"), "T5: write base haptics profile");
    CHECK_E(write_str_e(hov, "tap_pct=52 # live device UI tap overlay\n"), "T5: write tap_pct=52 overlay");
    CHECK_E(write_str_e(hfod, "tap_pct=52\nfod_peak_pct=52\n"), "T5: write explicit fod_peak_pct=52 overlay");
    EXPECT_E(dijun_fod_load_haptics_conf(hprof.c_str(), hov.c_str(), &hc) == 0 &&
             !hc.muted && hc.has_tap_pct && hc.tap_pct == 52u &&
             !hc.has_fod_peak_pct && hc.peak_pct == 60u && hc.taper_pct == 24u,
             "T5: UI tap_pct=52 does NOT weaken Cand-1 screen-off FOD below 60%/24% VBST");
    EXPECT_E(dijun_fod_load_haptics_conf(hprof.c_str(), hfod.c_str(), &hc) == 0 &&
             !hc.muted && hc.has_fod_peak_pct && hc.fod_peak_pct == 52u &&
             hc.peak_pct == 52u && hc.taper_pct == 21u,
             "T5: explicit fod_peak_pct=52 overrides linearly within [36%, 64%] VBST");

    EXPECT_E(dijun_fod_resolve_pwle_peak_pct(false, 0) == 60u &&
             dijun_fod_resolve_pwle_peak_pct(true, 64) == 64u &&
             dijun_fod_resolve_pwle_peak_pct(true, 60) == 60u &&
             dijun_fod_resolve_pwle_peak_pct(true, 52) == 52u &&
             dijun_fod_resolve_pwle_peak_pct(true, 50) == 50u &&
             dijun_fod_resolve_pwle_peak_pct(true, 36) == 36u &&
             dijun_fod_resolve_pwle_peak_pct(true, 10) == 36u &&
             dijun_fod_resolve_pwle_peak_pct(true, 0) == 36u &&
             dijun_fod_resolve_pwle_peak_pct(true, 100) == 64u &&
             dijun_fod_resolve_pwle_peak_pct(true, 180) == 64u,
             "T5: linear peak_pct mapping & [36%, 64%] hard boundary clamps exact");

    std::string hmute = work + "/t5_haptics_mute.conf";
    CHECK_E(write_str_e(hmute, "style=7\ntap_pct=52\n"), "T5: write style=7 mute conf");
    EXPECT_E(dijun_fod_load_haptics_conf(hmute.c_str(), (work + "/no_ov.conf").c_str(), &hc) == 0 &&
             hc.muted && hc.style == 7,
             "T5: style=7 sets muted=true");

    std::string hmute_off = work + "/t5_haptics_off.conf";
    CHECK_E(write_str_e(hmute_off, "style=off\n"), "T5: write style=off conf");
    EXPECT_E(dijun_fod_load_haptics_conf(hprof.c_str(), hmute_off.c_str(), &hc) == 0 &&
             hc.muted && hc.style == 7,
             "T5: overlay style=off overrides base style=0");

    EXPECT_E(dijun_fod_should_trigger_haptic(0, false, false, 12, 0) == 12,
             "T5: screen-off blind unlock vibrates");
    EXPECT_E(dijun_fod_should_trigger_haptic(512, true, false, 12, 0) == 0,
             "T5: screen-on unlock stays silent (anti-double-buzz)");
    EXPECT_E(dijun_fod_should_trigger_haptic(512, true, true, 12, 0) == 0,
             "T5: screen-on enroll silent by default");
    EXPECT_E(dijun_fod_should_trigger_haptic(512, true, true, 12, 1) == 12,
             "T5: screen-on enroll vibrates when opt-in switch=1");

    /* 4. Live ops verification: Scheme A PWLE upload, mandatory EV_FF/FF_GAIN=100 (0..100 kernel-legal)
     *    STRICTLY before every EV_FF play, style=7 skip, hot-reload rmff, gain-write error handling,
     *    and PWLE upload failure -> Bank-0 RAM[5] 14ms fallback (never RAM[1]/RAM[3]) */
    struct MockHapCap {
        int open_cnt = 0;
        int sff_cnt = 0;
        int rmff_cnt = 0;
        int close_cnt = 0;
        int ff_gain_writes = 0;
        int ff_gain_oob_writes = 0;
        int ram1_or_3_uploads = 0;
        int rumble_uploads = 0;
        int open_errno = 0;
        int fail_pwle_errno = 0;
        int fail_gain_errno = 0;
        int gain_eintr_left = 0;
        int play_eintr_left = 0;
        uint16_t last_type = 0;
        uint16_t last_waveform = 0;
        uint16_t last_replay_ms = 0;
        uint32_t last_custom_len = 0;
        std::vector<int16_t> last_custom_data;
        std::vector<struct input_event> writes;
    } mcap;
    dijun_fod_haptic_ops_abi hops {};
    hops.user_ctx = &mcap;
    hops.open_fn = [](void *u) -> int {
        auto *m = static_cast<MockHapCap *>(u);
        m->open_cnt++;
        if (m->open_errno != 0) {
            errno = m->open_errno;
            return -1;
        }
        return 42;
    };
    hops.ioctl_sff_fn = [](void *u, int, struct ff_effect *e) -> int {
        auto *m = static_cast<MockHapCap *>(u);
        m->sff_cnt++;
        if (e->type == FF_RUMBLE) m->rumble_uploads++;
        if (e->u.periodic.custom_len == 2u && e->u.periodic.custom_data &&
            e->u.periodic.custom_data[0] == 0 &&
            (e->u.periodic.custom_data[1] == 1 || e->u.periodic.custom_data[1] == 3)) {
            m->ram1_or_3_uploads++;
        }
        if (m->fail_pwle_errno != 0 && e->u.periodic.custom_len == 32u) {
            errno = m->fail_pwle_errno;
            return -1;
        }
        m->last_type = e->type;
        m->last_waveform = e->u.periodic.waveform;
        m->last_replay_ms = e->replay.length;
        m->last_custom_len = e->u.periodic.custom_len;
        m->last_custom_data.clear();
        if (e->u.periodic.custom_data && e->u.periodic.custom_len > 0u) {
            m->last_custom_data.assign(e->u.periodic.custom_data,
                                       e->u.periodic.custom_data + e->u.periodic.custom_len);
        }
        e->id = static_cast<int16_t>(6 + m->sff_cnt);
        return 0;
    };
    hops.ioctl_rmff_fn = [](void *u, int, int16_t) -> int {
        static_cast<MockHapCap *>(u)->rmff_cnt++;
        return 0;
    };
    hops.write_fn = [](void *u, int, const struct input_event *ev, size_t len) -> ssize_t {
        if (len != sizeof(struct input_event)) return -1;
        auto *m = static_cast<MockHapCap *>(u);
        if (ev->type == EV_FF && ev->code == FF_GAIN) {
            if (m->gain_eintr_left > 0) {
                m->gain_eintr_left--;
                errno = EINTR;
                return -1;
            }
            if (m->fail_gain_errno != 0) {
                errno = m->fail_gain_errno;
                return -1;
            }
            m->ff_gain_writes++;
            /* Mirror kernel cs40l26_set_gain() check: gain >= 101 (incl. 0xFFFF) is out of bounds! */
            if (ev->value < 0 || ev->value > 100) {
                m->ff_gain_oob_writes++;
            }
        } else if (ev->type == EV_FF && m->play_eintr_left > 0) {
            m->play_eintr_left--;
            errno = EINTR;
            return -1;
        }
        m->writes.push_back(*ev);
        return static_cast<ssize_t>(len);
    };
    hops.close_fn = [](void *u, int) -> int {
        static_cast<MockHapCap *>(u)->close_cnt++;
        return 0;
    };

    dijun_fod_haptic_ctx_abi hctx {};
    dijun_fod_haptic_init(&hctx);
    dijun_fod_haptic_result_abi hres {};

    /* 4a. style=7 mute skips vibration completely (0 opens, 0 ioctls, 0 writes, 0 FF_GAIN) */
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v2(&hctx, &hops, 12,
                                                  hmute.c_str(), (work + "/no_ov.conf").c_str(),
                                                  &hres) == 0 &&
             hres.muted && !hres.owt_ok && !hres.fallback_ram5 && !hres.ff_gain_applied &&
             mcap.open_cnt == 0 && mcap.sff_cnt == 0 && mcap.writes.empty(),
             "T5: style=7 mute skips evdev open/ioctl/write completely");

    /* 4b. Cand-1 PWLE upload with live tap_pct=52 overlay -> 60% VBST + EV_FF/FF_GAIN=100 before play */
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v2(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), &hres) == 0 &&
             hres.owt_ok && !hres.fallback_ram5 && !hres.muted &&
             hres.peak_pct == 60u && hres.taper_pct == 24u &&
             hres.ff_gain_applied && hres.ff_gain_val == 100u,
             "T5: Cand-1 PWLE trigger v2 ok (owt_ok=1, peak_pct=60, taper_pct=24, ff_gain=100)");
    EXPECT_E(mcap.last_type == FF_PERIODIC && mcap.last_waveform == FF_CUSTOM &&
             mcap.last_custom_len == 32u && mcap.last_replay_ms == 16u &&
             mcap.last_custom_data.size() == 32u && mcap.last_custom_data[1] == 0x0C00,
             "T5: uploaded 64B Cand-1 OWT Type-12 PWLE (replay=16ms, s16[1]=0x0C00)");
    EXPECT_E(mcap.ff_gain_writes == 1 && mcap.ff_gain_oob_writes == 0 &&
             mcap.writes.size() == 2u &&
             mcap.writes[0].type == EV_FF && mcap.writes[0].code == FF_GAIN &&
             mcap.writes[0].value == 100 &&
             mcap.writes[1].type == EV_FF && mcap.writes[1].code == static_cast<uint16_t>(hctx.effect_id) &&
             mcap.writes[1].value == 1,
             "T5: EV_FF/FF_GAIN=100 (kernel-legal 0 dB) written STRICTLY before EV_FF play");

    /* Verify uploaded PWLE carries 60% VBST (0x04CC) inside Seg 0 & Seg 1 */
    uint8_t up_raw[64] {};
    if (mcap.last_custom_data.size() == 32u) {
        std::memcpy(up_raw, mcap.last_custom_data.data(), sizeof(up_raw));
    }
    uint32_t up_lv = ((rd_u24_be(&up_raw[20]) & 0x0Fu) << 8) | ((rd_u24_be(&up_raw[24]) >> 16) & 0xFFu);
    EXPECT_E(mcap.last_custom_data.size() == 32u && up_lv == 0x04CCu,
             "T5: uploaded Cand-1 PWLE carries exact 60% VBST (0x04CC) lvl12");

    /* Second press reuses uploaded OWT effect without re-upload AND still refreshes FF_GAIN=100 */
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_ex(&hctx, &hops, 12, hprof.c_str(), hov.c_str()) == 0 &&
             mcap.sff_cnt == 1 && mcap.rmff_cnt == 0 &&
             mcap.ff_gain_writes == 2 && mcap.ff_gain_oob_writes == 0 &&
             mcap.writes.size() == 4u &&
             mcap.writes[2].type == EV_FF && mcap.writes[2].code == FF_GAIN && mcap.writes[2].value == 100 &&
             mcap.writes[3].type == EV_FF && mcap.writes[3].code == static_cast<uint16_t>(hctx.effect_id) &&
             mcap.writes[3].value == 1,
             "T5: steady-state press reuses cached OWT PWLE (0 extra EVIOCSFF) and refreshes FF_GAIN=100");

    /* Hot-reload config change (explicit fod_peak_pct=52) erases old OWT slot before fresh upload */
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v2(&hctx, &hops, 12, hprof.c_str(), hfod.c_str(), &hres) == 0 &&
             hres.owt_ok && hres.peak_pct == 52u && hres.ff_gain_applied && hres.ff_gain_val == 100u &&
             mcap.rmff_cnt == 1 && mcap.sff_cnt == 2 && mcap.ff_gain_writes == 3 &&
             mcap.ff_gain_oob_writes == 0,
             "T5: fod_peak_pct change erases old OWT slot via EVIOCRMFF and applies FF_GAIN=100");

    /* Hot-switch profile v3: blue_switch (58%, wlen=58) -> ram7 (Bank-0 slot 7) -> crisp */
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), 1, &hres) == 0 &&
             hres.owt_ok && hres.peak_pct == 58u && hres.taper_pct == 22u &&
             mcap.last_custom_len == 32u && mcap.last_replay_ms == 16u &&
             hres.ff_gain_applied && hres.ff_gain_val == 100u,
             "T5: v3 profile blue_switch uploads 58%/22% OWT PWLE with FF_GAIN=100");
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), 2, &hres) == 0 &&
             !hres.owt_ok && !hres.fallback_ram5 &&
             mcap.last_custom_len == 2u && mcap.last_custom_data.size() == 2u &&
             mcap.last_custom_data[0] == 0 && mcap.last_custom_data[1] == 7 &&
             hres.ff_gain_applied && hres.ff_gain_val == 100u,
             "T5: v3 profile ram7 uploads Bank-0 slot 7 with FF_GAIN=100");

    /* Transient EINTR on FF_GAIN and EV_FF play MUST retry cleanly (zero dropped clicks) */
    int gain_before_eintr = mcap.ff_gain_writes;
    size_t wr_before_eintr = mcap.writes.size();
    mcap.gain_eintr_left = 2;
    mcap.play_eintr_left = 1;
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v2(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), &hres) == 0 &&
             hres.owt_ok && hres.ff_gain_applied && hres.ff_gain_val == 100u &&
             mcap.gain_eintr_left == 0 && mcap.play_eintr_left == 0 &&
             mcap.ff_gain_writes == gain_before_eintr + 1 &&
             mcap.writes.size() == wr_before_eintr + 2u,
             "T5: transient EINTR on FF_GAIN and EV_FF play retries cleanly without dropping haptic");

    /* FF_GAIN write error aborts playback cleanly without sending play */
    size_t wr_before_gerr = mcap.writes.size();
    mcap.fail_gain_errno = EIO;
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v2(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), &hres) == -EIO &&
             mcap.writes.size() == wr_before_gerr && !hres.ff_gain_applied && hctx.fd < 0,
             "T5: FF_GAIN write failure returns -EIO, releases fd, and never plays stale attenuated effect");
    mcap.fail_gain_errno = 0;

    dijun_fod_haptic_release_with_ops(&hctx, &hops);

    /* 4c. PWLE EVIOCSFF failure (-ENOSPC) MUST fall back to smooth Bank-0 RAM[5] 14ms (NEVER RAM[1]/RAM[3]) */
    mcap.fail_pwle_errno = ENOSPC;
    int sff_before_fb = mcap.sff_cnt;
    int gain_before_fb = mcap.ff_gain_writes;
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v2(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), &hres) == 0 &&
             !hres.owt_ok && hres.fallback_ram5 && !hres.muted &&
             hres.ff_gain_applied && hres.ff_gain_val == 100u,
             "T5: PWLE -ENOSPC falls back cleanly to Bank-0 RAM[5] with FF_GAIN=100");
    EXPECT_E(mcap.sff_cnt == sff_before_fb + 2 &&
             mcap.last_type == FF_PERIODIC && mcap.last_waveform == FF_CUSTOM &&
             mcap.last_custom_len == 2u && mcap.last_replay_ms == 14u &&
             mcap.last_custom_data.size() == 2u &&
             mcap.last_custom_data[0] == 0 && mcap.last_custom_data[1] == 5 &&
             mcap.ram1_or_3_uploads == 0 && mcap.rumble_uploads == 0 &&
             mcap.ff_gain_writes == gain_before_fb + 1 && mcap.ff_gain_oob_writes == 0,
             "T5: fallback is strictly Bank-0 RAM[5] (14ms), 0 RAM[1]/RAM[3], 0 FF_RUMBLE, FF_GAIN=100");
    mcap.fail_pwle_errno = 0;
    dijun_fod_haptic_release_with_ops(&hctx, &hops);

    /* 5. DAC EACCES MUST be preserved and never masked as -ENODEV */
    mcap.open_errno = EACCES;
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_ex(&hctx, &hops, 12, hprof.c_str(), hov.c_str()) == -EACCES,
             "T5: trigger preserves -EACCES (never masks as -ENODEV)");

    if (geteuid() != 0) {
        std::string mock_dev = work + "/t5_dev_input";
        std::string mock_sys = work + "/t5_sys";
        std::string mock_ev_sys = mock_sys + "/class/input/event9/device";
        mkdir_p_e(mock_dev);
        mkdir_p_e(mock_ev_sys);
        std::string mock_ev9 = mock_dev + "/event9";
        CHECK_E(write_str_e(mock_ev9, ""), "T5: create mock event9");
        CHECK_E(write_str_e(mock_ev_sys + "/name", "cs40l26_input\n"), "T5: write sysfs cs40l26_input name");
        CHECK_E(chmod(mock_ev9.c_str(), 0000) == 0, "T5: chmod 0000 mock event9");
        uint32_t eacces_cnt = 0u;
        errno = 0;
        int sfd = dijun_fod_scan_cs40l26_evdev(mock_dev.c_str(), mock_sys.c_str(), &eacces_cnt);
        int saved_err = errno;
        (void)chmod(mock_ev9.c_str(), 0600);
        EXPECT_E(sfd < 0 && saved_err == EACCES && eacces_cnt == 1u,
                 "T5: scan_cs40l26_evdev surfaces EACCES and eacces_cnt==1 instead of ENODEV");
    }
}

static size_t count_substr_e(const std::string &hay, const std::string &needle)
{
    if (needle.empty()) return 0u;
    size_t cnt = 0u, pos = 0u;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        cnt++;
        pos += needle.size();
    }
    return cnt;
}

static void append_slot_down_e(std::vector<struct input_event> &v, uint64_t ms,
                               int32_t slot, int32_t tid, int32_t x = 720, int32_t y = 2502)
{
    push_ev_e(v, ms, EV_ABS, ABS_MT_SLOT, slot);
    push_ev_e(v, ms, EV_ABS, ABS_MT_TRACKING_ID, tid);
    push_ev_e(v, ms, EV_ABS, ABS_MT_POSITION_X, x);
    push_ev_e(v, ms, EV_ABS, ABS_MT_POSITION_Y, y);
    push_ev_e(v, ms, EV_SYN, SYN_REPORT, 0);
}

static void append_slot_move_e(std::vector<struct input_event> &v, uint64_t ms,
                               int32_t slot, int32_t x = 722, int32_t y = 2504)
{
    push_ev_e(v, ms, EV_ABS, ABS_MT_SLOT, slot);
    push_ev_e(v, ms, EV_ABS, ABS_MT_POSITION_X, x);
    push_ev_e(v, ms, EV_ABS, ABS_MT_POSITION_Y, y);
    push_ev_e(v, ms, EV_SYN, SYN_REPORT, 0);
}

static void append_slot_up_e(std::vector<struct input_event> &v, uint64_t ms, int32_t slot)
{
    push_ev_e(v, ms, EV_ABS, ABS_MT_SLOT, slot);
    push_ev_e(v, ms, EV_ABS, ABS_MT_TRACKING_ID, -1);
    push_ev_e(v, ms, EV_SYN, SYN_REPORT, 0);
}

static void test_t6_r10_anti_double_buzz_and_ghost_drop(const std::string &base,
                                                        const std::string &fod_bin)
{
    /* T6a: Triple anti-reentry single-buzz hard lock unit verification */
    dijun_fod_haptic_guard_abi g {};
    dijun_fod_haptic_guard_init(&g);
    EXPECT_E(g.cur_op_gen == 1ULL && !g.has_last_haptic && !g.await_finger_lift_after_op_end,
             "T6a: guard init clean");

    int32_t deny = -1;
    EXPECT_E(dijun_fod_should_trigger_haptic_guarded(&g, 0, true, false, 10, 0,
                                                     1000ULL, g.cur_op_gen, &deny) == 10 &&
             deny == 0,
             "T6a: first press in op_gen=1 allowed");
    dijun_fod_haptic_guard_record_fired(&g, 1000ULL, g.cur_op_gen);

    /* Same op_gen MUST deny even well past 450ms cooldown */
    EXPECT_E(dijun_fod_should_trigger_haptic_guarded(&g, 0, true, false, 10, 0,
                                                     2500ULL, g.cur_op_gen, &deny) == 0 &&
             deny == 3 && g.suppressed_reentry_cnt == 1u,
             "T6a: same op_gen denied (OP_GEN_REENTRY) even at +1500ms");

    /* New op_gen within <450ms cooldown MUST deny (COOLDOWN) */
    dijun_fod_haptic_guard_on_op_start(&g, false);
    EXPECT_E(g.cur_op_gen == 2ULL, "T6a: on_op_start increments cur_op_gen");
    EXPECT_E(dijun_fod_should_trigger_haptic_guarded(&g, 0, true, false, 10, 0,
                                                     1449ULL, g.cur_op_gen, &deny) == 0 &&
             deny == 4 && g.suppressed_cooldown_cnt == 1u,
             "T6a: new op_gen at +449ms denied by 450ms cooldown");
    EXPECT_E(dijun_fod_should_trigger_haptic_guarded(&g, 0, true, false, 10, 0,
                                                     1450ULL, g.cur_op_gen, &deny) == 10 &&
             deny == 0,
             "T6a: new op_gen at exact +450ms boundary allowed");
    dijun_fod_haptic_guard_record_fired(&g, 1450ULL, g.cur_op_gen);

    /* Post-op_end >=50ms continuous physical lift lock */
    dijun_fod_haptic_guard_on_op_end(&g);
    EXPECT_E(g.await_finger_lift_after_op_end, "T6a: on_op_end arms await_finger_lift_after_op_end");
    /* Screen-OFF new op_start MUST preserve await_finger_lift_after_op_end */
    dijun_fod_haptic_guard_on_op_start(&g, false);
    EXPECT_E(g.cur_op_gen == 3ULL && g.await_finger_lift_after_op_end,
             "T6a: screen-off op_start preserves await_finger_lift_after_op_end");
    EXPECT_E(dijun_fod_should_trigger_haptic_guarded(&g, 0, true, false, 10, 0,
                                                     2000ULL, g.cur_op_gen, &deny) == 0 &&
             deny == 2 && g.suppressed_reentry_cnt == 2u,
             "T6a: resting finger post-op_end denied (AWAIT_LIFT)");

    /* <50ms clear flicker MUST NOT unlock; returning finger resets lift hold timer */
    EXPECT_E(dijun_fod_haptic_guard_update_lift(&g, true, 2000ULL) == true,
             "T6a: clear t=0 stays locked");
    EXPECT_E(dijun_fod_haptic_guard_update_lift(&g, true, 2049ULL) == true,
             "T6a: clear t=+49ms (<50ms) stays locked");
    EXPECT_E(dijun_fod_haptic_guard_update_lift(&g, false, 2050ULL) == true &&
             !g.lift_clear_tracking,
             "T6a: finger return resets lift_clear_tracking");
    EXPECT_E(dijun_fod_haptic_guard_update_lift(&g, true, 2060ULL) == true,
             "T6a: fresh clear start t=2060");
    EXPECT_E(dijun_fod_haptic_guard_update_lift(&g, true, 2109ULL) == true,
             "T6a: +49ms stays locked");
    EXPECT_E(dijun_fod_haptic_guard_update_lift(&g, true, 2110ULL) == false &&
             !g.await_finger_lift_after_op_end,
             "T6a: continuous >=50ms physical all-slots clear unlocks");
    EXPECT_E(dijun_fod_should_trigger_haptic_guarded(&g, 0, true, false, 10, 0,
                                                     2120ULL, g.cur_op_gen, &deny) == 10 &&
             deny == 0,
             "T6a: unlocked + new op_gen=3 + >=450ms allows clean single buzz");
    dijun_fod_haptic_guard_record_fired(&g, 2120ULL, g.cur_op_gen);

    /* Screen-ON new session cleanly clears await_finger_lift_after_op_end */
    dijun_fod_haptic_guard_on_op_end(&g);
    EXPECT_E(g.await_finger_lift_after_op_end, "T6a: re-arm await_lift");
    dijun_fod_haptic_guard_on_op_start(&g, true);
    EXPECT_E(!g.await_finger_lift_after_op_end && g.cur_op_gen == 4ULL,
             "T6a: screen-on op_start clears await_finger_lift_after_op_end");

    /* Setup shared mock sidecar for T6b (Class A ghost frame) & T6c (Class B black-screen re-entry) */
    std::string d = base + "/t6";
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
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T6: bridge start");

    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T6: connect");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;
    CHECK_E(enroll_one_e(cfd, m, seq, 6001ULL, 61u, &tid), "T6: enroll");

    struct dijun_fp_screen_cmd_req soff {};
    soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr) == 0,
            "T6: screen off");
    CHECK_E(start_auth_e(cfd, m, seq, 6002ULL, 0x6002ULL, tid), "T6: start auth #1");

    std::string bat = d + "/bat", xm = d + "/xm", aod = d + "/aod", fpress = d + "/fpress";
    std::string hprof = d + "/hprof.conf", hov = d + "/hov.conf";
    write_str_e(bat, "85\n");
    write_str_e(xm, "");
    write_str_e(aod, "touch_raw_resets=0\n");
    write_str_e(fpress, "1\n");
    write_str_e(hprof, "style=0\ntap_pct=64\n");
    write_str_e(hov, "tap_pct=52\n");

    /* T6b: Class A (21-57ms slot-clear ghost frames) MUST NOT emit down=1 or haptic */
    {
        std::string cd = d + "/t6b_class_a";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=20\nfod_haptic_enable=1\nfod_haptic_profile=crisp\nhaptic_ms=10\nwakeup_fallback_delay_ms=400\n");
        std::string evp = cd + "/ev.bin", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        write_str_e(uin, "");

        std::vector<struct input_event> evs;
        /* Ghost #1: 21ms down -> slot clear with zero held SYN in between */
        append_slot_down_e(evs, 1000ULL, 0, 101);
        append_slot_up_e(evs,   1021ULL, 0);
        /* Ghost #2: 35ms down -> slot clear */
        append_slot_down_e(evs, 2000ULL, 0, 102);
        append_slot_up_e(evs,   2035ULL, 0);
        /* Ghost #3: 57ms down -> slot clear */
        append_slot_down_e(evs, 3000ULL, 0, 103);
        append_slot_up_e(evs,   3057ULL, 0);
        /* Real press #1: down at 4000, held past 20ms debounce at 4025, clean lift at 4120 */
        append_slot_down_e(evs, 4000ULL, 0, 104);
        append_slot_move_e(evs, 4025ULL, 0, 721, 2503);
        append_slot_up_e(evs,   4120ULL, 0);
        CHECK_E(write_bytes_e(evp, evs.data(), evs.size() * sizeof(struct input_event)), "T6b: write ev.bin");

        int down0 = m.ptr_down_calls.load();
        int up0   = m.ptr_up_calls.load();
        std::vector<std::string> args = {
            "--evdev=" + evp, "--once-eof",
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
        };
        EXPECT_E(run_cli_e(fod_bin, args) == 0, "T6b: --once-eof rc==0");
        int down_delta = m.ptr_down_calls.load() - down0;
        int up_delta   = m.ptr_up_calls.load() - up0;
        std::string dl = read_text_e(diag);
        EXPECT_E(down_delta == 1 && up_delta == 1,
                 "T6b: 3 ghost slot-clears (21/35/57ms) emitted ZERO ghost down=1; only 1 real press fired");
        EXPECT_E(count_substr_e(dl, "fod_debounce_ghost_drop ") == 3u &&
                 dl.find("ghost_drop=3") != std::string::npos,
                 "T6b: diag logged exact 3 ghost_drop events");
        EXPECT_E(count_substr_e(dl, "fod_haptic ") == 1u &&
                 dl.find("owt_ok=") != std::string::npos &&
                 dl.find("peak_pct=60") != std::string::npos &&
                 dl.find("ff_gain=") != std::string::npos &&
                 dl.find("suppressed_reentry=") != std::string::npos &&
                 dl.find("suppressed_cooldown=") != std::string::npos,
                 "T6b: exactly 1 fod_haptic emitted with Cand-1 peak_pct=60 and observable telemetry fields");
    }

    /* T6c: Class B (169-567ms post-op_end black-screen re-entry) blocked until >=50ms continuous lift */
    {
        std::string cd = d + "/t6c_class_b";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=20\nfod_haptic_enable=1\nfod_haptic_profile=crisp\nhaptic_ms=10\nwakeup_fallback_delay_ms=800\n");
        std::string fifo = cd + "/ev.fifo", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        std::string rdy = cd + "/rdy", lck = cd + "/lck";
        (void)mkfifo(fifo.c_str(), 0600);
        write_str_e(uin, "");
        int ev_rw = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(ev_rw >= 0, "T6c: open fifo");

        int down0 = m.ptr_down_calls.load();
        int up0   = m.ptr_up_calls.load();
        std::vector<std::string> args = {
            "--evdev=" + fifo,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
            "--ready-file=" + rdy, "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, "T6c: spawn live bridge");
        for (int i = 0; i < 60 && read_text_e(diag).find("attached evdev=") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }

        auto write_evs = [&](const std::vector<struct input_event> &v) {
            ssize_t wr = write(ev_rw, v.data(), v.size() * sizeof(struct input_event));
            (void)wr;
        };

        /* 1. First genuine press while screen is OFF and auth #1 active */
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 201);
            write_evs(evs);
        }
        sleep_ms_e(35);
        {
            std::vector<struct input_event> evs;
            append_slot_move_e(evs, 0, 0, 721, 2503);
            write_evs(evs);
        }
        for (int i = 0; i < 80 && (m.ptr_down_calls.load() - down0) < 1; ++i) {
            sleep_ms_e(10);
        }
        EXPECT_E((m.ptr_down_calls.load() - down0) == 1, "T6c: press #1 delivered 1 down=1");
        uint64_t t_first_buzz = mono_ms_e();

        /* 2. Auth #1 succeeds while screen is STILL BLACK (bri==0) and finger still rests on slot 0 */
        {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
            ev.hw_fid = 61u;
            ev.has_hat = true;
            make_hat69_e(ev.raw_hat, 0x6002ULL, 0x6002ULL);
            m.spawn_fire(ev);
        }
        struct dijun_fp_async_evt aev {};
        EXPECT_E(recv_result_e(cfd, 6002ULL, &aev) && aev.result_or_tip_code == 0, "T6c: auth #1 succeeded");
        for (int i = 0; i < 80 && read_text_e(diag).find("fod_paired_up_on_op_end ") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        EXPECT_E(read_text_e(diag).find("fod_paired_up_on_op_end ") != std::string::npos &&
                 read_text_e(diag).find("await_lift=1") != std::string::npos &&
                 (m.ptr_up_calls.load() - up0) == 1,
                 "T6c: op_end emitted paired UP and armed await_lift=1 while bri==0");

        /* 3. Simulate Class B black-screen re-entry at +170ms (resting wiggle), +230ms (slot switch),
         *    and +300ms (<50ms 15ms clear flicker then re-touch) — ALL MUST BE SUPPRESSED! */
        sleep_ms_e(170);
        {
            std::vector<struct input_event> evs;
            append_slot_move_e(evs, 0, 0, 723, 2505);
            write_evs(evs);
        }
        sleep_ms_e(40);
        {
            /* Slot switch slot 0 -> slot 1 without full lift */
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 1, 202, 718, 2500);
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        sleep_ms_e(40);
        {
            /* Brief 15ms (<50ms) physical lift flicker MUST NOT unlock */
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 1);
            write_evs(evs);
        }
        sleep_ms_e(15);
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 203, 720, 2502);
            write_evs(evs);
        }
        sleep_ms_e(50);

        std::string dl_mid = read_text_e(diag);
        EXPECT_E((m.ptr_down_calls.load() - down0) == 1 &&
                 count_substr_e(dl_mid, "fod_haptic ") == 1u &&
                 dl_mid.find("fod_down_suppressed_reentry await_lift=1") != std::string::npos,
                 "T6c: Class B resting wiggle / slot-switch / 15ms flicker suppressed (0 extra down, 0 double-buzz)");

        /* 4. Genuine full physical lift held continuously >=50ms (80ms), new auth #2, >=450ms cooldown */
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        sleep_ms_e(85);
        CHECK_E(start_auth_e(cfd, m, seq, 6003ULL, 0x6003ULL, tid), "T6c: start auth #2");
        uint64_t elapsed = mono_ms_e() - t_first_buzz;
        if (elapsed < 500ULL) {
            sleep_ms_e(static_cast<uint32_t>(500ULL - elapsed));
        }
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 204, 720, 2502);
            write_evs(evs);
        }
        sleep_ms_e(35);
        {
            std::vector<struct input_event> evs;
            append_slot_move_e(evs, 0, 0, 721, 2503);
            write_evs(evs);
        }
        for (int i = 0; i < 80 && (m.ptr_down_calls.load() - down0) < 2; ++i) {
            sleep_ms_e(10);
        }
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        sleep_ms_e(40);
        stop_daemon_e(pid);
        close(ev_rw);

        std::string dl_end = read_text_e(diag);
        EXPECT_E((m.ptr_down_calls.load() - down0) == 2 &&
                 count_substr_e(dl_end, "fod_haptic ") == 2u,
                 "T6c: genuine >=50ms physical lift + new session + >=450ms cooldown re-arms clean single press & single buzz");
        EXPECT_E(count_substr_e(dl_end, "fod_debounce_ghost_drop ") == 0u &&
                 dl_end.find("ghost_drop=0") != std::string::npos,
                 "T6c: post-op_end resting finger lift never miscounted as ghost_drop");
    }

    /* T6d: Screen-ON idle after op_end emits ZERO false suppressed_reentry, and ON->OFF lock
     * transition bumps op_gen by exact +1 (no duplicate increment) */
    {
        std::string cd = d + "/t6d_screen_on_idle_and_opgen";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "On", "enabled", "512");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=20\nfod_haptic_enable=1\nfod_haptic_profile=crisp\nhaptic_ms=10\nwakeup_fallback_delay_ms=800\n");
        std::string fifo = cd + "/ev.fifo", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        std::string rdy = cd + "/rdy", lck = cd + "/lck";
        (void)mkfifo(fifo.c_str(), 0600);
        write_str_e(uin, "");
        int ev_rw = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(ev_rw >= 0, "T6d: open fifo");

        /* Ensure no active_op before T6d starts */
        {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
            ev.hw_fid = 61u;
            ev.has_hat = true;
            make_hat69_e(ev.raw_hat, 0x6003ULL, 0x6003ULL);
            m.spawn_fire(ev);
        }
        struct dijun_fp_async_evt aev {};
        (void)recv_result_e(cfd, 6003ULL, &aev);

        std::vector<std::string> args = {
            "--evdev=" + fifo,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
            "--ready-file=" + rdy, "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, "T6d: spawn live bridge");
        for (int i = 0; i < 60 && read_text_e(diag).find("attached evdev=") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        auto write_evs = [&](const std::vector<struct input_event> &v) {
            ssize_t wr = write(ev_rw, v.data(), v.size() * sizeof(struct input_event));
            (void)wr;
        };

        /* Startup with screen ON (cur_op_gen == 1), idle touch on screen ON must stay silent */
        sleep_ms_e(120);
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 301);
            write_evs(evs);
        }
        sleep_ms_e(35);
        {
            std::vector<struct input_event> evs;
            append_slot_move_e(evs, 0, 0, 721, 2503);
            write_evs(evs);
        }
        sleep_ms_e(35);
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        sleep_ms_e(80);

        /* Transition screen ON -> OFF with active_op==0; sync must bump op_gen 1 -> 2 (exact +1) */
        setup_sysfs_e(sys, "Off", "disabled", "0");
        sleep_ms_e(600); /* Wait past 500ms idle sync_xiaomi_touch_fod_lpwg interval */
        CHECK_E(start_auth_e(cfd, m, seq, 6004ULL, 0x6004ULL, tid), "T6d: start auth #3");
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 302);
            write_evs(evs);
        }
        sleep_ms_e(35);
        {
            std::vector<struct input_event> evs;
            append_slot_move_e(evs, 0, 0, 722, 2504);
            write_evs(evs);
        }
        for (int i = 0; i < 80 && read_text_e(diag).find("fod_haptic ") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        /* Auth #3 succeeds -> op_end arms await_lift=1 while finger stays down; then screen turns ON */
        {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
            ev.hw_fid = 61u;
            ev.has_hat = true;
            make_hat69_e(ev.raw_hat, 0x6004ULL, 0x6004ULL);
            m.spawn_fire(ev);
        }
        EXPECT_E(recv_result_e(cfd, 6004ULL, &aev) && aev.result_or_tip_code == 0, "T6d: auth #3 succeeded");
        for (int i = 0; i < 80 && read_text_e(diag).find("fod_paired_up_on_op_end ") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        setup_sysfs_e(sys, "On", "enabled", "512");
        sleep_ms_e(40);
        /* Resting finger wiggles on lit desktop (active_op==0): MUST NOT log false suppressed_reentry */
        {
            std::vector<struct input_event> evs;
            append_slot_move_e(evs, 0, 0, 723, 2505);
            write_evs(evs);
        }
        sleep_ms_e(40);
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        sleep_ms_e(40);
        stop_daemon_e(pid);
        close(ev_rw);

        std::string dl_d = read_text_e(diag);
        /* startup(1) -> ON->OFF(2) -> auth #3 on_op_start(3); without duplicate bug op_gen==3 (not 4) */
        EXPECT_E(dl_d.find("fod_down_suppressed_reentry") == std::string::npos &&
                 dl_d.find("fod_debounce_ghost_drop ") == std::string::npos &&
                 count_substr_e(dl_d, "fod_haptic ") == 1u &&
                 dl_d.find("op_gen=3 ") != std::string::npos,
                 "T6d: ON->OFF bumps op_gen exact +1 (1->2->3) & post-op_end screen-ON idle emits 0 false reentry/ghost_drop");
    }

    bg.reset();
}

static void test_t7_r11_lpwg_micro_glitch_suppression(const std::string &base,
                                                      const std::string &fod_bin)
{
    /* T7a: Pure state machine truth table & exact 30ms boundary verification */
    EXPECT_E(dijun_fod_should_defer_lpwg_glitch_up(true, false, false, true) == true,
             "T7a: screen-off lpwg=0 pressed defers synthetic UP");
    EXPECT_E(dijun_fod_should_defer_lpwg_glitch_up(true, true, false, true) == false,
             "T7a: already-lpwg=1 press never defers genuine UP");
    EXPECT_E(dijun_fod_should_defer_lpwg_glitch_up(true, false, true, true) == false,
             "T7a: screen-on press never defers genuine UP");
    EXPECT_E(dijun_fod_should_defer_lpwg_glitch_up(false, false, false, true) == false,
             "T7a: unpressed state never defers");
    EXPECT_E(dijun_fod_should_defer_lpwg_glitch_up(true, false, false, false) == false,
             "T7a: allow_defer=false disables deferral");

    dijun_fod_up_glitch_state_abi ug {};
    dijun_fod_up_glitch_arm(&ug, 1000ULL, 720, 2502, false);
    EXPECT_E(ug.pending && ug.since_ms == 1000ULL && ug.due_ms == 1030ULL,
             "T7a: arm sets exact 30ms window [1000..1030)");
    EXPECT_E(!dijun_fod_up_glitch_expired(&ug, 1002ULL) &&
             !dijun_fod_up_glitch_expired(&ug, 1015ULL) &&
             !dijun_fod_up_glitch_expired(&ug, 1029ULL),
             "T7a: 2ms/15ms/29ms strictly unexpired");
    EXPECT_E(dijun_fod_up_glitch_expired(&ug, 1030ULL) &&
             dijun_fod_up_glitch_expired(&ug, 1035ULL) &&
             dijun_fod_up_glitch_expired(&ug, 999ULL),
             "T7a: exact 30ms, 35ms, and backwards clock all expire fail-safe");
    EXPECT_E(dijun_fod_up_glitch_try_merge(&ug, 1015ULL) == true &&
             !ug.pending && ug.merged_cnt == 1u,
             "T7a: merge at +15ms absorbs glitch and clears pending");

    dijun_fod_up_glitch_arm(&ug, 2000ULL, 720, 2502, false);
    EXPECT_E(dijun_fod_up_glitch_try_merge(&ug, 2030ULL) == false &&
             ug.pending && ug.merged_cnt == 1u,
             "T7a: merge rejected at exact 30ms expiry boundary");

    /* Shared mock sidecar for T7b (--once-eof deterministic timeline) & T7c (live FIFO poll) */
    std::string d = base + "/t7";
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
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T7: bridge start");

    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T7: connect");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;
    CHECK_E(enroll_one_e(cfd, m, seq, 7001ULL, 71u, &tid), "T7: enroll");

    struct dijun_fp_screen_cmd_req soff {};
    soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr) == 0,
            "T7: screen off");
    CHECK_E(start_auth_e(cfd, m, seq, 7002ULL, 0x7002ULL, tid), "T7: start auth #1");

    std::string bat = d + "/bat", xm = d + "/xm", aod = d + "/aod", fpress = d + "/fpress";
    std::string hprof = d + "/hprof.conf", hov = d + "/hov.conf";
    write_str_e(bat, "85\n");
    write_str_e(xm, "");
    write_str_e(aod, "touch_raw_resets=0\n");
    write_str_e(fpress, "1\n");
    write_str_e(hprof, "style=0\ntap_pct=64\n");
    write_str_e(hov, "tap_pct=52\n");

    auto run_glitch_case = [&](const std::string &cname, const std::string &dpms,
                               const std::string &en, const std::string &bri,
                               int32_t wake_delay_ms,
                               const std::vector<struct input_event> &evs,
                               int &out_down, int &out_up, std::string &out_dl,
                               size_t &out_uin_bytes) {
        std::string cd = d + "/" + cname;
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, dpms.c_str(), en.c_str(), bri.c_str());
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nfod_haptic_enable=1\nfod_haptic_profile=crisp\nhaptic_ms=12\nwakeup_fallback_delay_ms=" +
                          std::to_string(wake_delay_ms) + "\n");
        std::string evp = cd + "/ev.bin", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        write_str_e(uin, "");
        CHECK_E(write_bytes_e(evp, evs.data(), evs.size() * sizeof(struct input_event)),
                (cname + ": write ev").c_str());

        int down0 = m.ptr_down_calls.load();
        int up0   = m.ptr_up_calls.load();
        std::vector<std::string> args = {
            "--evdev=" + evp, "--once-eof",
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
        };
        EXPECT_E(run_cli_e(fod_bin, args) == 0, (cname + ": --once-eof rc==0").c_str());
        out_down = m.ptr_down_calls.load() - down0;
        out_up   = m.ptr_up_calls.load() - up0;
        out_dl   = read_text_e(diag);
        struct stat usb {};
        out_uin_bytes = (stat(uin.c_str(), &usb) == 0) ? static_cast<size_t>(usb.st_size) : 0u;
    };

    /* T7b-1: 2ms lpwg=0 -> synthetic UP -> lpwg=1(slot 9) glitch seamlessly merged (0 premature UP, 1 buzz, wakeup intact) */
    {
        std::vector<struct input_event> evs;
        append_slot_down_e(evs, 1000ULL, 0, 501);  /* normal slot 0 lpwg=0 down */
        append_slot_up_e(evs,   1005ULL, 0);       /* syna_dev_enter_lowpwr_sensing synthetic UP */
        append_slot_down_e(evs, 1007ULL, 9, 502);  /* +2ms hardware LPWG slot 9 down */
        append_slot_up_e(evs,   1160ULL, 9);       /* genuine lift at +153ms */
        int dn = 0, up = 0;
        size_t uin_b = 0u;
        std::string dl;
        run_glitch_case("t7b1_2ms", "Off", "disabled", "0", 0, evs, dn, up, dl, uin_b);
        EXPECT_E(dn == 1 && up == 1 &&
                 count_substr_e(dl, "fod_haptic ") == 1u &&
                 dl.find("fod_lpwg_glitch_up_merged gap_ms=2 new_slot=9 new_lpwg=1 merged_cnt=1") != std::string::npos &&
                 count_substr_e(dl, "fod_blind_wakeup KEY_POWER") == 1u &&
                 uin_b == 4u * sizeof(struct input_event),
                 "T7b-1: 2ms lpwg=0->1 glitch merged (1 down, 1 up, 1 buzz, 1 blind wakeup intact)");
    }

    /* T7b-2: 15ms lpwg=0 -> synthetic UP -> lpwg=1(slot 9) glitch seamlessly merged */
    {
        std::vector<struct input_event> evs;
        append_slot_down_e(evs, 1000ULL, 0, 511);
        append_slot_up_e(evs,   1004ULL, 0);
        append_slot_down_e(evs, 1019ULL, 9, 512);  /* +15ms hardware LPWG slot 9 down */
        append_slot_up_e(evs,   1200ULL, 9);
        int dn = 0, up = 0;
        size_t uin_b = 0u;
        std::string dl;
        run_glitch_case("t7b2_15ms", "Off", "disabled", "0", 400, evs, dn, up, dl, uin_b);
        EXPECT_E(dn == 1 && up == 1 &&
                 count_substr_e(dl, "fod_haptic ") == 1u &&
                 dl.find("fod_lpwg_glitch_up_merged gap_ms=15 new_slot=9 new_lpwg=1 merged_cnt=1") != std::string::npos &&
                 count_substr_e(dl, "fod_blind_wakeup_deferred ") == 1u,
                 "T7b-2: 15ms lpwg=0->1 glitch merged (1 down, 1 up, 1 buzz, deferred wakeup untouched)");
    }

    /* T7b-3: 35ms genuine lift followed by second genuine press -> flushed cleanly, NO sticky press, still 1 buzz */
    {
        std::vector<struct input_event> evs;
        append_slot_down_e(evs, 1000ULL, 0, 521);
        append_slot_up_e(evs,   1040ULL, 0);       /* real lift */
        append_slot_down_e(evs, 1075ULL, 0, 522);  /* +35ms >= 30ms: second distinct real press */
        append_slot_up_e(evs,   1160ULL, 0);       /* real lift #2 */
        int dn = 0, up = 0;
        size_t uin_b = 0u;
        std::string dl;
        run_glitch_case("t7b3_35ms_real", "Off", "disabled", "0", 400, evs, dn, up, dl, uin_b);
        EXPECT_E(dn == 2 && up == 2 &&
                 count_substr_e(dl, "fod_haptic ") == 1u && /* same op_gen anti-double-buzz holds! */
                 dl.find("fod_lpwg_glitch_up_flushed reason=timeout_before_frame") != std::string::npos &&
                 dl.find("fod_lpwg_glitch_up_merged") == std::string::npos,
                 "T7b-3: 35ms genuine lift flushed on time (2 downs, 2 ups, zero sticky press, still 1 buzz)");
    }

    /* T7b-4: Screen-ON 5ms quick tap never deferred (0ms added latency on lit screen) */
    {
        std::vector<struct input_event> evs;
        append_slot_down_e(evs, 1000ULL, 0, 531);
        append_slot_up_e(evs,   1020ULL, 0);
        append_slot_down_e(evs, 1025ULL, 0, 532);
        append_slot_up_e(evs,   1060ULL, 0);
        int dn = 0, up = 0;
        size_t uin_b = 0u;
        std::string dl;
        run_glitch_case("t7b4_screen_on", "On", "enabled", "512", 400, evs, dn, up, dl, uin_b);
        EXPECT_E(dn == 2 && up == 2 &&
                 dl.find("fod_lpwg_glitch_up_deferred") == std::string::npos,
                 "T7b-4: screen-on lifts never deferred (immediate 2 downs, 2 ups)");
    }

    /* T7b-5: Real-device default fingerdown_delay_ms=20 + 2ms lpwg=0->1 glitch merge */
    {
        std::string cd = d + "/t7b5_delay20";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=20\nfod_haptic_enable=1\nfod_haptic_profile=crisp\nhaptic_ms=12\nwakeup_fallback_delay_ms=400\n");
        std::string evp = cd + "/ev.bin", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        write_str_e(uin, "");
        std::vector<struct input_event> evs;
        append_slot_down_e(evs, 1000ULL, 0, 541); /* normal slot 0 down */
        append_slot_down_e(evs, 1022ULL, 0, 541); /* +22ms >= 20ms debounce commits down=1(lpwg=0) */
        append_slot_up_e(evs,   1025ULL, 0);      /* synthetic UP */
        append_slot_down_e(evs, 1027ULL, 9, 542); /* +2ms hardware LPWG slot 9 down -> merged */
        append_slot_up_e(evs,   1180ULL, 9);      /* genuine lift */
        CHECK_E(write_bytes_e(evp, evs.data(), evs.size() * sizeof(struct input_event)), "t7b5: write ev");
        int down0 = m.ptr_down_calls.load();
        int up0   = m.ptr_up_calls.load();
        std::vector<std::string> args = {
            "--evdev=" + evp, "--once-eof",
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
        };
        EXPECT_E(run_cli_e(fod_bin, args) == 0, "t7b5: --once-eof rc==0");
        std::string dl = read_text_e(diag);
        EXPECT_E((m.ptr_down_calls.load() - down0) == 1 &&
                 (m.ptr_up_calls.load() - up0) == 1 &&
                 count_substr_e(dl, "fod_haptic ") == 1u &&
                 dl.find("fod_lpwg_glitch_up_merged gap_ms=2 new_slot=9 new_lpwg=1 merged_cnt=1") != std::string::npos,
                 "T7b-5: default fingerdown_delay_ms=20 merges 2ms lpwg=0->1 glitch (1 down, 1 up, 1 buzz)");
    }

    /* T7c: Live FIFO poll timeout auto-flushes genuine lift in ~30ms (never sticks sensor)
     *      and op_end during pending 30ms window cancels pending glitch cleanly (no double UP). */
    {
        std::string cd = d + "/t7c_live_poll";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nfod_haptic_enable=1\nfod_haptic_profile=crisp\nhaptic_ms=12\nwakeup_fallback_delay_ms=800\n");
        std::string fifo = cd + "/ev.fifo", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        std::string rdy = cd + "/rdy", lck = cd + "/lck";
        (void)mkfifo(fifo.c_str(), 0600);
        write_str_e(uin, "");
        int ev_rw = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(ev_rw >= 0, "T7c: open fifo");

        int down0 = m.ptr_down_calls.load();
        int up0   = m.ptr_up_calls.load();
        std::vector<std::string> args = {
            "--evdev=" + fifo,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
            "--ready-file=" + rdy, "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, "T7c: spawn live bridge");
        for (int i = 0; i < 60 && read_text_e(diag).find("attached evdev=") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        auto write_evs = [&](const std::vector<struct input_event> &v) {
            ssize_t wr = write(ev_rw, v.data(), v.size() * sizeof(struct input_event));
            (void)wr;
        };

        /* 1. Press slot 0 -> lift slot 0 -> NO more events -> poll timeout MUST auto-flush UP in ~30ms */
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 601);
            write_evs(evs);
        }
        for (int i = 0; i < 60 && (m.ptr_down_calls.load() - down0) < 1; ++i) {
            sleep_ms_e(5);
        }
        EXPECT_E((m.ptr_down_calls.load() - down0) == 1, "T7c: live down #1 received");
        uint64_t t_lift = mono_ms_e();
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        for (int i = 0; i < 60 && (m.ptr_up_calls.load() - up0) < 1; ++i) {
            sleep_ms_e(5);
        }
        uint64_t flush_dt = mono_ms_e() - t_lift;
        EXPECT_E((m.ptr_up_calls.load() - up0) == 1 && flush_dt >= 20ULL && flush_dt < 250ULL,
                 "T7c: live poll auto-flushed genuine lift cleanly after ~30ms window (never stuck)");

        /* 2. Press slot 0 -> synthetic UP -> auth_succeeded (op_end) inside window -> exactly 1 UP (no duplicate) */
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 602);
            write_evs(evs);
        }
        for (int i = 0; i < 60 && (m.ptr_down_calls.load() - down0) < 2; ++i) {
            sleep_ms_e(5);
        }
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
            ev.hw_fid = 71u;
            ev.has_hat = true;
            make_hat69_e(ev.raw_hat, 0x7002ULL, 0x7002ULL);
            m.spawn_fire(ev);
        }
        struct dijun_fp_async_evt aev {};
        EXPECT_E(recv_result_e(cfd, 7002ULL, &aev) && aev.result_or_tip_code == 0, "T7c: auth succeeded");
        sleep_ms_e(160);
        stop_daemon_e(pid);
        close(ev_rw);

        std::string dl = read_text_e(diag);
        EXPECT_E((m.ptr_down_calls.load() - down0) == 2 &&
                 (m.ptr_up_calls.load() - up0) == 2 &&
                 dl.find("fod_lpwg_glitch_up_flushed reason=poll_timeout") != std::string::npos,
                 "T7c: live poll timeout + op_end cancel emitted exact 2 downs, 2 ups (zero duplicate UP)");
    }

    /* T7d: Live op_start (active_op 0 -> 1) during unexpired 30ms up_glitch window MUST NOT
     *      send a phantom down=1 for a genuinely lifted finger! */
    {
        std::string cd = d + "/t7d_op_start_glitch";
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string mode = cd + "/mode.conf";
        write_str_e(mode, "blind_unlock=1\nfingerdown_delay_ms=0\nhaptic_ms=0\nwakeup_fallback_delay_ms=800\n");
        std::string fifo = cd + "/ev.fifo", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        std::string rdy = cd + "/rdy", lck = cd + "/lck";
        (void)mkfifo(fifo.c_str(), 0600);
        write_str_e(uin, "");
        int ev_rw = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(ev_rw >= 0, "T7d: open fifo");

        /* Ensure active_op is currently 0 before spawning bridge */
        std::vector<std::string> args = {
            "--evdev=" + fifo,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
            "--ready-file=" + rdy, "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, "T7d: spawn live bridge");
        for (int i = 0; i < 60 && read_text_e(diag).find("attached evdev=") == std::string::npos; ++i) {
            sleep_ms_e(10);
        }
        auto write_evs = [&](const std::vector<struct input_event> &v) {
            ssize_t wr = write(ev_rw, v.data(), v.size() * sizeof(struct input_event));
            (void)wr;
        };

        /* Press slot 0 while active_op==0, hold ~95ms so next 100ms sync fires inside 30ms window */
        sleep_ms_e(120);
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 701);
            write_evs(evs);
        }
        sleep_ms_e(92);
        /* Genuine lift -> arms 30ms up_glitch window */
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            write_evs(evs);
        }
        sleep_ms_e(3);
        /* Start Authenticate (active_op 0 -> 1) while finger is ALREADY lifted! */
        CHECK_E(start_auth_e(cfd, m, seq, 7003ULL, 0x7003ULL, tid), "T7d: start auth during up_glitch");
        for (int k = 0; k < 5; ++k) {
            sleep_ms_e(3);
            std::vector<struct input_event> syn;
            struct input_event e {};
            e.type = EV_SYN; e.code = SYN_REPORT; e.value = 0;
            syn.push_back(e);
            write_evs(syn);
        }
        sleep_ms_e(80);
        struct dijun_fp_cancel_req creq {};
        creq.schedule_id = 7003ULL;
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_CANCEL, seq++, &creq, sizeof(creq), nullptr, 0, nullptr);
        stop_daemon_e(pid);
        close(ev_rw);

        std::string dl = read_text_e(diag);
        EXPECT_E(count_substr_e(dl, "fod_touch down=1") == 1u &&
                 count_substr_e(dl, "fod_touch down=0") == 1u &&
                 dl.find("fod_held_finger_redeliver_deferred_up_glitch") != std::string::npos &&
                 dl.find("fod_held_finger_redeliver_on_op_start") == std::string::npos &&
                 dl.find("fod_lpwg_glitch_up_flushed reason=poll_timeout") != std::string::npos,
                 "T7d: op_start during up_glitch window emits ZERO phantom down=1 redelivery for lifted finger");
    }

    bg.reset();
}

static void test_t8_r11_fp_bridge_early_preon_publisher(const std::string &base)
{
    std::string d = base + "/t8";
    std::string sdir = d + "/st";
    mkdir_p_e(sdir);
    std::string shm = d + "/fod_early_preon.mmap";
    (void)unlink(shm.c_str());

    CHECK_E(setenv(DIJUN_FOD_EARLY_PREON_ENV_PATH, shm.c_str(), 1) == 0, "T8: setenv early preon path");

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
    /* R11 Bug 3 regression: hostile process umask(0077) MUST still produce world-readable 0644
     * shared page via g_fp_sock_umask_mu + umask(0022), AND pre-existing 0600 file MUST self-heal! */
    {
        int bad_fd = open(shm.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK_E(bad_fd >= 0, "T8: seed stale 0600 shm file");
        if (bad_fd >= 0) close(bad_fd);
    }
    mode_t saved_um = umask(0077);
    int start_rc = br ? dijun_fp_bridge_start(br) : -EINVAL;
    (void)umask(saved_um);
    CHECK_E(start_rc == 0, "T8: bridge start under hostile umask(0077)");
    struct stat shm_st {};
    EXPECT_E(stat(shm.c_str(), &shm_st) == 0 &&
             S_ISREG(shm_st.st_mode) &&
             (shm_st.st_mode & 0777) == 0644 &&
             shm_st.st_size == DIJUN_FOD_EARLY_PREON_PAGE_BYTES,
             "T8: shared page self-healed from stale 0600 to exact 0644 (4096B) despite umask(0077)");

    /* Producer creates 4096B 0644 shared page at start; consumer opens strictly PROT_READ */
    const struct dijun_fod_early_preon_page *ro = dijun_fod_early_preon_open_ro(shm.c_str());
    CHECK_E(ro != nullptr, "T8: consumer opened shared page strictly O_RDONLY/PROT_READ");
    uint32_t seq0 = __atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE);

    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T8: connect");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;

    /* 1. Enroll MUST NOT publish early PRE_ON */
    CHECK_E(enroll_one_e(cfd, m, seq, 8001ULL, 81u, &tid), "T8: enroll");
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == seq0,
             "T8: enroll emits ZERO early PRE_ON signals");

    /* 2. Auth reject (wrong fid) MUST NOT publish early PRE_ON */
    CHECK_E(start_auth_e(cfd, m, seq, 8002ULL, 0x8002ULL, tid), "T8: start auth reject case");
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ev.hw_fid = 999u; /* not enrolled -> rejected */
        ev.has_hat = true;
        make_hat69_e(ev.raw_hat, 0x8002ULL, 0x8002ULL);
        m.spawn_fire(ev);
    }
    struct dijun_fp_async_evt aev {};
    EXPECT_E(recv_result_e(cfd, 8002ULL, &aev) && aev.result_or_tip_code != 0, "T8: auth rejected");
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == seq0,
             "T8: auth reject emits ZERO early PRE_ON signals");

    /* 3. Verified auth_succeeded MUST atomically publish & futex-wake consumer in milliseconds */
    std::atomic<bool> waiter_ready{false};
    std::atomic<bool> woke_ok{false};
    struct dijun_fod_early_preon_snap got_snap {};
    std::thread consumer([&]() {
        waiter_ready.store(true, std::memory_order_release);
        struct timespec rel = {2, 0};
        (void)dijun_fod_early_preon_wait(ro, seq0, &rel);
        if (dijun_fod_early_preon_read_snapshot(ro, &got_snap) != 0 && got_snap.seq != seq0) {
            woke_ok.store(true, std::memory_order_release);
        }
    });
    while (!waiter_ready.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    sleep_ms_e(10);

    CHECK_E(start_auth_e(cfd, m, seq, 8003ULL, 0x8003ULL, tid), "T8: start verified auth");
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ev.hw_fid = 81u;
        ev.has_hat = true;
        make_hat69_e(ev.raw_hat, 0x8003ULL, 0x8003ULL);
        m.spawn_fire(ev);
    }
    EXPECT_E(recv_result_e(cfd, 8003ULL, &aev) && aev.result_or_tip_code == 0, "T8: verified auth ok");
    consumer.join();

    uint64_t now_ns = dijun_fod_early_preon_now_mono_ns();
    EXPECT_E(woke_ok.load(std::memory_order_acquire) &&
             got_snap.schedule_id == 8003ULL &&
             got_snap.auth_count == 1u &&
             dijun_fod_early_preon_is_fresh(got_snap.auth_mono_ns, now_ns) == 1,
             "T8: verified auth_succeeded woke PROT_READ futex consumer with exact sched_id & fresh mono_ns");

    dijun_fod_early_preon_close(ro);
    bg.reset();
    (void)unsetenv(DIJUN_FOD_EARLY_PREON_ENV_PATH);
    (void)unlink(shm.c_str());
}

static void test_t9_r12_speculative_early_preon_and_fod_enable_defer(const std::string &base,
                                                                     const std::string &fod_bin)
{
    std::string d = base + "/t9";
    std::string sdir = d + "/st";
    mkdir_p_e(sdir);

    /* T9a: Pure speculative early_pre_on policy & proximity occlusion file parser */
    EXPECT_E(!dijun_fp_should_publish_speculative_early_preon(0u, true, DIJUN_FP_OP_AUTHENTICATE, false, 0, true, false) &&
             !dijun_fp_should_publish_speculative_early_preon(1u, false, DIJUN_FP_OP_AUTHENTICATE, false, 0, true, false) &&
             !dijun_fp_should_publish_speculative_early_preon(1u, true, DIJUN_FP_OP_ENROLL_START, false, 0, true, false) &&
             !dijun_fp_should_publish_speculative_early_preon(1u, true, DIJUN_FP_OP_AUTHENTICATE, true, 0, true, false) &&
             !dijun_fp_should_publish_speculative_early_preon(1u, true, DIJUN_FP_OP_AUTHENTICATE, false, 0, false, false) &&
             !dijun_fp_should_publish_speculative_early_preon(1u, true, DIJUN_FP_OP_AUTHENTICATE, false, 0, true, true) &&
             dijun_fp_should_publish_speculative_early_preon(1u, true, DIJUN_FP_OP_AUTHENTICATE, false, 0, true, false) &&
             dijun_fp_should_publish_speculative_early_preon(1u, true, DIJUN_FP_OP_IDENTIFY, false, 1, false, false),
             "T9a: speculative early_pre_on gate enforces enrolled>=1, active AUTH/IDENTIFY, !locked, !prox");

    std::string aod_st = d + "/smart_aod.state";
    std::string aod_sym = d + "/smart_aod_sym.state";
    CHECK_E(write_str_e(aod_st, "state=OFF\npocket_occluded=0\n"), "T9a: write unoccluded smart_aod.state");
    EXPECT_E(!dijun_fp_read_prox_occluded(aod_st.c_str()), "T9a: pocket_occluded=0 -> false");
    CHECK_E(write_str_e(aod_st, "state=OFF\npocket_occluded=1\n"), "T9a: write occluded smart_aod.state");
    EXPECT_E(dijun_fp_read_prox_occluded(aod_st.c_str()), "T9a: pocket_occluded=1 -> true");
    (void)unlink(aod_sym.c_str());
    if (symlink(aod_st.c_str(), aod_sym.c_str()) == 0) {
        EXPECT_E(!dijun_fp_read_prox_occluded(aod_sym.c_str()), "T9a: symlink smart_aod.state rejected (O_NOFOLLOW)");
        (void)unlink(aod_sym.c_str());
    }

    /* T9b: Live dijun_fp_sidecar_bridge speculative publish, pocket block, cancel on fail/lift/cancel, upgrade */
    std::string shm = d + "/fod_early_preon.mmap";
    (void)unlink(shm.c_str());
    CHECK_E(setenv(DIJUN_FOD_EARLY_PREON_ENV_PATH, shm.c_str(), 1) == 0 &&
            setenv("DIJUN_SMART_AOD_STATE_PATH", aod_st.c_str(), 1) == 0,
            "T9b: setenv shm & smart_aod paths");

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
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T9b: start fp bridge");
    const struct dijun_fod_early_preon_page *ro = dijun_fod_early_preon_open_ro(shm.c_str());
    CHECK_E(ro != nullptr, "T9b: open_ro shm");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T9b: connect fp bridge");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;

    auto send_touch = [&](bool down) {
        struct dijun_fp_touch_req tr {};
        tr.is_down = down ? 1u : 0u;
        tr.pos_x = 720;
        tr.pos_y = 2502;
        tr.minor_axis = 64u;
        tr.major_axis = 64u;
        struct dijun_fp_touch_resp tresp {};
        return rpc_seq_e(cfd, DIJUN_FP_OP_TOUCH_EVENT, seq++, &tr, sizeof(tr), &tresp, sizeof(tresp), nullptr);
    };
    auto fire_acq = [&](int32_t code) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = code;
        m.fire(ev);
    };

    /* 0 enrolled -> ZERO speculative signals */
    CHECK_E(write_str_e(aod_st, "pocket_occluded=0\n"), "T9b: unoccluded");
    uint32_t s0 = __atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE);
    EXPECT_E(send_touch(true) == 0 && __atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == s0,
             "T9b: enrolled==0 emits ZERO speculative early_pre_on");
    (void)send_touch(false);

    /* Enroll 1 finger, active_op==0 -> ZERO speculative signals */
    CHECK_E(enroll_one_e(cfd, m, seq, 9001ULL, 91u, &tid), "T9b: enroll fid=91");
    EXPECT_E(send_touch(true) == 0 && __atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == s0,
             "T9b: active_op==0 emits ZERO speculative early_pre_on");
    (void)send_touch(false);

    /* Pocket occluded (pocket_occluded=1) during active auth -> ZERO speculative signals */
    CHECK_E(write_str_e(aod_st, "pocket_occluded=1\n"), "T9b: set pocket_occluded=1");
    CHECK_E(start_auth_e(cfd, m, seq, 9002ULL, 0x9002ULL, tid), "T9b: start auth (occluded)");
    EXPECT_E(send_touch(true) == 0 && __atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == s0,
             "T9b: pocket_occluded=1 blocks speculative early_pre_on on touch_down");
    fire_acq(1022);
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == s0,
             "T9b: pocket_occluded=1 blocks speculative early_pre_on on 1022");
    (void)send_touch(false);
    {
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 9002ULL;
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
        struct dijun_fp_async_evt cev {};
        (void)recv_result_e(cfd, 9002ULL, &cev);
    }

    /* Unoccluded active auth: TOUCH_DOWN publishes SPECULATIVE (1022 deduped), AUTH_FAILED publishes CANCEL */
    CHECK_E(write_str_e(aod_st, "pocket_occluded=0\n"), "T9b: restore pocket_occluded=0");
    CHECK_E(start_auth_e(cfd, m, seq, 9003ULL, 0x9003ULL, tid), "T9b: start auth (fail case)");
    CHECK_E(send_touch(true) == 0, "T9b: touch_down");
    struct dijun_fod_early_preon_snap sn {};
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE &&
             sn.schedule_id == 9003ULL && sn.auth_count == 0u,
             "T9b: active unoccluded touch_down publishes FLAG_SPECULATIVE (auth_count stays 0)");
    uint32_t seq_after_td = sn.seq;
    fire_acq(1022);
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == seq_after_td,
             "T9b: duplicate 1022 on same op_gen does not double-publish");
    {
        struct dijun_goodix_hal_evt fev {};
        fev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
        m.spawn_fire(fev);
        struct dijun_fp_async_evt aev {};
        EXPECT_E(recv_result_e(cfd, 9003ULL, &aev) && aev.result_or_tip_code != 0, "T9b: auth_failed result");
    }
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_CANCEL && sn.seq > seq_after_td,
             "T9b: AUTH_FAILED immediately publishes FLAG_CANCEL");
    (void)send_touch(false);

    /* R12-P1 Quick-Tap Unlock E2E: TOUCH_DOWN/1022 -> acq_1023 + TOUCH_UP (capture done,
     * TEE matching still in progress) MUST NOT emit FLAG_CANCEL; AUTH_SUCCEEDED upgrades cleanly. */
    CHECK_E(start_auth_e(cfd, m, seq, 9004ULL, 0x9004ULL, tid), "T9b: start auth (quick-tap case)");
    CHECK_E(send_touch(true) == 0, "T9b: quick-tap touch_down");
    fire_acq(1022);
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE && sn.schedule_id == 9004ULL,
             "T9b: quick-tap touch_down/1022 publishes FLAG_SPECULATIVE");
    uint32_t seq_qt_spec = sn.seq;
    fire_acq(1023);
    EXPECT_E(send_touch(false) == 0, "T9b: quick-tap touch_up during TEE match");
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == seq_qt_spec &&
             dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE,
             "T9b: R12-P1 quick-tap acq_1023 + touch_up during TEE match emits ZERO FLAG_CANCEL (no ON->OFF->ON bounce)");
    {
        struct dijun_goodix_hal_evt ok_ev {};
        ok_ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ok_ev.hw_fid = 91u;
        ok_ev.has_hat = true;
        make_hat69_e(ok_ev.raw_hat, 0x9004ULL, 0x9004ULL);
        m.spawn_fire(ok_ev);
        struct dijun_fp_async_evt aev {};
        EXPECT_E(recv_result_e(cfd, 9004ULL, &aev) && aev.result_or_tip_code == 0, "T9b: quick-tap auth_ok result");
    }
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK && sn.auth_count == 1u &&
             sn.seq == seq_qt_spec + 2u,
             "T9b: R12-P1 quick-tap upgrades SPECULATIVE -> AUTH_OK directly (+2 seq, 0 cancel events)");

    /* R12-P1 Capture abort (too_fast code=6) immediately publishes FLAG_CANCEL, allows clean
     * same-op_gen retry SPECULATIVE, and OP_CANCEL (op_end without AUTH_OK) publishes FLAG_CANCEL. */
    CHECK_E(start_auth_e(cfd, m, seq, 9005ULL, 0x9005ULL, tid), "T9b: start auth (too_fast + retry + op_end)");
    fire_acq(1022);
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE && sn.schedule_id == 9005ULL,
             "T9b: Goodix 1022 publishes FLAG_SPECULATIVE before too_fast");
    uint32_t seq_tf_spec = sn.seq;
    fire_acq(6); /* TOO_FAST capture abort */
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_CANCEL && sn.seq > seq_tf_spec,
             "T9b: R12-P1 acq_6 (too_fast) immediately publishes FLAG_CANCEL");
    uint32_t seq_tf_cancel = sn.seq;
    CHECK_E(send_touch(true) == 0, "T9b: retry touch_down in same op_gen after too_fast");
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE && sn.seq > seq_tf_cancel,
             "T9b: retry touch_down after too_fast cleanly re-publishes FLAG_SPECULATIVE");
    uint32_t seq_retry_spec = sn.seq;
    fire_acq(1023);
    (void)send_touch(false);
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == seq_retry_spec,
             "T9b: retry lift acq_1023 + touch_up keeps SPECULATIVE active until op_end");
    {
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 9005ULL;
        (void)rpc_seq_e(cfd, DIJUN_FP_OP_CANCEL, seq++, &cr, sizeof(cr), nullptr, 0, nullptr);
        struct dijun_fp_async_evt cev {};
        (void)recv_result_e(cfd, 9005ULL, &cev);
    }
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_CANCEL && sn.seq > seq_retry_spec,
             "T9b: OP_CANCEL (op_end without AUTH_OK) immediately publishes FLAG_CANCEL");

    /* Verified auth_succeeded upgrades SPECULATIVE -> AUTH_OK and subsequent 1023/TOUCH_UP emits ZERO CANCEL */
    CHECK_E(start_auth_e(cfd, m, seq, 9006ULL, 0x9006ULL, tid), "T9b: start auth (upgrade case)");
    CHECK_E(send_touch(true) == 0, "T9b: touch_down before match");
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE && sn.schedule_id == 9006ULL,
             "T9b: speculative armed before match");
    {
        struct dijun_goodix_hal_evt ok_ev {};
        ok_ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ok_ev.hw_fid = 91u;
        ok_ev.has_hat = true;
        make_hat69_e(ok_ev.raw_hat, 0x9006ULL, 0x9006ULL);
        m.spawn_fire(ok_ev);
        struct dijun_fp_async_evt aev {};
        EXPECT_E(recv_result_e(cfd, 9006ULL, &aev) && aev.result_or_tip_code == 0, "T9b: auth_ok result");
    }
    /* send_frame_fd() precedes dijun_fod_early_preon_publish() in sidecar bridge; wait briefly under TSan. */
    for (int w = 0; w < 200; ++w) {
        if (dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
            sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK && sn.auth_count == 2u) {
            break;
        }
        sleep_ms_e(1);
    }
    EXPECT_E(dijun_fod_early_preon_read_snapshot(ro, &sn) == 1 &&
             sn.flags == DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK && sn.auth_count == 2u,
             "T9b: verified auth_succeeded upgrades to FLAG_AUTH_OK & auth_count==2");
    uint32_t seq_auth_ok = sn.seq;
    fire_acq(1023);
    (void)send_touch(false);
    EXPECT_E(__atomic_load_n(&ro->seq, __ATOMIC_ACQUIRE) == seq_auth_ok,
             "T9b: post-auth_succeeded 1023 & TOUCH_UP emit ZERO spurious FLAG_CANCEL");

    dijun_fod_early_preon_close(ro);
    bg.reset();
    (void)unsetenv(DIJUN_FOD_EARLY_PREON_ENV_PATH);
    (void)unsetenv("DIJUN_SMART_AOD_STATE_PATH");
    (void)unlink(shm.c_str());

    /* T9c: Touch_Fod_Enable active-press deferral matrix & live --once-eof E2E (Task 4) */
    EXPECT_E(dijun_fod_should_defer_fod_enable_refresh(1, 1, true, false, false) &&
             !dijun_fod_should_defer_fod_enable_refresh(-1, 1, true, false, false) &&
             !dijun_fod_should_defer_fod_enable_refresh(0, 1, true, false, false) &&
             !dijun_fod_should_defer_fod_enable_refresh(1, 1, true, true, false) &&
             !dijun_fod_should_defer_fod_enable_refresh(1, 1, true, false, true) &&
             !dijun_fod_should_defer_fod_enable_refresh(1, 1, false, false, false) &&
             !dijun_fod_should_defer_fod_enable_refresh(1, 0, true, false, false),
             "T9c: Touch_Fod_Enable defer matrix suppresses mid-press re-arm while keeping uncached/reset/idle");

    {
        std::string d4 = base + "/t9c";
        std::string sdir4 = d4 + "/st";
        mkdir_p_e(sdir4);
        MockHalE m4;
        auto ops4 = make_ops_e(&m4);
        struct dijun_fp_bridge_cfg cfg4 {};
        cfg4.sock_dir = d4.c_str();
        cfg4.sock_name = "fp.v1";
        cfg4.state_dir = sdir4.c_str();
        cfg4.allow_self_uid = true;
        cfg4.test_hal_ops = &ops4;
        struct dijun_fp_bridge *br4 = dijun_fp_bridge_create(&cfg4);
        int cfd4 = -1;
        BridgeGuardE bg4{&br4, &cfd4, &m4};
        CHECK_E(br4 && dijun_fp_bridge_start(br4) == 0, "T9c: start fp bridge");
        cfd4 = connect_seq_e(d4 + "/fp.v1");
        CHECK_E(cfd4 >= 0, "T9c: connect fp bridge");
        uint32_t sq4 = 1u;
        uint64_t tid4 = 0ULL;
        CHECK_E(enroll_one_e(cfd4, m4, sq4, 9601ULL, 96u, &tid4), "T9c: enroll");

        /* Start live bridge in FIFO mode: startup arms Touch_Fod_Enable=1 (last_xm_fod_en=1),
         * then start active_op (0->1) and send lpwg=0 finger press + lift -> MUST defer mid-press
         * (0 immediate=1 during active press) and flush deferred_post_lift after lift! */
        std::string sys   = d4 + "/sys";
        std::string mc    = d4 + "/fp_mode.conf";
        std::string xm    = d4 + "/xm_touch";
        std::string fprs  = d4 + "/fod_press";
        std::string hprof = d4 + "/hprof.conf";
        std::string hov   = d4 + "/hov.conf";
        std::string bat   = d4 + "/bat";
        std::string aod   = d4 + "/aod.state";
        std::string uin   = d4 + "/uinput";
        std::string dg    = d4 + "/diag.log";
        std::string rdy   = d4 + "/ready";
        std::string lck   = d4 + "/lock";
        std::string fifo  = d4 + "/ev.fifo";
        setup_sysfs_e(sys, "Off", "disabled", "0");
        CHECK_E(write_str_e(mc, "blind_unlock=1\nfingerdown_delay_ms=0\nhaptic_ms=0\nwakeup_fallback_delay_ms=600\nfod_haptic_profile=crisp\n"),
                "T9c: write fp_mode.conf");
        CHECK_E(write_str_e(xm, "") && write_str_e(fprs, "0\n") && write_str_e(hprof, "") &&
                write_str_e(hov, "") && write_str_e(bat, "85\n") && write_str_e(aod, "touch_raw_resets=0\n") &&
                write_str_e(uin, ""), "T9c: create mock files");
        (void)unlink(fifo.c_str());
        CHECK_E(mkfifo(fifo.c_str(), 0600) == 0, "T9c: mkfifo");
        int wfd = open(fifo.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK_E(wfd >= 0, "T9c: open fifo");

        std::vector<std::string> args = {
            "--evdev=" + fifo,
            "--xiaomi-touch=" + xm,
            "--fod-press-sysfs=" + fprs,
            "--fp-mode-conf=" + mc,
            "--haptics-profile-conf=" + hprof,
            "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod,
            "--sock-dir=" + d4,
            "--sock-name=fp.v1",
            "--uinput=" + uin,
            "--diag=" + dg,
            "--ready-file=" + rdy,
            "--lock-file=" + lck,
        };
        pid_t pid = spawn_daemon_e(fod_bin, args, rdy);
        CHECK_E(pid > 0, "T9c: spawn fod bridge");
        /* Wait for evdev attach + startup Touch_Fod_Enable=1 (reason=startup) */
        for (int i = 0; i < 80 &&
             (read_text_e(dg).find("attached evdev=") == std::string::npos ||
              read_text_e(dg).find("Touch_Fod_Enable=1") == std::string::npos); ++i) {
            sleep_ms_e(10);
        }
        /* Start active auth op (active_op transitions 0 -> 1!) while Touch_Fod_Enable is already 1,
         * and immediately send lpwg=0 finger down + hold + lift. */
        CHECK_E(start_auth_e(cfd4, m4, sq4, 9602ULL, 0x9602ULL, tid4), "T9c: start auth op 0->1");
        {
            std::vector<struct input_event> evs;
            append_slot_down_e(evs, 0, 0, 961);
            ssize_t wr = write(wfd, evs.data(), evs.size() * sizeof(struct input_event));
            (void)wr;
        }
        sleep_ms_e(130); /* hold finger down across a 100ms sync tick too */
        {
            std::vector<struct input_event> evs;
            append_slot_up_e(evs, 0, 0);
            ssize_t wr = write(wfd, evs.data(), evs.size() * sizeof(struct input_event));
            (void)wr;
        }
        sleep_ms_e(90); /* > 30ms up_glitch window so complete_fod_finger_up flushes deferred_post_lift */
        struct dijun_fp_cancel_req creq4 {};
        creq4.schedule_id = 9602ULL;
        (void)rpc_seq_e(cfd4, DIJUN_FP_OP_CANCEL, sq4++, &creq4, sizeof(creq4), nullptr, 0, nullptr);
        stop_daemon_e(pid);
        close(wfd);

        std::string dl = read_text_e(dg);
        EXPECT_E(dl.find("Touch_Fod_Enable=1 deferred_active_press=1") != std::string::npos &&
                 dl.find("immediate=1") == std::string::npos &&
                 dl.find("reason=deferred_post_lift") != std::string::npos,
                 "T9c: live lpwg=0 press with active_op 0->1 defers Touch_Fod_Enable (0 immediate=1) & flushes post-lift");
        bg4.reset();
    }
}

static void test_t10_b47_track2_haptic_default_off_and_keep_data_immune(const std::string &base,
                                                                        const std::string &fod_bin)
{
    std::string d = base + "/t10";
    std::string sdir = d + "/st";
    mkdir_p_e(sdir);

    /* 1. Default contract of shipped fp_mode.conf.default */
    std::string this_file = __FILE__;
    size_t slash = this_file.rfind('/');
    std::string def_conf = (slash != std::string::npos ? this_file.substr(0, slash) : ".") + "/../fp_mode.conf.default";
    std::string def_txt = read_text_e(def_conf);
    EXPECT_E(def_txt.find("fod_haptic_enable=0") != std::string::npos &&
             def_txt.find("haptic_ms=0") != std::string::npos &&
             def_txt.find("fod_haptic_profile=off") != std::string::npos,
             "T10: fp_mode.conf.default declares fod_haptic_enable=0, haptic_ms=0, fod_haptic_profile=off");
    dijun_fod_mode_conf_abi_check def_mc {};
    EXPECT_E(dijun_fod_parse_mode_conf(def_conf.c_str(), &def_mc) == 0 &&
             def_mc.haptic_ms == 0 &&
             dijun_fod_parse_haptic_enable(def_conf.c_str()) == 0 &&
             dijun_fod_parse_haptic_profile(def_conf.c_str()) == -1,
             "T10: parsed fp_mode.conf.default yields enable=0, profile=OFF(-1), haptic_ms=0");

    /* 2. Parser strictness matrix for fod_haptic_enable & fod_haptic_profile */
    std::string missing = d + "/missing_fp_mode.conf";
    EXPECT_E(dijun_fod_parse_haptic_enable(nullptr) == 0 &&
             dijun_fod_parse_haptic_enable(missing.c_str()) == 0 &&
             dijun_fod_parse_haptic_profile(nullptr) == -1 &&
             dijun_fod_parse_haptic_profile(missing.c_str()) == -1,
             "T10: missing/null fp_mode.conf -> enable=0, profile=OFF(-1)");

    auto write_chk = [&](const char *name, const std::string &body, int32_t exp_en, int32_t exp_prof) {
        std::string p = d + "/" + name;
        CHECK_E(write_str_e(p, body), name);
        EXPECT_E(dijun_fod_parse_haptic_enable(p.c_str()) == exp_en &&
                 dijun_fod_parse_haptic_profile(p.c_str()) == exp_prof, name);
    };
    write_chk("legacy_keep_data.conf", "blind_unlock=1\nlow_bat_cutoff_pct=0\nhaptic_ms=12\n", 0, -1);
    write_chk("en0_crisp_ms12.conf", "blind_unlock=1\nfod_haptic_enable=0\nhaptic_ms=12\nfod_haptic_profile=crisp\n", 0, 0);
    write_chk("en1_off.conf", "fod_haptic_enable=1\nhaptic_ms=12\nfod_haptic_profile=off\n", 1, -1);
    write_chk("en1_missing_prof.conf", "fod_haptic_enable=1\nhaptic_ms=12\n", 1, -1);
    write_chk("en1_invalid_prof.conf", "fod_haptic_enable=1\nhaptic_ms=12\nfod_haptic_profile=ram1\n", 1, -1);
    write_chk("en1_crisp_comment.conf", "fod_haptic_enable=1 # opt-in\nfod_haptic_profile=crisp # cand1\nhaptic_ms=12\n", 1, 0);
    write_chk("en1_blue.conf", "fod_haptic_enable=1\nfod_haptic_profile=blue_switch\nhaptic_ms=12\n", 1, 1);
    write_chk("en1_ram7.conf", "fod_haptic_enable=1\nfod_haptic_profile=ram7\nhaptic_ms=12\n", 1, 2);
    write_chk("en_bad_two.conf", "fod_haptic_enable=2\nfod_haptic_profile=crisp\n", 0, 0);
    write_chk("en_bad_neg.conf", "fod_haptic_enable=-1\nfod_haptic_profile=crisp\n", 0, 0);
    write_chk("en_bad_trail.conf", "fod_haptic_enable=1abc\nfod_haptic_profile=crisp\n", 0, 0);
    write_chk("en_bad_word.conf", "fod_haptic_enable=1 extra\nfod_haptic_profile=crisp\n", 0, 0);
    write_chk("en_override_off.conf", "fod_haptic_enable=1\nfod_haptic_enable=0\nfod_haptic_profile=crisp\n", 0, 0);
    write_chk("en_override_on.conf", "fod_haptic_enable=0\nfod_haptic_enable=1\nfod_haptic_profile=crisp\n", 1, 0);
    write_chk("prof_override_bad.conf", "fod_haptic_enable=1\nfod_haptic_profile=crisp\nfod_haptic_profile=crisp bad\n", 1, -1);
    write_chk("en_commented.conf", "# fod_haptic_enable=1\n# fod_haptic_profile=crisp\nhaptic_ms=12\n", 0, -1);

    std::string nul_p = d + "/en_nul.conf";
    const char nul_b[] = "fod_haptic_enable=1\0\nfod_haptic_profile=crisp\n";
    CHECK_E(write_bytes_e(nul_p, nul_b, sizeof(nul_b) - 1u), "T10: write nul conf");
    EXPECT_E(dijun_fod_parse_haptic_enable(nul_p.c_str()) == 0 &&
             dijun_fod_parse_haptic_profile(nul_p.c_str()) == -1,
             "T10: embedded NUL rejected (enable=0, profile=OFF)");

    std::string sym_p = d + "/en_sym.conf";
    (void)unlink(sym_p.c_str());
    if (symlink((d + "/en1_crisp_comment.conf").c_str(), sym_p.c_str()) == 0) {
        EXPECT_E(dijun_fod_parse_haptic_enable(sym_p.c_str()) == 0 &&
                 dijun_fod_parse_haptic_profile(sym_p.c_str()) == -1,
                 "T10: symlink rejected via O_NOFOLLOW (enable=0, profile=OFF)");
    }

    /* 3. Direct v3 short-circuit verification (0 evdev opens, 0 ioctls, 0 writes) */
    struct T10HapCap {
        int open_cnt = 0;
        int sff_cnt = 0;
        int rmff_cnt = 0;
        int write_cnt = 0;
        uint32_t last_custom_len = 0;
        int16_t last_custom_0 = -1;
        int16_t last_custom_1 = -1;
    } cap;
    dijun_fod_haptic_ops_abi hops {};
    hops.user_ctx = &cap;
    hops.open_fn = [](void *u) -> int { static_cast<T10HapCap *>(u)->open_cnt++; return 77; };
    hops.ioctl_sff_fn = [](void *u, int, struct ff_effect *e) -> int {
        auto *m = static_cast<T10HapCap *>(u);
        m->sff_cnt++;
        m->last_custom_len = e->u.periodic.custom_len;
        if (e->u.periodic.custom_data && e->u.periodic.custom_len >= 2u) {
            m->last_custom_0 = e->u.periodic.custom_data[0];
            m->last_custom_1 = e->u.periodic.custom_data[1];
        }
        e->id = static_cast<int16_t>(10 + m->sff_cnt);
        return 0;
    };
    hops.ioctl_rmff_fn = [](void *u, int, int16_t) -> int {
        static_cast<T10HapCap *>(u)->rmff_cnt++;
        return 0;
    };
    hops.write_fn = [](void *u, int, const struct input_event *, size_t len) -> ssize_t {
        static_cast<T10HapCap *>(u)->write_cnt++;
        return static_cast<ssize_t>(len);
    };
    hops.close_fn = [](void *, int) -> int { return 0; };

    dijun_fod_haptic_ctx_abi hctx {};
    dijun_fod_haptic_init(&hctx);
    dijun_fod_haptic_result_abi hres {};
    std::string hprof = d + "/hprof.conf";
    std::string hov = d + "/hov.conf";
    CHECK_E(write_str_e(hprof, "style=0\ntap_pct=60\n"), "T10: write hprof");
    CHECK_E(write_str_e(hov, ""), "T10: write hov");

    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), -1, &hres) == 0 &&
             hres.muted && !hres.owt_ok && !hres.fallback_ram5 && !hres.ff_gain_applied &&
             cap.open_cnt == 0 && cap.sff_cnt == 0 && cap.write_cnt == 0,
             "T10: v3 profile=OFF short-circuits before open/ioctl/write");
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), 99, &hres) == 0 &&
             hres.muted && cap.open_cnt == 0 && cap.sff_cnt == 0 && cap.write_cnt == 0,
             "T10: v3 invalid profile fails closed (0 open/ioctl/write)");
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), 0, &hres) == 0 &&
             hres.owt_ok && hres.peak_pct == 60u && hres.taper_pct == 24u && hres.ff_gain_applied && hres.ff_gain_val == 100u &&
             cap.open_cnt == 1 && cap.sff_cnt == 1 && cap.last_custom_len == 32u && cap.last_custom_1 == 0x0C00,
             "T10: v3 crisp reversible path intact");
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), 1, &hres) == 0 &&
             hres.owt_ok && hres.peak_pct == 58u && hres.taper_pct == 22u && hres.ff_gain_applied &&
             cap.sff_cnt == 2 && cap.last_custom_len == 32u && cap.last_custom_1 == 0x0C00,
             "T10: v3 blue_switch reversible path intact");
    EXPECT_E(dijun_fod_haptic_trigger_with_ops_v3(&hctx, &hops, 12, hprof.c_str(), hov.c_str(), 2, &hres) == 0 &&
             !hres.owt_ok && !hres.fallback_ram5 && hres.ff_gain_applied &&
             cap.sff_cnt == 3 && cap.last_custom_len == 2u && cap.last_custom_0 == 0 && cap.last_custom_1 == 7,
             "T10: v3 ram7 reversible path intact");
    dijun_fod_haptic_release_with_ops(&hctx, &hops);

    /* 4. Live E2E daemon matrix with mock 0000 haptics evdev probe:
     *    if daemon ever tried open(haptics_evdev), non-root gets EACCES and logs cs40l26_haptic_eacces. */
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
    CHECK_E(br && dijun_fp_bridge_start(br) == 0, "T10: bridge start");
    cfd = connect_seq_e(d + "/fp.v1");
    CHECK_E(cfd >= 0, "T10: connect");
    uint32_t seq = 1u;
    uint64_t tid = 0ULL;
    CHECK_E(enroll_one_e(cfd, m, seq, 10001ULL, 101u, &tid), "T10: enroll");
    struct dijun_fp_screen_cmd_req soff {};
    soff.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    CHECK_E(rpc_seq_e(cfd, DIJUN_FP_OP_SCREEN_COMMAND, seq++, &soff, sizeof(soff), nullptr, 0, nullptr) == 0,
            "T10: screen off");
    CHECK_E(start_auth_e(cfd, m, seq, 10002ULL, 0x10002ULL, tid), "T10: start auth");

    std::string bat = d + "/bat", xm = d + "/xm", aod = d + "/aod", fpress = d + "/fpress";
    std::string hap_probe = d + "/hap_evdev_probe";
    CHECK_E(write_str_e(bat, "85\n") && write_str_e(xm, "") &&
            write_str_e(aod, "touch_raw_resets=0\n") && write_str_e(fpress, "1\n") &&
            write_str_e(hap_probe, ""), "T10: create fixtures");
    CHECK_E(chmod(hap_probe.c_str(), 0000) == 0, "T10: chmod 0000 hap probe");

    auto run_e2e = [&](const char *tag, const std::string &mode_path, bool expect_silent) {
        std::string cd = d + "/" + tag;
        std::string sys = cd + "/sys";
        mkdir_p_e(cd);
        setup_sysfs_e(sys, "Off", "disabled", "0");
        std::string evp = cd + "/ev.bin", uin = cd + "/uin.bin", diag = cd + "/diag.log";
        write_str_e(uin, "");
        std::vector<struct input_event> evs;
        append_slot_down_e(evs, 1000ULL, 0, 1001);
        append_slot_move_e(evs, 1025ULL, 0, 721, 2503);
        append_slot_up_e(evs,   1120ULL, 0);
        CHECK_E(write_bytes_e(evp, evs.data(), evs.size() * sizeof(struct input_event)), tag);
        int dn0 = m.ptr_down_calls.load();
        int up0 = m.ptr_up_calls.load();
        std::vector<std::string> args = {
            "--evdev=" + evp, "--once-eof",
            "--haptics-evdev=" + hap_probe,
            "--xiaomi-touch=" + xm, "--fod-press-sysfs=" + fpress,
            "--fp-mode-conf=" + mode_path,
            "--haptics-profile-conf=" + hprof, "--haptics-overlay-conf=" + hov,
            "--battery-cap=" + bat,
            "--backlight=" + sys + "/class/backlight/panel0-backlight/brightness",
            "--sysfs-root=" + sys, "--touch-aod-state=" + aod,
            "--sock-dir=" + d, "--sock-name=fp.v1",
            "--uinput=" + uin, "--diag=" + diag,
        };
        EXPECT_E(run_cli_e(fod_bin, args) == 0, tag);
        std::string dl = read_text_e(diag);
        EXPECT_E((m.ptr_down_calls.load() - dn0) == 1 && (m.ptr_up_calls.load() - up0) == 1, tag);
        if (expect_silent) {
            EXPECT_E(dl.find("fod_haptic ") == std::string::npos &&
                     dl.find("cs40l26_haptic_eacces") == std::string::npos &&
                     dl.find("cs40l26_haptic_err") == std::string::npos,
                     tag);
        } else if (geteuid() != 0) {
            EXPECT_E(dl.find("fod_haptic ") != std::string::npos &&
                     dl.find("cs40l26_haptic_eacces") != std::string::npos,
                     tag);
        }
    };

    run_e2e("e2e_missing_conf", missing, true);
    run_e2e("e2e_keep_data_legacy_ms12", d + "/legacy_keep_data.conf", true);
    run_e2e("e2e_en0_crisp_ms12", d + "/en0_crisp_ms12.conf", true);
    run_e2e("e2e_en1_off", d + "/en1_off.conf", true);
    run_e2e("e2e_en1_missing_prof", d + "/en1_missing_prof.conf", true);
    run_e2e("e2e_en1_crisp_probe_reached", d + "/en1_crisp_comment.conf", false);
    (void)chmod(hap_probe.c_str(), 0600);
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
    test_t5_r7_haptics_eacces_waveform_and_low_bat_zero(work);
    test_t6_r10_anti_double_buzz_and_ghost_drop(work, fod_bin);
    test_t7_r11_lpwg_micro_glitch_suppression(work, fod_bin);
    test_t8_r11_fp_bridge_early_preon_publisher(work);
    test_t9_r12_speculative_early_preon_and_fod_enable_defer(work, fod_bin);
    test_t10_b47_track2_haptic_default_off_and_keep_data_immune(work, fod_bin);
    int fd1 = count_open_fds_e();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;

    std::printf("TEST_R8R9_LANE_E_FP pass=%d fail=%d fd_delta=%d\n",
                g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0 && fd_delta == 0) ? 0 : 1;
}
