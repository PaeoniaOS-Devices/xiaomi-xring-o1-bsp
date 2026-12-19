/* SPDX-License-Identifier: Apache-2.0
 * test_r8r7_fp_no1021_and_reset_timeout.cpp - Host 3-mode regression & adversarial suite for R8-r7:
 *   T1: DIJUN_FP_BRIDGE_BUILD_TAG updated to "r8r8-fp-20261217".
 *   T2: Post-enroll OS4_FP_SESS_TX_REV_CHALLENGE skip after remaining==0 (prevents OS4 mfp-daemon
 *       libgf_hal.so WorkerThread deadlock), while incomplete enroll and explicit
 *       DIJUN_FP_FORCE_POST_ENROLL_REVOKE=1 still issue revokeChallenge and match callback
 *       (matched=1). Also verifies reset_session clears active_biometric_op before disarm_fod_idle
 *       so active_op=0, was_down=1, and onPointerUp is actually dispatched.
 *   T3: Mid-press watchdog protection (code=1022 explicit + default finger_down), immediate wakeup
 *       on code=1023 / finger lift, and strict upper bound against repeated code=1022 starvation.
 *   T4: Bounded timeout for createSession / getSensorProps / isession_close when mfp-daemon is
 *       wedged: -ETIMEDOUT, is_alive()==false, ready_mask==0, non-blocking close/destroy while
 *       worker is still blocked, zero leak / zero UAF once late worker unwinds, remain_attempts
 *       preserved on wd_reset_session_timeout, and clean reprobe recovery afterward.
 *   T5: 69B MiTEE HAT Fail-Closed (missing, zero MAC, DJFFW4 tag, bad version, bad challenge) and
 *       DELETE during wd_recovering (immediate status=0 + deferred drain + rpc_audit op=0x0306).
 *   T6: Concurrent bounded-timeout open/reset/close TSan stress & zero FD leak (fd_delta == 0).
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

#define EXPECT_R7(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R8R7_FP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define CHECK_R7(cond, msg) do { \
    bool _ok = (cond); \
    EXPECT_R7(_ok, msg); \
    if (!_ok) return; \
} while (0)

static uint64_t mono_ms_r7()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_r7(uint32_t ms)
{
    uint64_t end = mono_ms_r7() + static_cast<uint64_t>(ms);
    for (;;) {
        uint64_t now = mono_ms_r7();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts {};
        ts.tv_sec = static_cast<time_t>(rem / 1000ULL);
        ts.tv_nsec = static_cast<long>((rem % 1000ULL) * 1000000ULL);
        (void)nanosleep(&ts, nullptr);
    }
}

static int count_open_fds_r7()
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

static std::string read_text_r7(const std::string &path)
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

static int connect_seq_r7(const std::string &sock_path)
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

static void make_hat_r7(uint64_t chal, uint8_t salt, uint8_t out_hat[69])
{
    std::memset(out_hat, 0, 69u);
    out_hat[0] = 0u;
    std::memcpy(out_hat + 1u, &chal, 8u);
    uint32_t auth_type = 2u;
    std::memcpy(out_hat + 25u, &auth_type, 4u);
    for (size_t i = 0; i < 32u; ++i) {
        out_hat[37u + i] = static_cast<uint8_t>(0x31u + ((i * 7u + salt) & 0x7fu));
    }
}

static bool wait_wedged_zero(uint32_t timeout_ms)
{
    uint64_t dl = mono_ms_r7() + timeout_ms;
    while (mono_ms_r7() < dl) {
        if (dijun_goodix_hal_test_wedged_workers() == 0u) {
            return true;
        }
        sleep_ms_r7(10u);
    }
    return dijun_goodix_hal_test_wedged_workers() == 0u;
}

/* ==================== Refcounted Mock Binder NDK ==================== */
static constexpr uint32_t kAliveMagic = 0x5A11B1D7u;
static constexpr uint32_t kDeadMagic  = 0xDEADBEE7u;

struct AIBinder {
    std::atomic<int> refs;
    int tag; /* 1=fp, 2=sess(heap), 4=xm, 5=tok(heap), 6=gk, 9=cb(heap) */
    std::atomic<uint32_t> magic;
    explicit AIBinder(int t, int r = 1) : refs(r), tag(t), magic(kAliveMagic) {}
};
struct AIBinder_Class {
    char name[96];
    void *(*on_create)(void *);
    void (*on_destroy)(void *);
    int32_t (*on_transact)(AIBinder *, uint32_t, const struct AParcel *, struct AParcel *);
};
struct AParcel { uint8_t buf[1024]; size_t len; size_t pos; };
struct AStatus { int32_t ex; int32_t svc; };

struct BinderMock {
    std::mutex mu;
    std::condition_variable cv;
    AIBinder fp{1, 1000000};
    AIBinder xm{4, 1000000};
    AIBinder gk{6, 1000000};
    AIBinder_Class cls[16]{};
    int nc = 0;
    AIBinder *cb_b = nullptr;
    int32_t (*cb_tx)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;

    std::atomic<int> sess_live{0};
    std::atomic<int> tok_live{0};
    std::atomic<int> cb_live{0};
    std::atomic<int> ref_err{0};
    std::atomic<int> magic_err{0};

    std::atomic<int> gen_chal_tx{0};
    std::atomic<int> rev_tx{0};
    std::atomic<int> enroll_tx{0};
    std::atomic<int> auth_tx{0};
    std::atomic<int> pdown_tx{0};
    std::atomic<int> pup_tx{0};
    std::atomic<int> close_tx{0};
    std::atomic<int> cs_tx{0};
    std::atomic<uint64_t> next_chal{0x1111222233334444ULL};
    std::atomic<bool> echo_rev_cb{true};
    std::atomic<bool> block_cs{false};
    std::atomic<bool> block_close{false};
    std::atomic<bool> block_get_props{false};
    std::atomic<uint32_t> cs_delay_ms{0};
    std::atomic<int> cs_blocked_now{0};
    std::atomic<int> close_blocked_now{0};
    std::atomic<int> gp_blocked_now{0};

    void reset()
    {
        std::lock_guard<std::mutex> lk(mu);
        fp.refs.store(1000000, std::memory_order_release);
        fp.magic.store(kAliveMagic, std::memory_order_release);
        xm.refs.store(1000000, std::memory_order_release);
        xm.magic.store(kAliveMagic, std::memory_order_release);
        gk.refs.store(1000000, std::memory_order_release);
        gk.magic.store(kAliveMagic, std::memory_order_release);
        nc = 0;
        cb_b = nullptr;
        cb_tx = nullptr;
        sess_live.store(0);
        tok_live.store(0);
        cb_live.store(0);
        ref_err.store(0);
        magic_err.store(0);
        gen_chal_tx.store(0);
        rev_tx.store(0);
        enroll_tx.store(0);
        auth_tx.store(0);
        pdown_tx.store(0);
        pup_tx.store(0);
        close_tx.store(0);
        cs_tx.store(0);
        next_chal.store(0x1111222233334444ULL);
        echo_rev_cb.store(true);
        block_cs.store(false);
        block_close.store(false);
        block_get_props.store(false);
        cs_delay_ms.store(0);
        cs_blocked_now.store(0);
        close_blocked_now.store(0);
        gp_blocked_now.store(0);
    }

    void unblock_all()
    {
        {
            std::lock_guard<std::mutex> lk(mu);
            block_cs.store(false, std::memory_order_release);
            block_close.store(false, std::memory_order_release);
            block_get_props.store(false, std::memory_order_release);
        }
        cv.notify_all();
    }
};
static BinderMock g_bm;

static void bm_chk_alive(const AIBinder *b)
{
    if (!b) return;
    if (b->magic.load(std::memory_order_acquire) != kAliveMagic) {
        g_bm.magic_err.fetch_add(1, std::memory_order_relaxed);
    }
    if (b->refs.load(std::memory_order_acquire) < 1) {
        g_bm.ref_err.fetch_add(1, std::memory_order_relaxed);
    }
}
static void bm_w32(AParcel *p, int32_t v) { std::memcpy(p->buf + p->len, &v, 4u); p->len += 4u; }
static void bm_w64(AParcel *p, int64_t v) { std::memcpy(p->buf + p->len, &v, 8u); p->len += 8u; }
static int32_t bm_r32(const AParcel *p, int32_t *v) {
    if (p->pos + 4u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 4u);
    const_cast<AParcel *>(p)->pos += 4u;
    return 0;
}
static int32_t bm_r64(const AParcel *p, int64_t *v) {
    if (p->pos + 8u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 8u);
    const_cast<AParcel *>(p)->pos += 8u;
    return 0;
}
static void bm_wptr(AParcel *p, AIBinder *b) {
    std::memcpy(p->buf + p->len, &b, sizeof(void *));
    p->len += sizeof(void *);
}
static void bm_wba_raw(AParcel *p, const uint8_t *a, int32_t l) {
    bm_w32(p, l);
    if (l > 0 && a) {
        std::memcpy(p->buf + p->len, a, static_cast<size_t>(l));
        p->len += static_cast<size_t>(l);
    }
}

extern "C" {
static void bm_inc(AIBinder *b) {
    if (!b) return;
    bm_chk_alive(b);
    b->refs.fetch_add(1, std::memory_order_acq_rel);
}
static void bm_dec(AIBinder *b) {
    if (!b) return;
    bm_chk_alive(b);
    if (b->tag == 1 || b->tag == 4 || b->tag == 6) {
        b->refs.fetch_sub(1, std::memory_order_acq_rel);
        return;
    }
    int old = b->refs.fetch_sub(1, std::memory_order_acq_rel);
    if (old < 1) {
        g_bm.ref_err.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (old == 1) {
        if (b->tag == 9) {
            std::lock_guard<std::mutex> lk(g_bm.mu);
            if (g_bm.cb_b == b) g_bm.cb_b = nullptr;
        }
        if (b->tag == 2) g_bm.sess_live.fetch_sub(1, std::memory_order_acq_rel);
        else if (b->tag == 5) g_bm.tok_live.fetch_sub(1, std::memory_order_acq_rel);
        else if (b->tag == 9) g_bm.cb_live.fetch_sub(1, std::memory_order_acq_rel);
        b->magic.store(kDeadMagic, std::memory_order_release);
        delete b;
    }
}
static AIBinder *bm_chk(const char *s) {
    if (s && std::strstr(s, "IFingerprint")) { bm_inc(&g_bm.fp); return &g_bm.fp; }
    if (s && std::strstr(s, "IXiaomiFingerprint")) { bm_inc(&g_bm.xm); return &g_bm.xm; }
    if (s && std::strstr(s, "IGatekeeper")) { bm_inc(&g_bm.gk); return &g_bm.gk; }
    return nullptr;
}
static void bm_pool(void) {}
static AIBinder_Class *bm_def(const char *n, void *(*oc)(void *), void (*od)(void *),
                              int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *)) {
    std::lock_guard<std::mutex> lk(g_bm.mu);
    auto *c = &g_bm.cls[g_bm.nc < 16 ? g_bm.nc++ : 15];
    std::snprintf(c->name, sizeof(c->name), "%s", n ? n : "");
    c->on_create = oc; c->on_destroy = od; c->on_transact = ot;
    if (n && std::strstr(n, "ISessionCallback")) g_bm.cb_tx = ot;
    return c;
}
static bool bm_assoc(AIBinder *b, const AIBinder_Class *c) { bm_chk_alive(b); return b && c; }
static void bm_vintf(AIBinder *b) { bm_chk_alive(b); }
static AIBinder *bm_new(const AIBinder_Class *c, void *a) {
    auto *b = new AIBinder(9, 1);
    g_bm.cb_live.fetch_add(1, std::memory_order_acq_rel);
    if (c && c->on_create) (void)c->on_create(a);
    if (c && std::strstr(c->name, "ISessionCallback")) {
        std::lock_guard<std::mutex> lk(g_bm.mu);
        g_bm.cb_b = b;
    }
    return b;
}
static int32_t bm_prep(AIBinder *b, AParcel **o) { bm_chk_alive(b); *o = new AParcel{}; return 0; }
static void bm_del(AParcel *p) { delete p; }
static int32_t bm_rst(const AParcel *p, AStatus **o) {
    int32_t e = 0; bm_r32(p, &e); *o = new AStatus{e, 0}; return 0;
}
static int32_t bm_wst(AParcel *p, const AStatus *s) { bm_w32(p, s ? s->ex : 0); return 0; }
static AStatus *bm_sok(void) { return new AStatus{0, 0}; }
static bool bm_sisok(const AStatus *s) { return s && s->ex == 0; }
static int32_t bm_sgs(const AStatus *s) { return s ? s->ex : -1; }
static int32_t bm_sge(const AStatus *s) { return s ? s->ex : -1; }
static int32_t bm_sgv(const AStatus *s) { return s ? s->svc : 0; }
static void bm_sdel(AStatus *s) { delete s; }
static int32_t bm_wi32(AParcel *p, int32_t v) { bm_w32(p, v); return 0; }
static int32_t bm_wi64(AParcel *p, int64_t v) { bm_w64(p, v); return 0; }
static int32_t bm_wf(AParcel *p, float v) { int32_t u = 0; std::memcpy(&u, &v, 4u); bm_w32(p, u); return 0; }
static int32_t bm_wb(AParcel *p, int8_t v) { bm_w32(p, v); return 0; }
static int32_t bm_wba(AParcel *p, const int8_t *a, int32_t l) {
    bm_wba_raw(p, reinterpret_cast<const uint8_t *>(a), l); return 0;
}
static int32_t bm_wptr_cb(AParcel *p, AIBinder *b) { bm_chk_alive(b); bm_wptr(p, b); return 0; }
static int32_t bm_ri32(const AParcel *p, int32_t *v) { return bm_r32(p, v); }
static int32_t bm_ri64(const AParcel *p, int64_t *v) { return bm_r64(p, v); }
static int32_t bm_rb(const AParcel *p, int8_t *v) {
    int32_t t = 0; if (bm_r32(p, &t) != 0) return -EINVAL; *v = static_cast<int8_t>(t); return 0;
}
static int32_t bm_rba(const AParcel *p, void *c, bool (*al)(void *, int32_t, int8_t **)) {
    int32_t l = 0; if (bm_r32(p, &l) != 0) return -EINVAL;
    int8_t *b = nullptr; if (!al(c, l, &b)) return -ENOMEM;
    if (l > 0) {
        if (p->pos + static_cast<size_t>(l) > p->len) return -EINVAL;
        std::memcpy(b, p->buf + p->pos, static_cast<size_t>(l));
        const_cast<AParcel *>(p)->pos += static_cast<size_t>(l);
    }
    return 0;
}
static int32_t bm_rptr(const AParcel *p, AIBinder **o) {
    if (p->pos + sizeof(void *) > p->len) return -EINVAL;
    std::memcpy(o, p->buf + p->pos, sizeof(void *));
    const_cast<AParcel *>(p)->pos += sizeof(void *);
    return 0;
}
static int32_t bm_gp(const AParcel *p) { return static_cast<int32_t>(p->pos); }
static int32_t bm_sp(const AParcel *p, int32_t pos) { const_cast<AParcel *>(p)->pos = static_cast<size_t>(pos); return 0; }
static bool bm_alive(const AIBinder *b) {
    if (!b) return false;
    bm_chk_alive(b);
    return b->magic.load(std::memory_order_acquire) == kAliveMagic;
}
static int32_t bm_tx(AIBinder *b, uint32_t code, AParcel **in, AParcel **out, uint32_t) {
    bm_chk_alive(b);
    auto *po = new AParcel{};
    if (b == &g_bm.fp && code == OS4_FP_AIDL_TX_GET_PROPS) {
        if (g_bm.block_get_props.load(std::memory_order_acquire)) {
            std::unique_lock<std::mutex> lk(g_bm.mu);
            g_bm.gp_blocked_now.fetch_add(1, std::memory_order_acq_rel);
            g_bm.cv.notify_all();
            g_bm.cv.wait(lk, []() { return !g_bm.block_get_props.load(std::memory_order_acquire); });
            g_bm.gp_blocked_now.fetch_sub(1, std::memory_order_acq_rel);
        }
        bm_chk_alive(b);
        bm_w32(po, 0); bm_w32(po, 1); bm_w32(po, 1); bm_w32(po, 32);
        bm_w32(po, 1); bm_w32(po, 12); bm_w32(po, 0); bm_w32(po, 0);
    } else if (b == &g_bm.fp && code == OS4_FP_AIDL_TX_CREATE_SESSION) {
        g_bm.cs_tx.fetch_add(1, std::memory_order_acq_rel);
        AIBinder *passed_cb = nullptr;
        if (in && *in && (*in)->len >= 8u + sizeof(void *)) {
            (*in)->pos = 8u;
            (void)bm_rptr(*in, &passed_cb);
            bm_chk_alive(passed_cb);
        }
        uint32_t dms = g_bm.cs_delay_ms.load(std::memory_order_acquire);
        if (dms > 0u) sleep_ms_r7(dms);
        if (g_bm.block_cs.load(std::memory_order_acquire)) {
            std::unique_lock<std::mutex> lk(g_bm.mu);
            g_bm.cs_blocked_now.fetch_add(1, std::memory_order_acq_rel);
            g_bm.cv.notify_all();
            g_bm.cv.wait(lk, []() { return !g_bm.block_cs.load(std::memory_order_acquire); });
            g_bm.cs_blocked_now.fetch_sub(1, std::memory_order_acq_rel);
        }
        bm_chk_alive(b);
        if (passed_cb) bm_chk_alive(passed_cb);
        auto *ns = new AIBinder(2, 1);
        g_bm.sess_live.fetch_add(1, std::memory_order_acq_rel);
        bm_w32(po, 0);
        bm_wptr(po, ns);
    } else if (b == &g_bm.gk && code == 3u) {
        uint8_t handle[16];
        std::memset(handle, 0x42, sizeof(handle));
        bm_w32(po, 0); bm_w32(po, 1); bm_w32(po, 32);
        bm_w32(po, 0); bm_w32(po, 0); bm_w64(po, 0x1122LL);
        bm_wba_raw(po, handle, sizeof(handle));
    } else if (b == &g_bm.gk && code == 4u) {
        int32_t uid = 0; int64_t chal = 0;
        if (in && *in) {
            (*in)->pos = 0;
            (void)bm_r32(*in, &uid);
            (void)bm_r64(*in, &chal);
        }
        uint8_t mac[32];
        std::memset(mac, 0x7Au, sizeof(mac));
        bm_w32(po, 0); bm_w32(po, 1); bm_w32(po, 96);
        bm_w32(po, 0); bm_w32(po, 0);
        bm_w32(po, 1); bm_w32(po, 64);
        bm_w64(po, chal); bm_w64(po, 0x1122LL); bm_w64(po, 0x3344LL);
        bm_w32(po, 1); bm_w32(po, 1); bm_w32(po, 8); bm_w64(po, 12345LL);
        bm_wba_raw(po, mac, sizeof(mac));
    } else if (b == &g_bm.xm) {
        bm_w32(po, 0); bm_w32(po, 0);
    } else if (b->tag == 2) {
        if (code == OS4_FP_SESS_TX_CLOSE) {
            g_bm.close_tx.fetch_add(1, std::memory_order_acq_rel);
            if (g_bm.block_close.load(std::memory_order_acquire)) {
                std::unique_lock<std::mutex> lk(g_bm.mu);
                g_bm.close_blocked_now.fetch_add(1, std::memory_order_acq_rel);
                g_bm.cv.notify_all();
                g_bm.cv.wait(lk, []() { return !g_bm.block_close.load(std::memory_order_acquire); });
                g_bm.close_blocked_now.fetch_sub(1, std::memory_order_acq_rel);
            }
            bm_chk_alive(b);
            bm_w32(po, 0);
        } else if (code == OS4_FP_SESS_TX_GEN_CHALLENGE) {
            g_bm.gen_chal_tx.fetch_add(1, std::memory_order_acq_rel);
            uint64_t ch = g_bm.next_chal.load(std::memory_order_acquire);
            AIBinder *cb = nullptr;
            int32_t (*fn)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
            {
                std::lock_guard<std::mutex> lk(g_bm.mu);
                cb = g_bm.cb_b; fn = g_bm.cb_tx;
                if (cb) bm_inc(cb);
            }
            if (cb && fn) {
                AParcel cin{}, cout{};
                bm_w64(&cin, static_cast<int64_t>(ch));
                (void)fn(cb, OS4_FP_CB_TX_CHALLENGE_GEN, &cin, &cout);
            }
            if (cb) bm_dec(cb);
            bm_w32(po, 0);
        } else if (code == OS4_FP_SESS_TX_REV_CHALLENGE) {
            g_bm.rev_tx.fetch_add(1, std::memory_order_acq_rel);
            int64_t ch = 0;
            if (in && *in) {
                (*in)->pos = 0;
                (void)bm_r64(*in, &ch);
            }
            if (g_bm.echo_rev_cb.load(std::memory_order_acquire)) {
                AIBinder *cb = nullptr;
                int32_t (*fn)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
                {
                    std::lock_guard<std::mutex> lk(g_bm.mu);
                    cb = g_bm.cb_b; fn = g_bm.cb_tx;
                    if (cb) bm_inc(cb);
                }
                if (cb && fn) {
                    AParcel cin{}, cout{};
                    bm_w64(&cin, ch);
                    (void)fn(cb, OS4_FP_CB_TX_CHALLENGE_REV, &cin, &cout);
                }
                if (cb) bm_dec(cb);
            }
            bm_w32(po, 0);
        } else if (code == OS4_FP_SESS_TX_ENROLL || code == OS4_FP_SESS_TX_AUTHENTICATE) {
            if (code == OS4_FP_SESS_TX_ENROLL) g_bm.enroll_tx.fetch_add(1, std::memory_order_acq_rel);
            else g_bm.auth_tx.fetch_add(1, std::memory_order_acq_rel);
            auto *tk = new AIBinder(5, 1);
            g_bm.tok_live.fetch_add(1, std::memory_order_acq_rel);
            bm_w32(po, 0);
            bm_wptr(po, tk);
        } else {
            if (code == OS4_FP_SESS_TX_POINTER_DOWN) g_bm.pdown_tx.fetch_add(1, std::memory_order_acq_rel);
            else if (code == OS4_FP_SESS_TX_POINTER_UP) g_bm.pup_tx.fetch_add(1, std::memory_order_acq_rel);
            bm_w32(po, 0);
        }
    } else {
        bm_w32(po, 0);
    }
    if (in && *in) { delete *in; *in = nullptr; }
    if (out) *out = po; else delete po;
    return 0;
}
} /* extern "C" */

static void install_binder_mock()
{
    g_bm.reset();
    static const struct dijun_binder_ndk_test_ops kOps = {
        bm_chk, bm_pool, bm_def, bm_assoc, bm_vintf, bm_new, bm_dec,
        bm_prep, bm_tx, bm_del, bm_rst, bm_wst, bm_sok, bm_sisok,
        bm_sgs, bm_sge, bm_sgv, bm_sdel, bm_wi32, bm_wi64, bm_wf,
        bm_wb, bm_wba, bm_wptr_cb, bm_ri32, bm_ri64, bm_rb, bm_rba,
        bm_rptr, bm_gp, bm_sp, bm_alive,
    };
    dijun_goodix_hal_set_test_binder_ndk(&kOps, static_cast<int32_t>(getpid()));
    dijun_goodix_hal_set_test_binder_inc_strong(bm_inc);
}

static void uninstall_binder_mock()
{
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
    dijun_goodix_hal_set_test_binder_inc_strong(nullptr);
}

static void emit_bm_enroll_progress(int32_t eid, int32_t rem)
{
    AIBinder *cb = nullptr;
    int32_t (*fn)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_bm.mu);
        cb = g_bm.cb_b; fn = g_bm.cb_tx;
        if (cb) bm_inc(cb);
    }
    if (cb && fn) {
        AParcel cin{}, cout{};
        bm_w32(&cin, eid);
        bm_w32(&cin, rem);
        (void)fn(cb, OS4_FP_CB_TX_ENROLL_PROGRESS, &cin, &cout);
    }
    if (cb) bm_dec(cb);
}

/* ==================== Shared Mock HAL for Bridge Tests ==================== */
struct MockHalR7 {
    std::mutex mu;
    std::condition_variable cv;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> auth_calls{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<int> reset_calls{0};
    std::atomic<int> remove_calls{0};
    std::atomic<int> concurrent_remove_in_reset{0};
    std::atomic<int> emit_1021_from_auth_n{0};
    std::atomic<bool> block_reset{false};
    bool in_reset = false;
    bool release_reset = false;
    std::vector<uint32_t> removed_fids;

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
};

static int m7_open(void *d, dijun_goodix_hal_evt_cb cb, void *c) {
    auto *m = static_cast<MockHalR7 *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb; m->cb_ctx = c;
    return 0;
}
static void m7_close(void *d) {
    auto *m = static_cast<MockHalR7 *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = nullptr; m->cb_ctx = nullptr;
}
static int m7_enroll(void *, const uint8_t[69], uint32_t, uint32_t) { return 0; }
static int m7_auth(void *d, uint64_t, uint32_t) {
    auto *m = static_cast<MockHalR7 *>(d);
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
static int m7_cancel(void *d) {
    static_cast<MockHalR7 *>(d)->cancel_calls.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}
static int m7_remove(void *d, const uint32_t *fids, uint32_t cnt) {
    auto *m = static_cast<MockHalR7 *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    if (m->in_reset) m->concurrent_remove_in_reset.fetch_add(1, std::memory_order_acq_rel);
    m->remove_calls.fetch_add(1, std::memory_order_acq_rel);
    for (uint32_t i = 0; i < cnt; ++i) m->removed_fids.push_back(fids[i]);
    m->cv.notify_all();
    return 0;
}
static int m7_enum(void *) { return 0; }
static int m7_pdown(void *, int32_t, int32_t, uint32_t, uint32_t) { return 0; }
static int m7_pup(void *) { return 0; }
static bool m7_alive(void *) { return true; }
static uint64_t m7_gchal(void *) { return 0x9988776655443322ULL; }
static int m7_rchal(void *, uint64_t) { return 0; }
static int m7_mint(void *, uint64_t chal, uint8_t out[69]) { make_hat_r7(chal, 0x33u, out); return 0; }
static int m7_reset(void *d) {
    auto *m = static_cast<MockHalR7 *>(d);
    m->reset_calls.fetch_add(1, std::memory_order_acq_rel);
    if (m->block_reset.load(std::memory_order_acquire)) {
        std::unique_lock<std::mutex> lk(m->mu);
        m->in_reset = true;
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return m->release_reset; });
        m->in_reset = false;
    }
    return 0;
}
static struct dijun_goodix_hal_test_ops make_ops_r7(MockHalR7 *m) {
    struct dijun_goodix_hal_test_ops o {};
    o.driver_ctx = m;
    o.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    o.simulated_mfp_pid = static_cast<int32_t>(getpid());
    o.open_hal = m7_open; o.close_hal = m7_close; o.enroll = m7_enroll;
    o.authenticate = m7_auth; o.cancel = m7_cancel; o.remove = m7_remove;
    o.enumerate = m7_enum; o.pointer_down = m7_pdown; o.pointer_up = m7_pup;
    o.is_alive = m7_alive; o.generate_challenge = m7_gchal; o.revoke_challenge = m7_rchal;
    o.mint_gatekeeper_hat = m7_mint; o.reset_session = m7_reset;
    return o;
}

static bool enroll_one_r7(int cfd, MockHalR7 *m, uint64_t sched, uint32_t fid, uint64_t *out_tid)
{
    struct dijun_fp_enroll_req er {};
    er.schedule_id = sched;
    er.user_id = 100u;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) != 0)
        return false;
    struct dijun_sc_hdr rh {};
    if (dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1500) != 0 || rh.status != 0) return false;

    if (m) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = fid;
        ev.remaining = 0u;
        m->emit(ev);
    } else {
        sleep_ms_r7(30u); /* let deferred enroll execute */
        emit_bm_enroll_progress(static_cast<int32_t>(fid), 0);
    }

    struct dijun_fp_async_evt aev {};
    for (int i = 0; i < 8; ++i) {
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), 1500) != 0)
            return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT && aev.result_or_tip_code == 0) {
            *out_tid = aev.template_id;
            return true;
        }
    }
    return false;
}

static bool start_auth_r7(int cfd, uint32_t seq, uint64_t sched, uint64_t chal, uint64_t tid)
{
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sched;
    ar.challenge = chal;
    ar.template_count = 1u;
    ar.template_ids[0] = tid;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, seq, &ar, sizeof(ar)) != 0)
        return false;
    struct dijun_sc_hdr rh {};
    return dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1500) == 0 && rh.status == 0;
}

static bool send_touch_r7(int cfd, uint32_t seq, bool down)
{
    struct dijun_fp_touch_req tr {};
    tr.is_down = down ? 1u : 0u;
    tr.pos_x = 720; tr.pos_y = 2502;
    tr.minor_axis = 80; tr.major_axis = 80;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_TOUCH_EVENT, seq, &tr, sizeof(tr)) != 0)
        return false;
    struct dijun_sc_hdr rh {};
    struct dijun_fp_touch_resp rp {};
    return dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&rp), sizeof(rp), 1500) == 0 && rh.status == 0;
}

static bool wait_async_result_r7(int cfd, uint64_t sched, int timeout_ms, struct dijun_fp_async_evt *out_ev)
{
    uint64_t dl = mono_ms_r7() + static_cast<uint64_t>(timeout_ms);
    while (mono_ms_r7() < dl) {
        int rem = static_cast<int>(dl - mono_ms_r7());
        if (rem < 10) rem = 10;
        struct dijun_sc_hdr rh {};
        struct dijun_fp_async_evt aev {};
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), rem) != 0)
            return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT &&
            aev.schedule_id == sched) {
            if (out_ev) *out_ev = aev;
            return true;
        }
    }
    return false;
}

static int get_remain_attempts_r7(int cfd, uint32_t seq, uint64_t tid)
{
    struct dijun_fp_prop_req pr {};
    pr.template_count = 1u;
    pr.template_ids[0] = tid;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_GET_PROPERTY, seq, &pr, sizeof(pr)) != 0)
        return -1;
    struct dijun_sc_hdr rh {};
    struct dijun_fp_prop_resp rp {};
    if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&rp), sizeof(rp), 1500) != 0 || rh.status != 0)
        return -1;
    return rp.remain_attempts;
}

struct DiagCap { std::mutex mu; std::string all; };
static void diag_cap_cb(void *ctx, const char *msg)
{
    auto *d = static_cast<DiagCap *>(ctx);
    std::lock_guard<std::mutex> lk(d->mu);
    d->all += msg;
    d->all += "\n";
}

/* ==================== T1: Build Tag ==================== */
static void test_t1_build_tag()
{
    EXPECT_R7(std::strcmp(DIJUN_FP_BRIDGE_BUILD_TAG, "r8r8-fp-20261217") == 0,
              "T1: build tag is r8r8-fp-20261217");
}

/* ==================== T2: Post-enroll Revoke Skip + Force + Reset Disarm ==================== */
static void test_t2_revoke_skip_and_disarm(const std::string &base)
{
    std::string dir = base + "/t2";
    mkdir(dir.c_str(), 0755);
    unsetenv("DIJUN_FP_FORCE_POST_ENROLL_REVOKE");
    install_binder_mock();

    struct dijun_goodix_hal_cfg hc {};
    hc.store_dir = dir.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, nullptr, nullptr);
    CHECK_R7(h != nullptr && (dijun_goodix_hal_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u,
             "T2: open HAL via mock binder");
    DiagCap dc;
    dijun_goodix_hal_set_diag_cb(h, diag_cap_cb, &dc);

    uint8_t key[32]; std::memset(key, 0x5A, sizeof(key));

    /* 2a: enroll completes (rem=0) -> revoke_challenge skips OS4_FP_SESS_TX_REV_CHALLENGE */
    g_bm.next_chal.store(0x1111222233334444ULL);
    EXPECT_R7(dijun_goodix_hal_enroll(h, 100u, 1ULL, key) == 0, "T2a: enroll 1 ok");
    emit_bm_enroll_progress(42, 0);
    EXPECT_R7(dijun_goodix_hal_revoke_challenge(h) == 0, "T2a: revoke_challenge ok");
    EXPECT_R7(g_bm.rev_tx.load() == 0, "T2a: revoke TX skipped after rem=0");

    /* 2b: incomplete enroll (rem=3) -> revoke_challenge MUST send TX and match callback */
    g_bm.next_chal.store(0x2222333344445555ULL);
    EXPECT_R7(dijun_goodix_hal_enroll(h, 100u, 2ULL, key) == 0, "T2b: enroll 2 ok");
    emit_bm_enroll_progress(43, 3);
    EXPECT_R7(dijun_goodix_hal_revoke_challenge(h) == 0, "T2b: revoke_challenge ok");
    EXPECT_R7(g_bm.rev_tx.load() == 1, "T2b: revoke TX sent for incomplete enroll");

    /* 2c: DIJUN_FP_FORCE_POST_ENROLL_REVOKE=1 -> sends TX even after rem=0 (A/B switch) */
    setenv("DIJUN_FP_FORCE_POST_ENROLL_REVOKE", "1", 1);
    g_bm.next_chal.store(0x3333444455556666ULL);
    EXPECT_R7(dijun_goodix_hal_enroll(h, 100u, 3ULL, key) == 0, "T2c: enroll 3 ok");
    emit_bm_enroll_progress(44, 0);
    EXPECT_R7(dijun_goodix_hal_revoke_challenge(h) == 0, "T2c: revoke_challenge forced ok");
    EXPECT_R7(g_bm.rev_tx.load() == 2, "T2c: revoke TX sent when forced");
    unsetenv("DIJUN_FP_FORCE_POST_ENROLL_REVOKE");

    /* 2d: reset_session clears active_biometric_op before disarm_fod_idle */
    EXPECT_R7(dijun_goodix_hal_authenticate(h, 100u, 0xABCDULL) == 0, "T2d: auth ok");
    EXPECT_R7(dijun_goodix_hal_pointer_down(h, 720, 2502, 80u, 80u) == 0, "T2d: pointer_down ok");
    int pup_before = g_bm.pup_tx.load();
    EXPECT_R7(dijun_goodix_hal_reset_session(h) == 0, "T2d: reset_session ok");
    EXPECT_R7(g_bm.pup_tx.load() > pup_before, "T2d: onPointerUp dispatched during reset disarm");

    dijun_goodix_hal_set_diag_cb(h, nullptr, nullptr);
    dijun_goodix_hal_close(h);
    uninstall_binder_mock();

    std::string log;
    { std::lock_guard<std::mutex> lk(dc.mu); log = dc.all; }
    EXPECT_R7(log.find("revoke_challenge_tx_done rc=0 had_chal=1 skipped=post_enroll_completed elapsed_ms=0") != std::string::npos,
              "T2a: diag logged skipped=post_enroll_completed");
    EXPECT_R7(log.find("revoke_challenge_cb_done matched=1 nonzero=1") != std::string::npos,
              "T2b: diag logged matched=1 on revoke callback");
    EXPECT_R7(log.find("fod_disarm_idle_done rc=0 release_press=1 was_armed=0 was_down=1 active_op=0") != std::string::npos,
              "T2d: diag logged active_op=0 was_down=1");
    EXPECT_R7(g_bm.sess_live.load() == 0 && g_bm.tok_live.load() == 0 && g_bm.cb_live.load() == 0,
              "T2: zero leaked AIBinders");
    EXPECT_R7(g_bm.ref_err.load() == 0 && g_bm.magic_err.load() == 0, "T2: zero ref/UAF errors");
}

/* ==================== T3: Mid-Press Watchdog Guard ==================== */
static void test_t3_mid_press_watchdog_guard(const std::string &base)
{
    /* 3a: code=1022 defers explicit watchdog; code=1023 wakes immediately and auth recovers */
    {
        std::string dir = base + "/t3a";
        mkdir(dir.c_str(), 0755);
        std::string sdir = dir + "/st"; mkdir(sdir.c_str(), 0755);
        std::string dlog = sdir + "/fp_sidecar_diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

        MockHalR7 m;
        m.emit_1021_from_auth_n.store(2);
        auto ops = make_ops_r7(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 20u; cfg.post_enroll_max_wait_ms = 80u;
        cfg.auth_workmode_watchdog_ms = 120u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R7(br != nullptr && dijun_fp_bridge_start(br) == 0, "T3a: start");
        sleep_ms_r7(20u);
        int cfd = connect_seq_r7(dir + "/fp.v1");
        CHECK_R7(cfd >= 0, "T3a: connect");

        uint64_t tid = 0;
        CHECK_R7(enroll_one_r7(cfd, &m, 10ULL, 0x7001u, &tid), "T3a: enroll");
        sleep_ms_r7(60u);

        CHECK_R7(start_auth_r7(cfd, 2u, 11ULL, 0xC1ULL, tid), "T3a: auth start");
        sleep_ms_r7(70u);
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED; ev.code = 1022;
        m.emit(ev);
        sleep_ms_r7(70u); /* 140ms > 120ms limit, press_dur=70ms < 120ms grace */
        EXPECT_R7(m.cancel_calls.load() == 0, "T3a: watchdog deferred while code=1022 active");

        ev.code = 1023;
        m.emit(ev); /* lift -> immediate wakeup */
        uint64_t dl = mono_ms_r7() + 300u;
        while (mono_ms_r7() < dl && m.auth_calls.load() < 2) sleep_ms_r7(10u);
        EXPECT_R7(m.cancel_calls.load() == 1 && m.auth_calls.load() == 2, "T3a: fired after code=1023 lift");

        struct dijun_goodix_hal_evt ok {};
        ok.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED; ok.hw_fid = 0x7001u; ok.has_hat = true;
        make_hat_r7(0xC1ULL, 0x11u, ok.raw_hat);
        m.emit(ok);
        struct dijun_fp_async_evt res {};
        EXPECT_R7(wait_async_result_r7(cfd, 11ULL, 500, &res) && res.result_or_tip_code == 0,
                  "T3a: auth succeeded after stage-1 reauth");
        close(cfd);
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
        std::string txt = read_text_r7(dlog);
        EXPECT_R7(txt.find("auth_workmode_watchdog_deferred") != std::string::npos &&
                  txt.find("src=code1022") != std::string::npos, "T3a: deferred log src=code1022");
    }

    /* 3b: repeated code=1022 spam cannot starve recovery past limit + max_ext */
    {
        std::string dir = base + "/t3b";
        mkdir(dir.c_str(), 0755);
        std::string sdir = dir + "/st"; mkdir(sdir.c_str(), 0755);
        std::string dlog = sdir + "/fp_sidecar_diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

        MockHalR7 m;
        auto ops = make_ops_r7(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 20u; cfg.post_enroll_max_wait_ms = 60u;
        cfg.auth_workmode_watchdog_ms = 80u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R7(br != nullptr && dijun_fp_bridge_start(br) == 0, "T3b: start");
        sleep_ms_r7(20u);
        int cfd = connect_seq_r7(dir + "/fp.v1");
        CHECK_R7(cfd >= 0, "T3b: connect");
        uint64_t tid = 0;
        CHECK_R7(enroll_one_r7(cfd, &m, 20ULL, 0x7002u, &tid), "T3b: enroll");
        sleep_ms_r7(50u);
        CHECK_R7(start_auth_r7(cfd, 2u, 21ULL, 0xC2ULL, tid), "T3b: auth start");

        uint64_t t0 = mono_ms_r7();
        while (mono_ms_r7() - t0 < 450u && m.cancel_calls.load() == 0) {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_ACQUIRED; ev.code = 1022;
            m.emit(ev);
            sleep_ms_r7(25u);
        }
        EXPECT_R7(m.cancel_calls.load() >= 1, "T3b: hard upper bound prevented code=1022 starvation");
        close(cfd);
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
    }

    /* 3c: default wd_ms=0 (1000ms first post-enroll auth) guards finger_down without 1022 */
    {
        std::string dir = base + "/t3c";
        mkdir(dir.c_str(), 0755);
        std::string sdir = dir + "/st"; mkdir(sdir.c_str(), 0755);
        std::string dlog = sdir + "/fp_sidecar_diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

        MockHalR7 m;
        auto ops = make_ops_r7(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 20u; cfg.post_enroll_max_wait_ms = 60u;
        cfg.auth_workmode_watchdog_ms = 0u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R7(br != nullptr && dijun_fp_bridge_start(br) == 0, "T3c: start");
        sleep_ms_r7(20u);
        int cfd = connect_seq_r7(dir + "/fp.v1");
        CHECK_R7(cfd >= 0, "T3c: connect");
        uint64_t tid = 0;
        CHECK_R7(enroll_one_r7(cfd, &m, 30ULL, 0x7003u, &tid), "T3c: enroll");
        sleep_ms_r7(50u);

        CHECK_R7(start_auth_r7(cfd, 3u, 32ULL, 0xC4ULL, tid), "T3c: default-wd auth");
        sleep_ms_r7(800u);
        CHECK_R7(send_touch_r7(cfd, 4u, true), "T3c: finger_down");
        sleep_ms_r7(300u); /* elapsed=1100ms > 1000ms first-auth limit, press_dur=300ms < 500ms */
        EXPECT_R7(m.cancel_calls.load() == 0, "T3c: default wd deferred while finger_down");
        CHECK_R7(send_touch_r7(cfd, 5u, false), "T3c: finger_up");
        uint64_t dl = mono_ms_r7() + 300u;
        while (mono_ms_r7() < dl && m.cancel_calls.load() == 0) sleep_ms_r7(10u);
        EXPECT_R7(m.cancel_calls.load() >= 1, "T3c: default wd fired after finger_up");
        close(cfd);
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
        std::string txt = read_text_r7(dlog);
        EXPECT_R7(txt.find("src=finger_down") != std::string::npos, "T3c: deferred log src=finger_down");
    }
    unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

/* ==================== T4: Timed Binder Timeout & Recovery ==================== */
static void test_t4_timed_binder_timeouts(const std::string &base)
{
    setenv("DIJUN_FP_CREATE_SESSION_TIMEOUT_MS", "100", 1);
    setenv("DIJUN_FP_CLOSE_SESSION_TIMEOUT_MS", "100", 1);

    /* 4a: reset_session createSession hang -> -ETIMEDOUT, non-blocking close, late unwind */
    {
        std::string dir = base + "/t4a"; mkdir(dir.c_str(), 0755);
        install_binder_mock();
        struct dijun_goodix_hal_cfg hc {}; hc.store_dir = dir.c_str();
        struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, nullptr, nullptr);
        CHECK_R7(h != nullptr && dijun_goodix_hal_is_alive(h), "T4a: open ok");
        DiagCap dc;
        dijun_goodix_hal_set_diag_cb(h, diag_cap_cb, &dc);

        g_bm.block_cs.store(true, std::memory_order_release);
        uint64_t t0 = mono_ms_r7();
        int rrc = dijun_goodix_hal_reset_session(h);
        uint64_t dt = mono_ms_r7() - t0;
        EXPECT_R7(rrc == -ETIMEDOUT, "T4a: reset_session returned -ETIMEDOUT");
        EXPECT_R7(dt < 800u, "T4a: reset_session bounded latency");
        EXPECT_R7(!dijun_goodix_hal_is_alive(h), "T4a: is_alive false after wedge");
        EXPECT_R7(dijun_goodix_hal_ready_mask(h) == 0u, "T4a: ready_mask cleared");
        EXPECT_R7(dijun_goodix_hal_test_wedged_workers() == 1u, "T4a: 1 wedged worker tracked");

        /* Close while worker is STILL blocked */
        uint64_t ct0 = mono_ms_r7();
        dijun_goodix_hal_close(h);
        EXPECT_R7(mono_ms_r7() - ct0 < 500u, "T4a: close did not hang while worker wedged");

        g_bm.unblock_all();
        EXPECT_R7(wait_wedged_zero(1500u), "T4a: late worker drained");
        EXPECT_R7(g_bm.sess_live.load() == 0 && g_bm.cb_live.load() == 0 && g_bm.tok_live.load() == 0,
                  "T4a: zero leaked binders after late createSession unwind");
        EXPECT_R7(g_bm.ref_err.load() == 0 && g_bm.magic_err.load() == 0, "T4a: zero ref/UAF errors");
        std::string log;
        { std::lock_guard<std::mutex> lk(dc.mu); log = dc.all; }
        EXPECT_R7(log.find("stage=create_session phase=done ok=0") != std::string::npos &&
                  log.find("timed_out=1") != std::string::npos, "T4a: timed_out=1 logged");
        uninstall_binder_mock();
    }

    /* 4b: try_open_mfp_aidl createSession timeout + reset_session isession_close timeout */
    {
        std::string dir = base + "/t4b"; mkdir(dir.c_str(), 0755);
        install_binder_mock();
        g_bm.block_cs.store(true, std::memory_order_release);
        struct dijun_goodix_hal_cfg hc {}; hc.store_dir = dir.c_str();
        uint64_t t0 = mono_ms_r7();
        struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, nullptr, nullptr);
        EXPECT_R7(mono_ms_r7() - t0 < 800u, "T4b: open bounded on createSession hang");
        CHECK_R7(h != nullptr, "T4b: handle returned");
        EXPECT_R7(dijun_goodix_hal_ready_mask(h) == 0u, "T4b: open failed closed");
        const char *pd = dijun_goodix_hal_probe_diag(h);
        EXPECT_R7(pd != nullptr && std::strstr(pd, "engine1_create_session_timeout") != nullptr,
                  "T4b: probe_diag reports engine1_create_session_timeout");
        dijun_goodix_hal_close(h);
        g_bm.unblock_all();
        EXPECT_R7(wait_wedged_zero(1500u), "T4b: open worker drained");
        EXPECT_R7(g_bm.sess_live.load() == 0 && g_bm.cb_live.load() == 0, "T4b: zero leaks after open timeout");
        uninstall_binder_mock();

        /* getSensorProps timeout */
        install_binder_mock();
        g_bm.block_get_props.store(true, std::memory_order_release);
        struct dijun_goodix_hal *hg = dijun_goodix_hal_open(&hc, nullptr, nullptr);
        CHECK_R7(hg != nullptr, "T4b-gp: handle returned");
        const char *gpd = dijun_goodix_hal_probe_diag(hg);
        EXPECT_R7(gpd != nullptr && std::strstr(gpd, "engine1_get_props_timeout") != nullptr,
                  "T4b-gp: probe_diag reports engine1_get_props_timeout");
        dijun_goodix_hal_close(hg);
        g_bm.unblock_all();
        EXPECT_R7(wait_wedged_zero(1500u), "T4b-gp: getProps worker drained");
        uninstall_binder_mock();

        /* isession_close timeout during reset_session */
        install_binder_mock();
        struct dijun_goodix_hal *h2 = dijun_goodix_hal_open(&hc, nullptr, nullptr);
        CHECK_R7(h2 != nullptr && dijun_goodix_hal_is_alive(h2), "T4b-c: open ok");
        DiagCap dc;
        dijun_goodix_hal_set_diag_cb(h2, diag_cap_cb, &dc);
        g_bm.block_close.store(true, std::memory_order_release);
        int crc = dijun_goodix_hal_reset_session(h2);
        EXPECT_R7(crc == -ETIMEDOUT, "T4b-c: close hang returns -ETIMEDOUT");
        EXPECT_R7(!dijun_goodix_hal_is_alive(h2), "T4b-c: is_alive false");
        dijun_goodix_hal_close(h2);
        g_bm.unblock_all();
        EXPECT_R7(wait_wedged_zero(1500u), "T4b-c: close worker drained");
        EXPECT_R7(g_bm.sess_live.load() == 0 && g_bm.cb_live.load() == 0 &&
                  g_bm.ref_err.load() == 0 && g_bm.magic_err.load() == 0,
                  "T4b-c: zero leaks/UAF after close timeout");
        std::string log;
        { std::lock_guard<std::mutex> lk(dc.mu); log = dc.all; }
        EXPECT_R7(log.find("stage=isession_close phase=done") != std::string::npos &&
                  log.find("timed_out=1") != std::string::npos &&
                  log.find("reason=close_timed_out") != std::string::npos,
                  "T4b-c: close_timed_out abort logged");
        uninstall_binder_mock();
    }

    /* 4c: Full bridge E2E with mock binder NDK -> stage-2 createSession timeout preserves
     *     remain_attempts, logs wd_reset_session_timeout, stop/destroy never hang, reprobe recovers */
    {
        std::string dir = base + "/t4c"; mkdir(dir.c_str(), 0755);
        std::string sdir = dir + "/st"; mkdir(sdir.c_str(), 0755);
        std::string dlog = sdir + "/fp_sidecar_diag.log";
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);
        unsetenv("DIJUN_FP_FORCE_POST_ENROLL_REVOKE");
        install_binder_mock();

        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.goodix_store_dir = sdir.c_str();
        cfg.allow_self_uid = true;
        cfg.post_enroll_settle_ms = 20u; cfg.post_enroll_max_wait_ms = 80u;
        cfg.auth_workmode_watchdog_ms = 60u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R7(br != nullptr && dijun_fp_bridge_start(br) == 0, "T4c: start bridge (binder mock)");
        sleep_ms_r7(30u);
        int cfd = connect_seq_r7(dir + "/fp.v1");
        CHECK_R7(cfd >= 0, "T4c: connect");

        uint64_t tid = 0;
        CHECK_R7(enroll_one_r7(cfd, nullptr, 40ULL, 0x7040u, &tid) && tid != 0, "T4c: enroll via binder mock");
        sleep_ms_r7(80u); /* flush post_enroll_cleanup */
        EXPECT_R7(g_bm.rev_tx.load() == 0, "T4c: bridge post-enroll skipped revokeChallenge TX");

        int rem_before = get_remain_attempts_r7(cfd, 2u, tid);
        EXPECT_R7(rem_before == 5, "T4c: initial remain_attempts == 5");

        g_bm.block_cs.store(true, std::memory_order_release);
        CHECK_R7(start_auth_r7(cfd, 3u, 41ULL, 0xC41ULL, tid), "T4c: start auth (no 1021)");
        struct dijun_fp_async_evt res {};
        EXPECT_R7(wait_async_result_r7(cfd, 41ULL, 2500, &res) && res.result_or_tip_code != 0,
                  "T4c: auth emitted bounded async reject on stage-2 timeout");
        int rem_after = get_remain_attempts_r7(cfd, 4u, tid);
        EXPECT_R7(rem_after == rem_before, "T4c: remain_attempts NOT decremented on reset timeout");

        close(cfd);
        uint64_t st0 = mono_ms_r7();
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
        EXPECT_R7(mono_ms_r7() - st0 < 1500u, "T4c: bridge stop/destroy bounded while worker wedged");

        g_bm.unblock_all();
        EXPECT_R7(wait_wedged_zero(1500u), "T4c: bridge wedged worker drained");
        EXPECT_R7(g_bm.sess_live.load() == 0 && g_bm.cb_live.load() == 0 && g_bm.tok_live.load() == 0,
                  "T4c: zero leaked binders after bridge destroy");
        EXPECT_R7(g_bm.ref_err.load() == 0 && g_bm.magic_err.load() == 0, "T4c: zero ref/UAF errors");

        std::string txt = read_text_r7(dlog);
        EXPECT_R7(txt.find("wd_reset_session_timeout") != std::string::npos,
                  "T4c: diag logged wd_reset_session_timeout");
        EXPECT_R7(txt.find("skipped=post_enroll_completed") != std::string::npos,
                  "T4c: diag logged skipped=post_enroll_completed");

        /* 4d: fresh open recovers once mfp-daemon unblocks */
        struct dijun_goodix_hal_cfg hc {}; hc.store_dir = sdir.c_str();
        struct dijun_goodix_hal *hr = dijun_goodix_hal_open(&hc, nullptr, nullptr);
        EXPECT_R7(hr != nullptr && dijun_goodix_hal_is_alive(hr), "T4d: fresh reprobe recovered");
        dijun_goodix_hal_close(hr);
        uninstall_binder_mock();
    }

    unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    unsetenv("DIJUN_FP_CREATE_SESSION_TIMEOUT_MS");
    unsetenv("DIJUN_FP_CLOSE_SESSION_TIMEOUT_MS");
}

/* ==================== T5: 69B HAT Fail-Closed & Deferred Delete ==================== */
static void test_t5_hat_fail_closed_and_delete(const std::string &base)
{
    std::string dir = base + "/t5"; mkdir(dir.c_str(), 0755);
    std::string sdir = dir + "/st"; mkdir(sdir.c_str(), 0755);
    std::string dlog = sdir + "/fp_sidecar_diag.log";
    setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

    MockHalR7 m;
    m.emit_1021_from_auth_n.store(1);
    auto ops = make_ops_r7(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 20u; cfg.post_enroll_max_wait_ms = 60u;
    cfg.auth_workmode_watchdog_ms = 60u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R7(br != nullptr && dijun_fp_bridge_start(br) == 0, "T5: start");
    sleep_ms_r7(20u);
    int cfd = connect_seq_r7(dir + "/fp.v1");
    CHECK_R7(cfd >= 0, "T5: connect");

    uint64_t tid = 0;
    CHECK_R7(enroll_one_r7(cfd, &m, 50ULL, 0x7050u, &tid), "T5: enroll");
    sleep_ms_r7(50u);

    auto expect_hat_reject = [&](uint64_t sched, uint32_t seq, uint64_t chal,
                                 bool has_hat, const uint8_t *raw_hat, const char *label) {
        CHECK_R7(start_auth_r7(cfd, seq, sched, chal, tid), label);
        sleep_ms_r7(20u);
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ev.hw_fid = 0x7050u;
        ev.has_hat = has_hat;
        if (raw_hat) std::memcpy(ev.raw_hat, raw_hat, 69u);
        m.emit(ev);
        struct dijun_fp_async_evt res {};
        EXPECT_R7(wait_async_result_r7(cfd, sched, 800, &res) && res.result_or_tip_code != 0, label);
    };

    uint8_t h_zero[69] {}; make_hat_r7(0xE1ULL, 1u, h_zero); std::memset(h_zero + 37u, 0, 32u);
    uint8_t h_djff[69] {}; make_hat_r7(0xE2ULL, 2u, h_djff); std::memcpy(h_djff + 37u, "DJFFW4", 6u);
    uint8_t h_chal[69] {}; make_hat_r7(0xDEADULL, 3u, h_chal);

    expect_hat_reject(51ULL, 2u, 0xE0ULL, false, nullptr, "T5: reject missing HAT");
    expect_hat_reject(52ULL, 3u, 0xE1ULL, true, h_zero, "T5: reject all-zero MAC");
    expect_hat_reject(53ULL, 4u, 0xE2ULL, true, h_djff, "T5: reject DJFFW4 fail tag");
    expect_hat_reject(54ULL, 5u, 0xE3ULL, true, h_chal, "T5: reject challenge mismatch");

    /* Valid 69B HAT resets attempts */
    CHECK_R7(start_auth_r7(cfd, 6u, 55ULL, 0xE4ULL, tid), "T5: valid auth start");
    sleep_ms_r7(20u);
    struct dijun_goodix_hal_evt ok {};
    ok.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED; ok.hw_fid = 0x7050u; ok.has_hat = true;
    make_hat_r7(0xE4ULL, 4u, ok.raw_hat);
    m.emit(ok);
    struct dijun_fp_async_evt ares {};
    EXPECT_R7(wait_async_result_r7(cfd, 55ULL, 800, &ares) && ares.result_or_tip_code == 0,
              "T5: valid HAT accepted");

    /* Delete during wd_recovering (stage-2 blocked reset) */
    m.emit_1021_from_auth_n.store(0);
    m.block_reset.store(true, std::memory_order_release);
    CHECK_R7(start_auth_r7(cfd, 7u, 56ULL, 0xE5ULL, tid), "T5: trigger wd recovery");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool entered = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() { return m.in_reset; });
        CHECK_R7(entered, "T5: entered stage-2 reset_session");
    }

    struct dijun_fp_delete_req dr {};
    dr.template_count = 1u;
    dr.template_ids[0] = tid;
    uint64_t dt0 = mono_ms_r7();
    EXPECT_R7(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_DELETE, 8u, &dr, sizeof(dr)) == 0,
              "T5: send DELETE during wd_recovering");
    struct dijun_sc_hdr rh {};
    EXPECT_R7(dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 500) == 0 && rh.status == 0,
              "T5: DELETE returned status=0 immediately");
    EXPECT_R7(mono_ms_r7() - dt0 < 250u, "T5: DELETE non-blocking during recovery");
    EXPECT_R7(m.remove_calls.load() == 0, "T5: HAL remove deferred while reset active");

    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.release_reset = true;
    }
    m.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool drained = m.cv.wait_for(lk, std::chrono::milliseconds(1500),
                                     [&]() { return m.remove_calls.load() >= 1; });
        EXPECT_R7(drained, "T5: deferred HAL remove drained after recovery");
        EXPECT_R7(!m.removed_fids.empty() && m.removed_fids[0] == 0x7050u,
                  "T5: deferred HAL remove carried exact hw_fid");
    }
    EXPECT_R7(m.concurrent_remove_in_reset.load() == 0, "T5: zero concurrent remove during reset");

    close(cfd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    std::string txt = read_text_r7(dlog);
    EXPECT_R7(txt.find("op=0x0306") != std::string::npos, "T5: rpc_audit recorded op=0x0306");
    unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

/* ==================== T6: Concurrent Bounded-Timeout TSan Stress ==================== */
static void *t6_worker(void *raw)
{
    const char *dir = static_cast<const char *>(raw);
    for (int i = 0; i < 6; ++i) {
        g_bm.cs_delay_ms.store((i % 2 == 0) ? 0u : 70u, std::memory_order_release);
        struct dijun_goodix_hal_cfg hc {};
        hc.store_dir = dir;
        struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, nullptr, nullptr);
        if (h) {
            if (dijun_goodix_hal_ready_mask(h) != 0u) {
                (void)dijun_goodix_hal_reset_session(h);
            }
            dijun_goodix_hal_close(h);
        }
    }
    return nullptr;
}

static void test_t6_concurrent_timeout_stress(const std::string &base)
{
    std::string dir = base + "/t6"; mkdir(dir.c_str(), 0755);
    setenv("DIJUN_FP_CREATE_SESSION_TIMEOUT_MS", "35", 1);
    setenv("DIJUN_FP_CLOSE_SESSION_TIMEOUT_MS", "35", 1);
    install_binder_mock();

    pthread_t th[2];
    for (int i = 0; i < 2; ++i) {
        CHECK_R7(pthread_create(&th[i], nullptr, t6_worker, const_cast<char *>(dir.c_str())) == 0,
                 "T6: spawn worker");
    }
    for (int i = 0; i < 2; ++i) (void)pthread_join(th[i], nullptr);
    EXPECT_R7(wait_wedged_zero(2000u), "T6: all delayed workers drained");
    EXPECT_R7(g_bm.sess_live.load() == 0 && g_bm.cb_live.load() == 0 && g_bm.tok_live.load() == 0,
              "T6: zero leaked AIBinders under concurrency");
    EXPECT_R7(g_bm.ref_err.load() == 0 && g_bm.magic_err.load() == 0,
              "T6: zero refcount/UAF errors under concurrency");
    uninstall_binder_mock();
    unsetenv("DIJUN_FP_CREATE_SESSION_TIMEOUT_MS");
    unsetenv("DIJUN_FP_CLOSE_SESSION_TIMEOUT_MS");
}

/* ==================== T7: R8-r8 H6-1 HAT Reject Diagnostics & Zero Leak ==================== */
static void test_t7_h6_1_hat_diag(const std::string &base)
{
    std::string dir = base + "/t7_hat";
    mkdir(dir.c_str(), 0755);
    install_binder_mock();

    struct EvCap {
        std::mutex mu;
        std::vector<int> types;
        std::vector<bool> has_hat;
    } ec;
    auto ev_cb = [](void *ctx, const struct dijun_goodix_hal_evt *ev) {
        auto *e = static_cast<EvCap *>(ctx);
        std::lock_guard<std::mutex> lk(e->mu);
        e->types.push_back(static_cast<int>(ev->type));
        e->has_hat.push_back(ev->has_hat);
    };

    struct dijun_goodix_hal_cfg hc {};
    hc.store_dir = dir.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, ev_cb, &ec);
    CHECK_R7(h != nullptr && dijun_goodix_hal_is_alive(h), "T7: open HAL via mock binder");
    DiagCap dc;
    dijun_goodix_hal_set_diag_cb(h, diag_cap_cb, &dc);

    AIBinder *cb = nullptr;
    int32_t (*fn)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_bm.mu);
        cb = g_bm.cb_b; fn = g_bm.cb_tx;
        if (cb) bm_inc(cb);
    }
    CHECK_R7(cb != nullptr && fn != nullptr, "T7: callback binder captured");

    auto send_auth = [&](const AParcel &in) {
        AParcel out{};
        (void)fn(cb, OS4_FP_CB_TX_AUTH_SUCCEEDED, &in, &out);
    };
    auto take_log = [&]() {
        std::lock_guard<std::mutex> lk(dc.mu);
        std::string s = dc.all;
        dc.all.clear();
        return s;
    };

    /* 1. Truncated header */
    { AParcel p{}; bm_w32(&p, 0x1357); send_auth(p); }
    EXPECT_R7(take_log().find("reason=parcel_hdr") != std::string::npos, "T7: parcel_hdr diag");

    /* 2. has_hat == 0 */
    { AParcel p{}; bm_w32(&p, 0x1357); bm_w32(&p, 0); send_auth(p); }
    EXPECT_R7(take_log().find("reason=no_hat") != std::string::npos, "T7: no_hat diag");

    /* 3. Truncated body */
    { AParcel p{}; bm_w32(&p, 0x1357); bm_w32(&p, 1); bm_w32(&p, 64); send_auth(p); }
    EXPECT_R7(take_log().find("reason=parcel_body") != std::string::npos, "T7: parcel_body diag");

    auto fill_hat_body = [&](AParcel &p, int32_t eid, int64_t chal, const uint8_t *mac, int32_t mac_len) {
        bm_w32(&p, eid);
        bm_w32(&p, 1);
        bm_w32(&p, 80);
        bm_w64(&p, chal);
        bm_w64(&p, static_cast<int64_t>(0x5EC1000011223344ULL));
        bm_w64(&p, static_cast<int64_t>(0x5EC2000055667788ULL));
        bm_w32(&p, 2);
        bm_w32(&p, 1);
        bm_w32(&p, 12);
        bm_w64(&p, 123456789);
        if (mac_len >= -1) bm_wba_raw(&p, mac, mac_len);
    };
    uint8_t good_mac[32];
    for (size_t i = 0; i < 32u; ++i) good_mac[i] = static_cast<uint8_t>(0xA0u + i);
    uint8_t zero_mac[32];
    std::memset(zero_mac, 0, sizeof(zero_mac));

    /* 4. Missing MAC array */
    { AParcel p{}; fill_hat_body(p, 0x1357, 0x778899AABBCCDDEEULL, nullptr, -2); send_auth(p); }
    EXPECT_R7(take_log().find("reason=parcel_mac") != std::string::npos, "T7: parcel_mac diag");

    /* 5. eid == 0 */
    { AParcel p{}; fill_hat_body(p, 0, 0x778899AABBCCDDEEULL, good_mac, 32); send_auth(p); }
    EXPECT_R7(take_log().find("reason=eid_zero") != std::string::npos, "T7: eid_zero diag");

    /* 6. mac_len != 32 */
    { AParcel p{}; fill_hat_body(p, 0x1357, 0x778899AABBCCDDEEULL, good_mac, 16); send_auth(p); }
    EXPECT_R7(take_log().find("reason=mac_len") != std::string::npos, "T7: mac_len diag");

    /* 7. All-zero MAC */
    { AParcel p{}; fill_hat_body(p, 0x1357, 0x778899AABBCCDDEEULL, zero_mac, 32); send_auth(p); }
    EXPECT_R7(take_log().find("reason=mac_zero") != std::string::npos, "T7: mac_zero diag");

    /* 8. Valid HAT -> auth_succeeded_hat_ok and zero plaintext secret leak */
    { AParcel p{}; fill_hat_body(p, 0x1357, 0x778899AABBCCDDEEULL, good_mac, 32); send_auth(p); }
    std::string ok_log = take_log();
    EXPECT_R7(ok_log.find("auth_succeeded_hat_ok") != std::string::npos, "T7: valid HAT diag");
    EXPECT_R7(ok_log.find("778899") == std::string::npos &&
              ok_log.find("5ec1") == std::string::npos &&
              ok_log.find("5ec2") == std::string::npos &&
              ok_log.find("a0a1a2") == std::string::npos &&
              ok_log.find("1357") == std::string::npos,
              "T7: zero secret/HAT/eid plaintext leaked");

    {
        std::lock_guard<std::mutex> lk(ec.mu);
        EXPECT_R7(ec.types.size() == 8u && ec.types[7] == static_cast<int>(DIJUN_GHAL_EVT_AUTH_SUCCEEDED) &&
                  ec.has_hat[7] && ec.types[6] == static_cast<int>(DIJUN_GHAL_EVT_AUTH_FAILED),
                  "T7: first 7 rejected Fail-Closed, 8th accepted with has_hat=1");
    }

    if (cb) bm_dec(cb);
    dijun_goodix_hal_close(h);
    uninstall_binder_mock();
}

int main(int argc, char **argv)
{
    std::string base = (argc >= 2 && argv[1][0] != '\0') ? std::string(argv[1]) : std::string(".");
    int fd_before = count_open_fds_r7();

    test_t1_build_tag();
    test_t2_revoke_skip_and_disarm(base);
    test_t3_mid_press_watchdog_guard(base);
    test_t4_timed_binder_timeouts(base);
    test_t5_hat_fail_closed_and_delete(base);
    test_t6_concurrent_timeout_stress(base);
    test_t7_h6_1_hat_diag(base);

    int fd_after = count_open_fds_r7();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("TEST_R8R7_FP_NO1021_AND_RESET_TIMEOUT pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
