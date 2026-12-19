/* SPDX-License-Identifier: Apache-2.0
 * test_r8r6_fp_p02_p116_p117.cpp - Host 3-mode concurrent regression tests for R8-r6:
 *   P0-2a: Concurrent AIBinder* session_binder refcount safety (reset_session vs
 *          remove / reset_lockout / is_alive / authenticate / enumerate / pointer_down /
 *          pointer_up / revoke_challenge) with real heap-allocated refcounted AIBinder.
 *   P0-2b: Bridge wd_recovering guard across DELETE, SET_CACHED_TMPLS, UNLOCK_TEMPLATE,
 *          and pin_reset_hal (0 concurrent HAL calls during reset_session, all drain after).
 *   P1-16: Stage-2 reset_session and reauth failure emit async reject without decrementing
 *          remain_attempts, clear active op + ready mask, unblock reprobe on next auth,
 *          and keep dead-daemon rejection intact outside recovery.
 *   P1-17: Stage-1 cancel + late 1021/onError(5) race (crc==0 continues to reauth;
 *          crc!=0 clears suppression), plus CANCEL/disconnect arriving after post_valid
 *          flushes pending cancel before dropping wd_recovering (no dangling HAL auth).
 *   P2:    dijun_fp_sock_send and recv bounded by CLOCK_MONOTONIC under SIGUSR1 storm.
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

#define EXPECT_R6(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R8R6_FP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define CHECK_R6(cond, msg) do { \
    bool _ok = (cond); \
    EXPECT_R6(_ok, msg); \
    if (!_ok) return; \
} while (0)

static uint64_t mono_ms_r6()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static uint64_t boot_ms_r6()
{
    struct timespec ts {};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_r6(uint32_t ms)
{
    uint64_t end = mono_ms_r6() + static_cast<uint64_t>(ms);
    for (;;) {
        uint64_t now = mono_ms_r6();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts {};
        ts.tv_sec = static_cast<time_t>(rem / 1000ULL);
        ts.tv_nsec = static_cast<long>((rem % 1000ULL) * 1000000ULL);
        (void)nanosleep(&ts, nullptr);
    }
}

static int count_open_fds_r6()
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

static std::string read_text_r6(const std::string &path)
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

static bool write_text_r6(const std::string &path, const std::string &txt)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ssize_t w = write(fd, txt.data(), txt.size());
    close(fd);
    return w == static_cast<ssize_t>(txt.size());
}

static int connect_seq_r6(const std::string &sock_path)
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

static void make_hat_r6(uint64_t chal, uint8_t salt, uint8_t out_hat[69])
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

/* ==================== P0-2a: Refcounted Heap AIBinder Stress ==================== */
static constexpr uint32_t kBinderAliveMagic = 0x5A11B1D0u;
static constexpr uint32_t kBinderDeadMagic  = 0xDEADBEEFu;

struct AIBinder {
    std::atomic<int> refs;
    int tag; /* 1=fp, 2=sess(heap), 4=xm, 5=tok(heap), 6=gk, 9=cb(heap) */
    std::atomic<uint32_t> magic;
    explicit AIBinder(int t, int r = 1) : refs(r), tag(t), magic(kBinderAliveMagic) {}
};
struct AIBinder_Class {
    char name[96];
    void *(*on_create)(void *);
    void (*on_destroy)(void *);
    int32_t (*on_transact)(AIBinder *, uint32_t, const struct AParcel *, struct AParcel *);
};
struct AParcel { uint8_t buf[1024]; size_t len; size_t pos; };
struct AStatus { int32_t ex; int32_t svc; };

struct RefBinderState {
    std::mutex mu;
    AIBinder fp{1, 100000};
    AIBinder xm{4, 100000};
    AIBinder gk{6, 100000};
    AIBinder_Class cls[16]{};
    int nc = 0;
    std::atomic<int> sess_live{0};
    std::atomic<int> tok_live{0};
    std::atomic<int> cb_live{0};
    std::atomic<int> ref_err{0};
    std::atomic<int> magic_err{0};
    std::atomic<int> reset_created{0};
    std::atomic<int> remove_tx{0};
    std::atomic<int> reset_lockout_tx{0};
    std::atomic<int> auth_tx{0};
    std::atomic<int> pdown_tx{0};
    std::atomic<int> pup_tx{0};
    std::atomic<int> enum_tx{0};
    std::atomic<int> rev_tx{0};
    std::atomic<int> alive_tx{0};
};
static RefBinderState g_rb;

static void rb_check_alive(const AIBinder *b)
{
    if (!b) return;
    if (b->magic.load(std::memory_order_acquire) != kBinderAliveMagic) {
        g_rb.magic_err.fetch_add(1, std::memory_order_relaxed);
    }
    if (b->refs.load(std::memory_order_acquire) < 1) {
        g_rb.ref_err.fetch_add(1, std::memory_order_relaxed);
    }
}
static void rb_w32(AParcel *p, int32_t v) { std::memcpy(p->buf + p->len, &v, 4u); p->len += 4u; }
static void rb_w64(AParcel *p, int64_t v) { std::memcpy(p->buf + p->len, &v, 8u); p->len += 8u; }
static int32_t rb_r32(const AParcel *p, int32_t *v) {
    if (p->pos + 4u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 4u);
    const_cast<AParcel *>(p)->pos += 4u;
    return 0;
}
static int32_t rb_r64(const AParcel *p, int64_t *v) {
    if (p->pos + 8u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 8u);
    const_cast<AParcel *>(p)->pos += 8u;
    return 0;
}
static void rb_wptr(AParcel *p, AIBinder *b) {
    std::memcpy(p->buf + p->len, &b, sizeof(void *)); p->len += sizeof(void *);
}
static void rb_wba_raw(AParcel *p, const uint8_t *a, int32_t l) {
    rb_w32(p, l);
    if (l > 0 && a) { std::memcpy(p->buf + p->len, a, static_cast<size_t>(l)); p->len += static_cast<size_t>(l); }
}

extern "C" {
static AIBinder *rb_chk(const char *s) {
    if (s && std::strstr(s, "IFingerprint")) return &g_rb.fp;
    if (s && std::strstr(s, "IXiaomiFingerprint")) return &g_rb.xm;
    if (s && std::strstr(s, "IGatekeeper")) return &g_rb.gk;
    return nullptr;
}
static void rb_pool(void) {}
static AIBinder_Class *rb_def(const char *n, void *(*oc)(void *), void (*od)(void *),
                              int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *)) {
    std::lock_guard<std::mutex> lk(g_rb.mu);
    auto *c = &g_rb.cls[g_rb.nc < 16 ? g_rb.nc++ : 15];
    std::snprintf(c->name, sizeof(c->name), "%s", n ? n : "");
    c->on_create = oc; c->on_destroy = od; c->on_transact = ot;
    return c;
}
static bool rb_assoc(AIBinder *b, const AIBinder_Class *c) { rb_check_alive(b); return b && c; }
static void rb_vintf(AIBinder *b) { rb_check_alive(b); }
static AIBinder *rb_new(const AIBinder_Class *c, void *a) {
    auto *b = new AIBinder(9, 1);
    g_rb.cb_live.fetch_add(1, std::memory_order_acq_rel);
    if (c && c->on_create) (void)c->on_create(a);
    return b;
}
static void rb_inc(AIBinder *b) {
    if (!b) return;
    if (b->magic.load(std::memory_order_acquire) != kBinderAliveMagic) {
        g_rb.magic_err.fetch_add(1, std::memory_order_relaxed);
    }
    int old = b->refs.fetch_add(1, std::memory_order_acq_rel);
    if (old < 1) g_rb.ref_err.fetch_add(1, std::memory_order_relaxed);
}
static void rb_dec(AIBinder *b) {
    if (!b) return;
    if (b->magic.load(std::memory_order_acquire) != kBinderAliveMagic) {
        g_rb.magic_err.fetch_add(1, std::memory_order_relaxed);
    }
    if (b->tag == 1 || b->tag == 4 || b->tag == 6) {
        b->refs.fetch_sub(1, std::memory_order_acq_rel);
        return;
    }
    int old = b->refs.fetch_sub(1, std::memory_order_acq_rel);
    if (old < 1) {
        g_rb.ref_err.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (old == 1) {
        if (b->tag == 2) g_rb.sess_live.fetch_sub(1, std::memory_order_acq_rel);
        else if (b->tag == 5) g_rb.tok_live.fetch_sub(1, std::memory_order_acq_rel);
        else if (b->tag == 9) g_rb.cb_live.fetch_sub(1, std::memory_order_acq_rel);
        b->magic.store(kBinderDeadMagic, std::memory_order_release);
        delete b;
    }
}
static int32_t rb_prep(AIBinder *b, AParcel **o) {
    rb_check_alive(b);
    *o = new AParcel{};
    return 0;
}
static void rb_del(AParcel *p) { delete p; }
static int32_t rb_rst(const AParcel *p, AStatus **o) {
    int32_t e = 0; rb_r32(p, &e); *o = new AStatus{e, 0}; return 0;
}
static int32_t rb_wst(AParcel *p, const AStatus *s) { rb_w32(p, s ? s->ex : 0); return 0; }
static AStatus *rb_sok(void) { return new AStatus{0, 0}; }
static bool rb_sisok(const AStatus *s) { return s && s->ex == 0; }
static int32_t rb_sgs(const AStatus *s) { return s ? s->ex : -1; }
static int32_t rb_sge(const AStatus *s) { return s ? s->ex : -1; }
static int32_t rb_sgv(const AStatus *s) { return s ? s->svc : 0; }
static void rb_sdel(AStatus *s) { delete s; }
static int32_t rb_wi32(AParcel *p, int32_t v) { rb_w32(p, v); return 0; }
static int32_t rb_wi64(AParcel *p, int64_t v) { rb_w64(p, v); return 0; }
static int32_t rb_wf(AParcel *p, float v) { int32_t u = 0; std::memcpy(&u, &v, 4u); rb_w32(p, u); return 0; }
static int32_t rb_wb(AParcel *p, int8_t v) { rb_w32(p, v); return 0; }
static int32_t rb_wba(AParcel *p, const int8_t *a, int32_t l) {
    rb_wba_raw(p, reinterpret_cast<const uint8_t *>(a), l); return 0;
}
static int32_t rb_wptr_cb(AParcel *p, AIBinder *b) { rb_wptr(p, b); return 0; }
static int32_t rb_ri32(const AParcel *p, int32_t *v) { return rb_r32(p, v); }
static int32_t rb_ri64(const AParcel *p, int64_t *v) { return rb_r64(p, v); }
static int32_t rb_rb(const AParcel *p, int8_t *v) {
    int32_t t = 0; if (rb_r32(p, &t) != 0) return -EINVAL; *v = static_cast<int8_t>(t); return 0;
}
static int32_t rb_rba(const AParcel *p, void *c, bool (*al)(void *, int32_t, int8_t **)) {
    int32_t l = 0; if (rb_r32(p, &l) != 0) return -EINVAL;
    int8_t *b = nullptr; if (!al(c, l, &b)) return -ENOMEM;
    if (l > 0) {
        if (p->pos + static_cast<size_t>(l) > p->len) return -EINVAL;
        std::memcpy(b, p->buf + p->pos, static_cast<size_t>(l));
        const_cast<AParcel *>(p)->pos += static_cast<size_t>(l);
    }
    return 0;
}
static int32_t rb_rptr(const AParcel *p, AIBinder **o) {
    if (p->pos + sizeof(void *) > p->len) return -EINVAL;
    std::memcpy(o, p->buf + p->pos, sizeof(void *));
    const_cast<AParcel *>(p)->pos += sizeof(void *);
    return 0;
}
static int32_t rb_gp(const AParcel *p) { return static_cast<int32_t>(p->pos); }
static int32_t rb_sp(const AParcel *p, int32_t pos) { const_cast<AParcel *>(p)->pos = static_cast<size_t>(pos); return 0; }
static bool rb_alive(const AIBinder *b) {
    if (!b) return false;
    rb_check_alive(b);
    if (b->tag == 2) {
        g_rb.alive_tx.fetch_add(1, std::memory_order_relaxed);
    }
    sched_yield();
    rb_check_alive(b);
    return b->magic.load(std::memory_order_acquire) == kBinderAliveMagic;
}
static int32_t rb_tx(AIBinder *b, uint32_t code, AParcel **in, AParcel **out, uint32_t) {
    rb_check_alive(b);
    auto *po = new AParcel{};
    if (b == &g_rb.fp && code == OS4_FP_AIDL_TX_GET_PROPS) {
        rb_w32(po, 0); rb_w32(po, 1); rb_w32(po, 1); rb_w32(po, 32);
        rb_w32(po, 1); rb_w32(po, 12); rb_w32(po, 0); rb_w32(po, 0);
    } else if (b == &g_rb.fp && code == OS4_FP_AIDL_TX_CREATE_SESSION) {
        auto *ns = new AIBinder(2, 1);
        g_rb.sess_live.fetch_add(1, std::memory_order_acq_rel);
        g_rb.reset_created.fetch_add(1, std::memory_order_acq_rel);
        rb_w32(po, 0);
        rb_wptr(po, ns);
    } else if (b == &g_rb.gk && code == 3u) { /* OS4_GK1_TX_ENROLL */
        uint8_t handle[16];
        std::memset(handle, 0x42, sizeof(handle));
        rb_w32(po, 0);        /* status OK */
        rb_w32(po, 1);        /* non_null */
        rb_w32(po, 32);       /* psize */
        rb_w32(po, 0);        /* gk_status */
        rb_w32(po, 0);        /* timeout_ms */
        rb_w64(po, 0x1122LL); /* gk_sid */
        rb_wba_raw(po, handle, sizeof(handle));
    } else if (b == &g_rb.gk && code == 4u) { /* OS4_GK1_TX_VERIFY */
        int32_t uid = 0;
        int64_t chal = 0;
        if (in && *in) {
            (*in)->pos = 0;
            (void)rb_r32(*in, &uid);
            (void)rb_r64(*in, &chal);
        }
        uint8_t mac[32];
        std::memset(mac, 0x7Au, sizeof(mac));
        rb_w32(po, 0);        /* status OK */
        rb_w32(po, 1);        /* non_null */
        rb_w32(po, 96);       /* psize */
        rb_w32(po, 0);        /* gk_status */
        rb_w32(po, 0);        /* timeout_ms */
        rb_w32(po, 1);        /* hat_non_null */
        rb_w32(po, 64);       /* hat_sz */
        rb_w64(po, chal);     /* challenge */
        rb_w64(po, 0x1122LL); /* user_id */
        rb_w64(po, 0x3344LL); /* auth_id */
        rb_w32(po, 1);        /* auth_type */
        rb_w32(po, 1);        /* ts_non_null */
        rb_w32(po, 8);        /* ts_sz */
        rb_w64(po, 12345LL);  /* timestamp_ms */
        rb_wba_raw(po, mac, sizeof(mac));
    } else if (b == &g_rb.xm) {
        rb_w32(po, 0); rb_w32(po, 0);
    } else if (b->tag == 2) {
        /* Widen concurrency window against reset_session decStrong */
        sched_yield();
        rb_check_alive(b);
        if (code == OS4_FP_SESS_TX_AUTHENTICATE || code == OS4_FP_SESS_TX_ENROLL) {
            auto *tk = new AIBinder(5, 1);
            g_rb.tok_live.fetch_add(1, std::memory_order_acq_rel);
            g_rb.auth_tx.fetch_add(1, std::memory_order_relaxed);
            rb_w32(po, 0);
            rb_wptr(po, tk);
        } else {
            if (code == OS4_FP_SESS_TX_REMOVE) g_rb.remove_tx.fetch_add(1, std::memory_order_relaxed);
            else if (code == OS4_FP_SESS_TX_RESET_LOCKOUT) g_rb.reset_lockout_tx.fetch_add(1, std::memory_order_relaxed);
            else if (code == OS4_FP_SESS_TX_POINTER_DOWN) g_rb.pdown_tx.fetch_add(1, std::memory_order_relaxed);
            else if (code == OS4_FP_SESS_TX_POINTER_UP) g_rb.pup_tx.fetch_add(1, std::memory_order_relaxed);
            else if (code == OS4_FP_SESS_TX_ENUMERATE) g_rb.enum_tx.fetch_add(1, std::memory_order_relaxed);
            else if (code == OS4_FP_SESS_TX_REV_CHALLENGE) g_rb.rev_tx.fetch_add(1, std::memory_order_relaxed);
            rb_w32(po, 0);
        }
    } else {
        rb_w32(po, 0);
    }
    if (in && *in) { delete *in; *in = nullptr; }
    if (out) *out = po; else delete po;
    return 0;
}
} /* extern "C" */

struct StressArg {
    struct dijun_goodix_hal *h;
    int kind;
    std::atomic<bool> *stop;
};

static void *stress_worker(void *raw)
{
    auto *a = static_cast<StressArg *>(raw);
    uint8_t key[32];
    std::memset(key, 0x55, sizeof(key));
    uint32_t fids[2] = { 101u, 102u };
    int i = 0;
    while (!a->stop->load(std::memory_order_acquire) || i < 120) {
        if (i >= 2000) break;
        bool null_hit = false;
        switch (a->kind) {
        case 0: null_hit = (dijun_goodix_hal_remove(a->h, fids, 2u) != 0); break;
        case 1: null_hit = (dijun_goodix_hal_reset_lockout(a->h, 100u, key) != 0); break;
        case 2: null_hit = !dijun_goodix_hal_is_alive(a->h); break;
        case 3: (void)dijun_goodix_hal_authenticate(a->h, 100u, static_cast<uint64_t>(i + 1));
                (void)dijun_goodix_hal_pointer_down(a->h, 720, 2502, 64u, 64u);
                (void)dijun_goodix_hal_pointer_up(a->h);
                (void)dijun_goodix_hal_cancel(a->h); break;
        case 4: null_hit = (dijun_goodix_hal_enumerate(a->h) != 0);
                (void)dijun_goodix_hal_revoke_challenge(a->h); break;
        case 5: (void)dijun_goodix_hal_authenticate(a->h, 100u, static_cast<uint64_t>(i + 1000));
                (void)dijun_goodix_hal_pointer_down(a->h, 720, 2502, 64u, 64u);
                (void)dijun_goodix_hal_pointer_up(a->h); break;
        }
        if (null_hit && !a->stop->load(std::memory_order_acquire)) {
            struct timespec ny = { 0, 50000L }; /* 50 us: avoid exhausting budget while timed reset swaps session under ASan */
            (void)nanosleep(&ny, nullptr);
        }
        i++;
    }
    return nullptr;
}

static void test_p02a_binder_refcount_stress(const std::string &base)
{
    std::string dir = base + "/p02a";
    mkdir(dir.c_str(), 0755);
    g_rb.nc = 0;
    g_rb.fp.refs.store(100000); g_rb.fp.magic.store(kBinderAliveMagic);
    g_rb.xm.refs.store(100000); g_rb.xm.magic.store(kBinderAliveMagic);
    g_rb.gk.refs.store(100000); g_rb.gk.magic.store(kBinderAliveMagic);
    g_rb.sess_live.store(0); g_rb.tok_live.store(0); g_rb.cb_live.store(0);
    g_rb.ref_err.store(0); g_rb.magic_err.store(0); g_rb.reset_created.store(0);
    g_rb.remove_tx.store(0); g_rb.reset_lockout_tx.store(0); g_rb.auth_tx.store(0);
    g_rb.pdown_tx.store(0); g_rb.pup_tx.store(0); g_rb.enum_tx.store(0);
    g_rb.rev_tx.store(0); g_rb.alive_tx.store(0);

    static const struct dijun_binder_ndk_test_ops kOps = {
        rb_chk, rb_pool, rb_def, rb_assoc, rb_vintf, rb_new, rb_dec,
        rb_prep, rb_tx, rb_del, rb_rst, rb_wst, rb_sok, rb_sisok,
        rb_sgs, rb_sge, rb_sgv, rb_sdel, rb_wi32, rb_wi64, rb_wf,
        rb_wb, rb_wba, rb_wptr_cb, rb_ri32, rb_ri64, rb_rb, rb_rba,
        rb_rptr, rb_gp, rb_sp, rb_alive,
    };
    dijun_goodix_hal_set_test_binder_ndk(&kOps, static_cast<int32_t>(getpid()));
    dijun_goodix_hal_set_test_binder_inc_strong(rb_inc);

    struct dijun_goodix_hal_cfg hc {};
    hc.store_dir = dir.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hc, nullptr, nullptr);
    CHECK_R6(h != nullptr && g_rb.sess_live.load() == 1, "p02a: hal open created 1 session");

    std::atomic<bool> stop{false};
    pthread_t th[6]{};
    StressArg args[6]{};
    for (int k = 0; k < 6; ++k) {
        args[k] = { h, k, &stop };
        CHECK_R6(pthread_create(&th[k], nullptr, stress_worker, &args[k]) == 0, "p02a: spawn worker");
    }

    int reset_ok = 0;
    for (int i = 0; i < 120; ++i) {
        if (dijun_goodix_hal_reset_session(h) == 0) reset_ok++;
        struct timespec ts = { 0, 100000L }; /* 100 us: ensures workers execute real tx between swaps */
        (void)nanosleep(&ts, nullptr);
    }
    stop.store(true, std::memory_order_release);
    for (int k = 0; k < 6; ++k) pthread_join(th[k], nullptr);

    dijun_goodix_hal_close(h);
    dijun_goodix_hal_set_test_binder_inc_strong(nullptr);
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);

    EXPECT_R6(reset_ok == 120 && g_rb.reset_created.load() == 121, "p02a: 120 reset_session swaps completed");
    EXPECT_R6(g_rb.remove_tx.load() >= 10, "p02a: concurrent remove transacted >= 10");
    EXPECT_R6(g_rb.reset_lockout_tx.load() >= 10, "p02a: concurrent reset_lockout transacted >= 10");
    EXPECT_R6(g_rb.auth_tx.load() >= 10, "p02a: concurrent authenticate transacted >= 10");
    EXPECT_R6(g_rb.enum_tx.load() >= 10, "p02a: enumerate transacted >= 10");
    EXPECT_R6(g_rb.pdown_tx.load() >= 10 && g_rb.pup_tx.load() >= 10, "p02a: pointer_down/up transacted >= 10");
    EXPECT_R6(g_rb.alive_tx.load() >= 10, "p02a: is_alive exercised >= 10");
    EXPECT_R6(g_rb.ref_err.load() == 0 && g_rb.magic_err.load() == 0, "p02a: zero refcount/UAF errors");
    EXPECT_R6(g_rb.sess_live.load() == 0, "p02a: zero leaked session AIBinders");
    EXPECT_R6(g_rb.tok_live.load() == 0, "p02a: zero leaked cancel-token AIBinders");
    EXPECT_R6(g_rb.cb_live.load() == 0, "p02a: zero leaked callback AIBinders");
}

/* ==================== Shared Mock HAL for Bridge Tests ==================== */
struct MockHal {
    std::mutex mu;
    std::condition_variable cv;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> open_calls{0};
    std::atomic<int> open_rc{0};
    std::atomic<int> auth_calls{0};
    std::atomic<int> auth_fail_at_n{0}; /* 1-based */
    std::atomic<int> cancel_calls{0};
    std::atomic<int> cancel_rc{0};
    std::atomic<int> reset_calls{0};
    std::atomic<int> reset_rc{0};
    std::atomic<int> remove_calls{0};
    std::atomic<int> reset_lockout_calls{0};
    std::atomic<int> pdown_calls{0};
    std::atomic<int> concurrent_during_reset{0};
    std::atomic<bool> alive{true};
    std::atomic<bool> emit_1021_on_cancel{false};
    std::atomic<bool> emit_err5_on_cancel{false};
    std::atomic<int> emit_1021_from_auth_n{0}; /* 1-based; 0 = never */
    std::atomic<int> emit_1021_on_auth_fail_n{0}; /* 1-based; 0 = never */
    std::atomic<bool> block_reset{false};
    std::atomic<bool> fail_open_on_reset{false};
    bool in_reset = false;
    bool release_reset = false;
    std::atomic<int> block_pdown_at_n{0}; /* 1-based */
    bool in_pdown = false;
    bool release_pdown = false;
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

static int mh_open(void *d, dijun_goodix_hal_evt_cb cb, void *c) {
    auto *m = static_cast<MockHal *>(d);
    m->open_calls.fetch_add(1, std::memory_order_acq_rel);
    int rc = m->open_rc.load(std::memory_order_acquire);
    if (rc != 0) return rc;
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb; m->cb_ctx = c;
    return 0;
}
static void mh_close(void *d) {
    auto *m = static_cast<MockHal *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = nullptr; m->cb_ctx = nullptr;
}
static int mh_enroll(void *, const uint8_t[69], uint32_t, uint32_t) { return 0; }
static int mh_auth(void *d, uint64_t, uint32_t) {
    auto *m = static_cast<MockHal *>(d);
    int n = m->auth_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (m->auth_fail_at_n.load(std::memory_order_acquire) == n) {
        if (m->emit_1021_on_auth_fail_n.load(std::memory_order_acquire) == n) {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_ACQUIRED;
            ev.code = 1021;
            m->emit(ev);
        }
        if (m->fail_open_on_reset.load(std::memory_order_acquire)) {
            m->open_rc.store(-EIO, std::memory_order_release);
        }
        return -EIO;
    }
    int thr = m->emit_1021_from_auth_n.load(std::memory_order_acquire);
    if (thr > 0 && n >= thr) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = 1021;
        m->emit(ev);
    }
    return 0;
}
static int mh_cancel(void *d) {
    auto *m = static_cast<MockHal *>(d);
    m->cancel_calls.fetch_add(1, std::memory_order_acq_rel);
    if (m->emit_1021_on_cancel.load(std::memory_order_acquire)) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = 1021;
        m->emit(ev);
    }
    if (m->emit_err5_on_cancel.load(std::memory_order_acquire)) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ERROR;
        ev.code = 5;
        m->emit(ev);
    }
    return m->cancel_rc.load(std::memory_order_acquire);
}
static int mh_remove(void *d, const uint32_t *fids, uint32_t cnt) {
    auto *m = static_cast<MockHal *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    if (m->in_reset) m->concurrent_during_reset.fetch_add(1, std::memory_order_acq_rel);
    for (uint32_t i = 0; i < cnt; ++i) m->removed_fids.push_back(fids[i]);
    m->remove_calls.fetch_add(1, std::memory_order_acq_rel);
    m->cv.notify_all();
    return 0;
}
static int mh_reset_lockout(void *d, const uint8_t[69]) {
    auto *m = static_cast<MockHal *>(d);
    std::lock_guard<std::mutex> lk(m->mu);
    if (m->in_reset) m->concurrent_during_reset.fetch_add(1, std::memory_order_acq_rel);
    m->reset_lockout_calls.fetch_add(1, std::memory_order_acq_rel);
    m->cv.notify_all();
    return 0;
}
static int mh_enum(void *) { return 0; }
static int mh_pdown(void *d, int32_t, int32_t, uint32_t, uint32_t) {
    auto *m = static_cast<MockHal *>(d);
    int n = m->pdown_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (m->block_pdown_at_n.load(std::memory_order_acquire) == n) {
        std::unique_lock<std::mutex> lk(m->mu);
        m->in_pdown = true;
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return m->release_pdown; });
        m->in_pdown = false;
    }
    return 0;
}
static int mh_pup(void *) { return 0; }
static bool mh_alive(void *d) { return static_cast<MockHal *>(d)->alive.load(std::memory_order_acquire); }
static uint64_t mh_gchal(void *) { return 0x2233445566778899ULL; }
static int mh_rchal(void *, uint64_t) { return 0; }
static int mh_mint(void *, uint64_t chal, uint8_t out[69]) { make_hat_r6(chal, 0x19u, out); return 0; }
static int mh_reset(void *d) {
    auto *m = static_cast<MockHal *>(d);
    m->reset_calls.fetch_add(1, std::memory_order_acq_rel);
    if (m->fail_open_on_reset.load(std::memory_order_acquire) && m->reset_rc.load(std::memory_order_acquire) != 0) {
        m->open_rc.store(-EIO, std::memory_order_release);
    }
    if (m->block_reset.load(std::memory_order_acquire)) {
        std::unique_lock<std::mutex> lk(m->mu);
        m->in_reset = true;
        m->release_reset = false;
        m->cv.notify_all();
        m->cv.wait(lk, [&]() { return m->release_reset; });
        m->in_reset = false;
    }
    return m->reset_rc.load(std::memory_order_acquire);
}

static struct dijun_goodix_hal_test_ops make_mh_ops(MockHal *m) {
    struct dijun_goodix_hal_test_ops o {};
    o.driver_ctx = m;
    o.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    o.simulated_mfp_pid = static_cast<int32_t>(getpid());
    o.open_hal = mh_open;
    o.close_hal = mh_close;
    o.enroll = mh_enroll;
    o.authenticate = mh_auth;
    o.cancel = mh_cancel;
    o.remove = mh_remove;
    o.reset_lockout = mh_reset_lockout;
    o.enumerate = mh_enum;
    o.pointer_down = mh_pdown;
    o.pointer_up = mh_pup;
    o.is_alive = mh_alive;
    o.generate_challenge = mh_gchal;
    o.revoke_challenge = mh_rchal;
    o.mint_gatekeeper_hat = mh_mint;
    o.reset_session = mh_reset;
    return o;
}

static int32_t rpc_simple(int cfd, uint16_t op, uint32_t seq, const void *req, uint32_t rlen,
                          void *resp, uint32_t rcap, int timeout_ms = 1000)
{
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, op, seq, req, rlen) != 0) return -EIO;
    struct dijun_sc_hdr rh {};
    uint8_t tmp[512];
    for (int i = 0; i < 16; ++i) {
        int r = dijun_fp_sock_recv(cfd, &rh, tmp, sizeof(tmp), timeout_ms);
        if (r != 0) return r;
        if (rh.msg_type == DIJUN_MSG_RESP && rh.req_id == seq) {
            if (resp && rh.payload_len > 0u) {
                uint32_t cp = rh.payload_len < rcap ? rh.payload_len : rcap;
                std::memcpy(resp, tmp, cp);
            }
            return rh.status;
        }
    }
    return -ETIMEDOUT;
}

static bool enroll_r6(int cfd, MockHal &m, uint32_t seq, uint64_t sched, uint32_t fid, uint64_t *out_tid)
{
    struct dijun_fp_enroll_req er {};
    er.schedule_id = sched;
    er.user_id = 100u;
    if (rpc_simple(cfd, DIJUN_FP_OP_ENROLL_START, seq, &er, sizeof(er), nullptr, 0u) != 0) return false;
    struct dijun_goodix_hal_evt ev {};
    ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
    ev.hw_fid = fid;
    ev.remaining = 0u;
    m.emit(ev);
    struct dijun_sc_hdr rh {};
    struct dijun_fp_async_evt aev {};
    for (int i = 0; i < 8; ++i) {
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), 1000) != 0) return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT && aev.result_or_tip_code == 0) {
            *out_tid = aev.template_id;
            return true;
        }
    }
    return false;
}

static bool wait_async_result(int cfd, struct dijun_fp_async_evt *out_aev, int timeout_ms = 2000)
{
    uint64_t end = mono_ms_r6() + static_cast<uint64_t>(timeout_ms);
    struct dijun_sc_hdr rh {};
    for (;;) {
        uint64_t now = mono_ms_r6();
        if (now >= end) return false;
        int rem = static_cast<int>(end - now);
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(out_aev), sizeof(*out_aev), rem) != 0)
            return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && out_aev->evt_kind == DIJUN_FP_EVT_RESULT) return true;
    }
}

/* ==================== P0-2b: 4 Missed Deferred HAL Guard Sites ==================== */
static void test_p02b_wd_recovering_4sites(const std::string &base)
{
    std::string dir = base + "/p02b";
    std::string sdir = dir + "/st";
    std::string mpdir = dir + "/mp";
    std::string pindir = dir + "/pin";
    std::string bid_path = dir + "/boot_id";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
    mkdir(mpdir.c_str(), 0755); mkdir(pindir.c_str(), 0755);
    const std::string kBootId = "11111111-2222-3333-4444-555555555555";
    CHECK_R6(write_text_r6(bid_path, kBootId + "\n"), "p02b: write boot_id");

    MockHal m;
    m.block_reset.store(true);
    auto ops = make_mh_ops(&m);

    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.mpay_state_dir = mpdir.c_str();
    cfg.mpay_pin_state_dir = pindir.c_str();
    cfg.mpay_proc_boot_id_path = bid_path.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 10u;
    cfg.post_enroll_max_wait_ms = 40u;
    cfg.auth_workmode_watchdog_ms = 40u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R6(br != nullptr && dijun_fp_bridge_start(br) == 0, "p02b: start");
    sleep_ms_r6(20u);
    int cfd = connect_seq_r6(dir + "/fp.v1");
    CHECK_R6(cfd >= 0, "p02b: connect");

    uint64_t t1 = 0, t2 = 0, t3 = 0;
    CHECK_R6(enroll_r6(cfd, m, 1u, 10ULL, 0x101u, &t1), "p02b: enroll 1");
    sleep_ms_r6(35u);
    CHECK_R6(enroll_r6(cfd, m, 2u, 11ULL, 0x102u, &t2), "p02b: enroll 2");
    sleep_ms_r6(35u);
    CHECK_R6(enroll_r6(cfd, m, 3u, 12ULL, 0x103u, &t3), "p02b: enroll 3");
    sleep_ms_r6(35u);

    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 20ULL; ar.challenge = 0x20ULL; ar.template_count = 1u; ar.template_ids[0] = t1;
    CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 4u, &ar, sizeof(ar), nullptr, 0u) == 0, "p02b: auth1");

    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R6(m.cv.wait_for(lk, std::chrono::milliseconds(2000), [&]() { return m.in_reset; }),
                 "p02b: entered reset_session #1");
    }

    /* Site 1: DELETE */
    struct dijun_fp_delete_req dr {};
    dr.template_count = 1u; dr.template_ids[0] = t2;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_DELETE, 5u, &dr, sizeof(dr), nullptr, 0u) == 0, "p02b: DELETE during reset");

    /* Site 2: SET_CACHED_TMPLS drops t3 */
    struct dijun_fp_delete_req cr {};
    cr.template_count = 1u; cr.template_ids[0] = t1;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_SET_CACHED_TMPLS, 6u, &cr, sizeof(cr), nullptr, 0u) == 0,
              "p02b: SET_CACHED_TMPLS during reset");

    /* Site 3: UNLOCK_TEMPLATE */
    struct dijun_fp_screen_cmd_req sc {};
    sc.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
    struct dijun_fp_screen_cmd_resp scr {};
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_SCREEN_COMMAND, 7u, &sc, sizeof(sc), &scr, sizeof(scr)) == 0,
              "p02b: UNLOCK_TEMPLATE during reset");

    /* Site 5 bonus: SCREEN_OFF while recovering */
    sc.command_id = DIJUN_FP_CMD_SCREEN_OFF;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_SCREEN_COMMAND, 8u, &sc, sizeof(sc), &scr, sizeof(scr)) == 0,
              "p02b: SCREEN_OFF during reset");

    sleep_ms_r6(30u);
    EXPECT_R6(m.remove_calls.load() == 0 && m.reset_lockout_calls.load() == 0,
              "p02b: 0 remove/reset_lockout executed while in reset_session #1");

    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.release_reset = true;
    }
    m.cv.notify_all();

    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool drained = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() {
            return m.removed_fids.size() >= 2u && m.reset_lockout_calls.load() >= 1;
        });
        EXPECT_R6(drained, "p02b: deferred remove(2 fids) & reset_lockout drained after reset #1");
    }

    /* Cancel auth1, trigger auth2 -> reset #2 to exercise Site 4 (pin_reset_hal) */
    struct dijun_fp_cancel_req can { 20ULL };
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_CANCEL, 9u, &can, sizeof(can), nullptr, 0u) == 0, "p02b: cancel auth1");
    sleep_ms_r6(30u);

    int rl_before = m.reset_lockout_calls.load();
    ar.schedule_id = 21ULL; ar.challenge = 0x21ULL;
    CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 10u, &ar, sizeof(ar), nullptr, 0u) == 0, "p02b: auth2");
    {
        std::unique_lock<std::mutex> lk(m.mu);
        CHECK_R6(m.cv.wait_for(lk, std::chrono::milliseconds(2000), [&]() { return m.in_reset; }),
                 "p02b: entered reset_session #2");
    }

    sc.command_id = DIJUN_FP_CMD_LOCK_TEMPLATE;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_SCREEN_COMMAND, 11u, &sc, sizeof(sc), &scr, sizeof(scr)) == 0,
              "p02b: LOCK_TEMPLATE during reset #2");
    uint64_t ts = boot_ms_r6() + 2ULL;
    CHECK_R6(write_text_r6(pindir + "/last_unlock_ms", kBootId + " " + std::to_string(ts) + "\n"),
             "p02b: write last_unlock_ms");
    struct dijun_fp_prop_req pq {};
    struct dijun_fp_prop_resp pr {};
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_PROPERTY, 12u, &pq, sizeof(pq), &pr, sizeof(pr)) == 0,
              "p02b: GET_PROPERTY triggers pin_reset_hal during reset #2");
    sleep_ms_r6(30u);
    EXPECT_R6(m.reset_lockout_calls.load() == rl_before,
              "p02b: pin_reset_hal deferred while inside reset_session #2");

    {
        std::lock_guard<std::mutex> lk(m.mu);
        m.release_reset = true;
    }
    m.cv.notify_all();
    {
        std::unique_lock<std::mutex> lk(m.mu);
        bool drained2 = m.cv.wait_for(lk, std::chrono::milliseconds(1500), [&]() {
            return m.reset_lockout_calls.load() == rl_before + 1;
        });
        EXPECT_R6(drained2, "p02b: pin_reset_hal drained after reset #2");
    }
    EXPECT_R6(m.concurrent_during_reset.load() == 0, "p02b: zero concurrent HAL calls during reset_session");

    close(cfd);
    dijun_fp_bridge_destroy(br);
}

/* ==================== P1-16: Stage-2 Failure Clears Op & Unblocks Reprobe ==================== */
static void test_p116_stage2_fail_and_reprobe(const std::string &base)
{
    std::string dir = base + "/p116";
    std::string sdir = dir + "/st";
    mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);

    MockHal m;
    auto ops = make_mh_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 10u; cfg.post_enroll_max_wait_ms = 40u;
    cfg.auth_workmode_watchdog_ms = 40u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_R6(br != nullptr && dijun_fp_bridge_start(br) == 0, "p116: start");
    sleep_ms_r6(20u);
    int cfd = connect_seq_r6(dir + "/fp.v1");
    CHECK_R6(cfd >= 0, "p116: connect");

    uint64_t tid = 0;
    CHECK_R6(enroll_r6(cfd, m, 1u, 100ULL, 0x201u, &tid), "p116: enroll");
    sleep_ms_r6(35u);

    /* Subcase 1: stage-2 reset_session returns -EIO */
    m.reset_rc.store(-EIO);
    m.fail_open_on_reset.store(true);
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 101ULL; ar.challenge = 0x101ULL; ar.template_count = 1u; ar.template_ids[0] = tid;
    CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0u) == 0, "p116a: auth");

    struct dijun_fp_async_evt aev {};
    EXPECT_R6(wait_async_result(cfd, &aev, 2500) && aev.result_or_tip_code != 0,
              "p116a: received async reject after reset_session failure");
    struct dijun_fp_prop_req pq {}; pq.template_count = 1u; pq.template_ids[0] = tid;
    struct dijun_fp_prop_resp pr {};
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_PROPERTY, 3u, &pq, sizeof(pq), &pr, sizeof(pr)) == 0 &&
              pr.remain_attempts == 5, "p116a: remain_attempts not decremented");
    struct dijun_fp_hw_status_resp hs {};
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_HW_STATUS, 4u, nullptr, 0u, &hs, sizeof(hs)) == 0 &&
              hs.mfp_aidl_ready == 0u && (hs.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) == 0u,
              "p116a: mfp_aidl_ready=0 and ACTIVE_OP cleared");

    /* Restore open_hal and reset_rc -> next AUTHENTICATE reprobes and succeeds */
    m.open_rc.store(0);
    m.reset_rc.store(0);
    m.fail_open_on_reset.store(false);
    int opens_before = m.open_calls.load();
    int cur_auth = m.auth_calls.load();
    m.emit_1021_from_auth_n.store(cur_auth + 1);
    ar.schedule_id = 102ULL; ar.challenge = 0x102ULL;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 5u, &ar, sizeof(ar), nullptr, 0u) == 0,
              "p116a: next auth reprobed and succeeded");
    for (int w = 0; w < 100 && m.auth_calls.load() <= cur_auth; ++w) sleep_ms_r6(10u);
    EXPECT_R6(m.open_calls.load() > opens_before, "p116a: open_hal invoked by reprobe");

    struct dijun_fp_cancel_req can { 102ULL };
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_CANCEL, 6u, &can, sizeof(can), nullptr, 0u) == 0, "p116a: cancel");
    sleep_ms_r6(25u);

    /* Subcase 2: stage-2 reset_session succeeds, reauth returns -EIO */
    m.emit_1021_from_auth_n.store(0);
    m.fail_open_on_reset.store(true);
    int next_fail = m.auth_calls.load() + 3; /* +1 initial, +2 stage-1 reauth, +3 stage-2 reauth */
    m.auth_fail_at_n.store(next_fail);
    ar.schedule_id = 103ULL; ar.challenge = 0x103ULL;
    CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 7u, &ar, sizeof(ar), nullptr, 0u) == 0, "p116b: auth");
    EXPECT_R6(wait_async_result(cfd, &aev, 2500) && aev.result_or_tip_code != 0,
              "p116b: received async reject after stage-2 reauth failure");
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_PROPERTY, 8u, &pq, sizeof(pq), &pr, sizeof(pr)) == 0 &&
              pr.remain_attempts == 5, "p116b: remain_attempts not decremented");
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_HW_STATUS, 9u, nullptr, 0u, &hs, sizeof(hs)) == 0 &&
              hs.mfp_aidl_ready == 0u && (hs.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) == 0u,
              "p116b: ACTIVE_OP cleared after reauth failure");

    /* Recover again, then verify fast dead-daemon reject path while op is active (outside recovery) */
    m.auth_fail_at_n.store(0);
    m.fail_open_on_reset.store(false);
    m.open_rc.store(0);
    int auth_before_104 = m.auth_calls.load();
    m.emit_1021_from_auth_n.store(auth_before_104 + 1);
    ar.schedule_id = 104ULL; ar.challenge = 0x104ULL;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 10u, &ar, sizeof(ar), nullptr, 0u) == 0, "p116b: recovered");
    for (int w = 0; w < 100 && m.auth_calls.load() <= auth_before_104; ++w) sleep_ms_r6(10u);
    sleep_ms_r6(25u);

    m.alive.store(false);
    m.open_rc.store(-EIO);
    EXPECT_R6(wait_async_result(cfd, &aev, 1000) && aev.result_or_tip_code != 0,
              "p116c: dead daemon outside recovery rejects active auth promptly");
    int auth_before_dead = m.auth_calls.load();
    ar.schedule_id = 105ULL; ar.challenge = 0x105ULL;
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 11u, &ar, sizeof(ar), nullptr, 0u) == 0 &&
              m.auth_calls.load() == auth_before_dead,
              "p116c: subsequent auth while dead arms silently without calling HAL");
    EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_HW_STATUS, 12u, nullptr, 0u, &hs, sizeof(hs)) == 0 &&
              hs.mfp_aidl_ready == 0u, "p116c: mfp_aidl_ready remains 0 while dead");

    close(cfd);
    dijun_fp_bridge_destroy(br);
}

/* ==================== P1-17: Stage-1 Race & Pending Cancel Flush ==================== */
static void test_p117_stage1_race_and_pending_cancel(const std::string &base)
{
    /* 17a: cancel() returns 0 while emitting late 1021 + onError(5) -> reauth continues & succeeds */
    {
        std::string dir = base + "/p117a";
        std::string sdir = dir + "/st";
        std::string dlog = sdir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

        MockHal m;
        m.emit_1021_on_cancel.store(true);
        m.emit_err5_on_cancel.store(true);
        m.emit_1021_from_auth_n.store(2);
        auto ops = make_mh_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 10u; cfg.post_enroll_max_wait_ms = 40u;
        cfg.auth_workmode_watchdog_ms = 40u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R6(br != nullptr && dijun_fp_bridge_start(br) == 0, "p117a: start");
        sleep_ms_r6(20u);
        int cfd = connect_seq_r6(dir + "/fp.v1");
        CHECK_R6(cfd >= 0, "p117a: connect");
        uint64_t tid = 0;
        CHECK_R6(enroll_r6(cfd, m, 1u, 200ULL, 0x301u, &tid), "p117a: enroll");
        sleep_ms_r6(35u);

        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 201ULL; ar.challenge = 0x301ULL; ar.template_count = 1u; ar.template_ids[0] = tid;
        CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0u) == 0, "p117a: auth");

        for (int i = 0; i < 80 && m.auth_calls.load() < 2; ++i) sleep_ms_r6(10u);
        EXPECT_R6(m.auth_calls.load() == 2, "p117a: continued to stage-1 reauth despite late 1021");

        struct dijun_fp_async_evt aev {};
        EXPECT_R6(!wait_async_result(cfd, &aev, 80), "p117a: no premature RESULT from suppressed onError(5)");

        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = 0x301u; ae.has_hat = true;
        make_hat_r6(0x301ULL, 0x77u, ae.raw_hat);
        m.emit(ae);
        EXPECT_R6(wait_async_result(cfd, &aev, 1000) && aev.result_or_tip_code == 0,
                  "p117a: AUTH_SUCCEEDED delivered RESULT(0)");

        close(cfd);
        dijun_fp_bridge_destroy(br);
        std::string log = read_text_r6(dlog);
        EXPECT_R6(log.find("cleared_stale_late_workmode") != std::string::npos,
                  "p117a: diag logged cleared_stale_late_workmode");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 17b: cancel() returns -EIO with late 1021 (no err5) -> aborts & clears suppression */
    {
        std::string dir = base + "/p117b";
        std::string sdir = dir + "/st";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);

        MockHal m;
        m.cancel_rc.store(-EIO);
        m.emit_1021_on_cancel.store(true);
        m.emit_err5_on_cancel.store(false);
        auto ops = make_mh_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 10u; cfg.post_enroll_max_wait_ms = 40u;
        cfg.auth_workmode_watchdog_ms = 40u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R6(br != nullptr && dijun_fp_bridge_start(br) == 0, "p117b: start");
        sleep_ms_r6(20u);
        int cfd = connect_seq_r6(dir + "/fp.v1");
        CHECK_R6(cfd >= 0, "p117b: connect");
        uint64_t tid = 0;
        CHECK_R6(enroll_r6(cfd, m, 1u, 210ULL, 0x302u, &tid), "p117b: enroll");
        sleep_ms_r6(35u);

        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 211ULL; ar.challenge = 0x302ULL; ar.template_count = 1u; ar.template_ids[0] = tid;
        CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0u) == 0, "p117b: auth");

        for (int i = 0; i < 80 && m.cancel_calls.load() == 0; ++i) sleep_ms_r6(10u);
        sleep_ms_r6(60u);
        EXPECT_R6(m.auth_calls.load() == 1 && m.reset_calls.load() == 0,
                  "p117b: aborted cleanly on crc!=0 + late 1021");

        /* Emit a real onError(5) -> must NOT be swallowed */
        struct dijun_goodix_hal_evt ee {};
        ee.type = DIJUN_GHAL_EVT_ERROR; ee.code = 5;
        m.emit(ee);
        struct dijun_fp_async_evt aev {};
        EXPECT_R6(wait_async_result(cfd, &aev, 1000) && aev.result_or_tip_code != 0,
                  "p117b: real onError(5) delivered (suppression cleared)");

        close(cfd);
        dijun_fp_bridge_destroy(br);
    }

    /* 17c & 17d: CANCEL and disconnect right after post_valid (paused in replay pointer_down) */
    for (int mode = 0; mode < 2; ++mode) {
        std::string dir = base + (mode == 0 ? "/p117c" : "/p117d");
        std::string sdir = dir + "/st";
        std::string dlog = sdir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

        MockHal m;
        m.block_pdown_at_n.store(2); /* 1st from initial touch, 2nd inside wd_try_replay_pointer_down */
        auto ops = make_mh_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 10u; cfg.post_enroll_max_wait_ms = 40u;
        cfg.auth_workmode_watchdog_ms = 40u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R6(br != nullptr && dijun_fp_bridge_start(br) == 0, "p117cd: start");
        sleep_ms_r6(20u);
        int cfd = connect_seq_r6(dir + "/fp.v1");
        CHECK_R6(cfd >= 0, "p117cd: connect");
        uint64_t tid = 0;
        CHECK_R6(enroll_r6(cfd, m, 1u, 220ULL, 0x303u, &tid), "p117cd: enroll");
        sleep_ms_r6(35u);

        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 221ULL; ar.challenge = 0x303ULL; ar.template_count = 1u; ar.template_ids[0] = tid;
        CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0u) == 0, "p117cd: auth");

        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502; tr.minor_axis = 64u; tr.major_axis = 64u;
        struct dijun_fp_touch_resp tresp {};
        CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_TOUCH_EVENT, 3u, &tr, sizeof(tr), &tresp, sizeof(tresp)) == 0,
                 "p117cd: initial touch down");

        {
            std::unique_lock<std::mutex> lk(m.mu);
            CHECK_R6(m.cv.wait_for(lk, std::chrono::milliseconds(2000), [&]() { return m.in_pdown; }),
                     "p117cd: paused inside replay pointer_down after post_valid");
        }
        int cancel_before = m.cancel_calls.load();
        if (mode == 0) {
            struct dijun_fp_cancel_req can { 221ULL };
            EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_CANCEL, 4u, &can, sizeof(can), nullptr, 0u) == 0,
                      "p117c: CANCEL sent while wd_recovering after post_valid");
        } else {
            close(cfd);
            cfd = -1;
        }
        sleep_ms_r6(40u);
        {
            std::lock_guard<std::mutex> lk(m.mu);
            m.release_pdown = true;
        }
        m.cv.notify_all();

        for (int i = 0; i < 80 && m.cancel_calls.load() <= cancel_before; ++i) sleep_ms_r6(10u);
        EXPECT_R6(m.cancel_calls.load() > cancel_before,
                  mode == 0 ? "p117c: pending cancel flushed on CANCEL"
                            : "p117d: pending cancel flushed on disconnect");
        if (cfd >= 0) close(cfd);
        dijun_fp_bridge_destroy(br);
        std::string log = read_text_r6(dlog);
        EXPECT_R6(log.find("flushed_pending_cancel") != std::string::npos,
                  mode == 0 ? "p117c: diag logged flushed_pending_cancel"
                            : "p117d: diag logged flushed_pending_cancel");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }

    /* 17e & 17f (P1-1): stage-1 cancel() returns 0, late 1021 arrives during failing stage-1
     * reauth (onError(5) not yet arrived) -> must still escalate to stage 2 without hanging
     * or emitting duplicate RESULT callbacks (mode 0: stage-2 succeeds; mode 1: reset fails). */
    for (int mode = 0; mode < 2; ++mode) {
        std::string dir = base + (mode == 0 ? "/p117e" : "/p117f");
        std::string sdir = dir + "/st";
        std::string dlog = sdir + "/diag.log";
        mkdir(dir.c_str(), 0755); mkdir(sdir.c_str(), 0755);
        setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", dlog.c_str(), 1);

        MockHal m;
        m.cancel_rc.store(0);
        m.emit_1021_on_cancel.store(false);
        m.emit_err5_on_cancel.store(false);
        m.auth_fail_at_n.store(2);
        m.emit_1021_on_auth_fail_n.store(2);
        m.reset_rc.store(mode == 0 ? 0 : -EIO);
        auto ops = make_mh_ops(&m);
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = dir.c_str(); cfg.sock_name = "fp.v1"; cfg.state_dir = sdir.c_str();
        cfg.allow_self_uid = true; cfg.test_hal_ops = &ops;
        cfg.post_enroll_settle_ms = 10u; cfg.post_enroll_max_wait_ms = 40u;
        cfg.auth_workmode_watchdog_ms = 40u;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK_R6(br != nullptr && dijun_fp_bridge_start(br) == 0,
                 mode == 0 ? "p117e: start" : "p117f: start");
        sleep_ms_r6(20u);
        int cfd = connect_seq_r6(dir + "/fp.v1");
        CHECK_R6(cfd >= 0, mode == 0 ? "p117e: connect" : "p117f: connect");
        uint64_t tid = 0;
        CHECK_R6(enroll_r6(cfd, m, 1u, mode == 0 ? 230ULL : 240ULL,
                           mode == 0 ? 0x304u : 0x305u, &tid),
                 mode == 0 ? "p117e: enroll" : "p117f: enroll");
        sleep_ms_r6(35u);

        struct dijun_fp_auth_req ar {};
        ar.schedule_id = mode == 0 ? 231ULL : 241ULL;
        ar.challenge = mode == 0 ? 0x304ULL : 0x305ULL;
        ar.template_count = 1u; ar.template_ids[0] = tid;
        CHECK_R6(rpc_simple(cfd, DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar), nullptr, 0u) == 0,
                 mode == 0 ? "p117e: auth" : "p117f: auth");

        if (mode == 0) {
            for (int i = 0; i < 120 && (m.reset_calls.load() < 1 || m.auth_calls.load() < 3); ++i) {
                sleep_ms_r6(10u);
            }
            EXPECT_R6(m.reset_calls.load() == 1 && m.auth_calls.load() == 3,
                      "p117e: escalated to stage-2 reset_session and reauth despite late 1021");

            /* Late onError(5) from canceled stage-1 auth must stay suppressed. */
            struct dijun_goodix_hal_evt ee {};
            ee.type = DIJUN_GHAL_EVT_ERROR; ee.code = 5;
            m.emit(ee);
            struct dijun_fp_async_evt aev {};
            EXPECT_R6(!wait_async_result(cfd, &aev, 80),
                      "p117e: late onError(5) suppressed after stage-2 escalation");

            struct dijun_goodix_hal_evt ae {};
            ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
            ae.hw_fid = 0x304u; ae.has_hat = true;
            make_hat_r6(0x304ULL, 0x88u, ae.raw_hat);
            m.emit(ae);
            EXPECT_R6(wait_async_result(cfd, &aev, 1000) && aev.result_or_tip_code == 0,
                      "p117e: AUTH_SUCCEEDED delivered RESULT(0)");
            EXPECT_R6(!wait_async_result(cfd, &aev, 80),
                      "p117e: zero duplicate RESULT callbacks");
        } else {
            struct dijun_fp_async_evt aev {};
            EXPECT_R6(wait_async_result(cfd, &aev, 2000) && aev.result_or_tip_code != 0,
                      "p117f: stage-2 reset_session failure delivered single async reject");
            EXPECT_R6(m.reset_calls.load() == 1, "p117f: entered stage-2 reset_session");

            struct dijun_goodix_hal_evt ee {};
            ee.type = DIJUN_GHAL_EVT_ERROR; ee.code = 5;
            m.emit(ee);
            EXPECT_R6(!wait_async_result(cfd, &aev, 80),
                      "p117f: late onError(5) produced zero duplicate callback");

            struct dijun_fp_prop_req pq {}; pq.template_count = 1u; pq.template_ids[0] = tid;
            struct dijun_fp_prop_resp pr {};
            EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_PROPERTY, 3u, &pq, sizeof(pq), &pr, sizeof(pr)) == 0 &&
                      pr.remain_attempts == 5, "p117f: remain_attempts not decremented");
            struct dijun_fp_hw_status_resp hs {};
            EXPECT_R6(rpc_simple(cfd, DIJUN_FP_OP_GET_HW_STATUS, 4u, nullptr, 0u, &hs, sizeof(hs)) == 0 &&
                      (hs.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) == 0u,
                      "p117f: ACTIVE_OP cleared after stage-2 reset failure");
        }

        close(cfd);
        dijun_fp_bridge_destroy(br);
        std::string log = read_text_r6(dlog);
        EXPECT_R6(log.find("cleared_stale_late_workmode_after_s1_cancel") != std::string::npos,
                  mode == 0 ? "p117e: diag logged cleared_stale_late_workmode_after_s1_cancel"
                            : "p117f: diag logged cleared_stale_late_workmode_after_s1_cancel");
        unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    }
}

/* ==================== P2: Sock send/recv EINTR Monotonic Deadline ==================== */
static volatile sig_atomic_t g_sig_cnt = 0;
static void on_usr1(int) { g_sig_cnt = g_sig_cnt + 1; }

struct KillerR6 { pthread_t tid; std::atomic<bool> stop{false}; };
static void *killer_r6(void *vp) {
    auto *k = static_cast<KillerR6 *>(vp);
    while (!k->stop.load(std::memory_order_acquire)) {
        (void)pthread_kill(k->tid, SIGUSR1);
        sleep_ms_r6(5u);
    }
    return nullptr;
}

static void test_p2_sock_send_recv_deadline()
{
    struct sigaction sa {}, old {};
    sa.sa_handler = on_usr1;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    CHECK_R6(sigaction(SIGUSR1, &sa, &old) == 0, "p2: sigaction");

    int sv[2] = { -1, -1 };
    CHECK_R6(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "p2: socketpair");
    int small_buf = 4096;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));

    /* Fill send queue non-blockingly so next send blocks */
    std::vector<uint8_t> chunk(2048u, 0xABu);
    int fl = fcntl(sv[0], F_GETFL, 0);
    fcntl(sv[0], F_SETFL, fl | O_NONBLOCK);
    int filled = 0;
    for (int i = 0; i < 4096; ++i) {
        if (send(sv[0], chunk.data(), chunk.size(), MSG_DONTWAIT) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        }
        filled++;
    }
    fcntl(sv[0], F_SETFL, fl);
    EXPECT_R6(filled > 0, "p2: filled SEQPACKET buffer");

    setenv("DIJUN_FP_SEND_TIMEOUT_MS", "150", 1);
    g_sig_cnt = 0;
    KillerR6 ka{}; ka.tid = pthread_self();
    pthread_t kth{};
    CHECK_R6(pthread_create(&kth, nullptr, killer_r6, &ka) == 0, "p2: start killer");

    uint64_t t0 = mono_ms_r6();
    int src = dijun_fp_sock_send(sv[0], DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_GET_PROPERTY,
                                 1u, chunk.data(), static_cast<uint32_t>(chunk.size()));
    uint64_t dt_s = mono_ms_r6() - t0;
    ka.stop.store(true, std::memory_order_release);
    pthread_join(kth, nullptr);
    unsetenv("DIJUN_FP_SEND_TIMEOUT_MS");
    EXPECT_R6(src == -ETIMEDOUT && dt_s >= 100ULL && dt_s <= 600ULL,
              "p2: send timed out monotonically under SIGUSR1 storm");
    EXPECT_R6(g_sig_cnt >= 5, "p2: SIGUSR1 delivered during send");

    /* Bounded recv under SIGUSR1 storm */
    g_sig_cnt = 0;
    ka.stop.store(false, std::memory_order_release);
    CHECK_R6(pthread_create(&kth, nullptr, killer_r6, &ka) == 0, "p2: start killer recv");
    struct dijun_sc_hdr rh {};
    uint8_t buf[64];
    t0 = mono_ms_r6();
    int rrc = dijun_fp_sock_recv(sv[0], &rh, buf, sizeof(buf), 150);
    uint64_t dt_r = mono_ms_r6() - t0;
    ka.stop.store(true, std::memory_order_release);
    pthread_join(kth, nullptr);
    EXPECT_R6(rrc == -ETIMEDOUT && dt_r >= 100ULL && dt_r <= 600ULL,
              "p2: recv timed out monotonically under SIGUSR1 storm");

    close(sv[0]); close(sv[1]);
    (void)sigaction(SIGUSR1, &old, nullptr);
}

int main(int argc, char **argv)
{
    std::string base = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    std::signal(SIGPIPE, SIG_IGN);
    int fd0 = count_open_fds_r6();

    test_p02a_binder_refcount_stress(base);
    test_p02b_wd_recovering_4sites(base);
    test_p116_stage2_fail_and_reprobe(base);
    test_p117_stage1_race_and_pending_cancel(base);
    test_p2_sock_send_recv_deadline();

    int fd1 = count_open_fds_r6();
    int fd_delta = fd1 - fd0;
    EXPECT_R6(fd_delta == 0, "fd_delta == 0");

    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("TEST_R8R6_FP_P02_P116_P117 pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
