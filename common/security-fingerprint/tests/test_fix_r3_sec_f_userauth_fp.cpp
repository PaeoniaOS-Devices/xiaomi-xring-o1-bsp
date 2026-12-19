/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_sec_f_userauth_fp.cpp - Adversarial & TSan regression suite for:
 *   4(a): Goodix AIDL signed int32_t enrollmentId preservation (normalize_aidl_fid &
 *         real aidl_cb_on_transact via dijun_goodix_hal_set_test_binder_ndk for
 *         ENROLL_PROGRESS, AUTH_SUCCEEDED, ENROLLMENTS_ENUM, ENROLLMENTS_REMOVED),
 *         eid == 0 Fail-Closed, end-to-end dijun_fp_sidecar_bridge enroll with
 *         hw_fid = 0xDEADBEEF vs 0, non-reentrant callback check (revoke_challenge/cancel
 *         MUST NOT run inside Binder callback thread; dispatched async via wake_pipe),
 *         bounded dijun_goodix_hal_close timeout + deferred_free (zero UAF/leak/race),
 *         and non-blocking dijun_fp_sock_client full-backlog -EAGAIN + send timeout.
 *   4(b): UserAuthInterfaceStageB 2PC PIN update:
 *         - normal commit: DeleteCredential(100, oldCredId=1, token) returns 0 (not 10!)
 *         - 2PC rollback: deleting uncommitted new PIN restores pending old PIN & pinSubType
 *         - deleting sole committed PIN clears user cleanly (no phantom restore)
 *         - back-to-back uncommitted updates prune prior abandoned PIN
 *         - DB reload persistence preserves pending old (isAbandoned=1) + new (isAbandoned=0)
 *         - Fail-Closed negative cases: empty token, 1-byte tampered HMAC, cross-user token,
 *           SaveDbLocked failure (read-only dir) full rollback incl. secureUid & pinSubType
 *         - 8-thread concurrent TSan stress
 */
#include "dijun_fp_crypto.h"
#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "goodix_us_hal_client.h"
#include "user_auth/v4_1/iuser_auth_interface.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#define DIJUN_STAGEB_HOST_TEST 1
#include "../user-auth-bridge/user_auth_interface_service_4_1.cpp"

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_U(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R3F_UF_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_u() {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static uint64_t mono_ms_u() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_u(int ms) {
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void rm_tree_u(const std::string &path) {
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path.c_str(), 0755);
        DIR *d = opendir(path.c_str());
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != nullptr) {
                if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
                rm_tree_u(path + "/" + de->d_name);
            }
            closedir(d);
        }
        rmdir(path.c_str());
    } else {
        (void)chmod(path.c_str(), 0644);
        unlink(path.c_str());
    }
}

static bool write_text_u(const std::string &path, const std::string &s) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = write(fd, s.data(), s.size());
    close(fd);
    return w == static_cast<ssize_t>(s.size());
}

/* ============================================================================
 * Minimal Fake libbinder_ndk to drive REAL aidl_cb_on_transact & deferred_free
 * ============================================================================ */
struct AIBinder_Class {
    std::string desc;
    void *(*onCreate)(void *);
    void (*onDestroy)(void *);
    int32_t (*onTransact)(AIBinder *, uint32_t, const AParcel *, AParcel *);
};

struct AIBinder {
    const AIBinder_Class *clazz = nullptr;
    void *user_data = nullptr;
    std::atomic<int> refs{1};
    int kind = 0; /* 1=fp_svc, 2=session, 3=cb */
};

struct AParcel {
    std::vector<uint8_t> buf;
    mutable size_t pos = 0;
    AIBinder *binder_val = nullptr;
};

struct AStatus {
    bool ok = true;
};

struct FakeBinderState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<AIBinder_Class *> classes;
    AIBinder *last_cb_binder = nullptr;
    int32_t (*cb_on_transact)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    std::atomic<int> session_close_tx{0};
};

static FakeBinderState g_fb;

static void fb_put_raw(AParcel *p, const void *src, size_t n) {
    const auto *b = static_cast<const uint8_t *>(src);
    p->buf.insert(p->buf.end(), b, b + n);
}
static int32_t fb_get_raw(const AParcel *p, void *dst, size_t n) {
    if (p->pos + n > p->buf.size()) return -EINVAL;
    std::memcpy(dst, p->buf.data() + p->pos, n);
    p->pos += n;
    return 0;
}

static AIBinder *fb_checkService(const char *inst) {
    if (inst && std::strstr(inst, "IFingerprint/default") != nullptr) {
        auto *b = new AIBinder();
        b->kind = 1;
        return b;
    }
    return nullptr;
}
static void fb_startThreadPool(void) {}
static AIBinder_Class *fb_Class_define(
    const char *desc,
    void *(*onCreate)(void *),
    void (*onDestroy)(void *),
    int32_t (*onTransact)(AIBinder *, uint32_t, const AParcel *, AParcel *)) {
    auto *c = new AIBinder_Class{desc ? desc : "", onCreate, onDestroy, onTransact};
    pthread_mutex_lock(&g_fb.mu);
    g_fb.classes.push_back(c);
    if (desc && std::strstr(desc, "ISessionCallback") != nullptr) {
        g_fb.cb_on_transact = onTransact;
    }
    pthread_mutex_unlock(&g_fb.mu);
    return c;
}
static bool fb_associateClass(AIBinder *b, const AIBinder_Class *c) {
    if (!b || !c) return false;
    b->clazz = c;
    return true;
}
static void fb_markVintfStability(AIBinder *) {}
static AIBinder *fb_AIBinder_new(const AIBinder_Class *c, void *args) {
    auto *b = new AIBinder();
    b->clazz = c;
    b->kind = 3;
    b->user_data = (c && c->onCreate) ? c->onCreate(args) : args;
    pthread_mutex_lock(&g_fb.mu);
    if (g_fb.last_cb_binder) {
        if (g_fb.last_cb_binder->refs.fetch_sub(1) == 1) delete g_fb.last_cb_binder;
    }
    b->refs.fetch_add(1);
    g_fb.last_cb_binder = b;
    pthread_mutex_unlock(&g_fb.mu);
    return b;
}
static void fb_decStrong(AIBinder *b) {
    if (!b) return;
    if (b->refs.fetch_sub(1) == 1) {
        if (b->clazz && b->clazz->onDestroy) b->clazz->onDestroy(b->user_data);
        delete b;
    }
}
static int32_t fb_prepareTransaction(AIBinder *, AParcel **in) {
    *in = new AParcel();
    return 0;
}
static void fb_AParcel_delete(AParcel *p) { delete p; }
static int32_t fb_readStatusHeader(const AParcel *, AStatus **st) {
    *st = new AStatus{true};
    return 0;
}
static int32_t fb_writeStatusHeader(AParcel *, const AStatus *) { return 0; }
static AStatus *fb_AStatus_newOk(void) { return new AStatus{true}; }
static bool fb_AStatus_isOk(const AStatus *s) { return s && s->ok; }
static int32_t fb_AStatus_getStatus(const AStatus *) { return 0; }
static int32_t fb_AStatus_getExceptionCode(const AStatus *) { return 0; }
static int32_t fb_AStatus_getServiceSpecificError(const AStatus *) { return 0; }
static void fb_AStatus_delete(AStatus *s) { delete s; }
static int32_t fb_writeInt32(AParcel *p, int32_t v) { fb_put_raw(p, &v, 4); return 0; }
static int32_t fb_writeInt64(AParcel *p, int64_t v) { fb_put_raw(p, &v, 8); return 0; }
static int32_t fb_writeFloat(AParcel *p, float v) { fb_put_raw(p, &v, 4); return 0; }
static int32_t fb_writeByte(AParcel *p, int8_t v) { fb_put_raw(p, &v, 1); return 0; }
static int32_t fb_writeByteArray(AParcel *p, const int8_t *d, int32_t len) {
    fb_put_raw(p, &len, 4);
    if (len > 0 && d) fb_put_raw(p, d, static_cast<size_t>(len));
    return 0;
}
static int32_t fb_writeStrongBinder(AParcel *p, AIBinder *b) {
    p->binder_val = b;
    return 0;
}
static int32_t fb_readInt32(const AParcel *p, int32_t *v) { return fb_get_raw(p, v, 4); }
static int32_t fb_readInt64(const AParcel *p, int64_t *v) { return fb_get_raw(p, v, 8); }
static int32_t fb_readByte(const AParcel *p, int8_t *v) { return fb_get_raw(p, v, 1); }
static int32_t fb_readByteArray(const AParcel *p, void *ad,
                                bool (*alloc)(void *, int32_t, int8_t **)) {
    int32_t len = 0;
    if (fb_get_raw(p, &len, 4) != 0) return -EINVAL;
    int8_t *dst = nullptr;
    if (!alloc(ad, len, &dst)) return -ENOMEM;
    if (len > 0 && dst) return fb_get_raw(p, dst, static_cast<size_t>(len));
    return 0;
}
static int32_t fb_readStrongBinder(const AParcel *p, AIBinder **b) {
    *b = p->binder_val;
    if (*b) (*b)->refs.fetch_add(1);
    return 0;
}
static int32_t fb_getDataPosition(const AParcel *p) { return static_cast<int32_t>(p->pos); }
static int32_t fb_setDataPosition(const AParcel *p, int32_t pos) {
    if (pos < 0 || static_cast<size_t>(pos) > p->buf.size()) return -EINVAL;
    p->pos = static_cast<size_t>(pos);
    return 0;
}
static int32_t fb_transact(AIBinder *b, uint32_t code, AParcel **in, AParcel **out, uint32_t) {
    if (in && *in) { delete *in; *in = nullptr; }
    auto *resp = new AParcel();
    if (b && b->kind == 1 && code == OS4_FP_AIDL_TX_CREATE_SESSION) {
        auto *sess = new AIBinder();
        sess->kind = 2;
        resp->binder_val = sess;
        /* ownership passed via readStrongBinder increment; release our ref on resp delete:
         * keep refs=0 base? Simpler: create with refs=0 so readStrongBinder gives 1. */
        sess->refs.store(0);
    } else if (b && b->kind == 2 && code == OS4_FP_SESS_TX_CLOSE) {
        g_fb.session_close_tx.fetch_add(1);
    }
    *out = resp;
    return 0;
}

static const struct dijun_binder_ndk_test_ops kFakeBinderOps = {
    fb_checkService, fb_startThreadPool, fb_Class_define, fb_associateClass,
    fb_markVintfStability, fb_AIBinder_new, fb_decStrong, fb_prepareTransaction,
    fb_transact, fb_AParcel_delete, fb_readStatusHeader, fb_writeStatusHeader,
    fb_AStatus_newOk, fb_AStatus_isOk, fb_AStatus_getStatus, fb_AStatus_getExceptionCode,
    fb_AStatus_getServiceSpecificError, fb_AStatus_delete, fb_writeInt32, fb_writeInt64,
    fb_writeFloat, fb_writeByte, fb_writeByteArray, fb_writeStrongBinder,
    fb_readInt32, fb_readInt64, fb_readByte, fb_readByteArray, fb_readStrongBinder,
    fb_getDataPosition, fb_setDataPosition,
};

struct AidlEvtLog {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t  cv = PTHREAD_COND_INITIALIZER;
    std::vector<struct dijun_goodix_hal_evt> evts;
    bool block_next = false;
    bool inside_blocked = false;
    bool release_blocked = false;
};

static void on_aidl_test_evt(void *ctx, const struct dijun_goodix_hal_evt *ev) {
    auto *l = static_cast<AidlEvtLog *>(ctx);
    pthread_mutex_lock(&l->mu);
    l->evts.push_back(*ev);
    if (l->block_next) {
        l->block_next = false;
        l->inside_blocked = true;
        pthread_cond_broadcast(&l->cv);
        while (!l->release_blocked) {
            pthread_cond_wait(&l->cv, &l->mu);
        }
    }
    pthread_mutex_unlock(&l->mu);
}

struct BlockedCbArg {
    AIBinder *cb_binder;
    int32_t (*on_tx)(AIBinder *, uint32_t, const AParcel *, AParcel *);
};

static void *blocked_cb_thread(void *arg) {
    auto *a = static_cast<BlockedCbArg *>(arg);
    AParcel in, out;
    fb_writeInt32(&in, -0x12345678);
    fb_writeInt32(&in, 0);
    (void)a->on_tx(a->cb_binder, OS4_FP_CB_TX_ENROLL_PROGRESS, &in, &out);
    return nullptr;
}

static void test_4a_aidl_signed_fid_and_deferred_free(const std::string &work) {
    /* Direct helper verification */
    CHECK_U(dijun_goodix_normalize_aidl_fid(0) == 0u, "fid 0 -> 0 (Fail-Closed)");
    CHECK_U(dijun_goodix_normalize_aidl_fid(1) == 1u, "fid 1 -> 1");
    CHECK_U(dijun_goodix_normalize_aidl_fid(-1) == 0xFFFFFFFFu, "fid -1 -> 0xFFFFFFFF");
    CHECK_U(dijun_goodix_normalize_aidl_fid(INT32_MIN) == 0x80000000u, "fid INT32_MIN -> 0x80000000");
    CHECK_U(dijun_goodix_normalize_aidl_fid(static_cast<int32_t>(0xDEADBEEFu)) == 0xDEADBEEFu,
            "fid 0xDEADBEEF preserved");

    /* Drive REAL aidl_cb_on_transact via dijun_goodix_hal_set_test_binder_ndk */
    dijun_goodix_hal_set_test_binder_ndk(&kFakeBinderOps, 3768);
    AidlEvtLog log;
    struct dijun_goodix_hal_cfg cfg {};
    cfg.store_dir = work.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&cfg, on_aidl_test_evt, &log);
    CHECK_U(h != nullptr && dijun_goodix_hal_ifp_online(h), "open fake AIDL goodix hal");
    CHECK_U(g_fb.last_cb_binder != nullptr && g_fb.cb_on_transact != nullptr, "captured cb_binder");

    if (h && g_fb.last_cb_binder && g_fb.cb_on_transact) {
        int32_t neg_ids[3] = { -1, INT32_MIN, -0x12345678 };
        uint32_t exp_ids[3] = { 0xFFFFFFFFu, 0x80000000u, static_cast<uint32_t>(-0x12345678) };

        /* 1. OS4_FP_CB_TX_ENROLL_PROGRESS with negative int32_t & 0 */
        for (int i = 0; i < 3; ++i) {
            AParcel in, out;
            fb_writeInt32(&in, neg_ids[i]);
            fb_writeInt32(&in, 0);
            g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_ENROLL_PROGRESS, &in, &out);
            CHECK_U(!log.evts.empty() &&
                    log.evts.back().type == DIJUN_GHAL_EVT_ENROLL_PROGRESS &&
                    log.evts.back().hw_fid == exp_ids[i] &&
                    log.evts.back().remaining == 0u,
                    "ENROLL_PROGRESS preserves negative int32_t eid");
        }
        {
            AParcel in, out;
            fb_writeInt32(&in, 0);
            fb_writeInt32(&in, 0);
            g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_ENROLL_PROGRESS, &in, &out);
            CHECK_U(log.evts.back().hw_fid == 0u, "ENROLL_PROGRESS eid=0 stays 0");
        }

        /* 2. OS4_FP_CB_TX_AUTH_SUCCEEDED with negative int32_t & 0 (Fail-Closed) */
        int8_t mac[32];
        std::memset(mac, 0x5A, sizeof(mac));
        for (int i = 0; i < 3; ++i) {
            AParcel in, out;
            fb_writeInt32(&in, neg_ids[i]);
            fb_writeInt32(&in, 1); /* has_hat */
            fb_writeInt32(&in, 84);
            fb_writeInt64(&in, 0x11223344LL);
            fb_writeInt64(&in, 100LL);
            fb_writeInt64(&in, 200LL);
            fb_writeInt32(&in, 2);
            fb_writeInt32(&in, 1); /* ts_non_null */
            fb_writeInt32(&in, 12);
            fb_writeInt64(&in, 1234567LL);
            fb_writeByteArray(&in, mac, 32);
            g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_AUTH_SUCCEEDED, &in, &out);
            CHECK_U(log.evts.back().type == DIJUN_GHAL_EVT_AUTH_SUCCEEDED &&
                    log.evts.back().hw_fid == exp_ids[i] &&
                    log.evts.back().has_hat,
                    "AUTH_SUCCEEDED preserves negative int32_t eid");
        }
        {
            AParcel in, out;
            fb_writeInt32(&in, 0);
            fb_writeInt32(&in, 1);
            fb_writeInt32(&in, 84);
            fb_writeInt64(&in, 0x11223344LL);
            fb_writeInt64(&in, 100LL);
            fb_writeInt64(&in, 200LL);
            fb_writeInt32(&in, 2);
            fb_writeInt32(&in, 1);
            fb_writeInt32(&in, 12);
            fb_writeInt64(&in, 1234567LL);
            fb_writeByteArray(&in, mac, 32);
            g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_AUTH_SUCCEEDED, &in, &out);
            CHECK_U(log.evts.back().type == DIJUN_GHAL_EVT_AUTH_FAILED,
                    "AUTH_SUCCEEDED eid=0 Fail-Closed -> AUTH_FAILED");
        }

        /* 3. OS4_FP_CB_TX_ENROLLMENTS_ENUM preserves negative int32_t and drops 0 */
        {
            AParcel in, out;
            fb_writeInt32(&in, 4);
            fb_writeInt32(&in, -1);
            fb_writeInt32(&in, 0);
            fb_writeInt32(&in, INT32_MIN);
            fb_writeInt32(&in, -0x12345678);
            g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_ENROLLMENTS_ENUM, &in, &out);
            CHECK_U(log.evts.back().type == DIJUN_GHAL_EVT_ENUMERATED &&
                    log.evts.back().enum_count == 3u &&
                    log.evts.back().enum_fids[0] == 0xFFFFFFFFu &&
                    log.evts.back().enum_fids[1] == 0x80000000u &&
                    log.evts.back().enum_fids[2] == static_cast<uint32_t>(-0x12345678),
                    "ENROLLMENTS_ENUM preserves all negative fids and skips 0");
        }

        /* 4. OS4_FP_CB_TX_ENROLLMENTS_REMOVED preserves negative int32_t */
        {
            size_t before = log.evts.size();
            AParcel in, out;
            fb_writeInt32(&in, 3);
            fb_writeInt32(&in, -1);
            fb_writeInt32(&in, 0);
            fb_writeInt32(&in, INT32_MIN);
            g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_ENROLLMENTS_REMOVED, &in, &out);
            CHECK_U(log.evts.size() == before + 2u &&
                    log.evts[before].type == DIJUN_GHAL_EVT_REMOVED &&
                    log.evts[before].hw_fid == 0xFFFFFFFFu &&
                    log.evts[before + 1u].hw_fid == 0x80000000u,
                    "ENROLLMENTS_REMOVED preserves all negative fids and skips 0");
        }

        /* 5. Bounded dijun_goodix_hal_close timeout + deferred_free (zero hang, zero UAF/leak) */
        setenv("DIJUN_FP_CLOSE_DRAIN_MS", "50", 1);
        g_fb.session_close_tx.store(0);
        pthread_mutex_lock(&log.mu);
        log.block_next = true;
        log.inside_blocked = false;
        log.release_blocked = false;
        pthread_mutex_unlock(&log.mu);

        AIBinder *held_cb = g_fb.last_cb_binder;
        held_cb->refs.fetch_add(1);
        BlockedCbArg barg{ held_cb, g_fb.cb_on_transact };
        pthread_t cth = 0;
        CHECK_U(pthread_create(&cth, nullptr, blocked_cb_thread, &barg) == 0, "spawn blocked cb thread");

        pthread_mutex_lock(&log.mu);
        while (!log.inside_blocked) pthread_cond_wait(&log.cv, &log.mu);
        pthread_mutex_unlock(&log.mu);

        uint64_t t0 = mono_ms_u();
        dijun_goodix_hal_close(h);
        uint64_t elapsed = mono_ms_u() - t0;
        CHECK_U(elapsed >= 35ULL && elapsed < 1000ULL, "hal_close returns bounded on stuck callback");
        CHECK_U(g_fb.session_close_tx.load() == 0, "deferred_free skips reentrant binder close tx");

        /* Now release the stuck callback thread; it must cleanly deferred-free h with zero UAF/leak */
        pthread_mutex_lock(&log.mu);
        log.release_blocked = true;
        pthread_cond_broadcast(&log.cv);
        pthread_mutex_unlock(&log.mu);
        (void)pthread_join(cth, nullptr);

        /* 6. Stale cb_binder from deferred-freed hal_v1 MUST NOT hijack hal_v2 (BUG4) */
        AidlEvtLog log2;
        struct dijun_goodix_hal *h2 = dijun_goodix_hal_open(&cfg, on_aidl_test_evt, &log2);
        CHECK_U(h2 != nullptr && dijun_goodix_hal_ifp_online(h2) &&
                g_fb.last_cb_binder != nullptr && g_fb.last_cb_binder != held_cb,
                "open hal_v2 with distinct cb_binder");
        if (h2 && g_fb.cb_on_transact) {
            AParcel sin, sout;
            fb_writeInt32(&sin, -0x22222222);
            fb_writeInt32(&sin, 0);
            int32_t stale_rc =
                g_fb.cb_on_transact(held_cb, OS4_FP_CB_TX_ENROLL_PROGRESS, &sin, &sout);
            CHECK_U(stale_rc != 0 && log2.evts.empty(),
                    "stale hal_v1 cb_binder rejected and zero events delivered to hal_v2");

            AParcel gin, gout;
            fb_writeInt32(&gin, -0x33333333);
            fb_writeInt32(&gin, 0);
            int32_t good_rc =
                g_fb.cb_on_transact(g_fb.last_cb_binder, OS4_FP_CB_TX_ENROLL_PROGRESS, &gin, &gout);
            CHECK_U(good_rc == 0 && log2.evts.size() == 1u &&
                    log2.evts.back().hw_fid == static_cast<uint32_t>(-0x33333333),
                    "fresh hal_v2 cb_binder accepted");
        }
        if (h2) {
            dijun_goodix_hal_close(h2);
        }
        fb_decStrong(held_cb);
        unsetenv("DIJUN_FP_CLOSE_DRAIN_MS");
    }

    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
    pthread_mutex_lock(&g_fb.mu);
    if (g_fb.last_cb_binder) {
        fb_decStrong(g_fb.last_cb_binder);
        g_fb.last_cb_binder = nullptr;
    }
    for (auto *c : g_fb.classes) {
        delete c;
    }
    g_fb.classes.clear();
    g_fb.cb_on_transact = nullptr;
    pthread_mutex_unlock(&g_fb.mu);
}

/* ============================================================================
 * 4(a) End-to-end bridge: hw_fid=0xDEADBEEF, hw_fid=0 reject, non-reentrant cb
 * ============================================================================ */
struct AsyncMockHal {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<uint32_t> next_fid{0xDEADBEEFu};
    std::atomic<int> in_cb_thread{0};
    std::atomic<int> reentrant_violation{0};
    std::atomic<int> revoke_calls{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<bool> manual_mode{false};
    std::atomic<uint64_t> next_chal{0x55AA112233445566ULL};
    std::atomic<uint64_t> active_chal{0ULL};
    std::atomic<int> active_chal_revoked{0};
    uint64_t last_chal = 0x55AA112233445566ULL;
};

static int am_open(void *ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx) {
    auto *m = static_cast<AsyncMockHal *>(ctx);
    pthread_mutex_lock(&m->mu);
    m->cb = cb; m->cb_ctx = cb_ctx;
    pthread_mutex_unlock(&m->mu);
    return 0;
}
static void am_close(void *ctx) {
    auto *m = static_cast<AsyncMockHal *>(ctx);
    pthread_mutex_lock(&m->mu);
    m->cb = nullptr; m->cb_ctx = nullptr;
    pthread_mutex_unlock(&m->mu);
}
static uint64_t am_gen_chal(void *ctx) {
    auto *m = static_cast<AsyncMockHal *>(ctx);
    if (m->manual_mode.load(std::memory_order_acquire)) {
        uint64_t c = m->next_chal.fetch_add(1ULL, std::memory_order_acq_rel);
        m->active_chal.store(c, std::memory_order_release);
        return c;
    }
    return m->last_chal;
}
static int am_revoke_chal(void *ctx, uint64_t chal) {
    auto *m = static_cast<AsyncMockHal *>(ctx);
    if (m->in_cb_thread.load(std::memory_order_acquire) != 0) {
        m->reentrant_violation.fetch_add(1);
    }
    if (m->manual_mode.load(std::memory_order_acquire) &&
        chal != 0ULL && chal == m->active_chal.load(std::memory_order_acquire)) {
        m->active_chal_revoked.fetch_add(1, std::memory_order_acq_rel);
    }
    m->revoke_calls.fetch_add(1);
    return 0;
}
static int am_cancel(void *ctx) {
    auto *m = static_cast<AsyncMockHal *>(ctx);
    if (m->in_cb_thread.load(std::memory_order_acquire) != 0) {
        m->reentrant_violation.fetch_add(1);
    }
    m->cancel_calls.fetch_add(1);
    return 0;
}
static int am_mint_hat(void *, uint64_t chal, uint8_t out_hat[69]) {
    std::memset(out_hat, 0, 69u);
    std::memcpy(out_hat + 1u, &chal, 8u);
    std::memset(out_hat + 37u, 0x3C, 32u);
    return 0;
}
static bool am_is_alive(void *) { return true; }

static void *am_emit_enroll_thread(void *arg) {
    auto *m = static_cast<AsyncMockHal *>(arg);
    sleep_ms_u(15);
    pthread_mutex_lock(&m->mu);
    dijun_goodix_hal_evt_cb cb = m->cb;
    void *cctx = m->cb_ctx;
    pthread_mutex_unlock(&m->mu);
    if (!cb) return nullptr;

    struct dijun_goodix_hal_evt ev {};
    ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
    ev.hw_fid = m->next_fid.load();
    ev.remaining = 0u;
    m->in_cb_thread.fetch_add(1, std::memory_order_acq_rel);
    cb(cctx, &ev);
    /* During the ENTIRE callback invocation, revoke_challenge & cancel MUST NOT be called! */
    m->in_cb_thread.fetch_sub(1, std::memory_order_acq_rel);
    return nullptr;
}

static int am_enroll(void *ctx, const uint8_t[69], uint32_t, uint32_t) {
    auto *m = static_cast<AsyncMockHal *>(ctx);
    if (m->manual_mode.load(std::memory_order_acquire)) {
        return 0;
    }
    pthread_t th = 0;
    if (pthread_create(&th, nullptr, am_emit_enroll_thread, ctx) != 0) return -EAGAIN;
    pthread_detach(th);
    return 0;
}

static int seq_rpc_enroll(const std::string &sock_path, uint64_t sched_id,
                          struct dijun_fp_async_evt *out_ev) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path.c_str());
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        int e = -errno; close(fd); return e;
    }
    struct dijun_fp_enroll_req req {};
    req.schedule_id = sched_id;
    req.user_id = 100u;
    req.total_steps = 1u;
    req.challenge = 0xCAFE0001ULL + sched_id;
    int rc = dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 1u,
                                &req, sizeof(req));
    if (rc != 0) { close(fd); return rc; }
    bool got_evt = false;
    for (int i = 0; i < 8 && !got_evt; ++i) {
        struct dijun_sc_hdr hdr {};
        uint8_t buf[512];
        rc = dijun_fp_sock_recv(fd, &hdr, buf, sizeof(buf), 1500);
        if (rc != 0) break;
        if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT && hdr.payload_len >= sizeof(*out_ev)) {
            struct dijun_fp_async_evt ev {};
            std::memcpy(&ev, buf, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT) {
                *out_ev = ev;
                got_evt = true;
            }
        }
    }
    close(fd);
    return got_evt ? 0 : -ETIMEDOUT;
}

static void test_4a_bridge_async_revoke_and_nonblock_sock(const std::string &work) {
    std::string sdir = work + "/fp_state";
    std::string mconf = work + "/fp_mode.conf";
    std::string bcap = work + "/bat_cap";
    mkdir(sdir.c_str(), 0700);
    write_text_u(mconf, "blind_unlock=1\nlow_bat_cutoff_pct=15\nhaptic_ms=12\n");
    write_text_u(bcap, "80\n");

    AsyncMockHal mhal;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mhal;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = 3768;
    tops.open_hal = am_open;
    tops.close_hal = am_close;
    tops.enroll = am_enroll;
    tops.cancel = am_cancel;
    tops.generate_challenge = am_gen_chal;
    tops.revoke_challenge = am_revoke_chal;
    tops.mint_gatekeeper_hat = am_mint_hat;
    tops.is_alive = am_is_alive;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = work.c_str();
    bcfg.sock_name = "fp_r3f.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.fp_mode_conf_path = mconf.c_str();
    bcfg.battery_cap_path = bcap.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_U(br != nullptr && dijun_fp_bridge_start(br) == 0, "start fp bridge");
    std::string spath = work + "/fp_r3f.v1";

    /* 1. hw_fid = 0xDEADBEEF (negative int32_t) succeeds, emits non-zero 69B HAT, async revoke */
    mhal.next_fid.store(0xDEADBEEFu);
    mhal.revoke_calls.store(0);
    mhal.reentrant_violation.store(0);
    struct dijun_fp_async_evt ev {};
    CHECK_U(seq_rpc_enroll(spath, 5001ULL, &ev) == 0, "enroll 0xDEADBEEF RPC ok");
    CHECK_U(ev.result_or_tip_code == 0 && ev.template_id != 0ULL, "0xDEADBEEF enrolled ok");
    bool hmac_nz = false;
    for (size_t i = 0; i < 32u; ++i) {
        if (ev.auth_token.hmac[i] != 0u) { hmac_nz = true; break; }
    }
    CHECK_U(hmac_nz, "0xDEADBEEF emitted non-zero 69B HAT HMAC");

    /* Wait up to 500ms for wake_pipe to drive async revoke_challenge on event loop thread */
    for (int i = 0; i < 50 && mhal.revoke_calls.load() == 0; ++i) sleep_ms_u(10);
    CHECK_U(mhal.reentrant_violation.load() == 0, "ZERO reentrant revoke/cancel inside cb thread");
    CHECK_U(mhal.revoke_calls.load() >= 1, "async revoke_challenge executed via wake_pipe");

    /* 2. hw_fid = 0 still strictly Fail-Closed rejected, still async cleanup (zero reentrancy) */
    int rev_before = mhal.revoke_calls.load();
    mhal.next_fid.store(0u);
    std::memset(&ev, 0, sizeof(ev));
    CHECK_U(seq_rpc_enroll(spath, 5002ULL, &ev) == 0, "enroll hw_fid=0 RPC completed");
    CHECK_U(ev.result_or_tip_code != 0 && ev.template_id == 0ULL, "hw_fid=0 Fail-Closed rejected");
    for (int i = 0; i < 50 && mhal.revoke_calls.load() == rev_before; ++i) sleep_ms_u(10);
    CHECK_U(mhal.reentrant_violation.load() == 0, "hw_fid=0 ZERO reentrant revoke/cancel");
    CHECK_U(mhal.revoke_calls.load() > rev_before, "hw_fid=0 async revoke_challenge executed");

    /* 2b. Cross-operation race regression (BUG1): op1 completion callback racing with
     * back-to-back op2 ENROLL_START on same poll() batch MUST NOT revoke op2's challenge. */
    mhal.manual_mode.store(true, std::memory_order_release);
    mhal.active_chal_revoked.store(0, std::memory_order_release);
    {
        struct sockaddr_un caddr {};
        caddr.sun_family = AF_UNIX;
        std::snprintf(caddr.sun_path, sizeof(caddr.sun_path), "%s", spath.c_str());
        int f1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        int f2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        bool both_ok = (f1 >= 0 && f2 >= 0 &&
                        connect(f1, reinterpret_cast<struct sockaddr *>(&caddr), sizeof(caddr)) == 0 &&
                        connect(f2, reinterpret_cast<struct sockaddr *>(&caddr), sizeof(caddr)) == 0);
        CHECK_U(both_ok, "connect dual client sockets for op_gen race test");
        if (both_ok) {
            auto send_enr = [](int fd, uint64_t sid) {
                struct dijun_fp_enroll_req req {};
                req.schedule_id = sid;
                req.challenge = sid ^ 0xA5A5A5A5ULL;
                req.user_id = 100u;
                req.total_steps = 4u;
                struct dijun_sc_hdr hdr {};
                hdr.magic = DIJUN_SC_MAGIC;
                hdr.version = DIJUN_SC_VERSION;
                hdr.subsys = DIJUN_SUBSYS_FP;
                hdr.msg_type = DIJUN_MSG_REQ;
                hdr.opcode = DIJUN_FP_OP_ENROLL_START;
                hdr.req_id = static_cast<uint32_t>(sid);
                hdr.payload_len = sizeof(req);
                struct iovec iov[2] = { { &hdr, sizeof(hdr) }, { &req, sizeof(req) } };
                struct msghdr msg {};
                msg.msg_iov = iov;
                msg.msg_iovlen = 2;
                (void)sendmsg(fd, &msg, MSG_NOSIGNAL);
            };
            auto drain_fd = [](int fd) {
                uint8_t buf[512];
                while (recv(fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) {}
            };
            sleep_ms_u(25);
            for (int iter = 0; iter < 15; ++iter) {
                uint64_t s1 = 7000ULL + static_cast<uint64_t>(iter) * 2ULL;
                uint64_t s2 = s1 + 1ULL;
                send_enr(f1, s1);
                sleep_ms_u(10);
                uint64_t c1 = mhal.active_chal.load(std::memory_order_acquire);
                mhal.active_chal.store(0ULL, std::memory_order_release);
                pthread_mutex_lock(&mhal.mu);
                dijun_goodix_hal_evt_cb cb = mhal.cb;
                void *cctx = mhal.cb_ctx;
                pthread_mutex_unlock(&mhal.mu);
                struct dijun_goodix_hal_evt fin {};
                fin.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
                fin.hw_fid = 0x90000001u + static_cast<uint32_t>(iter);
                fin.remaining = 0u;
                if (cb) cb(cctx, &fin);
                /* Immediately queue op2 without waiting for op1 async cleanup */
                send_enr(f2, s2);
                sleep_ms_u(20);
                /* Complete op2 after allowing loop top to run */
                uint64_t c2 = mhal.active_chal.load(std::memory_order_acquire);
                (void)c1;
                if (c2 != 0ULL) {
                    mhal.active_chal.store(0ULL, std::memory_order_release);
                    fin.hw_fid = 0x91000001u + static_cast<uint32_t>(iter);
                    if (cb) cb(cctx, &fin);
                    sleep_ms_u(15);
                }
                drain_fd(f1);
                drain_fd(f2);
            }
        }
        if (f1 >= 0) close(f1);
        if (f2 >= 0) close(f2);
    }
    mhal.manual_mode.store(false, std::memory_order_release);
    CHECK_U(mhal.active_chal_revoked.load(std::memory_order_acquire) == 0,
            "stale op1 pending_cb_revoke_chal NEVER revokes op2 fresh TA challenge (BUG1)");

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);

    /* 3. Non-blocking dijun_fp_sock_client full backlog -> immediate -EAGAIN & bounded retry */
    std::string full_dir = work + "/full_sock";
    mkdir(full_dir.c_str(), 0700);
    std::string full_path = full_dir + "/stuck.v1";
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK_U(lfd >= 0, "create stuck listener");
    struct sockaddr_un laddr {};
    laddr.sun_family = AF_UNIX;
    std::snprintf(laddr.sun_path, sizeof(laddr.sun_path), "%s", full_path.c_str());
    CHECK_U(bind(lfd, reinterpret_cast<struct sockaddr *>(&laddr), sizeof(laddr)) == 0, "bind stuck");
    CHECK_U(listen(lfd, 1) == 0, "listen(1) without accept");

    setenv("DIJUN_SIDECAR_SOCK_DIR", full_dir.c_str(), 1);
    std::vector<int> fillers;
    int first_err = 0;
    uint64_t err_ms = 0;
    for (int i = 0; i < 32; ++i) {
        uint64_t t0 = mono_ms_u();
        int cfd = dijun_fp_sock_connect("stuck.v1");
        uint64_t dt = mono_ms_u() - t0;
        if (cfd >= 0) {
            fillers.push_back(cfd);
        } else {
            first_err = cfd;
            err_ms = dt;
            break;
        }
    }
    CHECK_U(first_err == -EAGAIN && err_ms < 200ULL,
            "full backlog dijun_fp_sock_connect returns -EAGAIN immediately without hang");

    uint64_t rt0 = mono_ms_u();
    int rfd = dijun_fp_sock_connect_retry("stuck.v1", 120);
    uint64_t rdt = mono_ms_u() - rt0;
    CHECK_U(rfd == -EAGAIN && rdt >= 90ULL && rdt < 1000ULL,
            "full backlog dijun_fp_sock_connect_retry(120) returns bounded -EAGAIN");

    for (int f : fillers) close(f);
    close(lfd);
    unsetenv("DIJUN_SIDECAR_SOCK_DIR");

    /* 4. dijun_fp_sock_send on saturated SEQPACKET pair times out bounded (-ETIMEDOUT) */
    int sp[2] = {-1, -1};
    CHECK_U(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0, "socketpair seqpacket");
    int sndbuf = 4096;
    (void)setsockopt(sp[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    (void)setsockopt(sp[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));
    uint8_t chunk[256];
    std::memset(chunk, 0xAB, sizeof(chunk));
    /* Pre-fill non-blocking so only the final dijun_fp_sock_send hits the 2s poll timeout */
    while (send(sp[0], chunk, sizeof(chunk), MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {}
    uint64_t st0 = mono_ms_u();
    int src = dijun_fp_sock_send(sp[0], DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, 1u, 1u, chunk, sizeof(chunk));
    uint64_t sdt = mono_ms_u() - st0;
    CHECK_U(src == -ETIMEDOUT && sdt >= 1500ULL && sdt < 5000ULL,
            "saturated dijun_fp_sock_send returns bounded -ETIMEDOUT");
    close(sp[0]);
    close(sp[1]);
}

/* ============================================================================
 * 4(b) UserAuth V4.1 2PC PIN update, DeleteCredential, rollback & TSan
 * ============================================================================ */
static std::vector<uint8_t> make_pin_sched_result(uint64_t tid, uint8_t secret_fill) {
    std::vector<uint8_t> res(77u, 0u);
    std::memcpy(res.data(), &tid, 8u);
    uint32_t at = 1u;
    std::memcpy(res.data() + 33u, &at, 4u);
    std::memset(res.data() + 45u, secret_fill, 32u);
    return res;
}

static bool reg_pin_exec(dijun_stageb::UserAuthInterfaceStageB &ua) {
    OHOS::HDI::UserAuth::V4_0::ExecutorRegisterInfo pin_reg {};
    pin_reg.authType = 1;
    pin_reg.executorRole = 3;
    pin_reg.executorSensorHint = 1;
    pin_reg.esl = 3;
    pin_reg.maxTemplateAcl = 4;
    pin_reg.publicKey.assign(32u, 0x11u);
    uint64_t idx = 0;
    std::vector<uint8_t> pub;
    std::vector<uint64_t> tids;
    return ua.AddExecutor(pin_reg, idx, pub, tids) == 0;
}

struct UaTsanArg {
    dijun_stageb::UserAuthInterfaceStageB *ua;
    std::vector<uint8_t> token;
    int tid;
    int bad;
};

static void *ua_tsan_worker(void *arg) {
    auto *a = static_cast<UaTsanArg *>(arg);
    for (int i = 0; i < 40; ++i) {
        uint64_t suid = 0;
        int32_t pst = 0;
        std::vector<OHOS::HDI::UserAuth::V4_0::EnrolledInfo> einfos;
        if (a->ua->GetUserInfo(100, suid, pst, einfos) != 0 || suid == 0ULL) {
            a->bad++;
        }
        std::vector<OHOS::HDI::UserAuth::V4_0::CredentialInfo> creds;
        if (a->ua->GetCredential(100, 1, creds) != 0 || creds.size() != 1u) {
            a->bad++;
        }
        /* Attempt deleting non-existent credential concurrently */
        OHOS::HDI::UserAuth::V4_0::CredentialOperateResult del_info {};
        int32_t drc = a->ua->DeleteCredential(100, 999999ULL + static_cast<uint64_t>(a->tid),
                                              a->token, del_info);
        if (drc != 10) {
            a->bad++;
        }
    }
    return nullptr;
}

static void test_4b_userauth_pin_2pc(const std::string &work) {
    const char *kHexKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    std::string dbdir = work + "/ua_db";
    rm_tree_u(dbdir);
    mkdir(dbdir.c_str(), 0700);
    setenv("DIJUN_USERAUTH_DB_DIR", dbdir.c_str(), 1);

    /* Case 1: Normal 2PC PIN update + DeleteCredential(oldCredId=1) returns 0 (fixes err=10!) */
    {
        dijun_stageb::UserAuthInterfaceStageB ua;
        CHECK_U(ua.Init(kHexKey) == 0 && reg_pin_exec(ua), "UA init & reg PIN");

        OHOS::HDI::UserAuth::V4_0::EnrollParam ep {};
        ep.userId = 100; ep.authType = 1; ep.authSubType = 10000;
        OHOS::HDI::UserAuth::V4_0::ScheduleInfo sc {};
        CHECK_U(ua.BeginEnrollment({}, ep, sc) == 0, "initial PIN BeginEnrollment");
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er1 {};
        CHECK_U(ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x1001ULL, 0x11u), er1) == 0,
                "initial PIN UpdateEnrollmentResult");
        CHECK_U(er1.credentialId == 1ULL && er1.authToken.size() == 140u && er1.rootSecret.size() == 32u,
                "initial credId=1 and 140B DJTK token");
        CHECK_U(std::memcmp(er1.authToken.data(), "DJTK", 4u) == 0, "token magic DJTK");

        /* Begin update PIN (6-digit -> alphanumeric 20000) */
        ep.authSubType = 20000;
        CHECK_U(ua.BeginEnrollment(er1.authToken, ep, sc) == 0, "update PIN BeginEnrollment");
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er2 {};
        CHECK_U(ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x1002ULL, 0x22u), er2) == 0,
                "update PIN UpdateEnrollmentResult");
        CHECK_U(er2.credentialId == 2ULL, "new credId=2");
        CHECK_U(er2.oldInfo.credentialId == 1ULL && er2.oldInfo.authSubType == 10000 &&
                !er2.oldInfo.isAbandoned, "oldInfo returned accurately");
        CHECK_U(er2.oldRootSecret.size() == 32u && er2.oldRootSecret == er1.rootSecret,
                "oldRootSecret preserved for ChangePinCodeClassE");

        /* OpenHarmony GetCredential contract: active cred FIRST, pending abandoned cred at TAIL */
        std::vector<OHOS::HDI::UserAuth::V4_0::CredentialInfo> creds;
        CHECK_U(ua.GetCredential(100, 1, creds) == 0 && creds.size() == 2u &&
                creds[0].credentialId == 2ULL && !creds[0].isAbandoned &&
                creds[1].credentialId == 1ULL && creds[1].isAbandoned,
                "GetCredential returns active credId=2 first and abandoned old credId=1 at tail");

        /* Fail-Closed negative checks BEFORE deleting old PIN */
        OHOS::HDI::UserAuth::V4_0::CredentialOperateResult dinfo {};
        CHECK_U(ua.DeleteCredential(100, 1ULL, {}, dinfo) != 0, "empty token rejected");
        std::vector<uint8_t> bad_tok = er1.authToken;
        bad_tok[bad_tok.size() - 1u] ^= 0x01u; /* flip 1 bit in HMAC */
        CHECK_U(ua.DeleteCredential(100, 1ULL, bad_tok, dinfo) != 0, "tampered HMAC token rejected");
        CHECK_U(ua.DeleteCredential(101, 1ULL, er1.authToken, dinfo) != 0, "cross-user token rejected");

        /* DB reload persistence BEFORE 2PC commit: abandoned old PIN survives restart! */
        {
            dijun_stageb::UserAuthInterfaceStageB ua_reload;
            CHECK_U(ua_reload.Init(kHexKey) == 0 && reg_pin_exec(ua_reload), "reload UA mid-2PC");
            std::vector<OHOS::HDI::UserAuth::V4_0::CredentialInfo> rc2;
            CHECK_U(ua_reload.GetCredential(100, 1, rc2) == 0 && rc2.size() == 2u &&
                    rc2[0].credentialId == 2ULL && !rc2[0].isAbandoned &&
                    rc2[1].credentialId == 1ULL && rc2[1].isAbandoned,
                    "reloaded GetCredential preserves active credId=2 first, abandoned old credId=1 at tail");
            CHECK_U(ua_reload.DeleteCredential(100, 1ULL, er1.authToken, dinfo) == 0 &&
                    dinfo.credentialInfos.size() == 1u &&
                    dinfo.credentialInfos[0].credentialId == 1ULL,
                    "post-reload DeleteCredential(old=1) succeeds rc=0 (fixes err=10!)");
            CHECK_U(ua_reload.GetCredential(100, 1, rc2) == 0 && rc2.size() == 1u &&
                    rc2[0].credentialId == 2ULL && !rc2[0].isAbandoned,
                    "post-commit GetCredential leaves only active credId=2");
            CHECK_U(ua_reload.DeleteCredential(100, 1ULL, er1.authToken, dinfo) == 10,
                    "second DeleteCredential(old=1) returns kResultNotEnrolled(10)");
        }
    }

    /* Case 2: 2PC rollback (storage update fails -> caller deletes NEW PIN -> OLD PIN restored!) */
    rm_tree_u(dbdir);
    mkdir(dbdir.c_str(), 0700);
    {
        dijun_stageb::UserAuthInterfaceStageB ua;
        CHECK_U(ua.Init(kHexKey) == 0 && reg_pin_exec(ua), "UA init case 2");

        OHOS::HDI::UserAuth::V4_0::EnrollParam ep {};
        ep.userId = 100; ep.authType = 1; ep.authSubType = 10000;
        OHOS::HDI::UserAuth::V4_0::ScheduleInfo sc {};
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er1 {}, er2 {};
        CHECK_U(ua.BeginEnrollment({}, ep, sc) == 0 &&
                ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x2001ULL, 0x33u), er1) == 0,
                "case2 enroll old PIN");
        ep.authSubType = 30000;
        CHECK_U(ua.BeginEnrollment(er1.authToken, ep, sc) == 0 &&
                ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x2002ULL, 0x44u), er2) == 0,
                "case2 update to new PIN");

        /* Simulate ChangePinCodeClassE failure: DeleteCredential(100, newCredId=2) */
        OHOS::HDI::UserAuth::V4_0::CredentialOperateResult dinfo {};
        CHECK_U(ua.DeleteCredential(100, er2.credentialId, er1.authToken, dinfo) == 0,
                "rollback DeleteCredential(new=2) returns 0");

        std::vector<OHOS::HDI::UserAuth::V4_0::CredentialInfo> creds;
        CHECK_U(ua.GetCredential(100, 1, creds) == 0 && creds.size() == 1u &&
                creds[0].credentialId == er1.credentialId && !creds[0].isAbandoned &&
                creds[0].authSubType == 10000,
                "2PC rollback restored old PIN credId=1 with authSubType=10000");

        uint64_t suid = 0; int32_t pst = 0;
        std::vector<OHOS::HDI::UserAuth::V4_0::EnrolledInfo> einfos;
        CHECK_U(ua.GetUserInfo(100, suid, pst, einfos) == 0 && pst == 10000,
                "2PC rollback restored user.pinSubType=10000");

        /* Verify restored old PIN can still BeginAuthentication */
        OHOS::HDI::UserAuth::V4_0::AuthParam ap {};
        ap.baseParam.userId = 100; ap.baseParam.authTrustLevel = 30000;
        ap.authType = 1;
        std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> ascheds;
        CHECK_U(ua.BeginAuthentication(9001ULL, ap, ascheds) == 0 && !ascheds.empty(),
                "restored old PIN passes BeginAuthentication");
        (void)ua.CancelAuthentication(9001ULL);

        /* Case 3: Back-to-back uncommitted updates prune prior abandoned PIN */
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er3 {}, er4 {};
        ep.authSubType = 10001;
        CHECK_U(ua.BeginEnrollment(er1.authToken, ep, sc) == 0 &&
                ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x2003ULL, 0x55u), er3) == 0,
                "uncommitted update #1");
        ep.authSubType = 10002;
        CHECK_U(ua.BeginEnrollment(er3.authToken, ep, sc) == 0 &&
                ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x2004ULL, 0x66u), er4) == 0,
                "uncommitted update #2");
        CHECK_U(ua.DeleteCredential(100, er1.credentialId, er4.authToken, dinfo) == 10,
                "stale abandoned cred #1 was pruned on update #2");
        CHECK_U(ua.DeleteCredential(100, er3.credentialId, er4.authToken, dinfo) == 0,
                "latest abandoned cred #3 still deletable rc=0");

        /* Case 4: SaveDbLocked failure (inject EISDIR at atomic tmp path) fully rolls back
         * in-memory state, pinSubType & exact secureUid (even with EnsureDirectory chmod 0750) */
        uint64_t suid_before = 0; int32_t pst_before = 0;
        einfos.clear();
        CHECK_U(ua.GetUserInfo(100, suid_before, pst_before, einfos) == 0 && suid_before != 0ULL,
                "record secureUid before SaveDbLocked failure");
        {
            std::string block_tmp = dbdir + "/userauth_db.bin.tmp." + std::to_string(static_cast<long>(getpid()));
            CHECK_U(mkdir(block_tmp.c_str(), 0700) == 0, "create blocking tmp dir");
            CHECK_U(ua.DeleteCredential(100, er4.credentialId, er4.authToken, dinfo) != 0,
                    "DeleteCredential fails when WriteFileAtomic gets EISDIR");
            uint64_t suid_after = 0; int32_t pst_after = 0;
            einfos.clear();
            CHECK_U(ua.GetUserInfo(100, suid_after, pst_after, einfos) == 0 &&
                    suid_after == suid_before && pst_after == pst_before,
                    "SaveDbLocked failure restores exact secureUid & pinSubType");
            creds.clear();
            CHECK_U(ua.GetCredential(100, 1, creds) == 0 && creds.size() == 1u &&
                    creds[0].credentialId == er4.credentialId,
                    "SaveDbLocked failure restores cred #4");
            CHECK_U(rmdir(block_tmp.c_str()) == 0, "remove blocking tmp dir");
        }

        /* Case 4b (BUG6/BUG7/BUG8): UpdateEnrollmentResult SaveDbLocked failure MUST wipe
         * staged oldRootSecret; mid-2PC VerifyAuthToken MUST return active new rootSecret;
         * mid-2PC CheckReuseUnlockResult MUST NOT hand out stale pre-change cached token. */
        {
            /* Populate unlock cache for er4 before PIN update */
            OHOS::HDI::UserAuth::V4_0::AuthParam uap {};
            uap.baseParam.userId = 100;
            uap.baseParam.authTrustLevel = 40000;
            uap.authType = 1;
            std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> uas;
            CHECK_U(ua.BeginAuthentication(9050ULL, uap, uas) == 0, "BeginAuth to seed cache");
            OHOS::HDI::UserAuth::V4_0::AuthResultInfo uari {};
            OHOS::HDI::UserAuth::V4_0::EnrolledState ues {};
            CHECK_U(ua.UpdateAuthenticationResult(9050ULL, make_pin_sched_result(0x2004ULL, 0x66u),
                                                  uari, ues) == 0 && uari.result == 0,
                    "UpdateAuthResult seeds unlock cache");

            /* BUG6: SaveDbLocked EISDIR during UpdateEnrollmentResult wipes oldRootSecret */
            std::string block_tmp = dbdir + "/userauth_db.bin.tmp." + std::to_string(static_cast<long>(getpid()));
            CHECK_U(mkdir(block_tmp.c_str(), 0700) == 0, "create blocking tmp dir for update");
            ep.authSubType = 10003;
            OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er_fail {};
            CHECK_U(ua.BeginEnrollment(er4.authToken, ep, sc) == 0 &&
                    ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x2005ULL, 0x77u), er_fail) != 0,
                    "UpdateEnrollmentResult fails on SaveDbLocked EISDIR");
            CHECK_U(er_fail.oldRootSecret.empty() && er_fail.oldInfo.credentialId == 0ULL &&
                    er_fail.rootSecret.empty(),
                    "SaveDbLocked failure wipes staged oldRootSecret & oldInfo (BUG6)");
            CHECK_U(rmdir(block_tmp.c_str()) == 0, "remove update blocking tmp dir");

            /* Succeed update er4 -> er5 without deleting er4 yet (mid-2PC window) */
            OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er5 {};
            CHECK_U(ua.BeginEnrollment(er4.authToken, ep, sc) == 0 &&
                    ua.UpdateEnrollmentResult(100, make_pin_sched_result(0x2006ULL, 0x88u), er5) == 0,
                    "mid-2PC update er4 -> er5 ok");
            /* BUG7: VerifyAuthToken(oldPinToken) yields active NEW er5.rootSecret, NOT abandoned er4 */
            OHOS::HDI::UserAuth::V4_0::UserAuthTokenPlain vpl {};
            std::vector<uint8_t> vsec;
            CHECK_U(ua.VerifyAuthToken(er4.authToken, 600000ULL, vpl, vsec) == 0 &&
                    vsec == er5.rootSecret && vsec != er4.rootSecret,
                    "mid-2PC VerifyAuthToken returns active new PIN rootSecret (BUG7)");
            /* BUG8: CheckReuseUnlockResult rejects stale pre-change cached unlock token */
            OHOS::HDI::UserAuth::V4_0::ReuseUnlockParam rparam {};
            rparam.baseParam.userId = 100;
            rparam.reuseUnlockResultDuration = 60000ULL;
            rparam.reuseUnlockResultMode = OHOS::HDI::UserAuth::V4_0::ReuseMode::AUTH_TYPE_RELEVANT;
            rparam.authTypes = { 1 };
            OHOS::HDI::UserAuth::V4_0::ReuseUnlockInfo rinfo {};
            CHECK_U(ua.CheckReuseUnlockResult(rparam, rinfo) != 0,
                    "mid-2PC PIN update invalidates stale unlock cache (BUG8)");
            /* Commit 2PC and hand er5 back as active er4 for remaining cases */
            CHECK_U(ua.DeleteCredential(100, er4.credentialId, er5.authToken, dinfo) == 0,
                    "commit er4 -> er5 delete old cred ok");
            er4 = er5;
        }

        /* Case 5: 8-thread concurrent TSan stress */
        pthread_t ths[8];
        UaTsanArg targs[8];
        for (int t = 0; t < 8; ++t) {
            targs[t] = { &ua, er4.authToken, t, 0 };
            CHECK_U(pthread_create(&ths[t], nullptr, ua_tsan_worker, &targs[t]) == 0,
                    "spawn ua tsan worker");
        }
        for (int t = 0; t < 8; ++t) {
            (void)pthread_join(ths[t], nullptr);
            CHECK_U(targs[t].bad == 0, "ua tsan worker zero errors");
        }

        /* Case 6: Deleting sole committed PIN (no abandoned old PIN) clears user cleanly */
        CHECK_U(ua.DeleteCredential(100, er4.credentialId, er4.authToken, dinfo) == 0,
                "delete sole committed PIN ok");
        creds.clear();
        CHECK_U(ua.GetCredential(100, 1, creds) == 0 && creds.empty(),
                "sole PIN delete leaves zero credentials (no phantom restore)");
    }

    unsetenv("DIJUN_USERAUTH_DB_DIR");
}

int main(int argc, char **argv) {
    std::string parent = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    std::string work = parent + "/r3f_uf_" + std::to_string(static_cast<long>(getpid()));
    rm_tree_u(work);
    if (mkdir(work.c_str(), 0700) != 0) {
        std::fprintf(stderr, "mkdir %s failed\n", work.c_str());
        return 2;
    }

    int fd_before = count_open_fds_u();
    test_4a_aidl_signed_fid_and_deferred_free(work);
    test_4a_bridge_async_revoke_and_nonblock_sock(work);
    test_4b_userauth_pin_2pc(work);
    rm_tree_u(work);
    int fd_after = count_open_fds_u();
    int fd_delta = fd_after - fd_before;
    CHECK_U(fd_delta == 0, "zero fd leak");

    std::printf("FIX_R3_SEC_F_USERAUTH_FP_PASS=%d FAIL=%d fd_delta=%d\n",
                g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0) ? 0 : 1;
}
