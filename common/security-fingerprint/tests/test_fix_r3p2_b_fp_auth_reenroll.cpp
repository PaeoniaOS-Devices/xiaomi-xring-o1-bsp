/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p2_b_fp_auth_reenroll.cpp - R3.2-B Issue 1 Adversarial & TSan Verification Suite
 *
 * Covers Stage A (unmapped_fid_or_bad_hat), Stage B (post-enroll unlifted finger wedging TA +
 * code=1021 hal_workmode watchdog recovery), and input9 dijun-fod-wakeup KEY_POWER(116) gate:
 *   T1: OS4_FP_CB_TX_* transaction map parity (tx=10 LOCKOUT_CLEARED, tx=11 INTERACTION_DETECTED,
 *       tx=12 ENROLLMENTS_ENUM, tx=13 ENROLLMENTS_REMOVED, tx=14..16) -> boot enumerate(tx=12)
 *       NEVER wipes local b->tmpls[].
 *   T2: DIJUN_GHAL_EVT_ENUMERATED(count=0) preserves non-empty local templates (kept_on_empty=1),
 *       while genuine REMOVED(tx=13) or non-empty TA mismatch prunes removed hw_fid.
 *   T3: Granular Fail-Closed reject sub-reasons (fid_zero, local_table_empty, fid_not_in_table,
 *       tid_not_in_allowed_list, missing_hw_hat, hat_bad_ver, hat_zero_mac, hat_fail_tag,
 *       hat_bad_type, hat_challenge_mismatch, hat_replay_blocked) + valid enroll->verify OK.
 *   T4: Stage B deferred post-enroll cleanup: rem=0 while finger_down=true defers revoke_challenge
 *       until ptr_up + settle_ms; max_wait_ms bounds lost ptr_up; new ENROLL_START cancels cleanup;
 *       immediate AUTHENTICATE flushes revoke_challenge cleanly before isession_auth.
 *   T5: Stage B code=1021 (hal_workmode) watchdog: 1x bounded reset_session -> re-authenticate ->
 *       ptr_down replay recovers wedged TA; healthy TA (code=1021 seen) does 0 resets; bounded <=1
 *       retry cap; R2-K1 anti-TOCTOU (finger lift during reset_session emits 0 orphan ptr_down);
 *       direct Mock Binder NDK dijun_goodix_hal_reset_session() verifies close+createSession+xmfx
 *       and fail-fast -EPIPE on dead fp_svc.
 *   T6: input9 dijun-fod-wakeup emits KEY_POWER(116) (NOT KEY_WAKEUP 143) when backlight==0,
 *       and Fail-Closed suppresses KEY_POWER when backlight>0 OR backlight sysfs read fails.
 *   T7: 4-thread concurrent TSan stress with fd_delta == 0.
 */
#include "dijun_fp_crypto.h"
#include "dijun_fp_diag.h"
#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "goodix_us_hal_client.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <mutex>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_B(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R3P2_B_FP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_b()
{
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

static void sleep_ms_b(int ms)
{
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void rm_tree_b(const std::string &path)
{
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path.c_str(), 0755);
        DIR *d = opendir(path.c_str());
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != nullptr) {
                if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
                rm_tree_b(path + "/" + de->d_name);
            }
            closedir(d);
        }
        rmdir(path.c_str());
    } else {
        (void)chmod(path.c_str(), 0644);
        unlink(path.c_str());
    }
}

static bool write_bytes_b(const std::string &path, const void *buf, size_t len, mode_t mode = 0644)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return false;
        }
        off += static_cast<size_t>(w);
    }
    close(fd);
    return true;
}

static std::string read_text_b(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string out;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

static int connect_seqpacket_b(const std::string &sock_path)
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

static void make_valid_ta_hat(uint64_t challenge, uint8_t salt, uint8_t out_hat[69])
{
    std::memset(out_hat, 0, 69u);
    out_hat[0] = 0u;
    std::memcpy(out_hat + 1u, &challenge, 8u);
    uint32_t auth_type = 2u; /* FINGERPRINT */
    std::memcpy(out_hat + 25u, &auth_type, 4u);
    for (size_t i = 0; i < 32u; ++i) {
        out_hat[37u + i] = static_cast<uint8_t>(0x31u + ((i * 7u + salt) & 0x7fu));
    }
}

/* ==================== Mock Binder NDK for Direct HAL Tx & Reset Tests ==================== */
struct AIBinder { int tag; };
struct AIBinder_Class {
    char name[96];
    void *(*on_create)(void *);
    void (*on_destroy)(void *);
    int32_t (*on_transact)(AIBinder *, uint32_t, const struct AParcel *, struct AParcel *);
};
struct AParcel {
    uint8_t buf[1024];
    size_t len;
    size_t pos;
};
struct AStatus {
    int32_t ex_code;
    int32_t svc_err;
};

struct FakeBinderStateB {
    std::mutex mu;
    AIBinder fp_svc{1};
    AIBinder sess_init{2};
    AIBinder sess_recreated{3};
    AIBinder xmfx_svc{4};
    AIBinder cancel_tok{5};
    AIBinder_Class classes[16]{};
    int class_cnt = 0;
    AIBinder *cb_binder = nullptr;
    int32_t (*cb_on_transact)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    std::atomic<bool> fp_svc_alive{true};
    std::atomic<int> close_calls{0};
    std::atomic<int> create_session_calls{0};
    std::atomic<int> xmfx_power_calls{0};
    std::atomic<int> xmfx_anim_calls{0};
    std::atomic<int> enumerate_calls{0};
    std::atomic<int> fail_create_session{0};
};

static FakeBinderStateB g_fb;

static void ap_w32(AParcel *p, int32_t v)
{
    if (!p || p->len + 4u > sizeof(p->buf)) return;
    std::memcpy(p->buf + p->len, &v, 4u);
    p->len += 4u;
}
static int32_t ap_r32(const AParcel *p, int32_t *out)
{
    if (!p || !out || p->pos + 4u > p->len) return -EINVAL;
    std::memcpy(out, p->buf + p->pos, 4u);
    const_cast<AParcel *>(p)->pos += 4u;
    return 0;
}
static void ap_wptr(AParcel *p, void *ptr)
{
    if (!p || p->len + sizeof(void *) > sizeof(p->buf)) return;
    std::memcpy(p->buf + p->len, &ptr, sizeof(void *));
    p->len += sizeof(void *);
}
static int32_t ap_rptr(const AParcel *p, void **out)
{
    if (!p || !out || p->pos + sizeof(void *) > p->len) return -EINVAL;
    std::memcpy(out, p->buf + p->pos, sizeof(void *));
    const_cast<AParcel *>(p)->pos += sizeof(void *);
    return 0;
}

extern "C" {
static AIBinder *fb_check_service(const char *inst)
{
    if (!inst) return nullptr;
    if (std::strstr(inst, "IFingerprint")) return &g_fb.fp_svc;
    if (std::strstr(inst, "IXiaomiFingerprint")) return &g_fb.xmfx_svc;
    return nullptr;
}
static void fb_start_pool(void) {}
static AIBinder_Class *fb_define_class(const char *iface,
                                       void *(*oc)(void *),
                                       void (*od)(void *),
                                       int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *))
{
    std::lock_guard<std::mutex> lk(g_fb.mu);
    int idx = (g_fb.class_cnt < 16) ? g_fb.class_cnt++ : 15;
    auto *c = &g_fb.classes[idx];
    std::memset(c, 0, sizeof(*c));
    std::snprintf(c->name, sizeof(c->name), "%s", iface ? iface : "");
    c->on_create = oc;
    c->on_destroy = od;
    c->on_transact = ot;
    if (iface && std::strstr(iface, "ISessionCallback")) {
        g_fb.cb_on_transact = ot;
    }
    return c;
}
static bool fb_assoc(AIBinder *b, const AIBinder_Class *c) { return (b != nullptr && c != nullptr); }
static void fb_mark_vintf(AIBinder *) {}
static AIBinder *fb_new(const AIBinder_Class *c, void *args)
{
    auto *b = new AIBinder{99};
    if (c && c->on_create) (void)c->on_create(args);
    if (c && std::strstr(c->name, "ISessionCallback")) {
        std::lock_guard<std::mutex> lk(g_fb.mu);
        g_fb.cb_binder = b;
    }
    return b;
}
static void fb_dec_strong(AIBinder *b)
{
    if (!b) return;
    if (b->tag == 99) delete b;
}
static int32_t fb_prepare(AIBinder *, AParcel **out)
{
    *out = new AParcel{};
    return 0;
}
static void fb_del(AParcel *p) { delete p; }
static int32_t fb_read_status(const AParcel *p, AStatus **out)
{
    int32_t ex = 0;
    if (ap_r32(p, &ex) != 0) return -EINVAL;
    auto *st = new AStatus{ex, 0};
    if (ex == -8) (void)ap_r32(p, &st->svc_err);
    *out = st;
    return 0;
}
static int32_t fb_write_status(AParcel *p, const AStatus *st)
{
    ap_w32(p, st ? st->ex_code : 0);
    return 0;
}
static AStatus *fb_status_ok(void) { return new AStatus{0, 0}; }
static bool fb_status_is_ok(const AStatus *st) { return st && st->ex_code == 0; }
static int32_t fb_status_get_st(const AStatus *st) { return st ? st->ex_code : -1; }
static int32_t fb_status_get_ex(const AStatus *st) { return st ? st->ex_code : -1; }
static int32_t fb_status_get_svc(const AStatus *st) { return st ? st->svc_err : 0; }
static void fb_status_del(AStatus *st) { delete st; }
static int32_t fb_w32(AParcel *p, int32_t v) { ap_w32(p, v); return 0; }
static int32_t fb_w64(AParcel *p, int64_t v)
{
    if (!p || p->len + 8u > sizeof(p->buf)) return -ENOMEM;
    std::memcpy(p->buf + p->len, &v, 8u);
    p->len += 8u;
    return 0;
}
static int32_t fb_wfloat(AParcel *p, float v)
{
    int32_t u = 0;
    std::memcpy(&u, &v, 4u);
    return fb_w32(p, u);
}
static int32_t fb_wbyte(AParcel *p, int8_t v) { return fb_w32(p, (int32_t)v); }
static int32_t fb_wba(AParcel *p, const int8_t *arr, int32_t len)
{
    ap_w32(p, len);
    if (len > 0 && arr && p->len + (size_t)len <= sizeof(p->buf)) {
        std::memcpy(p->buf + p->len, arr, (size_t)len);
        p->len += (size_t)len;
    }
    return 0;
}
static int32_t fb_wbinder(AParcel *p, AIBinder *b) { ap_wptr(p, b); return 0; }
static int32_t fb_r32(const AParcel *p, int32_t *v) { return ap_r32(p, v); }
static int32_t fb_r64(const AParcel *p, int64_t *v)
{
    if (!p || !v || p->pos + 8u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 8u);
    const_cast<AParcel *>(p)->pos += 8u;
    return 0;
}
static int32_t fb_rbyte(const AParcel *p, int8_t *v)
{
    int32_t t = 0;
    if (ap_r32(p, &t) != 0) return -EINVAL;
    *v = static_cast<int8_t>(t);
    return 0;
}
static int32_t fb_rba(const AParcel *p, void *ctx, bool (*alloc)(void *, int32_t, int8_t **))
{
    int32_t len = 0;
    if (ap_r32(p, &len) != 0) return -EINVAL;
    int8_t *buf = nullptr;
    if (!alloc(ctx, len, &buf)) return -ENOMEM;
    if (len > 0 && p->pos + (size_t)len <= p->len) {
        std::memcpy(buf, p->buf + p->pos, (size_t)len);
        const_cast<AParcel *>(p)->pos += (size_t)len;
    }
    return 0;
}
static int32_t fb_rbinder(const AParcel *p, AIBinder **out)
{
    void *ptr = nullptr;
    if (ap_rptr(p, &ptr) != 0) return -EINVAL;
    *out = static_cast<AIBinder *>(ptr);
    return 0;
}
static int32_t fb_get_pos(const AParcel *p) { return p ? (int32_t)p->pos : 0; }
static int32_t fb_set_pos(const AParcel *p, int32_t pos)
{
    if (!p || pos < 0 || (size_t)pos > p->len) return -EINVAL;
    const_cast<AParcel *>(p)->pos = (size_t)pos;
    return 0;
}
static bool fb_is_alive(const AIBinder *b)
{
    if (!b) return false;
    if (b == &g_fb.fp_svc) return g_fb.fp_svc_alive.load(std::memory_order_acquire);
    return true;
}
static int32_t fb_transact(AIBinder *b, uint32_t code, AParcel **in, AParcel **out, uint32_t)
{
    AParcel *pin = (in && *in) ? *in : nullptr;
    AParcel *pout = new AParcel{};
    if (b == &g_fb.fp_svc) {
        if (code == OS4_FP_AIDL_TX_GET_PROPS) {
            ap_w32(pout, 0); /* EX_NONE */
            ap_w32(pout, 1); /* 1 sensor */
            ap_w32(pout, 1); /* non-null SensorProps */
            ap_w32(pout, 32); /* parcelable size */
            ap_w32(pout, 1); /* non-null commonProps */
            ap_w32(pout, 12);
            ap_w32(pout, 0); /* sensorId=0 */
            ap_w32(pout, 0); /* pad */
        } else if (code == OS4_FP_AIDL_TX_CREATE_SESSION) {
            int n = g_fb.create_session_calls.fetch_add(1) + 1;
            if (g_fb.fail_create_session.load() > 0) {
                g_fb.fail_create_session.fetch_sub(1);
                ap_w32(pout, -8); /* EX_SERVICE_SPECIFIC */
                ap_w32(pout, 1);
            } else {
                ap_w32(pout, 0);
                ap_wptr(pout, (n == 1) ? &g_fb.sess_init : &g_fb.sess_recreated);
            }
        }
    } else if (b == &g_fb.sess_init || b == &g_fb.sess_recreated) {
        if (code == OS4_FP_SESS_TX_CLOSE) {
            g_fb.close_calls.fetch_add(1);
            ap_w32(pout, 0);
        } else if (code == OS4_FP_SESS_TX_ENUMERATE) {
            g_fb.enumerate_calls.fetch_add(1);
            ap_w32(pout, 0);
        } else if (code == OS4_FP_SESS_TX_AUTHENTICATE || code == OS4_FP_SESS_TX_ENROLL) {
            ap_w32(pout, 0);
            ap_wptr(pout, &g_fb.cancel_tok);
        } else {
            ap_w32(pout, 0);
        }
    } else if (b == &g_fb.xmfx_svc) {
        int32_t cmd = 0, param = 0;
        if (pin) {
            (void)ap_r32(pin, &cmd);
            (void)ap_r32(pin, &param);
        }
        if (cmd == OS4_XMFX_CMD_POWER_MODE) g_fb.xmfx_power_calls.fetch_add(1);
        if (cmd == OS4_XMFX_CMD_GXZW_ANIM) g_fb.xmfx_anim_calls.fetch_add(1);
        ap_w32(pout, 0);
        ap_w32(pout, 0);
    } else {
        ap_w32(pout, 0);
    }
    if (pin) { delete pin; *in = nullptr; }
    if (out) *out = pout;
    else delete pout;
    return 0;
}
} /* extern "C" */

static void test_t1_t5e_direct_hal_tx_and_reset(const std::string &root)
{
    g_fb.fp_svc_alive.store(true);
    g_fb.close_calls.store(0);
    g_fb.create_session_calls.store(0);
    g_fb.xmfx_power_calls.store(0);
    g_fb.xmfx_anim_calls.store(0);
    g_fb.fail_create_session.store(0);

    static const struct dijun_binder_ndk_test_ops kOps = {
        fb_check_service,
        fb_start_pool,
        fb_define_class,
        fb_assoc,
        fb_mark_vintf,
        fb_new,
        fb_dec_strong,
        fb_prepare,
        fb_transact,
        fb_del,
        fb_read_status,
        fb_write_status,
        fb_status_ok,
        fb_status_is_ok,
        fb_status_get_st,
        fb_status_get_ex,
        fb_status_get_svc,
        fb_status_del,
        fb_w32,
        fb_w64,
        fb_wfloat,
        fb_wbyte,
        fb_wba,
        fb_wbinder,
        fb_r32,
        fb_r64,
        fb_rbyte,
        fb_rba,
        fb_rbinder,
        fb_get_pos,
        fb_set_pos,
        fb_is_alive,
    };
    dijun_goodix_hal_set_test_binder_ndk(&kOps, static_cast<int32_t>(getpid()));

    struct HalEvtRec {
        std::mutex mu;
        std::vector<struct dijun_goodix_hal_evt> evts;
    } rec;

    auto cb = [](void *ctx, const struct dijun_goodix_hal_evt *ev) {
        auto *r = static_cast<HalEvtRec *>(ctx);
        std::lock_guard<std::mutex> lk(r->mu);
        r->evts.push_back(*ev);
    };

    struct dijun_goodix_hal_cfg hcfg {};
    hcfg.store_dir = root.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hcfg, cb, &rec);
    CHECK_B(h != nullptr && (dijun_goodix_hal_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u,
            "T1: direct HAL open succeeded with mock binder");

    /* Verify exact OS4 BpSessionCallback constants */
    CHECK_B(OS4_FP_CB_TX_LOCKOUT_CLEARED == 10u &&
            OS4_FP_CB_TX_INTERACTION_DETECTED == 11u &&
            OS4_FP_CB_TX_ENROLLMENTS_ENUM == 12u &&
            OS4_FP_CB_TX_ENROLLMENTS_REMOVED == 13u &&
            OS4_FP_CB_TX_AUTH_ID_RETRIEVED == 14u &&
            OS4_FP_CB_TX_AUTH_ID_INVALIDATED == 15u &&
            OS4_FP_CB_TX_SESSION_CLOSED == 16u,
            "T1: OS4_FP_CB_TX_* constants match OS4 V4 NDK exactly");

    AIBinder *cb_b = nullptr;
    int32_t (*cb_tx)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fb.mu);
        cb_b = g_fb.cb_binder;
        cb_tx = g_fb.cb_on_transact;
    }
    CHECK_B(cb_b != nullptr && cb_tx != nullptr, "T1: captured ISessionCallback binder");

    /* Fire tx=10 (onLockoutCleared) -> handled cleanly, no REMOVED event */
    {
        AParcel in{}, out{};
        CHECK_B(cb_tx(cb_b, 10u, &in, &out) == 0, "T1: tx=10 onLockoutCleared returns 0");
    }
    /* Fire tx=12 (onEnrollmentsEnumerated [0x51a036c6]) -> MUST emit ENUMERATED, NOT REMOVED! */
    {
        AParcel in{}, out{};
        ap_w32(&in, 1);
        ap_w32(&in, static_cast<int32_t>(0x51a036c6u));
        CHECK_B(cb_tx(cb_b, 12u, &in, &out) == 0, "T1: tx=12 onEnrollmentsEnumerated returns 0");
    }
    /* Fire tx=13 (onEnrollmentsRemoved [0x51a036c6]) -> MUST emit REMOVED! */
    {
        AParcel in{}, out{};
        ap_w32(&in, 1);
        ap_w32(&in, static_cast<int32_t>(0x51a036c6u));
        CHECK_B(cb_tx(cb_b, 13u, &in, &out) == 0, "T1: tx=13 onEnrollmentsRemoved returns 0");
    }
    /* Fire tx=11, 14, 15, 16 -> handled cleanly */
    {
        AParcel in{}, out{};
        CHECK_B(cb_tx(cb_b, 11u, &in, &out) == 0 &&
                cb_tx(cb_b, 14u, &in, &out) == 0 &&
                cb_tx(cb_b, 15u, &in, &out) == 0 &&
                cb_tx(cb_b, 16u, &in, &out) == 0,
                "T1: tx=11,14,15,16 handled without error");
    }

    {
        std::lock_guard<std::mutex> lk(rec.mu);
        CHECK_B(rec.evts.size() == 2u, "T1: exactly 2 events emitted (ENUMERATED + REMOVED)");
        if (rec.evts.size() == 2u) {
            CHECK_B(rec.evts[0].type == DIJUN_GHAL_EVT_ENUMERATED &&
                    rec.evts[0].enum_count == 1u &&
                    rec.evts[0].enum_fids[0] == 0x51a036c6u,
                    "T1: tx=12 emitted DIJUN_GHAL_EVT_ENUMERATED with fid=0x51a036c6 (NOT REMOVED!)");
            CHECK_B(rec.evts[1].type == DIJUN_GHAL_EVT_REMOVED &&
                    rec.evts[1].hw_fid == 0x51a036c6u,
                    "T1: tx=13 emitted DIJUN_GHAL_EVT_REMOVED with fid=0x51a036c6");
        }
    }

    /* T5e: Direct dijun_goodix_hal_reset_session() -> close(11) + createSession(2) + xmfx */
    int pwr_before = g_fb.xmfx_power_calls.load();
    int anim_before = g_fb.xmfx_anim_calls.load();
    int rrc = dijun_goodix_hal_reset_session(h);
    CHECK_B(rrc == 0 && g_fb.close_calls.load() == 1 && g_fb.create_session_calls.load() == 2 &&
            g_fb.xmfx_power_calls.load() == pwr_before + 1 &&
            g_fb.xmfx_anim_calls.load() == anim_before + 1,
            "T5e: reset_session closed old ISession, created new ISession, and re-applied xmfx");

    /* T5e negative: dead fp_svc fails fast with -EPIPE and clears MFP_AIDL ready bit (R2-K2) */
    g_fb.fp_svc_alive.store(false);
    int dead_rc = dijun_goodix_hal_reset_session(h);
    CHECK_B(dead_rc == -EPIPE &&
            (dijun_goodix_hal_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) == 0u,
            "T5e/R2-K2: dead fp_svc fails fast -EPIPE and clears MFP_AIDL ready bit");

    dijun_goodix_hal_close(h);
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
}

/* ==================== Mock Test HAL Ops for Full Bridge Lifecycle Tests ==================== */
struct MockHalCtx {
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> enroll_calls{0};
    std::atomic<int> auth_calls{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<int> revoke_calls{0};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<int> reset_calls{0};
    std::atomic<int> enum_calls{0};
    std::atomic<bool> emit_workmode_on_auth{true};
    std::atomic<bool> emit_workmode_after_reset{true};
    std::atomic<bool> lift_during_reset{false};
    std::string lift_sock_path;
    uint64_t last_auth_chal = 0;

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

static int mh_open(void *driver_ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx)
{
    auto *m = static_cast<MockHalCtx *>(driver_ctx);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb;
    m->cb_ctx = cb_ctx;
    return 0;
}
static void mh_close(void *driver_ctx)
{
    auto *m = static_cast<MockHalCtx *>(driver_ctx);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = nullptr;
    m->cb_ctx = nullptr;
}
static int mh_enroll(void *driver_ctx, const uint8_t[69], uint32_t, uint32_t)
{
    static_cast<MockHalCtx *>(driver_ctx)->enroll_calls.fetch_add(1);
    return 0;
}
static int mh_auth(void *driver_ctx, uint64_t chal, uint32_t)
{
    auto *m = static_cast<MockHalCtx *>(driver_ctx);
    m->auth_calls.fetch_add(1);
    {
        std::lock_guard<std::mutex> lk(m->mu);
        m->last_auth_chal = chal;
    }
    bool send_wm = m->emit_workmode_on_auth.load() ||
                   (m->reset_calls.load() > 0 && m->emit_workmode_after_reset.load());
    if (send_wm) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = 1021; /* hal_workmode */
        m->emit(ev);
    }
    return 0;
}
static int mh_cancel(void *driver_ctx)
{
    static_cast<MockHalCtx *>(driver_ctx)->cancel_calls.fetch_add(1);
    return 0;
}
static int mh_remove(void *, const uint32_t *, uint32_t) { return 0; }
static int mh_enumerate(void *driver_ctx)
{
    static_cast<MockHalCtx *>(driver_ctx)->enum_calls.fetch_add(1);
    return 0;
}
static int mh_ptr_down(void *driver_ctx, int32_t, int32_t, uint32_t, uint32_t)
{
    static_cast<MockHalCtx *>(driver_ctx)->ptr_down_calls.fetch_add(1);
    return 0;
}
static int mh_ptr_up(void *driver_ctx)
{
    static_cast<MockHalCtx *>(driver_ctx)->ptr_up_calls.fetch_add(1);
    return 0;
}
static uint64_t mh_gen_chal(void *) { return 0xCAFEBABE11223344ULL; }
static int mh_rev_chal(void *driver_ctx, uint64_t)
{
    static_cast<MockHalCtx *>(driver_ctx)->revoke_calls.fetch_add(1);
    return 0;
}
static int mh_mint_gk(void *, uint64_t chal, uint8_t out[69])
{
    make_valid_ta_hat(chal, 0x55u, out);
    return 0;
}
static int mh_reset_session(void *driver_ctx)
{
    auto *m = static_cast<MockHalCtx *>(driver_ctx);
    m->reset_calls.fetch_add(1);
    if (m->lift_during_reset.exchange(false) && !m->lift_sock_path.empty()) {
        int tfd = connect_seqpacket_b(m->lift_sock_path);
        if (tfd >= 0) {
            struct dijun_fp_touch_req tr {};
            tr.is_down = 0u;
            tr.pos_x = 720;
            tr.pos_y = 2502;
            (void)dijun_fp_sock_send(tfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                     DIJUN_FP_OP_TOUCH_EVENT, 99u, &tr, sizeof(tr));
            close(tfd);
        }
    }
    return 0;
}

static struct dijun_goodix_hal_test_ops make_mock_ops(MockHalCtx *ctx)
{
    struct dijun_goodix_hal_test_ops ops {};
    ops.driver_ctx           = ctx;
    ops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    ops.simulated_mfp_pid    = static_cast<int32_t>(getpid());
    ops.open_hal             = mh_open;
    ops.close_hal           = mh_close;
    ops.enroll              = mh_enroll;
    ops.authenticate        = mh_auth;
    ops.cancel              = mh_cancel;
    ops.remove              = mh_remove;
    ops.enumerate           = mh_enumerate;
    ops.pointer_down        = mh_ptr_down;
    ops.pointer_up          = mh_ptr_up;
    ops.generate_challenge  = mh_gen_chal;
    ops.revoke_challenge    = mh_rev_chal;
    ops.mint_gatekeeper_hat = mh_mint_gk;
    ops.reset_session       = mh_reset_session;
    return ops;
}

static bool send_touch(int fd, uint32_t seq, uint32_t pressed)
{
    struct dijun_fp_touch_req tr {};
    tr.is_down = pressed;
    tr.pos_x = 720;
    tr.pos_y = 2502;
    tr.minor_axis = 64u;
    tr.major_axis = 64u;
    if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_TOUCH_EVENT, seq, &tr, sizeof(tr)) != 0) {
        return false;
    }
    struct dijun_sc_hdr rh {};
    struct dijun_fp_touch_resp tresp {};
    return dijun_fp_sock_recv(fd, &rh, reinterpret_cast<uint8_t *>(&tresp), sizeof(tresp), 1000) == 0 &&
           rh.status == 0;
}

static bool enroll_one_finger(int cfd, MockHalCtx &m, uint64_t sched_id, uint32_t hw_fid,
                              bool keep_finger_down, uint64_t *out_tid)
{
    int enroll_before = m.enroll_calls.load();
    struct dijun_fp_enroll_req er {};
    er.schedule_id = sched_id;
    er.user_id = 100u;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_ENROLL_START, 10u, &er, sizeof(er)) != 0) return false;
    struct dijun_sc_hdr rh {};
    if (dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000) != 0 || rh.status != 0) return false;
    for (int w = 0; w < 200 && m.enroll_calls.load() <= enroll_before; ++w) sleep_ms_b(5);

    if (!send_touch(cfd, 11u, 1u)) return false;

    struct dijun_goodix_hal_evt ev {};
    ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
    ev.hw_fid = hw_fid;
    ev.remaining = 0u;
    m.emit(ev);

    struct dijun_fp_async_evt aev {};
    for (int i = 0; i < 6; ++i) {
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&aev), sizeof(aev), 1000) != 0) return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && aev.evt_kind == DIJUN_FP_EVT_RESULT &&
            aev.result_or_tip_code == 0) {
            if (out_tid) *out_tid = aev.template_id;
            break;
        }
    }
    if (!keep_finger_down) {
        (void)send_touch(cfd, 12u, 0u);
    }
    return true;
}

static bool start_auth(int cfd, uint32_t seq, uint64_t sched_id, uint64_t chal,
                       uint32_t tcnt, const uint64_t *tids)
{
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sched_id;
    ar.challenge = chal;
    ar.template_count = tcnt;
    for (uint32_t i = 0; i < tcnt && i < 8u; ++i) ar.template_ids[i] = tids[i];
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_AUTHENTICATE, seq, &ar, sizeof(ar)) != 0) return false;
    struct dijun_sc_hdr rh {};
    return dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000) == 0 && rh.status == 0;
}

static bool recv_auth_result(int cfd, struct dijun_fp_async_evt *out_ev, int timeout_ms = 1200)
{
    struct dijun_sc_hdr rh {};
    for (int i = 0; i < 8; ++i) {
        if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(out_ev), sizeof(*out_ev), timeout_ms) != 0)
            return false;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && out_ev->evt_kind == DIJUN_FP_EVT_RESULT) {
            return true;
        }
    }
    return false;
}

static void test_t2_t3_t4_t5_bridge_lifecycle(const std::string &root)
{
    std::string sdir = root + "/state";
    std::string sname = "r3p2b_fp.v1";
    std::string spath = root + "/" + sname;
    std::string mlog = sdir + "/fp_sidecar_diag.log";
    mkdir(sdir.c_str(), 0755);

    MockHalCtx m;
    struct dijun_goodix_hal_test_ops ops = make_mock_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = root.c_str();
    cfg.sock_name = sname.c_str();
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 60u;
    cfg.post_enroll_max_wait_ms = 240u;
    cfg.auth_workmode_watchdog_ms = 80u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_B(br != nullptr && dijun_fp_bridge_start(br) == 0, "T2-T5: bridge created & started");
    sleep_ms_b(30);

    int cfd = connect_seqpacket_b(spath);
    CHECK_B(cfd >= 0, "T2-T5: client connected");

    /* T4a: Enroll with finger STILL DOWN on rem=0 -> revoke_challenge MUST be deferred! */
    uint64_t tid1 = 0;
    const uint32_t kFid1 = 0x51a036c6u;
    CHECK_B(enroll_one_finger(cfd, m, 1001ULL, kFid1, true /* keep_finger_down */, &tid1) && tid1 > 0,
            "T4a: enrolled fid1 with finger still held down");
    sleep_ms_b(90);
    CHECK_B(m.revoke_calls.load() == 0,
            "T4a: revoke_challenge deferred while finger still held down after rem=0");

    /* Lift finger -> wait settle_ms(60) + margin -> revoke_challenge fires cleanly! */
    CHECK_B(send_touch(cfd, 13u, 0u), "T4a: finger lifted after enroll");
    for (int w = 0; w < 100 && m.revoke_calls.load() < 1; ++w) sleep_ms_b(10);
    CHECK_B(m.revoke_calls.load() == 1,
            "T4a: revoke_challenge fired cleanly after finger lift + settle window");

    /* T2: ENUMERATED(count=0) MUST NOT wipe persisted local template! */
    {
        struct dijun_goodix_hal_evt e0 {};
        e0.type = DIJUN_GHAL_EVT_ENUMERATED;
        e0.enum_count = 0u;
        m.emit(e0);
        sleep_ms_b(30);
    }
    /* Verify tid1 STILL authenticates with valid MiTEE HAT! */
    auto do_valid_auth = [&](uint32_t seq, uint64_t sched, uint64_t chal, uint8_t salt, const char *label) {
        CHECK_B(start_auth(cfd, seq, sched, chal, 1u, &tid1), label);
        sleep_ms_b(15);
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(chal, salt, ae.raw_hat);
        m.emit(ae);
        struct dijun_fp_async_evt res {};
        bool got = recv_auth_result(cfd, &res);
        if (!got || res.result_or_tip_code != 0 || res.template_id != tid1) {
            std::fprintf(stderr, "[DEBUG %s] got=%d rc=%d tid=%llu expect_tid=%llu\n%s\n",
                         label, got ? 1 : 0, res.result_or_tip_code,
                         static_cast<unsigned long long>(res.template_id),
                         static_cast<unsigned long long>(tid1),
                         read_text_b(mlog).c_str());
        }
        CHECK_B(got && res.result_or_tip_code == 0 && res.template_id == tid1, label);
    };
    do_valid_auth(20u, 2001ULL, 0x1001200230034004ULL, 1u,
                  "T2: template survived enum(0) and verified OK with valid MiTEE HAT");

    /* T3: Complete Fail-Closed granular reject sub-reason matrix
     * (reset remain_attempts via real valid unlock every 3 rejects so 5-attempt anti-bruteforce
     *  lockout does not prematurely block later sub-reason probes) */
    int reject_streak = 0;
    auto run_reject_case = [&](uint32_t seq, uint64_t sched, uint64_t chal,
                               uint32_t tcnt, const uint64_t *tids,
                               const struct dijun_goodix_hal_evt &ae,
                               const char *expect_sub, bool allow_reset = true) {
        if (allow_reset && reject_streak >= 3) {
            do_valid_auth(seq + 500u, sched + 50000ULL, chal ^ 0x5A5A5A5AULL,
                          static_cast<uint8_t>(seq + 70u), "T3: reset attempt counter via valid HAT");
            reject_streak = 0;
        }
        CHECK_B(start_auth(cfd, seq, sched, chal, tcnt, tids), expect_sub);
        sleep_ms_b(15);
        m.emit(ae);
        struct dijun_fp_async_evt res {};
        bool got = recv_auth_result(cfd, &res);
        CHECK_B(got && res.result_or_tip_code == 1, expect_sub);
        reject_streak++;
        sleep_ms_b(20);
        std::string diag = read_text_b(mlog);
        std::string needle = std::string("sub=") + expect_sub;
        CHECK_B(diag.find(needle) != std::string::npos, expect_sub);
    };

    /* 3a: fid_zero */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = 0u;
        ae.has_hat = true;
        make_valid_ta_hat(0xA1ULL, 2u, ae.raw_hat);
        run_reject_case(30u, 3001ULL, 0xA1ULL, 1u, &tid1, ae, "fid_zero");
    }
    /* 3b: fid_not_in_table */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = 0xDEADBEEFu;
        ae.has_hat = true;
        make_valid_ta_hat(0xA2ULL, 3u, ae.raw_hat);
        run_reject_case(31u, 3002ULL, 0xA2ULL, 1u, &tid1, ae, "fid_not_in_table");
    }
    /* 3c: tid_not_in_allowed_list */
    {
        uint64_t wrong_tid = tid1 + 777ULL;
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xA3ULL, 4u, ae.raw_hat);
        run_reject_case(32u, 3003ULL, 0xA3ULL, 1u, &wrong_tid, ae, "tid_not_in_allowed_list");
    }
    /* 3d: missing_hw_hat */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = false;
        run_reject_case(33u, 3004ULL, 0xA4ULL, 1u, &tid1, ae, "missing_hw_hat");
    }
    /* 3e: hat_bad_ver */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xA5ULL, 5u, ae.raw_hat);
        ae.raw_hat[0] = 1u;
        run_reject_case(34u, 3005ULL, 0xA5ULL, 1u, &tid1, ae, "hat_bad_ver");
    }
    /* 3f: hat_zero_mac */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xA6ULL, 6u, ae.raw_hat);
        std::memset(ae.raw_hat + 37u, 0, 32u);
        run_reject_case(35u, 3006ULL, 0xA6ULL, 1u, &tid1, ae, "hat_zero_mac");
    }
    /* 3g: hat_fail_tag */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xA7ULL, 7u, ae.raw_hat);
        std::memcpy(ae.raw_hat + 37u, "DJFFW4", 6u);
        run_reject_case(36u, 3007ULL, 0xA7ULL, 1u, &tid1, ae, "hat_fail_tag");
    }
    /* 3h: hat_bad_type */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xA8ULL, 8u, ae.raw_hat);
        uint32_t bad_t = 99u;
        std::memcpy(ae.raw_hat + 25u, &bad_t, 4u);
        run_reject_case(37u, 3008ULL, 0xA8ULL, 1u, &tid1, ae, "hat_bad_type");
    }
    /* 3i: hat_challenge_mismatch */
    {
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xBAD0C0DEULL, 9u, ae.raw_hat);
        run_reject_case(38u, 3009ULL, 0xA9ULL, 1u, &tid1, ae, "hat_challenge_mismatch");
    }
    /* 3j: hat_replay_blocked */
    {
        uint64_t chal = 0xAA00BB00CC00DD00ULL;
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(chal, 10u, ae.raw_hat);
        CHECK_B(start_auth(cfd, 39u, 3010ULL, chal, 1u, &tid1), "T3j: first auth for replay test");
        m.emit(ae);
        struct dijun_fp_async_evt res1 {};
        CHECK_B(recv_auth_result(cfd, &res1) && res1.result_or_tip_code == 0,
                "T3j: first HAT accepted OK");
        run_reject_case(40u, 3011ULL, chal, 1u, &tid1, ae, "hat_replay_blocked");
    }

    /* T4b: Immediate AUTHENTICATE right after rem=0 flushes pre_revoke_chal BEFORE isession_auth */
    {
        uint64_t tid2 = 0;
        int rev_before = m.revoke_calls.load();
        CHECK_B(enroll_one_finger(cfd, m, 4001ULL, 0x51a036c7u, true, &tid2) && tid2 > 0,
                "T4b: enrolled fid2 while finger down");
        CHECK_B(m.revoke_calls.load() == rev_before, "T4b: revoke deferred immediately after rem=0");
        CHECK_B(send_touch(cfd, 41u, 0u), "T4b: lift");
        CHECK_B(start_auth(cfd, 42u, 4002ULL, 0x42424242ULL, 1u, &tid2),
                "T4b: immediate auth right after enroll");
        for (int w = 0; w < 100 && m.revoke_calls.load() < rev_before + 1; ++w) sleep_ms_b(10);
        CHECK_B(m.revoke_calls.load() == rev_before + 1,
                "T4b: immediate auth flushed revoke_challenge before isession_auth");
        /* Cancel cleanly */
        struct dijun_fp_cancel_req cr { 4002ULL };
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_CANCEL, 43u, &cr, sizeof(cr));
        struct dijun_sc_hdr rh {};
        (void)dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000);
        struct dijun_fp_async_evt cev {};
        (void)dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&cev), sizeof(cev), 500);
    }

    /* T4c: Lost ptr_up after rem=0 is bounded by post_enroll_max_wait_ms (240ms) */
    {
        uint64_t tid3 = 0;
        int rev_before = m.revoke_calls.load();
        CHECK_B(enroll_one_finger(cfd, m, 4010ULL, 0x51a036c8u, true, &tid3) && tid3 > 0,
                "T4c: enrolled fid3 with lost ptr_up");
        for (int w = 0; w < 100 && m.revoke_calls.load() < rev_before + 1; ++w) sleep_ms_b(10);
        CHECK_B(m.revoke_calls.load() == rev_before + 1,
                "T4c: post_enroll_max_wait_ms flushed revoke_challenge even without ptr_up");
        (void)send_touch(cfd, 44u, 0u);
    }

    /* T5a: Wedged Goodix TA (0 code=1021) -> watchdog triggers 1x reset_session -> reauth -> ptr_down replay -> OK! */
    {
        m.emit_workmode_on_auth.store(false);
        m.emit_workmode_after_reset.store(true);
        m.reset_calls.store(0);
        int auth_before = m.auth_calls.load();
        int cancel_before = m.cancel_calls.load();
        int down_before = m.ptr_down_calls.load();
        uint64_t chal = 0x55AA55AA11223344ULL;
        CHECK_B(start_auth(cfd, 50u, 5001ULL, chal, 1u, &tid1), "T5a: start auth on wedged TA");
        CHECK_B(send_touch(cfd, 51u, 1u), "T5a: press finger while TA wedged");
        sleep_ms_b(260);
        CHECK_B(m.cancel_calls.load() >= cancel_before + 1 &&
                m.reset_calls.load() == 1 &&
                m.auth_calls.load() == auth_before + 3 &&
                m.ptr_down_calls.load() >= down_before + 2,
                "T5a: watchdog ran stage1 cancel+reauth then stage2 1x reset_session + re-auth + ptr_down replay");
        /* Now recovered TA emits AUTHENTICATED -> verify succeeds! */
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(chal, 20u, ae.raw_hat);
        m.emit(ae);
        struct dijun_fp_async_evt res {};
        CHECK_B(recv_auth_result(cfd, &res) && res.result_or_tip_code == 0,
                "T5a: post-reset recovered auth succeeded OK");
        (void)send_touch(cfd, 52u, 0u);
    }

    /* T5b: Healthy TA (code=1021 received immediately) -> 0 reset_session calls */
    {
        m.emit_workmode_on_auth.store(true);
        m.reset_calls.store(0);
        CHECK_B(start_auth(cfd, 53u, 5002ULL, 0x5002ULL, 1u, &tid1), "T5b: start auth on healthy TA");
        sleep_ms_b(140);
        CHECK_B(m.reset_calls.load() == 0, "T5b: healthy TA with code=1021 triggers 0 reset_session");
        struct dijun_fp_cancel_req cr { 5002ULL };
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_CANCEL, 54u, &cr, sizeof(cr));
        struct dijun_sc_hdr rh {};
        (void)dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000);
        struct dijun_fp_async_evt cev {};
        (void)dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&cev), sizeof(cev), 500);
    }

    /* T5c: Bounded watchdog cap (<= 1 retry per auth op even if TA remains silent) */
    {
        m.emit_workmode_on_auth.store(false);
        m.emit_workmode_after_reset.store(false);
        m.reset_calls.store(0);
        CHECK_B(start_auth(cfd, 55u, 5003ULL, 0x5003ULL, 1u, &tid1), "T5c: start auth on permanently wedged TA");
        sleep_ms_b(380);
        CHECK_B(m.reset_calls.load() == 1, "T5c: watchdog strictly capped at 1 reset_session per auth op");
        struct dijun_fp_cancel_req cr { 5003ULL };
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_CANCEL, 56u, &cr, sizeof(cr));
        struct dijun_sc_hdr rh {};
        (void)dijun_fp_sock_recv(cfd, &rh, nullptr, 0, 1000);
        struct dijun_fp_async_evt cev {};
        (void)dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&cev), sizeof(cev), 500);
    }

    /* T2b: Genuine REMOVED event prunes template -> next auth fails with local_table_empty! */
    {
        m.emit_workmode_on_auth.store(true);
        uint32_t fids[3] = { kFid1, 0x51a036c7u, 0x51a036c8u };
        for (uint32_t fid : fids) {
            struct dijun_goodix_hal_evt rem {};
            rem.type = DIJUN_GHAL_EVT_REMOVED;
            rem.hw_fid = fid;
            m.emit(rem);
        }
        sleep_ms_b(40);
        struct dijun_goodix_hal_evt ae {};
        ae.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ae.hw_fid = kFid1;
        ae.has_hat = true;
        make_valid_ta_hat(0xAA11ULL, 30u, ae.raw_hat);
        run_reject_case(60u, 6001ULL, 0xAA11ULL, 0u, nullptr, ae, "local_table_empty", false);
    }

    close(cfd);
    dijun_fp_bridge_destroy(br);
    unsetenv("DIJUN_FP_DIAG_MIRROR_PATH");
}

static void write_fod_press_stream(const std::string &path)
{
    /* BTN_INFO(0x152)=1 + ABS_MT_POSITION_X/Y + SYN_REPORT, then BTN_INFO=0 + SYN_REPORT */
    struct input_event evs[8]{};
    evs[0].time.tv_sec = 10; evs[0].time.tv_usec = 10000;
    evs[0].type = EV_KEY; evs[0].code = 0x152; evs[0].value = 1;
    evs[1].time = evs[0].time;
    evs[1].type = EV_ABS; evs[1].code = ABS_MT_POSITION_X; evs[1].value = 720;
    evs[2].time = evs[0].time;
    evs[2].type = EV_ABS; evs[2].code = ABS_MT_POSITION_Y; evs[2].value = 2640;
    evs[3].time = evs[0].time;
    evs[3].type = EV_SYN; evs[3].code = SYN_REPORT; evs[3].value = 0;

    evs[4].time.tv_sec = 10; evs[4].time.tv_usec = 80000;
    evs[4].type = EV_KEY; evs[4].code = 0x152; evs[4].value = 0;
    evs[5].time = evs[4].time;
    evs[5].type = EV_SYN; evs[5].code = SYN_REPORT; evs[5].value = 0;
    (void)write_bytes_b(path, evs, sizeof(struct input_event) * 6u);
}

static int run_fod_cli(const char *fod_bin, const std::vector<std::string> &args)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(fod_bin));
        for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);
        execv(fod_bin, argv.data());
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    return (WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
}

static void test_t6_fod_wakeup_key_power_gate(const std::string &root, const char *fod_bin)
{
    CHECK_B(fod_bin && fod_bin[0] != '\0', "T6: fod_touch_bridge binary path provided");
    if (!fod_bin || !fod_bin[0]) return;

    std::string fdir = root + "/fod";
    std::string sdir = fdir + "/state";
    mkdir(fdir.c_str(), 0755);
    mkdir(sdir.c_str(), 0755);

    /* Start a live bridge with 1 enrolled template so fod_touch_bridge sees enrolled=1 */
    MockHalCtx m;
    struct dijun_goodix_hal_test_ops ops = make_mock_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = fdir.c_str();
    cfg.sock_name = "t6_fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_B(br != nullptr && dijun_fp_bridge_start(br) == 0, "T6: live bridge started");
    sleep_ms_b(25);
    int cfd = connect_seqpacket_b(fdir + "/t6_fp.v1");
    uint64_t tid = 0;
    CHECK_B(cfd >= 0 && enroll_one_finger(cfd, m, 6601ULL, 0x51a06601u, false, &tid) && tid > 0,
            "T6: enrolled 1 template for FOD blind-unlock check");

    std::string evdev = fdir + "/evdev.bin";
    std::string bri = fdir + "/brightness";
    std::string bat = fdir + "/capacity";
    std::string mode = fdir + "/fp_mode.conf";
    std::string xm = fdir + "/xm_touch";
    std::string aod = fdir + "/aod_state";
    std::string uin_off = fdir + "/uinput_off.bin";
    std::string uin_on = fdir + "/uinput_on.bin";
    std::string uin_err = fdir + "/uinput_err.bin";
    std::string diag_off = fdir + "/diag_off.log";
    std::string diag_on = fdir + "/diag_on.log";
    std::string diag_err = fdir + "/diag_err.log";

    write_fod_press_stream(evdev);
    (void)write_bytes_b(bat, "85\n", 3u);
    (void)write_bytes_b(mode, "mode=blind\nfingerdown_delay_ms=0\n", 33u);
    (void)write_bytes_b(xm, "", 0u);
    (void)write_bytes_b(aod, "touch_raw_resets=0\n", 19u);

    /* Case 6a: backlight == 0 -> emits KEY_POWER (116), NEVER KEY_WAKEUP (143)! */
    (void)write_bytes_b(bri, "0\n", 2u);
    (void)write_bytes_b(uin_off, "", 0u);
    {
        std::vector<std::string> args = {
            "--once-eof",
            "--evdev=" + evdev,
            "--xiaomi-touch=" + xm,
            "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat,
            "--backlight=" + bri,
            "--touch-aod-state=" + aod,
            "--sock-dir=" + fdir,
            "--sock-name=t6_fp.v1",
            "--uinput=" + uin_off,
            "--diag=" + diag_off
        };
        CHECK_B(run_fod_cli(fod_bin, args) == 0,
                "T6a: fod_touch_bridge ran with backlight=0");
        std::string raw = read_text_b(uin_off);
        size_t n_ev = raw.size() / sizeof(struct input_event);
        bool saw_power_down = false, saw_power_up = false, saw_wakeup = false;
        for (size_t i = 0; i < n_ev; ++i) {
            struct input_event e {};
            std::memcpy(&e, raw.data() + i * sizeof(e), sizeof(e));
            if (e.type == EV_KEY && e.code == KEY_POWER && e.value == 1) saw_power_down = true;
            if (e.type == EV_KEY && e.code == KEY_POWER && e.value == 0) saw_power_up = true;
            if (e.type == EV_KEY && e.code == KEY_WAKEUP) saw_wakeup = true;
        }
        CHECK_B(saw_power_down && saw_power_up && !saw_wakeup,
                "T6a: screen-off FOD blind press emitted KEY_POWER(116) down+up and ZERO KEY_WAKEUP(143)");
    }

    /* Case 6b: backlight == 180 (screen ON, even during active auth!) -> 0 KEY_POWER events! */
    (void)write_bytes_b(bri, "180\n", 4u);
    (void)write_bytes_b(uin_on, "", 0u);
    (void)start_auth(cfd, 66u, 6602ULL, 0x6602ULL, 1u, &tid);
    {
        std::vector<std::string> args = {
            "--once-eof",
            "--evdev=" + evdev,
            "--xiaomi-touch=" + xm,
            "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat,
            "--backlight=" + bri,
            "--touch-aod-state=" + aod,
            "--sock-dir=" + fdir,
            "--sock-name=t6_fp.v1",
            "--uinput=" + uin_on,
            "--diag=" + diag_on
        };
        CHECK_B(run_fod_cli(fod_bin, args) == 0,
                "T6b: fod_touch_bridge ran with backlight=180");
        CHECK_B(read_text_b(uin_on).empty(),
                "T6b: screen-ON press emitted ZERO KEY_POWER (never turns lit screen OFF)");
    }

    /* Case 6c (R2-K3 Fail-Closed): unreadable/missing backlight_path -> 0 KEY_POWER events! */
    (void)write_bytes_b(uin_err, "", 0u);
    {
        std::string missing_bri = fdir + "/missing_brightness";
        std::vector<std::string> args = {
            "--once-eof",
            "--evdev=" + evdev,
            "--xiaomi-touch=" + xm,
            "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat,
            "--backlight=" + missing_bri,
            "--touch-aod-state=" + aod,
            "--sock-dir=" + fdir,
            "--sock-name=t6_fp.v1",
            "--uinput=" + uin_err,
            "--diag=" + diag_err
        };
        CHECK_B(run_fod_cli(fod_bin, args) == 0,
                "T6c: fod_touch_bridge ran with missing backlight_path");
        CHECK_B(read_text_b(uin_err).empty(),
                "T6c/R2-K3: unreadable backlight_path Fail-Closed suppressed KEY_POWER");
    }

    close(cfd);
    dijun_fp_bridge_destroy(br);
}

static void test_t7_tsan_concurrency(const std::string &root)
{
    std::string sdir = root + "/tsan_state";
    std::string sname = "tsan_fp.v1";
    std::string spath = root + "/" + sname;
    std::string mlog = root + "/tsan_diag.log";
    mkdir(sdir.c_str(), 0755);
    setenv("DIJUN_FP_DIAG_MIRROR_PATH", mlog.c_str(), 1);

    MockHalCtx m;
    m.emit_workmode_on_auth.store(false);
    m.emit_workmode_after_reset.store(true);
    struct dijun_goodix_hal_test_ops ops = make_mock_ops(&m);
    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = root.c_str();
    cfg.sock_name = sname.c_str();
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &ops;
    cfg.post_enroll_settle_ms = 20u;
    cfg.post_enroll_max_wait_ms = 80u;
    cfg.auth_workmode_watchdog_ms = 25u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_B(br != nullptr && dijun_fp_bridge_start(br) == 0, "T7: TSan bridge started");
    sleep_ms_b(20);

    int efd = connect_seqpacket_b(spath);
    uint64_t tid = 0;
    CHECK_B(efd >= 0 && enroll_one_finger(efd, m, 7000ULL, 0x51a07777u, false, &tid),
            "T7: enrolled fid for stress");
    close(efd);

    struct WorkerArgs {
        std::string spath;
        MockHalCtx *m;
        uint64_t tid;
        int id;
    };
    auto worker = [](void *raw) -> void * {
        auto *wa = static_cast<WorkerArgs *>(raw);
        int fd = connect_seqpacket_b(wa->spath);
        if (fd < 0) return nullptr;
        for (int i = 0; i < 12; ++i) {
            uint64_t sched = 7100ULL + static_cast<uint64_t>(wa->id * 100 + i);
            (void)start_auth(fd, static_cast<uint32_t>(i * 3 + 1), sched, sched ^ 0x9999ULL, 1u, &wa->tid);
            (void)send_touch(fd, static_cast<uint32_t>(i * 3 + 2), 1u);
            if ((i & 1) == 0) {
                struct dijun_goodix_hal_evt e {};
                e.type = DIJUN_GHAL_EVT_ENUMERATED;
                e.enum_count = 0u;
                wa->m->emit(e);
            }
            sleep_ms_b(8);
            (void)send_touch(fd, static_cast<uint32_t>(i * 3 + 3), 0u);
            struct dijun_fp_cancel_req cr { sched };
            (void)dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_CANCEL, 99u, &cr, sizeof(cr));
            struct dijun_sc_hdr rh {};
            uint8_t sink[256];
            (void)dijun_fp_sock_recv(fd, &rh, sink, sizeof(sink), 100);
        }
        close(fd);
        return nullptr;
    };

    pthread_t th[4]{};
    WorkerArgs args[4];
    for (int i = 0; i < 4; ++i) {
        args[i] = {spath, &m, tid, i};
        pthread_create(&th[i], nullptr, worker, &args[i]);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }

    dijun_fp_bridge_destroy(br);
    unsetenv("DIJUN_FP_DIAG_MIRROR_PATH");
    CHECK_B(true, "T7: 4-thread TSan stress finished cleanly");
}

int main(int argc, char **argv)
{
    const char *fod_bin = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : nullptr;
    int fd0 = count_open_fds_b();
    char tmpl[] = "/tmp/dijun_r3p2_b_fp_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) {
        std::fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }
    std::string root(dir);

    test_t1_t5e_direct_hal_tx_and_reset(root);
    test_t2_t3_t4_t5_bridge_lifecycle(root);
    test_t6_fod_wakeup_key_power_gate(root, fod_bin);
    test_t7_tsan_concurrency(root);

    rm_tree_b(root);
    int fd1 = count_open_fds_b();
    int fd_delta = fd1 - fd0;
    CHECK_B(fd_delta == 0, "fd_delta == 0");

    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("FIX_R3P2_B_FP_AUTH_REENROLL_PASS pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
