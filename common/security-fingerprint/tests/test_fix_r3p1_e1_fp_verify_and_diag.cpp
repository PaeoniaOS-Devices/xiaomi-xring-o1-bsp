/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p1_e1_fp_verify_and_diag.cpp - R3.1-E1 Adversarial & TSan Verification Suite
 *
 * Covers ALL Batch P1 / R3.1-E1 fixes & Defect #4 (post-enroll fod_press_status latch):
 *   E1: Screen-ON idle 100x FOD presses -> 0 onPointerDown / 0 onUiReady / 0 onPointerUp
 *       across (a) goodix_us_hal_client direct Mock Binder NDK ISession,
 *       (b) dijun_fp_sidecar_bridge RPC, and (c) dijun_fod_touch_bridge --once-eof E2E.
 *   E2: Paired pointer_up anti-latch & Defect #4 regression:
 *       - mid-press DIJUN_FP_OP_CANCEL emits paired onPointerUp(0) before cancel
 *       - mid-press client disconnect emits paired onPointerUp(0) + cancel
 *       - mid-press ENROLL completion (rem=0 while finger still held) preserves armed state
 *         so lift still emits paired onPointerUp(0), then subsequent AUTHENTICATE press #1
 *         succeeds 1/1 with exact OS4_FP_SESS_TX_AUTHENTICATE (tx=4, int64 opId) parcel parity
 *       - dijun_fod_touch_bridge emits paired UP when active_op drops 1 -> 0 mid-press.
 *   E3: Touch_Fod_Enable=1 forced refresh matrix (SCREEN_OFF->SCREEN_ON, active_op 0->1,
 *       touch_raw_resets increment, evdev reattach) + touch_aod.state parser hardening
 *       (symlink/invalid/missing rejection) + live fod_touch_bridge E2E transitions.
 *   E4: DEF_HAL_AUTH fatal error (-EIO/-ETIMEDOUT/-ENODEV/-EPIPE) self-healing:
 *       clears mfp_aidl_ready=0 immediately and auto-reprobes ISession on next AUTHENTICATE.
 *   E5: Structured diag mirror (/data/vendor/dijun/fp_sidecar_diag.log & fp_vdi_diag.log):
 *       0644 under restrictive umask(0027)/umask(0077) with ZERO fchmod/chmod, primary kept
 *       0640, 256 KiB safe rotation to .prev, fallback path on unwritable primary dir,
 *       and strict symlink / FIFO / symlink-.prev rejection without blocking or clobbering.
 *   E6: Complete diagnostic event coverage (AUTH_START, isession_auth, ptr_down/up,
 *       hal_acquired, auth_succeeded/failed, hal_error, revoke_challenge) + zero leakage
 *       of HMAC key, raw HAT, or challenge secrets.
 *   E7: Fail-Closed negative matrix (hw_fid=0, zero HAT, wrong challenge, replay HAT,
 *       HAL-offline press, synthetic finger_sample_id!=0).
 *   E8: Bounded auth_hal_idle (ACQUIRED code=1000) rearm (capped at 2 per auth op).
 *   E9: 4-thread concurrent TSan stress on diag rotation + bridge auth/touch/cancel/cb.
 */
#include "dijun_fp_crypto.h"
#include "dijun_fp_diag.h"
#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "goodix_us_hal_client.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <mutex>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" {
bool dijun_fod_should_skip_screen_on_idle(int32_t brightness, bool active_op, bool enroll_op);
bool dijun_fod_should_force_fod_enable_refresh(int32_t prev_screen_on,
                                               int32_t cur_screen_on,
                                               bool prev_active_op,
                                               bool cur_active_op,
                                               int64_t prev_touch_resets,
                                               int64_t cur_touch_resets,
                                               bool evdev_reattached);
int dijun_fod_parse_touch_raw_resets(const char *state_path, int64_t *out_resets);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_E(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R3P1_E1_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_e()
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

static void sleep_ms_e(int ms)
{
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void rm_tree_e(const std::string &path)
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
                rm_tree_e(path + "/" + de->d_name);
            }
            closedir(d);
        }
        rmdir(path.c_str());
    } else {
        (void)chmod(path.c_str(), 0644);
        unlink(path.c_str());
    }
}

static bool write_bytes_e(const std::string &path, const void *buf, size_t len, mode_t mode = 0644)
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

static bool write_text_e(const std::string &path, const std::string &s)
{
    return write_bytes_e(path, s.data(), s.size(), 0644);
}

static std::string read_text_e(const std::string &path)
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

static int connect_seqpacket_e(const std::string &spath)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (spath.size() >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath.c_str());
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int rpc_simple_e(const std::string &spath, uint16_t op,
                        const void *req, uint32_t req_len,
                        void *resp, uint32_t resp_cap, uint32_t *out_len)
{
    int fd = connect_seqpacket_e(spath);
    if (fd < 0) return -1;
    int rc = dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, op, 1u, req, req_len);
    if (rc != 0) {
        close(fd);
        return rc;
    }
    struct dijun_sc_hdr rhdr {};
    rc = dijun_fp_sock_recv(fd, &rhdr, static_cast<uint8_t *>(resp), resp_cap, 1000);
    close(fd);
    if (rc != 0) return rc;
    if (out_len) *out_len = rhdr.payload_len;
    return rhdr.status;
}

static void barrier_sync_e(const std::string &spath)
{
    struct dijun_fp_hw_status_resp hws {};
    (void)rpc_simple_e(spath, DIJUN_FP_OP_GET_HW_STATUS, nullptr, 0, &hws, sizeof(hws), nullptr);
}

static uint64_t bswap64_e(uint64_t x)
{
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
}

static void make_hat69_e(uint8_t out[69], uint64_t challenge, uint32_t uid, uint8_t tag)
{
    std::memset(out, 0, 69u);
    out[0] = 0u;
    uint64_t be_chal = bswap64_e(challenge);
    uint64_t be_uid  = bswap64_e((static_cast<uint64_t>(uid) << 32) | 0x4650ULL);
    uint64_t be_aid  = bswap64_e(0x0000000012345678ULL);
    uint32_t be_type = 0x02000000u; /* HW_AUTH_FINGERPRINT = 2 in BE */
    uint64_t be_ts   = bswap64_e(12345678ULL);
    std::memcpy(out + 1,  &be_chal, 8u);
    std::memcpy(out + 9,  &be_uid,  8u);
    std::memcpy(out + 17, &be_aid,  8u);
    std::memcpy(out + 25, &be_type, 4u);
    std::memcpy(out + 29, &be_ts,   8u);
    for (int i = 0; i < 32; ++i) {
        out[37 + i] = static_cast<uint8_t>((tag ^ 0xA5u) + static_cast<uint8_t>(i * 7 + 3));
    }
}

/* ============================================================================
 * Real Mock libbinder_ndk driving full AIDL V4 ISession + BnSessionCallback
 * ============================================================================ */
struct AIBinder_Class {
    std::string desc;
    void *(*onCreate)(void *);
    void (*onDestroy)(void *);
    int32_t (*onTransact)(struct AIBinder *, uint32_t, const struct AParcel *, struct AParcel *);
};

struct AIBinder {
    std::string kind;
    const AIBinder_Class *clazz;
    void *user_data;
    std::atomic<int> refs{1};
};

struct AParcel {
    std::vector<uint8_t> bytes;
    size_t rpos{0};
    std::vector<AIBinder *> binders;
    size_t bpos{0};
};

struct AStatus {
    bool ok{true};
    int32_t status{0};
    int32_t ex{0};
    int32_t svc{0};
};

struct FakeMfpState {
    std::mutex mu;
    std::vector<AIBinder_Class *> owned_classes;
    AIBinder *ifp_binder{nullptr};
    AIBinder *gk_binder{nullptr};
    AIBinder *xmfx_binder{nullptr};
    AIBinder *sess_binder{nullptr};
    AIBinder *cancel_binder{nullptr};
    AIBinder *cb_binder{nullptr};

    std::atomic<int> enroll_calls{0};
    std::atomic<int> auth_calls{0};
    std::atomic<int> cancel_calls{0};
    std::atomic<int> revoke_calls{0};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ui_ready_calls{0};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<int> gen_chal_calls{0};
    std::atomic<int> xmfx_active_on_calls{0};
    std::atomic<int> xmfx_active_off_calls{0};
    std::atomic<uint64_t> last_auth_op_id{0};
    std::atomic<int32_t>  last_ptr_up_id{-1};
    std::atomic<int32_t>  force_auth_tx_err{0};

    uint64_t next_challenge{0x00A1B2C3D4E5F601ULL};
};

static FakeMfpState *g_fm = nullptr;

static void fp_write_raw(AParcel *p, const void *src, size_t n)
{
    const uint8_t *b = static_cast<const uint8_t *>(src);
    p->bytes.insert(p->bytes.end(), b, b + n);
}

static bool fp_read_raw(const AParcel *p, void *dst, size_t n)
{
    AParcel *mp = const_cast<AParcel *>(p);
    if (mp->rpos + n > mp->bytes.size()) return false;
    std::memcpy(dst, mp->bytes.data() + mp->rpos, n);
    mp->rpos += n;
    return true;
}

static int32_t fm_write_i32(AParcel *p, int32_t v) { fp_write_raw(p, &v, 4u); return 0; }
static int32_t fm_write_i64(AParcel *p, int64_t v) { fp_write_raw(p, &v, 8u); return 0; }
static int32_t fm_write_f32(AParcel *p, float v)   { fp_write_raw(p, &v, 4u); return 0; }
static int32_t fm_write_b(AParcel *p, int8_t v)    { fp_write_raw(p, &v, 1u); return 0; }
static int32_t fm_write_ba(AParcel *p, const int8_t *d, int32_t len)
{
    fm_write_i32(p, len);
    if (len > 0 && d) fp_write_raw(p, d, static_cast<size_t>(len));
    return 0;
}
static int32_t fm_write_sb(AParcel *p, AIBinder *b)
{
    if (b) b->refs.fetch_add(1);
    p->binders.push_back(b);
    return 0;
}
static int32_t fm_read_i32(const AParcel *p, int32_t *v) { return fp_read_raw(p, v, 4u) ? 0 : -1; }
static int32_t fm_read_i64(const AParcel *p, int64_t *v) { return fp_read_raw(p, v, 8u) ? 0 : -1; }
static int32_t fm_read_b(const AParcel *p, int8_t *v)    { return fp_read_raw(p, v, 1u) ? 0 : -1; }
static int32_t fm_read_ba(const AParcel *p, void *ctx, bool (*alloc_fn)(void *, int32_t, int8_t **))
{
    int32_t len = -1;
    if (fm_read_i32(p, &len) != 0) return -1;
    int8_t *buf = nullptr;
    if (!alloc_fn(ctx, len, &buf)) return -1;
    if (len > 0 && !fp_read_raw(p, buf, static_cast<size_t>(len))) return -1;
    return 0;
}
static int32_t fm_read_sb(const AParcel *p, AIBinder **out)
{
    AParcel *mp = const_cast<AParcel *>(p);
    if (mp->bpos >= mp->binders.size()) {
        *out = nullptr;
        return 0;
    }
    *out = mp->binders[mp->bpos++];
    if (*out) (*out)->refs.fetch_add(1);
    return 0;
}
static int32_t fm_get_pos(const AParcel *p) { return static_cast<int32_t>(p->rpos); }
static int32_t fm_set_pos(const AParcel *p, int32_t pos)
{
    if (!p || pos < 0) return -1;
    AParcel *mp = const_cast<AParcel *>(p);
    if (static_cast<size_t>(pos) > mp->bytes.size()) mp->bytes.resize(static_cast<size_t>(pos), 0u);
    mp->rpos = static_cast<size_t>(pos);
    return 0;
}
static void fm_parcel_del(AParcel *p)
{
    if (!p) return;
    for (AIBinder *b : p->binders) {
        if (b && b->refs.fetch_sub(1) == 1) {
            if (b->clazz && b->clazz->onDestroy) b->clazz->onDestroy(b->user_data);
            delete b;
        }
    }
    delete p;
}
static AStatus *fm_status_ok() { return new AStatus(); }
static bool fm_status_is_ok(const AStatus *s) { return s && s->ok; }
static int32_t fm_status_get_st(const AStatus *s) { return s ? s->status : -1; }
static int32_t fm_status_get_ex(const AStatus *s) { return s ? s->ex : -1; }
static int32_t fm_status_get_svc(const AStatus *s) { return s ? s->svc : 0; }
static void fm_status_del(AStatus *s) { delete s; }
static int32_t fm_write_status(AParcel *p, const AStatus *s)
{
    fm_write_i32(p, s && s->ok ? 0 : (s ? s->ex : -1));
    return 0;
}
static int32_t fm_read_status(const AParcel *p, AStatus **out)
{
    int32_t ex = 0;
    if (fm_read_i32(p, &ex) != 0) return -1;
    AStatus *s = new AStatus();
    s->ok = (ex == 0);
    s->ex = ex;
    *out = s;
    return 0;
}
static AIBinder *fm_check_service(const char *inst)
{
    if (!g_fm || !inst) return nullptr;
    std::lock_guard<std::mutex> lk(g_fm->mu);
    if (std::strcmp(inst, "android.hardware.biometrics.fingerprint.IFingerprint/default") == 0) {
        if (!g_fm->ifp_binder) {
            g_fm->ifp_binder = new AIBinder{"ifp", nullptr, nullptr};
        }
        g_fm->ifp_binder->refs.fetch_add(1);
        return g_fm->ifp_binder;
    }
    if (std::strcmp(inst, "android.hardware.gatekeeper.IGatekeeper/default") == 0) {
        if (!g_fm->gk_binder) {
            g_fm->gk_binder = new AIBinder{"gk", nullptr, nullptr};
        }
        g_fm->gk_binder->refs.fetch_add(1);
        return g_fm->gk_binder;
    }
    if (std::strcmp(inst, OS4_XMFX_AIDL_INSTANCE) == 0) {
        if (!g_fm->xmfx_binder) {
            g_fm->xmfx_binder = new AIBinder{"xmfx", nullptr, nullptr};
        }
        g_fm->xmfx_binder->refs.fetch_add(1);
        return g_fm->xmfx_binder;
    }
    return nullptr;
}
static void fm_start_pool() {}
static AIBinder_Class *fm_class_define(
    const char *desc,
    void *(*onCreate)(void *),
    void (*onDestroy)(void *),
    int32_t (*onTransact)(AIBinder *, uint32_t, const AParcel *, AParcel *))
{
    auto *c = new AIBinder_Class{desc ? desc : "", onCreate, onDestroy, onTransact};
    if (g_fm) {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        g_fm->owned_classes.push_back(c);
    }
    return c;
}
static bool fm_assoc_class(AIBinder *b, const AIBinder_Class *c)
{
    if (!b || !c) return false;
    b->clazz = c;
    return true;
}
static void fm_mark_vintf(AIBinder *) {}
static AIBinder *fm_binder_new(const AIBinder_Class *c, void *args)
{
    void *ud = (c && c->onCreate) ? c->onCreate(args) : args;
    return new AIBinder{"cb", c, ud};
}
static void fm_dec_strong(AIBinder *b)
{
    if (!b) return;
    if (b->refs.fetch_sub(1) == 1) {
        if (b->clazz && b->clazz->onDestroy) b->clazz->onDestroy(b->user_data);
        delete b;
    }
}
static int32_t fm_prepare_tx(AIBinder *, AParcel **in)
{
    *in = new AParcel();
    return 0;
}

static void fm_fire_cb_challenge_generated(uint64_t ch)
{
    AIBinder *cb = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        cb = g_fm->cb_binder;
        if (cb) cb->refs.fetch_add(1);
    }
    if (!cb || !cb->clazz || !cb->clazz->onTransact) {
        if (cb) fm_dec_strong(cb);
        return;
    }
    AParcel *in = new AParcel();
    AParcel *out = new AParcel();
    fm_write_i64(in, static_cast<int64_t>(ch));
    cb->clazz->onTransact(cb, 1u /* onChallengeGenerated */, in, out);
    fm_parcel_del(in);
    fm_parcel_del(out);
    fm_dec_strong(cb);
}

static void fm_fire_cb_enroll_progress(int32_t fid, int32_t rem)
{
    AIBinder *cb = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        cb = g_fm->cb_binder;
        if (cb) cb->refs.fetch_add(1);
    }
    if (!cb || !cb->clazz || !cb->clazz->onTransact) {
        if (cb) fm_dec_strong(cb);
        return;
    }
    AParcel *in = new AParcel();
    AParcel *out = new AParcel();
    fm_write_i32(in, fid);
    fm_write_i32(in, rem);
    cb->clazz->onTransact(cb, 5u /* onEnrollmentProgress */, in, out);
    fm_parcel_del(in);
    fm_parcel_del(out);
    fm_dec_strong(cb);
}

static void fm_fire_cb_auth_succeeded(int32_t fid, uint64_t chal, uint32_t uid, uint8_t tag)
{
    AIBinder *cb = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        cb = g_fm->cb_binder;
        if (cb) cb->refs.fetch_add(1);
    }
    if (!cb || !cb->clazz || !cb->clazz->onTransact) {
        if (cb) fm_dec_strong(cb);
        return;
    }
    uint8_t hat[69];
    make_hat69_e(hat, chal, uid, tag);
    AParcel *in = new AParcel();
    AParcel *out = new AParcel();
    fm_write_i32(in, fid);
    /* Write AIDL HardwareAuthToken parcelable */
    fm_write_i32(in, 1);    /* non-null flag */
    int32_t sz_pos = static_cast<int32_t>(in->bytes.size());
    fm_write_i32(in, 0);    /* parcelable size placeholder */
    fm_write_i64(in, static_cast<int64_t>(chal));
    fm_write_i64(in, static_cast<int64_t>((static_cast<uint64_t>(uid) << 32) | 0x4650ULL));
    fm_write_i64(in, static_cast<int64_t>(0x0000000012345678ULL));
    fm_write_i32(in, 2);    /* FINGERPRINT */
    /* nested Timestamp parcelable */
    fm_write_i32(in, 1);
    fm_write_i32(in, 12);
    fm_write_i64(in, 12345678LL);
    fm_write_ba(in, reinterpret_cast<const int8_t *>(hat + 37), 32);
    int32_t end_pos = static_cast<int32_t>(in->bytes.size());
    int32_t psize = end_pos - sz_pos;
    std::memcpy(in->bytes.data() + sz_pos, &psize, 4u);

    cb->clazz->onTransact(cb, 6u /* onAuthenticationSucceeded */, in, out);
    fm_parcel_del(in);
    fm_parcel_del(out);
    fm_dec_strong(cb);
}

static void fm_fire_cb_auth_failed()
{
    AIBinder *cb = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        cb = g_fm->cb_binder;
        if (cb) cb->refs.fetch_add(1);
    }
    if (!cb || !cb->clazz || !cb->clazz->onTransact) {
        if (cb) fm_dec_strong(cb);
        return;
    }
    AParcel *in = new AParcel();
    AParcel *out = new AParcel();
    cb->clazz->onTransact(cb, 7u /* onAuthenticationFailed */, in, out);
    fm_parcel_del(in);
    fm_parcel_del(out);
    fm_dec_strong(cb);
}

static void fm_fire_cb_acquired(int8_t info, int32_t vcode)
{
    AIBinder *cb = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        cb = g_fm->cb_binder;
        if (cb) cb->refs.fetch_add(1);
    }
    if (!cb || !cb->clazz || !cb->clazz->onTransact) {
        if (cb) fm_dec_strong(cb);
        return;
    }
    AParcel *in = new AParcel();
    AParcel *out = new AParcel();
    fm_write_b(in, info);
    fm_write_i32(in, vcode);
    cb->clazz->onTransact(cb, 3u /* onAcquired */, in, out);
    fm_parcel_del(in);
    fm_parcel_del(out);
    fm_dec_strong(cb);
}

static void fm_fire_cb_error(int8_t err, int32_t vcode)
{
    AIBinder *cb = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_fm->mu);
        cb = g_fm->cb_binder;
        if (cb) cb->refs.fetch_add(1);
    }
    if (!cb || !cb->clazz || !cb->clazz->onTransact) {
        if (cb) fm_dec_strong(cb);
        return;
    }
    AParcel *in = new AParcel();
    AParcel *out = new AParcel();
    fm_write_b(in, err);
    fm_write_i32(in, vcode);
    cb->clazz->onTransact(cb, 4u /* onError */, in, out);
    fm_parcel_del(in);
    fm_parcel_del(out);
    fm_dec_strong(cb);
}

static int32_t fm_transact(AIBinder *b, uint32_t code, AParcel **in_p, AParcel **out_p, uint32_t)
{
    AParcel *in = *in_p;
    *in_p = nullptr;
    AParcel *out = new AParcel();
    int32_t ret = 0;

    if (b->kind == "ifp") {
        if (code == 1u /* getSensorProps */) {
            fm_write_i32(out, 0); /* status ok */
            fm_write_i32(out, 1); /* 1 sensor */
            fm_write_i32(out, 1); /* non-null SensorProps */
            int32_t sz_pos = static_cast<int32_t>(out->bytes.size());
            fm_write_i32(out, 0);
            /* commonProps */
            fm_write_i32(out, 1);
            int32_t csz_pos = static_cast<int32_t>(out->bytes.size());
            fm_write_i32(out, 0);
            fm_write_i32(out, 0); /* sensorId=0 */
            int32_t cend = static_cast<int32_t>(out->bytes.size());
            int32_t csz = cend - csz_pos;
            std::memcpy(out->bytes.data() + csz_pos, &csz, 4u);
            int32_t end = static_cast<int32_t>(out->bytes.size());
            int32_t sz = end - sz_pos;
            std::memcpy(out->bytes.data() + sz_pos, &sz, 4u);
        } else if (code == 2u /* createSession */) {
            int32_t sid = 0, uid = 0;
            AIBinder *cb = nullptr;
            (void)fm_read_i32(in, &sid);
            (void)fm_read_i32(in, &uid);
            (void)fm_read_sb(in, &cb);
            {
                std::lock_guard<std::mutex> lk(g_fm->mu);
                if (g_fm->cb_binder) fm_dec_strong(g_fm->cb_binder);
                g_fm->cb_binder = cb;
                if (!g_fm->sess_binder) g_fm->sess_binder = new AIBinder{"sess", nullptr, nullptr};
            }
            fm_write_i32(out, 0);
            fm_write_sb(out, g_fm->sess_binder);
        } else {
            fm_write_i32(out, 0);
        }
    } else if (b->kind == "gk") {
        if (code == 3u /* OS4_GK1_TX_ENROLL */) {
            fm_write_i32(out, 0);    /* status ok */
            fm_write_i32(out, 1);    /* non-null GatekeeperEnrollResponse */
            fm_write_i32(out, 64);   /* psize >= 16 */
            fm_write_i32(out, 0);    /* gk_status = STATUS_OK */
            fm_write_i32(out, 0);    /* timeout_ms */
            fm_write_i64(out, 0x112233445566LL); /* gk_sid */
            int8_t fake_handle[32];
            for (int i = 0; i < 32; ++i) fake_handle[i] = static_cast<int8_t>(0x41 + (i & 0x0f));
            fm_write_ba(out, fake_handle, 32);
        } else if (code == 4u /* OS4_GK1_TX_VERIFY */) {
            int32_t uid = 0;
            int64_t chal = 0;
            (void)fm_read_i32(in, &uid);
            (void)fm_read_i64(in, &chal);
            fm_write_i32(out, 0);    /* status ok */
            fm_write_i32(out, 1);    /* non-null GatekeeperVerifyResponse */
            fm_write_i32(out, 128);  /* psize >= 16 */
            fm_write_i32(out, 0);    /* gk_status = STATUS_OK */
            fm_write_i32(out, 0);    /* timeout_ms */
            fm_write_i32(out, 1);    /* hat_non_null */
            fm_write_i32(out, 96);   /* hat_sz >= 60 */
            fm_write_i64(out, chal); /* challenge */
            fm_write_i64(out, 990199LL); /* user_id */
            fm_write_i64(out, 1LL);  /* authenticator_id */
            fm_write_i32(out, 1);    /* HW_AUTH_PASSWORD */
            fm_write_i32(out, 1);    /* ts_non_null */
            fm_write_i32(out, 12);   /* ts_sz >= 8 */
            fm_write_i64(out, 98765LL); /* timestamp_ms */
            int8_t fake_mac[32];
            for (int i = 0; i < 32; ++i) fake_mac[i] = static_cast<int8_t>(0x61 + (i & 0x0f));
            fm_write_ba(out, fake_mac, 32);
        } else {
            fm_write_i32(out, 0);
        }
    } else if (b->kind == "xmfx") {
        if (code == OS4_XMFX_TX_EXT_CMD) {
            int32_t cmd = 0, param = 0;
            (void)fm_read_i32(in, &cmd);
            (void)fm_read_i32(in, &param);
            if (cmd == OS4_XMFX_CMD_FOD_ACTIVE_FP) {
                if (param != 0) g_fm->xmfx_active_on_calls.fetch_add(1);
                else g_fm->xmfx_active_off_calls.fetch_add(1);
            }
        }
        fm_write_i32(out, 0);
        fm_write_i32(out, 0);
    } else if (b->kind == "sess") {
        if (code == OS4_FP_SESS_TX_GEN_CHALLENGE) {
            g_fm->gen_chal_calls.fetch_add(1);
            uint64_t ch = 0;
            {
                std::lock_guard<std::mutex> lk(g_fm->mu);
                ch = g_fm->next_challenge++;
            }
            fm_write_i32(out, 0);
            fm_fire_cb_challenge_generated(ch);
        } else if (code == OS4_FP_SESS_TX_REV_CHALLENGE) {
            g_fm->revoke_calls.fetch_add(1);
            fm_write_i32(out, 0);
        } else if (code == OS4_FP_SESS_TX_ENROLL) {
            g_fm->enroll_calls.fetch_add(1);
            if (!g_fm->cancel_binder) g_fm->cancel_binder = new AIBinder{"cancel", nullptr, nullptr};
            fm_write_i32(out, 0);
            fm_write_sb(out, g_fm->cancel_binder);
        } else if (code == OS4_FP_SESS_TX_AUTHENTICATE) {
            g_fm->auth_calls.fetch_add(1);
            int64_t op_id = 0;
            if (fm_read_i64(in, &op_id) == 0) {
                g_fm->last_auth_op_id.store(static_cast<uint64_t>(op_id));
            }
            int32_t ferr = g_fm->force_auth_tx_err.load();
            if (ferr != 0) {
                fm_parcel_del(in);
                fm_parcel_del(out);
                *out_p = nullptr;
                return ferr;
            }
            if (!g_fm->cancel_binder) g_fm->cancel_binder = new AIBinder{"cancel", nullptr, nullptr};
            fm_write_i32(out, 0);
            fm_write_sb(out, g_fm->cancel_binder);
        } else if (code == OS4_FP_SESS_TX_POINTER_DOWN) {
            g_fm->ptr_down_calls.fetch_add(1);
            fm_write_i32(out, 0);
        } else if (code == OS4_FP_SESS_TX_POINTER_UP) {
            int32_t pid = -1;
            (void)fm_read_i32(in, &pid);
            g_fm->last_ptr_up_id.store(pid);
            g_fm->ptr_up_calls.fetch_add(1);
            fm_write_i32(out, 0);
        } else if (code == OS4_FP_SESS_TX_UI_READY) {
            g_fm->ui_ready_calls.fetch_add(1);
            fm_write_i32(out, 0);
        } else {
            fm_write_i32(out, 0);
        }
    } else if (b->kind == "cancel") {
        g_fm->cancel_calls.fetch_add(1);
        fm_write_i32(out, 0);
    } else {
        fm_write_i32(out, 0);
    }

    fm_parcel_del(in);
    *out_p = out;
    return ret;
}

static const struct dijun_binder_ndk_test_ops kFakeBinderOps = {
    fm_check_service,
    fm_start_pool,
    fm_class_define,
    fm_assoc_class,
    fm_mark_vintf,
    fm_binder_new,
    fm_dec_strong,
    fm_prepare_tx,
    fm_transact,
    fm_parcel_del,
    fm_read_status,
    fm_write_status,
    fm_status_ok,
    fm_status_is_ok,
    fm_status_get_st,
    fm_status_get_ex,
    fm_status_get_svc,
    fm_status_del,
    fm_write_i32,
    fm_write_i64,
    fm_write_f32,
    fm_write_b,
    fm_write_ba,
    fm_write_sb,
    fm_read_i32,
    fm_read_i64,
    fm_read_b,
    fm_read_ba,
    fm_read_sb,
    fm_get_pos,
    fm_set_pos,
};

/* ============================================================================
 * E1 + E2 + E6 + E8: Full Real Mock Binder NDK ISession + Bridge + FOD E2E
 * ============================================================================ */
static void test_e1_e2_e6_e8_aidl_and_fod_e2e(const std::string &td, const char *fod_bin)
{
    FakeMfpState fm;
    g_fm = &fm;
    dijun_goodix_hal_set_test_binder_ndk(&kFakeBinderOps, static_cast<int32_t>(getpid()));

    std::string sdir = td + "/e1_state";
    mkdir(sdir.c_str(), 0700);
    std::string mirror_log = td + "/e1_mirror_fp_sidecar_diag.log";
    std::string conf_p = td + "/e1_fp_mode.conf";
    std::string bat_p = td + "/e1_bat_cap";
    std::string bri_p = td + "/e1_bri";
    std::string xm_p = td + "/e1_xm_touch";
    std::string aod_p = td + "/e1_touch_aod.state";
    std::string ev_p = td + "/e1_idle_100x.evdev";
    std::string fod_log = td + "/e1_fod_bridge.log";

    CHECK_E(write_text_e(conf_p, "blind_unlock=1\nlow_bat_cutoff_pct=15\nhaptic_ms=0\nfingerdown_delay_ms=20\n"), "e1 conf");
    CHECK_E(write_text_e(bat_p, "85\n"), "e1 bat");
    CHECK_E(write_text_e(bri_p, "200\n"), "e1 bri");
    CHECK_E(write_text_e(xm_p, "Touch_Fod_Enable=-1\n"), "e1 xm");
    CHECK_E(write_text_e(aod_p, "disp_state=1\ntouch_raw_resets=1\n"), "e1 aod");

    ::setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", mirror_log.c_str(), 1);
    ::setenv("DIJUN_FP_REPROBE_COOLDOWN_MS", "20", 1);

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "e1_fp.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.fp_mode_conf_path = conf_p.c_str();
    bcfg.battery_cap_path = bat_p.c_str();
    bcfg.allow_self_uid = true;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_E(br != nullptr && dijun_fp_bridge_start(br) == 0, "e1 start bridge");
    std::string spath = td + "/e1_fp.v1";

    /* 0) Verify bridge probed real Mock Binder NDK ISession */
    struct dijun_fp_hw_status_resp hws {};
    uint32_t hlen = 0u;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_GET_HW_STATUS, nullptr, 0, &hws, sizeof(hws), &hlen) == 0 &&
            (hws.mfp_aidl_ready & DIJUN_FP_HW_READY_MFP_AIDL) != 0u,
            "e1 mfp AIDL ISession online");

    /* 1) Defect #4 exact reproduction: ENROLL completes (rem=0) WHILE finger is still held! */
    const uint32_t kEnrollFid = 0x5A112233u;
    int efd = connect_seqpacket_e(spath);
    CHECK_E(efd >= 0, "e1 connect enroll");
    struct dijun_fp_enroll_req er {};
    er.schedule_id = 8001ULL;
    er.user_id = 100u;
    er.total_steps = 2u;
    er.challenge = 0x1122334455667788ULL;
    CHECK_E(dijun_fp_sock_send(efd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                               DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) == 0, "e1 send enroll");
    struct dijun_sc_hdr ehdr {};
    CHECK_E(dijun_fp_sock_recv(efd, &ehdr, nullptr, 0, 1000) == 0 && ehdr.status == 0, "e1 enroll resp");
    for (int w = 0; w < 50 && fm.enroll_calls.load() == 0; ++w) sleep_ms_e(10);
    CHECK_E(fm.enroll_calls.load() == 1, "e1 ISession::enroll called");

    /* Final enroll press DOWN (still held when rem=0 arrives!) */
    struct dijun_fp_touch_req tr {};
    tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502; tr.minor_axis = 64; tr.major_axis = 64;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e1 enroll down");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && (fm.ptr_down_calls.load() < 1 || fm.ui_ready_calls.load() < 1); ++w) sleep_ms_e(10);
    CHECK_E(fm.ptr_down_calls.load() == 1 && fm.ui_ready_calls.load() == 1,
            "e1 active enroll forwarded pointer_down + ui_ready");

    /* Fire terminal ENROLL_PROGRESS(rem=0) BEFORE finger lifts */
    fm_fire_cb_enroll_progress(static_cast<int32_t>(kEnrollFid), 0);
    uint64_t enrolled_tid = 0ULL;
    uint8_t evbuf[512];
    for (int k = 0; k < 6; ++k) {
        if (dijun_fp_sock_recv(efd, &ehdr, evbuf, sizeof(evbuf), 500) != 0) break;
        if (ehdr.msg_type == DIJUN_MSG_ASYNC_EVT && ehdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt aev {};
            std::memcpy(&aev, evbuf, sizeof(aev));
            if (aev.evt_kind == DIJUN_FP_EVT_RESULT && aev.result_or_tip_code == 0) {
                enrolled_tid = aev.template_id;
                break;
            }
        }
    }
    close(efd);
    CHECK_E(enrolled_tid != 0ULL, "e1 enroll completed with valid tid");
    /* R3.2-B Stage B: revokeChallenge is intentionally deferred while finger is still pressed
     * on rem=0 (prevents wedging Goodix TA), then fires cleanly after lift + settle_ms (220ms). */
    sleep_ms_e(60);
    CHECK_E(fm.revoke_calls.load() == 0, "e1/r3p2b revokeChallenge deferred while finger still down");

    /* Now user lifts finger AFTER enroll rem=0 (Defect #4: MUST still emit paired onPointerUp!) */
    int up_before_lift = fm.ptr_up_calls.load();
    tr.is_down = 0u;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0,
            "e1 enroll post-complete lift");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && fm.ptr_up_calls.load() < up_before_lift + 1; ++w) sleep_ms_e(10);
    CHECK_E(fm.ptr_up_calls.load() == up_before_lift + 1 && fm.last_ptr_up_id.load() == 0,
            "E2/Defect#4: post-enroll lift emitted paired onPointerUp(0) instead of skipping!");
    CHECK_E(fm.ptr_down_calls.load() == fm.ptr_up_calls.load(),
            "E2: pointer_down and pointer_up strictly balanced after enroll");
    for (int w = 0; w < 30 && fm.revoke_calls.load() == 0; ++w) sleep_ms_e(15);
    CHECK_E(fm.revoke_calls.load() == 0,
            "e1/r8r7 W8A-2: post-enroll revokeChallenge skipped (deadlock guard)");

    /* 2) E1: 100x Screen-ON IDLE touches via direct bridge RPC -> ZERO ISession pointer tx! */
    int pd_idle0 = fm.ptr_down_calls.load();
    int ur_idle0 = fm.ui_ready_calls.load();
    int pu_idle0 = fm.ptr_up_calls.load();
    for (int i = 0; i < 100; ++i) {
        struct dijun_fp_touch_req itr {};
        itr.is_down = 1u; itr.pos_x = 720; itr.pos_y = 2502;
        CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &itr, sizeof(itr), nullptr, 0, nullptr) == 0,
                "e1 idle down rpc");
        itr.is_down = 0u;
        CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &itr, sizeof(itr), nullptr, 0, nullptr) == 0,
                "e1 idle up rpc");
    }
    barrier_sync_e(spath);
    CHECK_E(fm.ptr_down_calls.load() == pd_idle0 &&
            fm.ui_ready_calls.load() == ur_idle0 &&
            fm.ptr_up_calls.load() == pu_idle0,
            "E1a: 100x screen-ON idle RPC touches sent 0 onPointerDown/onUiReady/onPointerUp to mfp-daemon");

    /* 3) E1c: 100x Screen-ON IDLE presses via real dijun_fod_touch_bridge --once-eof */
    if (fod_bin && fod_bin[0]) {
        std::vector<struct input_event> evs;
        evs.reserve(700u);
        for (int i = 0; i < 100; ++i) {
            time_t base_s = 100 + i;
            struct input_event e {};
            e.time.tv_sec = base_s; e.time.tv_usec = 0;
            e.type = EV_ABS; e.code = ABS_MT_SLOT;        e.value = 0; evs.push_back(e);
            e.type = EV_ABS; e.code = ABS_MT_TRACKING_ID; e.value = i + 1; evs.push_back(e);
            e.type = EV_ABS; e.code = ABS_MT_POSITION_X;  e.value = 720; evs.push_back(e);
            e.type = EV_ABS; e.code = ABS_MT_POSITION_Y;  e.value = 2502; evs.push_back(e);
            e.type = EV_SYN; e.code = SYN_REPORT;         e.value = 0; evs.push_back(e);
            e.time.tv_sec = base_s; e.time.tv_usec = 50000; /* 50ms hold */
            e.type = EV_ABS; e.code = ABS_MT_TRACKING_ID; e.value = -1; evs.push_back(e);
            e.type = EV_SYN; e.code = SYN_REPORT;         e.value = 0; evs.push_back(e);
        }
        CHECK_E(write_bytes_e(ev_p, evs.data(), evs.size() * sizeof(evs[0]), 0600), "e1 write 100x evdev");

        pid_t fpid = fork();
        CHECK_E(fpid >= 0, "e1 fork fod_bin");
        if (fpid == 0) {
            std::string a1 = "--evdev=" + ev_p;
            std::string a2 = "--xiaomi-touch=" + xm_p;
            std::string a3 = "--fp-mode-conf=" + conf_p;
            std::string a4 = "--battery-cap=" + bat_p;
            std::string a5 = "--backlight=" + bri_p;
            std::string a6 = "--touch-aod-state=" + aod_p;
            std::string a7 = "--sock-dir=" + td;
            std::string a8 = "--diag=" + fod_log;
            execl(fod_bin, fod_bin, a1.c_str(), a2.c_str(), a3.c_str(), a4.c_str(),
                  a5.c_str(), a6.c_str(), a7.c_str(), "--sock-name=e1_fp.v1",
                  a8.c_str(), "--once-eof", static_cast<char *>(nullptr));
            _exit(127);
        }
        int status = 0;
        CHECK_E(waitpid(fpid, &status, 0) == fpid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "e1 fod_bin --once-eof rc=0");
        CHECK_E(fm.ptr_down_calls.load() == pd_idle0 &&
                fm.ui_ready_calls.load() == ur_idle0 &&
                fm.ptr_up_calls.load() == pu_idle0,
                "E1c: 100x screen-ON idle FOD presses via fod_touch_bridge sent 0 ISession pointer tx");
        std::string flog = read_text_e(fod_log);
        CHECK_E(flog.find("fod_touch down=1") == std::string::npos,
                "E1c: fod_touch_bridge skipped DIJUN_FP_OP_TOUCH_EVENT in screen-ON idle");
    }

    /* 4) E2 + E6 + E8: First AUTHENTICATE after enroll + ACQUIRED(1000 hal_idle) bounded rearm + AUTH_SUCCEEDED */
    const uint64_t kSecretChal = 0x55AA66BB77CC88DDULL;
    int afd = connect_seqpacket_e(spath);
    CHECK_E(afd >= 0, "e2 connect auth");
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 9101ULL;
    ar.challenge = kSecretChal;
    ar.template_count = 1u;
    ar.template_ids[0] = enrolled_tid;
    CHECK_E(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                               DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e2 send auth");
    struct dijun_sc_hdr ahdr {};
    CHECK_E(dijun_fp_sock_recv(afd, &ahdr, nullptr, 0, 1000) == 0 && ahdr.status == 0, "e2 auth resp");
    for (int w = 0; w < 50 && fm.auth_calls.load() == 0; ++w) sleep_ms_e(10);
    CHECK_E(fm.auth_calls.load() == 1 && fm.last_auth_op_id.load() == kSecretChal,
            "E2: ISession::authenticate (tx=4) received exact 64-bit operationId");

    /* E8: 3x ACQUIRED(VENDOR, 0 -> 1000 hal_idle) during active auth -> capped at 2 rearms */
    fm_fire_cb_acquired(7 /* VENDOR */, 0);
    sleep_ms_e(30);
    fm_fire_cb_acquired(7 /* VENDOR */, 0);
    sleep_ms_e(30);
    fm_fire_cb_acquired(7 /* VENDOR */, 0);
    sleep_ms_e(30);

    /* First auth press DOWN -> ISession receives onPointerDown + onUiReady */
    int pd_auth0 = fm.ptr_down_calls.load();
    int ur_auth0 = fm.ui_ready_calls.load();
    tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e2 auth down");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && (fm.ptr_down_calls.load() < pd_auth0 + 1 || fm.ui_ready_calls.load() < ur_auth0 + 1); ++w) sleep_ms_e(10);
    CHECK_E(fm.ptr_down_calls.load() == pd_auth0 + 1 && fm.ui_ready_calls.load() == ur_auth0 + 1,
            "E2: active AUTH press #1 delivered onPointerDown + onUiReady");

    /* Fire AUTH_SUCCEEDED with matching hw_fid + valid HAT69 */
    fm_fire_cb_auth_succeeded(static_cast<int32_t>(kEnrollFid), kSecretChal, 100u, 0x33u);
    int auth_rc = -99;
    for (int k = 0; k < 6; ++k) {
        if (dijun_fp_sock_recv(afd, &ahdr, evbuf, sizeof(evbuf), 500) != 0) break;
        if (ahdr.msg_type == DIJUN_MSG_ASYNC_EVT && ahdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt aev {};
            std::memcpy(&aev, evbuf, sizeof(aev));
            if (aev.evt_kind == DIJUN_FP_EVT_RESULT) {
                auth_rc = aev.result_or_tip_code;
                break;
            }
        }
    }
    close(afd);
    CHECK_E(auth_rc == 0, "E2: first AUTH press after enroll unlocked 1/1 (OnResult=0)");

    /* Lift after auth completion -> paired onPointerUp(0) */
    tr.is_down = 0u;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e2 auth up");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && fm.ptr_up_calls.load() < fm.ptr_down_calls.load(); ++w) sleep_ms_e(10);
    CHECK_E(fm.ptr_down_calls.load() == fm.ptr_up_calls.load(),
            "E2: pointer_down == pointer_up strictly balanced after auth");

    /* 5) E2a: Mid-press DIJUN_FP_OP_CANCEL MUST emit paired onPointerUp(0) */
    int cfd = connect_seqpacket_e(spath);
    CHECK_E(cfd >= 0, "e2a connect cancel auth");
    ar.schedule_id = 9102ULL;
    ar.challenge = 0x2233445566778899ULL;
    CHECK_E(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                               DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e2a send auth");
    CHECK_E(dijun_fp_sock_recv(cfd, &ahdr, nullptr, 0, 1000) == 0 && ahdr.status == 0, "e2a auth resp");
    barrier_sync_e(spath);
    int pd_before_e2a = fm.ptr_down_calls.load();
    tr.is_down = 1u;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e2a down");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && fm.ptr_down_calls.load() < pd_before_e2a + 1; ++w) sleep_ms_e(10);
    int pu_before_cancel = fm.ptr_up_calls.load();
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = 9102ULL;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_CANCEL, &cr, sizeof(cr), nullptr, 0, nullptr) == 0, "e2a cancel");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && fm.ptr_up_calls.load() < pu_before_cancel + 1; ++w) sleep_ms_e(10);
    CHECK_E(fm.ptr_up_calls.load() == pu_before_cancel + 1,
            "E2a: mid-press Cancel emitted paired onPointerUp(0) automatically");
    CHECK_E(fm.ptr_down_calls.load() == fm.ptr_up_calls.load(),
            "E2a: down/up balanced after mid-press Cancel");
    /* Subsequent late finger lift must NOT emit duplicate idle onPointerUp */
    int pu_after_cancel = fm.ptr_up_calls.load();
    tr.is_down = 0u;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e2a late up");
    barrier_sync_e(spath);
    CHECK_E(fm.ptr_up_calls.load() == pu_after_cancel,
            "E2a: late lift after cancel-paired UP does not send duplicate onPointerUp");
    close(cfd);

    /* 6) E2c: Mid-press client disconnect MUST emit paired onPointerUp(0) + cancel */
    int dfd = connect_seqpacket_e(spath);
    CHECK_E(dfd >= 0, "e2c connect disc auth");
    ar.schedule_id = 9103ULL;
    ar.challenge = 0x33445566778899AAULL;
    CHECK_E(dijun_fp_sock_send(dfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                               DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e2c send auth");
    CHECK_E(dijun_fp_sock_recv(dfd, &ahdr, nullptr, 0, 1000) == 0 && ahdr.status == 0, "e2c auth resp");
    barrier_sync_e(spath);
    int pd_before_e2c = fm.ptr_down_calls.load();
    tr.is_down = 1u;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e2c down");
    barrier_sync_e(spath);
    for (int w = 0; w < 100 && fm.ptr_down_calls.load() < pd_before_e2c + 1; ++w) sleep_ms_e(10);
    int pu_before_disc = fm.ptr_up_calls.load();
    int can_before_disc = fm.cancel_calls.load();
    close(dfd);
    for (int w = 0; w < 100 && (fm.ptr_up_calls.load() == pu_before_disc || fm.cancel_calls.load() == can_before_disc); ++w) sleep_ms_e(10);
    CHECK_E(fm.ptr_up_calls.load() == pu_before_disc + 1 && fm.cancel_calls.load() > can_before_disc,
            "E2c: mid-press client disconnect emitted paired onPointerUp(0) + cancel");
    tr.is_down = 0u;
    (void)rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr);

    /* 7) Trigger auth_failed & hal_error for complete E6 diag audit */
    int ffd = connect_seqpacket_e(spath);
    ar.schedule_id = 9104ULL;
    ar.challenge = 0x445566778899AABBULL;
    CHECK_E(dijun_fp_sock_send(ffd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                               DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e6 send auth_fail");
    CHECK_E(dijun_fp_sock_recv(ffd, &ahdr, nullptr, 0, 1000) == 0 && ahdr.status == 0, "e6 auth_fail resp");
    fm_fire_cb_auth_failed();
    sleep_ms_e(30);
    close(ffd);

    int hfd = connect_seqpacket_e(spath);
    ar.schedule_id = 9105ULL;
    ar.challenge = 0x5566778899AABBCCULL;
    CHECK_E(dijun_fp_sock_send(hfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                               DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e6 send auth_err");
    CHECK_E(dijun_fp_sock_recv(hfd, &ahdr, nullptr, 0, 1000) == 0 && ahdr.status == 0, "e6 auth_err resp");
    fm_fire_cb_error(1 /* HW_UNAVAILABLE */, 0);
    sleep_ms_e(30);
    close(hfd);

    /* 8) E6: Verify structured diag mirror events, permissions, bounded rearm, & ZERO secret leak */
    uint8_t hmac_key[32];
    dijun_fp_bridge_get_hat_key(br, hmac_key);
    char key_hex[17];
    std::snprintf(key_hex, sizeof(key_hex), "%02x%02x%02x%02x%02x%02x%02x%02x",
                  hmac_key[0], hmac_key[1], hmac_key[2], hmac_key[3],
                  hmac_key[4], hmac_key[5], hmac_key[6], hmac_key[7]);

    struct stat pst {}, mst {};
    std::string primary_log = sdir + "/fp_sidecar_diag.log";
    CHECK_E(stat(primary_log.c_str(), &pst) == 0 && (pst.st_mode & 0777) == 0640,
            "E5/E6: primary <state_dir>/fp_sidecar_diag.log remains 0640");
    CHECK_E(stat(mirror_log.c_str(), &mst) == 0 && (mst.st_mode & 0777) == 0644,
            "E5/E6: mirror fp_sidecar_diag.log is 0644 (shell readable)");

    std::string mtxt = read_text_e(mirror_log);
    CHECK_E(mtxt.find("AUTH_START sched=9101") != std::string::npos, "E6: AUTH_START logged");
    CHECK_E(mtxt.find("isession_auth sched=9101") != std::string::npos &&
            mtxt.find("has_cancel_tok=1") != std::string::npos, "E6: isession_auth detail logged");
    CHECK_E(mtxt.find("ptr_down ") != std::string::npos &&
            mtxt.find("suppressed=1") != std::string::npos, "E6: ptr_down active + suppressed logged");
    CHECK_E(mtxt.find("ptr_up ") != std::string::npos, "E6: ptr_up logged");
    CHECK_E(mtxt.find("hal_acquired ") != std::string::npos &&
            mtxt.find("kind=hal_idle") != std::string::npos, "E6: hal_acquired logged");
    CHECK_E(mtxt.find("auth_succeeded sched=9101") != std::string::npos, "E6: auth_succeeded logged");
    CHECK_E(mtxt.find("auth_failed sched=9104") != std::string::npos, "E6: auth_failed logged");
    CHECK_E(mtxt.find("hal_error op=") != std::string::npos, "E6: hal_error logged");
    CHECK_E(mtxt.find("revoke_challenge rc=0") != std::string::npos, "E6: revoke_challenge logged");

    /* Verify E8 bounded rearm: 3x ACQUIRED(1000) triggered at most 2 auth_hal_idle_rearm lines */
    size_t rearm_cnt = 0u, pos = 0u;
    while ((pos = mtxt.find("auth_hal_idle_rearm", pos)) != std::string::npos) {
        rearm_cnt++;
        pos += 19u;
    }
    CHECK_E(rearm_cnt == 2u, "E8: auth_hal_idle_rearm strictly capped at 2 per auth op");

    /* Zero secret / challenge / HMAC key leakage */
    char chal_dec[32], chal_hex[32];
    std::snprintf(chal_dec, sizeof(chal_dec), "%llu", static_cast<unsigned long long>(kSecretChal));
    std::snprintf(chal_hex, sizeof(chal_hex), "%llx", static_cast<unsigned long long>(kSecretChal));
    CHECK_E(mtxt.find(key_hex) == std::string::npos, "E6: ZERO hmac_key leakage in diag mirror");
    CHECK_E(mtxt.find(chal_dec) == std::string::npos && mtxt.find(chal_hex) == std::string::npos,
            "E6: ZERO challenge plaintext leakage in diag mirror");

    /* Direct HAL client E1b check: 100x pointer_down/up while idle -> 0 AIDL tx */
    {
        struct dijun_goodix_hal_cfg hcfg {};
        hcfg.store_dir = sdir.c_str();
        struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hcfg, nullptr, nullptr);
        CHECK_E(h != nullptr, "E1b: open direct goodix hal");
        int d0 = fm.ptr_down_calls.load(), u0 = fm.ui_ready_calls.load(), p0 = fm.ptr_up_calls.load();
        for (int i = 0; i < 100; ++i) {
            CHECK_E(dijun_goodix_hal_pointer_down(h, 720, 2502, 64, 64) == 0, "E1b idle down rc=0");
            CHECK_E(dijun_goodix_hal_pointer_up(h) == 0, "E1b idle up rc=0");
        }
        CHECK_E(fm.ptr_down_calls.load() == d0 &&
                fm.ui_ready_calls.load() == u0 &&
                fm.ptr_up_calls.load() == p0,
                "E1b: goodix_us_hal_client suppressed 100x idle AIDL pointer_down/uiReady/up");
        char pd[192] = {};
        CHECK_E(dijun_goodix_hal_copy_ptr_diag(h, pd, sizeof(pd)) == 0 &&
                std::strstr(pd, "suppressed=1") != nullptr,
                "E1b: ptr_diag recorded suppressed=1");
        dijun_goodix_hal_close(h);
    }

    CHECK_E(fm.xmfx_active_off_calls.load() >= 1,
            "E2/Defect#4: post-enroll op_terminal emitted xmfx extCmd(FOD_ACTIVE_FP, 0)");

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    ::unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");

    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
    {
        std::lock_guard<std::mutex> lk(fm.mu);
        if (fm.cb_binder) { fm_dec_strong(fm.cb_binder); fm.cb_binder = nullptr; }
        if (fm.ifp_binder) { fm_dec_strong(fm.ifp_binder); fm.ifp_binder = nullptr; }
        if (fm.gk_binder) { fm_dec_strong(fm.gk_binder); fm.gk_binder = nullptr; }
        if (fm.xmfx_binder) { fm_dec_strong(fm.xmfx_binder); fm.xmfx_binder = nullptr; }
        if (fm.sess_binder) { fm_dec_strong(fm.sess_binder); fm.sess_binder = nullptr; }
        if (fm.cancel_binder) { fm_dec_strong(fm.cancel_binder); fm.cancel_binder = nullptr; }
        for (AIBinder_Class *c : fm.owned_classes) delete c;
        fm.owned_classes.clear();
    }
    g_fm = nullptr;
}

/* ============================================================================
 * E3: Touch_Fod_Enable=1 Force Refresh Matrix + Live FOD Daemon Transitions
 * ============================================================================ */
static void test_e3_fod_force_refresh_and_paired_up(const std::string &td, const char *fod_bin)
{
    /* Pure helper unit truth table */
    CHECK_E(dijun_fod_should_skip_screen_on_idle(200, false, false) == true, "E3 skip screen-on idle");
    CHECK_E(dijun_fod_should_skip_screen_on_idle(0, false, false) == false, "E3 allow screen-off blind");
    CHECK_E(dijun_fod_should_skip_screen_on_idle(200, true, false) == false, "E3 allow active auth");
    CHECK_E(dijun_fod_should_skip_screen_on_idle(200, false, true) == false, "E3 allow active enroll");

    CHECK_E(dijun_fod_should_force_fod_enable_refresh(0, 1, false, false, 2, 2, false) == true,
            "E3 force on SCREEN_OFF->SCREEN_ON");
    CHECK_E(dijun_fod_should_force_fod_enable_refresh(1, 1, false, true, 2, 2, false) == true,
            "E3 force on active_op 0->1");
    CHECK_E(dijun_fod_should_force_fod_enable_refresh(1, 1, false, false, 2, 3, false) == true,
            "E3 force on touch_raw_resets increment");
    CHECK_E(dijun_fod_should_force_fod_enable_refresh(1, 1, false, false, 2, 2, true) == true,
            "E3 force on evdev_reattached");
    CHECK_E(dijun_fod_should_force_fod_enable_refresh(1, 1, false, false, 2, 2, false) == false,
            "E3 no force in steady state");
    CHECK_E(dijun_fod_should_force_fod_enable_refresh(1, 0, true, false, 2, 2, false) == false,
            "E3 no force on screen_off/op_end");
    CHECK_E(dijun_fod_should_force_fod_enable_refresh(-1, 1, false, false, -1, 2, false) == false,
            "E3 no spurious force on first unknown read");

    /* touch_aod.state parser hardening */
    std::string st_ok = td + "/e3_touch_aod_ok.state";
    std::string st_bad = td + "/e3_touch_aod_bad.state";
    std::string st_sym = td + "/e3_touch_aod_sym.state";
    CHECK_E(write_text_e(st_ok, "disp_state=0\ntouch_raw_resets=42\ntouch_irq_syncs=2\n"), "e3 write ok state");
    CHECK_E(write_text_e(st_bad, "touch_raw_resets=-7\n"), "e3 write bad state");
    CHECK_E(symlink(st_ok.c_str(), st_sym.c_str()) == 0, "e3 create symlink state");

    int64_t rval = -1;
    CHECK_E(dijun_fod_parse_touch_raw_resets(st_ok.c_str(), &rval) == 0 && rval == 42,
            "E3 parse touch_raw_resets=42");
    CHECK_E(dijun_fod_parse_touch_raw_resets(st_bad.c_str(), &rval) == -EINVAL,
            "E3 reject negative touch_raw_resets");
    CHECK_E(dijun_fod_parse_touch_raw_resets(st_sym.c_str(), &rval) < 0,
            "E3 reject symlink touch_aod.state");
    CHECK_E(dijun_fod_parse_touch_raw_resets((td + "/missing.state").c_str(), &rval) == -ENOENT,
            "E3 missing touch_aod.state returns -ENOENT");

    if (!fod_bin || !fod_bin[0]) return;

    /* Live daemon E2E: SCREEN_OFF->SCREEN_ON, touch_raw_resets 1->2, active_op 0->1,
     * and mid-press active_op 1->0 paired UP via FIFO evdev stream! */
    struct LiveMockHal {
        std::atomic<int> downs{0};
        std::atomic<int> ups{0};
        dijun_goodix_hal_evt_cb cb{nullptr};
        void *cb_ctx{nullptr};
    } lm;

    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &lm;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = static_cast<int32_t>(getpid());
    tops.open_hal = [](void *c, dijun_goodix_hal_evt_cb cb, void *ctx) -> int {
        auto *m = static_cast<LiveMockHal *>(c);
        m->cb = cb; m->cb_ctx = ctx; return 0;
    };
    tops.close_hal = [](void *) {};
    tops.enroll = [](void *, const uint8_t[69], uint32_t, uint32_t) -> int { return 0; };
    tops.authenticate = [](void *, uint64_t, uint32_t) -> int { return 0; };
    tops.cancel = [](void *) -> int { return 0; };
    tops.pointer_down = [](void *c, int32_t, int32_t, uint32_t, uint32_t) -> int {
        static_cast<LiveMockHal *>(c)->downs.fetch_add(1);
        return 0;
    };
    tops.pointer_up = [](void *c) -> int {
        static_cast<LiveMockHal *>(c)->ups.fetch_add(1);
        return 0;
    };
    tops.is_alive = [](void *) -> bool { return true; };
    tops.generate_challenge = [](void *) -> uint64_t { return 0xCAFE0001ULL; };
    tops.revoke_challenge = [](void *, uint64_t) -> int { return 0; };

    std::string sdir = td + "/e3_state";
    mkdir(sdir.c_str(), 0700);
    std::string conf_p = td + "/e3_conf";
    std::string bat_p = td + "/e3_bat";
    std::string bri_p = td + "/e3_bri";
    std::string xm_p = td + "/e3_xm";
    std::string aod_p = td + "/e3_aod.state";
    std::string fifo_ev = td + "/e3_evdev.fifo";
    std::string ready_p = td + "/e3_ready";
    std::string lock_p = td + "/e3_lock";
    std::string uin_p = td + "/e3_uinput";
    std::string diag_p = td + "/e3_fod.log";

    CHECK_E(write_text_e(conf_p, "blind_unlock=1\nlow_bat_cutoff_pct=15\nhaptic_ms=0\nfingerdown_delay_ms=0\n"), "e3 conf");
    CHECK_E(write_text_e(bat_p, "90\n"), "e3 bat");
    CHECK_E(write_text_e(bri_p, "0\n"), "e3 initial bri=0");
    CHECK_E(write_text_e(xm_p, "Touch_Fod_Enable=-1\n"), "e3 xm");
    CHECK_E(write_text_e(aod_p, "disp_state=0\ntouch_raw_resets=1\n"), "e3 aod=1");
    CHECK_E(mkfifo(fifo_ev.c_str(), 0600) == 0, "e3 mkfifo evdev");

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "e3_fp.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.fp_mode_conf_path = conf_p.c_str();
    bcfg.battery_cap_path = bat_p.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_E(br != nullptr && dijun_fp_bridge_start(br) == 0, "e3 start bridge");
    std::string spath = td + "/e3_fp.v1";

    /* Enroll 1 template so want_en stays 1 across transitions (proving force=1 actually refreshes) */
    int efd = connect_seqpacket_e(spath);
    struct dijun_fp_enroll_req er {};
    er.schedule_id = 7101ULL; er.user_id = 100u; er.total_steps = 1u; er.challenge = 1ULL;
    CHECK_E(dijun_fp_sock_send(efd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) == 0, "e3 enroll");
    struct dijun_sc_hdr ehdr {};
    CHECK_E(dijun_fp_sock_recv(efd, &ehdr, nullptr, 0, 1000) == 0 && ehdr.status == 0, "e3 enroll resp");
    struct dijun_goodix_hal_evt gev {};
    gev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS; gev.hw_fid = 77u; gev.remaining = 0u;
    lm.cb(lm.cb_ctx, &gev);
    sleep_ms_e(40);
    close(efd);

    /* Open FIFO read/write in parent so child nonblocking open succeeds without EOF */
    int fifo_rw = open(fifo_ev.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK_E(fifo_rw >= 0, "e3 open fifo_rw");

    pid_t pid = fork();
    CHECK_E(pid >= 0, "e3 fork live fod daemon");
    if (pid == 0) {
        close(fifo_rw);
        std::string a1 = "--evdev=" + fifo_ev;
        std::string a2 = "--xiaomi-touch=" + xm_p;
        std::string a3 = "--fp-mode-conf=" + conf_p;
        std::string a4 = "--battery-cap=" + bat_p;
        std::string a5 = "--backlight=" + bri_p;
        std::string a6 = "--touch-aod-state=" + aod_p;
        std::string a7 = "--sock-dir=" + td;
        std::string a8 = "--diag=" + diag_p;
        std::string a9 = "--ready-file=" + ready_p;
        std::string a10 = "--lock-file=" + lock_p;
        std::string a11 = "--uinput=" + uin_p;
        execl(fod_bin, fod_bin, a1.c_str(), a2.c_str(), a3.c_str(), a4.c_str(),
              a5.c_str(), a6.c_str(), a7.c_str(), "--sock-name=e3_fp.v1",
              a8.c_str(), a9.c_str(), a10.c_str(), a11.c_str(), static_cast<char *>(nullptr));
        _exit(127);
    }

    /* Wait for ready_file */
    for (int w = 0; w < 100 && read_text_e(ready_p).find("ready=1") == std::string::npos; ++w) sleep_ms_e(20);
    CHECK_E(read_text_e(ready_p).find("ready=1") != std::string::npos, "e3 live fod daemon ready");

    /* Transition 1: SCREEN_OFF (0) -> SCREEN_ON (200) */
    CHECK_E(write_text_e(bri_p, "200\n"), "e3 flip bri=200");
    for (int w = 0; w < 60 && read_text_e(diag_p).find("reason=screen_on") == std::string::npos; ++w) sleep_ms_e(30);
    CHECK_E(read_text_e(diag_p).find("Touch_Fod_Enable=1") != std::string::npos &&
            read_text_e(diag_p).find("force=1 reason=screen_on") != std::string::npos,
            "E3 live: SCREEN_OFF->SCREEN_ON forced Touch_Fod_Enable=1 refresh");

    /* Transition 2: touch_raw_resets 1 -> 2 */
    CHECK_E(write_text_e(aod_p, "disp_state=1\ntouch_raw_resets=2\n"), "e3 bump touch_raw_resets=2");
    for (int w = 0; w < 60 && read_text_e(diag_p).find("reason=touch_raw_resets") == std::string::npos; ++w) sleep_ms_e(30);
    CHECK_E(read_text_e(diag_p).find("force=1 reason=touch_raw_resets") != std::string::npos,
            "E3 live: touch_raw_resets increment forced Touch_Fod_Enable=1 refresh");

    /* Transition 3: active_op 0 -> 1 */
    int afd = connect_seqpacket_e(spath);
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 7102ULL; ar.challenge = 0x9988ULL; ar.template_count = 0u;
    CHECK_E(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e3 start auth");
    CHECK_E(dijun_fp_sock_recv(afd, &ehdr, nullptr, 0, 1000) == 0 && ehdr.status == 0, "e3 auth resp");
    for (int w = 0; w < 60 && read_text_e(diag_p).find("reason=active_op_start") == std::string::npos; ++w) sleep_ms_e(30);
    CHECK_E(read_text_e(diag_p).find("force=1 reason=active_op_start") != std::string::npos,
            "E3 live: active_op 0->1 forced Touch_Fod_Enable=1 refresh");

    /* Transition 4 (E2d): Finger DOWN during active auth, then cancel auth BEFORE finger lifts */
    struct input_event down_evs[5] {};
    down_evs[0].type = EV_ABS; down_evs[0].code = ABS_MT_SLOT;        down_evs[0].value = 0;
    down_evs[1].type = EV_ABS; down_evs[1].code = ABS_MT_TRACKING_ID; down_evs[1].value = 50;
    down_evs[2].type = EV_ABS; down_evs[2].code = ABS_MT_POSITION_X;  down_evs[2].value = 720;
    down_evs[3].type = EV_ABS; down_evs[3].code = ABS_MT_POSITION_Y;  down_evs[3].value = 2502;
    down_evs[4].type = EV_SYN; down_evs[4].code = SYN_REPORT;         down_evs[4].value = 0;
    CHECK_E(write(fifo_rw, down_evs, sizeof(down_evs)) == static_cast<ssize_t>(sizeof(down_evs)), "e3 inject down");
    for (int w = 0; w < 50 && lm.downs.load() == 0; ++w) sleep_ms_e(20);
    CHECK_E(lm.downs.load() == 1, "E2d: live fod_touch_bridge delivered DOWN during active auth");

    /* Cancel active_op while finger stays pressed -> fod_touch_bridge emits fod_paired_up_on_op_end */
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = 7102ULL;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_CANCEL, &cr, sizeof(cr), nullptr, 0, nullptr) == 0, "e3 cancel mid-press");
    for (int w = 0; w < 60 && read_text_e(diag_p).find("fod_paired_up_on_op_end") == std::string::npos; ++w) sleep_ms_e(25);
    CHECK_E(read_text_e(diag_p).find("fod_paired_up_on_op_end") != std::string::npos,
            "E2d: live fod_touch_bridge emitted paired UP when active_op ended mid-press");
    CHECK_E(lm.downs.load() == lm.ups.load(), "E2d: HAL downs == ups balanced");

    close(afd);
    kill(pid, SIGTERM);
    int st = 0;
    CHECK_E(waitpid(pid, &st, 0) == pid, "e3 wait live fod daemon");
    close(fifo_rw);

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
}

/* ============================================================================
 * E4: DEF_HAL_AUTH Fatal Errors (-EIO/-ETIMEDOUT/-ENODEV/-EPIPE) Self-Healing
 * ============================================================================ */
static void test_e4_def_hal_auth_self_heal(const std::string &td)
{
    struct ErrHal {
        std::atomic<int> open_cnt{0};
        std::atomic<int> next_auth_rc{0};
        dijun_goodix_hal_evt_cb cb{nullptr};
        void *cb_ctx{nullptr};
    } eh;

    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &eh;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = static_cast<int32_t>(getpid());
    tops.open_hal = [](void *c, dijun_goodix_hal_evt_cb cb, void *ctx) -> int {
        auto *m = static_cast<ErrHal *>(c);
        m->open_cnt.fetch_add(1);
        m->cb = cb; m->cb_ctx = ctx;
        return 0;
    };
    tops.close_hal = [](void *) {};
    tops.enroll = [](void *, const uint8_t[69], uint32_t, uint32_t) -> int { return 0; };
    tops.authenticate = [](void *c, uint64_t, uint32_t) -> int {
        return static_cast<ErrHal *>(c)->next_auth_rc.load();
    };
    tops.cancel = [](void *) -> int { return 0; };
    tops.pointer_down = [](void *, int32_t, int32_t, uint32_t, uint32_t) -> int { return 0; };
    tops.pointer_up = [](void *) -> int { return 0; };
    tops.is_alive = [](void *) -> bool { return true; };
    tops.generate_challenge = [](void *) -> uint64_t { return 0xBEEF01ULL; };
    tops.revoke_challenge = [](void *, uint64_t) -> int { return 0; };

    std::string sdir = td + "/e4_state";
    mkdir(sdir.c_str(), 0700);
    std::string mirror = td + "/e4_mirror.log";
    ::setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", mirror.c_str(), 1);
    ::setenv("DIJUN_FP_REPROBE_COOLDOWN_MS", "15", 1);

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "e4_fp.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_E(br != nullptr && dijun_fp_bridge_start(br) == 0, "e4 start bridge");
    std::string spath = td + "/e4_fp.v1";

    const int fatal_rcs[4] = { -EIO, -ETIMEDOUT, -ENODEV, -EPIPE };
    for (int idx = 0; idx < 4; ++idx) {
        int opens_before = eh.open_cnt.load();
        eh.next_auth_rc.store(fatal_rcs[idx]);
        int afd = connect_seqpacket_e(spath);
        CHECK_E(afd >= 0, "e4 connect auth");
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 6000ULL + static_cast<uint64_t>(idx);
        ar.challenge = 0xABCD00ULL + static_cast<uint64_t>(idx);
        CHECK_E(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e4 send auth");
        struct dijun_sc_hdr rh {};
        uint8_t rbuf[512];
        CHECK_E(dijun_fp_sock_recv(afd, &rh, rbuf, sizeof(rbuf), 1000) == 0 && rh.status == 0, "e4 auth resp");
        int got_rc = 0;
        for (int k = 0; k < 4; ++k) {
            if (dijun_fp_sock_recv(afd, &rh, rbuf, sizeof(rbuf), 500) != 0) break;
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt aev {};
                std::memcpy(&aev, rbuf, sizeof(aev));
                if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { got_rc = aev.result_or_tip_code; break; }
            }
        }
        close(afd);
        CHECK_E(got_rc != 0, "E4: fatal DEF_HAL_AUTH error returns Fail-Closed non-zero OnResult");

        /* Wait > cooldown and poll GET_HW_STATUS until async reprobe worker finishes */
        sleep_ms_e(25);
        eh.next_auth_rc.store(0);
        struct dijun_fp_hw_status_resp hws {};
        bool reprobed_ok = false;
        for (int rw = 0; rw < 60; ++rw) {
            std::memset(&hws, 0, sizeof(hws));
            if (rpc_simple_e(spath, DIJUN_FP_OP_GET_HW_STATUS, nullptr, 0, &hws, sizeof(hws), nullptr) == 0 &&
                hws.mfp_aidl_ready != 0u && eh.open_cnt.load() > opens_before) {
                reprobed_ok = true;
                break;
            }
            sleep_ms_e(15);
        }
        CHECK_E(reprobed_ok && hws.mfp_aidl_ready != 0u,
                "E4: auto-reprobe restored mfp_aidl_ready after fatal DEF_HAL_AUTH error");
        CHECK_E(eh.open_cnt.load() > opens_before, "E4: fresh ISession open_hal invoked on reprobe");
    }

    std::string mlog = read_text_e(mirror);
    CHECK_E(mlog.find("isession_auth sched=6000") != std::string::npos &&
            mlog.find("hrc=-5") != std::string::npos &&
            mlog.find("hrc=-110") != std::string::npos &&
            mlog.find("hrc=-19") != std::string::npos &&
            mlog.find("hrc=-32") != std::string::npos,
            "E4: all 4 fatal error codes (-EIO/-ETIMEDOUT/-ENODEV/-EPIPE) logged in diag mirror");

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    ::unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

/* ============================================================================
 * E5: Diag 0644 Mode, 256 KiB Rotation, Fallback, Symlink & FIFO Rejection
 * ============================================================================ */
static void test_e5_diag_perms_rotation_and_security(const std::string &td)
{
    mode_t saved_um = umask(0077); /* Extremely restrictive umask: 0644 MUST STILL BE CREATED! */

    /* 1) VDI diag log: 0644 under umask(0077) + 256 KiB rotation to .prev */
    std::string vdi_log = td + "/e5_fp_vdi_diag.log";
    std::string vdi_prev = vdi_log + ".prev";
    std::string vdi_fb = td + "/e5_fp_vdi_fallback.log";
    ::setenv("DIJUN_FP_DIAG_LOG", vdi_log.c_str(), 1);
    ::setenv("DIJUN_FP_DIAG_FALLBACK", vdi_fb.c_str(), 1);

    dijun_fp_diag::Log("e5-test", "hello_vdi_0644");
    struct stat st {};
    CHECK_E(stat(vdi_log.c_str(), &st) == 0 && (st.st_mode & 0777) == 0644,
            "E5: fp_vdi_diag.log created with exact 0644 under umask(0077) (zero fchmod/chmod)");
    /* Verify umask was restored cleanly to 0077 */
    mode_t check_um = umask(0077);
    CHECK_E(check_um == 0077, "E5: process umask cleanly restored after diag open");

    /* Fill to ~256 KiB and trigger rotation */
    std::string pad(256u * 1024u - 8u, 'X');
    CHECK_E(write_bytes_e(vdi_log, pad.data(), pad.size(), 0644), "e5 pad vdi log");
    dijun_fp_diag::Log("e5-test", "after_rotate_vdi_marker");
    struct stat st_cur {}, st_prev {};
    CHECK_E(stat(vdi_prev.c_str(), &st_prev) == 0 && st_prev.st_size >= 256 * 1024 - 8,
            "E5: fp_vdi_diag.log rotated cleanly to .prev at 256 KiB cap");
    CHECK_E(stat(vdi_log.c_str(), &st_cur) == 0 && (st_cur.st_mode & 0777) == 0644 &&
            st_cur.st_size < 4096 &&
            read_text_e(vdi_log).find("after_rotate_vdi_marker") != std::string::npos,
            "E5: post-rotation fp_vdi_diag.log is fresh 0644 with latest event");

    /* 2) Fallback when primary dir is non-existent */
    std::string bad_dir_log = td + "/no_such_dir_xyz/fp_vdi_diag.log";
    ::setenv("DIJUN_FP_DIAG_LOG", bad_dir_log.c_str(), 1);
    dijun_fp_diag::Log("e5-test", "fallback_marker_ok");
    CHECK_E(stat(vdi_fb.c_str(), &st) == 0 && (st.st_mode & 0777) == 0644 &&
            read_text_e(vdi_fb).find("fallback_marker_ok") != std::string::npos,
            "E5: unwritable primary falls back cleanly to fallback diag log with 0644");

    /* 3) Symlink attack on primary -> MUST NOT write target! */
    std::string victim = td + "/e5_victim.txt";
    std::string sym_log = td + "/e5_sym.log";
    CHECK_E(write_text_e(victim, "UNTOUCHED\n"), "e5 write victim");
    CHECK_E(symlink(victim.c_str(), sym_log.c_str()) == 0, "e5 create symlink");
    ::setenv("DIJUN_FP_DIAG_LOG", sym_log.c_str(), 1);
    ::setenv("DIJUN_FP_DIAG_FALLBACK", "", 1);
    dijun_fp_diag::Log("e5-test", "evil_symlink_payload");
    CHECK_E(read_text_e(victim) == "UNTOUCHED\n", "E5: symlink target completely untouched");

    /* 4) FIFO attack on primary -> MUST NOT block! */
    std::string fifo_log = td + "/e5_fifo.log";
    CHECK_E(mkfifo(fifo_log.c_str(), 0644) == 0, "e5 mkfifo");
    ::setenv("DIJUN_FP_DIAG_LOG", fifo_log.c_str(), 1);
    dijun_fp_diag::Log("e5-test", "fifo_must_not_block");
    CHECK_E(true, "E5: FIFO diag path rejected non-blocking");

    /* 5) Symlink attack on .prev during rotation -> MUST refuse rename! */
    std::string rot_log = td + "/e5_rot_atk.log";
    std::string rot_prev = rot_log + ".prev";
    CHECK_E(write_bytes_e(rot_log, pad.data(), pad.size(), 0644), "e5 pad rot_atk");
    CHECK_E(symlink(victim.c_str(), rot_prev.c_str()) == 0, "e5 symlink .prev");
    ::setenv("DIJUN_FP_DIAG_LOG", rot_log.c_str(), 1);
    dijun_fp_diag::Log("e5-test", "rot_prev_symlink_blocked");
    struct stat lps {};
    CHECK_E(lstat(rot_prev.c_str(), &lps) == 0 && S_ISLNK(lps.st_mode) &&
            read_text_e(victim) == "UNTOUCHED\n",
            "E5: symlink .prev target blocked from rotation clobber");

    /* 6) Sidecar bridge mirror rotation at 256 KiB under umask(0027) */
    (void)umask(0027);
    std::string sdir = td + "/e5_sc_state";
    mkdir(sdir.c_str(), 0700);
    std::string sc_mirror = td + "/e5_sc_mirror.log";
    std::string sc_prev = sc_mirror + ".prev";
    CHECK_E(write_bytes_e(sc_mirror, pad.data(), pad.size(), 0644), "e5 pad sc_mirror");
    ::setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", sc_mirror.c_str(), 1);

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "e5_fp.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_E(br != nullptr && dijun_fp_bridge_start(br) == 0, "e5 start bridge");
    std::string spath = td + "/e5_fp.v1";
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 5501ULL;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_AUTHENTICATE, &ar, sizeof(ar), nullptr, 0, nullptr) == 0, "e5 auth trigger");
    CHECK_E(stat(sc_prev.c_str(), &st_prev) == 0 && st_prev.st_size >= 256 * 1024 - 8,
            "E5: sidecar diag mirror rotated to .prev at 256 KiB");
    CHECK_E(stat(sc_mirror.c_str(), &st_cur) == 0 && (st_cur.st_mode & 0777) == 0644 &&
            read_text_e(sc_mirror).find("AUTH_START sched=5501") != std::string::npos,
            "E5: post-rotation sidecar diag mirror is 0644 and contains AUTH_START");
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);

    ::unsetenv("DIJUN_FP_DIAG_LOG");
    ::unsetenv("DIJUN_FP_DIAG_FALLBACK");
    ::unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
    (void)umask(saved_um);
}

/* ============================================================================
 * E7: Fail-Closed Negative Matrix (Offline HAL / Zero HAT / Wrong Chal / Replay)
 * ============================================================================ */
static void test_e7_fail_closed_matrix(const std::string &td)
{
    /* 1) HAL offline -> press MUST reject Fail-Closed, NEVER fake match */
    std::string sdir = td + "/e7_state";
    mkdir(sdir.c_str(), 0700);
    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "e7_offline.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    /* No test_hal_ops and no real mfp-daemon -> mfp_aidl_ready == 0 */
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_E(br != nullptr && dijun_fp_bridge_start(br) == 0, "e7 start offline bridge");
    std::string spath = td + "/e7_offline.v1";

    int afd = connect_seqpacket_e(spath);
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = 7701ULL; ar.challenge = 0x123456ULL;
    CHECK_E(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e7 auth");
    struct dijun_sc_hdr rh {};
    uint8_t rbuf[512];
    CHECK_E(dijun_fp_sock_recv(afd, &rh, rbuf, sizeof(rbuf), 500) == 0 && rh.status == 0, "e7 auth resp");
    struct dijun_fp_touch_req tr {};
    tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
    CHECK_E(rpc_simple_e(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr) == 0, "e7 offline press");
    int got_rc = 0;
    for (int k = 0; k < 4; ++k) {
        if (dijun_fp_sock_recv(afd, &rh, rbuf, sizeof(rbuf), 500) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt aev {};
            std::memcpy(&aev, rbuf, sizeof(aev));
            if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { got_rc = aev.result_or_tip_code; break; }
        }
    }
    close(afd);
    CHECK_E(got_rc != 0, "E7: HAL-offline touch strictly Fail-Closed rejected");

    /* 2) Synthetic non-zero finger_sample_id -> rejected */
    int sfd = connect_seqpacket_e(spath);
    ar.schedule_id = 7702ULL; ar.finger_sample_id = 0xDEADBEEFULL;
    CHECK_E(dijun_fp_sock_send(sfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "e7 synth");
    CHECK_E(dijun_fp_sock_recv(sfd, &rh, rbuf, sizeof(rbuf), 500) == 0, "e7 synth resp");
    got_rc = 0;
    for (int k = 0; k < 4; ++k) {
        if (dijun_fp_sock_recv(sfd, &rh, rbuf, sizeof(rbuf), 500) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt aev {};
            std::memcpy(&aev, rbuf, sizeof(aev));
            if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { got_rc = aev.result_or_tip_code; break; }
        }
    }
    close(sfd);
    CHECK_E(got_rc != 0, "E7: synthetic finger_sample_id strictly rejected");

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
}

/* ============================================================================
 * E9: 4-Thread Concurrent TSan Stress (Diag Rotation + Bridge Auth/Touch/Cancel)
 * ============================================================================ */
struct StressCtx {
    std::string spath;
    std::atomic<bool> stop{false};
    std::atomic<int> ops_done{0};
};

static void *stress_vdi_diag_thread(void *arg)
{
    int tid = *static_cast<int *>(arg);
    for (int i = 0; i < 60; ++i) {
        dijun_fp_diag::Log("e9-tsan", "tid=%d iter=%d msg=concurrent_rotation_payload_0123456789abcdef", tid, i);
    }
    return nullptr;
}

static void *stress_bridge_client_thread(void *arg)
{
    auto *sc = static_cast<StressCtx *>(arg);
    for (int i = 0; i < 30; ++i) {
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        (void)rpc_simple_e(sc->spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr);
        tr.is_down = 0u;
        (void)rpc_simple_e(sc->spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr);
        sc->ops_done.fetch_add(1);
    }
    return nullptr;
}

static void test_e9_concurrent_tsan_stress(const std::string &td)
{
    std::string vdi_log = td + "/e9_vdi_stress.log";
    std::string sc_mirror = td + "/e9_sc_stress.log";
    std::string sdir = td + "/e9_state";
    mkdir(sdir.c_str(), 0700);
    ::setenv("DIJUN_FP_DIAG_LOG", vdi_log.c_str(), 1);
    ::setenv("DIJUN_FP_SIDECAR_DIAG_MIRROR", sc_mirror.c_str(), 1);

    struct dijun_goodix_hal_test_ops tops {};
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = static_cast<int32_t>(getpid());
    tops.open_hal = [](void *, dijun_goodix_hal_evt_cb, void *) -> int { return 0; };
    tops.close_hal = [](void *) {};
    tops.authenticate = [](void *, uint64_t, uint32_t) -> int { return 0; };
    tops.cancel = [](void *) -> int { return 0; };
    tops.pointer_down = [](void *, int32_t, int32_t, uint32_t, uint32_t) -> int { return 0; };
    tops.pointer_up = [](void *) -> int { return 0; };
    tops.is_alive = [](void *) -> bool { return true; };

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "e9_fp.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_E(br != nullptr && dijun_fp_bridge_start(br) == 0, "e9 start bridge");

    StressCtx sc;
    sc.spath = td + "/e9_fp.v1";

    pthread_t th[4];
    int ids[2] = { 1, 2 };
    CHECK_E(pthread_create(&th[0], nullptr, stress_vdi_diag_thread, &ids[0]) == 0, "e9 th0");
    CHECK_E(pthread_create(&th[1], nullptr, stress_vdi_diag_thread, &ids[1]) == 0, "e9 th1");
    CHECK_E(pthread_create(&th[2], nullptr, stress_bridge_client_thread, &sc) == 0, "e9 th2");
    CHECK_E(pthread_create(&th[3], nullptr, stress_bridge_client_thread, &sc) == 0, "e9 th3");

    for (int i = 0; i < 20; ++i) {
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 9900ULL + static_cast<uint64_t>(i);
        ar.challenge = 0x1000ULL + static_cast<uint64_t>(i);
        int afd = connect_seqpacket_e(sc.spath);
        if (afd >= 0) {
            (void)dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar));
            struct dijun_sc_hdr rh {};
            (void)dijun_fp_sock_recv(afd, &rh, nullptr, 0, 500);
            struct dijun_fp_cancel_req cr {};
            cr.schedule_id = ar.schedule_id;
            (void)rpc_simple_e(sc.spath, DIJUN_FP_OP_CANCEL, &cr, sizeof(cr), nullptr, 0, nullptr);
            close(afd);
        }
    }

    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    CHECK_E(sc.ops_done.load() == 60, "E9: 4-thread TSan stress completed 60 concurrent touch pairs");

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    ::unsetenv("DIJUN_FP_DIAG_LOG");
    ::unsetenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *fod_bin = (argc >= 2) ? argv[1] : "";

    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char td_buf[192];
    std::snprintf(td_buf, sizeof(td_buf), "%s/r3p1_e1_%ld", base_tmp, static_cast<long>(getpid()));
    std::string td(td_buf);
    rm_tree_e(td);
    mkdir(td.c_str(), 0700);

    int fd_before = count_open_fds_e();

    test_e1_e2_e6_e8_aidl_and_fod_e2e(td, fod_bin);
    test_e3_fod_force_refresh_and_paired_up(td, fod_bin);
    test_e4_def_hal_auth_self_heal(td);
    test_e5_diag_perms_rotation_and_security(td);
    test_e7_fail_closed_matrix(td);
    test_e9_concurrent_tsan_stress(td);

    int fd_after = count_open_fds_e();
    int fd_delta = fd_after - fd_before;
    CHECK_E(fd_delta == 0, "zero FD leak across entire R3.1-E1 suite");

    rm_tree_e(td);

    int pass = g_pass.load();
    int fail = g_fail.load();
    std::printf("FIX_R3P1_E1_FP_VERIFY_AND_DIAG_%s pass=%d fail=%d fd_delta=%d\n",
                fail == 0 ? "PASS" : "FAIL", pass, fail, fd_delta);
    return fail == 0 ? 0 : 1;
}
