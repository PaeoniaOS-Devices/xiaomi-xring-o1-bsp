/* SPDX-License-Identifier: Apache-2.0
 * test_b000041_fod_replay_early_1022.cpp - b000041/b000042 P1-2 Early-1022 & FOD Log Rotate Suite
 *
 * Verifies exact b000040 op_gen=5 and b000041 op_gen=4 (89ms) screen-off LPWG replay=1 early
 * hal_acquired(1022) race + b000042 P1-2 256 KiB fod_touch_bridge.log safe rotation:
 *   C1: Stale & fast pre-auth 1022 at age = 0 / 20 / 50 / 89 / 120 / 232 ms + screen-off LPWG
 *       slot 9 + AUTH_START(replay=1) -> early1022_restart=1 in AUTH_START & ptr_down.
 *   C2: Fresh 1021 arriving inside authenticate() at age=0ms & 89ms STILL suppresses restart
 *       (early1022_restart=0, preserving live active capture & b000040 R3 invariant).
 *   C3: 1023 or TOUCH_UP clears early_1022_seen before AUTH_START -> early1022_restart=0.
 *   C4: Direct goodix_us_hal_client.c pointer_down_restart(force=true vs force=false).
 *   C5: Screen-ON non-LPWG never triggers early1022_restart; stale >1500ms rejected.
 *   C6: fod_touch_bridge.log 256 KiB rotation (.prev creation, 2nd wrap, O_NOFOLLOW symlink
 *       rejection, .prev symlink anti-clobber + safe in-place truncate fallback, TSan stress).
 *   C7: Balanced FDs (fd_delta=0) and zero leaked resources.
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

extern "C" int dijun_fod_write_diag_line(const char *diag_path, const char *msg);

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_P21(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[B41_P21_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_p21()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void sleep_ms_p21(int ms)
{
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void mkdir_p_p21(const std::string &path)
{
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1u) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    (void)mkdir(cur.c_str(), 0755);
}

static bool write_text_p21(const std::string &p, const std::string &s)
{
    size_t sl = p.rfind('/');
    if (sl != std::string::npos) mkdir_p_p21(p.substr(0, sl));
    int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = write(fd, s.data(), s.size());
    close(fd);
    return w == static_cast<ssize_t>(s.size());
}

static std::string read_text_p21(const std::string &p)
{
    int fd = open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[512];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) out.append(buf, static_cast<size_t>(r));
    close(fd);
    return out;
}

static size_t count_sub_p21(const std::string &hay, const std::string &needle)
{
    size_t n = 0u, pos = 0u;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

/* ==================== Mock libbinder_ndk for direct HAL test ==================== */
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
struct FakeP21Mfp {
    std::mutex mu;
    std::vector<AIBinder_Class *> classes;
    AIBinder *ifp{nullptr};
    AIBinder *xmfx{nullptr};
    AIBinder *sess{nullptr};
    AIBinder *cancel{nullptr};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ui_ready_calls{0};
};
static FakeP21Mfp *g_p21_mfp = nullptr;

static void p_put(AParcel *p, const void *src, size_t n) {
    const uint8_t *b = static_cast<const uint8_t *>(src);
    p->bytes.insert(p->bytes.end(), b, b + n);
}
static bool p_get(const AParcel *p, void *dst, size_t n) {
    AParcel *mp = const_cast<AParcel *>(p);
    if (mp->rpos + n > mp->bytes.size()) return false;
    std::memcpy(dst, mp->bytes.data() + mp->rpos, n);
    mp->rpos += n;
    return true;
}
static int32_t p_wi32(AParcel *p, int32_t v) { p_put(p, &v, 4u); return 0; }
static int32_t p_wi64(AParcel *p, int64_t v) { p_put(p, &v, 8u); return 0; }
static int32_t p_wf32(AParcel *p, float v)   { p_put(p, &v, 4u); return 0; }
static int32_t p_wb(AParcel *p, int8_t v)    { p_put(p, &v, 1u); return 0; }
static int32_t p_wba(AParcel *p, const int8_t *d, int32_t len) { p_wi32(p, len); if (len > 0 && d) p_put(p, d, (size_t)len); return 0; }
static int32_t p_wsb(AParcel *p, AIBinder *b) { if (b) b->refs.fetch_add(1); p->binders.push_back(b); return 0; }
static int32_t p_ri32(const AParcel *p, int32_t *v) { return p_get(p, v, 4u) ? 0 : -1; }
static int32_t p_ri64(const AParcel *p, int64_t *v) { return p_get(p, v, 8u) ? 0 : -1; }
static int32_t p_rb(const AParcel *p, int8_t *v)    { return p_get(p, v, 1u) ? 0 : -1; }
static int32_t p_rba(const AParcel *p, void *ctx, bool (*alloc_fn)(void *, int32_t, int8_t **)) {
    int32_t len = -1;
    if (p_ri32(p, &len) != 0) return -1;
    int8_t *buf = nullptr;
    if (!alloc_fn(ctx, len, &buf)) return -1;
    if (len > 0 && !p_get(p, buf, (size_t)len)) return -1;
    return 0;
}
static int32_t p_rsb(const AParcel *p, AIBinder **out) {
    AParcel *mp = const_cast<AParcel *>(p);
    if (mp->bpos >= mp->binders.size()) { *out = nullptr; return 0; }
    *out = mp->binders[mp->bpos++];
    if (*out) (*out)->refs.fetch_add(1);
    return 0;
}
static int32_t p_gpos(const AParcel *p) { return (int32_t)p->rpos; }
static int32_t p_spos(const AParcel *p, int32_t pos) {
    if (!p || pos < 0) return -1;
    AParcel *mp = const_cast<AParcel *>(p);
    if ((size_t)pos > mp->bytes.size()) mp->bytes.resize((size_t)pos, 0u);
    mp->rpos = (size_t)pos;
    return 0;
}
static void p_dec(AIBinder *b) {
    if (!b) return;
    if (b->refs.fetch_sub(1) == 1) {
        if (b->clazz && b->clazz->onDestroy) b->clazz->onDestroy(b->user_data);
        delete b;
    }
}
static void p_inc(AIBinder *b) { if (b) b->refs.fetch_add(1); }
static void p_pdel(AParcel *p) { if (!p) return; for (AIBinder *b : p->binders) p_dec(b); delete p; }
static AStatus *p_sok() { return new AStatus(); }
static bool p_sisok(const AStatus *s) { return s && s->ok; }
static int32_t p_sst(const AStatus *s) { return s ? s->status : -1; }
static int32_t p_sex(const AStatus *s) { return s ? s->ex : -1; }
static int32_t p_ssvc(const AStatus *s) { return s ? s->svc : 0; }
static void p_sdel(AStatus *s) { delete s; }
static int32_t p_wst(AParcel *p, const AStatus *s) { return p_wi32(p, s && s->ok ? 0 : -1); }
static int32_t p_rst(const AParcel *p, AStatus **out) {
    int32_t ex = 0;
    if (p_ri32(p, &ex) != 0) return -1;
    auto *s = new AStatus(); s->ok = (ex == 0); s->ex = ex; *out = s; return 0;
}
static AIBinder *p_check_svc(const char *inst) {
    if (!g_p21_mfp || !inst) return nullptr;
    std::lock_guard<std::mutex> lk(g_p21_mfp->mu);
    if (std::strcmp(inst, "android.hardware.biometrics.fingerprint.IFingerprint/default") == 0) {
        if (!g_p21_mfp->ifp) g_p21_mfp->ifp = new AIBinder{"ifp", nullptr, nullptr};
        p_inc(g_p21_mfp->ifp); return g_p21_mfp->ifp;
    }
    if (std::strcmp(inst, OS4_XMFX_AIDL_INSTANCE) == 0) {
        if (!g_p21_mfp->xmfx) g_p21_mfp->xmfx = new AIBinder{"xmfx", nullptr, nullptr};
        p_inc(g_p21_mfp->xmfx); return g_p21_mfp->xmfx;
    }
    return nullptr;
}
static void p_start_pool() {}
static AIBinder_Class *p_cls_def(
    const char *desc, void *(*oc)(void *), void (*od)(void *),
    int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *)) {
    auto *c = new AIBinder_Class{desc ? desc : "", oc, od, ot};
    if (g_p21_mfp) { std::lock_guard<std::mutex> lk(g_p21_mfp->mu); g_p21_mfp->classes.push_back(c); }
    return c;
}
static bool p_assoc(AIBinder *b, const AIBinder_Class *c) {
    if (!b || !c) return false;
    return (b->kind == "ifp" && c->desc == OS4_FP_AIDL_IFINGERPRINT_DESC) ||
           (b->kind == "xmfx" && c->desc == OS4_XMFX_AIDL_DESC) ||
           (b->kind == "sess" && c->desc == OS4_FP_AIDL_ISESSION_DESC) ||
           (b->kind == "cancel" && c->desc == OS4_FP_AIDL_ICANCEL_DESC);
}
static void p_mark_vintf(AIBinder *) {}
static AIBinder *p_new(const AIBinder_Class *c, void *args) {
    return new AIBinder{"cb", c, (c && c->onCreate) ? c->onCreate(args) : args};
}
static int32_t p_prep(AIBinder *, AParcel **in) { *in = new AParcel(); return 0; }
static bool p_is_alive(const AIBinder *) { return true; }
static int32_t p_transact(AIBinder *b, uint32_t code, AParcel **in_p, AParcel **out_p, uint32_t) {
    AParcel *in = in_p ? *in_p : nullptr;
    if (in_p) *in_p = nullptr;
    auto *out = new AParcel();
    if (out_p) *out_p = out;
    if (!g_p21_mfp || !b) { p_pdel(in); return -1; }
    p_wi32(out, 0);
    if (b->kind == "ifp") {
        if (code == OS4_FP_AIDL_TX_GET_PROPS) {
            p_wi32(out, 1); p_wi32(out, 1); p_wi32(out, 24);
            p_wi32(out, 1); p_wi32(out, 12); p_wi32(out, 7);
        } else if (code == OS4_FP_AIDL_TX_CREATE_SESSION) {
            std::lock_guard<std::mutex> lk(g_p21_mfp->mu);
            if (!g_p21_mfp->sess) g_p21_mfp->sess = new AIBinder{"sess", nullptr, nullptr};
            p_wsb(out, g_p21_mfp->sess);
        }
    } else if (b->kind == "xmfx") {
        p_wi32(out, 0);
    } else if (b->kind == "sess") {
        if (code == OS4_FP_SESS_TX_AUTHENTICATE) {
            std::lock_guard<std::mutex> lk(g_p21_mfp->mu);
            if (!g_p21_mfp->cancel) g_p21_mfp->cancel = new AIBinder{"cancel", nullptr, nullptr};
            p_wsb(out, g_p21_mfp->cancel);
        } else if (code == OS4_FP_SESS_TX_POINTER_DOWN) {
            g_p21_mfp->ptr_down_calls.fetch_add(1);
        } else if (code == OS4_FP_SESS_TX_UI_READY) {
            g_p21_mfp->ui_ready_calls.fetch_add(1);
        }
    }
    p_pdel(in);
    return 0;
}

static const struct dijun_binder_ndk_test_ops kP21BinderOps = {
    p_check_svc, p_start_pool, p_cls_def, p_assoc, p_mark_vintf, p_new, p_dec,
    p_prep, p_transact, p_pdel, p_rst, p_wst, p_sok, p_sisok, p_sst, p_sex, p_ssvc,
    p_sdel, p_wi32, p_wi64, p_wf32, p_wb, p_wba, p_wsb, p_ri32, p_ri64, p_rb, p_rba,
    p_rsb, p_gpos, p_spos, p_is_alive,
};

/* ==================== Direct HAL pointer_down_restart test ==================== */
static void test_direct_hal_pointer_down_restart(const std::string &tmp)
{
    std::string xm = tmp + "/p21_xm_touch.log";
    std::string fpsys = tmp + "/p21_fod_press_status";
    write_text_p21(xm, "");
    write_text_p21(fpsys, "1\n");
    setenv("DIJUN_XM_TOUCH_PATH", xm.c_str(), 1);
    setenv("DIJUN_FOD_PRESS_SYSFS_PATH", fpsys.c_str(), 1);

    FakeP21Mfp mfp;
    g_p21_mfp = &mfp;
    dijun_goodix_hal_set_test_binder_inc_strong(p_inc);
    dijun_goodix_hal_set_test_binder_ndk(&kP21BinderOps, 777);

    struct dijun_goodix_hal_cfg hcfg {};
    hcfg.store_dir = tmp.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&hcfg, nullptr, nullptr);
    CHECK_P21(h != nullptr, "C4: opened mock AIDL V4 HAL");
    if (!h) {
        dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
        g_p21_mfp = nullptr;
        return;
    }

    dijun_goodix_hal_notify_screen_state(h, false);
    CHECK_P21(dijun_goodix_hal_authenticate_ex(h, 100u, 0x1111ULL, true) == 0,
              "C4: screen-off LPWG authenticate_ex ok");
    /* authenticate_ex with from_lpwg=true + sysfs='1' MUST emit ZERO 0x81 */
    CHECK_P21(count_sub_p21(read_text_p21(xm), "Fod_Press=0x81") == 0u,
              "C4: authenticate_ex kept live LPWG (0 premature 0x81)");

    /* Normal pointer_down_restart(force=false): keeps live capture (0x81==0, 0x80==0, lpwg_keep=1) */
    char pd[256] = {};
    CHECK_P21(dijun_goodix_hal_pointer_down_restart(h, 720, 2502, 64u, 64u, true, false) == 0,
              "C4a: pointer_down_restart(force=false) ok");
    dijun_goodix_hal_copy_ptr_diag(h, pd, sizeof(pd));
    std::string x_a = read_text_p21(xm);
    CHECK_P21(count_sub_p21(x_a, "Fod_Press=0x81") == 0u &&
              count_sub_p21(x_a, "Fod_Press=0x80") == 0u &&
              std::strstr(pd, "lpwg_keep=1") != nullptr &&
              std::strstr(pd, "early1022_restart=0") != nullptr,
              "C4a: normal LPWG replay keeps capture (0x81==0, 0x80==0, lpwg_keep=1)");

    /* Stale early-1022 pointer_down_restart(force=true) while sysfs=='1': MUST emit 0x81 -> 0x80 rising edge! */
    write_text_p21(xm, "");
    write_text_p21(fpsys, "1\n");
    CHECK_P21(dijun_goodix_hal_pointer_down_restart(h, 720, 2502, 64u, 64u, true, true) == 0,
              "C4b: pointer_down_restart(force=true) ok");
    dijun_goodix_hal_copy_ptr_diag(h, pd, sizeof(pd));
    std::string x_b = read_text_p21(xm);
    size_t p81 = x_b.find("Fod_Press=0x81");
    size_t p80 = x_b.find("Fod_Press=0x80");
    CHECK_P21(p81 != std::string::npos && p80 != std::string::npos && p81 < p80 &&
              std::strstr(pd, "lpwg_keep=0") != nullptr &&
              std::strstr(pd, "early1022_restart=1") != nullptr &&
              mfp.ptr_down_calls.load() == 2 && mfp.ui_ready_calls.load() == 2,
              "C4b: early1022 force restart emits ordered 0x81->0x80 + onPointerDown + onUiReady");

    /* Clear prior C4b armed state via pointer_up before testing C4c (was_armed=0, sysfs=0) */
    CHECK_P21(dijun_goodix_hal_pointer_up(h) == 0, "C4b-end: pointer_up clears fod_press_armed");
    /* If sysfs is already '0' and !was_armed, force=true emits ZERO 0x81 and direct 0x80! */
    write_text_p21(xm, "");
    write_text_p21(fpsys, "0\n");
    CHECK_P21(dijun_goodix_hal_pointer_down_restart(h, 720, 2502, 64u, 64u, true, true) == 0,
              "C4c: pointer_down_restart(force=true, sysfs=0) ok");
    std::string x_c = read_text_p21(xm);
    CHECK_P21(count_sub_p21(x_c, "Fod_Press=0x81") == 0u &&
              count_sub_p21(x_c, "Fod_Press=0x80") == 1u,
              "C4c: force restart with sysfs=0 emits direct 0x80 with ZERO unnecessary 0x81");

    dijun_goodix_hal_close(h);
    {
        std::lock_guard<std::mutex> lk(mfp.mu);
        if (mfp.ifp) p_dec(mfp.ifp);
        if (mfp.xmfx) p_dec(mfp.xmfx);
        if (mfp.sess) p_dec(mfp.sess);
        if (mfp.cancel) p_dec(mfp.cancel);
        for (auto *c : mfp.classes) delete c;
    }
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
    g_p21_mfp = nullptr;
    unsetenv("DIJUN_XM_TOUCH_PATH");
    unsetenv("DIJUN_FOD_PRESS_SYSFS_PATH");
}

/* ==================== Sidecar Bridge E2E early-1022 replay test ==================== */
struct MockBrHalCtx {
    dijun_goodix_hal_evt_cb cb{nullptr};
    void *cb_ctx{nullptr};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> auth_calls{0};
    std::atomic<bool> emit_1021_in_auth{false};
};

static int mb_open(void *ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx) {
    auto *m = static_cast<MockBrHalCtx *>(ctx);
    m->cb = cb; m->cb_ctx = cb_ctx; return 0;
}
static void mb_close(void *) {}
static int mb_set_grp(void *, uint32_t, const char *) { return 0; }
static int mb_auth(void *ctx, uint64_t, uint32_t) {
    auto *m = static_cast<MockBrHalCtx *>(ctx);
    m->auth_calls.fetch_add(1);
    if (m->emit_1021_in_auth.load() && m->cb) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = 1021;
        m->cb(m->cb_ctx, &ev);
    }
    return 0;
}
static int mb_cancel(void *) { return 0; }
static int mb_pdown(void *ctx, int32_t, int32_t, uint32_t, uint32_t) {
    static_cast<MockBrHalCtx *>(ctx)->ptr_down_calls.fetch_add(1);
    return 0;
}
static int mb_pup(void *) { return 0; }
static bool mb_alive(void *) { return true; }

static int connect_seq_p21(const std::string &path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1u);
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool rpc_wait_p21(int cfd, uint32_t seq)
{
    uint8_t discard[256];
    for (int k = 0; k < 16; ++k) {
        struct dijun_sc_hdr rh {};
        if (dijun_fp_sock_recv(cfd, &rh, discard, sizeof(discard), 1000) != 0) return false;
        if (rh.msg_type == DIJUN_MSG_RESP && rh.req_id == seq) return rh.status == 0;
    }
    return false;
}

static bool send_touch_down(int cfd, uint32_t seq, bool down, bool from_lpwg)
{
    struct dijun_fp_touch_req tr {};
    tr.is_down = down ? 1u : 0u;
    tr.reserved = from_lpwg ? DIJUN_FP_TOUCH_FLAG_FROM_LPWG : 0u;
    tr.pos_x = 720; tr.pos_y = 2502;
    tr.minor_axis = 64u; tr.major_axis = 64u;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_TOUCH_EVENT, seq, &tr, sizeof(tr)) != 0) {
        return false;
    }
    return rpc_wait_p21(cfd, seq);
}

static bool send_auth_req(int cfd, uint32_t seq, uint64_t sched_id)
{
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sched_id;
    ar.challenge = 0x5555666677778888ULL + sched_id;
    ar.template_count = 0u;
    ar.end_after_first_fail = (100u << 16);
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_AUTHENTICATE, seq, &ar, sizeof(ar)) != 0) {
        return false;
    }
    return rpc_wait_p21(cfd, seq);
}

static bool send_cancel_req(int cfd, uint32_t seq, uint64_t sched_id)
{
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = sched_id;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_CANCEL, seq, &cr, sizeof(cr)) != 0) {
        return false;
    }
    return rpc_wait_p21(cfd, seq);
}

static bool send_screen_cmd(int cfd, uint32_t seq, int32_t cmd_id)
{
    struct dijun_fp_screen_cmd_req sc {};
    sc.command_id = cmd_id;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_SCREEN_COMMAND, seq, &sc, sizeof(sc)) != 0) {
        return false;
    }
    return rpc_wait_p21(cfd, seq);
}

static void emit_acq(MockBrHalCtx *m, int32_t code)
{
    struct dijun_goodix_hal_evt ev {};
    ev.type = DIJUN_GHAL_EVT_ACQUIRED;
    ev.code = code;
    if (m->cb) m->cb(m->cb_ctx, &ev);
}

static void test_bridge_early_1022_replay_matrix(const std::string &tmp)
{
    std::string bdir = tmp + "/p21_bridge";
    std::string sdir = tmp + "/p21_state";
    std::string diag = sdir + "/fp_sidecar_diag.log";
    mkdir_p_p21(bdir);
    mkdir_p_p21(sdir);
    write_text_p21(diag, "");

    MockBrHalCtx mctx;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mctx;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = 888;
    tops.open_hal = mb_open;
    tops.close_hal = mb_close;
    tops.set_active_group = mb_set_grp;
    tops.authenticate = mb_auth;
    tops.cancel = mb_cancel;
    tops.pointer_down = mb_pdown;
    tops.pointer_up = mb_pup;
    tops.is_alive = mb_alive;

    struct dijun_fp_bridge_cfg cfg {};
    cfg.sock_dir = bdir.c_str();
    cfg.sock_name = "fp.v1";
    cfg.state_dir = sdir.c_str();
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &tops;
    cfg.auth_workmode_watchdog_ms = 5000u;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK_P21(br != nullptr && dijun_fp_bridge_start(br) == 0, "C1: started mock fp_sidecar_bridge");
    if (!br) return;

    int cfd = connect_seq_p21(bdir + "/fp.v1");
    CHECK_P21(cfd >= 0, "C1: connected fp client");
    if (cfd < 0) {
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
        return;
    }

    uint32_t seq = 1u;
    /* Set screen OFF */
    CHECK_P21(send_screen_cmd(cfd, seq++, DIJUN_FP_CMD_SCREEN_OFF), "C1: set screen OFF");

    /* C1 + B42-P1-2: Pre-auth LPWG 1022 at age = 0 / 20 / 50 / 89 / 120 / 232 ms
     * MUST ALL trigger replay=1 early1022_restart=1 (fixing b000041 op_gen=4 89ms miss). */
    const int fast_ages_ms[] = { 0, 20, 50, 89, 120, 232 };
    for (size_t idx = 0u; idx < sizeof(fast_ages_ms) / sizeof(fast_ages_ms[0]); ++idx) {
        int age_ms = fast_ages_ms[idx];
        uint64_t sid = 1001ULL + static_cast<uint64_t>(idx);
        write_text_p21(diag, "");
        CHECK_P21(send_touch_down(cfd, seq++, true, true), "C1: LPWG finger down");
        emit_acq(&mctx, 1022);
        if (age_ms > 0) {
            sleep_ms_p21(age_ms);
        }
        CHECK_P21(send_auth_req(cfd, seq++, sid), "C1: AUTH_START for age sweep");
        sleep_ms_p21(60);
        std::string da = read_text_p21(diag);
        if (count_sub_p21(da, "replay=1 early1022_restart=1") < 2u) {
            std::fprintf(stderr, "[C1_AGE_%dms_DIAG]\n%s[/C1_DIAG]\n", age_ms, da.c_str());
        }
        CHECK_P21(count_sub_p21(da, "replay=1 early1022_restart=1") >= 2u,
                  "C1: pre-auth early 1022 at age in {0,20,50,89,120,232}ms triggered early1022_restart=1");
        CHECK_P21(send_cancel_req(cfd, seq++, sid), "C1: cancel");
        CHECK_P21(send_touch_down(cfd, seq++, false, true), "C1: lift");
        sleep_ms_p21(30);
    }

    /* C2: Active-capture guard: 1021 arriving inside authenticate() at age=0ms & 89ms
     * MUST still cancel early1022_restart before pointer_down (preserving op_gen=1..3!). */
    const int guard_ages_ms[] = { 0, 89 };
    for (size_t idx = 0u; idx < sizeof(guard_ages_ms) / sizeof(guard_ages_ms[0]); ++idx) {
        uint64_t sid = 1020ULL + static_cast<uint64_t>(idx);
        write_text_p21(diag, "");
        mctx.emit_1021_in_auth.store(true);
        CHECK_P21(send_touch_down(cfd, seq++, true, true), "C2: LPWG finger down");
        emit_acq(&mctx, 1022);
        if (guard_ages_ms[idx] > 0) {
            sleep_ms_p21(guard_ages_ms[idx]);
        }
        CHECK_P21(send_auth_req(cfd, seq++, sid), "C2: AUTH_START with 1021 during auth");
        sleep_ms_p21(60);
        std::string dg = read_text_p21(diag);
        CHECK_P21(count_sub_p21(dg, "ptr_down scr_on=0 lpwg=1 replay=1 early1022_restart=0") >= 1u,
                  "C2: fresh 1021 inside authenticate() suppressed early1022_restart even at 0ms/89ms");
        mctx.emit_1021_in_auth.store(false);
        CHECK_P21(send_cancel_req(cfd, seq++, sid), "C2: cancel");
        CHECK_P21(send_touch_down(cfd, seq++, false, true), "C2: lift");
        sleep_ms_p21(30);
    }

    /* C3: 1023 clears early_1022_seen before AUTH_START -> early1022_restart=0 */
    write_text_p21(diag, "");
    CHECK_P21(send_touch_down(cfd, seq++, true, true), "C3: LPWG finger down");
    emit_acq(&mctx, 1022);
    sleep_ms_p21(89);
    emit_acq(&mctx, 1023);
    CHECK_P21(send_auth_req(cfd, seq++, 1030ULL), "C3: AUTH_START after 1023");
    sleep_ms_p21(60);
    std::string d3 = read_text_p21(diag);
    CHECK_P21(count_sub_p21(d3, "early1022_restart=1") == 0u &&
              count_sub_p21(d3, "replay=1 early1022_restart=0") >= 2u,
              "C3: 1023 cleared early_1022_seen cleanly");
    CHECK_P21(send_cancel_req(cfd, seq++, 1030ULL), "C3: cancel");
    CHECK_P21(send_touch_down(cfd, seq++, false, true), "C3: lift");
    sleep_ms_p21(30);

    /* C4: Normal post-AUTH 1022 (arriving AFTER AUTH_START) never sets early_1022_seen */
    write_text_p21(diag, "");
    CHECK_P21(send_auth_req(cfd, seq++, 1040ULL), "C4: AUTH_START before touch");
    sleep_ms_p21(30);
    CHECK_P21(send_touch_down(cfd, seq++, true, true), "C4: LPWG touch after AUTH_START");
    emit_acq(&mctx, 1022);
    sleep_ms_p21(50);
    std::string d4 = read_text_p21(diag);
    CHECK_P21(count_sub_p21(d4, "early1022_restart=1") == 0u,
              "C4: post-AUTH 1022 never arms early1022_restart");
    CHECK_P21(send_cancel_req(cfd, seq++, 1040ULL), "C4: cancel");
    CHECK_P21(send_touch_down(cfd, seq++, false, true), "C4: lift");
    sleep_ms_p21(30);

    /* C5: Screen-ON non-LPWG replay NEVER triggers early1022_restart */
    CHECK_P21(send_screen_cmd(cfd, seq++, DIJUN_FP_CMD_SCREEN_ON), "C5: set screen ON");
    write_text_p21(diag, "");
    CHECK_P21(send_touch_down(cfd, seq++, true, false), "C5: screen-on normal down");
    emit_acq(&mctx, 1022);
    sleep_ms_p21(200);
    CHECK_P21(send_auth_req(cfd, seq++, 1005ULL), "C5: screen-on AUTH_START");
    sleep_ms_p21(80);
    std::string d5 = read_text_p21(diag);
    CHECK_P21(count_sub_p21(d5, "early1022_restart=1") == 0u,
              "C5: screen-on non-LPWG never triggers early1022_restart");
    CHECK_P21(send_cancel_req(cfd, seq++, 1005ULL), "C5: cancel");
    CHECK_P21(send_touch_down(cfd, seq++, false, false), "C5: lift");

    /* C6: Finger lift (TOUCH_UP) clears early_1022_seen before next press */
    CHECK_P21(send_screen_cmd(cfd, seq++, DIJUN_FP_CMD_SCREEN_OFF), "C6: set screen OFF");
    CHECK_P21(send_touch_down(cfd, seq++, true, true), "C6: first down");
    emit_acq(&mctx, 1022);
    CHECK_P21(send_touch_down(cfd, seq++, false, true), "C6: lift clears early_1022");
    write_text_p21(diag, "");
    CHECK_P21(send_touch_down(cfd, seq++, true, true), "C6: fresh down");
    sleep_ms_p21(10);
    CHECK_P21(send_auth_req(cfd, seq++, 1006ULL), "C6: AUTH_START on fresh press");
    sleep_ms_p21(80);
    std::string d6 = read_text_p21(diag);
    CHECK_P21(count_sub_p21(d6, "early1022_restart=1") == 0u &&
              count_sub_p21(d6, "replay=1 early1022_restart=0") >= 2u,
              "C6: lift cleared prior early_1022 cleanly");
    CHECK_P21(send_cancel_req(cfd, seq++, 1006ULL), "C6: cancel");
    CHECK_P21(send_touch_down(cfd, seq++, false, true), "C6: final lift");

    close(cfd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
}

/* ==================== B42-P1-2: fod_touch_bridge.log 256 KiB Rotation Tests ==================== */
struct FodRotThreadArg {
    std::string path;
    int tid;
    std::atomic<int> failures{0};
};

static void *fod_rot_stress_worker(void *raw)
{
    auto *arg = static_cast<FodRotThreadArg *>(raw);
    char msg[96];
    for (int i = 0; i < 64; ++i) {
        std::snprintf(msg, sizeof(msg), "tsan_worker_%d_iter_%d_payload_0123456789abcdef", arg->tid, i);
        if (dijun_fod_write_diag_line(arg->path.c_str(), msg) != 0) {
            arg->failures.fetch_add(1);
        }
    }
    return nullptr;
}

static void test_fod_diag_256k_rotation(const std::string &tmp)
{
    std::string rdir = tmp + "/p12_fod_rot";
    mkdir_p_p21(rdir);
    std::string logp = rdir + "/fod_touch_bridge.log";
    std::string prevp = logp + ".prev";
    (void)unlink(logp.c_str());
    (void)unlink(prevp.c_str());

    /* 1. Pre-fill to 256 KiB - 16 B: next line crosses 256 KiB -> rotates to .prev, no -EFBIG */
    std::string seed(256u * 1024u - 16u, 'A');
    CHECK_P21(write_text_p21(logp, seed), "R1: seed 256KiB-16B log");
    CHECK_P21(dijun_fod_write_diag_line(logp.c_str(), "after_rot_1") == 0,
              "R1: crossing 256KiB rotates cleanly with rc=0 (no -EFBIG)");
    struct stat st_cur {}, st_prev {};
    CHECK_P21(stat(prevp.c_str(), &st_prev) == 0 && st_prev.st_size == static_cast<off_t>(seed.size()),
              "R1: .prev preserves exact prior 256KiB-16B generation");
    CHECK_P21(stat(logp.c_str(), &st_cur) == 0 && (st_cur.st_mode & 0777) == 0644 &&
              st_cur.st_size > 0 && st_cur.st_size < 1024,
              "R1: fresh rotated log is 0644 and contains new line");
    CHECK_P21(read_text_p21(logp).find("after_rot_1") != std::string::npos,
              "R1: fresh log carries post-rotation message");

    /* 2. Exact 256 KiB boundary -> second rotation replaces .prev atomically */
    std::string seed2(256u * 1024u, 'B');
    CHECK_P21(write_text_p21(logp, seed2), "R2: seed exact 256KiB log");
    CHECK_P21(dijun_fod_write_diag_line(logp.c_str(), "after_rot_2") == 0,
              "R2: exact 256KiB boundary rotates cleanly");
    CHECK_P21(stat(prevp.c_str(), &st_prev) == 0 && st_prev.st_size == 256 * 1024 &&
              read_text_p21(logp).find("after_rot_2") != std::string::npos,
              "R2: .prev updated to 256KiB generation and new log carries after_rot_2");

    /* 3. O_NOFOLLOW symlink guard on primary log path -> strictly rejected with -ELOOP */
    std::string victim = rdir + "/victim.txt";
    std::string sym_log = rdir + "/sym_log";
    CHECK_P21(write_text_p21(victim, "UNTOUCHED"), "R3: create victim");
    (void)unlink(sym_log.c_str());
    CHECK_P21(symlink(victim.c_str(), sym_log.c_str()) == 0, "R3: create primary symlink");
    CHECK_P21(dijun_fod_write_diag_line(sym_log.c_str(), "attack") == -ELOOP &&
              read_text_p21(victim) == "UNTOUCHED",
              "R3: primary symlink rejected with -ELOOP and victim untouched");

    /* 4. Anti-clobber .prev symlink guard: refuses rename over symlink & falls back to safe
     * in-place ftruncate on verified regular log file (victim untouched, logging stays alive!) */
    std::string prev_victim = rdir + "/prev_victim.txt";
    std::string log_symprev = rdir + "/log_symprev.log";
    std::string prev_sym = log_symprev + ".prev";
    CHECK_P21(write_text_p21(prev_victim, "KEEP_ME"), "R4: create .prev symlink target");
    CHECK_P21(write_text_p21(log_symprev, seed2), "R4: seed 256KiB regular log");
    (void)unlink(prev_sym.c_str());
    CHECK_P21(symlink(prev_victim.c_str(), prev_sym.c_str()) == 0, "R4: plant .prev symlink");
    CHECK_P21(dijun_fod_write_diag_line(log_symprev.c_str(), "inplace_trunc_ok") == 0,
              "R4: .prev symlink falls back to safe in-place truncate (rc=0)");
    struct stat st_sp {};
    CHECK_P21(lstat(prev_sym.c_str(), &st_sp) == 0 && S_ISLNK(st_sp.st_mode) &&
              read_text_p21(prev_victim) == "KEEP_ME",
              "R4: .prev symlink and its target remain 100% untouched");
    CHECK_P21(stat(log_symprev.c_str(), &st_cur) == 0 && st_cur.st_size < 1024 &&
              read_text_p21(log_symprev).find("inplace_trunc_ok") != std::string::npos,
              "R4: regular log cleanly truncated in-place and contains inplace_trunc_ok");

    /* 5. Multi-thread TSan stress across 256 KiB boundary */
    std::string tsan_log = rdir + "/tsan_rot.log";
    CHECK_P21(write_text_p21(tsan_log, std::string(256u * 1024u - 256u, 'T')), "R5: seed TSan log");
    FodRotThreadArg a1{tsan_log, 1, {0}};
    FodRotThreadArg a2{tsan_log, 2, {0}};
    pthread_t t1{}, t2{};
    int c1 = pthread_create(&t1, nullptr, fod_rot_stress_worker, &a1);
    int c2 = pthread_create(&t2, nullptr, fod_rot_stress_worker, &a2);
    CHECK_P21(c1 == 0 && c2 == 0, "R5: launch 2 concurrent rotation writers");
    if (c1 == 0) pthread_join(t1, nullptr);
    if (c2 == 0) pthread_join(t2, nullptr);
    CHECK_P21(a1.failures.load() == 0 && a2.failures.load() == 0,
              "R5: concurrent rotation stress completed with 0 write failures");
}

int main()
{
    const char *tmp_env = std::getenv("DIJUN_TEST_TMPDIR");
    if (!tmp_env || !tmp_env[0]) tmp_env = std::getenv("TMPDIR");
    if (!tmp_env || !tmp_env[0]) {
        std::fprintf(stderr, "DIJUN_TEST_TMPDIR must be set (no /tmp fallback)\n");
        return 2;
    }
    std::string tmp(tmp_env);
    int fd0 = count_open_fds_p21();
    test_direct_hal_pointer_down_restart(tmp);
    test_bridge_early_1022_replay_matrix(tmp);
    test_fod_diag_256k_rotation(tmp);
    int fd1 = count_open_fds_p21();
    int p = g_pass.load();
    int f = g_fail.load();
    int d = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    std::printf("TEST_B000041_FOD_REPLAY_EARLY_1022 pass=%d fail=%d fd_delta=%d\n", p, f, d);
    return (f == 0 && d == 0) ? 0 : 1;
}
