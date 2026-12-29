/* SPDX-License-Identifier: Apache-2.0
 * test_b40_q2_lpwg_0x81_race.cpp - b000040 Track Q2 (P0) Host 3-Mode Regression Suite
 *
 * Root-causes NEW-O intermittent screen-off fingerprint unlock failure (b000039 live capture:
 * hardware Synaptics LPWG slot 9 raises fod_press_status='1' and wakes mfp-daemon, then
 * userspace goodix_us_hal_client.c misclassifies it as stuck-high and emits 0x81 + rewrite
 * Touch_Fod_Enable=1 + duplicate 0x80 mid-capture; plus op_end eager 0x81 while finger rests
 * on LPWG slot 9 causing ghost FOD DOWN 5-6ms later).
 *
 * Mandatory coverage:
 *   T1: Wire protocol (struct dijun_fp_touch_req == 40B, DIJUN_FP_TOUCH_FLAG_FROM_LPWG == 1u)
 *       and dijun_fod_should_defer_lpwg_op_end() decision matrix (screen off, <500ms, >=500ms).
 *   T2: Real goodix_us_hal_client.c AIDL V4 mock + DIJUN_FOD_PRESS_SYSFS_PATH + DIJUN_XM_TOUCH_PATH:
 *       (2a) Screen-OFF + from_lpwg=true  + fod_press_status='1': 0x81==0, Touch_Fod_Enable==0, 0x80==0
 *       (2b) Screen-OFF + from_lpwg=false + fod_press_status='1': 0x81==0, Touch_Fod_Enable==0, 0x80==0
 *       (2c) Screen-ON  + from_lpwg=false + fod_press_status='1': 0x81==1 -> Touch_Fod_Enable==1 -> 0x80==1
 *       (2d) Screen-ON  + from_lpwg=true  + fod_press_status='1': 0x81==0, Touch_Fod_Enable==0, 0x80==0
 *       (2e) Screen-OFF + from_lpwg=true  + fod_press_status='0': 0x81==0, 0x80==1 (clean wake)
 *       (2f) authenticate() arm_fod_engine_for_active_op() screen-off + sysfs=='1': 0x81==0, Fod_En==0
 *   T3: Live E2E dijun_fod_touch_bridge -> dijun_fp_sidecar_bridge over AF_UNIX SEQPACKET + FIFO:
 *       (3a) Screen-OFF slot 9 propagates lpwg=1; op_end while finger held emits ZERO 0x81;
 *            real slot 9 lift (TRACKING_ID=-1) resets cleanly and next press works.
 *       (3b) Screen-ON handoff with dropped slot 9 UP: <500ms defers, >=500ms orphan timeout heals.
 *       (3c) Screen-ON normal slot 0 propagates lpwg=0.
 *   T4: 4-thread TSan stress on helper + concurrent goodix pointer_down_ex().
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
#include <cstddef>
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

static_assert(sizeof(struct dijun_fp_touch_req) == 40u, "dijun_fp_touch_req must stay 40B");
static_assert(offsetof(struct dijun_fp_touch_req, reserved) == 4u, "reserved offset == 4");
static_assert(DIJUN_FP_TOUCH_FLAG_FROM_LPWG == 1u, "FROM_LPWG bit 0");

extern "C" {
bool dijun_fod_should_defer_lpwg_op_end(bool slot9_active,
                                         bool host_fod_press_armed,
                                         bool screen_on,
                                         uint64_t defer_since_ms,
                                         uint64_t now_ms);
bool dijun_goodix_test_lpwg_keep_on_arm(bool scr_on, bool was_armed, bool sysfs_high,
                                        bool from_lpwg, bool allow_lpwg_keep,
                                        uint64_t wake_since_ms, uint64_t now_ms);
uint32_t dijun_goodix_test_wake_inversion_count(void);
void dijun_goodix_test_reset_wake_inversion_count(void);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_Q2(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[B40_Q2_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_q2()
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

static uint64_t mono_ms_q2()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static void sleep_ms_q2(int ms)
{
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void mkdir_p_q2(const std::string &path)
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

static bool write_text_q2(const std::string &path, const std::string &s)
{
    size_t sl = path.rfind('/');
    if (sl != std::string::npos) mkdir_p_q2(path.substr(0, sl));
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = write(fd, s.data(), s.size());
    close(fd);
    return w == static_cast<ssize_t>(s.size());
}

static std::string read_text_q2(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[512];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(r));
    }
    close(fd);
    return out;
}

static size_t count_substr_q2(const std::string &hay, const std::string &needle)
{
    size_t n = 0u, pos = 0u;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

static void setup_sysfs_q2(const std::string &sys, bool screen_on)
{
    write_text_q2(sys + "/class/drm/card0-DSI-1/dpms", screen_on ? "On\n" : "Off\n");
    write_text_q2(sys + "/class/drm/card0-DSI-1/enabled", screen_on ? "enabled\n" : "disabled\n");
    write_text_q2(sys + "/class/backlight/panel0-backlight/brightness", screen_on ? "180\n" : "0\n");
    write_text_q2(sys + "/class/backlight/panel0-backlight/bl_power", screen_on ? "0\n" : "4\n");
    write_text_q2(sys + "/class/mi_display/disp-DSI-0/doze_brightness", "0\n");
    write_text_q2(sys + "/class/mi_display/disp-DSI-0/power_state", screen_on ? "0\n" : "1\n");
    write_text_q2(sys + "/class/mi_display/disp-DSI-0/aod_state", "0\n");
}

static void push_ev_q2(std::vector<struct input_event> &v, uint16_t type, uint16_t code, int32_t val)
{
    struct input_event e {};
    e.type = type;
    e.code = code;
    e.value = val;
    v.push_back(e);
}

static bool write_ev_frame_q2(int fd, const std::vector<struct input_event> &evs)
{
    size_t bytes = evs.size() * sizeof(struct input_event);
    return write(fd, evs.data(), bytes) == static_cast<ssize_t>(bytes);
}

static void emit_slot_down_q2(int fd, int32_t slot, int32_t tid, int32_t x, int32_t y)
{
    std::vector<struct input_event> v;
    push_ev_q2(v, EV_ABS, ABS_MT_SLOT, slot);
    push_ev_q2(v, EV_ABS, ABS_MT_TRACKING_ID, tid);
    push_ev_q2(v, EV_ABS, ABS_MT_POSITION_X, x);
    push_ev_q2(v, EV_ABS, ABS_MT_POSITION_Y, y);
    push_ev_q2(v, EV_SYN, SYN_REPORT, 0);
    CHECK_Q2(write_ev_frame_q2(fd, v), "write slot down");
}

static void emit_slot_up_q2(int fd, int32_t slot)
{
    std::vector<struct input_event> v;
    push_ev_q2(v, EV_ABS, ABS_MT_SLOT, slot);
    push_ev_q2(v, EV_ABS, ABS_MT_TRACKING_ID, -1);
    push_ev_q2(v, EV_SYN, SYN_REPORT, 0);
    CHECK_Q2(write_ev_frame_q2(fd, v), "write slot up");
}

/* ============================================================================
 * Minimal Mock libbinder_ndk for real goodix_us_hal_client.c AIDL V4 path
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

struct FakeQ2Mfp {
    std::mutex mu;
    std::vector<AIBinder_Class *> classes;
    AIBinder *ifp{nullptr};
    AIBinder *xmfx{nullptr};
    AIBinder *sess{nullptr};
    AIBinder *cancel{nullptr};
    std::atomic<int> auth_calls{0};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ui_ready_calls{0};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<int> xmfx_calls{0};
};

static FakeQ2Mfp *g_q2_mfp = nullptr;

static void q2_put(AParcel *p, const void *src, size_t n)
{
    const uint8_t *b = static_cast<const uint8_t *>(src);
    p->bytes.insert(p->bytes.end(), b, b + n);
}
static bool q2_get(const AParcel *p, void *dst, size_t n)
{
    AParcel *mp = const_cast<AParcel *>(p);
    if (mp->rpos + n > mp->bytes.size()) return false;
    std::memcpy(dst, mp->bytes.data() + mp->rpos, n);
    mp->rpos += n;
    return true;
}
static int32_t q2_wi32(AParcel *p, int32_t v) { q2_put(p, &v, 4u); return 0; }
static int32_t q2_wi64(AParcel *p, int64_t v) { q2_put(p, &v, 8u); return 0; }
static int32_t q2_wf32(AParcel *p, float v)   { q2_put(p, &v, 4u); return 0; }
static int32_t q2_wb(AParcel *p, int8_t v)    { q2_put(p, &v, 1u); return 0; }
static int32_t q2_wba(AParcel *p, const int8_t *d, int32_t len)
{
    q2_wi32(p, len);
    if (len > 0 && d) q2_put(p, d, static_cast<size_t>(len));
    return 0;
}
static int32_t q2_wsb(AParcel *p, AIBinder *b)
{
    if (b) b->refs.fetch_add(1);
    p->binders.push_back(b);
    return 0;
}
static int32_t q2_ri32(const AParcel *p, int32_t *v) { return q2_get(p, v, 4u) ? 0 : -1; }
static int32_t q2_ri64(const AParcel *p, int64_t *v) { return q2_get(p, v, 8u) ? 0 : -1; }
static int32_t q2_rb(const AParcel *p, int8_t *v)    { return q2_get(p, v, 1u) ? 0 : -1; }
static int32_t q2_rba(const AParcel *p, void *ctx, bool (*alloc_fn)(void *, int32_t, int8_t **))
{
    int32_t len = -1;
    if (q2_ri32(p, &len) != 0) return -1;
    int8_t *buf = nullptr;
    if (!alloc_fn(ctx, len, &buf)) return -1;
    if (len > 0 && !q2_get(p, buf, static_cast<size_t>(len))) return -1;
    return 0;
}
static int32_t q2_rsb(const AParcel *p, AIBinder **out)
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
static int32_t q2_gpos(const AParcel *p) { return static_cast<int32_t>(p->rpos); }
static int32_t q2_spos(const AParcel *p, int32_t pos)
{
    if (!p || pos < 0) return -1;
    AParcel *mp = const_cast<AParcel *>(p);
    if (static_cast<size_t>(pos) > mp->bytes.size()) mp->bytes.resize(static_cast<size_t>(pos), 0u);
    mp->rpos = static_cast<size_t>(pos);
    return 0;
}
static void q2_dec(AIBinder *b)
{
    if (!b) return;
    if (b->refs.fetch_sub(1) == 1) {
        if (b->clazz && b->clazz->onDestroy) b->clazz->onDestroy(b->user_data);
        delete b;
    }
}
static void q2_inc(AIBinder *b)
{
    if (b) b->refs.fetch_add(1);
}
static void q2_pdel(AParcel *p)
{
    if (!p) return;
    for (AIBinder *b : p->binders) q2_dec(b);
    delete p;
}
static AStatus *q2_sok() { return new AStatus(); }
static bool q2_sisok(const AStatus *s) { return s && s->ok; }
static int32_t q2_sst(const AStatus *s) { return s ? s->status : -1; }
static int32_t q2_sex(const AStatus *s) { return s ? s->ex : -1; }
static int32_t q2_ssvc(const AStatus *s) { return s ? s->svc : 0; }
static void q2_sdel(AStatus *s) { delete s; }
static int32_t q2_wst(AParcel *p, const AStatus *s) { return q2_wi32(p, s && s->ok ? 0 : -1); }
static int32_t q2_rst(const AParcel *p, AStatus **out)
{
    int32_t ex = 0;
    if (q2_ri32(p, &ex) != 0) return -1;
    auto *s = new AStatus();
    s->ok = (ex == 0);
    s->ex = ex;
    *out = s;
    return 0;
}
static AIBinder *q2_check_svc(const char *inst)
{
    if (!g_q2_mfp || !inst) return nullptr;
    std::lock_guard<std::mutex> lk(g_q2_mfp->mu);
    if (std::strcmp(inst, "android.hardware.biometrics.fingerprint.IFingerprint/default") == 0) {
        if (!g_q2_mfp->ifp) g_q2_mfp->ifp = new AIBinder{"ifp", nullptr, nullptr};
        q2_inc(g_q2_mfp->ifp);
        return g_q2_mfp->ifp;
    }
    if (std::strcmp(inst, OS4_XMFX_AIDL_INSTANCE) == 0) {
        if (!g_q2_mfp->xmfx) g_q2_mfp->xmfx = new AIBinder{"xmfx", nullptr, nullptr};
        q2_inc(g_q2_mfp->xmfx);
        return g_q2_mfp->xmfx;
    }
    return nullptr;
}
static void q2_start_pool() {}
static AIBinder_Class *q2_cls_def(
    const char *desc, void *(*oc)(void *), void (*od)(void *),
    int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *))
{
    auto *c = new AIBinder_Class{desc ? desc : "", oc, od, ot};
    if (g_q2_mfp) {
        std::lock_guard<std::mutex> lk(g_q2_mfp->mu);
        g_q2_mfp->classes.push_back(c);
    }
    return c;
}
static bool q2_assoc(AIBinder *b, const AIBinder_Class *c)
{
    if (!b || !c) return false;
    if (b->kind == "ifp" && c->desc == OS4_FP_AIDL_IFINGERPRINT_DESC) return true;
    if (b->kind == "xmfx" && c->desc == OS4_XMFX_AIDL_DESC) return true;
    if (b->kind == "sess" && c->desc == OS4_FP_AIDL_ISESSION_DESC) return true;
    if (b->kind == "cancel" && c->desc == OS4_FP_AIDL_ICANCEL_DESC) return true;
    return false;
}
static void q2_mark_vintf(AIBinder *) {}
static AIBinder *q2_new(const AIBinder_Class *c, void *args)
{
    void *ud = (c && c->onCreate) ? c->onCreate(args) : args;
    return new AIBinder{"cb", c, ud};
}
static int32_t q2_prep(AIBinder *, AParcel **in) { *in = new AParcel(); return 0; }
static bool q2_is_alive(const AIBinder *) { return true; }
static int32_t q2_transact(AIBinder *b, uint32_t code, AParcel **in_p, AParcel **out_p, uint32_t)
{
    AParcel *in = in_p ? *in_p : nullptr;
    if (in_p) *in_p = nullptr;
    auto *out = new AParcel();
    if (out_p) *out_p = out;
    if (!g_q2_mfp || !b) {
        q2_pdel(in);
        return -1;
    }
    q2_wi32(out, 0); /* AStatus OK */
    if (b->kind == "ifp") {
        if (code == OS4_FP_AIDL_TX_GET_PROPS) {
            /* SensorProps array with 1 element, sensorId=7 */
            q2_wi32(out, 1); /* arr_len */
            q2_wi32(out, 1); /* elem non-null */
            q2_wi32(out, 24); /* sp_sz */
            q2_wi32(out, 1); /* cp non-null */
            q2_wi32(out, 12); /* cp_sz */
            q2_wi32(out, 7); /* sensorId */
        } else if (code == OS4_FP_AIDL_TX_CREATE_SESSION) {
            std::lock_guard<std::mutex> lk(g_q2_mfp->mu);
            if (!g_q2_mfp->sess) g_q2_mfp->sess = new AIBinder{"sess", nullptr, nullptr};
            q2_wsb(out, g_q2_mfp->sess);
        }
    } else if (b->kind == "xmfx") {
        g_q2_mfp->xmfx_calls.fetch_add(1, std::memory_order_relaxed);
        q2_wi32(out, 0);
    } else if (b->kind == "sess") {
        if (code == OS4_FP_SESS_TX_AUTHENTICATE) {
            g_q2_mfp->auth_calls.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(g_q2_mfp->mu);
            if (!g_q2_mfp->cancel) g_q2_mfp->cancel = new AIBinder{"cancel", nullptr, nullptr};
            q2_wsb(out, g_q2_mfp->cancel);
        } else if (code == OS4_FP_SESS_TX_POINTER_DOWN) {
            g_q2_mfp->ptr_down_calls.fetch_add(1, std::memory_order_relaxed);
        } else if (code == OS4_FP_SESS_TX_UI_READY) {
            g_q2_mfp->ui_ready_calls.fetch_add(1, std::memory_order_relaxed);
        } else if (code == OS4_FP_SESS_TX_POINTER_UP) {
            g_q2_mfp->ptr_up_calls.fetch_add(1, std::memory_order_relaxed);
        }
    }
    q2_pdel(in);
    return 0;
}

static const struct dijun_binder_ndk_test_ops kQ2BinderOps = {
    q2_check_svc, q2_start_pool, q2_cls_def, q2_assoc, q2_mark_vintf, q2_new, q2_dec,
    q2_prep, q2_transact, q2_pdel, q2_rst, q2_wst, q2_sok, q2_sisok, q2_sst, q2_sex, q2_ssvc,
    q2_sdel, q2_wi32, q2_wi64, q2_wf32, q2_wb, q2_wba, q2_wsb, q2_ri32, q2_ri64, q2_rb, q2_rba,
    q2_rsb, q2_gpos, q2_spos, q2_is_alive,
};

static void test_t1_proto_and_defer_matrix()
{
    CHECK_Q2(!dijun_fod_should_defer_lpwg_op_end(false, false, false, 100ULL, 100ULL),
             "T1: slot9 inactive -> never defer");
    CHECK_Q2(!dijun_fod_should_defer_lpwg_op_end(true, true, false, 100ULL, 100ULL),
             "T1: host_fod_press_armed -> never defer");
    CHECK_Q2(dijun_fod_should_defer_lpwg_op_end(true, false, false, 100ULL, 100ULL),
             "T1: screen-off held slot9 at 0ms -> defer");
    CHECK_Q2(dijun_fod_should_defer_lpwg_op_end(true, false, false, 100ULL, 5000ULL),
             "T1: screen-off held slot9 at 4900ms -> keep deferring until real lift");
    CHECK_Q2(dijun_fod_should_defer_lpwg_op_end(true, false, true, 100ULL, 106ULL),
             "T1: screen-on held slot9 at +6ms -> defer");
    CHECK_Q2(dijun_fod_should_defer_lpwg_op_end(true, false, true, 100ULL, 599ULL),
             "T1: screen-on held slot9 at +499ms -> defer");
    CHECK_Q2(!dijun_fod_should_defer_lpwg_op_end(true, false, true, 100ULL, 600ULL),
             "T1: screen-on held slot9 at +500ms -> allow orphan timeout release");
    CHECK_Q2(!dijun_fod_should_defer_lpwg_op_end(true, false, true, 100ULL, 2100ULL),
             "T1: screen-on held slot9 at +2000ms -> allow orphan timeout release");
    CHECK_Q2(dijun_fod_should_defer_lpwg_op_end(true, false, true, 0ULL, 1000ULL),
             "T1: screen-on held slot9 with uninitialized defer_since_ms -> defer");
    std::printf("[PASS] T1: wire ABI (40B, FROM_LPWG=1) & LPWG op_end deferral matrix verified\n");
}

static void test_t2_hal_lpwg_0x81_guard(const std::string &root)
{
    std::string d = root + "/t2_hal";
    mkdir_p_q2(d);
    std::string fpsys = d + "/fod_press_status";
    std::string xm = d + "/xm_touch";
    write_text_q2(fpsys, "1\n");
    write_text_q2(xm, "");

    ::setenv("DIJUN_FOD_PRESS_SYSFS_PATH", fpsys.c_str(), 1);
    ::setenv("DIJUN_XM_TOUCH_PATH", xm.c_str(), 1);

    FakeQ2Mfp mfp;
    g_q2_mfp = &mfp;
    dijun_goodix_hal_set_test_binder_ndk(&kQ2BinderOps, 4162);
    dijun_goodix_hal_set_test_binder_inc_strong(q2_inc);

    struct dijun_goodix_hal_cfg cfg {};
    cfg.store_dir = d.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&cfg, nullptr, nullptr);
    CHECK_Q2(h != nullptr && (dijun_goodix_hal_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u,
             "T2: opened AIDL V4 mock HAL");

    char pd[192] = {};

    /* 2f + 2a: Screen OFF + fod_press_status='1' -> authenticate() AND pointer_down_ex(from_lpwg=true)
     * MUST emit ZERO 0x81, ZERO Touch_Fod_Enable=1 rewrite, ZERO duplicate 0x80! */
    dijun_goodix_hal_notify_screen_state(h, false);
    write_text_q2(fpsys, "1\n");
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF1ULL) == 0, "T2f: auth screen-off ok");
    std::string xm_after_auth = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_after_auth, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_after_auth, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_after_auth, "Fod_Press=0x80") == 0u,
             "T2f: arm_fod_engine_for_active_op(screen-off, sysfs=1) emits 0x81=0, Fod_En=0, 0x80=0");

    int pd_before = mfp.ptr_down_calls.load();
    int ur_before = mfp.ui_ready_calls.load();
    int xm_before = mfp.xmfx_calls.load();
    CHECK_Q2(dijun_goodix_hal_pointer_down_ex(h, 720, 2502, 64u, 64u, true) == 0,
             "T2a: pointer_down_ex(lpwg=1, scr_on=0, sysfs=1) ok");
    std::string xm_2a = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2a, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2a, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2a, "Fod_Press=0x80") == 0u,
             "T2a: screen-off from_lpwg=1 live press emits 0x81=0, Fod_En=0, 0x80=0");
    CHECK_Q2(mfp.ptr_down_calls.load() == pd_before + 1 &&
             mfp.ui_ready_calls.load() == ur_before + 1 &&
             mfp.xmfx_calls.load() == xm_before,
             "T2a: preserves live AIDL onPointerDown/onUiReady without extra xmfx round-trips");
    CHECK_Q2(dijun_goodix_hal_copy_ptr_diag(h, pd, sizeof(pd)) == 0 &&
             std::strstr(pd, "lpwg=1") != nullptr &&
             std::strstr(pd, "lpwg_keep=1") != nullptr,
             "T2a: ptr_diag records lpwg=1 lpwg_keep=1");

    /* 2b: Screen OFF + from_lpwg=false (legacy 5-arg API) + fod_press_status='1' -> still preserves! */
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_pointer_down(h, 720, 2502, 64u, 64u) == 0,
             "T2b: pointer_down(lpwg=0, scr_on=0, sysfs=1) ok");
    std::string xm_2b = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2b, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2b, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2b, "Fod_Press=0x80") == 0u,
             "T2b: screen-off from_lpwg=0 live press emits 0x81=0, Fod_En=0, 0x80=0");
    CHECK_Q2(dijun_goodix_hal_copy_ptr_diag(h, pd, sizeof(pd)) == 0 &&
             std::strstr(pd, "lpwg=0") != nullptr &&
             std::strstr(pd, "lpwg_keep=1") != nullptr,
             "T2b: ptr_diag records lpwg=0 lpwg_keep=1");

    /* 2d: Screen ON + from_lpwg=true (LPWG handoff window) + fod_press_status='1' -> preserves! */
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_pointer_down_ex(h, 720, 2502, 64u, 64u, true) == 0,
             "T2d: pointer_down_ex(lpwg=1, scr_on=1, sysfs=1) ok");
    std::string xm_2d = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2d, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2d, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2d, "Fod_Press=0x80") == 0u,
             "T2d: screen-on LPWG handoff emits 0x81=0, Fod_En=0, 0x80=0");

    /* 2c: Screen ON + from_lpwg=false + stuck fod_press_status='1' -> MUST recover via 0x81 then 0x80! */
    write_text_q2(xm, "");
    write_text_q2(fpsys, "1\n");
    CHECK_Q2(dijun_goodix_hal_pointer_down(h, 720, 2502, 64u, 64u) == 0,
             "T2c: pointer_down(lpwg=0, scr_on=1, sysfs=1) ok");
    std::string xm_2c = read_text_q2(xm);
    size_t p81 = xm_2c.find("Fod_Press=0x81");
    size_t p80 = xm_2c.find("Fod_Press=0x80");
    CHECK_Q2(count_substr_q2(xm_2c, "Fod_Press=0x81") == 1u &&
             count_substr_q2(xm_2c, "Fod_Press=0x80") == 1u &&
             p81 != std::string::npos && p80 != std::string::npos && p81 < p80,
             "T2c: screen-on non-LPWG stuck high recovers with 0x81 followed by 0x80");
    CHECK_Q2(dijun_goodix_hal_copy_ptr_diag(h, pd, sizeof(pd)) == 0 &&
             std::strstr(pd, "lpwg_keep=0") != nullptr,
             "T2c: ptr_diag records lpwg_keep=0");

    /* 2e: Screen OFF + from_lpwg=true + fod_press_status='0' -> no spurious 0x81, arms 0x80! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2e: cancel previous op");
    dijun_goodix_hal_notify_screen_state(h, false);
    write_text_q2(fpsys, "0\n");
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF2ULL) == 0, "T2e: auth ok");
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_pointer_down_ex(h, 720, 2502, 64u, 64u, true) == 0,
             "T2e: pointer_down_ex(lpwg=1, scr_on=0, sysfs=0) ok");
    std::string xm_2e = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2e, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2e, "Fod_Press=0x80") == 1u,
             "T2e: screen-off sysfs=0 emits 0x81=0 and clean 0x80=1 wake");

    /* 2g (R2 P1-1): LPWG raises fod_press_status='1' while screen is OFF, then screen wakes
     * BEFORE Authenticate() (legacy 3-arg API): MUST NOT inject 0x81 or rewrite Fod_Enable=1! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2g: cancel previous op");
    write_text_q2(fpsys, "0\n");
    dijun_goodix_hal_notify_screen_state(h, false);
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF3ULL) == 0, "T2g: auth after LPWG wake ok");
    std::string xm_2g = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2g, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2g, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2g, "Fod_Press=0x80") == 0u,
             "T2g: LPWG screen-off 0->1 -> wake -> authenticate() emits 0x81=0, Fod_En=0, 0x80=0");

    /* 2h (R2 P1-1): Explicit authenticate_ex(from_lpwg=true) after screen wake even if screen-off
     * transition saw sysfs already '1' (press beat notify_screen_state(false)) -> 0x81==0! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2h: cancel previous op");
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, false);
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate_ex(h, 100u, 0xBEEF4ULL, true) == 0, "T2h: auth_ex(from_lpwg=true) ok");
    std::string xm_2h = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2h, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2h, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2h, "Fod_Press=0x80") == 0u,
             "T2h: authenticate_ex(from_lpwg=true) after wake emits 0x81=0, Fod_En=0, 0x80=0");

    /* 2i (R2 P1-1): Non-LPWG genuinely stuck high on screen ON -> MUST still emit 0x81 recovery! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2i: cancel previous op");
    write_text_q2(fpsys, "1\n");
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF5ULL) == 0, "T2i: auth screen-on stuck ok");
    std::string xm_2i = read_text_q2(xm);
    size_t p81_2i = xm_2i.find("Fod_Press=0x81");
    size_t pen_2i = xm_2i.find("Touch_Fod_Enable=1");
    CHECK_Q2(count_substr_q2(xm_2i, "Fod_Press=0x81") == 1u &&
             count_substr_q2(xm_2i, "Touch_Fod_Enable=1") == 1u &&
             p81_2i != std::string::npos && pen_2i != std::string::npos && p81_2i < pen_2i &&
             read_text_q2(fpsys).find('0') != std::string::npos,
             "T2i: non-LPWG stuck-high on screen-ON still clears via 0x81 and re-enables");

    /* 2j (R2 P1-1): Pre-existing stuck high BEFORE screen-off (NOT 0->1 edge) -> screen wake ->
     * legacy authenticate(from_lpwg=false) MUST still emit 0x81 recovery! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2j: cancel previous op");
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, false);
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF6ULL) == 0, "T2j: auth ok");
    std::string xm_2j = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2j, "Fod_Press=0x81") == 1u &&
             count_substr_q2(xm_2j, "Touch_Fod_Enable=1") == 1u &&
             read_text_q2(fpsys).find('0') != std::string::npos,
             "T2j: pre-existing stuck high before screen-off still recovers via 0x81");

    /* 2k (R2 P1-1): Wake grace window boundary & enroll disallow matrix */
    CHECK_Q2(dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, 1000ULL, 1000ULL),
             "T2k: wake grace at +0ms preserves LPWG");
    CHECK_Q2(dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, 1000ULL, 3000ULL),
             "T2k: wake grace at +2000ms preserves LPWG");
    CHECK_Q2(!dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, 1000ULL, 3001ULL),
             "T2k: wake grace expired at +2001ms clears stuck high via 0x81");
    CHECK_Q2(!dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, 0ULL, 1000ULL),
             "T2k: wake_since_ms==0 returns false");
    CHECK_Q2(!dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, 1000ULL, 999ULL),
             "T2k: now_ms < wake_since_ms guards unsigned underflow");
    CHECK_Q2(!dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, UINT64_MAX, 0ULL),
             "T2k: UINT64_MAX vs 0 guards unsigned underflow");
    CHECK_Q2(dijun_goodix_test_lpwg_keep_on_arm(true, false, true, false, true, UINT64_MAX, UINT64_MAX),
             "T2k: UINT64_MAX equality stays in grace window");
    CHECK_Q2(!dijun_goodix_test_lpwg_keep_on_arm(true, false, true, true, false, 1000ULL, 1000ULL),
             "T2k: enroll (allow_lpwg_keep=false) always clears stuck high");
    CHECK_Q2(!dijun_goodix_test_lpwg_keep_on_arm(true, true, true, true, true, 1000ULL, 1000ULL),
             "T2k: was_armed=true always clears stale 0x80 latch");

    /* 2l (R2-P1-1): screen_off(sysfs=0) -> cancel -> LPWG 0->1 -> screen_on -> auth(false)
     * MUST keep screen_off_sysfs_was_low=true across cancel() and emit ZERO 0x81! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2l: prep cancel");
    write_text_q2(fpsys, "0\n");
    dijun_goodix_hal_notify_screen_state(h, false);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2l: cancel during screen-off");
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF7ULL) == 0, "T2l: auth after cancel+LPWG ok");
    std::string xm_2l = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2l, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2l, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2l, "Fod_Press=0x80") == 0u,
             "T2l: screen_off -> cancel -> LPWG 0->1 -> screen_on -> auth(false) emits 0x81=0");

    /* 2m (R2-P1-1): screen_off(sysfs=1 stuck) -> cancel -> (still stuck '1') -> screen_on -> auth(false)
     * MUST NOT set screen_off_sysfs_was_low=true; auth MUST still emit 0x81! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2m: prep cancel");
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, false);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2m: cancel on stuck-high screen-off");
    std::string xm_2m_c = read_text_q2(xm);
    /* Simulate hardware staying stuck high despite cancel 0x81 */
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF8ULL) == 0, "T2m: auth after stuck cancel ok");
    std::string xm_2m = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2m_c, "Fod_Press=0x81") == 1u &&
             count_substr_q2(xm_2m, "Fod_Press=0x81") == 1u &&
             count_substr_q2(xm_2m, "Touch_Fod_Enable=1") == 1u &&
             read_text_q2(fpsys).find('0') != std::string::npos,
             "T2m: screen_off(stuck=1) -> cancel -> screen_on -> auth still injects 0x81");

    /* 2n (R2-P1-1): screen_off -> active(auth) -> pointer_down(arms fod_press_armed) ->
     * cancel(clears 0x81 -> sysfs=0) -> LPWG 0->1 -> screen_on -> auth(false):
     * 0x81 fires ONLY during cancel cleanup, ZERO during second auth! */
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2n: prep cancel");
    write_text_q2(fpsys, "0\n");
    dijun_goodix_hal_notify_screen_state(h, false);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEF9ULL) == 0, "T2n: first auth ok");
    CHECK_Q2(dijun_goodix_hal_pointer_down(h, 720, 2502, 64u, 64u) == 0, "T2n: arm fod_press_armed");
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2n: cancel clears armed 0x81");
    std::string xm_2n_c = read_text_q2(xm);
    std::string fpsys_2n_c = read_text_q2(fpsys);
    write_text_q2(fpsys, "1\n");
    dijun_goodix_hal_notify_screen_state(h, true);
    write_text_q2(xm, "");
    CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEFAULL) == 0, "T2n: second auth after LPWG ok");
    std::string xm_2n_a = read_text_q2(xm);
    CHECK_Q2(count_substr_q2(xm_2n_c, "Fod_Press=0x81") == 1u &&
             fpsys_2n_c.find('0') != std::string::npos &&
             count_substr_q2(xm_2n_a, "Fod_Press=0x81") == 0u &&
             count_substr_q2(xm_2n_a, "Touch_Fod_Enable=1") == 0u &&
             count_substr_q2(xm_2n_a, "Fod_Press=0x80") == 0u,
             "T2n: 0x81 only in cancel cleanup, ZERO in second auth after LPWG 0->1");

    /* 2o (R2-P1-1): was_armed=true cancel where sysfs remains stuck '1' (read-only/fail)
     * MUST NOT set screen_off_sysfs_was_low=true! */
    if (geteuid() != 0) {
        CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2o: prep cancel");
        write_text_q2(fpsys, "0\n");
        dijun_goodix_hal_notify_screen_state(h, false);
        CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEFBULL) == 0, "T2o: first auth ok");
        CHECK_Q2(dijun_goodix_hal_pointer_down(h, 720, 2502, 64u, 64u) == 0, "T2o: arm fod_press_armed");
        CHECK_Q2(chmod(fpsys.c_str(), 0444) == 0, "T2o: make fpsys read-only stuck at 1");
        write_text_q2(xm, "");
        CHECK_Q2(dijun_goodix_hal_cancel(h) == 0, "T2o: cancel with stuck sysfs=1");
        std::string xm_2o_c = read_text_q2(xm);
        CHECK_Q2(chmod(fpsys.c_str(), 0644) == 0, "T2o: restore fpsys rw");
        dijun_goodix_hal_notify_screen_state(h, true);
        write_text_q2(xm, "");
        CHECK_Q2(dijun_goodix_hal_authenticate(h, 100u, 0xBEEFCULL) == 0, "T2o: auth clears stuck 1");
        std::string xm_2o_a = read_text_q2(xm);
        CHECK_Q2(count_substr_q2(xm_2o_c, "Fod_Press=0x81") == 1u &&
                 count_substr_q2(xm_2o_a, "Fod_Press=0x81") == 1u &&
                 read_text_q2(fpsys).find('0') != std::string::npos,
                 "T2o: stuck '1' after armed cancel stays false and still triggers 0x81 recovery");
    }

    dijun_goodix_hal_close(h);
    dijun_goodix_hal_set_test_binder_inc_strong(nullptr);
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
    {
        std::lock_guard<std::mutex> lk(mfp.mu);
        if (mfp.ifp) { q2_dec(mfp.ifp); mfp.ifp = nullptr; }
        if (mfp.xmfx) { q2_dec(mfp.xmfx); mfp.xmfx = nullptr; }
        if (mfp.sess) { q2_dec(mfp.sess); mfp.sess = nullptr; }
        if (mfp.cancel) { q2_dec(mfp.cancel); mfp.cancel = nullptr; }
        for (AIBinder_Class *c : mfp.classes) delete c;
        mfp.classes.clear();
    }
    g_q2_mfp = nullptr;
    ::unsetenv("DIJUN_FOD_PRESS_SYSFS_PATH");
    ::unsetenv("DIJUN_XM_TOUCH_PATH");
    std::printf("[PASS] T2: goodix_us_hal_client LPWG live-press preservation & screen-on recovery verified\n");
}

struct MockHalQ2 {
    std::atomic<int> downs{0};
    std::atomic<int> ups{0};
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb{nullptr};
    void *cb_ctx{nullptr};
    uint32_t enrolled_fid{77u};

    static int s_open(void *c, dijun_goodix_hal_evt_cb cb, void *ctx)
    {
        auto *m = static_cast<MockHalQ2 *>(c);
        std::lock_guard<std::mutex> lk(m->mu);
        m->cb = cb; m->cb_ctx = ctx;
        return 0;
    }
    static void s_close(void *) {}
    static int s_enum(void *c)
    {
        auto *m = static_cast<MockHalQ2 *>(c);
        dijun_goodix_hal_evt_cb cb = nullptr;
        void *ctx = nullptr;
        { std::lock_guard<std::mutex> lk(m->mu); cb = m->cb; ctx = m->cb_ctx; }
        if (cb) {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_ENUMERATED;
            ev.hw_fid = m->enrolled_fid;
            ev.enum_fids[0] = m->enrolled_fid;
            ev.enum_count = 1u;
            cb(ctx, &ev);
        }
        return 0;
    }
    static int s_auth(void *, uint64_t, uint32_t) { return 0; }
    static int s_ptr_down(void *c, int32_t, int32_t, uint32_t, uint32_t)
    {
        static_cast<MockHalQ2 *>(c)->downs.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    static int s_ptr_up(void *c)
    {
        static_cast<MockHalQ2 *>(c)->ups.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    static int s_cancel(void *) { return 0; }
    static int s_remove(void *, const uint32_t *, uint32_t) { return 0; }
};

static int connect_seq_q2(const std::string &spath)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath.c_str());
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool rpc_wait_q2(int cfd, uint32_t seq)
{
    uint8_t discard[256];
    for (int k = 0; k < 16; ++k) {
        struct dijun_sc_hdr rh {};
        if (dijun_fp_sock_recv(cfd, &rh, discard, sizeof(discard), 1000) != 0) return false;
        if (rh.msg_type == DIJUN_MSG_RESP && rh.req_id == seq) return rh.status == 0;
    }
    return false;
}

static bool rpc_auth_q2(int cfd, uint64_t sid, uint32_t seq)
{
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sid;
    ar.challenge = 0x55AAULL;
    ar.template_count = 1u;
    ar.template_ids[0] = 77u;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_AUTHENTICATE, seq, &ar, sizeof(ar)) != 0) {
        return false;
    }
    return rpc_wait_q2(cfd, seq);
}

static bool rpc_cancel_q2(int cfd, uint64_t sid, uint32_t seq)
{
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = sid;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_CANCEL, seq, &cr, sizeof(cr)) != 0) {
        return false;
    }
    return rpc_wait_q2(cfd, seq);
}

static void test_t3_live_e2e_lpwg_propagation_and_op_end(const std::string &fod_bin,
                                                         const std::string &root)
{
    std::string d = root + "/t3_e2e";
    mkdir_p_q2(d);
    std::string sdir = d + "/state";
    mkdir_p_q2(sdir);
    std::string sname = "b40_q2_fp.v1";
    std::string spath = d + "/" + sname;
    std::string br_diag = sdir + "/fp_sidecar_diag.log";

    MockHalQ2 mh;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mh;
    tops.open_hal = MockHalQ2::s_open;
    tops.close_hal = MockHalQ2::s_close;
    tops.enumerate = MockHalQ2::s_enum;
    tops.authenticate = MockHalQ2::s_auth;
    tops.pointer_down = MockHalQ2::s_ptr_down;
    tops.pointer_up = MockHalQ2::s_ptr_up;
    tops.cancel = MockHalQ2::s_cancel;
    tops.remove = MockHalQ2::s_remove;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = d.c_str();
    bcfg.sock_name = sname.c_str();
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_Q2(br != nullptr && dijun_fp_bridge_start(br) == 0, "T3: start fp bridge");

    int cfd = connect_seq_q2(spath);
    CHECK_Q2(cfd >= 0, "T3: connect fp bridge");

    std::string sys = d + "/sys";
    std::string bri = sys + "/class/backlight/panel0-backlight/brightness";
    std::string bat = d + "/bat";
    std::string mode = d + "/mode.conf";
    std::string xm = d + "/xm_touch";
    std::string fpsys = d + "/fod_press_status";
    std::string aod = d + "/aod.state";
    std::string uin = d + "/uinput";
    std::string diag = d + "/diag.log";
    std::string ready = d + "/ready";
    std::string lck = d + "/bridge.lock";
    std::string fifo_p = d + "/ev.fifo";

    setup_sysfs_q2(sys, false);
    write_text_q2(bat, "85\n");
    write_text_q2(mode, "mode=blind\nfingerdown_delay_ms=0\n");
    write_text_q2(xm, "");
    write_text_q2(fpsys, "1\n");
    write_text_q2(aod, "touch_raw_resets=0\n");
    write_text_q2(uin, "");
    write_text_q2(diag, "");
    CHECK_Q2(mkfifo(fifo_p.c_str(), 0600) == 0, "T3: mkfifo");
    int fifo_rw = open(fifo_p.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK_Q2(fifo_rw >= 0, "T3: open fifo rw");

    std::vector<std::string> args = {
        fod_bin,
        "--evdev=" + fifo_p,
        "--xiaomi-touch=" + xm,
        "--fod-press-sysfs=" + fpsys,
        "--fp-mode-conf=" + mode,
        "--battery-cap=" + bat,
        "--backlight=" + bri,
        "--sysfs-root=" + sys,
        "--touch-aod-state=" + aod,
        "--sock-dir=" + d,
        "--sock-name=" + sname,
        "--uinput=" + uin,
        "--diag=" + diag,
        "--ready-file=" + ready,
        "--lock-file=" + lck
    };

    pid_t pid = fork();
    CHECK_Q2(pid >= 0, "T3: fork daemon");
    if (pid == 0) {
        std::vector<char *> av;
        for (auto &a : args) av.push_back(const_cast<char *>(a.c_str()));
        av.push_back(nullptr);
        execv(fod_bin.c_str(), av.data());
        _exit(127);
    }

    for (int w = 0; w < 80 && read_text_q2(ready).find("ready=1") == std::string::npos; ++w) {
        sleep_ms_q2(20);
    }
    CHECK_Q2(read_text_q2(ready).find("ready=1") != std::string::npos, "T3: daemon ready");

    /* 3a: Screen-OFF LPWG slot 9 live press propagates lpwg=1; op_end while finger held emits ZERO 0x81! */
    write_text_q2(xm, "");
    CHECK_Q2(rpc_auth_q2(cfd, 9501ULL, 10u), "T3a: start auth");
    sleep_ms_q2(150);
    write_text_q2(fpsys, "1\n");
    emit_slot_down_q2(fifo_rw, 9, 901, 720, 2502);
    for (int w = 0; w < 60 && mh.downs.load() < 1; ++w) sleep_ms_q2(20);
    CHECK_Q2(mh.downs.load() == 1, "T3a: slot 9 DOWN delivered");
    std::string d_3a = read_text_q2(diag);
    std::string br_3a = read_text_q2(br_diag);
    CHECK_Q2(d_3a.find("fod_touch down=1 lpwg=1") != std::string::npos,
             "T3a: fod_touch_bridge tagged lpwg=1");
    CHECK_Q2(br_3a.find("ptr_down ") != std::string::npos && br_3a.find("lpwg=1") != std::string::npos,
             "T3a: fp_sidecar_bridge propagated lpwg=1 to HAL");
    CHECK_Q2(count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 0u &&
             count_substr_q2(read_text_q2(xm), "Fod_Press=0x80") == 0u,
             "T3a: live LPWG press sent zero 0x81 and zero fallback 0x80");

    /* End auth while finger is STILL resting on LPWG slot 9 (screen OFF) */
    CHECK_Q2(rpc_cancel_q2(cfd, 9501ULL, 11u), "T3a: end auth while slot 9 held");
    for (int w = 0; w < 40 && read_text_q2(diag).find("fod_slot9_up_deferred_lpwg_held=1") == std::string::npos; ++w) {
        sleep_ms_q2(20);
    }
    sleep_ms_q2(250);
    CHECK_Q2(read_text_q2(diag).find("fod_slot9_up_deferred_lpwg_held=1") != std::string::npos &&
             count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 0u,
             "T3a: op_end strictly deferred 0x81 while finger rests on LPWG slot 9");

    /* R2 P0-2: Restart screen-off auth while slot 9 STILL held (no lift!) -> ZERO 0x81! */
    CHECK_Q2(rpc_auth_q2(cfd, 95011ULL, 111u), "T3a-r2: restart auth while slot 9 still held");
    sleep_ms_q2(180);
    CHECK_Q2(count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 0u,
             "T3a-r2: ZERO 0x81 after screen-off op_end -> restart auth without lift");
    for (int rr = 0; rr < 2; ++rr) {
        emit_slot_down_q2(fifo_rw, 9, 910 + rr, 720, 2502);
        sleep_ms_q2(60);
    }
    sleep_ms_q2(120);
    CHECK_Q2(count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 0u && mh.downs.load() == 1,
             "T3a-r2: ZERO 0x81 and ZERO duplicate down across re-emitted held slot 9");

    /* Real finger lift (slot 9 TRACKING_ID=-1) -> cleanly resets state via 0x81 */
    emit_slot_up_q2(fifo_rw, 9);
    for (int w = 0; w < 60 && count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") < 1u; ++w) {
        sleep_ms_q2(20);
    }
    CHECK_Q2(count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 1u &&
             mh.downs.load() == mh.ups.load(),
             "T3a: real slot 9 lift released cleanly via 0x81 and balanced downs==ups");
    CHECK_Q2(rpc_cancel_q2(cfd, 95011ULL, 112u), "T3a-r2: finish restarted auth");
    write_text_q2(fpsys, "0\n");

    /* Next press after lift succeeds cleanly */
    sleep_ms_q2(180);
    write_text_q2(fpsys, "1\n");
    CHECK_Q2(rpc_auth_q2(cfd, 9502ULL, 12u), "T3b: start auth");
    sleep_ms_q2(150);
    emit_slot_down_q2(fifo_rw, 9, 902, 720, 2502);
    for (int w = 0; w < 60 && mh.downs.load() < 2; ++w) sleep_ms_q2(20);
    CHECK_Q2(mh.downs.load() == 2, "T3b: fresh slot 9 press after lift succeeded");

    /* 3b: Screen turns ON and syna_dev_resume drops slot 9 UP -> defers <500ms, heals >=500ms */
    /* Clear xm_touch so Touch_Fod_Enable=0 (O_TRUNC) cannot retroactively mask prior T3a 0x81 count. */
    write_text_q2(xm, "");
    size_t diag_rel_before_3b = count_substr_q2(read_text_q2(diag), "slot9_release=1");
    setup_sysfs_q2(sys, true);
    uint64_t t_end = mono_ms_q2();
    CHECK_Q2(rpc_cancel_q2(cfd, 9502ULL, 13u), "T3b: end auth with screen ON and stuck slot 9");
    sleep_ms_q2(220);
    CHECK_Q2(count_substr_q2(read_text_q2(diag), "slot9_release=1") == diag_rel_before_3b &&
             count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 0u,
             "T3b: <500ms after op_end does NOT eagerly emit 0x81");
    for (int w = 0; w < 80 && count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") < 1u; ++w) {
        sleep_ms_q2(20);
    }
    uint64_t elapsed_3b = mono_ms_q2() - t_end;
    CHECK_Q2(count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") == 1u &&
             count_substr_q2(read_text_q2(diag), "slot9_release=1") >= diag_rel_before_3b + 1u &&
             elapsed_3b >= 450ULL &&
             read_text_q2(diag).find("lpwg_orphan_timeout") != std::string::npos,
             "T3b: screen-on dropped slot 9 UP self-heals after >=500ms orphan grace (no deadlock)");
    write_text_q2(fpsys, "0\n");

    /* 3c: Screen-ON normal slot 0 propagates lpwg=0 */
    sleep_ms_q2(180);
    CHECK_Q2(rpc_auth_q2(cfd, 9503ULL, 14u), "T3c: start screen-on auth");
    sleep_ms_q2(150);
    emit_slot_down_q2(fifo_rw, 0, 100, 720, 2502);
    for (int w = 0; w < 60 && mh.downs.load() < 3; ++w) sleep_ms_q2(20);
    CHECK_Q2(mh.downs.load() == 3 &&
             read_text_q2(diag).find("fod_touch down=1 lpwg=0") != std::string::npos &&
             read_text_q2(br_diag).find("lpwg=0") != std::string::npos,
             "T3c: normal screen-on slot 0 propagated lpwg=0");
    CHECK_Q2(rpc_cancel_q2(cfd, 9503ULL, 15u), "T3c: finish auth");
    emit_slot_up_q2(fifo_rw, 0);
    sleep_ms_q2(80);

    kill(pid, SIGTERM);
    int st = 0;
    CHECK_Q2(waitpid(pid, &st, 0) == pid, "T3: waitpid clean");
    close(fifo_rw);
    close(cfd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    std::printf("[PASS] T3: E2E LPWG from_lpwg propagation, op_end deferral, real lift & orphan heal verified\n");
}

static void *tsan_worker_q2(void *arg)
{
    auto *bad = static_cast<std::atomic<int> *>(arg);
    for (int i = 0; i < 400; ++i) {
        if (!dijun_fod_should_defer_lpwg_op_end(true, false, false, 10ULL, 10000ULL)) bad->fetch_add(1);
        if (!dijun_fod_should_defer_lpwg_op_end(true, false, true, 10ULL, 509ULL)) bad->fetch_add(1);
        if (dijun_fod_should_defer_lpwg_op_end(true, false, true, 10ULL, 510ULL)) bad->fetch_add(1);
        if (dijun_fod_should_defer_lpwg_op_end(false, false, false, 10ULL, 20ULL)) bad->fetch_add(1);
    }
    return nullptr;
}

static void test_t4_tsan_stress()
{
    pthread_t th[4];
    std::atomic<int> bad{0};
    for (int i = 0; i < 4; ++i) CHECK_Q2(pthread_create(&th[i], nullptr, tsan_worker_q2, &bad) == 0, "T4: spawn");
    for (int i = 0; i < 4; ++i) CHECK_Q2(pthread_join(th[i], nullptr) == 0, "T4: join");
    CHECK_Q2(bad.load() == 0, "T4: 4-thread TSan stress 0 errors");
    std::printf("[PASS] T4: 4-thread TSan concurrency stress verified\n");
}

struct T5BarrierCtx {
    struct dijun_goodix_hal *h{nullptr};
    std::string fpsys;
    std::string xm;
    pthread_barrier_t b_prep;
    pthread_barrier_t b_race;
    pthread_barrier_t b_done;
    int rounds{120};
    std::atomic<int> err_0x81{0};
    std::atomic<int> err_auth{0};
};

static void *t5_barrier_wake_fn(void *arg)
{
    auto *ctx = static_cast<T5BarrierCtx *>(arg);
    for (int i = 0; i < ctx->rounds; ++i) {
        pthread_barrier_wait(&ctx->b_prep);
        pthread_barrier_wait(&ctx->b_race);
        dijun_goodix_hal_notify_screen_state(ctx->h, true);
        pthread_barrier_wait(&ctx->b_done);
    }
    return nullptr;
}

static void *t5_barrier_auth_fn(void *arg)
{
    auto *ctx = static_cast<T5BarrierCtx *>(arg);
    for (int i = 0; i < ctx->rounds; ++i) {
        pthread_barrier_wait(&ctx->b_prep);
        pthread_barrier_wait(&ctx->b_race);
        if (dijun_goodix_hal_authenticate_ex(ctx->h, 100u, 0xC0000ULL + static_cast<uint64_t>(i), false) != 0) {
            ctx->err_auth.fetch_add(1, std::memory_order_relaxed);
        }
        pthread_barrier_wait(&ctx->b_done);
    }
    return nullptr;
}

struct T5StressCtx {
    struct dijun_goodix_hal *h{nullptr};
    std::string fpsys;
    int iters{250};
    int tid{0};
    std::atomic<int> errors{0};
};

static void *t5_stress_worker(void *arg)
{
    auto *ctx = static_cast<T5StressCtx *>(arg);
    for (int i = 0; i < ctx->iters; ++i) {
        switch (ctx->tid) {
        case 0:
            dijun_goodix_hal_notify_screen_state(ctx->h, false);
            write_text_q2(ctx->fpsys, (i & 1) ? "1\n" : "0\n");
            dijun_goodix_hal_notify_screen_state(ctx->h, true);
            break;
        case 1:
            if (dijun_goodix_hal_authenticate_ex(ctx->h, 100u, 0xD0000ULL + static_cast<uint64_t>(i), (i & 1) != 0) != 0) {
                ctx->errors.fetch_add(1, std::memory_order_relaxed);
            }
            break;
        case 2:
            if (dijun_goodix_hal_cancel(ctx->h) != 0) {
                ctx->errors.fetch_add(1, std::memory_order_relaxed);
            }
            break;
        default:
            (void)dijun_goodix_hal_pointer_down_ex(ctx->h, 720, 2502, 64u, 64u, (i & 1) != 0);
            (void)dijun_goodix_hal_pointer_up(ctx->h);
            break;
        }
    }
    return nullptr;
}

static void test_t5_hal_concurrent_lpwg_lock_order(const std::string &root)
{
    std::string d = root + "/t5_conc";
    mkdir_p_q2(d);
    std::string fpsys = d + "/fod_press_status";
    std::string xm = d + "/xm_touch";
    write_text_q2(fpsys, "0\n");
    write_text_q2(xm, "");
    ::setenv("DIJUN_FOD_PRESS_SYSFS_PATH", fpsys.c_str(), 1);
    ::setenv("DIJUN_XM_TOUCH_PATH", xm.c_str(), 1);

    FakeQ2Mfp mfp;
    g_q2_mfp = &mfp;
    dijun_goodix_hal_set_test_binder_ndk(&kQ2BinderOps, 4162);
    dijun_goodix_hal_set_test_binder_inc_strong(q2_inc);
    dijun_goodix_test_reset_wake_inversion_count();

    struct dijun_goodix_hal_cfg cfg {};
    cfg.store_dir = d.c_str();
    struct dijun_goodix_hal *h = dijun_goodix_hal_open(&cfg, nullptr, nullptr);
    CHECK_Q2(h != nullptr && (dijun_goodix_hal_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u,
             "T5: opened AIDL V4 mock HAL");

    /* T5a: Barrier-synchronized race between notify_screen_state(true) and authenticate_ex(false)
     * after a real screen-off LPWG 0->1 rising edge: ZERO 0x81, ZERO timestamp inversions! */
    T5BarrierCtx bctx;
    bctx.h = h;
    bctx.fpsys = fpsys;
    bctx.xm = xm;
    CHECK_Q2(pthread_barrier_init(&bctx.b_prep, nullptr, 3) == 0, "T5a: init b_prep");
    CHECK_Q2(pthread_barrier_init(&bctx.b_race, nullptr, 3) == 0, "T5a: init b_race");
    CHECK_Q2(pthread_barrier_init(&bctx.b_done, nullptr, 3) == 0, "T5a: init b_done");
    pthread_t tw, ta;
    CHECK_Q2(pthread_create(&tw, nullptr, t5_barrier_wake_fn, &bctx) == 0, "T5a: spawn wake");
    CHECK_Q2(pthread_create(&ta, nullptr, t5_barrier_auth_fn, &bctx) == 0, "T5a: spawn auth");
    for (int i = 0; i < bctx.rounds; ++i) {
        write_text_q2(fpsys, "0\n");
        dijun_goodix_hal_notify_screen_state(h, false);
        write_text_q2(fpsys, "1\n");
        write_text_q2(xm, "");
        pthread_barrier_wait(&bctx.b_prep);
        pthread_barrier_wait(&bctx.b_race);
        pthread_barrier_wait(&bctx.b_done);
        if (count_substr_q2(read_text_q2(xm), "Fod_Press=0x81") != 0u) {
            bctx.err_0x81.fetch_add(1, std::memory_order_relaxed);
        }
        (void)dijun_goodix_hal_cancel(h);
    }
    pthread_join(tw, nullptr);
    pthread_join(ta, nullptr);
    pthread_barrier_destroy(&bctx.b_prep);
    pthread_barrier_destroy(&bctx.b_race);
    pthread_barrier_destroy(&bctx.b_done);
    CHECK_Q2(bctx.err_auth.load() == 0 && bctx.err_0x81.load() == 0,
             "T5a: barrier race wake(true) vs auth(false) emits ZERO 0x81 across 120 rounds");
    CHECK_Q2(dijun_goodix_test_wake_inversion_count() == 0u,
             "T5a: ZERO now_ms < wake_since_ms timestamp inversions");

    /* T5b: 4-thread high-frequency free-running stress (notify false/true + auth false/true + cancel + ptr) */
    pthread_t sth[4];
    T5StressCtx sctx[4];
    for (int t = 0; t < 4; ++t) {
        sctx[t].h = h;
        sctx[t].fpsys = fpsys;
        sctx[t].tid = t;
        CHECK_Q2(pthread_create(&sth[t], nullptr, t5_stress_worker, &sctx[t]) == 0, "T5b: spawn stress");
    }
    int total_err = 0;
    for (int t = 0; t < 4; ++t) {
        pthread_join(sth[t], nullptr);
        total_err += sctx[t].errors.load();
    }
    CHECK_Q2(total_err == 0, "T5b: 4-thread concurrent stress 0 errors");
    CHECK_Q2(dijun_goodix_test_wake_inversion_count() == 0u,
             "T5b: ZERO now_ms < wake_since_ms inversions under 4-thread stress");

    write_text_q2(fpsys, "0\n");
    dijun_goodix_hal_notify_screen_state(h, true);
    (void)dijun_goodix_hal_cancel(h);
    dijun_goodix_hal_close(h);
    dijun_goodix_hal_set_test_binder_inc_strong(nullptr);
    dijun_goodix_hal_set_test_binder_ndk(nullptr, 0);
    {
        std::lock_guard<std::mutex> lk(mfp.mu);
        if (mfp.ifp) { q2_dec(mfp.ifp); mfp.ifp = nullptr; }
        if (mfp.xmfx) { q2_dec(mfp.xmfx); mfp.xmfx = nullptr; }
        if (mfp.sess) { q2_dec(mfp.sess); mfp.sess = nullptr; }
        if (mfp.cancel) { q2_dec(mfp.cancel); mfp.cancel = nullptr; }
        for (AIBinder_Class *c : mfp.classes) delete c;
        mfp.classes.clear();
    }
    g_q2_mfp = nullptr;
    ::unsetenv("DIJUN_FOD_PRESS_SYSFS_PATH");
    ::unsetenv("DIJUN_XM_TOUCH_PATH");
    std::printf("[PASS] T5: lock-order monotonic LPWG wake race & 4-thread TSan stress verified\n");
}

int main(int argc, char **argv)
{
    std::string fod_bin = (argc >= 2 && argv[1][0]) ? argv[1] : "";
    const char *env_tmp = std::getenv("DIJUN_TEST_TMPDIR");
    std::string root = (env_tmp && env_tmp[0]) ? std::string(env_tmp) : ".";
    root += "/b40_q2_" + std::to_string(static_cast<long>(getpid()));
    mkdir_p_q2(root);

    /* Warm up thread/locale runtime before fd baseline */
    pthread_t wt;
    std::atomic<int> wb{0};
    if (pthread_create(&wt, nullptr, tsan_worker_q2, &wb) == 0) pthread_join(wt, nullptr);

    int fd_before = count_open_fds_q2();
    test_t1_proto_and_defer_matrix();
    test_t2_hal_lpwg_0x81_guard(root);
    if (!fod_bin.empty()) {
        test_t3_live_e2e_lpwg_propagation_and_op_end(fod_bin, root);
    }
    test_t4_tsan_stress();
    test_t5_hal_concurrent_lpwg_lock_order(root);
    int fd_after = count_open_fds_q2();
    CHECK_Q2(fd_before >= 0 && fd_after == fd_before, "global fd_delta == 0");

    std::printf("TEST_B40_Q2_LPWG_0X81_RACE pass=%d fail=%d fd_delta=%d\n",
                g_pass.load(), g_fail.load(), fd_after - fd_before);
    return (g_fail.load() == 0) ? 0 : 1;
}
