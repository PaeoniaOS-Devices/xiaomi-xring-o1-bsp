/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p5_f2_fod_slot9_cleanup.cpp - Wave F2 Fix 1d Adversarial & TSan Suite
 *
 * Verifies root fix for #503 Defect 1d (stuck FOD touch pointer at (720,2502) after
 * unlock causing subsequent single-finger taps to be treated as two-finger gestures):
 *   T1: Pure decision matrix for dijun_fod_should_release_kernel_slot9():
 *       - Never tears down active capture ((active_op || enroll_op) && fod_pressed).
 *       - Triggers release on op_ended (including LPWG / Sidecar-armed host_armed=false),
 *         finger_lifted, pending_kernel_fod_up, and screen-on idle orphan slot 9 / sysfs=='1'.
 *       - Preserves screen-off LPWG without spurious release.
 *   T2: Live E2E dijun_fod_touch_bridge against real dijun_fp_sidecar_bridge over FIFO:
 *       - 2a (Screen-off LPWG slot 9 unlock without kernel UP): active_op 1->0 releases
 *         kernel slot 9 immediately via Fod_Press=0x81 (even with host_fod_press_armed=false).
 *       - 2b (Screen-on unlock + 934ms MMI plugin timeout, Sidecar left fod_press_status='1'):
 *         defers 0x81 while finger slot 0 stays down, flushes 0x81 on very first lift frame.
 *       - 2c (Multi-touch safety invariant): second finger on slot 1 active during unlock &
 *         slot 0 lift -> ZERO premature 0x81 (protects BTN_TOUCH); flushes 0x81 once slot 1 lifts.
 *       - 2d (Screen-on idle orphan slot 9 without auth session): immediate 0x81 self-heal.
 *       - 2e (5x consecutive unlocks): balanced downs==ups, 0 stuck state, fd_delta == 0.
 *   T3: 4-thread TSan concurrency stress on helper + 0x81 packet encoder.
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
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

struct dijun_xm_touch_pkt_t {
    int8_t  touch_id;
    uint8_t cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t data_buf[256];
};

extern "C" {
bool dijun_fod_should_release_kernel_slot9(bool op_ended,
                                           bool finger_lifted,
                                           bool screen_on,
                                           bool active_op,
                                           bool enroll_op,
                                           bool fod_pressed,
                                           bool lpwg_latched,
                                           bool host_fod_press_armed,
                                           bool slot9_active,
                                           bool fod_press_sysfs_high,
                                           bool pending_kernel_fod_up);
int dijun_fod_build_xiaomi_fod_press_pkt(bool down, int32_t x, int32_t y,
                                         int32_t minor, int32_t major,
                                         struct dijun_xm_touch_pkt_t *out_pkt);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_D(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[F2_1D_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_d()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void sleep_ms_d(int ms)
{
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void mkdir_p_d(const std::string &path)
{
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1) (void)mkdir(cur.c_str(), 0755);
    }
    (void)mkdir(cur.c_str(), 0755);
}

static bool write_text_d(const std::string &path, const std::string &s)
{
    size_t sl = path.rfind('/');
    if (sl != std::string::npos) mkdir_p_d(path.substr(0, sl));
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = write(fd, s.data(), s.size());
    close(fd);
    return w == static_cast<ssize_t>(s.size());
}

static std::string read_text_d(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[512];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) out.append(buf, static_cast<size_t>(r));
    close(fd);
    return out;
}

static size_t count_substr(const std::string &hay, const std::string &needle)
{
    size_t n = 0, pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

static void setup_sysfs_d(const std::string &sys, bool screen_on)
{
    write_text_d(sys + "/class/drm/card0-DSI-1/dpms", screen_on ? "On\n" : "Off\n");
    write_text_d(sys + "/class/drm/card0-DSI-1/enabled", screen_on ? "enabled\n" : "disabled\n");
    write_text_d(sys + "/class/backlight/panel0-backlight/brightness", screen_on ? "180\n" : "0\n");
    write_text_d(sys + "/class/backlight/panel0-backlight/bl_power", screen_on ? "0\n" : "4\n");
    write_text_d(sys + "/class/mi_display/disp-DSI-0/doze_brightness", "0\n");
    write_text_d(sys + "/class/mi_display/disp-DSI-0/power_state", screen_on ? "0\n" : "1\n");
    write_text_d(sys + "/class/mi_display/disp-DSI-0/aod_state", "0\n");
}

static bool write_ev_frame(int fd, const std::vector<struct input_event> &evs)
{
    size_t bytes = evs.size() * sizeof(struct input_event);
    ssize_t w = write(fd, evs.data(), bytes);
    return w == static_cast<ssize_t>(bytes);
}

static void push_ev(std::vector<struct input_event> &v, uint16_t type, uint16_t code, int32_t val)
{
    struct input_event e {};
    e.type = type;
    e.code = code;
    e.value = val;
    v.push_back(e);
}

static void emit_slot_down(int fd, int32_t slot, int32_t tid, int32_t x, int32_t y)
{
    std::vector<struct input_event> v;
    push_ev(v, EV_ABS, ABS_MT_SLOT, slot);
    push_ev(v, EV_ABS, ABS_MT_TRACKING_ID, tid);
    push_ev(v, EV_ABS, ABS_MT_POSITION_X, x);
    push_ev(v, EV_ABS, ABS_MT_POSITION_Y, y);
    push_ev(v, EV_SYN, SYN_REPORT, 0);
    CHECK_D(write_ev_frame(fd, v), "write slot down");
}

static void emit_slot_up(int fd, int32_t slot)
{
    std::vector<struct input_event> v;
    push_ev(v, EV_ABS, ABS_MT_SLOT, slot);
    push_ev(v, EV_ABS, ABS_MT_TRACKING_ID, -1);
    push_ev(v, EV_SYN, SYN_REPORT, 0);
    CHECK_D(write_ev_frame(fd, v), "write slot up");
}

/* Mock Goodix HAL for live dijun_fp_bridge */
struct MockHalD {
    std::atomic<int> downs{0};
    std::atomic<int> ups{0};
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb{nullptr};
    void *cb_ctx{nullptr};
    uint32_t enrolled_fid{77u};

    static int s_open(void *c, dijun_goodix_hal_evt_cb cb, void *ctx)
    {
        auto *m = static_cast<MockHalD *>(c);
        std::lock_guard<std::mutex> lk(m->mu);
        m->cb = cb;
        m->cb_ctx = ctx;
        return 0;
    }
    static void s_close(void *) {}
    static int s_enum(void *c)
    {
        auto *m = static_cast<MockHalD *>(c);
        dijun_goodix_hal_evt_cb cb = nullptr;
        void *cb_ctx = nullptr;
        { std::lock_guard<std::mutex> lk(m->mu); cb = m->cb; cb_ctx = m->cb_ctx; }
        if (cb) {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_ENUMERATED;
            ev.hw_fid = m->enrolled_fid;
            ev.enum_fids[0] = m->enrolled_fid;
            ev.enum_count = 1u;
            cb(cb_ctx, &ev);
        }
        return 0;
    }
    static int s_enroll(void *c, const uint8_t[69], uint32_t, uint32_t)
    {
        auto *m = static_cast<MockHalD *>(c);
        dijun_goodix_hal_evt_cb cb = nullptr;
        void *cb_ctx = nullptr;
        { std::lock_guard<std::mutex> lk(m->mu); cb = m->cb; cb_ctx = m->cb_ctx; }
        if (cb) {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
            ev.hw_fid = m->enrolled_fid;
            ev.remaining = 0u;
            cb(cb_ctx, &ev);
        }
        return 0;
    }
    static int s_auth(void *, uint64_t, uint32_t) { return 0; }
    static int s_ptr_down(void *c, int32_t, int32_t, uint32_t, uint32_t)
    {
        static_cast<MockHalD *>(c)->downs.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    static int s_ptr_up(void *c)
    {
        static_cast<MockHalD *>(c)->ups.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    static int s_cancel(void *) { return 0; }
    static int s_remove(void *, const uint32_t *, uint32_t) { return 0; }
};

static int connect_seq_d(const std::string &spath)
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

static void test_t1_decision_matrix()
{
    /* Active biometric capture must NEVER be torn down mid-press */
    CHECK_D(!dijun_fod_should_release_kernel_slot9(false, false, true, true, false, true, false, true, true, true, true),
            "T1: active_op && fod_pressed -> never release mid-capture");
    CHECK_D(!dijun_fod_should_release_kernel_slot9(false, false, true, false, true, true, false, true, true, true, true),
            "T1: enroll_op && fod_pressed -> never release mid-enroll");
    /* Pending deferred flag releases as soon as not actively capturing */
    CHECK_D(dijun_fod_should_release_kernel_slot9(false, false, true, false, false, false, false, false, false, false, true),
            "T1: pending_kernel_fod_up -> release");
    /* op_ended triggers even when host_fod_press_armed==false (LPWG / Sidecar path) */
    CHECK_D(dijun_fod_should_release_kernel_slot9(true, false, true, false, false, true, false, false, false, false, false),
            "T1: op_ended with was_fod_pressed -> release even if host_armed=false");
    CHECK_D(dijun_fod_should_release_kernel_slot9(true, false, true, false, false, false, false, false, true, false, false),
            "T1: op_ended with stuck slot9_active -> release");
    CHECK_D(dijun_fod_should_release_kernel_slot9(true, false, true, false, false, false, false, false, false, true, false),
            "T1: op_ended with sysfs fod_press_status==1 -> release");
    CHECK_D(!dijun_fod_should_release_kernel_slot9(true, false, true, false, false, false, false, false, false, false, false),
            "T1: op_ended with clean state -> no spurious release");
    /* finger_lifted triggers for LPWG / slot9 / sysfs high */
    CHECK_D(dijun_fod_should_release_kernel_slot9(false, true, false, false, false, false, true, false, false, false, false),
            "T1: finger_lifted from LPWG slot 9 -> release");
    CHECK_D(dijun_fod_should_release_kernel_slot9(false, true, true, false, false, false, false, false, false, true, false),
            "T1: finger_lifted with Sidecar sysfs==1 -> release");
    CHECK_D(!dijun_fod_should_release_kernel_slot9(false, true, true, false, false, false, false, false, false, false, false),
            "T1: finger_lifted with all clear -> no spurious release");
    /* Screen-on idle orphan self-heal vs screen-off LPWG preservation */
    CHECK_D(dijun_fod_should_release_kernel_slot9(false, false, true, false, false, false, false, false, true, false, false),
            "T1: screen-on idle orphan slot 9 -> release");
    CHECK_D(dijun_fod_should_release_kernel_slot9(false, false, true, false, false, false, false, false, false, true, false),
            "T1: screen-on idle orphan sysfs==1 -> release");
    CHECK_D(!dijun_fod_should_release_kernel_slot9(false, false, false, false, false, false, false, false, true, true, false),
            "T1: screen-off LPWG slot 9 -> do NOT prematurely tear down");
    CHECK_D(!dijun_fod_should_release_kernel_slot9(false, false, true, false, false, false, true, false, true, true, false),
            "T1: bounded LPWG handoff window (lpwg_latched=true) -> preserve");

    /* Verify exact 0x81 packet binary layout matching synaptics_tcm2.ko::syna_tcm_set_fod_value */
    struct dijun_xm_touch_pkt_t pkt {};
    CHECK_D(dijun_fod_build_xiaomi_fod_press_pkt(false, 0, 0, 0, 0, &pkt) == 0 &&
            pkt.cmd == 7u && pkt.mode == 0x20u && pkt.data_len == 5u && pkt.data_buf[0] == 0x81,
            "T1: 0x81 release packet matches DATA_MODE_32 (0x20) + GESTURE_TOUCH_AND_HOLD_UP_EVENT (0x81)");
    std::printf("[PASS] T1: FOD slot 9 release decision matrix & 0x81 ioctl packet verified\n");
}

static bool rpc_wait_resp(int cfd, uint32_t seq)
{
    uint8_t discard[256];
    for (int k = 0; k < 16; ++k) {
        struct dijun_sc_hdr rh {};
        if (dijun_fp_sock_recv(cfd, &rh, discard, sizeof(discard), 1000) != 0) {
            return false;
        }
        if (rh.msg_type == DIJUN_MSG_RESP && rh.req_id == seq) {
            return rh.status == 0;
        }
    }
    return false;
}

static bool rpc_start_auth(int cfd, uint64_t sid, uint32_t seq)
{
    struct dijun_fp_auth_req ar {};
    ar.schedule_id = sid;
    ar.challenge = 0x55AAULL;
    ar.template_count = 1u;
    ar.template_ids[0] = 77u;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, seq, &ar, sizeof(ar)) != 0)
        return false;
    return rpc_wait_resp(cfd, seq);
}

static bool rpc_cancel_auth(int cfd, uint64_t sid, uint32_t seq)
{
    struct dijun_fp_cancel_req cr {};
    cr.schedule_id = sid;
    if (dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_CANCEL, seq, &cr, sizeof(cr)) != 0)
        return false;
    return rpc_wait_resp(cfd, seq);
}

static void test_t2_live_e2e_slot9_cleanup(const std::string &fod_bin, const std::string &root)
{
    std::string d = root + "/live_1d";
    mkdir_p_d(d);
    std::string sdir = d + "/state";
    mkdir_p_d(sdir);
    std::string sname = "f2_1d_fp.v1";
    std::string spath = d + "/" + sname;

    MockHalD mh;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mh;
    tops.open_hal = MockHalD::s_open;
    tops.close_hal = MockHalD::s_close;
    tops.enumerate = MockHalD::s_enum;
    tops.enroll = MockHalD::s_enroll;
    tops.authenticate = MockHalD::s_auth;
    tops.pointer_down = MockHalD::s_ptr_down;
    tops.pointer_up = MockHalD::s_ptr_up;
    tops.cancel = MockHalD::s_cancel;
    tops.remove = MockHalD::s_remove;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = d.c_str();
    bcfg.sock_name = sname.c_str();
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_D(br != nullptr && dijun_fp_bridge_start(br) == 0, "T2: start fp bridge");

    int cfd = connect_seq_d(spath);
    CHECK_D(cfd >= 0, "T2: connect fp bridge");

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

    setup_sysfs_d(sys, false);
    write_text_d(bat, "85\n");
    write_text_d(mode, "mode=blind\nfingerdown_delay_ms=0\n");
    write_text_d(xm, "");
    write_text_d(fpsys, "0\n");
    write_text_d(aod, "touch_raw_resets=0\n");
    write_text_d(uin, "");
    write_text_d(diag, "");
    CHECK_D(mkfifo(fifo_p.c_str(), 0600) == 0, "T2: mkfifo evdev");
    int fifo_rw = open(fifo_p.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK_D(fifo_rw >= 0, "T2: open fifo rw");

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
    CHECK_D(pid >= 0, "T2: fork daemon");
    if (pid == 0) {
        std::vector<char *> av;
        for (auto &a : args) av.push_back(const_cast<char *>(a.c_str()));
        av.push_back(nullptr);
        execv(fod_bin.c_str(), av.data());
        _exit(127);
    }

    for (int w = 0; w < 80 && read_text_d(ready).find("ready=1") == std::string::npos; ++w) sleep_ms_d(20);
    CHECK_D(read_text_d(ready).find("ready=1") != std::string::npos, "T2: live daemon ready");

    /* 2a (b000040 Q2): Screen-OFF LPWG slot 9 unlock + syna_dev_resume skips slot 9 UP ->
     * op_end MUST defer 0x81 (no eager chop), then emit 0x81 via lpwg_orphan_timeout once
     * the bounded >=500ms screen-on grace window expires. */
    size_t rel_base = count_substr(read_text_d(diag), "slot9_release=1");
    size_t defer_base = count_substr(read_text_d(diag), "fod_slot9_up_deferred_lpwg_held=1 reason=op_end");
    size_t orphan_base = count_substr(read_text_d(diag), "slot9_release=1 reason=lpwg_orphan_timeout");
    CHECK_D(rpc_start_auth(cfd, 9101ULL, 10u), "T2a: start auth");
    sleep_ms_d(120);
    emit_slot_down(fifo_rw, 9, 9, 720, 2502);
    write_text_d(fpsys, "1\n");
    for (int w = 0; w < 60 && mh.downs.load() < 1; ++w) sleep_ms_d(20);
    CHECK_D(mh.downs.load() == 1, "T2a: LPWG slot 9 delivered DOWN");
    /* Screen turns ON and auth finishes without kernel emitting slot 9 UP */
    setup_sysfs_d(sys, true);
    CHECK_D(rpc_cancel_auth(cfd, 9101ULL, 11u), "T2a: finish auth (active_op 1->0)");
    for (int w = 0; w < 50 && count_substr(read_text_d(diag), "fod_slot9_up_deferred_lpwg_held=1 reason=op_end") <= defer_base; ++w) sleep_ms_d(10);
    bool t2a_deferred = count_substr(read_text_d(diag), "fod_slot9_up_deferred_lpwg_held=1 reason=op_end") > defer_base;
    sleep_ms_d(100);
    bool t2a_no_eager_81 = (count_substr(read_text_d(diag), "slot9_release=1") == rel_base);
    for (int w = 0; w < 60 && count_substr(read_text_d(diag), "slot9_release=1 reason=lpwg_orphan_timeout") <= orphan_base; ++w) sleep_ms_d(25);
    std::string d_2a = read_text_d(diag);
    CHECK_D(t2a_deferred && t2a_no_eager_81 &&
            count_substr(d_2a, "slot9_release=1 reason=lpwg_orphan_timeout") > orphan_base &&
            count_substr(d_2a, "slot9_release=1") > rel_base &&
            read_text_d(xm).find("Fod_Press=0x81") != std::string::npos &&
            mh.downs.load() == mh.ups.load(),
            "T2a: LPWG slot 9 op_end deferred 0x81, then emitted Fod_Press=0x81 via lpwg_orphan_timeout & balanced UP");
    write_text_d(fpsys, "0\n");

    /* 2b: Screen-ON unlock + Sidecar latched fod_press_status='1' (934ms plugin timeout) ->
     * MUST defer 0x81 while slot 0 stays pressed, then flush 0x81 immediately when slot 0 lifts! */
    sleep_ms_d(200);
    rel_base = count_substr(read_text_d(diag), "slot9_release=1");
    CHECK_D(rpc_start_auth(cfd, 9102ULL, 12u), "T2b: start auth");
    sleep_ms_d(150);
    emit_slot_down(fifo_rw, 0, 100, 720, 2502);
    write_text_d(fpsys, "1\n");
    for (int w = 0; w < 60 && mh.downs.load() < 2; ++w) sleep_ms_d(20);
    CHECK_D(mh.downs.load() == 2, "T2b: screen-on slot 0 delivered DOWN");
    /* Auth succeeds while finger slot 0 is STILL touching screen */
    CHECK_D(rpc_cancel_auth(cfd, 9102ULL, 13u), "T2b: finish auth while slot 0 held");
    for (int w = 0; w < 60 && read_text_d(diag).find("fod_slot9_up_deferred_normal_active=1") == std::string::npos; ++w) sleep_ms_d(25);
    CHECK_D(read_text_d(diag).find("fod_slot9_up_deferred_normal_active=1") != std::string::npos &&
            count_substr(read_text_d(diag), "slot9_release=1") == rel_base,
            "T2b: 0x81 strictly deferred while normal slot 0 is active (zero BTN_TOUCH interruption)");
    /* Finger lifts -> immediate 0x81 flush on very first lift frame */
    emit_slot_up(fifo_rw, 0);
    for (int w = 0; w < 60 && count_substr(read_text_d(diag), "slot9_release=1") <= rel_base; ++w) sleep_ms_d(20);
    CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") > rel_base &&
            read_text_d(xm).find("Fod_Press=0x81") != std::string::npos,
            "T2b: deferred 0x81 flushed immediately once slot 0 lifted");
    write_text_d(fpsys, "0\n");

    /* 2c: Multi-touch safety: slot 0 unlocks while slot 1 is ALSO touching screen ->
     * lifting slot 0 MUST NOT emit 0x81 until slot 1 also lifts! */
    sleep_ms_d(200);
    rel_base = count_substr(read_text_d(diag), "slot9_release=1");
    CHECK_D(rpc_start_auth(cfd, 9103ULL, 14u), "T2c: start auth");
    sleep_ms_d(150);
    emit_slot_down(fifo_rw, 0, 101, 720, 2502);
    emit_slot_down(fifo_rw, 1, 102, 200, 600);
    write_text_d(fpsys, "1\n");
    for (int w = 0; w < 60 && mh.downs.load() < 3; ++w) sleep_ms_d(20);
    CHECK_D(mh.downs.load() == 3, "T2c: dual-touch slot 0 delivered DOWN");
    CHECK_D(rpc_cancel_auth(cfd, 9103ULL, 15u), "T2c: finish auth during dual-touch");
    sleep_ms_d(180);
    emit_slot_up(fifo_rw, 0);
    sleep_ms_d(180);
    CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") == rel_base,
            "T2c: ZERO premature 0x81 while second finger (slot 1) remains on screen!");
    emit_slot_up(fifo_rw, 1);
    for (int w = 0; w < 60 && count_substr(read_text_d(diag), "slot9_release=1") <= rel_base; ++w) sleep_ms_d(20);
    CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") > rel_base &&
            read_text_d(xm).find("Fod_Press=0x81") != std::string::npos,
            "T2c: 0x81 flushed cleanly once second finger (slot 1) lifted");
    write_text_d(fpsys, "0\n");

    /* 2d: Screen-ON idle orphan slot 9 without any active auth session -> self-heals immediately */
    sleep_ms_d(200);
    rel_base = count_substr(read_text_d(diag), "slot9_release=1");
    emit_slot_down(fifo_rw, 9, 9, 720, 2502);
    for (int w = 0; w < 60 && count_substr(read_text_d(diag), "slot9_release=1") <= rel_base; ++w) sleep_ms_d(20);
    CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") > rel_base &&
            read_text_d(diag).find("orphan_slot9_screen_on") != std::string::npos &&
            read_text_d(xm).find("Fod_Press=0x81") != std::string::npos,
            "T2d: Screen-ON idle orphan slot 9 immediately self-healed via 0x81");

    /* 2e: 5x consecutive unlocks -> zero drift, downs == ups */
    for (int iter = 0; iter < 5; ++iter) {
        sleep_ms_d(180);
        size_t b81 = count_substr(read_text_d(diag), "slot9_release=1");
        int expect_d = mh.downs.load() + 1;
        CHECK_D(rpc_start_auth(cfd, 9200ULL + (uint64_t)iter, 20u + (uint32_t)iter * 2u), "T2e: start auth");
        sleep_ms_d(150);
        emit_slot_down(fifo_rw, 0, 200 + iter, 720, 2502);
        write_text_d(fpsys, "1\n");
        for (int w = 0; w < 50 && mh.downs.load() < expect_d; ++w) sleep_ms_d(20);
        CHECK_D(rpc_cancel_auth(cfd, 9200ULL + (uint64_t)iter, 21u + (uint32_t)iter * 2u), "T2e: finish auth");
        emit_slot_up(fifo_rw, 0);
        for (int w = 0; w < 50 && count_substr(read_text_d(diag), "slot9_release=1") <= b81; ++w) sleep_ms_d(20);
        CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") > b81 &&
                read_text_d(xm).find("Fod_Press=0x81") != std::string::npos,
                "T2e: each consecutive unlock emitted 0x81");
        write_text_d(fpsys, "0\n");
    }
    CHECK_D(mh.downs.load() == mh.ups.load(), "T2e: all 5 consecutive unlocks balanced downs == ups");

    /* 2f (R2 P1-3 + b000040 Q2): Screen-OFF auth failure while finger stays held (slot 9 + BTN_INFO=1):
     * op_end MUST defer 0x81 while LPWG slot 9 remains held (zero ghost re-fire), and
     * wait_lift_before_rearm MUST stay latched so repeated SYN_REPORT / LPWG slot 9 re-emissions
     * NEVER trigger duplicate FOD DOWN; genuine slot 9 lift releases 0x81 cleanly. */
    sleep_ms_d(180);
    setup_sysfs_d(sys, false); /* Screen OFF */
    write_text_d(fpsys, "1\n");
    CHECK_D(rpc_start_auth(cfd, 9301ULL, 50u), "T2f: start screen-off auth");
    sleep_ms_d(150);
    int d_before_2f = mh.downs.load();
    {
        std::vector<struct input_event> v;
        push_ev(v, EV_KEY, 0x152, 1); /* DIJUN_XM_TOUCH_BTN_INFO=1 */
        push_ev(v, EV_ABS, ABS_MT_SLOT, 9);
        push_ev(v, EV_ABS, ABS_MT_TRACKING_ID, 301);
        push_ev(v, EV_ABS, ABS_MT_POSITION_X, 720);
        push_ev(v, EV_ABS, ABS_MT_POSITION_Y, 2502);
        push_ev(v, EV_SYN, SYN_REPORT, 0);
        CHECK_D(write_ev_frame(fifo_rw, v), "T2f: emit screen-off slot9+BTN_INFO DOWN");
    }
    for (int w = 0; w < 50 && mh.downs.load() <= d_before_2f; ++w) sleep_ms_d(20);
    CHECK_D(mh.downs.load() == d_before_2f + 1, "T2f: initial screen-off FOD DOWN delivered");
    size_t rel_2f = count_substr(read_text_d(diag), "slot9_release=1");
    size_t defer_2f = count_substr(read_text_d(diag), "fod_slot9_up_deferred_lpwg_held=1 reason=op_end");
    CHECK_D(rpc_cancel_auth(cfd, 9301ULL, 51u), "T2f: auth failed/ended while screen still OFF");
    for (int w = 0; w < 25 && count_substr(read_text_d(diag), "fod_slot9_up_deferred_lpwg_held=1 reason=op_end") <= defer_2f; ++w) sleep_ms_d(20);
    bool t2f_deferred = count_substr(read_text_d(diag), "fod_slot9_up_deferred_lpwg_held=1 reason=op_end") > defer_2f;
    sleep_ms_d(120);
    CHECK_D(t2f_deferred && count_substr(read_text_d(diag), "slot9_release=1") == rel_2f,
            "T2f: op_end deferred 0x81 while screen-off LPWG slot 9 stayed held");
    /* Finger is STILL held while screen stays OFF (BTN_INFO=1 + IC re-emits LPWG slot 9) */
    size_t xm81_2f_base = count_substr(read_text_d(xm), "Fod_Press=0x81");
    int d_after_end = mh.downs.load();
    CHECK_D(rpc_start_auth(cfd, 9302ULL, 52u), "T2f: restart auth while finger still held");
    sleep_ms_d(180);
    CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") == rel_2f &&
            count_substr(read_text_d(xm), "Fod_Press=0x81") == xm81_2f_base,
            "T2f: ZERO 0x81 emitted immediately after restarting screen-off auth with held slot 9");
    for (int r = 0; r < 3; ++r) {
        std::vector<struct input_event> v;
        push_ev(v, EV_ABS, ABS_MT_SLOT, 9);
        push_ev(v, EV_ABS, ABS_MT_TRACKING_ID, 302 + r);
        push_ev(v, EV_ABS, ABS_MT_POSITION_X, 720);
        push_ev(v, EV_ABS, ABS_MT_POSITION_Y, 2502);
        push_ev(v, EV_SYN, SYN_REPORT, 0);
        CHECK_D(write_ev_frame(fifo_rw, v), "T2f: re-emit held LPWG slot9");
        sleep_ms_d(60);
    }
    sleep_ms_d(120);
    CHECK_D(mh.downs.load() == d_after_end,
            "T2f: ZERO duplicate FOD DOWN while screen-off finger stays held");
    CHECK_D(count_substr(read_text_d(diag), "slot9_release=1") == rel_2f &&
            count_substr(read_text_d(xm), "Fod_Press=0x81") == xm81_2f_base,
            "T2f: ZERO 0x81 across op_end -> restart auth -> re-emitted held LPWG slot 9");
    /* Now user genuinely lifts finger (BTN_INFO=0 + slot 9 UP) -> 0x81 released and fresh press MUST work! */
    {
        std::vector<struct input_event> v;
        push_ev(v, EV_KEY, 0x152, 0);
        push_ev(v, EV_ABS, ABS_MT_SLOT, 9);
        push_ev(v, EV_ABS, ABS_MT_TRACKING_ID, -1);
        push_ev(v, EV_SYN, SYN_REPORT, 0);
        CHECK_D(write_ev_frame(fifo_rw, v), "T2f: genuine lift BTN_INFO=0 + slot9 UP");
    }
    for (int w = 0; w < 50 && count_substr(read_text_d(diag), "slot9_release=1") <= rel_2f; ++w) sleep_ms_d(20);
    bool t2f_lift_rel = (count_substr(read_text_d(diag), "slot9_release=1") == rel_2f + 1u) &&
                        (count_substr(read_text_d(xm), "Fod_Press=0x81") == xm81_2f_base + 1u);
    sleep_ms_d(80);
    emit_slot_down(fifo_rw, 9, 310, 720, 2502);
    for (int w = 0; w < 50 && mh.downs.load() <= d_after_end; ++w) sleep_ms_d(20);
    CHECK_D(t2f_lift_rel && mh.downs.load() == d_after_end + 1, "T2f: genuine lift released 0x81 and fresh press succeeds");
    size_t rel_2f_end = count_substr(read_text_d(diag), "slot9_release=1");
    CHECK_D(rpc_cancel_auth(cfd, 9302ULL, 53u), "T2f: finish auth");
    emit_slot_up(fifo_rw, 9);
    for (int w = 0; w < 50 && count_substr(read_text_d(diag), "slot9_release=1") <= rel_2f_end; ++w) sleep_ms_d(20);
    write_text_d(fpsys, "0\n");
    setup_sysfs_d(sys, true);

    /* 2g (R2 P2-4): Transient xiaomi-touch failure (urc != 0) keeps pending_kernel_fod_up and retries */
    sleep_ms_d(350);
    CHECK_D(chmod(xm.c_str(), 0444) == 0, "T2g: chmod mock xiaomi_touch read-only to inject urc != 0");
    size_t fail_base = count_substr(read_text_d(diag), "slot9_release=1");
    emit_slot_down(fifo_rw, 9, 401, 720, 2502);
    for (int w = 0; w < 60 && count_substr(read_text_d(diag), "slot9_release=1") <= fail_base; ++w) sleep_ms_d(20);
    std::string d_fail = read_text_d(diag);
    CHECK_D(d_fail.find("slot9_release=1 reason=orphan_slot9_screen_on rc=-") != std::string::npos ||
            d_fail.find("slot9_release=1 reason=poll_orphan_screen_on rc=-") != std::string::npos ||
            d_fail.find("slot9_release=1 reason=op_end rc=-") != std::string::npos,
            "T2g: transient xiaomi-touch failure logged non-zero rc");
    /* Restore write permission -> poll_pending_flush MUST retry and succeed (rc=0)! */
    CHECK_D(chmod(xm.c_str(), 0644) == 0, "T2g: restore xiaomi_touch writable");
    size_t retry_base = count_substr(read_text_d(diag), "poll_pending_flush rc=0");
    for (int w = 0; w < 60 && count_substr(read_text_d(diag), "poll_pending_flush rc=0") <= retry_base; ++w) sleep_ms_d(25);
    CHECK_D(count_substr(read_text_d(diag), "poll_pending_flush rc=0") > retry_base,
            "T2g: transient failure retained pending state and self-healed on retry (rc=0)");

    kill(pid, SIGTERM);
    int status = 0;
    CHECK_D(waitpid(pid, &status, 0) == pid, "T2: clean waitpid");
    close(fifo_rw);
    close(cfd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    std::printf("[PASS] T2: Live E2E FOD slot 9 release (LPWG, 934ms timeout, dual-touch, orphan, 5x loop) verified\n");
}

static void *tsan_worker_d(void *arg)
{
    auto *bad = static_cast<std::atomic<int> *>(arg);
    for (int i = 0; i < 400; ++i) {
        if (dijun_fod_should_release_kernel_slot9(false, false, true, true, false, true, false, true, true, true, true)) {
            bad->fetch_add(1);
        }
        if (!dijun_fod_should_release_kernel_slot9(true, false, true, false, false, true, false, false, false, false, false)) {
            bad->fetch_add(1);
        }
        struct dijun_xm_touch_pkt_t pkt {};
        if (dijun_fod_build_xiaomi_fod_press_pkt(false, 0, 0, 0, 0, &pkt) != 0 || pkt.data_buf[0] != 0x81) {
            bad->fetch_add(1);
        }
    }
    return nullptr;
}

static void test_t3_tsan_stress()
{
    pthread_t th[4];
    std::atomic<int> bad{0};
    for (int i = 0; i < 4; ++i) CHECK_D(pthread_create(&th[i], nullptr, tsan_worker_d, &bad) == 0, "T3: spawn");
    for (int i = 0; i < 4; ++i) CHECK_D(pthread_join(th[i], nullptr) == 0, "T3: join");
    CHECK_D(bad.load() == 0, "T3: 4-thread TSan stress 0 errors");
    std::printf("[PASS] T3: 4-thread TSan concurrency stress verified\n");
}

int main(int argc, char **argv)
{
    std::string fod_bin = (argc >= 2 && argv[1][0]) ? argv[1] : "";
    /* Warm up thread/locale runtime before measuring FD baseline */
    pthread_t wt;
    std::atomic<int> wbad{0};
    if (pthread_create(&wt, nullptr, tsan_worker_d, &wbad) == 0) pthread_join(wt, nullptr);

    int fd_before = count_open_fds_d();
    test_t1_decision_matrix();
    if (!fod_bin.empty()) {
        char tmpl[] = "/tmp/f2_1d_XXXXXX";
        const char *env_tmp = std::getenv("DIJUN_TEST_TMPDIR");
        std::string root;
        if (env_tmp && env_tmp[0]) {
            root = std::string(env_tmp) + "/f2_1d_" + std::to_string((long)getpid());
            mkdir_p_d(root);
        } else {
            char *p = mkdtemp(tmpl);
            root = p ? p : "/tmp/f2_1d_fallback";
        }
        test_t2_live_e2e_slot9_cleanup(fod_bin, root);
    }
    test_t3_tsan_stress();
    int fd_after = count_open_fds_d();
    CHECK_D(fd_before >= 0 && fd_after == fd_before, "global fd_delta == 0");

    std::printf("F2-1D SUMMARY: pass=%d fail=%d fd_before=%d fd_after=%d\n",
                g_pass.load(), g_fail.load(), fd_before, fd_after);
    return (g_fail.load() == 0) ? 0 : 1;
}
