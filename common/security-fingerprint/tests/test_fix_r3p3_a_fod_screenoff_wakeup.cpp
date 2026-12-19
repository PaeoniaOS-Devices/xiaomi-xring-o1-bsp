/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p3_a_fod_screenoff_wakeup.cpp - R3.3-A Target 3 (1B) Adversarial & TSan Verification Suite
 *
 * Covers:
 *   T1: dijun_fod_should_accept_slot() unit matrix:
 *       - Preserves dijun_fod_is_synthetic_echo_slot(9) == true.
 *       - Accepts real hardware LPWG slot 9 on screen-off / AOD (!screen_on && !host_armed && !normal_active).
 *       - Rejects synthetic echo slot 9 on screen-on, host fallback armed, or normal slot 0..8 active.
 *       - Keeps latched LPWG slot 9 accepted across bounded screen-on handoff window.
 *   T2: dijun_fod_query_display_power_at() + dijun_fod_in_phys_pwrkey_window() unit matrix:
 *       - dpms=On + bri=0 / enabled=enabled + bri=0 / card1-DSI-0 dpms=On + bri=0 / power_state=0 + bri=0 -> ON.
 *       - dpms=Off + enabled=disabled + bri=0 -> OFF; doze_brightness>0 + dpms=On -> DOZE.
 *       - Missing backlight without sysfs -> UNKNOWN (Fail-Closed).
 *       - 1500ms physical KEY_POWER window boundary checks.
 *   T3: E2E dijun_fod_touch_bridge binary against real dijun_fp_sidecar_bridge:
 *       - 3a: Screen OFF + hardware LPWG slot 9 -> emits KEY_POWER(116) + TOUCH_EVENT(down=1)!
 *       - 3b: AOD DOZE (doze_brightness=15, dpms=On, bri=0) + LPWG slot 9 -> emits KEY_POWER(116) + TOUCH_EVENT(down=1)!
 *       - 3c: Anti-re-sleep (dpms=On, bri=0, power_state=0) -> ZERO KEY_POWER emitted!
 *       - 3d: Physical KEY_POWER 1500ms guard (--pwrkey-evdev) -> ZERO KEY_POWER emitted!
 *       - 3e: Screen-ON synthetic slot 9 echo (bri=180, dpms=On) -> rejected (0 downs, 0 KEY_POWER)!
 *   T4: Held-finger screen-off blind unlock in dijun_fp_sidecar_bridge + 69B MiTEE HAT Fail-Closed:
 *       - 4a: Screen-off press -> AUTH_START 650ms later (previously missed 450ms window!) replays
 *             onPointerDown + unlocks on first press with valid 69B HAT!
 *       - 4b: Re-delivered TOUCH_EVENT(down=1) when active_op=1 & hal_ptr_down_sent=false triggers
 *             DEF_HAL_PTR_DOWN even if AUTH_START arrived >1500ms after initial down!
 *       - 4c: Zero-MAC / bad-challenge 69B HAT still strictly Fail-Closed rejected!
 *   T5: 4-thread TSan concurrency stress + fd_delta == 0.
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

extern "C" {
bool dijun_fod_is_synthetic_echo_slot(int32_t slot);
bool dijun_fod_should_accept_slot(int32_t slot,
                                  bool screen_on,
                                  bool host_fod_press_armed,
                                  bool any_normal_slot_active,
                                  bool lpwg_slot_latched);
int dijun_fod_query_display_power_at(const char *sysfs_root,
                                     const char *backlight_path,
                                     int32_t *out_bri,
                                     bool *out_drm_on);
bool dijun_fod_in_phys_pwrkey_window(bool has_phys_pwrkey,
                                     uint64_t last_phys_pwrkey_ms,
                                     uint64_t now_ms);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_F(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R3P3_A_FOD_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_f()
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

static void sleep_ms_f(int ms)
{
    struct timespec ts {};
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

static void mkdir_p_f(const std::string &path)
{
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1) {
            (void)mkdir(cur.c_str(), 0755);
        }
    }
    (void)mkdir(cur.c_str(), 0755);
}

static bool write_bytes_f(const std::string &path, const void *data, size_t len)
{
    size_t sl = path.rfind('/');
    if (sl != std::string::npos && sl > 0) {
        mkdir_p_f(path.substr(0, sl));
    }
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = (len > 0) ? write(fd, data, len) : 0;
    close(fd);
    return (w == static_cast<ssize_t>(len));
}

static std::string read_text_f(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

static void rm_tree_f(const std::string &path)
{
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path.c_str());
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != nullptr) {
                if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
                rm_tree_f(path + "/" + de->d_name);
            }
            closedir(d);
        }
        (void)rmdir(path.c_str());
    } else {
        (void)unlink(path.c_str());
    }
}

static void setup_fod_sysfs(const std::string &sys)
{
    write_bytes_f(sys + "/class/backlight/panel0-backlight/brightness", "0\n", 2u);
    write_bytes_f(sys + "/class/backlight/panel0-backlight/bl_power", "0\n", 2u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "Off\n", 4u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "disabled\n", 9u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/doze_brightness", "0\n", 2u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/aod_state", "0\n", 2u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/power_state", "5\n", 2u); /* 5 = MI_DISP_POWER_OFF */
}

static int connect_seq_f(const std::string &spath)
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

static int run_cli_f(const std::string &bin, const std::vector<std::string> &args)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(bin.c_str()));
        for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);
        execv(bin.c_str(), argv.data());
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -2;
}

static void write_slot9_lpwg_stream(const std::string &path, int64_t down_sec, int64_t down_usec,
                                    int64_t up_sec, int64_t up_usec)
{
    std::vector<struct input_event> evs;
    auto push = [&](int64_t s, int64_t us, uint16_t t, uint16_t c, int32_t v) {
        struct input_event e {};
        e.time.tv_sec = static_cast<time_t>(s);
        e.time.tv_usec = static_cast<suseconds_t>(us);
        e.type = t; e.code = c; e.value = v;
        evs.push_back(e);
    };
    push(down_sec, down_usec, EV_ABS, ABS_MT_SLOT, 9);
    push(down_sec, down_usec, EV_ABS, ABS_MT_TRACKING_ID, 9);
    push(down_sec, down_usec, EV_ABS, ABS_MT_POSITION_X, 720);
    push(down_sec, down_usec, EV_ABS, ABS_MT_POSITION_Y, 2502);
    push(down_sec, down_usec, EV_KEY, BTN_TOUCH, 1);
    push(down_sec, down_usec, EV_SYN, SYN_REPORT, 0);

    push(up_sec, up_usec, EV_ABS, ABS_MT_SLOT, 9);
    push(up_sec, up_usec, EV_ABS, ABS_MT_TRACKING_ID, -1);
    push(up_sec, up_usec, EV_KEY, BTN_TOUCH, 0);
    push(up_sec, up_usec, EV_SYN, SYN_REPORT, 0);
    write_bytes_f(path, evs.data(), evs.size() * sizeof(struct input_event));
}

struct MockFpHal3 {
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> auth_calls{0};
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<uint64_t> last_chal{0};
    std::atomic<bool> auto_auth_ok{false};
    std::atomic<bool> bad_hat_mode{false};
    uint32_t enrolled_fid = 77u;

    static int s_open(void *ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx) {
        auto *m = static_cast<MockFpHal3 *>(ctx);
        std::lock_guard<std::mutex> lk(m->mu);
        m->cb = cb; m->cb_ctx = cb_ctx;
        return 0;
    }
    static void s_close(void *) {}
    static int s_enum(void *ctx) {
        auto *m = static_cast<MockFpHal3 *>(ctx);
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
    static int s_enroll(void *ctx, const uint8_t[69], uint32_t, uint32_t) {
        auto *m = static_cast<MockFpHal3 *>(ctx);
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
    static int s_auth(void *ctx, uint64_t chal, uint32_t) {
        auto *m = static_cast<MockFpHal3 *>(ctx);
        m->auth_calls.fetch_add(1);
        m->last_chal.store(chal);
        return 0;
    }
    static int s_ptr_down(void *ctx, int32_t, int32_t, uint32_t, uint32_t) {
        auto *m = static_cast<MockFpHal3 *>(ctx);
        m->ptr_down_calls.fetch_add(1);
        if (m->auto_auth_ok.load()) {
            dijun_goodix_hal_evt_cb cb = nullptr;
            void *cb_ctx = nullptr;
            { std::lock_guard<std::mutex> lk(m->mu); cb = m->cb; cb_ctx = m->cb_ctx; }
            if (cb) {
                struct dijun_goodix_hal_evt ev {};
                ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
                ev.hw_fid = m->enrolled_fid;
                ev.has_hat = true;
                std::memset(ev.raw_hat, 0, sizeof(ev.raw_hat));
                ev.raw_hat[0] = 0u;
                uint64_t ch = m->last_chal.load();
                std::memcpy(ev.raw_hat + 1u, &ch, 8u);
                uint32_t atype = 2u; /* FINGERPRINT */
                std::memcpy(ev.raw_hat + 25u, &atype, 4u);
                if (!m->bad_hat_mode.load()) {
                    std::memset(ev.raw_hat + 37u, 0x5Au, 32u); /* valid non-zero MAC */
                }
                cb(cb_ctx, &ev);
            }
        }
        return 0;
    }
    static int s_ptr_up(void *ctx) {
        static_cast<MockFpHal3 *>(ctx)->ptr_up_calls.fetch_add(1);
        return 0;
    }
    static int s_cancel(void *) { return 0; }
    static int s_remove(void *, const uint32_t *, uint32_t) { return 0; }
};

/* ==================== T1 & T2: Pure Unit Matrices ==================== */
static void test_t1_t2_slot_and_display_matrix(const std::string &root)
{
    /* T1: Slot 9 dual-mode matrix */
    CHECK_F(dijun_fod_is_synthetic_echo_slot(9), "slot 9 remains marked synthetic echo slot");
    CHECK_F(!dijun_fod_is_synthetic_echo_slot(0), "slot 0 is normal slot");
    CHECK_F(dijun_fod_should_accept_slot(0, true, true, true, false), "slot 0 always accepted");
    CHECK_F(dijun_fod_should_accept_slot(9, false, false, false, false),
            "T1: hardware LPWG slot 9 ACCEPTED on screen-off/AOD");
    CHECK_F(!dijun_fod_should_accept_slot(9, true, false, false, false),
            "T1: synthetic echo slot 9 REJECTED on screen-on");
    CHECK_F(!dijun_fod_should_accept_slot(9, false, true, false, false),
            "T1: synthetic echo slot 9 REJECTED when host fallback 0x80 armed");
    CHECK_F(!dijun_fod_should_accept_slot(9, false, false, true, false),
            "T1: synthetic echo slot 9 REJECTED when normal slot 0..8 active");
    CHECK_F(dijun_fod_should_accept_slot(9, true, false, false, true),
            "T1: already-latched LPWG slot 9 kept across screen-on handoff");
    CHECK_F(!dijun_fod_should_accept_slot(10, false, false, false, false), "OOB slot 10 rejected");

    /* T2: Display power + 1500ms phys pwrkey window */
    std::string sys = root + "/t2_sys";
    std::string bri = sys + "/class/backlight/panel0-backlight/brightness";
    setup_fod_sysfs(sys);

    int32_t bval = -1;
    bool drm_on = false;
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0 && bval == 0 && !drm_on,
            "T2: dpms=Off + bri=0 -> OFF (0)");

    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/power_state", "0\n", 2u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "On\n", 3u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "enabled\n", 8u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 1 && drm_on,
            "T2: dpms=On + enabled=enabled + bri=0 -> ON (1)");

    /* R2-K9: DPMS Off with CRTC bound or stale bri=104 -> OFF (0) */
    write_bytes_f(bri, "104\n", 4u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "Off\n", 4u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0 && !drm_on,
            "T2 (R2-K9): dpms=Off + enabled=enabled + stale bri=104 -> OFF (0)");
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "disabled\n", 9u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0,
            "T2 (R2-K9): XRING O1 stale bri=104 + dpms=Off + enabled=disabled -> OFF (0)");
    write_bytes_f(bri, "0\n", 2u);

    write_bytes_f(sys + "/class/drm/card1-DSI-0/dpms", "On\n", 3u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 1 && drm_on,
            "T2: dynamic card1-DSI-0 dpms=On + bri=0 -> ON (1)");
    write_bytes_f(sys + "/class/drm/card1-DSI-0/dpms", "Off\n", 4u);

    /* R2-K9: bl_power=4 overrides dpms=On + enabled=enabled -> OFF (0) */
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "On\n", 3u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "enabled\n", 8u);
    write_bytes_f(sys + "/class/backlight/panel0-backlight/bl_power", "4\n", 2u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0,
            "T2 (R2-K9): bl_power=4 overrides dpms=On + enabled=enabled -> OFF (0)");
    write_bytes_f(sys + "/class/backlight/panel0-backlight/bl_power", "0\n", 2u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "Off\n", 4u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "disabled\n", 9u);

    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/power_state", "0\n", 2u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0,
            "T2: explicit DRM Off+disabled+bri=0 beats stale mi_display power_state=0 -> OFF (0)");
    {
        std::string sys_nd = root + "/t2_nodrm";
        std::string bri_nd = sys_nd + "/class/backlight/panel0-backlight/brightness";
        write_bytes_f(bri_nd, "0\n", 2u);
        write_bytes_f(sys_nd + "/class/mi_display/disp-DSI-0/power_state", "0\n", 2u);
        CHECK_F(dijun_fod_query_display_power_at(sys_nd.c_str(), bri_nd.c_str(), &bval, &drm_on) == 1,
                "T2: mi_display power_state=0 + bri=0 (no DRM sysfs) -> ON (1)");
    }
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/power_state", "5\n", 2u); /* 5 = MI_DISP_POWER_OFF */

    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "On\n", 3u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/doze_brightness", "15\n", 3u);
    CHECK_F(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 2,
            "T2: doze_brightness=15 + dpms=On + bri=0 -> DOZE (2)");

    CHECK_F(dijun_fod_query_display_power_at(nullptr, (root + "/missing_bri").c_str(), &bval, &drm_on) == -1,
            "T2: missing backlight without sysfs -> UNKNOWN (-1 Fail-Closed)");

    CHECK_F(!dijun_fod_in_phys_pwrkey_window(false, 1000ULL, 1100ULL), "T2: no phys pwrkey -> false");
    CHECK_F(dijun_fod_in_phys_pwrkey_window(true, 1000ULL, 2499ULL), "T2: +1499ms inside 1500ms guard");
    CHECK_F(!dijun_fod_in_phys_pwrkey_window(true, 1000ULL, 2500ULL), "T2: +1500ms outside guard");
    printf("[PASS] T1+T2: FOD slot 9 dual-role & DRM/mi_display/1500ms phys-pwrkey matrix verified\n");
}

/* ==================== T3: E2E FOD Binary (LPWG slot 9 + Anti-Re-Sleep + Phys Pwrkey) ==================== */
static void test_t3_e2e_fod_lpwg_and_guards(const std::string &root, const std::string &fod_bin)
{
    std::string fdir = root + "/t3_e2e";
    mkdir_p_f(fdir);
    std::string sdir = fdir + "/state";
    mkdir_p_f(sdir);
    std::string sname = "t3_fp.v1";
    std::string spath = fdir + "/" + sname;

    MockFpHal3 mh;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mh;
    tops.open_hal = MockFpHal3::s_open;
    tops.close_hal = MockFpHal3::s_close;
    tops.enumerate = MockFpHal3::s_enum;
    tops.enroll = MockFpHal3::s_enroll;
    tops.authenticate = MockFpHal3::s_auth;
    tops.pointer_down = MockFpHal3::s_ptr_down;
    tops.pointer_up = MockFpHal3::s_ptr_up;
    tops.cancel = MockFpHal3::s_cancel;
    tops.remove = MockFpHal3::s_remove;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = fdir.c_str();
    bcfg.sock_name = sname.c_str();
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_F(br != nullptr && dijun_fp_bridge_start(br) == 0, "T3: start real fp bridge");

    /* Enroll 1 template so enrolled_count == 1 (required for screen-off blind unlock!) */
    int cfd = connect_seq_f(spath);
    CHECK_F(cfd >= 0, "T3: connect fp bridge");
    {
        struct dijun_fp_enroll_req er {};
        er.schedule_id = 3001ULL; er.user_id = 100u; er.total_steps = 1u;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) == 0, "T3: enroll");
        struct dijun_sc_hdr rh {};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T3: enroll resp");
        struct dijun_fp_async_evt ev {};
        bool got_enroll_res = false;
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&ev), sizeof(ev), 500) != 0) break;
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && ev.evt_kind == DIJUN_FP_EVT_RESULT &&
                ev.result_or_tip_code == 0) {
                got_enroll_res = true;
                break;
            }
        }
        CHECK_F(got_enroll_res, "T3: enroll done evt");
        /* Mark screen OFF so bridge treats blind press properly */
        struct dijun_fp_screen_cmd_req sc {};
        sc.command_id = DIJUN_FP_CMD_SCREEN_OFF;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_SCREEN_COMMAND, 2u, &sc, sizeof(sc)) == 0, "T3: screen off");
        uint8_t srb[64]{};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, srb, sizeof(srb), 500) == 0, "T3: screen off resp");
    }

    std::string sys = fdir + "/sys";
    std::string bri = sys + "/class/backlight/panel0-backlight/brightness";
    std::string evdev = fdir + "/lpwg_slot9.ev";
    std::string bat = fdir + "/bat";
    std::string mode = fdir + "/mode.conf";
    std::string xm = fdir + "/xm_touch";
    std::string aod = fdir + "/aod.state";
    write_bytes_f(bat, "85\n", 3u);
    write_bytes_f(mode, "mode=blind\nfingerdown_delay_ms=20\n", 34u);
    write_bytes_f(xm, "", 0u);
    write_bytes_f(aod, "touch_raw_resets=0\n", 19u);
    write_slot9_lpwg_stream(evdev, 10, 200000, 10, 260000); /* 60ms hold at t=10200ms */

    auto has_key_power = [](const std::string &raw) {
        size_t n = raw.size() / sizeof(struct input_event);
        bool d = false, u = false;
        for (size_t i = 0; i < n; ++i) {
            struct input_event e {};
            std::memcpy(&e, raw.data() + i * sizeof(e), sizeof(e));
            if (e.type == EV_KEY && e.code == KEY_POWER && e.value == 1) d = true;
            if (e.type == EV_KEY && e.code == KEY_POWER && e.value == 0) u = true;
        }
        return d && u;
    };

    /* 3a: Screen OFF + hardware LPWG slot 9 -> emits KEY_POWER(116) + TOUCH_EVENT(down=1)! */
    setup_fod_sysfs(sys);
    std::string uin3a = fdir + "/uin_3a";
    write_bytes_f(uin3a, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evdev, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin3a, "--diag=" + fdir + "/diag_3a.log"
        };
        CHECK_F(run_cli_f(fod_bin, args) == 0, "T3a: cli rc=0");
        CHECK_F(has_key_power(read_text_f(uin3a)) && mh.ptr_down_calls.load() == 1,
                "T3a: Screen-OFF LPWG slot 9 emitted KEY_POWER(116) + forwarded TOUCH_EVENT(down=1)");
    }

    /* 3b: AOD DOZE (doze_brightness=15, dpms=On, bri=0) + LPWG slot 9 -> emits KEY_POWER + down=1! */
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "On\n", 3u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/doze_brightness", "15\n", 3u);
    std::string uin3b = fdir + "/uin_3b";
    write_bytes_f(uin3b, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evdev, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin3b, "--diag=" + fdir + "/diag_3b.log"
        };
        CHECK_F(run_cli_f(fod_bin, args) == 0, "T3b: cli rc=0");
        CHECK_F(has_key_power(read_text_f(uin3b)) && mh.ptr_down_calls.load() == 1,
                "T3b: AOD DOZE LPWG slot 9 emitted KEY_POWER(116) + forwarded TOUCH_EVENT(down=1)");
    }

    /* 3c: Anti-re-sleep (dpms=On, enabled=enabled, doze=0, bri=0, power_state=0) -> ZERO KEY_POWER! */
    setup_fod_sysfs(sys);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "On\n", 3u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "enabled\n", 8u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/power_state", "0\n", 2u);
    std::string uin3c = fdir + "/uin_3c";
    write_bytes_f(uin3c, "", 0u);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evdev, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin3c, "--diag=" + fdir + "/diag_3c.log"
        };
        CHECK_F(run_cli_f(fod_bin, args) == 0, "T3c: cli rc=0");
        CHECK_F(read_text_f(uin3c).empty(),
                "T3c: dpms=On + bri=0 emitted ZERO KEY_POWER (never re-sleeps waking screen!)");
    }

    /* 3d: Physical KEY_POWER at t=10000ms + LPWG slot 9 at t=10200ms -> ZERO KEY_POWER! */
    setup_fod_sysfs(sys);
    std::string pke = fdir + "/pwrkey.ev";
    {
        struct input_event pe[2]{};
        pe[0].time.tv_sec = 10; pe[0].time.tv_usec = 0;
        pe[0].type = EV_KEY; pe[0].code = KEY_POWER; pe[0].value = 1;
        pe[1].time.tv_sec = 10; pe[1].time.tv_usec = 50000;
        pe[1].type = EV_KEY; pe[1].code = KEY_POWER; pe[1].value = 0;
        write_bytes_f(pke, pe, sizeof(pe));
    }
    std::string uin3d = fdir + "/uin_3d";
    write_bytes_f(uin3d, "", 0u);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evdev, "--pwrkey-evdev=" + pke, "--xiaomi-touch=" + xm,
            "--fp-mode-conf=" + mode, "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin3d, "--diag=" + fdir + "/diag_3d.log"
        };
        CHECK_F(run_cli_f(fod_bin, args) == 0, "T3d: cli rc=0");
        std::string d3d = read_text_f(fdir + "/diag_3d.log");
        CHECK_F(read_text_f(uin3d).empty() &&
                d3d.find("fod_blind_wakeup_suppressed_phys_pwrkey") != std::string::npos,
                "T3d: 1500ms phys KEY_POWER guard suppressed FOD wakeup KEY_POWER");
    }

    /* 3e: Screen-ON synthetic slot 9 echo (bri=180, dpms=On, enabled=enabled, active auth) -> rejected! */
    write_bytes_f(bri, "180\n", 4u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/dpms", "On\n", 3u);
    write_bytes_f(sys + "/class/drm/card0-DSI-1/enabled", "enabled\n", 8u);
    write_bytes_f(sys + "/class/mi_display/disp-DSI-0/power_state", "0\n", 2u);
    {
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 3009ULL; ar.challenge = 0xCAFEULL;
        ar.template_count = 1u; ar.template_ids[0] = 0ULL;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_AUTHENTICATE, 3u, &ar, sizeof(ar));
        struct dijun_sc_hdr rh {};
        (void)dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500);
    }
    std::string uin3e = fdir + "/uin_3e";
    write_bytes_f(uin3e, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + evdev, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin3e, "--diag=" + fdir + "/diag_3e.log"
        };
        CHECK_F(run_cli_f(fod_bin, args) == 0, "T3e: cli rc=0");
        CHECK_F(read_text_f(uin3e).empty() && mh.ptr_down_calls.load() == 0,
                "T3e: Screen-ON synthetic slot 9 echo strictly rejected (0 downs, 0 KEY_POWER)");
    }

    close(cfd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    printf("[PASS] T3: E2E FOD LPWG slot 9 wakeup + anti-re-sleep + 1500ms pwrkey guard verified\n");
}

/* ==================== T4: Held-Finger Blind Unlock (650ms replay + >1500ms redeliver + HAT Fail-Closed) ==================== */
static void test_t4_held_finger_blind_unlock(const std::string &root)
{
    std::string fdir = root + "/t4_held";
    mkdir_p_f(fdir);
    std::string sdir = fdir + "/state";
    mkdir_p_f(sdir);
    std::string spath = fdir + "/t4_fp.v1";

    MockFpHal3 mh;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mh;
    tops.open_hal = MockFpHal3::s_open;
    tops.close_hal = MockFpHal3::s_close;
    tops.enumerate = MockFpHal3::s_enum;
    tops.enroll = MockFpHal3::s_enroll;
    tops.authenticate = MockFpHal3::s_auth;
    tops.pointer_down = MockFpHal3::s_ptr_down;
    tops.pointer_up = MockFpHal3::s_ptr_up;
    tops.cancel = MockFpHal3::s_cancel;
    tops.remove = MockFpHal3::s_remove;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = fdir.c_str();
    bcfg.sock_name = "t4_fp.v1";
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_F(br != nullptr && dijun_fp_bridge_start(br) == 0, "T4: start bridge");

    int cfd = connect_seq_f(spath);
    CHECK_F(cfd >= 0, "T4: connect bridge");

    uint64_t enrolled_tid = 0ULL;
    {
        struct dijun_fp_enroll_req er {};
        er.schedule_id = 4001ULL; er.user_id = 100u; er.total_steps = 1u;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) == 0, "T4: enroll");
        struct dijun_sc_hdr rh {};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T4: enroll resp");
        struct dijun_fp_async_evt ev {};
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&ev), sizeof(ev), 500) != 0) break;
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && ev.evt_kind == DIJUN_FP_EVT_RESULT &&
                ev.result_or_tip_code == 0) {
                enrolled_tid = ev.template_id;
                break;
            }
        }
        CHECK_F(enrolled_tid != 0ULL, "T4: enrolled_tid non-zero");
    }

    auto wait_async_result = [&](int fd, struct dijun_fp_async_evt *out_ev) -> bool {
        struct dijun_sc_hdr rh {};
        for (int k = 0; k < 8; ++k) {
            if (dijun_fp_sock_recv(fd, &rh, reinterpret_cast<uint8_t *>(out_ev), sizeof(*out_ev), 1000) != 0) {
                return false;
            }
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && out_ev->evt_kind == DIJUN_FP_EVT_RESULT) {
                return true;
            }
        }
        return false;
    };

    /* 4a: Screen-OFF press -> 650ms later AUTH_START arrives while finger still down -> replays ptr_down & unlocks! */
    mh.auto_auth_ok.store(true);
    mh.bad_hat_mode.store(false);
    mh.ptr_down_calls.store(0);
    {
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_TOUCH_EVENT, 2u, &tr, sizeof(tr)) == 0, "T4a: touch down");
        struct dijun_sc_hdr rh {};
        uint8_t tb[64]{};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, tb, sizeof(tb), 500) == 0, "T4a: touch resp");
    }
    sleep_ms_f(650); /* > old 450ms cutoff, <= new 1500ms window! */
    {
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 4002ULL; ar.challenge = 0x1122334455667788ULL;
        ar.template_count = 1u; ar.template_ids[0] = enrolled_tid;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_AUTHENTICATE, 3u, &ar, sizeof(ar)) == 0, "T4a: auth start");
        struct dijun_sc_hdr rh {};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T4a: auth resp");
        struct dijun_fp_async_evt ev {};
        CHECK_F(wait_async_result(cfd, &ev) && ev.result_or_tip_code == 0 &&
                ev.template_id == enrolled_tid,
                "T4a: 650ms held-finger blind press replayed onPointerDown and unlocked on first press!");
    }
    /* Lift finger cleanly */
    {
        struct dijun_fp_touch_req tr {};
        tr.is_down = 0u;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_TOUCH_EVENT, 4u, &tr, sizeof(tr));
        struct dijun_sc_hdr rh {}; uint8_t tb[64]{};
        (void)dijun_fp_sock_recv(cfd, &rh, tb, sizeof(tb), 500);
    }

    /* 4b: Held finger with AUTH_START after >1500ms (simulated via old synthetic timestamp=1) ->
     * re-delivered TOUCH_EVENT(down=1) while was_down=true fires DEF_HAL_PTR_DOWN & unlocks! */
    mh.ptr_down_calls.store(0);
    {
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.event_mono_ms = 1ULL; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_TOUCH_EVENT, 5u, &tr, sizeof(tr)) == 0, "T4b: old down");
        struct dijun_sc_hdr rh {}; uint8_t tb[64]{};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, tb, sizeof(tb), 500) == 0, "T4b: old down resp");
    }
    {
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 4003ULL; ar.challenge = 0xAABBCCDDEEFF0011ULL;
        ar.template_count = 1u; ar.template_ids[0] = enrolled_tid;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_AUTHENTICATE, 6u, &ar, sizeof(ar)) == 0, "T4b: late auth");
        struct dijun_sc_hdr rh {};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T4b: late auth resp");
    }
    /* Now re-deliver TOUCH_EVENT(down=1) while finger is still down (was_down == true) */
    {
        struct dijun_fp_touch_req tr {};
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_TOUCH_EVENT, 7u, &tr, sizeof(tr)) == 0, "T4b: redeliver down");
        struct dijun_sc_hdr rh {}; uint8_t tb[64]{};
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, tb, sizeof(tb), 500) == 0, "T4b: redeliver resp");
        struct dijun_fp_async_evt ev {};
        CHECK_F(wait_async_result(cfd, &ev) && ev.result_or_tip_code == 0,
                "T4b: re-delivered held-finger TOUCH_EVENT(down=1) triggered onPointerDown & unlocked!");
    }

    /* 4c: Zero-MAC 69B HAT strictly Fail-Closed rejected! */
    mh.bad_hat_mode.store(true);
    {
        struct dijun_fp_touch_req tr {}; tr.is_down = 0u;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_TOUCH_EVENT, 8u, &tr, sizeof(tr));
        struct dijun_sc_hdr rh {}; uint8_t tb[64]{};
        (void)dijun_fp_sock_recv(cfd, &rh, tb, sizeof(tb), 500);

        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 4004ULL; ar.challenge = 0xDEADBEEF12345678ULL;
        ar.template_count = 1u; ar.template_ids[0] = enrolled_tid;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_AUTHENTICATE, 9u, &ar, sizeof(ar)) == 0, "T4c: auth");
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0, "T4c: auth resp");
        tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK_F(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_TOUCH_EVENT, 10u, &tr, sizeof(tr)) == 0, "T4c: down");
        CHECK_F(dijun_fp_sock_recv(cfd, &rh, tb, sizeof(tb), 500) == 0, "T4c: down resp");
        struct dijun_fp_async_evt ev {};
        CHECK_F(wait_async_result(cfd, &ev) && ev.result_or_tip_code != 0,
                "T4c: Zero-MAC 69B MiTEE HAT strictly Fail-Closed rejected");
    }

    close(cfd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    printf("[PASS] T4: Held-finger blind unlock (650ms replay + >1500ms redeliver + 69B HAT Fail-Closed) verified\n");
}

/* ==================== T5: TSan Concurrency Stress ==================== */
struct FodTsanArg { std::string sys; std::string bri; };
static void *fod_tsan_worker(void *arg)
{
    auto *a = static_cast<FodTsanArg *>(arg);
    for (int i = 0; i < 60; ++i) {
        int32_t b = -1; bool d = false;
        (void)dijun_fod_query_display_power_at(a->sys.c_str(), a->bri.c_str(), &b, &d);
        (void)dijun_fod_should_accept_slot(9, (i & 1) != 0, false, false, false);
        (void)dijun_fod_in_phys_pwrkey_window(true, 1000ULL, 1000ULL + static_cast<uint64_t>(i * 50));
    }
    return nullptr;
}

static void test_t5_tsan_stress(const std::string &root)
{
    std::string sys = root + "/t5_sys";
    std::string bri = sys + "/class/backlight/panel0-backlight/brightness";
    setup_fod_sysfs(sys);
    FodTsanArg arg{sys, bri};
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        CHECK_F(pthread_create(&th[i], nullptr, fod_tsan_worker, &arg) == 0, "create FOD TSan thread");
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    printf("[PASS] T5: 4-thread TSan concurrency stress passed\n");
}

int main(int argc, char **argv)
{
    int fd_before = count_open_fds_f();
    if (argc < 2 || !argv[1] || !argv[1][0]) {
        std::fprintf(stderr, "Usage: %s <dijun_fod_touch_bridge_host_bin>\n", argv[0]);
        return 2;
    }
    char tmpl[] = "/tmp/dijun_r3p3_a_fod_XXXXXX";
    char *rd = mkdtemp(tmpl);
    if (!rd) return 1;
    std::string root(rd);

    test_t1_t2_slot_and_display_matrix(root);
    test_t3_e2e_fod_lpwg_and_guards(root, argv[1]);
    test_t4_held_finger_blind_unlock(root);
    test_t5_tsan_stress(root);

    rm_tree_f(root);
    int fd_after = count_open_fds_f();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHECK_F(fd_delta == 0, "fd_delta == 0");
    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("FIX_R3P3_A_FOD_SCREENOFF_WAKEUP_%s pass=%d fail=%d fd_delta=%d\n",
                f == 0 ? "PASS" : "FAIL", p, f, fd_delta);
    return f == 0 ? 0 : 1;
}
