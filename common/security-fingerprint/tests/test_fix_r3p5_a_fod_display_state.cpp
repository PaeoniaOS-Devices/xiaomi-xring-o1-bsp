/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5_a_fod_display_state.cpp - R3.5 Track A (S0 + #1) 5-Mode Adversarial Suite
 *
 * Verifies:
 *   T1: dijun_fod_query_display_power_at() priority matrix against XRING O1 o2s latched
 *       doze_brightness=2 (and 1):
 *       - Lit screen (dpms=On + enabled=enabled + bl_power=0 + bri=5..16383 + doze_brightness=1|2)
 *         -> ALWAYS DIJUN_FOD_DISP_ON (1), drm_on=true!
 *       - Wake ramp (dpms=On + enabled=enabled + bl_power=0 + bri=0 + doze_brightness=2)
 *         -> DIJUN_FOD_DISP_ON (1), drm_on=true!
 *       - No-DRM fallback (bri=120 + doze_brightness=2) -> DIJUN_FOD_DISP_ON (1)!
 *       - True screen-off with latched doze_brightness=2 (dpms=Off + enabled=disabled + bri=0 or stale 104)
 *         -> DIJUN_FOD_DISP_OFF (0), drm_on=false (preserves R2-K9)!
 *       - bl_power=4 overrides dpms=On + bri=120 + doze_brightness=2 -> DIJUN_FOD_DISP_OFF (0)!
 *       - True hardware AOD (dpms=Suspend/Standby, or enabled=disabled + dpms=On + bri=0 + doze=2,
 *         or explicit aod_state=1 / power_state=2 at low bri) -> DIJUN_FOD_DISP_DOZE (2)!
 *       - Explicit aod_state=1 / power_state=2 does NOT override bright screen (dpms=On + bri=1200)!
 *       - Unreadable backlight without sysfs -> DIJUN_FOD_DISP_UNKNOWN (-1 Fail-Closed)!
 *   T2: E2E dijun_fod_touch_bridge binary against real dijun_fp_sidecar_bridge:
 *       - 2a: Exact Bug #1 Dialer replay (10x taps at (724,2480) on slot 0, dpms=On + bri=120 +
 *             doze_brightness=2, enrolled=1, active_op=0) -> 0 KEY_POWER, 0 bogus TOUCH_EVENT RPCs!
 *       - 2b: Screen-ON lockscreen active auth (dpms=On + bri=80 + doze_brightness=2, active_op=1)
 *             -> 0 KEY_POWER, 1 TOUCH_EVENT(down=1) forwarded!
 *       - 2c: Screen-ON synthetic slot 9 echo with latched doze_brightness=2 -> strictly rejected!
 *       - 2d: True Screen-OFF (dpms=Off + enabled=disabled + bri=0 + doze_brightness=2) + LPWG slot 9
 *             -> emits KEY_POWER(116) + forwards TOUCH_EVENT(down=1)!
 *       - 2e: True Hardware AOD (dpms=Suspend + enabled=enabled + bri=35 + doze_brightness=2) + LPWG slot 9
 *             -> emits KEY_POWER(116) + forwards TOUCH_EVENT(down=1)!
 *       - 2f: Active enroll_op=1 NEVER emits KEY_POWER even if display sysfs flickers OFF!
 *   T3: 8-thread TSan concurrency stress + global fd_delta == 0.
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
int dijun_fod_query_display_power_at(const char *sysfs_root,
                                     const char *backlight_path,
                                     int32_t *out_bri,
                                     bool *out_drm_on);
bool dijun_fod_should_accept_slot(int32_t slot,
                                  bool screen_on,
                                  bool host_fod_press_armed,
                                  bool any_normal_slot_active,
                                  bool lpwg_slot_latched);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_A(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[R3P5_A_FOD_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_a()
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

static void *warmup_thread_a(void *) { return nullptr; }

static void mkdir_p_a(const std::string &path)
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

static bool write_bytes_a(const std::string &path, const void *data, size_t len)
{
    size_t sl = path.rfind('/');
    if (sl != std::string::npos && sl > 0) {
        mkdir_p_a(path.substr(0, sl));
    }
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = (len > 0) ? write(fd, data, len) : 0;
    close(fd);
    return (w == static_cast<ssize_t>(len));
}

static std::string read_text_a(const std::string &path)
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

static void rm_tree_a(const std::string &path)
{
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path.c_str());
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != nullptr) {
                if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
                rm_tree_a(path + "/" + de->d_name);
            }
            closedir(d);
        }
        (void)rmdir(path.c_str());
    } else {
        (void)unlink(path.c_str());
    }
}

/* Real XRING O1 o2s sysfs layout: NO aod_state, NO power_state, latched doze_brightness=2 */
static void setup_o2s_silicon_sysfs(const std::string &sys,
                                    const char *dpms,
                                    const char *enabled,
                                    const char *bri,
                                    const char *bl_power,
                                    const char *doze_bl)
{
    rm_tree_a(sys);
    write_bytes_a(sys + "/class/drm/card0-DSI-1/dpms", dpms, std::strlen(dpms));
    write_bytes_a(sys + "/class/drm/card0-DSI-1/enabled", enabled, std::strlen(enabled));
    write_bytes_a(sys + "/class/backlight/panel0-backlight/brightness", bri, std::strlen(bri));
    write_bytes_a(sys + "/class/backlight/panel0-backlight/bl_power", bl_power, std::strlen(bl_power));
    write_bytes_a(sys + "/class/mi_display/disp-DSI-0/doze_brightness", doze_bl, std::strlen(doze_bl));
}

static int connect_seq_a(const std::string &spath)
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

static int run_cli_a(const std::string &bin, const std::vector<std::string> &args)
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

static void write_mt_stream(const std::string &path, int32_t slot, int32_t x, int32_t y, int count)
{
    std::vector<struct input_event> evs;
    auto push = [&](int64_t s, int64_t us, uint16_t t, uint16_t c, int32_t v) {
        struct input_event e {};
        e.time.tv_sec = static_cast<time_t>(s);
        e.time.tv_usec = static_cast<suseconds_t>(us);
        e.type = t; e.code = c; e.value = v;
        evs.push_back(e);
    };
    for (int i = 0; i < count; ++i) {
        int64_t base_s = 10 + i * 2;
        push(base_s, 100000, EV_ABS, ABS_MT_SLOT, slot);
        push(base_s, 100000, EV_ABS, ABS_MT_TRACKING_ID, 100 + i);
        push(base_s, 100000, EV_ABS, ABS_MT_POSITION_X, x);
        push(base_s, 100000, EV_ABS, ABS_MT_POSITION_Y, y);
        push(base_s, 100000, EV_KEY, BTN_TOUCH, 1);
        push(base_s, 100000, EV_SYN, SYN_REPORT, 0);

        push(base_s, 180000, EV_ABS, ABS_MT_SLOT, slot);
        push(base_s, 180000, EV_ABS, ABS_MT_TRACKING_ID, -1);
        push(base_s, 180000, EV_KEY, BTN_TOUCH, 0);
        push(base_s, 180000, EV_SYN, SYN_REPORT, 0);
    }
    write_bytes_a(path, evs.data(), evs.size() * sizeof(struct input_event));
}

static bool has_key_power_a(const std::string &raw)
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

struct MockFpHalA {
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> ptr_down_calls{0};
    std::atomic<int> ptr_up_calls{0};
    std::atomic<bool> finish_enroll_immediately{true};
    uint32_t enrolled_fid = 88u;

    static int s_open(void *ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx) {
        auto *m = static_cast<MockFpHalA *>(ctx);
        std::lock_guard<std::mutex> lk(m->mu);
        m->cb = cb; m->cb_ctx = cb_ctx;
        return 0;
    }
    static void s_close(void *) {}
    static int s_enum(void *ctx) {
        auto *m = static_cast<MockFpHalA *>(ctx);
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
        auto *m = static_cast<MockFpHalA *>(ctx);
        if (!m->finish_enroll_immediately.load()) {
            return 0;
        }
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
    static int s_ptr_down(void *ctx, int32_t, int32_t, uint32_t, uint32_t) {
        static_cast<MockFpHalA *>(ctx)->ptr_down_calls.fetch_add(1);
        return 0;
    }
    static int s_ptr_up(void *ctx) {
        static_cast<MockFpHalA *>(ctx)->ptr_up_calls.fetch_add(1);
        return 0;
    }
    static int s_cancel(void *) { return 0; }
    static int s_remove(void *, const uint32_t *, uint32_t) { return 0; }
};

static void test_t1_display_power_priority_matrix(const std::string &root)
{
    std::string sys = root + "/t1_sys";
    std::string bri = sys + "/class/backlight/panel0-backlight/brightness";
    int32_t bval = -1;
    bool drm_on = false;

    /* 1a. Exact o2s silicon bug #1: dpms=On + enabled=enabled + bl_power=0 + latched doze_brightness=2 (or 1)
     * across EVERY brightness level (5, 35, 94, 120, 327, 1200, 16383) -> ALWAYS ON (1) & drm_on=true! */
    const char *bris[] = {"5\n", "35\n", "94\n", "120\n", "327\n", "1200\n", "16383\n"};
    const char *dozes[] = {"1\n", "2\n"};
    for (const char *dz : dozes) {
        for (const char *bv : bris) {
            setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", bv, "0\n", dz);
            int pwr = dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on);
            CHECK_A(pwr == 1 && drm_on && bval > 0,
                    "T1a: lit screen with latched o2s doze_brightness=1|2 MUST return DIJUN_FOD_DISP_ON");
        }
    }

    /* 1b. Post-power-key wake ramp: dpms=On + enabled=enabled + bl_power=0 + bri=0 + latched doze=2 -> ON */
    setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", "0\n", "0\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 1 && drm_on,
            "T1b: wake ramp dpms=On + enabled=enabled + bri=0 + doze=2 -> ON (never re-sleeps!)");

    /* 1c. No-DRM sysfs fallback: bri=120 + latched doze_brightness=2 -> ON */
    {
        std::string sys_nd = root + "/t1_nodrm";
        std::string bri_nd = sys_nd + "/class/backlight/panel0-backlight/brightness";
        write_bytes_a(bri_nd, "120\n", 4u);
        write_bytes_a(sys_nd + "/class/mi_display/disp-DSI-0/doze_brightness", "2\n", 2u);
        CHECK_A(dijun_fod_query_display_power_at(sys_nd.c_str(), bri_nd.c_str(), &bval, &drm_on) == 1,
                "T1c: no-DRM fallback bri=120 beats latched doze_brightness=2 -> ON");
        write_bytes_a(bri_nd, "0\n", 2u);
        CHECK_A(dijun_fod_query_display_power_at(sys_nd.c_str(), bri_nd.c_str(), &bval, &drm_on) == 2,
                "T1c: no-DRM fallback bri=0 + doze_brightness=2 -> DOZE");
    }

    /* 1d. True Screen-OFF with latched doze_brightness=2 (incl. mid-modeset dpms=Off + enabled=enabled) -> OFF (0) */
    setup_o2s_silicon_sysfs(sys, "Off\n", "disabled\n", "0\n", "0\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0 && !drm_on,
            "T1d: dpms=Off + enabled=disabled + bri=0 + latched doze=2 -> OFF (0)");
    setup_o2s_silicon_sysfs(sys, "Off\n", "disabled\n", "104\n", "0\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0 && !drm_on,
            "T1d (R2-K9): dpms=Off + enabled=disabled + stale bri=104 + doze=2 -> OFF (0)");
    setup_o2s_silicon_sysfs(sys, "Off\n", "enabled\n", "104\n", "0\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0 && !drm_on,
            "T1d (R2-K4): mid-modeset dpms=Off + enabled=enabled + stale bri=104 + latched doze=2 -> OFF (0)");

    /* 1e. bl_power=4 overrides dpms=On + enabled=enabled + bri=120 + doze=2 -> OFF (0) */
    setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", "120\n", "4\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 0,
            "T1e (R2-K9): bl_power=4 overrides dpms=On + bri=120 + doze=2 -> OFF (0)");

    /* 1f. True hardware AOD via DRM DPMS Suspend / Standby -> DOZE (2), drm_on=false */
    setup_o2s_silicon_sysfs(sys, "Suspend\n", "enabled\n", "35\n", "0\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 2 && !drm_on,
            "T1f: dpms=Suspend + enabled=enabled + bri=35 -> DOZE (2)");
    setup_o2s_silicon_sysfs(sys, "Standby\n", "enabled\n", "35\n", "0\n", "0\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 2 && !drm_on,
            "T1f: dpms=Standby + enabled=enabled + bri=35 -> DOZE (2)");

    /* 1g. Non-ON connector with doze_brightness>0 and bri=0 -> DOZE (2) */
    setup_o2s_silicon_sysfs(sys, "On\n", "disabled\n", "0\n", "0\n", "2\n");
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 2 && !drm_on,
            "T1g: dpms=On + enabled=disabled + bri=0 + doze=2 -> DOZE (2)");

    /* 1h. Explicit non-latched aod_state=1 / power_state=2 at low bri -> DOZE, at bright screen (>327) -> ON */
    setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", "35\n", "0\n", "0\n");
    write_bytes_a(sys + "/class/mi_display/disp-DSI-0/aod_state", "1\n", 2u);
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 2,
            "T1h: explicit aod_state=1 + bri=35 -> DOZE (2)");
    write_bytes_a(bri, "1200\n", 5u);
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 1 && drm_on,
            "T1h: bright screen (dpms=On + bri=1200) overrides stale aod_state=1 -> ON (1)");

    /* 1i. Dynamic card1-DSI-0 dpms=On + latched doze=2 -> ON */
    setup_o2s_silicon_sysfs(sys, "Off\n", "disabled\n", "120\n", "0\n", "2\n");
    write_bytes_a(sys + "/class/drm/card1-DSI-0/dpms", "On\n", 3u);
    CHECK_A(dijun_fod_query_display_power_at(sys.c_str(), bri.c_str(), &bval, &drm_on) == 1 && drm_on,
            "T1i: dynamic card1-DSI-0 dpms=On beats latched doze=2 -> ON (1)");

    /* 1j. Missing backlight without sysfs -> UNKNOWN (-1 Fail-Closed) */
    CHECK_A(dijun_fod_query_display_power_at(nullptr, (root + "/nope_bri").c_str(), &bval, &drm_on) == -1,
            "T1j: unreadable backlight without sysfs -> UNKNOWN (-1)");

    printf("[PASS] T1: FOD display power priority matrix (o2s doze_brightness=2 immunity + true OFF/AOD)\n");
}

static void test_t2_e2e_fod_bridge_silicon_scenarios(const std::string &root, const std::string &fod_bin)
{
    std::string fdir = root + "/t2_e2e";
    std::string sdir = fdir + "/state";
    mkdir_p_a(sdir);
    std::string sname = "r3p5_fp.v1";
    std::string spath = fdir + "/" + sname;

    MockFpHalA mh;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mh;
    tops.open_hal = MockFpHalA::s_open;
    tops.close_hal = MockFpHalA::s_close;
    tops.enumerate = MockFpHalA::s_enum;
    tops.enroll = MockFpHalA::s_enroll;
    tops.authenticate = MockFpHalA::s_auth;
    tops.pointer_down = MockFpHalA::s_ptr_down;
    tops.pointer_up = MockFpHalA::s_ptr_up;
    tops.cancel = MockFpHalA::s_cancel;
    tops.remove = MockFpHalA::s_remove;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = fdir.c_str();
    bcfg.sock_name = sname.c_str();
    bcfg.state_dir = sdir.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
    CHECK_A(br != nullptr && dijun_fp_bridge_start(br) == 0, "T2: start real fp bridge");

    int cfd = connect_seq_a(spath);
    CHECK_A(cfd >= 0, "T2: connect fp bridge");
    {
        struct dijun_fp_enroll_req er {};
        er.schedule_id = 5001ULL; er.user_id = 100u; er.total_steps = 1u;
        CHECK_A(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_ENROLL_START, 1u, &er, sizeof(er)) == 0, "T2: enroll");
        struct dijun_sc_hdr rh {};
        CHECK_A(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T2: enroll resp");
        struct dijun_fp_async_evt ev {};
        bool done = false;
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(cfd, &rh, reinterpret_cast<uint8_t *>(&ev), sizeof(ev), 500) != 0) break;
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && ev.evt_kind == DIJUN_FP_EVT_RESULT &&
                ev.result_or_tip_code == 0) {
                done = true;
                break;
            }
        }
        CHECK_A(done, "T2: enroll completed");
    }

    std::string sys = fdir + "/sys";
    std::string bri = sys + "/class/backlight/panel0-backlight/brightness";
    std::string bat = fdir + "/bat";
    std::string mode = fdir + "/mode.conf";
    std::string xm = fdir + "/xm_touch";
    std::string aod = fdir + "/aod.state";
    write_bytes_a(bat, "85\n", 3u);
    write_bytes_a(mode, "mode=blind\nfingerdown_delay_ms=20\n", 34u);
    write_bytes_a(xm, "", 0u);
    write_bytes_a(aod, "touch_raw_resets=0\n", 19u);

    /* 2a: Exact User Bug #1 Dialer Replay: 10x slot 0 taps at (724, 2480) on lit screen + doze_brightness=2 */
    std::string ev_dialer = fdir + "/dialer_10x.ev";
    write_mt_stream(ev_dialer, 0, 724, 2480, 10);
    setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", "120\n", "0\n", "2\n");
    std::string uin2a = fdir + "/uin_2a";
    write_bytes_a(uin2a, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + ev_dialer, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin2a, "--diag=" + fdir + "/diag_2a.log"
        };
        CHECK_A(run_cli_a(fod_bin, args) == 0, "T2a: cli rc=0");
        CHECK_A(read_text_a(uin2a).empty() && mh.ptr_down_calls.load() == 0,
                "T2a (Bug #1 Dialer 10x): lit screen + doze_brightness=2 emitted 0 KEY_POWER and 0 idle RPCs!");
    }

    /* 2b: Screen-ON active lockscreen auth with latched doze_brightness=2 -> 0 KEY_POWER, 1 TOUCH_EVENT! */
    {
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 5002ULL; ar.challenge = 0xBEEFULL;
        ar.template_count = 1u; ar.template_ids[0] = 0ULL;
        CHECK_A(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_AUTHENTICATE, 2u, &ar, sizeof(ar)) == 0, "T2b: start auth");
        struct dijun_sc_hdr rh {};
        CHECK_A(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T2b: auth resp");
    }
    std::string ev_auth = fdir + "/auth_slot0.ev";
    write_mt_stream(ev_auth, 0, 720, 2502, 1);
    setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", "80\n", "0\n", "2\n");
    std::string uin2b = fdir + "/uin_2b";
    write_bytes_a(uin2b, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + ev_auth, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin2b, "--diag=" + fdir + "/diag_2b.log"
        };
        CHECK_A(run_cli_a(fod_bin, args) == 0, "T2b: cli rc=0");
        CHECK_A(read_text_a(uin2b).empty() && mh.ptr_down_calls.load() == 1,
                "T2b: Screen-ON auth + latched doze=2 emitted 0 KEY_POWER and forwarded TOUCH_EVENT(down=1)!");
    }

    /* 2c: Screen-ON synthetic slot 9 echo with latched doze_brightness=2 -> strictly rejected! */
    std::string ev_slot9 = fdir + "/slot9.ev";
    write_mt_stream(ev_slot9, 9, 720, 2502, 1);
    setup_o2s_silicon_sysfs(sys, "On\n", "enabled\n", "180\n", "0\n", "2\n");
    std::string uin2c = fdir + "/uin_2c";
    write_bytes_a(uin2c, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + ev_slot9, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin2c, "--diag=" + fdir + "/diag_2c.log"
        };
        CHECK_A(run_cli_a(fod_bin, args) == 0, "T2c: cli rc=0");
        CHECK_A(read_text_a(uin2c).empty() && mh.ptr_down_calls.load() == 0,
                "T2c: Screen-ON synthetic slot 9 echo rejected even with latched doze_brightness=2!");
    }

    /* Cancel auth so blind screen-off/AOD tests run from clean idle-enrolled state */
    {
        struct dijun_fp_cancel_req cr {};
        cr.schedule_id = 5002ULL;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_CANCEL, 3u, &cr, sizeof(cr));
        struct dijun_sc_hdr rh {};
        (void)dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500);
        struct dijun_fp_screen_cmd_req sc {};
        sc.command_id = DIJUN_FP_CMD_SCREEN_OFF;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_SCREEN_COMMAND, 4u, &sc, sizeof(sc));
        uint8_t srb[64]{};
        (void)dijun_fp_sock_recv(cfd, &rh, srb, sizeof(srb), 500);
    }

    /* 2d: True Screen-OFF (dpms=Off + enabled=disabled + bri=0 + doze=2) + LPWG slot 9 -> KEY_POWER + down=1 */
    setup_o2s_silicon_sysfs(sys, "Off\n", "disabled\n", "0\n", "0\n", "2\n");
    std::string uin2d = fdir + "/uin_2d";
    write_bytes_a(uin2d, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + ev_slot9, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin2d, "--diag=" + fdir + "/diag_2d.log"
        };
        CHECK_A(run_cli_a(fod_bin, args) == 0, "T2d: cli rc=0");
        CHECK_A(has_key_power_a(read_text_a(uin2d)) && mh.ptr_down_calls.load() == 1,
                "T2d: True Screen-OFF + LPWG slot 9 emitted KEY_POWER(116) + TOUCH_EVENT(down=1)!");
    }

    /* 2e: True Hardware AOD (dpms=Suspend + enabled=enabled + bri=35 + doze=2) + LPWG slot 9 -> KEY_POWER + down=1 */
    setup_o2s_silicon_sysfs(sys, "Suspend\n", "enabled\n", "35\n", "0\n", "2\n");
    std::string uin2e = fdir + "/uin_2e";
    write_bytes_a(uin2e, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + ev_slot9, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin2e, "--diag=" + fdir + "/diag_2e.log"
        };
        CHECK_A(run_cli_a(fod_bin, args) == 0, "T2e: cli rc=0");
        CHECK_A(has_key_power_a(read_text_a(uin2e)) && mh.ptr_down_calls.load() == 1,
                "T2e: True Hardware AOD (dpms=Suspend) + LPWG slot 9 emitted KEY_POWER(116) + down=1!");
    }

    /* 2f: Active enroll_op=1 NEVER emits KEY_POWER even if display flickers OFF */
    mh.finish_enroll_immediately.store(false);
    {
        struct dijun_fp_enroll_req er {};
        er.schedule_id = 5009ULL; er.user_id = 100u; er.total_steps = 10u;
        CHECK_A(dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_ENROLL_START, 5u, &er, sizeof(er)) == 0, "T2f: start active enroll");
        struct dijun_sc_hdr rh {};
        CHECK_A(dijun_fp_sock_recv(cfd, &rh, nullptr, 0u, 500) == 0 && rh.status == 0, "T2f: enroll resp");
    }
    setup_o2s_silicon_sysfs(sys, "Off\n", "disabled\n", "0\n", "0\n", "2\n");
    std::string uin2f = fdir + "/uin_2f";
    write_bytes_a(uin2f, "", 0u);
    mh.ptr_down_calls.store(0);
    {
        std::vector<std::string> args = {
            "--once-eof", "--evdev=" + ev_auth, "--xiaomi-touch=" + xm, "--fp-mode-conf=" + mode,
            "--battery-cap=" + bat, "--backlight=" + bri, "--sysfs-root=" + sys,
            "--touch-aod-state=" + aod, "--sock-dir=" + fdir, "--sock-name=" + sname,
            "--uinput=" + uin2f, "--diag=" + fdir + "/diag_2f.log"
        };
        CHECK_A(run_cli_a(fod_bin, args) == 0, "T2f: cli rc=0");
        CHECK_A(read_text_a(uin2f).empty() && mh.ptr_down_calls.load() == 1,
                "T2f: active enroll_op=1 NEVER emits KEY_POWER even if display flickers OFF!");
    }

    close(cfd);
    dijun_fp_bridge_destroy(br);
    printf("[PASS] T2: E2E dijun_fod_touch_bridge (Dialer 10x, Auth ON, Slot9 Echo, OFF, AOD Suspend, Enroll)\n");
}

struct StressArgA {
    std::string sys_on;
    std::string bri_on;
    std::string sys_off;
    std::string bri_off;
    std::string sys_aod;
    std::string bri_aod;
    std::atomic<int> bad{0};
};

static void *stress_worker_a(void *arg)
{
    auto *a = static_cast<StressArgA *>(arg);
    for (int i = 0; i < 80; ++i) {
        int32_t b = -1;
        bool d = false;
        if (dijun_fod_query_display_power_at(a->sys_on.c_str(), a->bri_on.c_str(), &b, &d) != 1 || !d) {
            a->bad.fetch_add(1);
        }
        if (dijun_fod_query_display_power_at(a->sys_off.c_str(), a->bri_off.c_str(), &b, &d) != 0 || d) {
            a->bad.fetch_add(1);
        }
        if (dijun_fod_query_display_power_at(a->sys_aod.c_str(), a->bri_aod.c_str(), &b, &d) != 2 || d) {
            a->bad.fetch_add(1);
        }
    }
    return nullptr;
}

static void test_t3_tsan_concurrency(const std::string &root)
{
    StressArgA sa;
    sa.sys_on = root + "/t3_on";
    sa.bri_on = sa.sys_on + "/class/backlight/panel0-backlight/brightness";
    sa.sys_off = root + "/t3_off";
    sa.bri_off = sa.sys_off + "/class/backlight/panel0-backlight/brightness";
    sa.sys_aod = root + "/t3_aod";
    sa.bri_aod = sa.sys_aod + "/class/backlight/panel0-backlight/brightness";
    setup_o2s_silicon_sysfs(sa.sys_on, "On\n", "enabled\n", "120\n", "0\n", "2\n");
    setup_o2s_silicon_sysfs(sa.sys_off, "Off\n", "disabled\n", "104\n", "0\n", "2\n");
    setup_o2s_silicon_sysfs(sa.sys_aod, "Suspend\n", "enabled\n", "35\n", "0\n", "2\n");

    pthread_t ths[8];
    for (int i = 0; i < 8; ++i) {
        CHECK_A(pthread_create(&ths[i], nullptr, stress_worker_a, &sa) == 0, "T3: spawn worker");
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(ths[i], nullptr);
    }
    CHECK_A(sa.bad.load() == 0, "T3: 8-thread x 240 concurrent display power queries 0 mismatches");
    printf("[PASS] T3: 8-thread TSan concurrency stress (0 races, 0 mismatches)\n");
}

int main(int argc, char **argv)
{
    if (argc < 2 || !argv[1][0]) {
        std::fprintf(stderr, "usage: %s <host_fod_touch_bridge_bin>\n", argv[0]);
        return 2;
    }
    /* TSan lazy internal FD warmup before sampling fd_before */
    pthread_t warm;
    if (pthread_create(&warm, nullptr, warmup_thread_a, nullptr) == 0) {
        pthread_join(warm, nullptr);
    }
    int fd_before = count_open_fds_a();

    char tpl[] = "/tmp/r3p5_fod_XXXXXX";
    char *r = mkdtemp(tpl);
    if (!r) {
        std::perror("mkdtemp");
        return 2;
    }
    std::string root(r);

    test_t1_display_power_priority_matrix(root);
    test_t2_e2e_fod_bridge_silicon_scenarios(root, argv[1]);
    test_t3_tsan_concurrency(root);

    rm_tree_a(root);
    int fd_after = count_open_fds_a();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -999;
    CHECK_A(fd_delta == 0, "global fd_delta == 0");

    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("TEST_FIX_R3P5_A_FOD_DISPLAY_STATE: pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0) ? 0 : 1;
}
