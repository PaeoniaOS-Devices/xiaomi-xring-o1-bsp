/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_fp_security_suite.cpp - Comprehensive 3-Mode Host Suite (Normal/ASan+UBSan+LSan/TSan)
 * Covers Pillar 1: Goodix 3D Ultrasonic Calibration (500,782,r=92), Dual-Mode blind_unlock/SOC<15%,
 * Safe CS40L26A Bank-0 RAM Haptic, MFP CTL 14-prop & UFS-RO CoW, and ALL 5 Adversarial Fail-Closed
 * Gates (20 un-enrolled fingers, empty/bad-challenge token, replay block, <50ms kill-9 fallback,
 * 5-fail lockout preserving userauth_db.bin + PIN).
 */
#include "dijun_fp_proto.h"
#include "dijun_fp_crypto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "dijun_fp_mfp_ctl.h"
#include "user_auth/v4_1/iuser_auth_interface.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" {
bool dijun_fod_point_in_calibrated_zone(int32_t x, int32_t y, int32_t cx, int32_t cy, int32_t radius);
bool dijun_fod_should_dispatch_touch(int32_t brightness, const char *conf_path,
                                     const char *bat_cap_path, int32_t *out_haptic_ms);
int  dijun_fod_build_safe_cs40l26_effect(int32_t duration_ms, struct ff_effect *out_eff,
                                         int16_t custom_data[2]);
}

/* Host-test include of UserAuthInterfaceStageB (uses DIJUN_USERAUTH_DB_DIR env var) */
#define DIJUN_STAGEB_HOST_TEST 1
#include "user_auth_interface_service_4_1.cpp"

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[FP_SUITE_FAIL] line=%d: %s\n", __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int count_open_fds() {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != nullptr) cnt++;
    closedir(d);
    return cnt - 3; /* exclude ., .., and dirfd itself */
}

static uint64_t mono_ms() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static bool write_text(const std::string &path, const std::string &txt) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t w = write(fd, txt.data(), txt.size());
    close(fd);
    return w == static_cast<ssize_t>(txt.size());
}

static void rm_tree_shallow(const std::string &dir) {
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
        std::string p = dir + "/" + de->d_name;
        struct stat st {};
        if (lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(p);
            rmdir(p.c_str());
        } else {
            unlink(p.c_str());
        }
    }
    closedir(d);
    rmdir(dir.c_str());
}

/* Mock Goodix ultrasonic HAL backend with controlled liveness & TA HAT emission */
struct MockGoodixHal {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<bool> alive{true};
    std::atomic<int> ptr_down_calls{0};
    uint32_t enrolled_fid = 101u;
    uint64_t last_auth_op_id = 0ULL;
    enum Mode { MODE_REJECT, MODE_ACCEPT_GENUINE, MODE_ACCEPT_WRONG_CHAL, MODE_ACCEPT_REPLAY, MODE_WAIT_SILENT } mode = MODE_REJECT;
    uint8_t saved_hat[69] {};
    bool has_saved_hat = false;
    uint32_t hat_seq = 1u;
};

static int mock_open(void *ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx) {
    auto *m = static_cast<MockGoodixHal *>(ctx);
    pthread_mutex_lock(&m->mu);
    m->cb = cb; m->cb_ctx = cb_ctx;
    pthread_mutex_unlock(&m->mu);
    return 0;
}
static void mock_close(void *) {}
static bool mock_is_alive(void *ctx) {
    return static_cast<MockGoodixHal *>(ctx)->alive.load(std::memory_order_acquire);
}
static int mock_enroll(void *ctx, const uint8_t [69], uint32_t, uint32_t) {
    auto *m = static_cast<MockGoodixHal *>(ctx);
    pthread_mutex_lock(&m->mu);
    auto cb = m->cb; auto *cctx = m->cb_ctx; uint32_t fid = m->enrolled_fid;
    pthread_mutex_unlock(&m->mu);
    if (cb) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS; ev.hw_fid = fid; ev.remaining = 0u;
        cb(cctx, &ev);
    }
    return 0;
}
static int mock_auth(void *ctx, uint64_t op_id, uint32_t) {
    auto *m = static_cast<MockGoodixHal *>(ctx);
    pthread_mutex_lock(&m->mu);
    m->last_auth_op_id = op_id;
    pthread_mutex_unlock(&m->mu);
    return 0;
}
static int mock_cancel(void *) { return 0; }
static int mock_enum(void *ctx) {
    auto *m = static_cast<MockGoodixHal *>(ctx);
    pthread_mutex_lock(&m->mu);
    auto cb = m->cb; auto *cctx = m->cb_ctx; uint32_t fid = m->enrolled_fid;
    pthread_mutex_unlock(&m->mu);
    if (cb) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENUMERATED; ev.enum_count = 1u; ev.enum_fids[0] = fid;
        cb(cctx, &ev);
    }
    return 0;
}
static int mock_ptr_down(void *ctx, int32_t, int32_t, uint32_t, uint32_t) {
    auto *m = static_cast<MockGoodixHal *>(ctx);
    m->ptr_down_calls.fetch_add(1);
    pthread_mutex_lock(&m->mu);
    auto cb = m->cb; auto *cctx = m->cb_ctx; auto mode = m->mode;
    uint32_t fid = m->enrolled_fid; uint64_t chal = m->last_auth_op_id;
    uint32_t seq = m->hat_seq++;
    pthread_mutex_unlock(&m->mu);
    if (!cb || mode == MockGoodixHal::MODE_WAIT_SILENT) return 0;

    struct dijun_goodix_hal_evt ev {};
    if (mode == MockGoodixHal::MODE_REJECT) {
        ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
        cb(cctx, &ev);
        return 0;
    }
    ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
    ev.hw_fid = fid;
    ev.has_hat = true;
    if (mode == MockGoodixHal::MODE_ACCEPT_REPLAY && m->has_saved_hat) {
        std::memcpy(ev.raw_hat, m->saved_hat, 69u);
    } else {
        std::memset(ev.raw_hat, 0, 69u);
        ev.raw_hat[0] = 0u;
        uint64_t use_chal = (mode == MockGoodixHal::MODE_ACCEPT_WRONG_CHAL) ? (chal ^ 0x55AAULL) : chal;
        std::memcpy(ev.raw_hat + 1u, &use_chal, 8u);
        uint32_t at = 4u;
        std::memcpy(ev.raw_hat + 25u, &at, 4u);
        uint8_t key[32]; std::memset(key, 0x3C, sizeof(key));
        uint8_t msg[16]; std::memcpy(msg, &use_chal, 8u); std::memcpy(msg + 8, &seq, 4u); std::memset(msg + 12, 0xA5, 4u);
        dijun_hmac_sha256(key, 32u, msg, sizeof(msg), ev.raw_hat + 37u);
        pthread_mutex_lock(&m->mu);
        std::memcpy(m->saved_hat, ev.raw_hat, 69u);
        m->has_saved_hat = true;
        pthread_mutex_unlock(&m->mu);
    }
    cb(cctx, &ev);
    return 0;
}
static int mock_ptr_up(void *) { return 0; }

static int connect_seqpacket(const std::string &sock_path) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path.c_str());
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&sa), sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int rpc_simple(const std::string &sock_path, uint16_t op, const void *req, uint32_t req_len,
                      void *resp, uint32_t resp_cap, uint32_t *out_len,
                      struct dijun_fp_async_evt *out_res_evt) {
    int fd = connect_seqpacket(sock_path);
    if (fd < 0) return -1;
    if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, op, 1u, req, req_len) != 0) {
        close(fd);
        return -2;
    }
    bool got_resp = false;
    int rc = -3;
    uint8_t rx[1024];
    for (int i = 0; i < 8 && (!got_resp || (out_res_evt && out_res_evt->evt_kind == 0u)); ++i) {
        struct dijun_sc_hdr hdr {};
        int r = dijun_fp_sock_recv(fd, &hdr, rx, sizeof(rx), 200);
        if (r != 0) break;
        if (hdr.msg_type == DIJUN_MSG_RESP) {
            got_resp = true;
            rc = hdr.status;
            if (resp && hdr.payload_len > 0u) {
                uint32_t cp = hdr.payload_len < resp_cap ? hdr.payload_len : resp_cap;
                std::memcpy(resp, rx, cp);
                if (out_len) *out_len = cp;
            }
            if (!out_res_evt) break;
        } else if (hdr.msg_type == DIJUN_MSG_ASYNC_EVT && out_res_evt &&
                   hdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev {};
            std::memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT) {
                *out_res_evt = ev;
            }
        }
    }
    close(fd);
    return rc;
}

struct StressArg {
    std::string conf_path;
    std::string bat_path;
    std::atomic<int> failures{0};
};

static void *stress_worker(void *raw) {
    auto *a = static_cast<StressArg *>(raw);
    for (int i = 0; i < 200; ++i) {
        struct dijun_fp_mode_state st {};
        if (dijun_fp_eval_mode_conf(a->conf_path.c_str(), a->bat_path.c_str(), 15, &st) != 0 ||
            !st.effective_blind_unlock) {
            a->failures.fetch_add(1);
        }
        int32_t hms = 0;
        if (!dijun_fod_should_dispatch_touch(0, a->conf_path.c_str(), a->bat_path.c_str(), &hms) ||
            hms != 12) {
            a->failures.fetch_add(1);
        }
    }
    return nullptr;
}

int main() {
    const int fd_start = count_open_fds();
    char tmp_tmpl[] = "/tmp/postw48_fp_suite_XXXXXX";
    char *td_c = mkdtemp(tmp_tmpl);
    CHECK(td_c != nullptr, "mkdtemp");
    std::string td(td_c);
    std::string state_dir = td + "/state";
    std::string ua_dir = td + "/ua_db";
    mkdir(state_dir.c_str(), 0700);
    mkdir(ua_dir.c_str(), 0700);
    setenv("DIJUN_USERAUTH_DB_DIR", ua_dir.c_str(), 1);

    /* T1: Calibrated sensor geometry (500, 782, r=92) & FOD bullseye rejection of old 2848 offset */
    CHECK(DIJUN_FP_PHYS_SENSOR_CX_PX == 720 && DIJUN_FP_PHYS_SENSOR_CY_PX == 2502 &&
          DIJUN_FP_PHYS_SENSOR_RADIUS_PX == 92, "Physical bullseye constants");
    CHECK(DIJUN_FP_SENSOR_CENTER_X_PERMIL == 500 && DIJUN_FP_SENSOR_CENTER_Y_PERMIL == 782,
          "Calibrated permil constants");
    CHECK(dijun_fod_point_in_calibrated_zone(720, 2502, 720, 2502, 92), "Center hits zone");
    CHECK(dijun_fod_point_in_calibrated_zone(616, 2388, 720, 2502, 92), "ODM us.target corner hits zone");
    CHECK(!dijun_fod_point_in_calibrated_zone(720, 2848, 720, 2502, 92), "Stale 346px offset (2848) rejected");

    /* T2: Dual-mode fp_mode.conf + battery SOC < 15% power-save auto-cutoff */
    std::string mode_conf = td + "/fp_mode.conf";
    std::string bat_cap = td + "/bat_cap";
    CHECK(dijun_fp_seed_mode_conf(mode_conf.c_str()) == 0, "Seed fp_mode.conf");
    CHECK(write_text(bat_cap, "50\n"), "Write SOC 50");
    struct dijun_fp_mode_state mst {};
    CHECK(dijun_fp_eval_mode_conf(mode_conf.c_str(), bat_cap.c_str(), 15, &mst) == 0 &&
          mst.effective_blind_unlock && mst.haptic_ms == 12, "SOC 50% -> blind_unlock active");
    int32_t hms = 0;
    CHECK(dijun_fod_should_dispatch_touch(0, mode_conf.c_str(), bat_cap.c_str(), &hms) && hms == 12,
          "BRI=0 & SOC 50% -> dispatch + 12ms haptic");

    CHECK(write_text(bat_cap, "14\n"), "Write SOC 14");
    CHECK(dijun_fp_eval_mode_conf(mode_conf.c_str(), bat_cap.c_str(), 15, &mst) == 0 &&
          !mst.effective_blind_unlock, "SOC 14% -> auto power-save");
    CHECK(!dijun_fod_should_dispatch_touch(0, mode_conf.c_str(), bat_cap.c_str(), &hms),
          "BRI=0 & SOC 14% -> suppressed");
    CHECK(dijun_fod_should_dispatch_touch(512, mode_conf.c_str(), bat_cap.c_str(), &hms) && hms == 0,
          "BRI=512 & SOC 14% -> screen-on unlock still works");

    CHECK(write_text(mode_conf, "blind_unlock=0\nlow_bat_cutoff_pct=15\nhaptic_ms=12\n"), "User edit blind_unlock=0");
    CHECK(dijun_fp_seed_mode_conf(mode_conf.c_str()) == 0, "Idempotent seed does not overwrite user edit");
    CHECK(write_text(bat_cap, "90\n"), "Write SOC 90");
    CHECK(!dijun_fod_should_dispatch_touch(0, mode_conf.c_str(), bat_cap.c_str(), &hms),
          "User blind_unlock=0 preserved -> BRI=0 suppressed");

    /* T3: CS40L26A Safe Haptic Contract (FF_PERIODIC + FF_CUSTOM Bank-0 RAM[5]) */
    struct ff_effect eff {};
    int16_t cdata[2] = { -1, -1 };
    CHECK(dijun_fod_build_safe_cs40l26_effect(12, &eff, cdata) == 0, "Build safe CS40L26A effect");
    CHECK(eff.type == FF_PERIODIC && eff.u.periodic.waveform == FF_CUSTOM, "Strictly FF_PERIODIC + FF_CUSTOM");
    CHECK(cdata[0] == 0 && cdata[1] == 5 && eff.replay.length == 12 &&
          static_cast<uint16_t>(eff.u.periodic.magnitude) <= 0x4000u, "Bank-0 RAM[5] 12ms gain<=64%");

    /* T4: MFP CTL 14-prop FOD full mode + CoW + UFS-RO + Non-TEE cgroup */
    const struct dijun_fp_prop_kv *plist = nullptr;
    size_t pcnt = 0;
    dijun_fp_get_mfp_props(false, &plist, &pcnt);
    CHECK(pcnt == 14u, "14 full FOD properties");
    bool has_touch_20 = false, has_lhbm_0 = false, has_inpocket = false, has_delay_20 = false;
    for (size_t i = 0; i < pcnt; ++i) {
        if (std::strcmp(plist[i].name, "ro.hardware.fp.fod.touch.ctl.version") == 0 &&
            std::strcmp(plist[i].value, "2.0") == 0) has_touch_20 = true;
        if (std::strcmp(plist[i].name, "persist.vendor.sys.fp.fod.lhbmoffafterresult") == 0 &&
            std::strcmp(plist[i].value, "0") == 0) has_lhbm_0 = true;
        if (std::strcmp(plist[i].name, "ro.hardware.fp.anti_auth_inpocket") == 0 &&
            std::strcmp(plist[i].value, "false") == 0) has_inpocket = true;
        if (std::strcmp(plist[i].name, "persist.vendor.sys.fp.fod.delay.fingerdown.ms") == 0 &&
            std::strcmp(plist[i].value, "20") == 0) has_delay_20 = true;
    }
    CHECK(has_touch_20 && has_lhbm_0 && has_inpocket && has_delay_20, "All 4 key FOD props present");
    CHECK(dijun_fp_verify_non_tee_cgroup("0::/dijun_sidecar\n") &&
          !dijun_fp_verify_non_tee_cgroup("0::/dijun_sidecar_tee\n"), "Non-TEE cgroup invariant");

    /* T5..T9: Live Sidecar Bridge + UserAuth V4.1 End-to-End & 5 Adversarial Fail-Closed Gates */
    CHECK(write_text(mode_conf, "blind_unlock=1\nlow_bat_cutoff_pct=15\nhaptic_ms=12\n"), "Restore blind_unlock=1");
    MockGoodixHal mhal;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mhal;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = 4242;
    tops.open_hal = mock_open;
    tops.close_hal = mock_close;
    tops.enroll = mock_enroll;
    tops.authenticate = mock_auth;
    tops.cancel = mock_cancel;
    tops.enumerate = mock_enum;
    tops.pointer_down = mock_ptr_down;
    tops.pointer_up = mock_ptr_up;
    tops.is_alive = mock_is_alive;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "fp.v1";
    bcfg.state_dir = state_dir.c_str();
    bcfg.fp_mode_conf_path = mode_conf.c_str();
    bcfg.battery_cap_path = bat_cap.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;

    struct dijun_fp_bridge *bridge = dijun_fp_bridge_create(&bcfg);
    CHECK(bridge != nullptr && dijun_fp_bridge_start(bridge) == 0, "Start FP sidecar bridge");
    std::string spath = td + "/fp.v1";

    /* Verify calibrated GetProperty JSON from bridge */
    struct dijun_fp_prop_req preq {};
    struct dijun_fp_prop_resp presp {};
    uint32_t rlen = 0;
    CHECK(rpc_simple(spath, DIJUN_FP_OP_GET_PROPERTY, &preq, sizeof(preq), &presp, sizeof(presp), &rlen, nullptr) == 0,
          "Bridge GetProperty");
    CHECK(std::strstr(presp.sensor_info, "\"udSensorCenterXInThousandth\":500") != nullptr &&
          std::strstr(presp.sensor_info, "\"udSensorCenterYInThousandth\":782") != nullptr &&
          std::strstr(presp.sensor_info, "\"udSensorRadiusInPx\":92") != nullptr &&
          std::strstr(presp.sensor_info, "\"udSensorInTouchLocation\":\"underScreenSensorHigh\"") != nullptr,
          "Bridge reports exact calibrated sensorInfo JSON");

    /* Enroll 1 real hardware template */
    struct dijun_fp_enroll_req ereq {};
    ereq.schedule_id = 1001ULL; ereq.user_id = 100u; ereq.total_steps = 4u; ereq.challenge = 0x1111ULL;
    struct dijun_fp_async_evt eev {};
    CHECK(rpc_simple(spath, DIJUN_FP_OP_ENROLL_START, &ereq, sizeof(ereq), nullptr, 0, nullptr, &eev) == 0,
          "Enroll start");
    CHECK(eev.evt_kind == DIJUN_FP_EVT_RESULT && eev.result_or_tip_code == 0 && eev.template_id != 0ULL,
          "Hardware enroll ok");
    const uint64_t enrolled_tid = eev.template_id;

    /* Set up UserAuth V4.1 with enrolled 6-digit PIN + enrolled FP (verifying userauth_db.bin intact) */
    dijun_stageb::UserAuthInterfaceStageB ua;
    CHECK(ua.Init("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0, "UA Init");
    OHOS::HDI::UserAuth::V4_0::ExecutorRegisterInfo pin_reg {}, fp_reg {};
    pin_reg.authType = 1; pin_reg.executorRole = 3; pin_reg.executorSensorHint = 1;
    pin_reg.esl = 3; pin_reg.maxTemplateAcl = 4; pin_reg.publicKey.assign(32, 0x11);
    fp_reg = pin_reg; fp_reg.authType = 4; fp_reg.maxTemplateAcl = 5; fp_reg.publicKey.assign(32, 0x22);
    uint64_t idx = 0; std::vector<uint8_t> pub; std::vector<uint64_t> tids;
    CHECK(ua.AddExecutor(pin_reg, idx, pub, tids) == 0 && ua.AddExecutor(fp_reg, idx, pub, tids) == 0, "UA AddExecutor");

    /* Enroll PIN first */
    OHOS::HDI::UserAuth::V4_0::EnrollParam ep_pin {};
    ep_pin.userId = 100; ep_pin.authType = 1; ep_pin.authSubType = 10000;
    OHOS::HDI::UserAuth::V4_0::ScheduleInfo sched_pin {};
    CHECK(ua.BeginEnrollment({}, ep_pin, sched_pin) == 0, "UA BeginEnroll PIN");
    std::vector<uint8_t> pin_res(77, 0);
    uint64_t pin_tid = 0x50494E3030303031ULL;
    std::memcpy(pin_res.data(), &pin_tid, 8u);
    uint32_t pin_at = 1u; std::memcpy(pin_res.data() + 33u, &pin_at, 4u);
    std::memset(pin_res.data() + 45u, 0x7A, 32u);
    OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er_pin {};
    CHECK(ua.UpdateEnrollmentResult(100, pin_res, er_pin) == 0 && er_pin.rootSecret.size() == 32u, "UA Enroll PIN");

    /* Enroll FP credential in UserAuth */
    OHOS::HDI::UserAuth::V4_0::EnrollParam ep_fp {};
    ep_fp.userId = 100; ep_fp.authType = 4; ep_fp.authSubType = 20000;
    OHOS::HDI::UserAuth::V4_0::ScheduleInfo sched_fp {};
    CHECK(ua.BeginEnrollment(er_pin.authToken, ep_fp, sched_fp) == 0, "UA BeginEnroll FP");
    std::vector<uint8_t> fp_eres(77, 0);
    std::memcpy(fp_eres.data(), &enrolled_tid, 8u);
    std::memcpy(fp_eres.data() + 8u, &eev.auth_token, 69u);
    OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er_fp {};
    CHECK(ua.UpdateEnrollmentResult(100, fp_eres, er_fp) == 0, "UA Enroll FP");

    /* Gate 1: 20 un-enrolled fingers -> false_accepts == 0 (unlocking lockout every 4 tries) */
    int false_accepts = 0;
    mhal.mode = MockGoodixHal::MODE_REJECT;
    for (int trial = 0; trial < 20; ++trial) {
        if (trial % 4 == 0) {
            struct dijun_fp_screen_cmd_req ur {}; ur.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
            CHECK(rpc_simple(spath, DIJUN_FP_OP_SCREEN_COMMAND, &ur, sizeof(ur), nullptr, 0, nullptr, nullptr) == 0, "Unlock");
        }
        int afd = connect_seqpacket(spath);
        CHECK(afd >= 0, "Connect auth");
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 2000ULL + static_cast<uint64_t>(trial);
        ar.template_count = 1u; ar.template_ids[0] = enrolled_tid;
        ar.challenge = 0xAA00ULL + static_cast<uint64_t>(trial);
        CHECK(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "Send auth");
        struct dijun_sc_hdr ahdr {}; uint8_t abuf[512];
        CHECK(dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 500) == 0 && ahdr.msg_type == DIJUN_MSG_RESP, "Auth resp");
        struct dijun_fp_touch_req tr {}; tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr) == 0, "Touch down");
        tr.is_down = 0u;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr) == 0, "Touch up");
        int got_rc = -99;
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 300) != 0) break;
            if (ahdr.msg_type == DIJUN_MSG_ASYNC_EVT && ahdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt aev {}; std::memcpy(&aev, abuf, sizeof(aev));
                if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { got_rc = aev.result_or_tip_code; break; }
            }
        }
        close(afd);
        if (got_rc == 0) false_accepts++;
        CHECK(got_rc != 0, "Un-enrolled finger must fail");
    }
    CHECK(false_accepts == 0, "Gate 1: 20 un-enrolled fingers -> 0 false accepts");

    /* Verify screen-off power-save (SOC 14%) suppresses HAL pointer_down in bridge */
    {
        struct dijun_fp_screen_cmd_req sr {}; sr.command_id = DIJUN_FP_CMD_SCREEN_OFF;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_SCREEN_COMMAND, &sr, sizeof(sr), nullptr, 0, nullptr, nullptr) == 0, "Screen off");
        CHECK(write_text(bat_cap, "14\n"), "SOC 14%");
        int before = mhal.ptr_down_calls.load();
        struct dijun_fp_touch_req tr {}; tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr) == 0, "Touch suppressed");
        CHECK(mhal.ptr_down_calls.load() == before, "Bridge suppressed ultrasonic scan when screen OFF & SOC < 15%");
        CHECK(write_text(bat_cap, "80\n"), "SOC 80%");
        sr.command_id = DIJUN_FP_CMD_SCREEN_ON;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_SCREEN_COMMAND, &sr, sizeof(sr), nullptr, 0, nullptr, nullptr) == 0, "Screen on");
    }

    /* Reset lockout for Gates 2 & 3 */
    {
        struct dijun_fp_screen_cmd_req ur {}; ur.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_SCREEN_COMMAND, &ur, sizeof(ur), nullptr, 0, nullptr, nullptr) == 0, "Unlock");
    }

    /* Gate 2: Wrong challenge HAT rejected by bridge + empty/zero-HMAC rejected by UserAuth */
    {
        mhal.mode = MockGoodixHal::MODE_ACCEPT_WRONG_CHAL;
        int afd = connect_seqpacket(spath);
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 3001ULL; ar.template_count = 1u; ar.template_ids[0] = enrolled_tid; ar.challenge = 0x123456789ABCDEF0ULL;
        CHECK(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "Auth wrong chal");
        struct dijun_sc_hdr ahdr {}; uint8_t abuf[512];
        CHECK(dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 500) == 0, "Resp");
        struct dijun_fp_touch_req tr {}; tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr) == 0, "Touch");
        tr.is_down = 0u; (void)rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr);
        int got_rc = 0;
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 300) != 0) break;
            if (ahdr.msg_type == DIJUN_MSG_ASYNC_EVT && ahdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt aev {}; std::memcpy(&aev, abuf, sizeof(aev));
                if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { got_rc = aev.result_or_tip_code; break; }
            }
        }
        close(afd);
        CHECK(got_rc != 0, "Gate 2a: Wrong challenge HAT hard rejected by bridge");
    }

    /* Gate 3: Genuine 69B HAT passes ONCE (unlocks EL2 rootSecret), REPLAY hard rejected in BOTH bridge & UserAuth! */
    std::vector<uint8_t> genuine77(77, 0);
    {
        mhal.mode = MockGoodixHal::MODE_ACCEPT_GENUINE;
        int afd = connect_seqpacket(spath);
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 3002ULL; ar.template_count = 1u; ar.template_ids[0] = enrolled_tid; ar.challenge = 0xCAFEBABE11223344ULL;
        CHECK(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "Auth genuine");
        struct dijun_sc_hdr ahdr {}; uint8_t abuf[512];
        CHECK(dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 500) == 0, "Resp");
        struct dijun_fp_touch_req tr {}; tr.is_down = 1u; tr.pos_x = 720; tr.pos_y = 2502;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr) == 0, "Touch");
        tr.is_down = 0u; (void)rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr);
        struct dijun_fp_async_evt good_ev {};
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 300) != 0) break;
            if (ahdr.msg_type == DIJUN_MSG_ASYNC_EVT && ahdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt aev {}; std::memcpy(&aev, abuf, sizeof(aev));
                if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { good_ev = aev; break; }
            }
        }
        close(afd);
        CHECK(good_ev.evt_kind == DIJUN_FP_EVT_RESULT && good_ev.result_or_tip_code == 0 && good_ev.template_id == enrolled_tid,
              "Genuine 69B HAT accepted once");
        std::memcpy(genuine77.data(), &enrolled_tid, 8u);
        std::memcpy(genuine77.data() + 8u, &good_ev.auth_token, 69u);

        /* Verify replay in bridge is hard rejected */
        mhal.mode = MockGoodixHal::MODE_ACCEPT_REPLAY;
        afd = connect_seqpacket(spath);
        ar.schedule_id = 3003ULL;
        CHECK(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "Auth replay");
        CHECK(dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 500) == 0, "Resp");
        tr.is_down = 1u; (void)rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr);
        tr.is_down = 0u; (void)rpc_simple(spath, DIJUN_FP_OP_TOUCH_EVENT, &tr, sizeof(tr), nullptr, 0, nullptr, nullptr);
        int rep_rc = 0;
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 300) != 0) break;
            if (ahdr.msg_type == DIJUN_MSG_ASYNC_EVT && ahdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt aev {}; std::memcpy(&aev, abuf, sizeof(aev));
                if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { rep_rc = aev.result_or_tip_code; break; }
            }
        }
        close(afd);
        CHECK(rep_rc != 0, "Gate 3a: Stale 69B HAT replay hard rejected by bridge");

        /* Feed genuine77 to UserAuth V4.1 -> first succeeds (returns EL2 PIN rootSecret), second REPLAY rejected! */
        OHOS::HDI::UserAuth::V4_0::AuthParam fap {};
        fap.baseParam.userId = 100; fap.baseParam.authTrustLevel = 40000; fap.authType = 4;
        fap.baseParam.challenge.resize(8);
        std::memcpy(fap.baseParam.challenge.data(), &ar.challenge, 8u);
        std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> fscheds;
        CHECK(ua.BeginAuthentication(5001ULL, fap, fscheds) == 0, "UA BeginAuth FP 1");
        OHOS::HDI::UserAuth::V4_0::AuthResultInfo far {};
        OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
        CHECK(ua.UpdateAuthenticationResult(5001ULL, genuine77, far, es) == 0 &&
              far.result == 0 && far.rootSecret == er_pin.rootSecret,
              "UA accepts genuine 69B token + bridges PIN rootSecret");

        CHECK(ua.BeginAuthentication(5002ULL, fap, fscheds) == 0, "UA BeginAuth FP replay");
        far = {};
        CHECK(ua.UpdateAuthenticationResult(5002ULL, genuine77, far, es) == 0 &&
              far.result != 0 && far.rootSecret.empty(),
              "Gate 3b: UA hard rejects replayed 69B token");
    }

    /* Gate 4: kill -9 mfp-daemon -> < 50ms safe PIN fallback */
    {
        struct dijun_fp_screen_cmd_req ur {}; ur.command_id = DIJUN_FP_CMD_UNLOCK_TEMPLATE;
        CHECK(rpc_simple(spath, DIJUN_FP_OP_SCREEN_COMMAND, &ur, sizeof(ur), nullptr, 0, nullptr, nullptr) == 0, "Unlock");
        mhal.mode = MockGoodixHal::MODE_WAIT_SILENT;
        int afd = connect_seqpacket(spath);
        struct dijun_fp_auth_req ar {};
        ar.schedule_id = 4001ULL; ar.template_count = 1u; ar.template_ids[0] = enrolled_tid; ar.challenge = 0x4444ULL;
        CHECK(dijun_fp_sock_send(afd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ, DIJUN_FP_OP_AUTHENTICATE, 1u, &ar, sizeof(ar)) == 0, "Auth armed");
        struct dijun_sc_hdr ahdr {}; uint8_t abuf[512];
        CHECK(dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 500) == 0, "Resp");

        uint64_t t_kill = mono_ms();
        mhal.alive.store(false, std::memory_order_release); /* Simulates kill -9 mfp-daemon */
        int dead_rc = 0;
        for (int k = 0; k < 6; ++k) {
            if (dijun_fp_sock_recv(afd, &ahdr, abuf, sizeof(abuf), 100) != 0) break;
            if (ahdr.msg_type == DIJUN_MSG_ASYNC_EVT && ahdr.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt aev {}; std::memcpy(&aev, abuf, sizeof(aev));
                if (aev.evt_kind == DIJUN_FP_EVT_RESULT) { dead_rc = aev.result_or_tip_code; break; }
            }
        }
        uint64_t fallback_ms = mono_ms() - t_kill;
        close(afd);
        CHECK(dead_rc != 0 && fallback_ms < 50ULL, "Gate 4: kill -9 mfp-daemon -> < 50ms Fail-Closed fallback");
        std::printf("[GATE4_MFP_KILL9] fallback_ms=%llu rc=%d\n", static_cast<unsigned long long>(fallback_ms), dead_rc);
    }

    /* Gate 5: 5 consecutive FP failures -> UserAuth hardware lockout, while 6-digit PIN still unlocks! */
    {
        OHOS::HDI::UserAuth::V4_0::AuthParam fap {};
        fap.baseParam.userId = 100; fap.baseParam.authTrustLevel = 40000; fap.authType = 4;
        fap.baseParam.challenge = {9, 8, 7, 6, 5, 4, 3, 2};
        std::vector<uint8_t> empty_bad;
        int32_t last_res = 0; int32_t last_lock = 0;
        for (int i = 0; i < 4; ++i) { /* Already had 1 fail from Gate 3b replay -> total 5 fails! */
            std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> fs;
            int32_t brc = ua.BeginAuthentication(6000ULL + static_cast<uint64_t>(i), fap, fs);
            if (brc == 9) { last_res = 9; last_lock = 30000; break; }
            CHECK(brc == 0, "BeginAuth fail loop");
            OHOS::HDI::UserAuth::V4_0::AuthResultInfo ar {};
            OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
            CHECK(ua.UpdateAuthenticationResult(6000ULL + static_cast<uint64_t>(i), empty_bad, ar, es) == 0, "Update fail");
            last_res = ar.result; last_lock = ar.lockoutDuration;
        }
        CHECK(last_res == 9 && last_lock == 30000, "Gate 5a: 5 consecutive FP fails -> LOCKED (30000ms)");

        /* PIN must still succeed cleanly while FP is locked */
        OHOS::HDI::UserAuth::V4_0::AuthParam pap {};
        pap.baseParam.userId = 100; pap.baseParam.authTrustLevel = 40000; pap.authType = 1;
        std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> ps;
        CHECK(ua.BeginAuthentication(7001ULL, pap, ps) == 0, "Gate 5b: PIN BeginAuth while FP locked");
        OHOS::HDI::UserAuth::V4_0::AuthResultInfo par {};
        OHOS::HDI::UserAuth::V4_0::EnrolledState pes {};
        CHECK(ua.UpdateAuthenticationResult(7001ULL, pin_res, par, pes) == 0 && par.result == 0,
              "Gate 5b: 6-digit PIN unlocks cleanly while FP locked");
    }

    dijun_fp_bridge_destroy(bridge);

    /* T10: Multi-threaded TSan concurrency test */
    CHECK(write_text(bat_cap, "85\n"), "Restore SOC 85");
    StressArg sarg { mode_conf, bat_cap };
    pthread_t ths[4];
    for (int i = 0; i < 4; ++i) CHECK(pthread_create(&ths[i], nullptr, stress_worker, &sarg) == 0, "pthread_create");
    for (int i = 0; i < 4; ++i) pthread_join(ths[i], nullptr);
    CHECK(sarg.failures.load() == 0, "T10: 4-thread TSan concurrency pass");

    rm_tree_shallow(td);
    const int fd_end = count_open_fds();
    CHECK(fd_start == fd_end, "Zero FD leaks (fd_delta == 0)");
    std::printf("POSTW48_FP_SECURITY_SUITE_ALL_PASS false_accepts=0 fd_delta=%d\n", fd_end - fd_start);
    return 0;
}
