// SPDX-License-Identifier: Apache-2.0
// test_w49f_t5_fp_cancel_suite.cpp -- Track 5 Fingerprint & UserAuth 3-Mode Host Suite
// Verifies:
//   1. GoodixUltrasonicExecutorImpl cold-boot 12s elastic reconnect + deferred SetCachedTemplates &
//      SendCommand flush when fp.v1 comes online after VDI initialization (eliminates lost authType=4).
//   2. dijun_fod_touch_bridge + dijun_fp_sidecar_bridge first-time enrollment (enrolled_count == 0)
//      enabling Touch_Fod_Enable=1 via DIJUN_FP_FW_FLAG_ACTIVE_OP | DIJUN_FP_FW_FLAG_ENROLL_OP, plus
//      screen-on active session CS40L26A Bank-0 RAM[5] micro-vibration & --ready-file daemon lifecycle.
//   3. UserAuth V4.1 bidirectional CancelEnrollment vs UpdateEnrollmentResult race closure (rc=0,
//      eliminating rc=8 / 12300109) with 100% Fail-Closed guarantee (ZERO credential/token minted on cancel)
//      + 4-thread TSan concurrency stress & zero FD leak.

#include "dijun_fp_proto.h"
#include "dijun_fp_crypto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "useriam_fp_v2_0.h"
#include "user_auth/v4_1/iuser_auth_interface.h"

#define DIJUN_STAGEB_HOST_TEST 1
#include "user_auth_interface_service_4_1.cpp"

#include <atomic>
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

extern "C" OHOS::HDI::FingerprintAuth::V2_0::IFingerprintAuthInterface *
FingerprintAuthInterfaceImplGetInstance(void);

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[W49F_FP_FAIL] line=%d: %s\n", __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

namespace {

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = ::dirfd(d);
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    ::closedir(d);
    return cnt;
}

bool WriteText(const std::string &path, const std::string &txt)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t wr = ::write(fd, txt.data(), txt.size());
    ::close(fd);
    return wr == static_cast<ssize_t>(txt.size());
}

std::string ReadText(const std::string &path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[512] {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return "";
    buf[n] = '\0';
    return std::string(buf);
}

void CleanTree(const std::string &dir)
{
    DIR *d = ::opendir(dir.c_str());
    if (!d) return;
    struct dirent *de = nullptr;
    while ((de = ::readdir(d)) != nullptr) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
        std::string p = dir + "/" + de->d_name;
        struct stat st {};
        if (::lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            CleanTree(p);
            ::rmdir(p.c_str());
        } else {
            ::unlink(p.c_str());
        }
    }
    ::closedir(d);
    ::rmdir(dir.c_str());
}

/* Build OHOS UserIam Attributes TLV buffer (uint32 tag, uint32 len, value...) */
void AppendAttrI32(std::vector<uint8_t> &buf, uint32_t tag, int32_t v)
{
    uint32_t len = 4U;
    uint8_t hdr[8];
    std::memcpy(hdr, &tag, 4U);
    std::memcpy(hdr + 4U, &len, 4U);
    buf.insert(buf.end(), hdr, hdr + 8U);
    uint8_t val[4];
    std::memcpy(val, &v, 4U);
    buf.insert(buf.end(), val, val + 4U);
}

void AppendAttrU64(std::vector<uint8_t> &buf, uint32_t tag, uint64_t v)
{
    uint32_t len = 8U;
    uint8_t hdr[8];
    std::memcpy(hdr, &tag, 4U);
    std::memcpy(hdr + 4U, &len, 4U);
    buf.insert(buf.end(), hdr, hdr + 8U);
    uint8_t val[8];
    std::memcpy(val, &v, 8U);
    buf.insert(buf.end(), val, val + 8U);
}

std::vector<uint8_t> BuildCancelTlv(uint64_t scheduleId, int32_t authType = 4)
{
    /* ATTR_RESULT_CODE = 100001 (int32 = 2 CANCELED), ATTR_SCHEDULE_ID = 100020 (uint64), ATTR_AUTH_TYPE = 100024 */
    std::vector<uint8_t> inner;
    AppendAttrI32(inner, 100001U, 2);
    AppendAttrU64(inner, 100020U, scheduleId);
    AppendAttrI32(inner, 100024U, authType);
    /* Wrap inside ATTR_DATA (100029) or root Attributes (100000) supported by UnwrapAttributesScheduleResult */
    return inner;
}

std::vector<uint8_t> BuildValidAuthHat77(uint64_t templateId, uint64_t challenge, uint32_t tokenType, uint8_t seed)
{
    std::vector<uint8_t> p(77U, 0U);
    std::memcpy(p.data(), &templateId, 8U);
    uint8_t *ht = p.data() + 8U;
    ht[0] = 0U; /* version */
    std::memcpy(ht + 1U, &challenge, 8U);
    uint64_t uid64 = 100ULL;
    std::memcpy(ht + 9U, &uid64, 8U);
    uint64_t aid = 0x1122334455667788ULL;
    std::memcpy(ht + 17U, &aid, 8U);
    std::memcpy(ht + 25U, &tokenType, 4U);
    uint64_t ts = 987654ULL;
    std::memcpy(ht + 29U, &ts, 8U);
    for (size_t i = 0; i < 32U; ++i) {
        ht[37U + i] = static_cast<uint8_t>((seed + i * 11U) ^ 0x5AU);
    }
    return p;
}

struct InteractiveHalMock {
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<int> ptr_down_cnt{0};
    std::atomic<int> enroll_cnt{0};
    std::atomic<int> auth_cnt{0};
    std::atomic<int> cancel_cnt{0};
    std::atomic<bool> auth_emit_early_fail{false};
};

int MockOpen(void *ctx, dijun_goodix_hal_evt_cb cb, void *cb_ctx)
{
    auto *m = static_cast<InteractiveHalMock *>(ctx);
    std::lock_guard<std::mutex> lk(m->mu);
    m->cb = cb;
    m->cb_ctx = cb_ctx;
    return 0;
}
void MockClose(void *) {}
bool MockAlive(void *) { return true; }
int MockEnroll(void *ctx, const uint8_t[69], uint32_t, uint32_t)
{
    /* Wait for actual finger pointer_down instead of instant completion so active_op stays live! */
    static_cast<InteractiveHalMock *>(ctx)->enroll_cnt.fetch_add(1);
    return 0;
}
int MockAuth(void *ctx, uint64_t, uint32_t)
{
    auto *m = static_cast<InteractiveHalMock *>(ctx);
    m->auth_cnt.fetch_add(1, std::memory_order_acq_rel);
    if (m->auth_emit_early_fail.load(std::memory_order_acquire)) {
        dijun_goodix_hal_evt_cb cb = nullptr;
        void *cctx = nullptr;
        {
            std::lock_guard<std::mutex> lk(m->mu);
            cb = m->cb;
            cctx = m->cb_ctx;
        }
        if (cb) {
            struct dijun_goodix_hal_evt ev {};
            ev.type = DIJUN_GHAL_EVT_ERROR;
            ev.code = 1; /* generic failure -> emits OnResult immediately during start handshake */
            cb(cctx, &ev);
        }
    }
    return 0;
}
int MockCancel(void *ctx)
{
    static_cast<InteractiveHalMock *>(ctx)->cancel_cnt.fetch_add(1);
    return 0;
}
int MockEnum(void *ctx)
{
    auto *m = static_cast<InteractiveHalMock *>(ctx);
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cctx = nullptr;
    {
        std::lock_guard<std::mutex> lk(m->mu);
        cb = m->cb;
        cctx = m->cb_ctx;
    }
    if (cb) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENUMERATED;
        ev.enum_count = 0u; /* Zero enrolled templates on fresh /data! */
        cb(cctx, &ev);
    }
    return 0;
}
int MockPtrDown(void *ctx, int32_t, int32_t, uint32_t, uint32_t)
{
    auto *m = static_cast<InteractiveHalMock *>(ctx);
    m->ptr_down_cnt.fetch_add(1);
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cctx = nullptr;
    {
        std::lock_guard<std::mutex> lk(m->mu);
        cb = m->cb;
        cctx = m->cb_ctx;
    }
    if (cb) {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = 201u;
        ev.remaining = 3u; /* Step 1 of 4 -> progress without finishing */
        cb(cctx, &ev);
    }
    return 0;
}
int MockPtrUp(void *) { return 0; }

class DummyVdiCb final : public OHOS::HDI::FingerprintAuth::V2_0::IExecutorCallback {
public:
    std::mutex mu;
    int last_rc = -99;
    int tips_cnt = 0;
    int32_t OnResult(int32_t result, const std::vector<uint8_t> &) override
    {
        std::lock_guard<std::mutex> lk(mu);
        last_rc = result;
        return 0;
    }
    int32_t OnTip(int32_t, const std::vector<uint8_t> &) override
    {
        std::lock_guard<std::mutex> lk(mu);
        tips_cnt++;
        return 0;
    }
    int32_t OnMessage(int32_t, const std::vector<uint8_t> &) override { return 0; }
};

struct DelayedBridgeStartArg {
    struct dijun_fp_bridge *bridge;
    std::atomic<int> start_rc{-1};
};

void *DelayedBridgeStarter(void *raw)
{
    auto *a = static_cast<DelayedBridgeStartArg *>(raw);
    ::usleep(220000); /* 220ms simulated Sidecar cold-boot delay */
    a->start_rc.store(dijun_fp_bridge_start(a->bridge), std::memory_order_release);
    return nullptr;
}

struct CancelRaceStressArg {
    dijun_stageb::UserAuthInterfaceStageB *ua;
    std::vector<uint8_t> pin_token;
    int base_uid;
    std::atomic<int> errors{0};
};

void *CancelRaceWorker(void *raw)
{
    auto *a = static_cast<CancelRaceStressArg *>(raw);
    for (int iter = 0; iter < 40; ++iter) {
        int32_t uid = a->base_uid;
        OHOS::HDI::UserAuth::V4_0::EnrollParam ep {};
        ep.userId = uid;
        ep.authType = 4;
        ep.authSubType = 20000;
        OHOS::HDI::UserAuth::V4_0::ScheduleInfo sched {};
        if (a->ua->BeginEnrollment(a->pin_token, ep, sched) != 0) {
            a->errors.fetch_add(1);
            continue;
        }
        std::vector<uint8_t> ctlv = BuildCancelTlv(sched.scheduleId);
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo out_info {};
        if ((iter & 1) == 0) {
            /* CancelEnrollment first, then VDI OnResult(2) */
            if (a->ua->CancelEnrollment(uid) != 0) a->errors.fetch_add(1);
            int32_t urc = a->ua->UpdateEnrollmentResult(uid, ctlv, out_info);
            if (urc != 0 || out_info.credentialId != 0ULL || !out_info.authToken.empty()) {
                a->errors.fetch_add(1);
            }
        } else {
            /* VDI OnResult(2) first, then CancelEnrollment */
            int32_t urc = a->ua->UpdateEnrollmentResult(uid, ctlv, out_info);
            if (urc != 0 || out_info.credentialId != 0ULL || !out_info.authToken.empty()) {
                a->errors.fetch_add(1);
            }
            if (a->ua->CancelEnrollment(uid) != 0) a->errors.fetch_add(1);
        }
    }
    return nullptr;
}

struct AuthCancelRaceStressArg {
    dijun_stageb::UserAuthInterfaceStageB *ua;
    int32_t uid;
    uint32_t worker_id;
    std::atomic<int> errors{0};
};

void *AuthCancelRaceWorker(void *raw)
{
    auto *a = static_cast<AuthCancelRaceStressArg *>(raw);
    for (int iter = 0; iter < 40; ++iter) {
        uint64_t ctxId = (static_cast<uint64_t>(a->worker_id + 10U) << 32U) | static_cast<uint64_t>(iter + 1);
        OHOS::HDI::UserAuth::V4_1::AuthParamExt ap {};
        ap.baseParam.userId = a->uid;
        ap.baseParam.authTrustLevel = 40000U;
        ap.baseParam.challenge.resize(8U);
        uint64_t chal = 0xAA55000000000000ULL ^ ctxId;
        std::memcpy(ap.baseParam.challenge.data(), &chal, 8U);
        ap.authType = OHOS::HDI::UserAuth::V4_0::AuthType::PIN;
        std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> scheds;
        if (a->ua->BeginAuthenticationExt(ctxId, ap, scheds) != 0 || scheds.empty()) {
            a->errors.fetch_add(1);
            continue;
        }
        OHOS::HDI::UserAuth::V4_0::AuthResultInfo ainfo {};
        OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
        if ((iter & 1) == 0) {
            /* CancelAuthentication first (moves to tombstone), then empty scheduleResult */
            if (a->ua->CancelAuthentication(ctxId) != 0) a->errors.fetch_add(1);
            std::vector<uint8_t> emptyRes;
            int32_t urc = a->ua->UpdateAuthenticationResult(ctxId, emptyRes, ainfo, es);
            if (urc != 0 || ainfo.result != dijun_stageb::kResultCanceled ||
                ainfo.remainAttempts != dijun_stageb::kMaxPinAttempts ||
                !ainfo.token.empty() || !ainfo.rootSecret.empty()) {
                a->errors.fetch_add(1);
            }
        } else {
            /* VDI OnResult(CANCELED=2) arrives first, then CancelAuthentication */
            std::vector<uint8_t> ctlv = BuildCancelTlv(scheds[0].scheduleId, 1);
            int32_t urc = a->ua->UpdateAuthenticationResult(ctxId, ctlv, ainfo, es);
            if (urc != 0 || ainfo.result != dijun_stageb::kResultCanceled ||
                ainfo.remainAttempts != dijun_stageb::kMaxPinAttempts ||
                !ainfo.token.empty() || !ainfo.rootSecret.empty()) {
                a->errors.fetch_add(1);
            }
            if (a->ua->CancelAuthentication(ctxId) != 0) a->errors.fetch_add(1);
        }
    }
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    CHECK(argc >= 2, "Usage: test_w49f_t5_fp_cancel_suite <host_fod_touch_bridge_bin>");
    const char *fod_bin = argv[1];
    const int fd_before = CountOpenFds();

    const char *tmp_base = std::getenv("DIJUN_TEST_TMPDIR");
    std::string tmpl_str = (tmp_base && tmp_base[0] != '\0')
        ? (std::string(tmp_base) + "/uafp_XXXXXX")
        : std::string("/tmp/w49f_fp_suite_XXXXXX");
    std::vector<char> tmpl_buf(tmpl_str.begin(), tmpl_str.end());
    tmpl_buf.push_back('\0');
    char *td_c = ::mkdtemp(tmpl_buf.data());
    CHECK(td_c != nullptr, "mkdtemp");
    std::string td(td_c);
    std::string state_dir = td + "/fp_state";
    std::string ua_dir = td + "/ua_db";
    ::mkdir(state_dir.c_str(), 0700);
    ::mkdir(ua_dir.c_str(), 0700);

    ::setenv("DIJUN_SIDECAR_SOCK_DIR", td.c_str(), 1);
    ::setenv("DIJUN_USERAUTH_DB_DIR", ua_dir.c_str(), 1);

    std::string mode_conf = td + "/fp_mode.conf";
    std::string bat_cap = td + "/bat_cap";
    std::string bri_file = td + "/brightness";
    std::string xm_touch = td + "/xiaomi_touch_mock";
    std::string evdev_stream = td + "/evdev_stream.bin";
    std::string ready_file = td + "/fod.ready";
    CHECK(WriteText(mode_conf, "blind_unlock=1\nlow_bat_cutoff_pct=15\nhaptic_ms=12\n"), "write fp_mode.conf");
    CHECK(WriteText(bat_cap, "80\n"), "write bat_cap");
    CHECK(WriteText(bri_file, "512\n"), "write brightness=512 (screen ON)");
    CHECK(WriteText(xm_touch, "Touch_Fod_Enable=-1\n"), "write mock xiaomi_touch");

    InteractiveHalMock mhal;
    struct dijun_goodix_hal_test_ops tops {};
    tops.driver_ctx = &mhal;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = 4321;
    tops.open_hal = MockOpen;
    tops.close_hal = MockClose;
    tops.enroll = MockEnroll;
    tops.authenticate = MockAuth;
    tops.cancel = MockCancel;
    tops.enumerate = MockEnum;
    tops.pointer_down = MockPtrDown;
    tops.pointer_up = MockPtrUp;
    tops.is_alive = MockAlive;

    struct dijun_fp_bridge_cfg bcfg {};
    bcfg.sock_dir = td.c_str();
    bcfg.sock_name = "fp.v1";
    bcfg.state_dir = state_dir.c_str();
    bcfg.fp_mode_conf_path = mode_conf.c_str();
    bcfg.battery_cap_path = bat_cap.c_str();
    bcfg.allow_self_uid = true;
    bcfg.test_hal_ops = &tops;

    struct dijun_fp_bridge *bridge = dijun_fp_bridge_create(&bcfg);
    CHECK(bridge != nullptr, "dijun_fp_bridge_create");

    /* 1. Verify Cold-Boot Elastic Reconnect + Deferred SetCachedTemplates / SendCommand */
    {
        auto *fp_if = FingerprintAuthInterfaceImplGetInstance();
        CHECK(fp_if != nullptr, "FingerprintAuthInterfaceImplGetInstance");
        std::vector<OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IAllInOneExecutor>> execs;
        CHECK(fp_if->GetExecutorList(execs) == 0 && execs.size() == 1u, "GetExecutorList");
        auto exec = execs[0];

        /* Before fp.v1 exists, fast-cap deferred SetCachedTemplates & SCREEN_ON command */
        ::setenv("DIJUN_FP_CONNECT_MAX_MS", "20", 1);
        std::vector<uint64_t> cached = {};
        CHECK(exec->SetCachedTemplates(cached) == 0, "Deferred SetCachedTemplates during coldboot");
        OHOS::sptr<DummyVdiCb> scb(new DummyVdiCb());
        CHECK(exec->SendCommand(DIJUN_FP_CMD_SCREEN_ON, {}, scb) == 0, "Deferred SCREEN_ON during coldboot");

        /* Now remove fast cap and start bridge 220ms AFTER GetExecutorInfo begins waiting (12s window) */
        ::unsetenv("DIJUN_FP_CONNECT_MAX_MS");
        DelayedBridgeStartArg sarg { bridge };
        pthread_t sth {};
        CHECK(::pthread_create(&sth, nullptr, &DelayedBridgeStarter, &sarg) == 0, "Spawn delayed starter");

        OHOS::HDI::FingerprintAuth::V2_0::ExecutorInfo einfo {};
        CHECK(exec->GetExecutorInfo(einfo) == 0, "GetExecutorInfo elastically reconnected across 220ms delay");
        ::pthread_join(sth, nullptr);
        CHECK(sarg.start_rc.load() == 0, "Bridge started cleanly");
        CHECK(einfo.authType == 4 && einfo.esl == 3 && einfo.maxTemplateAcl >= 5u, "authType=4 ESL3 intact");

        /* 2. Verify First-Time Enrollment (enrolled_count == 0) enables Touch_Fod_Enable=1 & delivers FOD tap! */
        std::vector<uint8_t> extra32(32u, 0u);
        uint64_t chal = 0x1122334455667788ULL;
        uint32_t uid = 100u;
        std::memcpy(extra32.data(), &chal, 8u);
        std::memcpy(extra32.data() + 16u, &uid, 4u);
        OHOS::sptr<DummyVdiCb> ecb(new DummyVdiCb());
        CHECK(exec->Enroll(9001ULL, extra32, ecb) == 0, "Start interactive first-time Enroll");
        for (int w = 0; w < 100 && mhal.enroll_cnt.load() < 1; ++w) ::usleep(10000);
        CHECK(mhal.enroll_cnt.load() == 1, "HAL enroll invoked");

        /* Prepare synthetic evdev tap at ultrasonic center (720, 2502) + release */
        struct input_event evs[7] {};
        evs[0].type = EV_ABS; evs[0].code = ABS_MT_SLOT;       evs[0].value = 0;
        evs[1].type = EV_ABS; evs[1].code = ABS_MT_TRACKING_ID;evs[1].value = 1;
        evs[2].type = EV_ABS; evs[2].code = ABS_MT_POSITION_X; evs[2].value = 720;
        evs[3].type = EV_ABS; evs[3].code = ABS_MT_POSITION_Y; evs[3].value = 2502;
        evs[4].type = EV_SYN; evs[4].code = SYN_REPORT;        evs[4].value = 0;
        evs[5].type = EV_ABS; evs[5].code = ABS_MT_TRACKING_ID;evs[5].value = -1;
        evs[6].type = EV_SYN; evs[6].code = SYN_REPORT;        evs[6].value = 0;
        {
            int efd = ::open(evdev_stream.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(efd >= 0, "open evdev_stream");
            CHECK(::write(efd, evs, sizeof(evs)) == static_cast<ssize_t>(sizeof(evs)), "write evdev_stream");
            ::close(efd);
        }

        pid_t fpid = ::fork();
        CHECK(fpid >= 0, "fork fod_touch_bridge");
        if (fpid == 0) {
            std::string a_ev = "--evdev=" + evdev_stream;
            std::string a_xm = "--xiaomi-touch=" + xm_touch;
            std::string a_fp = "--fp-mode-conf=" + mode_conf;
            std::string a_bt = "--battery-cap=" + bat_cap;
            std::string a_bl = "--backlight=" + bri_file;
            std::string a_sd = "--sock-dir=" + td;
            std::string a_rd = "--ready-file=" + ready_file;
            std::string a_dg = "--diag=" + td + "/fod_diag.log";
            ::execl(fod_bin, fod_bin,
                    a_ev.c_str(), a_xm.c_str(), a_fp.c_str(), a_bt.c_str(),
                    a_bl.c_str(), a_sd.c_str(), a_rd.c_str(), a_dg.c_str(),
                    "--once-eof", static_cast<char *>(nullptr));
            ::_exit(127);
        }
        int status = 0;
        CHECK(::waitpid(fpid, &status, 0) == fpid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "fod_touch_bridge --once-eof exited 0");
        CHECK(ReadText(ready_file) == "ready=1\n", "--ready-file written by foreground daemon");
        CHECK(ReadText(xm_touch) == "Touch_Fod_Enable=1\n",
              "Touch_Fod_Enable=1 enabled during first-time enrollment even with enrolled==0");
        for (int w = 0; w < 100 && mhal.ptr_down_cnt.load() < 1; ++w) ::usleep(10000);
        CHECK(mhal.ptr_down_cnt.load() >= 1, "FOD tap forwarded to ultrasonic HAL during enrollment");

        /* Cancel enrollment via VDI and verify OnResult(2) is delivered */
        CHECK(exec->Cancel(9001ULL) == 0, "VDI Cancel(9001)");
        for (int w = 0; w < 40; ++w) {
            std::lock_guard<std::mutex> lk(ecb->mu);
            if (ecb->last_rc == 2) break;
            ::usleep(10000);
        }
        {
            std::lock_guard<std::mutex> lk(ecb->mu);
            CHECK(ecb->last_rc == 2, "VDI Cancel delivered OnResult(CANCELED=2)");
        }

        /* 2b. Prev-2 P1-21: 4-thread concurrent Enroll/Authenticate/Identify/Cancel stress on ONE VDI executor.
         *     Proves strict op serialization, per-op stop_flag/generation isolation, zero UAF, zero race under TSan. */
        {
            struct VdiRaceArg {
                OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IAllInOneExecutor> exec;
                uint32_t worker_id;
                std::atomic<int> errors{0};
            };
            auto vdi_race_worker = +[](void *raw) -> void * {
                auto *a = static_cast<VdiRaceArg *>(raw);
                for (uint32_t iter = 0; iter < 8u; ++iter) {
                    uint64_t sid = 10000ULL + static_cast<uint64_t>(a->worker_id) * 100ULL + iter;
                    std::vector<uint8_t> ex(32u, 0u);
                    uint64_t ch = 0x55AA0000ULL ^ sid;
                    uint32_t u = 100u;
                    std::memcpy(ex.data(), &ch, 8u);
                    std::memcpy(ex.data() + 8u, &sid, 8u);
                    std::memcpy(ex.data() + 16u, &u, 4u);
                    OHOS::sptr<DummyVdiCb> cb(new DummyVdiCb());
                    int32_t rc = 0;
                    switch ((a->worker_id + iter) % 4u) {
                    case 0u:
                        rc = a->exec->Enroll(sid, ex, cb);
                        break;
                    case 1u:
                        rc = a->exec->Authenticate(sid, { 1001ULL }, false, ex, cb);
                        break;
                    case 2u:
                        rc = a->exec->Identify(sid, ex, cb);
                        break;
                    default:
                        rc = a->exec->Cancel(sid);
                        break;
                    }
                    if (rc != 0) {
                        a->errors.fetch_add(1);
                    }
                }
                return nullptr;
            };
            VdiRaceArg vargs[4] = {
                { exec, 0u }, { exec, 1u }, { exec, 2u }, { exec, 3u }
            };
            pthread_t vths[4] {};
            for (int i = 0; i < 4; ++i) {
                CHECK(::pthread_create(&vths[i], nullptr, vdi_race_worker, &vargs[i]) == 0,
                      "2b spawn VDI concurrent lifecycle worker");
            }
            int vdi_errs = 0;
            for (int i = 0; i < 4; ++i) {
                ::pthread_join(vths[i], nullptr);
                vdi_errs += vargs[i].errors.load();
            }
            CHECK(vdi_errs == 0, "2b zero errors across 4-thread VDI Enroll/Auth/Identify/Cancel stress");

            /* Post-stress clean Enroll + Cancel still delivers OnResult(CANCELED=2) deterministically */
            OHOS::sptr<DummyVdiCb> post_cb(new DummyVdiCb());
            CHECK(exec->Enroll(9999ULL, extra32, post_cb) == 0, "2b post-stress Enroll");
            CHECK(exec->Cancel(9999ULL) == 0, "2b post-stress Cancel");
            {
                std::lock_guard<std::mutex> lk(post_cb->mu);
                CHECK(post_cb->last_rc == 2, "2b post-stress Cancel delivered OnResult(2) cleanly");
            }
        }

        /* 2c. P1-21 Callback Reentrancy & 4-Thread Concurrent Cancel/Reenter Deadlock Regression:
         *     - Sync Cancel() inside OnResult (both async worker path AND early-event startPendingAsyncOp path)
         *     - Sync next Authenticate()/Enroll() inside OnResult
         *     - 4-thread reentrant callback vs external concurrent Cancel() stress (TSan x3) */
        {
            class ReentrantVdiCb final : public OHOS::HDI::FingerprintAuth::V2_0::IExecutorCallback {
            public:
                OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IAllInOneExecutor> exec;
                int mode = 0; /* 1=sync Cancel, 2=sync next Authenticate, 3=sync next Enroll */
                uint64_t next_sid = 0ULL;
                std::vector<uint8_t> extra;
                OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IExecutorCallback> chained_cb;
                std::atomic<int> entered{0};
                std::atomic<int> done{0};
                std::atomic<int> reenter_rc{-999};

                int32_t OnResult(int32_t, const std::vector<uint8_t> &) override
                {
                    if (entered.fetch_add(1, std::memory_order_acq_rel) == 0) {
                        int32_t rc = 0;
                        if (mode == 1) {
                            rc = exec->Cancel(next_sid);
                        } else if (mode == 2) {
                            rc = exec->Authenticate(next_sid, {1001ULL}, false, extra, chained_cb);
                        } else if (mode == 3) {
                            rc = exec->Enroll(next_sid, extra, chained_cb);
                        }
                        reenter_rc.store(rc, std::memory_order_release);
                        done.store(1, std::memory_order_release);
                    }
                    return 0;
                }
                int32_t OnTip(int32_t, const std::vector<uint8_t> &) override { return 0; }
                int32_t OnMessage(int32_t, const std::vector<uint8_t> &) override { return 0; }
            };

            /* 2c-1: Async worker OnResult(2) synchronously calls Cancel() while external Cancel() joins */
            OHOS::sptr<ReentrantVdiCb> rcb1(new ReentrantVdiCb());
            rcb1->exec = exec;
            rcb1->mode = 1;
            rcb1->next_sid = 11001ULL;
            CHECK(exec->Enroll(11001ULL, extra32, rcb1) == 0, "2c-1 Enroll");
            CHECK(exec->Cancel(11001ULL) == 0, "2c-1 external Cancel did NOT deadlock with callback sync Cancel");
            CHECK(rcb1->done.load(std::memory_order_acquire) == 1 &&
                  rcb1->reenter_rc.load(std::memory_order_acquire) == 0,
                  "2c-1 callback sync Cancel returned 0 without deadlock");

            /* 2c-2: Async worker OnResult(2) synchronously starts next Authenticate() while external Cancel() joins */
            OHOS::sptr<DummyVdiCb> chain_cb2(new DummyVdiCb());
            OHOS::sptr<ReentrantVdiCb> rcb2(new ReentrantVdiCb());
            rcb2->exec = exec;
            rcb2->mode = 2;
            rcb2->next_sid = 11002ULL;
            rcb2->extra = extra32;
            rcb2->chained_cb = chain_cb2;
            CHECK(exec->Enroll(11002ULL, extra32, rcb2) == 0, "2c-2 Enroll");
            CHECK(exec->Cancel(11002ULL) == 0, "2c-2 external Cancel did NOT deadlock with callback sync Authenticate");
            CHECK(rcb2->done.load(std::memory_order_acquire) == 1 &&
                  rcb2->reenter_rc.load(std::memory_order_acquire) == 0,
                  "2c-2 callback sync Authenticate returned 0 without deadlock");
            CHECK(exec->Cancel(11002ULL) == 0, "2c-2 cancel chained Authenticate cleanly");
            {
                std::lock_guard<std::mutex> lk(chain_cb2->mu);
                CHECK(chain_cb2->last_rc == 2, "2c-2 chained Authenticate received OnResult(2) on Cancel");
            }

            /* 2c-3: Synchronous early-event path inside startPendingAsyncOp (LOCK_TEMPLATE makes sidecar emit
             *       DIJUN_MSG_ASYNC_EVT BEFORE DIJUN_MSG_RESP): invokes callback OUTSIDE op_mu_, allowing
             *       sync reentrant Enroll() on the same thread with ZERO op_mu_ self-deadlock! */
            OHOS::sptr<DummyVdiCb> lck_cb(new DummyVdiCb());
            CHECK(exec->SendCommand(DIJUN_FP_CMD_LOCK_TEMPLATE, {}, lck_cb) == 0, "2c-3 LOCK_TEMPLATE");
            OHOS::sptr<DummyVdiCb> chain_cb3(new DummyVdiCb());
            OHOS::sptr<ReentrantVdiCb> rcb3(new ReentrantVdiCb());
            rcb3->exec = exec;
            rcb3->mode = 3;
            rcb3->next_sid = 11003ULL;
            rcb3->extra = extra32;
            rcb3->chained_cb = chain_cb3;
            CHECK(exec->Authenticate(11003ULL, {1001ULL}, true, extra32, rcb3) == 0,
                  "2c-3 Authenticate with synchronous early OnResult completed without op_mu_ self-deadlock");
            CHECK(rcb3->done.load(std::memory_order_acquire) == 1 &&
                  rcb3->reenter_rc.load(std::memory_order_acquire) == 0,
                  "2c-3 early-event callback sync Enroll returned 0");
            CHECK(exec->Cancel(11003ULL) == 0, "2c-3 cancel chained Enroll");
            CHECK(exec->SendCommand(DIJUN_FP_CMD_UNLOCK_TEMPLATE, {}, lck_cb) == 0, "2c-3 UNLOCK_TEMPLATE");

            /* 2c-4: 4-thread concurrent stress mixing reentrant callbacks (Cancel/Auth/Enroll) with external Cancel */
            struct ReentStressArg {
                OHOS::sptr<OHOS::HDI::FingerprintAuth::V2_0::IAllInOneExecutor> exec;
                InteractiveHalMock *mhal;
                uint32_t tid;
                std::atomic<int> errors{0};
            };
            auto reent_worker = +[](void *raw) -> void * {
                auto *a = static_cast<ReentStressArg *>(raw);
                for (uint32_t i = 0; i < 8u; ++i) {
                    uint64_t sid = 12000ULL + static_cast<uint64_t>(a->tid) * 100ULL + i;
                    std::vector<uint8_t> ex(32u, 0u);
                    uint64_t ch = 0x33CC0000ULL ^ sid;
                    uint32_t u = 100u;
                    std::memcpy(ex.data(), &ch, 8u);
                    std::memcpy(ex.data() + 8u, &sid, 8u);
                    std::memcpy(ex.data() + 16u, &u, 4u);
                    if (a->tid == 3u) {
                        if (a->exec->Cancel(sid) != 0) a->errors.fetch_add(1);
                        ::usleep(2000);
                    } else {
                        OHOS::sptr<DummyVdiCb> tail(new DummyVdiCb());
                        OHOS::sptr<ReentrantVdiCb> rcb(new ReentrantVdiCb());
                        rcb->exec = a->exec;
                        rcb->mode = static_cast<int>((a->tid + i) % 3u) + 1; /* 1=Cancel, 2=Auth, 3=Enroll */
                        rcb->next_sid = sid + 50ULL;
                        rcb->extra = ex;
                        rcb->chained_cb = tail;
                        int32_t rc = ((i & 1u) == 0u)
                            ? a->exec->Enroll(sid, ex, rcb)
                            : a->exec->Authenticate(sid, {1001ULL}, false, ex, rcb);
                        if (rc != 0) a->errors.fetch_add(1);
                        if (a->exec->Cancel(sid) != 0) a->errors.fetch_add(1);
                    }
                }
                return nullptr;
            };
            ReentStressArg sargs[4] = {
                {exec, &mhal, 0u}, {exec, &mhal, 1u}, {exec, &mhal, 2u}, {exec, &mhal, 3u}
            };
            pthread_t sths[4] {};
            for (int i = 0; i < 4; ++i) {
                CHECK(::pthread_create(&sths[i], nullptr, reent_worker, &sargs[i]) == 0,
                      "2c-4 spawn reentrant stress worker");
            }
            int reent_errs = 0;
            for (int i = 0; i < 4; ++i) {
                ::pthread_join(sths[i], nullptr);
                reent_errs += sargs[i].errors.load();
            }
            CHECK(reent_errs == 0, "2c-4 zero errors & zero deadlocks in 4-thread reentrant callback stress");
            CHECK(exec->Cancel(12999ULL) == 0, "2c-4 final cleanup Cancel");
        }
        delete fp_if;
    }

    dijun_fp_bridge_stop(bridge);
    dijun_fp_bridge_destroy(bridge);

    /* 3. Verify UserAuth V4.1 CancelEnrollment Race Closure + Strict Fail-Closed + 4-Thread TSan Stress */
    {
        dijun_stageb::UserAuthInterfaceStageB ua;
        CHECK(ua.Init("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0, "UA Init");
        OHOS::HDI::UserAuth::V4_0::ExecutorRegisterInfo pin_reg {}, fp_reg {};
        pin_reg.authType = 1; pin_reg.executorRole = 3; pin_reg.executorSensorHint = 1;
        pin_reg.esl = 3; pin_reg.maxTemplateAcl = 4; pin_reg.publicKey.assign(32, 0x11);
        fp_reg = pin_reg; fp_reg.authType = 4; fp_reg.maxTemplateAcl = 5; fp_reg.publicKey.assign(32, 0x22);
        uint64_t idx = 0; std::vector<uint8_t> pub; std::vector<uint64_t> tids;
        CHECK(ua.AddExecutor(pin_reg, idx, pub, tids) == 0 && ua.AddExecutor(fp_reg, idx, pub, tids) == 0, "AddExecutor");

        /* Enroll PIN for users 100..103 */
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo er_pins[4] {};
        for (int i = 0; i < 4; ++i) {
            int32_t uid = 100 + i;
            OHOS::HDI::UserAuth::V4_0::EnrollParam ep_pin {};
            ep_pin.userId = uid; ep_pin.authType = 1; ep_pin.authSubType = 10000;
            OHOS::HDI::UserAuth::V4_0::ScheduleInfo sched_pin {};
            CHECK(ua.BeginEnrollment({}, ep_pin, sched_pin) == 0, "BeginEnroll PIN");
            std::vector<uint8_t> pin_res(77, 0);
            uint64_t pin_tid = 0x50494E0000000000ULL | static_cast<uint64_t>(uid);
            std::memcpy(pin_res.data(), &pin_tid, 8u);
            uint32_t pin_at = 1u; std::memcpy(pin_res.data() + 33u, &pin_at, 4u);
            std::memset(pin_res.data() + 45u, 0x6B, 32u);
            CHECK(ua.UpdateEnrollmentResult(uid, pin_res, er_pins[i]) == 0, "Enroll PIN");
        }
        const auto &er_pin = er_pins[0];

        /* 3a. Adversarial check: UpdateEnrollmentResult WITHOUT BeginEnrollment MUST still return rc=8! */
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo rogue_info {};
        CHECK(ua.UpdateEnrollmentResult(100, BuildCancelTlv(77777ULL), rogue_info) == 8,
              "Unstarted session without tombstone still returns kResultBadParam(8)");

        /* 3b. Race Order 1: CancelEnrollment(100) wins IPC race ahead of VDI OnResult(2) -> rc=0 (NOT rc=8!) */
        OHOS::HDI::UserAuth::V4_0::EnrollParam ep_fp {};
        ep_fp.userId = 100; ep_fp.authType = 4; ep_fp.authSubType = 20000;
        OHOS::HDI::UserAuth::V4_0::ScheduleInfo s1 {};
        CHECK(ua.BeginEnrollment(er_pin.authToken, ep_fp, s1) == 0, "BeginEnrollment FP #1");
        CHECK(ua.CancelEnrollment(100) == 0, "CancelEnrollment(100)");
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo cinfo1 {};
        CHECK(ua.UpdateEnrollmentResult(100, BuildCancelTlv(s1.scheduleId), cinfo1) == 0,
              "Post-cancel UpdateEnrollmentResult returns kResultSuccess(0), eliminating rc=8 (12300109)");
        CHECK(cinfo1.credentialId == 0ULL && cinfo1.authToken.empty(), "Zero credential/token minted on cancel");

        /* 3c. Adversarial Fail-Closed: Even if a 77B HAT arrives AFTER CancelEnrollment, ZERO cred is saved! */
        OHOS::HDI::UserAuth::V4_0::ScheduleInfo s2 {};
        CHECK(ua.BeginEnrollment(er_pin.authToken, ep_fp, s2) == 0, "BeginEnrollment FP #2");
        CHECK(ua.CancelEnrollment(100) == 0, "CancelEnrollment(100) #2");
        std::vector<uint8_t> late_fp_res(77, 0);
        uint64_t fake_tid = 0xCAFE1234ULL;
        std::memcpy(late_fp_res.data(), &fake_tid, 8u);
        uint32_t fp_at = 4u; std::memcpy(late_fp_res.data() + 33u, &fp_at, 4u);
        std::memset(late_fp_res.data() + 45u, 0x55, 32u);
        OHOS::HDI::UserAuth::V4_0::EnrollResultInfo cinfo2 {};
        CHECK(ua.UpdateEnrollmentResult(100, late_fp_res, cinfo2) == 0, "Late post-cancel callback absorbed");
        CHECK(cinfo2.credentialId == 0ULL && cinfo2.authToken.empty(), "Strictly Fail-Closed: late payload NOT enrolled");
        std::vector<OHOS::HDI::UserAuth::V4_0::CredentialInfo> fp_creds;
        CHECK(ua.GetCredential(100, 4, fp_creds) == 0 && fp_creds.empty(), "Zero FP credentials in DB after cancel");

        /* 3d. 4-Thread TSan Concurrency Stress across bidirectional cancel races */
        CancelRaceStressArg rargs[4] = {
            {&ua, er_pins[0].authToken, 100},
            {&ua, er_pins[1].authToken, 101},
            {&ua, er_pins[2].authToken, 102},
            {&ua, er_pins[3].authToken, 103},
        };
        pthread_t ths[4] {};
        for (int i = 0; i < 4; ++i) {
            CHECK(::pthread_create(&ths[i], nullptr, &CancelRaceWorker, &rargs[i]) == 0, "pthread_create stress");
        }
        int total_errs = 0;
        for (int i = 0; i < 4; ++i) {
            ::pthread_join(ths[i], nullptr);
            total_errs += rargs[i].errors.load();
        }
        CHECK(total_errs == 0, "Zero errors across 160 concurrent CancelEnrollment race iterations");

        /* 3e. True cross-thread SAME-SESSION simultaneous CancelEnrollment vs UpdateEnrollmentResult race */
        for (int r = 0; r < 30; ++r) {
            OHOS::HDI::UserAuth::V4_0::ScheduleInfo sr {};
            CHECK(ua.BeginEnrollment(er_pin.authToken, ep_fp, sr) == 0, "BeginEnrollment same-session race");
            struct SameSessionArg {
                dijun_stageb::UserAuthInterfaceStageB *ua;
                uint64_t sid;
                int32_t urc;
                OHOS::HDI::UserAuth::V4_0::EnrollResultInfo info;
            } ssa {&ua, sr.scheduleId, -1, {}};
            pthread_t cth {};
            auto cb_fn = +[](void *p) -> void * {
                auto *x = static_cast<SameSessionArg *>(p);
                x->urc = x->ua->UpdateEnrollmentResult(100, BuildCancelTlv(x->sid), x->info);
                return nullptr;
            };
            CHECK(::pthread_create(&cth, nullptr, cb_fn, &ssa) == 0, "spawn simultaneous UpdateEnrollmentResult");
            int32_t crc = ua.CancelEnrollment(100);
            ::pthread_join(cth, nullptr);
            CHECK(crc == 0 && ssa.urc == 0 && ssa.info.credentialId == 0ULL && ssa.info.authToken.empty(),
                  "Simultaneous cross-thread CancelEnrollment + UpdateEnrollmentResult both returned rc=0 Fail-Closed");
        }
        CHECK(ua.GetCredential(100, 4, fp_creds) == 0 && fp_creds.empty(), "Still zero FP credentials minted");

        /* 4. Verify CancelAuthentication + UpdateAuthenticationResult cancel paths:
         *    NEVER misreport kResultFail(1), NEVER decrement remainAttempts, NEVER falsely trigger kResultLocked(9),
         *    and strictly remain Fail-Closed (zero unlock token / zero rootSecret). */
        {
            const uint64_t kPinTid100 = 0x50494E0000000000ULL | 100ULL;

            /* 4a. 8 consecutive PIN cancellations (CancelAuthentication -> tombstone -> empty scheduleResult) */
            for (int c = 0; c < 8; ++c) {
                uint64_t ctxId = 0x910000ULL + static_cast<uint64_t>(c);
                OHOS::HDI::UserAuth::V4_1::AuthParamExt ap {};
                ap.baseParam.userId = 100;
                ap.baseParam.authTrustLevel = 40000U;
                ap.baseParam.challenge.resize(8U);
                uint64_t chal = 0x11110000ULL + static_cast<uint64_t>(c);
                std::memcpy(ap.baseParam.challenge.data(), &chal, 8U);
                ap.authType = OHOS::HDI::UserAuth::V4_0::AuthType::PIN;
                std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> scheds;
                CHECK(ua.BeginAuthenticationExt(ctxId, ap, scheds) == 0 && scheds.size() == 1U,
                      "4a BeginAuthenticationExt PIN");
                CHECK(ua.CancelAuthentication(ctxId) == 0, "4a CancelAuthentication PIN");

                std::vector<uint8_t> emptyRes;
                OHOS::HDI::UserAuth::V4_0::AuthResultInfo ainfo {};
                OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
                CHECK(ua.UpdateAuthenticationResult(ctxId, emptyRes, ainfo, es) == 0,
                      "4a UpdateAuthenticationResult returns kResultSuccess(0) on tombstone cancel");
                CHECK(ainfo.result == dijun_stageb::kResultCanceled,
                      "4a result == kResultCanceled(3), never kResultFail(1) or kResultLocked(9)");
                CHECK(ainfo.remainAttempts == dijun_stageb::kMaxPinAttempts && ainfo.lockoutDuration == 0,
                      "4a remainAttempts untouched (5) across 8 consecutive cancels");
                CHECK(ainfo.token.empty() && ainfo.rootSecret.empty(),
                      "4a strictly Fail-Closed: zero token / zero rootSecret on cancel");

                /* Strict single-use tombstone consumption */
                CHECK(ua.UpdateAuthenticationResult(ctxId, emptyRes, ainfo, es) == dijun_stageb::kResultBadParam,
                      "4a second update on consumed cancelled context returns kResultBadParam(8)");
            }
            int32_t avail = -1;
            CHECK(ua.GetAvailableStatus(100, OHOS::HDI::UserAuth::V4_0::AuthType::PIN, 40000U, avail) == 0 &&
                  avail == 0, "4a PIN NOT falsely locked after 8 consecutive cancels");

            /* 4b. After 1 genuine wrong PIN (remainAttempts=4), 6 consecutive VDI OnResult(CANCELED=2) TLVs
             *     must preserve remainAttempts == 4 (neither decrement nor reset) */
            {
                uint64_t failCtx = 0x920001ULL;
                OHOS::HDI::UserAuth::V4_1::AuthParamExt ap {};
                ap.baseParam.userId = 100;
                ap.baseParam.authTrustLevel = 40000U;
                ap.baseParam.challenge.resize(8U);
                uint64_t chal = 0x22220001ULL;
                std::memcpy(ap.baseParam.challenge.data(), &chal, 8U);
                ap.authType = OHOS::HDI::UserAuth::V4_0::AuthType::PIN;
                std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> scheds;
                CHECK(ua.BeginAuthenticationExt(failCtx, ap, scheds) == 0, "4b BeginAuth genuine fail");
                std::vector<uint8_t> emptyFail;
                OHOS::HDI::UserAuth::V4_0::AuthResultInfo ainfo {};
                OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
                CHECK(ua.UpdateAuthenticationResult(failCtx, emptyFail, ainfo, es) == 0, "4b genuine wrong PIN");
                CHECK(ainfo.result == dijun_stageb::kResultFail && ainfo.remainAttempts == 4,
                      "4b genuine wrong PIN decrements remainAttempts 5 -> 4");
                CHECK(ua.CancelAuthentication(failCtx) == 0, "4b clean failCtx");

                for (int c = 0; c < 6; ++c) {
                    uint64_t cancelCtx = 0x920100ULL + static_cast<uint64_t>(c);
                    scheds.clear();
                    CHECK(ua.BeginAuthenticationExt(cancelCtx, ap, scheds) == 0 && scheds.size() == 1U,
                          "4b BeginAuth before VDI CANCELED=2");
                    auto ctlv = BuildCancelTlv(scheds[0].scheduleId, 1);
                    ainfo = {};
                    CHECK(ua.UpdateAuthenticationResult(cancelCtx, ctlv, ainfo, es) == 0,
                          "4b UpdateAuthenticationResult VDI CANCELED=2 returns rc=0");
                    CHECK(ainfo.result == dijun_stageb::kResultCanceled && ainfo.remainAttempts == 4 &&
                          ainfo.lockoutDuration == 0 && ainfo.token.empty() && ainfo.rootSecret.empty(),
                          "4b VDI CANCELED=2 preserves remainAttempts==4 and stays Fail-Closed");
                    CHECK(ua.CancelAuthentication(cancelCtx) == 0, "4b trailing CancelAuthentication rc=0");
                }
            }

            /* 4c. Adversarial Fail-Closed: Even if a valid 77B PIN HAT arrives AFTER CancelAuthentication,
             *     it MUST be absorbed as kResultCanceled(3) with ZERO unlock token/rootSecret and remainAttempts intact! */
            {
                uint64_t advCtx = 0x930001ULL;
                OHOS::HDI::UserAuth::V4_1::AuthParamExt ap {};
                ap.baseParam.userId = 100;
                ap.baseParam.authTrustLevel = 40000U;
                ap.baseParam.challenge.resize(8U);
                uint64_t chal = 0x33330001ULL;
                std::memcpy(ap.baseParam.challenge.data(), &chal, 8U);
                ap.authType = OHOS::HDI::UserAuth::V4_0::AuthType::PIN;
                std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> scheds;
                CHECK(ua.BeginAuthenticationExt(advCtx, ap, scheds) == 0, "4c BeginAuth");
                CHECK(ua.CancelAuthentication(advCtx) == 0, "4c CancelAuthentication");
                auto lateHat = BuildValidAuthHat77(kPinTid100, chal, 1U, 0x3AU);
                OHOS::HDI::UserAuth::V4_0::AuthResultInfo ainfo {};
                OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
                CHECK(ua.UpdateAuthenticationResult(advCtx, lateHat, ainfo, es) == 0, "4c late HAT absorbed");
                CHECK(ainfo.result == dijun_stageb::kResultCanceled && ainfo.remainAttempts == 4 &&
                      ainfo.token.empty() && ainfo.rootSecret.empty(),
                      "4c strictly Fail-Closed: post-cancel 77B HAT does NOT unlock or decrement remainAttempts");
            }

            /* 4d. Subsequent genuine PIN auth still unlocks cleanly and resets remainAttempts back to 5 */
            {
                uint64_t okCtx = 0x940001ULL;
                OHOS::HDI::UserAuth::V4_1::AuthParamExt ap {};
                ap.baseParam.userId = 100;
                ap.baseParam.authTrustLevel = 40000U;
                ap.baseParam.challenge.resize(8U);
                uint64_t chal = 0x44440001ULL;
                std::memcpy(ap.baseParam.challenge.data(), &chal, 8U);
                ap.authType = OHOS::HDI::UserAuth::V4_0::AuthType::PIN;
                std::vector<OHOS::HDI::UserAuth::V4_0::ScheduleInfo> scheds;
                CHECK(ua.BeginAuthenticationExt(okCtx, ap, scheds) == 0, "4d BeginAuth ok PIN");
                auto okHat = BuildValidAuthHat77(kPinTid100, chal, 1U, 0x7CU);
                OHOS::HDI::UserAuth::V4_0::AuthResultInfo ainfo {};
                OHOS::HDI::UserAuth::V4_0::EnrolledState es {};
                CHECK(ua.UpdateAuthenticationResult(okCtx, okHat, ainfo, es) == 0 &&
                      ainfo.result == 0 && ainfo.remainAttempts == 5 &&
                      ainfo.token.size() == 140U && ainfo.rootSecret.size() == 32U,
                      "4d genuine PIN unlocks cleanly after cancels");
            }

            /* 4e. 4-Thread TSan concurrency stress across 160 CancelAuthentication races */
            AuthCancelRaceStressArg aargs[4] = {
                {&ua, 100, 0U},
                {&ua, 101, 1U},
                {&ua, 102, 2U},
                {&ua, 103, 3U},
            };
            pthread_t aths[4] {};
            for (int i = 0; i < 4; ++i) {
                CHECK(::pthread_create(&aths[i], nullptr, &AuthCancelRaceWorker, &aargs[i]) == 0,
                      "4e pthread_create auth cancel stress");
            }
            int auth_cancel_errs = 0;
            for (int i = 0; i < 4; ++i) {
                ::pthread_join(aths[i], nullptr);
                auth_cancel_errs += aargs[i].errors.load();
            }
            CHECK(auth_cancel_errs == 0, "4e zero errors across 160 concurrent CancelAuthentication races");
            for (int i = 0; i < 4; ++i) {
                int32_t av = -1;
                CHECK(ua.GetAvailableStatus(100 + i, OHOS::HDI::UserAuth::V4_0::AuthType::PIN, 40000U, av) == 0 &&
                      av == 0, "4e all 4 users remain unlocked after 40 concurrent cancels each");
            }
        }
    }

    CleanTree(td);
    const int fd_after = CountOpenFds();
    CHECK(fd_after == fd_before, "Zero file descriptor leak");
    std::printf("W49F_T5_FP_CANCEL_SUITE_PASS fd_delta=%d\n", fd_after - fd_before);
    return 0;
}
