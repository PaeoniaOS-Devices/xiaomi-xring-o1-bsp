// SPDX-License-Identifier: Apache-2.0
// test_fix_fp_4rootcause_e2e.cpp - Full-stack 5-mode regression suite for all 4 fingerprint root causes
// Links real dijun_fp_sidecar_bridge + goodix_us_hal_client + fingerprint_auth_vdi_2_0 + dijun_ua_engine:
//   UT-FP-02: Verified PIN unlock (boot_id checked) resets FP timed/permanent lockout & invokes DEF_HAL_RESET_LOCKOUT
//             + strict Fail-Closed negatives (wrong boot_id, stale timestamp, forged future timestamp).
//   UT-FP-03: 30s timed lockout expiry restores remain_attempts=5 (no 1-fail-relock loop); cold-boot clears
//             transient timed lockout; same-boot restart preserves remaining ms; permanent lock survives reboot.
//   UT-FP-04: DIJUN_FP_OP_SET_CACHED_TMPLS Fail-Closed orphan reconciliation (local + TA anonymous orphans,
//             both boot arrival orders) + empty-list / malformed anti-wipe guard + multi-finger preservation.
//   UT-FP-05: TLV 100010 millisecond precision aligned with GetProperty and dijun_ua_engine across
//             0 / 500 / 999 / 1000 / 10265 / 30000 ms (zero +1s ceiling drift, zero 12300110 race).
//   UT-FP-06: Full E2E replay of 2026-12-15 14:43:47 -> 14:44:17 incident sequence + 4-thread TSan stress.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#ifndef _Static_assert
#define _Static_assert static_assert
#endif
extern "C" {
#include "dijun_teec_abi.h"
#include "dijun_userauth_router.h"
#include "dijun_ua_engine.h"
#include "dijun_userauth_ta_ffi.h"
}
#include "useriam_fp_v2_0.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" OHOS::HDI::FingerprintAuth::V2_0::IFingerprintAuthInterface *
FingerprintAuthInterfaceImplGetInstance(void);

extern "C" void
FingerprintAuthInterfaceImplRelease(OHOS::HDI::FingerprintAuth::V2_0::IFingerprintAuthInterface *inst);

static std::atomic<int> g_checks{0};
static std::atomic<int> g_fails{0};

#define CHECK(cond, msg) do { \
    g_checks.fetch_add(1, std::memory_order_relaxed); \
    if (!(cond)) { \
        g_fails.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[UT-FP-E2E FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

namespace {

using namespace OHOS;
using namespace OHOS::HDI::FingerprintAuth::V2_0;

#ifndef HDF_ERR_INVALID_PARAM
#define HDF_ERR_INVALID_PARAM (-3)
#endif

static const TEEC_UUID kUaUuid = DIJUN_UA_TA_UUID_INIT;

void WriteLe32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void WriteLe64(uint8_t *p, uint64_t v)
{
    WriteLe32(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    WriteLe32(p + 4u, static_cast<uint32_t>(v >> 32));
}

uint64_t ReadLe64(const uint8_t *p)
{
    uint64_t lo = static_cast<uint64_t>(p[0]) | (static_cast<uint64_t>(p[1]) << 8) |
                  (static_cast<uint64_t>(p[2]) << 16) | (static_cast<uint64_t>(p[3]) << 24);
    uint64_t hi = static_cast<uint64_t>(p[4]) | (static_cast<uint64_t>(p[5]) << 8) |
                  (static_cast<uint64_t>(p[6]) << 16) | (static_cast<uint64_t>(p[7]) << 24);
    return lo | (hi << 32);
}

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

bool WriteText(const std::string &path, const std::string &txt, mode_t mode = 0644)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    ssize_t w = ::write(fd, txt.data(), txt.size());
    ::close(fd);
    return w == static_cast<ssize_t>(txt.size());
}

void SleepMs(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = static_cast<time_t>(ms / 1000u);
    ts.tv_nsec = static_cast<long>((ms % 1000u) * 1000000u);
    while (::nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

uint64_t BootMsNowWithOffset(uint64_t offset_ms)
{
    struct timespec ts {};
    if (::clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
        ::clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L) + offset_ms;
}

bool ExtractTlvU32(const std::vector<uint8_t> &buf, uint32_t wantKey, uint32_t &outVal)
{
    size_t off = 0u;
    while (off + 8u <= buf.size()) {
        uint32_t k = 0u, l = 0u;
        std::memcpy(&k, buf.data() + off, 4u);
        std::memcpy(&l, buf.data() + off + 4u, 4u);
        if (l > buf.size() - off - 8u) return false;
        if (k == wantKey && l == 4u) {
            std::memcpy(&outVal, buf.data() + off + 8u, 4u);
            return true;
        }
        off += 8u + l;
    }
    return false;
}

bool ExtractTlvU64(const std::vector<uint8_t> &buf, uint32_t wantKey, uint64_t &outVal)
{
    size_t off = 0u;
    while (off + 8u <= buf.size()) {
        uint32_t k = 0u, l = 0u;
        std::memcpy(&k, buf.data() + off, 4u);
        std::memcpy(&l, buf.data() + off + 4u, 4u);
        if (l > buf.size() - off - 8u) return false;
        if (k == wantKey && l == 8u) {
            std::memcpy(&outVal, buf.data() + off + 8u, 8u);
            return true;
        }
        off += 8u + l;
    }
    return false;
}

/* ---------- Deterministic Mock Goodix TA / AIDL HAL ---------- */
struct MockGoodixHal {
    std::mutex mu;
    dijun_goodix_hal_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
    bool auto_enum_on_open = true;
    std::vector<uint32_t> ta_fids;
    std::vector<uint32_t> removed_fids;
    int reset_lockout_calls = 0;
    int auth_calls = 0;
    uint64_t last_auth_chal = 0ULL;
    uint32_t next_enroll_fid = 101u;
    uint64_t hat_nonce_seq = 1ULL;

    void EmitEvent(const struct dijun_goodix_hal_evt &ev)
    {
        dijun_goodix_hal_evt_cb local_cb = nullptr;
        void *local_ctx = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu);
            local_cb = cb;
            local_ctx = cb_ctx;
        }
        if (local_cb) {
            local_cb(local_ctx, &ev);
        }
    }

    void EmitEnumerated()
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENUMERATED;
        {
            std::lock_guard<std::mutex> lk(mu);
            ev.enum_count = static_cast<uint32_t>(ta_fids.size() > 8u ? 8u : ta_fids.size());
            for (uint32_t i = 0u; i < ev.enum_count; ++i) {
                ev.enum_fids[i] = ta_fids[i];
            }
        }
        EmitEvent(ev);
    }

    void EmitAuthSucceeded(uint32_t fid, uint64_t chal)
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
        ev.hw_fid = fid;
        ev.has_hat = true;
        ev.raw_hat[0] = 0u;
        std::memcpy(ev.raw_hat + 1u, &chal, 8u);
        uint32_t auth_type = 2u;
        std::memcpy(ev.raw_hat + 25u, &auth_type, 4u);
        uint64_t seq = 0ULL;
        {
            std::lock_guard<std::mutex> lk(mu);
            seq = ++hat_nonce_seq;
        }
        std::memcpy(ev.raw_hat + 29u, &seq, 8u);
        for (size_t i = 0u; i < 32u; ++i) {
            ev.raw_hat[37u + i] = static_cast<uint8_t>((seq * 17u + i * 7u + fid) | 1u);
        }
        EmitEvent(ev);
    }

    void EmitAuthFailed()
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
        EmitEvent(ev);
    }

    void EmitLockout(bool permanent, int32_t ms)
    {
        struct dijun_goodix_hal_evt ev {};
        ev.type = permanent ? DIJUN_GHAL_EVT_LOCKOUT_PERMANENT : DIJUN_GHAL_EVT_LOCKOUT_TIMED;
        ev.code = ms;
        EmitEvent(ev);
    }

    void EmitEnrollComplete(uint32_t fid)
    {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (std::find(ta_fids.begin(), ta_fids.end(), fid) == ta_fids.end()) {
                ta_fids.push_back(fid);
            }
        }
        struct dijun_goodix_hal_evt ev {};
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = fid;
        ev.remaining = 0u;
        EmitEvent(ev);
    }

    static int OpOpen(void *ctx, dijun_goodix_hal_evt_cb cb_fn, void *cb_arg)
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        std::lock_guard<std::mutex> lk(m->mu);
        m->cb = cb_fn;
        m->cb_ctx = cb_arg;
        return 0;
    }
    static void OpClose(void *ctx)
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        std::lock_guard<std::mutex> lk(m->mu);
        m->cb = nullptr;
        m->cb_ctx = nullptr;
    }
    static int OpEnroll(void *ctx, const uint8_t[69], uint32_t, uint32_t)
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        uint32_t fid = 0u;
        {
            std::lock_guard<std::mutex> lk(m->mu);
            fid = m->next_enroll_fid++;
        }
        m->EmitEnrollComplete(fid);
        return 0;
    }
    static int OpAuth(void *ctx, uint64_t op_id, uint32_t)
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        {
            std::lock_guard<std::mutex> lk(m->mu);
            m->auth_calls++;
            m->last_auth_chal = op_id;
        }
        struct dijun_goodix_hal_evt acq {};
        acq.type = DIJUN_GHAL_EVT_ACQUIRED;
        acq.code = 1021; /* hal_workmode -> disarms watchdog */
        m->EmitEvent(acq);
        return 0;
    }
    static int OpCancel(void *) { return 0; }
    static int OpEnumerate(void *ctx)
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        bool do_auto = false;
        {
            std::lock_guard<std::mutex> lk(m->mu);
            do_auto = m->auto_enum_on_open;
        }
        if (do_auto) {
            m->EmitEnumerated();
        }
        return 0;
    }
    static int OpRemove(void *ctx, const uint32_t *fids, uint32_t cnt)
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        std::lock_guard<std::mutex> lk(m->mu);
        for (uint32_t i = 0u; i < cnt; ++i) {
            m->removed_fids.push_back(fids[i]);
            m->ta_fids.erase(std::remove(m->ta_fids.begin(), m->ta_fids.end(), fids[i]),
                             m->ta_fids.end());
        }
        return 0;
    }
    static int OpResetLockout(void *ctx, const uint8_t[69])
    {
        auto *m = static_cast<MockGoodixHal *>(ctx);
        std::lock_guard<std::mutex> lk(m->mu);
        m->reset_lockout_calls++;
        return 0;
    }
    static bool OpIsAlive(void *) { return true; }
    static uint64_t OpGenChal(void *) { return 0x47584348414C0001ULL; }
    static int OpRevChal(void *, uint64_t) { return 0; }

    struct dijun_goodix_hal_test_ops MakeOps()
    {
        struct dijun_goodix_hal_test_ops ops {};
        ops.driver_ctx = this;
        ops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
        ops.simulated_mfp_pid = 4935;
        ops.open_hal = OpOpen;
        ops.close_hal = OpClose;
        ops.enroll = OpEnroll;
        ops.authenticate = OpAuth;
        ops.cancel = OpCancel;
        ops.enumerate = OpEnumerate;
        ops.remove = OpRemove;
        ops.reset_lockout = OpResetLockout;
        ops.is_alive = OpIsAlive;
        ops.generate_challenge = OpGenChal;
        ops.revoke_challenge = OpRevChal;
        return ops;
    }
};

class CaptureCb final : public IExecutorCallback {
public:
    std::mutex mu;
    std::condition_variable cv;
    bool got_result = false;
    int32_t result_code = -999;
    std::vector<uint8_t> extra_info;
    std::vector<int32_t> tips;

    void Reset()
    {
        std::lock_guard<std::mutex> lk(mu);
        got_result = false;
        result_code = -999;
        extra_info.clear();
        tips.clear();
    }

    int32_t OnResult(int32_t result, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lk(mu);
        got_result = true;
        result_code = result;
        extra_info = extraInfo;
        cv.notify_all();
        return 0;
    }

    int32_t OnTip(int32_t tip, const std::vector<uint8_t> &extraInfo) override
    {
        (void)extraInfo;
        std::lock_guard<std::mutex> lk(mu);
        tips.push_back(tip);
        return 0;
    }

    int32_t OnMessage(int32_t destRole, const std::vector<uint8_t> &msg) override
    {
        (void)destRole;
        (void)msg;
        return 0;
    }

    bool WaitResult(int timeout_ms = 2000)
    {
        std::unique_lock<std::mutex> lk(mu);
        return cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return got_result; });
    }
};

/* ---------- UA Engine C helpers ---------- */
TEEC_Result InvokeUa(TEEC_Session *sess, uint32_t cmd,
    const void *in_buf, uint32_t in_len,
    void *out_buf, uint32_t out_len,
    UaCommonOutputFfi *common, uint32_t *origin)
{
    std::memset(common, 0, sizeof(*common));
    TEEC_Operation op {};
    op.started = 1U;
    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = const_cast<void *>(in_buf);
    op.params[0].tmpref.size = in_len;
    op.params[1].tmpref.buffer = out_buf;
    op.params[1].tmpref.size = out_len;
    op.params[2].tmpref.buffer = common;
    op.params[2].tmpref.size = sizeof(*common);
    return TEEC_InvokeCommand(sess, cmd, &op, origin);
}

void BuildPin77bSuccess(uint8_t out[77], uint64_t tid, uint64_t ch8, uint8_t seed)
{
    std::memset(out, 0, 77U);
    WriteLe64(out, tid);
    uint8_t *hw = out + 8U;
    hw[0] = 0U;
    WriteLe64(hw + 1U, ch8);
    WriteLe64(hw + 9U, 100ULL);
    WriteLe64(hw + 17U, 0x7777ULL);
    WriteLe32(hw + 25U, UA_AUTH_TYPE_PIN);
    WriteLe64(hw + 29U, 1234ULL);
    for (size_t i = 0u; i < 32u; ++i) hw[37u + i] = static_cast<uint8_t>(seed + i);
}

bool InitUaWithPinAndFp(const std::string &db_dir, const std::string &pin_dir,
    uint64_t pin_tid, uint64_t fp_tid, TEEC_Context *ctx, TEEC_Session *sess)
{
    dijun_teec_router_reset_for_test();
    dijun_teec_router_set_db_dir_for_test(db_dir.c_str());
    dijun_ua_engine_set_pin_state_dir(dijun_ua_engine_global(), pin_dir.c_str());

    uint32_t origin = 0u;
    if (TEEC_InitializeContext(nullptr, ctx) != TEEC_SUCCESS) return false;
    if (TEEC_OpenSession(ctx, sess, &kUaUuid, TEEC_LOGIN_IDENTIFY, nullptr, nullptr, &origin) != TEEC_SUCCESS) {
        return false;
    }
    UaCommonOutputFfi common {};
    UaInitInFfi init_in {};
    std::memcpy(init_in.deviceUdid, "DIJUN-E2E-UDID-0001", 19U);
    uint8_t uout = 0u;
    if (InvokeUa(sess, UA_CMD_INIT, &init_in, sizeof(init_in), &uout, 1u, &common, &origin) != TEEC_SUCCESS ||
        common.result != UA_RESULT_SUCCESS) return false;

    int32_t types[2] = { UA_AUTH_TYPE_PIN, UA_AUTH_TYPE_FINGERPRINT };
    for (int i = 0; i < 2; ++i) {
        UaAddExecutorInFfi ae {};
        UaAddExecutorOutFfi ae_out {};
        ae.authType = types[i];
        ae.executorRole = 3;
        ae.executorSensorHint = 1u;
        ae.executorMatcher = static_cast<uint32_t>(i + 1);
        ae.esl = 3;
        ae.maxTemplateAcl = 4u;
        std::memset(ae.publicKey, 0x31 + i, sizeof(ae.publicKey));
        std::memcpy(ae.deviceUdid, init_in.deviceUdid, sizeof(ae.deviceUdid));
        if (InvokeUa(sess, UA_CMD_ADD_EXECUTOR, &ae, sizeof(ae), &ae_out, sizeof(ae_out),
                     &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) return false;
    }

    UaOpenSessionInFfi os_in { 100 };
    UaOpenSessionOutFfi os_out {};
    if (InvokeUa(sess, UA_CMD_OPEN_SESSION, &os_in, sizeof(os_in), &os_out, sizeof(os_out),
                 &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) return false;

    auto *be_in = new UaBeginEnrollmentInFfi{};
    auto *be_out = new UaScheduleInfoFfi{};
    auto *ue_in = new UaUpdateEnrollmentInFfi{};
    auto *ue_out = new UaUpdateEnrollmentOutFfi{};
    auto *ba_in = new UaBeginAuthInFfi{};
    auto *ba_out = new UaScheduleInfoArray2Ffi{};
    auto *ua_in = new UaUpdateAuthInFfi{};
    auto *ua_out = new UaUpdateAuthOutFfi{};
    bool ok = false;
    do {
        be_in->userId = 100;
        be_in->authType = UA_AUTH_TYPE_PIN;
        be_in->authSubType = 10000;
        be_in->executorSensorHint = 1u;
        if (InvokeUa(sess, UA_CMD_BEGIN_ENROLLMENT, be_in, sizeof(*be_in), be_out, sizeof(*be_out),
                     &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) break;
        uint64_t ch = ReadLe64(be_out->executorMessages[0].data);
        ue_in->userId = 100;
        BuildPin77bSuccess(ue_in->scheduleResult.data, pin_tid, ch, 0x10);
        ue_in->scheduleResult.len = 77u;
        if (InvokeUa(sess, UA_CMD_UPDATE_ENROLLMENT_RESULT, ue_in, sizeof(*ue_in), ue_out, sizeof(*ue_out),
                     &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) break;

        ba_in->contextId = 90001ULL;
        ba_in->baseParam.userId = 100;
        ba_in->baseParam.authTrustLevel = UA_ATL4;
        ba_in->baseParam.executorSensorHint = 1u;
        std::memcpy(ba_in->baseParam.challenge, os_out.challenge, 32u);
        ba_in->authType = UA_AUTH_TYPE_PIN;
        if (InvokeUa(sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                     &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) break;
        ch = ReadLe64(ba_out->data[0].executorMessages[0].data);
        ua_in->contextId = 90001ULL;
        BuildPin77bSuccess(ua_in->scheduleResult.data, pin_tid, ch, 0x20);
        ua_in->scheduleResult.len = 77u;
        if (InvokeUa(sess, UA_CMD_UPDATE_AUTHENTICATION_RESULT, ua_in, sizeof(*ua_in), ua_out, sizeof(*ua_out),
                     &common, &origin) != TEEC_SUCCESS || ua_out->authResult.result != UA_RESULT_SUCCESS) break;

        std::memset(be_in, 0, sizeof(*be_in));
        be_in->userId = 100;
        be_in->authType = UA_AUTH_TYPE_FINGERPRINT;
        be_in->authSubType = 20000;
        be_in->executorSensorHint = 1u;
        be_in->authToken = ua_out->authResult.token;
        if (InvokeUa(sess, UA_CMD_BEGIN_ENROLLMENT, be_in, sizeof(*be_in), be_out, sizeof(*be_out),
                     &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) break;
        uint64_t fch = ReadLe64(be_out->executorMessages[0].data);
        std::memset(ue_in, 0, sizeof(*ue_in));
        ue_in->userId = 100;
        std::memset(ue_in->scheduleResult.data, 0, 77u);
        WriteLe64(ue_in->scheduleResult.data, fp_tid);
        uint8_t *hw = ue_in->scheduleResult.data + 8u;
        hw[0] = 0u;
        WriteLe64(hw + 1u, fch);
        WriteLe32(hw + 25u, UA_AUTH_TYPE_FINGERPRINT);
        for (size_t i = 0u; i < 32u; ++i) hw[37u + i] = static_cast<uint8_t>(0x30 + i);
        ue_in->scheduleResult.len = 77u;
        if (InvokeUa(sess, UA_CMD_UPDATE_ENROLLMENT_RESULT, ue_in, sizeof(*ue_in), ue_out, sizeof(*ue_out),
                     &common, &origin) != TEEC_SUCCESS || common.result != UA_RESULT_SUCCESS) break;
        ok = true;
    } while (0);
    delete ua_out; delete ua_in; delete ba_out; delete ba_in;
    delete ue_out; delete ue_in; delete be_out; delete be_in;

    UaCloseSessionInFfi cs_in { 100 };
    (void)InvokeUa(sess, UA_CMD_CLOSE_SESSION, &cs_in, sizeof(cs_in), &uout, 1u, &common, &origin);
    return ok;
}

bool PerformUaPinUnlock(TEEC_Session *sess, uint64_t pin_tid, uint64_t ctx_id, uint8_t seed)
{
    UaCommonOutputFfi common {};
    uint32_t origin = 0u;
    auto *ba_in = new UaBeginAuthInFfi{};
    auto *ba_out = new UaScheduleInfoArray2Ffi{};
    auto *ua_in = new UaUpdateAuthInFfi{};
    auto *ua_out = new UaUpdateAuthOutFfi{};
    ba_in->contextId = ctx_id;
    ba_in->baseParam.userId = 100;
    ba_in->baseParam.authTrustLevel = UA_ATL4;
    ba_in->baseParam.executorSensorHint = 1u;
    WriteLe64(ba_in->baseParam.challenge, 0x50494E0000000000ULL | ctx_id);
    ba_in->authType = UA_AUTH_TYPE_PIN;
    bool ok = (InvokeUa(sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                        &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS);
    if (ok) {
        uint64_t ch = ReadLe64(ba_out->data[0].executorMessages[0].data);
        ua_in->contextId = ctx_id;
        BuildPin77bSuccess(ua_in->scheduleResult.data, pin_tid, ch, seed);
        ua_in->scheduleResult.len = 77u;
        ok = (InvokeUa(sess, UA_CMD_UPDATE_AUTHENTICATION_RESULT, ua_in, sizeof(*ua_in), ua_out, sizeof(*ua_out),
                       &common, &origin) == TEEC_SUCCESS && ua_out->authResult.result == UA_RESULT_SUCCESS);
    }
    delete ua_out; delete ua_in; delete ba_out; delete ba_in;
    return ok;
}

struct BridgeEnv {
    std::string dir;
    std::string state_dir;
    std::string mpay_base;
    std::string mpay_state;
    std::string pin_state;
    std::string boot_id_file;
    std::string ua_db;
    MockGoodixHal hal;
    struct dijun_goodix_hal_test_ops ops {};
    struct dijun_fp_bridge *bridge = nullptr;
    IFingerprintAuthInterface *vdi_if = nullptr;
    sptr<IAllInOneExecutor> exec;

    void SetupDirs(const std::string &root, const std::string &tag, const std::string &boot_id)
    {
        dir = root + "/" + tag;
        state_dir = dir + "/state";
        mpay_base = dir + "/mpay";
        mpay_state = mpay_base + "/state";
        pin_state = mpay_base + "/pin_state";
        boot_id_file = dir + "/kernel_boot_id";
        ua_db = dir + "/ua_db";
        ::mkdir(dir.c_str(), 0700);
        ::mkdir(state_dir.c_str(), 0700);
        ::mkdir(mpay_base.c_str(), 0750);
        ::mkdir(mpay_state.c_str(), 0750);
        ::mkdir(pin_state.c_str(), 0750);
        ::mkdir(ua_db.c_str(), 0700);
        WriteText(boot_id_file, boot_id + "\n", 0644);
    }

    bool StartBridge(const std::string &sock_dir)
    {
        ops = hal.MakeOps();
        struct dijun_fp_bridge_cfg cfg {};
        cfg.sock_dir = sock_dir.c_str();
        cfg.sock_name = DIJUN_FP_SOCK_NAME;
        cfg.state_dir = state_dir.c_str();
        cfg.allow_self_uid = true;
        cfg.test_hal_ops = &ops;
        cfg.mpay_state_dir = mpay_state.c_str();
        cfg.mpay_pin_state_dir = pin_state.c_str();
        cfg.mpay_proc_boot_id_path = boot_id_file.c_str();
        cfg.post_enroll_settle_ms = 5u;
        cfg.post_enroll_max_wait_ms = 20u;
        bridge = dijun_fp_bridge_create(&cfg);
        if (!bridge) return false;
        if (dijun_fp_bridge_start(bridge) != 0) {
            dijun_fp_bridge_destroy(bridge);
            bridge = nullptr;
            return false;
        }
        vdi_if = FingerprintAuthInterfaceImplGetInstance();
        if (!vdi_if) return false;
        std::vector<sptr<IAllInOneExecutor>> list;
        if (vdi_if->GetExecutorList(list) != 0 || list.empty()) return false;
        exec = list[0];
        return true;
    }

    void StopBridge()
    {
        exec = nullptr;
        if (vdi_if) {
            FingerprintAuthInterfaceImplRelease(vdi_if);
            vdi_if = nullptr;
        }
        if (bridge) {
            dijun_fp_bridge_destroy(bridge);
            bridge = nullptr;
        }
    }

    uint64_t EnrollOne(uint64_t sched_id)
    {
        auto *cb = new CaptureCb();
        sptr<IExecutorCallback> cb_sp(cb);
        std::vector<uint8_t> extra(32, 0);
        uint64_t chal = 0xE001000000000000ULL | sched_id;
        std::memcpy(extra.data(), &chal, 8u);
        std::memcpy(extra.data() + 8u, &sched_id, 8u);
        uint32_t uid = 100u;
        std::memcpy(extra.data() + 16u, &uid, 4u);
        if (exec->Enroll(sched_id, extra, cb_sp) != 0) return 0ULL;
        if (!cb->WaitResult(2000) || cb->result_code != 0) return 0ULL;
        uint64_t tid = 0ULL;
        (void)ExtractTlvU64(cb->extra_info, 100008u, tid);
        return tid;
    }

    bool TriggerMismatch(uint64_t sched_id, const std::vector<uint64_t> &tids,
                         int32_t &out_rc, std::vector<uint8_t> &out_tlv)
    {
        auto *cb = new CaptureCb();
        sptr<IExecutorCallback> cb_sp(cb);
        std::vector<uint8_t> extra(32, 0);
        uint64_t chal = 0xA001000000000000ULL | sched_id;
        std::memcpy(extra.data(), &chal, 8u);
        std::memcpy(extra.data() + 8u, &sched_id, 8u);
        uint32_t uid = 100u;
        std::memcpy(extra.data() + 16u, &uid, 4u);
        int before_auth = 0;
        {
            std::lock_guard<std::mutex> lk(hal.mu);
            before_auth = hal.auth_calls;
        }
        if (exec->Authenticate(sched_id, tids, false, extra, cb_sp) != 0) return false;
        /* If already locked, callback fires immediately; otherwise wait for HAL authenticate then emit failure */
        for (int w = 0; w < 50; ++w) {
            {
                std::lock_guard<std::mutex> lk(cb->mu);
                if (cb->got_result) break;
            }
            {
                std::lock_guard<std::mutex> lk(hal.mu);
                if (hal.auth_calls > before_auth) {
                    break;
                }
            }
            SleepMs(5);
        }
        bool already_done = false;
        {
            std::lock_guard<std::mutex> lk(cb->mu);
            already_done = cb->got_result;
        }
        if (!already_done) {
            hal.EmitAuthFailed();
        }
        if (!cb->WaitResult(2000)) return false;
        out_rc = cb->result_code;
        out_tlv = cb->extra_info;
        return true;
    }
};

/* ---------- UT-FP-02 (Bridge + UA E2E): PIN unlock reset + wrong boot_id / stale timestamp negatives ---------- */
void TestUtFp02PinResetAndNegatives(const std::string &root, const std::string &sock_dir)
{
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    dijun_ua_engine_test_set_mono_offset_ms(0ULL);

    static const std::string kBoot1 = "11111111-aaaa-bbbb-cccc-000000000001";
    static const std::string kWrongBoot = "99999999-aaaa-bbbb-cccc-000000000099";

    BridgeEnv env;
    env.SetupDirs(root, "ut02", kBoot1);
    CHECK(env.StartBridge(sock_dir), "UT-FP-02 start bridge");

    uint64_t tid1 = env.EnrollOne(1001ULL);
    CHECK(tid1 != 0ULL, "UT-FP-02 enroll finger 1");

    TEEC_Context ctx {};
    TEEC_Session sess {};
    CHECK(InitUaWithPinAndFp(env.ua_db, env.pin_state, 0xA201ULL, tid1, &ctx, &sess),
          "UT-FP-02 init UA engine with pin_state_dir");

    /* Trigger 5 consecutive mismatches -> 30s timed lockout */
    int32_t rc = 0;
    std::vector<uint8_t> tlv;
    for (int i = 0; i < 5; ++i) {
        CHECK(env.TriggerMismatch(2000ULL + i, { tid1 }, rc, tlv), "UT-FP-02 mismatch step");
    }
    CHECK(rc == 3, "UT-FP-02 5th mismatch enters lockout rc=3");

    Property prop {};
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-02 GetProperty shows locked");

    int reset_before = 0;
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        reset_before = env.hal.reset_lockout_calls;
    }

    /* Negative 1: Wrong boot_id in last_unlock_ms MUST be strictly rejected */
    uint64_t now_b = BootMsNowWithOffset(0ULL);
    WriteText(env.pin_state + "/last_unlock_ms", kWrongBoot + " " + std::to_string(now_b + 10ULL) + "\n", 0640);
    SleepMs(70);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-02 wrong boot_id strictly rejected (stays locked)");

    /* Negative 2: Matching boot_id but stale timestamp (< lockout_set_boot_ms) MUST be strictly rejected */
    uint64_t stale_ts = (now_b > 5000ULL) ? (now_b - 5000ULL) : 1ULL;
    WriteText(env.pin_state + "/last_unlock_ms", kBoot1 + " " + std::to_string(stale_ts) + "\n", 0640);
    SleepMs(70);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-02 stale pre-lockout timestamp strictly rejected (stays locked)");

    /* Negative 3: Matching boot_id but impossible future timestamp (+60s) MUST be strictly rejected */
    WriteText(env.pin_state + "/last_unlock_ms", kBoot1 + " " + std::to_string(now_b + 60000ULL) + "\n", 0640);
    SleepMs(70);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-02 forged future timestamp strictly rejected (stays locked)");

    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.reset_lockout_calls == reset_before,
              "UT-FP-02 zero DEF_HAL_RESET_LOCKOUT on rejected negative inputs");
    }

    /* Positive: Real verified PIN unlock in dijun_ua_engine publishes valid boot_id last_unlock_ms -> clears FP lock */
    SleepMs(5);
    CHECK(PerformUaPinUnlock(&sess, 0xA201ULL, 3001ULL, 0x55), "UT-FP-02 real UA PIN unlock succeeds");
    SleepMs(80);

    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-02 real PIN unlock cleared FP lockout and restored remainAttempts=5");
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.reset_lockout_calls > reset_before,
              "UT-FP-02 real PIN unlock triggered DEF_HAL_RESET_LOCKOUT");
        reset_before = env.hal.reset_lockout_calls;
    }

    /* Positive 2: Permanent lockout (DIJUN_GHAL_EVT_LOCKOUT_PERMANENT) also cleared ONLY by fresh PIN unlock */
    env.hal.EmitLockout(true, 30000);
    SleepMs(30);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-02 permanent lockout active");
    SleepMs(5);
    CHECK(PerformUaPinUnlock(&sess, 0xA201ULL, 3002ULL, 0x56), "UT-FP-02 2nd real PIN unlock clears permanent lock");
    SleepMs(80);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-02 permanent lockout cleared by real PIN unlock");
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.reset_lockout_calls > reset_before,
              "UT-FP-02 permanent lockout reset triggered DEF_HAL_RESET_LOCKOUT");
    }

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    env.StopBridge();
}

/* ---------- UT-FP-03: 30s expiry -> remain=5, cold-boot clear, same-boot preserve, permanent lock persists ---------- */
void TestUtFp03ExpiryAndRestartSemantics(const std::string &root, const std::string &sock_dir)
{
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    static const std::string kBoot1 = "22222222-aaaa-bbbb-cccc-000000000001";
    static const std::string kBoot2 = "22222222-aaaa-bbbb-cccc-000000000002";

    BridgeEnv env;
    env.SetupDirs(root, "ut03", kBoot1);
    CHECK(env.StartBridge(sock_dir), "UT-FP-03 start bridge");

    uint64_t tid1 = env.EnrollOne(1010ULL);
    CHECK(tid1 != 0ULL, "UT-FP-03 enroll finger 1");

    /* 3a. 5 mismatches -> 30s lockout -> advance +30,001 ms -> remain_attempts == 5 (NOT 1!) */
    int32_t rc = 0;
    std::vector<uint8_t> tlv;
    for (int i = 0; i < 5; ++i) {
        CHECK(env.TriggerMismatch(2100ULL + i, { tid1 }, rc, tlv), "UT-FP-03 fail step");
    }
    CHECK(rc == 3, "UT-FP-03 locked after 5 fails");

    dijun_fp_bridge_test_set_clock_offset_ms(30001ULL);
    Property prop {};
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-03 timed lockout expiry restores remainAttempts=5 (not 1)");

    /* One mismatch after expiry must drop 5 -> 4 (NOT immediately re-lock 30s!) */
    CHECK(env.TriggerMismatch(2110ULL, { tid1 }, rc, tlv), "UT-FP-03 post-expiry single mismatch");
    CHECK(rc == 1, "UT-FP-03 post-expiry single mismatch returns FAIL(1), NOT LOCKED(3)");
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 4 && prop.lockoutDuration == 0,
          "UT-FP-03 post-expiry single mismatch leaves remainAttempts=4");

    /* 3b. Trigger new 30s timed lockout -> same-boot restart after +10s preserves ~20s remaining */
    for (int i = 0; i < 4; ++i) {
        CHECK(env.TriggerMismatch(2120ULL + i, { tid1 }, rc, tlv), "UT-FP-03 relock step");
    }
    CHECK(rc == 3, "UT-FP-03 entered 2nd 30s timed lockout");
    env.StopBridge();

    dijun_fp_bridge_test_set_clock_offset_ms(40001ULL); /* +10,000 ms later on SAME boot_id */
    CHECK(env.StartBridge(sock_dir), "UT-FP-03 same-boot restart");
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 &&
          prop.lockoutDuration >= 18000 && prop.lockoutDuration <= 21000,
          "UT-FP-03 same-boot restart preserves remaining ~20s countdown (not reset to 30s or bypassed)");

    /* 3c. Cold boot (NEW boot_id) clears transient timed lockout immediately (no 30s dead-lock on boot!) */
    env.StopBridge();
    WriteText(env.boot_id_file, kBoot2 + "\n", 0644);
    CHECK(env.StartBridge(sock_dir), "UT-FP-03 cold-boot restart on new boot_id");
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-03 cold boot clears transient timed lockout -> remain=5, lockMs=0");

    /* 3d. Permanent lockout NEVER auto-expires (+120s) AND survives cold boot until real PIN unlock! */
    env.hal.EmitLockout(true, 30000);
    SleepMs(30);
    dijun_fp_bridge_test_set_clock_offset_ms(160001ULL); /* +120s */
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-03 permanent lockout does NOT auto-expire after +120s");
    env.StopBridge();

    static const std::string kBoot3 = "22222222-aaaa-bbbb-cccc-000000000003";
    WriteText(env.boot_id_file, kBoot3 + "\n", 0644);
    CHECK(env.StartBridge(sock_dir), "UT-FP-03 cold boot while permanently locked");
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 0 && prop.lockoutDuration > 0,
          "UT-FP-03 permanent lockout survives cold boot");

    /* Only real PIN unlock under kBoot3 clears permanent lockout */
    uint64_t b3_now = BootMsNowWithOffset(160001ULL);
    WriteText(env.pin_state + "/last_unlock_ms", kBoot3 + " " + std::to_string(b3_now) + "\n", 0640);
    SleepMs(80);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-03 verified PIN unlock clears surviving permanent lockout");

    env.StopBridge();
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
}

/* ---------- UT-FP-04: DIJUN_FP_OP_SET_CACHED_TMPLS Fail-Closed reconciliation & anti-wipe ---------- */
void TestUtFp04SetCachedTmplsReconcile(const std::string &root, const std::string &sock_dir)
{
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    static const std::string kBoot = "33333333-aaaa-bbbb-cccc-000000000001";

    BridgeEnv env;
    env.SetupDirs(root, "ut04", kBoot);
    CHECK(env.StartBridge(sock_dir), "UT-FP-04 start bridge");

    /* Enroll 3 fingers (fids 101, 102, 103) + inject 4th anonymous TA orphan fid 104 */
    uint64_t tid1 = env.EnrollOne(3001ULL);
    uint64_t tid2 = env.EnrollOne(3002ULL);
    uint64_t tid3 = env.EnrollOne(3003ULL);
    CHECK(tid1 != 0ULL && tid2 != 0ULL && tid3 != 0ULL, "UT-FP-04 enrolled 3 fingers");
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        env.hal.ta_fids.push_back(104u);
    }
    env.hal.EmitEnumerated();
    SleepMs(30);

    /* Guard 1: Empty template_count == 0 -> Fail-Closed anti-wipe! */
    CHECK(env.exec->SetCachedTemplates({}) == 0, "UT-FP-04 empty SetCachedTemplates returns 0 (no-op)");
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 4u,
              "UT-FP-04 empty list kept all templates intact (anti-wipe)");
    }

    /* Guard 2: Raw malformed RPC (template_count > 8 and template_id == 0) -> strictly -EINVAL, zero wipes */
    {
        struct dijun_fp_delete_req bad_req {};
        bad_req.template_count = 9u;
        uint32_t rlen = 0u;
        int32_t rc1 = dijun_fp_sock_rpc_retry(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_SET_CACHED_TMPLS,
                                              &bad_req, sizeof(bad_req), nullptr, 0u, &rlen, nullptr, nullptr, 1000);
        CHECK(rc1 == -EINVAL, "UT-FP-04 template_count=9 rejected with -EINVAL");

        std::memset(&bad_req, 0, sizeof(bad_req));
        bad_req.template_count = 1u;
        bad_req.template_ids[0] = 0ULL;
        int32_t rc2 = dijun_fp_sock_rpc_retry(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_SET_CACHED_TMPLS,
                                              &bad_req, sizeof(bad_req), nullptr, 0u, &rlen, nullptr, nullptr, 1000);
        CHECK(rc2 == -EINVAL, "UT-FP-04 template_id=0 rejected with -EINVAL");
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.removed_fids.empty(), "UT-FP-04 malformed RPCs removed zero templates");
    }

    /* Guard 3 (R2 P0-1): Public SetCachedTemplates / OnRegisterFinish MUST Fail-Closed reject
     * oversized (>8) and zero-tid lists BEFORE any truncation or Sidecar RPC, never deleting templates. */
    {
        /* Place real enrolled tid1 at index 8 (9th slot): silent truncation to 8 would wipe tid1! */
        std::vector<uint64_t> oversized9 = {
            9001ULL, 9002ULL, 9003ULL, 9004ULL, 9005ULL, 9006ULL, 9007ULL, 9008ULL, tid1
        };
        std::vector<uint64_t> oversized16;
        for (uint64_t i = 1ULL; i <= 15ULL; ++i) {
            oversized16.push_back(9100ULL + i);
        }
        oversized16.push_back(tid1);
        std::vector<uint64_t> oversized9_dup(9u, tid1);

        CHECK(env.exec->SetCachedTemplates(oversized9) == HDF_ERR_INVALID_PARAM,
              "UT-FP-04 public SetCachedTemplates(9 items, tid1 at #9) rejected with HDF_ERR_INVALID_PARAM");
        CHECK(env.exec->SetCachedTemplates(oversized16) == HDF_ERR_INVALID_PARAM,
              "UT-FP-04 public SetCachedTemplates(16 items) rejected with HDF_ERR_INVALID_PARAM");
        CHECK(env.exec->SetCachedTemplates(oversized9_dup) == HDF_ERR_INVALID_PARAM,
              "UT-FP-04 public SetCachedTemplates(9 duplicated items) rejected with HDF_ERR_INVALID_PARAM");
        CHECK(env.exec->OnRegisterFinish(oversized9, {}, {}) == HDF_ERR_INVALID_PARAM,
              "UT-FP-04 public OnRegisterFinish(9 items) rejected with HDF_ERR_INVALID_PARAM");
        CHECK(env.exec->SetCachedTemplates({ tid1, 0ULL }) == HDF_ERR_INVALID_PARAM,
              "UT-FP-04 public SetCachedTemplates(with 0ULL) rejected with HDF_ERR_INVALID_PARAM");
        SleepMs(40);
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 4u,
              "UT-FP-04 public oversized/zero rejections sent zero RPCs and kept all 4 templates intact");
    }

    /* Positive 1: Authoritative [tid1] prunes local orphans (tid2/102, tid3/103) AND TA anonymous orphan (104)! */
    CHECK(env.exec->SetCachedTemplates({ tid1 }) == 0, "UT-FP-04 SetCachedTemplates([tid1]) ok");
    SleepMs(50);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        bool rm102 = std::find(env.hal.removed_fids.begin(), env.hal.removed_fids.end(), 102u) != env.hal.removed_fids.end();
        bool rm103 = std::find(env.hal.removed_fids.begin(), env.hal.removed_fids.end(), 103u) != env.hal.removed_fids.end();
        bool rm104 = std::find(env.hal.removed_fids.begin(), env.hal.removed_fids.end(), 104u) != env.hal.removed_fids.end();
        bool rm101 = std::find(env.hal.removed_fids.begin(), env.hal.removed_fids.end(), 101u) != env.hal.removed_fids.end();
        CHECK(rm102 && rm103 && rm104 && !rm101 && env.hal.ta_fids.size() == 1u && env.hal.ta_fids[0] == 101u,
              "UT-FP-04 pruned local orphans 102/103 + TA orphan 104 while preserving 101");
    }

    /* Positive 2: Late DIJUN_GHAL_EVT_ENUMERATED arriving AFTER SetCachedTemplates cleans newly seen TA orphan 209 */
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        env.hal.removed_fids.clear();
        env.hal.ta_fids.push_back(209u);
    }
    env.hal.EmitEnumerated();
    SleepMs(80);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        bool rm209 = std::find(env.hal.removed_fids.begin(), env.hal.removed_fids.end(), 209u) != env.hal.removed_fids.end();
        CHECK(rm209 && env.hal.ta_fids.size() == 1u && env.hal.ta_fids[0] == 101u,
              "UT-FP-04 late ENUMERATED pruned anonymous TA orphan 209 asynchronously");
    }

    /* Positive 2b (R2 P2): Public SetCachedTemplates with 8 duplicated tid1 entries MUST deduplicate
     * so auth_tmpl_ids[8] is not saturated and subsequent enrollment is NOT pruned as an orphan! */
    {
        std::vector<uint64_t> dup8(8u, tid1);
        {
            std::lock_guard<std::mutex> lk(env.hal.mu);
            env.hal.removed_fids.clear();
        }
        CHECK(env.exec->SetCachedTemplates(dup8) == 0,
              "UT-FP-04 public SetCachedTemplates(8x duplicated tid1) returns 0");
        SleepMs(40);
        {
            std::lock_guard<std::mutex> lk(env.hal.mu);
            CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 1u && env.hal.ta_fids[0] == 101u,
                  "UT-FP-04 duplicated list preserved tid1 with zero removals");
        }
    }

    /* Positive 3: Multi-finger normal enrollment after 8x-dup sync + ENUMERATED + restart reconciliation */
    uint64_t tid_second = env.EnrollOne(3010ULL); /* fid=104 -> enrolled cleanly */
    CHECK(tid_second != 0ULL && tid_second != tid1, "UT-FP-04 enroll 2nd valid finger");
    env.hal.EmitEnumerated();
    SleepMs(60);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 2u,
              "UT-FP-04 post-dedup enrolled 2nd finger survived ENUMERATED reconciliation (no slot-8 saturation)");
        env.hal.removed_fids.clear();
    }
    env.StopBridge();
    CHECK(env.StartBridge(sock_dir), "UT-FP-04 restart bridge with 2 valid fingers");
    /* Mixed duplicated list via public API preserves both fingers cleanly */
    CHECK(env.exec->SetCachedTemplates({ tid1, tid_second, tid1, tid_second, tid1 }) == 0,
          "UT-FP-04 public SetCachedTemplates(mixed duplicates) returns 0");
    SleepMs(40);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 2u,
              "UT-FP-04 mixed duplicated list preserved both fingers with zero removals");
    }
    CHECK(env.exec->SetCachedTemplates({ tid1, tid_second }) == 0, "UT-FP-04 SetCachedTemplates([tid1, tid2])");
    SleepMs(40);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 2u,
              "UT-FP-04 multi-finger restart reconciliation preserves both fingers with zero removals");
    }

    /* Defense-in-depth (R2 P2): Raw RPC with 8 duplicated entries also deduplicates in Sidecar */
    {
        struct dijun_fp_delete_req raw_dup {};
        raw_dup.template_count = 8u;
        for (uint32_t k = 0u; k < 8u; ++k) {
            raw_dup.template_ids[k] = (k % 2u == 0u) ? tid1 : tid_second;
        }
        uint32_t rlen = 0u;
        int32_t drc = dijun_fp_sock_rpc_retry(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_SET_CACHED_TMPLS,
                                              &raw_dup, sizeof(raw_dup), nullptr, 0u, &rlen, nullptr, nullptr, 1000);
        CHECK(drc == 0, "UT-FP-04 raw RPC 8x duplicated list returns 0");
        uint64_t tid_third = env.EnrollOne(3020ULL);
        CHECK(tid_third != 0ULL && tid_third != tid1 && tid_third != tid_second,
              "UT-FP-04 enroll 3rd finger after raw RPC 8x duplicate sync");
        env.hal.EmitEnumerated();
        SleepMs(60);
        {
            std::lock_guard<std::mutex> lk(env.hal.mu);
            CHECK(env.hal.removed_fids.empty() && env.hal.ta_fids.size() == 3u,
                  "UT-FP-04 sidecar defense-in-depth dedup kept 3rd finger intact on ENUMERATED");
        }
        /* Prune tid_third cleanly so downstream 2-finger auth check stays deterministic */
        CHECK(env.exec->SetCachedTemplates({ tid1, tid_second }) == 0,
              "UT-FP-04 restore 2-finger set before multi-finger auth verification");
        SleepMs(50);
    }

    /* Verify BOTH fingers authenticate cleanly after restart */
    uint32_t fids_to_test[2] = { env.hal.ta_fids[0], env.hal.ta_fids[1] };
    uint64_t expected_tids[2] = { tid1, tid_second };
    for (int k = 0; k < 2; ++k) {
        auto *cb = new CaptureCb();
        sptr<IExecutorCallback> cb_sp(cb);
        uint64_t sched = 3100ULL + k;
        uint64_t chal = 0xAA00000000000000ULL | sched;
        std::vector<uint8_t> extra(32, 0);
        std::memcpy(extra.data(), &chal, 8u);
        std::memcpy(extra.data() + 8u, &sched, 8u);
        int before = 0;
        { std::lock_guard<std::mutex> lk(env.hal.mu); before = env.hal.auth_calls; }
        CHECK(env.exec->Authenticate(sched, { tid1, tid_second }, false, extra, cb_sp) == 0,
              "UT-FP-04 multi-finger auth start");
        for (int w = 0; w < 50; ++w) {
            { std::lock_guard<std::mutex> lk(env.hal.mu); if (env.hal.auth_calls > before) break; }
            SleepMs(5);
        }
        env.hal.EmitAuthSucceeded(fids_to_test[k], chal);
        CHECK(cb->WaitResult(2000) && cb->result_code == 0, "UT-FP-04 multi-finger auth succeeded");
        uint64_t got_tid = 0ULL;
        CHECK(ExtractTlvU64(cb->extra_info, 100008u, got_tid) && got_tid == expected_tids[k],
              "UT-FP-04 multi-finger matched expected template_id");
    }

    env.StopBridge();

    /* Guard 4 (R2 P0-1): While Sidecar is offline (cold-boot pre-ready), public oversized & zero-tid
     * inputs MUST synchronously fail with HDF_ERR_INVALID_PARAM without sending RPC or latching deferred_tmpls_. */
    {
        ::setenv("DIJUN_FP_CONNECT_MAX_MS", "20", 1);
        auto *offline_if = FingerprintAuthInterfaceImplGetInstance();
        CHECK(offline_if != nullptr, "UT-FP-04 offline VDI instance created");
        std::vector<sptr<IAllInOneExecutor>> offline_list;
        CHECK(offline_if != nullptr && offline_if->GetExecutorList(offline_list) == 0 && !offline_list.empty(),
              "UT-FP-04 offline GetExecutorList ok");
        if (!offline_list.empty()) {
            auto offline_exec = offline_list[0];
            std::vector<uint64_t> oversized9 = {
                9201ULL, 9202ULL, 9203ULL, 9204ULL, 9205ULL, 9206ULL, 9207ULL, 9208ULL, tid1
            };
            std::vector<uint64_t> oversized16(16u, 9301ULL);
            CHECK(offline_exec->SetCachedTemplates({ tid1, tid1 }) == 0,
                  "UT-FP-04 offline valid dedup list defers cleanly during coldboot");
            CHECK(offline_exec->SetCachedTemplates(oversized9) == HDF_ERR_INVALID_PARAM,
                  "UT-FP-04 offline oversized 9-item list rejected before RPC/defer");
            CHECK(offline_exec->SetCachedTemplates(oversized16) == HDF_ERR_INVALID_PARAM,
                  "UT-FP-04 offline oversized 16-item list rejected before RPC/defer");
            CHECK(offline_exec->SetCachedTemplates({ tid1, 0ULL }) == HDF_ERR_INVALID_PARAM,
                  "UT-FP-04 offline zero-tid list rejected before RPC/defer");
            CHECK(offline_exec->OnRegisterFinish(oversized9, {}, {}) == HDF_ERR_INVALID_PARAM,
                  "UT-FP-04 offline OnRegisterFinish 9-item list rejected before RPC/defer");
        }
        if (offline_if != nullptr) {
            FingerprintAuthInterfaceImplRelease(offline_if);
        }
        ::unsetenv("DIJUN_FP_CONNECT_MAX_MS");
    }
}

/* ---------- UT-FP-05 (VDI + UA E2E): TLV 100010 <-> GetProperty <-> UA exact ms across 6 boundaries ---------- */
void TestUtFp05VdiUaMsAlignment(const std::string &root, const std::string &sock_dir)
{
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    dijun_ua_engine_test_set_mono_offset_ms(0ULL);
    static const std::string kBoot = "44444444-aaaa-bbbb-cccc-000000000001";

    BridgeEnv env;
    env.SetupDirs(root, "ut05", kBoot);
    CHECK(env.StartBridge(sock_dir), "UT-FP-05 start bridge");
    uint64_t tid1 = env.EnrollOne(4001ULL);
    CHECK(tid1 != 0ULL, "UT-FP-05 enroll finger 1");

    TEEC_Context ctx {};
    TEEC_Session sess {};
    CHECK(InitUaWithPinAndFp(env.ua_db, env.pin_state, 0xA501ULL, tid1, &ctx, &sess), "UT-FP-05 init UA");

    static const int32_t kBoundaryMs[] = { 0, 500, 999, 1000, 10265, 30000 };
    uint64_t off_ms = 0ULL;

    for (size_t i = 0u; i < sizeof(kBoundaryMs) / sizeof(kBoundaryMs[0]); ++i) {
        int32_t target_ms = kBoundaryMs[i];
        dijun_fp_bridge_test_set_clock_offset_ms(off_ms);
        dijun_ua_engine_test_set_mono_offset_ms(off_ms);

        UaCommonOutputFfi common {};
        uint32_t origin = 0u;
        auto *ba_in = new UaBeginAuthInFfi{};
        auto *ba_out = new UaScheduleInfoArray2Ffi{};
        auto *ua_in = new UaUpdateAuthInFfi{};
        auto *ua_out = new UaUpdateAuthOutFfi{};

        ba_in->contextId = 4100ULL + i * 10ULL;
        ba_in->baseParam.userId = 100;
        ba_in->baseParam.authTrustLevel = UA_ATL3;
        ba_in->baseParam.executorSensorHint = 1u;
        ba_in->authType = UA_AUTH_TYPE_FINGERPRINT;
        CHECK(InvokeUa(&sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                       &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS,
              "UT-FP-05 UA BeginAuth");

        auto *cb = new CaptureCb();
        sptr<IExecutorCallback> cb_sp(cb);
        uint64_t sched = ba_out->data[0].scheduleId;
        std::vector<uint8_t> extra(ba_out->data[0].executorMessages[0].data,
                                   ba_out->data[0].executorMessages[0].data + ba_out->data[0].executorMessages[0].len);
        int before = 0;
        { std::lock_guard<std::mutex> lk(env.hal.mu); before = env.hal.auth_calls; }
        CHECK(env.exec->Authenticate(sched, { tid1 }, false, extra, cb_sp) == 0, "UT-FP-05 VDI Authenticate");
        for (int w = 0; w < 50; ++w) {
            { std::lock_guard<std::mutex> lk(env.hal.mu); if (env.hal.auth_calls > before) break; }
            SleepMs(5);
        }

        if (target_ms == 0) {
            env.hal.EmitAuthFailed();
        } else {
            env.hal.EmitLockout(false, target_ms);
        }
        CHECK(cb->WaitResult(2000), "UT-FP-05 VDI OnResult arrived");

        Property prop {};
        CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0, "UT-FP-05 GetProperty");

        uint32_t tlv_ms = 0xFFFFFFFFu;
        CHECK(ExtractTlvU32(cb->extra_info, 100010u, tlv_ms), "UT-FP-05 extract TLV 100010");
        /* Sidecar persists fp_state.bin via fsync before emitting OnResult, so live remaining ms
         * may tick down by a few ms; verify exact millisecond scale (never *1000 or +1s ceiling)
         * and 0 ms drift between VDI TLV 100010 and dijun_ua_engine! */
        if (target_ms == 0) {
            CHECK(tlv_ms == 0u, "UT-FP-05 VDI TLV 100010 exact 0 ms");
            CHECK(prop.lockoutDuration == 0, "UT-FP-05 GetProperty exact 0 ms");
        } else {
            uint32_t lo_ms = (target_ms > 200) ? static_cast<uint32_t>(target_ms - 200) : 1u;
            CHECK(tlv_ms >= lo_ms && tlv_ms <= static_cast<uint32_t>(target_ms),
                  "UT-FP-05 VDI TLV 100010 preserves exact ms (10265 != 11000, 500 != 500000, 999 != 999000)");
            CHECK(prop.lockoutDuration <= static_cast<int32_t>(tlv_ms) &&
                  prop.lockoutDuration >= static_cast<int32_t>(tlv_ms > 200u ? tlv_ms - 200u : 0u),
                  "UT-FP-05 GetProperty aligns with TLV 100010");
        }

        /* Feed exact VDI TLV straight into dijun_ua_engine */
        ua_in->contextId = ba_in->contextId;
        ua_in->scheduleResult.len = static_cast<uint32_t>(cb->extra_info.size());
        std::memcpy(ua_in->scheduleResult.data, cb->extra_info.data(), cb->extra_info.size());
        CHECK(InvokeUa(&sess, UA_CMD_UPDATE_AUTHENTICATION_RESULT, ua_in, sizeof(*ua_in), ua_out, sizeof(*ua_out),
                       &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS,
              "UT-FP-05 UA UpdateAuthenticationResult");
        CHECK(ua_out->authResult.lockoutDuration == static_cast<int32_t>(tlv_ms),
              "UT-FP-05 UA lockoutDuration exact 0ms drift vs VDI TLV 100010 (no +1s rounding)");

        if (target_ms > 0) {
            /* Advance exact target_ms + 5ms -> BOTH Sidecar AND UA unlock simultaneously! */
            off_ms += static_cast<uint64_t>(target_ms) + 5ULL;
            dijun_fp_bridge_test_set_clock_offset_ms(off_ms);
            dijun_ua_engine_test_set_mono_offset_ms(off_ms);
            CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 &&
                  prop.lockoutDuration == 0 && prop.remainAttempts == 5,
                  "UT-FP-05 Sidecar unlocked at exact deadline");
            ba_in->contextId = 4100ULL + i * 10ULL + 5ULL;
            CHECK(InvokeUa(&sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                           &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS,
                  "UT-FP-05 UA BeginAuthentication unlocked at exact same deadline (zero 12300110 race)");
            UaCancelAuthInFfi canc { ba_in->contextId };
            uint8_t uout = 0u;
            (void)InvokeUa(&sess, UA_CMD_CANCEL_AUTHENTICATION, &canc, sizeof(canc), &uout, 1u, &common, &origin);
        } else {
            /* Restore remainAttempts back to 5 via valid auth or cancel */
            UaCancelAuthInFfi canc { ba_in->contextId };
            uint8_t uout = 0u;
            (void)InvokeUa(&sess, UA_CMD_CANCEL_AUTHENTICATION, &canc, sizeof(canc), &uout, 1u, &common, &origin);
            CHECK(PerformUaPinUnlock(&sess, 0xA501ULL, 4800ULL + i, 0x61), "UT-FP-05 reset via PIN");
            SleepMs(60);
        }
        off_ms += 100ULL;
        delete ua_out; delete ua_in; delete ba_out; delete ba_in;
    }

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    env.StopBridge();
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    dijun_ua_engine_test_set_mono_offset_ms(0ULL);
}

/* ---------- UT-FP-06: Full E2E Replay of 14:43:47 -> 14:44:17 Incident + Multi-Thread Stress ---------- */
void TestUtFp06FullIncidentReplayAndStress(const std::string &root, const std::string &sock_dir)
{
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    dijun_ua_engine_test_set_mono_offset_ms(0ULL);

    static const std::string kBootPrev = "55555555-aaaa-bbbb-cccc-000000000075";
    static const std::string kBootLive = "55555555-aaaa-bbbb-cccc-000000000079";

    /* Phase 1: Seed broken boot_75 state (ta=4, local=3, UserIAM=1, persisted rem=0 lockMs=30000) */
    BridgeEnv env;
    env.SetupDirs(root, "ut06", kBootPrev);
    env.hal.next_enroll_fid = 2171918159u;
    CHECK(env.StartBridge(sock_dir), "UT-FP-06 boot_75 start");

    uint64_t tid1 = env.EnrollOne(6001ULL); /* fid=2171918159 (finger 1, known to UserIAM) */
    env.hal.next_enroll_fid = 3641467217u;
    uint64_t tid2 = env.EnrollOne(6002ULL); /* fid=3641467217 (orphan finger 2, missing from UserIAM) */
    env.hal.next_enroll_fid = 3598024442u;
    uint64_t tid3 = env.EnrollOne(6003ULL); /* fid=3598024442 (orphan finger 3) */
    CHECK(tid1 != 0ULL && tid2 != 0ULL && tid3 != 0ULL, "UT-FP-06 seeded 3 local templates");
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        env.hal.ta_fids.push_back(3999000001u); /* 4th anonymous TA orphan */
    }
    /* Exhaust 5 attempts on boot_75 -> persists rem=0, lockMs=30000, templates_locked=0 */
    int32_t rc = 0;
    std::vector<uint8_t> tlv;
    for (int i = 0; i < 5; ++i) {
        CHECK(env.TriggerMismatch(6010ULL + i, { tid1 }, rc, tlv), "UT-FP-06 boot_75 exhaust attempts");
    }
    CHECK(rc == 3, "UT-FP-06 boot_75 locked 30s and persisted to fp_state.bin");
    env.StopBridge();

    /* Phase 2: Cold boot into boot_79 (new boot_id) */
    WriteText(env.boot_id_file, kBootLive + "\n", 0644);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        env.hal.removed_fids.clear();
        env.hal.reset_lockout_calls = 0;
    }
    CHECK(env.StartBridge(sock_dir), "UT-FP-06 boot_79 cold start");

    /* Fix C verification on cold boot: transient 30s lockout cleared immediately! */
    Property prop {};
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-06 boot_79 cleared stale boot_75 30s lockout -> remain=5, lockMs=0");

    /* Fix A verification: UserIAM syncs authoritative [tid1] -> prunes all 3 orphans (local + TA) */
    CHECK(env.exec->SetCachedTemplates({ tid1 }) == 0, "UT-FP-06 boot_79 SetCachedTemplates([tid1])");
    SleepMs(50);
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.ta_fids.size() == 1u && env.hal.ta_fids[0] == 2171918159u && env.hal.removed_fids.size() == 3u,
              "UT-FP-06 boot_79 reconciled ta=4/local=3/UserIAM=1 -> clean 1/1/1");
    }

    TEEC_Context ctx {};
    TEEC_Session sess {};
    CHECK(InitUaWithPinAndFp(env.ua_db, env.pin_state, 0xA601ULL, tid1, &ctx, &sess), "UT-FP-06 init UA");

    /* Fix B verification: Arm lockscreen FP auth, sleep 2h03m05s (7,385,027 ms), press finger 1 -> SUCCESS! */
    UaCommonOutputFfi common {};
    uint32_t origin = 0u;
    auto *ba_in = new UaBeginAuthInFfi{};
    auto *ba_out = new UaScheduleInfoArray2Ffi{};
    auto *ua_in = new UaUpdateAuthInFfi{};
    auto *ua_out = new UaUpdateAuthOutFfi{};

    ba_in->contextId = 0x8A34ULL;
    ba_in->baseParam.userId = 100;
    ba_in->baseParam.authTrustLevel = UA_ATL3;
    ba_in->baseParam.executorSensorHint = 1u;
    WriteLe64(ba_in->baseParam.challenge, 0x1443470014441700ULL);
    ba_in->authType = UA_AUTH_TYPE_FINGERPRINT;
    CHECK(InvokeUa(&sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                   &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS,
          "UT-FP-06 arm lockscreen FP context at 12:40:41");

    auto *cb = new CaptureCb();
    sptr<IExecutorCallback> cb_sp(cb);
    uint64_t sched = ba_out->data[0].scheduleId;
    uint64_t chal = ReadLe64(ba_out->data[0].executorMessages[0].data);
    std::vector<uint8_t> extra(ba_out->data[0].executorMessages[0].data,
                               ba_out->data[0].executorMessages[0].data + ba_out->data[0].executorMessages[0].len);
    int before = 0;
    { std::lock_guard<std::mutex> lk(env.hal.mu); before = env.hal.auth_calls; }
    CHECK(env.exec->Authenticate(sched, { tid1 }, false, extra, cb_sp) == 0, "UT-FP-06 VDI armed");
    for (int w = 0; w < 50; ++w) {
        { std::lock_guard<std::mutex> lk(env.hal.mu); if (env.hal.auth_calls > before) break; }
        SleepMs(5);
    }

    uint64_t off_ms = 7385027ULL; /* Exact 2h03m05s screen-off idle */
    dijun_fp_bridge_test_set_clock_offset_ms(off_ms);
    dijun_ua_engine_test_set_mono_offset_ms(off_ms);

    env.hal.EmitAuthSucceeded(2171918159u, chal);
    CHECK(cb->WaitResult(2000) && cb->result_code == 0, "UT-FP-06 14:43:47 VDI OnResult(0)");
    ua_in->contextId = 0x8A34ULL;
    ua_in->scheduleResult.len = static_cast<uint32_t>(cb->extra_info.size());
    std::memcpy(ua_in->scheduleResult.data, cb->extra_info.data(), cb->extra_info.size());
    CHECK(InvokeUa(&sess, UA_CMD_UPDATE_AUTHENTICATION_RESULT, ua_in, sizeof(*ua_in), ua_out, sizeof(*ua_out),
                   &common, &origin) == TEEC_SUCCESS &&
          common.result == UA_RESULT_SUCCESS && ua_out->authResult.result == UA_RESULT_SUCCESS &&
          ua_out->authResult.token.len == 140u,
          "UT-FP-06 14:43:47 2h03m screen-off FP unlock SUCCEEDS (zero ret:8 / 12300109)");

    /* Fix D + Fix C E2E: Lockout -> 10265 ms remaining exact match -> PIN unlock -> immediate FP unlock! */
    for (int i = 0; i < 5; ++i) {
        CHECK(env.TriggerMismatch(6200ULL + i, { tid1 }, rc, tlv), "UT-FP-06 trigger 30s lockout");
    }
    CHECK(rc == 3, "UT-FP-06 locked 30s");

    /* Advance 19,735 ms -> ~10,265 ms remaining, query lockout via Authenticate -> TLV 100010 exact ms! */
    off_ms += 19735ULL;
    dijun_fp_bridge_test_set_clock_offset_ms(off_ms);
    dijun_ua_engine_test_set_mono_offset_ms(off_ms);

    ba_in->contextId = 0x8A50ULL;
    CHECK(InvokeUa(&sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                   &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS,
          "UT-FP-06 begin locked probe at 14:44:06");
    CHECK(env.TriggerMismatch(ba_out->data[0].scheduleId, { tid1 }, rc, tlv) && rc == 3,
          "UT-FP-06 Sidecar returns already_locked");
    uint32_t tlv_10265 = 0u;
    CHECK(ExtractTlvU32(tlv, 100010u, tlv_10265) && tlv_10265 >= 10000u && tlv_10265 <= 10300u,
          "UT-FP-06 TLV 100010 exact ms around 10265 (never 11000)");
    ua_in->contextId = 0x8A50ULL;
    ua_in->scheduleResult.len = static_cast<uint32_t>(tlv.size());
    std::memcpy(ua_in->scheduleResult.data, tlv.data(), tlv.size());
    CHECK(InvokeUa(&sess, UA_CMD_UPDATE_AUTHENTICATION_RESULT, ua_in, sizeof(*ua_in), ua_out, sizeof(*ua_out),
                   &common, &origin) == TEEC_SUCCESS &&
          ua_out->authResult.result == UA_RESULT_LOCKED &&
          ua_out->authResult.lockoutDuration == static_cast<int32_t>(tlv_10265),
          "UT-FP-06 UA lockoutDuration exactly matches Sidecar TLV (zero 735ms drift)");

    /* User enters real 6-digit PIN at 14:43:53 -> clears BOTH UA and Sidecar immediately! */
    int resets_before = 0;
    { std::lock_guard<std::mutex> lk(env.hal.mu); resets_before = env.hal.reset_lockout_calls; }
    CHECK(PerformUaPinUnlock(&sess, 0xA601ULL, 0x8A60ULL, 0x77), "UT-FP-06 real PIN unlock succeeds");
    SleepMs(80);
    CHECK(env.exec->GetProperty({ tid1 }, {}, prop) == 0 && prop.remainAttempts == 5 && prop.lockoutDuration == 0,
          "UT-FP-06 PIN unlock immediately cleared Sidecar lockout to remain=5");
    {
        std::lock_guard<std::mutex> lk(env.hal.mu);
        CHECK(env.hal.reset_lockout_calls > resets_before, "UT-FP-06 PIN unlock invoked DEF_HAL_RESET_LOCKOUT");
    }

    /* Immediately re-lock and unlock via finger 1 -> ZERO 12300110, ZERO 1-fail-relock! */
    ba_in->contextId = 0x8A70ULL;
    WriteLe64(ba_in->baseParam.challenge, 0x2026121514441800ULL);
    CHECK(InvokeUa(&sess, UA_CMD_BEGIN_AUTHENTICATION, ba_in, sizeof(*ba_in), ba_out, sizeof(*ba_out),
                   &common, &origin) == TEEC_SUCCESS && common.result == UA_RESULT_SUCCESS,
          "UT-FP-06 immediate post-PIN BeginAuth succeeds (zero 12300110)");
    cb->Reset();
    sched = ba_out->data[0].scheduleId;
    chal = ReadLe64(ba_out->data[0].executorMessages[0].data);
    extra.assign(ba_out->data[0].executorMessages[0].data,
                 ba_out->data[0].executorMessages[0].data + ba_out->data[0].executorMessages[0].len);
    { std::lock_guard<std::mutex> lk(env.hal.mu); before = env.hal.auth_calls; }
    CHECK(env.exec->Authenticate(sched, { tid1 }, false, extra, cb_sp) == 0, "UT-FP-06 post-PIN VDI auth");
    for (int w = 0; w < 50; ++w) {
        { std::lock_guard<std::mutex> lk(env.hal.mu); if (env.hal.auth_calls > before) break; }
        SleepMs(5);
    }
    env.hal.EmitAuthSucceeded(2171918159u, chal);
    CHECK(cb->WaitResult(2000) && cb->result_code == 0, "UT-FP-06 post-PIN finger 1 match ok");
    ua_in->contextId = 0x8A70ULL;
    ua_in->scheduleResult.len = static_cast<uint32_t>(cb->extra_info.size());
    std::memcpy(ua_in->scheduleResult.data, cb->extra_info.data(), cb->extra_info.size());
    CHECK(InvokeUa(&sess, UA_CMD_UPDATE_AUTHENTICATION_RESULT, ua_in, sizeof(*ua_in), ua_out, sizeof(*ua_out),
                   &common, &origin) == TEEC_SUCCESS && ua_out->authResult.result == UA_RESULT_SUCCESS,
          "UT-FP-06 post-PIN FP unlock succeeds cleanly");

    /* Phase 3: 4-thread TSan concurrency stress over GetProperty + SetCachedTemplates + PIN unlock poll */
    struct StressCtx {
        BridgeEnv *env;
        TEEC_Session *sess;
        uint64_t tid;
    } sctx { &env, &sess, tid1 };

    pthread_t th[4];
    auto worker = [](void *raw) -> void * {
        auto *sc = static_cast<StressCtx *>(raw);
        for (int i = 0; i < 20; ++i) {
            Property p {};
            (void)sc->env->exec->GetProperty({ sc->tid }, {}, p);
            if ((i % 4) == 0) {
                (void)sc->env->exec->SetCachedTemplates({ sc->tid });
            } else if ((i % 4) == 1) {
                (void)sc->env->exec->SetCachedTemplates({});
            }
        }
        return nullptr;
    };
    for (int t = 0; t < 4; ++t) {
        CHECK(::pthread_create(&th[t], nullptr, worker, &sctx) == 0, "UT-FP-06 spawn TSan stress thread");
    }
    for (int t = 0; t < 4; ++t) {
        CHECK(::pthread_join(th[t], nullptr) == 0, "UT-FP-06 join TSan stress thread");
    }

    delete ua_out; delete ua_in; delete ba_out; delete ba_in;
    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    env.StopBridge();
    dijun_fp_bridge_test_set_clock_offset_ms(0ULL);
    dijun_ua_engine_test_set_mono_offset_ms(0ULL);
}

} // namespace

int main()
{
    int fd_before = CountOpenFds();
    const char *base_tmp = std::getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = std::getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = ".";

    std::string root = std::string(base_tmp) + "/ut_fp_e2e_" + std::to_string(::getpid());
    ::mkdir(root.c_str(), 0700);
    /* Short relative socket dir to stay well under UNIX sun_path[108] */
    const char *sock_env = std::getenv("DIJUN_TEST_SOCK_DIR");
    std::string sock_dir = (sock_env && sock_env[0]) ? std::string(sock_env) : ".";
    ::setenv("DIJUN_SIDECAR_SOCK_DIR", sock_dir.c_str(), 1);
    ::setenv("DIJUN_SC_SOCK_DIR", sock_dir.c_str(), 1);
    ::setenv("DIJUN_FP_SOCK_DIR", sock_dir.c_str(), 1);

    TestUtFp02PinResetAndNegatives(root, sock_dir);
    TestUtFp03ExpiryAndRestartSemantics(root, sock_dir);
    TestUtFp04SetCachedTmplsReconcile(root, sock_dir);
    TestUtFp05VdiUaMsAlignment(root, sock_dir);
    TestUtFp06FullIncidentReplayAndStress(root, sock_dir);

    dijun_teec_router_reset_for_test();
    CleanTree(root);

    int fd_after = CountOpenFds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "zero FD leak");

    int checks = g_checks.load();
    int fails = g_fails.load();
    std::printf("SUMMARY test_fix_fp_4rootcause_e2e checks=%d fails=%d fd_delta=%d\n",
                checks, fails, fd_delta);
    return (fails == 0) ? 0 : 1;
}
