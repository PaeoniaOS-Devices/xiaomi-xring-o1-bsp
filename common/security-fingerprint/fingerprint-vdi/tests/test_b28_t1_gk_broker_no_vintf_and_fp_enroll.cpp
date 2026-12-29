/* SPDX-License-Identifier: Apache-2.0
 * test_b28_t1_gk_broker_no_vintf_and_fp_enroll.cpp
 * Host 3-mode (Normal + ASan/UBSan/LSan + TSan, fd_delta=0) regression test for b000028 Track-1:
 *   1. Models real OS4 Sidecar servicemanager VINTF gate (disassembled servicemanager 0xeb54..0xeb6c
 *      + libbinder.so 0xca260 Stability::requiresVintfDeclaration):
 *      - Any binder marked with AIBinder_markVintfStability() whose service name is NOT in the
 *        Sidecar VINTF XML manifest is strictly REJECTED by AServiceManager_addService() (-EINVAL),
 *        reproducing the b000027 12x gk_broker_offline (-ENODEV) failure mode.
 *      - Real production bionic_hal_adapter.c::gk_hat_broker_ensure_registered() MUST NOT invoke
 *        AIBinder_markVintfStability() on internal Sidecar service dijun.internal.IGkHatBroker/default
 *        and MUST register cleanly without a VINTF manifest entry.
 *      - Boot-race lazy recovery: if initial addService() fails during dijun_hal_global_init(),
 *        subsequent dijun_gk_dispatch() automatically retries gk_hat_broker_ensure_registered().
 *   2. Proves full fingerprint enrollment + resetLockout via real IGkHatBroker::onTransact ->
 *      dijun_gk_mint_fp_hat() -> MiTEE Gatekeeper::VERIFY with ZERO 990199 / ZERO Gatekeeper::ENROLL
 *      slot pollution, while preserving VINTF stability on Goodix ISessionCallback.
 *   3. Proves full PIN change 2PC flow across dijun_ua_engine + bionic_hal_adapter:
 *      UpdateEnrollmentResult(0x0001 -> 0x0002) -> DeleteCredential(0x0001) returns oldInfo ->
 *      DIJUN_GK_OP_DELETE(old_tid) is a safe noop preserving MiTEE new PIN slot -> PIN & FP stay working.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

extern "C" {
#include "aidl_km3_gk_client.h"
#include "bionic_hal_adapter.h"
#include "crypto_dyn.h"
#include "dijun_sec_fp_proto.h"
#include "goodix_us_hal_client.h"
#include "dijun_teec_abi.h"
#include "dijun_userauth_router.h"
#include "dijun_ua_crypto.h"
#include "dijun_ua_engine.h"
#include "dijun_userauth_ta_ffi.h"
}

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define TEXPECT(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { \
        g_fail.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "[B28_T1_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define TCHECK(cond, msg) do { \
    bool _ok = (cond); \
    TEXPECT(_ok, msg); \
    if (!_ok) return; \
} while (0)

/* ---- HiLogPrint stub for dijun_ua_engine / dijun_teec_router ---- */
static std::mutex g_hilog_mu;
static std::string g_hilog_buf;

extern "C" __attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
    (void)type; (void)domain;
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = 0;
    if (fmt && std::strcmp(fmt, "%{public}s") == 0) {
        const char *msg = va_arg(ap, const char *);
        n = std::snprintf(line, sizeof(line), "[%d:%s] %s\n", level, tag ? tag : "", msg ? msg : "");
    } else {
        n = std::vsnprintf(line, sizeof(line), fmt ? fmt : "", ap);
    }
    va_end(ap);
    if (n > 0) {
        std::lock_guard<std::mutex> lk(g_hilog_mu);
        if (g_hilog_buf.size() < 65536u) {
            g_hilog_buf.append(line, static_cast<size_t>(n < (int)sizeof(line) ? n : (int)sizeof(line) - 1));
        }
    }
    return n;
}

static bool hilog_has(const char *needle)
{
    std::lock_guard<std::mutex> lk(g_hilog_mu);
    return g_hilog_buf.find(needle) != std::string::npos;
}

static int count_open_fds(void)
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

static void rm_tree(const std::string &dir)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
        std::string p = dir + "/" + de->d_name;
        struct stat st;
        if (lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree(p);
        } else {
            (void)unlink(p.c_str());
        }
    }
    closedir(d);
    (void)rmdir(dir.c_str());
}

static bool read_all_text(const std::string &path, std::string *out)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    out->clear();
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        out->append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return true;
}

static uint32_t htobe32_local(uint32_t x)
{
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0xFF000000u) >> 24);
}

static uint64_t htobe64_local(uint64_t x)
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

/* ============================================================================
 * 1. Strict Single-Slot Mock MiTEE Gatekeeper TA + Hardware KeyMint V3 Mock
 * ============================================================================ */
static const uint8_t kWrapKey[32] = {
    0x42,0x32,0x38,0x54,0x31,0x4B,0x4D,0x33,0x57,0x52,0x41,0x50,0x4B,0x45,0x59,0x01,
    0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xA9,0xBA,0xCB,0xDC,0xED,0xFE,0x0F
};

static const uint8_t kAuthTokenKey[32] = {
    0x4D,0x49,0x54,0x45,0x45,0x5F,0x41,0x55,0x54,0x48,0x54,0x4F,0x4B,0x45,0x4E,0x5F,
    0x4B,0x45,0x59,0x5F,0x44,0x49,0x4A,0x55,0x4E,0x5F,0x58,0x52,0x49,0x4E,0x47,0x38
};

static void compute_mitee_hat_mac(int64_t chal, int64_t suid, int64_t aid,
                                  int32_t auth_type, int64_t ts_ms, uint8_t out_mac[32])
{
    uint8_t msg[37];
    std::memset(msg, 0, sizeof(msg));
    msg[0] = 0u;
    uint64_t c = static_cast<uint64_t>(chal);
    uint64_t u = static_cast<uint64_t>(suid);
    uint64_t a = static_cast<uint64_t>(aid);
    uint32_t t_be = htobe32_local(static_cast<uint32_t>(auth_type));
    uint64_t ts_be = htobe64_local(static_cast<uint64_t>(ts_ms));
    std::memcpy(msg + 1u,  &c, 8u);
    std::memcpy(msg + 9u,  &u, 8u);
    std::memcpy(msg + 17u, &a, 8u);
    std::memcpy(msg + 25u, &t_be, 4u);
    std::memcpy(msg + 29u, &ts_be, 8u);
    unsigned int mlen = 32u;
    (void)HMAC(EVP_sha256(), kAuthTokenKey, sizeof(kAuthTokenKey), msg, sizeof(msg), out_mac, &mlen);
}

struct SingleSlotMiTeeTa {
    std::mutex mu;
    bool occupied = false;
    int32_t active_uid = -1;
    int64_t active_sid = 0;
    uint32_t slot_epoch = 0u;
    uint8_t active_handle[58] = {};
    uint32_t active_secret_len = 0u;
    uint8_t active_secret[64] = {};
    std::atomic<uint32_t> enroll_calls{0u};
    std::atomic<uint32_t> verify_calls{0u};
    std::atomic<uint32_t> delete_calls{0u};
    std::atomic<int64_t> ts_seq{200000};
};

static SingleSlotMiTeeTa g_ta;

struct KmOpMock {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[512];
    uint32_t aad_len;
};

extern "C" {
static bool mock_km_online(void) { return true; }
static bool mock_gk_online(void) { return true; }

static int32_t mock_km_gen(const struct km3_key_param *, uint32_t,
                           const uint8_t *, uint32_t,
                           const struct km3_key_param *, uint32_t,
                           const uint8_t *, uint32_t,
                           struct km3_key_result *out)
{
    std::memset(out, 0, sizeof(*out));
    out->key_blob = static_cast<uint8_t *>(std::malloc(32u));
    if (!out->key_blob) return KM3_ERR_OFFLINE;
    std::memcpy(out->key_blob, kWrapKey, 32u);
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km_begin(int32_t purpose, const uint8_t *kb, uint32_t kbl,
                             const struct km3_key_param *params, uint32_t pc,
                             const struct gk1_hw_auth_token *,
                             km3_op_t **out_op, int64_t *out_chal,
                             uint8_t *out_nonce, uint32_t *out_nlen)
{
    if (!kb || kbl != 32u || !out_op) return KM3_ERR_INVALID_ARG;
    auto *op = static_cast<KmOpMock *>(std::calloc(1u, sizeof(KmOpMock)));
    if (!op) return KM3_ERR_OFFLINE;
    op->purpose = purpose;
    std::memcpy(op->key, kb, 32u);
    if (purpose == KM3_PURPOSE_ENCRYPT) {
        if (RAND_bytes(op->nonce, 12) != 1) { std::free(op); return KM3_ERR_OFFLINE; }
        if (out_nonce && out_nlen && *out_nlen >= 12u) {
            std::memcpy(out_nonce, op->nonce, 12u);
            *out_nlen = 12u;
        }
    } else {
        for (uint32_t i = 0u; i < pc; ++i) {
            if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12u) {
                std::memcpy(op->nonce, params[i].blob, 12u);
            }
        }
    }
    if (out_chal) *out_chal = 0;
    *out_op = reinterpret_cast<km3_op_t *>(op);
    return KM3_OK;
}

static int32_t mock_km_uaad(km3_op_t *oh, const uint8_t *aad, uint32_t al, const struct gk1_hw_auth_token *)
{
    auto *op = reinterpret_cast<KmOpMock *>(oh);
    if (!op || al > sizeof(op->aad)) return KM3_ERR_INVALID_ARG;
    std::memcpy(op->aad, aad, al);
    op->aad_len = al;
    return KM3_OK;
}

static int32_t mock_km_upd(km3_op_t *oh, const uint8_t *in, uint32_t il,
                           const struct gk1_hw_auth_token *, uint8_t **ob, uint32_t *ol)
{
    auto *op = reinterpret_cast<KmOpMock *>(oh);
    if (!op || op->purpose != KM3_PURPOSE_DECRYPT || il < 16u) return KM3_ERR_INVALID_ARG;
    uint32_t cl = il - 16u;
    auto *pt = static_cast<uint8_t *>(std::malloc(cl ? cl : 1u));
    if (!pt) return KM3_ERR_OFFLINE;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    int ok = ctx &&
             EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
             EVP_DecryptInit_ex(ctx, nullptr, nullptr, op->key, op->nonce) == 1 &&
             (op->aad_len == 0u || EVP_DecryptUpdate(ctx, nullptr, &l1, op->aad, static_cast<int>(op->aad_len)) == 1) &&
             EVP_DecryptUpdate(ctx, pt, &l1, in, static_cast<int>(cl)) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t *>(in + cl)) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt + l1, &l2) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (!ok) { std::free(pt); return KM3_ERR_VERIFICATION; }
    *ob = pt;
    *ol = static_cast<uint32_t>(l1 + l2);
    return KM3_OK;
}

static int32_t mock_km_fin(km3_op_t *oh, const uint8_t *in, uint32_t il,
                           const uint8_t *, uint32_t, const struct gk1_hw_auth_token *,
                           uint8_t **ob, uint32_t *ol)
{
    auto *op = reinterpret_cast<KmOpMock *>(oh);
    if (!op) return KM3_ERR_INVALID_ARG;
    if (op->purpose == KM3_PURPOSE_DECRYPT) {
        std::free(op);
        *ob = nullptr;
        *ol = 0u;
        return KM3_OK;
    }
    auto *ct = static_cast<uint8_t *>(std::malloc(il + 16u));
    if (!ct) { std::free(op); return KM3_ERR_OFFLINE; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    int ok = ctx &&
             EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
             EVP_EncryptInit_ex(ctx, nullptr, nullptr, op->key, op->nonce) == 1 &&
             (op->aad_len == 0u || EVP_EncryptUpdate(ctx, nullptr, &l1, op->aad, static_cast<int>(op->aad_len)) == 1) &&
             EVP_EncryptUpdate(ctx, ct, &l1, in, static_cast<int>(il)) == 1 &&
             EVP_EncryptFinal_ex(ctx, ct + l1, &l2) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ct + l1 + l2) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    std::free(op);
    if (!ok) { std::free(ct); return KM3_ERR_OFFLINE; }
    *ob = ct;
    *ol = static_cast<uint32_t>(l1 + l2 + 16);
    return KM3_OK;
}

static int32_t mock_km_abort(km3_op_t *oh) { std::free(oh); return KM3_OK; }

static int32_t mock_gk_enroll(int32_t uid, const uint8_t *, uint32_t,
                              const uint8_t *, uint32_t,
                              const uint8_t *ns, uint32_t nsl,
                              struct gk1_enroll_res *out)
{
    g_ta.enroll_calls.fetch_add(1u, std::memory_order_acq_rel);
    if (!ns || nsl == 0u || nsl > 64u || !out) return -EINVAL;
    std::memset(out, 0, sizeof(*out));
    std::lock_guard<std::mutex> lk(g_ta.mu);
    g_ta.occupied = true;
    g_ta.active_uid = uid;
    g_ta.slot_epoch++;
    g_ta.active_sid = static_cast<int64_t>(0x4D54454500000000ULL |
                      (static_cast<uint64_t>(g_ta.slot_epoch) << 16) |
                      static_cast<uint32_t>(uid & 0xFFFF));
    g_ta.active_secret_len = nsl;
    std::memset(g_ta.active_secret, 0, sizeof(g_ta.active_secret));
    std::memcpy(g_ta.active_secret, ns, nsl);

    std::memset(g_ta.active_handle, 0, sizeof(g_ta.active_handle));
    g_ta.active_handle[0] = 2u;
    std::memcpy(g_ta.active_handle + 2u, &g_ta.active_sid, 8u);
    std::memcpy(g_ta.active_handle + 10u, &g_ta.active_uid, 4u);
    std::memcpy(g_ta.active_handle + 14u, &g_ta.slot_epoch, 4u);
    unsigned int mlen = 32u;
    (void)HMAC(EVP_sha256(), kAuthTokenKey, sizeof(kAuthTokenKey),
               ns, nsl, g_ta.active_handle + 26u, &mlen);

    auto *h = static_cast<uint8_t *>(std::malloc(58u));
    if (!h) return -ENOMEM;
    std::memcpy(h, g_ta.active_handle, 58u);
    out->status_code = GK1_STATUS_OK;
    out->secure_user_id = g_ta.active_sid;
    out->handle = h;
    out->handle_len = 58u;
    return 0;
}

static int32_t mock_gk_verify(int32_t uid, int64_t challenge,
                              const uint8_t *eh, uint32_t ehl,
                              const uint8_t *ps, uint32_t psl,
                              struct gk1_verify_res *out)
{
    g_ta.verify_calls.fetch_add(1u, std::memory_order_acq_rel);
    if (!out) return -EINVAL;
    std::memset(out, 0, sizeof(*out));
    std::lock_guard<std::mutex> lk(g_ta.mu);
    if (!g_ta.occupied ||
        uid != g_ta.active_uid ||
        !eh || ehl != 58u ||
        std::memcmp(eh, g_ta.active_handle, 58u) != 0 ||
        !ps || psl != g_ta.active_secret_len ||
        std::memcmp(ps, g_ta.active_secret, psl) != 0) {
        out->status_code = GK1_ERR_GENERAL_FAILURE;
        return 0;
    }
    int64_t ts = g_ta.ts_seq.fetch_add(7, std::memory_order_relaxed);
    out->status_code = GK1_STATUS_OK;
    out->has_auth_token = true;
    out->auth_token.challenge = challenge;
    out->auth_token.user_id = g_ta.active_sid;
    out->auth_token.authenticator_id = 0;
    out->auth_token.authenticator_type = 1;
    out->auth_token.timestamp_ms = ts;
    compute_mitee_hat_mac(challenge, g_ta.active_sid, 0, 1, ts, out->auth_token.mac);
    return 0;
}

static int32_t mock_gk_delete_user(int32_t uid)
{
    g_ta.delete_calls.fetch_add(1u, std::memory_order_acq_rel);
    std::lock_guard<std::mutex> lk(g_ta.mu);
    if (g_ta.occupied && g_ta.active_uid == uid) {
        g_ta.occupied = false;
        g_ta.active_uid = -1;
        std::memset(g_ta.active_handle, 0, sizeof(g_ta.active_handle));
        std::memset(g_ta.active_secret, 0, sizeof(g_ta.active_secret));
        g_ta.active_secret_len = 0u;
    }
    return 0;
}
} /* extern "C" */

/* ============================================================================
 * 2. Realistic OS4 Sidecar servicemanager + VINTF Gate + Mock Goodix TA
 * ============================================================================ */
struct AIBinder_Class {
    char name[96];
    void *(*on_create)(void *);
    void (*on_destroy)(void *);
    int32_t (*on_transact)(AIBinder *, uint32_t, const AParcel *, AParcel *);
};

struct AIBinder {
    int tag; /* 1=ifp, 2=sess, 3=broker_proxy, 4=xmfx, 5=cancel, 6=legacy_gk, 9=cb, 10=broker_srv */
    std::atomic<int> refs;
    std::atomic<bool> vintf_marked{false};
    AIBinder(int t, int r) : tag(t), refs(r) {}
};

struct AParcel {
    uint8_t buf[1024];
    size_t len = 0u;
    size_t pos = 0u;
};

struct AStatus {
    int32_t ex = 0;
    int32_t svc = 0;
};

struct MockBinderEnv {
    std::mutex mu;
    AIBinder fp{1, 100};
    AIBinder broker{3, 100};
    AIBinder xm{4, 100};
    AIBinder legacy_gk{6, 100};
    AIBinder_Class cls[16] = {};
    int ncls = 0;
    AIBinder *cb_binder = nullptr;
    int32_t (*cb_on_transact)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    AIBinder *reg_broker_binder = nullptr;
    int32_t (*reg_broker_on_transact)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
    std::string reg_broker_inst;

    /* Exact servicemanager VINTF gate accounting */
    std::atomic<bool> reg_broker_vintf{false};
    std::atomic<bool> cb_vintf_marked{false};
    std::atomic<bool> reg_broker_pool{false};
    std::atomic<uint32_t> vintf_reject_cnt{0u};
    std::atomic<int> inject_add_service_fail_budget{0};
    std::atomic<uint32_t> add_service_attempts{0u};

    std::atomic<uint64_t> next_chal{0x47584348414C0101ULL};
    std::atomic<uint64_t> active_goodix_chal{0ULL};
    std::atomic<uint32_t> broker_mint_tx{0u};
    std::atomic<uint32_t> goodix_enroll_verified_ok{0u};
    std::atomic<uint32_t> goodix_enroll_mac_fail{0u};
    std::atomic<uint32_t> goodix_reset_verified_ok{0u};
    std::atomic<uint32_t> goodix_auth_tx{0u};
    std::atomic<uint32_t> goodix_cancel_tx{0u};
    std::atomic<uint32_t> legacy_gk_enroll_tx{0u};
    std::atomic<uint32_t> legacy_gk_verify_tx{0u};
    std::atomic<uint32_t> broker_caller_uid{0u};
    std::atomic<int32_t>  broker_caller_pid{4242};
    std::atomic<int>      fd_delta{0};
};

static MockBinderEnv g_mb;

static bool is_in_sidecar_vintf_manifest(const char *inst)
{
    if (!inst) return false;
    /* Real Sidecar VINTF XML declares vendor HALs only, NEVER dijun.internal.IGkHatBroker/default */
    return (std::strstr(inst, "android.hardware.biometrics.fingerprint.IFingerprint/") != nullptr) ||
           (std::strstr(inst, "vendor.xiaomi.hardware.fx.tunnel.IXiaomiFingerprint/") != nullptr) ||
           (std::strstr(inst, "android.hardware.gatekeeper.IGatekeeper/") != nullptr);
}

static void mb_w32(AParcel *p, int32_t v)
{
    if (p->len + 4u <= sizeof(p->buf)) { std::memcpy(p->buf + p->len, &v, 4u); p->len += 4u; }
}
static void mb_w64(AParcel *p, int64_t v)
{
    if (p->len + 8u <= sizeof(p->buf)) { std::memcpy(p->buf + p->len, &v, 8u); p->len += 8u; }
}
static void mb_wptr(AParcel *p, void *ptr)
{
    if (p->len + sizeof(void *) <= sizeof(p->buf)) { std::memcpy(p->buf + p->len, &ptr, sizeof(void *)); p->len += sizeof(void *); }
}
static void mb_wba(AParcel *p, const uint8_t *d, int32_t l)
{
    mb_w32(p, l);
    if (l > 0 && d && p->len + static_cast<size_t>(l) <= sizeof(p->buf)) {
        std::memcpy(p->buf + p->len, d, static_cast<size_t>(l));
        p->len += static_cast<size_t>(l);
    }
}
static int32_t mb_r32(const AParcel *p, int32_t *v)
{
    if (!p || p->pos + 4u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 4u);
    const_cast<AParcel *>(p)->pos += 4u;
    return 0;
}
static int32_t mb_r64(const AParcel *p, int64_t *v)
{
    if (!p || p->pos + 8u > p->len) return -EINVAL;
    std::memcpy(v, p->buf + p->pos, 8u);
    const_cast<AParcel *>(p)->pos += 8u;
    return 0;
}
static int32_t mb_rba_32(const AParcel *p, uint8_t out[32])
{
    int32_t l = 0;
    if (mb_r32(p, &l) != 0 || l != 32 || p->pos + 32u > p->len) return -EINVAL;
    std::memcpy(out, p->buf + p->pos, 32u);
    const_cast<AParcel *>(p)->pos += 32u;
    return 0;
}

static bool verify_aidl_hat_in_goodix_ta(AParcel *in, uint64_t expected_chal)
{
    if (!in) return false;
    in->pos = 0u;
    int32_t nn = 0, hsz = 0, atype = 0, tsnn = 0, tssz = 0;
    int64_t chal = 0, suid = 0, aid = 0, ts = 0;
    uint8_t mac[32];
    if (mb_r32(in, &nn) != 0 || nn == 0 ||
        mb_r32(in, &hsz) != 0 || hsz < 60 ||
        mb_r64(in, &chal) != 0 ||
        mb_r64(in, &suid) != 0 ||
        mb_r64(in, &aid) != 0 ||
        mb_r32(in, &atype) != 0 ||
        mb_r32(in, &tsnn) != 0 || tsnn == 0 ||
        mb_r32(in, &tssz) != 0 || tssz < 8 ||
        mb_r64(in, &ts) != 0 ||
        mb_rba_32(in, mac) != 0) {
        return false;
    }
    if (static_cast<uint64_t>(chal) != expected_chal) return false;
    int64_t expect_sid = 0;
    {
        std::lock_guard<std::mutex> lk(g_ta.mu);
        if (!g_ta.occupied) return false;
        expect_sid = g_ta.active_sid;
    }
    if (suid != expect_sid) return false;
    uint8_t expect_mac[32];
    compute_mitee_hat_mac(chal, suid, aid, atype, ts, expect_mac);
    return std::memcmp(mac, expect_mac, 32u) == 0;
}

extern "C" {
static AIBinder *mb_chk(const char *inst)
{
    if (!inst) return nullptr;
    if (std::strstr(inst, "IFingerprint")) return &g_mb.fp;
    if (std::strstr(inst, "IXiaomiFingerprint")) return &g_mb.xm;
    if (std::strstr(inst, "IGkHatBroker")) {
        std::lock_guard<std::mutex> lk(g_mb.mu);
        return g_mb.reg_broker_binder ? &g_mb.broker : nullptr;
    }
    if (std::strstr(inst, "IGatekeeper")) return &g_mb.legacy_gk;
    return nullptr;
}
static bool mb_set_max_threads(uint32_t) { return true; }
static void mb_pool(void) { g_mb.reg_broker_pool.store(true, std::memory_order_release); }
static uid_t mb_get_calling_uid(void)
{
    return static_cast<uid_t>(g_mb.broker_caller_uid.load(std::memory_order_acquire));
}
static pid_t mb_get_calling_pid(void)
{
    return static_cast<pid_t>(g_mb.broker_caller_pid.load(std::memory_order_acquire));
}
static AStatus *mb_sfrom_svc(int32_t err) { return new AStatus{-8, err}; }

static int32_t mb_add_service(AIBinder *b, const char *inst)
{
    g_mb.add_service_attempts.fetch_add(1u, std::memory_order_acq_rel);
    if (!b || !inst) return -EINVAL;

    /* Simulate boot-race failure if configured */
    int fail_rem = g_mb.inject_add_service_fail_budget.load(std::memory_order_acquire);
    while (fail_rem > 0) {
        if (g_mb.inject_add_service_fail_budget.compare_exchange_weak(
                fail_rem, fail_rem - 1, std::memory_order_acq_rel)) {
            return -EAGAIN;
        }
    }

    /* Exact OS4 servicemanager 0xeb54..0xeb6c VINTF manifest gate:
     * Stability::requiresVintfDeclaration(binder) returns true iff vintf_marked == true. */
    if (b->vintf_marked.load(std::memory_order_acquire) && !is_in_sidecar_vintf_manifest(inst)) {
        g_mb.vintf_reject_cnt.fetch_add(1u, std::memory_order_acq_rel);
        return -EINVAL; /* VINTF declaration error -> service NOT registered! */
    }

    std::lock_guard<std::mutex> lk(g_mb.mu);
    g_mb.reg_broker_binder = b;
    g_mb.reg_broker_inst = inst;
    return 0;
}

static AIBinder_Class *mb_def_impl(const char *n, void *(*oc)(void *), void (*od)(void *),
                                   int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *),
                                   bool is_broker_server)
{
    std::lock_guard<std::mutex> lk(g_mb.mu);
    auto *c = &g_mb.cls[g_mb.ncls < 16 ? g_mb.ncls++ : 15];
    std::snprintf(c->name, sizeof(c->name), "%s", n ? n : "");
    c->on_create = oc; c->on_destroy = od; c->on_transact = ot;
    if (!is_broker_server && n && std::strstr(n, "ISessionCallback")) {
        g_mb.cb_on_transact = ot;
    } else if (is_broker_server && n && std::strstr(n, "IGkHatBroker")) {
        g_mb.reg_broker_on_transact = ot;
    }
    return c;
}
static AIBinder_Class *mb_def(const char *n, void *(*oc)(void *), void (*od)(void *),
                              int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *))
{
    return mb_def_impl(n, oc, od, ot, false);
}
static AIBinder_Class *mb_broker_def(const char *n, void *(*oc)(void *), void (*od)(void *),
                                     int32_t (*ot)(AIBinder *, uint32_t, const AParcel *, AParcel *))
{
    return mb_def_impl(n, oc, od, ot, true);
}
static bool mb_assoc(AIBinder *b, const AIBinder_Class *c) { return b && c; }
static void mb_vintf(AIBinder *b)
{
    if (!b) return;
    b->vintf_marked.store(true, std::memory_order_release);
    if (b->tag == 10) g_mb.reg_broker_vintf.store(true, std::memory_order_release);
    if (b->tag == 9) g_mb.cb_vintf_marked.store(true, std::memory_order_release);
}
static AIBinder *mb_new(const AIBinder_Class *c, void *a)
{
    bool is_broker = (c && std::strstr(c->name, "IGkHatBroker") != nullptr);
    auto *b = new AIBinder(is_broker ? 10 : 9, 1);
    if (c && c->on_create) (void)c->on_create(a);
    std::lock_guard<std::mutex> lk(g_mb.mu);
    if (!is_broker) {
        g_mb.cb_binder = b;
    }
    return b;
}
static void mb_dec(AIBinder *b)
{
    if (!b) return;
    if (b->tag == 1 || b->tag == 3 || b->tag == 4 || b->tag == 6) {
        b->refs.fetch_sub(1, std::memory_order_acq_rel);
        return;
    }
    if (b->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        if (b->tag == 9) {
            std::lock_guard<std::mutex> lk(g_mb.mu);
            if (g_mb.cb_binder == b) g_mb.cb_binder = nullptr;
        } else if (b->tag == 10) {
            std::lock_guard<std::mutex> lk(g_mb.mu);
            if (g_mb.reg_broker_binder == b) g_mb.reg_broker_binder = nullptr;
        }
        delete b;
    }
}
static int32_t mb_prep(AIBinder *, AParcel **o) { *o = new AParcel{}; return 0; }
static void mb_del(AParcel *p) { delete p; }
static int32_t mb_rst(const AParcel *p, AStatus **o)
{
    int32_t ex = 0, svc = 0;
    (void)mb_r32(p, &ex);
    if (ex == -8) (void)mb_r32(p, &svc);
    *o = new AStatus{ex, svc};
    return 0;
}
static int32_t mb_wst(AParcel *p, const AStatus *s)
{
    mb_w32(p, s ? s->ex : 0);
    if (s && s->ex == -8) mb_w32(p, s->svc);
    return 0;
}
static AStatus *mb_sok(void) { return new AStatus{0, 0}; }
static bool mb_sisok(const AStatus *s) { return s && s->ex == 0; }
static int32_t mb_sgs(const AStatus *s) { return s ? s->ex : -1; }
static int32_t mb_sge(const AStatus *s) { return s ? s->ex : -1; }
static int32_t mb_sgv(const AStatus *s) { return s ? s->svc : 0; }
static void mb_sdel(AStatus *s) { delete s; }
static int32_t mb_wi32(AParcel *p, int32_t v) { mb_w32(p, v); return 0; }
static int32_t mb_wi64(AParcel *p, int64_t v) { mb_w64(p, v); return 0; }
static int32_t mb_wf(AParcel *p, float v) { int32_t u = 0; std::memcpy(&u, &v, 4u); mb_w32(p, u); return 0; }
static int32_t mb_wb(AParcel *p, int8_t v) { mb_w32(p, v); return 0; }
static int32_t mb_wba_fn(AParcel *p, const int8_t *a, int32_t l)
{
    mb_wba(p, reinterpret_cast<const uint8_t *>(a), l);
    return 0;
}
static int32_t mb_wptr_fn(AParcel *p, AIBinder *b) { mb_wptr(p, b); return 0; }
static int32_t mb_ri32(const AParcel *p, int32_t *v) { return mb_r32(p, v); }
static int32_t mb_ri64(const AParcel *p, int64_t *v) { return mb_r64(p, v); }
static int32_t mb_rb_fn(const AParcel *p, int8_t *v)
{
    int32_t t = 0; if (mb_r32(p, &t) != 0) return -EINVAL; *v = static_cast<int8_t>(t); return 0;
}
static int32_t mb_rba_fn(const AParcel *p, void *c, bool (*al)(void *, int32_t, int8_t **))
{
    int32_t l = 0; if (mb_r32(p, &l) != 0) return -EINVAL;
    int8_t *b = nullptr; if (!al(c, l, &b)) return -ENOMEM;
    if (l > 0) {
        if (p->pos + static_cast<size_t>(l) > p->len) return -EINVAL;
        std::memcpy(b, p->buf + p->pos, static_cast<size_t>(l));
        const_cast<AParcel *>(p)->pos += static_cast<size_t>(l);
    }
    return 0;
}
static int32_t mb_rptr_fn(const AParcel *p, AIBinder **o)
{
    if (p->pos + sizeof(void *) > p->len) return -EINVAL;
    std::memcpy(o, p->buf + p->pos, sizeof(void *));
    const_cast<AParcel *>(p)->pos += sizeof(void *);
    return 0;
}
static int32_t mb_gp(const AParcel *p) { return static_cast<int32_t>(p->pos); }
static int32_t mb_sp(const AParcel *p, int32_t pos) { const_cast<AParcel *>(p)->pos = static_cast<size_t>(pos); return 0; }
static bool mb_alive(const AIBinder *b) { return b != nullptr; }

static int32_t mb_tx(AIBinder *b, uint32_t code, AParcel **in, AParcel **out, uint32_t)
{
    auto *po = new AParcel{};
    if (b == &g_mb.fp && code == OS4_FP_AIDL_TX_GET_PROPS) {
        mb_w32(po, 0); mb_w32(po, 1); mb_w32(po, 1); mb_w32(po, 32);
        mb_w32(po, 1); mb_w32(po, 12); mb_w32(po, 0); mb_w32(po, 0);
    } else if (b == &g_mb.fp && code == OS4_FP_AIDL_TX_CREATE_SESSION) {
        auto *ns = new AIBinder(2, 1);
        mb_w32(po, 0);
        mb_wptr(po, ns);
    } else if (b == &g_mb.broker) {
        g_mb.broker_mint_tx.fetch_add(1u, std::memory_order_acq_rel);
        AIBinder *rb = nullptr;
        int32_t (*rfn)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
        {
            std::lock_guard<std::mutex> lk(g_mb.mu);
            rb = g_mb.reg_broker_binder;
            rfn = g_mb.reg_broker_on_transact;
        }
        if (in && *in) (*in)->pos = 0u;
        int32_t trc = (rb && rfn) ? rfn(rb, code, (in ? *in : nullptr), po) : -ENODEV;
        if (in && *in) { delete *in; *in = nullptr; }
        if (out) *out = po; else delete po;
        return trc;
    } else if (b == &g_mb.legacy_gk) {
        if (code == 3u) g_mb.legacy_gk_enroll_tx.fetch_add(1u, std::memory_order_acq_rel);
        if (code == 4u) g_mb.legacy_gk_verify_tx.fetch_add(1u, std::memory_order_acq_rel);
        mb_w32(po, -8);
        mb_w32(po, -EPERM);
    } else if (b == &g_mb.xm) {
        mb_w32(po, 0); mb_w32(po, 0);
    } else if (b->tag == 5) {
        g_mb.goodix_cancel_tx.fetch_add(1u, std::memory_order_acq_rel);
        mb_w32(po, 0);
    } else if (b->tag == 2) {
        if (code == OS4_FP_SESS_TX_GEN_CHALLENGE) {
            uint64_t ch = g_mb.next_chal.fetch_add(1ULL, std::memory_order_acq_rel);
            g_mb.active_goodix_chal.store(ch, std::memory_order_release);
            mb_w32(po, 0);
            AIBinder *cb = nullptr;
            int32_t (*cb_fn)(AIBinder *, uint32_t, const AParcel *, AParcel *) = nullptr;
            {
                std::lock_guard<std::mutex> lk(g_mb.mu);
                cb = g_mb.cb_binder;
                cb_fn = g_mb.cb_on_transact;
            }
            if (cb && cb_fn) {
                AParcel cin{}, cout{};
                mb_w64(&cin, static_cast<int64_t>(ch));
                (void)cb_fn(cb, OS4_FP_CB_TX_CHALLENGE_GEN, &cin, &cout);
            }
        } else if (code == OS4_FP_SESS_TX_ENROLL) {
            uint64_t want_ch = g_mb.active_goodix_chal.load(std::memory_order_acquire);
            if (verify_aidl_hat_in_goodix_ta(in ? *in : nullptr, want_ch)) {
                g_mb.goodix_enroll_verified_ok.fetch_add(1u, std::memory_order_acq_rel);
                auto *tk = new AIBinder(5, 1);
                mb_w32(po, 0);
                mb_wptr(po, tk);
            } else {
                g_mb.goodix_enroll_mac_fail.fetch_add(1u, std::memory_order_acq_rel);
                mb_w32(po, -8);
                mb_w32(po, -EACCES);
            }
        } else if (code == OS4_FP_SESS_TX_RESET_LOCKOUT) {
            if (verify_aidl_hat_in_goodix_ta(in ? *in : nullptr, 0ULL)) {
                g_mb.goodix_reset_verified_ok.fetch_add(1u, std::memory_order_acq_rel);
                mb_w32(po, 0);
            } else {
                mb_w32(po, -8);
                mb_w32(po, -EACCES);
            }
        } else if (code == OS4_FP_SESS_TX_AUTHENTICATE) {
            g_mb.goodix_auth_tx.fetch_add(1u, std::memory_order_acq_rel);
            auto *tk = new AIBinder(5, 1);
            mb_w32(po, 0);
            mb_wptr(po, tk);
        } else {
            mb_w32(po, 0);
        }
    } else {
        mb_w32(po, 0);
    }
    if (in && *in) { delete *in; *in = nullptr; }
    if (out) *out = po; else delete po;
    return 0;
}
} /* extern "C" */

struct HalEvtRec {
    std::mutex mu;
    int enroll_steps = 0;
    int last_rem = -1;
    uint32_t last_fid = 0u;
};

static void on_hal_evt(void *ctx, const struct dijun_goodix_hal_evt *ev)
{
    auto *rec = static_cast<HalEvtRec *>(ctx);
    if (!rec || !ev) return;
    std::lock_guard<std::mutex> lk(rec->mu);
    if (ev->type == DIJUN_GHAL_EVT_ENROLL_PROGRESS) {
        rec->enroll_steps++;
        rec->last_rem = static_cast<int>(ev->remaining);
        rec->last_fid = ev->hw_fid;
    }
}

static void fill_pin_blob(uint8_t out[64], const char *tag)
{
    std::memset(out, 0, 64u);
    size_t n = std::strlen(tag);
    if (n > 64u) n = 64u;
    std::memcpy(out, tag, n);
    for (size_t i = n; i < 64u; ++i) {
        out[i] = static_cast<uint8_t>((i * 19u) ^ static_cast<uint8_t>(tag[i % n]));
    }
}

static int32_t gk_enroll_pin(uint32_t uid, const char *pin_tag, struct dijun_gk_enroll_resp *out)
{
    struct dijun_gk_enroll_req req{};
    req.user_id = uid;
    req.schedule_id = 0x5100ULL;
    req.auth_sub_type = 10000ULL;
    req.pin_digits = 6u;
    req.pin_len = 64u;
    fill_pin_blob(req.pin_data, pin_tag);
    uint64_t ch = 0x1122334455667788ULL;
    std::memcpy(req.challenge, &ch, sizeof(ch));
    uint32_t rlen = 0u;
    std::memset(out, 0, sizeof(*out));
    return dijun_gk_dispatch(DIJUN_UID_PIN_AUTH_HOST, DIJUN_GK_OP_ENROLL,
                             reinterpret_cast<const uint8_t *>(&req), sizeof(req),
                             reinterpret_cast<uint8_t *>(out), sizeof(*out), &rlen);
}

static int32_t gk_verify_pin(uint64_t tid, uint64_t chal, const char *pin_tag,
                             struct dijun_gk_verify_resp *out)
{
    struct dijun_gk_verify_req req{};
    req.schedule_id = 0x5200ULL;
    req.template_id = tid;
    req.challenge = chal;
    req.pin_len = 64u;
    fill_pin_blob(req.pin_data, pin_tag);
    uint32_t rlen = 0u;
    std::memset(out, 0, sizeof(*out));
    return dijun_gk_dispatch(DIJUN_UID_PIN_AUTH_HOST, DIJUN_GK_OP_VERIFY,
                             reinterpret_cast<const uint8_t *>(&req), sizeof(req),
                             reinterpret_cast<uint8_t *>(out), sizeof(*out), &rlen);
}

static int32_t gk_delete_pin(uint64_t tid)
{
    struct dijun_gk_prop_req dreq{};
    dreq.template_id = tid;
    uint32_t dlen = 0u;
    uint8_t dresp[16]{};
    return dijun_gk_dispatch(DIJUN_UID_PIN_AUTH_HOST, DIJUN_GK_OP_DELETE,
                             reinterpret_cast<const uint8_t *>(&dreq), sizeof(dreq),
                             dresp, sizeof(dresp), &dlen);
}

static void build_vdi_77b_ok(uint8_t out[77], uint64_t tid, uint64_t ch8, uint32_t atype, uint8_t seed)
{
    std::memset(out, 0, 77u);
    dijun_write_le64(out + 0u, tid);
    uint8_t *hw = out + 8u;
    hw[0] = 0u;
    dijun_write_le64(hw + 1u, ch8);
    dijun_write_le64(hw + 9u, 100ULL);
    dijun_write_le64(hw + 17u, 0x2026ULL);
    dijun_write_le32(hw + 25u, atype);
    dijun_write_le64(hw + 29u, 12345ULL);
    for (size_t i = 0u; i < 32u; ++i) hw[37u + i] = static_cast<uint8_t>(seed + i);
}

static TEEC_Result invoke_ua(TEEC_Session *sess, uint32_t cmd,
                             const void *in_buf, uint32_t in_len,
                             void *out_buf, uint32_t out_len,
                             UaCommonOutputFfi *common)
{
    std::memset(common, 0, sizeof(*common));
    TEEC_Operation op{};
    op.started = 1u;
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = const_cast<void *>(in_buf);
    op.params[0].tmpref.size = in_len;
    op.params[1].tmpref.buffer = out_buf;
    op.params[1].tmpref.size = out_len;
    op.params[2].tmpref.buffer = common;
    op.params[2].tmpref.size = sizeof(*common);
    uint32_t origin = 0u;
    return TEEC_InvokeCommand(sess, cmd, &op, &origin);
}

static void run_full_suite(void)
{
    int fd0 = count_open_fds();
    TCHECK(fd0 >= 0, "baseline open fd count");

    const char *base_tmp = std::getenv("DIJUN_TEST_TMPDIR");
    std::string tmp_tpl = std::string(base_tmp && base_tmp[0] ? base_tmp : ".") + "/b28_t1_gk_fp_XXXXXX";
    std::vector<char> tpl_buf(tmp_tpl.begin(), tmp_tpl.end());
    tpl_buf.push_back('\0');
    char *root_c = mkdtemp(tpl_buf.data());
    TCHECK(root_c != nullptr, "mkdtemp scratch dir");
    std::string root(root_c);
    std::string sec_dir = root + "/sec_state";
    std::string fp_dir = root + "/fp_store";
    std::string ua_dir = root + "/ua_db";
    std::string proc_dir = root + "/fake_proc";
    std::string diag_log = sec_dir + "/sec_bridge_diag.log";
    (void)mkdir(sec_dir.c_str(), 0700);
    (void)mkdir(fp_dir.c_str(), 0700);
    (void)mkdir(ua_dir.c_str(), 0700);
    (void)mkdir(proc_dir.c_str(), 0700);

    auto write_proc_cmd = [&](int pid, const char *argv0) {
        std::string pd = proc_dir + "/" + std::to_string(pid);
        (void)mkdir(pd.c_str(), 0700);
        std::string cf = pd + "/cmdline";
        int fd = open(cf.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            (void)write(fd, argv0, std::strlen(argv0) + 1u);
            close(fd);
        }
    };
    write_proc_cmd(4242, "/vendor/bin/dijun_fp_sidecar_bridge");
    write_proc_cmd(4243, "/vendor/bin/evil_sidecar");
    {
        std::string pd = proc_dir + "/4244";
        (void)mkdir(pd.c_str(), 0700);
        (void)symlink((proc_dir + "/4242/cmdline").c_str(), (pd + "/cmdline").c_str());
    }

    setenv("DIJUN_FP_REQUIRE_HAT_BROKER", "1", 1);

    /* ---- T0-NEG: Prove strict Sidecar servicemanager rejects VINTF-marked unlisted broker ---- */
    {
        AIBinder legacy_bug_binder(10, 1);
        mb_vintf(&legacy_bug_binder);
        int32_t rej_rc = mb_add_service(&legacy_bug_binder, DIJUN_GK_HAT_BROKER_INSTANCE);
        TEXPECT(rej_rc == -EINVAL && g_mb.vintf_reject_cnt.load() == 1u &&
                mb_chk(DIJUN_GK_HAT_BROKER_INSTANCE) == nullptr,
                "T0-NEG: VINTF-marked IGkHatBroker rejected by no-VINTF-manifest servicemanager");
        g_mb.reg_broker_vintf.store(false, std::memory_order_release);
        g_mb.vintf_reject_cnt.store(0u, std::memory_order_release);
        g_mb.add_service_attempts.store(0u, std::memory_order_release);
    }

    /* Wire REAL production IGkHatBroker Binder API into host test */
    struct dijun_gk_broker_test_binder_api br_api{};
    br_api.classDefine = mb_broker_def;
    br_api.binderNew = mb_new;
    br_api.markVintfStability = mb_vintf; /* Provided so we can assert it is NEVER called on broker! */
    br_api.decStrong = mb_dec;
    br_api.addService = mb_add_service;
    br_api.setMaxThreads = mb_set_max_threads;
    br_api.startThreadPool = mb_pool;
    br_api.getCallingUid = mb_get_calling_uid;
    br_api.getCallingPid = mb_get_calling_pid;
    br_api.readInt32 = mb_ri32;
    br_api.readInt64 = mb_ri64;
    br_api.writeInt32 = mb_wi32;
    br_api.writeInt64 = mb_wi64;
    br_api.writeByteArray = mb_wba_fn;
    br_api.writeStatusHeader = mb_wst;
    br_api.statusNewOk = mb_sok;
    br_api.statusFromServiceSpecific = mb_sfrom_svc;
    br_api.statusDelete = mb_sdel;
    dijun_gk_hat_broker_set_test_binder_api(&br_api);
    dijun_gk_hat_broker_set_test_proc_root(proc_dir.c_str());

    struct aidl_km3_mock_ops tops{};
    tops.km3_is_online = mock_km_online;
    tops.gk1_is_online = mock_gk_online;
    tops.km3_generate_key = mock_km_gen;
    tops.km3_begin = mock_km_begin;
    tops.km3_op_update_aad = mock_km_uaad;
    tops.km3_op_update = mock_km_upd;
    tops.km3_op_finish = mock_km_fin;
    tops.km3_op_abort = mock_km_abort;
    tops.gk1_enroll = mock_gk_enroll;
    tops.gk1_verify = mock_gk_verify;
    tops.gk1_delete_user = mock_gk_delete_user;
    aidl_km3_set_mock_ops(&tops);

    /* ---- T1: Boot-race addService failure recovers automatically on first dijun_gk_dispatch ---- */
    g_mb.inject_add_service_fail_budget.store(1, std::memory_order_release);
    TCHECK(dijun_crypto_global_init(sec_dir.c_str(), true) == 0, "crypto init REQUIRE_HW_TEE=1");
    TCHECK(dijun_hal_global_init(sec_dir.c_str(), nullptr) == 0, "hal global init with boot race");
    dijun_hal_test_reset_clock();
    TEXPECT(g_mb.reg_broker_binder == nullptr && g_mb.add_service_attempts.load() == 1u,
            "T1: boot-race first addService failed transiently");
    TEXPECT(!g_mb.reg_broker_vintf.load() && g_mb.vintf_reject_cnt.load() == 0u,
            "T1: production broker NEVER invoked AIBinder_markVintfStability()");

    /* Any GK dispatch (e.g. PIN enroll) retries gk_hat_broker_ensure_registered() cleanly */
    struct dijun_gk_enroll_resp pin_enr1{};
    TCHECK(gk_enroll_pin(100u, "B28_PIN_112233", &pin_enr1) == 0, "T1: enroll PIN v1 uid=100");
    uint64_t pin_tid1 = pin_enr1.template_id;
    TEXPECT(g_mb.reg_broker_binder != nullptr &&
            g_mb.reg_broker_on_transact != nullptr &&
            g_mb.reg_broker_inst == DIJUN_GK_HAT_BROKER_INSTANCE &&
            !g_mb.reg_broker_vintf.load() &&
            g_mb.vintf_reject_cnt.load() == 0u &&
            g_mb.reg_broker_pool.load(),
            "T1: lazy retry registered IGkHatBroker/default WITHOUT VINTF stability and 0 VINTF rejections");

    /* Install Sidecar Binder mock wired directly to IGkHatBroker + Mock Goodix TA */
    struct dijun_binder_ndk_test_ops bops{};
    bops.checkService = mb_chk;
    bops.startThreadPool = mb_pool;
    bops.Class_define = mb_def;
    bops.associateClass = mb_assoc;
    bops.markVintfStability = mb_vintf;
    bops.AIBinder_new = mb_new;
    bops.decStrong = mb_dec;
    bops.prepareTransaction = mb_prep;
    bops.transact = mb_tx;
    bops.AParcel_delete = mb_del;
    bops.readStatusHeader = mb_rst;
    bops.writeStatusHeader = mb_wst;
    bops.AStatus_newOk = mb_sok;
    bops.AStatus_isOk = mb_sisok;
    bops.AStatus_getStatus = mb_sgs;
    bops.AStatus_getExceptionCode = mb_sge;
    bops.AStatus_getServiceSpecificError = mb_sgv;
    bops.AStatus_delete = mb_sdel;
    bops.writeInt32 = mb_wi32;
    bops.writeInt64 = mb_wi64;
    bops.writeFloat = mb_wf;
    bops.writeByte = mb_wb;
    bops.writeByteArray = mb_wba_fn;
    bops.writeStrongBinder = mb_wptr_fn;
    bops.readInt32 = mb_ri32;
    bops.readInt64 = mb_ri64;
    bops.readByte = mb_rb_fn;
    bops.readByteArray = mb_rba_fn;
    bops.readStrongBinder = mb_rptr_fn;
    bops.getDataPosition = mb_gp;
    bops.setDataPosition = mb_sp;
    bops.isAlive = mb_alive;
    dijun_goodix_hal_set_test_binder_ndk(&bops, 4242);

    HalEvtRec evrec{};
    struct dijun_goodix_hal_cfg hcfg{};
    hcfg.store_dir = fp_dir.c_str();
    struct dijun_goodix_hal *hal = dijun_goodix_hal_open(&hcfg, on_hal_evt, &evrec);
    TCHECK(hal != nullptr, "T2: goodix hal open against no-VINTF IGkHatBroker");
    TEXPECT(dijun_goodix_hal_hw_gatekeeper_online(hal),
            "T2: goodix hal discovered IGkHatBroker/default (0 gk_broker_offline)");
    TEXPECT(g_mb.cb_vintf_marked.load(),
            "T2: Goodix ISessionCallback still marked VINTF-stable for mfp-daemon");

    /* ---- T2: Caller authorization & unknown opcode fail-closed on real broker ---- */
    {
        AParcel pin{}, pout{};
        int32_t unk_rc = g_mb.reg_broker_on_transact(g_mb.reg_broker_binder, 77u, &pin, &pout);
        TEXPECT(unk_rc == -74 && unk_rc == -EBADMSG, "T2: unknown opcode returns -74 (-EBADMSG)");
    }
    auto check_broker_reject = [&](uint32_t cuid, int32_t cpid, int32_t req_uid, int32_t want_svc, const char *lbl) {
        g_mb.broker_caller_uid.store(cuid, std::memory_order_release);
        g_mb.broker_caller_pid.store(cpid, std::memory_order_release);
        AParcel pin{}, pout{};
        mb_w32(&pin, req_uid);
        mb_w64(&pin, 0x4242LL);
        int32_t trc = g_mb.reg_broker_on_transact(g_mb.reg_broker_binder, DIJUN_GK_HAT_BROKER_TX_MINT, &pin, &pout);
        int32_t ex = 0, svc = 0;
        pout.pos = 0u;
        (void)mb_r32(&pout, &ex);
        (void)mb_r32(&pout, &svc);
        TEXPECT(trc == 0 && ex == -8 && svc == want_svc, lbl);
    };
    check_broker_reject(1000u, 4242, 100, -EPERM, "T2: non-root caller rejected (-EPERM)");
    check_broker_reject(0u, 1, 100, -EPERM, "T2: pid=1 rejected (-EPERM)");
    check_broker_reject(0u, 4243, 100, -EPERM, "T2: evil_sidecar rejected (-EPERM)");
    check_broker_reject(0u, 4244, 100, -EPERM, "T2: symlink cmdline rejected (-EPERM)");
    check_broker_reject(0u, 4242, -1, -EINVAL, "T2: negative req_uid rejected (-EINVAL)");
    g_mb.broker_caller_uid.store(0u, std::memory_order_release);
    g_mb.broker_caller_pid.store(4242, std::memory_order_release);

    /* ---- T3: Full 10-Step Fingerprint Enroll via non-VINTF IGkHatBroker (0 ENROLL / 0 990199) ---- */
    struct dijun_gk_verify_resp pin_ver{};
    TCHECK(gk_verify_pin(pin_tid1, 0xA100ULL, "B28_PIN_112233", &pin_ver) == 0 &&
           pin_ver.verify_result == 0, "T3: PIN v1 verify unlocks broker session");

    uint8_t bridge_key[32];
    std::memset(bridge_key, 0x5Au, sizeof(bridge_key));
    uint32_t enroll_before_fp = g_ta.enroll_calls.load();
    uint32_t verify_before_fp = g_ta.verify_calls.load();

    TCHECK(dijun_goodix_hal_enroll(hal, 100u, 0x2001ULL, bridge_key) == 0,
           "T3: FP enroll succeeds through non-VINTF IGkHatBroker -> MiTEE VERIFY -> Goodix HMAC");
    TEXPECT(g_mb.goodix_enroll_verified_ok.load() == 1u && g_mb.goodix_enroll_mac_fail.load() == 0u,
            "T3: Goodix TA cryptographically verified MiTEE AUTHTOKEN_KEY HMAC-SHA256");
    TEXPECT(g_ta.enroll_calls.load() == enroll_before_fp,
            "T3: CRITICAL - zero Gatekeeper::ENROLL calls during FP enroll (zero 990199 regression)");
    TEXPECT(g_ta.verify_calls.load() == verify_before_fp + 1u,
            "T3: exact 1 read-only Gatekeeper::VERIFY for FP enroll");
    TEXPECT(g_mb.legacy_gk_enroll_tx.load() == 0u && g_mb.legacy_gk_verify_tx.load() == 0u,
            "T3: zero legacy direct IGatekeeper transactions");
    {
        struct stat st{};
        std::string legacy_cred = fp_dir + "/fp_gk_hat_cred.bin";
        TEXPECT(stat(legacy_cred.c_str(), &st) != 0 && errno == ENOENT,
                "T3: legacy fp_gk_hat_cred.bin never created");
    }
    for (int step = 9; step >= 0; --step) {
        AParcel cin{}, cout{};
        mb_w32(&cin, static_cast<int32_t>(0x90ABCDE8u));
        mb_w32(&cin, step);
        (void)g_mb.cb_on_transact(g_mb.cb_binder, OS4_FP_CB_TX_ENROLL_PROGRESS, &cin, &cout);
    }
    {
        std::lock_guard<std::mutex> lk(evrec.mu);
        TEXPECT(evrec.enroll_steps == 10 && evrec.last_rem == 0 && evrec.last_fid == 0x90ABCDE8u,
                "T3: all 10 FP enrollment capture steps completed");
    }

    /* ---- T4: Full Cross-Layer PIN Change 2PC (dijun_ua_engine + bionic_hal_adapter) ---- */
    {
        dijun_teec_router_reset_for_test();
        dijun_teec_router_set_db_dir_for_test(ua_dir.c_str());
        dijun_ua_engine_test_set_mono_offset_ms(100000ULL);
        TEEC_Context ctx{};
        TEEC_Session sess{};
        TEEC_UUID uuid = DIJUN_UA_TA_UUID_INIT;
        uint32_t origin = 0u;
        TCHECK(TEEC_InitializeContext(nullptr, &ctx) == TEEC_SUCCESS, "T4: UA init ctx");
        TCHECK(TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_IDENTIFY, nullptr, nullptr, &origin) == TEEC_SUCCESS,
               "T4: UA open session");

        UaCommonOutputFfi common{};
        UaInitInFfi init_in{};
        std::memcpy(init_in.deviceUdid, "DIJUN-B28-CROSS-2PC-UDID", 24u);
        uint8_t dummy = 0u;
        TCHECK(invoke_ua(&sess, UA_CMD_INIT, &init_in, sizeof(init_in), &dummy, 1u, &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS, "T4: UA init");

        UaAddExecutorInFfi ae_in{};
        UaAddExecutorOutFfi ae_out{};
        ae_in.authType = UA_AUTH_TYPE_PIN; ae_in.executorRole = 3; ae_in.executorSensorHint = 1u;
        ae_in.executorMatcher = 1u; ae_in.esl = 3; ae_in.maxTemplateAcl = 4u;
        std::memset(ae_in.publicKey, 0x31, sizeof(ae_in.publicKey));
        std::memcpy(ae_in.deviceUdid, init_in.deviceUdid, sizeof(ae_in.deviceUdid));
        TCHECK(invoke_ua(&sess, UA_CMD_ADD_EXECUTOR, &ae_in, sizeof(ae_in), &ae_out, sizeof(ae_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS, "T4: UA add PIN executor");

        UaOpenSessionInFfi os_in{100};
        UaOpenSessionOutFfi os_out{};
        TCHECK(invoke_ua(&sess, UA_CMD_OPEN_SESSION, &os_in, sizeof(os_in), &os_out, sizeof(os_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS, "T4: UA open session uid=100");

        auto *be_in = static_cast<UaBeginEnrollmentInFfi *>(std::calloc(1u, sizeof(UaBeginEnrollmentInFfi)));
        auto *be_out = static_cast<UaScheduleInfoFfi *>(std::calloc(1u, sizeof(UaScheduleInfoFfi)));
        auto *ue_in = static_cast<UaUpdateEnrollmentInFfi *>(std::calloc(1u, sizeof(UaUpdateEnrollmentInFfi)));
        auto *ue_out = static_cast<UaUpdateEnrollmentOutFfi *>(std::calloc(1u, sizeof(UaUpdateEnrollmentOutFfi)));
        auto *dc_in = static_cast<UaDeleteCredentialInFfi *>(std::calloc(1u, sizeof(UaDeleteCredentialInFfi)));
        auto *dc_out = static_cast<UaDeleteCredentialOutFfi *>(std::calloc(1u, sizeof(UaDeleteCredentialOutFfi)));

        /* Enroll PIN v1 (pin_tid1) in UA */
        be_in->userId = 100; be_in->authType = UA_AUTH_TYPE_PIN; be_in->authSubType = UA_PIN_SIX;
        be_in->executorSensorHint = 1u;
        TCHECK(invoke_ua(&sess, UA_CMD_BEGIN_ENROLLMENT, be_in, sizeof(*be_in), be_out, sizeof(*be_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS, "T4: UA begin PIN v1");
        ue_in->userId = 100;
        build_vdi_77b_ok(ue_in->scheduleResult.data, pin_tid1,
                         dijun_read_le64(be_out->executorMessages[0].data), UA_AUTH_TYPE_PIN, 0x11u);
        ue_in->scheduleResult.len = 77u;
        TCHECK(invoke_ua(&sess, UA_CMD_UPDATE_ENROLLMENT_RESULT, ue_in, sizeof(*ue_in), ue_out, sizeof(*ue_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS, "T4: UA enroll PIN v1");
        uint64_t ua_cred1 = ue_out->credentialId;
        UaDataArray1024 ua_tok1 = ue_out->authToken;

        /* Change PIN to v2 in Gatekeeper (pin_tid2) and UA (ua_cred2) */
        struct dijun_gk_enroll_resp pin_enr2{};
        TCHECK(gk_enroll_pin(100u, "B28_PIN_665544", &pin_enr2) == 0, "T4: GK enroll PIN v2");
        uint64_t pin_tid2 = pin_enr2.template_id;
        TEXPECT(pin_tid2 != pin_tid1 && g_ta.enroll_calls.load() == 2u,
                "T4: GK PIN change minted distinct pin_tid2 with 1 hardware ENROLL");

        be_in->authToken = ua_tok1;
        TCHECK(invoke_ua(&sess, UA_CMD_BEGIN_ENROLLMENT, be_in, sizeof(*be_in), be_out, sizeof(*be_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS, "T4: UA begin PIN change v1->v2");
        build_vdi_77b_ok(ue_in->scheduleResult.data, pin_tid2,
                         dijun_read_le64(be_out->executorMessages[0].data), UA_AUTH_TYPE_PIN, 0x22u);
        ue_in->scheduleResult.len = 77u;
        TCHECK(invoke_ua(&sess, UA_CMD_UPDATE_ENROLLMENT_RESULT, ue_in, sizeof(*ue_in), ue_out, sizeof(*ue_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS &&
               ue_out->oldInfo.credentialId == ua_cred1 &&
               ue_out->oldInfo.templateId == pin_tid1 &&
               ue_out->oldRootSecret.len == 32u,
               "T4: UA UpdateEnrollmentResult returned oldInfo(cred1, tid1) + oldRootSecret");

        /* os_account 2PC CommitCredUpdateCallback -> DeleteCredential(uid=100, ua_cred1, ua_tok1) */
        dc_in->userId = 100;
        dc_in->credentialId = ua_cred1;
        dc_in->authToken = ua_tok1;
        TCHECK(invoke_ua(&sess, UA_CMD_DELETE_CREDENTIAL, dc_in, sizeof(*dc_in), dc_out, sizeof(*dc_out), &common) == TEEC_SUCCESS &&
               common.result == UA_RESULT_SUCCESS &&
               dc_out->credentialInfos.len == 1u &&
               dc_out->credentialInfos.data[0].templateId == pin_tid1,
               "T4: UA 2PC DeleteCredential(old_cred1) succeeded with old pin_tid1");
        TEXPECT(hilog_has("delete_cred_superseded_ok"), "T4: UA logged delete_cred_superseded_ok");

        /* USER_AUTH_SA forwards Delete(old pin_tid1) to pin_auth_host -> bionic_hal_adapter */
        uint32_t del_before_noop = g_ta.delete_calls.load();
        TCHECK(gk_delete_pin(pin_tid1) == 0, "T4: GK DELETE(old pin_tid1) returns safe noop");
        TEXPECT(g_ta.delete_calls.load() == del_before_noop,
                "T4: GK DELETE(old pin_tid1) did NOT delete MiTEE active slot for pin_tid2");

        /* Verify new PIN v2 still unlocks & 2nd FP enroll still succeeds with 0 extra ENROLL! */
        TCHECK(gk_verify_pin(pin_tid2, 0xA200ULL, "B28_PIN_665544", &pin_ver) == 0 &&
               pin_ver.verify_result == 0, "T4: PIN v2 verifies PASS after 2PC old-PIN delete");
        TCHECK(dijun_goodix_hal_enroll(hal, 100u, 0x2002ULL, bridge_key) == 0,
               "T4: 2nd FP enroll after PIN change PASS via non-VINTF IGkHatBroker");
        TEXPECT(g_ta.enroll_calls.load() == 2u, "T4: 0 extra Gatekeeper::ENROLL calls");

        std::free(dc_out); std::free(dc_in); std::free(ue_out); std::free(ue_in);
        std::free(be_out); std::free(be_in);
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        dijun_ua_engine_test_set_mono_offset_ms(0ULL);
        dijun_teec_router_reset_for_test();

        /* ---- T5: 301s/601s TTL & 4-thread TSan concurrency stress ---- */
        dijun_hal_test_advance_clock_ms(301000ULL);
        TEXPECT(dijun_goodix_hal_enroll(hal, 100u, 0x2003ULL, bridge_key) == -EACCES,
                "T5: at 301s FP enroll refused (>300s TTL)");
        TEXPECT(dijun_goodix_hal_reset_lockout(hal, 100u, bridge_key) == 0 &&
                g_mb.goodix_reset_verified_ok.load() == 1u,
                "T5: at 301s resetLockout(challenge=0) still passes (<=600s TTL)");
        dijun_hal_test_advance_clock_ms(300000ULL);
        TEXPECT(dijun_goodix_hal_reset_lockout(hal, 100u, bridge_key) == -EACCES,
                "T5: at 601s resetLockout refused (>600s TTL)");

        TCHECK(gk_verify_pin(pin_tid2, 0xA300ULL, "B28_PIN_665544", &pin_ver) == 0 &&
               pin_ver.verify_result == 0, "T5: re-verify PIN v2 before TSan stress");
        std::atomic<int> conc_err{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                for (int k = 0; k < 20; ++k) {
                    if (t % 2 == 0) {
                        struct dijun_gk_verify_resp vr{};
                        int32_t rc = gk_verify_pin(pin_tid2, 0xE100ULL + static_cast<uint64_t>(t * 100 + k),
                                                   "B28_PIN_665544", &vr);
                        if (rc != 0 || vr.verify_result != 0) conc_err.fetch_add(1);
                    } else {
                        AParcel pin{}, pout{};
                        int64_t ch = static_cast<int64_t>(0xF100ULL + static_cast<uint64_t>(t * 100 + k));
                        mb_w32(&pin, 100);
                        mb_w64(&pin, ch);
                        int32_t trc = g_mb.reg_broker_on_transact(g_mb.reg_broker_binder,
                                                                   DIJUN_GK_HAT_BROKER_TX_MINT, &pin, &pout);
                        int32_t st_ex = -1, nn = 0;
                        int64_t out_ch = 0;
                        pout.pos = 0u;
                        if (trc != 0 || mb_r32(&pout, &st_ex) != 0 || st_ex != 0 ||
                            mb_r32(&pout, &nn) != 0 || nn != 1 ||
                            mb_r64(&pout, &out_ch) != 0 || out_ch != ch) {
                            conc_err.fetch_add(1);
                        }
                    }
                }
            });
        }
        for (auto &w : workers) w.join();
        TEXPECT(conc_err.load() == 0, "T5: 4-thread TSan concurrent verify + broker mint 0 errors");
        TEXPECT(g_ta.enroll_calls.load() == 2u, "T5: 0 Gatekeeper::ENROLL calls during TSan stress");
    }

    /* Verify sanitized diag log has zero plaintext PINs */
    std::string diag_txt;
    TCHECK(read_all_text(diag_log, &diag_txt), "T6: read sec_bridge_diag.log");
    TEXPECT(diag_txt.find("BROKER_REG") != std::string::npos, "T6: diag logged BROKER_REG");
    TEXPECT(diag_txt.find("MINT_FP_HAT") != std::string::npos, "T6: diag logged MINT_FP_HAT");
    TEXPECT(diag_txt.find("B28_PIN_112233") == std::string::npos &&
            diag_txt.find("B28_PIN_665544") == std::string::npos,
            "T6: zero plaintext PIN leaked in sec_bridge_diag.log");

    dijun_goodix_hal_close(hal);
    dijun_goodix_hal_set_test_binder_ndk(nullptr, -1);
    dijun_hal_global_cleanup();
    dijun_gk_hat_broker_set_test_proc_root(nullptr);
    dijun_gk_hat_broker_set_test_binder_api(nullptr);
    dijun_crypto_global_cleanup();
    aidl_km3_set_mock_ops(nullptr);
    unsetenv("DIJUN_FP_REQUIRE_HAT_BROKER");
    rm_tree(root);

    int fd1 = count_open_fds();
    g_mb.fd_delta.store(fd1 - fd0, std::memory_order_release);
    TEXPECT(fd1 == fd0, "T6: fd_delta == 0 after full lifecycle cleanup");
}

int main(void)
{
    run_full_suite();
    int p = g_pass.load();
    int f = g_fail.load();
    int fdd = g_mb.fd_delta.load();
    std::printf("[B28_T1_SUMMARY] pass=%d fail=%d fd_delta=%d vintf_rejects=%u gk_enroll=%u gk_verify=%u broker_mint=%u goodix_ok=%u legacy_gk_enroll=%u\n",
                p, f, fdd,
                g_mb.vintf_reject_cnt.load(),
                g_ta.enroll_calls.load(), g_ta.verify_calls.load(),
                g_mb.broker_mint_tx.load(), g_mb.goodix_enroll_verified_ok.load(),
                g_mb.legacy_gk_enroll_tx.load());
    return (f == 0 && p > 0 && fdd == 0) ? 0 : 1;
}
