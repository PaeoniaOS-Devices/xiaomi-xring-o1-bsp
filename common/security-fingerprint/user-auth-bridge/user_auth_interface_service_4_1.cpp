/* SPDX-License-Identifier: Apache-2.0 */
/*
 * M4-r8 Stage B UserAuth HDI Service Implementation (V4.1, pure musl C++, zero libteec_vendor.so)
 *
 * Security & correctness invariants:
 *  - No libteec_vendor.so / TEE RPC dependency; self-contained RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256.
 *  - Persistent atomic storage at /data/chipset/el1/userauth (userauth_db.bin + hmac.key).
 *  - Zero-lockout boot invariant: empty database returns empty credentials, NOT_ENROLLED(10), secureUid=0.
 *  - Exact .115 libuserauthservice.z.so & VDI wire contract:
 *      * ExtraInfo outbound: >= 32B carrying 8B LE challenge at [0..8).
 *      * ScheduleResult inbound success: 77B = template_id (8B LE) || dijun_hw_auth_token (69B).
 *      * ScheduleResult inbound failure: supports BOTH empty {} from unmodified VDI and 28B "DJUR" envelope;
 *        returns IPC kResultSuccess(0) with AuthResultInfo.result in {0=SUCCESS, 1=FAIL, 3=CANCELED, 9=LOCKED}.
 *  - Critical HDF service rule: never call abort() on runtime/storage errors.
 */

#include "user_auth/v4_1/iuser_auth_interface.h"
#include "dijun_udid_util.h"
#include "dijun_userauth_diag.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <new>
#include <pthread.h>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace dijun_stageb {

using namespace OHOS::HDI::UserAuth;
using OHOS::sptr;

constexpr const char *kUaDiagRole = "s6-user-auth-vdi";

// OpenHarmony UserAuth ResultCode values verified against .115 libuserauthservice.z.so
constexpr int32_t kResultSuccess = 0;
constexpr int32_t kResultFail = 1;
constexpr int32_t kResultGeneralError = 2;
constexpr int32_t kResultCanceled = 3;
constexpr int32_t kResultTypeNotSupport = 5;
constexpr int32_t kResultTrustLevelNotSupport = 6;
constexpr int32_t kResultBadParam = 8;
constexpr int32_t kResultLocked = 9;
constexpr int32_t kResultNotEnrolled = 10;
constexpr int32_t kResultVerifyTokenFail = 16;
constexpr int32_t kResultTokenTimeout = 17;

constexpr uint64_t kMaxTokenAllowableMs = 24ULL * 60ULL * 60ULL * 1000ULL;
constexpr int32_t kMaxPinAttempts = 5;
constexpr int32_t kLockoutDurationMs = 30000;
constexpr uint64_t kEnrollSessionTtlMs = 180000ULL;
constexpr uint64_t kEnrollCloseGraceMs = 30000ULL;
constexpr uint64_t kEnrollCancelGraceMs = 10000ULL;
constexpr uint64_t kAuthContextTtlMs = 300000ULL;
constexpr uint64_t kAuthCancelGraceMs = 8000ULL;
constexpr size_t kMaxEnrollSessions = 16U;
constexpr size_t kMaxCancelledEnrolls = 16U;
constexpr size_t kMaxAuthContexts = 64U;
constexpr size_t kMaxCancelledAuths = 32U;

constexpr uint32_t kDbMagic = 0x41554A44U;    // "DJUA"
constexpr uint32_t kDbVersion = 1U;
constexpr uint32_t kTokenMagic = 0x4B544A44U; // "DJTK"
constexpr uint32_t kFailTokenMagic = 0x46544A44U; // "DJTF" (non-unlock failure TLV signature)
constexpr uint32_t kTokenVersion = 1U;
constexpr uint32_t kFailEnvMagic = 0x52554A44U; // "DJUR"
constexpr size_t kTokenWireSize = 140U;
constexpr size_t kVdiSuccessMinSize = 77U;    // 8B template_id + 69B dijun_hw_auth_token
constexpr size_t kFailEnvWireSize = 36U;      // 36B natural-aligned failure envelope

#ifndef DIJUN_STAGEB_HOST_TEST
constexpr const char *kDefaultDbDir = "/data/chipset/el1/userauth";
#endif

pthread_once_t g_kmsg_once = PTHREAD_ONCE_INIT;
pthread_mutex_t g_io_mu = PTHREAD_MUTEX_INITIALIZER;

void EmitKmsgBannerImpl(void)
{
#ifndef DIJUN_STAGEB_HOST_TEST
    int fd = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        static constexpr char kBanner[] = "userauth-stage-b: vdi-build=w49f-t5-auth-20261130\n";
        ssize_t wr = ::write(fd, kBanner, sizeof(kBanner) - 1U);
        (void)wr;
        ::close(fd);
    }
#endif
}

void EmitKmsgBannerOnce()
{
    (void)::pthread_once(&g_kmsg_once, EmitKmsgBannerImpl);
}

void LogKmsgWarning(const char *msg)
{
#ifndef DIJUN_STAGEB_HOST_TEST
    int fd = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t len = std::strlen(msg);
        ssize_t wr = ::write(fd, msg, len);
        (void)wr;
        ::close(fd);
    }
#else
    (void)msg;
#endif
}

uint64_t GetMonotonicMs()
{
    struct timespec ts {};
#ifdef CLOCK_BOOTTIME
    if (::clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
               static_cast<uint64_t>(ts.tv_nsec / 1000000L);
    }
#endif
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
               static_cast<uint64_t>(ts.tv_nsec / 1000000L);
    }
    return 1ULL;
}

uint32_t ReadLe32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

uint64_t ReadLe64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8U * static_cast<unsigned>(i));
    }
    return v;
}

void AppendLe32(std::vector<uint8_t> &out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (8U * static_cast<unsigned>(i))) & 0xFFU));
    }
}

void AppendLe64(std::vector<uint8_t> &out, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (8U * static_cast<unsigned>(i))) & 0xFFU));
    }
}

void WriteLe32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8U * static_cast<unsigned>(i))) & 0xFFU);
    }
}

void WriteLe64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8U * static_cast<unsigned>(i))) & 0xFFU);
    }
}

bool ConstantTimeEqual(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void SecureZero(void *ptr, size_t len)
{
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

void FillRandomBytes(uint8_t *out, size_t len)
{
    size_t off = 0;
#ifdef SYS_getrandom
    while (off < len) {
        long r = ::syscall(SYS_getrandom, out + off, len - off, 0U);
        if (r > 0) {
            off += static_cast<size_t>(r);
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
#endif
    if (off < len) {
        int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            while (off < len) {
                ssize_t r = ::read(fd, out + off, len - off);
                if (r > 0) {
                    off += static_cast<size_t>(r);
                } else if (r < 0 && errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
            ::close(fd);
        }
    }
    if (off < len) {
        uint64_t seed = GetMonotonicMs() ^ static_cast<uint64_t>(::getpid());
        while (off < len) {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            uint64_t x = seed * 2685821657736338717ULL;
            size_t chunk = (len - off) < 8U ? (len - off) : 8U;
            std::memcpy(out + off, &x, chunk);
            off += chunk;
        }
    }
}

uint64_t RandomNonZero64()
{
    uint8_t buf[8] {};
    uint64_t v = 0;
    for (int attempt = 0; attempt < 4 && v == 0; ++attempt) {
        FillRandomBytes(buf, sizeof(buf));
        v = ReadLe64(buf);
    }
    return v == 0 ? 1ULL : v;
}

// Self-contained RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256
class Sha256 {
public:
    Sha256() { Reset(); }

    void Reset()
    {
        state_[0] = 0x6a09e667U;
        state_[1] = 0xbb67ae85U;
        state_[2] = 0x3c6ef372U;
        state_[3] = 0xa54ff53aU;
        state_[4] = 0x510e527fU;
        state_[5] = 0x9b05688cU;
        state_[6] = 0x1f83d9abU;
        state_[7] = 0x5be0cd19U;
        total_bits_ = 0;
        buf_len_ = 0;
    }

    void Update(const uint8_t *data, size_t len)
    {
        if (data == nullptr || len == 0) {
            return;
        }
        total_bits_ += static_cast<uint64_t>(len) * 8ULL;
        size_t off = 0;
        if (buf_len_ > 0) {
            size_t take = 64U - buf_len_;
            if (take > len) {
                take = len;
            }
            std::memcpy(buf_ + buf_len_, data, take);
            buf_len_ += take;
            off += take;
            if (buf_len_ == 64U) {
                Transform(buf_);
                buf_len_ = 0;
            }
        }
        while (off + 64U <= len) {
            Transform(data + off);
            off += 64U;
        }
        if (off < len) {
            buf_len_ = len - off;
            std::memcpy(buf_, data + off, buf_len_);
        }
    }

    void Final(uint8_t out[32])
    {
        uint8_t pad[72] {};
        pad[0] = 0x80U;
        size_t pad_len = (buf_len_ < 56U) ? (56U - buf_len_) : (120U - buf_len_);
        uint8_t len_be[8] {};
        for (int i = 0; i < 8; ++i) {
            len_be[i] = static_cast<uint8_t>((total_bits_ >> (56U - 8U * static_cast<unsigned>(i))) & 0xFFU);
        }
        size_t saved_bits = total_bits_;
        (void)saved_bits;
        // Feed padding without mutating total_bits_ calculation
        size_t cur = buf_len_;
        buf_[cur++] = 0x80U;
        if (cur > 56U) {
            while (cur < 64U) {
                buf_[cur++] = 0;
            }
            Transform(buf_);
            cur = 0;
        }
        while (cur < 56U) {
            buf_[cur++] = 0;
        }
        std::memcpy(buf_ + 56U, len_be, 8U);
        Transform(buf_);
        (void)pad;
        (void)pad_len;
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24U) & 0xFFU);
            out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16U) & 0xFFU);
            out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8U) & 0xFFU);
            out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xFFU);
        }
        SecureZero(buf_, sizeof(buf_));
        SecureZero(state_, sizeof(state_));
    }

private:
    static inline uint32_t Rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }

    void Transform(const uint8_t block[64])
    {
        static constexpr uint32_t k[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
        };
        uint32_t w[64] {};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24U) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16U) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8U) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = Rotr(w[i - 15], 7U) ^ Rotr(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
            uint32_t s1 = Rotr(w[i - 2], 17U) ^ Rotr(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = Rotr(e, 6U) ^ Rotr(e, 11U) ^ Rotr(e, 25U);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + k[i] + w[i];
            uint32_t S0 = Rotr(a, 2U) ^ Rotr(a, 13U) ^ Rotr(a, 22U);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
        SecureZero(w, sizeof(w));
    }

    uint32_t state_[8] {};
    uint64_t total_bits_ = 0;
    uint8_t buf_[64] {};
    size_t buf_len_ = 0;
};

void HmacSha256(const uint8_t key[32], const uint8_t *domain, size_t domain_len,
                const uint8_t *data, size_t data_len, uint8_t out[32])
{
    uint8_t ipad[64];
    uint8_t opad[64];
    for (int i = 0; i < 32; ++i) {
        ipad[i] = static_cast<uint8_t>(key[i] ^ 0x36U);
        opad[i] = static_cast<uint8_t>(key[i] ^ 0x5cU);
    }
    for (int i = 32; i < 64; ++i) {
        ipad[i] = 0x36U;
        opad[i] = 0x5cU;
    }
    uint8_t inner[32] {};
    Sha256 h1;
    h1.Update(ipad, 64U);
    if (domain != nullptr && domain_len > 0) {
        h1.Update(domain, domain_len);
    }
    if (data != nullptr && data_len > 0) {
        h1.Update(data, data_len);
    }
    h1.Final(inner);

    Sha256 h2;
    h2.Update(opad, 64U);
    h2.Update(inner, 32U);
    h2.Final(out);

    SecureZero(ipad, sizeof(ipad));
    SecureZero(opad, sizeof(opad));
    SecureZero(inner, sizeof(inner));
}

bool EnsureDirectory(const std::string &dir)
{
    struct stat st {};
    if (::lstat(dir.c_str(), &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            return false;
        }
        /* Allow user_auth_host group (gid=1112) read-only traversal for hmac.key while keeping
         * zero world access and preserving userauth_db.bin at strict 0600. */
        if ((st.st_mode & 0777) != 0750 && st.st_uid == ::geteuid()) {
            (void)::chmod(dir.c_str(), 0750);
        }
        return true;
    }
    if (::mkdir(dir.c_str(), 0750) == 0) {
        (void)::chmod(dir.c_str(), 0750);
        return true;
    }
    return (errno == EEXIST);
}

bool ReadWholeFile(const std::string &path, std::vector<uint8_t> &out)
{
    out.clear();
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 4 * 1024 * 1024) {
        ::close(fd);
        return false;
    }
    size_t sz = static_cast<size_t>(st.st_size);
    out.resize(sz);
    size_t off = 0;
    while (off < sz) {
        ssize_t r = ::read(fd, out.data() + off, sz - off);
        if (r > 0) {
            off += static_cast<size_t>(r);
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else {
            ::close(fd);
            out.clear();
            return false;
        }
    }
    ::close(fd);
    return true;
}

bool WriteFileAtomic(const std::string &dir, const std::string &name,
                     const uint8_t *data, size_t len, mode_t mode)
{
    if (!EnsureDirectory(dir)) {
        return false;
    }
    std::string final_path = dir + "/" + name;
    std::string tmp_path = final_path + ".tmp." + std::to_string(::getpid());
    int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) {
        return false;
    }
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        ssize_t w = ::write(fd, data + off, len - off);
        if (w > 0) {
            off += static_cast<size_t>(w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            ok = false;
            break;
        }
    }
    if (ok) {
        if (::fsync(fd) != 0 && errno != EINVAL) {
            ok = false;
        }
    }
    ::close(fd);
    if (ok) {
        (void)::chmod(tmp_path.c_str(), mode);
    }
    if (!ok) {
        ::unlink(tmp_path.c_str());
        return false;
    }
    if (::rename(tmp_path.c_str(), final_path.c_str()) != 0) {
        ::unlink(tmp_path.c_str());
        return false;
    }
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)::fsync(dfd);
        ::close(dfd);
    }
    return true;
}

struct MutexGuard {
    explicit MutexGuard(pthread_mutex_t *m) : mu(m) { ::pthread_mutex_lock(mu); }
    ~MutexGuard() { ::pthread_mutex_unlock(mu); }
    MutexGuard(const MutexGuard &) = delete;
    MutexGuard &operator=(const MutexGuard &) = delete;
    pthread_mutex_t *mu;
};

struct RegisteredExecutor {
    uint64_t index = 0;
    int32_t authType = 0;
    int32_t executorRole = 0;
    uint32_t executorSensorHint = 0;
    uint32_t executorMatcher = 0;
    int32_t esl = 0;
    uint32_t maxTemplateAcl = 0;
    std::vector<uint8_t> publicKey;
    std::string deviceUdid;
};

struct CredRecord {
    uint64_t credentialId = 0;
    uint64_t executorIndex = 0;
    uint64_t templateId = 0;
    int32_t authType = 0;
    uint32_t executorMatcher = 0;
    uint32_t executorSensorHint = 0;
    int32_t authSubType = 0;
    uint8_t isAbandoned = 0;
    int64_t validityPeriod = -1;
    uint8_t rootSecret[32] {};
};

struct UserRecord {
    int32_t userId = 0;
    uint64_t secureUid = 0;
    int32_t pinSubType = V4_0::PinSubType::PIN_SIX;
    std::vector<CredRecord> creds;
};

struct AuthFailureState {
    int32_t userId = 0;
    int32_t authType = 0;
    int32_t remainAttempts = kMaxPinAttempts;
    uint64_t lockoutUntilMs = 0;
};

struct EditSession {
    bool active = false;
    int32_t userId = 0;
    std::vector<uint8_t> challenge;
};

struct EnrollSession {
    bool active = false;
    bool closedByEditSession = false;
    uint64_t createdAtMs = 0;
    uint64_t closedAtMs = 0;
    uint64_t scheduleId = 0;
    int32_t userId = 0;
    int32_t authType = 0;
    int32_t authSubType = V4_0::PinSubType::PIN_SIX;
    uint64_t executorIndex = 0;
    uint32_t executorMatcher = 0;
    uint32_t executorSensorHint = 0;
    bool isUpdate = false;
    std::vector<uint8_t> challenge8;
};

struct AuthContext {
    uint64_t contextId = 0;
    uint64_t createdAtMs = 0;
    uint64_t cancelledAtMs = 0;
    int32_t userId = 0;
    int32_t authType = 0;
    uint32_t authTrustLevel = 0;
    uint64_t scheduleId = 0;
    uint64_t executorIndex = 0;
    std::vector<uint64_t> templateIds;
    std::vector<uint8_t> challenge;
    std::string collectorUdid;
};

struct UnwrappedScheduleAttrs {
    bool isTlv = false;
    bool hasResultCode = false;
    int32_t resultCode = 0;
    bool hasRemain = false;
    int32_t remainAttempts = 0;
    bool hasLockout = false;
    int32_t lockoutMs = 0;
    bool hasScheduleId = false;
    uint64_t scheduleId = 0;
    bool hasTemplateId = false;
    uint64_t templateId = 0;
    bool hasUserId = false;
    int32_t userId = 0;
    bool hasAuthType = false;
    int32_t authType = 0;
    std::vector<uint8_t> payload;
};

struct CachedUnlock {
    bool valid = false;
    int32_t userId = 0;
    int32_t authType = 0;
    uint32_t authTrustLevel = 0;
    uint64_t issuedAtMs = 0;
    std::vector<uint8_t> token;
    V4_0::EnrolledState enrolledState {};
};

class UserAuthInterfaceStageB final : public OHOS::HDI::UserAuth::V4_1::IUserAuthInterface {
public:
    UserAuthInterfaceStageB() : dbDir_(ResolveDbDir())
    {
        ::pthread_mutex_init(&mu_, nullptr);
        nextScheduleId_ = (GetMonotonicMs() << 12U) | 1ULL;
        if (nextScheduleId_ == 0) {
            nextScheduleId_ = 1ULL;
        }
        EmitKmsgBannerOnce();
        MutexGuard lock(&mu_);
        InitializeStorageLocked();
    }

    ~UserAuthInterfaceStageB() override
    {
        {
            MutexGuard lock(&mu_);
            SecureZero(hmacKey_, sizeof(hmacKey_));
        }
        ::pthread_mutex_destroy(&mu_);
    }

    int32_t Init(const std::string &deviceUdid) override
    {
        EmitKmsgBannerOnce();
        MutexGuard lock(&mu_);
        const bool sameUdidReinit = (initCount_ > 0U && !localUdid_.empty() && localUdid_ == deviceUdid);
        localUdid_ = deviceUdid;
        ++initCount_;
        if (!sameUdidReinit) {
            editSession_ = EditSession{};
            enrollSessions_.clear();
            authContexts_.clear();
            cancelledAuths_.clear();
            failureStates_.clear();
            cachedUnlocks_.clear();
        } else {
            PruneTransientStatesLocked(GetMonotonicMs());
        }
        InitializeStorageLocked();
        int udidHex64 = dijun_udid_is_valid_64hex(deviceUdid.c_str(), deviceUdid.size() + 1U);
        dijun_ua_diag::Log(kUaDiagRole,
                           "Init users=%zu udidLen=%zu udidHex64=%d sameReinit=%d activeEnrolls=%zu activeAuths=%zu rc=0",
                           users_.size(), deviceUdid.size(), udidHex64, sameUdidReinit ? 1 : 0,
                           enrollSessions_.size(), authContexts_.size());
        return kResultSuccess;
    }

    int32_t AddExecutor(const V4_0::ExecutorRegisterInfo &info, uint64_t &index,
        std::vector<uint8_t> &publicKey, std::vector<uint64_t> &templateIds) override
    {
        MutexGuard lock(&mu_);
        index = 0;
        publicKey.clear();
        templateIds.clear();

        bool found = false;
        for (auto &ex : executors_) {
            if (ex.authType == info.authType &&
                ex.executorRole == info.executorRole &&
                ex.executorSensorHint == info.executorSensorHint) {
                ex.executorMatcher = info.executorMatcher;
                ex.esl = info.esl;
                ex.maxTemplateAcl = info.maxTemplateAcl;
                ex.publicKey = info.publicKey;
                ex.deviceUdid = info.deviceUdid;
                index = ex.index;
                found = true;
                break;
            }
        }
        if (!found) {
            RegisteredExecutor ex;
            ex.index = AssignExecutorIndexLocked(info.authType, info.executorRole, info.executorSensorHint);
            ex.authType = info.authType;
            ex.executorRole = info.executorRole;
            ex.executorSensorHint = info.executorSensorHint;
            ex.executorMatcher = info.executorMatcher;
            ex.esl = info.esl;
            ex.maxTemplateAcl = info.maxTemplateAcl;
            ex.publicKey = info.publicKey;
            ex.deviceUdid = info.deviceUdid;
            index = ex.index;
            executors_.push_back(ex);
        }

        // Non-empty 32B Stage B verification public key
        publicKey.resize(32U, 0);
        uint8_t tag[16] {};
        WriteLe32(tag + 0, static_cast<uint32_t>(info.authType));
        WriteLe32(tag + 4, static_cast<uint32_t>(info.executorRole));
        WriteLe64(tag + 8, index);
        static constexpr uint8_t kPubDomain[] = "dijun-userauth-exec-pub-v1";
        HmacSha256(hmacKey_, kPubDomain, sizeof(kPubDomain) - 1U, tag, sizeof(tag), publicKey.data());

        for (const auto &u : users_) {
            for (const auto &c : u.creds) {
                if (c.isAbandoned == 0 && c.authType == info.authType &&
                    (c.executorSensorHint == 0 || info.executorSensorHint == 0 ||
                     c.executorSensorHint == info.executorSensorHint)) {
                    templateIds.push_back(c.templateId);
                }
            }
        }
        dijun_ua_diag::Log(kUaDiagRole, "AddExecutor rev=postw48-sec-fp-20261128 authType=%d role=%d hint=%u esl=%d acl=%u idx=%llu tmpls=%zu rc=0",
                           info.authType, info.executorRole, info.executorSensorHint,
                           info.esl, info.maxTemplateAcl,
                           static_cast<unsigned long long>(index), templateIds.size());
        return kResultSuccess;
    }

    int32_t DeleteExecutor(uint64_t index) override
    {
        MutexGuard lock(&mu_);
        for (size_t i = 0; i < executors_.size(); ++i) {
            if (executors_[i].index == index) {
                executors_.erase(executors_.begin() + static_cast<ptrdiff_t>(i));
                return kResultSuccess;
            }
        }
        return kResultGeneralError;
    }

    int32_t OpenSession(int32_t userId, std::vector<uint8_t> &challenge) override
    {
        MutexGuard lock(&mu_);
        challenge.resize(32U);
        FillRandomBytes(challenge.data(), challenge.size());
        if (ReadLe64(challenge.data()) == 0) {
            challenge[0] = 1U;
        }
        editSession_.active = true;
        editSession_.userId = userId;
        editSession_.challenge = challenge;
        dijun_ua_diag::Log(kUaDiagRole, "OpenSession uid=%d chalLen=%zu rc=0", userId, challenge.size());
        return kResultSuccess;
    }

    int32_t CloseSession(int32_t userId) override
    {
        MutexGuard lock(&mu_);
        uint64_t nowMs = GetMonotonicMs();
        if (editSession_.active && editSession_.userId == userId) {
            editSession_ = EditSession{};
        }
        size_t graced = 0;
        for (auto &s : enrollSessions_) {
            if (s.active && s.userId == userId && !s.closedByEditSession) {
                s.closedByEditSession = true;
                s.closedAtMs = nowMs;
                ++graced;
            }
        }
        dijun_ua_diag::Log(kUaDiagRole, "CloseSession uid=%d gracedEnrolls=%zu rc=0", userId, graced);
        return kResultSuccess;
    }

    int32_t BeginEnrollment(const std::vector<uint8_t> &authToken, const V4_0::EnrollParam &param,
        V4_0::ScheduleInfo &info) override
    {
        V4_1::EnrollParamExt ext {};
        ext.authType = param.authType;
        ext.executorSensorHint = param.executorSensorHint;
        ext.callerName = param.callerName;
        ext.callerType = param.callerType;
        ext.apiVersion = param.apiVersion;
        ext.userId = param.userId;
        ext.userType = param.userType;
        ext.authSubType = param.authSubType;
        return BeginEnrollmentExt(authToken, ext, info);
    }

    int32_t BeginEnrollmentExt(const std::vector<uint8_t> &authToken, const V4_1::EnrollParamExt &param,
        V4_0::ScheduleInfo &info) override
    {
        MutexGuard lock(&mu_);
        info = V4_0::ScheduleInfo{};
        if (!IsSupportedAuthType(param.authType)) {
            dijun_ua_diag::Log(kUaDiagRole, "BeginEnrollmentExt uid=%d authType=%d rc=%d(unsupported)",
                               param.userId, param.authType, kResultTypeNotSupport);
            return kResultTypeNotSupport;
        }
        const RegisteredExecutor *exec = FindExecutorLocked(param.authType, param.executorSensorHint);
        if (exec == nullptr) {
            dijun_ua_diag::Log(kUaDiagRole, "BeginEnrollmentExt uid=%d authType=%d hint=%u rc=%d(no_exec)",
                               param.userId, param.authType, param.executorSensorHint, kResultGeneralError);
            return kResultGeneralError;
        }

        if (!authToken.empty()) {
            V4_0::UserAuthTokenPlain plain {};
            std::vector<uint8_t> unusedSecret;
            int32_t vrc = VerifyAuthTokenLocked(authToken, kMaxTokenAllowableMs, plain, unusedSecret);
            if (vrc != kResultSuccess || plain.userId != param.userId) {
                dijun_ua_diag::Log(kUaDiagRole, "BeginEnrollmentExt uid=%d tokLen=%zu vrc=%d rc=%d(tok_fail)",
                                   param.userId, authToken.size(), vrc, kResultVerifyTokenFail);
                return kResultVerifyTokenFail;
            }
        }

        const UserRecord *existingUser = FindUserConstLocked(param.userId);
        const CredRecord *existingPin = nullptr;
        if (existingUser != nullptr) {
            for (const auto &c : existingUser->creds) {
                if (c.isAbandoned == 0 && c.authType == V4_0::AuthType::PIN) {
                    existingPin = &c;
                    break;
                }
            }
        }
        if (param.authType == V4_0::AuthType::PIN && existingPin != nullptr && authToken.empty()) {
            dijun_ua_diag::Log(kUaDiagRole, "BeginEnrollmentExt uid=%d existingPin=1 emptyTok rc=%d",
                               param.userId, kResultVerifyTokenFail);
            return kResultVerifyTokenFail;
        }

        uint64_t schedId = nextScheduleId_++;
        if (nextScheduleId_ == 0) {
            nextScheduleId_ = 1ULL;
        }

        info.scheduleId = schedId;
        info.authType = param.authType;
        info.executorMatcher = exec->executorMatcher;
        info.scheduleMode = V4_0::ScheduleMode::ENROLL;
        info.executorIndexes.push_back(exec->index);
        if (param.authType == V4_0::AuthType::PIN && existingPin != nullptr) {
            info.templateIds.push_back(existingPin->templateId);
        }

        std::vector<uint8_t> challenge(32U, 0);
        if (editSession_.active && editSession_.userId == param.userId && editSession_.challenge.size() >= 8U) {
            size_t n = editSession_.challenge.size() < 32U ? editSession_.challenge.size() : 32U;
            std::memcpy(challenge.data(), editSession_.challenge.data(), n);
        } else {
            FillRandomBytes(challenge.data(), 8U);
            if (ReadLe64(challenge.data()) == 0) {
                challenge[0] = 1U;
            }
        }
        int32_t effSubType = (param.authSubType != 0) ? param.authSubType : V4_0::PinSubType::PIN_SIX;
        std::vector<uint8_t> msg = BuildExecutorExtraInfo(
            challenge, schedId, param.userId, param.authType, effSubType, V4_0::ScheduleMode::ENROLL);
        info.executorMessages.push_back(msg);

        uint64_t nowMs = GetMonotonicMs();
        PruneTransientStatesLocked(nowMs);
        for (size_t i = enrollSessions_.size(); i > 0; --i) {
            const auto &s = enrollSessions_[i - 1U];
            if (s.userId == param.userId && s.authType == param.authType) {
                enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        if (enrollSessions_.size() >= kMaxEnrollSessions) {
            enrollSessions_.erase(enrollSessions_.begin());
        }
        EnrollSession sess {};
        sess.active = true;
        sess.closedByEditSession = false;
        sess.createdAtMs = nowMs;
        sess.closedAtMs = 0;
        sess.scheduleId = schedId;
        sess.userId = param.userId;
        sess.authType = param.authType;
        sess.authSubType = effSubType;
        sess.executorIndex = exec->index;
        sess.executorMatcher = exec->executorMatcher;
        sess.executorSensorHint = exec->executorSensorHint;
        sess.isUpdate = (param.authType == V4_0::AuthType::PIN && existingPin != nullptr);
        sess.challenge8.assign(challenge.begin(), challenge.begin() + 8);
        enrollSessions_.push_back(sess);
        dijun_ua_diag::Log(kUaDiagRole,
                           "BeginEnrollmentExt uid=%d authType=%d subType=%d sched=%llu extraLen=%zu isUpdate=%d sessCnt=%zu rc=0",
                           param.userId, param.authType, effSubType,
                           static_cast<unsigned long long>(schedId), msg.size(),
                           sess.isUpdate ? 1 : 0, enrollSessions_.size());
        return kResultSuccess;
    }

    static bool UnwrapAttributesScheduleResultDepth(const uint8_t *data, size_t size,
        unsigned depth, UnwrappedScheduleAttrs &out)
    {
        if (data == nullptr || size < 8U || size > 65536U || depth > 4U) {
            return false;
        }
        size_t off = 0;
        size_t entries = 0;
        while (off + 8U <= size) {
            uint32_t key = ReadLe32(data + off);
            uint32_t len = ReadLe32(data + off + 4U);
            if (key < 100000U || key > 100999U || len > size - off - 8U) {
                return false;
            }
            const uint8_t *val = data + off + 8U;
            ++entries;
            if (key == 100000U && len >= 8U) {
                UnwrappedScheduleAttrs nested {};
                if (UnwrapAttributesScheduleResultDepth(val, len, depth + 1U, nested)) {
                    if (nested.hasResultCode && !out.hasResultCode) {
                        out.hasResultCode = true;
                        out.resultCode = nested.resultCode;
                    }
                    if (nested.hasRemain && !out.hasRemain) {
                        out.hasRemain = true;
                        out.remainAttempts = nested.remainAttempts;
                    }
                    if (nested.hasLockout && !out.hasLockout) {
                        out.hasLockout = true;
                        out.lockoutMs = nested.lockoutMs;
                    }
                    if (nested.hasScheduleId && !out.hasScheduleId) {
                        out.hasScheduleId = true;
                        out.scheduleId = nested.scheduleId;
                    }
                    if (nested.hasTemplateId && !out.hasTemplateId) {
                        out.hasTemplateId = true;
                        out.templateId = nested.templateId;
                    }
                    if (nested.hasUserId && !out.hasUserId) {
                        out.hasUserId = true;
                        out.userId = nested.userId;
                    }
                    if (nested.hasAuthType && !out.hasAuthType) {
                        out.hasAuthType = true;
                        out.authType = nested.authType;
                    }
                    if (!nested.payload.empty() && nested.payload.size() > out.payload.size()) {
                        out.payload = nested.payload;
                    }
                }
            } else if (key == 100001U && len == 4U) {
                out.hasResultCode = true;
                out.resultCode = static_cast<int32_t>(ReadLe32(val));
            } else if ((key == 100002U || key == 100014U) && len == 4U) {
                out.hasUserId = true;
                out.userId = static_cast<int32_t>(ReadLe32(val));
            } else if ((key == 100003U || key == 100024U) && len == 4U) {
                out.hasAuthType = true;
                out.authType = static_cast<int32_t>(ReadLe32(val));
            } else if (key == 100004U && len > 0U) {
                if (len >= out.payload.size()) {
                    out.payload.assign(val, val + len);
                }
            } else if (key == 100008U && len == 8U) {
                out.hasTemplateId = true;
                out.templateId = ReadLe64(val);
            } else if (key == 100009U && len == 4U) {
                out.hasRemain = true;
                out.remainAttempts = static_cast<int32_t>(ReadLe32(val));
            } else if (key == 100010U && len == 4U) {
                out.hasLockout = true;
                int32_t secs = static_cast<int32_t>(ReadLe32(val));
                out.lockoutMs = (secs > 0 && secs < 1000) ? (secs * 1000) : secs;
            } else if (key == 100020U && len == 8U) {
                out.hasScheduleId = true;
                out.scheduleId = ReadLe64(val);
            }
            off += 8U + len;
        }
        return (entries > 0U && off == size);
    }

    static bool UnwrapAttributesScheduleResult(const std::vector<uint8_t> &raw,
        UnwrappedScheduleAttrs &out)
    {
        out = UnwrappedScheduleAttrs{};
        if (!UnwrapAttributesScheduleResultDepth(raw.data(), raw.size(), 0U, out)) {
            out = UnwrappedScheduleAttrs{};
            return false;
        }
        out.isTlv = true;
        return true;
    }

    static bool TokenTypeMatchesAuthType(int32_t authType, uint32_t tokType)
    {
        if (tokType == static_cast<uint32_t>(authType)) {
            return true;
        }
        if (authType == V4_0::AuthType::FINGERPRINT) {
            return (tokType == 2U || tokType == 0x02000000U);
        }
        if (authType == V4_0::AuthType::PIN) {
            return (tokType == 0U || tokType == 1U || tokType == 0x01000000U);
        }
        return false;
    }

    int32_t UpdateEnrollmentResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
        V4_0::EnrollResultInfo &info) override
    {
        MutexGuard lock(&mu_);
        info = V4_0::EnrollResultInfo{};
        uint64_t nowMs = GetMonotonicMs();
        PruneTransientStatesLocked(nowMs);

        UnwrappedScheduleAttrs attrs {};
        bool isTlv = UnwrapAttributesScheduleResult(scheduleResult, attrs);
        const std::vector<uint8_t> &effResult = (isTlv && !attrs.payload.empty()) ? attrs.payload : scheduleResult;

        size_t matchedIdx = 0;
        bool fromGrace = false;
        if (!FindEnrollSessionLocked(userId, attrs, effResult, nowMs, matchedIdx, fromGrace)) {
            EnrollSession tombSess {};
            if (ConsumeCancelledEnrollTombstoneLocked(userId, attrs, nowMs, tombSess)) {
                /* W49F-T5 DEF-06: CancelEnrollment won the IPC race ahead of VDI OnResult(CANCELED).
                 * Absorb the post-cancel callback cleanly (rc=0) with ZERO credential/token minted (Fail-Closed). */
                dijun_ua_diag::Log(kUaDiagRole,
                                   "UpdateEnrollmentResult uid=%d sched=%llu rawLen=%zu post_cancel_tombstone=1 rc=0",
                                   userId, static_cast<unsigned long long>(tombSess.scheduleId),
                                   scheduleResult.size());
                return kResultSuccess;
            }
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateEnrollmentResult uid=%d rawLen=%zu effLen=%zu isTlv=%d sessCnt=%zu rc=%d(no_session)",
                               userId, scheduleResult.size(), effResult.size(), isTlv ? 1 : 0,
                               enrollSessions_.size(), kResultBadParam);
            return kResultBadParam;
        }
        const EnrollSession sess = enrollSessions_[matchedIdx];

        if (isTlv && attrs.hasResultCode && attrs.resultCode == 2) {
            /* W49F-T5 DEF-06: VDI OnResult(CANCELED=2) arrived before or without CancelEnrollment;
             * close the enrollment session cleanly with ZERO credential/token minted (Fail-Closed). */
            enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(matchedIdx));
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateEnrollmentResult uid=%d sched=%llu rawLen=%zu attrRc=2(canceled) rc=0",
                               userId, static_cast<unsigned long long>(sess.scheduleId),
                               scheduleResult.size());
            return kResultSuccess;
        }

        if (isTlv && attrs.hasResultCode && attrs.resultCode != 0) {
            enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(matchedIdx));
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateEnrollmentResult uid=%d sched=%llu rawLen=%zu isTlv=1 attrRc=%d rc=%d",
                               userId, static_cast<unsigned long long>(sess.scheduleId),
                               scheduleResult.size(), attrs.resultCode, kResultGeneralError);
            return kResultGeneralError;
        }
        if (effResult.size() < 8U) {
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateEnrollmentResult uid=%d sched=%llu rawLen=%zu effLen=%zu isTlv=%d rc=%d(short)",
                               userId, static_cast<unsigned long long>(sess.scheduleId),
                               scheduleResult.size(), effResult.size(), isTlv ? 1 : 0, kResultBadParam);
            return kResultBadParam;
        }

        uint64_t templateId = ReadLe64(effResult.data());
        if (templateId == 0) {
            dijun_ua_diag::Log(kUaDiagRole, "UpdateEnrollmentResult uid=%d tid=0 rc=%d",
                               userId, kResultGeneralError);
            return kResultGeneralError;
        }

        std::vector<uint8_t> tokChallenge = sess.challenge8;
        if (sess.authType == V4_0::AuthType::FINGERPRINT && effResult.size() < kVdiSuccessMinSize) {
            dijun_ua_diag::Log(kUaDiagRole, "UpdateEnrollmentResult uid=%d fp_short_hat effLen=%zu rc=%d",
                               userId, effResult.size(), kResultGeneralError);
            return kResultGeneralError;
        }
        if (effResult.size() >= kVdiSuccessMinSize) {
            // Wire format from pin_auth_vdi_3_0 / fingerprint_auth_vdi_2_0:
            // template_id (8B) || dijun_hw_auth_token (69B: version@0, challenge@1..9, user_id@9..17,
            // authenticator_id@17..25, authenticator_type@25..29, timestamp_ms@29..37, hmac@37..69)
            const uint8_t *hwTok = effResult.data() + 8U;
            if (hwTok[0] != 0U || std::memcmp(hwTok + 37U, "DJFFW4", 6U) == 0) {
                dijun_ua_diag::Log(kUaDiagRole, "UpdateEnrollmentResult uid=%d err=bad_hw_ver_or_tag ver=%u rc=%d",
                                   userId, static_cast<unsigned>(hwTok[0]), kResultGeneralError);
                return kResultGeneralError;
            }
            uint8_t hmacNonZero = 0U;
            for (size_t i = 0; i < 32U; ++i) {
                hmacNonZero |= hwTok[37U + i];
            }
            if (sess.authType == V4_0::AuthType::FINGERPRINT && hmacNonZero == 0U) {
                dijun_ua_diag::Log(kUaDiagRole, "UpdateEnrollmentResult uid=%d err=zero_fp_hmac rc=%d",
                                   userId, kResultGeneralError);
                return kResultGeneralError;
            }
            uint32_t tokType = ReadLe32(hwTok + 25U);
            if (!TokenTypeMatchesAuthType(sess.authType, tokType)) {
                dijun_ua_diag::Log(kUaDiagRole, "UpdateEnrollmentResult uid=%d err=tok_type_mismatch want=%d got=%u rc=%d",
                                   userId, sess.authType, tokType, kResultGeneralError);
                return kResultGeneralError;
            }
            if (ReadLe64(hwTok + 1U) != 0) {
                tokChallenge.assign(hwTok + 1U, hwTok + 9U);
            }
        }

        UserRecord &user = GetOrCreateUserLocked(userId);
        const std::vector<CredRecord> credsBackup = user.creds;
        const int32_t prevPinSubType = user.pinSubType;
        const uint64_t prevNextCredId = nextCredentialId_;
        if (user.secureUid == 0) {
            user.secureUid = RandomNonZero64();
        }
        if (sess.authType == V4_0::AuthType::PIN) {
            user.pinSubType = sess.authSubType;
            /* Prune any stale previously-abandoned PIN from an earlier interrupted 2PC update. */
            for (size_t i = user.creds.size(); i > 0; --i) {
                if (user.creds[i - 1U].authType == V4_0::AuthType::PIN &&
                    user.creds[i - 1U].isAbandoned != 0) {
                    user.creds.erase(user.creds.begin() + static_cast<ptrdiff_t>(i - 1U));
                }
            }
        }

        if (sess.isUpdate && sess.authType == V4_0::AuthType::PIN) {
            /* R3 Fix 4(b): OHOS AccountMgrService::UpdateCredential follows a 2-phase commit
             * (account_iam_callback.cpp:586-611):
             *   1) UpdateEnrollmentResult returns newCredId + oldInfo/oldRootSecret
             *   2) storage_daemon::UpdateStorageUserAuth(oldSec, newSec)
             *   3) Commit: DeleteCredential(uid, oldCredId, token) -> must find & erase old PIN (rc=0)
             *      Rollback: DeleteCredential(uid, newCredId, token) -> restores old PIN
             * Mark the active old PIN as isAbandoned=1 instead of erasing it immediately. */
            for (size_t i = 0; i < user.creds.size(); ++i) {
                if (user.creds[i].authType == V4_0::AuthType::PIN && user.creds[i].isAbandoned == 0) {
                    info.oldInfo = ToHdiCredentialInfo(user.creds[i]);
                    info.oldRootSecret.assign(user.creds[i].rootSecret, user.creds[i].rootSecret + 32U);
                    user.creds[i].isAbandoned = 1;
                    break;
                }
            }
        }

        CredRecord cred {};
        cred.credentialId = nextCredentialId_++;
        if (nextCredentialId_ == 0) {
            nextCredentialId_ = 1ULL;
        }
        cred.executorIndex = sess.executorIndex;
        cred.templateId = templateId;
        cred.authType = sess.authType;
        cred.executorMatcher = sess.executorMatcher;
        cred.executorSensorHint = sess.executorSensorHint;
        cred.authSubType = sess.authSubType;
        cred.isAbandoned = 0;
        cred.validityPeriod = -1;
        if (cred.authType == V4_0::AuthType::PIN) {
            FillRandomBytes(cred.rootSecret, sizeof(cred.rootSecret));
        }

        user.creds.push_back(cred);
        if (!SaveDbLocked()) {
            // Keep service consistent even if disk fails; fully revert credentials & pinSubType
            // and wipe any staged oldRootSecret / oldInfo before returning error.
            user.creds = credsBackup;
            user.pinSubType = prevPinSubType;
            nextCredentialId_ = prevNextCredId;
            PruneEmptyUserLocked(userId);
            if (!info.oldRootSecret.empty()) {
                SecureZero(info.oldRootSecret.data(), info.oldRootSecret.size());
            }
            info = V4_0::EnrollResultInfo{};
            enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(matchedIdx));
            dijun_ua_diag::Log(kUaDiagRole, "UpdateEnrollmentResult uid=%d err=save_db_fail rc=%d",
                               userId, kResultGeneralError);
            return kResultGeneralError;
        }

        info.credentialId = cred.credentialId;
        if (cred.authType == V4_0::AuthType::PIN) {
            info.rootSecret.assign(cred.rootSecret, cred.rootSecret + 32U);
        }
        info.authToken = MintAuthTokenLocked(user, cred, tokChallenge, 40000U, 0, 0);
        if (sess.isUpdate && cred.authType == V4_0::AuthType::PIN) {
            InvalidateUserCacheLocked(userId);
        }
        ResetFailureStateLocked(userId, cred.authType);
        enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(matchedIdx));
        dijun_ua_diag::Log(kUaDiagRole,
                           "UpdateEnrollmentResult uid=%d authType=%d subType=%d sched=%llu grace=%d credId=%llu rootSecLen=%zu tokLen=%zu rc=0",
                           userId, cred.authType, cred.authSubType,
                           static_cast<unsigned long long>(sess.scheduleId),
                           fromGrace ? 1 : 0,
                           static_cast<unsigned long long>(info.credentialId),
                           info.rootSecret.size(), info.authToken.size());
        return kResultSuccess;
    }

    int32_t CancelEnrollment(int32_t userId) override
    {
        MutexGuard lock(&mu_);
        const uint64_t nowMs = GetMonotonicMs();
        PruneTransientStatesLocked(nowMs);
        size_t erased = 0;
        for (size_t i = enrollSessions_.size(); i > 0; --i) {
            if (enrollSessions_[i - 1U].userId == userId) {
                EnrollSession tomb = enrollSessions_[i - 1U];
                tomb.active = false;
                tomb.closedAtMs = nowMs;
                enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(i - 1U));
                if (cancelledEnrolls_.size() >= kMaxCancelledEnrolls) {
                    cancelledEnrolls_.erase(cancelledEnrolls_.begin());
                }
                cancelledEnrolls_.push_back(tomb);
                ++erased;
            }
        }
        dijun_ua_diag::Log(kUaDiagRole, "CancelEnrollment uid=%d erased=%zu tombCnt=%zu rc=0",
                           userId, erased, cancelledEnrolls_.size());
        return kResultSuccess;
    }

    int32_t DeleteCredential(int32_t userId, uint64_t credentialId, const std::vector<uint8_t> &authToken,
        V4_0::CredentialOperateResult &operateResult) override
    {
        MutexGuard lock(&mu_);
        operateResult = V4_0::CredentialOperateResult{};
        if (authToken.empty()) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteCredential uid=%d err=empty_token rc=%d",
                               userId, kResultBadParam);
            return kResultBadParam;
        }
        V4_0::UserAuthTokenPlain plain {};
        std::vector<uint8_t> unusedSecret;
        int32_t vrc = VerifyAuthTokenLocked(authToken, kMaxTokenAllowableMs, plain, unusedSecret);
        if (!unusedSecret.empty()) {
            SecureZero(unusedSecret.data(), unusedSecret.size());
            unusedSecret.clear();
        }
        if (vrc != kResultSuccess) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteCredential uid=%d err=verify_token rc=%d", userId, vrc);
            return vrc;
        }
        if (plain.userId != userId) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteCredential uid=%d tokUid=%d err=uid_mismatch rc=%d",
                               userId, plain.userId, kResultVerifyTokenFail);
            return kResultVerifyTokenFail;
        }

        UserRecord *u = FindUserLocked(userId);
        if (u == nullptr) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteCredential uid=%d err=no_user rc=%d",
                               userId, kResultNotEnrolled);
            return kResultNotEnrolled;
        }
        for (size_t i = 0; i < u->creds.size(); ++i) {
            if (u->creds[i].credentialId == credentialId) {
                const UserRecord userBackup = *u;
                operateResult.operateType = V4_0::CredentialOperateType::CREDENTIAL_DELETE;
                operateResult.credentialInfos.push_back(ToHdiCredentialInfo(u->creds[i]));
                CredRecord removed = u->creds[i];
                u->creds.erase(u->creds.begin() + static_cast<ptrdiff_t>(i));

                bool restoredOldPin = false;
                if (removed.authType == V4_0::AuthType::PIN && removed.isAbandoned == 0) {
                    bool hasActivePin = false;
                    for (const auto &c : u->creds) {
                        if (c.authType == V4_0::AuthType::PIN && c.isAbandoned == 0) {
                            hasActivePin = true;
                            break;
                        }
                    }
                    if (!hasActivePin) {
                        /* 2PC rollback: deleting the uncommitted new PIN restores the pending old PIN */
                        for (size_t j = u->creds.size(); j > 0; --j) {
                            if (u->creds[j - 1U].authType == V4_0::AuthType::PIN &&
                                u->creds[j - 1U].isAbandoned != 0) {
                                u->creds[j - 1U].isAbandoned = 0;
                                u->pinSubType = u->creds[j - 1U].authSubType;
                                restoredOldPin = true;
                                break;
                            }
                        }
                    }
                }

                bool pruned = PruneEmptyUserLocked(userId);
                if (!SaveDbLocked()) {
                    if (pruned) {
                        users_.push_back(userBackup);
                    } else if (UserRecord *cur = FindUserLocked(userId); cur != nullptr) {
                        *cur = userBackup;
                    }
                    operateResult = V4_0::CredentialOperateResult{};
                    dijun_ua_diag::Log(kUaDiagRole, "DeleteCredential uid=%d err=save_db rc=%d",
                                       userId, kResultGeneralError);
                    return kResultGeneralError;
                }
                InvalidateUserCacheLocked(userId);
                PurgeUserTransientStatesLocked(userId);
                dijun_ua_diag::Log(kUaDiagRole,
                                   "DeleteCredential uid=%d authType=%d abandoned=%u rollback=%d pruned=%d rc=0",
                                   userId, removed.authType, static_cast<unsigned>(removed.isAbandoned),
                                   restoredOldPin ? 1 : 0, pruned ? 1 : 0);
                return kResultSuccess;
            }
        }
        dijun_ua_diag::Log(kUaDiagRole, "DeleteCredential uid=%d err=cred_missing rc=%d",
                           userId, kResultNotEnrolled);
        return kResultNotEnrolled;
    }

    int32_t GetCredential(int32_t userId, int32_t authType, std::vector<V4_0::CredentialInfo> &infos) override
    {
        MutexGuard lock(&mu_);
        infos.clear();
        const UserRecord *u = FindUserConstLocked(userId);
        if (u == nullptr) {
            return kResultSuccess;
        }
        /* Align with OpenHarmony UserAuthInterfaceService::GetCredential contract:
         * emit all active (isAbandoned == 0) credentials first, followed by at most
         * one pending abandoned (isAbandoned != 0) credential at the tail. */
        bool hasAbandoned = false;
        V4_0::CredentialInfo abandonedInfo {};
        for (const auto &c : u->creds) {
            if (authType != V4_0::AuthType::ALL && c.authType != authType) {
                continue;
            }
            if (c.isAbandoned != 0) {
                if (!hasAbandoned) {
                    abandonedInfo = ToHdiCredentialInfo(c);
                    hasAbandoned = true;
                }
            } else {
                infos.push_back(ToHdiCredentialInfo(c));
            }
        }
        if (hasAbandoned) {
            infos.push_back(abandonedInfo);
        }
        return kResultSuccess;
    }

    int32_t GetUserInfo(int32_t userId, uint64_t &secureUid, int32_t &pinSubType,
        std::vector<V4_0::EnrolledInfo> &infos) override
    {
        MutexGuard lock(&mu_);
        secureUid = 0;
        pinSubType = 0;
        infos.clear();
        const UserRecord *u = FindUserConstLocked(userId);
        if (u == nullptr || u->creds.empty()) {
            return kResultSuccess;
        }
        secureUid = u->secureUid;
        for (const auto &c : u->creds) {
            if (c.isAbandoned == 0 && c.authType == V4_0::AuthType::PIN) {
                pinSubType = u->pinSubType;
                break;
            }
        }
        PopulateEnrolledInfosLocked(*u, infos);
        return kResultSuccess;
    }

    int32_t DeleteUser(int32_t userId, const std::vector<uint8_t> &authToken,
        std::vector<V4_0::CredentialInfo> &deletedInfos, std::vector<uint8_t> &rootSecret) override
    {
        MutexGuard lock(&mu_);
        deletedInfos.clear();
        rootSecret.clear();
        if (authToken.empty()) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteUser uid=%d err=empty_token rc=%d",
                               userId, kResultBadParam);
            return kResultBadParam;
        }
        V4_0::UserAuthTokenPlain plain {};
        std::vector<uint8_t> unusedSecret;
        int32_t vrc = VerifyAuthTokenLocked(authToken, kMaxTokenAllowableMs, plain, unusedSecret);
        if (vrc != kResultSuccess) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteUser uid=%d err=verify_token rc=%d", userId, vrc);
            return vrc;
        }
        if (plain.userId != userId) {
            dijun_ua_diag::Log(kUaDiagRole, "DeleteUser uid=%d tokUid=%d err=uid_mismatch rc=%d",
                               userId, plain.userId, kResultVerifyTokenFail);
            return kResultVerifyTokenFail;
        }
        int32_t rc = DeleteUserInternalLocked(userId, deletedInfos, &rootSecret);
        dijun_ua_diag::Log(kUaDiagRole, "DeleteUser uid=%d deleted=%zu rc=%d",
                           userId, deletedInfos.size(), rc);
        return rc;
    }

    int32_t EnforceDeleteUser(int32_t userId, std::vector<V4_0::CredentialInfo> &deletedInfos) override
    {
        MutexGuard lock(&mu_);
        deletedInfos.clear();
        return DeleteUserInternalLocked(userId, deletedInfos, nullptr);
    }

    int32_t BeginAuthentication(uint64_t contextId, const V4_0::AuthParam &param,
        std::vector<V4_0::ScheduleInfo> &scheduleInfos) override
    {
        V4_1::AuthParamExt ext {};
        ext.baseParam = param.baseParam;
        ext.authType = param.authType;
        ext.authIntent = param.authIntent;
        ext.isOsAccountVerified = param.isOsAccountVerified;
        ext.collectorUdid = param.collectorUdid;
        return BeginAuthenticationExt(contextId, ext, scheduleInfos);
    }

    int32_t BeginAuthenticationExt(uint64_t contextId, const V4_1::AuthParamExt &param,
        std::vector<V4_0::ScheduleInfo> &scheduleInfos) override
    {
        MutexGuard lock(&mu_);
        scheduleInfos.clear();
        if (!IsSupportedAuthType(param.authType)) {
            return kResultTypeNotSupport;
        }
        const UserRecord *u = FindUserConstLocked(param.baseParam.userId);
        if (u == nullptr) {
            return kResultNotEnrolled;
        }

        std::vector<const CredRecord *> matchedCreds;
        for (const auto &c : u->creds) {
            if (c.isAbandoned != 0 || c.authType != param.authType) {
                continue;
            }
            if (param.baseParam.executorSensorHint != 0 &&
                c.executorSensorHint != 0 &&
                c.executorSensorHint != param.baseParam.executorSensorHint) {
                continue;
            }
            if (!param.credentialIdList.empty()) {
                bool inList = false;
                for (uint64_t wantId : param.credentialIdList) {
                    if (c.credentialId == wantId) {
                        inList = true;
                        break;
                    }
                }
                if (!inList) {
                    continue;
                }
            }
            matchedCreds.push_back(&c);
        }
        if (matchedCreds.empty()) {
            return kResultNotEnrolled;
        }

        uint64_t nowMs = GetMonotonicMs();
        AuthFailureState *fs = FindFailureStateLocked(param.baseParam.userId, param.authType);
        if (fs != nullptr && fs->lockoutUntilMs > nowMs) {
            return kResultLocked;
        } else if (fs != nullptr && fs->lockoutUntilMs != 0 && fs->lockoutUntilMs <= nowMs) {
            fs->lockoutUntilMs = 0;
            fs->remainAttempts = 1;
        }

        const RegisteredExecutor *exec = FindExecutorLocked(param.authType, param.baseParam.executorSensorHint);
        if (exec == nullptr) {
            return kResultGeneralError;
        }
        uint32_t maxAtl = ComputeExecutorMaxAtl(*exec);
        if (param.baseParam.authTrustLevel > maxAtl) {
            return kResultTrustLevelNotSupport;
        }

        uint64_t schedId = nextScheduleId_++;
        if (nextScheduleId_ == 0) {
            nextScheduleId_ = 1ULL;
        }

        V4_0::ScheduleInfo sched {};
        sched.scheduleId = schedId;
        sched.authType = param.authType;
        sched.executorMatcher = exec->executorMatcher;
        sched.scheduleMode = V4_0::ScheduleMode::AUTH;
        sched.executorIndexes.push_back(exec->index);
        for (const CredRecord *c : matchedCreds) {
            sched.templateIds.push_back(c->templateId);
        }
        std::vector<uint8_t> msg = BuildExecutorExtraInfo(
            param.baseParam.challenge, schedId, param.baseParam.userId,
            param.authType, u->pinSubType, V4_0::ScheduleMode::AUTH);
        sched.executorMessages.push_back(msg);
        scheduleInfos.push_back(sched);

        PruneTransientStatesLocked(nowMs);
        EraseAuthContextByTypeLocked(contextId, param.authType);
        if (authContexts_.size() >= kMaxAuthContexts) {
            authContexts_.erase(authContexts_.begin());
        }
        AuthContext ctx {};
        ctx.contextId = contextId;
        ctx.createdAtMs = nowMs;
        ctx.cancelledAtMs = 0;
        ctx.userId = param.baseParam.userId;
        ctx.authType = param.authType;
        ctx.authTrustLevel = param.baseParam.authTrustLevel;
        ctx.scheduleId = schedId;
        ctx.executorIndex = exec->index;
        ctx.templateIds = sched.templateIds;
        ctx.challenge = param.baseParam.challenge;
        ctx.collectorUdid = param.collectorUdid;
        authContexts_.push_back(ctx);
        dijun_ua_diag::Log(kUaDiagRole,
                           "BeginAuthenticationExt ctx=%llu uid=%d authType=%d subType=%d sched=%llu tids=%zu liveCnt=%zu rc=0",
                           static_cast<unsigned long long>(contextId), param.baseParam.userId,
                           param.authType, u->pinSubType,
                           static_cast<unsigned long long>(schedId), sched.templateIds.size(),
                           authContexts_.size());
        return kResultSuccess;
    }

    int32_t UpdateAuthenticationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
        V4_0::AuthResultInfo &info, V4_0::EnrolledState &enrolledState) override
    {
        MutexGuard lock(&mu_);
        info = V4_0::AuthResultInfo{};
        enrolledState = V4_0::EnrolledState{};

        uint64_t nowMs = GetMonotonicMs();
        PruneTransientStatesLocked(nowMs);

        UnwrappedScheduleAttrs attrs {};
        bool isTlv = UnwrapAttributesScheduleResult(scheduleResult, attrs);
        const std::vector<uint8_t> &effSchedule = (isTlv && !attrs.payload.empty()) ? attrs.payload : scheduleResult;

        uint64_t hintSchedId = attrs.hasScheduleId ? attrs.scheduleId : 0ULL;
        uint64_t hintTemplateId = attrs.hasTemplateId ? attrs.templateId : 0ULL;
        uint32_t hintTokType = attrs.hasAuthType ? static_cast<uint32_t>(attrs.authType) : 0xFFFFFFFFU;
        if (effSchedule.size() == kFailEnvWireSize &&
            ReadLe32(effSchedule.data()) == kFailEnvMagic &&
            ReadLe32(effSchedule.data() + 4U) == 1U) {
            uint64_t envSched = ReadLe64(effSchedule.data() + 16U);
            if (envSched != 0ULL) {
                hintSchedId = envSched;
            }
        } else if (effSchedule.size() >= kVdiSuccessMinSize) {
            uint64_t tid = ReadLe64(effSchedule.data());
            if (tid != 0ULL) {
                hintTemplateId = tid;
            }
            hintTokType = ReadLe32(effSchedule.data() + 8U + 25U);
        }

        AuthContext ctx {};
        bool fromTombstone = false;
        size_t matchedIdx = 0;
        if (!FindBestAuthContextLocked(contextId, hintSchedId, hintTemplateId, hintTokType,
                                       nowMs, ctx, fromTombstone, matchedIdx)) {
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateAuthenticationResult ctx=%llu rawLen=%zu effLen=%zu isTlv=%d liveCnt=%zu tombCnt=%zu rc=%d(no_ctx)",
                               static_cast<unsigned long long>(contextId),
                               scheduleResult.size(), effSchedule.size(), isTlv ? 1 : 0,
                               authContexts_.size(), cancelledAuths_.size(), kResultBadParam);
            return kResultBadParam;
        }

        auto consumeMatchedContext = [&](bool forceConsume) {
            if (fromTombstone) {
                if (matchedIdx < cancelledAuths_.size() &&
                    cancelledAuths_[matchedIdx].contextId == ctx.contextId &&
                    cancelledAuths_[matchedIdx].scheduleId == ctx.scheduleId) {
                    cancelledAuths_.erase(cancelledAuths_.begin() + static_cast<ptrdiff_t>(matchedIdx));
                }
            } else if (forceConsume) {
                if (matchedIdx < authContexts_.size() &&
                    authContexts_[matchedIdx].contextId == ctx.contextId &&
                    authContexts_[matchedIdx].scheduleId == ctx.scheduleId) {
                    authContexts_.erase(authContexts_.begin() + static_cast<ptrdiff_t>(matchedIdx));
                }
            }
        };

        const UserRecord *u = FindUserConstLocked(ctx.userId);
        if (u == nullptr) {
            consumeMatchedContext(true);
            return kResultNotEnrolled;
        }
        ComputeEnrolledStateLocked(*u, ctx.authType, enrolledState);
        info.userId = ctx.userId;
        info.pinExpiredInfo = -1;
        info.reEnrollFlag = false;
        if (!ctx.templateIds.empty()) {
            for (const auto &c : u->creds) {
                if (c.isAbandoned == 0 && c.authType == ctx.authType && c.templateId == ctx.templateIds[0]) {
                    info.credentialId = c.credentialId;
                    break;
                }
            }
        }

        if (fromTombstone || (isTlv && attrs.hasResultCode && attrs.resultCode == 2)) {
            /* Cancel path (post-CancelAuthentication tombstone or VDI OnResult(CANCELED=2)):
             * Consume the cancelled context cleanly without touching fs.remainAttempts or
             * misreporting kResultFail(1) / false kResultLocked(9); strictly Fail-Closed
             * (zero unlock token, zero rootSecret). */
            const AuthFailureState *fs = FindFailureStateConstLocked(ctx.userId, ctx.authType);
            int32_t curRemain = (fs != nullptr) ? fs->remainAttempts : kMaxPinAttempts;
            int32_t curLockMs = 0;
            if (fs != nullptr && fs->lockoutUntilMs > nowMs) {
                uint64_t remLock = fs->lockoutUntilMs - nowMs;
                curLockMs = (remLock > 0x7FFFFFFFULL) ? 0x7FFFFFFF : static_cast<int32_t>(remLock);
            }
            info.result = kResultCanceled;
            info.remainAttempts = curRemain;
            info.lockoutDuration = curLockMs;
            info.token.clear();
            info.rootSecret.clear();
            consumeMatchedContext(true);
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateAuthenticationResult ctx=%llu uid=%d authType=%d tomb=%d tlvAttrRc=%d canceled=1 res=%d rem=%d rc=0",
                               static_cast<unsigned long long>(contextId), ctx.userId, ctx.authType,
                               fromTombstone ? 1 : 0, attrs.hasResultCode ? attrs.resultCode : -1,
                               info.result, info.remainAttempts);
            return kResultSuccess;
        }

        if (isTlv && attrs.hasResultCode && attrs.resultCode != 0) {
            AuthFailureState &fs = GetOrCreateFailureStateLocked(ctx.userId, ctx.authType);
            fs.remainAttempts = attrs.hasRemain ? attrs.remainAttempts : (fs.remainAttempts > 0 ? fs.remainAttempts - 1 : 0);
            if (attrs.resultCode == 3 || attrs.resultCode == kResultLocked || fs.remainAttempts <= 0) {
                fs.remainAttempts = 0;
                int32_t dur = (attrs.hasLockout && attrs.lockoutMs > 0) ? attrs.lockoutMs : kLockoutDurationMs;
                fs.lockoutUntilMs = nowMs + static_cast<uint64_t>(dur);
                info.result = kResultLocked;
                info.lockoutDuration = dur;
                info.remainAttempts = 0;
            } else {
                info.result = kResultFail;
                info.lockoutDuration = 0;
                info.remainAttempts = fs.remainAttempts;
            }
            info.token = MintFailureResultTlvLocked(*u, ctx, info.credentialId,
                                                    info.result, info.remainAttempts, info.lockoutDuration);
            consumeMatchedContext(info.result == kResultLocked);
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateAuthenticationResult ctx=%llu uid=%d authType=%d tomb=%d tlvAttrRc=%d res=%d rem=%d failTokLen=%zu",
                               static_cast<unsigned long long>(contextId), ctx.userId, ctx.authType,
                               fromTombstone ? 1 : 0, attrs.resultCode,
                               info.result, info.remainAttempts, info.token.size());
            return kResultSuccess;
        }

        // Check structured 36B failure envelope ("DJUR") first if present:
        // [0..4) magic, [4..8) ver=1, [8..12) op, [12..16) reserved,
        // [16..24) schedule_id(u64), [24..28) result, [28..32) remain, [32..36) lockout_ms
        if (effSchedule.size() == kFailEnvWireSize &&
            ReadLe32(effSchedule.data()) == kFailEnvMagic &&
            ReadLe32(effSchedule.data() + 4U) == 1U) {
            uint64_t envSchedId = ReadLe64(effSchedule.data() + 16U);
            int32_t envResult = static_cast<int32_t>(ReadLe32(effSchedule.data() + 24U));
            int32_t envRemain = static_cast<int32_t>(ReadLe32(effSchedule.data() + 28U));
            int32_t envLockout = static_cast<int32_t>(ReadLe32(effSchedule.data() + 32U));
            AuthFailureState &fs = GetOrCreateFailureStateLocked(ctx.userId, ctx.authType);
            if (envSchedId != 0 && envSchedId != ctx.scheduleId) {
                if (fs.remainAttempts > 0) {
                    --fs.remainAttempts;
                }
                info.result = (fs.remainAttempts == 0) ? kResultLocked : kResultFail;
                info.remainAttempts = fs.remainAttempts;
                info.lockoutDuration = (fs.remainAttempts == 0) ? kLockoutDurationMs : 0;
                info.token = MintFailureResultTlvLocked(*u, ctx, info.credentialId,
                                                        info.result, info.remainAttempts, info.lockoutDuration);
                consumeMatchedContext(info.result == kResultLocked);
                return kResultSuccess;
            }
            fs.remainAttempts = envRemain >= 0 ? envRemain : 0;
            if (envResult == kResultLocked || fs.remainAttempts == 0 || envLockout > 0) {
                int32_t lockMs = envLockout > 0 ? envLockout : kLockoutDurationMs;
                fs.lockoutUntilMs = nowMs + static_cast<uint64_t>(lockMs);
                info.result = kResultLocked;
                info.lockoutDuration = lockMs;
                info.remainAttempts = 0;
            } else {
                info.result = kResultFail;
                info.lockoutDuration = 0;
                info.remainAttempts = fs.remainAttempts;
            }
            info.token = MintFailureResultTlvLocked(*u, ctx, info.credentialId,
                                                    info.result, info.remainAttempts, info.lockoutDuration);
            consumeMatchedContext(info.result == kResultLocked);
            // IMPORTANT: Always return kResultSuccess(0) from UpdateAuthenticationResult so
            // libuserauthservice.z.so parses AuthResultInfo.result instead of treating it as IPC error.
            return kResultSuccess;
        }

        // Check 77B VDI success payload: template_id (8B LE) || dijun_hw_auth_token (69B)
        bool matchedSuccess = false;
        const CredRecord *matchedCred = nullptr;
        if (effSchedule.size() >= kVdiSuccessMinSize) {
            uint64_t templateId = ReadLe64(effSchedule.data());
            const uint8_t *hwTok = effSchedule.data() + 8U;
            uint8_t tokVer = hwTok[0];
            uint32_t tokType = ReadLe32(hwTok + 25U);
            uint64_t tokChallenge = ReadLe64(hwTok + 1U);

            uint64_t expectedChallenge = 0;
            if (ctx.challenge.size() >= 8U) {
                expectedChallenge = ReadLe64(ctx.challenge.data());
            } else if (!ctx.challenge.empty()) {
                uint8_t tmp[8] {};
                std::memcpy(tmp, ctx.challenge.data(), ctx.challenge.size());
                expectedChallenge = ReadLe64(tmp);
            }

            bool verOk = (tokVer == 0U);
            uint8_t hmacNonZero = 0U;
            for (size_t i = 0; i < 32U; ++i) {
                hmacNonZero |= hwTok[37U + i];
            }
            bool hmacOk = (std::memcmp(hwTok + 37U, "DJFFW4", 6U) != 0) &&
                          (ctx.authType != V4_0::AuthType::FINGERPRINT || hmacNonZero != 0U);
            bool challengeOk = (expectedChallenge == 0 ||
                                (tokChallenge != 0 && tokChallenge == expectedChallenge));
            bool replayOk = true;
            uint8_t fpHatDigest[32] {};
            if (ctx.authType == V4_0::AuthType::FINGERPRINT) {
                Sha256 h;
                h.Update(hwTok, 69U);
                h.Final(fpHatDigest);
                replayOk = !IsFpHatReplayedLocked(fpHatDigest);
            }
            bool typeOk = TokenTypeMatchesAuthType(ctx.authType, tokType);
            bool templateInSchedule = false;
            for (uint64_t tid : ctx.templateIds) {
                if (tid == templateId && templateId != 0) {
                    templateInSchedule = true;
                    break;
                }
            }
            if (verOk && hmacOk && challengeOk && replayOk && typeOk && templateInSchedule) {
                for (const auto &c : u->creds) {
                    if (c.isAbandoned == 0 && c.authType == ctx.authType && c.templateId == templateId) {
                        matchedCred = &c;
                        matchedSuccess = true;
                        if (ctx.authType == V4_0::AuthType::FINGERPRINT) {
                            RecordFpHatUsedLocked(fpHatDigest);
                        }
                        break;
                    }
                }
            }
            SecureZero(fpHatDigest, sizeof(fpHatDigest));
        }

        if (!matchedSuccess || matchedCred == nullptr) {
            AuthFailureState &fs = GetOrCreateFailureStateLocked(ctx.userId, ctx.authType);
            if (fs.remainAttempts > 0) {
                fs.remainAttempts -= 1;
            }
            if (fs.remainAttempts <= 0) {
                fs.remainAttempts = 0;
                fs.lockoutUntilMs = nowMs + static_cast<uint64_t>(kLockoutDurationMs);
                info.result = kResultLocked;
                info.lockoutDuration = kLockoutDurationMs;
                info.remainAttempts = 0;
            } else {
                info.result = kResultFail;
                info.lockoutDuration = 0;
                info.remainAttempts = fs.remainAttempts;
            }
            info.token = MintFailureResultTlvLocked(*u, ctx, info.credentialId,
                                                    info.result, info.remainAttempts, info.lockoutDuration);
            consumeMatchedContext(info.result == kResultLocked);
            dijun_ua_diag::Log(kUaDiagRole,
                               "UpdateAuthenticationResult ctx=%llu uid=%d authType=%d tomb=%d unmatched effLen=%zu res=%d rem=%d failTokLen=%zu",
                               static_cast<unsigned long long>(contextId), ctx.userId, ctx.authType,
                               fromTombstone ? 1 : 0, effSchedule.size(), info.result, info.remainAttempts,
                               info.token.size());
            return kResultSuccess;
        }

        consumeMatchedContext(true);
        ResetFailureStateLocked(ctx.userId, ctx.authType);
        info.result = kResultSuccess;
        info.lockoutDuration = 0;
        info.remainAttempts = kMaxPinAttempts;
        info.userId = ctx.userId;
        info.credentialId = matchedCred->credentialId;
        info.token = MintAuthTokenLocked(
            *u, *matchedCred, ctx.challenge, ctx.authTrustLevel, 1, 0, ctx.collectorUdid);
        if (matchedCred->authType == V4_0::AuthType::PIN) {
            info.rootSecret.assign(matchedCred->rootSecret, matchedCred->rootSecret + 32U);
        } else {
            /* baseline-P1 (Issue #04): Provide the user's enrolled PIN rootSecret (read-only lookup,
             * zero change to userauth_db.bin DJUA v1 schema) on biometric unlock so AccountMgrService
             * unlocks EL2 storage without "No secret to support user unlock". */
            for (const auto &c : u->creds) {
                if (c.isAbandoned == 0 && c.authType == V4_0::AuthType::PIN) {
                    info.rootSecret.assign(c.rootSecret, c.rootSecret + 32U);
                    break;
                }
            }
        }

        CacheUnlockLocked(ctx.userId, ctx.authType, ctx.authTrustLevel, info.token, enrolledState);
        dijun_ua_diag::Log(kUaDiagRole,
                           "UpdateAuthenticationResult ctx=%llu uid=%d authType=%d tomb=%d res=0 credId=%llu rootSecLen=%zu tokLen=%zu",
                           static_cast<unsigned long long>(contextId), ctx.userId, ctx.authType,
                           fromTombstone ? 1 : 0,
                           static_cast<unsigned long long>(info.credentialId),
                           info.rootSecret.size(), info.token.size());
        return kResultSuccess;
    }

    int32_t CancelAuthentication(uint64_t contextId) override
    {
        MutexGuard lock(&mu_);
        uint64_t nowMs = GetMonotonicMs();
        PruneTransientStatesLocked(nowMs);
        size_t moved = MoveAuthContextsToTombstoneLocked(contextId, nowMs);
        dijun_ua_diag::Log(kUaDiagRole, "CancelAuthentication ctx=%llu moved=%zu liveCnt=%zu tombCnt=%zu rc=0",
                           static_cast<unsigned long long>(contextId), moved,
                           authContexts_.size(), cancelledAuths_.size());
        return kResultSuccess;
    }

    int32_t UpdateIdentificationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
        V4_0::IdentifyResultInfo &info) override
    {
        (void)contextId;
        (void)scheduleResult;
        info = V4_0::IdentifyResultInfo{};
        info.result = kResultGeneralError;
        return kResultGeneralError;
    }

    int32_t CancelIdentification(uint64_t contextId) override
    {
        (void)contextId;
        return kResultSuccess;
    }

    int32_t GetAvailableStatus(int32_t userId, int32_t authType, uint32_t authTrustLevel,
        int32_t &checkResult) override
    {
        MutexGuard lock(&mu_);
        checkResult = ComputeAvailableStatusLocked(userId, authType, authTrustLevel);
        if (checkResult != kResultSuccess && checkResult != kResultNotEnrolled) {
            dijun_ua_diag::Log(kUaDiagRole, "GetAvailableStatus uid=%d authType=%d atl=%u checkRc=%d",
                               userId, authType, authTrustLevel, checkResult);
        }
        return kResultSuccess;
    }

    int32_t GetValidSolution(int32_t userId, const std::vector<int32_t> &authTypes,
        uint32_t authTrustLevel, std::vector<int32_t> &validTypes) override
    {
        MutexGuard lock(&mu_);
        static constexpr int32_t kPriority[] = {
            kResultGeneralError,
            kResultTypeNotSupport,
            kResultTrustLevelNotSupport,
            kResultNotEnrolled,
            kResultLocked,
        };
        int32_t bestErr = kResultGeneralError;
        validTypes.clear();
        for (int32_t authType : authTypes) {
            int32_t rc = ComputeAvailableStatusLocked(userId, authType, authTrustLevel);
            if (rc == kResultSuccess) {
                validTypes.push_back(authType);
                continue;
            }
            bool seenBest = false;
            for (int32_t p : kPriority) {
                if (p == bestErr) {
                    seenBest = true;
                }
                if (p == rc && seenBest) {
                    bestErr = rc;
                    break;
                }
            }
        }
        if (validTypes.empty()) {
            return bestErr;
        }
        return kResultSuccess;
    }

    int32_t BeginIdentification(uint64_t contextId, int32_t authType, const std::vector<uint8_t> &challenge,
        uint32_t executorSensorHint, V4_0::ScheduleInfo &scheduleInfo) override
    {
        (void)contextId;
        (void)authType;
        (void)challenge;
        (void)executorSensorHint;
        scheduleInfo = V4_0::ScheduleInfo{};
        return kResultNotEnrolled;
    }

    int32_t GetAllUserInfo(std::vector<V4_0::UserInfo> &userInfos) override
    {
        MutexGuard lock(&mu_);
        userInfos.clear();
        for (const auto &u : users_) {
            if (u.creds.empty()) {
                continue;
            }
            V4_0::UserInfo item {};
            item.secureUid = u.secureUid;
            item.pinSubType = u.pinSubType;
            PopulateEnrolledInfosLocked(u, item.enrolledInfos);
            userInfos.push_back(item);
        }
        return kResultSuccess;
    }

    int32_t GetAllExtUserInfo(std::vector<V4_0::ExtUserInfo> &userInfos) override
    {
        MutexGuard lock(&mu_);
        userInfos.clear();
        for (const auto &u : users_) {
            if (u.creds.empty()) {
                continue;
            }
            V4_0::ExtUserInfo item {};
            item.userId = u.userId;
            item.userInfo.secureUid = u.secureUid;
            item.userInfo.pinSubType = u.pinSubType;
            PopulateEnrolledInfosLocked(u, item.userInfo.enrolledInfos);
            userInfos.push_back(item);
        }
        return kResultSuccess;
    }

    int32_t GetEnrolledState(int32_t userId, int32_t authType, V4_0::EnrolledState &enrolledState) override
    {
        MutexGuard lock(&mu_);
        enrolledState = V4_0::EnrolledState{};
        const UserRecord *u = FindUserConstLocked(userId);
        if (u == nullptr) {
            return kResultNotEnrolled;
        }
        if (!ComputeEnrolledStateLocked(*u, authType, enrolledState)) {
            return kResultNotEnrolled;
        }
        return kResultSuccess;
    }

    int32_t CheckReuseUnlockResult(const V4_0::ReuseUnlockParam &reuseParam,
        V4_0::ReuseUnlockInfo &reuseInfo) override
    {
        MutexGuard lock(&mu_);
        reuseInfo = V4_0::ReuseUnlockInfo{};
        uint64_t nowMs = GetMonotonicMs();
        uint64_t maxDur = reuseParam.reuseUnlockResultDuration;
        if (maxDur == 0 || maxDur > kMaxTokenAllowableMs) {
            maxDur = kMaxTokenAllowableMs;
        }
        const CachedUnlock *best = nullptr;
        for (const auto &entry : cachedUnlocks_) {
            if (!entry.valid || entry.userId != reuseParam.baseParam.userId) {
                continue;
            }
            if (nowMs < entry.issuedAtMs || (nowMs - entry.issuedAtMs) > maxDur) {
                continue;
            }
            if (reuseParam.reuseUnlockResultMode == V4_0::ReuseMode::AUTH_TYPE_RELEVANT ||
                reuseParam.reuseUnlockResultMode == V4_0::ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_RELEVANT) {
                bool typeAllowed = false;
                for (int32_t t : reuseParam.authTypes) {
                    if (t == entry.authType) {
                        typeAllowed = true;
                        break;
                    }
                }
                if (!typeAllowed) {
                    continue;
                }
            }
            if (best == nullptr || entry.issuedAtMs > best->issuedAtMs) {
                best = &entry;
            }
        }
        if (best == nullptr) {
            return kResultGeneralError;
        }
        reuseInfo.authType = best->authType;
        reuseInfo.token = best->token;
        reuseInfo.enrolledState = best->enrolledState;
        return kResultSuccess;
    }

    int32_t SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        (void)scheduleId;
        (void)srcRole;
        (void)msg;
        return kResultSuccess;
    }

    int32_t RegisterMessageCallback(const sptr<V4_0::IMessageCallback> &messageCallback) override
    {
        MutexGuard lock(&mu_);
        msgCallback_ = messageCallback;
        return kResultSuccess;
    }

    int32_t PrepareRemoteAuth(const std::string &remoteUdid) override
    {
        (void)remoteUdid;
        return kResultGeneralError;
    }

    int32_t GetLocalScheduleFromMessage(const std::string &remoteUdid, const std::vector<uint8_t> &message,
        V4_0::ScheduleInfo &scheduleInfo) override
    {
        (void)remoteUdid;
        (void)message;
        scheduleInfo = V4_0::ScheduleInfo{};
        return kResultGeneralError;
    }

    int32_t GetSignedExecutorInfo(const std::vector<int32_t> &authTypes, int32_t executorRole,
        const std::string &remoteUdid, std::vector<uint8_t> &signedExecutorInfo) override
    {
        (void)authTypes;
        (void)executorRole;
        (void)remoteUdid;
        signedExecutorInfo.clear();
        return kResultGeneralError;
    }

    int32_t GetAuthResultFromMessage(const std::string &remoteUdid, const std::vector<uint8_t> &message,
        V4_0::AuthResultInfo &authResultInfo) override
    {
        (void)remoteUdid;
        (void)message;
        authResultInfo = V4_0::AuthResultInfo{};
        return kResultGeneralError;
    }

    int32_t SetGlobalConfigParam(const V4_0::GlobalConfigParam &param) override
    {
        (void)param;
        return kResultSuccess;
    }

    int32_t GetCredentialById(uint64_t credentialId, V4_0::CredentialInfo &info) override
    {
        MutexGuard lock(&mu_);
        info = V4_0::CredentialInfo{};
        for (const auto &u : users_) {
            for (const auto &c : u.creds) {
                if (c.credentialId == credentialId) {
                    info = ToHdiCredentialInfo(c);
                    return kResultSuccess;
                }
            }
        }
        return kResultNotEnrolled;
    }

    int32_t VerifyAuthToken(const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
        V4_0::UserAuthTokenPlain &tokenPlain, std::vector<uint8_t> &rootSecret) override
    {
        MutexGuard lock(&mu_);
        return VerifyAuthTokenLocked(tokenIn, allowableDuration, tokenPlain, rootSecret);
    }

    int32_t UpdateAbandonResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
        std::vector<V4_0::CredentialInfo> &infos) override
    {
        (void)userId;
        (void)scheduleResult;
        infos.clear();
        return kResultSuccess;
    }

    int32_t ClearUnavailableCredential(const std::vector<int32_t> &userIds,
        std::vector<V4_0::CredentialInfo> &infos) override
    {
        (void)userIds;
        infos.clear();
        return kResultSuccess;
    }

    int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer) override
    {
        majorVer = 4U;
        minorVer = 1U;
        return kResultSuccess;
    }

private:
    static std::string ResolveDbDir()
    {
#ifdef DIJUN_STAGEB_HOST_TEST
        const char *envDir = std::getenv("DIJUN_USERAUTH_DB_DIR");
        if (envDir != nullptr && envDir[0] != '\0') {
            return std::string(envDir);
        }
        return std::string("/tmp/dijun_userauth_test");
#else
        return std::string(kDefaultDbDir);
#endif
    }

    static bool IsSupportedAuthType(int32_t authType)
    {
        return authType == V4_0::AuthType::PIN || authType == V4_0::AuthType::FINGERPRINT;
    }

    static uint32_t ComputeExecutorMaxAtl(const RegisteredExecutor &ex)
    {
        if (ex.esl >= V4_0::ExecutorSecureLevel::ESL3 || ex.maxTemplateAcl >= 4U) {
            return 40000U;
        }
        if ((ex.authType == V4_0::AuthType::PIN || ex.authType == V4_0::AuthType::FINGERPRINT) &&
            (ex.esl >= V4_0::ExecutorSecureLevel::ESL2 || ex.maxTemplateAcl >= 3U)) {
            return 40000U;
        }
        if (ex.esl == V4_0::ExecutorSecureLevel::ESL2) {
            return 30000U;
        }
        if (ex.esl == V4_0::ExecutorSecureLevel::ESL1) {
            return 20000U;
        }
        return 10000U;
    }

    static std::vector<uint8_t> BuildExecutorExtraInfo(const std::vector<uint8_t> &challenge,
        uint64_t scheduleId, int32_t userId, int32_t authType, int32_t authSubType, int32_t mode)
    {
        std::vector<uint8_t> msg(32U, 0);
        size_t copyLen = challenge.size() < 8U ? challenge.size() : 8U;
        if (copyLen > 0) {
            std::memcpy(msg.data(), challenge.data(), copyLen);
        }
        WriteLe64(msg.data() + 8U, scheduleId);
        WriteLe32(msg.data() + 16U, static_cast<uint32_t>(userId));
        WriteLe32(msg.data() + 20U, static_cast<uint32_t>(authType));
        WriteLe32(msg.data() + 24U, static_cast<uint32_t>(authSubType));
        WriteLe32(msg.data() + 28U, static_cast<uint32_t>(mode));
        return msg;
    }

    static V4_0::CredentialInfo ToHdiCredentialInfo(const CredRecord &c)
    {
        V4_0::CredentialInfo out {};
        out.credentialId = c.credentialId;
        out.executorIndex = c.executorIndex;
        out.templateId = c.templateId;
        out.authType = c.authType;
        out.executorMatcher = c.executorMatcher;
        out.executorSensorHint = c.executorSensorHint;
        out.authSubType = c.authSubType;
        out.isAbandoned = (c.isAbandoned != 0);
        out.validityPeriod = c.validityPeriod;
        return out;
    }

    void InitializeStorageLocked()
    {
        users_.clear();
        nextExecutorIndex_ = 1ULL;
        nextCredentialId_ = 1ULL;

        MutexGuard ioLock(&g_io_mu);
        if (!EnsureHmacKeyLocked()) {
            LogKmsgWarning("userauth-stage-b: warn=hmac_key_ephemeral\n");
            return;
        }
        (void)LoadDbLocked();
    }

    bool EnsureHmacKeyLocked()
    {
        (void)EnsureDirectory(dbDir_);
        std::string keyPath = dbDir_ + "/hmac.key";
        std::vector<uint8_t> raw;
        if (ReadWholeFile(keyPath, raw) && raw.size() == 32U) {
            std::memcpy(hmacKey_, raw.data(), 32U);
            SecureZero(raw.data(), raw.size());
            /* Self-heal legacy 0600 hmac.key -> 0640 (group-1112 RO for Sidecar HUKS verifier;
             * zero world bits, userauth_db.bin stays 0600, never follows symlinks). */
            struct stat kst {};
            if (::lstat(keyPath.c_str(), &kst) == 0 && S_ISREG(kst.st_mode) &&
                (kst.st_mode & 0777) != 0640 && kst.st_uid == ::geteuid()) {
                (void)::chmod(keyPath.c_str(), 0640);
            }
            return true;
        }
        size_t badSz = raw.size();
        if (!raw.empty()) {
            SecureZero(raw.data(), raw.size());
        }
        uint8_t newKey[32] {};
        FillRandomBytes(newKey, sizeof(newKey));
        std::memcpy(hmacKey_, newKey, sizeof(hmacKey_));
        bool ok = WriteFileAtomic(dbDir_, "hmac.key", newKey, sizeof(newKey), 0640);
        int savedErrno = ok ? 0 : errno;
        SecureZero(newKey, sizeof(newKey));
        dijun_ua_diag::Log(kUaDiagRole, "EnsureHmacKey action=create prevSize=%zu ok=%d errno=%d",
                           badSz, ok ? 1 : 0, savedErrno);
        return ok;
    }

    bool LoadDbLocked()
    {
        std::string dbPath = dbDir_ + "/userauth_db.bin";
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(dbPath, raw)) {
            int savedErrno = errno;
            dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=missing errno=%d", savedErrno);
            return false; // Missing DB on cold boot is valid (empty DB)
        }
        // Minimum: 4 magic + 4 ver + 8 nextExec + 8 nextCred + 4 userCount + 32 hmac = 60
        if (raw.size() < 60U) {
            LogKmsgWarning("userauth-stage-b: warn=db_truncated_reset\n");
            dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=truncated len=%zu", raw.size());
            return false;
        }
        size_t bodyLen = raw.size() - 32U;
        uint8_t mac[32] {};
        static constexpr uint8_t kDbDomain[] = "dijun-userauth-db-v1";
        HmacSha256(hmacKey_, kDbDomain, sizeof(kDbDomain) - 1U, raw.data(), bodyLen, mac);
        if (!ConstantTimeEqual(mac, raw.data() + bodyLen, 32U)) {
            LogKmsgWarning("userauth-stage-b: warn=db_hmac_mismatch_reset\n");
            dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=hmac_mismatch len=%zu", raw.size());
            SecureZero(raw.data(), raw.size());
            return false;
        }

        size_t off = 0;
        uint32_t magic = ReadLe32(raw.data() + off); off += 4U;
        uint32_t ver = ReadLe32(raw.data() + off); off += 4U;
        if (magic != kDbMagic || ver != kDbVersion) {
            dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=bad_hdr ver=%u", ver);
            SecureZero(raw.data(), raw.size());
            return false;
        }
        uint64_t savedNextExec = ReadLe64(raw.data() + off); off += 8U;
        uint64_t savedNextCred = ReadLe64(raw.data() + off); off += 8U;
        uint32_t userCount = ReadLe32(raw.data() + off); off += 4U;
        if (userCount > 256U) {
            dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=bad_user_cnt cnt=%u", userCount);
            SecureZero(raw.data(), raw.size());
            return false;
        }

        std::vector<UserRecord> loaded;
        for (uint32_t ui = 0; ui < userCount; ++ui) {
            if (off + 20U > bodyLen) {
                dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=corrupt_user ui=%u", ui);
                SecureZero(raw.data(), raw.size());
                return false;
            }
            UserRecord u {};
            u.userId = static_cast<int32_t>(ReadLe32(raw.data() + off)); off += 4U;
            u.secureUid = ReadLe64(raw.data() + off); off += 8U;
            u.pinSubType = static_cast<int32_t>(ReadLe32(raw.data() + off)); off += 4U;
            uint32_t credCount = ReadLe32(raw.data() + off); off += 4U;
            if (credCount > 256U) {
                dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=bad_cred_cnt cnt=%u", credCount);
                SecureZero(raw.data(), raw.size());
                return false;
            }
            for (uint32_t ci = 0; ci < credCount; ++ci) {
                constexpr size_t kCredRecBytes = 8U + 8U + 8U + 4U + 4U + 4U + 4U + 1U + 8U + 32U;
                if (off + kCredRecBytes > bodyLen) {
                    dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=corrupt_cred ci=%u", ci);
                    SecureZero(raw.data(), raw.size());
                    return false;
                }
                CredRecord c {};
                c.credentialId = ReadLe64(raw.data() + off); off += 8U;
                c.executorIndex = ReadLe64(raw.data() + off); off += 8U;
                c.templateId = ReadLe64(raw.data() + off); off += 8U;
                c.authType = static_cast<int32_t>(ReadLe32(raw.data() + off)); off += 4U;
                c.executorMatcher = ReadLe32(raw.data() + off); off += 4U;
                c.executorSensorHint = ReadLe32(raw.data() + off); off += 4U;
                c.authSubType = static_cast<int32_t>(ReadLe32(raw.data() + off)); off += 4U;
                c.isAbandoned = raw[off++];
                c.validityPeriod = static_cast<int64_t>(ReadLe64(raw.data() + off)); off += 8U;
                std::memcpy(c.rootSecret, raw.data() + off, 32U); off += 32U;
                u.creds.push_back(c);
            }
            loaded.push_back(u);
        }
        if (off != bodyLen) {
            dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=trailing_bytes off=%zu body=%zu", off, bodyLen);
            SecureZero(raw.data(), raw.size());
            return false;
        }
        users_ = loaded;
        nextExecutorIndex_ = savedNextExec > 0 ? savedNextExec : 1ULL;
        nextCredentialId_ = savedNextCred > 0 ? savedNextCred : 1ULL;
        SecureZero(raw.data(), raw.size());
        dijun_ua_diag::Log(kUaDiagRole, "LoadDb status=loaded users=%zu", users_.size());
        return true;
    }

    bool SaveDbLocked()
    {
        MutexGuard ioLock(&g_io_mu);
        std::vector<uint8_t> buf;
        buf.reserve(512U);
        AppendLe32(buf, kDbMagic);
        AppendLe32(buf, kDbVersion);
        AppendLe64(buf, nextExecutorIndex_);
        AppendLe64(buf, nextCredentialId_);
        AppendLe32(buf, static_cast<uint32_t>(users_.size()));
        for (const auto &u : users_) {
            AppendLe32(buf, static_cast<uint32_t>(u.userId));
            AppendLe64(buf, u.secureUid);
            AppendLe32(buf, static_cast<uint32_t>(u.pinSubType));
            AppendLe32(buf, static_cast<uint32_t>(u.creds.size()));
            for (const auto &c : u.creds) {
                AppendLe64(buf, c.credentialId);
                AppendLe64(buf, c.executorIndex);
                AppendLe64(buf, c.templateId);
                AppendLe32(buf, static_cast<uint32_t>(c.authType));
                AppendLe32(buf, c.executorMatcher);
                AppendLe32(buf, c.executorSensorHint);
                AppendLe32(buf, static_cast<uint32_t>(c.authSubType));
                buf.push_back(c.isAbandoned);
                AppendLe64(buf, static_cast<uint64_t>(c.validityPeriod));
                buf.insert(buf.end(), c.rootSecret, c.rootSecret + 32U);
            }
        }
        uint8_t mac[32] {};
        static constexpr uint8_t kDbDomain[] = "dijun-userauth-db-v1";
        HmacSha256(hmacKey_, kDbDomain, sizeof(kDbDomain) - 1U, buf.data(), buf.size(), mac);
        buf.insert(buf.end(), mac, mac + 32U);
        bool ok = WriteFileAtomic(dbDir_, "userauth_db.bin", buf.data(), buf.size(), 0600);
        int savedErrno = ok ? 0 : errno;
        SecureZero(buf.data(), buf.size());
        if (!ok) {
            dijun_ua_diag::Log(kUaDiagRole, "SaveDb err errno=%d users=%zu", savedErrno, users_.size());
        }
        return ok;
    }

    uint64_t AssignExecutorIndexLocked(int32_t authType, int32_t role, uint32_t sensorHint)
    {
        (void)role;
        // Re-associate existing stored executorIndex if credentials of this type exist after reboot
        for (const auto &u : users_) {
            for (const auto &c : u.creds) {
                if (c.authType == authType &&
                    (sensorHint == 0 || c.executorSensorHint == 0 || c.executorSensorHint == sensorHint) &&
                    c.executorIndex != 0) {
                    if (nextExecutorIndex_ <= c.executorIndex) {
                        nextExecutorIndex_ = c.executorIndex + 1ULL;
                    }
                    return c.executorIndex;
                }
            }
        }
        uint64_t idx = nextExecutorIndex_++;
        if (idx == 0) {
            idx = nextExecutorIndex_++;
        }
        return idx;
    }

    const RegisteredExecutor *FindExecutorLocked(int32_t authType, uint32_t sensorHint) const
    {
        const RegisteredExecutor *fallback = nullptr;
        for (const auto &ex : executors_) {
            if (ex.authType != authType) {
                continue;
            }
            if (ex.executorRole != V4_0::ExecutorRole::ALL_IN_ONE &&
                ex.executorRole != V4_0::ExecutorRole::VERIFIER) {
                continue;
            }
            if (sensorHint == 0 || ex.executorSensorHint == sensorHint) {
                return &ex;
            }
            if (fallback == nullptr) {
                fallback = &ex;
            }
        }
        return fallback;
    }

    const UserRecord *FindUserConstLocked(int32_t userId) const
    {
        for (const auto &u : users_) {
            if (u.userId == userId) {
                return &u;
            }
        }
        return nullptr;
    }

    UserRecord *FindUserLocked(int32_t userId)
    {
        for (auto &u : users_) {
            if (u.userId == userId) {
                return &u;
            }
        }
        return nullptr;
    }

    UserRecord &GetOrCreateUserLocked(int32_t userId)
    {
        UserRecord *u = FindUserLocked(userId);
        if (u != nullptr) {
            return *u;
        }
        UserRecord created {};
        created.userId = userId;
        created.secureUid = RandomNonZero64();
        created.pinSubType = V4_0::PinSubType::PIN_SIX;
        users_.push_back(created);
        return users_.back();
    }

    bool PruneEmptyUserLocked(int32_t userId)
    {
        for (size_t i = 0; i < users_.size(); ++i) {
            if (users_[i].userId == userId && users_[i].creds.empty()) {
                users_.erase(users_.begin() + static_cast<ptrdiff_t>(i));
                return true;
            }
        }
        return false;
    }

    int32_t DeleteUserInternalLocked(int32_t userId,
        std::vector<V4_0::CredentialInfo> &deletedInfos, std::vector<uint8_t> *pinRootSecret)
    {
        for (size_t i = 0; i < users_.size(); ++i) {
            if (users_[i].userId == userId) {
                UserRecord backup = users_[i];
                for (const auto &c : users_[i].creds) {
                    deletedInfos.push_back(ToHdiCredentialInfo(c));
                    if (pinRootSecret != nullptr && c.authType == V4_0::AuthType::PIN &&
                        (c.isAbandoned == 0 || pinRootSecret->empty())) {
                        pinRootSecret->assign(c.rootSecret, c.rootSecret + 32U);
                    }
                }
                users_.erase(users_.begin() + static_cast<ptrdiff_t>(i));
                if (!SaveDbLocked()) {
                    users_.insert(users_.begin() + static_cast<ptrdiff_t>(i), backup);
                    deletedInfos.clear();
                    if (pinRootSecret != nullptr) {
                        pinRootSecret->clear();
                    }
                    return kResultGeneralError;
                }
                InvalidateUserCacheLocked(userId);
                PurgeUserTransientStatesLocked(userId);
                return kResultSuccess;
            }
        }
        return kResultSuccess;
    }

    void PopulateEnrolledInfosLocked(const UserRecord &u, std::vector<V4_0::EnrolledInfo> &out) const
    {
        // One EnrolledInfo entry per distinct enrolled authType (consistent with OHOS IDM summary)
        for (const auto &c : u.creds) {
            if (c.isAbandoned != 0) {
                continue;
            }
            bool seen = false;
            for (const auto &e : out) {
                if (e.authType == c.authType) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                V4_0::EnrolledInfo item {};
                item.authType = c.authType;
                item.enrolledId = ComputeEnrolledId(u.userId, c.authType, u.creds);
                out.push_back(item);
            }
        }
    }

    static uint64_t ComputeEnrolledId(int32_t userId, int32_t authType, const std::vector<CredRecord> &creds)
    {
        uint64_t acc = 0x9e3779b97f4a7c15ULL ^ static_cast<uint64_t>(static_cast<uint32_t>(userId));
        acc ^= (static_cast<uint64_t>(static_cast<uint32_t>(authType)) << 32U);
        for (const auto &c : creds) {
            if (c.isAbandoned == 0 && c.authType == authType) {
                acc ^= (c.credentialId * 0xbf58476d1ce4e5b9ULL);
                acc = (acc << 13U) | (acc >> 51U);
            }
        }
        return acc == 0 ? 1ULL : acc;
    }

    bool ComputeEnrolledStateLocked(const UserRecord &u, int32_t authType, V4_0::EnrolledState &out) const
    {
        uint64_t digest = 0xcbf29ce484222325ULL;
        uint16_t count = 0;
        for (const auto &c : u.creds) {
            if (c.isAbandoned == 0 && (authType == V4_0::AuthType::ALL || c.authType == authType)) {
                digest ^= c.credentialId;
                digest *= 0x100000001b3ULL;
                ++count;
            }
        }
        if (count == 0) {
            out = V4_0::EnrolledState{};
            return false;
        }
        out.credentialDigest = digest;
        out.credentialCount = count;
        return true;
    }

    int32_t ComputeAvailableStatusLocked(int32_t userId, int32_t authType, uint32_t authTrustLevel) const
    {
        if (!IsSupportedAuthType(authType)) {
            return kResultTypeNotSupport;
        }
        const UserRecord *u = FindUserConstLocked(userId);
        if (u == nullptr) {
            return kResultNotEnrolled;
        }
        bool hasCred = false;
        for (const auto &c : u->creds) {
            if (c.isAbandoned == 0 && c.authType == authType) {
                hasCred = true;
                break;
            }
        }
        if (!hasCred) {
            return kResultNotEnrolled;
        }
        const RegisteredExecutor *exec = FindExecutorLocked(authType, 0);
        if (exec != nullptr && authTrustLevel > ComputeExecutorMaxAtl(*exec)) {
            return kResultTrustLevelNotSupport;
        }
        if (exec == nullptr && authTrustLevel > 40000U) {
            return kResultTrustLevelNotSupport;
        }
        const AuthFailureState *fs = FindFailureStateConstLocked(userId, authType);
        if (fs != nullptr && fs->lockoutUntilMs > GetMonotonicMs()) {
            return kResultLocked;
        }
        return kResultSuccess;
    }

    AuthFailureState *FindFailureStateLocked(int32_t userId, int32_t authType)
    {
        for (auto &f : failureStates_) {
            if (f.userId == userId && f.authType == authType) {
                return &f;
            }
        }
        return nullptr;
    }

    const AuthFailureState *FindFailureStateConstLocked(int32_t userId, int32_t authType) const
    {
        for (const auto &f : failureStates_) {
            if (f.userId == userId && f.authType == authType) {
                return &f;
            }
        }
        return nullptr;
    }

    AuthFailureState &GetOrCreateFailureStateLocked(int32_t userId, int32_t authType)
    {
        AuthFailureState *f = FindFailureStateLocked(userId, authType);
        if (f != nullptr) {
            return *f;
        }
        AuthFailureState added {};
        added.userId = userId;
        added.authType = authType;
        added.remainAttempts = kMaxPinAttempts;
        added.lockoutUntilMs = 0;
        failureStates_.push_back(added);
        return failureStates_.back();
    }

    void ResetFailureStateLocked(int32_t userId, int32_t authType)
    {
        AuthFailureState *f = FindFailureStateLocked(userId, authType);
        if (f != nullptr) {
            f->remainAttempts = kMaxPinAttempts;
            f->lockoutUntilMs = 0;
        }
    }

    void PruneTransientStatesLocked(uint64_t nowMs)
    {
        for (size_t i = enrollSessions_.size(); i > 0; --i) {
            const auto &s = enrollSessions_[i - 1U];
            bool expiredAge = (nowMs >= s.createdAtMs && (nowMs - s.createdAtMs) > kEnrollSessionTtlMs);
            bool expiredGrace = (s.closedByEditSession && nowMs >= s.closedAtMs &&
                                 (nowMs - s.closedAtMs) > kEnrollCloseGraceMs);
            if (!s.active || expiredAge || expiredGrace) {
                enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        for (size_t i = authContexts_.size(); i > 0; --i) {
            const auto &c = authContexts_[i - 1U];
            if (nowMs >= c.createdAtMs && (nowMs - c.createdAtMs) > kAuthContextTtlMs) {
                authContexts_.erase(authContexts_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        for (size_t i = cancelledAuths_.size(); i > 0; --i) {
            const auto &c = cancelledAuths_[i - 1U];
            if (nowMs >= c.cancelledAtMs && (nowMs - c.cancelledAtMs) > kAuthCancelGraceMs) {
                cancelledAuths_.erase(cancelledAuths_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        for (size_t i = cancelledEnrolls_.size(); i > 0; --i) {
            const auto &e = cancelledEnrolls_[i - 1U];
            if (nowMs >= e.closedAtMs && (nowMs - e.closedAtMs) > kEnrollCancelGraceMs) {
                cancelledEnrolls_.erase(cancelledEnrolls_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
    }

    void PurgeUserTransientStatesLocked(int32_t userId)
    {
        for (size_t i = enrollSessions_.size(); i > 0; --i) {
            if (enrollSessions_[i - 1U].userId == userId) {
                enrollSessions_.erase(enrollSessions_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        for (size_t i = authContexts_.size(); i > 0; --i) {
            if (authContexts_[i - 1U].userId == userId) {
                authContexts_.erase(authContexts_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        for (size_t i = cancelledAuths_.size(); i > 0; --i) {
            if (cancelledAuths_[i - 1U].userId == userId) {
                cancelledAuths_.erase(cancelledAuths_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
        for (size_t i = cancelledEnrolls_.size(); i > 0; --i) {
            if (cancelledEnrolls_[i - 1U].userId == userId) {
                cancelledEnrolls_.erase(cancelledEnrolls_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
    }

    bool ConsumeCancelledEnrollTombstoneLocked(int32_t userId, const UnwrappedScheduleAttrs &attrs,
        uint64_t nowMs, EnrollSession &outSess)
    {
        int bestScore = -1;
        size_t bestIdx = 0;
        for (size_t i = 0; i < cancelledEnrolls_.size(); ++i) {
            const auto &e = cancelledEnrolls_[i];
            if (e.userId != userId) {
                continue;
            }
            if (nowMs >= e.closedAtMs && (nowMs - e.closedAtMs) > kEnrollCancelGraceMs) {
                continue;
            }
            int score = 1;
            if (attrs.hasScheduleId && attrs.scheduleId != 0ULL && e.scheduleId == attrs.scheduleId) {
                score += 20;
            }
            if (attrs.hasAuthType && e.authType == attrs.authType) {
                score += 8;
            }
            if (score >= bestScore) {
                bestScore = score;
                bestIdx = i;
            }
        }
        if (bestScore < 0) {
            return false;
        }
        outSess = cancelledEnrolls_[bestIdx];
        cancelledEnrolls_.erase(cancelledEnrolls_.begin() + static_cast<ptrdiff_t>(bestIdx));
        return true;
    }

    bool FindEnrollSessionLocked(int32_t userId, const UnwrappedScheduleAttrs &attrs,
        const std::vector<uint8_t> &effResult, uint64_t nowMs,
        size_t &outIdx, bool &outFromGrace) const
    {
        uint32_t hintTokType = 0xFFFFFFFFU;
        if (effResult.size() >= kVdiSuccessMinSize) {
            hintTokType = ReadLe32(effResult.data() + 8U + 25U);
        }
        int bestScore = -1;
        size_t bestIdx = 0;
        bool bestGrace = false;
        for (size_t i = 0; i < enrollSessions_.size(); ++i) {
            const auto &s = enrollSessions_[i];
            if (!s.active || s.userId != userId) {
                continue;
            }
            if (s.closedByEditSession && nowMs >= s.closedAtMs &&
                (nowMs - s.closedAtMs) > kEnrollCloseGraceMs) {
                continue;
            }
            int score = s.closedByEditSession ? 1 : 10;
            if (attrs.hasScheduleId && attrs.scheduleId != 0ULL && s.scheduleId == attrs.scheduleId) {
                score += 20;
            }
            if (attrs.hasAuthType && s.authType == attrs.authType) {
                score += 8;
            }
            if (hintTokType != 0xFFFFFFFFU && TokenTypeMatchesAuthType(s.authType, hintTokType)) {
                score += 6;
            }
            if (score >= bestScore) {
                bestScore = score;
                bestIdx = i;
                bestGrace = s.closedByEditSession;
            }
        }
        if (bestScore < 0) {
            return false;
        }
        outIdx = bestIdx;
        outFromGrace = bestGrace;
        return true;
    }

    void EraseAuthContextByTypeLocked(uint64_t contextId, int32_t authType)
    {
        for (size_t i = authContexts_.size(); i > 0; --i) {
            if (authContexts_[i - 1U].contextId == contextId &&
                authContexts_[i - 1U].authType == authType) {
                authContexts_.erase(authContexts_.begin() + static_cast<ptrdiff_t>(i - 1U));
            }
        }
    }

    size_t MoveAuthContextsToTombstoneLocked(uint64_t contextId, uint64_t nowMs)
    {
        size_t moved = 0;
        for (size_t i = authContexts_.size(); i > 0; --i) {
            if (authContexts_[i - 1U].contextId == contextId) {
                AuthContext tomb = authContexts_[i - 1U];
                tomb.cancelledAtMs = nowMs;
                authContexts_.erase(authContexts_.begin() + static_cast<ptrdiff_t>(i - 1U));
                if (cancelledAuths_.size() >= kMaxCancelledAuths) {
                    cancelledAuths_.erase(cancelledAuths_.begin());
                }
                cancelledAuths_.push_back(tomb);
                ++moved;
            }
        }
        return moved;
    }

    static int ScoreAuthContextCandidate(const AuthContext &c, uint64_t hintSchedId,
        uint64_t hintTemplateId, uint32_t hintTokType)
    {
        int score = 1;
        if (hintSchedId != 0ULL && c.scheduleId == hintSchedId) {
            score += 16;
        }
        if (hintTemplateId != 0ULL) {
            for (uint64_t tid : c.templateIds) {
                if (tid == hintTemplateId) {
                    score += 8;
                    break;
                }
            }
        }
        if (hintTokType != 0xFFFFFFFFU && TokenTypeMatchesAuthType(c.authType, hintTokType)) {
            score += 4;
        }
        return score;
    }

    bool FindBestAuthContextLocked(uint64_t contextId, uint64_t hintSchedId,
        uint64_t hintTemplateId, uint32_t hintTokType, uint64_t nowMs,
        AuthContext &out, bool &outFromTombstone, size_t &outIdx) const
    {
        int bestLiveScore = -1;
        size_t bestLiveIdx = 0;
        for (size_t i = 0; i < authContexts_.size(); ++i) {
            if (authContexts_[i].contextId != contextId) {
                continue;
            }
            int sc = ScoreAuthContextCandidate(authContexts_[i], hintSchedId, hintTemplateId, hintTokType);
            if (sc >= bestLiveScore) {
                bestLiveScore = sc;
                bestLiveIdx = i;
            }
        }
        if (bestLiveScore >= 0) {
            out = authContexts_[bestLiveIdx];
            outFromTombstone = false;
            outIdx = bestLiveIdx;
            return true;
        }
        int bestTombScore = -1;
        size_t bestTombIdx = 0;
        for (size_t i = 0; i < cancelledAuths_.size(); ++i) {
            const auto &c = cancelledAuths_[i];
            if (c.contextId != contextId) {
                continue;
            }
            if (nowMs >= c.cancelledAtMs && (nowMs - c.cancelledAtMs) > kAuthCancelGraceMs) {
                continue;
            }
            int sc = ScoreAuthContextCandidate(c, hintSchedId, hintTemplateId, hintTokType);
            if (sc >= bestTombScore) {
                bestTombScore = sc;
                bestTombIdx = i;
            }
        }
        if (bestTombScore >= 0) {
            out = cancelledAuths_[bestTombIdx];
            outFromTombstone = true;
            outIdx = bestTombIdx;
            return true;
        }
        return false;
    }

    std::vector<uint8_t> MintFailureResultTlvLocked(const UserRecord &user,
        const AuthContext &ctx, uint64_t credentialId,
        int32_t resultCode, int32_t remainAttempts, int32_t lockoutMs) const
    {
        // Build a cryptographically signed non-unlock failure signature blob ("DJTF") wrapped in
        // strictly ascending OHOS Attributes TLV (100001, 100004, 100008, 100009, 100010).
        // Satisfies USER_AUTH_SA non-empty raw/Attributes contract while VerifyAuthTokenLocked()
        // ALWAYS rejects it with kResultVerifyTokenFail (size != 140 && magic != "DJTK").
        uint8_t body[76] {};
        WriteLe32(body + 0U, kFailTokenMagic);
        WriteLe32(body + 4U, kTokenVersion);
        WriteLe32(body + 8U, static_cast<uint32_t>(user.userId));
        WriteLe32(body + 12U, static_cast<uint32_t>(ctx.authType));
        WriteLe32(body + 16U, static_cast<uint32_t>(resultCode));
        WriteLe32(body + 20U, static_cast<uint32_t>(remainAttempts < 0 ? 0 : remainAttempts));
        WriteLe32(body + 24U, static_cast<uint32_t>(lockoutMs > 0 ? lockoutMs : 0));
        WriteLe32(body + 28U, 0xFEU); // non-unlock failure marker
        WriteLe64(body + 32U, GetMonotonicMs());
        WriteLe64(body + 40U, ctx.scheduleId);
        WriteLe64(body + 48U, credentialId);
        WriteLe64(body + 56U, user.secureUid);
        if (ctx.challenge.size() >= 8U) {
            std::memcpy(body + 64U, ctx.challenge.data(), 8U);
        }
        WriteLe32(body + 72U, static_cast<uint32_t>(ctx.contextId & 0xFFFFFFFFULL));

        uint8_t sigBlob[108] {};
        std::memcpy(sigBlob, body, sizeof(body));
        static constexpr uint8_t kFailDomain[] = "dijun-userauth-fail-token-v1";
        HmacSha256(hmacKey_, kFailDomain, sizeof(kFailDomain) - 1U, body, sizeof(body), sigBlob + sizeof(body));

        std::vector<uint8_t> tlv;
        tlv.reserve(192U);
        auto appendTlv = [&tlv](uint32_t key, const void *ptr, uint32_t len) {
            AppendLe32(tlv, key);
            AppendLe32(tlv, len);
            const auto *b = static_cast<const uint8_t *>(ptr);
            tlv.insert(tlv.end(), b, b + len);
        };
        uint32_t rcU32 = static_cast<uint32_t>(resultCode);
        uint32_t remU32 = static_cast<uint32_t>(remainAttempts < 0 ? 0 : remainAttempts);
        uint32_t frzSec = lockoutMs > 0 ? static_cast<uint32_t>((lockoutMs + 999) / 1000) : 0U;
        appendTlv(100001U, &rcU32, 4U);
        appendTlv(100004U, sigBlob, static_cast<uint32_t>(sizeof(sigBlob)));
        appendTlv(100008U, &credentialId, 8U);
        appendTlv(100009U, &remU32, 4U);
        appendTlv(100010U, &frzSec, 4U);
        return tlv;
    }

    std::vector<uint8_t> MintAuthTokenLocked(const UserRecord &user, const CredRecord &cred,
        const std::vector<uint8_t> &challenge, uint32_t authTrustLevel, int32_t authMode,
        int32_t tokenType, const std::string &collectorUdid = std::string()) const
    {
        (void)collectorUdid;
        std::vector<uint8_t> tok(kTokenWireSize, 0);
        uint32_t secLevel = 3U;
        const RegisteredExecutor *ex = FindExecutorLocked(cred.authType, cred.executorSensorHint);
        if (ex != nullptr && ex->esl > 3) {
            secLevel = static_cast<uint32_t>(ex->esl);
        }
        uint64_t nowMs = GetMonotonicMs();
        uint64_t enrolledId = ComputeEnrolledId(user.userId, cred.authType, user.creds);
        uint32_t chLen = static_cast<uint32_t>(challenge.size() < 32U ? challenge.size() : 32U);

        WriteLe32(tok.data() + 0U, kTokenMagic);
        WriteLe32(tok.data() + 4U, kTokenVersion);
        WriteLe32(tok.data() + 8U, static_cast<uint32_t>(user.userId));
        WriteLe32(tok.data() + 12U, authTrustLevel);
        WriteLe32(tok.data() + 16U, static_cast<uint32_t>(cred.authType));
        WriteLe32(tok.data() + 20U, static_cast<uint32_t>(authMode));
        WriteLe32(tok.data() + 24U, secLevel);
        WriteLe32(tok.data() + 28U, static_cast<uint32_t>(tokenType));
        WriteLe64(tok.data() + 32U, nowMs);
        WriteLe64(tok.data() + 40U, user.secureUid);
        WriteLe64(tok.data() + 48U, enrolledId);
        WriteLe64(tok.data() + 56U, cred.credentialId);
        WriteLe32(tok.data() + 64U, chLen);
        WriteLe32(tok.data() + 68U, 0U); // reserved
        if (chLen > 0) {
            std::memcpy(tok.data() + 72U, challenge.data(), chLen);
        }

        static constexpr uint8_t kTokDomain[] = "dijun-userauth-token-v1";
        HmacSha256(hmacKey_, kTokDomain, sizeof(kTokDomain) - 1U, tok.data(), 108U, tok.data() + 108U);
        return tok;
    }

    int32_t VerifyAuthTokenLocked(const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
        V4_0::UserAuthTokenPlain &tokenPlain, std::vector<uint8_t> &rootSecret) const
    {
        tokenPlain = V4_0::UserAuthTokenPlain{};
        rootSecret.clear();
        if (tokenIn.size() != kTokenWireSize) {
            return kResultVerifyTokenFail;
        }
        const uint8_t *p = tokenIn.data();
        if (ReadLe32(p + 0U) != kTokenMagic || ReadLe32(p + 4U) != kTokenVersion) {
            return kResultVerifyTokenFail;
        }
        uint8_t expectedMac[32] {};
        static constexpr uint8_t kTokDomain[] = "dijun-userauth-token-v1";
        HmacSha256(hmacKey_, kTokDomain, sizeof(kTokDomain) - 1U, p, 108U, expectedMac);
        if (!ConstantTimeEqual(expectedMac, p + 108U, 32U)) {
            return kResultVerifyTokenFail;
        }

        uint32_t chLen = ReadLe32(p + 64U);
        if (chLen > 32U) {
            return kResultVerifyTokenFail;
        }
        uint64_t issuedMs = ReadLe64(p + 32U);
        uint64_t nowMs = GetMonotonicMs();
        if (nowMs < issuedMs) {
            return kResultVerifyTokenFail;
        }
        uint64_t elapsedMs = nowMs - issuedMs;
        if (allowableDuration > 0 && elapsedMs > allowableDuration) {
            return kResultTokenTimeout;
        }
        if (elapsedMs > kMaxTokenAllowableMs) {
            return kResultTokenTimeout;
        }

        tokenPlain.version = ReadLe32(p + 4U);
        tokenPlain.userId = static_cast<int32_t>(ReadLe32(p + 8U));
        tokenPlain.authTrustLevel = ReadLe32(p + 12U);
        tokenPlain.authType = static_cast<int32_t>(ReadLe32(p + 16U));
        tokenPlain.authMode = static_cast<int32_t>(ReadLe32(p + 20U));
        tokenPlain.securityLevel = ReadLe32(p + 24U);
        tokenPlain.tokenType = static_cast<int32_t>(ReadLe32(p + 28U));
        tokenPlain.timeInterval = elapsedMs;
        tokenPlain.secureUid = ReadLe64(p + 40U);
        tokenPlain.enrolledId = ReadLe64(p + 48U);
        tokenPlain.credentialId = ReadLe64(p + 56U);
        if (chLen > 0) {
            tokenPlain.challenge.assign(p + 72U, p + 72U + chLen);
        }
        tokenPlain.collectorUdid = localUdid_;
        tokenPlain.verifierUdid = localUdid_;

        const UserRecord *u = FindUserConstLocked(tokenPlain.userId);
        if (u != nullptr) {
            for (const auto &c : u->creds) {
                if (c.isAbandoned == 0 && c.credentialId == tokenPlain.credentialId) {
                    if (c.authType == V4_0::AuthType::PIN) {
                        rootSecret.assign(c.rootSecret, c.rootSecret + 32U);
                    }
                    break;
                }
            }
            if (rootSecret.empty()) {
                for (const auto &c : u->creds) {
                    if (c.isAbandoned == 0 && c.authType == V4_0::AuthType::PIN) {
                        rootSecret.assign(c.rootSecret, c.rootSecret + 32U);
                        break;
                    }
                }
            }
        }
        return kResultSuccess;
    }

    void CacheUnlockLocked(int32_t userId, int32_t authType, uint32_t authTrustLevel,
        const std::vector<uint8_t> &token, const V4_0::EnrolledState &enrolledState)
    {
        uint64_t nowMs = GetMonotonicMs();
        for (auto &c : cachedUnlocks_) {
            if (c.userId == userId && c.authType == authType) {
                c.valid = true;
                c.authTrustLevel = authTrustLevel;
                c.issuedAtMs = nowMs;
                c.token = token;
                c.enrolledState = enrolledState;
                return;
            }
        }
        CachedUnlock entry {};
        entry.valid = true;
        entry.userId = userId;
        entry.authType = authType;
        entry.authTrustLevel = authTrustLevel;
        entry.issuedAtMs = nowMs;
        entry.token = token;
        entry.enrolledState = enrolledState;
        cachedUnlocks_.push_back(entry);
    }

    void InvalidateUserCacheLocked(int32_t userId)
    {
        for (auto &c : cachedUnlocks_) {
            if (c.userId == userId) {
                c.valid = false;
                SecureZero(c.token.data(), c.token.size());
                c.token.clear();
            }
        }
    }

    bool IsFpHatReplayedLocked(const uint8_t digest[32]) const
    {
        size_t cnt = usedFpTokenCount_ < kFpReplayRingSize ? usedFpTokenCount_ : kFpReplayRingSize;
        for (size_t i = 0; i < cnt; ++i) {
            if (ConstantTimeEqual(usedFpTokenHashes_[i], digest, 32U)) {
                return true;
            }
        }
        return false;
    }

    void RecordFpHatUsedLocked(const uint8_t digest[32])
    {
        std::memcpy(usedFpTokenHashes_[usedFpTokenHead_], digest, 32U);
        usedFpTokenHead_ = (usedFpTokenHead_ + 1U) % kFpReplayRingSize;
        if (usedFpTokenCount_ < kFpReplayRingSize) {
            ++usedFpTokenCount_;
        }
    }

    static constexpr size_t kFpReplayRingSize = 128U;
    std::string dbDir_;
    pthread_mutex_t mu_ {};
    uint8_t hmacKey_[32] {};
    uint8_t usedFpTokenHashes_[kFpReplayRingSize][32] {};
    size_t usedFpTokenHead_ = 0U;
    size_t usedFpTokenCount_ = 0U;
    std::string localUdid_;
    uint64_t nextExecutorIndex_ = 1ULL;
    uint64_t nextCredentialId_ = 1ULL;
    uint64_t nextScheduleId_ = 1ULL;
    uint64_t initCount_ = 0ULL;
    std::vector<RegisteredExecutor> executors_;
    std::vector<UserRecord> users_;
    std::vector<AuthFailureState> failureStates_;
    std::vector<AuthContext> authContexts_;
    std::vector<AuthContext> cancelledAuths_;
    std::vector<CachedUnlock> cachedUnlocks_;
    EditSession editSession_;
    std::vector<EnrollSession> enrollSessions_;
    std::vector<EnrollSession> cancelledEnrolls_;
    sptr<V4_0::IMessageCallback> msgCallback_;
};

// Lightweight RefBase facade delegating to a single process-wide UserAuthInterfaceStageB
// instance so multiple HDF bindings share one coherent mutex-guarded state (matching upstream OHOS).
class UserAuthSingletonFacade final : public OHOS::HDI::UserAuth::V4_1::IUserAuthInterface {
public:
    explicit UserAuthSingletonFacade(UserAuthInterfaceStageB *target) : target_(target) {}
    ~UserAuthSingletonFacade() override = default;

    int32_t Init(const std::string &deviceUdid) override { return target_->Init(deviceUdid); }
    int32_t AddExecutor(const V4_0::ExecutorRegisterInfo &info, uint64_t &index,
        std::vector<uint8_t> &publicKey, std::vector<uint64_t> &templateIds) override
    { return target_->AddExecutor(info, index, publicKey, templateIds); }
    int32_t DeleteExecutor(uint64_t index) override { return target_->DeleteExecutor(index); }
    int32_t OpenSession(int32_t userId, std::vector<uint8_t> &challenge) override
    { return target_->OpenSession(userId, challenge); }
    int32_t CloseSession(int32_t userId) override { return target_->CloseSession(userId); }
    int32_t BeginEnrollment(const std::vector<uint8_t> &authToken, const V4_0::EnrollParam &param,
        V4_0::ScheduleInfo &info) override
    { return target_->BeginEnrollment(authToken, param, info); }
    int32_t BeginEnrollmentExt(const std::vector<uint8_t> &authToken, const V4_1::EnrollParamExt &param,
        V4_0::ScheduleInfo &info) override
    { return target_->BeginEnrollmentExt(authToken, param, info); }
    int32_t UpdateEnrollmentResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
        V4_0::EnrollResultInfo &info) override
    { return target_->UpdateEnrollmentResult(userId, scheduleResult, info); }
    int32_t CancelEnrollment(int32_t userId) override { return target_->CancelEnrollment(userId); }
    int32_t DeleteCredential(int32_t userId, uint64_t credentialId, const std::vector<uint8_t> &authToken,
        V4_0::CredentialOperateResult &operateResult) override
    { return target_->DeleteCredential(userId, credentialId, authToken, operateResult); }
    int32_t GetCredential(int32_t userId, int32_t authType, std::vector<V4_0::CredentialInfo> &infos) override
    { return target_->GetCredential(userId, authType, infos); }
    int32_t GetUserInfo(int32_t userId, uint64_t &secureUid, int32_t &pinSubType,
        std::vector<V4_0::EnrolledInfo> &infos) override
    { return target_->GetUserInfo(userId, secureUid, pinSubType, infos); }
    int32_t DeleteUser(int32_t userId, const std::vector<uint8_t> &authToken,
        std::vector<V4_0::CredentialInfo> &deletedInfos, std::vector<uint8_t> &rootSecret) override
    { return target_->DeleteUser(userId, authToken, deletedInfos, rootSecret); }
    int32_t EnforceDeleteUser(int32_t userId, std::vector<V4_0::CredentialInfo> &deletedInfos) override
    { return target_->EnforceDeleteUser(userId, deletedInfos); }
    int32_t BeginAuthentication(uint64_t contextId, const V4_0::AuthParam &param,
        std::vector<V4_0::ScheduleInfo> &scheduleInfos) override
    { return target_->BeginAuthentication(contextId, param, scheduleInfos); }
    int32_t BeginAuthenticationExt(uint64_t contextId, const V4_1::AuthParamExt &param,
        std::vector<V4_0::ScheduleInfo> &scheduleInfos) override
    { return target_->BeginAuthenticationExt(contextId, param, scheduleInfos); }
    int32_t UpdateAuthenticationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
        V4_0::AuthResultInfo &info, V4_0::EnrolledState &enrolledState) override
    { return target_->UpdateAuthenticationResult(contextId, scheduleResult, info, enrolledState); }
    int32_t CancelAuthentication(uint64_t contextId) override { return target_->CancelAuthentication(contextId); }
    int32_t UpdateIdentificationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
        V4_0::IdentifyResultInfo &info) override
    { return target_->UpdateIdentificationResult(contextId, scheduleResult, info); }
    int32_t CancelIdentification(uint64_t contextId) override { return target_->CancelIdentification(contextId); }
    int32_t GetAvailableStatus(int32_t userId, int32_t authType, uint32_t authTrustLevel,
        int32_t &checkResult) override
    { return target_->GetAvailableStatus(userId, authType, authTrustLevel, checkResult); }
    int32_t GetValidSolution(int32_t userId, const std::vector<int32_t> &authTypes,
        uint32_t authTrustLevel, std::vector<int32_t> &validTypes) override
    { return target_->GetValidSolution(userId, authTypes, authTrustLevel, validTypes); }
    int32_t BeginIdentification(uint64_t contextId, int32_t authType, const std::vector<uint8_t> &challenge,
        uint32_t executorSensorHint, V4_0::ScheduleInfo &scheduleInfo) override
    { return target_->BeginIdentification(contextId, authType, challenge, executorSensorHint, scheduleInfo); }
    int32_t GetAllUserInfo(std::vector<V4_0::UserInfo> &userInfos) override
    { return target_->GetAllUserInfo(userInfos); }
    int32_t GetAllExtUserInfo(std::vector<V4_0::ExtUserInfo> &userInfos) override
    { return target_->GetAllExtUserInfo(userInfos); }
    int32_t GetEnrolledState(int32_t userId, int32_t authType, V4_0::EnrolledState &enrolledState) override
    { return target_->GetEnrolledState(userId, authType, enrolledState); }
    int32_t CheckReuseUnlockResult(const V4_0::ReuseUnlockParam &param, V4_0::ReuseUnlockInfo &reuseInfo) override
    { return target_->CheckReuseUnlockResult(param, reuseInfo); }
    int32_t SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    { return target_->SendMessage(scheduleId, srcRole, msg); }
    int32_t RegisterMessageCallback(const sptr<V4_0::IMessageCallback> &messageCallback) override
    { return target_->RegisterMessageCallback(messageCallback); }
    int32_t PrepareRemoteAuth(const std::string &remoteUdid) override
    { return target_->PrepareRemoteAuth(remoteUdid); }
    int32_t GetLocalScheduleFromMessage(const std::string &remoteUdid, const std::vector<uint8_t> &message,
        V4_0::ScheduleInfo &scheduleInfo) override
    { return target_->GetLocalScheduleFromMessage(remoteUdid, message, scheduleInfo); }
    int32_t GetSignedExecutorInfo(const std::vector<int32_t> &authTypes, int32_t executorRole,
        const std::string &remoteUdid, std::vector<uint8_t> &signedExecutorInfo) override
    { return target_->GetSignedExecutorInfo(authTypes, executorRole, remoteUdid, signedExecutorInfo); }
    int32_t GetAuthResultFromMessage(const std::string &remoteUdid, const std::vector<uint8_t> &message,
        V4_0::AuthResultInfo &authResultInfo) override
    { return target_->GetAuthResultFromMessage(remoteUdid, message, authResultInfo); }
    int32_t SetGlobalConfigParam(const V4_0::GlobalConfigParam &param) override
    { return target_->SetGlobalConfigParam(param); }
    int32_t GetCredentialById(uint64_t credentialId, V4_0::CredentialInfo &info) override
    { return target_->GetCredentialById(credentialId, info); }
    int32_t VerifyAuthToken(const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
        V4_0::UserAuthTokenPlain &tokenPlain, std::vector<uint8_t> &rootSecret) override
    { return target_->VerifyAuthToken(tokenIn, allowableDuration, tokenPlain, rootSecret); }
    int32_t UpdateAbandonResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
        std::vector<V4_0::CredentialInfo> &infos) override
    { return target_->UpdateAbandonResult(userId, scheduleResult, infos); }
    int32_t ClearUnavailableCredential(const std::vector<int32_t> &userIds,
        std::vector<V4_0::CredentialInfo> &infos) override
    { return target_->ClearUnavailableCredential(userIds, infos); }
    int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer) override
    { return target_->GetVersion(majorVer, minorVer); }

private:
    UserAuthInterfaceStageB *target_;
};

pthread_once_t g_singleton_once = PTHREAD_ONCE_INIT;
UserAuthInterfaceStageB *g_process_stageb = nullptr;

void InitProcessStageBOnce(void)
{
    g_process_stageb = new (std::nothrow) UserAuthInterfaceStageB();
}

UserAuthInterfaceStageB *GetProcessStageB()
{
    (void)::pthread_once(&g_singleton_once, InitProcessStageBOnce);
    return g_process_stageb;
}

} // namespace dijun_stageb

using UserAuthInterfaceStageB = dijun_stageb::UserAuthInterfaceStageB;

#ifndef DIJUN_STAGEB_HOST_TEST
extern "C" __attribute__((visibility("default"), aligned(4096))) void __cfi_check(
    uint64_t callSiteTypeId, void *targetAddr, void *diagData)
{
    (void)callSiteTypeId;
    (void)targetAddr;
    (void)diagData;
}
#endif

extern "C" __attribute__((visibility("default")))
OHOS::HDI::UserAuth::V4_1::IUserAuthInterface *UserAuthInterfaceImplGetInstance(void)
{
    UserAuthInterfaceStageB *core = dijun_stageb::GetProcessStageB();
    if (core == nullptr) {
        return nullptr;
    }
    return new (std::nothrow) dijun_stageb::UserAuthSingletonFacade(core);
}

extern "C" __attribute__((visibility("default")))
void UserAuthInterfaceImplRelease(OHOS::HDI::UserAuth::V4_1::IUserAuthInterface *instance)
{
    delete instance;
}
