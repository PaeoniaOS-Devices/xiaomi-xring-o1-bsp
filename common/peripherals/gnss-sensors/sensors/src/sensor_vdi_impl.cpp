/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sensor_vdi_impl.cpp — Pure aarch64-linux-ohos musl Sensor VDI plugin
 *   (/vendor/lib64/libhdi_sensor_impl.z.so) for Xiaomi 15S Pro (dijun / XRING O1).
 *
 * (2026-11-20):
 *   - Expanded sensor catalog from 9 -> 22 sensors matching .115 libsensor_service.z.so.
 *   - Fixed ID 260/261 collision: PEDOMETER_DETECTION=265, PEDOMETER=266,
 *     MAGNETIC_FIELD_UNCALIBRATED=261 (ID 260 is never polluted).
 *   - Dynamic state-slot registration so any bridge-reported sensor ID is routable.
 *   - Capped 128 KiB diagnostic log at /data/vendor/sensor_vdi_diag.log (zero
 *     /data/local/tmp fallback to keep sensor_host Enforcing=1 AVC-free).
 *   - Redlines enforced: zero abort/assert/exit, DT_NEEDED=[libc++.so, libc.so],
 *     exports ONLY hdfVdiDesc, strict 80B HdfSensorEventsVdi & 160B HdfSensorInformationVdi ABI.
 */
#include "no_abort_libcpp.h"

#if defined(__OHOS__) && !defined(DIJUN_HOST_TEST) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
extern "C" __attribute__((visibility("hidden"), used, noreturn)) void abort(void) noexcept
{
    ::dijun_safe_noreturn::park_thread_never_abort();
}
#endif

#include "sensor_vdi_abi.h"
#include "dijun_sensor_wire.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <fcntl.h>
#include <new>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

using OHOS::sptr;
using OHOS::HDI::Sensor::V1_1::HDF_ERR_INVALID_PARAM;
using OHOS::HDI::Sensor::V1_1::HDF_ERR_NOT_SUPPORT;
using OHOS::HDI::Sensor::V1_1::HDF_FAILURE;
using OHOS::HDI::Sensor::V1_1::HDF_SUCCESS;
using OHOS::HDI::Sensor::V1_1::HdfSensorEventsVdi;
using OHOS::HDI::Sensor::V1_1::HdfSensorInformationVdi;
using OHOS::HDI::Sensor::V1_1::HdfSensorVdiWrapper;
using OHOS::HDI::Sensor::V1_1::ISensorCallbackVdi;
using OHOS::HDI::Sensor::V1_1::ISensorInterfaceVdi;
using OHOS::HDI::Sensor::V1_1::ISensorPlugCallbackVdi;
using OHOS::HDI::Sensor::V1_1::SdcSensorInfoVdi;

constexpr const char *kVdiBuildTag = "r8-r9-lane-d-sensor-vdi-20261218";
constexpr const char *kDefaultLogPath = "/data/vendor/sensor_vdi_diag.log";
constexpr off_t kMaxLogBytes = 128 * 1024;
constexpr size_t kCatalogCount = DIJUN_SENSOR_CATALOG_COUNT;
constexpr size_t kMaxStates = DIJUN_SENSOR_MAX_CATALOG;

struct StaticSensorSpec {
    const char *name;
    const char *vendor;
    const char *fw_ver;
    const char *hw_ver;
    int32_t sensor_id;
    float max_range;
    float accuracy;
    float power_ma;
    int64_t min_delay_ns;
    int64_t max_delay_ns;
    uint32_t fifo_max;
};

/* Hardware-accurate dijun (OS4.0.5.0 XRING SensorHub + .130 SensorTypeTag) catalog (21 sensors; Hall removed in R4-A3) */
constexpr StaticSensorSpec kDijunSensors[kCatalogCount] = {
    {"LSM6DSV320X Accelerometer", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
     DIJUN_OHOS_SENSOR_ACCELEROMETER, 156.9064f, 0.004788f, 0.19f, 2500000LL, 200000000LL, 4096U},
    {"LSM6DSV320X Gyroscope", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
     DIJUN_OHOS_SENSOR_GYROSCOPE, 34.906585f, 0.001222f, 0.65f, 2500000LL, 200000000LL, 4096U},
    {"TCS3720 Ambient Light Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-ALS",
     DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 65535.0f, 0.1f, 0.12f, 10000000LL, 1000000000LL, 0U},
    {"ict1531x Magnetometer", "TDK", "1.0.2", "O1-ICT1531X",
     DIJUN_OHOS_SENSOR_MAGNETIC_FIELD, 3000.0f, 0.15f, 0.25f, 20000000LL, 200000000LL, 512U},
    {"SPL07 Barometer", "Goertek", "1.0.1", "O1-SPL07",
     DIJUN_OHOS_SENSOR_BAROMETER, 1100.0f, 0.001f, 0.05f, 40000000LL, 1000000000LL, 256U},
    {"TCS3720 Proximity Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-PROX",
     DIJUN_OHOS_SENSOR_PROXIMITY, 5.0f, 5.0f, 0.15f, 100000000LL, 1000000000LL, 0U},
    {"TCS3720 Color Sensor", "ams-OSRAM", "2.1.0", "O1-TCS3720-CCT",
     DIJUN_OHOS_SENSOR_COLOR, 65535.0f, 1.0f, 0.12f, 100000000LL, 1000000000LL, 0U},
    {"XRING SAR Sensor", "XRING-SensorHub", "4.0.5", "O1-SHUB-SAR",
     DIJUN_OHOS_SENSOR_SAR, 5.0f, 1.0f, 0.05f, 0LL, 0LL, 0U},
    {"XRING Orientation", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_ORIENTATION, 360.0f, 0.01f, 0.90f, 5000000LL, 200000000LL, 256U},
    {"XRING Gravity", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_GRAVITY, 19.6133f, 0.004788f, 0.45f, 5000000LL, 200000000LL, 256U},
    {"XRING Linear Acceleration", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_LINEAR_ACCELERATION, 156.9064f, 0.004788f, 0.45f, 5000000LL, 200000000LL, 256U},
    {"XRING Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_ROTATION_VECTOR, 1.0f, 0.001f, 0.90f, 5000000LL, 200000000LL, 256U},
    {"ict1531x Uncalibrated Magnetometer", "TDK", "1.0.2", "O1-ICT1531X",
     DIJUN_OHOS_SENSOR_MAGNETIC_FIELD_UNCALIBRATED, 3000.0f, 0.15f, 0.25f, 20000000LL, 200000000LL, 512U},
    {"XRING Game Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_GAME_ROTATION_VECTOR, 1.0f, 0.001f, 0.70f, 5000000LL, 200000000LL, 256U},
    {"LSM6DSV320X Uncalibrated Gyroscope", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
     DIJUN_OHOS_SENSOR_GYROSCOPE_UNCALIBRATED, 34.906585f, 0.001222f, 0.65f, 2500000LL, 200000000LL, 4096U},
    {"XRING Significant Motion", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_SIGNIFICANT_MOTION, 1.0f, 1.0f, 0.03f, 0LL, 0LL, 0U},
    {"XRING Step Detector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_PEDOMETER_DETECTION, 1.0f, 1.0f, 0.03f, 0LL, 0LL, 0U},
    {"XRING Step Counter", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_PEDOMETER, 4294967296.0f, 1.0f, 0.03f, 0LL, 0LL, 0U},
    {"XRING Geomagnetic Rotation Vector", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR, 1.0f, 0.001f, 0.45f, 10000000LL, 200000000LL, 256U},
    {"XRING Device Orientation", "XRING-SensorHub", "4.0.5", "O1-SHUB-FUSION",
     DIJUN_OHOS_SENSOR_DEVICE_ORIENTATION, 3.0f, 1.0f, 0.05f, 0LL, 0LL, 0U},
    {"LSM6DSV320X Uncalibrated Accelerometer", "STMicroelectronics", "1.0.4", "O1-LSM6DSV320X",
     DIJUN_OHOS_SENSOR_ACCELEROMETER_UNCALIBRATED, 156.9064f, 0.004788f, 0.19f, 2500000LL, 200000000LL, 4096U},
};
static_assert(sizeof(kDijunSensors) / sizeof(kDijunSensors[0]) == 21U,
              "dijun R4-A3 catalog must contain exactly 21 real sensors without fake Hall");

struct CachedSensorState {
    int32_t sensor_id;
    bool valid;
    bool enabled;
    bool batch_configured;
    bool mode_configured;
    bool option_configured;
    bool first_event_logged;
    bool als_nonzero_logged;
    int32_t is_sa;
    int64_t sampling_ns;
    int64_t report_ns;
    int32_t mode;
    uint32_t option;
};

pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_log_capped = false;
bool g_log_disabled_perm = false;

using VdiHiLogFn = int (*)(int, int, unsigned int, const char *, const char *, ...);
VdiHiLogFn g_vdi_hilog_fn = nullptr;
int g_vdi_hilog_probed = 0;
uint64_t g_vdi_hilog_last_ns = 0ULL;
uint32_t g_vdi_hilog_suppressed = 0U;

void VdiHiLogWarn(const char *fmt, ...) noexcept
{
    if (fmt == nullptr) {
        return;
    }
    const int saved_errno = errno;
    if (__atomic_load_n(&g_vdi_hilog_probed, __ATOMIC_ACQUIRE) == 0) {
        void *sym = ::dlsym(RTLD_DEFAULT, "HiLogPrint");
        VdiHiLogFn resolved = nullptr;
        if (sym != nullptr) {
            ::memcpy(&resolved, &sym, sizeof(sym));
        }
        __atomic_store_n(&g_vdi_hilog_fn, resolved, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vdi_hilog_probed, 1, __ATOMIC_RELEASE);
    }
    VdiHiLogFn fn = __atomic_load_n(&g_vdi_hilog_fn, __ATOMIC_RELAXED);
    if (fn == nullptr) {
        errno = saved_errno;
        return;
    }
    struct timespec ts {};
    uint64_t now_ns = 0ULL;
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        now_ns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }
    const uint64_t prev_ns = __atomic_load_n(&g_vdi_hilog_last_ns, __ATOMIC_RELAXED);
    if (now_ns != 0ULL && prev_ns != 0ULL && now_ns >= prev_ns && (now_ns - prev_ns) < 200000000ULL) {
        (void)__atomic_fetch_add(&g_vdi_hilog_suppressed, 1U, __ATOMIC_RELAXED);
        errno = saved_errno;
        return;
    }
    if (now_ns != 0ULL) {
        __atomic_store_n(&g_vdi_hilog_last_ns, now_ns, __ATOMIC_RELAXED);
    }
    char msg[320];
    va_list ap;
    va_start(ap, fmt);
    (void)::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    const uint32_t sup = __atomic_exchange_n(&g_vdi_hilog_suppressed, 0U, __ATOMIC_RELAXED);
    if (sup > 0U) {
        char out[384];
        (void)::snprintf(out, sizeof(out), "%s (suppressed=%u)", msg, static_cast<unsigned>(sup));
        (void)fn(3, 5, 0xD002700U, "DIJUN_SENSOR_VDI", "%{public}s", out);
    } else {
        (void)fn(3, 5, 0xD002700U, "DIJUN_SENSOR_VDI", "%{public}s", msg);
    }
    errno = saved_errno;
}

int OpenDiagLogFd() noexcept
{
    const char *env_path = ::getenv("DIJUN_SENSOR_VDI_LOG");
    if (env_path != nullptr && env_path[0] != '\0') {
        return ::open(env_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0644);
    }
    if (g_log_disabled_perm) {
        return -1;
    }
    int fd = ::open(kDefaultLogPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0 && (errno == EACCES || errno == EPERM || errno == EROFS)) {
        g_log_disabled_perm = true;
    }
    return fd;
}

static inline bool IsFiniteFloatVdi(float v) noexcept
{
    uint32_t u = 0U;
    ::memcpy(&u, &v, sizeof(u));
    return (u & 0x7F800000U) != 0x7F800000U;
}

void RotateVdiDiagLogIfCapped() noexcept
{
    ::pthread_mutex_lock(&g_log_mu);
    const char *env_path = ::getenv("DIJUN_SENSOR_VDI_LOG");
    const char *cand = (env_path != nullptr && env_path[0] != '\0') ? env_path : kDefaultLogPath;
    struct stat st {};
    if (::lstat(cand, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= kMaxLogBytes) {
        int fd = ::open(cand, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd >= 0) {
            ::close(fd);
        }
    }
    g_log_capped = false;
    g_log_disabled_perm = false;
    ::pthread_mutex_unlock(&g_log_mu);
}

void VdiDiagLog(const char *fmt, ...) noexcept
{
    ::pthread_mutex_lock(&g_log_mu);
    if (g_log_capped) {
        ::pthread_mutex_unlock(&g_log_mu);
        return;
    }
    int fd = OpenDiagLogFd();
    if (fd >= 0) {
        struct stat st {};
        if (::fstat(fd, &st) == 0 && st.st_size >= kMaxLogBytes) {
            const char cap_msg[] = "[sensor-vdi] capped=1 (128KiB limit reached)\n";
            (void)::write(fd, cap_msg, sizeof(cap_msg) - 1U);
            g_log_capped = true;
            ::close(fd);
            ::pthread_mutex_unlock(&g_log_mu);
            return;
        }
        struct timespec ts {};
        (void)::clock_gettime(CLOCK_BOOTTIME, &ts);
        char buf[512];
        int pfx = ::snprintf(buf, sizeof(buf), "[%lld.%06ld] ",
                             static_cast<long long>(ts.tv_sec),
                             static_cast<long>(ts.tv_nsec / 1000L));
        if (pfx < 0) {
            pfx = 0;
        } else if (static_cast<size_t>(pfx) >= sizeof(buf)) {
            pfx = static_cast<int>(sizeof(buf) - 1U);
        }
        va_list ap;
        va_start(ap, fmt);
        int body = ::vsnprintf(buf + pfx, sizeof(buf) - static_cast<size_t>(pfx), fmt, ap);
        va_end(ap);
        size_t total = static_cast<size_t>(pfx) + (body > 0 ? static_cast<size_t>(body) : 0U);
        if (total >= sizeof(buf) - 1U) {
            total = sizeof(buf) - 2U;
        }
        buf[total++] = '\n';
        (void)::write(fd, buf, total);
        ::close(fd);
    }
    ::pthread_mutex_unlock(&g_log_mu);
}

const char *ResolveSocketPath() noexcept
{
    const char *env_sock = ::getenv("DIJUN_SENSOR_SOCK");
    if (env_sock != nullptr && env_sock[0] != '\0') {
        return env_sock;
    }
    return DIJUN_SENSOR_SOCK_DEFAULT;
}

int ConnectSeqpacket() noexcept
{
    const char *sock_path = ResolveSocketPath();
    struct sockaddr_un addr {};
    size_t slen = ::strlen(sock_path);
    if (slen == 0U || slen >= sizeof(addr.sun_path)) {
        return -1;
    }
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    addr.sun_family = AF_UNIX;
    ::memcpy(addr.sun_path, sock_path, slen + 1U);
    if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    int rcvbuf = 262144;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    return fd;
}

bool SendPacket(int fd, uint16_t opcode, uint16_t flags, uint32_t seq_id,
                const void *payload, uint32_t payload_len) noexcept
{
    if (fd < 0 || payload_len > DIJUN_SENSOR_MAX_PAYLOAD) {
        return false;
    }
    struct dijun_sc_hdr24 hdr {};
    hdr.magic = DIJUN_SC_WIRE_MAGIC;
    hdr.version = DIJUN_SC_WIRE_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_SENSOR;
    hdr.fd_count = 0U;
    hdr.opcode = opcode;
    hdr.flags = flags;
    hdr.seq_id = seq_id;
    hdr.status = 0;
    hdr.payload_len = payload_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    int iovcnt = 1;
    if (payload != nullptr && payload_len > 0U) {
        iov[1].iov_base = const_cast<void *>(payload);
        iov[1].iov_len = payload_len;
        iovcnt = 2;
    }
    struct msghdr msg {};
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<size_t>(iovcnt);
    ssize_t expected = static_cast<ssize_t>(sizeof(hdr) + payload_len);
    ssize_t sent = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
    return sent == expected;
}

int64_t MonoMs() noexcept
{
    struct timespec ts {};
    (void)::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

bool RecvPacket(int fd, int timeout_ms, struct dijun_sc_hdr24 *out_hdr,
                uint8_t *out_buf, size_t out_cap) noexcept
{
    if (fd < 0 || out_hdr == nullptr) {
        return false;
    }
    if (timeout_ms >= 0) {
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1U, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0 || (pfd.revents & POLLIN) == 0) {
            return false;
        }
    }
    uint8_t frame[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD];
    ssize_t n = 0;
    do {
        n = ::recv(fd, frame, sizeof(frame), 0);
    } while (n < 0 && errno == EINTR);
    if (n < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) {
        return false;
    }
    ::memcpy(out_hdr, frame, sizeof(*out_hdr));
    if (out_hdr->magic != DIJUN_SC_WIRE_MAGIC ||
        out_hdr->version != DIJUN_SC_WIRE_VERSION ||
        out_hdr->subsys != DIJUN_SC_SUBSYS_SENSOR) {
        return false;
    }
    size_t plen = static_cast<size_t>(n) - sizeof(*out_hdr);
    if (out_hdr->payload_len != plen || plen > out_cap) {
        return false;
    }
    if (plen > 0U && out_buf != nullptr) {
        ::memcpy(out_buf, frame + sizeof(*out_hdr), plen);
    }
    return true;
}

/* Receive an expected RPC response frame matching (DIJUN_SC_FLAG_RSP, opcode, seq_id) (P1-17). */
bool RecvExpectedRsp(int fd, int timeout_ms, uint16_t expected_opcode, uint32_t expected_seq,
                     struct dijun_sc_hdr24 *out_hdr, uint8_t *out_buf, size_t out_cap,
                     bool skip_async_events) noexcept
{
    if (fd < 0 || out_hdr == nullptr) {
        return false;
    }
    const int64_t deadline_ms = MonoMs() + (timeout_ms > 0 ? timeout_ms : 1);
    uint8_t scratch[DIJUN_SENSOR_MAX_PAYLOAD];
    for (int iter = 0; iter < 64; ++iter) {
        int64_t rem = deadline_ms - MonoMs();
        if (rem <= 0) {
            return false;
        }
        struct dijun_sc_hdr24 hdr {};
        uint8_t *dst = skip_async_events ? scratch : out_buf;
        size_t cap = skip_async_events ? sizeof(scratch) : out_cap;
        if (!RecvPacket(fd, static_cast<int>(rem), &hdr, dst, cap)) {
            return false;
        }
        if (skip_async_events &&
            (((hdr.flags & DIJUN_SC_FLAG_EVENT) != 0U) || hdr.opcode == DIJUN_SENSOR_OP_EVENT)) {
            continue;
        }
        if ((hdr.flags & DIJUN_SC_FLAG_RSP) == 0U ||
            hdr.opcode != expected_opcode ||
            hdr.seq_id != expected_seq) {
            VdiDiagLog("wire-rsp-mismatch exp_op=0x%x exp_seq=%u got_op=0x%x got_flags=0x%x got_seq=%u",
                       expected_opcode, expected_seq, hdr.opcode, hdr.flags, hdr.seq_id);
            return false;
        }
        if (hdr.payload_len > out_cap || (hdr.payload_len > 0U && out_buf == nullptr)) {
            return false;
        }
        if (skip_async_events && hdr.payload_len > 0U) {
            ::memcpy(out_buf, scratch, hdr.payload_len);
        }
        *out_hdr = hdr;
        return true;
    }
    return false;
}

bool ReserveBytesNoThrow(std::vector<uint8_t> &vec, size_t len, const void *src) noexcept
{
    /* Avoid any exception/abort path by constructing via assign on small sensor payloads (<= 64 B) */
    const auto *p = static_cast<const uint8_t *>(src);
    vec.assign(p, p + len);
    return vec.size() == len;
}

int32_t GroupIdForSensor(int32_t sensor_id) noexcept
{
    /* Medical sensor group in OHOS HDI (groupId=1) is HEART_RATE(278) etc.; all others groupId=0 */
    if (sensor_id == 278) {
        return 1;
    }
    return 0;
}

class DijunSensorVdiImpl final : public ISensorInterfaceVdi {
private:
    static constexpr size_t kMaxDispatchers = 32U;

    struct ActiveDispatchEntry {
        pthread_t tid;
        ISensorCallbackVdi *ptr;
        uint64_t gen;
    };

    struct ReaderCtx {
        DijunSensorVdiImpl *owner;
        uint64_t reader_gen;
        int stop_efd;
        int stream_fd;
        uint64_t stream_gen;
        int stop_flag;
        pthread_t tid;
        ReaderCtx *next;
    };

public:
    DijunSensorVdiImpl() noexcept
        : ctrl_fd_(-1),
          seq_id_(1U),
          service_gen_(1ULL),
          ctrl_gen_(0ULL),
          reader_gen_seq_(0ULL),
          replay_needed_(false),
          active_reader_(nullptr),
          retired_readers_(nullptr),
          joiners_inflight_(0),
          state_count_(0U),
          has_cached_front_als_(false),
          front_als_reported_in_session_(false),
          als_enabled_(false),
          cached_front_lux_(18.0f),
          cached_front_cct_(5200.0f)
    {
        ::pthread_mutex_init(&ctrl_mu_, nullptr);
        ::pthread_cond_init(&joiners_cv_, nullptr);
        ::pthread_mutex_init(&cb_mu_, nullptr);
        ::pthread_cond_init(&cb_drain_cv_, nullptr);
        for (size_t g = 0U; g < 2U; ++g) {
            callbacks_[g] = nullptr;
            cb_gen_[g] = 1ULL;
            cb_dispatch_cnt_[g] = 0U;
        }
        for (size_t i = 0U; i < kMaxStates; ++i) {
            states_[i] = {};
        }
        for (size_t i = 0U; i < kCatalogCount && i < kMaxStates; ++i) {
            states_[i].sensor_id = kDijunSensors[i].sensor_id;
            states_[i].valid = true;
            states_[i].enabled = false;
            states_[i].batch_configured = false;
            states_[i].mode_configured = false;
            states_[i].option_configured = false;
            states_[i].first_event_logged = false;
            states_[i].als_nonzero_logged = false;
            states_[i].is_sa = 0;
            states_[i].sampling_ns = kDijunSensors[i].min_delay_ns > 0 ? kDijunSensors[i].min_delay_ns : 20000000LL;
            states_[i].report_ns = 0LL;
            states_[i].mode = DIJUN_SENSOR_MODE_REALTIME;
            states_[i].option = 0U;
            state_count_ = i + 1U;
        }
    }

    ~DijunSensorVdiImpl() override
    {
        ::pthread_mutex_lock(&cb_mu_);
        for (size_t g = 0U; g < 2U; ++g) {
            callbacks_[g] = nullptr;
            ++cb_gen_[g];
        }
        ::pthread_mutex_unlock(&cb_mu_);
        (void)ReconcileReaderState(false);
        ::pthread_mutex_lock(&ctrl_mu_);
        while (joiners_inflight_ > 0) {
            (void)::pthread_cond_wait(&joiners_cv_, &ctrl_mu_);
        }
        if (ctrl_fd_ >= 0) {
            ::close(ctrl_fd_);
            ctrl_fd_ = -1;
        }
        ::pthread_mutex_unlock(&ctrl_mu_);
        ::pthread_cond_destroy(&cb_drain_cv_);
        ::pthread_mutex_destroy(&cb_mu_);
        ::pthread_cond_destroy(&joiners_cv_);
        ::pthread_mutex_destroy(&ctrl_mu_);
    }

    int32_t Init() override
    {
        RotateVdiDiagLogIfCapped();
        VdiDiagLog("vdi-build=%s pid=%d uid=%u sock=%s default_catalog=%zu",
                   kVdiBuildTag, static_cast<int>(::getpid()),
                   static_cast<unsigned>(::getuid()), ResolveSocketPath(), kCatalogCount);
        ::pthread_mutex_lock(&ctrl_mu_);
        bool connected = EnsureCtrlLocked(nullptr);
        ::pthread_mutex_unlock(&ctrl_mu_);
        VdiDiagLog("Init completed bridge_connected=%d", connected ? 1 : 0);
        if (!connected) {
            VdiHiLogWarn("Init bridge disconnected (offline_fallback)");
        }
        return HDF_SUCCESS;
    }

    int32_t GetAllSensorInfo(std::vector<HdfSensorInformationVdi> &info) override
    {
        return PopulateSensorInfo(-1, info);
    }

    int32_t Enable(int32_t sensorId) override
    {
        ::pthread_mutex_lock(&ctrl_mu_);
        CachedSensorState *st = FindStateLocked(sensorId);
        if (st == nullptr) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            VdiDiagLog("Enable rejected unknown sensorId=%d", sensorId);
            VdiHiLogWarn("Enable rejected unknown sensorId=%d", sensorId);
            return HDF_ERR_INVALID_PARAM;
        }
        st->enabled = true;
        st->first_event_logged = false;
        bool emit_fallback_front_als = false;
        struct dijun_sensor_event_wire fallback_als {};
        if (sensorId == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
            als_enabled_ = true;
            front_als_reported_in_session_ = false;
        }
        struct dijun_sensor_enable_req req { sensorId, 1 };
        int32_t rc = CtrlRpcLocked(DIJUN_SENSOR_OP_ENABLE, &req, sizeof(req), nullptr, 0U);
        if (sensorId == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT && rc != HDF_SUCCESS && has_cached_front_als_) {
            struct timespec ts {};
            (void)::clock_gettime(CLOCK_BOOTTIME, &ts);
            fallback_als.sensor_id = DIJUN_OHOS_SENSOR_AMBIENT_LIGHT;
            fallback_als.version = 1;
            fallback_als.timestamp_ns = static_cast<int64_t>(ts.tv_sec) * 1000000000LL +
                                        static_cast<int64_t>(ts.tv_nsec);
            fallback_als.option = st->option;
            fallback_als.mode = st->mode;
            fallback_als.values[0] = cached_front_lux_;
            fallback_als.values[1] = cached_front_cct_;
            fallback_als.values[2] = 2.0f;
            fallback_als.data_len = 3U * sizeof(float);
            front_als_reported_in_session_ = true;
            emit_fallback_front_als = true;
        }
        ::pthread_mutex_unlock(&ctrl_mu_);
        if (emit_fallback_front_als) {
            DispatchSensorEvent(fallback_als);
        }
        VdiDiagLog("Enable sensorId=%d rpc_rc=%d cached_fallback=%d",
                   sensorId, rc, emit_fallback_front_als ? 1 : 0);
        /* Return HDF_SUCCESS even if sidecar will reconnect asynchronously */
        return HDF_SUCCESS;
    }

    int32_t Disable(int32_t sensorId) override
    {
        ::pthread_mutex_lock(&ctrl_mu_);
        CachedSensorState *st = FindStateLocked(sensorId);
        if (st == nullptr) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return HDF_ERR_INVALID_PARAM;
        }
        st->enabled = false;
        if (sensorId == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
            als_enabled_ = false;
            front_als_reported_in_session_ = false;
        }
        struct dijun_sensor_enable_req req { sensorId, 0 };
        int32_t rc = CtrlRpcLocked(DIJUN_SENSOR_OP_ENABLE, &req, sizeof(req), nullptr, 0U);
        ::pthread_mutex_unlock(&ctrl_mu_);
        VdiDiagLog("Disable sensorId=%d rpc_rc=%d", sensorId, rc);
        return HDF_SUCCESS;
    }

    int32_t SetBatch(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetBatchCommon(sensorId, samplingInterval, reportInterval, 0);
    }

    int32_t SetMode(int32_t sensorId, int32_t mode) override
    {
        ::pthread_mutex_lock(&ctrl_mu_);
        CachedSensorState *st = FindStateLocked(sensorId);
        if (st == nullptr) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return HDF_ERR_INVALID_PARAM;
        }
        st->mode = mode;
        st->mode_configured = true;
        struct dijun_sensor_mode_req req { sensorId, mode };
        (void)CtrlRpcLocked(DIJUN_SENSOR_OP_SET_MODE, &req, sizeof(req), nullptr, 0U);
        ::pthread_mutex_unlock(&ctrl_mu_);
        return HDF_SUCCESS;
    }

    int32_t SetOption(int32_t sensorId, uint32_t option) override
    {
        ::pthread_mutex_lock(&ctrl_mu_);
        CachedSensorState *st = FindStateLocked(sensorId);
        if (st == nullptr) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return HDF_ERR_INVALID_PARAM;
        }
        st->option = option;
        st->option_configured = true;
        struct dijun_sensor_option_req req { sensorId, option };
        (void)CtrlRpcLocked(DIJUN_SENSOR_OP_SET_OPTION, &req, sizeof(req), nullptr, 0U);
        ::pthread_mutex_unlock(&ctrl_mu_);
        return HDF_SUCCESS;
    }

    void WaitDrainCallbackLocked(int32_t groupId, const ISensorCallbackVdi *target_ptr,
                                 uint64_t target_gen, bool match_gen) noexcept
    {
        const pthread_t self = ::pthread_self();
        for (;;) {
            bool busy_other = false;
            for (size_t i = 0U; i < cb_dispatch_cnt_[groupId]; ++i) {
                const ActiveDispatchEntry &e = cb_dispatch_entries_[groupId][i];
                if (::pthread_equal(e.tid, self) != 0) {
                    continue;
                }
                if ((target_ptr != nullptr && e.ptr == target_ptr) ||
                    (match_gen && e.gen == target_gen)) {
                    busy_other = true;
                    break;
                }
            }
            if (!busy_other) {
                break;
            }
            (void)::pthread_cond_wait(&cb_drain_cv_, &cb_mu_);
        }
    }

    int32_t Register(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) override
    {
        if (groupId < 0 || groupId > 1 || callbackObj == nullptr) {
            return HDF_ERR_INVALID_PARAM;
        }
        ISensorCallbackVdi *old_ptr = nullptr;
        uint64_t old_gen = 0ULL;
        uint64_t new_gen = 0ULL;
        ::pthread_mutex_lock(&cb_mu_);
        old_ptr = callbacks_[groupId].GetRefPtr();
        old_gen = cb_gen_[groupId];
        if (old_ptr != callbackObj.GetRefPtr()) {
            callbacks_[groupId] = callbackObj;
            new_gen = ++cb_gen_[groupId];
            if (old_ptr != nullptr) {
                /* P1-18: Direct rebind drains any other-thread in-flight calls to old callback
                 * without deadlocking self-reentrant rebinds or starving on new callback traffic. */
                WaitDrainCallbackLocked(groupId, old_ptr, old_gen, true);
            }
        } else {
            new_gen = old_gen;
        }
        ::pthread_mutex_unlock(&cb_mu_);
        if (!ReconcileReaderState(true)) {
            ::pthread_mutex_lock(&cb_mu_);
            if (callbacks_[groupId].GetRefPtr() == callbackObj.GetRefPtr() &&
                cb_gen_[groupId] == new_gen) {
                callbacks_[groupId] = nullptr;
                ++cb_gen_[groupId];
            }
            ::pthread_mutex_unlock(&cb_mu_);
            (void)ReconcileReaderState(false);
            return HDF_FAILURE;
        }
        VdiDiagLog("Register groupId=%d gen=%llu ok", groupId,
                   static_cast<unsigned long long>(new_gen));
        return HDF_SUCCESS;
    }

    int32_t Unregister(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) override
    {
        if (groupId < 0 || groupId > 1 || callbackObj == nullptr) {
            return HDF_ERR_INVALID_PARAM;
        }
        bool matched = false;
        bool was_empty = false;
        bool any_left = false;
        ::pthread_mutex_lock(&cb_mu_);
        ISensorCallbackVdi *cur_ptr = callbacks_[groupId].GetRefPtr();
        if (cur_ptr == nullptr) {
            was_empty = true;
            /* Ensure any lingering in-flight call on this target pointer from another thread finishes */
            WaitDrainCallbackLocked(groupId, callbackObj.GetRefPtr(), 0ULL, false);
        } else if (cur_ptr != callbackObj.GetRefPtr()) {
            /* P1-18: Reject stale-object late Unregister so it can NEVER clear a newer callback.
             * Still drain any lingering other-thread dispatch to the stale pointer for safe caller free. */
            WaitDrainCallbackLocked(groupId, callbackObj.GetRefPtr(), 0ULL, false);
        } else {
            matched = true;
            const uint64_t old_gen = cb_gen_[groupId];
            callbacks_[groupId] = nullptr;
            ++cb_gen_[groupId];
            WaitDrainCallbackLocked(groupId, cur_ptr, old_gen, true);
        }
        any_left = (callbacks_[0] != nullptr || callbacks_[1] != nullptr);
        ::pthread_mutex_unlock(&cb_mu_);

        /* Always reconcile reader under unified ctrl_mu_ -> cb_mu_ lock: never stops reader if
         * a concurrent Register() has already installed a new callback! */
        (void)ReconcileReaderState(false);
        if (!matched && !was_empty) {
            VdiDiagLog("Unregister groupId=%d rejected stale callbackObj (any_left=%d)",
                       groupId, any_left ? 1 : 0);
            return HDF_ERR_INVALID_PARAM;
        }
        VdiDiagLog("Unregister groupId=%d matched=%d any_left=%d",
                   groupId, matched ? 1 : 0, any_left ? 1 : 0);
        return HDF_SUCCESS;
    }

    int32_t SetSaBatch(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetBatchCommon(sensorId, samplingInterval, reportInterval, 1);
    }

    int32_t GetDeviceSensorInfo(int32_t deviceId, std::vector<HdfSensorInformationVdi> &info) override
    {
        if (deviceId != -1 && deviceId != 0) {
            info.clear();
            return HDF_SUCCESS;
        }
        return PopulateSensorInfo(deviceId, info);
    }

    int32_t GetSdcSensorInfo(std::vector<SdcSensorInfoVdi> &sdcSensorInfo) override
    {
        sdcSensorInfo.clear();
        return HDF_SUCCESS;
    }

    int32_t Enable(SensorHandle sensorHandle) override
    {
        return Enable(sensorHandle.sensorType);
    }

    int32_t Disable(SensorHandle sensorHandle) override
    {
        return Disable(sensorHandle.sensorType);
    }

    int32_t SetBatch(SensorHandle sensorHandle, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetBatch(sensorHandle.sensorType, samplingInterval, reportInterval);
    }

    int32_t SetMode(SensorHandle sensorHandle, int32_t mode) override
    {
        return SetMode(sensorHandle.sensorType, mode);
    }

    int32_t SetOption(SensorHandle sensorHandle, uint32_t option) override
    {
        return SetOption(sensorHandle.sensorType, option);
    }

    int32_t RegSensorPlugCallBack(const sptr<ISensorPlugCallbackVdi> &callbackObj) override
    {
        (void)callbackObj;
        return HDF_SUCCESS;
    }

    int32_t UnRegSensorPlugCallBack(const sptr<ISensorPlugCallbackVdi> &callbackObj) override
    {
        (void)callbackObj;
        return HDF_SUCCESS;
    }

    int32_t SetSaBatch(SensorHandle sensorHandle, int64_t samplingInterval, int64_t reportInterval) override
    {
        return SetSaBatch(sensorHandle.sensorType, samplingInterval, reportInterval);
    }

private:
    CachedSensorState *FindStateLocked(int32_t sensor_id) noexcept
    {
        for (size_t i = 0U; i < state_count_; ++i) {
            if (states_[i].valid && states_[i].sensor_id == sensor_id) {
                return &states_[i];
            }
        }
        return nullptr;
    }

    void EnsureStateRegisteredLocked(int32_t sensor_id, int64_t min_delay_ns) noexcept
    {
        if (sensor_id <= 0 || sensor_id == DIJUN_OHOS_SENSOR_HALL || FindStateLocked(sensor_id) != nullptr) {
            return;
        }
        if (state_count_ >= kMaxStates) {
            return;
        }
        CachedSensorState &st = states_[state_count_++];
        st = {};
        st.sensor_id = sensor_id;
        st.valid = true;
        st.sampling_ns = min_delay_ns > 0 ? min_delay_ns : 20000000LL;
        st.mode = DIJUN_SENSOR_MODE_REALTIME;
    }

    int32_t SetBatchCommon(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval, int32_t is_sa) noexcept
    {
        if (samplingInterval < 0 || reportInterval < 0) {
            return HDF_ERR_INVALID_PARAM;
        }
        ::pthread_mutex_lock(&ctrl_mu_);
        CachedSensorState *st = FindStateLocked(sensorId);
        if (st == nullptr) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return HDF_ERR_INVALID_PARAM;
        }
        int64_t req_ns = samplingInterval > 0 ? samplingInterval : 20000000LL;
        st->sampling_ns = req_ns;
        st->report_ns = reportInterval;
        st->is_sa = is_sa;
        st->batch_configured = true;
        struct dijun_sensor_batch_req req { sensorId, is_sa, req_ns, reportInterval };
        int32_t rc = CtrlRpcLocked(DIJUN_SENSOR_OP_SET_BATCH, &req, sizeof(req), nullptr, 0U);
        ::pthread_mutex_unlock(&ctrl_mu_);
        VdiDiagLog("SetBatch sensorId=%d req_ns=%lld report_ns=%lld sa=%d rpc_rc=%d",
                   sensorId, static_cast<long long>(req_ns),
                   static_cast<long long>(reportInterval), is_sa, rc);
        return HDF_SUCCESS;
    }

    uint32_t NextSeqLocked() noexcept
    {
        uint32_t s = seq_id_++;
        if (s == 0U) {
            s = seq_id_++;
        }
        return s;
    }

    /* Unified service-generation invalidation (P1-17): invalidates BOTH ctrl and stream connections
     * together so bridge restarts never leave a stale half-open control/data pair. */
    void InvalidateBridgeConnectionsLocked(ReaderCtx *caller_reader) noexcept
    {
        ++service_gen_;
        if (service_gen_ == 0ULL) {
            service_gen_ = 1ULL;
        }
        replay_needed_ = true;
        if (ctrl_fd_ >= 0) {
            ::close(ctrl_fd_);
            ctrl_fd_ = -1;
        }
        ctrl_gen_ = 0ULL;
        if (caller_reader != nullptr) {
            caller_reader->stream_gen = 0ULL;
            if (caller_reader->stream_fd >= 0) {
                ::close(caller_reader->stream_fd);
                caller_reader->stream_fd = -1;
            }
        }
        if (active_reader_ != nullptr && active_reader_ != caller_reader) {
            active_reader_->stream_gen = 0ULL;
            if (active_reader_->stream_fd >= 0) {
                (void)::shutdown(active_reader_->stream_fd, SHUT_RDWR);
            }
        }
    }

    int32_t PopulateSensorInfo(int32_t dev_id, std::vector<HdfSensorInformationVdi> &info) noexcept
    {
        info.clear();
        struct dijun_sensor_meta_wire wire_list[kMaxStates] {};
        size_t got_count = 0U;

        ::pthread_mutex_lock(&ctrl_mu_);
        struct dijun_sc_hdr24 rsp_hdr {};
        for (int attempt = 0; attempt < 2 && got_count == 0U; ++attempt) {
            if (!EnsureCtrlLocked(nullptr)) {
                break;
            }
            uint32_t sid = NextSeqLocked();
            if (SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_GET_SENSORS, DIJUN_SC_FLAG_REQ, sid, nullptr, 0U) &&
                RecvExpectedRsp(ctrl_fd_, 300, DIJUN_SENSOR_OP_GET_SENSORS, sid, &rsp_hdr,
                                reinterpret_cast<uint8_t *>(wire_list), sizeof(wire_list), false) &&
                rsp_hdr.status == 0 &&
                (rsp_hdr.payload_len % sizeof(struct dijun_sensor_meta_wire)) == 0U) {
                got_count = rsp_hdr.payload_len / sizeof(struct dijun_sensor_meta_wire);
                if (got_count > kMaxStates) {
                    got_count = kMaxStates;
                }
                for (size_t i = 0U; i < got_count; ++i) {
                    EnsureStateRegisteredLocked(wire_list[i].sensor_id, wire_list[i].min_delay_ns);
                }
                break;
            }
            InvalidateBridgeConnectionsLocked(nullptr);
        }
        ::pthread_mutex_unlock(&ctrl_mu_);

        if (got_count > 0U) {
            info.reserve(got_count);
            for (size_t i = 0U; i < got_count; ++i) {
                const auto &w = wire_list[i];
                if (w.sensor_id == DIJUN_OHOS_SENSOR_HALL || w.sensor_type_id == DIJUN_OHOS_SENSOR_HALL) {
                    continue;
                }
                HdfSensorInformationVdi item {};
                item.sensorName.assign(w.sensor_name);
                item.vendorName.assign(w.vendor_name);
                item.firmwareVersion.assign(w.firmware_ver);
                item.hardwareVersion.assign(w.hardware_ver);
                item.sensorTypeId = w.sensor_type_id;
                item.sensorId = w.sensor_id;
                item.deviceSensorInfo = {dev_id, w.sensor_type_id, 0, 1};
                item.maxRange = w.max_range;
                item.accuracy = w.accuracy;
                item.power = w.power;
                item.minDelay = w.min_delay_ns;
                item.maxDelay = w.max_delay_ns;
                item.fifoMaxEventCount = w.fifo_max_events;
                item.isMockSensor = (w.is_mock != 0U);
                info.push_back(item);
            }
            VdiDiagLog("GetAllSensorInfo source=bridge count=%zu", info.size());
            return HDF_SUCCESS;
        }

        /* Offline fallback catalog so sensor_host boots cleanly even before sidecar starts */
        VdiDiagLog("GetAllSensorInfo source=offline_fallback count=%zu", kCatalogCount);
        info.reserve(kCatalogCount);
        for (size_t i = 0U; i < kCatalogCount; ++i) {
            const auto &s = kDijunSensors[i];
            HdfSensorInformationVdi item {};
            item.sensorName.assign(s.name);
            item.vendorName.assign(s.vendor);
            item.firmwareVersion.assign(s.fw_ver);
            item.hardwareVersion.assign(s.hw_ver);
            item.sensorTypeId = s.sensor_id;
            item.sensorId = s.sensor_id;
            item.deviceSensorInfo = {dev_id, s.sensor_id, 0, 1};
            item.maxRange = s.max_range;
            item.accuracy = s.accuracy;
            item.power = s.power_ma;
            item.minDelay = s.min_delay_ns;
            item.maxDelay = s.max_delay_ns;
            item.fifoMaxEventCount = s.fifo_max;
            item.isMockSensor = false;
            info.push_back(item);
        }
        return HDF_SUCCESS;
    }

    bool EnsureCtrlLocked(ReaderCtx *caller_reader) noexcept
    {
        if (ctrl_fd_ >= 0 && ctrl_gen_ == service_gen_ && !replay_needed_) {
            return true;
        }
        if (ctrl_fd_ >= 0 && ctrl_gen_ != service_gen_) {
            ::close(ctrl_fd_);
            ctrl_fd_ = -1;
            ctrl_gen_ = 0ULL;
            replay_needed_ = true;
        }
        if (ctrl_fd_ < 0) {
            ctrl_fd_ = ConnectSeqpacket();
            if (ctrl_fd_ < 0) {
                return false;
            }
            struct dijun_sc_hdr24 rsp_hdr {};
            struct dijun_sensor_hello_rsp hello {};
            uint32_t sid = NextSeqLocked();
            if (!SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_HELLO, DIJUN_SC_FLAG_REQ, sid, nullptr, 0U) ||
                !RecvExpectedRsp(ctrl_fd_, 300, DIJUN_SENSOR_OP_HELLO, sid, &rsp_hdr,
                                 reinterpret_cast<uint8_t *>(&hello), sizeof(hello), false) ||
                rsp_hdr.status != 0 ||
                (rsp_hdr.payload_len != 0U && rsp_hdr.payload_len != sizeof(hello))) {
                InvalidateBridgeConnectionsLocked(caller_reader);
                return false;
            }
            ctrl_gen_ = service_gen_;
            replay_needed_ = true;
            VdiDiagLog("Bridge HELLO gen=%llu backend=%u sensors=%u build=%.55s",
                       static_cast<unsigned long long>(service_gen_),
                       hello.backend_kind, hello.sensor_count, hello.build_tag);
        }
        if (replay_needed_) {
            if (!ReplayCachedStateLocked()) {
                InvalidateBridgeConnectionsLocked(caller_reader);
                return false;
            }
            replay_needed_ = false;
        }
        return true;
    }

    bool ReplayOneCmdLocked(uint16_t opcode, const void *req, uint32_t req_len) noexcept
    {
        if (ctrl_fd_ < 0) {
            return false;
        }
        struct dijun_sc_hdr24 rsp {};
        uint32_t sid = NextSeqLocked();
        if (!SendPacket(ctrl_fd_, opcode, DIJUN_SC_FLAG_REQ, sid, req, req_len)) {
            return false;
        }
        if (!RecvExpectedRsp(ctrl_fd_, 300, opcode, sid, &rsp, nullptr, 0U, false)) {
            return false;
        }
        return rsp.status == 0;
    }

    bool ReplayCachedStateLocked() noexcept
    {
        if (ctrl_fd_ < 0) {
            return false;
        }
        for (size_t i = 0U; i < state_count_; ++i) {
            const auto &st = states_[i];
            if (!st.valid) {
                continue;
            }
            if (!st.enabled && !st.batch_configured && !st.mode_configured && !st.option_configured) {
                continue;
            }
            if (st.mode_configured || st.mode != DIJUN_SENSOR_MODE_REALTIME) {
                struct dijun_sensor_mode_req mreq { st.sensor_id, st.mode };
                if (!ReplayOneCmdLocked(DIJUN_SENSOR_OP_SET_MODE, &mreq, sizeof(mreq))) {
                    return false;
                }
            }
            if (st.option_configured || st.option != 0U) {
                struct dijun_sensor_option_req oreq { st.sensor_id, st.option };
                if (!ReplayOneCmdLocked(DIJUN_SENSOR_OP_SET_OPTION, &oreq, sizeof(oreq))) {
                    return false;
                }
            }
            if (st.enabled || st.batch_configured) {
                struct dijun_sensor_batch_req breq { st.sensor_id, st.is_sa, st.sampling_ns, st.report_ns };
                if (!ReplayOneCmdLocked(DIJUN_SENSOR_OP_SET_BATCH, &breq, sizeof(breq))) {
                    return false;
                }
            }
            if (st.enabled) {
                struct dijun_sensor_enable_req ereq { st.sensor_id, 1 };
                if (!ReplayOneCmdLocked(DIJUN_SENSOR_OP_ENABLE, &ereq, sizeof(ereq))) {
                    return false;
                }
            }
        }
        return true;
    }

    int32_t CtrlRpcLocked(uint16_t opcode, const void *req, uint32_t req_len,
                          void *rsp_payload, size_t rsp_cap) noexcept
    {
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!EnsureCtrlLocked(nullptr)) {
                return HDF_FAILURE;
            }
            uint32_t sid = NextSeqLocked();
            struct dijun_sc_hdr24 rsp_hdr {};
            if (SendPacket(ctrl_fd_, opcode, DIJUN_SC_FLAG_REQ, sid, req, req_len) &&
                RecvExpectedRsp(ctrl_fd_, 300, opcode, sid, &rsp_hdr,
                                static_cast<uint8_t *>(rsp_payload), rsp_cap, false)) {
                return rsp_hdr.status == 0 ? HDF_SUCCESS : rsp_hdr.status;
            }
            InvalidateBridgeConnectionsLocked(nullptr);
        }
        return HDF_FAILURE;
    }

    static void JoinAndDestroyReaders(ReaderCtx *list) noexcept
    {
        /* Exclusive ownership: every ReaderCtx in `list` was detached under ctrl_mu_ and signaled
         * before unlock; only this single owner joins and closes its FDs after the thread exits. */
        while (list != nullptr) {
            ReaderCtx *cur = list;
            list = cur->next;
            (void)::pthread_join(cur->tid, nullptr);
            if (cur->stream_fd >= 0) {
                ::close(cur->stream_fd);
                cur->stream_fd = -1;
            }
            if (cur->stop_efd >= 0) {
                ::close(cur->stop_efd);
                cur->stop_efd = -1;
            }
            delete cur;
        }
    }

    static void SignalReaderLocked(ReaderCtx *ctx) noexcept
    {
        /* Caller MUST hold ctrl_mu_; stop_efd is EFD_NONBLOCK and cannot be closed until after
         * pthread_join by the unique owner that detaches ctx under ctrl_mu_. */
        __atomic_store_n(&ctx->stop_flag, 1, __ATOMIC_RELEASE);
        if (ctx->stream_fd >= 0) {
            (void)::shutdown(ctx->stream_fd, SHUT_RDWR);
        }
        if (ctx->stop_efd >= 0) {
            uint64_t one = 1U;
            (void)::write(ctx->stop_efd, &one, sizeof(one));
        }
    }

    bool ReconcileReaderState(bool allow_start) noexcept
    {
        const pthread_t self = ::pthread_self();
        ReaderCtx *to_join = nullptr;
        bool ok = true;

        ::pthread_mutex_lock(&ctrl_mu_);
        ::pthread_mutex_lock(&cb_mu_);
        const bool has_any_cb = (callbacks_[0] != nullptr || callbacks_[1] != nullptr);
        ::pthread_mutex_unlock(&cb_mu_);

        if (has_any_cb) {
            if (active_reader_ == nullptr && allow_start) {
                auto *ctx = new (std::nothrow) ReaderCtx {};
                if (ctx == nullptr) {
                    ok = false;
                } else {
                    ctx->owner = this;
                    ctx->reader_gen = ++reader_gen_seq_;
                    ctx->stop_efd = ::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
                    ctx->stream_fd = -1;
                    ctx->stream_gen = 0ULL;
                    ctx->stop_flag = 0;
                    ctx->next = nullptr;
                    if (ctx->stop_efd < 0) {
                        delete ctx;
                        ok = false;
                    } else if (::pthread_create(&ctx->tid, nullptr,
                                                &DijunSensorVdiImpl::ReaderThreadEntry, ctx) != 0) {
                        ::close(ctx->stop_efd);
                        delete ctx;
                        ok = false;
                    } else {
                        active_reader_ = ctx;
                    }
                }
            }
        } else if (active_reader_ != nullptr) {
            ReaderCtx *ctx = active_reader_;
            active_reader_ = nullptr;
            const bool is_self = (::pthread_equal(self, ctx->tid) != 0);
            if (!is_self) {
                SignalReaderLocked(ctx);
                ctx->next = to_join;
                to_join = ctx;
            } else {
                __atomic_store_n(&ctx->stop_flag, 1, __ATOMIC_RELEASE);
                ctx->next = retired_readers_;
                retired_readers_ = ctx;
            }
        }

        ReaderCtx **pp = &retired_readers_;
        while (*pp != nullptr) {
            ReaderCtx *cur = *pp;
            if (::pthread_equal(self, cur->tid) != 0) {
                pp = &cur->next;
                continue;
            }
            *pp = cur->next;
            SignalReaderLocked(cur);
            cur->next = to_join;
            to_join = cur;
        }
        if (to_join != nullptr) {
            ++joiners_inflight_;
        }
        ::pthread_mutex_unlock(&ctrl_mu_);

        if (to_join != nullptr) {
            JoinAndDestroyReaders(to_join);
            ::pthread_mutex_lock(&ctrl_mu_);
            --joiners_inflight_;
            if (joiners_inflight_ == 0) {
                ::pthread_cond_broadcast(&joiners_cv_);
            }
            ::pthread_mutex_unlock(&ctrl_mu_);
        }
        return ok;
    }

    static void *ReaderThreadEntry(void *arg) noexcept
    {
        auto *ctx = static_cast<ReaderCtx *>(arg);
        ctx->owner->ReaderLoop(ctx);
        return nullptr;
    }

    void ReaderLoop(ReaderCtx *ctx) noexcept
    {
        uint8_t payload_buf[DIJUN_SENSOR_MAX_PAYLOAD];
        const int efd = ctx->stop_efd;
        while (__atomic_load_n(&ctx->stop_flag, __ATOMIC_ACQUIRE) == 0) {
            int sfd = -1;
            ::pthread_mutex_lock(&ctrl_mu_);
            if (__atomic_load_n(&ctx->stop_flag, __ATOMIC_ACQUIRE) != 0) {
                ::pthread_mutex_unlock(&ctrl_mu_);
                break;
            }
            if (ctx->stream_fd >= 0 && ctx->stream_gen != service_gen_) {
                ::close(ctx->stream_fd);
                ctx->stream_fd = -1;
                ctx->stream_gen = 0ULL;
            }
            if (ctx->stream_fd < 0) {
                ctx->stream_fd = ConnectSeqpacket();
                if (ctx->stream_fd >= 0) {
                    struct dijun_sensor_subscribe_req sreq { 1, 0 };
                    struct dijun_sc_hdr24 srsp {};
                    uint32_t sub_seq = NextSeqLocked();
                    if (!SendPacket(ctx->stream_fd, DIJUN_SENSOR_OP_SUBSCRIBE, DIJUN_SC_FLAG_ASYNC,
                                    sub_seq, &sreq, sizeof(sreq)) ||
                        !RecvExpectedRsp(ctx->stream_fd, 300, DIJUN_SENSOR_OP_SUBSCRIBE, sub_seq,
                                         &srsp, nullptr, 0U, true) ||
                        srsp.status != 0) {
                        InvalidateBridgeConnectionsLocked(ctx);
                    } else {
                        ctx->stream_gen = service_gen_;
                        if (!EnsureCtrlLocked(ctx)) {
                            InvalidateBridgeConnectionsLocked(ctx);
                        }
                    }
                }
            }
            sfd = ctx->stream_fd;
            ::pthread_mutex_unlock(&ctrl_mu_);

            if (efd < 0) {
                break;
            }
            if (sfd < 0) {
                struct pollfd wait_stop {};
                wait_stop.fd = efd;
                wait_stop.events = POLLIN;
                (void)::poll(&wait_stop, 1U, 50);
                continue;
            }

            struct pollfd pfds[2] {};
            pfds[0].fd = efd;
            pfds[0].events = POLLIN;
            pfds[1].fd = sfd;
            pfds[1].events = POLLIN | POLLHUP | POLLERR;

            int prc = ::poll(pfds, 2U, 500);
            if (prc <= 0) {
                continue;
            }
            if ((pfds[0].revents & POLLIN) != 0 ||
                __atomic_load_n(&ctx->stop_flag, __ATOMIC_ACQUIRE) != 0) {
                break;
            }
            if ((pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 && (pfds[1].revents & POLLIN) == 0) {
                ::pthread_mutex_lock(&ctrl_mu_);
                InvalidateBridgeConnectionsLocked(ctx);
                ::pthread_mutex_unlock(&ctrl_mu_);
                continue;
            }
            if ((pfds[1].revents & POLLIN) != 0) {
                for (int burst = 0; burst < 64 && __atomic_load_n(&ctx->stop_flag, __ATOMIC_ACQUIRE) == 0; ++burst) {
                    struct dijun_sc_hdr24 hdr {};
                    if (burst > 0) {
                        struct pollfd peek { sfd, POLLIN, 0 };
                        if (::poll(&peek, 1U, 0) <= 0 || (peek.revents & POLLIN) == 0) {
                            break;
                        }
                    }
                    if (!RecvPacket(sfd, 0, &hdr, payload_buf, sizeof(payload_buf))) {
                        ::pthread_mutex_lock(&ctrl_mu_);
                        if (__atomic_load_n(&ctx->stop_flag, __ATOMIC_ACQUIRE) == 0) {
                            InvalidateBridgeConnectionsLocked(ctx);
                        }
                        ::pthread_mutex_unlock(&ctrl_mu_);
                        break;
                    }
                    if (hdr.opcode == DIJUN_SENSOR_OP_EVENT &&
                        hdr.payload_len == sizeof(struct dijun_sensor_event_wire)) {
                        struct dijun_sensor_event_wire ev_wire {};
                        ::memcpy(&ev_wire, payload_buf, sizeof(ev_wire));
                        DispatchSensorEvent(ev_wire);
                    }
                }
            }
        }
        ::pthread_mutex_lock(&ctrl_mu_);
        if (ctx->stream_fd >= 0) {
            ::close(ctx->stream_fd);
            ctx->stream_fd = -1;
        }
        ctx->stream_gen = 0ULL;
        ::pthread_mutex_unlock(&ctrl_mu_);
    }

    void MaybeLogSampleEvent(const struct dijun_sensor_event_wire &w) noexcept
    {
        bool log_first = false;
        bool log_als_nz = false;
        ::pthread_mutex_lock(&ctrl_mu_);
        CachedSensorState *st = FindStateLocked(w.sensor_id);
        if (st != nullptr) {
            if (!st->first_event_logged) {
                if (w.sensor_id != DIJUN_OHOS_SENSOR_BAROMETER || w.values[0] >= 200.0f) {
                    st->first_event_logged = true;
                    log_first = true;
                }
            }
            if (w.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT &&
                !st->als_nonzero_logged &&
                IsFiniteFloatVdi(w.values[0]) && w.values[0] >= 0.01f) {
                st->als_nonzero_logged = true;
                log_als_nz = true;
            }
        }
        ::pthread_mutex_unlock(&ctrl_mu_);

        if (log_first) {
            VdiDiagLog("first-event id=%d len=%u v=(%.4f,%.4f,%.4f,%.4f)",
                       w.sensor_id, w.data_len,
                       w.values[0], w.values[1], w.values[2], w.values[3]);
        }
        if (log_als_nz) {
            VdiDiagLog("als-nonzero lux=%.4f cct=%.1f conf=%.1f",
                       w.values[0], w.values[1], w.values[2]);
        }
    }

    void DispatchSensorEvent(const struct dijun_sensor_event_wire &w) noexcept
    {
        if (w.sensor_id == DIJUN_OHOS_SENSOR_HALL) {
            return;
        }
        struct dijun_sensor_event_wire norm = w;
        if (norm.sensor_id == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT && norm.data_len >= sizeof(float)) {
            ::pthread_mutex_lock(&ctrl_mu_);
            if (norm.values[0] >= 0.0f) {
                has_cached_front_als_ = true;
                cached_front_lux_ = norm.values[0];
                if (norm.data_len >= 2U * sizeof(float) && norm.values[1] >= 1000.0f && norm.values[1] <= 25000.0f) {
                    cached_front_cct_ = norm.values[1];
                }
            }
            front_als_reported_in_session_ = true;
            ::pthread_mutex_unlock(&ctrl_mu_);
        } else if (norm.sensor_id == DIJUN_OHOS_SENSOR_COLOR) {
            /* Strictly forbid COLOR(14)/backLux from initializing powermgr before front ALS(5) reports */
            bool drop_premature_color = false;
            ::pthread_mutex_lock(&ctrl_mu_);
            if (als_enabled_ && !front_als_reported_in_session_) {
                drop_premature_color = true;
            }
            ::pthread_mutex_unlock(&ctrl_mu_);
            if (drop_premature_color) {
                return;
            }
        }
        if (norm.sensor_id == DIJUN_OHOS_SENSOR_PROXIMITY) {
            /* Enforce exact .115 libpowermgrservice.z.so:0xb2b38 proximity ABI:
             * 4B float, truncated int 0=NEAR (OnClose), 5=FAR (OnAway). */
            const bool is_near = (norm.values[0] >= 0.0f && norm.values[0] < 2.5f);
            norm.values[0] = is_near ? 0.0f : 5.0f;
            norm.data_len = sizeof(float);
            VdiDiagLog("prox-vdi-evt near=%d val=%.1f dataLen=%u",
                       is_near ? 1 : 0, norm.values[0], norm.data_len);
        }
        size_t byte_len = norm.data_len;
        if (byte_len == 0U || byte_len > sizeof(norm.values)) {
            return;
        }
        MaybeLogSampleEvent(norm);

        HdfSensorEventsVdi ev {};
        ev.sensorId = norm.sensor_id;
        ev.deviceSensorInfo = {-1, norm.sensor_id, 0, 1};
        ev.version = norm.version;
        ev.timestamp = norm.timestamp_ns;
        ev.option = norm.option;
        ev.mode = norm.mode;
        if (!ReserveBytesNoThrow(ev.data, byte_len, norm.values)) {
            return;
        }
        ev.dataLen = static_cast<uint32_t>(byte_len);

        const int32_t gid = GroupIdForSensor(norm.sensor_id);
        int32_t slot = gid;
        sptr<ISensorCallbackVdi> cb_snap;
        uint64_t snap_gen = 0ULL;
        const pthread_t self = ::pthread_self();
        ::pthread_mutex_lock(&cb_mu_);
        cb_snap = callbacks_[slot];
        snap_gen = cb_gen_[slot];
        if (cb_snap == nullptr && slot != 0) {
            slot = 0;
            cb_snap = callbacks_[0];
            snap_gen = cb_gen_[0];
        }
        bool tracked = false;
        if (cb_snap != nullptr) {
            if (cb_dispatch_cnt_[slot] < kMaxDispatchers) {
                cb_dispatch_entries_[slot][cb_dispatch_cnt_[slot]++] = {
                    self, cb_snap.GetRefPtr(), snap_gen
                };
                tracked = true;
            } else {
                /* Do not dispatch untracked bare pointer when table is saturated */
                cb_snap = nullptr;
            }
        }
        ::pthread_mutex_unlock(&cb_mu_);

        if (cb_snap != nullptr && tracked) {
            (void)cb_snap->OnDataEventVdi(ev);
            ::pthread_mutex_lock(&cb_mu_);
            for (size_t i = 0U; i < cb_dispatch_cnt_[slot]; ++i) {
                const ActiveDispatchEntry &e = cb_dispatch_entries_[slot][i];
                if (::pthread_equal(e.tid, self) != 0 &&
                    e.ptr == cb_snap.GetRefPtr() &&
                    e.gen == snap_gen) {
                    cb_dispatch_entries_[slot][i] =
                        cb_dispatch_entries_[slot][cb_dispatch_cnt_[slot] - 1U];
                    --cb_dispatch_cnt_[slot];
                    break;
                }
            }
            ::pthread_cond_broadcast(&cb_drain_cv_);
            ::pthread_mutex_unlock(&cb_mu_);
        }
    }

    pthread_mutex_t ctrl_mu_;
    pthread_cond_t joiners_cv_;
    pthread_mutex_t cb_mu_;
    pthread_cond_t cb_drain_cv_;
    int ctrl_fd_;
    uint32_t seq_id_;
    uint64_t service_gen_;
    uint64_t ctrl_gen_;
    uint64_t reader_gen_seq_;
    bool replay_needed_;
    ReaderCtx *active_reader_;
    ReaderCtx *retired_readers_;
    int joiners_inflight_;
    sptr<ISensorCallbackVdi> callbacks_[2] {};
    uint64_t cb_gen_[2] {};
    ActiveDispatchEntry cb_dispatch_entries_[2][kMaxDispatchers] {};
    size_t cb_dispatch_cnt_[2] {};
    size_t state_count_;
    CachedSensorState states_[kMaxStates] {};
    bool has_cached_front_als_;
    bool front_als_reported_in_session_;
    bool als_enabled_;
    float cached_front_lux_;
    float cached_front_cct_;
};

pthread_mutex_t g_vdi_instance_mu = PTHREAD_MUTEX_INITIALIZER;
uint32_t g_vdi_refcnt = 0U;

int32_t CreateSensorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (vdiBase == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<HdfSensorVdiWrapper *>(vdiBase);
    ::pthread_mutex_lock(&g_vdi_instance_mu);
    if (wrapper->sensorModule == nullptr) {
        auto *inst = new (std::nothrow) DijunSensorVdiImpl();
        if (inst == nullptr) {
            ::pthread_mutex_unlock(&g_vdi_instance_mu);
            return HDF_FAILURE;
        }
        wrapper->sensorModule = inst;
    }
    ++g_vdi_refcnt;
    ::pthread_mutex_unlock(&g_vdi_instance_mu);
    return HDF_SUCCESS;
}

int32_t DestorySensorVdiInstance(struct HdfVdiBase *vdiBase)
{
    if (vdiBase == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *wrapper = reinterpret_cast<HdfSensorVdiWrapper *>(vdiBase);
    ::pthread_mutex_lock(&g_vdi_instance_mu);
    if (g_vdi_refcnt > 0U) {
        --g_vdi_refcnt;
    }
    if (g_vdi_refcnt == 0U && wrapper->sensorModule != nullptr) {
        delete wrapper->sensorModule;
        wrapper->sensorModule = nullptr;
    }
    ::pthread_mutex_unlock(&g_vdi_instance_mu);
    return HDF_SUCCESS;
}

HdfSensorVdiWrapper g_sensor_vdi_wrapper = {
    {
        1U,
        "sensor_service",
        &CreateSensorVdiInstance,
        &DestorySensorVdiInstance,
    },
    nullptr,
};

} // namespace

extern "C" {
__attribute__((visibility("default"))) struct HdfVdiBase *hdfVdiDesc = &g_sensor_vdi_wrapper.base;
}
