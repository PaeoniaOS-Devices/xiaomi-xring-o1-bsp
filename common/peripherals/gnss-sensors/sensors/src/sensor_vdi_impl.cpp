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
 *   - Capped 128 KiB diagnostic log at /data/vendor/sensor_vdi_diag.log (with fallback
 *     to /data/local/tmp/sensor_vdi_diag.log if /data/vendor is not writable).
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

constexpr const char *kVdiBuildTag = "w49g-t1-sensor-vdi-20261130";
constexpr const char *kDefaultLogPath = "/data/vendor/sensor_vdi_diag.log";
constexpr const char *kFallbackLogPath = "/data/local/tmp/sensor_vdi_diag.log";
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

/* Hardware-accurate dijun (OS4.0.5.0 XRING SensorHub + .115 SensorTypeTag) catalog */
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
    {"SIP2326 Hall Sensor", "SiliconMit", "1.0.0", "O1-SIP2326",
     DIJUN_OHOS_SENSOR_HALL, 1.0f, 1.0f, 0.01f, 0LL, 0LL, 0U},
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

struct CachedSensorState {
    int32_t sensor_id;
    bool valid;
    bool enabled;
    bool first_event_logged;
    bool als_nonzero_logged;
    int64_t sampling_ns;
    int64_t report_ns;
    int32_t mode;
    uint32_t option;
};

pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_log_capped = false;

int OpenDiagLogFd() noexcept
{
    const char *env_path = ::getenv("DIJUN_SENSOR_VDI_LOG");
    if (env_path != nullptr && env_path[0] != '\0') {
        return ::open(env_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
    int fd = ::open(kDefaultLogPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        return fd;
    }
    return ::open(kFallbackLogPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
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
    const char *cands[2] = {
        (env_path != nullptr && env_path[0] != '\0') ? env_path : kDefaultLogPath,
        (env_path != nullptr && env_path[0] != '\0') ? nullptr : kFallbackLogPath,
    };
    for (size_t i = 0U; i < 2U; ++i) {
        if (cands[i] == nullptr) {
            continue;
        }
        struct stat st {};
        if (::stat(cands[i], &st) == 0 && st.st_size >= kMaxLogBytes) {
            int fd = ::open(cands[i], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (fd >= 0) {
                ::close(fd);
            }
        }
    }
    g_log_capped = false;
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
        int prc = ::poll(&pfd, 1U, timeout_ms);
        if (prc <= 0 || (pfd.revents & POLLIN) == 0) {
            return false;
        }
    }
    uint8_t frame[sizeof(struct dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD];
    ssize_t n = ::recv(fd, frame, sizeof(frame), 0);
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
public:
    DijunSensorVdiImpl() noexcept
        : ctrl_fd_(-1),
          stream_fd_(-1),
          stop_efd_(-1),
          seq_id_(1U),
          reader_started_(false),
          stop_flag_(false),
          state_count_(0U),
          has_cached_front_als_(false),
          front_als_reported_in_session_(false),
          als_enabled_(false),
          cached_front_lux_(18.0f),
          cached_front_cct_(5200.0f)
    {
        ::pthread_mutex_init(&ctrl_mu_, nullptr);
        ::pthread_mutex_init(&cb_mu_, nullptr);
        callbacks_[0] = nullptr;
        callbacks_[1] = nullptr;
        for (size_t i = 0U; i < kMaxStates; ++i) {
            states_[i] = {};
        }
        for (size_t i = 0U; i < kCatalogCount && i < kMaxStates; ++i) {
            states_[i].sensor_id = kDijunSensors[i].sensor_id;
            states_[i].valid = true;
            states_[i].enabled = false;
            states_[i].first_event_logged = false;
            states_[i].als_nonzero_logged = false;
            states_[i].sampling_ns = kDijunSensors[i].min_delay_ns > 0 ? kDijunSensors[i].min_delay_ns : 20000000LL;
            states_[i].report_ns = 0LL;
            states_[i].mode = DIJUN_SENSOR_MODE_REALTIME;
            states_[i].option = 0U;
            state_count_ = i + 1U;
        }
    }

    ~DijunSensorVdiImpl() override
    {
        StopReaderThread();
        ::pthread_mutex_lock(&ctrl_mu_);
        if (ctrl_fd_ >= 0) {
            ::close(ctrl_fd_);
            ctrl_fd_ = -1;
        }
        ::pthread_mutex_unlock(&ctrl_mu_);
        ::pthread_mutex_destroy(&cb_mu_);
        ::pthread_mutex_destroy(&ctrl_mu_);
    }

    int32_t Init() override
    {
        RotateVdiDiagLogIfCapped();
        VdiDiagLog("vdi-build=%s pid=%d uid=%u sock=%s default_catalog=%zu",
                   kVdiBuildTag, static_cast<int>(::getpid()),
                   static_cast<unsigned>(::getuid()), ResolveSocketPath(), kCatalogCount);
        ::pthread_mutex_lock(&ctrl_mu_);
        bool connected = EnsureCtrlLocked();
        ::pthread_mutex_unlock(&ctrl_mu_);
        VdiDiagLog("Init completed bridge_connected=%d", connected ? 1 : 0);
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
        struct dijun_sensor_option_req req { sensorId, option };
        (void)CtrlRpcLocked(DIJUN_SENSOR_OP_SET_OPTION, &req, sizeof(req), nullptr, 0U);
        ::pthread_mutex_unlock(&ctrl_mu_);
        return HDF_SUCCESS;
    }

    int32_t Register(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) override
    {
        if (groupId < 0 || groupId > 1 || callbackObj == nullptr) {
            return HDF_ERR_INVALID_PARAM;
        }
        ::pthread_mutex_lock(&cb_mu_);
        callbacks_[groupId] = callbackObj.GetRefPtr();
        ::pthread_mutex_unlock(&cb_mu_);
        if (!StartReaderThread()) {
            return HDF_FAILURE;
        }
        VdiDiagLog("Register groupId=%d ok", groupId);
        return HDF_SUCCESS;
    }

    int32_t Unregister(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) override
    {
        (void)callbackObj;
        if (groupId < 0 || groupId > 1) {
            return HDF_ERR_INVALID_PARAM;
        }
        bool any_left = false;
        ::pthread_mutex_lock(&cb_mu_);
        callbacks_[groupId] = nullptr;
        any_left = (callbacks_[0] != nullptr || callbacks_[1] != nullptr);
        ::pthread_mutex_unlock(&cb_mu_);
        if (!any_left) {
            StopReaderThread();
        }
        VdiDiagLog("Unregister groupId=%d any_left=%d", groupId, any_left ? 1 : 0);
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
        if (sensor_id <= 0 || FindStateLocked(sensor_id) != nullptr) {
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
        struct dijun_sensor_batch_req req { sensorId, is_sa, req_ns, reportInterval };
        int32_t rc = CtrlRpcLocked(DIJUN_SENSOR_OP_SET_BATCH, &req, sizeof(req), nullptr, 0U);
        ::pthread_mutex_unlock(&ctrl_mu_);
        VdiDiagLog("SetBatch sensorId=%d req_ns=%lld report_ns=%lld sa=%d rpc_rc=%d",
                   sensorId, static_cast<long long>(req_ns),
                   static_cast<long long>(reportInterval), is_sa, rc);
        return HDF_SUCCESS;
    }

    int32_t PopulateSensorInfo(int32_t dev_id, std::vector<HdfSensorInformationVdi> &info) noexcept
    {
        info.clear();
        struct dijun_sensor_meta_wire wire_list[kMaxStates] {};
        size_t got_count = 0U;

        ::pthread_mutex_lock(&ctrl_mu_);
        struct dijun_sc_hdr24 rsp_hdr {};
        if (EnsureCtrlLocked()) {
            uint32_t sid = seq_id_++;
            if (SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_GET_SENSORS, DIJUN_SC_FLAG_REQ, sid, nullptr, 0U) &&
                RecvPacket(ctrl_fd_, 300, &rsp_hdr, reinterpret_cast<uint8_t *>(wire_list), sizeof(wire_list)) &&
                rsp_hdr.status == 0 &&
                (rsp_hdr.payload_len % sizeof(struct dijun_sensor_meta_wire)) == 0U) {
                got_count = rsp_hdr.payload_len / sizeof(struct dijun_sensor_meta_wire);
                if (got_count > kMaxStates) {
                    got_count = kMaxStates;
                }
                for (size_t i = 0U; i < got_count; ++i) {
                    EnsureStateRegisteredLocked(wire_list[i].sensor_id, wire_list[i].min_delay_ns);
                }
            } else {
                ::close(ctrl_fd_);
                ctrl_fd_ = -1;
            }
        }
        ::pthread_mutex_unlock(&ctrl_mu_);

        if (got_count > 0U) {
            VdiDiagLog("GetAllSensorInfo source=bridge count=%zu", got_count);
            info.reserve(got_count);
            for (size_t i = 0U; i < got_count; ++i) {
                const auto &w = wire_list[i];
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

    bool EnsureCtrlLocked() noexcept
    {
        if (ctrl_fd_ >= 0) {
            return true;
        }
        ctrl_fd_ = ConnectSeqpacket();
        if (ctrl_fd_ < 0) {
            return false;
        }
        struct dijun_sc_hdr24 rsp_hdr {};
        struct dijun_sensor_hello_rsp hello {};
        uint32_t sid = seq_id_++;
        if (!SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_HELLO, DIJUN_SC_FLAG_REQ, sid, nullptr, 0U) ||
            !RecvPacket(ctrl_fd_, 300, &rsp_hdr, reinterpret_cast<uint8_t *>(&hello), sizeof(hello)) ||
            rsp_hdr.status != 0) {
            ::close(ctrl_fd_);
            ctrl_fd_ = -1;
            return false;
        }
        VdiDiagLog("Bridge HELLO backend=%u sensors=%u build=%.55s",
                   hello.backend_kind, hello.sensor_count, hello.build_tag);
        ReplayCachedStateLocked();
        return true;
    }

    void ReplayCachedStateLocked() noexcept
    {
        if (ctrl_fd_ < 0) {
            return;
        }
        for (size_t i = 0U; i < state_count_; ++i) {
            const auto &st = states_[i];
            if (st.valid && st.enabled) {
                struct dijun_sc_hdr24 rsp {};
                if (st.mode != DIJUN_SENSOR_MODE_REALTIME) {
                    struct dijun_sensor_mode_req mreq { st.sensor_id, st.mode };
                    if (SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_SET_MODE, DIJUN_SC_FLAG_REQ, seq_id_++, &mreq, sizeof(mreq))) {
                        (void)RecvPacket(ctrl_fd_, 200, &rsp, nullptr, 0U);
                    }
                }
                if (st.option != 0U) {
                    struct dijun_sensor_option_req oreq { st.sensor_id, st.option };
                    if (SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_SET_OPTION, DIJUN_SC_FLAG_REQ, seq_id_++, &oreq, sizeof(oreq))) {
                        (void)RecvPacket(ctrl_fd_, 200, &rsp, nullptr, 0U);
                    }
                }
                struct dijun_sensor_batch_req breq { st.sensor_id, 0, st.sampling_ns, st.report_ns };
                if (SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_SET_BATCH, DIJUN_SC_FLAG_REQ, seq_id_++, &breq, sizeof(breq))) {
                    (void)RecvPacket(ctrl_fd_, 200, &rsp, nullptr, 0U);
                }
                struct dijun_sensor_enable_req ereq { st.sensor_id, 1 };
                if (SendPacket(ctrl_fd_, DIJUN_SENSOR_OP_ENABLE, DIJUN_SC_FLAG_REQ, seq_id_++, &ereq, sizeof(ereq))) {
                    (void)RecvPacket(ctrl_fd_, 200, &rsp, nullptr, 0U);
                }
            }
        }
    }

    int32_t CtrlRpcLocked(uint16_t opcode, const void *req, uint32_t req_len,
                          void *rsp_payload, size_t rsp_cap) noexcept
    {
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!EnsureCtrlLocked()) {
                return HDF_FAILURE;
            }
            uint32_t sid = seq_id_++;
            struct dijun_sc_hdr24 rsp_hdr {};
            if (SendPacket(ctrl_fd_, opcode, DIJUN_SC_FLAG_REQ, sid, req, req_len) &&
                RecvPacket(ctrl_fd_, 300, &rsp_hdr, static_cast<uint8_t *>(rsp_payload), rsp_cap)) {
                return rsp_hdr.status == 0 ? HDF_SUCCESS : rsp_hdr.status;
            }
            ::close(ctrl_fd_);
            ctrl_fd_ = -1;
        }
        return HDF_FAILURE;
    }

    bool StartReaderThread() noexcept
    {
        ::pthread_mutex_lock(&ctrl_mu_);
        if (reader_started_) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return true;
        }
        stop_efd_ = ::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        if (stop_efd_ < 0) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return false;
        }
        __atomic_store_n(&stop_flag_, false, __ATOMIC_RELEASE);
        if (::pthread_create(&reader_tid_, nullptr, &DijunSensorVdiImpl::ReaderThreadEntry, this) != 0) {
            ::close(stop_efd_);
            stop_efd_ = -1;
            ::pthread_mutex_unlock(&ctrl_mu_);
            return false;
        }
        reader_started_ = true;
        ::pthread_mutex_unlock(&ctrl_mu_);
        return true;
    }

    void StopReaderThread() noexcept
    {
        pthread_t tid {};
        int efd = -1;
        ::pthread_mutex_lock(&ctrl_mu_);
        if (!reader_started_) {
            ::pthread_mutex_unlock(&ctrl_mu_);
            return;
        }
        __atomic_store_n(&stop_flag_, true, __ATOMIC_RELEASE);
        tid = reader_tid_;
        efd = stop_efd_;
        reader_started_ = false;
        ::pthread_mutex_unlock(&ctrl_mu_);

        if (efd >= 0) {
            uint64_t one = 1U;
            (void)::write(efd, &one, sizeof(one));
        }
        (void)::pthread_join(tid, nullptr);

        ::pthread_mutex_lock(&ctrl_mu_);
        if (stream_fd_ >= 0) {
            ::close(stream_fd_);
            stream_fd_ = -1;
        }
        if (stop_efd_ >= 0) {
            ::close(stop_efd_);
            stop_efd_ = -1;
        }
        ::pthread_mutex_unlock(&ctrl_mu_);
    }

    static void *ReaderThreadEntry(void *arg) noexcept
    {
        static_cast<DijunSensorVdiImpl *>(arg)->ReaderLoop();
        return nullptr;
    }

    void ReaderLoop() noexcept
    {
        uint8_t payload_buf[DIJUN_SENSOR_MAX_PAYLOAD];
        while (!__atomic_load_n(&stop_flag_, __ATOMIC_ACQUIRE)) {
            int sfd = -1;
            int efd = -1;
            ::pthread_mutex_lock(&ctrl_mu_);
            efd = stop_efd_;
            if (stream_fd_ < 0) {
                stream_fd_ = ConnectSeqpacket();
                if (stream_fd_ >= 0) {
                    struct dijun_sensor_subscribe_req sreq { 1, 0 };
                    struct dijun_sc_hdr24 srsp {};
                    if (!SendPacket(stream_fd_, DIJUN_SENSOR_OP_SUBSCRIBE, DIJUN_SC_FLAG_ASYNC, 1U, &sreq, sizeof(sreq)) ||
                        !RecvPacket(stream_fd_, 300, &srsp, nullptr, 0U) || srsp.status != 0) {
                        ::close(stream_fd_);
                        stream_fd_ = -1;
                    } else {
                        (void)EnsureCtrlLocked();
                    }
                }
            }
            sfd = stream_fd_;
            ::pthread_mutex_unlock(&ctrl_mu_);

            if (efd < 0) {
                break;
            }
            if (sfd < 0) {
                struct pollfd wait_stop {};
                wait_stop.fd = efd;
                wait_stop.events = POLLIN;
                (void)::poll(&wait_stop, 1U, 100);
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
            if ((pfds[0].revents & POLLIN) != 0) {
                break;
            }
            if ((pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 && (pfds[1].revents & POLLIN) == 0) {
                ::pthread_mutex_lock(&ctrl_mu_);
                if (stream_fd_ >= 0) {
                    ::close(stream_fd_);
                    stream_fd_ = -1;
                }
                ::pthread_mutex_unlock(&ctrl_mu_);
                continue;
            }
            if ((pfds[1].revents & POLLIN) != 0) {
                for (int burst = 0; burst < 64 && !__atomic_load_n(&stop_flag_, __ATOMIC_ACQUIRE); ++burst) {
                    struct dijun_sc_hdr24 hdr {};
                    int tmo = (burst == 0) ? 0 : 0;
                    if (burst > 0) {
                        struct pollfd peek { sfd, POLLIN, 0 };
                        if (::poll(&peek, 1U, 0) <= 0 || (peek.revents & POLLIN) == 0) {
                            break;
                        }
                    }
                    if (!RecvPacket(sfd, tmo, &hdr, payload_buf, sizeof(payload_buf))) {
                        ::pthread_mutex_lock(&ctrl_mu_);
                        if (stream_fd_ >= 0) {
                            ::close(stream_fd_);
                            stream_fd_ = -1;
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
        ::pthread_mutex_lock(&cb_mu_);
        ISensorCallbackVdi *cb = callbacks_[gid];
        if (cb == nullptr && gid != 0) {
            cb = callbacks_[0];
        }
        if (cb != nullptr) {
            (void)cb->OnDataEventVdi(ev);
        }
        ::pthread_mutex_unlock(&cb_mu_);
    }

    pthread_mutex_t ctrl_mu_;
    pthread_mutex_t cb_mu_;
    int ctrl_fd_;
    int stream_fd_;
    int stop_efd_;
    uint32_t seq_id_;
    pthread_t reader_tid_ {};
    bool reader_started_;
    bool stop_flag_;
    ISensorCallbackVdi *callbacks_[2] {};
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

extern "C" __attribute__((visibility("default"))) struct HdfVdiBase *hdfVdiDesc = &g_sensor_vdi_wrapper.base;
