/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sensor_vdi_abi.h — Exact binary ABI contract of HarmonyOS 7.0 (.115)
 *   /vendor/lib64/libsensor_interface_service_3.1.z.so <-> /vendor/lib64/libhdi_sensor_impl.z.so
 *
 * Verified by full disassembly of:
 *   - SensorIfService::GetSensorVdiImpl (0x25b44..0x25cb8)
 *   - SensorIfService::GetAllSensorInfo (0x2e150..0x2e850)
 *   - SensorCallbackVdi::OnDataEventVdi (0x0c4e8..0x0c620) & vtable (0x3c690)
 *   - SensorChannelImpl vtable (0x367a8, 22 virtual methods, 192 bytes total)
 */
#ifndef DIJUN_SENSOR_VDI_ABI_H
#define DIJUN_SENSOR_VDI_ABI_H

#ifndef _LIBCPP_VERBOSE_ABORT
#define _LIBCPP_VERBOSE_ABORT(...) ((void)0)
#endif

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct HdfVdiBase {
    uint32_t moduleVersion;
    const char *moduleName;
    int32_t (*CreateVdiInstance)(struct HdfVdiBase *vdiBase);
    int32_t (*DestoryVdiInstance)(struct HdfVdiBase *vdiBase);
};

/* Minimal ABI-compatible OHOS::sptr<T> (single raw pointer member, sizeof == 8) */
namespace OHOS {

template <typename T>
class sptr {
public:
    sptr() noexcept : refs_(nullptr) {}
    explicit sptr(T *p) noexcept : refs_(p) {}
    sptr(const sptr &other) noexcept : refs_(other.refs_) {}
    sptr &operator=(const sptr &other) noexcept
    {
        refs_ = other.refs_;
        return *this;
    }
    sptr &operator=(std::nullptr_t) noexcept
    {
        refs_ = nullptr;
        return *this;
    }
    T *GetRefPtr() const noexcept { return refs_; }
    T *operator->() const noexcept { return refs_; }
    bool operator==(std::nullptr_t) const noexcept { return refs_ == nullptr; }
    bool operator!=(std::nullptr_t) const noexcept { return refs_ != nullptr; }
    bool operator==(const sptr &other) const noexcept { return refs_ == other.refs_; }
    bool operator!=(const sptr &other) const noexcept { return refs_ != other.refs_; }
private:
    T *refs_;
};

static_assert(sizeof(sptr<void>) == sizeof(void *), "OHOS::sptr must be pointer-sized");

} // namespace OHOS

/* Global SensorHandle passed by value in (x1, x2) to ISensorInterfaceVdi slots 14..18, 21 */
struct SensorHandle {
    int32_t deviceId;
    int32_t sensorType;
    int32_t sensorId;
    int32_t location;
};
static_assert(sizeof(SensorHandle) == 16, "SensorHandle must be 16 bytes");

namespace OHOS {
namespace HDI {

class HdiBase {
public:
    virtual ~HdiBase() = default;
};

namespace Sensor {

namespace V3_0 {

struct DeviceSensorInfo {
    int32_t deviceId;
    int32_t sensorType;
    int32_t sensorId;
    int32_t location;
};
static_assert(sizeof(DeviceSensorInfo) == 16, "DeviceSensorInfo must be 16 bytes");

struct HdfSensorEvents {
    DeviceSensorInfo deviceSensorInfo; /* +0x00 (16 B) */
    int32_t version;                   /* +0x10 */
    int64_t timestamp;                 /* +0x18 */
    uint32_t option;                   /* +0x20 */
    int32_t mode;                      /* +0x24 */
    std::vector<uint8_t> data;         /* +0x28 (24 B) */
    uint32_t dataLen;                  /* +0x40 */
};

} // namespace V3_0

namespace V1_1 {

constexpr int32_t HDF_SUCCESS = 0;
constexpr int32_t HDF_FAILURE = -1;
constexpr int32_t HDF_ERR_NOT_SUPPORT = -2;
constexpr int32_t HDF_ERR_INVALID_PARAM = -3;

/*
 * HdfSensorInformationVdi — verified 160 bytes (0xa0) on aarch64-linux-ohos libc++ (__h):
 *   +0x00 sensorName (24B), +0x18 vendorName (24B), +0x30 firmwareVersion (24B),
 *   +0x48 hardwareVersion (24B), +0x60 sensorTypeId (4B), +0x64 sensorId (4B),
 *   +0x68 deviceSensorInfo (16B), +0x78 maxRange (4B), +0x7c accuracy (4B),
 *   +0x80 power (4B + 4B pad), +0x88 minDelay (8B ns), +0x90 maxDelay (8B ns),
 *   +0x98 fifoMaxEventCount (4B), +0x9c isMockSensor (1B + 3B pad).
 */
struct HdfSensorInformationVdi {
    std::string sensorName;
    std::string vendorName;
    std::string firmwareVersion;
    std::string hardwareVersion;
    int32_t sensorTypeId;
    int32_t sensorId;
    V3_0::DeviceSensorInfo deviceSensorInfo;
    float maxRange;
    float accuracy;
    float power;
    int64_t minDelay;
    int64_t maxDelay;
    uint32_t fifoMaxEventCount;
    bool isMockSensor;
};

#if !defined(DIJUN_HOST_TEST)
static_assert(sizeof(HdfSensorInformationVdi) == 0xa0,
              "HdfSensorInformationVdi must be exactly 160 bytes on aarch64-linux-ohos");
static_assert(offsetof(HdfSensorInformationVdi, sensorTypeId) == 0x60, "sensorTypeId offset");
static_assert(offsetof(HdfSensorInformationVdi, sensorId) == 0x64, "sensorId offset");
static_assert(offsetof(HdfSensorInformationVdi, deviceSensorInfo) == 0x68, "deviceSensorInfo offset");
static_assert(offsetof(HdfSensorInformationVdi, maxRange) == 0x78, "maxRange offset");
static_assert(offsetof(HdfSensorInformationVdi, accuracy) == 0x7c, "accuracy offset");
static_assert(offsetof(HdfSensorInformationVdi, power) == 0x80, "power offset");
static_assert(offsetof(HdfSensorInformationVdi, minDelay) == 0x88, "minDelay offset");
static_assert(offsetof(HdfSensorInformationVdi, maxDelay) == 0x90, "maxDelay offset");
static_assert(offsetof(HdfSensorInformationVdi, fifoMaxEventCount) == 0x98, "fifoMaxEventCount offset");
static_assert(offsetof(HdfSensorInformationVdi, isMockSensor) == 0x9c, "isMockSensor offset");
#endif

/*
 * HdfSensorEventsVdi — verified 80 bytes (0x50) in SensorCallbackVdi::OnDataEventVdi (0x0c4e8):
 *   +0x00 sensorId (4B) + pad0 (4B)
 *   +0x08 deviceSensorInfo (16B)
 *   +0x18 version (4B + 4B pad)
 *   +0x20 timestamp (8B CLOCK_BOOTTIME ns)
 *   +0x28 option (4B)
 *   +0x2c mode (4B)
 *   +0x30 data (24B std::vector<uint8_t>)
 *   +0x48 dataLen (4B + 4B pad)
 */
struct HdfSensorEventsVdi {
    int32_t sensorId;
    int32_t reserved0;
    V3_0::DeviceSensorInfo deviceSensorInfo;
    int32_t version;
    int64_t timestamp;
    uint32_t option;
    int32_t mode;
    std::vector<uint8_t> data;
    uint32_t dataLen;
};

static_assert(sizeof(HdfSensorEventsVdi) == 0x50,
              "HdfSensorEventsVdi must be exactly 80 bytes");
static_assert(offsetof(HdfSensorEventsVdi, sensorId) == 0x00, "ev.sensorId offset");
static_assert(offsetof(HdfSensorEventsVdi, deviceSensorInfo) == 0x08, "ev.deviceSensorInfo offset");
static_assert(offsetof(HdfSensorEventsVdi, version) == 0x18, "ev.version offset");
static_assert(offsetof(HdfSensorEventsVdi, timestamp) == 0x20, "ev.timestamp offset");
static_assert(offsetof(HdfSensorEventsVdi, option) == 0x28, "ev.option offset");
static_assert(offsetof(HdfSensorEventsVdi, mode) == 0x2c, "ev.mode offset");
static_assert(offsetof(HdfSensorEventsVdi, data) == 0x30, "ev.data offset");
static_assert(offsetof(HdfSensorEventsVdi, dataLen) == 0x48, "ev.dataLen offset");

struct SdcSensorInfoVdi {
    uint64_t offset;
    int32_t sensorId;
    int32_t ddrSize;
    int32_t minRateLevel;
    int32_t maxRateLevel;
    uint64_t memAddr;
    int32_t reserved;
    V3_0::DeviceSensorInfo deviceSensorInfo;
};

/*
 * ISensorCallbackVdi — matches _ZTVN4OHOS3HDI6Sensor4V3_017SensorCallbackVdiE (0x3c6a8):
 *   vptr+0x00: ~ISensorCallbackVdi() D1
 *   vptr+0x08: ~ISensorCallbackVdi() D0
 *   vptr+0x10: OnDataEventVdi(const HdfSensorEventsVdi&)
 *   vptr+0x18: OnDataEvent(const V3_0::HdfSensorEvents&)
 *   vptr+0x20: HandleCallbackDeath()
 */
class ISensorCallbackVdi : public virtual HdiBase {
public:
    ~ISensorCallbackVdi() override = default;
    virtual int32_t OnDataEventVdi(const HdfSensorEventsVdi &event) = 0;
    virtual int32_t OnDataEvent(const V3_0::HdfSensorEvents &event) = 0;
    virtual void HandleCallbackDeath() {}
};

class ISensorPlugCallbackVdi : public virtual HdiBase {
public:
    ~ISensorPlugCallbackVdi() override = default;
    virtual int32_t OnSensorPlugEvent(const SensorHandle &sensorHandle, int32_t status) = 0;
};

/*
 * ISensorInterfaceVdi — exact 22-slot non-virtual vtable matching
 * _ZTVN4OHOS3HDI6Sensor4V1_117SensorChannelImplE (0x367a8 in .115 libhdi_sensor_impl.z.so).
 */
class ISensorInterfaceVdi {
public:
    virtual ~ISensorInterfaceVdi() = default;                                                                 /* slots 0, 1 (+0x00, +0x08) */
    virtual int32_t Init() = 0;                                                                               /* slot 2  (+0x10) */
    virtual int32_t GetAllSensorInfo(std::vector<HdfSensorInformationVdi> &info) = 0;                         /* slot 3  (+0x18) */
    virtual int32_t Enable(int32_t sensorId) = 0;                                                             /* slot 4  (+0x20) */
    virtual int32_t Disable(int32_t sensorId) = 0;                                                            /* slot 5  (+0x28) */
    virtual int32_t SetBatch(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval) = 0;         /* slot 6  (+0x30) */
    virtual int32_t SetMode(int32_t sensorId, int32_t mode) = 0;                                              /* slot 7  (+0x38) */
    virtual int32_t SetOption(int32_t sensorId, uint32_t option) = 0;                                         /* slot 8  (+0x40) */
    virtual int32_t Register(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) = 0;               /* slot 9  (+0x48) */
    virtual int32_t Unregister(int32_t groupId, const sptr<ISensorCallbackVdi> &callbackObj) = 0;             /* slot 10 (+0x50) */
    virtual int32_t SetSaBatch(int32_t sensorId, int64_t samplingInterval, int64_t reportInterval) = 0;       /* slot 11 (+0x58) */
    virtual int32_t GetDeviceSensorInfo(int32_t deviceId, std::vector<HdfSensorInformationVdi> &info) = 0;    /* slot 12 (+0x60) */
    virtual int32_t GetSdcSensorInfo(std::vector<SdcSensorInfoVdi> &sdcSensorInfo) = 0;                       /* slot 13 (+0x68) */
    virtual int32_t Enable(SensorHandle sensorHandle) = 0;                                                    /* slot 14 (+0x70) */
    virtual int32_t Disable(SensorHandle sensorHandle) = 0;                                                   /* slot 15 (+0x78) */
    virtual int32_t SetBatch(SensorHandle sensorHandle, int64_t samplingInterval, int64_t reportInterval) = 0;/* slot 16 (+0x80) */
    virtual int32_t SetMode(SensorHandle sensorHandle, int32_t mode) = 0;                                     /* slot 17 (+0x88) */
    virtual int32_t SetOption(SensorHandle sensorHandle, uint32_t option) = 0;                                /* slot 18 (+0x90) */
    virtual int32_t RegSensorPlugCallBack(const sptr<ISensorPlugCallbackVdi> &callbackObj) = 0;               /* slot 19 (+0x98) */
    virtual int32_t UnRegSensorPlugCallBack(const sptr<ISensorPlugCallbackVdi> &callbackObj) = 0;             /* slot 20 (+0xa0) */
    virtual int32_t SetSaBatch(SensorHandle sensorHandle, int64_t samplingInterval, int64_t reportInterval) = 0;/* slot 21 (+0xa8) */
};

struct HdfSensorVdiWrapper {
    struct HdfVdiBase base;
    ISensorInterfaceVdi *sensorModule; /* +0x20 */
};

static_assert(sizeof(HdfSensorVdiWrapper) == 40, "HdfSensorVdiWrapper must be 40 bytes");

} // namespace V1_1
} // namespace Sensor
} // namespace HDI
} // namespace OHOS

#endif /* DIJUN_SENSOR_VDI_ABI_H */
