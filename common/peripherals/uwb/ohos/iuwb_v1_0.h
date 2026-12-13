/* SPDX-License-Identifier: Apache-2.0
 * iuwb_v1_0.h - Binary-Exact OHOS::HDI::Uwb::V1_0 IDL Contracts (207.0.0.115 Audited)
 *
 * Disassembly-verified against vendor_b:/lib64/libuwb_stub_1.0.z.so,
 * system_b:/system/lib64/libuwb_proxy_1.0.z.so, and libuwb_stack.z.so:
 *   IUwbInterface vtable offsets:
 *     +0x00 / +0x08 : ~IUwbInterface() (D1 / D0)
 *     +0x10         : Open(const sptr<IUwbCallback>& callbackObj)                 [IPC 1]
 *     +0x18         : Close()                                                     [IPC 2]
 *     +0x20         : SessionInit(int32_t sessionId)                              [IPC 3]
 *     +0x28         : GetSupportedUciVersion(int32_t& uciVersion)                 [IPC 4]
 *     +0x30         : SendUciMessage(const std::vector<uint8_t>& data, int32_t)   [IPC 5]
 *     +0x38         : IoctlWithResponse(UwbCommand, const vec&, vec&)             [IPC 6]
 *     +0x40         : GetVersion(uint32_t& majorVer, uint32_t& minorVer)          [IPC 0]
 *     +0x48 / +0x50 : IsProxy() / GetDesc()
 *   IUwbCallback vtable offsets:
 *     +0x00 / +0x08 : ~IUwbCallback() (D1 / D0)
 *     +0x10         : OnUciMessage(const std::vector<uint8_t>& data)              [IPC 1]
 *     +0x18         : OnEvent(UwbEvent event, UwbStatus status)                   [IPC 2]
 *     +0x20         : GetVersion(uint32_t& majorVer, uint32_t& minorVer)          [IPC 0]
 *     +0x28 / +0x30 : IsProxy() / GetDesc()
 */
#ifndef DIJUN_OHOS_IUWB_V1_0_H
#define DIJUN_OHOS_IUWB_V1_0_H

#include <cstdint>
#include <string>
#include <vector>
#include <hdi_base.h>

namespace OHOS {
namespace HDI {
namespace Uwb {
namespace V1_0 {

enum UwbEvent : uint32_t {
    UWB_HAL_EVENT_OPEN      = 0u,
    UWB_HAL_EVENT_CLOSE     = 1u,
    UWB_HAL_EVENT_POST_INIT = 2u,
    UWB_HAL_EVENT_ERROR     = 3u,
    UWB_HAL_EVENT_HW_RESET  = 4u,
};

enum UwbStatus : uint32_t {
    UWB_STATUS_OK     = 0u,
    UWB_STATUS_FAILED = 1u,
    UWB_STATUS_ERROR  = 0xFFu,
};

enum UwbCommand : uint32_t {
    UWB_CMD_IOCTL          = 0u,
    UWB_CMD_CORE_INIT      = 1u,
    UWB_CMD_CHECK_FIRMWARE = 2u,
    UWB_CMD_FOLD_STATUS    = 3u,
};

class IUwbCallback : public HdiBase {
public:
    DECLARE_HDI_DESCRIPTOR(u"ohos.hdi.uwb.v1_0.IUwbCallback");
    ~IUwbCallback() override = default;

    virtual int32_t OnUciMessage(const std::vector<uint8_t> &data) = 0;
    virtual int32_t OnEvent(UwbEvent event, UwbStatus status) = 0;
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 0u;
        return 0;
    }
    virtual bool IsProxy() { return false; }
    virtual const std::u16string GetDesc() { return metaDescriptor_; }
};

class IUwbInterface : public HdiBase {
public:
    DECLARE_HDI_DESCRIPTOR(u"ohos.hdi.uwb.v1_0.IUwbInterface");
    ~IUwbInterface() override = default;

    static sptr<IUwbInterface> Get(bool isStub = false);
    static sptr<IUwbInterface> Get(const std::string &serviceName, bool isStub = false);

    virtual int32_t Open(const sptr<IUwbCallback> &callbackObj) = 0;
    virtual int32_t Close() = 0;
    virtual int32_t SessionInit(int32_t sessionId) = 0;
    virtual int32_t GetSupportedUciVersion(int32_t &uciVersion) = 0;
    virtual int32_t SendUciMessage(const std::vector<uint8_t> &data, int32_t dataLen) = 0;
    virtual int32_t IoctlWithResponse(UwbCommand cmd,
                                      const std::vector<uint8_t> &inData,
                                      std::vector<uint8_t> &outData) = 0;
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 0u;
        return 0;
    }
    virtual bool IsProxy() { return false; }
    virtual const std::u16string GetDesc() { return metaDescriptor_; }
};

} // namespace V1_0
} // namespace Uwb
} // namespace HDI
} // namespace OHOS

extern "C" OHOS::HDI::Uwb::V1_0::IUwbInterface *UwbInterfaceImplGetInstance(void);
extern "C" void UwbInterfaceImplRelease(OHOS::HDI::Uwb::V1_0::IUwbInterface *instance);

#endif /* DIJUN_OHOS_IUWB_V1_0_H */
