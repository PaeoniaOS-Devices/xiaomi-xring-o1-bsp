/* SPDX-License-Identifier: Apache-2.0 */
/*
 * uwb_hdf_driver.cpp - MOD11-W3 Standard OpenHarmony HDF Driver for uwb_host (hostId=44)
 * SONAME: libuwb_driver.z.so
 * Target: /vendor/lib64/libuwb_driver.z.so
 *
 * Loaded on-demand (preload=2) by `/vendor/bin/hdf_devhost -i 44 -n uwb_host` per
 * hdf_default.hcb[44] (`uwb_interface_service`).
 *
 * Binds `IUwbInterface::Get(true)` (provided by .115 libuwb_stub_1.0.z.so, which loads
 * `/vendor/lib64/libuwb_interface_service_1.0.z.so` via LoadHdiImpl) and delegates IPC
 * requests through ObjectCollector::GetOrNewObject + SbufToParcel -> Stub::SendRequest.
 *
 * Hard constraints:
 *   - ZERO abort(), ZERO assert(), ZERO fchmod(), ZERO emutls, PAC+BTI, FULL RELRO, 4K __cfi_check
 *   - ZERO new SELinux domains (runs inside existing u:r:uwb_host:s0)
 */
#include <cstdint>
#include <new>

#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <hdf_sbuf_ipc.h>
#include <object_collector.h>

#include "iuwb_v1_0.h"

extern "C" int HdfDeviceObjectSetInterfaceDesc(struct HdfDeviceObject *dev, const char *interfaceDesc);

namespace {

using OHOS::HDI::Uwb::V1_0::IUwbInterface;

struct HdfUwbInterfaceHost {
    struct IDeviceIoService ioService;
    OHOS::sptr<OHOS::IRemoteObject> stub;
};

static inline HdfUwbInterfaceHost *HostFromIoService(struct IDeviceIoService *svc) noexcept
{
    if (svc == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<HdfUwbInterfaceHost *>(
        reinterpret_cast<char *>(svc) - __builtin_offsetof(HdfUwbInterfaceHost, ioService));
}

static int32_t UwbInterfaceDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                          struct HdfSBuf *data, struct HdfSBuf *reply)
{
    if (client == nullptr || client->device == nullptr || client->device->service == nullptr ||
        data == nullptr || reply == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    auto *host = HostFromIoService(client->device->service);
    if (host == nullptr || host->stub == nullptr) {
        return HDF_ERR_INVALID_OBJECT;
    }

    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    OHOS::MessageOption option;

    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS || dataParcel == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    if (SbufToParcel(reply, &replyParcel) != HDF_SUCCESS || replyParcel == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }

    return host->stub->SendRequest(static_cast<uint32_t>(cmdId), *dataParcel, *replyParcel, option);
}

static int HdfUwbInterfaceDriverInit(struct HdfDeviceObject *deviceObject)
{
    (void)deviceObject;
    return HDF_SUCCESS;
}

static int HdfUwbInterfaceDriverBind(struct HdfDeviceObject *deviceObject)
{
    if (deviceObject == nullptr) {
        return HDF_ERR_INVALID_OBJECT;
    }

    if (HdfDeviceObjectSetInterfaceDesc(deviceObject, "ohos.hdi.uwb.v1_0.IUwbInterface") != HDF_SUCCESS) {
        return HDF_FAILURE;
    }

    auto *host = new (std::nothrow) HdfUwbInterfaceHost();
    if (host == nullptr) {
        return HDF_FAILURE;
    }
    host->ioService.object.objectId = 0;
    host->ioService.Open = nullptr;
    host->ioService.Dispatch = UwbInterfaceDriverDispatch;
    host->ioService.Release = nullptr;

    auto serviceImpl = IUwbInterface::Get(true);
    if (serviceImpl == nullptr) {
        delete host;
        return HDF_FAILURE;
    }

    host->stub = OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
        serviceImpl, IUwbInterface::GetDescriptor());
    if (host->stub == nullptr) {
        delete host;
        return HDF_FAILURE;
    }

    deviceObject->service = &host->ioService;
    return HDF_SUCCESS;
}

static void HdfUwbInterfaceDriverRelease(struct HdfDeviceObject *deviceObject)
{
    if (deviceObject == nullptr || deviceObject->service == nullptr) {
        return;
    }
    auto *host = HostFromIoService(deviceObject->service);
    deviceObject->service = nullptr;
    if (host != nullptr) {
        delete host;
    }
}

static struct HdfDriverEntry g_uwbInterfaceDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "uwb_interface_service",
    .Bind = HdfUwbInterfaceDriverBind,
    .Init = HdfUwbInterfaceDriverInit,
    .Release = HdfUwbInterfaceDriverRelease,
};

} // namespace

#ifndef DIJUN_UWB_HOST_TEST
extern "C" __attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t callSiteTypeId, void *targetAddr, void *diagData)
{
    (void)callSiteTypeId;
    (void)targetAddr;
    (void)diagData;
}
#endif

extern "C" __attribute__((visibility("default")))
struct HdfDriverEntry *driverDesc = &g_uwbInterfaceDriverEntry;
