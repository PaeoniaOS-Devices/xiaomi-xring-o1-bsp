/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod11_w3_uwb_driver.cpp - MOD11-W3 HDF Driver ABI Unit Test (3-Mode: Normal / ASan+UBSan+LSan / TSan)
 * Verifies uwb_hdf_driver.cpp against real .115 libhdf_host.z.so C ABI:
 *   1. HdfDeviceObjectSetInterfaceDesc returns int HDF_SUCCESS (0) on success -> driverDesc->Bind MUST return 0
 *      and populate deviceObject->service with valid IDeviceIoService->Dispatch!
 *   2. HdfDeviceObjectSetInterfaceDesc returns HDF_ERR_INVALID_PARAM (-3) -> driverDesc->Bind MUST fail cleanly
 *      with zero memory/FD leak and leave deviceObject->service == nullptr.
 *   3. driverDesc->Init, Dispatch (via SbufToParcel -> IRemoteObject::SendRequest), and Release succeed cleanly
 *      with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <string>
#include <unistd.h>
#include <vector>

#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <object_collector.h>
#include <iremote_broker.h>

#include "../ohos/iuwb_v1_0.h"

namespace {
std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};
std::atomic<int> g_set_desc_ret{HDF_SUCCESS};
std::atomic<int> g_set_desc_calls{0};
std::atomic<int> g_send_req_calls{0};
std::atomic<uint32_t> g_last_cmd_id{0};
std::string g_last_desc;

void check(bool cond, const char *what)
{
    g_checks.fetch_add(1, std::memory_order_relaxed);
    if (!cond) {
        g_fails.fetch_add(1, std::memory_order_relaxed);
        std::fprintf(stderr, "FAIL: %s\n", what);
    }
}

int CountOpenFds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}
} // namespace

/* Matches real .115 libhdf_host.z.so: returns int HDF_SUCCESS (0) on success, <0 on error */
extern "C" int HdfDeviceObjectSetInterfaceDesc(struct HdfDeviceObject *dev, const char *desc)
{
    g_set_desc_calls.fetch_add(1, std::memory_order_relaxed);
    if (dev == nullptr || desc == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    g_last_desc = desc;
    return g_set_desc_ret.load(std::memory_order_acquire);
}

extern "C" int SbufToParcel(struct HdfSBuf *sbuf, OHOS::MessageParcel **parcel)
{
    if (sbuf == nullptr || parcel == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    *parcel = reinterpret_cast<OHOS::MessageParcel *>(sbuf);
    return HDF_SUCCESS;
}

namespace OHOS {
MessageOption::MessageOption(int flags, int waitTime) { (void)flags; (void)waitTime; }
RefBase::RefBase() : refs_(nullptr) {}
RefBase::~RefBase() {}
void RefBase::IncStrongRef(const void *) {}
void RefBase::DecStrongRef(const void *) {}
void RefBase::RefPtrCallback() {}
void RefBase::OnFirstStrongRef(const void *) {}
void RefBase::OnLastStrongRef(const void *) {}
void RefBase::OnLastWeakRef(const void *) {}
bool RefBase::OnAttemptPromoted(const void *) { return false; }
void WeakRefCounter::DecWeakRefCount(const void *) {}
Parcelable::Parcelable() : asRemote_(false), behavior_(0) {}
IRemoteObject::IRemoteObject(const std::u16string &d) : descriptor_(d) {}
bool IRemoteObject::IsProxyObject() const { return false; }
bool IRemoteObject::CheckObjectLegality() const { return true; }
bool IRemoteObject::Marshalling(Parcel &) const { return false; }
sptr<IRemoteBroker> IRemoteObject::AsInterface() { return nullptr; }

class MockStubRemote final : public IRemoteObject {
public:
    MockStubRemote() : IRemoteObject(u"ohos.hdi.uwb.v1_0.IUwbInterface") {}
    int32_t GetObjectRefCount() override { return 1; }
    int32_t SendRequest(uint32_t code, MessageParcel &, MessageParcel &, MessageOption &) override
    {
        g_last_cmd_id.store(code, std::memory_order_release);
        g_send_req_calls.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    bool AddDeathRecipient(const sptr<DeathRecipient> &) override { return false; }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &) override { return false; }
    int Dump(int, const std::vector<std::u16string> &) override { return 0; }
};

namespace HDI {
ObjectCollector &ObjectCollector::GetInstance()
{
    static ObjectCollector inst;
    return inst;
}
sptr<IRemoteObject> ObjectCollector::GetOrNewObject(const sptr<HdiBase> &, const std::u16string &)
{
    static MockStubRemote rem;
    return sptr<IRemoteObject>(&rem);
}
namespace Uwb {
namespace V1_0 {
class MockUwbSvc final : public IUwbInterface {
public:
    int32_t Open(const sptr<IUwbCallback> &) override { return 0; }
    int32_t Close() override { return 0; }
    int32_t SessionInit(int32_t) override { return 0; }
    int32_t GetSupportedUciVersion(int32_t &v) override { v = 0x200; return 0; }
    int32_t SendUciMessage(const std::vector<uint8_t> &, int32_t) override { return 0; }
    int32_t IoctlWithResponse(UwbCommand, const std::vector<uint8_t> &, std::vector<uint8_t> &) override { return 0; }
    int32_t GetVersion(uint32_t &maj, uint32_t &min) override { maj = 1; min = 0; return 0; }
};
sptr<IUwbInterface> IUwbInterface::Get(bool)
{
    static MockUwbSvc svc;
    return sptr<IUwbInterface>(&svc);
}
} // namespace V1_0
} // namespace Uwb
} // namespace HDI
} // namespace OHOS

extern "C" struct HdfDriverEntry *driverDesc;

int main()
{
    int fd0 = CountOpenFds();

    check(driverDesc != nullptr, "driverDesc non-null");
    check(driverDesc->moduleVersion == 1, "driverDesc->moduleVersion == 1");
    check(driverDesc->moduleName != nullptr && std::strcmp(driverDesc->moduleName, "uwb_interface_service") == 0,
          "driverDesc->moduleName == uwb_interface_service");
    check(driverDesc->Bind != nullptr && driverDesc->Init != nullptr && driverDesc->Release != nullptr,
          "driverDesc Bind/Init/Release populated");

    /* 1. Null deviceObject rejected cleanly */
    check(driverDesc->Bind(nullptr) == HDF_ERR_INVALID_OBJECT, "Bind(nullptr) returns HDF_ERR_INVALID_OBJECT");

    /* 2. HdfDeviceObjectSetInterfaceDesc error (<0) fails Bind cleanly without leaking host */
    struct HdfDeviceObject devErr{};
    g_set_desc_ret.store(HDF_ERR_INVALID_PARAM, std::memory_order_release);
    check(driverDesc->Bind(&devErr) == HDF_FAILURE && devErr.service == nullptr,
          "Bind fails cleanly when HdfDeviceObjectSetInterfaceDesc returns HDF_ERR_INVALID_PARAM");

    /* 3. Real .115 ABI: HdfDeviceObjectSetInterfaceDesc returns HDF_SUCCESS (0) -> Bind MUST succeed! */
    struct HdfDeviceObject devOk{};
    g_set_desc_ret.store(HDF_SUCCESS, std::memory_order_release);
    check(driverDesc->Bind(&devOk) == HDF_SUCCESS && devOk.service != nullptr && devOk.service->Dispatch != nullptr,
          "Bind succeeds on HDF_SUCCESS (0) from HdfDeviceObjectSetInterfaceDesc");
    check(g_last_desc == "ohos.hdi.uwb.v1_0.IUwbInterface",
          "Bind sets exact interface descriptor ohos.hdi.uwb.v1_0.IUwbInterface");
    check(driverDesc->Init(&devOk) == HDF_SUCCESS, "Init returns HDF_SUCCESS");

    /* 4. Dispatch forwards cmdId to stub->SendRequest */
    struct HdfDeviceIoClient cli{};
    cli.device = &devOk;
    int fakeData = 1, fakeReply = 2;
    int32_t drc = devOk.service->Dispatch(&cli, 42,
        reinterpret_cast<struct HdfSBuf *>(&fakeData),
        reinterpret_cast<struct HdfSBuf *>(&fakeReply));
    check(drc == 0 && g_send_req_calls.load() == 1 && g_last_cmd_id.load() == 42u,
          "Dispatch forwards cmdId=42 cleanly to stub->SendRequest");
    check(devOk.service->Dispatch(nullptr, 1, nullptr, nullptr) == HDF_ERR_INVALID_PARAM,
          "Dispatch rejects null client/sbuf cleanly");

    /* 5. Release frees HdfUwbInterfaceHost cleanly (ASan/LSan leak-free) */
    driverDesc->Release(&devOk);
    check(devOk.service == nullptr, "Release clears deviceObject->service");

    int fd1 = CountOpenFds();
    check(fd1 == fd0, "fd_delta == 0 across uwb_hdf_driver suite");
    std::printf("SUMMARY suite=mod11_w3_uwb_driver checks=%d fails=%d fd_delta=%d status=%s\n",
        g_checks.load(), g_fails.load(), fd1 - fd0, g_fails.load() == 0 ? "PASS" : "FAIL");
    return g_fails.load() == 0 ? 0 : 1;
}
