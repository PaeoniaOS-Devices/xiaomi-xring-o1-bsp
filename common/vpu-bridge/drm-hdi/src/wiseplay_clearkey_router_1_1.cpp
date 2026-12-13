/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Clean, Zero-HiTEE OpenHarmony DRM V1_1 ClearKey 1.1 + Fast WisePlay=false Router for dijun (XRING O1)
 * SONAME: libmedia_key_system_factory_wiseplay_service_1.1.z.so
 *
 * MOD11-W3 Contract (#129 Adversarial Hardening):
 *   1. Strict ROADMAP Pool 2 compliance: ZERO Huawei HiTEE / iTrustee / WisePlay L1 TA.
 *   2. Stateless <50ns lock-free O(1) isSupported=false for "com.wiseplay.drm" and any
 *      non-ClearKey / HW_CRYPTO scheme so streaming apps immediately negotiate 4K/HDR clear streams.
 *   3. Always reports ClearKey 1.1 ("org.w3.clearkey", "e2719d58-a985-b3c9-781a-b030af78d30e") in
 *      GetMediaKeySystemDescription() and creates ClearKeySystemImpl directly in
 *      CreateMediaKeySystem() / CreateMediaKeySystemWithBundleName() without any cross-thread
 *      mutable lastMatchedClearKey_/slotTid_ state (fixes cold-boot misregistration & thread races).
 *   4. On-demand zero-resident hosting via chip_prod_b wiseplay_host (hostId=41, preload=2) +
 *      drm_plugin_lazyloding.cfg ["wiseplay_service"] -> ZERO new SELinux domains (new_domains=0).
 *   5. Binary-exact .115 vtable slots (slot 2 = +0x10 IsMediaKeySystemSupported,
 *      slot 8 = +0x40 CreateMediaKeySystemWithBundleName).
 */
#include "clearkey_core.h"

namespace OHOS {
namespace HDI {
namespace WisePlay {

class __attribute__((visibility("default"))) WisePlayDfxReporter {
public:
    WisePlayDfxReporter() noexcept;
    ~WisePlayDfxReporter() noexcept;
    void ReportWisePlayStorageInfo() noexcept;
    uint64_t GetWisePlayStorageRomSize() noexcept;
    bool IsReportedExceedOneDay() noexcept;
};

WisePlayDfxReporter::WisePlayDfxReporter() noexcept = default;
WisePlayDfxReporter::~WisePlayDfxReporter() noexcept = default;

void WisePlayDfxReporter::ReportWisePlayStorageInfo() noexcept
{
}

uint64_t WisePlayDfxReporter::GetWisePlayStorageRomSize() noexcept
{
    return 0ULL;
}

bool WisePlayDfxReporter::IsReportedExceedOneDay() noexcept
{
    return false;
}

class __attribute__((visibility("default"))) WisePlayFactoryService final
    : public Drm::V1_1::IMediaKeySystemFactory {
public:
    explicit WisePlayFactoryService(bool closeDecryptFds = true) noexcept
        : closeDecryptFds_(closeDecryptFds)
    {
    }

    ~WisePlayFactoryService() override = default;

    int32_t IsMediaKeySystemSupported(const std::string &name,
        const std::string &mimeType,
        Drm::V1_0::ContentProtectionLevel level,
        bool &isSupported) override
    {
        (void)mimeType;
        queryCount_.fetch_add(1U, std::memory_order_relaxed);
        /* Lock-free O(1) stateless decision:
         *   - Standard W3C ClearKey 1.1 / ClearPlay SW_CRYPTO -> true
         *   - com.wiseplay.drm & all HW_CRYPTO schemes -> false in <50ns */
        if (Drm::ClearKey::IsClearKeySchemeName(name) &&
            level <= Drm::V1_0::CONTENT_PROTECTION_LEVEL_SW_CRYPTO) {
            isSupported = true;
            return Drm::ClearKey::DRM_HDF_SUCCESS;
        }
        isSupported = false;
        return Drm::ClearKey::DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySystem(OHOS::sptr<Drm::V1_0::IMediaKeySystem> &keySystem) override
    {
        return CreateMediaKeySystemWithBundleName("", keySystem);
    }

    int32_t GetMediaKeySystemDescription(std::string &name, std::string &uuid) override
    {
        /* MOD11-W3: Always register as W3C ClearKey 1.1 so cold-boot MediaKeySystemManager
         * discovery never falls into com.wiseplay.drm misregistration. */
        name.assign("org.w3.clearkey");
        uuid.assign("e2719d58-a985-b3c9-781a-b030af78d30e");
        return Drm::ClearKey::DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySystemWithBundleName(const std::string &bundleName,
        OHOS::sptr<Drm::V1_0::IMediaKeySystem> &keySystem) override
    {
        OHOS::sptr<Drm::ClearKey::ClearKeySystemImpl> inst =
            new (std::nothrow) Drm::ClearKey::ClearKeySystemImpl(bundleName, closeDecryptFds_);
        if (inst == nullptr) {
            keySystem = nullptr;
            return Drm::ClearKey::DRM_HDF_FAILURE;
        }
        keySystem = inst;
        return Drm::ClearKey::DRM_HDF_SUCCESS;
    }

    uint64_t GetQueryCount() const noexcept
    {
        return queryCount_.load(std::memory_order_relaxed);
    }

private:
    bool closeDecryptFds_{true};
    std::atomic<uint64_t> queryCount_{0};
};

} // namespace WisePlay
} // namespace HDI
} // namespace OHOS

#ifndef DIJUN_DRM_HOST_TEST
extern "C" __attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t callSiteTypeId, void *targetAddr, void *diagData)
{
    (void)callSiteTypeId;
    (void)targetAddr;
    (void)diagData;
}
#endif

extern "C" __attribute__((visibility("default")))
void *WisePlayRouterFactoryCreateForTest(int closeDecryptFds)
{
    auto *service = new (std::nothrow) OHOS::HDI::WisePlay::WisePlayFactoryService(closeDecryptFds != 0);
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}

extern "C" __attribute__((visibility("default")))
void *MediaKeySystemFactoryImplGetInstance(void)
{
    auto *service = new (std::nothrow) OHOS::HDI::WisePlay::WisePlayFactoryService(true);
    return static_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(service);
}
