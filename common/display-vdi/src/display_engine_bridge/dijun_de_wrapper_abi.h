/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Binary-exact OpenHarmony 7.0 (.130 SP10) Displayengine HDI V1_0/V1_1 ABI header.
 *
 * Verified against donor libdisplay_engine_wrapper_service_1.1.z.so:
 *   - sizeof(DisplayEngineWrapperService) == 0x28 (vptr + shared_ptr<OH> + vbase RefBase)
 *   - _ZTV DisplayEngineWrapperService == 0xf0 (30 qwords), vbase offset +24
 *   - sizeof(DisplayEngineCallbackService) == 0x18 (vptr + vbase RefBase)
 *   - _ZTV DisplayEngineCallbackService == 0xd8 (27 qwords), vbase offset +8
 *   - sizeof(DisplayEngineWrapperOH) == 0x08 (vptr only; ~DisplayEngineWrapperOH is slot 0)
 */
#ifndef DIJUN_DE_WRAPPER_ABI_H
#define DIJUN_DE_WRAPPER_ABI_H

#ifndef DIJUN_DE_HOST_TEST
#include <no_abort_libcpp.h>
#endif

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#ifdef DIJUN_DE_HOST_TEST
namespace OHOS {
class RefBase {
public:
	RefBase() = default;
	virtual ~RefBase() = default;
	virtual void RefPtrCallback() {}
	virtual void OnFirstStrongRef(const void *) {}
	virtual void OnLastStrongRef(const void *) {}
	virtual void OnLastWeakRef(const void *) {}
	virtual bool OnAttemptPromoted(const void *) { return true; }
	virtual bool CanPromote() { return true; }
private:
	[[maybe_unused]] void *refs_{nullptr};
};
template <typename T>
class sptr {
public:
	sptr() = default;
	explicit sptr(T *p) : ptr_(p) {}
	T *GetRefPtr() const { return ptr_; }
private:
	T *ptr_{nullptr};
};
} // namespace OHOS
#else
#include <refbase.h>
#endif

namespace OHOS {
namespace HDI {
class HdiBase : virtual public OHOS::RefBase {
public:
	HdiBase() = default;
	virtual ~HdiBase() = default;
};

namespace Displayengine {
namespace V1_0 {

class IDisplayEngineCallback : public OHOS::HDI::HdiBase {
public:
	virtual ~IDisplayEngineCallback() = default;
	virtual int32_t OnEvent(int32_t eventId, int32_t value) = 0;
	virtual int32_t OnEventWithData(int32_t eventId, const std::vector<uint8_t> &data) = 0;
	virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
	{
		majorVer = 1u;
		minorVer = 0u;
		return 0;
	}
	virtual bool IsProxy() { return false; }
	virtual const std::u16string GetDesc()
	{
		return std::u16string(u"ohos.hdi.displayengine.v1_0.IDisplayEngineCallback");
	}
};

class IDisplayEngineWrapper : public OHOS::HDI::HdiBase {
public:
	virtual ~IDisplayEngineWrapper() = default;
	virtual int32_t GetSupported(int32_t feature) = 0;
	virtual int32_t SetHardwareEffect(int32_t feature, int32_t mode,
		const std::vector<uint8_t> &data) = 0;
	virtual int32_t GetHardwareEffect(int32_t feature, int32_t mode,
		std::vector<uint8_t> &data) = 0;
	virtual int32_t RegisterCallback(const OHOS::sptr<IDisplayEngineCallback> &callback) = 0;
	virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
	{
		majorVer = 1u;
		minorVer = 0u;
		return 0;
	}
	virtual bool IsProxy() { return false; }
	virtual const std::u16string GetDesc()
	{
		return std::u16string(u"ohos.hdi.displayengine.v1_0.IDisplayEngineWrapper");
	}
};

class __attribute__((visibility("default"))) DisplayEngineCallbackService
	: public IDisplayEngineCallback {
public:
	DisplayEngineCallbackService() = default;
	~DisplayEngineCallbackService() override = default;
	int32_t OnEvent(int32_t eventId, int32_t value) override;
	int32_t OnEventWithData(int32_t eventId, const std::vector<uint8_t> &data) override;
};

} // namespace V1_0

namespace V1_1 {

class IDisplayEngineWrapper : public V1_0::IDisplayEngineWrapper {
public:
	virtual ~IDisplayEngineWrapper() = default;
	int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer) override
	{
		majorVer = 1u;
		minorVer = 1u;
		return 0;
	}
	bool IsProxy() override { return false; }
	const std::u16string GetDesc() override
	{
		return std::u16string(u"ohos.hdi.displayengine.v1_1.IDisplayEngineWrapper");
	}
	virtual int32_t GetHardwareEffectExt(int32_t feature, int32_t mode, int32_t size,
		std::vector<uint8_t> &data) = 0;
};

} // namespace V1_1
} // namespace Displayengine
} // namespace HDI
} // namespace OHOS

/* External vendor backend class provided by libdisplayengine_module.so (read-only). */
class __attribute__((visibility("default"))) DisplayEngineWrapperOH {
public:
	DisplayEngineWrapperOH();
	virtual ~DisplayEngineWrapperOH() = default;
	int32_t GetSupported(int32_t feature);
	int32_t SetHardwareEffect(int32_t feature, int32_t mode, const std::vector<uint8_t> &data);
	int32_t GetHardwareEffect(int32_t feature, int32_t mode, std::vector<uint8_t> &data);
	int32_t GetHardwareEffectExt(int32_t feature, int32_t mode, int32_t size,
		std::vector<uint8_t> &data);
	int32_t RegisterCallback(
		const OHOS::sptr<OHOS::HDI::Displayengine::V1_0::IDisplayEngineCallback> &callback);
};

static_assert(sizeof(DisplayEngineWrapperOH) == 8u,
	"DisplayEngineWrapperOH must match 8-byte vptr-only ABI");

namespace OHOS {
namespace HDI {
namespace Displayengine {
namespace V1_1 {

class __attribute__((visibility("default"))) DisplayEngineWrapperService
	: public IDisplayEngineWrapper {
public:
	DisplayEngineWrapperService() = default;
	~DisplayEngineWrapperService() override = default;
	int32_t Init();
	int32_t GetSupported(int32_t feature) override;
	int32_t SetHardwareEffect(int32_t feature, int32_t mode,
		const std::vector<uint8_t> &data) override;
	int32_t GetHardwareEffect(int32_t feature, int32_t mode,
		std::vector<uint8_t> &data) override;
	int32_t RegisterCallback(
		const OHOS::sptr<V1_0::IDisplayEngineCallback> &callback) override;
	int32_t GetHardwareEffectExt(int32_t feature, int32_t mode, int32_t size,
		std::vector<uint8_t> &data) override;

private:
	std::shared_ptr<DisplayEngineWrapperOH> impl_;
};

} // namespace V1_1
} // namespace Displayengine
} // namespace HDI
} // namespace OHOS

#ifndef DIJUN_DE_HOST_TEST
static_assert(sizeof(OHOS::HDI::Displayengine::V1_1::DisplayEngineWrapperService) == 0x28u,
	"DisplayEngineWrapperService must be 40 bytes");
static_assert(sizeof(OHOS::HDI::Displayengine::V1_0::DisplayEngineCallbackService) == 0x18u,
	"DisplayEngineCallbackService must be 24 bytes");
#endif

#endif /* DIJUN_DE_WRAPPER_ABI_H */
