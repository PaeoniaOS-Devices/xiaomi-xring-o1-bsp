/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Open-source replacement for libdisplay_engine_wrapper_service_1.1.z.so.
 * Preserves exact 1.1 HDI vtable/VTT ABI and delegates to DisplayEngineWrapperOH
 * in stock libdisplayengine_module.so, while intercepting FEATURE_GMP (3) and
 * FEATURE_XCC (4) to drive XRING O1 DPU_CRTC_POSTPQ_MUL_MATRIX via composer_vdi.
 */
#include "dijun_de_wrapper_abi.h"
#include "dijun_color_math.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <new>
#include <pthread.h>

namespace {

constexpr int32_t kMaxEffectExtSize = 20000;

pthread_mutex_t g_color_mu = PTHREAD_MUTEX_INITIALIZER;
dijun_color_pipeline g_color_pipe{};
dijun_de_mi_disp_policy_cache g_mi_disp_policy{};

using HiLogPrintFn = int (*)(int, int, unsigned int, const char *, const char *, ...);

uint64_t MonoNowNs() noexcept
{
	struct timespec ts {};
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0ULL;
	return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
	       static_cast<uint64_t>(ts.tv_nsec);
}

void DeHiLogMirror(int level, uint32_t minIntervalMs, const char *fmt, ...) noexcept
{
	static HiLogPrintFn s_fn = nullptr;
	static int s_probed = 0;
	static uint64_t s_lastNs = 0ULL;
	static uint32_t s_suppressed = 0u;

	if (fmt == nullptr)
		return;
	const int savedErrno = errno;
	if (__atomic_load_n(&s_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "HiLogPrint");
		HiLogPrintFn resolved = nullptr;
		if (sym != nullptr)
			std::memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&s_fn, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&s_probed, 1, __ATOMIC_RELEASE);
	}
	HiLogPrintFn fn = __atomic_load_n(&s_fn, __ATOMIC_RELAXED);
	if (fn == nullptr) {
		errno = savedErrno;
		return;
	}

	const uint64_t nowNs = MonoNowNs();
	const uint64_t minNs = static_cast<uint64_t>(minIntervalMs) * 1000000ULL;
	if (nowNs != 0ULL) {
		uint64_t prevNs = __atomic_load_n(&s_lastNs, __ATOMIC_RELAXED);
		for (;;) {
			if (minNs > 0ULL && prevNs != 0ULL &&
			    (nowNs <= prevNs || (nowNs - prevNs) < minNs)) {
				(void)__atomic_fetch_add(&s_suppressed, 1u, __ATOMIC_RELAXED);
				errno = savedErrno;
				return;
			}
			if (nowNs <= prevNs)
				break;
			if (__atomic_compare_exchange_n(&s_lastNs, &prevNs, nowNs, 1,
			    __ATOMIC_RELAXED, __ATOMIC_RELAXED))
				break;
		}
	}

	char msg[320];
	char out[384];
	va_list ap;
	va_start(ap, fmt);
	(void)std::vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	const uint32_t sup = __atomic_exchange_n(&s_suppressed, 0u, __ATOMIC_RELAXED);
	/* LogType 3 = LOG_CORE (matches composer_host / libdisplayengine_module.so). */
	if (sup > 0u) {
		(void)std::snprintf(out, sizeof(out), "%s (suppressed=%u)",
			msg, static_cast<unsigned>(sup));
		(void)fn(3, level, 0xD002515u, "DIJUN_DE_WRAPPER", "%{public}s", out);
	} else {
		(void)fn(3, level, 0xD002515u, "DIJUN_DE_WRAPPER", "%{public}s", msg);
	}
	errno = savedErrno;
}

} // namespace

namespace OHOS {
namespace HDI {
namespace Displayengine {

namespace V1_0 {

int32_t DisplayEngineCallbackService::OnEvent(int32_t eventId, int32_t value)
{
	(void)eventId;
	(void)value;
	return 0;
}

int32_t DisplayEngineCallbackService::OnEventWithData(int32_t eventId,
	const std::vector<uint8_t> &data)
{
	(void)eventId;
	(void)data;
	return 0;
}

} // namespace V1_0

namespace V1_1 {

int32_t DisplayEngineWrapperService::Init()
{
	if (impl_ == nullptr) {
		impl_ = std::make_shared<DisplayEngineWrapperOH>();
	}
	return impl_ != nullptr ? 0 : -1;
}

int32_t DisplayEngineWrapperService::GetSupported(int32_t feature)
{
	static uint32_t s_overrideLoggedMask = 0u;
	if (impl_ == nullptr)
		return -1;
	if (feature == DIJUN_DE_FEATURE_MI_DISP_CTRL || feature == DIJUN_DE_FEATURE_AMBIENT_CCT)
		return 1;
	int32_t rc = impl_->GetSupported(feature);
	if ((feature == DIJUN_DE_FEATURE_GMP || feature == DIJUN_DE_FEATURE_XCC) && rc <= 0) {
		const uint32_t bit = (feature == DIJUN_DE_FEATURE_GMP) ? 1u : 2u;
		if ((__atomic_fetch_or(&s_overrideLoggedMask, bit, __ATOMIC_RELAXED) & bit) == 0u) {
			DeHiLogMirror(5, 0u, "get-supported feat=%d backend=%d -> 1",
				static_cast<int>(feature), static_cast<int>(rc));
		}
		return 1;
	}
	return rc;
}

int32_t DisplayEngineWrapperService::SetHardwareEffect(int32_t feature, int32_t mode,
	const std::vector<uint8_t> &data)
{
	if (impl_ == nullptr)
		return -1;

	int handled = 0;
	int changed = 0;
	int publishRc = 0;
	int ipcRc = 0;
	dijun_color_effect_state st{};

	if (feature == DIJUN_DE_FEATURE_MI_DISP_CTRL) {
		pthread_mutex_lock(&g_color_mu);
		if (!g_mi_disp_policy.initialized)
			dijun_de_mi_disp_policy_init(&g_mi_disp_policy);
		const dijun_de_mi_disp_policy_cache snap = g_mi_disp_policy;
		handled = dijun_de_mi_disp_policy_apply(&g_mi_disp_policy, mode,
			data.empty() ? nullptr : data.data(), data.size(), &changed);
		if (handled < 0) {
			g_mi_disp_policy = snap;
		} else if (handled > 0 && changed != 0) {
			publishRc = dijun_de_mi_disp_policy_publish_and_notify(&g_mi_disp_policy,
				nullptr, nullptr, &ipcRc);
			if (publishRc != 0)
				g_mi_disp_policy = snap;
		}
		pthread_mutex_unlock(&g_color_mu);
		if (handled <= 0 || publishRc != 0)
			return -1;
		return 0;
	}

	if (feature == DIJUN_DE_FEATURE_AMBIENT_CCT) {
		if (data.size() < 8u)
			return -1;
		uint32_t cct_k = 0u;
		uint32_t lux = 0u;
		uint64_t ts_ns = 0ull;
		std::memcpy(&cct_k, data.data(), sizeof(cct_k));
		std::memcpy(&lux, data.data() + 4u, sizeof(lux));
		if (data.size() >= 16u)
			std::memcpy(&ts_ns, data.data() + 8u, sizeof(ts_ns));
		if (cct_k < 2000u || cct_k > 12000u || lux > 200000u)
			return -1;
		(void)dijun_de_notify_ambient_cct_ipc(cct_k, lux, ts_ns, nullptr);
		return 0;
	}

	if (feature == DIJUN_DE_FEATURE_GMP || feature == DIJUN_DE_FEATURE_XCC) {
		bool retriedIpc = false;
		uint32_t retrySeq = 0u;
		pthread_mutex_lock(&g_color_mu);
		if (!g_color_pipe.initialized)
			dijun_color_pipeline_init(&g_color_pipe);
		const dijun_color_pipeline snap = g_color_pipe;
		handled = dijun_color_pipeline_apply(&g_color_pipe, feature, mode,
			data.empty() ? nullptr : data.data(), data.size(), &st, &changed);
		if (handled < 0) {
			g_color_pipe = snap;
		} else if (handled > 0 && changed != 0) {
			publishRc = dijun_color_publish_state_and_notify(&st,
				nullptr, nullptr, &ipcRc);
			if (publishRc != 0) {
				g_color_pipe = snap;
			} else {
				g_color_pipe.pending_notify = (ipcRc != 0) ? 1 : 0;
			}
		} else if (g_color_pipe.pending_notify != 0 && g_color_pipe.last_state.seq != 0u) {
			retrySeq = g_color_pipe.last_state.seq;
			ipcRc = dijun_color_notify_ipc(retrySeq, nullptr);
			retriedIpc = true;
			if (ipcRc == 0)
				g_color_pipe.pending_notify = 0;
		}
		pthread_mutex_unlock(&g_color_mu);

		if (handled > 0 && changed != 0) {
			/*
			 * Deduplicated W-level (5) receipt on real mode/matrix changes only
			 * (changed == 0 is already suppressed so repeated identical frames
			 * produce zero log spam while Standard/Vivid/ColorTemp transitions
			 * always appear in live C02515 hilog).
			 */
			DeHiLogMirror(5, 0u,
				"set-effect feat=%d mode=0x%x len=%zu seq=%u flags=0x%x gmp=0x%x xcc=0x%x pub=%d ipc=%d diag=[%d,%d,%d]",
				static_cast<int>(feature), static_cast<unsigned>(mode), data.size(),
				static_cast<unsigned>(st.seq), static_cast<unsigned>(st.flags),
				static_cast<unsigned>(st.color_mode),
				static_cast<unsigned>(st.xcc_mode),
				publishRc, ipcRc,
				static_cast<int>(st.matrix[0]),
				static_cast<int>(st.matrix[4]),
				static_cast<int>(st.matrix[8]));
		} else if (handled < 0) {
			DeHiLogMirror(5, 200u,
				"set-effect reject feat=%d mode=0x%x len=%zu rc=%d",
				static_cast<int>(feature), static_cast<unsigned>(mode),
				data.size(), handled);
		} else if (retriedIpc) {
			DeHiLogMirror(5, 200u,
				"set-effect retry-ipc feat=%d mode=0x%x seq=%u ipc=%d",
				static_cast<int>(feature), static_cast<unsigned>(mode),
				static_cast<unsigned>(retrySeq), ipcRc);
		} else if (handled == 0) {
			DeHiLogMirror(4, 250u,
				"set-effect passthrough feat=%d mode=0x%x len=%zu",
				static_cast<int>(feature), static_cast<unsigned>(mode), data.size());
		}
	}

	if (handled < 0)
		return -1;
	const int32_t backendRc = impl_->SetHardwareEffect(feature, mode, data);
	if (handled > 0 && publishRc != 0)
		return backendRc != 0 ? backendRc : -1;
	if (handled > 0 && publishRc == 0 && backendRc != 0)
		return 0;
	return backendRc;
}

int32_t DisplayEngineWrapperService::GetHardwareEffect(int32_t feature, int32_t mode,
	std::vector<uint8_t> &data)
{
	if (impl_ == nullptr)
		return -1;
	return impl_->GetHardwareEffect(feature, mode, data);
}

int32_t DisplayEngineWrapperService::GetHardwareEffectExt(int32_t feature, int32_t mode,
	int32_t size, std::vector<uint8_t> &data)
{
	if (impl_ == nullptr)
		return -1;
	if (size < 1 || size > kMaxEffectExtSize) {
		DeHiLogMirror(5, 200u, "get-effect-ext bad size=%d max=%d",
			static_cast<int>(size), static_cast<int>(kMaxEffectExtSize));
		return -1;
	}
	const size_t want = static_cast<size_t>(size);
	if (data.size() < want) {
		data.resize(want, 0u);
	} else if (data.size() > want) {
		data.resize(want);
	}
	return impl_->GetHardwareEffectExt(feature, mode, size, data);
}

int32_t DisplayEngineWrapperService::RegisterCallback(
	const OHOS::sptr<V1_0::IDisplayEngineCallback> &callback)
{
	if (impl_ == nullptr)
		return -1;
	return impl_->RegisterCallback(callback);
}

} // namespace V1_1
} // namespace Displayengine
} // namespace HDI
} // namespace OHOS

extern "C" __attribute__((visibility("default")))
void *DisplayEngineWrapperImplGetInstance(void)
{
	auto *svc = new (std::nothrow)
		OHOS::HDI::Displayengine::V1_1::DisplayEngineWrapperService();
	if (svc == nullptr)
		return nullptr;
	if (svc->Init() != 0) {
		delete svc;
		return nullptr;
	}
	return static_cast<OHOS::HDI::Displayengine::V1_1::IDisplayEngineWrapper *>(svc);
}

#ifdef DIJUN_DE_HOST_TEST
extern "C" void dijun_de_wrapper_test_reset(void)
{
	pthread_mutex_lock(&g_color_mu);
	dijun_color_pipeline_init(&g_color_pipe);
	dijun_de_mi_disp_policy_init(&g_mi_disp_policy);
	pthread_mutex_unlock(&g_color_mu);
}
#endif
