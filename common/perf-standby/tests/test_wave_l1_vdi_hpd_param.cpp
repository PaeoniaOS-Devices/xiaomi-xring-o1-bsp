/* SPDX-License-Identifier: Apache-2.0
 * test_wave_l1_vdi_hpd_param.cpp - Host C++ verification for Wave L1 R3 P0-1:
 *   1. NotifyDpHpdParam retries after transient SetParameter failure (rc != 0)
 *      and latches edge deduplication ONLY after rc == 0.
 *   2. Real SyncExternalDpLocked + DpHpdLoop emits dijun.dp.hpd_connected=1/0
 *      on physical DP plug/unplug in BOTH mirror mode (extended=0, where RS
 *      hotplug cb(1) is NOT called) AND rs_hotplug mode (extended=1).
 */
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_notify_hpd_event_for_test(void);
extern "C" void dijun_vdi_set_dp_hpd_param_hook_for_test(int (*fn)(const char *, const char *));
extern "C" void dijun_vdi_notify_dp_hpd_for_test(int connected);

namespace {

int g_checks = 0;
int g_fails = 0;

void check(bool cond, const char *what)
{
	g_checks++;
	if (!cond) {
		g_fails++;
		std::fprintf(stderr, "[FAIL] %s\n", what);
	}
}

std::mutex g_paramMu;
std::vector<std::pair<std::string, std::string>> g_paramCalls;
std::atomic<int> g_injectFailCount{0};

int MockSetParameter(const char *key, const char *val)
{
	std::lock_guard<std::mutex> lk(g_paramMu);
	g_paramCalls.emplace_back(key ? key : "", val ? val : "");
	int rem = g_injectFailCount.load();
	if (rem > 0) {
		g_injectFailCount.store(rem - 1);
		return -EAGAIN;
	}
	return 0;
}

std::mutex g_hpMu;
std::vector<std::pair<uint32_t, bool>> g_hpEvents;

void OnHotplug(uint32_t devId, bool connected, void *)
{
	std::lock_guard<std::mutex> lk(g_hpMu);
	g_hpEvents.emplace_back(devId, connected);
}

bool WaitForParamValue(const char *wantVal, int timeoutMs = 1500)
{
	for (int elapsed = 0; elapsed < timeoutMs; elapsed += 10) {
		{
			std::lock_guard<std::mutex> lk(g_paramMu);
			if (!g_paramCalls.empty() &&
			    g_paramCalls.back().first == "dijun.dp.hpd_connected" &&
			    g_paramCalls.back().second == wantVal) {
				return true;
			}
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
	return false;
}

void ResetRecorders(void)
{
	{
		std::lock_guard<std::mutex> lk(g_paramMu);
		g_paramCalls.clear();
	}
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		g_hpEvents.clear();
	}
	g_injectFailCount.store(0);
}

void TestRetryOnFailureAndEdgeDedup(void)
{
	ResetRecorders();
	dijun_vdi_set_dp_hpd_param_hook_for_test(MockSetParameter);

	/* Inject 2 transient failures on connected=1: MUST NOT latch s_last! */
	g_injectFailCount.store(2);
	dijun_vdi_notify_dp_hpd_for_test(1);
	dijun_vdi_notify_dp_hpd_for_test(1);
	dijun_vdi_notify_dp_hpd_for_test(1); /* 3rd attempt returns 0 and latches 1 */
	dijun_vdi_notify_dp_hpd_for_test(1); /* 4th attempt deduplicated (skipped) */

	{
		std::lock_guard<std::mutex> lk(g_paramMu);
		check(g_paramCalls.size() == 3u, "retry on rc!=0 then dedup after rc==0 (3 calls)");
		check(g_paramCalls[0].first == "dijun.dp.hpd_connected" && g_paramCalls[0].second == "1",
		      "call[0] dijun.dp.hpd_connected=1");
		check(g_paramCalls[2].second == "1", "call[2] succeeded after 2 retries");
	}

	/* Unplug edge: fail once, retry once -> succeeds, then dedups */
	g_injectFailCount.store(1);
	dijun_vdi_notify_dp_hpd_for_test(0);
	dijun_vdi_notify_dp_hpd_for_test(0);
	dijun_vdi_notify_dp_hpd_for_test(0);
	{
		std::lock_guard<std::mutex> lk(g_paramMu);
		check(g_paramCalls.size() == 5u, "unplug retried once then deduped (total 5 calls)");
		check(g_paramCalls[4].second == "0", "call[4] dijun.dp.hpd_connected=0");
	}
}

void TestMirrorAndRsHotplugModes(void)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.present_fence_make_real_pipe = 1;
	ResetRecorders();
	dijun_vdi_set_dp_hpd_param_hook_for_test(MockSetParameter);

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "RegHotPlugCallback ok");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "DSI-1 POWER_STATUS_ON ok");

	/* 1. Mirror mode (extended=0): RS hotplug cb(1) MUST NOT fire, but dijun.dp.hpd_connected MUST! */
	ResetRecorders();
	dijun_vdi_set_dp_hpd_param_hook_for_test(MockSetParameter);
	mock_set_dp_extended_conf("extended=0\n");
	mock_emit_dp_uevent(1);
	dijun_vdi_notify_hpd_event_for_test();
	check(WaitForParamValue("1"), "mirror mode plug emits dijun.dp.hpd_connected=1");
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		bool sawDev1 = false;
		for (const auto &ev : g_hpEvents) {
			if (ev.first == 1u) sawDev1 = true;
		}
		check(!sawDev1, "mirror mode does NOT deliver RS hotplug cb(1)");
	}

	mock_emit_dp_uevent(0);
	dijun_vdi_notify_hpd_event_for_test();
	check(WaitForParamValue("0"), "mirror mode unplug emits dijun.dp.hpd_connected=0");

	/* 2. rs_hotplug mode (extended=1): BOTH RS hotplug cb(1) AND dijun.dp.hpd_connected fire! */
	ResetRecorders();
	dijun_vdi_set_dp_hpd_param_hook_for_test(MockSetParameter);
	mock_set_dp_extended_conf("extended=1\n");
	mock_emit_dp_uevent(1);
	dijun_vdi_notify_hpd_event_for_test();
	check(WaitForParamValue("1"), "rs_hotplug mode plug emits dijun.dp.hpd_connected=1");
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		bool sawDev1Conn = false;
		for (const auto &ev : g_hpEvents) {
			if (ev.first == 1u && ev.second) sawDev1Conn = true;
		}
		check(sawDev1Conn, "rs_hotplug mode delivers RS hotplug cb(1, true)");
	}

	mock_emit_dp_uevent(0);
	dijun_vdi_notify_hpd_event_for_test();
	check(WaitForParamValue("0"), "rs_hotplug mode unplug emits dijun.dp.hpd_connected=0");

	dijun_vdi_set_dp_hpd_param_hook_for_test(nullptr);
}

} // namespace

int main(void)
{
	TestRetryOnFailureAndEdgeDedup();
	TestMirrorAndRsHotplugModes();
	std::printf("WAVE_L1_VDI_HPD_PARAM_TESTS checks=%d fail=%d\n", g_checks, g_fails);
	return g_fails == 0 ? 0 : 1;
}
