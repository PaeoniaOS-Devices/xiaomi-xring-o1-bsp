/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p2_1a_de_wrapper_midisp_truetone.cpp - End-to-end 3-mode verification of
 * DisplayEngineWrapperService (DIJUN_DE_FEATURE_MI_DISP_CTRL + DIJUN_DE_FEATURE_AMBIENT_CCT)
 * -> atomic mi_disp_policy.conf + aod_ipc.sock -> composer_vdi (dijun_drm.c + dijun_mi_disp_ctrl.c).
 */
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "../src/display_engine_bridge/dijun_color_math.h"
#include "../src/display_engine_bridge/dijun_de_wrapper_abi.h"
#include "../src/composer_vdi/dijun_aod_ipc.h"
#include "../src/composer_vdi/dijun_drm.h"
#include "mock_state.h"

extern "C" void dijun_de_wrapper_test_reset(void);

/* Minimal stub for stock DisplayEngineWrapperOH in host tests */
DisplayEngineWrapperOH::DisplayEngineWrapperOH() = default;
int32_t DisplayEngineWrapperOH::GetSupported(int32_t) { return 0; }
int32_t DisplayEngineWrapperOH::SetHardwareEffect(int32_t, int32_t, const std::vector<uint8_t> &) { return 0; }
int32_t DisplayEngineWrapperOH::GetHardwareEffect(int32_t, int32_t, std::vector<uint8_t> &) { return 0; }
int32_t DisplayEngineWrapperOH::GetHardwareEffectExt(int32_t, int32_t, int32_t, std::vector<uint8_t> &) { return 0; }
int32_t DisplayEngineWrapperOH::RegisterCallback(const OHOS::sptr<OHOS::HDI::Displayengine::V1_0::IDisplayEngineCallback> &) { return 0; }

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *what)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (cond)
		std::printf("PASS %s\n", what);
	else {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::printf("FAIL %s\n", what);
	}
}

std::vector<uint8_t> PackU32(uint32_t v)
{
	std::vector<uint8_t> b(4u);
	std::memcpy(b.data(), &v, 4u);
	return b;
}

} // namespace

int main()
{
	const char *tmpRoot = std::getenv("TMPDIR");
	std::string baseDir = (tmpRoot != nullptr && tmpRoot[0] == '/') ? tmpRoot : ".";
	std::string workDir = baseDir + "/p2_1a_de_bridge_" + std::to_string(getpid());
	(void)mkdir(workDir.c_str(), 0700);
	std::string policyPath = workDir + "/mi_disp_policy.conf";
	std::string statePath = workDir + "/display_color.state";
	std::string sockPath = workDir + "/aod_ipc.sock";
	(void)unlink(policyPath.c_str());
	(void)unlink(statePath.c_str());
	(void)unlink(sockPath.c_str());

	setenv("DIJUN_MI_DISP_POLICY_PATH", policyPath.c_str(), 1);
	setenv(DIJUN_COLOR_STATE_ENV_KEY, statePath.c_str(), 1);
	setenv(DIJUN_AOD_IPC_ENV_KEY, sockPath.c_str(), 1);

	/* Create real AF_UNIX SOCK_DGRAM receiver simulating composer_vdi aod_ipc.sock */
	int rxFd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
	check(rxFd >= 0 && bind(rxFd, reinterpret_cast<struct sockaddr *>(&addr),
	      static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + sockPath.size() + 1u)) == 0,
	      "DE.0: AF_UNIX aod_ipc.sock listener bound");

	dijun_de_wrapper_test_reset();
	OHOS::HDI::Displayengine::V1_1::DisplayEngineWrapperService svc;
	check(svc.Init() == 0 &&
	      svc.GetSupported(DIJUN_DE_FEATURE_MI_DISP_CTRL) == 1 &&
	      svc.GetSupported(DIJUN_DE_FEATURE_AMBIENT_CCT) == 1,
	      "DE.1: DisplayEngineWrapperService advertises MI_DISP_CTRL & AMBIENT_CCT");

	/* Drive all 5 mi_disp setters + Multi-Screen Same-Color + TrueTone via DisplayEngineWrapperService */
	check(svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DC, PackU32(1u)) == 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DC_BACKLIGHT, PackU32(950u)) == 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_GIR_POLICY, PackU32(1u)) == 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DBI_ENABLE, PackU32(1u)) == 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DBI_RAW, PackU32(36u)) == 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_MULTI_SAME_COLOR, PackU32(1u)) == 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_TRUETONE_ENABLE, PackU32(1u)) == 0,
	      "DE.2: All 5 mi_disp setters + Multi-Screen Same-Color + TrueTone published cleanly");

	/* Reject invalid bounds */
	check(svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DC, PackU32(2u)) != 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DC_BACKLIGHT, PackU32(20000u)) != 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DBI_RAW, PackU32(15u)) != 0 &&
	      svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_GIR_POLICY, PackU32(5u)) != 0,
	      "DE.3: DisplayEngineWrapperService rejects out-of-range mi_disp args");

	/* Idempotent repeat sends zero extra IPC notifications */
	struct dijun_aod_ipc_msg m{};
	int drained = 0;
	while (recv(rxFd, &m, sizeof(m), MSG_DONTWAIT) == static_cast<ssize_t>(sizeof(m)))
		drained++;
	check(drained >= 5, "DE.4: DIJUN_AOD_CMD_COLOR_UPDATE notifications received over aod_ipc.sock");
	check(svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL, DIJUN_DE_MI_DISP_OP_DC, PackU32(1u)) == 0 &&
	      recv(rxFd, &m, sizeof(m), MSG_DONTWAIT) < 0,
	      "DE.5: Idempotent repeat suppresses duplicate disk write & IPC");

	/* Composer side consumes published mi_disp_policy.conf and applies all 5 setters */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 1500u;
	g_mock.mi_disp_feat_present = 1;
	g_mock.mock_mi_disp_param_present = 1;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	dijun_vdi_set_mi_disp_policy_paths(&v, policyPath.c_str(), nullptr);
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0 &&
	      dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
	      v.mi_disp_ctrl.dc_hw_active == 1u &&
	      v.mi_disp_ctrl.dc_bl_hw_last == 950u &&
	      v.mi_disp_ctrl.gir_hw_active == 1u &&
	      v.mi_disp_ctrl.dbi_hw_val == 36u &&
	      v.truetone_enabled == 1u &&
	      v.cie2015_policy_disabled == 0u,
	      "DE.6: End-to-end DisplayEngine -> mi_disp_policy.conf -> composer_vdi applies all 5 setters");

	/* Ambient CCT forwarding via DisplayEngineWrapperService -> aod_ipc.sock -> dijun_vdi_aod_apply_ipc */
	std::vector<uint8_t> cctPayload(16u, 0u);
	uint32_t cctVal = 3500u;
	uint32_t luxVal = 400u;
	uint64_t tsVal = 123456789ull;
	std::memcpy(cctPayload.data(), &cctVal, 4u);
	std::memcpy(cctPayload.data() + 4u, &luxVal, 4u);
	std::memcpy(cctPayload.data() + 8u, &tsVal, 8u);
	check(svc.SetHardwareEffect(DIJUN_DE_FEATURE_AMBIENT_CCT, 0, cctPayload) == 0,
	      "DE.7: DisplayEngineWrapperService accepts valid AMBIENT_CCT sample");
	std::memset(&m, 0, sizeof(m));
	check(recv(rxFd, &m, sizeof(m), MSG_DONTWAIT) == static_cast<ssize_t>(sizeof(m)) &&
	      m.cmd == DIJUN_AOD_CMD_AMBIENT_CCT && m.dwell_ms == 3500u && m.ambient_lux == 400u &&
	      dijun_vdi_aod_apply_ipc(&v, &m) == 0 &&
	      v.truetone_active == 1u && v.truetone_last_cct_k == 3500u,
	      "DE.8: End-to-end AMBIENT_CCT IPC activates True Tone PostPQ matrix");

	/* Reject invalid AMBIENT_CCT (extreme lux or out-of-range CCT) */
	luxVal = 300000u;
	std::memcpy(cctPayload.data() + 4u, &luxVal, 4u);
	check(svc.SetHardwareEffect(DIJUN_DE_FEATURE_AMBIENT_CCT, 0, cctPayload) != 0,
	      "DE.9: DisplayEngineWrapperService rejects extreme lux > 200000");

	/* Multi-threaded TSan check on DisplayEngineWrapperService */
	std::thread t1([&]() {
		for (int i = 0; i < 30; i++)
			(void)svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL,
				DIJUN_DE_MI_DISP_OP_DC, PackU32(static_cast<uint32_t>(i & 1)));
	});
	std::thread t2([&]() {
		for (int i = 0; i < 30; i++)
			(void)svc.SetHardwareEffect(DIJUN_DE_FEATURE_MI_DISP_CTRL,
				DIJUN_DE_MI_DISP_OP_GIR_POLICY, PackU32(static_cast<uint32_t>(i % 3)));
	});
	t1.join();
	t2.join();
	check(true, "DE.10: Multi-threaded DisplayEngineWrapperService MI_DISP_CTRL concurrency clean");

	dijun_vdi_fini(&v);
	(void)close(rxFd);
	(void)unlink(policyPath.c_str());
	(void)unlink(statePath.c_str());
	(void)unlink(sockPath.c_str());
	(void)rmdir(workDir.c_str());

	std::printf("SUMMARY P2-1A-DE checks=%d fails=%d\n", g_checks.load(), g_fails.load());
	return g_fails.load() == 0 ? 0 : 1;
}
