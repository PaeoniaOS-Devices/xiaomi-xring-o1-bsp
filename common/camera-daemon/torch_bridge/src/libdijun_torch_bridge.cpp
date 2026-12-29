/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_torch_core.hpp"

extern "C" {

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t CallSiteTypeId, void *TargetAddr, void *DiagData)
{
    (void)CallSiteTypeId;
    (void)TargetAddr;
    (void)DiagData;
}

__attribute__((visibility("default")))
int dijun_torch_init(void)
{
    return dijun_torch::TorchEngine::Instance().Init();
}

__attribute__((visibility("default")))
void dijun_torch_shutdown(void)
{
    dijun_torch::TorchEngine::Instance().Shutdown();
}

__attribute__((visibility("default")))
int dijun_torch_set(int enable, uint32_t req_ma)
{
    return dijun_torch::TorchEngine::Instance().Set(enable, req_ma);
}

__attribute__((visibility("default")))
int dijun_torch_set_dual(uint32_t led1_ma, uint32_t led2_ma)
{
    return dijun_torch::TorchEngine::Instance().SetDual(led1_ma, led2_ma);
}

__attribute__((visibility("default")))
int dijun_torch_set_level(float level, uint32_t *out_ma)
{
    return dijun_torch::TorchEngine::Instance().SetLevel(level, out_ma);
}

__attribute__((visibility("default")))
int dijun_torch_set_camera_busy(int busy)
{
    return dijun_torch::TorchEngine::Instance().SetCameraBusy(busy);
}

__attribute__((visibility("default")))
int dijun_torch_set_watchdog_ms(uint32_t timeout_ms)
{
    return dijun_torch::TorchEngine::Instance().SetWatchdogMs(timeout_ms);
}

__attribute__((visibility("default")))
int dijun_torch_set_callback(dijun_torch_evt_cb cb, void *user_ctx)
{
    return dijun_torch::TorchEngine::Instance().SetCallback(cb, user_ctx);
}

__attribute__((visibility("default")))
int dijun_torch_get_status(struct dijun_torch_status *out)
{
    return dijun_torch::TorchEngine::Instance().GetStatus(out);
}

__attribute__((visibility("default")))
const char *dijun_torch_build_tag(void)
{
    return DIJUN_TORCH_BUILD_TAG;
}

} // extern "C"
