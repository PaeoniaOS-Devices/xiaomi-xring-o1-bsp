/* SPDX-License-Identifier: MIT */
/*
 * Independent OHOS musl IBatteryInterface 2.0 (Strictly Read-Only Edition for S6).
 * Matches .115 donor ABI:
 *   - SONAME: libbattery_interface_service_2.0.z.so
 *   - Factory: extern "C" IBatteryInterface *BatteryInterfaceImplGetInstance(void)
 *   - 46-slot vtable ending with OHOS::RefBase::CanPromote() at slot 45
 *   - Zero sysfs writes / zero charger node touches / zero abort
 */

#ifndef OHOS_HDI_BATTERY_V2_0_BATTERY_INTERFACE_IMPL_H
#define OHOS_HDI_BATTERY_V2_0_BATTERY_INTERFACE_IMPL_H

#include <pthread.h>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

#include "battery/v2_0/ibattery_interface.h"
#include "dijun_battery_ro.h"

namespace OHOS {
namespace HDI {
namespace Battery {
namespace V2_0 {

class BatteryInterfaceImpl : public IBatteryInterface {
public:
    BatteryInterfaceImpl();
    ~BatteryInterfaceImpl() override;

    int32_t Init();

    int32_t Register(const sptr<IBatteryCallback>& event) override;
    int32_t UnRegister() override;
    int32_t ChangePath(const std::string& path) override;
    int32_t GetCapacity(int32_t& capacity) override;
    int32_t GetVoltage(int32_t& voltage) override;
    int32_t GetTemperature(int32_t& temperature) override;
    int32_t GetHealthState(BatteryHealthState& healthState) override;
    int32_t GetPluggedType(BatteryPluggedType& pluggedType) override;
    int32_t GetChargeState(BatteryChargeState& chargeState) override;
    int32_t GetPresent(bool& present) override;
    int32_t GetTechnology(std::string& technology) override;
    int32_t GetTotalEnergy(int32_t& totalEnergy) override;
    int32_t GetCurrentAverage(int32_t& curAverage) override;
    int32_t GetCurrentNow(int32_t& curNow) override;
    int32_t GetRemainEnergy(int32_t& remainEnergy) override;
    int32_t GetBatteryInfo(BatteryInfo& info) override;
    int32_t SetChargingLimit(const std::vector<ChargingLimit>& chargingLimit) override;
    int32_t GetChargeType(ChargeType& type) override;
    int32_t SetBatteryConfig(const std::string& sceneName, const std::string& value) override;
    int32_t GetBatteryConfig(const std::string& sceneName, std::string& value) override;
    int32_t IsBatteryConfigSupported(const std::string& sceneName, bool& value) override;

private:
    static void* MonitorThreadEntry(void* arg);
    void MonitorLoop();
    int32_t StartMonitorLocked();
    void StopMonitor();
    void WakeMonitorLocked();
    __attribute__((visibility("hidden"))) void GetCachedSnapshot(DijunBatteryRoSnapshot& out);
    __attribute__((visibility("hidden"))) void PublishCachedSnapshot(const DijunBatteryRoSnapshot& snap,
                                                                     uint64_t expectedEpoch);
    __attribute__((visibility("hidden"))) void InvalidateCachedSnapshot();
    __attribute__((visibility("hidden"))) void CloseUeventFdIfMatch(int fd, bool already_invalid);
    __attribute__((visibility("hidden"))) void CleanupStoppedWorkerLocked();
    __attribute__((visibility("hidden"))) int64_t NowMonoMs();
    __attribute__((visibility("hidden"))) int64_t NowMonoMsLocked() const;
    static void FillBatteryInfo(const DijunBatteryRoSnapshot& snap, BatteryInfo& outInfo);
    static void EmitFastChargeUiEvents(const sptr<IBatteryCallback>& cb, const DijunBatteryRoSnapshot& cur, bool sendTurbo);
    static bool SnapshotChanged(const DijunBatteryRoSnapshot& a, const DijunBatteryRoSnapshot& b);

    pthread_mutex_t mtx_;
    pthread_cond_t stop_cv_;
    pthread_mutex_t snap_mtx_;
    pthread_mutex_t refresh_mtx_;
    sptr<IBatteryCallback> callback_;
    pthread_t worker_thread_;
    int wake_efd_;
    int uevent_fd_;
    bool worker_running_;
    bool worker_stopping_;
    bool stop_requested_;
    bool force_initial_push_;
    bool has_last_snap_;
    bool has_last_push_;
    int64_t last_push_mono_ms_;
    DijunBatteryRoSnapshot last_snap_;
    DijunBatteryRoSnapshot cached_snap_;
    bool cached_snap_valid_;
    int64_t cached_snap_mono_ms_;
    bool has_last_async_wake_;
    int64_t last_async_wake_mono_ms_;
    uint64_t snap_epoch_;
    bool monitor_active_;
    bool monitor_sampling_;
    int32_t eff_poll_ms_;
    bool uevent_reopen_pending_;
    int64_t uevent_closed_mono_ms_;
#ifdef DIJUN_HOST_TEST
    uint64_t test_sample_count_;
    uint64_t test_cache_hits_;
    uint64_t test_async_wakes_;
    uint64_t test_uevent_wakes_;
    uint64_t test_uevent_drained_;
    uint64_t test_uevent_filtered_;
    uint64_t test_uevent_enobufs_;
    uint64_t test_uevent_closed_;
    int32_t test_sample_delay_ms_;
    bool test_use_fake_clock_;
    int64_t test_fake_mono_ms_;
    bool test_real_cadence_;
    int test_injected_uevent_fd_;
    std::string test_sysroot_;
#endif
    std::vector<std::pair<std::string, std::string>> config_kv_;
    std::vector<ChargingLimit> advisory_limits_;
};

} // namespace V2_0
} // namespace Battery
} // namespace HDI
} // namespace OHOS

#endif /* OHOS_HDI_BATTERY_V2_0_BATTERY_INTERFACE_IMPL_H */
