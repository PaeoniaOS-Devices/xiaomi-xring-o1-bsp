/* SPDX-License-Identifier: Apache-2.0 */
// CS40L26A pure musl evdev Force-Feedback engine for dijun Vibrator VDI
// (Track 7: 6-Preset Master Library + 4-Knob Haptics Lab + Dual Hardware Safety Lock).
//
// Strictly emits ONLY FF_PERIODIC + (FF_SINE | FF_CUSTOM) and kernel-legal FF_GAIN (0..100).
// FF_RUMBLE and FF_CONSTANT are unconditionally rejected before any ioctl.
//
// Calibrated dijun hardware ground truth (/persist):
//   f0 = 129.85 Hz (0x207670 Q10.14), Q = 12.292 (0x0C4AA4 Q8.16), ReDC = 8.618 Ohm (0x044F25 Q9.15)
//
// 6 Master Presets (default style = 0 Taptic Heavy Hammer) + Custom 4-Knob Lab (style = 6):
//   0: STYLE_TAPTIC_HEAVY     - 185Hz->130Hz, 2.50ms (1.50+1.00ms), 58% VBST, 5.50ms CLAB (DEFAULT)
//   1: STYLE_BLUE_SWITCH      - 215Hz->140Hz, 2.00ms (1.25+0.75ms), 54% VBST, 5.25ms CLAB
//   2: STYLE_HALD8_COLOR_SHUTTER    - 200Hz->132Hz dual-stage shutter + 270Hz RAM[30]/RAM[25] metallic ratchet
//   3: STYLE_PEBBLE_NIGHT     - 165Hz->130Hz, 2.75ms (1.50+1.25ms), 42% VBST, 5.25ms CLAB + warm RAM
//   4: STYLE_HEAVY_CANNON     - 190Hz->128Hz, 2.75ms (1.50+1.25ms), 64% VBST, 6.00ms CLAB
//   5: STYLE_STOCK_XIAOMI_RAM - Direct cs40l26.bin 29 clean Bank-0 RAM slots passthrough
//   6: STYLE_CUSTOM_LAB       - DijunControl 4-knob real-time lab (15..64% VBST, 145..240Hz,
//                               1.50..2.75ms drive, 4.50..6.50ms CLAB) + global scene scaling
//   7: STYLE_OFF              - VDI mute
//
// Double-insurance coil & acoustic safety lock:
//   Layer 1 (Profile & Encoder): 0x02000C DVL, peak_pct <= 64% (lvl12 <= 0x051E),
//                                drive <= 2.75ms (11 qms, atk < 3.0ms), 2-point 30Hz CLAB >= 4.50ms (18 qms).
//   Layer 2 (Driver Dispatch):   UploadAndTriggerLocked() re-verifies raw Halo 24-bit PWLE words,
//                                Bank-0 effective VBST, and FF_SINE cap BEFORE every EVIOCSFF ioctl.
//
// Zero resident polling threads: hot-reloads /data/vendor/dijun/haptics_profile.conf AND Topic 10
// DijunControl /data/vendor/dijun/haptics_cs40l26.conf via 250ms rate-limited on-demand stat().
#ifndef DIJUN_CS40L26_EVDEV_H
#define DIJUN_CS40L26_EVDEV_H

#include "cs40l26_rtp_lib.h"
#include "dijun_vibrator_vdi.h"

#include <cstddef>
#include <cstdint>
#include <linux/input.h>
#include <pthread.h>
#include <string>
#include <vector>

namespace dijun_vib {

static_assert(sizeof(struct input_event) == 24, "LP64 input_event must be 24 bytes");
static_assert(sizeof(struct ff_effect) == 48, "LP64 ff_effect must be 48 bytes");

struct RamWaveMeta {
    uint8_t index;
    uint8_t wt_type;
    uint16_t duration_ms;
};

enum PwleProfileId : int8_t {
    PWLE_KBD_T1_LIGHT = 0,
    PWLE_KBD_T2_CRISP = 1,
    PWLE_KBD_T3_BALANCED = 2,
    PWLE_KBD_T4_FIRM = 3,
    PWLE_KBD_T5_FLAGSHIP = 4,
    PWLE_UI_BACK_SNAP = 5,
    PWLE_UI_UNLOCK_OK = 6,
    PWLE_UI_HEAVY_PUNCH = 7,
    PWLE_PROFILE_COUNT = 8,
};

enum HapticsStyleTrack : uint8_t {
    STYLE_TAPTIC_HEAVY     = 0, /* Default: 185->130Hz, 2.50ms, 58% VBST, 5.50ms CLAB */
    STYLE_BLUE_SWITCH      = 1, /* 215->140Hz, 2.00ms, 54% VBST, 5.25ms CLAB */
    STYLE_HALD8_COLOR_SHUTTER    = 2, /* 200->132Hz dual-stage shutter + 270Hz RAM[30]/RAM[25] ratchet */
    STYLE_PEBBLE_NIGHT     = 3, /* 165->130Hz, 2.75ms, 42% VBST, 5.25ms CLAB + warm RAM */
    STYLE_HEAVY_CANNON     = 4, /* 190->128Hz, 2.75ms, 64% VBST, 6.00ms CLAB */
    STYLE_STOCK_XIAOMI_RAM = 5, /* Direct cs40l26.bin Bank-0 29-slot RAM passthrough */
    STYLE_CUSTOM_LAB       = 6, /* DijunControl 4-knob custom Haptics Lab */
    STYLE_OFF              = 7, /* VDI mute */
    /* Legacy W45 enum aliases preserved for zero regression */
    STYLE_HYPEROS_CRISP    = STYLE_TAPTIC_HEAVY,
    STYLE_HMOS_GENTLE      = STYLE_PEBBLE_NIGHT,
};

enum HapticsSceneKind : uint8_t {
    SCENE_TAP     = 0,
    SCENE_KBD     = 1,
    SCENE_RING    = 2,
    SCENE_DIAL    = 3,
    SCENE_SHUTTER = 4,
};

struct HapticsRuntimeProfile {
    HapticsStyleTrack style;
    uint8_t master_gain_pct;    /* 0..100 overall scale */
    uint8_t kbd_tier_override;  /* 0=IME auto, 1..5 fixed keyboard tier */
    bool pwle_enable;           /* 1=Bank-2 DVL+CLAB PWLE, 0=Bank-0 RAM only */
    bool silent_when_bri0;      /* 1=suppress when panel BRI==0 */

    /* 4-Knob Custom Haptics Lab (active on style==STYLE_CUSTOM_LAB, clamped everywhere) */
    uint8_t lab_force_pct;      /* Knob 1: 15..64 % VBST (hard locked <= 64%) */
    uint16_t lab_crisp_hz;      /* Knob 2: 145..240 Hz onset attack frequency */
    uint8_t lab_fullness_qms;   /* Knob 3: 6..11 qms (1.50..2.75 ms drive; guarantees atk <= 3.0ms) */
    uint8_t lab_brake_qms;      /* Knob 4: 18..26 qms (4.50..6.50 ms CLAB active brake) */

    /* Global scene mapping & DijunControl Topic 10 haptics_cs40l26.conf interop */
    uint8_t scene_tap_pct;      /* 0..64 % VBST ceiling for UI taps/switches (0=mute scene) */
    uint8_t scene_kbd_pct;      /* 0..64 % VBST ceiling for keyboard typing */
    uint8_t scene_ring_pct;     /* 0..64 % VBST ceiling for ringtone/alarm/notice */
    uint8_t scene_dial_pct;     /* 0..64 % VBST ceiling for zoom ring/scroll wheel */
    int8_t  f0_trim_hz;         /* -8..+8 Hz resonant settle trim around 130 Hz */
    bool    has_scene_knobs;    /* true when scene_tap/kbd/ring/dial explicitly configured */
    bool    has_clab_override;  /* true when DijunControl clab_braking_dms explicitly set */
};

struct PwleProfileSpec {
    uint8_t atk_qms;        // 0.25 ms units (overdrive onset hold)
    uint8_t taper_qms;      // 0.25 ms units (controlled resonant taper)
    uint8_t brake_qms;      // 0.25 ms units (CLAB active brake hold >= 4.50 ms)
    uint8_t peak_pct;       // Peak VBST % (hard capped <= 64%)
    uint8_t taper_pct;      // Taper end VBST % (<= 50% of peak_pct)
    uint16_t atk_freq_hz;   // Overdrive start frequency (Hz)
    uint16_t settle_freq_hz;// Resonant settle frequency (Hz)
    int8_t fallback_ram_idx;// Bank-0 clean active-braked fallback slot on OWT -ENOSPC
};

struct ScheduledStep {
    uint16_t wait_before_ms;
    int8_t bank;           // 0 = RAM, 1 = ROM, 2 = DVL+CLAB OWT Type-12 PWLE
    int8_t index;          // >= 0 for RAM/ROM or PwleProfileId(0..7); -1 for FF_SINE; -2 for dynamic slider PWLE
    uint8_t gain_pct;      // 1..100 (kernel cs40l26 FF_GAIN percentage; 100 == 0 dB attenuation)
    uint16_t sine_ms;      // duration when bank==0 && index==-1, or target_vmax_pct when bank==2 && index==-2
    int16_t freq_arg;      // Hz or offset when index == -1
};

class Cs40l26EvdevEngine {
public:
    Cs40l26EvdevEngine() noexcept;
    ~Cs40l26EvdevEngine() noexcept;

    Cs40l26EvdevEngine(const Cs40l26EvdevEngine &) = delete;
    Cs40l26EvdevEngine &operator=(const Cs40l26EvdevEngine &) = delete;

    int32_t Init() noexcept;
    void Shutdown() noexcept;

    int32_t StartOnce(uint32_t duration_ms) noexcept;
    int32_t EnableVibratorModulation(uint32_t duration_ms, uint16_t intensity, int16_t frequency) noexcept;
    int32_t StartEffect(const std::string &effect_type, uint16_t intensity) noexcept;
    int32_t StopMode(OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    int32_t StopBySessionId(uint32_t session_id) noexcept;

    int32_t GetEffectInfo(const std::string &effect_type,
                          OHOS::HDI::Vibrator::V1_1::HdfEffectInfoVdi &out_info) const noexcept;
    int32_t IsVibratorRunning(bool &out_running) noexcept;
    int32_t PopulateWaveInfo(int32_t vibrator_id,
                             std::vector<OHOS::HDI::Vibrator::V2_0::HdfWaveInformation> &out_list) const;

    int32_t EnableCompositeEffect(const OHOS::HDI::Vibrator::V1_1::HdfCompositeEffectVdi &effect) noexcept;
    int32_t PlayHapticPattern(const OHOS::HDI::Vibrator::V1_1::HapticPaketVdi &pkg,
                              uint32_t session_id, bool has_session) noexcept;
    int32_t PlayPackageBySession(uint32_t session_id,
                                 const OHOS::HDI::Vibrator::V1_1::VibratorPackageVdi &package) noexcept;
    HapticsRuntimeProfile GetActiveProfile() noexcept;
    int32_t GetHapticStartUpTimeMs() noexcept;

    // Exposed static validators, Vmax Q15 mapping, OWT PWLE encoder & driver-layer safety firewall
    static bool IsAllowedCs40l26Effect(const struct ff_effect &eff) noexcept;
    static bool ValidateDispatchSafetyGuard(const struct ff_effect &eff, uint8_t &io_gain_pct) noexcept;
    static uint8_t ApplyPerceptualGainCurve(uint8_t linear_pct) noexcept;
    static uint8_t MapWeberFechnerGainPct(uint8_t raw_pct) noexcept;
    static uint8_t MapSliderToTargetVmaxPct(uint8_t raw_pct) noexcept;
    static uint16_t MapVmaxPctToQ15(uint8_t vmax_pct) noexcept;
    static uint8_t ComputeEffectiveVmaxPct(int8_t bank, int8_t index, uint8_t gain_pct,
                                           uint16_t dynamic_vmax_pct = 0U) noexcept;
    static bool GetPwleProfileSpec(int8_t profile_id, PwleProfileSpec &out_spec) noexcept;
    static bool GetPwleProfileSpecForStyle(HapticsStyleTrack style, int8_t profile_id,
                                           PwleProfileSpec &out_spec) noexcept;
    static bool GetPwleProfileSpecForProfile(const HapticsRuntimeProfile &prof, int8_t profile_id,
                                             PwleProfileSpec &out_spec) noexcept;
    static int8_t RemapRamForGentleStyle(int8_t idx) noexcept;
    static const char *StyleName(HapticsStyleTrack style) noexcept;
    static bool ParseHapticsProfileText(const char *buf, size_t len,
                                        HapticsRuntimeProfile &out_prof) noexcept;
    static bool MergeHapticsProfileText(const char *buf, size_t len,
                                        HapticsRuntimeProfile &io_prof) noexcept;
#ifdef DIJUN_HOST_TEST
    static void SetProfilePathsForTest(const char *profile_path, const char *backlight_path,
                                       uint64_t stat_interval_ns) noexcept;
    static void SetControlOverlayPathForTest(const char *overlay_path) noexcept;
    static void SetRtpDirPathForTest(const char *rtp_dir) noexcept;
#endif
    size_t GetLoadedRtpCount() const noexcept;
    static bool EncodeOverdriveBrakePwle(uint8_t atk_qms, uint8_t taper_qms, uint8_t brake_qms,
                                         uint8_t peak_pct, uint8_t taper_pct,
                                         int32_t atk_freq_hz, int32_t settle_freq_hz,
                                         int16_t *out_s16, size_t max_s16,
                                         uint32_t &out_s16_len) noexcept;
    static bool EncodeCrispResonantPwle(uint8_t pulse_ms, uint8_t brake_ms, int32_t freq_hz,
                                        uint8_t lvl_pct, int16_t *out_s16, size_t max_s16,
                                        uint32_t &out_s16_len) noexcept;
    static bool DiscoverCalibrationDir(const char *sys_input_root, const char *sys_i2c_root,
                                       char *out_dir, size_t out_len) noexcept;
    static int32_t SyncCalibrationFromPersist(const char *persist_dir,
                                              const char *cal_dir) noexcept;
    static int32_t SyncCalibrationFromPersistEx(const char *persist_dir,
                                                const char *cal_dir,
                                                uint16_t *out_f0_q10_2) noexcept;
    static uint16_t MapOhosNormFreqToQ10_2(int32_t norm_freq, uint16_t cal_f0_q10_2) noexcept;

private:
    static constexpr size_t kMaxPendingSteps = 256U;

    static void *WorkerThreadMain(void *arg) noexcept;
    void WorkerLoop() noexcept;

    void ReloadProfileIfChangedLocked(bool force = false) const noexcept;
    bool IsSuppressedByProfileLocked() const noexcept;
    static bool ReadBacklightZero() noexcept;
    static HapticsSceneKind ClassifyEffectScene(const std::string &effect_type) noexcept;
    static uint8_t ComputeSceneScalePct(const HapticsRuntimeProfile &prof,
                                        HapticsSceneKind scene) noexcept;

    int32_t EnsureDeviceOpenLocked() noexcept;
    void CloseDeviceLocked() noexcept;
    void CancelSequenceLocked() noexcept;
    void StopAndUnloadLocked(bool force_stop = true) noexcept;
    int32_t SetGainLocked(uint8_t gain_pct) noexcept;
    int32_t UploadAndTriggerLocked(struct ff_effect &eff, uint8_t gain_pct,
                                   uint32_t active_duration_ms,
                                   OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;

    int32_t ExecuteSingleStepLocked(const ScheduledStep &step,
                                    OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    int32_t DispatchStepListLocked(const ScheduledStep *steps, size_t count,
                                   OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode,
                                   uint32_t session_id, bool has_session) noexcept;

    int32_t UploadOverdriveBrakePwleLocked(const PwleProfileSpec &spec, uint8_t gain_pct,
                                           OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    void EnsureRtpLibraryLoaded() const noexcept;
    int32_t PlayRtpEffectByIdLocked(int32_t rtp_id, uint8_t eff_gain_pct,
                                    OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    int32_t UploadSustainedResonantPwleLocked(uint32_t duration_ms, uint8_t target_vbst_pct,
                                              uint16_t fq_q10_2, uint8_t master_gain_pct,
                                              OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    void MaybeSyncCalibrationLocked() noexcept;
    uint16_t EffectiveCalibratedF0Q10_2Locked() const noexcept;
    int32_t UploadOwtCompositeLocked(const ScheduledStep *steps, size_t count,
                                     uint8_t master_gain_pct,
                                     OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    int32_t UploadOwtPwleLocked(const OHOS::HDI::Vibrator::V1_1::HapticEventVdi &ev,
                                OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    bool TryResolveLedsFallbackLocked() noexcept;
    int32_t TriggerLedsSysfsLocked(int8_t wave_index, uint32_t duration_ms, uint8_t gain_pct,
                                   OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi mode) noexcept;
    void StopLedsSysfsLocked() noexcept;

    mutable pthread_mutex_t mu_;
    pthread_cond_t cv_;
    bool cond_monotonic_;
    bool shutting_down_;
    bool worker_started_;
    pthread_t worker_tid_;

    int dev_fd_;
    char dev_path_[64];
    bool cal_synced_;
    uint16_t calibrated_f0_q10_2_;
    uint64_t last_cal_sync_try_ns_;
    bool use_leds_fallback_;
    char leds_dir_[128];
    int16_t active_effect_id_;
    OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi active_mode_;
    uint64_t active_until_ns_;
    bool has_active_session_;
    uint32_t active_session_id_;

    uint64_t seq_gen_;
    size_t pending_count_;
    size_t pending_index_;
    OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi pending_mode_;
    ScheduledStep pending_steps_[kMaxPendingSteps];

    mutable HapticsRuntimeProfile profile_;
    mutable uint64_t last_profile_stat_ns_;
    mutable bool profile_file_present_;
    mutable int64_t profile_mtime_sec_;
    mutable int64_t profile_mtime_nsec_;
    mutable bool overlay_file_present_;
    mutable int64_t overlay_mtime_sec_;
    mutable int64_t overlay_mtime_nsec_;

    mutable pthread_mutex_t rtp_mu_;
    mutable RtpLibrary rtp_lib_;
    mutable bool rtp_loaded_;
    mutable uint64_t rtp_last_try_ns_;
};

} // namespace dijun_vib

#endif // DIJUN_CS40L26_EVDEV_H
