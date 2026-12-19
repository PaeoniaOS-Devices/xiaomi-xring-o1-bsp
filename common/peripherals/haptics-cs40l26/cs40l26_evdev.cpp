// SPDX-License-Identifier: Apache-2.0
// cs40l26_evdev.cpp - CS40L26A 6-Preset Master Library + 4-Knob Haptics Lab
// + Dual-Insurance Driver Dispatch Safety Firewall (<= 64% VBST, 0.00% 3.9 kHz knock,
// atk < 3.0 ms, tau20 < 5.0 ms, zero polling threads, < 250 ms hot reload).
#include "cs40l26_evdev.h"

#include "dijun_vibrator_log.h"
#include "dijun_vibrator_sys.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef O_PATH
#define O_PATH 010000000
#endif

namespace dijun_vib {
namespace {

using OHOS::HDI::Vibrator::V1_1::CompositeEffectVdi;
using OHOS::HDI::Vibrator::V1_1::CONTINUOUS;
using OHOS::HDI::Vibrator::V1_1::CurvePointVdi;
using OHOS::HDI::Vibrator::V1_1::HapticEventVdi;
using OHOS::HDI::Vibrator::V1_1::HapticPaketVdi;
using OHOS::HDI::Vibrator::V1_1::HDF_EFFECT_TYPE_PRIMITIVE;
using OHOS::HDI::Vibrator::V1_1::HDF_EFFECT_TYPE_TIME;
using OHOS::HDI::Vibrator::V1_1::HDF_ERR_INVALID_PARAM;
using OHOS::HDI::Vibrator::V1_1::HDF_ERR_NOT_SUPPORT;
using OHOS::HDI::Vibrator::V1_1::HDF_FAILURE;
using OHOS::HDI::Vibrator::V1_1::HDF_SUCCESS;
using OHOS::HDI::Vibrator::V1_1::HDF_VIBRATOR_MODE_ALL;
using OHOS::HDI::Vibrator::V1_1::HDF_VIBRATOR_MODE_BUTT;
using OHOS::HDI::Vibrator::V1_1::HDF_VIBRATOR_MODE_HDHAPTIC;
using OHOS::HDI::Vibrator::V1_1::HDF_VIBRATOR_MODE_ONCE;
using OHOS::HDI::Vibrator::V1_1::HDF_VIBRATOR_MODE_PRESET;
using OHOS::HDI::Vibrator::V1_1::HdfCompositeEffectVdi;
using OHOS::HDI::Vibrator::V1_1::HdfEffectInfoVdi;
using OHOS::HDI::Vibrator::V1_1::HdfVibratorModeVdi;
using OHOS::HDI::Vibrator::V1_1::TRANSIENT;
using OHOS::HDI::Vibrator::V1_1::VibratorPackageVdi;
using OHOS::HDI::Vibrator::V2_0::HdfWaveInformation;

constexpr const char *kCs40l26InputName = "cs40l26_input";
constexpr uint16_t kCs40l26Type12Identifier = 0x0C00U;
constexpr uint32_t kCs40l26PwleHeaderDvlWord = 0x02000CU; // PWLE_FTR_DVL_BIT (0x02) | WT_TYPE_V6_PWLE (0x0C)
constexpr uint16_t kCs40l26ClabBrakeFreqQ10_2 = 0x0078U;  // 30.0 Hz sentinel frequency for CLAB braking
constexpr uint32_t kCs40l26PwleFlagValid = 0x01U;
constexpr uint32_t kCs40l26PwleFlagBrake = 0x05U;         // PWLE_BRAKE_BIT (0x04) | valid (0x01)
constexpr uint32_t kCs40l26PwleFlagChirp = 0x09U;         // PWLE_CHIRP_BIT (0x08) | valid (0x01)
constexpr uint8_t kCs40l26CompRomFlag = 0x40U;
constexpr uint32_t kMaxDurationMs = 60000U;

// Hard physical excursion & coil safety bounds (dijun f0=129.85Hz, Q=12.292, ReDC=8.618 Ohm, VBST=11V):
constexpr uint8_t kSafePwlePeakMaxPct = 64U;              // <= 64% VBST (<= 7.04 Vpk, Ipk <= 0.82 A << 4.0 A)
constexpr uint16_t kSafePwleLvl12Max = 0x051EU;           // (64 * 0x07FF + 50) / 100 == 1310 == 0x051E
constexpr uint8_t kSafeKeyboardMaxVmaxPct = 64U;          // Hard cap <= 64% VBST across all presets
constexpr uint8_t kSafeModulationMaxGainPct = 62U;        // Continuous StartOnce/Modulation cap <= 62% (mag <= 158)
constexpr uint8_t kSafePwleMinBrakeQms = 18U;             // >= 4.50 ms CLAB hold (tau20 < 5 ms << 10 ms)
constexpr uint8_t kSafePwleMaxBrakeQms = 28U;             // <= 7.00 ms CLAB hold
constexpr uint8_t kSafePwleMinDriveQms = 6U;              // >= 1.50 ms drive
constexpr uint8_t kSafePwleMaxDriveQms = 11U;             // <= 2.75 ms total active drive (guarantees atk < 3.0ms)
constexpr uint8_t kSafePwleMaxAtkQms = 6U;                // <= 1.50 ms overdrive hold
constexpr uint8_t kSafePwleMaxTaperQms = 5U;              // <= 1.25 ms taper hold
constexpr uint8_t kLabMinForcePct = 15U;                  // Knob 1 lower bound (15% VBST)
constexpr uint16_t kLabMinCrispHz = 145U;                 // Knob 2 lower bound (145 Hz)
constexpr uint16_t kLabMaxCrispHz = 240U;                 // Knob 2 upper bound (240 Hz)
constexpr uint8_t kLabMaxBrakeQms = 26U;                  // Knob 4 upper bound (6.50 ms CLAB)
constexpr int32_t kDijunLraF0Hz = 130;                    // dijun persist vib_cal_f0 == 129.85 Hz

// Exact 43 RAM waveforms parsed from dijun OS4.0.5.0 odm:/firmware/cs40l26.bin (WAVE_XM_TABLE)
constexpr RamWaveMeta kCs40l26RamWaves[43] = {
    {0, 8, 13},   {1, 8, 11},   {2, 8, 16},   {3, 8, 11},   {4, 8, 16},   {5, 8, 13},
    {6, 8, 13},   {7, 8, 8},    {8, 8, 19},   {9, 8, 14},   {10, 8, 15},  {11, 8, 22},
    {12, 8, 21},  {13, 8, 41},  {14, 8, 13},  {15, 8, 15},  {16, 8, 15},  {17, 8, 15},
    {18, 8, 14},  {19, 8, 14},  {20, 8, 15},  {21, 8, 15},  {22, 8, 14},  {23, 8, 15},
    {24, 8, 14},  {25, 8, 13},  {26, 8, 21},  {27, 8, 14},  {28, 8, 156}, {29, 8, 15},
    {30, 8, 13},  {31, 12, 50}, {32, 10, 13}, {33, 10, 408},{34, 10, 97}, {35, 10, 289},
    {36, 10, 257},{37, 10, 59}, {38, 10, 226},{39, 10, 263},{40, 10, 263},{41, 10, 178},
    {42, 10, 189},
};

// Native peak amplitude (% of full scale) of cs40l26.bin Bank-0 RAM waveforms
constexpr uint8_t kCs40l26RamNativePeakPct[43] = {
    28U, 53U, 28U, 53U, 28U, 28U, 27U, 37U, 28U, 27U, 21U, 28U, 28U,  3U, 28U, 28U,
    28U, 28U, 29U, 29U, 28U, 28U, 29U, 28U, 29U, 19U, 28U, 29U, 28U, 28U, 14U, 13U,
    28U, 28U, 28U, 28U, 29U, 29U, 28U, 29U, 29U, 29U, 28U,
};

// Preset 0 (DEFAULT): Taptic Heavy Hammer
// Spec anchor: 185Hz -> 130Hz, 2.50 ms (1.50+1.00ms = 6+4 qms), 62% VBST, 5.50 ms (22 qms) CLAB
constexpr PwleProfileSpec kPwlePreset0TapticHeavy[PWLE_PROFILE_COUNT] = {
    // atk_qms, taper_qms, brake_qms, peak_pct, taper_pct, atk_hz, settle_hz, fallback_ram_idx
    {5U, 3U, 21U, 24U,  9U, 190U, 130U, 25}, // PWLE_KBD_T1_LIGHT    (2.00ms drv + 5.25ms CLAB)
    {5U, 4U, 21U, 34U, 13U, 188U, 130U, 25}, // PWLE_KBD_T2_CRISP    (2.25ms drv + 5.25ms CLAB)
    {6U, 4U, 22U, 46U, 18U, 185U, 130U,  5}, // PWLE_KBD_T3_BALANCED (2.50ms drv + 5.50ms CLAB, 46%)
    {6U, 4U, 22U, 55U, 22U, 185U, 130U,  5}, // PWLE_KBD_T4_FIRM     (2.50ms drv + 5.50ms CLAB, 55%)
    {6U, 4U, 22U, 62U, 24U, 185U, 130U, 19}, // PWLE_KBD_T5_FLAGSHIP (2.50ms drv + 5.50ms CLAB, 62%)
    {5U, 3U, 21U, 38U, 15U, 195U, 135U, 25}, // PWLE_UI_BACK_SNAP    (2.00ms drv + 5.25ms CLAB)
    {6U, 4U, 22U, 54U, 21U, 185U, 130U, 19}, // PWLE_UI_UNLOCK_OK    (2.50ms drv + 5.50ms CLAB)
    {6U, 4U, 22U, 62U, 24U, 185U, 130U,  8}, // PWLE_UI_HEAVY_PUNCH  (2.50ms drv + 5.50ms CLAB, 62%)
};

// Preset 1: Micro Blue Switch (Ultra-Crisp Fast Typing)
// Spec anchor: 215Hz -> 140Hz, 2.00 ms (1.25+0.75ms = 5+3 qms), 58% VBST, 5.25 ms (21 qms) CLAB
constexpr PwleProfileSpec kPwlePreset1BlueSwitch[PWLE_PROFILE_COUNT] = {
    {4U, 3U, 20U, 22U,  8U, 220U, 140U, 30}, // PWLE_KBD_T1_LIGHT    (1.75ms drv + 5.00ms CLAB)
    {5U, 3U, 20U, 31U, 12U, 218U, 140U, 25}, // PWLE_KBD_T2_CRISP    (2.00ms drv + 5.00ms CLAB)
    {5U, 3U, 21U, 42U, 16U, 215U, 140U, 25}, // PWLE_KBD_T3_BALANCED (2.00ms drv + 5.25ms CLAB)
    {5U, 3U, 21U, 51U, 20U, 215U, 140U,  5}, // PWLE_KBD_T4_FIRM     (2.00ms drv + 5.25ms CLAB)
    {5U, 3U, 21U, 58U, 22U, 215U, 140U,  5}, // PWLE_KBD_T5_FLAGSHIP (2.00ms drv + 5.25ms CLAB, 58%)
    {4U, 3U, 20U, 34U, 13U, 225U, 145U, 30}, // PWLE_UI_BACK_SNAP    (1.75ms drv + 5.00ms CLAB)
    {5U, 3U, 21U, 50U, 20U, 215U, 140U,  5}, // PWLE_UI_UNLOCK_OK    (2.00ms drv + 5.25ms CLAB)
    {5U, 3U, 21U, 58U, 22U, 215U, 140U, 19}, // PWLE_UI_HEAVY_PUNCH  (2.00ms drv + 5.25ms CLAB, 58%)
};

// Preset 2: Hald8Color Brass Shutter (Precision Mechanical + 270Hz RAM[30]/RAM[25] Ratchet)
// Spec anchor: 200Hz -> 132Hz, 2.50 ms, 60% VBST, 5.50 ms CLAB
constexpr PwleProfileSpec kPwlePreset2Hald8ColorShutter[PWLE_PROFILE_COUNT] = {
    {5U, 3U, 21U, 23U,  9U, 205U, 132U, 30}, // PWLE_KBD_T1_LIGHT
    {5U, 4U, 21U, 33U, 13U, 202U, 132U, 25}, // PWLE_KBD_T2_CRISP
    {6U, 4U, 22U, 44U, 17U, 200U, 132U, 25}, // PWLE_KBD_T3_BALANCED
    {6U, 4U, 22U, 53U, 21U, 200U, 132U,  5}, // PWLE_KBD_T4_FIRM
    {6U, 4U, 22U, 60U, 24U, 200U, 132U, 19}, // PWLE_KBD_T5_FLAGSHIP (2.50ms drv + 5.50ms CLAB, 60%)
    {5U, 3U, 21U, 36U, 14U, 210U, 138U, 30}, // PWLE_UI_BACK_SNAP
    {6U, 4U, 22U, 52U, 20U, 200U, 132U, 19}, // PWLE_UI_UNLOCK_OK
    {6U, 4U, 22U, 62U, 24U, 200U, 132U,  8}, // PWLE_UI_HEAVY_PUNCH
};

// Preset 3: Pebble Night (Gentle Low-Noise + Warm 230Hz Bank-0 RAM)
// Spec anchor: 165Hz -> 130Hz, 2.75 ms (1.50+1.25ms = 6+5 qms, atk=2.96ms < 3.0ms), 48% VBST, 5.25 ms (21 qms) CLAB
constexpr PwleProfileSpec kPwlePreset3PebbleNight[PWLE_PROFILE_COUNT] = {
    {5U, 4U, 20U, 18U,  7U, 168U, 130U, 10}, // PWLE_KBD_T1_LIGHT    (2.25ms drv + 5.00ms CLAB)
    {5U, 5U, 20U, 25U, 10U, 166U, 130U, 10}, // PWLE_KBD_T2_CRISP    (2.50ms drv + 5.00ms CLAB)
    {6U, 5U, 21U, 34U, 13U, 165U, 130U,  2}, // PWLE_KBD_T3_BALANCED (2.75ms drv + 5.25ms CLAB)
    {6U, 5U, 21U, 41U, 16U, 165U, 130U, 15}, // PWLE_KBD_T4_FIRM     (2.75ms drv + 5.25ms CLAB)
    {6U, 5U, 21U, 48U, 18U, 165U, 130U, 20}, // PWLE_KBD_T5_FLAGSHIP (2.75ms drv + 5.25ms CLAB, 48%)
    {5U, 4U, 20U, 28U, 11U, 170U, 130U, 10}, // PWLE_UI_BACK_SNAP
    {6U, 5U, 21U, 42U, 16U, 165U, 130U, 16}, // PWLE_UI_UNLOCK_OK
    {6U, 5U, 21U, 48U, 18U, 165U, 130U, 29}, // PWLE_UI_HEAVY_PUNCH  (48% VBST)
};

// Preset 4: Heavy Cannon (Full Safe Thrust)
// Spec anchor: 190Hz -> 128Hz, 2.75 ms (1.50+1.25ms = 6+5 qms, atk=2.96ms < 3.0ms), 64% VBST, 6.00 ms (24 qms) CLAB
constexpr PwleProfileSpec kPwlePreset4HeavyCannon[PWLE_PROFILE_COUNT] = {
    {5U, 4U, 22U, 25U, 10U, 192U, 128U, 25}, // PWLE_KBD_T1_LIGHT    (2.25ms drv + 5.50ms CLAB)
    {6U, 4U, 22U, 36U, 14U, 190U, 128U,  5}, // PWLE_KBD_T2_CRISP    (2.50ms drv + 5.50ms CLAB)
    {6U, 5U, 23U, 48U, 19U, 190U, 128U,  5}, // PWLE_KBD_T3_BALANCED (2.75ms drv + 5.75ms CLAB)
    {6U, 5U, 24U, 57U, 22U, 190U, 128U, 19}, // PWLE_KBD_T4_FIRM     (2.75ms drv + 6.00ms CLAB)
    {6U, 5U, 24U, 64U, 24U, 190U, 128U,  8}, // PWLE_KBD_T5_FLAGSHIP (2.75ms drv + 6.00ms CLAB, 64%)
    {5U, 4U, 22U, 40U, 15U, 195U, 130U,  5}, // PWLE_UI_BACK_SNAP
    {6U, 5U, 23U, 58U, 22U, 190U, 128U, 19}, // PWLE_UI_UNLOCK_OK
    {6U, 5U, 24U, 64U, 24U, 190U, 128U,  8}, // PWLE_UI_HEAVY_PUNCH  (64% VBST hard safe ceiling)
};

constexpr const char *kHapticsProfilePathDefault = "/data/vendor/dijun/haptics_profile.conf";
constexpr const char *kHapticsOverlayPathDefault = "/data/vendor/dijun/haptics_cs40l26.conf";
constexpr const char *kPanelBacklightPathDefault = "/sys/class/backlight/panel0-backlight/brightness";
constexpr uint64_t kProfileStatIntervalNsDefault = 250000000ULL; // 250 ms rate-limited stat()

#ifdef DIJUN_HOST_TEST
pthread_mutex_t g_prof_path_mu = PTHREAD_MUTEX_INITIALIZER;
char g_prof_path_override[256] = {0};
char g_overlay_path_override[256] = {0};
char g_bri_path_override[256] = {0};
uint64_t g_prof_stat_interval_override_ns = kProfileStatIntervalNsDefault;
#endif

constexpr HapticsRuntimeProfile DefaultHapticsProfile() noexcept
{
    return HapticsRuntimeProfile {
        STYLE_TAPTIC_HEAVY, /* style = 0 (Taptic Heavy Hammer DEFAULT) */
        100U,               /* master_gain_pct */
        0U,                 /* kbd_tier_override */
        true,               /* pwle_enable */
        false,              /* silent_when_bri0 */
        62U,                /* lab_force_pct (62% VBST default) */
        185U,               /* lab_crisp_hz (185 Hz default) */
        10U,                /* lab_fullness_qms (2.50 ms default) */
        22U,                /* lab_brake_qms (5.50 ms CLAB default) */
        64U,                /* scene_tap_pct */
        64U,                /* scene_kbd_pct */
        64U,                /* scene_ring_pct */
        64U,                /* scene_dial_pct */
        0,                  /* f0_trim_hz */
        false,              /* has_scene_knobs */
        false,              /* has_clab_override */
    };
}

void GetActiveProfilePaths(char *prof_out, size_t prof_cap,
                           char *overlay_out, size_t overlay_cap,
                           char *bri_out, size_t bri_cap,
                           uint64_t &stat_interval_ns) noexcept
{
#ifdef DIJUN_HOST_TEST
    ::pthread_mutex_lock(&g_prof_path_mu);
    const char *pp = g_prof_path_override[0] != '\0' ? g_prof_path_override : kHapticsProfilePathDefault;
    const char *op = g_overlay_path_override[0] != '\0' ? g_overlay_path_override : kHapticsOverlayPathDefault;
    const char *bp = g_bri_path_override[0] != '\0' ? g_bri_path_override : kPanelBacklightPathDefault;
    stat_interval_ns = g_prof_stat_interval_override_ns;
    if (prof_out != nullptr && prof_cap > 0U) {
        ::snprintf(prof_out, prof_cap, "%s", pp);
    }
    if (overlay_out != nullptr && overlay_cap > 0U) {
        ::snprintf(overlay_out, overlay_cap, "%s", op);
    }
    if (bri_out != nullptr && bri_cap > 0U) {
        ::snprintf(bri_out, bri_cap, "%s", bp);
    }
    ::pthread_mutex_unlock(&g_prof_path_mu);
#else
    if (prof_out != nullptr && prof_cap > 0U) {
        ::snprintf(prof_out, prof_cap, "%s", kHapticsProfilePathDefault);
    }
    if (overlay_out != nullptr && overlay_cap > 0U) {
        ::snprintf(overlay_out, overlay_cap, "%s", kHapticsOverlayPathDefault);
    }
    if (bri_out != nullptr && bri_cap > 0U) {
        ::snprintf(bri_out, bri_cap, "%s", kPanelBacklightPathDefault);
    }
    stat_interval_ns = kProfileStatIntervalNsDefault;
#endif
}

// Pure-integer Weber-Fechner exponential perceptual LUT (used by continuous modulation/FF_SINE)
constexpr uint8_t kWeberFechnerGainLut[101] = {
      0U,  22U,  22U,  23U,  23U,  23U,  24U,  24U,  24U,  25U,
     25U,  26U,  26U,  26U,  27U,  27U,  28U,  28U,  29U,  29U,
     29U,  30U,  30U,  31U,  31U,  32U,  32U,  33U,  33U,  34U,
     34U,  35U,  35U,  36U,  36U,  37U,  38U,  38U,  39U,  39U,
     40U,  41U,  41U,  42U,  42U,  43U,  44U,  44U,  45U,  46U,
     47U,  47U,  48U,  49U,  49U,  50U,  51U,  52U,  53U,  53U,
     54U,  55U,  56U,  57U,  58U,  59U,  59U,  60U,  61U,  62U,
     63U,  64U,  65U,  66U,  67U,  68U,  69U,  70U,  71U,  73U,
     74U,  75U,  76U,  77U,  78U,  79U,  81U,  82U,  83U,  85U,
     86U,  87U,  88U,  90U,  91U,  93U,  94U,  96U,  97U,  98U,
    100U,
};

// 1..100 keyboard/transient slider -> safe DVL+CLAB PWLE peak VBST % LUT (46%~62% active zone)
constexpr uint8_t kVmaxSliderPctLut[101] = {
      0U,  24U,  24U,  25U,  25U,  26U,  26U,  27U,  27U,  28U,
     28U,  29U,  29U,  30U,  30U,  31U,  31U,  31U,  32U,  32U,
     33U,  33U,  34U,  34U,  35U,  35U,  35U,  36U,  36U,  37U,
     37U,  38U,  38U,  39U,  39U,  39U,  40U,  40U,  41U,  41U,
     42U,  42U,  43U,  43U,  43U,  44U,  44U,  45U,  45U,  46U,
     46U,  46U,  47U,  47U,  47U,  48U,  48U,  48U,  49U,  49U,
     49U,  50U,  50U,  50U,  51U,  51U,  51U,  52U,  52U,  52U,
     52U,  53U,  53U,  53U,  54U,  54U,  54U,  55U,  55U,  55U,
     56U,  56U,  56U,  57U,  57U,  57U,  58U,  58U,  58U,  58U,
     59U,  59U,  59U,  60U,  60U,  60U,  61U,  61U,  61U,  62U,
     62U,
};

inline uint8_t ClampSafeModulationGainPct(uint8_t wf_gain_pct) noexcept
{
    if (wf_gain_pct == 0U) {
        return 0U;
    }
    uint32_t scaled = (static_cast<uint32_t>(wf_gain_pct) * static_cast<uint32_t>(kSafeModulationMaxGainPct) + 50U) / 100U;
    if (scaled < 14U) {
        scaled = 14U;
    } else if (scaled > kSafeModulationMaxGainPct) {
        scaled = kSafeModulationMaxGainPct;
    }
    return static_cast<uint8_t>(scaled);
}

#include "dijun_haptic_presets.inc"

uint64_t NowMonotonicNs() noexcept
{
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

uint8_t NormalizeIntensityPct(uint32_t raw_intensity) noexcept
{
    if (raw_intensity == 0U) {
        return 100U;
    }
    if (raw_intensity <= 100U) {
        return static_cast<uint8_t>(raw_intensity);
    }
    if (raw_intensity <= 255U) {
        uint32_t scaled = (raw_intensity * 100U + 127U) / 255U;
        return static_cast<uint8_t>(scaled < 1U ? 1U : (scaled > 100U ? 100U : scaled));
    }
    if (raw_intensity >= 65535U) {
        return 100U;
    }
    uint32_t scaled16 = (raw_intensity * 100U + 32767U) / 65535U;
    return static_cast<uint8_t>(scaled16 < 1U ? 1U : (scaled16 > 100U ? 100U : scaled16));
}

uint8_t ScaleGainPct(uint8_t base_pct, uint8_t scale_pct) noexcept
{
    if (base_pct == 0U || scale_pct == 0U) {
        return 0U;
    }
    uint32_t prod = static_cast<uint32_t>(base_pct) * static_cast<uint32_t>(scale_pct);
    uint32_t res = (prod + 50U) / 100U;
    if (res < 1U) {
        res = 1U;
    } else if (res > 100U) {
        res = 100U;
    }
    return static_cast<uint8_t>(res);
}

constexpr uint16_t kDefaultCalibratedF0Q10_2 = 519U; // 0x207670 (129.85 Hz) -> 129.75 Hz Q10.2
constexpr uint8_t kSafeSustainedPwleMaxPct = 52U;    // <= 52% VBST sustained resonant drive thermal cap
constexpr uint64_t kCalSyncRetryIntervalNs = 1000000000ULL; // 1.0 s rate-limited persist retry

uint16_t FrequencyToBuzzgenPeriodMs(int16_t freq_arg) noexcept
{
    if (freq_arg == 0 || freq_arg == 50) {
        return 8U;
    }
    int32_t target_hz = 130;
    if (freq_arg >= 1 && freq_arg <= 49) {
        target_hz = 105 + (static_cast<int32_t>(freq_arg) * 25 + 25) / 50;
    } else if (freq_arg >= 51 && freq_arg <= 100) {
        target_hz = 130 + (static_cast<int32_t>(freq_arg - 50) * 80 + 25) / 50;
    } else if (freq_arg > 100 && freq_arg <= 250) {
        target_hz = freq_arg;
    } else if (freq_arg > 250) {
        target_hz = 250;
    } else if (freq_arg < 0 && freq_arg >= -100) {
        target_hz = 130 + static_cast<int32_t>(freq_arg) / 2;
    }
    if (target_hz < 100) {
        target_hz = 100;
    } else if (target_hz > 250) {
        target_hz = 250;
    }
    int32_t period = (1000 + target_hz / 2) / target_hz;
    if (period < 4) {
        period = 4;
    } else if (period > 10) {
        period = 10;
    }
    return static_cast<uint16_t>(period);
}

uint16_t FrequencyToPwleQ10_2(int32_t freq_arg) noexcept
{
    if (freq_arg >= -100 && freq_arg <= 100) {
        return Cs40l26EvdevEngine::MapOhosNormFreqToQ10_2(freq_arg, kDefaultCalibratedF0Q10_2);
    }
    int32_t hz = freq_arg > 300 ? 300 : freq_arg;
    if (hz < 105) {
        hz = 105;
    }
    uint32_t q = static_cast<uint32_t>(hz) * 4U;
    if (q > 0x0FFFU) {
        q = 0x0FFFU;
    }
    return static_cast<uint16_t>(q);
}

void WriteUnpacked24Word(uint8_t *dst, uint32_t word24) noexcept
{
    dst[0] = 0x00U;
    dst[1] = static_cast<uint8_t>((word24 >> 16) & 0xFFU);
    dst[2] = static_cast<uint8_t>((word24 >> 8) & 0xFFU);
    dst[3] = static_cast<uint8_t>(word24 & 0xFFU);
}

bool ReadUnpacked24Word(const uint8_t *src, uint32_t &out_word24) noexcept
{
    if (src == nullptr || src[0] != 0x00U) {
        return false;
    }
    out_word24 = (static_cast<uint32_t>(src[1]) << 16) |
                 (static_cast<uint32_t>(src[2]) << 8) |
                 static_cast<uint32_t>(src[3]);
    return true;
}

void SplitDriveQms(uint8_t total_qms, uint8_t &out_atk, uint8_t &out_taper) noexcept
{
    uint32_t tot = total_qms;
    if (tot < kSafePwleMinDriveQms) tot = kSafePwleMinDriveQms;
    if (tot > kSafePwleMaxDriveQms) tot = kSafePwleMaxDriveQms;
    // Split ~58% overdrive attack + ~42% resonant taper, clamped to hardware limits
    uint32_t atk = (tot * 58U + 50U) / 100U;
    if (atk < 3U) atk = 3U;
    if (atk > kSafePwleMaxAtkQms) atk = kSafePwleMaxAtkQms;
    uint32_t tap = (tot > atk) ? (tot - atk) : 2U;
    if (tap < 2U) tap = 2U;
    if (tap > kSafePwleMaxTaperQms) tap = kSafePwleMaxTaperQms;
    while (atk + tap > kSafePwleMaxDriveQms && atk > 3U) {
        --atk;
    }
    out_atk = static_cast<uint8_t>(atk);
    out_taper = static_cast<uint8_t>(tap);
}

PwleProfileSpec BuildCustomLabSpec(const HapticsRuntimeProfile &prof, int8_t profile_id) noexcept
{
    // Relative tier scale so 5 keyboard tiers preserve >= 10 dB gradient around Knob 1 (lab_force_pct)
    static constexpr uint8_t kTierScalePct[PWLE_PROFILE_COUNT] = {
        32U, 48U, 66U, 84U, 100U, 52U, 82U, 100U
    };
    size_t pid = (profile_id >= 0 && profile_id < PWLE_PROFILE_COUNT)
                     ? static_cast<size_t>(profile_id)
                     : static_cast<size_t>(PWLE_KBD_T5_FLAGSHIP);

    uint32_t base_force = prof.lab_force_pct;
    if (base_force < kLabMinForcePct) base_force = kLabMinForcePct;
    if (base_force > kSafePwlePeakMaxPct) base_force = kSafePwlePeakMaxPct;

    uint32_t pk = (base_force * kTierScalePct[pid] + 50U) / 100U;
    if (pk < 10U) pk = 10U;
    if (pk > kSafePwlePeakMaxPct) pk = kSafePwlePeakMaxPct;

    uint32_t tp = (pk * 40U + 50U) / 100U;
    if (tp < 4U) tp = 4U;

    uint8_t atk_qms = 6U;
    uint8_t taper_qms = 4U;
    SplitDriveQms(prof.lab_fullness_qms, atk_qms, taper_qms);

    uint8_t brake_qms = prof.lab_brake_qms;
    if (brake_qms < kSafePwleMinBrakeQms) brake_qms = kSafePwleMinBrakeQms;
    if (brake_qms > kSafePwleMaxBrakeQms) brake_qms = kSafePwleMaxBrakeQms;

    uint16_t atk_hz = prof.lab_crisp_hz;
    if (atk_hz < kLabMinCrispHz) atk_hz = kLabMinCrispHz;
    if (atk_hz > kLabMaxCrispHz) atk_hz = kLabMaxCrispHz;

    int32_t settle_hz = kDijunLraF0Hz + static_cast<int32_t>(prof.f0_trim_hz);
    if (settle_hz < 122) settle_hz = 122;
    if (settle_hz > 138) settle_hz = 138;

    PwleProfileSpec spec {};
    spec.atk_qms = atk_qms;
    spec.taper_qms = taper_qms;
    spec.brake_qms = brake_qms;
    spec.peak_pct = static_cast<uint8_t>(pk);
    spec.taper_pct = static_cast<uint8_t>(tp);
    spec.atk_freq_hz = atk_hz;
    spec.settle_freq_hz = static_cast<uint16_t>(settle_hz);
    spec.fallback_ram_idx = (pk <= 28U) ? 25 : ((pk <= 48U) ? 5 : 19);
    return spec;
}

void ApplyProfileTrimsToSpec(const HapticsRuntimeProfile &prof, PwleProfileSpec &spec) noexcept
{
    if (prof.f0_trim_hz != 0) {
        int32_t s_hz = static_cast<int32_t>(spec.settle_freq_hz) + static_cast<int32_t>(prof.f0_trim_hz);
        if (s_hz < 122) s_hz = 122;
        if (s_hz > 148) s_hz = 148;
        spec.settle_freq_hz = static_cast<uint16_t>(s_hz);

        int32_t a_hz = static_cast<int32_t>(spec.atk_freq_hz) + static_cast<int32_t>(prof.f0_trim_hz) * 2;
        if (a_hz < static_cast<int32_t>(kLabMinCrispHz)) a_hz = static_cast<int32_t>(kLabMinCrispHz);
        if (a_hz > static_cast<int32_t>(kLabMaxCrispHz)) a_hz = static_cast<int32_t>(kLabMaxCrispHz);
        spec.atk_freq_hz = static_cast<uint16_t>(a_hz);
    }
    if (prof.has_clab_override) {
        uint8_t bq = prof.lab_brake_qms;
        if (bq < kSafePwleMinBrakeQms) bq = kSafePwleMinBrakeQms;
        if (bq > kSafePwleMaxBrakeQms) bq = kSafePwleMaxBrakeQms;
        spec.brake_qms = bq;
    }
    if (spec.peak_pct > kSafePwlePeakMaxPct) {
        spec.peak_pct = kSafePwlePeakMaxPct;
    }
    uint8_t max_taper = static_cast<uint8_t>((static_cast<uint32_t>(spec.peak_pct) * 50U) / 100U);
    if (max_taper < 4U) max_taper = 4U;
    if (spec.taper_pct > max_taper) {
        spec.taper_pct = max_taper;
    }
}

PwleProfileSpec BuildDynamicSliderPwleSpec(uint8_t target_vmax_pct,
                                           const HapticsRuntimeProfile &prof) noexcept
{
    if (prof.style == STYLE_CUSTOM_LAB) {
        PwleProfileSpec spec = BuildCustomLabSpec(prof, PWLE_KBD_T5_FLAGSHIP);
        uint32_t pk = (static_cast<uint32_t>(target_vmax_pct) * static_cast<uint32_t>(prof.lab_force_pct) + 31U) / 62U;
        if (pk < 10U) pk = 10U;
        if (pk > kSafePwlePeakMaxPct) pk = kSafePwlePeakMaxPct;
        spec.peak_pct = static_cast<uint8_t>(pk);
        spec.taper_pct = static_cast<uint8_t>((pk * 40U + 50U) / 100U);
        if (spec.taper_pct < 4U) spec.taper_pct = 4U;
        return spec;
    }

    int8_t tier = PWLE_KBD_T3_BALANCED;
    if (target_vmax_pct <= 22U) {
        tier = PWLE_KBD_T1_LIGHT;
    } else if (target_vmax_pct <= 32U) {
        tier = PWLE_KBD_T2_CRISP;
    } else if (target_vmax_pct <= 44U) {
        tier = PWLE_KBD_T3_BALANCED;
    } else if (target_vmax_pct <= 54U) {
        tier = PWLE_KBD_T4_FIRM;
    } else {
        tier = PWLE_KBD_T5_FLAGSHIP;
    }

    PwleProfileSpec spec {};
    (void)Cs40l26EvdevEngine::GetPwleProfileSpecForProfile(prof, tier, spec);

    // Smoothly track requested target_vmax_pct without exceeding active style's flagship ceiling
    PwleProfileSpec cap_spec {};
    (void)Cs40l26EvdevEngine::GetPwleProfileSpecForProfile(prof, PWLE_KBD_T5_FLAGSHIP, cap_spec);
    uint32_t scaled_pk = (static_cast<uint32_t>(target_vmax_pct) * static_cast<uint32_t>(cap_spec.peak_pct) + 31U) / 62U;
    if (scaled_pk < 14U) scaled_pk = 14U;
    if (scaled_pk > cap_spec.peak_pct) scaled_pk = cap_spec.peak_pct;
    if (scaled_pk > kSafePwlePeakMaxPct) scaled_pk = kSafePwlePeakMaxPct;
    spec.peak_pct = static_cast<uint8_t>(scaled_pk);
    spec.taper_pct = static_cast<uint8_t>((scaled_pk * 40U + 50U) / 100U);
    if (spec.taper_pct < 5U) spec.taper_pct = 5U;
    return spec;
}

const PresetEffectDef *FindPresetExact(const char *name) noexcept
{
    if (name == nullptr || name[0] == '\0') {
        return nullptr;
    }
    size_t lo = 0U;
    size_t hi = sizeof(kPresetEffects) / sizeof(kPresetEffects[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        int cmp = ::strcmp(kPresetEffects[mid].name, name);
        if (cmp == 0) {
            return &kPresetEffects[mid];
        }
        if (cmp < 0) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return nullptr;
}

bool MatchFallbackHapticPreset(const std::string &effect_type, int8_t &out_bank, int8_t &out_idx,
                               uint8_t &out_gain, int32_t &out_dur_ms) noexcept
{
    out_bank = 0;
    if (effect_type.compare(0U, 7U, "effect_") == 0 && effect_type.size() > 7U && effect_type.size() <= 9U) {
        char *endp = nullptr;
        long v = ::strtol(effect_type.c_str() + 7, &endp, 10);
        if (endp != nullptr && *endp == '\0' && v >= 0 && v < 43) {
            out_bank = 0;
            out_idx = static_cast<int8_t>(v);
            out_gain = 100U;
            out_dur_ms = static_cast<int32_t>(kCs40l26RamWaves[v].duration_ms);
            return true;
        }
    }
    // DijunControl interactive Haptics Lab try-vibration effects
    if (effect_type == "haptic.dijun.lab.keyboard") {
        out_bank = 2;
        out_idx = PWLE_KBD_T5_FLAGSHIP;
        out_gain = 100U;
        out_dur_ms = 9;
        return true;
    }
    if (effect_type == "haptic.dijun.lab.ratchet") {
        out_bank = 0;
        out_idx = 30; // 270-280Hz metallic ratchet detent
        out_gain = 94U;
        out_dur_ms = 13;
        return true;
    }
    if (effect_type == "haptic.dijun.lab.toggle") {
        out_bank = 2;
        out_idx = PWLE_UI_BACK_SNAP;
        out_gain = 100U;
        out_dur_ms = 8;
        return true;
    }
    if (effect_type == "haptic.dijun.lab.shutter") {
        out_bank = 2;
        out_idx = PWLE_UI_UNLOCK_OK;
        out_gain = 100U;
        out_dur_ms = 26;
        return true;
    }
    if (effect_type == "haptic.fingerprint.unlock_success" || effect_type == "haptic.fingerprint.success") {
        out_bank = 2;
        out_idx = PWLE_UI_UNLOCK_OK;
        out_gain = 100U;
        out_dur_ms = 8;
        return true;
    }
    if (effect_type == "haptic.dialpad.click" || effect_type == "haptic.keypad.click") {
        out_bank = 0;
        out_idx = 5;
        out_gain = 78U;
        out_dur_ms = 13;
        return true;
    }
    if (effect_type.compare(0U, 7U, "haptic.") != 0 || effect_type.size() <= 7U) {
        return false;
    }
    static constexpr struct {
        const char *prefix;
        int8_t bank;
        int8_t idx;
        uint8_t gain;
    } kDomainFallbacks[] = {
        {"haptic.calib.",            0, 37, 100},
        {"haptic.charging",          0, 37, 100},
        {"haptic.battery.",          0, 34, 100},
        {"haptic.common.",           0,  5,  82},
        {"haptic.switch",            0,  5,  90},
        {"haptic.camera.",           0,  2,  88},
        {"haptic.clock.",            0, 30,  82},
        {"haptic.slide",             0, 25,  82},
        {"haptic.grade.",            2, PWLE_KBD_T3_BALANCED, 100},
        {"haptic.volume.",           0, 25,  84},
        {"haptic.lockscreen.",       0, 19,  86},
        {"haptic.systemui.",         0,  6,  80},
        {"haptic.control.",          0, 30,  80},
        {"haptic.desktop.",          0, 15,  90},
        {"haptic.allscreen.",        2, PWLE_UI_BACK_SNAP, 100},
        {"haptic.virtual_keyboard.", 2, PWLE_KBD_T3_BALANCED, 100},
        {"haptic.keyboard.",         2, PWLE_KBD_T3_BALANCED, 100},
        {"haptic.keypress.",         2, PWLE_KBD_T3_BALANCED, 100},
        {"haptic.ime.",              2, PWLE_KBD_T3_BALANCED, 100},
        {"haptic.input.",            2, PWLE_KBD_T3_BALANCED, 100},
        {"haptic.notice.",           0, 38, 100},
        {"haptic.ringtone.",         0, 42, 100},
        {"haptic.alarm.",            0, 33, 100},
        {"haptic.pattern.",          0, 35, 100},
    };
    for (const auto &fb : kDomainFallbacks) {
        size_t plen = ::strlen(fb.prefix);
        if (effect_type.compare(0U, plen, fb.prefix) == 0) {
            out_bank = fb.bank;
            out_idx = fb.idx;
            out_gain = fb.gain;
            if (fb.bank == 2) {
                out_dur_ms = 8;
            } else {
                out_dur_ms = static_cast<int32_t>(kCs40l26RamWaves[fb.idx].duration_ms);
            }
            return true;
        }
    }
    return false;
}

int8_t MapPrimitiveIdToRamIndex(int32_t effect_id) noexcept
{
    int32_t abs_id = effect_id < 0 ? -effect_id : effect_id;
    if (abs_id >= 0 && abs_id < 43) {
        return static_cast<int8_t>(abs_id);
    }
    switch (abs_id) {
        case 201: return 10;
        case 202: return 8;
        case 203: return 15;
        case 204: return 32;
        case 205: return 33;
        case 206: return 34;
        case 207: return 35;
        case 208: return 36;
        case 209: return 37;
        case 210: return 20;
        case 211: return 38;
        case 212: return 39;
        case 213: return 40;
        case 214: return 41;
        case 216: return 42;
        case 217: return 30;
        default: break;
    }
    static constexpr int8_t kCleanPrimitiveRing[12] = {5, 6, 25, 30, 9, 18, 19, 2, 15, 10, 14, 8};
    return kCleanPrimitiveRing[static_cast<size_t>(abs_id) % 12U];
}

ScheduledStep BuildVmaxTransientStep(uint8_t target_vmax_pct, uint16_t delay_ms) noexcept
{
    ScheduledStep st {};
    st.wait_before_ms = delay_ms;
    if (target_vmax_pct == 0U) {
        target_vmax_pct = 18U;
    }
    if (target_vmax_pct > kSafeKeyboardMaxVmaxPct) {
        target_vmax_pct = kSafeKeyboardMaxVmaxPct;
    }
    st.bank = 2;
    st.index = -2;
    st.gain_pct = 100U;
    st.sine_ms = target_vmax_pct;
    st.freq_arg = 0;
    return st;
}

bool TryResolveKeyboardVmaxStep(const std::string &effect_type, uint8_t user_scale,
                                uint8_t kbd_tier_override,
                                ScheduledStep &out_step) noexcept
{
    int8_t fixed_profile = -1;
    bool use_slider_direct = false;

    if (effect_type == "haptic.grade.normal.strength1" || effect_type == "haptic.grade.strength1" ||
        effect_type == "haptic.keypress.light" || effect_type == "haptic.virtual_keyboard.soft") {
        fixed_profile = PWLE_KBD_T1_LIGHT;
    } else if (effect_type == "haptic.grade.normal.strength2" || effect_type == "haptic.grade.strength2") {
        fixed_profile = PWLE_KBD_T2_CRISP;
    } else if (effect_type == "haptic.grade.normal.strength3" || effect_type == "haptic.grade.strength3" ||
               effect_type == "haptic.keypress.medium") {
        fixed_profile = PWLE_KBD_T3_BALANCED;
    } else if (effect_type == "haptic.grade.normal.strength4" || effect_type == "haptic.grade.strength4") {
        fixed_profile = PWLE_KBD_T4_FIRM;
    } else if (effect_type == "haptic.grade.normal.strength5" || effect_type == "haptic.grade.strength5" ||
               effect_type == "haptic.effect.hard" || effect_type == "haptic.keypress.heavy" ||
               effect_type == "haptic.virtual_keyboard.sharp" || effect_type == "haptic.dijun.lab.keyboard") {
        fixed_profile = PWLE_KBD_T5_FLAGSHIP;
    } else if (effect_type == "haptic.focus.keyboard" || effect_type == "haptic.keyboard.click" ||
               effect_type == "haptic.keyboard.delete" || effect_type == "haptic.keyboard.keypress" ||
               effect_type == "haptic.virtual_keyboard.click" || effect_type == "haptic.input.keyboard") {
        use_slider_direct = true;
    } else {
        return false;
    }

    if (kbd_tier_override >= 1U && kbd_tier_override <= 5U) {
        fixed_profile = static_cast<int8_t>(kbd_tier_override - 1U);
        use_slider_direct = false;
    }

    if (use_slider_direct) {
        uint8_t target_vmax = Cs40l26EvdevEngine::MapSliderToTargetVmaxPct(user_scale);
        out_step = BuildVmaxTransientStep(target_vmax, 0U);
        return true;
    }

    out_step = {};
    out_step.wait_before_ms = 0U;
    out_step.bank = 2;
    out_step.index = fixed_profile;
    out_step.gain_pct = user_scale == 0U ? 100U : user_scale;
    out_step.sine_ms = 0U;
    out_step.freq_arg = 0;
    return true;
}

int8_t SelectTransientRamIndex(int32_t ev_index, int32_t ev_freq, uint8_t raw_pct) noexcept
{
    if (ev_index != 0) {
        return MapPrimitiveIdToRamIndex(ev_index);
    }
    if (ev_freq >= 170 || (ev_freq > 65 && ev_freq <= 100)) {
        return (raw_pct <= 35U) ? 30 : 25;
    }
    if (ev_freq > 0 && ev_freq <= 25) {
        return (raw_pct <= 45U) ? 25 : 5;
    }
    if (raw_pct <= 30U) {
        return 30;
    }
    if (raw_pct <= 55U) {
        return 25;
    }
    if (raw_pct <= 80U) {
        return 5;
    }
    return 19;
}

uint8_t MapTransientIntensityPct(int32_t raw_intensity) noexcept
{
    if (raw_intensity <= 0) {
        return 100U;
    }
    uint8_t pct = NormalizeIntensityPct(static_cast<uint32_t>(raw_intensity));
    return Cs40l26EvdevEngine::MapWeberFechnerGainPct(pct);
}

inline int16_t ClampI16(int32_t v) noexcept
{
    if (v < INT16_MIN) return INT16_MIN;
    if (v > INT16_MAX) return INT16_MAX;
    return static_cast<int16_t>(v);
}

bool PathHasDotDot(const char *path) noexcept
{
    if (path == nullptr || path[0] == '\0') return true;
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') ++p;
        if (*p == '\0') break;
        const char *seg = p;
        while (*p != '\0' && *p != '/') ++p;
        size_t len = static_cast<size_t>(p - seg);
        if (len == 2U && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

bool IsSysfsPath(const char *path) noexcept
{
    return path != nullptr && ::strncmp(path, "/sys/", 5U) == 0;
}

// Traverse absolute path ancestor directories using O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC
// so 0711/0771/0111 +x-only parents work without EACCES while blocking symlinks, '..',
// trailing slashes, and terminal '.' segments (also collapses '//' and skips interior '/./').
int OpenParentOpath(const char *path, char *out_leaf, size_t out_leaf_len) noexcept
{
    if (path == nullptr || out_leaf == nullptr || out_leaf_len < 2U) {
        return -1;
    }
    size_t plen = ::strlen(path);
    if (plen < 2U || path[0] != '/' || path[plen - 1U] == '/') {
        return -1;
    }
    int dfd = ::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return -1;
    }
    const char *p = path;
    const char *end = path + plen;
    while (p < end) {
        while (p < end && *p == '/') ++p;
        if (p >= end) {
            ::close(dfd);
            return -1;
        }
        const char *seg = p;
        while (p < end && *p != '/') ++p;
        size_t slen = static_cast<size_t>(p - seg);

        const char *peek = p;
        while (peek < end && *peek == '/') ++peek;
        bool is_last = (peek >= end);

        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            ::close(dfd);
            return -1;
        }
        if (slen == 1U && seg[0] == '.') {
            if (is_last) {
                ::close(dfd);
                return -1;
            }
            continue;
        }
        if (slen == 0U || slen >= 256U) {
            ::close(dfd);
            return -1;
        }
        if (is_last) {
            if (slen + 1U > out_leaf_len) {
                ::close(dfd);
                return -1;
            }
            ::memcpy(out_leaf, seg, slen);
            out_leaf[slen] = '\0';
            return dfd;
        }
        char comp[256];
        ::memcpy(comp, seg, slen);
        comp[slen] = '\0';
        int next_fd = ::openat(dfd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ::close(dfd);
        if (next_fd < 0) {
            return -1;
        }
        dfd = next_fd;
    }
    ::close(dfd);
    return -1;
}

bool StatRegStrictNoFollow(const char *path, struct stat *out_st) noexcept
{
    if (out_st == nullptr) return false;
    char leaf[256];
    int dfd = OpenParentOpath(path, leaf, sizeof(leaf));
    if (dfd < 0) return false;
    int rc = ::fstatat(dfd, leaf, out_st, AT_SYMLINK_NOFOLLOW);
    ::close(dfd);
    return rc == 0 && S_ISREG(out_st->st_mode);
}

int OpenRegStrictNoFollow(const char *path, int acc_mode) noexcept
{
    char leaf[256];
    int dfd = OpenParentOpath(path, leaf, sizeof(leaf));
    if (dfd < 0) return -1;
    int fd = ::openat(dfd, leaf, acc_mode | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    ::close(dfd);
    if (fd < 0) return -1;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// Sysfs-aware open: kernel exposes legitimate intermediate directory symlinks under /sys/,
// so block '..' and trailing '/' while enforcing O_NOFOLLOW|O_NONBLOCK|S_ISREG on the leaf.
int OpenRegLeafNoFollow(const char *path, int acc_mode) noexcept
{
    if (path == nullptr || path[0] == '\0') return -1;
    size_t plen = ::strlen(path);
    if (path[plen - 1U] == '/' || PathHasDotDot(path)) return -1;
    int fd = ::open(path, acc_mode | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return -1;
    }
    return fd;
}

ssize_t ReadSmallFd(int fd, char *buf, size_t max_len) noexcept
{
    if (fd < 0 || buf == nullptr || max_len == 0U) return -1;
    size_t total = 0U;
    while (total < max_len) {
        ssize_t nr = ::read(fd, buf + total, max_len - total);
        if (nr > 0) {
            total += static_cast<size_t>(nr);
            continue;
        }
        if (nr == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        return -1;
    }
    return static_cast<ssize_t>(total);
}

bool WriteAllFd(int fd, const char *buf, size_t len) noexcept
{
    size_t off = 0U;
    while (off < len) {
        ssize_t wr = ::write(fd, buf + off, len - off);
        if (wr > 0) {
            off += static_cast<size_t>(wr);
            continue;
        }
        if (wr < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

bool ReadSmallTextLineFromFd(int fd, char *buf, size_t buf_len) noexcept
{
    if (fd < 0) return false;
    if (buf == nullptr || buf_len < 2U) {
        ::close(fd);
        return false;
    }
    ssize_t nr = ReadSmallFd(fd, buf, buf_len - 1U);
    ::close(fd);
    if (nr <= 0) return false;
    buf[nr] = '\0';
    for (ssize_t i = 0; i < nr; ++i) {
        if (buf[i] == '\n' || buf[i] == '\r') {
            buf[i] = '\0';
            break;
        }
    }
    return buf[0] != '\0';
}

bool ReadSmallTextLine(const char *path, char *buf, size_t buf_len) noexcept
{
    if (path == nullptr || buf == nullptr || buf_len < 2U) return false;
    int fd = IsSysfsPath(path) ? OpenRegLeafNoFollow(path, O_RDONLY)
                               : OpenRegStrictNoFollow(path, O_RDONLY);
    return ReadSmallTextLineFromFd(fd, buf, buf_len);
}

bool ReadSmallTextLineStrict(const char *path, char *buf, size_t buf_len) noexcept
{
    if (path == nullptr || buf == nullptr || buf_len < 2U) return false;
    int fd = OpenRegStrictNoFollow(path, O_RDONLY);
    return ReadSmallTextLineFromFd(fd, buf, buf_len);
}

bool ReadPersistHexWord(const char *dir, const char *leaf, uint32_t min_v, uint32_t max_v,
                        uint32_t &out_val) noexcept
{
    if (dir == nullptr || leaf == nullptr || leaf[0] == '\0' || ::strchr(leaf, '/') != nullptr) {
        return false;
    }
    char p[256];
    int n = ::snprintf(p, sizeof(p), "%s/%s", dir, leaf);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(p)) return false;
    char buf[64] = {0};
    if (!ReadSmallTextLineStrict(p, buf, sizeof(buf))) return false;

    const char *s = buf;
    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    if (s[0] == '-' || s[0] == '+') return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (*s == '\0' || *s == '-' || *s == '+') return false;
    char *endp = nullptr;
    errno = 0;
    unsigned long v = ::strtoul(s, &endp, 16);
    if (errno != 0 || endp == s) {
        return false;
    }
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') {
        ++endp;
    }
    if (*endp != '\0' || v < min_v || v > max_v) {
        return false;
    }
    out_val = static_cast<uint32_t>(v);
    return true;
}

bool WriteSysfsSmall(const char *dir, const char *leaf, const char *val) noexcept
{
    if (dir == nullptr || leaf == nullptr || val == nullptr ||
        leaf[0] == '\0' || ::strchr(leaf, '/') != nullptr) {
        return false;
    }
    char p[256];
    int n = ::snprintf(p, sizeof(p), "%s/%s", dir, leaf);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(p)) return false;
    int fd = IsSysfsPath(p) ? OpenRegLeafNoFollow(p, O_WRONLY)
                            : OpenRegStrictNoFollow(p, O_WRONLY);
    if (fd < 0) return false;
    bool ok = WriteAllFd(fd, val, ::strlen(val));
    ::close(fd);
    return ok;
}

ssize_t WriteEvdevRetryEintr(const DijunVibSysOps &ops, int fd, const void *buf,
                             size_t len, int &out_errno) noexcept
{
    out_errno = 0;
    for (int attempt = 0; attempt < 4; ++attempt) {
        errno = 0;
        ssize_t nw = ops.write_fn(fd, buf, len);
        out_errno = errno;
        if (nw >= 0 || out_errno != EINTR) {
            return nw;
        }
    }
    return -1;
}

bool HasCalibrationMarker(const char *cal_dir) noexcept
{
    if (cal_dir == nullptr || cal_dir[0] == '\0') return false;
    char f0_path[256];
    int n = ::snprintf(f0_path, sizeof(f0_path), "%s/f0_stored", cal_dir);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(f0_path)) return false;
    return ::access(f0_path, F_OK) == 0;
}

bool EndsWith(const char *s, const char *suffix) noexcept
{
    if (s == nullptr || suffix == nullptr) return false;
    size_t sl = ::strlen(s);
    size_t fl = ::strlen(suffix);
    if (fl > sl) return false;
    return ::strcmp(s + (sl - fl), suffix) == 0;
}

bool ParseStyleValue(const char *val, HapticsStyleTrack &out_style) noexcept
{
    if (val == nullptr || val[0] == '\0') return false;
    if (::strcmp(val, "0") == 0 || ::strcmp(val, "taptic_heavy") == 0 ||
        ::strcmp(val, "taptic") == 0 || ::strcmp(val, "hyperos_crisp") == 0) {
        out_style = STYLE_TAPTIC_HEAVY;
        return true;
    }
    if (::strcmp(val, "1") == 0 || ::strcmp(val, "blue_switch") == 0 ||
        ::strcmp(val, "micro_blue") == 0) {
        out_style = STYLE_BLUE_SWITCH;
        return true;
    }
    if (::strcmp(val, "2") == 0 || ::strcmp(val, "hald8_color_shutter") == 0 ||
        ::strcmp(val, "hald8_color_brass") == 0) {
        out_style = STYLE_HALD8_COLOR_SHUTTER;
        return true;
    }
    if (::strcmp(val, "3") == 0 || ::strcmp(val, "pebble_night") == 0 ||
        ::strcmp(val, "pebble") == 0 || ::strcmp(val, "hmos_gentle") == 0) {
        out_style = STYLE_PEBBLE_NIGHT;
        return true;
    }
    if (::strcmp(val, "4") == 0 || ::strcmp(val, "heavy_cannon") == 0 ||
        ::strcmp(val, "cannon") == 0) {
        out_style = STYLE_HEAVY_CANNON;
        return true;
    }
    if (::strcmp(val, "5") == 0 || ::strcmp(val, "stock_xiaomi_ram") == 0 ||
        ::strcmp(val, "xiaomi_stock") == 0 || ::strcmp(val, "stock") == 0) {
        out_style = STYLE_STOCK_XIAOMI_RAM;
        return true;
    }
    if (::strcmp(val, "6") == 0 || ::strcmp(val, "custom_lab") == 0 ||
        ::strcmp(val, "custom") == 0 || ::strcmp(val, "lab") == 0) {
        out_style = STYLE_CUSTOM_LAB;
        return true;
    }
    if (::strcmp(val, "7") == 0 || ::strcmp(val, "off") == 0) {
        out_style = STYLE_OFF;
        return true;
    }
    return false;
}

bool MtimeNewer(int64_t a_sec, int64_t a_nsec, int64_t b_sec, int64_t b_nsec) noexcept
{
    if (a_sec != b_sec) return a_sec > b_sec;
    return a_nsec > b_nsec;
}

} // namespace

Cs40l26EvdevEngine::Cs40l26EvdevEngine() noexcept
    : mu_(PTHREAD_MUTEX_INITIALIZER),
      cv_(PTHREAD_COND_INITIALIZER),
      cond_monotonic_(false),
      shutting_down_(false),
      worker_started_(false),
      worker_tid_{},
      dev_fd_(-1),
      dev_path_{0},
      cal_synced_(false),
      calibrated_f0_q10_2_(kDefaultCalibratedF0Q10_2),
      last_cal_sync_try_ns_(0ULL),
      use_leds_fallback_(false),
      leds_dir_{0},
      active_effect_id_(-1),
      active_mode_(HDF_VIBRATOR_MODE_BUTT),
      active_until_ns_(0ULL),
      has_active_session_(false),
      active_session_id_(0U),
      seq_gen_(0ULL),
      pending_count_(0U),
      pending_index_(0U),
      pending_mode_(HDF_VIBRATOR_MODE_PRESET),
      pending_steps_{},
      profile_(DefaultHapticsProfile()),
      last_profile_stat_ns_(0ULL),
      profile_file_present_(false),
      profile_mtime_sec_(0),
      profile_mtime_nsec_(0),
      overlay_file_present_(false),
      overlay_mtime_sec_(0),
      overlay_mtime_nsec_(0),
      rtp_mu_(PTHREAD_MUTEX_INITIALIZER),
      rtp_lib_(),
      rtp_loaded_(false),
      rtp_last_try_ns_(0ULL)
{
    pthread_condattr_t attr;
    if (::pthread_condattr_init(&attr) == 0) {
        if (::pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
            ::pthread_cond_init(&cv_, &attr) == 0) {
            cond_monotonic_ = true;
        }
        ::pthread_condattr_destroy(&attr);
    }
}

Cs40l26EvdevEngine::~Cs40l26EvdevEngine() noexcept
{
    Shutdown();
    ::pthread_mutex_destroy(&rtp_mu_);
    ::pthread_cond_destroy(&cv_);
    ::pthread_mutex_destroy(&mu_);
}

const char *Cs40l26EvdevEngine::StyleName(HapticsStyleTrack style) noexcept
{
    switch (style) {
        case STYLE_TAPTIC_HEAVY:     return "taptic_heavy";
        case STYLE_BLUE_SWITCH:      return "blue_switch";
        case STYLE_HALD8_COLOR_SHUTTER:    return "hald8_color_shutter";
        case STYLE_PEBBLE_NIGHT:     return "pebble_night";
        case STYLE_HEAVY_CANNON:     return "heavy_cannon";
        case STYLE_STOCK_XIAOMI_RAM: return "stock_xiaomi_ram";
        case STYLE_CUSTOM_LAB:       return "custom_lab";
        case STYLE_OFF:              return "off";
        default:                     return "unknown";
    }
}

bool Cs40l26EvdevEngine::IsAllowedCs40l26Effect(const struct ff_effect &eff) noexcept
{
    // Hard safety contract: NEVER permit FF_RUMBLE (0x50), FF_CONSTANT (0x52), or non-FF_PERIODIC.
    if (eff.type == FF_RUMBLE || eff.type == FF_CONSTANT || eff.type != FF_PERIODIC) {
        return false;
    }
    if (eff.direction != 0x0000U && eff.direction != 0x8000U) {
        return false;
    }
    uint16_t wf = eff.u.periodic.waveform;
    if (wf == FF_SINE) {
        return eff.u.periodic.custom_len == 0U;
    }
    if (wf == FF_CUSTOM) {
        return eff.u.periodic.custom_data != nullptr && eff.u.periodic.custom_len >= 2U;
    }
    return false;
}

bool Cs40l26EvdevEngine::ValidateDispatchSafetyGuard(const struct ff_effect &eff,
                                                     uint8_t &io_gain_pct) noexcept
{
    // Layer 2 Driver Dispatch Firewall: runs right before EVERY kernel EVIOCSFF ioctl.
    if (!IsAllowedCs40l26Effect(eff)) {
        return false;
    }
    if (io_gain_pct > 100U) {
        io_gain_pct = 100U;
    }

    if (eff.u.periodic.waveform == FF_SINE) {
        if (eff.u.periodic.magnitude < 0 || eff.u.periodic.magnitude > 158) {
            return false;
        }
        if (io_gain_pct > kSafeModulationMaxGainPct) {
            io_gain_pct = kSafeModulationMaxGainPct;
        }
        return true;
    }

    // FF_CUSTOM
    const int16_t *cdata = eff.u.periodic.custom_data;
    const uint32_t clen = eff.u.periodic.custom_len;
    if (cdata == nullptr || clen < 2U) {
        return false;
    }

    // Bank-0 / Bank-1 RAM/ROM waveform trigger packet (custom_len == 2)
    if (clen == 2U) {
        int16_t bank = cdata[0];
        int16_t idx = cdata[1];
        if (bank == 0 && idx >= 0 && idx < 43) {
            uint32_t native_pct = kCs40l26RamNativePeakPct[static_cast<size_t>(idx)];
            if (native_pct > 0U) {
                uint32_t eff_vbst = (native_pct * static_cast<uint32_t>(io_gain_pct) + 50U) / 100U;
                if (eff_vbst > kSafePwlePeakMaxPct) {
                    uint32_t max_g = (static_cast<uint32_t>(kSafePwlePeakMaxPct) * 100U) / native_pct;
                    if (max_g > 100U) max_g = 100U;
                    io_gain_pct = static_cast<uint8_t>(max_g);
                }
            }
        }
        return true;
    }

    // Bank-2 WT_TYPE_V6_PWLE (Type 12, 0x0C00) binary word inspection
    if (static_cast<uint16_t>(cdata[1]) == kCs40l26Type12Identifier) {
        if (clen < 12U || (clen % 2U) != 0U) {
            return false;
        }
        const uint8_t *raw = reinterpret_cast<const uint8_t *>(cdata);
        const size_t nbytes = static_cast<size_t>(clen) * 2U;

        uint32_t w0 = 0U, w1 = 0U, w2 = 0U, pw0 = 0U, pw1 = 0U, first_hi = 0U;
        if (!ReadUnpacked24Word(raw + 0U, w0) ||
            !ReadUnpacked24Word(raw + 4U, w1) ||
            !ReadUnpacked24Word(raw + 8U, w2) ||
            !ReadUnpacked24Word(raw + 12U, pw0) ||
            !ReadUnpacked24Word(raw + 16U, pw1) ||
            !ReadUnpacked24Word(raw + 20U, first_hi)) {
            return false;
        }
        // Mandatory DVL bit (0x02000C) and exact payload framing
        if (w0 != kCs40l26PwleHeaderDvlWord || w1 != 3U) {
            return false;
        }
        if (w2 > 1024U || nbytes != static_cast<size_t>(3U + w2) * 4U) {
            return false;
        }
        uint32_t nsegs = ((pw1 & 0x0FU) << 4) | ((first_hi >> 20) & 0x0FU);
        if (nsegs < 4U || nsegs > 15U || w2 != (2U + nsegs * 2U + 1U)) {
            return false;
        }
        uint32_t term = 1U;
        if (!ReadUnpacked24Word(raw + 20U + static_cast<size_t>(nsegs) * 8U, term) || term != 0U) {
            return false;
        }

        uint32_t last_qms = 0U;
        uint32_t prev_lvl = 0U, last_lvl = 0U;
        uint32_t prev_fq = 0U, last_fq = 0U;
        uint32_t prev_flg = 0U, last_flg = 0U;
        uint32_t drive_qms_5seg = 0U;

        for (uint32_t i = 0U; i < nsegs; ++i) {
            uint32_t shi = 0U, slo = 0U;
            if (!ReadUnpacked24Word(raw + 20U + static_cast<size_t>(i) * 8U, shi) ||
                !ReadUnpacked24Word(raw + 24U + static_cast<size_t>(i) * 8U, slo)) {
                return false;
            }
            uint32_t qms = (shi >> 4) & 0xFFFFU;
            uint32_t lvl12 = ((shi & 0x0FU) << 8) | ((slo >> 16) & 0xFFU);
            uint32_t fq = (slo >> 4) & 0x0FFFU;
            uint32_t flg = slo & 0x0FU;

            // Hard <= 64% VBST hardware clamp on EVERY PWLE segment (lvl12 <= 0x051E)
            if (lvl12 > kSafePwleLvl12Max) {
                return false;
            }
            if (nsegs == 5U && (i == 1U || i == 2U)) {
                drive_qms_5seg += qms;
            }
            if (i + 2U == nsegs) {
                prev_lvl = lvl12;
                prev_fq = fq;
                prev_flg = flg;
            } else if (i + 1U == nsegs) {
                last_qms = qms;
                last_lvl = lvl12;
                last_fq = fq;
                last_flg = flg;
            }
        }
        // For 5-segment transient PWLEs, enforce total active drive <= 3.50 ms (14 qms)
        if (nsegs == 5U && drive_qms_5seg > kSafePwleMaxDriveQms) {
            return false;
        }
        // Mandatory 2-point 30 Hz CLAB active-braking tail (>= 4.50 ms)
        if (prev_lvl != 0U || last_lvl != 0U ||
            prev_fq != kCs40l26ClabBrakeFreqQ10_2 || last_fq != kCs40l26ClabBrakeFreqQ10_2 ||
            (prev_flg & 0x04U) == 0U || (last_flg & 0x04U) == 0U ||
            last_qms < kSafePwleMinBrakeQms) {
            return false;
        }
        return true;
    }

    // OWT composite (non-Type12) allowed with gain <= 100%
    return true;
}

uint8_t Cs40l26EvdevEngine::MapWeberFechnerGainPct(uint8_t raw_pct) noexcept
{
    if (raw_pct == 0U) {
        return 0U;
    }
    if (raw_pct >= 100U) {
        return 100U;
    }
    return kWeberFechnerGainLut[raw_pct];
}

uint8_t Cs40l26EvdevEngine::ApplyPerceptualGainCurve(uint8_t linear_pct) noexcept
{
    return MapWeberFechnerGainPct(linear_pct);
}

uint8_t Cs40l26EvdevEngine::MapSliderToTargetVmaxPct(uint8_t raw_pct) noexcept
{
    if (raw_pct == 0U) {
        return 0U;
    }
    if (raw_pct >= 100U) {
        return 62U;
    }
    return kVmaxSliderPctLut[raw_pct];
}

uint16_t Cs40l26EvdevEngine::MapVmaxPctToQ15(uint8_t vmax_pct) noexcept
{
    if (vmax_pct == 0U) {
        return 0U;
    }
    if (vmax_pct >= 100U) {
        return 0x7FFFU;
    }
    uint32_t q = (static_cast<uint32_t>(vmax_pct) * 0x7FFFU + 50U) / 100U;
    return static_cast<uint16_t>(q > 0x7FFFU ? 0x7FFFU : q);
}

bool Cs40l26EvdevEngine::GetPwleProfileSpec(int8_t profile_id, PwleProfileSpec &out_spec) noexcept
{
    return GetPwleProfileSpecForStyle(STYLE_TAPTIC_HEAVY, profile_id, out_spec);
}

bool Cs40l26EvdevEngine::GetPwleProfileSpecForStyle(HapticsStyleTrack style, int8_t profile_id,
                                                    PwleProfileSpec &out_spec) noexcept
{
    if (profile_id < 0 || profile_id >= PWLE_PROFILE_COUNT) {
        return false;
    }
    size_t idx = static_cast<size_t>(profile_id);
    switch (style) {
        case STYLE_BLUE_SWITCH:
            out_spec = kPwlePreset1BlueSwitch[idx];
            return true;
        case STYLE_HALD8_COLOR_SHUTTER:
            out_spec = kPwlePreset2Hald8ColorShutter[idx];
            return true;
        case STYLE_PEBBLE_NIGHT:
            out_spec = kPwlePreset3PebbleNight[idx];
            return true;
        case STYLE_HEAVY_CANNON:
            out_spec = kPwlePreset4HeavyCannon[idx];
            return true;
        case STYLE_TAPTIC_HEAVY:
        case STYLE_STOCK_XIAOMI_RAM:
        case STYLE_CUSTOM_LAB:
        case STYLE_OFF:
        default:
            out_spec = kPwlePreset0TapticHeavy[idx];
            return true;
    }
}

bool Cs40l26EvdevEngine::GetPwleProfileSpecForProfile(const HapticsRuntimeProfile &prof,
                                                      int8_t profile_id,
                                                      PwleProfileSpec &out_spec) noexcept
{
    if (profile_id < 0 || profile_id >= PWLE_PROFILE_COUNT) {
        return false;
    }
    if (prof.style == STYLE_CUSTOM_LAB) {
        out_spec = BuildCustomLabSpec(prof, profile_id);
        return true;
    }
    if (!GetPwleProfileSpecForStyle(prof.style, profile_id, out_spec)) {
        return false;
    }
    ApplyProfileTrimsToSpec(prof, out_spec);
    return true;
}

int8_t Cs40l26EvdevEngine::RemapRamForGentleStyle(int8_t idx) noexcept
{
    switch (idx) {
        case 18: return 2;
        case 19: return 15;
        case 22: return 16;
        case 24: return 20;
        case 27: return 29;
        case 9:  return 10;
        case 5:  return 2;
        case 6:  return 16;
        case 25: return 10;
        case 30: return 10;
        default: return idx;
    }
}

bool Cs40l26EvdevEngine::MergeHapticsProfileText(const char *buf, size_t len,
                                                 HapticsRuntimeProfile &io_prof) noexcept
{
    if (buf == nullptr) {
        return false;
    }
    HapticsRuntimeProfile parsed = io_prof;
    bool saw_any_valid = false;
    size_t pos = 0U;
    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && buf[pos] != '\n' && buf[pos] != '\r') {
            ++pos;
        }
        size_t line_end = pos;
        while (pos < len && (buf[pos] == '\n' || buf[pos] == '\r')) {
            ++pos;
        }
        while (line_start < line_end && (buf[line_start] == ' ' || buf[line_start] == '\t')) {
            ++line_start;
        }
        if (line_start >= line_end || buf[line_start] == '#') {
            continue;
        }
        size_t eq = line_start;
        while (eq < line_end && buf[eq] != '=') {
            ++eq;
        }
        if (eq >= line_end) {
            continue;
        }
        size_t k_end = eq;
        while (k_end > line_start && (buf[k_end - 1U] == ' ' || buf[k_end - 1U] == '\t')) {
            --k_end;
        }
        size_t v_start = eq + 1U;
        while (v_start < line_end && (buf[v_start] == ' ' || buf[v_start] == '\t')) {
            ++v_start;
        }
        size_t v_end = line_end;
        for (size_t c = v_start; c < v_end; ++c) {
            if (buf[c] == '#') {
                v_end = c;
                break;
            }
        }
        while (v_end > v_start && (buf[v_end - 1U] == ' ' || buf[v_end - 1U] == '\t')) {
            --v_end;
        }
        size_t klen = k_end - line_start;
        size_t vlen = v_end - v_start;
        if (klen == 0U || vlen == 0U || klen >= 48U || vlen >= 48U) {
            continue;
        }
        char key[48] = {0};
        char val[48] = {0};
        ::memcpy(key, buf + line_start, klen);
        ::memcpy(val, buf + v_start, vlen);

        if (::strcmp(key, "style") == 0 || ::strcmp(key, "preset_id") == 0) {
            HapticsStyleTrack st = STYLE_TAPTIC_HEAVY;
            if (ParseStyleValue(val, st)) {
                parsed.style = st;
                if (st == STYLE_STOCK_XIAOMI_RAM) {
                    parsed.pwle_enable = false;
                }
                saw_any_valid = true;
            }
        } else if (::strcmp(key, "style_name") == 0) {
            // Informational mirror of style; ignore if style already parsed
            continue;
        } else {
            char *endp = nullptr;
            errno = 0;
            long num = ::strtol(val, &endp, 10);
            if (errno != 0 || endp == val || *endp != '\0') {
                continue;
            }
            if (::strcmp(key, "master_gain_pct") == 0) {
                if (num < 0) num = 0;
                if (num > 100) num = 100;
                parsed.master_gain_pct = static_cast<uint8_t>(num);
                saw_any_valid = true;
            } else if (::strcmp(key, "kbd_tier_override") == 0) {
                if (num < 0) num = 0;
                if (num > 5) num = 5;
                parsed.kbd_tier_override = static_cast<uint8_t>(num);
                saw_any_valid = true;
            } else if (::strcmp(key, "pwle_enable") == 0) {
                parsed.pwle_enable = (num != 0);
                saw_any_valid = true;
            } else if (::strcmp(key, "silent_when_bri0") == 0) {
                parsed.silent_when_bri0 = (num != 0);
                saw_any_valid = true;
            } else if (::strcmp(key, "lab_force_pct") == 0 || ::strcmp(key, "peak_pct") == 0) {
                if (num < static_cast<long>(kLabMinForcePct)) num = kLabMinForcePct;
                if (num > static_cast<long>(kSafePwlePeakMaxPct)) num = kSafePwlePeakMaxPct;
                parsed.lab_force_pct = static_cast<uint8_t>(num);
                saw_any_valid = true;
            } else if (::strcmp(key, "lab_crisp_hz") == 0 || ::strcmp(key, "atk_freq_hz") == 0) {
                if (num < static_cast<long>(kLabMinCrispHz)) num = kLabMinCrispHz;
                if (num > static_cast<long>(kLabMaxCrispHz)) num = kLabMaxCrispHz;
                parsed.lab_crisp_hz = static_cast<uint16_t>(num);
                saw_any_valid = true;
            } else if (::strcmp(key, "lab_fullness_qms") == 0) {
                if (num < static_cast<long>(kSafePwleMinDriveQms)) num = kSafePwleMinDriveQms;
                if (num > static_cast<long>(kSafePwleMaxDriveQms)) num = kSafePwleMaxDriveQms;
                parsed.lab_fullness_qms = static_cast<uint8_t>(num);
                saw_any_valid = true;
            } else if (::strcmp(key, "lab_fullness_ms_x100") == 0) {
                if (num < 150L) num = 150L;
                if (num > 350L) num = 350L;
                long q = (num + 12L) / 25L;
                if (q < static_cast<long>(kSafePwleMinDriveQms)) q = kSafePwleMinDriveQms;
                if (q > static_cast<long>(kSafePwleMaxDriveQms)) q = kSafePwleMaxDriveQms;
                parsed.lab_fullness_qms = static_cast<uint8_t>(q);
                saw_any_valid = true;
            } else if (::strcmp(key, "lab_brake_qms") == 0) {
                if (num < static_cast<long>(kSafePwleMinBrakeQms)) num = kSafePwleMinBrakeQms;
                if (num > static_cast<long>(kLabMaxBrakeQms)) num = kLabMaxBrakeQms;
                parsed.lab_brake_qms = static_cast<uint8_t>(num);
                parsed.has_clab_override = true;
                saw_any_valid = true;
            } else if (::strcmp(key, "clab_braking_dms") == 0) {
                // DijunControl Topic 10 sends deci-ms [45..120]; convert to 0.25ms qms clamped [18..28]
                if (num < 45L) num = 45L;
                if (num > 120L) num = 120L;
                long q = (num * 4L + 5L) / 10L;
                if (q < static_cast<long>(kSafePwleMinBrakeQms)) q = kSafePwleMinBrakeQms;
                if (q > static_cast<long>(kSafePwleMaxBrakeQms)) q = kSafePwleMaxBrakeQms;
                parsed.lab_brake_qms = static_cast<uint8_t>(q);
                parsed.has_clab_override = true;
                saw_any_valid = true;
            } else if (::strcmp(key, "tap_pct") == 0) {
                if (num < 0L) num = 0L;
                if (num > static_cast<long>(kSafePwlePeakMaxPct)) num = kSafePwlePeakMaxPct;
                parsed.scene_tap_pct = static_cast<uint8_t>(num);
                parsed.has_scene_knobs = true;
                saw_any_valid = true;
            } else if (::strcmp(key, "kbd_pct") == 0) {
                if (num < 0L) num = 0L;
                if (num > static_cast<long>(kSafePwlePeakMaxPct)) num = kSafePwlePeakMaxPct;
                parsed.scene_kbd_pct = static_cast<uint8_t>(num);
                parsed.has_scene_knobs = true;
                saw_any_valid = true;
            } else if (::strcmp(key, "ring_pct") == 0) {
                if (num < 0L) num = 0L;
                if (num > static_cast<long>(kSafePwlePeakMaxPct)) num = kSafePwlePeakMaxPct;
                parsed.scene_ring_pct = static_cast<uint8_t>(num);
                parsed.has_scene_knobs = true;
                saw_any_valid = true;
            } else if (::strcmp(key, "dial_pct") == 0) {
                if (num < 0L) num = 0L;
                if (num > static_cast<long>(kSafePwlePeakMaxPct)) num = kSafePwlePeakMaxPct;
                parsed.scene_dial_pct = static_cast<uint8_t>(num);
                parsed.has_scene_knobs = true;
                saw_any_valid = true;
            } else if (::strcmp(key, "f0_trim_hz") == 0) {
                if (num < -8L) num = -8L;
                if (num > 8L) num = 8L;
                parsed.f0_trim_hz = static_cast<int8_t>(num);
                saw_any_valid = true;
            } else if (::strcmp(key, "vbst_ceiling_pct") == 0) {
                // Always locked <= 64% VBST regardless of file value
                saw_any_valid = true;
            }
        }
    }
    if (!saw_any_valid) {
        return false;
    }
    io_prof = parsed;
    return true;
}

bool Cs40l26EvdevEngine::ParseHapticsProfileText(const char *buf, size_t len,
                                                 HapticsRuntimeProfile &out_prof) noexcept
{
    HapticsRuntimeProfile parsed = DefaultHapticsProfile();
    if (!MergeHapticsProfileText(buf, len, parsed)) {
        return false;
    }
    out_prof = parsed;
    return true;
}

#ifdef DIJUN_HOST_TEST
void Cs40l26EvdevEngine::SetProfilePathsForTest(const char *profile_path, const char *backlight_path,
                                                uint64_t stat_interval_ns) noexcept
{
    ::pthread_mutex_lock(&g_prof_path_mu);
    if (profile_path != nullptr && profile_path[0] != '\0') {
        ::snprintf(g_prof_path_override, sizeof(g_prof_path_override), "%s", profile_path);
    } else {
        g_prof_path_override[0] = '\0';
    }
    if (backlight_path != nullptr && backlight_path[0] != '\0') {
        ::snprintf(g_bri_path_override, sizeof(g_bri_path_override), "%s", backlight_path);
    } else {
        g_bri_path_override[0] = '\0';
    }
    g_prof_stat_interval_override_ns = stat_interval_ns;
    ::pthread_mutex_unlock(&g_prof_path_mu);
}

void Cs40l26EvdevEngine::SetControlOverlayPathForTest(const char *overlay_path) noexcept
{
    ::pthread_mutex_lock(&g_prof_path_mu);
    if (overlay_path != nullptr && overlay_path[0] != '\0') {
        ::snprintf(g_overlay_path_override, sizeof(g_overlay_path_override), "%s", overlay_path);
    } else {
        g_overlay_path_override[0] = '\0';
    }
    ::pthread_mutex_unlock(&g_prof_path_mu);
}
#endif

#ifdef DIJUN_HOST_TEST
static char g_rtp_dir_override[256] = {0};

void Cs40l26EvdevEngine::SetRtpDirPathForTest(const char *rtp_dir) noexcept
{
    ::pthread_mutex_lock(&g_prof_path_mu);
    if (rtp_dir != nullptr && rtp_dir[0] != '\0') {
        ::snprintf(g_rtp_dir_override, sizeof(g_rtp_dir_override), "%s", rtp_dir);
    } else {
        g_rtp_dir_override[0] = '\0';
    }
    ::pthread_mutex_unlock(&g_prof_path_mu);
}
#endif

void Cs40l26EvdevEngine::EnsureRtpLibraryLoaded() const noexcept
{
    ::pthread_mutex_lock(&rtp_mu_);
    char custom_dir[256] = {0};
#ifdef DIJUN_HOST_TEST
    ::pthread_mutex_lock(&g_prof_path_mu);
    if (g_rtp_dir_override[0] != '\0') {
        ::snprintf(custom_dir, sizeof(custom_dir), "%s", g_rtp_dir_override);
    }
    ::pthread_mutex_unlock(&g_prof_path_mu);
#endif
    if (custom_dir[0] != '\0') {
        if (!rtp_loaded_ || ::strcmp(rtp_lib_.LoadedDir(), custom_dir) != 0) {
            (void)rtp_lib_.LoadFromDirectory(custom_dir);
            rtp_loaded_ = (rtp_lib_.NonEmptyCount() > 0U);
        }
        ::pthread_mutex_unlock(&rtp_mu_);
        return;
    }

    if (!rtp_loaded_) {
        static constexpr uint64_t kRtpRetryBackoffNs = 2000000000ULL;
        uint64_t now_ns = NowMonotonicNs();
        if (rtp_last_try_ns_ != 0ULL && now_ns >= rtp_last_try_ns_ &&
            (now_ns - rtp_last_try_ns_) < kRtpRetryBackoffNs) {
            ::pthread_mutex_unlock(&rtp_mu_);
            return;
        }
        rtp_last_try_ns_ = now_ns;
        static const char *kDefaultRtpDirs[] = {
            "/vendor/firmware/haptics_rtp",
            "/odm/firmware",
            "/vendor/firmware",
            "/vendor/etc/haptics/rtp",
        };
        for (const char *dir : kDefaultRtpDirs) {
            if (rtp_lib_.LoadFromDirectory(dir) > 0U && rtp_lib_.NonEmptyCount() > 0U) {
                rtp_loaded_ = true;
                break;
            }
        }
    }
    ::pthread_mutex_unlock(&rtp_mu_);
}

size_t Cs40l26EvdevEngine::GetLoadedRtpCount() const noexcept
{
    EnsureRtpLibraryLoaded();
    ::pthread_mutex_lock(&rtp_mu_);
    size_t n = rtp_lib_.NonEmptyCount();
    ::pthread_mutex_unlock(&rtp_mu_);
    return n;
}

int32_t Cs40l26EvdevEngine::PlayRtpEffectByIdLocked(int32_t rtp_id, uint8_t eff_gain_pct,
                                                    HdfVibratorModeVdi mode) noexcept
{
    EnsureRtpLibraryLoaded();
    auto *pcm_buf = static_cast<int8_t *>(::malloc(RtpLibrary::kMaxPcmReadBytes));
    if (pcm_buf == nullptr) {
        return HDF_FAILURE;
    }
    size_t pcm_len = 0U;
    uint32_t sr_hz = RtpLibrary::kDefaultSampleRateHz;
    bool read_ok = false;

    ::pthread_mutex_lock(&rtp_mu_);
    read_ok = rtp_lib_.ReadPcmBounded(rtp_id, pcm_buf, RtpLibrary::kMaxPcmReadBytes, pcm_len, sr_hz);
    ::pthread_mutex_unlock(&rtp_mu_);
    if (!read_ok || pcm_len == 0U) {
        ::free(pcm_buf);
        return HDF_ERR_NOT_SUPPORT;
    }

    if (!cal_synced_) {
        MaybeSyncCalibrationLocked();
    }
    uint16_t cal_f0_q = EffectiveCalibratedF0Q10_2Locked();
    uint8_t brk_qms = profile_.lab_brake_qms;
    if (brk_qms < kSafePwleMinBrakeQms) brk_qms = kSafePwleMinBrakeQms;
    if (brk_qms > kSafePwleMaxBrakeQms) brk_qms = kSafePwleMaxBrakeQms;

    int16_t s16_buf[96] = {0};
    uint32_t s16_len = 0U;
    uint32_t total_ms = 0U;
    uint8_t g = (eff_gain_pct == 0U) ? 100U : (eff_gain_pct > 100U ? 100U : eff_gain_pct);
    bool enc_ok = RtpLibrary::EncodeRtpPcmToSafePwle(pcm_buf, pcm_len, sr_hz, g, cal_f0_q,
                                                     kSafePwlePeakMaxPct, RtpLibrary::kMaxDurationMs,
                                                     brk_qms, s16_buf, 96U, s16_len, total_ms);
    ::free(pcm_buf);
    if (!enc_ok) {
        return HDF_ERR_INVALID_PARAM;
    }

    CancelSequenceLocked();
    has_active_session_ = false;
    active_session_id_ = 0U;

    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(total_ms > kMaxDurationMs ? kMaxDurationMs : total_ms);
    eff.replay.delay = 0U;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(kSafePwlePeakMaxPct));
    eff.u.periodic.custom_len = s16_len;
    eff.u.periodic.custom_data = s16_buf;

    // eff_gain_pct (g) ALREADY includes user_scale * master_gain_pct * scene_scale and was
    // applied inside EncodeRtpPcmToSafePwle(); do NOT re-multiply master_gain_pct via FF_GAIN.
    uint8_t ff_gain = (profile_.style == STYLE_PEBBLE_NIGHT) ? 75U : 100U;
    int32_t rc = UploadAndTriggerLocked(eff, ff_gain, total_ms, mode);
    if (rc != HDF_SUCCESS) {
        // Safe Bank-0 RAM fallback on OWT -ENOSPC or leds-only sysfs fallback
        int8_t fb_idx = (profile_.style == STYLE_PEBBLE_NIGHT) ? RemapRamForGentleStyle(5) : 5;
        uint8_t fb_gain = ScaleGainPct(g, ff_gain);
        int16_t fb_pkt[2] = {0, fb_idx};
        uint32_t fb_dur = kCs40l26RamWaves[static_cast<size_t>(fb_idx)].duration_ms;
        struct ff_effect fb {};
        fb.type = FF_PERIODIC;
        fb.id = -1;
        fb.direction = 0x0000U;
        fb.replay.length = static_cast<uint16_t>(fb_dur < 8U ? 8U : fb_dur);
        fb.replay.delay = 0U;
        fb.u.periodic.waveform = FF_CUSTOM;
        fb.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(ComputeEffectiveVmaxPct(0, fb_idx, fb_gain)));
        fb.u.periodic.custom_len = 2U;
        fb.u.periodic.custom_data = fb_pkt;
        rc = UploadAndTriggerLocked(fb, fb_gain, fb_dur, mode);
    }
    return rc;
}

bool Cs40l26EvdevEngine::ReadBacklightZero() noexcept
{
    char bri_path[256] = {0};
    uint64_t unused_iv = 0ULL;
    GetActiveProfilePaths(nullptr, 0U, nullptr, 0U, bri_path, sizeof(bri_path), unused_iv);
    int fd = IsSysfsPath(bri_path) ? OpenRegLeafNoFollow(bri_path, O_RDONLY)
                                   : OpenRegStrictNoFollow(bri_path, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buf[32] = {0};
    ssize_t nr = ReadSmallFd(fd, buf, sizeof(buf) - 1U);
    ::close(fd);
    if (nr <= 0) {
        return false;
    }
    buf[nr] = '\0';
    const char *s = buf;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
        ++s;
    }
    if (*s == '\0') {
        return false;
    }
    char *endp = nullptr;
    errno = 0;
    long v = ::strtol(s, &endp, 10);
    if (errno != 0 || endp == s) {
        return false;
    }
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') {
        ++endp;
    }
    if (*endp != '\0') {
        return false;
    }
    return v == 0L;
}

void Cs40l26EvdevEngine::ReloadProfileIfChangedLocked(bool force) const noexcept
{
    char prof_path[256] = {0};
    char overlay_path[256] = {0};
    uint64_t stat_interval_ns = kProfileStatIntervalNsDefault;
    GetActiveProfilePaths(prof_path, sizeof(prof_path), overlay_path, sizeof(overlay_path),
                          nullptr, 0U, stat_interval_ns);

    uint64_t now_ns = NowMonotonicNs();
    if (!force && last_profile_stat_ns_ != 0ULL && now_ns >= last_profile_stat_ns_ &&
        (now_ns - last_profile_stat_ns_) < stat_interval_ns) {
        return;
    }
    last_profile_stat_ns_ = now_ns;

    struct stat st_p {};
    struct stat st_o {};
    bool p_ok = StatRegStrictNoFollow(prof_path, &st_p);
    bool o_ok = StatRegStrictNoFollow(overlay_path, &st_o);

    if (!p_ok && !o_ok) {
        if (profile_file_present_ || overlay_file_present_) {
            profile_ = DefaultHapticsProfile();
            profile_file_present_ = false;
            profile_mtime_sec_ = 0;
            profile_mtime_nsec_ = 0;
            overlay_file_present_ = false;
            overlay_mtime_sec_ = 0;
            overlay_mtime_nsec_ = 0;
        }
        return;
    }

    int64_t p_sec = p_ok ? static_cast<int64_t>(st_p.st_mtim.tv_sec) : 0;
    int64_t p_nsec = p_ok ? static_cast<int64_t>(st_p.st_mtim.tv_nsec) : 0;
    int64_t o_sec = o_ok ? static_cast<int64_t>(st_o.st_mtim.tv_sec) : 0;
    int64_t o_nsec = o_ok ? static_cast<int64_t>(st_o.st_mtim.tv_nsec) : 0;

    if (!force && p_ok == profile_file_present_ && o_ok == overlay_file_present_ &&
        p_sec == profile_mtime_sec_ && p_nsec == profile_mtime_nsec_ &&
        o_sec == overlay_mtime_sec_ && o_nsec == overlay_mtime_nsec_) {
        return;
    }

    auto load_merge = [](const char *path, HapticsRuntimeProfile &dst) -> bool {
        int fd = OpenRegStrictNoFollow(path, O_RDONLY);
        if (fd < 0) return false;
        char buf[2048] = {0};
        ssize_t nr = ReadSmallFd(fd, buf, sizeof(buf) - 1U);
        ::close(fd);
        if (nr <= 0) return false;
        buf[nr] = '\0';
        return MergeHapticsProfileText(buf, static_cast<size_t>(nr), dst);
    };

    HapticsRuntimeProfile next = DefaultHapticsProfile();
    bool loaded_any = false;
    if (p_ok && o_ok) {
        // Apply older file first, then newer file on top so whichever UI/CLI wrote last wins cleanly
        if (MtimeNewer(o_sec, o_nsec, p_sec, p_nsec)) {
            if (load_merge(prof_path, next)) loaded_any = true;
            if (load_merge(overlay_path, next)) loaded_any = true;
        } else {
            if (load_merge(overlay_path, next)) loaded_any = true;
            if (load_merge(prof_path, next)) loaded_any = true;
        }
    } else if (p_ok) {
        loaded_any = load_merge(prof_path, next);
    } else if (o_ok) {
        loaded_any = load_merge(overlay_path, next);
    }

    if (loaded_any) {
        profile_ = next;
        profile_file_present_ = p_ok;
        profile_mtime_sec_ = p_sec;
        profile_mtime_nsec_ = p_nsec;
        overlay_file_present_ = o_ok;
        overlay_mtime_sec_ = o_sec;
        overlay_mtime_nsec_ = o_nsec;
        VibLog(VibLogLevel::INFO,
               "haptics_profile reload style=%u(%s) gain=%u force=%u crisp=%uHz drv=%uqms clab=%uqms f0trim=%d pwle=%d",
               static_cast<unsigned>(profile_.style), StyleName(profile_.style),
               static_cast<unsigned>(profile_.master_gain_pct),
               static_cast<unsigned>(profile_.lab_force_pct),
               static_cast<unsigned>(profile_.lab_crisp_hz),
               static_cast<unsigned>(profile_.lab_fullness_qms),
               static_cast<unsigned>(profile_.lab_brake_qms),
               static_cast<int>(profile_.f0_trim_hz),
               profile_.pwle_enable ? 1 : 0);
    }
}

bool Cs40l26EvdevEngine::IsSuppressedByProfileLocked() const noexcept
{
    if (profile_.style == STYLE_OFF || profile_.master_gain_pct == 0U) {
        return true;
    }
    if (profile_.silent_when_bri0 && ReadBacklightZero()) {
        return true;
    }
    return false;
}

HapticsSceneKind Cs40l26EvdevEngine::ClassifyEffectScene(const std::string &effect_type) noexcept
{
    if (effect_type.find("keyboard") != std::string::npos ||
        effect_type.find("keypress") != std::string::npos ||
        effect_type.find("grade.") != std::string::npos ||
        effect_type.find(".ime.") != std::string::npos ||
        effect_type.find(".input.") != std::string::npos) {
        return SCENE_KBD;
    }
    if (effect_type.find("shutter") != std::string::npos ||
        effect_type == "haptic.camera.click" ||
        effect_type == "haptic.camera.click_up" ||
        effect_type == "haptic.camera.finish_capture") {
        return SCENE_SHUTTER;
    }
    if (effect_type.find("gear_slip") != std::string::npos ||
        effect_type.find("_scroll") != std::string::npos ||
        effect_type.find("slide") != std::string::npos ||
        effect_type.find("clock.") != std::string::npos ||
        effect_type.find("ratchet") != std::string::npos) {
        return SCENE_DIAL;
    }
    if (effect_type.find("ringtone.") != std::string::npos ||
        effect_type.find("alarm.") != std::string::npos ||
        effect_type.find("notice") != std::string::npos) {
        return SCENE_RING;
    }
    return SCENE_TAP;
}

uint8_t Cs40l26EvdevEngine::ComputeSceneScalePct(const HapticsRuntimeProfile &prof,
                                                 HapticsSceneKind scene) noexcept
{
    if (!prof.has_scene_knobs) {
        return 100U;
    }
    uint8_t pct = prof.scene_tap_pct;
    switch (scene) {
        case SCENE_KBD:     pct = prof.scene_kbd_pct; break;
        case SCENE_RING:    pct = prof.scene_ring_pct; break;
        case SCENE_DIAL:    pct = prof.scene_dial_pct; break;
        case SCENE_SHUTTER: pct = prof.scene_tap_pct; break;
        case SCENE_TAP:
        default:            pct = prof.scene_tap_pct; break;
    }
    if (pct == 0U) {
        return 0U;
    }
    // Map [1..64]% VBST knob linearly into [1..100]% relative scale against 64% ceiling
    uint32_t s = (static_cast<uint32_t>(pct) * 100U + 32U) / kSafePwlePeakMaxPct;
    if (s < 1U) s = 1U;
    if (s > 100U) s = 100U;
    return static_cast<uint8_t>(s);
}

HapticsRuntimeProfile Cs40l26EvdevEngine::GetActiveProfile() noexcept
{
    ::pthread_mutex_lock(&mu_);
    ReloadProfileIfChangedLocked(false);
    HapticsRuntimeProfile out = profile_;
    ::pthread_mutex_unlock(&mu_);
    return out;
}

int32_t Cs40l26EvdevEngine::GetHapticStartUpTimeMs() noexcept
{
    HapticsRuntimeProfile prof = GetActiveProfile();
    switch (prof.style) {
        case STYLE_BLUE_SWITCH:   return 2;
        case STYLE_PEBBLE_NIGHT:  return 3;
        case STYLE_TAPTIC_HEAVY:
        case STYLE_HALD8_COLOR_SHUTTER:
        case STYLE_HEAVY_CANNON:
        case STYLE_STOCK_XIAOMI_RAM:
        case STYLE_CUSTOM_LAB:
        default:                  return 3;
    }
}

uint8_t Cs40l26EvdevEngine::ComputeEffectiveVmaxPct(int8_t bank, int8_t index, uint8_t gain_pct,
                                                    uint16_t dynamic_vmax_pct) noexcept
{
    if (gain_pct == 0U) {
        return 0U;
    }
    uint32_t g = gain_pct > 100U ? 100U : gain_pct;
    if (bank == 2) {
        uint32_t peak_pct = 58U;
        if (index >= 0 && index < PWLE_PROFILE_COUNT) {
            peak_pct = kPwlePreset0TapticHeavy[static_cast<size_t>(index)].peak_pct;
        } else if (dynamic_vmax_pct > 0U) {
            peak_pct = dynamic_vmax_pct > kSafePwlePeakMaxPct ? kSafePwlePeakMaxPct : dynamic_vmax_pct;
        }
        uint32_t eff = (peak_pct * g + 50U) / 100U;
        return static_cast<uint8_t>(eff > kSafePwlePeakMaxPct ? kSafePwlePeakMaxPct : eff);
    }
    if (index < 0) {
        return static_cast<uint8_t>(g > kSafeModulationMaxGainPct ? kSafeModulationMaxGainPct : g);
    }
    uint32_t native_pct = 28U;
    if (bank == 0 && index >= 0 && index < 43) {
        native_pct = kCs40l26RamNativePeakPct[static_cast<size_t>(index)];
    }
    uint32_t eff = (native_pct * g + 50U) / 100U;
    return static_cast<uint8_t>(eff > kSafePwlePeakMaxPct ? kSafePwlePeakMaxPct : eff);
}

bool Cs40l26EvdevEngine::EncodeOverdriveBrakePwle(uint8_t atk_qms, uint8_t taper_qms, uint8_t brake_qms,
                                                  uint8_t peak_pct, uint8_t taper_pct,
                                                  int32_t atk_freq_hz, int32_t settle_freq_hz,
                                                  int16_t *out_s16, size_t max_s16,
                                                  uint32_t &out_s16_len) noexcept
{
    constexpr uint32_t kSegCount = 5U;
    constexpr uint32_t kPayloadWords = 2U + kSegCount * 2U + 1U; // 13 words
    constexpr size_t kTotalBytes = 12U + kPayloadWords * 4U;     // 64 bytes
    constexpr uint32_t kNeedS16 = static_cast<uint32_t>(kTotalBytes / 2U); // 32 int16_t
    if (out_s16 == nullptr || max_s16 < kNeedS16) {
        return false;
    }

    // Layer 1 Permanent Hardware-Excursion & Braking Clamps:
    //   - Header word 0 = 0x02000C (DVL active)
    //   - peak_pct <= 64% VBST (lvl12 <= 0x051E)
    //   - atk_qms + taper_qms <= 14 qms (<= 3.50 ms)
    //   - 2-point 30 Hz CLAB brake_qms >= 18 qms (>= 4.50 ms)
    uint32_t aq = atk_qms < 3U ? 3U : (atk_qms > kSafePwleMaxAtkQms ? kSafePwleMaxAtkQms : atk_qms);
    uint32_t tq = taper_qms < 2U ? 2U : (taper_qms > kSafePwleMaxTaperQms ? kSafePwleMaxTaperQms : taper_qms);
    while (aq + tq > kSafePwleMaxDriveQms && tq > 2U) {
        --tq;
    }
    while (aq + tq > kSafePwleMaxDriveQms && aq > 3U) {
        --aq;
    }
    uint32_t bq = brake_qms < kSafePwleMinBrakeQms ? kSafePwleMinBrakeQms
                                                   : (brake_qms > kSafePwleMaxBrakeQms ? kSafePwleMaxBrakeQms : brake_qms);

    uint32_t pk = peak_pct < 10U ? 10U : (peak_pct > kSafePwlePeakMaxPct ? kSafePwlePeakMaxPct : peak_pct);
    uint32_t max_taper = (pk * 50U) / 100U;
    if (max_taper < 4U) max_taper = 4U;
    uint32_t tp = taper_pct < 4U ? 4U : (taper_pct > max_taper ? max_taper : taper_pct);

    uint32_t pk_lvl12 = (pk * 0x07FFU + 50U) / 100U;
    if (pk_lvl12 > kSafePwleLvl12Max) pk_lvl12 = kSafePwleLvl12Max;
    uint32_t tp_lvl12 = (tp * 0x07FFU + 50U) / 100U;
    if (tp_lvl12 > kSafePwleLvl12Max) tp_lvl12 = kSafePwleLvl12Max;

    int32_t clamped_atk_hz = atk_freq_hz > 0 ? atk_freq_hz : 185;
    if (clamped_atk_hz < static_cast<int32_t>(kLabMinCrispHz)) clamped_atk_hz = static_cast<int32_t>(kLabMinCrispHz);
    if (clamped_atk_hz > static_cast<int32_t>(kLabMaxCrispHz)) clamped_atk_hz = static_cast<int32_t>(kLabMaxCrispHz);

    int32_t clamped_set_hz = settle_freq_hz > 0 ? settle_freq_hz : kDijunLraF0Hz;
    if (clamped_set_hz < 120) clamped_set_hz = 120;
    if (clamped_set_hz > 155) clamped_set_hz = 155;

    uint16_t atk_fq = FrequencyToPwleQ10_2(clamped_atk_hz);
    uint16_t set_fq = FrequencyToPwleQ10_2(clamped_set_hz);

    uint8_t raw[kTotalBytes] = {0};
    auto put_seg = [&](size_t idx, uint32_t hdr4, uint32_t qms, uint32_t lv, uint16_t fq, uint32_t flags4) {
        if (qms > 0xFFFFU) qms = 0xFFFFU;
        uint32_t seg_hi = ((hdr4 & 0x0FU) << 20) | ((qms & 0xFFFFU) << 4) | ((lv >> 8) & 0x0FU);
        uint32_t seg_lo = ((lv & 0xFFU) << 16) | ((static_cast<uint32_t>(fq) & 0x0FFFU) << 4) | (flags4 & 0x0FU);
        size_t off = 12U + (2U + idx * 2U) * 4U;
        WriteUnpacked24Word(&raw[off], seg_hi);
        WriteUnpacked24Word(&raw[off + 4U], seg_lo);
    };

    uint32_t seg1_flags = (atk_fq != set_fq) ? kCs40l26PwleFlagChirp : kCs40l26PwleFlagValid;
    put_seg(0U, kSegCount, 0U, pk_lvl12, atk_fq, kCs40l26PwleFlagValid);
    put_seg(1U, 0U, aq, pk_lvl12, set_fq, seg1_flags);
    put_seg(2U, 0U, tq, tp_lvl12, set_fq, kCs40l26PwleFlagValid);
    put_seg(3U, 0U, 0U, 0x000U, kCs40l26ClabBrakeFreqQ10_2, kCs40l26PwleFlagBrake);
    put_seg(4U, 0U, bq, 0x000U, kCs40l26ClabBrakeFreqQ10_2, kCs40l26PwleFlagBrake);

    uint32_t total_qms = aq + tq + bq;
    uint32_t wlen_samples = (total_qms * 2U) & 0x3FFFFFU;
    WriteUnpacked24Word(&raw[0], kCs40l26PwleHeaderDvlWord);
    WriteUnpacked24Word(&raw[4], 0x000003U);
    WriteUnpacked24Word(&raw[8], kPayloadWords);
    WriteUnpacked24Word(&raw[12], 0x800000U | wlen_samples);
    WriteUnpacked24Word(&raw[16], 0x000000U);
    WriteUnpacked24Word(&raw[12U + (2U + kSegCount * 2U) * 4U], 0x000000U);

    ::memcpy(out_s16, raw, kTotalBytes);
    out_s16_len = kNeedS16;
    return true;
}

bool Cs40l26EvdevEngine::EncodeCrispResonantPwle(uint8_t pulse_ms, uint8_t brake_ms, int32_t freq_hz,
                                                 uint8_t lvl_pct, int16_t *out_s16, size_t max_s16,
                                                 uint32_t &out_s16_len) noexcept
{
    uint32_t p_qms = static_cast<uint32_t>(pulse_ms) * 4U;
    uint8_t atk_qms = 6U;
    uint8_t taper_qms = 4U;
    SplitDriveQms(static_cast<uint8_t>(p_qms > kSafePwleMaxDriveQms ? kSafePwleMaxDriveQms : p_qms), atk_qms, taper_qms);
    uint8_t brk_qms = static_cast<uint8_t>(brake_ms < 5U ? 22U : (brake_ms > 7U ? 28U : brake_ms * 4U));
    uint8_t pk = lvl_pct > kSafePwlePeakMaxPct ? kSafePwlePeakMaxPct : lvl_pct;
    uint8_t tp = static_cast<uint8_t>((static_cast<uint32_t>(pk) * 40U + 50U) / 100U);
    int32_t settle_hz = freq_hz > 0 ? freq_hz : kDijunLraF0Hz;
    if (settle_hz < 120) settle_hz = 120;
    if (settle_hz > 240) settle_hz = 240;
    int32_t atk_hz = settle_hz + 55;
    if (atk_hz > static_cast<int32_t>(kLabMaxCrispHz)) atk_hz = static_cast<int32_t>(kLabMaxCrispHz);
    return EncodeOverdriveBrakePwle(atk_qms, taper_qms, brk_qms, pk, tp, atk_hz, settle_hz,
                                    out_s16, max_s16, out_s16_len);
}

bool Cs40l26EvdevEngine::DiscoverCalibrationDir(const char *sys_input_root, const char *sys_i2c_root,
                                                char *out_dir, size_t out_len) noexcept
{
    if (out_dir == nullptr || out_len < 16U) return false;
    out_dir[0] = '\0';

    if (sys_input_root != nullptr && sys_input_root[0] != '\0') {
        DIR *d = ::opendir(sys_input_root);
        if (d != nullptr) {
            struct dirent *ent = nullptr;
            while ((ent = ::readdir(d)) != nullptr) {
                if (::strncmp(ent->d_name, "input", 5U) != 0) continue;
                char name_path[256];
                int nn = ::snprintf(name_path, sizeof(name_path), "%s/%s/name", sys_input_root, ent->d_name);
                if (nn <= 0 || static_cast<size_t>(nn) >= sizeof(name_path)) continue;
                char name_val[64] = {0};
                if (!ReadSmallTextLine(name_path, name_val, sizeof(name_val))) continue;
                if (::strcmp(name_val, kCs40l26InputName) != 0) continue;

                char cand[256];
                int cn = ::snprintf(cand, sizeof(cand), "%s/%s/calibration", sys_input_root, ent->d_name);
                if (cn > 0 && static_cast<size_t>(cn) < sizeof(cand) && HasCalibrationMarker(cand)) {
                    ::snprintf(out_dir, out_len, "%s", cand);
                    ::closedir(d);
                    return true;
                }
                cn = ::snprintf(cand, sizeof(cand), "%s/%s/device/calibration", sys_input_root, ent->d_name);
                if (cn > 0 && static_cast<size_t>(cn) < sizeof(cand) && HasCalibrationMarker(cand)) {
                    ::snprintf(out_dir, out_len, "%s", cand);
                    ::closedir(d);
                    return true;
                }
            }
            ::closedir(d);
        }
    }

    if (sys_i2c_root != nullptr && sys_i2c_root[0] != '\0') {
        DIR *d = ::opendir(sys_i2c_root);
        if (d != nullptr) {
            struct dirent *ent = nullptr;
            while ((ent = ::readdir(d)) != nullptr) {
                if (!EndsWith(ent->d_name, "-0043")) continue;
                char cand[256];
                int cn = ::snprintf(cand, sizeof(cand), "%s/%s/calibration", sys_i2c_root, ent->d_name);
                if (cn > 0 && static_cast<size_t>(cn) < sizeof(cand) && HasCalibrationMarker(cand)) {
                    ::snprintf(out_dir, out_len, "%s", cand);
                    ::closedir(d);
                    return true;
                }
                char idir_path[256];
                int in = ::snprintf(idir_path, sizeof(idir_path), "%s/%s/input", sys_i2c_root, ent->d_name);
                if (in <= 0 || static_cast<size_t>(in) >= sizeof(idir_path)) continue;
                DIR *id = ::opendir(idir_path);
                if (id != nullptr) {
                    struct dirent *ient = nullptr;
                    while ((ient = ::readdir(id)) != nullptr) {
                        if (::strncmp(ient->d_name, "input", 5U) != 0) continue;
                        cn = ::snprintf(cand, sizeof(cand), "%s/%s/calibration", idir_path, ient->d_name);
                        if (cn > 0 && static_cast<size_t>(cn) < sizeof(cand) && HasCalibrationMarker(cand)) {
                            ::snprintf(out_dir, out_len, "%s", cand);
                            ::closedir(id);
                            ::closedir(d);
                            return true;
                        }
                    }
                    ::closedir(id);
                }
            }
            ::closedir(d);
        }
    }
    return false;
}

int32_t Cs40l26EvdevEngine::Init() noexcept
{
    ::pthread_mutex_lock(&mu_);
    shutting_down_ = false;
    ReloadProfileIfChangedLocked(true);
    int32_t rc = EnsureDeviceOpenLocked();
    ::pthread_mutex_unlock(&mu_);
    if (rc != HDF_SUCCESS) {
        VibLog(VibLogLevel::WARN, "Init: cs40l26_input not ready yet (rc=%d), armed lazy discovery", rc);
        return HDF_SUCCESS;
    }
    return HDF_SUCCESS;
}

void Cs40l26EvdevEngine::Shutdown() noexcept
{
    bool need_join = false;
    pthread_t tid{};

    ::pthread_mutex_lock(&mu_);
    shutting_down_ = true;
    ++seq_gen_;
    pending_count_ = 0U;
    pending_index_ = 0U;
    ::pthread_cond_broadcast(&cv_);
    if (worker_started_) {
        need_join = true;
        tid = worker_tid_;
        worker_started_ = false;
    }
    StopAndUnloadLocked(true);
    CloseDeviceLocked();
    ::pthread_mutex_unlock(&mu_);

    if (need_join) {
        ::pthread_join(tid, nullptr);
    }
}

int32_t Cs40l26EvdevEngine::SyncCalibrationFromPersist(const char *persist_dir,
                                                       const char *cal_dir) noexcept
{
    return SyncCalibrationFromPersistEx(persist_dir, cal_dir, nullptr);
}

int32_t Cs40l26EvdevEngine::SyncCalibrationFromPersistEx(const char *persist_dir,
                                                         const char *cal_dir,
                                                         uint16_t *out_f0_q10_2) noexcept
{
    if (persist_dir == nullptr || cal_dir == nullptr ||
        persist_dir[0] == '\0' || cal_dir[0] == '\0') {
        return HDF_ERR_INVALID_PARAM;
    }

    uint32_t redc = 0U, f0 = 0U, q = 0U;
    int applied = 0;
    char hex_buf[24];

    if (ReadPersistHexWord(persist_dir, "vib_cal_z", 0x010000U, 0x0F0000U, redc)) {
        ::snprintf(hex_buf, sizeof(hex_buf), "%X\n", redc);
        if (WriteSysfsSmall(cal_dir, "redc_stored", hex_buf)) {
            ++applied;
        }
    }
    if (ReadPersistHexWord(persist_dir, "vib_cal_f0", 0x140000U, 0x370000U, f0)) {
        // Convert Q10.14 (16384 LSB/Hz) to Q10.2 (4 LSB/Hz) with nearest rounding:
        // e.g. 0x207670 (129.85 Hz) -> (0x207670 + 0x800) >> 12 == 519 (129.75 Hz).
        uint32_t fq = (f0 + 2048U) >> 12U;
        if (fq < 460U) fq = 460U;
        if (fq > 580U) fq = 580U;
        if (out_f0_q10_2 != nullptr) {
            *out_f0_q10_2 = static_cast<uint16_t>(fq);
        }
        ::snprintf(hex_buf, sizeof(hex_buf), "%X\n", f0);
        if (WriteSysfsSmall(cal_dir, "f0_stored", hex_buf)) {
            ++applied;
        }
    }
    if (ReadPersistHexWord(persist_dir, "vib_cal_q", 0x000400U, 0x7FFFFFU, q)) {
        ::snprintf(hex_buf, sizeof(hex_buf), "%X\n", q);
        if (WriteSysfsSmall(cal_dir, "q_stored", hex_buf)) {
            ++applied;
        }
    }

    if (applied > 0) {
        const char *slash = ::strrchr(cal_dir, '/');
        if (slash != nullptr && slash > cal_dir) {
            size_t parent_len = static_cast<size_t>(slash - cal_dir);
            if (parent_len < 220U) {
                char def_dir[256];
                ::memcpy(def_dir, cal_dir, parent_len);
                def_dir[parent_len] = '\0';
                ::snprintf(def_dir + parent_len, sizeof(def_dir) - parent_len, "/default");
                if (::access(def_dir, X_OK) == 0) {
                    (void)WriteSysfsSmall(def_dir, "f0_comp_enable", "1\n");
                    (void)WriteSysfsSmall(def_dir, "redc_comp_enable", "1\n");
                }
            }
        }
        VibLog(VibLogLevel::INFO,
               "synced cs40l26 factory calibration applied=%d/3 redc=0x%X f0=0x%X q=0x%X from=%s to=%s",
               applied, redc, f0, q, persist_dir, cal_dir);
    }
    // VIB-BUG-04: Only mark calibration fully synced when ALL 3 registers (redc/f0/q) succeeded,
    // so early boot before persist mount or sysfs chown retries cleanly on subsequent playbacks.
    return (applied == 3) ? HDF_SUCCESS : HDF_FAILURE;
}

uint16_t Cs40l26EvdevEngine::MapOhosNormFreqToQ10_2(int32_t norm_freq,
                                                    uint16_t cal_f0_q10_2) noexcept
{
    uint32_t f0_q = (cal_f0_q10_2 >= 460U && cal_f0_q10_2 <= 580U)
                        ? static_cast<uint32_t>(cal_f0_q10_2)
                        : static_cast<uint32_t>(kDefaultCalibratedF0Q10_2);
    if (norm_freq == 0 || norm_freq == 50) {
        return static_cast<uint16_t>(f0_q);
    }
    if (norm_freq >= 1 && norm_freq <= 49) {
        // Map OHOS normalized [1..49] linearly to [f0 - 25 Hz .. f0] (~104.75..129.75 Hz)
        uint32_t low_q = (f0_q > 100U) ? (f0_q - 100U) : 420U;
        uint32_t q = low_q + ((f0_q - low_q) * static_cast<uint32_t>(norm_freq) + 25U) / 50U;
        return static_cast<uint16_t>(q);
    }
    if (norm_freq >= 51 && norm_freq <= 100) {
        // Map OHOS normalized [51..100] linearly to [f0 .. 210.0 Hz] (840 Q10.2)
        constexpr uint32_t kHighCrispQ10_2 = 840U;
        uint32_t span = (kHighCrispQ10_2 > f0_q) ? (kHighCrispQ10_2 - f0_q) : 0U;
        uint32_t q = f0_q + (span * static_cast<uint32_t>(norm_freq - 50) + 25U) / 50U;
        return static_cast<uint16_t>(q > 0x0FFFU ? 0x0FFFU : q);
    }
    if (norm_freq > 100) {
        // Explicit physical Hz input (e.g. 120..300 Hz)
        uint32_t hz = static_cast<uint32_t>(norm_freq > 300 ? 300 : norm_freq);
        uint32_t q = hz * 4U;
        return static_cast<uint16_t>(q > 0x0FFFU ? 0x0FFFU : q);
    }
    // Negative relative offset [-100..-1] around calibrated f0 (0.5 Hz per unit)
    int32_t delta_q = (norm_freq < -100 ? -100 : norm_freq) * 2;
    int32_t res_q = static_cast<int32_t>(f0_q) + delta_q;
    if (res_q < 420) res_q = 420;
    if (res_q > 960) res_q = 960;
    return static_cast<uint16_t>(res_q);
}

void Cs40l26EvdevEngine::MaybeSyncCalibrationLocked() noexcept
{
    if (cal_synced_) {
        return;
    }
    uint64_t now_ns = NowMonotonicNs();
    if (last_cal_sync_try_ns_ != 0ULL && now_ns >= last_cal_sync_try_ns_ &&
        (now_ns - last_cal_sync_try_ns_) < kCalSyncRetryIntervalNs) {
        return;
    }
    last_cal_sync_try_ns_ = now_ns;

    uint16_t parsed_f0_q = 0U;
    const char *env_p = ::getenv("DIJUN_VIB_PERSIST_DIR");
    const char *env_c = ::getenv("DIJUN_VIB_CAL_DIR");
    if (env_p != nullptr && env_p[0] != '\0' && env_c != nullptr && env_c[0] != '\0') {
        int32_t sync_rc = SyncCalibrationFromPersistEx(env_p, env_c, &parsed_f0_q);
        if (parsed_f0_q >= 460U && parsed_f0_q <= 580U) {
            calibrated_f0_q10_2_ = parsed_f0_q;
        }
        if (sync_rc == HDF_SUCCESS) {
            cal_synced_ = true;
        }
        return;
    }
#ifndef DIJUN_HOST_TEST
    static constexpr const char *kPersistDirs[] = {
        "/mnt/modem/mnt/vendor/persist/haptics",
        "/mnt/vendor/persist/haptics",
    };
    char cal_dir[256] = {0};
    if (DiscoverCalibrationDir("/sys/class/input", "/sys/bus/i2c/devices",
                               cal_dir, sizeof(cal_dir))) {
        for (const char *pd : kPersistDirs) {
            if (::access(pd, X_OK) == 0) {
                int32_t sync_rc = SyncCalibrationFromPersistEx(pd, cal_dir, &parsed_f0_q);
                if (parsed_f0_q >= 460U && parsed_f0_q <= 580U) {
                    calibrated_f0_q10_2_ = parsed_f0_q;
                }
                if (sync_rc == HDF_SUCCESS) {
                    cal_synced_ = true;
                    break;
                }
            }
        }
    }
#endif
}

uint16_t Cs40l26EvdevEngine::EffectiveCalibratedF0Q10_2Locked() const noexcept
{
    int32_t base_q = (calibrated_f0_q10_2_ >= 460U && calibrated_f0_q10_2_ <= 580U)
                         ? static_cast<int32_t>(calibrated_f0_q10_2_)
                         : static_cast<int32_t>(kDefaultCalibratedF0Q10_2);
    int32_t trimmed_q = base_q + static_cast<int32_t>(profile_.f0_trim_hz) * 4;
    if (trimmed_q < 460) trimmed_q = 460;
    if (trimmed_q > 592) trimmed_q = 592;
    return static_cast<uint16_t>(trimmed_q);
}

int32_t Cs40l26EvdevEngine::EnsureDeviceOpenLocked() noexcept
{
    if (shutting_down_) {
        return HDF_FAILURE;
    }
    if (dev_fd_ >= 0) {
        if (!cal_synced_) {
            MaybeSyncCalibrationLocked();
        }
        return HDF_SUCCESS;
    }
    const DijunVibSysOps &ops = GetVibSysOps();
    char candidates[kMaxInputEventNodes][kMaxInputPathLen] = {};
    size_t n = ops.list_event_nodes(candidates);

    for (size_t i = 0U; i < n; ++i) {
        if (candidates[i][0] == '\0') {
            continue;
        }
        int fd = ops.open_fn(candidates[i], O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        char name_buf[128] = {0};
        int grc = ops.ioctl_ptr_fn(fd, static_cast<unsigned long>(EVIOCGNAME(sizeof(name_buf) - 1U)), name_buf);
        name_buf[sizeof(name_buf) - 1U] = '\0';
        if (grc >= 0 && ::strcmp(name_buf, kCs40l26InputName) == 0) {
            uint8_t snd_bits[8] = {0};
            (void)ops.ioctl_ptr_fn(fd, static_cast<unsigned long>(EVIOCGSND(sizeof(snd_bits))), snd_bits);
            dev_fd_ = fd;
            use_leds_fallback_ = false;
            ::snprintf(dev_path_, sizeof(dev_path_), "%s", candidates[i]);
            MaybeSyncCalibrationLocked();
            VibLog(VibLogLevel::INFO, "matched evdev node path=%s fd=%d name=%s cal_f0_q=%u synced=%d",
                   dev_path_, dev_fd_, name_buf,
                   static_cast<unsigned>(calibrated_f0_q10_2_), cal_synced_ ? 1 : 0);
            return HDF_SUCCESS;
        }
        ops.close_fn(fd);
    }
    if (TryResolveLedsFallbackLocked()) {
        return HDF_SUCCESS;
    }
    return HDF_FAILURE;
}

bool Cs40l26EvdevEngine::TryResolveLedsFallbackLocked() noexcept
{
    const char *env_dir = ::getenv("DIJUN_VIB_LEDS_DIR");
    const char *cand = (env_dir != nullptr && env_dir[0] != '\0') ? env_dir : "/sys/class/leds/vibrator";
    char act_path[192];
    int n = ::snprintf(act_path, sizeof(act_path), "%s/activate", cand);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(act_path) || PathHasDotDot(act_path)) return false;
    int test_fd = IsSysfsPath(act_path) ? OpenRegLeafNoFollow(act_path, O_WRONLY)
                                        : OpenRegStrictNoFollow(act_path, O_WRONLY);
    if (test_fd >= 0) {
        ::close(test_fd);
        use_leds_fallback_ = true;
        ::snprintf(leds_dir_, sizeof(leds_dir_), "%s", cand);
        VibLog(VibLogLevel::INFO, "matched aw86927/leds fallback dir=%s", leds_dir_);
        return true;
    }
    use_leds_fallback_ = false;
    leds_dir_[0] = '\0';
    return false;
}

int32_t Cs40l26EvdevEngine::TriggerLedsSysfsLocked(int8_t wave_index, uint32_t duration_ms, uint8_t gain_pct,
                                                   HdfVibratorModeVdi mode) noexcept
{
    if (!use_leds_fallback_ || leds_dir_[0] == '\0') return HDF_FAILURE;
    char buf[32];
    uint8_t capped = gain_pct > kSafePwlePeakMaxPct ? kSafePwlePeakMaxPct : gain_pct;
    uint32_t aw_gain = (static_cast<uint32_t>(capped) * 128U + 50U) / 100U;
    if (aw_gain < 1U) aw_gain = 1U;
    if (aw_gain > 128U) aw_gain = 128U;
    ::snprintf(buf, sizeof(buf), "%u\n", aw_gain);
    (void)WriteSysfsSmall(leds_dir_, "gain", buf);

    if (wave_index >= 0) {
        ::snprintf(buf, sizeof(buf), "%d\n", static_cast<int>(wave_index) + 1);
        (void)WriteSysfsSmall(leds_dir_, "index", buf);
    } else {
        ::snprintf(buf, sizeof(buf), "%u\n", duration_ms);
        (void)WriteSysfsSmall(leds_dir_, "duration", buf);
    }
    if (!WriteSysfsSmall(leds_dir_, "activate", "1\n")) {
        return HDF_FAILURE;
    }
    active_effect_id_ = 1;
    active_mode_ = mode;
    uint32_t eff_ms = (duration_ms > 0U) ? duration_ms : 15U;
    active_until_ns_ = NowMonotonicNs() + static_cast<uint64_t>(eff_ms) * 1000000ULL;
    return HDF_SUCCESS;
}

void Cs40l26EvdevEngine::StopLedsSysfsLocked() noexcept
{
    if (use_leds_fallback_ && leds_dir_[0] != '\0') {
        (void)WriteSysfsSmall(leds_dir_, "activate", "0\n");
    }
}

void Cs40l26EvdevEngine::CloseDeviceLocked() noexcept
{
    if (dev_fd_ >= 0) {
        GetVibSysOps().close_fn(dev_fd_);
        dev_fd_ = -1;
        dev_path_[0] = '\0';
    }
    use_leds_fallback_ = false;
    leds_dir_[0] = '\0';
    active_effect_id_ = -1;
    active_mode_ = HDF_VIBRATOR_MODE_BUTT;
    active_until_ns_ = 0ULL;
    has_active_session_ = false;
    active_session_id_ = 0U;
}

void Cs40l26EvdevEngine::CancelSequenceLocked() noexcept
{
    ++seq_gen_;
    pending_count_ = 0U;
    pending_index_ = 0U;
    ::pthread_cond_broadcast(&cv_);
}

void Cs40l26EvdevEngine::StopAndUnloadLocked(bool force_stop) noexcept
{
    if (dev_fd_ >= 0 && active_effect_id_ >= 0) {
        const DijunVibSysOps &ops = GetVibSysOps();
        if (force_stop || NowMonotonicNs() < active_until_ns_) {
            struct input_event stop_ev {};
            stop_ev.type = EV_FF;
            stop_ev.code = static_cast<uint16_t>(active_effect_id_);
            stop_ev.value = 0;
            int sw_err = 0;
            ssize_t sw = WriteEvdevRetryEintr(ops, dev_fd_, &stop_ev, sizeof(stop_ev), sw_err);
            if (sw < 0 && (sw_err == EBADF || sw_err == ENODEV)) {
                VibLog(VibLogLevel::WARN, "EV_FF stop lost device errno=%d, closing fd=%d without EVIOCRMFF",
                       sw_err, dev_fd_);
                CloseDeviceLocked();
                return;
            }
        }

        errno = 0;
        int rm_rc = ops.ioctl_int_fn(dev_fd_, static_cast<unsigned long>(EVIOCRMFF),
                                     static_cast<int>(active_effect_id_));
        int rm_err = errno;
        if (rm_rc < 0 && (rm_err == ENODEV || rm_err == EBADF)) {
            VibLog(VibLogLevel::WARN, "EVIOCRMFF lost device errno=%d, closing fd=%d", rm_err, dev_fd_);
            CloseDeviceLocked();
            return;
        }
    } else if (use_leds_fallback_) {
        StopLedsSysfsLocked();
    }
    active_effect_id_ = -1;
    active_mode_ = HDF_VIBRATOR_MODE_BUTT;
    active_until_ns_ = 0ULL;
}

int32_t Cs40l26EvdevEngine::SetGainLocked(uint8_t gain_pct) noexcept
{
    if (dev_fd_ < 0) {
        return HDF_FAILURE;
    }
    uint8_t clamped = gain_pct > 100U ? 100U : gain_pct;
    struct input_event gain_ev {};
    gain_ev.type = EV_FF;
    gain_ev.code = FF_GAIN;
    gain_ev.value = static_cast<int32_t>(clamped);
    int wr_err = 0;
    ssize_t nw = WriteEvdevRetryEintr(GetVibSysOps(), dev_fd_, &gain_ev, sizeof(gain_ev), wr_err);
    if (nw != static_cast<ssize_t>(sizeof(gain_ev))) {
        VibLog(VibLogLevel::WARN, "FF_GAIN write failed nw=%zd errno=%d", nw, wr_err);
        if (nw < 0 && (wr_err == EBADF || wr_err == ENODEV)) {
            CloseDeviceLocked();
        }
        return HDF_FAILURE;
    }
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::UploadAndTriggerLocked(struct ff_effect &eff, uint8_t gain_pct,
                                                   uint32_t active_duration_ms,
                                                   HdfVibratorModeVdi mode) noexcept
{
    if (shutting_down_) {
        return HDF_FAILURE;
    }
    // Layer 2 Driver Dispatch Firewall: unconditional hardware safety check before EVIOCSFF
    uint8_t safe_gain = gain_pct;
    if (!ValidateDispatchSafetyGuard(eff, safe_gain)) {
        VibLog(VibLogLevel::ERROR,
               "blocked unsafe ff_effect type=0x%x waveform=0x%x dir=0x%x clen=%u",
               eff.type, eff.u.periodic.waveform, eff.direction, eff.u.periodic.custom_len);
        return HDF_ERR_INVALID_PARAM;
    }

    if (EnsureDeviceOpenLocked() != HDF_SUCCESS) {
        VibLog(VibLogLevel::ERROR, "cs40l26_input and aw86927/leds unavailable during playback");
        return HDF_FAILURE;
    }

    // Preserve pending caller session ownership across transient ENODEV/EBADF reconnects
    // inside this call; only restored if playback succeeds on the reopened device.
    const bool saved_has_session = has_active_session_;
    const uint32_t saved_session_id = active_session_id_;

    StopAndUnloadLocked(false);
    auto dispatch_leds_fallback = [&]() noexcept -> int32_t {
        int8_t widx = -1;
        if (eff.u.periodic.waveform == FF_CUSTOM && eff.u.periodic.custom_len == 2U &&
            eff.u.periodic.custom_data != nullptr) {
            widx = static_cast<int8_t>(eff.u.periodic.custom_data[1] & 0x7F);
        }
        int32_t lrc = TriggerLedsSysfsLocked(widx, active_duration_ms, safe_gain, mode);
        if (lrc == HDF_SUCCESS) {
            has_active_session_ = saved_has_session;
            active_session_id_ = saved_session_id;
        }
        return lrc;
    };
    if (use_leds_fallback_) {
        return dispatch_leds_fallback();
    }
    if (dev_fd_ < 0) {
        if (EnsureDeviceOpenLocked() != HDF_SUCCESS) {
            return HDF_FAILURE;
        }
        if (use_leds_fallback_) {
            return dispatch_leds_fallback();
        }
        if (dev_fd_ < 0) {
            return HDF_FAILURE;
        }
    }

    const DijunVibSysOps &ops = GetVibSysOps();
    eff.id = -1;
    errno = 0;
    int up_rc = ops.ioctl_ptr_fn(dev_fd_, static_cast<unsigned long>(EVIOCSFF), &eff);
    int up_err = errno;
    if (up_rc < 0 && (up_err == ENODEV || up_err == EBADF)) {
        CloseDeviceLocked();
        if (EnsureDeviceOpenLocked() == HDF_SUCCESS) {
            if (use_leds_fallback_) {
                return dispatch_leds_fallback();
            }
            if (dev_fd_ >= 0) {
                eff.id = -1;
                errno = 0;
                up_rc = ops.ioctl_ptr_fn(dev_fd_, static_cast<unsigned long>(EVIOCSFF), &eff);
                up_err = errno;
            }
        }
    }
    if (up_rc < 0 || eff.id < 0) {
        VibLog(VibLogLevel::WARN, "EVIOCSFF failed rc=%d id=%d errno=%d wf=0x%x clen=%u",
               up_rc, static_cast<int>(eff.id), up_err, eff.u.periodic.waveform, eff.u.periodic.custom_len);
        if (up_rc < 0 && (up_err == ENODEV || up_err == EBADF)) {
            CloseDeviceLocked();
        }
        return HDF_FAILURE;
    }

    (void)SetGainLocked(safe_gain);
    if (dev_fd_ < 0) {
        return HDF_FAILURE;
    }

    struct input_event play_ev {};
    play_ev.type = EV_FF;
    play_ev.code = static_cast<uint16_t>(eff.id);
    play_ev.value = 1;
    int wr_err = 0;
    ssize_t nw = WriteEvdevRetryEintr(ops, dev_fd_, &play_ev, sizeof(play_ev), wr_err);
    if (nw != static_cast<ssize_t>(sizeof(play_ev))) {
        VibLog(VibLogLevel::ERROR, "EV_FF trigger write failed nw=%zd errno=%d id=%d",
               nw, wr_err, static_cast<int>(eff.id));
        if (nw < 0 && (wr_err == EBADF || wr_err == ENODEV)) {
            CloseDeviceLocked();
        } else if (dev_fd_ >= 0 && eff.id >= 0) {
            errno = 0;
            int rm_rc = ops.ioctl_int_fn(dev_fd_, static_cast<unsigned long>(EVIOCRMFF),
                                         static_cast<int>(eff.id));
            int rm_err = errno;
            if (rm_rc < 0 && (rm_err == EBADF || rm_err == ENODEV)) {
                CloseDeviceLocked();
            }
        }
        return HDF_FAILURE;
    }

    active_effect_id_ = eff.id;
    active_mode_ = mode;
    has_active_session_ = saved_has_session;
    active_session_id_ = saved_session_id;
    uint64_t total_ms = static_cast<uint64_t>(active_duration_ms) + static_cast<uint64_t>(eff.replay.delay);
    if (total_ms > 120000ULL) {
        total_ms = 120000ULL;
    }
    active_until_ns_ = NowMonotonicNs() + total_ms * 1000000ULL;
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::StartOnce(uint32_t duration_ms) noexcept
{
    if (duration_ms >= 1U && duration_ms <= 25U) {
        ::pthread_mutex_lock(&mu_);
        ReloadProfileIfChangedLocked(false);
        if (IsSuppressedByProfileLocked()) {
            CancelSequenceLocked();
            ::pthread_mutex_unlock(&mu_);
            return HDF_SUCCESS;
        }
        uint8_t tap_scale = ComputeSceneScalePct(profile_, SCENE_TAP);
        if (tap_scale == 0U) {
            CancelSequenceLocked();
            ::pthread_mutex_unlock(&mu_);
            return HDF_SUCCESS;
        }
        CancelSequenceLocked();
        has_active_session_ = false;
        active_session_id_ = 0U;
        ScheduledStep crisp_step {};
        crisp_step.wait_before_ms = 0U;
        bool use_pwle = profile_.pwle_enable && (profile_.style != STYLE_STOCK_XIAOMI_RAM);
        if (use_pwle) {
            crisp_step.bank = 2;
            if (duration_ms <= 6U) {
                crisp_step.index = PWLE_KBD_T2_CRISP;
            } else if (duration_ms <= 12U) {
                crisp_step.index = PWLE_UI_BACK_SNAP;
            } else if (duration_ms <= 18U) {
                crisp_step.index = PWLE_KBD_T4_FIRM;
            } else {
                crisp_step.index = PWLE_KBD_T5_FLAGSHIP;
            }
            crisp_step.gain_pct = ScaleGainPct(profile_.master_gain_pct, tap_scale);
        } else {
            crisp_step.bank = 0;
            if (duration_ms <= 5U) {
                crisp_step.index = 30;
                crisp_step.gain_pct = 92U;
            } else if (duration_ms <= 10U) {
                crisp_step.index = 25;
                crisp_step.gain_pct = 96U;
            } else if (duration_ms <= 15U) {
                crisp_step.index = 5;
                crisp_step.gain_pct = 100U;
            } else if (duration_ms <= 20U) {
                crisp_step.index = 18;
                crisp_step.gain_pct = 100U;
            } else {
                crisp_step.index = 19;
                crisp_step.gain_pct = 100U;
            }
            crisp_step.gain_pct = ScaleGainPct(ScaleGainPct(crisp_step.gain_pct, profile_.master_gain_pct),
                                               tap_scale);
        }
        crisp_step.sine_ms = 0U;
        crisp_step.freq_arg = 0;
        int32_t rc = ExecuteSingleStepLocked(crisp_step, HDF_VIBRATOR_MODE_ONCE);
        int16_t eid = active_effect_id_;
        ::pthread_mutex_unlock(&mu_);
        VibLog(VibLogLevel::INFO, "StartOnce crisp dur=%u bank=%d idx=%d gain=%u id=%d rc=%d",
               duration_ms, static_cast<int>(crisp_step.bank), static_cast<int>(crisp_step.index),
               crisp_step.gain_pct, static_cast<int>(eid), rc);
        return rc;
    }
    return EnableVibratorModulation(duration_ms, 100U, 0);
}

int32_t Cs40l26EvdevEngine::UploadSustainedResonantPwleLocked(uint32_t duration_ms,
                                                              uint8_t target_vbst_pct,
                                                              uint16_t fq_q10_2,
                                                              uint8_t master_gain_pct,
                                                              HdfVibratorModeVdi mode) noexcept
{
    if (duration_ms == 0U || duration_ms > 4000U) {
        return HDF_ERR_INVALID_PARAM;
    }
    if (!cal_synced_) {
        MaybeSyncCalibrationLocked();
    }
    constexpr uint32_t kSegCount = 4U;
    constexpr uint32_t kPayloadWords = 2U + kSegCount * 2U + 1U; // 11 words
    constexpr size_t kTotalBytes = 12U + kPayloadWords * 4U;     // 56 bytes (28 int16_t)
    uint8_t raw[kTotalBytes] = {0};

    uint32_t dur_qms = duration_ms * 4U;
    if (dur_qms < 4U) dur_qms = 4U;
    if (dur_qms > 16000U) dur_qms = 16000U;

    uint32_t brk_qms = profile_.lab_brake_qms;
    if (brk_qms < kSafePwleMinBrakeQms) brk_qms = kSafePwleMinBrakeQms;
    if (brk_qms > kSafePwleMaxBrakeQms) brk_qms = kSafePwleMaxBrakeQms;

    uint32_t pk_pct = target_vbst_pct < 12U ? 12U
                      : (target_vbst_pct > kSafeSustainedPwleMaxPct ? kSafeSustainedPwleMaxPct : target_vbst_pct);
    uint32_t lvl12 = (pk_pct * 0x07FFU + 50U) / 100U;
    if (lvl12 > kSafePwleLvl12Max) lvl12 = kSafePwleLvl12Max;

    uint16_t eff_fq = (fq_q10_2 >= 400U && fq_q10_2 <= 0x0FFFU)
                          ? fq_q10_2
                          : EffectiveCalibratedF0Q10_2Locked();

    auto put_seg = [&](size_t idx, uint32_t hdr4, uint32_t qms, uint32_t lv, uint16_t fq, uint32_t flags4) {
        uint32_t seg_hi = ((hdr4 & 0x0FU) << 20) | ((qms & 0xFFFFU) << 4) | ((lv >> 8) & 0x0FU);
        uint32_t seg_lo = ((lv & 0xFFU) << 16) | ((static_cast<uint32_t>(fq) & 0x0FFFU) << 4) | (flags4 & 0x0FU);
        size_t off = 12U + (2U + idx * 2U) * 4U;
        WriteUnpacked24Word(&raw[off], seg_hi);
        WriteUnpacked24Word(&raw[off + 4U], seg_lo);
    };

    put_seg(0U, kSegCount, 0U,      lvl12, eff_fq,                    kCs40l26PwleFlagValid);
    put_seg(1U, 0U,        dur_qms, lvl12, eff_fq,                    kCs40l26PwleFlagValid);
    put_seg(2U, 0U,        0U,      0x000U, kCs40l26ClabBrakeFreqQ10_2, kCs40l26PwleFlagBrake);
    put_seg(3U, 0U,        brk_qms, 0x000U, kCs40l26ClabBrakeFreqQ10_2, kCs40l26PwleFlagBrake);

    uint32_t total_qms = dur_qms + brk_qms;
    uint32_t wlen_samples = (total_qms * 2U) & 0x3FFFFFU;
    uint32_t total_ms = (total_qms + 3U) / 4U;
    if (total_ms < 8U) total_ms = 8U;

    WriteUnpacked24Word(&raw[0], kCs40l26PwleHeaderDvlWord);
    WriteUnpacked24Word(&raw[4], 0x000003U);
    WriteUnpacked24Word(&raw[8], kPayloadWords);
    WriteUnpacked24Word(&raw[12], 0x800000U | wlen_samples);
    WriteUnpacked24Word(&raw[16], 0x000000U);
    WriteUnpacked24Word(&raw[12U + (2U + kSegCount * 2U) * 4U], 0x000000U);

    int16_t s16_buf[kTotalBytes / 2U] = {0};
    ::memcpy(s16_buf, raw, kTotalBytes);

    uint8_t g = master_gain_pct == 0U ? 100U : (master_gain_pct > 100U ? 100U : master_gain_pct);
    uint8_t eff_vmax = static_cast<uint8_t>((pk_pct * g + 50U) / 100U);

    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(total_ms > kMaxDurationMs ? kMaxDurationMs : total_ms);
    eff.replay.delay = 0U;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(eff_vmax));
    eff.u.periodic.custom_len = static_cast<uint32_t>(kTotalBytes / 2U);
    eff.u.periodic.custom_data = s16_buf;

    return UploadAndTriggerLocked(eff, g, total_ms, mode);
}

int32_t Cs40l26EvdevEngine::EnableVibratorModulation(uint32_t duration_ms, uint16_t intensity,
                                                     int16_t frequency) noexcept
{
    ::pthread_mutex_lock(&mu_);
    ReloadProfileIfChangedLocked(false);
    CancelSequenceLocked();
    has_active_session_ = false;
    active_session_id_ = 0U;

    if (duration_ms == 0U) {
        StopAndUnloadLocked(true);
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }

    if (IsSuppressedByProfileLocked()) {
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }

    uint8_t ring_scale = ComputeSceneScalePct(profile_, SCENE_RING);
    if (ring_scale == 0U) {
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }

    if (!cal_synced_) {
        MaybeSyncCalibrationLocked();
    }

    uint32_t clamped_dur = duration_ms > kMaxDurationMs ? kMaxDurationMs : duration_ms;
    uint8_t norm_i = ScaleGainPct(NormalizeIntensityPct(intensity), ring_scale);
    if (profile_.style == STYLE_PEBBLE_NIGHT) {
        norm_i = ScaleGainPct(norm_i, 75U);
    }
    uint8_t wf_pct = MapWeberFechnerGainPct(norm_i);

    // VIB-BUG-02: For sustained 1..4000ms notifications/ringtones/app vibrations, drive exact
    // calibrated LRA resonance (0.25 Hz Q10.2) + 5.5ms CLAB brake via WT_TYPE_V6_PWLE instead of
    // integer-ms FF_SINE (8ms = 125.0 Hz, -45% off-resonance Q=12.292 thrust loss).
    if (clamped_dur <= 4000U && profile_.pwle_enable && profile_.style != STYLE_STOCK_XIAOMI_RAM &&
        !use_leds_fallback_) {
        uint16_t cal_f0_q = EffectiveCalibratedF0Q10_2Locked();
        uint16_t target_fq = (frequency == 0) ? cal_f0_q
                                              : MapOhosNormFreqToQ10_2(frequency, cal_f0_q);
        uint32_t vbst_pct = (static_cast<uint32_t>(wf_pct) * kSafeSustainedPwleMaxPct + 50U) / 100U;
        if (vbst_pct < 14U) vbst_pct = 14U;
        if (vbst_pct > kSafeSustainedPwleMaxPct) vbst_pct = kSafeSustainedPwleMaxPct;
        int32_t pwle_rc = UploadSustainedResonantPwleLocked(
            clamped_dur, static_cast<uint8_t>(vbst_pct), target_fq,
            profile_.master_gain_pct, HDF_VIBRATOR_MODE_ONCE);
        if (pwle_rc == HDF_SUCCESS) {
            ::pthread_mutex_unlock(&mu_);
            return HDF_SUCCESS;
        }
    }

    uint8_t raw_pct = ScaleGainPct(norm_i, profile_.master_gain_pct);
    uint8_t gain_pct = ClampSafeModulationGainPct(MapWeberFechnerGainPct(raw_pct));
    int16_t eff_freq = (frequency == 0) ? static_cast<int16_t>(kDijunLraF0Hz + profile_.f0_trim_hz) : frequency;
    uint16_t period_ms = FrequencyToBuzzgenPeriodMs(eff_freq);
    uint32_t mag_calc = (static_cast<uint32_t>(gain_pct) * 255U + 50U) / 100U;
    int16_t mag = static_cast<int16_t>(mag_calc < 1U ? 1U : (mag_calc > 158U ? 158U : mag_calc));

    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(clamped_dur);
    eff.replay.delay = 0U;
    eff.u.periodic.waveform = FF_SINE;
    eff.u.periodic.period = period_ms;
    eff.u.periodic.magnitude = mag;
    eff.u.periodic.offset = 0;
    eff.u.periodic.phase = 0U;
    eff.u.periodic.custom_len = 0U;
    eff.u.periodic.custom_data = nullptr;

    int32_t rc = UploadAndTriggerLocked(eff, gain_pct, clamped_dur, HDF_VIBRATOR_MODE_ONCE);
    ::pthread_mutex_unlock(&mu_);
    return rc;
}

int32_t Cs40l26EvdevEngine::UploadOverdriveBrakePwleLocked(const PwleProfileSpec &spec,
                                                           uint8_t gain_pct,
                                                           HdfVibratorModeVdi mode) noexcept
{
    if (!cal_synced_) {
        MaybeSyncCalibrationLocked();
    }
    int16_t s16_buf[48] = {0};
    uint32_t s16_len = 0U;
    if (!EncodeOverdriveBrakePwle(spec.atk_qms, spec.taper_qms, spec.brake_qms,
                                  spec.peak_pct, spec.taper_pct,
                                  static_cast<int32_t>(spec.atk_freq_hz),
                                  static_cast<int32_t>(spec.settle_freq_hz),
                                  s16_buf, 48U, s16_len)) {
        return HDF_ERR_INVALID_PARAM;
    }

    // VIB-BUG-04: Inject exact laser-calibrated vib_cal_f0 Q10.2 (e.g. 519 == 129.75 Hz) into
    // resonant settle segments (seg1 & seg2) when preset targets nominal 130 Hz resonance.
    if (spec.settle_freq_hz == static_cast<uint16_t>(kDijunLraF0Hz) && s16_len >= 32U) {
        uint16_t cal_fq = EffectiveCalibratedF0Q10_2Locked();
        uint8_t *raw = reinterpret_cast<uint8_t *>(s16_buf);
        for (size_t seg_idx = 1U; seg_idx <= 2U; ++seg_idx) {
            size_t lo_off = 12U + (2U + seg_idx * 2U) * 4U + 4U;
            uint32_t slo = 0U;
            if (ReadUnpacked24Word(raw + lo_off, slo)) {
                slo = (slo & 0xFF000FU) | ((static_cast<uint32_t>(cal_fq) & 0x0FFFU) << 4U);
                WriteUnpacked24Word(raw + lo_off, slo);
            }
        }
    }

    uint32_t total_qms = static_cast<uint32_t>(spec.atk_qms) +
                         static_cast<uint32_t>(spec.taper_qms) +
                         static_cast<uint32_t>(spec.brake_qms);
    uint32_t total_ms = (total_qms + 3U) / 4U;
    if (total_ms < 8U) total_ms = 8U;

    uint8_t g = gain_pct == 0U ? 100U : (gain_pct > 100U ? 100U : gain_pct);
    uint8_t eff_vmax = ComputeEffectiveVmaxPct(2, -2, g, spec.peak_pct);

    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(total_ms);
    eff.replay.delay = 0U;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(eff_vmax));
    eff.u.periodic.custom_len = s16_len;
    eff.u.periodic.custom_data = s16_buf;

    int32_t rc = UploadAndTriggerLocked(eff, g, total_ms, mode);
    if (rc != HDF_SUCCESS) {
        int8_t fb_idx = (spec.fallback_ram_idx >= 0 && spec.fallback_ram_idx < 43) ? spec.fallback_ram_idx : 5;
        uint32_t fb_dur = kCs40l26RamWaves[static_cast<size_t>(fb_idx)].duration_ms;
        int16_t fb_pkt[2] = {0, static_cast<int16_t>(fb_idx)};
        struct ff_effect fb {};
        fb.type = FF_PERIODIC;
        fb.id = -1;
        fb.direction = 0x0000U;
        fb.replay.length = static_cast<uint16_t>(fb_dur < 8U ? 8U : fb_dur);
        fb.replay.delay = 0U;
        fb.u.periodic.waveform = FF_CUSTOM;
        fb.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(ComputeEffectiveVmaxPct(0, fb_idx, g)));
        fb.u.periodic.custom_len = 2U;
        fb.u.periodic.custom_data = fb_pkt;
        rc = UploadAndTriggerLocked(fb, g, fb_dur, mode);
    }
    return rc;
}

int32_t Cs40l26EvdevEngine::ExecuteSingleStepLocked(const ScheduledStep &step,
                                                    HdfVibratorModeVdi mode) noexcept
{
    if (step.bank == 2) {
        PwleProfileSpec spec {};
        if (step.index >= 0 && step.index < PWLE_PROFILE_COUNT) {
            (void)GetPwleProfileSpecForProfile(profile_, step.index, spec);
        } else {
            uint8_t tv = step.sine_ms > 0U ? static_cast<uint8_t>(step.sine_ms > 100U ? 100U : step.sine_ms)
                                           : step.gain_pct;
            spec = BuildDynamicSliderPwleSpec(tv, profile_);
        }
        bool use_ram_only = (!profile_.pwle_enable) || (profile_.style == STYLE_STOCK_XIAOMI_RAM);
        if (use_ram_only) {
            int8_t fb_idx = (spec.fallback_ram_idx >= 0 && spec.fallback_ram_idx < 43)
                                ? spec.fallback_ram_idx
                                : 5;
            if (profile_.style == STYLE_PEBBLE_NIGHT) {
                fb_idx = RemapRamForGentleStyle(fb_idx);
            }
            uint8_t g = step.gain_pct == 0U ? 100U : (step.gain_pct > 100U ? 100U : step.gain_pct);
            uint32_t fb_dur = kCs40l26RamWaves[static_cast<size_t>(fb_idx)].duration_ms;
            int16_t fb_pkt[2] = {0, static_cast<int16_t>(fb_idx)};
            struct ff_effect fb {};
            fb.type = FF_PERIODIC;
            fb.id = -1;
            fb.direction = 0x0000U;
            fb.replay.length = static_cast<uint16_t>(fb_dur < 8U ? 8U : fb_dur);
            fb.replay.delay = 0U;
            fb.u.periodic.waveform = FF_CUSTOM;
            fb.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(ComputeEffectiveVmaxPct(0, fb_idx, g)));
            fb.u.periodic.custom_len = 2U;
            fb.u.periodic.custom_data = fb_pkt;
            return UploadAndTriggerLocked(fb, g, fb_dur, mode);
        }
        return UploadOverdriveBrakePwleLocked(spec, step.gain_pct, mode);
    }

    if (step.index < 0) {
        uint32_t dur = step.sine_ms == 0U ? 30U : step.sine_ms;
        // VIB-BUG-02 & VIB-BUG-03: Upgrade preset/pattern sustained steps (index == -1, <= 4000ms)
        // from detuned 125.0 Hz FF_SINE to exact calibrated f0 PWLE + CLAB active brake.
        if (dur <= 4000U && profile_.pwle_enable && profile_.style != STYLE_STOCK_XIAOMI_RAM &&
            !use_leds_fallback_) {
            uint16_t cal_f0_q = EffectiveCalibratedF0Q10_2Locked();
            uint16_t target_fq = (step.freq_arg == 0)
                                     ? cal_f0_q
                                     : MapOhosNormFreqToQ10_2(step.freq_arg, cal_f0_q);
            uint8_t g_in = step.gain_pct == 0U ? 100U : (step.gain_pct > 100U ? 100U : step.gain_pct);
            uint32_t vbst_pct = (static_cast<uint32_t>(g_in) * kSafeSustainedPwleMaxPct + 50U) / 100U;
            if (profile_.style == STYLE_PEBBLE_NIGHT) {
                vbst_pct = (vbst_pct * 75U + 50U) / 100U;
            }
            if (vbst_pct < 14U) vbst_pct = 14U;
            if (vbst_pct > kSafeSustainedPwleMaxPct) vbst_pct = kSafeSustainedPwleMaxPct;
            int32_t pwle_rc = UploadSustainedResonantPwleLocked(
                dur, static_cast<uint8_t>(vbst_pct), target_fq, 100U, mode);
            if (pwle_rc == HDF_SUCCESS) {
                return HDF_SUCCESS;
            }
        }
        int16_t freq = (step.freq_arg == 0) ? static_cast<int16_t>(kDijunLraF0Hz + profile_.f0_trim_hz) : step.freq_arg;
        uint16_t period_ms = FrequencyToBuzzgenPeriodMs(freq);
        uint8_t safe_gain = ClampSafeModulationGainPct(step.gain_pct);
        uint32_t mag_calc = (static_cast<uint32_t>(safe_gain) * 255U + 50U) / 100U;
        int16_t mag = static_cast<int16_t>(mag_calc < 1U ? 1U : (mag_calc > 158U ? 158U : mag_calc));

        struct ff_effect eff {};
        eff.type = FF_PERIODIC;
        eff.id = -1;
        eff.direction = 0x0000U;
        eff.replay.length = static_cast<uint16_t>(dur > kMaxDurationMs ? kMaxDurationMs : dur);
        eff.replay.delay = 0U;
        eff.u.periodic.waveform = FF_SINE;
        eff.u.periodic.period = period_ms;
        eff.u.periodic.magnitude = mag;
        eff.u.periodic.custom_len = 0U;
        eff.u.periodic.custom_data = nullptr;
        return UploadAndTriggerLocked(eff, safe_gain, dur, mode);
    }

    int8_t eff_idx = step.index;
    if (step.bank == 0 && profile_.style == STYLE_PEBBLE_NIGHT) {
        eff_idx = RemapRamForGentleStyle(eff_idx);
    }
    int16_t custom_pkt[2] = {
        static_cast<int16_t>(step.bank),
        static_cast<int16_t>(eff_idx),
    };
    uint32_t wave_dur = 25U;
    if (step.bank == 0 && eff_idx >= 0 && eff_idx < 43) {
        wave_dur = kCs40l26RamWaves[static_cast<size_t>(eff_idx)].duration_ms;
    }

    uint8_t eff_vmax = ComputeEffectiveVmaxPct(step.bank, eff_idx, step.gain_pct);
    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(wave_dur < 8U ? 8U : wave_dur);
    eff.replay.delay = 0U;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.magnitude = static_cast<int16_t>(MapVmaxPctToQ15(eff_vmax));
    eff.u.periodic.custom_len = 2U;
    eff.u.periodic.custom_data = custom_pkt;

    return UploadAndTriggerLocked(eff, step.gain_pct, wave_dur, mode);
}

void *Cs40l26EvdevEngine::WorkerThreadMain(void *arg) noexcept
{
    auto *self = static_cast<Cs40l26EvdevEngine *>(arg);
    if (self != nullptr) {
        self->WorkerLoop();
    }
    return nullptr;
}

void Cs40l26EvdevEngine::WorkerLoop() noexcept
{
    ::pthread_mutex_lock(&mu_);
    while (!shutting_down_) {
        if (pending_index_ >= pending_count_) {
            ::pthread_cond_wait(&cv_, &mu_);
            continue;
        }
        uint64_t my_gen = seq_gen_;
        ScheduledStep step = pending_steps_[pending_index_];
        HdfVibratorModeVdi mode = pending_mode_;

        if (step.wait_before_ms > 0U) {
            struct timespec deadline {};
            ::clock_gettime(cond_monotonic_ ? CLOCK_MONOTONIC : CLOCK_REALTIME, &deadline);
            uint64_t add_ns = static_cast<uint64_t>(step.wait_before_ms) * 1000000ULL;
            deadline.tv_sec += static_cast<time_t>((static_cast<uint64_t>(deadline.tv_nsec) + add_ns) / 1000000000ULL);
            deadline.tv_nsec = static_cast<long>((static_cast<uint64_t>(deadline.tv_nsec) + add_ns) % 1000000000ULL);

            while (!shutting_down_ && seq_gen_ == my_gen) {
                int wrc = ::pthread_cond_timedwait(&cv_, &mu_, &deadline);
                if (wrc == ETIMEDOUT) {
                    break;
                }
            }
            if (shutting_down_ || seq_gen_ != my_gen) {
                continue;
            }
        }

        if (pending_index_ < pending_count_ && seq_gen_ == my_gen && !shutting_down_) {
            ++pending_index_;
            (void)ExecuteSingleStepLocked(step, mode);
        }
    }
    ::pthread_mutex_unlock(&mu_);
}

int32_t Cs40l26EvdevEngine::DispatchStepListLocked(const ScheduledStep *steps, size_t count,
                                                   HdfVibratorModeVdi mode,
                                                   uint32_t session_id, bool has_session) noexcept
{
    if (shutting_down_) {
        return HDF_FAILURE;
    }
    if (steps == nullptr || count == 0U) {
        return HDF_ERR_INVALID_PARAM;
    }
    CancelSequenceLocked();
    has_active_session_ = has_session;
    active_session_id_ = has_session ? session_id : 0U;

    size_t start_async_idx = 0U;
    if (steps[0].wait_before_ms == 0U) {
        int32_t rc = ExecuteSingleStepLocked(steps[0], mode);
        if (rc != HDF_SUCCESS) {
            return rc;
        }
        start_async_idx = 1U;
    } else {
        if (EnsureDeviceOpenLocked() != HDF_SUCCESS) {
            return HDF_FAILURE;
        }
        StopAndUnloadLocked(true);
    }

    if (start_async_idx < count) {
        size_t rem = count - start_async_idx;
        if (rem > kMaxPendingSteps) {
            rem = kMaxPendingSteps;
        }
        for (size_t i = 0U; i < rem; ++i) {
            pending_steps_[i] = steps[start_async_idx + i];
            if (i > 0U || start_async_idx > 0U) {
                const ScheduledStep &prev = steps[start_async_idx + i - 1U];
                uint16_t prev_len = 10U;
                if (prev.bank == 2) {
                    prev_len = 9U;
                } else if (prev.index >= 0 && prev.index < 43) {
                    prev_len = kCs40l26RamWaves[static_cast<size_t>(prev.index)].duration_ms;
                } else {
                    prev_len = prev.sine_ms;
                }
                if (pending_steps_[i].wait_before_ms < prev_len) {
                    pending_steps_[i].wait_before_ms = prev_len;
                }
            }
        }
        pending_count_ = rem;
        pending_index_ = 0U;
        pending_mode_ = mode;

        if (!worker_started_) {
            if (::pthread_create(&worker_tid_, nullptr, &Cs40l26EvdevEngine::WorkerThreadMain, this) == 0) {
                worker_started_ = true;
            } else {
                pending_count_ = 0U;
                VibLog(VibLogLevel::WARN, "pthread_create failed errno=%d", errno);
            }
        }
        ::pthread_cond_broadcast(&cv_);
    }
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::StartEffect(const std::string &effect_type, uint16_t intensity) noexcept
{
    if (effect_type.empty()) {
        return HDF_ERR_INVALID_PARAM;
    }
    uint8_t user_scale = NormalizeIntensityPct(intensity);
    HapticsSceneKind scene = ClassifyEffectScene(effect_type);

    ::pthread_mutex_lock(&mu_);
    ReloadProfileIfChangedLocked(false);
    if (IsSuppressedByProfileLocked()) {
        CancelSequenceLocked();
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }
    const HapticsRuntimeProfile prof = profile_;
    uint8_t scene_scale = ComputeSceneScalePct(prof, scene);
    if (scene_scale == 0U) {
        CancelSequenceLocked();
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }

    ScheduledStep steps[kMaxPendingSteps] = {};
    size_t step_cnt = 0U;

    // Wave H1-B: Direct CS40L26 stock odm:/firmware/*_RTP.bin high-definition waveform bridge
    int32_t rtp_id = -1;
    if (RtpLibrary::ResolveEffectId(effect_type.c_str(), rtp_id)) {
        uint8_t rtp_gain = ScaleGainPct(ScaleGainPct(100U, user_scale),
                                        ScaleGainPct(prof.master_gain_pct, scene_scale));
        int32_t rtp_rc = PlayRtpEffectByIdLocked(rtp_id, rtp_gain, HDF_VIBRATOR_MODE_PRESET);
        int16_t eid = active_effect_id_;
        ::pthread_mutex_unlock(&mu_);
        VibLog(VibLogLevel::INFO,
               "StartEffect(RTP) name=%s rtp_id=%d gain=%u id=%d rc=%d",
               effect_type.c_str(), rtp_id, rtp_gain, static_cast<int>(eid), rtp_rc);
        return rtp_rc;
    }

    // Wave H1-B: Seamless stock RTP routing for curated HarmonyOS flagship cues when mounted
    // (preserves pwle_enable=0 / STYLE_STOCK_XIAOMI_RAM Bank-0 RAM mode, Hald8Color Shutter override,
    // crisp keyboard PWLE, and preset fallback).
    int32_t scene_rtp_id = -1;
    bool allow_scene_rtp = prof.pwle_enable && (prof.style != STYLE_STOCK_XIAOMI_RAM) &&
                           !(prof.style == STYLE_HALD8_COLOR_SHUTTER && (scene == SCENE_SHUTTER || scene == SCENE_DIAL));
    if (allow_scene_rtp &&
        RtpLibrary::ResolveOhosSceneId(effect_type.c_str(), scene_rtp_id)) {
        EnsureRtpLibraryLoaded();
        bool has_scene_rtp = false;
        ::pthread_mutex_lock(&rtp_mu_);
        const RtpCatalogEntry *ent = rtp_lib_.FindById(scene_rtp_id);
        has_scene_rtp = (ent != nullptr && !ent->is_placeholder);
        ::pthread_mutex_unlock(&rtp_mu_);
        if (has_scene_rtp) {
            uint8_t rtp_gain = ScaleGainPct(ScaleGainPct(100U, user_scale),
                                            ScaleGainPct(prof.master_gain_pct, scene_scale));
            int32_t rtp_rc = PlayRtpEffectByIdLocked(scene_rtp_id, rtp_gain, HDF_VIBRATOR_MODE_PRESET);
            if (rtp_rc == HDF_SUCCESS) {
                int16_t eid = active_effect_id_;
                ::pthread_mutex_unlock(&mu_);
                VibLog(VibLogLevel::INFO,
                       "StartEffect(OHOS->RTP) name=%s rtp_id=%d gain=%u id=%d rc=%d",
                       effect_type.c_str(), scene_rtp_id, rtp_gain, static_cast<int>(eid), rtp_rc);
                return rtp_rc;
            }
        }
    }

    const bool is_ring_or_alarm = (effect_type.compare(0U, 16U, "haptic.ringtone.") == 0 ||
                                   effect_type.compare(0U, 13U, "haptic.alarm.") == 0);

    auto step_active_ms = [](const ScheduledStep &st) noexcept -> uint32_t {
        if (st.bank == 2) {
            return 9U;
        }
        if (st.index < 0) {
            return st.sine_ms == 0U ? 30U : static_cast<uint32_t>(st.sine_ms);
        }
        if (st.bank == 0 && st.index >= 0 && st.index < 43) {
            return kCs40l26RamWaves[static_cast<size_t>(st.index)].duration_ms;
        }
        return 25U;
    };

    // Preset 2 (Hald8Color Brass Shutter): signature 2-stage mechanical shutter & 270Hz metallic ratchet
    if (prof.style == STYLE_HALD8_COLOR_SHUTTER && scene == SCENE_SHUTTER) {
        uint8_t g1 = ScaleGainPct(ScaleGainPct(100U, user_scale),
                                  ScaleGainPct(prof.master_gain_pct, scene_scale));
        uint8_t g2 = ScaleGainPct(ScaleGainPct(84U, user_scale),
                                  ScaleGainPct(prof.master_gain_pct, scene_scale));
        steps[0] = {0U,  2, PWLE_UI_UNLOCK_OK, g1, 0U, 0}; // 200->132Hz brass press detent
        steps[1] = {18U, 0, 25,                g2, 0U, 0}; // Crisp 270Hz mechanical release snap
        step_cnt = 2U;
    } else if (prof.style == STYLE_HALD8_COLOR_SHUTTER && scene == SCENE_DIAL) {
        uint8_t g_dial = ScaleGainPct(ScaleGainPct(96U, user_scale),
                                      ScaleGainPct(prof.master_gain_pct, scene_scale));
        bool heavy_detent = (effect_type.find("heavy") != std::string::npos ||
                             effect_type.find("gear_slip2") != std::string::npos);
        steps[0] = {0U, 0, heavy_detent ? static_cast<int8_t>(25) : static_cast<int8_t>(30),
                    g_dial, 0U, 0};
        step_cnt = 1U;
    } else if (effect_type == "haptic.dijun.lab.shutter") {
        uint8_t g1 = ScaleGainPct(ScaleGainPct(100U, user_scale),
                                  ScaleGainPct(prof.master_gain_pct, scene_scale));
        uint8_t g2 = ScaleGainPct(ScaleGainPct(84U, user_scale),
                                  ScaleGainPct(prof.master_gain_pct, scene_scale));
        steps[0] = {0U,  2, PWLE_UI_UNLOCK_OK, g1, 0U, 0};
        steps[1] = {18U, 0, 25,                g2, 0U, 0};
        step_cnt = 2U;
    } else {
        ScheduledStep kbd_step {};
        if (TryResolveKeyboardVmaxStep(effect_type, user_scale, prof.kbd_tier_override, kbd_step)) {
            kbd_step.gain_pct = ScaleGainPct(kbd_step.gain_pct,
                                             ScaleGainPct(prof.master_gain_pct, scene_scale));
            steps[0] = kbd_step;
            step_cnt = 1U;
        } else {
            const PresetEffectDef *preset = FindPresetExact(effect_type.c_str());
            if (preset != nullptr && preset->step_count > 0U) {
                size_t cnt = preset->step_count > kMaxPendingSteps
                                 ? kMaxPendingSteps
                                 : static_cast<size_t>(preset->step_count);
                for (size_t i = 0U; i < cnt; ++i) {
                    const PresetStepDef &src = kPresetStepPool[preset->step_offset + i];
                    steps[step_cnt].wait_before_ms = src.delay_ms;
                    steps[step_cnt].bank = src.bank;
                    steps[step_cnt].index = src.index;
                    steps[step_cnt].gain_pct = ScaleGainPct(
                        ScaleGainPct(src.gain_pct, user_scale),
                        ScaleGainPct(prof.master_gain_pct, scene_scale));
                    steps[step_cnt].sine_ms = src.sine_ms;
                    steps[step_cnt].freq_arg = 0;
                    ++step_cnt;
                }
                // VIB-BUG-03: System ringtones & alarms in dijun_haptic_presets.inc were truncated
                // to the first 12 steps (~8..12s) even though preset->duration_ms is 25..55s.
                // Repeat the cadence phrase seamlessly across preset->duration_ms until StopMode().
                if (is_ring_or_alarm && step_cnt > 0U && preset->duration_ms > 0) {
                    const size_t base_cnt = step_cnt;
                    uint32_t target_ms = static_cast<uint32_t>(preset->duration_ms);
                    if (target_ms > kMaxDurationMs) {
                        target_ms = kMaxDurationMs;
                    }
                    uint32_t phrase_delays_ms = 0U;
                    for (size_t i = 0U; i < base_cnt; ++i) {
                        phrase_delays_ms += steps[i].wait_before_ms;
                    }
                    uint32_t last_len_ms = step_active_ms(steps[base_cnt - 1U]);
                    uint32_t accum_ms = phrase_delays_ms + last_len_ms;
                    uint32_t restart_wait_ms = last_len_ms + 220U;
                    if (steps[0].wait_before_ms > restart_wait_ms) {
                        restart_wait_ms = steps[0].wait_before_ms;
                    }
                    if (restart_wait_ms > 4000U) {
                        restart_wait_ms = 4000U;
                    }
                    while (accum_ms < target_ms && step_cnt < kMaxPendingSteps) {
                        for (size_t i = 0U; i < base_cnt && step_cnt < kMaxPendingSteps; ++i) {
                            ScheduledStep next_st = steps[i];
                            if (i == 0U) {
                                next_st.wait_before_ms = static_cast<uint16_t>(restart_wait_ms);
                            }
                            accum_ms += next_st.wait_before_ms;
                            steps[step_cnt++] = next_st;
                            if (accum_ms >= target_ms) {
                                break;
                            }
                        }
                        accum_ms += last_len_ms;
                    }
                }
            } else {
                int8_t fb_bank = 0;
                int8_t fb_idx = 0;
                uint8_t fb_gain = 100U;
                int32_t fb_dur = 0;
                if (!MatchFallbackHapticPreset(effect_type, fb_bank, fb_idx, fb_gain, fb_dur)) {
                    ::pthread_mutex_unlock(&mu_);
                    VibLog(VibLogLevel::WARN, "StartEffect unsupported effect=%s", effect_type.c_str());
                    return HDF_ERR_NOT_SUPPORT;
                }
                uint8_t scaled_fb_gain = ScaleGainPct(
                    ScaleGainPct(fb_gain, user_scale),
                    ScaleGainPct(prof.master_gain_pct, scene_scale));
                if (is_ring_or_alarm) {
                    // Fallback custom ringtone/alarm: 30s double-pulse resonant cadence
                    for (size_t c = 0U; c < 15U && (step_cnt + 2U) <= kMaxPendingSteps; ++c) {
                        uint16_t gap0 = (c == 0U) ? 0U : 1100U;
                        steps[step_cnt++] = {gap0, 0, -1, scaled_fb_gain, 380U, 0};
                        steps[step_cnt++] = {520U, 0, -1, scaled_fb_gain, 380U, 0};
                    }
                } else {
                    steps[0] = {0U, fb_bank, fb_idx, scaled_fb_gain, 0U, 0};
                    step_cnt = 1U;
                }
            }
        }
    }

    if (step_cnt == 0U) {
        ::pthread_mutex_unlock(&mu_);
        return HDF_ERR_INVALID_PARAM;
    }
    int32_t rc = DispatchStepListLocked(steps, step_cnt, HDF_VIBRATOR_MODE_PRESET, 0U, false);
    int16_t eid = active_effect_id_;
    ::pthread_mutex_unlock(&mu_);

    uint8_t eff_vmax = ComputeEffectiveVmaxPct(steps[0].bank, steps[0].index, steps[0].gain_pct,
                                               steps[0].bank == 2 ? steps[0].sine_ms : 0U);
    VibLog(VibLogLevel::INFO,
           "StartEffect name=%s style=%u(%s) steps=%zu bank=%d idx=%d ff_gain=%u vmax=%u%% id=%d rc=%d",
           effect_type.c_str(), static_cast<unsigned>(prof.style), StyleName(prof.style),
           step_cnt, static_cast<int>(steps[0].bank), static_cast<int>(steps[0].index),
           steps[0].gain_pct, eff_vmax, static_cast<int>(eid), rc);
    return rc;
}

int32_t Cs40l26EvdevEngine::GetEffectInfo(const std::string &effect_type,
                                          HdfEffectInfoVdi &out_info) const noexcept
{
    int32_t rtp_id = -1;
    if (RtpLibrary::ResolveEffectId(effect_type.c_str(), rtp_id)) {
        EnsureRtpLibraryLoaded();
        ::pthread_mutex_lock(&rtp_mu_);
        const RtpCatalogEntry *ent = rtp_lib_.FindById(rtp_id);
        if (ent != nullptr && !ent->is_placeholder) {
            out_info.duration = static_cast<int32_t>(ent->duration_ms);
            out_info.isSupportEffect = true;
            ::pthread_mutex_unlock(&rtp_mu_);
            return HDF_SUCCESS;
        }
        ::pthread_mutex_unlock(&rtp_mu_);
        out_info.duration = 0;
        out_info.isSupportEffect = false;
        return HDF_SUCCESS;
    }
    int32_t scene_rtp_id = -1;
    if (RtpLibrary::ResolveOhosSceneId(effect_type.c_str(), scene_rtp_id)) {
        HapticsSceneKind scene = ClassifyEffectScene(effect_type);
        ::pthread_mutex_lock(&mu_);
        ReloadProfileIfChangedLocked(false);
        HapticsStyleTrack active_style = profile_.style;
        bool active_pwle_enable = profile_.pwle_enable;
        ::pthread_mutex_unlock(&mu_);
        bool allow_scene_rtp = active_pwle_enable && (active_style != STYLE_STOCK_XIAOMI_RAM) &&
                               !(active_style == STYLE_HALD8_COLOR_SHUTTER && (scene == SCENE_SHUTTER || scene == SCENE_DIAL));
        if (allow_scene_rtp) {
            EnsureRtpLibraryLoaded();
            ::pthread_mutex_lock(&rtp_mu_);
            const RtpCatalogEntry *ent = rtp_lib_.FindById(scene_rtp_id);
            if (ent != nullptr && !ent->is_placeholder) {
                out_info.duration = static_cast<int32_t>(ent->duration_ms);
                out_info.isSupportEffect = true;
                ::pthread_mutex_unlock(&rtp_mu_);
                return HDF_SUCCESS;
            }
            ::pthread_mutex_unlock(&rtp_mu_);
        }
    }
    const PresetEffectDef *preset = FindPresetExact(effect_type.c_str());
    if (preset != nullptr) {
        out_info.duration = preset->duration_ms;
        out_info.isSupportEffect = true;
        return HDF_SUCCESS;
    }
    int8_t fb_bank = 0;
    int8_t fb_idx = 0;
    uint8_t fb_gain = 100U;
    int32_t fb_dur = 0;
    if (MatchFallbackHapticPreset(effect_type, fb_bank, fb_idx, fb_gain, fb_dur)) {
        out_info.duration = fb_dur;
        out_info.isSupportEffect = true;
        return HDF_SUCCESS;
    }
    out_info.duration = 0;
    out_info.isSupportEffect = false;
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::StopMode(HdfVibratorModeVdi mode) noexcept
{
    if (mode < HDF_VIBRATOR_MODE_ONCE || mode >= HDF_VIBRATOR_MODE_BUTT) {
        return HDF_ERR_INVALID_PARAM;
    }
    ::pthread_mutex_lock(&mu_);
    if (mode == HDF_VIBRATOR_MODE_ALL || active_mode_ == mode || active_mode_ == HDF_VIBRATOR_MODE_BUTT ||
        pending_count_ > pending_index_) {
        CancelSequenceLocked();
        StopAndUnloadLocked(true);
        has_active_session_ = false;
        active_session_id_ = 0U;
    }
    ::pthread_mutex_unlock(&mu_);
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::StopBySessionId(uint32_t session_id) noexcept
{
    ::pthread_mutex_lock(&mu_);
    if (!has_active_session_ || active_session_id_ == session_id) {
        CancelSequenceLocked();
        StopAndUnloadLocked(true);
        has_active_session_ = false;
        active_session_id_ = 0U;
    }
    ::pthread_mutex_unlock(&mu_);
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::IsVibratorRunning(bool &out_running) noexcept
{
    ::pthread_mutex_lock(&mu_);
    uint64_t now = NowMonotonicNs();
    bool seq_busy = pending_index_ < pending_count_;
    bool hw_busy = (active_effect_id_ >= 0) && (now < active_until_ns_);
    out_running = seq_busy || hw_busy;
    ::pthread_mutex_unlock(&mu_);
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::PopulateWaveInfo(int32_t vibrator_id,
                                             std::vector<HdfWaveInformation> &out_list) const
{
    out_list.clear();
    out_list.reserve(43U);
    for (const auto &w : kCs40l26RamWaves) {
        HdfWaveInformation item {};
        item.vibratorId = vibrator_id;
        item.waveId = static_cast<int32_t>(w.index);
        float inten = static_cast<float>(kCs40l26RamNativePeakPct[w.index]) / 53.0f;
        if (inten < 0.15f) inten = 0.15f;
        if (inten > 1.00f) inten = 1.00f;
        float freq = 104.0f + (static_cast<float>(w.index) * 94.0f) / 41.0f;
        if (w.index == 25U) {
            inten = 0.30f;
            freq = 103.0f;
        } else if (w.index == 5U) {
            inten = 0.65f;
            freq = 103.0f;
        } else if (w.index == 19U) {
            inten = 1.00f;
            freq = 103.0f;
        } else if (w.index == 30U) {
            inten = 0.22f;
            freq = 100.0f;
        } else if (w.index == 42U) {
            inten = 1.00f;
            freq = 200.0f;
        }
        item.intensity = inten;
        item.frequency = freq;
        item.duration = static_cast<int32_t>(w.duration_ms);
        item.reserved = 0;
        out_list.push_back(item);
    }
    return HDF_SUCCESS;
}

int32_t Cs40l26EvdevEngine::UploadOwtCompositeLocked(const ScheduledStep *steps, size_t count,
                                                     uint8_t master_gain_pct,
                                                     HdfVibratorModeVdi mode) noexcept
{
    if (steps == nullptr || count == 0U || count > 16U) {
        return HDF_ERR_INVALID_PARAM;
    }

    uint8_t raw_bytes[4U + 32U * 8U] = {0};
    size_t nsec = 0U;
    uint32_t total_ms = 0U;

    for (size_t i = 0U; i < count; ++i) {
        if (steps[i].bank == 2 || steps[i].index < 0) {
            return HDF_ERR_NOT_SUPPORT;
        }
        if (steps[i].wait_before_ms > 0U && i == 0U) {
            uint16_t d = steps[i].wait_before_ms;
            WriteUnpacked24Word(&raw_bytes[4U + nsec * 8U], 0x000000U);
            WriteUnpacked24Word(&raw_bytes[4U + nsec * 8U + 4U], static_cast<uint32_t>(d));
            total_ms += d;
            ++nsec;
        }
        uint16_t post_delay = (i + 1U < count) ? steps[i + 1U].wait_before_ms : 0U;
        uint8_t flags = (steps[i].bank == 1) ? kCs40l26CompRomFlag : 0x00U;
        uint8_t idx = (steps[i].index == 0) ? 5U : static_cast<uint8_t>(steps[i].index);
        uint8_t amp = steps[i].gain_pct > 100U ? 100U : (steps[i].gain_pct == 0U ? 100U : steps[i].gain_pct);

        uint32_t w0 = (static_cast<uint32_t>(amp) << 16) | (static_cast<uint32_t>(idx) << 8) | 0x00U;
        uint32_t w1 = (static_cast<uint32_t>(flags) << 16) | static_cast<uint32_t>(post_delay);
        WriteUnpacked24Word(&raw_bytes[4U + nsec * 8U], w0);
        WriteUnpacked24Word(&raw_bytes[4U + nsec * 8U + 4U], w1);

        uint32_t wdur = (idx < 43U) ? kCs40l26RamWaves[idx].duration_ms : 20U;
        total_ms += wdur + post_delay;
        ++nsec;
        if (nsec >= 28U) {
            break;
        }
    }

    WriteUnpacked24Word(&raw_bytes[0], (static_cast<uint32_t>(nsec) << 8) | 0x00U);
    size_t total_bytes = 4U + nsec * 8U;
    uint32_t s16_len = static_cast<uint32_t>(total_bytes / 2U);

    int16_t s16_buf[140] = {0};
    ::memcpy(s16_buf, raw_bytes, total_bytes);
    if (static_cast<uint16_t>(s16_buf[1]) == kCs40l26Type12Identifier) {
        return HDF_ERR_INVALID_PARAM;
    }

    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(total_ms < 10U ? 10U : (total_ms > kMaxDurationMs ? kMaxDurationMs : total_ms));
    eff.replay.delay = 0U;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.custom_len = s16_len;
    eff.u.periodic.custom_data = s16_buf;

    return UploadAndTriggerLocked(eff, master_gain_pct, total_ms, mode);
}

int32_t Cs40l26EvdevEngine::UploadOwtPwleLocked(const HapticEventVdi &ev,
                                                HdfVibratorModeVdi mode) noexcept
{
    constexpr size_t kMaxUserSegs = 13U;
    constexpr size_t kMaxTotalSegs = 15U;
    uint8_t raw_bytes[12U + (2U + kMaxTotalSegs * 2U + 1U) * 4U] = {0};
    struct PwleSegSpec {
        uint32_t qms;
        uint32_t lvl12;
        uint16_t fq;
        uint32_t flags4;
    };
    PwleSegSpec segs[kMaxTotalSegs] = {};
    size_t seg_count = 0U;
    uint32_t total_qms = 0U;

    auto append_seg_qms = [&](uint32_t qms, int32_t inten_pct, uint16_t fq, uint32_t flags4) {
        if (seg_count >= kMaxTotalSegs) {
            return;
        }
        if (qms > 16000U) {
            qms = 16000U;
        }
        int32_t clamped_i = inten_pct < 0 ? 0 : (inten_pct > static_cast<int32_t>(kSafePwlePeakMaxPct)
                                                     ? static_cast<int32_t>(kSafePwlePeakMaxPct)
                                                     : inten_pct);
        uint32_t lvl12 = (static_cast<uint32_t>(clamped_i) * 0x07FFU + 50U) / 100U;
        if (lvl12 > kSafePwleLvl12Max) lvl12 = kSafePwleLvl12Max;
        segs[seg_count].qms = qms;
        segs[seg_count].lvl12 = lvl12;
        segs[seg_count].fq = fq;
        segs[seg_count].flags4 = flags4;
        total_qms += qms;
        ++seg_count;
    };

    if (!cal_synced_) {
        MaybeSyncCalibrationLocked();
    }
    const uint16_t cal_f0_q = EffectiveCalibratedF0Q10_2Locked();

    auto scale_pwle_inten = [](int64_t pt_i, int64_t base_i) noexcept -> int32_t {
        if (pt_i <= 0 || base_i <= 0) return 0;
        if (pt_i > 100000) pt_i = 100000;
        if (base_i > 100000) base_i = 100000;
        int64_t prod = (pt_i * base_i) / 100;
        if (prod > 100000) prod = 100000;
        int64_t scaled = (prod * static_cast<int64_t>(kSafePwlePeakMaxPct) + 50) / 100;
        if (scaled < 0) return 0;
        if (scaled > static_cast<int64_t>(kSafePwlePeakMaxPct)) {
            return static_cast<int32_t>(kSafePwlePeakMaxPct);
        }
        return static_cast<int32_t>(scaled);
    };

    if (ev.points.size() >= 2U) {
        size_t pmax = ev.points.size() > kMaxUserSegs ? kMaxUserSegs : ev.points.size();
        int64_t base_i = ev.intensity > 0 ? static_cast<int64_t>(ev.intensity) : 100;
        uint16_t prev_fq = MapOhosNormFreqToQ10_2(
            ev.points[0].frequency != 0 ? ev.points[0].frequency : ev.frequency, cal_f0_q);
        int32_t scaled_i0 = scale_pwle_inten(static_cast<int64_t>(ev.points[0].intensity), base_i);
        append_seg_qms(0U, scaled_i0, prev_fq, kCs40l26PwleFlagValid);
        for (size_t i = 1U; i < pmax; ++i) {
            int64_t dt = static_cast<int64_t>(ev.points[i].time) -
                         static_cast<int64_t>(ev.points[i - 1U].time);
            uint32_t seg_dur_ms = (dt > 0) ? (dt > 4000 ? 4000U : static_cast<uint32_t>(dt)) : 10U;
            int32_t scaled_i = scale_pwle_inten(static_cast<int64_t>(ev.points[i].intensity), base_i);
            uint16_t cur_fq = MapOhosNormFreqToQ10_2(
                ev.points[i].frequency != 0 ? ev.points[i].frequency : ev.frequency, cal_f0_q);
            uint32_t flg = (cur_fq != prev_fq) ? kCs40l26PwleFlagChirp : kCs40l26PwleFlagValid;
            append_seg_qms(seg_dur_ms * 4U, scaled_i, cur_fq, flg);
            prev_fq = cur_fq;
        }
    } else {
        uint32_t dur = (ev.duration > 0)
                           ? (ev.duration > 4000 ? 4000U : static_cast<uint32_t>(ev.duration))
                           : 40U;
        int64_t inten = ev.intensity > 0 ? static_cast<int64_t>(ev.intensity) : 100;
        int32_t scaled_i = scale_pwle_inten(inten, 100);
        uint16_t fq = MapOhosNormFreqToQ10_2(ev.frequency, cal_f0_q);
        append_seg_qms(0U, scaled_i, fq, kCs40l26PwleFlagValid);
        append_seg_qms(dur * 4U, scaled_i, fq, kCs40l26PwleFlagValid);
    }

    uint32_t brk_qms = profile_.lab_brake_qms;
    if (brk_qms < kSafePwleMinBrakeQms) brk_qms = kSafePwleMinBrakeQms;
    if (brk_qms > kSafePwleMaxBrakeQms) brk_qms = kSafePwleMaxBrakeQms;
    append_seg_qms(0U, 0, kCs40l26ClabBrakeFreqQ10_2, kCs40l26PwleFlagBrake);
    append_seg_qms(brk_qms, 0, kCs40l26ClabBrakeFreqQ10_2, kCs40l26PwleFlagBrake);

    for (size_t i = 0U; i < seg_count; ++i) {
        uint32_t qms = segs[i].qms > 0xFFFFU ? 0xFFFFU : segs[i].qms;
        uint32_t hdr4 = (i == 0U) ? static_cast<uint32_t>(seg_count & 0x0FU) : 0U;
        uint32_t seg_hi = ((hdr4 & 0x0FU) << 20) | ((qms & 0xFFFFU) << 4) | ((segs[i].lvl12 >> 8) & 0x0FU);
        uint32_t seg_lo = ((segs[i].lvl12 & 0xFFU) << 16) | ((static_cast<uint32_t>(segs[i].fq) & 0x0FFFU) << 4) | (segs[i].flags4 & 0x0FU);
        size_t off = 12U + (2U + i * 2U) * 4U;
        WriteUnpacked24Word(&raw_bytes[off], seg_hi);
        WriteUnpacked24Word(&raw_bytes[off + 4U], seg_lo);
    }

    uint32_t payload_words = static_cast<uint32_t>(2U + seg_count * 2U + 1U);
    uint32_t wlen_samples = (total_qms * 2U) & 0x3FFFFFU;
    uint32_t total_ms = (total_qms + 3U) / 4U;

    WriteUnpacked24Word(&raw_bytes[0], kCs40l26PwleHeaderDvlWord);
    WriteUnpacked24Word(&raw_bytes[4], 0x000003U);
    WriteUnpacked24Word(&raw_bytes[8], payload_words);
    WriteUnpacked24Word(&raw_bytes[12], 0x800000U | wlen_samples);
    WriteUnpacked24Word(&raw_bytes[16], 0x000000U);
    WriteUnpacked24Word(&raw_bytes[12U + (2U + seg_count * 2U) * 4U], 0x000000U);

    size_t total_bytes = 12U + payload_words * 4U;
    int16_t s16_buf[96] = {0};
    ::memcpy(s16_buf, raw_bytes, total_bytes);

    // VIB-BUG-05: Segment lvl12 already encodes ev.intensity and clamps <= 64% VBST (0x051E).
    // Pass master_gain_pct directly as FF_GAIN (100% == 0 dB) to prevent double 64% * 62% crush.
    uint8_t gain_pct = profile_.master_gain_pct == 0U ? 100U : profile_.master_gain_pct;
    if (profile_.style == STYLE_PEBBLE_NIGHT) {
        gain_pct = ScaleGainPct(gain_pct, 75U);
    }

    struct ff_effect eff {};
    eff.type = FF_PERIODIC;
    eff.id = -1;
    eff.direction = 0x0000U;
    eff.replay.length = static_cast<uint16_t>(total_ms < 8U ? 8U : (total_ms > kMaxDurationMs ? kMaxDurationMs : total_ms));
    eff.replay.delay = static_cast<uint16_t>(ev.time <= 0 ? 0 : (ev.time > 10000 ? 10000 : ev.time));
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.custom_len = static_cast<uint32_t>(total_bytes / 2U);
    eff.u.periodic.custom_data = s16_buf;

    return UploadAndTriggerLocked(eff, gain_pct, total_ms < 8U ? 8U : total_ms, mode);
}

int32_t Cs40l26EvdevEngine::EnableCompositeEffect(const HdfCompositeEffectVdi &effect) noexcept
{
    if (effect.compositeEffects.empty()) {
        return HDF_ERR_INVALID_PARAM;
    }
    if (effect.type != HDF_EFFECT_TYPE_TIME && effect.type != HDF_EFFECT_TYPE_PRIMITIVE) {
        return HDF_ERR_INVALID_PARAM;
    }

    ScheduledStep steps[kMaxPendingSteps] = {};
    size_t cnt = 0U;
    bool all_ram_primitives = (effect.type == HDF_EFFECT_TYPE_PRIMITIVE);

    for (const CompositeEffectVdi &elem : effect.compositeEffects) {
        if (cnt >= kMaxPendingSteps) {
            break;
        }
        if (effect.type == HDF_EFFECT_TYPE_TIME) {
            int32_t dly = elem.timeEffect.delay < 0 ? 0 : elem.timeEffect.delay;
            int32_t dur = elem.timeEffect.time <= 0 ? 20 : elem.timeEffect.time;
            steps[cnt].wait_before_ms = static_cast<uint16_t>(dly > 10000 ? 10000 : dly);
            steps[cnt].bank = 0;
            steps[cnt].index = -1;
            steps[cnt].gain_pct = MapWeberFechnerGainPct(NormalizeIntensityPct(elem.timeEffect.intensity));
            steps[cnt].sine_ms = static_cast<uint16_t>(dur > static_cast<int32_t>(kMaxDurationMs) ? kMaxDurationMs : dur);
            steps[cnt].freq_arg = elem.timeEffect.frequency;
            ++cnt;
        } else {
            int32_t dly = elem.primitiveEffect.delay < 0 ? 0 : elem.primitiveEffect.delay;
            steps[cnt].wait_before_ms = static_cast<uint16_t>(dly > 10000 ? 10000 : dly);
            steps[cnt].bank = 0;
            steps[cnt].index = MapPrimitiveIdToRamIndex(elem.primitiveEffect.effectId);
            steps[cnt].gain_pct = MapWeberFechnerGainPct(NormalizeIntensityPct(elem.primitiveEffect.intensity));
            steps[cnt].sine_ms = 0U;
            steps[cnt].freq_arg = 0;
            if (steps[cnt].index >= 32) {
                all_ram_primitives = false;
            }
            ++cnt;
        }
    }

    ::pthread_mutex_lock(&mu_);
    ReloadProfileIfChangedLocked(false);
    if (IsSuppressedByProfileLocked()) {
        CancelSequenceLocked();
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }
    for (size_t i = 0U; i < cnt; ++i) {
        steps[i].gain_pct = ScaleGainPct(steps[i].gain_pct, profile_.master_gain_pct);
        if (profile_.style == STYLE_PEBBLE_NIGHT && steps[i].bank == 0 && steps[i].index >= 0) {
            steps[i].index = RemapRamForGentleStyle(steps[i].index);
        }
    }
    CancelSequenceLocked();
    has_active_session_ = false;
    active_session_id_ = 0U;

    int32_t rc = HDF_FAILURE;
    if (all_ram_primitives && cnt >= 2U && cnt <= 12U) {
        rc = UploadOwtCompositeLocked(steps, cnt, profile_.master_gain_pct, HDF_VIBRATOR_MODE_PRESET);
    }
    if (rc != HDF_SUCCESS) {
        rc = DispatchStepListLocked(steps, cnt, HDF_VIBRATOR_MODE_PRESET, 0U, false);
    }
    ::pthread_mutex_unlock(&mu_);
    return rc;
}

int32_t Cs40l26EvdevEngine::PlayHapticPattern(const HapticPaketVdi &pkg,
                                              uint32_t session_id, bool has_session) noexcept
{
    if (pkg.events.empty()) {
        return HDF_ERR_INVALID_PARAM;
    }

    if (pkg.events.size() == 1U && pkg.events[0].type == CONTINUOUS) {
        ::pthread_mutex_lock(&mu_);
        ReloadProfileIfChangedLocked(false);
        if (IsSuppressedByProfileLocked()) {
            CancelSequenceLocked();
            ::pthread_mutex_unlock(&mu_);
            return HDF_SUCCESS;
        }
        CancelSequenceLocked();
        has_active_session_ = has_session;
        active_session_id_ = has_session ? session_id : 0U;
        bool allow_pwle = profile_.pwle_enable && (profile_.style != STYLE_STOCK_XIAOMI_RAM);
        int32_t pwle_rc = allow_pwle
                              ? UploadOwtPwleLocked(pkg.events[0], HDF_VIBRATOR_MODE_HDHAPTIC)
                              : HDF_FAILURE;
        if (pwle_rc != HDF_SUCCESS) {
            ScheduledStep fb {};
            int32_t fb_t = pkg.events[0].time <= 0 ? 0
                                                   : (pkg.events[0].time > 10000 ? 10000 : pkg.events[0].time);
            int32_t fb_d = pkg.events[0].duration <= 0
                               ? 40
                               : (pkg.events[0].duration > static_cast<int32_t>(kMaxDurationMs)
                                      ? static_cast<int32_t>(kMaxDurationMs)
                                      : pkg.events[0].duration);
            fb.wait_before_ms = static_cast<uint16_t>(fb_t);
            fb.bank = 0;
            fb.index = -1;
            fb.gain_pct = ScaleGainPct(
                MapWeberFechnerGainPct(NormalizeIntensityPct(
                    pkg.events[0].intensity > 0 ? static_cast<uint32_t>(pkg.events[0].intensity) : 100U)),
                profile_.master_gain_pct);
            fb.sine_ms = static_cast<uint16_t>(fb_d);
            fb.freq_arg = ClampI16(pkg.events[0].frequency);
            pwle_rc = DispatchStepListLocked(&fb, 1U, HDF_VIBRATOR_MODE_HDHAPTIC, session_id, has_session);
        }
        ::pthread_mutex_unlock(&mu_);
        return pwle_rc;
    }

    ScheduledStep steps[kMaxPendingSteps] = {};
    size_t cnt = 0U;
    int32_t prev_onset = 0;

    for (const HapticEventVdi &ev : pkg.events) {
        if (cnt >= kMaxPendingSteps) {
            break;
        }
        int32_t onset = ev.time < 0 ? 0 : ev.time;
        int32_t delta = (cnt == 0U) ? onset : (onset - prev_onset);
        if (delta < 0) {
            delta = 0;
        }
        prev_onset = onset;

        uint16_t wait_ms = static_cast<uint16_t>(delta > 10000 ? 10000 : delta);
        uint8_t raw_pct = NormalizeIntensityPct(ev.intensity > 0 ? static_cast<uint32_t>(ev.intensity) : 100U);

        if (ev.type == TRANSIENT) {
            if (ev.index == 0) {
                uint8_t target_vmax = MapSliderToTargetVmaxPct(raw_pct);
                steps[cnt] = BuildVmaxTransientStep(target_vmax, wait_ms);
            } else {
                steps[cnt].wait_before_ms = wait_ms;
                steps[cnt].bank = 0;
                steps[cnt].gain_pct = MapTransientIntensityPct(ev.intensity);
                steps[cnt].index = SelectTransientRamIndex(ev.index, ev.frequency, raw_pct);
                steps[cnt].sine_ms = 0U;
                steps[cnt].freq_arg = 0;
            }
        } else {
            steps[cnt].wait_before_ms = wait_ms;
            steps[cnt].bank = 0;
            steps[cnt].gain_pct = MapWeberFechnerGainPct(raw_pct);
            int32_t dur = ev.duration > 0 ? ev.duration : 40;
            steps[cnt].index = -1;
            steps[cnt].sine_ms = static_cast<uint16_t>(dur > static_cast<int32_t>(kMaxDurationMs) ? kMaxDurationMs : dur);
            steps[cnt].freq_arg = ClampI16(ev.frequency);
        }
        ++cnt;
    }

    ::pthread_mutex_lock(&mu_);
    ReloadProfileIfChangedLocked(false);
    if (IsSuppressedByProfileLocked()) {
        CancelSequenceLocked();
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }
    for (size_t i = 0U; i < cnt; ++i) {
        steps[i].gain_pct = ScaleGainPct(steps[i].gain_pct, profile_.master_gain_pct);
    }
    int32_t rc = DispatchStepListLocked(steps, cnt, HDF_VIBRATOR_MODE_HDHAPTIC, session_id, has_session);
    ::pthread_mutex_unlock(&mu_);
    return rc;
}

int32_t Cs40l26EvdevEngine::PlayPackageBySession(uint32_t session_id,
                                                 const VibratorPackageVdi &package) noexcept
{
    if (package.patterns.empty()) {
        return HDF_ERR_INVALID_PARAM;
    }
    if (package.patterns.size() == 1U) {
        return PlayHapticPattern(package.patterns[0], session_id, true);
    }

    ScheduledStep steps[kMaxPendingSteps] = {};
    size_t cnt = 0U;
    int64_t global_prev_ms = 0;

    for (const HapticPaketVdi &pat : package.patterns) {
        int64_t pat_base = pat.time < 0 ? 0 : static_cast<int64_t>(pat.time);
        for (const HapticEventVdi &ev : pat.events) {
            if (cnt >= kMaxPendingSteps) {
                break;
            }
            int64_t abs_t = pat_base + (ev.time < 0 ? 0 : static_cast<int64_t>(ev.time));
            int64_t delta = (cnt == 0U) ? abs_t : (abs_t - global_prev_ms);
            if (delta < 0) {
                delta = 0;
            }
            global_prev_ms = abs_t;

            uint16_t wait_ms = static_cast<uint16_t>(delta > 10000 ? 10000 : delta);
            uint8_t raw_pct = NormalizeIntensityPct(ev.intensity > 0 ? static_cast<uint32_t>(ev.intensity) : 100U);
            if (ev.type == TRANSIENT) {
                if (ev.index == 0) {
                    uint8_t target_vmax = MapSliderToTargetVmaxPct(raw_pct);
                    steps[cnt] = BuildVmaxTransientStep(target_vmax, wait_ms);
                } else {
                    steps[cnt].wait_before_ms = wait_ms;
                    steps[cnt].bank = 0;
                    steps[cnt].gain_pct = MapTransientIntensityPct(ev.intensity);
                    steps[cnt].index = SelectTransientRamIndex(ev.index, ev.frequency, raw_pct);
                    steps[cnt].sine_ms = 0U;
                    steps[cnt].freq_arg = 0;
                }
            } else {
                steps[cnt].wait_before_ms = wait_ms;
                steps[cnt].bank = 0;
                steps[cnt].gain_pct = MapWeberFechnerGainPct(raw_pct);
                int32_t dur = ev.duration > 0 ? ev.duration : 40;
                steps[cnt].index = -1;
                steps[cnt].sine_ms = static_cast<uint16_t>(dur > static_cast<int32_t>(kMaxDurationMs) ? kMaxDurationMs : dur);
                steps[cnt].freq_arg = ClampI16(ev.frequency);
            }
            ++cnt;
        }
    }

    if (cnt == 0U) {
        return HDF_ERR_INVALID_PARAM;
    }

    ::pthread_mutex_lock(&mu_);
    ReloadProfileIfChangedLocked(false);
    if (IsSuppressedByProfileLocked()) {
        CancelSequenceLocked();
        ::pthread_mutex_unlock(&mu_);
        return HDF_SUCCESS;
    }
    for (size_t i = 0U; i < cnt; ++i) {
        steps[i].gain_pct = ScaleGainPct(steps[i].gain_pct, profile_.master_gain_pct);
    }
    int32_t rc = DispatchStepListLocked(steps, cnt, HDF_VIBRATOR_MODE_HDHAPTIC, session_id, true);
    ::pthread_mutex_unlock(&mu_);
    return rc;
}

} // namespace dijun_vib
